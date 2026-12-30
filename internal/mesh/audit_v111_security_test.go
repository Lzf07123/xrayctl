package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestAuditV111AUD02IssuerRenewRoleBinding(t *testing.T) {
	dir := t.TempDir()
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "ca.key.json"), MarshalPrettyJSON(ca), 0600); err != nil {
		t.Fatal(err)
	}
	if err := InitRevokedStore(filepath.Join(dir, "revoked.json")); err != nil {
		t.Fatal(err)
	}
	pub, priv, _, nodeID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := IssueNodeCertificate(ca, pub, nodeID, "TW01", RoleEntry, CertValidity)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := CreateNodeCSR(priv, nodeID, "TW01", RoleEntry)
	if err != nil {
		t.Fatal(err)
	}
	renewNow := time.Now().UTC().Add(CertValidity - CertRenewWindow + 24*time.Hour)
	issuer := &RootIssuer{MeshDir: dir, Now: func() time.Time { return renewNow }}

	// 1. Missing root_trust.json must fail closed.
	if _, err := issuer.IssueRenew(context.Background(), IssuerRenewRequest{
		NodeID: nodeID, NodeName: "TW01", Role: RoleEntry, CSRPEM: csrPEM, CurrentCertPEM: certPEM,
	}); err == nil {
		t.Fatal("IssueRenew must fail closed when root_trust.json is missing")
	}

	trust := RootTrust{
		ClusterID:      ca.ClusterID,
		NodeID:         "cp-node-id",
		NodeName:       "HK01",
		IsControlPlane: true,
		CACertPEM:      ca.CertPEM,
	}
	if err := SaveRootTrust(dir, trust); err != nil {
		t.Fatal(err)
	}

	// 2. Role escalation/tampering (entry -> relay / exit / none) must be rejected.
	for _, forgedRole := range []string{RoleRelay, RoleExit, RoleNone} {
		if _, err := issuer.IssueRenew(context.Background(), IssuerRenewRequest{
			NodeID: nodeID, NodeName: "TW01", Role: forgedRole, CSRPEM: csrPEM, CurrentCertPEM: certPEM,
		}); err == nil {
			t.Fatalf("IssueRenew accepted forged role %q for %s cert", forgedRole, RoleEntry)
		}
	}

	// 3. Matching current cert role succeeds when not pinned in MemberRoles.
	if resp, err := issuer.IssueRenew(context.Background(), IssuerRenewRequest{
		NodeID: nodeID, NodeName: "TW01", Role: RoleEntry, CSRPEM: csrPEM, CurrentCertPEM: certPEM,
	}); err != nil || resp.ClientCertPEM == "" {
		t.Fatalf("legitimate renewal failed: %v", err)
	}

	// 4. When pinned in root_trust.json MemberRoles (e.g. admin changed entry -> exit),
	// renewing with old cert role (entry) must fail, while renewing with pinned role (exit) succeeds.
	trust.MemberRoles = map[string]string{nodeID: RoleExit}
	if err := SaveRootTrust(dir, trust); err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.IssueRenew(context.Background(), IssuerRenewRequest{
		NodeID: nodeID, NodeName: "TW01", Role: RoleEntry, CSRPEM: csrPEM, CurrentCertPEM: certPEM,
	}); err == nil {
		t.Fatal("IssueRenew allowed stale role after admin role pin")
	}
	if resp, err := issuer.IssueRenew(context.Background(), IssuerRenewRequest{
		NodeID: nodeID, NodeName: "TW01", Role: RoleExit, CSRPEM: csrPEM, CurrentCertPEM: certPEM,
	}); err != nil || resp.ClientCertPEM == "" {
		t.Fatalf("IssueRenew failed for admin-pinned role: %v", err)
	}
}

func TestAuditV111AUD02IssuerBootstrapCSRRegionBinding(t *testing.T) {
	dir := t.TempDir()
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "ca.key.json"), MarshalPrettyJSON(ca), 0600); err != nil {
		t.Fatal(err)
	}
	if err := InitRevokedStore(filepath.Join(dir, "revoked.json")); err != nil {
		t.Fatal(err)
	}
	setupControlKeys(t, dir, ca)
	keys, err := LoadControlKeys(dir)
	if err != nil {
		t.Fatal(err)
	}

	specYAML := `apiVersion: xrayctl/v1
kind: ClusterSpec
nodes:
  roleByRegion:
    HK: entry
    TW: exit
subscriptions:
  - name: s1
    format: uri
    routes:
      - kind: direct
        entry:
          regions: [HK]
          protocol: vless
`
	if err := WriteFileAtomic(filepath.Join(dir, "cluster.yaml"), []byte(specYAML), 0640); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	var tokens TokenStore
	plainTok, _, err := tokens.CreateToken([]string{RoleAuto}, "", time.Hour, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveTokenStore(filepath.Join(dir, "tokens.json"), tokens); err != nil {
		t.Fatal(err)
	}

	cpRec := ClusterNodeRecord{
		NodeID: "node-cp", NodeName: "HK01", Region: "HK", Role: RoleEntry,
		IsControlPlane: true, LeaseState: LeaseReady,
		Status: NodeStatus{NodeID: "node-cp", NodeName: "HK01", Region: "HK", Role: RoleEntry, Host: "203.0.113.10", Port: 443},
	}
	st := ClusterState{
		ClusterID: ca.ClusterID,
		SpecGen:   1,
		Nodes:     map[string]ClusterNodeRecord{"node-cp": cpRec},
	}
	cpSpec := DefaultNodeSpec(st, cpRec, nil)
	if err := SignNodeSpec(&cpSpec, keys.SpecCert, keys.SpecKey); err != nil {
		t.Fatal(err)
	}
	cpRec.DesiredSpec = cpSpec
	st.Nodes["node-cp"] = cpRec

	_, priv, _, nodeID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	csrWithTW, err := CreateNodeCSRWithMeta(priv, nodeID, "", RoleAuto, "", "TW")
	if err != nil {
		t.Fatal(err)
	}
	if got := csrRegion(csrWithTW); got != "TW" {
		t.Fatalf("csrRegion=%q, want TW", got)
	}

	issuer := &RootIssuer{MeshDir: dir, Now: func() time.Time { return now }}

	// Compromised daemon tampers member.Region from TW -> HK to escalate role auto -> entry!
	tamperedState := st
	tamperedState.Nodes = map[string]ClusterNodeRecord{
		"node-cp": cpRec,
		nodeID:    {NodeID: nodeID, NodeName: "HK02", Region: "HK", Role: RoleEntry, LeaseState: LeaseReady},
	}
	if _, err := issuer.IssueBootstrap(context.Background(), IssuerBootstrapRequest{
		State: &tamperedState, Token: plainTok, CSRPEM: csrWithTW,
		RequestedRole: RoleAuto, AssignedRole: RoleEntry, AssignedName: "HK02",
	}); err == nil || !strings.Contains(err.Error(), "地区") {
		t.Fatalf("expected CSR region mismatch rejection, got: %v", err)
	}

	// Token must NOT have been consumed on rejected tampering attempt; legitimate TW -> exit succeeds.
	validState := st
	validState.Nodes = map[string]ClusterNodeRecord{
		"node-cp": cpRec,
		nodeID:    {NodeID: nodeID, NodeName: "TW01", Region: "TW", Role: RoleExit, LeaseState: LeaseReady},
	}
	res, err := issuer.IssueBootstrap(context.Background(), IssuerBootstrapRequest{
		State: &validState, Token: plainTok, CSRPEM: csrWithTW,
		RequestedRole: RoleAuto, AssignedRole: RoleExit, AssignedName: "TW01",
	})
	if err != nil || res.Targets == nil || res.Targets.Signatures[nodeID] == "" {
		t.Fatalf("legitimate bootstrap after rejected tamper failed: %v", err)
	}
}

func TestAuditV111AUD02IssuerTargetsRegionTagsAndExitEndpointsProof(t *testing.T) {
	dir := t.TempDir()
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "ca.key.json"), MarshalPrettyJSON(ca), 0600); err != nil {
		t.Fatal(err)
	}
	if err := InitRevokedStore(filepath.Join(dir, "revoked.json")); err != nil {
		t.Fatal(err)
	}
	setupControlKeys(t, dir, ca)
	keys, err := LoadControlKeys(dir)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	cpPub, _, cpClientKeyPEM, cpClientID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cpClientCert, _, err := IssueNodeCertificate(ca, cpPub, cpClientID, "HK01", RoleRelay, CertValidity)
	if err != nil {
		t.Fatal(err)
	}
	// Align RootTrust NodeID to cpClientID so we can test CP clientAuth forgery too.
	if err := SaveRootTrust(dir, RootTrust{
		ClusterID: ca.ClusterID, NodeID: cpClientID, NodeName: "HK01",
		IsControlPlane: true, CACertPEM: ca.CertPEM, ControlKeysReady: true,
	}); err != nil {
		t.Fatal(err)
	}

	twPub, _, twKeyPEM, twID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	twCert, _, err := IssueNodeCertificate(ca, twPub, twID, "TW01", RoleExit, CertValidity)
	if err != nil {
		t.Fatal(err)
	}
	jpPub, _, jpKeyPEM, jpID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	jpCert, _, err := IssueNodeCertificate(ca, jpPub, jpID, "JP01", RoleExit, CertValidity)
	if err != nil {
		t.Fatal(err)
	}

	// Write a cluster.yaml so DeclaredTargets actually compiles relay Upstreams
	// pointing to BOTH TW01 (from HK01) and HK01 (from JP01 when present) so
	// RootIssuer.signTargets exercises exit endpoint authorization end-to-end.
	specYAML := `apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: mesh-relays
    format: uri
    routes:
      - kind: relay
        entry:
          nodes: [HK01]
          protocol: vless
        exit:
          nodes: [TW01]
          protocol: vless
      - kind: relay
        entry:
          nodes: [JP01]
          protocol: vless
        exit:
          nodes: [HK01]
          protocol: vless
`
	if err := os.WriteFile(filepath.Join(dir, "cluster.yaml"), []byte(specYAML), 0640); err != nil {
		t.Fatal(err)
	}

	twEP := ExitEndpoint{
		Protocol: ProtoVLESS, Host: "203.0.113.21", Port: 54433, SNI: "tw.example.com",
		UUID: "11111111-1111-4111-8111-111111111111", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "0102030405060708",
	}
	twProof, err := SignExitEndpointsProof(ca.ClusterID, twID, "203.0.113.21", []ExitEndpoint{twEP}, twCert, twKeyPEM, now)
	if err != nil {
		t.Fatal(err)
	}
	cpEP := ExitEndpoint{
		Protocol: ProtoVLESS, Host: "203.0.113.10", Port: 54433, SNI: "hk.example.com",
		UUID: "22222222-2222-4222-8222-222222222222", PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", ShortID: "0102030405060708",
	}
	cpSpecProof, err := SignExitEndpointsProof(ca.ClusterID, cpClientID, "203.0.113.10", []ExitEndpoint{cpEP}, keys.SpecCert, keys.SpecKey, now)
	if err != nil {
		t.Fatal(err)
	}

	baseState := ClusterState{
		ClusterID: ca.ClusterID,
		SpecGen:   2,
		Nodes: map[string]ClusterNodeRecord{
			cpClientID: {
				NodeID: cpClientID, NodeName: "HK01", Region: "HK", Tags: []string{"edge"}, Role: RoleRelay,
				IsControlPlane: true, LeaseState: LeaseReady,
				Status: NodeStatus{
					NodeID: cpClientID, NodeName: "HK01", Region: "HK", Tags: []string{"edge"}, Role: RoleRelay,
					Host: "203.0.113.10", Port: 54433, ExitEndpoints: []ExitEndpoint{cpEP}, ExitEndpointsProof: cpSpecProof,
				},
			},
			twID: {
				NodeID: twID, NodeName: "TW01", Region: "TW", Tags: []string{"native"}, Role: RoleExit,
				LeaseState: LeaseReady,
				Status: NodeStatus{
					NodeID: twID, NodeName: "TW01", Region: "TW", Tags: []string{"native"}, Role: RoleExit,
					Host: "203.0.113.21", Port: 54433, ExitEndpoints: []ExitEndpoint{twEP}, ExitEndpointsProof: twProof,
				},
			},
		},
	}
	for id, rec := range baseState.Nodes {
		ns := DefaultNodeSpec(baseState, rec, nil)
		if err := SignNodeSpec(&ns, keys.SpecCert, keys.SpecKey); err != nil {
			t.Fatal(err)
		}
		rec.DesiredSpec = ns
		baseState.Nodes[id] = rec
	}

	cloneState := func() ClusterState {
		raw, _ := json.Marshal(baseState)
		var cp ClusterState
		_ = json.Unmarshal(raw, &cp)
		return cp
	}

	issuer := &RootIssuer{MeshDir: dir, Now: func() time.Time { return now }}

	// Baseline with valid Region/Tags and valid ExitEndpointsProof succeeds.
	if _, err := issuer.signTargets(targetRequest{State: cloneState()}, keys); err != nil {
		t.Fatalf("baseline signTargets failed: %v", err)
	}

	// 1. Tampered Region must be rejected.
	stBadReg := cloneState()
	rec := stBadReg.Nodes[twID]
	rec.Region = "HK"
	stBadReg.Nodes[twID] = rec
	if _, err := issuer.signTargets(targetRequest{State: stBadReg}, keys); err == nil {
		t.Fatal("signTargets accepted tampered Region")
	}

	// 2. Tampered / injected / stripped Tags must be rejected.
	for _, badTags := range [][]string{{"native", "vip"}, {"other"}, nil} {
		stBadTags := cloneState()
		r := stBadTags.Nodes[twID]
		r.Tags = badTags
		stBadTags.Nodes[twID] = r
		if _, err := issuer.signTargets(targetRequest{State: stBadTags}, keys); err == nil {
			t.Fatalf("signTargets accepted tampered Tags=%v", badTags)
		}
	}

	// 3. Member ExitEndpoints without proof must be rejected.
	stNoProof := cloneState()
	r := stNoProof.Nodes[twID]
	r.Status.ExitEndpointsProof = nil
	stNoProof.Nodes[twID] = r
	if _, err := issuer.signTargets(targetRequest{State: stNoProof}, keys); err == nil {
		t.Fatal("signTargets accepted member ExitEndpoints without proof")
	}

	// 4. Member ExitEndpoints with tampered endpoint host/port/UUID must be rejected.
	stTamperEP := cloneState()
	r = stTamperEP.Nodes[twID]
	r.Status.ExitEndpoints[0].Port = 12345
	stTamperEP.Nodes[twID] = r
	if _, err := issuer.signTargets(targetRequest{State: stTamperEP}, keys); err == nil {
		t.Fatal("signTargets accepted tampered ExitEndpoint port")
	}

	// 5. Cross-node proof forgery (JP01 signing proof claiming TW01) must be rejected.
	jpForgedProof, err := SignExitEndpointsProof(ca.ClusterID, twID, "203.0.113.21", []ExitEndpoint{twEP}, jpCert, jpKeyPEM, now)
	if err != nil {
		t.Fatal(err)
	}
	stCrossNode := cloneState()
	r = stCrossNode.Nodes[twID]
	r.Status.ExitEndpointsProof = jpForgedProof
	stCrossNode.Nodes[twID] = r
	if _, err := issuer.signTargets(targetRequest{State: stCrossNode}, keys); err == nil {
		t.Fatal("signTargets accepted cross-node ExitEndpointsProof")
	}

	// 6. Member signing an ExitEndpoint with a third-party IP != Status.Host must be rejected.
	thirdPartyEP := twEP
	thirdPartyEP.Host = "198.51.100.99"
	thirdPartyProof, err := SignExitEndpointsProof(ca.ClusterID, twID, "203.0.113.21", []ExitEndpoint{thirdPartyEP}, twCert, twKeyPEM, now)
	if err != nil {
		t.Fatal(err)
	}
	stThirdParty := cloneState()
	r = stThirdParty.Nodes[twID]
	r.Status.ExitEndpoints = []ExitEndpoint{thirdPartyEP}
	r.Status.ExitEndpointsProof = thirdPartyProof
	stThirdParty.Nodes[twID] = r
	if _, err := issuer.signTargets(targetRequest{State: stThirdParty}, keys); err == nil {
		t.Fatal("signTargets accepted member ExitEndpoint host != Status.Host")
	}

	// 7. Control plane ExitEndpoints forged using agent-readable clientAuth cert (NOT SpecCert) must be rejected!
	cpForgedClientProof, err := SignExitEndpointsProof(ca.ClusterID, cpClientID, "203.0.113.10", []ExitEndpoint{cpEP}, cpClientCert, cpClientKeyPEM, now)
	if err != nil {
		t.Fatal(err)
	}
	stCPForge := cloneState()
	cpr := stCPForge.Nodes[cpClientID]
	cpr.Status.ExitEndpointsProof = cpForgedClientProof
	stCPForge.Nodes[cpClientID] = cpr
	if _, err := issuer.signTargets(targetRequest{State: stCPForge}, keys); err == nil {
		t.Fatal("signTargets accepted control-plane ExitEndpointsProof signed by clientAuth cert")
	}

	// 8. Legacy pre-v1.11-build.54 rolling upgrade compatibility:
	// (a) ValidateStoredTargets (mesh rollout status) succeeds when control plane
	//     and un-upgraded member nodes have nil ExitEndpointsProof.
	stLegacyRead := cloneState()
	cprRead := stLegacyRead.Nodes[cpClientID]
	cprRead.Status.ExitEndpointsProof = nil
	stLegacyRead.Nodes[cpClientID] = cprRead
	twRead := stLegacyRead.Nodes[twID]
	twRead.Status.ExitEndpointsProof = nil
	stLegacyRead.Nodes[twID] = twRead
	legacyTrust, err := LoadRootTrust(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateStoredTargets(stLegacyRead, legacyTrust, nil); err != nil {
		t.Fatalf("ValidateStoredTargets failed on legacy pre-upgrade state: %v", err)
	}

	// (b) Member and CP ExitEndpoints without proof are accepted by signTargets ONLY
	//     when matching a previously root-signed DesiredSpec.Upstreams verbatim, never
	//     when modified or newly forged.
	stCPLegacy := cloneState()
	// Add JP01 consuming HK01 (previously root-signed) AND HK01 consuming TW01 (previously root-signed).
	hkWithTWUp := stCPLegacy.Nodes[cpClientID]
	hkWithTWUp.DesiredSpec.Upstreams = []DesiredUpstream{{
		Name: "TW01", PeerID: twID, PeerName: "TW01", Protocol: ProtoVLESS, Endpoint: twEP,
	}}
	hkWithTWUp.DesiredSpec.DesiredHash = hkWithTWUp.DesiredSpec.ComputeHash()
	if err := SignNodeSpec(&hkWithTWUp.DesiredSpec, keys.SpecCert, keys.SpecKey); err != nil {
		t.Fatal(err)
	}
	stCPLegacy.Nodes[cpClientID] = hkWithTWUp
	// Update root_trust AcceptedHash to match updated CP DesiredSpec.
	legacyTrust.AcceptedHash = hkWithTWUp.DesiredSpec.DesiredHash
	if err := SaveRootTrust(dir, legacyTrust); err != nil {
		t.Fatal(err)
	}
	jpRec := ClusterNodeRecord{
		NodeID: jpID, NodeName: "JP01", Region: "JP", Role: RoleEntry, LeaseState: LeaseReady,
		Status: NodeStatus{NodeID: jpID, NodeName: "JP01", Region: "JP", Role: RoleEntry, Host: "203.0.113.22", Port: 54433},
	}
	jpSpec := DefaultNodeSpec(stCPLegacy, jpRec, nil)
	jpSpec.Upstreams = []DesiredUpstream{{
		Name: "HK01", PeerID: cpClientID, PeerName: "HK01", Protocol: ProtoVLESS, Endpoint: cpEP,
	}}
	jpSpec.DesiredHash = jpSpec.ComputeHash()
	if err := SignNodeSpec(&jpSpec, keys.SpecCert, keys.SpecKey); err != nil {
		t.Fatal(err)
	}
	jpRec.DesiredSpec = jpSpec
	stCPLegacy.Nodes[jpID] = jpRec

	cprLegacy := stCPLegacy.Nodes[cpClientID]
	cprLegacy.Status.ExitEndpointsProof = nil
	stCPLegacy.Nodes[cpClientID] = cprLegacy
	twLegacy := stCPLegacy.Nodes[twID]
	twLegacy.Status.ExitEndpointsProof = nil
	stCPLegacy.Nodes[twID] = twLegacy
	if _, err := issuer.signTargets(targetRequest{State: stCPLegacy}, keys); err != nil {
		t.Fatalf("legacy previously-signed CP & member exit endpoints should succeed: %v", err)
	}
	// Mutating unsigned CP endpoint must be rejected.
	cprLegacy.Status.ExitEndpoints[0].Port = 54999
	stCPLegacy.Nodes[cpClientID] = cprLegacy
	if _, err := issuer.signTargets(targetRequest{State: stCPLegacy}, keys); err == nil {
		t.Fatal("signTargets accepted modified unsigned CP ExitEndpoint")
	}
	// Restore CP and mutate unsigned member endpoint: must also be rejected.
	cprLegacy.Status.ExitEndpoints[0].Port = cpEP.Port
	stCPLegacy.Nodes[cpClientID] = cprLegacy
	twLegacy.Status.ExitEndpoints[0].Port = 54888
	stCPLegacy.Nodes[twID] = twLegacy
	if _, err := issuer.signTargets(targetRequest{State: stCPLegacy}, keys); err == nil {
		t.Fatal("signTargets accepted modified unsigned member ExitEndpoint")
	}
	// Restore root_trust AcceptedHash for subsequent sub-test #9.
	legacyTrust.AcceptedHash = baseState.Nodes[cpClientID].DesiredSpec.DesiredHash
	if err := SaveRootTrust(dir, legacyTrust); err != nil {
		t.Fatal(err)
	}

	// 9. Joining node smuggling ExitEndpoints during bootstrap must be rejected!
	stJoinEP := cloneState()
	stJoinEP.Nodes[jpID] = ClusterNodeRecord{
		NodeID: jpID, NodeName: "JP01", Region: "JP", Role: RoleExit, LeaseState: LeaseReady,
		Status: NodeStatus{NodeID: jpID, Host: "203.0.113.22", ExitEndpoints: []ExitEndpoint{twEP}},
	}
	if _, err := issuer.signTargets(targetRequest{State: stJoinEP, joiningID: jpID}, keys); err == nil {
		t.Fatal("signTargets accepted ExitEndpoints on unverified joiningID")
	}
}

func TestAuditV111AUD02HeartbeatRollingUpgradeAndNoDowngrade(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "ca.key.json"), MarshalPrettyJSON(ca), 0600); err != nil {
		t.Fatal(err)
	}
	if err := InitRevokedStore(filepath.Join(dir, "revoked.json")); err != nil {
		t.Fatal(err)
	}
	setupControlKeys(t, dir, ca)
	keys, err := LoadControlKeys(dir)
	if err != nil {
		t.Fatal(err)
	}

	twPub, _, twKeyPEM, twID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	twCert, _, err := IssueNodeCertificate(ca, twPub, twID, "TW01", RoleExit, CertValidity)
	if err != nil {
		t.Fatal(err)
	}
	cpPub, _, _, cpID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = IssueNodeCertificate(ca, cpPub, cpID, "HK01", RoleRelay, CertValidity)
	if err != nil {
		t.Fatal(err)
	}

	cpSrv, err := NewControlPlaneServer(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	twEP := ExitEndpoint{
		Protocol: ProtoVLESS, Host: "203.0.113.21", Port: 54433, SNI: "tw.example.com",
		UUID: "11111111-1111-4111-8111-111111111111", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "0102030405060708",
	}
	st := ClusterState{
		ClusterID: ca.ClusterID,
		SpecGen:   1,
		Nodes: map[string]ClusterNodeRecord{
			cpID: {
				NodeID: cpID, NodeName: "HK01", Region: "HK", Role: RoleRelay, IsControlPlane: true, LeaseState: LeaseReady,
				Status: NodeStatus{NodeID: cpID, NodeName: "HK01", Host: "203.0.113.10", Port: 54433},
			},
			twID: {
				NodeID: twID, NodeName: "TW01", Region: "TW", Role: RoleExit, LeaseState: LeaseReady,
				Status: NodeStatus{NodeID: twID, NodeName: "TW01", Host: "203.0.113.21", Port: 54433, ExitEndpoints: []ExitEndpoint{twEP}},
			},
		},
	}
	for id, rec := range st.Nodes {
		ns := DefaultNodeSpec(st, rec, nil)
		if err := SignNodeSpec(&ns, keys.SpecCert, keys.SpecKey); err != nil {
			t.Fatal(err)
		}
		rec.DesiredSpec = ns
		st.Nodes[id] = rec
	}
	if err := cpSrv.InitState(st); err != nil {
		t.Fatal(err)
	}
	ln, err := ListenAndServeControlPlane(ctx, 0, keys.TLSCert, keys.TLSKey, ca.CertPEM, cpSrv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Simulate an un-upgraded v1.11-build.53 member client by calling /v1/heartbeat
	// directly with ExitEndpointsProof == nil over valid mTLS.
	twClient, err := NewMTLSClient(twCert, twKeyPEM, ca.CertPEM, directLoopbackDial(ln.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer twClient.Close()

	legacyReq := HeartbeatRequest{
		Status: NodeStatus{
			NodeID: twID, NodeName: "TW01", Host: "203.0.113.21", Port: 54433,
			ExitEndpoints: []ExitEndpoint{twEP}, // nil proof (pre-upgrade member)
		},
	}
	var hbResp HeartbeatResponse
	if err := twClient.doJSON(ctx, http.MethodPost, "/v1/heartbeat", legacyReq, &hbResp); err != nil {
		t.Fatalf("rolling-upgrade legacy member heartbeat without ExitEndpointsProof failed: %v", err)
	}

	// Once the member upgrades and sends a signed proof (automatic in ControlClient.Heartbeat),
	// the control plane stores the proof and rejects any subsequent downgrade back to nil.
	if _, err := twClient.Heartbeat(ctx, legacyReq); err != nil {
		t.Fatalf("upgraded member heartbeat with auto-signed ExitEndpointsProof failed: %v", err)
	}
	if err := twClient.doJSON(ctx, http.MethodPost, "/v1/heartbeat", legacyReq, &hbResp); err == nil {
		t.Fatal("upgraded member was allowed to downgrade ExitEndpointsProof back to nil")
	}
}

func TestAuditV111AUD04StaticReceiptDowngradeAndRetirementIsolation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "ca.key.json"), MarshalPrettyJSON(ca), 0600); err != nil {
		t.Fatal(err)
	}
	if err := InitRevokedStore(filepath.Join(dir, "revoked.json")); err != nil {
		t.Fatal(err)
	}
	setupControlKeys(t, dir, ca)
	keys, err := LoadControlKeys(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Create 2 entry members (SG01, TW01) with static bindings.
	sgPub, _, sgKeyPEM, sgID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sgCert, _, err := IssueNodeCertificate(ca, sgPub, sgID, "SG01", RoleEntry, CertValidity)
	if err != nil {
		t.Fatal(err)
	}
	twPub, _, twKeyPEM, twID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	twCert, _, err := IssueNodeCertificate(ca, twPub, twID, "TW01", RoleEntry, CertValidity)
	if err != nil {
		t.Fatal(err)
	}
	_ = twCert

	sgDir, twDir := t.TempDir(), t.TempDir()
	sgStaticPub, err := StaticPublicKey(sgDir)
	if err != nil {
		t.Fatal(err)
	}
	twStaticPub, err := StaticPublicKey(twDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := BindStaticKey(dir, sgID, "SG01", sgStaticPub); err != nil {
		t.Fatal(err)
	}
	if err := BindStaticKey(dir, twID, "TW01", twStaticPub); err != nil {
		t.Fatal(err)
	}
	if err := ImportStatic(dir, "isp-v1", "socks5", "socks5://u:p@1.1.1.1:1080", []byte("cred-1")); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	cpSrv, err := NewControlPlaneServer(dir, &RootIssuer{MeshDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	cpSrv.Now = func() time.Time { return now }
	if err := cpSrv.InitState(ClusterState{
		ClusterID: ca.ClusterID,
		SpecGen:   1,
		Nodes: map[string]ClusterNodeRecord{
			"node-cp": {
				NodeID: "node-cp", NodeName: "HK01", Region: "HK", Role: RoleNone,
				IsControlPlane: true, LeaseState: LeaseReady, LastHeartbeat: now,
				Status: NodeStatus{NodeID: "node-cp", NodeName: "HK01", Host: "203.0.113.10", Port: 54433},
			},
			sgID: {
				NodeID: sgID, NodeName: "SG01", Region: "SG", Role: RoleEntry,
				LeaseState: LeaseReady, LastHeartbeat: now,
				Status: NodeStatus{NodeID: sgID, NodeName: "SG01", Host: "203.0.113.11", Port: 54433},
			},
			twID: {
				NodeID: twID, NodeName: "TW01", Region: "TW", Role: RoleEntry,
				LeaseState: LeaseReady, LastHeartbeat: now,
				Status: NodeStatus{NodeID: twID, NodeName: "TW01", Host: "203.0.113.12", Port: 54433},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	spec := ClusterSpec{
		APIVersion:      APIVersion,
		Kind:            KindClusterSpec,
		StaticUpstreams: []StaticDefinition{{Name: "ISP", Protocol: "socks5", SecretRef: "isp-v1"}},
		Subscriptions: []SubscriptionSpec{{
			Name: "static-only", Format: "uri",
			Routes: []RouteRule{{
				Kind:      "static",
				Entry:     SelectorSpec{Nodes: []string{"SG01", "TW01"}, Protocol: ProtoVLESS},
				Upstreams: []string{"ISP"},
			}},
		}},
	}
	compiled, err := cpSrv.ApplySpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := PrepareStatic(dir, spec, cpSrv.StateSnapshot(), nil, true); err != nil {
		t.Fatal(err)
	}

	ln, err := ListenAndServeControlPlane(ctx, 0, keys.TLSCert, keys.TLSKey, ca.CertPEM, cpSrv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	sgAgentID := AgentIdentity{
		ClusterID: ca.ClusterID, NodeID: sgID, NodeName: "SG01", Role: RoleEntry,
		PrivateKeyPEM: sgKeyPEM, ClientCertPEM: sgCert, CACertPEM: ca.CertPEM,
	}
	if err := SaveAgentIdentity(sgDir, sgAgentID); err != nil {
		t.Fatal(err)
	}
	ag, err := NewNodeAgent(sgDir, directLoopbackDial(ln.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	const txID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	sgTargets := compiled.NodeSpecs[sgID].StaticUpstreams

	// Step 1: SG01 sends leave start (clean=false).
	if err := ag.SendLeave(ctx, txID, sgTargets, false); err != nil {
		t.Fatalf("SendLeave step 1 failed: %v", err)
	}
	// Step 2: SG01 sends clean receipt (clean=true).
	if err := ag.SendLeave(ctx, txID, sgTargets, true); err != nil {
		t.Fatalf("SendLeave step 2 failed: %v", err)
	}
	// Step 3 (AUD-04): Attempt to downgrade StaticReceipt by replaying clean=false must be REJECTED!
	if err := ag.SendLeave(ctx, txID, sgTargets, false); err == nil {
		t.Fatal("AUD-04 REGRESSION: replayed clean=false leave downgraded recorded StaticReceipt")
	}
	stAfter := cpSrv.StateSnapshot()
	sgRec := stAfter.Nodes[sgID]
	if sgRec.StaticReceipt != txID || !sgRec.LeaveProof.valid(ca.ClusterID, sgID, txID, true) {
		t.Fatalf("SG01 receipt or LeaveProof was corrupted after downgrade attempt: %+v", sgRec)
	}

	// AUD-04 part 2: ReconcileStaticRetirement isolation.
	// Corrupt TW01's LeaveProof while SG01 has a valid receipted LeaveProof!
	twRec := stAfter.Nodes[twID]
	twRec.LeaseState = LeaseRemoved
	twRec.StaticLeaving = "11111111-2222-4333-8444-555555555555"
	twRec.StaticReceipt = twRec.StaticLeaving
	twRec.DrainingSince = now.Add(-time.Hour)
	twRec.LeaveProof = &StaticLeaveProof{PublicKey: twPub, Digest: "bad", Signature: []byte("forged")}
	_ = twKeyPEM
	stAfter.Nodes[twID] = twRec

	err = ReconcileStaticRetirement(dir, stAfter, nil)
	if err == nil {
		t.Fatal("expected ReconcileStaticRetirement to report error for malformed TW01 LeaveProof")
	}
	revoked, revErr := LoadRevokedStore(filepath.Join(dir, "revoked.json"))
	if revErr != nil {
		t.Fatal(revErr)
	}
	if revoked.IsRevoked(twID) {
		t.Fatal("malformed TW01 should NOT have been revoked")
	}
	if !revoked.IsRevoked(sgID) {
		t.Fatal("AUD-04 REGRESSION: valid leaving node SG01 was NOT revoked because malformed TW01 aborted ReconcileStaticRetirement")
	}
	cleanupRows, cErr := StaticCleanupStatus(dir)
	if cErr != nil {
		t.Fatal(cErr)
	}
	sgWithdrawn, sgReported := false, false
	for _, row := range cleanupRows {
		if row.NodeID == sgID {
			sgWithdrawn = row.Withdrawn
			sgReported = row.Reported
		}
	}
	if !sgWithdrawn || !sgReported {
		t.Fatalf("AUD-04 REGRESSION: vault update skipped on malformed peer, SG01 withdrawn=%v reported=%v", sgWithdrawn, sgReported)
	}
	// Verify security-audit.jsonl recorded SG01's revocation.
	auditEvs, aErr := ReadSecurityAuditEvents(dir, 10)
	if aErr != nil || len(auditEvs) == 0 || auditEvs[len(auditEvs)-1].Type != "NodeRevoked" || auditEvs[len(auditEvs)-1].NodeID != sgID {
		t.Fatalf("expected NodeRevoked security audit event for SG01, got %+v (%v)", auditEvs, aErr)
	}
}

func TestAuditV111AUD05HeartbeatSanitizationAndHostPortConflict(t *testing.T) {
	rec := ClusterNodeRecord{
		NodeID: "node-tw01", NodeName: "TW01", Region: "TW", Role: RoleExit, LeaseState: LeaseReady,
		Status: NodeStatus{NodeID: "node-tw01", NodeName: "TW01", Host: "203.0.113.21", Port: 54433},
	}

	// 1. Third-party ExitEndpoint.Host != status.Host must be rejected.
	badEP := NodeStatus{
		Host: "203.0.113.21", Port: 54433, SNI: "tw.example.com",
		ExitEndpoints: []ExitEndpoint{{
			Protocol: ProtoVLESS, Host: "198.51.100.88", Port: 443, SNI: "evil.example.com",
			UUID: "11111111-1111-4111-8111-111111111111", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "01020304",
		}},
	}
	if err := sanitizeWorkerHeartbeatStatus(rec, &badEP); err == nil {
		t.Fatal("AUD-05 REGRESSION: accepted ExitEndpoint advertising third-party public IP")
	}

	// 2. Malformed PublishedRoutes must be dropped; valid routes kept & capped.
	longName := strings.Repeat("x", 200) + "\x1b[31m\n"
	validVLESS := PublishedRoute{
		EntryNodeID: "node-tw01", EntryProtocol: ProtoVLESS, ExitKind: "direct", ExitKey: DirectRoute, ExitProtocol: "direct",
		UpstreamName: longName, ExitNodeName: longName, DisplayName: "ok-vless",
		Host: "203.0.113.21", Port: 54433, SNI: "tw.example.com",
		UUID: "11111111-1111-4111-8111-111111111111", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "0102030405060708",
	}
	validHy2 := PublishedRoute{
		EntryNodeID: "node-tw01", EntryProtocol: ProtoHy2, ExitKind: "direct", ExitKey: DirectRoute, ExitProtocol: "direct",
		UpstreamName: "@direct", ExitNodeName: "@direct", DisplayName: "ok-hy2",
		Host: "203.0.113.21", Port: 54433, SNI: "tw.example.com",
		Auth: "hy2-valid-pass", Pin: strings.Repeat("a", 64),
	}
	badRoutes := []PublishedRoute{
		func() PublishedRoute { r := validVLESS; r.SNI = "127.0.0.1"; return r }(),                   // bad SNI
		func() PublishedRoute { r := validVLESS; r.UUID = "not-a-uuid"; return r }(),                 // bad UUID
		func() PublishedRoute { r := validVLESS; r.PublicKey = "short"; return r }(),                 // short pubkey
		func() PublishedRoute { r := validVLESS; r.PublicKey = strings.Repeat("!", 43); return r }(), // non-base64 pubkey
		func() PublishedRoute { r := validVLESS; r.ShortID = "zzzz"; return r }(),                    // non-hex shortid
		func() PublishedRoute { r := validVLESS; r.ShortID = "012"; return r }(),                     // odd-len shortid
		func() PublishedRoute { r := validHy2; r.Auth = ""; return r }(),                             // empty hy2 auth
		func() PublishedRoute { r := validHy2; r.Auth = "bad\nauth"; return r }(),                    // control char auth
		func() PublishedRoute { r := validHy2; r.Auth = strings.Repeat("a", 1025); return r }(),      // overlong auth
		func() PublishedRoute { r := validHy2; r.Pin = "not-64-hex"; return r }(),                    // bad pin
	}
	st := NodeStatus{
		Host: "203.0.113.21", Port: 54433, SNI: "tw.example.com",
		PublishedRoutes: append([]PublishedRoute{validVLESS, validHy2}, badRoutes...),
	}
	if err := sanitizeWorkerHeartbeatStatus(rec, &st); err != nil {
		t.Fatalf("sanitizeWorkerHeartbeatStatus failed: %v", err)
	}
	if len(st.PublishedRoutes) != 2 {
		t.Fatalf("expected exactly 2 valid routes surviving sanitization, got %d: %+v", len(st.PublishedRoutes), st.PublishedRoutes)
	}
	if len(st.PublishedRoutes[0].UpstreamName) > 128 || strings.Contains(st.PublishedRoutes[0].UpstreamName, "\x1b") ||
		len(st.PublishedRoutes[0].ExitNodeName) > 128 {
		t.Fatalf("UpstreamName/ExitNodeName not stripped/capped: %+v", st.PublishedRoutes[0])
	}

	// 3. Host:Port conflict check in handleHeartbeat.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	if err := InitRevokedStore(filepath.Join(dir, "revoked.json")); err != nil {
		t.Fatal(err)
	}
	setupControlKeys(t, dir, ca)
	keys, err := LoadControlKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	pubA, _, keyA, idA, _ := GenerateNodeKeyPair()
	certA, _, _ := IssueNodeCertificate(ca, pubA, idA, "TW01", RoleExit, CertValidity)
	_ = certA
	_ = keyA
	pubB, _, keyB, idB, _ := GenerateNodeKeyPair()
	certB, _, _ := IssueNodeCertificate(ca, pubB, idB, "JP01", RoleExit, CertValidity)

	now := time.Now().UTC()
	cpSrv, err := NewControlPlaneServer(dir, &RootIssuer{MeshDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	cpSrv.Now = func() time.Time { return now }
	if err := cpSrv.InitState(ClusterState{
		ClusterID: ca.ClusterID,
		Nodes: map[string]ClusterNodeRecord{
			"node-cp": {NodeID: "node-cp", NodeName: "HK01", Region: "HK", Role: RoleEntry, IsControlPlane: true, LeaseState: LeaseReady, LastHeartbeat: now, Status: NodeStatus{Host: "203.0.113.10", Port: 54433}},
			idA:       {NodeID: idA, NodeName: "TW01", Region: "TW", Role: RoleExit, LeaseState: LeaseReady, LastHeartbeat: now, Status: NodeStatus{Host: "203.0.113.21", Port: 54433}},
			idB:       {NodeID: idB, NodeName: "JP01", Region: "JP", Role: RoleExit, LeaseState: LeaseReady, LastHeartbeat: now, Status: NodeStatus{Host: "203.0.113.22", Port: 54433}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	ln, err := ListenAndServeControlPlane(ctx, 0, keys.TLSCert, keys.TLSKey, ca.CertPEM, cpSrv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	clientB, err := NewMTLSClient(certB, keyB, ca.CertPEM, directLoopbackDial(ln.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer clientB.Close()

	// Claiming TW01's exact Host:Port must be rejected with 403!
	if _, err := clientB.Heartbeat(ctx, HeartbeatRequest{
		Status: NodeStatus{NodeID: idB, Host: "203.0.113.21", Port: 54433, SNI: "jp.example.com"},
	}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 on Host:Port conflict, got: %v", err)
	}
	// Same IP with a DIFFERENT port is allowed (multi-node on shared IP).
	if _, err := clientB.Heartbeat(ctx, HeartbeatRequest{
		Status: NodeStatus{NodeID: idB, Host: "203.0.113.21", Port: 54434, SNI: "jp.example.com"},
	}); err != nil {
		t.Fatalf("same host with distinct port should succeed, got: %v", err)
	}
}

func TestSecurityAuditDoesNotMaskMemberChangeError(t *testing.T) {
	s := ControlPlaneServer{MeshDir: t.TempDir()}
	if err := os.WriteFile(filepath.Join(s.MeshDir, SecurityAuditFile), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	changeErr := errors.New("state update failed")
	err := s.recordMemberChange(Event{Type: "NodeRevoked"}, changeErr)
	if !errors.Is(err, changeErr) || errors.Is(err, ErrAuditAfterCommit) || !strings.Contains(err.Error(), "写入安全审计日志失败") {
		t.Fatalf("combined failure treated as an isolated audit error: %v", err)
	}
}

func TestSecurityAuditPreservesHistory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, SecurityAuditFile)
	const first = `{"timestamp":"2026-12-29T12:00:00Z","type":"RoleChanged","level":"info","message":"first","extra":1}` + "\n"
	next := Event{Type: "NodeRevoked", Message: "next"}
	valid := strings.TrimSuffix(first, "\n")
	for _, damaged := range []string{
		`{"type":"damaged-record"`, "null", "{}", "", "\xff", strings.Repeat("x", 256*1024),
		strings.Replace(valid, `"extra":1`, `"type":"damaged-record"`, 1),
		strings.Replace(valid, `"extra":1`, `"\u0074ype":"damaged-record"`, 1),
		strings.Replace(valid, `"extra":1`, `"TYPE":"damaged-record"`, 1),
		strings.Replace(valid, `"message":`, `"Message":`, 1),
		strings.Replace(valid, `"extra":1`, `"node_id":null`, 1),
		strings.Replace(valid, `"extra":1`, `"extra":[{"a":1,"a":2}]`, 1),
		strings.Replace(valid, `"message":"first",`, "", 1),
	} {
		original := first + damaged + "\n" + first
		if err := os.WriteFile(path, []byte(original), 0600); err != nil {
			t.Fatal(err)
		}
		if events, err := ReadSecurityAuditEvents(dir, 1); err == nil || len(events) != 0 {
			t.Fatal("damaged audit history returned a partial result")
		}
		if err := AppendSecurityAuditEvent(dir, next); err == nil || !strings.Contains(err.Error(), "第 2 行") || strings.Contains(err.Error(), "damaged-record") {
			t.Fatalf("expected a redacted line error, got %v", err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != original {
			t.Fatal("damaged audit history was overwritten")
		}
	}
	history := strings.Repeat(first, MaxSecurityAuditEvents)
	if err := os.WriteFile(path, []byte(history), 0600); err != nil {
		t.Fatal(err)
	}
	if err := AppendSecurityAuditEvent(dir, Event{Type: "Invalid", Timestamp: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}); err == nil {
		t.Fatal("invalid event silently dropped")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != history {
		t.Fatal("encoding failure rotated the audit log")
	}
	if err := AppendSecurityAuditEvent(dir, next); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !strings.HasPrefix(string(got), history[len(first):]) {
		t.Fatal("rotation changed retained records")
	}
	events, err := ReadSecurityAuditEvents(dir, 0)
	if err != nil || len(events) != MaxSecurityAuditEvents || events[len(events)-1].Message != next.Message {
		t.Fatal("incorrect audit history after rotation")
	}
}

func TestAuditV111AUD08SecurityAuditLogThrottleAndCacheIsolation(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

	// 1. Root-only security-audit.jsonl: 0600 permissions, secret redaction, bounded at 1000.
	if err := AppendSecurityAuditEvent(dir, Event{
		Timestamp: now, Level: "warn", Type: "NodeRevoked", NodeID: "n1", NodeName: "TW01",
		Message: "revoked token=super-secret-token-xyz \x1b[31mANSI\x1b[0m",
	}, "super-secret-token-xyz"); err != nil {
		t.Fatalf("AppendSecurityAuditEvent: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, SecurityAuditFile))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("security-audit.jsonl perm = %v (err=%v), want 0600", info.Mode().Perm(), err)
	}
	evs, err := ReadSecurityAuditEvents(dir, 10)
	if err != nil || len(evs) != 1 {
		t.Fatalf("ReadSecurityAuditEvents: %+v (%v)", evs, err)
	}
	if strings.Contains(evs[0].Message, "super-secret-token-xyz") || strings.Contains(evs[0].Message, "\x1b") {
		t.Fatalf("security audit message not sanitized: %q", evs[0].Message)
	}
	// Verify ring cap at MaxSecurityAuditEvents (1000) and ReadSecurityAuditEvents limit.
	ringDir := t.TempDir()
	for i := range 15 {
		if err := AppendSecurityAuditEvent(ringDir, Event{
			Timestamp: now.Add(time.Duration(i) * time.Second), Level: "warn", Type: "NodeRevoked",
			NodeID: fmt.Sprintf("n-%02d", i), Message: fmt.Sprintf("ev-%02d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	last5, err := ReadSecurityAuditEvents(ringDir, 5)
	if err != nil || len(last5) != 5 || last5[0].Message != "ev-10" || last5[4].Message != "ev-14" {
		t.Fatalf("ReadSecurityAuditEvents(limit=5) mismatch: %+v (%v)", last5, err)
	}

	// 2. diffObservationTransitionEvents aggregates 40 transitions into at most 1 event.
	nextRoutes := make([]RouteObservationSummary, 0, 40)
	for i := range 40 {
		nextRoutes = append(nextRoutes, RouteObservationSummary{
			Key: SemanticRouteKey{
				EntryNodeID: "node-noisy", EntryProtocol: ProtoVLESS, ExitKind: "static",
				ExitKey: fmt.Sprintf("up-%02d", i), ExitProtocol: ProtoVLESS,
			},
			TargetVersion: "v1", LastSource: SampleSourceProbe, LastResult: "fail",
			LastCheckedAt: now, LastFailureAt: now, ConsecutiveFailures: 2,
			LastStage: StageTargetAccess, LastReason: "timeout",
		})
	}
	aggEvs := diffObservationTransitionEvents("TW01", RouteObservationReport{}, false, RouteObservationReport{
		NodeID: "node-noisy", Routes: nextRoutes,
	}, now)
	if len(aggEvs) != 1 {
		t.Fatalf("expected 40 route transitions aggregated into 1 event, got %d", len(aggEvs))
	}

	// 3. Per-node 60s throttle in ControlPlaneServer prevents events.jsonl flooding.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cpDir := t.TempDir()
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	if err := InitRevokedStore(filepath.Join(cpDir, "revoked.json")); err != nil {
		t.Fatal(err)
	}
	setupControlKeys(t, cpDir, ca)
	keys, err := LoadControlKeys(cpDir)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, keyPEM, nodeID, _ := GenerateNodeKeyPair()
	certPEM, _, _ := IssueNodeCertificate(ca, pub, nodeID, "TW01", RoleEntry, CertValidity)
	curNow := now
	cpSrv, err := NewControlPlaneServer(cpDir, &RootIssuer{MeshDir: cpDir})
	if err != nil {
		t.Fatal(err)
	}
	cpSrv.Now = func() time.Time { return curNow }
	if err := cpSrv.InitState(ClusterState{
		ClusterID: ca.ClusterID,
		Nodes: map[string]ClusterNodeRecord{
			"node-cp": {NodeID: "node-cp", NodeName: "HK01", Region: "HK", Role: RoleNone, IsControlPlane: true, LeaseState: LeaseReady, LastHeartbeat: curNow, Status: NodeStatus{Host: "203.0.113.10", Port: 54433}},
			nodeID:    {NodeID: nodeID, NodeName: "TW01", Region: "TW", Role: RoleEntry, LeaseState: LeaseReady, LastHeartbeat: curNow, Status: NodeStatus{Host: "203.0.113.21", Port: 54433}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	ln, err := ListenAndServeControlPlane(ctx, 0, keys.TLSCert, keys.TLSKey, ca.CertPEM, cpSrv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := NewMTLSClient(certPEM, keyPEM, ca.CertPEM, directLoopbackDial(ln.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	routeKey := SemanticRouteKey{EntryNodeID: nodeID, EntryProtocol: ProtoVLESS, ExitKind: "direct", ExitKey: DirectRoute, ExitProtocol: "direct"}
	for i := range 10 {
		curNow = now.Add(time.Duration(i*2) * time.Second) // All within 20s (<60s window!)
		res := "fail"
		fails := 2
		if i%2 == 1 {
			res = "pass"
			fails = 0
		}
		if _, err := client.Heartbeat(ctx, HeartbeatRequest{
			Status: NodeStatus{NodeID: nodeID, Host: "203.0.113.21", Port: 54433},
			RouteObservations: &RouteObservationReport{
				Version: 1, NodeID: nodeID, ProbeEnabled: true, GeneratedAt: curNow,
				Routes: []RouteObservationSummary{{
					Key: routeKey, TargetVersion: "v1", LastSource: SampleSourceProbe,
					LastResult: res, LastCheckedAt: curNow, ConsecutiveFailures: fails,
					LastStage: StageTargetAccess, LastReason: "timeout",
				}},
			},
		}); err != nil {
			t.Fatalf("heartbeat %d failed: %v", i, err)
		}
	}
	logged, err := cpSrv.Events.Query(EventFilter{NodeName: "TW01"})
	if err != nil {
		t.Fatal(err)
	}
	if len(logged) != 1 {
		t.Fatalf("AUD-08 REGRESSION: expected 1 throttled telemetry event within 60s window, got %d", len(logged))
	}
	// After 61s, a new transition is allowed again.
	curNow = now.Add(65 * time.Second)
	if _, err := client.Heartbeat(ctx, HeartbeatRequest{
		Status: NodeStatus{NodeID: nodeID, Host: "203.0.113.21", Port: 54433},
		RouteObservations: &RouteObservationReport{
			Version: 1, NodeID: nodeID, ProbeEnabled: true, GeneratedAt: curNow,
			Routes: []RouteObservationSummary{{
				Key: routeKey, TargetVersion: "v1", LastSource: SampleSourceProbe,
				LastResult: "fail", LastCheckedAt: curNow, ConsecutiveFailures: 2,
				LastStage: StageTargetAccess, LastReason: "timeout",
			}},
		},
	}); err != nil {
		t.Fatalf("post-window heartbeat failed: %v", err)
	}
	loggedAfter, _ := cpSrv.Events.Query(EventFilter{NodeName: "TW01"})
	if len(loggedAfter) != 2 {
		t.Fatalf("expected 2 telemetry events after 60s window elapsed, got %d", len(loggedAfter))
	}
	// Revoking TW01 must also append NodeRevoked to root-only security-audit.jsonl.
	if _, err := cpSrv.RevokeNode("TW01", "audit_test"); err != nil {
		t.Fatalf("RevokeNode: %v", err)
	}
	cpAudit, err := ReadSecurityAuditEvents(cpDir, 10)
	if err != nil || len(cpAudit) == 0 || cpAudit[len(cpAudit)-1].Type != "NodeRevoked" {
		t.Fatalf("RevokeNode did not record NodeRevoked in security-audit.jsonl: %+v (%v)", cpAudit, err)
	}

	// 4. Per-node cache isolation: a spamming node's report is trimmed to <=64 KiB and NEVER evicts honest nodes!
	cacheDir := t.TempDir()
	honestRec := ClusterNodeRecord{NodeID: "honest-1", NodeName: "HK01", Role: RoleEntry, LeaseState: LeaseReady}
	spamRec := ClusterNodeRecord{NodeID: "spam-1", NodeName: "TW01", Role: RoleEntry, LeaseState: LeaseReady}
	validIDs := map[string]bool{"honest-1": true, "spam-1": true}

	// Pre-populate cache near MaxRouteObserveCacheBytes with honest-1 and dummy honest peers.
	seedCache := RouteObservationCache{Version: 1, UpdatedAt: now, Nodes: map[string]RouteObservationReport{}}
	honestRep := RouteObservationReport{
		Version: 1, NodeID: "honest-1", ProbeEnabled: true, GeneratedAt: now.Add(-time.Hour),
		Routes: []RouteObservationSummary{{
			Key:           SemanticRouteKey{EntryNodeID: "honest-1", EntryProtocol: ProtoVLESS, ExitKind: "direct", ExitKey: DirectRoute, ExitProtocol: "direct"},
			TargetVersion: "v1", LastResult: "pass", LastCheckedAt: now,
		}},
	}
	seedCache.Nodes["honest-1"] = honestRep
	for p := range 36 {
		pid := fmt.Sprintf("peer-%02d", p)
		validIDs[pid] = true
		pRoutes := make([]RouteObservationSummary, 0, 100)
		for r := range 100 {
			pRoutes = append(pRoutes, RouteObservationSummary{
				Key:           SemanticRouteKey{EntryNodeID: pid, EntryProtocol: ProtoVLESS, ExitKind: "static", ExitKey: fmt.Sprintf("route-%03d-%s", r, strings.Repeat("a", 80)), ExitProtocol: ProtoVLESS},
				TargetVersion: strings.Repeat("v", 32), StaticRef: strings.Repeat("s", 64),
				LastResult: "pass", LastCheckedAt: now,
			})
		}
		seedCache.Nodes[pid] = capNodeObservationReport(RouteObservationReport{
			Version: 1, NodeID: pid, ProbeEnabled: true, GeneratedAt: now.Add(-time.Minute), Routes: pRoutes,
		}, MaxRouteObservationReportBytes)
	}
	if err := WriteFileAtomic(RouteObservationCachePath(cacheDir), MarshalPrettyJSON(seedCache), 0600); err != nil {
		t.Fatal(err)
	}

	// Now spam-1 sends a huge 128-route report pushing total cache over MaxRouteObserveCacheBytes.
	spamRoutes := make([]RouteObservationSummary, 0, 128)
	for r := range 128 {
		spamRoutes = append(spamRoutes, RouteObservationSummary{
			Key:           SemanticRouteKey{EntryNodeID: "spam-1", EntryProtocol: ProtoVLESS, ExitKind: "static", ExitKey: fmt.Sprintf("spam-%03d-%s", r, strings.Repeat("z", 100)), ExitProtocol: ProtoVLESS},
			TargetVersion: strings.Repeat("v", 32), StaticRef: strings.Repeat("r", 64),
			LastResult: "fail", LastCheckedAt: now, ConsecutiveFailures: 2, LastStage: StageTargetAccess, LastReason: "timeout",
		})
	}
	if _, err := MergeNodeObservationReport(cacheDir, spamRec, &RouteObservationReport{
		Version: 1, NodeID: "spam-1", ProbeEnabled: true, GeneratedAt: now, Routes: spamRoutes,
	}, validIDs, now); err != nil {
		t.Fatalf("MergeNodeObservationReport failed: %v", err)
	}
	loadedCache, err := LoadRouteObservationCache(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := loadedCache.Nodes[honestRec.NodeID]; !ok {
		t.Fatal("AUD-08 REGRESSION: spamming node evicted honest-1 from route observation cache")
	}
	if rep, ok := loadedCache.Nodes[spamRec.NodeID]; ok {
		if len(MarshalPrettyJSON(rep)) > MaxRouteObservationReportBytes {
			t.Fatalf("spam node report exceeded per-node 64 KiB cap: %d bytes", len(MarshalPrettyJSON(rep)))
		}
	}
}

func TestAuditV111AUD09LeaseRemovedNoResurrectionAndPostTombstoneWithdrawal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "ca.key.json"), MarshalPrettyJSON(ca), 0600); err != nil {
		t.Fatal(err)
	}
	if err := InitRevokedStore(filepath.Join(dir, "revoked.json")); err != nil {
		t.Fatal(err)
	}
	setupControlKeys(t, dir, ca)
	keys, err := LoadControlKeys(dir)
	if err != nil {
		t.Fatal(err)
	}

	pub, _, keyPEM, nodeID, _ := GenerateNodeKeyPair()
	certPEM, _, _ := IssueNodeCertificate(ca, pub, nodeID, "TW01", RoleExit, CertValidity)
	now := time.Now().UTC()

	cpSrv, err := NewControlPlaneServer(dir, &RootIssuer{MeshDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	cpSrv.Now = func() time.Time { return now }
	if err := cpSrv.InitState(ClusterState{
		ClusterID: ca.ClusterID,
		Nodes: map[string]ClusterNodeRecord{
			"node-cp": {NodeID: "node-cp", NodeName: "HK01", Region: "HK", Role: RoleEntry, IsControlPlane: true, LeaseState: LeaseReady, LastHeartbeat: now, Status: NodeStatus{Host: "203.0.113.10", Port: 54433}},
			nodeID:    {NodeID: nodeID, NodeName: "TW01", Region: "TW", Role: RoleExit, LeaseState: LeaseReady, LastHeartbeat: now, Status: NodeStatus{Host: "203.0.113.21", Port: 54433}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	ln, err := ListenAndServeControlPlane(ctx, 0, keys.TLSCert, keys.TLSKey, ca.CertPEM, cpSrv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := NewMTLSClient(certPEM, keyPEM, ca.CertPEM, directLoopbackDial(ln.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// 1. Node voluntarily leaves via draining -> LeaseRemoved.
	if _, err := client.Heartbeat(ctx, HeartbeatRequest{
		Draining: true,
		Status:   NodeStatus{NodeID: nodeID, Host: "203.0.113.21", Port: 54433, Draining: true},
	}); err != nil {
		t.Fatalf("draining heartbeat failed: %v", err)
	}
	if got := cpSrv.StateSnapshot().Nodes[nodeID].LeaseState; got != LeaseRemoved {
		t.Fatalf("expected LeaseRemoved after draining, got %s", got)
	}

	// 2. Non-draining heartbeat attempting self-resurrection MUST be rejected with 403!
	if _, err := client.Heartbeat(ctx, HeartbeatRequest{
		Status: NodeStatus{NodeID: nodeID, Host: "203.0.113.21", Port: 54433},
	}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("AUD-09 REGRESSION: LeaseRemoved node resurrected itself, err=%v", err)
	}
	if got := cpSrv.StateSnapshot().Nodes[nodeID].LeaseState; got != LeaseRemoved {
		t.Fatalf("LeaseState mutated after rejected resurrection: %s", got)
	}

	// 3. Post-tombstone static withdrawal (!ok in st.Nodes and absent from DeletedNodeIDs).
	wDir := t.TempDir()
	staticPub, err := StaticPublicKey(wDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := BindStaticKey(dir, "gone-node-id", "US01", staticPub); err != nil {
		t.Fatal(err)
	}
	if err := ImportStatic(dir, "us-v1", "socks5", "socks5://u:p@1.1.1.1:1080", []byte("cred-us")); err != nil {
		t.Fatal(err)
	}
	// Mark gone-node-id as having seen us-v1 so StaticCleanupStatus includes it.
	if err := updateVault(dir, func(v *staticVault) error {
		b := v.Members["gone-node-id"]
		b.Seen = []string{"us-v1"}
		b.Targets = []StaticTarget{{StaticDefinition: StaticDefinition{Name: "US", Protocol: "socks5", SecretRef: "us-v1"}, Grant: 1, VLESS: true}}
		v.Members["gone-node-id"] = b
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// ClusterState has neither gone-node-id in Nodes nor in DeletedNodeIDs (tombstone expired after 7d).
	if err := ReconcileStaticRetirement(dir, ClusterState{
		ClusterID: ca.ClusterID,
		Nodes:     map[string]ClusterNodeRecord{"node-cp": cpSrv.StateSnapshot().Nodes["node-cp"]},
	}, nil); err != nil {
		t.Fatalf("ReconcileStaticRetirement failed: %v", err)
	}
	rows, err := StaticCleanupStatus(dir)
	if err != nil {
		t.Fatal(err)
	}
	withdrawn := false
	for _, row := range rows {
		if row.NodeID == "gone-node-id" && row.Withdrawn {
			withdrawn = true
		}
	}
	if !withdrawn {
		t.Fatalf("AUD-09 REGRESSION: post-tombstone missing node was NOT withdrawn from static vault: %+v", rows)
	}
}

func TestAuditV111AUD13StaticVaultPlaintextDowngradeBlocked(t *testing.T) {
	dir := t.TempDir()
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	setupControlKeys(t, dir, ca)
	if err := ImportStatic(dir, "ref-v1", "socks5", "socks5://u:p@1.1.1.1:1080", []byte("secret-cred")); err != nil {
		t.Fatal(err)
	}
	plainVault, err := readVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Replace static-vault.json with plaintext while static-vault.key still exists on disk.
	if err := WriteFileAtomic(filepath.Join(dir, staticVaultFile), MarshalPrettyJSON(plainVault), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readVault(dir); err == nil || !strings.Contains(err.Error(), "拒绝降级") {
		t.Fatalf("AUD-13 REGRESSION: plaintext downgrade was not rejected when static-vault.key exists: %v", err)
	}
}

func TestAuditV111AUD14LockFilePermissionsAndOwnership(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only lock file permission/ownership test")
	}
	dir := t.TempDir()

	// 1. World-writable lock file must be rejected by both LockFile and TryLockFile.
	wwLock := filepath.Join(dir, "world-writable.lock")
	if err := os.WriteFile(wwLock, nil, 0666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wwLock, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := LockFile(wwLock, 0660); err == nil {
		t.Fatal("AUD-14 REGRESSION: LockFile accepted world-writable lock file")
	}
	if _, err := TryLockFile(wwLock, 0660); err == nil {
		t.Fatal("AUD-14 REGRESSION: TryLockFile accepted world-writable lock file")
	}

	// 2. Group/other-readable lock file when mode=0600 must be rejected.
	looseLock := filepath.Join(dir, "loose.lock")
	if err := os.WriteFile(looseLock, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(looseLock, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LockFile(looseLock, 0600); err == nil {
		t.Fatal("AUD-14 REGRESSION: LockFile(0600) accepted 0644 lock file")
	}
	if _, err := TryLockFile(looseLock, 0600); err == nil {
		t.Fatal("AUD-14 REGRESSION: TryLockFile(0600) accepted 0644 lock file")
	}

	// 3. Non-root owner rejected when running as root (euid == 0).
	if os.Geteuid() == 0 {
		nonRootLock := filepath.Join(dir, "nonroot.lock")
		if err := os.WriteFile(nonRootLock, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(nonRootLock, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		if _, err := LockFile(nonRootLock, 0600); err == nil {
			t.Fatal("AUD-14 REGRESSION: LockFile accepted non-root owned lock file while running as root")
		}
		if _, err := TryLockFile(nonRootLock, 0600); err == nil {
			t.Fatal("AUD-14 REGRESSION: TryLockFile accepted non-root owned lock file while running as root")
		}
	}

	// 4. Symlink lock file rejected.
	realFile := filepath.Join(dir, "real.lock")
	if err := os.WriteFile(realFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	symLock := filepath.Join(dir, "sym.lock")
	if err := os.Symlink(realFile, symLock); err != nil {
		t.Fatal(err)
	}
	if _, err := LockFile(symLock, 0600); err == nil {
		t.Fatal("LockFile accepted symlink")
	}

	// 5. Valid 0600 lock file works cleanly and TryLockFile returns ErrLockBusy while locked.
	okLock := filepath.Join(dir, "ok.lock")
	unlock, err := LockFile(okLock, 0600)
	if err != nil {
		t.Fatalf("LockFile on valid path failed: %v", err)
	}
	defer unlock()
	if _, err := TryLockFile(okLock, 0600); err != ErrLockBusy {
		t.Fatalf("expected ErrLockBusy while lock held, got %v", err)
	}
}
