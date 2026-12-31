package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xrayctl/internal/mesh"
)

func TestAuditFixAUD03ZeroRouteRevocationClearsRemoteAndAudits(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	subSrv := newMockSubStoreServer(t, "solo-relay")
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.10", "HK")
	cpRT.subClient = &mesh.SubStoreClient{AllowInsecureForTest: true, HTTPClient: subSrv.srv.Client()}
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry", "--json"); err != nil {
		t.Fatal(err)
	}

	cpID, err := mesh.LoadAgentIdentity(cpRT.meshDir())
	if err != nil {
		t.Fatal(err)
	}
	cpSrv, err := mesh.NewControlPlaneServer(cpRT.meshDir(), &mesh.RootIssuer{MeshDir: cpRT.meshDir()})
	if err != nil {
		t.Fatal(err)
	}
	cpKeys, err := mesh.LoadControlKeys(cpRT.meshDir())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := mesh.ListenAndServeControlPlane(ctx, 0, cpKeys.TLSCert, cpKeys.TLSKey, cpID.CACertPEM, cpSrv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialCP := func(ep mesh.ControlPlaneEndpoint) (mesh.DialFunc, func(), error) {
		d := &net.Dialer{Timeout: 5 * time.Second}
		return func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, ln.Addr().String())
		}, func() {}, nil
	}

	credsFile := filepath.Join(t.TempDir(), "substore.secret.yaml")
	credsYAML := "apiVersion: xrayctl/v1\nkind: SubStoreCredentials\nbackends:\n  default:\n    backendUrl: " + subSrv.srv.URL + "\n"
	if err := os.WriteFile(credsFile, []byte(credsYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runMeshCapture(t, cpRT, "", "sub", "set", "--file", credsFile, "--json"); err != nil {
		t.Fatal(err)
	}

	tokOut, err := runMeshCapture(t, cpRT, "", "token", "create", "--role", "exit", "--uses", "1", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var tokResp struct {
		JoinToken string `json:"join_token"`
	}
	if err := json.Unmarshal([]byte(tokOut), &tokResp); err != nil || tokResp.JoinToken == "" {
		t.Fatalf("missing join_token: %s", tokOut)
	}
	twRT, _, _ := newMockMeshRuntime(t, "203.0.113.21", "TW")
	twRT.dialOverride = dialCP
	if _, err := runMeshCapture(t, twRT, tokResp.JoinToken+"\n", "join", "--token-stdin", "--role", "exit", "--json"); err != nil {
		t.Fatal(err)
	}
	twAgent, err := mesh.NewNodeAgent(twRT.meshDir(), func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, ln.Addr().String())
	})
	if err != nil {
		t.Fatal(err)
	}
	defer twAgent.Close()
	if _, err := twRT.dep.reconcileMeshNode(twRT.statePath, true, true, twRT.subClient); err != nil {
		t.Fatal(err)
	}
	if _, _, err := twAgent.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if err := cpSrv.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}

	specYAML := `
apiVersion: xrayctl/v1
kind: ClusterSpec
substore:
  emptyGuard: true
subscriptions:
  - name: solo-relay
    format: uri
    routes:
      - kind: relay
        entry:
          nodes: [HK01]
          protocol: vless
        exit:
          nodes: [TW01]
          protocol: vless
`
	specFile := filepath.Join(t.TempDir(), "cluster.yaml")
	if err := os.WriteFile(specFile, []byte(specYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runMeshCapture(t, cpRT, "", "apply", "--file", specFile, "--json"); err != nil {
		t.Fatal(err)
	}
	if subSrv.patches("solo-relay") != 1 || !strings.Contains(subSrv.content("solo-relay"), "TW01") {
		t.Fatalf("expected 1 initial push with TW01, patches=%d content=%q", subSrv.patches("solo-relay"), subSrv.content("solo-relay"))
	}
	initialContent := subSrv.content("solo-relay")

	// 1. Accidental drop to 0 routes (TW01 goes offline, NOT revoked) -> emptyGuard MUST block wipe!
	if err := cpSrv.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	st := cpSrv.StateSnapshot()
	for id, rec := range st.Nodes {
		if rec.NodeName == "TW01" {
			rec.LastHeartbeat = now.Add(-2 * time.Hour)
			st.Nodes[id] = rec
		}
	}
	if err := mesh.WriteFileAtomic(stateFile(cpRT.meshDir()), asJSON(st), 0600); err != nil {
		t.Fatal(err)
	}
	if err := cpSrv.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}
	cpSrv.TickLeases(now)

	syncRes, err := cpRT.dep.reconcileMeshNode(cpRT.statePath, true, true, cpRT.subClient)
	if err != nil {
		t.Fatal(err)
	}
	if len(syncRes.SubStoreErrors) == 0 {
		t.Fatalf("expected emptyGuard error on accidental 0-route drop, got %+v", syncRes)
	}
	if subSrv.patches("solo-relay") != 1 || subSrv.content("solo-relay") != initialContent {
		t.Fatalf("accidental 0-route drop must preserve remote Sub-Store content! patches=%d content=%q", subSrv.patches("solo-relay"), subSrv.content("solo-relay"))
	}
	metaMap, err := mesh.LoadSubPushMetaMap(cpRT.meshDir())
	if err != nil || !metaMap["solo-relay"].EmptyGuarded {
		t.Fatalf("expected EmptyGuarded=true after accidental 0-route drop, got %+v err=%v", metaMap["solo-relay"], err)
	}

	// 2. Admin `--force` on 0 routes -> bypasses emptyGuard and clears remote!
	if _, err := runMeshCapture(t, cpRT, "", "sub", "sync", "--subscription", "solo-relay", "--apply", "--force", "--json"); err != nil {
		t.Fatalf("forced empty sync failed: %v", err)
	}
	if subSrv.patches("solo-relay") != 2 || strings.TrimSpace(subSrv.content("solo-relay")) != "" {
		t.Fatalf("expected --force to clear remote Sub-Store, patches=%d content=%q", subSrv.patches("solo-relay"), subSrv.content("solo-relay"))
	}
	auditEvs, err := mesh.ReadSecurityAuditEvents(cpRT.meshDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !hasAuditEventType(auditEvs, "SubStoreGuardForced") {
		t.Fatalf("expected SubStoreGuardForced in security-audit.jsonl, got %+v", auditEvs)
	}
	checkEmptySync := func(decision mesh.SubGuardDecision, patches int) {
		t.Helper()
		next, err := cpRT.dep.reconcileMeshNode(cpRT.statePath, true, true, cpRT.subClient)
		if err != nil || len(next.SubStoreErrors) != 0 {
			t.Fatalf("subsequent sync after %s: err=%v subErrs=%v", decision, err, next.SubStoreErrors)
		}
		if got := subSrv.patches("solo-relay"); got != patches {
			t.Fatalf("redundant PATCH after %s: got %d, want %d", decision, got, patches)
		}
		summary, err := cpRT.loadRolloutSummary()
		if err != nil || len(summary.Subscriptions) != 1 {
			t.Fatalf("rollout after %s: err=%v subscriptions=%d", decision, err, len(summary.Subscriptions))
		}
		sub := summary.Subscriptions[0]
		if !sub.Synced || sub.PublishState != mesh.SubStateVerified || sub.Published != 0 || sub.GuardDecision != decision {
			t.Fatalf("lost verified empty push after %s: state=%s synced=%t published=%d guard=%s", decision, sub.PublishState, sub.Synced, sub.Published, sub.GuardDecision)
		}
	}
	checkEmptySync(mesh.GuardDecisionBypassForce, 2)

	// 3. Bring TW01 back -> sync restores 1 route on remote, then KICK TW01 ->
	//    0 routes remain due to REVOCATION -> MUST bypass emptyGuard & immediately clear remote!
	if _, _, err := twAgent.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := cpRT.dep.reconcileMeshNode(cpRT.statePath, true, true, cpRT.subClient); err != nil {
		t.Fatal(err)
	}
	if subSrv.patches("solo-relay") != 3 || !strings.Contains(subSrv.content("solo-relay"), "TW01") {
		t.Fatalf("expected TW01 restored on remote before kick, patches=%d content=%q", subSrv.patches("solo-relay"), subSrv.content("solo-relay"))
	}

	if _, err := runMeshCapture(t, cpRT, "", "node", "kick", "TW01", "--apply", "--json"); err != nil {
		t.Fatalf("mesh node kick TW01 failed: %v", err)
	}
	if subSrv.patches("solo-relay") != 4 {
		t.Fatalf("AUD-03 VIOLATION: expected immediate PATCH clearing revoked last route, patches=%d", subSrv.patches("solo-relay"))
	}
	if strings.TrimSpace(subSrv.content("solo-relay")) != "" {
		t.Fatalf("AUD-03 VIOLATION: revoked TW01 route STILL present on remote Sub-Store:\n%s", subSrv.content("solo-relay"))
	}

	// Verify high-visibility audit events in BOTH events.jsonl and root security-audit.jsonl.
	evOut, err := runMeshCapture(t, cpRT, "", "events", "--json")
	if err != nil || !strings.Contains(evOut, "SubStoreEmptyGuardBypassedForRevocation") {
		t.Fatalf("expected SubStoreEmptyGuardBypassedForRevocation in events.jsonl: err=%v\n%s", err, evOut)
	}
	auditEvs, err = mesh.ReadSecurityAuditEvents(cpRT.meshDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !hasAuditEventType(auditEvs, "SubStoreEmptyGuardBypassedForRevocation") {
		t.Fatalf("expected SubStoreEmptyGuardBypassedForRevocation in security-audit.jsonl, got %+v", auditEvs)
	}
	if !hasAuditEventType(auditEvs, "NodeKicked") {
		t.Fatalf("expected NodeKicked in security-audit.jsonl, got %+v", auditEvs)
	}

	checkEmptySync(mesh.GuardDecisionBypassRevocation, 4)
}

func TestAuditFixAUD07PeerResolvedIPSelfLoopBlocked(t *testing.T) {
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.10", "HK")
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry", "--json"); err != nil {
		t.Fatal(err)
	}

	// Stub DNS resolution so "peer-self-loop.example.com" resolves to HK01's own public IP 203.0.113.10!
	origLookup := lookupUpstreamNetIP
	lookupUpstreamNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if host == "peer-self-loop.example.com" {
			return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
		}
		return origLookup(ctx, network, host)
	}
	t.Cleanup(func() { lookupUpstreamNetIP = origLookup })

	meshDir := cpRT.meshDir()
	trust, err := mesh.LoadRootTrust(meshDir)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := mesh.LoadAgentSpecStrict(meshDir)
	if err != nil {
		t.Fatal(err)
	}
	// Inject a signed NodeSpec containing a peer upstream whose domain resolves to HK01's own IP.
	spec.DesiredGen++
	spec.Upstreams = []mesh.DesiredUpstream{{
		Name:     "EV01-vless",
		PeerID:   "peer-self-loop-id",
		PeerName: "EV01",
		PeerRole: mesh.RoleExit,
		PeerGen:  1,
		Protocol: mesh.ProtoVLESS,
		Endpoint: mesh.ExitEndpoint{
			Protocol:  mesh.ProtoVLESS,
			Host:      "peer-self-loop.example.com",
			Port:      54433,
			SNI:       "example.com",
			UUID:      "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
			PublicKey: "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEFG",
			ShortID:   "01020304",
		},
	}}
	spec.DesiredHash = spec.ComputeHash()
	keys, err := mesh.LoadControlKeys(meshDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := mesh.SignNodeSpec(&spec, keys.SpecCert, keys.SpecKey); err != nil {
		t.Fatal(err)
	}
	if err := mesh.SaveAgentSpec(meshDir, spec); err != nil {
		t.Fatal(err)
	}
	_ = trust

	syncRes, err := cpRT.dep.reconcileMeshNode(cpRT.statePath, true, true, cpRT.subClient)
	if err != nil {
		t.Fatal(err)
	}
	foundIsolated := false
	for _, iso := range syncRes.IsolatedPeers {
		if strings.Contains(iso, "EV01") {
			foundIsolated = true
			break
		}
	}
	if !foundIsolated {
		t.Fatalf("AUD-07 VIOLATION: peer resolving to self IP 203.0.113.10 was NOT isolated! syncRes=%+v", syncRes)
	}
	deployed, err := readNode(filepath.Dir(cpRT.statePath), syncRes.ActiveRevision)
	if err != nil {
		t.Fatalf("read deployed node: %v", err)
	}
	for _, up := range deployed.Upstreams {
		if strings.Contains(up.Name, "EV01") || up.PeerID == "peer-self-loop-id" {
			t.Fatalf("AUD-07 VIOLATION: self-looping peer EV01 was admitted into deployed Upstreams: %+v", deployed.Upstreams)
		}
	}
	evOut, err := runMeshCapture(t, cpRT, "", "events", "--json")
	if err != nil || !strings.Contains(evOut, "self_loop_upstream") {
		t.Fatalf("expected self_loop_upstream event, got err=%v\n%s", err, evOut)
	}
}

func TestAuditFixAUD08CredentialRotationBypassesHoldAndRevokeAudited(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	subSrv := newMockSubStoreServer(t, "cred-rot")
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.70", "HK")
	cpRT.subClient = &mesh.SubStoreClient{AllowInsecureForTest: true, HTTPClient: subSrv.srv.Client()}
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry", "--json"); err != nil {
		t.Fatal(err)
	}

	credsFile := filepath.Join(t.TempDir(), "substore.secret.yaml")
	credsYAML := "apiVersion: xrayctl/v1\nkind: SubStoreCredentials\nbackends:\n  default:\n    backendUrl: " + subSrv.srv.URL + "\n"
	if err := os.WriteFile(credsFile, []byte(credsYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runMeshCapture(t, cpRT, "", "sub", "set", "--file", credsFile, "--json"); err != nil {
		t.Fatal(err)
	}

	// Apply spec with 2 routes (vless + hy2) and minRoutes=2 hold guard using exclude_unhealthy.
	specYAML := `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: cred-rot
    format: uri
    publishGuard:
      minRoutes: 2
      action: hold
      countMode: exclude_unhealthy
    routes:
      - kind: direct
        entry:
          nodes: [HK01]
          protocols: [vless, hy2]
`
	specFile := filepath.Join(t.TempDir(), "cluster.yaml")
	if err := os.WriteFile(specFile, []byte(specYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runMeshCapture(t, cpRT, "", "apply", "--file", specFile, "--json"); err != nil {
		t.Fatal(err)
	}
	if subSrv.patches("cred-rot") != 1 {
		t.Fatalf("expected 1 initial push, got %d", subSrv.patches("cred-rot"))
	}
	metaMap, err := mesh.LoadSubPushMetaMap(cpRT.meshDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(metaMap["cred-rot"].LastPushedRoutes) != 2 || metaMap["cred-rot"].LastPushedRoutes[0].CredHash == "" {
		t.Fatalf("expected CredHash persisted in meta.LastPushedRoutes, got %+v", metaMap["cred-rot"].LastPushedRoutes)
	}

	// Mark Hy2 unhealthy so evaluated count drops to 1 (< minRoutes 2 -> would normally HOLD!).
	cpRT.dep.prepareVerify = func(_ context.Context, _, _ string) (routeVerifier, error) {
		return func(ctx context.Context, entry node) error {
			if entry.remote != nil {
				return context.DeadlineExceeded
			}
			return nil
		}, nil
	}
	_, _ = cpRT.dep.inspectCurrent(cpRT.statePath, false)
	_, _ = cpRT.dep.inspectCurrent(cpRT.statePath, false)

	// Rotate entry VLESS UUID on HK01 -> CredHash changes -> MUST bypass Hold and push new UUID!
	cpRT.dep.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	sel, err := load(cpRT.statePath)
	if err != nil {
		t.Fatal(err)
	}
	beforeNode, err := readNode(filepath.Dir(cpRT.statePath), sel.Revision)
	if err != nil {
		t.Fatal(err)
	}
	// Mark Hy2 unhealthy again after rotating UUID by mutating HK01's published VLESS UUID directly in cluster state
	// to test the guard evaluation & publish path under an active unhealthy hold condition.
	newUUID := "99999999-aaaa-4bbb-8ccc-dddddddddddd"
	if newUUID == beforeNode.UUID {
		newUUID = "88888888-aaaa-4bbb-8ccc-dddddddddddd"
	}
	cpSrv, err := mesh.NewControlPlaneServer(cpRT.meshDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	st := cpSrv.StateSnapshot()
	cpID, err := mesh.LoadAgentIdentity(cpRT.meshDir())
	if err != nil {
		t.Fatal(err)
	}
	rec := st.Nodes[cpID.NodeID]
	for i := range rec.Status.PublishedRoutes {
		if rec.Status.PublishedRoutes[i].EntryProtocol == mesh.ProtoVLESS {
			rec.Status.PublishedRoutes[i].UUID = newUUID
		}
	}
	st.Nodes[cpID.NodeID] = rec
	if err := mesh.WriteFileAtomic(stateFile(cpRT.meshDir()), asJSON(st), 0600); err != nil {
		t.Fatal(err)
	}

	pushed, held, subErrs := publishControlPlaneSubscriptionsDetailed(cpRT.meshDir(), "", nil, cpRT.subClient, false, "")
	if len(subErrs) > 0 || len(held) > 0 || len(pushed) != 1 {
		t.Fatalf("AUD-08 VIOLATION: entry credential rotation should bypass Hold! pushed=%v held=%v errs=%v", pushed, held, subErrs)
	}
	if !strings.Contains(subSrv.content("cred-rot"), newUUID) {
		t.Fatalf("rotated UUID %s not pushed to remote Sub-Store:\n%s", newUUID, subSrv.content("cred-rot"))
	}
	auditEvs, err := mesh.ReadSecurityAuditEvents(cpRT.meshDir(), 0)
	if err != nil || !hasAuditEventType(auditEvs, "SubStoreGuardBypassedForRevocation") {
		t.Fatalf("expected SubStoreGuardBypassedForRevocation in security-audit.jsonl: err=%v evs=%+v", err, auditEvs)
	}

	// Also test `mesh revoke --node` logs NodeRevoked to root security-audit.jsonl.
	cpKeys, err := mesh.LoadControlKeys(cpRT.meshDir())
	if err != nil {
		t.Fatal(err)
	}
	cpSrv2, err := mesh.NewControlPlaneServer(cpRT.meshDir(), &mesh.RootIssuer{MeshDir: cpRT.meshDir()})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := mesh.ListenAndServeControlPlane(ctx, 0, cpKeys.TLSCert, cpKeys.TLSKey, cpID.CACertPEM, cpSrv2)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tokOut, err := runMeshCapture(t, cpRT, "", "token", "create", "--role", "exit", "--uses", "1", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var tok struct {
		JoinToken string `json:"join_token"`
	}
	_ = json.Unmarshal([]byte(tokOut), &tok)
	wRT, _, _ := newMockMeshRuntime(t, "203.0.113.71", "JP")
	wRT.dialOverride = func(ep mesh.ControlPlaneEndpoint) (mesh.DialFunc, func(), error) {
		return func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, ln.Addr().String())
		}, func() {}, nil
	}
	if _, err := runMeshCapture(t, wRT, tok.JoinToken+"\n", "join", "--token-stdin", "--role", "exit", "--json"); err != nil {
		t.Fatal(err)
	}
	if _, err := runMeshCapture(t, cpRT, "", "revoke", "--node", "JP01", "--apply", "--json"); err != nil {
		t.Fatalf("mesh revoke JP01 failed: %v", err)
	}
	auditEvs, err = mesh.ReadSecurityAuditEvents(cpRT.meshDir(), 0)
	if err != nil || !hasAuditEventType(auditEvs, "NodeRevoked") {
		t.Fatalf("expected NodeRevoked in security-audit.jsonl: err=%v evs=%+v", err, auditEvs)
	}
}

func TestAuditFixAUD09ClusterListAndExportWithoutClusterYAML(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Initialize a pure control plane (RoleNone) and join two entry workers (HK01, EV01),
	// without ever applying cluster.yaml, to test the no-spec list/export paths cleanly.
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.80", "CN")
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "none", "--json"); err != nil {
		t.Fatal(err)
	}
	meshDir := cpRT.meshDir()
	cpID, err := mesh.LoadAgentIdentity(meshDir)
	if err != nil {
		t.Fatal(err)
	}
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, &mesh.RootIssuer{MeshDir: meshDir})
	if err != nil {
		t.Fatal(err)
	}
	cpKeys, err := mesh.LoadControlKeys(meshDir)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := mesh.ListenAndServeControlPlane(ctx, 0, cpKeys.TLSCert, cpKeys.TLSKey, cpID.CACertPEM, cpSrv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialCP := func(ep mesh.ControlPlaneEndpoint) (mesh.DialFunc, func(), error) {
		return func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, ln.Addr().String())
		}, func() {}, nil
	}

	tokOut, err := runMeshCapture(t, cpRT, "", "token", "create", "--role", "entry", "--uses", "2", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var tok struct {
		JoinToken string `json:"join_token"`
	}
	if err := json.Unmarshal([]byte(tokOut), &tok); err != nil || tok.JoinToken == "" {
		t.Fatalf("missing join token: %s", tokOut)
	}
	hkRT, _, _ := newMockMeshRuntime(t, "203.0.113.81", "HK")
	hkRT.dialOverride = dialCP
	if _, err := runMeshCapture(t, hkRT, tok.JoinToken+"\n", "join", "--token-stdin", "--role", "entry", "--json"); err != nil {
		t.Fatal(err)
	}
	evRT, _, _ := newMockMeshRuntime(t, "203.0.113.82", "EV")
	evRT.dialOverride = dialCP
	if _, err := runMeshCapture(t, evRT, tok.JoinToken+"\n", "join", "--token-stdin", "--role", "entry", "--json"); err != nil {
		t.Fatal(err)
	}
	hkID, err := mesh.LoadAgentIdentity(hkRT.meshDir())
	if err != nil {
		t.Fatal(err)
	}
	evID, err := mesh.LoadAgentIdentity(evRT.meshDir())
	if err != nil {
		t.Fatal(err)
	}

	// Ensure NO cluster.yaml exists (testing the unfiltered no-spec fallback branch).
	_ = os.Remove(filepath.Join(meshDir, "cluster.yaml"))

	// Revoke EV01 in revoked.json while leaving EV01 lingering in st.Nodes with LeaseReady.
	if err := mesh.UpdateRevokedStore(filepath.Join(meshDir, "revoked.json"), func(s *mesh.RevokedStore) error {
		s.Revoke(evID.NodeID, "EV01", "compromised", time.Now().UTC())
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := cpSrv.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}
	st := cpSrv.StateSnapshot()

	legitRoute := mesh.PublishedRoute{
		EntryNodeID: hkID.NodeID, EntryNodeName: "HK01", EntryRole: mesh.RoleEntry, EntryProtocol: mesh.ProtoVLESS,
		ExitKind: "direct", ExitKey: mesh.DirectRoute, ExitProtocol: "direct", UpstreamName: mesh.DirectRoute,
		DisplayName: "LEGIT-HK01-DIRECT", Host: "203.0.113.81", Port: 54433, SNI: "example.com",
		UUID: "11111111-1111-4111-8111-111111111111", PublicKey: "pubLegit", ShortID: "01020304",
	}
	spoofedEntryRoute := mesh.PublishedRoute{
		EntryNodeID: "some-other-node-id", EntryNodeName: "SPOOFED", EntryRole: mesh.RoleEntry, EntryProtocol: mesh.ProtoVLESS,
		ExitKind: "direct", ExitKey: mesh.DirectRoute, ExitProtocol: "direct", UpstreamName: mesh.DirectRoute,
		DisplayName: "SPOOFED-ENTRY-ID", Host: "198.51.100.1", Port: 443, SNI: "evil.com",
		UUID: "22222222-2222-4222-8222-222222222222", PublicKey: "pubEvil", ShortID: "01020304",
	}
	revokedExitRoute := mesh.PublishedRoute{
		EntryNodeID: hkID.NodeID, EntryNodeName: "HK01", EntryRole: mesh.RoleEntry, EntryProtocol: mesh.ProtoVLESS,
		ExitKind: "mesh", ExitKey: evID.NodeID, ExitNodeName: "EV01", ExitProtocol: mesh.ProtoVLESS, UpstreamName: "EV01",
		DisplayName: "ROUTE-TO-REVOKED-EXIT", Host: "203.0.113.81", Port: 54433, SNI: "example.com",
		UUID: "33333333-3333-4333-8333-333333333333", PublicKey: "pubLegit", ShortID: "01020304",
	}
	recHK := st.Nodes[hkID.NodeID]
	recHK.LeaseState = mesh.LeaseReady
	recHK.Status.PublishedRoutes = []mesh.PublishedRoute{legitRoute, spoofedEntryRoute, revokedExitRoute}
	st.Nodes[hkID.NodeID] = recHK

	recEV := st.Nodes[evID.NodeID]
	recEV.LeaseState = mesh.LeaseReady
	recEV.Status.PublishedRoutes = []mesh.PublishedRoute{{
		EntryNodeID: evID.NodeID, EntryNodeName: "EV01", EntryRole: mesh.RoleEntry, EntryProtocol: mesh.ProtoVLESS,
		ExitKind: "direct", ExitKey: mesh.DirectRoute, ExitProtocol: "direct",
		DisplayName: "REVOKED-NODE-ROUTE", Host: "203.0.113.82", Port: 443, SNI: "evil.com",
		UUID: "44444444-4444-4444-8444-444444444444", PublicKey: "pubRev", ShortID: "01020304",
	}}
	st.Nodes[evID.NodeID] = recEV

	// Pure control plane (RoleNone) with a bogus published route MUST be excluded.
	recCP := st.Nodes[cpID.NodeID]
	recCP.LeaseState = mesh.LeaseReady
	recCP.Status.PublishedRoutes = []mesh.PublishedRoute{{
		EntryNodeID: cpID.NodeID, EntryNodeName: "CN01", EntryRole: mesh.RoleNone, EntryProtocol: mesh.ProtoVLESS,
		ExitKind: "direct", ExitKey: mesh.DirectRoute, ExitProtocol: "direct",
		DisplayName: "ROLENONE-NODE-ROUTE", Host: "203.0.113.80", Port: 443, SNI: "none.com",
		UUID: "55555555-5555-4555-8555-555555555555", PublicKey: "pubNone", ShortID: "01020304",
	}}
	st.Nodes[cpID.NodeID] = recCP

	if err := mesh.WriteFileAtomic(stateFile(meshDir), asJSON(st), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. showClusterList MUST show ONLY LEGIT-HK01-DIRECT!
	var listBuf bytes.Buffer
	if err := showClusterList(cpRT.statePath, "", "", "", true, &listBuf); err != nil {
		t.Fatalf("showClusterList failed: %v", err)
	}
	listOut := listBuf.String()
	if !strings.Contains(listOut, "LEGIT-HK01-DIRECT") {
		t.Fatalf("showClusterList missing legit route:\n%s", listOut)
	}
	for _, forbidden := range []string{"SPOOFED-ENTRY-ID", "REVOKED-NODE-ROUTE", "ROLENONE-NODE-ROUTE", "ROUTE-TO-REVOKED-EXIT"} {
		if strings.Contains(listOut, forbidden) {
			t.Fatalf("AUD-09 VIOLATION: showClusterList leaked forbidden route %q:\n%s", forbidden, listOut)
		}
	}

	// 2. exportCluster MUST export ONLY LEGIT-HK01-DIRECT!
	var expBuf bytes.Buffer
	if err := exportCluster(cpRT.statePath, "", "uri", "", "", &expBuf); err != nil {
		t.Fatalf("exportCluster failed: %v", err)
	}
	expOut := expBuf.String()
	if !strings.Contains(expOut, "LEGIT-HK01-DIRECT") {
		t.Fatalf("exportCluster missing legit route:\n%s", expOut)
	}
	for _, forbidden := range []string{"SPOOFED-ENTRY-ID", "REVOKED-NODE-ROUTE", "ROLENONE-NODE-ROUTE", "ROUTE-TO-REVOKED-EXIT"} {
		if strings.Contains(expOut, forbidden) {
			t.Fatalf("AUD-09 VIOLATION: exportCluster leaked forbidden route %q:\n%s", forbidden, expOut)
		}
	}

	// 3. Corrupt revoked.json -> BOTH showClusterList and exportCluster MUST fail closed!
	if err := os.WriteFile(filepath.Join(meshDir, "revoked.json"), []byte("{corrupt"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := showClusterList(cpRT.statePath, "", "", "", true, &bytes.Buffer{}); err == nil {
		t.Fatal("AUD-09 VIOLATION: showClusterList must fail closed when revoked.json is corrupted")
	}
	if err := exportCluster(cpRT.statePath, "", "uri", "", "", &bytes.Buffer{}); err == nil {
		t.Fatal("AUD-09 VIOLATION: exportCluster must fail closed when revoked.json is corrupted")
	}
}

func TestAuditFixAUD13SafeSyncMetaFailClosedGuardsAndRootIdentity(t *testing.T) {
	// 1. loadMeshSyncMeta rejects symlink and oversize files.
	tmp := t.TempDir()
	target := filepath.Join(tmp, "real_meta.json")
	validPayload := `{"auto_revisions":["rev-secret"]}`
	if err := os.WriteFile(target, []byte(validPayload), 0600); err != nil {
		t.Fatal(err)
	}
	symDir := t.TempDir()
	if err := os.Symlink(target, filepath.Join(symDir, "sync_meta.json")); err != nil {
		t.Fatal(err)
	}
	gotSym := loadMeshSyncMeta(symDir)
	if len(gotSym.AutoRevisions) != 0 {
		t.Fatalf("AUD-13 VIOLATION: loadMeshSyncMeta followed symlink and loaded %+v", gotSym)
	}

	bigDir := t.TempDir()
	oversize := make([]byte, mesh.MaxMeshStateFileSize+1024)
	for i := range oversize {
		oversize[i] = ' '
	}
	copy(oversize, []byte(validPayload))
	if err := os.WriteFile(filepath.Join(bigDir, "sync_meta.json"), oversize, 0600); err != nil {
		t.Fatal(err)
	}
	gotBig := loadMeshSyncMeta(bigDir)
	if len(gotBig.AutoRevisions) != 0 {
		t.Fatalf("AUD-13 VIOLATION: loadMeshSyncMeta read oversized file: %+v", gotBig)
	}

	// 2. evaluateClusterSubGuardsWithErr & publishControlPlaneSubscriptionsDetailed fail closed
	//    on corrupted revoked.json or corrupted static-vault.json.
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.90", "HK")
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry", "--json"); err != nil {
		t.Fatal(err)
	}
	specYAML := `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: s1
    format: uri
    routes:
      - kind: direct
        entry:
          nodes: [HK01]
          protocol: vless
`
	specFile := filepath.Join(t.TempDir(), "cluster.yaml")
	if err := os.WriteFile(specFile, []byte(specYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runMeshCapture(t, cpRT, "", "apply", "--file", specFile, "--json"); err != nil {
		t.Fatal(err)
	}
	spec, err := mesh.LoadClusterSpecFile(filepath.Join(cpRT.meshDir(), "cluster.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cpSrv, err := mesh.NewControlPlaneServer(cpRT.meshDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	st := cpSrv.StateSnapshot()
	recs := mesh.ManagedRecords(st, nil)
	comp, err := mesh.CompileState(spec, st, nil, st.SpecGen)
	if err != nil {
		t.Fatal(err)
	}

	// A post-commit guard must report a failed re-read even with a valid prior snapshot.
	for _, path := range []string{"cluster.yaml", "root_trust.json", "agent/cluster_state.json", "revoked.json"} {
		file := filepath.Join(cpRT.meshDir(), path)
		if err := os.Rename(file, file+".saved"); err != nil {
			t.Fatal(err)
		}
		summary, readErr := buildClusterRolloutSummary(cpRT.meshDir(), comp, recs)
		if err := os.Rename(file+".saved", file); err != nil {
			t.Fatal(err)
		}
		if readErr == nil || summary.Converged || len(summary.Nodes) != len(recs) || len(summary.Subscriptions) != 1 {
			t.Fatalf("missing %s: expected a partial, non-converged rollout with error, got %v", path, readErr)
		}
		if sub := summary.Subscriptions[0]; sub.Synced || sub.PublishState != mesh.SubStateFailed || sub.LastError == "" {
			t.Fatalf("missing %s: guard failure not reflected in subscription status", path)
		}
	}

	// Corrupt static-vault.json (without key / corrupt json) -> fail closed!
	vaultPath := filepath.Join(cpRT.meshDir(), "static-vault.json")
	if err := os.WriteFile(vaultPath, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	guards, _, _, gErr := evaluateClusterSubGuardsWithErr(cpRT.meshDir(), spec, st, recs, nil, comp, nil, nil, nil, false, time.Now().UTC())
	if gErr == nil {
		t.Fatal("AUD-13 VIOLATION: evaluateClusterSubGuardsWithErr swallowed corrupted static-vault.json error")
	}
	if guards["s1"].Decision != mesh.GuardDecisionHold || guards["s1"].Reason != "security_state_unreadable" {
		t.Fatalf("expected fail-closed Hold guard on unreadable security state, got %+v", guards["s1"])
	}
	_, _, subErrs := publishControlPlaneSubscriptionsDetailed(cpRT.meshDir(), "", nil, cpRT.subClient, false, "")
	if subErrs["_static_cleanup"] == "" {
		t.Fatalf("AUD-13 VIOLATION: publishControlPlaneSubscriptionsDetailed swallowed static-vault error: %v", subErrs)
	}
	_ = os.Remove(vaultPath)

	// Corrupt revoked.json -> fail closed!
	revPath := filepath.Join(cpRT.meshDir(), "revoked.json")
	origRev, _ := os.ReadFile(revPath)
	if err := os.WriteFile(revPath, []byte("{corrupt"), 0640); err != nil {
		t.Fatal(err)
	}
	if _, _, _, rErr := evaluateClusterSubGuardsWithErr(cpRT.meshDir(), spec, st, recs, nil, comp, nil, nil, nil, false, time.Now().UTC()); rErr == nil {
		t.Fatal("AUD-13 VIOLATION: evaluateClusterSubGuardsWithErr swallowed corrupted revoked.json error")
	}
	_ = os.WriteFile(revPath, origRev, 0640)

	// 3. loadLocalMeshIdentityForObserve:
	//    (a) Corrupt root_trust.json -> returns error, NEVER falls back to agent/identity.json!
	//    (b) Symlink root_trust.json -> returns error, NEVER falls back!
	//    (c) Missing root_trust.json as root (euid==0) -> NEVER escalates IsControlPlane from agent/identity.json!
	idDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(idDir, "agent"), 0700); err != nil {
		t.Fatal(err)
	}
	forgedID := mesh.AgentIdentity{
		ClusterID:      "cluster-1",
		NodeID:         "forged-node-id",
		NodeName:       "HK01",
		IsControlPlane: true,
	}
	if err := mesh.WriteFileAtomic(filepath.Join(idDir, "agent", "identity.json"), asJSON(forgedID), 0600); err != nil {
		t.Fatal(err)
	}

	origEUID := effectiveUIDFunc
	t.Cleanup(func() { effectiveUIDFunc = origEUID })
	effectiveUIDFunc = func() int { return 0 }

	// (a) Corrupt root_trust.json present
	trustPath := filepath.Join(idDir, "root_trust.json")
	if err := os.WriteFile(trustPath, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, isCP, joined, err := loadLocalMeshIdentityForObserve(idDir); err == nil || joined || isCP {
		t.Fatalf("AUD-13 VIOLATION: corrupt root_trust.json fell back to agent/identity.json: isCP=%v joined=%v err=%v", isCP, joined, err)
	}

	// (b) Symlink root_trust.json present
	_ = os.Remove(trustPath)
	if err := os.Symlink(filepath.Join(idDir, "agent", "identity.json"), trustPath); err != nil {
		t.Fatal(err)
	}
	if _, _, isCP, joined, err := loadLocalMeshIdentityForObserve(idDir); err == nil || joined || isCP {
		t.Fatalf("AUD-13 VIOLATION: symlink root_trust.json fell back to agent/identity.json: isCP=%v joined=%v err=%v", isCP, joined, err)
	}

	// (c) Absent root_trust.json when euid == 0 -> NEVER trust IsControlPlane=true from agent/identity.json!
	_ = os.Remove(trustPath)
	nodeID, _, isCP, joined, err := loadLocalMeshIdentityForObserve(idDir)
	if err != nil || !joined || nodeID != "forged-node-id" || isCP {
		t.Fatalf("AUD-13 VIOLATION: root escalated IsControlPlane from agent/identity.json: nodeID=%q isCP=%v joined=%v err=%v", nodeID, isCP, joined, err)
	}

	// (d) Valid root_trust.json -> authoritative IsControlPlane=true!
	_, _, validCP, validJoined, validErr := loadLocalMeshIdentityForObserve(cpRT.meshDir())
	if validErr != nil || !validJoined || !validCP {
		t.Fatalf("valid root_trust.json failed to load: isCP=%v joined=%v err=%v", validCP, validJoined, validErr)
	}
}

func TestAuditFixAUD14TokenShellQuoteAndRotateExitSelfStatus(t *testing.T) {
	// 1. Unit test shellQuote directly.
	cases := []struct {
		in   string
		want string
	}{
		{"/tmp/join.token", "/tmp/join.token"},
		{"/tmp/my dir/join.token", "'/tmp/my dir/join.token'"},
		{"/tmp/a;id>/tmp/pwn", "'/tmp/a;id>/tmp/pwn'"},
		{"/tmp/a'b$(whoami)", `'/tmp/a'\''b$(whoami)'`},
		{"-evil", "'-evil'"},
		{"", "''"},
	}
	for _, tc := range cases {
		if got := shellQuote(tc.in); got != tc.want {
			t.Fatalf("shellQuote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// 2. cmdTokenCreate --output <path with spaces & metachars> --print-join-command quotes safely.
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.95", "HK")
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "exit", "--json"); err != nil {
		t.Fatal(err)
	}
	trickyDir := filepath.Join(t.TempDir(), "dir with space")
	if err := os.MkdirAll(trickyDir, 0700); err != nil {
		t.Fatal(err)
	}
	trickyFile := filepath.Join(trickyDir, "tok'$(id);x.token")
	cmdOut, err := runMeshCapture(t, cpRT, "", "token", "create", "--role", "exit", "--output", trickyFile, "--print-join-command")
	if err != nil {
		t.Fatalf("token create with tricky output path failed: %v", err)
	}
	wantArg := "--file " + shellQuote(trickyFile)
	if !strings.Contains(cmdOut, wantArg) {
		t.Fatalf("AUD-14 VIOLATION: --print-join-command did not shell-quote --output path:\nwant substring: %s\ngot:\n%s", wantArg, cmdOut)
	}
	if strings.Contains(cmdOut, "xrayctl-join://") {
		t.Fatalf("plaintext join token leaked in --output --print-join-command:\n%s", cmdOut)
	}

	// 3. cmdRotateExit on a control-plane exit node MUST immediately refresh cluster_state.json!
	cpSrv, err := mesh.NewControlPlaneServer(cpRT.meshDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	cpID, err := mesh.LoadAgentIdentity(cpRT.meshDir())
	if err != nil {
		t.Fatal(err)
	}
	beforeRec := cpSrv.StateSnapshot().Nodes[cpID.NodeID]
	if len(beforeRec.Status.ExitEndpoints) == 0 {
		t.Fatalf("expected control plane exit node to expose initial ExitEndpoints, got %+v", beforeRec.Status)
	}
	beforeUUID := beforeRec.Status.ExitEndpoints[0].UUID
	beforeStateGen := beforeRec.StateGen

	if out, err := runMeshCapture(t, cpRT, "", "rotate-exit", "--apply", "--json"); err != nil || !strings.Contains(out, `"applied": true`) {
		t.Fatalf("mesh rotate-exit --apply failed: %v\n%s", err, out)
	}

	// Immediately reload cluster_state.json WITHOUT waiting for any reconcile timer tick!
	cpSrvAfter, err := mesh.NewControlPlaneServer(cpRT.meshDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	afterRec := cpSrvAfter.StateSnapshot().Nodes[cpID.NodeID]
	if len(afterRec.Status.ExitEndpoints) == 0 {
		t.Fatalf("control plane ExitEndpoints missing after rotate-exit")
	}
	afterUUID := afterRec.Status.ExitEndpoints[0].UUID
	if afterUUID == "" || afterUUID == beforeUUID {
		t.Fatalf("AUD-14 VIOLATION: cluster_state.json still retained stale ExitUUID %q after rotate-exit (got %q)", beforeUUID, afterUUID)
	}
	if afterRec.StateGen <= beforeStateGen {
		t.Fatalf("expected StateGen to bump on control plane rotate-exit: before=%d after=%d", beforeStateGen, afterRec.StateGen)
	}
}

func hasAuditEventType(events []mesh.Event, eventType string) bool {
	for _, ev := range events {
		if ev.Type == eventType {
			return true
		}
	}
	return false
}
