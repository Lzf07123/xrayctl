package mesh

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func testExitEndpoint(host string, port int, proto string) ExitEndpoint {
	if proto == ProtoHy2 {
		return ExitEndpoint{
			Protocol: ProtoHy2,
			Host:     host,
			Port:     port,
			SNI:      "hy2.example.com",
			Auth:     "hy2-secret-pass-01",
			Pin:      strings.Repeat("a", 64),
		}
	}
	return ExitEndpoint{
		Protocol:  ProtoVLESS,
		Host:      host,
		Port:      port,
		SNI:       "www.example.com",
		UUID:      "11111111-2222-4333-8444-555555555555",
		PublicKey: "dGVzdC1wdWJsaWMta2V5LW1lc2gtZXhpdC0zMmJ5dGU",
		ShortID:   "abcd1234",
	}
}

func testPublishedRelayRoute(entryID, entryName, entryRole, entryHost, exitID, exitName, exitProto string) PublishedRoute {
	upName := exitName
	if exitProto == ProtoHy2 {
		upName += "-H"
	}
	return PublishedRoute{
		EntryNodeID:   entryID,
		EntryNodeName: entryName,
		EntryRole:     entryRole,
		EntryProtocol: ProtoVLESS,
		ExitKind:      "mesh",
		ExitKey:       exitID,
		ExitNodeName:  exitName,
		ExitProtocol:  exitProto,
		UpstreamName:  upName,
		DisplayName:   entryName + "->" + upName,
		Host:          entryHost,
		Port:          443,
		SNI:           "www.example.com",
		UUID:          "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
		PublicKey:     "dGVzdC1wdWJsaWMta2V5LW1lc2gtZW50cnktMzJieXQ",
		ShortID:       "1234abcd",
	}
}

func newTestDrainClusterServer(t *testing.T, cpRole string) (*ControlPlaneServer, string, ClusterCA, ControlKeys) {
	t.Helper()
	dir := t.TempDir()
	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatalf("GenerateClusterCA: %v", err)
	}
	trust := RootTrust{
		ControlKeysReady: true,
		ClusterID:        ca.ClusterID,
		NodeID:           "node-cp",
		NodeName:         "HK01",
		IsControlPlane:   true,
		CACertPEM:        ca.CertPEM,
	}
	if err := SaveRootTrust(dir, trust); err != nil {
		t.Fatalf("SaveRootTrust: %v", err)
	}
	keys, err := InitControlKeys(dir, ca)
	if err != nil {
		t.Fatalf("InitControlKeys: %v", err)
	}
	if err := SaveRevokedStore(filepath.Join(dir, "revoked.json"), RevokedStore{Revoked: []RevokedNode{}}); err != nil {
		t.Fatalf("init revoked.json: %v", err)
	}

	cpEndpoints := []ControlPlaneEndpoint{{
		Host:        "203.0.113.10",
		Port:        443,
		SNI:         "cp.example.com",
		PublicKey:   "dGVzdC1wdWJsaWMta2V5LW1lc2gtY3AtMzJieXRlczE",
		ShortID:     "abcd1234",
		ControlUUID: "11111111-1111-4111-8111-111111111111",
		CACertHash:  ca.CACertHash,
		ControlPort: 18443,
	}}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	us01EPs := []ExitEndpoint{testExitEndpoint("198.51.100.1", 443, ProtoVLESS)}
	us02EPs := []ExitEndpoint{testExitEndpoint("198.51.100.2", 443, ProtoVLESS)}

	signSpec := func(ns NodeSpec) NodeSpec {
		ns.DesiredHash = ns.ComputeHash()
		if err := SignNodeSpec(&ns, keys.SpecCert, keys.SpecKey); err != nil {
			t.Fatalf("SignNodeSpec(%s): %v", ns.NodeName, err)
		}
		return ns
	}

	cpSpec := signSpec(NodeSpec{
		ClusterID:     ca.ClusterID,
		NodeID:        "node-cp",
		NodeName:      "HK01",
		Region:        "HK",
		Role:          cpRole,
		DesiredGen:    1,
		ControlPlanes: cpEndpoints,
		Maintenance:   DefaultMaintenanceConfig(),
		NoProxy:       cpRole == RoleNone,
		ExposeExit:    CanProvideExit(cpRole),
	})
	us01Spec := signSpec(NodeSpec{
		ClusterID:     ca.ClusterID,
		NodeID:        "node-us01",
		NodeName:      "US01",
		Region:        "US",
		Role:          RoleExit,
		DesiredGen:    1,
		ControlPlanes: []ControlPlaneEndpoint{{Host: "203.0.113.10", Port: 443, SNI: "cp.example.com", PublicKey: "dGVzdC1wdWJsaWMta2V5LW1lc2gtY3AtMzJieXRlczE", ShortID: "abcd1234", ControlUUID: "11111111-1111-4111-8111-111111111111", CACertHash: ca.CACertHash}},
		Maintenance:   DefaultMaintenanceConfig(),
		ExposeExit:    true,
	})
	us02Spec := signSpec(NodeSpec{
		ClusterID:     ca.ClusterID,
		NodeID:        "node-us02",
		NodeName:      "US02",
		Region:        "US",
		Role:          RoleExit,
		DesiredGen:    1,
		ControlPlanes: []ControlPlaneEndpoint{{Host: "203.0.113.10", Port: 443, SNI: "cp.example.com", PublicKey: "dGVzdC1wdWJsaWMta2V5LW1lc2gtY3AtMzJieXRlczE", ShortID: "abcd1234", ControlUUID: "11111111-1111-4111-8111-111111111111", CACertHash: ca.CACertHash}},
		Maintenance:   DefaultMaintenanceConfig(),
		ExposeExit:    true,
	})

	st := ClusterState{
		ClusterID:     ca.ClusterID,
		SpecGen:       1,
		ControlPlanes: cpEndpoints,
		NextSeq:       map[string]int{"HK": 2, "US": 3},
		UsedNames:     map[string]bool{"HK01": true, "US01": true, "US02": true},
		Nodes: map[string]ClusterNodeRecord{
			"node-cp": {
				NodeID:         "node-cp",
				NodeName:       "HK01",
				Region:         "HK",
				Role:           cpRole,
				IsControlPlane: true,
				LeaseState:     LeaseReady,
				LastHeartbeat:  now,
				StateGen:       1,
				Status: NodeStatus{
					NodeID:   "node-cp",
					NodeName: "HK01",
					Region:   "HK",
					Role:     cpRole,
					Host:     "203.0.113.10",
					Port:     443,
				},
				DesiredSpec: cpSpec,
			},
			"node-us01": {
				NodeID:        "node-us01",
				NodeName:      "US01",
				Region:        "US",
				Role:          RoleExit,
				LeaseState:    LeaseReady,
				LastHeartbeat: now,
				StateGen:      1,
				Status: NodeStatus{
					NodeID:        "node-us01",
					NodeName:      "US01",
					Region:        "US",
					Role:          RoleExit,
					Host:          "198.51.100.1",
					Port:          443,
					ExitEndpoints: us01EPs,
				},
				DesiredSpec: us01Spec,
			},
			"node-us02": {
				NodeID:        "node-us02",
				NodeName:      "US02",
				Region:        "US",
				Role:          RoleExit,
				LeaseState:    LeaseReady,
				LastHeartbeat: now,
				StateGen:      1,
				Status: NodeStatus{
					NodeID:        "node-us02",
					NodeName:      "US02",
					Region:        "US",
					Role:          RoleExit,
					Host:          "198.51.100.2",
					Port:          443,
					ExitEndpoints: us02EPs,
				},
				DesiredSpec: us02Spec,
			},
		},
		UpdatedAt: now,
	}

	srv, err := NewControlPlaneServer(dir, nil)
	if err != nil {
		t.Fatalf("NewControlPlaneServer: %v", err)
	}
	srv.Now = func() time.Time { return now }
	if err := srv.InitState(st); err != nil {
		t.Fatalf("InitState: %v", err)
	}
	return srv, dir, ca, keys
}

func TestMaintenanceDrainRootTrustAndServerLifecycle(t *testing.T) {
	srv, dir, _, _ := newTestDrainClusterServer(t, RoleEntry)

	spec := ClusterSpec{
		APIVersion: APIVersion,
		Kind:       KindClusterSpec,
		Subscriptions: []SubscriptionSpec{{
			Name:   "main",
			Format: "universal",
			Routes: []RouteRule{{
				Kind:  "relay",
				Entry: SelectorSpec{Regions: []string{"HK"}, Protocol: ProtoVLESS},
				Exit:  &SelectorSpec{Regions: []string{"US"}, Protocol: ProtoVLESS},
			}},
		}},
	}
	if _, err := srv.ApplySpec(spec); err != nil {
		t.Fatalf("ApplySpec: %v", err)
	}

	// Unknown node must fail.
	if _, err := srv.SetNodeMaintenanceDrain("NO99", true, "upgrade"); err == nil {
		t.Fatal("expected unknown node drain to fail")
	}

	// Drain US01 with sensitive/control text in reason -> sanitized, persisted in RootTrust & state.
	var callbackCalled bool
	srv.OnStateChanged = func(ClusterState, CompiledCluster) { callbackCalled = true }
	genBefore := srv.StateSnapshot().SpecGen
	rec, err := srv.SetNodeMaintenanceDrain("US01", true, "upgrade \x1b[31mvless://secret@host:443\x1b[0m 11111111-2222-4333-8444-555555555555")
	if err != nil {
		t.Fatalf("SetNodeMaintenanceDrain(US01, true): %v", err)
	}
	if !callbackCalled {
		t.Fatal("expected OnStateChanged callback to run")
	}
	if !rec.MaintenanceDrain || rec.MaintenanceDrainedAt.IsZero() {
		t.Fatalf("expected US01 to be drained with timestamp, got %+v", rec)
	}
	if strings.Contains(rec.MaintenanceDrainReason, "secret@host") || strings.Contains(rec.MaintenanceDrainReason, "11111111-2222") {
		t.Fatalf("drain reason was not sanitized: %q", rec.MaintenanceDrainReason)
	}
	stAfterDrain := srv.StateSnapshot()
	if stAfterDrain.SpecGen != genBefore+1 {
		t.Fatalf("expected SpecGen=%d, got %d", genBefore+1, stAfterDrain.SpecGen)
	}
	if hkUp := stAfterDrain.Nodes["node-cp"].DesiredSpec.Upstreams; len(hkUp) != 1 || hkUp[0].PeerID != "node-us02" {
		t.Fatalf("expected HK01 to drop drained US01 and keep US02, got %+v", hkUp)
	}

	trust, err := LoadRootTrust(dir)
	if err != nil {
		t.Fatalf("LoadRootTrust: %v", err)
	}
	if !trust.DrainedNodes["node-us01"] {
		t.Fatalf("expected RootTrust.DrainedNodes[node-us01]=true, got %+v", trust.DrainedNodes)
	}

	// Idempotent drain must NOT advance SpecGen.
	rec2, err := srv.SetNodeMaintenanceDrain("US01", true, "repeat")
	if err != nil {
		t.Fatalf("idempotent SetNodeMaintenanceDrain: %v", err)
	}
	if srv.StateSnapshot().SpecGen != stAfterDrain.SpecGen || !rec2.MaintenanceDrain {
		t.Fatalf("expected idempotent drain to keep SpecGen=%d, got %d", stAfterDrain.SpecGen, srv.StateSnapshot().SpecGen)
	}

	// RootTrust tampering checks via ValidateStoredTargets.
	if err := ValidateStoredTargets(stAfterDrain, trust, nil); err != nil {
		t.Fatalf("ValidateStoredTargets on valid drained state: %v", err)
	}
	forgedClear := srv.StateSnapshot()
	u := forgedClear.Nodes["node-us01"]
	u.MaintenanceDrain = false
	forgedClear.Nodes["node-us01"] = u
	if err := ValidateStoredTargets(forgedClear, trust, nil); err == nil || !strings.Contains(err.Error(), "节点维护排空状态与控制机最近授权不一致") {
		t.Fatalf("expected ValidateStoredTargets to reject forged drain clear, got %v", err)
	}
	forgedDrain := srv.StateSnapshot()
	u2 := forgedDrain.Nodes["node-us02"]
	u2.MaintenanceDrain = true
	forgedDrain.Nodes["node-us02"] = u2
	if err := ValidateStoredTargets(forgedDrain, trust, nil); err == nil || !strings.Contains(err.Error(), "节点维护排空状态与控制机最近授权不一致") {
		t.Fatalf("expected ValidateStoredTargets to reject forged drain set, got %v", err)
	}

	// Verify events & security audit recorded NodeMaintenanceDrained.
	evs, err := srv.Events.Query(EventFilter{NodeName: "US01"})
	if err != nil || !slices.ContainsFunc(evs, func(e Event) bool { return e.Type == "NodeMaintenanceDrained" }) {
		t.Fatalf("expected NodeMaintenanceDrained event, got %+v (err=%v)", evs, err)
	}
	audits, err := ReadSecurityAuditEvents(dir, 20)
	if err != nil || !slices.ContainsFunc(audits, func(e Event) bool { return e.Type == "NodeMaintenanceDrained" }) {
		t.Fatalf("expected NodeMaintenanceDrained audit event, got %+v (err=%v)", audits, err)
	}

	// Draining control plane itself + UpdateControlPlaneSelfStatus must preserve MaintenanceDrain fields.
	cpDrained, err := srv.SetNodeMaintenanceDrain("HK01", true, "cp-upgrade")
	if err != nil {
		t.Fatalf("SetNodeMaintenanceDrain(HK01, true): %v", err)
	}
	stAfterSelf, _, err := srv.UpdateControlPlaneSelfStatus("node-cp", cpDrained.Status)
	if err != nil {
		t.Fatalf("UpdateControlPlaneSelfStatus: %v", err)
	}
	if !stAfterSelf.Nodes["node-cp"].MaintenanceDrain || stAfterSelf.Nodes["node-cp"].MaintenanceDrainReason != "cp-upgrade" {
		t.Fatalf("UpdateControlPlaneSelfStatus lost MaintenanceDrain metadata: %+v", stAfterSelf.Nodes["node-cp"])
	}

	// Undrain HK01 and verify restoration.
	cpRestored, err := srv.SetNodeMaintenanceDrain("HK01", false, "")
	if err != nil {
		t.Fatalf("SetNodeMaintenanceDrain(HK01, false): %v", err)
	}
	if cpRestored.MaintenanceDrain || !cpRestored.MaintenanceDrainedAt.IsZero() || cpRestored.MaintenanceDrainReason != "" {
		t.Fatalf("expected HK01 undrained cleanly, got %+v", cpRestored)
	}

	// Revoking drained US01 must remove node-us01 from RootTrust.DrainedNodes.
	if _, err := srv.RevokeNode("US01", "decommission"); err != nil {
		t.Fatalf("RevokeNode(US01): %v", err)
	}
	trustAfterRevoke, err := LoadRootTrust(dir)
	if err != nil {
		t.Fatalf("LoadRootTrust after revoke: %v", err)
	}
	if trustAfterRevoke.DrainedNodes["node-us01"] {
		t.Fatalf("expected revoked node-us01 removed from RootTrust.DrainedNodes, got %+v", trustAfterRevoke.DrainedNodes)
	}
	// Draining a Removed node must fail.
	if _, err := srv.SetNodeMaintenanceDrain("US01", true, "late"); err == nil {
		t.Fatal("expected draining LeaseRemoved node to fail")
	}

	// Drain US02 then KickNode must also clean RootTrust.DrainedNodes.
	if _, err := srv.SetNodeMaintenanceDrain("US02", true, "pre-kick"); err != nil {
		t.Fatalf("SetNodeMaintenanceDrain(US02, true): %v", err)
	}
	if _, err := srv.KickNode("US02", "kicked"); err != nil {
		t.Fatalf("KickNode(US02): %v", err)
	}
	trustAfterKick, err := LoadRootTrust(dir)
	if err != nil {
		t.Fatalf("LoadRootTrust after kick: %v", err)
	}
	if len(trustAfterKick.DrainedNodes) != 0 {
		t.Fatalf("expected empty DrainedNodes after kick, got %+v", trustAfterKick.DrainedNodes)
	}

	// Pure control plane (role=none) must be rejected cleanly.
	srvNone, _, _, _ := newTestDrainClusterServer(t, RoleNone)
	if _, err := srvNone.SetNodeMaintenanceDrain("HK01", true, "test"); err == nil || !strings.Contains(err.Error(), "纯控制机（role=none）无数据面线路需要排空") {
		t.Fatalf("expected RoleNone drain rejection, got %v", err)
	}

	// PruneRemovedNodes must also clean RootTrust.DrainedNodes for pruned offline drained nodes.
	srvPrune, dirPrune, _, _ := newTestDrainClusterServer(t, RoleEntry)
	if _, err := srvPrune.SetNodeMaintenanceDrain("US01", true, "offline-drain"); err != nil {
		t.Fatalf("SetNodeMaintenanceDrain(US01, true) before prune: %v", err)
	}
	srvPrune.mu.Lock()
	u1 := srvPrune.state.Nodes["node-us01"]
	u1.LeaseState = LeaseOffline
	srvPrune.state.Nodes["node-us01"] = u1
	if err := srvPrune.saveStateLockedNoFlock(); err != nil {
		srvPrune.mu.Unlock()
		t.Fatalf("save offline state: %v", err)
	}
	srvPrune.mu.Unlock()
	pruned, err := srvPrune.PruneRemovedNodes()
	if err != nil {
		t.Fatalf("PruneRemovedNodes: %v", err)
	}
	if len(pruned) != 1 || pruned[0].NodeID != "node-us01" {
		t.Fatalf("expected node-us01 pruned, got %+v", pruned)
	}
	trustAfterPrune, err := LoadRootTrust(dirPrune)
	if err != nil {
		t.Fatalf("LoadRootTrust after prune: %v", err)
	}
	if trustAfterPrune.DrainedNodes["node-us01"] {
		t.Fatalf("expected pruned node-us01 removed from RootTrust.DrainedNodes, got %+v", trustAfterPrune.DrainedNodes)
	}
}

func TestMaintenanceDrainCompilerRouteHealthAndPublishGuard(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	minRoutes := 2
	spec := ClusterSpec{
		APIVersion: APIVersion,
		Kind:       KindClusterSpec,
		Subscriptions: []SubscriptionSpec{{
			Name:   "prod",
			Format: "uri",
			PublishGuard: &PublishGuardConfig{
				MinRoutes: &minRoutes,
				Action:    PublishGuardActionHold,
			},
			Routes: []RouteRule{{
				Kind:  "relay",
				Entry: SelectorSpec{Regions: []string{"HK"}, Protocol: ProtoVLESS},
				Exit:  &SelectorSpec{Regions: []string{"US"}, Protocols: []string{ProtoVLESS, ProtoHy2}},
			}},
		}},
	}

	hk := ClusterNodeRecord{
		NodeID: "id-hk01", NodeName: "HK01", Region: "HK", Role: RoleEntry, LeaseState: LeaseReady, StateGen: 1,
		Status: NodeStatus{
			NodeID: "id-hk01", NodeName: "HK01", Region: "HK", Role: RoleEntry, Host: "203.0.113.10", Port: 443,
			PublishedRoutes: []PublishedRoute{
				testPublishedRelayRoute("id-hk01", "HK01", RoleEntry, "203.0.113.10", "id-us01", "US01", ProtoVLESS),
				testPublishedRelayRoute("id-hk01", "HK01", RoleEntry, "203.0.113.10", "id-us01", "US01", ProtoHy2),
				testPublishedRelayRoute("id-hk01", "HK01", RoleEntry, "203.0.113.10", "id-us02", "US02", ProtoVLESS),
				testPublishedRelayRoute("id-hk01", "HK01", RoleEntry, "203.0.113.10", "id-us02", "US02", ProtoHy2),
			},
		},
	}
	us1 := ClusterNodeRecord{
		NodeID: "id-us01", NodeName: "US01", Region: "US", Role: RoleExit, LeaseState: LeaseReady, StateGen: 1,
		Status: NodeStatus{
			NodeID: "id-us01", NodeName: "US01", Region: "US", Role: RoleExit, Host: "198.51.100.1", Port: 443,
			ExitEndpoints: []ExitEndpoint{
				testExitEndpoint("198.51.100.1", 443, ProtoVLESS),
				testExitEndpoint("198.51.100.1", 443, ProtoHy2),
			},
		},
	}
	us2 := ClusterNodeRecord{
		NodeID: "id-us02", NodeName: "US02", Region: "US", Role: RoleExit, LeaseState: LeaseReady, StateGen: 1,
		Status: NodeStatus{
			NodeID: "id-us02", NodeName: "US02", Region: "US", Role: RoleExit, Host: "198.51.100.2", Port: 443,
			ExitEndpoints: []ExitEndpoint{
				testExitEndpoint("198.51.100.2", 443, ProtoVLESS),
				testExitEndpoint("198.51.100.2", 443, ProtoHy2),
			},
		},
	}

	// Step 1: Compile normal baseline and attach DesiredSpec to records.
	baseCompiled, err := CompileWithRevoked(spec, "cl-1", []ClusterNodeRecord{hk, us1, us2}, nil, 1, nil)
	if err != nil {
		t.Fatalf("base CompileWithRevoked: %v", err)
	}
	hk.DesiredSpec = baseCompiled.NodeSpecs[hk.NodeID]
	us1.DesiredSpec = baseCompiled.NodeSpecs[us1.NodeID]
	us2.DesiredSpec = baseCompiled.NodeSpecs[us2.NodeID]

	if !us1.DesiredSpec.Hy2.Enabled || !us1.DesiredSpec.ExposeHy2Exit {
		t.Fatalf("expected US01 baseline Hy2.Enabled=true, ExposeHy2Exit=true, got %+v", us1.DesiredSpec)
	}
	if hk.DesiredSpec.AllowDirect || hk.DesiredSpec.DirectPolicy != "deny" {
		t.Fatalf("expected HK01 baseline AllowDirect=false, DirectPolicy=deny, got %+v", hk.DesiredSpec)
	}

	// Step 2: Drain US01 -> HK01 drops US01, US01 preserves existing AllowDirect & Hy2 posture!
	us1Drained := us1
	us1Drained.MaintenanceDrain = true
	drainedCompiled, err := CompileWithRevoked(spec, "cl-1", []ClusterNodeRecord{hk, us1Drained, us2}, nil, 2, nil)
	if err != nil {
		t.Fatalf("drained US01 CompileWithRevoked: %v", err)
	}
	us1NS := drainedCompiled.NodeSpecs[us1.NodeID]
	if us1NS.AllowDirect != us1.DesiredSpec.AllowDirect || us1NS.DirectPolicy != us1.DesiredSpec.DirectPolicy {
		t.Fatalf("CRITICAL: drained US01 altered AllowDirect/DirectPolicy: got %+v, want %+v", us1NS, us1.DesiredSpec)
	}
	if !us1NS.Hy2.Enabled || !us1NS.ExposeHy2Exit {
		t.Fatalf("CRITICAL: drained US01 lost Hy2 listener/exit posture (%+v)", us1NS)
	}
	// Also verify a drained node with prior AllowDirect=false never flips AllowDirect=true even with 0 upstreams.
	us1DenyPrior := us1Drained
	us1DenyPrior.DesiredSpec.AllowDirect = false
	us1DenyPrior.DesiredSpec.DirectPolicy = "deny"
	drainedDenyCompiled, err := CompileWithRevoked(spec, "cl-1", []ClusterNodeRecord{hk, us1DenyPrior, us2}, nil, 2, nil)
	if err != nil {
		t.Fatalf("drained US01 (deny prior) CompileWithRevoked: %v", err)
	}
	if ns := drainedDenyCompiled.NodeSpecs[us1.NodeID]; ns.AllowDirect || ns.DirectPolicy != "deny" || !ns.Hy2.Enabled || !ns.ExposeHy2Exit {
		t.Fatalf("CRITICAL: drained node with AllowDirect=false flipped egress or lost Hy2: %+v", ns)
	}
	hkNS := drainedCompiled.NodeSpecs[hk.NodeID]
	for _, up := range hkNS.Upstreams {
		if up.PeerID == us1.NodeID {
			t.Fatalf("HK01 still has drained US01 upstream: %+v", hkNS.Upstreams)
		}
	}
	if got := len(drainedCompiled.Subscriptions["prod"].DesiredRoutes); got != 2 {
		t.Fatalf("expected 2 desired routes (US02 vless+hy2), got %d", got)
	}

	// Step 3: Drain BOTH US01 and US02 -> HK01 must NEVER flip AllowDirect=true!
	us2Drained := us2
	us2Drained.MaintenanceDrain = true
	bothDrained, err := CompileWithRevoked(spec, "cl-1", []ClusterNodeRecord{hk, us1Drained, us2Drained}, nil, 3, nil)
	if err != nil {
		t.Fatalf("both exits drained CompileWithRevoked: %v", err)
	}
	if hkBoth := bothDrained.NodeSpecs[hk.NodeID]; hkBoth.AllowDirect || hkBoth.DirectPolicy != "deny" || len(hkBoth.Upstreams) != 0 {
		t.Fatalf("CRITICAL: HK01 leaked AllowDirect=true when all exits drained: %+v", hkBoth)
	}

	// Step 4: Drain entry HK01 -> excluded from DesiredRoutes, SubMemberships, and AggregateSubscription.
	hkDrained := hk
	hkDrained.MaintenanceDrain = true
	entryDrained, err := CompileWithRevoked(spec, "cl-1", []ClusterNodeRecord{hkDrained, us1, us2}, nil, 4, nil)
	if err != nil {
		t.Fatalf("entry drained CompileWithRevoked: %v", err)
	}
	if len(entryDrained.Subscriptions["prod"].DesiredRoutes) != 0 {
		t.Fatalf("expected 0 desired routes when HK01 drained, got %d", len(entryDrained.Subscriptions["prod"].DesiredRoutes))
	}
	if len(entryDrained.NodeSpecs[hk.NodeID].SubMemberships) != 0 {
		t.Fatalf("expected empty SubMemberships on drained HK01, got %+v", entryDrained.NodeSpecs[hk.NodeID].SubMemberships)
	}
	aggEntryDrained, err := AggregateSubscription(baseCompiled.Subscriptions["prod"], []ClusterNodeRecord{hkDrained, us1, us2})
	if err != nil {
		t.Fatalf("AggregateSubscription(entry drained): %v", err)
	}
	if len(aggEntryDrained.Routes) != 0 {
		t.Fatalf("expected AggregateSubscription to skip drained HK01 published routes, got %d", len(aggEntryDrained.Routes))
	}

	// Step 5: Route report with baseline classifies drained exit/entry as RouteConfigExcluded.
	baseKeys := make([]SemanticRouteKey, 0, len(baseCompiled.Subscriptions["prod"].DesiredRoutes))
	for _, r := range baseCompiled.Subscriptions["prod"].DesiredRoutes {
		baseKeys = append(baseKeys, r.Key)
	}
	baselines := map[string]SubscriptionBaseline{
		"prod": {Revision: 1, CreatedAt: now.Add(-time.Hour), Routes: baseKeys},
	}
	repExitDrain := BuildClusterRouteReport(ClusterRouteReportInput{
		Spec:       &spec,
		Compiled:   drainedCompiled,
		AllRecords: []ClusterNodeRecord{hk, us1Drained, us2},
		Baselines:  baselines,
		Now:        now,
	})
	foundExitDrainReason := false
	for _, rv := range repExitDrain.Routes {
		if rv.Key.ExitKey == us1.NodeID && rv.ConfigState == RouteConfigExcluded && rv.ConfigReason == "exit_maintenance_drain" {
			foundExitDrainReason = true
		}
	}
	if !foundExitDrainReason {
		t.Fatalf("expected exit_maintenance_drain RouteConfigExcluded in route report, got %+v", repExitDrain.Routes)
	}

	repEntryDrain := BuildClusterRouteReport(ClusterRouteReportInput{
		Spec:       &spec,
		Compiled:   entryDrained,
		AllRecords: []ClusterNodeRecord{hkDrained, us1, us2},
		Baselines:  baselines,
		Now:        now,
	})
	foundEntryDrainReason := false
	for _, rv := range repEntryDrain.Routes {
		if rv.Key.EntryNodeID == hk.NodeID && rv.ConfigState == RouteConfigExcluded && rv.ConfigReason == "entry_maintenance_drain" {
			foundEntryDrainReason = true
		}
	}
	if !foundEntryDrainReason {
		t.Fatalf("expected entry_maintenance_drain RouteConfigExcluded in route report, got %+v", repEntryDrain.Routes)
	}

	// Step 6: publishGuard MUST hold (NOT treat MaintenanceDrain as revocation),
	// whereas LeaseDraining (permanent leave) MUST still bypass as revocation!
	minThree := 3
	specHold := spec
	specHold.Subscriptions = slices.Clone(spec.Subscriptions)
	specHold.Subscriptions[0].PublishGuard = &PublishGuardConfig{MinRoutes: &minThree, Action: PublishGuardActionHold}
	baseAgg, err := AggregateSubscription(baseCompiled.Subscriptions["prod"], []ClusterNodeRecord{hk, us1, us2})
	if err != nil {
		t.Fatalf("base AggregateSubscription: %v", err)
	}
	pushedMeta := SubPushMeta{
		Subscription:         "prod",
		Format:               "uri",
		LastPushedRev:        baseAgg.SubRevision,
		LastPushedTargetID:   "target-1",
		LastPushedSpecDigest: SpecDigest(specHold),
		LastPushedRouteCount: len(baseAgg.Routes),
		LastPushedRoutes:     BuildPushedRouteRefs(baseAgg.Routes, []ClusterNodeRecord{hk, us1, us2}),
		LastPushAt:           now.Add(-10 * time.Minute),
	}

	drainedHoldCompiled, err := CompileWithRevoked(specHold, "cl-1", []ClusterNodeRecord{hk, us1Drained, us2}, nil, 2, nil)
	if err != nil {
		t.Fatalf("CompileWithRevoked(hold): %v", err)
	}
	drainedHoldAgg, err := AggregateSubscription(drainedHoldCompiled.Subscriptions["prod"], []ClusterNodeRecord{hk, us1Drained, us2})
	if err != nil {
		t.Fatalf("AggregateSubscription(hold): %v", err)
	}
	guardDrain := EvaluateSubscriptionGuard(SubGuardInput{
		Spec:       &specHold,
		SpecDigest: SpecDigest(specHold),
		State: ClusterState{
			ClusterID: "cl-1",
			SpecGen:   2,
			Nodes: map[string]ClusterNodeRecord{
				hk.NodeID:  hk,
				us1.NodeID: us1Drained,
				us2.NodeID: us2,
			},
		},
		Compiled: drainedHoldCompiled,
		Sub:      drainedHoldCompiled.Subscriptions["prod"],
		Agg:      drainedHoldAgg,
		Meta:     pushedMeta,
		Now:      now,
	})
	if guardDrain.RevocationDetected {
		t.Fatalf("MaintenanceDrain must NOT be treated as security revocation: %+v", guardDrain)
	}
	if guardDrain.Decision != GuardDecisionHold {
		t.Fatalf("expected GuardDecisionHold during planned drain, got %s (%s)", guardDrain.Decision, guardDrain.Message)
	}

	// Permanent LeaseDraining MUST still trigger revocation bypass!
	us1Leaving := us1
	us1Leaving.LeaseState = LeaseDraining
	leaveCompiled, err := CompileWithRevoked(specHold, "cl-1", []ClusterNodeRecord{hk, us1Leaving, us2}, nil, 3, nil)
	if err != nil {
		t.Fatalf("CompileWithRevoked(leave): %v", err)
	}
	leaveAgg, err := AggregateSubscription(leaveCompiled.Subscriptions["prod"], []ClusterNodeRecord{hk, us1Leaving, us2})
	if err != nil {
		t.Fatalf("AggregateSubscription(leave): %v", err)
	}
	guardLeave := EvaluateSubscriptionGuard(SubGuardInput{
		Spec:       &specHold,
		SpecDigest: SpecDigest(specHold),
		State: ClusterState{
			ClusterID: "cl-1",
			SpecGen:   3,
			Nodes: map[string]ClusterNodeRecord{
				hk.NodeID:  hk,
				us1.NodeID: us1Leaving,
				us2.NodeID: us2,
			},
		},
		Compiled: leaveCompiled,
		Sub:      leaveCompiled.Subscriptions["prod"],
		Agg:      leaveAgg,
		Meta:     pushedMeta,
		Now:      now,
	})
	if !guardLeave.RevocationDetected || guardLeave.Decision != GuardDecisionBypassRevocation {
		t.Fatalf("LeaseDraining must continue triggering GuardDecisionBypassRevocation, got %+v", guardLeave)
	}
}

func TestBuildUpgradePlanWavesImpactAndCommands(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	minRoutes := 3
	spec := ClusterSpec{
		APIVersion: APIVersion,
		Kind:       KindClusterSpec,
		Subscriptions: []SubscriptionSpec{{
			Name:   "main",
			Format: "universal",
			PublishGuard: &PublishGuardConfig{
				MinRoutes: &minRoutes,
				Action:    PublishGuardActionHold,
			},
			Routes: []RouteRule{
				{
					Kind:  "relay",
					Entry: SelectorSpec{Nodes: []string{"HK01"}, Protocol: ProtoVLESS},
					Exit:  &SelectorSpec{Nodes: []string{"US01", "US02"}, Protocol: ProtoVLESS},
				},
				{
					Kind:  "relay",
					Entry: SelectorSpec{Nodes: []string{"HK02"}, Protocol: ProtoVLESS},
					Exit:  &SelectorSpec{Nodes: []string{"US01"}, Protocol: ProtoVLESS},
				},
				{
					Kind:  "relay",
					Entry: SelectorSpec{Nodes: []string{"TW01"}, Protocol: ProtoVLESS},
					Exit:  &SelectorSpec{Nodes: []string{"US01", "US02"}, Protocol: ProtoVLESS},
				},
			},
		}},
	}

	cp := ClusterNodeRecord{
		NodeID: "id-cp", NodeName: "CN01", Region: "CN", Role: RoleNone, IsControlPlane: true, LeaseState: LeaseReady,
		Status: NodeStatus{
			NodeID: "id-cp", NodeName: "CN01", Role: RoleNone, Host: "203.0.113.1",
			Software:      SoftwareVersion{Version: "v1.11.1"},
			AgentSoftware: SoftwareVersion{Version: "v1.11.1"},
			SyncPhase:     PhaseConverged,
		},
	}
	us1 := ClusterNodeRecord{
		NodeID: "id-us01", NodeName: "US01", Region: "US", Role: RoleExit, LeaseState: LeaseReady,
		Status: NodeStatus{
			NodeID: "id-us01", NodeName: "US01", Region: "US", Role: RoleExit, Host: "198.51.100.1",
			Software:      SoftwareVersion{Version: "v1.12.0", CoreVersion: "26.11.9"},
			AgentSoftware: SoftwareVersion{Version: "v1.12.0"},
			ExitEndpoints: []ExitEndpoint{testExitEndpoint("198.51.100.1", 443, ProtoVLESS)},
			SyncPhase:     PhaseConverged,
		},
	}
	us2 := ClusterNodeRecord{
		NodeID: "id-us02", NodeName: "US02", Region: "US", Role: RoleExit, LeaseState: LeaseReady,
		Status: NodeStatus{
			NodeID: "id-us02", NodeName: "US02", Region: "US", Role: RoleExit, Host: "198.51.100.2",
			Software:      SoftwareVersion{Version: "v1.12.0", CoreVersion: "26.12.22"},
			AgentSoftware: SoftwareVersion{Version: "v1.11.1"},
			ExitEndpoints: []ExitEndpoint{testExitEndpoint("198.51.100.2", 443, ProtoVLESS)},
			SyncPhase:     PhaseConverged,
		},
	}
	tw1 := ClusterNodeRecord{
		NodeID: "id-tw01", NodeName: "TW01", Region: "TW", Role: RoleRelay, LeaseState: LeaseReady,
		Status: NodeStatus{
			NodeID: "id-tw01", NodeName: "TW01", Region: "TW", Role: RoleRelay, Host: "198.51.100.3",
			Software:      SoftwareVersion{Version: "v1.11.1", CoreVersion: "26.11.9"},
			AgentSoftware: SoftwareVersion{Version: "v1.11.1"},
			ExitEndpoints: []ExitEndpoint{testExitEndpoint("198.51.100.3", 443, ProtoVLESS)},
			PublishedRoutes: []PublishedRoute{
				testPublishedRelayRoute("id-tw01", "TW01", RoleRelay, "198.51.100.3", "id-us01", "US01", ProtoVLESS),
				testPublishedRelayRoute("id-tw01", "TW01", RoleRelay, "198.51.100.3", "id-us02", "US02", ProtoVLESS),
			},
			SyncPhase: PhaseConverged,
		},
	}
	hk1 := ClusterNodeRecord{
		NodeID: "id-hk01", NodeName: "HK01", Region: "HK", Role: RoleEntry, LeaseState: LeaseReady,
		Status: NodeStatus{
			NodeID: "id-hk01", NodeName: "HK01", Region: "HK", Role: RoleEntry, Host: "203.0.113.11",
			Software:      SoftwareVersion{Version: "v1.12.0", CoreVersion: "26.12.22"},
			AgentSoftware: SoftwareVersion{Version: "v1.12.0"},
			PublishedRoutes: []PublishedRoute{
				testPublishedRelayRoute("id-hk01", "HK01", RoleEntry, "203.0.113.11", "id-us01", "US01", ProtoVLESS),
				testPublishedRelayRoute("id-hk01", "HK01", RoleEntry, "203.0.113.11", "id-us02", "US02", ProtoVLESS),
			},
			SyncPhase: PhaseConverged,
		},
	}
	hk2 := ClusterNodeRecord{
		NodeID: "id-hk02", NodeName: "HK02", Region: "HK", Role: RoleEntry, LeaseState: LeaseReady,
		Status: NodeStatus{
			NodeID: "id-hk02", NodeName: "HK02", Region: "HK", Role: RoleEntry, Host: "203.0.113.12",
			Software:      SoftwareVersion{Version: "v1.11.1", CoreVersion: "26.12.22"},
			AgentSoftware: SoftwareVersion{Version: "v1.11.1"},
			PublishedRoutes: []PublishedRoute{
				testPublishedRelayRoute("id-hk02", "HK02", RoleEntry, "203.0.113.12", "id-us01", "US01", ProtoVLESS),
			},
			SyncPhase: PhaseConverged,
		},
	}

	records := []ClusterNodeRecord{hk2, tw1, us1, cp, hk1, us2}
	compiled, err := CompileWithRevoked(spec, "cl-plan", records, nil, 1, nil)
	if err != nil {
		t.Fatalf("CompileWithRevoked: %v", err)
	}
	for i := range records {
		records[i].DesiredSpec = compiled.NodeSpecs[records[i].NodeID]
		records[i].Status.AppliedGen = records[i].DesiredSpec.DesiredGen
		records[i].Status.AppliedHash = records[i].DesiredSpec.DesiredHash
	}
	baseAgg, err := AggregateSubscription(compiled.Subscriptions["main"], records)
	if err != nil {
		t.Fatalf("AggregateSubscription: %v", err)
	}
	subMeta := map[string]SubPushMeta{
		"main": {
			Subscription:         "main",
			Format:               "universal",
			LastPushedRev:        baseAgg.SubRevision,
			LastPushedTargetID:   "target-main",
			LastPushedSpecDigest: SpecDigest(spec),
			LastPushedRouteCount: len(baseAgg.Routes),
			LastPushedRoutes:     BuildPushedRouteRefs(baseAgg.Routes, records),
			LastPushAt:           now.Add(-5 * time.Minute),
		},
	}

	in := UpgradePlanInput{
		Now:               now,
		ClusterID:         "cl-plan",
		ControlPlaneID:    "id-cp",
		TargetVersion:     "v1.12.0",
		TargetCoreVersion: "26.12.22",
		Spec:              &spec,
		Records:           records,
		SubMeta:           subMeta,
	}

	plan := BuildUpgradePlan(in)
	if plan.TotalSteps != 6 {
		t.Fatalf("expected 6 steps, got %d", plan.TotalSteps)
	}

	// Wave order: control_plane (CN01) -> exit (US02 [2 deps] before US01 [3 deps]) -> relay (TW01) -> entry (HK01, HK02).
	wantOrder := []string{"CN01", "US02", "US01", "TW01", "HK01", "HK02"}
	gotOrder := make([]string, len(plan.Steps))
	for i, s := range plan.Steps {
		gotOrder[i] = s.NodeName
		if s.Order != i+1 {
			t.Fatalf("step %s has Order=%d, want %d", s.NodeName, s.Order, i+1)
		}
	}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Fatalf("wave order mismatch: got %v, want %v", gotOrder, wantOrder)
	}

	byName := make(map[string]UpgradeStep, len(plan.Steps))
	for _, s := range plan.Steps {
		byName[s.NodeName] = s
	}

	// CN01 (RoleNone): action=upgrade, no drain, no core upgrade.
	if st := byName["CN01"]; st.Wave != "control_plane" || st.Action != "upgrade" || st.DrainRecommended || st.NeedsCoreUpgrade {
		t.Fatalf("unexpected CN01 step: %+v", st)
	}
	// US02: CLI matches, Agent older -> action=restart_agent, DrainRecommended=true (no blocked entries, 3 routes left >= minRoutes=3).
	if st := byName["US02"]; st.Wave != "exit" || st.Action != "restart_agent" || !st.NeedsAgentRestart || st.NeedsCLIUpgrade || !st.DrainRecommended || len(st.BlockedEntries) != 0 {
		t.Fatalf("unexpected US02 step: %+v", st)
	}
	// US01: CLI & Agent match, Core older -> action=upgrade_core; draining US01 blocks HK02 AND triggers publishGuard hold (only 2 routes < minRoutes=3)!
	us1Step := byName["US01"]
	if us1Step.Wave != "exit" || us1Step.Action != "upgrade_core" || !us1Step.NeedsCoreUpgrade || us1Step.NeedsCLIUpgrade {
		t.Fatalf("unexpected US01 classification: %+v", us1Step)
	}
	if !slices.Equal(us1Step.BlockedEntries, []string{"HK02"}) {
		t.Fatalf("expected US01 BlockedEntries=[HK02], got %v", us1Step.BlockedEntries)
	}
	if !slices.Equal(us1Step.WouldHoldSubscriptions, []string{"main"}) {
		t.Fatalf("expected US01 WouldHoldSubscriptions=[main], got %v", us1Step.WouldHoldSubscriptions)
	}
	if us1Step.DrainRecommended || us1Step.DrainWarning == "" {
		t.Fatalf("expected US01 DrainRecommended=false with warning, got %+v", us1Step)
	}
	if !slices.ContainsFunc(us1Step.Commands, func(c string) bool { return strings.Contains(c, "xrayctl plan") }) ||
		!slices.ContainsFunc(us1Step.Commands, func(c string) bool { return strings.Contains(c, "xrayctl up --upgrade-core") }) {
		t.Fatalf("expected explicit plan + up --upgrade-core commands on US01, got %v", us1Step.Commands)
	}

	// TW01: CLI + Agent + Core all need upgrade -> action=upgrade, DrainRecommended=true, commands include drain, plan, up --upgrade-core, verify, undrain.
	tw1Step := byName["TW01"]
	if tw1Step.Wave != "relay" || tw1Step.Action != "upgrade" || !tw1Step.NeedsCLIUpgrade || !tw1Step.NeedsAgentRestart || !tw1Step.NeedsCoreUpgrade || !tw1Step.DrainRecommended {
		t.Fatalf("unexpected TW01 step: %+v", tw1Step)
	}
	if !slices.ContainsFunc(tw1Step.Commands, func(c string) bool { return strings.Contains(c, "mesh node drain TW01") }) ||
		!slices.ContainsFunc(tw1Step.Commands, func(c string) bool { return strings.Contains(c, "mesh node undrain TW01") }) {
		t.Fatalf("expected drain & undrain commands for TW01, got %v", tw1Step.Commands)
	}

	// HK01: already current.
	if st := byName["HK01"]; st.Wave != "entry" || st.Action != "current" || len(st.Commands) != 0 {
		t.Fatalf("unexpected HK01 step: %+v", st)
	}

	// OnlyNode filter keeps exact full-cluster impact calculation.
	filteredIn := in
	filteredIn.OnlyNode = "US01"
	filtered := BuildUpgradePlan(filteredIn)
	if filtered.TotalSteps != 1 || filtered.Steps[0].NodeName != "US01" || filtered.Steps[0].Order != 1 {
		t.Fatalf("unexpected filtered plan: %+v", filtered)
	}
	if !slices.Equal(filtered.Steps[0].BlockedEntries, []string{"HK02"}) {
		t.Fatalf("filtered US01 lost full-cluster BlockedEntries: %+v", filtered.Steps[0])
	}

	// Single-exit cluster simulation must detect WouldEmptySubscriptions + BlockedEntries and set DrainRecommended=false.
	singleSpec := ClusterSpec{
		APIVersion: APIVersion,
		Kind:       KindClusterSpec,
		Subscriptions: []SubscriptionSpec{{
			Name:   "solo",
			Format: "universal",
			Routes: []RouteRule{{
				Kind:  "relay",
				Entry: SelectorSpec{Nodes: []string{"HK02"}, Protocol: ProtoVLESS},
				Exit:  &SelectorSpec{Nodes: []string{"US01"}, Protocol: ProtoVLESS},
			}},
		}},
	}
	soloRecs := []ClusterNodeRecord{hk2, us1}
	soloCompiled, err := CompileWithRevoked(singleSpec, "cl-solo", soloRecs, nil, 1, nil)
	if err != nil {
		t.Fatalf("solo CompileWithRevoked: %v", err)
	}
	for i := range soloRecs {
		soloRecs[i].DesiredSpec = soloCompiled.NodeSpecs[soloRecs[i].NodeID]
	}
	soloSim := SimulateNodeDrain(UpgradePlanInput{
		Now:       now,
		ClusterID: "cl-solo",
		Spec:      &singleSpec,
		Records:   soloRecs,
	}, "US01", true)
	if soloSim.DrainRecommended {
		t.Fatalf("expected DrainRecommended=false for single-exit cluster, got %+v", soloSim)
	}
	if !slices.Equal(soloSim.BlockedEntries, []string{"HK02"}) || !slices.Equal(soloSim.WouldEmptySubscriptions, []string{"solo"}) {
		t.Fatalf("expected BlockedEntries=[HK02] and WouldEmptySubscriptions=[solo], got %+v", soloSim)
	}

	// Undrain simulation previews restoring a drained node.
	drainedSoloRecs := slices.Clone(soloRecs)
	drainedSoloRecs[1].MaintenanceDrain = true
	undrainSim := SimulateNodeDrain(UpgradePlanInput{
		Now:       now,
		ClusterID: "cl-solo",
		Spec:      &singleSpec,
		Records:   drainedSoloRecs,
	}, "US01", false)
	if !undrainSim.CurrentlyDrained || undrainSim.TargetDrain {
		t.Fatalf("unexpected undrain sim flags: %+v", undrainSim)
	}
	if !slices.Equal(undrainSim.DependentEntries, []string{"HK02"}) || !slices.Equal(undrainSim.ImpactedSubscriptions, []string{"solo"}) {
		t.Fatalf("expected undrain sim to show restored HK02 & solo, got %+v", undrainSim)
	}
	if len(undrainSim.BlockedEntries) != 0 || len(undrainSim.WouldEmptySubscriptions) != 0 {
		t.Fatalf("expected undrain sim to clear blocked/empty risks, got %+v", undrainSim)
	}
}

func TestVerifyUpgradeNode(t *testing.T) {
	baseRec := ClusterNodeRecord{
		NodeID:     "id-us01",
		NodeName:   "US01",
		Role:       RoleExit,
		LeaseState: LeaseReady,
		Status: NodeStatus{
			Software:      SoftwareVersion{Version: "v1.12.0", CoreVersion: "26.12.22", BuildNumber: "10", GitCommit: strings.Repeat("a", 40)},
			AgentSoftware: SoftwareVersion{Version: "v1.12.0", CoreVersion: "26.12.22", BuildNumber: "10", GitCommit: strings.Repeat("a", 40)},
			SyncPhase:     PhaseConverged,
			AppliedGen:    5,
			AppliedHash:   "h5",
		},
		DesiredSpec: NodeSpec{DesiredGen: 5, DesiredHash: "h5"},
	}

	// 1. Fully ready node.
	vOK := VerifyUpgradeNode(baseRec, PhaseConverged, "v1.12.0", "26.12.22", false)
	if !vOK.Ready || len(vOK.Issues) != 0 {
		t.Fatalf("expected Ready=true, got %+v", vOK)
	}

	// 2. Drained node that finished upgrading -> Ready=true with Drained=true & undrain hint.
	drainedRec := baseRec
	drainedRec.MaintenanceDrain = true
	plan := BuildUpgradePlan(UpgradePlanInput{
		Records: []ClusterNodeRecord{drainedRec}, TargetVersion: "v1.12.0", TargetCoreVersion: "26.12.22",
	})
	if len(plan.Steps) != 1 || plan.Steps[0].Action != "current" || len(plan.Steps[0].Commands) != 2 ||
		!strings.Contains(plan.Steps[0].Commands[0], "upgrade verify --node US01") ||
		!strings.Contains(plan.Steps[0].Commands[1], "node undrain US01") {
		t.Fatal("a current drained node must be verified before undrain")
	}
	vDrained := VerifyUpgradeNode(drainedRec, PhaseConverged, "v1.12.0", "26.12.22", false)
	if !vDrained.Ready || !vDrained.Drained {
		t.Fatalf("expected drained upgraded node Ready=true Drained=true, got %+v", vDrained)
	}
	if !slices.ContainsFunc(vDrained.NextSteps, func(s string) bool { return strings.Contains(s, "mesh node undrain US01") }) {
		t.Fatalf("expected undrain hint in NextSteps, got %v", vDrained.NextSteps)
	}

	// 3. Core skew rejected by default, accepted with allowCoreSkew=true.
	coreSkewRec := baseRec
	coreSkewRec.Status.Software.CoreVersion = "26.11.9"
	if v := VerifyUpgradeNode(coreSkewRec, PhaseConverged, "v1.12.0", "26.12.22", false); v.Ready {
		t.Fatalf("expected core skew to fail when allowCoreSkew=false, got %+v", v)
	}
	if v := VerifyUpgradeNode(coreSkewRec, PhaseConverged, "v1.12.0", "26.12.22", true); !v.Ready {
		t.Fatalf("expected core skew to pass when allowCoreSkew=true, got %+v", v)
	}

	// 4. AgentMismatch or unknown AgentSoftware fails.
	mismatchRec := baseRec
	mismatchRec.Status.AgentBinaryChanged = true
	if v := VerifyUpgradeNode(mismatchRec, PhaseConverged, "v1.12.0", "26.12.22", false); v.Ready || !v.AgentMismatch {
		t.Fatalf("expected AgentBinaryChanged to fail verification, got %+v", v)
	}
	unknownAgentRec := baseRec
	unknownAgentRec.Status.AgentSoftware = SoftwareVersion{}
	if v := VerifyUpgradeNode(unknownAgentRec, PhaseConverged, "v1.12.0", "26.12.22", false); v.Ready {
		t.Fatalf("expected unknown AgentSoftware to fail verification, got %+v", v)
	}

	// 5. TargetWarning, non-Ready lease, non-Converged phase all fail.
	warnRec := baseRec
	warnRec.UnseenGen = 5
	warnRec.Status.SeenGen = 4
	warnRec.Status.AppliedGen = 4
	warnRec.DigestFailures = receiptThreshold
	if v := VerifyUpgradeNode(warnRec, PhaseConverged, "v1.12.0", "26.12.22", false); v.Ready || v.TargetWarning != "spec_digest_mismatch" {
		t.Fatalf("expected spec_digest_mismatch to fail verification, got %+v", v)
	}

	suspectRec := baseRec
	suspectRec.LeaseState = LeaseSuspect
	if v := VerifyUpgradeNode(suspectRec, PhaseDegraded, "v1.12.0", "26.12.22", false); v.Ready {
		t.Fatalf("expected Suspect/Degraded node to fail verification, got %+v", v)
	}

	// 6. RoleNone pure control plane with empty CoreVersion passes.
	cpNone := baseRec
	cpNone.Role = RoleNone
	cpNone.Status.Software.CoreVersion = ""
	if v := VerifyUpgradeNode(cpNone, PhaseConverged, "v1.12.0", "26.12.22", false); !v.Ready {
		t.Fatalf("expected RoleNone CP with empty CoreVersion to pass, got %+v", v)
	}
}

func TestMaintenanceDrainRollbackOnStateSaveFailure(t *testing.T) {
	srv, dir, _, _ := newTestDrainClusterServer(t, RoleEntry)

	// Make saving cluster_state.json fail deterministically without relying on root/chmod:
	// point StatePath at a non-empty directory so os.Rename fails with EISDIR/ENOTEMPTY.
	origStatePath := srv.StatePath
	blockerDir := filepath.Join(dir, "state-dir-blocker")
	if err := os.MkdirAll(filepath.Join(blockerDir, "keep"), 0700); err != nil {
		t.Fatalf("mkdir blocker: %v", err)
	}
	srv.StatePath = blockerDir
	// Keep stateInfo in sync with blockerDir? syncDiskChangesLocked checks IsRegular on StatePath,
	// so trigger rollback inside saveDrainChangeLocked directly.
	srv.StatePath = origStatePath
	srv.mu.Lock()
	// Verify saveDrainChangeLocked rolls back RootTrust if saveStateLockedNoFlock fails.
	srv.StatePath = blockerDir
	rec := srv.state.Nodes["node-us01"]
	rec.MaintenanceDrain = true
	err := srv.saveDrainChangeLocked(rec)
	srv.StatePath = origStatePath
	srv.mu.Unlock()
	if err == nil {
		t.Fatal("expected saveDrainChangeLocked to fail when StatePath is a directory")
	}
	trust, loadErr := LoadRootTrust(dir)
	if loadErr != nil {
		t.Fatalf("LoadRootTrust after rollback: %v", loadErr)
	}
	if trust.DrainedNodes["node-us01"] {
		t.Fatalf("expected RootTrust.DrainedNodes rolled back on state save failure, got %+v", trust.DrainedNodes)
	}
}

func TestMaintenanceDrainAgentDaemonAndIssuerEnforcement(t *testing.T) {
	srv, dir, ca, keys := newTestDrainClusterServer(t, RoleEntry)

	// Persist AgentIdentity so NewAgentControlPlane (s.remoteSigner != nil) can run authorizeStoredTargets.
	if err := SaveAgentIdentity(dir, AgentIdentity{
		ClusterID:      ca.ClusterID,
		NodeID:         "node-cp",
		NodeName:       "HK01",
		Role:           RoleEntry,
		IsControlPlane: true,
		ControlPlanes:  srv.StateSnapshot().ControlPlanes,
		CACertPEM:      ca.CertPEM,
	}); err != nil {
		t.Fatalf("SaveAgentIdentity: %v", err)
	}

	if _, err := srv.SetNodeMaintenanceDrain("US01", true, "rolling"); err != nil {
		t.Fatalf("SetNodeMaintenanceDrain: %v", err)
	}

	// 1. Daemon with remoteSigner != nil can reload legitimately drained cluster_state.json
	// without needing read access to root_trust.json (no cluster.yaml present here).
	agentSrv, err := NewAgentControlPlane(dir, NewUnixSocketIssuerClient(filepath.Join(dir, "unused.sock")), ca.CertPEM)
	if err != nil {
		t.Fatalf("NewAgentControlPlane failed to load legitimately drained state: %v", err)
	}
	if !agentSrv.StateSnapshot().Nodes["node-us01"].MaintenanceDrain {
		t.Fatal("expected NewAgentControlPlane to preserve MaintenanceDrain=true from disk")
	}

	// 2. RootIssuer.signTargets accepts legitimately drained state and rejects tampered MaintenanceDrain.
	issuer := &RootIssuer{MeshDir: dir}
	legitSt := srv.StateSnapshot()
	if _, err := issuer.signTargets(targetRequest{State: legitSt}, keys); err != nil {
		t.Fatalf("RootIssuer.signTargets rejected legitimate drained state: %v", err)
	}

	tampered := srv.StateSnapshot()
	u := tampered.Nodes["node-us01"]
	u.MaintenanceDrain = false
	tampered.Nodes["node-us01"] = u
	if _, err := issuer.signTargets(targetRequest{State: tampered}, keys); err == nil || !strings.Contains(err.Error(), "节点维护排空状态与控制机最近授权不一致") {
		t.Fatalf("RootIssuer.signTargets must reject tampered MaintenanceDrain, got %v", err)
	}
}
