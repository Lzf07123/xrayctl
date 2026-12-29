package mesh

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRouteIDDeterministicAndDisambiguation(t *testing.T) {
	k1 := SemanticRouteKey{EntryNodeID: "node-hk01", EntryProtocol: ProtoVLESS, ExitKind: "direct", ExitKey: DirectRoute, ExitProtocol: "direct"}
	k2 := SemanticRouteKey{EntryNodeID: "node-hk01", EntryProtocol: ProtoHy2, ExitKind: "direct", ExitKey: DirectRoute, ExitProtocol: "direct"}
	id1 := RouteID(k1)
	if !strings.HasPrefix(id1, "rt-") || len(id1) != 13 {
		t.Fatalf("unexpected RouteID format: %q", id1)
	}
	if id1 != RouteID(k1) {
		t.Fatal("RouteID is not deterministic")
	}
	ids := DisambiguateRouteIDs([]SemanticRouteKey{k1, k2, k1})
	if len(ids) != 2 || ids[k1] == ids[k2] {
		t.Fatalf("unexpected disambiguated IDs: %+v", ids)
	}
}

func TestLocalRouteObservationStoreHistoryAndValidity(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	store := LocalRouteObservationStore{Version: 1, NodeID: "node-hk01", ProbeEnabled: true}
	key := SemanticRouteKey{EntryNodeID: "node-hk01", EntryProtocol: ProtoVLESS, ExitKind: "mesh", ExitKey: "node-tw01", ExitProtocol: ProtoVLESS}
	meta := RouteTargetMeta{Key: key, TargetVersion: "ver-a", PeerGen: 2}

	// Record 15 samples -> ring buffer stays bounded at 12.
	for i := range 15 {
		store.RecordValidSample(meta, RouteSample{
			CheckedAt:   now.Add(time.Duration(i) * time.Minute),
			Source:      SampleSourceProbe,
			Passed:      true,
			HandshakeMs: int64(20 + i),
		})
	}
	rec := store.Routes[key.String()]
	if len(rec.Samples) != MaxRouteSamplesPerRoute {
		t.Fatalf("expected %d samples, got %d", MaxRouteSamplesPerRoute, len(rec.Samples))
	}
	if rec.ConsecutiveFailures != 0 || rec.LastResult != "pass" || rec.LastHandshakeMs != 34 {
		t.Fatalf("unexpected pass state: %+v", rec)
	}

	// Infra error must NOT increment ConsecutiveFailures or sample count.
	store.RecordInfraError(meta, "preparation_failed", now.Add(16*time.Minute))
	rec = store.Routes[key.String()]
	if rec.ConsecutiveFailures != 0 || len(rec.Samples) != MaxRouteSamplesPerRoute || rec.LastInfraError != "preparation_failed" {
		t.Fatalf("infra error corrupted failure streak or samples: %+v", rec)
	}

	// First valid failure -> Suspect (ConsecutiveFailures = 1).
	store.RecordValidSample(meta, RouteSample{
		CheckedAt: now.Add(17 * time.Minute), Source: SampleSourceProbe, Passed: false,
		Stage: StageUpstreamAuth, Reason: "upstream_auth_failed",
	})
	rec = store.Routes[key.String()]
	if rec.ConsecutiveFailures != 1 || rec.LastStage != StageUpstreamAuth || rec.LastReason != "upstream_auth_failed" {
		t.Fatalf("first failure not recorded cleanly: %+v", rec)
	}

	// Second valid failure -> Unhealthy (ConsecutiveFailures = 2).
	store.RecordValidSample(meta, RouteSample{
		CheckedAt: now.Add(19 * time.Minute), Source: SampleSourceProbe, Passed: false,
		Stage: StageTargetAccess, Reason: "timeout",
	})
	rec = store.Routes[key.String()]
	if rec.ConsecutiveFailures != 2 || rec.LastReason != "timeout" {
		t.Fatalf("second failure not recorded cleanly: %+v", rec)
	}

	// Recovery clears failure streak.
	store.RecordValidSample(meta, RouteSample{
		CheckedAt: now.Add(21 * time.Minute), Source: SampleSourceVerify, Passed: true, HandshakeMs: 42,
	})
	rec = store.Routes[key.String()]
	if rec.ConsecutiveFailures != 0 || rec.LastResult != "pass" || rec.LastStage != "" || rec.LastReason != "" {
		t.Fatalf("recovery did not reset failure streak: %+v", rec)
	}

	// TargetVersion change (credential rotation / grant change) invalidates old history.
	rotatedMeta := RouteTargetMeta{Key: key, TargetVersion: "ver-b", PeerGen: 3}
	store.SyncActiveRoutes([]RouteTargetMeta{rotatedMeta}, now.Add(22*time.Minute))
	if _, ok := store.Routes[key.String()]; ok {
		t.Fatal("SyncActiveRoutes retained stale sample after TargetVersion changed")
	}
}

func TestSelectNextProbeRouteBudgetAndAntiStarvation(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	mk := func(exit string) RouteTargetMeta {
		return RouteTargetMeta{
			Key:           SemanticRouteKey{EntryNodeID: "hk01", EntryProtocol: ProtoVLESS, ExitKind: "mesh", ExitKey: exit, ExitProtocol: ProtoVLESS},
			TargetVersion: "v1",
		}
	}
	a, b, c := mk("exit-a"), mk("exit-b"), mk("exit-c")
	active := []RouteTargetMeta{a, b, c}
	store := LocalRouteObservationStore{Version: 1, NodeID: "hk01", ProbeEnabled: true}

	// All unchecked -> deterministic first key.
	sel, isRecheck, ok := store.SelectNextProbeRoute(active, now)
	if !ok || isRecheck || sel.Key != a.Key {
		t.Fatalf("expected unchecked exit-a, got %+v recheck=%v ok=%v", sel, isRecheck, ok)
	}

	// Mark all recently checked (<10m): none due -> skip.
	store.RecordValidSample(a, RouteSample{CheckedAt: now.Add(-2 * time.Minute), Source: SampleSourceProbe, Passed: true})
	store.RecordValidSample(b, RouteSample{CheckedAt: now.Add(-3 * time.Minute), Source: SampleSourceProbe, Passed: true})
	store.RecordValidSample(c, RouteSample{CheckedAt: now.Add(-4 * time.Minute), Source: SampleSourceProbe, Passed: true})
	if _, _, ok := store.SelectNextProbeRoute(active, now); ok {
		t.Fatal("expected skip when no route reached min interval or suspect state")
	}

	// Make a Suspect and b due (>=10m). First slot prioritizes Suspect recheck.
	store.RecordValidSample(a, RouteSample{CheckedAt: now.Add(-1 * time.Minute), Source: SampleSourceProbe, Passed: false, Stage: StageTargetAccess, Reason: "timeout"})
	recB := store.Routes[b.Key.String()]
	recB.LastCheckedAt = now.Add(-12 * time.Minute)
	store.Routes[b.Key.String()] = recB

	sel, isRecheck, ok = store.SelectNextProbeRoute(active, now)
	if !ok || !isRecheck || sel.Key != a.Key {
		t.Fatalf("expected suspect recheck for exit-a, got %+v recheck=%v ok=%v", sel, isRecheck, ok)
	}

	// If previous slot already ran a recheck, alternate to regular due route b (anti-starvation).
	store.LastProbeWasRecheck = true
	sel, isRecheck, ok = store.SelectNextProbeRoute(active, now)
	if !ok || isRecheck || sel.Key != b.Key {
		t.Fatalf("expected anti-starvation regular slot for exit-b, got %+v recheck=%v ok=%v", sel, isRecheck, ok)
	}
}

func TestHeartbeatObservationBoundsCorruptionAndMixedVersion(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "ca.key.json"), MarshalPrettyJSON(ca), 0600); err != nil {
		t.Fatal(err)
	}
	pub, _, keyPEM, nodeID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveRootTrust(dir, RootTrust{
		ClusterID:      ca.ClusterID,
		NodeID:         nodeID,
		NodeName:       "HK01",
		IsControlPlane: true,
		CACertPEM:      ca.CertPEM,
		SavedAt:        now,
	}); err != nil {
		t.Fatal(err)
	}
	keys, err := InitControlKeys(dir, ca)
	if err != nil {
		t.Fatal(err)
	}
	if err := InitRevokedStore(filepath.Join(dir, "revoked.json")); err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := IssueNodeCertificate(ca, pub, nodeID, "HK01", RoleEntry, CertValidity)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewControlPlaneServer(dir, &RootIssuer{MeshDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	srv.Now = func() time.Time { return now }
	if err := srv.InitState(ClusterState{
		ClusterID: ca.ClusterID,
		SpecGen:   1,
		NextSeq:   map[string]int{"HK": 2},
		UsedNames: map[string]bool{"HK01": true},
		Nodes: map[string]ClusterNodeRecord{
			nodeID: {
				NodeID: nodeID, NodeName: "HK01", Region: "HK", Role: RoleEntry,
				LeaseState: LeaseReady, JoinedAt: now, LastHeartbeat: now,
				Status: NodeStatus{NodeID: nodeID, NodeName: "HK01", Role: RoleEntry, Host: "203.0.113.10", Port: 443, SNI: "tls.example.com", SyncPhase: PhaseConverged},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := ListenAndServeControlPlane(ctx, 0, keys.TLSCert, keys.TLSKey, ca.CertPEM, srv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	mtlsClient, err := NewMTLSClient(certPEM, keyPEM, ca.CertPEM, directLoopbackDial(ln.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer mtlsClient.Close()

	baseStatus := NodeStatus{NodeID: nodeID, NodeName: "HK01", Role: RoleEntry, Host: "203.0.113.10", Port: 443, SNI: "tls.example.com", SyncPhase: PhaseConverged}

	// 1. Old member with nil RouteObservations succeeds cleanly.
	if _, err := mtlsClient.Heartbeat(ctx, HeartbeatRequest{Status: baseStatus}); err != nil {
		t.Fatalf("old member heartbeat failed: %v", err)
	}

	// 2. Corrupt route_observe_cache.json must NOT break heartbeats.
	if err := os.WriteFile(RouteObservationCachePath(dir), []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	key := SemanticRouteKey{EntryNodeID: nodeID, EntryProtocol: ProtoVLESS, ExitKind: "direct", ExitKey: DirectRoute, ExitProtocol: "direct"}
	forgedKey := SemanticRouteKey{EntryNodeID: "other-node", EntryProtocol: ProtoVLESS, ExitKind: "direct", ExitKey: DirectRoute, ExitProtocol: "direct"}
	rep := &RouteObservationReport{
		Version: 1, NodeID: nodeID, ProbeEnabled: true, ActiveRouteCount: 1, GeneratedAt: now,
		Routes: []RouteObservationSummary{
			{Key: key, TargetVersion: "v1", LastSource: SampleSourceProbe, LastResult: "fail", LastCheckedAt: now, LastFailureAt: now, ConsecutiveFailures: 1, LastStage: StageTargetAccess, LastReason: "timeout", SamplePassed: 0, SampleTotal: 1},
			{Key: forgedKey, TargetVersion: "v1", LastSource: SampleSourceProbe, LastResult: "fail", LastCheckedAt: now, ConsecutiveFailures: 5},
		},
	}
	stateBefore := srv.StateSnapshot()
	if _, err := mtlsClient.Heartbeat(ctx, HeartbeatRequest{Status: baseStatus, RouteObservations: rep}); err != nil {
		t.Fatalf("heartbeat failed with corrupted cache: %v", err)
	}
	stateAfter := srv.StateSnapshot()
	if stateAfter.SpecGen != stateBefore.SpecGen {
		t.Fatalf("observation update bumped SpecGen from %d to %d", stateBefore.SpecGen, stateAfter.SpecGen)
	}
	cache, err := LoadRouteObservationCache(dir)
	if err != nil {
		t.Fatalf("cache did not recover: %v", err)
	}
	gotNode := cache.Nodes[nodeID]
	if len(gotNode.Routes) != 1 || gotNode.Routes[0].Key != key || !gotNode.Truncated {
		t.Fatalf("forged cross-node route was not rejected/marked truncated: %+v", gotNode)
	}

	// 3. Duplicate heartbeat with identical observation emits zero duplicate events.
	eventsBefore, _ := srv.Events.Query(EventFilter{})
	if _, err := mtlsClient.Heartbeat(ctx, HeartbeatRequest{Status: baseStatus, RouteObservations: rep}); err != nil {
		t.Fatalf("duplicate heartbeat failed: %v", err)
	}
	eventsAfter, _ := srv.Events.Query(EventFilter{})
	if len(eventsAfter) != len(eventsBefore) {
		t.Fatalf("duplicate heartbeat emitted extra events: before=%d after=%d", len(eventsBefore), len(eventsAfter))
	}

	// 4. Oversized >128 route summary is truncated cleanly while preserving heartbeat & unhealthy priority.
	bigStore := LocalRouteObservationStore{Version: 1, NodeID: nodeID, ProbeEnabled: true, Routes: map[string]LocalRouteRecord{}}
	for i := range 160 {
		k := SemanticRouteKey{EntryNodeID: nodeID, EntryProtocol: ProtoVLESS, ExitKind: "static", ExitKey: fmt.Sprintf("up-%03d", i), ExitProtocol: ProtoVLESS}
		m := RouteTargetMeta{Key: k, TargetVersion: "v1"}
		if i == 155 {
			bigStore.RecordValidSample(m, RouteSample{CheckedAt: now, Source: SampleSourceProbe, Passed: false, Stage: StageTargetAccess, Reason: "timeout"})
			bigStore.RecordValidSample(m, RouteSample{CheckedAt: now.Add(time.Minute), Source: SampleSourceProbe, Passed: false, Stage: StageTargetAccess, Reason: "timeout"})
		} else {
			bigStore.RecordValidSample(m, RouteSample{CheckedAt: now, Source: SampleSourceProbe, Passed: true, HandshakeMs: 25})
		}
	}
	bigRep := BuildObservationReport(bigStore, 160, now)
	if !bigRep.Truncated || len(bigRep.Routes) > MaxRouteObservationsPerNode {
		t.Fatalf("expected truncated <=128 report, got truncated=%v len=%d", bigRep.Truncated, len(bigRep.Routes))
	}
	foundUnhealthy := false
	for _, r := range bigRep.Routes {
		if r.Key.ExitKey == "up-155" {
			foundUnhealthy = true
			break
		}
	}
	if !foundUnhealthy {
		t.Fatal("truncation dropped high-priority unhealthy route")
	}
	fitted := fitObservationReportToHeartbeat(HeartbeatRequest{Status: baseStatus}, &bigRep)
	if fitted == nil {
		t.Fatal("fitted report unexpectedly nil")
	}
	raw, _ := json.Marshal(HeartbeatRequest{Status: baseStatus, RouteObservations: fitted})
	if len(raw) > maxHeartbeatBodyBytes {
		t.Fatalf("fitted heartbeat exceeds limit: %d", len(raw))
	}
}

func TestBuildClusterRouteReportHK01SG01BaselineScenario(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	spec, err := ParseClusterSpec([]byte(`
apiVersion: xrayctl/v1
kind: ClusterSpec
staticUpstreams:
  - name: US-ISP
    protocol: vless
    secretRef: us-isp-v1
  - name: JP-ISP
    protocol: hy2
    secretRef: jp-isp-v1
subscriptions:
  - name: static-only
    format: uri
    routes:
      - kind: static
        entry:
          nodes: [HK01, SG01]
          protocol: vless
        upstreams: [US-ISP]
      - kind: static
        entry:
          nodes: [SG01]
          protocols: [vless, hy2]
        upstreams: [JP-ISP]
`))
	if err != nil {
		t.Fatal(err)
	}
	hkRec := ClusterNodeRecord{
		NodeID: "id-hk01", NodeName: "HK01", Region: "HK", Role: RoleEntry, LeaseState: LeaseReady,
		Status: NodeStatus{NodeID: "id-hk01", NodeName: "HK01", Role: RoleEntry, Host: "203.0.113.10", Port: 443, SyncPhase: PhaseConverged},
	}
	sgRec := ClusterNodeRecord{
		NodeID: "id-sg01", NodeName: "SG01", Region: "SG", Role: RoleEntry, LeaseState: LeaseReady,
		Status: NodeStatus{NodeID: "id-sg01", NodeName: "SG01", Role: RoleEntry, Host: "203.0.113.11", Port: 443, Hy2Enabled: true, Hy2Port: 443, SyncPhase: PhaseConverged},
	}

	// Step 1: Compile baseline when both HK01 and SG01 are Ready (4 routes).
	baselineCompiled, err := Compile(spec, "cluster-1", []ClusterNodeRecord{hkRec, sgRec}, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	baseKeys := make([]SemanticRouteKey, 0, 4)
	for _, d := range baselineCompiled.Subscriptions["static-only"].DesiredRoutes {
		baseKeys = append(baseKeys, d.Key)
	}
	if len(baseKeys) != 4 {
		t.Fatalf("expected 4 baseline routes, got %d", len(baseKeys))
	}

	// Step 2: SG01 goes offline; HK01 reports and passes verification on its 1 route.
	hkGrant := baselineCompiled.NodeSpecs["id-hk01"].StaticUpstreams[0].Grant
	hkRec.DesiredSpec = baselineCompiled.NodeSpecs["id-hk01"]
	hkRec.Status.AppliedGen = hkRec.DesiredSpec.DesiredGen
	hkRec.Status.AppliedHash = hkRec.DesiredSpec.DesiredHash
	hkRouteKey := SemanticRouteKey{EntryNodeID: "id-hk01", EntryProtocol: ProtoVLESS, ExitKind: ClusterStatic, ExitKey: "US-ISP", ExitProtocol: ProtoVLESS}
	hkRec.Status.PublishedRoutes = []PublishedRoute{{
		StaticGrant: hkGrant, StaticRef: "us-isp-v1",
		EntryNodeID: "id-hk01", EntryNodeName: "HK01", EntryRole: RoleEntry, EntryProtocol: ProtoVLESS,
		ExitKind: ClusterStatic, ExitKey: "US-ISP", ExitNodeName: "US-ISP", ExitProtocol: ProtoVLESS,
		UpstreamName: "US-ISP", DisplayName: "xrayctl-HK01VtoUS01V-a1B2",
		Host: "203.0.113.10", Port: 443, SNI: "tls.example.com", UUID: "11111111-1111-4111-8111-111111111111", PublicKey: "pub", ShortID: "01020304",
	}}
	sgRec.LeaseState = LeaseOffline
	sgRec.Status.SyncPhase = PhaseOffline
	sgRec.Status.PublishedRoutes = nil

	curCompiled, err := Compile(spec, "cluster-1", []ClusterNodeRecord{hkRec, sgRec}, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	hkRec.DesiredSpec = curCompiled.NodeSpecs["id-hk01"]
	hkRec.Status.AppliedGen = hkRec.DesiredSpec.DesiredGen
	hkRec.Status.AppliedHash = hkRec.DesiredSpec.DesiredHash
	hkRec.Status.PublishedRoutes[0].StaticGrant = hkRec.DesiredSpec.StaticUpstreams[0].Grant

	cache := RouteObservationCache{
		Version: 1,
		Nodes: map[string]RouteObservationReport{
			"id-hk01": {
				Version: 1, NodeID: "id-hk01", ProbeEnabled: true, ActiveRouteCount: 1, GeneratedAt: now,
				Routes: []RouteObservationSummary{{
					Key: hkRouteKey, TargetVersion: "tv1", StaticGrant: hkRec.DesiredSpec.StaticUpstreams[0].Grant, StaticRef: "us-isp-v1",
					LastSource: SampleSourceProbe, LastResult: "pass", LastCheckedAt: now.Add(-2 * time.Minute), LastSuccessAt: now.Add(-2 * time.Minute),
					SamplePassed: 4, SampleTotal: 4, LastHandshakeMs: 38, AvgHandshakeMs: 41,
				}},
			},
		},
	}

	rollout := BuildRolloutSummary(curCompiled, []ClusterNodeRecord{hkRec, sgRec}, nil)
	report := BuildClusterRouteReport(ClusterRouteReportInput{
		Spec:        &spec,
		Compiled:    curCompiled,
		AllRecords:  []ClusterNodeRecord{hkRec, sgRec},
		RolloutSubs: rollout.Subscriptions,
		Baselines: map[string]SubscriptionBaseline{
			"static-only": {Revision: 1, CreatedAt: now.Add(-time.Hour), Routes: baseKeys},
		},
		BaselineNodes: map[string]string{"id-hk01": "HK01", "id-sg01": "SG01"},
		Cache:         cache,
		Now:           now,
	})

	exp := report.Subscriptions["static-only"]
	if exp.BaselineCount != 4 || exp.MatchedCount != 1 || exp.ReportedCount != 1 || exp.FreshHealthyCount != 1 || exp.OutputCount != 1 {
		t.Fatalf("unexpected static-only counts: %+v", exp)
	}
	if exp.BaselineCoveragePct == nil || *exp.BaselineCoveragePct != 25.0 || len(exp.MissingFromBaseline) != 3 {
		t.Fatalf("expected 25%% baseline coverage and 3 missing routes, got pct=%v missing=%+v", exp.BaselineCoveragePct, exp.MissingFromBaseline)
	}
	for _, m := range exp.MissingFromBaseline {
		if m.Reason != "entry_node_offline" {
			t.Fatalf("expected entry_node_offline reason, got %+v", m)
		}
	}
	sgImpact := report.NodeImpacts["SG01"]
	if len(sgImpact.AlreadyMissingRoutes) != 3 || len(sgImpact.ImpactedSubscriptions) != 1 || sgImpact.ImpactedSubscriptions[0].AlreadyMissingRoutes != 3 {
		t.Fatalf("unexpected SG01 impact: %+v", sgImpact)
	}

	// Verify sample expiration transitions Healthy -> Stale while retaining last result.
	staleReport := BuildClusterRouteReport(ClusterRouteReportInput{
		Spec:        &spec,
		Compiled:    curCompiled,
		AllRecords:  []ClusterNodeRecord{hkRec, sgRec},
		RolloutSubs: rollout.Subscriptions,
		Cache:       cache,
		Now:         now.Add(2 * time.Hour),
	})
	var hkView ClusterRouteView
	for _, r := range staleReport.Routes {
		if r.Key == hkRouteKey {
			hkView = r
			break
		}
	}
	if hkView.HealthState != RouteHealthStale || hkView.LastResult != "pass" || hkView.LastHandshakeMs != 38 {
		t.Fatalf("expected Stale retaining pass evidence, got %+v", hkView)
	}

	// Verify grant mismatch invalidates historical success (cannot restore revoked authorization).
	badGrantCache := cache
	badGrantCache.Nodes = map[string]RouteObservationReport{
		"id-hk01": {
			Version: 1, NodeID: "id-hk01", ProbeEnabled: true, ActiveRouteCount: 1, GeneratedAt: now,
			Routes: []RouteObservationSummary{{
				Key: hkRouteKey, TargetVersion: "tv1", StaticGrant: 999999, StaticRef: "us-isp-v1",
				LastSource: SampleSourceProbe, LastResult: "pass", LastCheckedAt: now.Add(-1 * time.Minute),
			}},
		},
	}
	invalidGrantRep := BuildClusterRouteReport(ClusterRouteReportInput{
		Spec:        &spec,
		Compiled:    curCompiled,
		AllRecords:  []ClusterNodeRecord{hkRec, sgRec},
		RolloutSubs: rollout.Subscriptions,
		Cache:       badGrantCache,
		Now:         now,
	})
	for _, r := range invalidGrantRep.Routes {
		if r.Key == hkRouteKey && r.HealthState != RouteHealthUnknown {
			t.Fatalf("stale grant sample should yield Unknown, got %s", r.HealthState)
		}
	}
}

func directLoopbackDial(addr string) DialFunc {
	d := &net.Dialer{Timeout: 5 * time.Second}
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, network, addr)
	}
}
