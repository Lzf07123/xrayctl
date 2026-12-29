package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"xrayctl/internal/mesh"
)

func TestV110RouteObservabilityEndToEndAllAcceptanceScenarios(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Initialize control plane HK01 (--role entry) and worker TW01 (--role exit).
	cpRT, cpMgr, _ := newMockMeshRuntime(t, "203.0.113.10", "HK")
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry", "--json"); err != nil {
		t.Fatal(err)
	}

	// Start in-process control plane TLS listener for TW01 heartbeats.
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

	// ClusterSpec with BOTH VLESS and Hy2 routes, and ONE route shared by TWO subscriptions (sub-a & sub-b).
	specYAML := `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: sub-a
    format: uri
    routes:
      - kind: relay
        entry:
          nodes: [HK01]
          protocols: [vless, hy2]
        exit:
          nodes: [TW01]
          protocols: [vless]
  - name: sub-b
    format: uri
    routes:
      - kind: relay
        entry:
          nodes: [HK01]
          protocol: vless
        exit:
          nodes: [TW01]
          protocol: vless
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

	// Create join token and join TW01 as exit.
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
	twRT, _, _ := newMockMeshRuntime(t, "203.0.113.20", "TW")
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

	// Reconcile TW01 so it exports exit endpoints, then heartbeat to CP.
	if _, err := twRT.dep.reconcileMeshNode(twRT.statePath, true, true, twRT.subClient); err != nil {
		t.Fatal(err)
	}
	if _, _, err := twAgent.Step(ctx); err != nil {
		t.Fatal(err)
	}
	// Reload CP server state and re-apply spec so HK01 gets TW01 relay + Hy2 + baseline revision!
	if err := cpSrv.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}
	// Force a fresh revision baseline containing TW01 routes by updating spec (adding a harmless comment won't change digest,
	// so re-apply with updated maxRoutes or apply fresh spec once TW01 is joined).
	specYAML2 := strings.Replace(specYAML, "format: uri", "format: uri\n    maxRoutes: 10", 1)
	if err := os.WriteFile(specFile, []byte(specYAML2), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runMeshCapture(t, cpRT, "", "apply", "--file", specFile, "--json"); err != nil {
		t.Fatal(err)
	}

	// --- Scenario 8a: Route probe is OFF by default ---
	outcome, err := cpRT.runRouteProbe(time.Now().UTC())
	if err != nil || !outcome.Skipped || outcome.SkipReason != "probe_disabled" {
		t.Fatalf("expected probe_disabled by default, got %+v err=%v", outcome, err)
	}

	// Enable route probe via `mesh policy local --enable-route-probe` and verify timer units!
	cpRT.systemd = meshSystemd{
		unitDir: filepath.Dir(cpMgr.unit),
		ctl:     cpMgr.ctl,
	}
	polOut, err := runMeshCapture(t, cpRT, "", "policy", "local", "--enable-route-probe", "--json")
	if err != nil || !strings.Contains(polOut, `"route_probe_enabled": true`) {
		t.Fatalf("enable-route-probe failed: %v\n%s", err, polOut)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(cpMgr.unit), routeProbeTimer)); err != nil {
		t.Fatalf("expected %s unit file to be installed: %v", routeProbeTimer, err)
	}

	// --- Scenario 1 & 2: Node online, ONLY Hy2->TW01 route fails twice while VLESS passes; shared route probed once ---
	var probeCalls atomic.Int32
	failHy2 := true
	cpRT.dep.prepareVerify = func(_ context.Context, _, _ string) (routeVerifier, error) {
		return func(ctx context.Context, entry node) error {
			probeCalls.Add(1)
			recordHandshakeLatency(ctx, 27*time.Millisecond)
			if failHy2 && entry.remote != nil && strings.Contains(entry.Tag, "TW01") {
				// Fail only Hy2->TW01 while keeping VLESS->TW01, VLESS->direct, and Hy2->direct healthy.
				return context.DeadlineExceeded
			}
			return nil
		}, nil
	}

	// Run manual verify -> records 1 sample per unique route (4 unique paths on HK01:
	// VLESS->TW01, VLESS->direct, Hy2->TW01, Hy2->direct). VLESS->TW01 is referenced by
	// BOTH sub-a and sub-b yet probed ONLY ONCE (4 calls, not 5).
	probeCalls.Store(0)
	_, verifyErr := cpRT.dep.inspectCurrent(cpRT.statePath, false)
	if verifyErr == nil {
		t.Fatal("expected verify to report failure on Hy2->TW01 route")
	}
	if got := probeCalls.Load(); got != 4 {
		t.Fatalf("expected 4 unique route verifications (shared route probed once), got %d", got)
	}

	// After 1 failure, Hy2 route must be Suspect (not yet Unhealthy; no route_unhealthy alert yet!).
	routesOut, err := runMeshCapture(t, cpRT, "", "routes", "--issues", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var routesPayload struct {
		Routes []mesh.ClusterRouteView `json:"routes"`
	}
	if err := json.Unmarshal([]byte(routesOut), &routesPayload); err != nil {
		t.Fatal(err)
	}
	if len(routesPayload.Routes) != 1 || routesPayload.Routes[0].Key.EntryProtocol != mesh.ProtoHy2 || routesPayload.Routes[0].HealthState != mesh.RouteHealthSuspect {
		t.Fatalf("expected exactly 1 Suspect Hy2 route, got %+v", routesPayload.Routes)
	}
	hy2RouteID := routesPayload.Routes[0].RouteID

	// No route_unhealthy alert on first failure!
	alertsOut, _ := runMeshCapture(t, cpRT, "", "alerts", "--json")
	if strings.Contains(alertsOut, "route_unhealthy") {
		t.Fatalf("first failure should be Suspect, not route_unhealthy alert: %s", alertsOut)
	}

	// Trigger scheduled probe -> prioritizes Suspect Hy2 route recheck (budget = 1 route)!
	probeCalls.Store(0)
	recheckOutcome, err := cpRT.runRouteProbe(time.Now().UTC().Add(2 * time.Minute))
	if err != nil || !recheckOutcome.Executed || !recheckOutcome.IsRecheck || recheckOutcome.RouteID != hy2RouteID || recheckOutcome.Passed {
		t.Fatalf("expected prioritized Suspect recheck for %s, got %+v err=%v", hy2RouteID, recheckOutcome, err)
	}
	if probeCalls.Load() != 1 {
		t.Fatalf("single-route probe budget violated: %d calls", probeCalls.Load())
	}

	// After 2 consecutive failures: Hy2 is Unhealthy, VLESS stays Healthy, node stays Converged!
	unhealthyOut, err := runMeshCapture(t, cpRT, "", "routes", "--unhealthy", "--json")
	if err != nil || !strings.Contains(unhealthyOut, hy2RouteID) || !strings.Contains(unhealthyOut, `"Unhealthy"`) || !strings.Contains(unhealthyOut, `"timeout"`) {
		t.Fatalf("expected Unhealthy Hy2 route with timeout: %v\n%s", err, unhealthyOut)
	}
	// Verify `mesh explain --route` shows 3-dimensional state (Applied + Unhealthy + Included) and no credentials.
	explainRouteOut, err := runMeshCapture(t, cpRT, "", "explain", "--route", hy2RouteID)
	if err != nil || !strings.Contains(explainRouteOut, "Applied") || !strings.Contains(explainRouteOut, "Unhealthy") || !strings.Contains(explainRouteOut, "Included") || strings.Contains(explainRouteOut, "vless://") || strings.Contains(explainRouteOut, "hysteria2://") {
		t.Fatalf("unexpected explain --route output: %v\n%s", err, explainRouteOut)
	}
	// Verify BOTH sub-a and sub-b reflect the shared Healthy VLESS->TW01 route!
	for _, subName := range []string{"sub-a", "sub-b"} {
		expOut, err := runMeshCapture(t, cpRT, "", "explain", "--subscription", subName, "--json")
		if err != nil || !strings.Contains(expOut, `"fresh_healthy_count":`) || !strings.Contains(expOut, `"Healthy"`) {
			t.Fatalf("explain --subscription %s failed: %v\n%s", subName, err, expOut)
		}
	}

	// --- Scenario 6: Dashboard & metrics are read-only, trigger ZERO probes, and obey low-cardinality ---
	probeCalls.Store(0)
	v, err := cpRT.observeCluster()
	if err != nil {
		t.Fatal(err)
	}
	var dash dashboardState
	dash.keyWithRoutes('l', len(v.Nodes), len(v.RouteReport.Routes))
	routesPage := dash.render(v, nil, 110, 24)
	if !strings.Contains(routesPage, hy2RouteID) || !strings.Contains(routesPage, "Unhealthy") {
		t.Fatalf("dashboard routes page missing route health:\n%s", routesPage)
	}
	dash.keyWithRoutes('\n', len(v.Nodes), len(v.RouteReport.Routes))
	routeDetail := dash.render(v, nil, 110, 24)
	if !strings.Contains(routeDetail, "SUBSCRIPTIONS") {
		t.Fatalf("dashboard route detail missing subscriptions:\n%s", routeDetail)
	}
	metricsHandler := cpRT.metricsHandler()
	rec := httptest.NewRecorder()
	metricsHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	metricsBody := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(metricsBody, `xrayctl_mesh_routes{node="HK01",health="Unhealthy"} 1`) ||
		!strings.Contains(metricsBody, `xrayctl_mesh_node_route_probe_enabled{node="HK01"} 1`) ||
		!strings.Contains(metricsBody, `xrayctl_mesh_subscription_baseline_routes{subscription="sub-a"} 2`) ||
		strings.Contains(metricsBody, hy2RouteID) || strings.Contains(metricsBody, "203.0.113.") || strings.Contains(metricsBody, "vless://") {
		t.Fatalf("unexpected Prometheus metrics output:\n%s", metricsBody)
	}
	if probeCalls.Load() != 0 {
		t.Fatalf("read-only dashboard/metrics triggered %d probes", probeCalls.Load())
	}

	// --- Scenario 3: Planned maintenance impact (`mesh node describe TW01 --impact`) & exit offline correlation ---
	impactOut, err := runMeshCapture(t, cpRT, "", "node", "describe", "TW01", "--impact", "--json")
	if err != nil || !strings.Contains(impactOut, `"HK01"`) || !strings.Contains(impactOut, `"projected_impact_routes"`) || !strings.Contains(impactOut, `"sub-a"`) || !strings.Contains(impactOut, `"sub-b"`) {
		t.Fatalf("node describe TW01 --impact failed: %v\n%s", err, impactOut)
	}

	// Simulate TW01 going offline via TickLeases -> correlated single node_offline alert + baseline drop!
	if err := cpSrv.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}
	cpSrv.TickLeases(time.Now().UTC().Add(2 * time.Hour))
	alertsAfterOffline, err := runMeshCapture(t, cpRT, "", "alerts", "--json")
	if err == nil {
		t.Fatal("expected non-zero exit code when alerts active")
	}
	if !strings.Contains(alertsAfterOffline, `"code": "node_offline"`) || !strings.Contains(alertsAfterOffline, "影响 1 个入口、2 条线路、2 份订阅") || strings.Contains(alertsAfterOffline, `"code": "route_unhealthy"`) {
		t.Fatalf("expected correlated node_offline alert without redundant route_unhealthy spam:\n%s", alertsAfterOffline)
	}
	subAExplain, err := runMeshCapture(t, cpRT, "", "explain", "--subscription", "sub-a", "--json")
	if err != nil || !strings.Contains(subAExplain, `"baseline_count": 2`) || !strings.Contains(subAExplain, `"matched_count": 0`) || !strings.Contains(subAExplain, `"exit_node_offline"`) {
		t.Fatalf("explain --subscription sub-a after TW01 offline unexpected: %v\n%s", err, subAExplain)
	}

	// --- Scenario 4: Recovery + Tag edit preserves valid sample; failed deploy rollback does NOT pollute live sample ---
	// Verify HK01->direct is currently Healthy, and recover Hy2 verifier before tag edit.
	failHy2 = false
	beforeTag, err := runMeshCapture(t, cpRT, "", "routes", "--source", "direct", "--json")
	if err != nil || !strings.Contains(beforeTag, `"Healthy"`) {
		t.Fatalf("expected HK01 direct route Healthy before tag edit: %v\n%s", err, beforeTag)
	}
	// Change display tag (forwarding & credentials unchanged) -> sample MUST remain Healthy!
	// Even without running verify (direct-only or tag edit), TargetVersion is unchanged so samples survive.
	if _, err := cpRT.dep.up(request{options: options{path: cpRT.statePath}, edit: "tag add", tags: []string{"edge-a"}}); err != nil {
		t.Fatal(err)
	}
	afterTag, err := runMeshCapture(t, cpRT, "", "routes", "--source", "direct", "--json")
	if err != nil || !strings.Contains(afterTag, `"Healthy"`) {
		t.Fatalf("tag/display-name change unexpectedly invalidated Healthy sample: %v\n%s", err, afterTag)
	}

	// Candidate deploy that fails verification & rolls back must NOT overwrite Healthy observation!
	cpRT.dep.prepareVerify = func(_ context.Context, _, _ string) (routeVerifier, error) {
		return func(context.Context, node) error { return errors.New("candidate failure") }, nil
	}
	if _, err := cpRT.dep.up(request{options: options{path: cpRT.statePath, rotatePort: true}}); err == nil {
		t.Fatal("expected candidate port rotation deploy to fail verification and roll back")
	}
	afterRollback, err := runMeshCapture(t, cpRT, "", "routes", "--source", "direct", "--json")
	if err != nil || !strings.Contains(afterRollback, `"Healthy"`) {
		t.Fatalf("failed rolled-back candidate polluted live Healthy observation: %v\n%s", err, afterRollback)
	}

	// --- Scenario 7: Target DNS prep failure / verifier failure / lock contention do NOT increment ConsecutiveFailures ---
	cpRT.dep.prepareVerify = func(_ context.Context, _, _ string) (routeVerifier, error) {
		return nil, errors.New("dns lookup failed")
	}
	infraOut, err := cpRT.runRouteProbe(time.Now().UTC().Add(30 * time.Minute))
	if err != nil || !infraOut.Executed || infraOut.Reason != "preparation_failed" {
		t.Fatalf("expected preparation_failed infra note, got %+v err=%v", infraOut, err)
	}
	afterInfra, err := runMeshCapture(t, cpRT, "", "routes", "--source", "direct", "--json")
	if err != nil || !strings.Contains(afterInfra, `"preparation_failed"`) || !strings.Contains(afterInfra, `"consecutive_failures": 0`) && strings.Contains(afterInfra, `"consecutive_failures": 1`) {
		t.Fatalf("infra failure should not increment consecutive_failures: %v\n%s", err, afterInfra)
	}

	// Hold deployment lock -> probe skips with lock_busy without counting failure.
	unlockState, err := acquire(cpRT.statePath)
	if err != nil {
		t.Fatal(err)
	}
	lockOutcome, err := cpRT.runRouteProbe(time.Now().UTC().Add(45 * time.Minute))
	unlockState()
	if err != nil || !lockOutcome.Skipped || lockOutcome.SkipReason != "lock_busy" {
		t.Fatalf("expected lock_busy skip while state lock held, got %+v err=%v", lockOutcome, err)
	}

	// --- Scenario 8b: Disable route probe removes timer units cleanly ---
	if out, err := runMeshCapture(t, cpRT, "", "policy", "local", "--disable-route-probe", "--json"); err != nil || strings.Contains(out, `"route_probe_enabled": true`) {
		t.Fatalf("disable-route-probe failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(cpMgr.unit), routeProbeTimer)); !os.IsNotExist(err) {
		t.Fatalf("expected %s unit file removed after disable", routeProbeTimer)
	}
}

func TestV110SharedTargetCertificateAndPureControlPlaneGuards(t *testing.T) {
	// 1. Pure control plane (--role none) rejects --enable-route-probe and skips _route-probe.
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.30", "CN")
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "none", "--json"); err != nil {
		t.Fatal(err)
	}
	if _, err := runMeshCapture(t, cpRT, "", "policy", "local", "--enable-route-probe"); err == nil || !strings.Contains(err.Error(), "纯控制机") {
		t.Fatalf("expected pure control plane to reject --enable-route-probe, got %v", err)
	}

	// 2. Shared target_certificate failure across >=2 routes emits shared_target_certificate warning
	// instead of N individual route_unhealthy alerts, and subscription_no_healthy_routes boundary holds.
	entryRT, _, _ := newMockMeshRuntime(t, "203.0.113.31", "HK")
	if _, err := runMeshCapture(t, entryRT, "", "init", "--role", "entry", "--json"); err != nil {
		t.Fatal(err)
	}
	specFile := filepath.Join(t.TempDir(), "cluster.yaml")
	specYAML := `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: dual-direct
    format: uri
    routes:
      - kind: direct
        entry:
          nodes: [HK01]
          protocols: [vless, hy2]
`
	if err := os.WriteFile(specFile, []byte(specYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runMeshCapture(t, entryRT, "", "apply", "--file", specFile, "--json"); err != nil {
		t.Fatal(err)
	}
	// Fail both VLESS and Hy2 with errTargetCertificate twice.
	entryRT.dep.prepareVerify = func(_ context.Context, _, _ string) (routeVerifier, error) {
		return func(context.Context, node) error { return errTargetCertificate }, nil
	}
	_, _ = entryRT.dep.inspectCurrent(entryRT.statePath, false)
	_, _ = entryRT.dep.inspectCurrent(entryRT.statePath, false)

	alertsJSON, err := runMeshCapture(t, entryRT, "", "alerts", "--json")
	if err == nil {
		t.Fatal("expected alerts when both routes fail target_certificate")
	}
	if !strings.Contains(alertsJSON, `"code": "shared_target_certificate"`) {
		t.Fatalf("expected shared_target_certificate alert:\n%s", alertsJSON)
	}
	if strings.Contains(alertsJSON, `"code": "route_unhealthy"`) {
		t.Fatalf("shared target cert issue should not spam per-route route_unhealthy alerts:\n%s", alertsJSON)
	}
	if !strings.Contains(alertsJSON, `"code": "subscription_no_healthy_routes"`) {
		t.Fatalf("expected subscription_no_healthy_routes when all matched routes confirmed Unhealthy:\n%s", alertsJSON)
	}
	// Verify corrupted observation cache on control plane degrades gracefully to ObservationsIncomplete without failing rollout/metrics!
	if err := os.WriteFile(mesh.RouteObservationCachePath(entryRT.meshDir()), []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := runMeshCapture(t, entryRT, "", "rollout", "status", "--json"); err != nil || !strings.Contains(out, `"converged": true`) {
		t.Fatalf("corrupted observation cache broke rollout convergence: %v\n%s", err, out)
	}
	var mBuf bytes.Buffer
	entryRT.stdout = &mBuf
	if err := runMeshCommand([]string{"metrics"}, entryRT); err != nil || !strings.Contains(mBuf.String(), "xrayctl_mesh_route_observations_incomplete 1") {
		t.Fatalf("expected metrics to succeed with observations_incomplete=1: %v\n%s", err, mBuf.String())
	}
}

func TestV110MidProbeDiscardRotationAndLeaveCleanup(t *testing.T) {
	rt, mgr, _ := newMockMeshRuntime(t, "203.0.113.40", "HK")
	if _, err := runMeshCapture(t, rt, "", "init", "--role", "entry", "--json"); err != nil {
		t.Fatal(err)
	}
	rt.systemd = meshSystemd{unitDir: filepath.Dir(mgr.unit), ctl: mgr.ctl}
	if _, err := runMeshCapture(t, rt, "", "policy", "local", "--enable-route-probe", "--json"); err != nil {
		t.Fatal(err)
	}

	// 1. Mid-probe revision change must discard the in-flight probe sample.
	rt.dep.prepareVerify = func(_ context.Context, _, _ string) (routeVerifier, error) {
		return func(context.Context, node) error {
			// Simulate concurrent revision change mid-probe.
			sel, err := load(rt.statePath)
			if err != nil {
				return err
			}
			sel.Revision = strings.Repeat("a", 64)
			return save(rt.statePath, asJSON(sel))
		}, nil
	}
	beforeSel, err := load(rt.statePath)
	if err != nil {
		t.Fatal(err)
	}
	out, err := rt.runRouteProbe(time.Now().UTC().Add(20 * time.Minute))
	if err != nil || !out.Executed || !out.Discarded || out.SkipReason != "revision_changed" {
		t.Fatalf("expected mid-probe revision change to discard sample, got %+v err=%v", out, err)
	}
	// Restore original selection so subsequent operations succeed cleanly.
	if err := save(rt.statePath, asJSON(beforeSel)); err != nil {
		t.Fatal(err)
	}
	store, err := mesh.LoadLocalRouteObservationStore(rt.meshDir())
	if err != nil || len(store.Routes) != 0 {
		t.Fatalf("discarded probe should not have stored samples: %+v err=%v", store.Routes, err)
	}

	// 2. Record a passing sample, then simulate entry credential change -> TargetVersion invalidates old sample.
	rt.dep.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	if _, err := rt.dep.inspectCurrent(rt.statePath, false); err != nil {
		t.Fatal(err)
	}
	store, err = mesh.LoadLocalRouteObservationStore(rt.meshDir())
	if err != nil || len(store.Routes) != 1 {
		t.Fatalf("expected 1 stored route after verify, got %+v err=%v", store.Routes, err)
	}
	curNode, err := readNode(filepath.Dir(rt.statePath), beforeSel.Revision)
	if err != nil {
		t.Fatal(err)
	}
	rotated := curNode
	rotated.UUID = "22222222-2222-4222-8222-222222222222"
	syncLocalRouteObservations(rt.statePath, rotated, time.Now().UTC())
	store, err = mesh.LoadLocalRouteObservationStore(rt.meshDir())
	if err != nil || len(store.Routes) != 0 {
		t.Fatalf("credential rotation should invalidate prior sample, got %+v err=%v", store.Routes, err)
	}

	// 3. Verify human-readable text commands (`mesh routes`, `mesh policy local`, `mesh status`) never leak secrets.
	for _, args := range [][]string{{"routes"}, {"policy", "local"}, {"status"}} {
		textOut, err := runMeshCapture(t, rt, "", args...)
		if err != nil {
			t.Fatalf("mesh %v failed: %v", args, err)
		}
		if strings.Contains(textOut, "vless://") || strings.Contains(textOut, "hysteria2://") || strings.Contains(textOut, curNode.Private) {
			t.Fatalf("mesh %v leaked secret material:\n%s", args, textOut)
		}
	}

	// 4. `mesh leave --apply` removes managed route-probe timer/service and local observation files.
	if _, err := runMeshCapture(t, rt, "", "leave", "--apply", "--json"); err != nil {
		t.Fatalf("mesh leave --apply failed: %v", err)
	}
	for _, u := range []string{routeProbeTimer, routeProbeService} {
		if _, err := os.Stat(filepath.Join(filepath.Dir(mgr.unit), u)); !os.IsNotExist(err) {
			t.Fatalf("mesh leave --apply left residual probe unit %s", u)
		}
	}
	if _, err := os.Stat(rt.meshDir()); !os.IsNotExist(err) {
		t.Fatalf("mesh leave --apply left residual mesh dir %s", rt.meshDir())
	}
}
