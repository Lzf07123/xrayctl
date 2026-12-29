package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"xrayctl/internal/mesh"
)

type mockSubStoreServer struct {
	mu         sync.Mutex
	subs       map[string]map[string]any
	patchCount map[string]int
	srv        *httptest.Server
}

func newMockSubStoreServer(t *testing.T, subNames ...string) *mockSubStoreServer {
	t.Helper()
	m := &mockSubStoreServer{
		subs:       make(map[string]map[string]any, len(subNames)),
		patchCount: make(map[string]int),
	}
	for _, name := range subNames {
		m.subs[name] = map[string]any{
			"name":    name,
			"source":  "local",
			"content": "",
			"process": []any{},
		}
	}
	m.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		name := strings.TrimPrefix(r.URL.Path, "/api/sub/")
		obj, ok := m.subs[name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "failed", "message": "not found"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": obj})
		case http.MethodPatch:
			var updated map[string]any
			if err := json.NewDecoder(r.Body).Decode(&updated); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			m.subs[name] = updated
			m.patchCount[name]++
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": updated})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockSubStoreServer) content(name string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, _ := m.subs[name]["content"].(string)
	return s
}

func (m *mockSubStoreServer) setContent(name, content string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.subs[name]["content"] = content
}

func (m *mockSubStoreServer) patches(name string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.patchCount[name]
}

func TestV111PublishGuardHoldRecoveryForceAndRevocationBypassEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	subSrv := newMockSubStoreServer(t, "guarded-relay")
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.10", "HK")
	cpRT.subClient = &mesh.SubStoreClient{AllowInsecureForTest: true, HTTPClient: subSrv.srv.Client()}
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry", "--json"); err != nil {
		t.Fatal(err)
	}

	// Start in-process control plane TLS listener for workers.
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

	// Import mock Sub-Store credentials.
	credsFile := filepath.Join(t.TempDir(), "substore.secret.yaml")
	credsYAML := "apiVersion: xrayctl/v1\nkind: SubStoreCredentials\nbackends:\n  default:\n    backendUrl: " + subSrv.srv.URL + "\n"
	if err := os.WriteFile(credsFile, []byte(credsYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runMeshCapture(t, cpRT, "", "sub", "set", "--file", credsFile, "--json"); err != nil {
		t.Fatal(err)
	}

	// Join 3 exit nodes: TW01, JP01, US01.
	tokOut, err := runMeshCapture(t, cpRT, "", "token", "create", "--role", "exit", "--uses", "3", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var tokResp struct {
		JoinToken string `json:"join_token"`
	}
	if err := json.Unmarshal([]byte(tokOut), &tokResp); err != nil || tokResp.JoinToken == "" {
		t.Fatalf("missing join_token: %s", tokOut)
	}
	type workerInfo struct {
		rt    meshRuntime
		agent *mesh.NodeAgent
	}
	workers := make([]workerInfo, 0, 3)
	for _, spec := range []struct{ ip, region string }{
		{"203.0.113.21", "TW"},
		{"203.0.113.22", "JP"},
		{"203.0.113.23", "US"},
	} {
		wrt, _, _ := newMockMeshRuntime(t, spec.ip, spec.region)
		wrt.dialOverride = dialCP
		if _, err := runMeshCapture(t, wrt, tokResp.JoinToken+"\n", "join", "--token-stdin", "--role", "exit", "--json"); err != nil {
			t.Fatal(err)
		}
		ag, err := mesh.NewNodeAgent(wrt.meshDir(), func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, ln.Addr().String())
		})
		if err != nil {
			t.Fatal(err)
		}
		defer ag.Close()
		if _, err := wrt.dep.reconcileMeshNode(wrt.statePath, true, true, wrt.subClient); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ag.Step(ctx); err != nil {
			t.Fatal(err)
		}
		workers = append(workers, workerInfo{rt: wrt, agent: ag})
	}
	if err := cpSrv.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}

	// Apply ClusterSpec with publishGuard (minRoutes: 2, minRatio: 0.6, action: hold).
	specYAML := `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: guarded-relay
    format: uri
    publishGuard:
      minRoutes: 2
      minRatio: 0.6
      action: hold
    routes:
      - kind: relay
        entry:
          nodes: [HK01]
          protocol: vless
        exit:
          regions: [TW, JP, US]
          protocol: vless
`
	specFile := filepath.Join(t.TempDir(), "cluster.yaml")
	if err := os.WriteFile(specFile, []byte(specYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runMeshCapture(t, cpRT, "", "apply", "--file", specFile, "--json"); err != nil {
		t.Fatal(err)
	}
	if subSrv.patches("guarded-relay") != 1 {
		t.Fatalf("expected 1 initial push to Sub-Store, got %d", subSrv.patches("guarded-relay"))
	}
	initialRemote := subSrv.content("guarded-relay")
	if len(strings.Split(strings.TrimSpace(initialRemote), "\n")) != 3 {
		t.Fatalf("expected 3 routes on initial Sub-Store content, got:\n%s", initialRemote)
	}

	// `mesh sub diff --check --json` must report in_sync and exit 0.
	diffOK, err := runMeshCapture(t, cpRT, "", "sub", "diff", "--check", "--json")
	if err != nil || !strings.Contains(diffOK, `"status": "in_sync"`) || !strings.Contains(diffOK, `"all_in_sync": true`) {
		t.Fatalf("expected in_sync after initial push: err=%v\n%s", err, diffOK)
	}

	// --- Scenario A: TW01 & JP01 go Offline (availability loss, NOT revoked) -> MUST HOLD! ---
	// Age TW01 & JP01 heartbeats while keeping HK01 & US01 fresh, then tick leases.
	if err := cpSrv.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	st := cpSrv.StateSnapshot()
	for id, rec := range st.Nodes {
		if rec.NodeName == "TW01" || rec.NodeName == "JP01" {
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

	// Reconcile control plane (now only 1/3 routes publishable: HK01->US01).
	if _, err := cpRT.dep.reconcileMeshNode(cpRT.statePath, true, true, cpRT.subClient); err != nil {
		t.Fatal(err)
	}

	// Remote Sub-Store MUST STILL have the 3 original routes (ZERO new PATCHes)!
	if subSrv.patches("guarded-relay") != 1 {
		t.Fatalf("publishGuard HOLD violated: expected patch count still 1, got %d", subSrv.patches("guarded-relay"))
	}
	if subSrv.content("guarded-relay") != initialRemote {
		t.Fatalf("publishGuard HOLD violated: remote content changed unexpectedly")
	}

	// Rollout status, alerts, explain, metrics, dashboard, doctor, and sub diff must ALL agree on Held!
	rolloutOut, err := runMeshCapture(t, cpRT, "", "rollout", "status", "--json")
	if err != nil || !strings.Contains(rolloutOut, `"publish_state": "Held"`) || !strings.Contains(rolloutOut, `"converged": false`) {
		t.Fatalf("expected rollout status Held and converged=false: err=%v\n%s", err, rolloutOut)
	}
	alertsOut, err := runMeshCapture(t, cpRT, "", "alerts", "--json")
	if err == nil || !strings.Contains(alertsOut, `"code": "subscription_publish_held"`) {
		t.Fatalf("expected subscription_publish_held alert: err=%v\n%s", err, alertsOut)
	}
	explainOut, err := runMeshCapture(t, cpRT, "", "explain", "--subscription", "guarded-relay")
	if err != nil || !strings.Contains(explainOut, "发布保护") || !strings.Contains(explainOut, "hold") {
		t.Fatalf("expected publish guard details in explain output: err=%v\n%s", err, explainOut)
	}
	var mBuf bytes.Buffer
	cpRT.stdout = &mBuf
	if err := runMeshCommand([]string{"metrics"}, cpRT); err != nil {
		t.Fatal(err)
	}
	metricsText := mBuf.String()
	for _, want := range []string{
		`xrayctl_mesh_subscription_publish_held{subscription="guarded-relay"} 1`,
		`xrayctl_mesh_subscription_guard_state{subscription="guarded-relay",decision="hold"} 1`,
		`xrayctl_mesh_subscription_reference_routes{subscription="guarded-relay"} 3`,
		`xrayctl_mesh_subscription_available_routes{subscription="guarded-relay",mode="publishable"} 1`,
	} {
		if !strings.Contains(metricsText, want) {
			t.Fatalf("missing Prometheus metric %q in:\n%s", want, metricsText)
		}
	}
	v, err := cpRT.observeCluster()
	if err != nil {
		t.Fatal(err)
	}
	var dash dashboardState
	snap := dash.render(v, nil, 120, 0)
	if !strings.Contains(snap, "HELD") || !strings.Contains(snap, "held 1") {
		t.Fatalf("dashboard missing HELD status:\n%s", snap)
	}
	var docBuf bytes.Buffer
	docErr := runClusterDoctor(cpRT.statePath, false, &docBuf)
	if docErr == nil || !strings.Contains(docBuf.String(), "发布保护暂缓推送") {
		t.Fatalf("doctor --cluster should flag held subscription: err=%v\n%s", docErr, docBuf.String())
	}
	subDiffHeld, err := runMeshCapture(t, cpRT, "", "sub", "diff", "--check", "--json")
	if err == nil || !strings.Contains(subDiffHeld, `"status": "publish_held"`) || !strings.Contains(subDiffHeld, `"extra_count": 2`) {
		t.Fatalf("expected sub diff publish_held with extra_count=2 and non-zero --check: err=%v\n%s", err, subDiffHeld)
	}
	if strings.Contains(subDiffHeld, "vless://") || strings.Contains(subDiffHeld, "203.0.113.") {
		t.Fatalf("sub diff leaked credentials:\n%s", subDiffHeld)
	}

	// `mesh sub sync --apply` (without --force) MUST remain held and return error.
	if _, err := runMeshCapture(t, cpRT, "", "sub", "sync", "--apply", "--json"); err == nil {
		t.Fatal("expected mesh sub sync --apply without --force to report held error")
	}
	if subSrv.patches("guarded-relay") != 1 {
		t.Fatalf("mesh sub sync --apply without --force pushed despite hold: patches=%d", subSrv.patches("guarded-relay"))
	}

	// --- Scenario B: TW01 & JP01 recover -> auto restores Verified without extra PATCH ---
	for _, w := range workers[:2] {
		if _, _, err := w.agent.Step(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := cpRT.dep.reconcileMeshNode(cpRT.statePath, true, true, cpRT.subClient); err != nil {
		t.Fatal(err)
	}
	if subSrv.patches("guarded-relay") != 1 {
		t.Fatalf("recovery back to identical last-pushed content should not trigger redundant PATCH, got %d", subSrv.patches("guarded-relay"))
	}
	if out, err := runMeshCapture(t, cpRT, "", "sub", "diff", "--check", "--json"); err != nil || !strings.Contains(out, `"status": "in_sync"`) {
		t.Fatalf("expected in_sync after recovery: err=%v\n%s", err, out)
	}

	// --- Scenario C: Manual --force override publishes held content and does NOT flip-flop back to Held ---
	if err := cpSrv.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}
	st = cpSrv.StateSnapshot()
	for id, rec := range st.Nodes {
		if rec.NodeName == "TW01" || rec.NodeName == "JP01" {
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
	if _, err := cpRT.dep.reconcileMeshNode(cpRT.statePath, true, true, cpRT.subClient); err != nil {
		t.Fatal(err)
	}

	// Preview shows would_hold=true; --apply --force overrides cleanly.
	previewOut, err := runMeshCapture(t, cpRT, "", "sub", "sync", "--json")
	if err != nil || !strings.Contains(previewOut, `"would_hold": true`) {
		t.Fatalf("expected preview would_hold=true: err=%v\n%s", err, previewOut)
	}
	if _, err := runMeshCapture(t, cpRT, "", "sub", "sync", "--subscription", "guarded-relay", "--apply", "--force", "--json"); err != nil {
		t.Fatalf("forced sub sync failed: %v", err)
	}
	if subSrv.patches("guarded-relay") != 2 {
		t.Fatalf("expected patch count 2 after --force, got %d", subSrv.patches("guarded-relay"))
	}
	// Rollout & sub diff stay Verified / in_sync (no flip-flop back to Held!).
	afterForceRollout, err := runMeshCapture(t, cpRT, "", "rollout", "status", "--json")
	if err != nil || !strings.Contains(afterForceRollout, `"publish_state": "Verified"`) || !strings.Contains(afterForceRollout, `"guard_decision": "bypass_force"`) {
		t.Fatalf("forced push should stay Verified with bypass_force, got err=%v\n%s", err, afterForceRollout)
	}

	// --- Scenario D: Bring all 3 back, sync 3 routes, then TW01 goes Offline AND JP01 is KICKED -> Revocation MUST bypass hold! ---
	for _, w := range workers[:2] {
		if _, _, err := w.agent.Step(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := cpRT.dep.reconcileMeshNode(cpRT.statePath, true, true, cpRT.subClient); err != nil {
		t.Fatal(err)
	}
	if subSrv.patches("guarded-relay") != 3 {
		t.Fatalf("expected patch count 3 after re-syncing 3 routes, got %d", subSrv.patches("guarded-relay"))
	}
	if !strings.Contains(subSrv.content("guarded-relay"), "JP01") {
		t.Fatalf("expected JP01 route in remote Sub-Store before kick:\n%s", subSrv.content("guarded-relay"))
	}

	// Make TW01 Offline first (1 route lost, 2 left -> not yet breached).
	if err := cpSrv.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}
	st = cpSrv.StateSnapshot()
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

	// Now KICK JP01 -> drops remaining routes to 1/3 (below minRoutes=2 & minRatio=0.6),
	// yet MUST bypass publishGuard hold immediately to purge JP01 from remote Sub-Store!
	if _, err := runMeshCapture(t, cpRT, "", "node", "kick", "JP01", "--apply", "--json"); err != nil {
		t.Fatalf("mesh node kick JP01 failed: %v", err)
	}
	if subSrv.patches("guarded-relay") < 4 {
		t.Fatalf("revocation bypass failed: expected immediate PATCH removing JP01, patches=%d", subSrv.patches("guarded-relay"))
	}
	if strings.Contains(subSrv.content("guarded-relay"), "JP01") {
		t.Fatalf("SECURITY VIOLATION: kicked node JP01 still present in remote Sub-Store:\n%s", subSrv.content("guarded-relay"))
	}
	revAlerts, _ := runMeshCapture(t, cpRT, "", "alerts", "--json")
	if !strings.Contains(revAlerts, `"code": "subscription_guard_bypassed"`) {
		t.Fatalf("expected subscription_guard_bypassed warning alert after revocation bypass:\n%s", revAlerts)
	}
	evOut, err := runMeshCapture(t, cpRT, "", "events", "--json")
	if err != nil || !strings.Contains(evOut, "SubStoreGuardBypassedForRevocation") {
		t.Fatalf("expected SubStoreGuardBypassedForRevocation audit event: err=%v\n%s", err, evOut)
	}
}

func TestV111CountModeExcludeUnhealthyAndRemoteDriftDetection(t *testing.T) {
	subSrv := newMockSubStoreServer(t, "health-guarded")
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.50", "HK")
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

	specYAML := `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: health-guarded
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
	// Initial apply has 2 routes (both Unknown health -> NOT excluded by exclude_unhealthy) -> pushes cleanly!
	if _, err := runMeshCapture(t, cpRT, "", "apply", "--file", specFile, "--json"); err != nil {
		t.Fatal(err)
	}
	if subSrv.patches("health-guarded") != 1 {
		t.Fatalf("expected 1 push with Unknown routes under exclude_unhealthy, got %d", subSrv.patches("health-guarded"))
	}

	// 1. Manually tamper with remote Sub-Store content (external edit).
	subSrv.setContent("health-guarded", "vless://11111111-1111-4111-8111-111111111111@198.51.100.99:443?security=reality#manual-node\n")
	driftJSON, err := runMeshCapture(t, cpRT, "", "sub", "diff", "--check", "--json")
	if err == nil || !strings.Contains(driftJSON, `"status": "remote_drifted"`) || !strings.Contains(driftJSON, `"manual-node"`) {
		t.Fatalf("expected remote_drifted with manual-node extra entry: err=%v\n%s", err, driftJSON)
	}
	if strings.Contains(driftJSON, "198.51.100.99") || strings.Contains(driftJSON, "11111111-1111-4111-8111-111111111111") || strings.Contains(driftJSON, "vless://") {
		t.Fatalf("remote diff leaked remote secret:\n%s", driftJSON)
	}
	// Forced sync overwrites remote drift and emits SubStoreRemoteDriftDetected audit event!
	if _, err := runMeshCapture(t, cpRT, "", "sub", "sync", "--apply", "--force", "--json"); err != nil {
		t.Fatalf("forced sync to heal drift failed: %v", err)
	}
	evOut, err := runMeshCapture(t, cpRT, "", "events", "--json")
	if err != nil || !strings.Contains(evOut, "SubStoreRemoteDriftDetected") {
		t.Fatalf("expected SubStoreRemoteDriftDetected audit event: err=%v\n%s", err, evOut)
	}

	// 2. Tamper with local disk snapshot -> alerts & sub diff detect snapshot drift.
	snapPath := filepath.Join(cpRT.meshDir(), "subscriptions", "health-guarded.txt")
	if err := os.WriteFile(snapPath, []byte("stale\n"), 0600); err != nil {
		t.Fatal(err)
	}
	snapDiff, err := runMeshCapture(t, cpRT, "", "sub", "diff", "--check", "--json")
	if err == nil || !strings.Contains(snapDiff, `"status": "snapshot_drifted"`) {
		t.Fatalf("expected snapshot_drifted: err=%v\n%s", err, snapDiff)
	}
	snapAlerts, err := runMeshCapture(t, cpRT, "", "alerts", "--json")
	if err == nil || !strings.Contains(snapAlerts, `"code": "subscription_snapshot_drifted"`) {
		t.Fatalf("expected subscription_snapshot_drifted alert: err=%v\n%s", err, snapAlerts)
	}

	// 3. Fail Hy2 route twice -> confirmed Unhealthy -> available_count drops to 1 (< minRoutes 2) -> Held when content needs push!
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
	v, err := cpRT.observeCluster()
	if err != nil {
		t.Fatal(err)
	}
	g := v.subGuards["health-guarded"]
	if g.OutputCount != 2 || g.UnhealthyCount != 1 || g.AvailableCount != 1 || g.EvaluatedCount != 1 || !g.MinRoutesBreached || g.Decision != mesh.GuardDecisionHold {
		t.Fatalf("expected exclude_unhealthy guard to detect 1 unhealthy out of 2 (available=1 < minRoutes=2, decision=hold), got %+v", g)
	}
	// Simulate pending content change (e.g. remote rev mismatch) -> publishControlPlaneSubscriptionsDetailed MUST hold!
	if err := mesh.UpdateSubPushMetaMap(cpRT.meshDir(), func(m map[string]mesh.SubPushMeta) error {
		row := m["health-guarded"]
		row.LastPushedRev = "older-rev-before-change"
		m["health-guarded"] = row
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	beforePatches := subSrv.patches("health-guarded")
	_, heldMap, pushErrs := publishControlPlaneSubscriptionsDetailed(cpRT.meshDir(), "", nil, cpRT.subClient, false, "")
	if len(pushErrs) > 0 || len(heldMap) != 1 || subSrv.patches("health-guarded") != beforePatches {
		t.Fatalf("expected exclude_unhealthy breach to HOLD remote push: held=%v errs=%v patches=%d/%d", heldMap, pushErrs, subSrv.patches("health-guarded"), beforePatches)
	}
}

func TestV111ValidateAndDiffPublishGuardWarnings(t *testing.T) {
	cpRT, _, _ := newMockMeshRuntime(t, "203.0.113.60", "HK")
	if _, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry", "--json"); err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	nodesYAML := "nodes:\n  - name: HK01\n    role: entry\n"
	nodesFile := filepath.Join(tmp, "nodes.yaml")
	if err := os.WriteFile(nodesFile, []byte(nodesYAML), 0600); err != nil {
		t.Fatal(err)
	}

	guardedYAML := `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: s1
    format: uri
    publishGuard:
      minRoutes: 3
      action: hold
    routes:
      - kind: direct
        entry:
          regions: [HK]
          protocol: vless
`
	guardedFile := filepath.Join(tmp, "guarded.yaml")
	if err := os.WriteFile(guardedFile, []byte(guardedYAML), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Offline `mesh validate --nodes` warns when simulated routes < minRoutes.
	valOut, err := runMeshCapture(t, cpRT, "", "validate", "--file", guardedFile, "--nodes", nodesFile, "--json")
	if err != nil || !strings.Contains(valOut, "minRoutes=3") {
		t.Fatalf("expected validate simulation minRoutes warning: err=%v\n%s", err, valOut)
	}

	// 2. `mesh diff --file` warns publish_guard_unmet before apply.
	diffOut, err := runMeshCapture(t, cpRT, "", "diff", "--file", guardedFile, "--json")
	if err != nil || !strings.Contains(diffOut, `"code": "publish_guard_unmet"`) {
		t.Fatalf("expected publish_guard_unmet risk in mesh diff: err=%v\n%s", err, diffOut)
	}

	// 3. Apply guarded spec, then diff against unguarded spec -> warns publish_guard_disabled.
	if _, err := runMeshCapture(t, cpRT, "", "apply", "--file", guardedFile, "--json"); err != nil {
		t.Fatal(err)
	}
	unguardedYAML := `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: s1
    format: uri
    routes:
      - kind: direct
        entry:
          regions: [HK]
          protocol: vless
`
	unguardedFile := filepath.Join(tmp, "unguarded.yaml")
	if err := os.WriteFile(unguardedFile, []byte(unguardedYAML), 0600); err != nil {
		t.Fatal(err)
	}
	diffDisable, err := runMeshCapture(t, cpRT, "", "diff", "--file", unguardedFile, "--json")
	if err != nil || !strings.Contains(diffDisable, `"code": "publish_guard_disabled"`) {
		t.Fatalf("expected publish_guard_disabled risk when removing publishGuard: err=%v\n%s", err, diffDisable)
	}
}
