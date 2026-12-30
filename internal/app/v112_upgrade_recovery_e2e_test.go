package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"xrayctl/internal/core"
	"xrayctl/internal/mesh"
)

type v112Worker struct {
	name  string
	id    string
	rt    meshRuntime
	agent *mesh.NodeAgent
}

type v112ClusterHarness struct {
	ctx     context.Context
	cancel  context.CancelFunc
	cpRT    meshRuntime
	cpMgr   *testManager
	cpID    string
	cpSrv   *mesh.ControlPlaneServer
	ln      net.Listener
	dialCP  func(ep mesh.ControlPlaneEndpoint) (mesh.DialFunc, func(), error)
	subSrv  *mockSubStoreServer
	workers map[string]*v112Worker
}

func newV112ClusterHarness(t *testing.T, subNames ...string) *v112ClusterHarness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	h := &v112ClusterHarness{
		ctx:     ctx,
		cancel:  cancel,
		workers: make(map[string]*v112Worker),
	}

	cpRT, cpMgr, _ := newMockMeshRuntime(t, "203.0.113.10", "HK")
	if len(subNames) > 0 {
		h.subSrv = newMockSubStoreServer(t, subNames...)
		cpRT.subClient = &mesh.SubStoreClient{
			AllowInsecureForTest: true,
			HTTPClient:           h.subSrv.srv.Client(),
		}
	}
	if out, err := runMeshCapture(t, cpRT, "", "init", "--role", "entry", "--json"); err != nil {
		t.Fatalf("mesh init failed: %v\n%s", err, out)
	}

	cpIdentity, err := mesh.LoadAgentIdentity(cpRT.meshDir())
	if err != nil {
		t.Fatalf("load CP identity: %v", err)
	}
	cpSrv, err := mesh.NewControlPlaneServer(cpRT.meshDir(), &mesh.RootIssuer{MeshDir: cpRT.meshDir()})
	if err != nil {
		t.Fatalf("new CP server: %v", err)
	}
	cpSrv.OnStateChanged = func(st mesh.ClusterState, compiled mesh.CompiledCluster) {
		if selfRec, ok := st.Nodes[cpIdentity.NodeID]; ok && selfRec.DesiredSpec.NodeID != "" {
			_ = mesh.SaveAgentSpec(cpRT.meshDir(), selfRec.DesiredSpec)
		}
	}
	cpKeys, err := mesh.LoadControlKeys(cpRT.meshDir())
	if err != nil {
		t.Fatalf("load CP control keys: %v", err)
	}
	ln, err := mesh.ListenAndServeControlPlane(ctx, 0, cpKeys.TLSCert, cpKeys.TLSKey, cpIdentity.CACertPEM, cpSrv)
	if err != nil {
		t.Fatalf("listen CP server: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	h.cpRT = cpRT
	h.cpMgr = cpMgr
	h.cpID = cpIdentity.NodeID
	h.cpSrv = cpSrv
	h.ln = ln
	h.dialCP = func(ep mesh.ControlPlaneEndpoint) (mesh.DialFunc, func(), error) {
		d := &net.Dialer{Timeout: 5 * time.Second}
		return func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, ln.Addr().String())
		}, func() {}, nil
	}

	if h.subSrv != nil {
		credsFile := filepath.Join(t.TempDir(), "substore.secret.yaml")
		credsYAML := "apiVersion: xrayctl/v1\nkind: SubStoreCredentials\nbackends:\n  default:\n    backendUrl: " + h.subSrv.srv.URL + "\n"
		if err := os.WriteFile(credsFile, []byte(credsYAML), 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := runMeshCapture(t, h.cpRT, "", "sub", "set", "--file", credsFile, "--json"); err != nil {
			t.Fatalf("mesh sub set failed: %v\n%s", err, out)
		}
	}

	return h
}

func (h *v112ClusterHarness) joinWorker(t *testing.T, ip, region, role string) *v112Worker {
	t.Helper()
	tokOut, err := runMeshCapture(t, h.cpRT, "", "token", "create", "--role", role, "--uses", "1", "--json")
	if err != nil {
		t.Fatalf("token create (%s/%s): %v\n%s", region, role, err, tokOut)
	}
	var tokResp struct {
		JoinToken string `json:"join_token"`
	}
	if err := json.Unmarshal([]byte(tokOut), &tokResp); err != nil || tokResp.JoinToken == "" {
		t.Fatalf("invalid join token response: %s", tokOut)
	}

	wrt, _, _ := newMockMeshRuntime(t, ip, region)
	wrt.dialOverride = h.dialCP
	if out, err := runMeshCapture(t, wrt, tokResp.JoinToken+"\n", "join", "--token-stdin", "--role", role, "--json"); err != nil {
		t.Fatalf("mesh join (%s/%s): %v\n%s", region, role, err, out)
	}
	id, err := mesh.LoadAgentIdentity(wrt.meshDir())
	if err != nil {
		t.Fatalf("load worker identity: %v", err)
	}
	ag, err := mesh.NewNodeAgent(wrt.meshDir(), func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, h.ln.Addr().String())
	})
	if err != nil {
		t.Fatalf("new node agent (%s): %v", id.NodeName, err)
	}
	ag.Software = softwareVersion(core.Version)
	t.Cleanup(ag.Close)

	if _, err := wrt.dep.reconcileMeshNode(wrt.statePath, true, true, wrt.subClient); err != nil {
		t.Fatalf("initial worker reconcile (%s): %v", id.NodeName, err)
	}
	if _, _, err := ag.Step(h.ctx); err != nil {
		t.Fatalf("initial worker heartbeat (%s): %v", id.NodeName, err)
	}
	if err := h.cpSrv.ReloadFromDisk(); err != nil {
		t.Fatalf("reload CP after join (%s): %v", id.NodeName, err)
	}

	w := &v112Worker{name: id.NodeName, id: id.NodeID, rt: wrt, agent: ag}
	h.workers[w.name] = w
	return w
}

func (h *v112ClusterHarness) applySpec(t *testing.T, specYAML string) {
	t.Helper()
	specFile := filepath.Join(t.TempDir(), "cluster.yaml")
	if err := os.WriteFile(specFile, []byte(specYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := runMeshCapture(t, h.cpRT, "", "apply", "--file", specFile, "--json"); err != nil {
		t.Fatalf("mesh apply failed: %v\n%s", err, out)
	}
	if err := h.cpSrv.ReloadFromDisk(); err != nil {
		t.Fatalf("reload CP after apply: %v", err)
	}
}

func (h *v112ClusterHarness) convergeAll(t *testing.T) {
	t.Helper()
	if err := h.cpSrv.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(h.workers))
	for name := range h.workers {
		names = append(names, name)
	}
	slices.Sort(names)

	for round := 0; round < 2; round++ {
		for _, name := range names {
			w := h.workers[name]
			if _, _, err := w.agent.Step(h.ctx); err != nil {
				t.Fatalf("worker %s heartbeat pull (round %d): %v", name, round, err)
			}
			if _, err := w.rt.dep.reconcileMeshNode(w.rt.statePath, true, true, w.rt.subClient); err != nil {
				t.Fatalf("worker %s reconcile (round %d): %v", name, round, err)
			}
			if _, _, err := w.agent.Step(h.ctx); err != nil {
				t.Fatalf("worker %s heartbeat report (round %d): %v", name, round, err)
			}
		}
		if err := h.cpSrv.ReloadFromDisk(); err != nil {
			t.Fatal(err)
		}
		if selfRec, ok := h.cpSrv.StateSnapshot().Nodes[h.cpID]; ok && selfRec.DesiredSpec.NodeID != "" {
			if err := mesh.SaveAgentSpec(h.cpRT.meshDir(), selfRec.DesiredSpec); err != nil {
				t.Fatalf("save CP self spec (round %d): %v", round, err)
			}
		}
		if _, err := h.cpRT.dep.reconcileMeshNode(h.cpRT.statePath, true, true, h.cpRT.subClient); err != nil {
			t.Fatalf("CP reconcile (round %d): %v", round, err)
		}
		if err := h.cpSrv.ReloadFromDisk(); err != nil {
			t.Fatal(err)
		}
	}
}

func findPreflightCheck(t *testing.T, rep mesh.UpgradePreflightReport, id string) mesh.UpgradePreflightCheck {
	t.Helper()
	for _, c := range rep.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("preflight check %q not found in report: %+v", id, rep.Checks)
	return mesh.UpgradePreflightCheck{}
}

func findPreflightNode(t *testing.T, rep mesh.UpgradePreflightReport, name string) mesh.UpgradePreflightNode {
	t.Helper()
	for _, n := range rep.Nodes {
		if n.NodeName == name {
			return n
		}
	}
	t.Fatalf("preflight node %q not found in report: %+v", name, rep.Nodes)
	return mesh.UpgradePreflightNode{}
}

func findDoctorCheck(t *testing.T, rep clusterDoctorReport, id string) diagnosticCheck {
	t.Helper()
	for _, c := range rep.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("doctor check %q not found in report: %+v", id, rep.Checks)
	return diagnosticCheck{}
}

func findBackupCheck(t *testing.T, rep mesh.BackupVerifyReport, id string) mesh.BackupCheck {
	t.Helper()
	for _, c := range rep.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("backup verify check %q not found in report: %+v", id, rep.Checks)
	return mesh.BackupCheck{}
}

func assertNoLeakedSecrets(t *testing.T, label, output string, secrets []string) {
	t.Helper()
	if strings.Contains(output, "-----BEGIN ") {
		t.Fatalf("%s leaked raw PEM block:\n%s", label, output)
	}
	for _, scheme := range []string{"vless://", "hysteria2://", "hy2://", "socks5://"} {
		if strings.Contains(output, scheme) {
			t.Fatalf("%s leaked raw URI scheme %q:\n%s", label, scheme, output)
		}
	}
	for _, secret := range secrets {
		if secret != "" && strings.Contains(output, secret) {
			t.Fatalf("%s leaked sensitive value %q", label, secret)
		}
	}
}

func TestV112UpgradePreflightAndDoctorCluster(t *testing.T) {
	h := newV112ClusterHarness(t)
	tw := h.joinWorker(t, "203.0.113.21", "TW", mesh.RoleExit)
	h.joinWorker(t, "203.0.113.22", "JP", mesh.RoleExit)

	h.applySpec(t, `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: main-relay
    format: uri
    routes:
      - kind: relay
        entry:
          nodes: [HK01]
          protocol: vless
        exit:
          regions: [TW, JP]
          protocol: vless
`)
	h.convergeAll(t)

	// 1. Healthy converged cluster: mesh upgrade preflight --json passes cleanly.
	preOut, err := runMeshCapture(t, h.cpRT, "", "upgrade", "preflight", "--json")
	if err != nil {
		t.Fatalf("expected healthy preflight to pass, err=%v\n%s", err, preOut)
	}
	var preRep mesh.UpgradePreflightReport
	if err := json.Unmarshal([]byte(preOut), &preRep); err != nil {
		t.Fatalf("unmarshal preflight report: %v\n%s", err, preOut)
	}
	if !preRep.OK || !preRep.ReadyForUpgrade {
		t.Fatalf("expected ok=true ready_for_upgrade=true, got %+v", preRep)
	}
	if preRep.VersionSkew.Total != 3 || preRep.VersionSkew.Matching != 3 || preRep.VersionSkew.AgentMismatch != 0 || preRep.VersionSkew.CoreMismatch != 0 {
		t.Fatalf("unexpected healthy version skew: %+v", preRep.VersionSkew)
	}
	if chk := findPreflightCheck(t, preRep, "member_agent_skew"); chk.Status != "pass" {
		t.Fatalf("expected member_agent_skew pass on healthy cluster, got %+v", chk)
	}
	if chk := findPreflightCheck(t, preRep, "core_version_skew"); chk.Status != "pass" {
		t.Fatalf("expected core_version_skew pass on healthy cluster, got %+v", chk)
	}
	if chk := findPreflightCheck(t, preRep, "pending_transactions"); chk.Status != "pass" {
		t.Fatalf("expected pending_transactions pass on healthy cluster, got %+v", chk)
	}
	trust, err := controlTrust(h.cpRT.meshDir())
	if err != nil {
		t.Fatal(err)
	}
	view, err := h.cpRT.observeCluster()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		unit, replace, with string
		ready               bool
	}{
		{ready: true},
		{staticGuardTimer, "enabled", "disabled", false},
		{staticGuardTimer, "enabled", "static", false},
		{staticGuardTimer, "enabled", "enabled-runtime", false},
		{staticGuardTimer, "State=active", "State=inactive", false},
		{staticGuardTimer, "State=loaded", "State=not-found", false},
		{staticGuardTimer, "/etc/systemd/system/", "/run/systemd/system/", false},
		{staticGuardTimer, "/etc/systemd/system/" + staticGuardTimer, "", false},
		{staticGuardTimer, "DropInPaths=", "DropInPaths=/etc/systemd/system/override.conf", false},
		{staticGuardService, "DropInPaths=", "DropInPaths=/etc/systemd/system/override.conf", false},
		{staticGuardService, "/etc/systemd/system/", "/run/systemd/system/", false},
	} {
		ms := meshSystemd{ctl: func(args ...string) (string, error) {
			unit := args[len(args)-1]
			props := "LoadState=loaded\nFragmentPath=/etc/systemd/system/" + unit + "\nDropInPaths=\n"
			if unit == staticGuardTimer {
				props += "ActiveState=active\nUnitFileState=enabled"
			} else {
				props += "ActiveState=inactive\nUnitFileState=static"
			}
			if unit == tc.unit {
				props = strings.Replace(props, tc.replace, tc.with, 1)
			}
			return props, nil
		}}
		in := buildUpgradePreflightInput(h.cpRT.statePath, h.cpRT.meshDir(), cliVersion, trust, view, nil, &ms)
		if in.StaticGuardEnabled != tc.ready {
			t.Fatalf("misclassified static guard: %+v", tc)
		}
	}

	// 2. Healthy converged cluster: doctor --cluster --json includes upgrade_compatibility with status="pass".
	var docBuf bytes.Buffer
	if err := runClusterDoctor(h.cpRT.statePath, true, &docBuf); err != nil {
		t.Fatalf("expected healthy doctor --cluster to pass, err=%v\n%s", err, docBuf.String())
	}
	var docRep clusterDoctorReport
	if err := json.Unmarshal(docBuf.Bytes(), &docRep); err != nil {
		t.Fatalf("unmarshal doctor report: %v\n%s", err, docBuf.String())
	}
	if !docRep.OK {
		t.Fatalf("expected healthy doctor ok=true, got %+v", docRep)
	}
	if compat := findDoctorCheck(t, docRep, "upgrade_compatibility"); compat.Status != "pass" {
		t.Fatalf("expected upgrade_compatibility status=pass, got %+v", compat)
	}

	// 3. Simulate active node AgentMismatch (Software.Version != AgentSoftware.Version).
	tw.agent.Software = mesh.SoftwareVersion{
		Version:     "v1.10.0",
		CoreVersion: core.Version,
		BuildNumber: "dev",
		GitCommit:   "unknown",
	}
	if _, _, err := tw.agent.Step(h.ctx); err != nil {
		t.Fatalf("heartbeat with mismatched agent software: %v", err)
	}

	mismatchOut, err := runMeshCapture(t, h.cpRT, "", "upgrade", "preflight", "--json")
	if err != nil {
		t.Fatalf("agent mismatch warning should still emit preflight report without fatal error: err=%v\n%s", err, mismatchOut)
	}
	var mismatchRep mesh.UpgradePreflightReport
	if err := json.Unmarshal([]byte(mismatchOut), &mismatchRep); err != nil {
		t.Fatalf("unmarshal mismatch preflight: %v\n%s", err, mismatchOut)
	}
	if mismatchRep.VersionSkew.AgentMismatch != 1 {
		t.Fatalf("expected version_skew.agent_mismatch=1, got %+v", mismatchRep.VersionSkew)
	}
	twPreflight := findPreflightNode(t, mismatchRep, "TW01")
	if !twPreflight.AgentMismatch || !twPreflight.NeedsAgentRestart {
		t.Fatalf("expected TW01 agent_mismatch=true & needs_agent_restart=true, got %+v", twPreflight)
	}
	if chk := findPreflightCheck(t, mismatchRep, "member_agent_skew"); chk.Status != "warn" || !slices.Contains(chk.AffectedNodes, "TW01") {
		t.Fatalf("expected member_agent_skew warn affecting TW01, got %+v", chk)
	}
	// Also verify mesh alerts emits explicit agent_version_mismatch alert for TW01.
	alertsOut, alertsErr := runMeshCapture(t, h.cpRT, "", "alerts", "--json")
	if alertsErr == nil || !strings.Contains(alertsOut, `"code": "agent_version_mismatch"`) || !strings.Contains(alertsOut, `"target": "TW01"`) {
		t.Fatalf("expected mesh alerts agent_version_mismatch for TW01, err=%v\n%s", alertsErr, alertsOut)
	}

	// doctor --cluster --json MUST fail upgrade_compatibility on active AgentMismatch.
	docBuf.Reset()
	if err := runClusterDoctor(h.cpRT.statePath, true, &docBuf); err == nil {
		t.Fatalf("expected doctor --cluster to fail on active AgentMismatch, output:\n%s", docBuf.String())
	}
	var mismatchDoc clusterDoctorReport
	if err := json.Unmarshal(docBuf.Bytes(), &mismatchDoc); err != nil {
		t.Fatalf("unmarshal mismatch doctor: %v\n%s", err, docBuf.String())
	}
	if mismatchDoc.OK {
		t.Fatalf("expected doctor ok=false on active AgentMismatch, got %+v", mismatchDoc)
	}
	if compat := findDoctorCheck(t, mismatchDoc, "upgrade_compatibility"); compat.Status != "fail" || !strings.Contains(compat.Message, "TW01") {
		t.Fatalf("expected upgrade_compatibility fail mentioning TW01, got %+v", compat)
	}

	// Clear AgentMismatch before core version skew check.
	tw.agent.Software = softwareVersion(core.Version)
	if _, _, err := tw.agent.Step(h.ctx); err != nil {
		t.Fatalf("restore TW01 agent software: %v", err)
	}

	// 4. Simulate core version skew (Software.CoreVersion = "26.11.9").
	twStatus, err := mesh.LoadAgentStatus(tw.rt.meshDir())
	if err != nil {
		t.Fatal(err)
	}
	twStatus.Software.CoreVersion = core.LegacyVersion
	if err := mesh.SaveAgentStatus(tw.rt.meshDir(), twStatus); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tw.agent.Step(h.ctx); err != nil {
		t.Fatalf("heartbeat with legacy core version: %v", err)
	}

	coreSkewOut, err := runMeshCapture(t, h.cpRT, "", "upgrade", "preflight", "--json")
	if err != nil {
		t.Fatalf("core version skew must be non-blocking warning in preflight, err=%v\n%s", err, coreSkewOut)
	}
	var coreSkewRep mesh.UpgradePreflightReport
	if err := json.Unmarshal([]byte(coreSkewOut), &coreSkewRep); err != nil {
		t.Fatalf("unmarshal core skew preflight: %v\n%s", err, coreSkewOut)
	}
	if !coreSkewRep.OK || !coreSkewRep.ReadyForUpgrade || coreSkewRep.VersionSkew.CoreMismatch != 1 {
		t.Fatalf("expected ok=true ready_for_upgrade=true core_mismatch=1, got %+v", coreSkewRep)
	}
	coreChk := findPreflightCheck(t, coreSkewRep, "core_version_skew")
	if coreChk.Status != "warn" || !slices.Contains(coreChk.AffectedNodes, "TW01") || !strings.Contains(coreChk.Remediation, "up --upgrade-core") {
		t.Fatalf("expected core_version_skew warn with up --upgrade-core remediation, got %+v", coreChk)
	}
	twCoreNode := findPreflightNode(t, coreSkewRep, "TW01")
	if twCoreNode.CoreComparison != "older" || !twCoreNode.NeedsCoreUpgrade || twCoreNode.Software.CoreVersion != core.LegacyVersion {
		t.Fatalf("unexpected TW01 core skew node details: %+v", twCoreNode)
	}

	// doctor --cluster MUST pass with informational note on core skew (non-blocking!).
	docBuf.Reset()
	if err := runClusterDoctor(h.cpRT.statePath, true, &docBuf); err != nil {
		t.Fatalf("doctor --cluster should pass on non-blocking core skew, err=%v\n%s", err, docBuf.String())
	}
	var coreSkewDoc clusterDoctorReport
	if err := json.Unmarshal(docBuf.Bytes(), &coreSkewDoc); err != nil {
		t.Fatalf("unmarshal core skew doctor: %v\n%s", err, docBuf.String())
	}
	if !coreSkewDoc.OK {
		t.Fatalf("expected doctor ok=true on core skew, got %+v", coreSkewDoc)
	}
	if compat := findDoctorCheck(t, coreSkewDoc, "upgrade_compatibility"); compat.Status != "pass" || !strings.Contains(compat.Message, core.LegacyVersion) {
		t.Fatalf("expected upgrade_compatibility pass with informational %s note, got %+v", core.LegacyVersion, compat)
	}

	// Restore core version before spec.pending test.
	twStatus.Software.CoreVersion = core.Version
	if err := mesh.SaveAgentStatus(tw.rt.meshDir(), twStatus); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tw.agent.Step(h.ctx); err != nil {
		t.Fatal(err)
	}

	// 5. Simulate spec.pending -> mesh upgrade preflight --json MUST fail with pending_transactions=fail.
	specPendingPath := filepath.Join(h.cpRT.meshDir(), "spec.pending")
	if err := os.WriteFile(specPendingPath, []byte(`{"pending":true}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	pendingOut, pendingErr := runMeshCapture(t, h.cpRT, "", "upgrade", "preflight", "--json")
	if pendingErr == nil {
		t.Fatalf("expected preflight to fail when spec.pending exists, output:\n%s", pendingOut)
	}
	var pendingRep mesh.UpgradePreflightReport
	if err := json.Unmarshal([]byte(pendingOut), &pendingRep); err != nil {
		t.Fatalf("unmarshal spec.pending preflight: %v\n%s", err, pendingOut)
	}
	if pendingRep.OK || pendingRep.ReadyForUpgrade {
		t.Fatalf("expected ok=false ready_for_upgrade=false with spec.pending, got %+v", pendingRep)
	}
	pendChk := findPreflightCheck(t, pendingRep, "pending_transactions")
	if pendChk.Status != "fail" || !strings.Contains(pendChk.Message, "spec.pending") {
		t.Fatalf("expected pending_transactions fail mentioning spec.pending, got %+v", pendChk)
	}
	if !slices.ContainsFunc(pendingRep.BlockingReasons, func(s string) bool { return strings.Contains(s, "pending_transactions") }) {
		t.Fatalf("expected blocking_reasons to include pending_transactions, got %v", pendingRep.BlockingReasons)
	}

	if err := os.Remove(specPendingPath); err != nil {
		t.Fatal(err)
	}
	if out, err := runMeshCapture(t, h.cpRT, "", "upgrade", "preflight", "--json"); err != nil {
		t.Fatalf("preflight should recover after removing spec.pending: err=%v\n%s", err, out)
	}
}

func TestV112MaintenanceDrainUpgradePlanAndVerify(t *testing.T) {
	h := newV112ClusterHarness(t, "guarded-relay", "hy2-emergency")
	tw := h.joinWorker(t, "203.0.113.21", "TW", mesh.RoleExit)
	h.joinWorker(t, "203.0.113.22", "JP", mesh.RoleExit)

	h.applySpec(t, `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: guarded-relay
    format: uri
    publishGuard:
      minRoutes: 2
      action: hold
    routes:
      - kind: relay
        entry:
          nodes: [HK01]
          protocol: vless
        exit:
          regions: [TW, JP]
          protocol: vless
  - name: hy2-emergency
    format: uri
    routes:
      - kind: relay
        entry:
          nodes: [HK01]
          protocol: hy2
        exit:
          regions: [TW, JP]
          protocol: hy2
`)
	h.convergeAll(t)

	if h.subSrv.patches("guarded-relay") != 1 {
		t.Fatalf("expected 1 initial push to guarded-relay, got %d", h.subSrv.patches("guarded-relay"))
	}
	initialGuardedContent := h.subSrv.content("guarded-relay")
	if len(strings.Split(strings.TrimSpace(initialGuardedContent), "\n")) != 2 {
		t.Fatalf("expected 2 initial routes in guarded-relay, got:\n%s", initialGuardedContent)
	}
	if !strings.Contains(h.subSrv.content("hy2-emergency"), "TW01") {
		t.Fatalf("expected TW01 in initial hy2-emergency content:\n%s", h.subSrv.content("hy2-emergency"))
	}

	// Capture TW01 baseline identity, cert, Hy2, and AllowDirect flags before drain.
	beforeState := h.cpSrv.StateSnapshot()
	twBefore := beforeState.Nodes[tw.id]
	if !twBefore.DesiredSpec.Hy2.Enabled || !twBefore.DesiredSpec.ExposeHy2Exit {
		t.Fatalf("expected TW01 Hy2 exit enabled before drain, got %+v", twBefore.DesiredSpec)
	}
	origAllowDirect := twBefore.DesiredSpec.AllowDirect
	origHy2Enabled := twBefore.DesiredSpec.Hy2.Enabled
	origExposeHy2 := twBefore.DesiredSpec.ExposeHy2Exit
	origSpecGen := beforeState.SpecGen
	twOrigIdentity, err := mesh.LoadAgentIdentity(tw.rt.meshDir())
	if err != nil {
		t.Fatal(err)
	}

	// 1. mesh upgrade plan --target-version v1.13.0 --json: wave order, drain simulation, generated commands.
	planOut, err := runMeshCapture(t, h.cpRT, "", "upgrade", "plan", "--target-version", "v1.13.0", "--json")
	if err != nil {
		t.Fatalf("mesh upgrade plan failed: %v\n%s", err, planOut)
	}
	var plan mesh.UpgradePlan
	if err := json.Unmarshal([]byte(planOut), &plan); err != nil {
		t.Fatalf("unmarshal upgrade plan: %v\n%s", err, planOut)
	}
	if plan.TotalSteps != 3 || plan.ActionableSteps != 3 || len(plan.Steps) != 3 {
		t.Fatalf("expected 3 actionable steps, got %+v", plan)
	}
	if plan.Steps[0].Wave != "control_plane" || plan.Steps[0].NodeName != "HK01" ||
		plan.Steps[1].Wave != "exit" || plan.Steps[2].Wave != "exit" {
		t.Fatalf("unexpected 3-node wave ordering: %+v", plan.Steps)
	}
	if !slices.ContainsFunc(plan.Steps[0].Commands, func(c string) bool { return strings.Contains(c, "xrayctl-mesh-issuer.service") }) {
		t.Fatalf("expected control-plane commands to check issuer service, got %v", plan.Steps[0].Commands)
	}

	var twStep mesh.UpgradeStep
	foundTWStep := false
	for _, st := range plan.Steps {
		if st.NodeName == "TW01" {
			twStep = st
			foundTWStep = true
			break
		}
	}
	if !foundTWStep {
		t.Fatalf("TW01 step missing from upgrade plan: %+v", plan.Steps)
	}
	if !slices.Contains(twStep.DependentEntries, "HK01") {
		t.Fatalf("expected TW01 DependentEntries to include HK01, got %v", twStep.DependentEntries)
	}
	if !slices.Contains(twStep.WouldHoldSubscriptions, "guarded-relay") {
		t.Fatalf("expected TW01 WouldHoldSubscriptions to include guarded-relay, got %v", twStep.WouldHoldSubscriptions)
	}
	if !twStep.DrainRecommended {
		t.Fatalf("expected TW01 DrainRecommended=true, got %+v", twStep)
	}
	for _, wantCmd := range []string{
		"mesh node drain TW01",
		"v1.13.0",
		"upstream sync --apply",
		"systemctl restart xrayctl-mesh.service",
		"mesh upgrade verify --node TW01 --target-version v1.13.0",
		"mesh node undrain TW01",
	} {
		if !slices.ContainsFunc(twStep.Commands, func(c string) bool { return strings.Contains(c, wantCmd) }) {
			t.Fatalf("TW01 plan commands missing %q: %v", wantCmd, twStep.Commands)
		}
	}

	// 2. Preview `mesh node drain TW01` (text and JSON) without --apply must NOT mutate state.
	previewTextOut, err := runMeshCapture(t, h.cpRT, "", "node", "drain", "TW01")
	if err != nil || !strings.Contains(previewTextOut, "guarded-relay") || !strings.Contains(previewTextOut, "--apply") {
		t.Fatalf("mesh node drain text preview failed: err=%v\n%s", err, previewTextOut)
	}
	previewOut, err := runMeshCapture(t, h.cpRT, "", "node", "drain", "TW01", "--json")
	if err != nil {
		t.Fatalf("mesh node drain preview failed: %v\n%s", err, previewOut)
	}
	var drainPreview struct {
		Applied                bool     `json:"applied"`
		Action                 string   `json:"action"`
		NodeName               string   `json:"node_name"`
		CurrentlyDrained       bool     `json:"currently_drained"`
		TargetDrain            bool     `json:"target_drain"`
		DependentEntries       []string `json:"dependent_entries"`
		ImpactedSubscriptions  []string `json:"impacted_subscriptions"`
		WouldHoldSubscriptions []string `json:"would_hold_subscriptions"`
		DrainRecommended       bool     `json:"drain_recommended"`
	}
	if err := json.Unmarshal([]byte(previewOut), &drainPreview); err != nil {
		t.Fatalf("unmarshal drain preview: %v\n%s", err, previewOut)
	}
	if drainPreview.Applied || drainPreview.Action != "drain" || drainPreview.NodeName != "TW01" ||
		drainPreview.CurrentlyDrained || !drainPreview.TargetDrain || !drainPreview.DrainRecommended {
		t.Fatalf("unexpected drain preview payload: %+v", drainPreview)
	}
	if !slices.Contains(drainPreview.DependentEntries, "HK01") ||
		!slices.Contains(drainPreview.WouldHoldSubscriptions, "guarded-relay") {
		t.Fatalf("drain preview missing expected impact: %+v", drainPreview)
	}
	trustBefore, err := mesh.LoadRootTrust(h.cpRT.meshDir())
	if err != nil || len(trustBefore.DrainedNodes) != 0 {
		t.Fatalf("drain preview mutated RootTrust.DrainedNodes: err=%v drained=%v", err, trustBefore.DrainedNodes)
	}
	if err := h.cpSrv.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}
	if st := h.cpSrv.StateSnapshot(); st.SpecGen != origSpecGen || st.Nodes[tw.id].MaintenanceDrain {
		t.Fatalf("drain preview mutated ClusterState: gen=%d->%d drained=%t", origSpecGen, st.SpecGen, st.Nodes[tw.id].MaintenanceDrain)
	}

	// 3. Apply `mesh node drain TW01 --reason "rolling upgrade" --apply --json`.
	drainOut, err := runMeshCapture(t, h.cpRT, "", "node", "drain", "TW01", "--reason", "rolling upgrade", "--apply", "--json")
	if err != nil {
		t.Fatalf("mesh node drain --apply failed: %v\n%s", err, drainOut)
	}
	var drainResp struct {
		Applied            bool                `json:"applied"`
		Action             string              `json:"action"`
		Drained            bool                `json:"drained"`
		Reason             string              `json:"reason"`
		LocalCommitted     bool                `json:"local_committed"`
		SubscriptionSynced bool                `json:"subscription_synced"`
		Rollout            mesh.RolloutSummary `json:"rollout"`
	}
	if err := json.Unmarshal([]byte(drainOut), &drainResp); err != nil {
		t.Fatalf("unmarshal drain apply response: %v\n%s", err, drainOut)
	}
	if !drainResp.Applied || drainResp.Action != "drain" || !drainResp.Drained ||
		drainResp.Reason != "rolling upgrade" || !drainResp.LocalCommitted {
		t.Fatalf("unexpected drain apply response: %+v", drainResp)
	}

	// Verify RootTrust.DrainedNodes[twID] == true.
	trustAfterDrain, err := mesh.LoadRootTrust(h.cpRT.meshDir())
	if err != nil || !trustAfterDrain.DrainedNodes[tw.id] {
		t.Fatalf("expected RootTrust.DrainedNodes[%s]==true, err=%v map=%v", tw.id, err, trustAfterDrain.DrainedNodes)
	}

	// Verify TW01 removed from HK01 upstreams and subscription desired routes, while TW01 retains identity/cert/Hy2/AllowDirect.
	if err := h.cpSrv.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}
	drainedState := h.cpSrv.StateSnapshot()
	drainedCompiled := h.cpSrv.CompiledSnapshot()
	hkAfterDrain := drainedCompiled.NodeSpecs[h.cpID]
	for _, up := range hkAfterDrain.Upstreams {
		if up.PeerID == tw.id || up.PeerName == "TW01" {
			t.Fatalf("drained node TW01 still present in HK01 compiled upstreams: %+v", hkAfterDrain.Upstreams)
		}
	}
	if !slices.ContainsFunc(hkAfterDrain.Upstreams, func(u mesh.DesiredUpstream) bool { return u.PeerName == "JP01" }) {
		t.Fatalf("expected JP01 to remain in HK01 upstreams after draining TW01, got %+v", hkAfterDrain.Upstreams)
	}
	if sel, sErr := load(h.cpRT.statePath); sErr != nil {
		t.Fatal(sErr)
	} else if hkNode, nErr := readNode(filepath.Dir(h.cpRT.statePath), sel.Revision); nErr != nil {
		t.Fatal(nErr)
	} else {
		for _, up := range hkNode.Upstreams {
			if up.PeerID == tw.id || up.PeerName == "TW01" {
				t.Fatalf("drained node TW01 still deployed in HK01 active revision upstreams: %+v", hkNode.Upstreams)
			}
		}
	}
	for _, subName := range []string{"guarded-relay", "hy2-emergency"} {
		for _, dr := range drainedCompiled.Subscriptions[subName].DesiredRoutes {
			if dr.Key.ExitKey == tw.id {
				t.Fatalf("drained node TW01 still present in compiled subscription %s: %+v", subName, dr)
			}
		}
	}
	if strings.Contains(h.subSrv.content("hy2-emergency"), "TW01") {
		t.Fatalf("expected TW01 removed from unguarded hy2-emergency subscription:\n%s", h.subSrv.content("hy2-emergency"))
	}

	twAfterDrain := drainedState.Nodes[tw.id]
	if twAfterDrain.NodeID != tw.id || twAfterDrain.LeaseState != mesh.LeaseReady || !twAfterDrain.MaintenanceDrain {
		t.Fatalf("unexpected drained TW01 record state: %+v", twAfterDrain)
	}
	if twAfterDrain.DesiredSpec.Hy2.Enabled != origHy2Enabled ||
		twAfterDrain.DesiredSpec.ExposeHy2Exit != origExposeHy2 ||
		twAfterDrain.DesiredSpec.AllowDirect != origAllowDirect {
		t.Fatalf("drain altered TW01 Hy2/AllowDirect flags: before=(hy2=%t exposeHy2=%t direct=%t) after=(hy2=%t exposeHy2=%t direct=%t)",
			origHy2Enabled, origExposeHy2, origAllowDirect,
			twAfterDrain.DesiredSpec.Hy2.Enabled, twAfterDrain.DesiredSpec.ExposeHy2Exit, twAfterDrain.DesiredSpec.AllowDirect)
	}
	if revokedIDs, err := mesh.RevokedIDs(h.cpRT.meshDir()); err != nil || slices.Contains(revokedIDs, tw.id) {
		t.Fatalf("maintenance drain must NOT revoke node certificate: err=%v revoked=%v", err, revokedIDs)
	}
	twIdentityAfterDrain, err := mesh.LoadAgentIdentity(tw.rt.meshDir())
	if err != nil || twIdentityAfterDrain.ClientCertPEM != twOrigIdentity.ClientCertPEM {
		t.Fatalf("maintenance drain altered TW01 client certificate: err=%v", err)
	}

	// Verify publishGuard HOLDS remote Sub-Store push for guarded-relay (does NOT treat drain as revocation bypass).
	if h.subSrv.patches("guarded-relay") != 1 {
		t.Fatalf("publishGuard HOLD violated on drain: expected 1 patch, got %d", h.subSrv.patches("guarded-relay"))
	}
	if h.subSrv.content("guarded-relay") != initialGuardedContent {
		t.Fatalf("publishGuard HOLD violated on drain: remote guarded-relay content changed")
	}

	// Verify mesh nodes, mesh rollout status, and mesh node describe TW01 --json all report drained: true.
	nodesJSONOut, err := runMeshCapture(t, h.cpRT, "", "nodes", "--json")
	if err != nil {
		t.Fatalf("mesh nodes --json failed: %v\n%s", err, nodesJSONOut)
	}
	var nodeRows []mesh.RolloutNodeRow
	if err := json.Unmarshal([]byte(nodesJSONOut), &nodeRows); err != nil {
		t.Fatalf("unmarshal mesh nodes: %v\n%s", err, nodesJSONOut)
	}
	if !slices.ContainsFunc(nodeRows, func(r mesh.RolloutNodeRow) bool { return r.NodeName == "TW01" && r.Drained }) {
		t.Fatalf("mesh nodes --json did not mark TW01 drained=true: %+v", nodeRows)
	}
	nodesTextOut, err := runMeshCapture(t, h.cpRT, "", "nodes")
	if err != nil || !strings.Contains(nodesTextOut, "[drained]") {
		t.Fatalf("mesh nodes text missing [drained]: err=%v\n%s", err, nodesTextOut)
	}

	rolloutOut, err := runMeshCapture(t, h.cpRT, "", "rollout", "status", "--json")
	if err != nil {
		t.Fatalf("mesh rollout status --json failed: %v\n%s", err, rolloutOut)
	}
	var rolloutRep mesh.RolloutSummary
	if err := json.Unmarshal([]byte(rolloutOut), &rolloutRep); err != nil {
		t.Fatalf("unmarshal rollout status: %v\n%s", err, rolloutOut)
	}
	if !slices.ContainsFunc(rolloutRep.Nodes, func(r mesh.RolloutNodeRow) bool { return r.NodeName == "TW01" && r.Drained }) {
		t.Fatalf("mesh rollout status --json did not mark TW01 drained=true: %+v", rolloutRep.Nodes)
	}
	var guardedSub mesh.RolloutSubRow
	for _, s := range rolloutRep.Subscriptions {
		if s.Name == "guarded-relay" {
			guardedSub = s
			break
		}
	}
	if guardedSub.PublishState != mesh.SubStateHeld || guardedSub.GuardDecision != mesh.GuardDecisionHold {
		t.Fatalf("expected guarded-relay PublishState=Held GuardDecision=hold on drain, got %+v", guardedSub)
	}

	descOut, err := runMeshCapture(t, h.cpRT, "", "node", "describe", "TW01", "--json")
	if err != nil {
		t.Fatalf("mesh node describe TW01 --json failed: %v\n%s", err, descOut)
	}
	var descObj map[string]any
	if err := json.Unmarshal([]byte(descOut), &descObj); err != nil {
		t.Fatalf("unmarshal node describe: %v\n%s", err, descOut)
	}
	if drained, _ := descObj["drained"].(bool); !drained {
		t.Fatalf("mesh node describe TW01 --json expected drained=true, got %s", descOut)
	}
	if reason, _ := descObj["maintenance_drain_reason"].(string); reason != "rolling upgrade" {
		t.Fatalf("mesh node describe TW01 --json expected maintenance_drain_reason='rolling upgrade', got %q", reason)
	}

	// 4. `mesh upgrade verify --node TW01 --target-version v1.13.0 --json` fails while TW01 is on current cliVersion.
	verifyFailOut, verifyFailErr := runMeshCapture(t, h.cpRT, "", "upgrade", "verify", "--node", "TW01", "--target-version", "v1.13.0", "--json")
	if verifyFailErr == nil {
		t.Fatalf("expected upgrade verify to fail while TW01 is on %s:\n%s", cliVersion, verifyFailOut)
	}
	var verifyFailRep upgradeVerifyReport
	if err := json.Unmarshal([]byte(verifyFailOut), &verifyFailRep); err != nil {
		t.Fatalf("unmarshal failed upgrade verify: %v\n%s", err, verifyFailOut)
	}
	if verifyFailRep.OK || verifyFailRep.ReadyNodes != 0 || len(verifyFailRep.Nodes) != 1 || verifyFailRep.Nodes[0].Ready {
		t.Fatalf("unexpected failed verify report: %+v", verifyFailRep)
	}

	// Simulate upgraded TW01 converging on its drained spec and reporting v1.13.0 CLI + Agent + current core.
	if _, _, err := tw.agent.Step(h.ctx); err != nil {
		t.Fatalf("TW01 pull drained spec: %v", err)
	}
	if _, err := tw.rt.dep.reconcileMeshNode(tw.rt.statePath, true, true, tw.rt.subClient); err != nil {
		t.Fatalf("TW01 reconcile drained spec: %v", err)
	}
	twUpgradedStatus, err := mesh.LoadAgentStatus(tw.rt.meshDir())
	if err != nil {
		t.Fatal(err)
	}
	twUpgradedStatus.Software.Version = "v1.13.0"
	twUpgradedStatus.Software.CoreVersion = core.Version
	if err := mesh.SaveAgentStatus(tw.rt.meshDir(), twUpgradedStatus); err != nil {
		t.Fatal(err)
	}
	tw.agent.Software = mesh.SoftwareVersion{
		Version:     "v1.13.0",
		CoreVersion: core.Version,
		BuildNumber: "dev",
		GitCommit:   "unknown",
	}
	if _, _, err := tw.agent.Step(h.ctx); err != nil {
		t.Fatalf("TW01 upgraded heartbeat: %v", err)
	}

	verifyPassOut, err := runMeshCapture(t, h.cpRT, "", "upgrade", "verify", "--node", "TW01", "--target-version", "v1.13.0", "--json")
	if err != nil {
		t.Fatalf("expected upgrade verify to pass after TW01 upgrade: err=%v\n%s", err, verifyPassOut)
	}
	var verifyPassRep upgradeVerifyReport
	if err := json.Unmarshal([]byte(verifyPassOut), &verifyPassRep); err != nil {
		t.Fatalf("unmarshal passed upgrade verify: %v\n%s", err, verifyPassOut)
	}
	if !verifyPassRep.OK || verifyPassRep.ReadyNodes != 1 || verifyPassRep.DrainedNodes != 1 || len(verifyPassRep.Nodes) != 1 {
		t.Fatalf("unexpected passed verify report: %+v", verifyPassRep)
	}
	verNode := verifyPassRep.Nodes[0]
	if !verNode.Ready || !verNode.Drained || verNode.Phase != mesh.PhaseConverged {
		t.Fatalf("expected TW01 ready=true drained=true phase=Converged, got %+v", verNode)
	}
	if !slices.ContainsFunc(verNode.NextSteps, func(s string) bool { return strings.Contains(s, "undrain TW01") }) {
		t.Fatalf("expected undrain next step for drained verified node, got %v", verNode.NextSteps)
	}

	// 5. Test --allow-core-skew when CoreVersion is 26.11.9: fails without flag, passes with flag.
	twUpgradedStatus.Software.CoreVersion = core.LegacyVersion
	if err := mesh.SaveAgentStatus(tw.rt.meshDir(), twUpgradedStatus); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tw.agent.Step(h.ctx); err != nil {
		t.Fatalf("TW01 legacy core heartbeat: %v", err)
	}

	skewFailOut, skewFailErr := runMeshCapture(t, h.cpRT, "", "upgrade", "verify", "--node", "TW01", "--target-version", "v1.13.0", "--json")
	if skewFailErr == nil {
		t.Fatalf("expected upgrade verify to fail on core %s without --allow-core-skew:\n%s", core.LegacyVersion, skewFailOut)
	}
	var skewFailRep upgradeVerifyReport
	if err := json.Unmarshal([]byte(skewFailOut), &skewFailRep); err != nil {
		t.Fatalf("unmarshal core skew verify fail: %v\n%s", err, skewFailOut)
	}
	if skewFailRep.OK || len(skewFailRep.Nodes) != 1 || skewFailRep.Nodes[0].Ready ||
		!slices.ContainsFunc(skewFailRep.Nodes[0].Issues, func(s string) bool { return strings.Contains(s, core.LegacyVersion) }) {
		t.Fatalf("expected verify issue mentioning %s, got %+v", core.LegacyVersion, skewFailRep)
	}

	skewPassOut, err := runMeshCapture(t, h.cpRT, "", "upgrade", "verify", "--node", "TW01", "--target-version", "v1.13.0", "--allow-core-skew", "--json")
	if err != nil {
		t.Fatalf("expected upgrade verify --allow-core-skew to pass: err=%v\n%s", err, skewPassOut)
	}
	var skewPassRep upgradeVerifyReport
	if err := json.Unmarshal([]byte(skewPassOut), &skewPassRep); err != nil {
		t.Fatalf("unmarshal core skew verify pass: %v\n%s", err, skewPassOut)
	}
	if !skewPassRep.OK || !skewPassRep.AllowCoreSkew || len(skewPassRep.Nodes) != 1 || !skewPassRep.Nodes[0].Ready {
		t.Fatalf("expected allow-core-skew pass report, got %+v", skewPassRep)
	}

	// Restore TW01 core version before undrain.
	twUpgradedStatus.Software.CoreVersion = core.Version
	if err := mesh.SaveAgentStatus(tw.rt.meshDir(), twUpgradedStatus); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tw.agent.Step(h.ctx); err != nil {
		t.Fatal(err)
	}

	// 6. Run `mesh node undrain TW01 --apply --json`: clears RootTrust.DrainedNodes, restores upstreams & subscription sync.
	undrainOut, err := runMeshCapture(t, h.cpRT, "", "node", "undrain", "TW01", "--apply", "--json")
	if err != nil {
		t.Fatalf("mesh node undrain --apply failed: %v\n%s", err, undrainOut)
	}
	var undrainResp struct {
		Applied            bool                `json:"applied"`
		Action             string              `json:"action"`
		Drained            bool                `json:"drained"`
		LocalCommitted     bool                `json:"local_committed"`
		SubscriptionSynced bool                `json:"subscription_synced"`
		Rollout            mesh.RolloutSummary `json:"rollout"`
	}
	if err := json.Unmarshal([]byte(undrainOut), &undrainResp); err != nil {
		t.Fatalf("unmarshal undrain response: %v\n%s", err, undrainOut)
	}
	if !undrainResp.Applied || undrainResp.Action != "undrain" || undrainResp.Drained ||
		!undrainResp.LocalCommitted || !undrainResp.SubscriptionSynced {
		t.Fatalf("unexpected undrain response: %+v", undrainResp)
	}

	trustAfterUndrain, err := mesh.LoadRootTrust(h.cpRT.meshDir())
	if err != nil || trustAfterUndrain.DrainedNodes[tw.id] || len(trustAfterUndrain.DrainedNodes) != 0 {
		t.Fatalf("expected RootTrust.DrainedNodes cleared after undrain, err=%v map=%v", err, trustAfterUndrain.DrainedNodes)
	}
	if err := h.cpSrv.ReloadFromDisk(); err != nil {
		t.Fatal(err)
	}
	hkAfterUndrain := h.cpSrv.CompiledSnapshot().NodeSpecs[h.cpID]
	if !slices.ContainsFunc(hkAfterUndrain.Upstreams, func(u mesh.DesiredUpstream) bool { return u.PeerID == tw.id && u.PeerName == "TW01" }) {
		t.Fatalf("expected TW01 restored to HK01 upstreams after undrain, got %+v", hkAfterUndrain.Upstreams)
	}
	if !strings.Contains(h.subSrv.content("hy2-emergency"), "TW01") {
		t.Fatalf("expected TW01 restored to hy2-emergency after undrain:\n%s", h.subSrv.content("hy2-emergency"))
	}
	if diffOut, err := runMeshCapture(t, h.cpRT, "", "sub", "diff", "--check", "--json"); err != nil || !strings.Contains(diffOut, `"all_in_sync": true`) {
		t.Fatalf("expected all subscriptions back in_sync after undrain, err=%v\n%s", err, diffOut)
	}
	// Converge TW01 on the undrained spec and verify cluster-wide convergence & drained=false.
	h.convergeAll(t)
	postUndrainRolloutOut, err := runMeshCapture(t, h.cpRT, "", "rollout", "status", "--json")
	if err != nil {
		t.Fatalf("rollout status after undrain failed: %v\n%s", err, postUndrainRolloutOut)
	}
	var postUndrainRollout mesh.RolloutSummary
	if err := json.Unmarshal([]byte(postUndrainRolloutOut), &postUndrainRollout); err != nil {
		t.Fatalf("unmarshal post-undrain rollout: %v\n%s", err, postUndrainRolloutOut)
	}
	if !postUndrainRollout.Converged || slices.ContainsFunc(postUndrainRollout.Nodes, func(r mesh.RolloutNodeRow) bool { return r.NodeName == "TW01" && r.Drained }) {
		t.Fatalf("expected converged cluster with TW01 drained=false after undrain, got %+v", postUndrainRollout)
	}

	// 7. Verify strict 4-wave ordering (control_plane -> exit -> relay -> entry) across all roles.
	h.joinWorker(t, "203.0.113.23", "SG", mesh.RoleRelay)
	h.joinWorker(t, "203.0.113.24", "US", mesh.RoleEntry)
	h.convergeAll(t)

	allWavesOut, err := runMeshCapture(t, h.cpRT, "", "upgrade", "plan", "--target-version", "v1.13.0", "--json")
	if err != nil {
		t.Fatalf("mesh upgrade plan (all 4 waves) failed: %v\n%s", err, allWavesOut)
	}
	var allWavesPlan mesh.UpgradePlan
	if err := json.Unmarshal([]byte(allWavesOut), &allWavesPlan); err != nil {
		t.Fatalf("unmarshal 4-wave plan: %v\n%s", err, allWavesOut)
	}
	gotWaves := make([]string, 0, len(allWavesPlan.Steps))
	for _, st := range allWavesPlan.Steps {
		gotWaves = append(gotWaves, st.Wave)
	}
	wantWaves := []string{"control_plane", "exit", "exit", "relay", "entry"}
	if !slices.Equal(gotWaves, wantWaves) {
		t.Fatalf("expected strict wave order %v, got %v", wantWaves, gotWaves)
	}
}

func newMemberChangeCluster(t *testing.T) (*v112ClusterHarness, *v112Worker) {
	t.Helper()
	h := newV112ClusterHarness(t, "relay")
	tw := h.joinWorker(t, "203.0.113.21", "TW", mesh.RoleExit)
	h.joinWorker(t, "203.0.113.22", "JP", mesh.RoleExit)
	h.applySpec(t, `
apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: relay
    format: uri
    routes:
      - kind: relay
        entry: {nodes: [HK01], protocol: vless}
        exit: {regions: [TW, JP], protocol: vless}
`)
	h.convergeAll(t)
	return h, tw
}

func TestV112AuditFailureStillPropagatesRevocation(t *testing.T) {
	for name, args := range map[string][]string{
		"kick":   {"node", "kick", "TW01", "--apply", "--json"},
		"revoke": {"revoke", "--node", "TW01", "--apply", "--json"},
	} {
		t.Run(name, func(t *testing.T) {
			h, tw := newMemberChangeCluster(t)
			dir := h.cpRT.meshDir()
			path := filepath.Join(dir, mesh.SecurityAuditFile)
			const damaged = "bad-record-must-not-leak\n"
			if err := os.WriteFile(path, []byte(damaged), 0600); err != nil {
				t.Fatal(err)
			}
			before := h.subSrv.patches("relay")
			if !strings.Contains(h.subSrv.content("relay"), "TW01") {
				t.Fatal("missing initial relay route")
			}
			out, err := runMeshCapture(t, h.cpRT, "", args...)
			var result meshOpOutcome
			if !errors.Is(err, mesh.ErrAuditAfterCommit) || json.Unmarshal([]byte(out), &result) != nil ||
				!result.LocalCommitted || !result.PartialFailure || strings.Contains(out, "bad-record") {
				t.Fatalf("expected a committed audit failure: %v", err)
			}
			revoked, err := mesh.RevokedIDs(dir)
			if err != nil || !slices.Contains(revoked, tw.id) {
				t.Fatal("revocation not committed")
			}
			spec, err := mesh.LoadAgentSpecStrict(dir)
			if err != nil || !slices.Contains(spec.RevokedPeerIDs, tw.id) {
				t.Fatal("revocation not propagated to control-plane agent")
			}
			if h.subSrv.patches("relay") <= before || strings.Contains(h.subSrv.content("relay"), "TW01") {
				t.Fatal("revoked route not immediately withdrawn from Sub-Store")
			}
			alerts, err := runMeshCapture(t, h.cpRT, "", "alerts", "--json")
			var report struct {
				Alerts []clusterAlert `json:"alerts"`
			}
			if err == nil || !strings.Contains(err.Error(), "集群存在活动告警") || json.Unmarshal([]byte(alerts), &report) != nil ||
				strings.Contains(alerts, "bad-record") || !slices.ContainsFunc(report.Alerts, func(a clusterAlert) bool {
				return a.Code == "security_audit_integrity" && a.Severity == "critical"
			}) {
				t.Fatalf("missing or unsafe audit alert: %v", err)
			}
			var doctor bytes.Buffer
			var diagnosis clusterDoctorReport
			if runClusterDoctor(h.cpRT.statePath, true, &doctor) == nil || json.Unmarshal(doctor.Bytes(), &diagnosis) != nil ||
				diagnosis.OK || strings.Contains(doctor.String(), "bad-record") || !slices.ContainsFunc(diagnosis.Checks, func(c diagnosticCheck) bool {
				return c.ID == "security_audit_integrity" && c.Status == "fail"
			}) {
				t.Fatal("missing or unsafe audit diagnostic")
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != damaged {
				t.Fatal("damaged audit history was overwritten")
			}
		})
	}
}

func TestV112RevocationRolloutErrors(t *testing.T) {
	for name, args := range map[string][]string{
		"kick":   {"node", "kick", "TW01", "--apply", "--json"},
		"revoke": {"revoke", "--node", "TW01", "--apply", "--json"},
		"prune":  {"node", "prune", "--apply", "--json"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newV112ClusterHarness(t)
			tw := h.joinWorker(t, "203.0.113.21", "TW", mesh.RoleExit)
			if name == "prune" {
				if _, err := runMeshCapture(t, h.cpRT, "", "revoke", "--node", "TW01", "--apply"); err != nil {
					t.Fatal(err)
				}
			}
			dir := filepath.Join(h.cpRT.meshDir(), "subscriptions")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "meta.json"), []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
			out, err := runMeshCapture(t, h.cpRT, "", args...)
			var result meshOpOutcome
			if err == nil || json.Unmarshal([]byte(out), &result) != nil || !result.LocalCommitted ||
				!result.PartialFailure || result.SubscriptionSynced || !strings.Contains(out, "已本地提交，后续检查失败") {
				t.Fatalf("expected a committed change with rollout failure: %v", err)
			}
			events, err := mesh.ReadSecurityAuditEvents(h.cpRT.meshDir(), 0)
			count := 0
			for _, ev := range events {
				if ev.NodeID == tw.id && (ev.Type == "NodeRevoked" || ev.Type == "NodeKicked") {
					count++
				}
			}
			if err != nil || count != 1 {
				t.Fatalf("expected exactly one revocation event, got %d: %v", count, err)
			}
		})
	}
}

func TestV112CommittedMemberChangeFailures(t *testing.T) {
	t.Run("role_rollout", func(t *testing.T) {
		h := newV112ClusterHarness(t)
		tw := h.joinWorker(t, "203.0.113.21", "TW", mesh.RoleExit)
		// Without a declaration there is no push. Only the rollout summary reads the metadata.
		dir := filepath.Join(h.cpRT.meshDir(), "subscriptions")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "meta.json"), []byte("{"), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := runMeshCapture(t, h.cpRT, "", "node", "set-role", "--node", "TW01", "--role", "entry")
		if err == nil || !strings.Contains(err.Error(), "已本地提交，后续检查失败") || strings.Contains(out, "已将节点") {
			t.Fatalf("expected a committed role change and failed rollout check, got %v", err)
		}
		trust, err := mesh.LoadRootTrust(h.cpRT.meshDir())
		if err != nil || trust.MemberRoles[tw.id] != mesh.RoleEntry {
			t.Fatal("rollout error rolled back a committed role change")
		}
	})

	t.Run("audit", func(t *testing.T) {
		h := newV112ClusterHarness(t)
		worker := h.joinWorker(t, "203.0.113.21", "TW", mesh.RoleExit)
		dir := h.cpRT.meshDir()
		path := filepath.Join(dir, mesh.SecurityAuditFile)
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{
			{"node", "drain", "TW01", "--apply", "--json"},
			{"node", "undrain", "TW01", "--apply", "--json"},
			{"node", "set-role", "--node", "TW01", "--role", "entry", "--json"},
		} {
			out, err := runMeshCapture(t, h.cpRT, "", args...)
			var result meshOpOutcome
			if !errors.Is(err, mesh.ErrAuditAfterCommit) || json.Unmarshal([]byte(out), &result) != nil ||
				!result.LocalCommitted || !result.PartialFailure || !strings.Contains(out, "安全审计日志失败") {
				t.Fatalf("%s should report a committed audit failure: %v", args[1], err)
			}
			trust, err := mesh.LoadRootTrust(dir)
			if err != nil || trust.DrainedNodes[worker.id] != (args[1] == "drain") ||
				(args[1] == "set-role" && trust.MemberRoles[worker.id] != mesh.RoleEntry) {
				t.Fatalf("%s did not preserve committed authorization", args[1])
			}
		}
	})

	for _, args := range [][]string{
		{"node", "drain", "TW01", "--apply", "--json"},
		{"node", "set-role", "--node", "TW01", "--role", "entry", "--json"},
		{"node", "kick", "TW01", "--apply", "--json"},
		{"revoke", "--node", "TW01", "--apply", "--json"},
	} {
		action := args[1]
		if args[0] == "revoke" {
			action = "revoke"
		}
		t.Run("subscription_"+action, func(t *testing.T) {
			h, tw := newMemberChangeCluster(t)
			h.subSrv.mu.Lock()
			delete(h.subSrv.subs, "relay")
			h.subSrv.mu.Unlock()
			out, err := runMeshCapture(t, h.cpRT, "", args...)
			var result struct {
				meshOpOutcome
				Error     string            `json:"error"`
				SubErrors map[string]string `json:"substore_errors"`
			}
			if err == nil || json.Unmarshal([]byte(out), &result) != nil || !result.LocalCommitted ||
				!result.PartialFailure || result.SubscriptionSynced || result.Error == "" || result.SubErrors["relay"] == "" {
				t.Fatalf("expected committed %s with a subscription error, got %v, %+v", action, err, result)
			}
			if args[1] == "set-role" {
				trust, err := mesh.LoadRootTrust(h.cpRT.meshDir())
				if err != nil || trust.MemberRoles[tw.id] != mesh.RoleEntry {
					t.Fatal("subscription failure rolled back a committed role change")
				}
			}
		})
	}
}

func TestV112RestorePreviewPreservesDrainAuthorization(t *testing.T) {
	h := newV112ClusterHarness(t)
	h.joinWorker(t, "203.0.113.21", "TW", mesh.RoleExit)
	h.convergeAll(t)
	backup := func() string {
		t.Helper()
		out, err := runMeshCapture(t, h.cpRT, "", "backup", "create", "--json")
		var b struct{ Name string }
		if err != nil || json.Unmarshal([]byte(out), &b) != nil || b.Name == "" {
			t.Fatalf("backup failed: %v", err)
		}
		return b.Name
	}
	check := func(name string, safe bool) {
		t.Helper()
		out, err := runMeshCapture(t, h.cpRT, "", "backup", "restore-preview", "--name", name, "--json")
		var p mesh.BackupRestorePreview
		if err != nil || json.Unmarshal([]byte(out), &p) != nil || !p.Verified || p.SafeToRestore != safe ||
			(!safe && !strings.Contains(strings.Join(p.Conflicts, " "), "维护排空授权")) {
			t.Fatalf("expected safe=%t, got safe=%t, conflicts=%v, err=%v", safe, p.SafeToRestore, p.Conflicts, err)
		}
	}
	before := backup()
	if _, err := runMeshCapture(t, h.cpRT, "", "node", "drain", "TW01", "--apply"); err != nil {
		t.Fatal(err)
	}
	check(before, false)
	during := backup()
	check(during, true)
	if _, err := runMeshCapture(t, h.cpRT, "", "node", "undrain", "TW01", "--apply"); err != nil {
		t.Fatal(err)
	}
	check(during, false)
	check(before, true)
}

func TestV112ControlPlaneBackupCreateVerifyRestorePreviewAndDestroy(t *testing.T) {
	h := newV112ClusterHarness(t)
	tw := h.joinWorker(t, "203.0.113.21", "TW", mesh.RoleExit)

	// Prepare control plane static-check unit expectation and import an encrypted static upstream.
	baseSel, err := load(h.cpRT.statePath)
	if err != nil {
		t.Fatal(err)
	}
	baseSel.Static = true
	h.cpMgr.previousUnit, err = h.cpRT.dep.service.expectedUnit(baseSel)
	if err != nil {
		t.Fatal(err)
	}

	const staticSecretPass = "synthetic-v112-backup-secret"
	staticURI := "socks5://testuser:" + staticSecretPass + "@1.1.1.1:1080"
	secretFile := filepath.Join(t.TempDir(), "static-upstream.uri")
	if err := os.WriteFile(secretFile, []byte(staticURI+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := runMeshCapture(t, h.cpRT, "", "static", "import", "--ref", "us-v1", "--file", secretFile, "--json"); err != nil {
		t.Fatalf("mesh static import failed: %v\n%s", err, out)
	}

	// Apply cluster.yaml referencing both the static upstream and TW01 relay (creates spec-history/1.json).
	h.applySpec(t, `
apiVersion: xrayctl/v1
kind: ClusterSpec
staticUpstreams:
  - name: US-ISP
    protocol: socks5
    secretRef: us-v1
subscriptions:
  - name: combined-sub
    format: uri
    routes:
      - kind: static
        entry:
          nodes: [HK01]
          protocol: vless
        upstreams: [US-ISP]
      - kind: relay
        entry:
          nodes: [HK01]
          protocol: vless
        exit:
          nodes: [TW01]
          protocol: vless
`)
	h.convergeAll(t)

	// Collect sensitive values that must NEVER appear in any backup CLI output.
	cpIdentity, err := mesh.LoadAgentIdentity(h.cpRT.meshDir())
	if err != nil {
		t.Fatal(err)
	}
	forbiddenSecrets := []string{
		staticSecretPass,
		staticURI,
		cpIdentity.PrivateKeyPEM,
	}
	if len(cpIdentity.ControlPlanes) > 0 {
		forbiddenSecrets = append(forbiddenSecrets,
			cpIdentity.ControlPlanes[0].ControlUUID,
			cpIdentity.ControlPlanes[0].PublicKey,
		)
	}

	// 1. Default `mesh backup create --json` (excludes static-vault.json / static-vault.key / static.key).
	createOut, err := runMeshCapture(t, h.cpRT, "", "backup", "create", "--json")
	if err != nil {
		t.Fatalf("mesh backup create failed: %v\n%s", err, createOut)
	}
	assertNoLeakedSecrets(t, "backup create default", createOut, forbiddenSecrets)

	var defaultCreate struct {
		Created   bool                `json:"created"`
		Name      string              `json:"name"`
		BackupDir string              `json:"backup_dir"`
		Manifest  mesh.BackupManifest `json:"manifest"`
	}
	if err := json.Unmarshal([]byte(createOut), &defaultCreate); err != nil {
		t.Fatalf("unmarshal default backup create: %v\n%s", err, createOut)
	}
	if !defaultCreate.Created || !strings.HasPrefix(defaultCreate.Name, mesh.BackupCPPrefix) ||
		defaultCreate.Manifest.Kind != mesh.BackupKindControlPlane || defaultCreate.Manifest.IncludesStaticSecrets {
		t.Fatalf("unexpected default backup create payload: %+v", defaultCreate)
	}
	for _, excluded := range []string{"static-vault.json", mesh.StaticVaultKey, mesh.StaticKeyFile} {
		if slices.Contains(defaultCreate.Manifest.Files, excluded) {
			t.Fatalf("default backup manifest must exclude %s, got %v", excluded, defaultCreate.Manifest.Files)
		}
		if _, err := os.Lstat(filepath.Join(defaultCreate.BackupDir, excluded)); !os.IsNotExist(err) {
			t.Fatalf("default backup dir must not contain %s, stat err=%v", excluded, err)
		}
	}
	if !slices.Contains(defaultCreate.Manifest.Files, filepath.Join("spec-history", "1.json")) {
		t.Fatalf("expected spec-history/1.json in default backup manifest, got %v", defaultCreate.Manifest.Files)
	}

	// Verify default backup passes `mesh backup verify --name ... --json`.
	verifyDefaultOut, err := runMeshCapture(t, h.cpRT, "", "backup", "verify", "--name", defaultCreate.Name, "--json")
	if err != nil {
		t.Fatalf("mesh backup verify (default) failed: %v\n%s", err, verifyDefaultOut)
	}
	assertNoLeakedSecrets(t, "backup verify default", verifyDefaultOut, forbiddenSecrets)
	var verifyDefaultRep mesh.BackupVerifyReport
	if err := json.Unmarshal([]byte(verifyDefaultOut), &verifyDefaultRep); err != nil {
		t.Fatalf("unmarshal default backup verify: %v\n%s", err, verifyDefaultOut)
	}
	if !verifyDefaultRep.OK || verifyDefaultRep.Summary.IncludesStaticSecrets || verifyDefaultRep.Summary.HistoryRevisions != 1 {
		t.Fatalf("unexpected default backup verify report: %+v", verifyDefaultRep)
	}
	if chk := findBackupCheck(t, verifyDefaultRep, "static_vault"); chk.Status != "skipped" {
		t.Fatalf("expected default backup static_vault check skipped, got %+v", chk)
	}
	if chk := findBackupCheck(t, verifyDefaultRep, "spec_history_chain"); chk.Status != "pass" {
		t.Fatalf("expected default backup spec_history_chain check pass, got %+v", chk)
	}

	// Verify default backup appears in `mesh backup list --json`.
	listOut, err := runMeshCapture(t, h.cpRT, "", "backup", "list", "--json")
	if err != nil {
		t.Fatalf("mesh backup list failed: %v\n%s", err, listOut)
	}
	var listRep struct {
		Backups []mesh.BackupManifest `json:"backups"`
		Deleted bool                  `json:"deleted"`
	}
	if err := json.Unmarshal([]byte(listOut), &listRep); err != nil {
		t.Fatalf("unmarshal backup list: %v\n%s", err, listOut)
	}
	if !slices.ContainsFunc(listRep.Backups, func(m mesh.BackupManifest) bool {
		return m.Name == defaultCreate.Name && m.Kind == mesh.BackupKindControlPlane
	}) {
		t.Fatalf("expected %s in mesh backup list, got %+v", defaultCreate.Name, listRep.Backups)
	}

	// 2. Run `mesh backup restore-preview --name ... --json` on same_cluster_cp.
	previewOut, err := runMeshCapture(t, h.cpRT, "", "backup", "restore-preview", "--name", defaultCreate.Name, "--json")
	if err != nil {
		t.Fatalf("mesh backup restore-preview failed: %v\n%s", err, previewOut)
	}
	assertNoLeakedSecrets(t, "backup restore-preview", previewOut, forbiddenSecrets)
	var preview mesh.BackupRestorePreview
	if err := json.Unmarshal([]byte(previewOut), &preview); err != nil {
		t.Fatalf("unmarshal restore-preview: %v\n%s", err, previewOut)
	}
	if !preview.Verified || !preview.SafeToRestore || preview.HostState != mesh.HostStateSameClusterCP {
		t.Fatalf("expected verified=true safe_to_restore=true host_state=%s, got verified=%t safe=%t host_state=%s conflicts=%v",
			mesh.HostStateSameClusterCP, preview.Verified, preview.SafeToRestore, preview.HostState, preview.Conflicts)
	}
	if !preview.EndpointComparison.Matches {
		t.Fatalf("expected same-host endpoint comparison match, got %+v", preview.EndpointComparison)
	}
	if !slices.ContainsFunc(preview.ExcludedOrMissing, func(ex mesh.RestoreExclusion) bool {
		return ex.Name == "static_vault" || strings.Contains(ex.Reason, "static-vault")
	}) {
		t.Fatalf("expected static_vault under excluded_or_missing, got %+v", preview.ExcludedOrMissing)
	}

	// 3. Revoke TW01 AFTER backup, then re-run restore-preview -> CRL anti-rollback MUST detect newer_live_revocations!
	if out, err := runMeshCapture(t, h.cpRT, "", "revoke", "--node", "TW01", "--apply", "--json"); err != nil {
		t.Fatalf("mesh revoke TW01 failed: %v\n%s", err, out)
	}
	afterRevokeOut, err := runMeshCapture(t, h.cpRT, "", "backup", "restore-preview", "--name", defaultCreate.Name, "--json")
	if err != nil {
		t.Fatalf("restore-preview after revoke should still verify backup integrity: err=%v\n%s", err, afterRevokeOut)
	}
	assertNoLeakedSecrets(t, "backup restore-preview after revoke", afterRevokeOut, forbiddenSecrets)
	var afterRevokePreview mesh.BackupRestorePreview
	if err := json.Unmarshal([]byte(afterRevokeOut), &afterRevokePreview); err != nil {
		t.Fatalf("unmarshal post-revoke restore-preview: %v\n%s", err, afterRevokeOut)
	}
	if !afterRevokePreview.Verified || afterRevokePreview.SafeToRestore {
		t.Fatalf("expected verified=true safe_to_restore=false after newer revocation, got verified=%t safe=%t",
			afterRevokePreview.Verified, afterRevokePreview.SafeToRestore)
	}
	if !afterRevokePreview.CRLAntiRollback.Checked || afterRevokePreview.CRLAntiRollback.Safe ||
		!slices.Contains(afterRevokePreview.NewerLiveRevocations, tw.id) ||
		!slices.Contains(afterRevokePreview.CRLAntiRollback.NewerLiveRevocations, tw.id) {
		t.Fatalf("expected CRL anti-rollback to report TW01 (%s) in newer_live_revocations, got crl=%+v top=%v",
			tw.id, afterRevokePreview.CRLAntiRollback, afterRevokePreview.NewerLiveRevocations)
	}

	// 4. Run `mesh backup create --include-static-secrets --json` & verify offline static_vault AES-GCM decryption check.
	staticCreateOut, err := runMeshCapture(t, h.cpRT, "", "backup", "create", "--include-static-secrets", "--json")
	if err != nil {
		t.Fatalf("mesh backup create --include-static-secrets failed: %v\n%s", err, staticCreateOut)
	}
	assertNoLeakedSecrets(t, "backup create with static secrets", staticCreateOut, forbiddenSecrets)
	var staticCreate struct {
		Created   bool                `json:"created"`
		Name      string              `json:"name"`
		BackupDir string              `json:"backup_dir"`
		Manifest  mesh.BackupManifest `json:"manifest"`
	}
	if err := json.Unmarshal([]byte(staticCreateOut), &staticCreate); err != nil {
		t.Fatalf("unmarshal static backup create: %v\n%s", err, staticCreateOut)
	}
	if !staticCreate.Created || !staticCreate.Manifest.IncludesStaticSecrets || staticCreate.Name == defaultCreate.Name {
		t.Fatalf("unexpected static backup create payload: %+v", staticCreate)
	}
	for _, included := range []string{"static-vault.json", mesh.StaticVaultKey, mesh.StaticKeyFile} {
		if !slices.Contains(staticCreate.Manifest.Files, included) {
			t.Fatalf("expected %s in --include-static-secrets manifest, got %v", included, staticCreate.Manifest.Files)
		}
	}

	verifyStaticOut, err := runMeshCapture(t, h.cpRT, "", "backup", "verify", "--name", staticCreate.Name, "--json")
	if err != nil {
		t.Fatalf("mesh backup verify (static secrets) failed: %v\n%s", err, verifyStaticOut)
	}
	assertNoLeakedSecrets(t, "backup verify with static secrets", verifyStaticOut, forbiddenSecrets)
	var verifyStaticRep mesh.BackupVerifyReport
	if err := json.Unmarshal([]byte(verifyStaticOut), &verifyStaticRep); err != nil {
		t.Fatalf("unmarshal static backup verify: %v\n%s", err, verifyStaticOut)
	}
	if !verifyStaticRep.OK || !verifyStaticRep.Summary.IncludesStaticSecrets {
		t.Fatalf("unexpected static backup verify report: %+v", verifyStaticRep)
	}
	if chk := findBackupCheck(t, verifyStaticRep, "static_vault"); chk.Status != "pass" || !strings.Contains(chk.Message, "AES-GCM") {
		t.Fatalf("expected static_vault AES-GCM pass check, got %+v", chk)
	}

	// 5. Tamper with a file inside the backup -> BOTH verify and restore-preview MUST fail with non-zero error.
	tamperedFile := filepath.Join(staticCreate.BackupDir, "cluster.yaml")
	origYAML, err := os.ReadFile(tamperedFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tamperedFile, append(origYAML, []byte("\n# tampered-by-test\n")...), 0600); err != nil {
		t.Fatal(err)
	}

	tamperVerifyOut, tamperVerifyErr := runMeshCapture(t, h.cpRT, "", "backup", "verify", "--name", staticCreate.Name, "--json")
	if tamperVerifyErr == nil {
		t.Fatalf("expected tampered backup verify to fail, output:\n%s", tamperVerifyOut)
	}
	var tamperVerifyRep mesh.BackupVerifyReport
	if err := json.Unmarshal([]byte(tamperVerifyOut), &tamperVerifyRep); err != nil || tamperVerifyRep.OK {
		t.Fatalf("expected ok=false on tampered verify: err=%v rep=%+v", err, tamperVerifyRep)
	}

	tamperPreviewOut, tamperPreviewErr := runMeshCapture(t, h.cpRT, "", "backup", "restore-preview", "--name", staticCreate.Name, "--json")
	if tamperPreviewErr == nil {
		t.Fatalf("expected tampered backup restore-preview to fail, output:\n%s", tamperPreviewOut)
	}
	var tamperPreviewRep mesh.BackupRestorePreview
	if err := json.Unmarshal([]byte(tamperPreviewOut), &tamperPreviewRep); err != nil || tamperPreviewRep.Verified || tamperPreviewRep.SafeToRestore {
		t.Fatalf("expected verified=false safe_to_restore=false on tampered preview: err=%v rep=%+v", err, tamperPreviewRep)
	}

	// 6. Test `mesh backup destroy --name ...`: preview -> reject unmanaged extra file -> clean --apply removal.
	destroyPreviewOut, err := runMeshCapture(t, h.cpRT, "", "backup", "destroy", "--name", defaultCreate.Name, "--json")
	if err != nil {
		t.Fatalf("mesh backup destroy preview failed: %v\n%s", err, destroyPreviewOut)
	}
	if !strings.Contains(destroyPreviewOut, `"deleted": false`) {
		t.Fatalf("expected deleted=false on destroy preview:\n%s", destroyPreviewOut)
	}
	if _, err := os.Stat(defaultCreate.BackupDir); err != nil {
		t.Fatalf("destroy preview removed backup dir unexpectedly: %v", err)
	}

	extraFile := filepath.Join(defaultCreate.BackupDir, "unmanaged-extra.txt")
	if err := os.WriteFile(extraFile, []byte("do not delete me\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := runMeshCapture(t, h.cpRT, "", "backup", "destroy", "--name", defaultCreate.Name, "--apply", "--json"); err == nil {
		t.Fatalf("expected destroy --apply to reject extra unmanaged file, output:\n%s", out)
	}
	if _, err := os.Stat(defaultCreate.BackupDir); err != nil {
		t.Fatalf("backup dir should still exist after rejected destroy: %v", err)
	}

	if err := os.Remove(extraFile); err != nil {
		t.Fatal(err)
	}
	destroyApplyOut, err := runMeshCapture(t, h.cpRT, "", "backup", "destroy", "--name", defaultCreate.Name, "--apply", "--json")
	if err != nil {
		t.Fatalf("mesh backup destroy --apply failed after removing extra file: %v\n%s", err, destroyApplyOut)
	}
	if !strings.Contains(destroyApplyOut, `"deleted": true`) {
		t.Fatalf("expected deleted=true on destroy --apply:\n%s", destroyApplyOut)
	}
	if _, err := os.Stat(defaultCreate.BackupDir); !os.IsNotExist(err) {
		t.Fatalf("expected backup dir %s to be deleted cleanly, stat err=%v", defaultCreate.BackupDir, err)
	}
	postDestroyListOut, err := runMeshCapture(t, h.cpRT, "", "backup", "list", "--json")
	if err != nil {
		t.Fatalf("mesh backup list after destroy failed: %v\n%s", err, postDestroyListOut)
	}
	var postDestroyList struct {
		Backups []mesh.BackupManifest `json:"backups"`
	}
	if err := json.Unmarshal([]byte(postDestroyListOut), &postDestroyList); err != nil {
		t.Fatalf("unmarshal backup list after destroy: %v\n%s", err, postDestroyListOut)
	}
	if slices.ContainsFunc(postDestroyList.Backups, func(m mesh.BackupManifest) bool { return m.Name == defaultCreate.Name }) {
		t.Fatalf("expected destroyed backup %s absent from backup list, got %+v", defaultCreate.Name, postDestroyList.Backups)
	}
	if !slices.ContainsFunc(postDestroyList.Backups, func(m mesh.BackupManifest) bool { return m.Name == staticCreate.Name }) {
		t.Fatalf("expected remaining backup %s still in backup list, got %+v", staticCreate.Name, postDestroyList.Backups)
	}
}

func TestV112CompletionDynamicBackupAndUpgrade(t *testing.T) {
	baseDir := t.TempDir()
	statePath := filepath.Join(baseDir, "selection.json")
	if err := os.WriteFile(statePath, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}

	cpBackupName := "mesh-cp-backup-20261230T090000Z"
	cpBackupSecond := "mesh-cp-backup-20261230T090000Z-01"
	leaveBackupName := "mesh-leave-backup-20261229T080000Z"
	nonBackupDir := "unrelated-dir"
	for _, name := range []string{cpBackupName, cpBackupSecond, leaveBackupName, nonBackupDir} {
		if err := os.Mkdir(filepath.Join(baseDir, name), 0700); err != nil {
			t.Fatal(err)
		}
	}

	env := completionEnv{
		statePath: statePath,
		checkRoot: false,
	}

	// 1. `mesh upgrade` subcommands: preflight, plan, verify.
	items, dir := completeWithEnv([]string{"--", "mesh", "upgrade", ""}, env)
	wantUpgradeSubs := []string{"preflight", "plan", "verify"}
	if got := itemValues(items); !slices.Equal(got, wantUpgradeSubs) || dir&compDirNoFileComp == 0 {
		t.Fatalf("mesh upgrade subcommands got %v (dir=%d), want %v", got, dir, wantUpgradeSubs)
	}

	// Verify `mesh upgrade verify` exposes v1.12 flags including --allow-core-skew.
	verifyFlags, _ := completeWithEnv([]string{"--", "mesh", "upgrade", "verify", "--"}, env)
	for _, wantFlag := range []string{"--node", "--target-version", "--allow-core-skew", "--wait", "--timeout", "--json"} {
		if !slices.Contains(itemValues(verifyFlags), wantFlag) {
			t.Fatalf("mesh upgrade verify flags missing %s: %v", wantFlag, itemValues(verifyFlags))
		}
	}

	// 2. `mesh node` subcommands include drain and undrain.
	nodeItems, nodeDir := completeWithEnv([]string{"--", "mesh", "node", ""}, env)
	nodeVals := itemValues(nodeItems)
	if !slices.Contains(nodeVals, "drain") || !slices.Contains(nodeVals, "undrain") || nodeDir&compDirNoFileComp == 0 {
		t.Fatalf("mesh node subcommands should include drain and undrain, got %v (dir=%d)", nodeVals, nodeDir)
	}

	// 3. `mesh backup` subcommands include create, verify, restore-preview, list, destroy.
	backupSubItems, _ := completeWithEnv([]string{"--", "mesh", "backup", ""}, env)
	for _, wantSub := range []string{"list", "create", "verify", "restore-preview", "destroy"} {
		if !slices.Contains(itemValues(backupSubItems), wantSub) {
			t.Fatalf("mesh backup subcommands missing %s: %v", wantSub, itemValues(backupSubItems))
		}
	}

	// 4. Dynamic `--name` completion for `mesh backup verify --name` (and restore-preview / destroy).
	wantBackups := []string{leaveBackupName, cpBackupSecond, cpBackupName}
	for _, sub := range []string{"verify", "restore-preview", "destroy"} {
		bItems, bDir := completeWithEnv([]string{"--", "mesh", "backup", sub, "--name", ""}, env)
		got := itemValues(bItems)
		if !slices.Equal(got, wantBackups) || bDir&compDirNoFileComp == 0 || bDir&compDirKeepOrder == 0 {
			t.Fatalf("mesh backup %s --name got %v (dir=%d), want %v", sub, got, bDir, wantBackups)
		}
		if slices.Contains(got, nonBackupDir) {
			t.Fatalf("mesh backup %s --name must ignore non-backup dir %q", sub, nonBackupDir)
		}
	}

	// Inline `--name=` prefix filtering returns matching controlled backup names.
	cpPrefixItems, _ := completeWithEnv([]string{"--", "mesh", "backup", "verify", "--name=mesh-cp-"}, env)
	wantCPPrefixed := []string{"--name=" + cpBackupSecond, "--name=" + cpBackupName}
	if got := itemValues(cpPrefixItems); !slices.Equal(got, wantCPPrefixed) {
		t.Fatalf("mesh backup verify --name=mesh-cp- got %v, want %v", got, wantCPPrefixed)
	}
	leavePrefixItems, _ := completeWithEnv([]string{"--", "mesh", "backup", "verify", "--name=mesh-leave-"}, env)
	if got := itemValues(leavePrefixItems); !slices.Equal(got, []string{"--name=" + leaveBackupName}) {
		t.Fatalf("mesh backup verify --name=mesh-leave- got %v, want %s", got, "--name="+leaveBackupName)
	}

	// Verify dynamic completion also works against a real cluster runtime with live mesh backup created.
	rt, _, _ := newMockMeshRuntime(t, "203.0.113.40", "HK")
	if out, err := runMeshCapture(t, rt, "", "init", "--role", "entry", "--json"); err != nil {
		t.Fatalf("mesh init failed: %v\n%s", err, out)
	}
	createOut, err := runMeshCapture(t, rt, "", "backup", "create", "--json")
	if err != nil {
		t.Fatalf("mesh backup create failed: %v\n%s", err, createOut)
	}
	var created struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal([]byte(createOut), &created); err != nil || created.Name == "" {
		t.Fatalf("unmarshal live backup create: %v\n%s", err, createOut)
	}
	liveEnv := completionEnv{statePath: rt.statePath, checkRoot: false}
	liveBackups, _ := completeWithEnv([]string{"--", "mesh", "backup", "verify", "--name", ""}, liveEnv)
	if !slices.Contains(itemValues(liveBackups), created.Name) {
		t.Fatalf("live completion missing created backup %s, got %v", created.Name, itemValues(liveBackups))
	}
	liveNodes, _ := completeWithEnv([]string{"--", "mesh", "node", "drain", "--node", ""}, liveEnv)
	if !slices.Contains(itemValues(liveNodes), "HK01") {
		t.Fatalf("live completion missing HK01 for mesh node drain --node, got %v", itemValues(liveNodes))
	}
}
