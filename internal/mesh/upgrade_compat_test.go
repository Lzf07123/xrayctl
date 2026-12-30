package mesh

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func findPreflightCheck(t *testing.T, rep UpgradePreflightReport, id string) UpgradePreflightCheck {
	t.Helper()
	for _, c := range rep.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("preflight check %q not found in report: %+v", id, rep.Checks)
	return UpgradePreflightCheck{}
}

func findPreflightNode(t *testing.T, rep UpgradePreflightReport, name string) UpgradePreflightNode {
	t.Helper()
	for _, n := range rep.Nodes {
		if n.NodeName == name {
			return n
		}
	}
	t.Fatalf("preflight node %q not found in report: %+v", name, rep.Nodes)
	return UpgradePreflightNode{}
}

func baseHealthyUpgradeInput(now time.Time) UpgradePreflightInput {
	ep := ExitEndpoint{
		Protocol:  ProtoVLESS,
		Host:      "198.51.100.20",
		Port:      443,
		SNI:       "cdn.example.com",
		UUID:      "11111111-1111-4111-8111-111111111111",
		PublicKey: "test-pubkey",
		ShortID:   "abcd",
	}
	proof := &ExitEndpointsProof{CertPEM: "dummy-cert", Signature: "dummy-sig", SignedAt: now.Add(-time.Hour)}
	swModern := SoftwareVersion{Version: "v1.12.0", CoreVersion: "26.12.22", BuildNumber: "100", GitCommit: strings.Repeat("a", 40)}
	cpSW := SoftwareVersion{Version: "v1.12.0", CoreVersion: "", BuildNumber: "100", GitCommit: strings.Repeat("a", 40)}

	cp := ClusterNodeRecord{
		NodeID:         "node-cp",
		NodeName:       "CN01",
		Role:           RoleNone,
		IsControlPlane: true,
		LeaseState:     LeaseReady,
		LastHeartbeat:  now,
		Status: NodeStatus{
			NodeID:        "node-cp",
			NodeName:      "CN01",
			Role:          RoleNone,
			Software:      cpSW,
			AgentSoftware: cpSW,
			SyncPhase:     PhaseConverged,
			AppliedGen:    1,
			AppliedHash:   "hash-cp",
			CertExpiresAt: now.Add(180 * 24 * time.Hour),
		},
		DesiredSpec: NodeSpec{ClusterID: "cluster-1", NodeID: "node-cp", NodeName: "CN01", Role: RoleNone, DesiredGen: 1, DesiredHash: "hash-cp"},
	}
	entry := ClusterNodeRecord{
		NodeID:        "node-hk",
		NodeName:      "HK01",
		Region:        "HK",
		Role:          RoleEntry,
		LeaseState:    LeaseReady,
		LastHeartbeat: now.Add(-15 * time.Second),
		Status: NodeStatus{
			NodeID:        "node-hk",
			NodeName:      "HK01",
			Role:          RoleEntry,
			Software:      swModern,
			AgentSoftware: swModern,
			SyncPhase:     PhaseConverged,
			SeenGen:       1,
			AppliedGen:    1,
			AppliedHash:   "hash-hk",
			CertExpiresAt: now.Add(180 * 24 * time.Hour),
		},
		DesiredSpec: NodeSpec{
			ClusterID:   "cluster-1",
			NodeID:      "node-hk",
			NodeName:    "HK01",
			Role:        RoleEntry,
			DesiredGen:  1,
			DesiredHash: "hash-hk",
			Upstreams:   []DesiredUpstream{{Name: "JP01", PeerID: "node-jp", PeerName: "JP01", Protocol: ProtoVLESS, Endpoint: ep}},
		},
	}
	exit := ClusterNodeRecord{
		NodeID:        "node-jp",
		NodeName:      "JP01",
		Region:        "JP",
		Role:          RoleExit,
		LeaseState:    LeaseReady,
		LastHeartbeat: now.Add(-10 * time.Second),
		Status: NodeStatus{
			NodeID:             "node-jp",
			NodeName:           "JP01",
			Role:               RoleExit,
			Software:           swModern,
			AgentSoftware:      swModern,
			SyncPhase:          PhaseConverged,
			SeenGen:            1,
			AppliedGen:         1,
			AppliedHash:        "hash-jp",
			ExitEndpoints:      []ExitEndpoint{ep},
			ExitEndpointsProof: proof,
			CertExpiresAt:      now.Add(180 * 24 * time.Hour),
		},
		DesiredSpec: NodeSpec{ClusterID: "cluster-1", NodeID: "node-jp", NodeName: "JP01", Role: RoleExit, DesiredGen: 1, DesiredHash: "hash-jp"},
	}

	spec := &ClusterSpec{
		APIVersion: APIVersion,
		Kind:       KindClusterSpec,
		Nodes: NodesConfig{
			Maintenance: DefaultMaintenanceConfig(),
		},
		Subscriptions: []SubscriptionSpec{{
			Name: "main",
			Routes: []RouteRule{{
				Kind:  "relay",
				Entry: SelectorSpec{Roles: []string{RoleEntry}, Protocol: ProtoVLESS},
				Exit:  &SelectorSpec{Roles: []string{RoleExit}, Protocol: ProtoVLESS},
			}},
		}},
	}

	return UpgradePreflightInput{
		Now:                  now,
		ClusterID:            "cluster-1",
		ControlPlaneID:       "node-cp",
		ControlPlaneSoftware: cpSW,
		TargetVersion:        "v1.12.0",
		TargetCoreVersion:    "26.12.22",
		Spec:                 spec,
		State: ClusterState{
			ClusterID: "cluster-1",
			SpecGen:   1,
			Nodes: map[string]ClusterNodeRecord{
				cp.NodeID:    cp,
				entry.NodeID: entry,
				exit.NodeID:  exit,
			},
		},
		Records: []ClusterNodeRecord{cp, entry, exit},
		Compiled: CompiledCluster{
			ClusterID:  "cluster-1",
			DesiredGen: 1,
			NodeSpecs: map[string]NodeSpec{
				cp.NodeID:    cp.DesiredSpec,
				entry.NodeID: entry.DesiredSpec,
				exit.NodeID:  exit.DesiredSpec,
			},
		},
		SubMeta: map[string]SubPushMeta{
			"main": {
				Subscription:         "main",
				State:                SubStateVerified,
				LastPushedRev:        "rev-1",
				LastPushedRouteCount: 1,
				LastPushedRoutes:     []SubPushedRouteRef{{Key: SemanticRouteKey{EntryNodeID: "node-hk", EntryProtocol: ProtoVLESS, ExitKind: "mesh", ExitKey: "node-jp", ExitProtocol: ProtoVLESS}}},
			},
		},
		RouteReport: ClusterRouteReport{
			Nodes: map[string]NodeRouteCoverage{
				"CN01": {NodeID: "node-cp", NodeName: "CN01", Role: RoleNone, LeaseState: LeaseReady},
				"HK01": {NodeID: "node-hk", NodeName: "HK01", Role: RoleEntry, LeaseState: LeaseReady, ActiveRoutes: 1, CheckedRoutes: 1, HealthyRoutes: 1},
				"JP01": {NodeID: "node-jp", NodeName: "JP01", Role: RoleExit, LeaseState: LeaseReady, ActiveRoutes: 1, CheckedRoutes: 1, HealthyRoutes: 1},
			},
		},
		ControlKeysReady:     true,
		ControlKeysValid:     true,
		ControlCertExpiresAt: now.Add(365 * 24 * time.Hour),
		StaticVaultPresent:   true,
		StaticVaultEncrypted: true,
		StaticGuardEnabled:   true,
	}
}

func TestParseSemverAndCompareVersion(t *testing.T) {
	valid := []struct {
		raw           string
		maj, min, pat int
	}{
		{"v1.11.1", 1, 11, 1},
		{"v1.12", 1, 12, 0},
		{"v1.12.0", 1, 12, 0},
		{"v0.0.1", 0, 0, 1},
		{"26.11.9", 26, 11, 9},
		{"26.12.22", 26, 12, 22},
		{"1.2.3", 1, 2, 3},
	}
	for _, tc := range valid {
		maj, min, pat, ok := ParseSemver(tc.raw)
		if !ok || maj != tc.maj || min != tc.min || pat != tc.pat {
			t.Fatalf("ParseSemver(%q) = (%d,%d,%d,%t), want (%d,%d,%d,true)", tc.raw, maj, min, pat, ok, tc.maj, tc.min, tc.pat)
		}
	}

	invalid := []string{"", "v1", "1.2", "v1.2.3.4", "v1.12.0-rc1", "v1.11\n", " v1.11.1", "unknown", "v100000.0.0", "26.11.9\x1b[2J"}
	for _, raw := range invalid {
		if _, _, _, ok := ParseSemver(raw); ok {
			t.Fatalf("ParseSemver(%q) unexpectedly succeeded", raw)
		}
	}

	cmpCases := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"v1.12", "v1.12.0", 0, true},
		{"v1.11.1", "v1.12.0", -1, true},
		{"v1.12.1", "v1.12", 1, true},
		{"26.11.9", "26.12.22", -1, true},
		{"26.12.22", "26.12.22", 0, true},
		{"26.12.22", "26.11.9", 1, true},
		{"v1.11.1", "invalid", 0, false},
		{"invalid", "26.12.22", 0, false},
		{"v1.12.0", "26.12.22", 0, false},
		{"26.12.22", "v1.12.0", 0, false},
	}
	for _, tc := range cmpCases {
		got, ok := CompareVersion(tc.a, tc.b)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("CompareVersion(%q, %q) = (%d,%t), want (%d,%t)", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
	}
}

func TestEvaluateUpgradePreflightHealthyModernFleet(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	in := baseHealthyUpgradeInput(now)

	rep := EvaluateUpgradePreflight(in)
	if !rep.OK || !rep.ReadyForUpgrade {
		t.Fatalf("expected healthy modern fleet ready for upgrade, blockers=%v checks=%+v", rep.BlockingReasons, rep.Checks)
	}
	if len(rep.Warnings) != 0 || len(rep.BlockingReasons) != 0 {
		t.Fatalf("expected zero warnings and blockers, got warnings=%v blockers=%v", rep.Warnings, rep.BlockingReasons)
	}
	if rep.VersionSkew.Total != 3 || rep.VersionSkew.Matching != 3 || rep.VersionSkew.Older != 0 ||
		rep.VersionSkew.Newer != 0 || rep.VersionSkew.Unknown != 0 || rep.VersionSkew.AgentMismatch != 0 || rep.VersionSkew.CoreMismatch != 0 {
		t.Fatalf("unexpected version skew summary: %+v", rep.VersionSkew)
	}
	for _, c := range rep.Checks {
		if c.Status != "pass" || c.Severity != "pass" {
			t.Fatalf("expected all checks pass on healthy fleet, got %+v", c)
		}
	}
	hk := findPreflightNode(t, rep, "HK01")
	if !hk.Capabilities.HasRouteObservations || !hk.Capabilities.HasStaticKey || hk.NeedsAgentRestart || hk.NeedsCoreUpgrade {
		t.Fatalf("unexpected HK01 preflight state: %+v", hk)
	}
	jp := findPreflightNode(t, rep, "JP01")
	if !jp.Capabilities.HasExitProof || !jp.Capabilities.HasRouteObservations {
		t.Fatalf("unexpected JP01 capabilities: %+v", jp.Capabilities)
	}
}

func TestEvaluateUpgradePreflightControlKeys(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

	t.Run("not_ready", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.ControlKeysReady = false
		rep := EvaluateUpgradePreflight(in)
		if rep.OK || rep.ReadyForUpgrade {
			t.Fatal("expected OK=false when ControlKeysReady=false")
		}
		c := findPreflightCheck(t, rep, "control_keys_ready")
		if c.Status != "fail" || c.Severity != "critical" {
			t.Fatalf("expected fail/critical, got %+v", c)
		}
	})

	t.Run("invalid_keys", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.ControlKeysValid = false
		in.ControlKeysErr = "control.keys.json 损坏 https://cp.example.com/secret-path\x1b[31m"
		rep := EvaluateUpgradePreflight(in)
		if rep.OK {
			t.Fatal("expected OK=false when ControlKeysValid=false")
		}
		c := findPreflightCheck(t, rep, "control_keys_ready")
		if c.Status != "fail" || c.Severity != "critical" || !strings.Contains(c.Message, "control.keys.json") {
			t.Fatalf("unexpected check: %+v", c)
		}
		if strings.Contains(c.Message, "secret-path") || strings.Contains(c.Message, "\x1b[") {
			t.Fatalf("ControlKeysErr was not sanitized: %q", c.Message)
		}
	})

	t.Run("expiring_soon_warns", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.ControlCertExpiresAt = now.Add(7 * 24 * time.Hour)
		rep := EvaluateUpgradePreflight(in)
		if !rep.OK {
			t.Fatalf("expected OK=true when cert expires at 7d boundary, got blockers=%v", rep.BlockingReasons)
		}
		c := findPreflightCheck(t, rep, "control_keys_ready")
		if c.Status != "warn" || c.Severity != "warn" {
			t.Fatalf("expected warn/warn at 7d boundary, got %+v", c)
		}

		in.ControlCertExpiresAt = now.Add(7*24*time.Hour + time.Second)
		repPass := EvaluateUpgradePreflight(in)
		if c2 := findPreflightCheck(t, repPass, "control_keys_ready"); c2.Status != "pass" {
			t.Fatalf("expected pass just beyond 7d boundary, got %+v", c2)
		}
	})

	t.Run("expired_fails", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.ControlCertExpiresAt = now.Add(-1 * time.Minute)
		rep := EvaluateUpgradePreflight(in)
		if rep.OK {
			t.Fatal("expected OK=false when control cert is expired")
		}
		c := findPreflightCheck(t, rep, "control_keys_ready")
		if c.Status != "fail" || c.Severity != "critical" {
			t.Fatalf("expected fail/critical, got %+v", c)
		}
	})
}

func TestEvaluateUpgradePreflightPendingTransactions(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

	in := baseHealthyUpgradeInput(now)
	in.PendingFiles = []string{"spec.pending", "mesh-leave.pending"}
	in.Records[1].Status.StaticPurgePending = true
	rep := EvaluateUpgradePreflight(in)

	if rep.OK || rep.ReadyForUpgrade {
		t.Fatal("expected OK=false when pending files or StaticPurgePending exist")
	}
	c := findPreflightCheck(t, rep, "pending_transactions")
	if c.Status != "fail" || c.Severity != "critical" {
		t.Fatalf("expected fail/critical, got %+v", c)
	}
	if !strings.Contains(c.Message, "spec.pending") || !strings.Contains(c.Message, "mesh-leave.pending") || !slices.Contains(c.AffectedNodes, "HK01") {
		t.Fatalf("expected pending files and HK01 in pending_transactions check, got %+v", c)
	}
}

func TestEvaluateUpgradePreflightMemberAgentSkewAndTargetWarnings(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

	t.Run("agent_mismatch_and_older_cli_warn", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.Records[1].Status.Software.Version = "v1.11.1"
		in.Records[1].Status.AgentSoftware.Version = "v1.10.5"
		in.Records[2].Status.Software.Version = ""
		in.Records[2].Status.AgentSoftware.Version = ""

		rep := EvaluateUpgradePreflight(in)
		if !rep.OK {
			t.Fatalf("expected OK=true on agent/cli skew warnings, got %v", rep.BlockingReasons)
		}
		c := findPreflightCheck(t, rep, "member_agent_skew")
		if c.Status != "warn" || c.Severity != "warn" || !strings.Contains(c.Message, "systemctl restart xrayctl-mesh.service") {
			t.Fatalf("unexpected member_agent_skew check: %+v", c)
		}
		hk := findPreflightNode(t, rep, "HK01")
		if !hk.AgentMismatch || !hk.NeedsAgentRestart || hk.CLIComparison != "older" {
			t.Fatalf("unexpected HK01 skew state: %+v", hk)
		}
		jp := findPreflightNode(t, rep, "JP01")
		if jp.CLIComparison != "unknown" {
			t.Fatalf("expected JP01 CLIComparison=unknown, got %q", jp.CLIComparison)
		}
		if rep.VersionSkew.Older != 1 || rep.VersionSkew.Unknown != 1 || rep.VersionSkew.AgentMismatch != 1 {
			t.Fatalf("unexpected VersionSkew: %+v", rep.VersionSkew)
		}
	})

	t.Run("spec_digest_mismatch_fails", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.Records[1].DesiredSpec.DesiredGen = 2
		in.Records[1].UnseenGen = 2
		in.Records[1].Status.SeenGen = 1
		in.Records[1].Status.AppliedGen = 1
		in.Records[1].DigestFailures = 3

		rep := EvaluateUpgradePreflight(in)
		if rep.OK {
			t.Fatal("expected OK=false on spec_digest_mismatch")
		}
		c := findPreflightCheck(t, rep, "member_agent_skew")
		if c.Status != "fail" || c.Severity != "critical" || !strings.Contains(c.Message, "spec_digest_mismatch") {
			t.Fatalf("unexpected member_agent_skew check: %+v", c)
		}
	})

	t.Run("cp_software_fallback_detects_agent_mismatch_and_newer_cli_warns", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.Records[0].Status.Software.Version = ""
		in.Records[0].Status.AgentSoftware.Version = "v1.11.1"
		in.Records[1].Status.Software.Version = "v1.13.0"
		in.Records[1].Status.AgentSoftware.Version = "v1.13.0"

		rep := EvaluateUpgradePreflight(in)
		if !rep.OK {
			t.Fatalf("expected OK=true on agent/newer cli warnings, got %v", rep.BlockingReasons)
		}
		cp := findPreflightNode(t, rep, "CN01")
		if !cp.AgentMismatch || !cp.NeedsAgentRestart || cp.CLIComparison != "match" {
			t.Fatalf("expected CP fallback to detect AgentMismatch, got %+v", cp)
		}
		hk := findPreflightNode(t, rep, "HK01")
		if hk.CLIComparison != "newer" {
			t.Fatalf("expected HK01 CLIComparison=newer, got %q", hk.CLIComparison)
		}
		if rep.VersionSkew.Newer != 1 || rep.VersionSkew.AgentMismatch != 1 {
			t.Fatalf("unexpected VersionSkew: %+v", rep.VersionSkew)
		}
	})

	t.Run("spec_not_acknowledged_fails", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.Records[2].DesiredSpec.DesiredGen = 2
		in.Records[2].UnseenGen = 2
		in.Records[2].Status.SeenGen = 1
		in.Records[2].Status.AppliedGen = 1
		in.Records[2].UnseenHeartbeats = 4

		rep := EvaluateUpgradePreflight(in)
		if rep.OK {
			t.Fatal("expected OK=false on spec_not_acknowledged")
		}
		c := findPreflightCheck(t, rep, "member_agent_skew")
		if c.Status != "fail" || c.Severity != "critical" || !strings.Contains(c.Message, "spec_not_acknowledged") {
			t.Fatalf("unexpected member_agent_skew check: %+v", c)
		}
	})
}

func TestEvaluateUpgradePreflightCoreVersionSkew(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	in := baseHealthyUpgradeInput(now)
	in.Records[1].Status.Software.CoreVersion = "26.11.9"
	in.Records[2].Status.Software.CoreVersion = "27.1.1"

	rep := EvaluateUpgradePreflight(in)
	if !rep.OK {
		t.Fatalf("core version skew should warn, not fail: blockers=%v", rep.BlockingReasons)
	}
	c := findPreflightCheck(t, rep, "core_version_skew")
	if c.Status != "warn" || c.Severity != "warn" {
		t.Fatalf("expected warn/warn, got %+v", c)
	}
	if !strings.Contains(c.Remediation, "plan") || !strings.Contains(c.Remediation, "up --upgrade-core") {
		t.Fatalf("expected explicit plan + up --upgrade-core remediation, got %q", c.Remediation)
	}
	if !strings.Contains(c.Message, "不会自动") {
		t.Fatalf("expected explicit statement that core does not auto-upgrade, got %q", c.Message)
	}
	hk := findPreflightNode(t, rep, "HK01")
	if hk.CoreComparison != "older" || !hk.NeedsCoreUpgrade {
		t.Fatalf("expected HK01 CoreComparison=older and NeedsCoreUpgrade=true, got %+v", hk)
	}
	jp := findPreflightNode(t, rep, "JP01")
	if jp.CoreComparison != "newer" || jp.NeedsCoreUpgrade {
		t.Fatalf("expected JP01 CoreComparison=newer and NeedsCoreUpgrade=false, got %+v", jp)
	}
	cp := findPreflightNode(t, rep, "CN01")
	if cp.CoreComparison != "unknown" || cp.NeedsCoreUpgrade {
		t.Fatalf("expected RoleNone CP CoreComparison=unknown and NeedsCoreUpgrade=false, got %+v", cp)
	}
	if rep.VersionSkew.CoreMismatch != 2 {
		t.Fatalf("expected CoreMismatch=2, got %d", rep.VersionSkew.CoreMismatch)
	}
}

func TestEvaluateUpgradePreflightExitEndpointsProofAndAntiDowngrade(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

	t.Run("anchored_in_desired_spec", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.Records[2].Status.ExitEndpointsProof = nil

		rep := EvaluateUpgradePreflight(in)
		if !rep.OK {
			t.Fatalf("expected OK=true when legacy exit endpoint is anchored, got %v", rep.BlockingReasons)
		}
		c := findPreflightCheck(t, rep, "exit_endpoints_proof")
		if c.Status != "warn" || c.Severity != "warn" || !slices.Contains(c.AffectedNodes, "JP01") {
			t.Fatalf("unexpected exit_endpoints_proof check: %+v", c)
		}
		if !strings.Contains(c.Message, "锚定") || !strings.Contains(c.Message, "抗降级") && !strings.Contains(c.Message, "禁止回退") {
			t.Fatalf("expected anchored + anti-downgrade warning, got %q", c.Message)
		}
	})

	t.Run("unanchored_endpoint", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.Records[2].Status.ExitEndpointsProof = nil
		in.Records[1].DesiredSpec.Upstreams = nil
		in.State.Nodes["node-hk"] = in.Records[1]

		rep := EvaluateUpgradePreflight(in)
		if !rep.OK {
			t.Fatalf("expected OK=true (warn) for missing proof, got %v", rep.BlockingReasons)
		}
		c := findPreflightCheck(t, rep, "exit_endpoints_proof")
		if c.Status != "warn" || !strings.Contains(c.Message, "尚未在已签名 DesiredSpec 中锚定") {
			t.Fatalf("expected unanchored warning, got %+v", c)
		}
		jp := findPreflightNode(t, rep, "JP01")
		if jp.Capabilities.HasExitProof {
			t.Fatal("expected JP01 HasExitProof=false")
		}
	})

	t.Run("freshly_compiled_unsigned_records_cannot_fake_anchor", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		// Persisted State.Nodes holds the previously signed DesiredSpec with port 443.
		persistedHK := in.State.Nodes["node-hk"]
		persistedHK.DesiredSpec.Signature = "signed-sig"
		persistedHK.DesiredSpec.Upstreams = slices.Clone(persistedHK.DesiredSpec.Upstreams)
		in.State.Nodes["node-hk"] = persistedHK

		// Legacy exit JP01 rotates to a new port 8443 without ExitEndpointsProof.
		newEP := in.Records[2].Status.ExitEndpoints[0]
		newEP.Port = 8443
		in.Records[2].Status.ExitEndpoints = []ExitEndpoint{newEP}
		in.Records[2].Status.ExitEndpointsProof = nil
		// Even if Records[1].DesiredSpec was freshly compiled (unsigned) with port 8443,
		// anchoring must check persisted State.Nodes only.
		in.Records[1].DesiredSpec.Upstreams = slices.Clone(in.Records[1].DesiredSpec.Upstreams)
		in.Records[1].DesiredSpec.Upstreams[0].Endpoint = newEP

		rep := EvaluateUpgradePreflight(in)
		c := findPreflightCheck(t, rep, "exit_endpoints_proof")
		if c.Status != "warn" || !strings.Contains(c.Message, "尚未在已签名 DesiredSpec 中锚定") {
			t.Fatalf("expected unanchored warning when persisted State.Nodes lacks rotated endpoint, got %+v", c)
		}
	})

	t.Run("revoked_peer_cannot_anchor_legacy_endpoint", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.Records[2].Status.ExitEndpointsProof = nil
		in.RevokedIDs = []string{"node-hk"}
		rep := EvaluateUpgradePreflight(in)
		c := findPreflightCheck(t, rep, "exit_endpoints_proof")
		if c.Status != "warn" || !strings.Contains(c.Message, "尚未在已签名 DesiredSpec 中锚定") {
			t.Fatalf("revoked peer must not anchor legacy exit endpoint, got %+v", c)
		}
	})
}

func TestEvaluateUpgradePreflightStaticVaultAndMissingStaticKeys(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

	t.Run("legacy_plaintext_warns", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.StaticVaultEncrypted = false
		in.StaticVaultLegacyPlain = true

		rep := EvaluateUpgradePreflight(in)
		if !rep.OK {
			t.Fatalf("expected OK=true on legacy plaintext vault warning, got %v", rep.BlockingReasons)
		}
		c := findPreflightCheck(t, rep, "static_bindings_and_vault")
		if c.Status != "warn" || !strings.Contains(c.Message, "单向加密") {
			t.Fatalf("unexpected static_bindings_and_vault check: %+v", c)
		}
	})

	t.Run("missing_static_key_on_static_rule_entry_fails", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.Spec.StaticUpstreams = []StaticDefinition{{Name: "US1", Protocol: "socks5", SecretRef: "us-v1"}}
		in.Spec.Subscriptions[0].Routes = append(in.Spec.Subscriptions[0].Routes, RouteRule{
			Kind:      "static",
			Entry:     SelectorSpec{Nodes: []string{"HK01"}, Protocol: ProtoVLESS},
			Upstreams: []string{"US1"},
		})
		in.MissingStaticKeys = []string{"HK01"}

		rep := EvaluateUpgradePreflight(in)
		if rep.OK {
			t.Fatal("expected OK=false when static-rule entry HK01 lacks static.key")
		}
		c := findPreflightCheck(t, rep, "static_bindings_and_vault")
		if c.Status != "fail" || c.Severity != "critical" || !slices.Contains(c.AffectedNodes, "HK01") {
			t.Fatalf("unexpected static_bindings_and_vault check: %+v", c)
		}
		hk := findPreflightNode(t, rep, "HK01")
		if hk.Capabilities.HasStaticKey || len(hk.Blockers) == 0 {
			t.Fatalf("expected HK01 HasStaticKey=false and blocker, got %+v", hk)
		}
	})

	t.Run("static_guard_disabled_and_cleanup_pending_warn", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.Spec.StaticUpstreams = []StaticDefinition{{Name: "US1", Protocol: "socks5", SecretRef: "us-v1"}}
		in.Spec.Subscriptions[0].Routes = append(in.Spec.Subscriptions[0].Routes, RouteRule{
			Kind:      "static",
			Entry:     SelectorSpec{Nodes: []string{"HK01"}, Protocol: ProtoVLESS},
			Upstreams: []string{"US1"},
		})
		in.StaticGuardEnabled = false
		in.StaticCleanup = []StaticCleanup{{NodeID: "node-hk", Name: "HK01", Reported: false, Pending: []string{"us-v0"}}}

		rep := EvaluateUpgradePreflight(in)
		if !rep.OK {
			t.Fatalf("expected OK=true on static guard / cleanup warnings, got %v", rep.BlockingReasons)
		}
		c := findPreflightCheck(t, rep, "static_bindings_and_vault")
		if c.Status != "warn" || !strings.Contains(c.Message, "xrayctl-static-guard.timer") || !strings.Contains(c.Message, "清理回执") {
			t.Fatalf("unexpected static_bindings_and_vault check: %+v", c)
		}
	})

	t.Run("inspect_static_vault_real_files_no_secret_leak", func(t *testing.T) {
		dir := t.TempDir()
		ca, err := GenerateClusterCA()
		if err != nil {
			t.Fatal(err)
		}
		trust := RootTrust{
			ControlKeysReady: true,
			ClusterID:        ca.ClusterID,
			NodeID:           "node-cp",
			NodeName:         "CN01",
			IsControlPlane:   true,
			CACertPEM:        ca.CertPEM,
		}
		if err := SaveRootTrust(dir, trust); err != nil {
			t.Fatal(err)
		}
		workerDir := t.TempDir()
		pubHK, err := StaticPublicKey(workerDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := BindStaticKey(dir, "node-hk", "HK01", pubHK); err != nil {
			t.Fatal(err)
		}
		const secretLink = "socks5://user:super-secret-password@198.51.100.99:1080#tag"
		if err := ImportStatic(dir, "us-v1", "socks5", secretLink, []byte(secretLink)); err != nil {
			t.Fatal(err)
		}

		records := []ClusterNodeRecord{
			{NodeID: "node-hk", NodeName: "HK01", Role: RoleEntry, LeaseState: LeaseReady},
			{NodeID: "node-sg", NodeName: "SG01", Role: RoleRelay, LeaseState: LeaseReady},
			{NodeID: "node-jp", NodeName: "JP01", Role: RoleExit, LeaseState: LeaseReady},
		}

		// 1) Encrypted vault checks bound HK01 vs missing SG01 (JP01 is exit so ignored).
		encInfo := InspectStaticVault(dir, records)
		if !encInfo.Present || !encInfo.Encrypted || encInfo.LegacyPlain || encInfo.Error != "" {
			t.Fatalf("unexpected encrypted vault inspection: %+v", encInfo)
		}
		if !slices.Equal(encInfo.MissingStaticKeys, []string{"SG01"}) {
			t.Fatalf("expected MissingStaticKeys=[SG01], got %v", encInfo.MissingStaticKeys)
		}

		// 2) Legacy plaintext vault (without static-vault.key) detected cleanly.
		legacyVault, err := readVault(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, StaticVaultKey)); err != nil {
			t.Fatal(err)
		}
		if err := WriteFileAtomic(filepath.Join(dir, staticVaultFile), MarshalPrettyJSON(legacyVault), 0600); err != nil {
			t.Fatal(err)
		}
		plainInfo := InspectStaticVault(dir, records)
		if !plainInfo.Present || plainInfo.Encrypted || !plainInfo.LegacyPlain || plainInfo.Error != "" {
			t.Fatalf("unexpected legacy plaintext vault inspection: %+v", plainInfo)
		}
		if raw, _ := json.Marshal(plainInfo); strings.Contains(string(raw), "super-secret-password") {
			t.Fatal("InspectStaticVault leaked secret credential")
		}

		// 3) Plaintext downgrade while static-vault.key exists triggers critical failure.
		if err := WriteFileAtomic(filepath.Join(dir, StaticVaultKey), make([]byte, 32), 0600); err != nil {
			t.Fatal(err)
		}
		corruptInfo := InspectStaticVault(dir, records)
		if !corruptInfo.Present || corruptInfo.Encrypted || corruptInfo.LegacyPlain || corruptInfo.Error == "" {
			t.Fatalf("expected vault error on plaintext downgrade, got %+v", corruptInfo)
		}
		in := baseHealthyUpgradeInput(now)
		in.StaticVaultPresent = corruptInfo.Present
		in.StaticVaultEncrypted = corruptInfo.Encrypted
		in.StaticVaultLegacyPlain = corruptInfo.LegacyPlain
		in.StaticVaultErr = corruptInfo.Error
		rep := EvaluateUpgradePreflight(in)
		if rep.OK {
			t.Fatal("expected OK=false when static vault fails verification")
		}
		if c := findPreflightCheck(t, rep, "static_bindings_and_vault"); c.Status != "fail" || !strings.Contains(c.Message, "拒绝降级") {
			t.Fatalf("expected StaticVaultErr in failure check, got %+v", c)
		}
		if hk := findPreflightNode(t, rep, "HK01"); hk.Capabilities.HasStaticKey {
			t.Fatal("expected HasStaticKey=false when vault is corrupt")
		}
	})

	t.Run("no_vault_and_no_static_rules_passes", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.StaticVaultPresent = false
		in.StaticVaultEncrypted = false
		in.StaticVaultLegacyPlain = false
		in.MissingStaticKeys = []string{"HK01"}
		rep := EvaluateUpgradePreflight(in)
		if !rep.OK {
			t.Fatalf("expected pass when no static rules and no vault, got blockers=%v", rep.BlockingReasons)
		}
		if c := findPreflightCheck(t, rep, "static_bindings_and_vault"); c.Status != "pass" {
			t.Fatalf("expected pass, got %+v", c)
		}
	})
}

func TestEvaluateUpgradePreflightSubStoreMetaAndRouteCoverage(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

	t.Run("submeta_error_fails", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.SubMetaErr = errors.New("broken json with https://sub.example.com/secret-token/api")
		rep := EvaluateUpgradePreflight(in)
		if rep.OK {
			t.Fatal("expected OK=false on SubMetaErr")
		}
		c := findPreflightCheck(t, rep, "substore_meta_compatibility")
		if c.Status != "fail" || c.Severity != "critical" {
			t.Fatalf("expected fail/critical, got %+v", c)
		}
		if strings.Contains(c.Message, "secret-token") {
			t.Fatalf("SubMetaErr secret path was not sanitized: %q", c.Message)
		}
	})

	t.Run("legacy_v110_meta_and_retirements_warn", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.SubMeta = map[string]SubPushMeta{
			"main": {
				Subscription:         "main",
				State:                SubStateVerified,
				LastPushedRev:        "rev-v110",
				LastPushedRouteCount: 2,
				Retirements:          []RemoteRetirement{{Subscription: "main", TargetID: "old-target", RequestedAt: now.Add(-time.Hour)}},
			},
		}
		rep := EvaluateUpgradePreflight(in)
		if !rep.OK {
			t.Fatalf("expected OK=true on legacy v1.10 meta warning, got %v", rep.BlockingReasons)
		}
		c := findPreflightCheck(t, rep, "substore_meta_compatibility")
		if c.Status != "warn" || !strings.Contains(c.Message, "v1.10") || !strings.Contains(c.Message, "退役") {
			t.Fatalf("unexpected substore_meta_compatibility check: %+v", c)
		}
	})

	t.Run("v111_empty_push_with_last_guard_not_flagged_legacy", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.SubMeta = map[string]SubPushMeta{
			"main": {
				Subscription:         "main",
				State:                SubStateVerified,
				LastPushedRev:        "rev-empty",
				LastPushedRouteCount: 0,
				LastGuard:            &SubGuardEvaluation{Decision: GuardDecisionPass},
			},
		}
		rep := EvaluateUpgradePreflight(in)
		if c := findPreflightCheck(t, rep, "substore_meta_compatibility"); c.Status != "pass" {
			t.Fatalf("expected pass for v1.11+ empty push with LastGuard, got %+v", c)
		}
	})

	t.Run("missing_route_observations_warns_never_fails", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.RouteReport.Nodes["HK01"] = NodeRouteCoverage{
			NodeID:             "node-hk",
			NodeName:           "HK01",
			Role:               RoleEntry,
			LeaseState:         LeaseReady,
			ActiveRoutes:       1,
			ObservationMissing: true,
		}
		rep := EvaluateUpgradePreflight(in)
		if !rep.OK {
			t.Fatalf("missing RouteObservations must never fail upgrade: blockers=%v", rep.BlockingReasons)
		}
		c := findPreflightCheck(t, rep, "route_observation_coverage")
		if c.Status != "warn" || c.Severity != "warn" || !slices.Contains(c.AffectedNodes, "HK01") {
			t.Fatalf("unexpected route_observation_coverage check: %+v", c)
		}
		hk := findPreflightNode(t, rep, "HK01")
		if hk.Capabilities.HasRouteObservations {
			t.Fatal("expected HasRouteObservations=false when ObservationMissing=true")
		}
	})
}

func TestEvaluateUpgradePreflightDowntimeWindowHealthAndSanitization(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

	t.Run("short_offline_grace_and_stale_heartbeat_warn", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.Spec.Nodes.Maintenance.OfflineGrace = Duration{2 * time.Minute}
		in.Records[1].LastHeartbeat = now.Add(-90 * time.Second)
		rep := EvaluateUpgradePreflight(in)
		if !rep.OK {
			t.Fatalf("short OfflineGrace should warn, not fail: %v", rep.BlockingReasons)
		}
		c := findPreflightCheck(t, rep, "control_plane_downtime_window")
		if c.Status != "warn" || !strings.Contains(c.Message, "2m0s") || !slices.Contains(c.AffectedNodes, "HK01") {
			t.Fatalf("unexpected control_plane_downtime_window check: %+v", c)
		}
	})

	t.Run("control_plane_not_ready_fails_and_inactive_nodes_excluded", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.Records[0].LeaseState = LeaseSuspect
		rep := EvaluateUpgradePreflight(in)
		if rep.OK {
			t.Fatal("expected OK=false when control plane is not Ready")
		}
		if c := findPreflightCheck(t, rep, "cluster_health_baseline"); c.Status != "fail" || c.Severity != "critical" {
			t.Fatalf("expected fail/critical when CP not Ready, got %+v", c)
		}

		in2 := baseHealthyUpgradeInput(now)
		removed := in2.Records[1]
		removed.NodeID, removed.NodeName, removed.LeaseState = "node-rm", "RM01", LeaseRemoved
		draining := in2.Records[1]
		draining.NodeID, draining.NodeName, draining.LeaseState = "node-dr", "DR01", LeaseDraining
		revoked := in2.Records[1]
		revoked.NodeID, revoked.NodeName, revoked.Status.SyncPhase = "node-rev", "RV01", PhaseFailed
		deleted := in2.Records[1]
		deleted.NodeID, deleted.NodeName, deleted.Status.SyncPhase = "node-del", "DL01", PhaseFailed
		in2.Records = append(in2.Records, removed, draining, revoked, deleted)
		in2.RevokedIDs = []string{"node-rev"}
		in2.State.DeletedNodeIDs = map[string]time.Time{"node-del": now.Add(-time.Hour)}
		rep2 := EvaluateUpgradePreflight(in2)
		if !rep2.OK || rep2.VersionSkew.Total != 3 {
			t.Fatalf("inactive nodes must be excluded from preflight, got ok=%t total=%d blockers=%v", rep2.OK, rep2.VersionSkew.Total, rep2.BlockingReasons)
		}
	})

	t.Run("suspect_and_single_offline_warn_but_all_exits_offline_or_failed_fail", func(t *testing.T) {
		in := baseHealthyUpgradeInput(now)
		in.Records[1].LeaseState = LeaseSuspect
		in.Records[1].Status.SyncPhase = PhaseDegraded
		rep := EvaluateUpgradePreflight(in)
		if !rep.OK {
			t.Fatalf("Suspect/Degraded should warn, got blockers=%v", rep.BlockingReasons)
		}
		if c := findPreflightCheck(t, rep, "cluster_health_baseline"); c.Status != "warn" {
			t.Fatalf("expected warn on Suspect/Degraded, got %+v", c)
		}

		// Single offline exit while another relay/exit exists -> warn.
		in2 := baseHealthyUpgradeInput(now)
		relay := in2.Records[2]
		relay.NodeID = "node-sg"
		relay.NodeName = "SG01"
		relay.Role = RoleRelay
		relay.Status.NodeID = "node-sg"
		relay.Status.NodeName = "SG01"
		relay.Status.Role = RoleRelay
		in2.Records = append(in2.Records, relay)
		in2.Records[2].LeaseState = LeaseOffline
		rep2 := EvaluateUpgradePreflight(in2)
		if !rep2.OK {
			t.Fatalf("single offline member with remaining exit should warn, got %v", rep2.BlockingReasons)
		}
		if c := findPreflightCheck(t, rep2, "cluster_health_baseline"); c.Status != "warn" {
			t.Fatalf("expected warn when one exit offline and another active, got %+v", c)
		}

		// All exits offline -> fail/critical.
		in3 := baseHealthyUpgradeInput(now)
		in3.Records[2].LeaseState = LeaseOffline
		rep3 := EvaluateUpgradePreflight(in3)
		if rep3.OK {
			t.Fatal("expected OK=false when all exits are offline")
		}
		if c := findPreflightCheck(t, rep3, "cluster_health_baseline"); c.Status != "fail" || c.Severity != "critical" {
			t.Fatalf("expected fail/critical when all exits offline, got %+v", c)
		}

		// Failed node -> fail/critical.
		in4 := baseHealthyUpgradeInput(now)
		in4.Records[1].Status.SyncPhase = PhaseFailed
		in4.Records[1].Status.SyncError = "vless://11111111-1111-4111-8111-111111111111@198.51.100.1:443#raw-secret\x1b[31m"
		rep4 := EvaluateUpgradePreflight(in4)
		if rep4.OK {
			t.Fatal("expected OK=false on PhaseFailed node")
		}
		if raw, _ := json.Marshal(rep4); strings.Contains(string(raw), "11111111-1111-4111-8111-111111111111") || strings.Contains(string(raw), "\x1b[") {
			t.Fatalf("secret URI or ANSI escape leaked in preflight report JSON: %s", string(raw))
		}
	})
}
