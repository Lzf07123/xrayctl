package mesh

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func float64Ptr(v float64) *float64 { return &v }

func TestPublishGuardValidationInheritanceAndCanonicalSpec(t *testing.T) {
	// 1. Existing ClusterExampleYAML keeps PublishGuard nil so v1.10 SpecDigest is untouched.
	baseSpec, err := ParseClusterSpec([]byte(ClusterExampleYAML))
	if err != nil {
		t.Fatal(err)
	}
	if baseSpec.SubStore.PublishGuard != nil {
		t.Fatalf("expected nil default SubStore.PublishGuard, got %+v", baseSpec.SubStore.PublishGuard)
	}
	for _, sub := range baseSpec.Subscriptions {
		if sub.PublishGuard != nil {
			t.Fatalf("expected nil default Subscription.PublishGuard on %s, got %+v", sub.Name, sub.PublishGuard)
		}
	}

	// 2. Inheritance & per-subscription overrides + round-trip SpecDigest stability.
	rawYAML := `
apiVersion: xrayctl/v1
kind: ClusterSpec
substore:
  publishGuard:
    minRoutes: 2
    minRatio: 0.5
    action: hold
    countMode: exclude_unhealthy
subscriptions:
  - name: inherit-sub
    format: uri
    routes:
      - kind: direct
        entry:
          regions: [HK]
          protocol: vless
  - name: warn-sub
    format: uri
    maxRoutes: 10
    publishGuard:
      minRoutes: 3
      action: warn
      countMode: healthy
    routes:
      - kind: direct
        entry:
          regions: [HK]
          protocol: vless
  - name: exempt-sub
    format: uri
    publishGuard:
      minRoutes: 0
      minRatio: 0
    routes:
      - kind: direct
        entry:
          regions: [HK]
          protocol: vless
`
	spec, err := ParseClusterSpec([]byte(rawYAML))
	if err != nil {
		t.Fatalf("valid publishGuard YAML rejected: %v", err)
	}
	effInherit := ResolvePublishGuard(spec.SubStore, spec.Subscriptions[0])
	if !effInherit.Configured || effInherit.MinRoutes != 2 || effInherit.MinRatio != 0.5 || effInherit.Action != PublishGuardActionHold || effInherit.CountMode != PublishGuardCountExcludeUnhealthy {
		t.Fatalf("unexpected inherited guard: %+v", effInherit)
	}
	effWarn := ResolvePublishGuard(spec.SubStore, spec.Subscriptions[1])
	if !effWarn.Configured || effWarn.MinRoutes != 3 || effWarn.MinRatio != 0.5 || effWarn.Action != PublishGuardActionWarn || effWarn.CountMode != PublishGuardCountHealthy {
		t.Fatalf("unexpected overridden warn guard: %+v", effWarn)
	}
	effExempt := ResolvePublishGuard(spec.SubStore, spec.Subscriptions[2])
	if effExempt.Configured || effExempt.MinRoutes != 0 || effExempt.MinRatio != 0 {
		t.Fatalf("expected exempt subscription to disable guard, got %+v", effExempt)
	}

	// Round-trip marshal/parse must preserve SpecDigest (rollbackYAML invariant).
	marshaled, err := yaml.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	reparsed, err := ParseClusterSpec(marshaled)
	if err != nil {
		t.Fatalf("reparsed YAML failed: %v", err)
	}
	if SpecDigest(spec) != SpecDigest(reparsed) {
		t.Fatalf("SpecDigest changed across YAML round-trip: %s vs %s", SpecDigest(spec), SpecDigest(reparsed))
	}

	// 3. Invalid publishGuard configurations must fail closed.
	invalidCases := []struct {
		name string
		yaml string
	}{
		{"negative minRoutes", "minRoutes: -1"},
		{"oversize minRoutes", "minRoutes: 20000"},
		{"minRatio > 1", "minRatio: 1.5"},
		{"minRatio < 0", "minRatio: -0.1"},
		{"invalid action", "minRoutes: 1\n      action: drop"},
		{"invalid countMode", "minRoutes: 1\n      countMode: magic"},
	}
	for _, tc := range invalidCases {
		doc := "apiVersion: xrayctl/v1\nkind: ClusterSpec\nsubscriptions:\n  - name: s1\n    format: uri\n    publishGuard:\n      " + tc.yaml + "\n    routes:\n      - kind: direct\n        entry:\n          regions: [HK]\n          protocol: vless\n"
		if _, err := ParseClusterSpec([]byte(doc)); err == nil {
			t.Fatalf("expected validation error for %s", tc.name)
		}
	}

	// minRoutes > maxRoutes must be rejected (including when inherited from substore.publishGuard).
	overMax := `
apiVersion: xrayctl/v1
kind: ClusterSpec
substore:
  publishGuard:
    minRoutes: 5
subscriptions:
  - name: small-sub
    format: uri
    maxRoutes: 3
    routes:
      - kind: direct
        entry:
          regions: [HK]
          protocol: vless
`
	if _, err := ParseClusterSpec([]byte(overMax)); err == nil {
		t.Fatal("expected error when effective minRoutes > maxRoutes")
	}

	// NaN minRatio rejected directly in ValidateAndDefaultClusterSpec.
	nanVal := math.NaN()
	badSpec := baseSpec
	badSpec.SubStore.PublishGuard = &PublishGuardConfig{MinRatio: &nanVal}
	if err := ValidateAndDefaultClusterSpec(&badSpec); err == nil {
		t.Fatal("expected NaN minRatio to be rejected")
	}
}

func makeGuardTestRoute(entryID, entryName, exitKind, exitKey, exitName, entryProto, exitProto string, grant uint64, ref string) PublishedRoute {
	return PublishedRoute{
		EntryNodeID:   entryID,
		EntryNodeName: entryName,
		EntryRole:     RoleEntry,
		EntryProtocol: entryProto,
		ExitKind:      exitKind,
		ExitKey:       exitKey,
		ExitNodeName:  exitName,
		ExitProtocol:  exitProto,
		UpstreamName:  exitName,
		DisplayName:   entryName + "-" + exitName,
		Host:          "203.0.113.10",
		Port:          54433,
		SNI:           "example.com",
		UUID:          "11111111-1111-4111-8111-111111111111",
		PublicKey:     "pub",
		ShortID:       "01020304",
		StaticGrant:   grant,
		StaticRef:     ref,
	}
}

func TestEvaluateSubscriptionGuardThresholdsAndCountModes(t *testing.T) {
	now := time.Now().UTC()
	r1 := makeGuardTestRoute("n-hk1", "HK01", "mesh", "n-tw1", "TW01", ProtoVLESS, ProtoVLESS, 0, "")
	r2 := makeGuardTestRoute("n-hk1", "HK01", "mesh", "n-jp1", "JP01", ProtoVLESS, ProtoVLESS, 0, "")
	r3 := makeGuardTestRoute("n-hk1", "HK01", "mesh", "n-us1", "US01", ProtoVLESS, ProtoVLESS, 0, "")
	r4 := makeGuardTestRoute("n-hk1", "HK01", "mesh", "n-sg1", "SG01", ProtoVLESS, ProtoVLESS, 0, "")

	base := SubscriptionBaseline{
		Revision:  1,
		CreatedAt: now.Add(-time.Hour),
		Routes:    []SemanticRouteKey{r1.SemanticKey(), r2.SemanticKey(), r3.SemanticKey(), r4.SemanticKey()},
	}
	agg1 := AggregatedSubscription{Name: "main", Format: "uri", Enabled: true, EmptyGuard: true, Routes: []PublishedRoute{r1}}
	agg4 := AggregatedSubscription{Name: "main", Format: "uri", Enabled: true, EmptyGuard: true, Routes: []PublishedRoute{r1, r2, r3, r4}}

	// 1. Unconfigured guard: 4 -> 1 non-empty drop emits SignificantShrinkage warn (never holds).
	subUnconf := CompiledSubscription{Spec: SubscriptionSpec{Name: "main", Format: "uri"}}
	eval := EvaluateSubscriptionGuard(SubGuardInput{
		Compiled: CompiledCluster{},
		Sub:      subUnconf,
		Agg:      agg1,
		Baseline: &base,
		Now:      now,
	})
	if eval.Configured || !eval.SignificantShrinkage || eval.Decision != GuardDecisionWarn || eval.ReferenceCount != 4 || eval.ReferenceSource != "baseline" {
		t.Fatalf("expected unconfigured significant shrinkage warn, got %+v", eval)
	}

	// 2. Configured hold guard: 4 -> 1 holds on minRoutes & minRatio.
	subHold := CompiledSubscription{Spec: SubscriptionSpec{
		Name: "main", Format: "uri",
		PublishGuard: &PublishGuardConfig{MinRoutes: intPtr(2), MinRatio: float64Ptr(0.5), Action: PublishGuardActionHold},
	}}
	eval = EvaluateSubscriptionGuard(SubGuardInput{
		Sub:      subHold,
		Agg:      agg1,
		Baseline: &base,
		Now:      now,
	})
	if eval.Decision != GuardDecisionHold || !eval.MinRoutesBreached || !eval.MinRatioBreached {
		t.Fatalf("expected hold decision with both minRoutes & minRatio breached, got %+v", eval)
	}

	// 3. Force override turns Hold into BypassForce.
	evalForce := EvaluateSubscriptionGuard(SubGuardInput{
		Sub:      subHold,
		Agg:      agg1,
		Baseline: &base,
		Force:    true,
		Now:      now,
	})
	if evalForce.Decision != GuardDecisionBypassForce {
		t.Fatalf("expected bypass_force, got %+v", evalForce)
	}

	// 4. CountMode exclude_unhealthy vs healthy:
	// r1=Healthy, r2=Unknown (older node), r3=Unhealthy, r4=Unhealthy -> Output=4, Available=2, Healthy=1.
	health := map[SemanticRouteKey]RouteHealthState{
		r1.SemanticKey(): RouteHealthHealthy,
		r2.SemanticKey(): RouteHealthUnknown,
		r3.SemanticKey(): RouteHealthUnhealthy,
		r4.SemanticKey(): RouteHealthUnhealthy,
	}
	subExcl := CompiledSubscription{Spec: SubscriptionSpec{
		Name: "main", Format: "uri",
		PublishGuard: &PublishGuardConfig{MinRoutes: intPtr(3), Action: PublishGuardActionHold, CountMode: PublishGuardCountExcludeUnhealthy},
	}}
	evalExcl := EvaluateSubscriptionGuard(SubGuardInput{
		Sub:         subExcl,
		Agg:         agg4,
		Baseline:    &base,
		RouteHealth: health,
		Now:         now,
	})
	if evalExcl.OutputCount != 4 || evalExcl.UnhealthyCount != 2 || evalExcl.AvailableCount != 2 || evalExcl.EvaluatedCount != 2 || evalExcl.Decision != GuardDecisionHold {
		t.Fatalf("expected exclude_unhealthy to evaluate 2 (keeping Unknown, dropping 2 Unhealthy) and hold (<3), got %+v", evalExcl)
	}

	// If minRoutes=2 in exclude_unhealthy, Unknown route is preserved so 2 >= 2 passes!
	subExcl2 := CompiledSubscription{Spec: SubscriptionSpec{
		Name: "main", Format: "uri",
		PublishGuard: &PublishGuardConfig{MinRoutes: intPtr(2), Action: PublishGuardActionHold, CountMode: PublishGuardCountExcludeUnhealthy},
	}}
	evalExcl2 := EvaluateSubscriptionGuard(SubGuardInput{
		Sub:         subExcl2,
		Agg:         agg4,
		Baseline:    &base,
		RouteHealth: health,
		Now:         now,
	})
	if evalExcl2.Decision != GuardDecisionPass {
		t.Fatalf("expected exclude_unhealthy with 2 non-unhealthy routes to pass minRoutes=2, got %+v", evalExcl2)
	}

	// In healthy mode, only 1 fresh Healthy route -> holds for minRoutes=2!
	subHealthy := CompiledSubscription{Spec: SubscriptionSpec{
		Name: "main", Format: "uri",
		PublishGuard: &PublishGuardConfig{MinRoutes: intPtr(2), Action: PublishGuardActionHold, CountMode: PublishGuardCountHealthy},
	}}
	evalHealthy := EvaluateSubscriptionGuard(SubGuardInput{
		Sub:         subHealthy,
		Agg:         agg4,
		Baseline:    &base,
		RouteHealth: health,
		Now:         now,
	})
	if evalHealthy.EvaluatedCount != 1 || evalHealthy.Decision != GuardDecisionHold {
		t.Fatalf("expected healthy mode to evaluate 1 and hold, got %+v", evalHealthy)
	}

	// 5. ReferenceCount capped by maxRoutes and isolated across SpecDigest changes.
	subMax := CompiledSubscription{Spec: SubscriptionSpec{
		Name: "main", Format: "uri", MaxRoutes: 2,
		PublishGuard: &PublishGuardConfig{MinRatio: float64Ptr(0.8), Action: PublishGuardActionHold},
	}}
	agg2 := AggregatedSubscription{Name: "main", Format: "uri", Enabled: true, EmptyGuard: true, Routes: []PublishedRoute{r1, r2}}
	evalMax := EvaluateSubscriptionGuard(SubGuardInput{
		Sub:        subMax,
		SpecDigest: "digest-new",
		Agg:        agg2,
		Meta:       SubPushMeta{LastPushedRouteCount: 10, LastPushedSpecDigest: "digest-old"},
		Baseline:   &base,
		Now:        now,
	})
	if evalMax.ReferenceCount != 2 || evalMax.Decision != GuardDecisionPass {
		t.Fatalf("expected ReferenceCount capped by maxRoutes=2 and old digest ignored, got %+v", evalMax)
	}
}

func TestEvaluateSubscriptionGuardRevocationAlwaysBypassesHold(t *testing.T) {
	now := time.Now().UTC()
	specYAML := `
apiVersion: xrayctl/v1
kind: ClusterSpec
staticUpstreams:
  - name: US-ISP
    protocol: socks5
    secretRef: us-isp-v1
  - name: JP-ISP
    protocol: https
    secretRef: jp-isp-v1
subscriptions:
  - name: static-only
    format: uri
    publishGuard:
      minRoutes: 2
      minRatio: 0.5
      action: hold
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
`
	spec, err := ParseClusterSpec([]byte(specYAML))
	if err != nil {
		t.Fatal(err)
	}
	hk := ClusterNodeRecord{
		NodeID: "id-hk01", NodeName: "HK01", Region: "HK", Role: RoleEntry, LeaseState: LeaseReady,
		DesiredSpec: NodeSpec{StaticUpstreams: []StaticTarget{{StaticDefinition: StaticDefinition{Name: "US-ISP", Protocol: "socks5", SecretRef: "us-isp-v1"}, Grant: 1, VLESS: true}}},
	}
	sg := ClusterNodeRecord{
		NodeID: "id-sg01", NodeName: "SG01", Region: "SG", Role: RoleEntry, LeaseState: LeaseReady,
		DesiredSpec: NodeSpec{StaticUpstreams: []StaticTarget{
			{StaticDefinition: StaticDefinition{Name: "US-ISP", Protocol: "socks5", SecretRef: "us-isp-v1"}, Grant: 1, VLESS: true},
			{StaticDefinition: StaticDefinition{Name: "JP-ISP", Protocol: "https", SecretRef: "jp-isp-v1"}, Grant: 1, VLESS: true, Hy2: true},
		}},
	}
	st := ClusterState{
		ClusterID: "cid", SpecGen: 1,
		Nodes: map[string]ClusterNodeRecord{hk.NodeID: hk, sg.NodeID: sg},
	}

	rHK := makeGuardTestRoute(hk.NodeID, "HK01", ClusterStatic, "US-ISP", "US-ISP", ProtoVLESS, "socks5", 1, "us-isp-v1")
	rSG1 := makeGuardTestRoute(sg.NodeID, "SG01", ClusterStatic, "US-ISP", "US-ISP", ProtoVLESS, "socks5", 1, "us-isp-v1")
	rSG2 := makeGuardTestRoute(sg.NodeID, "SG01", ClusterStatic, "JP-ISP", "JP-ISP", ProtoVLESS, "https", 1, "jp-isp-v1")
	rSG3 := makeGuardTestRoute(sg.NodeID, "SG01", ClusterStatic, "JP-ISP", "JP-ISP", ProtoHy2, "https", 1, "jp-isp-v1")
	pushed4 := BuildPushedRouteRefs([]PublishedRoute{rHK, rSG1, rSG2, rSG3}, []ClusterNodeRecord{hk, sg})
	meta := SubPushMeta{
		Subscription:         "static-only",
		LastPushedRev:        "rev-4",
		LastPushedTargetID:   "tgt-1",
		LastPushedSpecDigest: SpecDigest(spec),
		LastPushedRouteCount: 4,
		LastPushedRoutes:     pushed4,
		LastPushAt:           now.Add(-10 * time.Minute),
	}
	agg1 := AggregatedSubscription{Name: "static-only", Format: "uri", Enabled: true, EmptyGuard: true, Routes: []PublishedRoute{rHK}}

	// Case 1: SG01 goes OFFLINE (not revoked, spec unchanged) -> MUST HOLD!
	stOffline := st
	sgOff := sg
	sgOff.LeaseState = LeaseOffline
	stOffline.Nodes = map[string]ClusterNodeRecord{hk.NodeID: hk, sg.NodeID: sgOff}
	compOffline, err := CompileState(spec, stOffline, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	evalHold := EvaluateSubscriptionGuard(SubGuardInput{
		Spec: &spec, SpecDigest: SpecDigest(spec), State: stOffline,
		Compiled: compOffline, Sub: compOffline.Subscriptions["static-only"], Agg: agg1, Meta: meta, Now: now,
	})
	if evalHold.RevocationDetected || evalHold.Decision != GuardDecisionHold {
		t.Fatalf("SG01 offline should HOLD without revocation bypass, got %+v", evalHold)
	}

	// Case 2: SG01 is REVOKED -> MUST BYPASS HOLD IMMEDIATELY!
	stRevoked := st
	stRevoked.Nodes = map[string]ClusterNodeRecord{hk.NodeID: hk}
	revoked := []string{sg.NodeID}
	compRev, err := CompileState(spec, stRevoked, revoked, 2)
	if err != nil {
		t.Fatal(err)
	}
	evalRev := EvaluateSubscriptionGuard(SubGuardInput{
		Spec: &spec, SpecDigest: SpecDigest(spec), State: stRevoked, RevokedIDs: revoked,
		Compiled: compRev, Sub: compRev.Subscriptions["static-only"], Agg: agg1, Meta: meta, Now: now,
	})
	if !evalRev.RevocationDetected || evalRev.Decision != GuardDecisionBypassRevocation {
		t.Fatalf("SG01 revocation MUST bypass publishGuard hold, got %+v", evalRev)
	}

	// Case 3: Static upstream JP-ISP rotated (jp-isp-v1 -> jp-isp-v2) -> MUST BYPASS HOLD!
	specRot, err := ParseClusterSpec([]byte(strings.ReplaceAll(specYAML, "jp-isp-v1", "jp-isp-v2")))
	if err != nil {
		t.Fatal(err)
	}
	compRot, err := CompileState(specRot, st, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	evalRot := EvaluateSubscriptionGuard(SubGuardInput{
		Spec: &specRot, SpecDigest: SpecDigest(specRot), State: st,
		Compiled: compRot, Sub: compRot.Subscriptions["static-only"], Agg: agg1, Meta: meta, Now: now,
	})
	if !evalRot.RevocationDetected || evalRot.Decision != GuardDecisionBypassRevocation {
		t.Fatalf("static secretRef rotation MUST bypass publishGuard hold, got %+v", evalRot)
	}

	// Case 4: SG01 role downgraded to RoleExit (can no longer consume upstreams) -> MUST BYPASS HOLD!
	stRole := st
	sgRole := sg
	sgRole.Role = RoleExit
	stRole.Nodes = map[string]ClusterNodeRecord{hk.NodeID: hk, sg.NodeID: sgRole}
	compRole, err := CompileState(spec, stRole, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	evalRole := EvaluateSubscriptionGuard(SubGuardInput{
		Spec: &spec, SpecDigest: SpecDigest(spec), State: stRole,
		Compiled: compRole, Sub: compRole.Subscriptions["static-only"], Agg: agg1, Meta: meta, Now: now,
	})
	if !evalRole.RevocationDetected || evalRole.Decision != GuardDecisionBypassRevocation {
		t.Fatalf("entry role downgrade MUST bypass publishGuard hold, got %+v", evalRole)
	}

	// Case 5: Legacy v1.10 upgrade fallback (LastPushedRoutes empty, RevokedAt > LastPushAt) -> MUST BYPASS HOLD!
	legacyMeta := meta
	legacyMeta.LastPushedRoutes = nil
	evalLegacy := EvaluateSubscriptionGuard(SubGuardInput{
		Spec: &spec, SpecDigest: SpecDigest(spec), State: stOffline,
		RevokedNodes: []RevokedNode{{NodeID: sg.NodeID, NodeName: "SG01", RevokedAt: now.Add(-1 * time.Minute)}},
		Compiled:     compOffline, Sub: compOffline.Subscriptions["static-only"], Agg: agg1, Meta: legacyMeta, Now: now,
	})
	if !evalLegacy.RevocationDetected || evalLegacy.Decision != GuardDecisionBypassRevocation {
		t.Fatalf("legacy meta with recent revocation MUST bypass hold, got %+v", evalLegacy)
	}
}

func TestCompareSubscriptionRemoteAllFormatsAndZeroSecretLeakage(t *testing.T) {
	secretUUID := "99999999-8888-4777-8666-555555555555"
	secretPass := "SuperSecretHy2PasswordXYZ"
	secretPub := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEFG"
	secretIP := "198.51.100.77"

	routes := []PublishedRoute{
		{
			EntryNodeID: "id-hk01", EntryNodeName: "HK01", EntryRole: RoleEntry, EntryProtocol: ProtoVLESS,
			ExitKind: "direct", ExitKey: DirectRoute, ExitProtocol: "direct", UpstreamName: DirectRoute,
			DisplayName: "xrayctl-HK01Vdirect-a1B2", Host: secretIP, Port: 54433, SNI: "hk.example.com",
			UUID: secretUUID, PublicKey: secretPub, ShortID: "aabbccdd",
		},
		{
			EntryNodeID: "id-hk01", EntryNodeName: "HK01", EntryRole: RoleEntry, EntryProtocol: ProtoVLESS,
			ExitKind: "mesh", ExitKey: "id-tw01", ExitNodeName: "TW01", ExitProtocol: ProtoVLESS, UpstreamName: "TW01",
			DisplayName: "xrayctl-HK01VtoTW01V-c3D4", Host: secretIP, Port: 54433, SNI: "hk.example.com",
			UUID: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", PublicKey: secretPub, ShortID: "aabbccdd",
		},
	}

	for _, format := range []string{"uri", "universal", "substore", "substore-jsonl"} {
		t.Run(format, func(t *testing.T) {
			meshDir := t.TempDir()
			content, err := RenderPublishedRoutes(format, routes)
			if err != nil {
				t.Fatal(err)
			}
			agg := AggregatedSubscription{
				Name: "test-sub", Backend: "default", TargetKind: "sub", Format: format, Enabled: true,
				Routes: routes, Content: content, SubRevision: ComputeSubContentRevision(format, content),
			}
			if _, err := SaveSubscriptionSnapshot(meshDir, agg); err != nil {
				t.Fatal(err)
			}
			meta := SubPushMeta{
				Subscription:       "test-sub",
				Format:             format,
				State:              SubStateVerified,
				SubRevision:        agg.SubRevision,
				LastPushedRev:      agg.SubRevision,
				TargetID:           "tgt-1",
				LastPushedTargetID: "tgt-1",
				LastPushAt:         time.Now().UTC(),
			}

			// 1. In sync (even with CRLF and stripped trailing LF on remote).
			crlfRemote := strings.ReplaceAll(strings.TrimSuffix(string(content), "\n"), "\n", "\r\n")
			inSync := CompareSubscriptionRemote(SubRemoteDiffInput{
				MeshDir: meshDir, Agg: agg, Meta: meta, TargetID: "tgt-1",
				Inspected: &SubStoreInspectResult{Content: crlfRemote, ContentBytes: len(crlfRemote)},
			})
			if inSync.Status != RemoteDiffInSync || !inSync.InSync || inSync.MissingCount != 0 || inSync.ExtraCount != 0 || inSync.ModifiedCount != 0 {
				t.Fatalf("%s expected in_sync, got %+v", format, inSync)
			}

			// 2. Remote drifted: drop route 2, mutate route 1, add manual secret-laden entry on remote.
			mutated := routes[0]
			mutated.Port = 60000
			extra := PublishedRoute{
				EntryNodeID: "id-xx", EntryNodeName: "XX01", EntryProtocol: ProtoHy2,
				DisplayName: "vless://" + secretUUID + "@" + secretIP + ":443", Host: secretIP, Port: 443, SNI: "x.example.com", Auth: secretPass,
			}
			remoteMutBytes, err := RenderPublishedRoutes(format, []PublishedRoute{mutated, extra})
			if err != nil {
				t.Fatal(err)
			}
			drifted := CompareSubscriptionRemote(SubRemoteDiffInput{
				MeshDir: meshDir, Agg: agg, Meta: meta, TargetID: "tgt-1",
				Inspected: &SubStoreInspectResult{Content: string(remoteMutBytes), ContentBytes: len(remoteMutBytes)},
			})
			if drifted.Status != RemoteDiffRemoteDrifted || drifted.InSync {
				t.Fatalf("%s expected remote_drifted, got %+v", format, drifted)
			}
			if drifted.MissingCount == 0 || drifted.ExtraCount == 0 || drifted.ModifiedCount == 0 {
				t.Fatalf("%s expected missing/extra/modified counts > 0, got %+v", format, drifted)
			}

			// ZERO credential leakage check on full JSON output!
			rawJSON, _ := json.Marshal(drifted)
			js := string(rawJSON)
			for _, secret := range []string{secretUUID, secretPass, secretPub, secretIP, "vless://", "hysteria2://"} {
				if strings.Contains(js, secret) {
					t.Fatalf("%s sub diff JSON leaked secret %q:\n%s", format, secret, js)
				}
			}

			// 3. Snapshot drifted: tamper with local disk snapshot while remote matches current.
			snapPath := filepath.Join(meshDir, "subscriptions", "test-sub."+SubscriptionExt(format))
			if err := os.WriteFile(snapPath, []byte("corrupted"), 0600); err != nil {
				t.Fatal(err)
			}
			snapDiff := CompareSubscriptionRemote(SubRemoteDiffInput{
				MeshDir: meshDir, Agg: agg, Meta: meta, TargetID: "tgt-1",
				Inspected: &SubStoreInspectResult{Content: string(content), ContentBytes: len(content)},
			})
			if snapDiff.Status != RemoteDiffSnapshotDrifted || snapDiff.SnapshotMatchesCurrent || snapDiff.InSync {
				t.Fatalf("%s expected snapshot_drifted, got %+v", format, snapDiff)
			}
		})
	}
}
