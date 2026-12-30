package mesh

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const maxPublishGuardRoutes = 10000

// SubPushedRouteRef is a credential-free manifest entry of a route that was
// verified and pushed to an external Sub-Store subscription.
type SubPushedRouteRef struct {
	Key         SemanticRouteKey `json:"key"`
	StaticGrant uint64           `json:"static_grant,omitempty"`
	StaticRef   string           `json:"static_ref,omitempty"`
	PeerGen     uint64           `json:"peer_gen,omitempty"`
	CredHash    string           `json:"credHash,omitempty"`
}

func routeCredHash(pr PublishedRoute) string {
	sum := sha256.Sum256([]byte(pr.ConnectionFingerprint()))
	return fmt.Sprintf("%x", sum[:8])
}

// EffectivePublishGuardConfig is the merged per-subscription publish guard
// policy derived from SubStoreConfig.PublishGuard and SubscriptionSpec.PublishGuard.
type EffectivePublishGuardConfig struct {
	Configured bool                  `json:"configured"`
	MinRoutes  int                   `json:"min_routes,omitempty"`
	MinRatio   float64               `json:"min_ratio,omitempty"`
	Action     PublishGuardAction    `json:"action,omitempty"`
	CountMode  PublishGuardCountMode `json:"count_mode,omitempty"`
}

type SubGuardDecision string

const (
	GuardDecisionPass             SubGuardDecision = "pass"
	GuardDecisionWarn             SubGuardDecision = "warn"
	GuardDecisionHold             SubGuardDecision = "hold"
	GuardDecisionBypassRevocation SubGuardDecision = "bypass_revocation"
	GuardDecisionBypassForce      SubGuardDecision = "bypass_force"
	GuardDecisionEmptyGuard       SubGuardDecision = "empty_guard"
)

// SubGuardEvaluation is the single canonical publish-guard decision shared
// across Sub-Store publishing, rollout status, explain, alerts, dashboard, and metrics.
type SubGuardEvaluation struct {
	Configured           bool                  `json:"configured"`
	Action               PublishGuardAction    `json:"action,omitempty"`
	CountMode            PublishGuardCountMode `json:"count_mode,omitempty"`
	MinRoutes            int                   `json:"min_routes,omitempty"`
	MinRatio             float64               `json:"min_ratio,omitempty"`
	ReferenceCount       int                   `json:"reference_count"`
	ReferenceSource      string                `json:"reference_source,omitempty"`
	OutputCount          int                   `json:"output_count"`
	AvailableCount       int                   `json:"available_count"`
	HealthyCount         int                   `json:"healthy_count"`
	UnhealthyCount       int                   `json:"unhealthy_count,omitempty"`
	EvaluatedCount       int                   `json:"evaluated_count"`
	AvailabilityRatio    *float64              `json:"availability_ratio,omitempty"`
	SignificantShrinkage bool                  `json:"significant_shrinkage,omitempty"`
	MinRoutesBreached    bool                  `json:"min_routes_breached,omitempty"`
	MinRatioBreached     bool                  `json:"min_ratio_breached,omitempty"`
	ThresholdBreached    bool                  `json:"threshold_breached,omitempty"`
	RevocationDetected   bool                  `json:"revocation_detected,omitempty"`
	RevocationReasons    []string              `json:"revocation_reasons,omitempty"`
	Decision             SubGuardDecision      `json:"decision"`
	Reason               string                `json:"reason,omitempty"`
	Message              string                `json:"message,omitempty"`
	EvaluatedAt          time.Time             `json:"evaluated_at,omitzero"`
}

func validatePublishGuardConfig(cfg *PublishGuardConfig, label string, maxRoutes int) error {
	if cfg == nil {
		return nil
	}
	if cfg.MinRoutes != nil {
		if *cfg.MinRoutes < 0 || *cfg.MinRoutes > maxPublishGuardRoutes {
			return fmt.Errorf("%s.minRoutes 须在 0 到 %d 之间", label, maxPublishGuardRoutes)
		}
		if maxRoutes > 0 && *cfg.MinRoutes > maxRoutes {
			return fmt.Errorf("%s.minRoutes (%d) 不能大于 maxRoutes (%d)", label, *cfg.MinRoutes, maxRoutes)
		}
	}
	if cfg.MinRatio != nil {
		r := *cfg.MinRatio
		if math.IsNaN(r) || math.IsInf(r, 0) || r < 0 || r > 1 {
			return fmt.Errorf("%s.minRatio 须在 0 到 1 之间", label)
		}
	}
	if cfg.Action != "" {
		a := PublishGuardAction(strings.ToLower(strings.TrimSpace(string(cfg.Action))))
		if a != PublishGuardActionHold && a != PublishGuardActionWarn {
			return fmt.Errorf("%s.action %q 无效（仅支持 hold 或 warn）", label, cfg.Action)
		}
		cfg.Action = a
	}
	if cfg.CountMode != "" {
		m := PublishGuardCountMode(strings.ToLower(strings.TrimSpace(string(cfg.CountMode))))
		if m != PublishGuardCountPublishable && m != PublishGuardCountExcludeUnhealthy && m != PublishGuardCountHealthy {
			return fmt.Errorf("%s.countMode %q 无效（仅支持 publishable、exclude_unhealthy 或 healthy）", label, cfg.CountMode)
		}
		cfg.CountMode = m
	}
	return nil
}

func canonicalPublishGuard(cfg *PublishGuardConfig) *PublishGuardConfig {
	if cfg == nil {
		return nil
	}
	out := &PublishGuardConfig{
		Action:    PublishGuardAction(strings.ToLower(strings.TrimSpace(string(cfg.Action)))),
		CountMode: PublishGuardCountMode(strings.ToLower(strings.TrimSpace(string(cfg.CountMode)))),
	}
	if cfg.MinRoutes != nil {
		v := *cfg.MinRoutes
		out.MinRoutes = &v
	}
	if cfg.MinRatio != nil {
		v := *cfg.MinRatio
		out.MinRatio = &v
	}
	return out
}

// ResolvePublishGuard merges cluster-level substore.publishGuard defaults with
// per-subscription overrides.
func ResolvePublishGuard(subStore SubStoreConfig, sub SubscriptionSpec) EffectivePublishGuardConfig {
	var minRoutes int
	var minRatio float64
	var action PublishGuardAction
	var countMode PublishGuardCountMode

	apply := func(cfg *PublishGuardConfig) {
		if cfg == nil {
			return
		}
		if cfg.MinRoutes != nil {
			minRoutes = *cfg.MinRoutes
		}
		if cfg.MinRatio != nil {
			minRatio = *cfg.MinRatio
		}
		if cfg.Action != "" {
			action = PublishGuardAction(strings.ToLower(strings.TrimSpace(string(cfg.Action))))
		}
		if cfg.CountMode != "" {
			countMode = PublishGuardCountMode(strings.ToLower(strings.TrimSpace(string(cfg.CountMode))))
		}
	}
	apply(subStore.PublishGuard)
	apply(sub.PublishGuard)

	configured := minRoutes > 0 || minRatio > 0
	if countMode == "" {
		countMode = PublishGuardCountPublishable
	}
	if action == "" {
		if configured {
			action = PublishGuardActionHold
		} else {
			action = PublishGuardActionWarn
		}
	}
	return EffectivePublishGuardConfig{
		Configured: configured,
		MinRoutes:  minRoutes,
		MinRatio:   minRatio,
		Action:     action,
		CountMode:  countMode,
	}
}

// BuildPushedRouteRefs builds a deterministic, credential-free route manifest
// suitable for persisting inside SubPushMeta.
func BuildPushedRouteRefs(routes []PublishedRoute, records []ClusterNodeRecord) []SubPushedRouteRef {
	if len(routes) == 0 {
		return nil
	}
	genByNodeID := make(map[string]uint64, len(records))
	for _, r := range records {
		genByNodeID[r.NodeID] = r.StateGen
	}
	refs := make([]SubPushedRouteRef, 0, len(routes))
	for _, pr := range routes {
		ref := SubPushedRouteRef{
			Key:         pr.SemanticKey(),
			StaticGrant: pr.StaticGrant,
			StaticRef:   pr.StaticRef,
			CredHash:    routeCredHash(pr),
		}
		if pr.ExitKind == "mesh" {
			ref.PeerGen = genByNodeID[pr.ExitKey]
		}
		refs = append(refs, ref)
	}
	slices.SortFunc(refs, func(a, b SubPushedRouteRef) int {
		if c := compareSemanticKeys(a.Key, b.Key); c != 0 {
			return c
		}
		if a.StaticGrant != b.StaticGrant {
			if a.StaticGrant < b.StaticGrant {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a.StaticRef, b.StaticRef); c != 0 {
			return c
		}
		return strings.Compare(a.CredHash, b.CredHash)
	})
	return refs
}

type SubGuardInput struct {
	Spec          *ClusterSpec
	SpecDigest    string
	State         ClusterState
	RevokedIDs    []string
	RevokedNodes  []RevokedNode
	StaticCleanup []StaticCleanup
	Compiled      CompiledCluster
	Sub           CompiledSubscription
	Agg           AggregatedSubscription
	Meta          SubPushMeta
	Baseline      *SubscriptionBaseline
	RouteHealth   map[SemanticRouteKey]RouteHealthState
	Force         bool
	Now           time.Time
}

func capCountByMax(count, maxRoutes int) int {
	if maxRoutes > 0 && count > maxRoutes {
		return maxRoutes
	}
	return count
}

// EvaluateSubscriptionGuard computes the canonical availability counts,
// reference baseline, shrinkage status, revocation-bypass detection, and
// publish decision for a single enabled subscription.
func EvaluateSubscriptionGuard(in SubGuardInput) SubGuardEvaluation {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	eff := ResolvePublishGuard(in.Compiled.SubStore, in.Sub.Spec)
	eval := SubGuardEvaluation{
		Configured:  eff.Configured,
		Action:      eff.Action,
		CountMode:   eff.CountMode,
		MinRoutes:   eff.MinRoutes,
		MinRatio:    eff.MinRatio,
		OutputCount: len(in.Agg.Routes),
		Decision:    GuardDecisionPass,
		EvaluatedAt: now,
	}

	for _, pr := range in.Agg.Routes {
		switch in.RouteHealth[pr.SemanticKey()] {
		case RouteHealthUnhealthy:
			eval.UnhealthyCount++
		case RouteHealthHealthy:
			eval.HealthyCount++
		}
	}
	eval.AvailableCount = max(0, eval.OutputCount-eval.UnhealthyCount)
	switch eff.CountMode {
	case PublishGuardCountExcludeUnhealthy:
		eval.EvaluatedCount = eval.AvailableCount
	case PublishGuardCountHealthy:
		eval.EvaluatedCount = eval.HealthyCount
	default:
		eval.EvaluatedCount = eval.OutputCount
	}

	// Compute effective reference count under the same SpecDigest, capped by maxRoutes.
	maxRoutes := in.Sub.Spec.MaxRoutes
	baselineRef := 0
	if in.Baseline != nil && in.Baseline.Revision > 0 {
		baselineRef = capCountByMax(len(in.Baseline.Routes), maxRoutes)
	}
	pushedRef := 0
	if in.Meta.LastPushedRouteCount > 0 && (in.Meta.LastPushedSpecDigest == "" || in.SpecDigest == "" || in.Meta.LastPushedSpecDigest == in.SpecDigest) {
		pushedRef = capCountByMax(in.Meta.LastPushedRouteCount, maxRoutes)
	}
	desiredRef := capCountByMax(len(in.Sub.DesiredRoutes), maxRoutes)

	eval.ReferenceCount = max(baselineRef, max(pushedRef, desiredRef))
	switch {
	case eval.ReferenceCount == 0:
		eval.ReferenceSource = "none"
	case baselineRef == eval.ReferenceCount && baselineRef > 0:
		eval.ReferenceSource = "baseline"
	case pushedRef == eval.ReferenceCount && pushedRef > 0:
		eval.ReferenceSource = "last_pushed"
	default:
		eval.ReferenceSource = "desired"
	}

	if eval.ReferenceCount > 0 {
		ratio := float64(eval.EvaluatedCount) / float64(eval.ReferenceCount)
		if ratio > 1 {
			ratio = 1
		}
		eval.AvailabilityRatio = &ratio
	}

	// Threshold evaluation.
	if eff.Configured {
		if eff.MinRoutes > 0 && eval.EvaluatedCount < eff.MinRoutes {
			eval.MinRoutesBreached = true
		}
		if eff.MinRatio > 0 && eval.ReferenceCount > 0 {
			actualRatio := float64(eval.EvaluatedCount) / float64(eval.ReferenceCount)
			if actualRatio+1e-9 < eff.MinRatio {
				eval.MinRatioBreached = true
			}
		}
		eval.ThresholdBreached = eval.MinRoutesBreached || eval.MinRatioBreached
	}

	// Non-empty significant shrinkage detection:
	// - When publishGuard is configured, its explicit thresholds are authoritative.
	// - When publishGuard is unconfigured, flag >= 50% non-empty drop from reference (>= 2).
	if eval.OutputCount > 0 {
		if eff.Configured {
			eval.SignificantShrinkage = eval.ThresholdBreached
		} else if eval.ReferenceCount >= 2 && (eval.EvaluatedCount*2 <= eval.ReferenceCount || eval.OutputCount*2 <= eval.ReferenceCount) {
			eval.SignificantShrinkage = true
		}
	}

	// Revocation / explicit withdrawal check on previously pushed remote content.
	revReasons := detectRevocationsInPushed(in)
	if len(revReasons) > 0 {
		eval.RevocationDetected = true
		eval.RevocationReasons = revReasons
	}

	// Decision matrix:
	// 1. When 0 routes remain under emptyGuard:
	//    - Security revocation / explicit withdrawal MUST bypass emptyGuard so revoked
	//      credentials are immediately purged from remote Sub-Store.
	//    - Explicit --force bypasses emptyGuard so admins can intentionally clear remote.
	//    - Otherwise emptyGuard blocks accidental empty wipe as before.
	// 2. Security revocation / explicit withdrawal ALWAYS bypasses publishGuard hold.
	// 3. Explicit --force bypasses publishGuard hold.
	// 4. Configured threshold breach obeys action (hold | warn).
	// 5. Unconfigured non-empty >= 50% shrinkage emits warn without holding.
	if eval.OutputCount == 0 && in.Agg.EmptyGuard {
		switch {
		case eval.RevocationDetected:
			eval.Decision = GuardDecisionBypassRevocation
			eval.Reason = "revocation_bypass_empty"
			eval.Message = fmt.Sprintf("订阅 %s 聚合结果为 0 条有效线路，但检测到已撤权或撤回线路（%s），已绕过 emptyGuard 立即清空远端 Sub-Store 以摘除失效凭据",
				in.Sub.Spec.Name, strings.Join(eval.RevocationReasons, ", "))
		case in.Force:
			eval.Decision = GuardDecisionBypassForce
			eval.Reason = "force_bypass_empty"
			eval.Message = fmt.Sprintf("订阅 %s 聚合结果为 0 条有效线路，已按管理员 --force 指令绕过 emptyGuard 清空远端 Sub-Store",
				in.Sub.Spec.Name)
		default:
			eval.Decision = GuardDecisionEmptyGuard
			eval.Reason = "empty_guard"
			eval.Message = fmt.Sprintf("订阅 %s 聚合结果为 0 条有效线路，受 emptyGuard 保护拒绝清空远端", in.Sub.Spec.Name)
		}
		return eval
	}

	if eval.ThresholdBreached {
		breachDetail := formatGuardBreachDetail(eval)
		switch {
		case eval.RevocationDetected:
			eval.Decision = GuardDecisionBypassRevocation
			eval.Reason = "revocation_bypass"
			eval.Message = fmt.Sprintf("订阅 %s 触发发布保护阈值（%s），但检测到已撤权或撤回线路（%s），已强制放行推送以确保及时摘除",
				in.Sub.Spec.Name, breachDetail, strings.Join(eval.RevocationReasons, ", "))
		case in.Force:
			eval.Decision = GuardDecisionBypassForce
			eval.Reason = "force_bypass"
			eval.Message = fmt.Sprintf("订阅 %s 触发发布保护阈值（%s），已按管理员 --force 指令放行推送",
				in.Sub.Spec.Name, breachDetail)
		case eff.Action == PublishGuardActionHold:
			eval.Decision = GuardDecisionHold
			eval.Reason = guardBreachReason(eval)
			eval.Message = fmt.Sprintf("订阅 %s 触发发布保护（%s），已暂缓远端 Sub-Store 推送并保留上次已确认内容；确认缩减可接受后可执行 mesh sub sync --subscription %s --apply --force",
				in.Sub.Spec.Name, breachDetail, in.Sub.Spec.Name)
		default:
			eval.Decision = GuardDecisionWarn
			eval.Reason = guardBreachReason(eval)
			eval.Message = fmt.Sprintf("订阅 %s 低于发布保护阈值（%s，策略 warn），继续推送并告警",
				in.Sub.Spec.Name, breachDetail)
		}
		return eval
	}

	if eval.SignificantShrinkage {
		eval.Decision = GuardDecisionWarn
		eval.Reason = "significant_shrinkage"
		pct := 0.0
		if eval.AvailabilityRatio != nil {
			pct = *eval.AvailabilityRatio * 100.0
		}
		eval.Message = fmt.Sprintf("订阅 %s 非空线路大幅缩减：%s %d / 基准 %d (%.1f%%)，建议执行 mesh explain --subscription %s 或配置 publishGuard",
			in.Sub.Spec.Name, countModeLabel(eval.CountMode), eval.EvaluatedCount, eval.ReferenceCount, pct, in.Sub.Spec.Name)
		return eval
	}

	eval.Decision = GuardDecisionPass
	eval.Reason = "ok"
	return eval
}

func guardBreachReason(e SubGuardEvaluation) string {
	switch {
	case e.MinRoutesBreached && e.MinRatioBreached:
		return "min_routes_and_ratio_breached"
	case e.MinRoutesBreached:
		return "min_routes_breached"
	case e.MinRatioBreached:
		return "min_ratio_breached"
	default:
		return "threshold_breached"
	}
}

func countModeLabel(mode PublishGuardCountMode) string {
	switch mode {
	case PublishGuardCountExcludeUnhealthy:
		return "扣除故障可用"
	case PublishGuardCountHealthy:
		return "新鲜健康"
	default:
		return "可发布"
	}
}

func formatGuardBreachDetail(e SubGuardEvaluation) string {
	var parts []string
	label := countModeLabel(e.CountMode)
	if e.MinRoutesBreached {
		parts = append(parts, fmt.Sprintf("%s %d < minRoutes %d", label, e.EvaluatedCount, e.MinRoutes))
	}
	if e.MinRatioBreached && e.ReferenceCount > 0 {
		pct := float64(e.EvaluatedCount) * 100.0 / float64(e.ReferenceCount)
		parts = append(parts, fmt.Sprintf("比例 %d/%d (%.1f%%) < minRatio %.0f%%", e.EvaluatedCount, e.ReferenceCount, pct, e.MinRatio*100.0))
	}
	return strings.Join(parts, "；")
}

// detectRevocationsInPushed checks whether previously pushed remote Sub-Store
// content still holds any route whose node, role, static credential grant, or
// ClusterSpec authorization has been revoked or explicitly withdrawn.
// Transient offline/degraded/unhealthy nodes are NOT classified as revocations.
func detectRevocationsInPushed(in SubGuardInput) []string {
	hasPriorRemote := in.Meta.LastPushedRev != "" || in.Meta.LastPushedTargetID != "" || len(in.Meta.LastPushedRoutes) > 0
	if !hasPriorRemote {
		return nil
	}

	revokedSet := make(map[string]bool, len(in.RevokedIDs))
	for _, id := range in.RevokedIDs {
		if id != "" {
			revokedSet[id] = true
		}
	}

	var reasons []string
	addReason := func(r string) {
		if r != "" && !slices.Contains(reasons, r) {
			reasons = append(reasons, r)
		}
	}

	// Build an ideal compilation treating all non-revoked, non-deleted, non-draining
	// members as LeaseReady so offline members remain authorized (availability loss),
	// while revoked nodes, role downgrades, rotated/withdrawn static upstreams, and
	// removed ClusterSpec rules disappear immediately.
	var idealCompiled CompiledCluster
	hasIdeal := false
	if in.Spec != nil && in.Spec.Kind != "" && len(in.State.Nodes) > 0 {
		idealRecs := make([]ClusterNodeRecord, 0, len(in.State.Nodes))
		for id, rec := range in.State.Nodes {
			if revokedSet[id] || rec.LeaseState == LeaseRemoved || rec.LeaseState == LeaseDraining {
				continue
			}
			if _, deleted := in.State.DeletedNodeIDs[id]; deleted {
				continue
			}
			cp := rec
			cp.LeaseState = LeaseReady
			cp.MaintenanceDrain = false
			idealRecs = append(idealRecs, cp)
		}
		if c, err := CompileWithRevoked(*in.Spec, in.State.ClusterID, idealRecs, in.State.ControlPlanes, in.State.SpecGen, in.RevokedIDs); err == nil {
			idealCompiled = c
			hasIdeal = true
		}
	}

	if len(in.Meta.LastPushedRoutes) > 0 {
		currentCredByKey := make(map[SemanticRouteKey]string, len(in.Agg.Routes))
		for _, pr := range in.Agg.Routes {
			currentCredByKey[pr.SemanticKey()] = routeCredHash(pr)
		}
		idealSub := idealCompiled.Subscriptions[in.Sub.Spec.Name]
		for _, ref := range in.Meta.LastPushedRoutes {
			k := ref.Key
			entryRec, entryExists := in.State.Nodes[k.EntryNodeID]
			entryLabel := entryRec.NodeName
			if entryLabel == "" {
				entryLabel = shortIDForReason(k.EntryNodeID)
			}
			if revokedSet[k.EntryNodeID] {
				addReason("entry_node_revoked:" + entryLabel)
				continue
			}
			if _, deleted := in.State.DeletedNodeIDs[k.EntryNodeID]; deleted || !entryExists || entryRec.LeaseState == LeaseRemoved || entryRec.LeaseState == LeaseDraining {
				addReason("entry_node_removed:" + entryLabel)
				continue
			}
			if entryRec.Role == RoleNone || (k.ExitKind != "direct" && !CanConsumeUpstreams(entryRec.Role)) {
				addReason("entry_role_revoked:" + entryLabel)
				continue
			}
			if k.ExitKind == "mesh" {
				exitRec, exitExists := in.State.Nodes[k.ExitKey]
				exitLabel := exitRec.NodeName
				if exitLabel == "" {
					exitLabel = shortIDForReason(k.ExitKey)
				}
				if revokedSet[k.ExitKey] {
					addReason("exit_node_revoked:" + exitLabel)
					continue
				}
				if _, deleted := in.State.DeletedNodeIDs[k.ExitKey]; deleted || !exitExists || exitRec.LeaseState == LeaseRemoved || exitRec.LeaseState == LeaseDraining {
					addReason("exit_node_removed:" + exitLabel)
					continue
				}
				if !CanProvideExit(exitRec.Role) {
					addReason("exit_role_revoked:" + exitLabel)
					continue
				}
			}
			if k.ExitKind == ClusterStatic {
				// Check current authorized static target from compiled or ideal spec.
				var ns NodeSpec
				var hasNS bool
				if n, ok := in.Compiled.NodeSpecs[k.EntryNodeID]; ok {
					ns, hasNS = n, true
				} else if hasIdeal {
					ns, hasNS = idealCompiled.NodeSpecs[k.EntryNodeID]
				}
				if !hasNS {
					addReason("static_upstream_withdrawn:" + k.ExitKey)
					continue
				}
				target, ok := ns.StaticTarget(k.ExitKey)
				protoAllowed := ok && ((k.EntryProtocol == ProtoVLESS && target.VLESS) || (k.EntryProtocol == ProtoHy2 && target.Hy2))
				if !ok || !protoAllowed || target.Grant != ref.StaticGrant || target.SecretRef != ref.StaticRef {
					addReason("static_upstream_revoked:" + k.ExitKey)
					continue
				}
			}
			if hasIdeal {
				authorized := false
				for _, want := range idealSub.DesiredRoutes {
					if want.IncludesStatic {
						if baselineKeyMatches(want.Key, k) {
							authorized = true
							break
						}
						continue
					}
					if want.Key == k {
						if k.ExitKind != ClusterStatic || (want.StaticGrant == ref.StaticGrant && want.StaticRef == ref.StaticRef) {
							authorized = true
							break
						}
					}
				}
				if !authorized {
					addReason("spec_route_withdrawn")
					continue
				}
			}
			if ref.CredHash != "" {
				if curHash, ok := currentCredByKey[k]; ok && curHash != ref.CredHash {
					addReason("credential_rotated:" + k.String())
				}
			}
		}
		slices.Sort(reasons)
		return reasons
	}

	// Upgrade fallback: v1.10 meta.json has LastPushedRev without LastPushedRoutes.
	// Stay fail-open for security revocations until the first v1.11 push populates the manifest.
	for _, rn := range in.RevokedNodes {
		if !rn.RevokedAt.IsZero() && (in.Meta.LastPushAt.IsZero() || rn.RevokedAt.After(in.Meta.LastPushAt)) {
			label := rn.NodeName
			if label == "" {
				label = shortIDForReason(rn.NodeID)
			}
			addReason("node_revoked_since_last_push:" + label)
		}
	}
	if in.Meta.HasClusterStatic || slices.ContainsFunc(in.Sub.Spec.Routes, func(r RouteRule) bool { return r.Kind == "static" }) {
		for _, sc := range in.StaticCleanup {
			if len(sc.Pending) > 0 || !sc.Reported {
				addReason("static_revocation_pending:" + sc.Name)
			}
		}
	}
	if in.Meta.LastPushedSpecDigest != "" && in.SpecDigest != "" && in.Meta.LastPushedSpecDigest != in.SpecDigest {
		addReason("spec_changed_since_last_push")
	}
	slices.Sort(reasons)
	return reasons
}

func shortIDForReason(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// --- Local snapshot verification & credential-free remote-vs-local diff ---

// CheckLocalSubscriptionSnapshot checks whether the local disk snapshot under
// mesh/subscriptions/<name>.<ext> exists and matches the current aggregated content.
func CheckLocalSubscriptionSnapshot(meshDir, name, format string, currentContent []byte) (exists bool, matches bool, snapshotRev string) {
	if strings.TrimSpace(meshDir) == "" || strings.TrimSpace(name) == "" {
		return false, false, ""
	}
	path := filepath.Join(meshDir, "subscriptions", name+"."+SubscriptionExt(format))
	raw, err := ReadFileSafe(path, MaxMeshStateFileSize)
	if err != nil {
		return false, false, ""
	}
	snapRev := ComputeSubContentRevision(format, raw)
	curRev := ComputeSubContentRevision(format, currentContent)
	return true, snapRev == curRev, snapRev
}

type SubRemoteDiffStatus string

const (
	RemoteDiffInSync          SubRemoteDiffStatus = "in_sync"
	RemoteDiffPendingPush     SubRemoteDiffStatus = "pending_push"
	RemoteDiffPublishHeld     SubRemoteDiffStatus = "publish_held"
	RemoteDiffRemoteDrifted   SubRemoteDiffStatus = "remote_drifted"
	RemoteDiffUnrecordedMatch SubRemoteDiffStatus = "remote_matches_unrecorded"
	RemoteDiffSnapshotDrifted SubRemoteDiffStatus = "snapshot_drifted"
	RemoteDiffRemoteError     SubRemoteDiffStatus = "remote_error"
)

type SubRemoteDiffResult struct {
	Subscription           string              `json:"subscription"`
	Backend                string              `json:"backend"`
	TargetKind             string              `json:"target_kind"`
	Format                 string              `json:"format"`
	Status                 SubRemoteDiffStatus `json:"status"`
	InSync                 bool                `json:"in_sync"`
	PublishState           SubPublishState     `json:"publish_state,omitempty"`
	TargetID               string              `json:"target_id,omitempty"`
	TargetMatches          bool                `json:"target_matches"`
	LocalRevision          string              `json:"local_revision,omitempty"`
	LastPushedRevision     string              `json:"last_pushed_revision,omitempty"`
	RemoteRevision         string              `json:"remote_revision,omitempty"`
	SnapshotRevision       string              `json:"snapshot_revision,omitempty"`
	SnapshotExists         bool                `json:"snapshot_exists"`
	SnapshotMatchesCurrent bool                `json:"snapshot_matches_current"`
	RemoteMatchesCurrent   bool                `json:"remote_matches_current"`
	RemoteMatchesPushed    bool                `json:"remote_matches_pushed"`
	LastPushAt             time.Time           `json:"last_push_at,omitzero"`
	LocalRouteCount        int                 `json:"local_route_count"`
	LocalEntryCount        int                 `json:"local_entry_count"`
	RemoteEntryCount       int                 `json:"remote_entry_count"`
	LocalBytes             int                 `json:"local_bytes"`
	RemoteBytes            int                 `json:"remote_bytes"`
	UnchangedCount         int                 `json:"unchanged_count"`
	MissingCount           int                 `json:"missing_count"`
	ExtraCount             int                 `json:"extra_count"`
	ModifiedCount          int                 `json:"modified_count"`
	RemoteUnparsedLines    int                 `json:"remote_unparsed_lines,omitempty"`
	MissingOnRemote        []string            `json:"missing_on_remote,omitempty"`
	ExtraOnRemote          []string            `json:"extra_on_remote,omitempty"`
	ModifiedOnRemote       []string            `json:"modified_on_remote,omitempty"`
	ProcessCount           int                 `json:"process_count,omitempty"`
	HasUniversalScript     bool                `json:"has_universal_script,omitempty"`
	Guard                  *SubGuardEvaluation `json:"guard,omitempty"`
	Summary                string              `json:"summary"`
	NextSteps              []string            `json:"next_steps,omitempty"`
	Error                  string              `json:"error,omitempty"`
}

type SubRemoteDiffInput struct {
	MeshDir    string
	Agg        AggregatedSubscription
	Meta       SubPushMeta
	TargetID   string
	Guard      *SubGuardEvaluation
	Inspected  *SubStoreInspectResult
	InspectErr error
}

// CompareSubscriptionRemote compares remote Sub-Store content against local
// current aggregation, local on-disk snapshot, and local push metadata without
// ever exposing credentials, URIs, keys, passwords, or host addresses.
func CompareSubscriptionRemote(in SubRemoteDiffInput) SubRemoteDiffResult {
	snapExists, snapMatches, snapRev := CheckLocalSubscriptionSnapshot(in.MeshDir, in.Agg.Name, in.Agg.Format, in.Agg.Content)
	targetMatches := in.TargetID != "" && in.Meta.LastPushedTargetID == in.TargetID
	localEntries, _ := parseSanitizedSubEntries(in.Agg.Format, string(in.Agg.Content))

	res := SubRemoteDiffResult{
		Subscription:           in.Agg.Name,
		Backend:                in.Agg.Backend,
		TargetKind:             in.Agg.TargetKind,
		Format:                 in.Agg.Format,
		PublishState:           in.Meta.State,
		TargetID:               in.TargetID,
		TargetMatches:          targetMatches,
		LocalRevision:          in.Agg.SubRevision,
		LastPushedRevision:     in.Meta.LastPushedRev,
		SnapshotRevision:       snapRev,
		SnapshotExists:         snapExists,
		SnapshotMatchesCurrent: snapMatches,
		LastPushAt:             in.Meta.LastPushAt,
		LocalRouteCount:        len(in.Agg.Routes),
		LocalEntryCount:        len(localEntries),
		LocalBytes:             len(in.Agg.Content),
		Guard:                  in.Guard,
	}

	if in.InspectErr != nil || in.Inspected == nil {
		res.Status = RemoteDiffRemoteError
		if in.InspectErr != nil {
			res.Error = SanitizeMessage(in.InspectErr.Error())
		} else {
			res.Error = "无法获取远端 Sub-Store 订阅内容"
		}
		res.Summary = "远端核对失败：" + res.Error
		res.NextSteps = []string{
			fmt.Sprintf("运行 xrayctl mesh sub test --subscription %s 检查远端连通性与 source=local 契约", in.Agg.Name),
		}
		return res
	}

	remoteRev := ComputeSubContentRevision(in.Agg.Format, []byte(in.Inspected.Content))
	res.RemoteRevision = remoteRev
	res.RemoteBytes = in.Inspected.ContentBytes
	res.ProcessCount = in.Inspected.ProcessCount
	res.HasUniversalScript = in.Inspected.HasUniversalScript

	remoteEntries, unparsed := parseSanitizedSubEntries(in.Agg.Format, in.Inspected.Content)
	res.RemoteEntryCount = len(remoteEntries)
	res.RemoteUnparsedLines = unparsed

	res.RemoteMatchesCurrent = remoteRev == in.Agg.SubRevision
	res.RemoteMatchesPushed = in.Meta.LastPushedRev != "" && targetMatches && remoteRev == in.Meta.LastPushedRev
	currentMatchesPushed := in.Meta.LastPushedRev != "" && targetMatches && in.Agg.SubRevision == in.Meta.LastPushedRev

	diff := diffSanitizedSubEntries(localEntries, remoteEntries)
	res.UnchangedCount = diff.unchanged
	res.MissingOnRemote = diff.missing
	res.ExtraOnRemote = diff.extra
	res.ModifiedOnRemote = diff.modified
	res.MissingCount = len(diff.missing)
	res.ExtraCount = len(diff.extra)
	res.ModifiedCount = len(diff.modified)

	held := (in.Guard != nil && in.Guard.Decision == GuardDecisionHold) || in.Meta.State == SubStateHeld

	switch {
	case res.RemoteMatchesCurrent:
		if !currentMatchesPushed {
			res.Status = RemoteDiffUnrecordedMatch
			res.Summary = "远端内容已与当前本地聚合一致，但本地推送记录（meta.json）尚未确认当前版本或目标"
			res.NextSteps = []string{
				fmt.Sprintf("运行 xrayctl mesh sub sync --subscription %s --apply 刷新本地确认记录", in.Agg.Name),
			}
		} else if !snapMatches {
			res.Status = RemoteDiffSnapshotDrifted
			res.Summary = "远端内容与本地聚合及推送记录一致，但本地磁盘快照文件缺失或已偏离"
			res.NextSteps = []string{
				fmt.Sprintf("运行 xrayctl mesh sub sync --subscription %s --apply 重建本地快照", in.Agg.Name),
			}
		} else {
			res.Status = RemoteDiffInSync
			res.InSync = true
			res.Summary = fmt.Sprintf("远端、当前聚合、本地快照与推送记录四方一致（%d 条条目）", res.LocalEntryCount)
		}
	case in.Meta.LastPushedRev != "" && targetMatches && !res.RemoteMatchesPushed:
		res.Status = RemoteDiffRemoteDrifted
		res.Summary = fmt.Sprintf("远端 Sub-Store 内容已偏离本地上次推送记录与当前聚合（缺失 %d · 额外 %d · 变更 %d）",
			res.MissingCount, res.ExtraCount, res.ModifiedCount)
		if held {
			res.NextSteps = []string{
				fmt.Sprintf("运行 xrayctl mesh explain --subscription %s 核查发布保护原因", in.Agg.Name),
				fmt.Sprintf("确认后运行 xrayctl mesh sub sync --subscription %s --apply --force 覆盖远端漂移", in.Agg.Name),
			}
		} else {
			res.NextSteps = []string{
				fmt.Sprintf("核实远端手工改动后，运行 xrayctl mesh sub sync --subscription %s --apply --force 恢复一致", in.Agg.Name),
			}
		}
	case held:
		res.Status = RemoteDiffPublishHeld
		res.Summary = fmt.Sprintf("远端保留上次推送内容，本地更新已被 publishGuard 暂缓（待同步差异：缺失 %d · 额外 %d · 变更 %d）",
			res.MissingCount, res.ExtraCount, res.ModifiedCount)
		res.NextSteps = []string{
			fmt.Sprintf("运行 xrayctl mesh explain --subscription %s 查看线路缺失与健康原因", in.Agg.Name),
			fmt.Sprintf("若确认缩减可接受，运行 xrayctl mesh sub sync --subscription %s --apply --force 人工放行推送", in.Agg.Name),
		}
	default:
		res.Status = RemoteDiffPendingPush
		res.Summary = fmt.Sprintf("本地聚合内容较远端有待推送更新（缺失 %d · 额外 %d · 变更 %d）",
			res.MissingCount, res.ExtraCount, res.ModifiedCount)
		res.NextSteps = []string{
			fmt.Sprintf("运行 xrayctl mesh sub sync --subscription %s --apply 推送最新聚合内容", in.Agg.Name),
		}
	}
	return res
}

type sanitizedSubEntry struct {
	Key   string
	Label string
	Hash  string
}

type sanitizedEntryDiff struct {
	unchanged int
	missing   []string
	extra     []string
	modified  []string
}

func parseSanitizedSubEntries(format, content string) ([]sanitizedSubEntry, int) {
	format = strings.ToLower(strings.TrimSpace(format))
	norm := strings.ReplaceAll(content, "\r\n", "\n")
	if strings.TrimSpace(norm) == "" {
		return nil, 0
	}

	var raw []sanitizedSubEntry
	unparsed := 0

	switch format {
	case "substore":
		var doc struct {
			Proxies []map[string]any `json:"proxies"`
		}
		if err := json.Unmarshal([]byte(norm), &doc); err != nil {
			return nil, 1
		}
		for _, p := range doc.Proxies {
			raw = append(raw, proxyMapToSanitizedEntry(p))
		}
	case "universal", "substore-jsonl":
		for _, line := range strings.Split(norm, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			var p map[string]any
			if err := json.Unmarshal([]byte(trimmed), &p); err != nil || p == nil {
				unparsed++
				continue
			}
			raw = append(raw, proxyMapToSanitizedEntry(p))
		}
	default:
		// uri, stash, shadowrocket (line-delimited URIs)
		for _, line := range strings.Split(norm, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			u, err := url.Parse(trimmed)
			if err != nil || u.Scheme == "" {
				unparsed++
				continue
			}
			sum := sha256.Sum256([]byte(trimmed))
			short := fmt.Sprintf("%x", sum[:6])
			scheme := strings.ToLower(u.Scheme)
			label := sanitizeDiffEntryName(u.Fragment, short)
			raw = append(raw, sanitizedSubEntry{
				Key:   scheme + ":" + label,
				Label: label,
				Hash:  fmt.Sprintf("%x", sum),
			})
		}
	}

	// Disambiguate duplicate keys deterministically so dual entries or duplicate
	// names never clobber one another during set diffing.
	counts := make(map[string]int, len(raw))
	for i := range raw {
		baseKey := raw[i].Key
		counts[baseKey]++
		if counts[baseKey] > 1 {
			raw[i].Key = fmt.Sprintf("%s#%d", baseKey, counts[baseKey])
			raw[i].Label = fmt.Sprintf("%s#%d", raw[i].Label, counts[baseKey])
		}
	}
	return raw, unparsed
}

func proxyMapToSanitizedEntry(p map[string]any) sanitizedSubEntry {
	canonical, _ := json.Marshal(p)
	sum := sha256.Sum256(canonical)
	short := fmt.Sprintf("%x", sum[:6])
	typ, _ := p["type"].(string)
	typ = strings.ToLower(strings.TrimSpace(typ))
	if typ == "" {
		typ = "proxy"
	}
	name, _ := p["name"].(string)
	label := sanitizeDiffEntryName(name, short)
	variant := ""
	if sup, ok := p["supported"].(map[string]any); ok {
		if v, exists := sup["Stash"]; exists && v == false {
			variant = " [shadowrocket]"
		} else if v, exists := sup["ShadowRocket"]; exists && v == false {
			variant = " [stash]"
		}
	}
	return sanitizedSubEntry{
		Key:   typ + ":" + label + variant,
		Label: label + variant,
		Hash:  fmt.Sprintf("%x", sum),
	}
}

func sanitizeDiffEntryName(raw, fallbackHash string) string {
	clean := StripControlChars(strings.TrimSpace(raw))
	if clean == "" {
		return "entry#" + fallbackHash
	}
	// If a fragment or name itself contains credential-like patterns, redact cleanly.
	redacted := SanitizeMessage(clean)
	if redacted != clean || strings.Contains(redacted, "[REDACTED") {
		return "entry#" + fallbackHash
	}
	runes := []rune(clean)
	if len(runes) > 80 {
		clean = string(runes[:80]) + "..."
	}
	return clean
}

func diffSanitizedSubEntries(localEntries, remoteEntries []sanitizedSubEntry) sanitizedEntryDiff {
	localByKey := make(map[string]sanitizedSubEntry, len(localEntries))
	for _, e := range localEntries {
		localByKey[e.Key] = e
	}
	remoteByKey := make(map[string]sanitizedSubEntry, len(remoteEntries))
	for _, e := range remoteEntries {
		remoteByKey[e.Key] = e
	}

	var diff sanitizedEntryDiff
	for k, le := range localByKey {
		re, ok := remoteByKey[k]
		if !ok {
			diff.missing = append(diff.missing, le.Label)
			continue
		}
		if le.Hash == re.Hash {
			diff.unchanged++
		} else {
			diff.modified = append(diff.modified, le.Label)
		}
	}
	for k, re := range remoteByKey {
		if _, ok := localByKey[k]; !ok {
			diff.extra = append(diff.extra, re.Label)
		}
	}
	slices.Sort(diff.missing)
	slices.Sort(diff.extra)
	slices.Sort(diff.modified)
	return diff
}
