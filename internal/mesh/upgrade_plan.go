package mesh

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

// UpgradePlanInput supplies the read-only cluster snapshot used to build a
// wave-ordered rolling upgrade plan and per-node drain impact simulation.
type UpgradePlanInput struct {
	Now               time.Time                             `json:"now"`
	ClusterID         string                                `json:"cluster_id"`
	ControlPlaneID    string                                `json:"control_plane_id"`
	TargetVersion     string                                `json:"target_version"`
	TargetCoreVersion string                                `json:"target_core_version"`
	OnlyNode          string                                `json:"only_node,omitempty"`
	Spec              *ClusterSpec                          `json:"spec,omitempty"`
	State             ClusterState                          `json:"state"`
	Records           []ClusterNodeRecord                   `json:"records"`
	ControlPlanes     []ControlPlaneEndpoint                `json:"control_planes,omitempty"`
	RevokedIDs        []string                              `json:"revoked_ids,omitempty"`
	RevokedNodes      []RevokedNode                         `json:"revoked_nodes,omitempty"`
	StaticCleanup     []StaticCleanup                       `json:"static_cleanup,omitempty"`
	SubMeta           map[string]SubPushMeta                `json:"sub_meta,omitempty"`
	Baselines         map[string]SubscriptionBaseline       `json:"baselines,omitempty"`
	RouteHealth       map[SemanticRouteKey]RouteHealthState `json:"route_health,omitempty"`
}

// NodeDrainSimulation summarizes the projected impact of draining or undraining
// a single cluster node without mutating cluster state.
type NodeDrainSimulation struct {
	NodeID                  string   `json:"node_id"`
	NodeName                string   `json:"node_name"`
	Role                    string   `json:"role"`
	CurrentlyDrained        bool     `json:"currently_drained"`
	TargetDrain             bool     `json:"target_drain"`
	DependentEntries        []string `json:"dependent_entries,omitempty"`
	BlockedEntries          []string `json:"blocked_entries,omitempty"`
	ImpactedSubscriptions   []string `json:"impacted_subscriptions,omitempty"`
	WouldHoldSubscriptions  []string `json:"would_hold_subscriptions,omitempty"`
	WouldEmptySubscriptions []string `json:"would_empty_subscriptions,omitempty"`
	DrainRecommended        bool     `json:"drain_recommended"`
	DrainWarning            string   `json:"drain_warning,omitempty"`
}

// UpgradeStep describes one node in the wave-ordered rolling upgrade plan.
type UpgradeStep struct {
	Order                   int             `json:"order"`
	Wave                    string          `json:"wave"` // "control_plane" | "exit" | "relay" | "entry"
	NodeID                  string          `json:"node_id"`
	NodeName                string          `json:"node_name"`
	Host                    string          `json:"host,omitempty"`
	Region                  string          `json:"region,omitempty"`
	Role                    string          `json:"role"`
	IsControlPlane          bool            `json:"is_control_plane,omitempty"`
	LeaseState              LeaseState      `json:"lease_state"`
	Phase                   SyncPhase       `json:"phase"`
	Drained                 bool            `json:"drained,omitempty"`
	Software                SoftwareVersion `json:"software"`
	AgentSoftware           SoftwareVersion `json:"agent_software"`
	Action                  string          `json:"action"` // "upgrade" | "restart_agent" | "upgrade_core" | "current"
	NeedsCLIUpgrade         bool            `json:"needs_cli_upgrade"`
	NeedsAgentRestart       bool            `json:"needs_agent_restart"`
	NeedsCoreUpgrade        bool            `json:"needs_core_upgrade"`
	DependentEntries        []string        `json:"dependent_entries,omitempty"`
	BlockedEntries          []string        `json:"blocked_entries,omitempty"`
	ImpactedSubscriptions   []string        `json:"impacted_subscriptions,omitempty"`
	WouldHoldSubscriptions  []string        `json:"would_hold_subscriptions,omitempty"`
	WouldEmptySubscriptions []string        `json:"would_empty_subscriptions,omitempty"`
	DrainRecommended        bool            `json:"drain_recommended"`
	DrainWarning            string          `json:"drain_warning,omitempty"`
	Commands                []string        `json:"commands,omitempty"`
	Notes                   []string        `json:"notes,omitempty"`
}

// UpgradePlan is the complete node-by-node rolling upgrade plan.
type UpgradePlan struct {
	GeneratedAt       time.Time     `json:"generated_at"`
	ClusterID         string        `json:"cluster_id"`
	TargetVersion     string        `json:"target_version"`
	TargetCoreVersion string        `json:"target_core_version"`
	OnlyNode          string        `json:"only_node,omitempty"`
	TotalSteps        int           `json:"total_steps"`
	ActionableSteps   int           `json:"actionable_steps"`
	CoreUpgradeSteps  int           `json:"core_upgrade_steps"`
	Steps             []UpgradeStep `json:"steps"`
	Warnings          []string      `json:"warnings,omitempty"`
}

// UpgradeNodeVerification is the single-node post-upgrade readiness verdict.
type UpgradeNodeVerification struct {
	NodeID            string          `json:"node_id"`
	NodeName          string          `json:"node_name"`
	Role              string          `json:"role"`
	Ready             bool            `json:"ready"`
	LeaseState        LeaseState      `json:"lease_state"`
	Phase             SyncPhase       `json:"phase"`
	Drained           bool            `json:"drained,omitempty"`
	Software          SoftwareVersion `json:"software"`
	AgentSoftware     SoftwareVersion `json:"agent_software"`
	AgentMismatch     bool            `json:"agent_mismatch,omitempty"`
	TargetWarning     string          `json:"target_warning,omitempty"`
	TargetVersion     string          `json:"target_version,omitempty"`
	TargetCoreVersion string          `json:"target_core_version,omitempty"`
	AllowCoreSkew     bool            `json:"allow_core_skew,omitempty"`
	Issues            []string        `json:"issues,omitempty"`
	NextSteps         []string        `json:"next_steps,omitempty"`
}

// SimulateNodeDrain simulates draining (targetDrain=true) or undraining
// (targetDrain=false) a single node on cloned records using CompileWithRevoked,
// AggregateSubscription, and EvaluateSubscriptionGuard.
func SimulateNodeDrain(in UpgradePlanInput, nodeIDOrName string, targetDrain bool) NodeDrainSimulation {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	records := managedPlanRecords(in)
	idx := -1
	key := strings.TrimSpace(nodeIDOrName)
	for i, rec := range records {
		if rec.NodeID == key || strings.EqualFold(rec.NodeName, key) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return NodeDrainSimulation{TargetDrain: targetDrain}
	}
	return simulateNodeDrainByIndex(in, records, idx, targetDrain, now)
}

func simulateNodeDrainByIndex(in UpgradePlanInput, records []ClusterNodeRecord, idx int, targetDrain bool, now time.Time) NodeDrainSimulation {
	target := records[idx]
	sim := NodeDrainSimulation{
		NodeID:           SanitizeMessage(target.NodeID),
		NodeName:         SanitizeMessage(target.NodeName),
		Role:             SanitizeMessage(target.Role),
		CurrentlyDrained: target.MaintenanceDrain,
		TargetDrain:      targetDrain,
	}
	if target.Role == RoleNone {
		return sim
	}
	if in.Spec == nil || in.Spec.Kind == "" {
		return sim
	}

	clusterID := firstNonEmpty(SanitizeMessage(in.ClusterID), SanitizeMessage(in.State.ClusterID))
	cps := in.ControlPlanes
	if len(cps) == 0 {
		cps = in.State.ControlPlanes
	}
	gen := in.State.SpecGen
	if gen == 0 {
		gen = 1
	}

	beforeRecs := slices.Clone(records)
	afterRecs := slices.Clone(records)
	if targetDrain {
		beforeRecs[idx].MaintenanceDrain = false
		afterRecs[idx].MaintenanceDrain = true
	} else {
		beforeRecs[idx].MaintenanceDrain = true
		afterRecs[idx].MaintenanceDrain = false
	}

	beforeCompiled, err := CompileWithRevoked(*in.Spec, clusterID, beforeRecs, cps, gen, in.RevokedIDs)
	if err != nil {
		sim.DrainWarning = SanitizeMessage("无法编译排空基线拓扑：" + err.Error())
		return sim
	}
	afterCompiled, err := CompileWithRevoked(*in.Spec, clusterID, afterRecs, cps, gen, in.RevokedIDs)
	if err != nil {
		sim.DrainWarning = SanitizeMessage("无法编译模拟排空拓扑：" + err.Error())
		return sim
	}

	recByID := make(map[string]ClusterNodeRecord, len(records))
	for _, r := range records {
		recByID[r.NodeID] = r
	}

	// Reference compilation in which target is active (non-drained) tells us
	// which entries depend on target and which subscriptions include target.
	activeCompiled := beforeCompiled
	if !targetDrain {
		activeCompiled = afterCompiled
	}

	depIDs := make(map[string]bool)
	var depNames []string
	addDep := func(entryID string) {
		if entryID == "" || entryID == target.NodeID {
			return
		}
		if depIDs[entryID] {
			return
		}
		depIDs[entryID] = true
		if r, ok := recByID[entryID]; ok && r.NodeName != "" {
			depNames = append(depNames, r.NodeName)
		} else {
			depNames = append(depNames, entryID)
		}
	}
	for id, ns := range activeCompiled.NodeSpecs {
		if id == target.NodeID {
			continue
		}
		for _, up := range ns.Upstreams {
			if up.PeerID == target.NodeID {
				addDep(id)
				break
			}
		}
	}
	for _, subName := range activeCompiled.SubOrder {
		csub := activeCompiled.Subscriptions[subName]
		if !csub.Spec.IsEnabled() {
			continue
		}
		for _, dr := range csub.DesiredRoutes {
			if dr.Key.ExitKind == "mesh" && dr.Key.ExitKey == target.NodeID && dr.Key.EntryNodeID != target.NodeID {
				addDep(dr.Key.EntryNodeID)
			}
		}
	}
	sim.DependentEntries = sanitizeUniqueSorted(depNames)

	// Detect entries that become blocked after applying targetDrain:
	// !NoProxy && !AllowDirect && len(Upstreams) == 0 && len(StaticUpstreams) == 0.
	var blockedNames []string
	for id := range depIDs {
		otherRec := recByID[id]
		if otherRec.MaintenanceDrain {
			continue
		}
		ns, ok := afterCompiled.NodeSpecs[id]
		if !ok {
			continue
		}
		if !ns.NoProxy && !ns.AllowDirect && len(ns.Upstreams) == 0 && len(ns.StaticUpstreams) == 0 {
			blockedNames = append(blockedNames, firstNonEmpty(otherRec.NodeName, ns.NodeName, id))
		}
	}
	sim.BlockedEntries = sanitizeUniqueSorted(blockedNames)

	// Evaluate per-subscription impact, publishGuard hold, and empty-subscription risk.
	simNodes := make(map[string]ClusterNodeRecord, len(afterRecs))
	for _, r := range afterRecs {
		simNodes[r.NodeID] = r
	}
	simState := ClusterState{
		ClusterID:      clusterID,
		SpecGen:        gen,
		ControlPlanes:  cps,
		Nodes:          simNodes,
		DeletedNodeIDs: in.State.DeletedNodeIDs,
	}
	specDigest := SpecDigest(*in.Spec)

	var impactedSubs, wouldHold, wouldEmpty []string
	for _, subName := range afterCompiled.SubOrder {
		beforeSub := beforeCompiled.Subscriptions[subName]
		afterSub := afterCompiled.Subscriptions[subName]
		if !afterSub.Spec.IsEnabled() {
			continue
		}
		activeSub := activeCompiled.Subscriptions[subName]
		impacted := len(beforeSub.DesiredRoutes) != len(afterSub.DesiredRoutes)
		if !impacted {
			for _, dr := range activeSub.DesiredRoutes {
				if dr.Key.EntryNodeID == target.NodeID || (dr.Key.ExitKind == "mesh" && dr.Key.ExitKey == target.NodeID) {
					impacted = true
					break
				}
			}
		}
		if !impacted {
			continue
		}
		impactedSubs = append(impactedSubs, subName)

		beforeAgg, _ := AggregateSubscription(beforeSub, beforeRecs)
		afterAgg, aggErr := AggregateSubscription(afterSub, afterRecs)
		if aggErr != nil {
			continue
		}
		var basePtr *SubscriptionBaseline
		if b, ok := in.Baselines[subName]; ok && b.Revision > 0 {
			cp := b
			basePtr = &cp
		}
		eval := EvaluateSubscriptionGuard(SubGuardInput{
			Spec:          in.Spec,
			SpecDigest:    specDigest,
			State:         simState,
			RevokedIDs:    in.RevokedIDs,
			RevokedNodes:  in.RevokedNodes,
			StaticCleanup: in.StaticCleanup,
			Compiled:      afterCompiled,
			Sub:           afterSub,
			Agg:           afterAgg,
			Meta:          in.SubMeta[subName],
			Baseline:      basePtr,
			RouteHealth:   in.RouteHealth,
			Force:         false,
			Now:           now,
		})
		if eval.Decision == GuardDecisionHold {
			wouldHold = append(wouldHold, subName)
		}
		if eval.Decision == GuardDecisionEmptyGuard ||
			(len(afterAgg.Routes) == 0 && (len(beforeAgg.Routes) > 0 || len(afterSub.DesiredRoutes) == 0)) {
			wouldEmpty = append(wouldEmpty, subName)
		}
	}
	sim.ImpactedSubscriptions = sanitizeUniqueSorted(impactedSubs)
	sim.WouldHoldSubscriptions = sanitizeUniqueSorted(wouldHold)
	sim.WouldEmptySubscriptions = sanitizeUniqueSorted(wouldEmpty)

	if targetDrain {
		var warnParts []string
		if len(sim.BlockedEntries) > 0 {
			warnParts = append(warnParts, fmt.Sprintf("排空后入口 %s 将失去全部可用上游且禁直出（进入 blocked）", strings.Join(sim.BlockedEntries, ", ")))
		}
		if len(sim.WouldEmptySubscriptions) > 0 {
			warnParts = append(warnParts, fmt.Sprintf("排空后订阅 %s 将无可用线路（触发空订阅风险/emptyGuard）", strings.Join(sim.WouldEmptySubscriptions, ", ")))
		}
		if len(sim.WouldHoldSubscriptions) > 0 {
			warnParts = append(warnParts, fmt.Sprintf("排空后订阅 %s 将触发 publishGuard 暂缓推送（保留上次已确认订阅）", strings.Join(sim.WouldHoldSubscriptions, ", ")))
		}
		if len(sim.BlockedEntries) > 0 || len(sim.WouldEmptySubscriptions) > 0 {
			sim.DrainRecommended = false
			warnParts = append(warnParts, "建议先补充冗余节点或在低峰窗口直接升级")
		} else if len(sim.DependentEntries) > 0 || len(sim.ImpactedSubscriptions) > 0 {
			sim.DrainRecommended = true
		}
		sim.DrainWarning = SanitizeMessage(strings.Join(warnParts, "；"))
	} else {
		var warnParts []string
		if len(sim.WouldEmptySubscriptions) > 0 {
			warnParts = append(warnParts, fmt.Sprintf("解除排空后订阅 %s 仍无可用线路", strings.Join(sim.WouldEmptySubscriptions, ", ")))
		}
		if len(sim.WouldHoldSubscriptions) > 0 {
			warnParts = append(warnParts, fmt.Sprintf("解除排空后订阅 %s 仍低于 publishGuard 阈值", strings.Join(sim.WouldHoldSubscriptions, ", ")))
		}
		sim.DrainWarning = SanitizeMessage(strings.Join(warnParts, "；"))
	}

	return sim
}

// BuildUpgradePlan generates a strictly node-by-node rolling upgrade plan
// ordered by wave (control_plane -> exit -> relay -> entry) and ascending
// blast radius within each wave.
func BuildUpgradePlan(in UpgradePlanInput) UpgradePlan {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	records := managedPlanRecords(in)
	cpID, _ := resolveControlPlaneNode(in.ControlPlaneID, records)

	targetVersion := SanitizeMessage(strings.TrimSpace(in.TargetVersion))
	if targetVersion == "" {
		for _, rec := range records {
			if isControlPlaneRecord(rec, cpID) {
				if v := rec.Status.Software.Validated().Version; v != "" {
					targetVersion = v
				}
				break
			}
		}
	}
	targetCoreVersion := SanitizeMessage(strings.TrimSpace(in.TargetCoreVersion))
	clusterID := firstNonEmpty(SanitizeMessage(in.ClusterID), SanitizeMessage(in.State.ClusterID))
	onlyNode := SanitizeMessage(strings.TrimSpace(in.OnlyNode))

	type scoredStep struct {
		waveRank int
		step     UpgradeStep
	}

	scored := make([]scoredStep, 0, len(records))
	var planWarnings []string
	if in.Spec == nil || in.Spec.Kind == "" {
		planWarnings = append(planWarnings, "尚未应用 ClusterSpec，无法模拟排空对上游与订阅的影响")
	}

	for idx, rec := range records {
		isCP := isControlPlaneRecord(rec, cpID)
		wave, waveRank := upgradeWaveForRecord(rec, isCP)
		sim := simulateNodeDrainByIndex(in, records, idx, true, now)
		phase := EvaluateNodePhase(rec)

		sw := rec.Status.Software.Validated()
		agentSW := rec.Status.AgentSoftware.Validated()
		agentMismatch := rec.Status.AgentMismatch()

		var notes []string
		needsCLIUpgrade := false
		if targetVersion != "" {
			if sw.Version == "" {
				needsCLIUpgrade = true
				notes = append(notes, fmt.Sprintf("CLI 版本未知，需确认并升级至 %s", targetVersion))
			} else if c, ok := CompareVersion(sw.Version, targetVersion); ok {
				if c < 0 {
					needsCLIUpgrade = true
				} else if c > 0 {
					notes = append(notes, fmt.Sprintf("当前 CLI 版本 (%s) 高于目标版本 (%s)，请勿降级", sw.Version, targetVersion))
				}
			} else if sw.Version != targetVersion {
				needsCLIUpgrade = true
			}
		}

		needsAgentRestart := agentMismatch || needsCLIUpgrade
		if !needsAgentRestart && targetVersion != "" {
			if agentSW.Version == "" {
				needsAgentRestart = true
				notes = append(notes, "运行中 Agent 版本未知，需重启 xrayctl-mesh.service 确认上报")
			} else if c, ok := CompareVersion(agentSW.Version, targetVersion); ok {
				if c < 0 {
					needsAgentRestart = true
				}
			} else if agentSW.Version != targetVersion {
				needsAgentRestart = true
			}
		}

		needsCoreUpgrade := false
		if rec.Role != RoleNone && targetCoreVersion != "" {
			if sw.CoreVersion == "" {
				notes = append(notes, fmt.Sprintf("已部署核心版本未知，升级后请在本机执行 xrayctl plan 核对是否需 up --upgrade-core (%s)", targetCoreVersion))
			} else if c, ok := CompareVersion(sw.CoreVersion, targetCoreVersion); ok {
				if c < 0 {
					needsCoreUpgrade = true
					notes = append(notes, fmt.Sprintf("当前核心 (%s) 低于目标核心 (%s)，后台协调不会自动切换核心，须在本机显式执行 plan 与 up --upgrade-core", sw.CoreVersion, targetCoreVersion))
				} else if c > 0 {
					notes = append(notes, fmt.Sprintf("当前核心 (%s) 高于目标核心 (%s)，保持现有核心不降级", sw.CoreVersion, targetCoreVersion))
				}
			} else if sw.CoreVersion != targetCoreVersion {
				needsCoreUpgrade = true
				notes = append(notes, fmt.Sprintf("当前核心 (%s) 与目标核心 (%s) 不一致，须在本机显式执行 plan 与 up --upgrade-core", sw.CoreVersion, targetCoreVersion))
			}
		}

		if rec.MaintenanceDrain {
			notes = append(notes, "节点当前处于维护排空状态，升级核验通过后请执行 mesh node undrain 恢复流量")
		}
		if rec.LeaseState != LeaseReady {
			notes = append(notes, fmt.Sprintf("节点当前租约状态为 %s，请先排查连通性或心跳后再进入下一波次", rec.LeaseState))
		}
		if warn := rec.TargetWarning(); warn != "" {
			notes = append(notes, fmt.Sprintf("存在目标回执告警 (%s)", warn))
		}

		action := "current"
		switch {
		case needsCLIUpgrade:
			action = "upgrade"
		case needsAgentRestart:
			action = "restart_agent"
		case needsCoreUpgrade:
			action = "upgrade_core"
		}

		cmds := buildStepCommands(rec, isCP, action, needsCLIUpgrade, needsAgentRestart, needsCoreUpgrade, sim.DrainRecommended, targetVersion)

		step := UpgradeStep{
			Wave:                    wave,
			NodeID:                  SanitizeMessage(rec.NodeID),
			NodeName:                SanitizeMessage(rec.NodeName),
			Host:                    SanitizeMessage(rec.Status.Host),
			Region:                  SanitizeMessage(rec.Region),
			Role:                    SanitizeMessage(rec.Role),
			IsControlPlane:          isCP,
			LeaseState:              rec.LeaseState,
			Phase:                   phase,
			Drained:                 rec.MaintenanceDrain,
			Software:                sw,
			AgentSoftware:           agentSW,
			Action:                  action,
			NeedsCLIUpgrade:         needsCLIUpgrade,
			NeedsAgentRestart:       needsAgentRestart,
			NeedsCoreUpgrade:        needsCoreUpgrade,
			DependentEntries:        sim.DependentEntries,
			BlockedEntries:          sim.BlockedEntries,
			ImpactedSubscriptions:   sim.ImpactedSubscriptions,
			WouldHoldSubscriptions:  sim.WouldHoldSubscriptions,
			WouldEmptySubscriptions: sim.WouldEmptySubscriptions,
			DrainRecommended:        sim.DrainRecommended,
			DrainWarning:            sim.DrainWarning,
			Commands:                sanitizeStringSlice(cmds),
			Notes:                   sanitizeStringSlice(notes),
		}
		scored = append(scored, scoredStep{waveRank: waveRank, step: step})
	}

	slices.SortFunc(scored, func(a, b scoredStep) int {
		if c := cmp.Compare(a.waveRank, b.waveRank); c != 0 {
			return c
		}
		if c := cmp.Compare(len(a.step.DependentEntries), len(b.step.DependentEntries)); c != 0 {
			return c
		}
		if c := cmp.Compare(len(a.step.BlockedEntries), len(b.step.BlockedEntries)); c != 0 {
			return c
		}
		if c := cmp.Compare(len(a.step.ImpactedSubscriptions), len(b.step.ImpactedSubscriptions)); c != 0 {
			return c
		}
		if c := strings.Compare(a.step.NodeName, b.step.NodeName); c != 0 {
			return c
		}
		return strings.Compare(a.step.NodeID, b.step.NodeID)
	})

	steps := make([]UpgradeStep, 0, len(scored))
	for _, item := range scored {
		if onlyNode != "" && !strings.EqualFold(item.step.NodeName, onlyNode) && item.step.NodeID != onlyNode {
			continue
		}
		item.step.Order = len(steps) + 1
		steps = append(steps, item.step)
	}
	if onlyNode != "" && len(steps) == 0 {
		planWarnings = append(planWarnings, fmt.Sprintf("未在在管集群节点中找到匹配 %q 的节点", onlyNode))
	}

	actionable, coreSteps := 0, 0
	for _, st := range steps {
		if st.Action != "current" {
			actionable++
		}
		if st.NeedsCoreUpgrade {
			coreSteps++
		}
	}

	return UpgradePlan{
		GeneratedAt:       now,
		ClusterID:         clusterID,
		TargetVersion:     targetVersion,
		TargetCoreVersion: targetCoreVersion,
		OnlyNode:          onlyNode,
		TotalSteps:        len(steps),
		ActionableSteps:   actionable,
		CoreUpgradeSteps:  coreSteps,
		Steps:             steps,
		Warnings:          sanitizeStringSlice(planWarnings),
	}
}

func buildStepCommands(
	rec ClusterNodeRecord,
	isCP bool,
	action string,
	needsCLIUpgrade, needsAgentRestart, needsCoreUpgrade, drainRecommended bool,
	targetVersion string,
) []string {
	verifyCmd := fmt.Sprintf("[控制机] xrayctl mesh upgrade verify --node %s", rec.NodeName)
	if targetVersion != "" {
		verifyCmd += " --target-version " + targetVersion
	}
	verifyCmd += " --wait"

	if action == "current" {
		if rec.MaintenanceDrain {
			return []string{
				fmt.Sprintf("[控制机] xrayctl mesh node undrain %s --apply --wait", rec.NodeName),
				verifyCmd,
			}
		}
		return nil
	}

	var cmds []string
	if drainRecommended && !rec.MaintenanceDrain {
		cmds = append(cmds, fmt.Sprintf("[控制机] xrayctl mesh node drain %s --reason rolling-upgrade --apply --wait", rec.NodeName))
	}
	if needsCLIUpgrade {
		targetLabel := targetVersion
		if targetLabel == "" {
			targetLabel = "目标版本"
		}
		cmds = append(cmds, fmt.Sprintf("[节点 %s] 升级本机 xrayctl 二进制/RPM 至 %s", rec.NodeName, targetLabel))
		cmds = append(cmds, fmt.Sprintf("[节点 %s] xrayctl upstream sync --apply", rec.NodeName))
	}
	if needsAgentRestart {
		cmds = append(cmds, fmt.Sprintf("[节点 %s] systemctl restart xrayctl-mesh.service", rec.NodeName))
		if isCP {
			cmds = append(cmds, fmt.Sprintf("[节点 %s] systemctl is-active xrayctl-mesh-issuer.service xrayctl-mesh.service", rec.NodeName))
		}
	}
	if needsCoreUpgrade {
		cmds = append(cmds, fmt.Sprintf("[节点 %s] xrayctl plan", rec.NodeName))
		cmds = append(cmds, fmt.Sprintf("[节点 %s] xrayctl up --upgrade-core", rec.NodeName))
	}
	cmds = append(cmds, verifyCmd)
	if drainRecommended || rec.MaintenanceDrain {
		cmds = append(cmds, fmt.Sprintf("[控制机] xrayctl mesh node undrain %s --apply --wait", rec.NodeName))
	}
	return cmds
}

func managedPlanRecords(in UpgradePlanInput) []ClusterNodeRecord {
	revokedSet := make(map[string]bool, len(in.RevokedIDs))
	for _, id := range in.RevokedIDs {
		if id != "" {
			revokedSet[id] = true
		}
	}
	source := in.Records
	if len(source) == 0 && len(in.State.Nodes) > 0 {
		source = make([]ClusterNodeRecord, 0, len(in.State.Nodes))
		for _, rec := range in.State.Nodes {
			source = append(source, rec)
		}
	}
	out := make([]ClusterNodeRecord, 0, len(source))
	for _, rec := range source {
		if _, deleted := in.State.DeletedNodeIDs[rec.NodeID]; deleted {
			continue
		}
		if revokedSet[rec.NodeID] || rec.LeaseState == LeaseRemoved || rec.LeaseState == LeaseDraining {
			continue
		}
		out = append(out, rec)
	}
	slices.SortFunc(out, func(a, b ClusterNodeRecord) int {
		if a.NodeName == b.NodeName {
			return strings.Compare(a.NodeID, b.NodeID)
		}
		return strings.Compare(a.NodeName, b.NodeName)
	})
	return out
}

func isControlPlaneRecord(rec ClusterNodeRecord, cpID string) bool {
	return rec.IsControlPlane || (cpID != "" && rec.NodeID == cpID)
}

func upgradeWaveForRecord(rec ClusterNodeRecord, isCP bool) (string, int) {
	if isCP {
		return "control_plane", 0
	}
	switch rec.Role {
	case RoleExit:
		return "exit", 1
	case RoleRelay:
		return "relay", 2
	case RoleEntry:
		return "entry", 3
	default:
		return "entry", 4
	}
}

// VerifyUpgradeNode evaluates whether a single node is ready to advance to the
// next rolling upgrade step (or exit maintenance drain).
func VerifyUpgradeNode(rec ClusterNodeRecord, phase SyncPhase, targetVersion, targetCoreVersion string, allowCoreSkew bool) UpgradeNodeVerification {
	sw := rec.Status.Software.Validated()
	agentSW := rec.Status.AgentSoftware.Validated()
	agentMismatch := rec.Status.AgentMismatch()
	targetWarn := rec.TargetWarning()
	targetVersion = strings.TrimSpace(targetVersion)
	targetCoreVersion = strings.TrimSpace(targetCoreVersion)

	if phase == "" {
		phase = EvaluateNodePhase(rec)
	}

	v := UpgradeNodeVerification{
		NodeID:            SanitizeMessage(rec.NodeID),
		NodeName:          SanitizeMessage(rec.NodeName),
		Role:              SanitizeMessage(rec.Role),
		LeaseState:        rec.LeaseState,
		Phase:             phase,
		Drained:           rec.MaintenanceDrain,
		Software:          sw,
		AgentSoftware:     agentSW,
		AgentMismatch:     agentMismatch,
		TargetWarning:     SanitizeMessage(targetWarn),
		TargetVersion:     SanitizeMessage(targetVersion),
		TargetCoreVersion: SanitizeMessage(targetCoreVersion),
		AllowCoreSkew:     allowCoreSkew,
	}

	var issues []string
	var nextSteps []string
	addStep := func(s string) {
		s = SanitizeMessage(s)
		if s != "" && !slices.Contains(nextSteps, s) {
			nextSteps = append(nextSteps, s)
		}
	}

	if rec.LeaseState != LeaseReady {
		issues = append(issues, fmt.Sprintf("节点租约状态为 %s（要求 Ready）", rec.LeaseState))
		addStep(fmt.Sprintf("在节点 %s 检查 xrayctl-mesh.service 状态与控制面连通性", rec.NodeName))
	}

	if agentMismatch {
		issues = append(issues, "运行中 Agent 与已安装 CLI 不一致，请重启 xrayctl-mesh.service")
		addStep(fmt.Sprintf("在节点 %s 执行 systemctl restart xrayctl-mesh.service", rec.NodeName))
	}

	if targetVersion != "" {
		if sw.Version == "" {
			issues = append(issues, fmt.Sprintf("节点 CLI 版本未知（期望 %s）", targetVersion))
			addStep(fmt.Sprintf("在节点 %s 升级 xrayctl 至 %s 并执行 xrayctl upstream sync --apply", rec.NodeName, targetVersion))
		} else if sw.Version != targetVersion {
			issues = append(issues, fmt.Sprintf("节点 CLI 版本为 %s（期望 %s）", sw.Version, targetVersion))
			addStep(fmt.Sprintf("在节点 %s 升级 xrayctl 至 %s 并执行 xrayctl upstream sync --apply", rec.NodeName, targetVersion))
		}
		if agentSW.Version == "" {
			issues = append(issues, fmt.Sprintf("节点运行中 Agent 版本未知（期望 %s）", targetVersion))
			addStep(fmt.Sprintf("在节点 %s 执行 systemctl restart xrayctl-mesh.service 并等待心跳上报", rec.NodeName))
		} else if agentSW.Version != targetVersion {
			issues = append(issues, fmt.Sprintf("节点运行中 Agent 版本为 %s（期望 %s）", agentSW.Version, targetVersion))
			addStep(fmt.Sprintf("在节点 %s 执行 systemctl restart xrayctl-mesh.service", rec.NodeName))
		}
	}

	if !allowCoreSkew && targetCoreVersion != "" && (rec.Role != RoleNone || sw.CoreVersion != "") {
		if sw.CoreVersion == "" {
			issues = append(issues, fmt.Sprintf("节点已部署 Xray 核心版本未知（期望 %s；如暂不升级核心可附加 --allow-core-skew）", targetCoreVersion))
			addStep(fmt.Sprintf("在节点 %s 执行 xrayctl plan 核对后运行 xrayctl up --upgrade-core（或核验时加 --allow-core-skew）", rec.NodeName))
		} else if sw.CoreVersion != targetCoreVersion {
			issues = append(issues, fmt.Sprintf("节点核心版本为 %s（期望 %s；如暂不升级核心可附加 --allow-core-skew）", sw.CoreVersion, targetCoreVersion))
			addStep(fmt.Sprintf("在节点 %s 执行 xrayctl plan 核对后运行 xrayctl up --upgrade-core（或核验时加 --allow-core-skew）", rec.NodeName))
		}
	}

	if phase != PhaseConverged {
		msg := fmt.Sprintf("节点收敛状态为 %s（要求 Converged）", phase)
		if rec.Status.SyncError != "" {
			msg += ": " + SanitizeMessage(rec.Status.SyncError)
		}
		issues = append(issues, msg)
		addStep(fmt.Sprintf("执行 xrayctl mesh node describe %s 排查未收敛原因，必要时在节点执行 xrayctl upstream sync --apply", rec.NodeName))
	}

	if targetWarn != "" {
		issues = append(issues, fmt.Sprintf("存在目标回执告警 (%s)", targetWarn))
		addStep(fmt.Sprintf("在节点 %s 执行 xrayctl mesh events 检查 NodeSpec 摘要或 Agent 兼容性", rec.NodeName))
	}

	if rec.MaintenanceDrain {
		addStep(fmt.Sprintf("节点 %s 当前处于维护排空状态，确认就绪后执行 xrayctl mesh node undrain %s --apply --wait 恢复流量", rec.NodeName, rec.NodeName))
	}

	v.Issues = sanitizeStringSlice(issues)
	v.NextSteps = nextSteps
	v.Ready = len(v.Issues) == 0
	return v
}
