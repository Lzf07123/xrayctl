package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"xrayctl/internal/core"
	"xrayctl/internal/mesh"
)

func (rt meshRuntime) buildUpgradePlanInput(
	dir string,
	trust mesh.RootTrust,
	view clusterView,
	targetVersion, nodeFilter string,
) (mesh.UpgradePlanInput, error) {
	now := view.at
	if now.IsZero() {
		now = time.Now().UTC()
	}

	spec, err := currentDeclaration(dir)
	if err != nil {
		return mesh.UpgradePlanInput{}, err
	}
	var specPtr *mesh.ClusterSpec
	if spec.Kind != "" {
		specPtr = &spec
	}

	revoked, err := mesh.RevokedIDs(dir)
	if err != nil {
		return mesh.UpgradePlanInput{}, err
	}
	var revokedNodes []mesh.RevokedNode
	if rs, rErr := mesh.LoadRevokedStore(filepath.Join(dir, "revoked.json")); rErr == nil {
		revokedNodes = rs.Revoked
	}

	baselines, _ := loadApplicableBaselines(dir, trust.ClusterID, spec)
	routeHealth := buildRouteHealthMap(view.RouteReport)

	stateNodes := make(map[string]mesh.ClusterNodeRecord, len(view.allRecords))
	var controlPlanes []mesh.ControlPlaneEndpoint
	for _, rec := range view.allRecords {
		stateNodes[rec.NodeID] = rec
		if rec.NodeID == trust.NodeID && len(rec.DesiredSpec.ControlPlanes) > 0 {
			controlPlanes = slices.Clone(rec.DesiredSpec.ControlPlanes)
		}
	}
	if len(controlPlanes) == 0 {
		if id, idErr := mesh.LoadAgentIdentity(dir); idErr == nil && len(id.ControlPlanes) > 0 {
			controlPlanes = slices.Clone(id.ControlPlanes)
		}
	}

	st := mesh.ClusterState{
		ClusterID:     trust.ClusterID,
		SpecGen:       view.compiled.DesiredGen,
		ControlPlanes: controlPlanes,
		Nodes:         stateNodes,
	}

	return mesh.UpgradePlanInput{
		Now:               now,
		ClusterID:         trust.ClusterID,
		ControlPlaneID:    trust.NodeID,
		TargetVersion:     targetVersion,
		TargetCoreVersion: core.Version,
		OnlyNode:          strings.TrimSpace(nodeFilter),
		Spec:              specPtr,
		State:             st,
		Records:           view.allRecords,
		ControlPlanes:     controlPlanes,
		RevokedIDs:        revoked,
		RevokedNodes:      revokedNodes,
		StaticCleanup:     view.StaticCleanup,
		SubMeta:           view.subMeta,
		Baselines:         baselines,
		RouteHealth:       routeHealth,
	}, nil
}

func parseUpgradeWaitTimeout(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 2 * time.Minute, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("无效的等待超时时长 %q", mesh.SanitizeMessage(raw))
	}
	return d, nil
}

func validateTargetCLIVersion(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return cliVersion, nil
	}
	if _, _, _, ok := mesh.ParseSemver(v); !ok || !strings.HasPrefix(v, "v") {
		return "", fmt.Errorf("目标版本 %q 格式无效，须匹配 vX.Y 或 vX.Y.Z", mesh.SanitizeMessage(v))
	}
	return v, nil
}

func findClusterRecord(records []mesh.ClusterNodeRecord, nodeName string) (mesh.ClusterNodeRecord, bool) {
	key := strings.TrimSpace(nodeName)
	for _, rec := range records {
		if strings.EqualFold(rec.NodeName, key) || rec.NodeID == key {
			return rec, true
		}
	}
	return mesh.ClusterNodeRecord{}, false
}

// runNodeDrain previews or applies reversible maintenance drain/undrain on a node.
func (rt meshRuntime) runNodeDrain(nodeName, reason string, drain, apply, wait bool, timeout string, jsonOutput bool) error {
	id, _, err := rt.requireControlPlane()
	if err != nil {
		return err
	}
	actionName := "undrain"
	if drain {
		actionName = "drain"
	}
	nodeName = strings.TrimSpace(nodeName)
	if nodeName == "" {
		if drain {
			return errors.New("请指定要排空的节点编号，如 xrayctl mesh node drain TW01 --apply")
		}
		return errors.New("请指定要解除排空的节点编号，如 xrayctl mesh node undrain TW01 --apply")
	}

	var waitTimeout time.Duration
	if wait {
		waitTimeout, err = parseUpgradeWaitTimeout(timeout)
		if err != nil {
			return err
		}
	}

	dir := rt.meshDir()
	trust, err := controlTrust(dir)
	if err != nil {
		return err
	}
	view, err := rt.observeCluster()
	if err != nil {
		return err
	}
	target, ok := findClusterRecord(view.allRecords, nodeName)
	if !ok {
		return fmt.Errorf("未找到集群节点 %q", mesh.SanitizeMessage(nodeName))
	}
	if target.Role == mesh.RoleNone {
		return errors.New("纯控制机（role=none）无数据面线路需要排空")
	}

	planIn, err := rt.buildUpgradePlanInput(dir, trust, view, cliVersion, "")
	if err != nil {
		return err
	}
	sim := mesh.SimulateNodeDrain(planIn, target.NodeID, drain)
	cleanReason := mesh.SanitizeMessage(reason)

	out := rt.stdout
	if out == nil {
		out = os.Stdout
	}

	if !apply {
		if jsonOutput {
			_, err = out.Write(asJSON(object{
				"applied":                   false,
				"action":                    actionName,
				"node_id":                   target.NodeID,
				"node_name":                 target.NodeName,
				"host":                      target.Status.Host,
				"region":                    target.Region,
				"role":                      target.Role,
				"lease_state":               target.LeaseState,
				"currently_drained":         target.MaintenanceDrain,
				"target_drain":              drain,
				"no_op":                     target.MaintenanceDrain == drain,
				"reason":                    cleanReason,
				"dependent_entries":         sim.DependentEntries,
				"blocked_entries":           sim.BlockedEntries,
				"impacted_subscriptions":    sim.ImpactedSubscriptions,
				"would_hold_subscriptions":  sim.WouldHoldSubscriptions,
				"would_empty_subscriptions": sim.WouldEmptySubscriptions,
				"drain_recommended":         sim.DrainRecommended,
				"drain_warning":             sim.DrainWarning,
			}))
			return err
		}
		return writeNodeDrainPreviewText(out, target, sim, drain, cleanReason)
	}

	ctrlPort := 0
	if len(id.ControlPlanes) > 0 {
		ctrlPort = id.ControlPlanes[0].ControlPort
	}

	var updatedRec mesh.ClusterNodeRecord
	var localCommitted bool
	var noOp bool
	var targetGen uint64
	var syncRes meshSyncResult

	svcOK, permsOK, fnErr, postErr := rt.runWithControlPlaneDaemonPaused(ctrlPort, func() error {
		freshSrv, err := mesh.NewControlPlaneServer(dir, nil)
		if err != nil {
			return err
		}
		beforeSt := freshSrv.StateSnapshot()
		if beforeRec, exists := beforeSt.Nodes[target.NodeID]; exists && beforeRec.MaintenanceDrain == drain {
			noOp = true
		}
		rec, err := freshSrv.SetNodeMaintenanceDrain(target.NodeName, drain, cleanReason)
		if err != nil {
			return err
		}
		updatedRec = rec
		localCommitted = true

		st := freshSrv.StateSnapshot()
		targetGen = st.SpecGen
		if selfRec, ok := st.Nodes[id.NodeID]; ok && selfRec.DesiredSpec.NodeID != "" {
			if err := mesh.SaveAgentSpec(dir, selfRec.DesiredSpec); err != nil {
				return fmt.Errorf("维护排空状态已提交，但写入控制机 NodeSpec 失败：%w", err)
			}
		}
		if err := fixMeshOwnership(dir); err != nil {
			return fmt.Errorf("维护排空状态已提交，但校验集群目录权限失败：%w", err)
		}
		res, syncErr := rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
		syncRes = res
		if syncErr != nil {
			return fmt.Errorf("维护排空状态已本地提交，但控制机本机协调失败：%w", syncErr)
		}
		return nil
	})
	if updatedRec.NodeName == "" {
		updatedRec = target
	}
	if _, hasPermErr := syncRes.SubStoreErrors["_permissions"]; hasPermErr {
		permsOK = false
	}

	criticalErr := errors.Join(fnErr, postErr)
	var rollout mesh.RolloutSummary
	var rolloutErr error
	var waitErr error
	if wait && criticalErr == nil && localCommitted {
		rollout, waitErr = rt.waitForRollout(targetGen, waitTimeout)
		rolloutErr = waitErr
	} else {
		rollout, rolloutErr = rt.loadRolloutSummary()
	}

	finalErr := errors.Join(criticalErr, waitErr)
	subSynced := rolloutErr == nil && rolloutSubscriptionsSynced(rollout) && len(syncRes.SubStoreErrors) == 0
	partialFail := finalErr != nil || !svcOK || !permsOK || rolloutErr != nil || len(syncRes.SubStoreErrors) > 0

	if jsonOutput {
		payload := object{
			"applied":                   localCommitted,
			"action":                    actionName,
			"no_op":                     noOp,
			"node_id":                   updatedRec.NodeID,
			"node_name":                 updatedRec.NodeName,
			"host":                      updatedRec.Status.Host,
			"region":                    updatedRec.Region,
			"role":                      updatedRec.Role,
			"drained":                   updatedRec.MaintenanceDrain,
			"reason":                    updatedRec.MaintenanceDrainReason,
			"local_committed":           localCommitted,
			"service_healthy":           svcOK,
			"permissions_verified":      permsOK,
			"cluster_converged":         rolloutErr == nil && rollout.Converged,
			"subscription_synced":       subSynced,
			"partial_failure":           partialFail,
			"dependent_entries":         sim.DependentEntries,
			"blocked_entries":           sim.BlockedEntries,
			"impacted_subscriptions":    sim.ImpactedSubscriptions,
			"would_hold_subscriptions":  sim.WouldHoldSubscriptions,
			"would_empty_subscriptions": sim.WouldEmptySubscriptions,
			"drain_recommended":         sim.DrainRecommended,
			"drain_warning":             sim.DrainWarning,
			"rollout":                   rollout,
		}
		if len(syncRes.SubStoreErrors) > 0 {
			payload["substore_errors"] = syncRes.SubStoreErrors
		}
		if finalErr != nil {
			payload["error"] = mesh.SanitizeMessage(finalErr.Error())
		}
		_, wErr := out.Write(asJSON(payload))
		return errors.Join(finalErr, wErr)
	}
	if finalErr != nil {
		return finalErr
	}

	if drain {
		if noOp {
			_, _ = fmt.Fprintf(out, "节点 %s (%s) 已处于维护排空状态，无需重复变更。\n", updatedRec.NodeName, formatHostOrDash(updatedRec.Status.Host))
		} else {
			_, _ = fmt.Fprintf(out, "已将节点 %s (%s) 置为可逆维护排空状态（保留身份与证书），并触发全网路由与订阅刷新。\n", updatedRec.NodeName, formatHostOrDash(updatedRec.Status.Host))
		}
	} else {
		if noOp {
			_, _ = fmt.Fprintf(out, "节点 %s (%s) 未处于维护排空状态，无需解除。\n", updatedRec.NodeName, formatHostOrDash(updatedRec.Status.Host))
		} else {
			_, _ = fmt.Fprintf(out, "已解除节点 %s (%s) 的维护排空状态，并恢复上游编排与订阅发布。\n", updatedRec.NodeName, formatHostOrDash(updatedRec.Status.Host))
		}
	}
	if sim.DrainWarning != "" {
		_, _ = fmt.Fprintf(out, "提示 · %s\n", sim.DrainWarning)
	}
	if len(syncRes.SubStoreErrors) > 0 {
		_, _ = fmt.Fprintf(out, "告警 · 排空状态已本地提交，但外部 Sub-Store 订阅同步存在部分失败（请检查 mesh sub status）\n")
	}
	return writeRolloutText(out, rollout)
}

func writeNodeDrainPreviewText(out io.Writer, target mesh.ClusterNodeRecord, sim mesh.NodeDrainSimulation, drain bool, reason string) error {
	var b strings.Builder
	verb := "解除维护排空"
	if drain {
		verb = "进入可逆维护排空"
	}
	fmt.Fprintf(&b, "预览 · 节点 %s (公网 IP %s · 地区 %s · 角色 %s · 租约 %s · 当前 drained=%t) 将%s\n",
		target.NodeName, formatHostOrDash(target.Status.Host), target.Region, target.Role, target.LeaseState, target.MaintenanceDrain, verb)
	if drain && reason != "" {
		fmt.Fprintf(&b, "  排空原因: %s\n", reason)
	}
	if target.MaintenanceDrain == drain {
		fmt.Fprintln(&b, "  状态说明: 节点已处于目标状态（幂等无变更）")
	}
	if len(sim.DependentEntries) > 0 {
		fmt.Fprintf(&b, "  依赖入口: %s\n", strings.Join(sim.DependentEntries, ", "))
	}
	if len(sim.BlockedEntries) > 0 {
		fmt.Fprintf(&b, "  受阻入口 (blocked): %s\n", strings.Join(sim.BlockedEntries, ", "))
	}
	if len(sim.ImpactedSubscriptions) > 0 {
		fmt.Fprintf(&b, "  受影响订阅: %s\n", strings.Join(sim.ImpactedSubscriptions, ", "))
	}
	if len(sim.WouldHoldSubscriptions) > 0 {
		fmt.Fprintf(&b, "  将触发 publishGuard 暂缓: %s\n", strings.Join(sim.WouldHoldSubscriptions, ", "))
	}
	if len(sim.WouldEmptySubscriptions) > 0 {
		fmt.Fprintf(&b, "  将变为空订阅: %s\n", strings.Join(sim.WouldEmptySubscriptions, ", "))
	}
	if drain {
		fmt.Fprintf(&b, "  建议先排空: %t\n", sim.DrainRecommended)
	}
	if sim.DrainWarning != "" {
		fmt.Fprintf(&b, "  风险提示: %s\n", sim.DrainWarning)
	}
	fmt.Fprintln(&b, "添加 --apply 提交变更（可配合 --wait 等待全网收敛）。")
	_, err := io.WriteString(out, b.String())
	return err
}

// runUpgradePlan computes and prints the wave-ordered rolling upgrade plan.
func (rt meshRuntime) runUpgradePlan(targetVersion, nodeFilter string, jsonOutput bool) error {
	resolvedTarget, err := validateTargetCLIVersion(targetVersion)
	if err != nil {
		return err
	}
	dir := rt.meshDir()
	trust, err := controlTrust(dir)
	if err != nil {
		return err
	}
	view, err := rt.observeCluster()
	if err != nil {
		return err
	}
	nodeFilter = strings.TrimSpace(nodeFilter)
	if nodeFilter != "" {
		if _, ok := findClusterRecord(view.allRecords, nodeFilter); !ok {
			return fmt.Errorf("未找到集群节点 %q", mesh.SanitizeMessage(nodeFilter))
		}
	}

	planIn, err := rt.buildUpgradePlanInput(dir, trust, view, resolvedTarget, nodeFilter)
	if err != nil {
		return err
	}
	plan := mesh.BuildUpgradePlan(planIn)

	out := rt.stdout
	if out == nil {
		out = os.Stdout
	}
	if jsonOutput {
		_, err = out.Write(asJSON(plan))
		return err
	}
	return writeUpgradePlanText(out, plan)
}

func writeUpgradePlanText(out io.Writer, plan mesh.UpgradePlan) error {
	var b strings.Builder
	fmt.Fprintf(&b, "集群滚动升级计划 · ClusterID %s · 目标 CLI %s · 目标核心 %s · 共 %d 步（待执行 %d 步 · 需显式核心升级 %d 步）\n",
		plan.ClusterID, knownVersion(plan.TargetVersion), knownVersion(plan.TargetCoreVersion),
		plan.TotalSteps, plan.ActionableSteps, plan.CoreUpgradeSteps)
	for _, w := range plan.Warnings {
		fmt.Fprintf(&b, "告警 · %s\n", w)
	}
	actionLabels := map[string]string{
		"upgrade":       "升级 CLI 并重启 Agent",
		"restart_agent": "重启 Agent",
		"upgrade_core":  "显式升级 Xray 核心",
		"current":       "已对齐目标版本",
	}
	for _, st := range plan.Steps {
		label := actionLabels[st.Action]
		if label == "" {
			label = st.Action
		}
		extra := ""
		if st.Drained {
			extra = " [drained]"
		}
		fmt.Fprintf(&b, "\n[%d] 波次=%s · %s (%s · 角色=%s · 租约=%s · 收敛=%s)%s\n",
			st.Order, st.Wave, st.NodeName, formatHostOrDash(st.Host), st.Role, st.LeaseState, st.Phase, extra)
		fmt.Fprintf(&b, "    版本: cli=%s agent=%s core=%s · 动作: %s\n",
			knownVersion(st.Software.Version), knownVersion(st.AgentSoftware.Version), knownVersion(st.Software.CoreVersion), label)
		if len(st.DependentEntries) > 0 {
			fmt.Fprintf(&b, "    依赖入口: %s\n", strings.Join(st.DependentEntries, ", "))
		}
		if len(st.BlockedEntries) > 0 {
			fmt.Fprintf(&b, "    排空受阻入口: %s\n", strings.Join(st.BlockedEntries, ", "))
		}
		if len(st.ImpactedSubscriptions) > 0 {
			fmt.Fprintf(&b, "    受影响订阅: %s\n", strings.Join(st.ImpactedSubscriptions, ", "))
		}
		if len(st.WouldHoldSubscriptions) > 0 {
			fmt.Fprintf(&b, "    触发 publishGuard 暂缓: %s\n", strings.Join(st.WouldHoldSubscriptions, ", "))
		}
		if len(st.WouldEmptySubscriptions) > 0 {
			fmt.Fprintf(&b, "    触发空订阅风险: %s\n", strings.Join(st.WouldEmptySubscriptions, ", "))
		}
		if st.Role != mesh.RoleNone {
			fmt.Fprintf(&b, "    建议先排空: %t\n", st.DrainRecommended)
		}
		if st.DrainWarning != "" {
			fmt.Fprintf(&b, "    排空提示: %s\n", st.DrainWarning)
		}
		for _, n := range st.Notes {
			fmt.Fprintf(&b, "    说明: %s\n", n)
		}
		if len(st.Commands) > 0 {
			fmt.Fprintln(&b, "    建议步骤:")
			for _, cmd := range st.Commands {
				fmt.Fprintf(&b, "      - %s\n", cmd)
			}
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}

type upgradeVerifyReport struct {
	OK                bool                           `json:"ok"`
	CheckedAt         time.Time                      `json:"checked_at"`
	ClusterID         string                         `json:"cluster_id"`
	TargetVersion     string                         `json:"target_version"`
	TargetCoreVersion string                         `json:"target_core_version"`
	AllowCoreSkew     bool                           `json:"allow_core_skew,omitempty"`
	NodeFilter        string                         `json:"node_filter,omitempty"`
	TotalNodes        int                            `json:"total_nodes"`
	ReadyNodes        int                            `json:"ready_nodes"`
	DrainedNodes      int                            `json:"drained_nodes,omitempty"`
	Nodes             []mesh.UpgradeNodeVerification `json:"nodes"`
}

// runUpgradeVerify verifies one node (or all nodes) against target versions
// and convergence criteria, optionally polling every 500ms until ready or timeout.
func (rt meshRuntime) runUpgradeVerify(nodeFilter, targetVersion string, allowCoreSkew, wait bool, timeout string, jsonOutput bool) error {
	resolvedTarget, err := validateTargetCLIVersion(targetVersion)
	if err != nil {
		return err
	}
	var waitTimeout time.Duration
	if wait {
		waitTimeout, err = parseUpgradeWaitTimeout(timeout)
		if err != nil {
			return err
		}
	}
	nodeFilter = strings.TrimSpace(nodeFilter)

	evaluateOnce := func() (upgradeVerifyReport, error) {
		view, err := rt.observeCluster()
		if err != nil {
			return upgradeVerifyReport{}, err
		}
		phaseByID := make(map[string]mesh.SyncPhase, len(view.Nodes))
		for _, row := range view.Nodes {
			phaseByID[row.NodeID] = row.Phase
		}
		recs := slices.Clone(view.allRecords)
		slices.SortFunc(recs, func(a, b mesh.ClusterNodeRecord) int {
			if a.NodeName == b.NodeName {
				return strings.Compare(a.NodeID, b.NodeID)
			}
			return strings.Compare(a.NodeName, b.NodeName)
		})

		rep := upgradeVerifyReport{
			CheckedAt:         time.Now().UTC(),
			ClusterID:         view.ClusterID,
			TargetVersion:     resolvedTarget,
			TargetCoreVersion: core.Version,
			AllowCoreSkew:     allowCoreSkew,
			NodeFilter:        mesh.SanitizeMessage(nodeFilter),
			Nodes:             make([]mesh.UpgradeNodeVerification, 0, len(recs)),
		}
		for _, rec := range recs {
			if nodeFilter != "" && !strings.EqualFold(rec.NodeName, nodeFilter) && rec.NodeID != nodeFilter {
				continue
			}
			phase := phaseByID[rec.NodeID]
			if phase == "" {
				phase = mesh.EvaluateNodePhase(rec)
			}
			ver := mesh.VerifyUpgradeNode(rec, phase, resolvedTarget, core.Version, allowCoreSkew)
			rep.Nodes = append(rep.Nodes, ver)
			rep.TotalNodes++
			if ver.Ready {
				rep.ReadyNodes++
			}
			if ver.Drained {
				rep.DrainedNodes++
			}
		}
		if nodeFilter != "" && rep.TotalNodes == 0 {
			return upgradeVerifyReport{}, fmt.Errorf("未找到集群节点 %q", mesh.SanitizeMessage(nodeFilter))
		}
		rep.OK = rep.TotalNodes > 0 && rep.ReadyNodes == rep.TotalNodes
		return rep, nil
	}

	var report upgradeVerifyReport
	deadline := time.Now().Add(waitTimeout)
	for {
		var evalErr error
		report, evalErr = evaluateOnce()
		if evalErr != nil {
			if !wait || strings.Contains(evalErr.Error(), "未找到集群节点") || time.Now().After(deadline) {
				return evalErr
			}
			time.Sleep(500 * time.Millisecond)
			continue
		}
		if report.OK || !wait || time.Now().After(deadline) {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}

	out := rt.stdout
	if out == nil {
		out = os.Stdout
	}
	var writeErr error
	if jsonOutput {
		_, writeErr = out.Write(asJSON(report))
	} else {
		writeErr = writeUpgradeVerifyText(out, report)
	}
	if !report.OK {
		return errors.Join(writeErr, fmt.Errorf("升级核验未通过：%d/%d 个节点就绪", report.ReadyNodes, report.TotalNodes))
	}
	return writeErr
}

func writeUpgradeVerifyText(out io.Writer, rep upgradeVerifyReport) error {
	var b strings.Builder
	verdict := "通过"
	if !rep.OK {
		verdict = "未通过"
	}
	fmt.Fprintf(&b, "集群升级核验 · ClusterID %s · 目标 CLI %s · 目标核心 %s · allow_core_skew=%t · 状态 %s (%d/%d 就绪)\n",
		rep.ClusterID, knownVersion(rep.TargetVersion), knownVersion(rep.TargetCoreVersion),
		rep.AllowCoreSkew, verdict, rep.ReadyNodes, rep.TotalNodes)
	for _, n := range rep.Nodes {
		tag := "就绪"
		if !n.Ready {
			tag = "未就绪"
		}
		drainTag := ""
		if n.Drained {
			drainTag = " [drained]"
		}
		fmt.Fprintf(&b, "  [%s] %-6s %-5s %-8s %-9s cli=%-9s agent=%-9s core=%-9s%s\n",
			tag, n.NodeName, n.Role, n.LeaseState, n.Phase,
			knownVersion(n.Software.Version), knownVersion(n.AgentSoftware.Version), knownVersion(n.Software.CoreVersion), drainTag)
		for _, issue := range n.Issues {
			fmt.Fprintf(&b, "         [未就绪] %s\n", issue)
		}
		for _, step := range n.NextSteps {
			fmt.Fprintf(&b, "         [下一步] %s\n", step)
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}
