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

	"xrayctl/internal/mesh"
)

type clusterAlert struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Target   string `json:"target"`
	Message  string `json:"message"`
}

const agentUpgradeHint = "请核对控制机和成员的 CLI 版本，升级后逐台重启 xrayctl-mesh.service"

func agentWarning(code string) string {
	switch code {
	case "agent_version_mismatch":
		return "运行中的 Agent 与已安装的 CLI 不一致，" + agentUpgradeHint
	case "spec_digest_mismatch":
		return "Agent 连续报告 NodeSpec 摘要校验失败，可能存在升级兼容性问题，" + agentUpgradeHint
	case "spec_not_acknowledged":
		return "多次心跳仍未确认新目标，请在成员机用 mesh events 检查 NodeSpec 摘要错误，核对 Agent 升级兼容性"
	}
	return ""
}

type clusterView struct {
	mesh.RolloutSummary
	RouteReport       mesh.ClusterRouteReport
	allRecords        []mesh.ClusterNodeRecord
	compiled          mesh.CompiledCluster
	revoked           []string
	subMeta           map[string]mesh.SubPushMeta
	subMetaErr        error
	subGuards         map[string]mesh.SubGuardEvaluation
	subSnapshotSynced map[string]bool
	conditions        map[string][]mesh.Condition
	alerts            []clusterAlert
	at                time.Time
}

// Release the state lock before checking target fingerprints and aggregating.
func (rt meshRuntime) observeCluster() (clusterView, error) {
	dir := rt.meshDir()
	trust, err := controlTrust(dir)
	if err != nil {
		return clusterView{}, err
	}
	var st mesh.ClusterState
	var revoked []string
	var spec mesh.ClusterSpec
	err = withSpecRead(dir, func() error {
		var e error
		if e = mesh.CheckSpecPending(dir); e != nil {
			return e
		}
		st, revoked, e = readAuthorizedSpecState(dir, trust)
		if e != nil {
			return e
		}
		spec, e = currentDeclaration(dir)
		if e == nil && spec.Kind == "" {
			if _, statErr := os.Lstat(filepath.Join(dir, specHistoryDir)); !os.IsNotExist(statErr) {
				return errors.New("已有集群历史但无法确认现行声明")
			}
		}
		return e
	})
	if err != nil {
		return clusterView{}, err
	}
	records := mesh.ManagedRecords(st, revoked)
	compiled := mesh.CompiledCluster{ClusterID: st.ClusterID, DesiredGen: st.SpecGen}
	if spec.Kind != "" {
		compiled, err = mesh.CompileState(spec, st, revoked, st.SpecGen)
		if err != nil {
			return clusterView{}, err
		}
	}
	view := clusterView{at: time.Now().UTC(), conditions: make(map[string][]mesh.Condition), alerts: []clusterAlert{}}
	seen := make(map[string]bool)
	hasControl := false
	for i, rec := range records {
		if rec.NodeID == trust.NodeID {
			hasControl = true
			// The controller does not send a heartbeat to itself.
			rt.systemd.localVersions(&records[i].Status, rt.systemd.inspectUnit(meshAgentUnit).mainPID)
		}
		if seen[rec.NodeName] || !mesh.ValidNodeRole(rec.Role) {
			return clusterView{}, errors.New("节点重名或角色无效，无法汇总集群状态")
		}
		seen[rec.NodeName] = true
		if desired, ok := compiled.NodeSpecs[rec.NodeID]; ok {
			records[i].DesiredSpec = desired
		}
		view.conditions[rec.NodeName] = rec.Status.Conditions
	}
	if !hasControl {
		return clusterView{}, errors.New("控制机不在有效成员中")
	}
	meta, metaErr := mesh.LoadCurrentSubPushMeta(dir, compiled)
	view.subMeta, view.subMetaErr = meta, metaErr
	routeRep, baselines := loadClusterRouteObservationReport(dir, trust.NodeID, spec, compiled, records, revoked, meta, nil, view.at)
	guards, snapSynced, _, guardErr := evaluateClusterSubGuardsWithErr(dir, spec, st, records, revoked, compiled, meta, baselines, buildRouteHealthMap(routeRep), false, view.at)
	if guardErr != nil {
		return clusterView{}, guardErr
	}
	view.RolloutSummary = mesh.BuildRolloutSummaryWithOptions(compiled, records, meta, mesh.RolloutSummaryOptions{
		RemoteSubStoreRequired: mesh.IsRemoteSubStoreConfigured(dir, compiled.SubStore),
		SubMetaErr:             metaErr,
		Guards:                 guards,
		SnapshotSynced:         snapSynced,
	})
	view.allRecords = records
	view.compiled = compiled
	view.revoked = revoked
	view.subGuards = guards
	view.subSnapshotSynced = snapSynced
	err = attachSecurityCleanup(dir, &view.RolloutSummary, meta, metaErr)
	if err != nil {
		return clusterView{}, err
	}
	for _, sub := range view.RolloutSummary.Subscriptions {
		if !sub.Enabled {
			continue
		}
		if g, ok := guards[sub.Name]; ok {
			if sub.GuardDecision != "" {
				g.Decision = sub.GuardDecision
				g.Reason = sub.GuardReason
				if sub.GuardMessage != "" {
					g.Message = sub.GuardMessage
				}
			}
			guards[sub.Name] = g
			if exp, hasExp := routeRep.Subscriptions[sub.Name]; hasExp {
				exp.PublishState = sub.PublishState
				exp.SubRevision = sub.SubRevision
				exp.LastPushedRev = sub.LastPushedRev
				exp.LastPushedRouteCount = meta[sub.Name].LastPushedRouteCount
				exp.SnapshotMatchesCurrent = sub.SnapshotSynced
				cp := g
				exp.Guard = &cp
				routeRep.Subscriptions[sub.Name] = exp
			}
		}
	}
	view.RouteReport = routeRep
	view.collectAlerts(meta, metaErr)
	return view, nil
}

func loadApplicableBaselines(dir, clusterID string, currentSpec mesh.ClusterSpec) (map[string]mesh.SubscriptionBaseline, map[string]string) {
	if currentSpec.Kind == "" {
		return nil, nil
	}
	head, err := latestRevision(dir, clusterID)
	if err != nil || head.Revision == 0 {
		return nil, nil
	}
	if head.Digest != mesh.SpecDigest(currentSpec) {
		return nil, nil
	}
	baselines := make(map[string]mesh.SubscriptionBaseline, len(head.Routes))
	for name, keys := range head.Routes {
		baselines[name] = mesh.SubscriptionBaseline{
			Revision:  head.Revision,
			CreatedAt: head.CreatedAt,
			Routes:    keys,
		}
	}
	nodes := make(map[string]string, len(head.Nodes))
	for id, n := range head.Nodes {
		nodes[id] = n.Name
	}
	return baselines, nodes
}

func attachSecurityCleanup(dir string, s *mesh.RolloutSummary, meta map[string]mesh.SubPushMeta, metaErr error) error {
	rows, err := mesh.StaticCleanupStatus(dir)
	if err != nil {
		return err
	}
	s.StaticCleanup, s.SecurityCleanup = rows, "Complete"
	if _, err := os.Lstat(filepath.Join(dir, "static-purge.pending")); !os.IsNotExist(err) {
		trust, e := mesh.LoadRootTrust(dir)
		if e != nil {
			return e
		}
		for i := range s.Nodes {
			if s.Nodes[i].NodeID == trust.NodeID {
				s.Nodes[i].StaticPurgePending = true
			}
		}
	}
	for _, node := range s.Nodes {
		if node.StaticPurgePending {
			s.SecurityCleanup = "Pending"
		}
	}
	for _, r := range rows {
		if !r.Reported || len(r.Pending) > 0 {
			s.SecurityCleanup = "Pending"
		}
	}
	for name, m := range meta {
		for _, r := range m.Retirements {
			if r.ConfirmedAt.IsZero() {
				if name != r.Subscription || !routeName.MatchString(name) {
					return errors.New("远端退役记录异常")
				}
				s.RemoteRetirements = append(s.RemoteRetirements, r)
				s.SecurityCleanup = "Pending"
			}
		}
	}
	slices.SortFunc(s.RemoteRetirements, func(a, b mesh.RemoteRetirement) int {
		if a.Subscription == b.Subscription {
			return strings.Compare(a.TargetID, b.TargetID)
		}
		return strings.Compare(a.Subscription, b.Subscription)
	})
	if metaErr != nil {
		s.SecurityCleanup = "Unknown"
	}
	return nil
}

func (v *clusterView) collectAlerts(meta map[string]mesh.SubPushMeta, metaErr error) {
	for _, r := range v.StaticCleanup {
		if len(r.Pending) != 0 {
			message := fmt.Sprintf("供应商凭据待轮换并确认停用 %v", r.Pending)
			if len(r.SharedWith) > 0 {
				message += "，共享入口 " + strings.Join(r.SharedWith, ", ")
			}
			v.alerts = append(v.alerts, clusterAlert{"critical", "static_rotation_pending", r.Name, message})
		}
		if !r.Reported {
			v.alerts = append(v.alerts, clusterAlert{"warning", "static_cleanup_unconfirmed", r.Name, "尚未收到匹配的静态凭据清理回执"})
		}
	}
	for _, r := range v.RemoteRetirements {
		v.alerts = append(v.alerts, clusterAlert{"warning", "remote_retirement_pending", r.Subscription, "旧订阅目标待确认，请核对 mesh sub status"})
	}
	for _, n := range v.Nodes {
		if n.AgentMismatch && n.Phase != mesh.PhaseOffline {
			v.alerts = append(v.alerts, clusterAlert{"warning", "agent_version_mismatch", n.NodeName, agentWarning("agent_version_mismatch")})
		}
		if n.TargetWarning != "" {
			v.alerts = append(v.alerts, clusterAlert{"warning", n.TargetWarning, n.NodeName,
				fmt.Sprintf("%s (desired=%d seen=%d applied=%d)", agentWarning(n.TargetWarning), n.DesiredGen, n.SeenGen, n.AppliedGen)})
		}
		if n.StaticPurgePending {
			v.alerts = append(v.alerts, clusterAlert{"critical", "static_purge_pending", n.NodeName, "静态凭据磁盘清理尚未完成，请检查到期检查服务与协调日志"})
		}
		switch n.Phase {
		case mesh.PhaseOffline:
			msg := "节点已离线，请检查心跳和控制面连接"
			if imp, ok := v.RouteReport.NodeImpacts[n.NodeName]; ok {
				impactedRoutes := len(imp.ProjectedImpactRoutes) + len(imp.AlreadyMissingRoutes)
				if impactedRoutes > 0 || len(imp.ImpactedSubscriptions) > 0 {
					subNames := make([]string, 0, len(imp.ImpactedSubscriptions))
					for _, s := range imp.ImpactedSubscriptions {
						subNames = append(subNames, s.Subscription)
					}
					msg = fmt.Sprintf("节点已离线，影响 %d 个入口、%d 条线路、%d 份订阅 (%s)，请执行 mesh node describe %s --impact",
						len(imp.DependentEntries), impactedRoutes, len(imp.ImpactedSubscriptions), strings.Join(subNames, ", "), n.NodeName)
				}
			}
			v.alerts = append(v.alerts, clusterAlert{"critical", "node_offline", n.NodeName, msg})
		case mesh.PhaseFailed:
			v.alerts = append(v.alerts, clusterAlert{"critical", "node_failed", n.NodeName, "节点协调失败，请查看节点详情"})
		case mesh.PhaseDegraded:
			v.alerts = append(v.alerts, clusterAlert{"warning", "node_degraded", n.NodeName, "节点处于降级状态，请检查租约与健康条件"})
		}
		if exp := n.CertExpiresAt; !exp.IsZero() && !exp.After(v.at.Add(7*24*time.Hour)) {
			if exp.After(v.at) {
				v.alerts = append(v.alerts, clusterAlert{"warning", "cert_expiring", n.NodeName, "节点证书将在 7 天内到期，请检查续期"})
			} else {
				v.alerts = append(v.alerts, clusterAlert{"critical", "cert_expired", n.NodeName, "节点证书已过期"})
			}
		}
	}
	for _, nodeName := range v.RouteReport.SharedTargetCertNodes {
		v.alerts = append(v.alerts, clusterAlert{
			Severity: "warning",
			Code:     "shared_target_certificate",
			Target:   nodeName,
			Message:  "多条线路出现同一目标站点证书校验异常，请优先核查共享 SNI 目标证书",
		})
	}
	for _, r := range v.RouteReport.Routes {
		if r.HealthState != mesh.RouteHealthUnhealthy || r.SharedTargetCert {
			continue
		}
		subs := make([]string, 0, len(r.Subscriptions))
		for _, m := range r.Subscriptions {
			if m.State != mesh.SubRouteDisabled {
				subs = append(subs, m.Subscription)
			}
		}
		subText := "无关联订阅"
		if len(subs) > 0 {
			subText = "关联订阅: " + strings.Join(subs, ", ")
		}
		exit := r.ExitNodeName
		if exit == "" {
			exit = r.Key.ExitKey
		}
		v.alerts = append(v.alerts, clusterAlert{
			Severity: "critical",
			Code:     "route_unhealthy",
			Target:   r.EntryNodeName,
			Message: fmt.Sprintf("线路 %s %s(%s)->%s(%s) 连续 %d 次验证失败 (%s/%s)，%s",
				r.RouteID, r.EntryNodeName, r.Key.EntryProtocol, exit, r.Key.ExitProtocol,
				r.ConsecutiveFailures, r.FailureStage, r.FailureReason, subText),
		})
	}
	if v.RouteReport.ObservationsIncomplete {
		v.alerts = append(v.alerts, clusterAlert{
			Severity: "warning",
			Code:     "route_observation_incomplete",
			Target:   "cluster",
			Message:  "部分节点线路观测摘要超限或缓存异常，观测结果可能不完整（不影响正常转发与授权）",
		})
	}
	if metaErr != nil {
		v.Converged = false
		v.alerts = append(v.alerts, clusterAlert{"critical", "metadata_invalid", "cluster", "订阅发布元数据不可读，请检查文件与权限"})
		return
	}
	for _, sub := range v.Subscriptions {
		if !sub.Enabled {
			continue
		}
		if sub.PublishState == mesh.SubStateFailed {
			m := meta[sub.Name]
			if m.EmptyGuarded && sub.Published == 0 && m.SubRevision == sub.SubRevision {
				v.alerts = append(v.alerts, clusterAlert{"critical", "empty_guard", sub.Name, "空内容保护已阻止推送，请核对选择器和可发布线路"})
			} else {
				v.alerts = append(v.alerts, clusterAlert{"critical", "subscription_failed", sub.Name, "订阅发布失败，请检查 mesh sub status"})
			}
		} else if sub.PublishState == mesh.SubStateHeld {
			msg := sub.GuardMessage
			if msg == "" {
				msg = fmt.Sprintf("订阅 %s 已触发发布保护暂缓推送，请运行 mesh explain --subscription %s 或 mesh sub diff", sub.Name, sub.Name)
			}
			v.alerts = append(v.alerts, clusterAlert{"critical", "subscription_publish_held", sub.Name, msg})
		} else if g, ok := v.subGuards[sub.Name]; ok {
			switch g.Decision {
			case mesh.GuardDecisionBypassRevocation:
				v.alerts = append(v.alerts, clusterAlert{"warning", "subscription_guard_bypassed", sub.Name, g.Message})
			case mesh.GuardDecisionHold:
				if g.ThresholdBreached || g.SignificantShrinkage {
					v.alerts = append(v.alerts, clusterAlert{"warning", "subscription_shrinkage", sub.Name, g.Message})
				}
			case mesh.GuardDecisionWarn:
				if g.ThresholdBreached || g.SignificantShrinkage {
					v.alerts = append(v.alerts, clusterAlert{"warning", "subscription_shrinkage", sub.Name, g.Message})
				}
			}
		}
		if sub.SnapshotSynced != nil && !*sub.SnapshotSynced {
			v.alerts = append(v.alerts, clusterAlert{
				Severity: "warning",
				Code:     "subscription_snapshot_drifted",
				Target:   sub.Name,
				Message:  fmt.Sprintf("本地订阅快照缺失或与当前聚合不一致，请运行 mesh sub diff --subscription %s", sub.Name),
			})
		}
		if exp, ok := v.RouteReport.Subscriptions[sub.Name]; ok && exp.Enabled {
			if exp.HasBaseline && exp.BaselineCount > 0 && len(exp.MissingFromBaseline) > 0 && exp.BaselineCoveragePct != nil {
				v.alerts = append(v.alerts, clusterAlert{
					Severity: "warning",
					Code:     "subscription_coverage_degraded",
					Target:   sub.Name,
					Message: fmt.Sprintf("相对修订 %d 基准缺失 %d/%d 条线路（覆盖率 %.1f%%），请执行 mesh explain --subscription %s",
						exp.BaselineRevision, len(exp.MissingFromBaseline), exp.BaselineCount, *exp.BaselineCoveragePct, sub.Name),
				})
			}
			// Only declare a subscription completely unhealthy when EVERY matched route has confirmed Unhealthy/Offline evidence.
			confirmedDown := exp.HealthCounts[mesh.RouteHealthUnhealthy] + exp.HealthCounts[mesh.RouteHealthOffline]
			if exp.MatchedCount > 0 && exp.FreshHealthyCount == 0 &&
				exp.HealthCounts[mesh.RouteHealthUnknown] == 0 &&
				exp.HealthCounts[mesh.RouteHealthStale] == 0 &&
				exp.HealthCounts[mesh.RouteHealthSuspect] == 0 &&
				confirmedDown == exp.MatchedCount {
				v.alerts = append(v.alerts, clusterAlert{
					Severity: "critical",
					Code:     "subscription_no_healthy_routes",
					Target:   sub.Name,
					Message:  fmt.Sprintf("订阅内全部 %d 条匹配线路均已确认故障或离线，无可用健康线路", exp.MatchedCount),
				})
			}
		}
	}
}

func (rt meshRuntime) runObserver(action string, opts meshCLIOptions) error {
	if action == "metrics" && opts.listen != "" {
		return rt.serveMetrics(opts.listen)
	}
	v, err := rt.observeCluster()
	if err != nil {
		return err
	}
	switch action {
	case "versions":
		return v.writeVersions(rt.stdout, opts.jsonOutput)
	case "metrics":
		return v.writeMetrics(rt.stdout)
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{"count": len(v.alerts), "alerts": v.alerts}))
	} else {
		var b strings.Builder
		fmt.Fprintf(&b, "当前告警 %d 条\n", len(v.alerts))
		for _, a := range v.alerts {
			fmt.Fprintf(&b, "[%s] %s · %s · %s\n", a.Severity, a.Target, a.Code, a.Message)
		}
		_, err = io.WriteString(rt.stdout, b.String())
	}
	if len(v.alerts) > 0 {
		return errors.Join(err, errors.New("集群存在活动告警"))
	}
	return err
}

func knownVersion(value string) string {
	if value == "" {
		return "unknown"
	}
	return value
}

func (v clusterView) writeVersions(out io.Writer, jsonOut bool) error {
	type pair struct {
		mesh.SoftwareVersion
		Agent    mesh.SoftwareVersion `json:"agent"`
		Mismatch bool                 `json:"agent_mismatch"`
	}
	type group struct {
		pair
		Count   int      `json:"count"`
		Nodes   []string `json:"nodes"`
		Offline []string `json:"offline,omitempty"`
	}
	// Nodes arrive in name order. Preserve it within and between groups.
	index := map[pair]int{}
	groups := []group{}
	for _, node := range v.Nodes {
		ver := pair{node.Software, node.AgentSoftware, node.AgentMismatch}
		ver.Version, ver.CoreVersion = knownVersion(ver.Version), knownVersion(ver.CoreVersion)
		ver.BuildNumber, ver.GitCommit = knownVersion(ver.BuildNumber), knownVersion(ver.GitCommit)
		ver.Agent.Version = knownVersion(ver.Agent.Version)
		ver.Agent.CoreVersion = knownVersion(ver.Agent.CoreVersion)
		ver.Agent.BuildNumber, ver.Agent.GitCommit = knownVersion(ver.Agent.BuildNumber), knownVersion(ver.Agent.GitCommit)
		i, found := index[ver]
		if !found {
			i = len(groups)
			index[ver] = i
			groups = append(groups, group{pair: ver})
		}
		g := &groups[i]
		g.Count++
		g.Nodes = append(g.Nodes, node.NodeName)
		if node.Phase == mesh.PhaseOffline {
			g.Offline = append(g.Offline, node.NodeName)
		}
	}
	if jsonOut {
		_, err := out.Write(asJSON(object{"total_nodes": v.TotalNodes, "versions": groups}))
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "全网版本 · %d 个节点 · %d 组 · 离线节点显示最后上报值\n", v.TotalNodes, len(groups))
	fmt.Fprintln(&b, "CLI        BUILD     COMMIT        AGENT      BUILD     COMMIT        XRAY        COUNT  NODES")
	for _, g := range groups {
		fmt.Fprintf(&b, "%-10s %-9s %-13s %-10s %-9s %-13s %-11s %-6d %s", g.Version, g.BuildNumber, shortHash(g.GitCommit),
			g.Agent.Version, g.Agent.BuildNumber, shortHash(g.Agent.GitCommit), g.CoreVersion, g.Count, strings.Join(g.Nodes, ", "))
		if g.Mismatch {
			fmt.Fprint(&b, "  Agent 与 CLI 不一致")
		}
		if len(g.Offline) > 0 {
			fmt.Fprintf(&b, "  离线 %s", strings.Join(g.Offline, ", "))
		}
		fmt.Fprintln(&b)
	}
	_, err := io.WriteString(out, b.String())
	return err
}
