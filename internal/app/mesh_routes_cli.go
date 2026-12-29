package app

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

func (rt meshRuntime) cmdRoutes(opts meshCLIOptions) error {
	if opts.issues && opts.unhealthy {
		return errors.New("--issues 与 --unhealthy 互斥，请二选一")
	}
	if opts.source != "" {
		switch strings.ToLower(strings.TrimSpace(opts.source)) {
		case "direct", "mesh", "static", mesh.ClusterStatic:
		default:
			return fmt.Errorf("无效的 --source %q（支持 direct|mesh|static|cluster_static）", opts.source)
		}
	}
	if opts.protocol != "" {
		switch strings.ToLower(strings.TrimSpace(opts.protocol)) {
		case mesh.ProtoVLESS, mesh.ProtoHy2, mesh.ProtoSocks, "socks5", mesh.ProtoHTTP, "https", "direct":
		default:
			return fmt.Errorf("无效的 --protocol %q（支持 vless|hy2|socks|http|direct）", opts.protocol)
		}
	}

	view, err := rt.observeCluster()
	if err != nil {
		return err
	}
	rep := view.RouteReport

	filtered := make([]mesh.ClusterRouteView, 0, len(rep.Routes))
	for _, r := range rep.Routes {
		if opts.unhealthy && r.HealthState != mesh.RouteHealthUnhealthy {
			continue
		}
		if opts.issues && !isRouteIssue(r) {
			continue
		}
		if opts.node != "" && !strings.EqualFold(r.EntryNodeName, opts.node) && r.Key.EntryNodeID != opts.node {
			continue
		}
		if opts.exit != "" && !strings.EqualFold(r.ExitNodeName, opts.exit) && !strings.EqualFold(r.Key.ExitKey, opts.exit) && !strings.EqualFold(r.UpstreamName, opts.exit) {
			continue
		}
		if opts.protocol != "" {
			want := strings.ToLower(strings.TrimSpace(opts.protocol))
			if !strings.EqualFold(r.Key.EntryProtocol, want) && !strings.EqualFold(r.Key.ExitProtocol, want) {
				continue
			}
		}
		if opts.source != "" && !strings.EqualFold(r.Source, strings.TrimSpace(opts.source)) {
			continue
		}
		if opts.sub != "" && !routeHasSubscription(r, opts.sub) {
			continue
		}
		filtered = append(filtered, r)
	}

	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{
			"generated_at":             rep.GeneratedAt,
			"observations_incomplete":  rep.ObservationsIncomplete,
			"incomplete_nodes":         rep.IncompleteNodes,
			"shared_target_cert_nodes": rep.SharedTargetCertNodes,
			"total":                    len(rep.Routes),
			"matched":                  len(filtered),
			"nodes":                    rep.Nodes,
			"routes":                   filtered,
		}))
		return err
	}

	var b strings.Builder
	counts := map[mesh.RouteHealthState]int{}
	for _, r := range filtered {
		counts[r.HealthState]++
	}
	probeNodes := 0
	for _, n := range rep.Nodes {
		if n.ProbeEnabled {
			probeNodes++
		}
	}
	fmt.Fprintf(&b, "全网线路 · 显示 %d/%d 条 · Healthy %d · Suspect %d · Unhealthy %d · Stale %d · Offline %d · Unknown %d · 轮巡节点 %d\n",
		len(filtered), len(rep.Routes),
		counts[mesh.RouteHealthHealthy], counts[mesh.RouteHealthSuspect], counts[mesh.RouteHealthUnhealthy],
		counts[mesh.RouteHealthStale], counts[mesh.RouteHealthOffline], counts[mesh.RouteHealthUnknown], probeNodes)
	if rep.ObservationsIncomplete {
		note := "部分观测缓存异常或摘要超限，结果可能不完整"
		if len(rep.IncompleteNodes) > 0 {
			note += "（节点：" + strings.Join(rep.IncompleteNodes, ", ") + "）"
		}
		fmt.Fprintf(&b, "提示 · %s\n", note)
	}
	if len(rep.SharedTargetCertNodes) > 0 {
		fmt.Fprintf(&b, "警告 · 节点 %s 多条线路出现同一目标站点证书异常，请优先排查共享 SNI 目标证书\n", strings.Join(rep.SharedTargetCertNodes, ", "))
	}
	if len(filtered) == 0 {
		b.WriteString("没有匹配的线路。\n")
		_, err = io.WriteString(rt.stdout, b.String())
		return err
	}
	fmt.Fprintln(&b, "ROUTE_ID        ENTRY   PROTO          EXIT              SOURCE          CONFIG     HEALTH     RTT     CHECKED     SUBS")
	for _, r := range filtered {
		proto := r.Key.EntryProtocol + "->" + r.Key.ExitProtocol
		exit := r.ExitNodeName
		if exit == "" {
			exit = r.Key.ExitKey
		}
		rtt := "-"
		if r.LastHandshakeMs > 0 {
			rtt = fmt.Sprintf("%dms", r.LastHandshakeMs)
		}
		checked := formatAgeShort(rep.GeneratedAt, r.LastCheckedAt)
		subs := formatRouteSubsCompact(r.Subscriptions)
		fmt.Fprintf(&b, "%-15s %-7s %-14s %-17s %-15s %-10s %-10s %-7s %-11s %s\n",
			r.RouteID, r.EntryNodeName, proto, exit, r.Source, r.ConfigState, r.HealthState, rtt, checked, subs)
	}
	_, err = io.WriteString(rt.stdout, b.String())
	return err
}

func isRouteIssue(r mesh.ClusterRouteView) bool {
	switch r.HealthState {
	case mesh.RouteHealthSuspect, mesh.RouteHealthUnhealthy, mesh.RouteHealthOffline, mesh.RouteHealthStale:
		return true
	}
	return r.ConfigState == mesh.RouteConfigBlocked || r.ConfigState == mesh.RouteConfigWithdrawn
}

func routeHasSubscription(r mesh.ClusterRouteView, subName string) bool {
	for _, m := range r.Subscriptions {
		if m.Subscription == subName {
			return true
		}
	}
	return false
}

func formatRouteSubsCompact(mems []mesh.RouteSubscriptionMembership) string {
	if len(mems) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(mems))
	for _, m := range mems {
		if m.State == mesh.SubRouteIncluded {
			parts = append(parts, m.Subscription)
		} else {
			parts = append(parts, fmt.Sprintf("%s(%s)", m.Subscription, m.State))
		}
	}
	return strings.Join(parts, ",")
}

func formatAgeShort(now, at time.Time) string {
	if at.IsZero() {
		return "-"
	}
	d := now.Sub(at)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds前", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm前", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh%dm前", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%dd前", int(d.Hours())/24)
	}
}

func (rt meshRuntime) cmdExplain(opts meshCLIOptions) error {
	if (opts.sub == "" && opts.route == "") || (opts.sub != "" && opts.route != "") {
		return errors.New("请指定 --subscription 或 --route（二选一）")
	}
	view, err := rt.observeCluster()
	if err != nil {
		return err
	}
	rep := view.RouteReport
	if opts.sub != "" {
		exp, ok := rep.Subscriptions[opts.sub]
		if !ok {
			return fmt.Errorf("未找到集群订阅 %q", opts.sub)
		}
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(object{
				"generated_at":            rep.GeneratedAt,
				"observations_incomplete": rep.ObservationsIncomplete,
				"subscription":            exp,
			}))
			return err
		}
		return writeSubscriptionExplainText(rt.stdout, exp, rep.GeneratedAt, rep.ObservationsIncomplete)
	}

	target, err := findRouteByQuery(rep.Routes, opts.route)
	if err != nil {
		return err
	}
	cov := rep.Nodes[target.EntryNodeName]
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{
			"generated_at":            rep.GeneratedAt,
			"observations_incomplete": rep.ObservationsIncomplete,
			"route":                   target,
			"entry_coverage":          cov,
		}))
		return err
	}
	return writeRouteExplainText(rt.stdout, target, cov, rep.GeneratedAt, rep.ObservationsIncomplete)
}

func findRouteByQuery(routes []mesh.ClusterRouteView, query string) (mesh.ClusterRouteView, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return mesh.ClusterRouteView{}, errors.New("请指定有效的 --route 线路标识")
	}
	var prefixMatches []mesh.ClusterRouteView
	for _, r := range routes {
		if strings.EqualFold(r.RouteID, q) || r.Key.String() == q {
			return r, nil
		}
		if strings.HasPrefix(strings.ToLower(r.RouteID), strings.ToLower(q)) {
			prefixMatches = append(prefixMatches, r)
		}
	}
	if len(prefixMatches) == 1 {
		return prefixMatches[0], nil
	}
	if len(prefixMatches) > 1 {
		ids := make([]string, 0, len(prefixMatches))
		for _, m := range prefixMatches {
			ids = append(ids, m.RouteID)
		}
		return mesh.ClusterRouteView{}, fmt.Errorf("线路标识 %q 匹配多个结果 (%s)，请输入更完整的 ROUTE_ID", q, strings.Join(ids, ", "))
	}
	return mesh.ClusterRouteView{}, fmt.Errorf("未找到线路 %q，请先通过 xrayctl mesh routes 查看 ROUTE_ID", q)
}

func writeSubscriptionExplainText(out io.Writer, exp mesh.SubscriptionExplain, now time.Time, incomplete bool) error {
	var b strings.Builder
	fmt.Fprintf(&b, "订阅解释 · %s (%s) · 启用 %t · 发布状态 %s\n", exp.Name, exp.Format, exp.Enabled, exp.PublishState)
	pushedAt := "-"
	if !exp.LastPushAt.IsZero() {
		pushedAt = exp.LastPushAt.UTC().Format(time.RFC3339)
	}
	fmt.Fprintf(&b, "修订指纹 · 当前聚合 %s · 上次推送 %s · 确认时间 %s", shortHash(exp.SubRevision), shortHash(exp.LastPushedRev), pushedAt)
	if exp.LastPushedRouteCount > 0 {
		fmt.Fprintf(&b, " · 上次推送条数 %d", exp.LastPushedRouteCount)
	}
	if exp.SnapshotMatchesCurrent != nil {
		fmt.Fprintf(&b, " · 本地快照一致 %t", *exp.SnapshotMatchesCurrent)
	}
	if exp.ContentDiffersFromPushed {
		b.WriteString(" · [当前聚合与上次推送内容不同]")
	}
	b.WriteByte('\n')

	if exp.HasBaseline {
		covText := "未知（基准为空）"
		if exp.BaselineCoveragePct != nil {
			covText = fmt.Sprintf("%d/%d (%.1f%%)", exp.BaselineOverlapCount, exp.BaselineCount, *exp.BaselineCoveragePct)
		}
		fmt.Fprintf(&b, "修订基准 · 修订 %d (%s) · 基准覆盖率 %s\n", exp.BaselineRevision, exp.BaselineCreatedAt.UTC().Format(time.RFC3339), covText)
	} else {
		b.WriteString("修订基准 · 未知（当前声明尚无适用修订基线）\n")
	}
	fmt.Fprintf(&b, "统计口径 · 基准 %d · 当前匹配 %d · 有效上报 %d · 新鲜验证成功 %d · 当前聚合输出 %d (去重 %d · 截断 %d · 待上报 %d)\n",
		exp.BaselineCount, exp.MatchedCount, exp.ReportedCount, exp.FreshHealthyCount, exp.OutputCount, exp.DeduplicatedCount, exp.LimitedCount, exp.MissingDesiredCount)
	if exp.Guard != nil {
		g := exp.Guard
		policyText := "未配置（仅告警非空大幅缩减）"
		if g.Configured {
			var parts []string
			if g.MinRoutes > 0 {
				parts = append(parts, fmt.Sprintf("minRoutes=%d", g.MinRoutes))
			}
			if g.MinRatio > 0 {
				parts = append(parts, fmt.Sprintf("minRatio=%.0f%%", g.MinRatio*100.0))
			}
			parts = append(parts, fmt.Sprintf("action=%s", g.Action), fmt.Sprintf("countMode=%s", g.CountMode))
			policyText = strings.Join(parts, ", ")
		}
		ratioText := "-"
		if g.AvailabilityRatio != nil {
			ratioText = fmt.Sprintf("%.1f%%", *g.AvailabilityRatio*100.0)
		}
		fmt.Fprintf(&b, "发布保护 · 策略 [%s] · 判定 %s · 评估 %d/%d (%s, %s) · 可用(扣故障) %d · 新鲜健康 %d\n",
			policyText, g.Decision, g.EvaluatedCount, g.ReferenceCount, nonEmptyOrDash(g.ReferenceSource), ratioText, g.AvailableCount, g.HealthyCount)
		if g.RevocationDetected && len(g.RevocationReasons) > 0 {
			fmt.Fprintf(&b, "撤权优先 · 检测到已撤权/撤回线路 (%s)，不暂缓推送\n", strings.Join(g.RevocationReasons, ", "))
		}
		if g.Message != "" {
			fmt.Fprintf(&b, "保护说明 · %s\n", g.Message)
		}
	}
	if incomplete {
		b.WriteString("提示 · 存在未完成或被截断的线路观测摘要，部分健康状态可能为 Unknown\n")
	}

	if len(exp.MissingFromBaseline) > 0 {
		fmt.Fprintf(&b, "\n相对基准缺失 (%d 条):\n", len(exp.MissingFromBaseline))
		for _, m := range exp.MissingFromBaseline {
			fmt.Fprintf(&b, "  - %-15s %-36s [%s] %s\n", m.RouteID, m.Label, m.Reason, m.Detail)
		}
	}
	if len(exp.AddedSinceBaseline) > 0 {
		fmt.Fprintf(&b, "\n相对基准新增 (%d 条，不抵消原有线路缺失):\n", len(exp.AddedSinceBaseline))
		for _, a := range exp.AddedSinceBaseline {
			fmt.Fprintf(&b, "  + %-15s %-36s %s\n", a.RouteID, a.Label, a.Detail)
		}
	}

	if len(exp.Routes) > 0 {
		b.WriteString("\n线路明细:\n")
		b.WriteString("  ROUTE_ID        PATH                                 CONFIG     HEALTH     SUB_STATE     RTT     CHECKED     REASON\n")
		for _, r := range exp.Routes {
			rtt := "-"
			if r.HandshakeMs > 0 {
				rtt = fmt.Sprintf("%dms", r.HandshakeMs)
			}
			reason := r.Reason
			if reason == "" {
				reason = "-"
			}
			fmt.Fprintf(&b, "  %-15s %-36s %-10s %-10s %-13s %-7s %-11s %s\n",
				r.RouteID, r.Label, r.ConfigState, r.HealthState, r.SubState, rtt, formatAgeShort(now, r.LastCheckedAt), reason)
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func writeRouteExplainText(out io.Writer, r mesh.ClusterRouteView, cov mesh.NodeRouteCoverage, now time.Time, incomplete bool) error {
	var b strings.Builder
	exit := r.ExitNodeName
	if exit == "" {
		exit = r.Key.ExitKey
	}
	fmt.Fprintf(&b, "线路详情 · %s\n", r.RouteID)
	fmt.Fprintf(&b, "路径标识 · %s (%s) → %s (%s) · 来源 %s", r.EntryNodeName, r.Key.EntryProtocol, exit, r.Key.ExitProtocol, r.Source)
	if r.DisplayName != "" {
		fmt.Fprintf(&b, " · 展示名 %s", r.DisplayName)
	}
	b.WriteByte('\n')
	fmt.Fprintf(&b, "配置状态 · %s (%s)\n", r.ConfigState, nonEmptyOrDash(r.ConfigReason))
	fmt.Fprintf(&b, "健康状态 · %s (%s)\n", r.HealthState, nonEmptyOrDash(r.HealthReason))
	if r.SharedTargetCert {
		b.WriteString("共享目标提示 · 该入口多条线路出现同一目标站点证书异常，请优先检查共享目标证书\n")
	}
	if incomplete {
		b.WriteString("观测提示 · 控制机观测缓存不完整或部分摘要被截断\n")
	}

	b.WriteString("\n最近验证证据:\n")
	if r.LastCheckedAt.IsZero() {
		b.WriteString("  尚无适用于当前配置的转发验证样本\n")
	} else {
		fmt.Fprintf(&b, "  来源 %s · 最近结果 %s · 检查时间 %s (%s)\n",
			nonEmptyOrDash(string(r.SampleSource)), nonEmptyOrDash(r.LastResult), r.LastCheckedAt.UTC().Format(time.RFC3339), formatAgeShort(now, r.LastCheckedAt))
		if !r.LastSuccessAt.IsZero() {
			fmt.Fprintf(&b, "  最近成功 %s (%s)\n", r.LastSuccessAt.UTC().Format(time.RFC3339), formatAgeShort(now, r.LastSuccessAt))
		}
		if !r.LastFailureAt.IsZero() {
			fmt.Fprintf(&b, "  最近失败 %s (%s) · 连续失败 %d 次\n", r.LastFailureAt.UTC().Format(time.RFC3339), formatAgeShort(now, r.LastFailureAt), r.ConsecutiveFailures)
		}
		if r.SampleTotal > 0 {
			fmt.Fprintf(&b, "  窗口成功率 %d/%d", r.SamplePassed, r.SampleTotal)
			if r.LastHandshakeMs > 0 || r.AvgHandshakeMs > 0 {
				fmt.Fprintf(&b, " · 握手耗时 最近 %dms / 平均 %dms", r.LastHandshakeMs, r.AvgHandshakeMs)
			}
			b.WriteByte('\n')
		}
		if r.FailureStage != "" || r.FailureReason != "" {
			fmt.Fprintf(&b, "  故障阶段 %s · 原因 %s\n", nonEmptyOrDash(string(r.FailureStage)), nonEmptyOrDash(r.FailureReason))
		}
	}
	if r.LastInfraError != "" {
		fmt.Fprintf(&b, "  环境观测异常（未计入线路失败）· %s (%s)\n", r.LastInfraError, formatAgeShort(now, r.LastInfraAt))
	}

	b.WriteString("\n关联订阅:\n")
	if len(r.Subscriptions) == 0 {
		b.WriteString("  未被任何已声明订阅引用\n")
	} else {
		for _, m := range r.Subscriptions {
			fmt.Fprintf(&b, "  - %-20s %-13s %s\n", m.Subscription, m.State, nonEmptyOrDash(m.Reason))
		}
	}

	if cov.NodeName != "" {
		oldest := "-"
		if !cov.OldestCheckAt.IsZero() {
			oldest = formatAgeShort(now, cov.OldestCheckAt)
		}
		fmt.Fprintf(&b, "\n入口观测覆盖 (%s) · 低频轮巡 %t · 已测 %d/%d · 最久未检查 %s\n",
			cov.NodeName, cov.ProbeEnabled, cov.CheckedRoutes, cov.ActiveRoutes, oldest)
	}

	if len(r.NextSteps) > 0 {
		b.WriteString("\n建议下一步:\n")
		for _, step := range r.NextSteps {
			fmt.Fprintf(&b, "  - %s\n", step)
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func nonEmptyOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func writeNodeImpactText(b *strings.Builder, impact mesh.NodeImpactSummary) {
	b.WriteString("\n维护影响评估:\n")
	if len(impact.DependentEntries) > 0 {
		fmt.Fprintf(b, "  依赖入口节点 (%d): %s\n", len(impact.DependentEntries), strings.Join(impact.DependentEntries, ", "))
	} else {
		b.WriteString("  依赖入口节点 (0): 无其他入口将本节点作为集群出口\n")
	}
	fmt.Fprintf(b, "  预计维护影响线路: %d 条 · 当前已缺失线路: %d 条 · 受影响订阅: %d 份\n",
		len(impact.ProjectedImpactRoutes), len(impact.AlreadyMissingRoutes), len(impact.ImpactedSubscriptions))
	if len(impact.ImpactedSubscriptions) > 0 {
		b.WriteString("  受影响订阅:\n")
		for _, s := range impact.ImpactedSubscriptions {
			fmt.Fprintf(b, "    - %-20s 预计影响 %d 条 · 已缺失 %d 条 · 当前输出 %d",
				s.Subscription, s.ProjectedRoutes, s.AlreadyMissingRoutes, s.CurrentOutputRoutes)
			if s.BaselineRoutes > 0 {
				fmt.Fprintf(b, " / 基准 %d", s.BaselineRoutes)
			}
			b.WriteByte('\n')
		}
	}
	if len(impact.ProjectedImpactRoutes) > 0 {
		b.WriteString("  预计受影响线路:\n")
		for _, r := range impact.ProjectedImpactRoutes {
			fmt.Fprintf(b, "    - %-15s [%s] %s(%s)->%s(%s) · 健康 %s · 订阅 %s\n",
				r.RouteID, r.RoleInRoute, r.EntryNodeName, r.Key.EntryProtocol, nonEmptyOrDash(r.ExitNodeName), r.Key.ExitProtocol,
				r.HealthState, nonEmptyOrDash(strings.Join(r.Subscriptions, ",")))
		}
	}
	if len(impact.AlreadyMissingRoutes) > 0 {
		b.WriteString("  当前已缺失线路:\n")
		for _, r := range impact.AlreadyMissingRoutes {
			fmt.Fprintf(b, "    - %-15s [%s] %s(%s)->%s(%s) · %s (%s) · 订阅 %s\n",
				r.RouteID, r.RoleInRoute, r.EntryNodeName, r.Key.EntryProtocol, nonEmptyOrDash(r.ExitNodeName), r.Key.ExitProtocol,
				r.ConfigState, nonEmptyOrDash(r.Reason), nonEmptyOrDash(strings.Join(r.Subscriptions, ",")))
		}
	}
}
