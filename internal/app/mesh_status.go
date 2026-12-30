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

func formatHostOrDash(host string) string {
	if strings.TrimSpace(host) == "" {
		return "-"
	}
	return host
}

func nodeHostMap(records []mesh.ClusterNodeRecord) map[string]string {
	m := make(map[string]string, len(records))
	for _, r := range records {
		m[r.NodeID] = r.Status.Host
	}
	return m
}

func writeCompiledPreview(out io.Writer, c mesh.CompiledCluster, hosts map[string]string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "ClusterSpec 编译预览 · gen=%d · 节点 %d · 订阅 %d\n", c.DesiredGen, len(c.NodeSpecs), len(c.SubOrder))
	ids := make([]string, 0, len(c.NodeSpecs))
	for id := range c.NodeSpecs {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b string) int { return strings.Compare(c.NodeSpecs[a].NodeName, c.NodeSpecs[b].NodeName) })
	for _, id := range ids {
		ns := c.NodeSpecs[id]
		protos := []string{mesh.ProtoVLESS}
		if ns.Hy2.Enabled {
			protos = append(protos, mesh.ProtoHy2)
		}
		if ns.NoProxy {
			protos = []string{"none"}
		}
		ups := make([]string, 0, len(ns.Upstreams))
		for _, u := range ns.StaticUpstreams {
			ups = append(ups, "static/"+u.Name+"@"+u.SecretRef)
		}
		for _, u := range ns.Upstreams {
			ups = append(ups, u.Name)
		}
		fmt.Fprintf(&b, "  节点 %-6s %-15s (%s) · 协议 [%s] · 直出 %t · 上游 %d [%s]\n",
			ns.NodeName, formatHostOrDash(hosts[id]), ns.Role, strings.Join(protos, ","), ns.AllowDirect, len(ups), strings.Join(ups, ","))
	}
	for _, name := range c.SubOrder {
		sub := c.Subscriptions[name]
		fmt.Fprintf(&b, "  订阅 %s (%s, enabled=%t) · 期望线路 %d 条\n", name, sub.Spec.Format, sub.Spec.IsEnabled(), len(sub.DesiredRoutes))
	}
	for _, w := range c.Warnings {
		fmt.Fprintf(&b, "提示 · %s\n", w)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func (rt meshRuntime) cmdSpecShow(opts meshCLIOptions) error {
	meshDir := rt.meshDir()
	if opts.effective {
		if cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil); err == nil && len(cpSrv.CompiledSnapshot().NodeSpecs) > 0 {
			c := cpSrv.CompiledSnapshot()
			if opts.jsonOutput {
				_, err = rt.stdout.Write(asJSON(c.Redacted()))
				return err
			}
			st := cpSrv.StateSnapshot()
			recs := make([]mesh.ClusterNodeRecord, 0, len(st.Nodes))
			for _, r := range st.Nodes {
				recs = append(recs, r)
			}
			return writeCompiledPreview(rt.stdout, c, nodeHostMap(recs))
		}
		ns, err := mesh.LoadAgentSpec(meshDir)
		if err != nil {
			return err
		}
		_, err = rt.stdout.Write(asJSON(ns.Redacted()))
		return err
	}
	raw, err := mesh.ReadFileSafe(filepath.Join(meshDir, "cluster.yaml"), mesh.MaxClusterYAMLSize)
	if err != nil {
		if os.IsNotExist(err) {
			ns, nErr := mesh.LoadAgentSpec(meshDir)
			if nErr != nil || ns.NodeID == "" {
				return errors.New("当前未应用 cluster.yaml")
			}
			_, err = rt.stdout.Write(asJSON(ns.Redacted()))
			return err
		}
		return err
	}
	if opts.jsonOutput {
		spec, err := mesh.ParseClusterSpec(raw)
		if err != nil {
			return err
		}
		_, err = rt.stdout.Write(asJSON(spec))
		return err
	}
	_, err = rt.stdout.Write(raw)
	return err
}

func (rt meshRuntime) cmdNodes(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	cpSrv, err := mesh.NewControlPlaneServer(rt.meshDir(), nil)
	if err != nil {
		return err
	}
	st := cpSrv.StateSnapshot()
	recs := make([]mesh.ClusterNodeRecord, 0, len(st.Nodes))
	for _, r := range st.Nodes {
		recs = append(recs, r)
	}
	summary := mesh.BuildRolloutSummary(cpSrv.CompiledSnapshot(), recs, nil)
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(summary.Nodes))
		return err
	}
	if len(summary.Nodes) == 0 {
		_, err = fmt.Fprintln(rt.stdout, "集群中暂无节点")
		return err
	}
	fmt.Fprintf(rt.stdout, "%-6s %-15s %-6s %-6s %-8s %-10s %-10s %-8s %s\n", "NODE", "IP", "REGION", "ROLE", "LEASE", "PROTOCOLS", "GEN(A/D)", "UPSTREAM", "PHASE")
	for _, n := range summary.Nodes {
		phase := string(n.Phase)
		if n.Drained {
			phase += " [drained]"
		}
		fmt.Fprintf(rt.stdout, "%-6s %-15s %-6s %-6s %-8s %-10s %d/%-8d %-8s %s\n",
			n.NodeName, formatHostOrDash(n.Host), n.Region, n.Role, n.LeaseState, strings.Join(n.Protocols, ","), n.AppliedGen, n.DesiredGen, n.UpstreamsReady, phase)
	}
	return nil
}

func (rt meshRuntime) cmdNodeDescribe(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	if opts.node == "" {
		return errors.New("请指定目标节点编号，如 xrayctl mesh node describe HK01")
	}
	meshDir := rt.meshDir()
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
	if err != nil {
		return err
	}
	st := cpSrv.StateSnapshot()
	var rec mesh.ClusterNodeRecord
	found := false
	for _, r := range st.Nodes {
		if strings.EqualFold(r.NodeName, opts.node) || r.NodeID == opts.node {
			rec = r
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("未找到集群节点 %q", opts.node)
	}
	evLog := mesh.NewEventLog(filepath.Join(meshDir, "events.jsonl"))
	events, _ := evLog.Query(mesh.EventFilter{NodeName: rec.NodeName})
	if len(events) > 20 {
		events = events[len(events)-20:]
	}
	phase := mesh.EvaluateNodePhase(rec)
	safeConds := make([]mesh.Condition, 0, len(rec.Status.Conditions))
	for _, c := range rec.Status.Conditions {
		c.Type = mesh.StripControlChars(c.Type)
		c.Status = mesh.StripControlChars(c.Status)
		c.Reason = mesh.StripControlChars(c.Reason)
		c.Message = mesh.SanitizeMessage(c.Message)
		safeConds = append(safeConds, c)
	}
	var impact *mesh.NodeImpactSummary
	var routeCov *mesh.NodeRouteCoverage
	if opts.impact {
		obsView, obsErr := rt.observeCluster()
		if obsErr != nil {
			return obsErr
		}
		if imp, ok := obsView.RouteReport.NodeImpacts[rec.NodeName]; ok {
			impact = &imp
		}
		if cov, ok := obsView.RouteReport.Nodes[rec.NodeName]; ok {
			routeCov = &cov
		}
	}
	if rec.IsControlPlane {
		rt.systemd.localVersions(&rec.Status, rt.systemd.inspectUnit(meshAgentUnit).mainPID)
	}
	// Build sanitized projection (never emit exit credentials, secrets, or raw ANSI escapes!).
	view := object{
		"software":         rec.Status.Software.Validated(),
		"agent_software":   rec.Status.AgentSoftware.Validated(),
		"agent_mismatch":   rec.Status.AgentMismatch(),
		"target_warning":   rec.TargetWarning(),
		"node_id":          rec.NodeID,
		"node_name":        mesh.StripControlChars(rec.NodeName),
		"region":           mesh.StripControlChars(rec.Region),
		"tags":             rec.Tags,
		"role":             mesh.StripControlChars(rec.Role),
		"is_control_plane": rec.IsControlPlane,
		"lease_state":      mesh.StripControlChars(string(rec.LeaseState)),
		"drained":          rec.MaintenanceDrain,
		"phase":            phase,
		"host":             mesh.StripControlChars(rec.Status.Host),
		"port":             rec.Status.Port,
		"sni":              mesh.StripControlChars(rec.Status.SNI),
		"hy2_enabled":      rec.Status.Hy2Enabled,
		"hy2_port":         rec.Status.Hy2Port,
		"desired_gen":      rec.DesiredSpec.DesiredGen,
		"seen_gen":         rec.Status.SeenGen,
		"applied_gen":      rec.Status.AppliedGen,
		"active_revision":  mesh.StripControlChars(rec.Status.ActiveRevision),
		"published_routes": len(rec.Status.PublishedRoutes),
		"conditions":       safeConds,
		"events":           events,
	}
	if rec.MaintenanceDrain {
		view["maintenance_drained_at"] = rec.MaintenanceDrainedAt
		if rec.MaintenanceDrainReason != "" {
			view["maintenance_drain_reason"] = mesh.SanitizeMessage(rec.MaintenanceDrainReason)
		}
	}
	if impact != nil {
		view["impact"] = impact
	}
	if routeCov != nil {
		view["route_coverage"] = routeCov
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(view))
		return err
	}
	var b strings.Builder
	drainSuffix := ""
	if rec.MaintenanceDrain {
		drainSuffix = " [drained]"
	}
	fmt.Fprintf(&b, "节点 %s (%s) · 公网 IP %s:%d · 地区 %s · 角色 %s · 租约 %s · 收敛 %s%s\n",
		mesh.StripControlChars(rec.NodeName), rec.NodeID, mesh.StripControlChars(formatHostOrDash(rec.Status.Host)), rec.Status.Port,
		mesh.StripControlChars(rec.Region), mesh.StripControlChars(rec.Role), mesh.StripControlChars(string(rec.LeaseState)), phase, drainSuffix)
	if rec.MaintenanceDrain {
		reason := mesh.SanitizeMessage(rec.MaintenanceDrainReason)
		if reason == "" {
			reason = "-"
		}
		fmt.Fprintf(&b, "维护排空 · 已排空（时间 %s · 原因 %s），可使用 mesh node undrain %s --apply 恢复\n",
			rec.MaintenanceDrainedAt.UTC().Format(time.RFC3339), reason, mesh.StripControlChars(rec.NodeName))
	}
	fmt.Fprintf(&b, "版本 · desired=%d seen=%d applied=%d · 修订 %s · 上报线路 %d 条\n", rec.DesiredSpec.DesiredGen, rec.Status.SeenGen, rec.Status.AppliedGen, mesh.StripControlChars(rec.Status.ActiveRevision), len(rec.Status.PublishedRoutes))
	cli, agent := rec.Status.Software.Validated(), rec.Status.AgentSoftware.Validated()
	fmt.Fprintf(&b, "软件 · CLI %s build %s · Agent %s build %s\n", knownVersion(cli.Version), knownVersion(cli.BuildNumber), knownVersion(agent.Version), knownVersion(agent.BuildNumber))
	if rec.Status.AgentMismatch() && phase != mesh.PhaseOffline {
		fmt.Fprintln(&b, agentWarning("agent_version_mismatch"))
	}
	if warning := rec.TargetWarning(); warning != "" {
		fmt.Fprintln(&b, agentWarning(warning))
	}
	b.WriteString("节点本地上报的健康条件 (Conditions)\n")
	for _, c := range safeConds {
		fmt.Fprintf(&b, "  [%s] %-22s (%s) %s\n", c.Status, c.Type, c.Reason, c.Message)
	}
	if impact != nil {
		writeNodeImpactText(&b, *impact)
	}
	if len(events) > 0 {
		b.WriteString("近期事件:\n")
		for _, ev := range events {
			fmt.Fprintf(&b, "  %s [%s] %s · %s\n", ev.Timestamp.Format(time.RFC3339), ev.Level, ev.Type, ev.Message)
		}
	}
	_, err = io.WriteString(rt.stdout, b.String())
	return err
}

func (rt meshRuntime) cmdEvents(opts meshCLIOptions) error {
	filter := mesh.EventFilter{NodeName: opts.node, Level: opts.level}
	if opts.since != "" {
		d, err := time.ParseDuration(opts.since)
		if err != nil {
			return fmt.Errorf("无效的 --since %q，%w", opts.since, err)
		}
		filter.Since = time.Now().UTC().Add(-d)
	}
	evLog := mesh.NewEventLog(filepath.Join(rt.meshDir(), "events.jsonl"))
	events, err := evLog.Query(filter)
	if err != nil {
		return err
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(events))
		return err
	}
	if len(events) == 0 {
		_, err = fmt.Fprintln(rt.stdout, "没有匹配的集群事件")
		return err
	}
	for _, ev := range events {
		target := ev.NodeName
		if target == "" {
			target = ev.Subscription
		}
		if target == "" {
			target = "-"
		}
		fmt.Fprintf(rt.stdout, "%s [%s] %-22s %-10s %s\n", ev.Timestamp.Format(time.RFC3339), ev.Level, ev.Type, target, ev.Message)
	}
	return nil
}

func (rt meshRuntime) cmdStatus(opts meshCLIOptions) error {
	meshDir := rt.meshDir()
	_, id, spec, err := loadVerifiedMeshTrustAndSpec(meshDir, time.Now())
	if err != nil {
		return err
	}
	status, err := mesh.LoadAgentStatus(meshDir)
	if err != nil {
		return err
	}
	status.SyncPhase = mesh.EvaluateNodePhase(mesh.ClusterNodeRecord{LeaseState: mesh.LeaseReady, DesiredSpec: spec, Status: status})
	if status.SyncPhase == mesh.PhaseConverged && (status.NodeID != id.NodeID || status.NodeName != id.NodeName || status.Role != spec.Role) {
		status.SyncPhase = mesh.PhasePending
	}
	if spec.Role != "" {
		id.Role = spec.Role
	}
	policy, _ := mesh.LoadLocalPolicy(filepath.Join(meshDir, "local_policy.json"))
	_, certExp, _ := mesh.NeedsCertRenewal(id.ClientCertPEM, time.Now().UTC())
	units := []meshUnitState{
		rt.systemd.inspectUnit(meshAgentUnit),
		rt.systemd.inspectUnit(meshSyncPath),
		rt.systemd.inspectUnit(meshSyncTimer),
		rt.systemd.inspectUnit(staticGuardTimer),
	}
	if policy.RouteProbeEnabled {
		units = append(units, rt.systemd.inspectUnit(routeProbeTimer))
	}
	if id.IsControlPlane {
		units = append(units, rt.systemd.inspectUnit(meshIssuerSocket))
	}
	rt.systemd.localVersions(&status, units[0].mainPID)
	view := object{
		"software":            status.Software,
		"agent_software":      status.AgentSoftware,
		"agent_mismatch":      status.AgentBinaryChanged,
		"cluster_id":          id.ClusterID,
		"node_id":             id.NodeID,
		"node_name":           id.NodeName,
		"host":                status.Host,
		"region":              status.Region,
		"role":                id.Role,
		"is_control_plane":    id.IsControlPlane,
		"cert_expires_at":     certExp.UTC().Format(time.RFC3339),
		"desired_gen":         spec.DesiredGen,
		"seen_gen":            status.SeenGen,
		"applied_gen":         status.AppliedGen,
		"sync_phase":          status.SyncPhase,
		"freeze_protocols":    policy.FreezeProtocols,
		"route_probe_enabled": policy.RouteProbeEnabled,
		"units":               units,
	}
	safety, err := loadStaticSafety(meshDir)
	if err != nil {
		return err
	}
	if safety != (staticSafety{}) {
		view["static_safety"] = safety
		if !opts.jsonOutput {
			fmt.Fprintf(rt.stdout, "当前授权截止 %v · 上次授权截止 %v · 停用确认 %v · 磁盘清理 %v · 待处理 %t\n", safety.ActiveUntil, safety.Until, safety.StoppedAt, safety.CleanedAt, safety.Pending)
		}
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(view))
		return err
	}
	kind := "成员节点"
	if id.IsControlPlane {
		kind = "控制机"
	}
	if status.AgentBinaryChanged {
		fmt.Fprintln(rt.stdout, agentWarning("agent_version_mismatch"))
	}
	_, err = fmt.Fprintf(rt.stdout, "集群 %s · %s %s (%s) · 公网 IP %s · 地区 %s · 角色 %s\nmTLS 证书到期 %s · 版本 applied=%d / desired=%d · 状态 %s · 协议冻结 %t · 低频轮巡 %t\n",
		id.ClusterID, kind, id.NodeName, id.NodeID, formatHostOrDash(status.Host), status.Region, id.Role, certExp.UTC().Format(time.RFC3339), status.AppliedGen, spec.DesiredGen, status.SyncPhase, policy.FreezeProtocols, policy.RouteProbeEnabled)
	return err
}
