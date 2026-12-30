package app

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

// --- upstream policy show | set ---

type upstreamPolicyCLIOptions struct {
	auto              string
	matchRoles        []string
	matchRegions      []string
	excludeRegions    []string
	excludeSelfRegion string
	matchTags         []string
	excludeTags       []string
	includePeers      []string
	excludePeers      []string
	protocols         string
	maxUpstreams      int
	allowDirect       bool
	noDirect          bool
	dryRun            bool
	jsonOutput        bool
}

func appendCSVFlag(target *[]string) func(string) error {
	return func(v string) error {
		for _, item := range strings.Split(v, ",") {
			item = strings.TrimSpace(item)
			if item != "" && !slices.Contains(*target, item) {
				*target = append(*target, item)
			}
		}
		return nil
	}
}

func buildUpstreamPolicyFlagSet(action string, opts *upstreamPolicyCLIOptions) (*flag.FlagSet, bool) {
	fs := newLongFlagSet("upstream policy " + action)
	switch action {
	case "show":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出本机上游覆盖策略")
	case "set":
		fs.StringVar(&opts.auto, "auto", "", "启停本机集群上游自动同步: on|off")
		fs.Func("match-role", "仅匹配指定落地角色（可重复或逗号分隔）", appendCSVFlag(&opts.matchRoles))
		fs.Func("match-region", "仅匹配指定地区缩写（可重复或逗号分隔）", appendCSVFlag(&opts.matchRegions))
		fs.Func("exclude-region", "排除指定地区缩写（可重复或逗号分隔）", appendCSVFlag(&opts.excludeRegions))
		fs.StringVar(&opts.excludeSelfRegion, "exclude-self-region", "", "是否排除同地区节点: true|false")
		fs.Func("match-tag", "匹配辅助标签（可重复或逗号分隔）", appendCSVFlag(&opts.matchTags))
		fs.Func("exclude-tag", "排除辅助标签（可重复或逗号分隔）", appendCSVFlag(&opts.excludeTags))
		fs.Func("include-peer", "仅包含指定对端节点编号（可重复或逗号分隔）", appendCSVFlag(&opts.includePeers))
		fs.Func("exclude-peer", "排除指定对端节点编号（可重复或逗号分隔）", appendCSVFlag(&opts.excludePeers))
		fs.StringVar(&opts.protocols, "protocols", "", "允许协议列表（如 vless 或 vless,hy2）")
		fs.IntVar(&opts.maxUpstreams, "max-upstreams", 0, "单机托管上游数量上限 (1-32)")
		fs.BoolVar(&opts.allowDirect, "allow-direct", false, "覆盖启用本机直出")
		fs.BoolVar(&opts.noDirect, "no-direct", false, "覆盖停用本机直出")
		fs.BoolVar(&opts.dryRun, "dry-run", false, "仅预览策略变更，不写入文件")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	default:
		return nil, false
	}
	return fs, true
}

func runUpstreamPolicyCommand(args []string, statePath string, out io.Writer) error {
	if out == nil {
		out = os.Stdout
	}
	if len(args) == 0 || args[0] == "--help" {
		_, err := fmt.Fprintln(out, "xrayctl upstream policy show [--json]\n  upstream policy set [--auto on|off] [--match-role ...] [--match-region ...] [--exclude-region ...] [--exclude-self-region=true|false] [--match-tag ...] [--exclude-tag ...] [--include-peer ...] [--exclude-peer ...] [--protocols vless|vless,hy2] [--max-upstreams 16] [--allow-direct|--no-direct] [--dry-run] [--json]")
		return err
	}
	if isSingleDashOption(args[0]) {
		return rejectShortOption(args[0])
	}
	sub := args[0]
	var opts upstreamPolicyCLIOptions
	fs, ok := buildUpstreamPolicyFlagSet(sub, &opts)
	if !ok {
		return errors.New("请使用 upstream policy show 或 upstream policy set")
	}
	if err := parseLongFlags(fs, args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("参数无效，请使用 --help 查看说明")
	}
	if opts.allowDirect && opts.noDirect {
		return errors.New("--allow-direct 与 --no-direct 互斥")
	}
	pPath := filepath.Join(meshDirForState(statePath), "local_policy.json")
	pol, err := mesh.LoadLocalPolicy(pPath)
	if err != nil {
		return err
	}
	if sub == "show" {
		if opts.jsonOutput {
			_, err = out.Write(asJSON(pol))
			return err
		}
		_, err = fmt.Fprintf(out, "本机上游策略 · auto=%t · freeze_protocols=%t · exclude_peers=%v · include_peers=%v · protocols=%v · max_upstreams=%d\n",
			pol.AutoEnabled(), pol.FreezeProtocols, pol.ExcludePeers, pol.IncludePeers, pol.Protocols, pol.MaxUpstreams)
		return err
	}
	if opts.auto != "" {
		switch strings.ToLower(opts.auto) {
		case "on", "true":
			v := true
			pol.Auto = &v
		case "off", "false":
			v := false
			pol.Auto = &v
		default:
			return errors.New("--auto 仅支持 on 或 off")
		}
	}
	if len(opts.matchRoles) > 0 {
		for i, r := range opts.matchRoles {
			norm := strings.ToLower(strings.TrimSpace(r))
			if !mesh.ValidMemberRole(norm) {
				return fmt.Errorf("无效的角色过滤 %q（支持 entry|exit|relay）", r)
			}
			opts.matchRoles[i] = norm
		}
		pol.MatchRoles = opts.matchRoles
	}
	if len(opts.matchRegions) > 0 {
		for i, r := range opts.matchRegions {
			norm := mesh.NormalizeRegion(r)
			if norm == "" {
				return fmt.Errorf("无效地区码 %q", r)
			}
			opts.matchRegions[i] = norm
		}
		pol.MatchRegions = opts.matchRegions
	}
	if len(opts.excludeRegions) > 0 {
		for i, r := range opts.excludeRegions {
			norm := mesh.NormalizeRegion(r)
			if norm == "" {
				return fmt.Errorf("无效排除地区码 %q", r)
			}
			opts.excludeRegions[i] = norm
		}
		pol.ExcludeRegions = opts.excludeRegions
	}
	if opts.excludeSelfRegion != "" {
		switch strings.ToLower(opts.excludeSelfRegion) {
		case "true":
			v := true
			pol.ExcludeSelfRegion = &v
		case "false":
			v := false
			pol.ExcludeSelfRegion = &v
		default:
			return errors.New("--exclude-self-region 仅支持 true 或 false")
		}
	}
	if len(opts.matchTags) > 0 {
		pol.MatchTags = opts.matchTags
	}
	if len(opts.excludeTags) > 0 {
		pol.ExcludeTags = opts.excludeTags
	}
	if len(opts.includePeers) > 0 {
		pol.IncludePeers = opts.includePeers
	}
	if len(opts.excludePeers) > 0 {
		pol.ExcludePeers = opts.excludePeers
	}
	if opts.protocols != "" {
		var protos []string
		for _, p := range strings.Split(opts.protocols, ",") {
			p = strings.ToLower(strings.TrimSpace(p))
			if p != mesh.ProtoVLESS && p != mesh.ProtoHy2 {
				return fmt.Errorf("不支持的协议 %q", p)
			}
			if !slices.Contains(protos, p) {
				protos = append(protos, p)
			}
		}
		pol.Protocols = protos
	}
	if opts.maxUpstreams > 0 {
		if opts.maxUpstreams > mesh.MaxUpstreamsHardCap {
			return fmt.Errorf("--max-upstreams 最大为 %d", mesh.MaxUpstreamsHardCap)
		}
		pol.MaxUpstreams = opts.maxUpstreams
	}
	if opts.allowDirect {
		v := true
		pol.AllowDirect = &v
	} else if opts.noDirect {
		v := false
		pol.AllowDirect = &v
	}
	if !opts.dryRun {
		if err := mesh.SaveLocalPolicy(pPath, pol); err != nil {
			return err
		}
		_ = mesh.TouchSyncTrigger(meshDirForState(statePath), "local-policy-updated")
	}
	if opts.jsonOutput {
		_, err = out.Write(asJSON(object{"dry_run": opts.dryRun, "policy": pol}))
		return err
	}
	prefix := "已更新本机上游策略"
	if opts.dryRun {
		prefix = "预览 · 本机上游策略（未写入）"
	}
	_, err = fmt.Fprintf(out, "%s · auto=%t · exclude_peers=%v · protocols=%v\n", prefix, pol.AutoEnabled(), pol.ExcludePeers, pol.Protocols)
	return err
}

// --- list --cluster & export --cluster ---

func requireControlPlaneRootTrust(meshDir, errMsg string) (mesh.RootTrust, mesh.AgentIdentity, error) {
	trust, err := mesh.LoadRootTrust(meshDir)
	if err != nil {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, fmt.Errorf("%s（%w）", errMsg, err)
	}
	if !trust.IsControlPlane {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, errors.New(errMsg)
	}
	id, err := mesh.LoadAgentIdentity(meshDir)
	if err != nil {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, fmt.Errorf("%s（%w）", errMsg, err)
	}
	id.ClusterID = trust.ClusterID
	id.NodeID = trust.NodeID
	id.IsControlPlane = trust.IsControlPlane
	id.CACertPEM = trust.CACertPEM
	return trust, id, nil
}

func collectActivePublishedRoutes(recs []mesh.ClusterNodeRecord, revoked []string) []mesh.PublishedRoute {
	sortedRecs := slices.Clone(recs)
	slices.SortFunc(sortedRecs, func(a, b mesh.ClusterNodeRecord) int {
		return strings.Compare(a.NodeID, b.NodeID)
	})
	var routes []mesh.PublishedRoute
	for _, rec := range sortedRecs {
		if rec.Role == mesh.RoleNone || (rec.LeaseState != mesh.LeaseReady && rec.LeaseState != mesh.LeaseSuspect) {
			continue
		}
		for _, pr := range rec.Status.PublishedRoutes {
			if pr.Host == "" || pr.Port <= 0 || pr.Port > 65535 {
				continue
			}
			// Never allow one node to publish or spoof another node's routes.
			if pr.EntryNodeID != rec.NodeID {
				continue
			}
			if pr.ExitKind == "mesh" {
				if _, exitRevoked := slices.BinarySearch(revoked, pr.ExitKey); exitRevoked {
					continue
				}
			}
			pr.EntryNodeName = rec.NodeName
			pr.EntryRole = rec.Role
			routes = append(routes, pr)
		}
	}
	mesh.SortPublishedRoutes(routes)
	mesh.DisambiguateDisplayNames(routes)
	return routes
}

func showClusterList(statePath, subFilter, nodeFilter, roleFilter string, jsonOutput bool, out io.Writer) error {
	meshDir := meshDirForState(statePath)
	if _, _, err := requireControlPlaneRootTrust(meshDir, "--cluster 仅可在控制机上执行"); err != nil {
		return err
	}
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
	if err != nil {
		return err
	}
	revoked, err := mesh.RevokedIDs(meshDir)
	if err != nil {
		return err
	}
	st := cpSrv.StateSnapshot()
	recs := mesh.ManagedRecords(st, revoked)
	compiled := cpSrv.CompiledSnapshot()
	type publicClusterRoute struct {
		EntryNodeName string `json:"entry_node"`
		EntryRole     string `json:"entry_role"`
		EntryProtocol string `json:"entry_protocol"`
		ExitKind      string `json:"exit_kind"`
		ExitNodeName  string `json:"exit_node,omitempty"`
		ExitProtocol  string `json:"exit_protocol"`
		DisplayName   string `json:"display_name"`
		Host          string `json:"host"`
		Port          int    `json:"port"`
	}
	type subListView struct {
		Name        string               `json:"name"`
		Format      string               `json:"format"`
		SubRevision string               `json:"sub_revision"`
		Desired     int                  `json:"desired"`
		Missing     []string             `json:"missing,omitempty"`
		Routes      []publicClusterRoute `json:"routes"`
	}

	var subs []subListView
	if len(compiled.SubOrder) > 0 {
		for _, name := range compiled.SubOrder {
			if subFilter != "" && name != subFilter {
				continue
			}
			csub := compiled.Subscriptions[name]
			if !csub.Spec.IsEnabled() {
				continue
			}
			agg, err := mesh.AggregateSubscription(csub, recs)
			if err != nil {
				return err
			}
			view := subListView{
				Name: name, Format: agg.Format, SubRevision: agg.SubRevision,
				Desired: agg.DesiredCount, Missing: agg.MissingRoutes,
				Routes: make([]publicClusterRoute, 0, len(agg.Routes)),
			}
			for _, r := range agg.Routes {
				if nodeFilter != "" && !strings.EqualFold(r.EntryNodeName, nodeFilter) {
					continue
				}
				if roleFilter != "" && !strings.EqualFold(r.EntryRole, roleFilter) {
					continue
				}
				view.Routes = append(view.Routes, publicClusterRoute{
					EntryNodeName: r.EntryNodeName, EntryRole: r.EntryRole, EntryProtocol: r.EntryProtocol,
					ExitKind: r.ExitKind, ExitNodeName: r.ExitNodeName, ExitProtocol: r.ExitProtocol,
					DisplayName: r.DisplayName, Host: r.Host, Port: r.Port,
				})
			}
			subs = append(subs, view)
		}
	} else {
		// No cluster.yaml yet: list all verified routes published across active non-revoked nodes.
		all := collectActivePublishedRoutes(recs, revoked)
		view := subListView{Name: "all", Format: "uri", Routes: make([]publicClusterRoute, 0, len(all))}
		for _, r := range all {
			if nodeFilter != "" && !strings.EqualFold(r.EntryNodeName, nodeFilter) {
				continue
			}
			if roleFilter != "" && !strings.EqualFold(r.EntryRole, roleFilter) {
				continue
			}
			view.Routes = append(view.Routes, publicClusterRoute{
				EntryNodeName: r.EntryNodeName, EntryRole: r.EntryRole, EntryProtocol: r.EntryProtocol,
				ExitKind: r.ExitKind, ExitNodeName: r.ExitNodeName, ExitProtocol: r.ExitProtocol,
				DisplayName: r.DisplayName, Host: r.Host, Port: r.Port,
			})
		}
		subs = append(subs, view)
	}
	if jsonOutput {
		_, err = out.Write(asJSON(object{"cluster_id": st.ClusterID, "subscriptions": subs}))
		return err
	}
	for _, s := range subs {
		fmt.Fprintf(out, "订阅 %s (%s) · 生效 %d/%d · rev=%s\n", s.Name, s.Format, len(s.Routes), s.Desired, shortHash(s.SubRevision))
		for _, r := range s.Routes {
			exit := "直出"
			if r.ExitNodeName != "" {
				exit = fmt.Sprintf("%s(%s)", r.ExitNodeName, r.ExitProtocol)
			}
			fmt.Fprintf(out, "  %-6s %-5s %s:%d → %-12s · %s\n", r.EntryNodeName, r.EntryProtocol, r.Host, r.Port, exit, r.DisplayName)
		}
	}
	return nil
}

func exportCluster(statePath, subName, format, protocolFilter, outPath string, stdout io.Writer) error {
	meshDir := meshDirForState(statePath)
	if _, _, err := requireControlPlaneRootTrust(meshDir, "export --cluster 仅可在控制机上执行"); err != nil {
		return err
	}
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
	if err != nil {
		return err
	}
	revoked, err := mesh.RevokedIDs(meshDir)
	if err != nil {
		return err
	}
	st := cpSrv.StateSnapshot()
	recs := mesh.ManagedRecords(st, revoked)
	compiled := cpSrv.CompiledSnapshot()

	var routes []mesh.PublishedRoute
	effectiveFormat := strings.ToLower(strings.TrimSpace(format))

	if subName != "" {
		csub, ok := compiled.Subscriptions[subName]
		if !ok {
			return fmt.Errorf("未找到集群订阅 %q", subName)
		}
		agg, err := mesh.AggregateSubscription(csub, recs)
		if err != nil {
			return err
		}
		routes = agg.Routes
		if effectiveFormat == "" {
			effectiveFormat = agg.Format
		}
	} else if len(compiled.SubOrder) > 0 {
		// Combine and deduplicate across all enabled subscriptions.
		seenSem := map[mesh.SemanticRouteKey]bool{}
		seenConn := map[string]bool{}
		for _, name := range compiled.SubOrder {
			csub := compiled.Subscriptions[name]
			if !csub.Spec.IsEnabled() {
				continue
			}
			agg, err := mesh.AggregateSubscription(csub, recs)
			if err != nil {
				return err
			}
			for _, r := range agg.Routes {
				connKey := r.EntryNodeID + "|" + r.ConnectionFingerprint()
				if seenSem[r.SemanticKey()] || seenConn[connKey] {
					continue
				}
				seenSem[r.SemanticKey()] = true
				seenConn[connKey] = true
				routes = append(routes, r)
			}
		}
		mesh.SortPublishedRoutes(routes)
		mesh.DisambiguateDisplayNames(routes)
	} else {
		routes = collectActivePublishedRoutes(recs, revoked)
	}

	if protocolFilter != "" {
		var filtered []mesh.PublishedRoute
		for _, r := range routes {
			if r.EntryProtocol == protocolFilter {
				filtered = append(filtered, r)
			}
		}
		routes = filtered
	}
	if len(routes) == 0 {
		return errors.New("没有匹配的可导出集群有效线路")
	}
	if effectiveFormat == "" {
		effectiveFormat = "uri"
	}
	data, err := mesh.RenderPublishedRoutes(effectiveFormat, routes)
	if err != nil {
		return err
	}
	if outPath == "" {
		if stdout == nil {
			stdout = os.Stdout
		}
		_, err = stdout.Write(data)
		return err
	}
	return writeAtomic(outPath, data, 0600, false)
}

// --- doctor local mesh checks & doctor --cluster ---

func (d deployment) appendLocalMeshChecks(statePath string, r *diagnosis) error {
	meshDir := meshDirForState(statePath)
	_, trustStatErr := os.Lstat(filepath.Join(meshDir, "root_trust.json"))
	_, idStatErr := os.Lstat(filepath.Join(meshDir, "agent", "identity.json"))
	if os.IsNotExist(trustStatErr) && os.IsNotExist(idStatErr) {
		return nil // Not joined to any mesh; standalone mode 100% unchanged!
	}
	var meshErr error
	trust, trustErr := mesh.LoadRootTrust(meshDir)
	r.check("mesh_root_trust", trustErr == nil, "集群根信任锚 (root_trust.json)", "检查 root_trust.json 权限 (0600 root:root) 与完整性")
	if trustErr != nil {
		return trustErr
	}
	if trust.IsControlPlane {
		check := securityAuditCheck(meshDir)
		r.Checks = append(r.Checks, check)
		if check.Status == "fail" {
			meshErr = errors.Join(meshErr, errors.New(check.Message))
		}
	}
	ms := defaultMeshSystemd()
	if d.service.unit == "" || filepath.Dir(d.service.unit) != "/etc/systemd/system" {
		// In unit tests with mock deployment, avoid invoking real host systemctl.
		ms.ctl = nil
	}
	if ms.ctl != nil {
		ag := ms.inspectUnit(meshAgentUnit)
		r.check("mesh_agent", ag.Active, "集群守护进程 "+meshAgentUnit, "查看 journalctl -u "+meshAgentUnit)
		if !ag.Active {
			meshErr = errors.Join(meshErr, errors.New("xrayctl-mesh.service 未运行"))
		} else if _, changed := ms.agentBinary(ag.mainPID); changed {
			r.check("mesh_agent_binary", false, "运行中的 Agent 与已安装的 CLI 不一致", agentUpgradeHint)
			meshErr = errors.Join(meshErr, errors.New("Agent 可执行文件已更新，服务仍在使用旧文件"))
		}
		syncPathSt := ms.inspectUnit(meshSyncPath)
		syncTimerSt := ms.inspectUnit(meshSyncTimer)
		guardErr := ms.checkStaticGuard()
		run, guardCheck := ms.staticGuardExecution()
		r.StaticGuardExecution = &run
		r.Checks = append(r.Checks, guardCheck)
		if guardCheck.Status == "fail" {
			meshErr = errors.Join(meshErr, errors.New(guardCheck.Message))
		}
		syncOK := syncPathSt.Active && syncTimerSt.Active && guardErr == nil
		r.check("mesh_sync", syncOK, "集群协调与静态授权到期检查", "检查 xrayctl-sync.path、xrayctl-sync.timer 和 xrayctl-static-guard.timer，升级后执行 upstream sync --apply")
		if !syncPathSt.Active || !syncTimerSt.Active {
			meshErr = errors.Join(meshErr, errors.New("集群协调触发器未激活"))
		}
		meshErr = errors.Join(meshErr, guardErr)
	}
	trust, id, spec, err := loadVerifiedMeshTrustAndSpec(meshDir, time.Now().UTC())
	if err != nil {
		r.check("mesh_identity", false, "集群节点身份或签名目标无效", "检查 agent/identity.json 与 agent/spec.json")
		r.check("spec_converged", false, "无法确认集群配置生效", "检查节点身份和控制面签名")
		return errors.Join(meshErr, err)
	}
	status, statusErr := mesh.LoadAgentStatus(meshDir)
	statusValid := statusErr == nil && status.NodeID == id.NodeID && status.NodeName == id.NodeName && status.Role == spec.Role
	if !statusValid {
		meshErr = errors.Join(meshErr, errors.New("节点状态缺失、损坏或身份不一致"), statusErr)
	}
	if status.EgressMode != "" {
		r.check("mesh_egress_mode", status.EgressMode != mesh.EgressBlocked, fmt.Sprintf("集群实际出口模式 (%s)", status.EgressMode), "当前全部上游不可用且策略禁止直出，请检查上游节点连通性")
		if status.EgressMode == mesh.EgressBlocked {
			meshErr = errors.Join(meshErr, errors.New("集群出口已阻断"))
		}
	}
	converged := statusValid && status.EgressMode != mesh.EgressBlocked &&
		mesh.EvaluateNodePhase(mesh.ClusterNodeRecord{LeaseState: mesh.LeaseReady, DesiredSpec: spec, Status: status}) == mesh.PhaseConverged
	r.check("spec_converged", converged, fmt.Sprintf("集群配置生效对齐 (applied=%d/desired=%d, phase=%s)", status.AppliedGen, spec.DesiredGen, status.SyncPhase), "运行 xrayctl upstream sync --apply 或查看 mesh events")
	if !converged {
		meshErr = errors.Join(meshErr, errors.New("节点集群配置尚未收敛"))
	}
	exp, certErr := mesh.VerifyAgentCertificate(id, trust, time.Now().UTC())
	certLabel := "集群 mTLS 节点证书"
	if certErr == nil {
		certLabel += "（到期时间 " + exp.Format(time.RFC3339) + "）"
	}
	r.check("mesh_cert", certErr == nil, certLabel, "检查节点身份、证书与私钥是否匹配，并确认控制机连接和续签状态")
	if certErr != nil {
		meshErr = errors.Join(meshErr, certErr)
	}
	return meshErr
}

type clusterDoctorReport struct {
	StaticGuardExecution *staticGuardRun     `json:"static_guard_execution,omitempty"`
	OK                   bool                `json:"ok"`
	ClusterID            string              `json:"cluster_id"`
	Checks               []diagnosticCheck   `json:"checks"`
	Rollout              mesh.RolloutSummary `json:"rollout"`
}

func runClusterDoctor(statePath string, jsonOutput bool, out io.Writer) error {
	if out == nil {
		out = os.Stdout
	}
	meshDir := meshDirForState(statePath)
	trust, _, err := requireControlPlaneRootTrust(meshDir, "doctor --cluster 仅可在集群控制机上执行")
	if err != nil {
		return err
	}
	revoked, revErr := mesh.RevokedIDs(meshDir)
	// A broken declaration or revocation list must still yield a structured
	// diagnosis, without counting any unverified targets as converged.
	rollout := mesh.RolloutSummary{ClusterID: trust.ClusterID}
	var view clusterView
	var metaErr, stateErr error
	if revErr == nil {
		view, stateErr = (meshRuntime{statePath: statePath}).observeCluster()
		if stateErr == nil {
			rollout, metaErr = view.RolloutSummary, view.subMetaErr
		}
	}

	rep := clusterDoctorReport{
		OK:        true,
		ClusterID: trust.ClusterID,
		Rollout:   rollout,
	}
	addCheck := func(cid string, pass bool, msg, hint string) {
		item := diagnosticCheck{ID: cid, Status: "pass", Message: msg}
		if !pass {
			item.Status = "fail"
			item.Message += "，" + hint
			rep.OK = false
		}
		rep.Checks = append(rep.Checks, item)
	}

	// SEC-03 & SEC-05: Verify root trust anchor and CRL (revoked.json + backup) integrity.
	_, trustErr := mesh.LoadRootTrust(meshDir)
	addCheck("root_trust_integrity", trustErr == nil, "控制机根信任锚 (root_trust.json) 完整性", "检查 root_trust.json 权限与内容")
	_, keysErr := mesh.LoadControlKeys(meshDir)
	addCheck("control_keys", keysErr == nil, "控制机 TLS 与配置签名密钥", "检查控制面密钥及证书有效期")
	if stateErr != nil {
		addCheck("cluster_declaration", false, "集群声明或节点授权不可用", "请检查 cluster.yaml、当前修订与节点签名")
	}

	revokedPath := filepath.Join(meshDir, "revoked.json")
	backup, bakErr := mesh.LoadRevokedBackup(revokedPath)
	backupIDs := make([]string, 0, len(backup.Revoked))
	for _, rec := range backup.Revoked {
		backupIDs = append(backupIDs, rec.NodeID)
	}
	slices.Sort(backupIDs)
	crlOK := revErr == nil && bakErr == nil && slices.Equal(revoked, backupIDs)
	crlMsg := fmt.Sprintf("节点吊销列表 (revoked.json) 与备份完整性（已吊销 %d 个节点）", len(revoked))
	if revErr != nil {
		crlMsg = "节点吊销列表缺失或损坏: " + mesh.SanitizeMessage(revErr.Error())
	} else if !crlOK {
		crlMsg = "节点吊销列表受控备份 (revoked.json.bak) 不可用或与当前吊销节点不一致"
	}
	addCheck("crl_integrity", crlOK, crlMsg, "请检查 revoked.json 及 0600 备份并复核最新吊销状态，切勿以空列表覆盖")

	if metaErr != nil {
		addCheck("substore_meta_integrity", false, "订阅发布状态元数据 (subscriptions/meta.json) 损坏", "检查 subscriptions/meta.json 并重新执行 mesh sub sync --apply")
	}

	nodesHealthy := stateErr == nil && revErr == nil && rollout.TotalNodes > 0 && rollout.OfflineCnt == 0 && rollout.FailedCnt == 0
	addCheck("cluster_leases", nodesHealthy,
		fmt.Sprintf("全网节点存活与同步健康 (%d/%d Converged, Offline=%d, Failed=%d)", rollout.ConvergedCnt, rollout.TotalNodes, rollout.OfflineCnt, rollout.FailedCnt),
		"使用 xrayctl mesh nodes 与 mesh node describe 定位异常节点")

	allConverged := rollout.PendingCnt == 0 && rollout.ApplyingCnt == 0 && rollout.DegradedCnt == 0 && nodesHealthy
	addCheck("cluster_convergence", allConverged,
		fmt.Sprintf("全网声明式配置收敛 (gen=%d)", rollout.DesiredGen),
		"查看 xrayctl mesh rollout status 与 mesh events")

	subOK := stateErr == nil && revErr == nil && metaErr == nil
	var subIssues []string
	for _, sub := range rollout.Subscriptions {
		if !sub.Enabled {
			continue
		}
		if len(sub.Missing) > 0 {
			subOK = false
			subIssues = append(subIssues, fmt.Sprintf("%s 缺少 %d 条线路", sub.Name, len(sub.Missing)))
		}
		if sub.PublishState == mesh.SubStateHeld {
			subOK = false
			subIssues = append(subIssues, fmt.Sprintf("%s 已触发发布保护暂缓推送", sub.Name))
		}
		if sub.SnapshotSynced != nil && !*sub.SnapshotSynced {
			subOK = false
			subIssues = append(subIssues, fmt.Sprintf("%s 本地快照偏离", sub.Name))
		}
		if sub.LastError != "" {
			subOK = false
			subIssues = append(subIssues, fmt.Sprintf("%s 推送失败", sub.Name))
		}
		if !sub.Synced {
			subOK = false
		}
	}
	subMsg := fmt.Sprintf("外部 Sub-Store 订阅一致性 (%d 份订阅)", len(rollout.Subscriptions))
	if len(subIssues) > 0 {
		subMsg += " · " + strings.Join(subIssues, "; ")
	}
	addCheck("substore_consistency", subOK, subMsg, "运行 xrayctl mesh sub diff 与 mesh sub sync --apply")
	if stateErr == nil && revErr == nil {
		compat := buildClusterDoctorUpgradeCheck(statePath, meshDir, view)
		if compat.Status == "fail" {
			rep.OK = false
		}
		rep.Checks = append(rep.Checks, compat)
	}
	rep.Rollout.Converged = rep.OK && rollout.Converged
	// Local diagnostics affect doctor status independently of rollout convergence.
	audit := securityAuditCheck(meshDir)
	rep.Checks = append(rep.Checks, audit)
	if audit.Status == "fail" {
		rep.OK = false
	}
	if statePath == defaultState {
		run, guardCheck := defaultMeshSystemd().staticGuardExecution()
		rep.StaticGuardExecution = &run
		rep.Checks = append(rep.Checks, guardCheck)
		if guardCheck.Status == "fail" {
			rep.OK = false
		}
	}

	if jsonOutput {
		if _, err := out.Write(asJSON(rep)); err != nil {
			return err
		}
	} else {
		labels := map[string]string{"pass": "通过", "fail": "失败", "skipped": "未确认", "warn": "告警"}
		fmt.Fprintf(out, "集群巡检 · ClusterID %s · gen=%d\n", rep.ClusterID, rollout.DesiredGen)
		for _, c := range rep.Checks {
			fmt.Fprintf(out, "[%s] %s\n", labels[c.Status], c.Message)
		}
		_ = writeRolloutText(out, rollout)
	}
	if !rep.OK {
		return errors.New("集群巡检未通过，请查看失败的检查项")
	}
	return nil
}
