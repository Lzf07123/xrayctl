package mesh

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const upgradeCertWarnWindow = 7 * 24 * time.Hour

// ParseSemver parses a CLI version (e.g. "v1.11.1", "v1.12") or Xray-core
// version (e.g. "26.12.22") matching cliVersionPattern or coreVersionPattern.
func ParseSemver(v string) (major, minor, patch int, ok bool) {
	if !cliVersionPattern.MatchString(v) && !coreVersionPattern.MatchString(v) {
		return 0, 0, 0, false
	}
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return 0, 0, 0, false
	}
	if len(parts) == 3 {
		pat, err3 := strconv.Atoi(parts[2])
		if err3 != nil {
			return 0, 0, 0, false
		}
		return maj, min, pat, true
	}
	return maj, min, 0, true
}

// CompareVersion compares two CLI versions or two Xray-core version strings
// using ParseSemver. Cross-family comparisons (CLI vs core) return ok=false.
func CompareVersion(a, b string) (int, bool) {
	if strings.HasPrefix(a, "v") != strings.HasPrefix(b, "v") {
		return 0, false
	}
	majA, minA, patA, okA := ParseSemver(a)
	majB, minB, patB, okB := ParseSemver(b)
	if !okA || !okB {
		return 0, false
	}
	if c := cmp.Compare(majA, majB); c != 0 {
		return c, true
	}
	if c := cmp.Compare(minA, minB); c != 0 {
		return c, true
	}
	return cmp.Compare(patA, patB), true
}

// StaticVaultInspection summarizes static-vault encryption status and missing
// recipient key bindings without exposing any stored credentials or ciphertexts.
type StaticVaultInspection struct {
	Present           bool     `json:"present"`
	Encrypted         bool     `json:"encrypted"`
	LegacyPlain       bool     `json:"legacy_plain"`
	MissingStaticKeys []string `json:"missing_static_keys,omitempty"`
	Error             string   `json:"error,omitempty"`
}

// InspectStaticVault inspects static-vault.json / static-vault.key and reports
// active entry/relay node names lacking a valid static.key binding in vault.
func InspectStaticVault(meshDir string, records []ClusterNodeRecord) StaticVaultInspection {
	var consumers []ClusterNodeRecord
	for _, rec := range records {
		if rec.LeaseState != LeaseRemoved && rec.LeaseState != LeaseDraining && CanConsumeUpstreams(rec.Role) {
			consumers = append(consumers, rec)
		}
	}
	allConsumerNames := func() []string {
		names := make([]string, 0, len(consumers))
		for _, rec := range consumers {
			names = append(names, rec.NodeName)
		}
		return sanitizeUniqueSorted(names)
	}

	if noStaticVault(meshDir) {
		return StaticVaultInspection{MissingStaticKeys: allConsumerNames()}
	}

	v, err := readVault(meshDir)
	defer func() {
		clear(v.Secrets)
		for id, m := range v.Members {
			clear(m.Key)
			clear(m.Box)
			v.Members[id] = m
		}
		clear(v.Members)
	}()
	if err != nil {
		return StaticVaultInspection{
			Present:           true,
			MissingStaticKeys: allConsumerNames(),
			Error:             SanitizeMessage(err.Error()),
		}
	}

	var missing []string
	for _, rec := range consumers {
		b, ok := v.Members[rec.NodeID]
		if !ok || b.Withdrawn || len(b.Key) != 32 || b.Name != rec.NodeName {
			missing = append(missing, rec.NodeName)
		}
	}
	return StaticVaultInspection{
		Present:           true,
		Encrypted:         !v.legacy,
		LegacyPlain:       v.legacy,
		MissingStaticKeys: sanitizeUniqueSorted(missing),
	}
}

// UpgradePreflightInput supplies the control-plane and cluster snapshot used by
// EvaluateUpgradePreflight.
type UpgradePreflightInput struct {
	Now                    time.Time              `json:"now"`
	ClusterID              string                 `json:"cluster_id"`
	ControlPlaneID         string                 `json:"control_plane_id"`
	ControlPlaneSoftware   SoftwareVersion        `json:"control_plane_software"`
	TargetVersion          string                 `json:"target_version"`
	TargetCoreVersion      string                 `json:"target_core_version"`
	Spec                   *ClusterSpec           `json:"spec,omitempty"`
	State                  ClusterState           `json:"state"`
	Records                []ClusterNodeRecord    `json:"records"`
	Compiled               CompiledCluster        `json:"compiled"`
	SubMeta                map[string]SubPushMeta `json:"sub_meta,omitempty"`
	SubMetaErr             error                  `json:"-"`
	RouteReport            ClusterRouteReport     `json:"route_report"`
	ControlKeysReady       bool                   `json:"control_keys_ready"`
	ControlKeysValid       bool                   `json:"control_keys_valid"`
	ControlKeysErr         string                 `json:"control_keys_err,omitempty"`
	ControlCertExpiresAt   time.Time              `json:"control_cert_expires_at,omitzero"`
	StaticVaultEncrypted   bool                   `json:"static_vault_encrypted"`
	StaticVaultLegacyPlain bool                   `json:"static_vault_legacy_plain"`
	StaticVaultPresent     bool                   `json:"static_vault_present"`
	StaticVaultErr         string                 `json:"static_vault_err,omitempty"`
	MissingStaticKeys      []string               `json:"missing_static_keys,omitempty"`
	StaticGuardEnabled     bool                   `json:"static_guard_enabled"`
	StaticCleanup          []StaticCleanup        `json:"static_cleanup,omitempty"`
	PendingFiles           []string               `json:"pending_files,omitempty"`
	RevokedIDs             []string               `json:"revoked_ids,omitempty"`
}

// UpgradePreflightCheck represents one structured compatibility or readiness check.
type UpgradePreflightCheck struct {
	ID            string   `json:"id"`
	Status        string   `json:"status"`   // "pass" | "warn" | "fail"
	Severity      string   `json:"severity"` // "pass" | "warn" | "critical"
	Message       string   `json:"message"`
	Remediation   string   `json:"remediation,omitempty"`
	AffectedNodes []string `json:"affected_nodes,omitempty"`
}

// UpgradeNodeCapabilities summarizes v1.11+/v1.12 security and observability capabilities on a node.
type UpgradeNodeCapabilities struct {
	HasExitProof         bool `json:"has_exit_proof"`
	HasRouteObservations bool `json:"has_route_observations"`
	HasStaticKey         bool `json:"has_static_key"`
}

// UpgradePreflightNode summarizes per-node version skew, warnings, and upgrade blockers.
type UpgradePreflightNode struct {
	NodeID            string                  `json:"node_id"`
	NodeName          string                  `json:"node_name"`
	Role              string                  `json:"role"`
	LeaseState        LeaseState              `json:"lease_state"`
	Drained           bool                    `json:"drained,omitempty"`
	Phase             SyncPhase               `json:"phase"`
	Software          SoftwareVersion         `json:"software"`
	AgentSoftware     SoftwareVersion         `json:"agent_software"`
	AgentMismatch     bool                    `json:"agent_mismatch"`
	TargetWarning     string                  `json:"target_warning,omitempty"`
	CLIComparison     string                  `json:"cli_comparison"`
	CoreComparison    string                  `json:"core_comparison"`
	NeedsAgentRestart bool                    `json:"needs_agent_restart"`
	NeedsCoreUpgrade  bool                    `json:"needs_core_upgrade"`
	Capabilities      UpgradeNodeCapabilities `json:"capabilities"`
	Warnings          []string                `json:"warnings,omitempty"`
	Blockers          []string                `json:"blockers,omitempty"`
}

// UpgradeVersionSkew aggregates CLI, Agent, and Core version skew counts across managed nodes.
type UpgradeVersionSkew struct {
	Total         int `json:"total"`
	Matching      int `json:"matching"`
	Older         int `json:"older"`
	Newer         int `json:"newer"`
	Unknown       int `json:"unknown"`
	AgentMismatch int `json:"agent_mismatch"`
	CoreMismatch  int `json:"core_mismatch"`
}

// UpgradePreflightReport is the full mixed-version upgrade compatibility assessment.
type UpgradePreflightReport struct {
	OK                bool                    `json:"ok"`
	ReadyForUpgrade   bool                    `json:"ready_for_upgrade"`
	GeneratedAt       time.Time               `json:"generated_at"`
	ClusterID         string                  `json:"cluster_id"`
	TargetVersion     string                  `json:"target_version"`
	TargetCoreVersion string                  `json:"target_core_version"`
	VersionSkew       UpgradeVersionSkew      `json:"version_skew"`
	Checks            []UpgradePreflightCheck `json:"checks"`
	Nodes             []UpgradePreflightNode  `json:"nodes"`
	BlockingReasons   []string                `json:"blocking_reasons,omitempty"`
	Warnings          []string                `json:"warnings,omitempty"`
}

// EvaluateUpgradePreflight evaluates mixed-version upgrade compatibility and
// migration readiness across the control plane, data-plane nodes, static
// bindings, and Sub-Store metadata without mutating cluster state.
func EvaluateUpgradePreflight(in UpgradePreflightInput) UpgradePreflightReport {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cpSW := in.ControlPlaneSoftware.Validated()
	targetVer := SanitizeMessage(firstNonEmpty(strings.TrimSpace(in.TargetVersion), cpSW.Version))
	targetCore := SanitizeMessage(firstNonEmpty(strings.TrimSpace(in.TargetCoreVersion), cpSW.CoreVersion))
	clusterID := SanitizeMessage(firstNonEmpty(in.ClusterID, in.State.ClusterID, in.Compiled.ClusterID))

	revokedSet := make(map[string]bool, len(in.RevokedIDs))
	for _, id := range in.RevokedIDs {
		if id != "" {
			revokedSet[id] = true
		}
	}
	records := activeUpgradeRecords(in, revokedSet)
	cpID, cpName := resolveControlPlaneNode(in.ControlPlaneID, records)

	missingKeySet := make(map[string]bool, len(in.MissingStaticKeys))
	for _, name := range in.MissingStaticKeys {
		if clean := SanitizeMessage(name); clean != "" {
			missingKeySet[clean] = true
		}
	}
	hasStaticRules, matchedStaticIDs := detectStaticRuleTargets(in, records)

	ctx := preflightEvalContext{
		in:                in,
		now:               now,
		cpID:              cpID,
		cpName:            cpName,
		cpSoftware:        cpSW,
		targetVersion:     targetVer,
		targetCoreVersion: targetCore,
		records:           records,
		revokedSet:        revokedSet,
		missingKeySet:     missingKeySet,
		hasStaticRules:    hasStaticRules,
		matchedStaticIDs:  matchedStaticIDs,
		vaultReadable:     in.StaticVaultEncrypted || in.StaticVaultLegacyPlain,
	}

	nodes, skew := ctx.evaluateNodes()
	checks := []UpgradePreflightCheck{
		ctx.checkControlKeys(),
		ctx.checkPendingTransactions(nodes),
		ctx.checkClusterHealthBaseline(nodes),
		ctx.checkControlPlaneDowntimeWindow(),
		ctx.checkMemberAgentSkew(nodes),
		ctx.checkCoreVersionSkew(nodes),
		ctx.checkExitEndpointsProof(),
		ctx.checkStaticBindingsAndVault(),
		ctx.checkSubStoreMetaCompatibility(),
		ctx.checkRouteObservationCoverage(),
	}

	var blockingReasons, warnings []string
	for i := range checks {
		checks[i] = sanitizeCheck(checks[i])
		summary := SanitizeMessage(fmt.Sprintf("[%s] %s", checks[i].ID, checks[i].Message))
		switch {
		case checks[i].Status == "fail" || checks[i].Severity == "critical":
			blockingReasons = append(blockingReasons, summary)
		case checks[i].Status == "warn":
			warnings = append(warnings, summary)
		}
	}

	ok := len(blockingReasons) == 0
	return UpgradePreflightReport{
		OK:                ok,
		ReadyForUpgrade:   ok,
		GeneratedAt:       now,
		ClusterID:         clusterID,
		TargetVersion:     targetVer,
		TargetCoreVersion: targetCore,
		VersionSkew:       skew,
		Checks:            checks,
		Nodes:             nodes,
		BlockingReasons:   blockingReasons,
		Warnings:          warnings,
	}
}

type preflightEvalContext struct {
	in                UpgradePreflightInput
	now               time.Time
	cpID              string
	cpName            string
	cpSoftware        SoftwareVersion
	targetVersion     string
	targetCoreVersion string
	records           []ClusterNodeRecord
	revokedSet        map[string]bool
	missingKeySet     map[string]bool
	hasStaticRules    bool
	matchedStaticIDs  map[string]bool
	vaultReadable     bool
}

func preflightPass(id, msg string) UpgradePreflightCheck {
	return UpgradePreflightCheck{ID: id, Status: "pass", Severity: "pass", Message: msg}
}

func preflightIssue(id, status, msg, remediation string, affected []string) UpgradePreflightCheck {
	sev := status
	if status == "fail" {
		sev = "critical"
	}
	return UpgradePreflightCheck{
		ID:            id,
		Status:        status,
		Severity:      sev,
		Message:       msg,
		Remediation:   remediation,
		AffectedNodes: affected,
	}
}

func activeUpgradeRecords(in UpgradePreflightInput, revokedSet map[string]bool) []ClusterNodeRecord {
	source := in.Records
	if len(source) == 0 && len(in.State.Nodes) > 0 {
		source = make([]ClusterNodeRecord, 0, len(in.State.Nodes))
		for _, rec := range in.State.Nodes {
			source = append(source, rec)
		}
	}
	records := make([]ClusterNodeRecord, 0, len(source))
	for _, rec := range source {
		if _, deleted := in.State.DeletedNodeIDs[rec.NodeID]; deleted {
			continue
		}
		if revokedSet[rec.NodeID] || rec.LeaseState == LeaseRemoved || rec.LeaseState == LeaseDraining {
			continue
		}
		records = append(records, rec)
	}
	slices.SortFunc(records, func(a, b ClusterNodeRecord) int {
		if a.NodeName == b.NodeName {
			return strings.Compare(a.NodeID, b.NodeID)
		}
		return strings.Compare(a.NodeName, b.NodeName)
	})
	return records
}

func resolveControlPlaneNode(explicitID string, records []ClusterNodeRecord) (id, name string) {
	for _, rec := range records {
		if (explicitID != "" && rec.NodeID == explicitID) || (explicitID == "" && rec.IsControlPlane) {
			return rec.NodeID, rec.NodeName
		}
	}
	return explicitID, ""
}

func detectStaticRuleTargets(in UpgradePreflightInput, records []ClusterNodeRecord) (bool, map[string]bool) {
	matched := make(map[string]bool)
	hasRules := false
	for id, ns := range in.Compiled.NodeSpecs {
		if len(ns.StaticUpstreams) > 0 {
			hasRules, matched[id] = true, true
		}
	}
	for _, rec := range records {
		if len(rec.DesiredSpec.StaticUpstreams) > 0 {
			hasRules, matched[rec.NodeID] = true, true
		}
	}
	if in.Spec != nil {
		for _, sub := range in.Spec.Subscriptions {
			if !sub.IsEnabled() {
				continue
			}
			for _, rule := range sub.Routes {
				if !strings.EqualFold(strings.TrimSpace(rule.Kind), "static") {
					continue
				}
				hasRules = true
				for _, rec := range records {
					if CanConsumeUpstreams(rec.Role) && matchesSelector(rec, rule.Entry) {
						matched[rec.NodeID] = true
					}
				}
			}
		}
	}
	return hasRules, matched
}

func (c preflightEvalContext) isControlPlane(rec ClusterNodeRecord) bool {
	return (c.cpID != "" && rec.NodeID == c.cpID) || rec.IsControlPlane
}

func (c preflightEvalContext) evaluateNodes() ([]UpgradePreflightNode, UpgradeVersionSkew) {
	nodes := make([]UpgradePreflightNode, 0, len(c.records))
	skew := UpgradeVersionSkew{Total: len(c.records)}
	for _, rec := range c.records {
		node := c.evaluateNode(rec)
		switch node.CLIComparison {
		case "match":
			skew.Matching++
		case "older":
			skew.Older++
		case "newer":
			skew.Newer++
		default:
			skew.Unknown++
		}
		if node.AgentMismatch {
			skew.AgentMismatch++
		}
		if node.Software.CoreVersion != "" && c.targetCoreVersion != "" && node.Software.CoreVersion != c.targetCoreVersion {
			skew.CoreMismatch++
		}
		nodes = append(nodes, node)
	}
	return nodes, skew
}

func (c preflightEvalContext) evaluateNode(rec ClusterNodeRecord) UpgradePreflightNode {
	isCP := c.isControlPlane(rec)
	sw := rec.Status.Software.Validated()
	if isCP && sw.Version == "" && c.cpSoftware.Version != "" {
		sw = c.cpSoftware
	}
	status := rec.Status
	status.Software = sw
	agentSW := status.AgentSoftware.Validated()
	agentMismatch := status.AgentMismatch()
	targetWarn := rec.TargetWarning()
	phase := EvaluateNodePhase(rec)

	cliComp := compareVersionByPattern(sw.Version, c.targetVersion, cliVersionPattern)
	coreComp := compareVersionByPattern(sw.CoreVersion, c.targetCoreVersion, coreVersionPattern)

	cov, hasCov := c.in.RouteReport.Nodes[rec.NodeName]
	hasRouteObs := hasCov && !cov.ObservationMissing &&
		(cov.CheckedRoutes > 0 || cov.ProbeEnabled || !cov.LastProbeAt.IsZero() || cov.ActiveRoutes > 0)
	hasStaticKey := c.vaultReadable && CanConsumeUpstreams(rec.Role) && !c.missingKeySet[rec.NodeName]

	var warnings, blockers []string
	if isCP {
		if !c.in.ControlKeysReady || !c.in.ControlKeysValid {
			blockers = append(blockers, "控制机签名密钥 (control.keys.json) 未就绪或校验失败")
		}
		if !c.in.ControlCertExpiresAt.IsZero() && !c.in.ControlCertExpiresAt.After(c.now) {
			blockers = append(blockers, "控制机 TLS/签名证书已过期")
		}
		if rec.LeaseState != LeaseReady {
			blockers = append(blockers, fmt.Sprintf("控制机租约状态为 %s，须处于 Ready", rec.LeaseState))
		}
	}
	if rec.Status.StaticPurgePending {
		blockers = append(blockers, "静态凭据磁盘清理尚未完成 (static-purge.pending)")
	}
	switch targetWarn {
	case "spec_digest_mismatch":
		blockers = append(blockers, "Agent 连续报告 NodeSpec 摘要校验失败 (spec_digest_mismatch)")
	case "spec_not_acknowledged":
		blockers = append(blockers, "多次心跳未确认新目标 (spec_not_acknowledged)")
	}
	if phase == PhaseFailed {
		msg := "节点协调失败 (Failed)"
		if rec.Status.SyncError != "" {
			msg += ": " + rec.Status.SyncError
		}
		blockers = append(blockers, msg)
	}
	if c.hasStaticRules && c.matchedStaticIDs[rec.NodeID] && c.missingKeySet[rec.NodeName] {
		blockers = append(blockers, "节点匹配静态上游规则但缺少 static.key 接收公钥绑定")
	}

	if agentMismatch {
		warnings = append(warnings, "运行中 Agent 与已安装 CLI 不一致，请重启 xrayctl-mesh.service")
	}
	switch cliComp {
	case "older":
		warnings = append(warnings, fmt.Sprintf("CLI 版本 (%s) 低于目标版本 (%s)", sw.Version, c.targetVersion))
	case "newer":
		warnings = append(warnings, fmt.Sprintf("CLI 版本 (%s) 高于目标版本 (%s)，请核对先控制机后成员升级顺序", sw.Version, c.targetVersion))
	case "unknown":
		if c.targetVersion != "" {
			warnings = append(warnings, "节点 CLI 版本未知，建议核对版本后再升级")
		}
	}
	if sw.CoreVersion != "" && c.targetCoreVersion != "" && sw.CoreVersion != c.targetCoreVersion {
		warnings = append(warnings, fmt.Sprintf("当前核心 (%s) 与目标核心 (%s) 不一致，需本机显式执行 plan 后运行 up --upgrade-core", sw.CoreVersion, c.targetCoreVersion))
	}
	if CanProvideExit(rec.Role) && len(rec.Status.ExitEndpoints) > 0 && rec.Status.ExitEndpointsProof == nil {
		if c.nodeEndpointsAnchored(rec) {
			warnings = append(warnings, "出口端点缺少 ExitEndpointsProof（当前由已签名目标锚定），升级上报证明后禁止回退旧版 Agent")
		} else {
			warnings = append(warnings, "出口端点缺少 ExitEndpointsProof 且未在已签名目标中锚定，请优先升级该节点并遵守抗降级规则")
		}
	}
	if rec.MaintenanceDrain {
		warnings = append(warnings, "节点处于维护排空状态 (drained=true)")
	}
	switch phase {
	case PhaseOffline:
		warnings = append(warnings, "节点当前离线 (Offline)")
	case PhaseDegraded:
		warnings = append(warnings, "节点当前处于降级状态 (Degraded)")
	case PhasePending, PhaseApplying:
		warnings = append(warnings, fmt.Sprintf("节点配置尚未收敛 (%s)", phase))
	}
	if hasCov && cov.ObservationMissing {
		warnings = append(warnings, "旧版 Agent 未上报 RouteObservations（不阻断升级）")
	}
	if exp := rec.Status.CertExpiresAt; !exp.IsZero() && !exp.After(c.now.Add(upgradeCertWarnWindow)) {
		if !exp.After(c.now) {
			warnings = append(warnings, "节点 mTLS 证书已过期")
		} else {
			warnings = append(warnings, "节点 mTLS 证书将在 7 天内到期")
		}
	}

	return UpgradePreflightNode{
		NodeID:            SanitizeMessage(rec.NodeID),
		NodeName:          SanitizeMessage(rec.NodeName),
		Role:              SanitizeMessage(rec.Role),
		LeaseState:        rec.LeaseState,
		Drained:           rec.MaintenanceDrain,
		Phase:             phase,
		Software:          sw,
		AgentSoftware:     agentSW,
		AgentMismatch:     agentMismatch,
		TargetWarning:     SanitizeMessage(targetWarn),
		CLIComparison:     cliComp,
		CoreComparison:    coreComp,
		NeedsAgentRestart: agentMismatch,
		NeedsCoreUpgrade:  coreComp == "older" && rec.Role != RoleNone,
		Capabilities: UpgradeNodeCapabilities{
			HasExitProof:         rec.Status.ExitEndpointsProof != nil,
			HasRouteObservations: hasRouteObs,
			HasStaticKey:         hasStaticKey,
		},
		Warnings: sanitizeStringSlice(warnings),
		Blockers: sanitizeStringSlice(blockers),
	}
}

func (c preflightEvalContext) checkControlKeys() UpgradePreflightCheck {
	const id = "control_keys_ready"
	var affected []string
	if c.cpName != "" {
		affected = []string{c.cpName}
	}
	if !c.in.ControlKeysReady {
		return preflightIssue(id, "fail",
			"控制机 RootTrust.ControlKeysReady 尚未就绪，控制面配置签名尚未完成迁移",
			"先在控制机执行 xrayctl upstream sync --apply 完成控制面密钥升级，再开始集群升级",
			affected)
	}
	if !c.in.ControlKeysValid {
		msg := "控制机密钥文件 (control.keys.json) 缺失或校验失败"
		if c.in.ControlKeysErr != "" {
			msg += ": " + SanitizeMessage(c.in.ControlKeysErr)
		}
		return preflightIssue(id, "fail", msg,
			"核查控制机 control.keys.json 与 root_trust.json 权限 (0600) 及证书签名链",
			affected)
	}
	if exp := c.in.ControlCertExpiresAt; !exp.IsZero() {
		if !exp.After(c.now) {
			return preflightIssue(id, "fail",
				"控制机 TLS 或配置签名证书已过期",
				"立即更新控制机证书并执行 doctor --cluster 复查",
				affected)
		}
		if !exp.After(c.now.Add(upgradeCertWarnWindow)) {
			return preflightIssue(id, "warn",
				fmt.Sprintf("控制机证书将在 7 天内到期（%s）", exp.UTC().Format(time.RFC3339)),
				"升级后尽快检查并续签控制机证书",
				affected)
		}
	}
	return preflightPass(id, "控制机签名密钥 (control.keys.json) 已就绪且证书有效")
}

func (c preflightEvalContext) checkPendingTransactions(nodes []UpgradePreflightNode) UpgradePreflightCheck {
	const id = "pending_transactions"
	files := sanitizeUniqueSorted(c.in.PendingFiles)
	var purgeNodes []string
	for i, rec := range c.records {
		if rec.Status.StaticPurgePending && rec.NodeName != "" {
			purgeNodes = append(purgeNodes, nodes[i].NodeName)
		}
	}
	purgeNodes = sanitizeUniqueSorted(purgeNodes)
	if len(files) == 0 && len(purgeNodes) == 0 {
		return preflightPass(id, "未检测到未决事务文件 (.pending) 或静态凭据磁盘清理任务")
	}
	var parts []string
	if len(files) > 0 {
		parts = append(parts, "存在未决事务文件: "+strings.Join(files, ", "))
	}
	if len(purgeNodes) > 0 {
		parts = append(parts, "存在待完成的静态凭据磁盘清理 (static-purge.pending): "+strings.Join(purgeNodes, ", "))
	}
	return preflightIssue(id, "fail", strings.Join(parts, "；"),
		"请先完成或恢复中断的事务（recover / mesh apply / mesh leave --apply / 等待 static-purge 完成）后再执行升级",
		purgeNodes)
}

func (c preflightEvalContext) checkClusterHealthBaseline(nodes []UpgradePreflightNode) UpgradePreflightCheck {
	const id = "cluster_health_baseline"
	if len(nodes) == 0 {
		return preflightIssue(id, "fail",
			"未发现有效集群成员记录，无法确认集群健康基线",
			"确认控制机 cluster_state.json 与 root_trust.json 状态后执行 doctor --cluster",
			nil)
	}
	var cpFound, cpReady bool
	var failedNodes, offlineNodes, warnNodes, criticalAffected []string
	var exitTotal, exitOffline int

	for i, n := range nodes {
		if c.isControlPlane(c.records[i]) {
			cpFound = true
			cpReady = n.LeaseState == LeaseReady && n.Phase != PhaseFailed && n.Phase != PhaseOffline
			if !cpReady {
				criticalAffected = append(criticalAffected, n.NodeName)
			}
		}
		if CanProvideExit(n.Role) {
			exitTotal++
			if n.Phase == PhaseOffline || n.LeaseState == LeaseOffline {
				exitOffline++
			}
		}
		switch n.Phase {
		case PhaseFailed:
			failedNodes = append(failedNodes, n.NodeName)
			criticalAffected = append(criticalAffected, n.NodeName)
		case PhaseOffline:
			offlineNodes = append(offlineNodes, n.NodeName)
		case PhaseDegraded, PhasePending, PhaseApplying:
			warnNodes = append(warnNodes, n.NodeName)
		default:
			if n.LeaseState == LeaseSuspect {
				warnNodes = append(warnNodes, n.NodeName)
			}
		}
	}

	allExitsOffline := exitTotal > 0 && exitOffline == exitTotal
	if !cpFound || !cpReady || len(failedNodes) > 0 || allExitsOffline {
		var reasons []string
		if !cpFound {
			reasons = append(reasons, "控制机不在有效成员列表中")
		} else if !cpReady {
			reasons = append(reasons, "控制机租约未处于 Ready 状态")
		}
		if len(failedNodes) > 0 {
			reasons = append(reasons, fmt.Sprintf("%d 个节点协调失败 (%s)", len(failedNodes), strings.Join(failedNodes, ", ")))
		}
		if allExitsOffline {
			reasons = append(reasons, fmt.Sprintf("全部 %d 个出口/中继节点均处于离线状态", exitTotal))
			criticalAffected = append(criticalAffected, offlineNodes...)
		} else if len(offlineNodes) > 0 {
			reasons = append(reasons, fmt.Sprintf("另有 %d 个节点离线 (%s)", len(offlineNodes), strings.Join(offlineNodes, ", ")))
			criticalAffected = append(criticalAffected, offlineNodes...)
		}
		return preflightIssue(id, "fail", strings.Join(reasons, "；"),
			"先排查控制机与失败/离线节点，确认至少保留可用出口且无 Failed 节点后再滚动升级",
			criticalAffected)
	}

	if len(offlineNodes) > 0 || len(warnNodes) > 0 {
		var reasons []string
		if len(offlineNodes) > 0 {
			reasons = append(reasons, fmt.Sprintf("%d 个节点离线 (%s)", len(offlineNodes), strings.Join(offlineNodes, ", ")))
		}
		if len(warnNodes) > 0 {
			reasons = append(reasons, fmt.Sprintf("%d 个节点处于 Suspect/Degraded/Pending 状态 (%s)", len(warnNodes), strings.Join(warnNodes, ", ")))
		}
		return preflightIssue(id, "warn", strings.Join(reasons, "；"),
			"建议先运行 mesh nodes 与 mesh node describe 排查离线或降级节点，避免升级期间可用线路进一步缩水",
			append(slices.Clone(offlineNodes), warnNodes...))
	}
	return preflightPass(id, fmt.Sprintf("控制机就绪且全部 %d 个节点租约健康", len(nodes)))
}

func (c preflightEvalContext) checkControlPlaneDowntimeWindow() UpgradePreflightCheck {
	const id = "control_plane_downtime_window"
	grace := DefaultMaintenanceConfig().OfflineGrace.Duration
	if c.in.Spec != nil && c.in.Spec.Nodes.Maintenance.OfflineGrace.Duration > 0 {
		grace = c.in.Spec.Nodes.Maintenance.OfflineGrace.Duration
	}
	var reasons, affected []string
	if grace < 5*time.Minute {
		reasons = append(reasons, fmt.Sprintf("OfflineGrace 仅 %s（低于 5m），控制机重启或成员升级窗口较紧，可能导致节点误判离线", grace))
	}
	for _, rec := range c.records {
		if c.isControlPlane(rec) || (rec.LeaseState != LeaseReady && rec.LeaseState != LeaseSuspect) || rec.LastHeartbeat.IsZero() {
			continue
		}
		if c.now.Sub(rec.LastHeartbeat) >= grace/2 {
			affected = append(affected, rec.NodeName)
		}
	}
	affected = sanitizeUniqueSorted(affected)
	if len(affected) > 0 {
		reasons = append(reasons, fmt.Sprintf("%d 个成员最近心跳距今已接近 OfflineGrace (%s) 半窗期 (%s)", len(affected), grace, strings.Join(affected, ", ")))
	}
	if len(reasons) > 0 {
		return preflightIssue(id, "warn", strings.Join(reasons, "；"),
			"建议在 cluster.yaml 中保持 offlineGrace >= 5m（推荐默认 15m），并尽量缩短控制机重启耗时",
			affected)
	}
	return preflightPass(id, fmt.Sprintf("控制面离线宽限窗口 OfflineGrace=%s 充足", grace))
}

func (c preflightEvalContext) checkMemberAgentSkew(nodes []UpgradePreflightNode) UpgradePreflightCheck {
	const id = "member_agent_skew"
	var digestFail, unack, restartNeeded, older, newer, unknown, affected []string
	for _, n := range nodes {
		flagged := false
		switch n.TargetWarning {
		case "spec_digest_mismatch":
			digestFail, flagged = append(digestFail, n.NodeName), true
		case "spec_not_acknowledged":
			unack, flagged = append(unack, n.NodeName), true
		}
		if n.AgentMismatch {
			restartNeeded, flagged = append(restartNeeded, n.NodeName), true
		}
		switch n.CLIComparison {
		case "older":
			older, flagged = append(older, n.NodeName), true
		case "newer":
			newer, flagged = append(newer, n.NodeName), true
		case "unknown":
			if c.targetVersion != "" {
				unknown, flagged = append(unknown, n.NodeName), true
			}
		}
		if flagged {
			affected = append(affected, n.NodeName)
		}
	}

	if len(digestFail) > 0 || len(unack) > 0 {
		var parts []string
		if len(digestFail) > 0 {
			parts = append(parts, "NodeSpec 摘要校验失败 (spec_digest_mismatch): "+strings.Join(digestFail, ", "))
		}
		if len(unack) > 0 {
			parts = append(parts, "多次心跳未确认目标 (spec_not_acknowledged): "+strings.Join(unack, ", "))
		}
		if len(restartNeeded) > 0 {
			parts = append(parts, "Agent 与 CLI 不一致: "+strings.Join(restartNeeded, ", "))
		}
		return preflightIssue(id, "fail", strings.Join(parts, "；"),
			"先在异常成员执行 mesh events 与 upstream sync --apply，核对控制机与成员 CLI 版本并重启 xrayctl-mesh.service",
			affected)
	}

	var warns []string
	if len(restartNeeded) > 0 {
		warns = append(warns, fmt.Sprintf("%d 个节点运行中 Agent 与已安装 CLI 不一致 (%s)，需执行 systemctl restart xrayctl-mesh.service", len(restartNeeded), strings.Join(restartNeeded, ", ")))
	}
	if len(older) > 0 {
		warns = append(warns, fmt.Sprintf("%d 个节点 CLI 低于目标 %s (%s)", len(older), c.targetVersion, strings.Join(older, ", ")))
	}
	if len(newer) > 0 {
		warns = append(warns, fmt.Sprintf("%d 个节点 CLI 高于目标 %s (%s)", len(newer), c.targetVersion, strings.Join(newer, ", ")))
	}
	if len(unknown) > 0 {
		warns = append(warns, fmt.Sprintf("%d 个节点 CLI 版本未知 (%s)", len(unknown), strings.Join(unknown, ", ")))
	}
	if len(warns) > 0 {
		return preflightIssue(id, "warn", strings.Join(warns, "；"),
			"遵循先控制机后成员顺序升级 CLI，并在每台升级后重启 xrayctl-mesh.service 使新 Agent 生效",
			affected)
	}
	if c.targetVersion == "" {
		return preflightPass(id, "全部节点运行中 Agent 与 CLI 一致（未指定目标 CLI 版本）")
	}
	return preflightPass(id, fmt.Sprintf("全部节点 CLI 与运行中 Agent 均已对齐目标版本 %s", c.targetVersion))
}

func (c preflightEvalContext) checkCoreVersionSkew(nodes []UpgradePreflightNode) UpgradePreflightCheck {
	const id = "core_version_skew"
	var older, newer, affected []string
	for _, n := range nodes {
		if n.Software.CoreVersion == "" || c.targetCoreVersion == "" || n.Software.CoreVersion == c.targetCoreVersion {
			continue
		}
		affected = append(affected, n.NodeName)
		label := fmt.Sprintf("%s(%s)", n.NodeName, n.Software.CoreVersion)
		if n.CoreComparison == "newer" {
			newer = append(newer, label)
		} else {
			older = append(older, label)
		}
	}
	if len(affected) == 0 {
		msg := "已部署 Xray-core 版本与目标核心一致"
		if c.targetCoreVersion != "" {
			msg = fmt.Sprintf("已部署 Xray-core 版本均已对齐目标核心 %s", c.targetCoreVersion)
		}
		return preflightPass(id, msg)
	}
	var parts []string
	if len(older) > 0 {
		parts = append(parts, fmt.Sprintf("以下节点运行旧版核心（目标 %s）: %s", c.targetCoreVersion, strings.Join(older, ", ")))
	}
	if len(newer) > 0 {
		parts = append(parts, fmt.Sprintf("以下节点运行核心高于目标 %s: %s", c.targetCoreVersion, strings.Join(newer, ", ")))
	}
	return preflightIssue(id, "warn",
		strings.Join(parts, "；")+"（后台协调器不会自动静默升级 Xray-core）",
		"升级 CLI 后在需要迁移核心的节点本机显式执行 xrayctl plan 预览，再运行 xrayctl up --upgrade-core 完成核心切换",
		affected)
}

func (c preflightEvalContext) nodeEndpointsAnchored(rec ClusterNodeRecord) bool {
	for _, ep := range rec.Status.ExitEndpoints {
		if !c.endpointAnchoredInDesiredSpecs(rec.NodeID, ep) {
			return false
		}
	}
	return true
}

// endpointAnchoredInDesiredSpecs mirrors endpointPreviouslySigned: when the
// persisted ClusterState is provided, only its stored DesiredSpecs are checked
// (never freshly-compiled unsigned NodeSpecs in Records).
func (c preflightEvalContext) endpointAnchoredInDesiredSpecs(peerID string, ep ExitEndpoint) bool {
	if len(c.in.State.Nodes) > 0 {
		anySigned := false
		for _, orec := range c.in.State.Nodes {
			if orec.DesiredSpec.Signature != "" {
				anySigned = true
				break
			}
		}
		for oid, orec := range c.in.State.Nodes {
			if oid == peerID || orec.LeaseState == LeaseRemoved || orec.LeaseState == LeaseDraining || c.revokedSet[oid] {
				continue
			}
			if _, deleted := c.in.State.DeletedNodeIDs[oid]; deleted {
				continue
			}
			if anySigned && orec.DesiredSpec.Signature == "" {
				continue
			}
			for _, up := range orec.DesiredSpec.Upstreams {
				if up.PeerID == peerID && up.Endpoint == ep {
					return true
				}
			}
		}
		return false
	}
	for _, orec := range c.records {
		if orec.NodeID == peerID {
			continue
		}
		for _, up := range orec.DesiredSpec.Upstreams {
			if up.PeerID == peerID && up.Endpoint == ep {
				return true
			}
		}
	}
	return false
}

func (c preflightEvalContext) checkExitEndpointsProof() UpgradePreflightCheck {
	const id = "exit_endpoints_proof"
	var anchored, unanchored, affected []string
	for _, rec := range c.records {
		if !CanProvideExit(rec.Role) || len(rec.Status.ExitEndpoints) == 0 || rec.Status.ExitEndpointsProof != nil {
			continue
		}
		affected = append(affected, rec.NodeName)
		if c.nodeEndpointsAnchored(rec) {
			anchored = append(anchored, rec.NodeName)
		} else {
			unanchored = append(unanchored, rec.NodeName)
		}
	}
	if len(affected) == 0 {
		return preflightPass(id, "所有活跃出口/中继节点均已携带 ExitEndpointsProof 签名证明（或暂未暴露出口端点）")
	}
	var parts []string
	if len(unanchored) > 0 {
		parts = append(parts, fmt.Sprintf("出口/中继节点缺少 ExitEndpointsProof 且尚未在已签名 DesiredSpec 中锚定 (%s)，若节点尚未升级则重编译会被签发器拒绝", strings.Join(unanchored, ", ")))
	}
	if len(anchored) > 0 {
		parts = append(parts, fmt.Sprintf("旧版出口/中继节点暂未上报 ExitEndpointsProof，当前依赖已签名 DesiredSpec 锚定 (%s)", strings.Join(anchored, ", ")))
	}
	return preflightIssue(id, "warn",
		strings.Join(parts, "；")+"；节点一旦升级并上报签名证明后受抗降级保护，禁止回退至旧版 Agent",
		"请先升级控制机，再按顺序逐台升级上述出口/中继节点并重启 xrayctl-mesh.service，切勿在节点上报 ExitEndpointsProof 后降级回旧版本",
		affected)
}

func (c preflightEvalContext) checkStaticBindingsAndVault() UpgradePreflightCheck {
	const id = "static_bindings_and_vault"
	var matchedMissing, pendingCleanup []string
	for _, rec := range c.records {
		if c.matchedStaticIDs[rec.NodeID] && c.missingKeySet[rec.NodeName] {
			matchedMissing = append(matchedMissing, rec.NodeName)
		}
	}
	matchedMissing = sanitizeUniqueSorted(matchedMissing)
	for _, sc := range c.in.StaticCleanup {
		if !sc.Reported || len(sc.Pending) > 0 {
			pendingCleanup = append(pendingCleanup, sc.Name)
		}
	}
	pendingCleanup = sanitizeUniqueSorted(pendingCleanup)

	var blockers, warns, affected []string
	if c.in.StaticVaultPresent && !c.in.StaticVaultEncrypted && !c.in.StaticVaultLegacyPlain {
		msg := "静态凭据库 (static-vault.json / static-vault.key) 状态异常、损坏或密钥缺失"
		if c.in.StaticVaultErr != "" {
			msg += ": " + SanitizeMessage(c.in.StaticVaultErr)
		}
		blockers = append(blockers, msg)
	}
	if c.hasStaticRules && len(matchedMissing) > 0 {
		blockers = append(blockers, "静态规则匹配的入口/中继节点缺少 static.key 接收公钥绑定: "+strings.Join(matchedMissing, ", "))
		affected = append(affected, matchedMissing...)
	}
	if c.in.StaticVaultLegacyPlain {
		warns = append(warns, "static-vault.json 仍为 v1.9 明文格式，下次更新或迁移将在控制机单向加密生成 static-vault.key（完成后不可回退旧版明文格式）")
	}
	if len(pendingCleanup) > 0 {
		warns = append(warns, "存在待确认的静态凭据轮换或清理回执: "+strings.Join(pendingCleanup, ", "))
		affected = append(affected, pendingCleanup...)
	}
	if c.hasStaticRules && !c.in.StaticGuardEnabled {
		warns = append(warns, "控制机存在静态上游规则，但 xrayctl-static-guard.timer 未运行、未持久启用或授权检查单元来源异常")
		if c.cpName != "" {
			affected = append(affected, c.cpName)
		}
	}

	if len(blockers) > 0 {
		msg := strings.Join(blockers, "；")
		if len(warns) > 0 {
			msg += "；另：" + strings.Join(warns, "；")
		}
		return preflightIssue(id, "fail", msg,
			"请在目标入口节点运行 mesh static key 获取公钥并在控制机执行 mesh static bind 绑定，同时核查 static-vault.json 与 static-vault.key 完整性",
			affected)
	}
	if len(warns) > 0 {
		return preflightIssue(id, "warn", strings.Join(warns, "；"),
			"升级前建议做好控制机备份；有静态规则时请确认控制机 xrayctl-static-guard.timer 运行正常并及时完成供应商凭据停用与清理回执确认",
			affected)
	}
	return preflightPass(id, "静态凭据库状态与入口 static.key 绑定正常")
}

func (c preflightEvalContext) checkSubStoreMetaCompatibility() UpgradePreflightCheck {
	const id = "substore_meta_compatibility"
	if c.in.SubMetaErr != nil {
		return preflightIssue(id, "fail",
			"订阅发布元数据 (subscriptions/meta.json) 读取或解析失败: "+SanitizeMessage(c.in.SubMetaErr.Error()),
			"核查 subscriptions/meta.json 权限与 JSON 完整性后，执行 mesh sub sync --apply 重建发布状态",
			nil)
	}
	subNames := make([]string, 0, len(c.in.SubMeta))
	for name := range c.in.SubMeta {
		subNames = append(subNames, name)
	}
	slices.Sort(subNames)

	var legacySubs, pendingRetire []string
	for _, name := range subNames {
		m := c.in.SubMeta[name]
		if m.State != SubStateDisabled && isLegacyV110SubMeta(m) {
			legacySubs = append(legacySubs, name)
		}
		for _, r := range m.Retirements {
			if r.ConfirmedAt.IsZero() {
				label := firstNonEmpty(r.Subscription, name)
				if !slices.Contains(pendingRetire, label) {
					pendingRetire = append(pendingRetire, label)
				}
			}
		}
	}
	if len(legacySubs) == 0 && len(pendingRetire) == 0 {
		return preflightPass(id, "订阅发布元数据格式兼容且无待退役远端目标")
	}
	var parts []string
	if len(legacySubs) > 0 {
		parts = append(parts, "检测到 v1.10 旧版订阅元数据（缺少 last_pushed_routes 细粒度清单）: "+strings.Join(legacySubs, ", "))
	}
	if len(pendingRetire) > 0 {
		parts = append(parts, "存在待确认的远端订阅退役记录: "+strings.Join(pendingRetire, ", "))
	}
	return preflightIssue(id, "warn", strings.Join(parts, "；"),
		"升级控制机后执行 mesh sub sync --apply 自动补全 last_pushed_routes 清单，并核对 mesh sub status 中的远端退役状态",
		nil)
}

func isLegacyV110SubMeta(m SubPushMeta) bool {
	if m.LastPushedRev == "" || len(m.LastPushedRoutes) > 0 {
		return false
	}
	// v1.11+ pushes always populate LastGuard; an empty v1.11+ push has LastGuard != nil.
	return m.LastPushedRouteCount > 0 || m.LastGuard == nil
}

func (c preflightEvalContext) checkRouteObservationCoverage() UpgradePreflightCheck {
	const id = "route_observation_coverage"
	var missing []string
	for name, cov := range c.in.RouteReport.Nodes {
		if cov.ObservationMissing {
			missing = append(missing, name)
		}
	}
	if c.in.RouteReport.ObservationsIncomplete {
		missing = append(missing, c.in.RouteReport.IncompleteNodes...)
	}
	missing = sanitizeUniqueSorted(missing)
	if len(missing) == 0 && !c.in.RouteReport.ObservationsIncomplete {
		return preflightPass(id, "活跃数据面节点线路观测上报正常")
	}
	msg := "部分旧版 Agent 尚未携带 RouteObservations 观测摘要，升级期间保留兼容（不阻断升级）"
	if len(missing) > 0 {
		msg = fmt.Sprintf("节点 %s 未上报 RouteObservations 或观测摘要不完整（兼容提示，不阻断升级）", strings.Join(missing, ", "))
	}
	return preflightIssue(id, "warn", msg,
		"待成员节点升级并重启 xrayctl-mesh.service 后，线路健康观测覆盖将自动补全",
		missing)
}

func compareVersionByPattern(cur, target string, pat *regexp.Regexp) string {
	if cur == "" || target == "" || !pat.MatchString(cur) || !pat.MatchString(target) {
		return "unknown"
	}
	c, ok := CompareVersion(cur, target)
	if !ok {
		return "unknown"
	}
	switch {
	case c < 0:
		return "older"
	case c > 0:
		return "newer"
	default:
		return "match"
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func sanitizeStringSlice(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if clean := SanitizeMessage(item); clean != "" {
			out = append(out, clean)
		}
	}
	return out
}

func sanitizeUniqueSorted(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if clean := SanitizeMessage(item); clean != "" && !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	slices.Sort(out)
	return out
}

func sanitizeCheck(c UpgradePreflightCheck) UpgradePreflightCheck {
	c.Message = SanitizeMessage(c.Message)
	c.Remediation = SanitizeMessage(c.Remediation)
	c.AffectedNodes = sanitizeUniqueSorted(c.AffectedNodes)
	return c
}
