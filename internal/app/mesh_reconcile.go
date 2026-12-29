package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

func meshDirForState(statePath string) string {
	return filepath.Join(filepath.Dir(statePath), "mesh")
}

type meshSyncMeta struct {
	LastRestartAt time.Time `json:"last_restart_at,omitempty"`
	AutoRevisions []string  `json:"auto_revisions,omitempty"`
}

func loadMeshSyncMeta(meshDir string) meshSyncMeta {
	data, err := mesh.ReadFileSafe(filepath.Join(meshDir, "sync_meta.json"), mesh.MaxMeshStateFileSize)
	if err != nil {
		return meshSyncMeta{}
	}
	var m meshSyncMeta
	_ = json.Unmarshal(data, &m)
	return m
}

func saveMeshSyncMeta(meshDir string, m meshSyncMeta) error {
	return mesh.WriteFileAtomic(filepath.Join(meshDir, "sync_meta.json"), mesh.MarshalPrettyJSON(m), 0600)
}

type meshSyncResult struct {
	Applied          bool              `json:"applied"`
	NodeName         string            `json:"node_name"`
	Host             string            `json:"host,omitempty"`
	DesiredGen       uint64            `json:"desired_gen"`
	AppliedGen       uint64            `json:"applied_gen"`
	Phase            mesh.SyncPhase    `json:"phase"`
	EgressMode       string            `json:"egress_mode,omitempty"`
	DirectAllowed    bool              `json:"direct_allowed"`
	Hy2Action        string            `json:"hy2_action"`
	Hy2FallbackPort  int               `json:"hy2_fallback_port,omitempty"`
	ManagedUpstreams []string          `json:"managed_upstreams"`
	AddedOrChanged   []string          `json:"added_or_changed,omitempty"`
	RemovedManaged   []string          `json:"removed_managed,omitempty"`
	IsolatedPeers    []string          `json:"isolated_peers,omitempty"`
	Warnings         []string          `json:"warnings,omitempty"`
	Changed          bool              `json:"changed"`
	SubStorePushed   []string          `json:"substore_pushed,omitempty"`
	SubStoreHeld     map[string]string `json:"substore_held,omitempty"`
	SubStoreErrors   map[string]string `json:"substore_errors,omitempty"`
	ActiveRevision   string            `json:"active_revision,omitempty"`
}

func (r meshSyncResult) syncError(err error) error {
	if len(r.SubStoreErrors) > 0 {
		return errors.Join(err, errors.New("控制面状态更新或订阅发布失败，请检查 mesh sub status 和 mesh alerts"))
	}
	return err
}

func meshSyncPreview(current node, id mesh.AgentIdentity, spec mesh.NodeSpec, prevStatus mesh.NodeStatus, plan mesh.ReconcilePlan, leaseErr error) meshSyncResult {
	res := meshSyncResult{
		NodeName:      id.NodeName,
		Host:          current.Host,
		DesiredGen:    spec.DesiredGen,
		AppliedGen:    prevStatus.AppliedGen,
		Phase:         mesh.PhasePending,
		EgressMode:    current.egressMode(),
		DirectAllowed: current.directMode() != directOff,
		Hy2Action:     string(plan.Hy2Action),
		Warnings:      slices.Clone(plan.Warnings),
		Changed:       plan.HasChanges,
	}
	for _, u := range spec.StaticUpstreams {
		res.ManagedUpstreams = append(res.ManagedUpstreams, u.Name)
		if !slices.ContainsFunc(current.Upstreams, func(old upstream) bool { return old.isClusterStatic() && old.staticTarget() == u }) {
			res.AddedOrChanged = append(res.AddedOrChanged, u.Name)
		}
	}
	for _, up := range current.Upstreams {
		if _, ok := spec.StaticTarget(up.Name); up.isClusterStatic() && (!ok || leaseErr != nil) {
			res.RemovedManaged = append(res.RemovedManaged, up.Name)
		}
	}
	for _, u := range plan.ManagedUpstreams {
		res.ManagedUpstreams = append(res.ManagedUpstreams, u.FinalName)
	}
	for _, u := range plan.AddedOrChanged {
		res.AddedOrChanged = append(res.AddedOrChanged, u.FinalName)
	}
	for _, u := range plan.RemovedManaged {
		res.RemovedManaged = append(res.RemovedManaged, u.Name)
	}
	return res
}

// A single verified target and the revision it was planned against. Keep
// the prior applied generation available until deployment actually succeeds.
type meshSyncTarget struct {
	statePath string
	current   node
	selected  selection
	id        mesh.AgentIdentity
	spec      mesh.NodeSpec
	role      string
	previous  mesh.NodeStatus
	plan      mesh.ReconcilePlan
	now       time.Time
	events    *mesh.EventLog
}

func (t *meshSyncTarget) aligned() bool {
	current, plan := t.current, t.plan
	roleAligned := current.Mesh != nil && (t.role == "" || current.Mesh.Role == t.role) && t.id.Role == t.role
	exitAligned := current.Mesh != nil &&
		(plan.ExposeExit == (current.Mesh.ExitUUID != "")) &&
		(plan.ExposeHy2Exit == (current.Mesh.ExitHy2Auth != "")) &&
		(plan.NoProxy == current.Mesh.NoProxy) &&
		(plan.DenyDirect == current.Mesh.DenyDirect)
	freedomAligned := current.FreedomGuard || plan.NoProxy
	return !plan.HasChanges && len(plan.WarningReasons) == 0 && t.previous.SyncPhase == mesh.PhaseConverged &&
		t.previous.AppliedGen == t.spec.DesiredGen && t.previous.AppliedHash == t.spec.DesiredHash &&
		roleAligned && exitAligned && freedomAligned
}

// reconcileMeshNode executes local node reconciliation (dry-run preview or
// transactional apply via deployment.up), updates agent/status.json, logs
// events, prunes excess automatic revisions, and (on control plane) updates
// self state and publishes verified subscriptions to external Sub-Store.
func (d deployment) reconcileMeshNode(statePath string, apply, forceCooldown bool, subClient *mesh.SubStoreClient) (meshSyncResult, error) {
	if apply && d.service.ctl != nil {
		if err := d.guardStatic(statePath, false); err != nil {
			return meshSyncResult{}, err
		}
	}
	if err := checkLeavePending(statePath); err != nil {
		return meshSyncResult{}, err
	}
	meshDir := meshDirForState(statePath)
	now := time.Now().UTC()
	trust, id, spec, err := loadVerifiedMeshTrustAndSpec(meshDir, now)
	if err != nil {
		return meshSyncResult{}, err
	}
	if spec.Hy2.FallbackRange != "" {
		if _, _, err := mesh.ParsePortRange(spec.Hy2.FallbackRange); err != nil {
			return meshSyncResult{}, fmt.Errorf("NodeSpec 中的 Hy2 端口范围无效：%w", err)
		}
	}
	policy, err := mesh.LoadLocalPolicy(filepath.Join(meshDir, "local_policy.json"))
	if err != nil {
		return meshSyncResult{}, err
	}
	tombPath := filepath.Join(meshDir, "tombstones.json")
	tombstones, err := mesh.LoadTombstoneStore(tombPath)
	if err != nil {
		return meshSyncResult{}, err
	}
	prevStatus, _ := mesh.LoadAgentStatus(meshDir)
	syncMeta := loadMeshSyncMeta(meshDir)

	s, err := load(statePath)
	if err != nil {
		return meshSyncResult{}, err
	}
	if s.Revision == "" {
		return meshSyncResult{}, errors.New("没有已部署的本机节点")
	}
	current, err := readNode(filepath.Dir(statePath), s.Revision)
	if err != nil {
		return meshSyncResult{}, err
	}
	var staticLinks map[string]string
	var leaseErr error
	if len(spec.StaticUpstreams) > 0 {
		staticLinks, leaseErr = mesh.OpenStatic(meshDir, spec, trust.IsControlPlane, now)
	}
	effectiveRole := id.Role
	if spec.Role != "" && mesh.ValidNodeRole(spec.Role) {
		effectiveRole = spec.Role
	}
	snap := buildLocalNodeSnapshot(current, id, syncMeta.LastRestartAt)
	plan := mesh.PlanLocalReconcile(snap, spec, policy, &tombstones, now)
	if leaseErr != nil {
		plan.HasChanges, plan.StaticWithdrawn, plan.DeferRestart = true, hasClusterStatic(current), false
		plan.Warnings = append(plan.Warnings, "静态上游授权缺失、过期或校验失败，停止使用相关线路")
	}
	res := meshSyncPreview(current, id, spec, prevStatus, plan, leaseErr)
	if !apply {
		return res, nil
	}

	// Persist before any deployment side effects. A failed apply may retry
	// this target, but must never restore an earlier authorization.
	if trust.AcceptedHash != spec.DesiredHash || trust.AcceptedGen != spec.DesiredGen {
		trust.AcceptedGen, trust.AcceptedHash = spec.DesiredGen, spec.DesiredHash
		if err := mesh.SaveRootTrust(meshDir, trust); err != nil {
			return res, fmt.Errorf("记录已接受的节点目标失败，%w", err)
		}
	}

	target := &meshSyncTarget{
		statePath: statePath, current: current, selected: s, id: id, spec: spec, role: effectiveRole,
		previous: prevStatus, plan: plan, now: now, events: mesh.NewEventLog(filepath.Join(meshDir, "events.jsonl")),
	}

	// Honor restart cooldown for routine updates unless forced (manual `upstream sync --apply`).
	if plan.DeferRestart && !forceCooldown && plan.HasChanges {
		res.Phase = mesh.PhasePending
		res.Warnings = append(res.Warnings, "处于常规重启冷却期 (restartCooldown)，稍后重试")
		st := buildNodeStatus(current, s.version(), id, spec, prevStatus.AppliedGen, prevStatus.AppliedHash, mesh.PhasePending, "cooldown", "处于常规重启冷却期", nil, 0, plan.Hy2Action == mesh.Hy2Frozen, true, "", now)
		if err := mesh.SaveAgentStatus(meshDir, st); err != nil {
			return res, err
		}
		if err := fixMeshOwnership(meshDir); err != nil {
			return res, err
		}
		return res, nil
	}

	aligned := target.aligned()
	// A matching generation says nothing about the current unit, listeners or
	// firewall. Let the normal deployment transaction repair any drift.
	if aligned && d.verifyBeforeCommit(filepath.Dir(statePath), s) != nil {
		res.Changed = true
		aligned = false
	}
	if aligned {
		return d.finishUnchangedMeshSync(target, res, subClient)
	}

	meshCfg, err := target.meshConfig()
	if err != nil {
		return res, err
	}
	revokedSet := make(map[string]bool, len(spec.RevokedPeerIDs))
	for _, rid := range spec.RevokedPeerIDs {
		if rid != "" {
			revokedSet[rid] = true
		}
	}
	finalUpstreams, verifyOnly, upstreamIssues := d.selectMeshUpstreams(target, policy, revokedSet, staticLinks, leaseErr, &res)

	// SEC-01: Re-verify final egress security policy AFTER all preflight,
	// filtering, and cap enforcement. Never silently expose direct egress when
	// TargetAllowDirect is false and all upstreams failed preflight or were dropped.
	directDeniedBlock := false
	if !plan.NoProxy && !plan.TargetAllowDirect && len(finalUpstreams) == 0 {
		directDeniedBlock = true
		meshCfg.DenyDirect = true
		warnMsg := "所有候选上游不可用或已清理且策略禁止直出，已拒绝恢复本机直出"
		res.Warnings = append(res.Warnings, warnMsg)
		upstreamIssues = append(upstreamIssues, warnMsg)
		if target.keepCurrentEgress(revokedSet) {
			return target.reportDeniedEgress(res, upstreamIssues)
		}
	} else if !plan.NoProxy {
		meshCfg.DenyDirect = false
	}
	req, err := target.deploymentRequest(meshCfg, finalUpstreams, verifyOnly, &res)
	if err != nil {
		return res, err
	}

	if plan.StaticWithdrawn || plan.StaticChanged {
		if err := markStaticPurge(statePath); err != nil {
			if plan.StaticWithdrawn && d.service.ctl != nil {
				err = errors.Join(err, d.service.run("stop"))
			}
			return res, err
		}
	}
	updated, upErr := d.deployMeshWithRetry(req)
	if upErr != nil {
		return d.meshDeploymentFailed(target, res, upstreamIssues, upErr, forceCooldown)
	}

	// Only a committed deployment may advance revision history and applied status.
	if err := resumeStaticPurge(statePath); err != nil {
		return res, err
	}
	res.Applied = true
	_ = mesh.SaveTombstoneStore(tombPath, tombstones)
	if updated.id() != current.id() {
		syncMeta.LastRestartAt = now
		if !slices.Contains(syncMeta.AutoRevisions, updated.id()) {
			syncMeta.AutoRevisions = append(syncMeta.AutoRevisions, updated.id())
		}
		syncMeta.AutoRevisions = d.pruneAutoRevisions(statePath, syncMeta.AutoRevisions, spec.Maintenance.MaxAutoRevisions)
		_ = saveMeshSyncMeta(meshDir, syncMeta)
	}
	return d.finishMeshDeployment(target, res, updated, directDeniedBlock, upstreamIssues, subClient)
}

// Foreground CLI and background sync may contend for the same state lock.
func (d deployment) deployMeshWithRetry(req request) (node, error) {
	for attempt := 0; ; attempt++ {
		updated, err := d.up(req)
		if err == nil || classifySyncError(err) != "lock_busy" || attempt == 3 {
			return updated, err
		}
		time.Sleep(time.Duration(attempt+1) * time.Second)
	}
}

func (d deployment) finishUnchangedMeshSync(t *meshSyncTarget, res meshSyncResult, subClient *mesh.SubStoreClient) (meshSyncResult, error) {
	statePath, current, id, spec := t.statePath, t.current, t.id, t.spec
	meshDir := meshDirForState(statePath)
	if err := resumeStaticPurge(statePath); err != nil {
		return res, err
	}
	res.Applied = true
	d.refreshReconciledRoutes(statePath, current, t.plan.NoProxy, t.now)
	newStatus := buildNodeStatus(current, t.selected.version(), id, spec, spec.DesiredGen, spec.DesiredHash, mesh.PhaseConverged, "converged", "", nil, 0, t.plan.Hy2Action == mesh.Hy2Frozen, true, "", t.now)
	if err := saveReconciledStatus(meshDir, id, spec, &newStatus); err != nil {
		return res, err
	}
	if err := fixMeshOwnership(meshDir); err != nil {
		return res, err
	}
	res.AppliedGen = spec.DesiredGen
	res.Phase = mesh.PhaseConverged
	res.EgressMode = current.egressMode()
	res.DirectAllowed = current.directMode() != directOff
	res.ActiveRevision = current.id()
	res.publishAfterSync(meshDir, id, &newStatus, subClient)
	return res, nil
}

func (t *meshSyncTarget) keepCurrentEgress(revokedSet map[string]bool) bool {
	current, plan := t.current, t.plan
	hasRevokedCurrent := false
	for _, up := range current.Upstreams {
		if up.isManaged() && revokedSet[up.PeerID] {
			hasRevokedCurrent = true
			break
		}
	}
	mustTightenNow := plan.StaticWithdrawn || hasRevokedCurrent || plan.ExitRevoked || current.directMode() != directOff ||
		plan.Hy2Action != mesh.Hy2Keep || (current.Mesh != nil && current.Mesh.Role != t.role)
	// If current deployment already satisfies no-direct, has non-revoked upstreams,
	// and has no security tightening pending, refuse to commit a 0-upstream wipe.
	return !mustTightenNow && len(current.Upstreams) > 0 && current.directMode() == directOff
}

func (t *meshSyncTarget) reportDeniedEgress(res meshSyncResult, upstreamIssues []string) (meshSyncResult, error) {
	current, id, spec := t.current, t.id, t.spec
	meshDir := meshDirForState(t.statePath)
	_ = t.events.Append(mesh.Event{
		Timestamp: t.now, Level: "warn", Type: "DirectEgressDenied",
		NodeID: id.NodeID, NodeName: id.NodeName, Reason: "direct_egress_denied",
		Message: fmt.Sprintf("节点 %s 全部候选上游预检失败且禁止直出，已保留原安全配置不开放直出", id.NodeName),
	})
	specMsg := strings.Join(append(slices.Clone(res.Warnings), upstreamIssues...), "; ")
	st := buildNodeStatus(current, t.selected.version(), id, spec, t.previous.AppliedGen, t.previous.AppliedHash, mesh.PhaseDegraded, "direct_egress_denied", specMsg, upstreamIssues, 0, t.plan.Hy2Action == mesh.Hy2Frozen, true, "", t.now)
	if err := mesh.SaveAgentStatus(meshDir, st); err != nil {
		return res, err
	}
	if err := errors.Join(updateControlFailure(meshDir, id, st), fixMeshOwnership(meshDir)); err != nil {
		return res, err
	}
	res.Phase = mesh.PhaseDegraded
	res.EgressMode = current.egressMode()
	res.DirectAllowed = false
	res.ActiveRevision = current.id()
	res.AppliedGen = t.previous.AppliedGen
	return res, nil
}

func (d deployment) meshDeploymentFailed(t *meshSyncTarget, res meshSyncResult, upstreamIssues []string, upErr error, forceCooldown bool) (meshSyncResult, error) {
	statePath, current, id, spec := t.statePath, t.current, t.id, t.spec
	meshDir := meshDirForState(statePath)
	if t.plan.StaticWithdrawn && d.service.ctl != nil {
		upErr = errors.Join(upErr, d.service.run("stop"))
	}
	reason := classifySyncError(upErr)
	if reason == "lock_busy" {
		// Another xrayctl process is holding the state lock; do not misreport
		// a SyncRollback or overwrite an already-Converged node status with Failed.
		_ = t.events.Append(mesh.Event{
			Timestamp: t.now, Level: "warn", Type: "SyncDeferred",
			NodeID: id.NodeID, NodeName: id.NodeName, Reason: reason,
			Message: fmt.Sprintf("协调应用 gen=%d (ip=%s) 暂缓：已有其他 xrayctl 进程持有状态锁，将在下轮自动重试", spec.DesiredGen, current.Host),
		})
		res.Warnings = append(res.Warnings, "状态锁正被另一进程占用，已自动延后重试")
		res.ActiveRevision = current.id()
		if t.plan.StaticWithdrawn {
			return res, upErr
		}
		if !forceCooldown {
			return res, nil
		}
		return res, upErr
	}
	if t.plan.StaticChanged && !t.plan.StaticWithdrawn {
		upErr = errors.Join(upErr, resumeStaticPurge(statePath))
	}
	// Deployment rolled back and preserved the previous revision.
	// Never advance applied_gen; report structured Failed status!
	_ = t.events.Append(mesh.Event{
		Timestamp: t.now, Level: "error", Type: "SyncRollback",
		NodeID: id.NodeID, NodeName: id.NodeName, Reason: reason,
		Message: fmt.Sprintf("协调应用 gen=%d (ip=%s) 失败并回滚保留旧修订：%s", spec.DesiredGen, current.Host, upErr.Error()),
	})
	healthErr := d.verifyBeforeCommit(filepath.Dir(statePath), t.selected)
	healthMsg := ""
	if healthErr != nil {
		healthMsg = mesh.SanitizeMessage(healthErr.Error())
	}
	st := buildNodeStatus(current, t.selected.version(), id, spec, t.previous.AppliedGen, t.previous.AppliedHash, mesh.PhaseFailed, reason, upErr.Error(), upstreamIssues, res.Hy2FallbackPort, t.plan.Hy2Action == mesh.Hy2Frozen, healthErr == nil, healthMsg, t.now)
	st.RetryAfter = t.now.Add(2 * time.Minute)
	errs := []error{upErr}
	if sErr := mesh.SaveAgentStatus(meshDir, st); sErr != nil {
		errs = append(errs, fmt.Errorf("写入失败状态文件失败：%w", sErr))
	}
	if err := updateControlFailure(meshDir, id, st); err != nil {
		errs = append(errs, err)
	}
	if pErr := fixMeshOwnership(meshDir); pErr != nil {
		errs = append(errs, fmt.Errorf("修复集群目录权限失败：%w", pErr))
	}
	res.Phase = mesh.PhaseFailed
	res.ActiveRevision = current.id()
	return res, errors.Join(errs...)
}

func (d deployment) finishMeshDeployment(t *meshSyncTarget, res meshSyncResult, updated node, directDeniedBlock bool, upstreamIssues []string, subClient *mesh.SubStoreClient) (meshSyncResult, error) {
	statePath, id, spec, plan := t.statePath, t.id, t.spec, t.plan
	meshDir := meshDirForState(statePath)
	hy2FallbackPort := res.Hy2FallbackPort
	if plan.Hy2Action == mesh.Hy2Enable || plan.Hy2Action == mesh.Hy2Disable {
		_ = t.events.Append(mesh.Event{
			Timestamp: t.now, Level: "info", Type: "ProtocolDerived",
			NodeID: id.NodeID, NodeName: id.NodeName,
			Message: fmt.Sprintf("按 ClusterSpec 自动执行 Hy2 协议动作: %s", plan.Hy2Action),
		})
	} else if plan.Hy2Action == mesh.Hy2RenewCert {
		_ = t.events.Append(mesh.Event{
			Timestamp: t.now, Level: "info", Type: "CertAutoRenewed",
			NodeID: id.NodeID, NodeName: id.NodeName,
			Message: "Hy2 自签证书临期自动续期并刷新 pinSHA256",
		})
	}

	phase := mesh.PhaseConverged
	specReason := "converged"
	specMsg := ""
	if directDeniedBlock || len(res.IsolatedPeers) > 0 || plan.Hy2Action == mesh.Hy2Frozen || plan.LastUpstreamGuard || hy2FallbackPort > 0 || len(plan.WarningReasons) > 0 {
		phase = mesh.PhaseDegraded
		if directDeniedBlock {
			specReason = "direct_egress_denied"
		} else if len(plan.WarningReasons) > 0 {
			specReason = plan.WarningReasons[0]
		} else if len(res.IsolatedPeers) > 0 {
			specReason = "upstream_degraded"
		} else if hy2FallbackPort > 0 {
			specReason = fmt.Sprintf("udp_port_fallback=%d", hy2FallbackPort)
		}
		specMsg = strings.Join(append(slices.Clone(res.Warnings), upstreamIssues...), "; ")
	}
	if t.role != "" && t.role != id.Role {
		id.Role = t.role
		_ = mesh.SaveAgentIdentity(meshDir, id)
	}

	newStatus := buildNodeStatus(updated, t.selected.version(), id, spec, spec.DesiredGen, spec.DesiredHash, phase, specReason, specMsg, upstreamIssues, hy2FallbackPort, plan.Hy2Action == mesh.Hy2Frozen, true, "", t.now)
	d.refreshReconciledRoutes(statePath, updated, plan.NoProxy, t.now)
	if err := saveReconciledStatus(meshDir, id, spec, &newStatus); err != nil {
		return res, err
	}
	if err := fixMeshOwnership(meshDir); err != nil {
		return res, err
	}
	_ = t.events.Append(mesh.Event{
		Timestamp: t.now, Level: "info", Type: "SpecApplied",
		NodeID: id.NodeID, NodeName: id.NodeName,
		Message: fmt.Sprintf("节点 %s (ip=%s) 已生效 gen=%d (phase=%s, egress=%s, 上报线路=%d)", id.NodeName, updated.Host, spec.DesiredGen, phase, updated.egressMode(), len(newStatus.PublishedRoutes)),
	})

	res.Host = updated.Host
	res.AppliedGen = spec.DesiredGen
	res.Phase = phase
	res.EgressMode = updated.egressMode()
	res.DirectAllowed = updated.directMode() != directOff
	res.ActiveRevision = updated.id()
	res.publishAfterSync(meshDir, id, &newStatus, subClient)
	return res, nil
}

func classifySyncError(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "状态锁"):
		return "lock_busy"
	case strings.Contains(msg, ".pending"):
		return "pending_tx"
	case strings.Contains(msg, "firewalld") || strings.Contains(msg, "防火墙"):
		return "firewall_failed"
	case strings.Contains(msg, "验证失败"):
		return "verify_failed"
	default:
		return "rollback_kept_old"
	}
}

// pruneAutoRevisions removes oldest auto-created revisions past maxKeep,
// strictly protecting current, previous, and any manually created revisions.
func (d deployment) pruneAutoRevisions(statePath string, autoRevs []string, maxKeep int) []string {
	if maxKeep <= 0 {
		maxKeep = 10
	}
	if len(autoRevs) <= maxKeep {
		return autoRevs
	}
	s, err := load(statePath)
	if err != nil {
		return autoRevs
	}
	dir := filepath.Dir(statePath)
	keep := make([]string, 0, len(autoRevs))
	excess := len(autoRevs) - maxKeep
	for _, revID := range autoRevs {
		if excess > 0 && revID != s.Revision && revID != s.Previous {
			if err := pruneRevision(dir, revID, false); err == nil {
				excess--
				continue
			}
		}
		keep = append(keep, revID)
	}
	return keep
}
