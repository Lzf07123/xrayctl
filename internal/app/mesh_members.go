package app

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

func (rt meshRuntime) cmdNodeSetRole(opts meshCLIOptions) error {
	id, _, err := rt.requireControlPlane()
	if err != nil {
		return err
	}
	if opts.node == "" || opts.role == "" {
		return errors.New("请同时指定 --node 与 --role")
	}
	meshDir := rt.meshDir()
	ctrlPort := 0
	if len(id.ControlPlanes) > 0 {
		ctrlPort = id.ControlPlanes[0].ControlPort
	}
	var targetHost, targetName string
	var localCommitted bool
	var syncRes meshSyncResult
	var syncErr, auditErr error
	svcOK, permsOK, fnErr, postErr := rt.runWithControlPlaneDaemonPaused(ctrlPort, func() error {
		cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
		if err != nil {
			return err
		}
		err = cpSrv.SetNodeRole(opts.node, opts.role)
		if err != nil && !errors.Is(err, mesh.ErrAuditAfterCommit) {
			return err
		}
		auditErr = err
		localCommitted = true
		st := cpSrv.StateSnapshot()
		if !mesh.CanConsumeUpstreams(opts.role) {
			revoked, err := mesh.RevokedIDs(meshDir)
			if err != nil {
				return err
			}
			if err := mesh.ReconcileStaticRetirement(meshDir, st, revoked); err != nil {
				return fmt.Errorf("角色已提交，但静态授权清理未完成，%w", err)
			}
		}
		for _, rec := range st.Nodes {
			if strings.EqualFold(rec.NodeName, opts.node) || rec.NodeID == opts.node {
				targetHost = rec.Status.Host
				targetName = rec.NodeName
				break
			}
		}
		// Immediately propagate updated self NodeSpec & reconcile control plane
		// (reclaims exit credentials immediately if control plane itself was downgraded,
		// and updates routing/subscriptions if a remote peer was downgraded).
		if selfRec, ok := st.Nodes[id.NodeID]; ok && selfRec.DesiredSpec.NodeID != "" {
			if err := mesh.SaveAgentSpec(meshDir, selfRec.DesiredSpec); err != nil {
				return fmt.Errorf("角色已更新，但写入控制机 NodeSpec 失败：%w", err)
			}
		}
		if err := fixMeshOwnership(meshDir); err != nil {
			return fmt.Errorf("角色已更新，但校验集群目录权限失败：%w", err)
		}
		syncRes, syncErr = rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
		if syncErr != nil {
			return fmt.Errorf("角色变更已本地提交，但控制机本机协调失败：%w", syncErr)
		}
		return nil
	})
	if targetName == "" {
		targetName = opts.node
	}
	if _, hasPermErr := syncRes.SubStoreErrors["_permissions"]; hasPermErr {
		permsOK = false
	}
	rollout, rolloutErr := rt.loadRolloutSummary()
	subSynced := rolloutErr == nil && rolloutSubscriptionsSynced(rollout) && len(syncRes.SubStoreErrors) == 0
	criticalErr := errors.Join(auditErr, fnErr, postErr)
	partialFail := criticalErr != nil || !svcOK || !permsOK || rolloutErr != nil || len(syncRes.SubStoreErrors) > 0
	if opts.jsonOutput {
		out := object{
			"updated":              localCommitted,
			"node":                 targetName,
			"host":                 targetHost,
			"role":                 opts.role,
			"local_committed":      localCommitted,
			"service_healthy":      svcOK,
			"permissions_verified": permsOK,
			"cluster_converged":    rolloutErr == nil && rollout.Converged,
			"subscription_synced":  subSynced,
			"partial_failure":      partialFail,
			"rollout":              rollout,
		}
		if len(syncRes.SubStoreErrors) > 0 {
			out["substore_errors"] = syncRes.SubStoreErrors
		}
		if criticalErr != nil {
			out["error"] = mesh.SanitizeMessage(criticalErr.Error())
		}
		if _, wErr := rt.stdout.Write(asJSON(out)); wErr != nil {
			return wErr
		}
		return criticalErr
	}
	if criticalErr != nil {
		return criticalErr
	}
	_, _ = fmt.Fprintf(rt.stdout, "已将节点 %s (%s) 的角色更新为 %s，并重新编译 ClusterSpec\n", targetName, formatHostOrDash(targetHost), opts.role)
	if len(syncRes.SubStoreErrors) > 0 {
		_, _ = fmt.Fprintf(rt.stdout, "告警 · 角色变更已本地提交，但外部 Sub-Store 订阅同步存在部分失败\n")
	}
	return writeRolloutText(rt.stdout, rollout)
}

func (rt meshRuntime) cmdNodeKick(opts meshCLIOptions) error {
	id, _, err := rt.requireControlPlane()
	if err != nil {
		return err
	}
	if opts.node == "" {
		return errors.New("请指定要踢出的节点编号，如 xrayctl mesh node kick US01 --apply")
	}
	meshDir := rt.meshDir()
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
	if err != nil {
		return err
	}
	st := cpSrv.StateSnapshot()
	var target mesh.ClusterNodeRecord
	found := false
	for _, r := range st.Nodes {
		if strings.EqualFold(r.NodeName, opts.node) || r.NodeID == opts.node {
			target = r
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("未找到集群节点 %q", opts.node)
	}
	if target.IsControlPlane {
		return errors.New("不能踢出当前控制机自身，如需退群请执行 mesh leave")
	}
	if !opts.apply {
		view := object{
			"applied":     false,
			"node_id":     target.NodeID,
			"node_name":   target.NodeName,
			"host":        target.Status.Host,
			"region":      target.Region,
			"role":        target.Role,
			"lease_state": target.LeaseState,
			"actions":     []string{"吊销该节点 mTLS 证书 (revoked.json)", "从集群节点列表移除记录", "重新编译 ClusterSpec 并触发全网入口摘除与 Sub-Store 同步"},
		}
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(view))
			return err
		}
		_, err = fmt.Fprintf(rt.stdout, "预览 · 将踢出节点 %s (公网 IP %s · 地区 %s · 角色 %s · 租约 %s)\n将吊销其 mTLS 证书、移除节点记录并刷新全网入口与 Sub-Store，添加 --apply 执行。\n",
			target.NodeName, formatHostOrDash(target.Status.Host), target.Region, target.Role, target.LeaseState)
		return err
	}

	ctrlPort := 0
	if len(id.ControlPlanes) > 0 {
		ctrlPort = id.ControlPlanes[0].ControlPort
	}
	var rec mesh.ClusterNodeRecord
	var localCommitted bool
	var syncRes meshSyncResult
	svcOK, permsOK, fnErr, postErr := rt.runWithControlPlaneDaemonPaused(ctrlPort, func() error {
		freshSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
		if err != nil {
			return err
		}
		kicked, err := freshSrv.KickNode(opts.node, "admin_kicked")
		rec = kicked
		if kicked.NodeID != "" {
			localCommitted = true
			err = errors.Join(err, mesh.WithdrawStatic(meshDir, kicked.NodeID))
			if aErr := mesh.AppendSecurityAuditEvent(meshDir, mesh.Event{
				Level: "warn", Type: "NodeKicked",
				NodeID: kicked.NodeID, NodeName: kicked.NodeName, Reason: "admin_kicked",
				Message: fmt.Sprintf("管理员踢出节点 %s (ip=%s, id=%s)，证书已吊销并从集群移除", kicked.NodeName, formatHostOrDash(kicked.Status.Host), kicked.NodeID),
			}); aErr != nil {
				err = errors.Join(err, fmt.Errorf("写入安全审计日志失败：%w", aErr))
			}
		}
		if err != nil {
			return err
		}
		st := freshSrv.StateSnapshot()
		if selfRec, ok := st.Nodes[id.NodeID]; ok && selfRec.DesiredSpec.NodeID != "" {
			if err := mesh.SaveAgentSpec(meshDir, selfRec.DesiredSpec); err != nil {
				return fmt.Errorf("节点已踢出并吊销，但写入控制机 NodeSpec 失败：%w", err)
			}
		}
		if err := fixMeshOwnership(meshDir); err != nil {
			return fmt.Errorf("节点已踢出并吊销，但校验集群目录权限失败：%w", err)
		}
		res, syncErr := rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
		syncRes = res
		if syncErr != nil {
			return fmt.Errorf("节点已踢出并吊销（已本地提交），但控制机本机协调失败：%w", syncErr)
		}
		return nil
	})
	if _, hasPermErr := syncRes.SubStoreErrors["_permissions"]; hasPermErr {
		permsOK = false
	}
	rollout, rolloutErr := rt.loadRolloutSummary()
	subSynced := rolloutErr == nil && rolloutSubscriptionsSynced(rollout) && len(syncRes.SubStoreErrors) == 0
	criticalErr := errors.Join(fnErr, postErr)
	partialFail := criticalErr != nil || !svcOK || !permsOK || rolloutErr != nil || len(syncRes.SubStoreErrors) > 0
	if opts.jsonOutput {
		out := object{
			"applied":              localCommitted,
			"kicked_node_id":       rec.NodeID,
			"kicked_node_name":     rec.NodeName,
			"kicked_host":          rec.Status.Host,
			"local_committed":      localCommitted,
			"service_healthy":      svcOK,
			"permissions_verified": permsOK,
			"cluster_converged":    rolloutErr == nil && rollout.Converged,
			"subscription_synced":  subSynced,
			"partial_failure":      partialFail,
			"rollout":              rollout,
		}
		if len(syncRes.SubStoreErrors) > 0 {
			out["substore_errors"] = syncRes.SubStoreErrors
		}
		if criticalErr != nil {
			out["error"] = mesh.SanitizeMessage(criticalErr.Error())
		}
		if _, wErr := rt.stdout.Write(asJSON(out)); wErr != nil {
			return wErr
		}
		return criticalErr
	}
	if criticalErr != nil {
		return criticalErr
	}
	_, _ = fmt.Fprintf(rt.stdout, "已踢出节点 %s (公网 IP %s · ID %s)，证书已吊销并已触发全网摘除与订阅更新。\n",
		rec.NodeName, formatHostOrDash(rec.Status.Host), rec.NodeID)
	if len(syncRes.SubStoreErrors) > 0 {
		_, _ = fmt.Fprintf(rt.stdout, "告警 · 节点吊销已本地提交，但外部 Sub-Store 订阅更新存在部分失败（请检查 mesh sub status）\n")
	}
	return writeRolloutText(rt.stdout, rollout)
}

func (rt meshRuntime) cmdNodePrune(opts meshCLIOptions) error {
	id, _, err := rt.requireControlPlane()
	if err != nil {
		return err
	}
	meshDir := rt.meshDir()
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
	if err != nil {
		return err
	}
	st := cpSrv.StateSnapshot()
	var candidates []mesh.ClusterNodeRecord
	for _, r := range st.Nodes {
		if !r.IsControlPlane && (r.LeaseState == mesh.LeaseRemoved || r.LeaseState == mesh.LeaseOffline) {
			candidates = append(candidates, r)
		}
	}
	slices.SortFunc(candidates, func(a, b mesh.ClusterNodeRecord) int {
		return strings.Compare(a.NodeName, b.NodeName)
	})
	if len(candidates) == 0 {
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(object{"applied": opts.apply, "pruned": []any{}}))
			return err
		}
		_, err = fmt.Fprintln(rt.stdout, "当前集群没有需要清理的已移除/离线节点记录。")
		return err
	}
	toView := func(recs []mesh.ClusterNodeRecord) []object {
		out := make([]object, 0, len(recs))
		for _, r := range recs {
			out = append(out, object{
				"node_id":     r.NodeID,
				"node_name":   r.NodeName,
				"host":        r.Status.Host,
				"region":      r.Region,
				"role":        r.Role,
				"lease_state": r.LeaseState,
			})
		}
		return out
	}
	if !opts.apply {
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(object{"applied": false, "candidates": toView(candidates)}))
			return err
		}
		var b strings.Builder
		fmt.Fprintf(&b, "预览 · 将清理以下 %d 个已移除/离线节点记录（添加 --apply 执行）：\n", len(candidates))
		for _, r := range candidates {
			fmt.Fprintf(&b, "  %-6s %-15s %-4s %-5s %s\n", r.NodeName, formatHostOrDash(r.Status.Host), r.Region, r.Role, r.LeaseState)
		}
		_, err = io.WriteString(rt.stdout, b.String())
		return err
	}
	ctrlPort := 0
	if len(id.ControlPlanes) > 0 {
		ctrlPort = id.ControlPlanes[0].ControlPort
	}
	var pruned []mesh.ClusterNodeRecord
	var localCommitted bool
	var syncRes meshSyncResult
	svcOK, permsOK, fnErr, postErr := rt.runWithControlPlaneDaemonPaused(ctrlPort, func() error {
		freshSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
		if err != nil {
			return err
		}
		list, err := freshSrv.PruneRemovedNodes()
		if err != nil {
			return err
		}
		pruned = list
		localCommitted = true
		for _, rec := range list {
			if err := mesh.WithdrawStatic(meshDir, rec.NodeID); err != nil {
				return err
			}
		}
		st := freshSrv.StateSnapshot()
		if selfRec, ok := st.Nodes[id.NodeID]; ok && selfRec.DesiredSpec.NodeID != "" {
			if err := mesh.SaveAgentSpec(meshDir, selfRec.DesiredSpec); err != nil {
				return err
			}
		}
		if err := fixMeshOwnership(meshDir); err != nil {
			return fmt.Errorf("离线节点已清理，但校验集群目录权限失败：%w", err)
		}
		res, syncErr := rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
		syncRes = res
		if syncErr != nil {
			return fmt.Errorf("离线节点已清理（已本地提交），但控制机本机协调失败：%w", syncErr)
		}
		return nil
	})
	if _, hasPermErr := syncRes.SubStoreErrors["_permissions"]; hasPermErr {
		permsOK = false
	}
	rollout, rolloutErr := rt.loadRolloutSummary()
	subSynced := rolloutErr == nil && rolloutSubscriptionsSynced(rollout) && len(syncRes.SubStoreErrors) == 0
	criticalErr := errors.Join(fnErr, postErr)
	partialFail := criticalErr != nil || !svcOK || !permsOK || rolloutErr != nil || len(syncRes.SubStoreErrors) > 0
	if opts.jsonOutput {
		out := object{
			"applied":              localCommitted,
			"pruned":               toView(pruned),
			"local_committed":      localCommitted,
			"service_healthy":      svcOK,
			"permissions_verified": permsOK,
			"cluster_converged":    rolloutErr == nil && rollout.Converged,
			"subscription_synced":  subSynced,
			"partial_failure":      partialFail,
			"rollout":              rollout,
		}
		if len(syncRes.SubStoreErrors) > 0 {
			out["substore_errors"] = syncRes.SubStoreErrors
		}
		if criticalErr != nil {
			out["error"] = mesh.SanitizeMessage(criticalErr.Error())
		}
		if _, wErr := rt.stdout.Write(asJSON(out)); wErr != nil {
			return wErr
		}
		return criticalErr
	}
	if criticalErr != nil {
		return criticalErr
	}
	var b strings.Builder
	fmt.Fprintf(&b, "已清理 %d 个已移除/离线节点记录：\n", len(pruned))
	for _, r := range pruned {
		fmt.Fprintf(&b, "  - %s (公网 IP %s · %s · %s)\n", r.NodeName, formatHostOrDash(r.Status.Host), r.Region, r.Role)
	}
	_, _ = io.WriteString(rt.stdout, b.String())
	return writeRolloutText(rt.stdout, rollout)
}

func (rt meshRuntime) cmdRotateExit(opts meshCLIOptions) error {
	meshDir := rt.meshDir()
	_, id, spec, err := loadVerifiedMeshTrustAndSpec(meshDir, time.Now().UTC())
	if err != nil {
		return err
	}
	if spec.NoProxy || !spec.ExposeExit || (spec.Role != "" && !mesh.CanProvideExit(spec.Role)) {
		return errors.New("当前节点角色未授权集群专用出口 (mesh-exit)，拒绝轮换")
	}
	s, err := load(rt.statePath)
	if err != nil || s.Revision == "" {
		return errors.New("没有已部署的本机节点")
	}
	cur, err := readNode(filepath.Dir(rt.statePath), s.Revision)
	if err != nil {
		return err
	}
	if cur.Mesh == nil || cur.Mesh.ExitUUID == "" {
		return errors.New("当前节点未启用集群专用出口 (mesh-exit)")
	}
	if !opts.apply {
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(object{"applied": false, "node_name": id.NodeName, "rotate_vless_exit": true, "rotate_hy2_exit": cur.Hy2 != nil && spec.ExposeHy2Exit}))
			return err
		}
		_, err = fmt.Fprintf(rt.stdout, "预览 · 轮换节点 %s 的集群专用出口凭据 (mesh-exit)，添加 --apply 执行\n", id.NodeName)
		return err
	}
	nextMesh := *cur.Mesh
	nextMesh.ExitUUID, err = randomUUIDv4()
	if err != nil {
		return err
	}
	if cur.Hy2 != nil && spec.ExposeHy2Exit {
		nextMesh.ExitHy2Auth, err = randomHy2Secret()
		if err != nil {
			return err
		}
	} else {
		nextMesh.ExitHy2Auth = ""
	}
	updated, err := rt.dep.up(request{options: options{path: rt.statePath}, meshConfig: &nextMesh, meshSync: true})
	if err != nil {
		return err
	}
	prevSt, _ := mesh.LoadAgentStatus(meshDir)
	st := buildNodeStatus(updated, s.version(), id, spec, prevSt.AppliedGen, prevSt.AppliedHash, mesh.PhaseConverged, "converged", "", nil, 0, false, true, "", time.Now().UTC())
	if err := mesh.SaveAgentStatus(meshDir, st); err != nil {
		return err
	}
	if id.IsControlPlane {
		cpSrv, cpErr := mesh.NewControlPlaneServer(meshDir, nil)
		if cpErr != nil {
			return fmt.Errorf("已轮换本机出口凭据，但刷新控制面状态失败：%w", cpErr)
		}
		if _, _, uErr := cpSrv.UpdateControlPlaneSelfStatus(id.NodeID, st); uErr != nil {
			return fmt.Errorf("已轮换本机出口凭据，但刷新控制面状态失败：%w", uErr)
		}
	}
	if err := fixMeshOwnership(meshDir); err != nil {
		return err
	}
	_ = mesh.NewEventLog(filepath.Join(meshDir, "events.jsonl")).Append(mesh.Event{
		Level: "info", Type: "ExitRotated", NodeID: id.NodeID, NodeName: id.NodeName,
		Message: fmt.Sprintf("已轮换节点 %s 的集群专用出口凭据", id.NodeName),
	})
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{"applied": true, "node_name": id.NodeName, "host": updated.Host, "active_revision": updated.id()}))
		return err
	}
	_, err = fmt.Fprintf(rt.stdout, "已轮换节点 %s (公网 IP %s) 的集群专用出口凭据，其余入口节点将在下次心跳同步后自动切换。\n", id.NodeName, formatHostOrDash(updated.Host))
	return err
}

func (rt meshRuntime) cmdRevoke(opts meshCLIOptions) error {
	id, _, err := rt.requireControlPlane()
	if err != nil {
		return err
	}
	if opts.node == "" {
		return errors.New("请用 --node 指定要吊销的节点编号")
	}
	meshDir := rt.meshDir()
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
	if err != nil {
		return err
	}
	if !opts.apply {
		var host string
		for _, r := range cpSrv.StateSnapshot().Nodes {
			if strings.EqualFold(r.NodeName, opts.node) || r.NodeID == opts.node {
				host = r.Status.Host
				break
			}
		}
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(object{"applied": false, "node": opts.node, "host": host}))
			return err
		}
		_, err = fmt.Fprintf(rt.stdout, "预览 · 将吊销节点 %s (公网 IP %s) 证书并从全网入口与 Sub-Store 摘除，添加 --apply 执行\n", opts.node, formatHostOrDash(host))
		return err
	}
	ctrlPort := 0
	if len(id.ControlPlanes) > 0 {
		ctrlPort = id.ControlPlanes[0].ControlPort
	}
	var rec mesh.ClusterNodeRecord
	var localCommitted bool
	var syncRes meshSyncResult
	svcOK, permsOK, fnErr, postErr := rt.runWithControlPlaneDaemonPaused(ctrlPort, func() error {
		freshSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
		if err != nil {
			return err
		}
		revoked, err := freshSrv.RevokeNode(opts.node, "admin_revoked")
		rec = revoked
		if revoked.NodeID != "" {
			localCommitted = true
			err = errors.Join(err, mesh.WithdrawStatic(meshDir, revoked.NodeID))
			if aErr := mesh.AppendSecurityAuditEvent(meshDir, mesh.Event{
				Level: "warn", Type: "NodeRevoked",
				NodeID: revoked.NodeID, NodeName: revoked.NodeName, Reason: "admin_revoked",
				Message: fmt.Sprintf("管理员吊销节点 %s (ip=%s, id=%s) 证书并触发全网摘除", revoked.NodeName, formatHostOrDash(revoked.Status.Host), revoked.NodeID),
			}); aErr != nil {
				err = errors.Join(err, fmt.Errorf("写入安全审计日志失败：%w", aErr))
			}
		}
		if err != nil {
			return err
		}
		st := freshSrv.StateSnapshot()
		if selfRec, ok := st.Nodes[id.NodeID]; ok && selfRec.DesiredSpec.NodeID != "" {
			if err := mesh.SaveAgentSpec(meshDir, selfRec.DesiredSpec); err != nil {
				return fmt.Errorf("吊销已本地提交，但写入控制机 NodeSpec 失败：%w", err)
			}
		}
		if err := fixMeshOwnership(meshDir); err != nil {
			return fmt.Errorf("吊销已本地提交，但校验集群目录权限失败：%w", err)
		}
		// Trigger immediate local sync & Sub-Store update on control plane.
		// Never roll back the committed CRL revocation if downstream propagation fails!
		res, syncErr := rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
		syncRes = res
		if syncErr != nil {
			return fmt.Errorf("证书吊销已本地提交，但控制机本机协调失败：%w", syncErr)
		}
		return nil
	})
	if _, hasPermErr := syncRes.SubStoreErrors["_permissions"]; hasPermErr {
		permsOK = false
	}
	rollout, rolloutErr := rt.loadRolloutSummary()
	subSynced := rolloutErr == nil && rolloutSubscriptionsSynced(rollout) && len(syncRes.SubStoreErrors) == 0
	criticalErr := errors.Join(fnErr, postErr)
	partialFail := criticalErr != nil || !svcOK || !permsOK || rolloutErr != nil || len(syncRes.SubStoreErrors) > 0
	if opts.jsonOutput {
		out := object{
			"applied":              localCommitted,
			"revoked_node_id":      rec.NodeID,
			"revoked_node_name":    rec.NodeName,
			"revoked_host":         rec.Status.Host,
			"local_committed":      localCommitted,
			"service_healthy":      svcOK,
			"permissions_verified": permsOK,
			"cluster_converged":    rolloutErr == nil && rollout.Converged,
			"subscription_synced":  subSynced,
			"partial_failure":      partialFail,
			"rollout":              rollout,
		}
		if len(syncRes.SubStoreErrors) > 0 {
			out["substore_errors"] = syncRes.SubStoreErrors
		}
		if criticalErr != nil {
			out["error"] = mesh.SanitizeMessage(criticalErr.Error())
		}
		if _, wErr := rt.stdout.Write(asJSON(out)); wErr != nil {
			return wErr
		}
		return criticalErr
	}
	if criticalErr != nil {
		return criticalErr
	}
	_, _ = fmt.Fprintf(rt.stdout, "已吊销节点 %s (公网 IP %s · ID %s) 并触发全网摘除。\n", rec.NodeName, formatHostOrDash(rec.Status.Host), rec.NodeID)
	if len(syncRes.SubStoreErrors) > 0 {
		_, _ = fmt.Fprintf(rt.stdout, "告警 · 证书吊销已本地提交，但外部 Sub-Store 订阅同步存在部分失败（请检查 mesh sub status）\n")
	}
	return writeRolloutText(rt.stdout, rollout)
}
