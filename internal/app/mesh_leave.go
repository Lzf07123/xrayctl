package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"xrayctl/internal/mesh"
)

type leaveTransaction struct {
	Purging            bool                    `json:"purging,omitempty"`
	StoppedAt          time.Time               `json:"stopped_at,omitzero"`
	CleanedAt          time.Time               `json:"cleaned_at,omitzero"`
	RemoteRetirements  []mesh.RemoteRetirement `json:"remote_retirements,omitempty"`
	ClusterID          string                  `json:"cluster_id"`
	NodeID             string                  `json:"node_id"`
	NodeName           string                  `json:"node_name"`
	IsControlPlane     bool                    `json:"is_control_plane"`
	Forced             bool                    `json:"forced,omitempty"`
	StartedAt          time.Time               `json:"started_at"`
	UpdatedAt          time.Time               `json:"updated_at"`
	Stage              string                  `json:"stage"` // backup_created | standalone_restored | units_removed | committed
	BackupDir          string                  `json:"backup_dir"`
	PreLeaveRevision   string                  `json:"pre_leave_revision,omitempty"`
	StandaloneRevision string                  `json:"standalone_revision,omitempty"`
	LastError          string                  `json:"last_error,omitempty"`
	LeaveID            string                  `json:"leave_id,omitempty"`
	Drained            bool                    `json:"drained,omitempty"`
	Reported           bool                    `json:"reported,omitempty"`
	StaticTargets      []mesh.StaticTarget     `json:"static_targets,omitempty"`
	StaticHolders      []mesh.StaticCleanup    `json:"static_holders,omitempty"`
}

func leaveTxPath(statePath string) string {
	return filepath.Join(filepath.Dir(statePath), "mesh-leave.pending")
}

func loadLeaveTx(statePath string) (leaveTransaction, bool, error) {
	data, err := mesh.ReadPrivateFileSafe(leaveTxPath(statePath), mesh.MaxMeshStateFileSize)
	if os.IsNotExist(err) {
		return leaveTransaction{}, false, nil
	}
	if err != nil {
		return leaveTransaction{}, false, err
	}
	var tx leaveTransaction
	if err := json.Unmarshal(data, &tx); err != nil {
		return leaveTransaction{}, false, fmt.Errorf("退群事务文件损坏，%w", err)
	}
	return tx, true, nil
}

func saveLeaveTx(statePath string, tx leaveTransaction) error {
	tx.UpdatedAt = time.Now().UTC()
	return mesh.WriteFileAtomic(leaveTxPath(statePath), mesh.MarshalPrettyJSON(tx), 0600)
}

func (rt meshRuntime) notifyLeave(id mesh.AgentIdentity, tx leaveTransaction, clean bool) error {
	if len(id.ControlPlanes) == 0 {
		return errors.New("缺少控制机地址")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	dial, cleanup, err := rt.dialControlPlane(ctx, id.ControlPlanes[0])
	if err != nil {
		return err
	}
	defer cleanup()
	ag, err := mesh.NewNodeAgent(rt.meshDir(), dial)
	if err != nil {
		return err
	}
	defer ag.Close()
	return ag.SendLeave(ctx, tx.LeaveID, tx.StaticTargets, clean)
}

func (rt meshRuntime) cmdLeave(opts meshCLIOptions) error {
	meshDir := rt.meshDir()
	// Prefer root-only root_trust.json for authoritative IsControlPlane/identity;
	// fall back to agent/identity.json only when root_trust.json is missing AND --force is set.
	trust, trustErr := mesh.LoadRootTrust(meshDir)
	id, idErr := mesh.LoadAgentIdentity(meshDir)
	existingTx, hasTx, txErr := loadLeaveTx(rt.statePath)
	if txErr != nil {
		return fmt.Errorf("检测到损坏的退群事务文件：%w", txErr)
	}
	if existingTx.Purging {
		return errors.New("卸载尚未完成，请继续 uninstall --purge --apply")
	}
	if trustErr != nil && idErr != nil && !hasTx {
		return errors.New("本机当前未加入任何集群")
	}
	if trustErr == nil {
		id.ClusterID = trust.ClusterID
		id.NodeID = trust.NodeID
		if trust.NodeName != "" {
			id.NodeName = trust.NodeName
		}
		id.IsControlPlane = trust.IsControlPlane
		id.CACertPEM = trust.CACertPEM
	} else if hasTx {
		id.ClusterID = existingTx.ClusterID
		id.NodeID = existingTx.NodeID
		id.NodeName = existingTx.NodeName
		id.IsControlPlane = existingTx.IsControlPlane
	} else if !opts.force {
		return fmt.Errorf("退群预检查失败（根信任锚异常，确认风险后可加 --force 重试）：%w", trustErr)
	}

	var localHost string
	if st, stErr := mesh.LoadAgentStatus(meshDir); stErr == nil {
		localHost = st.Host
	}
	var cpImpactedData []string
	var activeMembers int
	holders := existingTx.StaticHolders
	agentSpec, specErr := mesh.LoadAgentSpec(meshDir)
	if !hasTx && len(agentSpec.StaticUpstreams) != 0 {
		if trustErr != nil || agentSpec.ClusterID != trust.ClusterID || agentSpec.NodeID != trust.NodeID ||
			mesh.VerifyNodeSpecSignature(agentSpec, trust.CACertPEM, time.Now()) != nil {
			specErr = errors.New("无法核实静态授权清单")
			agentSpec = mesh.NodeSpec{}
		}
	}
	if !hasTx && specErr != nil && !opts.force {
		return fmt.Errorf("读取退群授权清单失败，可用 --force 执行本机清理，%w", specErr)
	}
	if id.IsControlPlane {
		if !hasTx {
			var err error
			holders, err = mesh.StaticHolders(meshDir)
			if err != nil {
				return err
			}
		}
		cpImpactedData = []string{
			"集群 CA 私钥 (ca.key.json)",
			"节点吊销列表 (revoked.json)",
			"节点加入口令 (tokens.json)",
			"集群身份与根信任锚 (root_trust.json / agent/identity.json)",
			"集群声明式配置与节点状态 (cluster.yaml / cluster_state.json)",
			"Sub-Store 私有凭据与推送状态 (substore.secret.yaml / subscriptions/)",
		}
		if cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil); err == nil {
			for _, rec := range cpSrv.StateSnapshot().Nodes {
				if !rec.IsControlPlane && (rec.LeaseState == mesh.LeaseReady || rec.LeaseState == mesh.LeaseSuspect) {
					activeMembers++
				}
			}
		}
	}
	if !opts.apply {
		actions := []string{
			"预检查并创建受保护集群状态备份 (0700/0600)",
			"持久化退群事务记录 (mesh-leave.pending)",
			"剥离托管上游与集群凭据，恢复并验证单机独立代理模式",
			"停用、卸载并复核集群托管 systemd 单元",
			"提交退群事务并清理 " + meshDir,
		}
		if !id.IsControlPlane {
			actions = append([]string{"通告控制机 draining 平滑摘除"}, actions...)
		}
		view := object{
			"applied":          false,
			"cluster_id":       id.ClusterID,
			"node_id":          id.NodeID,
			"node_name":        id.NodeName,
			"host":             localHost,
			"is_control_plane": id.IsControlPlane,
			"pending_retry":    hasTx,
			"static_holders":   holders,
			"static_targets":   agentSpec.StaticUpstreams,
			"actions":          actions,
		}
		if id.IsControlPlane {
			remote := existingTx.RemoteRetirements
			if !hasTx {
				var err error
				remote, err = pendingRemoteRetirement(meshDir)
				if err != nil {
					return err
				}
			}
			view["remote_retirements"] = remote
			view["control_plane_warning"] = "控制机退群将停止全网控制面服务并清理本地控制面状态目录（关键凭据与状态将先自动备份至 0700 目录保留）"
			view["static_exclusions"] = []string{"static-vault.json", mesh.StaticVaultKey, mesh.StaticKeyFile, "agent/static-lease.json"}
			view["impacted_data"] = cpImpactedData
			view["active_member_nodes"] = activeMembers
		}
		if opts.jsonOutput {
			_, err := rt.stdout.Write(asJSON(view))
			return err
		}
		if id.IsControlPlane {
			for _, h := range holders {
				fmt.Fprintf(rt.stdout, "静态上游 · %s 曾分配凭据 %v，退群将撤销分发，供应商停用须另行确认。\n", h.Name, h.Pending)
			}
			_, err := fmt.Fprintf(rt.stdout, "预览 · 控制机退出集群 %s · 节点 %s (%s)\n警告：当前为集群控制机（尚有 %d 个活跃成员节点），退群将影响 CA 私钥、吊销列表、口令、cluster.yaml、Sub-Store 凭据与全网控制面；执行前会自动创建 0700 受控备份。添加 --apply 执行。\n",
				id.ClusterID, id.NodeName, formatHostOrDash(localHost), activeMembers)
			return err
		}
		_, err := fmt.Fprintf(rt.stdout, "预览 · 退出集群 %s · 节点 %s (%s)\n将通告控制机平滑摘除，创建事务与备份，恢复并验证单机独立代理，再卸载集群守护单元并清理集群状态。添加 --apply 执行。\n",
			id.ClusterID, id.NodeName, formatHostOrDash(localHost))
		return err
	}

	now := time.Now().UTC()
	var drainErr error

	// Step 1: Initialize or resume leave transaction with controlled 0700/0600 backup.
	var tx leaveTransaction
	if hasTx && existingTx.BackupDir != "" {
		tx = existingTx
		if tx.NodeID != id.NodeID || tx.ClusterID != id.ClusterID || tx.IsControlPlane != id.IsControlPlane {
			return errors.New("退群事务与当前集群身份不一致")
		}
		tx.Forced = tx.Forced || opts.force
	} else {
		leaveID := ""
		if _, err := os.Lstat(filepath.Join(meshDir, mesh.StaticKeyFile)); !id.IsControlPlane && (err == nil || len(agentSpec.StaticUpstreams) > 0) {
			leaveID, err = randomUUIDv4()
			if err != nil {
				return err
			}
		}
		backupDir, bErr := backupMeshStateForLeave(rt.statePath, meshDir, now)
		if bErr != nil {
			return fmt.Errorf("退群预备备份失败，已中止并保留完整集群状态：%w", bErr)
		}
		curSel, _ := load(rt.statePath)
		tx = leaveTransaction{
			ClusterID:        id.ClusterID,
			NodeID:           id.NodeID,
			NodeName:         id.NodeName,
			IsControlPlane:   id.IsControlPlane,
			Forced:           opts.force,
			StartedAt:        now,
			Stage:            "backup_created",
			BackupDir:        backupDir,
			PreLeaveRevision: curSel.Revision,
			LeaveID:          leaveID,
			StaticTargets:    agentSpec.StaticUpstreams,
			StaticHolders:    holders,
		}
		if id.IsControlPlane {
			tx.RemoteRetirements, bErr = pendingRemoteRetirement(meshDir)
			if bErr != nil {
				return errors.Join(bErr, removeLeaveBackup(rt.statePath, backupDir))
			}
		}
		if err := saveLeaveTx(rt.statePath, tx); err != nil {
			return errors.Join(fmt.Errorf("持久化退群事务记录失败，已保留集群状态：%w", err), removeLeaveBackup(rt.statePath, backupDir))
		}
	}

	failLeave := func(stepErr error, standaloneRestored, unitsRemoved, serviceHealthy, permsOK bool) error {
		tx.LastError = mesh.SanitizeMessage(stepErr.Error())
		stepErr = errors.Join(stepErr, saveLeaveTx(rt.statePath, tx))
		if opts.jsonOutput {
			_, _ = rt.stdout.Write(asJSON(object{
				"applied":              false,
				"left_cluster":         id.ClusterID,
				"node_name":            id.NodeName,
				"host":                 localHost,
				"forced":               opts.force,
				"stage":                tx.Stage,
				"backup_dir":           tx.BackupDir,
				"standalone_restored":  standaloneRestored,
				"units_removed":        unitsRemoved,
				"local_committed":      false,
				"service_healthy":      serviceHealthy,
				"permissions_verified": permsOK,
				"partial_failure":      true,
				"error":                tx.LastError,
			}))
		}
		return fmt.Errorf("退群未完成（已保留集群状态与备份 %s，排查后可重新执行 mesh leave --apply 重试）：%w", tx.BackupDir, stepErr)
	}

	if !tx.Drained && tx.Stage == "backup_created" {
		if !id.IsControlPlane && (len(id.ControlPlanes) > 0 || tx.LeaveID != "") {
			drainErr = rt.notifyLeave(id, tx, false)
			if drainErr != nil && !tx.Forced {
				return failLeave(fmt.Errorf("无法向控制机发送 draining 下线通告（失联时可加 --force），%w", drainErr), false, false, false, true)
			}
			tx.Drained = drainErr == nil
		} else if id.IsControlPlane && len(holders) > 0 {
			if err := rt.withdrawStaticBeforeLeave(trust, id, tx); err != nil {
				return failLeave(err, false, false, false, true)
			}
			tx.Drained = true
		}
		if err := saveLeaveTx(rt.statePath, tx); err != nil {
			return err
		}
	}

	// Step 2: Restore standalone single-node configuration FIRST (keeping static upstreams,
	// stripping mesh config & managed upstreams), and verify active revision & service health
	// BEFORE removing any cluster state!
	standaloneRestored := tx.Stage == "standalone_restored" || tx.Stage == "units_removed" || tx.Stage == "local_cleaned"
	if !standaloneRestored {
		s, err := load(rt.statePath)
		if err != nil {
			return failLeave(fmt.Errorf("读取本机部署状态失败：%w", err), false, false, false, true)
		}
		if s.Revision == "" {
			return failLeave(errors.New("未找到活动部署修订，无法验证单机模式恢复"), false, false, false, true)
		}
		cur, err := readNode(filepath.Dir(rt.statePath), s.Revision)
		if err != nil {
			return failLeave(fmt.Errorf("读取当前修订 %s 失败：%w", s.Revision, err), false, false, false, true)
		}
		var staticUps []upstream
		for _, up := range cur.Upstreams {
			if !up.isManaged() {
				staticUps = append(staticUps, up)
			}
		}
		restored, err := rt.dep.up(request{
			options:          options{path: rt.statePath},
			clearMesh:        true,
			meshSync:         true,
			meshUpstreams:    staticUps,
			meshUpstreamsSet: true,
		})
		if err != nil {
			if hasClusterStatic(cur) && rt.dep.service.ctl != nil {
				err = errors.Join(err, rt.dep.service.run("stop"))
			}
			return failLeave(fmt.Errorf("恢复单机独立代理配置失败：%w", err), false, false, false, true)
		}
		// Post-restore verification: re-read selection + revision and confirm zero mesh residue.
		afterSel, err := load(rt.statePath)
		if err != nil || afterSel.Revision == "" {
			return failLeave(fmt.Errorf("验证恢复后的部署状态失败：%v", err), false, false, false, true)
		}
		verifiedNode, err := readNode(filepath.Dir(rt.statePath), afterSel.Revision)
		if err != nil {
			return failLeave(fmt.Errorf("验证恢复后的修订失败：%w", err), false, false, false, true)
		}
		if verifiedNode.Mesh != nil {
			return failLeave(errors.New("单机配置恢复后仍残留集群配置，已中止删除集群目录"), false, false, false, true)
		}
		for _, up := range verifiedNode.Upstreams {
			if up.isManaged() {
				return failLeave(fmt.Errorf("单机配置恢复后仍残留托管上游 %s，已中止删除集群目录", up.Name), false, false, false, true)
			}
		}
		if rt.dep.service.ctl != nil {
			svcState, fErr := rt.dep.service.checkFiles(filepath.Dir(rt.statePath), afterSel)
			if fErr != nil {
				return failLeave(fmt.Errorf("恢复后校验服务配置失败：%w", fErr), false, false, false, true)
			}
			if rErr := rt.dep.service.checkRunning(svcState, afterSel); rErr != nil {
				return failLeave(fmt.Errorf("恢复后校验业务服务监听失败：%w", rErr), false, false, false, true)
			}
		}
		tx.StandaloneRevision = restored.id()
		tx.StoppedAt = time.Now().UTC()
		tx.Stage = "standalone_restored"
		tx.LastError = ""
		if err := saveLeaveTx(rt.statePath, tx); err != nil {
			return failLeave(fmt.Errorf("更新退群事务阶段失败：%w", err), true, false, true, true)
		}
		standaloneRestored = true
	}

	if err := purgeStaticHistory(rt.statePath, &tx); err != nil {
		return failLeave(fmt.Errorf("清理历史授权失败，%w", err), true, false, true, true)
	}

	// Step 3: Stop, disable, remove, and verify removal of all cluster systemd units.
	unitsRemoved := tx.Stage == "units_removed" || tx.Stage == "local_cleaned"
	if !unitsRemoved {
		if _, rmErr := rt.systemd.removeUnits(); rmErr != nil {
			return failLeave(fmt.Errorf("卸载集群 systemd 单元失败：%w", rmErr), true, false, true, true)
		}
		tx.Stage = "units_removed"
		tx.LastError = ""
		if err := saveLeaveTx(rt.statePath, tx); err != nil {
			return failLeave(fmt.Errorf("更新退群事务阶段失败：%w", err), true, true, true, true)
		}
		unitsRemoved = true
	}

	// The same checklist is used by uninstall, while the tunnel binary is still available.
	warning, err := rt.finishRetirement(id, &tx)
	if err != nil {
		return failLeave(err, true, true, true, false)
	}
	drainErr = errors.Join(drainErr, warning)
	// Keep the controlled 0700 backup for control-plane leave so CA/CRL/config remain recoverable;
	// clean up temporary backup for successful worker leave.
	retainedBackup := ""
	if id.IsControlPlane {
		retainedBackup = tx.BackupDir
	}

	if opts.jsonOutput {
		out := object{
			"applied":              true,
			"left_cluster":         id.ClusterID,
			"controller_confirmed": tx.Drained,
			"cleanup_reported":     tx.Reported,
			"static_holders":       holders,
			"node_name":            id.NodeName,
			"host":                 localHost,
			"forced":               tx.Forced,
			"stopped_at":           tx.StoppedAt,
			"cleaned_at":           tx.CleanedAt,
			"remote_retirements":   tx.RemoteRetirements,
			"static_targets":       tx.StaticTargets,
			"standalone_restored":  true,
			"units_removed":        true,
			"local_committed":      true,
			"service_healthy":      true,
			"permissions_verified": true,
			"partial_failure":      false,
		}
		if retainedBackup != "" {
			out["backup_dir"] = retainedBackup
		}
		if drainErr != nil {
			out["drain_warning"] = mesh.SanitizeMessage(drainErr.Error())
		}
		_, err := rt.stdout.Write(asJSON(out))
		return err
	}
	if retainedBackup != "" {
		if len(holders) > 0 {
			fmt.Fprintln(rt.stdout, "静态上游分发已关闭，远端清理和供应商停用须单独核实，备份不含静态凭据库。")
		}
		_, err := fmt.Fprintf(rt.stdout, "控制机已退出集群 %s · 节点 %s (%s)，本机已恢复单节点独立代理模式。\n关键集群数据已受控备份至 %s (0700)，请妥善归档或确认无须恢复后手动清理。\n",
			id.ClusterID, id.NodeName, formatHostOrDash(localHost), retainedBackup)
		return err
	}
	if !tx.Drained {
		fmt.Fprintln(rt.stdout, "控制机撤权未确认，请在控制机按原节点身份补办吊销。")
	} else if tx.LeaveID != "" && !tx.Reported {
		fmt.Fprintln(rt.stdout, "本机清理已完成，控制机未确认收到清理回执。")
	}
	_, err = fmt.Fprintf(rt.stdout, "已退出集群 %s · 节点 %s (%s)，本机已恢复单节点独立代理模式。\n", id.ClusterID, id.NodeName, formatHostOrDash(localHost))
	return err
}
