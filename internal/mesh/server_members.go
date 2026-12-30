package mesh

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// ErrAuditAfterCommit signals that the state is durable and reconciliation must continue.
var ErrAuditAfterCommit = errors.New("变更已本地提交，但写入安全审计日志失败")

func (s *ControlPlaneServer) recordMemberChange(ev Event, changeErr error) error {
	if s.Events != nil {
		_ = s.Events.Append(ev)
	}
	if s.remoteSigner == nil && s.MeshDir != "" {
		if err := AppendSecurityAuditEvent(s.MeshDir, ev); err != nil {
			// Only an isolated audit failure permits reconciliation of the new targets.
			if changeErr != nil {
				return errors.Join(changeErr, fmt.Errorf("写入安全审计日志失败：%w", err))
			}
			return fmt.Errorf("%w：%w", ErrAuditAfterCommit, err)
		}
	}
	return changeErr
}

// SetNodeRole updates a node's runtime data-plane role, revokes stale exit
// endpoints when the new role cannot provide exit, and recompiles specs.
func (s *ControlPlaneServer) SetNodeRole(nodeName, newRole string) error {
	newRole = strings.ToLower(strings.TrimSpace(newRole))
	if !ValidNodeRole(newRole) {
		return fmt.Errorf("无效的角色 %q", newRole)
	}
	unlock, err := s.lockStateFile()
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	if err := s.syncDiskChangesLocked(false); err != nil {
		s.mu.Unlock()
		return err
	}
	var targetID string
	for id, rec := range s.state.Nodes {
		if strings.EqualFold(rec.NodeName, nodeName) || id == nodeName {
			targetID = id
			break
		}
	}
	if targetID == "" {
		s.mu.Unlock()
		return fmt.Errorf("未找到集群节点 %q", nodeName)
	}
	rec := s.state.Nodes[targetID]
	if rec.LeaseState != LeaseReady && rec.LeaseState != LeaseSuspect && rec.LeaseState != LeaseOffline {
		s.mu.Unlock()
		return errors.New("只能修改在管节点的角色")
	}
	if s.state.SpecGen == ^uint64(0) {
		s.mu.Unlock()
		return errors.New("集群代数已到上限")
	}
	if newRole == RoleNone && !rec.IsControlPlane {
		s.mu.Unlock()
		return errors.New("仅控制机支持设置为 --role none")
	}
	prevState, prevCompiled := s.cloneStateLocked(), s.compiled
	prevRec := s.state.Nodes[targetID]
	prevSpecGen := s.state.SpecGen
	oldRole := rec.Role
	rec.Role = newRole
	rec.Status.Role = newRole
	if !CanProvideExit(newRole) {
		rec.Status.ExitEndpoints = nil
		rec.Status.ExitEndpointsProof = nil
	}
	if newRole == RoleNone {
		rec.Status.ExitEndpoints = nil
		rec.Status.ExitEndpointsProof = nil
		rec.Status.PublishedRoutes = nil
		rec.MaintenanceDrain = false
		rec.MaintenanceDrainedAt = time.Time{}
		rec.MaintenanceDrainReason = ""
	}
	rec.StateGen++
	s.state.Nodes[targetID] = rec
	s.state.SpecGen++
	if s.spec != nil {
		if rec.LeaseState == LeaseOffline {
			// Offline members are excluded from compilation. Retain a signed,
			// non-serving identity so the next heartbeat can recover the role.
			if err := s.ensureDefaultNodeSpecLocked(targetID); err != nil {
				s.state.Nodes[targetID] = prevRec
				s.state.SpecGen = prevSpecGen
				s.mu.Unlock()
				return err
			}
		}
		compiled, cErr := s.compileLocked()
		if cErr != nil {
			s.state.Nodes[targetID] = prevRec
			s.state.SpecGen = prevSpecGen
			s.mu.Unlock()
			return fmt.Errorf("角色变更后重新编译 ClusterSpec 失败，%w", cErr)
		}
		s.compiled = compiled
	} else {
		if err := s.ensureDefaultNodeSpecLocked(targetID); err != nil {
			s.state.Nodes[targetID] = prevRec
			s.state.SpecGen = prevSpecGen
			s.mu.Unlock()
			return err
		}
	}
	s.state.UpdatedAt = s.now()
	err = s.saveRoleChangeLocked(s.state.Nodes[targetID])
	if err != nil {
		s.state, s.compiled = prevState, prevCompiled
		s.mu.Unlock()
		return err
	}
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	s.mu.Unlock()
	roleEv := Event{
		Timestamp: s.now(), Level: "info", Type: "RoleChanged",
		NodeID: rec.NodeID, NodeName: rec.NodeName,
		Message: fmt.Sprintf("节点 %s (ip=%s) 角色从 %s 变更为 %s", rec.NodeName, rec.Status.Host, oldRole, newRole),
	}
	auditErr := s.recordMemberChange(roleEv, nil)
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}
	return auditErr
}

// The state lock serializes this update with the issuer and CLI writers.
// Persist the authorization outside the agent's writable state first.
func (s *ControlPlaneServer) saveRoleChangeLocked(rec ClusterNodeRecord) error {
	old, err := LoadRootTrust(s.MeshDir)
	if err != nil {
		return err
	}
	next := old
	if rec.IsControlPlane {
		if rec.NodeID != old.NodeID {
			return errors.New("控制机身份不匹配")
		}
		next.AcceptedGen, next.AcceptedHash = rec.DesiredSpec.DesiredGen, rec.DesiredSpec.DesiredHash
		if rec.Role == RoleNone && len(old.DrainedNodes) > 0 && old.DrainedNodes[rec.NodeID] {
			next.DrainedNodes = maps.Clone(old.DrainedNodes)
			delete(next.DrainedNodes, rec.NodeID)
			if len(next.DrainedNodes) == 0 {
				next.DrainedNodes = nil
			}
		}
	} else {
		next.MemberRoles = maps.Clone(old.MemberRoles)
		if next.MemberRoles == nil {
			next.MemberRoles = make(map[string]string)
		}
		next.MemberRoles[rec.NodeID] = rec.Role
	}
	if err := SaveRootTrust(s.MeshDir, next); err != nil {
		return err
	}
	if err := s.saveStateLockedNoFlock(); err != nil {
		return errors.Join(err, SaveRootTrust(s.MeshDir, old))
	}
	return nil
}

// SetNodeMaintenanceDrain toggles a node's reversible maintenance drain flag
// without revoking identity or triggering permanent LeaseDraining/LeaseRemoved.
func (s *ControlPlaneServer) SetNodeMaintenanceDrain(nodeName string, drain bool, reason string) (ClusterNodeRecord, error) {
	if s.remoteSigner != nil {
		return ClusterNodeRecord{}, errors.New("仅控制机管理进程支持修改节点维护排空状态")
	}
	nodeName = strings.TrimSpace(nodeName)
	unlock, err := s.lockStateFile()
	if err != nil {
		return ClusterNodeRecord{}, err
	}
	defer unlock()
	s.mu.Lock()
	if err := s.syncDiskChangesLocked(false); err != nil {
		s.mu.Unlock()
		return ClusterNodeRecord{}, err
	}
	var targetID string
	for id, rec := range s.state.Nodes {
		if strings.EqualFold(rec.NodeName, nodeName) || id == nodeName {
			targetID = id
			break
		}
	}
	if targetID == "" {
		s.mu.Unlock()
		return ClusterNodeRecord{}, fmt.Errorf("未找到集群节点 %q", SanitizeMessage(nodeName))
	}
	rec := s.state.Nodes[targetID]
	if _, deleted := s.state.DeletedNodeIDs[targetID]; deleted ||
		(rec.LeaseState != LeaseReady && rec.LeaseState != LeaseSuspect && rec.LeaseState != LeaseOffline) {
		s.mu.Unlock()
		return ClusterNodeRecord{}, errors.New("只能对在管节点执行维护排空操作")
	}
	if rec.Role == RoleNone {
		s.mu.Unlock()
		return ClusterNodeRecord{}, errors.New("纯控制机（role=none）无数据面线路需要排空")
	}
	if rec.MaintenanceDrain == drain {
		s.mu.Unlock()
		return rec, nil
	}
	if s.state.SpecGen == ^uint64(0) {
		s.mu.Unlock()
		return ClusterNodeRecord{}, errors.New("集群代数已到上限")
	}

	prevState, prevCompiled := s.cloneStateLocked(), s.compiled
	now := s.now()
	cleanReason := SanitizeMessage(reason)
	rec.MaintenanceDrain = drain
	if drain {
		rec.MaintenanceDrainedAt = now
		rec.MaintenanceDrainReason = cleanReason
	} else {
		rec.MaintenanceDrainedAt = time.Time{}
		rec.MaintenanceDrainReason = ""
	}
	rec.StateGen++
	s.state.Nodes[targetID] = rec
	s.state.SpecGen++
	if s.spec != nil {
		if rec.LeaseState == LeaseOffline {
			if err := s.ensureDefaultNodeSpecLocked(targetID); err != nil {
				s.state, s.compiled = prevState, prevCompiled
				s.mu.Unlock()
				return ClusterNodeRecord{}, err
			}
		}
		compiled, cErr := s.compileLocked()
		if cErr != nil {
			s.state, s.compiled = prevState, prevCompiled
			s.mu.Unlock()
			return ClusterNodeRecord{}, fmt.Errorf("维护排空状态变更后重新编译 ClusterSpec 失败，%w", cErr)
		}
		s.compiled = compiled
	} else {
		if err := s.ensureDefaultNodeSpecLocked(targetID); err != nil {
			s.state, s.compiled = prevState, prevCompiled
			s.mu.Unlock()
			return ClusterNodeRecord{}, err
		}
	}
	s.state.UpdatedAt = now
	updated := s.state.Nodes[targetID]
	if err := s.saveDrainChangeLocked(updated); err != nil {
		s.state, s.compiled = prevState, prevCompiled
		s.mu.Unlock()
		return ClusterNodeRecord{}, err
	}
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	s.mu.Unlock()

	evType := "NodeMaintenanceUndrained"
	msg := fmt.Sprintf("节点 %s (ip=%s) 已退出维护排空状态并恢复路由编排", updated.NodeName, updated.Status.Host)
	evReason := ""
	if drain {
		evType = "NodeMaintenanceDrained"
		evReason = updated.MaintenanceDrainReason
		msg = fmt.Sprintf("节点 %s (ip=%s) 已进入维护排空状态（保留身份与证书，可逆恢复）", updated.NodeName, updated.Status.Host)
		if evReason != "" {
			msg += " · 原因: " + evReason
		}
	}
	drainEv := Event{
		Timestamp: now, Level: "info", Type: evType,
		NodeID: updated.NodeID, NodeName: updated.NodeName, Reason: evReason,
		Message: msg,
	}
	auditErr := s.recordMemberChange(drainEv, nil)
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}
	return updated, auditErr
}

// Persist RootTrust.DrainedNodes outside _xrayctl-mesh's write boundary before
// updating cluster_state.json, rolling back RootTrust if saving state fails.
func (s *ControlPlaneServer) saveDrainChangeLocked(rec ClusterNodeRecord) error {
	old, err := LoadRootTrust(s.MeshDir)
	if err != nil {
		return err
	}
	next := old
	next.DrainedNodes = maps.Clone(old.DrainedNodes)
	if rec.MaintenanceDrain {
		if next.DrainedNodes == nil {
			next.DrainedNodes = make(map[string]bool)
		}
		next.DrainedNodes[rec.NodeID] = true
	} else {
		delete(next.DrainedNodes, rec.NodeID)
		if len(next.DrainedNodes) == 0 {
			next.DrainedNodes = nil
		}
	}
	if err := SaveRootTrust(s.MeshDir, next); err != nil {
		return err
	}
	if err := s.saveStateLockedNoFlock(); err != nil {
		return errors.Join(err, SaveRootTrust(s.MeshDir, old))
	}
	return nil
}

func (s *ControlPlaneServer) clearDrainedTrustLocked(nodeIDs ...string) error {
	if s.remoteSigner != nil || s.MeshDir == "" || len(nodeIDs) == 0 {
		return nil
	}
	old, err := LoadRootTrust(s.MeshDir)
	if err != nil {
		if errors.Is(err, ErrRootTrustMissing) {
			return nil
		}
		return err
	}
	if len(old.DrainedNodes) == 0 {
		return nil
	}
	changed := false
	next := old
	next.DrainedNodes = maps.Clone(old.DrainedNodes)
	for _, id := range nodeIDs {
		if next.DrainedNodes[id] {
			delete(next.DrainedNodes, id)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if len(next.DrainedNodes) == 0 {
		next.DrainedNodes = nil
	}
	return SaveRootTrust(s.MeshDir, next)
}

// RevokeNode adds a node to revoked.json, marks it Removed, and recompiles immediately.
func (s *ControlPlaneServer) RevokeNode(nodeName, reason string) (ClusterNodeRecord, error) {
	unlock, err := s.lockStateFile()
	if err != nil {
		return ClusterNodeRecord{}, err
	}
	defer unlock()
	s.mu.Lock()
	if err := s.syncDiskChangesLocked(false); err != nil {
		s.mu.Unlock()
		return ClusterNodeRecord{}, err
	}
	var target ClusterNodeRecord
	found := false
	for _, rec := range s.state.Nodes {
		if strings.EqualFold(rec.NodeName, nodeName) || rec.NodeID == nodeName {
			target = rec
			found = true
			break
		}
	}
	if !found {
		s.mu.Unlock()
		return ClusterNodeRecord{}, fmt.Errorf("未找到集群节点 %q", nodeName)
	}
	if target.IsControlPlane {
		s.mu.Unlock()
		return ClusterNodeRecord{}, errors.New("不能吊销当前控制机自身，如需退群请执行 mesh leave")
	}
	now := s.now()
	if err := UpdateRevokedStore(s.RevokedPath, func(revoked *RevokedStore) error {
		revoked.Revoke(target.NodeID, target.NodeName, reason, now)
		return nil
	}); err != nil {
		s.mu.Unlock()
		return ClusterNodeRecord{}, err
	}
	target.LeaseState = LeaseRemoved
	target.OfflineSince = now
	target.MaintenanceDrain = false
	target.MaintenanceDrainedAt = time.Time{}
	target.MaintenanceDrainReason = ""
	target.Status.ExitEndpoints = nil
	target.Status.ExitEndpointsProof = nil
	target.Status.PublishedRoutes = nil
	s.state.Nodes[target.NodeID] = target
	var compileErr error
	prevSpecGen := s.state.SpecGen
	s.state.SpecGen++
	if s.spec != nil {
		if compiled, cErr := s.compileLocked(); cErr == nil {
			s.compiled = compiled
		} else {
			s.state.SpecGen = prevSpecGen
			compileErr = cErr
		}
	} else {
		for id := range s.state.Nodes {
			if id != target.NodeID {
				if cErr := s.ensureDefaultNodeSpecLocked(id); cErr != nil && compileErr == nil {
					s.state.SpecGen = prevSpecGen
					compileErr = cErr
				}
			}
		}
	}
	s.state.UpdatedAt = now
	trustErr := s.clearDrainedTrustLocked(target.NodeID)
	err = errors.Join(s.saveStateLockedNoFlock(), trustErr)
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	s.mu.Unlock()
	revokeEv := Event{
		Timestamp: now, Level: "warn", Type: "NodeRevoked",
		NodeID: target.NodeID, NodeName: target.NodeName, Reason: reason,
		Message: fmt.Sprintf("已吊销节点 %s (ip=%s, id=%s) 证书并从集群摘除", target.NodeName, target.Status.Host, target.NodeID),
	}
	if err != nil {
		revokeEv.Message = "证书吊销已提交，但保存集群状态失败"
		return target, s.recordMemberChange(revokeEv, fmt.Errorf("吊销记录已提交但保存集群状态失败，%w", err))
	}
	_ = PruneRouteObservationCache(s.MeshDir, activeNodeIDSet(stateCopy))
	if compileErr != nil {
		compileErr = fmt.Errorf("节点 %s 吊销已提交，但重新编译集群配置失败：%w", target.NodeName, compileErr)
	}
	err = s.recordMemberChange(revokeEv, compileErr)
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}
	return target, err
}

// KickNode revokes a member node's certificate (preventing silent reconnection),
// completely removes its node record from cluster state, preserves its retired
// NodeName in UsedNames, and recompiles ClusterSpec immediately.
func (s *ControlPlaneServer) KickNode(nodeName, reason string) (ClusterNodeRecord, error) {
	unlock, err := s.lockStateFile()
	if err != nil {
		return ClusterNodeRecord{}, err
	}
	defer unlock()
	s.mu.Lock()
	if err := s.syncDiskChangesLocked(false); err != nil {
		s.mu.Unlock()
		return ClusterNodeRecord{}, err
	}
	var target ClusterNodeRecord
	found := false
	for _, rec := range s.state.Nodes {
		if strings.EqualFold(rec.NodeName, nodeName) || rec.NodeID == nodeName {
			target = rec
			found = true
			break
		}
	}
	if !found {
		s.mu.Unlock()
		return ClusterNodeRecord{}, fmt.Errorf("未找到集群节点 %q", nodeName)
	}
	if target.IsControlPlane {
		s.mu.Unlock()
		return ClusterNodeRecord{}, errors.New("不能踢出当前控制机自身，如需退群请执行 mesh leave")
	}
	now := s.now()
	if err := UpdateRevokedStore(s.RevokedPath, func(revoked *RevokedStore) error {
		revoked.Revoke(target.NodeID, target.NodeName, reason, now)
		return nil
	}); err != nil {
		s.mu.Unlock()
		return ClusterNodeRecord{}, err
	}
	if s.state.UsedNames == nil {
		s.state.UsedNames = map[string]bool{}
	}
	if s.state.DeletedNodeIDs == nil {
		s.state.DeletedNodeIDs = map[string]time.Time{}
	}
	s.state.UsedNames[target.NodeName] = true
	s.state.DeletedNodeIDs[target.NodeID] = now
	delete(s.state.Nodes, target.NodeID)
	var compileErr error
	prevSpecGen := s.state.SpecGen
	s.state.SpecGen++
	if s.spec != nil {
		if compiled, cErr := s.compileLocked(); cErr == nil {
			s.compiled = compiled
		} else {
			s.state.SpecGen = prevSpecGen
			compileErr = cErr
		}
	} else {
		for id := range s.state.Nodes {
			if cErr := s.ensureDefaultNodeSpecLocked(id); cErr != nil && compileErr == nil {
				s.state.SpecGen = prevSpecGen
				compileErr = cErr
			}
		}
	}
	s.state.UpdatedAt = now
	trustErr := s.clearDrainedTrustLocked(target.NodeID)
	err = errors.Join(s.saveStateLockedNoFlock(), trustErr)
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	s.mu.Unlock()
	kickEv := Event{
		Timestamp: now, Level: "warn", Type: "NodeKicked",
		NodeID: target.NodeID, NodeName: target.NodeName, Reason: reason,
		Message: fmt.Sprintf("已踢出节点 %s (ip=%s, id=%s)，证书已吊销并从集群移除", target.NodeName, target.Status.Host, target.NodeID),
	}
	if err != nil {
		kickEv.Message = "证书吊销已提交，但保存踢出状态失败"
		return target, s.recordMemberChange(kickEv, fmt.Errorf("踢出与吊销已提交但保存集群状态失败，%w", err))
	}
	_ = PruneRouteObservationCache(s.MeshDir, activeNodeIDSet(stateCopy))
	if compileErr != nil {
		compileErr = fmt.Errorf("节点 %s 踢出与吊销已提交，但重新编译集群配置失败：%w", target.NodeName, compileErr)
	}
	err = s.recordMemberChange(kickEv, compileErr)
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}
	return target, err
}

// PruneRemovedNodes deletes all non-control-plane Removed/Offline node records
// from cluster state and recompiles ClusterSpec.
func (s *ControlPlaneServer) PruneRemovedNodes() ([]ClusterNodeRecord, error) {
	unlock, err := s.lockStateFile()
	if err != nil {
		return nil, err
	}
	defer unlock()
	s.mu.Lock()
	if err := s.syncDiskChangesLocked(false); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	now := s.now()
	if s.state.DeletedNodeIDs == nil {
		s.state.DeletedNodeIDs = map[string]time.Time{}
	}
	var pruned []ClusterNodeRecord
	var prunedIDs []string
	for id, rec := range s.state.Nodes {
		if rec.IsControlPlane {
			continue
		}
		if rec.LeaseState == LeaseRemoved || rec.LeaseState == LeaseOffline {
			pruned = append(pruned, rec)
			prunedIDs = append(prunedIDs, id)
			s.state.UsedNames[rec.NodeName] = true
			s.state.DeletedNodeIDs[id] = now
			delete(s.state.Nodes, id)
		}
	}
	if len(pruned) == 0 {
		s.mu.Unlock()
		return nil, nil
	}
	slices.SortFunc(pruned, func(a, b ClusterNodeRecord) int {
		return strings.Compare(a.NodeName, b.NodeName)
	})
	var compileErr error
	if s.spec != nil {
		prevSpecGen := s.state.SpecGen
		s.state.SpecGen++
		if compiled, cErr := s.compileLocked(); cErr == nil {
			s.compiled = compiled
		} else {
			s.state.SpecGen = prevSpecGen
			compileErr = cErr
		}
	}
	s.state.UpdatedAt = now
	trustErr := s.clearDrainedTrustLocked(prunedIDs...)
	err = errors.Join(s.saveStateLockedNoFlock(), trustErr)
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	_ = PruneRouteObservationCache(s.MeshDir, activeNodeIDSet(stateCopy))
	if s.Events != nil {
		var labels []string
		for _, r := range pruned {
			labels = append(labels, fmt.Sprintf("%s(%s)", r.NodeName, r.Status.Host))
		}
		_ = s.Events.Append(Event{
			Timestamp: now, Level: "info", Type: "NodesPruned",
			Message: fmt.Sprintf("已清理 %d 个已下线/已移除节点记录：%s", len(pruned), strings.Join(labels, ", ")),
		})
	}
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}
	if compileErr != nil {
		return pruned, fmt.Errorf("离线节点已清理，但重新编译集群配置失败：%w", compileErr)
	}
	return pruned, nil
}

// TickLeases executes the Node Lease state machine transitions:
// Ready -> Suspect (after suspectThreshold*heartbeatInterval, no restarts)
// Suspect -> Offline after offlineGrace. Only explicit retirement uses Removed.
func (s *ControlPlaneServer) TickLeases(now time.Time) bool {
	unlock, err := s.lockStateUpdate()
	if err != nil {
		if s.Events != nil {
			_ = s.Events.Append(Event{Level: "error", Type: "ClusterReloadFailed", Message: "锁定集群状态失败"})
		}
		return false
	}
	if err := s.syncDiskChangesLocked(false); err != nil {
		unlock()
		if s.Events != nil {
			_ = s.Events.Append(Event{Level: "error", Type: "ClusterReloadFailed", Message: SanitizeMessage(err.Error())})
		}
		return false
	}
	maint := DefaultMaintenanceConfig()
	if s.spec != nil {
		maint = s.spec.Nodes.Maintenance
	}
	suspectAfter := time.Duration(maint.SuspectThreshold) * maint.HeartbeatInterval.Duration
	offlineAfter := maint.OfflineGrace.Duration

	var rollback func()
	beginChange := func() {
		if rollback == nil {
			rollback = s.stageLeaseUpdateLocked()
			s.state.DeletedNodeIDs = maps.Clone(s.state.DeletedNodeIDs)
		}
	}
	needRecompile := false
	var events []Event

	for id, rec := range s.state.Nodes {
		if rec.IsControlPlane || rec.LeaseState == LeaseDraining {
			continue
		}
		if rec.LeaseState == LeaseRemoved || rec.LeaseState == LeaseOffline {
			removedAt := rec.OfflineSince
			if removedAt.IsZero() {
				removedAt = rec.DrainingSince
			}
			if removedAt.IsZero() {
				removedAt = rec.LastHeartbeat
			}
			gcAfter := maint.TombstoneTTL.Duration
			if gcAfter <= 0 {
				gcAfter = 24 * time.Hour
			}
			if !removedAt.IsZero() && now.Sub(removedAt) >= gcAfter {
				beginChange()
				if s.state.DeletedNodeIDs == nil {
					s.state.DeletedNodeIDs = map[string]time.Time{}
				}
				s.state.DeletedNodeIDs[id] = now.UTC()
				delete(s.state.Nodes, id)
				events = append(events, Event{
					Timestamp: now.UTC(), Level: "info", Type: "NodePruned",
					NodeID: rec.NodeID, NodeName: rec.NodeName, Reason: "removed_gc_expired",
					Message: fmt.Sprintf("已自动清理超过保留期 (%s) 的离线节点记录 %s (ip=%s)", gcAfter, rec.NodeName, rec.Status.Host),
				})
			}
			continue
		}
		if rec.LastHeartbeat.IsZero() {
			continue
		}
		age := now.Sub(rec.LastHeartbeat)
		if age >= offlineAfter {
			beginChange()
			rec.LeaseState = LeaseOffline
			rec.OfflineSince = now.UTC()
			rec.Status.SyncPhase = PhaseOffline
			rec.Status.PublishedRoutes = nil
			s.state.Nodes[id] = rec
			needRecompile = true
			events = append(events, Event{
				Timestamp: now.UTC(), Level: "error", Type: "NodeOffline",
				NodeID: rec.NodeID, NodeName: rec.NodeName, Reason: "offline_grace_exceeded",
				Message: fmt.Sprintf("节点 %s (ip=%s) 持续失联 %s（超过宽限期 %s），已判定离线并从上游与订阅摘除", rec.NodeName, rec.Status.Host, age.Round(time.Second), offlineAfter),
			})
		} else if age >= suspectAfter && rec.LeaseState == LeaseReady {
			beginChange()
			rec.LeaseState = LeaseSuspect
			rec.MissedHeartbeats = int(age / maint.HeartbeatInterval.Duration)
			s.state.Nodes[id] = rec
			events = append(events, Event{
				Timestamp: now.UTC(), Level: "warn", Type: "NodeSuspect",
				NodeID: rec.NodeID, NodeName: rec.NodeName, Reason: "heartbeat_missed",
				Message: fmt.Sprintf("节点 %s (ip=%s) 连续 %d 次未续约心跳，进入 Suspect 观察期（保持现有转发不重启）", rec.NodeName, rec.Status.Host, rec.MissedHeartbeats),
			})
		}
	}

	// Prune DeletedNodeIDs older than 7 days so cluster_state.json stays bounded.
	delCutoff := now.Add(-7 * 24 * time.Hour)
	for delID, delAt := range s.state.DeletedNodeIDs {
		if !delAt.IsZero() && delAt.Before(delCutoff) {
			beginChange()
			delete(s.state.DeletedNodeIDs, delID)
		}
	}
	if rollback == nil {
		unlock()
		return false
	}
	fail := func(kind string, err error) bool {
		rollback()
		unlock()
		if s.Events != nil {
			_ = s.Events.Append(Event{Timestamp: now.UTC(), Level: "error", Type: kind, Message: SanitizeMessage(err.Error())})
		}
		return false
	}
	if needRecompile && s.spec != nil {
		s.state.SpecGen++
		compiled, err := s.compileLocked()
		if err != nil {
			return fail("ClusterCompileFailed", err)
		}
		s.compiled = compiled
	}
	s.state.UpdatedAt = now.UTC()
	if err := s.saveStateLockedNoFlock(); err != nil {
		return fail("ClusterSaveFailed", err)
	}
	cb := s.OnStateChanged
	var stateCopy ClusterState
	if cb != nil {
		stateCopy = s.cloneStateLocked()
	}
	compiledCopy := s.compiled
	unlock()

	if s.Events != nil {
		for _, ev := range events {
			_ = s.Events.Append(ev)
		}
	}
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}
	return true
}
