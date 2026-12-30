package mesh

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"
)

func diskFileChanged(prev, cur os.FileInfo) bool {
	if prev == nil {
		return true
	}
	return !os.SameFile(prev, cur) || !cur.ModTime().Equal(prev.ModTime()) || cur.Size() != prev.Size()
}

// ReloadFromDisk and live refresh use the same validation. Failed reads or
// compilation must never turn an existing policy into an empty cluster.
func (s *ControlPlaneServer) ReloadFromDisk() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.syncDiskChangesLocked(true)
}

func (s *ControlPlaneServer) syncDiskChangesLocked(force bool) error {
	if err := CheckSpecPending(s.MeshDir); err != nil {
		return err
	}
	info, err := os.Lstat(s.SpecPath)
	if os.IsNotExist(err) {
		if _, histErr := os.Lstat(filepath.Join(s.MeshDir, "spec-history")); s.specInfo != nil || !os.IsNotExist(histErr) {
			return fmt.Errorf("%w，当前集群声明缺失", ErrClusterDeclaration)
		}
	} else if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("%w，必须为可读的普通文件", ErrClusterDeclaration)
	}
	stateInfo, err := os.Lstat(s.StatePath)
	if os.IsNotExist(err) && force && s.stateInfo == nil && info == nil && s.remoteSigner == nil {
		// mesh init constructs the server immediately before InitState.
		return nil
	}
	if err != nil || !stateInfo.Mode().IsRegular() {
		return errors.New("集群状态文件缺失或不是普通文件")
	}
	stateChanged := force || diskFileChanged(s.stateInfo, stateInfo)
	specChanged := info != nil && (force || diskFileChanged(s.specInfo, info))
	if !stateChanged && !specChanged {
		return nil
	}
	spec := s.spec
	if specChanged {
		current, err := LoadClusterSpecFile(s.SpecPath)
		if err != nil {
			return ErrClusterDeclaration
		}
		spec = &current
	}
	st := s.state
	if stateChanged {
		raw, err := ReadFileSafe(s.StatePath, MaxMeshStateFileSize)
		if err != nil {
			return err
		}
		st = ClusterState{}
		if json.Unmarshal(raw, &st) != nil || st.ClusterID == "" || st.Nodes == nil ||
			(s.state.ClusterID != "" && st.ClusterID != s.state.ClusterID) || st.SpecGen < s.state.SpecGen {
			return errors.New("集群状态损坏、归属已变化或代数回退")
		}
		for id, rec := range st.Nodes {
			if rec.MaintenanceDrain {
				rec.MaintenanceDrainReason = SanitizeMessage(rec.MaintenanceDrainReason)
			} else {
				rec.MaintenanceDrainedAt = time.Time{}
				rec.MaintenanceDrainReason = ""
			}
			st.Nodes[id] = rec
			if prev, ok := s.state.Nodes[id]; ok && rec.LeaseState != LeaseRemoved && rec.LeaseState != LeaseDraining {
				if err := rec.DesiredSpec.CheckGeneration(prev.DesiredSpec.DesiredGen, prev.DesiredSpec.DesiredHash); err != nil {
					return err
				}
			}
		}
		if err := s.authorizeStoredTargets(st); err != nil {
			return err
		}
		if st.NextSeq == nil {
			st.NextSeq = map[string]int{}
		}
		if st.UsedNames == nil {
			st.UsedNames = map[string]bool{}
		}
		if st.DeletedNodeIDs == nil {
			st.DeletedNodeIDs = map[string]time.Time{}
		}
	}

	previous, previousSpec := s.state, s.spec
	s.state, s.spec = st, spec
	if spec != nil {
		compiled, err := s.compileLocked()
		if err != nil {
			s.state, s.spec = previous, previousSpec
			return fmt.Errorf("无法重新编译集群声明，%w", err)
		}
		s.compiled = compiled
	}
	s.stateInfo, s.specInfo = stateInfo, info
	return nil
}

// Lease updates replace records and compilation may replace any node's target.
// Keep both views of the last committed state until the write succeeds.
func (s *ControlPlaneServer) stageLeaseUpdateLocked() func() {
	previous, compiled := s.state, s.compiled
	s.state.Nodes = maps.Clone(previous.Nodes)
	return func() { s.state, s.compiled = previous, compiled }
}

// UpdateControlPlaneSelfStatus atomically updates ONLY the control plane's own
// node record under the cross-process cluster_state.json.lock, preventing
// concurrent xrayctl-sync runs from resurrecting kicked/pruned worker nodes.
func (s *ControlPlaneServer) UpdateControlPlaneSelfStatus(selfNodeID string, status NodeStatus) (ClusterState, CompiledCluster, error) {
	unlock, err := s.lockStateFile()
	if err != nil {
		return ClusterState{}, CompiledCluster{}, err
	}
	defer unlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.syncDiskChangesLocked(false); err != nil {
		return ClusterState{}, CompiledCluster{}, err
	}
	rec, ok := s.state.Nodes[selfNodeID]
	if !ok || !rec.IsControlPlane {
		return ClusterState{}, CompiledCluster{}, fmt.Errorf("集群状态中未找到控制面节点 %s", selfNodeID)
	}
	status.NodeID = selfNodeID
	status.NodeName = rec.NodeName
	status.Role = rec.Role
	if status.UpdatedAt.IsZero() {
		status.UpdatedAt = s.now()
	}
	if len(status.ExitEndpoints) > 0 && s.signingCertPEM != "" && s.signingKeyPEM != "" {
		proof, pErr := SignExitEndpointsProof(s.state.ClusterID, selfNodeID, status.Host, status.ExitEndpoints, s.signingCertPEM, s.signingKeyPEM, s.now())
		if pErr != nil {
			return ClusterState{}, CompiledCluster{}, pErr
		}
		status.ExitEndpointsProof = proof
	} else if len(status.ExitEndpoints) == 0 {
		status.ExitEndpointsProof = nil
	}
	if nodeRoutingMetadataChanged(rec, status) {
		rec.StateGen++
	}
	prevRegion, prevTags := rec.Region, slices.Clone(rec.Tags)
	// Preserve reversible maintenance drain metadata across control-plane self-status refreshes.
	maintenanceDrain := rec.MaintenanceDrain
	maintenanceDrainedAt := rec.MaintenanceDrainedAt
	maintenanceDrainReason := rec.MaintenanceDrainReason
	rec.Status = status
	rec.LastHeartbeat = s.now()
	rec.LeaseState = LeaseReady
	rec.MaintenanceDrain = maintenanceDrain
	rec.MaintenanceDrainedAt = maintenanceDrainedAt
	rec.MaintenanceDrainReason = maintenanceDrainReason
	if status.Region != "" {
		if norm := NormalizeRegion(status.Region); norm != "" {
			rec.Region = norm
		}
	}
	if len(status.Tags) > 0 {
		rec.Tags = slices.Clone(status.Tags)
	}
	rollback := s.stageLeaseUpdateLocked()
	s.state.Nodes[selfNodeID] = rec
	var compileErr error
	if s.spec != nil {
		if compiled, err := s.compileLocked(); err == nil {
			s.compiled = compiled
		} else {
			compileErr = err
		}
	} else if (rec.Region != prevRegion || !slices.Equal(rec.Tags, prevTags)) && rec.DesiredSpec.NodeID != "" {
		compileErr = s.ensureDefaultNodeSpecLocked(selfNodeID)
	}
	s.state.UpdatedAt = s.now()
	if err := s.saveStateLockedNoFlock(); err != nil {
		rollback()
		return ClusterState{}, CompiledCluster{}, err
	}
	if compileErr != nil {
		return s.cloneStateLocked(), s.compiled, compileErr
	}
	return s.cloneStateLocked(), s.compiled, nil
}

// InitState initializes or replaces the in-memory and on-disk ClusterState.
func (s *ControlPlaneServer) InitState(st ClusterState) error {
	unlock, err := s.lockStateUpdate()
	if err != nil {
		return err
	}
	defer unlock()
	if st.Nodes == nil {
		st.Nodes = map[string]ClusterNodeRecord{}
	}
	if st.NextSeq == nil {
		st.NextSeq = map[string]int{}
	}
	if st.UsedNames == nil {
		st.UsedNames = map[string]bool{}
	}
	if st.DeletedNodeIDs == nil {
		st.DeletedNodeIDs = map[string]time.Time{}
	}
	st.UpdatedAt = s.now()
	if s.remoteSigner == nil && s.signingCertPEM != "" && s.signingKeyPEM != "" {
		for id, rec := range st.Nodes {
			if rec.IsControlPlane && len(rec.Status.ExitEndpoints) > 0 && rec.Status.ExitEndpointsProof == nil {
				if proof, pErr := SignExitEndpointsProof(st.ClusterID, rec.NodeID, rec.Status.Host, rec.Status.ExitEndpoints, s.signingCertPEM, s.signingKeyPEM, st.UpdatedAt); pErr == nil {
					rec.Status.ExitEndpointsProof = proof
					st.Nodes[id] = rec
				}
			}
		}
	}
	previous := s.state
	s.state = st
	if s.spec != nil {
		compiled, err := s.compileLocked()
		if err != nil {
			s.state = previous
			return err
		}
		s.compiled = compiled
	}
	return s.saveStateLockedNoFlock()
}

func (s *ControlPlaneServer) StateSnapshot() ClusterState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	raw, _ := json.Marshal(s.state)
	var cp ClusterState
	_ = json.Unmarshal(raw, &cp)
	return cp
}

func (s *ControlPlaneServer) CompiledSnapshot() CompiledCluster {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.compiled
}

// ApplySpec compiles the desired configuration without advancing an unchanged generation.
func (s *ControlPlaneServer) ApplySpec(spec ClusterSpec) (CompiledCluster, error) {
	if err := ValidateAndDefaultClusterSpec(&spec); err != nil {
		return CompiledCluster{}, err
	}
	unlock, err := s.lockStateFile()
	if err != nil {
		return CompiledCluster{}, err
	}
	defer unlock()
	s.mu.Lock()
	if err := s.syncDiskChangesLocked(false); err != nil {
		s.mu.Unlock()
		return CompiledCluster{}, err
	}
	prevSpec := s.spec
	prevSpecGen := s.state.SpecGen
	if prevSpec == nil || SpecDigest(*prevSpec) != SpecDigest(spec) {
		s.state.SpecGen++
	}
	s.spec = &spec
	compiled, err := s.compileLocked()
	if err != nil {
		s.spec = prevSpec
		s.state.SpecGen = prevSpecGen
		s.mu.Unlock()
		return CompiledCluster{}, err
	}
	s.compiled = compiled
	s.state.LastCompiledAt = s.now()
	s.state.UpdatedAt = s.now()
	if err := s.saveStateLockedNoFlock(); err != nil {
		s.mu.Unlock()
		return CompiledCluster{}, err
	}
	stateCopy := s.cloneStateLocked()
	cb := s.OnStateChanged
	s.mu.Unlock()

	if s.Events != nil {
		_ = s.Events.Append(Event{
			Timestamp: s.now(), Level: "info", Type: "SpecApplied",
			Message: fmt.Sprintf("应用 ClusterSpec gen=%d，共 %d 个订阅，%d 个节点", compiled.DesiredGen, len(compiled.SubOrder), len(compiled.NodeSpecs)),
		})
	}
	if cb != nil {
		cb(stateCopy, compiled)
	}
	return compiled, nil
}

func (s *ControlPlaneServer) revokedPeerIDsLocked() ([]string, error) {
	if s.RevokedPath == "" {
		return nil, nil
	}
	return revokedIDsFromFile(s.RevokedPath)
}

func RevokedIDs(dir string) ([]string, error) {
	return revokedIDsFromFile(filepath.Join(dir, "revoked.json"))
}

func revokedIDsFromFile(path string) ([]string, error) {
	store, err := LoadRevokedStore(path)
	if err != nil {
		return nil, fmt.Errorf("吊销列表读取失败，已停止生成并签署新配置：%w", err)
	}
	ids := make([]string, 0, len(store.Revoked))
	for _, r := range store.Revoked {
		if r.NodeID != "" {
			ids = append(ids, r.NodeID)
		}
	}
	slices.Sort(ids)
	return ids, nil
}

func (s *ControlPlaneServer) emitRevocationCompileAlert(err error) {
	if err == nil {
		return
	}
	ev := Event{
		Timestamp: s.now(),
		Level:     "error",
		Type:      "RevocationListError",
		Reason:    "revoked_list_unreadable",
		Message:   fmt.Sprintf("吊销表读取失败，已停止生成和签署新配置并保留最后一次有效配置：%s", SanitizeMessage(err.Error())),
	}
	if s.Events != nil {
		_ = s.Events.Append(ev)
	}
	if s.remoteSigner == nil && s.MeshDir != "" {
		_ = AppendSecurityAuditEvent(s.MeshDir, ev)
	}
}

func (s *ControlPlaneServer) compileLocked() (CompiledCluster, error) {
	if s.spec == nil {
		return CompiledCluster{}, nil
	}
	revokedIDs, err := s.revokedPeerIDsLocked()
	if err != nil {
		s.emitRevocationCompileAlert(err)
		return CompiledCluster{}, err
	}
	compiled, err := CompileState(*s.spec, s.state, revokedIDs, s.state.SpecGen)
	if err != nil {
		return CompiledCluster{}, err
	}
	if err := s.signTargetsLocked(compiled.NodeSpecs); err != nil {
		return CompiledCluster{}, err
	}
	s.state.SpecGen = compiled.DesiredGen
	for id, ns := range compiled.NodeSpecs {
		rec := s.state.Nodes[id]
		rec.DesiredSpec = ns
		s.state.Nodes[id] = rec
	}
	return compiled, nil
}

func (s *ControlPlaneServer) ensureDefaultNodeSpecLocked(nodeID string) error {
	rec, ok := s.state.Nodes[nodeID]
	if !ok {
		return nil
	}
	revokedIDs, err := s.revokedPeerIDsLocked()
	if err != nil {
		s.emitRevocationCompileAlert(err)
		return err
	}
	ns := DefaultNodeSpec(s.state, rec, revokedIDs)
	if err := ns.CheckGeneration(rec.DesiredSpec.DesiredGen, rec.DesiredSpec.DesiredHash); err != nil {
		return err
	}
	if s.remoteSigner != nil && rec.DesiredSpec.DesiredHash == ns.DesiredHash && rec.DesiredSpec.DesiredGen == ns.DesiredGen &&
		VerifyNodeSpecSignature(rec.DesiredSpec, s.signingCA, time.Now()) == nil {
		return nil
	}
	targets := map[string]NodeSpec{nodeID: ns}
	if err := s.signTargetsLocked(targets); err != nil {
		return err
	}
	rec.DesiredSpec = targets[nodeID]
	s.state.SpecGen = rec.DesiredSpec.DesiredGen
	s.state.Nodes[nodeID] = rec
	return nil
}

func DefaultNodeSpec(st ClusterState, rec ClusterNodeRecord, revokedIDs []string) NodeSpec {
	cps := slices.Clone(st.ControlPlanes)
	if !rec.IsControlPlane {
		for i := range cps {
			cps[i].ControlPort = 0
		}
	}
	active := rec.LeaseState == LeaseReady || rec.LeaseState == LeaseSuspect
	allowDirect := active && rec.Role != RoleNone
	directPolicy := ""
	if allowDirect {
		directPolicy = "allow"
	}
	ns := NodeSpec{
		ClusterID:      st.ClusterID,
		NodeID:         rec.NodeID,
		NodeName:       rec.NodeName,
		Region:         rec.Region,
		Tags:           slices.Clone(rec.Tags),
		Role:           rec.Role,
		DesiredGen:     st.SpecGen,
		ControlPlanes:  cps,
		Maintenance:    DefaultMaintenanceConfig(),
		AllowDirect:    allowDirect,
		DirectPolicy:   directPolicy,
		NoProxy:        !active || rec.Role == RoleNone,
		ExposeExit:     active && CanProvideExit(rec.Role),
		ExposeHy2Exit:  false,
		RevokedPeerIDs: revokedIDs,
	}
	ns.DesiredHash = ns.ComputeHash()
	if prev := rec.DesiredSpec; prev.DesiredGen == ns.DesiredGen && prev.DesiredHash != "" && prev.DesiredHash != ns.DesiredHash {
		ns.DesiredGen++
	}
	return ns
}

func (s *ControlPlaneServer) lockStateFile() (func(), error) {
	if s.StatePath == "" {
		return func() {}, nil
	}
	return LockFile(s.StatePath+".lock", 0600)
}

// Match CLI writers' lock order throughout the read, validate and save cycle.
func (s *ControlPlaneServer) lockStateUpdate() (func(), error) {
	unlock, err := s.lockStateFile()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	return func() {
		s.mu.Unlock()
		unlock()
	}, nil
}

func (s *ControlPlaneServer) saveStateLockedNoFlock() error {
	if s.StatePath == "" {
		return nil
	}
	raw, err := marshalClusterState(s.state)
	if err != nil {
		return err
	}
	if err := WriteFileAtomic(s.StatePath, raw, 0600); err != nil {
		return err
	}
	s.stateInfo, _ = os.Lstat(s.StatePath)
	return nil
}

func marshalClusterState(st ClusterState) ([]byte, error) {
	raw := MarshalPrettyJSON(st)
	if len(raw) > MaxMeshStateFileSize {
		return nil, errors.New("集群状态超过安全大小上限")
	}
	return raw, nil
}

func (s *ControlPlaneServer) cloneStateLocked() ClusterState {
	raw, _ := json.Marshal(s.state)
	var cp ClusterState
	_ = json.Unmarshal(raw, &cp)
	return cp
}

func activeNodeIDSet(st ClusterState) map[string]bool {
	ids := make(map[string]bool, len(st.Nodes))
	for id, r := range st.Nodes {
		if r.LeaseState != LeaseRemoved {
			ids[id] = true
		}
	}
	return ids
}
