package mesh

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
)

func (s *ControlPlaneServer) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	now := s.now()
	if !s.limiter.Allow(now) {
		writeJSONError(w, http.StatusTooManyRequests, "Bootstrap 请求过于频繁，请稍后重试")
		return
	}
	if s.Issuer == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "签发器未配置")
		return
	}
	// Parse and validate request JSON + CSR BEFORE waking the on-demand root issuer.
	var req BootstrapRequest
	if code, err := decodeJSONBody(w, r, maxBootstrapBodyBytes, &req); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	_, csrNodeID, err := ParseAndVerifyCSR(req.CSRPEM)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if csrReg, hasCSRReg, regErr := parseCSRRegion(req.CSRPEM); regErr != nil {
		writeJSONError(w, http.StatusBadRequest, regErr.Error())
		return
	} else if hasCSRReg && NormalizeRegion(req.Region) != csrReg {
		writeJSONError(w, http.StatusBadRequest, "请求地区与 CSR 声明不一致")
		return
	}
	if req.Host != "" {
		if err := ValidateHostForMesh(req.Host, false); err != nil {
			writeJSONError(w, http.StatusBadRequest, "节点地址无效: "+err.Error())
			return
		}
	}
	if req.Port < 0 || req.Port > 65535 {
		writeJSONError(w, http.StatusBadRequest, "节点端口无效")
		return
	}
	if req.SNI != "" {
		if err := ValidateHostForMesh(req.SNI, false); err != nil {
			writeJSONError(w, http.StatusBadRequest, "节点 SNI 无效: "+err.Error())
			return
		}
	}
	if len(req.Tags) > 32 {
		req.Tags = req.Tags[:32]
	}
	for i := range req.Tags {
		req.Tags[i] = strings.TrimSpace(StripControlChars(req.Tags[i]))
	}
	active, err := s.Issuer.HasActiveTokens(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "无法检查活跃口令状态")
		return
	}
	if !active {
		writeJSONError(w, http.StatusForbidden, "当前无活跃加入口令，Bootstrap 接口已自动关闭")
		return
	}
	peek, err := s.Issuer.PeekToken(r.Context(), req.Token, req.RequestedRole)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !peek.Valid {
		writeJSONError(w, http.StatusForbidden, peek.Error)
		return
	}

	unlock, err := s.lockStateUpdate()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "锁定集群状态失败")
		return
	}
	resp, code, err := s.bootstrapLocked(r.Context(), req, peek, csrNodeID, now)
	if err != nil {
		unlock()
		writeJSONError(w, code, err.Error())
		return
	}
	rec := s.state.Nodes[resp.NodeID]
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	unlock()

	if s.Events != nil {
		_ = s.Events.Append(Event{
			Timestamp: now, Level: "info", Type: "NodeJoined",
			NodeID: rec.NodeID, NodeName: rec.NodeName,
			Message: fmt.Sprintf("节点 %s (ip=%s, 地区=%s, 角色=%s) 完成 TLS Bootstrapping 加入集群", rec.NodeName, rec.Status.Host, rec.Region, rec.Role),
		})
	}
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}

	writeJSON(w, http.StatusOK, resp)
}

// Allocate and compile against a private snapshot. Publish the reservation,
// targets and generation together only after the state file is committed.
func (s *ControlPlaneServer) bootstrapLocked(ctx context.Context, req BootstrapRequest, peek IssuerTokenPeekResult, nodeID string, now time.Time) (BootstrapResponse, int, error) {
	if err := s.syncDiskChangesLocked(false); err != nil {
		return BootstrapResponse{}, http.StatusServiceUnavailable, errors.New("无法签发节点目标，请检查集群状态及声明")
	}
	st := s.cloneStateLocked()
	region := NormalizeRegion(req.Region)
	role, err := ResolveRole(s.spec, region, req.RequestedRole, peek.AllowedRoles)
	if err != nil {
		return BootstrapResponse{}, http.StatusBadRequest, err
	}
	name := peek.NodeName
	if name == "" {
		name = req.RequestedName
	}
	var adjusted bool
	if existing, ok := st.Nodes[nodeID]; ok {
		if existing.IsControlPlane {
			return BootstrapResponse{}, http.StatusConflict, errors.New("控制机不能重复入群")
		}
		name = existing.NodeName
	} else {
		name, adjusted, err = AllocateNodeName(name, region, req.HintNum, st.UsedNames, st.NextSeq)
		if err != nil {
			return BootstrapResponse{}, http.StatusConflict, err
		}
	}
	st.UsedNames[name] = true
	rec := ClusterNodeRecord{
		NodeID:        nodeID,
		NodeName:      name,
		Region:        region,
		Tags:          slices.Clone(req.Tags),
		Role:          role,
		LeaseState:    LeaseReady,
		JoinedAt:      now,
		LastHeartbeat: now,
		StateGen:      1,
		Status: NodeStatus{
			NodeID:    nodeID,
			NodeName:  name,
			Region:    region,
			Tags:      slices.Clone(req.Tags),
			Role:      role,
			Host:      req.Host,
			Port:      req.Port,
			SNI:       req.SNI,
			PublicKey: req.PublicKey,
			ShortID:   req.ShortID,
			SyncPhase: PhasePending,
			UpdatedAt: now,
		},
	}
	st.Nodes[nodeID] = rec
	revoked, err := s.revokedPeerIDsLocked()
	if err != nil {
		return BootstrapResponse{}, http.StatusServiceUnavailable, err
	}
	var compiled CompiledCluster
	var targets map[string]NodeSpec
	if s.spec != nil {
		if st.SpecGen == ^uint64(0) {
			return BootstrapResponse{}, http.StatusServiceUnavailable, errors.New("集群代数已到上限")
		}
		st.SpecGen++
		compiled, err = CompileState(*s.spec, st, revoked, st.SpecGen)
		if err != nil {
			return BootstrapResponse{}, http.StatusServiceUnavailable, errors.New("无法编译节点目标，已拒绝入群")
		}
		targets = compiled.NodeSpecs
	} else {
		targets = map[string]NodeSpec{nodeID: DefaultNodeSpec(st, rec, revoked)}
	}
	if _, ok := targets[nodeID]; !ok {
		return BootstrapResponse{}, http.StatusForbidden, errors.New("节点不在有效成员中")
	}
	request := IssuerBootstrapRequest{
		Token: req.Token, CSRPEM: req.CSRPEM, RequestedRole: req.RequestedRole,
		AssignedRole: role, AssignedName: name,
	}
	if s.remoteSigner != nil {
		request.State = &st
	} else if err = s.signTargetsLocked(targets); err != nil {
		return BootstrapResponse{}, http.StatusServiceUnavailable, errors.New("无法签发节点目标，已拒绝入群")
	}
	var issued IssuerBootstrapResult
	var issueErr error
	code := http.StatusForbidden
	st.UpdatedAt = now
	err = writeAtomicContent(s.StatePath, 0600, func() ([]byte, error) {
		issued, issueErr = s.Issuer.IssueBootstrap(ctx, request)
		if issueErr != nil {
			return nil, issueErr
		}
		if issued.NodeID != nodeID || issued.ClusterID != st.ClusterID {
			issueErr = errors.New("签发器返回的节点身份不匹配")
			return nil, issueErr
		}
		if s.remoteSigner != nil && (issued.Targets == nil || s.attachSignatures(targets, *issued.Targets) != nil) {
			code = http.StatusServiceUnavailable
			issueErr = errors.New("签发器返回的节点目标无效")
			return nil, issueErr
		}
		for id, ns := range targets {
			member := st.Nodes[id]
			member.DesiredSpec = ns
			if id == nodeID {
				member.Status.CertExpiresAt = issued.CertExpiresAt
			}
			st.Nodes[id] = member
		}
		return marshalClusterState(st)
	})
	if issueErr != nil {
		return BootstrapResponse{}, code, issueErr
	}
	if err != nil {
		if issued.NodeID == "" {
			return BootstrapResponse{}, http.StatusInternalServerError, errors.New("无法准备集群状态文件，已拒绝入群")
		}
		return BootstrapResponse{}, http.StatusInternalServerError, errors.New("证书已签发但集群状态保存失败，请检查存储和口令剩余次数")
	}
	s.state, s.compiled = st, compiled
	s.stateInfo, _ = os.Lstat(s.StatePath)
	return BootstrapResponse{
		ClusterID:     issued.ClusterID,
		NodeID:        issued.NodeID,
		NodeName:      name,
		NameAdjusted:  adjusted,
		Role:          role,
		ClientCertPEM: issued.ClientCertPEM,
		CACertPEM:     issued.CACertPEM,
		CertExpiresAt: issued.CertExpiresAt,
		Spec:          targets[nodeID],
	}, http.StatusOK, nil
}
