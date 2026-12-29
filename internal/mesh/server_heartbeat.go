package mesh

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
)

func (s *ControlPlaneServer) allowObsEvent(nodeID string, now time.Time) bool {
	s.obsEventMu.Lock()
	defer s.obsEventMu.Unlock()
	if s.lastObsEventAt == nil {
		s.lastObsEventAt = make(map[string]time.Time)
	}
	if last, ok := s.lastObsEventAt[nodeID]; ok && now.Sub(last) < time.Minute {
		return false
	}
	s.lastObsEventAt[nodeID] = now
	return true
}

func validPublishedPublicKey(s string) bool {
	if len(s) < 32 || len(s) > 64 {
		return false
	}
	if strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
		return false
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if raw, err := enc.DecodeString(s); err == nil && len(raw) > 0 {
			return true
		}
	}
	return false
}

func sanitizeWorkerHeartbeatStatus(rec ClusterNodeRecord, status *NodeStatus) error {
	if p := status.StaticSync; p != nil && (len(p.PublicKey) != ed25519.PublicKeySize || len(p.Signature) != ed25519.SignatureSize) {
		return errors.New("静态清理回执格式无效")
	}
	status.Software = status.Software.Validated()
	status.AgentSoftware = status.AgentSoftware.Validated()
	if status.UptimeSeconds < 0 || status.UptimeSeconds > 100*365*86400 {
		status.UptimeSeconds = 0
	}
	// Pin control-plane authoritative identity and selector metadata.
	status.NodeID = rec.NodeID
	status.NodeName = rec.NodeName
	status.Role = rec.Role
	status.Region = rec.Region
	status.Tags = slices.Clone(rec.Tags)

	if len(status.Conditions) > 16 {
		status.Conditions = status.Conditions[:16]
	}
	for i := range status.Conditions {
		status.Conditions[i].Type = StripControlChars(status.Conditions[i].Type)
		status.Conditions[i].Status = StripControlChars(status.Conditions[i].Status)
		status.Conditions[i].Reason = StripControlChars(status.Conditions[i].Reason)
		status.Conditions[i].Message = SanitizeMessage(status.Conditions[i].Message)
		if len(status.Conditions[i].Message) > 512 {
			status.Conditions[i].Message = status.Conditions[i].Message[:512]
		}
	}
	status.SyncPhase = SyncPhase(StripControlChars(string(status.SyncPhase)))
	status.SyncError = SanitizeMessage(status.SyncError)
	if len(status.SyncError) > 512 {
		status.SyncError = status.SyncError[:512]
	}
	if len(status.StaticUpstreams) > 32 {
		status.StaticUpstreams = status.StaticUpstreams[:32]
	}
	for i := range status.StaticUpstreams {
		status.StaticUpstreams[i] = strings.TrimSpace(StripControlChars(status.StaticUpstreams[i]))
	}
	if status.Host != "" {
		if err := ValidateHostForMesh(status.Host, false); err != nil {
			return fmt.Errorf("心跳上报的主机地址无效: %w", err)
		}
	} else {
		status.Host = rec.Status.Host
	}
	if status.Port < 0 || status.Port > 65535 {
		return errors.New("心跳上报的端口无效")
	}
	if status.Port == 0 {
		status.Port = rec.Status.Port
	}
	if status.SNI != "" {
		if err := ValidateHostForMesh(status.SNI, false); err != nil {
			return fmt.Errorf("心跳上报的 SNI 无效: %w", err)
		}
	}

	// Strictly validate ExitEndpoints (reject loopback/private/metadata SSRF, third-party IPs & malformed configs).
	if len(status.ExitEndpoints) > 8 {
		status.ExitEndpoints = status.ExitEndpoints[:8]
	}
	validEPs := make([]ExitEndpoint, 0, len(status.ExitEndpoints))
	for _, ep := range status.ExitEndpoints {
		if !CanProvideExit(rec.Role) {
			continue
		}
		if err := ValidateExitEndpoint(ep, false); err != nil {
			return fmt.Errorf("心跳上报的 ExitEndpoint 无效: %w", err)
		}
		if status.Host != "" && ep.Host != status.Host {
			return errors.New("拒绝上报与本节点地址不匹配的 ExitEndpoint Host")
		}
		validEPs = append(validEPs, ep)
	}
	status.ExitEndpoints = validEPs
	if len(validEPs) == 0 {
		status.ExitEndpointsProof = nil
	}

	// Strictly bind PublishedRoutes to the authenticated node (prevent cross-node subscription poisoning).
	if rec.Role == RoleNone {
		status.PublishedRoutes = nil
	} else {
		if len(status.PublishedRoutes) > 128 {
			status.PublishedRoutes = status.PublishedRoutes[:128]
		}
		validRoutes := make([]PublishedRoute, 0, len(status.PublishedRoutes))
		for _, pr := range status.PublishedRoutes {
			if pr.EntryNodeID != "" && pr.EntryNodeID != rec.NodeID {
				return errors.New("拒绝跨节点伪造 PublishedRoute EntryNodeID")
			}
			if pr.EntryProtocol != ProtoVLESS && pr.EntryProtocol != ProtoHy2 {
				continue
			}
			if pr.ExitKind == ClusterStatic {
				v, ok := rec.DesiredSpec.StaticTarget(pr.ExitKey)
				if !ok || v.Grant != pr.StaticGrant || v.SecretRef != pr.StaticRef || v.Protocol != pr.ExitProtocol ||
					pr.EntryProtocol == ProtoVLESS && !v.VLESS || pr.EntryProtocol == ProtoHy2 && !v.Hy2 {
					continue
				}
			} else if pr.ExitKind != "direct" && pr.ExitKind != "mesh" && pr.ExitKind != "static" {
				continue
			}
			if pr.Port < 1 || pr.Port > 65535 || ValidateHostForMesh(pr.Host, false) != nil {
				continue
			}
			if status.Host != "" && pr.Host != status.Host {
				return errors.New("拒绝上报与本节点地址不匹配的 PublishedRoute Host")
			}
			if pr.SNI != "" && ValidateHostForMesh(pr.SNI, false) != nil {
				continue
			}
			switch pr.EntryProtocol {
			case ProtoVLESS:
				if !meshUUIDPattern.MatchString(pr.UUID) ||
					!validPublishedPublicKey(pr.PublicKey) ||
					!meshShortIDPat.MatchString(pr.ShortID) || len(pr.ShortID)%2 != 0 {
					continue
				}
			case ProtoHy2:
				if strings.TrimSpace(pr.Auth) == "" || len(pr.Auth) > 1024 || strings.IndexFunc(pr.Auth, unicode.IsControl) >= 0 {
					continue
				}
				if pr.Pin != "" {
					cleanPin := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(pr.Pin), ":", ""))
					if !meshHex64Pattern.MatchString(cleanPin) {
						continue
					}
				}
			}
			pr.EntryNodeID = rec.NodeID
			pr.EntryNodeName = rec.NodeName
			pr.EntryRole = rec.Role
			pr.DisplayName = StripControlChars(pr.DisplayName)
			if len(pr.DisplayName) > 128 {
				pr.DisplayName = pr.DisplayName[:128]
			}
			pr.UpstreamName = StripControlChars(pr.UpstreamName)
			if len(pr.UpstreamName) > 128 {
				pr.UpstreamName = pr.UpstreamName[:128]
			}
			pr.ExitNodeName = StripControlChars(pr.ExitNodeName)
			if len(pr.ExitNodeName) > 128 {
				pr.ExitNodeName = pr.ExitNodeName[:128]
			}
			validRoutes = append(validRoutes, pr)
		}
		status.PublishedRoutes = validRoutes
	}
	return nil
}

func (s *ControlPlaneServer) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	certNodeID, leaf, errCode, errMsg := s.authenticateMTLS(r)
	if errCode != 0 {
		writeJSONError(w, errCode, errMsg)
		return
	}
	now := s.now()
	if !s.hbLimiter.Allow(certNodeID, now) {
		writeJSONError(w, http.StatusTooManyRequests, "心跳请求过于频繁，请稍后重试")
		return
	}
	var req HeartbeatRequest
	if code, err := decodeJSONBody(w, r, maxHeartbeatBodyBytes, &req); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	if req.Status.NodeID != "" && req.Status.NodeID != certNodeID {
		writeJSONError(w, http.StatusForbidden, "心跳上报的 NodeID 与 mTLS 证书身份不匹配")
		return
	}
	req.Status.NodeID = certNodeID
	req.Status.CertExpiresAt = leaf.NotAfter.UTC()

	unlock, err := s.lockStateUpdate()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "锁定集群状态失败")
		return
	}
	if err := s.syncDiskChangesLocked(false); err != nil {
		unlock()
		writeJSONError(w, http.StatusServiceUnavailable, "集群状态或声明不可用")
		return
	}
	rec, ok := s.state.Nodes[certNodeID]
	if !ok {
		unlock()
		writeJSONError(w, http.StatusNotFound, "节点未在集群注册")
		return
	}

	if rec.LeaseState == LeaseRemoved && !req.Draining && !req.Status.Draining {
		unlock()
		writeJSONError(w, http.StatusForbidden, "节点已主动退群，无法自动恢复，请重新入群")
		return
	}

	if rec.StaticLeaving != "" && (!req.Draining || rec.StaticLeaving != req.StaticLeaving) ||
		req.StaticReceipt != "" && req.StaticReceipt != rec.StaticLeaving ||
		req.StaticLeaving != "" && (!req.Draining || !req.LeaveProof.valid(s.state.ClusterID, certNodeID, req.StaticLeaving, req.StaticReceipt != "")) ||
		rec.StaticReceipt != "" && req.StaticReceipt != rec.StaticReceipt {
		unlock()
		writeJSONError(w, http.StatusForbidden, "节点正在退群或清理回执不匹配")
		return
	}
	if req.StaticLeaving != "" {
		if rec.LeaveProof != nil && req.LeaveProof.Digest != rec.LeaveProof.Digest {
			unlock()
			writeJSONError(w, http.StatusForbidden, "清理回执与退群授权清单不符")
			return
		}
		if rec.StaticReceipt == "" || (req.StaticReceipt == rec.StaticReceipt && rec.LeaveProof == nil) {
			rec.LeaveProof = req.LeaveProof
		}
		rec.StaticLeaving = req.StaticLeaving
	}
	if req.StaticReceipt != "" {
		rec.StaticReceipt = req.StaticReceipt
	}
	// Only allow setting Region once if control-plane record had no region yet.
	if rec.Region == "" && req.Status.Region != "" {
		if norm := NormalizeRegion(req.Status.Region); norm != "" {
			rec.Region = norm
		}
	}
	if err := sanitizeWorkerHeartbeatStatus(rec, &req.Status); err != nil {
		unlock()
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	if !req.Draining && !req.Status.Draining {
		if req.Status.Host != "" && req.Status.Port > 0 {
			for otherID, other := range s.state.Nodes {
				if otherID == certNodeID || other.LeaseState == LeaseRemoved || other.LeaseState == LeaseDraining {
					continue
				}
				if other.Status.Host != "" && other.Status.Port > 0 &&
					strings.EqualFold(other.Status.Host, req.Status.Host) && other.Status.Port == req.Status.Port {
					unlock()
					writeJSONError(w, http.StatusForbidden, "心跳上报的节点地址与端口已被其他活跃节点占用")
					return
				}
			}
		}
		if len(req.Status.ExitEndpoints) > 0 && s.signingCA != "" {
			if req.Status.ExitEndpointsProof != nil || rec.Status.ExitEndpointsProof != nil {
				if err := VerifyExitEndpointsProof(req.Status.ExitEndpointsProof, s.signingCA, s.state.ClusterID, certNodeID, req.Status.Host, req.Status.ExitEndpoints, rec.IsControlPlane, time.Now().UTC()); err != nil {
					unlock()
					writeJSONError(w, http.StatusForbidden, "心跳上报的出口端点签名验证失败")
					return
				}
			}
		}
	}
	req.Status.UpdatedAt = now

	prevLease := rec.LeaseState
	prevMetaChanged := nodeRoutingMetadataChanged(rec, req.Status)
	pubRoutesChanged := !slices.Equal(rec.Status.PublishedRoutes, req.Status.PublishedRoutes)

	rec.LastHeartbeat = now
	rec.MissedHeartbeats = 0
	rec.Status = req.Status
	rec.trackTargetReceipt()

	var ev *Event
	needRecompile := prevMetaChanged
	if req.Draining || req.Status.Draining {
		rec.LeaseState = LeaseRemoved
		if rec.DrainingSince.IsZero() {
			rec.DrainingSince = now
		}
		rec.Status.PublishedRoutes = nil
		rec.Status.ExitEndpoints = nil
		rec.Status.ExitEndpointsProof = nil
		if rec.StaticLeaving != "" {
			rec.DesiredSpec = NodeSpec{Maintenance: rec.DesiredSpec.Maintenance}
		}
		needRecompile = true
		ev = &Event{
			Timestamp: now, Level: "info", Type: "NodeDraining",
			NodeID: rec.NodeID, NodeName: rec.NodeName,
			Message: fmt.Sprintf("节点 %s (ip=%s) 主动通告下线 (draining)，已立即从上游与订阅摘除", rec.NodeName, rec.Status.Host),
		}
	} else {
		rec.LeaseState = LeaseReady
		rec.OfflineSince = time.Time{}
		rec.DrainingSince = time.Time{}
		if prevLease == LeaseSuspect || prevLease == LeaseOffline {
			needRecompile = true
			ev = &Event{
				Timestamp: now, Level: "info", Type: "NodeRecovered",
				NodeID: rec.NodeID, NodeName: rec.NodeName,
				Message: fmt.Sprintf("节点 %s (ip=%s) 心跳恢复（%s → Ready）", rec.NodeName, rec.Status.Host, prevLease),
			}
		}
	}
	if prevMetaChanged {
		rec.StateGen++
	}
	rollback := s.stageLeaseUpdateLocked()
	s.state.Nodes[certNodeID] = rec

	var compileErr error
	if needRecompile && s.spec != nil {
		s.state.SpecGen++
		if compiled, err := s.compileLocked(); err == nil {
			s.compiled = compiled
		} else {
			compileErr = err
		}
	} else if s.spec == nil && rec.LeaseState == LeaseReady {
		compileErr = s.ensureDefaultNodeSpecLocked(certNodeID)
	}
	if compileErr != nil {
		rollback()
		unlock()
		writeJSONError(w, http.StatusServiceUnavailable, "无法更新节点目标，请稍后重试")
		return
	}
	rec = s.state.Nodes[certNodeID]
	s.state.UpdatedAt = now
	if err := s.saveStateLockedNoFlock(); err != nil {
		rollback()
		unlock()
		writeJSONError(w, http.StatusInternalServerError, "持久化集群状态失败")
		return
	}
	notifyChange := needRecompile || pubRoutesChanged || prevLease != rec.LeaseState
	var stateCopy ClusterState
	var compiledCopy CompiledCluster
	var cb func(ClusterState, CompiledCluster)
	if notifyChange && s.OnStateChanged != nil {
		stateCopy = s.cloneStateLocked()
		compiledCopy = s.compiled
		cb = s.OnStateChanged
	}
	validNodeIDs := activeNodeIDSet(s.state)
	desiredGen := s.state.SpecGen
	unlock()

	// Merge route observation summaries into a separate bounded cache so
	// telemetry never triggers recompilation, restarts, or Sub-Store pushes,
	// and cache errors never interrupt normal heartbeats or static leases.
	if req.RouteObservations != nil && rec.LeaseState != LeaseRemoved && s.MeshDir != "" {
		if obsEvents, obsErr := MergeNodeObservationReport(s.MeshDir, rec, req.RouteObservations, validNodeIDs, now); obsErr == nil && s.Events != nil && len(obsEvents) > 0 {
			if s.allowObsEvent(rec.NodeID, now) {
				_ = s.Events.Append(obsEvents[0])
			}
		}
	} else if rec.LeaseState == LeaseRemoved && s.MeshDir != "" {
		_ = PruneRouteObservationCache(s.MeshDir, validNodeIDs)
	}

	if ev != nil && s.Events != nil {
		_ = s.Events.Append(*ev)
	}
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}

	var lease *StaticLease
	if len(rec.DesiredSpec.StaticUpstreams) > 0 && rec.LeaseState == LeaseReady {
		var l StaticLease
		var issueErr error
		if s.remoteSigner != nil {
			issueErr = s.remoteSigner.doJSON(r.Context(), http.MethodPost, "/issuer/static", rec.DesiredSpec, &l)
		} else {
			l, issueErr = IssueStaticLease(s.MeshDir, rec.DesiredSpec)
		}
		if issueErr != nil {
			writeJSONError(w, http.StatusServiceUnavailable, "无法签发静态上游授权")
			return
		}
		if req.StaticDigest == l.Digest {
			l.Box = nil
		}
		lease = &l
	}
	writeJSON(w, http.StatusOK, HeartbeatResponse{
		Lease:      lease,
		Spec:       rec.DesiredSpec,
		DesiredGen: desiredGen,
		ServerTime: now,
	})
}

func nodeRoutingMetadataChanged(rec ClusterNodeRecord, next NodeStatus) bool {
	prev := rec.Status
	if prev.Region != next.Region || prev.Host != next.Host || prev.Port != next.Port || prev.SNI != next.SNI ||
		prev.Hy2Enabled != next.Hy2Enabled || prev.Hy2Port != next.Hy2Port || prev.Hy2Pin != next.Hy2Pin {
		return true
	}
	if !slices.Equal(rec.Tags, next.Tags) || !slices.Equal(prev.StaticUpstreams, next.StaticUpstreams) {
		return true
	}
	// Persistence omits empty slices, while heartbeat validation allocates
	// them. Both representations mean there are no advertised endpoints.
	return !slices.Equal(prev.ExitEndpoints, next.ExitEndpoints)
}
