package mesh

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	maxBootstrapBodyBytes = 32 << 10
	maxRenewBodyBytes     = 32 << 10
	maxIssuerBodyBytes    = 64 << 10
	maxHeartbeatBodyBytes = 512 << 10
	meshServiceUser       = "_xrayctl-mesh"
)

// --- Wire Protocol Types ---

type BootstrapRequest struct {
	Token         string   `json:"token"`
	CSRPEM        string   `json:"csr_pem"`
	RequestedRole string   `json:"requested_role,omitempty"`
	RequestedName string   `json:"requested_name,omitempty"`
	Region        string   `json:"region,omitempty"`
	HintNum       int      `json:"hint_num,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	Host          string   `json:"host"`
	Port          int      `json:"port"`
	SNI           string   `json:"sni"`
	PublicKey     string   `json:"public_key,omitempty"`
	ShortID       string   `json:"short_id,omitempty"`
}

type BootstrapResponse struct {
	ClusterID     string    `json:"cluster_id"`
	NodeID        string    `json:"node_id"`
	NodeName      string    `json:"node_name"`
	NameAdjusted  bool      `json:"name_adjusted,omitempty"`
	Role          string    `json:"role"`
	ClientCertPEM string    `json:"client_cert_pem"`
	CACertPEM     string    `json:"ca_cert_pem"`
	CertExpiresAt time.Time `json:"cert_expires_at"`
	Spec          NodeSpec  `json:"spec"`
}

type HeartbeatRequest struct {
	LeaveProof        *StaticLeaveProof       `json:"static_leave_proof,omitempty"`
	StaticLeaving     string                  `json:"static_leaving,omitempty"`
	StaticReceipt     string                  `json:"static_receipt,omitempty"`
	StaticDigest      string                  `json:"static_digest,omitempty"`
	Status            NodeStatus              `json:"status"`
	Draining          bool                    `json:"draining,omitempty"`
	RouteObservations *RouteObservationReport `json:"route_observations,omitempty"`
}

type HeartbeatResponse struct {
	Lease      *StaticLease `json:"static_lease,omitempty"`
	Spec       NodeSpec     `json:"spec"`
	DesiredGen uint64       `json:"desired_gen"`
	ServerTime time.Time    `json:"server_time"`
}

type RenewRequest struct {
	CSRPEM string `json:"csr_pem"`
}

type RenewResponse struct {
	ClientCertPEM string    `json:"client_cert_pem"`
	CertExpiresAt time.Time `json:"cert_expires_at"`
}

// --- Control Plane Server ---

type bootstrapLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	maxHits int
	hits    []time.Time
}

func (l *bootstrapLimiter) Allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	l.hits = slices.DeleteFunc(l.hits, func(t time.Time) bool { return t.Before(cutoff) })
	if len(l.hits) >= l.maxHits {
		return false
	}
	l.hits = append(l.hits, now)
	return true
}

type keyedLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	maxHits int
	hits    map[string][]time.Time
}

func (l *keyedLimiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hits == nil {
		l.hits = make(map[string][]time.Time)
	}
	cutoff := now.Add(-l.window)
	arr := slices.DeleteFunc(l.hits[key], func(t time.Time) bool { return t.Before(cutoff) })
	if len(arr) >= l.maxHits {
		l.hits[key] = arr
		return false
	}
	l.hits[key] = append(arr, now)
	return true
}

// ControlPlaneServer serves /v1/bootstrap, /v1/heartbeat, /v1/spec, and /v1/renew
// on loopback 127.0.0.1:<CTRL_PORT> behind Control-over-REALITY.
type ControlPlaneServer struct {
	mu             sync.RWMutex
	MeshDir        string
	StatePath      string
	SpecPath       string
	RevokedPath    string
	Events         *EventLog
	Issuer         Issuer
	Now            func() time.Time
	OnStateChanged func(state ClusterState, compiled CompiledCluster)

	state          ClusterState
	spec           *ClusterSpec
	compiled       CompiledCluster
	specInfo       os.FileInfo
	stateInfo      os.FileInfo
	signingCertPEM string
	signingKeyPEM  string
	remoteSigner   *UnixSocketIssuerClient
	signingCA      string
	limiter        bootstrapLimiter
	hbLimiter      keyedLimiter
	renewLimiter   keyedLimiter
	obsEventMu     sync.Mutex
	lastObsEventAt map[string]time.Time
}

func NewControlPlaneServer(meshDir string, issuer Issuer) (*ControlPlaneServer, error) {
	return newControlPlaneServer(meshDir, issuer, nil, "")
}

func NewAgentControlPlane(meshDir string, issuer *UnixSocketIssuerClient, ca string) (*ControlPlaneServer, error) {
	if issuer == nil || ca == "" {
		return nil, errors.New("缺少控制面签发器或 CA")
	}
	return newControlPlaneServer(meshDir, issuer, issuer, ca)
}

func newControlPlaneServer(meshDir string, issuer Issuer, remote *UnixSocketIssuerClient, ca string) (*ControlPlaneServer, error) {
	if err := CheckSpecPending(meshDir); err != nil {
		return nil, err
	}
	s := &ControlPlaneServer{
		MeshDir:      meshDir,
		StatePath:    filepath.Join(meshDir, "agent", "cluster_state.json"),
		SpecPath:     filepath.Join(meshDir, "cluster.yaml"),
		RevokedPath:  filepath.Join(meshDir, "revoked.json"),
		Events:       NewEventLog(filepath.Join(meshDir, "events.jsonl")),
		Issuer:       issuer,
		remoteSigner: remote,
		signingCA:    ca,
		limiter:      bootstrapLimiter{window: time.Minute, maxHits: 30},
		hbLimiter:    keyedLimiter{window: time.Minute, maxHits: 60},
		renewLimiter: keyedLimiter{window: time.Hour, maxHits: 6},
	}
	if remote == nil {
		keys, err := LoadControlKeys(meshDir)
		if os.IsNotExist(err) {
			return nil, errors.New("缺少控制面专用密钥，请先在控制机执行 upstream sync --apply 完成升级或恢复备份")
		}
		if err != nil {
			return nil, err
		}
		s.signingCertPEM, s.signingKeyPEM = keys.SpecCert, keys.SpecKey
		if trust, tErr := LoadRootTrust(meshDir); tErr == nil {
			s.signingCA = trust.CACertPEM
		}
	}
	if err := s.ReloadFromDisk(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *ControlPlaneServer) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Handler returns the HTTP handler for the control plane TLS server.
func (s *ControlPlaneServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/bootstrap", s.handleBootstrap)
	mux.HandleFunc("/v1/heartbeat", s.handleHeartbeat)
	mux.HandleFunc("/v1/spec", s.handleSpec)
	mux.HandleFunc("/v1/renew", s.handleRenew)
	return mux
}

func (s *ControlPlaneServer) authenticateMTLS(r *http.Request) (nodeID string, leaf *x509.Certificate, status int, errMsg string) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return "", nil, http.StatusUnauthorized, "缺少受信任集群 CA 签发的客户端 mTLS 证书"
	}
	leaf = r.TLS.VerifiedChains[0][0]
	if leaf.IsCA {
		return "", nil, http.StatusForbidden, "拒绝使用 CA 证书作为客户端凭据"
	}
	wallNow := time.Now().UTC()
	if wallNow.Before(leaf.NotBefore) || wallNow.After(leaf.NotAfter) {
		return "", nil, http.StatusUnauthorized, "客户端 mTLS 证书已过期或尚未生效"
	}
	id, _, _, clusterID, err := ExtractCertIdentity(leaf)
	if err != nil {
		return "", nil, http.StatusUnauthorized, err.Error()
	}
	s.mu.RLock()
	expectedCluster := s.state.ClusterID
	s.mu.RUnlock()
	if expectedCluster != "" && clusterID != expectedCluster {
		return "", nil, http.StatusForbidden, "证书不属于当前集群"
	}
	// Fail-closed on CRL read errors so permission drift, corruption, or EMFILE
	// can never allow a revoked node back into the cluster.
	revoked, err := LoadRevokedStore(s.RevokedPath)
	if err != nil {
		return "", nil, http.StatusServiceUnavailable, "无法读取节点吊销列表，拒绝认证"
	}
	if revoked.IsRevoked(id) {
		return "", nil, http.StatusForbidden, "节点证书已被吊销"
	}
	return id, leaf, 0, ""
}

func (s *ControlPlaneServer) handleSpec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	certNodeID, _, errCode, errMsg := s.authenticateMTLS(r)
	if errCode != 0 {
		writeJSONError(w, errCode, errMsg)
		return
	}
	if !s.hbLimiter.Allow(certNodeID, s.now()) {
		writeJSONError(w, http.StatusTooManyRequests, "请求过于频繁，请稍后重试")
		return
	}
	s.mu.Lock()
	if err := s.syncDiskChangesLocked(false); err != nil {
		s.mu.Unlock()
		writeJSONError(w, http.StatusServiceUnavailable, "集群状态或声明不可用")
		return
	}
	rec, ok := s.state.Nodes[certNodeID]
	s.mu.Unlock()
	if !ok || rec.StaticLeaving != "" {
		writeJSONError(w, http.StatusNotFound, "节点未在集群注册")
		return
	}
	writeJSON(w, http.StatusOK, rec.DesiredSpec)
}

func (s *ControlPlaneServer) handleRenew(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	certNodeID, leaf, errCode, errMsg := s.authenticateMTLS(r)
	if errCode != 0 {
		writeJSONError(w, errCode, errMsg)
		return
	}
	if !s.renewLimiter.Allow(certNodeID, s.now()) {
		writeJSONError(w, http.StatusTooManyRequests, "证书续签请求过于频繁，请稍后重试")
		return
	}
	var req RenewRequest
	if code, err := decodeJSONBody(w, r, maxRenewBodyBytes, &req); err != nil {
		writeJSONError(w, code, err.Error())
		return
	}
	s.mu.Lock()
	if err := s.syncDiskChangesLocked(false); err != nil {
		s.mu.Unlock()
		writeJSONError(w, http.StatusServiceUnavailable, "集群状态或声明不可用")
		return
	}
	rec, ok := s.state.Nodes[certNodeID]
	s.mu.Unlock()
	if !ok || rec.StaticLeaving != "" {
		writeJSONError(w, http.StatusNotFound, "节点未在集群注册")
		return
	}
	if s.Issuer == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "签发器未配置")
		return
	}
	currentCertPEM := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})))
	res, err := s.Issuer.IssueRenew(r.Context(), IssuerRenewRequest{
		NodeID:         certNodeID,
		NodeName:       rec.NodeName,
		Role:           rec.Role,
		CSRPEM:         req.CSRPEM,
		CurrentCertPEM: currentCertPEM,
	})
	if err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	if s.Events != nil {
		_ = s.Events.Append(Event{
			Timestamp: s.now(), Level: "info", Type: "CertAutoRenewed",
			NodeID: rec.NodeID, NodeName: rec.NodeName,
			Message: fmt.Sprintf("节点 %s mTLS 证书自动续签成功，新到期时间 %s", rec.NodeName, res.CertExpiresAt.Format(time.RFC3339)),
		})
	}
	writeJSON(w, http.StatusOK, res)
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) (int, error) {
	if maxBytes <= 0 {
		maxBytes = maxHeartbeatBodyBytes
	}
	limited := http.MaxBytesReader(w, r.Body, maxBytes)
	raw, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge, errors.New("请求体超过允许大小上限")
		}
		return http.StatusBadRequest, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		return http.StatusBadRequest, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return http.StatusBadRequest, errors.New("请求 JSON 包含多余内容")
	}
	return 0, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": SanitizeMessage(msg)})
}

// ListenAndServeControlPlane starts the TLS 1.3 control plane listener strictly
// on 127.0.0.1:<port> (never exposed on 0.0.0.0).
func ListenAndServeControlPlane(ctx context.Context, port int, serverCertPEM, serverKeyPEM, caCertPEM string, srv *ControlPlaneServer) (net.Listener, error) {
	var revokedPath string
	if srv != nil {
		revokedPath = srv.RevokedPath
	}
	var tlsCfg *tls.Config
	var err error
	if srv != nil && srv.remoteSigner != nil {
		tlsCfg, err = srv.remoteSigner.serverTLS(ctx, caCertPEM, revokedPath)
	} else {
		tlsCfg, err = ServerTLSConfigWithRevocation(serverCertPEM, serverKeyPEM, caCertPEM, revokedPath)
	}
	if err != nil {
		return nil, err
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	rawLn, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, err
	}
	ln := tls.NewListener(rawLn, tlsCfg)
	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	go func() {
		<-ctx.Done()
		_ = httpSrv.Close()
	}()
	go func() {
		_ = httpSrv.Serve(ln)
	}()
	return ln, nil
}
