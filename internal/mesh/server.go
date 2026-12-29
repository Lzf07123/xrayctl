package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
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

// --- On-Demand Root Certificate Issuer (Unix Socket Isolation) ---

type IssuerBootstrapRequest struct {
	State         *ClusterState `json:"state,omitempty"`
	Token         string        `json:"token"`
	CSRPEM        string        `json:"csr_pem"`
	RequestedRole string        `json:"requested_role,omitempty"`
	AssignedRole  string        `json:"assigned_role"`
	AssignedName  string        `json:"assigned_name"`
}

type IssuerBootstrapResult struct {
	Targets       *signedTargets `json:"targets,omitempty"`
	ClusterID     string         `json:"cluster_id"`
	NodeID        string         `json:"node_id"`
	ClientCertPEM string         `json:"client_cert_pem"`
	CACertPEM     string         `json:"ca_cert_pem"`
	CertExpiresAt time.Time      `json:"cert_expires_at"`
	TokenRoles    []string       `json:"token_roles,omitempty"`
	TokenNodeName string         `json:"token_node_name,omitempty"`
}

type IssuerTokenPeekResult struct {
	Valid        bool     `json:"valid"`
	AllowedRoles []string `json:"allowed_roles,omitempty"`
	NodeName     string   `json:"node_name,omitempty"`
	Error        string   `json:"error,omitempty"`
}

type IssuerRenewRequest struct {
	NodeID         string `json:"node_id"`
	NodeName       string `json:"node_name"`
	Role           string `json:"role"`
	CSRPEM         string `json:"csr_pem"`
	CurrentCertPEM string `json:"current_cert_pem"`
}

type Issuer interface {
	HasActiveTokens(ctx context.Context) (bool, error)
	PeekToken(ctx context.Context, token, requestedRole string) (IssuerTokenPeekResult, error)
	IssueBootstrap(ctx context.Context, req IssuerBootstrapRequest) (IssuerBootstrapResult, error)
	IssueRenew(ctx context.Context, req IssuerRenewRequest) (RenewResponse, error)
}

// RootIssuer runs in the root privilege domain (e.g. xrayctl-mesh-issuer.service)
// and is the sole component permitted to read ca.key.json and tokens.json.
type RootIssuer struct {
	mu      sync.Mutex
	MeshDir string
	Now     func() time.Time
}

func (r *RootIssuer) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *RootIssuer) loadCA() (ClusterCA, error) {
	data, err := ReadPrivateFileSafe(filepath.Join(r.MeshDir, "ca.key.json"), MaxMeshStateFileSize)
	if err != nil {
		return ClusterCA{}, fmt.Errorf("读取 Cluster CA 失败，%w", err)
	}
	var ca ClusterCA
	if err := json.Unmarshal(data, &ca); err != nil {
		return ClusterCA{}, err
	}
	return ca, nil
}

func (r *RootIssuer) HasActiveTokens(_ context.Context) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	store, err := LoadTokenStore(filepath.Join(r.MeshDir, "tokens.json"))
	if err != nil {
		return false, err
	}
	return store.HasActiveTokens(r.now()), nil
}

func (r *RootIssuer) PeekToken(_ context.Context, token, requestedRole string) (IssuerTokenPeekResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	store, err := LoadTokenStore(filepath.Join(r.MeshDir, "tokens.json"))
	if err != nil {
		return IssuerTokenPeekResult{}, err
	}
	// Validate on a copy without consuming.
	storeCopy := TokenStore{Tokens: slices.Clone(store.Tokens)}
	rec, err := storeCopy.ValidateAndConsume(token, requestedRole, r.now())
	if err != nil {
		return IssuerTokenPeekResult{Valid: false, Error: err.Error()}, nil
	}
	return IssuerTokenPeekResult{
		Valid:        true,
		AllowedRoles: rec.AllowedRoles,
		NodeName:     rec.NodeName,
	}, nil
}

func (r *RootIssuer) IssueBootstrap(_ context.Context, req IssuerBootstrapRequest) (IssuerBootstrapResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	pub, nodeID, err := ParseAndVerifyCSR(req.CSRPEM)
	if err != nil {
		return IssuerBootstrapResult{}, err
	}
	csrReg, hasCSRReg, regErr := parseCSRRegion(req.CSRPEM)
	if regErr != nil {
		return IssuerBootstrapResult{}, regErr
	}
	if !NodeNamePattern.MatchString(req.AssignedName) {
		return IssuerBootstrapResult{}, fmt.Errorf("无效的分配节点名称 %q", req.AssignedName)
	}
	role := req.AssignedRole
	if !ValidMemberRole(role) {
		return IssuerBootstrapResult{}, fmt.Errorf("无效的分配角色 %q", role)
	}
	revoked, err := LoadRevokedStore(filepath.Join(r.MeshDir, "revoked.json"))
	if err != nil {
		return IssuerBootstrapResult{}, err
	}
	if revoked.IsRevoked(nodeID) {
		return IssuerBootstrapResult{}, errors.New("该节点密钥已被吊销，拒绝签发证书")
	}
	ca, err := r.loadCA()
	if err != nil {
		return IssuerBootstrapResult{}, err
	}
	tokensPath := filepath.Join(r.MeshDir, "tokens.json")
	var result IssuerBootstrapResult
	if err := UpdateTokenStore(tokensPath, func(store *TokenStore) error {
		rec, err := store.ValidateAndConsume(req.Token, req.RequestedRole, now)
		if err != nil {
			return err
		}
		// Double-check assigned role and pre-assigned NodeName obey token boundary.
		if !slices.Contains(rec.AllowedRoles, RoleAuto) && !slices.Contains(rec.AllowedRoles, role) {
			return fmt.Errorf("分配角色 %q 超出口令允许范围 %s", role, strings.Join(rec.AllowedRoles, ","))
		}
		if rec.NodeName != "" && req.AssignedName != rec.NodeName {
			return fmt.Errorf("分配节点名称 %q 与口令限定名称 %q 不一致", req.AssignedName, rec.NodeName)
		}
		certPEM, expires, err := IssueNodeCertificate(ca, pub, nodeID, req.AssignedName, role, CertValidity)
		if err != nil {
			return err
		}
		result = IssuerBootstrapResult{
			ClusterID:     ca.ClusterID,
			NodeID:        nodeID,
			ClientCertPEM: certPEM,
			CACertPEM:     ca.CertPEM,
			CertExpiresAt: expires,
			TokenRoles:    rec.AllowedRoles,
			TokenNodeName: rec.NodeName,
		}
		// Commit token usage only when both the certificate and the
		// authorized targets can be issued. No credential leaves on failure.
		if req.State != nil {
			member := req.State.Nodes[nodeID]
			if req.State.ClusterID != ca.ClusterID || member.NodeID != nodeID || member.NodeName != req.AssignedName ||
				member.Role != role || member.LeaseState != LeaseReady || member.IsControlPlane || member.DesiredSpec.NodeID != "" {
				return errors.New("待签发节点与入群授权不一致")
			}
			if hasCSRReg && NormalizeRegion(member.Region) != csrReg {
				return errors.New("待签发节点地区与 CSR 声明不一致")
			}
			policy, err := LoadClusterSpecFile(filepath.Join(r.MeshDir, "cluster.yaml"))
			if err != nil && !os.IsNotExist(err) {
				return errors.New("无法读取入群角色策略")
			}
			expected, err := ResolveRole(&policy, member.Region, req.RequestedRole, rec.AllowedRoles)
			if err != nil || role != expected {
				return errors.New("待签发角色与入群策略不一致")
			}
			keys, err := LoadControlKeys(r.MeshDir)
			if err != nil {
				return err
			}
			targets, err := r.signTargets(targetRequest{State: *req.State, joiningID: nodeID}, keys)
			if err != nil || targets.Signatures[nodeID] == "" {
				return errors.New("无法签发节点目标，已拒绝入群")
			}
			result.Targets = &targets
		}
		if key := csrStaticKey(req.CSRPEM); key != "" {
			return BindStaticKey(r.MeshDir, nodeID, req.AssignedName, key)
		}
		return nil
	}); err != nil {
		return IssuerBootstrapResult{}, err
	}
	return result, nil
}

func (r *RootIssuer) IssueRenew(_ context.Context, req IssuerRenewRequest) (RenewResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if strings.TrimSpace(req.CurrentCertPEM) == "" {
		return RenewResponse{}, errors.New("续签请求缺少当前已认证的 CA 客户端证书")
	}
	if !ValidNodeRole(req.Role) || !NodeNamePattern.MatchString(req.NodeName) {
		return RenewResponse{}, errors.New("续签请求的节点名称或角色无效")
	}
	pub, derivedID, err := ParseAndVerifyCSR(req.CSRPEM)
	if err != nil {
		return RenewResponse{}, err
	}
	if derivedID != req.NodeID {
		return RenewResponse{}, errors.New("续签 CSR 的 NodeID 与当前已认证证书不一致")
	}
	revoked, err := LoadRevokedStore(filepath.Join(r.MeshDir, "revoked.json"))
	if err != nil {
		return RenewResponse{}, err
	}
	if revoked.IsRevoked(req.NodeID) {
		return RenewResponse{}, errors.New("该节点已被吊销，拒绝续签证书")
	}
	ca, err := r.loadCA()
	if err != nil {
		return RenewResponse{}, err
	}
	// Cryptographically verify that the caller holds a valid, non-expired,
	// CA-signed client certificate matching the same Ed25519 public key & NodeID,
	// and that it is inside the renewal window. This closes any CA signing oracle.
	curCert, err := ParseCertPEM(req.CurrentCertPEM)
	if err != nil {
		return RenewResponse{}, fmt.Errorf("解析当前客户端证书失败，%w", err)
	}
	if curCert.IsCA {
		return RenewResponse{}, errors.New("拒绝使用 CA 证书续签")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(ca.CertPEM)) {
		return RenewResponse{}, errors.New("加载集群 CA 证书失败")
	}
	if _, err := curCert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return RenewResponse{}, fmt.Errorf("当前客户端证书未通过集群 CA 验证，%w", err)
	}
	curID, curRole, curName, curCluster, err := ExtractCertIdentity(curCert)
	if err != nil || curID != req.NodeID || curID != derivedID {
		return RenewResponse{}, errors.New("当前客户端证书身份与续签请求不匹配")
	}
	if ca.ClusterID != "" && curCluster != ca.ClusterID {
		return RenewResponse{}, errors.New("当前客户端证书不属于当前集群")
	}
	if curName != "" && curName != req.NodeName {
		return RenewResponse{}, errors.New("续签请求的节点名称与当前证书不一致")
	}
	trust, err := LoadRootTrust(r.MeshDir)
	if err != nil || !trust.IsControlPlane || trust.ClusterID != ca.ClusterID {
		return RenewResponse{}, errors.New("控制面根信任不可用或集群身份不匹配")
	}
	if req.NodeID != trust.NodeID && !ValidMemberRole(req.Role) {
		return RenewResponse{}, errors.New("成员节点续签角色无效")
	}
	if pinned, ok := trust.MemberRoles[req.NodeID]; ok {
		if req.Role != pinned {
			return RenewResponse{}, errors.New("续签请求的节点角色与控制机授权不一致")
		}
	} else if curRole == "" || req.Role != curRole {
		return RenewResponse{}, errors.New("续签请求的节点角色与当前证书不一致")
	}
	curPub, ok := curCert.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(curPub, pub) {
		return RenewResponse{}, errors.New("续签 CSR 公钥与当前证书公钥不一致")
	}
	if needs, _, err := NeedsCertRenewal(req.CurrentCertPEM, r.now()); err != nil || !needs {
		return RenewResponse{}, errors.New("当前客户端证书尚未进入续签窗口，拒绝提前续签")
	}

	certPEM, expires, err := IssueNodeCertificate(ca, pub, req.NodeID, req.NodeName, req.Role, CertValidity)
	if err != nil {
		return RenewResponse{}, err
	}
	return RenewResponse{ClientCertPEM: certPEM, CertExpiresAt: expires}, nil
}

// IssuerHTTPHandler exposes RootIssuer over a root-owned local Unix socket.
func IssuerHTTPHandler(issuer *RootIssuer) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /issuer/certificate", issuer.handleSigning)
	mux.HandleFunc("POST /issuer/handshake", issuer.handleSigning)
	mux.HandleFunc("POST /issuer/targets", issuer.handleSigning)
	mux.HandleFunc("POST /issuer/static", issuer.handleSigning)
	mux.HandleFunc("/issuer/has-active", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		active, err := issuer.HasActiveTokens(r.Context())
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"active": active})
	})
	mux.HandleFunc("/issuer/peek", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Token         string `json:"token"`
			RequestedRole string `json:"requested_role"`
		}
		if code, err := decodeJSONBody(w, r, maxIssuerBodyBytes, &req); err != nil {
			writeJSONError(w, code, err.Error())
			return
		}
		res, err := issuer.PeekToken(r.Context(), req.Token, req.RequestedRole)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("/issuer/bootstrap", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req IssuerBootstrapRequest
		if code, err := decodeJSONBody(w, r, MaxMeshStateFileSize, &req); err != nil {
			writeJSONError(w, code, err.Error())
			return
		}
		res, err := issuer.IssueBootstrap(r.Context(), req)
		if err != nil {
			writeJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("/issuer/renew", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req IssuerRenewRequest
		if code, err := decodeJSONBody(w, r, maxIssuerBodyBytes, &req); err != nil {
			writeJSONError(w, code, err.Error())
			return
		}
		res, err := issuer.IssueRenew(r.Context(), req)
		if err != nil {
			writeJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	return mux
}

type peerCredListener struct {
	net.Listener
	allowedUser string
}

func (l *peerCredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := CheckUnixPeerCred(conn, l.allowedUser); err != nil {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}

// ServeIssuerUnixSocket listens on sockPath (or provided listener) and serves
// RootIssuer until ctx is cancelled or idleTimeout elapses.
func ServeIssuerUnixSocket(ctx context.Context, sockPath string, ln net.Listener, issuer *RootIssuer, idleTimeout time.Duration) error {
	systemdManaged := ln != nil
	if ln == nil {
		if err := os.MkdirAll(filepath.Dir(sockPath), 0750); err != nil {
			return err
		}
		_ = os.Remove(sockPath)
		var err error
		ln, err = net.Listen("unix", sockPath)
		if err != nil {
			return err
		}
		if err := os.Chmod(sockPath, 0660); err != nil {
			_ = ln.Close()
			return err
		}
	}
	if systemdManaged {
		// Never unlink a systemd-activated socket path when exiting on idle timeout!
		if ul, ok := ln.(*net.UnixListener); ok {
			ul.SetUnlinkOnClose(false)
		}
	}
	ln = &peerCredListener{Listener: ln, allowedUser: meshServiceUser}
	defer ln.Close()

	lastActive := time.Now()
	var activeMu sync.Mutex
	baseHandler := IssuerHTTPHandler(issuer)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		activeMu.Lock()
		lastActive = time.Now()
		activeMu.Unlock()
		baseHandler.ServeHTTP(w, r)
	})

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	var ticker *time.Ticker
	var tickCh <-chan time.Time
	if idleTimeout > 0 {
		ticker = time.NewTicker(time.Second)
		defer ticker.Stop()
		tickCh = ticker.C
	}

	for {
		select {
		case <-ctx.Done():
			_ = srv.Close()
			return nil
		case err := <-errCh:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-tickCh:
			activeMu.Lock()
			idle := time.Since(lastActive)
			activeMu.Unlock()
			if idle >= idleTimeout {
				_ = srv.Close()
				return nil
			}
		}
	}
}

// UnixSocketIssuerClient communicates with the on-demand root issuer over Unix socket.
type UnixSocketIssuerClient struct {
	SocketPath string
	HTTPClient *http.Client
}

func NewUnixSocketIssuerClient(sockPath string) *UnixSocketIssuerClient {
	return &UnixSocketIssuerClient{
		SocketPath: sockPath,
		HTTPClient: &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: disableRedirects,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", sockPath)
				},
				ResponseHeaderTimeout: 10 * time.Second,
				IdleConnTimeout:       30 * time.Second,
			},
		},
	}
}

func (c *UnixSocketIssuerClient) doJSON(ctx context.Context, method, path string, reqBody, respBody any) error {
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://issuer.local"+path, body)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("连接按需根签发器失败，%w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (256<<10)+1))
	if err != nil {
		return err
	}
	if len(raw) > 256<<10 {
		return errors.New("签发器响应超过大小上限")
	}
	if resp.StatusCode >= 300 {
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &errObj) == nil && errObj.Error != "" {
			return errors.New(errObj.Error)
		}
		return fmt.Errorf("签发器返回 HTTP %d", resp.StatusCode)
	}
	if respBody != nil {
		return json.Unmarshal(raw, respBody)
	}
	return nil
}

func (c *UnixSocketIssuerClient) HasActiveTokens(ctx context.Context) (bool, error) {
	var resp struct {
		Active bool `json:"active"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/issuer/has-active", nil, &resp); err != nil {
		return false, err
	}
	return resp.Active, nil
}

func (c *UnixSocketIssuerClient) PeekToken(ctx context.Context, token, requestedRole string) (IssuerTokenPeekResult, error) {
	var resp IssuerTokenPeekResult
	err := c.doJSON(ctx, http.MethodPost, "/issuer/peek", map[string]string{
		"token": token, "requested_role": requestedRole,
	}, &resp)
	return resp, err
}

func (c *UnixSocketIssuerClient) IssueBootstrap(ctx context.Context, req IssuerBootstrapRequest) (IssuerBootstrapResult, error) {
	var resp IssuerBootstrapResult
	err := c.doJSON(ctx, http.MethodPost, "/issuer/bootstrap", req, &resp)
	return resp, err
}

func (c *UnixSocketIssuerClient) IssueRenew(ctx context.Context, req IssuerRenewRequest) (RenewResponse, error) {
	var resp RenewResponse
	err := c.doJSON(ctx, http.MethodPost, "/issuer/renew", req, &resp)
	return resp, err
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

func diskFileChanged(prev, cur os.FileInfo) bool {
	if prev == nil {
		return true
	}
	return !os.SameFile(prev, cur) || !cur.ModTime().Equal(prev.ModTime()) || cur.Size() != prev.Size()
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
	rec.Status = status
	rec.LastHeartbeat = s.now()
	rec.LeaseState = LeaseReady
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
	if s.Events != nil {
		_ = s.Events.Append(roleEv)
	}
	if s.remoteSigner == nil && s.MeshDir != "" {
		_ = AppendSecurityAuditEvent(s.MeshDir, roleEv)
	}
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}
	return nil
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
	err = s.saveStateLockedNoFlock()
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	s.mu.Unlock()
	if err != nil {
		return target, fmt.Errorf("吊销记录已提交但保存集群状态失败，%w", err)
	}
	_ = PruneRouteObservationCache(s.MeshDir, activeNodeIDSet(stateCopy))
	revokeEv := Event{
		Timestamp: now, Level: "warn", Type: "NodeRevoked",
		NodeID: target.NodeID, NodeName: target.NodeName, Reason: reason,
		Message: fmt.Sprintf("已吊销节点 %s (ip=%s, id=%s) 证书并从集群摘除", target.NodeName, target.Status.Host, target.NodeID),
	}
	if s.Events != nil {
		_ = s.Events.Append(revokeEv)
	}
	if s.remoteSigner == nil && s.MeshDir != "" {
		_ = AppendSecurityAuditEvent(s.MeshDir, revokeEv)
	}
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}
	if compileErr != nil {
		return target, fmt.Errorf("节点 %s 吊销已提交，但重新编译集群配置失败：%w", target.NodeName, compileErr)
	}
	return target, nil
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
	err = s.saveStateLockedNoFlock()
	stateCopy := s.cloneStateLocked()
	compiledCopy := s.compiled
	cb := s.OnStateChanged
	s.mu.Unlock()
	if err != nil {
		return target, fmt.Errorf("踢出与吊销已提交但保存集群状态失败，%w", err)
	}
	_ = PruneRouteObservationCache(s.MeshDir, activeNodeIDSet(stateCopy))
	kickEv := Event{
		Timestamp: now, Level: "warn", Type: "NodeKicked",
		NodeID: target.NodeID, NodeName: target.NodeName, Reason: reason,
		Message: fmt.Sprintf("已踢出节点 %s (ip=%s, id=%s)，证书已吊销并从集群移除", target.NodeName, target.Status.Host, target.NodeID),
	}
	if s.Events != nil {
		_ = s.Events.Append(kickEv)
	}
	if s.remoteSigner == nil && s.MeshDir != "" {
		_ = AppendSecurityAuditEvent(s.MeshDir, kickEv)
	}
	if cb != nil {
		cb(stateCopy, compiledCopy)
	}
	if compileErr != nil {
		return target, fmt.Errorf("节点 %s 踢出与吊销已提交，但重新编译集群配置失败：%w", target.NodeName, compileErr)
	}
	return target, nil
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
	for id, rec := range s.state.Nodes {
		if rec.IsControlPlane {
			continue
		}
		if rec.LeaseState == LeaseRemoved || rec.LeaseState == LeaseOffline {
			pruned = append(pruned, rec)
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
	err = s.saveStateLockedNoFlock()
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

// Handler returns the HTTP handler for the control plane TLS server.
func (s *ControlPlaneServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/bootstrap", s.handleBootstrap)
	mux.HandleFunc("/v1/heartbeat", s.handleHeartbeat)
	mux.HandleFunc("/v1/spec", s.handleSpec)
	mux.HandleFunc("/v1/renew", s.handleRenew)
	return mux
}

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

func activeNodeIDSet(st ClusterState) map[string]bool {
	ids := make(map[string]bool, len(st.Nodes))
	for id, r := range st.Nodes {
		if r.LeaseState != LeaseRemoved {
			ids[id] = true
		}
	}
	return ids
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
