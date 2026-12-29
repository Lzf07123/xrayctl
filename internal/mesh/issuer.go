package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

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
