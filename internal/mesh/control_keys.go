package mesh

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const ControlKeysFile = "control.keys.json"

// Only the root issuer and local management commands may open this file.
type ControlKeys struct {
	TLSCert  string `json:"tls_cert"`
	TLSKey   string `json:"tls_key"`
	SpecCert string `json:"spec_cert"`
	SpecKey  string `json:"spec_key"`
}

func InitControlKeys(dir string, ca ClusterCA) (ControlKeys, error) {
	var keys ControlKeys
	var err error
	keys.TLSCert, keys.TLSKey, err = IssueServerCertificate(ca)
	if err != nil {
		return ControlKeys{}, err
	}
	keys.SpecCert, keys.SpecKey, err = IssueSpecCertificate(ca)
	if err != nil {
		return ControlKeys{}, err
	}
	if err = WriteFileAtomic(filepath.Join(dir, ControlKeysFile), MarshalPrettyJSON(keys), 0600); err != nil {
		return ControlKeys{}, err
	}
	return keys, nil
}

func LoadControlKeys(dir string) (ControlKeys, error) {
	data, err := ReadPrivateFileSafe(filepath.Join(dir, ControlKeysFile), MaxMeshStateFileSize)
	if err != nil {
		return ControlKeys{}, err
	}
	var keys ControlKeys
	if json.Unmarshal(data, &keys) != nil {
		return ControlKeys{}, errors.New("控制面密钥文件损坏")
	}
	trust, err := LoadRootTrust(dir)
	if err != nil || !trust.IsControlPlane {
		return ControlKeys{}, errors.New("控制面根信任不可用")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(trust.CACertPEM)) {
		return ControlKeys{}, errors.New("控制面 CA 无效")
	}
	for _, pair := range []struct {
		cert, key string
		usage     x509.ExtKeyUsage
	}{{keys.TLSCert, keys.TLSKey, x509.ExtKeyUsageServerAuth}, {keys.SpecCert, keys.SpecKey, x509.ExtKeyUsageCodeSigning}} {
		cert, err := ParseCertPEM(pair.cert)
		if err != nil || cert.IsCA || len(cert.Subject.Locality) == 0 || cert.Subject.Locality[0] != trust.ClusterID ||
			slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) != (pair.usage == x509.ExtKeyUsageCodeSigning) {
			return ControlKeys{}, errors.New("控制面证书用途或集群身份无效")
		}
		if _, err = cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: ControlDomain, KeyUsages: []x509.ExtKeyUsage{pair.usage}}); err != nil {
			return ControlKeys{}, err
		}
		priv, err := ParsePrivateKeyPEM(pair.key)
		if err != nil || !priv.Public().(ed25519.PublicKey).Equal(cert.PublicKey) {
			return ControlKeys{}, errors.New("控制面证书与密钥不匹配")
		}
	}
	return keys, nil
}

// TLS 1.3 signs the server CertificateVerify context plus the transcript
// hash (RFC 8446 section 4.4.3). Never provide a general-purpose signing RPC.
func (k ControlKeys) signHandshake(message []byte) ([]byte, error) {
	prefix := append(bytes.Repeat([]byte{' '}, 64), "TLS 1.3, server CertificateVerify\x00"...)
	size := len(message) - len(prefix)
	if (size != 32 && size != 48) || !bytes.HasPrefix(message, prefix) {
		return nil, errors.New("只允许 TLS 1.3 服务端握手签名")
	}
	key, err := ParsePrivateKeyPEM(k.TLSKey)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(key, message), nil
}

type handshakeSigner struct {
	client *UnixSocketIssuerClient
	pub    ed25519.PublicKey
}

func (s handshakeSigner) Public() crypto.PublicKey { return s.pub }

func (s handshakeSigner) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != 0 {
		return nil, errors.New("控制面签名算法不匹配")
	}
	var sig []byte
	if err := s.client.doJSON(context.Background(), http.MethodPost, "/issuer/handshake", msg, &sig); err != nil {
		return nil, err
	}
	return sig, nil
}

func (c *UnixSocketIssuerClient) serverTLS(ctx context.Context, caPEM, revokedPath string) (*tls.Config, error) {
	var certPEM string
	if err := c.doJSON(ctx, http.MethodGet, "/issuer/certificate", nil, &certPEM); err != nil {
		return nil, err
	}
	leaf, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	ca, err := ParseCertPEM(caPEM)
	if err != nil {
		return nil, err
	}
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || leaf.CheckSignatureFrom(ca) != nil || leaf.VerifyHostname(ControlDomain) != nil {
		return nil, errors.New("无法确认控制面 TLS 证书")
	}
	pair := tls.Certificate{Certificate: [][]byte{leaf.Raw, ca.Raw}, Leaf: leaf, PrivateKey: handshakeSigner{c, pub}}
	return controlTLSConfig(pair, caPEM, revokedPath)
}

type targetRequest struct {
	State     ClusterState
	joiningID string // private to the issuer, never accepted via the socket
}

type signedTargets struct {
	Cert       string
	Signatures map[string]string
}

// A worker's previous signed target authorizes its identity and role. For
// a new member the issuer has just issued the corresponding client certificate.
func (req targetRequest) validate(trust RootTrust, revoked []string, migrating bool) error {
	st := req.State
	cp := st.Nodes[trust.NodeID]
	_, deleted := st.DeletedNodeIDs[trust.NodeID]
	_, blocked := slices.BinarySearch(revoked, trust.NodeID)
	if !trust.IsControlPlane || st.ClusterID != trust.ClusterID || !cp.IsControlPlane || cp.NodeName != trust.NodeName ||
		deleted || blocked || cp.LeaseState != LeaseReady || !slices.Equal(cp.DesiredSpec.ControlPlanes, st.ControlPlanes) {
		return errors.New("控制面身份或入口信息不一致")
	}
	if st.SpecGen == ^uint64(0) {
		return errors.New("集群代数已到上限")
	}
	now := time.Now()
	names := make(map[string]bool, len(st.Nodes))
	// Only IssueBootstrap sets joiningID after validating the token and CSR.
	for id, rec := range st.Nodes {
		if id == "" || rec.NodeID != id || !NodeNamePattern.MatchString(rec.NodeName) || rec.IsControlPlane != (id == trust.NodeID) || !ValidNodeRole(rec.Role) {
			return errors.New("拒绝签发身份不一致的节点目标")
		}
		if rec.LeaseState == LeaseRemoved || rec.LeaseState == LeaseDraining {
			continue
		}
		if rec.LeaseState != LeaseReady && rec.LeaseState != LeaseSuspect && rec.LeaseState != LeaseOffline {
			return errors.New("节点租约状态无效")
		}
		if _, blocked := slices.BinarySearch(revoked, id); blocked {
			continue
		}
		if _, deleted := st.DeletedNodeIDs[id]; deleted || names[rec.NodeName] || (!rec.IsControlPlane && !ValidMemberRole(rec.Role)) {
			return errors.New("节点已移除、名称重复或成员角色无效")
		}
		names[rec.NodeName] = true
		// An older, correctly signed target cannot undo an administrative downgrade.
		if role, pinned := trust.MemberRoles[id]; pinned && role != rec.Role {
			return errors.New("成员角色与控制机最近授权不一致")
		}
		if rec.MaintenanceDrain != trust.DrainedNodes[id] {
			return errors.New("节点维护排空状态与控制机最近授权不一致")
		}
		prev := rec.DesiredSpec
		if id == req.joiningID && !rec.IsControlPlane && prev.NodeID == "" {
			if len(rec.Status.ExitEndpoints) > 0 {
				return errors.New("入群节点尚未验证，禁止携带出口端点")
			}
			continue
		}
		if prev.ClusterID != st.ClusterID || prev.NodeID != id || prev.NodeName != rec.NodeName || prev.Role != rec.Role ||
			prev.DesiredGen > st.SpecGen || verifyNodeSpecSignature(prev, trust.CACertPEM, now, migrating) != nil {
			return errors.New("节点身份或角色缺少可信授权")
		}
		if (prev.Region != "" || len(prev.Tags) > 0) && rec.Region != prev.Region {
			return errors.New("节点地区与已签名目标不一致")
		}
		if (len(prev.Tags) > 0 || prev.Region != "") && !slices.Equal(rec.Tags, prev.Tags) {
			return errors.New("节点标签与已签名目标不一致")
		}
		if len(rec.Status.ExitEndpoints) > 0 {
			if !CanProvideExit(rec.Role) {
				return errors.New("非出口角色节点禁止携带出口端点")
			}
			for _, ep := range rec.Status.ExitEndpoints {
				if err := ValidateExitEndpoint(ep, false); err != nil {
					return errors.New("节点出口端点格式无效")
				}
				if rec.Status.Host != "" && ep.Host != rec.Status.Host {
					return errors.New("节点出口端点主机与节点地址不一致")
				}
			}
			if rec.Status.ExitEndpointsProof != nil {
				if err := VerifyExitEndpointsProof(rec.Status.ExitEndpointsProof, trust.CACertPEM, st.ClusterID, id, rec.Status.Host, rec.Status.ExitEndpoints, id == trust.NodeID, now); err != nil {
					return errors.New("节点出口端点缺少有效签名证明")
				}
			}
		}
		if id == trust.NodeID {
			if err := prev.CheckGeneration(trust.AcceptedGen, trust.AcceptedHash); err != nil {
				return err
			}
		}
	}
	return nil
}

// endpointPreviouslySigned checks whether an exact (peerID, ep) pair already
// exists verbatim inside a validly root-signed DesiredSpec.Upstreams of another
// active cluster node. This preserves zero-downtime rolling upgrades from
// pre-v1.11-build.54 clusters without allowing an unprivileged daemon to
// introduce or alter any exit endpoint.
func endpointPreviouslySigned(st ClusterState, trust RootTrust, now time.Time, migrating bool, peerID string, ep ExitEndpoint) bool {
	for oid, orec := range st.Nodes {
		if oid == peerID || orec.LeaseState == LeaseRemoved || orec.LeaseState == LeaseDraining {
			continue
		}
		if _, deleted := st.DeletedNodeIDs[oid]; deleted {
			continue
		}
		if orec.DesiredSpec.ClusterID != st.ClusterID || verifyNodeSpecSignature(orec.DesiredSpec, trust.CACertPEM, now, migrating) != nil {
			continue
		}
		for _, up := range orec.DesiredSpec.Upstreams {
			if up.PeerID == peerID && up.Endpoint == ep {
				return true
			}
		}
	}
	return false
}

// peerEndpointAuthorized guarantees RootIssuer never signs a NodeSpec routing
// traffic to an unauthenticated exit endpoint: either the peer carries a valid
// cryptographic ExitEndpointsProof covering ep, or (during pre-v1.11-build.54
// rolling upgrade) the exact (peerID, ep) was already root-signed in an active
// node's DesiredSpec.
func peerEndpointAuthorized(st ClusterState, trust RootTrust, now time.Time, migrating bool, peerID string, peer ClusterNodeRecord, ep ExitEndpoint) bool {
	if peer.Status.ExitEndpointsProof != nil {
		return VerifyExitEndpointsProof(peer.Status.ExitEndpointsProof, trust.CACertPEM, st.ClusterID, peerID, peer.Status.Host, peer.Status.ExitEndpoints, peerID == trust.NodeID, now) == nil &&
			slices.Contains(peer.Status.ExitEndpoints, ep)
	}
	return endpointPreviouslySigned(st, trust, now, migrating, peerID, ep)
}

// ValidateStoredTargets checks previous authorizations before recompilation.
// Only a pre-upgrade controller can migrate legacy signatures.
func ValidateStoredTargets(st ClusterState, trust RootTrust, revoked []string) error {
	return (targetRequest{State: st}).validate(trust, revoked, !trust.ControlKeysReady)
}

// A privileged sync can also recompile an agent-written snapshot. Validate
// membership before re-signing it, just as the socket issuer does.
func (s *ControlPlaneServer) authorizeStoredTargets(st ClusterState) error {
	var trust RootTrust
	if s.remoteSigner != nil {
		// The daemon cannot read root_trust.json. Verify signed identities
		// locally as well; the root issuer independently enforces its pins.
		id, err := LoadAgentIdentity(s.MeshDir)
		if err != nil {
			return err
		}
		var drained map[string]bool
		for nid, rec := range st.Nodes {
			if rec.MaintenanceDrain {
				if drained == nil {
					drained = make(map[string]bool)
				}
				drained[nid] = true
			}
		}
		trust = RootTrust{ClusterID: id.ClusterID, NodeID: id.NodeID, NodeName: id.NodeName, IsControlPlane: id.IsControlPlane, CACertPEM: s.signingCA, DrainedNodes: drained}
	} else {
		var err error
		trust, err = LoadRootTrust(s.MeshDir)
		if err != nil {
			return err
		}
	}
	revoked, err := RevokedIDs(s.MeshDir)
	if err != nil {
		return err
	}
	return (targetRequest{State: st}).validate(trust, revoked, false)
}

// Recompile under the root-owned declaration and revocation list. The
// agent can supply observations, never target payloads or hashes to sign.
func (r *RootIssuer) signTargets(req targetRequest, keys ControlKeys) (signedTargets, error) {
	if err := CheckSpecPending(r.MeshDir); err != nil {
		return signedTargets{}, err
	}
	trust, err := LoadRootTrust(r.MeshDir)
	if err != nil {
		return signedTargets{}, err
	}
	revoked, err := RevokedIDs(r.MeshDir)
	if err != nil {
		return signedTargets{}, err
	}
	if err := req.validate(trust, revoked, false); err != nil {
		return signedTargets{}, err
	}
	targets, err := DeclaredTargets(r.MeshDir, req.State, revoked)
	if err != nil {
		return signedTargets{}, err
	}
	now := r.now()
	for _, ns := range targets {
		for _, up := range ns.Upstreams {
			peer, ok := req.State.Nodes[up.PeerID]
			if !ok || !peerEndpointAuthorized(req.State, trust, now, false, up.PeerID, peer, up.Endpoint) {
				return signedTargets{}, errors.New("节点出口端点缺少有效签名证明")
			}
		}
	}
	result := signedTargets{Cert: keys.SpecCert, Signatures: make(map[string]string)}
	for id, ns := range targets {
		prev := req.State.Nodes[id].DesiredSpec
		if err := ns.CheckGeneration(prev.DesiredGen, prev.DesiredHash); err != nil {
			return signedTargets{}, err
		}
		if err := SignNodeSpec(&ns, keys.SpecCert, keys.SpecKey); err != nil {
			return signedTargets{}, err
		}
		result.Signatures[id] = ns.Signature
	}
	return result, CheckSpecPending(r.MeshDir)
}

func DeclaredTargets(dir string, st ClusterState, revoked []string) (map[string]NodeSpec, error) {
	spec, err := LoadClusterSpecFile(filepath.Join(dir, "cluster.yaml"))
	if os.IsNotExist(err) {
		if _, statErr := os.Lstat(filepath.Join(dir, "spec-history")); !os.IsNotExist(statErr) {
			return nil, errors.New("当前集群声明缺失")
		}
		targets := make(map[string]NodeSpec)
		for _, rec := range ManagedRecords(st, revoked) {
			if rec.LeaseState == LeaseReady || rec.LeaseState == LeaseSuspect {
				targets[rec.NodeID] = DefaultNodeSpec(st, rec, revoked)
			}
		}
		return targets, nil
	}
	if err != nil {
		return nil, err
	}
	compiled, err := CompileState(spec, st, revoked, st.SpecGen)
	return compiled.NodeSpecs, err
}

func (s *ControlPlaneServer) signTargetsLocked(targets map[string]NodeSpec) error {
	var result signedTargets
	if s.remoteSigner != nil {
		req := targetRequest{State: s.state}
		if err := s.remoteSigner.doJSON(context.Background(), http.MethodPost, "/issuer/targets", req, &result); err != nil {
			return err
		}
	}
	return s.attachSignatures(targets, result)
}

func (s *ControlPlaneServer) attachSignatures(targets map[string]NodeSpec, result signedTargets) error {
	for id, ns := range targets {
		if s.remoteSigner != nil {
			ns.Signature, ns.SigningCertPEM = result.Signatures[id], result.Cert
			if err := VerifyNodeSpecSignature(ns, s.signingCA, time.Now()); err != nil {
				return err
			}
		} else {
			if err := SignNodeSpec(&ns, s.signingCertPEM, s.signingKeyPEM); err != nil {
				return err
			}
		}
		targets[id] = ns
	}
	return nil
}

func (r *RootIssuer) handleSigning(w http.ResponseWriter, req *http.Request) {
	keys, err := LoadControlKeys(r.MeshDir)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "控制面密钥不可用")
		return
	}
	var result any
	switch req.URL.Path {
	case "/issuer/static":
		var ns NodeSpec
		if code, e := decodeJSONBody(w, req, MaxMeshStateFileSize, &ns); e != nil {
			writeJSONError(w, code, "节点续期请求无效")
			return
		}
		result, err = IssueStaticLease(r.MeshDir, ns)
	case "/issuer/certificate":
		result = keys.TLSCert
	case "/issuer/handshake":
		var message []byte
		if code, e := decodeJSONBody(w, req, 1024, &message); e != nil {
			writeJSONError(w, code, "握手请求无效")
			return
		}
		result, err = keys.signHandshake(message)
	case "/issuer/targets":
		var input targetRequest
		if code, e := decodeJSONBody(w, req, MaxMeshStateFileSize, &input); e != nil {
			writeJSONError(w, code, "节点签名请求无效")
			return
		}
		result, err = r.signTargets(input, keys)
	}
	if err != nil {
		writeJSONError(w, http.StatusForbidden, "拒绝签名，请检查当前集群声明、节点授权与吊销状态")
		return
	}
	writeJSON(w, http.StatusOK, result)
}
