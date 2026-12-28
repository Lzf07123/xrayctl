package mesh

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const StaticKeyFile = "static.key"
const staticVaultFile = "static-vault.json"

type staticSecret struct {
	Protocol string
	URI      string
	Identity [sha256.Size]byte
	Retired  bool
}

type staticBinding struct {
	Name            string
	Key             []byte
	Targets         []StaticTarget
	Box             []byte
	Seen            []string
	Withdrawn       bool
	Reported        bool
	LastGrantDigest string
	WithdrawnAt     time.Time
}

type staticVault struct {
	Cluster string
	Secrets map[string]staticSecret
	Members map[string]staticBinding
}

// Only the controller's root process opens this file. References are never
// interpreted as paths. Administrative edits serialize with the issuer.
func readVault(dir string) (staticVault, error) {
	t, err := LoadRootTrust(dir)
	if err != nil || !t.IsControlPlane {
		return staticVault{}, errors.New("静态凭据库仅限控制机")
	}
	v := staticVault{Cluster: t.ClusterID, Secrets: map[string]staticSecret{}, Members: map[string]staticBinding{}}
	raw, err := ReadPrivateFileSafe(filepath.Join(dir, staticVaultFile), MaxMeshStateFileSize)
	if os.IsNotExist(err) {
		return v, nil
	}
	defer clear(raw)
	if err != nil || json.Unmarshal(raw, &v) != nil || v.Cluster != t.ClusterID || v.Members == nil || v.Secrets == nil {
		return staticVault{}, errors.New("静态凭据库损坏、权限异常或集群不符")
	}
	return v, nil
}

func updateVault(dir string, edit func(*staticVault) error) error {
	unlock, err := LockFile(filepath.Join(dir, "static-vault.lock"), 0600)
	if err != nil {
		return err
	}
	defer unlock()
	v, err := readVault(dir)
	if err != nil {
		return err
	}
	before := MarshalPrettyJSON(v)
	defer clear(before)
	if err = edit(&v); err != nil {
		return err
	}
	raw := MarshalPrettyJSON(v)
	defer clear(raw)
	if bytes.Equal(before, raw) {
		return nil
	}
	if len(raw) > MaxMeshStateFileSize {
		return errors.New("静态凭据库超过容量限制")
	}
	return WriteFileAtomic(filepath.Join(dir, staticVaultFile), raw, 0600)
}

func ImportStatic(dir, ref, proto, link string, credentials []byte) error {
	if !subNamePattern.MatchString(ref) || strings.Contains(ref, "..") || link == "" || len(credentials) == 0 {
		return errors.New("请提供有效 --ref 和私有上游文件")
	}
	return updateVault(dir, func(v *staticVault) error {
		value := staticSecret{Protocol: proto, URI: link, Identity: sha256.Sum256(credentials)}
		if old, ok := v.Secrets[ref]; ok && old != value {
			return errors.New("凭据引用已使用，请用新引用轮换")
		}
		v.Secrets[ref] = value
		return nil
	})
}

func StaticPublicKey(dir string) (string, error) {
	path := filepath.Join(dir, StaticKeyFile)
	unlock, err := LockFile(path+".lock", 0600)
	if err != nil {
		return "", err
	}
	defer unlock()
	raw, err := ReadPrivateFileSafe(path, 32)
	if os.IsNotExist(err) {
		key, e := ecdh.X25519().GenerateKey(rand.Reader)
		if e != nil {
			return "", e
		}
		raw = key.Bytes()
		err = WriteFileAtomic(path, raw, 0600)
	}
	defer clear(raw)
	if err != nil {
		return "", err
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func BindStaticKey(dir, id, name, key string) error {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(key)
	if err != nil || len(raw) != 32 || id == "" || !NodeNamePattern.MatchString(name) {
		return errors.New("入口身份或接收公钥无效")
	}
	return updateVault(dir, func(v *staticVault) error {
		if old, ok := v.Members[id]; ok {
			if old.Withdrawn || old.Name != name || !slices.Equal(old.Key, raw) {
				return errors.New("该入口已撤销或已绑定其他接收公钥")
			}
			return nil
		}
		for _, p := range v.Members {
			if slices.Equal(p.Key, raw) {
				return errors.New("入口接收公钥已被其他节点占用")
			}
		}
		v.Members[id] = staticBinding{Name: name, Key: raw}
		return nil
	})
}

func staticAEAD(private *ecdh.PrivateKey, peer, context []byte) (cipher.AEAD, error) {
	public, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return nil, err
	}
	shared, err := private.ECDH(public)
	if err != nil {
		return nil, err
	}
	defer clear(shared)
	key, err := hkdf.Key(sha256.New, shared, nil, "xrayctl/cluster-static/v1/"+string(context), 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func staticContext(ns NodeSpec) []byte {
	return MarshalPrettyJSON(struct {
		Cluster, Node string
		Targets       []StaticTarget
	}{ns.ClusterID, ns.NodeID, ns.StaticUpstreams})
}

func sealStatic(ns NodeSpec, peer []byte, links map[string]string) ([]byte, error) {
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	context := staticContext(ns)
	box, err := staticAEAD(ephemeral, peer, context)
	if err != nil {
		return nil, errors.New("静态上游接收公钥无效")
	}
	data := MarshalPrettyJSON(links)
	defer clear(data)
	if len(data) > 64<<10 {
		return nil, errors.New("单节点静态凭据超过 64 KiB")
	}
	return box.Seal(ephemeral.PublicKey().Bytes(), nil, data, context), nil
}

func (v *staticVault) assign(ns NodeSpec) error {
	p := v.Members[ns.NodeID]
	if len(ns.StaticUpstreams) == 0 {
		if len(p.Box) > 0 {
			p.Targets, p.Box = nil, nil
			v.Members[ns.NodeID] = p
		}
		return nil
	}
	if ns.ClusterID != v.Cluster || p.Name != ns.NodeName || p.Withdrawn || len(p.Key) != 32 || !CanConsumeUpstreams(ns.Role) {
		return fmt.Errorf("入口 %s 未绑定接收公钥或授权已撤销，请检查 mesh static key / bind", ns.NodeName)
	}
	if slices.Equal(p.Targets, ns.StaticUpstreams) && len(p.Box) > 0 {
		return nil
	}
	links := make(map[string]string)
	for _, t := range ns.StaticUpstreams {
		s, ok := v.Secrets[t.SecretRef]
		if !ok || s.Retired || s.Protocol != t.Protocol || s.URI == "" {
			return fmt.Errorf("上游 %s 凭据未导入、已失效或协议不符", t.Name)
		}
		links[t.Name] = s.URI
		if !slices.Contains(p.Seen, t.SecretRef) {
			p.Seen = append(p.Seen, t.SecretRef)
		}
	}
	box, err := sealStatic(ns, p.Key, links)
	if err != nil {
		return err
	}
	p.Box, p.Targets = box, ns.StaticUpstreams
	v.Members[ns.NodeID] = p
	return nil
}

// Only an administrative apply may expand a grant. Dry runs perform the same
// validation and sealing against an in-memory copy, never persisting the result.
func PrepareStatic(dir string, s ClusterSpec, st ClusterState, revoked []string, apply bool) error {
	if len(s.StaticUpstreams) == 0 {
		if _, err := os.Lstat(filepath.Join(dir, staticVaultFile)); os.IsNotExist(err) {
			return nil
		}
	}
	records := ManagedRecords(st, revoked)
	if err := ValidateStaticMembers(s, records); err != nil {
		return err
	}
	c, err := CompileState(s, st, revoked, st.SpecGen)
	if err != nil {
		return err
	}
	edit := func(v *staticVault) error {
		for _, d := range s.StaticUpstreams {
			entry, ok := v.Secrets[d.SecretRef]
			if !ok || entry.Retired || entry.URI == "" || entry.Protocol != d.Protocol {
				return fmt.Errorf("静态上游 %s 的凭据缺失、已停用或协议不符", d.Name)
			}
		}
		for _, ns := range c.NodeSpecs {
			if err := v.assign(ns); err != nil {
				return err
			}
		}
		for id, p := range v.Members {
			if _, ok := c.NodeSpecs[id]; ok || p.Withdrawn {
				continue
			}
			if !slices.ContainsFunc(records, func(rec ClusterNodeRecord) bool { return rec.NodeID == id }) {
				v.withdraw(id)
			} else if len(p.Targets) > 0 {
				p.Targets, p.Box = nil, nil
				v.Members[id] = p
			}
		}
		if len(MarshalPrettyJSON(v)) > MaxMeshStateFileSize {
			return errors.New("静态凭据库超过容量限制")
		}
		return nil
	}
	if apply {
		return updateVault(dir, edit)
	}
	v, err := readVault(dir)
	if err != nil {
		return err
	}
	return edit(&v)
}

func (v *staticVault) withdraw(id string) {
	p, ok := v.Members[id]
	if !ok || p.Withdrawn {
		return
	}
	p.LastGrantDigest = staticGrantDigest(p.Targets)
	p.WithdrawnAt = time.Now().UTC()
	p.Box, p.Key, p.Targets, p.Withdrawn = nil, nil, nil, true
	v.Members[id] = p
}

func WithdrawStatic(dir, id string) error {
	if _, err := os.Lstat(filepath.Join(dir, staticVaultFile)); os.IsNotExist(err) {
		return nil
	}
	return updateVault(dir, func(v *staticVault) error {
		v.withdraw(id)
		return nil
	})
}

func RetireStatic(dir, ref string, apply bool) error {
	edit := func(v *staticVault) error {
		old, ok := v.Secrets[ref]
		if !ok {
			return errors.New("未找到凭据版本")
		}
		for _, p := range v.Members {
			for _, t := range p.Targets {
				if t.SecretRef == ref || !old.Retired && old.Identity == v.Secrets[t.SecretRef].Identity {
					return errors.New("该版本或相同凭据仍在分发，请先更新入口授权")
				}
			}
		}
		v.Secrets[ref] = staticSecret{Retired: true, Protocol: old.Protocol}
		return nil
	}
	if apply {
		return updateVault(dir, edit)
	}
	v, err := readVault(dir)
	if err != nil {
		return err
	}
	return edit(&v)
}

type StaticCleanup struct {
	SharedWith  []string  `json:"shared_with,omitempty"`
	WithdrawnAt time.Time `json:"withdrawn_at,omitzero"`
	NodeID      string    `json:"node_id"`
	Name        string    `json:"name"`
	Reported    bool      `json:"cleanup_reported"`
	Pending     []string  `json:"provider_confirmation_pending"`
}

func StaticCleanupStatus(dir string) ([]StaticCleanup, error) {
	return staticStatus(dir, true)
}

func StaticHolders(dir string) ([]StaticCleanup, error) {
	return staticStatus(dir, false)
}

func staticStatus(dir string, withdrawnOnly bool) ([]StaticCleanup, error) {
	if _, err := os.Lstat(filepath.Join(dir, staticVaultFile)); os.IsNotExist(err) {
		return nil, nil
	}
	v, err := readVault(dir)
	if err != nil {
		return nil, err
	}
	var out []StaticCleanup
	for id, p := range v.Members {
		if withdrawnOnly && !p.Withdrawn || len(p.Seen) == 0 {
			continue
		}
		row := StaticCleanup{NodeID: id, Name: p.Name, Reported: p.Reported, WithdrawnAt: p.WithdrawnAt}
		affected := make(map[[sha256.Size]byte]bool)
		for _, ref := range p.Seen {
			if !v.Secrets[ref].Retired {
				row.Pending = append(row.Pending, ref)
				affected[v.Secrets[ref].Identity] = true
			}
		}
		for otherID, other := range v.Members {
			if otherID != id && slices.ContainsFunc(other.Targets, func(t StaticTarget) bool {
				return affected[v.Secrets[t.SecretRef].Identity]
			}) {
				row.SharedWith = append(row.SharedWith, other.Name)
			}
		}
		slices.Sort(row.SharedWith)
		out = append(out, row)
	}
	slices.SortFunc(out, func(a, b StaticCleanup) int {
		if a.Name == b.Name {
			return strings.Compare(a.NodeID, b.NodeID)
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// The issuer cannot treat the agent-writable cluster snapshot as proof of
// consent to revoke a certificate or proof that a worker reported cleanup.
type StaticLeaveProof struct {
	PublicKey ed25519.PublicKey `json:"public_key"`
	Digest    string            `json:"grant_digest"`
	Signature []byte            `json:"signature"`
}

func staticGrantDigest(targets []StaticTarget) string {
	if len(targets) == 0 {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(MarshalPrettyJSON(targets)))
}

func (p *StaticLeaveProof) payload(cluster, node, tx string, clean bool) []byte {
	return []byte(fmt.Sprintf("xrayctl/static-leave/v1|%s|%s|%s|%t|%s", cluster, node, tx, clean, p.Digest))
}

func signStaticLeave(id AgentIdentity, tx string, targets []StaticTarget, clean bool) (*StaticLeaveProof, error) {
	key, err := ParsePrivateKeyPEM(id.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}
	p := &StaticLeaveProof{PublicKey: key.Public().(ed25519.PublicKey), Digest: staticGrantDigest(targets)}
	p.Signature = ed25519.Sign(key, p.payload(id.ClusterID, id.NodeID, tx, clean))
	return p, nil
}

func (p *StaticLeaveProof) valid(cluster, node, tx string, clean bool) bool {
	return p != nil && len(p.PublicKey) == ed25519.PublicKeySize && meshUUIDPattern.MatchString(tx) &&
		NodeIDFromPublicKey(p.PublicKey) == node && ed25519.Verify(p.PublicKey, p.payload(cluster, node, tx, clean), p.Signature)
}

// Cover automatic pruning and the unprivileged controller's draining path.
// A lost receipt must not leave an indefinitely renewable client certificate.
func ReconcileStaticRetirement(dir string, st ClusterState, revoked []string) error {
	if _, err := os.Lstat(filepath.Join(dir, staticVaultFile)); os.IsNotExist(err) {
		return nil
	}
	trust, err := LoadRootTrust(dir)
	if err != nil || !trust.IsControlPlane || trust.ClusterID != st.ClusterID {
		return errors.New("集群身份不一致，无法核实退群记录")
	}
	now := time.Now().UTC()
	for id, rec := range st.Nodes {
		if id == trust.NodeID || rec.NodeID != id || rec.LeaseState != LeaseRemoved ||
			rec.StaticLeaving == "" || slices.Contains(revoked, id) {
			continue
		}
		if !rec.LeaveProof.valid(st.ClusterID, id, rec.StaticLeaving, rec.StaticReceipt == rec.StaticLeaving) {
			return errors.New("成员退群签名无效，拒绝写入吊销记录")
		}
		grace := rec.DesiredSpec.Maintenance.OfflineGrace.Duration
		if grace <= 0 {
			grace = DefaultMaintenanceConfig().OfflineGrace.Duration
		}
		if rec.StaticReceipt != rec.StaticLeaving && (rec.DrainingSince.IsZero() || now.Before(rec.DrainingSince.Add(grace))) {
			continue
		}
		if err := UpdateRevokedStore(filepath.Join(dir, "revoked.json"), func(store *RevokedStore) error {
			if !store.IsRevoked(id) {
				store.Revoke(id, rec.NodeName, "member_left", now)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return updateVault(dir, func(v *staticVault) error {
		for id, p := range v.Members {
			rec, ok := st.Nodes[id]
			_, deleted := st.DeletedNodeIDs[id]
			if deleted || slices.Contains(revoked, id) || ok && (rec.LeaseState == LeaseRemoved || rec.LeaseState == LeaseDraining) {
				v.withdraw(id)
				p = v.Members[id]
				if ok && rec.StaticReceipt != "" && rec.StaticReceipt == rec.StaticLeaving &&
					rec.LeaveProof.valid(st.ClusterID, id, rec.StaticLeaving, true) && rec.LeaveProof.Digest == p.LastGrantDigest {
					p.Reported = true
					v.Members[id] = p
				}
			} else if ok && !CanConsumeUpstreams(rec.Role) && len(p.Targets) > 0 {
				p.Targets, p.Box = nil, nil
				v.Members[id] = p
			}
		}
		return nil
	})
}

// A lease covers the exact signed target and ciphertext, with a separate
// signing context. Refreshing its deadline does not change the target hash.
type StaticLease struct {
	Until     int64  `json:"until"`
	Box       []byte `json:"box,omitempty"`
	Digest    string `json:"digest"`
	Signature []byte `json:"signature"`
}

func (l StaticLease) payload(ns NodeSpec) []byte {
	return []byte(fmt.Sprintf("xrayctl/static-lease/v1|%s|%s|%d|%s|%d|%s",
		ns.ClusterID, ns.NodeID, ns.DesiredGen, ns.DesiredHash, l.Until, l.Digest))
}

func IssueStaticLease(dir string, ns NodeSpec) (StaticLease, error) {
	var l StaticLease
	if err := CheckSpecPending(dir); err != nil {
		return l, err
	}
	trust, err := LoadRootTrust(dir)
	if err != nil || !trust.IsControlPlane || trust.ClusterID != ns.ClusterID ||
		VerifyNodeSpecSignature(ns, trust.CACertPEM, time.Now()) != nil {
		return l, errors.New("拒绝为无效目标续期")
	}
	revoked, err := RevokedIDs(dir)
	if err != nil || slices.Contains(revoked, ns.NodeID) {
		return l, errors.New("静态上游授权已吊销或吊销状态未知")
	}
	v, err := readVault(dir)
	if err != nil {
		return l, err
	}
	p := v.Members[ns.NodeID]
	if p.Withdrawn || p.Name != ns.NodeName || len(p.Box) == 0 ||
		!slices.Equal(p.Targets, ns.StaticUpstreams) || !CanConsumeUpstreams(ns.Role) {
		return l, errors.New("入口授权不匹配，拒绝续期")
	}
	if role, pinned := trust.MemberRoles[ns.NodeID]; pinned && role != ns.Role {
		return l, errors.New("节点角色已变更")
	}
	// The issuer has no access to agent-owned files. Static selectors only
	// depend on the signed identity, so the root declaration and vault suffice.
	spec, err := LoadClusterSpecFile(filepath.Join(dir, "cluster.yaml"))
	if err != nil {
		return l, errors.New("当前集群声明不可用，拒绝续期")
	}
	member := ClusterNodeRecord{
		NodeID: ns.NodeID, NodeName: ns.NodeName, Role: ns.Role, LeaseState: LeaseReady, DesiredSpec: ns,
	}
	declared, err := CompileWithRevoked(spec, ns.ClusterID, []ClusterNodeRecord{member}, nil, ns.DesiredGen, revoked)
	if err != nil || !slices.Equal(declared.NodeSpecs[ns.NodeID].StaticUpstreams, p.Targets) ||
		ns.Maintenance.OfflineGrace != spec.Nodes.Maintenance.OfflineGrace {
		return l, errors.New("目标已失效")
	}
	keys, err := LoadControlKeys(dir)
	if err != nil {
		return l, err
	}
	key, err := ParsePrivateKeyPEM(keys.SpecKey)
	if err != nil {
		return l, err
	}
	l.Until = time.Now().Add(ns.Maintenance.OfflineGrace.Duration).Unix()
	l.Box = p.Box
	l.Digest = fmt.Sprintf("%x", sha256.Sum256(l.Box))
	l.Signature = ed25519.Sign(key, l.payload(ns))
	return l, CheckSpecPending(dir)
}

// Caller verifies ns against root trust before calling this method.
func (l StaticLease) Verify(ns NodeSpec, now time.Time) error {
	cert, err := ParseCertPEM(ns.SigningCertPEM)
	if err != nil {
		return err
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || len(l.Box) < 32 || l.Digest != fmt.Sprintf("%x", sha256.Sum256(l.Box)) ||
		!ed25519.Verify(pub, l.payload(ns), l.Signature) {
		return errors.New("静态上游授权签名或密文无效")
	}
	if l.Until <= now.Unix() {
		return errors.New("静态上游使用授权已过期")
	}
	return nil
}

func StaticLeasePath(dir string) string {
	return filepath.Join(dir, "agent", "static-lease.json")
}

func LoadStaticLease(dir string) (StaticLease, error) {
	var l StaticLease
	data, err := ReadFileSafe(StaticLeasePath(dir), MaxMeshStateFileSize)
	if err != nil {
		return l, err
	}
	err = json.Unmarshal(data, &l)
	return l, err
}

func OpenStatic(dir string, ns NodeSpec, self bool, now time.Time) (map[string]string, error) {
	var l StaticLease
	var err error
	if self {
		l, err = IssueStaticLease(dir, ns)
	} else {
		l, err = LoadStaticLease(dir)
	}
	if err != nil {
		return nil, err
	}
	if err = l.Verify(ns, now); err != nil {
		return nil, err
	}
	raw, err := ReadPrivateFileSafe(filepath.Join(dir, StaticKeyFile), 32)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	private, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, err
	}
	context := staticContext(ns)
	box, err := staticAEAD(private, l.Box[:32], context)
	if err != nil {
		return nil, err
	}
	plain, err := box.Open(nil, nil, l.Box[32:], context)
	if err != nil {
		return nil, errors.New("无法解密节点专属上游")
	}
	defer clear(plain)
	var links map[string]string
	if json.Unmarshal(plain, &links) != nil || len(links) != len(ns.StaticUpstreams) {
		return nil, errors.New("入口静态上游凭据不完整")
	}
	return links, nil
}
