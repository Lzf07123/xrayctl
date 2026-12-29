package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

// loadVerifiedMeshTrustAndSpec implements strict fail-closed trust verification
// for the privileged root reconciler and rollback paths (SEC-03).
// Any missing/corrupt/bad-permission root_trust.json, uninitialized spec.json,
// missing/invalid Ed25519 signature, or ClusterID/NodeID mismatch aborts with
// zero side effects.
func loadVerifiedMeshTrustAndSpec(meshDir string, now time.Time) (mesh.RootTrust, mesh.AgentIdentity, mesh.NodeSpec, error) {
	trustPath := filepath.Join(meshDir, "root_trust.json")
	idPath := filepath.Join(meshDir, "agent", "identity.json")
	_, trustStatErr := os.Lstat(trustPath)
	_, idStatErr := os.Lstat(idPath)
	if os.IsNotExist(trustStatErr) && os.IsNotExist(idStatErr) {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, fmt.Errorf("本机尚未加入集群（未找到 %s 与 %s），禁止执行集群协调", trustPath, idPath)
	}
	trust, err := mesh.LoadRootTrust(meshDir)
	if err != nil {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, fmt.Errorf("集群根信任校验失败，已终止协调以保护本机配置：%w", err)
	}
	id, err := mesh.LoadAgentIdentity(meshDir)
	if err != nil {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, fmt.Errorf("读取节点集群身份失败，已终止协调：%s", mesh.SanitizeMessage(err.Error()))
	}
	// Pin all security-sensitive identity attributes strictly from root-only root_trust.json,
	// never trusting _xrayctl-mesh-writable agent/identity.json for IsControlPlane or CA.
	id.ClusterID = trust.ClusterID
	id.NodeID = trust.NodeID
	if trust.NodeName != "" {
		id.NodeName = trust.NodeName
	}
	id.IsControlPlane = trust.IsControlPlane
	id.CACertPEM = trust.CACertPEM

	spec, err := mesh.LoadAgentSpecStrict(meshDir)
	if err != nil {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, fmt.Errorf("拒绝应用未初始化或损坏的 NodeSpec（保留现有有效部署）：%w", err)
	}
	if spec.ClusterID != trust.ClusterID {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, errors.New("NodeSpec 集群 ID 与根信任锚不匹配，拒绝应用")
	}
	if spec.NodeID != trust.NodeID || (trust.NodeName != "" && spec.NodeName != trust.NodeName) {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, errors.New("NodeSpec 节点 ID 与根信任锚不匹配，拒绝应用")
	}
	if spec.Role != "" && !mesh.ValidNodeRole(spec.Role) {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, fmt.Errorf("NodeSpec 包含无效角色 %q，拒绝应用", mesh.StripControlChars(spec.Role))
	}
	if strings.TrimSpace(spec.DesiredHash) == "" || spec.DesiredHash != spec.ComputeHash() {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, errors.New("NodeSpec 摘要校验失败，拒绝应用")
	}
	if err := mesh.VerifyNodeSpecSignature(spec, trust.CACertPEM, now); err != nil {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, fmt.Errorf("拒绝应用未通过控制面签名的 NodeSpec：%w", err)
	}
	if err := spec.CheckGeneration(trust.AcceptedGen, trust.AcceptedHash); err != nil {
		return mesh.RootTrust{}, mesh.AgentIdentity{}, mesh.NodeSpec{}, err
	}
	return trust, id, spec, nil
}

// enforceCurrentMeshAuthOnRollback re-applies the node's current verified cluster
// role and security authorization when rolling back to a historical revision so
// revoked exit credentials, downgraded roles, or revoked peers can never be resurrected.
func enforceCurrentMeshAuthOnRollback(statePath string, current node, target *node) error {
	if _, err := os.Lstat(leaveTxPath(statePath)); err == nil {
		return errors.New("退群事务尚未完成，拒绝回滚历史修订")
	} else if !os.IsNotExist(err) {
		return err
	}
	meshDir := meshDirForState(statePath)
	_, trustStatErr := os.Lstat(filepath.Join(meshDir, "root_trust.json"))
	_, idStatErr := os.Lstat(filepath.Join(meshDir, "agent", "identity.json"))
	if os.IsNotExist(trustStatErr) && os.IsNotExist(idStatErr) {
		if current.Mesh != nil || target.Mesh != nil || slices.ContainsFunc(current.Upstreams, upstream.isManaged) || slices.ContainsFunc(target.Upstreams, upstream.isManaged) {
			return errors.New("缺少当前集群授权，拒绝回滚涉及集群配置的修订")
		}
		return nil // Standalone node.
	}
	trust, _, spec, err := loadVerifiedMeshTrustAndSpec(meshDir, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("历史修订回滚前集群授权校验失败，%w", err)
	}
	if target.Mesh == nil {
		return errors.New("本机已加入集群，拒绝回滚至未包含集群身份的历史单机修订（如需恢复单机请使用 mesh leave --apply）")
	}
	if current.Mesh == nil || current.Mesh.ClusterID != trust.ClusterID || current.Mesh.NodeID != trust.NodeID ||
		target.Mesh.ClusterID != trust.ClusterID || target.Mesh.NodeID != trust.NodeID {
		return errors.New("修订与当前集群或节点身份不一致，拒绝回滚")
	}
	policy, err := mesh.LoadLocalPolicy(filepath.Join(meshDir, "local_policy.json"))
	if err != nil {
		return err
	}
	// A historical revision cannot grant credentials absent from the live deployment.
	target.Mesh.ControlUUID, target.Mesh.ControlPort = "", 0
	if trust.IsControlPlane {
		target.Mesh.ControlUUID, target.Mesh.ControlPort = current.Mesh.ControlUUID, current.Mesh.ControlPort
	}
	if spec.NodeName != "" {
		target.Mesh.NodeName = spec.NodeName
	}
	role := spec.Role
	target.Mesh.Role = role
	target.Mesh.StaticDirectGuard = spec.StaticDirectGuard
	target.Mesh.NoProxy = spec.NoProxy || role == mesh.RoleNone

	// Enforce current exit authorization & never resurrect revoked/rotated historical exit credentials.
	allowExit := !target.Mesh.NoProxy && spec.ExposeExit && (role == "" || mesh.CanProvideExit(role))
	allowHy2Exit := allowExit && spec.ExposeHy2Exit && target.Hy2 != nil
	target.Mesh.ExitUUID, target.Mesh.ExitHy2Auth = "", ""
	if allowExit {
		target.Mesh.ExitUUID = current.Mesh.ExitUUID
		if allowHy2Exit {
			target.Mesh.ExitHy2Auth = current.Mesh.ExitHy2Auth
		}
	}

	// Strip managed upstreams if current role cannot consume them or if peer is revoked.
	revokedSet := make(map[string]bool, len(spec.RevokedPeerIDs))
	for _, rid := range spec.RevokedPeerIDs {
		revokedSet[rid] = true
	}
	canConsume := !target.Mesh.NoProxy && (role == "" || mesh.CanConsumeUpstreams(role))
	kept := make([]upstream, 0, len(target.Upstreams))
	for _, up := range target.Upstreams {
		if up.isClusterStatic() {
			want, ok := spec.StaticTarget(up.Name)
			if !canConsume || !ok || want != up.staticTarget() || !slices.Contains(current.Upstreams, up) {
				return errors.New("历史修订包含已失效的集群静态上游，拒绝回滚")
			}
		}
		if up.isManaged() {
			if !canConsume || revokedSet[up.PeerID] {
				continue
			}
		}
		kept = append(kept, up)
	}
	target.Upstreams = kept

	// Enforce direct egress restriction.
	if target.Mesh.NoProxy {
		target.AllowDirect = false
		target.Mesh.DenyDirect = false
	} else if !spec.AllowDirect || (policy.AllowDirect != nil && !*policy.AllowDirect) {
		target.AllowDirect = false
		target.Mesh.DenyDirect = len(target.Upstreams) == 0
	} else {
		target.Mesh.DenyDirect = false
	}
	return nil
}
