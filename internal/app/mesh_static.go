package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

func (rt meshRuntime) cmdStatic(action string, o meshCLIOptions) error {
	dir := rt.meshDir()
	trust, err := mesh.LoadRootTrust(dir)
	if err != nil {
		return err
	}
	if action != "static key" && !trust.IsControlPlane {
		return errors.New("仅可在控制机管理静态凭据")
	}
	unlock, err := rt.lockControlMutation()
	if err != nil {
		return err
	}
	defer unlock()
	if err := checkLeavePending(rt.statePath); err != nil {
		return err
	}
	result := object{}
	var msg string
	switch action {
	case "static key":
		pub, err := mesh.StaticPublicKey(dir)
		if err != nil {
			return err
		}
		result["node"], result["public_key"] = trust.NodeName, pub
		msg = trust.NodeName + " " + pub
	case "static bind":
		st, revoked, err := readAuthorizedSpecState(dir, trust)
		if err != nil {
			return err
		}
		var id, name string
		for _, rec := range mesh.ManagedRecords(st, revoked) {
			if strings.EqualFold(o.node, rec.NodeName) && mesh.CanConsumeUpstreams(rec.Role) {
				id, name = rec.NodeID, rec.NodeName
			}
		}
		if id == "" {
			return errors.New("请指定有效的入口节点")
		}
		if err := mesh.BindStaticKey(dir, id, name, o.name); err != nil {
			return err
		}
		result["node"] = name
		msg = "已绑定接收公钥 " + name
	case "static import":
		if o.file == "" || o.id == "" {
			return errors.New("请指定 --ref 与 --file")
		}
		link, err := readUpstream(o.file)
		if err != nil {
			return err
		}
		up, err := parseUpstream(link)
		if err != nil {
			return err
		}
		if mesh.ValidateHostForMesh(up.Host, false) != nil {
			return errors.New("集群静态上游仅支持公网地址")
		}
		pub, err := mesh.StaticPublicKey(dir)
		if err != nil {
			return err
		}
		if err = mesh.BindStaticKey(dir, trust.NodeID, trust.NodeName, pub); err != nil {
			return err
		}
		// Compare normalized credentials across aliases. Do not expose the
		// fingerprint in previews, node specifications or cleanup reports.
		credentials := asJSON([]string{up.User, up.Pass, up.UUID, up.Auth})
		if up.User == "" && up.UUID == "" && up.Auth == "" {
			credentials = asJSON([]any{up.Host, up.Port, up.staticProtocol()})
		}
		defer clear(credentials)
		if err = mesh.ImportStatic(dir, o.id, up.staticProtocol(), link, credentials); err != nil {
			return err
		}
		result["ref"], result["protocol"] = o.id, up.staticProtocol()
		msg = "已导入静态上游 " + o.id + " (" + up.staticProtocol() + ")"
	case "static retire":
		spec, err := currentDeclaration(dir)
		if err != nil {
			return err
		}
		for _, d := range spec.StaticUpstreams {
			if d.SecretRef == o.id {
				return errors.New("当前 YAML 仍引用该版本，请先移除引用或完成轮换")
			}
		}
		var affected []string
		holders, err := mesh.StaticHolders(dir)
		if err != nil {
			return err
		}
		for _, h := range holders {
			if slices.Contains(h.Pending, o.id) {
				affected = append(affected, h.Name)
			}
		}
		if err := mesh.RetireStatic(dir, o.id, o.apply); err != nil {
			return err
		}
		result["affected_nodes"] = affected
		result["ref"], result["applied"] = o.id, o.apply
		msg = "仅预览 · 确认供应商已停用并断开旧会话后，加 --apply 删除旧凭据副本"
		if o.apply {
			msg = "已登记供应商停用确认并移除旧凭据副本"
		}
		if len(affected) > 0 {
			msg += " · 涉及入口 " + strings.Join(affected, ", ")
		}
	}
	if o.jsonOutput {
		_, err = rt.stdout.Write(asJSON(result))
	} else {
		_, err = fmt.Fprintln(rt.stdout, msg)
	}
	return err
}

func (d deployment) prepareStaticRoute(n node, t mesh.StaticTarget, link string) (upstream, error) {
	up, err := parseUpstream(link)
	if err != nil || up.staticProtocol() != t.Protocol || t.Grant == 0 || !t.Hy2 && !t.VLESS {
		return upstream{}, errors.New("凭据或协议无效")
	}
	up.Name, up.Source = t.Name, mesh.ClusterStatic
	up.StaticGrant, up.StaticRef, up.StaticVLESS, up.StaticHy2 = t.Grant, t.SecretRef, t.VLESS, t.Hy2
	for _, old := range n.Upstreams {
		if old.Name != up.Name {
			continue
		}
		if !old.isClusterStatic() {
			return upstream{}, errors.New("与既有上游重名")
		}
		if old.staticTarget() == t {
			return old, nil
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ip, err := resolveValidatedMeshHost(ctx, up.Host)
	if err != nil {
		return upstream{}, errors.New("地址不符合公网策略")
	}
	up.ResolvedIP = ip.String()
	if isSelfAddr(up.ResolvedIP) || up.ResolvedIP == n.Host {
		return upstream{}, errors.New("不能指向本机")
	}
	check := n
	check.Upstreams = []upstream{up}
	if err := check.checkRoutes(); err != nil {
		return upstream{}, err
	}
	if reason, err := d.preflightCandidateUpstream(ctx, n.SNI, up); err != nil {
		return upstream{}, errors.New(reason)
	}
	return up, nil
}

func hasClusterStatic(n node) bool {
	return slices.ContainsFunc(n.Upstreams, upstream.isClusterStatic)
}

func markStaticPurge(path string) error {
	return mesh.WriteFileAtomic(filepath.Join(meshDirForState(path), "static-purge.pending"), []byte("pending\n"), 0600)
}

func resumeStaticPurge(path string) error {
	marker := filepath.Join(meshDirForState(path), "static-purge.pending")
	if _, err := os.Lstat(marker); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	if err := purgeStaticHistory(path, nil); err != nil {
		return err
	}
	if err := finishStaticSafety(meshDirForState(path)); err != nil {
		return err
	}
	return removeFile(marker)
}

func checkLeavePending(path string) error {
	if _, err := os.Lstat(leaveTxPath(path)); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	if tx, ok, err := loadLeaveTx(path); err != nil {
		return err
	} else if ok && tx.Purging {
		return errors.New("卸载尚未完成，请继续 uninstall --purge --apply")
	}
	return errors.New("退群尚未完成，请继续 mesh leave --apply")
}

func removeLeaveBackup(path, backup string) error {
	stamp, ok := strings.CutPrefix(filepath.Base(backup), "mesh-leave-backup-")
	_, err := time.Parse("20060102T150405Z", stamp)
	if !ok || err != nil || backup != filepath.Join(filepath.Dir(path), filepath.Base(backup)) {
		return errors.New("退群备份路径异常，已拒绝删除")
	}
	info, err := os.Lstat(backup)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || os.Geteuid() == 0 && !rootOwned(info) {
		return errors.New("退群备份目录权限异常，已拒绝删除")
	}
	if err := os.RemoveAll(backup); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// Called while holding spec.lock. Leave the controller online for a heartbeat
// so reachable members can fetch the withdrawal before the tunnel is removed.
func (rt meshRuntime) withdrawStaticBeforeLeave(t mesh.RootTrust, id mesh.AgentIdentity, tx leaveTransaction) error {
	dir := rt.meshDir()
	spec, err := currentDeclaration(dir)
	if err != nil {
		return err
	}
	if len(spec.StaticUpstreams) == 0 {
		return nil
	}
	disabled := false
	for i, sub := range spec.Subscriptions {
		if slices.ContainsFunc(sub.Routes, func(r mesh.RouteRule) bool { return r.Kind == "static" }) {
			spec.Subscriptions[i].Enabled = &disabled
		}
	}
	data, err := rollbackYAML(spec)
	if err != nil {
		return err
	}
	unlock, err := mesh.LockFile(stateFile(dir)+".lock", 0600)
	if err != nil {
		return err
	}
	p, err := planSpec(dir, t, spec)
	if err == nil {
		_, err = p.commit(dir, id, data, 0)
	}
	unlock()
	if err != nil {
		return err
	}
	if rt.systemd.ctl != nil {
		for _, h := range tx.StaticHolders {
			if h.NodeID != id.NodeID && p.state.Nodes[h.NodeID].LeaseState == mesh.LeaseReady {
				time.Sleep(spec.Nodes.Maintenance.HeartbeatInterval.Duration + time.Second)
				break
			}
		}
	}
	return nil
}

func validateStaticDeployment(path string, n node) error {
	if !hasClusterStatic(n) {
		return nil
	}
	if err := checkLeavePending(path); err != nil {
		return err
	}
	dir, now := meshDirForState(path), time.Now()
	trust, _, spec, err := loadVerifiedMeshTrustAndSpec(dir, now)
	if err != nil {
		return err
	}
	if n.Mesh == nil || n.Mesh.NodeID != spec.NodeID || n.Mesh.ClusterID != spec.ClusterID {
		return errors.New("静态上游归属与本机不符")
	}
	for _, up := range n.Upstreams {
		if want, ok := spec.StaticTarget(up.Name); up.isClusterStatic() && (!ok || want != up.staticTarget()) {
			return errors.New("静态上游授权已变更，请先同步")
		}
	}
	_, err = mesh.OpenStatic(dir, spec, trust.IsControlPlane, now)
	return err
}

// systemd can start the service during either half of a deployment transaction.
// Check the actual configuration about to be loaded, not just the saved pointer.
func checkStaticStart(path string) error {
	dir := filepath.Dir(path)
	server, err := privateManagedFile(filepath.Join(dir, "server.json"))
	if err != nil {
		return err
	}
	active, err := load(path)
	if err != nil {
		return err
	}
	candidates := []selection{active}
	if tx, err := readTransaction(path); err == nil {
		candidates = append(candidates, tx.Next, tx.Old)
	} else if !os.IsNotExist(err) {
		return err
	}
	for _, s := range candidates {
		if !s.Static || s.Revision == "" {
			continue
		}
		if data, err := revisionConfig(dir, s); err == nil && data == server {
			n, err := readNode(dir, s.Revision)
			if err != nil {
				return err
			}
			if hasClusterStatic(n) {
				return validateStaticDeployment(path, n)
			}
		}
	}
	return errors.New("静态上游启动检查无法匹配签发修订")
}

// Keep historical revisions only while every centrally issued identity and
// credential version in them still belongs to the active installation.
func staleStatic(old, current node) bool {
	for _, u := range old.Upstreams {
		if !u.isClusterStatic() {
			continue
		}
		if old.Mesh == nil || current.Mesh == nil || old.Mesh.ClusterID != current.Mesh.ClusterID || old.Mesh.NodeID != current.Mesh.NodeID {
			return true
		}
		if !slices.ContainsFunc(current.Upstreams, func(x upstream) bool {
			return x.isClusterStatic() && x.staticTarget() == u.staticTarget()
		}) {
			return true
		}
	}
	return false
}

// Clear rollback pointers before pruning. Reuse the validated, resumable
// revision deletion code and leave unrelated history intact.
func purgeStaticHistory(path string, leaving *leaveTransaction) error {
	unlock, err := begin(path, false)
	if err != nil {
		return err
	}
	defer unlock()
	sel, err := load(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	active, err := readNode(dir, sel.Revision)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(filepath.Join(dir, "revisions"))
	if err != nil {
		return err
	}
	for _, e := range entries {
		id, staged := strings.CutPrefix(e.Name(), prunePrefix)
		if !revisionID.MatchString(id) || id == sel.Revision {
			continue
		}
		var prev node
		if staged {
			if err := verifyRevision(dir, id, true); err != nil {
				return err
			}
			prev, err = readNodeFile(filepath.Join(dir, "revisions", e.Name()), id)
			if os.IsNotExist(err) {
				if err := pruneRevision(dir, id, true); err != nil {
					return err
				}
				continue
			}
		} else {
			prev, err = readNode(dir, id)
		}
		if err != nil {
			return err
		}
		sameMember := leaving != nil && prev.Mesh != nil && prev.Mesh.ClusterID == leaving.ClusterID && prev.Mesh.NodeID == leaving.NodeID
		if !staleStatic(prev, active) && !(sameMember && (leaving.LeaveID != "" || len(leaving.StaticHolders) != 0 || len(leaving.StaticTargets) != 0)) {
			continue
		}
		if err := verifyRevision(dir, id, staged); err != nil {
			return err
		}
		if sel.Previous == id {
			sel.Previous = ""
			if err := save(path, asJSON(sel)); err != nil {
				return err
			}
		}
		if err := pruneRevision(dir, id, staged); err != nil {
			return err
		}
	}
	return nil
}
