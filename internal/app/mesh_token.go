package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

func (rt meshRuntime) requireControlPlane() (mesh.AgentIdentity, mesh.ClusterCA, error) {
	meshDir := rt.meshDir()
	// SEC-03: Fail closed on missing/corrupt/untrusted root_trust.json — never
	// fall back to _xrayctl-mesh-writable agent/identity.json for control-plane authorization.
	trust, err := mesh.LoadRootTrust(meshDir)
	if err != nil {
		if errors.Is(err, mesh.ErrRootTrustMissing) {
			return mesh.AgentIdentity{}, mesh.ClusterCA{}, fmt.Errorf("该命令仅可在集群控制机上执行（%w）", err)
		}
		return mesh.AgentIdentity{}, mesh.ClusterCA{}, fmt.Errorf("控制机根信任校验失败，拒绝执行管理命令：%w", err)
	}
	if !trust.IsControlPlane {
		return mesh.AgentIdentity{}, mesh.ClusterCA{}, errors.New("该命令仅可在集群控制机上执行（请先运行 mesh init）")
	}
	id, err := mesh.LoadAgentIdentity(meshDir)
	if err != nil {
		return mesh.AgentIdentity{}, mesh.ClusterCA{}, errors.New("该命令仅可在集群控制机上执行（请先运行 mesh init）")
	}
	id.IsControlPlane = trust.IsControlPlane
	id.ClusterID = trust.ClusterID
	id.NodeID = trust.NodeID
	if trust.NodeName != "" {
		id.NodeName = trust.NodeName
	}
	id.CACertPEM = trust.CACertPEM
	raw, err := mesh.ReadPrivateFileSafe(filepath.Join(meshDir, "ca.key.json"), mesh.MaxMeshStateFileSize)
	if err != nil {
		return mesh.AgentIdentity{}, mesh.ClusterCA{}, fmt.Errorf("无法读取 Cluster CA，%w", err)
	}
	var ca mesh.ClusterCA
	if err := json.Unmarshal(raw, &ca); err != nil {
		return mesh.AgentIdentity{}, mesh.ClusterCA{}, err
	}
	return id, ca, nil
}

func (rt meshRuntime) cmdTokenCreate(opts meshCLIOptions) error {
	id, ca, err := rt.requireControlPlane()
	if err != nil {
		return err
	}
	if len(id.ControlPlanes) == 0 {
		return errors.New("控制机缺少隧道入口信息")
	}
	ttl, err := time.ParseDuration(opts.ttl)
	if err != nil {
		return fmt.Errorf("无效的 --ttl %q，%w", opts.ttl, err)
	}
	var roles []string
	for _, r := range strings.Split(opts.role, ",") {
		r = strings.TrimSpace(r)
		if r != "" {
			roles = append(roles, r)
		}
	}
	host, err := rt.resolveControlPlaneHost("", id.ControlPlanes[0].Host)
	if err != nil {
		return err
	}
	// Only a fresh detection may replace the signed host. Never promote an
	// endpoint supplied by the writable agent identity to a signed target.
	if host == id.ControlPlanes[0].Host {
		host = ""
	}
	if err := prepareTokenEndpoint(rt.meshDir(), &id, host); err != nil {
		return fmt.Errorf("更新入群控制面入口失败，%w", err)
	}
	cp := id.ControlPlanes[0]
	// Self-heal mesh directory permissions & ensure control-plane listener and
	// root issuer socket are alive before issuing join tokens.
	if err := fixMeshOwnership(rt.meshDir()); err != nil {
		return fmt.Errorf("校验集群目录权限失败：%w", err)
	}
	if rt.systemd.ctl != nil && cp.ControlPort > 0 {
		_, sockErr := os.Stat(rt.issuerSocket)
		if err := verifyControlPlaneListening(cp.ControlPort, 600*time.Millisecond); err != nil || sockErr != nil {
			if iErr := rt.systemd.installUnits(true); iErr != nil {
				return fmt.Errorf("恢复控制面服务单元失败：%w", iErr)
			}
			if err := verifyControlPlaneListening(cp.ControlPort, 5*time.Second); err != nil {
				return err
			}
		}
	}

	roleHint := mesh.RoleAuto
	var rec mesh.TokenRecord
	var joinURI string
	tokensPath := filepath.Join(rt.meshDir(), "tokens.json")
	if err := mesh.UpdateTokenStore(tokensPath, func(store *mesh.TokenStore) error {
		plainTok, created, err := store.CreateToken(roles, opts.name, ttl, opts.uses, time.Now().UTC())
		if err != nil {
			return err
		}
		rec = created
		if len(rec.AllowedRoles) == 1 {
			roleHint = rec.AllowedRoles[0]
		}
		joinURI, err = mesh.EncodeJoinToken(mesh.JoinPayload{
			Version:     1,
			Endpoint:    net.JoinHostPort(cp.Host, strconv.Itoa(cp.Port)),
			SNI:         cp.SNI,
			PublicKey:   cp.PublicKey,
			ShortID:     cp.ShortID,
			ControlUUID: cp.ControlUUID,
			CACertHash:  ca.CACertHash,
			Token:       plainTok,
			Role:        roleHint,
			NodeName:    rec.NodeName,
		})
		return err
	}); err != nil {
		return err
	}
	joinCmd := mesh.FormatJoinCommand(joinURI, roleHint, rec.NodeName)
	const secretWarn = "警告：输出包含明文入群口令，切勿记录到 CI、自动化日志或公共终端；自动化场景请使用 --output 写入 0600 私有文件"

	if opts.out != "" {
		if err := writeAtomic(opts.out, []byte(joinURI+"\n"), 0600, false); err != nil {
			return err
		}
	}
	if opts.jsonOutput {
		payload := object{
			"id":            rec.ID,
			"allowed_roles": rec.AllowedRoles,
			"node_name":     rec.NodeName,
			"expires_at":    rec.ExpiresAt.Format(time.RFC3339),
			"max_uses":      rec.MaxUses,
			"out_file":      opts.out,
		}
		// SEC-06: When writing the token to a private 0600 file via --output,
		// NEVER echo the raw secret or token-bearing command to stdout unless
		// --show-secret is explicitly requested.
		if opts.out != "" && !opts.showSecret {
			payload["secret_redacted"] = true
		} else {
			payload["join_token"] = joinURI
			payload["join_command"] = joinCmd
			payload["secret_redacted"] = false
			payload["warning"] = secretWarn
		}
		_, err = rt.stdout.Write(asJSON(payload))
		return err
	}
	if opts.out != "" && !opts.showSecret {
		if opts.printJoinCommand {
			var cmdArgs []string
			cmdArgs = append(cmdArgs, "xrayctl", "mesh", "join", "--file", shellQuote(opts.out))
			if roleHint != "" && roleHint != mesh.RoleAuto {
				cmdArgs = append(cmdArgs, "--role", shellQuote(roleHint))
			}
			if rec.NodeName != "" {
				cmdArgs = append(cmdArgs, "--name", shellQuote(rec.NodeName))
			}
			_, err = fmt.Fprintf(rt.stdout, "# 令牌已保存至 %s (0600) · ID: %s · 角色边界: %s · 有效期至: %s · 次数: %d\n%s\n",
				mesh.StripControlChars(opts.out), rec.ID, strings.Join(rec.AllowedRoles, ","), rec.ExpiresAt.Format(time.RFC3339), rec.MaxUses, strings.Join(cmdArgs, " "))
			return err
		}
		_, err = fmt.Fprintf(rt.stdout, "加入口令已保存至 %s (0600) · ID %s · 有效期至 %s · 次数 %d\n", mesh.StripControlChars(opts.out), rec.ID, rec.ExpiresAt.Format(time.RFC3339), rec.MaxUses)
		return err
	}
	if opts.printJoinCommand {
		_, err = fmt.Fprintf(rt.stdout, "# %s\n# 令牌 ID: %s · 角色边界: %s · 有效期至: %s · 次数: %d\n%s",
			secretWarn, rec.ID, strings.Join(rec.AllowedRoles, ","), rec.ExpiresAt.Format(time.RFC3339), rec.MaxUses, joinCmd)
		return err
	}
	_, err = fmt.Fprintf(rt.stdout, "%s\n令牌 ID: %s · 角色: %s · 有效期至: %s · 次数: %d\n%s\n提示: 加 --print-join-command 可输出可直接复制粘贴的加入命令，或用 --output 保存至 0600 文件。\n",
		secretWarn, rec.ID, strings.Join(rec.AllowedRoles, ","), rec.ExpiresAt.Format(time.RFC3339), rec.MaxUses, joinURI)
	return err
}

func shellQuote(s string) string {
	safe := s != "" && s[0] != '-'
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == '/') {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (rt meshRuntime) cmdTokenList(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	store, err := mesh.LoadTokenStore(filepath.Join(rt.meshDir(), "tokens.json"))
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	views := make([]mesh.TokenPublicView, 0, len(store.Tokens))
	for _, rec := range store.Tokens {
		views = append(views, rec.PublicView(now))
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(views))
		return err
	}
	if len(views) == 0 {
		_, err = fmt.Fprintln(rt.stdout, "没有加入口令记录")
		return err
	}
	for _, v := range views {
		_, err = fmt.Fprintf(rt.stdout, "%s · 状态 %s · 角色 %s · 已用 %d/%d · 到期 %s\n",
			v.ID, v.Status, strings.Join(v.AllowedRoles, ","), v.UsedCount, v.MaxUses, v.ExpiresAt.Format(time.RFC3339))
		if err != nil {
			return err
		}
	}
	return nil
}

func (rt meshRuntime) cmdTokenRevoke(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	if opts.id == "" {
		return errors.New("请用 --id 指定要作废的令牌 ID")
	}
	tokensPath := filepath.Join(rt.meshDir(), "tokens.json")
	if err := mesh.UpdateTokenStore(tokensPath, func(store *mesh.TokenStore) error {
		return store.RevokeToken(opts.id)
	}); err != nil {
		return err
	}
	if opts.jsonOutput {
		_, err := rt.stdout.Write(asJSON(object{"revoked": true, "id": opts.id}))
		return err
	}
	_, err := fmt.Fprintf(rt.stdout, "已作废令牌 %s\n", opts.id)
	return err
}
