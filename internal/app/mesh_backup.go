package app

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

type backupManifest = mesh.BackupManifest

func auditBackup(statePath, action, name string) error {
	path := filepath.Join(filepath.Dir(statePath), "mesh-backup-audit.jsonl")
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		if err := writeAtomic(path, nil, 0600, false); err != nil && !os.IsExist(err) {
			return err
		}
	}
	return mesh.NewEventLog(path).Append(mesh.Event{Type: "BackupAccess", Reason: action, Message: fmt.Sprintf("%s uid=%d", name, os.Getuid())})
}

func ensureBackupSubdir(backupDir, rel string) error {
	dir := filepath.Dir(rel)
	if dir == "." || dir == "" {
		return nil
	}
	cur := backupDir
	for _, part := range strings.Split(dir, string(os.PathSeparator)) {
		cur = filepath.Join(cur, part)
		if err := os.Mkdir(cur, 0700); err != nil && !os.IsExist(err) {
			return err
		}
		if err := os.Chmod(cur, 0700); err != nil {
			return err
		}
	}
	return nil
}

func recordBackupFile(manifest *mesh.BackupManifest, rel string, data []byte) {
	if manifest.FileDigests == nil {
		manifest.FileDigests = make(map[string]string)
	}
	if manifest.FileSizes == nil {
		manifest.FileSizes = make(map[string]int64)
	}
	manifest.Files = append(manifest.Files, rel)
	manifest.FileDigests[rel] = fmt.Sprintf("%x", sha256.Sum256(data))
	manifest.FileSizes[rel] = int64(len(data))
}

func currentBackupCoreVersion(statePath string) string {
	if statePath == "" {
		return ""
	}
	sel, err := load(statePath)
	if err != nil || sel.Revision == "" {
		return ""
	}
	return sel.version()
}

func detectExternalCredentialsFile(meshDir string) string {
	spec, err := currentDeclaration(meshDir)
	if err != nil || spec.Kind == "" {
		return ""
	}
	raw := strings.TrimSpace(spec.SubStore.CredentialsFile)
	if raw == "" {
		return ""
	}
	clean := filepath.Clean(raw)
	if clean == mesh.DefaultCredsFile {
		return ""
	}
	if meshDir != "" && clean == filepath.Join(filepath.Clean(meshDir), "substore.secret.yaml") {
		return ""
	}
	return mesh.SanitizeMessage(clean)
}

func removeControlledBackup(statePath, backup string) error {
	base := filepath.Base(backup)
	_, _, ok := mesh.ParseBackupDirName(base)
	if !ok || backup != filepath.Join(filepath.Dir(statePath), base) {
		return errors.New("受控备份路径异常，已拒绝删除")
	}
	info, err := os.Lstat(backup)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0700 || (os.Geteuid() == 0 && !rootOwned(info)) {
		return errors.New("受控备份目录权限异常，已拒绝删除")
	}
	if err := os.RemoveAll(backup); err != nil {
		return err
	}
	return syncDir(filepath.Dir(statePath))
}

func allocateCPBackupDir(baseDir string, now time.Time) (string, error) {
	stamp := now.UTC().Format("20060102T150405Z")
	candidates := make([]string, 0, 100)
	candidates = append(candidates, filepath.Join(baseDir, mesh.BackupCPPrefix+stamp))
	for i := 1; i <= 99; i++ {
		candidates = append(candidates, filepath.Join(baseDir, fmt.Sprintf("%s%s-%02d", mesh.BackupCPPrefix, stamp, i)))
	}
	for _, candidate := range candidates {
		err := os.Mkdir(candidate, 0700)
		if err == nil {
			if chmodErr := os.Chmod(candidate, 0700); chmodErr != nil {
				_ = os.Remove(candidate)
				return "", chmodErr
			}
			return candidate, nil
		}
		if os.IsExist(err) {
			continue
		}
		return "", fmt.Errorf("创建控制机备份目录失败，%w", err)
	}
	return "", errors.New("同一秒内控制机备份目录数量已达上限，请稍后重试")
}

// backupMeshStateForLeave copies critical cluster state files from meshDir into
// a root-only 0700 backup directory (0600 files, strictly rejecting symlinks).
func backupMeshStateForLeave(statePath, meshDir string, now time.Time) (result string, retErr error) {
	backupDir := filepath.Join(filepath.Dir(statePath), fmt.Sprintf("mesh-leave-backup-%s", now.UTC().Format("20060102T150405Z")))
	if err := os.Mkdir(backupDir, 0700); err != nil {
		return "", fmt.Errorf("创建退群备份目录失败，%w", err)
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, removeLeaveBackup(statePath, backupDir))
		}
	}()
	if err := os.Chmod(backupDir, 0700); err != nil {
		return "", err
	}
	relFiles := []string{
		"ca.key.json",
		mesh.ControlKeysFile,
		"revoked.json",
		"revoked.json.bak",
		"tokens.json",
		"root_trust.json",
		"cluster.yaml",
		"substore.secret.yaml",
		"local_policy.json",
		"tombstones.json",
		"sync_meta.json",
		"events.jsonl",
		filepath.Join("agent", "identity.json"),
		filepath.Join("agent", "cluster_state.json"),
		filepath.Join("agent", "spec.json"),
		filepath.Join("agent", "status.json"),
		filepath.Join("subscriptions", "meta.json"),
	}
	revisions, err := revisionNumbers(meshDir)
	if err != nil {
		return "", err
	}
	for _, n := range revisions {
		relFiles = append(relFiles, filepath.Join(specHistoryDir, fmt.Sprintf("%d.json", n)))
	}
	trust, err := mesh.LoadRootTrust(meshDir)
	var manifest backupManifest
	if err != nil || !trust.IsControlPlane {
		relFiles = []string{"local_policy.json", "sync_meta.json"}
	} else if holders, err := mesh.StaticHolders(meshDir); err != nil {
		return "", err
	} else if len(holders) > 0 {
		cleanupData := asJSON(holders)
		if err := mesh.WriteFileAtomic(filepath.Join(backupDir, "static-cleanup.json"), cleanupData, 0600); err != nil {
			return "", err
		}
		recordBackupFile(&manifest, "static-cleanup.json", cleanupData)
		// These files may retain revoked client or shared exit credentials.
		relFiles = slices.DeleteFunc(relFiles, func(rel string) bool {
			return rel == "tombstones.json" || rel == filepath.Join("agent", "cluster_state.json") ||
				rel == filepath.Join("agent", "status.json") || rel == filepath.Join("agent", "spec.json")
		})
	}
	for _, rel := range relFiles {
		src := filepath.Join(meshDir, rel)
		data, err := mesh.ReadFileSafe(src, mesh.MaxMeshStateFileSize)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("备份关键集群文件 %s 失败，%w", rel, err)
		}
		dst := filepath.Join(backupDir, rel)
		if err := ensureBackupSubdir(backupDir, rel); err != nil {
			clear(data)
			return "", err
		}
		if err := mesh.WriteFileAtomic(dst, data, 0600); err != nil {
			clear(data)
			return "", fmt.Errorf("写入备份文件 %s 失败，%w", dst, err)
		}
		recordBackupFile(&manifest, rel, data)
		clear(data)
	}
	if trust.IsControlPlane {
		manifest.Name = filepath.Base(backupDir)
		manifest.Kind = mesh.BackupKindLeave
		manifest.CreatedAt = now.UTC()
		manifest.ReviewAt = now.UTC().Add(30 * 24 * time.Hour)
		manifest.ClusterID = trust.ClusterID
		manifest.NodeID = trust.NodeID
		manifest.NodeName = trust.NodeName
		manifest.CLIVersion = cliVersion
		manifest.CoreVersion = currentBackupCoreVersion(statePath)
		manifest.ExternalCredentialsFile = detectExternalCredentialsFile(meshDir)
		if err := mesh.WriteFileAtomic(filepath.Join(backupDir, mesh.BackupManifestFile), asJSON(manifest), 0600); err != nil {
			return "", err
		}
		if err := auditBackup(statePath, "created", manifest.Name); err != nil {
			return "", err
		}
	}
	return backupDir, nil
}

func (rt meshRuntime) runBackupCreate(includeStaticSecrets, jsonOutput bool) (retErr error) {
	out := rt.stdout
	if out == nil {
		out = os.Stdout
	}
	meshDir := rt.meshDir()
	trust, err := controlTrust(meshDir)
	if err != nil {
		return err
	}
	if err := checkLeavePending(rt.statePath); err != nil {
		return err
	}
	if err := mesh.CheckSpecPending(meshDir); err != nil {
		return err
	}
	if err := checkPending(rt.statePath); err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(meshDir, "static-purge.pending")); !os.IsNotExist(err) {
		if err != nil {
			return err
		}
		return errors.New("静态凭据清理尚未完成 (static-purge.pending)，请完成后再创建备份")
	}

	var copyStatic bool
	var warnings []string
	if includeStaticSecrets {
		vaultInfo := mesh.InspectStaticVault(meshDir, nil)
		if vaultInfo.Error != "" {
			return fmt.Errorf("静态凭据库解密校验失败，拒绝纳入备份：%s", vaultInfo.Error)
		}
		if vaultInfo.LegacyPlain {
			return errors.New("静态凭据库仍为明文格式，拒绝直接纳入备份；请先升级并完成加密迁移")
		}
		if vaultInfo.Present && vaultInfo.Encrypted {
			copyStatic = true
		} else {
			warnings = append(warnings, "当前控制机不存在静态凭据库 (static-vault.json)，本次备份未包含静态凭据")
		}
	}

	now := time.Now().UTC()
	baseDir := filepath.Dir(rt.statePath)
	backupDir, err := allocateCPBackupDir(baseDir, now)
	if err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, removeControlledBackup(rt.statePath, backupDir))
		}
	}()

	requiredFiles := map[string]bool{
		"ca.key.json":                                true,
		mesh.ControlKeysFile:                         true,
		"root_trust.json":                            true,
		"revoked.json":                               true,
		"revoked.json.bak":                           true,
		filepath.Join("agent", "identity.json"):      true,
		filepath.Join("agent", "cluster_state.json"): true,
		filepath.Join("agent", "spec.json"):          true,
	}
	privateSourceFiles := map[string]bool{
		"ca.key.json":        true,
		mesh.ControlKeysFile: true,
		"root_trust.json":    true,
		"revoked.json.bak":   true,
		"static-vault.json":  true,
		mesh.StaticVaultKey:  true,
		mesh.StaticKeyFile:   true,
	}

	var manifest mesh.BackupManifest
	err = withSpecRead(meshDir, func() error {
		relFiles := []string{
			"ca.key.json",
			mesh.ControlKeysFile,
			"root_trust.json",
			"revoked.json",
			"revoked.json.bak",
			"tokens.json",
			"cluster.yaml",
			"substore.secret.yaml",
			"local_policy.json",
			"tombstones.json",
			"sync_meta.json",
			"events.jsonl",
			mesh.SecurityAuditFile,
			filepath.Join("agent", "identity.json"),
			filepath.Join("agent", "cluster_state.json"),
			filepath.Join("agent", "spec.json"),
			filepath.Join("agent", "status.json"),
			filepath.Join("subscriptions", "meta.json"),
		}
		revisions, revErr := revisionNumbers(meshDir)
		if revErr != nil {
			return revErr
		}
		slices.Sort(revisions)
		for _, n := range revisions {
			relFiles = append(relFiles, filepath.Join(specHistoryDir, fmt.Sprintf("%d.json", n)))
		}
		if copyStatic {
			relFiles = append(relFiles, "static-vault.json", mesh.StaticVaultKey, mesh.StaticKeyFile)
			requiredFiles["static-vault.json"] = true
			requiredFiles[mesh.StaticVaultKey] = true
		}

		for _, rel := range relFiles {
			src := filepath.Join(meshDir, rel)
			maxSize := int64(mesh.MaxMeshStateFileSize)
			if rel == "static-vault.json" {
				maxSize = 2 * mesh.MaxMeshStateFileSize
			}
			var data []byte
			var readErr error
			if privateSourceFiles[rel] {
				data, readErr = mesh.ReadPrivateFileSafe(src, maxSize)
			} else {
				data, readErr = mesh.ReadFileSafe(src, maxSize)
			}
			if os.IsNotExist(readErr) {
				if requiredFiles[rel] {
					return fmt.Errorf("缺少关键控制面文件 %s，无法创建完整备份", rel)
				}
				continue
			}
			if readErr != nil {
				return fmt.Errorf("读取控制面文件 %s 失败，%w", rel, readErr)
			}
			if err := ensureBackupSubdir(backupDir, rel); err != nil {
				clear(data)
				return err
			}
			dst := filepath.Join(backupDir, rel)
			if err := mesh.WriteFileAtomic(dst, data, 0600); err != nil {
				clear(data)
				return fmt.Errorf("写入备份文件 %s 失败，%w", rel, err)
			}
			recordBackupFile(&manifest, rel, data)
			clear(data)
		}
		manifest.ExternalCredentialsFile = detectExternalCredentialsFile(meshDir)
		return nil
	})
	if err != nil {
		return err
	}

	manifest.Name = filepath.Base(backupDir)
	manifest.Kind = mesh.BackupKindControlPlane
	manifest.CreatedAt = now
	manifest.ReviewAt = now.Add(30 * 24 * time.Hour)
	manifest.ClusterID = trust.ClusterID
	manifest.NodeID = trust.NodeID
	manifest.NodeName = trust.NodeName
	manifest.CLIVersion = cliVersion
	manifest.CoreVersion = currentBackupCoreVersion(rt.statePath)
	manifest.IncludesStaticSecrets = copyStatic

	if manifest.ExternalCredentialsFile != "" {
		warnings = append(warnings, fmt.Sprintf("cluster.yaml 引用了 mesh/ 目录之外的外部凭据文件 (%s)，请单独归档该文件", manifest.ExternalCredentialsFile))
	}

	if err := mesh.WriteFileAtomic(filepath.Join(backupDir, mesh.BackupManifestFile), asJSON(manifest), 0600); err != nil {
		return err
	}
	if err := syncDir(backupDir); err != nil {
		return err
	}
	if err := syncDir(baseDir); err != nil {
		return err
	}
	if err := auditBackup(rt.statePath, "created", manifest.Name); err != nil {
		return err
	}

	if jsonOutput {
		res := object{
			"created":    true,
			"name":       manifest.Name,
			"backup_dir": backupDir,
			"manifest":   manifest,
		}
		if len(warnings) > 0 {
			res["warnings"] = warnings
		}
		_, err = out.Write(asJSON(res))
		return err
	}
	staticNote := "静态凭据库已按默认隔离策略排除"
	if manifest.IncludesStaticSecrets {
		staticNote = "已包含加密静态凭据库（root-only 0600，请妥善隔离保管）"
	}
	fmt.Fprintf(out, "已创建控制机受控备份 %s (0700)\n路径: %s · 集群 %s · 节点 %s · 共 %d 个文件 · %s\n",
		manifest.Name, backupDir, manifest.ClusterID, manifest.NodeName, len(manifest.Files), staticNote)
	for _, w := range warnings {
		fmt.Fprintf(out, "提示: %s\n", w)
	}
	return nil
}

func validateBackupNameArg(name string) error {
	if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
		return errors.New("请用 --name 指定单个备份目录名")
	}
	if _, _, ok := mesh.ParseBackupDirName(name); !ok {
		return errors.New("备份目录名不符合受控命名规范（须为 mesh-leave-backup-* 或 mesh-cp-backup-*）")
	}
	return nil
}

func (rt meshRuntime) runBackupVerify(name string, jsonOutput bool) error {
	out := rt.stdout
	if out == nil {
		out = os.Stdout
	}
	if err := validateBackupNameArg(name); err != nil {
		return err
	}
	backupDir := filepath.Join(filepath.Dir(rt.statePath), name)
	if err := auditBackup(rt.statePath, "verify", name); err != nil {
		return err
	}
	report := mesh.VerifyBackupDir(backupDir, time.Now().UTC())
	var writeErr error
	if jsonOutput {
		_, writeErr = out.Write(asJSON(report))
	} else {
		writeErr = writeBackupVerifyText(out, report)
	}
	if !report.OK {
		return errors.Join(writeErr, fmt.Errorf("受控备份 %s 完整性校验未通过（%d 项失败）", name, len(report.Errors)))
	}
	return writeErr
}

func writeBackupVerifyText(out io.Writer, rep mesh.BackupVerifyReport) error {
	var b strings.Builder
	verdict := "通过"
	if !rep.OK {
		verdict = "失败"
	}
	fmt.Fprintf(&b, "控制机备份离线校验 · %s · 类型 %s · 结果 %s\n", rep.BackupName, nonEmptyOrDash(rep.Kind), verdict)
	if rep.Summary.ClusterID != "" || rep.Summary.NodeName != "" {
		fmt.Fprintf(&b, "概览 · 集群 %s · 节点 %s · 文件 %d · 成员 %d · 吊销 %d · 修订 %d · 含静态凭据 %t\n",
			nonEmptyOrDash(rep.Summary.ClusterID), nonEmptyOrDash(rep.Summary.NodeName),
			rep.Summary.FileCount, rep.Summary.MemberCount, rep.Summary.RevokedCount,
			rep.Summary.HistoryRevisions, rep.Summary.IncludesStaticSecrets)
	}
	labels := map[string]string{
		"pass":    "通过",
		"warn":    "告警",
		"fail":    "失败",
		"skipped": "跳过",
	}
	for _, c := range rep.Checks {
		label := labels[c.Status]
		if label == "" {
			label = c.Status
		}
		fmt.Fprintf(&b, "[%s] %s · %s\n", label, c.ID, c.Message)
		if c.Detail != "" {
			fmt.Fprintf(&b, "       详情: %s\n", c.Detail)
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func collectBackupPendingFiles(statePath, meshDir string) []string {
	var files []string
	effectiveState := statePath
	if effectiveState == "" && meshDir != "" {
		effectiveState = filepath.Join(filepath.Dir(meshDir), "selection.json")
	}
	if effectiveState != "" {
		if checkPending(effectiveState) != nil {
			files = append(files, filepath.Base(effectiveState)+".pending")
		}
		if checkLeavePending(effectiveState) != nil {
			files = append(files, filepath.Base(leaveTxPath(effectiveState)))
		}
	}
	if meshDir != "" {
		if mesh.CheckSpecPending(meshDir) != nil {
			files = append(files, "spec.pending")
		}
		if _, err := os.Lstat(filepath.Join(meshDir, "static-purge.pending")); !os.IsNotExist(err) {
			files = append(files, "static-purge.pending")
		}
	}
	slices.Sort(files)
	return slices.Compact(files)
}

func collectHostRestoreContext(statePath, meshDir string) mesh.HostRestoreContext {
	var ctx mesh.HostRestoreContext
	ctx.PendingFiles = collectBackupPendingFiles(statePath, meshDir)

	// Inspect standalone node / Xray deployment read-only.
	if statePath != "" {
		if sel, err := load(statePath); err == nil && sel.Revision != "" {
			ctx.HasStandaloneNode = true
			if cur, nErr := readNode(filepath.Dir(statePath), sel.Revision); nErr == nil {
				pubKey, _ := cur.publicKey()
				ep := &mesh.HostEndpointSummary{
					Host:          cur.Host,
					Port:          cur.Port,
					SNI:           cur.SNI,
					PublicKeyHash: mesh.HashEndpointSecret(pubKey),
					ShortIDHash:   mesh.HashEndpointSecret(cur.ShortID),
				}
				if cur.Mesh != nil {
					ep.ControlUUIDHash = mesh.HashEndpointSecret(cur.Mesh.ControlUUID)
				}
				ctx.Endpoint = ep
			}
		}
	}

	// Inspect local mesh directory read-only (never create lock files or mutate state).
	if meshDir != "" {
		for _, probe := range []string{
			filepath.Join(meshDir, "root_trust.json"),
			filepath.Join(meshDir, "agent", "identity.json"),
			filepath.Join(meshDir, "ca.key.json"),
			filepath.Join(meshDir, "tokens.json"),
			filepath.Join(meshDir, "revoked.json"),
			filepath.Join(meshDir, "agent", "cluster_state.json"),
		} {
			if _, err := os.Lstat(probe); !os.IsNotExist(err) {
				ctx.HasMeshState = true
				break
			}
		}
		if trust, err := mesh.LoadRootTrust(meshDir); err == nil {
			ctx.HasMeshState = true
			ctx.IsControlPlane = trust.IsControlPlane
			ctx.ClusterID = trust.ClusterID
			ctx.NodeID = trust.NodeID
			ctx.NodeName = trust.NodeName
		} else if id, idErr := mesh.LoadAgentIdentity(meshDir); idErr == nil {
			ctx.HasMeshState = true
			ctx.IsControlPlane = id.IsControlPlane
			ctx.ClusterID = id.ClusterID
			ctx.NodeID = id.NodeID
			ctx.NodeName = id.NodeName
		}
		if ctx.HasMeshState && ctx.IsControlPlane {
			if revoked, revErr := mesh.RevokedIDs(meshDir); revErr != nil {
				ctx.LiveRevokedErr = mesh.SanitizeMessage(revErr.Error())
			} else {
				ctx.LiveRevokedIDs = revoked
			}
			if err := withSpecRead(meshDir, func() error {
				trust, err := controlTrust(meshDir)
				if err != nil || trust.ClusterID != ctx.ClusterID || trust.NodeID != ctx.NodeID {
					return errors.New("控制机根信任不可用或已变更")
				}
				st, revoked, err := readAuthorizedSpecState(meshDir, trust)
				if err != nil {
					return err
				}
				store, err := mesh.LoadTokenStore(filepath.Join(meshDir, "tokens.json"))
				if err != nil {
					return err
				}
				ctx.LiveTokens = make(map[string]mesh.TokenPublicView, len(store.Tokens))
				now := time.Now().UTC()
				for _, token := range store.Tokens {
					if _, exists := ctx.LiveTokens[token.ID]; exists || token.ID == "" || token.SecretHash == "" || token.UsedCount < 0 || token.MaxUses < 0 {
						return errors.New("现行入群令牌库异常")
					}
					ctx.LiveTokens[token.ID] = token.PublicView(now)
				}
				ctx.LiveSpecGen = st.SpecGen
				ctx.LiveRevokedIDs = revoked
				ctx.LiveRolePins = trust.MemberRoles
				ctx.LiveDrainedNodes = trust.DrainedNodes
				ctx.LiveRoles = make(map[string]string, len(st.Nodes))
				for _, rec := range mesh.ManagedRecords(st, revoked) {
					ctx.LiveRoles[rec.NodeID] = rec.Role
				}
				return nil
			}); err != nil {
				ctx.LiveAuthErr = err
			}
			if _, err := os.Lstat(filepath.Join(meshDir, mesh.StaticKeyFile)); err == nil {
				ctx.HasLocalStaticKey = true
			}
			if _, err := os.Lstat(filepath.Join(meshDir, "static-vault.json")); err == nil {
				ctx.HasLocalVault = true
			}
		}
	}
	return ctx
}

func (rt meshRuntime) runBackupRestorePreview(name string, jsonOutput bool) error {
	out := rt.stdout
	if out == nil {
		out = os.Stdout
	}
	if err := validateBackupNameArg(name); err != nil {
		return err
	}
	backupDir := filepath.Join(filepath.Dir(rt.statePath), name)
	if err := auditBackup(rt.statePath, "restore_preview", name); err != nil {
		return err
	}
	hostCtx := collectHostRestoreContext(rt.statePath, rt.meshDir())
	preview := mesh.PreviewBackupRestore(backupDir, hostCtx, time.Now().UTC())
	var writeErr error
	if jsonOutput {
		_, writeErr = out.Write(asJSON(preview))
	} else {
		writeErr = writeBackupRestorePreviewText(out, preview)
	}
	if !preview.Verified {
		return errors.Join(writeErr, fmt.Errorf("受控备份 %s 未通过完整性校验，拒绝生成可执行恢复预览", name))
	}
	return writeErr
}

func writeBackupRestorePreviewText(out io.Writer, p mesh.BackupRestorePreview) error {
	var b strings.Builder
	fmt.Fprintf(&b, "控制机备份恢复范围预览（只读） · %s · 类型 %s\n", p.BackupName, nonEmptyOrDash(p.BackupKind))
	fmt.Fprintf(&b, "校验通过: %t · 可安全恢复: %t · 宿主机状态: %s · 集群: %s (%s)\n",
		p.Verified, p.SafeToRestore, p.HostState, nonEmptyOrDash(p.ClusterID), nonEmptyOrDash(p.NodeName))

	if p.EndpointComparison.BackupEndpoint != nil {
		ep := p.EndpointComparison.BackupEndpoint
		fmt.Fprintf(&b, "控制隧道入口比对 · 备份 %s:%d (SNI=%s) · 一致=%t\n", ep.Host, ep.Port, ep.SNI, p.EndpointComparison.Matches)
		if p.EndpointComparison.Note != "" {
			fmt.Fprintf(&b, "  说明: %s\n", p.EndpointComparison.Note)
		}
	}
	if p.CRLAntiRollback.Checked {
		fmt.Fprintf(&b, "CRL 防回滚核对 · 安全=%t · 备份吊销=%d · 宿主机现行吊销=%d\n",
			p.CRLAntiRollback.Safe, p.CRLAntiRollback.BackupRevokedCount, p.CRLAntiRollback.LiveRevokedCount)
		if len(p.NewerLiveRevocations) > 0 {
			fmt.Fprintf(&b, "  新增现行吊销节点: %s\n", strings.Join(p.NewerLiveRevocations, ", "))
		}
	}
	if len(p.Conflicts) > 0 {
		fmt.Fprintln(&b, "阻断冲突:")
		for _, c := range p.Conflicts {
			fmt.Fprintf(&b, "  [冲突] %s\n", c)
		}
	}
	if len(p.Warnings) > 0 {
		fmt.Fprintln(&b, "风险提示:")
		for _, w := range p.Warnings {
			fmt.Fprintf(&b, "  [告警] %s\n", w)
		}
	}
	if len(p.RestorableComponents) > 0 {
		fmt.Fprintln(&b, "可恢复组件:")
		for _, comp := range p.RestorableComponents {
			fmt.Fprintf(&b, "  - %s (%s): %s\n", comp.Name, comp.Category, comp.Description)
		}
	}
	if len(p.ExcludedOrMissing) > 0 {
		fmt.Fprintln(&b, "已排除或缺失组件:")
		for _, ex := range p.ExcludedOrMissing {
			fmt.Fprintf(&b, "  - %s: %s（影响：%s）\n", ex.Name, ex.Reason, ex.Impact)
		}
	}
	if len(p.ImpactedMembers) > 0 {
		fmt.Fprintln(&b, "受影响集群成员:")
		for _, m := range p.ImpactedMembers {
			fmt.Fprintf(&b, "  - %-6s %-5s %-8s %s\n", m.NodeName, m.Role, m.LeaseState, m.Note)
		}
	}
	if len(p.RequiredSteps) > 0 {
		fmt.Fprintln(&b, "恢复前后人工核查步骤:")
		for i, step := range p.RequiredSteps {
			fmt.Fprintf(&b, "  %d. %s\n", i+1, step)
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func (rt meshRuntime) cmdBackup(action string, opts meshCLIOptions) error {
	if rt.stdout == nil {
		rt.stdout = os.Stdout
	}
	switch action {
	case "backup create":
		return rt.runBackupCreate(opts.includeStaticSecrets, opts.jsonOutput)
	case "backup verify":
		return rt.runBackupVerify(opts.name, opts.jsonOutput)
	case "backup restore-preview":
		return rt.runBackupRestorePreview(opts.name, opts.jsonOutput)
	}
	destroy := action == "backup destroy"
	if destroy {
		if opts.name == "" || filepath.Base(opts.name) != opts.name {
			return errors.New("请用 --name 指定单个备份目录名")
		}
		if err := checkLeavePending(rt.statePath); err != nil {
			return err
		}
	}
	dir := filepath.Dir(rt.statePath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	rows := []backupManifest{}
	for _, entry := range entries {
		name := entry.Name()
		kind, created, ok := mesh.ParseBackupDirName(name)
		if !ok || (destroy && name != opts.name) {
			continue
		}
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0700 || (os.Geteuid() == 0 && !rootOwned(info)) {
			return errors.New("灾备目录权限异常")
		}
		var m backupManifest
		data, err := mesh.ReadPrivateFileSafe(filepath.Join(path, mesh.BackupManifestFile), mesh.MaxMeshStateFileSize)
		if os.IsNotExist(err) && !destroy {
			m = backupManifest{Name: name, Kind: kind, CreatedAt: created, ReviewAt: created.Add(30 * 24 * time.Hour), Legacy: true}
		} else if err != nil || json.Unmarshal(data, &m) != nil || m.Name != name || len(m.Files) == 0 || m.CreatedAt.Unix() != created.Unix() || (m.Kind != "" && m.Kind != kind) {
			return errors.New("灾备清单缺失或不符，拒绝自动删除")
		}
		if m.Kind == "" {
			m.Kind = kind
		}
		m.Overdue = !time.Now().Before(m.ReviewAt)
		rows = append(rows, m)
		if err := auditBackup(rt.statePath, "inspect", name); err != nil {
			return err
		}
		if destroy && opts.apply {
			// Never recursively remove user-added files or follow links.
			if err := filepath.WalkDir(path, func(p string, e os.DirEntry, err error) error {
				if err != nil || e.Type()&os.ModeSymlink != 0 {
					return errors.New("备份目录不可读取或含符号链接")
				}
				rel, err := filepath.Rel(path, p)
				if err != nil {
					return err
				}
				if rel == "." || rel == mesh.BackupManifestFile || slices.Contains(m.Files, rel) ||
					(e.IsDir() && slices.ContainsFunc(m.Files, func(f string) bool { return strings.HasPrefix(f, rel+string(os.PathSeparator)) })) {
					return nil
				}
				return errors.New("备份包含清单外文件，拒绝删除")
			}); err != nil {
				return err
			}
			if err := auditBackup(rt.statePath, "delete_requested", name); err != nil {
				return err
			}
			if err := removeControlledBackup(rt.statePath, path); err != nil {
				return err
			}
			if err := auditBackup(rt.statePath, "deleted", name); err != nil {
				return err
			}
		}
	}
	if destroy && len(rows) != 1 {
		return errors.New("未找到指定受控备份")
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{"backups": rows, "deleted": opts.apply}))
		return err
	}
	for _, m := range rows {
		fmt.Fprintf(rt.stdout, "%s · 复核日期 %s · 已到期 %t · 旧版无清单 %t · %v\n", m.Name, m.ReviewAt.Format(time.DateOnly), m.Overdue, m.Legacy, m.Files)
	}
	if destroy && opts.apply {
		_, err = fmt.Fprintln(rt.stdout, "已删除指定目录，请另行核查快照和外部副本")
	} else if destroy {
		_, err = fmt.Fprintln(rt.stdout, "预览 · 确认无需恢复后加 --apply 删除")
	}
	return err
}
