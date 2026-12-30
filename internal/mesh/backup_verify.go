package mesh

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	BackupKindLeave        = "leave"
	BackupKindControlPlane = "control_plane"

	BackupLeavePrefix  = "mesh-leave-backup-"
	BackupCPPrefix     = "mesh-cp-backup-"
	BackupManifestFile = "backup-manifest.json"
	backupStampLayout  = "20060102T150405Z"
)

// BackupManifest describes a controlled mesh state backup directory.
// Existing v1.11 JSON fields are preserved verbatim for backward compatibility;
// v1.12 adds optional metadata, digests, and sizes with omitempty.
type BackupManifest struct {
	Name                    string            `json:"name"`
	Kind                    string            `json:"kind,omitempty"`
	CreatedAt               time.Time         `json:"created_at"`
	ReviewAt                time.Time         `json:"review_at"`
	ClusterID               string            `json:"cluster_id,omitempty"`
	NodeID                  string            `json:"node_id,omitempty"`
	NodeName                string            `json:"node_name,omitempty"`
	CLIVersion              string            `json:"cli_version,omitempty"`
	CoreVersion             string            `json:"core_version,omitempty"`
	IncludesStaticSecrets   bool              `json:"includes_static_secrets,omitempty"`
	ExternalCredentialsFile string            `json:"external_credentials_file,omitempty"`
	Files                   []string          `json:"files"`
	FileDigests             map[string]string `json:"file_digests,omitempty"`
	FileSizes               map[string]int64  `json:"file_sizes,omitempty"`
	Overdue                 bool              `json:"review_due,omitempty"`
	Legacy                  bool              `json:"legacy,omitempty"`
}

// ParseBackupDirName validates a controlled backup directory basename and
// returns its kind ("leave" or "control_plane") and UTC creation timestamp.
// Supported forms:
//   - mesh-leave-backup-<YYYYMMDDTHHMMSSZ>
//   - mesh-cp-backup-<YYYYMMDDTHHMMSSZ>
//   - mesh-cp-backup-<YYYYMMDDTHHMMSSZ>-<NN>
func ParseBackupDirName(name string) (kind string, created time.Time, ok bool) {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
		return "", time.Time{}, false
	}
	if stamp, found := strings.CutPrefix(name, BackupLeavePrefix); found {
		t, valid := parseBackupTimestamp(stamp)
		if !valid {
			return "", time.Time{}, false
		}
		return BackupKindLeave, t, true
	}
	if rest, found := strings.CutPrefix(name, BackupCPPrefix); found {
		var stamp string
		switch len(rest) {
		case len(backupStampLayout):
			stamp = rest
		case len(backupStampLayout) + 3:
			if rest[len(backupStampLayout)] != '-' || !isASCIIDigit(rest[len(backupStampLayout)+1]) || !isASCIIDigit(rest[len(backupStampLayout)+2]) {
				return "", time.Time{}, false
			}
			stamp = rest[:len(backupStampLayout)]
		default:
			return "", time.Time{}, false
		}
		t, valid := parseBackupTimestamp(stamp)
		if !valid {
			return "", time.Time{}, false
		}
		return BackupKindControlPlane, t, true
	}
	return "", time.Time{}, false
}

func parseBackupTimestamp(stamp string) (time.Time, bool) {
	if len(stamp) != len(backupStampLayout) {
		return time.Time{}, false
	}
	t, err := time.Parse(backupStampLayout, stamp)
	if err != nil {
		return time.Time{}, false
	}
	t = t.UTC()
	if t.Format(backupStampLayout) != stamp {
		return time.Time{}, false
	}
	return t, true
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isBackupRootOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0
}

// BackupCheck represents a single offline verification item.
type BackupCheck struct {
	ID      string `json:"id"`
	Status  string `json:"status"` // "pass" | "warn" | "fail" | "skipped"
	Message string `json:"message"`
	Detail  string `json:"detail,omitempty"`
}

// BackupVerifySummary holds zero-credential overview fields extracted during
// backup verification.
type BackupVerifySummary struct {
	ClusterID             string    `json:"cluster_id,omitempty"`
	NodeID                string    `json:"node_id,omitempty"`
	NodeName              string    `json:"node_name,omitempty"`
	Kind                  string    `json:"kind,omitempty"`
	CreatedAt             time.Time `json:"created_at,omitzero"`
	SpecGen               uint64    `json:"spec_gen,omitempty"`
	HistoryRevisions      int       `json:"history_revisions"`
	MemberCount           int       `json:"member_count"`
	RevokedCount          int       `json:"revoked_count"`
	SubscriptionCount     int       `json:"subscription_count"`
	IncludesStaticSecrets bool      `json:"includes_static_secrets"`
	LeaveSanitized        bool      `json:"leave_sanitized,omitempty"`
	FileCount             int       `json:"file_count"`
}

// BackupVerifyReport is the structured result of VerifyBackupDir.
type BackupVerifyReport struct {
	OK         bool                `json:"ok"`
	BackupName string              `json:"backup_name"`
	BackupDir  string              `json:"backup_dir"`
	Kind       string              `json:"kind,omitempty"`
	VerifiedAt time.Time           `json:"verified_at"`
	Manifest   *BackupManifest     `json:"manifest,omitempty"`
	Summary    BackupVerifySummary `json:"summary"`
	Checks     []BackupCheck       `json:"checks"`
	Errors     []string            `json:"errors,omitempty"`
	Warnings   []string            `json:"warnings,omitempty"`
}

// Mirror of app.specRevision for exact SHA-256 checksum verification without
// importing internal/app. Field order and JSON tags must stay byte-compatible
// with internal/app/mesh_history.go.
type backupSpecHistoryRow struct {
	Revision     uint64    `json:"revision"`
	Previous     uint64    `json:"previous"`
	Gen          uint64    `json:"desired_gen"`
	Action       string    `json:"action"`
	RollbackFrom uint64    `json:"rollback_from,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	NodeCount    int       `json:"node_count"`
	SubCount     int       `json:"subscription_count"`
}

type backupSpecNode struct {
	Name        string   `json:"name"`
	Role        string   `json:"role"`
	Hash        string   `json:"hash"`
	DataHash    string   `json:"data_hash"`
	Direct      bool     `json:"direct"`
	Hy2         bool     `json:"hy2"`
	Exit        bool     `json:"exit"`
	Hy2Exit     bool     `json:"hy2_exit"`
	Upstreams   []string `json:"upstreams,omitempty"`
	Memberships []string `json:"memberships,omitempty"`
}

type backupSpecRevision struct {
	backupSpecHistoryRow
	Version   int                           `json:"version"`
	ClusterID string                        `json:"cluster_id"`
	Before    string                        `json:"before"`
	Digest    string                        `json:"spec_digest"`
	Spec      ClusterSpec                   `json:"spec"`
	Nodes     map[string]backupSpecNode     `json:"nodes"`
	Routes    map[string][]SemanticRouteKey `json:"routes"`
	Checksum  string                        `json:"checksum,omitempty"`
}

func (r backupSpecRevision) checksum() string {
	r.Checksum = ""
	b, _ := json.Marshal(r)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func decodeStrictBackupJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

type verifiedBackupArtifacts struct {
	kind           string
	created        time.Time
	manifest       *BackupManifest
	ca             *ClusterCA
	caCert         *x509.Certificate
	trust          *RootTrust
	agentID        *AgentIdentity
	revokedIDs     []string
	revokedOK      bool
	activeTokens   []TokenPublicView
	clusterState   *ClusterState
	clusterSpec    *ClusterSpec
	externalCreds  string
	leaveSanitized bool
	staticCleanup  []StaticCleanup
	hasStaticVault bool
	files          map[string]bool
}

// VerifyBackupDir performs a full offline integrity, permission, and
// cryptographic verification of a controlled mesh backup directory.
func VerifyBackupDir(backupDir string, now time.Time) BackupVerifyReport {
	report, _ := verifyBackupDirInternal(backupDir, now)
	return report
}

func verifyBackupDirInternal(backupDir string, now time.Time) (BackupVerifyReport, verifiedBackupArtifacts) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	cleanDir := filepath.Clean(backupDir)
	name := filepath.Base(cleanDir)
	report := BackupVerifyReport{
		BackupName: SanitizeMessage(name),
		BackupDir:  SanitizeMessage(cleanDir),
		VerifiedAt: now,
	}
	var art verifiedBackupArtifacts

	addCheck := func(c BackupCheck) {
		c.Message = SanitizeMessage(c.Message)
		c.Detail = SanitizeMessage(c.Detail)
		report.Checks = append(report.Checks, c)
		switch c.Status {
		case "fail":
			msg := fmt.Sprintf("[%s] %s", c.ID, c.Message)
			if c.Detail != "" {
				msg += " (" + c.Detail + ")"
			}
			report.Errors = append(report.Errors, SanitizeMessage(msg))
		case "warn":
			msg := fmt.Sprintf("[%s] %s", c.ID, c.Message)
			if c.Detail != "" {
				msg += " (" + c.Detail + ")"
			}
			report.Warnings = append(report.Warnings, SanitizeMessage(msg))
		}
	}

	finish := func() (BackupVerifyReport, verifiedBackupArtifacts) {
		report.OK = len(report.Checks) > 0 && len(report.Errors) == 0
		return report, art
	}

	// 1. dir_and_manifest
	fileData := make(map[string][]byte)
	defer func() {
		for k, b := range fileData {
			clear(b)
			delete(fileData, k)
		}
	}()

	dirCheck, manifest, stopEarly := checkBackupDirAndManifest(cleanDir, name, now, fileData)
	addCheck(dirCheck)
	if manifest != nil {
		mCopy := *manifest
		if mCopy.Kind == "" {
			if k, _, ok := ParseBackupDirName(name); ok {
				mCopy.Kind = k
			}
		}
		report.Manifest = &mCopy
		report.Kind = mCopy.Kind
		report.Summary.Kind = mCopy.Kind
		report.Summary.CreatedAt = mCopy.CreatedAt
		report.Summary.ClusterID = SanitizeMessage(mCopy.ClusterID)
		report.Summary.NodeID = SanitizeMessage(mCopy.NodeID)
		report.Summary.NodeName = SanitizeMessage(mCopy.NodeName)
		report.Summary.IncludesStaticSecrets = mCopy.IncludesStaticSecrets
		report.Summary.FileCount = len(mCopy.Files)
		art.manifest = &mCopy
		art.kind = mCopy.Kind
		art.created = mCopy.CreatedAt
		art.files = make(map[string]bool, len(mCopy.Files))
		for _, f := range mCopy.Files {
			art.files[f] = true
		}
	}
	if stopEarly {
		return finish()
	}

	// 2. ca_key_pair
	caCheck, ca, caCert := checkBackupCAKeyPair(fileData, manifest, now)
	addCheck(caCheck)
	if ca != nil {
		art.ca = ca
		art.caCert = caCert
		if report.Summary.ClusterID == "" {
			report.Summary.ClusterID = SanitizeMessage(ca.ClusterID)
		}
	}

	// 3. root_trust
	trustCheck, trust := checkBackupRootTrust(fileData, manifest, ca, caCert)
	addCheck(trustCheck)
	if trust != nil {
		art.trust = trust
		if report.Summary.ClusterID == "" {
			report.Summary.ClusterID = SanitizeMessage(trust.ClusterID)
		}
		if report.Summary.NodeID == "" {
			report.Summary.NodeID = SanitizeMessage(trust.NodeID)
		}
		if report.Summary.NodeName == "" {
			report.Summary.NodeName = SanitizeMessage(trust.NodeName)
		}
	}

	// 4. control_keys
	addCheck(checkBackupControlKeys(fileData, trust, now))

	// 5. agent_identity
	idCheck, agentID := checkBackupAgentIdentity(fileData, trust, caCert, now)
	addCheck(idCheck)
	if agentID != nil {
		art.agentID = agentID
	}

	// 6. crl_consistency
	crlCheck, revokedIDs, crlOK := checkBackupCRL(fileData)
	addCheck(crlCheck)
	if crlOK {
		art.revokedIDs = revokedIDs
		art.revokedOK = true
		report.Summary.RevokedCount = len(revokedIDs)
	}

	// 7. cluster_state_targets
	stateCheck, st, leaveSanitized, staticCleanup := checkBackupClusterStateTargets(fileData, art.kind, trust, revokedIDs, crlOK, now)
	addCheck(stateCheck)
	art.leaveSanitized = leaveSanitized
	art.staticCleanup = staticCleanup
	report.Summary.LeaveSanitized = leaveSanitized
	if st != nil {
		art.clusterState = st
		report.Summary.SpecGen = st.SpecGen
		if crlOK {
			report.Summary.MemberCount = len(ManagedRecords(*st, revokedIDs))
		} else {
			report.Summary.MemberCount = len(st.Nodes)
		}
	}

	// 8. cluster_declaration (parsed before spec_history_chain so head digest can be cross-checked)
	declCheck, spec, extCreds := checkBackupClusterDeclaration(fileData, manifest)
	if spec != nil {
		art.clusterSpec = spec
		report.Summary.SubscriptionCount = len(spec.Subscriptions)
	}
	art.externalCreds = extCreds

	// 9. spec_history_chain
	clusterID := report.Summary.ClusterID
	histCheck, revCount := checkBackupSpecHistoryChain(fileData, clusterID, spec)
	report.Summary.HistoryRevisions = revCount
	addCheck(histCheck)
	addCheck(declCheck)

	// 10. tokens_and_substore
	addCheck(checkBackupTokensAndSubStore(fileData, now, &art))

	// 11. static_vault
	vaultCheck, hasVault := checkBackupStaticVault(fileData, manifest, clusterID)
	addCheck(vaultCheck)
	art.hasStaticVault = hasVault
	if hasVault {
		report.Summary.IncludesStaticSecrets = true
	}

	return finish()
}

func validManifestRelPath(rel string) bool {
	if rel == "" || rel == "." || rel == ".." || rel == BackupManifestFile {
		return false
	}
	if filepath.IsAbs(rel) || strings.Contains(rel, `\`) {
		return false
	}
	cleaned := filepath.Clean(rel)
	if cleaned != rel || strings.HasPrefix(cleaned, ".."+string(os.PathSeparator)) || cleaned == ".." {
		return false
	}
	return true
}

func checkBackupDirAndManifest(backupDir, name string, now time.Time, fileData map[string][]byte) (BackupCheck, *BackupManifest, bool) {
	kind, created, ok := ParseBackupDirName(name)
	if !ok {
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: "备份目录名称不符合受控命名规范（仅支持 mesh-leave-backup-* 或 mesh-cp-backup-*）",
		}, nil, true
	}
	info, err := os.Lstat(backupDir)
	if err != nil {
		if os.IsNotExist(err) {
			return BackupCheck{
				ID:      "dir_and_manifest",
				Status:  "fail",
				Message: "受控备份目录不存在",
			}, nil, true
		}
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: "无法检查受控备份目录",
			Detail:  err.Error(),
		}, nil, true
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: "受控备份目录不能为符号链接",
		}, nil, true
	}
	if !info.IsDir() {
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: "受控备份路径不是普通目录",
		}, nil, true
	}
	if info.Mode().Perm() != 0700 {
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: fmt.Sprintf("受控备份目录权限异常（当前 %04o，必须为 0700）", info.Mode().Perm()),
		}, nil, true
	}
	if os.Geteuid() == 0 && !isBackupRootOwned(info) {
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: "受控备份目录必须归属 root",
		}, nil, true
	}

	manifestPath := filepath.Join(backupDir, BackupManifestFile)
	mInfo, mStatErr := os.Lstat(manifestPath)
	if os.IsNotExist(mStatErr) {
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: "缺少 backup-manifest.json（旧版无清单备份无法通过完整性校验）",
		}, nil, true
	}
	if mStatErr != nil {
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: "无法读取 backup-manifest.json 元数据",
			Detail:  mStatErr.Error(),
		}, nil, true
	}
	if mInfo.Mode()&os.ModeSymlink != 0 || !mInfo.Mode().IsRegular() {
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: "backup-manifest.json 必须为普通非符号链接文件",
		}, nil, true
	}
	if mInfo.Mode().Perm() != 0600 {
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: fmt.Sprintf("backup-manifest.json 权限异常（当前 %04o，必须为 0600）", mInfo.Mode().Perm()),
		}, nil, true
	}
	manifestRaw, err := ReadPrivateFileSafe(manifestPath, MaxMeshStateFileSize)
	if err != nil {
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: "读取 backup-manifest.json 失败",
			Detail:  err.Error(),
		}, nil, true
	}
	var m BackupManifest
	if err := json.Unmarshal(manifestRaw, &m); err != nil {
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: "backup-manifest.json 解析失败",
			Detail:  err.Error(),
		}, nil, true
	}
	if m.Name != name {
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: "backup-manifest.json 中的目录名与实际目录名不符",
		}, &m, true
	}
	if m.CreatedAt.IsZero() || m.CreatedAt.Unix() != created.Unix() {
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: "backup-manifest.json 中的时间戳与目录名不符",
		}, &m, true
	}
	if m.Kind != "" && m.Kind != kind {
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: fmt.Sprintf("backup-manifest.json 类型 %q 与目录命名类型 %q 不符", m.Kind, kind),
		}, &m, true
	}
	if len(m.Files) == 0 {
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: "backup-manifest.json 文件列表为空",
		}, &m, true
	}
	m.Overdue = !m.ReviewAt.IsZero() && !now.Before(m.ReviewAt)

	var issues []string
	// Only the original leave manifest predates per-file integrity records.
	legacyLeave := kind == BackupKindLeave && m.Kind == "" && m.CLIVersion == "" &&
		m.ClusterID == "" && m.NodeID == "" && m.NodeName == "" && m.CoreVersion == "" &&
		!m.IncludesStaticSecrets && m.ExternalCredentialsFile == "" && m.FileDigests == nil && m.FileSizes == nil
	if !legacyLeave && (len(m.FileDigests) != len(m.Files) || len(m.FileSizes) != len(m.Files)) {
		issues = append(issues, "清单必须为每个文件提供 SHA-256 摘要与大小")
	}
	listedSet := make(map[string]bool, len(m.Files))
	allowedDirs := make(map[string]bool)
	for _, rel := range m.Files {
		if !validManifestRelPath(rel) {
			issues = append(issues, "清单包含非法相对路径: "+rel)
			continue
		}
		if listedSet[rel] {
			issues = append(issues, "清单包含重复文件条目: "+rel)
			continue
		}
		listedSet[rel] = true
		for dir := filepath.Dir(rel); dir != "." && dir != string(os.PathSeparator); dir = filepath.Dir(dir) {
			allowedDirs[dir] = true
		}
	}

	// Walk directory tree strictly checking for symlinks, permissions, ownership, and extra files/dirs.
	walkErr := filepath.WalkDir(backupDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			issues = append(issues, "遍历备份目录失败: "+err.Error())
			return nil
		}
		rel, rErr := filepath.Rel(backupDir, p)
		if rErr != nil {
			issues = append(issues, "无法计算备份文件相对路径")
			return nil
		}
		if rel == "." {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			issues = append(issues, "备份目录内禁止包含符号链接: "+rel)
			return nil
		}
		linfo, lErr := os.Lstat(p)
		if lErr != nil {
			issues = append(issues, "无法获取条目属性: "+rel)
			return nil
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			issues = append(issues, "备份目录内禁止包含符号链接: "+rel)
			return nil
		}
		if linfo.IsDir() {
			if !allowedDirs[rel] {
				issues = append(issues, "发现清单外受管目录: "+rel)
			}
			if linfo.Mode().Perm() != 0700 {
				issues = append(issues, fmt.Sprintf("子目录 %s 权限异常（当前 %04o，须为 0700）", rel, linfo.Mode().Perm()))
			}
			if os.Geteuid() == 0 && !isBackupRootOwned(linfo) {
				issues = append(issues, fmt.Sprintf("子目录 %s 必须归属 root", rel))
			}
			return nil
		}
		if !linfo.Mode().IsRegular() {
			issues = append(issues, "备份目录内包含非普通文件: "+rel)
			return nil
		}
		if rel != BackupManifestFile && !listedSet[rel] {
			issues = append(issues, "发现清单外额外文件: "+rel)
		}
		if linfo.Mode().Perm() != 0600 {
			issues = append(issues, fmt.Sprintf("文件 %s 权限异常（当前 %04o，须为 0600）", rel, linfo.Mode().Perm()))
		}
		if os.Geteuid() == 0 && !isBackupRootOwned(linfo) {
			issues = append(issues, fmt.Sprintf("文件 %s 必须归属 root", rel))
		}
		return nil
	})
	if walkErr != nil {
		issues = append(issues, "遍历目录失败: "+walkErr.Error())
	}

	// Verify digest/size map keys do not reference unlisted files.
	if len(m.FileDigests) > 0 {
		for k := range m.FileDigests {
			if !listedSet[k] {
				issues = append(issues, "file_digests 包含清单外文件: "+k)
			}
		}
	}
	if len(m.FileSizes) > 0 {
		for k := range m.FileSizes {
			if !listedSet[k] {
				issues = append(issues, "file_sizes 包含清单外文件: "+k)
			}
		}
	}

	// Read and verify every file listed in manifest.Files.
	for _, rel := range m.Files {
		if !listedSet[rel] {
			continue
		}
		fullPath := filepath.Join(backupDir, rel)
		fInfo, statErr := os.Lstat(fullPath)
		if statErr != nil {
			issues = append(issues, fmt.Sprintf("清单文件缺失或不可访问: %s", rel))
			continue
		}
		if fInfo.Mode()&os.ModeSymlink != 0 || !fInfo.Mode().IsRegular() {
			issues = append(issues, fmt.Sprintf("清单文件非普通文件或为符号链接: %s", rel))
			continue
		}
		if fInfo.Mode().Perm() != 0600 {
			// Already recorded during WalkDir, avoid duplicate noise if identical.
			continue
		}
		maxSize := int64(MaxMeshStateFileSize)
		if rel == staticVaultFile {
			maxSize = 2 * MaxMeshStateFileSize
		}
		data, readErr := ReadPrivateFileSafe(fullPath, maxSize)
		if readErr != nil {
			issues = append(issues, fmt.Sprintf("读取文件 %s 失败: %s", rel, readErr.Error()))
			continue
		}
		fileData[rel] = data
		if len(m.FileSizes) > 0 {
			wantSize, ok := m.FileSizes[rel]
			if !ok {
				issues = append(issues, fmt.Sprintf("file_sizes 缺少文件大小记录: %s", rel))
			} else if int64(len(data)) != wantSize {
				issues = append(issues, fmt.Sprintf("文件 %s 大小不匹配（实际 %d，清单 %d）", rel, len(data), wantSize))
			}
		}
		if len(m.FileDigests) > 0 {
			wantDigest, ok := m.FileDigests[rel]
			if !ok {
				issues = append(issues, fmt.Sprintf("file_digests 缺少文件摘要记录: %s", rel))
			} else {
				actualDigest := fmt.Sprintf("%x", sha256.Sum256(data))
				if len(wantDigest) != 64 || !strings.EqualFold(wantDigest, actualDigest) {
					issues = append(issues, fmt.Sprintf("文件 %s SHA-256 摘要校验失败", rel))
				}
			}
		}
	}

	if len(issues) > 0 {
		slices.Sort(issues)
		issues = slices.Compact(issues)
		return BackupCheck{
			ID:      "dir_and_manifest",
			Status:  "fail",
			Message: fmt.Sprintf("目录权限、清单或文件摘要校验发现 %d 项异常", len(issues)),
			Detail:  strings.Join(issues, "; "),
		}, &m, false
	}

	digestNote := "含 SHA-256 摘要校验"
	if len(m.FileDigests) == 0 {
		digestNote = "旧版清单未记录 SHA-256 摘要"
	}
	return BackupCheck{
		ID:      "dir_and_manifest",
		Status:  "pass",
		Message: fmt.Sprintf("目录权限 (0700/0600)、无符号链接与清单校验通过（%d 个文件，%s）", len(m.Files), digestNote),
	}, &m, false
}

func checkBackupCAKeyPair(fileData map[string][]byte, manifest *BackupManifest, now time.Time) (BackupCheck, *ClusterCA, *x509.Certificate) {
	raw, ok := fileData["ca.key.json"]
	if !ok {
		return BackupCheck{ID: "ca_key_pair", Status: "fail", Message: "缺少集群根 CA 文件 ca.key.json"}, nil, nil
	}
	var ca ClusterCA
	if err := json.Unmarshal(raw, &ca); err != nil {
		return BackupCheck{ID: "ca_key_pair", Status: "fail", Message: "ca.key.json 解析失败"}, nil, nil
	}
	cert, err := ParseCertPEM(ca.CertPEM)
	if err != nil || !cert.IsCA {
		return BackupCheck{ID: "ca_key_pair", Status: "fail", Message: "ca.key.json 中的 CA 证书无效或未标记 IsCA"}, nil, nil
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return BackupCheck{ID: "ca_key_pair", Status: "fail", Message: "CA 证书公钥非 Ed25519 类型"}, nil, nil
	}
	priv, err := ParsePrivateKeyPEM(ca.KeyPEM)
	if err != nil || !priv.Public().(ed25519.PublicKey).Equal(pub) {
		return BackupCheck{ID: "ca_key_pair", Status: "fail", Message: "CA 私钥无效或与 CA 证书公钥不匹配"}, nil, nil
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return BackupCheck{ID: "ca_key_pair", Status: "fail", Message: "CA 证书自签名校验失败"}, nil, nil
	}
	derivedID := NodeIDFromPublicKey(pub)
	if ca.ClusterID == "" || ca.ClusterID != derivedID {
		return BackupCheck{ID: "ca_key_pair", Status: "fail", Message: "ca.key.json 的 cluster_id 与 CA 公钥派生值不一致"}, nil, nil
	}
	expectedHash := CACertSPKIHash(cert)
	if ca.CACertHash == "" || ca.CACertHash != expectedHash {
		return BackupCheck{ID: "ca_key_pair", Status: "fail", Message: "ca.key.json 的 ca_cert_hash 与 CA 证书 SPKI 指纹不匹配"}, nil, nil
	}
	if manifest != nil && manifest.ClusterID != "" && manifest.ClusterID != ca.ClusterID {
		return BackupCheck{ID: "ca_key_pair", Status: "fail", Message: "清单记录的 cluster_id 与 ca.key.json 不一致"}, nil, nil
	}
	if now.Before(cert.NotBefore) {
		return BackupCheck{
			ID:      "ca_key_pair",
			Status:  "fail",
			Message: "CA 证书尚未生效",
			Detail:  "NotBefore=" + cert.NotBefore.UTC().Format(time.RFC3339),
		}, &ca, cert
	}
	if !now.Before(cert.NotAfter) {
		return BackupCheck{
			ID:      "ca_key_pair",
			Status:  "fail",
			Message: "CA 证书已过期",
			Detail:  "NotAfter=" + cert.NotAfter.UTC().Format(time.RFC3339),
		}, &ca, cert
	}
	if cert.NotAfter.Sub(now) <= CertRenewWindow {
		return BackupCheck{
			ID:      "ca_key_pair",
			Status:  "warn",
			Message: "CA 密钥对校验通过，但 CA 证书将在 30 天内到期",
			Detail:  fmt.Sprintf("ClusterID=%s NotAfter=%s", ca.ClusterID, cert.NotAfter.UTC().Format(time.RFC3339)),
		}, &ca, cert
	}
	return BackupCheck{
		ID:      "ca_key_pair",
		Status:  "pass",
		Message: fmt.Sprintf("集群 CA 密钥对与 SPKI 指纹校验通过（ClusterID=%s）", ca.ClusterID),
		Detail:  "NotAfter=" + cert.NotAfter.UTC().Format(time.RFC3339),
	}, &ca, cert
}

func checkBackupRootTrust(fileData map[string][]byte, manifest *BackupManifest, ca *ClusterCA, caCert *x509.Certificate) (BackupCheck, *RootTrust) {
	raw, ok := fileData["root_trust.json"]
	if !ok {
		return BackupCheck{ID: "root_trust", Status: "fail", Message: "缺少根信任锚文件 root_trust.json"}, nil
	}
	var trust RootTrust
	if err := json.Unmarshal(raw, &trust); err != nil {
		return BackupCheck{ID: "root_trust", Status: "fail", Message: "root_trust.json 解析失败"}, nil
	}
	if err := ValidateRootTrust(trust); err != nil {
		return BackupCheck{ID: "root_trust", Status: "fail", Message: "root_trust.json 校验失败", Detail: err.Error()}, nil
	}
	if !trust.IsControlPlane {
		return BackupCheck{ID: "root_trust", Status: "fail", Message: "root_trust.json 未标记为控制机 (is_control_plane=false)"}, nil
	}
	if ca != nil {
		if trust.ClusterID != ca.ClusterID {
			return BackupCheck{ID: "root_trust", Status: "fail", Message: "root_trust.json 的 cluster_id 与 ca.key.json 不一致"}, nil
		}
		trustCert, err := ParseCertPEM(trust.CACertPEM)
		if err != nil || caCert == nil || !bytes.Equal(trustCert.Raw, caCert.Raw) || strings.TrimSpace(trust.CACertPEM) != strings.TrimSpace(ca.CertPEM) {
			return BackupCheck{ID: "root_trust", Status: "fail", Message: "root_trust.json 中的 CA 证书与 ca.key.json 不一致"}, nil
		}
	}
	if manifest != nil {
		if manifest.ClusterID != "" && manifest.ClusterID != trust.ClusterID {
			return BackupCheck{ID: "root_trust", Status: "fail", Message: "清单 cluster_id 与 root_trust.json 不一致"}, nil
		}
		if manifest.NodeID != "" && manifest.NodeID != trust.NodeID {
			return BackupCheck{ID: "root_trust", Status: "fail", Message: "清单 node_id 与 root_trust.json 不一致"}, nil
		}
		if manifest.NodeName != "" && manifest.NodeName != trust.NodeName {
			return BackupCheck{ID: "root_trust", Status: "fail", Message: "清单 node_name 与 root_trust.json 不一致"}, nil
		}
	}
	if !trust.ControlKeysReady {
		return BackupCheck{
			ID:      "root_trust",
			Status:  "warn",
			Message: fmt.Sprintf("root_trust.json 有效，但尚未完成 control.keys.json 迁移（节点 %s）", trust.NodeName),
		}, &trust
	}
	return BackupCheck{
		ID:      "root_trust",
		Status:  "pass",
		Message: fmt.Sprintf("根信任锚校验通过（控制机 %s，NodeID=%s）", trust.NodeName, trust.NodeID),
	}, &trust
}

func checkBackupControlKeys(fileData map[string][]byte, trust *RootTrust, now time.Time) BackupCheck {
	raw, ok := fileData[ControlKeysFile]
	if !ok {
		return BackupCheck{ID: "control_keys", Status: "fail", Message: "缺少控制面密钥文件 control.keys.json"}
	}
	if trust == nil {
		return BackupCheck{ID: "control_keys", Status: "fail", Message: "因 root_trust.json 无效，无法验证 control.keys.json"}
	}
	var keys ControlKeys
	if err := json.Unmarshal(raw, &keys); err != nil {
		return BackupCheck{ID: "control_keys", Status: "fail", Message: "control.keys.json 解析失败"}
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(trust.CACertPEM)) {
		return BackupCheck{ID: "control_keys", Status: "fail", Message: "无法加载备份 CA 证书池"}
	}

	var earliestExpiry time.Time
	pairs := []struct {
		label string
		cert  string
		key   string
		usage x509.ExtKeyUsage
	}{
		{"TLS", keys.TLSCert, keys.TLSKey, x509.ExtKeyUsageServerAuth},
		{"Spec", keys.SpecCert, keys.SpecKey, x509.ExtKeyUsageCodeSigning},
	}
	for _, p := range pairs {
		cert, err := ParseCertPEM(p.cert)
		if err != nil || cert.IsCA {
			return BackupCheck{ID: "control_keys", Status: "fail", Message: fmt.Sprintf("控制面 %s 证书无效或为 CA 证书", p.label)}
		}
		if len(cert.Subject.Locality) == 0 || cert.Subject.Locality[0] != trust.ClusterID {
			return BackupCheck{ID: "control_keys", Status: "fail", Message: fmt.Sprintf("控制面 %s 证书 Locality 与集群 ID 不匹配", p.label)}
		}
		if slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) != (p.usage == x509.ExtKeyUsageCodeSigning) {
			return BackupCheck{ID: "control_keys", Status: "fail", Message: fmt.Sprintf("控制面 %s 证书扩展用途 (ExtKeyUsage) 不符合要求", p.label)}
		}
		if _, err := cert.Verify(x509.VerifyOptions{
			Roots:       roots,
			DNSName:     ControlDomain,
			CurrentTime: now,
			KeyUsages:   []x509.ExtKeyUsage{p.usage},
		}); err != nil {
			return BackupCheck{ID: "control_keys", Status: "fail", Message: fmt.Sprintf("控制面 %s 证书链或有效期校验失败", p.label), Detail: err.Error()}
		}
		priv, err := ParsePrivateKeyPEM(p.key)
		if err != nil || !priv.Public().(ed25519.PublicKey).Equal(cert.PublicKey) {
			return BackupCheck{ID: "control_keys", Status: "fail", Message: fmt.Sprintf("控制面 %s 私钥与证书公钥不匹配", p.label)}
		}
		if earliestExpiry.IsZero() || cert.NotAfter.Before(earliestExpiry) {
			earliestExpiry = cert.NotAfter.UTC()
		}
	}

	if earliestExpiry.Sub(now) <= CertRenewWindow {
		return BackupCheck{
			ID:      "control_keys",
			Status:  "warn",
			Message: "控制面 TLS 与配置签名密钥校验通过，但证书将在 30 天内到期",
			Detail:  "NotAfter=" + earliestExpiry.Format(time.RFC3339),
		}
	}
	return BackupCheck{
		ID:      "control_keys",
		Status:  "pass",
		Message: "控制面 TLS 与配置签名密钥 (control.keys.json) 校验通过",
		Detail:  "NotAfter=" + earliestExpiry.Format(time.RFC3339),
	}
}

func checkBackupAgentIdentity(fileData map[string][]byte, trust *RootTrust, caCert *x509.Certificate, now time.Time) (BackupCheck, *AgentIdentity) {
	rel := filepath.Join("agent", "identity.json")
	raw, ok := fileData[rel]
	if !ok {
		return BackupCheck{ID: "agent_identity", Status: "fail", Message: "缺少控制机节点身份文件 agent/identity.json"}, nil
	}
	if trust == nil {
		return BackupCheck{ID: "agent_identity", Status: "fail", Message: "因 root_trust.json 无效，无法验证 agent/identity.json"}, nil
	}
	var id AgentIdentity
	if err := json.Unmarshal(raw, &id); err != nil {
		return BackupCheck{ID: "agent_identity", Status: "fail", Message: "agent/identity.json 解析失败"}, nil
	}
	if id.ClusterID != trust.ClusterID || id.NodeID != trust.NodeID || (trust.NodeName != "" && id.NodeName != trust.NodeName) || !id.IsControlPlane {
		return BackupCheck{ID: "agent_identity", Status: "fail", Message: "agent/identity.json 身份字段与 root_trust.json 不一致"}, nil
	}
	if strings.TrimSpace(id.CACertPEM) != strings.TrimSpace(trust.CACertPEM) {
		return BackupCheck{ID: "agent_identity", Status: "fail", Message: "agent/identity.json 中的 CA 证书与 root_trust.json 不一致"}, nil
	}
	cert, err := ParseCertPEM(id.ClientCertPEM)
	if err != nil {
		return BackupCheck{ID: "agent_identity", Status: "fail", Message: "agent/identity.json 客户端证书无效"}, nil
	}
	priv, err := ParsePrivateKeyPEM(id.PrivateKeyPEM)
	if err != nil || !priv.Public().(ed25519.PublicKey).Equal(cert.PublicKey) {
		return BackupCheck{ID: "agent_identity", Status: "fail", Message: "agent/identity.json 私钥与客户端证书公钥不匹配"}, nil
	}
	exp, err := VerifyAgentCertificate(id, *trust, now)
	if err != nil {
		return BackupCheck{ID: "agent_identity", Status: "fail", Message: "节点 mTLS 客户端证书链校验失败", Detail: err.Error()}, nil
	}
	if caCert != nil && len(id.ControlPlanes) > 0 && strings.TrimSpace(id.ControlPlanes[0].CACertHash) != "" {
		if err := VerifyCACertHash(caCert, id.ControlPlanes[0].CACertHash); err != nil {
			return BackupCheck{ID: "agent_identity", Status: "fail", Message: "agent/identity.json 控制面入口 ca_cert_hash 与备份 CA 不一致"}, nil
		}
	}
	if exp.Sub(now) <= CertRenewWindow {
		return BackupCheck{
			ID:      "agent_identity",
			Status:  "warn",
			Message: "控制机节点身份与 mTLS 证书校验通过，但客户端证书将在 30 天内到期",
			Detail:  "NotAfter=" + exp.UTC().Format(time.RFC3339),
		}, &id
	}
	return BackupCheck{
		ID:      "agent_identity",
		Status:  "pass",
		Message: fmt.Sprintf("控制机节点身份与 mTLS 证书校验通过（%s）", id.NodeName),
		Detail:  "NotAfter=" + exp.UTC().Format(time.RFC3339),
	}, &id
}

func checkBackupCRL(fileData map[string][]byte) (BackupCheck, []string, bool) {
	rawMain, okMain := fileData["revoked.json"]
	rawBak, okBak := fileData["revoked.json.bak"]
	if !okMain || !okBak {
		return BackupCheck{ID: "crl_consistency", Status: "fail", Message: "缺少 revoked.json 或受控备份 revoked.json.bak"}, nil, false
	}
	mainStore, errMain := decodeRevokedStore(rawMain)
	if errMain != nil {
		return BackupCheck{ID: "crl_consistency", Status: "fail", Message: "revoked.json 严格解码失败", Detail: errMain.Error()}, nil, false
	}
	bakStore, errBak := decodeRevokedStore(rawBak)
	if errBak != nil {
		return BackupCheck{ID: "crl_consistency", Status: "fail", Message: "revoked.json.bak 严格解码失败", Detail: errBak.Error()}, nil, false
	}
	mainIDs := make([]string, 0, len(mainStore.Revoked))
	for _, r := range mainStore.Revoked {
		mainIDs = append(mainIDs, r.NodeID)
	}
	bakIDs := make([]string, 0, len(bakStore.Revoked))
	for _, r := range bakStore.Revoked {
		bakIDs = append(bakIDs, r.NodeID)
	}
	slices.Sort(mainIDs)
	slices.Sort(bakIDs)
	if !slices.Equal(mainIDs, bakIDs) {
		return BackupCheck{
			ID:      "crl_consistency",
			Status:  "fail",
			Message: "revoked.json 与 revoked.json.bak 的已吊销节点集合不一致",
			Detail:  fmt.Sprintf("revoked.json=%d 条, revoked.json.bak=%d 条", len(mainIDs), len(bakIDs)),
		}, nil, false
	}
	return BackupCheck{
		ID:      "crl_consistency",
		Status:  "pass",
		Message: fmt.Sprintf("吊销列表 (revoked.json 与 .bak) 严格解码及集合一致性校验通过（已吊销 %d 个节点）", len(mainIDs)),
	}, mainIDs, true
}

func checkBackupClusterStateTargets(
	fileData map[string][]byte,
	kind string,
	trust *RootTrust,
	revokedIDs []string,
	crlOK bool,
	now time.Time,
) (BackupCheck, *ClusterState, bool, []StaticCleanup) {
	stateRel := filepath.Join("agent", "cluster_state.json")
	specRel := filepath.Join("agent", "spec.json")
	rawState, hasState := fileData[stateRel]
	rawCleanup, hasCleanup := fileData["static-cleanup.json"]

	var cleanupRows []StaticCleanup
	if hasCleanup {
		if err := json.Unmarshal(rawCleanup, &cleanupRows); err != nil {
			return BackupCheck{ID: "cluster_state_targets", Status: "fail", Message: "static-cleanup.json 解析失败"}, nil, false, nil
		}
	}

	if kind == BackupKindLeave && hasCleanup && !hasState {
		return BackupCheck{
			ID:      "cluster_state_targets",
			Status:  "skipped",
			Message: "退群备份已按静态凭据隔离策略剥离 agent/cluster_state.json 与 agent/spec.json（已保留 static-cleanup.json）",
		}, nil, true, cleanupRows
	}

	if !hasState {
		return BackupCheck{ID: "cluster_state_targets", Status: "fail", Message: "缺少集群状态文件 agent/cluster_state.json"}, nil, false, cleanupRows
	}
	if trust == nil || !crlOK {
		return BackupCheck{ID: "cluster_state_targets", Status: "fail", Message: "因 root_trust 或 CRL 校验未通过，无法校验集群状态目标授权"}, nil, false, cleanupRows
	}

	var st ClusterState
	if err := json.Unmarshal(rawState, &st); err != nil || st.ClusterID == "" || st.Nodes == nil {
		return BackupCheck{ID: "cluster_state_targets", Status: "fail", Message: "agent/cluster_state.json 解析失败或缺少核心字段"}, nil, false, cleanupRows
	}
	if st.ClusterID != trust.ClusterID {
		return BackupCheck{ID: "cluster_state_targets", Status: "fail", Message: "agent/cluster_state.json 的 cluster_id 与 root_trust.json 不一致"}, &st, false, cleanupRows
	}
	if err := ValidateStoredTargets(st, *trust, revokedIDs); err != nil {
		return BackupCheck{ID: "cluster_state_targets", Status: "fail", Message: "集群成员已签名目标授权校验失败", Detail: err.Error()}, &st, false, cleanupRows
	}
	// Also enforce `now`-aware signature verification for every active non-revoked node.
	migrating := !trust.ControlKeysReady
	for id, rec := range st.Nodes {
		if rec.LeaseState == LeaseRemoved || rec.LeaseState == LeaseDraining {
			continue
		}
		if _, deleted := st.DeletedNodeIDs[id]; deleted {
			continue
		}
		if _, blocked := slices.BinarySearch(revokedIDs, id); blocked {
			continue
		}
		if err := verifyNodeSpecSignature(rec.DesiredSpec, trust.CACertPEM, now, migrating); err != nil {
			return BackupCheck{
				ID:      "cluster_state_targets",
				Status:  "fail",
				Message: fmt.Sprintf("节点 %s 目标签名在当前校对时间无效", rec.NodeName),
				Detail:  err.Error(),
			}, &st, false, cleanupRows
		}
	}

	rawSpec, hasSpec := fileData[specRel]
	if !hasSpec {
		return BackupCheck{ID: "cluster_state_targets", Status: "fail", Message: "缺少控制机目标文件 agent/spec.json"}, &st, false, cleanupRows
	}
	var agentSpec NodeSpec
	if err := json.Unmarshal(rawSpec, &agentSpec); err != nil {
		return BackupCheck{ID: "cluster_state_targets", Status: "fail", Message: "agent/spec.json 解析失败"}, &st, false, cleanupRows
	}
	if agentSpec.ClusterID != trust.ClusterID || agentSpec.NodeID != trust.NodeID || (trust.NodeName != "" && agentSpec.NodeName != trust.NodeName) {
		return BackupCheck{ID: "cluster_state_targets", Status: "fail", Message: "agent/spec.json 节点身份与 root_trust.json 不一致"}, &st, false, cleanupRows
	}
	if err := verifyNodeSpecSignature(agentSpec, trust.CACertPEM, now, migrating); err != nil {
		return BackupCheck{ID: "cluster_state_targets", Status: "fail", Message: "agent/spec.json 签名校验失败", Detail: err.Error()}, &st, false, cleanupRows
	}
	if err := agentSpec.CheckGeneration(trust.AcceptedGen, trust.AcceptedHash); err != nil {
		return BackupCheck{ID: "cluster_state_targets", Status: "fail", Message: "agent/spec.json 代数或摘要与 root_trust AcceptedGen/AcceptedHash 冲突", Detail: err.Error()}, &st, false, cleanupRows
	}
	if agentSpec.DesiredGen > st.SpecGen {
		return BackupCheck{ID: "cluster_state_targets", Status: "fail", Message: "agent/spec.json 代数高于 cluster_state.json 的 spec_gen"}, &st, false, cleanupRows
	}

	managed := ManagedRecords(st, revokedIDs)
	return BackupCheck{
		ID:      "cluster_state_targets",
		Status:  "pass",
		Message: fmt.Sprintf("集群状态、成员已签名目标与控制机 agent/spec.json 校验通过（%d 个在册节点，spec_gen=%d）", len(managed), st.SpecGen),
	}, &st, false, cleanupRows
}

func checkBackupSpecHistoryChain(fileData map[string][]byte, clusterID string, currentSpec *ClusterSpec) (BackupCheck, int) {
	prefix := "spec-history" + string(os.PathSeparator)
	var nums []uint64
	byNum := make(map[uint64][]byte)
	for rel, data := range fileData {
		rest, ok := strings.CutPrefix(rel, prefix)
		if !ok {
			continue
		}
		if strings.ContainsRune(rest, os.PathSeparator) || !strings.HasSuffix(rest, ".json") {
			return BackupCheck{ID: "spec_history_chain", Status: "fail", Message: "spec-history 包含非法修订文件: " + rel}, 0
		}
		numStr := strings.TrimSuffix(rest, ".json")
		num, err := strconv.ParseUint(numStr, 10, 64)
		if err != nil || num == 0 || rest != fmt.Sprintf("%d.json", num) {
			return BackupCheck{ID: "spec_history_chain", Status: "fail", Message: "spec-history 修订文件名非法: " + rel}, 0
		}
		nums = append(nums, num)
		byNum[num] = data
	}
	if len(nums) == 0 {
		return BackupCheck{
			ID:      "spec_history_chain",
			Status:  "skipped",
			Message: "备份不含 spec-history 修订历史（尚未归档声明式配置历史）",
		}, 0
	}
	if clusterID == "" {
		return BackupCheck{ID: "spec_history_chain", Status: "fail", Message: "缺少有效集群 ID，无法核验 spec-history 归属"}, len(nums)
	}
	slices.Sort(nums)
	for i, n := range nums {
		want := uint64(i + 1)
		if n != want {
			return BackupCheck{
				ID:      "spec_history_chain",
				Status:  "fail",
				Message: fmt.Sprintf("spec-history 修订编号不连续（期望 %d，实际 %d）", want, n),
			}, len(nums)
		}
	}

	var prev backupSpecRevision
	for i, n := range nums {
		var r backupSpecRevision
		if err := decodeStrictBackupJSON(byNum[n], &r); err != nil {
			return BackupCheck{
				ID:      "spec_history_chain",
				Status:  "fail",
				Message: fmt.Sprintf("spec-history/%d.json 严格解码失败", n),
				Detail:  err.Error(),
			}, len(nums)
		}
		// Evaluate checksum before ValidateAndDefaultClusterSpec mutates r.Spec.
		if r.Version != 1 || r.ClusterID != clusterID || r.Revision != n || r.Previous != n-1 ||
			r.Checksum == "" || r.Checksum != r.checksum() ||
			r.NodeCount != len(r.Nodes) || r.SubCount != len(r.Routes) {
			return BackupCheck{
				ID:      "spec_history_chain",
				Status:  "fail",
				Message: fmt.Sprintf("spec-history/%d.json 完整性、校验和或集群归属验证失败", n),
			}, len(nums)
		}
		if err := ValidateAndDefaultClusterSpec(&r.Spec); err != nil || SpecDigest(r.Spec) != r.Digest {
			return BackupCheck{
				ID:      "spec_history_chain",
				Status:  "fail",
				Message: fmt.Sprintf("spec-history/%d.json 声明内容或 spec_digest 校验失败", n),
			}, len(nums)
		}
		if i > 0 {
			if r.Before != prev.Digest {
				return BackupCheck{
					ID:      "spec_history_chain",
					Status:  "fail",
					Message: fmt.Sprintf("spec-history 哈希链断裂（修订 %d 的 before 与修订 %d 的 spec_digest 不一致）", n, n-1),
				}, len(nums)
			}
			if r.Gen < prev.Gen {
				return BackupCheck{
					ID:      "spec_history_chain",
					Status:  "fail",
					Message: fmt.Sprintf("spec-history 代数非单调递增（修订 %d gen=%d < 修订 %d gen=%d）", n, r.Gen, n-1, prev.Gen),
				}, len(nums)
			}
		}
		prev = r
	}

	if _, hasClusterYAML := fileData["cluster.yaml"]; !hasClusterYAML {
		return BackupCheck{
			ID:      "spec_history_chain",
			Status:  "fail",
			Message: "存在 spec-history 修订历史但备份缺少 cluster.yaml",
		}, len(nums)
	}
	if currentSpec != nil && prev.Digest != SpecDigest(*currentSpec) {
		return BackupCheck{
			ID:      "spec_history_chain",
			Status:  "fail",
			Message: fmt.Sprintf("最新修订 spec-history/%d.json 的 spec_digest 与当前 cluster.yaml 不一致", prev.Revision),
		}, len(nums)
	}
	return BackupCheck{
		ID:      "spec_history_chain",
		Status:  "pass",
		Message: fmt.Sprintf("声明修订历史链校验通过（连续 1..%d 共 %d 个修订，哈希链与最新 cluster.yaml 一致）", len(nums), len(nums)),
	}, len(nums)
}

func checkBackupClusterDeclaration(fileData map[string][]byte, manifest *BackupManifest) (BackupCheck, *ClusterSpec, string) {
	raw, ok := fileData["cluster.yaml"]
	if !ok {
		return BackupCheck{
			ID:      "cluster_declaration",
			Status:  "skipped",
			Message: "备份不含 cluster.yaml（尚未应用集群声明式配置）",
		}, nil, ""
	}
	spec, err := ParseClusterSpec(raw)
	if err != nil {
		return BackupCheck{
			ID:      "cluster_declaration",
			Status:  "fail",
			Message: "cluster.yaml 解析或 schema 校验失败",
			Detail:  err.Error(),
		}, nil, ""
	}
	extPath := ""
	if credsFile := strings.TrimSpace(spec.SubStore.CredentialsFile); credsFile != "" && filepath.Clean(credsFile) != DefaultCredsFile {
		extPath = filepath.Clean(credsFile)
	} else if manifest != nil && strings.TrimSpace(manifest.ExternalCredentialsFile) != "" {
		extPath = filepath.Clean(strings.TrimSpace(manifest.ExternalCredentialsFile))
	}
	if extPath != "" {
		return BackupCheck{
			ID:      "cluster_declaration",
			Status:  "warn",
			Message: fmt.Sprintf("cluster.yaml 校验通过（%d 条订阅），但引用了 mesh/ 之外的外部 Sub-Store 凭据文件，须单独归档", len(spec.Subscriptions)),
			Detail:  "external credentialsFile: " + extPath,
		}, &spec, extPath
	}
	return BackupCheck{
		ID:      "cluster_declaration",
		Status:  "pass",
		Message: fmt.Sprintf("cluster.yaml 解析与 schema 校验通过（%d 条订阅）", len(spec.Subscriptions)),
	}, &spec, ""
}

func checkBackupTokensAndSubStore(fileData map[string][]byte, now time.Time, art *verifiedBackupArtifacts) BackupCheck {
	var validated []string
	var warnings []string

	if rawTokens, ok := fileData["tokens.json"]; ok {
		var ts TokenStore
		if err := json.Unmarshal(rawTokens, &ts); err != nil {
			return BackupCheck{ID: "tokens_and_substore", Status: "fail", Message: "tokens.json 解析失败"}
		}
		seen := make(map[string]bool, len(ts.Tokens))
		for _, rec := range ts.Tokens {
			if rec.ID == "" || seen[rec.ID] || rec.SecretHash == "" || rec.UsedCount < 0 || rec.MaxUses < 0 {
				return BackupCheck{ID: "tokens_and_substore", Status: "fail", Message: "tokens.json 包含重复或无效的令牌记录"}
			}
			seen[rec.ID] = true
			if rec.Status(now) == "active" {
				art.activeTokens = append(art.activeTokens, rec.PublicView(now))
			}
		}
		validated = append(validated, fmt.Sprintf("tokens.json(%d 条记录)", len(ts.Tokens)))
	} else {
		warnings = append(warnings, "备份缺少 tokens.json")
	}

	if rawCreds, ok := fileData["substore.secret.yaml"]; ok {
		creds, err := ParseSubStoreCredentials(rawCreds)
		if err != nil {
			return BackupCheck{
				ID:      "tokens_and_substore",
				Status:  "fail",
				Message: "substore.secret.yaml 校验失败",
				Detail:  err.Error(),
			}
		}
		validated = append(validated, fmt.Sprintf("substore.secret.yaml(%d 个后端)", len(creds.Backends)))
	}

	metaRel := filepath.Join("subscriptions", "meta.json")
	if rawMeta, ok := fileData[metaRel]; ok {
		var meta map[string]SubPushMeta
		if err := json.Unmarshal(rawMeta, &meta); err != nil {
			return BackupCheck{ID: "tokens_and_substore", Status: "fail", Message: "subscriptions/meta.json 解析失败"}
		}
		validated = append(validated, fmt.Sprintf("subscriptions/meta.json(%d 条订阅)", len(meta)))
	}

	if len(warnings) > 0 {
		msg := strings.Join(warnings, "；")
		if len(validated) > 0 {
			msg += "；已校验: " + strings.Join(validated, ", ")
		}
		return BackupCheck{ID: "tokens_and_substore", Status: "warn", Message: msg}
	}
	return BackupCheck{
		ID:      "tokens_and_substore",
		Status:  "pass",
		Message: "令牌与 Sub-Store 配置校验通过: " + strings.Join(validated, ", "),
	}
}

func checkBackupStaticVault(fileData map[string][]byte, manifest *BackupManifest, clusterID string) (BackupCheck, bool) {
	rawVault, hasVault := fileData[staticVaultFile]
	rawKey, hasKey := fileData[StaticVaultKey]
	rawStaticKey, hasStaticKey := fileData[StaticKeyFile]
	manifestIncludes := manifest != nil && manifest.IncludesStaticSecrets

	if !manifestIncludes && !hasVault && !hasKey {
		if hasStaticKey {
			return BackupCheck{
				ID:      "static_vault",
				Status:  "fail",
				Message: "备份未启用静态凭据包含策略却存在 static.key",
			}, false
		}
		return BackupCheck{
			ID:      "static_vault",
			Status:  "skipped",
			Message: "静态凭据库 (static-vault.json / static-vault.key / static.key) 已按默认隔离策略排除",
		}, false
	}

	if !hasVault {
		if manifestIncludes {
			return BackupCheck{ID: "static_vault", Status: "fail", Message: "清单声明包含静态凭据库 (includes_static_secrets=true)，但缺少 static-vault.json"}, false
		}
		return BackupCheck{ID: "static_vault", Status: "fail", Message: "存在 static-vault.key 但缺少 static-vault.json"}, false
	}
	if clusterID == "" {
		return BackupCheck{ID: "static_vault", Status: "fail", Message: "缺少有效集群 ID，无法构建静态凭据库解密 AAD"}, false
	}
	if !hasKey || len(rawKey) != 32 {
		return BackupCheck{ID: "static_vault", Status: "fail", Message: "缺少有效的 32 字节 static-vault.key，无法解密静态凭据库"}, false
	}
	var env vaultEnvelope
	if err := json.Unmarshal(rawVault, &env); err != nil || len(env.Sealed) == 0 {
		return BackupCheck{ID: "static_vault", Status: "fail", Message: "static-vault.json 损坏或为未加密明文格式"}, false
	}
	block, err := aes.NewCipher(rawKey)
	if err != nil {
		return BackupCheck{ID: "static_vault", Status: "fail", Message: "初始化静态凭据库 AES 密钥失败"}, false
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return BackupCheck{ID: "static_vault", Status: "fail", Message: "初始化静态凭据库 AES-GCM 失败"}, false
	}
	aad := []byte("xrayctl/static-vault/v1|" + clusterID)
	plaintext, err := box.Open(nil, nil, env.Sealed, aad)
	if err != nil {
		return BackupCheck{ID: "static_vault", Status: "fail", Message: "静态凭据库 AES-GCM 解密认证失败（密钥不匹配、内容损坏或集群 ID 不符）"}, false
	}
	defer clear(plaintext)

	if len(plaintext) > MaxMeshStateFileSize {
		return BackupCheck{ID: "static_vault", Status: "fail", Message: "静态凭据库明文大小超出安全上限"}, false
	}
	var v staticVault
	if err := json.Unmarshal(plaintext, &v); err != nil || v.Cluster != clusterID || v.Secrets == nil || v.Members == nil {
		return BackupCheck{ID: "static_vault", Status: "fail", Message: "静态凭据库结构损坏或所属集群 ID 不一致"}, false
	}
	secretCount := len(v.Secrets)
	memberCount := len(v.Members)
	clear(v.Secrets)
	for id, m := range v.Members {
		clear(m.Key)
		clear(m.Box)
		v.Members[id] = m
	}
	clear(v.Members)

	if hasStaticKey {
		if len(rawStaticKey) != 32 {
			return BackupCheck{ID: "static_vault", Status: "fail", Message: "备份中的 static.key 长度无效（须为 32 字节 X25519 私钥）"}, false
		}
		if _, err := ecdh.X25519().NewPrivateKey(rawStaticKey); err != nil {
			return BackupCheck{ID: "static_vault", Status: "fail", Message: "备份中的 static.key 无法解析为有效 X25519 私钥"}, false
		}
	}

	if !manifestIncludes {
		return BackupCheck{
			ID:      "static_vault",
			Status:  "warn",
			Message: fmt.Sprintf("静态凭据库 AES-GCM 解密通过（%d 条凭据，%d 个成员绑定），但清单未标记 includes_static_secrets=true", secretCount, memberCount),
		}, true
	}
	return BackupCheck{
		ID:      "static_vault",
		Status:  "pass",
		Message: fmt.Sprintf("静态凭据库 AES-GCM 解密与集群归属校验通过（%d 条凭据，%d 个成员绑定）", secretCount, memberCount),
	}, true
}

// --- Restore Scope Preview ---

const (
	HostStateClean                      = "clean_host"
	HostStateStandaloneNode             = "standalone_node"
	HostStateSameClusterCP              = "same_cluster_cp"
	HostStateDifferentClusterConflict   = "different_cluster_conflict"
	HostStatePendingTransactionConflict = "pending_transaction_conflict"
)

// HashEndpointSecret returns a deterministic 16-char hex digest of sensitive
// Control-over-REALITY parameters (PublicKey, ShortID, ControlUUID) so restore
// previews can compare endpoints without ever emitting raw secrets.
func HashEndpointSecret(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("xrayctl/endpoint-hash/v1|" + s))
	return hex.EncodeToString(sum[:8])
}

// HostEndpointSummary holds redacted endpoint parameters for safe comparison.
type HostEndpointSummary struct {
	Host            string `json:"host,omitempty"`
	Port            int    `json:"port,omitempty"`
	SNI             string `json:"sni,omitempty"`
	PublicKeyHash   string `json:"public_key_hash,omitempty"`
	ShortIDHash     string `json:"short_id_hash,omitempty"`
	ControlUUIDHash string `json:"control_uuid_hash,omitempty"`
}

// HostRestoreContext captures read-only facts about the target host for
// PreviewBackupRestore.
type HostRestoreContext struct {
	HasStandaloneNode bool                       `json:"has_standalone_node"`
	HasMeshState      bool                       `json:"has_mesh_state"`
	IsControlPlane    bool                       `json:"is_control_plane"`
	ClusterID         string                     `json:"cluster_id,omitempty"`
	NodeID            string                     `json:"node_id,omitempty"`
	NodeName          string                     `json:"node_name,omitempty"`
	Endpoint          *HostEndpointSummary       `json:"endpoint,omitempty"`
	LiveRevokedIDs    []string                   `json:"live_revoked_ids,omitempty"`
	LiveRevokedErr    string                     `json:"live_revoked_err,omitempty"`
	LiveTokens        map[string]TokenPublicView `json:"-"`
	LiveRoles         map[string]string          `json:"-"`
	LiveRolePins      map[string]string          `json:"-"`
	LiveDrainedNodes  map[string]bool            `json:"-"`
	LiveAuthErr       error                      `json:"-"`
	PendingFiles      []string                   `json:"pending_files,omitempty"`
	LiveSpecGen       uint64                     `json:"live_spec_gen,omitempty"`
	HasLocalStaticKey bool                       `json:"has_local_static_key,omitempty"`
	HasLocalVault     bool                       `json:"has_local_vault,omitempty"`
}

// EndpointComparison compares the backup's ControlPlanes[0] against the host's
// current Xray endpoint summary without exposing raw credentials.
type EndpointComparison struct {
	Available        bool                 `json:"available"`
	Matches          bool                 `json:"matches"`
	BackupEndpoint   *HostEndpointSummary `json:"backup_endpoint,omitempty"`
	HostEndpoint     *HostEndpointSummary `json:"host_endpoint,omitempty"`
	MismatchedFields []string             `json:"mismatched_fields,omitempty"`
	Note             string               `json:"note,omitempty"`
}

// CRLAntiRollbackCheck compares the backup's CRL against the live host CRL on
// same-cluster control planes to prevent resurrecting revoked members.
type CRLAntiRollbackCheck struct {
	Checked              bool     `json:"checked"`
	Safe                 bool     `json:"safe"`
	BackupRevokedCount   int      `json:"backup_revoked_count"`
	LiveRevokedCount     int      `json:"live_revoked_count,omitempty"`
	NewerLiveRevocations []string `json:"newer_live_revocations,omitempty"`
	Error                string   `json:"error,omitempty"`
}

// RestoreComponent describes a verified component present in the backup.
type RestoreComponent struct {
	Name        string   `json:"name"`
	Category    string   `json:"category"`
	Files       []string `json:"files,omitempty"`
	Description string   `json:"description"`
}

// RestoreExclusion describes state intentionally excluded from or absent in the backup.
type RestoreExclusion struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
	Impact string `json:"impact"`
}

// RestoreImpactedMember describes one cluster member affected by restoring this backup.
type RestoreImpactedMember struct {
	NodeID           string     `json:"node_id"`
	NodeName         string     `json:"node_name"`
	Role             string     `json:"role"`
	LeaseState       LeaseState `json:"lease_state"`
	IsControlPlane   bool       `json:"is_control_plane,omitempty"`
	HasStaticTargets bool       `json:"has_static_targets,omitempty"`
	Drained          bool       `json:"drained,omitempty"`
	Note             string     `json:"note,omitempty"`
}

// BackupRestorePreview is the complete read-only restore scope, conflict, and
// anti-rollback assessment produced by PreviewBackupRestore.
type BackupRestorePreview struct {
	Verified             bool                    `json:"verified"`
	SafeToRestore        bool                    `json:"safe_to_restore"`
	BackupName           string                  `json:"backup_name"`
	BackupDir            string                  `json:"backup_dir"`
	BackupKind           string                  `json:"backup_kind,omitempty"`
	ClusterID            string                  `json:"cluster_id,omitempty"`
	NodeID               string                  `json:"node_id,omitempty"`
	NodeName             string                  `json:"node_name,omitempty"`
	PreviewedAt          time.Time               `json:"previewed_at"`
	HostState            string                  `json:"host_state"`
	VerifyReport         BackupVerifyReport      `json:"verify_report"`
	EndpointComparison   EndpointComparison      `json:"endpoint_comparison"`
	CRLAntiRollback      CRLAntiRollbackCheck    `json:"crl_anti_rollback"`
	NewerLiveRevocations []string                `json:"newer_live_revocations,omitempty"`
	RestorableComponents []RestoreComponent      `json:"restorable_components,omitempty"`
	ExcludedOrMissing    []RestoreExclusion      `json:"excluded_or_missing,omitempty"`
	ImpactedMembers      []RestoreImpactedMember `json:"impacted_members,omitempty"`
	Conflicts            []string                `json:"conflicts,omitempty"`
	Warnings             []string                `json:"warnings,omitempty"`
	RequiredSteps        []string                `json:"required_steps,omitempty"`
}

// PreviewBackupRestore verifies backupDir and produces a read-only restore
// scope, host conflict, endpoint compatibility, and CRL anti-rollback preview.
func PreviewBackupRestore(backupDir string, host HostRestoreContext, now time.Time) BackupRestorePreview {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	verifyRep, art := verifyBackupDirInternal(backupDir, now)
	preview := BackupRestorePreview{
		Verified:     verifyRep.OK,
		BackupName:   verifyRep.BackupName,
		BackupDir:    verifyRep.BackupDir,
		BackupKind:   verifyRep.Kind,
		ClusterID:    verifyRep.Summary.ClusterID,
		NodeID:       verifyRep.Summary.NodeID,
		NodeName:     verifyRep.Summary.NodeName,
		PreviewedAt:  now,
		VerifyReport: verifyRep,
	}

	// Sanitize host pending files list.
	var pending []string
	for _, f := range host.PendingFiles {
		if clean := SanitizeMessage(strings.TrimSpace(f)); clean != "" {
			pending = append(pending, clean)
		}
	}
	slices.Sort(pending)
	pending = slices.Compact(pending)

	// Classify host state.
	switch {
	case len(pending) > 0:
		preview.HostState = HostStatePendingTransactionConflict
		preview.Conflicts = append(preview.Conflicts,
			fmt.Sprintf("宿主机存在未决事务文件 (%s)，恢复前须先完成或清理未决事务", strings.Join(pending, ", ")))
	case host.HasMeshState:
		if host.IsControlPlane && host.ClusterID != "" && preview.ClusterID != "" && host.ClusterID == preview.ClusterID {
			preview.HostState = HostStateSameClusterCP
			if host.NodeID != "" && preview.NodeID != "" && host.NodeID != preview.NodeID {
				preview.Conflicts = append(preview.Conflicts,
					fmt.Sprintf("宿主机同集群控制机 NodeID (%s) 与备份控制机 NodeID (%s) 不一致", SanitizeMessage(host.NodeID), preview.NodeID))
			}
		} else {
			preview.HostState = HostStateDifferentClusterConflict
			switch {
			case host.ClusterID != "" && preview.ClusterID != "" && host.ClusterID != preview.ClusterID:
				preview.Conflicts = append(preview.Conflicts,
					fmt.Sprintf("宿主机当前属于另一集群 (%s)，与备份集群 (%s) 冲突", SanitizeMessage(host.ClusterID), preview.ClusterID))
			case !host.IsControlPlane && host.ClusterID != "":
				preview.Conflicts = append(preview.Conflicts,
					fmt.Sprintf("宿主机当前为非控制机成员节点 (%s / %s)，禁止直接覆盖为控制机备份", SanitizeMessage(host.NodeName), SanitizeMessage(host.ClusterID)))
			default:
				preview.Conflicts = append(preview.Conflicts,
					"宿主机已存在集群状态目录且身份无法与该控制机备份对齐，恢复前须先确认或清理现有集群状态")
			}
		}
	case host.HasStandaloneNode:
		preview.HostState = HostStateStandaloneNode
	default:
		preview.HostState = HostStateClean
	}

	if !verifyRep.OK {
		preview.Conflicts = append([]string{"受控备份未通过离线完整性校验，拒绝生成可执行恢复方案"}, preview.Conflicts...)
		preview.RequiredSteps = []string{
			"先排查并修复 backup verify 报告的全部失败项，或改用其他已通过校验的受控备份",
		}
		preview.SafeToRestore = false
		return sanitizeRestorePreview(preview)
	}

	// Endpoint comparison (ControlPlanes[0] vs host standalone/current endpoint).
	preview.EndpointComparison = buildEndpointComparison(art, host)
	if !preview.EndpointComparison.Available {
		preview.Warnings = append(preview.Warnings, preview.EndpointComparison.Note)
	} else if !preview.EndpointComparison.Matches {
		preview.Warnings = append(preview.Warnings, preview.EndpointComparison.Note)
	}

	// CRL anti-rollback check when target host belongs to the same cluster.
	preview.CRLAntiRollback = buildCRLAntiRollback(art.revokedIDs, host, preview.ClusterID)
	preview.NewerLiveRevocations = slices.Clone(preview.CRLAntiRollback.NewerLiveRevocations)
	if preview.CRLAntiRollback.Checked && !preview.CRLAntiRollback.Safe {
		if preview.CRLAntiRollback.Error != "" {
			preview.Conflicts = append(preview.Conflicts,
				"无法读取宿主机现行 revoked.json，无法完成 CRL 防回滚核对: "+preview.CRLAntiRollback.Error)
		} else if len(preview.NewerLiveRevocations) > 0 {
			preview.Conflicts = append(preview.Conflicts,
				fmt.Sprintf("CRL 防回滚拦截：宿主机现行吊销列表包含 %d 个备份之后新增的已吊销节点 (%s)，直接覆盖将导致已吊销节点复活",
					len(preview.NewerLiveRevocations), strings.Join(preview.NewerLiveRevocations, ", ")))
		}
	}

	if preview.HostState == HostStateSameClusterCP {
		if host.LiveAuthErr != nil || host.LiveTokens == nil || host.LiveRoles == nil {
			preview.Conflicts = append(preview.Conflicts, "无法核实宿主机现行入群令牌或角色授权，禁止覆盖授权状态")
		} else {
			for _, old := range art.activeTokens {
				live, ok := host.LiveTokens[old.ID]
				if !ok || live.Status != "active" || live.UsedCount > old.UsedCount {
					preview.Conflicts = append(preview.Conflicts, "备份中的入群令牌已撤销、失效、移除或使用次数已增加，禁止恢复旧令牌")
					break
				}
			}
			rolesChanged := !maps.Equal(host.LiveRolePins, art.trust.MemberRoles)
			if art.clusterState != nil {
				for _, rec := range ManagedRecords(*art.clusterState, art.revokedIDs) {
					if host.LiveRoles[rec.NodeID] != rec.Role {
						rolesChanged = true
						break
					}
				}
			}
			if rolesChanged {
				preview.Conflicts = append(preview.Conflicts, "备份角色授权与现行成员或角色不一致，须先核对并保留最新授权")
			}
			if !maps.Equal(host.LiveDrainedNodes, art.trust.DrainedNodes) {
				preview.Conflicts = append(preview.Conflicts, "备份与现行维护排空授权不一致，禁止覆盖现行排空或解除排空决定")
			}
		}
	}

	// Spec generation rollback warning on same-cluster host.
	if preview.HostState == HostStateSameClusterCP && host.LiveSpecGen > 0 && art.clusterState != nil && host.LiveSpecGen > art.clusterState.SpecGen {
		preview.Warnings = append(preview.Warnings,
			fmt.Sprintf("宿主机当前集群代数 (spec_gen=%d) 高于备份代数 (spec_gen=%d)，成员将拒绝较旧代数目标直至重新提交更高代数", host.LiveSpecGen, art.clusterState.SpecGen))
	}

	if art.leaveSanitized {
		preview.Warnings = append(preview.Warnings,
			"该退群备份已剥离 agent/cluster_state.json 与 agent/spec.json，仅可用于恢复集群 CA、吊销列表、声明配置与历史，无法直接恢复成员拓扑快照")
	}
	if art.externalCreds != "" {
		preview.Warnings = append(preview.Warnings,
			fmt.Sprintf("cluster.yaml 引用了外部 Sub-Store 凭据文件 (%s)，该文件不在受控备份目录内", art.externalCreds))
	}

	// Restorable components and excluded/missing inventory.
	preview.RestorableComponents = buildRestorableComponents(art)
	preview.ExcludedOrMissing = buildRestoreExclusions(art)

	// Impacted members from cluster_state.json.
	preview.ImpactedMembers = buildImpactedMembers(art, preview.EndpointComparison.Matches)
	hasStaticMembers := slices.ContainsFunc(preview.ImpactedMembers, func(m RestoreImpactedMember) bool {
		return m.HasStaticTargets
	})
	if hasStaticMembers && !art.hasStaticVault {
		preview.Warnings = append(preview.Warnings,
			"备份中存在分配了静态上游的成员，但本次备份不含 static-vault，恢复后须在 offlineGrace 到期前重新导入静态凭据并绑定 static.key")
	}

	// Required manual steps checklist.
	preview.RequiredSteps = buildRestoreRequiredSteps(preview, art, host, hasStaticMembers)

	preview.SafeToRestore = preview.Verified && len(preview.Conflicts) == 0
	return sanitizeRestorePreview(preview)
}

func buildEndpointComparison(art verifiedBackupArtifacts, host HostRestoreContext) EndpointComparison {
	var backupCP *ControlPlaneEndpoint
	if art.agentID != nil && len(art.agentID.ControlPlanes) > 0 {
		cp := art.agentID.ControlPlanes[0]
		backupCP = &cp
	} else if art.clusterState != nil && len(art.clusterState.ControlPlanes) > 0 {
		cp := art.clusterState.ControlPlanes[0]
		backupCP = &cp
	}
	if backupCP == nil {
		return EndpointComparison{
			Available: false,
			Matches:   false,
			Note:      "备份中缺少 ControlPlanes[0] 控制隧道入口参数，无法与宿主机比对",
		}
	}
	backupSummary := &HostEndpointSummary{
		Host:            SanitizeMessage(backupCP.Host),
		Port:            backupCP.Port,
		SNI:             SanitizeMessage(backupCP.SNI),
		PublicKeyHash:   HashEndpointSecret(backupCP.PublicKey),
		ShortIDHash:     HashEndpointSecret(backupCP.ShortID),
		ControlUUIDHash: HashEndpointSecret(backupCP.ControlUUID),
	}
	if host.Endpoint == nil {
		return EndpointComparison{
			Available:      false,
			Matches:        false,
			BackupEndpoint: backupSummary,
			Note:           fmt.Sprintf("当前宿主机未检测到活动 Xray 单机部署；恢复前须先部署匹配控制隧道入口 %s:%d (SNI=%s) 与 REALITY 参数的 Xray 配置，否则现网成员无法自动重连", backupSummary.Host, backupSummary.Port, backupSummary.SNI),
		}
	}
	hostSummary := &HostEndpointSummary{
		Host:            SanitizeMessage(host.Endpoint.Host),
		Port:            host.Endpoint.Port,
		SNI:             SanitizeMessage(host.Endpoint.SNI),
		PublicKeyHash:   SanitizeMessage(host.Endpoint.PublicKeyHash),
		ShortIDHash:     SanitizeMessage(host.Endpoint.ShortIDHash),
		ControlUUIDHash: SanitizeMessage(host.Endpoint.ControlUUIDHash),
	}
	var mismatched []string
	if backupSummary.Host != hostSummary.Host {
		mismatched = append(mismatched, "host")
	}
	if backupSummary.Port != hostSummary.Port {
		mismatched = append(mismatched, "port")
	}
	if backupSummary.SNI != hostSummary.SNI {
		mismatched = append(mismatched, "sni")
	}
	if backupSummary.PublicKeyHash != "" && backupSummary.PublicKeyHash != hostSummary.PublicKeyHash {
		mismatched = append(mismatched, "public_key")
	}
	if backupSummary.ShortIDHash != "" && backupSummary.ShortIDHash != hostSummary.ShortIDHash {
		mismatched = append(mismatched, "short_id")
	}
	if backupSummary.ControlUUIDHash != "" && backupSummary.ControlUUIDHash != hostSummary.ControlUUIDHash {
		mismatched = append(mismatched, "control_uuid")
	}
	if len(mismatched) == 0 {
		return EndpointComparison{
			Available:      true,
			Matches:        true,
			BackupEndpoint: backupSummary,
			HostEndpoint:   hostSummary,
			Note:           "宿主机当前 Xray 控制隧道入口参数 (Host/Port/SNI/REALITY/ControlUUID) 与备份完全一致",
		}
	}
	return EndpointComparison{
		Available:        true,
		Matches:          false,
		BackupEndpoint:   backupSummary,
		HostEndpoint:     hostSummary,
		MismatchedFields: mismatched,
		Note:             fmt.Sprintf("宿主机当前 Xray 入口与备份 ControlPlanes[0] 存在差异 (%s)；在对齐单机 Xray 隧道参数前，现网成员将无法通过 Control-over-REALITY 自动重连", strings.Join(mismatched, ", ")),
	}
}

func buildCRLAntiRollback(backupRevoked []string, host HostRestoreContext, backupClusterID string) CRLAntiRollbackCheck {
	res := CRLAntiRollbackCheck{
		BackupRevokedCount: len(backupRevoked),
		Safe:               true,
	}
	sameCluster := host.HasMeshState && host.ClusterID != "" && backupClusterID != "" && host.ClusterID == backupClusterID
	if !sameCluster {
		return res
	}
	res.Checked = true
	if strings.TrimSpace(host.LiveRevokedErr) != "" {
		res.Safe = false
		res.Error = SanitizeMessage(host.LiveRevokedErr)
		return res
	}
	backupSet := make(map[string]bool, len(backupRevoked))
	for _, id := range backupRevoked {
		backupSet[id] = true
	}
	liveSeen := make(map[string]bool, len(host.LiveRevokedIDs))
	var newer []string
	for _, id := range host.LiveRevokedIDs {
		id = SanitizeMessage(strings.TrimSpace(id))
		if id == "" || liveSeen[id] {
			continue
		}
		liveSeen[id] = true
		if !backupSet[id] {
			newer = append(newer, id)
		}
	}
	slices.Sort(newer)
	res.LiveRevokedCount = len(liveSeen)
	res.NewerLiveRevocations = newer
	res.Safe = len(newer) == 0
	return res
}

func buildRestorableComponents(art verifiedBackupArtifacts) []RestoreComponent {
	var comps []RestoreComponent
	existing := func(candidates ...string) []string {
		var out []string
		for _, c := range candidates {
			if art.files[c] {
				out = append(out, c)
			}
		}
		return out
	}

	if f := existing("ca.key.json"); len(f) > 0 {
		comps = append(comps, RestoreComponent{Name: "cluster_ca", Category: "pki", Files: f, Description: "集群 Ed25519 根 CA 证书与私钥"})
	}
	if f := existing("root_trust.json"); len(f) > 0 {
		comps = append(comps, RestoreComponent{Name: "root_trust", Category: "identity", Files: f, Description: "控制机根信任锚、成员角色与排空授权"})
	}
	if f := existing(ControlKeysFile); len(f) > 0 {
		comps = append(comps, RestoreComponent{Name: "control_keys", Category: "pki", Files: f, Description: "控制面 TLS 与 NodeSpec 专用签名密钥对"})
	}
	if f := existing("revoked.json", "revoked.json.bak"); len(f) > 0 {
		comps = append(comps, RestoreComponent{Name: "crl", Category: "pki", Files: f, Description: fmt.Sprintf("节点证书吊销列表及受控备份（%d 条吊销记录）", len(art.revokedIDs))})
	}
	if f := existing(filepath.Join("agent", "identity.json")); len(f) > 0 {
		comps = append(comps, RestoreComponent{Name: "agent_identity", Category: "identity", Files: f, Description: "控制机节点 mTLS 证书、私钥与控制面入口参数"})
	}
	if f := existing(filepath.Join("agent", "cluster_state.json"), filepath.Join("agent", "spec.json"), filepath.Join("agent", "status.json")); len(f) > 0 {
		comps = append(comps, RestoreComponent{Name: "cluster_state", Category: "state", Files: f, Description: "集群成员注册表、已签名目标与控制机状态快照"})
	}
	if f := existing("cluster.yaml"); len(f) > 0 {
		comps = append(comps, RestoreComponent{Name: "cluster_declaration", Category: "policy", Files: f, Description: "集群声明式编排配置 (cluster.yaml)"})
	}
	var histFiles []string
	prefix := "spec-history" + string(os.PathSeparator)
	for f := range art.files {
		if strings.HasPrefix(f, prefix) {
			histFiles = append(histFiles, f)
		}
	}
	if len(histFiles) > 0 {
		slices.Sort(histFiles)
		comps = append(comps, RestoreComponent{Name: "spec_history", Category: "history", Files: histFiles, Description: fmt.Sprintf("声明式配置修订历史链（%d 个修订）", len(histFiles))})
	}
	if f := existing("substore.secret.yaml"); len(f) > 0 {
		comps = append(comps, RestoreComponent{Name: "substore_credentials", Category: "substore", Files: f, Description: "内置 Sub-Store 后端私有凭据配置"})
	}
	if f := existing(filepath.Join("subscriptions", "meta.json")); len(f) > 0 {
		comps = append(comps, RestoreComponent{Name: "substore_meta", Category: "substore", Files: f, Description: "订阅推送指纹、发布保护与远端退役状态"})
	}
	if f := existing(staticVaultFile, StaticVaultKey, StaticKeyFile); len(f) > 0 {
		comps = append(comps, RestoreComponent{Name: "static_vault", Category: "static", Files: f, Description: "加密静态上游凭据库与本机密钥"})
	}
	if f := existing("local_policy.json", "tombstones.json", "sync_meta.json"); len(f) > 0 {
		comps = append(comps, RestoreComponent{Name: "local_policy_and_runtime", Category: "policy", Files: f, Description: "本机策略、下线墓碑与同步元数据"})
	}
	if f := existing("events.jsonl", SecurityAuditFile); len(f) > 0 {
		comps = append(comps, RestoreComponent{Name: "audit_logs", Category: "audit", Files: f, Description: "集群事件流与安全审计日志"})
	}
	if f := existing("static-cleanup.json"); len(f) > 0 {
		comps = append(comps, RestoreComponent{Name: "static_cleanup_record", Category: "static", Files: f, Description: "退群时记录的静态上游持有者清理台账"})
	}
	return comps
}

func buildRestoreExclusions(art verifiedBackupArtifacts) []RestoreExclusion {
	exclusions := []RestoreExclusion{
		{
			Name:   "standalone_xray_state",
			Reason: "单机部署文件 (selection.json / server.json / revisions/ / hy2) 不属于控制面备份范围",
			Impact: "须保留宿主机既有单机状态，或在恢复控制面前先部署与 ControlPlanes[0] 对齐的 Xray 入口配置",
		},
		{
			Name:   "route_observations",
			Reason: "线路观测缓存 (agent/route_observe*.json / route_observe_cache.json) 为易失遥测数据，备份有意排除",
			Impact: "恢复启动后将在下一轮本地探测与成员心跳周期自动重建，不影响业务转发",
		},
		{
			Name:   "systemd_units",
			Reason: "systemd 服务单元与 _xrayctl-mesh 系统账户归属由宿主机安装环境管理，不包含在数据备份内",
			Impact: "空白宿主机恢复须先完成二进制安装、systemd 单元部署及目录属主/权限修复",
		},
	}

	if !art.hasStaticVault {
		exclusions = append(exclusions, RestoreExclusion{
			Name:   "static_vault",
			Reason: "静态凭据库 (static-vault.json / static-vault.key / static.key) 已按默认隔离策略排除",
			Impact: "如集群配置了 staticUpstreams，恢复后须重新导入凭据并重新绑定成员 static.key（或改用 --include-static-secrets 备份）",
		})
	}
	if art.leaveSanitized {
		exclusions = append(exclusions, RestoreExclusion{
			Name:   "leave_sanitized_cluster_state",
			Reason: "控制机退群备份因存在静态上游持有者，已剥离 agent/cluster_state.json、agent/spec.json、agent/status.json 与 tombstones.json",
			Impact: "无法直接还原现网成员注册表与签名目标，成员须在控制面恢复后重新入群或重新签发目标",
		})
	}
	if art.externalCreds != "" {
		exclusions = append(exclusions, RestoreExclusion{
			Name:   "external_credentials_file",
			Reason: fmt.Sprintf("cluster.yaml 指向外部凭据文件 %s（位于 mesh/ 目录之外）", art.externalCreds),
			Impact: "恢复前须从独立安全副本还原该外部文件并确保权限为 0600，否则远端 Sub-Store 同步将失败",
		})
	}
	if !art.files["cluster.yaml"] {
		exclusions = append(exclusions, RestoreExclusion{
			Name:   "cluster_yaml",
			Reason: "备份创建时集群尚未写入 cluster.yaml",
			Impact: "恢复后将按默认拓扑运行，如需声明式编排须另行执行 mesh apply",
		})
	}
	if art.files["tokens.json"] {
		exclusions = append(exclusions, RestoreExclusion{
			Name:   "tokens_json",
			Reason: "备份中的 tokens.json 仅供授权核对，禁止还原旧入群令牌",
			Impact: "保留现行令牌库或初始化空库，按需重新签发入群令牌",
		})
	} else {
		exclusions = append(exclusions, RestoreExclusion{
			Name:   "tokens_json",
			Reason: "备份未包含 tokens.json",
			Impact: "原有未使用的加入口令将失效，恢复后须通过 mesh token create 重新签发",
		})
	}
	if !art.files["substore.secret.yaml"] && art.externalCreds == "" {
		exclusions = append(exclusions, RestoreExclusion{
			Name:   "substore_credentials",
			Reason: "备份未包含 substore.secret.yaml",
			Impact: "如需远端 Sub-Store 推送，恢复后须通过 mesh sub set 重新导入后端凭据",
		})
	}
	return exclusions
}

func buildImpactedMembers(art verifiedBackupArtifacts, endpointMatches bool) []RestoreImpactedMember {
	if art.clusterState == nil {
		return nil
	}
	records := ManagedRecords(*art.clusterState, art.revokedIDs)
	slices.SortFunc(records, func(a, b ClusterNodeRecord) int {
		if a.IsControlPlane != b.IsControlPlane {
			if a.IsControlPlane {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a.NodeName, b.NodeName); c != 0 {
			return c
		}
		return strings.Compare(a.NodeID, b.NodeID)
	})
	out := make([]RestoreImpactedMember, 0, len(records))
	for _, rec := range records {
		hasStatic := len(rec.DesiredSpec.StaticUpstreams) > 0
		var notes []string
		if rec.IsControlPlane {
			notes = append(notes, "控制机自身节点")
		} else if endpointMatches {
			notes = append(notes, "控制隧道入口参数一致，控制面恢复后可自动重连")
		} else {
			notes = append(notes, "须先对齐控制机 Control-over-REALITY 入口参数，否则该成员无法自动重连")
		}
		if hasStatic && !art.hasStaticVault {
			notes = append(notes, "静态上游租约将在 offlineGrace 到期后失效，须重新导入凭据并绑定 static.key")
		}
		if rec.MaintenanceDrain {
			notes = append(notes, "备份时处于维护排空状态 (drained=true)")
		}
		out = append(out, RestoreImpactedMember{
			NodeID:           SanitizeMessage(rec.NodeID),
			NodeName:         SanitizeMessage(rec.NodeName),
			Role:             SanitizeMessage(rec.Role),
			LeaseState:       rec.LeaseState,
			IsControlPlane:   rec.IsControlPlane,
			HasStaticTargets: hasStatic,
			Drained:          rec.MaintenanceDrain,
			Note:             strings.Join(notes, "；"),
		})
	}
	return out
}

func buildRestoreRequiredSteps(preview BackupRestorePreview, art verifiedBackupArtifacts, host HostRestoreContext, hasStaticMembers bool) []string {
	var steps []string
	if len(preview.Conflicts) > 0 {
		steps = append(steps, "先解决上述全部阻断冲突后再执行任何恢复操作（当前为只读预览，不会修改宿主机文件）")
	}
	if len(preview.NewerLiveRevocations) > 0 {
		steps = append(steps, fmt.Sprintf("先导出并合并宿主机新增的 %d 条吊销记录 (%s) 至备份 revoked.json 与 revoked.json.bak，严禁覆盖回滚 CRL",
			len(preview.NewerLiveRevocations), strings.Join(preview.NewerLiveRevocations, ", ")))
	}
	if preview.HostState == HostStateClean || !preview.EndpointComparison.Matches {
		steps = append(steps, "先确认或恢复宿主机单机 Xray 配置，使控制隧道 Host/Port/SNI/REALITY 密钥与 ControlUUID 与备份 ControlPlanes[0] 一致（或规划全网成员重新入群）")
	}
	steps = append(steps, "恢复文件前先停止控制面相关 systemd 单元（xrayctl-mesh.service、xrayctl-mesh-issuer.service、xrayctl-sync.timer）")
	steps = append(steps, "核对并保留最新成员角色与维护排空授权，确保根信任和成员状态一致，禁止恢复旧 tokens.json，按需重新签发入群令牌")
	steps = append(steps, "按 0700/0600 权限与 root/_xrayctl-mesh 属主边界恢复受控文件，切勿放宽私钥权限或引入符号链接")
	if !art.hasStaticVault && (hasStaticMembers || (art.clusterSpec != nil && len(art.clusterSpec.StaticUpstreams) > 0)) {
		steps = append(steps, "若集群启用了 staticUpstreams，恢复启动后在 offlineGrace 窗口内执行 mesh static import / bind 重新建立静态凭据库与成员绑定")
	}
	if art.externalCreds != "" {
		steps = append(steps, fmt.Sprintf("从独立安全归档恢复外部 Sub-Store 凭据文件 %s 并确认权限为 0600", art.externalCreds))
	}
	if !preview.CRLAntiRollback.Checked {
		steps = append(steps, fmt.Sprintf("人工核查在备份创建时间 (%s) 之后是否有成员被吊销，如有须在放开控制面连接前补录至 revoked.json",
			preview.VerifyReport.Summary.CreatedAt.UTC().Format(time.RFC3339)))
	}
	if preview.HostState == HostStateSameClusterCP && host.LiveSpecGen > 0 && art.clusterState != nil && host.LiveSpecGen > art.clusterState.SpecGen {
		steps = append(steps, "因备份代数低于原运行代数，恢复后须执行一次 mesh apply 推进集群代数使成员接受最新目标")
	}
	steps = append(steps, "启动控制面服务后依次执行 xrayctl doctor --cluster、xrayctl mesh nodes 与 xrayctl mesh rollout status 核验全网收敛")
	return steps
}

func sanitizeRestorePreview(p BackupRestorePreview) BackupRestorePreview {
	p.BackupName = SanitizeMessage(p.BackupName)
	p.BackupDir = SanitizeMessage(p.BackupDir)
	p.ClusterID = SanitizeMessage(p.ClusterID)
	p.NodeID = SanitizeMessage(p.NodeID)
	p.NodeName = SanitizeMessage(p.NodeName)
	p.EndpointComparison.Note = SanitizeMessage(p.EndpointComparison.Note)
	p.CRLAntiRollback.Error = SanitizeMessage(p.CRLAntiRollback.Error)
	for i := range p.Conflicts {
		p.Conflicts[i] = SanitizeMessage(p.Conflicts[i])
	}
	for i := range p.Warnings {
		p.Warnings[i] = SanitizeMessage(p.Warnings[i])
	}
	for i := range p.RequiredSteps {
		p.RequiredSteps[i] = SanitizeMessage(p.RequiredSteps[i])
	}
	for i := range p.RestorableComponents {
		p.RestorableComponents[i].Description = SanitizeMessage(p.RestorableComponents[i].Description)
	}
	for i := range p.ExcludedOrMissing {
		p.ExcludedOrMissing[i].Reason = SanitizeMessage(p.ExcludedOrMissing[i].Reason)
		p.ExcludedOrMissing[i].Impact = SanitizeMessage(p.ExcludedOrMissing[i].Impact)
	}
	for i := range p.ImpactedMembers {
		p.ImpactedMembers[i].Note = SanitizeMessage(p.ImpactedMembers[i].Note)
	}
	return p
}
