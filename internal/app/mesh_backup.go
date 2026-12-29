package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

type backupManifest struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	ReviewAt  time.Time `json:"review_at"`
	Files     []string  `json:"files"`
	Overdue   bool      `json:"review_due,omitempty"`
	Legacy    bool      `json:"legacy,omitempty"`
}

func auditBackup(statePath, action, name string) error {
	path := filepath.Join(filepath.Dir(statePath), "mesh-backup-audit.jsonl")
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		if err := writeAtomic(path, nil, 0600, false); err != nil && !os.IsExist(err) {
			return err
		}
	}
	return mesh.NewEventLog(path).Append(mesh.Event{Type: "BackupAccess", Reason: action, Message: fmt.Sprintf("%s uid=%d", name, os.Getuid())})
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
		if err := mesh.WriteFileAtomic(filepath.Join(backupDir, "static-cleanup.json"), asJSON(holders), 0600); err != nil {
			return "", err
		}
		manifest.Files = append(manifest.Files, "static-cleanup.json")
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
		if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			return "", err
		}
		if err := mesh.WriteFileAtomic(dst, data, 0600); err != nil {
			return "", fmt.Errorf("写入备份文件 %s 失败，%w", dst, err)
		}
		clear(data)
		manifest.Files = append(manifest.Files, rel)
	}
	if trust.IsControlPlane {
		manifest.Name, manifest.CreatedAt, manifest.ReviewAt = filepath.Base(backupDir), now, now.Add(30*24*time.Hour)
		if err := mesh.WriteFileAtomic(filepath.Join(backupDir, "backup-manifest.json"), asJSON(manifest), 0600); err != nil {
			return "", err
		}
		if err := auditBackup(statePath, "created", manifest.Name); err != nil {
			return "", err
		}
	}
	return backupDir, nil
}

func (rt meshRuntime) cmdBackup(action string, opts meshCLIOptions) error {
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
		stamp, ok := strings.CutPrefix(name, "mesh-leave-backup-")
		created, err := time.Parse("20060102T150405Z", stamp)
		if !ok || err != nil || destroy && name != opts.name {
			continue
		}
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || os.Geteuid() == 0 && !rootOwned(info) {
			return errors.New("灾备目录权限异常")
		}
		var m backupManifest
		data, err := mesh.ReadPrivateFileSafe(filepath.Join(path, "backup-manifest.json"), mesh.MaxMeshStateFileSize)
		if os.IsNotExist(err) && !destroy {
			m = backupManifest{Name: name, CreatedAt: created, ReviewAt: created.Add(30 * 24 * time.Hour), Legacy: true}
		} else if err != nil || json.Unmarshal(data, &m) != nil || m.Name != name || len(m.Files) == 0 || m.CreatedAt.Unix() != created.Unix() {
			return errors.New("灾备清单缺失或不符，拒绝自动删除")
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
				if rel == "." || rel == "backup-manifest.json" || slices.Contains(m.Files, rel) ||
					e.IsDir() && slices.ContainsFunc(m.Files, func(f string) bool { return strings.HasPrefix(f, rel+string(os.PathSeparator)) }) {
					return nil
				}
				return errors.New("备份包含清单外文件，拒绝删除")
			}); err != nil {
				return err
			}
			if err := auditBackup(rt.statePath, "delete_requested", name); err != nil {
				return err
			}
			if err := removeLeaveBackup(rt.statePath, path); err != nil {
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
