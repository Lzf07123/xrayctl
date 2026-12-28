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
