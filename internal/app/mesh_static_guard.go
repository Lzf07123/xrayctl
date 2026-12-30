package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

// The timer needs a persistent enablement. Its oneshot service may be idle.
func (m meshSystemd) checkStaticGuard() error {
	timer := m.inspectUnit(staticGuardTimer)
	if err := m.verifyUnitSource(timer); err != nil {
		return err
	}
	if err := m.verifyInstalledUnit(staticGuardService); err != nil {
		return err
	}
	if !timer.Active || !timer.Enabled {
		return fmt.Errorf("%s 未运行或未持久启用", staticGuardTimer)
	}
	return nil
}

// Existing v1.9 installations already have a running agent. Install the
// watchdog on explicit sync without restarting that agent or the issuer.
func (m meshSystemd) ensureStaticGuard() error {
	changed := false
	for name, content := range map[string]string{staticGuardService: staticGuardServiceText, staticGuardTimer: staticGuardTimerText} {
		path := m.unitPath(name)
		old, err := managedFile(path)
		if err == nil {
			if old != content {
				return fmt.Errorf("授权检查单元 %s 已被修改，拒绝覆盖", name)
			}
			continue
		}
		if !os.IsNotExist(err) {
			return err
		}
		if err := writeAtomic(path, []byte(content), 0644, false); err != nil {
			return err
		}
		if m.label != nil {
			if err := m.label(path); err != nil {
				return err
			}
		}
		changed = true
	}
	if !changed && m.checkStaticGuard() == nil {
		return nil
	}
	if _, err := m.ctl("daemon-reload"); err != nil {
		return err
	}
	for _, name := range []string{staticGuardTimer, staticGuardService} {
		if err := m.verifyInstalledUnit(name); err != nil {
			return err
		}
	}
	if _, err := m.ctl("enable", "--now", staticGuardTimer); err != nil {
		return err
	}
	return m.checkStaticGuard()
}

type staticSafety struct {
	ActiveUntil time.Time `json:"active_lease_until,omitzero"`
	Until       time.Time `json:"lease_until,omitzero"`
	StoppedAt   time.Time `json:"stopped_at,omitzero"`
	CleanedAt   time.Time `json:"cleaned_at,omitzero"`
	Pending     bool      `json:"pending"`
}

func loadStaticSafety(dir string) (staticSafety, error) {
	var s staticSafety
	b, err := mesh.ReadPrivateFileSafe(filepath.Join(dir, "static-safety.json"), 4096)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil || json.Unmarshal(b, &s) != nil {
		return s, errors.New("静态授权停用记录无法读取")
	}
	return s, nil
}

func updateStaticSafety(dir string, edit func(*staticSafety)) error {
	unlock, err := mesh.LockFile(filepath.Join(dir, "static-safety.lock"), 0600)
	if err != nil {
		return err
	}
	defer unlock()
	s, err := loadStaticSafety(dir)
	if err != nil {
		return err
	}
	prev := s
	edit(&s)
	if s == prev {
		return nil
	}
	return mesh.WriteFileAtomic(filepath.Join(dir, "static-safety.json"), asJSON(s), 0600)
}

func finishStaticSafety(dir string) error {
	// The heartbeat agent may be down. Discard the expired ciphertext after
	// stopping the deployment, without using the deadline to authorize startup.
	path := mesh.StaticLeasePath(dir)
	if before, err := os.Lstat(path); err == nil {
		lease, readErr := mesh.LoadStaticLease(dir)
		if readErr != nil || lease.Until <= time.Now().Unix() {
			after, err := os.Lstat(path)
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			if err == nil && os.SameFile(before, after) {
				if err := removeFile(path); err != nil {
					return err
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return updateStaticSafety(dir, func(s *staticSafety) {
		if s.Pending && !s.StoppedAt.IsZero() {
			s.Pending, s.CleanedAt = false, time.Now().UTC()
		}
	})
}

func rememberStaticDeadline(dir string, ns mesh.NodeSpec) error {
	lease, err := mesh.LoadStaticLease(dir)
	if err != nil || lease.Verify(ns, time.Now()) != nil {
		// Never let telemetry authorize a deployment or block withdrawal.
		return nil
	}
	return updateStaticSafety(dir, func(s *staticSafety) {
		if !s.Pending {
			s.ActiveUntil = time.Unix(lease.Until, 0).UTC()
		}
	})
}

// Never wait on spec.lock, the deployment lock, DNS or a heartbeat before
// stopping a stale deployment. The regular sync transaction handles recovery.
func (d deployment) guardStatic(path string, retry bool) error {
	dir := meshDirForState(path)
	sel, loadErr := load(path)
	unit, unitErr := managedFile(d.service.unit)
	guarded := sel.Static || strings.Contains(unit, " mesh _static-check\n")
	if !guarded && loadErr != nil && unitErr != nil {
		return errors.Join(loadErr, unitErr)
	}
	_, pendingErr := os.Lstat(filepath.Join(dir, "static-purge.pending"))
	pending := pendingErr == nil
	var err error
	if guarded {
		if checkStaticStart(path) != nil {
			stopErr := d.service.run("stop")
			if stopErr == nil {
				state, e := d.service.inspect()
				if e != nil || state.active {
					stopErr = errors.Join(e, errors.New("无法确认静态上游服务已经停止"))
				}
			}
			pending = true
			err = errors.Join(stopErr, markStaticPurge(path), updateStaticSafety(dir, func(s *staticSafety) {
				if !s.Pending {
					s.Until, s.ActiveUntil = s.ActiveUntil, time.Time{}
					s.Pending, s.StoppedAt, s.CleanedAt = true, time.Time{}, time.Time{}
				}
				if stopErr == nil && s.StoppedAt.IsZero() {
					s.StoppedAt = time.Now().UTC()
				}
			}))
			if retry {
				err = errors.Join(err, errors.New("静态上游授权无效，正在停用并重试清理"))
			}
		} else if ns, e := mesh.LoadAgentSpecStrict(dir); e == nil {
			err = rememberStaticDeadline(dir, ns)
		}
	}
	if retry && pending && checkLeavePending(path) == nil {
		_, startErr := d.service.ctl("--no-block", "start", meshSyncService)
		err = errors.Join(err, startErr)
		if s, e := loadStaticSafety(dir); e != nil {
			err = errors.Join(err, e)
		} else if s.Pending && err == nil {
			err = errors.New("静态凭据仍待清理，已重新调度协调")
		}
	}
	if pendingErr != nil && !os.IsNotExist(pendingErr) {
		err = errors.Join(err, pendingErr)
	}
	return err
}
