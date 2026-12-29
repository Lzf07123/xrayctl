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

func pendingRemoteRetirement(dir string) ([]mesh.RemoteRetirement, error) {
	meta, err := mesh.LoadSubPushMetaMap(dir)
	if err != nil {
		return nil, err
	}
	var out []mesh.RemoteRetirement
	for _, m := range meta {
		m.RetireRemote()
		for _, r := range m.Retirements {
			if r.ConfirmedAt.IsZero() {
				out = append(out, r)
			}
		}
	}
	slices.SortFunc(out, func(a, b mesh.RemoteRetirement) int { return strings.Compare(a.TargetID, b.TargetID) })
	return out, nil
}

// Retain the journal outside mesh/ until identity removal and permission
// restoration have both succeeded. No CA or private identity is copied by purge.
func (rt meshRuntime) planRetirement(exists bool) (*leaveTransaction, mesh.AgentIdentity, error) {
	var id mesh.AgentIdentity
	tx, resume, err := loadLeaveTx(rt.statePath)
	if err != nil || !exists && !resume {
		return nil, id, err
	}
	dir := rt.meshDir()
	if resume && tx.Stage == "local_cleaned" {
		tx.Purging = true
		return &tx, id, nil
	}
	t, err := mesh.LoadRootTrust(dir)
	if err != nil {
		return nil, id, err
	}
	id, err = mesh.LoadAgentIdentity(dir)
	if err != nil && t.IsControlPlane {
		return nil, id, err
	}
	id.NodeID, id.ClusterID, id.NodeName, id.IsControlPlane = t.NodeID, t.ClusterID, t.NodeName, t.IsControlPlane
	if resume {
		if tx.ClusterID != t.ClusterID || tx.NodeID != t.NodeID || tx.IsControlPlane != t.IsControlPlane {
			return nil, id, errors.New("原退役记录与当前集群不匹配")
		}
		tx.Purging = true
		return &tx, id, nil
	}
	tx = leaveTransaction{Purging: true, ClusterID: t.ClusterID, NodeID: t.NodeID, NodeName: t.NodeName, IsControlPlane: t.IsControlPlane, Stage: "purge_planned", StartedAt: time.Now().UTC()}
	if t.IsControlPlane {
		tx.StaticHolders, err = mesh.StaticHolders(dir)
		if err == nil {
			tx.RemoteRetirements, err = pendingRemoteRetirement(dir)
		}
		if err != nil {
			return nil, id, err
		}
	} else {
		if spec, e := mesh.LoadAgentSpec(dir); e == nil && spec.NodeID == t.NodeID && spec.ClusterID == t.ClusterID && mesh.VerifyNodeSpecSignature(spec, t.CACertPEM, time.Now()) == nil {
			tx.StaticTargets = spec.StaticUpstreams
		}
		if _, e := os.Lstat(filepath.Join(dir, mesh.StaticKeyFile)); e == nil || len(tx.StaticTargets) != 0 {
			tx.LeaveID, err = randomUUIDv4()
			if err != nil {
				return nil, id, err
			}
		}
	}
	return &tx, id, nil
}

func (rt meshRuntime) beginPurge(id mesh.AgentIdentity, tx *leaveTransaction) error {
	if err := saveLeaveTx(rt.statePath, *tx); err != nil {
		return err
	}
	if tx.Drained || tx.Stage == "local_cleaned" {
		return nil
	}
	if tx.IsControlPlane {
		if len(tx.StaticHolders) > 0 {
			t, err := mesh.LoadRootTrust(rt.meshDir())
			if err != nil {
				return err
			}
			if err := rt.withdrawStaticBeforeLeave(t, id, *tx); err != nil {
				return err
			}
		}
		tx.Drained = true
	} else if rt.systemd.unitDir == "/etc/systemd/system" || rt.dialOverride != nil {
		tx.Drained = rt.notifyLeave(id, *tx, false) == nil
	}
	return saveLeaveTx(rt.statePath, *tx)
}

// Called after verifying the active deployment, pruning revisions and removing
// all mesh units. A receipt covers business copies; the mTLS identity is needed
// to send it and is removed only afterwards.
func (rt meshRuntime) finishRetirement(id mesh.AgentIdentity, tx *leaveTransaction) (warning, err error) {
	dir := rt.meshDir()
	if tx.Stage != "local_cleaned" {
		if !tx.IsControlPlane {
			for _, path := range []string{mesh.StaticLeasePath(dir), filepath.Join(dir, mesh.StaticKeyFile), filepath.Join(dir, "agent", "status.json"), filepath.Join(dir, "agent", "spec.json"), filepath.Join(dir, "tombstones.json"), mesh.LocalRouteObservationPath(dir), mesh.LocalRouteObservationSummaryPath(dir), mesh.RouteObservationCachePath(dir)} {
				if err := removeFile(path); err != nil {
					return nil, err
				}
			}
			if tx.BackupDir != "" {
				if err := removeLeaveBackup(rt.statePath, tx.BackupDir); err != nil {
					return nil, err
				}
			}
			if tx.LeaveID != "" && tx.Drained && !tx.Reported {
				warning = rt.notifyLeave(id, *tx, true)
				tx.Reported = warning == nil
				if warning != nil && !tx.Forced && !tx.Purging {
					return nil, fmt.Errorf("清理回执未确认，可重试或用 --force 完成本机清理，%w", warning)
				}
			}
		}
		tx.Stage, tx.LastError = "local_cleaned", ""
		if err := saveLeaveTx(rt.statePath, *tx); err != nil {
			return warning, err
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return warning, fmt.Errorf("集群状态目录移除失败，%w", err)
	}
	if err := restoreStandaloneStateDirMode(rt.statePath); err != nil {
		return warning, err
	}
	tx.CleanedAt, tx.Stage = time.Now().UTC(), "committed"
	if len(tx.StaticHolders) > 0 || len(tx.RemoteRetirements) > 0 || len(tx.StaticTargets) > 0 && !tx.Reported {
		// This ledger contains references and confirmation states only.
		dest := filepath.Join(filepath.Dir(rt.statePath), "mesh-retirement-"+tx.StartedAt.Format("20060102T150405.000000000Z")+".json")
		if err := mesh.WriteFileAtomic(dest, asJSON(tx), 0600); err != nil {
			tx.Stage = "local_cleaned"
			return warning, err
		}
	}
	if err := removeFile(leaveTxPath(rt.statePath)); err != nil {
		tx.Stage = "local_cleaned"
		return warning, err
	}
	return warning, nil
}
