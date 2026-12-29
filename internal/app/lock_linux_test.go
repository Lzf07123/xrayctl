package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"xrayctl/internal/mesh"
)

func TestMeshSyncBusyLockKeepsNewTargetPending(t *testing.T) {
	d, r, _, _, ca, cert, key := setupSignedMemberNode(t, "203.0.113.10", "HK", mesh.RoleEntry, "node-hk01", "HK01")
	dir := meshDirForState(r.path)
	spec := writeSignedSpec(t, dir, mesh.NodeSpec{
		ClusterID: ca.ClusterID, NodeID: "node-hk01", NodeName: "HK01", Role: mesh.RoleEntry, AllowDirect: true, DesiredGen: 1,
	}, cert, key)
	if res, err := d.reconcileMeshNode(r.path, true, true, nil); err != nil || res.Phase != mesh.PhaseConverged {
		t.Fatalf("initial sync failed: %v, phase=%s", err, res.Phase)
	}
	next := spec
	next.DesiredGen++
	writeSignedSpec(t, dir, next, cert, key)
	unlock, err := acquire(r.path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	res, err := d.reconcileMeshNode(r.path, true, false, nil)
	if err != nil || res.Phase != mesh.PhasePending || res.Applied || res.AppliedGen != spec.DesiredGen || res.DesiredGen != next.DesiredGen || len(res.Warnings) == 0 {
		t.Fatalf("sync under contention should be pending: %v, phase=%s", err, res.Phase)
	}
	status, err := mesh.LoadAgentStatus(dir)
	if err != nil || status.SyncPhase != mesh.PhaseConverged || status.AppliedGen != spec.DesiredGen || status.AppliedHash != spec.DesiredHash {
		t.Fatal("deferred sync overwrote last committed status")
	}
}

func TestLockReleasedOnProcessExit(t *testing.T) {
	const key = "XRAYCTL_TEST_LOCK"
	if path := os.Getenv(key); path != "" {
		unlock, err := acquire(path)
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		os.Exit(23) // Skip deferred cleanup.
	}
	path := filepath.Join(t.TempDir(), "selection.json")
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockReleasedOnProcessExit$")
	cmd.Env = append(os.Environ(), key+"="+path)
	if err := cmd.Run(); err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 23 {
		t.Fatal("lock holder", err)
	}
	if info, err := os.Lstat(path + ".lock"); err != nil || !info.Mode().IsRegular() {
		t.Fatal("missing lock file", err)
	}
	unlock, err := acquire(path)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
}

func TestLockRejectsLegacyDirectoryAndSymlink(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"legacy", "link"} {
		path := filepath.Join(dir, name)
		var err error
		if name == "legacy" {
			err = os.Mkdir(path+".lock", 0700)
		} else {
			err = os.Symlink(filepath.Join(dir, "foreign"), path+".lock")
		}
		if err != nil {
			t.Fatal(err)
		}
		if unlock, err := acquire(path); err == nil {
			unlock()
			t.Fatal("unexpected lock", name)
		}
		if _, err := os.Lstat(path + ".lock"); err != nil {
			t.Fatal("lock was removed", err)
		}
	}
}

func TestLockRejectsLoosePermissionsAndForeignOwner(t *testing.T) {
	dir := t.TempDir()
	for _, perm := range []os.FileMode{0644, 0640, 0604, 0660} {
		path := filepath.Join(dir, "loose")
		_ = os.Remove(path + ".lock")
		if err := os.WriteFile(path+".lock", nil, perm); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path+".lock", perm); err != nil {
			t.Fatal(err)
		}
		if unlock, err := acquire(path); err == nil {
			unlock()
			t.Fatalf("AUD-14 REGRESSION: acquire accepted loose lock mode %04o", perm)
		}
	}
	// Clean 0600 lock succeeds.
	okPath := filepath.Join(dir, "ok")
	if err := os.WriteFile(okPath+".lock", nil, 0600); err != nil {
		t.Fatal(err)
	}
	unlock, err := acquire(okPath)
	if err != nil {
		t.Fatalf("acquire on 0600 lock failed: %v", err)
	}
	unlock()

	// When running as root, a non-root owned lock file must be rejected.
	if os.Geteuid() == 0 {
		foreignPath := filepath.Join(dir, "foreign")
		if err := os.WriteFile(foreignPath+".lock", nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(foreignPath+".lock", 65534, 65534); err != nil {
			t.Fatal(err)
		}
		if unlock, err := acquire(foreignPath); err == nil {
			unlock()
			t.Fatal("AUD-14 REGRESSION: acquire as root accepted non-root owned lock file")
		}
	}
}
