package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"xrayctl/internal/mesh"
)

func TestAudit06TunnelCoreVerificationFailClosed(t *testing.T) {
	dir := t.TempDir()
	fakeExe := filepath.Join(dir, "xray")
	if err := os.WriteFile(fakeExe, []byte("not-real-xray"), 0755); err != nil {
		t.Fatal(err)
	}

	// Unsupported architectures must fail closed instead of skipping verification.
	for _, arch := range []string{"mips64", "386", "riscv64", ""} {
		if err := verifyTunnelCoreExecutable(fakeExe, arch); err == nil {
			t.Fatalf("AUD-06 REGRESSION: verifyTunnelCoreExecutable allowed unknown arch %q", arch)
		}
	}

	// Non-0755 permissions must be rejected.
	for _, perm := range []os.FileMode{0644, 0700, 0750, 0775, 0777} {
		if err := os.Chmod(fakeExe, perm); err != nil {
			t.Fatal(err)
		}
		if err := validateTunnelCorePath(fakeExe); err == nil {
			t.Fatalf("AUD-06 REGRESSION: validateTunnelCorePath allowed mode %04o", perm)
		}
	}
	if err := os.Chmod(fakeExe, 0755); err != nil {
		t.Fatal(err)
	}

	// Symlink executable must be rejected.
	linkExe := filepath.Join(dir, "xray-link")
	if err := os.Symlink(fakeExe, linkExe); err != nil {
		t.Fatal(err)
	}
	if err := validateTunnelCorePath(linkExe); err == nil {
		t.Fatal("AUD-06 REGRESSION: validateTunnelCorePath allowed symlink executable")
	}

	// Symlink parent directory must be rejected.
	linkDir := filepath.Join(dir, "dir-link")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	if err := validateTunnelCorePath(filepath.Join(linkDir, "xray")); err == nil {
		t.Fatal("AUD-06 REGRESSION: validateTunnelCorePath allowed symlink parent directory")
	}

	// On Linux as root, non-sticky group/world-writable parent directory must be rejected.
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		badParent := filepath.Join(dir, "writable-parent")
		if err := os.Mkdir(badParent, 0777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(badParent, 0777); err != nil {
			t.Fatal(err)
		}
		badExe := filepath.Join(badParent, "xray")
		if err := os.WriteFile(badExe, []byte("x"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := validateTunnelCorePath(badExe); err == nil {
			t.Fatal("AUD-06 REGRESSION: validateTunnelCorePath allowed non-sticky world-writable parent")
		}
	}
}

func TestAudit06StartRealityTunnelUnixSocket(t *testing.T) {
	exe := os.Getenv("XRAY_TEST_EXE")
	if exe == "" {
		t.Skip("set XRAY_TEST_EXE for real Xray Unix socket tunnel test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ep := mesh.ControlPlaneEndpoint{
		Host:        "127.0.0.1",
		Port:        443,
		SNI:         "example.com",
		PublicKey:   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		ShortID:     "0102030405060708",
		ControlUUID: "77777777-7777-4777-8777-777777777777",
	}
	tunnel, err := startRealityTunnel(ctx, exe, ep)
	if err != nil {
		t.Fatalf("startRealityTunnel with Unix socket failed: %v", err)
	}
	tmpDir := tunnel.tmpDir
	sockPath := tunnel.sockPath
	defer tunnel.Close()

	if tmpDir == "" || sockPath == "" || !strings.HasPrefix(sockPath, tmpDir+string(filepath.Separator)) {
		t.Fatalf("unexpected tunnel paths: tmpDir=%q sockPath=%q", tmpDir, sockPath)
	}
	dinfo, err := os.Lstat(tmpDir)
	if err != nil || !dinfo.IsDir() || dinfo.Mode().Perm() != 0700 {
		t.Fatalf("expected 0700 tunnel temp dir, got info=%v err=%v", dinfo, err)
	}
	sinfo, err := os.Lstat(sockPath)
	if err != nil || sinfo.Mode()&os.ModeSocket == 0 || sinfo.Mode().Perm()&0077 != 0 {
		t.Fatalf("expected 0600 Unix socket at %s, got info=%v err=%v", sockPath, sinfo, err)
	}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		dst, ok := dinfo.Sys().(*syscall.Stat_t)
		if !ok || dst.Uid == 0 || dst.Uid != tunnel.wantUID {
			t.Fatalf("expected tunnel temp dir owned by dropped uid %d, got %+v", tunnel.wantUID, dst)
		}
	}
	conn, err := tunnel.DialContext(ctx, "tcp", "ignored:443")
	if err != nil {
		t.Fatalf("DialContext over Unix tunnel failed: %v", err)
	}
	_ = conn.Close()

	tunnel.Close()
	if _, err := os.Lstat(tmpDir); !os.IsNotExist(err) {
		t.Fatalf("expected Close() to remove temp dir %s, got err=%v", tmpDir, err)
	}
}

func TestAudit11VerifyXrayctlBinaryAndLabelPropagation(t *testing.T) {
	// Pick a root-safe parent when running as root on Linux so preparePath passes for the valid binary.
	var safeDir string
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		var err error
		safeDir, err = os.MkdirTemp("/opt", "xrayctl-audit11-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(safeDir) })
		if err := os.Chmod(safeDir, 0755); err != nil {
			t.Fatal(err)
		}
	} else {
		safeDir = t.TempDir()
	}

	validBin := filepath.Join(safeDir, "xrayctl")
	if err := os.WriteFile(validBin, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(validBin, 0755); err != nil {
		t.Fatal(err)
	}
	if err := verifyXrayctlBinary(validBin); err != nil {
		t.Fatalf("valid 0755 xrayctl binary rejected: %v", err)
	}

	// Reject non-executable, group-writable, world-writable, SUID, symlink, directory, missing.
	for _, perm := range []os.FileMode{0644, 0775, 0757, 0777, 0755 | os.ModeSetuid} {
		p := filepath.Join(safeDir, fmt.Sprintf("bad-%o", perm))
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, perm); err != nil {
			t.Fatal(err)
		}
		if err := verifyXrayctlBinary(p); err == nil {
			t.Fatalf("AUD-11 REGRESSION: verifyXrayctlBinary accepted mode %v", perm)
		}
	}
	linkBin := filepath.Join(safeDir, "xrayctl-link")
	if err := os.Symlink(validBin, linkBin); err != nil {
		t.Fatal(err)
	}
	if err := verifyXrayctlBinary(linkBin); err == nil {
		t.Fatal("AUD-11 REGRESSION: verifyXrayctlBinary accepted symlink")
	}
	if err := verifyXrayctlBinary(safeDir); err == nil {
		t.Fatal("AUD-11 REGRESSION: verifyXrayctlBinary accepted directory")
	}
	if err := verifyXrayctlBinary(filepath.Join(safeDir, "missing")); err == nil {
		t.Fatal("AUD-11 REGRESSION: verifyXrayctlBinary accepted missing path")
	}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		nonRootBin := filepath.Join(safeDir, "xrayctl-nonroot")
		if err := os.WriteFile(nonRootBin, []byte("#!/bin/sh\n"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(nonRootBin, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		if err := verifyXrayctlBinary(nonRootBin); err == nil {
			t.Fatal("AUD-11 REGRESSION: verifyXrayctlBinary as root accepted non-root binary")
		}
		// Binary inside world-writable /tmp must also fail preparePath as root.
		tmpBin := filepath.Join(t.TempDir(), "xrayctl")
		if err := os.WriteFile(tmpBin, []byte("#!/bin/sh\n"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := verifyXrayctlBinary(tmpBin); err == nil {
			t.Fatal("AUD-11 REGRESSION: verifyXrayctlBinary as root accepted binary under /tmp")
		}
	}

	// installUnits & enableRouteProbe must reject invalid binPath before writing units.
	unitDir := t.TempDir()
	ctlCalls := 0
	mockCtl := func(args ...string) (string, error) {
		ctlCalls++
		return "", nil
	}
	badMgr := meshSystemd{unitDir: unitDir, binPath: linkBin, ctl: mockCtl}
	if err := badMgr.installUnits(false); err == nil {
		t.Fatal("AUD-11 REGRESSION: installUnits succeeded with symlink binPath")
	}
	if err := badMgr.enableRouteProbe(); err == nil {
		t.Fatal("AUD-11 REGRESSION: enableRouteProbe succeeded with symlink binPath")
	}
	if ctlCalls != 0 {
		t.Fatalf("expected 0 systemctl calls when binary validation fails, got %d", ctlCalls)
	}

	// installUnits & enableRouteProbe must propagate m.label errors!
	labelErr := errors.New("restorecon failed")
	failLabelMgr := meshSystemd{
		unitDir: t.TempDir(),
		binPath: validBin,
		ctl:     mockCtl,
		label:   func(string) error { return labelErr },
	}
	if err := failLabelMgr.installUnits(false); !errors.Is(err, labelErr) {
		t.Fatalf("AUD-11 REGRESSION: installUnits swallowed label error: %v", err)
	}
	if err := failLabelMgr.enableRouteProbe(); !errors.Is(err, labelErr) {
		t.Fatalf("AUD-11 REGRESSION: enableRouteProbe swallowed label error: %v", err)
	}
}

func TestAudit11SystemdDropInAndFragmentPathDetection(t *testing.T) {
	unitDir := t.TempDir()
	svc := service{
		unit: filepath.Join(unitDir, unitName),
		ctl: func(args ...string) (string, error) {
			return "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nMainPID=42\n" +
				"FragmentPath=" + filepath.Join(unitDir, unitName) + "\n" +
				"DropInPaths=/etc/systemd/system/xrayctl.service.d/override.conf\n", nil
		},
	}
	if _, err := svc.inspect(); err == nil {
		t.Fatal("AUD-11 REGRESSION: service.inspect() accepted unauthorized DropInPaths")
	}

	// Path traversal disguised under /usr/lib/systemd/system/service.d must be rejected.
	svc.ctl = func(args ...string) (string, error) {
		return "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nMainPID=42\n" +
			"FragmentPath=" + filepath.Join(unitDir, unitName) + "\n" +
			"DropInPaths=/usr/lib/systemd/system/service.d/../xrayctl.service.d/evil.conf\n", nil
	}
	if _, err := svc.inspect(); err == nil {
		t.Fatal("AUD-11 REGRESSION: service.inspect() accepted DropInPaths traversal")
	}

	// Legitimate RHEL distro-wide default drop-in under /usr/lib/systemd/system/service.d passes.
	svc.ctl = func(args ...string) (string, error) {
		return "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nMainPID=42\n" +
			"FragmentPath=" + filepath.Join(unitDir, unitName) + "\n" +
			"DropInPaths=/usr/lib/systemd/system/service.d/10-timeout-abort.conf\n", nil
	}
	if st, err := svc.inspect(); err != nil || !st.loaded || !st.active {
		t.Fatalf("legitimate distro drop-in rejected: st=%+v err=%v", st, err)
	}

	// meshSystemd.inspectUnit detects DropInPaths and mismatched FragmentPath.
	m := meshSystemd{
		unitDir: unitDir,
		ctl: func(args ...string) (string, error) {
			return "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n" +
				"FragmentPath=/etc/systemd/system/hijacked.service\n" +
				"DropInPaths=/etc/systemd/system/xrayctl-sync.service.d/backdoor.conf\n", nil
		},
	}
	st := m.inspectUnit(meshSyncService)
	if !st.UnexpectedUnit || len(st.DropInPaths) != 1 || st.FragmentPath != "/etc/systemd/system/hijacked.service" {
		t.Fatalf("AUD-11 REGRESSION: meshSystemd.inspectUnit missed drop-in/fragment hijack: %+v", st)
	}

	// installUnits & enableRouteProbe fail closed when DropInPaths is present.
	if err := m.installUnits(false); err == nil {
		t.Fatal("AUD-11 REGRESSION: installUnits ignored unauthorized DropInPaths")
	}
	if err := m.enableRouteProbe(); err == nil {
		t.Fatal("AUD-11 REGRESSION: enableRouteProbe ignored unauthorized DropInPaths")
	}

	// Backward compatibility: mock systemctl omitting FragmentPath & DropInPaths stays valid.
	mCompat := meshSystemd{
		unitDir: unitDir,
		ctl: func(args ...string) (string, error) {
			return "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n", nil
		},
	}
	if st := mCompat.inspectUnit(meshSyncService); st.UnexpectedUnit || !st.Loaded || !st.Active {
		t.Fatalf("backward compatibility broken for mock systemctl output: %+v", st)
	}
}

func TestStaticGuardExecution(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 34, 56, 0, time.UTC)
	previous := now.Add(-time.Minute)
	const success = "ActiveState=inactive\nResult=success\nExecMainStatus=0\n"
	for _, tc := range []struct {
		name, props, result, status string
		journal, last               time.Time
	}{
		{"success", success + "ExecMainExitTimestamp=Wed 2026-12-30 12:34:56 UTC", "success", "pass", previous, now},
		{"failed", "ActiveState=failed\nResult=exit-code\nExecMainStatus=1", "exit-code", "fail", previous, previous},
		{"nonzero", "ActiveState=inactive\nResult=success\nExecMainStatus=1", "failed", "fail", time.Time{}, time.Time{}},
		{"new", success, "unknown", "skipped", time.Time{}, time.Time{}},
		{"running", "ActiveState=activating\nResult=success", "running", "skipped", previous, previous},
		{"unavailable", "", "unknown", "skipped", previous, previous},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := meshSystemd{
				ctl: func(args ...string) (string, error) {
					if args[0] != "show" || args[len(args)-1] != staticGuardService {
						t.Fatal("expected a read-only service query")
					}
					if tc.props == "" {
						return "", errors.New("private-error")
					}
					return tc.props, nil
				},
				lastGuardSuccess: func() time.Time { return tc.journal },
			}
			run, check := m.staticGuardExecution()
			if run.Result != tc.result || check.Status != tc.status || !run.LastSuccessAt.Equal(tc.last) ||
				check.ID != "static_guard_execution" || strings.Contains(check.Message, "private-error") {
				t.Fatalf("unexpected guard status: %+v %+v", run, check)
			}
		})
	}
}

func TestStaticGuardChecksBeforeAndAfterEnable(t *testing.T) {
	dir := t.TempDir()
	override, enabled, attempts := true, false, 0
	m := meshSystemd{unitDir: dir, ctl: func(args ...string) (string, error) {
		name := args[len(args)-1]
		switch args[0] {
		case "daemon-reload":
			return "", nil
		case "enable":
			attempts++
			return "", nil
		case "show":
			props := "LoadState=loaded\nFragmentPath=" + filepath.Join(dir, name) + "\n"
			if name == staticGuardService {
				if override {
					props += "DropInPaths=/etc/systemd/system/override.conf\n"
				}
				return props + "ActiveState=inactive\nUnitFileState=static", nil
			}
			if enabled {
				return props + "ActiveState=active\nUnitFileState=enabled", nil
			}
			return props + "ActiveState=active\nUnitFileState=enabled-runtime", nil
		}
		t.Fatalf("unexpected systemctl operation: %v", args)
		return "", nil
	}}
	if err := m.ensureStaticGuard(); err == nil || attempts != 0 {
		t.Fatal("enabled timer with an unexpected service override")
	}
	override = false
	if err := m.ensureStaticGuard(); err == nil || attempts != 1 {
		t.Fatal("accepted runtime enablement after a successful systemctl exit")
	}
	enabled = true
	if err := m.ensureStaticGuard(); err != nil || attempts != 1 {
		t.Fatalf("healthy guard should need no repair: %v", err)
	}
}

func TestAudit12SystemdUnitHardeningAndPathTriggerLimits(t *testing.T) {
	if !strings.Contains(meshSyncPathText, "TriggerLimitIntervalSec=10s") || !strings.Contains(meshSyncPathText, "TriggerLimitBurst=5") {
		t.Fatalf("AUD-12 REGRESSION: xrayctl-sync.path missing trigger rate limits:\n%s", meshSyncPathText)
	}
	pathIdx := strings.Index(meshSyncPathText, "[Path]")
	installIdx := strings.Index(meshSyncPathText, "[Install]")
	limitIdx := strings.Index(meshSyncPathText, "TriggerLimitIntervalSec=10s")
	if pathIdx < 0 || installIdx < 0 || limitIdx < pathIdx || limitIdx > installIdx {
		t.Fatalf("AUD-12 REGRESSION: TriggerLimitIntervalSec must be inside [Path] section:\n%s", meshSyncPathText)
	}

	required := []string{
		"PrivateDevices=yes",
		"RestrictNamespaces=yes",
		"LockPersonality=yes",
		"SystemCallArchitectures=native",
	}
	for name, text := range map[string]string{
		meshSyncService:    meshSyncServiceText,
		staticGuardService: staticGuardServiceText,
		routeProbeService:  routeProbeServiceText,
	} {
		for _, directive := range required {
			if !strings.Contains(text, directive) {
				t.Errorf("AUD-12 REGRESSION: unit %s missing hardening directive %q", name, directive)
			}
		}
	}
}

func TestAudit12And08FixMeshOwnershipHardening(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only ownership and openat/unlinkat hardening test")
	}
	tmp := t.TempDir()
	agentDir := filepath.Join(tmp, "agent")
	if err := os.MkdirAll(agentDir, 0700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(tmp, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep-me"), 0644); err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Getuid(), os.Getgid()

	// safeChownChmodDir must return an error on symlinked directories.
	linkDir := filepath.Join(tmp, "link-dir")
	if err := os.Symlink(agentDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if err := safeChownChmodDir(linkDir, uid, gid, 0700); err == nil {
		t.Fatal("AUD-12 REGRESSION: safeChownChmodDir ignored symlink directory")
	}

	trigger := filepath.Join(agentDir, "sync.trigger")
	assertRepaired := func(label string) {
		t.Helper()
		info, err := os.Lstat(trigger)
		if err != nil {
			t.Fatalf("%s: trigger missing after repair: %v", label, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			t.Fatalf("%s: expected clean regular file, got mode %v", label, info.Mode())
		}
		if info.Mode().Perm() != 0660 {
			t.Fatalf("%s: expected mode 0660, got %04o", label, info.Mode().Perm())
		}
		vinfo, err := os.Stat(victim)
		if err != nil || vinfo.Mode().Perm() != 0644 {
			t.Fatalf("%s: victim file was modified! info=%v err=%v", label, vinfo, err)
		}
	}

	// 1. Planted symlink at agent/sync.trigger.
	if err := os.Symlink(victim, trigger); err != nil {
		t.Fatal(err)
	}
	if err := safeRepairAgentTrigger(trigger, uid, gid, 0660); err != nil {
		t.Fatalf("symlink repair failed: %v", err)
	}
	assertRepaired("symlink")

	// 2. Planted hardlink (Nlink > 1) at agent/sync.trigger.
	_ = os.Remove(trigger)
	if err := os.Link(victim, trigger); err != nil {
		t.Fatal(err)
	}
	if err := safeRepairAgentTrigger(trigger, uid, gid, 0660); err != nil {
		t.Fatalf("hardlink repair failed: %v", err)
	}
	assertRepaired("hardlink")

	// 3. Planted empty directory at agent/sync.trigger.
	_ = os.Remove(trigger)
	if err := os.Mkdir(trigger, 0700); err != nil {
		t.Fatal(err)
	}
	if err := safeRepairAgentTrigger(trigger, uid, gid, 0660); err != nil {
		t.Fatalf("empty dir repair failed: %v", err)
	}
	assertRepaired("empty_dir")

	// 4. Planted NON-empty directory at agent/sync.trigger (must quarantine safely).
	_ = os.Remove(trigger)
	if err := os.Mkdir(trigger, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(trigger, "nested"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := safeRepairAgentTrigger(trigger, uid, gid, 0660); err != nil {
		t.Fatalf("non-empty dir quarantine repair failed: %v", err)
	}
	assertRepaired("nonempty_dir")

	// 5. Planted FIFO at agent/sync.trigger (must not block, must unlink & recreate).
	_ = os.Remove(trigger)
	if err := syscall.Mkfifo(trigger, 0600); err != nil {
		t.Fatal(err)
	}
	if err := safeRepairAgentTrigger(trigger, uid, gid, 0660); err != nil {
		t.Fatalf("FIFO repair failed: %v", err)
	}
	assertRepaired("fifo")

	// 6. Full fixMeshOwnership as root: security-audit.jsonl enforced 0600 root:root AND
	// malicious sync.trigger repaired without bricking fixMeshOwnership!
	if os.Geteuid() == 0 {
		meshDir := filepath.Join(t.TempDir(), "mesh")
		if err := ensureMeshUserAndDirs(meshDir); err != nil {
			t.Fatal(err)
		}
		auditLog := filepath.Join(meshDir, "security-audit.jsonl")
		auditLock := filepath.Join(meshDir, "security-audit.lock")
		for _, p := range []string{auditLog, auditLock} {
			if err := os.WriteFile(p, []byte(`{"event":"test"}`+"\n"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chown(p, 65534, 65534); err != nil {
				t.Fatal(err)
			}
		}
		// Plant symlink on agent/sync.trigger.
		meshTrigger := filepath.Join(meshDir, "agent", "sync.trigger")
		if err := os.Symlink(victim, meshTrigger); err != nil {
			t.Fatal(err)
		}
		if err := fixMeshOwnership(meshDir); err != nil {
			t.Fatalf("fixMeshOwnership failed despite repairable sync.trigger: %v", err)
		}
		for _, p := range []string{auditLog, auditLock} {
			ainfo, err := os.Lstat(p)
			if err != nil {
				t.Fatal(err)
			}
			ast, ok := ainfo.Sys().(*syscall.Stat_t)
			if !ok || ainfo.Mode().Perm() != 0600 || ast.Uid != 0 || ast.Gid != 0 {
				t.Fatalf("AUD-08 REGRESSION: %s not enforced 0600 root:root: mode=%04o uid=%d gid=%d", filepath.Base(p), ainfo.Mode().Perm(), ast.Uid, ast.Gid)
			}
		}
		tinfo, err := os.Lstat(meshTrigger)
		if err != nil || !tinfo.Mode().IsRegular() || tinfo.Mode().Perm() != 0660 {
			t.Fatalf("AUD-12 REGRESSION: agent/sync.trigger not repaired to regular 0660: info=%v err=%v", tinfo, err)
		}
	}
}

func makeTestCertPEM(t *testing.T, dnsNames []string, isCA bool) []byte {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		DNSNames:              dnsNames,
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestAudit13SNIHardeningMultiPEMAndDirCap(t *testing.T) {
	// 1. Multi-PEM: leaf + intermediate CA chain parses cleanly and extracts only leaf SANs.
	dir := t.TempDir()
	leaf := makeTestCertPEM(t, []string{"leaf.example.com"}, false)
	ca := makeTestCertPEM(t, []string{"ca.example.com"}, true)
	chain := append(bytes.Clone(leaf), ca...)
	if err := os.WriteFile(filepath.Join(dir, "chain.crt"), chain, 0600); err != nil {
		t.Fatal(err)
	}
	names, err := candidates(options{sniDir: dir})
	if err != nil || len(names) != 1 || names[0] != "leaf.example.com" {
		t.Fatalf("valid leaf+CA chain failed: names=%v err=%v", names, err)
	}

	// 2. Trailing malformed/garbage PEM after valid cert must be rejected.
	badDir := t.TempDir()
	corrupt := append(bytes.Clone(leaf), []byte("\n-----BEGIN CERTIFICATE-----\nnot-valid-base64\n")...)
	if err := os.WriteFile(filepath.Join(badDir, "corrupt.crt"), corrupt, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := candidates(options{sniDir: badDir}); err == nil {
		t.Fatal("AUD-13 REGRESSION: trailing malformed PEM block was silently ignored")
	}

	// 3. Trailing non-CERTIFICATE PEM block after valid cert must be rejected.
	keyDir := t.TempDir()
	withExtra := append(bytes.Clone(leaf), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("abc")})...)
	if err := os.WriteFile(filepath.Join(keyDir, "extra.crt"), withExtra, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := candidates(options{sniDir: keyDir}); err == nil {
		t.Fatal("AUD-13 REGRESSION: trailing non-CERTIFICATE PEM block was accepted")
	}

	// 4. Group/world-writable --sni-file and --sni-directory must be rejected.
	writableFile := filepath.Join(t.TempDir(), "sni.txt")
	if err := os.WriteFile(writableFile, []byte("example.com\n"), 0666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writableFile, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := candidates(options{pool: writableFile}); err == nil {
		t.Fatal("AUD-13 REGRESSION: world-writable --sni-file was accepted")
	}

	writableDir := filepath.Join(t.TempDir(), "sni.d")
	if err := os.Mkdir(writableDir, 0775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writableDir, 0775); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(writableDir, "a.txt"), []byte("example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := candidates(options{sniDir: writableDir}); err == nil {
		t.Fatal("AUD-13 REGRESSION: group-writable --sni-directory was accepted")
	}

	// 5. Directory with more than maxSNIDirEntries (64) entries must be rejected.
	bigDir := t.TempDir()
	for i := range maxSNIDirEntries + 1 {
		p := filepath.Join(bigDir, fmt.Sprintf("f%03d.txt", i))
		if err := os.WriteFile(p, []byte("example.com\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := candidates(options{sniDir: bigDir}); err == nil {
		t.Fatal("AUD-13 REGRESSION: directory exceeding maxSNIDirEntries cap was accepted")
	}
}

func TestAudit13WriteAtomicAndExportSymlinkHardening(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. writeAtomic rejects symlink target for both replace=true and replace=false.
	targetLink := filepath.Join(dir, "link.json")
	if err := os.Symlink(victim, targetLink); err != nil {
		t.Fatal(err)
	}
	for _, replace := range []bool{true, false} {
		err := writeAtomic(targetLink, []byte("evil"), 0600, replace)
		if err == nil {
			t.Fatalf("AUD-13 REGRESSION: writeAtomic(replace=%v) allowed symlink target", replace)
		}
		if os.IsExist(err) {
			t.Fatalf("AUD-13 REGRESSION: symlink rejection must not masquerade as os.ErrExist: %v", err)
		}
	}

	// 2. writeAtomic rejects symlink parent directory.
	realSub := filepath.Join(dir, "real-sub")
	if err := os.Mkdir(realSub, 0700); err != nil {
		t.Fatal(err)
	}
	linkSub := filepath.Join(dir, "link-sub")
	if err := os.Symlink(realSub, linkSub); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(filepath.Join(linkSub, "out.json"), []byte("x"), 0600, true); err == nil {
		t.Fatal("AUD-13 REGRESSION: writeAtomic allowed symlink parent directory")
	}

	// 3. writeAtomic(replace=false) on existing regular file returns ErrExist compatible with both errors.Is and os.IsExist.
	existing := filepath.Join(dir, "existing.txt")
	if err := os.WriteFile(existing, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	err := writeAtomic(existing, []byte("new"), 0600, false)
	if !errors.Is(err, os.ErrExist) || !os.IsExist(err) {
		t.Fatalf("expected os.ErrExist (both errors.Is & os.IsExist), got %v", err)
	}

	// 4. writeExport rejects symlink target, symlink parent, and non-sticky world-writable parent.
	if err := writeExport(targetLink, []byte("secret")); err == nil {
		t.Fatal("AUD-13 REGRESSION: writeExport allowed symlink target")
	}
	if err := writeExport(filepath.Join(linkSub, "export.uri"), []byte("secret")); err == nil {
		t.Fatal("AUD-13 REGRESSION: writeExport allowed symlink parent")
	}
	worldWritable := filepath.Join(dir, "world-writable")
	if err := os.Mkdir(worldWritable, 0777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(worldWritable, 0777); err != nil {
		t.Fatal(err)
	}
	if err := writeExport(filepath.Join(worldWritable, "export.uri"), []byte("secret")); err == nil {
		t.Fatal("AUD-13 REGRESSION: writeExport allowed non-sticky world-writable parent dir")
	}
}

func TestAudit14SSHDetectionSudoFallbackAndTargetZoneGuard(t *testing.T) {
	envMap := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	noSSHD := func() bool { return false }
	yesSSHD := func() bool { return true }
	noPort := func() int { return 0 }
	port2222 := func() int { return 2222 }

	if got := detectActiveSSHPort(envMap(map[string]string{"SSH_CONNECTION": "198.51.100.1 55555 203.0.113.1 2222"}), noSSHD, noPort); got != 2222 {
		t.Fatalf("SSH_CONNECTION: got %d, want 2222", got)
	}
	if got := detectActiveSSHPort(envMap(map[string]string{"SSH_CLIENT": "198.51.100.1 55555 2200"}), noSSHD, noPort); got != 2200 {
		t.Fatalf("SSH_CLIENT: got %d, want 2200", got)
	}
	if got := detectActiveSSHPort(envMap(map[string]string{"SSH_TTY": "/dev/pts/0"}), noSSHD, noPort); got != 22 {
		t.Fatalf("SSH_TTY default: got %d, want 22", got)
	}
	// RHEL sudo Defaults env_reset strips SSH_* but preserves SUDO_USER.
	if got := detectActiveSSHPort(envMap(map[string]string{"SUDO_USER": "admin"}), noSSHD, noPort); got != 22 {
		t.Fatalf("AUD-14 REGRESSION: SUDO_USER default got %d, want 22", got)
	}
	if got := detectActiveSSHPort(envMap(map[string]string{"SUDO_USER": "admin"}), noSSHD, port2222); got != 2222 {
		t.Fatalf("AUD-14 REGRESSION: SUDO_USER with sshd_config Port got %d, want 2222", got)
	}
	if got := detectActiveSSHPort(envMap(nil), yesSSHD, noPort); got != 22 {
		t.Fatalf("AUD-14 REGRESSION: sshd ancestor fallback got %d, want 22", got)
	}
	if got := detectActiveSSHPort(envMap(nil), noSSHD, noPort); got != 0 {
		t.Fatalf("non-SSH session should return 0, got %d", got)
	}

	// parseSSHDConfigPort checks.
	if got := parseSSHDConfigPort("# Port 9999\nPort 2244\nMatch User foo\nPort 3333\n"); got != 2244 {
		t.Fatalf("parseSSHDConfigPort: got %d, want 2244", got)
	}
	if got := parseSSHDConfigPort("Match User foo\nPort 3333\n"); got != 0 {
		t.Fatalf("parseSSHDConfigPort should stop at Match block, got %d", got)
	}

	// End-to-end deploymentZone: SUDO_USER triggers anti-lockout even when SSH_CONNECTION is empty,
	// and blocks starting stopped firewalld when requested target zone "work" does not allow 22/tcp!
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_CLIENT", "")
	t.Setenv("SSH_TTY", "")
	t.Setenv("SUDO_USER", "rheladmin")

	d, _, m, fw := setup(t)
	fw.inactive = true
	starts := 0
	d.service.ctl = func(args ...string) (string, error) {
		if strings.Join(args, " ") == "start firewalld.service" {
			starts++
			fw.inactive = false
			return "", nil
		}
		return m.ctl(args...)
	}
	d.offlineFw = func(args ...string) (string, int, error) {
		switch strings.Join(args, " ") {
		case "--get-default-zone":
			return "public", 0, nil
		case "--zone=public --get-target", "--zone=work --get-target":
			return "default", 0, nil
		case "--zone=public --list-ports", "--zone=work --list-ports":
			return "", 0, nil
		case "--zone=public --list-services":
			return "ssh", 0, nil
		case "--zone=work --list-services":
			return "dhcpv6-client", 0, nil
		default:
			return "", 1, nil
		}
	}
	if _, err := d.deploymentZone("work"); err == nil || starts != 0 || !strings.Contains(err.Error(), "work") {
		t.Fatalf("AUD-14 REGRESSION: deploymentZone did not block stopped firewalld when SUDO_USER set and target zone work denies SSH (starts=%d): %v", starts, err)
	}
}
