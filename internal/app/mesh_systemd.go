package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"xrayctl/internal/core"
	"xrayctl/internal/mesh"
)

const (
	meshUserName       = "_xrayctl-mesh"
	meshAgentUnit      = "xrayctl-mesh.service"
	meshIssuerSocket   = "xrayctl-mesh-issuer.socket"
	meshIssuerService  = "xrayctl-mesh-issuer.service"
	meshSyncService    = "xrayctl-sync.service"
	meshSyncPath       = "xrayctl-sync.path"
	meshSyncTimer      = "xrayctl-sync.timer"
	staticGuardTimer   = "xrayctl-static-guard.timer"
	staticGuardService = "xrayctl-static-guard.service"
	routeProbeTimer    = "xrayctl-route-probe.timer"
	routeProbeService  = "xrayctl-route-probe.service"
	xrayctlBinPath     = "/usr/local/bin/xrayctl"
)

const meshAgentUnitText = `[Unit]
Description=xrayctl mesh control-plane and heartbeat agent
After=network-online.target xrayctl.service
Wants=network-online.target

[Service]
Type=simple
User=` + meshUserName + `
Group=` + meshUserName + `
ExecStart=` + xrayctlBinPath + ` mesh _agent
StandardOutput=journal
StandardError=journal
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
LockPersonality=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/lib/xrayctl/mesh/agent /var/lib/xrayctl/mesh/events.jsonl
Restart=on-failure
RestartSec=5
TimeoutStopSec=15

[Install]
WantedBy=multi-user.target
`

const meshIssuerSocketText = `[Unit]
Description=xrayctl mesh on-demand root certificate issuer socket

[Socket]
ExecStartPre=/usr/bin/install -d -o root -g ` + meshUserName + ` -m 0750 /run/xrayctl-mesh
ListenStream=/run/xrayctl-mesh/issuer.sock
SocketMode=0660
SocketUser=root
SocketGroup=` + meshUserName + `
DirectoryMode=0750

[Install]
WantedBy=sockets.target
`

const meshIssuerServiceText = `[Unit]
Description=xrayctl mesh on-demand root certificate issuer
Requires=xrayctl-mesh-issuer.socket

[Service]
Type=simple
ExecStart=` + xrayctlBinPath + ` mesh _issuer --idle-timeout 30s
StandardOutput=journal
StandardError=journal
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
LockPersonality=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX
ReadWritePaths=/var/lib/xrayctl/mesh /run/xrayctl-mesh
TimeoutStopSec=10
`

const meshSyncServiceText = `[Unit]
Description=xrayctl mesh local reconciler and Sub-Store publisher
After=network-online.target xrayctl.service

[Service]
Type=oneshot
ExecStart=` + xrayctlBinPath + ` upstream sync --apply --internal
StandardOutput=journal
StandardError=journal
UMask=0077
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
LockPersonality=yes
SystemCallArchitectures=native
TimeoutStartSec=300
`

const meshSyncPathText = `[Unit]
Description=Watch xrayctl mesh spec sync trigger

[Path]
PathChanged=/var/lib/xrayctl/mesh/agent/sync.trigger
Unit=xrayctl-sync.service
TriggerLimitIntervalSec=10s
TriggerLimitBurst=5

[Install]
WantedBy=multi-user.target
`

const meshSyncTimerText = `[Unit]
Description=Periodic fallback reconciliation for xrayctl mesh

[Timer]
OnBootSec=1m
OnUnitActiveSec=2m
Unit=xrayctl-sync.service

[Install]
WantedBy=timers.target
`

const staticGuardTimerText = `[Unit]
Description=Check the signed static upstream lease independently of mesh sync

[Timer]
OnBootSec=5s
OnUnitInactiveSec=10s
AccuracySec=1s
Unit=xrayctl-static-guard.service

[Install]
WantedBy=timers.target
`

const staticGuardServiceText = `[Unit]
Description=Stop xrayctl on invalid static leases and retry cleanup

[Service]
Type=oneshot
ExecStart=` + xrayctlBinPath + ` mesh _static-guard
UMask=0077
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictNamespaces=yes
LockPersonality=yes
SystemCallArchitectures=native
TimeoutStartSec=60
`

const routeProbeTimerText = `[Unit]
Description=Low-frequency single-route probe timer for xrayctl mesh

[Timer]
OnBootSec=2m
OnUnitInactiveSec=2m
RandomizedDelaySec=20s
AccuracySec=5s
Unit=xrayctl-route-probe.service

[Install]
WantedBy=timers.target
`

const routeProbeServiceText = `[Unit]
Description=Low-frequency single-route verification for xrayctl mesh
After=network-online.target xrayctl.service

[Service]
Type=oneshot
ExecStart=` + xrayctlBinPath + ` mesh _route-probe
StandardOutput=journal
StandardError=journal
UMask=0077
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
LockPersonality=yes
SystemCallArchitectures=native
TimeoutStartSec=45
`

var allMeshUnits = []string{
	staticGuardTimer,
	staticGuardService,
	routeProbeTimer,
	routeProbeService,
	meshAgentUnit,
	meshIssuerSocket,
	meshIssuerService,
	meshSyncService,
	meshSyncPath,
	meshSyncTimer,
}

type meshUnitState struct {
	mainPID        int
	Name           string   `json:"name"`
	Loaded         bool     `json:"loaded"`
	Active         bool     `json:"active"`
	Enabled        bool     `json:"enabled"`
	FragmentPath   string   `json:"fragment_path,omitempty"`
	DropInPaths    []string `json:"drop_in_paths,omitempty"`
	UnexpectedUnit bool     `json:"unexpected_unit,omitempty"`
}

type meshSystemd struct {
	unitDir          string
	binPath          string
	ctl              func(...string) (string, error)
	label            func(string) error
	lastGuardSuccess func() time.Time
}

func restoreMeshLabel(path string) error {
	if _, err := os.Stat("/sys/fs/selinux/enforce"); os.IsNotExist(err) {
		return nil
	}
	if _, err := os.Stat("/usr/sbin/restorecon"); os.IsNotExist(err) {
		return nil
	}
	return restoreLabel(path)
}

// verifyXrayctlBinary validates the executable referenced by root systemd units
// before installing or enabling units, rejecting symlinks, non-regular files,
// missing execute bits, group/world-writable binaries, and (as root on Linux)
// non-root ownership or untrusted/symlink parent directories.
func verifyXrayctlBinary(path string) error {
	if path == "" {
		return errors.New("托管可执行文件路径不能为空")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("无法校验托管可执行文件 %s，%w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("拒绝使用符号链接或非普通文件作为托管可执行程序 %s", path)
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Errorf("托管可执行文件不得设置特殊权限位 %s", path)
	}
	if info.Mode().Perm()&0111 == 0 {
		return fmt.Errorf("托管可执行文件缺少可执行权限 %s (%04o)", path, info.Mode().Perm())
	}
	if info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("托管可执行文件不得对同组或其他用户可写 %s (%04o)", path, info.Mode().Perm())
	}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		if !rootOwned(info) {
			return fmt.Errorf("托管可执行文件必须归属 root %s", path)
		}
		if err := preparePath(path, true); err != nil {
			return fmt.Errorf("托管可执行文件路径安全校验失败 %s，%w", path, err)
		}
	}
	return nil
}

func defaultMeshSystemd() meshSystemd {
	return meshSystemd{
		unitDir: "/etc/systemd/system",
		binPath: xrayctlBinPath,
		ctl: func(args ...string) (string, error) {
			return command(30*time.Second, "/usr/bin/systemctl", args...)
		},
		label:            restoreMeshLabel,
		lastGuardSuccess: lastStaticGuardSuccess,
	}
}

func (m meshSystemd) unitPath(name string) string {
	dir := m.unitDir
	if dir == "" {
		dir = "/etc/systemd/system"
	}
	return filepath.Join(dir, name)
}

func (m meshSystemd) verifyManagedBinary() (string, error) {
	bin := m.binPath
	if bin == "" {
		if m.unitDir == "" || m.unitDir == "/etc/systemd/system" {
			bin = xrayctlBinPath
		} else {
			return "", nil
		}
	}
	if err := verifyXrayctlBinary(bin); err != nil {
		return "", err
	}
	return bin, nil
}

func (m meshSystemd) verifyInstalledUnit(name string) error {
	return m.verifyUnitSource(m.inspectUnit(name))
}

func (m meshSystemd) verifyUnitSource(st meshUnitState) error {
	name := st.Name
	if len(st.DropInPaths) > 0 {
		return fmt.Errorf("发现未受控的 systemd 覆盖配置 %s (%s)，拒绝接管", name, strings.Join(st.DropInPaths, ", "))
	}
	if (name == staticGuardTimer || name == staticGuardService) && (!st.Loaded || st.FragmentPath != m.unitPath(name)) {
		return fmt.Errorf("静态授权检查单元 %s 未从受管路径加载", name)
	}
	if (m.unitDir == "" || m.unitDir == "/etc/systemd/system") && st.Loaded && st.FragmentPath != "" && st.FragmentPath != m.unitPath(name) {
		return fmt.Errorf("托管单元 %s 实际加载路径异常 (%s != %s)，拒绝接管", name, st.FragmentPath, m.unitPath(name))
	}
	return nil
}

func (m meshSystemd) inspectUnit(name string) meshUnitState {
	st := meshUnitState{Name: name}
	if m.ctl == nil {
		return st
	}
	out, err := m.ctl("show", "--property=LoadState,ActiveState,UnitFileState,FragmentPath,DropInPaths,MainPID", name)
	if err != nil {
		return st
	}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "MainPID":
			st.mainPID, _ = strconv.Atoi(v)
		case "LoadState":
			st.Loaded = v == "loaded"
		case "ActiveState":
			st.Active = v == "active" || (name != staticGuardTimer && v == "listening")
		case "UnitFileState":
			st.Enabled = v == "enabled" || (name != staticGuardTimer && v == "static")
		case "FragmentPath":
			st.FragmentPath = v
		case "DropInPaths":
			if name == staticGuardTimer {
				st.DropInPaths = strings.Fields(v)
			} else {
				st.DropInPaths = unexpectedSystemdDropIns(v)
			}
		}
	}
	if len(st.DropInPaths) > 0 || (st.Loaded && st.FragmentPath != "" && st.FragmentPath != m.unitPath(name)) {
		st.UnexpectedUnit = true
	}
	return st
}

// Compare executable identities, including an unlinked executable still
// running after an RPM update. Never execute or parse a service's /proc image.
func (m meshSystemd) agentBinary(pid int) (mesh.SoftwareVersion, bool) {
	if pid <= 0 || m.binPath == "" {
		return mesh.SoftwareVersion{}, false
	}
	running, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return mesh.SoftwareVersion{}, false
	}
	installed, err := os.Stat(m.binPath)
	changed := err == nil && !os.SameFile(running, installed)
	if self, err := os.Stat("/proc/self/exe"); err == nil && os.SameFile(self, running) {
		return softwareVersion("").Validated(), changed
	}
	return mesh.SoftwareVersion{}, changed
}

func (m meshSystemd) localVersions(status *mesh.NodeStatus, pid int) {
	status.Software = softwareVersion(status.Software.CoreVersion).Validated()
	status.AgentSoftware, status.AgentBinaryChanged = m.agentBinary(pid)
}

func (m meshSystemd) installUnits(isControlPlane bool) error {
	if m.ctl == nil {
		return nil
	}
	bin, err := m.verifyManagedBinary()
	if err != nil {
		return err
	}
	files := map[string]string{
		meshAgentUnit:      meshAgentUnitText,
		meshSyncService:    meshSyncServiceText,
		meshSyncPath:       meshSyncPathText,
		meshSyncTimer:      meshSyncTimerText,
		staticGuardTimer:   staticGuardTimerText,
		staticGuardService: staticGuardServiceText,
	}
	enableUnits := []string{staticGuardTimer, meshAgentUnit, meshSyncPath, meshSyncTimer}
	if isControlPlane {
		files[meshIssuerSocket] = meshIssuerSocketText
		files[meshIssuerService] = meshIssuerServiceText
		enableUnits = append([]string{meshIssuerSocket}, enableUnits...)
	}
	for name, content := range files {
		p := m.unitPath(name)
		if err := saveMode(p, []byte(content), 0644); err != nil {
			return err
		}
		if m.label != nil {
			if err := m.label(p); err != nil {
				return fmt.Errorf("恢复单元文件 SELinux 标签失败 %s，%w", p, err)
			}
		}
	}
	if m.label != nil && bin != "" {
		if err := m.label(bin); err != nil {
			return fmt.Errorf("恢复可执行文件 SELinux 标签失败 %s，%w", bin, err)
		}
	}
	if _, err := m.ctl("daemon-reload"); err != nil {
		return err
	}
	for name := range files {
		if err := m.verifyInstalledUnit(name); err != nil {
			return err
		}
	}
	if isControlPlane {
		// enable --now alone leaves an already active socket on the old
		// directory permissions and may retain an old issuer process.
		if _, err := m.ctl("stop", meshIssuerService); err != nil {
			return err
		}
		if _, err := m.ctl("restart", meshIssuerSocket); err != nil {
			return err
		}
	}
	for _, u := range enableUnits {
		if _, err := m.ctl("enable", "--now", u); err != nil {
			return fmt.Errorf("启用 %s 失败，%w", u, err)
		}
		if u == staticGuardTimer {
			if err := m.checkStaticGuard(); err != nil {
				return err
			}
		}
	}
	if isControlPlane {
		if _, err := os.Stat(mesh.DefaultIssuerSocket); err != nil {
			return fmt.Errorf("控制面签发器 Socket 不可用，%w", err)
		}
	}
	if _, err := m.ctl("restart", meshAgentUnit); err != nil {
		return fmt.Errorf("重启 %s 失败，%w", meshAgentUnit, err)
	}
	return nil
}

func (m meshSystemd) stopAgent() error {
	if m.ctl == nil {
		return nil
	}
	_, err := m.ctl("stop", meshAgentUnit)
	return err
}

func (m meshSystemd) startAgent() error {
	if m.ctl == nil {
		return nil
	}
	_, err := m.ctl("start", meshAgentUnit)
	return err
}

func (m meshSystemd) enableRouteProbe() error {
	if m.ctl == nil {
		return nil
	}
	bin, err := m.verifyManagedBinary()
	if err != nil {
		return err
	}
	units := map[string]string{
		routeProbeService: routeProbeServiceText,
		routeProbeTimer:   routeProbeTimerText,
	}
	for name, content := range units {
		p := m.unitPath(name)
		if err := saveMode(p, []byte(content), 0644); err != nil {
			return err
		}
		if m.label != nil {
			if err := m.label(p); err != nil {
				return fmt.Errorf("恢复单元文件 SELinux 标签失败 %s，%w", p, err)
			}
		}
	}
	if m.label != nil && bin != "" {
		if err := m.label(bin); err != nil {
			return fmt.Errorf("恢复可执行文件 SELinux 标签失败 %s，%w", bin, err)
		}
	}
	if _, err := m.ctl("daemon-reload"); err != nil {
		return err
	}
	for name := range units {
		if err := m.verifyInstalledUnit(name); err != nil {
			return err
		}
	}
	if _, err := m.ctl("enable", "--now", routeProbeTimer); err != nil {
		return fmt.Errorf("启用 %s 失败，%w", routeProbeTimer, err)
	}
	return nil
}

func (m meshSystemd) disableRouteProbe() error {
	var errs error
	reloaded := false
	for _, name := range []string{routeProbeTimer, routeProbeService} {
		p := m.unitPath(name)
		info, statErr := os.Lstat(p)
		st := m.inspectUnit(name)
		if os.IsNotExist(statErr) && !st.Loaded && !st.Active {
			continue
		}
		if statErr == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
			errs = errors.Join(errs, fmt.Errorf("拒绝删除非普通单元文件 %s", p))
			continue
		}
		if m.ctl != nil && (st.Loaded || st.Active || st.Enabled) {
			_, _ = m.ctl("stop", name)
			_, _ = m.ctl("disable", name)
		}
		if statErr == nil {
			if err := removeFile(p); err != nil {
				errs = errors.Join(errs, err)
			} else {
				reloaded = true
			}
		}
	}
	if reloaded && m.ctl != nil {
		if _, err := m.ctl("daemon-reload"); err != nil {
			errs = errors.Join(errs, err)
		}
		_, _ = m.ctl("reset-failed")
	}
	return errs
}

func (m meshSystemd) removeUnits() ([]string, error) {
	var removed []string
	var errs error
	reloaded := false
	for _, name := range allMeshUnits {
		p := m.unitPath(name)
		info, statErr := os.Lstat(p)
		st := m.inspectUnit(name)
		if os.IsNotExist(statErr) && !st.Loaded && !st.Active {
			continue
		}
		if statErr == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
			errs = errors.Join(errs, fmt.Errorf("拒绝删除非普通单元文件 %s", p))
			continue
		}
		if m.ctl != nil && (st.Loaded || st.Active || st.Enabled) {
			if _, err := m.ctl("stop", name); err != nil {
				after := m.inspectUnit(name)
				if after.Active {
					errs = errors.Join(errs, fmt.Errorf("停止集群单元 %s 失败，%w", name, err))
				}
			}
			if _, err := m.ctl("disable", name); err != nil {
				after := m.inspectUnit(name)
				if after.Enabled {
					errs = errors.Join(errs, fmt.Errorf("禁用集群单元 %s 失败，%w", name, err))
				}
			}
		}
		if statErr == nil {
			if err := removeFile(p); err != nil {
				errs = errors.Join(errs, err)
			} else {
				removed = append(removed, p)
				reloaded = true
			}
		}
	}
	if reloaded && m.ctl != nil {
		if _, err := m.ctl("daemon-reload"); err != nil {
			errs = errors.Join(errs, fmt.Errorf("执行 systemctl daemon-reload 失败，%w", err))
		}
		_, _ = m.ctl("reset-failed")
	}
	// Post-removal verification: ensure no managed unit files or active mesh units remain.
	for _, name := range allMeshUnits {
		p := m.unitPath(name)
		if _, statErr := os.Lstat(p); statErr == nil {
			errs = errors.Join(errs, fmt.Errorf("集群单元文件 %s 卸载后仍残留", p))
		}
		if m.ctl != nil {
			if after := m.inspectUnit(name); after.Active {
				errs = errors.Join(errs, fmt.Errorf("集群单元 %s 卸载后仍在运行", name))
			}
		}
	}
	return removed, errs
}

func ensureMeshUserAndDirs(meshDir string) error {
	agentDir := filepath.Join(meshDir, "agent")
	if err := os.MkdirAll(agentDir, 0750); err != nil {
		return err
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil
	}
	if _, err := user.Lookup(meshUserName); err != nil {
		// Create unprivileged system user _xrayctl-mesh.
		if _, cmdErr := command(15*time.Second, "/usr/sbin/useradd", "--system", "--no-create-home", "--shell", "/sbin/nologin", "--user-group", meshUserName); cmdErr != nil {
			if _, lookupErr := user.Lookup(meshUserName); lookupErr != nil {
				return fmt.Errorf("创建低权限系统用户 %s 失败，%w", meshUserName, cmdErr)
			}
		}
	}
	return fixMeshOwnership(meshDir)
}

// fixMeshOwnership enforces least-privilege ownership and permissions across
// /var/lib/xrayctl and /var/lib/xrayctl/mesh so the unprivileged _xrayctl-mesh
// daemon can traverse into mesh/agent and read shared metadata while keeping
// root-only secrets (selection.json, server.json, revisions/, ca.key.json,
// tokens.json, substore.secret.yaml) strictly inaccessible to it.
func fixMeshOwnership(meshDir string) error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil
	}
	u, err := user.Lookup(meshUserName)
	if err != nil {
		return fmt.Errorf("查找低权限系统用户 %s 失败，无法验证权限边界：%w", meshUserName, err)
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil || uid <= 0 || gid <= 0 {
		return fmt.Errorf("低权限系统用户 %s 的 UID/GID 无效 (%s:%s)", meshUserName, u.Uid, u.Gid)
	}

	var errs error
	// Allow _xrayctl-mesh traverse-only (--x) on /var/lib/xrayctl (0710).
	// All chown/chmod operations use openat(O_NOFOLLOW) + fchown/fchmod to
	// prevent symlink or hardlink privilege escalation by _xrayctl-mesh.
	stateDir := filepath.Dir(meshDir)
	errs = errors.Join(errs, safeChownChmodDir(stateDir, 0, gid, 0710))
	errs = errors.Join(errs, safeChownChmodDir(meshDir, 0, gid, 0750))

	// Shared group-readable metadata.
	for _, name := range []string{"cluster.yaml", "revoked.json", mesh.RouteObserveSummaryFile} {
		errs = errors.Join(errs, safeChownChmodRegular(filepath.Join(meshDir, name), 0, gid, 0640))
	}

	// Ring event log writable by both root and _xrayctl-mesh (in-place under ProtectSystem=strict).
	evPath := filepath.Join(meshDir, "events.jsonl")
	errs = errors.Join(errs, safeCreateRegularIfMissing(evPath, 0660))
	errs = errors.Join(errs, safeChownChmodRegular(evPath, 0, gid, 0660))

	// Strictly root-only secret files & directories.
	for _, name := range []string{
		"ca.key.json", mesh.ControlKeysFile, "tokens.json", "tokens.json.lock", "revoked.json.lock", "revoked.json.bak",
		"substore.secret.yaml", "local_policy.json", "tombstones.json", "sync_meta.json", "root_trust.json",
		"leave_tx.json", "security-audit.jsonl", "security-audit.lock",
		mesh.StaticKeyFile, mesh.StaticVaultKey, "static-vault.json", "static-purge.pending", "static-safety.json", "static-safety.lock",
		mesh.RouteObserveLocalFile, mesh.RouteObserveLocalFile + ".lock", "route_probe.lock",
	} {
		errs = errors.Join(errs, safeChownChmodRegular(filepath.Join(meshDir, name), 0, 0, 0600))
	}
	subDir := filepath.Join(meshDir, "subscriptions")
	errs = errors.Join(errs, safeChownChmodDir(subDir, 0, 0, 0700))

	// Agent-owned directory and STRICT ALLOWLIST of expected files inside it
	// (never iterate arbitrary filenames in an unprivileged-writable directory as root).
	agentDir := filepath.Join(meshDir, "agent")
	if err := os.MkdirAll(agentDir, 0700); err != nil {
		errs = errors.Join(errs, err)
	} else {
		errs = errors.Join(errs, safeChownChmodDir(agentDir, uid, gid, 0700))
		for _, name := range []string{
			"identity.json", "spec.json", "status.json", "static-lease.json",
			"cluster_state.json", "cluster_state.json.lock",
			mesh.RouteObserveCacheFile, mesh.RouteObserveCacheFile + ".lock",
		} {
			errs = errors.Join(errs, safeChownChmodRegular(filepath.Join(agentDir, name), uid, gid, 0600))
		}
		// Safely repair or quarantine malicious non-regular/symlink/hardlink files
		// planted at agent/sync.trigger so root reconciliation cannot be DoS'd.
		errs = errors.Join(errs, safeRepairAgentTrigger(filepath.Join(agentDir, "sync.trigger"), uid, gid, 0660))
	}
	return errs
}

// restoreStandaloneStateDirMode resets /var/lib/xrayctl back to 0700 root:root
// after leaving a cluster.
func restoreStandaloneStateDirMode(statePath string) error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil
	}
	return safeChownChmodDir(filepath.Dir(statePath), 0, 0, 0700)
}

func verifyControlPlaneListening(port int, timeout time.Duration) error {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp4", addr, 200*time.Millisecond); err == nil {
			_ = c.Close()
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("控制面守护进程未在 %s 监听，请检查 systemctl status %s 与 journalctl -u %s -n 30", addr, meshAgentUnit, meshAgentUnit)
}

// pickLoopbackPort reserves a free 127.0.0.1 TCP port for the control plane.
func pickLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

// pickFreeUDPPort selects an unbound UDP port within rangeSpec (e.g. "49152-65535").
func pickFreeUDPPort(rangeSpec string, exclude int) (int, error) {
	lo, hi, err := mesh.ParsePortRange(rangeSpec)
	if err != nil {
		return 0, err
	}
	span := hi - lo + 1
	for range min(span, 256) {
		draw, err := rand.Int(rand.Reader, big.NewInt(int64(span)))
		if err != nil {
			return 0, err
		}
		p := lo + int(draw.Int64())
		if p == exclude {
			continue
		}
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: p})
		if err != nil {
			continue
		}
		_ = conn.Close()
		return p, nil
	}
	return 0, fmt.Errorf("在范围 %s 内未找到可绑定的空闲 UDP 端口", rangeSpec)
}

func randomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return formatUUID(b[:]), nil
}

func randomHy2Secret() (string, error) {
	id, err := newIdentity()
	if err != nil {
		return "", err
	}
	return id.Private, nil
}

// realityTunnel runs a local Xray-core tunnel client listening on a private 0600
// Unix domain socket inside a 0700 temporary directory and forwarding streams
// to mesh-ctrl.xrayctl.internal:443 over the control plane's VLESS+REALITY endpoint.
type realityTunnel struct {
	sockPath string
	tmpDir   string
	pid      int
	wantUID  uint32
	checkUID bool
	cancel   context.CancelFunc
	done     chan struct{}
}

func validateTunnelCorePath(exe string) error {
	if runtime.GOOS == "linux" && os.Geteuid() == 0 && exe == corePath {
		return preparePath(exe, true)
	}
	abs, err := filepath.Abs(exe)
	if err != nil {
		return err
	}
	for p := abs; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("核心路径不能包含符号链接 %s", p)
		}
		if p == abs {
			if !info.Mode().IsRegular() {
				return fmt.Errorf("核心路径必须为普通文件 %s", p)
			}
			if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
				return fmt.Errorf("核心文件不得设置特殊权限位 %s", p)
			}
			if info.Mode().Perm() != 0755 {
				return fmt.Errorf("核心文件权限必须为 0755，当前为 %04o (%s)", info.Mode().Perm(), p)
			}
			if runtime.GOOS == "linux" && os.Geteuid() == 0 && !rootOwned(info) {
				return fmt.Errorf("核心文件必须归属 root %s", p)
			}
		} else {
			if !info.IsDir() {
				return fmt.Errorf("核心父路径必须为目录 %s", p)
			}
			if info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
				return fmt.Errorf("核心父目录不得设置 SUID/SGID %s", p)
			}
			if runtime.GOOS == "linux" && os.Geteuid() == 0 {
				if !rootOwned(info) {
					return fmt.Errorf("核心父目录必须归属 root %s", p)
				}
				if info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0 {
					return fmt.Errorf("核心父目录不得对同组或其他用户可写 %s", p)
				}
			}
		}
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
	}
	return nil
}

func verifyTunnelCoreExecutable(exe, arch string) error {
	asset, ok := core.ForArch(arch)
	if !ok {
		return fmt.Errorf("不支持的架构 %s，缺少受信任的内置核心摘要，拒绝启动本地隧道", arch)
	}
	if err := validateTunnelCorePath(exe); err != nil {
		return fmt.Errorf("核心路径安全校验失败 %s，%w", exe, err)
	}
	info, err := core.VerifyExecutable(exe, asset.ExeHash)
	if err != nil {
		return fmt.Errorf("拒绝启动未通过摘要校验的核心 %s，%w", exe, err)
	}
	if info.Mode().Perm() != 0755 {
		return fmt.Errorf("核心文件权限必须为 0755，当前为 %04o (%s)", info.Mode().Perm(), exe)
	}
	return nil
}

func startRealityTunnel(ctx context.Context, exe string, ep mesh.ControlPlaneEndpoint) (*realityTunnel, error) {
	if exe == "" {
		exe = corePath
	}
	if err := verifyTunnelCoreExecutable(exe, runtime.GOARCH); err != nil {
		return nil, err
	}
	attr, attrErr := unprivilegedClientProcess(exe, false)
	if attrErr != nil {
		return nil, fmt.Errorf("启动 Control-over-REALITY 本地隧道失败，%w", attrErr)
	}

	baseTmp := ""
	if runtime.GOOS == "linux" && attr != nil && attr.Credential != nil {
		baseTmp = "/tmp"
	}
	tmpDir, err := os.MkdirTemp(baseTmp, "xrayctl-tun-*")
	if err != nil {
		return nil, fmt.Errorf("创建本地隧道临时目录失败，%w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.RemoveAll(tmpDir)
		}
	}()
	if err := os.Chmod(tmpDir, 0700); err != nil {
		return nil, fmt.Errorf("设置本地隧道临时目录权限失败，%w", err)
	}
	var wantUID uint32
	var checkUID bool
	if attr != nil && attr.Credential != nil {
		wantUID = attr.Credential.Uid
		checkUID = true
		if err := os.Chown(tmpDir, int(attr.Credential.Uid), int(attr.Credential.Gid)); err != nil {
			return nil, fmt.Errorf("设置本地隧道临时目录归属失败，%w", err)
		}
		if err := os.Chmod(tmpDir, 0700); err != nil {
			return nil, fmt.Errorf("确认本地隧道临时目录权限失败，%w", err)
		}
	}
	sockPath := filepath.Join(tmpDir, "tunnel.sock")

	cfg := object{
		"log": object{"loglevel": "warning", "access": "none"},
		"inbounds": []object{{
			"listen": sockPath + ",0600", "protocol": "tunnel",
			"settings": object{
				"allowedNetwork": "tcp",
				"rewriteAddress": mesh.ControlDomain,
				"rewritePort":    mesh.ControlVirtualPort,
			},
		}},
		"outbounds": []object{{
			"protocol": "vless",
			"settings": object{
				"address": ep.Host, "port": ep.Port, "id": ep.ControlUUID,
				"flow": flow, "encryption": "none",
			},
			"streamSettings": stream(object{
				"serverName": ep.SNI, "password": ep.PublicKey,
				"shortId": ep.ShortID, "fingerprint": "chrome",
			}),
		}},
	}
	tctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(tctx, exe, "run", "-format", "json", "-c", "stdin:")
	if runtime.GOOS == "linux" {
		cmd.Dir = "/"
	} else {
		cmd.Dir = filepath.Dir(exe)
	}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/nonexistent"}
	cmd.SysProcAttr = attr
	cmd.Stdin = bytes.NewReader(asJSON(cfg))
	stderrBuf := &limitedBuffer{max: 4 << 10}
	cmd.Stderr = stderrBuf
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("启动 Control-over-REALITY 本地隧道失败，%w", err)
	}
	// Verify privilege drop BEFORE spawning cmd.Wait() so the child PID cannot
	// be reaped and reused prior to inspecting /proc/<pid>/status.
	if attr != nil && attr.Credential != nil {
		if privErr := verifyChildDroppedPrivileges(cmd.Process.Pid, attr.Credential.Uid, attr.Credential.Gid); privErr != nil {
			cancel()
			_ = cmd.Wait()
			return nil, fmt.Errorf("Control-over-REALITY 本地隧道权限校验失败，%w", privErr)
		}
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			cancel()
			if detail := summarizeConfigTestError(stderrBuf.buf.Bytes()); detail != "" {
				return nil, fmt.Errorf("Control-over-REALITY 本地隧道提前退出（%s）", detail)
			}
			return nil, errors.New("Control-over-REALITY 本地隧道提前退出")
		default:
		}
		info, lerr := os.Lstat(sockPath)
		if lerr != nil {
			if !os.IsNotExist(lerr) {
				cancel()
				<-done
				return nil, fmt.Errorf("检查本地隧道套接字失败，%w", lerr)
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
			cancel()
			<-done
			return nil, errors.New("本地隧道路径被篡改为非套接字文件")
		}
		if info.Mode().Perm()&0077 != 0 {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if c, err := net.DialTimeout("unix", sockPath, 100*time.Millisecond); err == nil {
			peerErr := verifyUnixPeerPID(c, cmd.Process.Pid, wantUID, checkUID)
			_ = c.Close()
			if peerErr != nil {
				cancel()
				<-done
				return nil, fmt.Errorf("Control-over-REALITY 本地隧道套接字校验失败，%w", peerErr)
			}
			cleanupTmp = false
			return &realityTunnel{
				sockPath: sockPath,
				tmpDir:   tmpDir,
				pid:      cmd.Process.Pid,
				wantUID:  wantUID,
				checkUID: checkUID,
				cancel:   cancel,
				done:     done,
			}, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	return nil, errors.New("等待 Control-over-REALITY 本地隧道就绪超时")
}

func (t *realityTunnel) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	select {
	case <-t.done:
		return nil, errors.New("Control-over-REALITY 本地隧道已退出")
	default:
	}
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "unix", t.sockPath)
	if err != nil {
		return nil, err
	}
	if err := verifyUnixPeerPID(conn, t.pid, t.wantUID, t.checkUID); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (t *realityTunnel) Close() {
	if t == nil {
		return
	}
	t.cancel()
	<-t.done
	if t.tmpDir != "" {
		_ = os.RemoveAll(t.tmpDir)
	}
}
