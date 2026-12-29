package app

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// hasCapSysPtrace reports whether the current process holds CAP_SYS_PTRACE
// (bit 19 in CapEff), which Linux requires to inspect /proc/<pid>/fd/* of a
// child process that dropped privileges (and thus became non-dumpable).
func hasCapSysPtrace() bool {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	const capSysPtrace uint64 = 1 << 19
	for _, line := range strings.Split(string(data), "\n") {
		val, ok := strings.CutPrefix(line, "CapEff:")
		if !ok {
			continue
		}
		mask, err := strconv.ParseUint(strings.TrimSpace(val), 16, 64)
		return err == nil && mask&capSysPtrace != 0
	}
	return false
}

// lookupUnprivilegedAccount resolves the dedicated low-privilege account used
// for temporary Xray-core helper processes (preferring _xrayctl-mesh, then
// nobody/nfsnobody). Refuses UID 0 or GID 0.
func lookupUnprivilegedAccount() (uint32, uint32, error) {
	for _, name := range []string{meshUserName, "nobody", "nfsnobody"} {
		u, err := user.Lookup(name)
		if err != nil {
			continue
		}
		pu, e1 := strconv.ParseUint(u.Uid, 10, 32)
		pg, e2 := strconv.ParseUint(u.Gid, 10, 32)
		if e1 == nil && e2 == nil && pu > 0 && pg > 0 {
			return uint32(pu), uint32(pg), nil
		}
	}
	return 0, 0, fmt.Errorf("未找到可用的低权限系统账户（%s 或 nobody），拒绝以 root 运行临时核心", meshUserName)
}

// unprivilegedClientProcess returns a SysProcAttr with Pdeathsig=SIGKILL that
// strictly drops privileges from root (UID 0) to a dedicated unprivileged
// account with zero supplementary groups (SEC-09). When running as root, any
// inability to drop privileges (missing unprivileged user, inaccessible exe
// path, or missing CAP_SYS_PTRACE when socket ownership inspection is needed)
// fails closed and returns an error instead of falling back to root.
func unprivilegedClientProcess(exe string, needProcInspect bool) (*syscall.SysProcAttr, error) {
	attr := &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if os.Geteuid() != 0 {
		return attr, nil
	}
	if needProcInspect && !hasCapSysPtrace() {
		return nil, errors.New("拒绝以 root 权限启动临时核心：当前环境缺少 CAP_SYS_PTRACE，无法在降权后校验套接字归属")
	}
	uid, gid, err := lookupUnprivilegedAccount()
	if err != nil {
		return nil, err
	}
	// Verify every parent directory and exe itself are executable by (uid, gid)
	// so temporary core helpers never fail silently or require elevated privileges.
	if !pathAccessibleToUser(exe, uid, gid) {
		return nil, fmt.Errorf("拒绝以 root 权限启动临时核心：可执行路径 %s 无法由低权限账户 (uid=%d, gid=%d) 访问或执行", exe, uid, gid)
	}
	attr.Credential = &syscall.Credential{
		Uid:         uid,
		Gid:         gid,
		Groups:      []uint32{},
		NoSetGroups: false,
	}
	return attr, nil
}

func modeAllows(st *syscall.Stat_t, uid, gid uint32, permMask uint32) bool {
	mode := uint32(st.Mode)
	if st.Uid == uid {
		return (mode>>6)&permMask == permMask
	}
	if st.Gid == gid {
		return (mode>>3)&permMask == permMask
	}
	return mode&permMask == permMask
}

func pathAccessibleToUser(path string, uid, gid uint32) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	info, err := os.Stat(abs)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !modeAllows(st, uid, gid, 05) { // r-x on executable
		return false
	}
	for dir := filepath.Dir(abs); ; dir = filepath.Dir(dir) {
		dinfo, err := os.Stat(dir)
		if err != nil || !dinfo.IsDir() {
			return false
		}
		dst, ok := dinfo.Sys().(*syscall.Stat_t)
		if !ok || !modeAllows(dst, uid, gid, 01) { // --x traverse on parent dirs
			return false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
	}
	return true
}

// verifyChildDroppedPrivileges inspects /proc/<pid>/status when running as root
// to verify the temporary core helper actually dropped UID, GID, supplementary
// groups, and effective/permitted capabilities.
func verifyChildDroppedPrivileges(pid int, wantUID, wantGID uint32) error {
	if os.Geteuid() != 0 || pid <= 0 {
		return nil
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return fmt.Errorf("无法校验临时核心进程 %d 的降权状态，%w", pid, err)
	}
	return parseProcStatusDroppedPrivileges(string(data), wantUID, wantGID)
}

func parseProcStatusDroppedPrivileges(status string, wantUID, wantGID uint32) error {
	if wantUID == 0 || wantGID == 0 {
		return errors.New("临时核心进程目标降权 UID/GID 不能为 0")
	}
	var seenUID, seenGID, seenGroups, seenCapEff, seenCapPrm, seenCapInh, seenCapAmb bool
	for _, line := range strings.Split(status, "\n") {
		if val, ok := strings.CutPrefix(line, "Uid:"); ok {
			fields := strings.Fields(val)
			if len(fields) < 4 {
				return errors.New("临时核心进程 Uid 状态格式异常")
			}
			for _, f := range fields[:4] {
				v, err := strconv.ParseUint(f, 10, 32)
				if err != nil || v == 0 || uint32(v) != wantUID {
					return fmt.Errorf("临时核心进程未正确降权（Uid=%s，期望 %d）", strings.TrimSpace(val), wantUID)
				}
			}
			seenUID = true
		} else if val, ok := strings.CutPrefix(line, "Gid:"); ok {
			fields := strings.Fields(val)
			if len(fields) < 4 {
				return errors.New("临时核心进程 Gid 状态格式异常")
			}
			for _, f := range fields[:4] {
				v, err := strconv.ParseUint(f, 10, 32)
				if err != nil || v == 0 || uint32(v) != wantGID {
					return fmt.Errorf("临时核心进程未正确降权（Gid=%s，期望 %d）", strings.TrimSpace(val), wantGID)
				}
			}
			seenGID = true
		} else if val, ok := strings.CutPrefix(line, "Groups:"); ok {
			for _, f := range strings.Fields(val) {
				v, err := strconv.ParseUint(f, 10, 32)
				if err != nil {
					return fmt.Errorf("临时核心进程 Groups 状态格式异常 (%q)", strings.TrimSpace(val))
				}
				if v == 0 {
					return errors.New("临时核心进程仍保留 root (gid=0) 附加用户组")
				}
			}
			seenGroups = true
		} else if val, ok := strings.CutPrefix(line, "CapEff:"); ok {
			mask, err := strconv.ParseUint(strings.TrimSpace(val), 16, 64)
			if err != nil || mask != 0 {
				return fmt.Errorf("临时核心进程仍保留有效特权能力 (CapEff=%s)", strings.TrimSpace(val))
			}
			seenCapEff = true
		} else if val, ok := strings.CutPrefix(line, "CapPrm:"); ok {
			mask, err := strconv.ParseUint(strings.TrimSpace(val), 16, 64)
			if err != nil || mask != 0 {
				return fmt.Errorf("临时核心进程仍保留许可特权能力 (CapPrm=%s)", strings.TrimSpace(val))
			}
			seenCapPrm = true
		} else if val, ok := strings.CutPrefix(line, "CapInh:"); ok {
			mask, err := strconv.ParseUint(strings.TrimSpace(val), 16, 64)
			if err != nil || mask != 0 {
				return fmt.Errorf("临时核心进程仍保留可继承特权能力 (CapInh=%s)", strings.TrimSpace(val))
			}
			seenCapInh = true
		} else if val, ok := strings.CutPrefix(line, "CapAmb:"); ok {
			mask, err := strconv.ParseUint(strings.TrimSpace(val), 16, 64)
			if err != nil || mask != 0 {
				return fmt.Errorf("临时核心进程仍保留环境特权能力 (CapAmb=%s)", strings.TrimSpace(val))
			}
			seenCapAmb = true
		}
	}
	if !seenUID || !seenGID || !seenGroups || !seenCapEff || !seenCapPrm || !seenCapInh || !seenCapAmb {
		return errors.New("临时核心进程 /proc/pid/status 缺少必需的降权校验字段")
	}
	return nil
}

// verifyUnixPeerPID confirms via SO_PEERCRED that the peer listening on a local
// Unix domain socket matches the expected child process PID (and UID when
// privilege drop was enforced).
func verifyUnixPeerPID(conn net.Conn, wantPID int, wantUID uint32, checkUID bool) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("本地隧道连接不是 Unix 域套接字")
	}
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return fmt.Errorf("无法校验本地隧道套接字进程凭据，%w", err)
	}
	var ucred *syscall.Ucred
	var ctlErr error
	if err := rawConn.Control(func(fd uintptr) {
		ucred, ctlErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return fmt.Errorf("读取本地隧道套接字进程凭据失败，%w", err)
	}
	if ctlErr != nil {
		return fmt.Errorf("本地隧道 SO_PEERCRED 校验失败，%w", ctlErr)
	}
	if wantPID <= 0 || int(ucred.Pid) != wantPID {
		return fmt.Errorf("本地隧道套接字归属进程不匹配（pid=%d，期望 %d）", ucred.Pid, wantPID)
	}
	if checkUID && ucred.Uid != wantUID {
		return fmt.Errorf("本地隧道套接字归属用户不匹配（uid=%d，期望 %d）", ucred.Uid, wantUID)
	}
	return nil
}

func parseProcStatusNameAndPPid(status string) (string, int) {
	var name string
	var ppid int
	for _, line := range strings.Split(status, "\n") {
		if val, ok := strings.CutPrefix(line, "Name:"); ok {
			name = strings.TrimSpace(val)
		} else if val, ok := strings.CutPrefix(line, "PPid:"); ok {
			ppid, _ = strconv.Atoi(strings.TrimSpace(val))
		}
	}
	return name, ppid
}

// hasSSHDAncestor walks /proc/<pid>/status upward from the parent process to
// detect an active SSH session even when sudo env_reset strips SSH_* variables.
func hasSSHDAncestor() bool {
	pid := os.Getppid()
	seen := make(map[int]bool, 16)
	for range 64 {
		if pid <= 1 || seen[pid] {
			return false
		}
		seen[pid] = true
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			return false
		}
		name, ppid := parseProcStatusNameAndPPid(string(data))
		if name == "sshd" || name == "sshd-session" || strings.HasPrefix(name, "sshd:") {
			return true
		}
		pid = ppid
	}
	return false
}

func openDirNoFollow(dir string) (*os.File, error) {
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("拒绝打开符号链接目录 %s", dir)
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), dir)
	if f == nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("无法打开目录 %s", dir)
	}
	return f, nil
}

func rootOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0
}

// meshGroupOwned reports whether info's group is the dedicated unprivileged
// _xrayctl-mesh group, used to allow 0710 traverse-only access on /var/lib/xrayctl.
func meshGroupOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	u, err := user.Lookup(meshUserName)
	if err != nil {
		return false
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	return err == nil && uint32(gid) == stat.Gid
}

// safeChownChmodDir opens dir with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC and applies
// fchmod(tight) -> fchown -> fchmod(mode) on the file descriptor (never following symlinks).
func safeChownChmodDir(dir string, uid, gid int, mode uint32) error {
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("拒绝修改托管目录路径上的符号链接 %s", dir)
		}
		return err
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return fmt.Errorf("拒绝修改非目录 %s", dir)
	}
	if err := syscall.Fchmod(fd, mode&0700); err != nil {
		return err
	}
	if err := syscall.Fchown(fd, uid, gid); err != nil {
		return err
	}
	return syscall.Fchmod(fd, mode)
}

// safeChownChmodRegular opens dir/name with openat(O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC),
// verifies it is a regular non-hardlinked file (S_IFREG, Nlink == 1), and applies
// fchmod(tight) -> fchown -> fchmod(mode) strictly on the open file descriptor
// (preventing root symlink/hardlink LPE and over-permissive transition windows).
func safeChownChmodRegular(path string, uid, gid int, mode uint32) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	dirfd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("拒绝修改托管目录路径上的符号链接 %s", dir)
		}
		return err
	}
	defer syscall.Close(dirfd)

	fd, err := syscall.Openat(dirfd, base, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("拒绝修改托管路径上的符号链接 %s", path)
		}
		return err
	}
	defer syscall.Close(fd)

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return fmt.Errorf("拒绝修改非普通文件或硬链接 %s", path)
	}
	if err := syscall.Fchmod(fd, mode&0700); err != nil {
		return err
	}
	if err := syscall.Fchown(fd, uid, gid); err != nil {
		return err
	}
	return syscall.Fchmod(fd, mode)
}

func unlinkatDir(dirfd int, base string) error {
	const atRemoveDir = 0x200
	p, err := syscall.BytePtrFromString(base)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(syscall.SYS_UNLINKAT, uintptr(dirfd), uintptr(unsafe.Pointer(p)), uintptr(atRemoveDir))
	if errno != 0 {
		return errno
	}
	return nil
}

// safeRepairAgentTrigger enforces ownership/mode on an agent-writable trigger
// file (agent/sync.trigger). If a compromised unprivileged agent planted a
// symlink, directory, FIFO, socket, or hardlink (Nlink > 1), it safely unlinks
// or atomically quarantines the entry relative to dirfd without dereferencing
// or descending into it, then recreates a clean regular file with the target
// owner and mode so root reconciliation cannot be bricked.
func safeRepairAgentTrigger(path string, uid, gid int, mode uint32) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	dirfd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("拒绝修改托管目录路径上的符号链接 %s", dir)
		}
		return err
	}
	defer syscall.Close(dirfd)

	fd, err := syscall.Openat(dirfd, base, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err == nil {
		var st syscall.Stat_t
		statErr := syscall.Fstat(fd, &st)
		if statErr == nil && st.Mode&syscall.S_IFMT == syscall.S_IFREG && st.Nlink == 1 {
			defer syscall.Close(fd)
			if err := syscall.Fchmod(fd, mode&0700); err != nil {
				return err
			}
			if err := syscall.Fchown(fd, uid, gid); err != nil {
				return err
			}
			return syscall.Fchmod(fd, mode)
		}
		isDir := statErr == nil && st.Mode&syscall.S_IFMT == syscall.S_IFDIR
		_ = syscall.Close(fd)
		if statErr != nil {
			return statErr
		}
		if isDir {
			if rmErr := unlinkatDir(dirfd, base); rmErr != nil {
				var rnd [8]byte
				_, _ = rand.Read(rnd[:])
				quarantine := fmt.Sprintf(".%s.quarantine-%s", base, hex.EncodeToString(rnd[:]))
				if renErr := syscall.Renameat(dirfd, base, dirfd, quarantine); renErr != nil {
					return fmt.Errorf("隔离异常目录 %s 失败，%w", path, renErr)
				}
			}
		} else {
			if ulErr := syscall.Unlinkat(dirfd, base); ulErr != nil && !errors.Is(ulErr, syscall.ENOENT) {
				return fmt.Errorf("移除异常触发文件 %s 失败，%w", path, ulErr)
			}
		}
	} else if errors.Is(err, syscall.ENOENT) {
		return nil
	} else if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENXIO) {
		if ulErr := syscall.Unlinkat(dirfd, base); ulErr != nil && !errors.Is(ulErr, syscall.ENOENT) {
			return fmt.Errorf("移除异常符号链接/套接字 %s 失败，%w", path, ulErr)
		}
	} else {
		return err
	}

	newFD, err := syscall.Openat(dirfd, base, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return fmt.Errorf("重建触发文件 %s 失败，%w", path, err)
	}
	defer syscall.Close(newFD)
	if err := syscall.Fchmod(newFD, mode&0700); err != nil {
		return err
	}
	if err := syscall.Fchown(newFD, uid, gid); err != nil {
		return err
	}
	return syscall.Fchmod(newFD, mode)
}

// safeCreateRegularIfMissing atomically creates an empty regular file with
// O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC if it does not exist.
func safeCreateRegularIfMissing(path string, mode uint32) error {
	fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, mode)
	if err != nil {
		if errors.Is(err, syscall.EEXIST) {
			return nil
		}
		return err
	}
	return syscall.Close(fd)
}
