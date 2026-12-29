//go:build !linux

package app

import (
	"fmt"
	"net"
	"os"
	"syscall"
)

func unprivilegedClientProcess(string, bool) (*syscall.SysProcAttr, error) { return nil, nil }
func verifyChildDroppedPrivileges(int, uint32, uint32) error               { return nil }
func verifyUnixPeerPID(net.Conn, int, uint32, bool) error                  { return nil }
func hasSSHDAncestor() bool                                                { return false }
func rootOwned(os.FileInfo) bool                                           { return false }
func meshGroupOwned(os.FileInfo) bool                                      { return false }
func safeChownChmodDir(string, int, int, uint32) error                     { return nil }
func safeChownChmodRegular(string, int, int, uint32) error                 { return nil }
func safeRepairAgentTrigger(string, int, int, uint32) error                { return nil }
func safeCreateRegularIfMissing(string, uint32) error                      { return nil }

func openDirNoFollow(dir string) (*os.File, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("拒绝打开符号链接或非目录 %s", dir)
	}
	return os.Open(dir)
}
