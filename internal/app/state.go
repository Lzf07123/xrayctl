package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"xrayctl/internal/core"
	"xrayctl/internal/mesh"
	"xrayctl/internal/probe"
)

type selection struct {
	Static          bool   `json:"cluster_static,omitempty"`
	Schema          string `json:"schema"`
	Port            int    `json:"port"`
	SNI             string `json:"sni"`
	Target          string `json:"target"`
	Zone            string `json:"zone"`
	OwnRuntime      bool   `json:"managed_runtime"`
	OwnPermanent    bool   `json:"managed_permanent"`
	UDPPort         int    `json:"udp_port,omitempty"`
	OwnUDPRuntime   bool   `json:"managed_udp_runtime,omitempty"`
	OwnUDPPermanent bool   `json:"managed_udp_permanent,omitempty"`
	Revision        string `json:"revision,omitempty"`
	Previous        string `json:"previous,omitempty"`
	CoreVersion     string `json:"core_version,omitempty"`
}

const schema = "xrayctl/selection/v1"

var versionNumber = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,2}\.[0-9]{1,2}$`)

func (s selection) version() string {
	if s.CoreVersion == "" && s.Revision != "" {
		return core.LegacyVersion
	}
	return s.CoreVersion
}

const maxStateFileSize = 64 << 10

func readSmallFile(f *os.File) (string, error) {
	b, err := io.ReadAll(io.LimitReader(f, maxStateFileSize+1))
	if len(b) > maxStateFileSize {
		return "", errors.New("文件超过 64 KiB")
	}
	return string(b), err
}

func readSmall(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return readSmallFile(f)
}

func decodeStrictJSON(data string, dst any) error {
	dec := json.NewDecoder(strings.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func load(path string) (selection, error) {
	var s selection
	data, err := privateManagedFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if decodeStrictJSON(data, &s) != nil || !s.valid() {
		return selection{}, errors.New("状态文件格式错误或来自其他程序，拒绝覆盖")
	}
	return s, nil
}

func (s selection) valid() bool {
	if s.UDPPort < 0 || s.UDPPort > 65535 || s.UDPPort != 0 && s.Revision == "" || s.UDPPort == 0 && (s.OwnUDPRuntime || s.OwnUDPPermanent) {
		return false
	}
	if s.CoreVersion != "" && (s.Revision == "" || !versionNumber.MatchString(s.CoreVersion)) {
		return false
	}
	if s.Schema != schema || s.Port < 1 || s.Port > 65535 || s.Target != s.SNI+":443" {
		return false
	}
	if s.Revision != "" && !revisionID.MatchString(s.Revision) || s.Previous != "" && (s.Revision == "" || !revisionID.MatchString(s.Previous)) {
		return false
	}
	names, err := probe.Domains(s.SNI)
	return err == nil && len(names) == 1 && names[0] == s.SNI &&
		(zoneName.MatchString(s.Zone) || (s.Zone == "" && !s.OwnRuntime && !s.OwnPermanent && s.Revision == ""))
}

func save(path string, data []byte) error {
	return saveMode(path, data, 0600)
}

func saveMode(path string, data []byte, mode os.FileMode) error {
	return writeAtomic(path, data, mode, true)
}

func validateWriteTarget(path string, replace bool) error {
	if path == "" {
		return errors.New("写入路径不能为空")
	}
	dir := filepath.Dir(path)
	dinfo, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if dinfo.Mode()&os.ModeSymlink != 0 || !dinfo.IsDir() {
		return fmt.Errorf("拒绝写入符号链接或非目录父路径 %s", dir)
	}
	if runtime.GOOS == "linux" {
		absDir, err := filepath.Abs(dir)
		if err != nil {
			return err
		}
		realDir, err := filepath.EvalSymlinks(absDir)
		if err != nil {
			return err
		}
		if filepath.Clean(realDir) != filepath.Clean(absDir) {
			return fmt.Errorf("拒绝写入含符号链接的父目录 %s", dir)
		}
	}
	df, err := openDirNoFollow(dir)
	if err != nil {
		return err
	}
	_ = df.Close()

	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("拒绝写入符号链接目标 %s", path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("拒绝覆盖非普通文件 %s", path)
		}
		if !replace {
			return &os.PathError{Op: "link", Path: path, Err: os.ErrExist}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func writeAtomic(path string, data []byte, mode os.FileMode, replace bool) error {
	if err := validateWriteTarget(path, replace); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".selection-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if tmp != "" {
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if replace {
		if info, lerr := os.Lstat(path); lerr == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return fmt.Errorf("拒绝覆盖符号链接或非普通文件 %s", path)
			}
		} else if !os.IsNotExist(lerr) {
			return lerr
		}
		err = os.Rename(tmp, path)
	} else {
		// Link publishes a complete export only if the destination is absent.
		// Never fall back to a check followed by an overwriting rename.
		if err = os.Link(tmp, path); err == nil {
			err = os.Remove(tmp)
		}
	}
	if err != nil {
		return err
	}
	tmp = ""
	return syncDir(dir)
}

func managedFile(path string) (string, error) {
	data, err := mesh.ReadFileSafe(path, maxStateFileSize)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func privateManagedFile(path string) (string, error) {
	data, err := mesh.ReadPrivateFileSafe(path, maxStateFileSize)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func removeFile(path string) error {
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return syncDir(filepath.Dir(path))
}
