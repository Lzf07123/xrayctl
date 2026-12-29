package app

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"xrayctl/internal/probe"
)

const (
	defaultSNIDir    = "/etc/xrayctl/sni.d"
	maxSNIDirEntries = 64
	maxSNIPEMBlocks  = 16
)

func validateSNIPath(path string, isDir bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("授权路径不能是符号链接 %s", path)
	}
	if isDir {
		if !info.IsDir() {
			return errors.New("授权目录必须是普通目录")
		}
	} else if !info.Mode().IsRegular() {
		return fmt.Errorf("授权文件必须是普通文件 %s", path)
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Errorf("授权路径不得设置特殊权限位 %s", path)
	}
	if info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("授权路径不得对同组或其他用户可写 %s", path)
	}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		if !rootOwned(info) {
			return fmt.Errorf("授权路径必须归属 root %s", path)
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		strictDefault := abs == defaultSNIDir || strings.HasPrefix(abs, defaultSNIDir+string(filepath.Separator))
		for p := filepath.Dir(abs); ; p = filepath.Dir(p) {
			pinfo, err := os.Lstat(p)
			if err != nil {
				return err
			}
			if pinfo.Mode()&os.ModeSymlink != 0 || !pinfo.IsDir() {
				return fmt.Errorf("授权父目录不能是符号链接 %s", p)
			}
			if !rootOwned(pinfo) || pinfo.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
				return fmt.Errorf("授权父目录权限或归属异常 %s", p)
			}
			if pinfo.Mode().Perm()&0022 != 0 && (strictDefault || pinfo.Mode()&os.ModeSticky == 0) {
				return fmt.Errorf("授权父目录不得对同组或其他用户可写 %s", p)
			}
			parent := filepath.Dir(p)
			if parent == p {
				break
			}
		}
	}
	return nil
}

// The directory is an explicit inventory. Never follow links or expand
// wildcards, and never use names from certificates fetched over the network.
func candidates(o options) ([]string, error) {
	if o.pool != "" {
		if o.sniDir != "" {
			return nil, errors.New("--sni-directory 与 --sni-file 互斥")
		}
		if err := validateSNIPath(o.pool, false); err != nil {
			return nil, err
		}
		data, err := managedFile(o.pool)
		if err != nil {
			return nil, err
		}
		return probe.Domains(data)
	}
	dir := o.sniDir
	if dir == "" {
		dir = defaultSNIDir
	}
	if err := validateSNIPath(dir, true); err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("请提供授权目录或 --sni-file，%w", err)
		}
		return nil, err
	}
	dirFile, err := openDirNoFollow(dir)
	if err != nil {
		return nil, fmt.Errorf("请提供授权目录或 --sni-file，%w", err)
	}
	entries, err := dirFile.ReadDir(maxSNIDirEntries + 1)
	_ = dirFile.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > maxSNIDirEntries {
		return nil, fmt.Errorf("授权目录 %s 文件数量超过上限 (%d)", dir, maxSNIDirEntries)
	}
	slices.SortFunc(entries, func(a, b os.DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})
	var pool strings.Builder
	for _, entry := range entries {
		ext := filepath.Ext(entry.Name())
		if ext != ".txt" && ext != ".crt" {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if err := validateSNIPath(path, false); err != nil {
			return nil, err
		}
		data, err := managedFile(path)
		if err != nil {
			return nil, err
		}
		if ext == ".txt" {
			pool.WriteString(data)
			pool.WriteByte('\n')
		} else {
			if strings.Contains(data, "PRIVATE KEY-----") {
				return nil, fmt.Errorf("%s 应只包含 PEM 公共证书", path)
			}
			rest := []byte(data)
			leafCount := 0
			blockCount := 0
			for {
				rest = bytes.TrimSpace(rest)
				if len(rest) == 0 {
					break
				}
				blockCount++
				if blockCount > maxSNIPEMBlocks {
					return nil, fmt.Errorf("%s 包含过多 PEM 区块", path)
				}
				block, next := pem.Decode(rest)
				if block == nil {
					return nil, fmt.Errorf("%s 包含无效或截断的 PEM 数据", path)
				}
				if block.Type != "CERTIFICATE" {
					return nil, fmt.Errorf("%s 应只包含 PEM 公共证书", path)
				}
				cert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					return nil, fmt.Errorf("%s 缺少有效站点证书，%w", path, err)
				}
				rest = next
				if cert.IsCA {
					continue
				}
				leafCount++
				for _, name := range cert.DNSNames {
					if strings.HasPrefix(name, "*.") {
						continue
					}
					// A SAN must be one exact name, never a list or a comment.
					names, err := probe.Domains(name)
					if err != nil || len(names) != 1 || names[0] != strings.ToLower(name) {
						return nil, fmt.Errorf("%s 包含无效的 DNS 名称", path)
					}
					pool.WriteString(names[0])
					pool.WriteByte('\n')
				}
			}
			if leafCount == 0 {
				return nil, fmt.Errorf("%s 缺少有效站点证书", path)
			}
		}
		if pool.Len() > 65536 {
			return nil, errors.New("授权候选内容超过 64 KiB")
		}
	}
	return probe.Domains(pool.String())
}

type sniReport struct {
	Passed    int     `json:"passed"`
	Samples   int     `json:"samples"`
	MeanMS    float64 `json:"mean_ms"`
	ExpiresAt string  `json:"expires_at,omitempty"`
}

func summarize(r probe.Result) *sniReport {
	s := &sniReport{Passed: r.Passed, Samples: probe.Samples, MeanMS: float64(r.Latency.Microseconds()) / 1000}
	if !r.Expiry.IsZero() {
		s.ExpiresAt = r.Expiry.UTC().Format(time.RFC3339)
	}
	return s
}

type sniResult struct {
	Name string `json:"name"`
	OK   bool   `json:"ok"`
	sniReport
}

func describeSNI(r probe.Result) *sniResult {
	return &sniResult{Name: r.Name, OK: r.Ready(), sniReport: *summarize(r)}
}

func (s sniReport) String() string {
	return fmt.Sprintf("握手 %d/%d · 平均 %.1f ms · 证书到期 %s", s.Passed, s.Samples, s.MeanMS, s.ExpiresAt)
}

func (d deployment) recommend(ctx context.Context, names []string, host, exclude string) (probe.Result, error) {
	names = slices.DeleteFunc(names, func(name string) bool { return name == host || name == exclude })
	results, err := probe.Rank(ctx, names, d.measure)
	if err == nil {
		return results[0], nil
	}
	for _, r := range results {
		if r.Err != nil {
			err = errors.Join(err, fmt.Errorf("%s · 握手 %d/%d · %w", r.Name, r.Passed, probe.Samples, r.Err))
		}
	}
	return probe.Result{}, err
}

func buildSNIFlagSet(action string, o *options, jsonOutput *bool) (*flag.FlagSet, bool) {
	fs := newLongFlagSet("sni " + action)
	if action == "check" || action == "best" {
		fs.BoolVar(jsonOutput, "json", false, "以 JSON 输出各站点握手次数、平均耗时和证书到期时间")
	}
	switch action {
	case "list", "best":
		fs.StringVar(&o.pool, "sni-file", "", "授权域名列表")
		fs.StringVar(&o.sniDir, "sni-directory", "", "授权资产目录，默认 "+defaultSNIDir)
	case "check":
		fs.Usage = func() { fmt.Fprintln(fs.Output(), "xrayctl sni check [--json] · 只检查当前站点") }
	default:
		return nil, false
	}
	return fs, true
}

func runSNI(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "--help" {
		_, err := fmt.Fprintln(out, "xrayctl sni list | best [--sni-directory 目录 | --sni-file 文件] 或 xrayctl sni check，best 和 check 支持 --json")
		return err
	}
	if isSingleDashOption(args[0]) {
		return rejectShortOption(args[0])
	}
	action := args[0]
	var o options
	var jsonOutput bool
	fs, ok := buildSNIFlagSet(action, &o, &jsonOutput)
	if !ok {
		return errors.New("请使用 sni list、sni best 或 sni check")
	}
	if err := parseLongFlags(fs, args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("不接受额外的位置参数")
	}
	names, err := sniNames(action, o)
	if err != nil {
		if jsonOutput {
			return writeSNIResults(out, action, nil, err)
		}
		return err
	}
	if action == "list" {
		_, err = fmt.Fprintln(out, strings.Join(names, "\n"))
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	results, err := probe.Rank(ctx, names, probe.Measure)
	if jsonOutput {
		return writeSNIResults(out, action, results, err)
	}
	for _, r := range results {
		var writeErr error
		if r.Ready() {
			_, writeErr = fmt.Fprintf(out, "%s · %s\n", r.Name, summarize(r))
		} else {
			_, writeErr = fmt.Fprintf(out, "%s · 握手 %d/%d · %v\n", r.Name, r.Passed, probe.Samples, r.Err)
		}
		if writeErr != nil {
			return writeErr
		}
	}
	if err == nil && action == "best" {
		_, err = fmt.Fprintln(out, "推荐 SNI", results[0].Name)
	}
	return err
}

func sniNames(action string, o options) ([]string, error) {
	if action != "check" {
		return candidates(o)
	}
	if err := checkPlatform(); err != nil {
		return nil, err
	}
	if err := preparePath(defaultState, true); err != nil {
		return nil, err
	}
	if err := checkPending(defaultState); err != nil {
		return nil, err
	}
	s, err := load(defaultState)
	if err != nil {
		return nil, err
	}
	if s.SNI == "" {
		return nil, errors.New("尚未选择 SNI")
	}
	return []string{s.SNI}, nil
}

func writeSNIResults(out io.Writer, action string, results []probe.Result, checkErr error) error {
	rows := make([]sniResult, 0, len(results))
	for _, result := range results {
		rows = append(rows, *describeSNI(result))
	}
	report := object{"ok": checkErr == nil, "results": rows}
	if action == "best" && checkErr == nil && len(rows) > 0 {
		report["best"] = rows[0].Name
	}
	_, err := out.Write(asJSON(report))
	return errors.Join(checkErr, err)
}
