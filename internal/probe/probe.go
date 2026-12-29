// Package probe checks candidate domain names and local TCP port availability.
package probe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func shuffle[T any](xs []T) error {
	for i := len(xs); i > 1; i-- {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(i)))
		if err != nil {
			return err
		}
		j := int(n.Int64())
		xs[i-1], xs[j] = xs[j], xs[i-1]
	}
	return nil
}

func PortRange(s string) (int, int, error) {
	a, b, _ := strings.Cut(s, "-")
	lo, e1 := strconv.Atoi(a)
	hi, e2 := strconv.Atoi(b)
	if e1 != nil || e2 != nil || lo < 1024 || hi > 65535 || lo > hi {
		return 0, 0, errors.New("端口范围应为 1024–65535 内的 起始端口-结束端口")
	}
	return lo, hi, nil
}

// PickPort briefly binds local TCP ports without connecting to a remote host.
func PickPort(lo, hi, exclude int) (int, error) {
	return PickPortWithUDP(lo, hi, exclude, false)
}

// PickPortWithUDP briefly binds local TCP (and optionally UDP) ports without
// connecting to a remote host.
func PickPortWithUDP(lo, hi, exclude int, needUDP bool) (int, error) {
	// Draw without replacement. Only remember slots swapped with the tail
	// as we go, so the first try costs the same for any range.
	swaps := make(map[int]int)
	portAt := func(slot int) int {
		if p, ok := swaps[slot]; ok {
			return p
		}
		return lo + slot
	}
	var last error
	for size := hi - lo + 1; size > 0; size-- {
		slot := 0
		if size > 1 {
			draw, err := rand.Int(rand.Reader, big.NewInt(int64(size)))
			if err != nil {
				return 0, err
			}
			slot = int(draw.Int64())
		}
		p := portAt(slot)
		if slot != size-1 {
			swaps[slot] = portAt(size - 1)
		}
		if p == exclude {
			continue
		}
		ln, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", p))
		if err != nil {
			last = err
			continue
		}
		if err = ln.Close(); err != nil {
			return 0, err
		}
		// On dual-stack hosts, skip ports already occupied on IPv6 (ignore EAFNOSUPPORT on IPv4-only hosts).
		if ln6, err6 := net.Listen("tcp6", fmt.Sprintf("[::]:%d", p)); err6 == nil {
			_ = ln6.Close()
		} else if errors.Is(err6, syscall.EADDRINUSE) {
			last = err6
			continue
		}
		if needUDP {
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: p})
			if err != nil {
				last = err
				continue
			}
			if err = conn.Close(); err != nil {
				return 0, err
			}
			if conn6, err6 := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified, Port: p}); err6 == nil {
				_ = conn6.Close()
			} else if errors.Is(err6, syscall.EADDRINUSE) {
				last = err6
				continue
			}
		}
		return p, nil
	}
	if last != nil {
		if needUDP {
			return 0, fmt.Errorf("无可同时绑定 TCP 和 UDP 的端口，最近一次错误为 %w", last)
		}
		return 0, fmt.Errorf("无可绑定的 TCP 端口，最近一次错误为 %w", last)
	}
	return 0, errors.New("范围内没有不同的备选端口")
}

var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var tld = regexp.MustCompile("^[a-z][a-z0-9-]+$")

func isReservedDomain(name string) bool {
	return name == "localhost" ||
		strings.HasSuffix(name, ".localhost") ||
		strings.HasSuffix(name, ".local") ||
		strings.HasSuffix(name, ".internal") ||
		strings.HasSuffix(name, ".arpa")
}

// Domains parses, normalizes and deduplicates a user-supplied candidate list.
func Domains(s string) ([]string, error) {
	var names []string
	seen := map[string]bool{}
	for i, line := range strings.Split(s, "\n") {
		part, _, _ := strings.Cut(line, "#")
		name := strings.ToLower(strings.TrimSpace(part))
		if name == "" {
			continue
		}
		labels := strings.Split(name, ".")
		valid := len(name) <= 253 && len(labels) >= 2 && tld.MatchString(labels[len(labels)-1])
		for _, v := range labels {
			valid = valid && label.MatchString(v)
		}
		if !valid {
			return nil, fmt.Errorf("第 %d 行应为纯域名，请去除协议、端口及路径", i+1)
		}
		if isReservedDomain(name) {
			return nil, fmt.Errorf("第 %d 行不能使用内部或保留域名 %q", i+1, name)
		}
		if !seen[name] {
			names = append(names, name)
			seen[name] = true
		}
	}
	if len(names) == 0 || len(names) > 32 {
		return nil, errors.New("请提供 1–32 个不同的授权域名")
	}
	return names, nil
}

// Handshake dials the checked address but authenticates the original DNS name.
func Handshake(ctx context.Context, addr, name string, roots *x509.CertPool) (time.Time, error) {
	d := tls.Dialer{Config: &tls.Config{ServerName: name, MinVersion: tls.VersionTLS13,
		RootCAs: roots, NextProtos: []string{"h2"}}}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return time.Time{}, err
	}
	defer c.Close()
	state := c.(*tls.Conn).ConnectionState()
	if state.NegotiatedProtocol != "h2" {
		return time.Time{}, errors.New("未协商 HTTP/2")
	}
	return state.PeerCertificates[0].NotAfter, nil
}

var (
	shared          = netip.MustParsePrefix("100.64.0.0/10")
	benchmark       = netip.MustParsePrefix("198.18.0.0/15")
	ietfProtocol    = netip.MustParsePrefix("192.0.0.0/24")
	ipv6NAT64Prefix = netip.MustParsePrefix("64:ff9b::/96")
	ipv6NAT64Local  = netip.MustParsePrefix("64:ff9b:1::/48")
	ipv6DocPrefix   = netip.MustParsePrefix("2001:db8::/32")
	ipv6Discard     = netip.MustParsePrefix("100::/64")

	lookupNetIP    = net.DefaultResolver.LookupNetIP
	interfaceAddrs = net.InterfaceAddrs
)

func publicIPv4(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	b := ip.As4()
	if b[0] == 0 || b[0] >= 224 {
		return false
	}
	return !shared.Contains(ip) && !benchmark.Contains(ip) && !ietfProtocol.Contains(ip)
}

func publicIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if ip.Is4() {
		return publicIPv4(ip)
	}
	if !ip.IsGlobalUnicast() || ipv6DocPrefix.Contains(ip) || ipv6NAT64Local.Contains(ip) || ipv6Discard.Contains(ip) {
		return false
	}
	if ipv6NAT64Prefix.Contains(ip) {
		b := ip.As16()
		embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		return publicIPv4(embedded)
	}
	return true
}

// Resolve rejects the entire answer if any address fails the destination checks.
func Resolve(ctx context.Context, name string) ([]netip.Addr, error) {
	trimmed := strings.ToLower(strings.TrimSpace(name))
	if names, err := Domains(trimmed); err != nil || len(names) != 1 || names[0] != trimmed {
		return nil, errors.New("目标域名无效")
	}
	ips, err := lookupNetIP(ctx, "ip", trimmed)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("没有可用 IP 地址")
	}
	local, err := interfaceAddrs()
	if err != nil {
		return nil, err
	}
	var v4 []netip.Addr
	for _, rawIP := range ips {
		if !publicIP(rawIP) {
			return nil, errors.New("目标解析含非公网 IP 地址")
		}
		ip := rawIP.Unmap()
		for _, a := range local {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(net.IP(ip.AsSlice())) {
				return nil, errors.New("目标指向本机")
			}
		}
		if rawIP.Is4() {
			v4 = append(v4, ip)
		}
	}
	if len(v4) == 0 {
		return nil, errors.New("没有公网 IPv4 地址")
	}
	return v4, nil
}

// Check retains the single-attempt policy for manual selections.
func Check(ctx context.Context, name string) error {
	ips, err := Resolve(ctx, name)
	if err != nil {
		return err
	}
	_, err = Handshake(ctx, net.JoinHostPort(ips[0].String(), "443"), name, nil)
	return err
}

type CheckFunc func(context.Context, string) error

// PickSNI tries candidates in random order until one passes or the budget expires.
func PickSNI(ctx context.Context, names []string, exclude string, check CheckFunc) (string, error) {
	if err := shuffle(names); err != nil {
		return "", err
	}
	var failures []error
	for _, name := range names {
		if name == exclude {
			continue
		}
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("候选域名检查中止 %w", err)
		}
		attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := check(attempt, name)
		cancel()
		if err == nil {
			return name, nil
		}
		failures = append(failures, fmt.Errorf("%s 检查失败 %w", name, err))
	}
	if len(failures) == 0 {
		return "", errors.New("缺少不同于当前 SNI 的候选域名")
	}
	return "", fmt.Errorf("没有通过检查的 SNI\n%w", errors.Join(failures...))
}
