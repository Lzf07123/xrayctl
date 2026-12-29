package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestPorts(t *testing.T) {
	for _, r := range []string{"1023-2000", "a-10000", "65535-65536", "39999-30000"} {
		if _, _, e := PortRange(r); e == nil {
			t.Fatal(r)
		}
	}
	l, e := net.Listen("tcp4", "0.0.0.0:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	p := l.Addr().(*net.TCPAddr).Port
	if _, e := PickPort(p, p, 0); e == nil {
		t.Fatal("selected occupied port")
	}
	if _, e := PickPort(p, p, p); e == nil {
		t.Fatal("selected excluded port")
	}
	if _, e := PickPort(p-1, p, p-1); e == nil {
		t.Fatal("selected an excluded or occupied port")
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := PickPort(p-1, p, p-1); err != nil || got != p {
		t.Fatal("missed the only eligible port", got, err)
	}
	// PickPortWithUDP must skip a port whose UDP socket is occupied even when TCP is free.
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	up := u.LocalAddr().(*net.UDPAddr).Port
	if _, err := PickPortWithUDP(up, up, 0, true); err == nil {
		t.Fatal("selected UDP-occupied port when needUDP=true")
	}
	lo, hi := max(1024, up-4), min(65535, up+4)
	free, err := PickPortWithUDP(lo, hi, up, true)
	if err != nil {
		t.Fatal(err)
	}
	lo, hi = min(up, free), max(up, free)
	if got, err := PickPortWithUDP(lo, hi, 0, true); err != nil || got == up || got < lo || got > hi {
		t.Fatalf("expected PickPortWithUDP to skip UDP-occupied port %d, got %d (%v)", up, got, err)
	}
}

func TestCandidates(t *testing.T) {
	for _, s := range []string{
		"*.example.com", "localhost", "foo.localhost", "SUB.LOCALHOST", "printer.local",
		"mesh.internal", "svc.INTERNAL", "1.0.0.127.in-addr.arpa", "router.home.arpa",
		"127.0.0.1", "a.com:443", "https://a.com", "-name.test", "example..com", "",
	} {
		if _, e := Domains(s); e == nil {
			t.Fatalf("expected invalid/internal domain rejected: %q", s)
		}
	}
	for _, ip := range []string{
		"127.0.0.1", "10.0.1.2", "169.254.169.254", "100.64.0.1",
		"198.18.0.1", "198.19.255.254", "192.0.0.1", "224.0.0.1", "240.0.0.1",
		"::1", "0.0.0.0", "::ffff:1.1.1.1",
	} {
		if publicIPv4(netip.MustParseAddr(ip)) {
			t.Fatalf("expected non-public IPv4 rejected: %s", ip)
		}
	}
	for _, ip := range []string{
		"::1", "::", "fe80::1", "fc00::1", "fd12::1", "ff02::1", "2001:db8::1",
		"64:ff9b::127.0.0.1", "64:ff9b::169.254.169.254", "64:ff9b::10.0.0.1",
		"64:ff9b:1::1", "100::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
		"::ffff:169.254.169.254", "::ffff:198.18.0.1", "::ffff:192.0.0.1",
	} {
		if publicIP(netip.MustParseAddr(ip)) {
			t.Fatalf("expected non-public IP rejected: %s", ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "203.0.113.10", "2606:4700:4700::1111", "64:ff9b::1.1.1.1"} {
		if !publicIP(netip.MustParseAddr(ip)) {
			t.Fatalf("expected public IP accepted: %s", ip)
		}
	}
	names, e := Domains("One.test # first\r\none.test\n# comment\ntwo.test\n")
	if e != nil || len(names) != 2 {
		t.Fatal(names, e)
	}
	got, e := PickSNI(context.Background(), names, "", func(ctx context.Context, s string) error {
		if s == "two.test" {
			return nil
		}
		return errors.New("bad TLS")
	})
	if e != nil || got != "two.test" {
		t.Fatal(got, e)
	}
}

func TestResolveValidatesAAAAAndReservedRanges(t *testing.T) {
	origLookup := lookupNetIP
	origIfaces := interfaceAddrs
	t.Cleanup(func() {
		lookupNetIP = origLookup
		interfaceAddrs = origIfaces
	})

	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
			&net.IPNet{IP: net.ParseIP("198.51.100.9"), Mask: net.CIDRMask(32, 32)},
			&net.IPNet{IP: net.ParseIP("2606:4700:4700::9999"), Mask: net.CIDRMask(128, 128)},
		}, nil
	}

	var queriedNetwork string
	lookupNetIP = func(_ context.Context, network, host string) ([]netip.Addr, error) {
		queriedNetwork = network
		switch host {
		case "dual.example.com":
			return []netip.Addr{
				netip.MustParseAddr("203.0.113.10"),
				netip.MustParseAddr("2606:4700:4700::1111"),
			}, nil
		case "mixed-ula.example.com":
			return []netip.Addr{
				netip.MustParseAddr("203.0.113.10"),
				netip.MustParseAddr("fd00::1"),
			}, nil
		case "mixed-ll6.example.com":
			return []netip.Addr{
				netip.MustParseAddr("203.0.113.10"),
				netip.MustParseAddr("fe80::1"),
			}, nil
		case "mixed-loop6.example.com":
			return []netip.Addr{
				netip.MustParseAddr("203.0.113.10"),
				netip.MustParseAddr("::1"),
			}, nil
		case "mixed-nat64-imds.example.com":
			return []netip.Addr{
				netip.MustParseAddr("203.0.113.10"),
				netip.MustParseAddr("64:ff9b::169.254.169.254"),
			}, nil
		case "mixed-mapped.example.com":
			return []netip.Addr{
				netip.MustParseAddr("203.0.113.10"),
				netip.MustParseAddr("::ffff:127.0.0.1"),
			}, nil
		case "bench.example.com":
			return []netip.Addr{netip.MustParseAddr("198.18.0.1")}, nil
		case "ietf.example.com":
			return []netip.Addr{netip.MustParseAddr("192.0.0.1")}, nil
		case "v6only.example.com":
			return []netip.Addr{netip.MustParseAddr("2606:4700:4700::1111")}, nil
		case "self-v6.example.com":
			return []netip.Addr{
				netip.MustParseAddr("203.0.113.10"),
				netip.MustParseAddr("2606:4700:4700::9999"),
			}, nil
		case "self-v4.example.com":
			return []netip.Addr{netip.MustParseAddr("198.51.100.9")}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}

	got, err := Resolve(context.Background(), "dual.example.com")
	if err != nil || queriedNetwork != "ip" || len(got) != 1 || got[0].String() != "203.0.113.10" {
		t.Fatalf("dual-stack public resolve failed: net=%q got=%v err=%v", queriedNetwork, got, err)
	}
	for _, host := range []string{
		"foo.localhost",
		"foo.local",
		"foo.internal",
		"foo.arpa",
		"mixed-ula.example.com",
		"mixed-ll6.example.com",
		"mixed-loop6.example.com",
		"mixed-nat64-imds.example.com",
		"mixed-mapped.example.com",
		"bench.example.com",
		"ietf.example.com",
		"v6only.example.com",
		"self-v6.example.com",
		"self-v4.example.com",
	} {
		if ips, err := Resolve(context.Background(), host); err == nil {
			t.Fatalf("expected Resolve(%q) to fail, got %v", host, ips)
		}
	}
}

func TestHandshake(t *testing.T) {
	for _, tc := range []struct {
		name            string
		h2, trust, pass bool
		version         uint16
	}{
		{"example.com", true, true, true, tls.VersionTLS13},
		{"wrong.invalid", true, true, false, tls.VersionTLS13},
		{"example.com", true, false, false, tls.VersionTLS13},
		{"example.com", false, true, false, tls.VersionTLS13},
		{"example.com", true, true, false, tls.VersionTLS12},
	} {
		s := httptest.NewUnstartedServer(nil)
		s.Config.ErrorLog = log.New(io.Discard, "", 0)
		s.EnableHTTP2 = tc.h2
		s.TLS = &tls.Config{MaxVersion: tc.version}
		s.StartTLS()
		roots := x509.NewCertPool()
		if tc.trust {
			roots.AddCert(s.Certificate())
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		expiry, err := Handshake(ctx, s.Listener.Addr().String(), tc.name, roots)
		cancel()
		s.Close()
		if (err == nil) != tc.pass {
			t.Fatalf("%+v: %v", tc, err)
		}
		if tc.pass && !expiry.Equal(s.Certificate().NotAfter) {
			t.Fatal("wrong certificate expiration")
		}
	}
}

func TestRankPrefersHealthyCertMargin(t *testing.T) {
	now := time.Now()
	measure := func(_ context.Context, name string) Result {
		switch name {
		case "fast-expiring.example":
			return Result{Name: name, Passed: Samples, Latency: 10 * time.Millisecond, Expiry: now.Add(2 * time.Hour)}
		case "healthy.example":
			return Result{Name: name, Passed: Samples, Latency: 25 * time.Millisecond, Expiry: now.Add(60 * 24 * time.Hour)}
		default:
			return Result{Name: name, Err: errors.New("fail")}
		}
	}
	results, err := Rank(context.Background(), []string{"fast-expiring.example", "healthy.example"}, measure)
	if err != nil || results[0].Name != "healthy.example" {
		t.Fatalf("expected healthy cert candidate first, got %+v (err=%v)", results, err)
	}
	// If only a near-expiry candidate passes, Rank must still return it rather than failing.
	only, err := Rank(context.Background(), []string{"fast-expiring.example"}, measure)
	if err != nil || only[0].Name != "fast-expiring.example" {
		t.Fatalf("expected single near-expiry candidate to still qualify, got %+v (err=%v)", only, err)
	}
}
