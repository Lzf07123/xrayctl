package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"xrayctl/internal/core"
	"xrayctl/internal/mesh"
)

func bundledXrayForTest(t *testing.T) string {
	t.Helper()
	if exe := os.Getenv("XRAY_TEST_EXE"); exe != "" {
		return exe
	}
	if runtime.GOOS != "linux" {
		t.Skip("bundled Xray binary requires Linux")
	}
	asset, ok := core.ForArch(runtime.GOARCH)
	if !ok {
		t.Skipf("no bundled Xray archive for arch %s", runtime.GOARCH)
	}
	archivePath := filepath.Join("..", "..", "bin", asset.Name)
	raw, err := asset.ReadFile(archivePath)
	if err != nil {
		t.Skipf("unable to unpack bundled Xray archive %s: %v", archivePath, err)
	}
	// Use a 0755 temp directory so unprivileged privilege-dropped Xray verification
	// helpers (nobody/_xrayctl-mesh) can traverse and execute the unpacked binary.
	dir, err := os.MkdirTemp("", "xrayctl-aud01-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(dir, "xray")
	if err := os.WriteFile(exePath, raw, 0755); err != nil {
		t.Fatal(err)
	}
	return exePath
}

func assertSafeFreedomOutbound(t *testing.T, out object, wantTag string) {
	t.Helper()
	if out["protocol"] != "freedom" {
		t.Fatalf("expected protocol freedom, got %v", out["protocol"])
	}
	if wantTag == "" {
		if _, hasTag := out["tag"]; hasTag {
			t.Fatalf("expected untagged default freedom outbound, got tag=%v", out["tag"])
		}
	} else if out["tag"] != wantTag {
		t.Fatalf("expected freedom tag %q, got %v", wantTag, out["tag"])
	}
	settings, ok := out["settings"].(map[string]any)
	if !ok {
		t.Fatalf("freedom outbound %q missing settings", wantTag)
	}
	rules, ok := settings["finalRules"].([]any)
	if !ok || len(rules) != 2 {
		t.Fatalf("freedom outbound %q expected 2 finalRules (block + allow), got %#v", wantTag, settings["finalRules"])
	}
	blockRule, ok := rules[0].(map[string]any)
	if !ok || blockRule["action"] != "block" {
		t.Fatalf("freedom outbound %q first rule must be block, got %#v", wantTag, rules[0])
	}
	rawIPs, ok := blockRule["ip"].([]any)
	if !ok {
		t.Fatalf("freedom outbound %q block rule missing ip list", wantTag)
	}
	gotIPs := make([]string, 0, len(rawIPs))
	for _, item := range rawIPs {
		s, _ := item.(string)
		if s == "::ffff:0:0/96" {
			t.Fatalf("freedom outbound %q must not emit ::ffff:0:0/96 (rejected by Xray geodata)", wantTag)
		}
		gotIPs = append(gotIPs, s)
	}
	for _, wantCIDR := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "224.0.0.0/3", "::/128", "::1/128",
		"64:ff9b::/96", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		if !slices.Contains(gotIPs, wantCIDR) {
			t.Fatalf("freedom outbound %q missing blocked CIDR %s in %v", wantTag, wantCIDR, gotIPs)
		}
	}
	allowRule, ok := rules[1].(map[string]any)
	if !ok || allowRule["action"] != "allow" {
		t.Fatalf("freedom outbound %q trailing rule must be allow, got %#v", wantTag, rules[1])
	}
}

func TestAuditAUD01SafeFreedomOutboundStructureAndXrayConfig(t *testing.T) {
	// 1. Standalone default outbound.
	standalone := testNode(t)
	bStandalone, err := standalone.render()
	if err != nil {
		t.Fatal(err)
	}
	var cfgStandalone object
	if err := json.Unmarshal(bStandalone.server, &cfgStandalone); err != nil {
		t.Fatal(err)
	}
	outs := cfgStandalone["outbounds"].([]any)
	if len(outs) != 1 {
		t.Fatalf("expected 1 standalone outbound, got %d", len(outs))
	}
	assertSafeFreedomOutbound(t, outs[0].(map[string]any), "")

	// 2. Multi-route direct outbound.
	multi := testNode(t)
	multi.AllowDirect = true
	multi.Upstreams = []upstream{{
		Name: "JP01", Host: "203.0.113.20", Port: 443,
		UUID: "11111111-1111-4111-8111-111111111111", SNI: "jp.example.com",
		Public: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "0102030405060708",
	}}
	bMulti, err := multi.render()
	if err != nil {
		t.Fatal(err)
	}
	var cfgMulti object
	if err := json.Unmarshal(bMulti.server, &cfgMulti); err != nil {
		t.Fatal(err)
	}
	foundDirect := false
	for _, raw := range cfgMulti["outbounds"].([]any) {
		out := raw.(map[string]any)
		if out["tag"] == "direct" {
			assertSafeFreedomOutbound(t, out, "direct")
			foundDirect = true
		}
	}
	if !foundDirect {
		t.Fatal("missing direct freedom outbound in multi-route server.json")
	}

	// 3. Cluster mesh node: both direct and mesh-exit get safeFreedomOutbound,
	// while mesh-ctrl keeps its exact 127.0.0.1:ControlPort allow rule.
	clustered := testNode(t)
	clustered.AllowDirect = true
	clustered.Mesh = &meshNodeConfig{
		ClusterID:   "cl-1",
		NodeID:      "n-1",
		NodeName:    "HK01",
		Role:        mesh.RoleRelay,
		ControlPort: 18443,
		ControlUUID: "22222222-2222-4222-8222-222222222222",
		ExitUUID:    "33333333-3333-4333-8333-333333333333",
	}
	if err := clustered.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}
	bMesh, err := clustered.render()
	if err != nil {
		t.Fatal(err)
	}
	var cfgMesh object
	if err := json.Unmarshal(bMesh.server, &cfgMesh); err != nil {
		t.Fatal(err)
	}
	var seenDirect, seenMeshExit, seenMeshCtrl bool
	for _, raw := range cfgMesh["outbounds"].([]any) {
		out := raw.(map[string]any)
		switch out["tag"] {
		case "direct":
			assertSafeFreedomOutbound(t, out, "direct")
			seenDirect = true
		case "mesh-exit":
			assertSafeFreedomOutbound(t, out, "mesh-exit")
			seenMeshExit = true
		case "mesh-ctrl":
			settings := out["settings"].(map[string]any)
			if settings["redirect"] != "127.0.0.1:18443" {
				t.Fatalf("mesh-ctrl redirect altered: %v", settings["redirect"])
			}
			rules := settings["finalRules"].([]any)
			if len(rules) != 1 || rules[0].(map[string]any)["action"] != "allow" {
				t.Fatalf("mesh-ctrl finalRules altered: %#v", rules)
			}
			seenMeshCtrl = true
		}
	}
	if !seenDirect || !seenMeshExit || !seenMeshCtrl {
		t.Fatalf("missing expected mesh outbounds: direct=%v mesh-exit=%v mesh-ctrl=%v", seenDirect, seenMeshExit, seenMeshCtrl)
	}

	// 4. Validate ALL rendered configs with the actual bundled Xray-core binary (`xray run -test`).
	exe := bundledXrayForTest(t)
	for name, b := range map[string]bundle{
		"standalone": bStandalone,
		"multi":      bMulti,
		"mesh":       bMesh,
	} {
		if err := verifyConfigs(exe, b); err != nil {
			t.Fatalf("bundled Xray rejected rendered %s config: %v", name, err)
		}
	}
	// 4. Historical pre-v1.11-build.54 revision (FreedomGuard=false) reproduces
	// bare freedom server.json byte-for-byte so checkFiles/verifyRevision pass on
	// upgrade, and normal deployment seamlessly upgrades it to FreedomGuard=true
	// without requiring --force.
	d, r, _, _ := setup(t)
	dir := filepath.Dir(r.path)
	base := deployForTest(t, d, r)
	legacy := base
	legacy.FreedomGuard = false
	legacy.AllowDirect = true
	legacy.Mesh = &meshNodeConfig{
		ClusterID: "4695e2e4f81285f4", NodeID: "node-hk01", NodeName: "HK01",
		Role: mesh.RoleRelay, ExitUUID: "33333333-3333-4333-8333-333333333333",
	}
	legacyBundle, err := legacy.render()
	if err != nil {
		t.Fatal(err)
	}
	if err := storeNode(dir, legacy, legacyBundle); err != nil {
		t.Fatal(err)
	}
	if err := save(filepath.Join(dir, "server.json"), legacyBundle.server); err != nil {
		t.Fatal(err)
	}
	sel, err := load(r.path)
	if err != nil {
		t.Fatal(err)
	}
	sel.Revision = legacy.id()
	if err := save(r.path, asJSON(sel)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.service.checkFiles(dir, sel); err != nil {
		t.Fatalf("checkFiles failed on pre-FreedomGuard legacy server.json: %v", err)
	}
	if err := verifyRevision(dir, legacy.id(), false); err != nil {
		t.Fatalf("verifyRevision failed on pre-FreedomGuard legacy revision: %v", err)
	}
	// Normal sync/up without --force must succeed and automatically activate FreedomGuard.
	upgraded := deployForTest(t, d, request{options: options{path: r.path}, meshConfig: legacy.Mesh, meshSync: true})
	if !upgraded.FreedomGuard {
		t.Fatal("upgraded revision did not activate FreedomGuard")
	}
	bUpgraded, err := upgraded.render()
	if err != nil {
		t.Fatal(err)
	}
	var cfgUpgraded object
	if err := json.Unmarshal(bUpgraded.server, &cfgUpgraded); err != nil {
		t.Fatal(err)
	}
	var gotUpDirect, gotUpExit bool
	for _, raw := range cfgUpgraded["outbounds"].([]any) {
		out := raw.(map[string]any)
		switch out["tag"] {
		case "direct":
			assertSafeFreedomOutbound(t, out, "direct")
			gotUpDirect = true
		case "mesh-exit":
			assertSafeFreedomOutbound(t, out, "mesh-exit")
			gotUpExit = true
		}
	}
	if !gotUpDirect || !gotUpExit {
		t.Fatalf("upgraded revision missing safe freedom outbounds (direct=%v mesh-exit=%v)", gotUpDirect, gotUpExit)
	}
}

func TestAuditAUD01RealXrayFreedomRuntimeSSRFBlocking(t *testing.T) {
	exe := bundledXrayForTest(t)

	// Start local HTTP servers:
	// - ctrlSrv on 127.0.0.1: must be reachable ONLY via ControlUUID -> mesh-ctrl
	// - forbiddenSrv on 127.0.0.1: must be blocked on BOTH direct and mesh-exit
	// - allowedSrv on 127.0.0.2: used to verify trailing {"action":"allow"} allows non-blocked IPs
	ctrlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "mesh-ctrl-ok")
	}))
	defer ctrlSrv.Close()
	ctrlPort := ctrlSrv.Listener.Addr().(*net.TCPAddr).Port

	forbiddenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ssrf-forbidden")
	}))
	defer forbiddenSrv.Close()
	forbiddenPort := forbiddenSrv.Listener.Addr().(*net.TCPAddr).Port

	fallbackTLS := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "fallback")
	}))
	fallbackTLS.EnableHTTP2 = true
	fallbackTLS.Config.ErrorLog = log.New(io.Discard, "", 0)
	fallbackTLS.StartTLS()
	defer fallbackTLS.Close()
	fallbackDst := fallbackTLS.Listener.Addr().(*net.TCPAddr).AddrPort()

	n := testNode(t)
	n.Host = "127.0.0.1"
	n.Port = tcpPort(t)
	n.SNI = "example.com"
	n.AllowDirect = true
	n.Mesh = &meshNodeConfig{
		ClusterID:   "cl-aud01",
		NodeID:      "node-aud01",
		NodeName:    "HK01",
		Role:        mesh.RoleRelay,
		ControlPort: ctrlPort,
		ControlUUID: "55555555-5555-4555-8555-555555555555",
		ExitUUID:    "66666666-6666-4666-8666-666666666666",
	}
	if err := n.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}
	b, err := n.render()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyConfigs(exe, b); err != nil {
		t.Fatal(err)
	}

	// Launch rendered server WITHOUT altering any freedom outbound finalRules!
	var srvCfg object
	if err := json.Unmarshal(b.server, &srvCfg); err != nil {
		t.Fatal(err)
	}
	for _, v := range srvCfg["inbounds"].([]any) {
		v.(object)["listen"] = "127.0.0.1"
	}
	srvCfg["inbounds"].([]any)[0].(object)["streamSettings"].(object)["realitySettings"].(object)["target"] = fallbackDst.String()
	runTestCore(t, exe, srvCfg, n.Port)

	pub, err := n.publicKey()
	if err != nil {
		t.Fatal(err)
	}
	makeClient := func(uuid string) *http.Client {
		socksPort := tcpPort(t)
		cfg := object{
			"log":      object{"loglevel": "warning", "access": "none"},
			"inbounds": []object{{"listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": object{"udp": false}}},
			"outbounds": []object{{
				"protocol":       "vless",
				"settings":       object{"address": "127.0.0.1", "port": n.Port, "id": uuid, "flow": flow, "encryption": "none"},
				"streamSettings": stream(object{"serverName": n.SNI, "password": pub, "shortId": n.ShortID, "fingerprint": "chrome"}),
			}},
		}
		runTestCore(t, exe, cfg, socksPort)
		proxyURL, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", socksPort))
		return &http.Client{
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
			Timeout:   1500 * time.Millisecond,
		}
	}

	// 1. ControlUUID reaches mesh-ctrl on 127.0.0.1:ctrlPort.
	ctrlClient := makeClient(n.Mesh.ControlUUID)
	resp, err := ctrlClient.Get("http://" + mesh.ControlDomain + ":443/ping")
	if err != nil {
		t.Fatalf("mesh-ctrl failed through safeFreedomOutbound config: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "mesh-ctrl-ok" {
		t.Fatalf("unexpected mesh-ctrl body: %q", string(body))
	}

	// 2. General direct client MUST be blocked from reaching loopback services (including ctrlPort & forbiddenPort).
	directClient := makeClient(n.entry(directRoute).UUID)
	for _, target := range []string{
		fmt.Sprintf("http://127.0.0.1:%d/secret", forbiddenPort),
		fmt.Sprintf("http://127.0.0.1:%d/ctrl", ctrlPort),
		"http://169.254.169.254/latest/meta-data/",
	} {
		if r, err := directClient.Get(target); err == nil {
			b, _ := io.ReadAll(r.Body)
			r.Body.Close()
			t.Fatalf("AUD-01 SSRF: direct freedom outbound reached %s (body=%q)", target, string(b))
		}
	}

	// 3. mesh-exit client MUST ALSO be blocked from reaching loopback services (including ctrlPort & forbiddenPort).
	exitClient := makeClient(n.Mesh.ExitUUID)
	for _, target := range []string{
		fmt.Sprintf("http://127.0.0.1:%d/secret", forbiddenPort),
		fmt.Sprintf("http://127.0.0.1:%d/ctrl", ctrlPort),
	} {
		if r, err := exitClient.Get(target); err == nil {
			b, _ := io.ReadAll(r.Body)
			r.Body.Close()
			t.Fatalf("AUD-01 SSRF: mesh-exit freedom outbound reached %s (body=%q)", target, string(b))
		}
	}

	// 4. Verify trailing {"action":"allow"} allows non-blocked destinations while blocking blocked CIDRs:
	// test with 127.0.0.1/32 blocked and 127.0.0.2 allowed.
	ln2, err := net.Listen("tcp4", "127.0.0.2:0")
	if err == nil {
		allowedSrv := &httptest.Server{
			Listener: ln2,
			Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, "public-allowed-ok")
			})},
		}
		allowedSrv.Start()
		defer allowedSrv.Close()
		allowedPort := ln2.Addr().(*net.TCPAddr).Port

		socksPort := tcpPort(t)
		probeCfg := object{
			"log":      object{"loglevel": "warning", "access": "none"},
			"inbounds": []object{{"listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": object{"udp": false}}},
			"outbounds": []object{{
				"protocol": "freedom",
				"settings": object{
					"finalRules": []object{
						{"action": "block", "ip": []string{"127.0.0.1/32", "169.254.0.0/16", "::1/128"}},
						{"action": "allow"},
					},
				},
			}},
		}
		runTestCore(t, exe, probeCfg, socksPort)
		proxyURL, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", socksPort))
		hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 1500 * time.Millisecond}

		if r, err := hc.Get(fmt.Sprintf("http://127.0.0.1:%d/blocked", forbiddenPort)); err == nil {
			r.Body.Close()
			t.Fatal("blocked 127.0.0.1/32 was unexpectedly allowed")
		}
		r, err := hc.Get(fmt.Sprintf("http://127.0.0.2:%d/ok", allowedPort))
		if err != nil {
			t.Fatalf("non-blocked destination failed through block+allow finalRules: %v", err)
		}
		got, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if string(got) != "public-allowed-ok" {
			t.Fatalf("unexpected allowed response: %q", string(got))
		}
	}
}

func TestAuditAUD07UpstreamSSRFIPv6SelfLoopAndPinning(t *testing.T) {
	// 1. address() rejects RFC1918, CGNAT, RFC2544, RFC6890, loopback, IMDS, multicast, and internal suffixes,
	// while retaining RFC5737 test public IPs and public domains.
	for _, bad := range []string{
		"10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1",
		"127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "240.0.0.1",
		"198.18.0.1", "192.0.0.1", "localhost", "foo.localhost", "gw.local", "ctrl.internal", "1.0.0.127.in-addr.arpa",
	} {
		if _, err := address(bad); err == nil {
			t.Fatalf("address(%q) unexpectedly succeeded", bad)
		}
	}
	for _, good := range []string{"203.0.113.10", "198.51.100.5", "1.1.1.1", "exit.example.com"} {
		if _, err := address(good); err != nil {
			t.Fatalf("address(%q) failed: %v", good, err)
		}
	}

	// 2. parseUpstream rejects non-public IPs and internal domains on Hy2 host and SNI.
	for _, link := range []string{
		"hy2://secretpass@10.0.0.5:443/",
		"hy2://secretpass@172.16.0.5:443/",
		"hy2://secretpass@192.168.1.5:443/",
		"hy2://secretpass@100.64.0.5:443/",
		"hy2://secretpass@198.18.0.5:443/",
		"hy2://secretpass@192.0.0.5:443/",
		"hy2://secretpass@169.254.169.254:443/",
		"hy2://secretpass@evil.localhost:443/",
		"hy2://secretpass@svc.internal:443/",
		"hy2://secretpass@203.0.113.10:443/?sni=10.0.0.5",
		"hy2://secretpass@203.0.113.10:443/?sni=evil.internal",
	} {
		if _, err := parseUpstream(link); err == nil {
			t.Fatalf("parseUpstream(%q) unexpectedly succeeded", link)
		}
	}

	// 3. resolveValidatedUpstreamHost / dialValidatedUpstream checks BOTH A and AAAA records.
	origLookup := lookupUpstreamNetIP
	t.Cleanup(func() { lookupUpstreamNetIP = origLookup })

	var queriedNet string
	lookupUpstreamNetIP = func(_ context.Context, network, host string) ([]netip.Addr, error) {
		queriedNet = network
		switch host {
		case "dual-pub.example.com":
			return []netip.Addr{netip.MustParseAddr("203.0.113.50"), netip.MustParseAddr("2606:4700:4700::1111")}, nil
		case "lan-proxy.example.com":
			return []netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil
		case "loop-proxy.example.com":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		case "bad-aaaa-ll.example.com":
			return []netip.Addr{netip.MustParseAddr("203.0.113.50"), netip.MustParseAddr("fe80::1")}, nil
		case "bad-aaaa-ula.example.com":
			return []netip.Addr{netip.MustParseAddr("203.0.113.50"), netip.MustParseAddr("fc00::1")}, nil
		case "bad-aaaa-loop6.example.com":
			return []netip.Addr{netip.MustParseAddr("203.0.113.50"), netip.MustParseAddr("::1")}, nil
		case "bad-aaaa-nat64.example.com":
			return []netip.Addr{netip.MustParseAddr("203.0.113.50"), netip.MustParseAddr("64:ff9b::169.254.169.254")}, nil
		case "bad-aaaa-mapped.example.com":
			return []netip.Addr{netip.MustParseAddr("203.0.113.50"), netip.MustParseAddr("::ffff:169.254.169.254")}, nil
		case "bad-bench.example.com":
			return []netip.Addr{netip.MustParseAddr("198.18.0.1")}, nil
		case "bad-ietf.example.com":
			return []netip.Addr{netip.MustParseAddr("192.0.0.1")}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}

	// Manual proxy allows IPv4 loopback/LAN and dual-stack public, while querying "ip" and rejecting bad AAAA/reserved.
	ip, err := resolveValidatedUpstreamHost(context.Background(), "dual-pub.example.com", true)
	if err != nil || queriedNet != "ip" || ip.String() != "203.0.113.50" {
		t.Fatalf("manual proxy dual-stack failed: net=%q ip=%v err=%v", queriedNet, ip, err)
	}
	if ip, err := resolveValidatedUpstreamHost(context.Background(), "lan-proxy.example.com", true); err != nil || ip.String() != "10.0.0.2" {
		t.Fatalf("manual proxy LAN domain failed: ip=%v err=%v", ip, err)
	}
	for _, bad := range []string{
		"bad-aaaa-ll.example.com",
		"bad-aaaa-ula.example.com",
		"bad-aaaa-loop6.example.com",
		"bad-aaaa-nat64.example.com",
		"bad-aaaa-mapped.example.com",
		"bad-bench.example.com",
		"bad-ietf.example.com",
		"169.254.169.254",
		"198.18.0.1",
		"192.0.0.1",
		"0.0.0.0",
		"foo.localhost",
		"foo.arpa",
	} {
		if _, err := resolveValidatedUpstreamHost(context.Background(), bad, true); err == nil {
			t.Fatalf("manual proxy unexpectedly allowed %q", bad)
		}
	}
	// Non-proxy (VLESS/Hy2) MUST ALSO reject LAN/loopback domains.
	for _, bad := range []string{"lan-proxy.example.com", "loop-proxy.example.com", "bad-aaaa-ll.example.com", "bad-aaaa-ula.example.com", "bad-aaaa-nat64.example.com"} {
		if _, err := resolveValidatedUpstreamHost(context.Background(), bad, false); err == nil {
			t.Fatalf("non-proxy upstream unexpectedly allowed %q", bad)
		}
	}

	// 4. preflightRemotes validates & pins resolved IP BEFORE invoking verify (never launches Xray for SSRF/self-loop!).
	verifyCalled := 0
	var seenRemote upstream
	d := deployment{
		prepareVerify: mockVerification(func(_ context.Context, c node) error {
			verifyCalled++
			if c.remote != nil {
				seenRemote = *c.remote
			}
			return nil
		}),
	}
	base := testNode(t)
	base.Mesh = &meshNodeConfig{ClusterID: "cl", NodeID: "n1", NodeName: "HK01", ControlPort: 18443}
	if err := base.configureHy2(request{hy2Port: "54443"}); err != nil {
		t.Fatal(err)
	}

	// 4a. Hy2 domain resolving to RFC1918 MUST fail before verify is invoked.
	badHy2Node := base
	badHy2Node.Upstreams = []upstream{{Name: "H-LAN", Host: "lan-proxy.example.com", Port: 443, Auth: "pass", SNI: "lan-proxy.example.com"}}
	if err := d.preflightRemotes(badHy2Node); err == nil || verifyCalled != 0 {
		t.Fatalf("preflightRemotes did not block Hy2 domain resolving to RFC1918 before Xray: err=%v calls=%d", err, verifyCalled)
	}

	// 4b. Manual proxy domain resolving to 127.0.0.1 on ControlPort MUST fail self-target check before verify is invoked.
	badSelfProxy := base
	badSelfProxy.Upstreams = []upstream{{Name: "P-CTRL", Host: "loop-proxy.example.com", Port: 18443, Protocol: socks}}
	if err := d.preflightRemotes(badSelfProxy); err == nil || verifyCalled != 0 {
		t.Fatalf("preflightRemotes did not block domain proxy resolving to loopback ControlPort: err=%v calls=%d", err, verifyCalled)
	}

	// 4c. Manual proxy domain with bad AAAA record MUST fail before verify is invoked.
	badAAAAProxy := base
	badAAAAProxy.Upstreams = []upstream{{Name: "P-LL6", Host: "bad-aaaa-ll.example.com", Port: 443, Protocol: httpProxy, TLS: true, SNI: "bad-aaaa-ll.example.com"}}
	if err := d.preflightRemotes(badAAAAProxy); err == nil || verifyCalled != 0 {
		t.Fatalf("preflightRemotes did not block proxy domain with link-local AAAA: err=%v calls=%d", err, verifyCalled)
	}

	// 4d. Valid dual-stack Hy2 domain pins ResolvedIP and preserves SNI when passed to verify!
	goodHy2 := base
	goodHy2.Upstreams = []upstream{{Name: "H-OK", Host: "dual-pub.example.com", Port: 443, Auth: "pass", SNI: "hy2.example.com"}}
	if err := d.preflightRemotes(goodHy2); err != nil || verifyCalled != 1 {
		t.Fatalf("preflightRemotes failed for valid Hy2 domain: err=%v calls=%d", err, verifyCalled)
	}
	if seenRemote.ResolvedIP != "203.0.113.50" || seenRemote.dialAddress() != "203.0.113.50" || seenRemote.SNI != "hy2.example.com" {
		t.Fatalf("preflightRemotes did not pin ResolvedIP while preserving SNI: %+v", seenRemote)
	}
	// Verify rendered outbound uses pinned ResolvedIP while keeping TLS serverName = SNI.
	outHy2 := seenRemote.outbound()
	if outHy2["settings"].(object)["address"] != "203.0.113.50" ||
		outHy2["streamSettings"].(object)["tlsSettings"].(object)["serverName"] != "hy2.example.com" {
		t.Fatalf("manual Hy2 outbound did not pin ResolvedIP with SNI: %#v", outHy2)
	}
	manualHTTPS := upstream{Name: "P-TLS", Host: "dual-pub.example.com", ResolvedIP: "203.0.113.50", Port: 443, Protocol: httpProxy, TLS: true, SNI: "proxy.example.com"}
	outProxy := manualHTTPS.outbound()
	if outProxy["settings"].(object)["address"] != "203.0.113.50" ||
		outProxy["streamSettings"].(object)["tlsSettings"].(object)["serverName"] != "proxy.example.com" {
		t.Fatalf("manual HTTPS proxy outbound did not pin ResolvedIP with SNI: %#v", outProxy)
	}

	// 5. checkRoutes checks both Host and ResolvedIP against n.Host, isSelfAddr, and ControlPort.
	for _, badUp := range []upstream{
		{Name: "v1", Host: "10.0.0.5", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", SNI: "v.example.com", Public: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "01020304"},
		{Name: "v2", Host: "v.example.com", ResolvedIP: base.Host, Port: base.Port, UUID: "11111111-1111-4111-8111-111111111111", SNI: "v.example.com", Public: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "01020304"},
		{Name: "v3", Host: "v.example.com", ResolvedIP: "127.0.0.1", Port: 18443, UUID: "11111111-1111-4111-8111-111111111111", SNI: "v.example.com", Public: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "01020304"},
		{Name: "h1", Host: "h.example.com", ResolvedIP: base.Host, Port: base.Hy2.Port, Auth: "hy-secret", SNI: "h.example.com"},
		{Name: "p1", Host: "proxy.example.com", ResolvedIP: "127.0.0.1", Port: 18443, Protocol: socks},
		{Name: "p2", Host: "proxy.example.com", ResolvedIP: "169.254.169.254", Port: 1080, Protocol: socks},
		{Name: "p3", Host: "evil.localhost", Port: 1080, Protocol: socks},
	} {
		chk := base
		chk.Upstreams = []upstream{badUp}
		if err := chk.checkRoutes(); err == nil {
			t.Fatalf("checkRoutes unexpectedly accepted %+v", badUp)
		}
	}
}

func TestAuditAUD06VerifyTransportFastExitNoWaitRace(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux process privilege/wait test requires Linux")
	}
	falseExe, err := exec.LookPath("false")
	if err != nil {
		t.Skip("false binary not found")
	}
	n := testNode(t)
	n.Host = "127.0.0.1"
	n.Port = tcpPort(t)
	dst := netip.MustParseAddrPort("127.0.0.1:443")

	// Run repeatedly under -race to verify verifyChildDroppedPrivileges + cmd.Wait
	// never races even when the child process exits instantaneously.
	for i := range 5 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := verifyTransport(ctx, falseExe, n, dst, nil)
		cancel()
		if err == nil {
			t.Fatalf("iteration %d: expected verifyTransport with fast-exiting binary to fail", i)
		}
		if !errors.Is(err, errVerifierFailed) {
			t.Fatalf("iteration %d: expected errVerifierFailed, got %v", i, err)
		}
	}
}

func TestAuditAUD14StandaloneVLESSNoUUIDResurrectionAndUpgradeCompat(t *testing.T) {
	legacyDerivedUUID := func(n node, key string) string {
		mac := hmac.New(sha256.New, []byte(n.Private))
		mac.Write([]byte("xrayctl/entry/" + key))
		return formatUUID(mac.Sum(nil))
	}

	// 1. Direct prepareLinks cycle on standalone VLESS node: fresh CSPRNG UUID on add,
	// preserved on re-prepare, and NEVER resurrected after remove + re-add.
	n := testNode(t)
	upJP := upstream{
		Name: "JP01", Host: "203.0.113.20", Port: 443,
		UUID: "11111111-1111-4111-8111-111111111111", SNI: "jp.example.com",
		Public: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "0102030405060708",
	}
	n.Upstreams = []upstream{upJP}
	if err := n.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}
	if n.Links != nil {
		t.Fatal("standalone VLESS node should keep Links nil for backward-compatible naming/diff")
	}
	uuid1 := n.entry("JP01").UUID
	if uuid1 == n.UUID || uuid1 == legacyDerivedUUID(n, "JP01") {
		t.Fatalf("standalone VLESS route must use fresh CSPRNG UUID, got %s", uuid1)
	}
	// Re-prepare preserves active UUID.
	if err := n.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}
	if n.entry("JP01").UUID != uuid1 {
		t.Fatal("active standalone VLESS route UUID changed on re-prepare")
	}
	// Remove JP01 and re-add JP01 -> must issue a brand-new UUID!
	n.Upstreams = nil
	if err := n.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}
	if n.RouteUUIDs != nil {
		t.Fatalf("expected RouteUUIDs cleared when no non-default routes remain, got %v", n.RouteUUIDs)
	}
	n.Upstreams = []upstream{upJP}
	if err := n.prepareLinks(request{}); err != nil {
		t.Fatal(err)
	}
	uuid2 := n.entry("JP01").UUID
	if uuid2 == uuid1 || uuid2 == legacyDerivedUUID(n, "JP01") {
		t.Fatalf("AUD-14 REGRESSION: re-adding JP01 resurrected revoked/derived UUID %s!", uuid2)
	}

	// 2. Full deployment lifecycle: add -> update (same UUID) -> remove -> re-add (brand-new UUID),
	// AND legacy multi-route revision upgrade compatibility!
	d, r, _, _ := setup(t)
	d.checkUpstream = func(context.Context, upstream) error { return nil }
	d.prepareVerify = mockVerification(func(context.Context, node) error { return nil })
	dir := filepath.Dir(r.path)
	deployForTest(t, d, r)

	exitA, exitB, exitC := testNode(t), testNode(t), testNode(t)
	exitA.Host, exitB.Host, exitC.Host = "203.0.113.21", "203.0.113.22", "203.0.113.23"
	fileA := writeTestLink(t, dir, "a.uri", exitA)
	fileB := writeTestLink(t, dir, "b.uri", exitB)
	fileC := writeTestLink(t, dir, "c.uri", exitC)

	addedA := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: "A", upstreamFile: fileA})
	addedAB := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: "B", upstreamFile: fileB})
	origA := addedAB.entry("A").UUID
	origB := addedAB.entry("B").UUID
	if origA != addedA.entry("A").UUID || origB == legacyDerivedUUID(addedAB, "B") {
		t.Fatalf("unexpected standalone route UUIDs: A=%s B=%s", origA, origB)
	}

	// Update B's exit port: client entry UUID for B must remain unchanged.
	exitB.Port++
	fileB2 := writeTestLink(t, dir, "b2.uri", exitB)
	updatedB := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream update", upstreamName: "B", upstreamFile: fileB2})
	if updatedB.entry("B").UUID != origB || updatedB.entry("A").UUID != origA {
		t.Fatal("upstream update changed active standalone VLESS UUID")
	}

	// Remove B, then re-add B: A stays untouched, B gets a BRAND-NEW UUID!
	removedB := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream remove", upstreamName: "B"})
	if removedB.entry("A").UUID != origA {
		t.Fatal("removing B altered A's UUID")
	}
	readdedB := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: "B", upstreamFile: fileB2})
	if readdedB.entry("A").UUID != origA {
		t.Fatal("re-adding B altered A's UUID")
	}
	if readdedB.entry("B").UUID == origB || readdedB.entry("B").UUID == legacyDerivedUUID(readdedB, "B") {
		t.Fatalf("AUD-14 REGRESSION: removing and re-adding standalone VLESS route B resurrected UUID %s", origB)
	}

	// 3. Enabling Hy2 migrates RouteUUIDs into Links without changing active VLESS client UUIDs.
	withHy2 := deployForTest(t, d, request{options: options{path: r.path}, hy2: true})
	if withHy2.RouteUUIDs != nil {
		t.Fatal("expected RouteUUIDs migrated into Links when Hy2 enabled")
	}
	if withHy2.entry("A").UUID != readdedB.entry("A").UUID || withHy2.entry("B").UUID != readdedB.entry("B").UUID {
		t.Fatal("enabling Hy2 changed existing standalone RouteUUIDs")
	}

	// 4. Legacy multi-route revision (RouteUUIDs == nil, Links == nil) upgrade compatibility:
	// adding C keeps active legacy derived UUIDs for A & B while giving C a fresh CSPRNG UUID;
	// removing B and re-adding B generates a fresh CSPRNG UUID instead of resurrecting legacy B!
	legacy := addedAB
	legacy.RouteUUIDs = nil
	legacy.Links = nil
	legacyDerivedA := legacyDerivedUUID(legacy, "A")
	legacyDerivedB := legacyDerivedUUID(legacy, "B")
	if legacy.entry("A").UUID != legacyDerivedA || legacy.entry("B").UUID != legacyDerivedB {
		t.Fatal("legacy revision did not retain derived fallback UUIDs")
	}
	legacyBundle, err := legacy.render()
	if err != nil {
		t.Fatal(err)
	}
	if err := storeNode(dir, legacy, legacyBundle); err != nil {
		t.Fatal(err)
	}
	// Roll back to the legacy revision (exact historical format).
	restoredLegacy := deployForTest(t, d, request{options: options{path: r.path}, rollback: true, revision: legacy.id()})
	if restoredLegacy.id() != legacy.id() {
		t.Fatal("failed to restore legacy multi-route revision")
	}
	// Tag edit on legacy revision must preserve legacy derived UUIDs unchanged.
	taggedLegacy := deployForTest(t, d, request{options: options{path: r.path}, edit: "tag add", tags: []string{"HK"}})
	if taggedLegacy.entry("A").UUID != legacyDerivedA || taggedLegacy.entry("B").UUID != legacyDerivedB || taggedLegacy.RouteUUIDs != nil {
		t.Fatal("tag edit on legacy revision altered active derived UUIDs")
	}
	// Adding C on legacy revision preserves A & B derived UUIDs while assigning C a CSPRNG UUID.
	legacyPlusC := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: "C", upstreamFile: fileC})
	if legacyPlusC.entry("A").UUID != legacyDerivedA || legacyPlusC.entry("B").UUID != legacyDerivedB {
		t.Fatal("adding C on legacy revision broke existing A/B clients")
	}
	if legacyPlusC.entry("C").UUID == legacyDerivedUUID(legacyPlusC, "C") {
		t.Fatal("new route C on upgraded legacy node used deterministic HMAC UUID")
	}
	// Removing B and re-adding B must NEVER resurrect legacyDerivedB!
	deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream remove", upstreamName: "B"})
	readdedLegacyB := deployForTest(t, d, request{options: options{path: r.path}, edit: "upstream add", upstreamName: "B", upstreamFile: fileB})
	if readdedLegacyB.entry("B").UUID == legacyDerivedB {
		t.Fatalf("AUD-14 REGRESSION: re-adding removed legacy route B resurrected derived UUID %s", legacyDerivedB)
	}
}
