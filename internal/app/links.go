package app

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"math/big"
	"regexp"
	"slices"
	"strings"

	"xrayctl/internal/mesh"
)

type linkIdentity struct {
	Suffix string
	Auth   string `json:",omitempty"`
}

type route struct {
	protocol, name, exit string
}

func (r route) emergency() bool { return r.protocol == hy2 || r.exit == hy2 }

func linkKey(protocol, name string) string { return protocol + "/" + name }

func (n node) paths() []route {
	if n.Mesh != nil && n.Mesh.NoProxy {
		return nil
	}
	var paths []route
	for _, protocol := range []string{vless, hy2} {
		if protocol == hy2 && n.Hy2 == nil {
			continue
		}
		for _, up := range n.Upstreams {
			if !up.permits(protocol) {
				continue
			}
			paths = append(paths, route{protocol, up.Name, up.protocol()})
		}
		if n.directMode() != directOff {
			paths = append(paths, route{protocol, directRoute, "direct"})
		}
	}
	return paths
}

const suffixLetters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
const suffixDigits = "0123456789"

func randomSuffix() (string, error) {
	const alphabet = suffixLetters + suffixDigits
	for {
		var b [4]byte
		for i := range b {
			pick, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
			if err != nil {
				return "", err
			}
			b[i] = alphabet[pick.Int64()]
		}
		s := string(b[:])
		if strings.ContainsAny(s, suffixLetters) && strings.ContainsAny(s, suffixDigits) {
			return s, nil
		}
	}
}

// A standalone node has no cluster allocation yet. Use the same first number
// as mesh init, without reserving a name or changing its tags.
func localNodeName(tags []string) string {
	reg, seq, _ := mesh.ExtractRegionAndTags(tags)
	if reg == "" {
		reg = "ND"
	}
	if seq > mesh.MaxNodeSeq {
		seq = 1
	}
	return mesh.FormatNodeName(reg, seq)
}

var regionCode = regexp.MustCompile(`^[A-Z]{2,3}[0-9]*$`)

// Keep the exact label rules used by historical Hy2 and Mesh revisions.
func legacyRegion(label string) string {
	parts := strings.FieldsFunc(strings.ToUpper(label), func(r rune) bool { return strings.ContainsRune("-_. ", r) })
	if len(parts) == 0 {
		return "DEFAULT"
	}
	code := parts[0]
	switch code {
	case "香港":
		code = "HK"
	case "台湾", "台灣":
		code = "TW"
	case "日本":
		code = "JP"
	case "新加坡":
		code = "SG"
	case "美国", "美國":
		code = "US"
	case "韩国", "韓國":
		code = "KR"
	}
	if len(parts) > 1 && strings.Trim(parts[1], suffixDigits) == "" {
		code += parts[1]
	}
	if regionCode.MatchString(code) {
		return code
	}
	return strings.ToUpper(label)
}

func (n node) linkBase(protocol, name string) string {
	code := func(p string) string {
		switch p {
		case hy2:
			return "H"
		case socks:
			return "S"
		case httpProxy:
			return "P"
		default:
			return "V"
		}
	}
	var entry string
	switch {
	case n.UnifiedNames:
		entry = n.displayName()
	case n.Mesh != nil && n.Mesh.NodeName != "":
		entry = "xrayctl-" + n.Mesh.NodeName
	default:
		entry = legacyRegion(n.entryLabel())
	}
	base := entry + code(protocol)
	if name == directRoute {
		return base + "direct"
	}
	for _, up := range n.Upstreams {
		if up.Name != name {
			continue
		}
		var exit string
		switch {
		case n.Mesh != nil && n.Mesh.NodeName != "" && up.PeerName != "":
			exit = up.PeerName
		case n.UnifiedNames:
			exit = localNodeName([]string{name})
		default:
			exit = legacyRegion(name)
		}
		return base + "to" + exit + code(up.protocol())
	}
	return ""
}

func (n node) linkName(protocol, name string) string {
	suffix := n.Links[linkKey(protocol, name)].Suffix
	if n.UnifiedNames && n.Links == nil && protocol == vless {
		suffix = n.routeSuffix(name)
	} else if suffix == "" {
		suffix = "待生成"
	}
	return n.linkBase(protocol, name) + "-" + suffix
}

// Display names are independent of credential storage. Standalone VLESS
// routes keep their original derived identities until Mesh or Hy2 is enabled.
func (n node) needsLinkIdentities() bool {
	return n.Mesh != nil || n.Links != nil || n.Hy2 != nil ||
		slices.ContainsFunc(n.Upstreams, func(up upstream) bool { return up.protocol() == hy2 })
}

func (n *node) prepareStandaloneRouteUUIDs(r request) error {
	var keys []string
	for _, p := range n.paths() {
		if p.protocol != vless {
			continue
		}
		if key := n.routeKey(p.name); key != defaultRoute {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		n.RouteUUIDs = nil
		return nil
	}
	// Preserve historical standalone multi-route revisions unchanged during
	// core upgrades or non-route edits when RouteUUIDs was never initialized.
	legacyEdit := n.RouteUUIDs == nil && r.path != "" &&
		(r.upgradeCore || r.edit == "upstream update" || strings.HasPrefix(r.edit, "tag ") ||
			(r.edit == "" && !r.allowDirect))
	if legacyEdit {
		return nil
	}
	old := n.RouteUUIDs
	next := make(map[string]string, len(keys))
	used := map[string]bool{}
	if n.UUID != "" {
		used[n.UUID] = true
	}
	for _, key := range keys {
		if u := old[key]; u != "" {
			next[key] = u
			used[u] = true
			continue
		}
		// When migrating from a legacy multi-route revision (old == nil), retain
		// already-active routes on their existing derived UUID so active clients
		// stay connected; newly added routes always get fresh CSPRNG UUIDs (AUD-14).
		if old == nil && r.path != "" {
			isNewRoute := (r.edit == "upstream add" && key == r.upstreamName) ||
				(r.allowDirect && key == directRoute)
			if !isNewRoute {
				existing := n.entry(key).UUID
				next[key] = existing
				used[existing] = true
				continue
			}
		}
		if r.dry {
			next[key] = ""
			continue
		}
		for {
			var secret [16]byte
			if _, err := rand.Read(secret[:]); err != nil {
				return err
			}
			u := formatUUID(secret[:])
			if !used[u] {
				next[key] = u
				used[u] = true
				break
			}
		}
	}
	if len(next) == 0 {
		n.RouteUUIDs = nil
	} else {
		n.RouteUUIDs = next
	}
	return nil
}

func (n *node) prepareLinks(r request) error {
	if !n.needsLinkIdentities() {
		return n.prepareStandaloneRouteUUIDs(r)
	}
	oldRouteUUIDs := n.RouteUUIDs
	n.RouteUUIDs = nil
	paths := n.paths()
	if len(paths) == 0 && n.directMode() == directOff {
		n.Links = nil
		return nil
	}
	old := n.Links
	n.Links = make(map[string]linkIdentity, len(paths))
	taken := make(map[string]bool)
	isNew := make(map[string]bool, len(paths))
	rotate := r.rotateHy2Password
	if rotate != "" && rotate != directRoute && !n.hasUpstream(rotate) || rotate == directRoute && n.directMode() == directOff {
		return errors.New("--rotate-hy2-password 请指定已启用的上游名称或 @direct")
	}
	// Reserve existing names first, even when a new route sorts before them.
	for _, p := range paths {
		key := linkKey(p.protocol, p.name)
		link := old[key]
		if link.Suffix == "" && link.Auth == "" && r.restoredLinks != nil {
			if restored, ok := r.restoredLinks[key]; ok {
				link = restored
			}
		}
		if p.protocol == vless && link.Auth == "" && oldRouteUUIDs != nil {
			if u := oldRouteUUIDs[n.routeKey(p.name)]; u != "" {
				link.Auth = u
			}
		}
		if link.Suffix == "" {
			isNew[key] = true
		}
		full := n.linkBase(p.protocol, p.name) + "-" + link.Suffix
		if link.Suffix != "" && !taken[full] {
			taken[full] = true
		} else {
			link.Suffix = ""
		}
		if p.protocol == hy2 && rotate == p.name {
			link.Auth = ""
		}
		n.Links[key] = link
	}
	if r.dry {
		return nil
	}
	for _, p := range paths {
		key := linkKey(p.protocol, p.name)
		link := n.Links[key]
		for link.Suffix == "" {
			suffix, err := randomSuffix()
			if err != nil {
				return err
			}
			full := n.linkBase(p.protocol, p.name) + "-" + suffix
			if !taken[full] {
				link.Suffix, taken[full] = suffix, true
			}
		}
		// Generate independent CSPRNG credentials for all Hy2/emergency links
		// and for every newly created non-default VLESS route so removing and
		// re-adding an upstream name never resurrects a revoked client UUID.
		if link.Auth == "" && (p.emergency() || (p.protocol == vless && n.routeKey(p.name) != defaultRoute && isNew[key])) {
			var secret [32]byte
			if _, err := rand.Read(secret[:]); err != nil {
				return err
			}
			if p.protocol == hy2 {
				link.Auth = base64.RawURLEncoding.EncodeToString(secret[:])
			} else {
				link.Auth = formatUUID(secret[:])
			}
		}
		n.Links[key] = link
	}
	return nil
}

func (n node) clientEntry(p route) node {
	if p.protocol == vless {
		return n.entry(p.name)
	}
	h := n.Hy2
	up := upstream{Host: n.Host, Port: h.Port, SNI: h.SNI, Pin: h.Pin, Auth: n.Links[linkKey(hy2, p.name)].Auth}
	return node{Host: n.Host, Port: h.Port, SNI: n.SNI, Tag: n.linkName(hy2, p.name), remote: &up}
}

func (n node) clientConfig(public string) []byte {
	remote := upstream{Host: n.Host, Port: n.Port, UUID: n.UUID, SNI: n.SNI, Public: public, ShortID: n.ShortID}
	if n.remote != nil {
		remote = *n.remote
	}
	return asJSON(object{"log": object{"loglevel": "warning", "access": "none"}, "inbounds": []object{{
		"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": object{"udp": true},
	}}, "outbounds": []object{remote.outbound()}})
}

func (n node) checkIdentities() error {
	seen := map[string]bool{}
	for _, p := range n.paths() {
		link := n.Links[linkKey(p.protocol, p.name)]
		if n.Links != nil && (len(link.Suffix) != 4 || !strings.ContainsAny(link.Suffix, suffixLetters) || !strings.ContainsAny(link.Suffix, suffixDigits) || strings.Trim(link.Suffix, suffixLetters+suffixDigits) != "") {
			return errors.New("线路名称后缀缺失")
		}
		auth := link.Auth
		if p.protocol == vless {
			auth = n.entry(p.name).UUID
			if !uuidPattern.MatchString(auth) {
				return errors.New("VLESS 入口 UUID 无效")
			}
		}
		if auth == "" || seen[auth] || (p.emergency() && link.Auth == "") {
			return errors.New("入口认证信息缺失或重复")
		}
		seen[auth] = true
	}
	return nil
}
