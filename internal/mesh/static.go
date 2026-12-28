package mesh

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

const ClusterStatic = "cluster_static"

var staticName = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N}_.-]{0,63}$`)

type StaticDefinition struct {
	Name      string `yaml:"name" json:"name"`
	Protocol  string `yaml:"protocol" json:"protocol"`
	SecretRef string `yaml:"secretRef" json:"secretRef"`
}

// StaticTarget is signed metadata. Credentials travel separately in a node-bound lease.
type StaticTarget struct {
	StaticDefinition
	Grant uint64 `json:"grant"`
	VLESS bool   `json:"vless,omitempty"`
	Hy2   bool   `json:"hy2,omitempty"`
}

func (s NodeSpec) StaticTarget(name string) (StaticTarget, bool) {
	for _, u := range s.StaticUpstreams {
		if u.Name == name {
			return u, true
		}
	}
	return StaticTarget{}, false
}

func (s *NodeSpec) addStatic(prev NodeSpec, d StaticDefinition, protos []string) StaticTarget {
	i := slices.IndexFunc(s.StaticUpstreams, func(u StaticTarget) bool { return u.Name == d.Name })
	if i < 0 {
		grant := prev.DesiredGen + 1
		if old, ok := prev.StaticTarget(d.Name); ok && old.StaticDefinition == d {
			grant = old.Grant
		}
		i = len(s.StaticUpstreams)
		s.StaticUpstreams = append(s.StaticUpstreams, StaticTarget{StaticDefinition: d, Grant: grant})
	}
	t := &s.StaticUpstreams[i]
	t.VLESS = t.VLESS || slices.Contains(protos, ProtoVLESS)
	t.Hy2 = t.Hy2 || slices.Contains(protos, ProtoHy2)
	if t.Hy2 {
		s.Hy2.Enabled = true
	}
	return *t
}

func validateStatic(s *ClusterSpec) error {
	defs := make(map[string]bool)
	for i := range s.StaticUpstreams {
		d := &s.StaticUpstreams[i]
		if !staticName.MatchString(d.Name) || d.Name == "default" || defs[d.Name] ||
			!subNamePattern.MatchString(d.SecretRef) || strings.Contains(d.SecretRef, "..") {
			return fmt.Errorf("staticUpstreams[%d] 名称重复、保留或凭据引用无效", i)
		}
		d.Protocol = strings.ToLower(d.Protocol)
		switch d.Protocol {
		case ProtoVLESS, ProtoHy2, "socks5", "http", "https":
		default:
			return fmt.Errorf("静态上游 %s 协议无效", d.Name)
		}
		defs[d.Name] = true
	}
	for _, sub := range s.Subscriptions {
		for i, r := range sub.Routes {
			if strings.ToLower(strings.TrimSpace(r.Kind)) != "static" {
				if r.Upstreams != nil {
					return errors.New("仅 static 规则允许 upstreams")
				}
				continue
			}
			e := r.Entry
			if len(e.Nodes) == 0 || len(r.Upstreams) == 0 || len(r.Upstreams) > MaxUpstreamsHardCap ||
				r.Exit != nil || r.ExcludeCombos != nil || r.IncludeStatic != nil ||
				len(e.Regions)+len(e.ExcludeRegions)+len(e.ExcludeNodes)+len(e.Roles)+len(e.Tags)+len(e.ExcludeTags) != 0 ||
				e.ExcludeSelfRegion != nil || e.MaxExitsPerEntry != 0 {
				return fmt.Errorf("订阅 %s routes[%d] 静态规则仅允许 entry.nodes、入口协议及非空 upstreams", sub.Name, i)
			}
			seen := make(map[string]bool)
			for _, name := range r.Upstreams {
				if !defs[name] || seen[name] {
					return fmt.Errorf("订阅 %s routes[%d] 静态上游未定义或重复", sub.Name, i)
				}
				seen[name] = true
			}
			seen = make(map[string]bool)
			for _, name := range e.Nodes {
				key := strings.ToUpper(strings.TrimSpace(name))
				if seen[key] {
					return fmt.Errorf("订阅 %s routes[%d] 静态入口重复", sub.Name, i)
				}
				seen[key] = true
			}
		}
	}
	return nil
}

// Validate assignments on administrative edits. Heartbeats and removals must
// still compile when a formerly authorized member has gone away.
func ValidateStaticMembers(s ClusterSpec, records []ClusterNodeRecord) error {
	byName := make(map[string]ClusterNodeRecord)
	for _, rec := range records {
		byName[rec.NodeName] = rec
	}
	for _, sub := range s.Subscriptions {
		if !sub.IsEnabled() {
			continue
		}
		for _, r := range sub.Routes {
			if r.Kind != "static" {
				continue
			}
			for _, name := range r.Entry.Nodes {
				rec, ok := byName[name]
				if !ok || !CanConsumeUpstreams(rec.Role) {
					return fmt.Errorf("订阅 %s 静态入口 %s 不存在或角色不是 entry/relay", sub.Name, name)
				}
				for _, u := range r.Upstreams {
					if slices.Contains(rec.Status.StaticUpstreams, u) {
						return fmt.Errorf("入口 %s 已有同名本地上游 %s", name, u)
					}
				}
			}
		}
	}
	return nil
}
