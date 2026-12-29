package app

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

type dashboardState struct {
	page          byte
	selected      int
	routeSelected int
	scroll        int
}

func (rt meshRuntime) dashboard(once bool, interval time.Duration) error {
	if interval < time.Second {
		return errors.New("--interval 不能小于 1s")
	}
	v, err := rt.observeCluster()
	if err != nil {
		return err
	}
	if !once {
		if handled, err := rt.interactiveDashboard(v, interval); handled || err != nil {
			return err
		}
	}
	d := dashboardState{}
	_, err = io.WriteString(rt.stdout, d.render(v, nil, 0, 0))
	return err
}

func (d *dashboardState) key(key byte, size int) bool {
	return d.keyWithRoutes(key, size, 0)
}

func (d *dashboardState) keyWithRoutes(key byte, nodeCount, routeCount int) bool {
	switch key {
	case 'q', 'Q', 3, 4:
		return true
	case 'e', 'E', 's', 'S', 'a', 'A', 'l', 'L':
		key |= 32
		if d.page == key {
			key = 0
		}
		d.page, d.scroll = key, 0
	case '\r', '\n':
		switch {
		case d.page == 0 && nodeCount > 0:
			d.page = 'd'
		case d.page == 'l' && routeCount > 0:
			d.page = 'x'
		case d.page == 'x':
			d.page = 'l'
		default:
			d.page = 0
		}
		d.scroll = 0
	case 'j', 'k', 'J', 'K':
		step := 1
		if key == 'k' || key == 'K' {
			step = -1
		}
		switch d.page {
		case 0:
			d.selected = max(0, min(nodeCount-1, d.selected+step))
		case 'l':
			d.routeSelected = max(0, min(routeCount-1, d.routeSelected+step))
		default:
			d.scroll = max(0, d.scroll+step)
		}
	}
	return false
}

func uptimeText(s int64) string {
	switch {
	case s <= 0:
		return "-"
	case s >= 86400:
		return fmt.Sprintf("%dd%02dh", s/86400, s/3600%24)
	case s >= 3600:
		return fmt.Sprintf("%dh%02dm", s/3600, s/60%60)
	default:
		return fmt.Sprintf("%dm", s/60)
	}
}

// Render only public fields. An unbounded plain snapshot includes all rows.
// Interactive pages keep navigation visible even for long fleets.
func (d *dashboardState) render(v clusterView, events []mesh.Event, width, height int) string {
	live := height > 0
	d.selected = max(0, min(len(v.Nodes)-1, d.selected))
	d.routeSelected = max(0, min(len(v.RouteReport.Routes)-1, d.routeSelected))
	enabled, synced, heldSubs := 0, 0, 0
	for _, s := range v.Subscriptions {
		if s.Enabled {
			enabled++
			if s.Synced {
				synced++
			}
			if s.PublishState == mesh.SubStateHeld {
				heldSubs++
			}
		}
	}
	routesHealthy, routesIssues := 0, 0
	for _, r := range v.RouteReport.Routes {
		if r.HealthState == mesh.RouteHealthHealthy {
			routesHealthy++
		}
		if isRouteIssue(r) {
			routesIssues++
		}
	}
	probeNodes := 0
	var oldestCheck time.Time
	for _, cov := range v.RouteReport.Nodes {
		if cov.ProbeEnabled {
			probeNodes++
		}
		if !cov.OldestCheckAt.IsZero() && (oldestCheck.IsZero() || cov.OldestCheckAt.Before(oldestCheck)) {
			oldestCheck = cov.OldestCheckAt
		}
	}
	var lines []string
	line := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	line("xrayctl %s  /  CLUSTER    GEN %d    %s UTC", cliVersion, v.DesiredGen, v.at.Format("15:04:05"))
	if live && width < 66 {
		line("Nodes %d/%d   Subs %d/%d   Routes %d/%d   Alerts %d", v.ConvergedCnt, v.TotalNodes, synced, enabled, routesHealthy, len(v.RouteReport.Routes), len(v.alerts))
	} else if heldSubs > 0 {
		line("Nodes %d/%d converged    Subscriptions %d/%d synced (held %d)    Routes %d/%d healthy (issues %d)    Alerts %d",
			v.ConvergedCnt, v.TotalNodes, synced, enabled, heldSubs, routesHealthy, len(v.RouteReport.Routes), routesIssues, len(v.alerts))
	} else {
		line("Nodes %d/%d converged    Subscriptions %d/%d synced    Routes %d/%d healthy (issues %d)    Alerts %d",
			v.ConvergedCnt, v.TotalNodes, synced, enabled, routesHealthy, len(v.RouteReport.Routes), routesIssues, len(v.alerts))
	}
	oldestText := "-"
	if !oldestCheck.IsZero() {
		oldestText = formatAgeShort(v.at, oldestCheck)
	}
	line("Security cleanup %s    Remote pending %d    Probe nodes %d    Oldest check %s", v.SecurityCleanup, len(v.RemoteRetirements), probeNodes, oldestText)
	line("")
	top := len(lines)
	if d.page == 'd' && len(v.Nodes) > 0 {
		n := v.Nodes[d.selected]
		s := n.Software
		line("%s    %s    %s    lease %s", n.NodeName, n.Role, n.Phase, mesh.StripControlChars(string(n.LeaseState)))
		line("Applied %d    Seen %d    Desired %d    Upstreams %s", n.AppliedGen, n.SeenGen, n.DesiredGen, n.UpstreamsReady)
		line("CLI %s    Build %s    Commit %s    Core %s", knownVersion(s.Version), knownVersion(s.BuildNumber), shortHash(knownVersion(s.GitCommit)), knownVersion(s.CoreVersion))
		if !n.LastHeartbeat.IsZero() {
			line("Last heartbeat %s    Uptime %s", n.LastHeartbeat.UTC().Format(time.RFC3339), uptimeText(n.UptimeSeconds))
		}
		if !n.CertExpiresAt.IsZero() {
			line("Certificate expires %s", n.CertExpiresAt.UTC().Format(time.RFC3339))
		}
		if cov, ok := v.RouteReport.Nodes[n.NodeName]; ok {
			line("Route probe %t    Checked %d/%d    Healthy %d    Issues %d    Oldest %s",
				cov.ProbeEnabled, cov.CheckedRoutes, cov.ActiveRoutes, cov.HealthyRoutes, cov.SuspectRoutes+cov.UnhealthyRoutes+cov.StaleRoutes+cov.OfflineRoutes, formatAgeShort(v.at, cov.OldestCheckAt))
		}
		line("")
		for _, c := range v.conditions[n.NodeName] {
			line("  %-25s %-8s %s", mesh.StripControlChars(c.Type), mesh.StripControlChars(c.Status), mesh.SanitizeMessage(c.Reason))
		}
	} else if d.page == 'x' && len(v.RouteReport.Routes) > 0 {
		r := v.RouteReport.Routes[d.routeSelected]
		exit := r.ExitNodeName
		if exit == "" {
			exit = r.Key.ExitKey
		}
		line("ROUTE %s    %s(%s)->%s(%s)    source %s", r.RouteID, r.EntryNodeName, r.Key.EntryProtocol, exit, r.Key.ExitProtocol, r.Source)
		line("Config %s (%s)    Health %s (%s)", r.ConfigState, nonEmptyOrDash(r.ConfigReason), r.HealthState, nonEmptyOrDash(r.HealthReason))
		if r.LastCheckedAt.IsZero() {
			line("Samples: none")
		} else {
			line("Source %s    Result %s    Checked %s    Pass %d/%d    RTT %dms (avg %dms)",
				nonEmptyOrDash(string(r.SampleSource)), nonEmptyOrDash(r.LastResult), formatAgeShort(v.at, r.LastCheckedAt),
				r.SamplePassed, r.SampleTotal, r.LastHandshakeMs, r.AvgHandshakeMs)
		}
		if r.FailureStage != "" || r.FailureReason != "" {
			line("Failure stage %s    reason %s    consecutive %d", nonEmptyOrDash(string(r.FailureStage)), nonEmptyOrDash(r.FailureReason), r.ConsecutiveFailures)
		}
		if r.LastInfraError != "" {
			line("Infra observation note: %s (%s)", r.LastInfraError, formatAgeShort(v.at, r.LastInfraAt))
		}
		if cov, ok := v.RouteReport.Nodes[r.EntryNodeName]; ok {
			line("Entry %s coverage: probe=%t    checked=%d/%d    oldest=%s", cov.NodeName, cov.ProbeEnabled, cov.CheckedRoutes, cov.ActiveRoutes, formatAgeShort(v.at, cov.OldestCheckAt))
		}
		line("")
		line("SUBSCRIPTIONS")
		if len(r.Subscriptions) == 0 {
			line("  (unsubscribed)")
		}
		for _, m := range r.Subscriptions {
			line("  %-22s %-13s %s", m.Subscription, m.State, nonEmptyOrDash(m.Reason))
		}
	} else if d.page == 'l' {
		line("  ROUTE_ID        ENTRY   PROTO        EXIT            CONFIG     HEALTH     RTT     CHECKED")
		for i, r := range v.RouteReport.Routes {
			cursor := " "
			if live && i == d.routeSelected {
				cursor = ">"
			}
			exit := r.ExitNodeName
			if exit == "" {
				exit = r.Key.ExitKey
			}
			rtt := "-"
			if r.LastHandshakeMs > 0 {
				rtt = fmt.Sprintf("%dms", r.LastHandshakeMs)
			}
			proto := r.Key.EntryProtocol + "->" + r.Key.ExitProtocol
			line("%s %-15s %-7s %-12s %-15s %-10s %-10s %-7s %s",
				cursor, r.RouteID, r.EntryNodeName, proto, exit, r.ConfigState, r.HealthState, rtt, formatAgeShort(v.at, r.LastCheckedAt))
		}
		if len(v.RouteReport.Routes) == 0 {
			line("  暂无线路观测数据")
		}
	} else if d.page == 'e' {
		line("RECENT EVENTS   UTC      LEVEL    TARGET         EVENT")
		for i := len(events) - 1; i >= 0; i-- {
			e := events[i]
			target := e.NodeName
			if target == "" {
				target = e.Subscription
			}
			line("%s   %-7s  %-14s %s", e.Timestamp.UTC().Format("01-02 15:04:05"), mesh.StripControlChars(e.Level), mesh.StripControlChars(target), mesh.StripControlChars(e.Type))
		}
		if len(events) == 0 {
			line("  暂无事件")
		}
	} else {
		if d.page == 0 {
			line("  NODE     ROLE    PHASE       GEN A/D    UPTIME   CLI          BUILD")
			for i, n := range v.Nodes {
				cursor := " "
				if live && i == d.selected {
					cursor = ">"
				}
				gen := fmt.Sprintf("%d/%d", n.AppliedGen, n.DesiredGen)
				line("%s %-8s %-7s %-11s %-10s %-8s %-12s %s", cursor, n.NodeName, n.Role, n.Phase, gen, uptimeText(n.UptimeSeconds), knownVersion(n.Software.Version), knownVersion(n.Software.BuildNumber))
			}
		}
		if d.page == 's' || !live {
			if !live {
				line("")
			}
			line("SUBSCRIPTION              STATE         ROUTES P/D   HEALTHY   GUARD     BASELINE")
			for _, s := range v.Subscriptions {
				if s.Enabled {
					exp := v.RouteReport.Subscriptions[s.Name]
					baseText := "-"
					if exp.HasBaseline {
						if exp.BaselineCoveragePct != nil {
							baseText = fmt.Sprintf("%d/%d (%.0f%%)", exp.BaselineOverlapCount, exp.BaselineCount, *exp.BaselineCoveragePct)
						} else {
							baseText = "0/0"
						}
					}
					guardText := "ok"
					switch s.GuardDecision {
					case mesh.GuardDecisionHold:
						if s.PublishState == mesh.SubStateHeld {
							guardText = "HELD"
						} else {
							guardText = "WARN"
						}
					case mesh.GuardDecisionWarn:
						guardText = "WARN"
					case mesh.GuardDecisionBypassRevocation:
						guardText = "BYPASS"
					case mesh.GuardDecisionBypassForce:
						guardText = "FORCE"
					case mesh.GuardDecisionEmptyGuard:
						guardText = "EMPTY"
					}
					if s.PublishState == mesh.SubStateHeld {
						guardText = "HELD"
					}
					line("%-25s %-13s %-12s %-9d %-9s %s", s.Name, s.PublishState, fmt.Sprintf("%d/%d", s.Published, s.Desired), exp.FreshHealthyCount, guardText, baseText)
				}
			}
			if enabled == 0 {
				line("  暂无已启用的订阅")
			}
		}
		if !live && len(v.RouteReport.Routes) > 0 {
			line("")
			line("ROUTES SUMMARY")
			line("  Total %d    Healthy %d    Issues %d    Probe nodes %d", len(v.RouteReport.Routes), routesHealthy, routesIssues, probeNodes)
			for _, r := range v.RouteReport.Routes {
				if isRouteIssue(r) {
					exit := r.ExitNodeName
					if exit == "" {
						exit = r.Key.ExitKey
					}
					line("  %-15s %-7s %s->%s %-14s %-10s %-10s %s",
						r.RouteID, r.EntryNodeName, r.Key.EntryProtocol, r.Key.ExitProtocol, exit, r.ConfigState, r.HealthState, nonEmptyOrDash(r.HealthReason))
				}
			}
		}
		if d.page == 'a' || !live {
			if !live {
				line("")
			}
			line("ACTIVE ALERTS")
			for _, a := range v.alerts {
				line("%-9s %-14s %s", a.Severity, a.Target, a.Message)
			}
			if len(v.alerts) == 0 {
				line("  暂无活动告警")
			}
		}
	}
	if !live {
		return strings.Join(lines, "\n") + "\n"
	}
	if height < 8 || width < 42 {
		return "请放大终端窗口，按 Q 退出"
	}
	// Pin the summary and column headings above the scrollable rows.
	rows := max(1, height-top-4)
	first := top + 1
	if d.page == 0 {
		d.scroll = max(0, d.selected-rows+1)
	} else if d.page == 'l' {
		d.scroll = max(0, d.routeSelected-rows+1)
	}
	d.scroll = min(d.scroll, max(0, len(lines)-first-rows))
	end := min(len(lines), first+d.scroll+rows)
	footer := "[↑↓] 选择  [Enter] 详情/返回  [L] 线路  [S] 订阅  [A] 告警  [E] 事件  [R] 刷新  [Q] 退出"
	if width < 88 {
		footer = "↑↓ Enter  L线路 S订阅 A告警 E事件 R刷新 Q退出"
	}
	lines = append(lines[:first], lines[first+d.scroll:end]...)
	lines = append(lines, "", footer)
	for i, line := range lines {
		// Keep the last column free to avoid terminal auto-wrap.
		cols := 0
		for pos, r := range line {
			cols++
			if r >= 0x2e80 {
				cols++
			}
			if cols >= width-1 {
				lines[i] = line[:pos] + "…"
				break
			}
		}
	}
	return strings.Join(lines, "\r\n")
}

func (rt meshRuntime) recentEvents() ([]mesh.Event, error) {
	return mesh.NewEventLog(filepath.Join(rt.meshDir(), "events.jsonl")).Query(mesh.EventFilter{})
}
