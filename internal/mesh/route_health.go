package mesh

import (
	"fmt"
	"time"
)

// RouteSampleValidityWindow computes how long a valid route sample stays fresh
// before transitioning to Stale, factoring in actual coverage cycle and heartbeat delay.
func RouteSampleValidityWindow(probeEnabled bool, activeRouteCount int, heartbeatInterval time.Duration) time.Duration {
	if heartbeatInterval <= 0 {
		heartbeatInterval = DefaultMaintenanceConfig().HeartbeatInterval.Duration
	}
	if !probeEnabled {
		return DefaultRouteProbeOffStaleWindow
	}
	n := max(1, activeRouteCount)
	cycle := max(DefaultRouteProbeMinInterval, time.Duration(n)*DefaultRouteProbeScheduleInterval)
	window := 2*cycle + 3*heartbeatInterval
	if window < 30*time.Minute {
		window = 30 * time.Minute
	}
	return window
}

func evaluateRouteConfigState(
	k SemanticRouteKey,
	desired bool,
	desiredEntry *DesiredRouteEntry,
	pub *PublishedRoute,
	inBaseline bool,
	entryRec ClusterNodeRecord, hasEntry bool,
	exitRec ClusterNodeRecord, hasExit bool,
	revoked map[string]bool,
) (RouteConfigState, string) {
	if !desired && !inBaseline && pub != nil {
		return RouteConfigApplied, "active_unsubscribed"
	}
	if !desired && inBaseline {
		if revoked[k.EntryNodeID] {
			return RouteConfigWithdrawn, "entry_node_revoked"
		}
		if !hasEntry || entryRec.LeaseState == LeaseOffline || entryRec.LeaseState == LeaseRemoved {
			return RouteConfigWithdrawn, "entry_node_offline"
		}
		if entryRec.MaintenanceDrain {
			return RouteConfigExcluded, "entry_maintenance_drain"
		}
		if k.ExitKind == "mesh" && (revoked[k.ExitKey] || !hasExit || exitRec.LeaseState == LeaseOffline || exitRec.LeaseState == LeaseRemoved) {
			return RouteConfigWithdrawn, "exit_node_offline"
		}
		if k.ExitKind == "mesh" && hasExit && exitRec.MaintenanceDrain {
			return RouteConfigExcluded, "exit_maintenance_drain"
		}
		if k.ExitKind == ClusterStatic || k.ExitKind == "static" {
			return RouteConfigWithdrawn, "static_withdrawn"
		}
		return RouteConfigExcluded, "selector_unmatched"
	}
	if revoked[k.EntryNodeID] || (k.ExitKind == "mesh" && revoked[k.ExitKey]) {
		return RouteConfigWithdrawn, "node_revoked"
	}
	if !hasEntry || entryRec.LeaseState == LeaseOffline || entryRec.LeaseState == LeaseRemoved {
		return RouteConfigWithdrawn, "entry_node_offline"
	}
	if k.ExitKind == "mesh" && (!hasExit || exitRec.LeaseState == LeaseOffline || exitRec.LeaseState == LeaseRemoved) {
		return RouteConfigWithdrawn, "exit_node_offline"
	}
	if pub != nil {
		return RouteConfigApplied, "applied"
	}
	// Desired route not yet published: classify Blocked vs Pending.
	if entryRec.Status.EgressMode == EgressBlocked {
		return RouteConfigBlocked, "egress_blocked"
	}
	for _, c := range entryRec.Status.Conditions {
		if k.EntryProtocol == ProtoHy2 && c.Reason == "frozen_protocols" {
			return RouteConfigBlocked, "frozen_protocols"
		}
		if c.Type == "UpstreamsReady" && c.Status != "pass" && k.ExitKind != "direct" {
			return RouteConfigBlocked, "upstream_isolated"
		}
	}
	if entryRec.Status.AppliedGen != entryRec.DesiredSpec.DesiredGen || entryRec.Status.AppliedHash != entryRec.DesiredSpec.DesiredHash {
		return RouteConfigPending, "awaiting_apply"
	}
	if desiredEntry != nil && k.ExitKind == ClusterStatic {
		return RouteConfigBlocked, "static_authorization_unready"
	}
	return RouteConfigExpected, "awaiting_report"
}

func evaluateRouteHealthState(
	cfgState RouteConfigState,
	k SemanticRouteKey,
	entryRec ClusterNodeRecord, hasEntry bool,
	exitRec ClusterNodeRecord, hasExit bool,
	revoked map[string]bool,
	obs RouteObservationSummary,
	sampleApplicable bool,
	validity time.Duration,
	now time.Time,
) (RouteHealthState, string) {
	if !hasEntry || entryRec.LeaseState == LeaseOffline || entryRec.LeaseState == LeaseRemoved {
		return RouteHealthOffline, "entry_node_offline"
	}
	if k.ExitKind == "mesh" && (!hasExit || exitRec.LeaseState == LeaseOffline || exitRec.LeaseState == LeaseRemoved) {
		return RouteHealthOffline, "exit_node_offline"
	}
	if cfgState == RouteConfigWithdrawn || revoked[k.EntryNodeID] || (k.ExitKind == "mesh" && revoked[k.ExitKey]) {
		return RouteHealthUnknown, "route_withdrawn"
	}
	if !sampleApplicable {
		return RouteHealthUnknown, "no_applicable_sample"
	}
	if validity > 0 && now.Sub(obs.LastCheckedAt) > validity {
		return RouteHealthStale, "sample_expired"
	}
	if obs.ConsecutiveFailures >= 2 {
		reason := obs.LastReason
		if reason == "" {
			reason = "verification_failed"
		}
		return RouteHealthUnhealthy, reason
	}
	if obs.ConsecutiveFailures == 1 {
		reason := obs.LastReason
		if reason == "" {
			reason = "verification_failed"
		}
		return RouteHealthSuspect, reason
	}
	if obs.LastResult == "pass" {
		return RouteHealthHealthy, "verified"
	}
	return RouteHealthUnknown, "no_applicable_sample"
}

func buildRouteNextSteps(v ClusterRouteView) []string {
	var steps []string
	if v.SharedTargetCert {
		steps = append(steps, fmt.Sprintf("在入口 %s 执行 xrayctl sni check，核查共享目标站点 TLS 证书与 SNI 配置", v.EntryNodeName))
	}
	switch v.HealthState {
	case RouteHealthOffline:
		steps = append(steps, fmt.Sprintf("执行 xrayctl mesh node describe %s --impact 检查离线节点及影响范围", offlineNodeTarget(v)))
	case RouteHealthUnhealthy, RouteHealthSuspect:
		switch v.FailureReason {
		case "upstream_auth_failed":
			steps = append(steps, fmt.Sprintf("核对上游 %s 凭据与授权，必要时在控制机轮换凭据", v.ExitNodeName))
		case "entry_unavailable":
			steps = append(steps, fmt.Sprintf("在入口 %s 执行 xrayctl doctor 检查服务监听与防火墙规则", v.EntryNodeName))
		case "cert_trust_failed":
			steps = append(steps, fmt.Sprintf("核对上游 %s 的 TLS 证书链或 Hy2 pinSHA256 指纹", v.ExitNodeName))
		case "timeout":
			steps = append(steps, fmt.Sprintf("在入口 %s 执行 xrayctl verify 复测转发，并核查出口端口与云安全组", v.EntryNodeName))
		default:
			steps = append(steps, fmt.Sprintf("在入口 %s 执行 xrayctl verify 或 doctor 排查转发阶段（%s）", v.EntryNodeName, v.FailureStage))
		}
	case RouteHealthStale:
		steps = append(steps, fmt.Sprintf("在入口 %s 执行 xrayctl verify 刷新样本，或启用低频轮巡（mesh policy local --enable-route-probe）", v.EntryNodeName))
	case RouteHealthUnknown:
		if v.ConfigState == RouteConfigPending || v.ConfigState == RouteConfigExpected {
			steps = append(steps, fmt.Sprintf("在入口 %s 检查 xrayctl upstream sync 状态等待配置收敛", v.EntryNodeName))
		} else if v.ConfigState == RouteConfigBlocked {
			steps = append(steps, fmt.Sprintf("执行 xrayctl mesh node describe %s 查看策略冻结、隔离上游或静态授权状态", v.EntryNodeName))
		} else if v.ConfigState == RouteConfigApplied {
			steps = append(steps, fmt.Sprintf("尚无适用验证样本；可在 %s 执行 xrayctl verify 或按需开启低频轮巡", v.EntryNodeName))
		}
	}
	if v.LastInfraError != "" {
		steps = append(steps, fmt.Sprintf("最近一次观测因本机环境异常未计入线路故障 (%s)，请核查入口核心、DNS 或并发锁状态", v.LastInfraError))
	}
	return steps
}

func offlineNodeTarget(v ClusterRouteView) string {
	if v.HealthReason == "exit_node_offline" && v.ExitNodeName != "" {
		return v.ExitNodeName
	}
	return v.EntryNodeName
}
