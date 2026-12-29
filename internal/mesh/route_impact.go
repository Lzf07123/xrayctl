package mesh

import (
	"maps"
	"slices"
)

func (report *ClusterRouteReport) buildNodeImpacts(sortedRecs []ClusterNodeRecord) {
	// Build per-node impact analysis (projected maintenance impact vs already missing).
	for _, rec := range sortedRecs {
		impact := NodeImpactSummary{
			NodeID:     rec.NodeID,
			NodeName:   rec.NodeName,
			Role:       rec.Role,
			LeaseState: rec.LeaseState,
			Phase:      EvaluateNodePhase(rec),
		}
		depEntries := make(map[string]bool)
		subImpact := make(map[string]*NodeImpactSub)
		ensureSubImp := func(subName string) *NodeImpactSub {
			if s, ok := subImpact[subName]; ok {
				return s
			}
			exp := report.Subscriptions[subName]
			s := &NodeImpactSub{
				Subscription:        subName,
				CurrentOutputRoutes: exp.OutputCount,
				BaselineRoutes:      exp.BaselineCount,
			}
			subImpact[subName] = s
			return s
		}
		for _, v := range report.Routes {
			roleInRoute := ""
			if v.Key.EntryNodeID == rec.NodeID {
				roleInRoute = "entry"
			} else if v.Key.ExitKind == "mesh" && v.Key.ExitKey == rec.NodeID {
				roleInRoute = "exit"
			}
			if roleInRoute == "" {
				continue
			}
			if roleInRoute == "exit" && v.EntryNodeName != "" && v.EntryNodeName != rec.NodeName {
				depEntries[v.EntryNodeName] = true
			}
			subs := make([]string, 0, len(v.Subscriptions))
			for _, m := range v.Subscriptions {
				if m.State != SubRouteDisabled {
					subs = append(subs, m.Subscription)
				}
			}
			ir := NodeImpactRoute{
				RouteID:       v.RouteID,
				Key:           v.Key,
				RoleInRoute:   roleInRoute,
				EntryNodeName: v.EntryNodeName,
				ExitNodeName:  v.ExitNodeName,
				HealthState:   v.HealthState,
				ConfigState:   v.ConfigState,
				Subscriptions: subs,
				Reason:        v.ConfigReason,
			}
			if ir.Reason == "" {
				ir.Reason = v.HealthReason
			}
			alreadyMissing := v.ConfigState == RouteConfigWithdrawn || v.HealthState == RouteHealthOffline ||
				(v.ConfigState == RouteConfigPending && v.HealthState != RouteHealthHealthy && len(v.Subscriptions) > 0 && allMembersMissing(v.Subscriptions))
			if alreadyMissing {
				impact.AlreadyMissingRoutes = append(impact.AlreadyMissingRoutes, ir)
				for _, sn := range subs {
					ensureSubImp(sn).AlreadyMissingRoutes++
				}
			} else {
				impact.ProjectedImpactRoutes = append(impact.ProjectedImpactRoutes, ir)
				for _, sn := range subs {
					ensureSubImp(sn).ProjectedRoutes++
				}
			}
		}
		for e := range depEntries {
			impact.DependentEntries = append(impact.DependentEntries, e)
		}
		slices.Sort(impact.DependentEntries)
		for _, sn := range slices.Sorted(maps.Keys(subImpact)) {
			impact.ImpactedSubscriptions = append(impact.ImpactedSubscriptions, *subImpact[sn])
		}
		report.NodeImpacts[rec.NodeName] = impact
	}
}

func allMembersMissing(mems []RouteSubscriptionMembership) bool {
	for _, m := range mems {
		if m.State == SubRouteIncluded {
			return false
		}
	}
	return true
}
