package mesh

import (
	"fmt"
	"slices"
	"strings"
)

// Routes may be published outside of subscriptions or known only through
// a revision baseline. Keep all three sources until route IDs are assigned.
type routeCatalog struct {
	records   map[string]ClusterNodeRecord
	names     map[string]string
	revoked   map[string]bool
	published map[SemanticRouteKey]PublishedRoute
	static    map[string]PublishedRoute
	routes    map[SemanticRouteKey]*routeAccum
}

type routeAccum struct {
	key           SemanticRouteKey
	entryNodeName string
	entryRole     string
	exitNodeName  string
	upstreamName  string
	displayName   string
	desired       bool
	desiredEntry  *DesiredRouteEntry
	published     *PublishedRoute
	inBaseline    bool
	subMembers    []RouteSubscriptionMembership
}

func newRouteCatalog(in ClusterRouteReportInput, sortedRecs []ClusterNodeRecord) *routeCatalog {
	revokedSet := make(map[string]bool, len(in.RevokedIDs))
	for _, id := range in.RevokedIDs {
		revokedSet[id] = true
	}

	recByID := make(map[string]ClusterNodeRecord, len(in.AllRecords))
	nameByID := make(map[string]string, len(in.AllRecords)+len(in.BaselineNodes))
	for id, name := range in.BaselineNodes {
		nameByID[id] = name
	}
	for _, rec := range in.AllRecords {
		recByID[rec.NodeID] = rec
		nameByID[rec.NodeID] = rec.NodeName
	}

	// Index active verified published routes per node (matching AggregateSubscription rules).
	pubBySemantic := make(map[SemanticRouteKey]PublishedRoute)
	pubByStaticWildcard := make(map[string]PublishedRoute) // entryID|entryProto|staticName
	for _, rec := range sortedRecs {
		if rec.Role == RoleNone || rec.MaintenanceDrain || (rec.LeaseState != LeaseReady && rec.LeaseState != LeaseSuspect) {
			continue
		}
		for _, pr := range rec.Status.PublishedRoutes {
			if pr.Host == "" || pr.Port <= 0 || pr.Port > 65535 || pr.EntryNodeID != rec.NodeID {
				continue
			}
			pr.EntryNodeName = rec.NodeName
			pr.EntryRole = rec.Role
			pubBySemantic[pr.SemanticKey()] = pr
			if pr.ExitKind == "static" {
				pubByStaticWildcard[pr.EntryNodeID+"|"+pr.EntryProtocol+"|"+pr.ExitKey] = pr
			}
		}
	}
	c := &routeCatalog{
		records: recByID, names: nameByID, revoked: revokedSet,
		published: pubBySemantic, static: pubByStaticWildcard,
		routes: make(map[SemanticRouteKey]*routeAccum),
	}
	// Register published routes on active nodes first.
	for _, pr := range pubBySemantic {
		cp := pr
		a := c.route(pr.SemanticKey())
		a.published = &cp
		if pr.DisplayName != "" {
			a.displayName = pr.DisplayName
		}
		if pr.UpstreamName != "" {
			a.upstreamName = pr.UpstreamName
		}
		if pr.ExitNodeName != "" {
			a.exitNodeName = pr.ExitNodeName
		}
	}
	return c
}

func (c *routeCatalog) route(k SemanticRouteKey) *routeAccum {
	if a, ok := c.routes[k]; ok {
		return a
	}
	a := &routeAccum{key: k}
	if rec, ok := c.records[k.EntryNodeID]; ok {
		a.entryNodeName = rec.NodeName
		a.entryRole = rec.Role
	} else if name := c.names[k.EntryNodeID]; name != "" {
		a.entryNodeName = name
	} else {
		a.entryNodeName = k.EntryNodeID
	}
	switch k.ExitKind {
	case "direct":
		a.exitNodeName = DirectRoute
		a.upstreamName = DirectRoute
	case "mesh":
		if rec, ok := c.records[k.ExitKey]; ok {
			a.exitNodeName = rec.NodeName
		} else if name := c.names[k.ExitKey]; name != "" {
			a.exitNodeName = name
		} else {
			a.exitNodeName = k.ExitKey
		}
		a.upstreamName = a.exitNodeName
		if k.ExitProtocol == ProtoHy2 {
			a.upstreamName = a.exitNodeName + "-H"
		}
	default:
		a.exitNodeName = k.ExitKey
		a.upstreamName = k.ExitKey
	}
	c.routes[k] = a
	return a
}

func (c *routeCatalog) resolveActualKey(want DesiredRouteEntry) (SemanticRouteKey, *PublishedRoute) {
	if want.IncludesStatic {
		if pr, ok := c.static[want.Key.EntryNodeID+"|"+want.Key.EntryProtocol+"|"+want.Key.ExitKey]; ok {
			cp := pr
			return pr.SemanticKey(), &cp
		}
		return want.Key, nil
	}
	if pr, ok := c.published[want.Key]; ok {
		if want.Key.ExitKind == ClusterStatic && (pr.StaticGrant != want.StaticGrant || pr.StaticRef != want.StaticRef || pr.StaticGrant == 0) {
			return want.Key, nil
		}
		cp := pr
		return want.Key, &cp
	}
	return want.Key, nil
}

type subAnalysis struct {
	explain     SubscriptionExplain
	desiredKeys map[SemanticRouteKey]bool
	routeStates map[SemanticRouteKey]RouteSubscriptionMembership
}

func (c *routeCatalog) analyzeSubscriptions(in ClusterRouteReportInput) map[string]*subAnalysis {
	rolloutSubByName := make(map[string]RolloutSubRow, len(in.RolloutSubs))
	for _, r := range in.RolloutSubs {
		rolloutSubByName[r.Name] = r
	}

	subAnalyses := make(map[string]*subAnalysis, len(in.Compiled.SubOrder))

	for _, subName := range in.Compiled.SubOrder {
		csub := in.Compiled.Subscriptions[subName]
		meta := in.SubMeta[subName]
		rsub := rolloutSubByName[subName]

		exp := SubscriptionExplain{
			Name:          subName,
			Enabled:       csub.Spec.IsEnabled(),
			Format:        csub.Spec.Format,
			PublishState:  rsub.PublishState,
			SubRevision:   rsub.SubRevision,
			LastPushedRev: meta.LastPushedRev,
			LastPushAt:    meta.LastPushAt,
			MatchedCount:  len(csub.DesiredRoutes),
			HealthCounts:  make(map[RouteHealthState]int),
		}
		if exp.PublishState == "" {
			if !exp.Enabled {
				exp.PublishState = SubStateDisabled
			} else if meta.State != "" {
				exp.PublishState = meta.State
			} else {
				exp.PublishState = SubStateLocalOnly
			}
		}
		if exp.Enabled && meta.LastPushedRev != "" && exp.SubRevision != "" && meta.LastPushedRev != exp.SubRevision {
			exp.ContentDiffersFromPushed = true
		}

		sa := &subAnalysis{
			explain:     exp,
			desiredKeys: make(map[SemanticRouteKey]bool, len(csub.DesiredRoutes)),
			routeStates: make(map[SemanticRouteKey]RouteSubscriptionMembership, len(csub.DesiredRoutes)),
		}

		if !csub.Spec.IsEnabled() {
			for _, want := range csub.DesiredRoutes {
				k, _ := c.resolveActualKey(want)
				a := c.route(k)
				a.desired = true
				wcp := want
				a.desiredEntry = &wcp
				mem := RouteSubscriptionMembership{Subscription: subName, State: SubRouteDisabled, Reason: "subscription_disabled"}
				sa.routeStates[k] = mem
				a.subMembers = append(a.subMembers, mem)
			}
			subAnalyses[subName] = sa
			continue
		}
		c.matchRoutes(sa, subName, csub)
		if base, ok := in.Baselines[subName]; ok && base.Revision > 0 {
			c.compareBaseline(sa, subName, base, in.Spec, csub.Spec)
		}
		subAnalyses[subName] = sa
	}
	return subAnalyses
}

func (c *routeCatalog) matchRoutes(sa *subAnalysis, subName string, csub CompiledSubscription) {
	// Mirror AggregateSubscription matching, L1/L2 dedup, sorting, and maxRoutes limit.
	seenSem := make(map[SemanticRouteKey]bool)
	seenConn := make(map[string]bool)
	type candidateRoute struct {
		key SemanticRouteKey
		pr  PublishedRoute
	}
	var surviving []candidateRoute

	for _, want := range csub.DesiredRoutes {
		k, pr := c.resolveActualKey(want)
		a := c.route(k)
		a.desired = true
		wcp := want
		a.desiredEntry = &wcp
		sa.desiredKeys[k] = true
		if pr == nil {
			sa.explain.MissingDesiredCount++
			reason := explainMissingDesiredRoute(want, c.records, c.revoked)
			mem := RouteSubscriptionMembership{Subscription: subName, State: SubRouteMissing, Reason: reason}
			sa.routeStates[k] = mem
			a.subMembers = append(a.subMembers, mem)
			continue
		}
		sa.explain.ReportedCount++
		semKey := pr.SemanticKey()
		if seenSem[semKey] {
			sa.explain.DeduplicatedCount++
			mem := RouteSubscriptionMembership{Subscription: subName, State: SubRouteDeduplicated, Reason: "duplicate_semantic_key"}
			sa.routeStates[k] = mem
			a.subMembers = append(a.subMembers, mem)
			continue
		}
		connKey := pr.ConnectionFingerprint()
		if seenConn[connKey] {
			sa.explain.DeduplicatedCount++
			mem := RouteSubscriptionMembership{Subscription: subName, State: SubRouteDeduplicated, Reason: "duplicate_connection_fingerprint"}
			sa.routeStates[k] = mem
			a.subMembers = append(a.subMembers, mem)
			continue
		}
		seenSem[semKey] = true
		seenConn[connKey] = true
		surviving = append(surviving, candidateRoute{key: k, pr: *pr})
	}

	// Sort identically to SortPublishedRoutes before applying maxRoutes.
	slices.SortFunc(surviving, func(a, b candidateRoute) int {
		return comparePublishedRoutes(a.pr, b.pr)
	})

	limit := csub.Spec.MaxRoutes
	for idx, item := range surviving {
		a := c.route(item.key)
		if limit > 0 && idx >= limit {
			sa.explain.LimitedCount++
			mem := RouteSubscriptionMembership{Subscription: subName, State: SubRouteLimited, Reason: "max_routes_limit"}
			sa.routeStates[item.key] = mem
			a.subMembers = append(a.subMembers, mem)
		} else {
			sa.explain.OutputCount++
			mem := RouteSubscriptionMembership{Subscription: subName, State: SubRouteIncluded}
			sa.routeStates[item.key] = mem
			a.subMembers = append(a.subMembers, mem)
		}
	}
}

func (c *routeCatalog) compareBaseline(sa *subAnalysis, subName string, base SubscriptionBaseline, spec *ClusterSpec, sub SubscriptionSpec) {
	sa.explain.HasBaseline = true
	sa.explain.BaselineRevision = base.Revision
	sa.explain.BaselineCreatedAt = base.CreatedAt
	sa.explain.BaselineCount = len(base.Routes)

	baseMatched := make(map[SemanticRouteKey]bool)
	for _, bk := range base.Routes {
		matched := false
		for dk := range sa.desiredKeys {
			if baselineKeyMatches(bk, dk) {
				matched = true
				baseMatched[dk] = true
				break
			}
		}
		if matched {
			sa.explain.BaselineOverlapCount++
		} else {
			a := c.route(bk)
			a.inBaseline = true

			reason, detail := explainBaselineMissingRoute(bk, c.records, c.names, c.revoked, spec, sub)
			mem := RouteSubscriptionMembership{Subscription: subName, State: SubRouteMissing, Reason: reason}
			if reason == "selector_unmatched" || reason == "role_changed" || reason == "rule_removed" ||
				reason == "entry_maintenance_drain" || reason == "exit_maintenance_drain" {
				mem.State = SubRouteExcluded
			}
			sa.routeStates[bk] = mem
			a.subMembers = append(a.subMembers, mem)
			sa.explain.MissingFromBaseline = append(sa.explain.MissingFromBaseline, BaselineDiffEntry{
				Key:           bk,
				EntryNodeName: a.entryNodeName,
				ExitNodeName:  a.exitNodeName,
				Label:         formatRouteLabel(a.entryNodeName, bk, a.exitNodeName),
				Reason:        reason,
				Detail:        detail,
			})
		}
	}
	for dk := range sa.desiredKeys {
		if !baseMatched[dk] {
			a := c.route(dk)
			sa.explain.AddedSinceBaseline = append(sa.explain.AddedSinceBaseline, BaselineDiffEntry{
				Key:           dk,
				EntryNodeName: a.entryNodeName,
				ExitNodeName:  a.exitNodeName,
				Label:         formatRouteLabel(a.entryNodeName, dk, a.exitNodeName),
				Reason:        "added_since_baseline",
				Detail:        "相对修订基准新增的匹配线路（不抵消原有线路缺失）",
			})
		}
	}
	slices.SortFunc(sa.explain.MissingFromBaseline, func(a, b BaselineDiffEntry) int {
		return compareSemanticKeys(a.Key, b.Key)
	})
	slices.SortFunc(sa.explain.AddedSinceBaseline, func(a, b BaselineDiffEntry) int {
		return compareSemanticKeys(a.Key, b.Key)
	})
	if sa.explain.BaselineCount > 0 {
		pct := float64(sa.explain.BaselineOverlapCount) * 100.0 / float64(sa.explain.BaselineCount)
		sa.explain.BaselineCoveragePct = &pct
	}
}

func (report *ClusterRouteReport) explainSubscriptions(subAnalyses map[string]*subAnalysis, routeIDs map[SemanticRouteKey]string, viewByKey map[SemanticRouteKey]ClusterRouteView) {
	// Populate SubscriptionExplain route details, FreshHealthyCount, and HealthCounts.
	for _, subName := range report.SubOrder {
		sa := subAnalyses[subName]
		for i := range sa.explain.MissingFromBaseline {
			sa.explain.MissingFromBaseline[i].RouteID = routeIDs[sa.explain.MissingFromBaseline[i].Key]
		}
		for i := range sa.explain.AddedSinceBaseline {
			sa.explain.AddedSinceBaseline[i].RouteID = routeIDs[sa.explain.AddedSinceBaseline[i].Key]
		}
		seenFreshHealthy := make(map[SemanticRouteKey]bool)
		subKeys := make([]SemanticRouteKey, 0, len(sa.routeStates))
		for k := range sa.routeStates {
			subKeys = append(subKeys, k)
		}
		slices.SortFunc(subKeys, func(a, b SemanticRouteKey) int {
			va, vb := viewByKey[a], viewByKey[b]
			if c := strings.Compare(va.EntryNodeName, vb.EntryNodeName); c != 0 {
				return c
			}
			if c := strings.Compare(va.ExitNodeName, vb.ExitNodeName); c != 0 {
				return c
			}
			return compareSemanticKeys(a, b)
		})
		for _, k := range subKeys {
			mem := sa.routeStates[k]
			v := viewByKey[k]
			detail := SubscriptionRouteDetail{
				RouteID:       v.RouteID,
				Key:           k,
				Label:         formatRouteLabel(v.EntryNodeName, k, v.ExitNodeName),
				ConfigState:   v.ConfigState,
				HealthState:   v.HealthState,
				SubState:      mem.State,
				Reason:        mem.Reason,
				LastCheckedAt: v.LastCheckedAt,
				HandshakeMs:   v.LastHandshakeMs,
			}
			if detail.Reason == "" && v.HealthReason != "" && v.HealthState != RouteHealthHealthy {
				detail.Reason = v.HealthReason
			}
			sa.explain.Routes = append(sa.explain.Routes, detail)
			if sa.desiredKeys[k] {
				sa.explain.HealthCounts[v.HealthState]++
				if v.HealthState == RouteHealthHealthy && !seenFreshHealthy[k] {
					seenFreshHealthy[k] = true
					sa.explain.FreshHealthyCount++
				}
			}
		}
		report.Subscriptions[subName] = sa.explain
	}
}

func baselineKeyMatches(base, desired SemanticRouteKey) bool {
	if base == desired {
		return true
	}
	if base.EntryNodeID == desired.EntryNodeID && base.EntryProtocol == desired.EntryProtocol &&
		base.ExitKind == "static" && desired.ExitKind == "static" && base.ExitKey == desired.ExitKey &&
		(base.ExitProtocol == "*" || desired.ExitProtocol == "*") {
		return true
	}
	return false
}

func comparePublishedRoutes(a, b PublishedRoute) int {
	if ra, rb := roleOrder(a.EntryRole), roleOrder(b.EntryRole); ra != rb {
		return ra - rb
	}
	if c := strings.Compare(a.EntryNodeName, b.EntryNodeName); c != 0 {
		return c
	}
	aDirect := a.ExitKind == "direct"
	bDirect := b.ExitKind == "direct"
	if aDirect != bDirect {
		if !aDirect {
			return -1
		}
		return 1
	}
	if c := strings.Compare(a.UpstreamName, b.UpstreamName); c != 0 {
		return c
	}
	if pa, pb := protoOrder(a.EntryProtocol), protoOrder(b.EntryProtocol); pa != pb {
		return pa - pb
	}
	if xa, xb := protoOrder(a.ExitProtocol), protoOrder(b.ExitProtocol); xa != xb {
		return xa - xb
	}
	return strings.Compare(a.EntryNodeID, b.EntryNodeID)
}

func formatRouteLabel(entryName string, k SemanticRouteKey, exitName string) string {
	if entryName == "" {
		entryName = k.EntryNodeID
	}
	switch k.ExitKind {
	case "direct":
		return fmt.Sprintf("%s(%s)->direct", entryName, k.EntryProtocol)
	case "mesh":
		if exitName == "" {
			exitName = k.ExitKey
		}
		return fmt.Sprintf("%s(%s)->%s(%s)", entryName, k.EntryProtocol, exitName, k.ExitProtocol)
	case ClusterStatic:
		return fmt.Sprintf("%s(%s)->cluster_static:%s(%s)", entryName, k.EntryProtocol, k.ExitKey, k.ExitProtocol)
	default:
		if k.ExitProtocol == "*" {
			return fmt.Sprintf("%s(%s)->static:%s", entryName, k.EntryProtocol, k.ExitKey)
		}
		return fmt.Sprintf("%s(%s)->static:%s(%s)", entryName, k.EntryProtocol, k.ExitKey, k.ExitProtocol)
	}
}

func explainMissingDesiredRoute(want DesiredRouteEntry, recByID map[string]ClusterNodeRecord, revoked map[string]bool) string {
	if revoked[want.Key.EntryNodeID] {
		return "entry_node_revoked"
	}
	rec, ok := recByID[want.Key.EntryNodeID]
	if !ok {
		return "entry_node_removed"
	}
	if rec.LeaseState == LeaseOffline || rec.LeaseState == LeaseRemoved {
		return "entry_node_offline"
	}
	if rec.MaintenanceDrain {
		return "entry_maintenance_drain"
	}
	if want.Key.ExitKind == "mesh" {
		if revoked[want.Key.ExitKey] {
			return "exit_node_revoked"
		}
		if exitRec, ok := recByID[want.Key.ExitKey]; !ok || exitRec.LeaseState == LeaseOffline || exitRec.LeaseState == LeaseRemoved {
			return "exit_node_offline"
		} else if exitRec.MaintenanceDrain {
			return "exit_maintenance_drain"
		}
	}
	if rec.Status.EgressMode == EgressBlocked {
		return "egress_blocked"
	}
	if want.Key.EntryProtocol == ProtoHy2 && !rec.Status.Hy2Enabled {
		for _, c := range rec.Status.Conditions {
			if c.Reason == "frozen_protocols" {
				return "frozen_protocols"
			}
		}
		return "hy2_pending"
	}
	if want.Key.ExitKind == ClusterStatic {
		for _, pr := range rec.Status.PublishedRoutes {
			if pr.ExitKind == ClusterStatic && pr.ExitKey == want.Key.ExitKey && pr.EntryProtocol == want.Key.EntryProtocol {
				if pr.StaticGrant != want.StaticGrant || pr.StaticRef != want.StaticRef {
					return "static_grant_pending"
				}
			}
		}
		return "static_route_unready"
	}
	if rec.Status.AppliedGen != rec.DesiredSpec.DesiredGen || rec.Status.AppliedHash != rec.DesiredSpec.DesiredHash {
		return "awaiting_apply"
	}
	return "awaiting_report"
}

func explainBaselineMissingRoute(
	bk SemanticRouteKey,
	recByID map[string]ClusterNodeRecord,
	nameByID map[string]string,
	revoked map[string]bool,
	spec *ClusterSpec,
	sub SubscriptionSpec,
) (reason, detail string) {
	entryName := nameByID[bk.EntryNodeID]
	if entryName == "" {
		entryName = bk.EntryNodeID
	}
	if revoked[bk.EntryNodeID] {
		return "entry_node_revoked", fmt.Sprintf("入口节点 %s 已被吊销", entryName)
	}
	entryRec, hasEntry := recByID[bk.EntryNodeID]
	if !hasEntry {
		return "entry_node_removed", fmt.Sprintf("入口节点 %s 已离开或被移除", entryName)
	}
	if entryRec.LeaseState == LeaseOffline || entryRec.LeaseState == LeaseRemoved {
		return "entry_node_offline", fmt.Sprintf("入口节点 %s 当前处于 %s 状态", entryRec.NodeName, entryRec.LeaseState)
	}
	if entryRec.MaintenanceDrain {
		return "entry_maintenance_drain", fmt.Sprintf("入口节点 %s 当前处于维护排空状态", entryRec.NodeName)
	}
	if entryRec.Role == RoleNone || (bk.ExitKind != "direct" && !CanConsumeUpstreams(entryRec.Role)) {
		return "role_changed", fmt.Sprintf("入口节点 %s 角色已变更为 %s", entryRec.NodeName, entryRec.Role)
	}
	if bk.ExitKind == "mesh" {
		exitName := nameByID[bk.ExitKey]
		if exitName == "" {
			exitName = bk.ExitKey
		}
		if revoked[bk.ExitKey] {
			return "exit_node_revoked", fmt.Sprintf("出口节点 %s 已被吊销", exitName)
		}
		exitRec, hasExit := recByID[bk.ExitKey]
		if !hasExit {
			return "exit_node_removed", fmt.Sprintf("出口节点 %s 已离开或被移除", exitName)
		}
		if exitRec.LeaseState == LeaseOffline || exitRec.LeaseState == LeaseRemoved {
			return "exit_node_offline", fmt.Sprintf("出口节点 %s 当前处于 %s 状态", exitRec.NodeName, exitRec.LeaseState)
		}
		if exitRec.MaintenanceDrain {
			return "exit_maintenance_drain", fmt.Sprintf("出口节点 %s 当前处于维护排空状态", exitRec.NodeName)
		}
		if !CanProvideExit(exitRec.Role) {
			return "role_changed", fmt.Sprintf("出口节点 %s 角色已变更为 %s", exitRec.NodeName, exitRec.Role)
		}
	}
	if bk.ExitKind == ClusterStatic && spec != nil {
		foundDef := false
		for _, d := range spec.StaticUpstreams {
			if d.Name == bk.ExitKey {
				foundDef = true
				break
			}
		}
		if !foundDef {
			return "static_withdrawn", fmt.Sprintf("集群静态上游 %s 已从声明中移除", bk.ExitKey)
		}
	}
	if bk.ExitKind == "static" && !slices.Contains(entryRec.Status.StaticUpstreams, bk.ExitKey) {
		return "static_withdrawn", fmt.Sprintf("入口 %s 不再上报本地静态上游 %s", entryRec.NodeName, bk.ExitKey)
	}
	if !sub.IsEnabled() {
		return "subscription_disabled", "订阅当前已停用"
	}
	return "selector_unmatched", "当前成员角色、标签或选择器不再匹配该基准线路"
}
