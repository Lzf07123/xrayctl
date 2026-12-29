package mesh

import (
	"slices"
	"strings"
	"time"
)

type SubscriptionBaseline struct {
	Revision  uint64             `json:"revision"`
	CreatedAt time.Time          `json:"created_at,omitzero"`
	Routes    []SemanticRouteKey `json:"routes,omitempty"`
}

type NodeRouteCoverage struct {
	NodeID               string     `json:"node_id"`
	NodeName             string     `json:"node_name"`
	Role                 string     `json:"role"`
	LeaseState           LeaseState `json:"lease_state"`
	ProbeEnabled         bool       `json:"probe_enabled"`
	ObservationMissing   bool       `json:"observation_missing,omitempty"`
	ObservationTruncated bool       `json:"observation_truncated,omitempty"`
	ActiveRoutes         int        `json:"active_routes"`
	CheckedRoutes        int        `json:"checked_routes"`
	HealthyRoutes        int        `json:"healthy_routes"`
	SuspectRoutes        int        `json:"suspect_routes"`
	UnhealthyRoutes      int        `json:"unhealthy_routes"`
	StaleRoutes          int        `json:"stale_routes"`
	OfflineRoutes        int        `json:"offline_routes"`
	UnknownRoutes        int        `json:"unknown_routes"`
	OldestCheckAt        time.Time  `json:"oldest_check_at,omitzero"`
	OldestCheckAgeSec    int64      `json:"oldest_check_age_seconds"`
	LastProbeAt          time.Time  `json:"last_probe_at,omitzero"`
	ValidityWindowSec    int64      `json:"validity_window_seconds"`
}

type RouteSubscriptionMembership struct {
	Subscription string        `json:"subscription"`
	State        SubRouteState `json:"state"`
	Reason       string        `json:"reason,omitempty"`
}

type ClusterRouteView struct {
	RouteID             string                        `json:"route_id"`
	Key                 SemanticRouteKey              `json:"key"`
	EntryNodeName       string                        `json:"entry_node"`
	EntryRole           string                        `json:"entry_role,omitempty"`
	ExitNodeName        string                        `json:"exit_node,omitempty"`
	UpstreamName        string                        `json:"upstream_name,omitempty"`
	DisplayName         string                        `json:"display_name,omitempty"`
	Source              string                        `json:"source"` // direct | mesh | static | cluster_static
	ConfigState         RouteConfigState              `json:"config_state"`
	ConfigReason        string                        `json:"config_reason,omitempty"`
	HealthState         RouteHealthState              `json:"health_state"`
	HealthReason        string                        `json:"health_reason,omitempty"`
	Subscriptions       []RouteSubscriptionMembership `json:"subscriptions,omitempty"`
	SampleSource        RouteSampleSource             `json:"sample_source,omitempty"`
	LastResult          string                        `json:"last_result,omitempty"`
	LastCheckedAt       time.Time                     `json:"last_checked_at,omitzero"`
	LastSuccessAt       time.Time                     `json:"last_success_at,omitzero"`
	LastFailureAt       time.Time                     `json:"last_failure_at,omitzero"`
	ConsecutiveFailures int                           `json:"consecutive_failures,omitempty"`
	FailureStage        RouteFailureStage             `json:"failure_stage,omitempty"`
	FailureReason       string                        `json:"failure_reason,omitempty"`
	SamplePassed        int                           `json:"sample_passed,omitempty"`
	SampleTotal         int                           `json:"sample_total,omitempty"`
	LastHandshakeMs     int64                         `json:"last_handshake_ms,omitempty"`
	AvgHandshakeMs      int64                         `json:"avg_handshake_ms,omitempty"`
	LastInfraError      string                        `json:"last_infra_error,omitempty"`
	LastInfraAt         time.Time                     `json:"last_infra_at,omitzero"`
	SharedTargetCert    bool                          `json:"shared_target_cert,omitempty"`
	NextSteps           []string                      `json:"next_steps,omitempty"`
}

type BaselineDiffEntry struct {
	RouteID       string           `json:"route_id"`
	Key           SemanticRouteKey `json:"key"`
	EntryNodeName string           `json:"entry_node,omitempty"`
	ExitNodeName  string           `json:"exit_node,omitempty"`
	Label         string           `json:"label"`
	Reason        string           `json:"reason"`
	Detail        string           `json:"detail"`
}

type SubscriptionRouteDetail struct {
	RouteID       string           `json:"route_id"`
	Key           SemanticRouteKey `json:"key"`
	Label         string           `json:"label"`
	ConfigState   RouteConfigState `json:"config_state"`
	HealthState   RouteHealthState `json:"health_state"`
	SubState      SubRouteState    `json:"sub_state"`
	Reason        string           `json:"reason,omitempty"`
	LastCheckedAt time.Time        `json:"last_checked_at,omitzero"`
	HandshakeMs   int64            `json:"handshake_ms,omitempty"`
}

type SubscriptionExplain struct {
	Name                     string                    `json:"name"`
	Enabled                  bool                      `json:"enabled"`
	Format                   string                    `json:"format"`
	PublishState             SubPublishState           `json:"publish_state"`
	SubRevision              string                    `json:"sub_revision,omitempty"`
	LastPushedRev            string                    `json:"last_pushed_rev,omitempty"`
	LastPushedRouteCount     int                       `json:"last_pushed_route_count,omitempty"`
	LastPushAt               time.Time                 `json:"last_push_at,omitzero"`
	ContentDiffersFromPushed bool                      `json:"content_differs_from_pushed,omitempty"`
	SnapshotMatchesCurrent   *bool                     `json:"snapshot_matches_current,omitempty"`
	HasBaseline              bool                      `json:"has_baseline"`
	BaselineRevision         uint64                    `json:"baseline_revision,omitempty"`
	BaselineCreatedAt        time.Time                 `json:"baseline_created_at,omitzero"`
	BaselineCount            int                       `json:"baseline_count"`
	MatchedCount             int                       `json:"matched_count"`
	ReportedCount            int                       `json:"reported_count"`
	FreshHealthyCount        int                       `json:"fresh_healthy_count"`
	OutputCount              int                       `json:"output_count"`
	DeduplicatedCount        int                       `json:"deduplicated_count"`
	LimitedCount             int                       `json:"limited_count"`
	MissingDesiredCount      int                       `json:"missing_desired_count"`
	BaselineOverlapCount     int                       `json:"baseline_overlap_count"`
	BaselineCoveragePct      *float64                  `json:"baseline_coverage_pct,omitempty"`
	MissingFromBaseline      []BaselineDiffEntry       `json:"missing_from_baseline,omitempty"`
	AddedSinceBaseline       []BaselineDiffEntry       `json:"added_since_baseline,omitempty"`
	HealthCounts             map[RouteHealthState]int  `json:"health_counts"`
	Guard                    *SubGuardEvaluation       `json:"guard,omitempty"`
	Routes                   []SubscriptionRouteDetail `json:"routes,omitempty"`
}

type NodeImpactRoute struct {
	RouteID       string           `json:"route_id"`
	Key           SemanticRouteKey `json:"key"`
	RoleInRoute   string           `json:"role_in_route"` // "entry" | "exit"
	EntryNodeName string           `json:"entry_node"`
	ExitNodeName  string           `json:"exit_node,omitempty"`
	HealthState   RouteHealthState `json:"health_state"`
	ConfigState   RouteConfigState `json:"config_state"`
	Subscriptions []string         `json:"subscriptions,omitempty"`
	Reason        string           `json:"reason,omitempty"`
}

type NodeImpactSub struct {
	Subscription         string `json:"subscription"`
	ProjectedRoutes      int    `json:"projected_routes"`
	AlreadyMissingRoutes int    `json:"already_missing_routes"`
	CurrentOutputRoutes  int    `json:"current_output_routes"`
	BaselineRoutes       int    `json:"baseline_routes,omitempty"`
}

type NodeImpactSummary struct {
	NodeID                string            `json:"node_id"`
	NodeName              string            `json:"node_name"`
	Role                  string            `json:"role"`
	LeaseState            LeaseState        `json:"lease_state"`
	Phase                 SyncPhase         `json:"phase"`
	DependentEntries      []string          `json:"dependent_entries,omitempty"`
	ProjectedImpactRoutes []NodeImpactRoute `json:"projected_impact_routes,omitempty"`
	AlreadyMissingRoutes  []NodeImpactRoute `json:"already_missing_routes,omitempty"`
	ImpactedSubscriptions []NodeImpactSub   `json:"impacted_subscriptions,omitempty"`
}

type ClusterRouteReport struct {
	GeneratedAt            time.Time                      `json:"generated_at"`
	ObservationsIncomplete bool                           `json:"observations_incomplete,omitempty"`
	IncompleteNodes        []string                       `json:"incomplete_nodes,omitempty"`
	SharedTargetCertNodes  []string                       `json:"shared_target_cert_nodes,omitempty"`
	Nodes                  map[string]NodeRouteCoverage   `json:"nodes"`
	Routes                 []ClusterRouteView             `json:"routes"`
	Subscriptions          map[string]SubscriptionExplain `json:"subscriptions"`
	SubOrder               []string                       `json:"sub_order"`
	NodeImpacts            map[string]NodeImpactSummary   `json:"node_impacts"`
}

type ClusterRouteReportInput struct {
	Spec            *ClusterSpec
	Compiled        CompiledCluster
	AllRecords      []ClusterNodeRecord
	RevokedIDs      []string
	SubMeta         map[string]SubPushMeta
	RolloutSubs     []RolloutSubRow
	Baselines       map[string]SubscriptionBaseline
	BaselineNodes   map[string]string // nodeID -> nodeName from baseline revision
	Cache           RouteObservationCache
	CacheIncomplete bool
	Now             time.Time
}

// BuildClusterRouteReport computes the single shared route-observability view
// used by CLI queries, alerts, Prometheus metrics, and Dashboard.
func BuildClusterRouteReport(in ClusterRouteReportInput) ClusterRouteReport {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	report := ClusterRouteReport{
		GeneratedAt:            now,
		ObservationsIncomplete: in.CacheIncomplete || in.Cache.Incomplete,
		Nodes:                  make(map[string]NodeRouteCoverage),
		Subscriptions:          make(map[string]SubscriptionExplain, len(in.Compiled.SubOrder)),
		SubOrder:               slices.Clone(in.Compiled.SubOrder),
		NodeImpacts:            make(map[string]NodeImpactSummary),
	}

	hbInterval := DefaultMaintenanceConfig().HeartbeatInterval.Duration
	if in.Spec != nil && in.Spec.Nodes.Maintenance.HeartbeatInterval.Duration > 0 {
		hbInterval = in.Spec.Nodes.Maintenance.HeartbeatInterval.Duration
	}

	sortedRecs := slices.Clone(in.AllRecords)
	slices.SortFunc(sortedRecs, func(a, b ClusterNodeRecord) int {
		return strings.Compare(a.NodeID, b.NodeID)
	})
	catalog := newRouteCatalog(in, sortedRecs)
	observations := report.indexObservations(in.Cache, sortedRecs)
	subAnalyses := catalog.analyzeSubscriptions(in)

	// Assign deterministic collision-free RouteIDs across all known routes.
	allKeys := make([]SemanticRouteKey, 0, len(catalog.routes))
	for k := range catalog.routes {
		allKeys = append(allKeys, k)
	}
	routeIDs := DisambiguateRouteIDs(allKeys)

	active := report.initCoverage(sortedRecs, catalog.routes, observations.byNode, hbInterval)
	views := make(map[SemanticRouteKey]ClusterRouteView, len(allKeys))
	for _, k := range allKeys {
		view := observations.routeView(catalog, k, routeIDs[k], active[k.EntryNodeID], hbInterval, now)
		views[k] = view
		report.Routes = append(report.Routes, view)
		report.countRoute(view, now)
	}

	// Stable route ordering: EntryNodeName -> Source/ExitNodeName -> EntryProtocol -> ExitProtocol -> RouteID.
	slices.SortFunc(report.Routes, func(a, b ClusterRouteView) int {
		if c := strings.Compare(a.EntryNodeName, b.EntryNodeName); c != 0 {
			return c
		}
		aDirect := a.Source == "direct"
		bDirect := b.Source == "direct"
		if aDirect != bDirect {
			if !aDirect {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a.ExitNodeName, b.ExitNodeName); c != 0 {
			return c
		}
		if c := protoOrder(a.Key.EntryProtocol) - protoOrder(b.Key.EntryProtocol); c != 0 {
			return c
		}
		if c := protoOrder(a.Key.ExitProtocol) - protoOrder(b.Key.ExitProtocol); c != 0 {
			return c
		}
		return strings.Compare(a.RouteID, b.RouteID)
	})

	report.explainSubscriptions(subAnalyses, routeIDs, views)
	report.buildNodeImpacts(sortedRecs)
	return report
}

type routeObservationIndex struct {
	byNode          map[string]RouteObservationReport
	byKey           map[SemanticRouteKey]RouteObservationSummary
	static          map[string]RouteObservationSummary
	sharedCertNodes map[string]bool
}

func (report *ClusterRouteReport) indexObservations(cache RouteObservationCache, sortedRecs []ClusterNodeRecord) routeObservationIndex {
	obsByNode := make(map[string]RouteObservationReport, len(cache.Nodes))
	obsByKey := make(map[SemanticRouteKey]RouteObservationSummary)
	obsByStaticWildcard := make(map[string]RouteObservationSummary)
	sharedCertNodesSet := make(map[string]bool)
	for _, rec := range sortedRecs {
		rep, ok := cache.Nodes[rec.NodeID]
		if !ok {
			continue
		}
		obsByNode[rec.NodeID] = rep
		if rep.Truncated {
			report.ObservationsIncomplete = true
			report.IncompleteNodes = append(report.IncompleteNodes, rec.NodeName)
		}
		if countTargetCertFailures(rep.Routes) >= 2 {
			sharedCertNodesSet[rec.NodeName] = true
		}
		for _, s := range rep.Routes {
			if s.Key.EntryNodeID != rec.NodeID {
				continue
			}
			obsByKey[s.Key] = s
			if s.Key.ExitKind == "static" {
				obsByStaticWildcard[s.Key.EntryNodeID+"|"+s.Key.EntryProtocol+"|"+s.Key.ExitKey] = s
			}
		}
	}
	for n := range sharedCertNodesSet {
		report.SharedTargetCertNodes = append(report.SharedTargetCertNodes, n)
	}
	slices.Sort(report.SharedTargetCertNodes)
	slices.Sort(report.IncompleteNodes)
	return routeObservationIndex{byNode: obsByNode, byKey: obsByKey, static: obsByStaticWildcard, sharedCertNodes: sharedCertNodesSet}
}

func (report *ClusterRouteReport) initCoverage(sortedRecs []ClusterNodeRecord, allRoutes map[SemanticRouteKey]*routeAccum, obsByNode map[string]RouteObservationReport, hbInterval time.Duration) map[string]int {
	activeCountByNode := make(map[string]int)
	for k, a := range allRoutes {
		if a.published != nil || a.desired {
			activeCountByNode[k.EntryNodeID]++
		}
	}
	for _, rec := range sortedRecs {
		obsRep, hasObs := obsByNode[rec.NodeID]
		activeCnt := activeCountByNode[rec.NodeID]
		if obsRep.ActiveRouteCount > activeCnt {
			activeCnt = obsRep.ActiveRouteCount
		}
		validity := RouteSampleValidityWindow(obsRep.ProbeEnabled, activeCnt, hbInterval)
		cov := NodeRouteCoverage{
			NodeID:               rec.NodeID,
			NodeName:             rec.NodeName,
			Role:                 rec.Role,
			LeaseState:           rec.LeaseState,
			ProbeEnabled:         obsRep.ProbeEnabled,
			ObservationMissing:   rec.Role != RoleNone && !hasObs && activeCnt > 0,
			ObservationTruncated: obsRep.Truncated,
			ActiveRoutes:         activeCountByNode[rec.NodeID],
			LastProbeAt:          obsRep.LastProbeAt,
			ValidityWindowSec:    int64(validity.Seconds()),
		}
		report.Nodes[rec.NodeName] = cov
	}
	return activeCountByNode
}

// Configuration, sample freshness and subscription inclusion are independent.
func (idx routeObservationIndex) routeView(c *routeCatalog, k SemanticRouteKey, rid string, activeCount int, hbInterval time.Duration, now time.Time) ClusterRouteView {
	a := c.routes[k]
	entryRec, hasEntry := c.records[k.EntryNodeID]
	exitRec, hasExit := c.records[k.ExitKey]

	// 1. Config State.
	cfgState, cfgReason := evaluateRouteConfigState(a.key, a.desired, a.desiredEntry, a.published, a.inBaseline, entryRec, hasEntry, exitRec, hasExit, c.revoked)

	// 2. Lookup observation summary.
	obs, hasObs := idx.byKey[k]
	if !hasObs && k.ExitKind == "static" && k.ExitProtocol == "*" {
		obs, hasObs = idx.static[k.EntryNodeID+"|"+k.EntryProtocol+"|"+k.ExitKey]
	}
	obsRep := idx.byNode[k.EntryNodeID]
	activeCnt := max(1, activeCount)
	if obsRep.ActiveRouteCount > activeCnt {
		activeCnt = obsRep.ActiveRouteCount
	}
	validity := RouteSampleValidityWindow(obsRep.ProbeEnabled, activeCnt, hbInterval)

	// Validate sample applicability against current authorization & peer generation.
	sampleApplicable := hasObs && !obs.LastCheckedAt.IsZero() && obs.LastResult != ""
	if sampleApplicable && a.desiredEntry != nil {
		if k.ExitKind == ClusterStatic && (obs.StaticGrant != a.desiredEntry.StaticGrant || obs.StaticRef != a.desiredEntry.StaticRef || a.desiredEntry.StaticGrant == 0) {
			sampleApplicable = false
		}
	}
	if sampleApplicable && k.ExitKind == "mesh" && hasEntry {
		for _, du := range entryRec.DesiredSpec.Upstreams {
			if du.PeerID == k.ExitKey && du.Protocol == k.ExitProtocol {
				if du.PeerGen > 0 && obs.PeerGen != du.PeerGen {
					sampleApplicable = false
				}
				break
			}
		}
	}

	// 3. Health State.
	healthState, healthReason := evaluateRouteHealthState(cfgState, k, entryRec, hasEntry, exitRec, hasExit, c.revoked, obs, sampleApplicable, validity, now)

	// Sort subscription memberships deterministically.
	slices.SortFunc(a.subMembers, func(x, y RouteSubscriptionMembership) int {
		return strings.Compare(x.Subscription, y.Subscription)
	})

	view := ClusterRouteView{
		RouteID:       rid,
		Key:           k,
		EntryNodeName: a.entryNodeName,
		EntryRole:     a.entryRole,
		ExitNodeName:  a.exitNodeName,
		UpstreamName:  a.upstreamName,
		DisplayName:   a.displayName,
		Source:        k.ExitKind,
		ConfigState:   cfgState,
		ConfigReason:  cfgReason,
		HealthState:   healthState,
		HealthReason:  healthReason,
		Subscriptions: a.subMembers,
	}
	if hasObs {
		view.LastInfraError = obs.LastInfraError
		view.LastInfraAt = obs.LastInfraAt
	}
	if sampleApplicable {
		view.SampleSource = obs.LastSource
		view.LastResult = obs.LastResult
		view.LastCheckedAt = obs.LastCheckedAt
		view.LastSuccessAt = obs.LastSuccessAt
		view.LastFailureAt = obs.LastFailureAt
		view.ConsecutiveFailures = obs.ConsecutiveFailures
		view.FailureStage = obs.LastStage
		view.FailureReason = obs.LastReason
		view.SamplePassed = obs.SamplePassed
		view.SampleTotal = obs.SampleTotal
		view.LastHandshakeMs = obs.LastHandshakeMs
		view.AvgHandshakeMs = obs.AvgHandshakeMs
		if obs.LastResult == "fail" && obs.LastReason == "target_certificate" && idx.sharedCertNodes[a.entryNodeName] {
			view.SharedTargetCert = true
		}
	}
	view.NextSteps = buildRouteNextSteps(view)
	return view
}

func (report *ClusterRouteReport) countRoute(view ClusterRouteView, now time.Time) {
	// Update per-node coverage metrics for non-withdrawn routes on managed nodes.
	if cov, ok := report.Nodes[view.EntryNodeName]; ok && view.ConfigState != RouteConfigWithdrawn {
		switch view.HealthState {
		case RouteHealthHealthy:
			cov.HealthyRoutes++
		case RouteHealthSuspect:
			cov.SuspectRoutes++
		case RouteHealthUnhealthy:
			cov.UnhealthyRoutes++
		case RouteHealthStale:
			cov.StaleRoutes++
		case RouteHealthOffline:
			cov.OfflineRoutes++
		default:
			cov.UnknownRoutes++
		}
		if !view.LastCheckedAt.IsZero() {
			cov.CheckedRoutes++
			if cov.OldestCheckAt.IsZero() || view.LastCheckedAt.Before(cov.OldestCheckAt) {
				cov.OldestCheckAt = view.LastCheckedAt
				cov.OldestCheckAgeSec = max(int64(0), int64(now.Sub(view.LastCheckedAt).Seconds()))
			}
		}
		report.Nodes[view.EntryNodeName] = cov
	}
}
