package mesh

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	MaxRouteObservationsPerNode       = 128
	MaxRouteSamplesPerRoute           = 12
	MaxRouteObservationReportBytes    = 64 << 10
	MaxRouteObserveCacheBytes         = 2 << 20
	DefaultRouteProbeScheduleInterval = 2 * time.Minute
	DefaultRouteProbeTimeout          = 10 * time.Second
	DefaultRouteProbeMinInterval      = 10 * time.Minute
	DefaultRouteProbeOffStaleWindow   = 24 * time.Hour

	RouteObserveLocalFile   = "route_observe.json"
	RouteObserveSummaryFile = "route_observe_summary.json"
	RouteObserveCacheFile   = "route_observe_cache.json"
)

var ErrLockBusy = errors.New("文件锁正被其他进程占用")

type RouteConfigState string

const (
	RouteConfigExpected  RouteConfigState = "Expected"
	RouteConfigPending   RouteConfigState = "Pending"
	RouteConfigApplied   RouteConfigState = "Applied"
	RouteConfigBlocked   RouteConfigState = "Blocked"
	RouteConfigExcluded  RouteConfigState = "Excluded"
	RouteConfigWithdrawn RouteConfigState = "Withdrawn"
)

type RouteHealthState string

const (
	RouteHealthUnknown   RouteHealthState = "Unknown"
	RouteHealthHealthy   RouteHealthState = "Healthy"
	RouteHealthSuspect   RouteHealthState = "Suspect"
	RouteHealthUnhealthy RouteHealthState = "Unhealthy"
	RouteHealthStale     RouteHealthState = "Stale"
	RouteHealthOffline   RouteHealthState = "Offline"
)

type SubRouteState string

const (
	SubRouteIncluded     SubRouteState = "Included"
	SubRouteMissing      SubRouteState = "Missing"
	SubRouteDeduplicated SubRouteState = "Deduplicated"
	SubRouteLimited      SubRouteState = "Limited"
	SubRouteExcluded     SubRouteState = "Excluded"
	SubRouteDisabled     SubRouteState = "Disabled"
)

type RouteSampleSource string

const (
	SampleSourceDeploy RouteSampleSource = "deploy"
	SampleSourceVerify RouteSampleSource = "verify"
	SampleSourceDoctor RouteSampleSource = "doctor"
	SampleSourceProbe  RouteSampleSource = "probe"
)

type RouteFailureStage string

const (
	StageEntryListen     RouteFailureStage = "entry_listen"
	StageUpstreamConnect RouteFailureStage = "upstream_connect"
	StageUpstreamAuth    RouteFailureStage = "upstream_auth"
	StageCertTrust       RouteFailureStage = "cert_trust"
	StageTargetAccess    RouteFailureStage = "target_access"
)

var (
	validSampleSources = map[RouteSampleSource]bool{
		SampleSourceDeploy: true,
		SampleSourceVerify: true,
		SampleSourceDoctor: true,
		SampleSourceProbe:  true,
	}
	validFailureStages = map[RouteFailureStage]bool{
		StageEntryListen:     true,
		StageUpstreamConnect: true,
		StageUpstreamAuth:    true,
		StageCertTrust:       true,
		StageTargetAccess:    true,
	}
	validFailureReasons = map[string]bool{
		"entry_unavailable":    true,
		"upstream_auth_failed": true,
		"upstream_refused":     true,
		"upstream_unreachable": true,
		"cert_trust_failed":    true,
		"target_certificate":   true,
		"timeout":              true,
		"verification_failed":  true,
	}
	validInfraReasons = map[string]bool{
		"preparation_failed": true,
		"verifier_failed":    true,
		"batch_timeout":      true,
		"canceled":           true,
		"lock_busy":          true,
		"skipped":            true,
	}
)

// RouteID returns the default short, credential-free route identifier derived
// from the 5-tuple SemanticRouteKey.
func RouteID(k SemanticRouteKey) string {
	return RouteIDLen(k, 10)
}

// RouteIDLen returns a short route identifier with hexLen hex characters.
func RouteIDLen(k SemanticRouteKey, hexLen int) string {
	sum := sha256.Sum256([]byte(k.String()))
	full := fmt.Sprintf("%x", sum)
	if hexLen < 10 {
		hexLen = 10
	}
	if hexLen > len(full) {
		hexLen = len(full)
	}
	return "rt-" + full[:hexLen]
}

// DisambiguateRouteIDs assigns deterministic, collision-free short route IDs
// for a set of SemanticRouteKeys.
func DisambiguateRouteIDs(keys []SemanticRouteKey) map[SemanticRouteKey]string {
	unique := make([]SemanticRouteKey, 0, len(keys))
	seen := make(map[SemanticRouteKey]bool, len(keys))
	for _, k := range keys {
		if !seen[k] {
			seen[k] = true
			unique = append(unique, k)
		}
	}
	slices.SortFunc(unique, compareSemanticKeys)
	out := make(map[SemanticRouteKey]string, len(unique))
	for _, k := range unique {
		out[k] = RouteID(k)
	}
	// Resolve any hash-prefix collisions by lengthening only colliding keys.
	for hexLen := 12; hexLen <= 64; hexLen += 2 {
		groups := make(map[string][]SemanticRouteKey)
		for _, k := range unique {
			groups[out[k]] = append(groups[out[k]], k)
		}
		collided := false
		for _, grp := range groups {
			if len(grp) <= 1 {
				continue
			}
			collided = true
			for _, k := range grp {
				out[k] = RouteIDLen(k, hexLen)
			}
		}
		if !collided {
			break
		}
	}
	return out
}

func compareSemanticKeys(a, b SemanticRouteKey) int {
	if c := strings.Compare(a.EntryNodeID, b.EntryNodeID); c != 0 {
		return c
	}
	if c := strings.Compare(a.ExitKind, b.ExitKind); c != 0 {
		return c
	}
	if c := strings.Compare(a.ExitKey, b.ExitKey); c != 0 {
		return c
	}
	if c := protoOrder(a.EntryProtocol) - protoOrder(b.EntryProtocol); c != 0 {
		return c
	}
	return protoOrder(a.ExitProtocol) - protoOrder(b.ExitProtocol)
}

func validSemanticKey(k SemanticRouteKey) bool {
	if strings.TrimSpace(k.EntryNodeID) == "" || strings.TrimSpace(k.ExitKey) == "" {
		return false
	}
	if k.EntryProtocol != ProtoVLESS && k.EntryProtocol != ProtoHy2 {
		return false
	}
	switch k.ExitKind {
	case "direct", "mesh", "static", ClusterStatic:
	default:
		return false
	}
	switch k.ExitProtocol {
	case "direct", ProtoVLESS, ProtoHy2, ProtoSocks, ProtoHTTP, "socks5", "https", "*":
		return true
	default:
		return false
	}
}

// RouteTargetMeta describes an active route's immutable identity and functional
// configuration digest (excluding display names and tags) so credential rotation,
// grant updates, or endpoint changes invalidate old samples cleanly.
type RouteTargetMeta struct {
	Key           SemanticRouteKey
	TargetVersion string
	StaticGrant   uint64
	StaticRef     string
	PeerGen       uint64
}

type RouteSample struct {
	CheckedAt   time.Time         `json:"checked_at"`
	Source      RouteSampleSource `json:"source"`
	Passed      bool              `json:"passed"`
	Stage       RouteFailureStage `json:"stage,omitempty"`
	Reason      string            `json:"reason,omitempty"`
	HandshakeMs int64             `json:"handshake_ms,omitempty"`
}

type LocalRouteRecord struct {
	Key                 SemanticRouteKey  `json:"key"`
	TargetVersion       string            `json:"target_version"`
	StaticGrant         uint64            `json:"static_grant,omitempty"`
	StaticRef           string            `json:"static_ref,omitempty"`
	PeerGen             uint64            `json:"peer_gen,omitempty"`
	LastSource          RouteSampleSource `json:"last_source,omitempty"`
	LastResult          string            `json:"last_result,omitempty"` // "pass" | "fail"
	LastCheckedAt       time.Time         `json:"last_checked_at,omitzero"`
	LastSuccessAt       time.Time         `json:"last_success_at,omitzero"`
	LastFailureAt       time.Time         `json:"last_failure_at,omitzero"`
	ConsecutiveFailures int               `json:"consecutive_failures,omitempty"`
	ConsecutivePasses   int               `json:"consecutive_passes,omitempty"`
	LastStage           RouteFailureStage `json:"last_stage,omitempty"`
	LastReason          string            `json:"last_reason,omitempty"`
	LastHandshakeMs     int64             `json:"last_handshake_ms,omitempty"`
	LastInfraError      string            `json:"last_infra_error,omitempty"`
	LastInfraAt         time.Time         `json:"last_infra_at,omitzero"`
	Samples             []RouteSample     `json:"samples,omitempty"`
}

// LocalRouteObservationStore holds bounded local per-route verification history
// (up to 12 valid samples per route) on a member or entry control plane node.
type LocalRouteObservationStore struct {
	Version             int                         `json:"version"`
	NodeID              string                      `json:"node_id"`
	ProbeEnabled        bool                        `json:"probe_enabled"`
	LastProbeAt         time.Time                   `json:"last_probe_at,omitzero"`
	LastProbeWasRecheck bool                        `json:"last_probe_was_recheck,omitempty"`
	LastSkippedReason   string                      `json:"last_skipped_reason,omitempty"`
	LastSkippedAt       time.Time                   `json:"last_skipped_at,omitzero"`
	UpdatedAt           time.Time                   `json:"updated_at,omitzero"`
	Routes              map[string]LocalRouteRecord `json:"routes"`
}

func (r LocalRouteRecord) matchesMeta(meta RouteTargetMeta) bool {
	if r.TargetVersion == "" || meta.TargetVersion == "" || r.TargetVersion != meta.TargetVersion {
		return false
	}
	if r.StaticGrant != meta.StaticGrant || r.StaticRef != meta.StaticRef {
		return false
	}
	if meta.PeerGen != 0 && r.PeerGen != meta.PeerGen {
		return false
	}
	return true
}

// SyncActiveRoutes removes observations for routes that no longer exist and
// resets samples whose functional target/grant/credentials changed.
func (s *LocalRouteObservationStore) SyncActiveRoutes(active []RouteTargetMeta, now time.Time) {
	if s.Routes == nil {
		s.Routes = map[string]LocalRouteRecord{}
	}
	if s.Version == 0 {
		s.Version = 1
	}
	keep := make(map[string]RouteTargetMeta, len(active))
	for _, meta := range active {
		keep[meta.Key.String()] = meta
	}
	for k, rec := range s.Routes {
		meta, ok := keep[k]
		if !ok {
			delete(s.Routes, k)
			continue
		}
		if !rec.matchesMeta(meta) {
			delete(s.Routes, k)
		}
	}
	s.UpdatedAt = now.UTC()
}

// RecordValidSample appends one valid verification sample to the route's bounded
// history (max 12 samples), resetting prior history if the route config changed.
func (s *LocalRouteObservationStore) RecordValidSample(meta RouteTargetMeta, sample RouteSample) {
	if s.Routes == nil {
		s.Routes = map[string]LocalRouteRecord{}
	}
	if s.Version == 0 {
		s.Version = 1
	}
	k := meta.Key.String()
	rec, ok := s.Routes[k]
	if !ok || !rec.matchesMeta(meta) {
		rec = LocalRouteRecord{
			Key:           meta.Key,
			TargetVersion: meta.TargetVersion,
			StaticGrant:   meta.StaticGrant,
			StaticRef:     meta.StaticRef,
			PeerGen:       meta.PeerGen,
		}
	}
	if sample.CheckedAt.IsZero() {
		sample.CheckedAt = time.Now().UTC()
	} else {
		sample.CheckedAt = sample.CheckedAt.UTC()
	}
	if !validSampleSources[sample.Source] {
		sample.Source = SampleSourceVerify
	}
	if sample.HandshakeMs < 0 {
		sample.HandshakeMs = 0
	}
	if sample.Passed {
		sample.Stage = ""
		sample.Reason = ""
	} else {
		if !validFailureStages[sample.Stage] {
			sample.Stage = StageTargetAccess
		}
		if !validFailureReasons[sample.Reason] {
			sample.Reason = "verification_failed"
		}
	}
	rec.Samples = append(rec.Samples, sample)
	if len(rec.Samples) > MaxRouteSamplesPerRoute {
		rec.Samples = rec.Samples[len(rec.Samples)-MaxRouteSamplesPerRoute:]
	}
	rec.LastSource = sample.Source
	rec.LastCheckedAt = sample.CheckedAt
	rec.LastHandshakeMs = sample.HandshakeMs
	if sample.Passed {
		rec.LastResult = "pass"
		rec.LastSuccessAt = sample.CheckedAt
		rec.ConsecutiveFailures = 0
		rec.ConsecutivePasses++
		rec.LastStage = ""
		rec.LastReason = ""
	} else {
		rec.LastResult = "fail"
		rec.LastFailureAt = sample.CheckedAt
		rec.ConsecutivePasses = 0
		rec.ConsecutiveFailures++
		rec.LastStage = sample.Stage
		rec.LastReason = sample.Reason
	}
	s.Routes[k] = rec
	s.UpdatedAt = sample.CheckedAt
}

// RecordInfraError notes a local verifier, DNS preparation, cancellation, or
// lock-contention error WITHOUT counting against route failure streaks or sample totals.
func (s *LocalRouteObservationStore) RecordInfraError(meta RouteTargetMeta, reason string, at time.Time) {
	if s.Routes == nil {
		s.Routes = map[string]LocalRouteRecord{}
	}
	if s.Version == 0 {
		s.Version = 1
	}
	if at.IsZero() {
		at = time.Now().UTC()
	} else {
		at = at.UTC()
	}
	if !validInfraReasons[reason] {
		reason = "verifier_failed"
	}
	k := meta.Key.String()
	rec, ok := s.Routes[k]
	if !ok || !rec.matchesMeta(meta) {
		rec = LocalRouteRecord{
			Key:           meta.Key,
			TargetVersion: meta.TargetVersion,
			StaticGrant:   meta.StaticGrant,
			StaticRef:     meta.StaticRef,
			PeerGen:       meta.PeerGen,
		}
	}
	rec.LastInfraError = reason
	rec.LastInfraAt = at
	s.Routes[k] = rec
	s.UpdatedAt = at
}

// SelectNextProbeRoute chooses at most one route per probe tick using the
// single-route budget: prioritize Suspect routes for recheck while alternating
// with due regular routes so rechecks never starve regular coverage.
func (s LocalRouteObservationStore) SelectNextProbeRoute(active []RouteTargetMeta, now time.Time) (selected RouteTargetMeta, isRecheck bool, ok bool) {
	if len(active) == 0 {
		return RouteTargetMeta{}, false, false
	}
	now = now.UTC()
	sorted := slices.Clone(active)
	slices.SortFunc(sorted, func(a, b RouteTargetMeta) int {
		return compareSemanticKeys(a.Key, b.Key)
	})

	var bestRecheck *RouteTargetMeta
	var bestRecheckAt time.Time
	var bestRegular *RouteTargetMeta
	var bestRegularAt time.Time

	for i := range sorted {
		meta := sorted[i]
		rec, exists := s.Routes[meta.Key.String()]
		if !exists || !rec.matchesMeta(meta) || rec.LastCheckedAt.IsZero() {
			if bestRegular == nil || !bestRegularAt.IsZero() {
				m := meta
				bestRegular = &m
				bestRegularAt = time.Time{}
			}
			continue
		}
		if rec.ConsecutiveFailures == 1 {
			if bestRecheck == nil || rec.LastCheckedAt.Before(bestRecheckAt) {
				m := meta
				bestRecheck = &m
				bestRecheckAt = rec.LastCheckedAt
			}
			continue
		}
		if now.Sub(rec.LastCheckedAt) >= DefaultRouteProbeMinInterval {
			if bestRegular == nil || (!bestRegularAt.IsZero() && rec.LastCheckedAt.Before(bestRegularAt)) {
				m := meta
				bestRegular = &m
				bestRegularAt = rec.LastCheckedAt
			}
		}
	}

	// Anti-starvation: if the previous probe slot already ran a recheck and a
	// regular route is due, give the slot to regular coverage.
	if bestRecheck != nil && bestRegular != nil && s.LastProbeWasRecheck {
		return *bestRegular, false, true
	}
	if bestRecheck != nil {
		return *bestRecheck, true, true
	}
	if bestRegular != nil {
		return *bestRegular, false, true
	}
	return RouteTargetMeta{}, false, false
}
