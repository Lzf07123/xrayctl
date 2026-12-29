package mesh

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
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

// RouteObservationSummary is the compact, credential-free per-route summary
// attached to Mesh heartbeats.
type RouteObservationSummary struct {
	Key                 SemanticRouteKey  `json:"key"`
	TargetVersion       string            `json:"target_version"`
	StaticGrant         uint64            `json:"static_grant,omitempty"`
	StaticRef           string            `json:"static_ref,omitempty"`
	PeerGen             uint64            `json:"peer_gen,omitempty"`
	LastSource          RouteSampleSource `json:"last_source,omitempty"`
	LastResult          string            `json:"last_result,omitempty"`
	LastCheckedAt       time.Time         `json:"last_checked_at,omitzero"`
	LastSuccessAt       time.Time         `json:"last_success_at,omitzero"`
	LastFailureAt       time.Time         `json:"last_failure_at,omitzero"`
	ConsecutiveFailures int               `json:"consecutive_failures,omitempty"`
	LastStage           RouteFailureStage `json:"last_stage,omitempty"`
	LastReason          string            `json:"last_reason,omitempty"`
	SamplePassed        int               `json:"sample_passed,omitempty"`
	SampleTotal         int               `json:"sample_total,omitempty"`
	LastHandshakeMs     int64             `json:"last_handshake_ms,omitempty"`
	AvgHandshakeMs      int64             `json:"avg_handshake_ms,omitempty"`
	LastInfraError      string            `json:"last_infra_error,omitempty"`
	LastInfraAt         time.Time         `json:"last_infra_at,omitzero"`
}

// RouteObservationReport is sent inside HeartbeatRequest and persisted in the
// control plane's bounded observation cache.
type RouteObservationReport struct {
	Version          int                       `json:"version"`
	NodeID           string                    `json:"node_id"`
	ProbeEnabled     bool                      `json:"probe_enabled"`
	ActiveRouteCount int                       `json:"active_route_count,omitempty"`
	Truncated        bool                      `json:"truncated,omitempty"`
	LastProbeAt      time.Time                 `json:"last_probe_at,omitzero"`
	GeneratedAt      time.Time                 `json:"generated_at,omitzero"`
	Routes           []RouteObservationSummary `json:"routes,omitempty"`
}

// RouteObservationCache stores the control plane's bounded cluster-wide view
// of member route observations independently of cluster_state.json.
type RouteObservationCache struct {
	Version    int                               `json:"version"`
	Incomplete bool                              `json:"incomplete,omitempty"`
	UpdatedAt  time.Time                         `json:"updated_at,omitzero"`
	Nodes      map[string]RouteObservationReport `json:"nodes"`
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

// BuildObservationReport projects a bounded, sanitized wire summary from the
// local observation store.
func BuildObservationReport(store LocalRouteObservationStore, activeCount int, now time.Time) RouteObservationReport {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	report := RouteObservationReport{
		Version:          1,
		NodeID:           store.NodeID,
		ProbeEnabled:     store.ProbeEnabled,
		ActiveRouteCount: activeCount,
		LastProbeAt:      store.LastProbeAt.UTC(),
		GeneratedAt:      now,
	}
	if len(store.Routes) == 0 {
		return report
	}
	entries := make([]RouteObservationSummary, 0, len(store.Routes))
	for _, rec := range store.Routes {
		if !validSemanticKey(rec.Key) {
			continue
		}
		passed := 0
		var handshakeSum int64
		handshakeCount := 0
		for _, smp := range rec.Samples {
			if smp.Passed {
				passed++
				if smp.HandshakeMs > 0 {
					handshakeSum += smp.HandshakeMs
					handshakeCount++
				}
			}
		}
		var avgMs int64
		if handshakeCount > 0 {
			avgMs = handshakeSum / int64(handshakeCount)
		}
		entries = append(entries, RouteObservationSummary{
			Key:                 rec.Key,
			TargetVersion:       rec.TargetVersion,
			StaticGrant:         rec.StaticGrant,
			StaticRef:           rec.StaticRef,
			PeerGen:             rec.PeerGen,
			LastSource:          rec.LastSource,
			LastResult:          rec.LastResult,
			LastCheckedAt:       rec.LastCheckedAt.UTC(),
			LastSuccessAt:       rec.LastSuccessAt.UTC(),
			LastFailureAt:       rec.LastFailureAt.UTC(),
			ConsecutiveFailures: rec.ConsecutiveFailures,
			LastStage:           rec.LastStage,
			LastReason:          rec.LastReason,
			SamplePassed:        passed,
			SampleTotal:         len(rec.Samples),
			LastHandshakeMs:     rec.LastHandshakeMs,
			AvgHandshakeMs:      avgMs,
			LastInfraError:      rec.LastInfraError,
			LastInfraAt:         rec.LastInfraAt.UTC(),
		})
	}
	// Prioritize unhealthy/suspect routes before truncating, then deterministic key order.
	slices.SortFunc(entries, func(a, b RouteObservationSummary) int {
		pa, pb := summaryPriority(a), summaryPriority(b)
		if pa != pb {
			return pa - pb
		}
		return compareSemanticKeys(a.Key, b.Key)
	})
	if len(entries) > MaxRouteObservationsPerNode {
		entries = entries[:MaxRouteObservationsPerNode]
		report.Truncated = true
	}
	report.Routes = entries
	// Enforce serialized size budget while preserving highest-priority entries.
	for len(report.Routes) > 0 {
		raw, err := json.Marshal(report)
		if err == nil && len(raw) <= MaxRouteObservationReportBytes {
			break
		}
		report.Truncated = true
		cut := len(report.Routes) / 2
		if cut == len(report.Routes) {
			cut = len(report.Routes) - 1
		}
		report.Routes = report.Routes[:cut]
	}
	// Re-sort retained entries deterministically by key.
	slices.SortFunc(report.Routes, func(a, b RouteObservationSummary) int {
		return compareSemanticKeys(a.Key, b.Key)
	})
	return report
}

func summaryPriority(s RouteObservationSummary) int {
	switch {
	case s.ConsecutiveFailures >= 2:
		return 0
	case s.ConsecutiveFailures == 1:
		return 1
	case s.LastInfraError != "":
		return 2
	default:
		return 3
	}
}

// SanitizeRouteObservationReport strictly binds an untrusted worker observation
// report to its authenticated node identity, enforces bounds and closed enums,
// and never rejects the surrounding heartbeat.
func SanitizeRouteObservationReport(rec ClusterNodeRecord, raw *RouteObservationReport, now time.Time) (RouteObservationReport, bool) {
	if raw == nil {
		return RouteObservationReport{}, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	maxFuture := now.Add(5 * time.Minute)
	clampTime := func(t time.Time) time.Time {
		if t.IsZero() {
			return time.Time{}
		}
		t = t.UTC()
		if t.After(maxFuture) {
			return now
		}
		return t
	}
	out := RouteObservationReport{
		Version:          1,
		NodeID:           rec.NodeID,
		ProbeEnabled:     raw.ProbeEnabled && rec.Role != RoleNone,
		ActiveRouteCount: max(0, min(raw.ActiveRouteCount, MaxRouteObservationsPerNode*4)),
		Truncated:        raw.Truncated,
		LastProbeAt:      clampTime(raw.LastProbeAt),
		GeneratedAt:      clampTime(raw.GeneratedAt),
	}
	if rec.Role == RoleNone {
		return out, true
	}
	if len(raw.Routes) > MaxRouteObservationsPerNode {
		out.Truncated = true
	}
	seen := make(map[SemanticRouteKey]bool, min(len(raw.Routes), MaxRouteObservationsPerNode))
	for i, item := range raw.Routes {
		if i >= MaxRouteObservationsPerNode {
			break
		}
		if item.Key.EntryNodeID != rec.NodeID {
			out.Truncated = true
			continue // Never allow cross-node route observation forgery.
		}
		if len(item.Key.EntryNodeID) > 64 || len(item.Key.ExitKey) > 128 || StripControlChars(item.Key.ExitKey) != item.Key.ExitKey {
			out.Truncated = true
			continue
		}
		if !validSemanticKey(item.Key) || seen[item.Key] {
			continue
		}
		seen[item.Key] = true
		clean := RouteObservationSummary{
			Key:                 item.Key,
			TargetVersion:       truncateASCII(StripControlChars(item.TargetVersion), 32),
			StaticGrant:         item.StaticGrant,
			StaticRef:           truncateASCII(StripControlChars(item.StaticRef), 64),
			PeerGen:             item.PeerGen,
			LastCheckedAt:       clampTime(item.LastCheckedAt),
			LastSuccessAt:       clampTime(item.LastSuccessAt),
			LastFailureAt:       clampTime(item.LastFailureAt),
			ConsecutiveFailures: max(0, min(item.ConsecutiveFailures, 10000)),
			SamplePassed:        max(0, min(item.SamplePassed, MaxRouteSamplesPerRoute)),
			SampleTotal:         max(0, min(item.SampleTotal, MaxRouteSamplesPerRoute)),
			LastHandshakeMs:     max(int64(0), min(item.LastHandshakeMs, 600000)),
			AvgHandshakeMs:      max(int64(0), min(item.AvgHandshakeMs, 600000)),
			LastInfraAt:         clampTime(item.LastInfraAt),
		}
		if clean.SamplePassed > clean.SampleTotal {
			clean.SamplePassed = clean.SampleTotal
		}
		if validSampleSources[item.LastSource] {
			clean.LastSource = item.LastSource
		}
		if item.LastResult == "pass" || item.LastResult == "fail" {
			clean.LastResult = item.LastResult
		}
		if validFailureStages[item.LastStage] {
			clean.LastStage = item.LastStage
		}
		if validFailureReasons[item.LastReason] {
			clean.LastReason = item.LastReason
		} else if clean.LastResult == "fail" && item.LastReason != "" {
			clean.LastReason = "verification_failed"
		}
		if validInfraReasons[item.LastInfraError] {
			clean.LastInfraError = item.LastInfraError
		}
		out.Routes = append(out.Routes, clean)
	}
	slices.SortFunc(out.Routes, func(a, b RouteObservationSummary) int {
		return compareSemanticKeys(a.Key, b.Key)
	})
	return capNodeObservationReport(out, MaxRouteObservationReportBytes), true
}

// capNodeObservationReport enforces a strict per-node serialized byte budget
// (prioritizing unhealthy/suspect routes) so one noisy member can never bloat
// the shared observation cache or evict honest peers.
func capNodeObservationReport(rep RouteObservationReport, maxBytes int) RouteObservationReport {
	if maxBytes <= 0 {
		maxBytes = MaxRouteObservationReportBytes
	}
	if raw := MarshalPrettyJSON(rep); len(raw) <= maxBytes {
		return rep
	}
	slices.SortFunc(rep.Routes, func(a, b RouteObservationSummary) int {
		pa, pb := summaryPriority(a), summaryPriority(b)
		if pa != pb {
			return pa - pb
		}
		return compareSemanticKeys(a.Key, b.Key)
	})
	rep.Truncated = true
	for len(rep.Routes) > 0 {
		cut := len(rep.Routes) / 2
		if cut == len(rep.Routes) {
			cut = len(rep.Routes) - 1
		}
		rep.Routes = rep.Routes[:cut]
		if raw := MarshalPrettyJSON(rep); len(raw) <= maxBytes {
			break
		}
	}
	slices.SortFunc(rep.Routes, func(a, b RouteObservationSummary) int {
		return compareSemanticKeys(a.Key, b.Key)
	})
	return rep
}

func truncateASCII(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) > maxLen {
		return s[:maxLen]
	}
	return s
}

// --- Persistence helpers ---

func LocalRouteObservationPath(meshDir string) string {
	return filepath.Join(meshDir, RouteObserveLocalFile)
}

func LocalRouteObservationSummaryPath(meshDir string) string {
	return filepath.Join(meshDir, RouteObserveSummaryFile)
}

func RouteObservationCachePath(meshDir string) string {
	return filepath.Join(meshDir, "agent", RouteObserveCacheFile)
}

func LoadLocalRouteObservationStore(meshDir string) (LocalRouteObservationStore, error) {
	data, err := ReadPrivateFileSafe(LocalRouteObservationPath(meshDir), MaxMeshStateFileSize)
	if os.IsNotExist(err) {
		return LocalRouteObservationStore{Version: 1, Routes: map[string]LocalRouteRecord{}}, nil
	}
	if err != nil {
		return LocalRouteObservationStore{}, err
	}
	var store LocalRouteObservationStore
	if err := json.Unmarshal(data, &store); err != nil {
		return LocalRouteObservationStore{}, err
	}
	if store.Routes == nil {
		store.Routes = map[string]LocalRouteRecord{}
	}
	if store.Version == 0 {
		store.Version = 1
	}
	return store, nil
}

func SaveLocalRouteObservationStore(meshDir string, store LocalRouteObservationStore) error {
	if store.Version == 0 {
		store.Version = 1
	}
	if store.Routes == nil {
		store.Routes = map[string]LocalRouteRecord{}
	}
	raw := MarshalPrettyJSON(store)
	if len(raw) > MaxRouteObserveCacheBytes {
		return errors.New("本地线路观测快照超过容量上限")
	}
	return WriteFileAtomic(LocalRouteObservationPath(meshDir), raw, 0600)
}

// SaveLocalRouteObservationSummary writes the sanitized wire summary readable
// by _xrayctl-mesh (0640 after ownership fix).
func SaveLocalRouteObservationSummary(meshDir string, report RouteObservationReport) error {
	raw := MarshalPrettyJSON(report)
	if len(raw) > MaxRouteObservationReportBytes+8192 {
		report.Truncated = true
		report.Routes = nil
		raw = MarshalPrettyJSON(report)
	}
	return WriteFileAtomic(LocalRouteObservationSummaryPath(meshDir), raw, 0640)
}

func LoadLocalRouteObservationSummary(meshDir string) (*RouteObservationReport, error) {
	data, err := ReadFileSafe(LocalRouteObservationSummaryPath(meshDir), MaxRouteObservationReportBytes+16384)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rep RouteObservationReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, err
	}
	return &rep, nil
}

// UpdateLocalRouteObservationStore runs fn under an exclusive lock on
// mesh/route_observe.json.lock, saves the store, and writes the summary report.
func UpdateLocalRouteObservationStore(meshDir string, fn func(*LocalRouteObservationStore) (activeCount int, writeSummary bool, err error)) (RouteObservationReport, error) {
	unlock, err := LockFile(LocalRouteObservationPath(meshDir)+".lock", 0600)
	if err != nil {
		return RouteObservationReport{}, err
	}
	defer unlock()
	store, err := LoadLocalRouteObservationStore(meshDir)
	if err != nil {
		// Recover cleanly from corrupted local telemetry without blocking operations.
		store = LocalRouteObservationStore{Version: 1, Routes: map[string]LocalRouteRecord{}}
	}
	activeCount, writeSummary, err := fn(&store)
	if err != nil {
		return RouteObservationReport{}, err
	}
	if err := SaveLocalRouteObservationStore(meshDir, store); err != nil {
		return RouteObservationReport{}, err
	}
	var rep RouteObservationReport
	if writeSummary {
		rep = BuildObservationReport(store, activeCount, time.Now().UTC())
		if err := SaveLocalRouteObservationSummary(meshDir, rep); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

func LoadRouteObservationCache(meshDir string) (RouteObservationCache, error) {
	path := RouteObservationCachePath(meshDir)
	data, err := ReadFileSafe(path, MaxRouteObserveCacheBytes+65536)
	if os.IsNotExist(err) {
		return RouteObservationCache{Version: 1, Nodes: map[string]RouteObservationReport{}}, nil
	}
	if err != nil {
		return RouteObservationCache{Version: 1, Incomplete: true, Nodes: map[string]RouteObservationReport{}}, err
	}
	var cache RouteObservationCache
	if err := json.Unmarshal(data, &cache); err != nil {
		return RouteObservationCache{Version: 1, Incomplete: true, Nodes: map[string]RouteObservationReport{}}, err
	}
	if cache.Nodes == nil {
		cache.Nodes = map[string]RouteObservationReport{}
	}
	if cache.Version == 0 {
		cache.Version = 1
	}
	return cache, nil
}

// MergeNodeObservationReport idempotently merges one node's sanitized report
// into the control-plane cache and returns ONLY genuine state-transition events.
func MergeNodeObservationReport(
	meshDir string,
	rec ClusterNodeRecord,
	rawReport *RouteObservationReport,
	validNodeIDs map[string]bool,
	now time.Time,
) ([]Event, error) {
	if rawReport == nil {
		return nil, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	sanitized, ok := SanitizeRouteObservationReport(rec, rawReport, now)
	if !ok {
		return nil, nil
	}
	unlock, err := LockFile(RouteObservationCachePath(meshDir)+".lock", 0600)
	if err != nil {
		return nil, err
	}
	defer unlock()

	cache, loadErr := LoadRouteObservationCache(meshDir)
	if loadErr != nil {
		cache = RouteObservationCache{Version: 1, Incomplete: true, Nodes: map[string]RouteObservationReport{}}
	}
	prevReport, hadPrev := cache.Nodes[rec.NodeID]

	// Prune nodes no longer in cluster state.
	if validNodeIDs != nil {
		for nid := range cache.Nodes {
			if !validNodeIDs[nid] {
				delete(cache.Nodes, nid)
			}
		}
	}

	events := diffObservationTransitionEvents(rec.NodeName, prevReport, hadPrev, sanitized, now)

	// Skip disk rewrite when identical heartbeat payload is repeated.
	if hadPrev && loadErr == nil && equalObservationReports(prevReport, sanitized) && len(events) == 0 {
		return nil, nil
	}

	sanitized = capNodeObservationReport(sanitized, MaxRouteObservationReportBytes)
	cache.Nodes[rec.NodeID] = sanitized
	cache.UpdatedAt = now
	if sanitized.Truncated {
		cache.Incomplete = true
	}

	raw := MarshalPrettyJSON(cache)
	if len(raw) > MaxRouteObserveCacheBytes {
		cache.Incomplete = true
		// Never evict other honest nodes' reports because one node spammed.
		// Trim ONLY the reporting node's own routes until within budget.
		cur := cache.Nodes[rec.NodeID]
		cur.Truncated = true
		for len(cur.Routes) > 0 {
			cut := len(cur.Routes) / 2
			if cut == len(cur.Routes) {
				cut = len(cur.Routes) - 1
			}
			cur.Routes = cur.Routes[:cut]
			cache.Nodes[rec.NodeID] = cur
			raw = MarshalPrettyJSON(cache)
			if len(raw) <= MaxRouteObserveCacheBytes {
				break
			}
		}
		if len(raw) > MaxRouteObserveCacheBytes {
			if hadPrev {
				cache.Nodes[rec.NodeID] = prevReport
			} else {
				delete(cache.Nodes, rec.NodeID)
			}
			raw = MarshalPrettyJSON(cache)
			if len(raw) > MaxRouteObserveCacheBytes {
				return events, nil
			}
		}
	}
	if err := WriteFileAtomic(RouteObservationCachePath(meshDir), raw, 0600); err != nil {
		return nil, err
	}
	return events, nil
}

// PruneRouteObservationCache removes cached observations for revoked/removed nodes.
func PruneRouteObservationCache(meshDir string, validNodeIDs map[string]bool) error {
	path := RouteObservationCachePath(meshDir)
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil
	}
	unlock, err := LockFile(path+".lock", 0600)
	if err != nil {
		return err
	}
	defer unlock()
	cache, err := LoadRouteObservationCache(meshDir)
	if err != nil {
		return nil
	}
	changed := false
	for nid := range cache.Nodes {
		if !validNodeIDs[nid] {
			delete(cache.Nodes, nid)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	cache.UpdatedAt = time.Now().UTC()
	return WriteFileAtomic(path, MarshalPrettyJSON(cache), 0600)
}

func equalObservationReports(a, b RouteObservationReport) bool {
	if a.NodeID != b.NodeID || a.ProbeEnabled != b.ProbeEnabled || a.ActiveRouteCount != b.ActiveRouteCount ||
		a.Truncated != b.Truncated || !a.LastProbeAt.Equal(b.LastProbeAt) || len(a.Routes) != len(b.Routes) {
		return false
	}
	for i := range a.Routes {
		if a.Routes[i] != b.Routes[i] {
			return false
		}
	}
	return true
}

func diffObservationTransitionEvents(nodeName string, prev RouteObservationReport, hadPrev bool, next RouteObservationReport, now time.Time) []Event {
	prevByKey := make(map[SemanticRouteKey]RouteObservationSummary, len(prev.Routes))
	if hadPrev {
		for _, r := range prev.Routes {
			prevByKey[r.Key] = r
		}
	}
	var events []Event
	prevSharedCert := countTargetCertFailures(prev.Routes) >= 2
	nextSharedCert := countTargetCertFailures(next.Routes) >= 2
	if nextSharedCert && !prevSharedCert {
		events = append(events, Event{
			Timestamp: now, Level: "warn", Type: "RouteSharedTargetCert",
			NodeID: next.NodeID, NodeName: nodeName, Reason: "target_certificate",
			Message: fmt.Sprintf("节点 %s 多条线路出现目标站点证书校验异常，请优先核查共享 SNI 目标证书", nodeName),
		})
	}
	for _, cur := range next.Routes {
		if cur.LastCheckedAt.IsZero() {
			continue
		}
		old, existed := prevByKey[cur.Key]
		// Duplicate heartbeat with same evidence timestamp and outcome emits zero events.
		if existed && old.TargetVersion == cur.TargetVersion && old.LastCheckedAt.Equal(cur.LastCheckedAt) &&
			old.LastResult == cur.LastResult && old.ConsecutiveFailures == cur.ConsecutiveFailures && old.LastReason == cur.LastReason {
			continue
		}
		rid := RouteID(cur.Key)
		oldState := rawSummaryHealth(old, existed && old.TargetVersion == cur.TargetVersion)
		newState := rawSummaryHealth(cur, true)
		switch {
		case newState == RouteHealthSuspect && oldState != RouteHealthSuspect && oldState != RouteHealthUnhealthy:
			events = append(events, Event{
				Timestamp: cur.LastCheckedAt, Level: "warn", Type: "RouteSuspect",
				NodeID: next.NodeID, NodeName: nodeName, Reason: cur.LastReason,
				Message: fmt.Sprintf("线路 %s (%s) 首次验证失败 (%s/%s)，已安排复查", rid, formatKeyShort(nodeName, cur.Key), cur.LastStage, cur.LastReason),
			})
		case newState == RouteHealthUnhealthy && (oldState != RouteHealthUnhealthy || old.LastReason != cur.LastReason):
			events = append(events, Event{
				Timestamp: cur.LastCheckedAt, Level: "error", Type: "RouteUnhealthy",
				NodeID: next.NodeID, NodeName: nodeName, Reason: cur.LastReason,
				Message: fmt.Sprintf("线路 %s (%s) 连续 %d 次验证失败 (%s/%s)", rid, formatKeyShort(nodeName, cur.Key), cur.ConsecutiveFailures, cur.LastStage, cur.LastReason),
			})
		case newState == RouteHealthHealthy && (oldState == RouteHealthSuspect || oldState == RouteHealthUnhealthy):
			events = append(events, Event{
				Timestamp: cur.LastCheckedAt, Level: "info", Type: "RouteRecovered",
				NodeID: next.NodeID, NodeName: nodeName, Reason: "recovered",
				Message: fmt.Sprintf("线路 %s (%s) 转发验证已恢复正常", rid, formatKeyShort(nodeName, cur.Key)),
			})
		}
	}
	if len(events) <= 1 {
		return events
	}
	// Aggregate multiple route transitions from a single heartbeat into at most
	// 1 summary event per node so a member cannot flood events.jsonl.
	var unhealthyCnt, suspectCnt, recoveredCnt int
	sharedCert := false
	for _, ev := range events {
		switch ev.Type {
		case "RouteUnhealthy":
			unhealthyCnt++
		case "RouteSuspect":
			suspectCnt++
		case "RouteRecovered":
			recoveredCnt++
		case "RouteSharedTargetCert":
			sharedCert = true
		}
	}
	level := "info"
	evType := "RouteHealthSummary"
	reason := "route_transitions"
	switch {
	case unhealthyCnt > 0:
		level = "error"
		reason = "routes_unhealthy"
	case sharedCert || suspectCnt > 0:
		level = "warn"
		if sharedCert {
			reason = "target_certificate"
		} else {
			reason = "routes_suspect"
		}
	default:
		reason = "routes_recovered"
	}
	extra := ""
	if sharedCert {
		extra = "，含共享目标站点证书异常"
	}
	return []Event{{
		Timestamp: now,
		Level:     level,
		Type:      evType,
		NodeID:    next.NodeID,
		NodeName:  nodeName,
		Reason:    reason,
		Message:   fmt.Sprintf("节点 %s 本次心跳共有 %d 项线路状态变化（异常 %d / 待复查 %d / 恢复 %d%s）", nodeName, len(events), unhealthyCnt, suspectCnt, recoveredCnt, extra),
	}}
}

func countTargetCertFailures(routes []RouteObservationSummary) int {
	n := 0
	for _, r := range routes {
		if r.LastResult == "fail" && r.LastReason == "target_certificate" {
			n++
		}
	}
	return n
}

func rawSummaryHealth(s RouteObservationSummary, valid bool) RouteHealthState {
	if !valid || s.LastCheckedAt.IsZero() || s.LastResult == "" {
		return RouteHealthUnknown
	}
	if s.ConsecutiveFailures >= 2 {
		return RouteHealthUnhealthy
	}
	if s.ConsecutiveFailures == 1 {
		return RouteHealthSuspect
	}
	if s.LastResult == "pass" {
		return RouteHealthHealthy
	}
	return RouteHealthUnknown
}

func formatKeyShort(entryName string, k SemanticRouteKey) string {
	if entryName == "" {
		entryName = k.EntryNodeID
	}
	switch k.ExitKind {
	case "direct":
		return fmt.Sprintf("%s(%s)->direct", entryName, k.EntryProtocol)
	case "mesh":
		return fmt.Sprintf("%s(%s)->%s(%s)", entryName, k.EntryProtocol, k.ExitKey, k.ExitProtocol)
	default:
		return fmt.Sprintf("%s(%s)->%s:%s(%s)", entryName, k.EntryProtocol, k.ExitKind, k.ExitKey, k.ExitProtocol)
	}
}

// --- Validity Window Calculation ---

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

// --- Cluster-Wide Route Evaluation, Subscription Explanation & Impact Analysis ---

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

	hbInterval := DefaultMaintenanceConfig().HeartbeatInterval.Duration
	if in.Spec != nil && in.Spec.Nodes.Maintenance.HeartbeatInterval.Duration > 0 {
		hbInterval = in.Spec.Nodes.Maintenance.HeartbeatInterval.Duration
	}

	// Index active verified published routes per node (matching AggregateSubscription rules).
	pubBySemantic := make(map[SemanticRouteKey]PublishedRoute)
	pubByStaticWildcard := make(map[string]PublishedRoute) // entryID|entryProto|staticName
	sortedRecs := slices.Clone(in.AllRecords)
	slices.SortFunc(sortedRecs, func(a, b ClusterNodeRecord) int {
		return strings.Compare(a.NodeID, b.NodeID)
	})
	for _, rec := range sortedRecs {
		if rec.Role == RoleNone || (rec.LeaseState != LeaseReady && rec.LeaseState != LeaseSuspect) {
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

	// Index observation reports by node & SemanticRouteKey.
	obsByNode := make(map[string]RouteObservationReport, len(in.Cache.Nodes))
	obsByKey := make(map[SemanticRouteKey]RouteObservationSummary)
	obsByStaticWildcard := make(map[string]RouteObservationSummary)
	sharedCertNodesSet := make(map[string]bool)
	for _, rec := range sortedRecs {
		rep, ok := in.Cache.Nodes[rec.NodeID]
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

	// Collect all logical routes across:
	//  (a) current compiled subscriptions' desired routes,
	//  (b) active nodes' published routes (even before cluster.yaml or outside subs),
	//  (c) revision baseline routes (so withdrawn/offline routes are visible & explained).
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
		baselineSubs  []string
	}
	allRoutes := make(map[SemanticRouteKey]*routeAccum)
	ensureAccum := func(k SemanticRouteKey) *routeAccum {
		if a, ok := allRoutes[k]; ok {
			return a
		}
		a := &routeAccum{key: k}
		if rec, ok := recByID[k.EntryNodeID]; ok {
			a.entryNodeName = rec.NodeName
			a.entryRole = rec.Role
		} else if name := nameByID[k.EntryNodeID]; name != "" {
			a.entryNodeName = name
		} else {
			a.entryNodeName = k.EntryNodeID
		}
		switch k.ExitKind {
		case "direct":
			a.exitNodeName = DirectRoute
			a.upstreamName = DirectRoute
		case "mesh":
			if rec, ok := recByID[k.ExitKey]; ok {
				a.exitNodeName = rec.NodeName
			} else if name := nameByID[k.ExitKey]; name != "" {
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
		allRoutes[k] = a
		return a
	}

	resolveActualKey := func(want DesiredRouteEntry) (SemanticRouteKey, *PublishedRoute) {
		if want.IncludesStatic {
			if pr, ok := pubByStaticWildcard[want.Key.EntryNodeID+"|"+want.Key.EntryProtocol+"|"+want.Key.ExitKey]; ok {
				cp := pr
				return pr.SemanticKey(), &cp
			}
			return want.Key, nil
		}
		if pr, ok := pubBySemantic[want.Key]; ok {
			if want.Key.ExitKind == ClusterStatic && (pr.StaticGrant != want.StaticGrant || pr.StaticRef != want.StaticRef || pr.StaticGrant == 0) {
				return want.Key, nil
			}
			cp := pr
			return want.Key, &cp
		}
		return want.Key, nil
	}

	// Register published routes on active nodes first.
	for _, pr := range pubBySemantic {
		cp := pr
		a := ensureAccum(pr.SemanticKey())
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

	// Analyze each subscription step-by-step mirroring AggregateSubscription.
	rolloutSubByName := make(map[string]RolloutSubRow, len(in.RolloutSubs))
	for _, r := range in.RolloutSubs {
		rolloutSubByName[r.Name] = r
	}

	type subAnalysis struct {
		explain     SubscriptionExplain
		desiredKeys map[SemanticRouteKey]bool
		routeStates map[SemanticRouteKey]RouteSubscriptionMembership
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
				k, _ := resolveActualKey(want)
				a := ensureAccum(k)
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

		// Mirror AggregateSubscription matching, L1/L2 dedup, sorting, and maxRoutes limit.
		seenSem := make(map[SemanticRouteKey]bool)
		seenConn := make(map[string]bool)
		type candidateRoute struct {
			key SemanticRouteKey
			pr  PublishedRoute
		}
		var surviving []candidateRoute

		for _, want := range csub.DesiredRoutes {
			k, pr := resolveActualKey(want)
			a := ensureAccum(k)
			a.desired = true
			wcp := want
			a.desiredEntry = &wcp
			sa.desiredKeys[k] = true
			if pr == nil {
				sa.explain.MissingDesiredCount++
				reason := explainMissingDesiredRoute(want, recByID, revokedSet)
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
			a := ensureAccum(item.key)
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

		// Compare against revision baseline if available.
		if base, hasBase := in.Baselines[subName]; hasBase && base.Revision > 0 {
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
					a := ensureAccum(bk)
					a.inBaseline = true
					a.baselineSubs = append(a.baselineSubs, subName)
					reason, detail := explainBaselineMissingRoute(bk, recByID, nameByID, revokedSet, in.Spec, csub.Spec)
					mem := RouteSubscriptionMembership{Subscription: subName, State: SubRouteMissing, Reason: reason}
					if reason == "selector_unmatched" || reason == "role_changed" || reason == "rule_removed" {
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
					a := ensureAccum(dk)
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

		subAnalyses[subName] = sa
	}

	// Assign deterministic collision-free RouteIDs across all known routes.
	allKeys := make([]SemanticRouteKey, 0, len(allRoutes))
	for k := range allRoutes {
		allKeys = append(allKeys, k)
	}
	routeIDs := DisambiguateRouteIDs(allKeys)

	// Initialize per-node coverage records.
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

	// Evaluate every route's 3 independent dimensions (Config, Health, Subscription).
	viewByKey := make(map[SemanticRouteKey]ClusterRouteView, len(allRoutes))
	for _, k := range allKeys {
		a := allRoutes[k]
		rid := routeIDs[k]
		entryRec, hasEntry := recByID[k.EntryNodeID]
		exitRec, hasExit := recByID[k.ExitKey]

		// 1. Config State.
		cfgState, cfgReason := evaluateRouteConfigState(a.key, a.desired, a.desiredEntry, a.published, a.inBaseline, entryRec, hasEntry, exitRec, hasExit, revokedSet)

		// 2. Lookup observation summary.
		obs, hasObs := obsByKey[k]
		if !hasObs && k.ExitKind == "static" && k.ExitProtocol == "*" {
			obs, hasObs = obsByStaticWildcard[k.EntryNodeID+"|"+k.EntryProtocol+"|"+k.ExitKey]
		}
		obsRep := obsByNode[k.EntryNodeID]
		activeCnt := max(1, activeCountByNode[k.EntryNodeID])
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
		healthState, healthReason := evaluateRouteHealthState(cfgState, k, entryRec, hasEntry, exitRec, hasExit, revokedSet, obs, sampleApplicable, validity, now)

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
			if obs.LastResult == "fail" && obs.LastReason == "target_certificate" && sharedCertNodesSet[a.entryNodeName] {
				view.SharedTargetCert = true
			}
		}
		view.NextSteps = buildRouteNextSteps(view)

		viewByKey[k] = view
		report.Routes = append(report.Routes, view)

		// Update per-node coverage metrics for non-withdrawn routes on managed nodes.
		if cov, ok := report.Nodes[a.entryNodeName]; ok && cfgState != RouteConfigWithdrawn {
			switch healthState {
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
			if sampleApplicable && !obs.LastCheckedAt.IsZero() {
				cov.CheckedRoutes++
				if cov.OldestCheckAt.IsZero() || obs.LastCheckedAt.Before(cov.OldestCheckAt) {
					cov.OldestCheckAt = obs.LastCheckedAt
					cov.OldestCheckAgeSec = max(int64(0), int64(now.Sub(obs.LastCheckedAt).Seconds()))
				}
			}
			report.Nodes[a.entryNodeName] = cov
		}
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

	// Populate SubscriptionExplain route details, FreshHealthyCount, and HealthCounts.
	for _, subName := range in.Compiled.SubOrder {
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

	return report
}

func allMembersMissing(mems []RouteSubscriptionMembership) bool {
	for _, m := range mems {
		if m.State == SubRouteIncluded {
			return false
		}
	}
	return true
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
	if want.Key.ExitKind == "mesh" {
		if revoked[want.Key.ExitKey] {
			return "exit_node_revoked"
		}
		if exitRec, ok := recByID[want.Key.ExitKey]; !ok || exitRec.LeaseState == LeaseOffline || exitRec.LeaseState == LeaseRemoved {
			return "exit_node_offline"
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
		if k.ExitKind == "mesh" && (revoked[k.ExitKey] || !hasExit || exitRec.LeaseState == LeaseOffline || exitRec.LeaseState == LeaseRemoved) {
			return RouteConfigWithdrawn, "exit_node_offline"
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
