package mesh

import (
	"encoding/json"
	"slices"
	"strings"
	"time"
)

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
