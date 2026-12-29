package mesh

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// RouteObservationCache stores the control plane's bounded cluster-wide view
// of member route observations independently of cluster_state.json.
type RouteObservationCache struct {
	Version    int                               `json:"version"`
	Incomplete bool                              `json:"incomplete,omitempty"`
	UpdatedAt  time.Time                         `json:"updated_at,omitzero"`
	Nodes      map[string]RouteObservationReport `json:"nodes"`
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
