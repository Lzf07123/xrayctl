package app

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"xrayctl/internal/mesh"
)

func routeTargetMetaForPath(n node, nodeID string, p route) mesh.RouteTargetMeta {
	upByName := make(map[string]upstream, len(n.Upstreams))
	for _, up := range n.Upstreams {
		upByName[up.Name] = up
	}
	return routeTargetMetaForPathMap(n, nodeID, p, upByName)
}

func routeTargetMetaForPathMap(n node, nodeID string, p route, upByName map[string]upstream) mesh.RouteTargetMeta {
	key := mesh.SemanticRouteKey{
		EntryNodeID:   nodeID,
		EntryProtocol: p.protocol,
		ExitProtocol:  p.exit,
	}
	var staticGrant uint64
	var staticRef string
	var peerGen uint64
	var up upstream
	hasUp := false
	if p.name == directRoute {
		key.ExitKind = "direct"
		key.ExitKey = directRoute
		key.ExitProtocol = "direct"
	} else if u, ok := upByName[p.name]; ok {
		up = u
		hasUp = true
		if u.isClusterStatic() {
			key.ExitKind = mesh.ClusterStatic
			key.ExitKey = u.Name
			key.ExitProtocol = u.staticProtocol()
			staticGrant = u.StaticGrant
			staticRef = u.StaticRef
		} else if u.isManaged() {
			key.ExitKind = "mesh"
			key.ExitKey = u.PeerID
			peerGen = u.PeerGen
		} else {
			key.ExitKind = "static"
			key.ExitKey = u.Name
		}
	}

	// Compute a credential-free functional digest excluding display names & tags.
	type versionInput struct {
		Key         mesh.SemanticRouteKey
		EntryHost   string
		EntryPort   int
		EntrySNI    string
		EntryCred   string
		EntryPin    string
		EntrySID    string
		EntryPub    string
		StaticGrant uint64
		StaticRef   string
		PeerGen     uint64
		UpHost      string
		UpResolved  string
		UpPort      int
		UpSNI       string
		UpProto     string
		UpTLS       bool
		UpUUID      string
		UpPub       string
		UpSID       string
		UpAuth      string
		UpPin       string
		UpUser      string
		UpPass      string
	}
	in := versionInput{
		Key:         key,
		EntryHost:   n.Host,
		StaticGrant: staticGrant,
		StaticRef:   staticRef,
		PeerGen:     peerGen,
	}
	client := n.clientEntry(p)
	if p.protocol == hy2 && n.Hy2 != nil {
		in.EntryPort = n.Hy2.Port
		in.EntrySNI = n.Hy2.SNI
		if client.remote != nil {
			in.EntryCred = client.remote.Auth
		}
		in.EntryPin = n.Hy2.Pin
	} else {
		pub, _ := n.publicKey()
		in.EntryPort = n.Port
		in.EntrySNI = n.SNI
		in.EntryCred = client.UUID
		in.EntryPub = pub
		in.EntrySID = n.ShortID
	}
	if hasUp {
		in.UpHost = up.Host
		in.UpResolved = up.ResolvedIP
		in.UpPort = up.Port
		in.UpSNI = up.SNI
		in.UpProto = up.protocol()
		in.UpTLS = up.TLS
		in.UpUUID = up.UUID
		in.UpPub = up.Public
		in.UpSID = up.ShortID
		in.UpAuth = up.Auth
		in.UpPin = up.Pin
		in.UpUser = up.User
		in.UpPass = up.Pass
	}
	raw, _ := json.Marshal(in)
	sum := fmt.Sprintf("%x", sha256.Sum256(raw))
	return mesh.RouteTargetMeta{
		Key:           key,
		TargetVersion: sum[:16],
		StaticGrant:   staticGrant,
		StaticRef:     staticRef,
		PeerGen:       peerGen,
	}
}

func activeRouteTargets(n node, nodeID string) ([]route, []mesh.RouteTargetMeta) {
	paths := n.paths()
	if len(paths) == 0 || nodeID == "" {
		return nil, nil
	}
	upByName := make(map[string]upstream, len(n.Upstreams))
	for _, up := range n.Upstreams {
		upByName[up.Name] = up
	}
	metas := make([]mesh.RouteTargetMeta, 0, len(paths))
	for _, p := range paths {
		metas = append(metas, routeTargetMetaForPathMap(n, nodeID, p, upByName))
	}
	return paths, metas
}

var effectiveUIDFunc = os.Geteuid

func loadLocalMeshIdentityForObserve(meshDir string) (nodeID, nodeName string, isCP bool, joined bool, err error) {
	trust, trustErr := mesh.LoadRootTrust(meshDir)
	if trustErr == nil {
		return trust.NodeID, trust.NodeName, trust.IsControlPlane, true, nil
	}
	// AUD-13: If root_trust.json exists (including symlink, bad permissions, or corrupt JSON),
	// fail closed and NEVER fall back to unprivileged-writable agent/identity.json.
	if !errors.Is(trustErr, mesh.ErrRootTrustMissing) && !os.IsNotExist(trustErr) {
		return "", "", false, false, trustErr
	}
	id, idErr := mesh.LoadAgentIdentity(meshDir)
	if idErr != nil || id.NodeID == "" {
		return "", "", false, false, nil
	}
	// When running as root (euid == 0), NEVER escalate IsControlPlane from
	// _xrayctl-mesh-writable agent/identity.json.
	if effectiveUIDFunc() == 0 {
		return id.NodeID, id.NodeName, false, true, nil
	}
	return id.NodeID, id.NodeName, id.IsControlPlane, true, nil
}

func classifyRouteFailure(r routeResult) (mesh.RouteFailureStage, string) {
	switch {
	case r.Reason == "entry_unavailable":
		return mesh.StageEntryListen, "entry_unavailable"
	case r.Reason == "target_certificate":
		return mesh.StageCertTrust, "target_certificate"
	case r.Upstream == "auth_failed":
		return mesh.StageUpstreamAuth, "upstream_auth_failed"
	case r.Trust == "fail":
		return mesh.StageCertTrust, "cert_trust_failed"
	case r.Upstream == "refused":
		return mesh.StageUpstreamConnect, "upstream_refused"
	case r.Upstream == "unreachable":
		return mesh.StageUpstreamConnect, "upstream_unreachable"
	case r.Reason == "timeout":
		return mesh.StageTargetAccess, "timeout"
	default:
		return mesh.StageTargetAccess, "verification_failed"
	}
}

func routeKeyForResult(r routeResult) route {
	name := r.Name
	if r.Kind == "direct" || name == "" {
		name = directRoute
	}
	return route{protocol: r.Protocol, name: name, exit: r.Exit}
}

// recordLocalRouteResults persists completed verification results into the
// node's bounded local observation snapshot and regenerates the heartbeat summary.
// Never affects deployment exit codes or standalone diagnostic behavior.
func recordLocalRouteResults(statePath string, n node, source mesh.RouteSampleSource, results []routeResult, now time.Time) {
	meshDir := meshDirForState(statePath)
	nodeID, nodeName, isCP, joined, idErr := loadLocalMeshIdentityForObserve(meshDir)
	if idErr != nil || !joined || nodeID == "" {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	pol, _ := mesh.LoadLocalPolicy(filepath.Join(meshDir, "local_policy.json"))
	paths, metas := activeRouteTargets(n, nodeID)
	metaByRoute := make(map[string]mesh.RouteTargetMeta, len(paths))
	for i, p := range paths {
		metaByRoute[p.protocol+"|"+p.name] = metas[i]
	}

	report, err := mesh.UpdateLocalRouteObservationStore(meshDir, func(store *mesh.LocalRouteObservationStore) (int, bool, error) {
		store.NodeID = nodeID
		store.ProbeEnabled = pol.RouteProbeEnabled && !(n.Mesh != nil && n.Mesh.NoProxy)
		store.SyncActiveRoutes(metas, now)
		for _, r := range results {
			rk := routeKeyForResult(r)
			meta, ok := metaByRoute[rk.protocol+"|"+rk.name]
			if !ok {
				continue
			}
			if r.infraErr {
				store.RecordInfraError(meta, r.Reason, now)
				continue
			}
			if r.Status == "pass" {
				store.RecordValidSample(meta, mesh.RouteSample{
					CheckedAt:   now,
					Source:      source,
					Passed:      true,
					HandshakeMs: r.HandshakeMs,
				})
				continue
			}
			if r.Status == "fail" || r.Reason == "entry_unavailable" {
				stage, reason := classifyRouteFailure(r)
				store.RecordValidSample(meta, mesh.RouteSample{
					CheckedAt:   now,
					Source:      source,
					Passed:      false,
					Stage:       stage,
					Reason:      reason,
					HandshakeMs: r.HandshakeMs,
				})
			}
		}
		return len(metas), true, nil
	})
	if err != nil {
		return
	}
	_ = fixMeshOwnership(meshDir)
	if isCP {
		mergeControlPlaneLocalObservation(meshDir, nodeID, nodeName, n, report, now)
	}
}

// syncLocalRouteObservations prunes removed/revoked routes, invalidates samples
// whose TargetVersion changed, and refreshes the ProbeEnabled flag in the summary.
func syncLocalRouteObservations(statePath string, n node, now time.Time) {
	meshDir := meshDirForState(statePath)
	nodeID, nodeName, isCP, joined, idErr := loadLocalMeshIdentityForObserve(meshDir)
	if idErr != nil || !joined || nodeID == "" {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	pol, _ := mesh.LoadLocalPolicy(filepath.Join(meshDir, "local_policy.json"))
	_, metas := activeRouteTargets(n, nodeID)
	report, err := mesh.UpdateLocalRouteObservationStore(meshDir, func(store *mesh.LocalRouteObservationStore) (int, bool, error) {
		store.NodeID = nodeID
		store.ProbeEnabled = pol.RouteProbeEnabled && !(n.Mesh != nil && n.Mesh.NoProxy)
		store.SyncActiveRoutes(metas, now)
		return len(metas), true, nil
	})
	if err != nil {
		return
	}
	_ = fixMeshOwnership(meshDir)
	if isCP {
		mergeControlPlaneLocalObservation(meshDir, nodeID, nodeName, n, report, now)
	}
}

func mergeControlPlaneLocalObservation(meshDir, nodeID, nodeName string, n node, report mesh.RouteObservationReport, now time.Time) {
	role := mesh.RoleEntry
	if n.Mesh != nil && n.Mesh.Role != "" {
		role = n.Mesh.Role
	}
	rec := mesh.ClusterNodeRecord{
		NodeID:         nodeID,
		NodeName:       nodeName,
		Role:           role,
		IsControlPlane: true,
		LeaseState:     mesh.LeaseReady,
	}
	events, err := mesh.MergeNodeObservationReport(meshDir, rec, &report, nil, now)
	if err == nil && len(events) > 0 {
		evLog := mesh.NewEventLog(filepath.Join(meshDir, "events.jsonl"))
		for _, ev := range events {
			_ = evLog.Append(ev)
		}
	}
	_ = fixMeshOwnership(meshDir)
}

// verifySingleRoute executes an isolated 1-route forwarding verification within
// the caller-specified timeout (default 10s for low-frequency probing).
func (d deployment) verifySingleRoute(version string, n node, p route, tcp, udp bool, timeout time.Duration) routeResult {
	if timeout <= 0 {
		timeout = mesh.DefaultRouteProbeTimeout
	}
	upByName := make(map[string]upstream, len(n.Upstreams))
	for _, up := range n.Upstreams {
		upByName[up.Name] = up
	}
	up, isUp := upByName[p.name]
	r := routeResult{
		Protocol:       p.protocol,
		Exit:           p.exit,
		Kind:           "upstream",
		Name:           p.name,
		Status:         "skipped",
		Authentication: "unconfirmed",
		Trust:          "unconfirmed",
		Upstream:       "unconfirmed",
		Target:         "unconfirmed",
	}
	if p.name == directRoute {
		r.Kind, r.Name, r.Upstream = "direct", "", "n/a"
	}
	if !p.emergency() && !(isUp && up.TLS) {
		r.Trust = "n/a"
	}
	if (p.protocol == vless && !tcp) || (p.protocol == hy2 && !udp) {
		r.Status = "fail"
		r.Reason = "entry_unavailable"
		return r
	}
	if d.prepareVerify == nil {
		r.Reason = "preparation_failed"
		r.infraErr = true
		return r
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	verify, err := d.prepareVerify(ctx, version, n.SNI)
	if err != nil {
		r.Reason = "preparation_failed"
		r.infraErr = true
		r.err = err
		return r
	}
	var rec handshakeRecorder
	vErr := verify(withHandshakeRecorder(ctx, &rec), n.clientEntry(p))
	r.HandshakeMs = rec.ms
	r.err = vErr
	if vErr == nil {
		r.Status = "pass"
		r.Authentication, r.Target = "pass", "pass"
		if p.emergency() || (isUp && up.TLS) {
			r.Trust = "pass"
		}
		if r.Kind == "upstream" {
			r.Upstream = "pass"
		}
		return r
	}
	if errors.Is(vErr, errVerifierFailed) {
		r.Status = "skipped"
		r.Reason = "verifier_failed"
		r.infraErr = true
		return r
	}
	if errors.Is(vErr, context.Canceled) {
		r.Status = "skipped"
		r.Reason = "canceled"
		r.infraErr = true
		return r
	}
	r.Status = "fail"
	r.Reason = "verification_failed"
	if errors.Is(vErr, errTargetCertificate) {
		r.Target = "fail"
		r.Reason = "target_certificate"
		return r
	}
	if errors.Is(vErr, context.DeadlineExceeded) {
		r.Reason = "timeout"
	}
	if isUp && up.isProxy() && d.checkUpstream != nil {
		pCtx, stop := context.WithTimeout(withProbeTarget(context.Background(), n.SNI), 5*time.Second)
		pErr := d.checkUpstream(pCtx, up)
		stop()
		switch {
		case pErr == nil:
			r.Upstream = "pass"
			if up.TLS && r.Protocol != hy2 {
				r.Trust = "pass"
			}
		case errors.Is(pErr, errProxyAuth):
			r.Upstream = "auth_failed"
			if up.TLS && r.Protocol != hy2 {
				r.Trust = "pass"
			}
		case errors.Is(pErr, errProxyRefused):
			r.Upstream = "refused"
			if up.TLS && r.Protocol != hy2 {
				r.Trust = "pass"
			}
		case errors.Is(pErr, errProxyTLS):
			r.Trust = "fail"
			r.Upstream = "unreachable"
		default:
			r.Upstream = "unreachable"
		}
	}
	return r
}

type routeProbeOutcome struct {
	Executed   bool                        `json:"executed"`
	Skipped    bool                        `json:"skipped,omitempty"`
	SkipReason string                      `json:"skip_reason,omitempty"`
	Discarded  bool                        `json:"discarded,omitempty"`
	IsRecheck  bool                        `json:"is_recheck,omitempty"`
	RouteID    string                      `json:"route_id,omitempty"`
	RouteKey   string                      `json:"route_key,omitempty"`
	Passed     bool                        `json:"passed,omitempty"`
	Stage      string                      `json:"stage,omitempty"`
	Reason     string                      `json:"reason,omitempty"`
	Handshake  int64                       `json:"handshake_ms,omitempty"`
	CheckedAt  time.Time                   `json:"checked_at,omitzero"`
	Report     mesh.RouteObservationReport `json:"-"`
}

// runRouteProbe executes at most ONE scheduled route verification without
// holding the deployment lock across network I/O, verifying config & lease
// stability before and after probing.
func (rt meshRuntime) runRouteProbe(now time.Time) (routeProbeOutcome, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	meshDir := rt.meshDir()
	pol, err := mesh.LoadLocalPolicy(filepath.Join(meshDir, "local_policy.json"))
	if err != nil {
		return routeProbeOutcome{Skipped: true, SkipReason: "policy_unreadable"}, nil
	}
	if !pol.RouteProbeEnabled {
		return routeProbeOutcome{Skipped: true, SkipReason: "probe_disabled"}, nil
	}
	if checkLeavePending(rt.statePath) != nil {
		return routeProbeOutcome{Skipped: true, SkipReason: "leave_pending"}, nil
	}
	if _, statErr := os.Lstat(filepath.Join(meshDir, "static-purge.pending")); statErr == nil {
		return routeProbeOutcome{Skipped: true, SkipReason: "static_purge_pending"}, nil
	}
	trust, _, beforeSpec, err := loadVerifiedMeshTrustAndSpec(meshDir, now)
	if err != nil {
		return routeProbeOutcome{Skipped: true, SkipReason: "mesh_not_ready"}, nil
	}
	if beforeSpec.NoProxy || beforeSpec.Role == mesh.RoleNone {
		if rt.systemd.ctl != nil {
			_ = rt.systemd.disableRouteProbe()
		}
		return routeProbeOutcome{Skipped: true, SkipReason: "control_plane_only"}, nil
	}

	// Non-blocking probe lock ensures overlapping timer ticks skip cleanly.
	unlockProbe, lockErr := mesh.TryLockFile(filepath.Join(meshDir, "route_probe.lock"), 0600)
	if lockErr != nil {
		if errors.Is(lockErr, mesh.ErrLockBusy) {
			return routeProbeOutcome{Skipped: true, SkipReason: "probe_already_running"}, nil
		}
		return routeProbeOutcome{Skipped: true, SkipReason: "probe_lock_error"}, nil
	}
	defer unlockProbe()

	// Briefly acquire state lock to read a consistent snapshot, then release
	// immediately BEFORE any network verification.
	unlockState, stateLockErr := acquire(rt.statePath)
	if stateLockErr != nil {
		return routeProbeOutcome{Skipped: true, SkipReason: "lock_busy"}, nil
	}
	var beforeSel selection
	var beforeNode node
	var tcpOK, udpOK bool
	snapErr := func() error {
		defer unlockState()
		if err := checkPending(rt.statePath); err != nil {
			return errors.New("deployment_pending")
		}
		sel, err := load(rt.statePath)
		if err != nil || sel.Revision == "" {
			return errors.New("no_deployment")
		}
		n, err := readNode(filepath.Dir(rt.statePath), sel.Revision)
		if err != nil {
			return errors.New("node_unreadable")
		}
		if n.Mesh != nil && n.Mesh.NoProxy {
			return errors.New("control_plane_only")
		}
		if hasClusterStatic(n) && checkStaticStart(rt.statePath) != nil {
			return errors.New("static_auth_invalid")
		}
		beforeSel, beforeNode = sel, n
		tcpOK, udpOK = true, n.Hy2 != nil
		if rt.dep.service.ctl != nil {
			state, fErr := rt.dep.service.checkFiles(filepath.Dir(rt.statePath), sel)
			if fErr != nil {
				tcpOK, udpOK = false, false
			} else {
				tcpOK = state.active && rt.dep.service.owns(state.pid, sel.Port)
				if sel.UDPPort != 0 {
					udpOK = state.active && rt.dep.service.ownsUDP(state.pid, sel.UDPPort)
				}
			}
		}
		return nil
	}()
	if snapErr != nil {
		return routeProbeOutcome{Skipped: true, SkipReason: snapErr.Error()}, nil
	}

	paths, metas := activeRouteTargets(beforeNode, trust.NodeID)
	if len(paths) == 0 {
		return routeProbeOutcome{Skipped: true, SkipReason: "no_routes"}, nil
	}
	pathByKey := make(map[mesh.SemanticRouteKey]route, len(paths))
	for i, m := range metas {
		pathByKey[m.Key] = paths[i]
	}

	store, _ := mesh.LoadLocalRouteObservationStore(meshDir)
	store.NodeID = trust.NodeID
	store.ProbeEnabled = true
	store.SyncActiveRoutes(metas, now)

	chosen, isRecheck, ok := store.SelectNextProbeRoute(metas, now)
	if !ok {
		return routeProbeOutcome{Skipped: true, SkipReason: "not_due"}, nil
	}

	// Execute 1-route probe outside deployment lock.
	chosenPath := pathByKey[chosen.Key]
	result := rt.dep.verifySingleRoute(beforeSel.version(), beforeNode, chosenPath, tcpOK, udpOK, mesh.DefaultRouteProbeTimeout)
	checkedAt := now
	if time.Since(now) > 0 && time.Since(now) < time.Minute {
		checkedAt = time.Now().UTC()
	}

	// Post-probe consistency check: discard if revision, spec, policy, or static
	// authorization changed while probing.
	if checkLeavePending(rt.statePath) != nil {
		return routeProbeOutcome{Executed: true, Discarded: true, SkipReason: "leave_started"}, nil
	}
	if _, statErr := os.Lstat(filepath.Join(meshDir, "static-purge.pending")); statErr == nil {
		return routeProbeOutcome{Executed: true, Discarded: true, SkipReason: "static_purge_started"}, nil
	}
	afterPol, err := mesh.LoadLocalPolicy(filepath.Join(meshDir, "local_policy.json"))
	if err != nil || !afterPol.RouteProbeEnabled {
		return routeProbeOutcome{Executed: true, Discarded: true, SkipReason: "probe_disabled_during_run"}, nil
	}
	afterSel, err := load(rt.statePath)
	if err != nil || afterSel.Revision != beforeSel.Revision {
		return routeProbeOutcome{Executed: true, Discarded: true, SkipReason: "revision_changed"}, nil
	}
	_, _, afterSpec, err := loadVerifiedMeshTrustAndSpec(meshDir, checkedAt)
	if err != nil || afterSpec.DesiredHash != beforeSpec.DesiredHash || afterSpec.DesiredGen != beforeSpec.DesiredGen {
		return routeProbeOutcome{Executed: true, Discarded: true, SkipReason: "spec_changed"}, nil
	}
	if hasClusterStatic(beforeNode) && checkStaticStart(rt.statePath) != nil {
		return routeProbeOutcome{Executed: true, Discarded: true, SkipReason: "static_auth_changed"}, nil
	}
	afterNode, err := readNode(filepath.Dir(rt.statePath), afterSel.Revision)
	if err != nil {
		return routeProbeOutcome{Executed: true, Discarded: true, SkipReason: "node_changed"}, nil
	}
	_, afterMetas := activeRouteTargets(afterNode, trust.NodeID)
	stillSame := slices.Contains(afterMetas, chosen)
	if !stillSame {
		return routeProbeOutcome{Executed: true, Discarded: true, SkipReason: "route_target_changed"}, nil
	}

	outcome := routeProbeOutcome{
		Executed:  true,
		IsRecheck: isRecheck,
		RouteID:   mesh.RouteID(chosen.Key),
		RouteKey:  chosen.Key.String(),
		Handshake: result.HandshakeMs,
		CheckedAt: checkedAt,
	}

	rep, saveErr := mesh.UpdateLocalRouteObservationStore(meshDir, func(s *mesh.LocalRouteObservationStore) (int, bool, error) {
		s.NodeID = trust.NodeID
		s.ProbeEnabled = true
		s.LastProbeAt = checkedAt
		s.LastProbeWasRecheck = isRecheck
		s.SyncActiveRoutes(afterMetas, checkedAt)
		if result.infraErr {
			s.RecordInfraError(chosen, result.Reason, checkedAt)
			outcome.Reason = result.Reason
		} else if result.Status == "pass" {
			s.RecordValidSample(chosen, mesh.RouteSample{
				CheckedAt:   checkedAt,
				Source:      mesh.SampleSourceProbe,
				Passed:      true,
				HandshakeMs: result.HandshakeMs,
			})
			outcome.Passed = true
		} else {
			stage, reason := classifyRouteFailure(result)
			s.RecordValidSample(chosen, mesh.RouteSample{
				CheckedAt:   checkedAt,
				Source:      mesh.SampleSourceProbe,
				Passed:      false,
				Stage:       stage,
				Reason:      reason,
				HandshakeMs: result.HandshakeMs,
			})
			outcome.Stage = string(stage)
			outcome.Reason = reason
		}
		return len(afterMetas), true, nil
	})
	if saveErr != nil {
		return outcome, saveErr
	}
	outcome.Report = rep
	_ = fixMeshOwnership(meshDir)
	if trust.IsControlPlane {
		mergeControlPlaneLocalObservation(meshDir, trust.NodeID, trust.NodeName, afterNode, rep, checkedAt)
	}
	return outcome, nil
}
