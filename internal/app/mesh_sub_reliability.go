package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

func buildRouteHealthMap(rep mesh.ClusterRouteReport) map[mesh.SemanticRouteKey]mesh.RouteHealthState {
	out := make(map[mesh.SemanticRouteKey]mesh.RouteHealthState, len(rep.Routes))
	for _, r := range rep.Routes {
		out[r.Key] = r.HealthState
	}
	return out
}

func loadClusterRouteObservationReport(
	meshDir string,
	controlNodeID string,
	spec mesh.ClusterSpec,
	compiled mesh.CompiledCluster,
	records []mesh.ClusterNodeRecord,
	revoked []string,
	meta map[string]mesh.SubPushMeta,
	rolloutSubs []mesh.RolloutSubRow,
	now time.Time,
) (mesh.ClusterRouteReport, map[string]mesh.SubscriptionBaseline) {
	baselines, baselineNodes := loadApplicableBaselines(meshDir, compiled.ClusterID, spec)
	obsCache, obsCacheErr := mesh.LoadRouteObservationCache(meshDir)
	obsIncomplete := obsCacheErr != nil || obsCache.Incomplete
	if controlNodeID != "" {
		if localRep, lErr := mesh.LoadLocalRouteObservationSummary(meshDir); lErr == nil && localRep != nil {
			if obsCache.Nodes == nil {
				obsCache.Nodes = map[string]mesh.RouteObservationReport{}
			}
			for _, rec := range records {
				if rec.NodeID == controlNodeID {
					if clean, ok := mesh.SanitizeRouteObservationReport(rec, localRep, now); ok {
						prev, existed := obsCache.Nodes[controlNodeID]
						if !existed || !clean.GeneratedAt.Before(prev.GeneratedAt) {
							obsCache.Nodes[controlNodeID] = clean
						}
					}
					break
				}
			}
		} else if lErr != nil {
			obsIncomplete = true
		}
	}
	var specPtr *mesh.ClusterSpec
	if spec.Kind != "" {
		specPtr = &spec
	}
	rep := mesh.BuildClusterRouteReport(mesh.ClusterRouteReportInput{
		Spec:            specPtr,
		Compiled:        compiled,
		AllRecords:      records,
		RevokedIDs:      revoked,
		SubMeta:         meta,
		RolloutSubs:     rolloutSubs,
		Baselines:       baselines,
		BaselineNodes:   baselineNodes,
		Cache:           obsCache,
		CacheIncomplete: obsIncomplete,
		Now:             now,
	})
	return rep, baselines
}

// evaluateClusterSubGuards evaluates v1.11 publish guards and local snapshot
// sync status for all enabled subscriptions using the single canonical engine.
// On unreadable security state (revoked.json / static-vault.json), every enabled
// subscription fails closed as GuardDecisionHold instead of evaluating blind.
func evaluateClusterSubGuards(
	meshDir string,
	spec mesh.ClusterSpec,
	st mesh.ClusterState,
	records []mesh.ClusterNodeRecord,
	revoked []string,
	compiled mesh.CompiledCluster,
	meta map[string]mesh.SubPushMeta,
	baselines map[string]mesh.SubscriptionBaseline,
	routeHealth map[mesh.SemanticRouteKey]mesh.RouteHealthState,
	force bool,
	now time.Time,
) (guards map[string]mesh.SubGuardEvaluation, snapSynced map[string]bool, aggs map[string]mesh.AggregatedSubscription) {
	guards, snapSynced, aggs, _ = evaluateClusterSubGuardsWithErr(meshDir, spec, st, records, revoked, compiled, meta, baselines, routeHealth, force, now)
	return guards, snapSynced, aggs
}

// evaluateClusterSubGuardsWithErr evaluates v1.11 publish guards and propagates
// any non-ErrNotExist error loading revoked.json or static cleanup status (AUD-13).
func evaluateClusterSubGuardsWithErr(
	meshDir string,
	spec mesh.ClusterSpec,
	st mesh.ClusterState,
	records []mesh.ClusterNodeRecord,
	revoked []string,
	compiled mesh.CompiledCluster,
	meta map[string]mesh.SubPushMeta,
	baselines map[string]mesh.SubscriptionBaseline,
	routeHealth map[mesh.SemanticRouteKey]mesh.RouteHealthState,
	force bool,
	now time.Time,
) (guards map[string]mesh.SubGuardEvaluation, snapSynced map[string]bool, aggs map[string]mesh.AggregatedSubscription, err error) {
	guards = make(map[string]mesh.SubGuardEvaluation, len(compiled.SubOrder))
	snapSynced = make(map[string]bool, len(compiled.SubOrder))
	aggs = make(map[string]mesh.AggregatedSubscription, len(compiled.SubOrder))

	var secErr error
	var revokedNodes []mesh.RevokedNode
	if rs, rErr := mesh.LoadRevokedStore(filepath.Join(meshDir, "revoked.json")); rErr != nil {
		if !errors.Is(rErr, os.ErrNotExist) {
			secErr = errors.Join(secErr, fmt.Errorf("读取吊销列表失败：%w", rErr))
		}
	} else {
		revokedNodes = rs.Revoked
	}
	staticCleanup, scErr := mesh.StaticCleanupStatus(meshDir)
	if scErr != nil && !errors.Is(scErr, os.ErrNotExist) {
		secErr = errors.Join(secErr, fmt.Errorf("读取静态上游清理状态失败：%w", scErr))
	}
	if secErr != nil {
		evalAt := now.UTC()
		if evalAt.IsZero() {
			evalAt = time.Now().UTC()
		}
		safeMsg := mesh.SanitizeMessage(fmt.Sprintf("安全状态不可读，已拒绝盲评发布保护：%v", secErr))
		for _, name := range compiled.SubOrder {
			csub := compiled.Subscriptions[name]
			if !csub.Spec.IsEnabled() {
				continue
			}
			eff := mesh.ResolvePublishGuard(compiled.SubStore, csub.Spec)
			guards[name] = mesh.SubGuardEvaluation{
				Configured:  eff.Configured,
				Action:      eff.Action,
				CountMode:   eff.CountMode,
				MinRoutes:   eff.MinRoutes,
				MinRatio:    eff.MinRatio,
				Decision:    mesh.GuardDecisionHold,
				Reason:      "security_state_unreadable",
				Message:     safeMsg,
				EvaluatedAt: evalAt,
			}
		}
		return guards, snapSynced, aggs, secErr
	}

	specDigest := mesh.SpecDigest(spec)
	var specPtr *mesh.ClusterSpec
	if spec.Kind != "" {
		specPtr = &spec
	}

	for _, name := range compiled.SubOrder {
		csub := compiled.Subscriptions[name]
		if !csub.Spec.IsEnabled() {
			continue
		}
		agg, aggErr := mesh.AggregateSubscription(csub, records)
		if aggErr != nil {
			continue
		}
		aggs[name] = agg
		_, matches, _ := mesh.CheckLocalSubscriptionSnapshot(meshDir, name, agg.Format, agg.Content)
		snapSynced[name] = matches
		var basePtr *mesh.SubscriptionBaseline
		if b, ok := baselines[name]; ok && b.Revision > 0 {
			cp := b
			basePtr = &cp
		}
		eval := mesh.EvaluateSubscriptionGuard(mesh.SubGuardInput{
			Spec:          specPtr,
			SpecDigest:    specDigest,
			State:         st,
			RevokedIDs:    revoked,
			RevokedNodes:  revokedNodes,
			StaticCleanup: staticCleanup,
			Compiled:      compiled,
			Sub:           csub,
			Agg:           agg,
			Meta:          meta[name],
			Baseline:      basePtr,
			RouteHealth:   routeHealth,
			Force:         force,
			Now:           now,
		})
		guards[name] = eval
	}
	return guards, snapSynced, aggs, nil
}

func (rt meshRuntime) cmdSubDiff(opts meshCLIOptions, spec mesh.ClusterSpec) error {
	creds, err := rt.loadSubStoreCreds()
	if err != nil {
		return err
	}
	view, err := rt.observeCluster()
	if err != nil {
		return err
	}
	client := rt.subClient
	if client == nil {
		client = &mesh.SubStoreClient{}
	}

	results := make([]mesh.SubRemoteDiffResult, 0, len(spec.Subscriptions))
	var remoteErr error
	allInSync := true

	for _, sub := range spec.Subscriptions {
		if !sub.IsEnabled() || (opts.sub != "" && sub.Name != opts.sub) {
			continue
		}
		csub := view.compiled.Subscriptions[sub.Name]
		agg, aggErr := mesh.AggregateSubscription(csub, view.allRecords)
		if aggErr != nil {
			return aggErr
		}
		meta := view.subMeta[sub.Name]
		var guardPtr *mesh.SubGuardEvaluation
		if g, ok := view.subGuards[sub.Name]; ok {
			cp := g
			guardPtr = &cp
		}

		backend, ok := creds.Backends[sub.Backend]
		if !ok {
			missErr := fmt.Errorf("凭据中未定义后端 %q", sub.Backend)
			res := mesh.CompareSubscriptionRemote(mesh.SubRemoteDiffInput{
				MeshDir:    rt.meshDir(),
				Agg:        agg,
				Meta:       meta,
				Guard:      guardPtr,
				InspectErr: missErr,
			})
			results = append(results, res)
			remoteErr = errors.Join(remoteErr, missErr)
			allInSync = false
			continue
		}

		targetID := mesh.ComputeSubTargetID(sub.Backend, sub.TargetKind, sub.Name, backend)
		ctx, cancel := context.WithTimeout(context.Background(), backend.Timeout.Duration+5*time.Second)
		insp, iErr := client.Inspect(ctx, backend, sub.TargetKind, sub.Name)
		cancel()
		var inspPtr *mesh.SubStoreInspectResult
		if iErr != nil {
			iErr = mesh.SanitizeSubStoreError(iErr, backend)
			remoteErr = errors.Join(remoteErr, iErr)
		} else {
			inspPtr = &insp
		}
		res := mesh.CompareSubscriptionRemote(mesh.SubRemoteDiffInput{
			MeshDir:    rt.meshDir(),
			Agg:        agg,
			Meta:       meta,
			TargetID:   targetID,
			Guard:      guardPtr,
			Inspected:  inspPtr,
			InspectErr: iErr,
		})
		if !res.InSync {
			allInSync = false
		}
		results = append(results, res)
	}

	var checkErr error
	if remoteErr != nil {
		checkErr = remoteErr
	} else if opts.check && !allInSync {
		checkErr = errors.New("存在与远端 Sub-Store 或本地记录不一致的订阅，请核查差异输出")
	}

	if opts.jsonOutput {
		_, wErr := rt.stdout.Write(asJSON(object{
			"ok":          checkErr == nil,
			"all_in_sync": allInSync,
			"count":       len(results),
			"results":     results,
		}))
		return errors.Join(checkErr, wErr)
	}
	if err := writeSubDiffText(rt.stdout, results); err != nil {
		return errors.Join(checkErr, err)
	}
	return checkErr
}

func subDiffStatusLabel(status mesh.SubRemoteDiffStatus) string {
	switch status {
	case mesh.RemoteDiffInSync:
		return "一致 (in_sync)"
	case mesh.RemoteDiffPendingPush:
		return "待推送 (pending_push)"
	case mesh.RemoteDiffPublishHeld:
		return "保护暂缓 (publish_held)"
	case mesh.RemoteDiffRemoteDrifted:
		return "远端漂移 (remote_drifted)"
	case mesh.RemoteDiffUnrecordedMatch:
		return "本地未登记 (remote_matches_unrecorded)"
	case mesh.RemoteDiffSnapshotDrifted:
		return "快照偏离 (snapshot_drifted)"
	case mesh.RemoteDiffRemoteError:
		return "远端错误 (remote_error)"
	default:
		return string(status)
	}
}

func writeSubDiffText(out io.Writer, results []mesh.SubRemoteDiffResult) error {
	var b strings.Builder
	for _, r := range results {
		fmt.Fprintf(&b, "订阅核对 · %s (%s/%s) · %s\n", r.Subscription, r.TargetKind, r.Format, subDiffStatusLabel(r.Status))
		if r.Error != "" {
			fmt.Fprintf(&b, "  错误 · %s\n", r.Error)
		} else {
			pushedAt := "-"
			if !r.LastPushAt.IsZero() {
				pushedAt = r.LastPushAt.UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(&b, "  摘要 · %s\n", r.Summary)
			fmt.Fprintf(&b, "  指纹 · 本地聚合=%s · 上次推送=%s (%s) · 远端=%s · 本地快照一致=%t\n",
				shortHash(r.LocalRevision), shortHash(r.LastPushedRevision), pushedAt, shortHash(r.RemoteRevision), r.SnapshotMatchesCurrent)
			fmt.Fprintf(&b, "  条目 · 本地=%d (%dB) · 远端=%d (%dB) · 相同=%d · 远端缺失=%d · 远端额外=%d · 参数变更=%d",
				r.LocalEntryCount, r.LocalBytes, r.RemoteEntryCount, r.RemoteBytes, r.UnchangedCount, r.MissingCount, r.ExtraCount, r.ModifiedCount)
			if r.RemoteUnparsedLines > 0 {
				fmt.Fprintf(&b, " · 远端未解析行=%d", r.RemoteUnparsedLines)
			}
			b.WriteByte('\n')
			if len(r.MissingOnRemote) > 0 {
				fmt.Fprintf(&b, "  远端缺失 (%d): %s\n", len(r.MissingOnRemote), strings.Join(r.MissingOnRemote, ", "))
			}
			if len(r.ExtraOnRemote) > 0 {
				fmt.Fprintf(&b, "  远端额外 (%d): %s\n", len(r.ExtraOnRemote), strings.Join(r.ExtraOnRemote, ", "))
			}
			if len(r.ModifiedOnRemote) > 0 {
				fmt.Fprintf(&b, "  参数变更 (%d): %s\n", len(r.ModifiedOnRemote), strings.Join(r.ModifiedOnRemote, ", "))
			}
		}
		if r.Guard != nil && (r.Guard.Configured || r.Guard.SignificantShrinkage || r.Guard.Decision != mesh.GuardDecisionPass) {
			fmt.Fprintf(&b, "  发布保护 · decision=%s · 口径=%s (%d/%d)",
				r.Guard.Decision, r.Guard.CountMode, r.Guard.EvaluatedCount, r.Guard.ReferenceCount)
			if r.Guard.Message != "" {
				fmt.Fprintf(&b, " · %s", r.Guard.Message)
			}
			b.WriteByte('\n')
		}
		for _, step := range r.NextSteps {
			fmt.Fprintf(&b, "  建议 · %s\n", step)
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}
