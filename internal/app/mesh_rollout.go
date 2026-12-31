package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

// meshOpOutcome is the structured reliability/security status included in
// mutating control-plane and lifecycle operations (SEC-04 / SEC-08).
type meshOpOutcome struct {
	LocalCommitted      bool     `json:"local_committed"`
	ServiceHealthy      bool     `json:"service_healthy"`
	PermissionsVerified bool     `json:"permissions_verified"`
	ClusterConverged    bool     `json:"cluster_converged"`
	SubscriptionSynced  bool     `json:"subscription_synced"`
	PartialFailure      bool     `json:"partial_failure"`
	Errors              []string `json:"errors,omitempty"`
}

func rolloutSubscriptionsSynced(r mesh.RolloutSummary) bool {
	for _, sub := range r.Subscriptions {
		if sub.Enabled && !sub.Synced {
			return false
		}
	}
	return true
}

// Use the same inputs for read-only views and post-mutation rollout checks.
// Both must evaluate the guard against the routes from this snapshot.
func (v *clusterView) evaluateRolloutRoutes(dir, controlNodeID string, spec mesh.ClusterSpec, st mesh.ClusterState) error {
	report, baselines := loadClusterRouteObservationReport(dir, controlNodeID, spec, v.compiled, v.allRecords, v.revoked, v.subMeta, nil, v.at)
	guards, synced, _, err := evaluateClusterSubGuardsWithErr(dir, spec, st, v.allRecords, v.revoked, v.compiled, v.subMeta, baselines, buildRouteHealthMap(report), false, v.at)
	if err != nil {
		return err
	}
	v.RouteReport, v.subGuards, v.subSnapshotSynced = report, guards, synced
	return nil
}

func (v *clusterView) summarizeRollout(dir string, remoteRequired bool, guardErr error) error {
	opts := mesh.RolloutSummaryOptions{
		RemoteSubStoreRequired: remoteRequired,
		SubMetaErr:             v.subMetaErr,
		GuardErr:               guardErr,
		Guards:                 v.subGuards,
		SnapshotSynced:         v.subSnapshotSynced,
	}
	v.RolloutSummary = mesh.BuildRolloutSummaryWithOptions(v.compiled, v.allRecords, v.subMeta, opts)
	// Cleanup depends on the original metadata read, independently of guard evaluation.
	return attachSecurityCleanup(dir, &v.RolloutSummary, v.subMeta, v.subMetaErr)
}

// A post-mutation check must return the available summary even on metadata
// or guard errors. Only a cluster without a declaration can skip the guard.
func buildClusterRolloutSummary(dir string, compiled mesh.CompiledCluster, recs []mesh.ClusterNodeRecord) (mesh.RolloutSummary, error) {
	v := clusterView{compiled: compiled, allRecords: recs}
	v.subMeta, v.subMetaErr = mesh.LoadCurrentSubPushMeta(dir, compiled)
	remoteRequired := mesh.IsRemoteSubStoreConfigured(dir, compiled.SubStore)
	var guardErr error
	if v.subMetaErr == nil {
		guardErr = v.loadRolloutRoutes(dir)
	}
	cleanupErr := v.summarizeRollout(dir, remoteRequired, guardErr)
	err := errors.Join(v.subMetaErr, guardErr, cleanupErr)
	if err != nil {
		v.Converged = false
	}
	return v.RolloutSummary, err
}

func (v *clusterView) loadRolloutRoutes(dir string) error {
	spec, err := currentDeclaration(dir)
	if err != nil {
		return err
	}
	if spec.Kind == "" {
		if _, histErr := os.Lstat(filepath.Join(dir, specHistoryDir)); v.compiled.Subscriptions != nil || !os.IsNotExist(histErr) {
			return mesh.ErrClusterDeclaration
		}
		return nil
	}
	trust, err := controlTrust(dir)
	if err != nil {
		return err
	}
	st, revoked, err := readAuthorizedSpecState(dir, trust)
	if err != nil {
		return fmt.Errorf("读取集群授权状态失败：%w", err)
	}
	v.revoked, v.at = revoked, time.Now().UTC()
	return v.evaluateRolloutRoutes(dir, trust.NodeID, spec, st)
}

func attachSecurityCleanup(dir string, s *mesh.RolloutSummary, meta map[string]mesh.SubPushMeta, metaErr error) error {
	rows, err := mesh.StaticCleanupStatus(dir)
	if err != nil {
		return err
	}
	s.StaticCleanup, s.SecurityCleanup = rows, "Complete"
	if _, err := os.Lstat(filepath.Join(dir, "static-purge.pending")); !os.IsNotExist(err) {
		trust, e := mesh.LoadRootTrust(dir)
		if e != nil {
			return e
		}
		for i := range s.Nodes {
			if s.Nodes[i].NodeID == trust.NodeID {
				s.Nodes[i].StaticPurgePending = true
			}
		}
	}
	for _, node := range s.Nodes {
		if node.StaticPurgePending {
			s.SecurityCleanup = "Pending"
		}
	}
	for _, r := range rows {
		if !r.Reported || len(r.Pending) > 0 {
			s.SecurityCleanup = "Pending"
		}
	}
	for name, m := range meta {
		for _, r := range m.Retirements {
			if r.ConfirmedAt.IsZero() {
				if name != r.Subscription || !routeName.MatchString(name) {
					return errors.New("远端退役记录异常")
				}
				s.RemoteRetirements = append(s.RemoteRetirements, r)
				s.SecurityCleanup = "Pending"
			}
		}
	}
	slices.SortFunc(s.RemoteRetirements, func(a, b mesh.RemoteRetirement) int {
		if a.Subscription == b.Subscription {
			return strings.Compare(a.TargetID, b.TargetID)
		}
		return strings.Compare(a.Subscription, b.Subscription)
	})
	if metaErr != nil {
		s.SecurityCleanup = "Unknown"
	}
	return nil
}

func (rt meshRuntime) loadRolloutSummary() (mesh.RolloutSummary, error) {
	meshDir := rt.meshDir()
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
	if err != nil {
		return mesh.RolloutSummary{}, err
	}
	st := cpSrv.StateSnapshot()
	revoked, err := mesh.RevokedIDs(meshDir)
	if err != nil {
		return mesh.RolloutSummary{}, err
	}
	return buildClusterRolloutSummary(meshDir, cpSrv.CompiledSnapshot(), mesh.ManagedRecords(st, revoked))
}

func (rt meshRuntime) waitForRollout(targetGen uint64, timeout time.Duration) (mesh.RolloutSummary, error) {
	return rt.waitForRevision(targetGen, timeout, 0, "")
}

func (rt meshRuntime) waitForRevision(targetGen uint64, timeout time.Duration, revision uint64, digest string) (mesh.RolloutSummary, error) {
	meshDir := rt.meshDir()
	deadline := time.Now().Add(timeout)
	for {
		cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
		if err != nil {
			return mesh.RolloutSummary{}, err
		}
		st := cpSrv.StateSnapshot()
		revoked, err := mesh.RevokedIDs(meshDir)
		if err != nil {
			return mesh.RolloutSummary{}, err
		}
		summary, rolloutErr := buildClusterRolloutSummary(meshDir, cpSrv.CompiledSnapshot(), mesh.ManagedRecords(st, revoked))
		if revision != 0 {
			head, err := latestRevision(meshDir, st.ClusterID)
			if err != nil {
				return summary, err
			}
			current, err := currentDeclaration(meshDir)
			if err != nil {
				return summary, err
			}
			if head.Revision != revision || head.Digest != digest || mesh.SpecDigest(current) != digest {
				return summary, fmt.Errorf("superseded：目标修订 %d 已被其他提交取代", revision)
			}
		}
		if rolloutErr == nil && summary.Converged && summary.DesiredGen >= targetGen {
			return summary, nil
		}
		blocked := slices.ContainsFunc(summary.Subscriptions, func(s mesh.RolloutSubRow) bool {
			return s.Enabled && s.PublishState == mesh.SubStateFailed && s.Desired == 0
		})
		if rolloutErr != nil || blocked || summary.FailedCnt > 0 || time.Now().After(deadline) {
			var reasons []string
			if rolloutErr != nil {
				reasons = append(reasons, fmt.Sprintf("集群状态汇总失败：%s", mesh.SanitizeMessage(rolloutErr.Error())))
			}
			for _, n := range summary.Nodes {
				if n.Phase != mesh.PhaseConverged {
					reasons = append(reasons, fmt.Sprintf("%s=%s(%s)", n.NodeName, n.Phase, n.Issue))
				}
			}
			for _, sub := range summary.Subscriptions {
				if len(sub.Missing) > 0 {
					reasons = append(reasons, fmt.Sprintf("订阅 %s 缺少 %d 条线路", sub.Name, len(sub.Missing)))
				}
				if sub.PublishState == mesh.SubStateHeld && sub.GuardMessage != "" {
					reasons = append(reasons, fmt.Sprintf("订阅 %s 已暂缓推送: %s", sub.Name, sub.GuardMessage))
				} else if sub.LastError != "" {
					reasons = append(reasons, fmt.Sprintf("订阅 %s 推送失败: %s", sub.Name, sub.LastError))
				} else if sub.Enabled && !sub.Synced {
					reasons = append(reasons, fmt.Sprintf("订阅 %s 远端发布尚未完成 (state=%s)", sub.Name, sub.PublishState))
				}
			}
			return summary, fmt.Errorf("集群未完全收敛（请用 xrayctl mesh node describe 或 doctor --cluster 排查）：%s", strings.Join(reasons, "; "))
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (rt meshRuntime) cmdRolloutStatus(opts meshCLIOptions) error {
	view, err := rt.observeCluster()
	if err != nil {
		return err
	}
	summary := view.RolloutSummary
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(summary))
		return err
	}
	return writeRolloutText(rt.stdout, summary)
}

func writeRolloutText(out io.Writer, s mesh.RolloutSummary) error {
	var b strings.Builder
	if s.SecurityCleanup != "" {
		fmt.Fprintf(&b, "安全清理 %s · 远端订阅待确认 %d\n", s.SecurityCleanup, len(s.RemoteRetirements))
	}
	for _, sub := range s.RemoteRetirements {
		fmt.Fprintf(&b, "  旧订阅 %s · target-id=%s\n", sub.Subscription, sub.TargetID)
	}
	for _, c := range s.StaticCleanup {
		status := "远端未确认"
		if c.Reported {
			status = "已收到业务清理回执"
		}
		scope := "单项撤权"
		if c.Withdrawn {
			scope = "节点撤权"
		}
		fmt.Fprintf(&b, "静态上游 · %s %s · %s · 待供应商停用确认 %v\n", c.Name, scope, status, c.Pending)
		for _, r := range c.Revocations {
			fmt.Fprintf(&b, "  %s@%s · 授权 %d · 供应商 %s\n", formatHostOrDash(r.Upstream), r.Ref, r.Grant, r.Provider)
		}
		if len(c.SharedWith) != 0 {
			fmt.Fprintf(&b, "  共享凭据待轮换 · 受影响入口 %s\n", strings.Join(c.SharedWith, ", "))
		}
	}
	stateLabel := "未完全收敛"
	if s.Converged {
		stateLabel = "已全网收敛"
	}
	fmt.Fprintf(&b, "集群 %s · gen=%d · %s · 节点 %d/%d Converged (Pending=%d Applying=%d Degraded=%d Failed=%d Offline=%d)\n",
		s.ClusterID, s.DesiredGen, stateLabel, s.ConvergedCnt, s.TotalNodes, s.PendingCnt, s.ApplyingCnt, s.DegradedCnt, s.FailedCnt, s.OfflineCnt)
	for _, n := range s.Nodes {
		extra := ""
		if n.Drained {
			extra += " [drained]"
		}
		if n.Issue != "" {
			extra += " · " + n.Issue
		}
		if n.AgentMismatch && n.Phase != mesh.PhaseOffline {
			extra += " · Agent 与 CLI 不一致"
		}
		if n.TargetWarning != "" {
			extra += fmt.Sprintf(" · seen=%d · %s", n.SeenGen, agentWarning(n.TargetWarning))
		}
		if n.StaticAssigned > 0 {
			extra += fmt.Sprintf(" · 集群静态上游 %d/%d", n.StaticReady, n.StaticAssigned)
		}
		fmt.Fprintf(&b, "  %-6s %-15s %-4s %-5s %-8s proto=%-9s gen=%d/%d up=%-5s phase=%s%s\n",
			n.NodeName, formatHostOrDash(n.Host), n.Region, n.Role, n.LeaseState, strings.Join(n.Protocols, ","), n.AppliedGen, n.DesiredGen, n.UpstreamsReady, n.Phase, extra)
	}
	for _, sub := range s.Subscriptions {
		status := string(sub.PublishState)
		switch sub.PublishState {
		case mesh.SubStateDisabled:
			status = "已停用 (Disabled)"
		case mesh.SubStateLocalOnly:
			status = "仅本地快照 (LocalOnly)"
		case mesh.SubStateVerified:
			status = "已确认推送 Sub-Store (Verified)"
		case mesh.SubStatePublishing:
			status = "正在推送 (Publishing)"
		case mesh.SubStatePending:
			status = "等待收敛/推送 (Pending)"
		case mesh.SubStateHeld:
			status = "已暂缓推送 (Held)"
		case mesh.SubStateFailed:
			status = "推送失败 (Failed)"
		default:
			if !sub.Enabled {
				status = "已停用 (Disabled)"
			} else if !sub.Synced {
				status = "未同步 (Pending)"
			}
		}
		fmt.Fprintf(&b, "  订阅 %-16s (%-9s) · 生效 %d/%d · %s\n", sub.Name, sub.Format, sub.Published, sub.Desired, status)
		if len(sub.Missing) > 0 {
			fmt.Fprintf(&b, "    missing: %s\n", strings.Join(sub.Missing, ", "))
		}
		if sub.GuardMessage != "" && (sub.PublishState == mesh.SubStateHeld || sub.GuardDecision == mesh.GuardDecisionBypassRevocation || sub.GuardDecision == mesh.GuardDecisionWarn) {
			fmt.Fprintf(&b, "    guard: %s\n", sub.GuardMessage)
		}
		if sub.LastError != "" {
			fmt.Fprintf(&b, "    error: %s\n", sub.LastError)
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}
