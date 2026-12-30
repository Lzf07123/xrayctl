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

	"xrayctl/internal/core"
	"xrayctl/internal/mesh"
)

// buildUpgradePreflightReport collects control-plane, node, static-vault,
// pending-transaction, and route-observability state and evaluates mixed-version
// upgrade compatibility without mutating cluster files.
func (rt meshRuntime) buildUpgradePreflightReport(targetVersion string) (mesh.UpgradePreflightReport, clusterView, error) {
	targetVersion = strings.TrimSpace(targetVersion)
	if targetVersion == "" {
		targetVersion = cliVersion
	} else {
		_, _, _, ok := mesh.ParseSemver(targetVersion)
		if !ok || !strings.HasPrefix(targetVersion, "v") {
			return mesh.UpgradePreflightReport{}, clusterView{}, fmt.Errorf("目标版本 %q 格式无效，须匹配 vX.Y 或 vX.Y.Z", mesh.SanitizeMessage(targetVersion))
		}
	}

	dir := rt.meshDir()
	trust, err := controlTrust(dir)
	if err != nil {
		return mesh.UpgradePreflightReport{}, clusterView{}, err
	}

	pendingFiles := collectUpgradePendingFiles(rt.statePath, dir)
	view, obsErr := rt.observeCluster()
	if obsErr != nil {
		// Only fall back when observeCluster failed due to spec.pending or a
		// corrupted/downgraded static vault that preflight explicitly reports
		// as a blocking check. Never hide declaration or revocation errors.
		if mesh.CheckSpecPending(dir) == nil && mesh.InspectStaticVault(dir, nil).Error == "" {
			return mesh.UpgradePreflightReport{}, clusterView{}, obsErr
		}
		var fallbackErr error
		view, fallbackErr = rt.observeClusterFallback(dir, trust)
		if fallbackErr != nil {
			return mesh.UpgradePreflightReport{}, clusterView{}, obsErr
		}
	}

	in := buildUpgradePreflightInput(rt.statePath, dir, targetVersion, trust, view, pendingFiles, &rt.systemd)
	report := mesh.EvaluateUpgradePreflight(in)
	return report, view, nil
}

func (rt meshRuntime) observeClusterFallback(dir string, trust mesh.RootTrust) (clusterView, error) {
	var st mesh.ClusterState
	var revoked []string
	var spec mesh.ClusterSpec
	readLocked := func() error {
		lock, err := mesh.OpenRegularNoFollow(stateFile(dir)+".lock", os.O_RDONLY, 0)
		if err == nil {
			defer lock.Close()
			release, e := mesh.FlockFD(lock)
			if e != nil {
				return e
			}
			defer release()
		} else if !os.IsNotExist(err) {
			return err
		}
		st, revoked, err = readAuthorizedSpecState(dir, trust)
		if err != nil {
			return err
		}
		if s, sErr := currentDeclaration(dir); sErr == nil {
			spec = s
		}
		return nil
	}
	if err := readLocked(); err != nil {
		return clusterView{}, err
	}

	records := mesh.ManagedRecords(st, revoked)
	compiled := mesh.CompiledCluster{ClusterID: st.ClusterID, DesiredGen: st.SpecGen}
	if spec.Kind != "" {
		if c, cErr := mesh.CompileState(spec, st, revoked, st.SpecGen); cErr == nil {
			compiled = c
		}
	}
	view := clusterView{
		at:         time.Now().UTC(),
		conditions: make(map[string][]mesh.Condition),
		alerts:     []clusterAlert{},
	}
	for i, rec := range records {
		if rec.NodeID == trust.NodeID {
			rt.systemd.localVersions(&records[i].Status, rt.systemd.inspectUnit(meshAgentUnit).mainPID)
		}
		if desired, ok := compiled.NodeSpecs[rec.NodeID]; ok {
			records[i].DesiredSpec = desired
		}
	}
	view.allRecords, view.compiled, view.revoked = records, compiled, revoked
	view.subMeta, view.subMetaErr = mesh.LoadCurrentSubPushMeta(dir, compiled)
	view.RouteReport, _ = loadClusterRouteObservationReport(dir, trust.NodeID, spec, compiled, records, revoked, view.subMeta, nil, view.at)
	view.StaticCleanup, _ = mesh.StaticCleanupStatus(dir)
	view.RolloutSummary = mesh.BuildRolloutSummaryWithOptions(compiled, records, view.subMeta, mesh.RolloutSummaryOptions{
		RemoteSubStoreRequired: mesh.IsRemoteSubStoreConfigured(dir, compiled.SubStore),
		SubMetaErr:             view.subMetaErr,
	})
	return view, nil
}

func buildUpgradePreflightInput(
	statePath, meshDir, targetVersion string,
	trust mesh.RootTrust,
	view clusterView,
	pendingFiles []string,
	systemd *meshSystemd,
) mesh.UpgradePreflightInput {
	now := view.at
	if now.IsZero() {
		now = time.Now().UTC()
	}

	keys, keysErr := mesh.LoadControlKeys(meshDir)
	controlKeysValid := keysErr == nil
	var controlKeysErr string
	if keysErr != nil {
		controlKeysErr = mesh.SanitizeMessage(keysErr.Error())
	}
	controlCertExpiresAt := earliestControlCertExpiry(trust, keys, controlKeysValid)

	var specPtr *mesh.ClusterSpec
	if spec, specErr := currentDeclaration(meshDir); specErr == nil && spec.Kind != "" {
		specPtr = &spec
	}

	records := view.allRecords
	revoked := view.revoked
	var state mesh.ClusterState
	if persistedState, persistedRevoked, stErr := readAuthorizedSpecState(meshDir, trust); stErr == nil {
		// Preserve persisted root-signed DesiredSpecs on disk so exit endpoint
		// anchoring does not mistake freshly-compiled unsigned specs for signed ones.
		state = persistedState
		if len(records) == 0 {
			records = mesh.ManagedRecords(persistedState, persistedRevoked)
		}
		if len(revoked) == 0 {
			revoked = persistedRevoked
		}
	} else {
		stateNodes := make(map[string]mesh.ClusterNodeRecord, len(records))
		for _, rec := range records {
			stateNodes[rec.NodeID] = rec
		}
		state = mesh.ClusterState{
			ClusterID: trust.ClusterID,
			SpecGen:   view.compiled.DesiredGen,
			Nodes:     stateNodes,
		}
	}

	cpSoftware := softwareVersion("").Validated()
	for _, rec := range records {
		if rec.NodeID != trust.NodeID {
			continue
		}
		cpSoftware = rec.Status.Software.Validated()
		if cpSoftware.Version == "" {
			cpSoftware.Version = cliVersion
		}
		if cpSoftware.CoreVersion == "" && rec.Role != mesh.RoleNone && statePath != "" {
			if sel, err := load(statePath); err == nil && sel.Revision != "" {
				cpSoftware.CoreVersion = sel.version()
			}
		}
		cpSoftware = cpSoftware.Validated()
		break
	}

	vaultInfo := mesh.InspectStaticVault(meshDir, records)
	staticCleanup := view.StaticCleanup
	if len(staticCleanup) == 0 && vaultInfo.Present && vaultInfo.Error == "" {
		if rows, err := mesh.StaticCleanupStatus(meshDir); err == nil {
			staticCleanup = rows
		}
	}

	staticGuardEnabled := false
	if systemd != nil && systemd.ctl != nil {
		guard := systemd.inspectUnit(staticGuardTimer)
		staticGuardEnabled = guard.Active && guard.Enabled
	}

	return mesh.UpgradePreflightInput{
		Now:                    now,
		ClusterID:              trust.ClusterID,
		ControlPlaneID:         trust.NodeID,
		ControlPlaneSoftware:   cpSoftware,
		TargetVersion:          targetVersion,
		TargetCoreVersion:      core.Version,
		Spec:                   specPtr,
		State:                  state,
		Records:                records,
		Compiled:               view.compiled,
		SubMeta:                view.subMeta,
		SubMetaErr:             view.subMetaErr,
		RouteReport:            view.RouteReport,
		ControlKeysReady:       trust.ControlKeysReady,
		ControlKeysValid:       controlKeysValid,
		ControlKeysErr:         controlKeysErr,
		ControlCertExpiresAt:   controlCertExpiresAt,
		StaticVaultEncrypted:   vaultInfo.Encrypted,
		StaticVaultLegacyPlain: vaultInfo.LegacyPlain,
		StaticVaultPresent:     vaultInfo.Present,
		StaticVaultErr:         vaultInfo.Error,
		MissingStaticKeys:      vaultInfo.MissingStaticKeys,
		StaticGuardEnabled:     staticGuardEnabled,
		StaticCleanup:          staticCleanup,
		PendingFiles:           pendingFiles,
		RevokedIDs:             revoked,
	}
}

func earliestControlCertExpiry(trust mesh.RootTrust, keys mesh.ControlKeys, keysOK bool) time.Time {
	var earliest time.Time
	consider := func(pemText string) {
		if strings.TrimSpace(pemText) == "" {
			return
		}
		cert, err := mesh.ParseCertPEM(pemText)
		if err != nil || cert.NotAfter.IsZero() {
			return
		}
		if earliest.IsZero() || cert.NotAfter.Before(earliest) {
			earliest = cert.NotAfter.UTC()
		}
	}
	consider(trust.CACertPEM)
	if keysOK {
		consider(keys.TLSCert)
		consider(keys.SpecCert)
	}
	return earliest
}

func collectUpgradePendingFiles(statePath, meshDir string) []string {
	var files []string
	effectiveState := statePath
	if effectiveState == "" && meshDir != "" {
		effectiveState = filepath.Join(filepath.Dir(meshDir), "selection.json")
	}
	if effectiveState != "" {
		if checkPending(effectiveState) != nil {
			files = append(files, filepath.Base(effectiveState)+".pending")
		}
		if checkLeavePending(effectiveState) != nil {
			files = append(files, filepath.Base(leaveTxPath(effectiveState)))
		}
	}
	if meshDir != "" {
		if mesh.CheckSpecPending(meshDir) != nil {
			files = append(files, "spec.pending")
		}
		if _, err := os.Lstat(filepath.Join(meshDir, "static-purge.pending")); !os.IsNotExist(err) {
			files = append(files, "static-purge.pending")
		}
	}
	slices.Sort(files)
	return slices.Compact(files)
}

// runUpgradePreflight executes the mixed-version upgrade preflight check and
// renders either JSON or formatted Chinese text output, returning a non-nil
// error whenever blocking issues exist.
func (rt meshRuntime) runUpgradePreflight(targetVersion string, jsonOutput bool) error {
	report, _, err := rt.buildUpgradePreflightReport(targetVersion)
	if err != nil {
		return err
	}
	out := rt.stdout
	if out == nil {
		out = os.Stdout
	}
	var writeErr error
	if jsonOutput {
		_, writeErr = out.Write(asJSON(report))
	} else {
		writeErr = writeUpgradePreflightText(out, report)
	}
	if !report.OK {
		return errors.Join(writeErr, fmt.Errorf("升级兼容性预检未通过，存在 %d 项阻断问题", len(report.BlockingReasons)))
	}
	return writeErr
}

func writeUpgradePreflightText(out io.Writer, rep mesh.UpgradePreflightReport) error {
	var b strings.Builder
	verdict := "就绪"
	if !rep.OK {
		verdict = "阻断"
	}
	fmt.Fprintf(&b, "集群升级兼容性预检 · ClusterID %s · 目标 CLI %s · 目标核心 %s · 状态 %s (ready=%t)\n",
		rep.ClusterID, knownVersion(rep.TargetVersion), knownVersion(rep.TargetCoreVersion), verdict, rep.ReadyForUpgrade)
	fmt.Fprintf(&b, "版本分布 · 总计 %d · 一致 %d · 偏旧 %d · 偏新 %d · 未知 %d · Agent不一致 %d · 核心差异 %d\n",
		rep.VersionSkew.Total, rep.VersionSkew.Matching, rep.VersionSkew.Older, rep.VersionSkew.Newer,
		rep.VersionSkew.Unknown, rep.VersionSkew.AgentMismatch, rep.VersionSkew.CoreMismatch)

	statusLabels := map[string]string{"pass": "通过", "warn": "告警", "fail": "阻断"}
	for _, c := range rep.Checks {
		label := statusLabels[c.Status]
		if label == "" {
			label = c.Status
		}
		fmt.Fprintf(&b, "[%s] %s · %s\n", label, c.ID, c.Message)
		if len(c.AffectedNodes) > 0 {
			fmt.Fprintf(&b, "       受影响节点: %s\n", strings.Join(c.AffectedNodes, ", "))
		}
		if c.Remediation != "" && c.Status != "pass" {
			fmt.Fprintf(&b, "       处理建议: %s\n", c.Remediation)
		}
	}

	if len(rep.Nodes) > 0 {
		fmt.Fprintln(&b, "节点详情:")
		for _, n := range rep.Nodes {
			var flags []string
			if n.Drained {
				flags = append(flags, "drained")
			}
			if n.NeedsAgentRestart {
				flags = append(flags, "需重启Agent")
			}
			if n.NeedsCoreUpgrade {
				flags = append(flags, "需本机plan+up --upgrade-core")
			}
			if !n.Capabilities.HasExitProof && (n.Role == mesh.RoleExit || n.Role == mesh.RoleRelay) {
				flags = append(flags, "无ExitProof")
			}
			if !n.Capabilities.HasRouteObservations && n.Role != mesh.RoleNone {
				flags = append(flags, "无RouteObs")
			}
			flagText := ""
			if len(flags) > 0 {
				flagText = " [" + strings.Join(flags, ", ") + "]"
			}
			fmt.Fprintf(&b, "  %-6s %-5s %-8s %-9s cli=%-9s(%s) agent=%-9s core=%-9s(%s)%s\n",
				n.NodeName, n.Role, n.LeaseState, n.Phase,
				knownVersion(n.Software.Version), n.CLIComparison,
				knownVersion(n.AgentSoftware.Version),
				knownVersion(n.Software.CoreVersion), n.CoreComparison, flagText)
			for _, blk := range n.Blockers {
				fmt.Fprintf(&b, "         [阻断] %s\n", blk)
			}
			for _, w := range n.Warnings {
				fmt.Fprintf(&b, "         [告警] %s\n", w)
			}
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}

// buildClusterDoctorUpgradeCheck produces the non-destructive "upgrade_compatibility"
// check for `doctor --cluster`. It fails only on real upgrade/operation blockers
// and passes with informational notes on mere CLI/core version skew or legacy v1.10 metadata.
func buildClusterDoctorUpgradeCheck(statePath, meshDir string, view clusterView) diagnosticCheck {
	const checkID = "upgrade_compatibility"

	trust, trustErr := mesh.LoadRootTrust(meshDir)
	if trustErr != nil || !trust.IsControlPlane {
		return diagnosticCheck{
			ID:      checkID,
			Status:  "fail",
			Message: "无法验证控制机根信任，跳过升级兼容性评估",
		}
	}

	pendingFiles := collectUpgradePendingFiles(statePath, meshDir)
	var ms meshSystemd
	if statePath == defaultState {
		ms = defaultMeshSystemd()
	}
	in := buildUpgradePreflightInput(statePath, meshDir, cliVersion, trust, view, pendingFiles, &ms)
	report := mesh.EvaluateUpgradePreflight(in)

	var blockers, notes []string
	memberSkewFailed := false

	for _, c := range report.Checks {
		switch c.ID {
		case "control_keys_ready", "pending_transactions", "static_bindings_and_vault":
			if c.Status == "fail" {
				blockers = append(blockers, c.Message)
			} else if c.Status == "warn" {
				notes = append(notes, c.Message)
			}
		case "member_agent_skew":
			if c.Status == "fail" {
				memberSkewFailed = true
				blockers = append(blockers, c.Message)
			}
		case "core_version_skew", "substore_meta_compatibility", "exit_endpoints_proof", "route_observation_coverage":
			if c.Status == "warn" {
				notes = append(notes, c.Message)
			}
		}
	}

	// In doctor --cluster, active nodes with running Agent != installed CLI
	// require restarting xrayctl-mesh.service, whereas offline nodes or mere
	// CLI/core version skew across healthy nodes are informational only.
	if !memberSkewFailed {
		var activeAgentMismatch []string
		for _, n := range report.Nodes {
			if n.AgentMismatch && n.Phase != mesh.PhaseOffline {
				activeAgentMismatch = append(activeAgentMismatch, n.NodeName)
			}
		}
		if len(activeAgentMismatch) > 0 {
			blockers = append(blockers, fmt.Sprintf("活跃节点运行中 Agent 与 CLI 不一致 (%s)，请重启 xrayctl-mesh.service", strings.Join(activeAgentMismatch, ", ")))
		}
	}
	if report.VersionSkew.Older > 0 || report.VersionSkew.Newer > 0 || report.VersionSkew.Unknown > 0 {
		notes = append(notes, fmt.Sprintf("混合 CLI 版本分布: 一致=%d 偏旧=%d 偏新=%d 未知=%d",
			report.VersionSkew.Matching, report.VersionSkew.Older, report.VersionSkew.Newer, report.VersionSkew.Unknown))
	}

	if len(blockers) > 0 {
		return diagnosticCheck{
			ID:      checkID,
			Status:  "fail",
			Message: mesh.SanitizeMessage("升级兼容性检查发现阻断项: " + strings.Join(blockers, "；")),
		}
	}
	if len(notes) > 0 {
		return diagnosticCheck{
			ID:      checkID,
			Status:  "pass",
			Message: mesh.SanitizeMessage(fmt.Sprintf("混合版本升级兼容性正常（%s）", strings.Join(notes, "；"))),
		}
	}
	return diagnosticCheck{
		ID:      checkID,
		Status:  "pass",
		Message: fmt.Sprintf("混合版本升级兼容性检查通过（%d 个节点无阻断项）", report.VersionSkew.Total),
	}
}
