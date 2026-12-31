package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

func (rt meshRuntime) cmdSubSet(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	if opts.file == "" {
		return errors.New("请用 --file 指定 0600 私有 substore.secret.yaml 凭据文件")
	}
	spec, err := currentDeclaration(rt.meshDir())
	if err != nil {
		return err
	}
	dest, custom := mesh.SubStoreCredentialsPath(rt.meshDir(), spec.SubStore)
	if custom {
		return errors.New("当前配置使用自定义 credentialsFile，请直接维护外部凭据文件")
	}
	raw, err := readUpstream(opts.file)
	if err != nil {
		return fmt.Errorf("Sub-Store 凭据文件须为仅所有者可读写的普通文件 (0600)，%w", err)
	}
	var creds mesh.SubStoreCredentials
	if rt.subClient != nil && rt.subClient.HTTPClient != nil {
		creds, err = mesh.ParseSubStoreCredentialsAllowHTTP([]byte(raw))
	} else {
		creds, err = mesh.ParseSubStoreCredentials([]byte(raw))
	}
	if err != nil {
		return err
	}
	if err := mesh.WriteFileAtomic(dest, []byte(raw+"\n"), 0600); err != nil {
		return err
	}
	names := make([]string, 0, len(creds.Backends))
	for k := range creds.Backends {
		names = append(names, k)
	}
	slices.Sort(names)
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(object{"saved": true, "path": dest, "backends": names}))
		return err
	}
	_, err = fmt.Fprintf(rt.stdout, "已安全导入 Sub-Store 后端凭据至 %s (0600) · 已配置后端: %s\n", dest, strings.Join(names, ", "))
	return err
}

func (rt meshRuntime) loadSubStoreCreds() (mesh.SubStoreCredentials, error) {
	meshDir := rt.meshDir()
	spec, err := currentDeclaration(meshDir)
	if err != nil {
		return mesh.SubStoreCredentials{}, err
	}
	path, _ := mesh.SubStoreCredentialsPath(meshDir, spec.SubStore)
	raw, err := mesh.ReadPrivateFileSafe(path, mesh.MaxClusterYAMLSize)
	if err != nil {
		if os.IsNotExist(err) {
			return mesh.SubStoreCredentials{}, fmt.Errorf("未配置外部 Sub-Store 凭据，请先运行 xrayctl mesh sub set --file substore.secret.yaml")
		}
		return mesh.SubStoreCredentials{}, fmt.Errorf("读取外部 Sub-Store 凭据失败（须为 0600 root 普通文件），%w", err)
	}
	if rt.subClient != nil && (rt.subClient.AllowInsecureForTest || rt.subClient.HTTPClient != nil) {
		return mesh.ParseSubStoreCredentialsAllowHTTP(raw)
	}
	return mesh.ParseSubStoreCredentials(raw)
}

func checkSubSelection(spec mesh.ClusterSpec, name string) error {
	for _, sub := range spec.Subscriptions {
		if name != "" && sub.Name != name {
			continue
		}
		if sub.IsEnabled() {
			return nil
		}
		if name != "" {
			return errors.New("指定订阅已停用，请先在 cluster.yaml 中启用并应用")
		}
	}
	if name == "" {
		return errors.New("当前没有已启用的订阅")
	}
	return errors.New("指定订阅不存在，请检查已应用的 cluster.yaml")
}

func (rt meshRuntime) runSelectedSubscriptions(action string, opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	if err := mesh.CheckSpecPending(rt.meshDir()); err != nil {
		return err
	}
	spec, err := currentDeclaration(rt.meshDir())
	if err == nil {
		if spec.Kind == "" {
			err = errors.New("请先使用 xrayctl mesh apply --file cluster.yaml 声明订阅列表")
		} else {
			err = checkSubSelection(spec, opts.sub)
		}
	}
	if err != nil {
		if opts.jsonOutput {
			result := object{"ok": false, "error": err.Error()}
			if action == "sub test" || action == "sub diff" {
				result["results"] = []object{}
			} else {
				result["applied"] = false
			}
			_, writeErr := rt.stdout.Write(asJSON(result))
			return errors.Join(err, writeErr)
		}
		return err
	}
	switch action {
	case "sub sync":
		return rt.cmdSubSync(opts, spec)
	case "sub diff":
		return rt.cmdSubDiff(opts, spec)
	default:
		return rt.cmdSubTest(opts, spec)
	}
}

func (rt meshRuntime) cmdSubTest(opts meshCLIOptions, spec mesh.ClusterSpec) error {
	creds, err := rt.loadSubStoreCreds()
	if err != nil {
		return err
	}
	client := rt.subClient
	if client == nil {
		client = &mesh.SubStoreClient{}
	}
	type subTestRow struct {
		Subscription       string `json:"subscription"`
		Backend            string `json:"backend"`
		TargetKind         string `json:"target_kind"`
		Format             string `json:"format"`
		OK                 bool   `json:"ok"`
		Source             string `json:"source,omitempty"`
		ContentLines       int    `json:"content_lines"`
		ContentBytes       int    `json:"content_bytes"`
		RemoteRevision     string `json:"remote_revision,omitempty"`
		ProcessCount       int    `json:"process_count,omitempty"`
		HasUniversalScript bool   `json:"has_universal_script,omitempty"`
		Hint               string `json:"hint,omitempty"`
		Error              string `json:"error,omitempty"`
	}
	var rows []subTestRow
	var firstErr error
	for _, sub := range spec.Subscriptions {
		if !sub.IsEnabled() || (opts.sub != "" && sub.Name != opts.sub) {
			continue
		}
		row := subTestRow{Subscription: sub.Name, Backend: sub.Backend, TargetKind: sub.TargetKind, Format: sub.Format}
		backend, ok := creds.Backends[sub.Backend]
		if !ok {
			row.Error = fmt.Sprintf("凭据中未定义后端 %q", sub.Backend)
			firstErr = errors.Join(firstErr, errors.New(row.Error))
			rows = append(rows, row)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), backend.Timeout.Duration+5*time.Second)
		insp, err := client.Inspect(ctx, backend, sub.TargetKind, sub.Name)
		cancel()
		if err != nil {
			row.Error = mesh.SanitizeSubStoreError(err, backend).Error()
			firstErr = errors.Join(firstErr, errors.New(row.Error))
		} else {
			row.OK = true
			row.Source = insp.Source
			row.ContentLines = insp.ContentLines
			row.ContentBytes = insp.ContentBytes
			row.RemoteRevision = mesh.ComputeSubContentRevision(sub.Format, []byte(insp.Content))
			row.ProcessCount = insp.ProcessCount
			row.HasUniversalScript = insp.HasUniversalScript
			if sub.Format == "universal" && !insp.HasUniversalScript {
				row.Hint = "未检测到 universal-script，建议在 Sub-Store 该订阅中一次性挂载 xrayctl export --format universal-script"
			}
		}
		rows = append(rows, row)
	}
	if opts.jsonOutput {
		if _, err := rt.stdout.Write(asJSON(object{"ok": firstErr == nil, "results": rows})); err != nil {
			return err
		}
		return firstErr
	}
	for _, r := range rows {
		if r.OK {
			fmt.Fprintf(rt.stdout, "[通过] 订阅 %s (%s/%s) · source=%s · content=%d行/%dB · process=%d\n",
				r.Subscription, r.TargetKind, r.Format, r.Source, r.ContentLines, r.ContentBytes, r.ProcessCount)
			if r.Hint != "" {
				fmt.Fprintf(rt.stdout, "  提示 · %s\n", r.Hint)
			}
		} else {
			fmt.Fprintf(rt.stdout, "[失败] 订阅 %s · %s\n", r.Subscription, r.Error)
		}
	}
	return firstErr
}

func (rt meshRuntime) cmdSubStatus(opts meshCLIOptions) error {
	view, err := rt.observeCluster()
	if err != nil {
		return err
	}
	if view.subMetaErr != nil {
		return view.subMetaErr
	}
	// Historical push records are not declarations. For removed groups expose
	// only pending retirements, including before the first post-upgrade sync.
	metaMap := make(map[string]mesh.SubPushMeta, len(view.Subscriptions))
	for _, r := range view.RemoteRetirements {
		if _, declared := view.compiled.Subscriptions[r.Subscription]; declared {
			continue
		}
		m := metaMap[r.Subscription]
		m.Subscription, m.Format, m.State = r.Subscription, view.subMeta[r.Subscription].Format, mesh.SubStateDisabled
		m.Retirements = append(m.Retirements, r)
		metaMap[r.Subscription] = m
	}
	for _, sub := range view.Subscriptions {
		m := view.subMeta[sub.Name]
		m.Subscription, m.Format = sub.Name, sub.Format
		m.State, m.RemoteEnabled = sub.PublishState, sub.RemoteEnabled
		m.EmptyGuarded = m.EmptyGuarded && sub.Published == 0 && m.SubRevision == sub.SubRevision
		m.SubRevision, m.LastError = sub.SubRevision, sub.LastError
		m.RouteCount, m.DesiredCount, m.MissingRoutes = sub.Published, sub.Desired, sub.Missing
		if g, ok := view.subGuards[sub.Name]; ok {
			cp := g
			if sub.GuardDecision != "" {
				cp.Decision = sub.GuardDecision
				cp.Reason = sub.GuardReason
				if sub.GuardMessage != "" {
					cp.Message = sub.GuardMessage
				}
			}
			m.LastGuard = &cp
		}
		metaMap[sub.Name] = m
	}
	names := make([]string, 0, len(metaMap))
	for k := range metaMap {
		names = append(names, k)
	}
	slices.Sort(names)
	rows := make([]mesh.SubPushMeta, 0, len(names))
	for _, k := range names {
		m := metaMap[k]
		if m.LastError != "" {
			m.LastError = mesh.SanitizeMessage(m.LastError)
		}
		rows = append(rows, m)
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(rows))
		return err
	}
	if len(rows) == 0 {
		_, err = fmt.Fprintln(rt.stdout, "暂无订阅聚合记录，请先运行 xrayctl mesh apply --file cluster.yaml")
		return err
	}
	for _, r := range rows {
		for _, old := range r.Retirements {
			if old.ConfirmedAt.IsZero() {
				fmt.Fprintf(rt.stdout, "远端退役待确认 · %s · target-id=%s\n", r.Subscription, old.TargetID)
			}
		}
		if _, declared := view.compiled.Subscriptions[r.Subscription]; !declared {
			continue
		}
		targetMatch := r.TargetID != "" && r.LastPushedTargetID == r.TargetID
		synced := r.LastError == "" && r.SubRevision != "" && r.LastPushedRev == r.SubRevision && targetMatch && r.State == mesh.SubStateVerified
		pushedAt := "-"
		if !r.LastPushAt.IsZero() {
			pushedAt = r.LastPushAt.Format(time.RFC3339)
		}
		stateLabel := r.State
		if stateLabel == "" {
			if synced {
				stateLabel = mesh.SubStateVerified
			} else if r.LastError != "" {
				stateLabel = mesh.SubStateFailed
			} else {
				stateLabel = mesh.SubStateLocalOnly
			}
		}
		fmt.Fprintf(rt.stdout, "%-16s (%-9s) · 线路 %d/%d · 状态 %-10s · 已确认 %t · rev=%s · pushed=%s · at=%s\n",
			r.Subscription, r.Format, r.RouteCount, r.DesiredCount, stateLabel, synced, shortHash(r.SubRevision), shortHash(r.LastPushedRev), pushedAt)
		if snapOK, hasSnap := view.subSnapshotSynced[r.Subscription]; hasSnap && !snapOK {
			fmt.Fprintf(rt.stdout, "  快照 · 本地磁盘快照与当前聚合不一致，请运行 xrayctl mesh sub diff --subscription %s\n", r.Subscription)
		}
		if r.LastGuard != nil && (r.State == mesh.SubStateHeld || r.LastGuard.Decision == mesh.GuardDecisionBypassRevocation || r.LastGuard.Decision == mesh.GuardDecisionWarn) {
			fmt.Fprintf(rt.stdout, "  保护 · decision=%s · 可用 %d/%d · %s\n",
				r.LastGuard.Decision, r.LastGuard.EvaluatedCount, r.LastGuard.ReferenceCount, r.LastGuard.Message)
		}
		if r.LastError != "" {
			fmt.Fprintf(rt.stdout, "  错误 · %s\n", r.LastError)
		}
	}
	return nil
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func (rt meshRuntime) cmdSubSync(opts meshCLIOptions, spec mesh.ClusterSpec) error {
	meshDir := rt.meshDir()
	if !opts.apply {
		trust, err := controlTrust(meshDir)
		if err != nil {
			return err
		}
		st, revoked, err := readSpecState(meshDir, trust)
		if err != nil {
			return err
		}
		recs := mesh.ManagedRecords(st, revoked)
		compiled, err := mesh.CompileState(spec, st, revoked, st.SpecGen)
		if err != nil {
			return err
		}
		metaMap, err := mesh.LoadCurrentSubPushMeta(meshDir, compiled)
		if err != nil {
			return fmt.Errorf("读取订阅同步元数据失败：%w", err)
		}
		creds, _ := rt.loadSubStoreCreds()
		now := time.Now().UTC()
		routeRep, baselines := loadClusterRouteObservationReport(meshDir, trust.NodeID, spec, compiled, recs, revoked, metaMap, nil, now)
		guards, _, _, gErr := evaluateClusterSubGuardsWithErr(meshDir, spec, st, recs, revoked, compiled, metaMap, baselines, buildRouteHealthMap(routeRep), opts.force, now)
		if gErr != nil {
			return fmt.Errorf("评估订阅发布保护失败：%w", gErr)
		}
		var previews []object
		for _, name := range compiled.SubOrder {
			if opts.sub != "" && name != opts.sub {
				continue
			}
			csub := compiled.Subscriptions[name]
			if !csub.Spec.IsEnabled() {
				continue
			}
			agg, err := mesh.AggregateSubscription(csub, recs)
			if err != nil {
				return err
			}
			meta := metaMap[name]
			targetID := meta.TargetID
			if backend, ok := creds.Backends[agg.Backend]; ok {
				targetID = mesh.ComputeSubTargetID(agg.Backend, agg.TargetKind, agg.Name, backend)
			}
			targetChanged := targetID != "" && meta.LastPushedTargetID != targetID
			needPush := opts.force || meta.LastPushedRev != agg.SubRevision || targetChanged || meta.State != mesh.SubStateVerified
			eval := guards[name]
			wouldHold := needPush && eval.Decision == mesh.GuardDecisionHold
			previews = append(previews, object{
				"subscription":      name,
				"format":            agg.Format,
				"routes":            len(agg.Routes),
				"available":         eval.AvailableCount,
				"reference_count":   eval.ReferenceCount,
				"desired":           agg.DesiredCount,
				"missing":           agg.MissingRoutes,
				"sub_revision":      agg.SubRevision,
				"target_id":         targetID,
				"target_changed":    targetChanged,
				"publish_state":     meta.State,
				"need_push":         needPush,
				"guard_decision":    eval.Decision,
				"guard_reason":      eval.Reason,
				"guard_message":     eval.Message,
				"revocation_bypass": eval.RevocationDetected,
				"would_hold":        wouldHold,
			})
		}
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(object{"applied": false, "subscriptions": previews}))
			return err
		}
		for _, p := range previews {
			fmt.Fprintf(rt.stdout, "预览 · 订阅 %s (%s) · 生效 %d/%d · 需要推送 %t · 保护 %s · rev=%s\n",
				p["subscription"], p["format"], p["routes"], p["desired"], p["need_push"], p["guard_decision"], shortHash(p["sub_revision"].(string)))
			if msg, _ := p["guard_message"].(string); msg != "" && p["guard_decision"] != mesh.GuardDecisionPass {
				fmt.Fprintf(rt.stdout, "  保护 · %s\n", msg)
			}
		}
		_, err = fmt.Fprintln(rt.stdout, "仅预览，添加 --apply 执行无损推送（暂缓订阅确认后可加 --force 人工放行）")
		return err
	}

	pushed, held, pushErrs := publishControlPlaneSubscriptionsDetailed(meshDir, "", nil, rt.subClient, opts.force, opts.sub)
	if opts.jsonOutput {
		out := object{"applied": true, "pushed": pushed, "errors": pushErrs}
		if len(held) > 0 {
			out["held"] = held
		}
		_, err := rt.stdout.Write(asJSON(out))
		if err != nil {
			return err
		}
	} else {
		fmt.Fprintf(rt.stdout, "订阅同步完成 · 已推送 %d 份 [%s] · 已暂缓 %d 份\n", len(pushed), strings.Join(pushed, ", "), len(held))
		for k, v := range held {
			fmt.Fprintf(rt.stdout, "  [暂缓] %s · %s\n", k, v)
		}
		for k, v := range pushErrs {
			fmt.Fprintf(rt.stdout, "  [失败] %s · %s\n", k, v)
		}
	}
	if len(pushErrs) > 0 {
		return errors.New("部分外部 Sub-Store 订阅推送失败")
	}
	if len(held) > 0 {
		return errors.New("部分订阅已触发发布保护暂缓推送，请运行 mesh explain --subscription 或 mesh sub diff 核查，确认可接受后加 --force 放行")
	}
	return nil
}

func (rt meshRuntime) cmdSubRetire(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	if opts.sub == "" || opts.id == "" {
		return errors.New("请指定 --subscription 和 --target-id")
	}
	var row mesh.RemoteRetirement
	confirm := func(meta map[string]mesh.SubPushMeta) error {
		m := meta[opts.sub]
		for i, r := range m.Retirements {
			if r.Subscription == opts.sub && r.TargetID == opts.id && r.ConfirmedAt.IsZero() {
				if opts.apply {
					r.ConfirmedAt = time.Now().UTC()
					m.Retirements[i] = r
					meta[opts.sub] = m
				}
				row = r
				return nil
			}
		}
		return errors.New("未找到待确认的远端目标，请检查 mesh sub status")
	}
	if opts.apply {
		if err := mesh.UpdateSubPushMetaMap(rt.meshDir(), confirm); err != nil {
			return err
		}
	} else {
		meta, err := mesh.LoadSubPushMetaMap(rt.meshDir())
		if err != nil {
			return err
		}
		if err := confirm(meta); err != nil {
			return err
		}
	}
	if opts.jsonOutput {
		_, err := rt.stdout.Write(asJSON(row))
		return err
	}
	msg := "预览 · 核实旧内容已清除后加 --apply 登记，不会修改远端"
	if opts.apply {
		msg = "已登记管理员确认，已下载的链接仍需单独核查"
	}
	_, err := fmt.Fprintf(rt.stdout, "%s · %s · %s\n", opts.sub, opts.id, msg)
	return err
}

func (rt meshRuntime) cmdSubClear(opts meshCLIOptions) error {
	if _, _, err := rt.requireControlPlane(); err != nil {
		return err
	}
	spec, err := currentDeclaration(rt.meshDir())
	if err != nil {
		return err
	}
	credsPath, custom := mesh.SubStoreCredentialsPath(rt.meshDir(), spec.SubStore)
	if custom {
		err := errors.New("当前配置使用自定义 credentialsFile，未删除外部凭据或推送状态。请先移除自定义配置并重新应用")
		if opts.jsonOutput {
			_, werr := rt.stdout.Write(asJSON(object{"applied": false, "external_credentials": true, "error": err.Error()}))
			return errors.Join(err, werr)
		}
		return err
	}
	metaPath := filepath.Join(rt.meshDir(), "subscriptions", "meta.json")
	if !opts.apply {
		if opts.jsonOutput {
			_, err := rt.stdout.Write(asJSON(object{"applied": false, "remove": []string{credsPath}, "retain_retirements": true}))
			return err
		}
		_, err := fmt.Fprintf(rt.stdout, "预览 · 将清理 %s 和推送状态，保留远端退役记录，添加 --apply 执行\n", credsPath)
		return err
	}
	fail := func(path string, err error) error {
		err = fmt.Errorf("清理 %s 失败，%w", filepath.Base(path), err)
		if opts.jsonOutput {
			_, werr := rt.stdout.Write(asJSON(object{"applied": false, "error": err.Error()}))
			return errors.Join(err, werr)
		}
		return err
	}
	paths := []string{credsPath, metaPath}
	for _, path := range paths {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fail(path, err)
		}
		if !info.Mode().IsRegular() {
			return fail(path, errors.New("拒绝删除非普通文件"))
		}
	}
	if err := mesh.UpdateSubPushMetaMap(rt.meshDir(), func(meta map[string]mesh.SubPushMeta) error {
		if err := removeFile(credsPath); err != nil {
			return err
		}
		for name, m := range meta {
			m.RetireRemote()
			if len(m.Retirements) == 0 && !m.HasClusterStatic {
				delete(meta, name)
				continue
			}
			meta[name] = mesh.SubPushMeta{Subscription: name, Format: m.Format, HasClusterStatic: m.HasClusterStatic, Retirements: m.Retirements}
		}
		return nil
	}); err != nil {
		return fail(metaPath, err)
	}
	if opts.jsonOutput {
		_, err := rt.stdout.Write(asJSON(object{"applied": true}))
		return err
	}
	_, err = fmt.Fprintln(rt.stdout, "已清理本地外部 Sub-Store 凭据与推送状态")
	return err
}
