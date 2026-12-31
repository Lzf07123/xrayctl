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

// Both a verified no-op and a successful deployment can retry pending pushes.
func (res *meshSyncResult) publishAfterSync(meshDir string, id mesh.AgentIdentity, status *mesh.NodeStatus, subClient *mesh.SubStoreClient) {
	if !id.IsControlPlane {
		return
	}
	pushed, held, subErrs := publishControlPlaneSubscriptionsDetailed(meshDir, id.NodeID, status, subClient, false, "")
	res.SubStorePushed = pushed
	if len(held) > 0 {
		res.SubStoreHeld = held
	}
	if len(subErrs) > 0 {
		res.SubStoreErrors = subErrs
	}
}

// publishControlPlaneSubscriptions updates control-plane self status (if provided),
// compiles ClusterSpec, aggregates all enabled subscriptions via Publish-After-Verify,
// writes local snapshots under mesh/subscriptions/, evaluates v1.11 publish guards,
// and pushes allowed changes to external Sub-Store.
func publishControlPlaneSubscriptions(
	meshDir string,
	selfNodeID string,
	selfStatus *mesh.NodeStatus,
	subClient *mesh.SubStoreClient,
	forcePush bool,
	onlySub string,
) (pushed []string, pushErrors map[string]string) {
	pushed, _, pushErrors = publishControlPlaneSubscriptionsDetailed(meshDir, selfNodeID, selfStatus, subClient, forcePush, onlySub)
	return pushed, pushErrors
}

func publishControlPlaneSubscriptionsDetailed(
	meshDir string,
	selfNodeID string,
	selfStatus *mesh.NodeStatus,
	subClient *mesh.SubStoreClient,
	forcePush bool,
	onlySub string,
) (pushed []string, held map[string]string, pushErrors map[string]string) {
	held = map[string]string{}
	pushErrors = map[string]string{}
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, nil)
	if err != nil {
		key := "_cluster"
		if errors.Is(err, mesh.ErrClusterDeclaration) {
			key = "_spec"
		}
		pushErrors[key] = mesh.SanitizeMessage(err.Error())
		return nil, nil, pushErrors
	}
	var st mesh.ClusterState
	if selfNodeID != "" && selfStatus != nil {
		updatedSt, _, uErr := cpSrv.UpdateControlPlaneSelfStatus(selfNodeID, *selfStatus)
		if uErr != nil {
			pushErrors["_self_status"] = mesh.SanitizeMessage(fmt.Sprintf("更新控制面自身状态失败：%v", uErr))
			return nil, nil, pushErrors
		}
		st = updatedSt
		if permErr := fixMeshOwnership(meshDir); permErr != nil {
			pushErrors["_permissions"] = mesh.SanitizeMessage(fmt.Sprintf("修复集群目录权限失败：%v", permErr))
		}
	} else {
		st = cpSrv.StateSnapshot()
	}
	revoked, err := mesh.RevokedIDs(meshDir)
	if err != nil {
		pushErrors["_compile"] = mesh.SanitizeMessage(err.Error())
		return nil, nil, pushErrors
	}
	if err := mesh.ReconcileStaticRetirement(meshDir, st, revoked); err != nil {
		pushErrors["_static_cleanup"] = "无法清理已撤销的静态上游分发记录"
	} else if err := fixMeshOwnership(meshDir); err != nil {
		pushErrors["_permissions"] = mesh.SanitizeMessage(err.Error())
	}
	specPath := filepath.Join(meshDir, "cluster.yaml")
	spec, err := mesh.LoadClusterSpecFile(specPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && onlySub == "" {
			if len(pushErrors) == 0 {
				return nil, nil, nil // No cluster.yaml applied yet.
			}
			return nil, nil, pushErrors
		}
		pushErrors["_spec"] = mesh.SanitizeMessage(fmt.Sprintf("读取或解析集群配置 %s 失败：%v", specPath, err))
		return nil, nil, pushErrors
	}
	if onlySub != "" {
		if err := checkSubSelection(spec, onlySub); err != nil {
			pushErrors["_spec"] = err.Error()
			return nil, nil, pushErrors
		}
	}
	records := mesh.ManagedRecords(st, revoked)
	compiled, err := mesh.CompileState(spec, st, revoked, st.SpecGen)
	if err != nil {
		pushErrors["_compile"] = mesh.SanitizeMessage(err.Error())
		return nil, nil, pushErrors
	}

	now := time.Now().UTC()
	specDigest := mesh.SpecDigest(spec)
	controlNodeID := selfNodeID
	if controlNodeID == "" {
		if trust, tErr := mesh.LoadRootTrust(meshDir); tErr == nil {
			controlNodeID = trust.NodeID
		}
	}
	prevMeta, _ := mesh.LoadSubPushMetaMap(meshDir)
	routeRep, baselines := loadClusterRouteObservationReport(meshDir, controlNodeID, spec, compiled, records, revoked, prevMeta, nil, now)
	routeHealth := buildRouteHealthMap(routeRep)
	rs, rErr := mesh.LoadRevokedStore(filepath.Join(meshDir, "revoked.json"))
	if rErr != nil {
		pushErrors["_revoked"] = mesh.SanitizeMessage(fmt.Sprintf("读取吊销列表失败：%v", rErr))
		return nil, nil, pushErrors
	}
	revokedNodes := rs.Revoked
	staticCleanup, scErr := mesh.StaticCleanupStatus(meshDir)
	if scErr != nil && !errors.Is(scErr, os.ErrNotExist) {
		pushErrors["_static_cleanup"] = mesh.SanitizeMessage(fmt.Sprintf("读取静态上游清理状态失败：%v", scErr))
		return nil, nil, pushErrors
	}

	// Load optional external Sub-Store credentials strictly enforcing regular non-symlink,
	// size cap, root ownership, and 0600 permissions.
	credsPath, explicitCreds := mesh.SubStoreCredentialsPath(meshDir, spec.SubStore)
	var creds *mesh.SubStoreCredentials
	var credsErr string
	if rawCreds, err := mesh.ReadPrivateFileSafe(credsPath, mesh.MaxClusterYAMLSize); err == nil {
		var parsed mesh.SubStoreCredentials
		if subClient != nil && (subClient.AllowInsecureForTest || subClient.HTTPClient != nil) {
			parsed, err = mesh.ParseSubStoreCredentialsAllowHTTP(rawCreds)
		} else {
			parsed, err = mesh.ParseSubStoreCredentials(rawCreds)
		}
		if err == nil {
			creds = &parsed
		} else {
			credsErr = mesh.SanitizeMessage(fmt.Sprintf("解析 Sub-Store 凭据 %s 失败：%v", credsPath, err))
		}
	} else if explicitCreds || !os.IsNotExist(err) {
		credsErr = mesh.SanitizeMessage(fmt.Sprintf("读取 Sub-Store 凭据 %s 失败：%v", credsPath, err))
	}

	evLog := mesh.NewEventLog(filepath.Join(meshDir, "events.jsonl"))
	if subClient == nil {
		subClient = &mesh.SubStoreClient{}
	}

	metaUpdateErr := mesh.UpdateSubPushMetaMap(meshDir, func(metaMap map[string]mesh.SubPushMeta) error {
		for name, old := range metaMap {
			if onlySub != "" && onlySub != name {
				continue
			}
			sub, exists := compiled.Subscriptions[name]
			if exists && !old.HasClusterStatic && old.StaticTargetID == "" {
				// v1.9 cleared HasClusterStatic when it disabled a subscription.
				if old.State == mesh.SubStateDisabled && old.LastPushedTargetID != "" {
					old.RetireRemote()
					metaMap[name] = old
				}
				continue
			}
			if old.Subscription != name || !routeName.MatchString(name) || strings.Contains(name, "..") || strings.EqualFold(name, "meta") {
				return errors.New("订阅快照名称无效，拒绝清理")
			}
			if old.HasClusterStatic && old.StaticTargetID == "" {
				old.StaticTargetID = old.LastPushedTargetID
			}
			active := exists && sub.Spec.IsEnabled()
			var target string
			if active && creds != nil {
				if backend, ok := creds.Backends[sub.Spec.Backend]; ok {
					target = mesh.ComputeSubTargetID(sub.Spec.Backend, sub.Spec.TargetKind, name, backend)
				}
			}
			if !active || target != old.StaticTargetID || !slices.ContainsFunc(sub.Spec.Routes, func(r mesh.RouteRule) bool { return r.Kind == "static" }) {
				old.RetireRemote()
			}
			metaMap[name] = old
			if active && mesh.SubscriptionExt(old.Format) == mesh.SubscriptionExt(sub.Spec.Format) {
				continue
			}
			path := filepath.Join(meshDir, "subscriptions", name+"."+mesh.SubscriptionExt(old.Format))
			if err := validateWriteTarget(path, true); err != nil {
				return fmt.Errorf("拒绝清理订阅快照：%w", err)
			}
			if err := removeFile(path); err != nil {
				return err
			}
			if !exists {
				if !slices.ContainsFunc(old.Retirements, func(r mesh.RemoteRetirement) bool { return r.ConfirmedAt.IsZero() }) {
					delete(metaMap, name)
					continue
				}
				// Preserve the guard's revocation evidence on re-add. Targets
				// are already tracked by retirements, so the legacy Disabled
				// fallback must not retire an unrelated target on the next sync.
				metaMap[name] = mesh.SubPushMeta{
					Subscription: name, Format: old.Format, State: mesh.SubStateDisabled,
					Retirements: old.Retirements, LastPushAt: old.LastPushAt, LastPushedRev: old.LastPushedRev,
					LastPushedSpecDigest: old.LastPushedSpecDigest, LastPushedRoutes: old.LastPushedRoutes,
					LastPushedRouteCount: old.LastPushedRouteCount,
				}
			} else if !active {
				old.State, old.HasClusterStatic, old.StaticTargetID = mesh.SubStateDisabled, false, ""
				metaMap[name] = old
			}
		}
		for _, name := range compiled.SubOrder {
			if onlySub != "" && name != onlySub {
				continue
			}
			csub := compiled.Subscriptions[name]
			if !csub.Spec.IsEnabled() {
				meta := metaMap[name]
				meta.Subscription = name
				meta.Format = csub.Spec.Format
				meta.State = mesh.SubStateDisabled
				meta.LastError = ""
				meta.LastGuard = nil
				metaMap[name] = meta
				continue
			}
			agg, err := mesh.AggregateSubscription(csub, records)
			if err != nil {
				safeErr := mesh.SanitizeMessage(err.Error())
				pushErrors[name] = safeErr
				meta := metaMap[name]
				meta.Subscription = name
				meta.Format = csub.Spec.Format
				meta.State = mesh.SubStateFailed
				meta.LastError = safeErr
				metaMap[name] = meta
				continue
			}
			previous := metaMap[name]
			meta := previous
			meta.HasClusterStatic = slices.ContainsFunc(csub.Spec.Routes, func(r mesh.RouteRule) bool { return r.Kind == "static" })
			meta.Subscription = agg.Name
			meta.Format = agg.Format
			meta.SubRevision = agg.SubRevision
			meta.SpecDigest = specDigest
			meta.RouteCount = len(agg.Routes)
			meta.DesiredCount = agg.DesiredCount
			meta.MissingRoutes = slices.Clone(agg.MissingRoutes)

			var basePtr *mesh.SubscriptionBaseline
			if b, ok := baselines[name]; ok && b.Revision > 0 {
				cp := b
				basePtr = &cp
			}
			eval := mesh.EvaluateSubscriptionGuard(mesh.SubGuardInput{
				Spec:          &spec,
				SpecDigest:    specDigest,
				State:         st,
				RevokedIDs:    revoked,
				RevokedNodes:  revokedNodes,
				StaticCleanup: staticCleanup,
				Compiled:      compiled,
				Sub:           csub,
				Agg:           agg,
				Meta:          meta,
				Baseline:      basePtr,
				RouteHealth:   routeHealth,
				Force:         forcePush,
				Now:           now,
			})
			meta.LastGuard = &eval

			if _, snapErr := mesh.SaveSubscriptionSnapshot(meshDir, agg); snapErr != nil {
				safeErr := mesh.SanitizeMessage(fmt.Sprintf("保存本地订阅快照失败：%v", snapErr))
				meta.State = mesh.SubStateFailed
				meta.LastError = safeErr
				pushErrors[name] = safeErr
				metaMap[name] = meta
				continue
			}

			if credsErr != "" {
				meta.RemoteEnabled = true
				meta.State = mesh.SubStateFailed
				meta.LastError = credsErr
				pushErrors[name] = credsErr
			} else if creds != nil {
				meta.RemoteEnabled = true
				backend, ok := creds.Backends[agg.Backend]
				if !ok {
					errMsg := fmt.Sprintf("未在凭据文件中找到后端 %q", agg.Backend)
					meta.State = mesh.SubStateFailed
					meta.LastError = errMsg
					pushErrors[name] = errMsg
				} else {
					targetID := mesh.ComputeSubTargetID(agg.Backend, agg.TargetKind, agg.Name, backend)
					meta.TargetID = targetID
					prevTargetMatches := meta.LastPushedTargetID != "" && meta.LastPushedTargetID == targetID
					alreadyCurrent := !forcePush && meta.LastPushedRev != "" && meta.LastPushedRev == agg.SubRevision && prevTargetMatches &&
						(previous.State == "" || previous.State == mesh.SubStateVerified || previous.State == mesh.SubStateHeld) &&
						eval.Decision != mesh.GuardDecisionBypassRevocation && eval.Decision != mesh.GuardDecisionBypassForce
					guardedEmpty := len(agg.Routes) == 0 && agg.EmptyGuard

					if alreadyCurrent && (!guardedEmpty || previous.VerifiedFor(agg, targetID)) {
						if guardedEmpty {
							// A no-op must retain the decision that authorized the empty push.
							meta.LastGuard = previous.LastGuard
						}
						meta.State = mesh.SubStateVerified
						meta.LastError = ""
						meta.EmptyGuarded = false
						if previous.State == mesh.SubStateHeld {
							_ = evLog.Append(mesh.Event{
								Level: "info", Type: "SubStorePublishRecovered", Subscription: name,
								Message: fmt.Sprintf("订阅 %s 可用线路已恢复至上次已确认内容（%d 条线路，rev=%s），自动解除暂缓状态", name, len(agg.Routes), shortHash(agg.SubRevision)),
							})
						}
					} else if eval.Decision == mesh.GuardDecisionHold {
						meta.State = mesh.SubStateHeld
						meta.LastError = ""
						meta.EmptyGuarded = false
						held[name] = eval.Message
						if previous.State != mesh.SubStateHeld || meta.SubRevision != prevMeta[name].SubRevision {
							_ = evLog.Append(mesh.Event{
								Level: "warn", Type: "SubStorePublishHeld", Subscription: name, Reason: eval.Reason,
								Message: eval.Message,
							})
						}
					} else if eval.Decision == mesh.GuardDecisionEmptyGuard {
						safeErr := mesh.SanitizeMessage(eval.Message)
						meta.EmptyGuarded = true
						meta.State = mesh.SubStateFailed
						meta.LastError = safeErr
						pushErrors[name] = safeErr
						_ = evLog.Append(mesh.Event{
							Level: "error", Type: "SubStorePushFailed", Subscription: name, Reason: eval.Reason,
							Message: safeErr,
						}, backend.BackendURL)
					} else {
						allowEmptyOrForce := forcePush || eval.Decision == mesh.GuardDecisionBypassRevocation || eval.Decision == mesh.GuardDecisionBypassForce
						ctx, cancel := context.WithTimeout(context.Background(), backend.Timeout.Duration+5*time.Second)
						outcome, pErr := subClient.PushDetailed(ctx, backend, agg, &meta, allowEmptyOrForce)
						cancel()
						if pErr != nil {
							safeErr := mesh.SanitizeSubStoreError(pErr, backend).Error()
							meta.State = mesh.SubStateFailed
							meta.LastError = safeErr
							pushErrors[name] = safeErr
							_ = evLog.Append(mesh.Event{
								Level: "error", Type: "SubStorePushFailed", Subscription: name,
								Message: safeErr,
							}, backend.BackendURL)
						} else if outcome.Pushed {
							meta.LastPushedSpecDigest = specDigest
							meta.LastPushedRouteCount = len(agg.Routes)
							meta.LastPushedRoutes = mesh.BuildPushedRouteRefs(agg.Routes, records)
							pushed = append(pushed, name)
							if outcome.RemoteDriftedBefore {
								driftEv := mesh.Event{
									Level: "warn", Type: "SubStoreRemoteDriftDetected", Subscription: name,
									Message: fmt.Sprintf("订阅 %s 推送前检测到远端内容已偏离本地上次确认记录（远端原 rev=%s），已按最新聚合覆盖恢复一致", name, shortHash(outcome.RemoteRevisionBefore)),
								}
								_ = evLog.Append(driftEv)
								if aErr := mesh.AppendSecurityAuditEvent(meshDir, driftEv, backend.BackendURL); aErr != nil {
									pushErrors["_audit"] = mesh.SanitizeMessage(fmt.Sprintf("写入安全审计日志失败：%v", aErr))
								}
							}
							switch eval.Decision {
							case mesh.GuardDecisionBypassRevocation:
								evType := "SubStoreGuardBypassedForRevocation"
								if eval.Reason == "revocation_bypass_empty" {
									evType = "SubStoreEmptyGuardBypassedForRevocation"
								}
								bypassEv := mesh.Event{
									Level: "warn", Type: evType, Subscription: name, Reason: eval.Reason,
									Message: eval.Message,
								}
								_ = evLog.Append(bypassEv)
								if aErr := mesh.AppendSecurityAuditEvent(meshDir, bypassEv, backend.BackendURL); aErr != nil {
									pushErrors["_audit"] = mesh.SanitizeMessage(fmt.Sprintf("写入安全审计日志失败：%v", aErr))
								}
							case mesh.GuardDecisionBypassForce:
								forceEv := mesh.Event{
									Level: "warn", Type: "SubStoreGuardForced", Subscription: name, Reason: eval.Reason,
									Message: eval.Message,
								}
								_ = evLog.Append(forceEv)
								if aErr := mesh.AppendSecurityAuditEvent(meshDir, forceEv, backend.BackendURL); aErr != nil {
									pushErrors["_audit"] = mesh.SanitizeMessage(fmt.Sprintf("写入安全审计日志失败：%v", aErr))
								}
							case mesh.GuardDecisionWarn:
								_ = evLog.Append(mesh.Event{
									Level: "warn", Type: "SubStorePublishWarned", Subscription: name, Reason: eval.Reason,
									Message: eval.Message,
								})
							}
							_ = evLog.Append(mesh.Event{
								Level: "info", Type: "SubStorePushed", Subscription: name,
								Message: fmt.Sprintf("订阅 %s 已无损推送并确认生效至外部 Sub-Store（%d 条有效线路，rev=%s）", name, len(agg.Routes), shortHash(agg.SubRevision)),
							})
						}
					}
				}
			} else {
				meta.RemoteEnabled = false
				meta.TargetID = ""
				meta.LastError = ""
				if len(agg.MissingRoutes) > 0 {
					meta.State = mesh.SubStatePending
				} else {
					meta.State = mesh.SubStateLocalOnly
				}
			}
			if meta.State == mesh.SubStateVerified && meta.LastPushedTargetID != "" {
				meta.StaticTargetID = ""
				if meta.HasClusterStatic {
					meta.StaticTargetID = meta.LastPushedTargetID
				}
				for i := range meta.Retirements {
					r := &meta.Retirements[i]
					if r.TargetID == meta.LastPushedTargetID && r.ConfirmedAt.IsZero() && meta.LastPushAt.After(r.RequestedAt) {
						r.ConfirmedAt = meta.LastPushAt
					}
				}
			}
			metaMap[name] = meta
		}
		return nil
	})
	if metaUpdateErr != nil {
		pushErrors["_meta"] = mesh.SanitizeMessage(fmt.Sprintf("保存订阅推送元数据失败：%v", metaUpdateErr))
	}
	if permErr := fixMeshOwnership(meshDir); permErr != nil {
		if _, exists := pushErrors["_permissions"]; !exists {
			pushErrors["_permissions"] = mesh.SanitizeMessage(fmt.Sprintf("修复集群目录权限失败：%v", permErr))
		}
	}
	if len(held) == 0 {
		held = nil
	}
	if len(pushErrors) == 0 {
		return pushed, held, nil
	}
	return pushed, held, pushErrors
}
