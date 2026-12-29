package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"xrayctl/internal/mesh"
)

// withControlPlaneDaemonPaused stops xrayctl-mesh.service before mutating
// control-plane cluster_state.json from CLI and restarts it right afterward.
// Unlike earlier fire-and-forget cleanup, every ownership, restart, and
// loopback listener verification failure is explicitly propagated to the caller.
func (rt meshRuntime) withControlPlaneDaemonPaused(ctrlPort int, fn func() error) (retErr error) {
	_, _, fnErr, postErr := rt.runWithControlPlaneDaemonPaused(ctrlPort, fn)
	return errors.Join(fnErr, postErr)
}

func (rt meshRuntime) runWithControlPlaneDaemonPaused(ctrlPort int, fn func() error) (serviceHealthy bool, permsVerified bool, fnErr error, postErr error) {
	if rt.systemd.ctl == nil {
		fnErr = fn()
		if pErr := fixMeshOwnership(rt.meshDir()); pErr != nil {
			postErr = errors.Join(postErr, fmt.Errorf("校验集群目录权限失败：%w", pErr))
			return true, false, fnErr, postErr
		}
		return true, true, fnErr, nil
	}
	if err := rt.systemd.stopAgent(); err != nil {
		return false, false, fmt.Errorf("暂停 %s 失败，为避免并发写回状态已中止操作：%w", meshAgentUnit, err), nil
	}
	fnErr = fn()
	permsVerified = true
	if pErr := fixMeshOwnership(rt.meshDir()); pErr != nil {
		permsVerified = false
		postErr = errors.Join(postErr, fmt.Errorf("修复集群目录属主与权限失败：%w", pErr))
	}
	serviceHealthy = true
	if startErr := rt.systemd.startAgent(); startErr != nil {
		serviceHealthy = false
		postErr = errors.Join(postErr, fmt.Errorf("重新启动 %s 失败：%w", meshAgentUnit, startErr))
	} else if ctrlPort > 0 {
		if listenErr := verifyControlPlaneListening(ctrlPort, 5*time.Second); listenErr != nil {
			serviceHealthy = false
			postErr = errors.Join(postErr, fmt.Errorf("控制面监听复核失败：%w", listenErr))
		}
	}
	return serviceHealthy, permsVerified, fnErr, postErr
}

// --- Hidden daemon entrypoints: mesh _agent & mesh _issuer ---

func (rt meshRuntime) cmdRunIssuer(opts meshCLIOptions) error {
	idle, err := time.ParseDuration(opts.idleTimeout)
	if err != nil {
		idle = 30 * time.Second
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Support systemd socket activation (LISTEN_FDS=1 -> fd 3).
	var ln net.Listener
	if os.Getenv("LISTEN_FDS") == "1" {
		f := os.NewFile(3, "systemd-issuer-sock")
		if f != nil {
			if fln, err := net.FileListener(f); err == nil {
				ln = fln
			}
			_ = f.Close()
		}
	}
	issuer := &mesh.RootIssuer{MeshDir: rt.meshDir()}
	return mesh.ServeIssuerUnixSocket(ctx, opts.socket, ln, issuer, idle)
}

func (rt meshRuntime) cmdRunAgent(opts meshCLIOptions) error {
	meshDir := rt.meshDir()
	id, err := mesh.LoadAgentIdentity(meshDir)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if id.IsControlPlane {
		if len(id.ControlPlanes) == 0 || id.ControlPlanes[0].ControlPort <= 0 {
			return errors.New("控制机身份缺少 control_port")
		}
		issuerClient := mesh.NewUnixSocketIssuerClient(opts.socket)
		cpSrv, err := mesh.NewAgentControlPlane(meshDir, issuerClient, id.CACertPEM)
		if err != nil {
			return err
		}
		cpSrv.OnStateChanged = func(st mesh.ClusterState, compiled mesh.CompiledCluster) {
			if selfSpec, ok := compiled.NodeSpecs[id.NodeID]; ok {
				_ = mesh.SaveAgentSpec(meshDir, selfSpec)
			}
			_ = mesh.TouchSyncTrigger(meshDir, fmt.Sprintf("cp-gen=%d", st.SpecGen))
		}
		ln, err := mesh.ListenAndServeControlPlane(ctx, id.ControlPlanes[0].ControlPort, "", "", id.CACertPEM, cpSrv)
		if err != nil {
			return err
		}
		defer ln.Close()

		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				cpSrv.TickLeases(time.Now().UTC())
			}
		}
	}

	// Member node agent loop: maintain Control-over-REALITY tunnel and send periodic heartbeats.
	if len(id.ControlPlanes) == 0 {
		return errors.New("缺少控制机连接端点")
	}
	var dial mesh.DialFunc
	var cleanup func()
	var tunnelDone <-chan struct{}
	if rt.dialOverride != nil || id.ControlPlanes[0].ControlPort > 0 {
		dial, cleanup, err = rt.dialControlPlane(ctx, id.ControlPlanes[0])
		if err != nil {
			return err
		}
	} else {
		tunnel, tErr := startRealityTunnel(ctx, corePath, id.ControlPlanes[0])
		if tErr != nil {
			return tErr
		}
		dial = tunnel.DialContext
		cleanup = tunnel.Close
		tunnelDone = tunnel.done
	}
	defer cleanup()

	agent, err := mesh.NewNodeAgent(meshDir, dial)
	if err != nil {
		return err
	}
	defer agent.Close()

	agent.Software = softwareVersion("").Validated()
	interval := mesh.DefaultMaintenanceConfig().HeartbeatInterval.Duration
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	refreshInterval := func() {
		spec, err := mesh.LoadAgentSpec(meshDir)
		next := spec.Maintenance.HeartbeatInterval.Duration
		if err == nil && next >= 10*time.Second && next <= 5*time.Minute && next != interval {
			interval = next
			ticker.Reset(interval)
		}
	}
	refreshInterval()
	evLog := mesh.NewEventLog(filepath.Join(meshDir, "events.jsonl"))
	consecutiveFailures := 0
	lastErrKind := ""
	var expiry *time.Timer
	defer func() {
		if expiry != nil {
			expiry.Stop()
		}
	}()
	scheduleExpiry := func() {
		if expiry != nil {
			expiry.Stop()
		}
		lease, err := mesh.LoadStaticLease(meshDir)
		if err != nil {
			return
		}
		// Wake the privileged reconciler even if the next heartbeat stalls.
		// It independently checks the current, signed lease before acting.
		expiry = time.AfterFunc(time.Until(time.Unix(lease.Until, 0)), func() {
			if ctx.Err() == nil {
				if err := mesh.TouchSyncTrigger(meshDir, "static-lease-deadline"); err != nil {
					fmt.Fprintln(os.Stderr, "静态授权到期通知失败，等待定时协调")
				}
			}
		})
	}
	scheduleExpiry()
	runAgentStep := func() {
		_, agent.BinaryChanged = rt.systemd.agentBinary(os.Getpid())
		changed, renewed, stepErr := agent.Step(ctx)
		if stepErr == nil {
			scheduleExpiry()
		}
		if changed {
			refreshInterval()
		}
		if stepErr != nil {
			consecutiveFailures++
			errKind := "HeartbeatFailed"
			if strings.Contains(stepErr.Error(), "证书续签") {
				errKind = "CertRenewFailed"
			}
			safeMsg := mesh.SanitizeMessage(stepErr.Error())
			_, _ = fmt.Fprintf(os.Stderr, "[xrayctl-mesh] %s (failures=%d): %s\n", errKind, consecutiveFailures, safeMsg)
			if consecutiveFailures == 1 || consecutiveFailures%5 == 0 || errKind != lastErrKind {
				_ = evLog.Append(mesh.Event{
					Level: "error", Type: errKind, NodeID: id.NodeID, NodeName: id.NodeName,
					Reason:  fmt.Sprintf("consecutive_failures=%d", consecutiveFailures),
					Message: safeMsg,
				})
				lastErrKind = errKind
			}
			return
		}
		if consecutiveFailures > 0 {
			_ = evLog.Append(mesh.Event{
				Level: "info", Type: "HeartbeatRecovered", NodeID: id.NodeID, NodeName: id.NodeName,
				Message: fmt.Sprintf("节点 %s 心跳与控制面通信已恢复（此前连续失败 %d 次）", id.NodeName, consecutiveFailures),
			})
			consecutiveFailures = 0
			lastErrKind = ""
		}
		if renewed {
			_ = evLog.Append(mesh.Event{
				Level: "info", Type: "CertAutoRenewed", NodeID: id.NodeID, NodeName: id.NodeName,
				Message: fmt.Sprintf("节点 %s mTLS 客户端证书已自动续签并生效", id.NodeName),
			})
		}
	}

	// Run immediate initial heartbeat.
	runAgentStep()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tunnelDone:
			return errors.New("Control-over-REALITY 本地隧道异常退出，等待 systemd 重启")
		case <-ticker.C:
			runAgentStep()
		}
	}
}
