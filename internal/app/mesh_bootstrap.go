package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"xrayctl/internal/core"
	"xrayctl/internal/mesh"
	"xrayctl/internal/probe"
)

// resolveControlPlaneHost resolves the direct public IPv4 address for the
// control plane endpoint (explicit override -> existing public IPv4 ->
// auto-detected public IPv4 -> fallback).
func (rt meshRuntime) resolveControlPlaneHost(explicit, fallback string) (string, error) {
	if explicit != "" {
		addr, err := address(explicit)
		if err != nil {
			return "", fmt.Errorf("--control-host 无效，%w", err)
		}
		return addr, nil
	}
	if probe.IsPublicIPv4(fallback) {
		return fallback, nil
	}
	if rt.detectPublicIP != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		ip, err := rt.detectPublicIP(ctx)
		cancel()
		if err == nil && probe.IsPublicIPv4(ip) {
			return ip, nil
		}
	}
	return fallback, nil
}

func (rt meshRuntime) cmdInit(opts meshCLIOptions) error {
	role := strings.ToLower(strings.TrimSpace(opts.role))
	if !mesh.ValidNodeRole(role) {
		return fmt.Errorf("无效角色 %q（支持 entry|exit|relay|none）", role)
	}
	s, err := load(rt.statePath)
	if err != nil {
		return err
	}
	if s.Revision == "" {
		return errors.New("请先使用 xrayctl up --auto-sni --tag <地区> 部署基础 VLESS 节点，再执行 mesh init")
	}
	current, err := readNode(filepath.Dir(rt.statePath), s.Revision)
	if err != nil {
		return err
	}
	meshDir := rt.meshDir()
	if _, err := os.Stat(filepath.Join(meshDir, "agent", "identity.json")); err == nil {
		return errors.New("本机已在集群中，如需重建请先执行 xrayctl mesh leave --apply")
	}

	reg, hintNum, auxTags := mesh.ExtractRegionAndTags(current.tagList())
	nextSeq := map[string]int{}
	usedNames := map[string]bool{}
	nodeName, _, err := mesh.AllocateNodeName(opts.name, reg, hintNum, usedNames, nextSeq)
	if err != nil {
		return err
	}
	controlHost, err := rt.resolveControlPlaneHost(opts.controlHost, current.Host)
	if err != nil {
		return err
	}
	if opts.dryRun {
		view := object{
			"dry_run":      true,
			"action":       "mesh_init",
			"node_name":    nodeName,
			"region":       reg,
			"tags":         auxTags,
			"role":         role,
			"host":         current.Host,
			"control_host": controlHost,
			"port":         current.Port,
			"no_proxy":     role == mesh.RoleNone,
			"single_ready": role != mesh.RoleNone,
		}
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(view))
			return err
		}
		_, err = fmt.Fprintf(rt.stdout, "预览 · 初始化控制机 · 编号 %s · 地区 %s · 角色 %s\n控制机公网入口 %s:%d/TCP · Control-over-REALITY 零新增公网端口\n", nodeName, reg, role, controlHost, current.Port)
		return err
	}

	if err := ensureMeshUserAndDirs(meshDir); err != nil {
		return err
	}
	ca, err := mesh.GenerateClusterCA()
	if err != nil {
		return err
	}
	pub, _, keyPEM, nodeID, err := mesh.GenerateNodeKeyPair()
	if err != nil {
		return err
	}
	clientCert, certExp, err := mesh.IssueNodeCertificate(ca, pub, nodeID, nodeName, role, mesh.CertValidity)
	if err != nil {
		return err
	}
	ctrlPort, err := pickLoopbackPort()
	if err != nil {
		return err
	}
	ctrlUUID, err := randomUUIDv4()
	if err != nil {
		return err
	}
	var exitUUID, exitHy2Auth string
	if mesh.CanProvideExit(role) {
		exitUUID, err = randomUUIDv4()
		if err != nil {
			return err
		}
		if current.Hy2 != nil {
			exitHy2Auth, err = randomHy2Secret()
			if err != nil {
				return err
			}
		}
	}

	meshCfg := &meshNodeConfig{
		ClusterID:   ca.ClusterID,
		NodeID:      nodeID,
		NodeName:    nodeName,
		Role:        role,
		ControlPort: ctrlPort,
		ControlUUID: ctrlUUID,
		ExitUUID:    exitUUID,
		ExitHy2Auth: exitHy2Auth,
		NoProxy:     role == mesh.RoleNone,
	}
	updated, err := rt.dep.up(request{
		options:    options{path: rt.statePath},
		meshConfig: meshCfg,
		meshSync:   true,
	})
	if err != nil {
		return fmt.Errorf("更新控制机 Xray 配置失败，%w", err)
	}
	pubKey, err := updated.publicKey()
	if err != nil {
		return err
	}
	cpEndpoint := mesh.ControlPlaneEndpoint{
		Host:        controlHost,
		Port:        updated.Port,
		SNI:         updated.SNI,
		PublicKey:   pubKey,
		ShortID:     updated.ShortID,
		ControlUUID: ctrlUUID,
		CACertHash:  ca.CACertHash,
		ControlPort: ctrlPort,
	}

	now := time.Now().UTC()
	if err := mesh.WriteFileAtomic(filepath.Join(meshDir, "ca.key.json"), mesh.MarshalPrettyJSON(ca), 0600); err != nil {
		return err
	}
	keys, err := mesh.InitControlKeys(meshDir, ca)
	if err != nil {
		return err
	}
	if err := mesh.SaveTokenStore(filepath.Join(meshDir, "tokens.json"), mesh.TokenStore{}); err != nil {
		return err
	}
	if err := mesh.InitRevokedStore(filepath.Join(meshDir, "revoked.json")); err != nil {
		return err
	}
	agentID := mesh.AgentIdentity{
		ClusterID:      ca.ClusterID,
		NodeID:         nodeID,
		NodeName:       nodeName,
		Role:           role,
		IsControlPlane: true,
		ControlPlanes:  []mesh.ControlPlaneEndpoint{cpEndpoint},
		PrivateKeyPEM:  keyPEM,
		ClientCertPEM:  clientCert,
		CACertPEM:      ca.CertPEM,
		JoinedAt:       now,
	}
	if err := mesh.SaveAgentIdentity(meshDir, agentID); err != nil {
		return err
	}

	directPolicy := ""
	if role != mesh.RoleNone {
		directPolicy = "allow"
	}
	defaultSpec := mesh.NodeSpec{
		ClusterID:     ca.ClusterID,
		NodeID:        nodeID,
		NodeName:      nodeName,
		Role:          role,
		Region:        reg,
		Tags:          slices.Clone(auxTags),
		DesiredGen:    0,
		ControlPlanes: []mesh.ControlPlaneEndpoint{cpEndpoint},
		Maintenance:   mesh.DefaultMaintenanceConfig(),
		AllowDirect:   role != mesh.RoleNone,
		DirectPolicy:  directPolicy,
		NoProxy:       role == mesh.RoleNone,
		ExposeExit:    mesh.CanProvideExit(role),
	}
	defaultSpec.DesiredHash = defaultSpec.ComputeHash()
	if err := mesh.SignNodeSpec(&defaultSpec, keys.SpecCert, keys.SpecKey); err != nil {
		return fmt.Errorf("签名初始控制机 NodeSpec 失败，%w", err)
	}
	if err := mesh.SaveRootTrust(meshDir, mesh.RootTrust{
		ControlKeysReady: true,
		AcceptedHash:     defaultSpec.DesiredHash,
		ClusterID:        ca.ClusterID,
		NodeID:           nodeID,
		NodeName:         nodeName,
		IsControlPlane:   true,
		CACertPEM:        ca.CertPEM,
		SavedAt:          now,
	}); err != nil {
		return err
	}
	if err := mesh.SaveAgentSpec(meshDir, defaultSpec); err != nil {
		return err
	}

	selfStatus := buildNodeStatus(updated, s.version(), agentID, defaultSpec, 0, defaultSpec.DesiredHash, mesh.PhaseConverged, "converged", "", nil, 0, false, true, "", now)
	if err := mesh.SaveAgentStatus(meshDir, selfStatus); err != nil {
		return err
	}

	usedNames[nodeName] = true
	cpSrv, err := mesh.NewControlPlaneServer(meshDir, &mesh.RootIssuer{MeshDir: meshDir})
	if err != nil {
		return err
	}
	if err := cpSrv.InitState(mesh.ClusterState{
		ClusterID:     ca.ClusterID,
		ControlPlanes: []mesh.ControlPlaneEndpoint{cpEndpoint},
		NextSeq:       nextSeq,
		UsedNames:     usedNames,
		Nodes: map[string]mesh.ClusterNodeRecord{
			nodeID: {
				NodeID:         nodeID,
				NodeName:       nodeName,
				Region:         reg,
				Tags:           auxTags,
				Role:           role,
				IsControlPlane: true,
				LeaseState:     mesh.LeaseReady,
				JoinedAt:       now,
				LastHeartbeat:  now,
				StateGen:       1,
				Status:         selfStatus,
				DesiredSpec:    defaultSpec,
			},
		},
	}); err != nil {
		return err
	}

	evLog := mesh.NewEventLog(filepath.Join(meshDir, "events.jsonl"))
	_ = evLog.Append(mesh.Event{
		Timestamp: now, Level: "info", Type: "ClusterInitialized",
		NodeID: nodeID, NodeName: nodeName,
		Message: fmt.Sprintf("控制机 %s (cluster=%s, role=%s) 初始化完成", nodeName, ca.ClusterID, role),
	})

	// Ensure _xrayctl-mesh can read/write its agent files BEFORE starting xrayctl-mesh.service.
	if err := fixMeshOwnership(meshDir); err != nil {
		return err
	}
	if err := rt.systemd.installUnits(true); err != nil {
		return err
	}
	if rt.systemd.ctl != nil {
		if err := verifyControlPlaneListening(ctrlPort, 5*time.Second); err != nil {
			return err
		}
	}

	outObj := object{
		"cluster_id":      ca.ClusterID,
		"node_id":         nodeID,
		"node_name":       nodeName,
		"host":            updated.Host,
		"region":          reg,
		"role":            role,
		"control_host":    controlHost,
		"control_port":    ctrlPort,
		"ca_cert_hash":    ca.CACertHash,
		"cert_expires_at": certExp.Format(time.RFC3339),
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(outObj))
		return err
	}
	_, err = fmt.Fprintf(rt.stdout, "集群控制面已初始化 · ClusterID %s · 节点 %s (角色 %s)\n控制机公网入口 %s:%d/TCP → 本地回环 127.0.0.1:%d (Control-over-REALITY · 零新增公网端口)\n下一步: 使用 xrayctl mesh apply --file cluster.yaml 编排订阅，或 xrayctl mesh token create --print-join-command 纳管其余节点。\n",
		ca.ClusterID, nodeName, role, controlHost, updated.Port, ctrlPort)
	return err
}

func (rt meshRuntime) cmdJoin(opts meshCLIOptions) error {
	if opts.tokenStdin == (opts.file != "") {
		return errors.New("请通过 --token-stdin 或 --file 二选一提供加入口令")
	}
	var rawToken string
	if opts.tokenStdin {
		data, err := io.ReadAll(io.LimitReader(rt.stdin, 16<<10))
		if err != nil {
			return err
		}
		rawToken = string(data)
	} else {
		var err error
		rawToken, err = readUpstream(opts.file)
		if err != nil {
			return fmt.Errorf("加入口令文件须为仅所有者可读写的普通文件 (0600)，%w", err)
		}
	}
	payload, err := mesh.DecodeJoinToken(rawToken)
	if err != nil {
		return err
	}

	s, err := load(rt.statePath)
	if err != nil {
		return err
	}
	if s.Revision == "" {
		return errors.New("请先使用 xrayctl up --auto-sni --tag <地区> 初始化本机基础 VLESS 节点，再执行 mesh join")
	}
	current, err := readNode(filepath.Dir(rt.statePath), s.Revision)
	if err != nil {
		return err
	}
	meshDir := rt.meshDir()
	if _, err := os.Stat(filepath.Join(meshDir, "agent", "identity.json")); err == nil {
		return errors.New("本机已在集群中，请先执行 xrayctl mesh leave --apply")
	}

	reg, hintNum, auxTags := mesh.ExtractRegionAndTags(current.tagList())
	reqRole := strings.ToLower(strings.TrimSpace(opts.role))
	if reqRole == "" {
		reqRole = payload.Role
	}
	if reqRole == "" {
		reqRole = mesh.RoleAuto
	}
	if opts.dryRun {
		view := object{
			"dry_run":         true,
			"control_plane":   payload.Endpoint,
			"ca_cert_hash":    payload.FullCACertHash(),
			"requested_role":  reqRole,
			"requested_name":  opts.name,
			"detected_region": reg,
			"detected_tags":   auxTags,
		}
		if opts.jsonOutput {
			_, err = rt.stdout.Write(asJSON(view))
			return err
		}
		_, err = fmt.Fprintf(rt.stdout, "预览 · 加入集群 · 控制机 %s · 请求角色 %s · 识别地区 %s\n", payload.Endpoint, reqRole, reg)
		return err
	}

	// The first reconciliation cannot migrate a core. Stop before creating
	// local keys or consuming a token, even if both binaries are installed.
	if s.version() != core.Version {
		return fmt.Errorf("本机已部署核心 %s，当前 CLI 内置核心 %s。请先在本机运行 xrayctl plan，确认后执行 xrayctl up --upgrade-core，再重试 mesh join", s.version(), core.Version)
	}
	if rt.dialOverride == nil {
		// The tunnel still verifies the path, permissions and digest at launch.
		if _, err := os.Lstat(corePath); errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("入群所需的核心文件缺失，请先在本机执行 xrayctl up 补装，再重试 mesh join（%w）", err)
		} else if err != nil {
			return fmt.Errorf("无法检查入群所需的核心文件，%w", err)
		}
	}

	cpHost, cpPortStr, err := net.SplitHostPort(payload.Endpoint)
	if err != nil {
		return err
	}
	cpPort, err := strconv.Atoi(cpPortStr)
	if err != nil || cpPort < 1 || cpPort > 65535 {
		return errors.New("加入口令中的控制机端口无效")
	}
	cpEP := mesh.ControlPlaneEndpoint{
		Host:        cpHost,
		Port:        cpPort,
		SNI:         payload.SNI,
		PublicKey:   payload.PublicKey,
		ShortID:     payload.ShortID,
		ControlUUID: payload.ControlUUID,
		CACertHash:  payload.FullCACertHash(),
	}

	_, priv, keyPEM, nodeID, err := mesh.GenerateNodeKeyPair()
	if err != nil {
		return err
	}
	if err := ensureMeshUserAndDirs(meshDir); err != nil {
		return err
	}
	key, err := mesh.StaticPublicKey(meshDir)
	if err != nil {
		return err
	}
	csrPEM, err := mesh.CreateNodeCSRWithMeta(priv, nodeID, opts.name, reqRole, key, reg)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dial, cleanupDial, err := rt.dialControlPlane(ctx, cpEP)
	if err != nil {
		return err
	}
	defer cleanupDial()

	bootClient, err := mesh.NewBootstrapClient(payload.FullCACertHash(), dial)
	if err != nil {
		return err
	}
	defer bootClient.Close()

	pubKey, _ := current.publicKey()
	resp, err := bootClient.Bootstrap(ctx, mesh.BootstrapRequest{
		Token:         payload.Token,
		CSRPEM:        csrPEM,
		RequestedRole: reqRole,
		RequestedName: opts.name,
		Region:        reg,
		HintNum:       hintNum,
		Tags:          auxTags,
		Host:          current.Host,
		Port:          current.Port,
		SNI:           current.SNI,
		PublicKey:     pubKey,
		ShortID:       current.ShortID,
	})
	if err != nil {
		hint := ""
		if strings.Contains(err.Error(), "EOF") || strings.Contains(err.Error(), "connection refused") {
			hint = "（请确认控制机 xrayctl-mesh.service 与 xrayctl.service 均运行正常、公网端口已放行，且控制机地址为直连公网 IPv4）"
		}
		return fmt.Errorf("TLS Bootstrapping 加入集群失败，%w%s", err, hint)
	}

	now := time.Now().UTC()
	// SEC-03: Cryptographically verify control-plane signature & identity binding
	// of the initial NodeSpec before persisting local trust/state.
	if resp.NodeID != nodeID || resp.Spec.ClusterID != resp.ClusterID || resp.Spec.NodeID != resp.NodeID ||
		resp.Spec.NodeName != resp.NodeName || resp.Spec.Role != resp.Role {
		return errors.New("控制机返回的初始 NodeSpec 身份与入群响应不匹配，已拒绝写入")
	}
	if err := mesh.VerifyNodeSpecSignature(resp.Spec, resp.CACertPEM, now); err != nil {
		return fmt.Errorf("控制机返回的初始 NodeSpec 未通过签名验证，已拒绝入群：%w", err)
	}
	agentID := mesh.AgentIdentity{
		ClusterID:     resp.ClusterID,
		NodeID:        resp.NodeID,
		NodeName:      resp.NodeName,
		Role:          resp.Role,
		ControlPlanes: []mesh.ControlPlaneEndpoint{cpEP},
		PrivateKeyPEM: keyPEM,
		ClientCertPEM: resp.ClientCertPEM,
		CACertPEM:     resp.CACertPEM,
		JoinedAt:      now,
	}
	if err := mesh.SaveAgentIdentity(meshDir, agentID); err != nil {
		return err
	}
	if err := mesh.SaveRootTrust(meshDir, mesh.RootTrust{
		ClusterID:      resp.ClusterID,
		AcceptedGen:    resp.Spec.DesiredGen,
		AcceptedHash:   resp.Spec.DesiredHash,
		NodeID:         resp.NodeID,
		NodeName:       resp.NodeName,
		IsControlPlane: false,
		CACertPEM:      resp.CACertPEM,
		SavedAt:        now,
	}); err != nil {
		return err
	}
	if err := mesh.SaveAgentSpec(meshDir, resp.Spec); err != nil {
		return err
	}
	if err := fixMeshOwnership(meshDir); err != nil {
		return fmt.Errorf("设置集群目录权限失败，%w", err)
	}

	// Reconcile local node immediately (assigns NodeName, ExitUUID, unified naming, and initial spec).
	syncRes, syncErr := rt.dep.reconcileMeshNode(rt.statePath, true, true, rt.subClient)
	if syncErr != nil {
		return fmt.Errorf("入群后首次本地协调失败，%w", syncErr)
	}

	// Send immediate verified heartbeat back to control plane so control plane receives ExitEndpoints & PublishedRoutes!
	initialHeartbeatOK := false
	var initialHeartbeatErr string
	mClient, err := mesh.NewMTLSClient(resp.ClientCertPEM, keyPEM, resp.CACertPEM, dial)
	if err != nil {
		initialHeartbeatErr = mesh.SanitizeMessage(err.Error())
	} else {
		defer mClient.Close()
		st, loadErr := mesh.LoadAgentStatus(meshDir)
		if loadErr != nil {
			initialHeartbeatErr = mesh.SanitizeMessage(loadErr.Error())
		} else if hbResp, hbErr := mClient.Heartbeat(ctx, mesh.HeartbeatRequest{Status: st}); hbErr != nil {
			initialHeartbeatErr = mesh.SanitizeMessage(hbErr.Error())
		} else if hbResp.Spec.ClusterID != resp.ClusterID || hbResp.Spec.NodeID != nodeID || hbResp.Spec.NodeName != resp.NodeName {
			initialHeartbeatErr = "首次心跳返回的节点目标身份不匹配"
		} else if err := mesh.VerifyNodeSpecSignature(hbResp.Spec, resp.CACertPEM, time.Now().UTC()); err != nil {
			initialHeartbeatErr = mesh.SanitizeMessage(err.Error())
		} else if err := hbResp.Spec.CheckGeneration(resp.Spec.DesiredGen, resp.Spec.DesiredHash); err != nil {
			initialHeartbeatErr = mesh.SanitizeMessage(err.Error())
		} else if err := mesh.SaveAgentSpec(meshDir, hbResp.Spec); err != nil {
			initialHeartbeatErr = mesh.SanitizeMessage(err.Error())
		} else {
			initialHeartbeatOK = true
		}
	}

	if err := fixMeshOwnership(meshDir); err != nil {
		return fmt.Errorf("校验集群目录权限失败，%w", err)
	}
	if err := rt.systemd.installUnits(false); err != nil {
		return err
	}

	outObj := object{
		"cluster_id":           resp.ClusterID,
		"node_id":              resp.NodeID,
		"node_name":            resp.NodeName,
		"host":                 current.Host,
		"name_adjusted":        resp.NameAdjusted,
		"role":                 resp.Role,
		"region":               reg,
		"cert_expires_at":      resp.CertExpiresAt.Format(time.RFC3339),
		"sync_phase":           syncRes.Phase,
		"egress_mode":          syncRes.EgressMode,
		"applied_gen":          syncRes.AppliedGen,
		"initial_heartbeat_ok": initialHeartbeatOK,
	}
	if initialHeartbeatErr != "" {
		outObj["initial_heartbeat_warning"] = initialHeartbeatErr
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(outObj))
		return err
	}
	_, err = fmt.Fprintf(rt.stdout, "已加入集群 %s · 节点编号 %s (公网 IP %s · 角色 %s · 地区 %s)\n已安装并启动 %s 与自动协调单元 · 当前收敛状态 %s\n",
		resp.ClusterID, resp.NodeName, current.Host, resp.Role, reg, meshAgentUnit, syncRes.Phase)
	return err
}

func (rt meshRuntime) dialControlPlane(ctx context.Context, ep mesh.ControlPlaneEndpoint) (mesh.DialFunc, func(), error) {
	if rt.dialOverride != nil {
		return rt.dialOverride(ep)
	}
	if ep.ControlPort > 0 {
		addr := fmt.Sprintf("127.0.0.1:%d", ep.ControlPort)
		return func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp4", addr)
		}, func() {}, nil
	}
	tunnel, err := startRealityTunnel(ctx, corePath, ep)
	if err != nil {
		return nil, nil, err
	}
	return tunnel.DialContext, tunnel.Close, nil
}
