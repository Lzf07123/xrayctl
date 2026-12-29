package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

// Preserve the existing identity only while the role continues to authorize it.
// A newly granted exit always gets fresh credentials (SEC-02).
func (t *meshSyncTarget) meshConfig() (meshNodeConfig, error) {
	plan := t.plan
	var meshCfg meshNodeConfig
	if t.current.Mesh != nil {
		meshCfg = *t.current.Mesh
	}
	meshCfg.ClusterID = t.id.ClusterID
	meshCfg.NodeID = t.id.NodeID
	meshCfg.NodeName = t.id.NodeName
	meshCfg.Role = t.role
	meshCfg.NoProxy = plan.NoProxy
	meshCfg.DenyDirect = plan.DenyDirect
	meshCfg.StaticDirectGuard = t.spec.StaticDirectGuard
	if !plan.ExposeExit || plan.NoProxy {
		meshCfg.ExitUUID = ""
		meshCfg.ExitHy2Auth = ""
	} else if meshCfg.ExitUUID == "" {
		u, err := randomUUIDv4()
		if err != nil {
			return meshNodeConfig{}, err
		}
		meshCfg.ExitUUID = u
	}
	if !plan.ExposeHy2Exit || plan.NoProxy || plan.Hy2Action == mesh.Hy2Disable {
		meshCfg.ExitHy2Auth = ""
	} else if meshCfg.ExitHy2Auth == "" {
		sec, err := randomHy2Secret()
		if err != nil {
			return meshNodeConfig{}, err
		}
		meshCfg.ExitHy2Auth = sec
	}
	return meshCfg, nil
}

func desiredToAppUpstream(pu mesh.PlannedUpstream) upstream {
	return upstream{
		Name:     pu.FinalName,
		Host:     pu.Endpoint.Host,
		Port:     pu.Endpoint.Port,
		UUID:     pu.Endpoint.UUID,
		SNI:      pu.Endpoint.SNI,
		Public:   pu.Endpoint.PublicKey,
		ShortID:  pu.Endpoint.ShortID,
		Auth:     pu.Endpoint.Auth,
		Pin:      pu.Endpoint.Pin,
		Protocol: pu.Protocol,
		Source:   "mesh",
		PeerID:   pu.PeerID,
		PeerName: pu.PeerName,
		PeerGen:  pu.PeerGen,
	}
}

// Validate and pin each managed endpoint independently. A failed candidate
// is isolated by the caller without dropping other, healthy upstreams.
func (d deployment) preflightMeshUpstream(current node, pu mesh.PlannedUpstream) (upstream, string, error) {
	if err := mesh.ValidateExitEndpoint(pu.Endpoint, false); err != nil {
		return upstream{}, "invalid_endpoint", err
	}
	up := desiredToAppUpstream(pu)
	// SEC-10: Uniformly resolve & validate public IPv4 for ALL cluster-managed
	// upstreams (VLESS and Hy2 alike) and pin ResolvedIP for domain endpoints
	// so Xray-core cannot suffer runtime DNS rebinding to private/IMDS ranges.
	resCtx, resCancel := context.WithTimeout(context.Background(), 8*time.Second)
	pinnedIP, resErr := resolveValidatedMeshHost(resCtx, up.Host)
	resCancel()
	if resErr != nil {
		return upstream{}, "restricted_upstream_address", resErr
	}
	pinnedStr := pinnedIP.String()
	if pinnedStr != up.Host {
		up.ResolvedIP = pinnedStr
	}
	// AUD-07: Prevent self-looping via either peer Host or resolved IP.
	if isSelfAddr(up.Host) || (current.Host != "" && strings.EqualFold(up.Host, current.Host)) ||
		isSelfAddr(pinnedStr) || (current.Host != "" && pinnedStr == current.Host) {
		return upstream{}, "self_loop_upstream", errors.New("禁止上游回指本机")
	}
	if pu.Changed {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		reason, preErr := d.preflightCandidateUpstream(ctx, current.SNI, up)
		cancel()
		if preErr != nil {
			return upstream{}, reason, preErr
		}
	}
	return up, "", nil
}

func (d deployment) selectMeshUpstreams(t *meshSyncTarget, policy mesh.LocalPolicy, revokedSet map[string]bool, staticLinks map[string]string, leaseErr error, res *meshSyncResult) ([]upstream, []string, []string) {
	current, plan := t.current, t.plan
	var finalUpstreams []upstream
	for _, st := range plan.KeptStatic {
		for _, orig := range current.Upstreams {
			if orig.Name == st.Name && !orig.isManaged() {
				finalUpstreams = append(finalUpstreams, orig)
				break
			}
		}
	}
	var verifyOnly []string
	var upstreamIssues []string
	if len(plan.WarningReasons) > 0 {
		upstreamIssues = append(upstreamIssues, plan.Warnings...)
	}
	for _, pu := range plan.ManagedUpstreams {
		if revokedSet[pu.PeerID] {
			continue // Never allow a revoked peer into final upstreams.
		}
		up, reason, preErr := d.preflightMeshUpstream(current, pu)
		if preErr != nil {
			issue := fmt.Sprintf("%s (%s): %s", pu.FinalName, reason, preErr.Error())
			upstreamIssues = append(upstreamIssues, issue)
			res.IsolatedPeers = append(res.IsolatedPeers, pu.FinalName)
			_ = t.events.Append(mesh.Event{
				Timestamp: t.now, Level: "warn", Type: "UpstreamPreflightFailed",
				NodeID: t.id.NodeID, NodeName: t.id.NodeName, Reason: reason,
				Message: issue,
			})
			continue
		}
		if pu.Changed {
			verifyOnly = append(verifyOnly, pu.FinalName)
		}
		finalUpstreams = append(finalUpstreams, up)
	}

	for _, target := range t.spec.StaticUpstreams {
		var up upstream
		var e error
		switch {
		case leaseErr != nil:
			e = errors.New("使用授权无效")
		case !policy.AutoEnabled() && !slices.ContainsFunc(current.Upstreams, func(old upstream) bool {
			return old.isClusterStatic() && old.staticTarget() == target
		}):
			e = errors.New("本机已禁用自动分配")
		case target.Hy2 && plan.Hy2Action == mesh.Hy2Frozen && current.Hy2 == nil && !target.VLESS:
			e = errors.New("Hy2 入口被冻结")
		case policy.MaxUpstreams > 0 && len(finalUpstreams)-len(plan.KeptStatic) >= policy.MaxUpstreams:
			e = errors.New("超出本机托管上游限制")
		default:
			up, e = d.prepareStaticRoute(current, target, staticLinks[target.Name])
		}
		if e == nil {
			_, e = sortedUpstreams(append(slices.Clone(finalUpstreams), up))
		}
		if e != nil {
			res.IsolatedPeers = append(res.IsolatedPeers, target.Name)
			upstreamIssues = append(upstreamIssues, fmt.Sprintf("静态上游 %s 已隔离 (%s)", target.Name, e))
			continue
		}
		finalUpstreams = append(finalUpstreams, up)
		if !slices.Contains(current.Upstreams, up) {
			verifyOnly = append(verifyOnly, up.Name)
		}
	}
	return finalUpstreams, verifyOnly, upstreamIssues
}

func (t *meshSyncTarget) deploymentRequest(meshCfg meshNodeConfig, finalUpstreams []upstream, verifyOnly []string, res *meshSyncResult) (request, error) {
	current, plan := t.current, t.plan
	req := request{
		options:          options{path: t.statePath},
		meshSync:         true,
		meshConfig:       &meshCfg,
		meshUpstreams:    finalUpstreams,
		meshUpstreamsSet: true,
		verifyOnlyRoutes: verifyOnly,
		restoredLinks:    make(map[string]linkIdentity, len(plan.RestoredLinks)),
	}
	for k, v := range plan.RestoredLinks {
		req.restoredLinks[k] = linkIdentity{Suffix: v.Suffix, Auth: v.Auth}
	}
	if !plan.NoProxy {
		if plan.TargetAllowDirect {
			req.allowDirect = true
		} else {
			req.noDirect = true
		}
	}

	// Handle Hy2 derivation + UDP port conflict fallback.
	switch plan.Hy2Action {
	case mesh.Hy2Enable:
		if plan.Hy2PortMode == "auto" {
			p, err := pickFreeUDPPort(plan.Hy2FallbackRange, 0)
			if err != nil {
				return request{}, err
			}
			req.hy2Port = strconv.Itoa(p)
		} else {
			// portMode == same: check whether VLESS port UDP is free; if occupied, auto-fallback!
			if conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: current.Port}); err == nil {
				_ = conn.Close()
				req.hy2 = true
			} else {
				p, fbErr := pickFreeUDPPort(plan.Hy2FallbackRange, current.Port)
				if fbErr != nil {
					return request{}, fbErr
				}
				req.hy2Port = strconv.Itoa(p)
				res.Hy2FallbackPort = p
				res.Warnings = append(res.Warnings, fmt.Sprintf("同号 %d/UDP 已被占用，Hy2 自动回退至 %d/UDP", current.Port, p))
			}
		}
	case mesh.Hy2Disable:
		req.noHy2 = true
	case mesh.Hy2RenewCert:
		req.rotateHy2Cert = true
	}
	return req, nil
}
