package app

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"xrayctl/internal/mesh"
)

// buildLocalNodeSnapshot converts an active internal/app node into a mesh.LocalNodeSnapshot.
func buildLocalNodeSnapshot(n node, id mesh.AgentIdentity, lastRestart time.Time) mesh.LocalNodeSnapshot {
	reg, _, _ := mesh.ExtractRegionAndTags(n.tagList())
	snap := mesh.LocalNodeSnapshot{
		NodeID:         id.NodeID,
		NodeName:       id.NodeName,
		Region:         reg,
		Role:           id.Role,
		Port:           n.Port,
		AllowDirect:    n.AllowDirect,
		DenyDirect:     n.Mesh != nil && n.Mesh.DenyDirect,
		NoProxy:        n.Mesh != nil && n.Mesh.NoProxy,
		HasExitUUID:    n.Mesh != nil && n.Mesh.ExitUUID != "",
		HasExitHy2Auth: n.Mesh != nil && n.Mesh.ExitHy2Auth != "",
		Links:          make(map[string]mesh.TombstoneLink, len(n.Links)),
		LastRestartAt:  lastRestart,
	}
	if n.Hy2 != nil {
		snap.Hy2Enabled = true
		snap.Hy2Port = n.Hy2.Port
		snap.Hy2SelfSigned = n.Hy2.Pin != ""
		if exp, err := n.Hy2.checkCertificate(); err == nil {
			snap.Hy2ExpiresAt = exp
		}
	}
	for k, v := range n.Links {
		snap.Links[k] = mesh.TombstoneLink{Suffix: v.Suffix, Auth: v.Auth}
	}
	for _, up := range n.Upstreams {
		snap.Upstreams = append(snap.Upstreams, mesh.LocalUpstreamSnapshot{
			Static:   up.staticTarget(),
			Name:     up.Name,
			Host:     up.Host,
			Port:     up.Port,
			Protocol: up.protocol(),
			UUID:     up.UUID,
			SNI:      up.SNI,
			Public:   up.Public,
			ShortID:  up.ShortID,
			Auth:     up.Auth,
			Pin:      up.Pin,
			Source:   up.Source,
			PeerID:   up.PeerID,
			PeerName: up.PeerName,
			PeerGen:  up.PeerGen,
		})
	}
	return snap
}

// buildExitEndpoints exports ONLY cluster-dedicated mesh-exit credentials.
func buildExitEndpoints(n node) []mesh.ExitEndpoint {
	if n.Mesh == nil || n.Mesh.NoProxy || n.Mesh.ExitUUID == "" {
		return nil
	}
	if n.Mesh.Role != "" && !mesh.CanProvideExit(n.Mesh.Role) {
		return nil
	}
	pub, err := n.publicKey()
	if err != nil {
		return nil
	}
	eps := []mesh.ExitEndpoint{{
		Protocol:  mesh.ProtoVLESS,
		Host:      n.Host,
		Port:      n.Port,
		SNI:       n.SNI,
		UUID:      n.Mesh.ExitUUID,
		PublicKey: pub,
		ShortID:   n.ShortID,
	}}
	if n.Hy2 != nil && n.Mesh.ExitHy2Auth != "" {
		eps = append(eps, mesh.ExitEndpoint{
			Protocol: mesh.ProtoHy2,
			Host:     n.Host,
			Port:     n.Hy2.Port,
			SNI:      n.Hy2.SNI,
			Auth:     n.Mesh.ExitHy2Auth,
			Pin:      n.Hy2.Pin,
		})
	}
	return eps
}

// buildPublishedRoutes extracts ONLY client-facing connection parameters from
// a verified active revision. Never includes private keys or third-party proxy passwords.
func buildPublishedRoutes(n node, id mesh.AgentIdentity) []mesh.PublishedRoute {
	if n.Mesh != nil && n.Mesh.NoProxy {
		return nil
	}
	// Match list/export without rewriting the active revision or its handshake options.
	n.UnifiedNames = true
	pub, err := n.publicKey()
	if err != nil {
		return nil
	}
	upByName := make(map[string]upstream, len(n.Upstreams))
	for _, up := range n.Upstreams {
		upByName[up.Name] = up
	}
	var routes []mesh.PublishedRoute
	for _, p := range n.paths() {
		client := n.clientEntry(p)
		pr := mesh.PublishedRoute{
			EntryNodeID:   id.NodeID,
			EntryNodeName: id.NodeName,
			EntryRole:     id.Role,
			EntryProtocol: p.protocol,
			ExitProtocol:  p.exit,
			UpstreamName:  p.name,
			DisplayName:   client.displayName(),
			Emergency:     p.emergency(),
			Host:          n.Host,
		}
		if p.name == directRoute {
			pr.ExitKind = "direct"
			pr.ExitKey = directRoute
		} else if up, ok := upByName[p.name]; ok {
			if up.isClusterStatic() {
				pr.ExitKind, pr.ExitKey, pr.ExitNodeName = mesh.ClusterStatic, up.Name, up.Name
				pr.StaticGrant, pr.StaticRef, pr.ExitProtocol = up.StaticGrant, up.StaticRef, up.staticProtocol()
			} else if up.isManaged() {
				pr.ExitKind = "mesh"
				pr.ExitKey = up.PeerID
				pr.ExitNodeName = up.PeerName
			} else {
				pr.ExitKind = "static"
				pr.ExitKey = up.Name
				pr.ExitNodeName = up.Name
			}
		}
		if p.protocol == hy2 && n.Hy2 != nil {
			pr.Port = n.Hy2.Port
			pr.SNI = n.Hy2.SNI
			pr.Auth = client.remote.Auth
			pr.Pin = n.Hy2.Pin
		} else {
			pr.Port = n.Port
			pr.SNI = n.SNI
			pr.UUID = client.UUID
			pr.PublicKey = pub
			pr.ShortID = n.ShortID
			pr.MLKEMHint = n.MLKEMHint
		}
		routes = append(routes, pr)
	}
	return routes
}

func buildStaticUpstreamNames(n node) []string {
	var names []string
	for _, up := range n.Upstreams {
		if !up.isManaged() {
			names = append(names, up.Name)
		}
	}
	slices.Sort(names)
	return names
}

// Report a sampled OS uptime. Join time is not an indication of host uptime.
func hostUptimeSeconds() int64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	seconds, _, _ := strings.Cut(string(raw), ".")
	n, err := strconv.ParseInt(seconds, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// buildNodeStatus constructs the sanitized NodeStatus uploaded to the control plane.
func buildNodeStatus(
	n node,
	coreVersion string,
	id mesh.AgentIdentity,
	spec mesh.NodeSpec,
	appliedGen uint64,
	appliedHash string,
	phase mesh.SyncPhase,
	specReason, specMsg string,
	upstreamIssues []string,
	hy2FallbackPort int,
	hy2Frozen bool,
	localHealthOK bool,
	localHealthMsg string,
	now time.Time,
) mesh.NodeStatus {
	reg, _, auxTags := mesh.ExtractRegionAndTags(n.tagList())
	pub, _ := n.publicKey()
	_, certExp, _ := mesh.NeedsCertRenewal(id.ClientCertPEM, now)
	pubRoutes := buildPublishedRoutes(n, id)
	exits := buildExitEndpoints(n)
	if !localHealthOK {
		pubRoutes, exits = nil, nil
	}

	var hy2Exp time.Time
	var hy2Port int
	var hy2SNI, hy2Pin string
	var hy2Enabled, hy2SelfSigned bool
	if n.Hy2 != nil {
		hy2Enabled = true
		hy2Port = n.Hy2.Port
		hy2SNI = n.Hy2.SNI
		hy2Pin = n.Hy2.Pin
		hy2SelfSigned = n.Hy2.Pin != ""
		hy2Exp, _ = n.Hy2.checkCertificate()
	}

	readyManaged := 0
	for _, up := range n.Upstreams {
		if up.isManaged() {
			readyManaged++
		}
	}

	conds := mesh.BuildConditions(mesh.ConditionInput{
		Now:              now,
		LeaseState:       mesh.LeaseReady,
		CertExpiresAt:    certExp,
		DesiredGen:       spec.DesiredGen,
		DesiredHash:      spec.DesiredHash,
		SeenGen:          spec.DesiredGen,
		AppliedGen:       appliedGen,
		AppliedHash:      appliedHash,
		SpecReason:       specReason,
		SpecMessage:      specMsg,
		VLESSPort:        n.Port,
		VLESSListening:   localHealthOK,
		Hy2Desired:       spec.Hy2.Enabled,
		Hy2Enabled:       hy2Enabled,
		Hy2Port:          hy2Port,
		Hy2Listening:     hy2Enabled && localHealthOK,
		Hy2ExpiresAt:     hy2Exp,
		Hy2FallbackPort:  hy2FallbackPort,
		Hy2Frozen:        hy2Frozen,
		UpstreamsDesired: len(spec.Upstreams) + len(spec.StaticUpstreams),
		UpstreamsReady:   readyManaged,
		UpstreamIssues:   upstreamIssues,
		LocalHealthOK:    localHealthOK,
		LocalHealthMsg:   localHealthMsg,
		PublishedCount:   len(pubRoutes),
		NoProxy:          n.Mesh != nil && n.Mesh.NoProxy,
	})

	return mesh.NodeStatus{
		Software:        softwareVersion(coreVersion),
		UptimeSeconds:   hostUptimeSeconds(),
		NodeID:          id.NodeID,
		NodeName:        id.NodeName,
		Region:          reg,
		Tags:            auxTags,
		Role:            id.Role,
		Host:            n.Host,
		Port:            n.Port,
		SNI:             n.SNI,
		PublicKey:       pub,
		ShortID:         n.ShortID,
		Hy2Enabled:      hy2Enabled,
		Hy2Port:         hy2Port,
		Hy2SNI:          hy2SNI,
		Hy2Pin:          hy2Pin,
		Hy2SelfSigned:   hy2SelfSigned,
		Hy2ExpiresAt:    hy2Exp,
		ExitEndpoints:   exits,
		StaticUpstreams: buildStaticUpstreamNames(n),
		SeenGen:         spec.DesiredGen,
		SeenHash:        spec.DesiredHash,
		AppliedGen:      appliedGen,
		AppliedHash:     appliedHash,
		ActiveRevision:  n.id(),
		SyncPhase:       phase,
		SyncError:       mesh.SanitizeMessage(specMsg),
		EgressMode:      n.egressMode(),
		CertExpiresAt:   certExp,
		Conditions:      conds,
		PublishedRoutes: pubRoutes,
		UpdatedAt:       now.UTC(),
	}
}

func updateControlFailure(dir string, id mesh.AgentIdentity, st mesh.NodeStatus) error {
	if !id.IsControlPlane {
		return nil
	}
	cp, err := mesh.NewControlPlaneServer(dir, nil)
	if err == nil {
		_, _, err = cp.UpdateControlPlaneSelfStatus(id.NodeID, st)
	}
	if err != nil {
		return fmt.Errorf("更新控制机异常状态失败，%w", err)
	}
	return nil
}

func (d deployment) refreshReconciledRoutes(statePath string, current node, noProxy bool, now time.Time) {
	syncLocalRouteObservations(statePath, current, now)
	if noProxy && d.service.ctl != nil && filepath.Dir(d.service.unit) == "/etc/systemd/system" {
		_ = (meshSystemd{unitDir: filepath.Dir(d.service.unit), ctl: d.service.ctl, label: d.service.label}).disableRouteProbe()
	}
}

func saveReconciledStatus(dir string, id mesh.AgentIdentity, spec mesh.NodeSpec, st *mesh.NodeStatus) error {
	if !id.IsControlPlane && len(spec.StaticUpstreams) > 0 {
		if err := rememberStaticDeadline(dir, spec); err != nil {
			return err
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, mesh.StaticKeyFile)); err == nil {
		if err := st.SignStaticSync(id, spec); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return mesh.SaveAgentStatus(dir, *st)
}
