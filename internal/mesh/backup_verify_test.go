package mesh

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type testBackupSecrets struct {
	caKeyPEM       string
	tlsKeyPEM      string
	specKeyPEM     string
	agentKeyPEM    string
	controlUUID    string
	controlPubKey  string
	controlShortID string
	exitUUID       string
	staticURI      string
	subStoreURL    string
	subStoreHeader string
	tokenSecret    string
}

type testBackupFixture struct {
	rootDir   string
	backupDir string
	name      string
	createdAt time.Time
	ca        ClusterCA
	trust     RootTrust
	keys      ControlKeys
	agentID   AgentIdentity
	state     ClusterState
	cpSpec    NodeSpec
	entryID   string
	exitID    string
	revokedID string
	secrets   testBackupSecrets
}

func makeTestBackupFixture(t *testing.T, kind string, withStaticVault, withHistory bool, now time.Time) testBackupFixture {
	t.Helper()
	now = now.UTC().Truncate(time.Second)
	rootDir := t.TempDir()
	prefix := BackupCPPrefix
	if kind == BackupKindLeave {
		prefix = BackupLeavePrefix
	}
	name := prefix + now.Format(backupStampLayout)
	backupDir := filepath.Join(rootDir, name)
	if err := os.Mkdir(backupDir, 0700); err != nil {
		t.Fatalf("mkdir backupDir: %v", err)
	}
	if err := os.Chmod(backupDir, 0700); err != nil {
		t.Fatalf("chmod backupDir: %v", err)
	}

	ca, err := GenerateClusterCA()
	if err != nil {
		t.Fatalf("GenerateClusterCA: %v", err)
	}
	keysDir := t.TempDir()
	keys, err := InitControlKeys(keysDir, ca)
	if err != nil {
		t.Fatalf("InitControlKeys: %v", err)
	}

	cpPub, _, cpKeyPEM, cpNodeID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatalf("GenerateNodeKeyPair(cp): %v", err)
	}
	cpCertPEM, _, err := IssueNodeCertificate(ca, cpPub, cpNodeID, "CN01", RoleNone, CertValidity)
	if err != nil {
		t.Fatalf("IssueNodeCertificate(cp): %v", err)
	}

	entryPub, _, _, entryNodeID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatalf("GenerateNodeKeyPair(entry): %v", err)
	}
	if _, _, err := IssueNodeCertificate(ca, entryPub, entryNodeID, "HK01", RoleEntry, CertValidity); err != nil {
		t.Fatalf("IssueNodeCertificate(entry): %v", err)
	}

	exitPub, _, exitKeyPEM, exitNodeID, err := GenerateNodeKeyPair()
	if err != nil {
		t.Fatalf("GenerateNodeKeyPair(exit): %v", err)
	}
	exitCertPEM, _, err := IssueNodeCertificate(ca, exitPub, exitNodeID, "JP01", RoleExit, CertValidity)
	if err != nil {
		t.Fatalf("IssueNodeCertificate(exit): %v", err)
	}

	secrets := testBackupSecrets{
		caKeyPEM:       ca.KeyPEM,
		tlsKeyPEM:      keys.TLSKey,
		specKeyPEM:     keys.SpecKey,
		agentKeyPEM:    cpKeyPEM,
		controlUUID:    "11111111-2222-4333-8444-555555555555",
		controlPubKey:  "SecretRealityPublicKeyValue1234567890ABCDEF",
		controlShortID: "a1b2c3d4e5f60708",
		exitUUID:       "66666666-7777-4888-8999-aaaaaaaaaaaa",
		staticURI:      "vless://99999999-8888-4777-8666-555555555555@198.51.100.99:443?security=reality&pbk=StaticSecretPubKey1234567890&sid=deadbeef#Static",
		subStoreURL:    "https://substore.example.com/secret-backend-token-999999",
		subStoreHeader: "Bearer super-secret-header-token-888888",
		tokenSecret:    "tokensecret1234567890",
	}

	cpEndpoint := ControlPlaneEndpoint{
		Host:        "203.0.113.10",
		Port:        443,
		SNI:         "cp.example.com",
		PublicKey:   secrets.controlPubKey,
		ShortID:     secrets.controlShortID,
		ControlUUID: secrets.controlUUID,
		CACertHash:  ca.CACertHash,
		ControlPort: 45123,
	}

	exitEp := ExitEndpoint{
		Protocol:  ProtoVLESS,
		Host:      "198.51.100.20",
		Port:      443,
		SNI:       "jp.example.com",
		UUID:      secrets.exitUUID,
		PublicKey: "ExitPublicKeyValue1234567890ABCDEFGHIJKLMNO",
		ShortID:   "01020304",
	}
	exitProof, err := SignExitEndpointsProof(ca.ClusterID, exitNodeID, exitEp.Host, []ExitEndpoint{exitEp}, exitCertPEM, exitKeyPEM, now)
	if err != nil {
		t.Fatalf("SignExitEndpointsProof: %v", err)
	}

	revokedID := "deadbeef00112233"
	revokedStore := RevokedStore{
		Revoked: []RevokedNode{
			{NodeID: revokedID, NodeName: "US01", Reason: "manual_revoke", RevokedAt: now.Add(-time.Hour)},
		},
	}

	cpSpec := NodeSpec{
		ClusterID:     ca.ClusterID,
		NodeID:        cpNodeID,
		NodeName:      "CN01",
		Region:        "CN",
		Role:          RoleNone,
		DesiredGen:    2,
		ControlPlanes: []ControlPlaneEndpoint{cpEndpoint},
		Maintenance:   DefaultMaintenanceConfig(),
		NoProxy:       true,
	}
	cpSpec.DesiredHash = cpSpec.ComputeHash()
	if err := SignNodeSpec(&cpSpec, keys.SpecCert, keys.SpecKey); err != nil {
		t.Fatalf("SignNodeSpec(cp): %v", err)
	}

	memberCP := cpEndpoint
	memberCP.ControlPort = 0

	entrySpec := NodeSpec{
		ClusterID:     ca.ClusterID,
		NodeID:        entryNodeID,
		NodeName:      "HK01",
		Region:        "HK",
		Role:          RoleEntry,
		DesiredGen:    2,
		ControlPlanes: []ControlPlaneEndpoint{memberCP},
		Maintenance:   DefaultMaintenanceConfig(),
		Upstreams: []DesiredUpstream{
			{Name: "JP01", PeerID: exitNodeID, PeerName: "JP01", PeerRole: RoleExit, Protocol: ProtoVLESS, Endpoint: exitEp},
		},
		RevokedPeerIDs: []string{revokedID},
	}
	entrySpec.DesiredHash = entrySpec.ComputeHash()
	if err := SignNodeSpec(&entrySpec, keys.SpecCert, keys.SpecKey); err != nil {
		t.Fatalf("SignNodeSpec(entry): %v", err)
	}

	exitSpec := NodeSpec{
		ClusterID:      ca.ClusterID,
		NodeID:         exitNodeID,
		NodeName:       "JP01",
		Region:         "JP",
		Role:           RoleExit,
		DesiredGen:     2,
		ControlPlanes:  []ControlPlaneEndpoint{memberCP},
		Maintenance:    DefaultMaintenanceConfig(),
		ExposeExit:     true,
		RevokedPeerIDs: []string{revokedID},
	}
	exitSpec.DesiredHash = exitSpec.ComputeHash()
	if err := SignNodeSpec(&exitSpec, keys.SpecCert, keys.SpecKey); err != nil {
		t.Fatalf("SignNodeSpec(exit): %v", err)
	}

	trust := RootTrust{
		ControlKeysReady: true,
		AcceptedGen:      cpSpec.DesiredGen,
		AcceptedHash:     cpSpec.DesiredHash,
		MemberRoles: map[string]string{
			entryNodeID: RoleEntry,
			exitNodeID:  RoleExit,
		},
		ClusterID:      ca.ClusterID,
		NodeID:         cpNodeID,
		NodeName:       "CN01",
		IsControlPlane: true,
		CACertPEM:      ca.CertPEM,
		SavedAt:        now,
	}

	agentID := AgentIdentity{
		ClusterID:      ca.ClusterID,
		NodeID:         cpNodeID,
		NodeName:       "CN01",
		Role:           RoleNone,
		IsControlPlane: true,
		ControlPlanes:  []ControlPlaneEndpoint{cpEndpoint},
		PrivateKeyPEM:  cpKeyPEM,
		ClientCertPEM:  cpCertPEM,
		CACertPEM:      ca.CertPEM,
		JoinedAt:       now.Add(-24 * time.Hour),
	}

	state := ClusterState{
		ClusterID:     ca.ClusterID,
		SpecGen:       2,
		ControlPlanes: []ControlPlaneEndpoint{cpEndpoint},
		NextSeq:       map[string]int{"CN": 2, "HK": 2, "JP": 2},
		UsedNames:     map[string]bool{"CN01": true, "HK01": true, "JP01": true},
		Nodes: map[string]ClusterNodeRecord{
			cpNodeID: {
				NodeID:         cpNodeID,
				NodeName:       "CN01",
				Region:         "CN",
				Role:           RoleNone,
				IsControlPlane: true,
				LeaseState:     LeaseReady,
				JoinedAt:       now.Add(-24 * time.Hour),
				LastHeartbeat:  now,
				DesiredSpec:    cpSpec,
				Status: NodeStatus{
					NodeID:      cpNodeID,
					NodeName:    "CN01",
					Role:        RoleNone,
					Host:        cpEndpoint.Host,
					Port:        cpEndpoint.Port,
					SNI:         cpEndpoint.SNI,
					AppliedGen:  2,
					AppliedHash: cpSpec.DesiredHash,
					SyncPhase:   PhaseConverged,
				},
			},
			entryNodeID: {
				NodeID:        entryNodeID,
				NodeName:      "HK01",
				Region:        "HK",
				Role:          RoleEntry,
				LeaseState:    LeaseReady,
				JoinedAt:      now.Add(-12 * time.Hour),
				LastHeartbeat: now,
				DesiredSpec:   entrySpec,
				Status: NodeStatus{
					NodeID:      entryNodeID,
					NodeName:    "HK01",
					Role:        RoleEntry,
					Host:        "198.51.100.11",
					Port:        443,
					SNI:         "hk.example.com",
					AppliedGen:  2,
					AppliedHash: entrySpec.DesiredHash,
					SyncPhase:   PhaseConverged,
				},
			},
			exitNodeID: {
				NodeID:        exitNodeID,
				NodeName:      "JP01",
				Region:        "JP",
				Role:          RoleExit,
				LeaseState:    LeaseReady,
				JoinedAt:      now.Add(-12 * time.Hour),
				LastHeartbeat: now,
				DesiredSpec:   exitSpec,
				Status: NodeStatus{
					NodeID:             exitNodeID,
					NodeName:           "JP01",
					Role:               RoleExit,
					Host:               exitEp.Host,
					Port:               exitEp.Port,
					SNI:                exitEp.SNI,
					ExitEndpoints:      []ExitEndpoint{exitEp},
					ExitEndpointsProof: exitProof,
					AppliedGen:         2,
					AppliedHash:        exitSpec.DesiredHash,
					SyncPhase:          PhaseConverged,
				},
			},
		},
		DeletedNodeIDs: map[string]time.Time{},
		UpdatedAt:      now,
	}

	yamlRev1 := `apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: main
    format: universal
    routes:
      - kind: direct
        entry:
          roles: [entry]
          protocol: vless
`
	yamlRev2 := `apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: main
    format: universal
    routes:
      - kind: relay
        entry:
          roles: [entry]
          protocol: vless
        exit:
          roles: [exit]
          protocol: vless
`
	spec1, err := ParseClusterSpec([]byte(yamlRev1))
	if err != nil {
		t.Fatalf("ParseClusterSpec(rev1): %v", err)
	}
	spec2, err := ParseClusterSpec([]byte(yamlRev2))
	if err != nil {
		t.Fatalf("ParseClusterSpec(rev2): %v", err)
	}

	subCredsYAML := fmt.Sprintf(`apiVersion: xrayctl/v1
kind: SubStoreCredentials
backends:
  default:
    backendUrl: %s
    headers:
      Authorization: %q
`, secrets.subStoreURL, secrets.subStoreHeader)

	tokenStore := TokenStore{
		Tokens: []TokenRecord{
			{
				ID:           "tok001",
				SecretHash:   hashTokenSecret(secrets.tokenSecret),
				AllowedRoles: []string{RoleAuto},
				CreatedAt:    now.Add(-time.Hour),
				ExpiresAt:    now.Add(time.Hour),
				MaxUses:      1,
			},
		},
	}

	subMeta := map[string]SubPushMeta{
		"main": {
			Subscription: "main",
			Format:       "universal",
			SubRevision:  "abc123",
			State:        SubStateVerified,
			LastPushAt:   now.Add(-5 * time.Minute),
		},
	}

	files := map[string][]byte{
		"ca.key.json":                           MarshalPrettyJSON(ca),
		ControlKeysFile:                         MarshalPrettyJSON(keys),
		"root_trust.json":                       MarshalPrettyJSON(trust),
		"revoked.json":                          MarshalPrettyJSON(revokedStore),
		"revoked.json.bak":                      MarshalPrettyJSON(revokedStore),
		"tokens.json":                           MarshalPrettyJSON(tokenStore),
		"cluster.yaml":                          []byte(yamlRev2),
		"substore.secret.yaml":                  []byte(subCredsYAML),
		filepath.Join("agent", "identity.json"): MarshalPrettyJSON(agentID),
		filepath.Join("agent", "cluster_state.json"): MarshalPrettyJSON(state),
		filepath.Join("agent", "spec.json"):          MarshalPrettyJSON(cpSpec),
		filepath.Join("agent", "status.json"):        MarshalPrettyJSON(state.Nodes[cpNodeID].Status),
		filepath.Join("subscriptions", "meta.json"):  MarshalPrettyJSON(subMeta),
	}

	if withHistory {
		r1 := backupSpecRevision{
			backupSpecHistoryRow: backupSpecHistoryRow{
				Revision:  1,
				Previous:  0,
				Gen:       1,
				Action:    "apply",
				CreatedAt: now.Add(-2 * time.Hour),
				NodeCount: 1,
				SubCount:  1,
			},
			Version:   1,
			ClusterID: ca.ClusterID,
			Before:    "",
			Digest:    SpecDigest(spec1),
			Spec:      spec1,
			Nodes: map[string]backupSpecNode{
				entryNodeID: {Name: "HK01", Role: RoleEntry, Hash: "h1", DataHash: "d1", Direct: true},
			},
			Routes: map[string][]SemanticRouteKey{
				"main": {{EntryNodeID: entryNodeID, EntryProtocol: ProtoVLESS, ExitKind: "direct", ExitKey: DirectRoute, ExitProtocol: "direct"}},
			},
		}
		r1.Checksum = r1.checksum()

		r2 := backupSpecRevision{
			backupSpecHistoryRow: backupSpecHistoryRow{
				Revision:  2,
				Previous:  1,
				Gen:       2,
				Action:    "apply",
				CreatedAt: now.Add(-time.Hour),
				NodeCount: 1,
				SubCount:  1,
			},
			Version:   1,
			ClusterID: ca.ClusterID,
			Before:    r1.Digest,
			Digest:    SpecDigest(spec2),
			Spec:      spec2,
			Nodes: map[string]backupSpecNode{
				entryNodeID: {Name: "HK01", Role: RoleEntry, Hash: entrySpec.DesiredHash, DataHash: "d2", Upstreams: []string{"JP01"}},
			},
			Routes: map[string][]SemanticRouteKey{
				"main": {{EntryNodeID: entryNodeID, EntryProtocol: ProtoVLESS, ExitKind: "mesh", ExitKey: exitNodeID, ExitProtocol: ProtoVLESS}},
			},
		}
		r2.Checksum = r2.checksum()

		files[filepath.Join("spec-history", "1.json")] = MarshalPrettyJSON(r1)
		files[filepath.Join("spec-history", "2.json")] = MarshalPrettyJSON(r2)
	}

	if withStaticVault {
		vaultWorkDir := t.TempDir()
		if err := SaveRootTrust(vaultWorkDir, trust); err != nil {
			t.Fatalf("SaveRootTrust(vaultWorkDir): %v", err)
		}
		staticPub, err := StaticPublicKey(vaultWorkDir)
		if err != nil {
			t.Fatalf("StaticPublicKey: %v", err)
		}
		if err := BindStaticKey(vaultWorkDir, entryNodeID, "HK01", staticPub); err != nil {
			t.Fatalf("BindStaticKey: %v", err)
		}
		if err := ImportStatic(vaultWorkDir, "isp-v1", ProtoVLESS, secrets.staticURI, []byte("cred-material")); err != nil {
			t.Fatalf("ImportStatic: %v", err)
		}
		for _, rel := range []string{staticVaultFile, StaticVaultKey, StaticKeyFile} {
			raw, err := os.ReadFile(filepath.Join(vaultWorkDir, rel))
			if err != nil {
				t.Fatalf("read %s: %v", rel, err)
			}
			files[rel] = raw
		}
	}

	manifest := BackupManifest{
		Name:                  name,
		Kind:                  kind,
		CreatedAt:             now,
		ReviewAt:              now.Add(30 * 24 * time.Hour),
		ClusterID:             ca.ClusterID,
		NodeID:                cpNodeID,
		NodeName:              "CN01",
		CLIVersion:            "v1.12.0",
		CoreVersion:           "26.12.22",
		IncludesStaticSecrets: withStaticVault,
		FileDigests:           make(map[string]string, len(files)),
		FileSizes:             make(map[string]int64, len(files)),
	}
	writeBackupFilesAndManifest(t, backupDir, files, &manifest)

	return testBackupFixture{
		rootDir:   rootDir,
		backupDir: backupDir,
		name:      name,
		createdAt: now,
		ca:        ca,
		trust:     trust,
		keys:      keys,
		agentID:   agentID,
		state:     state,
		cpSpec:    cpSpec,
		entryID:   entryNodeID,
		exitID:    exitNodeID,
		revokedID: revokedID,
		secrets:   secrets,
	}
}

func writeBackupFilesAndManifest(t *testing.T, backupDir string, files map[string][]byte, manifest *BackupManifest) {
	t.Helper()
	rels := make([]string, 0, len(files))
	for rel := range files {
		rels = append(rels, rel)
	}
	slices.Sort(rels)
	manifest.Files = rels
	if manifest.FileDigests != nil {
		clear(manifest.FileDigests)
	}
	if manifest.FileSizes != nil {
		clear(manifest.FileSizes)
	}
	for _, rel := range rels {
		data := files[rel]
		dst := filepath.Join(backupDir, rel)
		if dir := filepath.Dir(dst); dir != backupDir {
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatalf("mkdir %s: %v", dir, err)
			}
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatalf("chmod %s: %v", dir, err)
			}
		}
		if err := WriteFileAtomic(dst, data, 0600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
		if manifest.FileDigests != nil {
			manifest.FileDigests[rel] = fmt.Sprintf("%x", sha256.Sum256(data))
		}
		if manifest.FileSizes != nil {
			manifest.FileSizes[rel] = int64(len(data))
		}
	}
	if err := WriteFileAtomic(filepath.Join(backupDir, BackupManifestFile), MarshalPrettyJSON(manifest), 0600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
}

func rewriteManifestDigests(t *testing.T, backupDir string) {
	t.Helper()
	mPath := filepath.Join(backupDir, BackupManifestFile)
	raw, err := os.ReadFile(mPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var m BackupManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	m.FileDigests = make(map[string]string, len(m.Files))
	m.FileSizes = make(map[string]int64, len(m.Files))
	for _, rel := range m.Files {
		b, err := os.ReadFile(filepath.Join(backupDir, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		m.FileDigests[rel] = fmt.Sprintf("%x", sha256.Sum256(b))
		m.FileSizes[rel] = int64(len(b))
	}
	if err := WriteFileAtomic(mPath, MarshalPrettyJSON(m), 0600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
}

func findBackupCheck(t *testing.T, rep BackupVerifyReport, id string) BackupCheck {
	t.Helper()
	for _, c := range rep.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("check %q not found in report: %+v", id, rep.Checks)
	return BackupCheck{}
}

func assertNoSecretLeak(t *testing.T, raw string, s testBackupSecrets) {
	t.Helper()
	forbidden := []string{
		"-----BEGIN ",
		s.caKeyPEM,
		s.tlsKeyPEM,
		s.specKeyPEM,
		s.agentKeyPEM,
		s.controlUUID,
		s.controlPubKey,
		s.controlShortID,
		s.exitUUID,
		s.staticURI,
		"StaticSecretPubKey1234567890",
		s.subStoreURL,
		"secret-backend-token-999999",
		s.subStoreHeader,
		"super-secret-header-token-888888",
		s.tokenSecret,
		"vless://",
		"hysteria2://",
	}
	for _, needle := range forbidden {
		if needle != "" && strings.Contains(raw, needle) {
			t.Fatalf("sensitive secret leaked into output: %q", needle)
		}
	}
}

func TestParseBackupDirName(t *testing.T) {
	cases := []struct {
		name     string
		wantKind string
		wantOK   bool
	}{
		{"mesh-leave-backup-20260401T123456Z", BackupKindLeave, true},
		{"mesh-cp-backup-20260401T123456Z", BackupKindControlPlane, true},
		{"mesh-cp-backup-20260401T123456Z-01", BackupKindControlPlane, true},
		{"mesh-cp-backup-20260401T123456Z-99", BackupKindControlPlane, true},
		{"mesh-leave-backup-20260401T123456Z-01", "", false},
		{"mesh-cp-backup-20260401T123456Z-1", "", false},
		{"mesh-cp-backup-20260401T123456Z-100", "", false},
		{"mesh-cp-backup-20260401T123456Z-ab", "", false},
		{"mesh-cp-backup-20261399T123456Z", "", false},
		{"../mesh-cp-backup-20260401T123456Z", "", false},
		{"sub/mesh-cp-backup-20260401T123456Z", "", false},
		{"", "", false},
		{"random-dir", "", false},
	}
	for _, tc := range cases {
		kind, ts, ok := ParseBackupDirName(tc.name)
		if ok != tc.wantOK || kind != tc.wantKind {
			t.Errorf("ParseBackupDirName(%q) = (%q, %v, %v), want (%q, _, %v)", tc.name, kind, ts, ok, tc.wantKind, tc.wantOK)
		}
		if ok && ts.Location() != time.UTC {
			t.Errorf("ParseBackupDirName(%q) returned non-UTC timestamp: %v", tc.name, ts)
		}
	}
}

func TestVerifyBackupDirFullPassAndNoSecretLeak(t *testing.T) {
	now := time.Now().UTC()
	fx := makeTestBackupFixture(t, BackupKindControlPlane, true, true, now)

	rep := VerifyBackupDir(fx.backupDir, now)
	if !rep.OK {
		t.Fatalf("expected OK=true, got errors=%v checks=%+v", rep.Errors, rep.Checks)
	}
	if len(rep.Warnings) != 0 {
		t.Fatalf("expected no warnings, got %v", rep.Warnings)
	}
	expectedChecks := []string{
		"dir_and_manifest",
		"ca_key_pair",
		"root_trust",
		"control_keys",
		"agent_identity",
		"crl_consistency",
		"cluster_state_targets",
		"spec_history_chain",
		"cluster_declaration",
		"tokens_and_substore",
		"static_vault",
	}
	for _, id := range expectedChecks {
		c := findBackupCheck(t, rep, id)
		if c.Status != "pass" {
			t.Errorf("check %s = %s (%s), want pass", id, c.Status, c.Message)
		}
	}
	if rep.Summary.ClusterID != fx.ca.ClusterID || rep.Summary.MemberCount != 3 ||
		rep.Summary.RevokedCount != 1 || rep.Summary.HistoryRevisions != 2 || !rep.Summary.IncludesStaticSecrets {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}
	assertNoSecretLeak(t, string(MarshalPrettyJSON(rep)), fx.secrets)
}

func TestVerifyBackupDirDefaultExcludedStaticVault(t *testing.T) {
	now := time.Now().UTC()
	fx := makeTestBackupFixture(t, BackupKindControlPlane, false, true, now)

	rep := VerifyBackupDir(fx.backupDir, now)
	if !rep.OK {
		t.Fatalf("expected OK=true, got errors=%v", rep.Errors)
	}
	c := findBackupCheck(t, rep, "static_vault")
	if c.Status != "skipped" {
		t.Fatalf("expected static_vault skipped, got %s (%s)", c.Status, c.Message)
	}
	if rep.Summary.IncludesStaticSecrets {
		t.Fatal("expected Summary.IncludesStaticSecrets=false")
	}
}

func TestVerifyBackupDirLeaveSanitizedAndLegacyManifest(t *testing.T) {
	now := time.Now().UTC()

	t.Run("leave_sanitized_with_static_cleanup", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindLeave, false, true, now)
		// Strip cluster_state, spec, status as backupMeshStateForLeave does for static holders.
		for _, rel := range []string{
			filepath.Join("agent", "cluster_state.json"),
			filepath.Join("agent", "spec.json"),
			filepath.Join("agent", "status.json"),
		} {
			if err := os.Remove(filepath.Join(fx.backupDir, rel)); err != nil {
				t.Fatal(err)
			}
		}
		cleanupData := MarshalPrettyJSON([]StaticCleanup{{NodeID: fx.entryID, Name: "HK01", Pending: []string{"isp-v1"}}})
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, "static-cleanup.json"), cleanupData, 0600); err != nil {
			t.Fatal(err)
		}
		mPath := filepath.Join(fx.backupDir, BackupManifestFile)
		raw, _ := os.ReadFile(mPath)
		var m BackupManifest
		_ = json.Unmarshal(raw, &m)
		m.Files = slices.DeleteFunc(m.Files, func(rel string) bool {
			return rel == filepath.Join("agent", "cluster_state.json") ||
				rel == filepath.Join("agent", "spec.json") ||
				rel == filepath.Join("agent", "status.json")
		})
		m.Files = append(m.Files, "static-cleanup.json")
		// v1.11 stored only the name, timestamps and file list.
		m = BackupManifest{Name: m.Name, CreatedAt: m.CreatedAt, ReviewAt: m.ReviewAt, Files: m.Files}
		if err := WriteFileAtomic(mPath, MarshalPrettyJSON(m), 0600); err != nil {
			t.Fatal(err)
		}

		rep := VerifyBackupDir(fx.backupDir, now)
		if !rep.OK {
			t.Fatalf("expected OK=true for leave-sanitized v1.11 manifest, got errors=%v", rep.Errors)
		}
		if c := findBackupCheck(t, rep, "cluster_state_targets"); c.Status != "skipped" {
			t.Fatalf("expected cluster_state_targets skipped, got %s", c.Status)
		}
		if !rep.Summary.LeaveSanitized {
			t.Fatal("expected Summary.LeaveSanitized=true")
		}
	})

	t.Run("legacy_without_manifest_fails", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindLeave, false, false, now)
		if err := os.Remove(filepath.Join(fx.backupDir, BackupManifestFile)); err != nil {
			t.Fatal(err)
		}
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK {
			t.Fatal("expected legacy backup without manifest to fail verify")
		}
		c := findBackupCheck(t, rep, "dir_and_manifest")
		if c.Status != "fail" || !strings.Contains(c.Message, "backup-manifest.json") {
			t.Fatalf("unexpected check: %+v", c)
		}
	})
}

func TestVerifyBackupDirDirectoryAndManifestFailures(t *testing.T) {
	now := time.Now().UTC()

	for _, field := range []string{"file_digests", "file_sizes", "both", "untyped_control_plane", "modern_leave"} {
		t.Run("missing_"+field, func(t *testing.T) {
			kind := BackupKindControlPlane
			if field == "modern_leave" {
				kind = BackupKindLeave
			}
			fx := makeTestBackupFixture(t, kind, false, false, now)
			path := filepath.Join(fx.backupDir, BackupManifestFile)
			raw, err := os.ReadFile(path)
			var m BackupManifest
			if err != nil || json.Unmarshal(raw, &m) != nil {
				t.Fatal("invalid fixture manifest")
			}
			if field != "file_sizes" {
				m.FileDigests = nil
			}
			if field != "file_digests" {
				m.FileSizes = nil
			}
			if field == "untyped_control_plane" {
				m = BackupManifest{Name: m.Name, CreatedAt: m.CreatedAt, ReviewAt: m.ReviewAt, Files: m.Files}
			}
			if err := WriteFileAtomic(path, MarshalPrettyJSON(m), 0600); err != nil {
				t.Fatal(err)
			}
			p := PreviewBackupRestore(fx.backupDir, HostRestoreContext{}, now)
			if p.Verified || p.SafeToRestore || findBackupCheck(t, p.VerifyReport, "dir_and_manifest").Status != "fail" {
				t.Fatal("accepted an incomplete manifest")
			}
		})
	}

	t.Run("bad_dir_perm", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		if err := os.Chmod(fx.backupDir, 0755); err != nil {
			t.Fatal(err)
		}
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "dir_and_manifest").Status != "fail" {
			t.Fatalf("expected dir perm 0755 to fail: %+v", rep)
		}
	})

	t.Run("bad_file_perm", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		if err := os.Chmod(filepath.Join(fx.backupDir, "tokens.json"), 0644); err != nil {
			t.Fatal(err)
		}
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "dir_and_manifest").Status != "fail" {
			t.Fatalf("expected file perm 0644 to fail: %+v", rep)
		}
	})

	t.Run("symlink_inside_dir", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		if err := os.Symlink(filepath.Join(fx.backupDir, "tokens.json"), filepath.Join(fx.backupDir, "link.json")); err != nil {
			t.Fatal(err)
		}
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "dir_and_manifest").Status != "fail" {
			t.Fatalf("expected symlink inside backup dir to fail: %+v", rep)
		}
	})

	t.Run("symlink_backup_dir", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		linkDir := filepath.Join(t.TempDir(), fx.name)
		if err := os.Symlink(fx.backupDir, linkDir); err != nil {
			t.Fatal(err)
		}
		rep := VerifyBackupDir(linkDir, now)
		if rep.OK || findBackupCheck(t, rep, "dir_and_manifest").Status != "fail" {
			t.Fatalf("expected symlink backup dir to fail: %+v", rep)
		}
	})

	t.Run("unmanaged_extra_file", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, "rogue.txt"), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "dir_and_manifest").Status != "fail" {
			t.Fatalf("expected extra unmanaged file to fail: %+v", rep)
		}
	})

	t.Run("tampered_digest", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, "tokens.json"), []byte(`{"tokens":[]}`), 0600); err != nil {
			t.Fatal(err)
		}
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "dir_and_manifest").Status != "fail" {
			t.Fatalf("expected digest/size mismatch to fail: %+v", rep)
		}
	})

	t.Run("manifest_name_and_timestamp_mismatch", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		mPath := filepath.Join(fx.backupDir, BackupManifestFile)
		raw, _ := os.ReadFile(mPath)
		var m BackupManifest
		_ = json.Unmarshal(raw, &m)
		m.CreatedAt = m.CreatedAt.Add(time.Minute)
		_ = WriteFileAtomic(mPath, MarshalPrettyJSON(m), 0600)
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "dir_and_manifest").Status != "fail" {
			t.Fatalf("expected manifest timestamp mismatch to fail: %+v", rep)
		}
	})

	t.Run("unmanaged_extra_subdir", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		extraDir := filepath.Join(fx.backupDir, "unmanaged-dir")
		if err := os.Mkdir(extraDir, 0700); err != nil {
			t.Fatal(err)
		}
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "dir_and_manifest").Status != "fail" {
			t.Fatalf("expected unmanaged subdir to fail: %+v", rep)
		}
	})

	t.Run("collision_suffix_backup_passes", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		suffixedName := fx.name + "-01"
		suffixedDir := filepath.Join(fx.rootDir, suffixedName)
		if err := os.Rename(fx.backupDir, suffixedDir); err != nil {
			t.Fatal(err)
		}
		mPath := filepath.Join(suffixedDir, BackupManifestFile)
		raw, _ := os.ReadFile(mPath)
		var m BackupManifest
		_ = json.Unmarshal(raw, &m)
		m.Name = suffixedName
		if err := WriteFileAtomic(mPath, MarshalPrettyJSON(m), 0600); err != nil {
			t.Fatal(err)
		}
		rep := VerifyBackupDir(suffixedDir, now)
		if !rep.OK {
			t.Fatalf("expected -01 suffixed backup to verify OK, got errors=%v", rep.Errors)
		}
	})
}

func TestVerifyBackupDirCryptoAndStructuralFailures(t *testing.T) {
	now := time.Now().UTC()

	t.Run("ca_key_mismatch", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		otherCA, err := GenerateClusterCA()
		if err != nil {
			t.Fatal(err)
		}
		badCA := fx.ca
		badCA.KeyPEM = otherCA.KeyPEM
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, "ca.key.json"), MarshalPrettyJSON(badCA), 0600); err != nil {
			t.Fatal(err)
		}
		rewriteManifestDigests(t, fx.backupDir)
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "ca_key_pair").Status != "fail" {
			t.Fatalf("expected ca_key_pair failure: %+v", rep.Checks)
		}
	})

	t.Run("ca_expiring_soon_warns", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		// Construct a custom CA expiring in 15 days (within 30d window).
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cid := NodeIDFromPublicKey(pub)
		serial, _ := randomSerial()
		tmpl := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: "xrayctl-mesh-ca-" + cid, Organization: []string{"xrayctl-mesh"}},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(15 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		keyRaw, _ := x509.MarshalPKCS8PrivateKey(priv)
		shortCA := ClusterCA{
			ClusterID:  cid,
			CertPEM:    strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))),
			KeyPEM:     strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyRaw}))),
			CACertHash: CACertSPKIHash(cert),
			CreatedAt:  now,
		}
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, "ca.key.json"), MarshalPrettyJSON(shortCA), 0600); err != nil {
			t.Fatal(err)
		}
		mPath := filepath.Join(fx.backupDir, BackupManifestFile)
		rawM, _ := os.ReadFile(mPath)
		var m BackupManifest
		_ = json.Unmarshal(rawM, &m)
		m.ClusterID = cid
		_ = WriteFileAtomic(mPath, MarshalPrettyJSON(m), 0600)
		rewriteManifestDigests(t, fx.backupDir)

		rep := VerifyBackupDir(fx.backupDir, now)
		if c := findBackupCheck(t, rep, "ca_key_pair"); c.Status != "warn" {
			t.Fatalf("expected ca_key_pair warn for <=30d expiry, got %+v", c)
		}
	})

	t.Run("root_trust_not_control_plane", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		badTrust := fx.trust
		badTrust.IsControlPlane = false
		badTrust.MemberRoles = nil
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, "root_trust.json"), MarshalPrettyJSON(badTrust), 0600); err != nil {
			t.Fatal(err)
		}
		rewriteManifestDigests(t, fx.backupDir)
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "root_trust").Status != "fail" {
			t.Fatalf("expected root_trust failure: %+v", rep.Checks)
		}
	})

	t.Run("control_keys_swapped_usage", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		badKeys := ControlKeys{
			TLSCert:  fx.keys.SpecCert,
			TLSKey:   fx.keys.SpecKey,
			SpecCert: fx.keys.TLSCert,
			SpecKey:  fx.keys.TLSKey,
		}
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, ControlKeysFile), MarshalPrettyJSON(badKeys), 0600); err != nil {
			t.Fatal(err)
		}
		rewriteManifestDigests(t, fx.backupDir)
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "control_keys").Status != "fail" {
			t.Fatalf("expected control_keys failure: %+v", rep.Checks)
		}
	})

	t.Run("agent_identity_expired", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		rep := VerifyBackupDir(fx.backupDir, now.Add(400*24*time.Hour))
		if rep.OK || findBackupCheck(t, rep, "agent_identity").Status != "fail" {
			t.Fatalf("expected agent_identity expiry failure: %+v", rep.Checks)
		}
	})

	t.Run("crl_mismatch", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		emptyCRL := RevokedStore{Revoked: []RevokedNode{}}
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, "revoked.json.bak"), MarshalPrettyJSON(emptyCRL), 0600); err != nil {
			t.Fatal(err)
		}
		rewriteManifestDigests(t, fx.backupDir)
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "crl_consistency").Status != "fail" {
			t.Fatalf("expected crl_consistency failure: %+v", rep.Checks)
		}
	})

	t.Run("cluster_state_tampered_target_signature", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		tampered := fx.state
		rec := tampered.Nodes[fx.entryID]
		rec.DesiredSpec.AllowDirect = true // breaks DesiredHash / signature
		tampered.Nodes[fx.entryID] = rec
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, "agent", "cluster_state.json"), MarshalPrettyJSON(tampered), 0600); err != nil {
			t.Fatal(err)
		}
		rewriteManifestDigests(t, fx.backupDir)
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "cluster_state_targets").Status != "fail" {
			t.Fatalf("expected cluster_state_targets failure: %+v", rep.Checks)
		}
	})

	t.Run("spec_history_broken_before_chain", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, true, now)
		p := filepath.Join(fx.backupDir, "spec-history", "2.json")
		raw, _ := os.ReadFile(p)
		var r2 backupSpecRevision
		_ = json.Unmarshal(raw, &r2)
		r2.Before = strings.Repeat("0", 64)
		r2.Checksum = r2.checksum()
		if err := WriteFileAtomic(p, MarshalPrettyJSON(r2), 0600); err != nil {
			t.Fatal(err)
		}
		rewriteManifestDigests(t, fx.backupDir)
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "spec_history_chain").Status != "fail" {
			t.Fatalf("expected spec_history_chain failure: %+v", rep.Checks)
		}
	})

	t.Run("spec_history_checksum_mismatch", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, true, now)
		p := filepath.Join(fx.backupDir, "spec-history", "1.json")
		raw, _ := os.ReadFile(p)
		var r1 backupSpecRevision
		_ = json.Unmarshal(raw, &r1)
		r1.Checksum = strings.Repeat("f", 64)
		if err := WriteFileAtomic(p, MarshalPrettyJSON(r1), 0600); err != nil {
			t.Fatal(err)
		}
		rewriteManifestDigests(t, fx.backupDir)
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "spec_history_chain").Status != "fail" {
			t.Fatalf("expected spec_history_chain checksum failure: %+v", rep.Checks)
		}
	})

	t.Run("cluster_declaration_external_creds_warns", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		extYAML := `apiVersion: xrayctl/v1
kind: ClusterSpec
substore:
  credentialsFile: /etc/xrayctl/custom-substore.yaml
subscriptions:
  - name: main
    format: universal
    routes:
      - kind: relay
        entry:
          roles: [entry]
          protocol: vless
        exit:
          roles: [exit]
          protocol: vless
`
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, "cluster.yaml"), []byte(extYAML), 0600); err != nil {
			t.Fatal(err)
		}
		rewriteManifestDigests(t, fx.backupDir)
		rep := VerifyBackupDir(fx.backupDir, now)
		if !rep.OK {
			t.Fatalf("expected OK=true with warn on external credentialsFile, got errors=%v", rep.Errors)
		}
		if c := findBackupCheck(t, rep, "cluster_declaration"); c.Status != "warn" {
			t.Fatalf("expected cluster_declaration warn, got %+v", c)
		}
	})

	t.Run("substore_invalid_http_url_fails", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		badCreds := "apiVersion: xrayctl/v1\nkind: SubStoreCredentials\nbackends:\n  default:\n    backendUrl: http://insecure.example.com/secret-path\n"
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, "substore.secret.yaml"), []byte(badCreds), 0600); err != nil {
			t.Fatal(err)
		}
		rewriteManifestDigests(t, fx.backupDir)
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "tokens_and_substore").Status != "fail" {
			t.Fatalf("expected tokens_and_substore failure: %+v", rep.Checks)
		}
		if strings.Contains(string(MarshalPrettyJSON(rep)), "secret-path") {
			t.Fatal("leaked backend URL path in error output")
		}
	})

	t.Run("static_vault_wrong_key_fails", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, true, false, now)
		wrongKey := make([]byte, 32)
		for i := range wrongKey {
			wrongKey[i] = byte(i + 1)
		}
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, StaticVaultKey), wrongKey, 0600); err != nil {
			t.Fatal(err)
		}
		rewriteManifestDigests(t, fx.backupDir)
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "static_vault").Status != "fail" {
			t.Fatalf("expected static_vault decryption failure: %+v", rep.Checks)
		}
		assertNoSecretLeak(t, string(MarshalPrettyJSON(rep)), fx.secrets)
	})

	t.Run("static_vault_plaintext_legacy_fails", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, true, false, now)
		plainVault := fmt.Sprintf(`{"Cluster":%q,"Secrets":{},"Members":{}}`, fx.ca.ClusterID)
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, staticVaultFile), []byte(plainVault), 0600); err != nil {
			t.Fatal(err)
		}
		rewriteManifestDigests(t, fx.backupDir)
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "static_vault").Status != "fail" {
			t.Fatalf("expected plaintext static-vault.json to fail: %+v", rep.Checks)
		}
	})

	t.Run("spec_history_non_contiguous_and_head_mismatch", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, true, now)
		// Rename 2.json -> 3.json to break 1..N contiguity.
		oldPath := filepath.Join(fx.backupDir, "spec-history", "2.json")
		newPath := filepath.Join(fx.backupDir, "spec-history", "3.json")
		if err := os.Rename(oldPath, newPath); err != nil {
			t.Fatal(err)
		}
		mPath := filepath.Join(fx.backupDir, BackupManifestFile)
		rawM, _ := os.ReadFile(mPath)
		var m BackupManifest
		_ = json.Unmarshal(rawM, &m)
		for i, f := range m.Files {
			if f == filepath.Join("spec-history", "2.json") {
				m.Files[i] = filepath.Join("spec-history", "3.json")
			}
		}
		_ = WriteFileAtomic(mPath, MarshalPrettyJSON(m), 0600)
		rewriteManifestDigests(t, fx.backupDir)
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "spec_history_chain").Status != "fail" {
			t.Fatalf("expected non-contiguous spec-history to fail: %+v", rep.Checks)
		}
	})

	t.Run("spec_history_head_digest_mismatch", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, true, now)
		// Replace cluster.yaml with valid but different spec so head digest != SpecDigest(cluster.yaml).
		diffYAML := `apiVersion: xrayctl/v1
kind: ClusterSpec
subscriptions:
  - name: different
    format: universal
    routes:
      - kind: direct
        entry:
          roles: [entry]
          protocol: vless
`
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, "cluster.yaml"), []byte(diffYAML), 0600); err != nil {
			t.Fatal(err)
		}
		rewriteManifestDigests(t, fx.backupDir)
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "spec_history_chain").Status != "fail" {
			t.Fatalf("expected head digest mismatch to fail: %+v", rep.Checks)
		}
	})

	t.Run("spec_history_non_monotonic_gen", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, true, now)
		p := filepath.Join(fx.backupDir, "spec-history", "2.json")
		raw, _ := os.ReadFile(p)
		var r2 backupSpecRevision
		_ = json.Unmarshal(raw, &r2)
		r2.Gen = 0 // < rev1.Gen (1)
		r2.Checksum = r2.checksum()
		if err := WriteFileAtomic(p, MarshalPrettyJSON(r2), 0600); err != nil {
			t.Fatal(err)
		}
		rewriteManifestDigests(t, fx.backupDir)
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "spec_history_chain").Status != "fail" {
			t.Fatalf("expected non-monotonic gen to fail: %+v", rep.Checks)
		}
	})

	t.Run("crl_duplicate_key_rejected", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		dup := `{"revoked":[],"revoked":[]}`
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, "revoked.json"), []byte(dup), 0600); err != nil {
			t.Fatal(err)
		}
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, "revoked.json.bak"), []byte(dup), 0600); err != nil {
			t.Fatal(err)
		}
		rewriteManifestDigests(t, fx.backupDir)
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "crl_consistency").Status != "fail" {
			t.Fatalf("expected duplicate revoked JSON key to fail: %+v", rep.Checks)
		}
	})

	t.Run("agent_spec_generation_regression_fails", func(t *testing.T) {
		fx := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		oldSpec := fx.cpSpec
		oldSpec.DesiredGen = 1 // below trust.AcceptedGen (2)
		oldSpec.DesiredHash = oldSpec.ComputeHash()
		if err := SignNodeSpec(&oldSpec, fx.keys.SpecCert, fx.keys.SpecKey); err != nil {
			t.Fatal(err)
		}
		if err := WriteFileAtomic(filepath.Join(fx.backupDir, "agent", "spec.json"), MarshalPrettyJSON(oldSpec), 0600); err != nil {
			t.Fatal(err)
		}
		rewriteManifestDigests(t, fx.backupDir)
		rep := VerifyBackupDir(fx.backupDir, now)
		if rep.OK || findBackupCheck(t, rep, "cluster_state_targets").Status != "fail" {
			t.Fatalf("expected agent/spec.json below AcceptedGen to fail: %+v", rep.Checks)
		}
	})
}

func TestPreviewBackupRestoreScenarios(t *testing.T) {
	now := time.Now().UTC()
	fx := makeTestBackupFixture(t, BackupKindControlPlane, false, true, now)
	roles := make(map[string]string)
	for _, rec := range ManagedRecords(fx.state, []string{fx.revokedID}) {
		roles[rec.NodeID] = rec.Role
	}
	tokens := map[string]TokenPublicView{"tok001": {Status: "active"}}

	matchingEP := &HostEndpointSummary{
		Host:            "203.0.113.10",
		Port:            443,
		SNI:             "cp.example.com",
		PublicKeyHash:   HashEndpointSecret(fx.secrets.controlPubKey),
		ShortIDHash:     HashEndpointSecret(fx.secrets.controlShortID),
		ControlUUIDHash: HashEndpointSecret(fx.secrets.controlUUID),
	}

	t.Run("clean_host", func(t *testing.T) {
		p := PreviewBackupRestore(fx.backupDir, HostRestoreContext{}, now)
		if !p.Verified || !p.SafeToRestore || p.HostState != HostStateClean {
			t.Fatalf("unexpected clean_host preview: verified=%t safe=%t state=%s conflicts=%v", p.Verified, p.SafeToRestore, p.HostState, p.Conflicts)
		}
		if p.EndpointComparison.Available || p.EndpointComparison.Matches {
			t.Fatalf("expected unavailable endpoint on clean host: %+v", p.EndpointComparison)
		}
		if len(p.RestorableComponents) < 5 || len(p.ExcludedOrMissing) < 4 || len(p.ImpactedMembers) != 3 || len(p.RequiredSteps) == 0 {
			t.Fatalf("expected rich scope preview, got comps=%d excl=%d members=%d steps=%d",
				len(p.RestorableComponents), len(p.ExcludedOrMissing), len(p.ImpactedMembers), len(p.RequiredSteps))
		}
		assertNoSecretLeak(t, string(MarshalPrettyJSON(p)), fx.secrets)
	})

	t.Run("standalone_node_endpoint_mismatch", func(t *testing.T) {
		p := PreviewBackupRestore(fx.backupDir, HostRestoreContext{
			HasStandaloneNode: true,
			Endpoint: &HostEndpointSummary{
				Host:          "203.0.113.10",
				Port:          8443,
				SNI:           "other.example.com",
				PublicKeyHash: HashEndpointSecret("different-pubkey"),
				ShortIDHash:   HashEndpointSecret("different-sid"),
			},
		}, now)
		if !p.Verified || !p.SafeToRestore || p.HostState != HostStateStandaloneNode {
			t.Fatalf("unexpected standalone preview: verified=%t safe=%t state=%s conflicts=%v", p.Verified, p.SafeToRestore, p.HostState, p.Conflicts)
		}
		if p.EndpointComparison.Matches {
			t.Fatal("expected endpoint mismatch")
		}
		for _, field := range []string{"port", "sni", "public_key", "short_id", "control_uuid"} {
			if !slices.Contains(p.EndpointComparison.MismatchedFields, field) {
				t.Errorf("expected %q in MismatchedFields, got %v", field, p.EndpointComparison.MismatchedFields)
			}
		}
		assertNoSecretLeak(t, string(MarshalPrettyJSON(p)), fx.secrets)
	})

	t.Run("same_cluster_cp_safe", func(t *testing.T) {
		p := PreviewBackupRestore(fx.backupDir, HostRestoreContext{
			LiveRoles: roles, LiveRolePins: fx.trust.MemberRoles, LiveTokens: tokens,
			HasStandaloneNode: true,
			HasMeshState:      true,
			IsControlPlane:    true,
			ClusterID:         fx.ca.ClusterID,
			NodeID:            fx.trust.NodeID,
			NodeName:          fx.trust.NodeName,
			Endpoint:          matchingEP,
			LiveRevokedIDs:    []string{fx.revokedID},
		}, now)
		if !p.Verified || !p.SafeToRestore || p.HostState != HostStateSameClusterCP {
			t.Fatalf("expected safe same_cluster_cp preview: %+v", p)
		}
		if !p.EndpointComparison.Matches || !p.CRLAntiRollback.Checked || !p.CRLAntiRollback.Safe || len(p.NewerLiveRevocations) != 0 {
			t.Fatalf("unexpected endpoint/CRL comparison: ep=%+v crl=%+v", p.EndpointComparison, p.CRLAntiRollback)
		}
		if slices.ContainsFunc(p.RestorableComponents, func(c RestoreComponent) bool { return slices.Contains(c.Files, "tokens.json") }) ||
			!slices.ContainsFunc(p.ExcludedOrMissing, func(e RestoreExclusion) bool { return e.Name == "tokens_json" }) {
			t.Fatal("old tokens must be excluded from restore")
		}
	})

	for _, scenario := range []string{"revoked", "used", "removed", "role", "pin", "unknown"} {
		t.Run("authorization_"+scenario, func(t *testing.T) {
			host := HostRestoreContext{
				HasMeshState: true, IsControlPlane: true, ClusterID: fx.ca.ClusterID, NodeID: fx.trust.NodeID,
				LiveRoles: roles, LiveRolePins: fx.trust.MemberRoles, LiveTokens: tokens,
				LiveRevokedIDs: []string{fx.revokedID}, Endpoint: matchingEP,
			}
			switch scenario {
			case "revoked":
				host.LiveTokens = map[string]TokenPublicView{"tok001": {Status: "revoked"}}
			case "used":
				host.LiveTokens = map[string]TokenPublicView{"tok001": {Status: "active", UsedCount: 1}}
			case "removed":
				host.LiveTokens = map[string]TokenPublicView{}
			case "role":
				host.LiveRoles = maps.Clone(roles)
				host.LiveRoles[fx.entryID] = RoleExit
			case "pin":
				host.LiveRolePins = nil
			case "unknown":
				host.LiveAuthErr = os.ErrPermission
			}
			p := PreviewBackupRestore(fx.backupDir, host, now)
			if !p.Verified || p.SafeToRestore || len(p.Conflicts) == 0 || !p.CRLAntiRollback.Safe {
				t.Fatal("expected a separate authorization conflict on a valid backup")
			}
			raw := string(MarshalPrettyJSON(p))
			if strings.Contains(raw, "tok001") || strings.Contains(raw, hashTokenSecret(fx.secrets.tokenSecret)) {
				t.Fatal("preview exposed token data")
			}
		})
	}

	t.Run("same_cluster_cp_crl_anti_rollback_blocks", func(t *testing.T) {
		p := PreviewBackupRestore(fx.backupDir, HostRestoreContext{
			HasStandaloneNode: true,
			HasMeshState:      true,
			IsControlPlane:    true,
			ClusterID:         fx.ca.ClusterID,
			NodeID:            fx.trust.NodeID,
			NodeName:          fx.trust.NodeName,
			Endpoint:          matchingEP,
			LiveRevokedIDs:    []string{fx.revokedID, "newrevoked998877", "anotherrevoked11"},
		}, now)
		if !p.Verified || p.SafeToRestore || p.HostState != HostStateSameClusterCP {
			t.Fatalf("expected CRL rollback to block restore: verified=%t safe=%t state=%s", p.Verified, p.SafeToRestore, p.HostState)
		}
		if p.CRLAntiRollback.Safe || !slices.Equal(p.NewerLiveRevocations, []string{"anotherrevoked11", "newrevoked998877"}) {
			t.Fatalf("unexpected CRL rollback details: %+v / %v", p.CRLAntiRollback, p.NewerLiveRevocations)
		}
	})

	t.Run("different_cluster_conflict", func(t *testing.T) {
		p := PreviewBackupRestore(fx.backupDir, HostRestoreContext{
			HasMeshState:   true,
			IsControlPlane: true,
			ClusterID:      "ffffffffffffffff",
			NodeID:         "1111111111111111",
			NodeName:       "SG01",
		}, now)
		if !p.Verified || p.SafeToRestore || p.HostState != HostStateDifferentClusterConflict {
			t.Fatalf("expected different_cluster_conflict: %+v", p)
		}
	})

	t.Run("pending_transaction_conflict", func(t *testing.T) {
		p := PreviewBackupRestore(fx.backupDir, HostRestoreContext{
			HasMeshState:   true,
			IsControlPlane: true,
			ClusterID:      fx.ca.ClusterID,
			NodeID:         fx.trust.NodeID,
			PendingFiles:   []string{"spec.pending"},
		}, now)
		if !p.Verified || p.SafeToRestore || p.HostState != HostStatePendingTransactionConflict {
			t.Fatalf("expected pending_transaction_conflict: %+v", p)
		}
	})

	t.Run("unverified_backup_blocks_preview", func(t *testing.T) {
		badFX := makeTestBackupFixture(t, BackupKindControlPlane, false, false, now)
		if err := os.Remove(filepath.Join(badFX.backupDir, "revoked.json.bak")); err != nil {
			t.Fatal(err)
		}
		p := PreviewBackupRestore(badFX.backupDir, HostRestoreContext{}, now)
		if p.Verified || p.SafeToRestore {
			t.Fatalf("expected unverified backup to fail preview: verified=%t safe=%t", p.Verified, p.SafeToRestore)
		}
	})

	t.Run("same_cluster_cp_live_crl_err_blocks", func(t *testing.T) {
		p := PreviewBackupRestore(fx.backupDir, HostRestoreContext{
			HasStandaloneNode: true,
			HasMeshState:      true,
			IsControlPlane:    true,
			ClusterID:         fx.ca.ClusterID,
			NodeID:            fx.trust.NodeID,
			NodeName:          fx.trust.NodeName,
			Endpoint:          matchingEP,
			LiveRevokedErr:    "revoked.json missing",
		}, now)
		if !p.Verified || p.SafeToRestore || p.CRLAntiRollback.Safe {
			t.Fatalf("expected LiveRevokedErr to block restore: safe=%t crl=%+v", p.SafeToRestore, p.CRLAntiRollback)
		}
	})

	t.Run("member_node_host_is_different_cluster_conflict", func(t *testing.T) {
		p := PreviewBackupRestore(fx.backupDir, HostRestoreContext{
			HasMeshState:   true,
			IsControlPlane: false,
			ClusterID:      fx.ca.ClusterID,
			NodeID:         fx.entryID,
			NodeName:       "HK01",
		}, now)
		if !p.Verified || p.SafeToRestore || p.HostState != HostStateDifferentClusterConflict {
			t.Fatalf("expected non-CP member host to conflict: %+v", p)
		}
	})

	t.Run("same_cluster_cp_higher_live_spec_gen_warns", func(t *testing.T) {
		p := PreviewBackupRestore(fx.backupDir, HostRestoreContext{
			LiveRoles: roles, LiveRolePins: fx.trust.MemberRoles, LiveTokens: tokens,
			HasStandaloneNode: true,
			HasMeshState:      true,
			IsControlPlane:    true,
			ClusterID:         fx.ca.ClusterID,
			NodeID:            fx.trust.NodeID,
			NodeName:          fx.trust.NodeName,
			Endpoint:          matchingEP,
			LiveRevokedIDs:    []string{fx.revokedID},
			LiveSpecGen:       10,
		}, now)
		if !p.Verified || !p.SafeToRestore || len(p.Warnings) == 0 {
			t.Fatalf("expected spec_gen rollback warning on safe same_cluster_cp preview: safe=%t warnings=%v", p.SafeToRestore, p.Warnings)
		}
	})
}
