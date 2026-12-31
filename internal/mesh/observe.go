package mesh

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	SecurityAuditFile      = "security-audit.jsonl"
	MaxSecurityAuditEvents = 1000
)

var (
	secretURIPattern   = regexp.MustCompile(`(?i)(vless|hysteria2|hy2|socks5?h?|https?)://[^\s"'<>]+`)
	secretUUIDPattern  = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	secretTokenPattern = regexp.MustCompile(`xrayctl-join://[A-Za-z0-9_-]+`)
	secretPEMPattern   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
)

// SanitizeMessage removes any credential-bearing URIs, HTTP(S) secret paths,
// PEM blocks, join tokens, UUIDs, control/ANSI sequences, and explicitly
// provided secrets from diagnostic messages and events.
func SanitizeMessage(msg string, extraSecrets ...string) string {
	out := StripControlChars(msg)
	for _, s := range extraSecrets {
		if len(s) >= 6 {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
			// Also redact normalized base URL if caller passed a full endpoint URL.
			if strings.HasPrefix(strings.ToLower(s), "http://") || strings.HasPrefix(strings.ToLower(s), "https://") {
				if norm := normalizeSubStoreBaseURL(s); len(norm) >= 6 && norm != s {
					out = strings.ReplaceAll(out, norm, "[REDACTED]")
				}
			}
		}
	}
	out = secretPEMPattern.ReplaceAllString(out, "[REDACTED_PEM]")
	out = secretTokenPattern.ReplaceAllString(out, "[REDACTED_JOIN_TOKEN]")
	out = secretURIPattern.ReplaceAllStringFunc(out, func(match string) string {
		scheme, _, _ := strings.Cut(match, "://")
		lowerScheme := strings.ToLower(scheme)
		if lowerScheme == "http" || lowerScheme == "https" {
			if u, err := url.Parse(match); err == nil && u.Host != "" {
				if u.User != nil {
					return lowerScheme + "://[REDACTED]@" + u.Host + "/[REDACTED]"
				}
				if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
					return lowerScheme + "://" + u.Host + "/[REDACTED]"
				}
				return lowerScheme + "://" + u.Host
			}
			return lowerScheme + "://[REDACTED]"
		}
		if strings.Contains(match, "@") || strings.Contains(match, "pbk=") || strings.Contains(match, "auth=") {
			return scheme + "://[REDACTED]"
		}
		return match
	})
	out = secretUUIDPattern.ReplaceAllString(out, "[REDACTED_UUID]")
	return strings.TrimSpace(out)
}

// EventFilter filters events returned by EventLog.Query.
type EventFilter struct {
	NodeName string
	Level    string
	Since    time.Time
}

// EventLog manages a bounded ring log persisted as JSONL (up to MaxEventsRingSize entries).
type EventLog struct {
	mu   sync.Mutex
	path string
	max  int
}

func NewEventLog(path string) *EventLog {
	return &EventLog{path: path, max: MaxEventsRingSize}
}

func (l *EventLog) Append(ev Event, extraSecrets ...string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.Level == "" {
		ev.Level = "info"
	}
	ev.Message = SanitizeMessage(ev.Message, extraSecrets...)
	ev.Reason = StripControlChars(ev.Reason)

	if info, statErr := os.Lstat(l.path); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("事件日志路径 %s 必须为普通文件", l.path)
		}
		// Lock and update existing events.jsonl in place under flock(LOCK_EX)
		// so root, xrayctl-sync, and _xrayctl-mesh synchronize without replacing
		// the inode (preserving ProtectSystem=strict ReadWritePaths bind mounts).
		f, openErr := OpenRegularNoFollow(l.path, os.O_RDWR, 0660)
		if openErr != nil {
			return openErr
		}
		defer f.Close()
		unlockFD, lockErr := FlockFD(f)
		if lockErr != nil {
			return lockErr
		}
		defer unlockFD()

		events, _ := readEventsFromReader(f)
		events = append(events, ev)
		if len(events) > l.max {
			events = events[len(events)-l.max:]
		}
		data := encodeEventsJSONL(events)
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if err := f.Truncate(0); err != nil {
			return err
		}
		if _, err := f.Write(data); err != nil {
			return err
		}
		return f.Sync()
	}

	data := encodeEventsJSONL([]Event{ev})
	return WriteFileAtomic(l.path, data, 0660)
}

func encodeEventsJSONL(events []Event) []byte {
	var b strings.Builder
	for _, item := range events {
		line, err := json.Marshal(item)
		if err != nil {
			continue
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func (l *EventLog) Query(filter EventFilter) ([]Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	events, err := l.readLocked()
	if err != nil {
		return nil, err
	}
	out := make([]Event, 0, len(events))
	for _, ev := range events {
		if filter.NodeName != "" && !strings.EqualFold(ev.NodeName, filter.NodeName) && ev.NodeID != filter.NodeName {
			continue
		}
		if filter.Level != "" && !strings.EqualFold(ev.Level, filter.Level) {
			continue
		}
		if !filter.Since.IsZero() && ev.Timestamp.Before(filter.Since) {
			continue
		}
		out = append(out, ev)
	}
	return out, nil
}

func (l *EventLog) readLocked() ([]Event, error) {
	f, err := OpenRegularNoFollow(l.path, os.O_RDONLY, 0)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	unlockFD, lockErr := FlockFD(f)
	if lockErr == nil {
		defer unlockFD()
	}
	return readEventsFromReader(f)
}

func readEventsFromReader(r io.Reader) ([]Event, error) {
	var events []Event
	scanner := bufio.NewScanner(io.LimitReader(r, MaxMeshStateFileSize))
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev Event
		if json.Unmarshal([]byte(line), &ev) == nil {
			events = append(events, ev)
		}
	}
	return events, scanner.Err()
}

// Reject duplicate decoded keys and case aliases even when Unmarshal accepts them.
// Retain extension fields, including objects, without re-encoding history.
func validAuditFields(dec *json.Decoder, container json.Delim, root bool) bool {
	seen := make(map[string]bool)
	for dec.More() {
		var name string
		if container == '{' {
			token, err := dec.Token()
			key, ok := token.(string)
			if err != nil || !ok || seen[key] {
				return false
			}
			name = key
			seen[key] = true
		}
		value, err := dec.Token()
		if err != nil {
			return false
		}
		if root {
			for _, field := range []string{"timestamp", "level", "type", "node_id", "node_name", "subscription", "reason", "message"} {
				if strings.EqualFold(field, name) {
					if _, ok := value.(string); !ok || name != field {
						return false
					}
					break
				}
			}
		}
		if nested, ok := value.(json.Delim); ok && !validAuditFields(dec, nested, false) {
			return false
		}
	}
	_, err := dec.Token()
	return err == nil && (!root || seen["message"])
}

func validAuditRecord(line []byte, ev *Event) bool {
	if len(line) > 256*1024 || !utf8.Valid(line) || json.Unmarshal(line, ev) != nil ||
		ev.Timestamp.IsZero() || strings.TrimSpace(ev.Type) == "" ||
		(ev.Level != "info" && ev.Level != "warn" && ev.Level != "error") {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	first, err := dec.Token()
	return err == nil && first == json.Delim('{') && validAuditFields(dec, '{', true)
}

// Unlike the best-effort event log, audit history must be valid in full.
// Report only the line number, never the contents of a damaged record.
func decodeSecurityAudit(data []byte) ([]Event, error) {
	var events []Event
	for line := range bytes.Lines(data) {
		var ev Event
		if !validAuditRecord(line, &ev) {
			return nil, fmt.Errorf("安全审计日志第 %d 行无效或超限，请保留原文件并核查", len(events)+1)
		}
		events = append(events, ev)
	}
	return events, nil
}

// AppendSecurityAuditEvent appends a critical security audit event to the
// root-only 0600 file <meshDir>/security-audit.jsonl so unprivileged
// _xrayctl-mesh cannot truncate or forge security audit records.
func AppendSecurityAuditEvent(meshDir string, ev Event, redactSecrets ...string) error {
	if strings.TrimSpace(meshDir) == "" {
		return errors.New("集群目录不能为空")
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	} else {
		ev.Timestamp = ev.Timestamp.UTC()
	}
	if ev.Level == "" {
		ev.Level = "warn"
	}
	ev.Type = StripControlChars(ev.Type)
	ev.NodeID = StripControlChars(ev.NodeID)
	ev.NodeName = StripControlChars(ev.NodeName)
	ev.Subscription = StripControlChars(ev.Subscription)
	ev.Reason = StripControlChars(ev.Reason)
	ev.Message = SanitizeMessage(ev.Message, redactSecrets...)

	unlock, err := LockFile(filepath.Join(meshDir, "security-audit.lock"), 0600)
	if err != nil {
		return err
	}
	defer unlock()

	auditPath := filepath.Join(meshDir, SecurityAuditFile)
	data, err := ReadPrivateFileSafe(auditPath, MaxMeshStateFileSize)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("编码安全审计事件失败：%w", err)
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	data = append(data, line...)
	data = append(data, '\n')
	events, err := decodeSecurityAudit(data)
	if err != nil {
		return err
	}
	// Validate before rotation and keep retained records byte-for-byte.
	for i := MaxSecurityAuditEvents; i < len(events); i++ {
		_, data, _ = bytes.Cut(data, []byte{'\n'})
	}
	if len(data) > MaxMeshStateFileSize {
		return errors.New("安全审计日志超过大小限制，请保留原文件并核查")
	}
	return WriteFileAtomic(auditPath, data, 0600)
}

// ReadSecurityAuditEvents reads critical security audit events from the
// root-only 0600 <meshDir>/security-audit.jsonl file. When limit > 0, at most
// the most recent limit events are returned.
func ReadSecurityAuditEvents(meshDir string, limit int) ([]Event, error) {
	if strings.TrimSpace(meshDir) == "" {
		return nil, errors.New("集群目录不能为空")
	}
	auditPath := filepath.Join(meshDir, SecurityAuditFile)
	data, err := ReadPrivateFileSafe(auditPath, MaxMeshStateFileSize)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	events, err := decodeSecurityAudit(data)
	if err != nil {
		return nil, err
	}
	if limit > 0 && len(events) > limit {
		events = events[len(events)-limit:]
	}
	return events, nil
}

// Count only accepted heartbeats against the same node target, never reads
// of the rollout or changes to the global generation. Old agents cannot
// report a digest rejection, so distinguish lack of receipt from rejection.
const receiptThreshold = 3

func (r *ClusterNodeRecord) trackTargetReceipt() {
	gen := r.DesiredSpec.DesiredGen
	if r.UnseenGen != gen || r.LeaseState != LeaseReady {
		r.UnseenHeartbeats, r.DigestFailures = 0, 0
	}
	if r.IsControlPlane || r.Status.SeenGen >= gen || r.Status.AppliedGen >= gen {
		r.UnseenGen, r.UnseenHeartbeats, r.DigestFailures = 0, 0, 0
		return
	}
	r.UnseenGen = gen
	// The first response may be the first delivery of this target.
	if r.UnseenHeartbeats <= receiptThreshold {
		r.UnseenHeartbeats++
	}
	if r.Status.RejectedDigestGen != gen {
		r.DigestFailures = 0
	} else if r.DigestFailures < receiptThreshold {
		r.DigestFailures++
	}
}

func (r ClusterNodeRecord) TargetWarning() string {
	gen := r.DesiredSpec.DesiredGen
	if r.IsControlPlane || r.LeaseState != LeaseReady || r.UnseenGen != gen ||
		r.Status.SeenGen >= gen || r.Status.AppliedGen >= gen {
		return ""
	}
	if r.DigestFailures >= receiptThreshold {
		return "spec_digest_mismatch"
	}
	if r.UnseenHeartbeats > receiptThreshold {
		return "spec_not_acknowledged"
	}
	return ""
}

func (s NodeStatus) AgentMismatch() bool {
	cli, agent := s.Software.Validated(), s.AgentSoftware.Validated()
	different := func(a, b string) bool {
		return a != "" && b != "" && a != "unknown" && b != "unknown" && a != b
	}
	return s.AgentBinaryChanged || different(cli.Version, agent.Version) ||
		different(cli.BuildNumber, agent.BuildNumber) || different(cli.GitCommit, agent.GitCommit)
}

// EvaluateNodePhase determines the canonical 6-state convergence phase from
// lease state, desired vs applied generation/hash, and reported conditions.
func EvaluateNodePhase(rec ClusterNodeRecord) SyncPhase {
	if rec.LeaseState == LeaseOffline || rec.LeaseState == LeaseRemoved {
		return PhaseOffline
	}
	if rec.Status.SyncPhase == PhaseFailed {
		return PhaseFailed
	}
	if rec.Status.SyncPhase == PhaseApplying {
		return PhaseApplying
	}
	if rec.Status.SyncPhase == PhaseDegraded || rec.LeaseState == LeaseSuspect {
		return PhaseDegraded
	}
	desired := rec.DesiredSpec
	if rec.Status.SyncPhase != PhaseConverged || desired.DesiredHash == "" ||
		rec.Status.AppliedGen != desired.DesiredGen || rec.Status.AppliedHash != desired.DesiredHash {
		return PhasePending
	}
	for _, c := range rec.Status.Conditions {
		if c.Status == "fail" || c.Status == "warn" {
			return PhaseDegraded
		}
	}
	return PhaseConverged
}

// ConditionInput gathers sanitized facts for generating the 6 standard node Conditions.
type ConditionInput struct {
	Now              time.Time
	LeaseState       LeaseState
	HeartbeatAge     time.Duration
	CertExpiresAt    time.Time
	DesiredGen       uint64
	DesiredHash      string
	SeenGen          uint64
	AppliedGen       uint64
	AppliedHash      string
	SpecReason       string
	SpecMessage      string
	VLESSPort        int
	VLESSListening   bool
	Hy2Desired       bool
	Hy2Enabled       bool
	Hy2Port          int
	Hy2Listening     bool
	Hy2ExpiresAt     time.Time
	Hy2FallbackPort  int
	Hy2Frozen        bool
	UpstreamsDesired int
	UpstreamsReady   int
	UpstreamIssues   []string
	LocalHealthOK    bool
	LocalHealthMsg   string
	PublishedCount   int
	NoProxy          bool
}

// BuildConditions produces the 6 sanitized health Conditions defined in Section 7.2.
func BuildConditions(in ConditionInput) []Condition {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// 1. LeaseHealthy
	leaseCond := Condition{Type: "LeaseHealthy", Status: "pass", UpdatedAt: now}
	switch in.LeaseState {
	case LeaseOffline, LeaseRemoved:
		leaseCond.Status = "fail"
		leaseCond.Reason = "heartbeat_timeout"
		leaseCond.Message = "心跳超时，节点已离线"
	case LeaseSuspect:
		leaseCond.Status = "warn"
		leaseCond.Reason = "heartbeat_missed"
		leaseCond.Message = fmt.Sprintf("心跳延迟 %s，处于 Suspect 观察期", in.HeartbeatAge.Round(time.Second))
	default:
		msg := "心跳正常"
		if !in.CertExpiresAt.IsZero() {
			days := int(in.CertExpiresAt.Sub(now).Hours() / 24)
			if days <= 0 {
				leaseCond.Status = "fail"
				leaseCond.Reason = "cert_expired"
				msg = "mTLS 节点证书已过期"
			} else if days <= 30 {
				leaseCond.Status = "warn"
				leaseCond.Reason = "cert_expiring"
				msg = fmt.Sprintf("心跳正常 · mTLS 证书剩余 %d 天（待自动续签）", days)
			} else {
				msg = fmt.Sprintf("心跳正常 · mTLS 证书剩余 %d 天", days)
			}
		}
		leaseCond.Message = msg
	}

	// 2. SpecConverged
	specCond := Condition{Type: "SpecConverged", Status: "pass", UpdatedAt: now}
	if in.DesiredGen == 0 && in.DesiredHash == "" {
		specCond.Status = "skipped"
		specCond.Reason = "no_spec"
		specCond.Message = "尚未下发 ClusterSpec"
	} else if in.AppliedGen == in.DesiredGen && in.DesiredHash != "" && in.AppliedHash == in.DesiredHash {
		specCond.Reason = "converged"
		specCond.Message = fmt.Sprintf("applied_gen=%d 与 desired_gen=%d 已对齐", in.AppliedGen, in.DesiredGen)
		if in.SpecReason != "" && in.SpecReason != "converged" {
			specCond.Status = "warn"
			specCond.Reason = in.SpecReason
			specCond.Message = SanitizeMessage(in.SpecMessage)
		}
	} else {
		specCond.Status = "fail"
		if in.SpecReason == "cooldown" || in.SpecReason == "pending_tx" || in.SpecReason == "lock_busy" || in.SpecReason == "pending" {
			specCond.Status = "warn"
		}
		specCond.Reason = in.SpecReason
		if specCond.Reason == "" {
			specCond.Reason = "pending"
		}
		specCond.Message = SanitizeMessage(in.SpecMessage)
		if specCond.Message == "" {
			specCond.Message = fmt.Sprintf("期望 gen=%d，当前已生效 gen=%d (seen=%d)", in.DesiredGen, in.AppliedGen, in.SeenGen)
		}
	}

	// 3. ProtocolsReady
	protoCond := Condition{Type: "ProtocolsReady", Status: "pass", UpdatedAt: now}
	var parts []string
	if in.VLESSPort > 0 {
		state := "listening"
		if !in.VLESSListening {
			state = "not_listening"
			protoCond.Status = "fail"
			protoCond.Reason = "vless_not_listening"
		}
		parts = append(parts, fmt.Sprintf("vless: %d/tcp %s", in.VLESSPort, state))
	}
	if in.Hy2Desired || in.Hy2Enabled {
		switch {
		case in.Hy2Frozen && in.Hy2Desired != in.Hy2Enabled:
			protoCond.Status = "warn"
			protoCond.Reason = "frozen_protocols"
			parts = append(parts, "hy2: 已冻结本机协议变更")
		case in.Hy2Enabled:
			state := "listening"
			if !in.Hy2Listening {
				state = "not_listening"
				protoCond.Status = "fail"
				protoCond.Reason = "hy2_not_listening"
			}
			extra := ""
			if !in.Hy2ExpiresAt.IsZero() {
				days := int(in.Hy2ExpiresAt.Sub(now).Hours() / 24)
				extra = fmt.Sprintf(" expires=%dd", days)
			}
			if in.Hy2FallbackPort > 0 {
				if protoCond.Status == "pass" {
					protoCond.Status = "warn"
					protoCond.Reason = fmt.Sprintf("udp_port_fallback=%d", in.Hy2FallbackPort)
				}
				extra += fmt.Sprintf(" udp_port_fallback=%d", in.Hy2FallbackPort)
			}
			parts = append(parts, fmt.Sprintf("hy2: %d/udp %s%s", in.Hy2Port, state, extra))
		case in.Hy2Desired && !in.Hy2Enabled:
			protoCond.Status = "warn"
			protoCond.Reason = "hy2_pending"
			parts = append(parts, "hy2: 待派生启用")
		}
	}
	protoCond.Message = strings.Join(parts, " · ")
	if protoCond.Message == "" {
		protoCond.Message = "无启用业务协议"
	}

	// 4. UpstreamsReady
	upCond := Condition{Type: "UpstreamsReady", Status: "pass", UpdatedAt: now}
	if in.UpstreamsDesired == 0 && len(in.UpstreamIssues) == 0 {
		upCond.Message = "0/0（无需挂载集群上游）"
	} else {
		upCond.Message = fmt.Sprintf("%d/%d 就绪", in.UpstreamsReady, in.UpstreamsDesired)
		if len(in.UpstreamIssues) > 0 {
			upCond.Status = "warn"
			if in.UpstreamsReady == 0 && in.UpstreamsDesired > 0 {
				upCond.Status = "fail"
			}
			upCond.Reason = "upstream_degraded"
			sanitized := make([]string, 0, len(in.UpstreamIssues))
			for _, issue := range in.UpstreamIssues {
				sanitized = append(sanitized, SanitizeMessage(issue))
			}
			upCond.Message += " · " + strings.Join(sanitized, "; ")
		} else if in.UpstreamsReady < in.UpstreamsDesired {
			upCond.Status = "warn"
			upCond.Reason = "upstreams_pending"
		}
	}

	// 5. LocalHealth
	healthCond := Condition{Type: "LocalHealth", Status: "pass", UpdatedAt: now, Message: "systemd 与 firewalld 状态正常"}
	if !in.LocalHealthOK {
		healthCond.Status = "fail"
		healthCond.Reason = "local_health_failed"
		healthCond.Message = SanitizeMessage(in.LocalHealthMsg)
		if healthCond.Message == "" {
			healthCond.Message = "本机服务或防火墙检查未通过"
		}
	}

	// 6. SubscriptionPublished
	pubCond := Condition{Type: "SubscriptionPublished", Status: "pass", UpdatedAt: now}
	if in.NoProxy {
		pubCond.Status = "skipped"
		pubCond.Reason = "control_plane_only"
		pubCond.Message = "纯控制机（role=none），不发布代理线路"
	} else {
		pubCond.Message = fmt.Sprintf("已验证并上报 %d 条有效线路", in.PublishedCount)
	}

	return []Condition{leaseCond, specCond, protoCond, upCond, healthCond, pubCond}
}

// --- Rollout status summary ---

// SubPublishState explicitly distinguishes local snapshot state from remote
// Sub-Store publish verification status (SEC-07).
type SubPublishState string

const (
	SubStateLocalOnly  SubPublishState = "LocalOnly"
	SubStatePending    SubPublishState = "Pending"
	SubStatePublishing SubPublishState = "Publishing"
	SubStateVerified   SubPublishState = "Verified"
	SubStateHeld       SubPublishState = "Held"
	SubStateFailed     SubPublishState = "Failed"
	SubStateDisabled   SubPublishState = "Disabled"
)

type SubPushMeta struct {
	Retirements          []RemoteRetirement  `json:"retirements,omitempty"`
	StaticTargetID       string              `json:"static_target_id,omitempty"`
	HasClusterStatic     bool                `json:"has_cluster_static,omitempty"`
	Subscription         string              `json:"subscription"`
	Format               string              `json:"format"`
	SubRevision          string              `json:"sub_revision"`
	SpecDigest           string              `json:"spec_digest,omitempty"`
	State                SubPublishState     `json:"state,omitempty"`
	RemoteEnabled        bool                `json:"remote_enabled,omitempty"`
	TargetID             string              `json:"target_id,omitempty"`
	LastPushedRev        string              `json:"last_pushed_rev,omitempty"`
	LastPushedTargetID   string              `json:"last_pushed_target_id,omitempty"`
	LastPushedSpecDigest string              `json:"last_pushed_spec_digest,omitempty"`
	LastPushedRouteCount int                 `json:"last_pushed_route_count,omitempty"`
	LastPushedRoutes     []SubPushedRouteRef `json:"last_pushed_routes,omitempty"`
	LastPushAt           time.Time           `json:"last_push_at,omitempty"`
	LastError            string              `json:"last_error,omitempty"`
	RouteCount           int                 `json:"route_count"`
	DesiredCount         int                 `json:"desired_count"`
	MissingRoutes        []string            `json:"missing_routes,omitempty"`
	EmptyGuarded         bool                `json:"empty_guarded,omitempty"`
	LastGuard            *SubGuardEvaluation `json:"last_guard,omitempty"`
}

// VerifiedFor binds the last confirmed push to this content and destination.
// A guarded empty result additionally needs evidence of an intentional clear.
func (m SubPushMeta) VerifiedFor(agg AggregatedSubscription, targetID string) bool {
	if m.State != SubStateVerified || targetID == "" || m.TargetID != targetID || m.LastPushedTargetID != targetID ||
		agg.SubRevision == "" || m.SubRevision != agg.SubRevision || m.LastPushedRev != agg.SubRevision {
		return false
	}
	if !agg.EmptyGuard || len(agg.Routes) > 0 {
		return true
	}
	return m.LastPushedRouteCount == 0 && m.LastGuard != nil && m.LastGuard.OutputCount == 0 &&
		(m.LastGuard.Decision == GuardDecisionBypassRevocation || m.LastGuard.Decision == GuardDecisionBypassForce)
}

type RolloutNodeRow struct {
	AgentSoftware      SoftwareVersion `json:"agent_software,omitzero"`
	AgentMismatch      bool            `json:"agent_mismatch,omitempty"`
	TargetWarning      string          `json:"target_warning,omitempty"`
	StaticPurgePending bool            `json:"static_purge_pending,omitempty"`
	Software           SoftwareVersion `json:"software,omitzero"`
	LastHeartbeat      time.Time       `json:"last_heartbeat,omitzero"`
	UptimeSeconds      int64           `json:"uptime_seconds,omitempty"`
	CertExpiresAt      time.Time       `json:"cert_expires_at,omitzero"`
	NodeName           string          `json:"node_name"`
	NodeID             string          `json:"node_id"`
	Host               string          `json:"host,omitempty"`
	Region             string          `json:"region,omitempty"`
	Role               string          `json:"role"`
	LeaseState         LeaseState      `json:"lease_state"`
	Drained            bool            `json:"drained,omitempty"`
	Protocols          []string        `json:"protocols"`
	DesiredGen         uint64          `json:"desired_gen"`
	SeenGen            uint64          `json:"seen_gen"`
	AppliedGen         uint64          `json:"applied_gen"`
	UpstreamsReady     string          `json:"upstreams_ready"`
	StaticAssigned     int             `json:"static_assigned,omitempty"`
	StaticReady        int             `json:"static_ready,omitempty"`
	Phase              SyncPhase       `json:"phase"`
	Issue              string          `json:"issue,omitempty"`
}

type RolloutSubRow struct {
	Name               string           `json:"name"`
	Enabled            bool             `json:"enabled"`
	Format             string           `json:"format"`
	Desired            int              `json:"desired"`
	Published          int              `json:"published"`
	Available          int              `json:"available,omitempty"`
	ReferenceCount     int              `json:"reference_count,omitempty"`
	Missing            []string         `json:"missing,omitempty"`
	SubRevision        string           `json:"sub_revision,omitempty"`
	LastPushedRev      string           `json:"last_pushed_rev,omitempty"`
	TargetID           string           `json:"target_id,omitempty"`
	LastPushedTargetID string           `json:"last_pushed_target_id,omitempty"`
	RemoteEnabled      bool             `json:"remote_enabled,omitempty"`
	PublishState       SubPublishState  `json:"publish_state"`
	Synced             bool             `json:"synced"`
	GuardDecision      SubGuardDecision `json:"guard_decision,omitempty"`
	GuardReason        string           `json:"guard_reason,omitempty"`
	GuardMessage       string           `json:"guard_message,omitempty"`
	SnapshotSynced     *bool            `json:"snapshot_synced,omitempty"`
	LastError          string           `json:"last_error,omitempty"`
}

type RolloutSummary struct {
	SecurityCleanup   string             `json:"security_cleanup"`
	RemoteRetirements []RemoteRetirement `json:"remote_retirements,omitempty"`
	StaticCleanup     []StaticCleanup    `json:"static_cleanup,omitempty"`
	ClusterID         string             `json:"cluster_id"`
	DesiredGen        uint64             `json:"desired_gen"`
	Converged         bool               `json:"converged"`
	TotalNodes        int                `json:"total_nodes"`
	ConvergedCnt      int                `json:"converged_nodes"`
	PendingCnt        int                `json:"pending_nodes"`
	ApplyingCnt       int                `json:"applying_nodes"`
	DegradedCnt       int                `json:"degraded_nodes"`
	FailedCnt         int                `json:"failed_nodes"`
	OfflineCnt        int                `json:"offline_nodes"`
	Nodes             []RolloutNodeRow   `json:"nodes"`
	Subscriptions     []RolloutSubRow    `json:"subscriptions"`
}

// RolloutSummaryOptions supplies control-plane context independent of
// subscriptions/meta.json so missing or corrupted push metadata can never
// downgrade remote subscriptions into LocalOnly / Converged=true (SEC-07).
type RolloutSummaryOptions struct {
	RemoteSubStoreRequired bool
	SubMetaErr             error
	GuardErr               error
	Guards                 map[string]SubGuardEvaluation
	SnapshotSynced         map[string]bool
}

// BuildRolloutSummary computes cluster-wide convergence and per-subscription coverage gaps.
func BuildRolloutSummary(compiled CompiledCluster, records []ClusterNodeRecord, subMeta map[string]SubPushMeta) RolloutSummary {
	return BuildRolloutSummaryWithOptions(compiled, records, subMeta, RolloutSummaryOptions{})
}

// BuildRolloutSummaryWithOptions computes cluster-wide convergence using both
// subscription push metadata and independent effective Sub-Store configuration.
func BuildRolloutSummaryWithOptions(compiled CompiledCluster, records []ClusterNodeRecord, subMeta map[string]SubPushMeta, opts RolloutSummaryOptions) RolloutSummary {
	summary := RolloutSummary{
		ClusterID:     compiled.ClusterID,
		DesiredGen:    compiled.DesiredGen,
		Converged:     true,
		Nodes:         make([]RolloutNodeRow, 0, len(records)),
		Subscriptions: make([]RolloutSubRow, 0, len(compiled.SubOrder)),
	}
	sorted := slices.Clone(records)
	slices.SortFunc(sorted, func(a, b ClusterNodeRecord) int {
		return strings.Compare(a.NodeName, b.NodeName)
	})

	for _, rec := range sorted {
		phase := EvaluateNodePhase(rec)
		summary.TotalNodes++
		switch phase {
		case PhaseConverged:
			summary.ConvergedCnt++
		case PhasePending:
			summary.PendingCnt++
			summary.Converged = false
		case PhaseApplying:
			summary.ApplyingCnt++
			summary.Converged = false
		case PhaseDegraded:
			summary.DegradedCnt++
			summary.Converged = false
		case PhaseFailed:
			summary.FailedCnt++
			summary.Converged = false
		case PhaseOffline:
			summary.OfflineCnt++
			summary.Converged = false
		}
		protos := []string{ProtoVLESS}
		if rec.Status.Hy2Enabled {
			protos = append(protos, ProtoHy2)
		}
		if rec.Role == RoleNone {
			protos = nil
		}
		readyUps := 0
		readyStatic := make(map[string]bool)
		for _, pr := range rec.Status.PublishedRoutes {
			if pr.ExitKind == "mesh" && pr.EntryProtocol == ProtoVLESS {
				readyUps++
			}
			if pr.ExitKind == ClusterStatic && pr.EntryNodeID == rec.NodeID && (rec.LeaseState == LeaseReady || rec.LeaseState == LeaseSuspect) {
				want, ok := rec.DesiredSpec.StaticTarget(pr.ExitKey)
				if ok && want.Grant == pr.StaticGrant && want.SecretRef == pr.StaticRef && want.Protocol == pr.ExitProtocol {
					readyStatic[pr.ExitKey] = true
				}
			}
		}
		issue := rec.Status.SyncError
		if issue == "" {
			for _, c := range rec.Status.Conditions {
				if c.Status == "fail" || c.Status == "warn" {
					issue = c.Reason + ": " + c.Message
					break
				}
			}
		}
		summary.Nodes = append(summary.Nodes, RolloutNodeRow{
			AgentSoftware:      rec.Status.AgentSoftware.Validated(),
			AgentMismatch:      rec.Status.AgentMismatch(),
			TargetWarning:      rec.TargetWarning(),
			Software:           rec.Status.Software.Validated(),
			LastHeartbeat:      rec.LastHeartbeat,
			UptimeSeconds:      rec.Status.UptimeSeconds,
			CertExpiresAt:      rec.Status.CertExpiresAt,
			NodeName:           rec.NodeName,
			NodeID:             rec.NodeID,
			Host:               rec.Status.Host,
			Region:             rec.Region,
			Role:               rec.Role,
			LeaseState:         rec.LeaseState,
			Drained:            rec.MaintenanceDrain,
			Protocols:          protos,
			DesiredGen:         rec.DesiredSpec.DesiredGen,
			SeenGen:            rec.Status.SeenGen,
			AppliedGen:         rec.Status.AppliedGen,
			UpstreamsReady:     fmt.Sprintf("%d/%d", readyUps+len(readyStatic), len(rec.DesiredSpec.Upstreams)+len(rec.DesiredSpec.StaticUpstreams)),
			StaticAssigned:     len(rec.DesiredSpec.StaticUpstreams),
			StaticPurgePending: rec.Status.StaticPurgePending,
			StaticReady:        len(readyStatic),
			Phase:              phase,
			Issue:              SanitizeMessage(issue),
		})
	}

	for _, name := range compiled.SubOrder {
		csub := compiled.Subscriptions[name]
		meta, hasMeta := subMeta[name]
		row := RolloutSubRow{
			Name:               name,
			Enabled:            csub.Spec.IsEnabled(),
			Format:             csub.Spec.Format,
			Desired:            len(csub.DesiredRoutes),
			LastPushedRev:      meta.LastPushedRev,
			TargetID:           meta.TargetID,
			LastPushedTargetID: meta.LastPushedTargetID,
			RemoteEnabled:      meta.RemoteEnabled,
			LastError:          SanitizeMessage(meta.LastError),
		}
		if !csub.Spec.IsEnabled() {
			row.PublishState = SubStateDisabled
			row.Synced = true
			summary.Subscriptions = append(summary.Subscriptions, row)
			continue
		}
		// A heartbeat can change the content before the next publisher run.
		// Compare the same rendered, deduplicated slice that Push would send.
		agg, aggErr := AggregateSubscription(csub, records)
		row.SubRevision = agg.SubRevision
		row.Published = len(agg.Routes)
		row.Available = len(agg.Routes)
		row.Missing = agg.MissingRoutes
		guard, hasGuard := opts.Guards[name]
		if hasGuard {
			row.Available = guard.AvailableCount
			row.ReferenceCount = guard.ReferenceCount
			row.GuardDecision = guard.Decision
			row.GuardReason = guard.Reason
			row.GuardMessage = SanitizeMessage(guard.Message)
		} else if meta.LastGuard != nil && meta.SubRevision == agg.SubRevision {
			row.Available = meta.LastGuard.AvailableCount
			row.ReferenceCount = meta.LastGuard.ReferenceCount
			row.GuardDecision = meta.LastGuard.Decision
			row.GuardReason = meta.LastGuard.Reason
			row.GuardMessage = SanitizeMessage(meta.LastGuard.Message)
		}
		if snapOK, hasSnap := opts.SnapshotSynced[name]; hasSnap {
			v := snapOK
			row.SnapshotSynced = &v
		}

		// Determine explicit PublishState and Synced consistently (SEC-07).
		// Remote requirement is derived independently from effective cluster
		// configuration as well as metadata so missing/corrupted meta.json can
		// never downgrade remote subscriptions into LocalOnly / Converged=true.
		explicitCreds := strings.TrimSpace(compiled.SubStore.CredentialsFile) != "" &&
			strings.TrimSpace(compiled.SubStore.CredentialsFile) != DefaultCredsFile
		remoteRequired := opts.RemoteSubStoreRequired || explicitCreds ||
			meta.RemoteEnabled || meta.TargetID != "" || meta.LastPushedRev != "" ||
			meta.State == SubStateVerified || meta.State == SubStatePublishing || meta.State == SubStateFailed || meta.State == SubStateHeld
		row.RemoteEnabled = remoteRequired
		alreadyVerifiedCurrent := remoteRequired && hasMeta && meta.VerifiedFor(agg, meta.TargetID)
		if alreadyVerifiedCurrent && meta.LastGuard != nil &&
			(meta.LastGuard.Decision == GuardDecisionBypassForce || meta.LastGuard.Decision == GuardDecisionBypassRevocation) {
			row.GuardDecision = meta.LastGuard.Decision
			row.GuardReason = meta.LastGuard.Reason
			row.GuardMessage = SanitizeMessage(meta.LastGuard.Message)
		}
		liveHeld := remoteRequired && !alreadyVerifiedCurrent && ((hasGuard && guard.Decision == GuardDecisionHold) || (meta.State == SubStateHeld && meta.SubRevision == agg.SubRevision && !hasGuard))

		switch {
		case opts.SubMetaErr != nil:
			row.PublishState = SubStateFailed
			row.Synced = false
			row.LastError = SanitizeMessage(fmt.Sprintf("订阅同步元数据读取或解析失败：%v", opts.SubMetaErr))
		case opts.GuardErr != nil:
			row.PublishState = SubStateFailed
			row.LastError = SanitizeMessage(fmt.Sprintf("订阅发布保护评估失败：%v", opts.GuardErr))
		case aggErr != nil:
			row.PublishState = SubStateFailed
			row.LastError = "无法聚合当前订阅线路"
		case liveHeld:
			row.PublishState = SubStateHeld
			row.Synced = false
			row.LastError = ""
		case meta.State == SubStateFailed || (meta.State != SubStateHeld && meta.LastError != ""):
			row.PublishState = SubStateFailed
			row.Synced = false
		case len(row.Missing) > 0:
			row.PublishState = SubStatePending
			row.Synced = false
		case remoteRequired:
			if !hasMeta {
				row.PublishState = SubStatePending
				row.Synced = false
			} else if meta.State == SubStatePublishing {
				row.PublishState = SubStatePublishing
				row.Synced = false
			} else if alreadyVerifiedCurrent {
				row.PublishState = SubStateVerified
				row.Synced = true
			} else {
				row.PublishState = SubStatePending
				row.Synced = false
			}
		default:
			if hasMeta && (meta.State != SubStateLocalOnly || meta.SubRevision != agg.SubRevision) {
				row.PublishState = SubStatePending
				row.Synced = false
			} else {
				row.PublishState = SubStateLocalOnly
				row.Synced = true
			}
		}

		// Cluster-wide convergence MUST include every enabled subscription's sync status.
		if !row.Synced {
			summary.Converged = false
		}
		summary.Subscriptions = append(summary.Subscriptions, row)
	}
	return summary
}
