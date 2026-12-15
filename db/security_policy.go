package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Runtime policy settings, stored in the existing settings KV table.
const (
	settingReadOnlyMode      = "sec_read_only_mode"
	settingFailClosed        = "sec_fail_closed"
	settingRiskEngineEnabled = "sec_risk_engine_enabled"
	settingEgressMode        = "sec_egress_mode"
	settingEgressAllow       = "sec_egress_allow"
	settingEmergencyStop     = "sec_emergency_stop"
	settingSessionEpoch      = "sec_session_epoch"
)

// RuntimePolicy is the operator-facing configuration of the Phase 2 guard.
type RuntimePolicy struct {
	// ReadOnlyMode forbids any shell/write tool from running. Used for the first
	// contact with an unknown target.
	ReadOnlyMode bool `json:"read_only_mode"`
	// FailClosed makes a broken assessment refuse the call instead of allowing it.
	// Default true: the task book requires high-risk actions to fail closed.
	FailClosed bool `json:"fail_closed"`
	// RiskEngineEnabled turns the signal-based assessment on.
	RiskEngineEnabled bool `json:"risk_engine_enabled"`
	// EgressMode is "off" (record only) or "enforce" (refuse unlisted hosts).
	EgressMode string `json:"egress_mode"`
	// EgressAllow is the comma/newline separated allowlist: exact hosts,
	// .suffix, CIDR, or "*".
	EgressAllow string `json:"egress_allow"`
	// EmergencyStop freezes every tool call and pauses running tasks. It is the
	// kill switch: the guard reads it on each call, so it takes effect without a
	// restart.
	EmergencyStop bool `json:"emergency_stop"`
	// SessionEpoch invalidates every session issued before the value changed.
	SessionEpoch int64 `json:"session_epoch"`
}

func (d *DB) GetRuntimePolicy() RuntimePolicy {
	p := RuntimePolicy{
		ReadOnlyMode:      d.GetBool(settingReadOnlyMode, false),
		FailClosed:        d.GetBool(settingFailClosed, true),
		RiskEngineEnabled: d.GetBool(settingRiskEngineEnabled, true),
		EgressMode:        d.GetSettingString(settingEgressMode, "off"),
		EgressAllow:       d.GetSettingString(settingEgressAllow, ""),
		EmergencyStop:     d.GetBool(settingEmergencyStop, false),
		SessionEpoch:      d.GetInt64(settingSessionEpoch, 1),
	}
	if p.EgressMode != "enforce" {
		p.EgressMode = "off"
	}
	return p
}

// GetSettingString returns the raw setting or def when unset.
func (d *DB) GetSettingString(key, def string) string {
	v, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	return v
}

func (d *DB) SetRuntimePolicy(p RuntimePolicy) error {
	for key, val := range map[string]bool{
		settingReadOnlyMode:      p.ReadOnlyMode,
		settingFailClosed:        p.FailClosed,
		settingRiskEngineEnabled: p.RiskEngineEnabled,
	} {
		if err := d.SetSetting(key, boolString(val)); err != nil {
			return err
		}
	}
	mode := p.EgressMode
	if mode != "enforce" {
		mode = "off"
	}
	if err := d.SetSetting(settingEgressMode, mode); err != nil {
		return err
	}
	if err := d.SetSetting(settingEgressAllow, p.EgressAllow); err != nil {
		return err
	}
	return d.SetBool(settingEmergencyStop, p.EmergencyStop)
}

// GetInt64 returns an integer setting, or def when unset/unparseable.
func (d *DB) GetInt64(key string, def int64) int64 {
	v, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return def
	}
	return n
}

// SessionEpoch returns the current revocation counter.
func (d *DB) SessionEpoch() int64 { return d.GetInt64(settingSessionEpoch, 1) }

// BumpSessionEpoch revokes every token issued so far: tokens carry the epoch
// they were minted under, and identityForToken rejects a stale value.
func (d *DB) BumpSessionEpoch() (int64, error) {
	next := d.SessionEpoch() + 1
	if err := d.SetSetting(settingSessionEpoch, strconv.FormatInt(next, 10)); err != nil {
		return 0, err
	}
	return next, nil
}

func boolString(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

// PolicyDecision is one recorded assessment.
type PolicyDecision struct {
	ID            int64           `json:"id"`
	TaskID        string          `json:"task_id"`
	AgentName     string          `json:"agent_name"`
	ToolName      string          `json:"tool_name"`
	RiskLevel     string          `json:"risk_level"`
	Confidence    float64         `json:"confidence"`
	Decision      string          `json:"decision"`
	Reason        string          `json:"reason"`
	Signals       json.RawMessage `json:"signals"`
	InputDigest   string          `json:"input_digest"`
	PolicyVersion string          `json:"policy_version"`
	CreatedAt     time.Time       `json:"created_at"`
}

// RecordPolicyDecision persists one assessment. Signals are stored verbatim so
// the UI can explain why a call was stopped.
func (d *DB) RecordPolicyDecision(dec PolicyDecision) (int64, error) {
	signals := dec.Signals
	if len(signals) == 0 {
		signals = json.RawMessage("[]")
	}
	if !json.Valid(signals) {
		return 0, fmt.Errorf("policy decision signals are not valid JSON")
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO sec_policy_decisions(tenant_id, task_id, agent_name, tool_name, risk_level,
                                 confidence, decision, reason, signals, input_digest, policy_version)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
RETURNING id`,
		DefaultTenant, dec.TaskID, dec.AgentName, dec.ToolName, dec.RiskLevel,
		dec.Confidence, dec.Decision, dec.Reason, []byte(signals), dec.InputDigest, dec.PolicyVersion).
		Scan(&id)
	return id, err
}

// PolicyDecisionFilter narrows the decision log.
type PolicyDecisionFilter struct {
	TaskID string
	// MinRisk filters to risk_level at or above this value ("" = no filter).
	MinRisk string
	Limit   int
}

var riskOrder = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// ListPolicyDecisions returns newest first.
func (d *DB) ListPolicyDecisions(f PolicyDecisionFilter) ([]*PolicyDecision, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `
SELECT id, task_id, agent_name, tool_name, risk_level, confidence, decision, reason,
       signals, input_digest, policy_version, created_at
FROM sec_policy_decisions WHERE tenant_id=$1`
	args := []any{DefaultTenant}
	if strings.TrimSpace(f.TaskID) != "" {
		args = append(args, strings.TrimSpace(f.TaskID))
		query += fmt.Sprintf(" AND task_id=$%d", len(args))
	}
	if level, ok := riskOrder[strings.ToLower(f.MinRisk)]; ok {
		levels := make([]string, 0, 4)
		for name, order := range riskOrder {
			if order >= level {
				levels = append(levels, name)
			}
		}
		args = append(args, levels)
		query += fmt.Sprintf(" AND risk_level = ANY($%d)", len(args))
	}
	query += fmt.Sprintf(" ORDER BY id DESC LIMIT %d", limit)

	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*PolicyDecision{}
	for rows.Next() {
		var p PolicyDecision
		var signals []byte
		if err := rows.Scan(&p.ID, &p.TaskID, &p.AgentName, &p.ToolName, &p.RiskLevel,
			&p.Confidence, &p.Decision, &p.Reason, &signals, &p.InputDigest,
			&p.PolicyVersion, &p.CreatedAt); err != nil {
			return nil, err
		}
		p.Signals = json.RawMessage(signals)
		out = append(out, &p)
	}
	return out, rows.Err()
}

// RiskSummary aggregates the decision log for the security dashboard.
type RiskSummary struct {
	Total    int            `json:"total"`
	ByLevel  map[string]int `json:"by_level"`
	ByAction map[string]int `json:"by_action"`
}

func (d *DB) PolicyDecisionSummary() (RiskSummary, error) {
	s := RiskSummary{ByLevel: map[string]int{}, ByAction: map[string]int{}}
	rows, err := d.Query(`
SELECT risk_level, decision, count(*) FROM sec_policy_decisions
WHERE tenant_id=$1 GROUP BY risk_level, decision`, DefaultTenant)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	for rows.Next() {
		var level, action string
		var n int
		if err := rows.Scan(&level, &action, &n); err != nil {
			return s, err
		}
		s.Total += n
		s.ByLevel[level] += n
		s.ByAction[action] += n
	}
	return s, rows.Err()
}

// ActiveIndicators returns the normalized values of non-expired indicators for
// the given type, used by the runtime matcher.
func (d *DB) ActiveIndicators(kind string) ([]string, error) {
	withTags, err := d.ActiveIndicatorsWithTags(kind)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(withTags))
	for _, ind := range withTags {
		out = append(out, ind.Value)
	}
	return out, nil
}

// ActiveIndicator is one live IOC plus the tags that explain it.
type ActiveIndicator struct {
	Value string
	Tags  []string
}

// ActiveIndicatorsWithTags is the runtime matcher's query: same predicate as
// ActiveIndicators, but it also returns the tags so a high-priority IOC can
// escalate the verdict instead of merely being named.
func (d *DB) ActiveIndicatorsWithTags(kind string) ([]ActiveIndicator, error) {
	rows, err := d.Query(`
SELECT value, tags FROM sec_threat_indicators
WHERE tenant_id=$1 AND type=$2 AND status='active'
  AND (valid_until IS NULL OR valid_until > now())`, DefaultTenant, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ActiveIndicator{}
	for rows.Next() {
		var ind ActiveIndicator
		var tags []byte
		if err := rows.Scan(&ind.Value, &tags); err != nil {
			return nil, err
		}
		ind.Tags = decodeStringArray(tags)
		out = append(out, ind)
	}
	return out, rows.Err()
}

// ActiveRulesForRuntime returns the bodies of active detection rules of one
// format. Phase 2 only consumes `sigma` rules whose detection selection is a
// literal substring list, which is all the current parser guarantees.
func (d *DB) ActiveRulesForRuntime(format string) ([]RuntimeRule, error) {
	rows, err := d.Query(`
SELECT r.id, r.name, r.severity, v.content
FROM sec_detection_rules r
JOIN sec_rule_versions v ON v.rule_id = r.id AND v.version = r.current_version
WHERE r.tenant_id=$1 AND r.status='active' AND r.format=$2
ORDER BY r.id`, DefaultTenant, format)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RuntimeRule{}
	for rows.Next() {
		var r RuntimeRule
		if err := rows.Scan(&r.ID, &r.Name, &r.Severity, &r.Content); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type RuntimeRule struct {
	ID       int64
	Name     string
	Severity string
	Content  string
}

var _ = sql.ErrNoRows
