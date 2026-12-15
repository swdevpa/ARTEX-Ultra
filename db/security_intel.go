package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/security/intel"
)

// DefaultTenant is the single tenant every Phase 1 row belongs to. The column
// exists so multi-tenancy can be enabled later without a table rewrite.
const DefaultTenant = "default"

// Rule status machine. Transitions are enforced in Go rather than with a DB
// CHECK constraint because a rule legitimately moves backwards (revoked rules
// can be re-imported as drafts, rollbacks bump versions without leaving
// "active").
const (
	RuleStatusDraft       = "draft"
	RuleStatusQuarantined = "quarantined"
	RuleStatusValidated   = "validated"
	RuleStatusApproved    = "approved"
	RuleStatusActive      = "active"
	RuleStatusDisabled    = "disabled"
	RuleStatusRevoked     = "revoked"
)

var (
	ErrSecuritySourceNotFound  = errors.New("security source not found")
	ErrSecuritySourceConflict  = errors.New("security source name already exists")
	ErrSecurityRuleNotFound    = errors.New("detection rule not found")
	ErrSecurityImportNotFound  = errors.New("rule import not found")
	ErrSecurityInvalidState    = errors.New("invalid state transition")
	ErrSecurityVersionNotFound = errors.New("rule version not found")
)

func isUniqueViolation(err error) bool { return taskCategoryUniqueViolation(err) }

func contentHashHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func jsonbStrings(v []string) []byte {
	if v == nil {
		return []byte("[]")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("[]")
	}
	return b
}

func jsonbStringsMap(v map[string]string) []byte {
	if v == nil {
		return []byte("{}")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}

func decodeStringSlice(raw []byte) []string {
	out := []string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func decodeStringMap(raw []byte) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

// SecuritySource is one registered intelligence feed or rule repository.
type SecuritySource struct {
	ID                  int64      `json:"id"`
	Name                string     `json:"name"`
	SourceType          string     `json:"source_type"`
	SourceURI           string     `json:"source_uri"`
	License             string     `json:"license"`
	LicenseURL          string     `json:"license_url"`
	TrustLevel          string     `json:"trust_level"`
	Enabled             bool       `json:"enabled"`
	Notes               string     `json:"notes"`
	DefaultFormat       string     `json:"default_format"`
	SyncIntervalSeconds int        `json:"sync_interval_seconds"`
	LastSyncedAt        *time.Time `json:"last_synced_at"`
	LastSyncStatus      string     `json:"last_sync_status"`
	LastSyncError       string     `json:"last_sync_error"`
	CursorAt            *time.Time `json:"cursor_at"`
	AuthTokenSet        bool       `json:"auth_token_set"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

// SecuritySourceInput is the validated payload accepted by CreateSecuritySource.
type SecuritySourceInput struct {
	Name                string
	SourceType          string
	SourceURI           string
	License             string
	LicenseURL          string
	TrustLevel          string
	Enabled             bool
	Notes               string
	DefaultFormat       string
	SyncIntervalSeconds int
	AuthToken           string
}

var securitySourceTypes = map[string]bool{"git": true, "http": true, "file": true, "manual": true, "taxii": true, "misp": true}
var securitySourceFormats = map[string]bool{
	"auto": true, "sigma": true, "yara": true, "suricata": true, "stix": true, "misp": true,
}
var securityTrustLevels = map[string]bool{
	"unverified": true, "community": true, "verified": true, "internal": true,
}

func validateSecuritySource(in *SecuritySourceInput) error {
	in.Name = strings.TrimSpace(in.Name)
	in.SourceType = strings.ToLower(strings.TrimSpace(in.SourceType))
	in.SourceURI = strings.TrimSpace(in.SourceURI)
	in.License = strings.TrimSpace(in.License)
	in.LicenseURL = strings.TrimSpace(in.LicenseURL)
	in.TrustLevel = strings.ToLower(strings.TrimSpace(in.TrustLevel))
	in.Notes = strings.TrimSpace(in.Notes)
	in.DefaultFormat = strings.ToLower(strings.TrimSpace(in.DefaultFormat))
	in.AuthToken = strings.TrimSpace(in.AuthToken)
	if in.SourceType == "" {
		in.SourceType = "manual"
	}
	if in.TrustLevel == "" {
		in.TrustLevel = "unverified"
	}
	if in.DefaultFormat == "" {
		in.DefaultFormat = "auto"
	}
	if in.Name == "" {
		return fmt.Errorf("source name is required")
	}
	if utf8.RuneCountInString(in.Name) > 128 {
		return fmt.Errorf("source name exceeds 128 characters")
	}
	if !securitySourceTypes[in.SourceType] {
		return fmt.Errorf("unknown source_type %q", in.SourceType)
	}
	if !securityTrustLevels[in.TrustLevel] {
		return fmt.Errorf("unknown trust_level %q", in.TrustLevel)
	}
	if len(in.SourceURI) > 2048 {
		return fmt.Errorf("source_uri exceeds 2048 characters")
	}
	if !securitySourceFormats[in.DefaultFormat] {
		return fmt.Errorf("unknown default_format %q", in.DefaultFormat)
	}
	if in.SyncIntervalSeconds < 0 || in.SyncIntervalSeconds > 7*24*3600 {
		return fmt.Errorf("sync_interval_seconds must be between 0 and 604800")
	}
	if in.SyncIntervalSeconds > 0 && in.SourceType != "http" && in.SourceType != "taxii" && in.SourceType != "file" && in.SourceType != "misp" {
		return fmt.Errorf("automatic sync is only supported for http, taxii, file and misp sources")
	}
	if len(in.AuthToken) > 512 {
		return fmt.Errorf("auth_token exceeds 512 characters")
	}
	switch in.SourceType {
	case "http", "taxii", "misp":
		u, err := url.Parse(in.SourceURI)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("source_uri must be an absolute http(s) URL for %s sources", in.SourceType)
		}
		if in.SourceType == "misp" && in.AuthToken == "" {
			return fmt.Errorf("misp sources require auth_token (the MISP automation API key)")
		}
	case "file":
		if in.SourceURI == "" || !strings.HasPrefix(in.SourceURI, "/") {
			return fmt.Errorf("source_uri must be an absolute path for file sources")
		}
	case "git":
		// git is upload-only for now; an empty URI is allowed so a placeholder
		// entry can be created and the real repository recorded later.
	}
	if len(in.Notes) > 4096 {
		return fmt.Errorf("notes exceeds 4096 characters")
	}
	return nil
}

const securitySourceCols = `id, name, source_type, source_uri, license, license_url,
       trust_level, enabled, notes, default_format, sync_interval_seconds,
       last_synced_at, last_sync_status, last_sync_error, cursor_at,
       auth_token <> '' AS auth_token_set, created_at, updated_at`

func scanSecuritySource(row interface{ Scan(...any) error }) (SecuritySource, error) {
	var s SecuritySource
	err := row.Scan(&s.ID, &s.Name, &s.SourceType, &s.SourceURI, &s.License,
		&s.LicenseURL, &s.TrustLevel, &s.Enabled, &s.Notes, &s.DefaultFormat,
		&s.SyncIntervalSeconds, &s.LastSyncedAt, &s.LastSyncStatus, &s.LastSyncError,
		&s.CursorAt, &s.AuthTokenSet, &s.CreatedAt, &s.UpdatedAt)
	return s, err
}

// CreateSecuritySource registers one feed. Names are unique per tenant.
func (d *DB) CreateSecuritySource(in SecuritySourceInput) (*SecuritySource, error) {
	if err := validateSecuritySource(&in); err != nil {
		return nil, err
	}
	sealedToken, err := d.SealSecret(in.AuthToken)
	if err != nil {
		return nil, fmt.Errorf("encrypt auth token: %w", err)
	}
	s, err := scanSecuritySource(d.QueryRow(`
INSERT INTO sec_sources(tenant_id, name, source_type, source_uri, license, license_url,
                        trust_level, enabled, notes, default_format, sync_interval_seconds, auth_token)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
RETURNING `+securitySourceCols,
		DefaultTenant, in.Name, in.SourceType, in.SourceURI, in.License, in.LicenseURL,
		in.TrustLevel, in.Enabled, in.Notes, in.DefaultFormat, in.SyncIntervalSeconds, sealedToken))
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrSecuritySourceConflict
		}
		return nil, err
	}
	return &s, nil
}

// ListSecuritySources returns every registered feed, newest first.
func (d *DB) ListSecuritySources() ([]*SecuritySource, error) {
	rows, err := d.Query(`
SELECT `+securitySourceCols+`
FROM sec_sources WHERE tenant_id=$1 ORDER BY id DESC`, DefaultTenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SecuritySource{}
	for rows.Next() {
		s, err := scanSecuritySource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &s)
	}
	return out, rows.Err()
}

// GetSecuritySource returns nil, nil when the id does not exist.
func (d *DB) GetSecuritySource(id int64) (*SecuritySource, error) {
	s, err := scanSecuritySource(d.QueryRow(`
SELECT `+securitySourceCols+` FROM sec_sources WHERE tenant_id=$1 AND id=$2`, DefaultTenant, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// SetSecuritySourceEnabled toggles a feed without deleting its history.
func (d *DB) SetSecuritySourceEnabled(id int64, enabled bool) (*SecuritySource, error) {
	s, err := scanSecuritySource(d.QueryRow(`
UPDATE sec_sources SET enabled=$3 WHERE tenant_id=$1 AND id=$2
RETURNING `+securitySourceCols, DefaultTenant, id, enabled))
	if err == sql.ErrNoRows {
		return nil, ErrSecuritySourceNotFound
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// UpdateSecuritySourceSchedule sets the pull cadence and the parser hint for a
// source. interval=0 disables automatic pulls; defaultFormat=auto keeps
// content-type detection.
func (d *DB) UpdateSecuritySourceSchedule(id int64, intervalSeconds int, defaultFormat string) (*SecuritySource, error) {
	return d.UpdateSecuritySourcePull(id, intervalSeconds, defaultFormat, nil)
}

// UpdateSecuritySourcePull also allows rotating or clearing the pull credential.
// A nil authToken leaves the stored value untouched; a non-nil pointer replaces
// it (empty string clears it).
func (d *DB) UpdateSecuritySourcePull(id int64, intervalSeconds int, defaultFormat string, authToken *string) (*SecuritySource, error) {
	defaultFormat = strings.ToLower(strings.TrimSpace(defaultFormat))
	if defaultFormat == "" {
		defaultFormat = "auto"
	}
	if !securitySourceFormats[defaultFormat] {
		return nil, fmt.Errorf("unknown default_format %q", defaultFormat)
	}
	if intervalSeconds < 0 || intervalSeconds > 7*24*3600 {
		return nil, fmt.Errorf("sync_interval_seconds must be between 0 and 604800")
	}
	src, err := d.GetSecuritySource(id)
	if err != nil {
		return nil, err
	}
	if src == nil {
		return nil, ErrSecuritySourceNotFound
	}
	if intervalSeconds > 0 && src.SourceType != "http" && src.SourceType != "taxii" && src.SourceType != "file" && src.SourceType != "misp" {
		return nil, fmt.Errorf("automatic sync is only supported for http, taxii, file and misp sources")
	}
	query := `UPDATE sec_sources SET sync_interval_seconds=$3, default_format=$4`
	args := []any{DefaultTenant, id, intervalSeconds, defaultFormat}
	if authToken != nil {
		token := strings.TrimSpace(*authToken)
		if len(token) > 512 {
			return nil, fmt.Errorf("auth_token exceeds 512 characters")
		}
		if src.SourceType == "misp" && token == "" {
			return nil, fmt.Errorf("misp sources require auth_token (the MISP automation API key)")
		}
		sealed, err := d.SealSecret(token)
		if err != nil {
			return nil, fmt.Errorf("encrypt auth token: %w", err)
		}
		query += `, auth_token=$5`
		args = append(args, sealed)
	}
	query += ` WHERE tenant_id=$1 AND id=$2 RETURNING ` + securitySourceCols
	s, err := scanSecuritySource(d.QueryRow(query, args...))
	if err == sql.ErrNoRows {
		return nil, ErrSecuritySourceNotFound
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// UpdateSecuritySourceCursor advances the incremental pull cursor. Callers pass
// the sync run's start time, not its finish time, so objects added while the
// pull was running are still fetched next round.
func (d *DB) UpdateSecuritySourceCursor(id int64, at time.Time) error {
	res, err := d.Exec(`UPDATE sec_sources SET cursor_at=$3 WHERE tenant_id=$1 AND id=$2`,
		DefaultTenant, id, at.UTC())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrSecuritySourceNotFound
	}
	return nil
}

// SecuritySourceAuthToken returns the stored credential for the puller. It is
// deliberately separate from the list/get queries so an API response can never
// leak it by accident.
func (d *DB) SecuritySourceAuthToken(id int64) (string, error) {
	var stored string
	err := d.QueryRow(`SELECT auth_token FROM sec_sources WHERE tenant_id=$1 AND id=$2`,
		DefaultTenant, id).Scan(&stored)
	if err == sql.ErrNoRows {
		return "", ErrSecuritySourceNotFound
	}
	if err != nil {
		return "", err
	}
	token, err := d.OpenSecret(stored)
	if err != nil {
		return "", fmt.Errorf("decrypt auth token for source %d: %w", id, err)
	}
	return token, nil
}

// ListDueSecuritySources returns enabled pull sources whose next scheduled run
// is due. Manual/git sources are never selected: only http, taxii and file can
// be pulled without an operator supplying documents.
func (d *DB) ListDueSecuritySources(now time.Time) ([]*SecuritySource, error) {
	rows, err := d.Query(`
SELECT `+securitySourceCols+`
FROM sec_sources
WHERE tenant_id=$1 AND enabled AND sync_interval_seconds > 0
  AND source_type IN ('http','taxii','file','misp')
  AND (last_synced_at IS NULL
       OR last_synced_at + make_interval(secs => sync_interval_seconds) <= $2)
ORDER BY id`, DefaultTenant, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SecuritySource{}
	for rows.Next() {
		s, err := scanSecuritySource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &s)
	}
	return out, rows.Err()
}

// SourceSyncRun records one import attempt for a feed. finished_at stays NULL
// until FinishSourceSyncRun is called; a crashed run remains visibly unfinished
// instead of looking successful.
type SourceSyncRun struct {
	ID         int64      `json:"id"`
	SourceID   int64      `json:"source_id"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	Status     string     `json:"status"`
	Imported   int        `json:"imported"`
	Rejected   int        `json:"rejected"`
	Error      string     `json:"error"`
	Actor      string     `json:"actor"`
	Trigger    string     `json:"trigger"`
}

func (d *DB) StartSourceSyncRun(sourceID int64, actor string) (*SourceSyncRun, error) {
	return d.StartSourceSyncRunWithTrigger(sourceID, actor, "manual")
}

func (d *DB) StartSourceSyncRunWithTrigger(sourceID int64, actor, trigger string) (*SourceSyncRun, error) {
	trigger = strings.TrimSpace(trigger)
	if trigger == "" {
		trigger = "manual"
	}
	src, err := d.GetSecuritySource(sourceID)
	if err != nil {
		return nil, err
	}
	if src == nil {
		return nil, ErrSecuritySourceNotFound
	}
	var run SourceSyncRun
	err = d.QueryRow(`
INSERT INTO sec_source_sync_runs(tenant_id, source_id, actor, trigger)
VALUES ($1,$2,$3,$4)
RETURNING id, source_id, started_at, finished_at, status, imported, rejected, error, actor, trigger`,
		DefaultTenant, sourceID, actor, trigger).
		Scan(&run.ID, &run.SourceID, &run.StartedAt, &run.FinishedAt, &run.Status,
			&run.Imported, &run.Rejected, &run.Error, &run.Actor, &run.Trigger)
	if err != nil {
		return nil, err
	}
	return &run, nil
}

// FinishSourceSyncRun closes a run. status must be one of succeeded, failed,
// partial; anything else is a programming error and is rejected.
func (d *DB) FinishSourceSyncRun(id int64, status string, imported, rejected int, runErr string) error {
	switch status {
	case "succeeded", "failed", "partial":
	default:
		return fmt.Errorf("%w: sync run status %q", ErrSecurityInvalidState, status)
	}
	res, err := d.Exec(`
WITH run AS (
  UPDATE sec_source_sync_runs
  SET finished_at=now(), status=$2, imported=$3, rejected=$4, error=$5
  WHERE tenant_id=$1 AND id=$6
  RETURNING source_id
)
UPDATE sec_sources
SET last_synced_at=now(), last_sync_status=$2, last_sync_error=$5
FROM run WHERE sec_sources.id=run.source_id`, DefaultTenant, status, imported, rejected, runErr, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("sync run %d not found", id)
	}
	return nil
}

func (d *DB) ListSourceSyncRuns(sourceID int64, limit int) ([]*SourceSyncRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, source_id, started_at, finished_at, status, imported, rejected, error, actor, trigger
FROM sec_source_sync_runs
WHERE tenant_id=$1 AND source_id=$2 ORDER BY id DESC LIMIT $3`, DefaultTenant, sourceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SourceSyncRun{}
	for rows.Next() {
		var r SourceSyncRun
		if err := rows.Scan(&r.ID, &r.SourceID, &r.StartedAt, &r.FinishedAt, &r.Status,
			&r.Imported, &r.Rejected, &r.Error, &r.Actor, &r.Trigger); err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// StixObject is one object from a parsed STIX bundle as stored in quarantine.
type StixObject struct {
	ID           int64      `json:"id"`
	SourceID     *int64     `json:"source_id"`
	SyncRunID    *int64     `json:"sync_run_id"`
	StixID       string     `json:"stix_id"`
	ObjectType   string     `json:"object_type"`
	SpecVersion  string     `json:"spec_version"`
	Status       string     `json:"status"`
	Name         string     `json:"name"`
	Description  string     `json:"description"`
	Pattern      string     `json:"pattern"`
	Confidence   float64    `json:"confidence"`
	Revoked      bool       `json:"revoked"`
	ValidFrom    *time.Time `json:"valid_from"`
	ValidUntil   *time.Time `json:"valid_until"`
	RejectReason string     `json:"reject_reason"`
	ContentHash  string     `json:"content_hash"`
	CreatedBy    string     `json:"created_by"`
	CreatedAt    time.Time  `json:"created_at"`
}

// StixImportResult reports what one bundle produced. Rejected objects are kept
// in quarantine with their reason, so a partially bad feed is visible rather
// than silently trimmed.
type StixImportResult struct {
	BundleID    string `json:"bundle_id"`
	Objects     int    `json:"objects"`
	Accepted    int    `json:"accepted"`
	Rejected    int    `json:"rejected"`
	Indicators  int    `json:"indicators"`
	Duplicate   bool   `json:"duplicate"`
	FirstReject string `json:"first_reject,omitempty"`
}

const stixObjectCols = `id, source_id, sync_run_id, stix_id, object_type, spec_version, status,
       name, description, pattern, confidence, revoked, valid_from, valid_until,
       reject_reason, content_hash, created_by, created_at`

func scanStixObject(row interface{ Scan(...any) error }) (StixObject, error) {
	var o StixObject
	err := row.Scan(&o.ID, &o.SourceID, &o.SyncRunID, &o.StixID, &o.ObjectType, &o.SpecVersion,
		&o.Status, &o.Name, &o.Description, &o.Pattern, &o.Confidence, &o.Revoked,
		&o.ValidFrom, &o.ValidUntil, &o.RejectReason, &o.ContentHash, &o.CreatedBy, &o.CreatedAt)
	return o, err
}

// ImportStixBundle validates a STIX 2.1 bundle, files every object in quarantine
// and folds the indicators it carries into the IOC table. A bundle-level error
// leaves nothing behind; an object-level error only quarantines that object.
func (d *DB) ImportStixBundle(sourceID int64, syncRunID *int64, content string, actor string) (*StixImportResult, error) {
	if sourceID != 0 {
		src, err := d.GetSecuritySource(sourceID)
		if err != nil {
			return nil, err
		}
		if src == nil {
			return nil, ErrSecuritySourceNotFound
		}
	}
	bundle, err := intel.ParseStixBundle([]byte(content))
	if err != nil {
		return nil, err
	}
	var srcArg, runArg any
	if sourceID != 0 {
		srcArg = sourceID
	}
	if syncRunID != nil {
		runArg = *syncRunID
	}

	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	result := &StixImportResult{BundleID: bundle.ID, Objects: len(bundle.Objects) + len(bundle.Rejected)}
	insert := func(o StixObject, status, reason string, raw []byte) error {
		// content is JSONB, so invalid JSON (a malformed object we are about to
		// reject) is preserved as a string instead of failing the whole import.
		content := raw
		if !json.Valid(raw) {
			content, _ = json.Marshal(map[string]string{"raw": string(raw)})
		}
		_, err := tx.Exec(`
INSERT INTO sec_stix_objects(tenant_id, source_id, sync_run_id, stix_id, object_type, spec_version,
                             status, name, description, pattern, confidence, revoked,
                             valid_from, valid_until, reject_reason, content, content_hash, created_by)
VALUES ($1,$2,$3,$4,$5,'2.1',$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
ON CONFLICT (tenant_id, stix_id, content_hash) DO NOTHING`,
			DefaultTenant, srcArg, runArg, o.StixID, o.ObjectType, status, o.Name, o.Description,
			o.Pattern, o.Confidence, o.Revoked, o.ValidFrom, o.ValidUntil, reason, content, o.ContentHash, actor)
		return err
	}

	for _, o := range bundle.Objects {
		if err := insert(StixObject{
			StixID: o.StixID, ObjectType: o.Type, Name: o.Name, Description: o.Description,
			Pattern: o.Pattern, Confidence: o.Confidence, Revoked: o.Revoked,
			ValidFrom: o.ValidFrom, ValidUntil: o.ValidUntil, ContentHash: o.ContentHash,
		}, "accepted", "", o.Raw); err != nil {
			return nil, err
		}
		result.Accepted++
	}
	for _, r := range bundle.Rejected {
		if result.FirstReject == "" {
			result.FirstReject = r.Reason
		}
		if err := insert(StixObject{
			StixID: r.StixID, ObjectType: r.Type, ContentHash: contentHashHex(string(r.Raw)),
		}, "rejected", r.Reason, r.Raw); err != nil {
			return nil, err
		}
		result.Rejected++
	}
	for _, ind := range bundle.Indicators {
		if err := upsertIndicator(tx, srcArg, actor, IndicatorInput{
			Type: ind.Kind, Value: ind.Value, Confidence: ind.Confidence,
			ValidFrom: ind.ValidFrom, ValidUntil: ind.ValidUntil,
		}); err != nil {
			return nil, fmt.Errorf("indicator %s: %w", ind.Value, err)
		}
		result.Indicators++
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

// upsertIndicator normalizes and stores one IOC. Shared by the manual importer
// and the STIX adapter so both enforce exactly the same validation.
func upsertIndicator(tx interface {
	Exec(string, ...any) (sql.Result, error)
}, sourceArg any, actor string, in IndicatorInput) error {
	kind, value, hash, err := NormalizeIndicator(in)
	if err != nil {
		return err
	}
	if in.Confidence < 0 || in.Confidence > 1 {
		return fmt.Errorf("confidence must be between 0 and 1")
	}
	validFrom := in.ValidFrom
	if validFrom.IsZero() {
		validFrom = time.Now().UTC()
	}
	tags := NormalizeIndicatorTags(in.Tags)
	tagsJSON, err := json.Marshal(tags)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`
INSERT INTO sec_threat_indicators(tenant_id, type, value, value_hash, confidence,
                                  valid_from, valid_until, status, source_id, created_by, tags)
VALUES ($1,$2,$3,$4,$5,$6,$7,'active',$8,$9,$10)
ON CONFLICT (tenant_id, type, value_hash) DO UPDATE
   SET confidence=EXCLUDED.confidence, valid_until=EXCLUDED.valid_until,
       status='active', source_id=COALESCE(EXCLUDED.source_id, sec_threat_indicators.source_id),
       tags=(SELECT COALESCE(jsonb_agg(DISTINCT tag), '[]'::jsonb)
             FROM jsonb_array_elements_text(sec_threat_indicators.tags || EXCLUDED.tags) AS tag)`,
		DefaultTenant, kind, value, hash, in.Confidence, validFrom, in.ValidUntil, sourceArg, actor, string(tagsJSON))
	return err
}

// ListStixObjects returns quarantined objects, newest first. status="" means all.
func (d *DB) ListStixObjects(status string, limit int) ([]*StixObject, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT ` + stixObjectCols + ` FROM sec_stix_objects WHERE tenant_id=$1`
	args := []any{DefaultTenant}
	if status != "" {
		query += ` AND status=$2`
		args = append(args, status)
	}
	query += fmt.Sprintf(` ORDER BY id DESC LIMIT %d`, limit)
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*StixObject{}
	for rows.Next() {
		o, err := scanStixObject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &o)
	}
	return out, rows.Err()
}

// RuleImport is one document in the quarantine area. Rejected documents stay
// here with their reason so the failure is auditable rather than lost.
type RuleImport struct {
	ID           int64      `json:"id"`
	SourceID     *int64     `json:"source_id"`
	SyncRunID    *int64     `json:"sync_run_id"`
	Status       string     `json:"status"`
	Format       string     `json:"format"`
	ExternalID   string     `json:"external_id"`
	Name         string     `json:"name"`
	Severity     string     `json:"severity"`
	ContentHash  string     `json:"content_hash"`
	RejectReason string     `json:"reject_reason"`
	CreatedBy    string     `json:"created_by"`
	ReviewedBy   string     `json:"reviewed_by"`
	CreatedAt    time.Time  `json:"created_at"`
	ReviewedAt   *time.Time `json:"reviewed_at"`
	// Content is only populated by GetRuleImport so the promotion path can
	// re-validate the document; list queries leave it empty.
	Content string `json:"content,omitempty"`
}

// ImportSigmaResult is what an import call reports back. Promoted means the
// document was valid and now waits for review; Duplicate means an identical
// pending document already exists.
type ImportSigmaResult struct {
	Import     *RuleImport `json:"import"`
	RuleID     int64       `json:"rule_id,omitempty"`
	RuleStatus string      `json:"rule_status,omitempty"`
	Duplicate  bool        `json:"duplicate"`
	Parsed     int         `json:"parsed"`
	Rejected   int         `json:"rejected"`
}

// ImportBundleResult reports a multi-rule import (a YARA file or a Suricata
// ruleset can contain many rules). Rejected counts parser-level failures that
// still produced a quarantine row.
type ImportBundleResult struct {
	Import    *RuleImport   `json:"import,omitempty"`
	Imports   []*RuleImport `json:"imports"`
	Duplicate bool          `json:"duplicate"`
	Parsed    int           `json:"parsed"`
	Rejected  int           `json:"rejected"`
}

const ruleImportCols = `id, source_id, sync_run_id, status, format, external_id, name, severity,
       content_hash, reject_reason, created_by, reviewed_by, created_at, reviewed_at`

func scanRuleImport(row interface{ Scan(...any) error }) (RuleImport, error) {
	var r RuleImport
	err := row.Scan(&r.ID, &r.SourceID, &r.SyncRunID, &r.Status, &r.Format, &r.ExternalID, &r.Name,
		&r.Severity, &r.ContentHash, &r.RejectReason, &r.CreatedBy, &r.ReviewedBy,
		&r.CreatedAt, &r.ReviewedAt)
	return r, err
}

func scanRuleImportWithContent(row interface{ Scan(...any) error }) (RuleImport, error) {
	var r RuleImport
	err := row.Scan(&r.ID, &r.SourceID, &r.SyncRunID, &r.Status, &r.Format, &r.ExternalID, &r.Name,
		&r.Severity, &r.ContentHash, &r.RejectReason, &r.CreatedBy, &r.ReviewedBy,
		&r.CreatedAt, &r.ReviewedAt, &r.Content)
	return r, err
}

// ImportSigmaDocument validates one Sigma document and files it in quarantine.
// Kept as a wrapper for existing callers; new code can use ImportRuleDocuments
// with an explicit format.
func (d *DB) ImportSigmaDocument(sourceID int64, syncRunID *int64, content string, actor string) (*ImportSigmaResult, error) {
	res, err := d.ImportRuleDocuments(sourceID, syncRunID, "sigma", content, actor)
	if err != nil {
		return nil, err
	}
	out := &ImportSigmaResult{Duplicate: res.Duplicate, Parsed: res.Parsed, Rejected: res.Rejected}
	if len(res.Imports) > 0 {
		out.Import = res.Imports[0]
	}
	return out, nil
}

// ImportRuleDocuments parses one document of the given format and files every
// rule it contains in quarantine. A parser failure still creates one rejected
// row so the operator sees why the document was refused.
func (d *DB) ImportRuleDocuments(sourceID int64, syncRunID *int64, format, content, actor string) (*ImportBundleResult, error) {
	switch format {
	case "sigma", "yara", "suricata":
	default:
		return nil, fmt.Errorf("unknown rule format %q", format)
	}
	if sourceID != 0 {
		src, err := d.GetSecuritySource(sourceID)
		if err != nil {
			return nil, err
		}
		if src == nil {
			return nil, ErrSecuritySourceNotFound
		}
	}
	rules, parseErr := parseRuleDocuments(format, content)
	res := &ImportBundleResult{}
	if parseErr != nil {
		imp, _, err := d.insertRuleImport(format, sourceID, syncRunID, "", "", "", content, parseErr.Error(), actor, "rejected")
		if err != nil {
			return nil, err
		}
		res.Imports = []*RuleImport{imp}
		res.Import = imp
		res.Rejected = 1
		return res, nil
	}
	res.Parsed = len(rules)
	for _, rule := range rules {
		imp, duplicate, err := d.insertRuleImport(format, sourceID, syncRunID, rule.ExternalID, rule.Name, rule.Severity, rule.Content, "", actor, "pending")
		if err != nil {
			return nil, err
		}
		if duplicate {
			res.Duplicate = true
		}
		res.Imports = append(res.Imports, imp)
	}
	if len(res.Imports) > 0 {
		res.Import = res.Imports[0]
	}
	return res, nil
}

func parseRuleDocuments(format, content string) ([]*intel.Rule, error) {
	switch format {
	case "sigma":
		rule, err := intel.ParseSigma([]byte(content))
		if err != nil {
			return nil, err
		}
		return []*intel.Rule{rule}, nil
	case "yara":
		return intel.ParseYARA([]byte(content))
	case "suricata":
		return intel.ParseSuricata([]byte(content))
	}
	return nil, fmt.Errorf("unknown rule format %q", format)
}

func (d *DB) insertRuleImport(format string, sourceID int64, syncRunID *int64, externalID, name, severity, content, reason, actor, status string) (*RuleImport, bool, error) {
	var srcArg, runArg any
	if sourceID != 0 {
		srcArg = sourceID
	}
	if syncRunID != nil {
		runArg = *syncRunID
	}
	hash := contentHashHex(content)
	var imp RuleImport
	row := d.QueryRow(`
INSERT INTO sec_rule_imports(tenant_id, source_id, sync_run_id, status, format, external_id, name,
                             severity, content, content_hash, reject_reason, created_by, reviewed_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12, CASE WHEN $4='rejected' THEN now() ELSE NULL END)
ON CONFLICT DO NOTHING
RETURNING `+ruleImportCols,
		DefaultTenant, srcArg, runArg, status, format, externalID, name, severity, content, hash, reason, actor)
	err := row.Scan(&imp.ID, &imp.SourceID, &imp.SyncRunID, &imp.Status, &imp.Format, &imp.ExternalID,
		&imp.Name, &imp.Severity, &imp.ContentHash, &imp.RejectReason, &imp.CreatedBy,
		&imp.ReviewedBy, &imp.CreatedAt, &imp.ReviewedAt)
	if err == sql.ErrNoRows && status == "pending" {
		existing, getErr := scanRuleImport(d.QueryRow(`
SELECT `+ruleImportCols+` FROM sec_rule_imports
WHERE tenant_id=$1 AND content_hash=$2 AND status='pending'`, DefaultTenant, hash))
		if getErr != nil {
			return nil, false, getErr
		}
		return &existing, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	return &imp, false, nil
}

// ListRuleImports returns quarantine entries. status="" means all statuses.
func (d *DB) ListRuleImports(status string, limit int) ([]*RuleImport, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT ` + ruleImportCols + ` FROM sec_rule_imports WHERE tenant_id=$1`
	args := []any{DefaultTenant}
	if status != "" {
		query += ` AND status=$2`
		args = append(args, status)
	}
	query += fmt.Sprintf(` ORDER BY id DESC LIMIT %d`, limit)
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RuleImport{}
	for rows.Next() {
		r, err := scanRuleImport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// DetectionRule is the registry entry; its body lives in sec_rule_versions.
type DetectionRule struct {
	ID             int64             `json:"id"`
	ExternalID     string            `json:"external_id"`
	Name           string            `json:"name"`
	Format         string            `json:"format"`
	Severity       string            `json:"severity"`
	Status         string            `json:"status"`
	SourceID       *int64            `json:"source_id"`
	License        string            `json:"license"`
	Confidence     float64           `json:"confidence"`
	CurrentVersion int               `json:"current_version"`
	Tags           []string          `json:"tags"`
	Logsource      map[string]string `json:"logsource"`
	Description    string            `json:"description"`
	ApprovedBy     string            `json:"approved_by"`
	ApprovedAt     *time.Time        `json:"approved_at"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

// RuleVersion is one immutable revision of a rule body.
type RuleVersion struct {
	ID          int64     `json:"id"`
	RuleID      int64     `json:"rule_id"`
	Version     int       `json:"version"`
	ContentHash string    `json:"content_hash"`
	Changelog   string    `json:"changelog"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
	Content     string    `json:"content,omitempty"`
}

// PromoteRuleImport turns one reviewed quarantine entry into a rule version.
// The whole operation is one transaction: a rule is never left pointing at a
// version row that was not written.
func (d *DB) PromoteRuleImport(importID int64, actor, changelog string) (*DetectionRule, int, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback() //nolint:errcheck

	// The row is locked inside the transaction that promotes it, so two reviewers
	// cannot both turn the same pending document into versions.
	imp, err := scanRuleImportWithContent(tx.QueryRow(`
SELECT `+ruleImportCols+`, content FROM sec_rule_imports
WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, DefaultTenant, importID))
	if err == sql.ErrNoRows {
		return nil, 0, ErrSecurityImportNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	if imp.Status != "pending" {
		return nil, 0, fmt.Errorf("%w: import %d is %s", ErrSecurityInvalidState, importID, imp.Status)
	}
	rules, parseErr := parseRuleDocuments(imp.Format, imp.Content)
	if parseErr != nil {
		return nil, 0, fmt.Errorf("re-validate import %d: %w", importID, parseErr)
	}
	if len(rules) != 1 {
		return nil, 0, fmt.Errorf("import %d must resolve to exactly one rule, got %d", importID, len(rules))
	}
	rule := rules[0]

	var ruleID int64
	var currentVersion int
	var currentHash string
	var srcArg any
	if imp.SourceID != nil {
		srcArg = *imp.SourceID
	}
	var license string
	if imp.SourceID != nil {
		if err := tx.QueryRow(`SELECT license FROM sec_sources WHERE id=$1`, *imp.SourceID).Scan(&license); err != nil && err != sql.ErrNoRows {
			return nil, 0, err
		}
	}
	err = tx.QueryRow(`
INSERT INTO sec_detection_rules(tenant_id, external_id, name, format, severity, status,
                                source_id, license, tags, logsource, description)
VALUES ($1,$2,$3,$4,$5,'draft',$6,$7,$8,$9,$10)
ON CONFLICT (tenant_id, format, external_id) DO UPDATE
   SET name=EXCLUDED.name, severity=EXCLUDED.severity, source_id=EXCLUDED.source_id,
       license=EXCLUDED.license, tags=EXCLUDED.tags, logsource=EXCLUDED.logsource,
       description=EXCLUDED.description
RETURNING id, current_version, status`, DefaultTenant, rule.ExternalID, rule.Name, imp.Format, rule.Severity,
		srcArg, license, jsonbStrings(rule.Tags), jsonbStringsMap(rule.Logsource), rule.Description).
		Scan(&ruleID, &currentVersion, new(string))
	if err != nil {
		return nil, 0, err
	}
	if currentVersion > 0 {
		if err := tx.QueryRow(`SELECT content_hash FROM sec_rule_versions WHERE rule_id=$1 AND version=$2`,
			ruleID, currentVersion).Scan(&currentHash); err != nil {
			return nil, 0, err
		}
	}
	nextVersion := currentVersion
	// Same content as the current revision: record the review but do not create
	// a redundant version.
	if currentHash != rule.ContentHash {
		nextVersion = currentVersion + 1
		if _, err := tx.Exec(`
INSERT INTO sec_rule_versions(tenant_id, rule_id, version, content_hash, content, changelog, created_by)
VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			DefaultTenant, ruleID, nextVersion, rule.ContentHash, rule.Content, changelog, actor); err != nil {
			return nil, 0, err
		}
		if _, err := tx.Exec(`UPDATE sec_detection_rules SET current_version=$2 WHERE id=$1`,
			ruleID, nextVersion); err != nil {
			return nil, 0, err
		}
		// Any newly written body is unapproved content: the rule lands in
		// validated and must be approved again before it runs.
		if _, err := tx.Exec(`
UPDATE sec_detection_rules SET status=$2, approved_by='', approved_at=NULL
WHERE tenant_id=$1 AND id=$3`, DefaultTenant, RuleStatusValidated, ruleID); err != nil {
			return nil, 0, err
		}
	}
	if _, err := tx.Exec(`
UPDATE sec_rule_imports SET status='promoted', reviewed_at=now(), reviewed_by=$3
WHERE tenant_id=$1 AND id=$2`,
		DefaultTenant, importID, actor); err != nil {
		return nil, 0, err
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}

	saved, err := d.GetDetectionRule(ruleID)
	if err != nil {
		return nil, 0, err
	}
	return saved, nextVersion, nil
}

// RejectRuleImport marks a quarantine entry as rejected with a reason.
func (d *DB) RejectRuleImport(importID int64, actor, reason string) error {
	res, err := d.Exec(`
UPDATE sec_rule_imports
SET status='rejected', reject_reason=$3, reviewed_at=now(), reviewed_by=$4
WHERE tenant_id=$1 AND id=$2 AND status='pending'`, DefaultTenant, importID, strings.TrimSpace(reason), actor)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: import %d is not pending", ErrSecurityInvalidState, importID)
	}
	return nil
}

const detectionRuleCols = `id, external_id, name, format, severity, status, source_id, license,
       confidence, current_version, tags, logsource, description, approved_by, approved_at,
       created_at, updated_at`

func scanDetectionRule(row interface{ Scan(...any) error }) (DetectionRule, error) {
	var r DetectionRule
	var tagsRaw, logsourceRaw []byte
	err := row.Scan(&r.ID, &r.ExternalID, &r.Name, &r.Format, &r.Severity, &r.Status,
		&r.SourceID, &r.License, &r.Confidence, &r.CurrentVersion, &tagsRaw, &logsourceRaw,
		&r.Description, &r.ApprovedBy, &r.ApprovedAt, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return r, err
	}
	r.Tags = decodeStringSlice(tagsRaw)
	r.Logsource = decodeStringMap(logsourceRaw)
	return r, nil
}

func (d *DB) GetDetectionRule(id int64) (*DetectionRule, error) {
	r, err := scanDetectionRule(d.QueryRow(`
SELECT `+detectionRuleCols+` FROM sec_detection_rules WHERE tenant_id=$1 AND id=$2`,
		DefaultTenant, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// ListDetectionRules filters by status when status != "".
func (d *DB) ListDetectionRules(status string, limit int) ([]*DetectionRule, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	query := `SELECT ` + detectionRuleCols + ` FROM sec_detection_rules WHERE tenant_id=$1`
	args := []any{DefaultTenant}
	if status != "" {
		query += ` AND status=$2`
		args = append(args, status)
	}
	query += fmt.Sprintf(` ORDER BY id DESC LIMIT %d`, limit)
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*DetectionRule{}
	for rows.Next() {
		r, err := scanDetectionRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// allowedRuleTransition encodes the review pipeline. Rollback and re-import are
// separate operations, so they are not listed here.
var allowedRuleTransition = map[string][]string{
	RuleStatusDraft:       {RuleStatusValidated, RuleStatusQuarantined, RuleStatusRevoked},
	RuleStatusQuarantined: {RuleStatusDraft, RuleStatusRevoked},
	RuleStatusValidated:   {RuleStatusApproved, RuleStatusQuarantined, RuleStatusRevoked},
	RuleStatusApproved:    {RuleStatusActive, RuleStatusRevoked},
	RuleStatusActive:      {RuleStatusDisabled, RuleStatusRevoked},
	RuleStatusDisabled:    {RuleStatusActive, RuleStatusRevoked},
	RuleStatusRevoked:     {},
}

// TransitionDetectionRule moves a rule through the review pipeline. Illegal
// moves fail loudly instead of silently writing a status the UI cannot explain.
func (d *DB) TransitionDetectionRule(id int64, to, actor string) (*DetectionRule, error) {
	current, err := d.GetDetectionRule(id)
	if err != nil {
		return nil, err
	}
	if current == nil {
		return nil, ErrSecurityRuleNotFound
	}
	allowed := false
	for _, next := range allowedRuleTransition[current.Status] {
		if next == to {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, fmt.Errorf("%w: %s -> %s", ErrSecurityInvalidState, current.Status, to)
	}

	var approvedBy any
	if to == RuleStatusApproved || to == RuleStatusActive {
		approvedBy = actor
	}
	updated, err := scanDetectionRule(d.QueryRow(`
UPDATE sec_detection_rules
SET status=$3,
    approved_by=COALESCE($4, approved_by),
    approved_at=CASE WHEN $4 IS NULL THEN approved_at ELSE now() END
WHERE tenant_id=$1 AND id=$2
RETURNING `+detectionRuleCols, DefaultTenant, id, to, approvedBy))
	if err == sql.ErrNoRows {
		return nil, ErrSecurityRuleNotFound
	}
	if err != nil {
		return nil, err
	}
	return &updated, nil
}

// SetDetectionRuleConfidence records analyst confidence in a rule.
func (d *DB) SetDetectionRuleConfidence(id int64, confidence float64) (*DetectionRule, error) {
	if confidence < 0 || confidence > 1 {
		return nil, fmt.Errorf("confidence must be between 0 and 1")
	}
	r, err := scanDetectionRule(d.QueryRow(`
UPDATE sec_detection_rules SET confidence=$3 WHERE tenant_id=$1 AND id=$2
RETURNING `+detectionRuleCols, DefaultTenant, id, confidence))
	if err == sql.ErrNoRows {
		return nil, ErrSecurityRuleNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// ListRuleVersions returns newest first, without bodies.
func (d *DB) ListRuleVersions(ruleID int64) ([]*RuleVersion, error) {
	rows, err := d.Query(`
SELECT id, rule_id, version, content_hash, changelog, created_by, created_at
FROM sec_rule_versions WHERE tenant_id=$1 AND rule_id=$2 ORDER BY version DESC`,
		DefaultTenant, ruleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RuleVersion{}
	for rows.Next() {
		var v RuleVersion
		if err := rows.Scan(&v.ID, &v.RuleID, &v.Version, &v.ContentHash, &v.Changelog,
			&v.CreatedBy, &v.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &v)
	}
	return out, rows.Err()
}

func (d *DB) GetRuleVersion(ruleID int64, version int) (*RuleVersion, error) {
	var v RuleVersion
	err := d.QueryRow(`
SELECT id, rule_id, version, content_hash, content, changelog, created_by, created_at
FROM sec_rule_versions WHERE tenant_id=$1 AND rule_id=$2 AND version=$3`,
		DefaultTenant, ruleID, version).
		Scan(&v.ID, &v.RuleID, &v.Version, &v.ContentHash, &v.Content, &v.Changelog,
			&v.CreatedBy, &v.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, ErrSecurityVersionNotFound
	}
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// RollbackDetectionRule appends a new version holding an old body. History is
// never rewritten, so the rollback itself is auditable.
func (d *DB) RollbackDetectionRule(ruleID int64, toVersion int, actor string) (*DetectionRule, error) {
	old, err := d.GetRuleVersion(ruleID, toVersion)
	if err != nil {
		return nil, err
	}
	current, err := d.GetDetectionRule(ruleID)
	if err != nil {
		return nil, err
	}
	if current == nil {
		return nil, ErrSecurityRuleNotFound
	}

	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	next := current.CurrentVersion + 1
	changelog := fmt.Sprintf("rollback to version %d", toVersion)
	if _, err := tx.Exec(`
INSERT INTO sec_rule_versions(tenant_id, rule_id, version, content_hash, content, changelog, created_by)
VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		DefaultTenant, ruleID, next, old.ContentHash, old.Content, changelog, actor); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE sec_detection_rules SET current_version=$2 WHERE tenant_id=$1 AND id=$3`,
		DefaultTenant, next, ruleID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.GetDetectionRule(ruleID)
}

// ---- threat indicators ----

// Indicator types accepted by the Phase 1 importer.
const (
	IndicatorIPv4   = "ipv4"
	IndicatorIPv6   = "ipv6"
	IndicatorDomain = "domain"
	IndicatorURL    = "url"
	IndicatorHash   = "file_hash"
)

// ThreatIndicator stores a normalized IOC. The plaintext value is kept for
// analyst display but uniqueness is enforced on its hash, and listings never
// join on the value.
type ThreatIndicator struct {
	ID         int64      `json:"id"`
	Type       string     `json:"type"`
	Value      string     `json:"value"`
	ValueHash  string     `json:"value_hash"`
	Confidence float64    `json:"confidence"`
	ValidFrom  time.Time  `json:"valid_from"`
	ValidUntil *time.Time `json:"valid_until"`
	Status     string     `json:"status"`
	SourceID   *int64     `json:"source_id"`
	Tags       []string   `json:"tags"`
	CreatedAt  time.Time  `json:"created_at"`
}

// IndicatorInput is one indicator as supplied by an importer.
type IndicatorInput struct {
	Type       string
	Value      string
	Confidence float64
	ValidFrom  time.Time
	ValidUntil *time.Time
	Tags       []string
}

// NormalizeIndicator validates an indicator and returns its canonical type and
// value plus the hash used for deduplication.
func NormalizeIndicator(in IndicatorInput) (kind, value, hash string, err error) {
	kind = strings.ToLower(strings.TrimSpace(in.Type))
	value = strings.TrimSpace(in.Value)
	if value == "" {
		return "", "", "", fmt.Errorf("indicator value is required")
	}
	switch kind {
	case IndicatorIPv4:
		ip := net.ParseIP(value)
		if ip == nil || ip.To4() == nil {
			return "", "", "", fmt.Errorf("%q is not an IPv4 address", value)
		}
		value = ip.To4().String()
	case IndicatorIPv6:
		ip := net.ParseIP(value)
		if ip == nil || ip.To4() != nil {
			return "", "", "", fmt.Errorf("%q is not an IPv6 address", value)
		}
		value = ip.String()
	case IndicatorDomain:
		value = strings.ToLower(strings.TrimSuffix(value, "."))
		if len(value) > 253 || strings.ContainsAny(value, " /:@") {
			return "", "", "", fmt.Errorf("%q is not a valid domain", value)
		}
	case IndicatorURL:
		u, parseErr := url.Parse(value)
		if parseErr != nil || u.Scheme == "" || u.Host == "" {
			return "", "", "", fmt.Errorf("%q is not an absolute URL", value)
		}
		value = u.String()
	case IndicatorHash:
		value = strings.ToLower(value)
		switch len(value) {
		case 32, 40, 64:
		default:
			return "", "", "", fmt.Errorf("file hash must be 32, 40, or 64 hex characters")
		}
		for _, r := range value {
			if !strings.ContainsRune("0123456789abcdef", r) {
				return "", "", "", fmt.Errorf("file hash contains non-hex characters")
			}
		}
	default:
		return "", "", "", fmt.Errorf("unknown indicator type %q", in.Type)
	}
	return kind, value, contentHashHex(kind + "\x00" + value), nil
}

// ImportIndicators upserts a batch. Re-importing an existing indicator refreshes
// its validity and confidence instead of creating a duplicate row.
func (d *DB) ImportIndicators(sourceID int64, inputs []IndicatorInput, actor string) (imported int, err error) {
	if len(inputs) == 0 {
		return 0, fmt.Errorf("no indicators supplied")
	}
	if len(inputs) > 10000 {
		return 0, fmt.Errorf("at most 10000 indicators per import")
	}
	var srcArg any
	if sourceID != 0 {
		src, getErr := d.GetSecuritySource(sourceID)
		if getErr != nil {
			return 0, getErr
		}
		if src == nil {
			return 0, ErrSecuritySourceNotFound
		}
		srcArg = sourceID
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, in := range inputs {
		if err := upsertIndicator(tx, srcArg, actor, in); err != nil {
			return 0, err
		}
		imported++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return imported, nil
}

// ListThreatIndicators filters by type when type != "". Expired indicators are
// returned with status 'expired' so the caller can decide to hide them.
func (d *DB) ListThreatIndicators(kind string, limit int) ([]*ThreatIndicator, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	query := `
SELECT id, type, value, value_hash, confidence, valid_from, valid_until,
       CASE WHEN valid_until IS NOT NULL AND valid_until < now() THEN 'expired' ELSE status END,
       source_id, tags, created_at
FROM sec_threat_indicators WHERE tenant_id=$1`
	args := []any{DefaultTenant}
	if kind != "" {
		query += ` AND type=$2`
		args = append(args, kind)
	}
	query += fmt.Sprintf(` ORDER BY id DESC LIMIT %d`, limit)
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ThreatIndicator{}
	for rows.Next() {
		var i ThreatIndicator
		var tags []byte
		if err := rows.Scan(&i.ID, &i.Type, &i.Value, &i.ValueHash, &i.Confidence,
			&i.ValidFrom, &i.ValidUntil, &i.Status, &i.SourceID, &tags, &i.CreatedAt); err != nil {
			return nil, err
		}
		i.Tags = decodeStringArray(tags)
		out = append(out, &i)
	}
	return out, rows.Err()
}

// NormalizeIndicatorTags trims, lowercases, deduplicates and bounds IOC tags so
// a hostile feed cannot grow the column without limit.
func NormalizeIndicatorTags(tags []string) []string {
	if len(tags) == 0 {
		return []string{}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(tags))
	for _, tag := range tags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" || seen[tag] {
			continue
		}
		if utf8.RuneCountInString(tag) > 128 {
			tag = string([]rune(tag)[:128])
		}
		seen[tag] = true
		out = append(out, tag)
		if len(out) == 32 {
			break
		}
	}
	return out
}

func decodeStringArray(raw []byte) []string {
	if len(raw) == 0 {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return []string{}
	}
	return out
}
