package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/security/intel"
)

// Phase 1 security intelligence API. Handlers only validate wire input and call
// the db layer; the Sigma parser is the single place untrusted rule content is
// turned into typed values.

const (
	errSecSourceInvalid   = "invalid source definition"
	errSecSourceMissing   = "security source not found"
	errSecImportMissing   = "rule import not found"
	errSecRuleMissing     = "detection rule not found"
	errSecVersionMissing  = "rule version not found"
	errSecContentRequired = "rule content is required"
	errSecInvalidStatus   = "unknown status"
)

// securityActor names the operator recorded in the audit trail. It comes from
// the verified token, never from a client-supplied header, so a token holder
// cannot forge someone else's identity.
func securityActor(r *http.Request) string {
	return identityFrom(r).Username
}

// POST /api/v1/security/sources
func (s *Server) secCreateSource(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Name                string `json:"name"`
		SourceType          string `json:"source_type"`
		SourceURI           string `json:"source_uri"`
		License             string `json:"license"`
		LicenseURL          string `json:"license_url"`
		TrustLevel          string `json:"trust_level"`
		Enabled             *bool  `json:"enabled"`
		Notes               string `json:"notes"`
		DefaultFormat       string `json:"default_format"`
		SyncIntervalSeconds int    `json:"sync_interval_seconds"`
		AuthToken           string `json:"auth_token"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	src, err := pg.CreateSecuritySource(db.SecuritySourceInput{
		Name:                req.Name,
		SourceType:          req.SourceType,
		SourceURI:           req.SourceURI,
		License:             req.License,
		LicenseURL:          req.LicenseURL,
		TrustLevel:          req.TrustLevel,
		Enabled:             enabled,
		Notes:               req.Notes,
		DefaultFormat:       req.DefaultFormat,
		SyncIntervalSeconds: req.SyncIntervalSeconds,
		AuthToken:           req.AuthToken,
	})
	switch {
	case errors.Is(err, db.ErrSecuritySourceConflict):
		writeErr(w, 409, "a source with that name already exists")
		return
	case err != nil:
		writeErr(w, 400, errSecSourceInvalid+": "+err.Error())
		return
	}
	writeJSON(w, 201, src)
}

// GET /api/v1/security/sources
func (s *Server) secListSources(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	sources, err := pg.ListSecuritySources()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"sources": sources})
}

// POST /api/v1/security/sources/{id}/enabled
func (s *Server) secSetSourceEnabled(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad source id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	src, err := pg.SetSecuritySourceEnabled(id, req.Enabled)
	if errors.Is(err, db.ErrSecuritySourceNotFound) {
		writeErr(w, 404, errSecSourceMissing)
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, src)
}

// POST /api/v1/security/sources/{id}/sync
// Phase 1 has no network fetcher: a sync run records an operator-supplied batch
// of documents, which keeps the audit trail honest about where content came from.
func (s *Server) secSyncSource(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad source id")
		return
	}
	var req struct {
		Documents []string `json:"documents"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if len(req.Documents) == 0 {
		src, err := pg.GetSecuritySource(id)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if src == nil {
			writeErr(w, 404, errSecSourceMissing)
			return
		}
		if src.SourceType != "http" && src.SourceType != "taxii" && src.SourceType != "file" && src.SourceType != "misp" {
			writeErr(w, 400, errSecContentRequired)
			return
		}
		out, err := s.pullSecuritySource(r.Context(), src, "manual", securityActor(r))
		if err != nil {
			writeErr(w, 502, err.Error())
			return
		}
		writeJSON(w, 200, out)
		return
	}
	if len(req.Documents) > 500 {
		writeErr(w, 400, "at most 500 documents per sync")
		return
	}
	actor := securityActor(r)
	run, err := pg.StartSourceSyncRunWithTrigger(id, actor, "manual")
	if errors.Is(err, db.ErrSecuritySourceNotFound) {
		writeErr(w, 404, errSecSourceMissing)
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	imported, rejected := 0, 0
	var firstErr string
	for _, doc := range req.Documents {
		res, importErr := pg.ImportSigmaDocument(id, &run.ID, doc, actor)
		if importErr != nil {
			if firstErr == "" {
				firstErr = importErr.Error()
			}
			rejected++
			continue
		}
		if res.Import.Status == "rejected" {
			rejected++
		} else {
			imported++
		}
	}
	status := "succeeded"
	switch {
	case imported == 0 && rejected > 0:
		status = "failed"
	case rejected > 0:
		status = "partial"
	}
	if err := pg.FinishSourceSyncRun(run.ID, status, imported, rejected, firstErr); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"run_id":   run.ID,
		"status":   status,
		"imported": imported,
		"rejected": rejected,
		"error":    firstErr,
	})
}

// GET /api/v1/security/sources/{id}/sync-runs
func (s *Server) secListSyncRuns(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad source id")
		return
	}
	runs, err := pg.ListSourceSyncRuns(id, atoiDefault(r.URL.Query().Get("limit"), 50))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"runs": runs})
}

// POST /api/v1/security/rules/import
func (s *Server) secImportRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		SourceID *int64 `json:"source_id"`
		Content  string `json:"content"`
		Format   string `json:"format"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeErr(w, 400, errSecContentRequired)
		return
	}
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = "sigma"
	}
	switch format {
	case "sigma", "yara", "suricata":
	default:
		writeErr(w, 400, "format must be sigma, yara or suricata")
		return
	}
	if len(req.Content) > intel.MaxYARABytes {
		writeErr(w, 400, "rule content is too large")
		return
	}
	var sourceID int64
	if req.SourceID != nil {
		sourceID = *req.SourceID
	}
	res, err := pg.ImportRuleDocuments(sourceID, nil, format, req.Content, securityActor(r))
	if errors.Is(err, db.ErrSecuritySourceNotFound) {
		writeErr(w, 404, errSecSourceMissing)
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	code := 201
	if res.Duplicate && len(res.Imports) > 0 {
		code = 200
	}
	writeJSON(w, code, res)
}

// GET /api/v1/security/imports?status=pending
func (s *Server) secListImports(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	switch status {
	case "", "pending", "promoted", "rejected":
	default:
		writeErr(w, 400, errSecInvalidStatus+": "+status)
		return
	}
	imports, err := pg.ListRuleImports(status, atoiDefault(r.URL.Query().Get("limit"), 100))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"imports": imports})
}

// POST /api/v1/security/imports/{id}/promote
func (s *Server) secPromoteImport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad import id")
		return
	}
	var req struct {
		Changelog string `json:"changelog"`
	}
	if r.ContentLength > 0 {
		if err := decode(r, &req); err != nil {
			writeErr(w, 400, "bad json: "+err.Error())
			return
		}
	}
	rule, version, err := pg.PromoteRuleImport(id, securityActor(r), strings.TrimSpace(req.Changelog))
	switch {
	case errors.Is(err, db.ErrSecurityImportNotFound):
		writeErr(w, 404, errSecImportMissing)
		return
	case errors.Is(err, db.ErrSecurityInvalidState):
		writeErr(w, 409, err.Error())
		return
	case err != nil:
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"rule": rule, "version": version})
}

// POST /api/v1/security/imports/{id}/reject
func (s *Server) secRejectImport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad import id")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Reason) == "" {
		writeErr(w, 400, "a rejection reason is required")
		return
	}
	err := pg.RejectRuleImport(id, securityActor(r), req.Reason)
	if errors.Is(err, db.ErrSecurityInvalidState) {
		writeErr(w, 409, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"rejected": id})
}

// GET /api/v1/security/rules?status=active
func (s *Server) secListRules(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	switch status {
	case "", db.RuleStatusDraft, db.RuleStatusQuarantined, db.RuleStatusValidated,
		db.RuleStatusApproved, db.RuleStatusActive, db.RuleStatusDisabled, db.RuleStatusRevoked:
	default:
		writeErr(w, 400, errSecInvalidStatus+": "+status)
		return
	}
	rules, err := pg.ListDetectionRules(status, atoiDefault(r.URL.Query().Get("limit"), 200))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"rules": rules})
}

// POST /api/v1/security/stix/import
// A STIX bundle is a container of many objects, so it is filed separately from
// Sigma's one-document quarantine. Object-level failures are reported and kept,
// never silently dropped.
func (s *Server) secImportStix(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		SourceID *int64 `json:"source_id"`
		Content  string `json:"content"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeErr(w, 400, "STIX content is required")
		return
	}
	if len(req.Content) > intel.MaxStixBytes {
		writeErr(w, 400, "STIX bundle is too large")
		return
	}
	var sourceID int64
	if req.SourceID != nil {
		sourceID = *req.SourceID
	}
	res, err := pg.ImportStixBundle(sourceID, nil, req.Content, securityActor(r))
	if errors.Is(err, db.ErrSecuritySourceNotFound) {
		writeErr(w, 404, errSecSourceMissing)
		return
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, res)
}

// GET /api/v1/security/stix/objects?status=accepted|rejected|quarantined
func (s *Server) secListStixObjects(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	switch status {
	case "", "quarantined", "accepted", "rejected":
	default:
		writeErr(w, 400, errSecInvalidStatus+": "+status)
		return
	}
	objects, err := pg.ListStixObjects(status, atoiDefault(r.URL.Query().Get("limit"), 100))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"objects": objects})
}

// GET /api/v1/security/rules/{id}
func (s *Server) secGetRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad rule id")
		return
	}
	rule, err := pg.GetDetectionRule(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rule == nil {
		writeErr(w, 404, errSecRuleMissing)
		return
	}
	versions, err := pg.ListRuleVersions(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"rule": rule, "versions": versions})
}

// POST /api/v1/security/rules/{id}/transition
func (s *Server) secTransitionRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req struct {
		Status string `json:"status"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	status := strings.TrimSpace(req.Status)
	switch status {
	case db.RuleStatusValidated, db.RuleStatusApproved, db.RuleStatusActive,
		db.RuleStatusDisabled, db.RuleStatusRevoked, db.RuleStatusQuarantined:
	default:
		writeErr(w, 400, errSecInvalidStatus+": "+status)
		return
	}
	rule, err := pg.TransitionDetectionRule(id, status, securityActor(r))
	switch {
	case errors.Is(err, db.ErrSecurityRuleNotFound):
		writeErr(w, 404, errSecRuleMissing)
		return
	case errors.Is(err, db.ErrSecurityInvalidState):
		writeErr(w, 409, err.Error())
		return
	case err != nil:
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rule)
}

// POST /api/v1/security/rules/{id}/rollback
func (s *Server) secRollbackRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req struct {
		Version int `json:"version"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Version <= 0 {
		writeErr(w, 400, "version must be positive")
		return
	}
	rule, err := pg.RollbackDetectionRule(id, req.Version, securityActor(r))
	switch {
	case errors.Is(err, db.ErrSecurityVersionNotFound):
		writeErr(w, 404, errSecVersionMissing)
		return
	case errors.Is(err, db.ErrSecurityRuleNotFound):
		writeErr(w, 404, errSecRuleMissing)
		return
	case err != nil:
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rule)
}

// GET /api/v1/security/rules/{id}/versions/{version}
func (s *Server) secGetRuleVersion(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad rule id")
		return
	}
	version, ok := pathInt(r, "version")
	if !ok || version <= 0 {
		writeErr(w, 400, "bad version")
		return
	}
	v, err := pg.GetRuleVersion(id, int(version))
	if errors.Is(err, db.ErrSecurityVersionNotFound) {
		writeErr(w, 404, errSecVersionMissing)
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, v)
}

// GET /api/v1/security/indicators?type=ipv4
func (s *Server) secListIndicators(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	kind := strings.TrimSpace(r.URL.Query().Get("type"))
	switch kind {
	case "", db.IndicatorIPv4, db.IndicatorIPv6, db.IndicatorDomain,
		db.IndicatorURL, db.IndicatorHash:
	default:
		writeErr(w, 400, "unknown indicator type: "+kind)
		return
	}
	list, err := pg.ListThreatIndicators(kind, atoiDefault(r.URL.Query().Get("limit"), 200))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"indicators": list})
}

// POST /api/v1/security/indicators/import
func (s *Server) secImportIndicators(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		SourceID   *int64 `json:"source_id"`
		Indicators []struct {
			Type       string   `json:"type"`
			Value      string   `json:"value"`
			Confidence *float64 `json:"confidence"`
		} `json:"indicators"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if len(req.Indicators) == 0 {
		writeErr(w, 400, "no indicators supplied")
		return
	}
	inputs := make([]db.IndicatorInput, 0, len(req.Indicators))
	for _, in := range req.Indicators {
		confidence := 0.5
		if in.Confidence != nil {
			confidence = *in.Confidence
		}
		inputs = append(inputs, db.IndicatorInput{
			Type:       in.Type,
			Value:      in.Value,
			Confidence: confidence,
		})
	}
	var sourceID int64
	if req.SourceID != nil {
		sourceID = *req.SourceID
	}
	n, err := pg.ImportIndicators(sourceID, inputs, securityActor(r))
	if errors.Is(err, db.ErrSecuritySourceNotFound) {
		writeErr(w, 404, errSecSourceMissing)
		return
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"imported": n})
}
