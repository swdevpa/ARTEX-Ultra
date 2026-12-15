package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/security/intel"
)

// intelPullMu serializes pulls so a scheduled run and an operator's "sync now"
// cannot import the same feed twice at once and produce duplicate pending rows.
var intelPullMu sync.Mutex

// pullSecuritySource fetches one feed and imports it through the same quarantine
// path as an uploaded document. The sync run is always closed, including on
// fetch/parse failure, so a broken source is visible instead of stuck running.
func (s *Server) pullSecuritySource(ctx context.Context, src *db.SecuritySource, trigger, actor string) (map[string]any, error) {
	if src == nil {
		return nil, db.ErrSecuritySourceNotFound
	}
	intelPullMu.Lock()
	defer intelPullMu.Unlock()

	pg := s.m.pg
	run, err := pg.StartSourceSyncRunWithTrigger(src.ID, actor, trigger)
	if err != nil {
		return nil, err
	}
	var since time.Time
	if src.CursorAt != nil {
		since = *src.CursorAt
	}
	authToken, err := pg.SecuritySourceAuthToken(src.ID)
	if err != nil {
		_ = pg.FinishSourceSyncRun(run.ID, "failed", 0, 0, err.Error())
		return nil, err
	}
	res, err := intel.FetchWithOptions(ctx, src.SourceType, src.SourceURI, src.DefaultFormat, intel.FetchOptions{
		Since: since, AuthToken: authToken,
	})
	if err != nil {
		_ = pg.FinishSourceSyncRun(run.ID, "failed", 0, 0, err.Error())
		return nil, err
	}

	imported, rejected := 0, 0
	// skipped counts MISP attributes that have no IOC counterpart. They are not
	// rejections: a filename attribute is simply out of scope, so they must not
	// turn an otherwise complete pull into "partial".
	skipped := 0
	if res.Empty {
		// Incremental pull with no new objects: success, zero imports.
	} else {
		switch res.Format {
		case "misp":
			parsed, parseErr := intel.ParseMisp(res.Body)
			if parseErr != nil {
				_ = pg.FinishSourceSyncRun(run.ID, "failed", 0, 0, parseErr.Error())
				return nil, parseErr
			}
			inputs := make([]db.IndicatorInput, 0, len(parsed.Indicators))
			for _, ind := range parsed.Indicators {
				inputs = append(inputs, db.IndicatorInput{
					Type: ind.Kind, Value: ind.Value, Confidence: ind.Confidence, Tags: ind.Tags,
				})
			}
			if _, importErr := pg.ImportIndicators(src.ID, inputs, actor); importErr != nil {
				_ = pg.FinishSourceSyncRun(run.ID, "failed", 0, 0, importErr.Error())
				return nil, importErr
			}
			imported, skipped = len(inputs), len(parsed.Skipped)
		case "stix":
			out, importErr := pg.ImportStixBundle(src.ID, &run.ID, string(res.Body), actor)
			if importErr != nil {
				_ = pg.FinishSourceSyncRun(run.ID, "failed", 0, 0, importErr.Error())
				return nil, importErr
			}
			imported, rejected = out.Accepted, out.Rejected
		case "sigma", "yara", "suricata":
			out, importErr := pg.ImportRuleDocuments(src.ID, &run.ID, res.Format, string(res.Body), actor)
			if importErr != nil {
				_ = pg.FinishSourceSyncRun(run.ID, "failed", 0, 0, importErr.Error())
				return nil, importErr
			}
			imported = len(out.Imports) - out.Rejected
			if imported < 0 {
				imported = 0
			}
			rejected = out.Rejected
		default:
			err = fmt.Errorf("unsupported feed format %q", res.Format)
			_ = pg.FinishSourceSyncRun(run.ID, "failed", 0, 0, err.Error())
			return nil, err
		}
	}

	status := "succeeded"
	switch {
	case imported == 0 && rejected > 0:
		status = "failed"
	case rejected > 0:
		status = "partial"
	}
	if err := pg.FinishSourceSyncRun(run.ID, status, imported, rejected, ""); err != nil {
		return nil, err
	}
	if (src.SourceType == "taxii" || src.SourceType == "misp") && (status == "succeeded" || status == "partial") {
		if err := pg.UpdateSecuritySourceCursor(src.ID, run.StartedAt); err != nil {
			log.Printf("[intel] advance cursor for source %d: %v", src.ID, err)
		}
	}
	return map[string]any{
		"run_id": run.ID, "status": status, "format": res.Format,
		"imported": imported, "rejected": rejected, "skipped": skipped,
	}, nil
}

// POST /api/v1/security/taxii/discover
// Discovery is read-only: it lists the collections the server advertises so an
// operator can pick one, then registers its `objects` URL as a taxii source.
func (s *Server) secDiscoverTaxii(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BaseURL   string `json:"base_url"`
		AuthToken string `json:"auth_token"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	collections, err := intel.DiscoverTaxiiCollections(r.Context(), req.BaseURL, req.AuthToken)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"collections": collections})
}

// POST /api/v1/security/sources/{id}/schedule
func (s *Server) secUpdateSourceSchedule(w http.ResponseWriter, r *http.Request) {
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
		SyncIntervalSeconds int     `json:"sync_interval_seconds"`
		DefaultFormat       string  `json:"default_format"`
		AuthToken           *string `json:"auth_token"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	src, err := pg.UpdateSecuritySourcePull(id, req.SyncIntervalSeconds, req.DefaultFormat, req.AuthToken)
	switch {
	case errors.Is(err, db.ErrSecuritySourceNotFound):
		writeErr(w, 404, errSecSourceMissing)
		return
	case err != nil:
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, src)
}

// StartIntelScheduler runs due http/taxii/file sources on their configured cadence.
// It is started by the process entrypoint, not by New, so unit tests that build
// a Server never spawn a background network loop.
func (s *Server) StartIntelScheduler(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	s.runDueIntelSources(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runDueIntelSources(ctx)
		}
	}
}

func (s *Server) runDueIntelSources(ctx context.Context) {
	sources, err := s.m.pg.ListDueSecuritySources(time.Now().UTC())
	if err != nil {
		log.Printf("[intel] list due sources: %v", err)
		return
	}
	for _, src := range sources {
		if ctx.Err() != nil {
			return
		}
		out, err := s.pullSecuritySource(ctx, src, "schedule", "scheduler")
		if err != nil {
			log.Printf("[intel] scheduled sync %q failed: %v", src.Name, err)
			continue
		}
		log.Printf("[intel] scheduled sync %q: %v", src.Name, out)
	}
}
