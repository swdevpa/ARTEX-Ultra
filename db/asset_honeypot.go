package db

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/honeypot"
)

// RecordAssetHoneypot stores an explainable honeypot assessment on an asset
// (assets.extra.honeypot). A persistence failure is returned so the caller can
// report the asset as inserted but not assessed.
func (s *AssetStore) RecordAssetHoneypot(id int64, a honeypot.Assessment) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`
UPDATE assets
SET extra = jsonb_set(COALESCE(extra, '{}'::jsonb), '{honeypot}', $2::jsonb, true)
WHERE id = $1`, id, raw)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return fmt.Errorf("asset %d not found while recording honeypot assessment", id)
	}
	return nil
}

// AssessAndRecordAssetHoneypot is shared by the agent and HTTP asset entry
// points. A nil result means there was nothing suspicious to store.
func (s *AssetStore) AssessAndRecordAssetHoneypot(id int64, o honeypot.Observation) (*honeypot.Assessment, error) {
	a := honeypot.Assess(o)
	if len(a.Signals) == 0 {
		return nil, nil
	}
	a.ObservedAt = time.Now().UTC().Format(time.RFC3339)
	if err := s.RecordAssetHoneypot(id, a); err != nil {
		return nil, err
	}
	return &a, nil
}

// HighHoneypotHosts returns the hosts of assets whose stored assessment is
// high, keyed by lower-case host name or IP literal (from domain, ip and the
// URL's host), each with its assessment.
func (d *DB) HighHoneypotHosts() (map[string]honeypot.Assessment, error) {
	rows, err := d.Query(`
SELECT COALESCE(domain, ''), COALESCE(ip::text, ''), COALESCE(url, ''), extra->'honeypot'
FROM assets
WHERE extra ? 'honeypot' AND extra->'honeypot'->>'risk_level' = 'high'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]honeypot.Assessment{}
	for rows.Next() {
		var domain, ip, rawURL string
		var raw []byte
		if err := rows.Scan(&domain, &ip, &rawURL, &raw); err != nil {
			return nil, err
		}
		var a honeypot.Assessment
		if err := json.Unmarshal(raw, &a); err != nil || !a.High() {
			continue
		}
		for _, h := range []string{domain, strings.TrimSuffix(strings.TrimSuffix(ip, "/32"), "/128"), urlHost(rawURL)} {
			if h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), "."); h != "" {
				out[h] = a
			}
		}
	}
	return out, rows.Err()
}

func urlHost(raw string) string {
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return ""
}
