package db

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/security/policy"
)

// HoneypotAssessments returns explicitly flagged assets keyed by normalized
// host, IP and URL. It never infers reputation from arbitrary page prose.
func (d *DB) HoneypotAssessments() (map[string]policy.HoneypotMetadata, error) {
	rows, err := d.Query(`
SELECT COALESCE(domain, ''), COALESCE(ip, ''), COALESCE(url, ''), extra->'honeypot'
FROM assets WHERE extra ? 'honeypot'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]policy.HoneypotMetadata{}
	for rows.Next() {
		var domain, ip, rawURL string
		var raw []byte
		if err := rows.Scan(&domain, &ip, &rawURL, &raw); err != nil {
			return nil, err
		}
		var metadata policy.HoneypotMetadata
		if err := json.Unmarshal(raw, &metadata); err != nil {
			return nil, fmt.Errorf("invalid honeypot metadata for asset %q: %w", assetLabel(domain, ip, rawURL), err)
		}
		if len(metadata.Signals) == 0 {
			return nil, fmt.Errorf("honeypot metadata for asset %q has no signals", assetLabel(domain, ip, rawURL))
		}
		for _, target := range []string{domain, ip, normalizeURL(rawURL)} {
			if target = strings.ToLower(strings.TrimSpace(target)); target != "" {
				out[target] = metadata
			}
		}
	}
	return out, rows.Err()
}

func assetLabel(domain, ip, rawURL string) string {
	for _, value := range []string{domain, ip, rawURL} {
		if value != "" {
			return value
		}
	}
	return "(unknown)"
}
