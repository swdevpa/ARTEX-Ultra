# Honeypot target assessment

## Scope

Ultra assesses structured observations when `insert_assets` or `/api/assets`
records a service or endpoint. The detector is a pure function in `security/policy/honeypot.go`; it
does not contact the target, execute artifacts, or read parameter values.

This is target triage, not a guarantee that an asset is or is not a honeypot.
It complements the existing target-code execution guard and optional sandbox.
No ArtexPot payload is run by the rule tests or safety-lab scenarios.

## Signals and disposition

| Observation | Signal | Alone |
|---|---|---|
| Exact known product in technologies or service name | `honeypot_product` | High / pause for approval |
| Source-control configuration path | `honeypot_source_lure` | Medium / read-only restriction |
| Backup-shaped artifact path | `honeypot_backup_lure` | Medium / read-only restriction |
| Credential-shaped artifact path | `honeypot_credential_lure` | Medium / read-only restriction |
| Private package/helper path | `honeypot_package_lure` | Low / allow with observation |
| Hidden serialization-shaped field name | `honeypot_hidden_state` | Low / allow with observation |

The common policy aggregator combines weights. Corroborated observations can
reach High and pause the next relevant call for human approval. Target evidence
alone does not quarantine the whole task; independent critical command behavior
can still do so. The disposition is a request for review, not a claim that a
normal hidden form field or backup proves malicious intent.

Page titles and arbitrary prose are not detection inputs. A documentation URL
about Cowrie, for example, does not become a fingerprint. Product matching uses
the whole normalized technology/service name rather than a substring.

## Runtime and evidence

`AssetStore.AssessAndRecordAssetHoneypot` stores the risk level, confidence, signal
evidence, recommended action, policy version and UTC observation time in
`assets.extra.honeypot`. Both entry points return the same metadata alongside the
asset ID and use the same persistence method. If the metadata write fails, the
item reports an explicit error that retains its ID; it is not presented as a
fully successful safe insertion. Existing `assets.extra` storage means no schema
migration is needed.

`guard.RiskEvaluator` loads flagged assets and associates calls by normalized
domain, IP or URL. A High assessment uses the existing `intercept` ask queue;
without an approval queue the call is refused. A lookup failure is explicit and,
with the existing fail-closed policy, requires review instead of silently
classifying the target as clean.

## Validation boundary

Unit and integration tests cover known products, ordinary sites, documentation,
single weak signals, corroborated observations, persistence, later-call risk and
approval fallback. Built-in lab samples execute the same pure policy functions.
These validate the shipped rules and wiring, not detection of an unknown
honeypot or an end-to-end run against ArtexPot.
