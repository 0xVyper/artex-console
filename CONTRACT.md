# artex-console recording contract (http://127.0.0.1:8899)

Applies to every write to the console, by script or by hand. The server (`app.py`) validates and answers
**422 with the list of errors** when the contract is broken. Use `console_client.py` (class `Task`), which
namespaces ids and raises with the server's messages.
Full example: `examples/register_example.py`.

## Rule zero: everything belongs to a task
`findings, evidence, commands, nodes, edges, retests, credentials, reports, activity, detections, iocs, timeline` carry the `task_id` of an
existing task. Activity without a task only with `scope: "system"` (changes to the console, the KB or the memory,
never test work). Assets carry `task_ids: [...]`.

## Write order in a round
1. **task**: `kind` (pentest|purple = **Offense** side; incident|intel = **Defense** side; dashboards, menus and lists are split by it, so every new task carries a `kind`), `title` (the question the task answers), `goal`, `scope` (rules followed), `target`, `status` (planned|running|paused|done|failed), `progress`, `created`, `updated`.
2. **commands**, at the moment they run: `ts, tool, cmd, out, exit, status, purpose`. `purpose` says **why** it ran. A token becomes `<TOKEN_...>`.
3. **evidence**: `filename, path` (file on disk) and/or `content` (redacted excerpt), `kind` (http|log|code|note|report), `created`, `verified`, `poe`, `command_ids`. If the raw output was not saved, say so in `content`.
4. **findings**: `ref` (the report number: A1, B-03...), `title, severity, verification, status, target, location, note, poc, impact, fix, command_ids, evidence_ids, created`.
   - `verification`: `verified` (reproduced; **requires** `command_ids` or `evidence_ids`), `code_review` (read in the code, not executed), `unverified` (observed without stored proof, or a hypothesis), `false_positive`.
   - `status`: open | retest_pending | fixed | accepted | wont_fix | false_positive.
   - `poc` = steps to reproduce (request, payload, expected result). A code line goes in `location`, not in `poc`. If it was not executed, write "NOT executed: reason".
   - **CVSS**: write only `cvss_vector` (`CVSS:4.0/AV:...`). The server computes `cvss`, `cvss_severity` and `cvss_kind` (CVSS-B, or CVSS-BT when `E:A` marks a vulnerability exploited in an incident). Never type the score. A severity 2+ bands away from the CVSS band raises a warning: justify it in `note` or align it.
   - **One report finding = one finding.** Never merge several into one nor leave one out: the console must match the report's findings table 1:1.
5. **nodes** (the task graph): one `begin` (target), one `goal` (the question), `intent` (what I set out to do), `fact` (what I observed, with `command_ids`), `hint` (assumption/lead) and **one `finding` node per finding**, with `finding_id`. No `x/y`: layout is automatic (`pinned: true` to fix a node).
6. **edges** (only between nodes of the same task): begin→goal `spawns`; goal→intent `spawns`; intent→fact `yields`; fact→finding `proves`; intent→finding `yields` (code-only finding); hypothesis→intent `derived_from`. Context from another task comes in as a cloned `hint` node, never as an edge across tasks.
7. **credentials** (never the value): `label, kind, principal, origin` (provided|discovered|created), `where_used, status` (active|to_revoke|revoked|rotated|expired), `note`. Every credential given to me or found goes here, and those that must be revoked stay `to_revoke`.
8. **retests**: `finding_id, ts, result` (still_vulnerable|fixed|partial|not_reproducible|blocked), `method, command_ids, evidence_ids, note`. After the retest, update the finding's `status`.
9. **report** (id `r_<task>`), when closing the round or writing a report to disk: `title, created, path, summary, scope, method, conclusion, not_tested, fixes[], traceability`.
10. **activity**: readable milestones of the round (`ts, icon, text`), with `task_id`.
11. `t.done()` (or `GET /api/tasks/<id>/bundle` → `lint`): **clear errors and warnings** before saying it is recorded. Info items (credential to revoke, pending retest) may remain.

## Defense side: purple, incident response, threat intel
12. **detections** (one per technique tested or used by the adversary): `technique` (ATT&CK id, e.g. T1190), `technique_name, tactic` (ATT&CK slug: initial-access...), `finding_id`, `procedure`, `expected` (what the defense should see), `data_source` (log stream, proxy, WAF), `query`, `outcome`, `ts_attack/ts_detect` (UTC, gives time-to-detect), `rule_status` (none|proposed|experimental|test|stable|deprecated), `rule_path` (Sigma), `mode`, `note`.
    - `outcome`: none (no telemetry) → telemetry (logged, no alert) → detection (alert fired) → prevention (blocked). `not_checked` = not looked yet; `not_verifiable` = the log expired or no source exists. **Never record `none` without looking:** none/telemetry/detection/prevention require `data_source` plus `query` or `evidence_ids`/`command_ids`.
    - A gap (none/telemetry) without a proposed rule is a warning. A generated rule stays `experimental` until it fires on a real positive and stays quiet on a benign twin; never invent log samples.
    - Coverage uses the **weakest** procedure per technique: one blocked attempt does not hide an unchecked one.
13. **incident task** also carries `severity`, `nist_impact` {functional none|low|medium|high, information [privacy|proprietary|integrity|none], recoverability regular|supplemented|extended|not_recoverable, note} and `metrics` [{k, label, value, note}] (accounts taken, requests, distinct IPs, data read, confirmed loss...). Exploited vulnerabilities become findings of the incident task (ref V1..) with a CVSS `E:A` vector, and detections point to them through `finding_id`.
14. **timeline** (NIST SP 800-61): `ts` (UTC ending in Z), `actor` (attacker|defender|tester|system), `phase` (preparation|attack|detection|analysis|containment|eradication|recovery|post-incident), `claim` (OBS|MEAS|CODE|INF|HYP), `text`, `technique/technique_name/tactic`, `source`, `evidence_ids`, `wave` (e.g. "wave 1"). OBS/MEAS need `source` or `evidence_ids`. Per wave the UI computes time to detect / contain / eradicate and how long the attacker stayed active after the first containment. An incident without a timeline is a warning.
15. **iocs**: `value` (stored refanged; the server refangs and normalizes), `type` (ipv4|ipv6|domain|url|email|md5|sha1|sha256|user_agent|path|artifact|asn|cidr), `role`, `confidence` (high = attributed to the actor; medium = seen but shared infra; low = mentioned), `tlp` (TLP 2.0), `status` (active|watch|blocked|expired|false_positive), `first_seen/last_seen`, `sightings`, `valid_until`, `actor_id`, `techniques[]`, `source` or `evidence_ids`. Never block CDN or own infrastructure: use `watch`.
16. **actors** (global, id `act_<slug>`): name clusters by behaviour before any public name. `name, aliases[], attribution` (cluster|actor|sponsor), `confidence`, `source_score` (Admiralty, e.g. B2), `tlp`, `summary`, `diamond{adversary,capability,infrastructure,victim}`, `techniques[]` + `technique_names{}` + `technique_tactics{}`, `first_seen/last_seen`, `task_ids[]`, `gaps`.

## Secrets
The server refuses JWTs, PEM keys, AKIA..., sk-... in any field, and `password/secret/token/value/api_key/hash` fields in credentials. Redact before writing.

## API
- `GET /api/state` · `GET /api/rev` · `GET /api/lint` · `GET /api/tasks/<id>/bundle` · `GET /api/tasks/<id>/report.md`
- `POST /api/<coll>/<id>` replaces the document · `PATCH` merges · `DELETE /api/tasks/<id>?cascade=1` deletes the task and everything in it.
- Exports: `GET /api/export/iocs.csv?status=active,watch&min_conf=medium&defang=1&task=<id>`, `/api/export/iocs.stix.json` (STIX 2.1, TLP as statement marking), `/api/export/navigator.json?task=<id>` (ATT&CK Navigator layer, 0 none … 3 prevention).
- UI: `#dashboard` (offense), `#defense`, `#task/<id>/<tab>`. Offense tabs: overview, sessions, exploration, findings, defense, evidence, retests, credentials, assets, activity, report. Defense tabs: overview, timeline, chain, defense, iocs, findings, evidence, activity, report.
