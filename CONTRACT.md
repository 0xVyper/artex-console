# artex-console recording contract (http://127.0.0.1:8899)

Applies to every write to the console, by script or by hand. The server (`app.py`) validates and answers
**422 with the list of errors** when the contract is broken. Use `console_client.py` (class `Task`), which
namespaces ids and raises with the server's messages.
Full example: `examples/register_example.py`.

## Rule zero: everything belongs to a task
`findings, evidence, commands, nodes, edges, retests, credentials, reports, activity` carry the `task_id` of an
existing task. Activity without a task only with `scope: "system"` (changes to the console, the KB or the memory,
never test work). Assets carry `task_ids: [...]`.

## Write order in a round
1. **task**: `title` (the question the task answers), `goal`, `scope` (rules followed), `target`, `status` (planned|running|paused|done|failed), `progress`, `created`, `updated`.
2. **commands**, at the moment they run: `ts, tool, cmd, out, exit, status, purpose`. `purpose` says **why** it ran. A token becomes `<TOKEN_...>`.
3. **evidence**: `filename, path` (file on disk) and/or `content` (redacted excerpt), `kind` (http|log|code|note|report), `created`, `verified`, `poe`, `command_ids`. If the raw output was not saved, say so in `content`.
4. **findings**: `ref` (the report number: A1, B-03...), `title, severity, verification, status, target, location, note, poc, impact, fix, command_ids, evidence_ids, created`.
   - `verification`: `verified` (reproduced; **requires** `command_ids` or `evidence_ids`), `code_review` (read in the code, not executed), `unverified` (observed without stored proof, or a hypothesis), `false_positive`.
   - `status`: open | retest_pending | fixed | accepted | wont_fix | false_positive.
   - `poc` = steps to reproduce (request, payload, expected result). A code line goes in `location`, not in `poc`. If it was not executed, write "NOT executed: reason".
   - **One report finding = one finding.** Never merge several into one nor leave one out: the console must match the report's findings table 1:1.
5. **nodes** (the task graph): one `begin` (target), one `goal` (the question), `intent` (what I set out to do), `fact` (what I observed, with `command_ids`), `hint` (assumption/lead) and **one `finding` node per finding**, with `finding_id`. No `x/y`: layout is automatic (`pinned: true` to fix a node).
6. **edges** (only between nodes of the same task): begin→goal `spawns`; goal→intent `spawns`; intent→fact `yields`; fact→finding `proves`; intent→finding `yields` (code-only finding); hypothesis→intent `derived_from`. Context from another task comes in as a cloned `hint` node, never as an edge across tasks.
7. **credentials** (never the value): `label, kind, principal, origin` (provided|discovered|created), `where_used, status` (active|to_revoke|revoked|rotated|expired), `note`. Every credential given to me or found goes here, and those that must be revoked stay `to_revoke`.
8. **retests**: `finding_id, ts, result` (still_vulnerable|fixed|partial|not_reproducible|blocked), `method, command_ids, evidence_ids, note`. After the retest, update the finding's `status`.
9. **report** (id `r_<task>`), when closing the round or writing a report to disk: `title, created, path, summary, scope, method, conclusion, not_tested, fixes[], traceability`.
10. **activity**: readable milestones of the round (`ts, icon, text`), with `task_id`.
11. `t.done()` (or `GET /api/tasks/<id>/bundle` → `lint`): **clear errors and warnings** before saying it is recorded. Info items (credential to revoke, pending retest) may remain.

## Secrets
The server refuses JWTs, PEM keys, AKIA..., sk-... in any field, and `password/secret/token/value/api_key/hash` fields in credentials. Redact before writing.

## API
- `GET /api/state` · `GET /api/rev` · `GET /api/lint` · `GET /api/tasks/<id>/bundle` · `GET /api/tasks/<id>/report.md`
- `POST /api/<coll>/<id>` replaces the document · `PATCH` merges · `DELETE /api/tasks/<id>?cascade=1` deletes the task and everything in it.
- UI: `#task/<id>/<tab>` (overview, sessions, exploration, findings, evidence, retests, credentials, assets, activity, report).
