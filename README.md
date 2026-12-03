# artex-console

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/0xVyper/artex-console)

A local dashboard to record and follow security work (pentest, code review, incident response, threat intel) done by an
AI assistant or by scripts. Two sides, kept apart by the task `kind`:

- **Offense** (pentest, purple): tasks, commands, evidence, findings with **CVSS 4.0** (computed server-side from the
  vector), exploration graph, credentials, retests and report.
- **Defense** (incident, intel): incident timeline (NIST SP 800-61 phases, swimlane chart), attack chain graph over
  ATT&CK tactics, detections on the none → telemetry → detection → prevention ladder, response times per attack wave
  (time to detect / contain / eradicate, activity after containment), NIST impact classification, IOCs with TLP and
  shelf life, threat clusters (Diamond model, Admiralty score), and exports to CSV, STIX 2.1 and ATT&CK Navigator.

The server validates what is written (the **contract**, in `CONTRACT.md`):
- a `verified` finding needs a linked command or evidence;
- graph edges never cross tasks;
- a credential never stores its value;
- JWTs, PEM keys, `AKIA...` and `sk-...` are refused in any field;
- a detection outcome (`none`/`telemetry`/`detection`/`prevention`) needs the data source and query that were checked;
- IOCs are refanged and validated (hash length, IPv4), timeline timestamps must be UTC.

That keeps the record auditable and the report 1:1 with what was proven.

It started as a companion to [ARTEX](https://github.com/BaaRai/ARTEX) (an independent project, AGPL-3.0), hence the name
and the look, but it runs on its own with its own Postgres.

## Run
```bash
cp .env.example .env        # change PGPASSWORD
docker compose up -d --build
# open http://127.0.0.1:8899
```
Without Docker: Python 3.9+, `pip install psycopg2-binary cvss`, `PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE` pointing at a
Postgres, and `python3 app.py`. The `console` schema is created on first start. To reuse the Postgres of an ARTEX install,
just point the `PG*` variables at it.

## Record
Use `console_client.py` (class `Task`), which namespaces ids and raises with the server's messages:
```bash
CONSOLE_URL=http://127.0.0.1:8899 python3 examples/register_example.py
```
The example records a full round against a fictional target (task → command → evidence → finding → graph → credential →
report → activity) and ends with the lint. Order and fields are in `CONTRACT.md`.
`examples/register_incident_example.py` does the same for the defense side (timeline, detections, IOCs, cluster).

API: `GET /api/state` · `/api/rev` · `/api/lint` · `/api/tasks/<id>/bundle` · `/api/tasks/<id>/report.md` ·
`/api/export/iocs.csv` · `/api/export/iocs.stix.json` · `/api/export/navigator.json` ·
`POST /api/<collection>/<id>` (replace) · `PATCH` (merge) · `DELETE /api/tasks/<id>?cascade=1`.

## Skill catalog (optional)
Create `skills.seed.json` (kept out of git) with `[{"id","name","group","path","desc"}]` to fill the skills tab on first
start, or write them later with `POST /api/skills/<id>`.

## kb-memoria integration
[kb-memoria](https://github.com/0xVyper/kb-memoria) imports findings from the console (`kb import-console`) and syncs the
verification status (`kb sync`).

## Security
- **No login:** the API has no authentication and is meant for local use. `docker-compose` publishes the port on `127.0.0.1` only. Do not expose it on a network.
- **CSRF:** writes coming from another site are refused (`Origin`/`Sec-Fetch-Site` headers), so a page open in the browser cannot write or delete data. Local scripts, which send no `Origin`, can still write.
- **Data:** the database lives in the `console-db` volume. `.env` and backups are in `.gitignore`.
- **CDNs:** the UI loads React, React Flow and fonts from public CDNs (cdnjs, jsdelivr, Google Fonts). For fully offline use, download those files and change the URLs in `index.html`.

## License
MIT, see `LICENSE`.
