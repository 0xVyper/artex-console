#!/usr/bin/env python3
"""ARTEX Console backend: serves the UI and a small JSON API over its own `console`
schema in a Postgres database (its own, or the one of an ARTEX install). Claude Code
(or your scripts) write here; humans read the UI.

Data model (see CONTRACT.md): everything except tasks, assets and skills belongs to
exactly one task (`task_id`). The server validates links on write, so a finding cannot
claim `verified` without evidence or a command, an edge cannot cross tasks and a
credential cannot carry a secret value.
"""
import json, os, re, time
try:
    from cvss import CVSS3, CVSS4
except ImportError:  # then the score is not computed and validation warns
    pass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import psycopg2
from psycopg2.extras import Json

COLLS = ["tasks", "findings", "evidence", "assets", "activity", "nodes", "edges", "commands",
         "skills", "retests", "credentials", "reports", "detections", "iocs", "timeline", "actors"]
TASK_SCOPED = ["findings", "evidence", "activity", "nodes", "edges", "commands", "retests", "credentials", "reports",
               "detections", "iocs", "timeline"]
TACTICS = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation",
           "defense-evasion", "credential-access", "discovery", "lateral-movement", "collection", "command-and-control",
           "exfiltration", "impact"]
TECH_RX = re.compile(r"^T\d{4}(\.\d{3})?$")
HERE = os.path.dirname(os.path.abspath(__file__))

ENUMS = {
    ("tasks", "status"): {"planned", "running", "paused", "done", "failed", "created", "queued"},
    ("findings", "severity"): {"critical", "high", "medium", "low", "info"},
    ("findings", "verification"): {"verified", "code_review", "unverified", "false_positive"},
    ("findings", "status"): {"open", "pending", "retest_pending", "fixed", "accepted", "wont_fix", "false_positive"},
    ("nodes", "type"): {"begin", "goal", "intent", "fact", "hint", "finding", "digest"},
    ("edges", "rel"): {"spawns", "derived_from", "yields", "proves"},
    ("retests", "result"): {"still_vulnerable", "fixed", "partial", "not_reproducible", "blocked"},
    ("credentials", "status"): {"active", "to_revoke", "revoked", "rotated", "expired"},
    ("credentials", "origin"): {"provided", "discovered", "created"},
    ("commands", "status"): {"done", "running", "failed", "queued"},
    ("tasks", "kind"): {"pentest", "incident", "purple", "intel"},
    # purple: the none/telemetry/detection/prevention ladder, plus honest "we did not / cannot look"
    ("detections", "outcome"): {"none", "telemetry", "detection", "prevention", "not_checked", "not_verifiable"},
    ("detections", "rule_status"): {"none", "proposed", "experimental", "test", "stable", "deprecated"},
    ("detections", "mode"): {"authorized-active", "passive", "offline", "simulation", "tabletop"},
    ("detections", "tactic"): set(TACTICS),
    ("iocs", "type"): {"ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "user_agent", "path", "artifact", "asn", "cidr"},
    ("iocs", "role"): {"c2", "scanner", "exploit-source", "staging", "exfil", "phishing-sender", "dropped-file", "persistence", "tool", "infra", "victim-asset"},
    ("iocs", "confidence"): {"high", "medium", "low"},
    ("iocs", "tlp"): {"RED", "AMBER+STRICT", "AMBER", "GREEN", "CLEAR"},
    ("iocs", "status"): {"active", "watch", "blocked", "expired", "false_positive"},
    ("timeline", "actor"): {"attacker", "defender", "system", "tester"},
    ("timeline", "phase"): {"preparation", "attack", "detection", "analysis", "containment", "eradication", "recovery", "post-incident"},
    ("timeline", "claim"): {"OBS", "MEAS", "CODE", "INF", "HYP"},
    ("timeline", "tactic"): set(TACTICS),
    ("actors", "attribution"): {"cluster", "actor", "sponsor"},
    ("actors", "confidence"): {"high", "medium", "low"},
    ("actors", "tlp"): {"RED", "AMBER+STRICT", "AMBER", "GREEN", "CLEAR"},
}
LINK_FIELDS = {  # field -> collection it points to (must exist and share the task)
    "evidence_ids": "evidence", "command_ids": "commands", "finding_ids": "findings",
    "ioc_ids": "iocs", "detection_ids": "detections",
}
SECRET_KEYS = {"password", "senha", "secret", "client_secret", "token", "value", "api_key", "apikey", "hash", "private_key"}
SECRET_RX = [
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),  # JWT
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"),
]

# Only the skill catalogue is seeded, and only from skills.seed.json if you create one
# (list of {"id","name","group","path","desc"}). Tasks/findings are never seeded: an empty
# table must stay empty instead of resurrecting example data.
def _load_skills():
    p = os.path.join(HERE, "skills.seed.json")
    if not os.path.exists(p):
        return []
    with open(p, encoding="utf-8") as fh:
        return [(s["id"], s["name"], s.get("group", ""), s.get("path", ""), s.get("desc", "")) for s in json.load(fh)]


SKILLS = _load_skills()

DDL = "CREATE SCHEMA IF NOT EXISTS console;\n" + "".join(
    "CREATE TABLE IF NOT EXISTS console.%s (id text PRIMARY KEY, data jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now());\n" % c
    for c in COLLS)


def connect():
    # libpq reads PGHOST/PGPORT/PGUSER/PGPASSWORD/PGDATABASE from the environment
    return psycopg2.connect(connect_timeout=5)


def init_db():
    last = None
    for _ in range(30):
        try:
            c = connect(); cur = c.cursor()
            cur.execute(DDL)
            cur.execute("SELECT count(*) FROM console.skills")
            if cur.fetchone()[0] == 0:
                for rid, name, group, path, desc in SKILLS:
                    cur.execute("INSERT INTO console.skills (id, data) VALUES (%s, %s) ON CONFLICT (id) DO NOTHING",
                                (rid, Json({"name": name, "group": group, "path": path, "desc": desc})))
            c.commit(); cur.close(); c.close()
            print("[init] schema ready", flush=True)
            return
        except Exception as e:
            last = e; print("[init] waiting for postgres: %s" % e, flush=True); time.sleep(2)
    raise SystemExit("could not init db: %s" % last)


def get_state():
    c = connect(); cur = c.cursor(); out = {}
    for coll in COLLS:
        cur.execute("SELECT id, data, extract(epoch from updated_at) FROM console.%s" % coll)
        out[coll] = [dict(r[1], _id=r[0], _updated=float(r[2])) for r in cur.fetchall()]
    cur.close(); c.close(); return out


def get_rev():
    c = connect(); cur = c.cursor()
    union = " UNION ALL ".join("SELECT updated_at FROM console.%s" % coll for coll in COLLS)
    cur.execute("SELECT coalesce(extract(epoch from max(updated_at)),0), count(*) FROM (%s) t" % union)
    mx, ct = cur.fetchone(); cur.close(); c.close()
    return "%s-%s" % (mx, ct)


def get_one(cur, coll, rid):
    cur.execute("SELECT data FROM console.%s WHERE id = %%s" % coll, (rid,))
    r = cur.fetchone()
    return r[0] if r else None


def ids_with_task(cur, coll, ids):
    if not ids:
        return {}
    cur.execute("SELECT id, data->>'task_id' FROM console.%s WHERE id = ANY(%%s)" % coll, (list(ids),))
    return dict(cur.fetchall())


def resolve_task(cur, tid):
    """Map legacy task ids ('3', 'recon', 'tc1') to the stored id ('t3', 't_recon', 't_tc1')."""
    if tid is None or tid == "":
        return None
    tid = str(tid)
    for cand in (tid, "t" + tid, "t_" + tid, re.sub(r"^t_?", "", tid)):
        if get_one(cur, "tasks", cand) is not None:
            return cand
    return False


def find_secrets(obj, path=""):
    hits = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            hits += find_secrets(v, path + "." + k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            hits += find_secrets(v, "%s[%d]" % (path, i))
    elif isinstance(obj, str):
        for rx in SECRET_RX:
            if rx.search(obj):
                hits.append("%s looks like a secret (%s); redact it" % (path.lstrip("."), rx.pattern[:18]))
    return hits


def validate(cur, coll, rid, d):
    """Return (normalized_doc, errors, warnings)."""
    errs, warns = [], []
    d = {k: v for k, v in d.items() if not k.startswith("_")}
    for (c, f), allowed in ENUMS.items():
        if c == coll and f in d and d[f] not in allowed:
            errs.append("%s must be one of %s" % (f, sorted(allowed)))
    errs += find_secrets(d)

    if coll in TASK_SCOPED:
        if coll == "activity" and d.get("scope") == "system":
            d["task_id"] = None
        else:
            t = resolve_task(cur, d.get("task_id"))
            if t is None:
                errs.append("task_id is required (activity without a task needs scope='system')")
            elif t is False:
                errs.append("task_id %r does not exist; create the task first" % d.get("task_id"))
            else:
                d["task_id"] = t
    tid = d.get("task_id")

    for field, target in LINK_FIELDS.items():
        if field in d:
            if not isinstance(d[field], list):
                errs.append("%s must be a list" % field); continue
            found = ids_with_task(cur, target, d[field])
            for x in d[field]:
                if x not in found:
                    errs.append("%s: %s %r does not exist (write it first)" % (field, target, x))
                elif tid and found[x] != tid:
                    errs.append("%s: %r belongs to task %s, not %s" % (field, x, found[x], tid))

    if coll == "findings":
        for f in ("title", "severity", "verification"):
            if not d.get(f):
                errs.append("finding needs %s" % f)
        if d.get("verification") == "verified" and not (d.get("evidence_ids") or d.get("command_ids")):
            errs.append("verified finding needs evidence_ids or command_ids (or use code_review/unverified)")
        if not d.get("poc"):
            warns.append("finding has no poc (steps to reproduce)")
        if not d.get("fix"):
            warns.append("finding has no fix")
        # CVSS: the score is always computed here from the vector, never typed by hand
        for k in ("cvss", "cvss_severity", "cvss_kind"):
            d.pop(k, None)
        vec = (d.get("cvss_vector") or "").strip()
        if vec:
            try:
                if vec.startswith("CVSS:4.0/"):
                    c = CVSS4(vec)
                    d["cvss"] = float(c.base_score)
                    d["cvss_severity"] = str(c.severity).lower()
                    has_t = "/E:" in vec and "/E:X" not in vec
                    has_e = any(("/%s:" % m) in vec for m in ("CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA"))
                    d["cvss_kind"] = "CVSS-B" + ("T" if has_t else "") + ("E" if has_e else "")
                elif vec.startswith("CVSS:3."):
                    c = CVSS3(vec)
                    d["cvss"] = float(c.scores()[0])
                    d["cvss_severity"] = str(c.severities()[0]).lower()
                    d["cvss_kind"] = "CVSS 3.x"
                else:
                    errs.append("cvss_vector must start with CVSS:4.0/ (or CVSS:3.1/)")
                d["cvss_vector"] = vec
            except NameError:
                warns.append("cvss library not installed: score not computed")
            except Exception as e:
                errs.append("invalid cvss_vector: %s" % e)
            order = ["info", "low", "medium", "high", "critical"]
            cs = "info" if d.get("cvss_severity") == "none" else d.get("cvss_severity")
            if cs in order and d.get("severity") in order and abs(order.index(d["severity"]) - order.index(cs)) >= 2:
                warns.append("severity %s is far from CVSS %s (%s): justify in note" % (d["severity"], d.get("cvss"), cs))
    elif coll == "nodes":
        if not d.get("type") or not d.get("label"):
            errs.append("node needs type and label")
        if d.get("finding_id"):
            f = get_one(cur, "findings", d["finding_id"])
            if f is None:
                errs.append("finding_id %r does not exist" % d["finding_id"])
            elif f.get("task_id") != tid:
                errs.append("finding_id %r belongs to another task" % d["finding_id"])
        elif d.get("type") == "finding":
            warns.append("finding node without finding_id")
    elif coll == "edges":
        found = ids_with_task(cur, "nodes", [d.get("from"), d.get("to")])
        for end in ("from", "to"):
            n = d.get(end)
            if n not in found:
                errs.append("edge %s node %r does not exist (write nodes before edges)" % (end, n))
            elif found[n] != tid:
                errs.append("edge %s node %r belongs to task %s, not %s" % (end, n, found[n], tid))
    elif coll == "retests":
        f = get_one(cur, "findings", d.get("finding_id") or "")
        if f is None:
            errs.append("retest needs an existing finding_id")
        elif f.get("task_id") != tid:
            errs.append("retest finding belongs to another task")
        if not d.get("result"):
            errs.append("retest needs result")
        if not (d.get("evidence_ids") or d.get("command_ids")):
            warns.append("retest without evidence_ids/command_ids")
    elif coll == "credentials":
        bad = SECRET_KEYS.intersection(k.lower() for k in d)
        if bad:
            errs.append("credentials never store secret values; drop field(s) %s and describe where it lives" % sorted(bad))
        if not d.get("label") or not d.get("status"):
            errs.append("credential needs label and status")
    elif coll == "commands":
        if not d.get("cmd"):
            errs.append("command needs cmd")
        if not d.get("purpose"):
            warns.append("command without purpose (why it was run)")
    elif coll == "evidence":
        if not (d.get("content") or d.get("path")):
            errs.append("evidence needs content or path")
    elif coll == "tasks":
        if not d.get("title"):
            errs.append("task needs title")
    elif coll == "detections":
        if not d.get("technique") or not TECH_RX.match(str(d.get("technique"))):
            errs.append("detection needs technique as an ATT&CK id (T1190, T1059.004)")
        if not d.get("outcome"):
            errs.append("detection needs outcome (none|telemetry|detection|prevention|not_checked|not_verifiable)")
        if d.get("finding_id"):
            f = get_one(cur, "findings", d["finding_id"])
            if f is None or f.get("task_id") != tid:
                errs.append("finding_id %r missing or in another task" % d["finding_id"])
        if d.get("outcome") in ("telemetry", "detection", "prevention", "none"):
            if not (d.get("query") or d.get("evidence_ids") or d.get("command_ids")):
                errs.append("outcome %s needs the query/evidence that was checked (otherwise use not_checked)" % d["outcome"])
            if not d.get("data_source"):
                errs.append("outcome %s needs data_source (which log/stream was looked at)" % d["outcome"])
        if d.get("outcome") == "detection" and d.get("ts_attack") and not d.get("ts_detect"):
            warns.append("detection without ts_detect: time-to-detect cannot be measured")
        if d.get("rule_status") in ("experimental", "test", "stable") and not d.get("rule_path"):
            warns.append("rule_status set but no rule_path (Sigma file)")
    elif coll == "iocs":
        v = str(d.get("value") or "").strip()
        v = (v.replace("hxxp", "http").replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[@]", "@").replace("[at]", "@"))
        if d.get("type") in ("domain", "email"):
            v = v.lower()
        if d.get("type") in ("md5", "sha1", "sha256"):
            v = v.lower()
            want = {"md5": 32, "sha1": 40, "sha256": 64}[d["type"]]
            if not re.fullmatch(r"[0-9a-f]{%d}" % want, v):
                errs.append("%s must be %d hex chars" % (d["type"], want))
        if d.get("type") == "ipv4":
            m = re.fullmatch(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})", v)
            if not m or any(int(x) > 255 for x in m.groups()):
                errs.append("invalid ipv4")
            elif v.startswith(("10.", "192.168.", "127.")) or re.match(r"172\.(1[6-9]|2\d|3[01])\.", v):
                warns.append("private/loopback address: an indicator only inside this network")
        d["value"] = v
        for f in ("value", "type", "role", "confidence", "tlp", "status"):
            if not d.get(f):
                errs.append("ioc needs %s" % f)
        if not (d.get("evidence_ids") or d.get("source")):
            errs.append("ioc needs evidence_ids or source (where it was seen)")
        if d.get("actor_id") and get_one(cur, "actors", d["actor_id"]) is None:
            errs.append("actor_id %r does not exist" % d["actor_id"])
        for t in d.get("techniques", []):
            if not TECH_RX.match(str(t)):
                errs.append("technique %r is not an ATT&CK id" % t)
    elif coll == "timeline":
        for f in ("ts", "actor", "phase", "claim", "text"):
            if not d.get(f):
                errs.append("timeline event needs %s" % f)
        if d.get("ts") and not re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d)?(\.\d+)?Z$", str(d["ts"])):
            errs.append("ts must be UTC ISO-8601 ending in Z")
        if d.get("technique") and not TECH_RX.match(str(d["technique"])):
            errs.append("technique must be an ATT&CK id")
        if d.get("claim") in ("OBS", "MEAS") and not (d.get("evidence_ids") or d.get("source")):
            errs.append("OBS/MEAS event needs evidence_ids or source (log stream/query)")
    elif coll == "actors":
        for f in ("name", "attribution", "confidence"):
            if not d.get(f):
                errs.append("actor needs %s" % f)
        for t in d.get("techniques", []):
            if not TECH_RX.match(str(t)):
                errs.append("technique %r is not an ATT&CK id" % t)
        if d.get("source_score") and not re.fullmatch(r"[A-F][1-6]", str(d["source_score"])):
            errs.append("source_score must be Admiralty code like B2")
    return d, errs, warns


def upsert(coll, rid, d, merge=False):
    c = connect(); cur = c.cursor()
    try:
        if merge:
            cur_doc = get_one(cur, coll, rid) or {}
            cur_doc.update({k: v for k, v in d.items() if not k.startswith("_")})
            d = cur_doc
        d, errs, warns = validate(cur, coll, rid, d)
        if errs:
            c.rollback(); return 422, {"ok": False, "errors": errs, "warnings": warns}
        cur.execute("INSERT INTO console.%s (id, data, updated_at) VALUES (%%s, %%s, now()) "
                    "ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, updated_at = now()" % coll, (rid, Json(d)))
        if coll in TASK_SCOPED and d.get("task_id"):  # keep the task's "last touched" honest
            cur.execute("UPDATE console.tasks SET updated_at = now() WHERE id = %s", (d["task_id"],))
        c.commit()
        return 200, {"ok": True, "id": rid, "warnings": warns}
    finally:
        cur.close(); c.close()


def delete(coll, rid, cascade=False):
    c = connect(); cur = c.cursor()
    n = 0
    if coll == "tasks" and cascade:
        for child in TASK_SCOPED:
            cur.execute("DELETE FROM console.%s WHERE data->>'task_id' = %%s" % child, (rid,))
            n += cur.rowcount
    cur.execute("DELETE FROM console.%s WHERE id = %%s" % coll, (rid,))
    n += cur.rowcount
    c.commit(); cur.close(); c.close()
    return n


# ---------- quality lint ----------

def lint(state, only_task=None):
    by = {k: {x["_id"]: x for x in v} for k, v in state.items()}
    out = {}
    for t in state["tasks"]:
        tid = t["_id"]
        if only_task and tid != only_task:
            continue
        mine = {k: [x for x in state[k] if x.get("task_id") == tid] for k in TASK_SCOPED}
        issues = []
        fnodes = {n.get("finding_id") for n in mine["nodes"] if n.get("finding_id")}
        retested = {r.get("finding_id") for r in mine["retests"]}
        for f in mine["findings"]:
            fid = f["_id"]
            if f.get("verification") == "verified" and not (f.get("evidence_ids") or f.get("command_ids")):
                issues.append(("error", fid, "verified without linked evidence/command"))
            if not f.get("poc") or len(f.get("poc", "")) < 60:
                issues.append(("warn", fid, "poc missing or too short to reproduce"))
            if not f.get("fix"):
                issues.append(("warn", fid, "no fix recorded"))
            if fid not in fnodes and t.get("kind") not in ("incident", "intel"):  # defense graph = attack chain from timeline
                issues.append(("warn", fid, "finding not on the task graph"))
            if f.get("status") == "retest_pending" and fid not in retested:
                issues.append(("info", fid, "retest pending"))
        for cmd in mine["commands"]:
            if not cmd.get("purpose"):
                issues.append(("info", cmd["_id"], "command without purpose"))
        if mine["findings"] and not mine["nodes"] and t.get("kind") not in ("incident", "intel"):
            issues.append(("warn", tid, "task has findings but no graph"))
        roots = [n for n in mine["nodes"] if n.get("type") == "begin"]
        if mine["nodes"] and not roots:
            issues.append(("warn", tid, "graph has no begin node"))
        if t.get("status") == "done" and not mine["reports"]:
            issues.append(("warn", tid, "task done without report"))
        for cr in mine["credentials"]:
            if cr.get("status") == "to_revoke":
                issues.append(("info", cr["_id"], "credential still to revoke"))
        for dt in mine["detections"]:
            if dt.get("outcome") == "not_checked":
                issues.append(("warn", dt["_id"], "detection not checked: look in the logs and set the outcome"))
            if dt.get("outcome") in ("none", "telemetry") and dt.get("rule_status", "none") == "none":
                issues.append(("warn", dt["_id"], "gap without a proposed rule"))
        if t.get("kind") == "incident" and not mine["timeline"]:
            issues.append(("warn", tid, "incident task without timeline"))
        for f in mine["findings"]:
            if f.get("verification") == "verified" and t.get("kind") in ("pentest", "purple", None) and \
                    not any(dt.get("finding_id") == f["_id"] for dt in mine["detections"]):
                issues.append(("info", f["_id"], "verified finding has no detection record (did the blue side see it?)"))
        for io in mine["iocs"]:
            if io.get("valid_until") and io["valid_until"] < time.strftime("%Y-%m-%d") and io.get("status") == "active":
                issues.append(("warn", io["_id"], "ioc past valid_until but still active"))
        out[tid] = [{"level": a, "ref": b, "msg": m} for a, b, m in issues]
    return out


# ---------- report export ----------

SEV_TXT = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
VER_TXT = {"verified": "Verified", "code_review": "Code review", "unverified": "Unverified", "false_positive": "False positive"}
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# ---------- exports (TI / purple) ----------
import csv, io as _io, uuid
_NS = uuid.UUID("6b6f2f7e-5a2b-4c8e-9a3e-0c0a5e5a7e11")


def defang(v, typ):
    if typ in ("url", "domain", "ipv4", "email"):
        v = v.replace("http", "hxxp", 1).replace(".", "[.]").replace("@", "[@]")
    return v


def iocs_filtered(state, q):
    out = state["iocs"]
    if q.get("status"):
        out = [i for i in out if i.get("status") in q["status"].split(",")]
    if q.get("min_conf"):
        rank = {"low": 0, "medium": 1, "high": 2}
        out = [i for i in out if rank.get(i.get("confidence"), 0) >= rank.get(q["min_conf"], 0)]
    if q.get("task"):
        out = [i for i in out if i.get("task_id") == q["task"]]
    return out


def iocs_csv(state, q):
    buf = _io.StringIO(); w = csv.writer(buf)
    w.writerow(["indicator", "type", "role", "confidence", "first_seen", "last_seen", "tlp", "status", "valid_until", "task", "source"])
    for i in iocs_filtered(state, q):
        v = defang(i["value"], i["type"]) if q.get("defang") else i["value"]
        w.writerow([v, i["type"], i.get("role", ""), i.get("confidence", ""), i.get("first_seen", ""), i.get("last_seen", ""),
                    i.get("tlp", ""), i.get("status", ""), i.get("valid_until", ""), i.get("task_id", ""), i.get("source", "")])
    return buf.getvalue()


STIX_PATTERN = {
    "ipv4": "[ipv4-addr:value = '%s']", "ipv6": "[ipv6-addr:value = '%s']", "domain": "[domain-name:value = '%s']",
    "url": "[url:value = '%s']", "email": "[email-addr:value = '%s']", "md5": "[file:hashes.MD5 = '%s']",
    "sha1": "[file:hashes.'SHA-1' = '%s']", "sha256": "[file:hashes.'SHA-256' = '%s']",
    "user_agent": "[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = '%s']",
}


def iocs_stix(state, q):
    now = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
    objs, marks, unsupported = [], {}, []
    for i in iocs_filtered(state, q):
        pat = STIX_PATTERN.get(i["type"])
        if not pat:
            unsupported.append({"id": i["_id"], "type": i["type"]}); continue
        tlp = i.get("tlp", "AMBER")
        if tlp not in marks:  # TLP 2.0 as statement marking (no invented official ids)
            marks[tlp] = {"type": "marking-definition", "spec_version": "2.1", "id": "marking-definition--%s" % uuid.uuid5(_NS, "tlp:" + tlp),
                          "created": now, "definition_type": "statement", "definition": {"statement": "TLP:" + tlp}}
        val = i["value"].replace("\\", "\\\\").replace("'", "\\'")
        ind = {"type": "indicator", "spec_version": "2.1", "id": "indicator--%s" % uuid.uuid5(_NS, i["_id"]),
               "created": now, "modified": now, "name": "%s %s" % (i["type"], i.get("role", "")),
               "pattern": pat % val, "pattern_type": "stix", "valid_from": (i.get("first_seen") or now),
               "confidence": {"low": 15, "medium": 50, "high": 85}.get(i.get("confidence"), 0),
               "object_marking_refs": [marks[tlp]["id"]], "labels": [i.get("role", "unknown")],
               "description": i.get("note", "")}
        if i.get("valid_until"):
            ind["valid_until"] = i["valid_until"] + ("T00:00:00.000Z" if len(i["valid_until"]) == 10 else "")
        objs.append(ind)
    return {"type": "bundle", "id": "bundle--%s" % uuid.uuid4(), "objects": list(marks.values()) + objs,
            "x_console_unsupported": unsupported}


LADDER = {"none": 0, "telemetry": 1, "detection": 2, "prevention": 3}


def navigator(state, q):
    best = {}
    for d in state["detections"]:
        if q.get("task") and d.get("task_id") != q["task"]:
            continue
        o = d.get("outcome")
        t = d["technique"]
        rk = LADDER.get(o, -1)  # weakest procedure wins; unchecked = unknown
        if t not in best or rk < LADDER.get(best[t]["outcome"], -1):
            best[t] = d
    techs = [{"techniqueID": t, "tactic": d.get("tactic", ""), "score": LADDER.get(d["outcome"], 0), "color": "" if d["outcome"] in LADDER else "#bbbbbb",
              "comment": "%s via %s" % (d["outcome"], d.get("data_source", "")), "enabled": True} for t, d in best.items()]
    return {"name": "console coverage" + (" - " + q["task"] if q.get("task") else ""), "domain": "enterprise-attack",
            "versions": {"layer": "4.5", "navigator": "5.1", "attack": "16"},
            "description": "Scores: 0 none, 1 telemetry, 2 detection, 3 prevention; weakest procedure per technique; grey = not checked/verifiable.",
            "gradient": {"colors": ["#d33a2c", "#d9a441", "#5cbf8a", "#2f8a5b"], "minValue": 0, "maxValue": 3},
            "techniques": techs}


def report_md(state, tid):
    task = next((t for t in state["tasks"] if t["_id"] == tid), None)
    if not task:
        return None
    mine = {k: [x for x in state[k] if x.get("task_id") == tid] for k in TASK_SCOPED}
    rep = (mine["reports"] or [{}])[0]
    cmds = {c["_id"]: c for c in mine["commands"]}
    evs = {e["_id"]: e for e in mine["evidence"]}
    fs = sorted(mine["findings"], key=lambda f: (SEV_RANK.get(f.get("severity"), 9), f.get("ref") or f["_id"]))
    L = ["# " + (rep.get("title") or task.get("title", tid)), "",
         "**Target:** %s  " % task.get("target", "—"),
         "**Status:** %s · **Updated:** %s" % (task.get("status", ""), task.get("updated", "")), ""]
    for key, head in (("summary", "Summary"), ("scope", "Scope and rules"), ("method", "Method"), ("conclusion", "Conclusion")):
        if rep.get(key):
            L += ["## " + head, "", rep[key], ""]
    L += ["## Findings", "", "| # | Sev. | Status | Finding |", "|---|---|---|---|"]
    for f in fs:
        L.append("| %s | %s | %s | %s |" % (f.get("ref") or f["_id"], SEV_TXT.get(f.get("severity"), f.get("severity")),
                                         VER_TXT.get(f.get("verification"), f.get("verification")), f.get("title", "")))
    L.append("")
    for f in fs:
        L += ["### %s — %s" % (f.get("ref") or f["_id"], f.get("title", "")), ""]
        for key, head in (("location", "Where"), ("note", "Description"), ("poc", "How to reproduce"), ("impact", "Impact"), ("fix", "Fix")):
            if f.get(key):
                L += ["**%s:**" % head, "", ("```\n%s\n```" % f[key]) if key == "poc" else f[key], ""]
        for cid in f.get("command_ids", []):
            c = cmds.get(cid, {})
            L += ["- command `%s` (%s): `%s` → %s" % (cid, c.get("ts", ""), c.get("cmd", ""), (c.get("out") or "").splitlines()[0][:200] if c.get("out") else "")]
        for eid in f.get("evidence_ids", []):
            e = evs.get(eid, {})
            L += ["- evidence `%s`: %s" % (eid, e.get("path") or e.get("filename", ""))]
        for r in [r for r in mine["retests"] if r.get("finding_id") == f["_id"]]:
            L += ["- retest %s: **%s** — %s" % (r.get("ts", ""), r.get("result", ""), r.get("note", ""))]
        L.append("")
    if rep.get("not_tested"):
        L += ["## Not tested", "", rep["not_tested"], ""]
    if rep.get("fixes"):
        L += ["## Recommended fixes", ""] + ["%d. %s" % (i + 1, x) for i, x in enumerate(rep["fixes"])] + [""]
    if mine["credentials"]:
        L += ["## Credentials used", "", "| Credential | Origin | Where | Status |", "|---|---|---|---|"]
        for cr in mine["credentials"]:
            L.append("| %s | %s | %s | %s |" % (cr.get("label"), cr.get("origin", ""), cr.get("where_used", ""), cr.get("status")))
        L.append("")
    if rep.get("traceability"):
        L += ["## Traceability", "", rep["traceability"], ""]
    if rep.get("path"):
        L += ["_Full report: `%s`_" % rep["path"], ""]
    return "\n".join(L)


class H(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        if not isinstance(body, (bytes, str)):
            body = json.dumps(body, ensure_ascii=False)
        b = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def _parts(self):
        return self.path.split("?")[0].strip("/").split("/")

    def do_GET(self):
        p = self.path.split("?")[0]
        parts = self._parts()
        try:
            if p in ("/", "/index.html"):
                with open(os.path.join(HERE, "index.html"), "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8"); return
            if p == "/api/state":
                self._send(200, get_state()); return
            if p == "/api/rev":
                self._send(200, {"rev": get_rev()}); return
            if p == "/api/lint":
                self._send(200, lint(get_state())); return
            if p in ("/api/export/iocs.csv", "/api/export/iocs.stix.json", "/api/export/navigator.json"):
                from urllib.parse import parse_qs, urlparse
                q = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}
                st = get_state()
                if p.endswith(".csv"):
                    self._send(200, iocs_csv(st, q), "text/csv; charset=utf-8"); return
                self._send(200, iocs_stix(st, q) if "stix" in p else navigator(st, q)); return
            if len(parts) == 4 and parts[:2] == ["api", "tasks"] and parts[3] == "bundle":
                st = get_state(); tid = parts[2]
                out = {k: [x for x in st[k] if x.get("task_id") == tid] for k in TASK_SCOPED}
                out["task"] = next((t for t in st["tasks"] if t["_id"] == tid), None)
                out["lint"] = lint(st, tid).get(tid, [])
                self._send(200 if out["task"] else 404, out); return
            if len(parts) == 4 and parts[:2] == ["api", "tasks"] and parts[3] == "report.md":
                md = report_md(get_state(), parts[2])
                if md is None:
                    self._send(404, {"error": "task not found"}); return
                self._send(200, md, "text/markdown; charset=utf-8"); return
            self._send(404, {"error": "not found"})
        except Exception as e:
            self._send(500, {"error": str(e)})

    def _same_origin(self):
        """Blocks cross-site writes (CSRF) from any page open in the browser. Scripts
        (console_client, curl, kb sync) send no Origin header and are allowed."""
        origin = self.headers.get("Origin")
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            return False
        if not origin:
            return True
        return origin.split("://", 1)[-1] == self.headers.get("Host", "")

    def _write(self, merge):
        if not self._same_origin():
            self._send(403, {"error": "cross-origin write refused"}); return
        parts = self._parts()
        if len(parts) == 3 and parts[0] == "api" and parts[1] in COLLS:
            try:
                ln = int(self.headers.get("Content-Length", "0") or 0)
                body = json.loads(self.rfile.read(ln) if ln else b"{}")
                if not isinstance(body, dict):
                    self._send(400, {"error": "body must be a JSON object"}); return
                code, res = upsert(parts[1], parts[2], body, merge=merge)
                self._send(code, res); return
            except Exception as e:
                self._send(500, {"error": str(e)}); return
        self._send(400, {"error": "bad request"})

    def do_POST(self):
        self._write(merge=False)

    def do_PATCH(self):
        self._write(merge=True)

    def do_DELETE(self):
        if not self._same_origin():
            self._send(403, {"error": "cross-origin write refused"}); return
        parts = self._parts()
        if len(parts) == 3 and parts[0] == "api" and parts[1] in COLLS:
            try:
                n = delete(parts[1], parts[2], cascade="cascade=1" in self.path)
                self._send(200, {"ok": True, "deleted": n}); return
            except Exception as e:
                self._send(500, {"error": str(e)}); return
        self._send(400, {"error": "bad request"})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", "8899"))
    host = os.environ.get("HOST", "127.0.0.1")   # the container sets HOST=0.0.0.0; compose publishes on 127.0.0.1 only
    print("[serve] ARTEX Console on %s:%d" % (host, port), flush=True)
    ThreadingHTTPServer((host, port), H).serve_forever()
