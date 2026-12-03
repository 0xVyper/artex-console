#!/usr/bin/env python3
"""Client for the artex-console (CONSOLE_URL, default http://127.0.0.1:8899). Import it in registration scripts:

    import sys; sys.path.insert(0, "/path/to/artex-console")
    from console_client import Task
    t = Task("t_xyz", title=..., goal=..., scope=..., target=..., status="running", progress=10)
    c1 = t.command("c1", ts=..., tool="curl", cmd=..., out=..., purpose="why")
    e1 = t.evidence("e1", filename=..., path=..., content=..., kind="http")
    f1 = t.finding("f1", ref="A1", title=..., severity="high", verification="verified",
                   location=..., poc=..., impact=..., fix=..., command_ids=[c1], evidence_ids=[e1])
    g  = t.node("begin", "begin", label=..., summary=...)
    ...
    t.edge(g, other, "spawns"); t.credential(...); t.retest(...); t.report(...); t.activity(...)
    t.done()   # prints the server lint for the task; fix what it lists

Ids are namespaced per task automatically (`<prefix>_<task-suffix>_<local>`), so two tasks
never collide. The server rejects bad links with 422; this client raises with the messages.
See CONTRACT.md for the field list.
"""
import json
import os
import urllib.error
import urllib.request

BASE = os.environ.get("CONSOLE_URL", "http://127.0.0.1:8899").rstrip("/")


class ConsoleError(RuntimeError):
    pass


def _req(method, path, body=None):
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            raw = resp.read()
            return json.loads(raw) if resp.headers.get_content_type() == "application/json" else raw.decode()
    except urllib.error.HTTPError as e:
        raise ConsoleError("%s %s -> %s %s" % (method, path, e.code, e.read().decode("utf-8", "replace")))


def put(coll, rid, body, merge=False):
    res = _req("PATCH" if merge else "POST", "/api/%s/%s" % (coll, rid), body)
    for w in res.get("warnings", []):
        print("  [warn] %s/%s: %s" % (coll, rid, w))
    return rid


class Task:
    def __init__(self, tid, **fields):
        self.tid = tid
        self.ns = tid[2:] if tid.startswith("t_") else tid
        if fields:
            put("tasks", tid, fields, merge=True)

    def _id(self, prefix, local):
        return "%s_%s_%s" % (prefix, self.ns, local)

    def command(self, local, **f):
        return put("commands", self._id("cmd", local), dict(f, task_id=self.tid))

    def evidence(self, local, **f):
        return put("evidence", self._id("ev", local), dict(f, task_id=self.tid))

    def finding(self, local, **f):
        f.setdefault("status", "open")
        f.setdefault("worker", "claude-code")
        return put("findings", self._id("f", local), dict(f, task_id=self.tid))

    def node(self, local, type_, **f):
        return put("nodes", self._id("n", local), dict(f, type=type_, task_id=self.tid))

    def edge(self, a, b, rel):
        return put("edges", "e_%s__%s" % (a, b), {"from": a, "to": b, "rel": rel, "task_id": self.tid})

    def retest(self, local, **f):
        return put("retests", self._id("rt", local), dict(f, task_id=self.tid))

    def credential(self, local, **f):
        return put("credentials", self._id("cred", local), dict(f, task_id=self.tid))

    def report(self, **f):
        return put("reports", "r_" + self.ns, dict(f, task_id=self.tid))

    def activity(self, local, **f):
        return put("activity", self._id("a", local), dict(f, task_id=self.tid))

    def detection(self, local, **f):
        """Purple: technique (ATT&CK id), tactic, outcome none|telemetry|detection|prevention|not_checked|not_verifiable,
        data_source + query when checked, ts_attack/ts_detect (UTC), finding_id, rule_status/rule_path."""
        return put("detections", self._id("det", local), dict(f, task_id=self.tid))

    def ioc(self, local, **f):
        """value (raw, refanged), type, role, confidence, tlp, status, first_seen/last_seen, evidence_ids or source."""
        return put("iocs", self._id("ioc", local), dict(f, task_id=self.tid))

    def event(self, local, **f):
        """Timeline: ts (UTC Z), actor attacker|defender|tester|system, phase, claim OBS|MEAS|CODE|INF|HYP, text."""
        return put("timeline", self._id("tl", local), dict(f, task_id=self.tid))

    def link(self, finding_id, command_ids=(), evidence_ids=()):
        cur = _req("GET", "/api/tasks/%s/bundle" % self.tid)
        f = next(x for x in cur["findings"] if x["_id"] == finding_id)
        body = {"command_ids": sorted(set(f.get("command_ids", [])) | set(command_ids)),
                "evidence_ids": sorted(set(f.get("evidence_ids", [])) | set(evidence_ids))}
        return put("findings", finding_id, body, merge=True)

    def lint(self):
        return _req("GET", "/api/tasks/%s/bundle" % self.tid)["lint"]

    def done(self):
        issues = self.lint()
        for i in issues:
            print("  [%s] %s: %s" % (i["level"], i["ref"], i["msg"]))
        print("lint %s: %d issue(s)" % (self.tid, len(issues)))
        return issues


def actor(rid, **f):
    """Threat intel cluster (global, not task-scoped): name, attribution cluster|actor|sponsor, confidence,
    source_score (Admiralty, e.g. B2), tlp, techniques[], technique_names{}, technique_tactics{}, diamond{}, task_ids[]."""
    return put("actors", rid, f)
