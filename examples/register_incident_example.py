#!/usr/bin/env python3
"""Defense-side example: an incident recorded as timeline, exploited vulnerability, detections, IOCs and a cluster.

Everything is fictional (documentation IP ranges and .example domains). Run it with the console up:
    CONSOLE_URL=http://127.0.0.1:8899 python3 examples/register_incident_example.py
Then open http://127.0.0.1:8899/#defense
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from console_client import Task, actor  # noqa: E402

TID = "t_demo_incident"
t = Task(TID, kind="incident", title="Shop-demo incident: what did the intruder do, and what did the defense see?",
         goal="Rebuild the intrusion as a timeline and measure detection coverage", scope="Read-only analysis of saved logs",
         target="shop-demo (web + db)", status="running", progress=50,
         created="2026-01-20T09:00:00Z", updated="2026-01-21T18:00:00Z", severity="high",
         nist_impact={"functional": "low", "information": ["privacy"], "recoverability": "regular",
                      "note": "Proposed by the analyst; to be validated."},
         metrics=[{"k": "accounts", "label": "Accounts taken", "value": 2, "note": "admin + support"},
                  {"k": "requests", "label": "Attacker requests", "value": 1240, "note": "From the web access log"},
                  {"k": "ips", "label": "Distinct IPs", "value": 3, "note": "One fixed IP, two VPN exits"},
                  {"k": "loss", "label": "Confirmed loss", "value": "none", "note": "No payment left the shop"}])

# evidence the rest points at
ev_log = t.evidence("weblog", filename="access.log (excerpt)", path="evidence/access-2026-01-20.log", kind="log",
                    created="2026-01-20T15:00:00Z", verified=True, content="Requests from 192.0.2.10 with UA curl/8.0, redacted.")

# exploited vulnerability, scored from its CVSS 4.0 vector (E:A = attacked); the server computes the score
v1 = t.finding("v1", ref="V1", title="SQL injection without login in /search", severity="critical", verification="verified",
               status="open", target="shop-demo", location="search.php (q parameter)",
               poc="Exploited by the intruder (see timeline). NOT re-executed here.",
               impact="Read of the users table, including password hashes.", fix="Parameterize the query; require a session.",
               evidence_ids=[ev_log], cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N/E:A")

# timeline (UTC), grouped in waves; attacker events carry the ATT&CK technique
EV = [
    ("e1", "2026-01-20T10:02:00Z", "attacker", "attack", "OBS", "First request from 192.0.2.10; crawl of /search.", "T1595", "Active Scanning", "reconnaissance"),
    ("e2", "2026-01-20T10:10:00Z", "attacker", "attack", "OBS", "Blind SQL injection in /search (600 requests, two response sizes).", "T1190", "Exploit Public-Facing Application", "initial-access"),
    ("e3", "2026-01-20T10:41:00Z", "attacker", "attack", "OBS", "Login as admin with a cracked password.", "T1078", "Valid Accounts", "initial-access"),
    ("e4", "2026-01-20T11:05:00Z", "defender", "detection", "OBS", "Analyst notices admin login from an unknown country.", "", "", ""),
    ("e5", "2026-01-20T11:20:00Z", "defender", "containment", "OBS", "Admin sessions revoked and source IP blocked.", "", "", ""),
    ("e6", "2026-01-20T11:35:00Z", "attacker", "attack", "OBS", "Returns through a VPN exit and tries to upload a PHP file (blocked).", "T1505.003", "Web Shell", "persistence"),
    ("e7", "2026-01-20T16:00:00Z", "defender", "eradication", "CODE", "Query parameterized and deployed.", "", "", ""),
]
for k, ts, who, ph, cl, txt, tech, name, tac in EV:
    f = dict(ts=ts, actor=who, phase=ph, claim=cl, text=txt, source="access.log", evidence_ids=[ev_log], wave="wave 1")
    if tech:
        f.update(technique=tech, technique_name=name, tactic=tac)
    t.event(k, **f)

# detections: what the defense actually saw, only after looking at the log
Q = "grep '192.0.2.10' access.log"
t.detection("sqli", technique="T1190", technique_name="Exploit Public-Facing Application", tactic="initial-access",
            outcome="telemetry", finding_id=v1, data_source="web access log", query=Q, ts_attack="2026-01-20T10:10:00Z",
            procedure="Blind SQLi in /search", expected="Alert on a burst of two-size responses on an anonymous route",
            rule_status="proposed", mode="offline", evidence_ids=[ev_log])
t.detection("login", technique="T1078", technique_name="Valid Accounts", tactic="initial-access",
            outcome="detection", data_source="auth log", query="admin login from new country", ts_attack="2026-01-20T10:41:00Z",
            ts_detect="2026-01-20T11:05:00Z", procedure="Admin login with cracked password",
            expected="Alert on admin login from a new country", rule_status="stable", rule_path="rules/admin_new_country.yml",
            mode="offline", evidence_ids=[ev_log])
t.detection("webshell", technique="T1505.003", technique_name="Web Shell", tactic="persistence",
            outcome="prevention", data_source="web access log", query=Q, ts_attack="2026-01-20T11:35:00Z",
            procedure="PHP upload through the avatar form", expected="PHP blocked in uploads", rule_status="none",
            mode="offline", evidence_ids=[ev_log])
t.detection("scan", technique="T1595", technique_name="Active Scanning", tactic="reconnaissance",
            outcome="not_checked", ts_attack="2026-01-20T10:02:00Z", procedure="Crawl of /search",
            expected="Rate alert on crawling", rule_status="proposed", mode="offline")

# cluster first, named by behaviour
actor("act_demo_cluster", name="CLU-DEMO-01", attribution="cluster", confidence="low", source_score="C3", tlp="AMBER",
      first_seen="2026-01-20T10:02:00Z", last_seen="2026-01-20T11:35:00Z", task_ids=[TID],
      summary="curl-based tooling, blind SQLi, then valid-account abuse and a web shell attempt.",
      diamond={"adversary": "Unknown", "capability": "Blind SQLi, password cracking, PHP upload",
               "infrastructure": "192.0.2.10 and two VPN exits", "victim": "shop-demo"},
      techniques=["T1595", "T1190", "T1078", "T1505.003"],
      technique_names={"T1595": "Active Scanning", "T1190": "Exploit Public-Facing Application", "T1078": "Valid Accounts", "T1505.003": "Web Shell"},
      technique_tactics={"T1595": "reconnaissance", "T1190": "initial-access", "T1078": "initial-access", "T1505.003": "persistence"},
      gaps="- VPN exits are shared: they do not identify the actor.")

# IOCs (stored refanged; the UI shows them defanged)
for k, v, ty, role, conf, st in [("ip", "192.0.2.10", "ipv4", "exploit-source", "high", "watch"),
                                 ("vpn", "198.51.100.7", "ipv4", "infra", "medium", "watch"),
                                 ("ua", "curl/8.0", "user_agent", "tool", "low", "watch"),
                                 ("shell", "uploads/x.php", "path", "dropped-file", "high", "blocked")]:
    t.ioc(k, value=v, type=ty, role=role, confidence=conf, tlp="AMBER", status=st, first_seen="2026-01-20T10:02:00Z",
          last_seen="2026-01-20T11:35:00Z", valid_until="2026-02-20", actor_id="act_demo_cluster", evidence_ids=[ev_log])

t.report(title="Shop-demo incident report", created="2026-01-21T18:00:00Z", path="reports/shop-demo-incident.md",
         summary="Blind SQLi led to an admin login; the web shell was blocked.", scope="shop-demo web and db",
         method="NIST SP 800-61", conclusion="Contained in 1h18m; no loss.", not_tested="Database server logs.",
         fixes=["Parameterize /search", "Rate alert on anonymous routes"], traceability="Every event cites access.log.")
t.activity("a1", ts="2026-01-21T18:00:00Z", icon="shield", text="Incident recorded: timeline, detections, IOCs, cluster.")
t.done()
