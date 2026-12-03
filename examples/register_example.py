#!/usr/bin/env python3
"""Full example of recording a round in artex-console, following CONTRACT.md.

Fictional target: a "shop-demo" running at http://localhost:3000 (replace it with your authorized target).
Run it with the console up:  CONSOLE_URL=http://127.0.0.1:8899 python3 examples/register_example.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from console_client import Task  # noqa: E402

NOW = "2026-01-15T10:00:00Z"

# 1. task: the question this round answers, with scope and target
t = Task("t_shop_export", title="Does the order export let one customer read another customer's orders?",
         goal="Confirm or rule out IDOR in the order export", scope="Staging only; test accounts A and B; no DoS",
         target="http://localhost:3000", status="running", progress=40, created=NOW, updated=NOW)

# 2. commands, at the moment they run (tokens always redacted)
c1 = t.command("c1", ts=NOW, tool="curl", cmd="curl -s -H 'Cookie: sess=<TOKEN_ACCOUNT_B>' 'http://localhost:3000/pages/export.php?id=1001'",
               out="HTTP 200 · CSV with order 1001 (owned by account A)", exit=0, status="done",
               purpose="Read, logged in as B, an order that belongs to A")

# 3. evidence: the saved file and/or a redacted excerpt
e1 = t.evidence("e1", filename="export-1001-accountB.txt", path="evidence/export-1001-accountB.txt",
                content="order 1001; customer: account A; total: 199.90", kind="http", created=NOW, command_ids=[c1])

# 4. finding: one per report finding; verified requires a linked command or evidence
f1 = t.finding("f1", ref="A1", title="IDOR in the order export", severity="high", verification="verified",
               target="http://localhost:3000", location="public/pages/export.php:3 ($_GET['id'] without an owner check)",
               note="The export looks the order up by id only, without comparing it with the session user.",
               poc="1. Log in as account B.\n2. GET /pages/export.php?id=<id of an order owned by account A>.\n"
                   "3. Expected: 403. Actual: 200 with account A's order as CSV.",
               impact="Any customer can read other customers' orders (name, address, amounts).",
               fix="Filter by id AND by the session owner (WHERE id = ? AND user_id = ?), with a prepared statement.",
               command_ids=[c1], evidence_ids=[e1], created=NOW)

# 5-6. task graph: begin -> goal -> intent -> fact -> finding
g_begin = t.node("begin", "begin", label="shop-demo (staging)")
g_goal = t.node("goal", "goal", label="Does the export leak another customer's order?")
g_int = t.node("i1", "intent", label="Request the export of someone else's order while logged in as B")
g_fact = t.node("fa1", "fact", label="200 with A's order as CSV", command_ids=[c1])
g_find = t.node("fi1", "finding", label="A1 IDOR in the export", finding_id=f1)
t.edge(g_begin, g_goal, "spawns"); t.edge(g_goal, g_int, "spawns"); t.edge(g_int, g_fact, "yields"); t.edge(g_fact, g_find, "proves")

# 7. credentials: never the value, only where it lives and what to do with it
t.credential("accountB", label="Test account B", kind="session", principal="customer-b@example.invalid", origin="provided",
             where_used="sess cookie in command c1", status="to_revoke", note="Value kept outside the console; revoke at the end")

# 9. report when closing the round
t.report(title="Order export — assessment", created=NOW, path="reports/order-export.md",
         summary="IDOR confirmed in the order export (A1).", scope="Staging, accounts A and B.",
         method="Authenticated requests with two accounts and an ownership comparison.",
         conclusion="Vulnerable: any customer reads other customers' orders.", not_tested="Reports other than the export.",
         fixes=["Check the order owner in the export", "Use a prepared statement in the query"],
         traceability="A1 = f1 = node fi1; proof in c1/e1.")

# 10. activity: readable milestones
t.activity("a1", ts=NOW, icon="bug", text="A1 confirmed with two test accounts")

# 11. lint: clear errors and warnings before saying it is recorded
t.done()
