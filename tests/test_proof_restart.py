"""OR-2B1 §18: true process-restart persistence of the execution-proof ledger.

Two separate interpreter processes, sharing an isolated AEGIS_DATA_DIR:

- Process A creates a driver session, seeds an OR-2A spine (evidence -> completed test ->
  positive result), captures an EXECUTED loopback HTTP exchange + output excerpt + command
  proof, persists it, and prints the session id.
- Process B (a brand-new process and Registry, same AEGIS_DATA_DIR) reloads the session
  and asserts: every proof record survived, executed truth + redaction state + content
  hash are intact, refs resolve (proof -> test -> result -> evidence), and the next record
  id uses the next monotonic seq (not 0, not an existing id).

The subprocess is hermetic: it never touches the real J:\\AEGIS\\data\\sessions store
(AEGIS_DATA_DIR is redirected by conftest before config.settings is imported).
"""
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = str(Path(__file__).resolve().parent.parent)

PROC_A = r"""
import os, sys
sys.path.insert(0, os.environ["AEGIS_REPO_ROOT"])
from aegis.web.driver import REGISTRY
from aegis.intel import investigation as inv
from aegis.intel import proof as pf

target = "https://proof-restart-a.example/"
sid, reused = REGISTRY.create(target, owner="proof-restart")
s = REGISTRY.get(sid)
assert reused is False and s is not None

# evidence substrate so proof closure resolves after reload (hermetic fixture)
evid = "evid:%s:ev:0" % sid
s.data["evidence"] = {"evidence": [{"id": evid, "finding_ref": None,
                                    "raw": "loopback exchange observed"}],
                      "capped": False}

q = inv.question_record(sid, 0, question="Did the exchange occur?",
                        source="operator-supplied", client_visibility="CLIENT_SAFE",
                        evidence_refs=[evid])
qid = inv.add(s, q)
h = inv.hypothesis_record(sid, 1, question_ref=qid, statement="It did.",
                          source="engine-derived", client_visibility="INTERNAL")
hid = inv.add(s, h)
t = inv.test_record(sid, 2, question_ref=qid, hypothesis_refs=[hid],
                    asset="http://127.0.0.1/", operation="loopback exchange",
                    source="deterministic", client_visibility="CLIENT_SAFE",
                    status="planned")
tid = inv.add(s, t)
inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
res = inv.result_record(sid, 3, test_ref=tid, outcome="positive",
                        summary="exchange completed",
                        evidence_refs=[evid],
                        source="engine-derived", client_visibility="CLIENT_SAFE")
_, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")

rec = pf.http_exchange_record(
    sid, 0, method="GET", url="http://t.test/u?api_key=FAKE_API_KEY_SECRET_9S33",
    request_headers=[("Authorization", "Bearer FAKE_BEARER_SECRET_7Q91")],
    status=200, response_body="ok-body",
    executed=True, execution_class="executed", engine_or_tool="restart fixture",
    source="engine-derived", client_visibility="CLIENT_SAFE",
    test_ref=tid, result_ref=rid, evidence_refs=[evid])
pid = s.proof_add(rec)

cmd = pf.command_execution_record(
    sid, 1, executable="python", argv=[sys.executable, "-c", "print(1)"],
    mode="test", exit_code=0,
    stdout="SAFE\nsession=FAKE_COOKIE_SECRET_8R22\n" + "BIG_TAIL=" + "z" * 9000 + "\n",
    stderr="", executed=True, execution_class="executed", engine_or_tool="restart fixture",
    source="engine-derived", client_visibility="CLIENT_SAFE",
    test_ref=tid, result_ref=rid, evidence_refs=[evid])
cid = s.proof_add(cmd)

exc = pf.output_excerpt_record(sid, 2, source_proof_ref=cid, stream="stdout",
                               content="SAFE\n", content_type="text/plain",
                               executed=True, execution_class="executed",
                               source="engine-derived", client_visibility="CLIENT_SAFE")
xid = s.proof_add(exc)

assert s.data["proof"]["_seq"] == 3
ids = set(s.data["proof"]["records"].keys())
assert ids == {"proof:%s:http_exchange:0" % sid, "proof:%s:command_execution:1" % sid,
               "proof:%s:output_excerpt:2" % sid}, ids
assert pf.effective_visibility(s, pf.read(s, pid)) == "CLIENT_SAFE"

REGISTRY.persist(sid)
print(sid)
"""

PROC_B = r"""
import os, sys
sys.path.insert(0, os.environ["AEGIS_REPO_ROOT"])
from aegis.web.driver import REGISTRY  # fresh process/Registry -> reloads from disk
from aegis.intel import investigation as inv
from aegis.intel import proof as pf

raw = sys.stdin.read().strip()
if raw.startswith("PROC_A_OUT "):
    sid = raw.split(" ", 1)[1]
else:
    sid = raw

s = REGISTRY.get(sid)
assert s is not None, "session did not reload from disk"

pid = "proof:%s:http_exchange:0" % sid
cid = "proof:%s:command_execution:1" % sid
xid = "proof:%s:output_excerpt:2" % sid

rec = pf.read(s, pid)
assert rec is not None and rec["executed"] is True
assert rec["execution_class"] == "executed"
assert rec["redaction_state"]["redacted"] is True
assert "sensitive_query_param" in rec["redaction_state"]["classes"]
# redaction survived the reload: no fake secret marker anywhere in the ledger
ledger_text = repr(s.data["proof"])
for _mk in ("FAKE_BEARER_SECRET_7Q91", "FAKE_COOKIE_SECRET_8R22",
            "FAKE_API_KEY_SECRET_9S33", "FAKE_PASSWORD_SECRET_4T44"):
    assert _mk not in ledger_text
assert rec["content_hash"], "content integrity hash must survive reload"

cmdrec = pf.read(s, cid)
out = cmdrec["proof"]["stdout"]
assert out["truncated"] is True, "stdout truncation metadata must survive reload"
assert out["original_size"] == len("SAFE\nsession=FAKE_COOKIE_SECRET_8R22\n"
                                  + "BIG_TAIL=" + "z" * 9000 + "\n")
assert out["excerpt_size"] == 2000
assert "FAKE_COOKIE_SECRET_8R22" not in out["content"]
assert "session=<REDACTED>" in out["content"]
assert cmdrec["redaction_state"]["redacted"] is True
# closure still resolves after reload (proof -> test -> result -> evidence)
assert pf.effective_visibility(s, rec) == "CLIENT_SAFE"
assert pf.read(s, xid)["evidence_refs"] == ["evid:%s:ev:0" % sid]
assert pf.read(s, xid)["test_ref"] == "inv:%s:test:2" % sid
assert pf.read(s, xid)["result_ref"] == "inv:%s:result:3" % sid
assert pf.read(s, pid)["test_ref"] == "inv:%s:test:2" % sid
assert pf.read(s, pid)["redaction_state"]["count"] >= 1

# monotonic seq continues: next record uses seq 3, never 0 nor an existing id
next_rec = pf.http_exchange_record(
    sid, 0, method="GET", url="http://t.test/2", status=200, response_body="b",
    executed=True, execution_class="executed", engine_or_tool="restart fixture",
    source="engine-derived", client_visibility="CLIENT_SAFE",
    test_ref="inv:%s:test:2" % sid, result_ref="inv:%s:result:3" % sid,
    evidence_refs=["evid:%s:ev:0" % sid])
next_id = pf.add(s, next_rec)
assert next_id == "proof:%s:http_exchange:3" % sid, next_id
assert s.data["proof"]["_seq"] == 4

print("PROC_B_OK")
"""


def test_proof_ledger_survives_process_restart():
    env = dict(os.environ)
    env["AEGIS_REPO_ROOT"] = REPO_ROOT
    proc_a = subprocess.run([sys.executable, "-c", PROC_A], capture_output=True,
                            text=True, timeout=180, cwd=REPO_ROOT, env=env)
    assert proc_a.returncode == 0, proc_a.stderr
    sid = proc_a.stdout.strip().splitlines()[-1]

    proc_b = subprocess.run([sys.executable, "-c", PROC_B], input=sid,
                            capture_output=True, text=True, timeout=180,
                            cwd=REPO_ROOT, env=env)
    assert proc_b.returncode == 0, proc_b.stderr
    assert "PROC_B_OK" in proc_b.stdout