"""OR-2B2 §16/§27: true process-restart persistence of the visual evidence store.

Two separate interpreter processes, sharing an isolated AEGIS_DATA_DIR:

- Process A creates a driver session, seeds an OR-2A spine (evidence -> completed test ->
  positive result), captures a real screenshot (ACTUAL_SCREENSHOT) against the hermetic
  fixture page (plus a redacted derivative), persists, and prints the session id.
- Process B (a brand-new process and Registry, same AEGIS_DATA_DIR) reloads the session
  and asserts: every visual record survived with metadata + hashes + redaction geometry,
  the image artifacts resolve and hash-verify against the ledger, closure refs still
  resolve (visual -> test -> result -> evidence), and the next record id uses the next
  monotonic seq (never 0, never an existing id).

The subprocess is hermetic: it never touches the real J:\\AEGIS\\data\\sessions store
(AEGIS_DATA_DIR is redirected by conftest before config.settings is imported), and
captures come from the fixture page adapter (never a browser).
"""
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = str(Path(__file__).resolve().parent.parent)

PROC_A = r"""
import os
import sys
sys.path.insert(0, os.environ["AEGIS_REPO_ROOT"])
# Hermetic-isolation guard: never run against production storage.
assert os.environ.get("AEGIS_DATA_DIR"), "PROC_A requires AEGIS_DATA_DIR isolation"
from config import settings as _s
assert str(_s.PATHS["sessions"]).startswith(os.environ["AEGIS_DATA_DIR"]), _s.PATHS["sessions"]
assert str(_s.PATHS["artifacts"]).startswith(os.environ["AEGIS_DATA_DIR"]), _s.PATHS["artifacts"]
from aegis.web.driver import REGISTRY
from aegis.intel import investigation as inv
from aegis.intel import visual as vf
from aegis.intel import visual_examples as ex

target = "https://visual-restart-a.example/"
sid, reused = REGISTRY.create(target, owner="visual-restart")
s = REGISTRY.get(sid)
assert reused is False and s is not None
assert s.visual_index() == {"_seq": 0, "records": {}}, "fresh session has no visuals"

# evidence substrate so visual closure resolves after reload (hermetic fixture)
evid = "evid:%s:ev:0" % sid
s.data["evidence"] = {"evidence": [{"id": evid, "finding_ref": None,
                                    "raw": "fixture page state observed"}],
                      "capped": False}

q = inv.question_record(sid, 0, question="Does the page render the material state?",
                        source="operator-supplied", client_visibility="CLIENT_SAFE",
                        evidence_refs=[evid])
qid = inv.add(s, q)
h = inv.hypothesis_record(sid, 1, question_ref=qid, statement="It does.",
                          source="engine-derived", client_visibility="INTERNAL")
hid = inv.add(s, h)
t = inv.test_record(sid, 2, question_ref=qid, hypothesis_refs=[hid],
                    asset="http://127.0.0.1/", operation="render fixture page",
                    source="deterministic", client_visibility="CLIENT_SAFE",
                    status="planned")
tid = inv.add(s, t)
inv.transition(s, tid, "started", reason="dispatched", by="engine-derived")
res = inv.result_record(sid, 3, test_ref=tid, outcome="positive",
                        summary="fixture rendered",
                        evidence_refs=[evid],
                        source="engine-derived", client_visibility="CLIENT_SAFE")
_, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")

raw, _ = ex.visual_demo_page()
rec = vf.screenshot_record(
    sid, 0, capture_state="ACTUAL_SCREENSHOT", visual_type="objective",
    asset="http://127.0.0.1/visual-demo", capture_reason="sensitive_data_exposure",
    caption="fixture page capture", source="engine-derived",
    client_visibility="CLIENT_SAFE", test_ref=tid, result_ref=rid,
    evidence_refs=[evid])
vid = s.visual_add(rec, raw_bytes=raw)
assert vid == "visual:%s:shot:0" % sid

raw2, geo = ex.redaction_demo_page()
red_state = {"regions": [geo["token_rect"]]}
rec2 = vf.screenshot_record(
    sid, 1, capture_state="ACTUAL_SCREENSHOT", visual_type="objective",
    asset="http://127.0.0.1/visual-demo", capture_reason="sensitive_data_exposure",
    caption="token visible in fixture", source="engine-derived",
    client_visibility="CLIENT_REDACTED", test_ref=tid, result_ref=rid,
    evidence_refs=[evid], redaction_state=red_state)
rv = s.visual_add(rec2, raw_bytes=raw2)
assert rv == "visual:%s:shot:1" % sid

assert s.visual_index()["_seq"] == 2
assert vf.effective_visibility(s, vf.read(s, vid)) == "CLIENT_SAFE"
assert vf.effective_visibility(s, vf.read(s, rv)) == "CLIENT_REDACTED"
assert vf.visual_store_read(sid, vid, "raw") == raw
assert vf.visual_store_read(sid, rv, "redacted") is not None
assert vf.visual_store_read(sid, rv, "raw") == raw2

REGISTRY.persist(sid)
print(sid)
"""

PROC_B = r"""
import os
import sys
sys.path.insert(0, os.environ["AEGIS_REPO_ROOT"])
# Hermetic-isolation guard: never run against production storage.
assert os.environ.get("AEGIS_DATA_DIR"), "PROC_B requires AEGIS_DATA_DIR isolation"
from config import settings as _s
assert str(_s.PATHS["sessions"]).startswith(os.environ["AEGIS_DATA_DIR"]), _s.PATHS["sessions"]
assert str(_s.PATHS["artifacts"]).startswith(os.environ["AEGIS_DATA_DIR"]), _s.PATHS["artifacts"]
from aegis.web.driver import REGISTRY  # fresh process/Registry -> reloads from disk
from aegis.intel import visual as vf
from aegis.intel import visual_examples as ex

raw = sys.stdin.read().strip()
if raw.startswith("PROC_A_OUT "):
    sid = raw.split(" ", 1)[1]
else:
    sid = raw

s = REGISTRY.get(sid)
assert s is not None, "session did not reload from disk"

vid = "visual:%s:shot:0" % sid
rv = "visual:%s:shot:1" % sid
idx = s.visual_index()
assert idx["_seq"] == 2
assert set(idx["records"]) == {vid, rv}

rec = vf.read(s, vid)
assert rec is not None and rec["stored"] is True
assert rec["capture_state"] == "ACTUAL_SCREENSHOT"
assert rec["redaction_state"]["redacted"] is False
assert rec["materiality"]["warranted"] is True
assert rec["test_ref"] == "inv:%s:test:2" % sid
assert rec["result_ref"] == "inv:%s:result:3" % sid
assert rec["evidence_refs"] == ["evid:%s:ev:0" % sid]
assert rec["image"]["content_hash"], "capture hash must survive reload"
# the image artifact still resolves and hash-verifies against the ledger
assert vf.visual_store_read(sid, vid, "raw") is not None
assert vf.visual_grounding_ok(s, rec), "closure must resolve after reload"
assert vf.effective_visibility(s, rec) == "CLIENT_SAFE"

red = vf.read(s, rv)
assert red is not None and red["redaction_state"]["redacted"] is True
assert red["redaction_state"]["regions_count"] == 1
assert red["redaction_state"]["regions"] == [{"x": 320, "y": 540,
                                              "width": 409, "height": 54}]
deriv = red["image"]["derivatives"]["redacted"]
assert deriv["parent_content_hash"] == red["image"]["content_hash"], "redaction lineage"
bytes_back = vf.visual_store_read(sid, rv, "redacted")
assert bytes_back is not None and vf._sha256(bytes_back) == deriv["content_hash"]
assert vf.effective_visibility(s, red) == "CLIENT_REDACTED"
# the fake secret lives only in the raw bytes on disk, not in the record
ledger_text = repr(s.data["visuals"])
assert ex.FAKE_VISUAL_SECRET_X91 not in ledger_text

# monotonic seq continues: next record uses seq 2, never 0 nor an existing id
raw3, _ = ex.visual_demo_page()
next_rec = vf.screenshot_record(
    sid, 0, capture_state="ACTUAL_SCREENSHOT", visual_type="objective",
    asset="http://127.0.0.1/visual-demo", capture_reason="sensitive_data_exposure",
    caption="fixture page capture", source="engine-derived",
    client_visibility="CLIENT_SAFE", test_ref="inv:%s:test:2" % sid,
    result_ref="inv:%s:result:3" % sid,
    evidence_refs=["evid:%s:ev:0" % sid])
next_vid = s.visual_add(next_rec, raw_bytes=raw3)
assert next_vid == "visual:%s:shot:2" % sid, next_vid
assert s.visual_index()["_seq"] == 3

print("PROC_B_OK")
"""


def test_visual_store_survives_process_restart():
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