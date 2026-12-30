"""OR-2A Final Hardening §3: true process-restart persistence.

Two separate interpreter processes, sharing an isolated AEGIS_DATA_DIR:

- Process A creates a driver session, writes a Question/Hypothesis/Test/Result spine
  (with a started->completed runtime transition and a positive ResultRecord),
  persists it, and prints the session id.
- Process B (a brand-new process and Registry, same AEGIS_DATA_DIR) reloads the session
  from disk and asserts: every record survived, lifecycle transitions were preserved,
  the sequence high-water mark is intact, refs resolve (investigation + evidence), and
  the next record id uses the next monotonic sequence (4), not 0 and not an existing id.

The subprocess is hermetic: it never touches the real J:\\AEGIS\\data\\sessions store.
"""
import os
import subprocess
import sys

PROC_A = r"""
import sys
from aegis.web.driver import REGISTRY
from aegis.intel import investigation as inv

target = "https://restart-a.example/"
sid, reused = REGISTRY.create(target, owner="restart-test")
s = REGISTRY.get(sid)
assert reused is False and s is not None

# evidence substrate so evidence refs resolve after reload (hermetic fixture)
s.data["evidence"] = {"evidence": [{"id": "evid:%s:ev:0" % sid,
                                    "finding_ref": None,
                                    "raw": "TLS handshake observed"}],
                      "capped": False}

q = inv.question_record(sid, 0, question="Does HTTPS exist for this asset?",
                        source="operator-supplied", client_visibility="CLIENT_SAFE",
                        evidence_refs=["evid:%s:ev:0" % sid])
qid = inv.add(s, q)
h = inv.hypothesis_record(sid, 1, question_ref=qid,
                          statement="HTTPS is served with a valid certificate",
                          source="engine-derived", client_visibility="INTERNAL")
hid = inv.add(s, h)
t = inv.test_record(sid, 2, question_ref=qid, hypothesis_refs=[hid],
                    asset="https://restart-a.example/", operation="TLS capability probe",
                    source="deterministic", client_visibility="CLIENT_SAFE",
                    status="planned")
tid = inv.add(s, t)
inv.transition(s, tid, "started", reason="engine began the TLS probe",
               by="engine-derived")
res = inv.result_record(sid, 3, test_ref=tid, outcome="positive",
                        summary="valid TLS response observed",
                        observed_signal="200 over TLS with certificate",
                        evidence_refs=["evid:%s:ev:0" % sid],
                        source="engine-derived", client_visibility="CLIENT_SAFE")
_, rid = inv.complete_test(s, tid, result_record=res, by="engine-derived")
inv.transition(s, hid, "supported", reason="probe confirmed HTTPS", by="engine-derived")

assert s.data["investigations"]["_seq"] == 4
ids = set(s.data["investigations"]["records"].keys())
assert ids == {"inv:%s:question:0" % sid, "inv:%s:hypothesis:1" % sid,
               "inv:%s:test:2" % sid, "inv:%s:result:3" % sid}

REGISTRY.persist(sid)
print(sid)
"""

PROC_B = r"""
import sys
from aegis.web.driver import REGISTRY  # fresh process/Registry -> reloads from disk
from aegis.intel import investigation as inv

sid = sys.argv[1]
s = REGISTRY.get(sid)
assert s is not None, "session did not survive restart"
records = s.data["investigations"]["records"]
assert len(records) == 4, records.keys()

q = records["inv:%s:question:0" % sid]
assert q["status"] == "open"
h = records["inv:%s:hypothesis:1" % sid]
assert h["status"] == "supported"
assert [tr["to"] for tr in h["transitions"]] == ["open", "supported"]
t = records["inv:%s:test:2" % sid]
assert t["status"] == "completed"
assert t["completed_at"] is not None
assert t["result_ref"] == "inv:%s:result:3" % sid
r = records["inv:%s:result:3" % sid]
assert r["outcome"] == "positive"
assert s.data["investigations"]["_seq"] == 4

# refs resolve through the reloaded session data (investigation + evidence substrate)
assert inv.resolve(s, "inv:%s:hypothesis:1" % sid)["kind"] == "investigation"
assert inv.resolve(s, "evid:%s:ev:0" % sid)["kind"] == "evidence"
assert inv.resolve(s, "inv:%s:test:99" % sid) is None

# next record id uses the next monotonic seq (4), not 0 and not an existing id
surp = inv.surprise_record(sid, 4, expected_model="HTTPS always configured",
                           observed_fact="HSTS header absent on the response",
                           evidence_refs=["evid:%s:ev:0" % sid],
                           source="engine-derived", client_visibility="INTERNAL")
new_rid = inv.add(s, surp)
assert new_rid == "inv:%s:surprise:4" % sid
assert s.data["investigations"]["_seq"] == 5
print("B-OK")
"""


def test_process_restart_persistence_in_isolated_data_dir(tmp_path):
    """Kind of the §3 gate: write in one process, reload in a fresh one, and confirm the
    next record id is the next monotonic sequence."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    env = dict(os.environ)
    env["AEGIS_DATA_DIR"] = str(data_dir)
    env["AEGIS_FEATURE_INVESTIGATE"] = "true"
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env["PYTHONPATH"] = repo_root + os.pathsep + env.get("PYTHONPATH", "")

    proc_a = tmp_path / "proc_a.py"
    proc_a.write_text(PROC_A, encoding="utf-8")
    proc_b = tmp_path / "proc_b.py"
    proc_b.write_text(PROC_B, encoding="utf-8")

    runner = sys.executable
    ra = subprocess.run([runner, str(proc_a)], env=env, capture_output=True,
                        text=True, timeout=120)
    assert ra.returncode == 0, f"proc A failed:\n{ra.stdout}\n{ra.stderr}"
    sid = ra.stdout.strip().splitlines()[-1]

    rb = subprocess.run([runner, str(proc_b), sid], env=env, capture_output=True,
                        text=True, timeout=120)
    assert rb.returncode == 0, f"proc B failed:\n{rb.stdout}\n{rb.stderr}"
    assert "B-OK" in rb.stdout