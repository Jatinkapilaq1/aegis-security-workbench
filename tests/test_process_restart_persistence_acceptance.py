"""Real OS-process restart acceptance for durable assessment state.

This is deliberately a two-process test: process A boots the HTTP app with its
lifespan, writes a session with evidence, a verification certificate and a
certificate artifact, then exits. A different process B boots a fresh interpreter
and fresh module singletons over the same AEGIS_DATA_DIR and serves the state
through the real read APIs. A fresh in-process Registry is NOT sufficient here.
No tenancy module, protected store, external target or network port is involved.
"""
import importlib.util
import json
import os
import subprocess
import sys


PROC_A = r'''
import json
import os
import time

from fastapi.testclient import TestClient

from aegis import execution
from aegis.artifacts import REGISTRY as artifact_registry
from aegis.intel import evidence as evidence_mod
from aegis.web import server as server_mod
from aegis.web.driver import REGISTRY

target = "http://restart-persistence.test"
sid, _reused = REGISTRY.create(target, owner="anonymous")
session = REGISTRY.get(sid)
session.state = "done"
session.execution.state = execution.DONE

findings = [{
    "name": "Restart persistence observation",
    "severity": "low",
    "source": "AEGIS Passive",
    "matched_at": target + "/",
    "info": "Durable finding used by the restart acceptance test.",
    "evidence": "RESTART_EVIDENCE_TOKEN",
}]
session.data["findings"] = findings
session.data["_evidence_observation_at"] = time.time()

records, _seq, _capped = evidence_mod.capture_evidence(
    findings, sid, owner="anonymous", org_id=None,
    engine_statuses={"AEGIS Passive": "completed"})
certificate = {
    "status": "PASS - all identified issues resolved",
    "engine": "completed",
    "verified": True,
    "completed": True,
    "verification_engine": "AEGIS Passive",
    "execution_id": "restart-acceptance-execution",
    "target": target,
    "before": 1,
    "after": 0,
    "results": [{"template_id": "hd-restart", "resolved": True}],
}
artifact = artifact_registry.create(
    sid, "verification_certificate", payload=certificate,
    title="Restart acceptance certificate",
    references=[r["id"] for r in records], author="aegis")
certificate_ref = "artifact:" + artifact["id"]
records, updated = evidence_mod.mark_verification(
    records, "finding:" + sid + ":0", "verified", actor="anonymous",
    at=time.time(), certificate_ref=certificate_ref,
    certificate=certificate, sid=sid)
assert updated is not None, "verified evidence could not be bound to the certificate"

session.data["evidence"] = {"evidence": records}
session.data["certificate"] = certificate
session.data["verification_certificate_ref"] = certificate_ref
session.data["engines"] = {"AEGIS Passive": "completed"}
assert REGISTRY.persist(sid) is not False, "session persistence failed"

with TestClient(server_mod.app) as client:
    assert client.get("/api/health").status_code == 200

print("A-OK " + json.dumps({
    "pid": os.getpid(),
    "sid": sid,
    "artifact_id": artifact["id"],
    "evidence_id": records[0]["id"],
    "certificate_ref": certificate_ref,
}))
'''


PROC_B = r'''
import json
import os
import sys

from fastapi.testclient import TestClient

from aegis.artifacts import REGISTRY as artifact_registry
from aegis.intel import evidence as evidence_mod
from aegis.web import server as server_mod
from aegis.web.driver import REGISTRY

expected = json.loads(sys.argv[1])
sid = expected["sid"]

with TestClient(server_mod.app) as client:
    assert client.get("/api/health").status_code == 200

    listing = client.get("/api/sessions").json()
    assert any(item.get("sid") == sid for item in listing), listing

    response = client.get("/api/sessions/" + sid + "/evidence")
    assert response.status_code == 200, response.text
    records = response.json().get("evidence") or []
    assert any(r.get("id") == expected["evidence_id"] for r in records), records
    restored = [r for r in records if r.get("id") == expected["evidence_id"]][0]
    assert restored.get("verification_state") == "verified", restored
    assert restored.get("provenance_check", {}).get("binding_ok") is True, restored

    session = REGISTRY.get(sid)
    certificate = session.data.get("certificate") or {}
    assert certificate.get("engine") == "completed", certificate
    assert evidence_mod.effective_verification_state(
        restored, sid=sid, certificate=certificate) == "verified"

    artifacts = client.get("/api/artifacts", params={"sid": sid}).json()
    types = [a.get("type") for a in artifacts]
    assert "verification_certificate" in types, types
    cert_artifacts = [a for a in artifacts
                      if a.get("type") == "verification_certificate"]
    assert any(a.get("id") == expected["artifact_id"] for a in cert_artifacts)
    loaded = artifact_registry.load_payload(expected["artifact_id"])
    assert loaded.get("execution_id") == "restart-acceptance-execution", loaded
    resolved = artifact_registry.resolve_ref(sid, expected["certificate_ref"])
    assert resolved and resolved.get("id") == expected["artifact_id"], resolved

print("B-OK " + json.dumps({"pid": os.getpid(), "sid": sid}))
'''


def _child_env(tmp_path):
    env = dict(os.environ)
    root = str(tmp_path)
    env["AEGIS_DATA_DIR"] = str(tmp_path / "data")
    env["AEGIS_ENV"] = "development"
    env["AEGIS_FEATURE_INVESTIGATE"] = "1"
    # The focused runner injects a temp compatibility shim (Python 3.14 + broken
    # docx/lxml). Children must apply it before importing the product modules.
    spec = importlib.util.find_spec("docx_stub_plugin")
    if spec and spec.origin:
        shim_dir = os.path.dirname(spec.origin)
        env["PYTHONPATH"] = shim_dir + os.pathsep + root + os.pathsep + \
            env.get("PYTHONPATH", "")
    else:
        env["PYTHONPATH"] = root + os.pathsep + env.get("PYTHONPATH", "")
    return env


def _run(script, workdir, env, *args):
    path = workdir / script
    path.write_text(PROC_A if script == "proc_a.py" else PROC_B, encoding="utf-8")
    bootstrap = ""
    if importlib.util.find_spec("docx_stub_plugin") is not None:
        bootstrap += "import docx_stub_plugin\n"
    bootstrap += (
        "exec(compile(open(%r, encoding='utf-8').read(), %r, 'exec'))\n"
        % (str(path), str(path))
    )
    return subprocess.run([sys.executable, "-c", bootstrap, *args], env=env,
                          capture_output=True, text=True, timeout=180)


def test_sessions_evidence_certificates_and_artifacts_survive_real_process_restart(tmp_path):
    env = _child_env(tmp_path)

    first = _run("proc_a.py", tmp_path, env)
    assert first.returncode == 0, f"writer process failed:\n{first.stdout}\n{first.stderr}"
    marker = "A-OK "
    assert marker in first.stdout, first.stdout
    written = json.loads(first.stdout.split(marker, 1)[1].strip().splitlines()[0])

    data_dir = tmp_path / "data"
    assert (data_dir / "sessions" / f"{written['sid']}.json").is_file()
    assert (data_dir / "artifacts" / "registry.json").is_file()
    assert not (data_dir / ".writer").exists(), "writer process did not release the lock"

    second = _run("proc_b.py", tmp_path, env, json.dumps(written))
    assert second.returncode == 0, f"reader process failed:\n{second.stdout}\n{second.stderr}"
    assert "B-OK " in second.stdout, second.stdout
    reopened = json.loads(second.stdout.split("B-OK ", 1)[1].strip().splitlines()[0])

    assert reopened["pid"] != written["pid"], "no real process boundary was crossed"
    assert reopened["sid"] == written["sid"]
