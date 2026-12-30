"""FROZEN-LAYER DEFECT PATCH PROOF — proof content-hash determinism.

OR-2B1 froze the execution-proof ledger. During OR-2B2 reconciliation, a latent
timestamp-dependence surfaced: `_content_hash` hashes `record["proof"]`, which embeds the
wall-clock `execution.started_at`/`execution.completed_at` stamped at capture time, so two
rebuilds of the SAME logical event seconds apart produced DIFFERENT content hashes
(observable as a timing-flaky `test_content_hash_is_stable_across_rebuilds`).

The frozen layer's documented intent is: **content_hash represents material proof content,
not volatile wall-clock metadata.** The patch in `aegis/intel/proof.py::_content_hash`
(enforce that documented exclusion of only `started_at`/`completed_at`) is valid ONLY if the
material-content invariants below hold. This file pins them so the patch is certified once.
"""
import types

from aegis.intel import proof as pf


def _stub(sid="s1"):
    return types.SimpleNamespace(sid=sid, data={})


def _http(sid, **kw):
    base = dict(method="GET", url="http://t/u", status=200,
                response_body="fixed-body", executed=True)
    base.update(kw)
    st = _stub(sid)
    return st, pf.add(st, pf.http_exchange_record(sid, 0, **base))


def _cmd(sid, **kw):
    base = dict(executable="python", argv=["./x", "--do"], mode="test", exit_code=0,
                stdout="done\n", stderr="", executed=True, execution_class="executed",
                engine_or_tool="hash-patch test")
    base.update(kw)
    st = _stub(sid)
    return st, pf.add(st, pf.command_execution_record(sid, 0, **base))


# --- A: same material proof, different wall-clock frames -> SAME hash ---------
def test_same_material_different_wallclock_frames_same_hash():
    sa, sb = _stub("s1"), _stub("s2")
    ha = pf.add(sa, pf.http_exchange_record(
        "s1", 0, method="GET", url="http://t/u", status=200,
        response_body="fixed-body", executed=True, started_at=1.0, completed_at=2.0))
    hb = pf.add(sb, pf.http_exchange_record(
        "s2", 0, method="GET", url="http://t/u", status=200,
        response_body="fixed-body", executed=True, started_at=9000.5, completed_at=9100.5))
    assert pf.read(sa, ha)["content_hash"] == pf.read(sb, hb)["content_hash"]
    # identical wall-clock frames also stable
    sc, sd = _stub("s1"), _stub("s2")
    hc = pf.add(sc, pf.http_exchange_record(
        "s1", 0, method="GET", url="http://t/u", status=200,
        response_body="fixed-body", executed=True, started_at=11.0, completed_at=12.0))
    hd = pf.add(sd, pf.http_exchange_record(
        "s2", 0, method="GET", url="http://t/u", status=200,
        response_body="fixed-body", executed=True, started_at=11.0, completed_at=12.0))
    assert pf.read(sc, hc)["content_hash"] == pf.read(sd, hd)["content_hash"]


# --- B: changed body/output evidence -> DIFFERENT hash ------------------------
def test_changed_response_body_changes_hash():
    sa, a = _http("s1", response_body="body-one")
    sb, b = _http("s2", response_body="body-two")
    assert pf.read(sa, a)["content_hash"] != pf.read(sb, b)["content_hash"]


def test_changed_stdout_changes_hash():
    sa, a = _cmd("s1", stdout="out-one\n")
    sb, b = _cmd("s2", stdout="out-two\n")
    assert pf.read(sa, a)["content_hash"] != pf.read(sb, b)["content_hash"]


# --- C: changed executable/argv/method/URL -> DIFFERENT hash ------------------
def test_changed_request_method_changes_hash():
    sa, a = _http("s1", method="GET")
    sb, b = _http("s2", method="POST")
    assert pf.read(sa, a)["content_hash"] != pf.read(sb, b)["content_hash"]


def test_changed_request_url_changes_hash():
    sa, a = _http("s1", url="http://t/u")
    sb, b = _http("s2", url="http://t/v")
    assert pf.read(sa, a)["content_hash"] != pf.read(sb, b)["content_hash"]


def test_changed_executable_and_argv_change_hash():
    sa, a = _cmd("s1", executable="python", argv=["./x"])
    sb, b = _cmd("s2", executable="bash", argv=["./x"])
    sc, c = _cmd("s3", executable="python", argv=["./y"])
    ha = pf.read(sa, a)["content_hash"]
    assert ha != pf.read(sb, b)["content_hash"]
    assert ha != pf.read(sc, c)["content_hash"]


# --- D: changed material in-payload field (status) -> DIFFERENT hash ----------
# Result linkage / evidence payload live OUTSIDE `record["proof"]` in the proof model
# (the hash covers the sanitized event transcript, and the graph edges are the
# investigation-ledger's provenance, not the transcript). Where evidence-shaped content
# IS part of the hashed proof - e.g. response status, urls, bodies - it drives the hash:
def test_changed_response_status_changes_hash():
    sa, a = _http("s1", status=200)
    sb, b = _http("s2", status=500)
    assert pf.read(sa, a)["content_hash"] != pf.read(sb, b)["content_hash"]


# --- E: redaction changes material client-safe proof -> DIFFERENT hash --------
def test_redaction_of_material_changes_hash():
    sa, safe = _http("s1", url="http://t/u")
    sb, secret = _http("s2", url="http://t/u?api_key=FAKE_API_KEY_SECRET_9S33")
    hs = pf.read(sa, safe)["content_hash"]
    hk = pf.read(sb, secret)["content_hash"]
    assert hs != hk, "the redacted (client-safe) proof content must hash differently"
    # and the two instances of the identical secret-bearing URL hash identically
    sc, b2 = _http("s3", url="http://t/u?api_key=FAKE_API_KEY_SECRET_9S33")
    assert pf.read(sc, b2)["content_hash"] == hk