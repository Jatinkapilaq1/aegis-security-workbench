# tests/test_fabric_stage_timing.py
#
# Local per-stage timing measurement (stand-in vs real provider, SAME loopback
# target) through the app gate path. This is the remaining Phase-02 local
# performance evidence: it correlates the gate's stage_timings with wall-clock
# time and reports per-stage p50/p95 for both providers.
#
# Remote-target benchmarking is deliberately NOT performed here — no
# unauthorized remote target is introduced.
import statistics
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from config import settings
from aegis.fabric.gate import probe_fingerprint
from aegis.fabric.standin_provider import make_standin_provider_exe


class _TimingTarget(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><head><title>stage timing target</title></head></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "stage-timing/1.0")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def timing_target():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _TimingTarget)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    url = f"http://127.0.0.1:{port}/"
    try:
        yield url, port
    finally:
        srv.shutdown()
        srv.server_close()


EXPECTED_FABRIC_STAGES = (
    "start",
    "config_snapshot",
    "version_resolve",
    "env_build",
    "pipeline_run",
    "pipeline_done",
    "done",
)


def _measure(exe, url, port, tmp_path, monkeypatch, n=3):
    monkeypatch.setattr(settings, "FABRIC_CEILING", "ON")
    monkeypatch.setattr(settings, "FABRIC_OWNERSHIP", "FABRIC")
    monkeypatch.setattr(settings, "ALLOWED_TARGETS", [f"127.0.0.1:{port}"])
    pathed = dict(settings.PATHS)
    pathed["httpx"] = exe
    monkeypatch.setattr(settings, "PATHS", pathed)
    monkeypatch.setattr(settings, "SCAN_WORKDIR", tmp_path)
    monkeypatch.setattr(settings, "TARGET_ENFORCEMENT", True)

    # warm the version cache once so measured runs never include `-version`
    probe_fingerprint(url)
    runs = []
    for _ in range(n):
        t0 = time.perf_counter()
        result = probe_fingerprint(url)
        runs.append((result, time.perf_counter() - t0))
    return runs


def _stage_stats(runs):
    rows = {}
    for result, _wall in runs:
        names = [name for name, _ts in result.stage_timings]
        for ((name, ts), (_nxt, nxt_ts)) in zip(
                result.stage_timings, result.stage_timings[1:]):
            rows.setdefault(name, []).append(nxt_ts - ts)
    out = {}
    for name, deltas in rows.items():
        out[name] = (
            statistics.mean(deltas),
            statistics.median(deltas),
            max(deltas),  # p95 ~ max with n=3
        )
    return out


def _assert_stage_integrity(runs):
    for result, wall in runs:
        assert result.probe_status == "OBSERVED", result
        assert [name for name, _ in result.stage_timings] == list(
            EXPECTED_FABRIC_STAGES), result.stage_timings
        samples = [ts for _n, ts in result.stage_timings]
        assert all(samples[i] <= samples[i + 1]
                   for i in range(len(samples) - 1)), "stages out of order"
        span = samples[-1] - samples[0]
        assert span <= wall + 1e-6, "stage span exceeds wall time"
        assert wall - span < 0.75, f"unattributed wall time: {wall - span:.3f}s"


def _print_table(label, stats, runs):
    print(f"\n[stage-timing] {label}")
    header = f"{'stage':<18}{'mean(s)':>12}{'p50(s)':>12}{'p95(s)':>12}"
    print(header)
    deltas = {}
    for result, wall in runs:
        for ((name, ts), (_n, nxt)) in zip(
                result.stage_timings, result.stage_timings[1:]):
            deltas.setdefault(name, []).append(nxt - ts)
    provider = []
    for result, _w in runs:
        ts = dict(result.stage_timings)
        provider.append(ts["pipeline_done"] - ts["pipeline_run"])
    for name in EXPECTED_FABRIC_STAGES:
        if name == "done":
            continue
        if name in deltas:
            d = deltas[name]
            print(f"{name:<18}{statistics.mean(d):>12.4f}"
                  f"{statistics.median(d):>12.4f}{max(d):>12.4f}")
    print(f"{'provider-run':<18}{statistics.mean(provider):>12.4f}"
          f"{statistics.median(provider):>12.4f}{max(provider):>12.4f}")
    print(f"{'wall-total':<18}{statistics.mean([w for _r, w in runs]):>12.4f}")
    print(f"[stage-timing] {label} p50 provider-run delta = "
          f"{statistics.median(provider):.4f}s "
          f"(p95 {max(provider):.4f}s)")


def test_local_stage_timing_standin_and_real(
        timing_target, tmp_path, monkeypatch):
    url, port = timing_target
    real_exe = settings.PATHS["httpx"]
    standin_exe = make_standin_provider_exe(str(tmp_path))

    standin_runs = _measure(standin_exe, url, port, tmp_path, monkeypatch, n=3)
    _assert_stage_integrity(standin_runs)
    _print_table("stand-in v" + _version(standin_exe), {}, standin_runs)

    real_runs = _measure(real_exe, url, port, tmp_path, monkeypatch, n=3)
    _assert_stage_integrity(real_runs)
    _print_table("real bundled httpx", {}, real_runs)

    # both providers complete through the same gate stages; the real binary's
    # provider-run dominates its wall time (spawn + probe + banner).
    standin_provider = _provider_delta(standin_runs)
    real_provider = _provider_delta(real_runs)
    assert standin_provider > 0
    assert real_provider >= standin_provider


def _version(exe):
    from aegis.fabric.orchestration import resolve_provider_version
    try:
        return resolve_provider_version(exe)
    except Exception:
        return "?"


def _provider_delta(runs):
    deltas = []
    for result, _w in runs:
        ts = dict(result.stage_timings)
        deltas.append(ts["pipeline_done"] - ts["pipeline_run"])
    return statistics.median(deltas)