"""S7 regressions for cross-engine evidence loss and path-key confinement.

All tests are hermetic: no network, no engine, no server, no protected paths.
"""
from __future__ import annotations

import pytest

from aegis.agent import _dedupe
from aegis.intel import feeds
from aegis.web import driver


def _finding(name="SQL Injection", matched_at="/login", source="nuclei", evidence="e"):
    return {"name": name, "matched_at": matched_at, "source": source,
            "severity": "high", "evidence": evidence}


def test_s7_01_cross_engine_findings_are_retained():
    a = _finding(source="nuclei", evidence="payload A")
    b = _finding(source="httpx", evidence="payload B")
    out = _dedupe([a, b])
    assert len(out) == 2
    assert {f["source"] for f in out} == {"nuclei", "httpx"}


def test_s7_02_same_engine_duplicate_still_collapses():
    out = _dedupe([_finding(evidence="first"), _finding(evidence="second")])
    assert len(out) == 1
    assert out[0]["evidence"] == "first"


def test_s7_03_session_path_rejects_traversal():
    with pytest.raises(ValueError):
        driver.session_path("..\\outside-evil")
    with pytest.raises(ValueError):
        driver.session_path("../../outside")
    with pytest.raises(ValueError):
        driver.session_path("..")


def test_s7_04_session_from_dict_rejects_traversal():
    payload = {"sid": "..\\outside-evil", "target": "127.0.0.1",
               "data": {}, "events": []}
    with pytest.raises(ValueError):
        driver.Session.from_dict(payload)


def test_s7_05_legitimate_session_ids_still_resolve():
    for sid in ("abc123", "restore-live", "0f" * 16, "sess_9"):
        p = driver.session_path(sid)
        assert p.name == sid + ".json"
        assert p.parent.resolve() == driver.settings.PATHS["sessions"].resolve()


def test_s7_06_feed_cache_key_cannot_escape_cache_dir():
    base = feeds.settings.PATHS["feeds_cache"].resolve()
    for key in ("nvd_x/../../evil_1.0", "nvd_../../../../evil", "..\\..\\evil", "."):
        p = feeds._cache_path(key).resolve()
        assert p == base or base in p.parents
        assert ".." not in p.parts
        assert p.suffix == ".json"


def test_s7_07_legitimate_feed_cache_keys_are_stable():
    base = feeds.settings.PATHS["feeds_cache"].resolve()
    p1 = feeds._cache_path("nvd_openssl_3.0").resolve()
    p2 = feeds._cache_path("nvd_openssl_3.0").resolve()
    assert p1 == p2
    assert p1.parent == base
    assert p1.name == "nvd_openssl_3.0.json"
