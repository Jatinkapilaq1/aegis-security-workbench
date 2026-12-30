"""WP-07 secret-at-rest backend decision tests.

Windows DPAPI is the supported OS-backed backend. There is no KMS/HSM provider in this
release. Plaintext is an honest development/non-Windows fallback that is REFUSED in
production, and the status surface never claims hardware backing.
All stores are temporary SQLite files under pytest's tmp_path; no runtime tenancy or
agent database is opened.
"""
import base64
import sqlite3

import pytest

from config import settings
from aegis.local_agent import secretstore


class FakeProtector(secretstore.SecretProtector):
    """Deterministic reversible protector for cross-platform round-trip coverage."""

    backend = "test-wrap"
    protected = True
    scope = "test"

    def wrap(self, secret):
        return "enc:test:" + base64.urlsafe_b64encode(
            ("aegis:" + str(secret)).encode("utf-8")).decode("ascii")

    def unwrap(self, stored):
        text = str(stored or "")
        if not text.startswith("enc:test:"):
            return text
        raw = base64.urlsafe_b64decode(text[len("enc:test:"):].encode("ascii"))
        return raw.decode("utf-8")[len("aegis:"):]

    def is_wrapped(self, stored):
        return str(stored or "").startswith("enc:test:")


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    secretstore.reset_for_tests()
    monkeypatch.setattr(settings, "AEGIS_ENV", "development")
    monkeypatch.setattr(settings, "AGENT_SECRET_BACKEND", "dpapi")
    monkeypatch.setattr(settings, "AGENT_SECRET_SCOPE", "user")
    yield
    secretstore.reset_for_tests()


# ---- protector selection matrix ----
def test_selection_matrix_plaintext_none_off(monkeypatch):
    for value in ("plaintext", "none", "off"):
        p = secretstore.resolve_protector(value)
        assert isinstance(p, secretstore.SecretProtector)
        assert not isinstance(p, secretstore.DpapiProtector)
        assert p.backend == "plaintext" and p.protected is False


def test_selection_uses_configured_settings_defaults():
    p = secretstore.resolve_protector()
    if p.protected:
        assert isinstance(p, secretstore.DpapiProtector)
        assert p.scope in ("user", "machine")
    else:
        assert p.backend == "plaintext" and p.protected is False


@pytest.mark.skipif(__import__("sys").platform != "win32", reason="DPAPI is Windows-only")
def test_selection_matrix_dpapi_scopes():
    for scope, expected in (("user", "dpapi-user"), ("machine", "dpapi-machine")):
        p = secretstore.resolve_protector("dpapi", scope)
        if p.protected:
            assert p.backend_name == expected
            assert p.status()["backend"] == expected
        else:
            pytest.skip("DPAPI backend unavailable in this environment")


# ---- production refusal of plaintext ----
def test_production_refuses_explicit_plaintext(monkeypatch):
    monkeypatch.setattr(settings, "AEGIS_ENV", "production")
    with pytest.raises(secretstore.SecretProtectionError) as exc:
        secretstore.resolve_protector("plaintext")
    assert "refused in production" in str(exc.value)


def test_production_refuses_plaintext_fallback_when_dpapi_unavailable(monkeypatch):
    monkeypatch.setattr(settings, "AEGIS_ENV", "production")

    class Unavailable:
        def __init__(self, *args, **kwargs):
            raise secretstore.SecretProtectionError("DPAPI unavailable")

    monkeypatch.setattr(secretstore, "DpapiProtector", Unavailable)
    with pytest.raises(secretstore.SecretProtectionError) as exc:
        secretstore.resolve_protector("dpapi")
    assert "production refuses" in str(exc.value)


def test_development_fallback_warns_and_reports_unprotected():
    with pytest.warns(RuntimeWarning, match="plaintext"):
        p = secretstore.resolve_protector("plaintext")
    status = p.status()
    assert status["protected"] is False
    assert "development" in status["detail"].lower()
    assert "hardware-backed" not in status["detail"]


# ---- encrypt/decrypt round-trip ----
def test_fake_protector_round_trip_and_no_plaintext_in_db(tmp_path):
    from aegis.local_agent import AgentStore

    db = tmp_path / "agents.db"
    store = AgentStore(db_path=db, protector=FakeProtector())
    enrolled = store.register("org-a", "Agent", ["net_probe"], "round-trip-secret")
    with sqlite3.connect(str(db)) as conn:
        stored = conn.execute("SELECT secret FROM agents WHERE agent_id=?",
                              (enrolled["agent_id"],)).fetchone()[0]
    assert stored.startswith("enc:test:")
    assert "round-trip-secret" not in stored
    assert enrolled["secret"] == "round-trip-secret"
    assert store.verify_credential(enrolled["agent_id"], "round-trip-secret") is not None
    assert store.verify_credential(enrolled["agent_id"], "wrong") is None


@pytest.mark.skipif(__import__("sys").platform != "win32", reason="DPAPI is Windows-only")
def test_dpapi_round_trip_and_no_plaintext_in_db(tmp_path):
    from aegis.local_agent import AgentStore

    protector = secretstore.resolve_protector("dpapi", "user")
    if not protector.protected:
        pytest.skip("DPAPI backend unavailable in this environment")
    db = tmp_path / "agents.db"
    store = AgentStore(db_path=db, protector=protector)
    enrolled = store.register("org-a", "Agent", ["net_probe"], "dpapi-rt-secret")
    with sqlite3.connect(str(db)) as conn:
        stored = conn.execute("SELECT secret FROM agents WHERE agent_id=?",
                              (enrolled["agent_id"],)).fetchone()[0]
    assert stored.startswith(secretstore.DPAPI_MARKER)
    assert "dpapi-rt-secret" not in stored
    assert store.verify_credential(enrolled["agent_id"], "dpapi-rt-secret") is not None


# ---- status string accuracy ----
def test_dpapi_status_is_os_backed_not_hardware_backed():
    p = secretstore.DpapiProtector(scope="user") if __import__("sys").platform == "win32" else None
    if p is None:
        pytest.skip("DPAPI is Windows-only")
    status = p.status()
    assert status["protected"] is True
    assert status["backend"] == "dpapi-user"
    assert "OS-backed" in status["detail"]
    assert "not hardware-backed" in status["detail"]


def test_store_secret_status_reports_backend_and_counts(tmp_path):
    from aegis.local_agent import AgentStore

    store = AgentStore(db_path=tmp_path / "agents.db", protector=FakeProtector())
    store.register("org-a", "Agent", ["net_probe"], "s")
    status = store.secret_status("org-a")
    assert status["protected"] is True
    assert status["backend"] == "test-wrap"
    assert status["agents_total"] == 1
    assert status["agents_wrapped"] == 1
    assert status["agents_legacy_plaintext"] == 0
