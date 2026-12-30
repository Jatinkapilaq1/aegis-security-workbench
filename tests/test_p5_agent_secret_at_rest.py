"""P5-01: Local Agent enrollment secrets are protected at rest, honestly reported.

Synthetic agents only. The temporary SQLite file lives under pytest's tmp_path; the
runtime ``data/tenancy.db`` and ``data/local_agents.db`` are never opened.
"""
import base64
import sqlite3
import sys

import pytest

from aegis.local_agent import AgentStore, secretstore


class FakeProtector(secretstore.SecretProtector):
    """Deterministic test protector: reversible, prefixed, obviously not real crypto."""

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

    def status(self):
        return {"backend": self.backend, "protected": True, "scope": self.scope,
                "detail": "test protector"}


def _raw_secret(db_path, agent_id):
    with sqlite3.connect(str(db_path)) as conn:
        row = conn.execute("SELECT secret FROM agents WHERE agent_id=?",
                           (agent_id,)).fetchone()
    return row[0]


def test_registered_secret_is_wrapped_and_still_verifiable(tmp_path):
    db = tmp_path / "agents.db"
    store = AgentStore(db_path=db, protector=FakeProtector())
    enrolled = store.register("org-a", "Agent", ["net_probe"], "s3cret-value")

    stored = _raw_secret(db, enrolled["agent_id"])
    assert stored.startswith("enc:test:")
    assert "s3cret-value" not in stored
    assert enrolled["secret"] == "s3cret-value"  # returned once to the caller

    assert store.get(enrolled["agent_id"], include_secret=True)["secret"] == "s3cret-value"
    assert store.verify_credential(enrolled["agent_id"], "s3cret-value") is not None
    assert store.verify_credential(enrolled["agent_id"], "wrong") is None

    status = store.secret_status("org-a")
    assert status["protected"] is True
    assert status["agents_total"] == 1
    assert status["agents_wrapped"] == 1
    assert status["agents_legacy_plaintext"] == 0


def test_legacy_plaintext_row_is_rewrapped_lazily_only_after_success(tmp_path):
    db = tmp_path / "agents.db"
    plain = AgentStore(db_path=db, protector=secretstore.SecretProtector())
    enrolled = plain.register("org-a", "Legacy", ["net_probe"], "legacy-secret")
    assert _raw_secret(db, enrolled["agent_id"]) == "legacy-secret"

    upgraded = AgentStore(db_path=db, protector=FakeProtector())
    assert upgraded.secret_status("org-a")["agents_legacy_plaintext"] == 1

    # A failed attempt must not rewrite anything.
    assert upgraded.verify_credential(enrolled["agent_id"], "not-it") is None
    assert _raw_secret(db, enrolled["agent_id"]) == "legacy-secret"

    # A successful attempt upgrades the at-rest representation in place.
    assert upgraded.verify_credential(enrolled["agent_id"], "legacy-secret") is not None
    assert _raw_secret(db, enrolled["agent_id"]).startswith("enc:test:")
    assert upgraded.secret_status("org-a")["agents_legacy_plaintext"] == 0


def test_revoked_agent_cannot_verify(tmp_path):
    store = AgentStore(db_path=tmp_path / "agents.db", protector=FakeProtector())
    enrolled = store.register("org-a", "Agent", ["net_probe"], "s")
    assert store.revoke(enrolled["agent_id"], "org-a") is True
    assert store.verify_credential(enrolled["agent_id"], "s") is None


def test_unwrap_failure_fails_closed(tmp_path, monkeypatch):
    class Broken(FakeProtector):
        def unwrap(self, stored):
            raise secretstore.SecretProtectionError("cannot recover")

    store = AgentStore(db_path=tmp_path / "agents.db", protector=FakeProtector())
    enrolled = store.register("org-a", "Agent", ["net_probe"], "s")
    store.protector = Broken()
    assert store.verify_credential(enrolled["agent_id"], "s") is None


def test_plaintext_fallback_reports_unprotected_honestly(tmp_path):
    store = AgentStore(db_path=tmp_path / "agents.db",
                       protector=secretstore.resolve_protector("plaintext"))
    status = store.secret_status()
    assert status["protected"] is False
    assert status["backend"] == "plaintext"
    assert "development" in status["detail"].lower()


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI is Windows-only")
def test_dpapi_roundtrip_and_database_contains_no_plaintext(tmp_path):
    protector = secretstore.resolve_protector("dpapi", "user")
    if not protector.protected:
        pytest.skip("DPAPI backend unavailable in this environment")
    store = AgentStore(db_path=tmp_path / "agents.db", protector=protector)
    enrolled = store.register("org-a", "Agent", ["net_probe"], "dpapi-secret-123")
    stored = _raw_secret(tmp_path / "agents.db", enrolled["agent_id"])
    assert stored.startswith(secretstore.DPAPI_MARKER)
    assert "dpapi-secret-123" not in stored
    assert store.verify_credential(enrolled["agent_id"], "dpapi-secret-123") is not None
    assert store.secret_status()["protected"] is True
    assert store.secret_status()["backend"] == "dpapi-user"
