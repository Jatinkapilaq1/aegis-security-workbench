"""Mission 6: real protected-key, authenticated-anchor and encrypted-backup drills.

All tests use isolated temporary roots and the actual product modules. No encryption,
signing, key wrapping, filesystem swap or rollback is mocked: a fake success response
is never accepted as recovery evidence.
"""
import base64
import json
import os
import shutil
import threading
import time
from types import SimpleNamespace

import pytest

from config import settings
from aegis.storage import backup as backup_mod


@pytest.fixture
def m6(tmp_path, monkeypatch):
    root = tmp_path / "data"
    root.mkdir()
    external = tmp_path / "external"
    external.mkdir()
    anchor = external / "anchor.json"
    keystore = external / "keystore.json"

    monkeypatch.setattr(settings, "DATA_DIR", root)
    monkeypatch.setattr(settings, "AUDIT_ANCHOR_PATH", str(anchor))
    monkeypatch.setattr(settings, "KEYSTORE_PATH", str(keystore))
    monkeypatch.setattr(settings, "AUDIT_ANCHOR_WITNESS_KEY", "")
    monkeypatch.setattr(settings, "AEGIS_ENV", "development")
    monkeypatch.setattr(settings, "AUDIT_ANCHOR_AUTHENTICATED", False)
    monkeypatch.setattr(settings, "AUDIT_ANCHOR_REQUIRE_AUTHENTICITY", False)
    monkeypatch.setattr(settings, "BACKUP_FORMAT", "encrypted-v2")
    monkeypatch.setattr(settings, "BACKUP_ALLOW_LEGACY_V1", False)
    monkeypatch.setattr(settings, "BACKUP_REQUIRE_ENCRYPTION", False)
    monkeypatch.setattr(settings, "RETENTION_CLEANUP_ENABLED", False)
    monkeypatch.setattr(settings, "RETENTION_OWNER", "")
    monkeypatch.setattr(settings, "RETENTION_BACKUP_KEEP", 5)
    monkeypatch.setattr(settings, "RETENTION_BACKUP_MAX_AGE_DAYS", 30.0)
    monkeypatch.setattr(settings, "FROZEN_EVIDENCE_PATH", "")

    for name in ("sessions", "artifacts", "reports", "audit"):
        (root / name).mkdir(exist_ok=True)
    from aegis.observability import audit
    from aegis.observability.redact import redactor
    from aegis.security import crypto
    audit.reset_cache()
    crypto.reset_for_tests()
    redactor.clear_secrets()
    yield SimpleNamespace(root=root, anchor=anchor, keystore=keystore,
                          external=external, audit=audit, crypto=crypto,
                          redactor=redactor)
    audit.reset_cache()
    crypto.reset_for_tests()
    redactor.clear_secrets()


def _authenticated(monkeypatch, *, required=True):
    monkeypatch.setattr(settings, "AUDIT_ANCHOR_AUTHENTICATED", True)
    monkeypatch.setattr(settings, "AUDIT_ANCHOR_REQUIRE_AUTHENTICITY", required)


def _seed_session(m6, sid="s1", owner="synthetic-user", org="org-1"):
    path = m6.root / "sessions" / f"{sid}.json"
    path.write_text(json.dumps({"sid": sid, "owner": owner, "org_id": org,
                                "state": "done", "data": {"marker": "SYNTHETIC"}}),
                    encoding="utf-8")
    return path


def _stages(m6):
    return [p for p in (m6.root / "backups").iterdir()
            if p.name.startswith((".stage-", ".final-", ".restore-stage-"))]


# ---------------------------------------------------------------------------
# Provider, keystore and primitives
# ---------------------------------------------------------------------------

def test_provider_is_real_and_status_is_honest(m6):
    provider = m6.crypto.default_provider()
    status = provider.status()
    wrapped = provider.wrap(b"unit-key-material-0123456789abcdef", "backup")
    assert provider.unwrap(wrapped, "backup") == b"unit-key-material-0123456789abcdef"
    assert m6.crypto.crypto_status()["hardware_backed"] is False
    assert m6.crypto.crypto_status()["kms_hsm"] is False
    if os.name == "nt":
        assert status["protected"] is True
        assert status["backend"].startswith("dpapi-")
        assert wrapped.startswith("enc:v1:dpapi:")
        # Purpose separation: a key wrapped for another purpose cannot be substituted.
        with pytest.raises(m6.crypto.KeyUnavailableError):
            provider.unwrap(wrapped, "audit-anchor")


def test_keystore_persists_wrapped_keys_only_and_supports_rotation(m6):
    store = m6.crypto.Keystore()
    first = store.generate_key("backup")
    raw = store.get_raw(first, "backup")
    text = m6.keystore.read_text(encoding="utf-8")
    assert raw.hex() not in text
    assert base64.urlsafe_b64encode(raw).decode("ascii") not in text
    assert "enc:v1:" in text

    blob = m6.crypto.encrypt(raw, b"historical plaintext")
    second = store.rotate("backup")
    assert second != first
    assert store.active_key_id("backup") == second
    # Old keys remain available for historical verification; new keys do not decrypt old data.
    assert m6.crypto.decrypt(store.get_raw(first, "backup"), blob) == b"historical plaintext"
    with pytest.raises(m6.crypto.SealIntegrityError):
        m6.crypto.decrypt(store.get_raw(second, "backup"), blob)
    status = store.status()
    assert sorted(k["version"] for k in status["keys"]) == [1, 2]
    assert all("wrapped" not in k for k in status["keys"])


def test_seal_detects_wrong_key_and_single_bit_corruption(m6):
    store = m6.crypto.Keystore()
    key_a = store.get_raw(store.generate_key("audit-anchor"), "audit-anchor")
    key_b = store.get_raw(store.generate_key("backup"), "backup")
    sealed = m6.crypto.encrypt(key_a, b"authenticated bytes")
    assert sealed[:4] == b"ABE1"
    assert m6.crypto.decrypt(key_a, sealed) == b"authenticated bytes"
    with pytest.raises(m6.crypto.SealIntegrityError):
        m6.crypto.decrypt(key_b, sealed)
    tampered = bytearray(sealed)
    tampered[-1] ^= 1
    with pytest.raises(m6.crypto.SealIntegrityError):
        m6.crypto.decrypt(key_a, bytes(tampered))


# ---------------------------------------------------------------------------
# Authenticated audit anchors
# ---------------------------------------------------------------------------

def test_authenticated_anchor_carries_key_id_version_and_signature(m6, monkeypatch):
    _authenticated(monkeypatch)
    m6.audit.append("m6.anchor.created", outcome="allowed")
    doc = json.loads(m6.anchor.read_text(encoding="utf-8"))
    assert doc["version"] == m6.audit.AUTHENTICATED_ANCHOR_VERSION
    assert doc["kind"] == m6.audit._AUTH_ANCHOR_KIND
    assert doc["key_id"] and doc["key_version"] == 1
    assert m6.audit._is_hash(doc["signature"])
    status = m6.audit.verify_ledger()
    assert status["ok"] is True
    assert status["anchor_trust"] == "authenticated_hmac"
    assert status["anchor_key_id"] == doc["key_id"]
    diagnostics = m6.audit.anchor_authenticity_status()
    assert diagnostics["provider_protected"] is (os.name == "nt")
    assert diagnostics["hardware_backed"] is False
    assert diagnostics["current_key_version"] == 1


def test_authenticated_anchor_detects_forgery_and_replacement(m6, monkeypatch):
    _authenticated(monkeypatch)
    m6.audit.append("original", outcome="allowed")
    doc = json.loads(m6.anchor.read_text(encoding="utf-8"))
    doc["last_hash"] = "1" * 64
    m6.anchor.write_text(json.dumps(doc), encoding="utf-8")
    assert m6.audit.read_anchor() is None
    assert m6.audit.verify_ledger()["reason"] == "anchor_unauthenticated"
    with pytest.raises(ValueError, match="anchor"):
        m6.audit.append("must-not-append")

    # A genuine signed anchor from a different ledger is scope-invalid here.
    other = m6.root.parent / "other-ledger.jsonl"
    m6.audit.append("other", outcome="allowed", path=other)
    tail_hash, tail_seq = m6.audit._tail(other)
    m6.audit.write_anchor(tail_hash, tail_seq, ledger=other, path=m6.anchor)
    status = m6.audit.verify_ledger()
    assert status["ok"] is False
    assert status["reason"] == "anchor_invalid"


def test_key_rotation_preserves_historical_anchor_verification(m6, monkeypatch):
    _authenticated(monkeypatch)
    m6.audit.append("before-rotation", outcome="allowed")
    rotated = m6.audit.rotate_anchor_key()
    m6.audit.append("after-rotation", outcome="allowed")
    history = m6.audit.verify_anchor_history()
    assert history["ok"] is True
    assert history["entries"] == 2
    assert history["key_ids"][0] != history["key_ids"][1]
    assert history["key_versions"] == [1, 2]
    assert history["key_ids"][1] == rotated["key_id"]
    assert m6.audit.verify_ledger()["ok"] is True

    # A modification to any historical entry breaks the signed chain.
    path = m6.audit.anchor_history_path()
    lines = path.read_text(encoding="utf-8").splitlines()
    old = json.loads(lines[0])
    old["last_hash"] = "2" * 64
    lines[0] = json.dumps(old)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    broken = m6.audit.verify_anchor_history()
    assert broken["ok"] is False
    assert broken["reason"] == "invalid_signature_1"


def test_missing_or_corrupt_anchor_key_fails_closed(m6, monkeypatch):
    _authenticated(monkeypatch)
    m6.audit.append("keyed", outcome="allowed")
    store = m6.crypto.Keystore()
    key_id = store.active_key_id("audit-anchor")
    assert key_id
    records = json.loads(m6.keystore.read_text(encoding="utf-8"))["keys"]
    for record in records:
        if record["key_id"] == key_id:
            record["wrapped"] = "enc:v1:dpapi:not-valid-base64!!"
    m6.keystore.write_text(json.dumps({"format": "aegis-keystore-v1", "version": 1,
                                       "keys": records}), encoding="utf-8")
    m6.audit.reset_cache()
    assert m6.audit.read_anchor() is None
    assert m6.audit.verify_ledger()["reason"] == "anchor_unauthenticated"
    with pytest.raises(ValueError):
        m6.audit.append("must-not-append")


def test_deleted_anchor_with_history_is_not_silently_reanchored(m6, monkeypatch):
    _authenticated(monkeypatch)
    m6.audit.append("first", outcome="allowed")
    assert m6.audit.anchor_history_path().exists()
    m6.anchor.unlink()
    status = m6.audit.verify_ledger()
    assert status["reason"] == "no_anchor"
    with pytest.raises(ValueError, match="history"):
        m6.audit.append("must-not-reanchor")


def test_legacy_anchor_is_refused_when_authenticity_is_required(m6, monkeypatch):
    monkeypatch.setattr(settings, "AUDIT_ANCHOR_WITNESS_KEY", "legacy-witness")
    m6.audit.append("legacy", outcome="allowed")
    legacy_status = m6.audit.verify_ledger()
    assert legacy_status["anchor_trust"] == "keyed_hmac"
    monkeypatch.setattr(settings, "AEGIS_ENV", "production")
    assert m6.audit.verify_ledger()["reason"] == "anchor_unauthenticated"
    with pytest.raises(ValueError):
        m6.audit.append("must-not-append")


def test_anchor_artifacts_contain_no_raw_key_material(m6, monkeypatch):
    _authenticated(monkeypatch)
    m6.audit.append("secret-safe", outcome="allowed")
    m6.audit.rotate_anchor_key()
    m6.audit.append("second", outcome="allowed")
    raw = m6.crypto.Keystore().get_raw(
        m6.audit.verify_ledger()["anchor_key_id"], "audit-anchor")
    texts = (
        m6.anchor.read_text(encoding="utf-8"),
        m6.audit.anchor_history_path().read_text(encoding="utf-8"),
        json.dumps(m6.audit.anchor_authenticity_status()),
    )
    for text in texts:
        assert raw.hex() not in text
        assert base64.urlsafe_b64encode(raw).decode("ascii") not in text
        assert "enc:v1:" not in text


# ---------------------------------------------------------------------------
# Encrypted backup format and creation
# ---------------------------------------------------------------------------

def test_encrypted_backup_is_versioned_and_has_no_plaintext_leak(m6):
    session = _seed_session(m6)
    snap = backup_mod.encrypted_backup(m6.root, owner="m6-operator")
    manifest = json.loads((snap / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["format"] == backup_mod.BACKUP_FORMAT_ID
    assert manifest["version"] == 2
    assert "aes-256-gcm" in manifest["algorithm"]
    assert manifest["key_id"] and manifest["key_version"] >= 1
    assert manifest["key_protection"]["hardware_backed"] is False
    payload = (snap / "payload.enc").read_bytes()
    assert payload[:4] == b"AGM1"
    assert payload[4] == 1
    assert b"SYNTHETIC" not in payload
    assert "SYNTHETIC" not in (snap / "manifest.json").read_text(encoding="utf-8")
    assert session.exists()
    assert _stages(m6) == []
    assert sorted(p.name for p in snap.iterdir()) == ["manifest.json", "payload.enc"]


def test_encrypted_backup_rejects_corrupt_payload_and_wrong_key(m6):
    _seed_session(m6)
    snap = backup_mod.encrypted_backup(m6.root, owner="m6-operator")
    clone = m6.root / "backups" / "backup-clone"
    shutil.copytree(snap, clone)

    payload = clone / "payload.enc"
    damaged = bytearray(payload.read_bytes())
    damaged[-3] ^= 1
    payload.write_bytes(damaged)
    with pytest.raises(ValueError, match="integrity"):
        backup_mod.restore_encrypted(clone, m6.root)
    assert "SYNTHETIC" in _seed_session(m6).read_text(encoding="utf-8")

    # Restoring with a mismatched key id must fail before any store is touched.
    manifest = json.loads((clone / "manifest.json").read_text(encoding="utf-8"))
    manifest["key_id"] = "0" * 32
    (clone / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="key"):
        backup_mod.restore_encrypted(clone, m6.root)
    assert _seed_session(m6).exists()


def test_concurrent_encrypted_backup_creation_is_atomic(m6):
    results, errors = [], []

    def worker(index):
        try:
            results.append(backup_mod.encrypted_backup(m6.root, owner=f"op-{index}"))
        except Exception as exc:  # failures are asserted below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors, errors
    assert len({p.name for p in results}) == 4
    for snap in results:
        manifest = json.loads((snap / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["version"] == 2
        assert (snap / "payload.enc").read_bytes()[:4] == b"AGM1"
    assert _stages(m6) == []


def test_backup_refuses_registered_plaintext_secret(m6):
    _seed_session(m6)
    session = m6.root / "sessions" / "s1.json"
    session.write_text(session.read_text(encoding="utf-8").replace(
        "SYNTHETIC", "sk-live-secret-abcdefgh"), encoding="utf-8")
    m6.redactor.register_secrets(["sk-live-secret-abcdefgh"])
    with pytest.raises(ValueError, match="secret"):
        backup_mod.encrypted_backup(m6.root, owner="m6-operator")
    assert list((m6.root / "backups").glob("backup-*")) == []
    assert _stages(m6) == []


# ---------------------------------------------------------------------------
# Restore, rollback and post-restore consistency
# ---------------------------------------------------------------------------

def test_valid_restore_roundtrip_and_restart_persistence(m6):
    _seed_session(m6)
    snap = backup_mod.encrypted_backup(m6.root, owner="m6-operator")
    live = m6.root / "sessions" / "s1.json"
    live.write_text(json.dumps({"sid": "s1", "owner": "changed"}), encoding="utf-8")

    backup_mod.restore(snap, m6.root)  # operator dispatch via manifest detection
    restored = json.loads(live.read_text(encoding="utf-8"))
    assert restored["data"]["marker"] == "SYNTHETIC"
    assert m6.audit.verify_ledger()["ok"] is True
    m6.audit.reset_cache()
    assert m6.audit.verify_ledger()["ok"] is True
    rollback = sorted((m6.root / "backups").glob("pre-restore-*"))[-1]
    assert (rollback / "sessions" / "s1.json").exists()


@pytest.mark.parametrize("stage", ["after_swap", "after_audit", "after_tenancy",
                                   "after_consistency"])
def test_interrupted_restore_rolls_back_at_every_stage(m6, stage):
    _seed_session(m6)
    snap = backup_mod.encrypted_backup(m6.root, owner="m6-operator")
    live = m6.root / "sessions" / "s1.json"
    live.write_text(json.dumps({"sid": "s1", "owner": "pre-restore-live"}),
                    encoding="utf-8")
    extra = m6.root / "sessions" / "s2.json"
    extra.write_text(json.dumps({"sid": "s2", "owner": "pre-restore-live"}),
                     encoding="utf-8")
    with pytest.raises(backup_mod.RestoreInterrupted):
        backup_mod.restore_encrypted(snap, m6.root, interrupt_at=stage)
    assert json.loads(live.read_text(encoding="utf-8"))["owner"] == "pre-restore-live"
    assert extra.exists()
    assert sorted((m6.root / "backups").glob("pre-restore-*"))
    assert _stages(m6) == []


def test_restore_runs_tenancy_preflight_using_current_secrets(m6, monkeypatch):
    from aegis.web import auth as web_auth
    from aegis.secrets import Snapshot
    from aegis.tenancy import store as tenancy_store

    key = "m6-synthetic-admin-key-1234567890"
    fingerprint = web_auth.fingerprint(key)
    store = tenancy_store.TenancyStore(db_path=m6.root / "tenancy.db")
    org = store.create_organization("M6 Synthetic Org", status="active")
    store.create_membership(org["org_id"], fingerprint, role="admin")

    def use_secrets(roles):
        monkeypatch.setattr("aegis.secrets._configured", True)
        monkeypatch.setattr("aegis.secrets._current", Snapshot(
            api_keys=(key,), llm_api_key="", dvwa_user="", dvwa_pass="", roles=roles))

    use_secrets({fingerprint: "admin"})
    _seed_session(m6)
    snap = backup_mod.encrypted_backup(m6.root, owner="m6-operator")
    (m6.root / "tenancy.db").unlink()

    use_secrets({"other-fingerprint": "admin"})
    with pytest.raises(ValueError, match="preflight"):
        backup_mod.restore_encrypted(snap, m6.root)
    assert not (m6.root / "tenancy.db").exists()
    assert sorted((m6.root / "backups").glob("pre-restore-*"))


def test_post_restore_consistency_rejects_tampered_artifact_payload(m6):
    from aegis.artifacts import content_hash

    payload = {"engine": "completed", "results": []}
    digest = content_hash(payload)
    registry = {"version": 1, "artifacts": {
        "art-1": {"id": "art-1", "sid": "s1", "type": "verification_certificate",
                  "version": 1, "status": "ready", "content_hash": digest}}}
    (m6.root / "artifacts" / "registry.json").write_text(json.dumps(registry),
                                                          encoding="utf-8")
    art_dir = m6.root / "artifacts" / "s1" / "verification_certificate"
    art_dir.mkdir(parents=True, exist_ok=True)
    (art_dir / "v1.json").write_text(json.dumps(payload), encoding="utf-8")
    assert backup_mod._verify_post_restore_consistency(m6.root) == []
    (art_dir / "v1.json").write_text(json.dumps({"engine": "tampered"}),
                                     encoding="utf-8")
    problems = backup_mod._verify_post_restore_consistency(m6.root)
    assert any("hash mismatch" in problem for problem in problems)


# ---------------------------------------------------------------------------
# Retention and operator diagnostics
# ---------------------------------------------------------------------------

def test_retention_cleanup_requires_explicit_owner_and_confirm(m6, monkeypatch):
    for name in ("backup-old", "backup-old-2"):
        path = m6.root / "backups" / name
        path.mkdir(parents=True, exist_ok=True)
        (path / "payload.enc").write_bytes(b"x")
        old = time.time() - 90 * 86400
        os.utime(path, (old, old))
    policy = backup_mod.retention_policy()
    assert policy["cleanup_enabled"] is False
    assert policy["user_data_deletion"] is False
    with pytest.raises(ValueError, match="disabled"):
        backup_mod.cleanup_backups(m6.root, owner="op", confirm=True)

    monkeypatch.setattr(settings, "RETENTION_CLEANUP_ENABLED", True)
    with pytest.raises(ValueError, match="owner"):
        backup_mod.cleanup_backups(m6.root, confirm=True)
    monkeypatch.setattr(settings, "RETENTION_OWNER", "m6-operator")
    with pytest.raises(ValueError, match="confirm"):
        backup_mod.cleanup_backups(m6.root)


def test_retention_cleanup_protects_frozen_evidence_and_live_stores(m6, monkeypatch):
    monkeypatch.setattr(settings, "RETENTION_CLEANUP_ENABLED", True)
    monkeypatch.setattr(settings, "RETENTION_OWNER", "m6-operator")
    monkeypatch.setattr(settings, "RETENTION_BACKUP_KEEP", 1)
    monkeypatch.setattr(settings, "RETENTION_BACKUP_MAX_AGE_DAYS", 30.0)
    live = _seed_session(m6)
    for name in ("backup-20260101-000000", "backup-20260102-000000",
                 "backup-20260103-000000"):
        path = m6.root / "backups" / name
        path.mkdir(parents=True, exist_ok=True)
        (path / "payload.enc").write_bytes(b"x")
    frozen = m6.root / "backups" / "backup-20260101-000000"
    (frozen / ".frozen").write_text("frozen evidence", encoding="utf-8")
    rollback = m6.root / "backups" / "pre-restore-20260101-000000"
    rollback.mkdir(parents=True, exist_ok=True)

    result = backup_mod.cleanup_backups(m6.root, owner="m6-operator", confirm=True)
    assert "backup-20260101-000000" in result["kept"]
    assert "backup-20260102-000000" in [item["name"] for item in result["deleted"]]
    assert rollback.exists()
    assert live.exists()
    events = [entry["event"] for entry in m6.audit.entries()]
    assert "retention.backup.cleanup_intent" in events
    assert "retention.backup.cleanup_completed" in events


def test_operator_diagnostics_expose_no_key_material(m6, monkeypatch):
    _authenticated(monkeypatch)
    m6.audit.append("diagnostics", outcome="allowed")
    snap = backup_mod.encrypted_backup(m6.root, owner="m6-operator")
    raw_backup = m6.crypto.Keystore().get_raw(
        json.loads((snap / "manifest.json").read_text(encoding="utf-8"))["key_id"],
        "backup")
    diagnostics = [
        json.dumps(m6.crypto.crypto_status()),
        json.dumps(m6.crypto.Keystore().status()),
        json.dumps(m6.audit.anchor_authenticity_status()),
        json.dumps(backup_mod.retention_policy()),
        (snap / "manifest.json").read_text(encoding="utf-8"),
    ]
    for text in diagnostics:
        assert raw_backup.hex() not in text
        assert base64.urlsafe_b64encode(raw_backup).decode("ascii") not in text


# ---------------------------------------------------------------------------
# Mission 6.1: vetted AEAD and crash-safe recovery
# ---------------------------------------------------------------------------

def test_aes256gcm_primitive_is_vetted_and_strict(m6):
    crypto = m6.crypto
    assert crypto.aesgcm_available() is True
    assert "cryptography" in crypto.crypto_status()["aead_backend"]
    raw = os.urandom(32)
    sealed = crypto.encrypt_aesgcm(raw, b"synthetic", aad=b"metadata")
    assert sealed[:5] == b"AGM1\x01"
    assert crypto.decrypt_aesgcm(raw, sealed, aad=b"metadata") == b"synthetic"
    with pytest.raises(crypto.SealIntegrityError):
        crypto.decrypt_aesgcm(os.urandom(32), sealed, aad=b"metadata")
    with pytest.raises(crypto.SealIntegrityError):
        crypto.decrypt_aesgcm(raw, sealed, aad=b"altered")
    tampered = bytearray(sealed)
    tampered[-1] ^= 1
    with pytest.raises(crypto.SealIntegrityError):
        crypto.decrypt_aesgcm(raw, bytes(tampered), aad=b"metadata")
    with pytest.raises(crypto.SealIntegrityError):
        crypto.decrypt_aesgcm(raw, sealed[:-1], aad=b"metadata")
    unsupported = sealed[:4] + b"\x02" + sealed[5:]
    with pytest.raises(crypto.SealIntegrityError):
        crypto.decrypt_aesgcm(raw, unsupported, aad=b"metadata")


def test_backup_manifest_metadata_is_bound_to_aead_associated_data(m6):
    live = _seed_session(m6)
    snap = backup_mod.encrypted_backup(m6.root, owner="m6-operator")
    clone = m6.root / "backups" / "backup-manifest-tamper"
    shutil.copytree(snap, clone)
    manifest = json.loads((clone / "manifest.json").read_text(encoding="utf-8"))
    manifest["owner"] = "tampered-operator"
    (clone / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="integrity"):
        backup_mod.restore_encrypted(clone, m6.root)
    assert "SYNTHETIC" in live.read_text(encoding="utf-8")


def test_production_refuses_legacy_abe1_backup_writing(m6, monkeypatch):
    monkeypatch.setattr(settings, "AEGIS_ENV", "production")
    monkeypatch.setattr(settings, "BACKUP_FORMAT", "encrypted-v1")
    with pytest.raises(ValueError, match="ABE1"):
        backup_mod.backup(m6.root, owner="m6-operator")
    assert sorted(p.name for p in (m6.root / "backups").glob("backup-*")) == []


def test_journal_restores_pre_restore_state_after_torn_swap(m6):
    live = _seed_session(m6)
    original = live.read_text(encoding="utf-8")
    backups = m6.root / "backups"
    backups.mkdir(exist_ok=True)
    rollback = backups / "pre-restore-journal-test"
    backup_mod._copy_live_stores(m6.root, rollback)
    backup_mod._write_journal(backups.parent, {
        "schema": 1,
        "root": str(m6.root),
        "snapshot": "synthetic",
        "rollback": rollback.name,
        "stores": list(backup_mod._STORE_NAMES),
        "created_at": 0,
    })
    live.write_text('{"sid": "s1", "state": "torn"}', encoding="utf-8")
    result = backup_mod.recover_interrupted_restore(m6.root)
    assert result["recovered"] is True
    assert live.read_text(encoding="utf-8") == original
    assert not (backups / backup_mod._JOURNAL_NAME).exists()
