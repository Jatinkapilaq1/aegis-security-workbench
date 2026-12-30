"""Audit-chain continuity: anchor growth, malformed tails, scope binding and backup.

Hermetic temp ledgers only. No application startup, tenancy module or product database.
"""
import json

import pytest

from config import settings
from aegis.observability import audit
from aegis.storage import backup as backup_mod


@pytest.fixture
def anchored(monkeypatch, tmp_path):
    data_root = tmp_path / "data"
    data_root.mkdir()
    anchor = tmp_path / "external" / "anchor.json"
    monkeypatch.setattr(settings, "DATA_DIR", data_root)
    monkeypatch.setattr(settings, "AUDIT_ANCHOR_PATH", str(anchor))
    audit.reset_cache()
    yield {"ledger": audit.audit_path(), "anchor": anchor}
    audit.reset_cache()


def _append(path, n, event="event"):
    records = []
    for i in range(n):
        records.append(audit.append(event, subject=str(i), outcome="allowed", path=path))
    return records


def test_legitimate_growth_beyond_anchor_is_tolerated_and_reanchors(anchored):
    ledger = anchored["ledger"]
    anchor = anchored["anchor"]
    records = _append(ledger, 2)
    audit.write_anchor(records[-1]["hash"], records[-1]["seq"], ledger=ledger, path=anchor)

    audit.append("crash.window", outcome="allowed", path=ledger)
    status = audit.verify_against_anchor(path=ledger, anchor=anchor)
    assert status["reason"] == "anchor_behind"
    assert status["ok"] is False
    assert status["anchor_record_present"] is True

    rec = audit.append("continues", outcome="allowed")
    assert rec["seq"] == 3
    assert audit.verify_against_anchor(path=ledger, anchor=anchor)["reason"] == "ok"


def test_truncate_below_anchor_then_regrow_is_rejected(anchored):
    ledger = anchored["ledger"]
    anchor = anchored["anchor"]
    records = _append(ledger, 3, event="original")
    audit.write_anchor(records[-1]["hash"], records[-1]["seq"], ledger=ledger,
                       path=anchor)
    audit.reset_cache()

    # An attacker erases the anchored prefix and regrows a valid chain from genesis.
    ledger.write_text("", encoding="utf-8")
    _append(ledger, 4, event="regrown")
    status = audit.verify_against_anchor(path=ledger, anchor=anchor)
    assert audit.verify_chain(ledger) is True
    assert status["reason"] == "anchor_regrowth"
    assert status["ok"] is False
    assert status["anchor_record_present"] is False

    with pytest.raises(ValueError, match="anchor verification"):
        audit.append("after.regrowth", outcome="allowed")
    assert len(audit.entries(ledger)) == 4


def test_anchor_for_another_ledger_is_invalid(anchored, tmp_path):
    ledger = anchored["ledger"]
    other = tmp_path / "other.jsonl"
    rec = audit.append("other", outcome="allowed", path=other)
    audit.write_anchor(rec["hash"], rec["seq"], ledger=other, path=anchored["anchor"])

    status = audit.verify_against_anchor(path=ledger, anchor=anchored["anchor"])
    assert status["reason"] == "anchor_invalid"
    assert status["ok"] is False


def test_anchor_version_mismatch_is_invalid(anchored):
    ledger = anchored["ledger"]
    rec = audit.append("versioned", outcome="allowed", path=ledger)
    doc = audit.write_anchor(rec["hash"], rec["seq"], ledger=ledger,
                             path=anchored["anchor"])
    doc["version"] = audit.ANCHOR_VERSION + 1
    body = {k: v for k, v in doc.items() if k != "anchor_hash"}
    doc["anchor_hash"] = audit._hash(body)
    anchored["anchor"].write_text(json.dumps(doc), encoding="utf-8")

    assert audit.read_anchor(anchored["anchor"]) is not None
    status = audit.verify_against_anchor(path=ledger, anchor=anchored["anchor"])
    assert status["reason"] == "anchor_invalid"


@pytest.mark.parametrize("tail", [
    {"seq": None, "hash": audit.GENESIS},
    {"seq": 0, "hash": None},
    {"seq": "not-a-seq", "hash": audit.GENESIS},
    {"seq": -1, "hash": audit.GENESIS},
    ["not", "a", "record"],
])
def test_malformed_tail_is_chain_invalid_not_a_type_error(anchored, tail):
    ledger = anchored["ledger"]
    rec = audit.append("tail", outcome="allowed", path=ledger)
    audit.write_anchor(rec["hash"], rec["seq"], ledger=ledger,
                       path=anchored["anchor"])
    ledger.write_text(json.dumps(tail) + "\n", encoding="utf-8")
    audit.reset_cache()

    status = audit.verify_against_anchor(path=ledger, anchor=anchored["anchor"])
    assert status["reason"] == "chain_invalid"
    assert status["ok"] is False


def test_backup_and_restore_include_audit_but_not_external_anchor(tmp_path):
    root = tmp_path / "data"
    for name in ("sessions", "artifacts", "audit"):
        (root / name).mkdir(parents=True)
    ledger = root / "audit" / "audit.jsonl"
    rec = audit.append("backed.up", outcome="allowed", path=ledger)
    original = ledger.read_text(encoding="utf-8")
    anchor = tmp_path / "external" / "anchor.json"
    anchor.parent.mkdir()
    audit.write_anchor(rec["hash"], rec["seq"], ledger=ledger, path=anchor)
    anchor_bytes = anchor.read_bytes()

    snap = backup_mod.backup(root)
    assert (snap / "audit" / "audit.jsonl").exists()
    assert not (snap / "anchor.json").exists()

    ledger.write_text("{corrupt\n", encoding="utf-8")
    backup_mod.restore(snap, root)
    assert ledger.read_text(encoding="utf-8") == original
    assert anchor.read_bytes() == anchor_bytes
