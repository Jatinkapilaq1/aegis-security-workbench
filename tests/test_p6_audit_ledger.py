"""P6 durable audit ledger tests (synthetic temp ledger only)."""
from concurrent.futures import ThreadPoolExecutor
import json

from config import settings
from aegis.observability import audit


def _append_three(path):
    audit.append("auth.denied", outcome="denied", fields={"path": "/api/x"}, path=path)
    audit.append("report.generated", actor="id-a", org_id="org-a", subject="sid-1",
                 outcome="allowed", fields={"fmt": "pdf"}, path=path)
    audit.append("report.download", actor="id-b", org_id="org-b", subject="a.pdf",
                 outcome="denied", fields={"reason": "ownership"}, path=path)


def test_append_and_verify_hash_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    _append_three(path)

    entries = audit.entries(path)
    assert [e["seq"] for e in entries] == [0, 1, 2]
    assert entries[0]["prev_hash"] == audit.GENESIS
    assert entries[1]["prev_hash"] == entries[0]["hash"]
    assert entries[1]["actor"] == "id-a" and entries[1]["org_id"] == "org-a"
    assert entries[2]["outcome"] == "denied"
    assert audit.verify_chain(path) is True


def test_editing_or_reordering_breaks_the_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    _append_three(path)

    lines = path.read_text(encoding="utf-8").splitlines()
    edited = json.loads(lines[0])
    edited["outcome"] = "allowed"
    lines[0] = json.dumps(edited, sort_keys=True, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert audit.verify_chain(path) is False

    path.write_text("\n".join(reversed(lines)) + "\n", encoding="utf-8")
    assert audit.verify_chain(path) is False


def test_default_path_is_under_active_data_dir(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "DATA_DIR", tmp_path)
    audit.reset_cache()
    audit.append("test.event", outcome="allowed")
    assert (tmp_path / "audit" / "audit.jsonl").exists()
    assert audit.verify_chain() is True


def test_concurrent_appends_are_serialized(tmp_path):
    path = tmp_path / "audit.jsonl"

    def write(i):
        return audit.append("concurrent", subject=str(i), outcome="allowed", path=path)

    with ThreadPoolExecutor(max_workers=8) as pool:
        records = list(pool.map(write, range(50)))

    entries = audit.entries(path)
    assert len(entries) == 50
    assert sorted(r["seq"] for r in records) == list(range(50))
    assert len({r["hash"] for r in records}) == 50
    assert audit.verify_chain(path) is True
