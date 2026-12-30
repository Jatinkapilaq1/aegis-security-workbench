"""Report downloads must remain inside the configured reports directory."""

from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from fastapi import HTTPException

from config import settings
from aegis.reporting import report as report_mod
from aegis.web.driver import Registry, Session, persist
from aegis.web import driver as driver_mod
from aegis.web import server
from starlette.requests import Request


def test_report_build_uses_unique_paths_within_one_second(tmp_path, monkeypatch):
    class FrozenDateTime:
        @classmethod
        def now(cls):
            return cls()

        def strftime(self, _fmt):
            return "20261019_120000"

    monkeypatch.setattr(report_mod, "datetime", FrozenDateTime)
    monkeypatch.setattr(report_mod, "_base_data", lambda *a, **kw: {})
    monkeypatch.setattr(report_mod, "_to_pdf",
                        lambda _data, path: Path(path).write_bytes(b"pdf"))
    monkeypatch.setitem(settings.PATHS, "reports", tmp_path)

    args = ("https://example.test", {}, [], {}, {}, "")
    first = Path(report_mod.build(*args, fmt="pdf"))
    second = Path(report_mod.build(*args, fmt="pdf"))

    assert first.name.startswith("AEGIS_audit_20261019_120000_")
    assert second.name.startswith("AEGIS_audit_20261019_120000_")
    assert first != second
    assert first.read_bytes() == second.read_bytes() == b"pdf"


def test_report_build_publishes_atomically_under_concurrency(tmp_path, monkeypatch):
    class FrozenDateTime:
        @classmethod
        def now(cls):
            return cls()

        def strftime(self, _fmt):
            return "20261019_120000"

    rendezvous = Barrier(2)
    monkeypatch.setattr(report_mod, "datetime", FrozenDateTime)
    monkeypatch.setattr(report_mod, "_base_data",
                        lambda target, *a, **kw: {"target": target})
    monkeypatch.setitem(settings.PATHS, "reports", tmp_path)

    def write_report(data, path):
        staging = Path(path)
        assert staging.name.startswith(".AEGIS_audit_")
        final = staging.with_name(staging.name[1:].replace(".tmp.pdf", ".pdf"))
        assert not final.exists()
        rendezvous.wait(timeout=5)
        staging.write_bytes(("complete:" + data["target"]).encode())

    monkeypatch.setattr(report_mod, "_to_pdf", write_report)
    args = {"fingerprint": {}, "findings": [], "attack_path": {},
            "risk": {}, "narrative": "", "fmt": "pdf"}
    with ThreadPoolExecutor(max_workers=2) as pool:
        paths = list(pool.map(
            lambda target: report_mod.build(target=target, **args),
            ("session-a", "session-b")))

    assert len(set(paths)) == 2
    assert {Path(path).read_bytes() for path in paths} == {
        b"complete:session-a", b"complete:session-b"}
    assert not list(tmp_path.glob(".*.tmp.pdf"))


def test_report_build_failure_does_not_publish_partial_file(tmp_path, monkeypatch):
    monkeypatch.setitem(settings.PATHS, "reports", tmp_path)
    monkeypatch.setattr(report_mod, "_base_data", lambda *a, **kw: {})

    def fail_after_partial_write(_data, path):
        Path(path).write_bytes(b"partial")
        raise OSError("simulated report writer failure")

    monkeypatch.setattr(report_mod, "_to_pdf", fail_after_partial_write)
    with pytest.raises(OSError, match="simulated report writer failure"):
        report_mod.build("https://example.test", {}, [], {}, {}, "", fmt="pdf")

    assert not list(tmp_path.glob("AEGIS_audit_*.pdf"))
    assert not list(tmp_path.glob(".*.tmp.pdf"))


def test_report_reference_survives_session_restart(tmp_path, monkeypatch):
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    report_path = str(tmp_path / "reports" / "owned.pdf")
    monkeypatch.setitem(settings.PATHS, "sessions", sessions)

    session = Session("report-restart", "https://owner.example",
                      owner="identity-a")
    session.report = report_path
    session.data["report"] = {"path": report_path, "fmt": "pdf"}
    persist(session)

    restored = Registry().get(session.sid)
    assert restored is not None
    assert restored.owner == "identity-a"
    assert restored.report == report_path
    assert restored.data["report"] == {"path": report_path, "fmt": "pdf"}


def test_registry_persist_reports_atomic_replace_failure(tmp_path, monkeypatch):
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    warnings = []
    monkeypatch.setitem(settings.PATHS, "sessions", sessions)
    monkeypatch.setattr("aegis.web.driver.ui.warn", warnings.append)
    session = Session("failed-persist", "https://owner.example")
    assert persist(session) is True
    original = (sessions / "failed-persist.json").read_bytes()
    registry = Registry()
    registry.sessions[session.sid].data["report"] = {
        "path": str(tmp_path / "reports" / "orphan.pdf"), "fmt": "pdf"}

    def failed_replace(_src, _dst):
        raise OSError("injected replace failure")

    monkeypatch.setattr(driver_mod.os, "replace", failed_replace)
    assert registry.persist(session.sid) is False
    assert (sessions / "failed-persist.json").read_bytes() == original
    assert not list(sessions.glob("*.tmp"))
    assert any("Could not persist" in message for message in warnings)


def test_report_download_rejects_sibling_with_reports_prefix(tmp_path, monkeypatch):
    reports = tmp_path / "reports"
    sibling = tmp_path / "reports-backup"
    reports.mkdir()
    sibling.mkdir()
    (sibling / "secret.pdf").write_bytes(b"private sibling data")

    paths = dict(settings.PATHS)
    paths["reports"] = reports
    monkeypatch.setattr(settings, "PATHS", paths)
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", False)

    # On Windows, this path resolves to a sibling whose string path starts with
    # the report directory string (the flaw in the previous prefix check).
    traversal = str(Path("..") / "reports-backup" / "secret.pdf")
    with pytest.raises(HTTPException) as exc:
        server.download_report(traversal, request=None)

    assert exc.value.status_code == 404


def test_report_download_allows_file_directly_inside_reports(tmp_path, monkeypatch):
    reports = tmp_path / "reports"
    reports.mkdir()
    report = reports / "AEGIS_audit_test.pdf"
    report.write_bytes(b"report")

    paths = dict(settings.PATHS)
    paths["reports"] = reports
    monkeypatch.setattr(settings, "PATHS", paths)
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", False)

    response = server.download_report(report.name, request=None)
    assert Path(response.path) == report


def test_report_download_fails_closed_when_legacy_filename_has_multiple_owners(
        tmp_path, monkeypatch):
    name = "AEGIS_audit_legacy-collision.pdf"
    (tmp_path / name).write_bytes(b"possibly overwritten cross-session report")

    class Session:
        def __init__(self, sid, owner, org_id):
            self.sid = sid
            self.owner = owner
            self.org_id = org_id
            self.report = str(tmp_path / name)
            self.data = {}

    session_a = Session("sid-a", "owner-a", "org-a")
    session_b = Session("sid-b", "owner-b", "org-b")

    class Registry:
        sessions = {"sid-a": session_a, "sid-b": session_b}

    monkeypatch.setattr(server, "REGISTRY", Registry())
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    monkeypatch.setitem(settings.PATHS, "reports", tmp_path)
    request = Request({"type": "http", "method": "GET",
                       "path": f"/api/reports/{name}", "headers": [],
                       "state": {"identity": "owner-a", "org_id": "org-a"}})

    assert server._session_for_report(name) is None
    with pytest.raises(HTTPException) as exc:
        server.download_report(name, request=request)
    assert exc.value.status_code == 404


def test_external_report_reference_cannot_claim_in_directory_basename(
        tmp_path, monkeypatch):
    reports = tmp_path / "reports"
    reports.mkdir()
    name = "AEGIS_audit_collision.pdf"
    (reports / name).write_bytes(b"in-directory file")

    class Session:
        sid = "sid-external"
        owner = "owner-a"
        report = str(tmp_path / "outside" / name)
        data = {}

    class Registry:
        sessions = {Session.sid: Session()}

    monkeypatch.setattr(server, "REGISTRY", Registry())
    monkeypatch.setitem(settings.PATHS, "reports", reports)
    assert server._session_for_report(name) is None


def test_report_download_rejects_symlink_outside_reports(tmp_path, monkeypatch):
    reports = tmp_path / "reports"
    reports.mkdir()
    outside = tmp_path / "private.pdf"
    outside.write_bytes(b"private data")
    link = reports / "linked.pdf"
    try:
        link.symlink_to(outside)
    except OSError as exc:
        pytest.skip(f"symlink creation is unavailable in this environment: {exc}")

    paths = dict(settings.PATHS)
    paths["reports"] = reports
    monkeypatch.setattr(settings, "PATHS", paths)
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", False)

    with pytest.raises(HTTPException) as exc:
        server.download_report(link.name, request=None)

    assert exc.value.status_code == 404


def test_report_download_rejects_outside_symlink_resolution(
        tmp_path, monkeypatch):
    """Model the canonical path an OS returns for an escaping symlink.

    This exercises the route's resolve-then-contain contract on hosts where the
    test process cannot create a real symlink.
    """
    reports = tmp_path / "reports"
    reports.mkdir()
    outside = tmp_path / "private.pdf"
    outside.write_bytes(b"private data")
    link = reports / "linked.pdf"
    link.write_bytes(b"placeholder for the symlink entry")

    paths = dict(settings.PATHS)
    paths["reports"] = reports
    monkeypatch.setattr(settings, "PATHS", paths)
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", False)

    original_resolve = Path.resolve

    def resolve_with_symlink(path, *args, **kwargs):
        if path == link:
            return outside
        return original_resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", resolve_with_symlink)

    with pytest.raises(HTTPException) as exc:
        server.download_report(link.name, request=None)

    assert exc.value.status_code == 404


def test_completed_session_does_not_receive_another_sessions_latest_report(
        tmp_path, monkeypatch):
    class Session:
        def __init__(self, sid, owner, org_id, report=None):
            self.sid = sid
            self.owner = owner
            self.org_id = org_id
            self.report = report
            self.data = {}

        def snapshot(self, since=0):
            return {"state": "done", "report": None}

    owner_a = Session("sid-a", "owner-a", "org-a")
    owner_b = Session("sid-b", "owner-b", "org-b", "AEGIS_audit_b.pdf")

    class Registry:
        sessions = {owner_a.sid: owner_a, owner_b.sid: owner_b}

        def get(self, sid):
            return self.sessions.get(sid)

    monkeypatch.setattr(server, "REGISTRY", Registry())
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    foreign_report = tmp_path / "AEGIS_audit_b.pdf"
    foreign_report.write_bytes(b"owner B report")
    monkeypatch.setattr(server, "_latest_report", lambda: str(foreign_report))

    request = Request({
        "type": "http",
        "method": "GET",
        "path": "/api/sessions/sid-a/events",
        "headers": [],
        "state": {"identity": "owner-a", "org_id": "org-a"},
    })
    response = server.session_events("sid-a", request=request)

    assert response["report"] is None

    owner_a.report = "AEGIS_audit_a.pdf"
    own_report = tmp_path / owner_a.report
    own_report.write_bytes(b"owner A report")
    monkeypatch.setattr(server, "_latest_report", lambda: str(own_report))

    own_response = server.session_events("sid-a", request=request)
    assert own_response["report"] == str(own_report)


@pytest.mark.parametrize("foreign_inserted_first", [True, False])
def test_lookup_prefers_visible_session_over_newer_foreign_session(
        monkeypatch, foreign_inserted_first):
    class Session:
        def __init__(self, sid, owner, org_id, created_at):
            self.sid = sid
            self.owner = owner
            self.org_id = org_id
            self.created_at = created_at
            self.target = "https://shared.example/"
            self.state = "done"
            self.data = {"findings": [], "risk": {}}
            self.report = None

    owner_session = Session("sid-owner", "owner-a", "org-a", 1.0)
    newer_foreign_session = Session("sid-foreign", "owner-b", "org-b", 2.0)

    class Registry:
        sessions = {s.sid: s for s in (
            (newer_foreign_session, owner_session) if foreign_inserted_first
            else (owner_session, newer_foreign_session))}

        def get(self, sid):
            return self.sessions.get(sid)

        def list(self):
            return [{"sid": s.sid} for s in self.sessions.values()]

        def lookup(self, host):
            return server.lookup_session(host, self.sessions.values())

    monkeypatch.setattr(server, "REGISTRY", Registry())
    monkeypatch.setattr(settings, "AUTH_ENFORCEMENT", True)
    request = Request({
        "type": "http",
        "method": "GET",
        "path": "/api/lookup",
        "headers": [],
        "state": {"identity": "owner-a", "org_id": "org-a"},
    })

    response = server.lookup("https://shared.example/resource", request=request)

    assert response["matched"] is True
    assert response["sid"] == owner_session.sid
