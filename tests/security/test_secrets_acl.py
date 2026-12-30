"""Phase 2E W6: secrets-directory ACL procedure, proven on a DUMMY file only.

The real secrets directory is not touched: H1 is withheld and no dedicated
assessment identity exists, so the identity-based acceptance test cannot be
executed. What can be proven without H1 is that the documented procedure
mechanically produces an owner-only DACL and that the inspection helper detects
an over-permissive one.

Every path used here is a pytest ``tmp_path``. No host path, no ``J:\\AEGIS``
path, and no real secret is read, written, or re-permissioned.
"""
import subprocess
import sys

import pytest

import acl_probe as acl

pytestmark = pytest.mark.skipif(
    not acl.IS_WINDOWS, reason="Windows DACL procedure")


def _icacls(*args) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["icacls", *[str(a) for a in args]],
        capture_output=True, text=True, errors="replace")


def test_dummy_secret_directory_becomes_owner_only(tmp_path):
    """The documented procedure: strip inheritance, grant only the owner."""
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "dummy_secret.txt").write_text(
        "DUMMY VALUE - NOT A SECRET", encoding="utf-8")

    user_sid = acl.current_user_sid()

    result = _icacls(secrets, "/inheritance:r",
                     "/grant:r", f"*{user_sid}:(OI)(CI)F", "/Q")
    assert result.returncode == 0, result.stdout + result.stderr

    assert user_sid in acl.allowed_sids(secrets)
    assert acl.over_permissive_sids(secrets) == set()

    # (OI)(CI) must propagate to files created afterwards.
    child = secrets / "child.txt"
    child.write_text("child", encoding="utf-8")
    assert user_sid in acl.allowed_sids(child)
    assert acl.over_permissive_sids(child) == set()


def test_dummy_acl_inspection_detects_an_over_permissive_grant(tmp_path):
    """Negative control: the helper must flag a broad principal, not miss it."""
    dummy = tmp_path / "wide.txt"
    dummy.write_text("dummy", encoding="utf-8")

    result = _icacls(dummy, "/grant", "*S-1-1-0:R")
    assert result.returncode == 0, result.stdout + result.stderr
    try:
        assert "S-1-1-0" in acl.over_permissive_sids(dummy)
    finally:
        cleanup = _icacls(dummy, "/remove:g", "*S-1-1-0", "/Q")
        assert cleanup.returncode == 0, cleanup.stdout + cleanup.stderr
    assert "S-1-1-0" not in acl.over_permissive_sids(dummy)


def test_probe_reports_well_formed_sids(tmp_path):
    """The reader returns real SIDs and the current identity is not a broad one."""
    dummy = tmp_path / "probe.txt"
    dummy.write_text("dummy", encoding="utf-8")

    aces = acl.dacl_aces(dummy)
    assert aces, "a normal file has at least one allow ACE"
    for sid, _inherited, ace_type in aces:
        assert sid.startswith("S-1-"), sid
        assert ace_type == acl.ACCESS_ALLOWED_ACE_TYPE

    user = acl.current_user_sid()
    assert user.startswith("S-1-5-"), user
    assert user not in acl.BROAD_SIDS
