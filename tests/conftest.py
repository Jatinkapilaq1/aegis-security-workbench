"""pytest scaffolding (R1 precursor sub-step, per CR1 proposal section 6).

Hermetic LLM: force offline env BEFORE any AEGIS/config imports so that a
real .env with a live OpenRouter key never leaks into the test suite.

Test-storage isolation (v0.2.6 FINAL PRODUCT UX - Area A provenance fix):
pytest must use isolated temporary storage and must never leave user-visible
sessions (or artifacts/reports) in the real application history.  Instead of
hiding synthetic targets (e.g. author-*.test / truth-*.test / example.com) by
string prefix, we relocate the product stores to a session temp dir at the
SOURCE: AEGIS_DATA_DIR is set before config.settings is imported, so
settings.PATHS (sessions/artifacts/reports) and settings.DATA_DIR resolve to
the temp root.  Because subprocesses spawned by tests inherit os.environ, this
also covers subprocess flows that would otherwise boot with the real config.
A session-finish guard then asserts the real product stores did not change
during the run.
"""
import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

# --- Force offline LLM environment BEFORE anything else ----------------------
# Must override both absent and present values (the user's .env may contain a
# real key).  setdefault() is NOT sufficient because load_dotenv() in
# config/settings.py can overwrite it.  Direct assignment wins.
os.environ["AEGIS_LLM_PROVIDER"] = "openai"
os.environ["AEGIS_LLM_API_KEY"] = ""
os.environ["AEGIS_LLM_BASE_URL"] = "http://127.0.0.1:9/v1"
os.environ["AEGIS_SECRETS_FILE"] = ""

# --- S5 application authorization for synthetic loopback tests --------------
# The S5 policy is deny-by-default in production. The test harness explicitly
# authorizes loopback targets only; negative tests clear these keys with
# monkeypatch to prove fail-closed behavior. No external destination is allowed.
os.environ["AEGIS_S5_ALLOW_NETWORK"] = "1"
os.environ["AEGIS_S5_ALLOWED_NET_TARGETS"] = "127.0.0.1:*"

# --- Relocate the product stores to a session temp root at the SOURCE -------
# AEGIS_DATA_DIR makes config.settings resolve PATHS["sessions"|"artifacts"]
# and PATHS["reports"] (plus DATA_DIR / the SR-1 writer lock) under the temp
# root, before the process-global Registry/ArtifactRegistry singletons bind.
# Set here so subprocesses spawned by tests inherit the same isolation.
_TEST_KEYS = ("sessions", "reports", "artifacts")
_TEST_ROOT = Path(tempfile.mkdtemp(prefix="aegis_pytest_"))
os.environ["AEGIS_DATA_DIR"] = str(_TEST_ROOT)

import pytest  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import settings  # noqa: E402

# Snapshot the REAL (ROOT-relative) product stores so the finish guard can
# compare real-before vs real-after; settings.PATHS[k] is now the temp root.
_TEST_REAL_PATHS = {}
_TEST_REAL_SNAPSHOT = {}
for _k in _TEST_KEYS:
    _real_path = settings.ROOT / "data" / _k if _k != "reports" else settings.ROOT / _k
    _TEST_REAL_PATHS[_k] = _real_path
    _TEST_REAL_SNAPSHOT[_k] = {
        p.name: (p.stat().st_mtime_ns if p.is_file() else None)
        for p in _real_path.iterdir()
    } if _real_path.exists() else {}
assert str(settings.PATHS["sessions"]).startswith(str(_TEST_ROOT)), (
    f"AEGIS_DATA_DIR isolation failed: sessions store at {settings.PATHS['sessions']}"
)


def _drop_test_root():
    shutil.rmtree(_TEST_ROOT, ignore_errors=True)


atexit.register(_drop_test_root)


def pytest_sessionfinish(session, exitstatus):
    """Area A guard: the real product stores must be untouched by the run."""
    for k in _TEST_KEYS:
        real = _TEST_REAL_PATHS[k]
        after = {
            p.name: (p.stat().st_mtime_ns if p.is_file() else None)
            for p in real.iterdir()
        } if real.exists() else {}
        added = set(after) - set(_TEST_REAL_SNAPSHOT[k])
        assert not added, (
            f"Area A test-storage isolation failed: pytest wrote {sorted(added)} "
            f"into the real {k} store. Fix provenance, do not hide test targets."
        )
        touched = {n for n, mt in after.items()
                   if _TEST_REAL_SNAPSHOT[k].get(n) is not None
                   and _TEST_REAL_SNAPSHOT[k][n] != mt}
        assert not touched, (
            f"Area A test-storage isolation failed: pytest modified {sorted(touched)} "
            f"in the real {k} store."
        )


from aegis.web.driver import REGISTRY  # noqa: E402


@pytest.fixture(autouse=True)
def _hermetic_registry():
    """Isolate every test from any sessions a previous test started, so no test
    ever triggers a real scan (storage itself is redirected above)."""
    REGISTRY.sessions = {}
    yield
    REGISTRY.sessions = {sid: s for sid, s in REGISTRY.sessions.items()
                         if s.state in ("pending", "running")}

class _TenancyMembershipSeeder:
    """Test-only helper: seeds active tenancy memberships for API key fingerprints.

    Uses an isolated temporary TenancyStore via the global aegis.tenancy.store._STORE
    slot only for the fixture lifetime. Does not bypass auth/tenancy/RBAC/ownership/rate enforcement.
    """

    def __init__(self, tenancy_store, org):
        self.store = tenancy_store
        self.org = org

    def seed(self, *keys, role="member", status="active"):
        from aegis.web import auth as _auth

        for key in keys:
            self.store.create_membership(
                self.org["org_id"],
                _auth.fingerprint(key),
                role=role,
                status=status,
            )
        return self

    def seed_fp(self, *fingerprints, role="member", status="active"):
        for fp in fingerprints:
            self.store.create_membership(
                self.org["org_id"], fp, role=role, status=status
            )
        return self


@pytest.fixture
def tenancy_memberships(tmp_path):
    """Isolated tenancy store with one active org for seeding active memberships.

    Saves/restores aegis.tenancy.store._STORE in finally. Seed only identities that
    should legitimately hold active membership; invalid/revoked credentials must not
    be granted membership.
    """
    from aegis.tenancy import store as _tenancy_store

    db = tmp_path / "tenancy.db"
    s = _tenancy_store.TenancyStore(db_path=db)
    old_store = getattr(_tenancy_store, "_STORE", None)
    _tenancy_store._STORE = s
    try:
        org = s.create_organization("Test Org", status="active")
        yield _TenancyMembershipSeeder(s, org)
    finally:
        _tenancy_store._STORE = old_store
