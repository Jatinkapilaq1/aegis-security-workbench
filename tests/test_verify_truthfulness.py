"""CI-1.4: Verification truthfulness hotfix regression tests.

Proves that verify_fixes() and certificate() never produce a PASS or
fully_resolved claim when the verification engine did not actually run.

The root cause was: when engine != 'completed', the legacy items=None path
still computed fixed_ids = all before_ids (because after was empty) and
fully_resolved = True. certificate() then emitted 'PASS - all identified
issues resolved' — a false verification result.
"""
import pytest
from unittest.mock import patch, MagicMock

from aegis.fixes import verify_fixes, certificate


BEFORE_IDS = ["tid-1", "tid-2", "tid-3"]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_item(tid, name=None):
    return {"template_id": tid, "name": name or f"Finding {tid}"}


# ---------------------------------------------------------------------------
# 1. test_verify_unavailable_never_marks_fully_resolved
# ---------------------------------------------------------------------------
class TestUnavailableNeverFullyResolved:
    def test_unavailable_items_none(self):
        """Legacy items=None path: unavailable engine must NOT set fully_resolved=True."""
        with patch("aegis.fixes.Path") as mock_path, \
             patch("aegis.fixes.settings") as mock_settings:
            mock_settings.PATHS = {"nuclei": "/nonexistent/nuclei"}
            mock_path.return_value.exists.return_value = False
            result = verify_fixes("http://target.test", BEFORE_IDS)
        assert result["engine"] == "unavailable"
        assert result["fully_resolved"] is False

    def test_unavailable_with_items(self):
        """With items: unavailable engine must NOT set fully_resolved=True."""
        items = [_make_item(tid) for tid in BEFORE_IDS]
        with patch("aegis.fixes.Path") as mock_path, \
             patch("aegis.fixes.settings") as mock_settings:
            mock_settings.PATHS = {"nuclei": "/nonexistent/nuclei"}
            mock_path.return_value.exists.return_value = False
            result = verify_fixes("http://target.test", BEFORE_IDS, items=items)
        assert result["engine"] == "unavailable"
        assert result["fully_resolved"] is False


# ---------------------------------------------------------------------------
# 2. test_verify_unavailable_never_marks_fixed_ids
# ---------------------------------------------------------------------------
class TestUnavailableNeverFixedIds:
    def test_unavailable_items_none(self):
        """Legacy items=None path: unavailable engine must NOT populate fixed_ids."""
        with patch("aegis.fixes.Path") as mock_path, \
             patch("aegis.fixes.settings") as mock_settings:
            mock_settings.PATHS = {"nuclei": "/nonexistent/nuclei"}
            mock_path.return_value.exists.return_value = False
            result = verify_fixes("http://target.test", BEFORE_IDS)
        assert result["fixed_ids"] == []

    def test_unavailable_with_items(self):
        """With items: unavailable engine must NOT mark any per-item resolved."""
        items = [_make_item(tid) for tid in BEFORE_IDS]
        with patch("aegis.fixes.Path") as mock_path, \
             patch("aegis.fixes.settings") as mock_settings:
            mock_settings.PATHS = {"nuclei": "/nonexistent/nuclei"}
            mock_path.return_value.exists.return_value = False
            result = verify_fixes("http://target.test", BEFORE_IDS, items=items)
        assert result["fixed_ids"] == []
        for r in result["results"]:
            assert r["resolved"] is False


# ---------------------------------------------------------------------------
# 3. test_certificate_unavailable_never_passes
# ---------------------------------------------------------------------------
class TestCertificateUnavailableNeverPasses:
    def test_certificate_unavailable_items_none(self):
        """Legacy items=None path: certificate for unavailable engine must NOT say PASS."""
        verify_result = {
            "before_count": 3,
            "after_count": 0,
            "fixed_ids": [],
            "remaining": [],
            "fully_resolved": False,
            "engine": "unavailable",
            "timestamp": "2026-01-01 00:00",
        }
        cert = certificate(verify_result, "http://target.test")
        assert cert["status"].startswith("FAIL")
        assert "PASS" not in cert["status"]

    def test_certificate_unavailable_with_items(self):
        """With items: certificate for unavailable engine must NOT say PASS."""
        verify_result = {
            "before_count": 3,
            "after_count": 0,
            "fixed_ids": [],
            "remaining": [],
            "fully_resolved": False,
            "engine": "unavailable",
            "timestamp": "2026-01-01 00:00",
            "results": [
                {"template_id": "tid-1", "name": "F1", "resolved": False},
                {"template_id": "tid-2", "name": "F2", "resolved": False},
            ],
        }
        cert = certificate(verify_result, "http://target.test")
        assert cert["status"].startswith("FAIL")
        assert "PASS" not in cert["status"]
        assert "re-scan could not run" in cert["status"]


# ---------------------------------------------------------------------------
# 4. test_verify_busy_never_passes
# ---------------------------------------------------------------------------
class TestBusyNeverPasses:
    def test_busy_certificate(self):
        """Busy engine: certificate must say FAIL, not PASS."""
        verify_result = {
            "before_count": 3,
            "after_count": 0,
            "fixed_ids": [],
            "remaining": [],
            "fully_resolved": False,
            "engine": "busy",
            "timestamp": "2026-01-01 00:00",
        }
        cert = certificate(verify_result, "http://target.test")
        assert cert["status"].startswith("FAIL")
        assert "PASS" not in cert["status"]
        assert "busy" in cert["status"]

    def test_busy_verify_fixes(self):
        """verify_fixes with busy engine must NOT claim resolved."""
        with patch("aegis.fixes.Path") as mock_path, \
             patch("aegis.fixes.settings") as mock_settings, \
             patch("aegis.fixes.rate_mod") as mock_rate:
            mock_settings.PATHS = {"nuclei": "/some/nuclei"}
            mock_path.return_value.exists.return_value = True
            # Simulate authorization pass but busy engine
            mock_rate.limiter.verify_slot.return_value = None  # slot=None → busy
            result = verify_fixes("http://target.test", BEFORE_IDS)
        assert result["engine"] == "busy"
        assert result["fully_resolved"] is False
        assert result["fixed_ids"] == []


# ---------------------------------------------------------------------------
# 5. test_verify_authorization_failure_never_passes
# ---------------------------------------------------------------------------
class TestAuthorizationFailureNeverPasses:
    def test_auth_denied_certificate(self):
        """Authorization denied: certificate must say FAIL."""
        verify_result = {
            "before_count": 3,
            "after_count": 0,
            "fixed_ids": [],
            "remaining": [],
            "fully_resolved": False,
            "engine": "unavailable",
            "timestamp": "2026-01-01 00:00",
        }
        cert = certificate(verify_result, "http://target.test")
        assert "PASS" not in cert["status"]
        assert "FAIL" in cert["status"]


# ---------------------------------------------------------------------------
# 6. test_verify_completed_zero_remaining_can_pass
# ---------------------------------------------------------------------------
class TestCompletedZeroRemainingCanPass:
    def test_completed_all_resolved(self):
        """Completed engine with zero remaining must produce PASS."""
        verify_result = {
            "before_count": 3,
            "after_count": 0,
            "fixed_ids": ["tid-1", "tid-2", "tid-3"],
            "remaining": [],
            "fully_resolved": True,
            "engine": "completed",
            "timestamp": "2026-01-01 00:00",
        }
        cert = certificate(verify_result, "http://target.test")
        assert cert["status"] == "PASS - all identified issues resolved"

    def test_completed_partial_resolved(self):
        """Completed engine with some remaining must produce PARTIAL."""
        verify_result = {
            "before_count": 3,
            "after_count": 1,
            "fixed_ids": ["tid-1"],
            "remaining": [{"name": "F2"}, {"name": "F3"}],
            "fully_resolved": False,
            "engine": "completed",
            "timestamp": "2026-01-01 00:00",
        }
        cert = certificate(verify_result, "http://target.test")
        assert "PARTIAL" in cert["status"]
        assert "PASS" not in cert["status"]

    def test_completed_none_resolved(self):
        """Completed engine with all remaining must produce FAIL."""
        verify_result = {
            "before_count": 3,
            "after_count": 3,
            "fixed_ids": [],
            "remaining": [{"name": "F1"}, {"name": "F2"}, {"name": "F3"}],
            "fully_resolved": False,
            "engine": "completed",
            "timestamp": "2026-01-01 00:00",
        }
        cert = certificate(verify_result, "http://target.test")
        assert cert["status"] == "FAIL - issues still present"


# ---------------------------------------------------------------------------
# 7. Legacy items=None path (the exact surface where the false PASS appeared)
# ---------------------------------------------------------------------------
class TestLegacyItemsNonePath:
    def test_unavailable_engine_end_to_end(self):
        """The exact regression: nuclei missing → items=None → verify_fixes + certificate
        must NOT produce PASS."""
        with patch("aegis.fixes.Path") as mock_path, \
             patch("aegis.fixes.settings") as mock_settings:
            mock_settings.PATHS = {"nuclei": "/nonexistent/nuclei"}
            mock_path.return_value.exists.return_value = False
            result = verify_fixes("http://target.test", BEFORE_IDS)
        cert = certificate(result, "http://target.test")
        assert "PASS" not in cert["status"]
        assert "FAIL" in cert["status"]
        assert result["engine"] == "unavailable"
        assert result["fixed_ids"] == []
        assert result["fully_resolved"] is False

    def test_completed_engine_end_to_end(self):
        """Completed engine with no after results (all fixed) → PASS."""
        with patch("aegis.fixes.Path") as mock_path, \
             patch("aegis.fixes.settings") as mock_settings, \
             patch("aegis.fixes.rate_mod") as mock_rate, \
             patch("aegis.fixes.scanner") as mock_scanner:
            mock_settings.PATHS = {"nuclei": "/some/nuclei"}
            mock_path.return_value.exists.return_value = True
            mock_rate.limiter.verify_slot.return_value = MagicMock()
            mock_scanner.run_nuclei.return_value = []  # all fixed
            mock_settings.TARGET_ENFORCEMENT = False
            result = verify_fixes("http://target.test", BEFORE_IDS)
        cert = certificate(result, "http://target.test")
        assert cert["status"] == "PASS - all identified issues resolved"
        assert result["engine"] == "completed"
        assert result["fixed_ids"] == BEFORE_IDS
        assert result["fully_resolved"] is True

    def test_completed_engine_none_resolved(self):
        """Completed engine with all findings still present → FAIL."""
        after_findings = [{"template_id": tid} for tid in BEFORE_IDS]
        with patch("aegis.fixes.Path") as mock_path, \
             patch("aegis.fixes.settings") as mock_settings, \
             patch("aegis.fixes.rate_mod") as mock_rate, \
             patch("aegis.fixes.scanner") as mock_scanner:
            mock_settings.PATHS = {"nuclei": "/some/nuclei"}
            mock_path.return_value.exists.return_value = True
            mock_rate.limiter.verify_slot.return_value = MagicMock()
            mock_scanner.run_nuclei.return_value = after_findings
            mock_settings.TARGET_ENFORCEMENT = False
            result = verify_fixes("http://target.test", BEFORE_IDS)
        cert = certificate(result, "http://target.test")
        assert cert["status"] == "FAIL - issues still present"
        assert result["engine"] == "completed"
        assert result["fixed_ids"] == []
        assert result["fully_resolved"] is False
