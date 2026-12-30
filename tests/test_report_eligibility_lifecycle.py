import tempfile
from pathlib import Path

from aegis.reporting import eligibility as report_eligibility
from aegis.web import driver
from aegis import execution


def test_pending_session_not_eligible():
    s = driver.Session("sid1", "http://example.test")
    s.state = "pending"
    eligible, reason = report_eligibility.can_generate_report(s)
    assert eligible is False
    assert reason


def test_running_session_not_eligible():
    s = driver.Session("sid2", "http://example.test")
    s.state = "running"
    eligible, reason = report_eligibility.can_generate_report(s)
    assert eligible is False


def test_failed_session_not_eligible():
    s = driver.Session("sid3", "http://example.test")
    s.state = "error"
    eligible, reason = report_eligibility.can_generate_report(s)
    assert eligible is False


def test_canceled_execution_not_eligible():
    s = driver.Session("sid4", "http://example.test")
    s.state = "done"
    s.execution.state = execution.CANCELED
    eligible, reason = report_eligibility.can_generate_report(s)
    assert eligible is False
    assert "cancel" in reason.lower() or "partial" in reason.lower()


def test_cancel_requested_not_eligible():
    s = driver.Session("sid5", "http://example.test")
    s.state = "done"
    s.execution.state = execution.CANCEL_REQUESTED
    eligible, reason = report_eligibility.can_generate_report(s)
    assert eligible is False


def test_interrupted_session_not_eligible():
    s = driver.Session("sid6", "http://example.test")
    s.state = "done"
    s.execution.state = execution.DONE  # execution done but session marked interrupted
    s.data["interrupted"] = True
    eligible, reason = report_eligibility.can_generate_report(s)
    assert eligible is False


def test_completed_zero_findings_eligible_with_valid_data():
    s = driver.Session("sid7", "http://example.test")
    s.state = "done"
    s.execution.state = execution.DONE
    s.data["findings"] = []
    eligible, reason = report_eligibility.can_generate_report(s)
    assert eligible is True
    assert reason == ""


def test_completed_zero_findings_not_eligible_without_target_or_data():
    s = driver.Session("sid8", "", restored=True)
    s.state = "done"
    s.execution.state = execution.DONE
    s.target = ""
    s.data["findings"] = []
    eligible, reason = report_eligibility.can_generate_report(s)
    assert eligible is False
