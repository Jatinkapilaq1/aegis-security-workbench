"""Report eligibility policy (shared by API and command handlers).

This module centralizes rules for whether a session may produce a report,
so pending/running/failed/canceled/interrupted states cannot be falsely
presented as completed assessments while legitimate completed zero-finding
assessments remain reportable.
"""

from typing import Any, Dict, Optional


# Session states
PENDING = "pending"
RUNNING = "running"
DONE = "done"
ERROR = "error"


def _get_execution_state(session: Any) -> Optional[str]:
    """Get execution state if present."""
    try:
        execution = getattr(session, "execution", None)
        if execution is None:
            return None
        state = getattr(execution, "state", None)
        return state
    except Exception:
        return None


def _get_execution(session: Any) -> Any:
    try:
        return getattr(session, "execution", None)
    except Exception:
        return None


def is_session_running_or_pending(session: Any) -> bool:
    try:
        state = getattr(session, "state", None)
        return state in (PENDING, RUNNING)
    except Exception:
        return False


def is_session_failed(session: Any) -> bool:
    """Session failed with error."""
    try:
        if getattr(session, "state", None) == ERROR:
            return True
        exec_state = _get_execution_state(session)
        if exec_state == "error":
            return True
    except Exception:
        pass
    return False


def is_session_canceled_or_interrupted(session: Any) -> bool:
    """Canceled or interrupted - partial results, not a successful completion."""
    try:
        exec_state = _get_execution_state(session)
        if exec_state in ("cancel_requested", "canceled"):
            return True
        execution = _get_execution(session)
        if execution is not None:
            try:
                if execution.is_canceled():
                    # But be careful - is_canceled() returns True if in CANCEL_REQUESTED/CANCELED or token set
                    # Also check if it's in terminal canceled state
                    if exec_state in ("canceled", "cancel_requested"):
                        return True
            except Exception:
                pass
        # Also check for interruption marker
        data = getattr(session, "data", {}) or {}
        if data.get("interrupted") is True:
            return True
    except Exception:
        pass
    return False


def is_successfully_completed(session: Any) -> bool:
    """True only if the session completed successfully (not canceled, not failed)."""
    try:
        if is_session_failed(session):
            return False
        if is_session_canceled_or_interrupted(session):
            return False
        if is_session_running_or_pending(session):
            return False
        # Must be in done state
        state = getattr(session, "state", None)
        if state != DONE:
            return False
        exec_state = _get_execution_state(session)
        # If execution exists, it must be in 'done' (success) state
        if exec_state is not None:
            if exec_state == "done":
                return True
            # If execution says canceled/error but session says done - we already caught above
            if exec_state in ("canceled", "cancel_requested", "error"):
                return False
            # For other cases, be conservative
            return False
        # No execution info - legacy case, be conservative but allow if it's done and not marked interrupted
        return True
    except Exception:
        return False


def can_generate_report(session: Any) -> tuple[bool, str]:
    """Check if a report can be generated for this session.
    
    Returns (eligible, reason_if_not_eligible)
    """
    if session is None:
        return False, "No session to report on."
    
    if is_session_running_or_pending(session):
        return False, "Assessment is still in progress. Wait for it to complete."
    
    if is_session_failed(session):
        return False, "Assessment failed; cannot generate a report for a failed session."
    
    if is_session_canceled_or_interrupted(session):
        return False, "Assessment was canceled or interrupted (partial results). Cannot generate a final report from an incomplete assessment."
    
    if not is_successfully_completed(session):
        # If it's done but not successfully completed for other reasons
        state = getattr(session, "state", None)
        exec_state = _get_execution_state(session)
        if state == DONE and exec_state == "canceled":
            return False, "Assessment was canceled or interrupted (partial results). Cannot generate a final report from an incomplete assessment."
        if state == ERROR or exec_state == "error":
            return False, "Assessment failed; cannot generate a report for a failed session."
        # Default conservative
        return False, "Session is not in a reportable completed state."
    
    # Check data validity
    try:
        data = getattr(session, "data", {}) or {}
        findings = data.get("findings") or []
        target = getattr(session, "target", None)
        # Allow reports with zero findings when session has valid data (target present or other valid data)
        if not findings and not target:
            return False, "This session has no findings to report"
        return True, ""
    except Exception:
        return False, "Invalid session data."
