"""Session-state projection for report generation.

The accepted renderer is unchanged.  These helpers are the single boundary that
turns a *recorded* assessment session into renderer inputs.  They never consult
global state, another session, or a hardcoded "representative" result: every
value comes from the session's own ``data`` bag, with the session target used
only as the known requested destination when no final URL was recorded.
"""

from typing import Any, Dict, Optional, Tuple


# Renderer provenance arguments that are stored on the session by the live
# execution path.  Missing keys stay missing (None) rather than being invented.
PROVENANCE_KEYS: Tuple[str, ...] = (
    "observations",
    "engines",
    "engine_availability",
    "engine_details",
    "enrichment",
    "browser_execution",
    "assessment_scope",
    "certificate",
)


def _session_data(session: Any) -> Dict[str, Any]:
    data = getattr(session, "data", None)
    return dict(data) if isinstance(data, dict) else {}


def recorded_fingerprint(session: Any) -> Dict[str, Any]:
    """Return the fingerprint actually recorded for this session.

    The live agent emits the complete fingerprint after reconnaissance.  Older
    or synthetic sessions may not have one; in that case the requested target is
    retained as ``final_url`` (it is an identity, not a scan result) while
    title/product fields are left absent so the renderer cannot imply that they
    were measured.
    """
    data = _session_data(session)
    recorded = data.get("fingerprint")
    fingerprint = dict(recorded) if isinstance(recorded, dict) else {}

    final_url = fingerprint.get("final_url")
    if not isinstance(final_url, str) or not final_url.strip():
        target = getattr(session, "target", None)
        if isinstance(target, str) and target.strip():
            fingerprint["final_url"] = target

    products = fingerprint.get("products")
    if isinstance(products, dict):
        fingerprint["products"] = [products]
    elif products is not None and not isinstance(products, list):
        fingerprint.pop("products", None)
    elif isinstance(products, list):
        fingerprint["products"] = [p for p in products if isinstance(p, dict)]

    return fingerprint


def report_provenance(session: Any) -> Dict[str, Any]:
    """Return recorded provenance kwargs accepted by ``reporting.report.build``."""
    data = _session_data(session)
    provenance = {key: data.get(key) for key in PROVENANCE_KEYS}

    observations = provenance.get("observations")
    if observations is None:
        provenance["observations"] = []
    elif isinstance(observations, (list, tuple)):
        provenance["observations"] = list(observations)
    else:
        provenance["observations"] = [observations]

    return provenance


def report_inputs(session: Any) -> Dict[str, Any]:
    """Convenience bundle used by both report call sites."""
    inputs = {"fingerprint": recorded_fingerprint(session)}
    inputs.update(report_provenance(session))
    return inputs
