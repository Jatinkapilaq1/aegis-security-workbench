"""Engine-agnostic verification adapters.

A verification certificate is only as trustworthy as the engine run behind it. This
module owns the boundary where a supported engine is actually launched against an
authorized target and returns its own observations. Callers may name the engine and a
template-id scope, but they may never supply the "after" findings themselves; a result
built from caller-supplied data would be a synthetic success certificate.

Supported engines:
- ``AEGIS Passive``: deterministic, pinned HTTP header/cookie/exposure checks. This is a
  real product scan engine (Stage 2) and is suitable for loopback/authorized retests.
- ``Nuclei``: template-driven active scan, used only when an approved binary is present.

Everything is fail closed: unavailable, unsupported, authorization-denied or failed runs
return no resolved findings and cannot produce a PASS certificate.
"""
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence

from config import settings
from aegis.intel import passive
from aegis.intel import scanner

PASSIVE_ENGINE = "AEGIS Passive"
NUCLEI_ENGINE = "Nuclei"
SUPPORTED_ENGINES = (PASSIVE_ENGINE, NUCLEI_ENGINE)


class VerificationEngineError(RuntimeError):
    """The selected engine ran (or was selected) but did not produce a trustworthy result."""


class UnsupportedVerificationEngine(ValueError):
    """No adapter exists for the requested engine name."""


@dataclass
class VerificationRun:
    """Bounded, adapter-produced result of one real retest."""
    engine: str
    findings: List[dict] = field(default_factory=list)
    status: str = "completed"
    detail: str = ""
    observed_count: int = 0
    scope: tuple = ()


def _scope_ids(scope: Optional[Iterable[str]]) -> frozenset:
    return frozenset(str(x) for x in (scope or ()) if x)


def _in_scope(findings: Sequence[dict], scope: Iterable[str]) -> List[dict]:
    ids = _scope_ids(scope)
    if not ids:
        return [f for f in findings if isinstance(f, dict)]
    return [f for f in findings
            if isinstance(f, dict) and str(f.get("template_id")) in ids]


def run_passive(target, *, timeout: int = 300, scope=None,
                **_ignored) -> VerificationRun:
    """Real AEGIS Passive retest. `timeout` is accepted for adapter uniformity."""
    try:
        result = passive.verification_scan(target)
    except Exception as exc:
        raise VerificationEngineError(
            f"{PASSIVE_ENGINE} verification did not complete: {exc}") from exc
    if result.get("status") != "completed":
        raise VerificationEngineError(f"{PASSIVE_ENGINE} reported a non-completed run")
    findings = _in_scope(result.get("findings") or [], scope or ())
    return VerificationRun(
        engine=PASSIVE_ENGINE,
        findings=findings,
        observed_count=int(result.get("observed_count") or 0),
        scope=tuple(sorted(_scope_ids(scope))),
        detail=f"probe_status={result.get('probe_status')}",
    )


def run_nuclei(target, *, timeout: int = 300, scope=None,
               **_ignored) -> VerificationRun:
    """Real Nuclei retest, only when an approved binary is configured and present."""
    path = settings.PATHS.get("nuclei")
    if not path or not Path(str(path)).exists():
        raise VerificationEngineError("Nuclei is not configured or the binary is absent")
    try:
        after = scanner.run_nuclei(target, timeout=timeout)
    except Exception as exc:
        raise VerificationEngineError(f"Nuclei verification did not complete: {exc}") from exc
    findings = _in_scope(after or [], scope or ())
    return VerificationRun(
        engine=NUCLEI_ENGINE,
        findings=findings,
        observed_count=len(after or []),
        scope=tuple(sorted(_scope_ids(scope))),
    )


_ADAPTERS: Dict[str, Callable[..., VerificationRun]] = {
    PASSIVE_ENGINE: run_passive,
    NUCLEI_ENGINE: run_nuclei,
}


def adapter_for(engine: str) -> Callable[..., VerificationRun]:
    """Return the named adapter, or fail closed on an unknown engine."""
    name = str(engine or "").strip()
    if name not in _ADAPTERS:
        raise UnsupportedVerificationEngine(f"unsupported verification engine: {name or '(empty)'}")
    return _ADAPTERS[name]


def supported_engines() -> tuple:
    return tuple(SUPPORTED_ENGINES)


def capability_report() -> dict:
    """Advertise verification adapters as a capability separate from Nuclei readiness.

    AEGIS Passive is an in-process adapter, so its availability is the presence of a
    working adapter. Nuclei is an external binary: it is advertised only when an approved
    binary is configured and present. This never runs a scan, probes a target, or alters
    the existing dependency health surface.
    """
    nuclei_path = settings.PATHS.get("nuclei")
    available = {
        PASSIVE_ENGINE: callable(_ADAPTERS.get(PASSIVE_ENGINE)),
        NUCLEI_ENGINE: bool(nuclei_path and Path(str(nuclei_path)).exists()),
    }
    adapters = [
        {"name": name,
         "mode": "passive" if name == PASSIVE_ENGINE else "active",
         "available": bool(available[name])}
        for name in SUPPORTED_ENGINES
    ]
    ready = [a["name"] for a in adapters if a["available"]]
    return {
        "adapters": adapters,
        "available": ready,
        "preferred": ready[0] if ready else None,
    }


def profile_for_findings(findings, available=None) -> Optional[dict]:
    """Derive an approved verification profile from trusted session findings.

    Nothing from a browser request is consulted. Only findings whose recorded source
    proves that an available adapter can reproduce them are placed in scope, so a
    verification PASS can never be inferred from another engine's observation.
    """
    sources = {
        PASSIVE_ENGINE: PASSIVE_ENGINE,
        NUCLEI_ENGINE: NUCLEI_ENGINE,
    }
    if available is None:
        available = {
            PASSIVE_ENGINE: callable(_ADAPTERS.get(PASSIVE_ENGINE)),
            NUCLEI_ENGINE: bool(settings.PATHS.get("nuclei")
                                and Path(str(settings.PATHS["nuclei"])).exists()),
        }
    for engine in (PASSIVE_ENGINE, NUCLEI_ENGINE):
        if not available.get(engine):
            continue
        template_ids = list(dict.fromkeys(
            str(f.get("template_id")) for f in (findings or [])
            if isinstance(f, dict) and f.get("template_id")
            and str(f.get("source") or "") == sources[engine]
        ))
        if template_ids:
            return {"engine": engine, "template_ids": template_ids}
    return None
