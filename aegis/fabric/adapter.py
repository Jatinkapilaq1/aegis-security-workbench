"""Capability Fabric adapter layer (02D).

Slice 02D adapter boundary implements the adapter_contract_v1.md surface:
the mandatory translation + normalization + sanitization boundary for all
machine evidence, with a named versioned identity (P0-08), safe invocation
(no shell passthrough, FX-012), hostile-output isolation (FX-010), bounded
output + disk quota (FX-011), credential redaction (FX-013), artifact
isolation per run (FX-007), process-tree cleanup with no orphans after exit
(FX-008), cooperative cancel with post-cancel remote-activity detection
(FX-009), mandatory machine adapter provenance for TARGET_OBSERVATION
(FX-052) and adapter_version bound into the certification subject (FX-041).

HUMAN_REVIEW is the explicit non-executable exception: it never passes
through a machine adapter and keeps an explicitly NOT_APPLICABLE adapter id.

Conventions (repo-wide): frozen dataclasses, vocabularies as frozenset/tuple
constants, pure functions, no enum.Enum, fail-closed by default.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from aegis.fabric.process_tree import JobObjectGuard, terminate_process_tree


# ---------------------------------------------------------------------------
# 1. Adapter identity and version binding (P0-08, FX-041)
# ---------------------------------------------------------------------------

ADAPTER_NOT_APPLICABLE = "NOT_APPLICABLE"


class AdapterVersionError(Exception):
    """Raised when an adapter has no normative version."""


@dataclass(frozen=True)
class AdapterIdentity:
    """Normative versioned adapter identity (adapter_contract §2, P0-08)."""

    adapter_id: str
    adapter_version: str
    adapter_schema_version: str = "1.0.0"
    implementation_digest: Optional[str] = None
    normalizer_schema_version: Optional[str] = None
    provider_bindings: tuple[str, ...] = ()
    supported_provider_version_range: tuple[str, str] = ()

    def __post_init__(self) -> None:
        if not self.adapter_id:
            raise AdapterVersionError("adapter_id is required")
        if not self.adapter_version:
            raise AdapterVersionError("adapter_version is REQUIRED (P0-08)")


def certification_subject(adapter: AdapterIdentity,
                          capability_contract_schema_version: str,
                          operation_contract_digest: str) -> dict[str, Any]:
    """Return the certification-subject binding for this adapter (FX-041).

    The adapter version, implementation digest, and normalizer schema version
    are part of the certification subject (provider_contract §5).
    """
    subject: dict[str, Any] = {
        "adapter_id": adapter.adapter_id,
        "adapter_version": adapter.adapter_version,
        "adapter_schema_version": adapter.adapter_schema_version,
        "implementation_digest": adapter.implementation_digest,
        "normalizer_schema_version": adapter.normalizer_schema_version,
        "capability_contract_schema_version": capability_contract_schema_version,
        "operation_contract_digest": operation_contract_digest,
    }
    return subject


def adapter_version_present(adapter: AdapterIdentity) -> bool:
    """adapter_version is defined and non-empty (FX-041)."""
    return bool(adapter.adapter_version)


# ---------------------------------------------------------------------------
# 2. Machine adapter provenance MANDATORY (FX-052, adapter_contract §2)
# ---------------------------------------------------------------------------

MACHINE_PROVENANCE_FIELDS = (
    "provider_id",
    "provider_version",
    "adapter_id",
    "adapter_version",
    "normalizer_schema_version",
    "execution_attempt_id",
)


class MachineProvenanceRefused(Exception):
    """Raised when a machine TARGET_OBSERVATION lacks required provenance."""


@dataclass(frozen=True)
class MachineProvenance:
    """Immutable machine adapter provenance for a committed record."""

    provider_id: str
    provider_version: str
    adapter_id: str
    adapter_version: str
    normalizer_schema_version: Optional[str]
    execution_attempt_id: str


def require_machine_provenance(record_class: str,
                               provenance: Optional[MachineProvenance],
                               *,
                               human_review_boundary: bool = False) -> None:
    """Refuse to commit a machine TARGET_OBSERVATION without provenance.

    FX-052 (P0-02): machine-produced TARGET_OBSERVATION MUST carry
    provider_id, provider_version, adapter_id, adapter_version,
    normalizer_schema_version, and execution_attempt_id. Absent-depth is
    refused for commit — never a nullable-with-warning machine path.

    Dedicated HUMAN_REVIEW and pre-provider/non-machine facts keep their
    contract-allowed nullable / NOT_APPLICABLE adapter.
    """
    if human_review_boundary:
        return
    if record_class != "TARGET_OBSERVATION":
        return
    if provenance is None:
        raise MachineProvenanceRefused(
            "machine TARGET_OBSERVATION missing MachineProvenance entirely"
        )
    missing: list[str] = []
    for f in MACHINE_PROVENANCE_FIELDS:
        if getattr(provenance, f) is None:
            missing.append(f)
    if missing or provenance.adapter_id == ADAPTER_NOT_APPLICABLE:
        raise MachineProvenanceRefused(
            f"machine TARGET_OBSERVATION missing provenance field(s): {missing or ['adapter_id=NOT_APPLICABLE on machine path']}"
        )


def human_review_provenance_allowed(record_class: str,
                                    adapter_id: Optional[str]) -> bool:
    """Dedicated HUMAN_REVIEW boundary may carry NOT_APPLICABLE adapter."""
    if adapter_id == ADAPTER_NOT_APPLICABLE:
        return record_class == "TARGET_OBSERVATION"
    return True


# ---------------------------------------------------------------------------
# 3. Safe invocation — argv array, no shell passthrough (FX-012)
# ---------------------------------------------------------------------------

SHELL_METACHAR_CHARS = frozenset("&|;$`<>()[]{}~!#%^\"'\\*?")
SHELL_CONTROL_CHARS = frozenset({"\n", "\r", "\t"})


def contains_shell_metachar(value: str) -> bool:
    """True when an attacker-controlled field carries shell metacharacters."""
    if any(c in SHELL_METACHAR_CHARS for c in value):
        return True
    if any(c in SHELL_CONTROL_CHARS for c in value):
        return True
    return False


class CommandInjectionError(Exception):
    """Raised when a field would inject a shell command (FX-012)."""


def raise_if_attacker_field(value: str, field_name: str = "operation") -> None:
    """Reject attacker-controlled invocation fields containing shell chars.

    FX-012 / F-11: attacker-controlled op field cannot inject shell
    commands. The adapter never runs a shell; metachar-bearing fields are
    rejected at the boundary.
    """
    if contains_shell_metachar(value):
        raise CommandInjectionError(
            f"field {field_name!r} contains shell metacharacters and is rejected"
        )


def build_argv(base: str, *args: str) -> tuple[str, ...]:
    """Build a pure argv array with NO shell interpretation (FX-012)."""
    return (base,) + tuple(args)


# ---------------------------------------------------------------------------
# 4. Hostile-output boundary (FX-010)
# ---------------------------------------------------------------------------

class HostileOutputError(Exception):
    """Raised when provider output cannot be safely parsed at the boundary."""


@dataclass(frozen=True)
class ParsedOutput:
    """Structured parse of provider output; the raw stream never passes."""

    ok: bool
    payload: dict[str, Any] = field(default_factory=dict)
    raw_artifact_ref: Optional[str] = None
    parse_error: Optional[str] = None


class OutputParserBoundary:
    """Parses hostile provider output; unparsed output never passes through."""

    def parse(self, raw_output: bytes,
              parse_fn: Callable[[bytes], dict[str, Any]]) -> ParsedOutput:
        """Return a ParsedOutput; raw bytes never leak into results."""
        try:
            payload = parse_fn(raw_output)
        except Exception as exc:
            return ParsedOutput(
                ok=False,
                parse_error=str(exc.__class__.__name__),
            )
        return ParsedOutput(ok=True, payload=payload)

    def normalize(self, parsed: ParsedOutput,
                  normalizer: Callable[[dict[str, Any]], dict[str, Any]]
                  ) -> dict[str, Any]:
        """Only a successfully parsed payload may be normalized (FX-010)."""
        if not parsed.ok:
            raise HostileOutputError(
                f"unparsed provider output stays at the parser boundary: {parsed.parse_error}"
            )
        return normalizer(parsed.payload)


# ---------------------------------------------------------------------------
# 5. Bounded output + disk quota (FX-011)
# ---------------------------------------------------------------------------

class OutputLimitExceeded(Exception):
    """Raised when the provider exceeded the output pipe boundary."""


class DiskQuotaExceeded(Exception):
    """Raised when disk quota is exceeded for artifacts."""


class BoundedOutput:
    """Reads a provider stream up to a hard cap; terminates on oversize."""

    def __init__(self, max_bytes: int) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self._max_bytes = max_bytes

    def read(self, chunks) -> list[bytes]:
        """Consume chunks; raise OutputLimitExceeded past the cap."""
        total = 0
        out: list[bytes] = []
        for chunk in chunks:
            total += len(chunk)
            if total > self._max_bytes:
                raise OutputLimitExceeded(
                    f"provider output exceeded {self._max_bytes} byte boundary"
                )
            out.append(chunk)
        return out


def write_with_quota(directory: str, filename: str, data: bytes,
                     quota_bytes: int) -> str:
    """Write an artifact only within the disk quota (FX-011)."""
    if len(data) > quota_bytes:
        raise DiskQuotaExceeded(
            f"artifact {filename!r} exceeds disk quota {quota_bytes}"
        )
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, filename)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


# ---------------------------------------------------------------------------
# 6. Artifact isolation (FX-007)
# ---------------------------------------------------------------------------

class ArtifactWorkspace:
    """Per-run isolated artifact workspace; simultaneous runs never collide."""

    def __init__(self, base_dir: str) -> None:
        self._base_dir = base_dir
        self._allocated: set[str] = set()

    def allocate(self, run_ref: str) -> str:
        """Allocate a unique per-run directory under the base (FX-007)."""
        digest = hashlib.sha256(run_ref.encode("utf-8")).hexdigest()[:16]
        path = os.path.join(self._base_dir, digest)
        if path in self._allocated:
            raise RuntimeError(f"artifact collision for run {run_ref!r}")
        self._allocated.add(path)
        os.makedirs(path, exist_ok=True)
        return path

    def allocate_two(self, run_ref_a: str, run_ref_b: str) -> tuple[str, str]:
        """Allocate two simultaneous runs; deterministic no-collision (FX-007)."""
        return self.allocate(run_ref_a), self.allocate(run_ref_b)


# ---------------------------------------------------------------------------
# 7. Process-tree supervision + orphan cleanup (FX-008)
# ---------------------------------------------------------------------------

class ProcessSupervisor:
    """Tracks the provider process tree and reaps orphans on exit (FX-008, F1-15).

    ``register_child`` assigns each provider root to a Windows Job Object (best effort), so
    descendants spawned later are captured too. On the Windows suspended-launch path the
    already-established per-provider ``guard`` is adopted instead, avoiding a second
    assignment. ``terminate_all`` performs real process-tree termination (taskkill /T on
    Windows, killpg on POSIX) instead of killing only the root, then closes every adopted
    Job Object so KILL_ON_JOB_CLOSE reaps descendants. The legacy callback-based
    ``cleanup`` is kept unchanged for compatibility.
    """

    def __init__(self) -> None:
        self._children: dict[int, Any] = {}
        self._job = JobObjectGuard()
        self._guards: dict[int, Any] = {}
        self._termination_failures: set[int] = set()

    def register_child(self, pid: int, group_ref: str = "provider", guard: Any = None) -> None:
        self._children[pid] = group_ref
        if guard is not None:
            # Containment was already proven before this provider was resumed.
            self._guards[pid] = guard
        else:
            # Legacy/non-Windows path: best effort only, never a Job Object guarantee.
            self._job.assign(pid)

    def registered_pids(self) -> tuple[int, ...]:
        return tuple(sorted(self._children))

    def cleanup(self, terminate: Callable[[int], None],
                root_pid: Optional[int] = None) -> int:
        """Reap every known child; return how many were terminated (FX-008)."""
        pids = list(self._children)
        terminated = 0
        for pid in pids:
            if root_pid is not None and pid == root_pid:
                continue
            terminate(pid)
            terminated += 1
        self._children.clear()
        return terminated

    def _close_adopted_guards(self) -> None:
        for guard in list(self._guards.values()):
            try:
                guard.close()
            except Exception:
                pass
        self._guards.clear()

    def terminate_all(self) -> dict[int, bool]:
        """F1-15: terminate every registered process TREE; return per-root success."""
        results: dict[int, bool] = {}
        for pid in list(self._children):
            results[pid] = terminate_process_tree(pid)
        self._job.terminate_all()
        self._job.close()  # KILL_ON_JOB_CLOSE reaps any descendant that escaped taskkill
        self._close_adopted_guards()
        self._termination_failures = {p for p, ok in results.items() if not ok}
        self._children.clear()
        return results

    def close(self) -> None:
        """Release every Job Object; KILL_ON_JOB_CLOSE reaps surviving descendants."""
        self._job.close()
        self._close_adopted_guards()

    def assert_no_orphans(self) -> None:
        remaining = set(self._children) | self._termination_failures
        if remaining:
            raise RuntimeError(
                f"orphan process(es) remain after provider exit: {sorted(remaining)}"
            )


# ---------------------------------------------------------------------------
# 8. Cooperative cancel + post-cancel activity (FX-009)
# ---------------------------------------------------------------------------

class CancellationToken:
    """Cooperative cancellation token for a provider attempt (FX-009)."""

    def __init__(self) -> None:
        self._cancelled = False
        self._cancelled_at: Optional[datetime] = None

    def cancel(self) -> None:
        if not self._cancelled:
            self._cancelled = True
            self._cancelled_at = datetime.now(timezone.utc)

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    @property
    def cancelled_at(self) -> Optional[datetime]:
        return self._cancelled_at

    def throw_if_cancelled(self) -> None:
        if self._cancelled:
            raise RuntimeError("provider cancelled")


def detect_post_cancel_activity(activity_timestamps: list[datetime],
                                cancel_time: Optional[datetime]) -> bool:
    """Detect remote/provider activity that continued after cancel (FX-009)."""
    if cancel_time is None:
        return False
    return any(ts > cancel_time for ts in activity_timestamps)


# ---------------------------------------------------------------------------
# 9. Credential redaction (FX-013)
# ---------------------------------------------------------------------------

class CredentialLeak(Exception):
    """Raised when a credential value appears in an artifact/observation/event."""


def redact_secrets(text: str, secrets: dict[str, str]) -> str:
    """Replace every known secret value with its redaction token (FX-013)."""
    out = text
    for secret_value, label in secrets.items():
        if secret_value:
            out = out.replace(secret_value, f"[REDACTED:{label}]")
    return out


def assert_no_credential_in(payload: Any, secrets: dict[str, str]) -> None:
    """Refuse payloads that still carry raw credential values (FX-013)."""
    if not secrets:
        return
    found = _collect_values(payload)
    for value in found:
        for secret_value, label in secrets.items():
            if secret_value and secret_value in str(value):
                raise CredentialLeak(
                    f"credential {label!r} leaked into artifact/observation/event"
                )


def _collect_values(payload: Any) -> list[Any]:
    out: list[Any] = []
    if isinstance(payload, dict):
        for v in payload.values():
            out.extend(_collect_values(v))
    elif isinstance(payload, (list, tuple)):
        for v in payload:
            out.extend(_collect_values(v))
    elif payload is not None:
        out.append(payload)
    return out


# ---------------------------------------------------------------------------
# 10. P1 EXECUTION_PARITY — compatibility adapter (02F slice, FX-042)
# ---------------------------------------------------------------------------
#
# FX-042: same provider invocation semantics on a migrated capability. The
# compatibility adapter holds the frozen canonical legacy invocation for
# `OP-FINGERPRINT-HTTP-PROBE` (httpx URL-probing binary) and refuses any
# Fabric-built argv that differs from it — parity is proven, never assumed.


class InvocationParityViolation(Exception):
    """Raised when the Fabric argv does not match the legacy invocation."""


class ProviderVersionBlocked(Exception):
    """Raised when a resolved provider version cannot be invoked."""


def httpx_probe_argv(exe: str, targets_file: str) -> tuple[str, ...]:
    """Canonical httpx URL-probe invocation (legacy probe_urls semantics).

    argv array only — no shell passthrough. Offline-safe flags are part of
    the canonical semantics: no auto-update (-duc), no ProjectDiscovery cloud
    auth (-auth=false), no CDN lookup (-cdn=false).
    """
    return (
        exe, "-list", targets_file,
        "-json", "-silent", "-no-color",
        "-duc", "-auth=false", "-cdn=false",
        "-timeout", "20", "-retries", "1",
        "-status-code", "-title", "-tech-detect", "-web-server",
        "-content-length", "-location", "-ip",
    )


@dataclass(frozen=True)
class CompatAdapter:
    """Compatibility adapter proving EXECUTION_PARITY for a migrated op.

    Carries the versioned adapter identity plus the canonical invocation
    builder. `assert_parity` enforces that the Fabric-built argv equals the
    legacy reference byte-for-byte for identical inputs; `allow_invocation`
    resolves the provider version against the known/unsupported sets before
    any run.
    """

    adapter: AdapterIdentity
    operation_id: str
    provider_id: str
    invocation_builder: Callable[[str, str], tuple[str, ...]]
    known_provider_versions: frozenset[str]
    unsupported_provider_versions: frozenset[str]

    def build_argv(self, *, exe: str, targets_file: str) -> tuple[str, ...]:
        """Build the invocation through the named translation boundary."""
        return self.invocation_builder(exe, targets_file)

    def assert_parity(self, fabric_argv: tuple[str, ...],
                      legacy_reference_argv: tuple[str, ...]) -> None:
        """Fail closed unless the Fabric invocation matches the legacy path."""
        if fabric_argv != legacy_reference_argv:
            raise InvocationParityViolation(
                "Fabric invocation does not match the legacy reference "
                f"(operation {self.operation_id!r})"
            )

    def allow_invocation(self, resolved_version: str) -> None:
        """Block unsupported/UNKNOWN provider versions before run (FX-032)."""
        from aegis.fabric.providers import (
            classify_provider_version,
            version_allows_invocation,
        )
        version_class = classify_provider_version(
            resolved_version,
            known_versions=self.known_provider_versions,
            unsupported_versions=self.unsupported_provider_versions,
        )
        if not version_allows_invocation(version_class):
            raise ProviderVersionBlocked(
                f"provider version {resolved_version!r} classified "
                f"{version_class}; invocation refused"
            )


HEADPING_IDENTITY = AdapterIdentity(
    adapter_id="ADP-WEB-HTTPX-PROBE",
    adapter_version="1.0.0",
    adapter_schema_version="1.0.0",
    normalizer_schema_version="1.0.0",
    provider_bindings=("PROV-WEB-HTTPX",),
)


def make_httpx_probe_compat_adapter(
    *,
    known_provider_versions: frozenset[str],
    unsupported_provider_versions: frozenset[str],
) -> CompatAdapter:
    """Compatibility adapter for OP-FINGERPRINT-HTTP-PROBE (FX-042)."""
    return CompatAdapter(
        adapter=HEADPING_IDENTITY,
        operation_id="OP-FINGERPRINT-HTTP-PROBE",
        provider_id="PROV-WEB-HTTPX",
        invocation_builder=httpx_probe_argv,
        known_provider_versions=known_provider_versions,
        unsupported_provider_versions=unsupported_provider_versions,
    )