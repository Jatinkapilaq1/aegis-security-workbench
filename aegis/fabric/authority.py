"""Target-keyed index of authoritative legacy artifacts for SHADOW_IMPORT.

Phase 02: successful shadow import consumes the SAME raw artifacts that an
authoritative legacy probe produced (FX-020). The legacy probe itself runs
outside the Fabric pipeline (delegated to the Phase-01 engine), so this module
keeps the authoritative artifact per target for later Fabric shadow import.

Access control: target equality alone never grants reuse. Every entry records
the authorizing principal of the source legacy execution, and a lookup
succeeds only when the requesting request carries the SAME principal — an
unrelated principal or engagement can never retrieve another execution's
artifacts (fail-closed: ``principal=None`` matches nothing). The entry also
preserves source-execution provenance (execution_ref, session_ref,
provider_version, raw artifact digest) as audit material.

Thread-safety: a scan thread registers after a successful authoritative legacy
probe and the shadow-import path reads synchronously in the same process. The
small dict operations here are atomic under the GIL; no cross-request state
lives on the FabricGate singleton (config-only per directive).

Additive only, frozen dataclasses, fail-closed lookups (unknown target or
mismatched principal -> None, never a fabricated artifact).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from aegis.fabric.shadow import RawArtifactRef


@dataclass(frozen=True)
class AuthorityEntry:
    """One authoritative legacy artifact set for a single target."""

    target: str
    principal: str
    session_ref: str
    artifact_ref: RawArtifactRef
    raw_bytes: bytes
    authoritative_records: tuple
    execution_ref: str
    provider_version: str


class LegacyAuthorityIndex:
    """Keyed store mapping a normalized target to its latest authoritative
    legacy artifact set (overwritten only by a successful legacy probe).

    Retrieval is bound to the authorizing principal of the recorded source
    execution: ``lookup`` returns an entry only when ``principal`` matches the
    entry's recorded principal (and is not None).
    """

    def __init__(self) -> None:
        self._entries: dict[str, AuthorityEntry] = {}

    def register(self, entry: AuthorityEntry) -> None:
        self._entries[target_key(entry.target)] = entry

    def lookup(self, target: str, *, principal: Optional[str] = None
               ) -> Optional[AuthorityEntry]:
        entry = self._entries.get(target_key(target))
        if entry is None:
            return None
        if not principal or entry.principal != principal:
            return None
        return entry

    def clear(self) -> None:
        self._entries.clear()


def target_key(target: str) -> str:
    """Normalized identity: the trailing slash is not part of the target."""
    return (target or "").rstrip("/")


_index: Optional[LegacyAuthorityIndex] = None


def authority_index() -> LegacyAuthorityIndex:
    global _index
    if _index is None:
        _index = LegacyAuthorityIndex()
    return _index


def register_legacy_artifact(entry: AuthorityEntry) -> None:
    authority_index().register(entry)


def lookup_legacy_artifact(target: str, *,
                           principal: Optional[str] = None
                           ) -> Optional[AuthorityEntry]:
    return authority_index().lookup(target, principal=principal)