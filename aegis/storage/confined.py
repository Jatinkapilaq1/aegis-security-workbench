"""S8/S7-B06: confined application writes.

This module is a small, shared write boundary for the product's mutable stores.
It reuses the S5 denial primitives in :mod:`aegis.security.runtime_policy` so a
caller cannot traverse out of a configured store or follow a symlink to escape
it. It is application-level confinement only; OS-level write denial remains the
F2/H1 gate.

Roots are derived from the active ``config.settings.PATHS`` layout (which is
redirected by ``AEGIS_DATA_DIR`` in tests and controlled deployments). Callers
may pass narrower explicit roots. Every write outside those roots is denied.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable

from config import settings
from aegis.security.runtime_policy import authorize_write

_PRODUCT_PATH_KEYS = (
    "sessions", "artifacts", "reports", "feeds_cache", "source_scans",
    "nuclei_cache", "templates", "wordlists",
)


def product_roots() -> tuple[Path, ...]:
    """Return the resolved set of product-owned write roots."""
    candidates: list[Path] = [settings.DATA_DIR]
    for key in _PRODUCT_PATH_KEYS:
        value = settings.PATHS.get(key)
        if value is not None:
            candidates.append(Path(value))
    # Reports historically lived under ROOT/reports before AEGIS_DATA_DIR relocation.
    candidates.append(settings.ROOT / "reports")
    roots: list[Path] = []
    seen = set()
    for candidate in candidates:
        try:
            resolved = candidate.resolve(strict=False)
        except (OSError, ValueError):
            continue
        key = str(resolved).lower()
        if key not in seen:
            seen.add(key)
            roots.append(resolved)
    return tuple(roots)


def authorize_product_write(path: str | os.PathLike[str], *,
                            roots: Iterable[Path] | None = None) -> Path:
    """Resolve ``path`` only when it stays inside an approved product root."""
    allowed = tuple(roots) if roots is not None else product_roots()
    return authorize_write(path, roots=allowed)


def write_text_confined(path: str | os.PathLike[str], data: str, *,
                        roots: Iterable[Path] | None = None,
                        encoding: str = "utf-8",
                        make_parents: bool = True) -> Path:
    """Write text through the confined boundary; deny by default on escape."""
    target = authorize_product_write(path, roots=roots)
    if make_parents:
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(data, encoding=encoding)
    return target
