"""Feed freshness cadence + bounded re-fetch abandon (Phase 11, PROV-CTI-FEEDREG).

The cadence surface (``SQ-CTI-010``, WAVE-4 change-ledger/cadence engine contract)
deterministically classifies a DECLARED, cache-backed feed bundle's refresh posture
from its declared carriers — ``cache_mtime_epoch`` + ``ttl_seconds`` vs the captured
evaluation instant, plus the DECLARED bounded re-fetch ledger state (attempts in the
current window, last attempt instant). It is a pure A0 classifier: no clock, no
network, no I/O — every decision is a pure function of the declared inputs and a
deterministic policy.

Refresh states (monotone, honest):
- ``FRESH``: the bundle is within its TTL at the evaluation instant; nothing to fetch;
  ``next_refetch_at_epoch = mtime + ttl`` (the early moment re-fetch becomes due).
- ``DUE``: the bundle is STALE and the bounded re-fetch budget permits another attempt
  now (cadence spacing satisfied). This engine NEVER performs the fetch — an operator /
  clock-driven scheduler may, only through RISK-011 operator opt-in; the fabric surface
  only says the refetch is due.
- ``DEFERRED``: the bundle is STALE but a prior re-fetch attempt was made within
  ``refresh_cadence_seconds`` — cadence spacing holds it back (abuse cap): no re-fetch
  before ``last_attempt + cadence``.
- ``ABANDONED``: the bundle is STALE and the bounded re-fetch budget for the window is
  EXHAUSTED (``attempts_in_window >= max_refetch_attempts_per_window``). Re-fetch is
  ABANDONED for this window — the stale posture stands and is never fabricated fresh.
  Down-weighted like any stale intel (SQ-CTI-010); a fresh verdict must never be
  inferred for an abandoned feed.

Authorization-respecting + abuse-capped (WAVE-4): the decision never auto-fetches, caps
attempts per window, and enforces cadence spacing between attempts. Deliberately
bounded — a caller that ignores the budget cannot force more re-fetches than the policy
permits in a window.
"""

from __future__ import annotations

from dataclasses import dataclass

# Refresh state vocabulary (canonical strings; stable across releases).
FRESH = "FRESH"
DUE = "DUE"
DEFERRED = "DEFERRED"
ABANDONED = "ABANDONED"

DEFAULT_REFRESH_CADENCE_SECONDS = 3600        # min spacing between re-fetch attempts
DEFAULT_MAX_REFETCH_ATTEMPTS_PER_WINDOW = 3   # bounded budget per window
DEFAULT_REFETCH_WINDOW_SECONDS = 86400        # window after which the budget resets


@dataclass(frozen=True)
class FeedCadencePolicy:
    """Deterministic policy controlling the bounded re-fetch cadence (abuse cap)."""

    refresh_cadence_seconds: int = DEFAULT_REFRESH_CADENCE_SECONDS
    max_refetch_attempts_per_window: int = DEFAULT_MAX_REFETCH_ATTEMPTS_PER_WINDOW
    refetch_window_seconds: int = DEFAULT_REFETCH_WINDOW_SECONDS


@dataclass(frozen=True)
class FeedRefreshDecision:
    """One feed bundle's deterministic refresh classification for a captured instant."""

    source: str
    refresh_state: str                    # FRESH / DUE / DEFERRED / ABANDONED
    next_refetch_at_epoch: int            # when a re-fetch is next permitted/needed
    attempts_in_window: int
    max_attempts: int
    window_seconds: int
    note: str


def decide_feed_refresh(
    *,
    source: str,
    mtime_epoch: int,
    ttl_seconds: int,
    now_epoch: int,
    attempts_in_window: int = 0,
    last_refetch_attempt_epoch: int = 0,
    policy: FeedCadencePolicy = FeedCadencePolicy(),
) -> FeedRefreshDecision:
    """Classify one declared feed bundle at a captured instant (pure, deterministic).

    All classification inputs are DECLARED carriers of the feed document or injected
    evaluation/ledger state; the decision never performs, schedules, or fabricates a
    fetch.
    """
    ttl = max(int(ttl_seconds), 0)
    mtime = int(mtime_epoch)
    now = int(now_epoch)
    attempts = max(int(attempts_in_window), 0)
    last_attempt = int(last_refetch_attempt_epoch or 0)

    if now <= mtime + ttl:
        return FeedRefreshDecision(
            source=source,
            refresh_state=FRESH,
            next_refetch_at_epoch=mtime + ttl,
            attempts_in_window=attempts,
            max_attempts=policy.max_refetch_attempts_per_window,
            window_seconds=policy.refetch_window_seconds,
            note=f"{source} feed is within TTL at {now}; re-fetch due at "
                 f"{mtime + ttl} (bounded budget {attempts}/"
                 f"{policy.max_refetch_attempts_per_window})",
        )
    if attempts >= policy.max_refetch_attempts_per_window:
        return FeedRefreshDecision(
            source=source,
            refresh_state=ABANDONED,
            next_refetch_at_epoch=now + policy.refetch_window_seconds,
            attempts_in_window=attempts,
            max_attempts=policy.max_refetch_attempts_per_window,
            window_seconds=policy.refetch_window_seconds,
            note=f"{source} feed is STALE and the bounded re-fetch budget is exhausted "
                 f"({attempts}/{policy.max_refetch_attempts_per_window} in window); "
                 f"re-fetch ABANDONED; stale posture stands, nothing fabricated as "
                 f"fresh (SQ-CTI-010)",
        )
    if last_attempt and (now - last_attempt) < policy.refresh_cadence_seconds:
        return FeedRefreshDecision(
            source=source,
            refresh_state=DEFERRED,
            next_refetch_at_epoch=last_attempt + policy.refresh_cadence_seconds,
            attempts_in_window=attempts,
            max_attempts=policy.max_refetch_attempts_per_window,
            window_seconds=policy.refetch_window_seconds,
            note=f"{source} feed is STALE but cadence spacing holds the next re-fetch "
                 f"until {last_attempt + policy.refresh_cadence_seconds} (attempted "
                 f"{last_attempt}, {now - last_attempt}s ago < "
                 f"{policy.refresh_cadence_seconds}s)",
        )
    return FeedRefreshDecision(
        source=source,
        refresh_state=DUE,
        next_refetch_at_epoch=now,
        attempts_in_window=attempts,
        max_attempts=policy.max_refetch_attempts_per_window,
        window_seconds=policy.refetch_window_seconds,
        note=f"{source} feed is STALE and the bounded re-fetch budget permits an "
             f"attempt now ({attempts}/{policy.max_refetch_attempts_per_window} in "
             f"window); re-fetch DUE — never auto-fetched by the fabric (RISK-011 "
             f"operator opt-in required)",
    )


def classify_dispatched_feed_refresh(
    *,
    source: str,
    mtime_epoch: int,
    ttl_seconds: int,
    now_epoch: int,
    attempts_in_window: int = 0,
    last_refetch_attempt_epoch: int = 0,
    policy: FeedCadencePolicy = FeedCadencePolicy(),
) -> str:
    """Convenience: refresh state string only."""
    return decide_feed_refresh(
        source=source,
        mtime_epoch=mtime_epoch,
        ttl_seconds=ttl_seconds,
        now_epoch=now_epoch,
        attempts_in_window=attempts_in_window,
        last_refetch_attempt_epoch=last_refetch_attempt_epoch,
        policy=policy,
    ).refresh_state