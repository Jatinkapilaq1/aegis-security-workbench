"""Deferred construction for backend-owned local-agent stores.

The application module previously constructed ``AgentStore`` at import time, which
opened/created ``local_agents.db`` before secrets validation, deployment enforcement
and the storage writer lock in the lifespan. This proxy keeps the route surface
unchanged while moving the first real store construction to an explicit post-validation
call (or, at latest, first use).
"""
from typing import Any, Callable


class LazyStore:
    """Attribute-delegating lazy proxy around a zero-argument store factory."""

    def __init__(self, factory: Callable[[], Any]):
        self._factory = factory
        self._instance: Any = None

    def get(self):
        if self._instance is None:
            self._instance = self._factory()
        return self._instance

    def initialize(self):
        """Construct the underlying store now; idempotent."""
        return self.get()

    def __getattr__(self, name):
        # Called only for attributes not defined on the proxy itself.
        return getattr(self.get(), name)
