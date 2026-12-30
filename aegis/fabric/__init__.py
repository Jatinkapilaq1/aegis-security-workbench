"""Capability Fabric runtime package (Phase 02, slice 02B).

This is the runtime home of the contract layer defined by the Gate 02A catalog.
Slice 02B delivers the core *types* and *registry* (contract store) — the
vocabulary, state machine legality, attempt identity, and capability contract
records. It is additive: nothing imports it yet, `aegis/capabilities/` remains
the live data source, and every behavior here is fail-closed.

Module map (proposal §7):
- registry.py  contract store: Capability / Operation / ActionProfile records
- types.py     core type vocabulary + legality (states, extents, record kinds)
"""