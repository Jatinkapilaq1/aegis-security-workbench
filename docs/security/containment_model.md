# Containment model (Phase 2E)

Status: **remediation artifact, uncommitted, scratch workspace only.**
Disposition: `REMEDIATE_CONTAINMENT_BEFORE_ANY_ASSESSMENT`.

This document states, in one place, what AEGIS now contains, what it still does
not contain, and which document is authoritative for each layer. It exists
because the Phase 2D review found that "contained" was used loosely. Here the
word has exactly one meaning per layer, and a layer that is absent is named as
absent.

## 1. Layers

| Layer | Control | Deliverable | Status |
| --- | --- | --- | --- |
| L0 Environment | Child environment is **constructed**, never inherited | `aegis/security/launch_env.py`, `tests/security/test_launch_env.py` (W1) | Implemented and tested |
| L1 Lifecycle | Engine children are created suspended, assigned to a verified Job Object, then resumed; failure is fail-closed | `aegis/intel/engines.py`, `aegis/fabric/process_tree.py`, `tests/test_engines.py` (W2), `tests/containment/` (W4) | Implemented and tested (synthetic) |
| L2 Inventory | Every static process-launch site is classified and drift-locked | `tests/security/spawn_ledger_lib.py`, `tests/security/spawn_ledger_expected.json`, `tests/security/test_spawn_ledger.py`, `docs/security/spawn_ledger.md` (W5) | Implemented and tested (static) |
| L3 Secrets | Secrets-directory ACL procedure documented; dummy-file mechanics proven | `docs/security/secrets_acl.md`, `tests/security/acl_probe.py`, `tests/security/test_secrets_acl.py` (W6) | Procedure + dummy proof only; real path deferred |
| L4 Capability | OS-enforced egress and write confinement | `docs/security/os_containment_design.md` (W3) | **DESIGN ONLY — H1 withheld** |

L0–L3 are code and procedure. **L4 does not exist.** No host account, ACL,
firewall rule, restricted token, or AppContainer was created in Phase 2E.

## 2. What "contained" means at L1 (and only at L1)

An engine process is *lifecycle-contained* when:

1. it is created with `CREATE_SUSPENDED` (no instruction has run),
2. the still-suspended process is assigned to a Job Object with
   `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and no breakaway limits,
3. the job's breakaway lock is re-verified,
4. only then is the main thread resumed, and
5. closing the job handle reaps every member.

`aegis/fabric/process_tree.py:create_contained_process` implements exactly this
order and raises `ContainmentFailure` on any deviation. It never returns an
uncontained process. `aegis/intel/engines.py:_spawn_engine_proc` calls it and
normalizes failure to `EngineContainmentError`; `_run` records
`containment_failed` and returns `None` without starting anything. There is no
plain-`Popen` fallback left in the engine path.

**This guarantee is lifecycle, not capability.** A contained engine can still
open a socket and write a file while it is alive. L1 says the tree cannot
outlive its owner and cannot be spawned unjournaled; it does not say the tree is
prevented from reaching the network or the filesystem.

## 3. What L0 guarantees

`build_server_env` starts from an empty mapping, adds an explicit OS allowlist
and an explicit `AEGIS_*` allowlist, rejects unknown `AEGIS_*` keys, rejects any
credential-shaped name even if it were allowlisted, and `popen_kwargs` forces a
full `env=` mapping with `shell=False`. The probe child reports only the ten
constructed keys; ambient `OPENAI_*`, `ANTHROPIC_*`, `AZURE_OPENAI_*`,
`HTTP(S)_PROXY`, `PYTHONPATH`, and `PYTHONHOME` are absent.

L0 controls *inheritance*. It does not control what a child chooses to read
from disk or send over the network.

## 4. What L2 guarantees (and does not)

The ledger scanner parses source with `ast` and resolves module aliases,
symbol aliases, star imports, dynamic references, `getattr` dispatch, nested
wrappers, cross-module wrappers, instance-method calls, and `self.`/`cls.`
calls. It never imports product code and never starts a process. The reviewed
result is frozen and a test fails on any new site, new wrapper, or line move.

The reviewed inventory is **28 sites** (27 call sites + 1 dynamic reference) and
**73 wrappers** across 186 files. Exactly one site is classified `contained`:
the `popen_factory` inside `_spawn_engine_proc`. `helper_allowed` is limited to
the containment launcher itself, process-termination helpers, and operator
tooling under `tools/`. Everything else is `open_gap` with an explicit
follow-up, including the import-time probes in `config/settings.py` and the
Capability Fabric provider spawns.

L2 is an inventory, not a fix. `open_gap` means "reachable, not contained".

## 5. What L3 guarantees (and does not)

The procedure disables inheritance on the secrets directory, grants only the
operator identity, explicitly denies the assessment identity, and verifies the
effective DACL. The dummy-file tests prove the `icacls` mechanics and prove the
inspection helper detects an over-permissive grant.

The real secrets directory was **not** inspected or re-permissioned, and no
assessment identity exists. The identity-based acceptance test is deferred to
H1. An ACL protects a named path from a named identity; it does not confine
writes generally.

## 6. Why L4 is absent

Windows Firewall filters by program, port and address, not by user SID, and
loopback is firewall-exempt by default. An ACL steers writes, it does not
confine them; a standard user can still write to its profile and `%TEMP%`.
A Job Object restricts lifetime, not network or filesystem. Per-identity egress
needs WFP; write confinement needs an AppContainer or restricted token. Those
are H1 host controls, and H1 is **withheld**.

`docs/security/os_containment_design.md` records the required controls
(H1-a..f), the acceptance matrix (H1-1..7), and the rollback. It is design
only.

## 7. Honest statement for any reader of the corrected request

> AEGIS now fails closed when engine containment cannot be established, and it
> proves whole-tree teardown at the Job Object boundary. Its child environment
> is constructed rather than inherited. It does **not** yet confine network
> egress or filesystem writes at the OS level, because the host controls that
> would provide that confinement are withheld. Therefore a live assessment is
> still blocked, and the corrected Option 3 request is marked NOT ISSUED.

## 8. Reproduction

```
python -m pytest tests/security/test_launch_env.py tests/test_engines.py \
    tests/containment/test_job_teardown.py tests/security/test_spawn_ledger.py \
    tests/security/test_secrets_acl.py
python scripts/w5_freeze.py check
```

See `evidence/` for the individual transcripts and `PHASE2E_ACCEPTANCE_REPORT.md`
for the finding-to-evidence map.
