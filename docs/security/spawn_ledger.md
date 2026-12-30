# Process-launch ledger (Phase 2E W5)

Status: **remediation artifact, uncommitted, scratch workspace only.**
Scope: static inventory of every way the product can start an operating-system
process. This document does not claim network or filesystem confinement; H1 is
withheld, so OS-level egress and write confinement is not established.

## Why this exists

The Phase 2D review found that containment analysis relied on a literal search
for `subprocess.run` / `subprocess.Popen`. That misses aliases, star imports,
dynamic references and indirect wrappers. W5 replaces the grep with an AST
scanner (`tests/security/spawn_ledger_lib.py`) and locks the reviewed result in
`tests/security/spawn_ledger_expected.json`.

The scanner never imports product code and never starts a process. It parses
187 Python files under `aegis/`, `config/`, `phishguard/`, the
`tools/*.py` operator scripts and the root launchers `web.py` / `main.py`.

## What the scanner resolves

| Indirection | Example | Handling |
| --- | --- | --- |
| module alias | `import subprocess as sp` -> `sp.run(...)` | alias table per module |
| symbol alias | `from subprocess import run as r` -> `r(...)` | symbol table per module |
| star import | `from subprocess import *` -> `Popen(...)` | star-module set |
| dynamic reference | `partial(subprocess.run)`, bare `subprocess.Popen` | recorded as `dynamic_reference` |
| dynamic dispatch | `getattr(subprocess, "run")(...)` | recorded as `dynamic_getattr` |
| nested wrapper | `def outer(): def inner(): subprocess.run(...)` | call-graph edge outer -> inner |
| cross-module wrapper | `from aegis.leaf import launch` -> `launch()` | imported symbol resolution |
| instance method | `r = Runner(); r.run()` | constructor type tracking |
| bound method | `self._spawn()` | class-qualified resolution |

Wrapper classification propagates the **concrete sites** a function can reach,
not the primitive names, so a wrapper is never rounded up to `contained` when
any site it can reach is an open gap.

## Classification vocabulary

| Class | Meaning |
| --- | --- |
| `contained` | The launch goes through `create_contained_process` (suspended create -> Job Object assign -> verify -> resume). Only contained-launcher popen_factory sites may carry this class. |
| `helper_allowed` | The site either *is* the containment launcher, or only terminates/kills processes (`taskkill`), or lives in operator tooling that the server never imports. |
| `open_gap` | Not routed through the contained launcher. Recorded with an explicit follow-up; it is **not** containment. |

## Summary

- files scanned: **187**
- spawn sites: **10** (contained: 3, helper_allowed: 7)
- wrappers (indirect launch paths): **93** (contained+helper_allowed: 85, helper_allowed: 8)
- sites claiming containment: **3** (the engine `popen_factory` only)

## Spawn sites

Every row is a concrete call or dynamic reference to an OS process primitive.

| # | File | Line | Primitive | Kind | Class |
| --- | --- | --- | --- | --- | --- |
| 1 | `aegis/fabric/contained_exec.py` | 46 | `subprocess.Popen` | call | **contained** |
| 2 | `aegis/fabric/process_tree.py` | 474 | `subprocess.Popen` | dynamic_reference | **helper_allowed** |
| 3 | `aegis/fabric/process_tree.py` | 618 | `subprocess.run` | call | **helper_allowed** |
| 4 | `aegis/fabric/process_tree.py` | 640 | `subprocess.run` | call | **helper_allowed** |
| 5 | `aegis/intel/engines.py` | 279 | `subprocess.Popen` | call | **contained** |
| 6 | `config/settings.py` | 143 | `subprocess.Popen` | call | **contained** |
| 7 | `tools/isolated_tenant_lab.py` | 140 | `subprocess.run` | call | **helper_allowed** |
| 8 | `tools/isolated_tenant_lab.py` | 224 | `subprocess.run` | call | **helper_allowed** |
| 9 | `tools/isolated_tenant_lab.py` | 314 | `subprocess.Popen` | call | **helper_allowed** |
| 10 | `tools/isolated_tenant_lab.py` | 515 | `subprocess.run` | call | **helper_allowed** |

## Wrappers

A wrapper reaches a spawn site only through other calls. It is listed so that
"delegated" launch paths are visible rather than hidden behind a helper name.

| File | Function | Reaches | Class |
| --- | --- | --- | --- |
| `aegis/agent.py` | `run` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/agent.py` | `_stage_scan` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/agent.py` | `_stage_fix` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/commands/handlers.py` | `handle_verify` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/commands/handlers.py` | `_verify_remediated` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/adapter.py` | `ProcessSupervisor.terminate_all` | `subprocess.run` | helper_allowed |
| `aegis/fabric/api_surface.py` | `_resolve_katana` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/api_surface.py` | `_probe_katana_version` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/api_surface.py` | `katana_availability` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/api_surface.py` | `crawl_api_surface` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/business_logic_security.py` | `current_revision` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/capability_app.py` | `_run_sca_secret` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/capability_app.py` | `_run_sbom` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/capability_app.py` | `_run_net_dns` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/capability_app.py` | `_run_api_surface` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/capability_app.py` | `run_capability` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/demo.py` | `main` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/gate.py` | `FabricGate.probe` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/gate.py` | `FabricGate._legacy_run` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/gate.py` | `FabricGate._capture_legacy_artifacts` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/gate.py` | `FabricGate._fabric_run` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/gate.py` | `FabricGate._shadow_plan_run` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/gate.py` | `FabricGate._shadow_import_run` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/gate.py` | `FabricGate._config_denied` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/gate.py` | `FabricGate._provider_unavailable` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/gate.py` | `FabricGate.run_capability` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/gate.py` | `probe_fingerprint` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/gate.py` | `run_capability` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/gitleaks_scan.py` | `resolve_gitleaks` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/gitleaks_scan.py` | `probe_gitleaks_version` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/gitleaks_scan.py` | `gitleaks_scan_availability` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/gitleaks_scan.py` | `scan_authorized_source` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/net_dns.py` | `resolve_dnsx` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/net_dns.py` | `probe_dnsx_version` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/net_dns.py` | `dnsx_availability` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/net_dns.py` | `read_dns_records` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/orchestration.py` | `resolve_provider_version` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/orchestration.py` | `run_provider_exe` | `subprocess.Popen`, `subprocess.run` | helper_allowed |
| `aegis/fabric/orchestration.py` | `run_provider_exe._terminate_tree` | `subprocess.run` | helper_allowed |
| `aegis/fabric/orchestration.py` | `FabricPipeline.run` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/osv_scanner.py` | `resolve_osv_scanner` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/osv_scanner.py` | `probe_osv_scanner_version` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/osv_scanner.py` | `osv_scanner_availability` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/osv_scanner.py` | `scan_authorized_source` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/phase_05_demo.py` | `main` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/phase_06_demo.py` | `main` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/phase_07_demo.py` | `main` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/phase_08_demo.py` | `main` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/phase_09_demo.py` | `main` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/phase_10_demo.py` | `main` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/phase_11_demo.py` | `main` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/phase_12_certification.py` | `current_revision` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/phase_12_demo.py` | `main` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/phase_12_demo.py` | `main.conduit` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/phase_13_certification.py` | `current_revision` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/phase_13_demo.py` | `main` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/phase_13_demo.py` | `main.conduit` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/phase_13_demo.py` | `main.twin_conduit` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/phase_14_demo.py` | `main` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/fabric/process_tree.py` | `_abort_suspended_process` | `subprocess.run` | helper_allowed |
| `aegis/fabric/process_tree.py` | `terminate_many` | `subprocess.run` | helper_allowed |
| `aegis/fixes/__init__.py` | `verify_fixes` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/intel/engines.py` | `_terminate_engine_tree` | `subprocess.run` | helper_allowed |
| `aegis/intel/engines.py` | `_spawn_engine_proc` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/intel/engines.py` | `_run` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/intel/engines.py` | `_probe_engine_version` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/intel/engines.py` | `engine_status` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/intel/engines.py` | `probe_urls` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/intel/engines.py` | `probe_tech_only` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/intel/engines.py` | `discover_content` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/intel/engines.py` | `run_sqlmap` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/intel/engines.py` | `run_nuclei_multi` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/intel/proof_examples.py` | `golden_command_capture_example` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/intel/proof_examples.py` | `run_fixture` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/intel/scanner.py` | `run_nuclei` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/intel/source_scan.py` | `scan_repo` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/intel/verification.py` | `run_nuclei` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/web/driver.py` | `Session.start` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/web/driver.py` | `Session.start._run_and_finish` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `aegis/web/driver.py` | `Session._run` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `config/settings.py` | `_probe_httpx_version` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `config/settings.py` | `_resolve_httpx` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `config/settings.py` | `_probe_gitleaks_version` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `config/settings.py` | `_resolve_gitleaks` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `config/settings.py` | `_probe_osv_scanner_version` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `config/settings.py` | `_resolve_osv_scanner` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `config/settings.py` | `_probe_dnsx_version` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `config/settings.py` | `_resolve_dnsx` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `tools/demo_compliance_export.py` | `main` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `tools/isolated_tenant_lab.py` | `validate` | `subprocess.run` | helper_allowed |
| `tools/isolated_tenant_lab.py` | `main` | `subprocess.run` | helper_allowed |
| `web.py` | `check` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |
| `web.py` | `main` | `subprocess.Popen`, `subprocess.run` | contained+helper_allowed |

## Open gaps and required follow-up

The following files contain `open_gap` sites. None of these are used by the
contained engine path, but they are reachable code in the product and must be
fixed before any assessment that depends on OS containment.



## What this ledger does **not** prove

- It is a static inventory. A launch constructed through a non-static value
  (for example `getattr(module, name_from_config)`) can only be captured when
  the attribute name is a string constant. The scanner records the patterns it
  knows and the test suite locks the reviewed set; it does not prove absence of
  every conceivable dynamic launch.
- It says nothing about network or filesystem confinement. Windows Firewall
  filters by program/port/address, not by user SID, and loopback is
  firewall-exempt. ACLs alone do not confine writes. True confinement needs a
  restricted token or AppContainer, which is H1 and remains **withheld**.
- A `contained` site means the child is created suspended and assigned to a
  KILL_ON_JOB_CLOSE Job Object before it runs. It does not mean the child is
  prevented from opening a socket or writing a file.

## Reproduction

```
python -m pytest tests/security/test_spawn_ledger.py
python scripts/w5_freeze.py check    # snapshot drift check
```

`test_repository_ledger_matches_reviewed_snapshot` fails on any new site, any
new wrapper, or any line move, so the inventory cannot silently drift.
