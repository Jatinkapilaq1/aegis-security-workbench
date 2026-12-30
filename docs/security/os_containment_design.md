# OS-level containment design (Phase 2E W3)

Status: **DESIGN ONLY — NOT IMPLEMENTED.**
Authorization: Phase 2E authorizes W3 as design-only. The host controls this
design depends on (H1) are **WITHHELD**: no dedicated Windows accounts, no ACL
changes to host paths, no firewall changes, and no restricted-token or
AppContainer host modifications have been made or are authorized.

This document therefore records what would be required, not what exists. Any
statement elsewhere that AEGIS confines egress or writes at the OS level is
unsupported while H1 is withheld.

## 1. What W2 and W4 already do

| Control | Guarantee | Does not guarantee |
| --- | --- | --- |
| W2 fail-closed engine spawn | An engine child is created suspended, assigned to a `KILL_ON_JOB_CLOSE` Job Object, verified, then resumed. If any step fails, no child runs and the run is recorded `containment_failed`. | The child cannot open a socket or write a file. |
| W4 teardown proof | Every descendant of the contained root is inside the job (`IsProcessInJob`), and closing the handle reaps the whole tree. | Anything about the resources the tree used while alive. |

Together these are **lifecycle containment**: the process tree cannot outlive
its owner and cannot escape teardown during creation. They are not
**capability containment**. A contained engine can still reach any host the OS
lets it reach and write any path the launching user can write.

## 2. Threat being contained

A live assessment runs third-party scanners (httpx, ffuf, sqlmap, nuclei,
dnsx, gitleaks, osv-scanner, katana, provider stubs) against an authorized
target. The realistic failure modes are:

1. **Egress beyond the target.** A scanner follows a redirect, resolves a
   hostname, fetches a template feed, or phones home to an update endpoint.
2. **Pivot to the host or LAN.** A scanner or an exploit payload connects to
   loopback services, RFC1918 hosts, or cloud metadata endpoints.
3. **Write beyond the workspace.** A scanner writes artifacts, caches, or
   payloads outside the per-scan directory, or modifies host files.
4. **Credential exposure.** A child inherits ambient environment secrets or
   reads a secrets file it should not see. W1 addresses inheritance only.

## 3. Why the obvious Windows controls are insufficient alone

These points are the reason H1 is a bounded, explicit decision rather than a
configuration tweak:

- **Windows Firewall filters by program, port and address — not by user SID.**
  There is no supported `Get-NetFirewallRule` filter that says "this rule
  applies only to the assessment account". Per-user egress control requires the
  Windows Filtering Platform (WFP) with a callout that inspects the token user,
  or a per-user network compartment.
- **Loopback is firewall-exempt by default.** Local fixture services, agent
  sockets, and proxy guards are reachable even with an outbound block rule.
- **An ACL does not confine writes.** It only denies specific paths for a
  specific identity. A process that can write anywhere else is not confined;
  it is merely steered.
- **A Job Object does not restrict network or filesystem access.** It manages
  process lifetime, memory/CPU limits and UI restrictions only.
- **The current process runs as the interactive user.** Without a separate
  identity, any ACL is evaluated against the same account that administers the
  host, so "deny" rules are either ineffective or break the operator.

## 4. Required host controls (H1)

H1 is not one switch. It is the following set, and each item is independently
testable.

### H1-a Dedicated assessment identity
- A local (non-admin) Windows account per assessment run, random password,
  password never stored in the repository.
- The AEGIS server keeps running as the operator account; only the contained
  child processes are launched under the assessment identity.
- Launch uses `CreateProcessAsUser`/`CreateProcessWithTokenW` from a token
  derived from the assessment account, combined with `CREATE_SUSPENDED`.

### H1-b Restricted token
- The child token is a restricted token (`CreateRestrictedToken`) with:
  - `DISABLE_MAX_PRIVILEGE`,
  - the assessment account's admin group (if any) set to deny-only,
  - a restricting SID set that excludes `Everyone`, `Users`,
    `Authenticated Users` and `INTERACTIVE` from access checks.
- The token is used for the suspended creation, so no uncontained child is ever
  produced.

### H1-c AppContainer (preferred) or low-integrity token
- The child runs in an AppContainer with only the capabilities it needs:
  - `internetClient` is **not** granted by default; egress is granted
    per-assessment through a WFP rule scoped to the AppContainer SID.
  - Loopback access is **not** granted unless the target is loopback and the
    assessment explicitly authorizes it; if granted, it is scoped by a WFP
    filter to the single authorized port.
- Filesystem access is limited to the per-scan directory by granting the
  AppContainer SID an ACE on that directory only. No host path is opened up.

### H1-d WFP egress policy
- A WFP filter set scoped to the assessment token/AppContainer SID that:
  - permits only the authorized target address(es) and port(s),
  - permits DNS only to the configured resolver, if the assessment uses it,
  - blocks RFC1918, link-local, cloud metadata (`169.254.169.254`),
    `127.0.0.0/8` (unless explicitly authorized loopback), and all other
    outbound traffic at both IPv4 and IPv6,
  - logs block events to the assessment evidence directory.
- Windows Firewall alone cannot express the per-identity scope; WFP is the
  mechanism.

### H1-e Filesystem confinement
- The assessment identity's write access is limited to the per-scan directory
  by ACL, and the AppContainer capability set excludes broad file access.
- Host paths (`<AEGIS_ROOT>`, user profile, `%TEMP%` outside the scan directory,
  the repository) are not writable by the assessment identity.
- Verification writes a canary outside the allowed directory and proves it
  fails.

### H1-f Teardown and evidence
- W4 job teardown remains the lifecycle control.
- WFP block events, process creation events, and file-write denials are
  captured into the evidence directory.
- Failure to establish any of H1-a..e aborts the assessment; there is no
  degraded "best effort" mode.

## 5. Acceptance tests H1 must pass before Option 3

Each test must be executed on the actual host, not reasoned about:

| # | Test | Pass condition |
| --- | --- | --- |
| H1-1 | Deny non-authorized egress | A contained child cannot connect to an unauthorized public address; WFP logs the block. |
| H1-2 | Deny private and metadata ranges | Connections to RFC1918, link-local and `169.254.169.254` fail and are logged. |
| H1-3 | Loopback default-deny | A contained child cannot reach an unauthorized loopback port; an explicitly authorized port is reachable. |
| H1-4 | Write confinement | A canary write outside the per-scan directory fails; a write inside succeeds. |
| H1-5 | Secrets isolation | A real secrets file is unreadable by the assessment identity (dummy-file DACL test is necessary but not sufficient). |
| H1-6 | Tree teardown | W4 suite still passes under the assessment identity. |
| H1-7 | No ambient identity | The child cannot use the operator's token to bypass the above. |

## 6. Rollback

All H1 changes are reversible: delete the assessment account, remove the WFP
filters, remove the per-scan ACEs, and remove the AppContainer profile. No
change is made to `<AEGIS_ROOT>` itself. Rollback is part of the authorization, not
an afterthought.

## 7. Residual risk while H1 is withheld

- F2 (OS egress/write confinement) remains **unclosed**.
- Option 3 (first live assessment) remains **blocked**.
- W2/W4 reduce blast radius by guaranteeing the engine tree dies with its owner
  and cannot be spawned uncontained, but they do not stop an engine from
  talking to the network or writing files while it is alive.
- No claim of "contained assessment" may be made until H1-1..H1-7 pass.

## 8. Decision requested

H1 is a separate authorization from Phase 2E. It should be granted only with:

1. named host and assessment identity,
2. explicit confirmation that WFP filters and per-scan ACLs may be created,
3. explicit confirmation that the assessment account may be created and
   deleted,
4. an operator present for the first run,
5. acceptance of H1-1..H1-7 as the gate.

Until then this document is the deliverable and the control does not exist.
