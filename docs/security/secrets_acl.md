# Secrets-directory ACL procedure (Phase 2E W6)

Status: **procedure documented and mechanically tested on a dummy file only.**
Not executed against the real secrets directory. H1 is withheld, no dedicated
assessment identity exists, and no host ACL has been changed.

## 1. What is protected

The sensitive material is the runtime data directory, not the source tree:

- the tenancy database (`data/tenancy.db`),
- provider/model credentials referenced by environment or local secret files,
- authentication/session material under the data directory,
- `.env` (never opened as part of this phase).

The Phase 2E authorization explicitly forbids opening
`<AEGIS_DATA_DIR>\tenancy.db`, `<AEGIS_DATA_DIR>\*`, `.pytest_tmp`, or `.env`. This document therefore describes the procedure and proves its
mechanics on a dummy path; it does not touch those files.

## 2. Why the real test is blocked

The meaningful assertion is *identity-based*: "the assessment identity cannot
read the secrets, and the operator can." Proving it requires

1. a dedicated, non-admin assessment Windows account (H1-a), and
2. the permission to change ACLs on the real data directory.

Both are part of H1, which is withheld. A DACL inspection of the real directory
would also require opening it, which the authorization forbids. The realistic
substitute is the dummy-file procedure below.

## 3. Procedure for a real deployment (when H1 is granted)

Run from an elevated operator shell. Substitute the real paths and the
assessment account. Verify after every step; do not chain blindly.

```powershell
# 0. Variables
$data       = '<AEGIS_DATA_DIR>'
$secrets    = Join-Path $data 'secrets'     # adjust to the real layout
$operator   = "$env:USERDOMAIN\$env:USERNAME"
$assessUser = 'AEGIS\aegis-assess-01'

# 1. Record the current DACL (evidence, before)
icacls $secrets /save "$env:TEMP\secrets_acl_before.txt" /T /C

# 2. Remove inherited ACEs; keep only the operator and SYSTEM
icacls $secrets /inheritance:r
icacls $secrets /grant:r "${operator}:(OI)(CI)F"
icacls $secrets /grant:r "SYSTEM:(OI)(CI)F"

# 3. Explicitly deny the assessment identity (defence in depth)
icacls $secrets /deny "${assessUser}:(OI)(CI)(RX,W)"

# 4. Verify: no broad principal, assessment identity denied
icacls $secrets
# Expect: operator (F), SYSTEM (F), assessUser (DENY). No Everyone/Users/
# Authenticated Users/INTERACTIVE.

# 5. Verify as the assessment identity (must fail)
runas /user:$assessUser "cmd /c type `"$secrets\app_secret.txt`""
# Expect: Access is denied.
```

Rollback:

```powershell
icacls $secrets /remove:d $assessUser
icacls $secrets /inheritance:e
icacls $secrets /restore "$env:TEMP\secrets_acl_before.txt"
```

## 4. What the Phase 2E dummy-file test proves

`tests/security/test_secrets_acl.py` uses `tests/security/acl_probe.py` to read
DACLs and `icacls` to change them, **only on `tmp_path` fixtures**:

| Test | Proves |
| --- | --- |
| `test_dummy_secret_directory_becomes_owner_only` | `icacls /inheritance:r` + `grant:r *<user-SID>:(OI)(CI)F` produces a DACL whose only allow ACE is the current user; no `Everyone`, `Users`, `Authenticated Users`, `INTERACTIVE` or `LOCAL`; the `(OI)(CI)` flags propagate to a child file created afterwards. |
| `test_dummy_acl_inspection_detects_an_over_permissive_grant` | The inspection helper actually detects a broad principal: it flags `S-1-1-0` after an explicit grant and no longer flags it after removal. This is the negative control that stops the "owner-only" test from passing vacuously. |
| `test_probe_reports_well_formed_sids` | The reader returns real SIDs, and the current identity is not itself a broad principal. |

SIDs are compared structurally (`S-1-1-0`, `S-1-5-32-545`, ...), not by
localized group name, so the test is locale-independent.

Transcript: `evidence/w6_secrets_acl_pytest.txt` (3 passed).

## 5. What is **not** proven

- The real secrets directory was not inspected and its ACL was not changed.
- No assessment identity exists, so `runas` denial in step 5 was not executed.
- The dummy test proves the *mechanics*, not the deployment. A real deployment
  must re-run steps 1–5 on the real path and keep the before/after DACL as
  evidence.
- ACLs do not confine writes generally; see
  `docs/security/os_containment_design.md`. This procedure protects a specific
  directory from a specific identity. It is not a substitute for H1-e.

## 6. Acceptance

W6 is complete for Phase 2E when:

1. this procedure is documented (done),
2. the dummy-file tests pass (done), and
3. the real-path execution is deferred until H1 and recorded as a required
   pre-assessment step. It is **not** a Phase 2E deliverable because the host
   controls are withheld.
