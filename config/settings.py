import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

_TOOLS_DIR = ROOT / "tools"
_VENV_SCRIPTS = Path(sys.prefix) / ("Scripts" if os.name == "nt" else "bin")
_WIN = os.name == "nt"


def _parse_feature_flag(env_var: str, posture_fallback: bool) -> bool:
    """Parse a feature flag with explicit true/false precedence over posture fallback.

    Precedence:
    1. Explicit truthy env var (1, true, yes, on) -> True
    2. Explicit falsy env var (0, false, no, off, empty) -> False
    3. No env var set -> posture_fallback
    """
    raw = os.getenv(env_var)
    if raw is None:
        return posture_fallback
    val = raw.strip().lower()
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off", ""):
        return False
    return posture_fallback


def _resolve_tool(env_var, command_name, bundled_name=None):
    """Resolve an external tool binary using a layered resolution order.

    1. Explicit AEGIS_* env override (path or command name)
    2. Binary found on PATH via shutil.which()
    3. Project-bundled binary for the current OS (tools/ directory)
    4. Binary in the current Python environment (venv Scripts/ or bin/)
    5. Not available — returns None

    Returns a string path or None.
    """
    # 1. Explicit operator override
    configured = os.getenv(env_var, "").strip()
    if configured:
        configured_path = Path(configured).expanduser()
        if configured_path.exists():
            return str(configured_path)
        found = shutil.which(configured)
        if found:
            return found
        return configured

    # 2. Installed globally / on PATH
    found = shutil.which(command_name)
    if found:
        return found

    # 3. Repo-bundled binary
    if bundled_name:
        candidate = _TOOLS_DIR / bundled_name
        if candidate.exists():
            return str(candidate)

    # 4. Current Python environment
    exe_name = f"{command_name}.exe" if _WIN else command_name
    for candidate in (_VENV_SCRIPTS / exe_name, _VENV_SCRIPTS / command_name):
        if candidate.exists():
            return str(candidate)

    return None


def _resolve_nuclei():
    return _resolve_tool("AEGIS_NUCLEI_BIN", "nuclei",
                         "nuclei" + ("/nuclei.exe" if _WIN else "/nuclei"))


_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")
_VERSION_CURRENT_RE = re.compile(
    r"Current\s+Version:\s*v?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
_VERSION_GENERIC_RE = re.compile(
    r"\bhttpx\s+v?(\d+\.\d+(?:\.\d+)?)\b", re.IGNORECASE)


def extract_httpx_version(stdout="", stderr=""):
    """Parse a normalized httpx version string from ``-version`` output.

    The real ProjectDiscovery binary writes its ANSI-colored banner and
    ``[INF] Current Version: v1.10.0`` to stderr with an empty stdout; the repo
    stand-in writes ``httpx 1.6.10`` on stdout. Both streams are scanned, so the
    resolved version is correct for whichever binary is wired in. Returns a
    normalized version such as ``"1.10.0"``, or ``None`` when no version text is
    present.
    """
    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", "replace")
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", "replace")
    combined = _ANSI_ESCAPE_RE.sub("", f"{stdout}\n{stderr}")
    for line in combined.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[0].lower() == "httpx":
            return parts[1].lstrip("v")
    match = _VERSION_CURRENT_RE.search(combined)
    if match:
        return match.group(1)
    match = _VERSION_GENERIC_RE.search(combined)
    if match:
        return match.group(1)
    return None


def _minimal_probe_env():
    """Minimal env for local version probes (no ambient tokens/proxy secrets)."""
    allow = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "PATHEXT")
    return {k: v for k in allow if (v := os.environ.get(k))}


def _version_probes_enabled_at_import():
    # Default off: importing settings must not spawn subprocesses.
    # Explicit opt-in preserves legacy probe-at-import behavior when needed.
    return os.environ.get("AEGIS_PROBE_TOOL_VERSIONS_AT_IMPORT", "").strip() == "1"


def _contained_probe(cmd, *, timeout=20, cwd=None):
    """Run a version probe through the contained launcher (fail-closed)."""
    from aegis.fabric import process_tree as pt
    from aegis.security.launch_env import LaunchEnvError, build_engine_env, validate_engine_env
    env = build_engine_env(parent=os.environ, extra=None, proxy=None)
    validate_engine_env(env)
    if not cmd:
        return None
    try:
        contained = pt.create_contained_process(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, cwd=cwd or str(Path(cmd[0]).parent),
            popen_factory=lambda argv, **kw: subprocess.Popen(argv, **kw),
        )
    except Exception:
        return None
    proc = contained.proc
    guard = contained.guard
    try:
        out, err = proc.communicate(timeout=timeout)
        return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
    except subprocess.TimeoutExpired:
        try:
            guard.terminate_all()
        finally:
            guard.close()
        return None
    finally:
        try:
            guard.close()
        except Exception:
            pass


def _probe_httpx_version(exe):
    if not _version_probes_enabled_at_import():
        return "unprobed"
    try:
        proc = _contained_probe([exe, "-version"], timeout=20, cwd=str(Path(exe).parent))
    except Exception:
        return None
    if proc is None:
        return None
    return extract_httpx_version(proc.stdout, proc.stderr)


def _httpx_candidates():
    """Ordered PATH/venv candidates (deduplicated), skipped when bundled wins."""
    names = ("httpx.exe", "httpx") if _WIN else ("httpx",)
    candidates = []
    for name in names:
        found = shutil.which(name)
        if found:
            candidates.append(found)
    for name in names:
        candidates.append(str(_VENV_SCRIPTS / name))
    seen = []
    for candidate in candidates:
        if Path(candidate).exists() and candidate not in seen:
            seen.append(candidate)
    return seen


def _resolve_httpx():
    """Resolve the httpx executable: explicit override -> bundled -> PATH.

    Unlike other tools, httpx honours a dedicated layering because a MISVERIFIED
    binary (e.g. the empty-output pip launcher stub on PATH) would otherwise
    shadow the project-bundled ProjectDiscovery binary and silently produce no
    probe data.

    1. An explicit ``AEGIS_HTTPX_BIN`` override (path or command name) wins only
       when it verifies as an httpx binary via ``-version``. An invalid explicit
       override is rejected with a clear error instead of falling back silently.
    2. The project-bundled binary (tools/httpx/httpx.exe) is preferred when it
       verifies.
    3. Remaining PATH/venv candidates are tried in order; the first verified
       binary wins; the broken stub is skipped because it produces no version
       string.

    Returns a verified executable path or None. The other tools keep the shared
    ``_resolve_tool`` precedence, which is unchanged.
    """
    configured = os.getenv("AEGIS_HTTPX_BIN", "").strip()
    if configured:
        candidate = str(Path(configured).expanduser())
        if Path(candidate).exists():
            if _probe_httpx_version(candidate) is not None:
                return candidate
            raise ValueError(
                f"AEGIS_HTTPX_BIN={configured!r} resolves to {candidate!r}, "
                "which is not a verifiable httpx binary ('-version' produced no "
                "version string); remove the override or fix the path.")
        resolved = shutil.which(configured)
        if resolved:
            if _probe_httpx_version(resolved) is not None:
                return resolved
            raise ValueError(
                f"AEGIS_HTTPX_BIN={configured!r} resolves to {resolved!r}, "
                "which is not a verifiable httpx binary ('-version' produced no "
                "version string); remove the override or fix the path.")
        raise ValueError(
            f"AEGIS_HTTPX_BIN={configured!r} could not be resolved; remove the "
            "override or fix the path.")

    bundled = _TOOLS_DIR / ("httpx/httpx.exe" if _WIN else "httpx/httpx")
    if bundled.exists() and _probe_httpx_version(str(bundled)) is not None:
        return str(bundled)

    for candidate in _httpx_candidates():
        if _probe_httpx_version(candidate) is not None:
            return candidate
    return None


_GITLEAKS_VERSION_RE = re.compile(r"^\s*v?(\d+\.\d+(?:\.\d+)?)\s*$")
_OSV_SCANNER_VERSION_RE = re.compile(
    r"osv-scanner\s+version:\s*v?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
_DNSX_VERSION_RE = re.compile(
    r"(?:dnsx\s+version|current\s+version):?\s*v?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)


def extract_gitleaks_version(stdout="", stderr=""):
    """Parse a normalized version string from ``gitleaks version`` output.

    The official gitleaks binary prints a bare version (``8.30.1``) to stdout.
    An ANSI-color / banner mixture and both streams are handled so whichever
    binary is wired in yields the same normalized result, or ``None`` when no
    version text is present.
    """
    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", "replace")
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", "replace")
    combined = _ANSI_ESCAPE_RE.sub("", f"{stdout}\n{stderr}")
    for line in combined.splitlines():
        match = _GITLEAKS_VERSION_RE.match(line.strip())
        if match:
            return match.group(1)
    return None


def _probe_gitleaks_version(exe):
    if not _version_probes_enabled_at_import():
        return "unprobed"
    try:
        proc = _contained_probe([exe, "version"], timeout=20, cwd=str(Path(exe).parent))
    except Exception:
        return None
    if proc is None:
        return None
    return extract_gitleaks_version(proc.stdout, proc.stderr)


def _resolve_gitleaks():
    """Resolve the gitleaks executable: explicit override -> bundled -> PATH.

    Resolution reuses the httpx layering so a misverified stub can never shadow
    the verified binary: the explicit ``AEGIS_GITLEAKS_BIN`` override is
    rejected unless it verifies, the project-supplied
    ``tools/gitleaks/gitleaks(.exe)`` binary (a per-OS install kept out of git)
    is preferred when it verifies, then a PATH binary that verifies.

    Note: this resolves a runnable binary; it is NOT a bundling-approval gate.
    `tools/gitleaks/` is gitignored until a distribution review approves it as a
    bundled artifact (REQ-CAP-009 / provider_contract_v1.md:114-124).
    """
    configured = os.getenv("AEGIS_GITLEAKS_BIN", "").strip()
    if configured:
        candidate = str(Path(configured).expanduser())
        if Path(candidate).exists():
            if _probe_gitleaks_version(candidate) is not None:
                return candidate
            raise ValueError(
                f"AEGIS_GITLEAKS_BIN={configured!r} resolves to {candidate!r}, "
                "which is not a verifiable gitleaks binary ('version' produced no "
                "version string); remove the override or fix the path.")
        resolved = shutil.which(configured)
        if resolved:
            if _probe_gitleaks_version(resolved) is not None:
                return resolved
            raise ValueError(
                f"AEGIS_GITLEAKS_BIN={configured!r} resolves to {resolved!r}, "
                "which is not a verifiable gitleaks binary ('version' produced no "
                "version string); remove the override or fix the path.")
        raise ValueError(
            f"AEGIS_GITLEAKS_BIN={configured!r} could not be resolved; remove the "
            "override or fix the path.")

    bundled = _TOOLS_DIR / ("gitleaks/gitleaks.exe" if _WIN else "gitleaks/gitleaks")
    if bundled.exists() and _probe_gitleaks_version(str(bundled)) is not None:
        return str(bundled)

    found = shutil.which("gitleaks")
    if found and _probe_gitleaks_version(found) is not None:
        return found

    return None


def extract_osv_scanner_version(stdout="", stderr=""):
    """Parse a normalized version string from ``osv-scanner --version`` output.

    The official binary prints a multi-line banner whose first line is
    ``osv-scanner version: 2.6.0``. Both streams are scanned (ANSI stripped) so
    the resolved version is correct regardless of which stream carries the
    banner. Returns ``"2.6.0"`` or ``None``.
    """
    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", "replace")
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", "replace")
    combined = _ANSI_ESCAPE_RE.sub("", f"{stdout}\n{stderr}")
    match = _OSV_SCANNER_VERSION_RE.search(combined)
    return match.group(1) if match else None


def _probe_osv_scanner_version(exe):
    if not _version_probes_enabled_at_import():
        return "unprobed"
    try:
        proc = _contained_probe([exe, "--version"], timeout=20, cwd=str(Path(exe).parent))
    except Exception:
        return None
    if proc is None:
        return None
    return extract_osv_scanner_version(proc.stdout, proc.stderr)


def _resolve_osv_scanner():
    """Resolve the osv-scanner executable: explicit override -> local -> PATH.

    Same verified-or-rejected layering as httpx/gitleaks: a misverified stub can
    never shadow the verified binary. ``tools/osv-scanner/`` is a per-OS install
    kept out of git; resolution is NOT a bundling-approval gate (REQ-CAP-009 /
    provider_contract_v1.md:114-124).
    """
    configured = os.getenv("AEGIS_OSV_SCANNER_BIN", "").strip()
    if configured:
        candidate = str(Path(configured).expanduser())
        if Path(candidate).exists():
            if _probe_osv_scanner_version(candidate) is not None:
                return candidate
            raise ValueError(
                f"AEGIS_OSV_SCANNER_BIN={configured!r} resolves to {candidate!r}, "
                "which is not a verifiable osv-scanner binary ('--version' "
                "produced no version string); remove the override or fix the path.")
        resolved = shutil.which(configured)
        if resolved:
            if _probe_osv_scanner_version(resolved) is not None:
                return resolved
            raise ValueError(
                f"AEGIS_OSV_SCANNER_BIN={configured!r} resolves to {resolved!r}, "
                "which is not a verifiable osv-scanner binary ('--version' "
                "produced no version string); remove the override or fix the path.")
        raise ValueError(
            f"AEGIS_OSV_SCANNER_BIN={configured!r} could not be resolved; remove "
            "the override or fix the path.")

    bundled = _TOOLS_DIR / ("osv-scanner/osv-scanner.exe" if _WIN
                            else "osv-scanner/osv-scanner")
    if bundled.exists() and _probe_osv_scanner_version(str(bundled)) is not None:
        return str(bundled)

    found = shutil.which("osv-scanner")
    if found and _probe_osv_scanner_version(found) is not None:
        return found

    return None


def extract_dnsx_version(stdout="", stderr=""):
    """Parse a normalized version string from ``dnsx -version`` output.

    The official dnsx binary prints ``dnsx version 1.2.x`` (projectdiscovery
    style). Both streams are scanned (ANSI stripped) so the resolved version is
    correct regardless of which stream carries it. Returns ``"1.2.1"`` or
    ``None``.
    """
    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", "replace")
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", "replace")
    combined = _ANSI_ESCAPE_RE.sub("", f"{stdout}\n{stderr}")
    match = _DNSX_VERSION_RE.search(combined)
    return match.group(1) if match else None


def _probe_dnsx_version(exe):
    if not _version_probes_enabled_at_import():
        return "unprobed"
    try:
        proc = _contained_probe([exe, "-version"], timeout=20, cwd=str(Path(exe).parent))
    except Exception:
        return None
    if proc is None:
        return None
    return extract_dnsx_version(proc.stdout, proc.stderr)


def _resolve_dnsx():
    """Resolve the dnsx executable: explicit override -> local -> PATH.

    Same verified-or-rejected layering as httpx/gitleaks/osv-scanner: a
    misverified stub can never shadow the verified binary. ``tools/dnsx/`` is a
    per-OS install kept out of git; resolution is NOT a bundling-approval gate
    (REQ-CAP-009 / provider_contract_v1.md:114-124).
    """
    configured = os.getenv("AEGIS_DNSX_BIN", "").strip()
    if configured:
        candidate = str(Path(configured).expanduser())
        if Path(candidate).exists():
            if _probe_dnsx_version(candidate) is not None:
                return candidate
            raise ValueError(
                f"AEGIS_DNSX_BIN={configured!r} resolves to {candidate!r}, "
                "which is not a verifiable dnsx binary ('-version' produced no "
                "version string); remove the override or fix the path.")
        resolved = shutil.which(configured)
        if resolved:
            if _probe_dnsx_version(resolved) is not None:
                return resolved
            raise ValueError(
                f"AEGIS_DNSX_BIN={configured!r} resolves to {resolved!r}, "
                "which is not a verifiable dnsx binary ('-version' produced no "
                "version string); remove the override or fix the path.")
        raise ValueError(
            f"AEGIS_DNSX_BIN={configured!r} could not be resolved; remove the "
            "override or fix the path.")

    bundled = _TOOLS_DIR / ("dnsx/dnsx.exe" if _WIN else "dnsx/dnsx")
    if bundled.exists() and _probe_dnsx_version(str(bundled)) is not None:
        return str(bundled)

    found = shutil.which("dnsx")
    if found and _probe_dnsx_version(found) is not None:
        return found

    return None


def _resolve_ffuf():
    return _resolve_tool("AEGIS_FFUF_BIN", "ffuf",
                         "ffuf" + ("/ffuf.exe" if _WIN else "/ffuf"))


def _resolve_sqlmap():
    return _resolve_tool("AEGIS_SQLMAP_BIN", "sqlmap", None)


def _resolve_katana():
    return _resolve_tool("AEGIS_KATANA_BIN", "katana",
                         "katana" + ("/katana.exe" if _WIN else "/katana"))


_KATANA_VERSION_RE = re.compile(
    r"katana\s+version:?\s*v?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE
)


def extract_katana_version(stdout="", stderr=""):
    """Parse a normalized katana version string from ``-version`` output."""
    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", "replace")
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", "replace")
    for text in (stdout, stderr):
        match = _KATANA_VERSION_RE.search(text)
        if match:
            return match.group(1)
    return None


PATHS = {
    "root": ROOT,
    "tools": _TOOLS_DIR,
    "nuclei": _resolve_nuclei(),
    "httpx": _resolve_httpx(),
    "ffuf": _resolve_ffuf(),
    "sqlmap": _resolve_sqlmap(),
    "gitleaks": _resolve_gitleaks(),
    "osv_scanner": _resolve_osv_scanner(),
    "dnsx": _resolve_dnsx(),
    "katana": _resolve_katana(),
    "wordlists": _TOOLS_DIR / "wordlists",
    "templates": ROOT / "data" / "templates",
    "nuclei_cache": ROOT / "data" / "nuclei_cache",
    "feeds_cache": ROOT / "data" / "feeds_cache",
    "reports": ROOT / "reports",
    "sessions": ROOT / "data" / "sessions",
    "source_scans": ROOT / "data" / "source_scans",
    "artifacts": ROOT / "data" / "artifacts",
}

# PR-4 storage contract v1 (SR-2, docs/specs/storage_contract_v1.md): optional data-dir
# isolation. When AEGIS_DATA_DIR is set, the three mutable product stores
# (sessions/artifacts/reports) relocate under the given dir for dev/staging/prod
# separation and per-instance isolation (including the E2E two-server hazard). When unset,
# the layout is byte-identical to the historical ROOT-relative paths. The single-writer
# lock (SR-1) lives at DATA_DIR/.writer (aegis.storage).
DATA_DIR = ROOT / "data"
_env_data_dir = os.getenv("AEGIS_DATA_DIR")
if _env_data_dir:
    DATA_DIR = Path(_env_data_dir).expanduser()
    PATHS["sessions"] = DATA_DIR / "sessions"
    PATHS["artifacts"] = DATA_DIR / "artifacts"
    PATHS["reports"] = DATA_DIR / "reports"

SCAN_WORKDIR = ROOT / "data" / "scan_tmp"

# WP-09 (BASE-013/F1-23): an externally retained last-hash anchor for the audit ledger.
# It must live OUTSIDE DATA_DIR so truncation of the ledger cannot also erase the anchor.
# When AEGIS_AUDIT_ANCHOR_PATH is set, that exact path is used. Otherwise audit.py derives
# a sibling file of the ACTIVE DATA_DIR at call time (dynamic so isolated test data roots
# keep their own anchor). audit.py refuses an anchor path located under DATA_DIR.
_AUDIT_ANCHOR_ENV = os.getenv("AEGIS_AUDIT_ANCHOR_PATH", "").strip()
AUDIT_ANCHOR_PATH = str(Path(_AUDIT_ANCHOR_ENV).expanduser()) if _AUDIT_ANCHOR_ENV else ""

# Optional keyed witness for the external anchor. When set, audit.py adds an HMAC-SHA256
# over the canonical anchor body and refuses anchors that carry no valid witness. The key
# is process/operator-held and is NOT copied into DATA_DIR or the audit ledger. This is a
# stronger local integrity boundary than an unkeyed self-hash; it is not third-party
# notarization and does not by itself establish independent acceptance.
AUDIT_ANCHOR_WITNESS_KEY = os.getenv("AEGIS_AUDIT_ANCHOR_WITNESS_KEY", "").strip()

# --- Mission 6: protected keys, authenticated anchors and encrypted backups ---
# These settings make the stronger guarantee explicit and opt-out visible. Production
# forces the protected/authenticated/encrypted side of every switch; development may
# opt into the legacy compatibility paths but must report them honestly.
_M6_PRODUCTION = os.getenv("AEGIS_ENV", "").strip().lower() == "production"


def _m6_bool(name, default=False):
    raw = os.getenv(name, "")
    if raw == "":
        return bool(default)
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def _m6_int(name, default):
    try:
        return int(os.getenv(name, "").strip())
    except (TypeError, ValueError):
        return int(default)


def _m6_float(name, default):
    try:
        return float(os.getenv(name, "").strip())
    except (TypeError, ValueError):
        return float(default)


KEY_PROTECTION_BACKEND = os.getenv("AEGIS_KEY_PROTECTION_BACKEND", "dpapi").strip().lower()
KEY_PROTECTION_SCOPE = os.getenv("AEGIS_KEY_PROTECTION_SCOPE", "user").strip().lower()
_KEYSTORE_ENV = os.getenv("AEGIS_KEYSTORE_PATH", "").strip()
KEYSTORE_PATH = str(Path(_KEYSTORE_ENV).expanduser()) if _KEYSTORE_ENV else ""

# Purpose labels are fixed so a wrapped key from one purpose cannot be substituted
# for another; they are not secrets.
AUDIT_ANCHOR_KEY_PURPOSE = "audit-anchor"
BACKUP_KEY_PURPOSE = "backup"

# Authenticated anchors (key id/version/signature/history) are mandatory in production.
AUDIT_ANCHOR_AUTHENTICATED = _M6_PRODUCTION or _m6_bool(
    "AEGIS_AUDIT_ANCHOR_AUTHENTICATED", False)
# Refuse to append or verify a product ledger whose anchor authenticity cannot be
# established. Development may opt out to keep the legacy unkeyed/keyed witness path.
AUDIT_ANCHOR_REQUIRE_AUTHENTICITY = _M6_PRODUCTION or _m6_bool(
    "AEGIS_AUDIT_ANCHOR_REQUIRE_AUTHENTICITY", False)

# Mission 6.1: the active backup format is AES-256-GCM encrypted-v2. The legacy
# plaintext directory format is a development compatibility path only. Legacy ABE1
# backups are read-only, require an explicit opt-in, and are always refused in
# production. There is no silent fallback to either legacy path.
BACKUP_FORMAT = os.getenv("AEGIS_BACKUP_FORMAT", "").strip().lower() or (
    "encrypted-v2" if _M6_PRODUCTION else "legacy")
BACKUP_REQUIRE_ENCRYPTION = _M6_PRODUCTION or _m6_bool(
    "AEGIS_BACKUP_REQUIRE_ENCRYPTION", False)
BACKUP_ALLOW_LEGACY_V1 = False if _M6_PRODUCTION else _m6_bool(
    "AEGIS_BACKUP_ALLOW_LEGACY_V1", False)

# Explicit retention ownership and safety envelope. Cleanup is opt-in, never automatic,
# and is only permitted when an owner is recorded. Frozen evidence is never deleted.
RETENTION_OWNER = os.getenv("AEGIS_RETENTION_OWNER", "").strip()
RETENTION_CLEANUP_ENABLED = _m6_bool("AEGIS_RETENTION_CLEANUP_ENABLED", False)
RETENTION_BACKUP_KEEP = max(1, _m6_int("AEGIS_RETENTION_BACKUP_KEEP", 5))
RETENTION_BACKUP_MAX_AGE_DAYS = max(1.0, _m6_float("AEGIS_RETENTION_BACKUP_MAX_AGE_DAYS", 30.0))
_FROZEN_ENV = os.getenv("AEGIS_FROZEN_EVIDENCE_PATH", "").strip()
FROZEN_EVIDENCE_PATH = str(Path(_FROZEN_ENV).expanduser()) if _FROZEN_ENV else ""

for p in (PATHS["feeds_cache"], PATHS["reports"], PATHS["sessions"],
          PATHS["source_scans"], PATHS["artifacts"], SCAN_WORKDIR):
    p.mkdir(parents=True, exist_ok=True)

LLM_PROVIDER = os.getenv("AEGIS_LLM_PROVIDER", "ollama").strip().lower()
LLM_BASE_URL = os.getenv("AEGIS_LLM_BASE_URL", "").rstrip("/")
LLM_API_KEY = os.getenv("AEGIS_LLM_API_KEY", "").strip()
LLM_MODEL = os.getenv("AEGIS_LLM_MODEL", "llama3.2")
LLM_TEMPERATURE = float(os.getenv("AEGIS_LLM_TEMPERATURE", "0.3"))

# Interactive assistant reply budget (AEGIS_LLM_INTERACTIVE_MAX_TOKENS, default 256):
# ONE deployment setting for the provider's practical per-request output allowance,
# applied to BOTH interactive assistant paths - pre-session/general conversation
# (_llm_answer_conversational) and bound-assessment grounded Q&A (_llm_answer).
# Long-form generation (reports, personas, compliance, attack paths, risk/remediation
# artifacts) keeps its own larger budgets and is NOT limited by this value. Parsed
# leniently like the other integer settings; out-of-range values fall back to 256.
try:
    LLM_INTERACTIVE_MAX_TOKENS = int(os.getenv("AEGIS_LLM_INTERACTIVE_MAX_TOKENS", "256"))
except ValueError:
    LLM_INTERACTIVE_MAX_TOKENS = 256
if not (8 <= LLM_INTERACTIVE_MAX_TOKENS <= 1024):
    LLM_INTERACTIVE_MAX_TOKENS = 256

if LLM_PROVIDER == "ollama":
    LLM_BASE_URL = LLM_BASE_URL or "http://localhost:11434/v1"
elif not LLM_BASE_URL:
    LLM_BASE_URL = "https://api.openai.com/v1"
FEED_CACHE_TTL = int(os.getenv("AEGIS_FEED_CACHE_TTL", "3600"))

# Phase 11 — CONTINUOUS SECURITY INTELLIGENCE (CAP-EXV-CTI). External
# intelligence (NVD/CISA-KEV) is a relevance-HYPOTHESIS surface, never an
# automatic local finding (TRUTH-3, XDOM-011). DEFAULT OFF per RISK-016
# (validated intelligence features default off in deployment) and RISK-011
# (operator-opt-in feed egress, no auto-fetch): with this off, the legacy scan
# does NOT fetch feed endpoints and feed documents are never rendered.
FEATURE_CTI = _parse_feature_flag("AEGIS_FEATURE_CTI", False)

FEATURE_SSE = _parse_feature_flag("AEGIS_FEATURE_SSE", True)
FEATURE_WORKSPACE = _parse_feature_flag("AEGIS_FEATURE_WORKSPACE", True)

# GAP-I-001 deployment posture: meta-flag to enable OR-2 intelligence layer.
# When ON, enables the validated OR-2 intelligence features (investigate, proof,
# visual, cases, engagement, report composition, renderer). This flips the
# DEFAULT-OFF posture to ON for production deployments that require the
# intelligence layer. Operator controls the posture via AEGIS_DEPLOYMENT_POSTURE.
FEATURE_DEPLOYMENT_POSTURE = _parse_feature_flag("AEGIS_DEPLOYMENT_POSTURE", False)

FEATURE_INVESTIGATE = _parse_feature_flag("AEGIS_FEATURE_INVESTIGATE", FEATURE_DEPLOYMENT_POSTURE)
# CR4 AI planning (docs/specs/planning_contract_v1.md): the `plan` intent + `planning`
# capability, plan.* events, data["plan"], plan.js and the consent decision endpoint.
# Default off (proposal §13): the CR3 workspace stays byte-identical with it off.
FEATURE_PLAN = os.getenv("AEGIS_FEATURE_PLAN", "false").strip().lower() in ("1", "true", "yes", "on")

# CR4-B multi-agent collaboration (docs/specs/participant_contract_v1.md): participant
# registry, additive `author` on the conversation surface, the `delegate` intent +
# endpoint, and the author chip. Default off (contract §13): participant endpoints 404,
# `author` defaults to aegis everywhere, and the CR4 workspace stays byte-identical.
# Decoupled from FEATURE_PLAN and prefs.autopilot (proposal D8).
FEATURE_AGENTS = os.getenv("AEGIS_FEATURE_AGENTS", "false").strip().lower() in ("1", "true", "yes", "on")

# CR4-C remediation workflow (docs/specs/remediation_contract_v1.md): tracked per-finding
# work-items in the additive `session.data["remediation"]` slice, exact-match Fix-KB
# provenance, proof-only `verified`, the `remediation` specialist participant, and the
# remediation board artifact. Default off (contract §13): `fix`/`verify` are byte-identical
# to pre-CR4-C, the board is not offered, and the `remediation` participant record is inert.
# Independent of FEATURE_AGENTS/FEATURE_PLAN (proposal D6).
FEATURE_REMEDIATE = os.getenv("AEGIS_FEATURE_REMEDIATE", "false").strip().lower() in ("1", "true", "yes", "on")

# OR-2B1 execution-proof ledger (docs/specs/proof_contract_v1.md): additive, session-scoped
# proof records for HTTP exchanges and command executions (sanitized at capture - secrets
# redacted, excerpts bounded) linked to their TestRecord/ResultRecord/evidence. Default off
# (contract §24): additive persistence works regardless; only the read/resolve API surface
# is gated. Independent of FEATURE_INVESTIGATE.
FEATURE_PROOF = _parse_feature_flag("AEGIS_FEATURE_PROOF", FEATURE_DEPLOYMENT_POSTURE)

# OR-2B2 visual evidence (docs/specs/visual_evidence_contract_v1.md): additive,
# session-scoped visual evidence records with client-safe provenance closure and
# deterministic redaction/derivative artifacts. Default off (contract §26): additive
# persistence works regardless; only the metadata/image API surface is gated.
# Independent of FEATURE_INVESTIGATE/FEATURE_PROOF.
FEATURE_VISUAL = _parse_feature_flag("AEGIS_FEATURE_VISUAL", FEATURE_DEPLOYMENT_POSTURE)

# OR-2C finding case files (aegis/intel/casefile.py): deterministic, per-finding
# client-intelligence objects assembled by exact-ref closure over the evidence /
# investigation / proof / visual ledgers plus fix/remediation/artifact infrastructure.
# Pure derivation-on-read (build_case/build_cases persist nothing). Default off: the
# case-file read API surface is gated. Independent of FEATURE_INVESTIGATE/PROOF/VISUAL.
FEATURE_CASES = _parse_feature_flag("AEGIS_FEATURE_CASES", FEATURE_DEPLOYMENT_POSTURE)

# OR-2D engagement intelligence (aegis/intel/engagement.py): one deterministic,
# client-safe, engagement-level intelligence model per session, assembled by connecting
# the per-finding case files (OR-2C) plus exact client-safe provenance beneath them.
# Pure derivation-on-read (build_engagement persists nothing). Default off: the
# engagement read API surface is gated. Independent of FEATURE_CASES.
FEATURE_ENGAGEMENT = _parse_feature_flag("AEGIS_FEATURE_ENGAGEMENT", FEATURE_DEPLOYMENT_POSTURE)

# OR-2E report composition (aegis/reporting/composition.py): deterministic, renderer-neutral
# report composition model assembled over the frozen engagement intelligence (OR-2D) plus the
# sealed per-finding case files (OR-2C). Pure derivation-on-read; the composition/report read
# API surface is gated. Default off. Independent of FEATURE_ENGAGEMENT/FEATURE_CASES.
FEATURE_REPORT_COMPOSITION = _parse_feature_flag("AEGIS_FEATURE_REPORT_COMPOSITION", FEATURE_DEPLOYMENT_POSTURE)

# OR-2F premium PDF renderer (aegis/rendering/): renders the frozen ReportComposition
# (OR-2E) into a deterministic, evidence-first client PDF. The renderer is presentation-only:
# it decides layout/typography/page breaks/hierarchy/evidence presentation/branding, NEVER
# severity/priority/posture/exploitability/root cause/attack path/verification/negative
# intelligence/remediation order/claim strength. Default off. Independent of
# FEATURE_REPORT_COMPOSITION.
FEATURE_REPORT_RENDERER = _parse_feature_flag("AEGIS_FEATURE_REPORT_RENDERER", FEATURE_DEPLOYMENT_POSTURE)

# Test-only control channel for the E2E journeys (cr3_investigation_journey.mjs).
# Off by default; never active in production. When on, exposes a guarded endpoint that
# drives the REAL Session.emit_data pipeline (deterministic fresh findings/attack) so the
# journey can observe live freshness transitions without a real engine.
E2E_CONTROL = os.getenv("AEGIS_E2E_CONTROL", "false").strip().lower() in ("1", "true", "yes", "on")

# PR-SEC-01 target authorization (docs/specs/target_authorization_contract_v1.md):
# single choke-point target validation. Enforcement blocks denied targets at every entry
# gate; record-only (the development default) never blocks - demo behavior stays
# byte-identical - but still records the authorization decision on every assessment.
# Production forces enforcement on; AEGIS_ALLOW_AUTHORIZED_TARGETS_ONLY=true opts in from
# any environment (previously declared at .env.example:15 but never read - now binding).
AEGIS_ENV = os.getenv("AEGIS_ENV", "development").strip().lower()
ALLOW_AUTHORIZED_TARGETS_ONLY = os.getenv(
    "AEGIS_ALLOW_AUTHORIZED_TARGETS_ONLY", "").strip().lower() in ("1", "true", "yes", "on")
ALLOWED_TARGETS = [t.strip() for t in os.getenv("AEGIS_ALLOWED_TARGETS", "").split(",")
                   if t.strip()]
ALLOWED_PORTS = tuple(int(p) for p in
                      os.getenv("AEGIS_ALLOWED_PORTS", "80,443").split(",")
                      if p.strip().isdigit()) or (80, 443)
TARGET_ENFORCEMENT = AEGIS_ENV == "production" or ALLOW_AUTHORIZED_TARGETS_ONLY

# Capability Fabric gate defaults (aegis/fabric/gate.py). Frozen, additive:
# the default posture keeps the legacy httpx probe authoritative while the
# Fabric pipeline records an honest envelope fact. Flipping the ceiling/ownership
# moves OP-FINGERPRINT-HTTP-PROBE through the Fabric provider path. Values are
# read per request (config changes affect subsequent requests only) and mirror
# the vocabulary in aegis/fabric/resolve.py.
FABRIC_CEILING = os.getenv("AEGIS_FABRIC_CEILING", "shadow_import").strip().upper() or "SHADOW_IMPORT"
FABRIC_OWNERSHIP = os.getenv("AEGIS_FABRIC_OWNERSHIP", "legacy").strip().upper() or "LEGACY"

# PR-SEC-02 authentication + session ownership (docs/specs/auth_session_ownership_contract_v1.md):
# static API keys (comma-separated) + the opt-in authn flag. Enforcement requires a valid
# key from ANY peer address (strict - no loopback auto-trust) and is forced on by
# production. Empty key set under enforcement is fail-closed: every protected request 401.
API_KEYS = [k.strip() for k in os.getenv("AEGIS_API_KEYS", "").split(",") if k.strip()]
AUTH = os.getenv("AEGIS_AUTH", "").strip().lower() in ("1", "true", "yes", "on")
AUTH_ENFORCEMENT = AUTH or AEGIS_ENV == "production"

# P3-01 browser authentication: the API remains header-key based. The browser exchanges
# an operator-supplied API key once for a short-lived, HttpOnly, SameSite cookie session
# and a CSRF token. The API key is never stored in browser storage. The signing secret is
# derived from the active key set unless AEGIS_BROWSER_SESSION_SECRET is configured (for
# multi-worker deployments), so rotating a key invalidates outstanding browser sessions.
BROWSER_SESSION_COOKIE = (os.getenv("AEGIS_BROWSER_SESSION_COOKIE", "aegis_session")
                          .strip() or "aegis_session")
BROWSER_SESSION_SECRET = os.getenv("AEGIS_BROWSER_SESSION_SECRET", "").strip()
try:
    BROWSER_SESSION_TTL_S = int(os.getenv("AEGIS_BROWSER_SESSION_TTL_S", "28800"))
except ValueError:
    BROWSER_SESSION_TTL_S = 28800

# WP-07 secret-at-rest backend. Windows DPAPI is the supported OS-backed default.
# Plaintext is an explicit development / non-Windows fallback and is REFUSED in
# production by aegis.local_agent.secretstore.resolve_protector(). There is no
# KMS/HSM provider in this release; do not describe the backend as hardware-backed.
AGENT_SECRET_BACKEND = (os.getenv("AEGIS_AGENT_SECRET_BACKEND", "dpapi").strip().lower()
                        or "dpapi")
AGENT_SECRET_SCOPE = (os.getenv("AEGIS_AGENT_SECRET_SCOPE", "user").strip().lower()
                      or "user")

# PR-SEC-04 abuse controls (docs/specs/abuse_rate_limit_contract_v1.md): optional
# request-rate + concurrency limiting at the HTTP edge. Opt-in via AEGIS_RATE_LIMIT;
# production forces it on. When off, the limiter is inert and the request path is
# byte-identical (Apple Rule). Rate values are "count/window_s" strings; the limiter
# fails fast on an unparseable value. The proxy-trust seam (AEGIS_TRUST_PROXY_HEADERS)
# is explicitly a PR-SEC-08 deployment decision, off by default.
RATE_LIMIT = os.getenv("AEGIS_RATE_LIMIT", "").strip().lower() in ("1", "true", "yes", "on")
RATE_LIMIT_ENFORCEMENT = RATE_LIMIT or AEGIS_ENV == "production"
TRUST_PROXY_HEADERS = os.getenv(
    "AEGIS_TRUST_PROXY_HEADERS", "").strip().lower() in ("1", "true", "yes", "on")
# F1-05: X-Forwarded-For is honored only from these immediate peers (exact IPs or
# CIDRs). Empty means proxy headers are never authoritative, even if the boolean is on.
TRUST_PROXY_PEERS = tuple(
    p.strip() for p in os.getenv("AEGIS_TRUST_PROXY_PEERS", "").split(",") if p.strip())
try:
    RL_BUCKET_CAP = int(os.getenv("AEGIS_RL_BUCKET_CAP", "4096"))
except ValueError:
    RL_BUCKET_CAP = 4096
RL_AUTHFAIL_RATE = os.getenv("AEGIS_RL_AUTHFAIL_RATE", "15/60").strip()
RL_SCAN_RATE = os.getenv("AEGIS_RL_SCAN_RATE", "3/60").strip()
RL_TURN_RATE = os.getenv("AEGIS_RL_TURN_RATE", "12/60").strip()
RL_CHAT_RATE = os.getenv("AEGIS_RL_CHAT_RATE", "10/60").strip()
RL_REPORT_RATE = os.getenv("AEGIS_RL_REPORT_RATE", "6/60").strip()
RL_INTENT_RATE = os.getenv("AEGIS_RL_INTENT_RATE", "20/60").strip()
RL_READ_RATE = os.getenv("AEGIS_RL_READ_RATE", "300/60").strip()
RL_DEFAULT_RATE = os.getenv("AEGIS_RL_DEFAULT_RATE", "120/60").strip()
try:
    RL_CONCURRENT_SCANS = int(os.getenv("AEGIS_RL_CONCURRENT_SCANS", "2"))
except ValueError:
    RL_CONCURRENT_SCANS = 2
try:
    RL_CONCURRENT_STREAMS = int(os.getenv("AEGIS_RL_CONCURRENT_STREAMS", "32"))
except ValueError:
    RL_CONCURRENT_STREAMS = 32
try:
    RL_CONCURRENT_STREAMS_PER_IDENTITY = int(
        os.getenv("AEGIS_RL_CONCURRENT_STREAMS_PER_IDENTITY", "8"))
except ValueError:
    RL_CONCURRENT_STREAMS_PER_IDENTITY = 8
try:
    RL_CONCURRENCY_RETRY_AFTER = int(
        os.getenv("AEGIS_RL_CONCURRENCY_RETRY_AFTER", "5"))
except ValueError:
    RL_CONCURRENCY_RETRY_AFTER = 5

# PR-SEC-05 execution isolation / TOCTOU closure
# (docs/specs/execution_isolation_contract_v1.md): resolve DNS once at gate, pin the
# connection to the validated IP. Production forces enforcement on; development defaults
# to record-only (Apple Rule: code runs but never blocks, demo is byte-identical).
TARGET_ENFORCEMENT = AEGIS_ENV == "production" or ALLOW_AUTHORIZED_TARGETS_ONLY
EXECUTION_ISOLATION = os.getenv(
    "AEGIS_EXECUTION_ISOLATION", "").strip().lower() in ("1", "true", "yes", "on")
EXECUTION_ISOLATION_ENFORCEMENT = EXECUTION_ISOLATION or AEGIS_ENV == "production"
try:
    REDIRECT_MAX_HOPS = int(os.getenv("AEGIS_REDIRECT_MAX_HOPS", "10"))
except ValueError:
    REDIRECT_MAX_HOPS = 10

# WP-03: an explicitly configured target proxy is a misconfiguration because the
# proxy path was never implemented. Unset/empty remains the supported direct-connect
# posture; the runtime refuses a configured value instead of silently ignoring it.
TARGET_PROXY = os.getenv("AEGIS_TARGET_PROXY", "").strip() or None

# WP-03 TLS posture. Verification defaults on in every environment. The only
# opt-out is an explicit development-only flag and it is observable through
# TARGET_TLS_INSECURE_EXPLICIT. Production or enforced execution always refuses it.
_TARGET_TLS_VERIFY_RAW = os.getenv("AEGIS_TARGET_TLS_VERIFY", "true").strip().lower()
TARGET_TLS_VERIFY = _TARGET_TLS_VERIFY_RAW not in ("0", "false", "no", "off")
TARGET_TLS_INSECURE_EXPLICIT = not TARGET_TLS_VERIFY
TARGET_CA_BUNDLE = os.getenv("AEGIS_TARGET_CA_BUNDLE", "").strip() or None

# WP-03 DeepScanner fallback: never automatic. A plain unpinned session may only be
# requested explicitly in development; production refuses even the request itself.
DEEPSCAN_UNPINNED_FALLBACK_CONFIGURED = os.getenv(
    "AEGIS_ALLOW_UNPINNED_DEEPSCAN", "").strip().lower() in ("1", "true", "yes", "on")
DEEPSCAN_UNPINNED_DEV_FALLBACK = (
    AEGIS_ENV != "production" and DEEPSCAN_UNPINNED_FALLBACK_CONFIGURED)

# PR-SEC-06 RBAC / authorization roles (docs/specs/rbac_contract_v1.md):
# role-based access control layered on top of SEC-02 identity + ownership.
# Opt-in via AEGIS_RBAC; production forces it on. When off, all permissions granted
# and the request path is byte-identical (Apple Rule). Roles are declared in the
# secrets file; unlisted keys default to viewer (least privilege).
RBAC = os.getenv("AEGIS_RBAC", "").strip().lower() in ("1", "true", "yes", "on")
RBAC_ENFORCEMENT = RBAC or AEGIS_ENV == "production"

# Request-time tenancy role consistency. Production forces it on; operators can opt in
# from any environment with AEGIS_TENANCY_RUNTIME_ENFORCEMENT=true. A mismatch between
# the server-resolved membership role and the current secrets-file role fails closed at
# 403 before the handler runs. Development remains off by default (Apple Rule).
TENANCY_RUNTIME_ENFORCEMENT = (
    AEGIS_ENV == "production"
    or os.getenv("AEGIS_TENANCY_RUNTIME_ENFORCEMENT", "").strip().lower()
    in ("1", "true", "yes", "on")
)

# PR-SEC-03 secrets/rotation (docs/specs/secrets_rotation_contract_v1.md): optional
# operator-managed JSON secrets file enabling hot rotation. When unset, the runtime is
# env/.env-only and byte-identical to PR-SEC-02 (Apple Rule). Values are the operator's
# own; AEGIS never writes to the file and never persists raw secrets.
SECRETS_FILE = os.getenv("AEGIS_SECRETS_FILE", "").strip() or None
try:
    SECRETS_RELOAD_S = float(os.getenv("AEGIS_SECRETS_RELOAD_S", "2").strip())
except ValueError:
    SECRETS_RELOAD_S = 2.0

# Live-session tolerance for the SSE transport: a stream for a done/error session stays
# open this many seconds after the last event before the terminal frame is sent. A later
# turn (composer/explain) or a control emit within the window streams live without the
# client racing a reconnect. The client resumes from the last sequence after terminal.
SSE_DONE_IDLE_S = float(os.getenv("AEGIS_SSE_DONE_IDLE_S", "30"))

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# PR-SEC-08 deployment hardening (docs/specs/deployment_hardening_contract_v1.md):
# env-driven host/port binding (D-02), single-worker enforcement (D-01), CORS
# policy (D-06), and trusted-proxy hop count (D-07). All defaults preserve the
# existing demo behavior (Apple Rule).
BIND_HOST = os.getenv("AEGIS_BIND_HOST", "127.0.0.1").strip()
try:
    BIND_PORT = int(os.getenv("AEGIS_BIND_PORT", "8000").strip())
except ValueError:
    BIND_PORT = 8000
try:
    WORKERS = int(os.getenv("AEGIS_WORKERS", "1").strip())
except ValueError:
    WORKERS = 1

CORS_ORIGINS = os.getenv("AEGIS_CORS_ORIGINS", "").strip()
try:
    TRUST_PROXY_COUNT = int(os.getenv("AEGIS_TRUST_PROXY_COUNT", "1").strip())
except ValueError:
    TRUST_PROXY_COUNT = 1

DVWA_USER = os.getenv("AEGIS_DVWA_USER", "").strip()
DVWA_PASS = os.getenv("AEGIS_DVWA_PASS", "").strip()

# PR-6 observability (docs/specs/observability_contract_v1.md, OBS-8): env-scoped,
# additive, all defaults = today's behavior. Parsed leniently — an invalid value is
# recorded as `config.invalid` (once logging is configured) and replaced by a safe
# default; the process still starts. No hard config validation (that is PR-3).
PR6_RAW = {
    "AEGIS_LOG_LEVEL": os.getenv("AEGIS_LOG_LEVEL", "").strip(),
    "AEGIS_LOG_FORMAT": os.getenv("AEGIS_LOG_FORMAT", "").strip(),
    "AEGIS_LOG_FILE": os.getenv("AEGIS_LOG_FILE", "").strip(),
    "AEGIS_LOG_MAX_BYTES": os.getenv("AEGIS_LOG_MAX_BYTES", "").strip(),
    "AEGIS_LOG_BACKUP_COUNT": os.getenv("AEGIS_LOG_BACKUP_COUNT", "").strip(),
    "AEGIS_ALERT_ROUTES": os.getenv("AEGIS_ALERT_ROUTES", "").strip(),
    "AEGIS_ALERT_WINDOW_S": os.getenv("AEGIS_ALERT_WINDOW_S", "").strip(),
    "AEGIS_HEALTH_DEPS": os.getenv("AEGIS_HEALTH_DEPS", "").strip(),
}

_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
LOG_LEVEL = PR6_RAW["AEGIS_LOG_LEVEL"].upper() or "INFO"
if LOG_LEVEL not in _LOG_LEVELS:
    LOG_LEVEL = "INFO"

LOG_FORMAT = PR6_RAW["AEGIS_LOG_FORMAT"].lower() or "text"
if LOG_FORMAT not in ("text", "json"):
    LOG_FORMAT = "text"

# AEGIS_LOG_FILE must live outside DATA_DIR (OBS-7: logging creates no durable
# artifacts inside the product store). A path under DATA_DIR is refused + defaulted.
_LOG_FILE_RAW = PR6_RAW["AEGIS_LOG_FILE"]
if _LOG_FILE_RAW:
    _log_file_path = Path(_LOG_FILE_RAW).expanduser()
    if _log_file_path.resolve().is_relative_to(DATA_DIR.resolve()):
        LOG_FILE = None
    else:
        LOG_FILE = str(_log_file_path)
else:
    LOG_FILE = None


def _parse_log_int(raw, default):
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return default, False
    return (value, True) if value > 0 else (default, False)


LOG_MAX_BYTES, _log_max_valid = _parse_log_int(
    PR6_RAW["AEGIS_LOG_MAX_BYTES"] or 10 * 1024 * 1024, 10 * 1024 * 1024)
LOG_BACKUP_COUNT, _log_backup_valid = _parse_log_int(
    PR6_RAW["AEGIS_LOG_BACKUP_COUNT"] or 3, 3)

ALERT_ROUTES = PR6_RAW["AEGIS_ALERT_ROUTES"] or None


def _parse_window(raw):
    try:
        return float(raw)
    except (TypeError, ValueError):
        return None


_window = _parse_window(PR6_RAW["AEGIS_ALERT_WINDOW_S"])
ALERT_WINDOW_S = _window if _window is not None and _window >= 0 else 60.0

_HEALTH_ACTIVE = ("active", "on", "true", "1", "yes")
_health_raw = PR6_RAW["AEGIS_HEALTH_DEPS"].lower() or "passive"
HEALTH_DEPS_ACTIVE = _health_raw in _HEALTH_ACTIVE

PR6_INVALID = []
if PR6_RAW["AEGIS_LOG_LEVEL"] and PR6_RAW["AEGIS_LOG_LEVEL"].upper() not in _LOG_LEVELS:
    PR6_INVALID.append(("AEGIS_LOG_LEVEL", PR6_RAW["AEGIS_LOG_LEVEL"]))
if PR6_RAW["AEGIS_LOG_FORMAT"] and PR6_RAW["AEGIS_LOG_FORMAT"].lower() not in ("text", "json"):
    PR6_INVALID.append(("AEGIS_LOG_FORMAT", PR6_RAW["AEGIS_LOG_FORMAT"]))
if _LOG_FILE_RAW and LOG_FILE is None:
    PR6_INVALID.append(("AEGIS_LOG_FILE", _LOG_FILE_RAW))
if PR6_RAW["AEGIS_LOG_MAX_BYTES"] and not _log_max_valid:
    PR6_INVALID.append(("AEGIS_LOG_MAX_BYTES", PR6_RAW["AEGIS_LOG_MAX_BYTES"]))
if PR6_RAW["AEGIS_LOG_BACKUP_COUNT"] and not _log_backup_valid:
    PR6_INVALID.append(("AEGIS_LOG_BACKUP_COUNT", PR6_RAW["AEGIS_LOG_BACKUP_COUNT"]))
if PR6_RAW["AEGIS_ALERT_WINDOW_S"] and (_window is None or _window < 0):
    PR6_INVALID.append(("AEGIS_ALERT_WINDOW_S", PR6_RAW["AEGIS_ALERT_WINDOW_S"]))
if _health_raw not in ("passive",) and _health_raw not in _HEALTH_ACTIVE:
    PR6_INVALID.append(("AEGIS_HEALTH_DEPS", PR6_RAW["AEGIS_HEALTH_DEPS"]))

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def resolve(path_key):
    return str(PATHS[path_key])
