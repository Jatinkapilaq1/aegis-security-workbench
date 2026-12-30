import json
from pathlib import Path

from config import settings
from aegis import ui
from aegis.intel import engines
from aegis.security import execution as exec_control


class NucleiExecutionError(RuntimeError):
    """The verification engine ran but did not produce a trustworthy result.

    Timeout, launch failure and a non-zero exit are NOT equivalent to "zero findings":
    callers must report the re-scan as failed, never as all-clear.
    """


def run_nuclei(url, tags=None, severity=None, timeout=300):
    nuclei = settings.PATHS.get("nuclei")
    if not nuclei:
        ui.warn("Nuclei engine not found — skipping active scan.")
        return []
    nuclei = Path(nuclei)
    if not nuclei.exists():
        ui.warn("Nuclei engine not found — skipping active scan.")
        return []

    # WP-03: authorize the verify/scan target before launching the engine, and use
    # the documented Nuclei redirect/local-network/OAST restrictions.
    pinned = exec_control.authorize_engine_targets([url])
    workdir = settings.SCAN_WORKDIR / "nuclei_verify"
    workdir.mkdir(parents=True, exist_ok=True)

    cmd = [
        str(nuclei),
        "-u", url,
        "-ud", str(settings.PATHS["templates"]),
        "-jsonl",
        "-no-color",
        "-silent",
        "-nc",
        "-duc",
        "-dr", "-lna", "-ni", "-auth=false",
    ]
    if tags:
        cmd += ["-tags", ",".join(tags)]
    if severity:
        cmd += ["-severity", ",".join(severity)]
    exec_control.validate_engine_argv(cmd, "nuclei", nuclei)

    with exec_control.engine_dns_proxy(pinned) as proxy_env:
        env = exec_control.safe_subprocess_env({
            "NUCLEI_CONFIG_DIR": str(settings.PATHS["nuclei_cache"]),
            "NUCLEI_CACHE_DIR": str(settings.PATHS["nuclei_cache"]),
            "NUCLEI_TEMPLATES": str(settings.PATHS["templates"]),
        }, proxy=proxy_env)
        cwd = exec_control.safe_subprocess_cwd(workdir)

        ui.info("Launching Nuclei engine (this is the live probe phase)...")
        # Phase 3: the verification re-scan uses the SAME fail-closed contained
        # launcher as the primary engines. No direct subprocess.run and no
        # uncontained fallback exists here.
        engines._clear_run("Nuclei")
        proc = engines._run(cmd, timeout=timeout, env=env, cwd=cwd)

    if proc is None:
        # A timeout, cancellation, containment failure, invalid environment or
        # non-zero exit is NEVER represented as an empty finding list.
        reason = engines._failure_status("Nuclei")
        info = engines._LAST_RUN.get(engines._last_run_key("Nuclei")) or {}
        detail = str(info.get("error") or "").strip()
        message = f"nuclei did not complete: {reason}"
        if detail:
            message = f"{message}: {detail}"
        ui.warn(f"Nuclei failed: {reason}")
        raise NucleiExecutionError(message)

    lines = [ln for ln in (proc.stdout or "").splitlines() if ln.strip()]
    findings = []
    for line in lines:
        try:
            raw = json.loads(line)
        except json.JSONDecodeError:
            continue
        findings.append(normalize_finding(raw))
    return findings


def normalize_finding(raw):
    info = raw.get("info", {})
    return {
        "template_id": raw.get("template-id"),
        "name": info.get("name"),
        "severity": info.get("severity", "info"),
        "matched_at": raw.get("matched-at"),
        "info": info.get("description", ""),
        "tags": info.get("tags", []),
        "source": "Nuclei",
        "exploited": False,
        "reference": info.get("reference", [])[:3],
    }
