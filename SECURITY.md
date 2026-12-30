# Security Policy & Responsible Use

## Authorized Testing Only
AEGIS is a defensive security engineering, telemetry, and vulnerability-assessment workbench. You must operate AEGIS **only against systems, applications, and environments that you own or have explicit written authorization to assess**.

- AEGIS does not auto-download attack binaries (`nuclei`, `sqlmap`, `ffuf`) or third-party exploitation toolkits.
- Target authorization enforcement (`AEGIS_TARGET_ENFORCEMENT=1` + explicit allowlists in `AEGIS_ALLOWED_TARGETS`) denies outbound scans unless explicitly authorized in production mode.
- Fail-closed defaults apply to production secrets (`AEGIS_SECRETS_FILE`), RBAC (`AEGIS_RBAC_ENFORCEMENT`), authentication (`AEGIS_AUTH_ENFORCEMENT`), and pre-egress LLM secret scrubbing.

## Privacy & Local-First AI Posture
- AEGIS avoids external LLM egress by default and scrubs known credential/secret patterns before dispatching configured chat completions.
- When no local Ollama instance or configured provider is reachable, AEGIS operates deterministically in offline fallback mode without fabricating findings or remediation steps.

## Honest Engineering Posture & Limitations (Release Candidate)
AEGIS is currently an **Internal Engineering / Public Review Release Candidate (Classification C / Level 1)**:
- **Application-level confinement only**: Target SSRF pinning, path traversal checks, and subprocess argv/cwd validation operate inside the Python application boundary.
- **OS-level host containment unverified**: Host/OS-level process sandboxing, outbound OS firewall policy, and service-account isolation remain out of scope for uncontained single-host runs.
- **Independent security audit not performed**: Treat AEGIS as a supervised security workstation tool rather than a multi-tenant internet-exposed SaaS platform.

## Reporting a Vulnerability
If you discover a security defect in AEGIS itself:
1. Do **not** post live credentials, private infrastructure targets, or exploit payloads in public issues.
2. Report privately to the repository maintainers or open a minimal advisory via GitHub Security Advisories if enabled.
3. Include affected module/route, reproduction steps with synthetic loopback fixtures, expected vs. actual security boundary behavior, and environment configuration.
