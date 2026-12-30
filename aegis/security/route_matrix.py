"""Runtime route/resource authorization matrix for AEGIS.

This module is a documentation + coverage tool: it maps every route registered on
the FastAPI application (including FastAPI's default docs routes and the static
mount) to the resource-authorization policy that was established by the security
audit. It performs no authorization itself and reads no product data stores.

Import-cycle safety: the application is imported from :mod:`aegis.web.server`
*lazily*, inside ``_resolve_app()``, and every public function accepts an
``app=`` argument.  Importing this module therefore never imports the server.

CLI::

    python -m aegis.security.route_matrix
"""
from __future__ import annotations

import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

__all__ = [
    "EXPECTED_PENDING",
    "POLICY_FIELDS",
    "ROUTE_POLICY",
    "has_negative_test_reference",
    "pending_routes",
    "render_markdown",
    "runtime_routes",
    "validate_coverage",
]

POLICY_FIELDS: Tuple[str, ...] = (
    "path",
    "methods",
    "auth",
    "org_context",
    "parent_resource",
    "permission",
    "ownership_fields",
    "response_class",
    "negative_test",
)

# Routes that are fully specified in ROUTE_POLICY but not yet registered in the
# runtime app.  The Local Agent routes were added in this campaign, so the set is
# intentionally empty; it remains as a guard for any future staged route addition.
EXPECTED_PENDING: frozenset = frozenset()


def _policy(path, methods, auth, org_context, parent_resource, permission,
            ownership_fields, response_class, negative_test) -> Dict[str, Any]:
    """Build a policy record with exactly the documented POLICY_FIELDS."""
    return {
        "path": path,
        "methods": tuple(m.strip() for m in methods.split(",") if m.strip()),
        "auth": auth,
        "org_context": org_context,
        "parent_resource": parent_resource,
        "permission": permission,
        "ownership_fields": ownership_fields,
        "response_class": response_class,
        "negative_test": negative_test,
    }


# Complete metadata from the prior audit.  The three docs-only routes whose raw
# audit note was just "public-by-design" now carry an explicit reference to this
# module's exemption assertions so that *every* policy has a negative-test/
# control reference (as required by validate_coverage()).
ROUTE_POLICY: Dict[str, Dict[str, Any]] = {
    # --- FastAPI default docs routes ---------------------------------------
    "openapi": _policy(
        "/openapi.json", "GET,HEAD", "public docs", "none", "none", "none", "none",
        "PUBLIC-DOCS",
        "public-by-design; tests/test_security_route_matrix.py (assert exempt)",
    ),
    "swagger_ui_html": _policy(
        "/docs", "GET,HEAD", "public docs", "none", "none", "none", "none",
        "PUBLIC-DOCS",
        "public-by-design; tests/test_security_route_matrix.py (assert exempt)",
    ),
    "swagger_ui_redirect": _policy(
        "/docs/oauth2-redirect", "GET,HEAD", "public docs", "none", "none", "none",
        "none", "PUBLIC-DOCS",
        "public-by-design; tests/test_security_route_matrix.py (assert exempt)",
    ),
    "redoc_html": _policy(
        "/redoc", "GET,HEAD", "public docs", "none", "none", "none", "none",
        "PUBLIC-DOCS",
        "public-by-design; tests/test_security_route_matrix.py (assert exempt)",
    ),

    # --- Public static / health / aggregate surfaces -----------------------
    "index": _policy(
        "/", "GET,HEAD", "public static", "none", "none", "none", "none",
        "PUBLIC-STATIC",
        "tests/test_auth_api.py::test_a06_static_frontend_open_without_key",
    ),
    "setup_help": _policy(
        "/setup", "GET,HEAD", "public static", "none", "none", "none", "none",
        "PUBLIC-STATIC",
        "tests/test_v031_setup_cta_and_report_label.py::TestSetupCtaDestination::test_setup_destination_is_served",
    ),
    "favicon": _policy(
        "/favicon.ico", "GET,HEAD", "public static", "none", "none", "none", "none",
        "PUBLIC-STATIC",
        "public-by-design; tests/test_security_route_matrix.py (assert exempt)",
    ),
    "health": _policy(
        "/api/health", "GET,HEAD", "public exempt", "none", "none", "none", "none",
        "PUBLIC-HEALTH",
        "tests/test_rbac_api.py::TestExemptRoutes::test_health_200_no_auth",
    ),
    "health_dependencies": _policy(
        "/api/health/dependencies", "GET,HEAD", "public exempt", "none", "none",
        "none", "none", "PUBLIC-INFRA",
        "tests/test_deployment_api.py::test_dependencies_503_when_storage_not_writable",
    ),
    "readiness": _policy(
        "/api/ready", "GET,HEAD", "public exempt", "none", "none",
        "none", "none", "PUBLIC-INFRA",
        "tests/test_final_ascent_remediations.py::test_readiness_endpoint_reports_storage_and_anchor",
    ),
    "metrics": _policy(
        "/api/metrics", "GET,HEAD", "public exempt", "none", "none", "none", "none",
        "PUBLIC-AGGREGATE",
        "tests/test_p0c_linked_resource_isolation.py::test_public_metrics_do_not_expose_session_ids",
    ),
    "client_metrics": _policy(
        "/api/metrics/client", "POST", "public exempt exact behavior", "none",
        "aggregate counter", "none", "session_id ignored", "PUBLIC-AGGREGATE",
        "tests/test_p0d_shared_state_isolation.py::test_public_metrics_remain_aggregate_only",
    ),
    "static": _policy(
        "/{path:path}", "MOUNT", "public static", "none", "static files", "none",
        "path", "PUBLIC-STATIC",
        "tests/test_auth_api.py::test_a06_static_frontend_open_without_key",
    ),

    # --- Browser authentication bootstrap (P3-01) ---------------------------
    # `/api/auth/session` is exempt from the credential gate because it is the login
    # endpoint itself (and logout revokes the cookie it is given). A cookie presented to
    # it is still resolved, and GET runs normal tenancy resolution. Login verifies the key
    # constant-time; the server-derived identity - never a client claim - becomes the
    # session subject. Unsafe cookie-authenticated calls elsewhere require CSRF.
    "auth_session_status": _policy(
        "/api/auth/session", "GET,HEAD", "login endpoint; cookie resolved if present",
        "org required when authenticated", "browser session", "none", "none",
        "AUTH-SESSION",
        "tests/test_p3_browser_auth.py::test_login_issues_httponly_cookie_and_csrf_without_echoing_key",
    ),
    "auth_session_login": _policy(
        "/api/auth/session", "POST", "login endpoint; key verified constant-time",
        "none (resolved by the subsequent status GET)", "browser session", "none",
        "api_key in body; identity server-derived", "AUTH-SESSION",
        "tests/test_p3_browser_auth.py::test_invalid_key_rejected_and_login_unavailable_without_enforcement",
    ),
    "auth_session_logout": _policy(
        "/api/auth/session", "DELETE", "exempt; revokes the presented cookie token",
        "none", "browser session", "none", "own cookie token", "AUTH-SESSION",
        "tests/test_p3_browser_auth.py::test_logout_revokes_token_and_clears_cookie",
    ),

    # --- Protected session / resource surfaces -----------------------------
    "create_session": _policy(
        "/api/sessions", "POST", "protected; org required", "org required",
        "new session", "scan", "target; owner/org ignored", "SESSION-META",
        "tests/test_p0b_org_session_isolation.py::test_same_org_reuses_and_client_org_spoof_is_ignored",
    ),
    "list_sessions": _policy(
        "/api/sessions", "GET,HEAD", "protected; owner+org filtered",
        "owner+org filtered", "session list", "read via ownership", "none",
        "SESSION-META",
        "tests/test_auth_api.py::test_o03_session_list_is_identity_scoped",
    ),
    "lookup": _policy(
        "/api/lookup", "GET,HEAD", "protected; owner+org filtered",
        "owner+org filtered", "session lookup", "read via ownership",
        "url host filter", "SESSION-META",
        "tests/test_auth_api.py::test_o07_lookup_foreign_session_not_matched",
    ),
    "context": _policy(
        "/api/context", "GET,HEAD", "protected; org required", "org required",
        "caller context", "read via ownership", "none", "SESSION-SENSITIVE",
        "tests/test_p0c_linked_resource_isolation.py::test_context_and_routing_never_bind_foreign_sessions",
    ),
    "capabilities": _policy(
        "/api/capabilities", "GET,HEAD", "protected; middleware org",
        "middleware org", "platform metadata", "none", "none", "PLATFORM-META",
        "public platform metadata; tests/test_security_route_matrix.py",
    ),
    "assess_pack": _policy(
        "/api/sessions/{sid}/packs/assessment", "POST", "protected; session+org",
        "session+org", "session pack claim", "read via ownership", "sid, pack fields",
        "CLIENT-SAFE",
        "tests/test_fabric_phase_15_security_pack_app_path.py::TestP1506PackReadEndpoint::test_ownership_is_enforced_and_reveals_no_existence",
    ),
    "update_prefs": _policy(
        "/api/context/prefs", "POST", "protected; org required", "org required",
        "prefs", "admin only for scope=org", "scope; owner/org ignored", "ORG-PREF",
        "tests/test_p0d_shared_state_isolation.py::test_api_user_prefs_do_not_leak_and_org_defaults_are_admin_only",
    ),
    "intent": _policy(
        "/api/intent", "POST", "protected; org required; session if supplied",
        "org required; session if supplied", "session/routing", "scan",
        "message, session_id, conversation_id", "CONTROL-ACK",
        "tests/test_auth_api.py::test_o12_intent_with_foreign_session_id_404",
    ),
    "turn": _policy(
        "/turn", "POST", "protected; org+session", "org+session", "session turn",
        "scan", "session_id, message, intent, slots", "CONTROL-ACK",
        "tests/test_rate_limit_api.py::test_ownership_404_precedes_turn_limiter",
    ),
    "stop": _policy(
        "/stop", "POST", "protected; session+org via session owner",
        "session+org via session owner", "session execution", "scan", "session_id",
        "CONTROL-ACK",
        "tests/test_auth_api.py::test_o04_o05_turn_and_stop_are_owned",
    ),
    "artifacts": _policy(
        "/api/artifacts", "GET,HEAD", "protected; owner+org filtered",
        "owner+org filtered", "artifact manifests", "read via ownership", "sid filter",
        "SESSION-META",
        "tests/test_p0c_linked_resource_isolation.py::test_artifact_indirect_refs_are_org_scoped",
    ),
    "artifact": _policy(
        "/api/artifacts/{aid}", "GET,HEAD", "protected; session via record",
        "session via record", "artifact file", "read", "aid",
        "FILE-BYTES",
        "tests/test_p0c_linked_resource_isolation.py::test_artifact_indirect_refs_are_org_scoped",
    ),
    "artifact_meta": _policy(
        "/api/artifacts/{aid}/meta", "GET,HEAD", "protected; session via record",
        "session via record", "artifact metadata/payload", "read", "aid",
        "SESSION-META",
        "tests/test_final_ascent_remediations.py::test_artifact_meta_contract_and_ownership",
    ),
    "list_alerts": _policy(
        "/api/alerts", "GET,HEAD", "protected; org required",
        "org required", "alert ledger", "read", "limit",
        "OBS-ALERTS",
        "tests/test_final_ascent_remediations.py::test_alerts_endpoints_require_auth_and_ack",
    ),
    "acknowledge_alert": _policy(
        "/api/alerts/{alert_id}/ack", "POST", "protected; org required",
        "org required", "alert record", "scan", "alert_id",
        "CONTROL-ACK",
        "tests/test_final_ascent_remediations.py::test_alerts_endpoints_require_auth_and_ack",
    ),
    "assistant": _policy(
        "/api/assistant", "GET,HEAD", "protected; middleware org", "middleware org",
        "greeting text", "none", "message", "PLATFORM-META",
        "platform text; tests/test_security_route_matrix.py",
    ),
    "participants_list": _policy(
        "/api/participants", "GET,HEAD", "protected; flag-gated", "middleware org",
        "participant registry", "none", "none", "PLATFORM-META",
        "tests/test_participant_api.py::test_participant_endpoints_404_with_flag_off",
    ),
    "participant_detail": _policy(
        "/api/participants/{pid}", "GET,HEAD", "protected; flag-gated",
        "middleware org", "participant record", "none", "pid", "PLATFORM-META",
        "tests/test_participant_api.py::test_delegate_unknown_participant_fails_closed",
    ),
    "delegate": _policy(
        "/api/participants/{pid}/delegate", "POST", "protected; org+session",
        "org+session", "session/participant capability", "scan",
        "pid, session_id, message, capability", "CONTROL-ACK",
        "tests/test_participant_api.py::test_delegate_out_of_record_capability_denied_before_any_handler",
    ),
    "get_plan": _policy(
        "/api/plans/{plan_id}", "GET,HEAD", "protected; plan->session",
        "plan->session", "plan", "read via ownership", "plan_id",
        "SESSION-SENSITIVE",
        "tests/test_auth_api.py::test_o11_plan_routes_owned",
    ),
    "get_session_plan": _policy(
        "/api/sessions/{sid}/plan", "GET,HEAD", "protected; session+org",
        "session+org", "session plan", "read via ownership", "sid",
        "SESSION-SENSITIVE",
        "tests/test_plan_api.py::test_plan_endpoints_gated_by_feature_flag",
    ),
    "decide_plan": _policy(
        "/api/plans/{plan_id}/decision", "POST", "protected; plan->session",
        "plan->session", "plan consent", "scan", "plan_id, decision, autopilot",
        "CONTROL-ACK",
        "tests/test_p0c_linked_resource_isolation.py::test_direct_linked_routes_deny_cross_org",
    ),
    "decide_plan_step": _policy(
        "/api/plans/{plan_id}/steps/{index}/decision", "POST",
        "protected; plan->session", "plan->session", "plan step consent", "scan",
        "plan_id, index, decision", "CONTROL-ACK",
        "tests/test_p0c_linked_resource_isolation.py::test_direct_linked_routes_deny_cross_org",
    ),
    "restart_plan": _policy(
        "/api/plans/{plan_id}/restart", "POST", "protected; plan->session",
        "plan->session", "plan restart", "scan", "plan_id", "CONTROL-ACK",
        "tests/test_p0c_linked_resource_isolation.py::test_direct_linked_routes_deny_cross_org",
    ),
    "session_events": _policy(
        "/api/sessions/{sid}/events", "GET,HEAD", "protected; session+org",
        "session+org", "session snapshot", "read via ownership", "sid, since",
        "SESSION-SENSITIVE",
        "tests/test_auth_api.py::test_o02_non_owner_gets_404_not_existence_oracle",
    ),
    "stream_events": _policy(
        "/api/sessions/{sid}/events/stream", "GET,HEAD",
        "protected; session+org at connect", "session+org at connect", "SSE stream",
        "read via ownership", "sid, since", "SESSION-SENSITIVE",
        "tests/test_sse.py::test_stream_404_unknown_session",
    ),
    "post_answer": _policy(
        "/api/sessions/{sid}/answer", "POST", "protected; session+org",
        "session+org", "session gate", "scan", "sid, answer", "CONTROL-ACK",
        "tests/test_auth_api.py::test_o13_session_scoped_routes_owned",
    ),
    "session_evidence": _policy(
        "/api/sessions/{sid}/evidence", "GET,HEAD", "protected; session+org",
        "session+org", "evidence index", "read via ownership", "sid", "CLIENT-SAFE",
        "tests/test_investigation_api.py::test_unknown_session_is_404",
    ),
    "session_graph": _policy(
        "/api/sessions/{sid}/graph", "GET,HEAD", "protected; session+org",
        "session+org", "attack graph", "read via ownership", "sid",
        "SESSION-SENSITIVE",
        "tests/test_investigation_api.py::test_unknown_session_is_404",
    ),
    "session_investigations": _policy(
        "/api/sessions/{sid}/investigations", "GET,HEAD", "protected; session+org",
        "session+org", "investigation records", "read via ownership", "sid",
        "SESSION-SENSITIVE",
        "tests/test_p0c_linked_resource_isolation.py::test_direct_linked_routes_deny_cross_org",
    ),
    "session_proof": _policy(
        "/api/sessions/{sid}/proof", "GET,HEAD", "protected; session+org",
        "session+org", "proof ledger", "read via ownership",
        "sid; internal ignored", "CLIENT-SAFE",
        "tests/test_proof_api.py::test_internal_secret_marker_never_reachable_through_http",
    ),
    "session_proof_resolve": _policy(
        "/api/sessions/{sid}/proof/{pid}", "GET,HEAD", "protected; session+org",
        "session+org", "proof record", "read via ownership", "sid,pid; internal ignored",
        "CLIENT-SAFE",
        "tests/test_proof_api.py::test_cross_session_internal_proof_isolation",
    ),
    "session_visuals": _policy(
        "/api/sessions/{sid}/visuals", "GET,HEAD", "protected; session+org",
        "session+org", "visual index", "read via ownership", "sid; internal ignored",
        "CLIENT-SAFE",
        "tests/test_visual_api.py::test_visual_index_returns_client_safe_envelope",
    ),
    "session_visual_resolve": _policy(
        "/api/sessions/{sid}/visuals/{vid}", "GET,HEAD", "protected; session+org",
        "session+org", "visual metadata", "read via ownership", "sid,vid; internal ignored",
        "CLIENT-SAFE",
        "tests/test_visual_api.py::test_visual_resolve_honest_404_and_missing",
    ),
    "session_visual_image": _policy(
        "/api/sessions/{sid}/visuals/{vid}/image", "GET,HEAD",
        "protected; session+org", "session+org", "client-safe image",
        "read via ownership", "sid,vid", "FILE-BYTES",
        "tests/test_visual_api.py::test_redaction_secret_marker_never_reachable_through_http",
    ),
    "session_cases": _policy(
        "/api/sessions/{sid}/cases", "GET,HEAD", "protected; session+org",
        "session+org", "case index", "read via ownership", "sid", "CLIENT-SAFE",
        "tests/test_casefile.py::test_client_safe_projection_never_leaks_restricted",
    ),
    "session_case_resolve": _policy(
        "/api/sessions/{sid}/cases/{case_id}", "GET,HEAD", "protected; session+org",
        "session+org", "case record", "read via ownership", "sid,case_id",
        "CLIENT-SAFE",
        "tests/test_casefile_contract_v1.py::test_cf003_cross_session_rejected",
    ),
    "session_engagement": _policy(
        "/api/sessions/{sid}/engagement", "GET,HEAD", "protected; session+org",
        "session+org", "engagement model", "read via ownership", "sid; internal ignored",
        "CLIENT-SAFE",
        "tests/test_engagement_contract_v1.py::test_eng905_cross_owned_session_is_not_an_oracle",
    ),
    "session_report_composition": _policy(
        "/api/sessions/{sid}/report-composition", "GET,HEAD",
        "protected; session+org", "session+org", "report composition",
        "read via ownership", "sid; internal ignored", "CLIENT-SAFE",
        "tests/test_report_composition_contract_v1.py::test_rc014_internal_flag_ignored",
    ),
    "session_report_pdf": _policy(
        "/api/sessions/{sid}/report.pdf", "GET,HEAD", "protected; session+org",
        "session+org", "rendered PDF", "read via ownership", "sid", "FILE-BYTES",
        "tests/test_report_renderer_contract_v1.py::test_rf024_api_unknown_session_404",
    ),
    "rederive_graph": _policy(
        "/api/sessions/{sid}/graph/rederive", "POST", "protected; session+org",
        "session+org", "graph", "scan", "sid", "CONTROL-ACK",
        "tests/test_p0c_linked_resource_isolation.py::test_direct_linked_routes_deny_cross_org",
    ),
    "debug_emit": _policy(
        "/api/sessions/{sid}/_debug_emit", "POST",
        "protected; session+org; E2E_CONTROL", "session+org", "session data emit",
        "admin", "sid,kind,payload", "CONTROL-ACK",
        "tests/test_investigation_api.py::test_debug_emit_gated_by_e2e_control",
    ),
    "generate_report": _policy(
        "/api/sessions/{sid}/report", "POST", "protected; session+org",
        "session+org", "report generation", "report", "sid,fmt", "FILE-BYTES",
        "tests/test_p0c_linked_resource_isolation.py::test_direct_linked_routes_deny_cross_org",
    ),
    "chat": _policy(
        "/api/sessions/{sid}/chat", "POST", "protected; session+org",
        "session+org", "AI chat", "scan", "sid,message", "SESSION-SENSITIVE",
        "tests/test_rbac_api.py::TestViewerCannotScan::test_chat_404",
    ),
    "list_reports": _policy(
        "/api/reports", "GET,HEAD", "protected; owner+org filtered",
        "owner+org filtered", "report list", "read via ownership", "none",
        "SESSION-META",
        "tests/test_auth_api.py::test_o10_reports_owned",
    ),
    "download_report": _policy(
        "/api/reports/{name}", "GET,HEAD",
        "protected; report->session->owner+org", "report->session->owner+org",
        "report file", "read via ownership", "name", "FILE-BYTES",
        "tests/test_report_path_security.py::test_report_download_rejects_sibling_with_reports_prefix",
    ),

    # --- Local Agent routes (secure minimum operational architecture) -------
    "register_agent": _policy(
        "/api/agents/register", "POST", "protected", "org required", "org", "admin",
        "label/allowed_capabilities (org/owner ignored)", "AGENT-CREDENTIAL",
        "tests/test_p5_local_agent_api.py::test_agent_registration_is_org_and_admin_scoped",
    ),
    "list_agents": _policy(
        "/api/agents", "GET", "protected", "org required", "org", "admin", "none",
        "AGENT-META",
        "tests/test_p5_local_agent_api.py::test_list_and_revoke_are_org_scoped",
    ),
    "revoke_agent": _policy(
        "/api/agents/{agent_id}/revoke", "POST", "protected", "org required",
        "agent", "admin", "agent_id path", "CONTROL-ACK",
        "tests/test_p5_local_agent_api.py::test_list_and_revoke_are_org_scoped",
    ),
    "dispatch_agent_job": _policy(
        "/api/agents/{agent_id}/jobs", "POST", "protected",
        "org+session required via body session_id", "session/agent", "scan",
        "agent_id/session_id/target/capability/consent_ref (org/owner ignored)",
        "SIGNED-JOB",
        "tests/test_p5_local_agent_api.py::test_cross_org_agent_cannot_dispatch_or_read_jobs",
    ),
    "submit_agent_result": _policy(
        "/api/local-agent/results", "POST",
        "route-level agent HMAC auth (middleware-exempt exact path only)",
        "org bound to enrolled agent", "job",
        "agent credential + policy validation",
        "agent headers/result envelope (org/session cannot be chosen freely)",
        "CONTROL-ACK",
        "tests/test_p5_local_agent_api.py::test_agent_result_requires_valid_signature_and_rejects_replay",
    ),
    "session_agent_jobs": _policy(
        "/api/sessions/{sid}/agent-jobs", "GET", "protected",
        "org+session required", "session", "read via ownership", "sid",
        "AGENT-JOB-META",
        "tests/test_p5_local_agent_api.py::test_cross_org_agent_cannot_dispatch_or_read_jobs",
    ),
    "agent_job_history": _policy(
        "/api/agents/{agent_id}/jobs", "GET", "protected", "org required",
        "agent", "read (admin sees org history; operators see own jobs)", "agent_id",
        "AGENT-JOB-META",
        "tests/test_p5_local_agent_jobs.py::test_agent_job_history_is_org_and_owner_scoped",
    ),
    "pending_agent_jobs": _policy(
        "/api/local-agent/jobs", "GET",
        "route-level agent HMAC auth (middleware-exempt exact path only)",
        "org bound to enrolled agent", "job", "agent credential",
        "agent headers; no org/session input", "SIGNED-JOB",
        "tests/test_p5_local_agent_jobs.py::test_agent_job_pull_requires_enrolled_credential",
    ),

    # --- Intelligence (cache-backed HTTP surface) ---------------------------
    "intel_search": _policy(
        "/api/intel/search", "GET", "protected; org required", "org required",
        "cached feed context", "read", "q, limit", "INTEL-META",
        "tests/test_intel_api.py::test_intel_search_is_org_scoped_and_cache_only",
    ),
    "intel_indicator": _policy(
        "/api/intel/indicators/{cve}", "GET", "protected; org required",
        "org required; session ownership when sid supplied", "cached indicator",
        "read", "cve path, sid (ownership checked)", "INTEL-META",
        "tests/test_intel_api.py::test_indicator_detail_rejects_foreign_session_and_bad_cve",
    ),
    "session_intel": _policy(
        "/api/sessions/{sid}/intel", "GET", "protected; session+org",
        "session+org", "session findings + cached feeds", "read via ownership", "sid",
        "INTEL-ENRICHMENT",
        "tests/test_intel_api.py::test_session_intel_is_owned_and_never_mutates_findings",
    ),
    "intel_refresh": _policy(
        "/api/intel/refresh", "POST", "protected; org admin when enforced",
        "org required", "feed cache", "admin", "products (advisory cache keys)",
        "INTEL-REFRESH",
        "tests/test_intel_api.py::test_refresh_requires_admin_and_reports_honest_result",
    ),

    # --- In-product tenancy administration ----------------------------------
    # Every admin route re-resolves the caller's active membership and RBAC role
    # from server state. Path ids are checked inside the server-derived org and
    # a foreign/unknown id is indistinguishable from a missing id (404).
    "admin_list_organizations": _policy(
        "/api/admin/organizations", "GET", "protected; org admin (tenancy+RBAC)",
        "server-derived org required", "organizations", "admin",
        "none (client org ignored)", "ADMIN-META",
        "tests/test_admin_api.py::test_non_admin_and_cross_org_access_are_denied",
    ),
    "admin_create_organization": _policy(
        "/api/admin/organizations", "POST", "protected; org admin (tenancy+RBAC)",
        "server-derived org required", "organization onboarding", "admin",
        "admin_fingerprint (server-validated); client org ignored", "ADMIN-MUTATION",
        "tests/test_mission5_tenancy_admin.py::test_escalation_self_change_disabled_and_cross_tenant_are_denied",
    ),
    "admin_overview": _policy(
        "/api/admin/overview", "GET", "protected; org admin (tenancy+RBAC)",
        "server-derived org required", "admin overview", "admin",
        "tenant_id query checked inside org", "ADMIN-META",
        "tests/test_admin_api.py::test_non_admin_and_cross_org_access_are_denied",
    ),
    "admin_list_tenants": _policy(
        "/api/admin/tenants", "GET", "protected; org admin (tenancy+RBAC)",
        "server-derived org required", "tenants", "admin",
        "none (client org ignored)", "ADMIN-META",
        "tests/test_admin_api.py::test_non_admin_and_cross_org_access_are_denied",
    ),
    "admin_create_tenant": _policy(
        "/api/admin/tenants", "POST", "protected; org admin (tenancy+RBAC)",
        "server-derived org required", "tenant", "admin",
        "display_name; client org ignored", "ADMIN-MUTATION",
        "tests/test_mission5_tenancy_admin.py::test_escalation_self_change_disabled_and_cross_tenant_are_denied",
    ),
    "admin_disable_tenant": _policy(
        "/api/admin/tenants/{tenant_id}/disable", "POST",
        "protected; org admin (tenancy+RBAC)", "server-derived org required",
        "tenant", "admin", "tenant_id checked inside org", "ADMIN-MUTATION",
        "tests/test_mission5_tenancy_admin.py::test_escalation_self_change_disabled_and_cross_tenant_are_denied",
    ),
    "admin_activate_tenant": _policy(
        "/api/admin/tenants/{tenant_id}/activate", "POST",
        "protected; org admin (tenancy+RBAC)", "server-derived org required",
        "tenant", "admin", "tenant_id checked inside org", "ADMIN-MUTATION",
        "tests/test_mission5_tenancy_admin.py::test_escalation_self_change_disabled_and_cross_tenant_are_denied",
    ),
    "admin_tenant_members": _policy(
        "/api/admin/tenants/{tenant_id}/members", "GET",
        "protected; org admin (tenancy+RBAC)", "server-derived org required",
        "tenant memberships", "admin", "tenant_id checked inside org", "ADMIN-META",
        "tests/test_admin_api.py::test_non_admin_and_cross_org_access_are_denied",
    ),
    "admin_list_members": _policy(
        "/api/admin/members", "GET", "protected; org admin (tenancy+RBAC)",
        "server-derived org required", "memberships", "admin",
        "tenant_id query checked inside org", "ADMIN-META",
        "tests/test_admin_api.py::test_non_admin_and_cross_org_access_are_denied",
    ),
    "admin_add_member": _policy(
        "/api/admin/members", "POST", "protected; org admin (tenancy+RBAC)",
        "server-derived org required", "membership", "admin",
        "fingerprint/role/tenant_id server-validated; client org ignored",
        "ADMIN-MUTATION",
        "tests/test_mission5_tenancy_admin.py::test_escalation_self_change_disabled_and_cross_tenant_are_denied",
    ),
    "admin_change_member_role": _policy(
        "/api/admin/members/{membership_id}", "PATCH",
        "protected; org admin (tenancy+RBAC)", "server-derived org required",
        "membership", "admin", "membership_id checked inside org; self-change denied",
        "ADMIN-MUTATION",
        "tests/test_admin_api.py::test_non_admin_and_cross_org_access_are_denied",
    ),
    "admin_disable_member": _policy(
        "/api/admin/members/{membership_id}/disable", "POST",
        "protected; org admin (tenancy+RBAC)", "server-derived org required",
        "membership", "admin", "membership_id checked inside org; self-change denied",
        "ADMIN-MUTATION",
        "tests/test_mission5_tenancy_admin.py::test_escalation_self_change_disabled_and_cross_tenant_are_denied",
    ),
    "admin_reactivate_member": _policy(
        "/api/admin/members/{membership_id}/reactivate", "POST",
        "protected; org admin (tenancy+RBAC)", "server-derived org required",
        "membership", "admin", "membership_id checked inside org; self-change denied",
        "ADMIN-MUTATION",
        "tests/test_mission5_tenancy_admin.py::test_escalation_self_change_disabled_and_cross_tenant_are_denied",
    ),
    "admin_assign_member_tenant": _policy(
        "/api/admin/members/{membership_id}/tenant", "POST",
        "protected; org admin (tenancy+RBAC)", "server-derived org required",
        "membership", "admin",
        "membership_id and tenant_id checked inside org; self-change denied",
        "ADMIN-MUTATION",
        "tests/test_mission5_tenancy_admin.py::test_escalation_self_change_disabled_and_cross_tenant_are_denied",
    ),
    "admin_disable_organization": _policy(
        "/api/admin/organizations/{org_id}/disable", "POST",
        "protected; org admin (tenancy+RBAC)", "server-derived org required",
        "organization", "admin", "org_id must equal server-derived org (404 otherwise)",
        "ADMIN-MUTATION",
        "tests/test_admin_api.py::test_non_admin_and_cross_org_access_are_denied",
    ),
    "admin_role_check": _policy(
        "/api/admin/role-check", "GET", "protected; org admin (tenancy+RBAC)",
        "server-derived org required", "role consistency", "admin",
        "none (client org ignored)", "ADMIN-META",
        "tests/test_admin_api.py::test_role_check_is_org_scoped_and_audit_is_fingerprint_only",
    ),
    "admin_validate_onboarding": _policy(
        "/api/admin/onboarding/validate", "GET",
        "protected; org admin (tenancy+RBAC)", "server-derived org required",
        "onboarding state", "admin", "none (client org ignored)", "ADMIN-META",
        "tests/test_admin_api.py::test_non_admin_and_cross_org_access_are_denied",
    ),
    "admin_audit": _policy(
        "/api/admin/audit", "GET", "protected; org admin (tenancy+RBAC)",
        "server-derived org required", "tenancy audit", "admin",
        "limit (org filter server-derived)", "ADMIN-META",
        "tests/test_admin_api.py::test_non_admin_and_cross_org_access_are_denied",
    ),

    # --- Verification (server-owned retest surface) -------------------------
    "verification_capabilities": _policy(
        "/api/verification/capabilities", "GET", "protected; middleware org",
        "middleware org", "verification adapters", "none", "none", "PLATFORM-META",
        "tests/test_verification_capability.py::test_capabilities_route_is_auth_gated_when_enforced",
    ),
    "verification_status": _policy(
        "/api/sessions/{sid}/verification", "GET", "protected; session+org",
        "session+org", "session verification outcome", "read via ownership", "sid",
        "VERIFICATION-META",
        "tests/test_verification_capability.py::test_unauthorized_session_is_denied",
    ),
    "request_verification": _policy(
        "/api/sessions/{sid}/verification", "POST", "protected; session+org",
        "session+org", "session verification claim", "scan", "sid (client profile ignored)",
        "CONTROL-ACK",
        "tests/test_verification_capability.py::test_unauthorized_session_is_denied",
    ),
}


_NEGATIVE_TEST_RE = re.compile(r"tests/[A-Za-z0-9_./\\-]+\.py")


def has_negative_test_reference(value: str) -> bool:
    """True when a negative-test note references an actual pytest test module."""
    return bool(_NEGATIVE_TEST_RE.search(value or ""))


def _resolve_app(app=None):
    """Return the supplied app, or import the server app lazily."""
    if app is not None:
        return app
    # Imported here (not at module import time) to avoid cycles with the server.
    from aegis.web.server import app as server_app  # noqa: WPS433
    return server_app


def _route_path(route: Any) -> str:
    """Normalise a route path, including the root static Mount.

    A root Starlette Mount has ``path == ''`` but ``path_format == '/{path}'``;
    the empty ``path`` is the mount point ("/") and must not be replaced by the
    catch-all ``path_format`` when reconstructing its effective path.
    """
    path = getattr(route, "path", None)
    if path is None:
        path = getattr(route, "path_format", None)
    if path is None:
        path = ""
    if not isinstance(path, str):
        path = str(path)
    if not path.startswith("/"):
        path = "/" + path
    return path


def _is_mount(route: Any) -> bool:
    """True for Starlette Mount objects (no ``methods`` attribute)."""
    return not hasattr(route, "methods")


def runtime_routes(app=None) -> List[Dict[str, Any]]:
    """Return one row per route registered on ``app``.

    Rows have ``name``, ``path``, ``methods`` and ``type`` keys.  FastAPI's
    default docs routes are ordinary Starlette ``Route`` objects and the static
    mount is a Starlette ``Mount``; both are intentionally included.
    """
    resolved = _resolve_app(app)
    rows: List[Dict[str, Any]] = []
    for route in resolved.routes:
        name = getattr(route, "name", "") or type(route).__name__
        if _is_mount(route):
            base = _route_path(route).rstrip("/")
            path = (base or "") + "/{path:path}"
            methods = ("MOUNT",)
        else:
            path = _route_path(route)
            raw_methods = getattr(route, "methods", None) or ()
            methods = tuple(sorted(str(m) for m in raw_methods))
        rows.append({
            "name": name,
            "path": path,
            "methods": methods,
            "type": type(route).__name__,
        })
    return rows


def pending_routes(app=None) -> List[str]:
    """Sorted expected route names that are not yet registered on ``app``."""
    registered = {row["name"] for row in runtime_routes(app)}
    return sorted(EXPECTED_PENDING - registered)


def validate_coverage(app=None) -> Dict[str, Any]:
    """Assert runtime-route coverage and negative-test references.

    * every registered route name must have a ROUTE_POLICY entry;
    * every policy must carry at least one negative-test reference;
    * EXPECTED_PENDING routes may be absent from the runtime app (they are
      reported, not treated as a hole in coverage of *existing* routes).
    """
    routes = runtime_routes(app)
    registered = {row["name"] for row in routes}

    missing = sorted(registered - set(ROUTE_POLICY))
    assert not missing, (
        "runtime routes without a ROUTE_POLICY entry: " + ", ".join(missing)
    )

    missing_negative = sorted(
        name for name, policy in ROUTE_POLICY.items()
        if not has_negative_test_reference(policy.get("negative_test", ""))
    )
    assert not missing_negative, (
        "policies without a negative-test reference: " + ", ".join(missing_negative)
    )

    malformed = sorted(
        name for name, policy in ROUTE_POLICY.items()
        if tuple(policy.keys()) != POLICY_FIELDS
    )
    assert not malformed, (
        "policies missing required fields: " + ", ".join(malformed)
    )

    return {
        "routes": routes,
        "registered": registered,
        "pending": sorted(EXPECTED_PENDING - registered),
        "runtime_count": len(routes),
        "policy_count": len(ROUTE_POLICY),
    }


_MARKDOWN_HEADERS = (
    "Route",
    "Methods",
    "Auth",
    "Org context",
    "Parent resource",
    "RBAC/action",
    "Client ownership inputs",
    "Response class",
    "Negative test",
)


def _md_cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_markdown(app=None) -> str:
    """Render the runtime authorization matrix as a markdown table."""
    coverage = validate_coverage(app)
    rows = list(coverage["routes"])
    pending = set(coverage["pending"])
    # Show expected-but-not-yet-registered routes too, marked as pending.
    for name in coverage["pending"]:
        rows.append({"name": name, "path": ROUTE_POLICY[name]["path"],
                     "methods": (), "type": "PENDING"})

    lines = [
        "| " + " | ".join(_MARKDOWN_HEADERS) + " |",
        "| " + " | ".join("---" for _ in _MARKDOWN_HEADERS) + " |",
    ]
    for row in rows:
        name = row["name"]
        policy = ROUTE_POLICY[name]
        route_label = name + (" (pending)" if name in pending else "")
        # Methods come from the audited policy metadata; runtime_routes() still
        # exposes the methods actually registered on the app for verification.
        methods = ", ".join(policy["methods"])
        cells = (
            route_label,
            methods,
            policy["auth"],
            policy["org_context"],
            policy["parent_resource"],
            policy["permission"],
            policy["ownership_fields"],
            policy["response_class"],
            policy["negative_test"],
        )
        lines.append("| " + " | ".join(_md_cell(c) for c in cells) + " |")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    # Importing the server app can emit incidental startup/log lines to stdout;
    # keep the CLI contract to markdown only.
    import contextlib
    import io

    captured = io.StringIO()
    with contextlib.redirect_stdout(captured):
        markdown = render_markdown()
    sys.stdout.write(markdown + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
