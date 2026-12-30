"""Runtime route/resource authorization matrix coverage tests.

These tests are static/introspective: they read the FastAPI route table, the
policy metadata in :mod:`aegis.security.route_matrix`, and the source text of
the negative-test functions that the policy cites. They never touch product
stores and never open the real tenancy database.

Negative-test semantics: a protected route with session/path parameters must
cite a specific pytest node id (``file.py::test_name``) whose body asserts a
client-visible denial or a no-oracle/client-safety property -- a 404/403 status
or an explicit no-leak / org-scoping / cross-session-rejection /
internal-flag-ignored control. Routes that are expected but not registered yet
(EXPECTED_PENDING) are still required to cite a node id, but their test module
is allowed to be absent until the concurrent Local Agent work lands.
"""
import ast
import re
from pathlib import Path

import pytest

from aegis.security import route_matrix as rm

ROOT = Path(__file__).resolve().parent.parent

DOC_ROUTES = ("openapi", "swagger_ui_html", "swagger_ui_redirect", "redoc_html")
REQUIRED_COLUMNS = (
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

# Session/identity-bearing client inputs that must be authorization-checked.
_SESSION_PARAM = re.compile(
    r"\b(sid|session_id|plan_id|aid|pid|case_id|agent_id)\b", re.I
)
_STATUS_ORACLE = re.compile(r"(?<!\d)(?:404|403)(?!\d)")
_NEGATIVE_CONTROL_TOKENS = (
    "oracle",
    "not_existence",
    "never_leaks",
    "never_reachable",
    "client_safe",
    "deny",
    "denied",
    "isolation",
    "scoped",
    "cross_org",
    "rejected",
    "rejects",
    "gated",
    "ignored",
)


def _runtime_rows():
    return {row["name"]: row for row in rm.runtime_routes()}


def _path_params(path):
    return set(re.findall(r"{([^}:]+)", path))


def _requires_negative_denial(policy):
    """True for protected routes that accept a session/path resource selector."""
    auth = policy["auth"]
    if not (auth.startswith("protected") or "HMAC" in auth):
        return False
    return bool(_path_params(policy["path"])) or bool(
        _SESSION_PARAM.search(policy["ownership_fields"])
    )


def _load_test_function(nodeid):
    """Return (module_exists, function_source_or_None) without importing tests."""
    filepart, _, testpart = nodeid.partition("::")
    path = ROOT / filepart.replace("/", "\\")
    if not path.is_file():
        return False, None
    testname = testpart.split("::")[-1]
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                and node.name == testname:
            return True, ast.get_source_segment(source, node) or ""
    return True, None


def _asserts_denial_or_no_oracle(source):
    if _STATUS_ORACLE.search(source):
        return True
    lowered = source.lower()
    return any(token in lowered for token in _NEGATIVE_CONTROL_TOKENS)


# ---------------------------------------------------------------------------
# Coverage
# ---------------------------------------------------------------------------

def test_all_runtime_routes_are_covered_by_policy():
    coverage = rm.validate_coverage()
    registered = coverage["registered"]
    pending = set(coverage["pending"])

    assert registered <= set(rm.ROUTE_POLICY)
    assert pending <= set(rm.EXPECTED_PENDING)
    # No stale policy entries: every policy is registered or explicitly pending.
    assert set(rm.ROUTE_POLICY) <= registered | set(rm.EXPECTED_PENDING)
    assert coverage["runtime_count"] == len(coverage["routes"])


def test_policy_paths_match_runtime_paths():
    for name, row in _runtime_rows().items():
        policy = rm.ROUTE_POLICY[name]
        assert policy["path"] == row["path"], (
            f"{name}: policy path {policy['path']!r} != runtime path {row['path']!r}"
        )
        assert _path_params(policy["path"]) == _path_params(row["path"]), (
            f"{name}: path parameters differ between policy and runtime"
        )


def test_runtime_routes_include_docs_and_static_mount():
    rows = _runtime_rows()
    for name in DOC_ROUTES + ("static",):
        assert name in rows, f"missing runtime route {name}"
    assert rows["static"]["path"] == "/{path:path}"
    assert rows["static"]["methods"] == ("MOUNT",)
    assert set(rows["openapi"]["methods"]) == {"GET", "HEAD"}


def test_every_policy_has_all_fields_and_a_negative_test_reference():
    for name, policy in rm.ROUTE_POLICY.items():
        assert tuple(policy.keys()) == rm.POLICY_FIELDS, name
        assert rm.has_negative_test_reference(policy["negative_test"]), (
            f"{name}: no negative-test reference"
        )


def test_expected_pending_routes_are_declared_in_policy():
    for name in rm.EXPECTED_PENDING:
        assert name in rm.ROUTE_POLICY, f"pending route {name} lacks a policy"
        assert rm.ROUTE_POLICY[name]["negative_test"], name


def test_public_docs_routes_are_explicitly_exempt():
    for name in DOC_ROUTES:
        policy = rm.ROUTE_POLICY[name]
        assert policy["auth"] == "public docs"
        assert policy["org_context"] == "none"
        assert policy["parent_resource"] == "none"
        assert "public-by-design" in policy["negative_test"]


# ---------------------------------------------------------------------------
# Negative tests for protected session/path-parameter routes
# ---------------------------------------------------------------------------

def test_protected_session_and_path_routes_have_negative_denial_tests():
    coverage = rm.validate_coverage()
    pending = set(coverage["pending"])
    checked = 0

    for name, policy in rm.ROUTE_POLICY.items():
        if not _requires_negative_denial(policy):
            continue
        checked += 1
        negative = policy["negative_test"]
        assert "::" in negative, (
            f"{name}: protected parameterized route must cite a specific "
            f"negative test node id, got {negative!r}"
        )

        if name in pending:
            # Not registered yet: the node id is specified but there is nothing
            # to enforce against a live route.
            assert name in rm.EXPECTED_PENDING
            continue

        module_exists, source = _load_test_function(negative)
        if not module_exists:
            # Concurrent Local Agent work: the route may land before its test
            # module. Only EXPECTED_PENDING routes get this grace; coverage of
            # every pre-existing route remains strict.
            assert name in rm.EXPECTED_PENDING, (
                f"{name}: negative-test module missing: {negative}"
            )
            continue
        assert source is not None, (
            f"{name}: negative-test function missing: {negative}"
        )
        assert _asserts_denial_or_no_oracle(source), (
            f"{name}: negative test {negative} asserts neither 404/403 nor a "
            f"no-oracle/client-safety control"
        )

    # Guard against the check silently becoming vacuous.
    assert checked >= 20, f"only {checked} protected parameterized routes checked"


def test_validate_coverage_rejects_unmapped_runtime_route():
    class _FakeRoute:
        def __init__(self, name, path, methods):
            self.name = name
            self.path = path
            self.methods = methods

    class _FakeApp:
        routes = [_FakeRoute("definitely_unmapped_route", "/__unmapped__", {"GET"})]

    with pytest.raises(AssertionError, match="without a ROUTE_POLICY entry"):
        rm.validate_coverage(_FakeApp())


def test_validate_coverage_rejects_policy_without_negative_test(monkeypatch):
    broken = dict(rm.ROUTE_POLICY)
    entry = dict(broken["health"])
    entry["negative_test"] = "no test reference here"
    broken["health"] = entry
    monkeypatch.setattr(rm, "ROUTE_POLICY", broken)

    with pytest.raises(AssertionError, match="without a negative-test reference"):
        rm.validate_coverage()


# ---------------------------------------------------------------------------
# Markdown evidence
# ---------------------------------------------------------------------------

def test_render_markdown_has_required_columns_and_every_route():
    markdown = rm.render_markdown()
    header = markdown.splitlines()[0]
    for column in REQUIRED_COLUMNS:
        assert column in header

    for name in _runtime_rows():
        assert re.search(
            rf"^\| {re.escape(name)}(?: \(pending\))? \|", markdown, re.M
        ), f"{name} missing from markdown matrix"
