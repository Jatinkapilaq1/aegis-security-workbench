"""Phase 2E W5: the spawn ledger must be complete, not just a grep.

A literal ``subprocess.run``/``Popen`` search misses most of the ways AEGIS can
start a process. This suite locks the reviewed snapshot and proves the scanner
detects every indirection class the authorization called out:

* module aliases          ``import subprocess as sp``
* symbol aliases          ``from subprocess import run as r``
* star imports            ``from subprocess import *``
* dynamic references      ``partial(subprocess.run)`` / ``getattr(subprocess, "run")``
* nested wrappers         ``def outer(): def inner(): subprocess.run(...)``
* cross-module wrappers   ``from aegis.leaf import launch``
* instance wrappers       ``r = Runner(); r.run()`` and ``self._spawn()``

All analysis is static. Nothing here imports a product module, starts a child,
touches a network, or reads a target.
"""
import ast
import json
from pathlib import Path

import pytest

import spawn_ledger_lib as L

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SNAPSHOT = HERE / "spawn_ledger_expected.json"

ALL_CLASSIFICATIONS = {L.CONTAINED, L.HELPER_ALLOWED, L.OPEN_GAP}
PLAIN_PRIMITIVES = {
    "run", "Popen", "call", "check_output", "check_call",
    "getoutput", "getstatusoutput", "system", "popen",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _write_tree(root: Path, files: dict[str, str]) -> Path:
    for rel, source in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    return root


def _scan(root: Path) -> dict:
    return L.ledger_payload(L.scan_repository(root))


def _expected() -> dict:
    return json.loads(SNAPSHOT.read_text(encoding="utf-8"))


def _sites(payload: dict, file: str) -> list[dict]:
    return [s for s in payload["sites"] if s["file"] == file]


def _wrapper(payload: dict, file: str, qualname: str) -> dict:
    for wrapper in payload["wrappers"]:
        if wrapper["file"] == file and wrapper["qualname"] == qualname:
            return wrapper
    raise AssertionError(f"wrapper not found: {file}|{qualname}")


def _plain_primitives(path: Path) -> list[tuple[int, str]]:
    """Independent AST check: literal subprocess/os launch primitives in a file."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    bindings: dict[str, str] = {}
    hits: list[tuple[int, str]] = []

    class Visitor(ast.NodeVisitor):
        def visit_Import(self, node):
            for alias in node.names:
                if alias.name == "subprocess":
                    bindings[alias.asname or "subprocess"] = "subprocess"
            self.generic_visit(node)

        def visit_ImportFrom(self, node):
            if node.module == "subprocess":
                for alias in node.names:
                    if alias.name != "*":
                        bindings[alias.asname or alias.name] = f"subprocess.{alias.name}"
            self.generic_visit(node)

        def visit_Attribute(self, node):
            if isinstance(node.value, ast.Name):
                base = bindings.get(node.value.id)
                if base == "subprocess" and node.attr in PLAIN_PRIMITIVES:
                    hits.append((node.lineno, f"subprocess.{node.attr}"))
            self.generic_visit(node)

        def visit_Name(self, node):
            target = bindings.get(node.id)
            if target and target.startswith("subprocess."):
                hits.append((node.lineno, target))
            self.generic_visit(node)

    Visitor().visit(tree)
    return hits


# ---------------------------------------------------------------------------
# Locked inventory
# ---------------------------------------------------------------------------
def test_repository_ledger_matches_reviewed_snapshot():
    """Any new spawn site or wrapper, or any line move, must be re-reviewed."""
    assert _scan(REPO) == _expected()


def test_every_site_is_classified_and_open_gaps_have_a_follow_up():
    payload = _expected()
    assert payload["sites"], "the ledger must not be empty"
    for site in payload["sites"]:
        assert site["classification"] in ALL_CLASSIFICATIONS, site["key"]
        if site["classification"] == L.OPEN_GAP:
            assert site["follow_up"], f"open gap without follow-up: {site['key']}"
        else:
            assert site["follow_up"] is None, f"follow-up on a non-gap: {site['key']}"


def test_only_contained_launcher_popen_factories_claim_containment():
    """Containment is not a blanket word: only create_contained_process popen_factory
    sites may claim it, and each must be an explicit known contained launcher."""
    payload = _expected()
    contained = [s for s in payload["sites"] if s["classification"] == L.CONTAINED]
    allowed = {
        ("aegis/intel/engines.py", "_spawn_engine_proc.factory", "subprocess.Popen"),
        ("config/settings.py", "_contained_probe", "subprocess.Popen"),
        ("aegis/fabric/contained_exec.py", "run_contained", "subprocess.Popen"),
    }
    seen = {(s["file"], s["qualname"], s["call"]) for s in contained}
    assert seen == allowed, contained
    for site in contained:
        assert site["kind"] == "call"
        assert site["call"] == "subprocess.Popen"


def test_engines_module_has_exactly_one_literal_spawn_primitive():
    """Independent of the scanner: engines.py has one Popen, inside the factory."""
    hits = _plain_primitives(REPO / "aegis" / "intel" / "engines.py")
    assert len(hits) == 1, hits
    assert hits[0][1] == "subprocess.Popen"


def test_engine_wrappers_never_reach_an_open_gap_site():
    payload = _expected()
    offenders = [
        w["key"] for w in payload["wrappers"]
        if w["file"] == "aegis/intel/engines.py" and w["classification"] == L.OPEN_GAP
    ]
    assert offenders == []


# ---------------------------------------------------------------------------
# Detection controls: the scanner must not be fooled by indirection
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("source, expected_call", [
    ("import subprocess as sp\n\ndef go():\n    return sp.run(['x'])\n",
     "subprocess.run"),
    ("from subprocess import run as r\n\ndef go():\n    return r(['x'])\n",
     "subprocess.run"),
    ("from subprocess import *\n\ndef go():\n    return Popen(['x'])\n",
     "subprocess.Popen"),
])
def test_aliases_and_star_imports_are_detected(tmp_path, source, expected_call):
    root = _write_tree(tmp_path, {"aegis/sample.py": source})
    sites = _sites(_scan(root), "aegis/sample.py")
    assert len(sites) == 1, sites
    assert sites[0]["call"] == expected_call
    assert sites[0]["kind"] == "call"


def test_partial_reference_is_detected(tmp_path):
    source = (
        "import subprocess\nfrom functools import partial\n\n"
        "launcher = partial(subprocess.run, ['x'])\n"
    )
    root = _write_tree(tmp_path, {"aegis/sample.py": source})
    sites = _sites(_scan(root), "aegis/sample.py")
    assert len(sites) == 1, sites
    assert sites[0]["call"] == "subprocess.run"
    assert sites[0]["kind"] == "dynamic_reference"


def test_getattr_dispatch_is_detected(tmp_path):
    source = (
        "import subprocess\n\n"
        "def go():\n    return getattr(subprocess, 'run')(['x'])\n"
    )
    root = _write_tree(tmp_path, {"aegis/sample.py": source})
    sites = _sites(_scan(root), "aegis/sample.py")
    assert len(sites) == 1, sites
    assert sites[0]["call"] == "subprocess.run"
    assert sites[0]["kind"] == "dynamic_getattr"


def test_nested_wrapper_is_attributed_to_its_enclosing_function(tmp_path):
    source = (
        "import subprocess\n\n"
        "def outer():\n"
        "    def inner():\n"
        "        return subprocess.run(['x'])\n"
        "    return inner()\n"
    )
    root = _write_tree(tmp_path, {"aegis/sample.py": source})
    payload = _scan(root)
    assert len(payload["sites"]) == 1
    assert payload["sites"][0]["qualname"] == "outer.inner"
    wrapper = _wrapper(payload, "aegis/sample.py", "outer")
    assert "subprocess.run" in wrapper["reaches"]


def test_cross_module_wrapper_is_followed(tmp_path):
    root = _write_tree(tmp_path, {
        "aegis/leaf.py": (
            "import subprocess\n\n"
            "def launch():\n    return subprocess.run(['x'])\n"
        ),
        "aegis/entry.py": (
            "from aegis.leaf import launch\n\n"
            "def go():\n    return launch()\n"
        ),
    })
    payload = _scan(root)
    wrapper = _wrapper(payload, "aegis/entry.py", "go")
    assert "subprocess.run" in wrapper["reaches"]
    assert wrapper["classification"] == L.OPEN_GAP


def test_instance_method_wrapper_is_followed(tmp_path):
    root = _write_tree(tmp_path, {
        "aegis/runner.py": (
            "import subprocess\n\n"
            "class Runner:\n"
            "    def run(self):\n"
            "        return subprocess.run(['x'])\n"
        ),
        "aegis/client.py": (
            "from aegis.runner import Runner\n\n"
            "def go():\n"
            "    runner = Runner()\n"
            "    return runner.run()\n"
        ),
    })
    payload = _scan(root)
    wrapper = _wrapper(payload, "aegis/client.py", "go")
    assert "subprocess.run" in wrapper["reaches"]
    assert wrapper["classification"] == L.OPEN_GAP


def test_self_method_wrapper_is_followed(tmp_path):
    root = _write_tree(tmp_path, {
        "aegis/svc.py": (
            "import subprocess\n\n"
            "class Svc:\n"
            "    def _spawn(self):\n"
            "        return subprocess.run(['x'])\n"
            "    def go(self):\n"
            "        return self._spawn()\n"
        ),
    })
    payload = _scan(root)
    wrapper = _wrapper(payload, "aegis/svc.py", "Svc.go")
    assert "subprocess.run" in wrapper["reaches"]


def test_files_outside_the_scan_scope_are_ignored(tmp_path):
    root = _write_tree(tmp_path, {
        "tests/helper.py": (
            "import subprocess\n\n"
            "def go():\n    return subprocess.run(['x'])\n"
        ),
    })
    assert _scan(root)["sites"] == []
