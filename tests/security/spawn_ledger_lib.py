"""Phase 2E W5: static process-launch ledger.

This module inventories every way the product can start an operating-system
process, including the ways that a naive grep for ``subprocess.run`` misses:

* module aliases           ``import subprocess as sp`` -> ``sp.Popen(...)``
* symbol aliases           ``from subprocess import run as r`` -> ``r(...)``
* star imports             ``from subprocess import *`` -> ``run(...)``
* indirect wrappers        ``def inner(): subprocess.run(...)`` then
                           ``def outer(): inner()`` (same module, nested, and
                           across scanned modules via imported symbols)
* dynamic references       ``p = subprocess.Popen`` / ``partial(subprocess.run)``
                           / ``getattr(subprocess, "run")``

It is pure static analysis: files are parsed with :mod:`ast`; nothing is
imported, and no process is started.

The ledger is split into:

``SpawnSite``      a concrete call (or dynamic reference) to a launch primitive
``Wrapper``        a function that reaches a primitive only through other calls

Every site must be classified. ``classify_site`` is the single place where that
happens, so an unclassified launch cannot hide in the report.
"""
from __future__ import annotations

import ast
import json
from dataclasses import dataclass, field
from pathlib import Path

# (module, attribute) pairs that create an OS process or replace the image.
SPAWN_ATTRS: frozenset[tuple[str, str]] = frozenset({
    ("subprocess", "run"), ("subprocess", "Popen"), ("subprocess", "call"),
    ("subprocess", "check_output"), ("subprocess", "check_call"),
    ("subprocess", "getoutput"), ("subprocess", "getstatusoutput"),
    ("os", "system"), ("os", "popen"),
    ("os", "spawnl"), ("os", "spawnle"), ("os", "spawnlp"), ("os", "spawnlpe"),
    ("os", "spawnv"), ("os", "spawnve"), ("os", "spawnvp"), ("os", "spawnvpe"),
    ("os", "execl"), ("os", "execle"), ("os", "execlp"), ("os", "execlpe"),
    ("os", "execv"), ("os", "execve"), ("os", "execvp"), ("os", "execvpe"),
    ("asyncio", "create_subprocess_exec"), ("asyncio", "create_subprocess_shell"),
    ("pty", "spawn"),
})

SPAWN_MODULES = frozenset({"subprocess", "os", "asyncio", "pty"})

SCOPE_DIRS: tuple[str, ...] = ("aegis", "config", "phishguard")
SCOPE_ROOT_FILES: tuple[str, ...] = ("web.py", "main.py")
SCOPE_TOOLS_DIR = "tools"

SITE_KINDS = ("call", "dynamic_reference", "dynamic_getattr")


@dataclass(frozen=True)
class SpawnSite:
    file: str
    line: int
    col: int
    call: str          # e.g. "subprocess.Popen"
    qualname: str
    module: str
    kind: str          # one of SITE_KINDS

    @property
    def key(self) -> str:
        return f"{self.file}|{self.qualname}|{self.call}|{self.kind}"


@dataclass(frozen=True)
class Wrapper:
    file: str
    line: int
    qualname: str
    module: str
    site_keys: tuple[str, ...]          # sorted keys of reached SpawnSites
    reaches: tuple[str, ...]            # sorted primitive call strings (display)

    @property
    def key(self) -> str:
        return f"{self.file}|{self.qualname}"


@dataclass
class FunctionInfo:
    module: str
    qualname: str
    file: str
    def_line: int
    direct: set[str] = field(default_factory=set)
    local_calls: set[tuple[str, str]] = field(default_factory=set)
    imported_calls: set[tuple[str, str]] = field(default_factory=set)
    nested: set[str] = field(default_factory=set)


def module_name_for(root: Path, path: Path) -> str:
    rel = path.relative_to(root).as_posix()
    if rel.endswith("/__init__.py"):
        rel = rel[: -len("/__init__.py")]
    elif rel.endswith(".py"):
        rel = rel[:-3]
    return rel.replace("/", ".")


def collect_files(root: Path) -> list[Path]:
    root = Path(root)
    out: list[Path] = []
    for name in SCOPE_DIRS:
        base = root / name
        if base.exists():
            out += [p for p in sorted(base.rglob("*.py"))
                    if "__pycache__" not in p.parts]
    for name in SCOPE_ROOT_FILES:
        path = root / name
        if path.exists():
            out.append(path)
    tools = root / SCOPE_TOOLS_DIR
    if tools.exists():
        out += sorted(p for p in tools.glob("*.py") if "__pycache__" not in p.parts)
    return out


class _ModuleScan(ast.NodeVisitor):
    """Collect spawn sites, dynamic references and the intra-module call graph."""

    def __init__(self, root: Path, path: Path):
        self.root = root
        self.path = path
        self.file = path.relative_to(root).as_posix()
        self.module = module_name_for(root, path)
        self.module_aliases: dict[str, str] = {}     # alias -> module
        self.symbol_targets: dict[str, str] = {}     # name -> dotted target
        self.star_modules: set[str] = set()
        self.functions: dict[str, FunctionInfo] = {}
        self.sites: list[SpawnSite] = []
        self.application = "product"
        if self.file.startswith("tools/"):
            self.application = "operator_tool"
        # stack entries are ("class", name) or ("function", name)
        self.stack: list[tuple[str, str]] = []
        self._consumed_func_nodes: set[int] = set()
        # scope qualname -> {local variable: (class module, class qualname)}
        self.local_types: dict[str, dict[str, tuple[str, str]]] = {}

    # -- helpers ---------------------------------------------------------
    def _qualname(self) -> str:
        return ".".join(name for _kind, name in self.stack) or "<module>"

    def _current_function(self) -> FunctionInfo | None:
        for kind, _name in reversed(self.stack):
            if kind == "function":
                return self.functions.get(self._qualname())
        return None

    def _current_class(self) -> str | None:
        """Dotted qualname of the nearest enclosing class, or ``None``.

        Only class entries contribute, so a method's own function name is never
        spliced into the class path (``self.foo()`` must resolve to
        ``Class.foo``, not ``Class.method.foo``).
        """
        class_idx = [i for i, (kind, _n) in enumerate(self.stack) if kind == "class"]
        if not class_idx:
            return None
        return ".".join(name for _kind, name in self.stack[: class_idx[-1] + 1])

    def _resolve_target(self, node: ast.AST) -> str | None:
        """Resolve an expression to a dotted ``module.attr`` target, if static."""
        if isinstance(node, ast.Name):
            if node.id in self.symbol_targets:
                return self.symbol_targets[node.id]
            if "subprocess" in self.star_modules and ("subprocess", node.id) in SPAWN_ATTRS:
                return f"subprocess.{node.id}"
            return None
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            head = node.value.id
            if head in self.module_aliases:
                return f"{self.module_aliases[head]}.{node.attr}"
            if head in self.symbol_targets:
                return f"{self.symbol_targets[head]}.{node.attr}"
        return None

    @staticmethod
    def _split_primitive(target: str | None) -> tuple[str, str] | None:
        if not target:
            return None
        module, _sep, attr = target.rpartition(".")
        if (module, attr) in SPAWN_ATTRS:
            return module, attr
        return None

    def _add_site(self, node: ast.AST, primitive: tuple[str, str], kind: str) -> SpawnSite:
        site = SpawnSite(
            file=self.file,
            line=getattr(node, "lineno", 0),
            col=getattr(node, "col_offset", 0),
            call=f"{primitive[0]}.{primitive[1]}",
            qualname=self._qualname(),
            module=self.module,
            kind=kind,
        )
        self.sites.append(site)
        return site

    def _add_edge(self, callee: tuple[str, str]) -> None:
        info = self._current_function()
        if info is None:
            return
        module, name = callee
        if module == self.module:
            info.local_calls.add((module, name))
        else:
            info.imported_calls.add((module, name))

    def _resolve_local_callee(self, func: ast.AST) -> tuple[str, str] | None:
        if isinstance(func, ast.Name):
            if (self.module, func.id) in self._all_function_ids():
                return self.module, func.id
            info = self._current_function()
            if info is not None:
                nested = f"{info.qualname}.{func.id}"
                if (self.module, nested) in self._all_function_ids():
                    return self.module, nested
            # `from pkg.mod import launch as l` then `l(...)`
            target = self.symbol_targets.get(func.id)
            if target:
                mod, _sep, name = target.rpartition(".")
                if (mod, name) in self._all_function_ids():
                    return mod, name
            return None
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            head = func.value.id
            if head in ("self", "cls"):
                cls = self._current_class()
                if cls:
                    candidate = f"{cls}.{func.attr}"
                    if (self.module, candidate) in self._all_function_ids():
                        return self.module, candidate
            # module alias for a scanned module: aegis.x.func(...)
            if head in self.module_aliases:
                mod = self.module_aliases[head]
                if (mod, func.attr) in self._all_function_ids():
                    return mod, func.attr
            if head in self.symbol_targets:
                base = self.symbol_targets[head]
                # common case: `from pkg import module as alias` then alias.func()
                if (base, func.attr) in self._all_function_ids():
                    return base, func.attr
            # Instance method: `pipeline = orch.FabricPipeline(...)` then
            # `pipeline.run(...)`. Resolve through the tracked constructor type.
            cls = self._lookup_type(head)
            if cls is not None:
                cls_module, cls_qual = cls
                candidate = f"{cls_qual}.{func.attr}"
                if (cls_module, candidate) in self._all_function_ids():
                    return cls_module, candidate
        return None

    # -- local variable types (for instance-method call resolution) -------
    def _scope_key(self) -> str:
        return ".".join(name for _kind, name in self.stack) or "<module>"

    def _lookup_type(self, name: str) -> tuple[str, str] | None:
        scope = self._scope_key()
        if name in self.local_types.get(scope, {}):
            return self.local_types[scope][name]
        return self.local_types.get("<module>", {}).get(name)

    def _resolve_class_target(self, node: ast.AST) -> tuple[str, str] | None:
        """Resolve a constructor expression to a scanned (module, qualname)."""
        if isinstance(node, ast.Name):
            if (self.module, node.id) in _SCANNED_CLASSES:
                return self.module, node.id
            target = self.symbol_targets.get(node.id)
            if target:
                mod, _sep, name = target.rpartition(".")
                if (mod, name) in _SCANNED_CLASSES:
                    return mod, name
            return None
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            head = node.value.id
            base = self.module_aliases.get(head) or self.symbol_targets.get(head)
            if base and (base, node.attr) in _SCANNED_CLASSES:
                return base, node.attr
        return None

    def _record_assignment(self, target: ast.AST, value: ast.AST) -> None:
        if not isinstance(target, ast.Name):
            return
        if isinstance(value, ast.Call):
            resolved = self._resolve_class_target(value.func)
            if resolved is not None:
                self.local_types.setdefault(self._scope_key(), {})[target.id] = resolved

    def visit_Assign(self, node: ast.Assign):
        for target in node.targets:
            self._record_assignment(target, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign):
        if node.value is not None:
            self._record_assignment(node.target, node.value)
        self.generic_visit(node)

    def _all_function_ids(self) -> set[tuple[str, str]]:
        return _SCANNED_FUNCTIONS

    # -- imports ---------------------------------------------------------
    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            bound = alias.asname or alias.name.split(".")[0]
            self.module_aliases[bound] = alias.name if alias.asname else alias.name.split(".")[0]
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        mod = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                self.star_modules.add(mod)
                continue
            self.symbol_targets[alias.asname or alias.name] = f"{mod}.{alias.name}"
        self.generic_visit(node)

    # -- scopes ----------------------------------------------------------
    def visit_ClassDef(self, node: ast.ClassDef):
        self.stack.append(("class", node.name))
        self.generic_visit(node)
        self.stack.pop()

    def _visit_function(self, node):
        qual = ".".join([name for _k, name in self.stack] + [node.name])
        parent = self._current_function()
        info = self.functions.setdefault(
            qual, FunctionInfo(self.module, qual, self.file, node.lineno))
        if parent is not None:
            parent.nested.add(qual)
        self.stack.append(("function", node.name))
        self.generic_visit(node)
        self.stack.pop()

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    # -- calls -----------------------------------------------------------
    def visit_Call(self, node: ast.Call):
        func = node.func
        primitive = self._split_primitive(self._resolve_target(func))
        if primitive is not None:
            self._consumed_func_nodes.add(id(func))
            site = self._add_site(node, primitive, "call")
            info = self._current_function()
            if info is not None:
                info.direct.add(site.key)
        else:
            # getattr(subprocess, "run") and friends: dynamic dispatch to a primitive.
            if (isinstance(func, ast.Name) and func.id == "getattr"
                    and len(node.args) >= 2
                    and isinstance(node.args[1], ast.Constant)
                    and isinstance(node.args[1].value, str)):
                module = self._static_module_of(node.args[0])
                attr = node.args[1].value
                if module and (module, attr) in SPAWN_ATTRS:
                    site = self._add_site(node, (module, attr), "dynamic_getattr")
                    info = self._current_function()
                    if info is not None:
                        info.direct.add(site.key)
            callee = self._resolve_local_callee(func)
            if callee is not None:
                self._add_edge(callee)
        self.generic_visit(node)

    def _static_module_of(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            if node.id in self.module_aliases:
                return self.module_aliases[node.id]
            if node.id in self.symbol_targets:
                return self.symbol_targets[node.id]
            if node.id in SPAWN_MODULES:
                return node.id
        return None

    def visit_Attribute(self, node: ast.Attribute):
        if id(node) not in self._consumed_func_nodes:
            primitive = self._split_primitive(self._resolve_target(node))
            if primitive is not None:
                site = self._add_site(node, primitive, "dynamic_reference")
                info = self._current_function()
                if info is not None:
                    info.direct.add(site.key)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name):
        if id(node) not in self._consumed_func_nodes:
            primitive = self._split_primitive(self._resolve_target(node))
            if primitive is not None:
                site = self._add_site(node, primitive, "dynamic_reference")
                info = self._current_function()
                if info is not None:
                    info.direct.add(site.key)
        self.generic_visit(node)


# Filled by scan_repository before the visitor runs: (module, qualname) ids.
_SCANNED_FUNCTIONS: set[tuple[str, str]] = set()
_SCANNED_CLASSES: set[tuple[str, str]] = set()


def _prepass(root: Path, files: list[Path]) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    functions: set[tuple[str, str]] = set()
    classes: set[tuple[str, str]] = set()
    for path in files:
        module = module_name_for(root, path)
        try:
            tree = ast.parse(path.read_text(encoding="utf-8-sig", errors="replace"))
        except SyntaxError:
            continue
        stack: list[tuple[str, str]] = []

        class _Names(ast.NodeVisitor):
            def visit_ClassDef(self, node):
                qual = ".".join([n for _k, n in stack] + [node.name])
                classes.add((module, qual))
                stack.append(("class", node.name))
                self.generic_visit(node)
                stack.pop()

            def _fn(self, node):
                qual = ".".join([n for _k, n in stack] + [node.name])
                functions.add((module, qual))
                stack.append(("function", node.name))
                self.generic_visit(node)
                stack.pop()

            visit_FunctionDef = _fn
            visit_AsyncFunctionDef = _fn

        _Names().visit(tree)
    return functions, classes


@dataclass
class Ledger:
    files_scanned: int
    sites: list[SpawnSite]
    wrappers: list[Wrapper]


def scan_repository(root: Path) -> Ledger:
    global _SCANNED_FUNCTIONS, _SCANNED_CLASSES
    root = Path(root).resolve()
    files = collect_files(root)
    _SCANNED_FUNCTIONS, _SCANNED_CLASSES = _prepass(root, files)

    scans: list[_ModuleScan] = []
    for path in files:
        scan = _ModuleScan(root, path)
        try:
            tree = ast.parse(path.read_text(encoding="utf-8-sig", errors="replace"),
                             filename=str(path))
        except SyntaxError:
            continue
        scan.visit(tree)
        scans.append(scan)

    # Index every function by module+qualname.
    functions: dict[tuple[str, str], FunctionInfo] = {}
    for scan in scans:
        for qual, info in scan.functions.items():
            functions[(info.module, qual)] = info

    # Edges: explicit calls + nested definitions (a nested def is reached when
    # its enclosing function is reached).
    edges: dict[tuple[str, str], set[tuple[str, str]]] = {}
    for key, info in functions.items():
        targets: set[tuple[str, str]] = set()
        for target in info.local_calls | info.imported_calls:
            if target in functions:
                targets.add(target)
        for nested in info.nested:
            nested_key = (info.module, nested)
            if nested_key in functions:
                targets.add(nested_key)
        edges[key] = targets

    reach: dict[tuple[str, str], set[str]] = {
        key: set(info.direct) for key, info in functions.items()
    }
    changed = True
    while changed:
        changed = False
        for key, targets in edges.items():
            for target in targets:
                if not reach[key] >= reach[target]:
                    reach[key] |= reach[target]
                    changed = True

    sites = [site for scan in scans for site in scan.sites]
    site_by_key = {site.key: site for site in sites}

    wrappers = []
    for key, reached_site_keys in reach.items():
        info = functions[key]
        if reached_site_keys and not info.direct:
            reached_sites = [site_by_key[k] for k in reached_site_keys if k in site_by_key]
            wrappers.append(Wrapper(
                file=info.file, line=info.def_line, qualname=info.qualname,
                module=info.module,
                site_keys=tuple(sorted(reached_site_keys)),
                reaches=tuple(sorted({s.call for s in reached_sites}))))
    wrappers.sort(key=lambda w: (w.file, w.line, w.qualname))
    sites.sort(key=lambda s: (s.file, s.line, s.col, s.call, s.kind))
    return Ledger(files_scanned=len(files), sites=sites, wrappers=wrappers)


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------
CONTAINED = "contained"
HELPER_ALLOWED = "helper_allowed"
OPEN_GAP = "open_gap"

# Explicit follow-ups for every site that is not yet contained. This is the
# honest part of the ledger: an open gap is recorded, not hidden.
OPEN_GAP_FOLLOW_UP: dict[str, str] = {
    "config/settings.py": (
        "Import-time engine version probes. They launch only an installed local "
        "binary with a fixed flag and no target, but they are not routed through "
        "the contained launcher. Follow-up: move probes behind an explicit "
        "post-start diagnostic that uses _spawn_engine_proc (or a contained "
        "equivalent) and remove import-time spawning."),
    "aegis/fabric": (
        "Capability Fabric provider spawns. Not authoritative under the default "
        "MODE_AUTHORITATIVE_LEGACY posture (FABRIC_CEILING=SHADOW_IMPORT, "
        "FABRIC_OWNERSHIP=LEGACY). Follow-up: route every provider/provider-version "
        "spawn through the contained launcher before any authoritative fabric mode "
        "is enabled."),
    "aegis/intel": (
        "Legacy scan helpers outside the four primary engines. Follow-up: route "
        "through the contained launcher or retire the helper."),
}


def classify_site(site: SpawnSite) -> str:
    if (site.module == "aegis.intel.engines"
            and site.qualname == "_spawn_engine_proc.factory"):
        # The single launch primitive in engines.py is the popen_factory that
        # create_contained_process drives with CREATE_SUSPENDED -> assign ->
        # resume. It is never called directly.
        return CONTAINED
    if site.call == "subprocess.Popen" and (
        site.qualname.endswith("_contained_probe")
        or site.qualname.endswith("run_contained.<locals>.<lambda>")
        or (site.module == "aegis.fabric.contained_exec" and site.qualname == "run_contained")
    ):
        # Popen used only as popen_factory passed to create_contained_process inside a
        # contained helper (suspended->assign->resume). Same containment pattern as
        # engines._spawn_engine_proc.factory.
        return CONTAINED
    if site.module == "aegis.fabric.process_tree":
        # The contained launcher itself plus taskkill/terminate helpers; they
        # either create under containment or kill, they never start a provider
        # uncontained.
        return HELPER_ALLOWED
    if site.file.startswith("tools/"):
        # Operator tooling, never imported by the server.
        return HELPER_ALLOWED
    return OPEN_GAP


def follow_up_for(site: SpawnSite) -> str | None:
    if classify_site(site) != OPEN_GAP:
        return None
    for prefix, note in OPEN_GAP_FOLLOW_UP.items():
        if site.file == prefix or site.file.startswith(prefix + "/"):
            return note
    return "Unclassified launch site: manual review required."


def classify_wrapper(wrapper: Wrapper, site_by_key: dict[str, SpawnSite]) -> str:
    """Classify a wrapper by the classifications of the concrete sites it reaches.

    A wrapper is only ever as contained as the least contained spawn it can
    reach, so an ``open_gap`` anywhere dominates. Mixed helper+contained wrappers
    are reported explicitly rather than rounded up to ``contained``.
    """
    classifications = {
        classify_site(site_by_key[key])
        for key in wrapper.site_keys
        if key in site_by_key
    }
    if not classifications:
        return OPEN_GAP
    if OPEN_GAP in classifications:
        return OPEN_GAP
    if classifications == {CONTAINED}:
        return CONTAINED
    if classifications == {HELPER_ALLOWED}:
        return HELPER_ALLOWED
    return "+".join(sorted(classifications))


def ledger_payload(ledger: Ledger) -> dict:
    site_by_key = {site.key: site for site in ledger.sites}
    return {
        "files_scanned": ledger.files_scanned,
        "sites": [
            {
                "key": site.key,
                "file": site.file,
                "line": site.line,
                "col": site.col,
                "call": site.call,
                "qualname": site.qualname,
                "module": site.module,
                "kind": site.kind,
                "classification": classify_site(site),
                "follow_up": follow_up_for(site),
            }
            for site in ledger.sites
        ],
        "wrappers": [
            {
                "key": wrapper.key,
                "file": wrapper.file,
                "line": wrapper.line,
                "qualname": wrapper.qualname,
                "module": wrapper.module,
                "reaches": list(wrapper.reaches),
                "reaches_sites": list(wrapper.site_keys),
                "classification": classify_wrapper(wrapper, site_by_key),
            }
            for wrapper in ledger.wrappers
        ],
    }


def main(argv: list[str] | None = None) -> int:
    import sys

    argv = list(sys.argv[1:] if argv is None else argv)
    root = Path(argv[0]).resolve() if argv else Path.cwd()
    ledger = scan_repository(root)
    print(json.dumps(ledger_payload(ledger), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
