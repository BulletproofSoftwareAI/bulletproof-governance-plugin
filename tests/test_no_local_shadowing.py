"""No function reads a module-level name that it rebinds locally later (pyflakes F823).

hooks/memory_integrity_hook.py had `from datetime import datetime, timezone` inside main()
(line 155, a branch taken only after a block). Python then treats `datetime` as a local of
the whole function, so line 139 raised UnboundLocalError on every memory_store call; the
FAIL-OPEN handler allowed the write, and its own log line hit the same error, so nothing was
recorded. This check needs no new dependency (pyflakes and ruff are not in the pinned dev
set): it parses each file and flags a name that a function binds in its own scope (an
import, an assignment, a loop or with target, an except alias) when the module also binds it
and the function reads it at an earlier line than its first local binding.
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCANNED = ("hooks", "governance/lib", "guards", "scripts", "change_impact")


def _module_names(tree: ast.Module) -> set:
    names = set()
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                names.add((a.asname or a.name).split(".")[0])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in targets:
                for n in ast.walk(t):
                    if isinstance(n, ast.Name):
                        names.add(n.id)
    return names


def _own_scope(fn):
    """Yield the nodes of fn's own scope: nested functions, lambdas and classes are skipped."""
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            # Their defaults and decorators run in fn's scope; their bodies do not.
            if not isinstance(node, ast.Lambda):
                stack.extend(node.decorator_list)
            if not isinstance(node, ast.ClassDef):
                stack.extend(node.args.defaults + [d for d in node.args.kw_defaults if d])
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                yield ("bind", node.name, node.lineno)
            continue
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            # A comprehension's first iterable runs in fn's scope; the rest is its own.
            stack.append(node.generators[0].iter)
            continue
        yield ("node", node, None)
        stack.extend(ast.iter_child_nodes(node))


def find_shadowing(path: Path) -> list:
    src = path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(path))
    module = _module_names(tree)
    found = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        declared = set()
        binds, loads = {}, {}
        for kind, node, line in _own_scope(fn):
            if kind == "bind":
                binds.setdefault(node, line)
                continue
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                declared.update(node.names)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for a in node.names:
                    if a.name != "*":
                        name = (a.asname or a.name).split(".")[0]
                        binds[name] = min(binds.get(name, node.lineno), node.lineno)
            elif isinstance(node, ast.Name):
                if isinstance(node.ctx, ast.Load):
                    loads[node.id] = min(loads.get(node.id, node.lineno), node.lineno)
                else:
                    binds[node.id] = min(binds.get(node.id, node.lineno), node.lineno)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                binds[node.name] = min(binds.get(node.name, node.lineno), node.lineno)
        params = {a.arg for a in fn.args.args + fn.args.posonlyargs + fn.args.kwonlyargs}
        params |= {a.arg for a in (fn.args.vararg, fn.args.kwarg) if a}
        for name, first_bind in binds.items():
            if name in declared or name in params or name not in module:
                continue
            if name in loads and loads[name] < first_bind:
                found.append("%s:%d %s() reads %r before its local binding at line %d"
                             % (path.relative_to(ROOT), loads[name], fn.name, name, first_bind))
    return found


def _files():
    for d in SCANNED:
        yield from sorted((ROOT / d).rglob("*.py"))


def test_no_function_reads_a_name_it_rebinds_later():
    found = []
    for f in _files():
        if "/tests/" in str(f) or f.name.startswith("test_"):
            continue
        found += find_shadowing(f)
    assert not found, "\n".join(found)


@pytest.mark.parametrize("body,expect", [
    ("from datetime import datetime\ndef f():\n    x = datetime.now()\n    from datetime import datetime\n", 1),
    ("import os\ndef f():\n    os.getcwd()\n    os = None\n", 1),
    ("import os\ndef f():\n    global os\n    os.getcwd()\n    os = None\n", 0),
    ("import os\ndef f():\n    from os import path\n    return os.getcwd()\n", 0),
    ("import os\ndef f(os):\n    return os\n", 0),
    ("import os\ndef f():\n    def g():\n        os = 1\n    return os.getcwd()\n", 0),
])
def test_checker_finds_the_bug_class(tmp_path, body, expect):
    """The checker flags the memory_integrity_hook shape and ignores look-alikes."""
    p = tmp_path / "m.py"
    p.write_text(body)
    global ROOT
    old, ROOT = ROOT, tmp_path
    try:
        assert len(find_shadowing(p)) == expect, find_shadowing(p)
    finally:
        ROOT = old
