"""No function reads a module-level or builtin name before a local binding has surely run.

hooks/memory_integrity_hook.py had `from datetime import datetime, timezone` inside main()
(line 155, a branch taken only after a block). Python then treats `datetime` as a local of
the whole function, so line 139 raised UnboundLocalError on every memory_store call; the
FAIL-OPEN handler allowed the write, and its own log line hit the same error, so nothing was
recorded.

The rule (the pyflakes F823 class, made structural): when a function binds a module-level
or builtin name in its own scope, every read of that name must be dominated by a binding,
that is an earlier statement in an enclosing block that binds it, or an enclosing for
target, with-as, except-as or match capture. A binding inside an earlier branch does not
count, so a read in a sibling branch, or earlier in a loop body, is flagged. Reads inside
nested lambdas, comprehensions and defs count unless that scope binds the name itself;
`x += 1` counts as a read. No new dependency: pyflakes and ruff are not in the hash-pinned
dev set.

Known limits (false negatives, rare; noted by review): names bound only in an enclosing
function (one scope down), `nonlocal` rebinding from a nested scope, an earlier binding
undone by `del` or by an `except ... as` of the same name, and module-level match captures,
walrus and star imports.
"""
from __future__ import annotations

import ast
import builtins
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCANNED = ("hooks", "governance/lib", "guards", "scripts", "change_impact")
BUILTINS = frozenset(dir(builtins)) - {"__doc__", "__name__", "__spec__", "__loader__",
                                       "__package__", "__file__", "__builtins__"}
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef,
           ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _target_names(node):
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            yield n.id
        elif isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
            yield n.name
        elif isinstance(n, ast.MatchMapping) and n.rest:
            yield n.rest


def module_names(tree: ast.Module) -> set:
    """Every name bound at module level, including inside module-level if/try/with/for."""
    names = set()
    stack = list(tree.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
            continue
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                if a.name != "*":
                    names.add((a.asname or a.name).split(".")[0])
            continue
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            for t in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                names.update(_target_names(t))
            continue
        if isinstance(node, (ast.For, ast.AsyncFor)):
            names.update(_target_names(node.target))
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    names.update(_target_names(item.optional_vars))
        if isinstance(node, ast.ExceptHandler) and node.name:
            names.add(node.name)
        for field in ("body", "orelse", "finalbody", "handlers"):
            stack.extend(getattr(node, field, []) or [])
    return names


def _binds_of(stmt):
    """Names a statement definitely binds once it has run (None when not definite)."""
    if isinstance(stmt, (ast.Import, ast.ImportFrom)):
        return {(a.asname or a.name).split(".")[0] for a in stmt.names if a.name != "*"}
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return {stmt.name}
    if isinstance(stmt, ast.Assign):
        return {n for t in stmt.targets for n in _target_names(t)}
    if isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
        return set(_target_names(stmt.target))
    if isinstance(stmt, ast.AugAssign):
        return set(_target_names(stmt.target))
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        return {n for i in stmt.items if i.optional_vars is not None
                for n in _target_names(i.optional_vars)}
    return set()


def _local_binds(fn):
    """Every name fn binds in its own scope (any branch), and the names it declares global."""
    binds, declared = set(), set()
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            declared.update(node.names)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            binds.update(_binds_of(node))
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            binds.add(node.id)
        elif isinstance(node, ast.NamedExpr):
            binds.add(node.target.id)  # PEP 572: binds in fn even inside a comprehension
        elif isinstance(node, ast.ExceptHandler) and node.name:
            binds.add(node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            binds.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            binds.add(node.rest)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            binds.add(node.name)
            continue  # its body is its own scope
        if isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            # only a walrus inside binds in fn
            stack.extend(n for n in ast.walk(node) if isinstance(n, ast.NamedExpr))
            continue
        stack.extend(ast.iter_child_nodes(node))
    args = fn.args
    params = {a.arg for a in args.args + args.posonlyargs + args.kwonlyargs}
    params |= {a.arg for a in (args.vararg, args.kwarg) if a}
    return binds - params, declared


def _dominated(name, chain):
    """chain: [fn, ..., parent, node]. True when a binding of name surely ran before node."""
    for parent, child in zip(chain, chain[1:]):
        if isinstance(parent, (ast.For, ast.AsyncFor)) and child in parent.body \
                and name in set(_target_names(parent.target)):
            return True
        if isinstance(parent, ast.ExceptHandler) and parent.name == name and child in parent.body:
            return True
        if isinstance(parent, (ast.With, ast.AsyncWith)) and child in parent.body \
                and name in _binds_of(parent):
            return True
        if isinstance(parent, ast.match_case) and child in parent.body \
                and name in set(_target_names(parent.pattern)):
            return True
        for field in ("body", "orelse", "finalbody", "handlers"):
            block = getattr(parent, field, None)
            if isinstance(block, list) and child in block:
                if any(name in _binds_of(prev) for prev in block[:block.index(child)]):
                    return True
    return False


def _reads(fn, names):
    """(node, ancestor chain) for every read of one of names that resolves to fn's scope."""
    out = []

    def walk(node, chain, shadow):
        chain = chain + [node]
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) \
                and node.id in names and node.id not in shadow:
            out.append((node, chain))
        if isinstance(node, ast.AugAssign):
            for n in _target_names(node.target):
                if n in names and n not in shadow:
                    out.append((node, chain))  # x += 1 reads x first
        if node is not fn and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            # Decorators, defaults and annotations run in fn's scope; only the body is the
            # nested scope's own.
            outer_parts = list(node.args.defaults) + [d for d in node.args.kw_defaults if d]
            if not isinstance(node, ast.Lambda):
                outer_parts += list(node.decorator_list)
                outer_parts += [a.annotation for a in node.args.args + node.args.posonlyargs
                                + node.args.kwonlyargs if a.annotation is not None]
                if node.returns is not None:
                    outer_parts.append(node.returns)
            for part in outer_parts:
                walk(part, chain, shadow)
            own, _ = _local_binds(node)  # a nested def's own local is not fn's
            inner = shadow | own
            if not isinstance(node, ast.Lambda):
                inner |= {a.arg for a in node.args.args + node.args.posonlyargs + node.args.kwonlyargs}
            body = node.body if isinstance(node.body, list) else [node.body]
            for child in body:
                walk(child, chain, inner)
            return
        for child in ast.iter_child_nodes(node):
            walk(child, chain, shadow)

    for child in ast.iter_child_nodes(fn):
        walk(child, [fn], set())
    return out


def find_shadowing(path: Path, root: Path = ROOT) -> list:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    outer = module_names(tree) | BUILTINS
    found = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        binds, declared = _local_binds(fn)
        names = (binds & outer) - declared
        if not names:
            continue
        seen = set()
        for node, chain in _reads(fn, names):
            name = node.id if isinstance(node, ast.Name) else next(iter(_target_names(node.target)))
            if name in seen or _dominated(name, chain):
                continue
            seen.add(name)
            found.append("%s:%d %s() reads %r where no local binding has surely run, but "
                         "binds it locally, so the module-level or builtin %r is shadowed"
                         % (path.relative_to(root), node.lineno, fn.name, name, name))
    return found


def _scanned_files():
    files = []
    for d in SCANNED:
        base = ROOT / d
        assert base.is_dir(), "scanned directory missing: %s" % d
        for f in sorted(base.rglob("*.py")):
            parts = f.relative_to(ROOT).parts
            if "tests" in parts or f.name.startswith("test_"):
                continue
            files.append(f)
    return files


def test_no_function_shadows_a_name_it_reads():
    files = _scanned_files()
    assert len(files) > 50, "only %d files scanned" % len(files)
    found = [x for f in files for x in find_shadowing(f)]
    assert not found, "\n".join(found)


@pytest.mark.parametrize("body,expect", [
    # the memory_integrity_hook shape
    ("from datetime import datetime\ndef f():\n    x = datetime.now()\n    from datetime import datetime\n", 1),
    # the read comes later in the source but can run first (branch)
    ("import os\ndef f(a):\n    if a:\n        from os import path as os\n    else:\n        os.getcwd()\n", 1),
    # a read inside a comprehension, before the local import
    ("from datetime import datetime\ndef f(xs):\n    y = [datetime.now() for _ in xs]\n    from datetime import datetime\n", 1),
    # a read inside a lambda
    ("import os\ndef f():\n    g = lambda: os.getcwd()\n    os = None\n    return g\n", 1),
    # a shadowed builtin
    ("def f(x):\n    n = len(x)\n    len = 0\n    return n\n", 1),
    # augmented assignment
    ("import os\ndef f():\n    os += 1\n", 1),
    # a module-level try import
    ("try:\n    import json\nexcept ImportError:\n    json = None\ndef f():\n    json.dumps(1)\n    json = 2\n", 1),
    # a match capture
    ("import os\ndef f(v):\n    os.getcwd()\n    match v:\n        case [os]:\n            pass\n", 1),
    # a walrus in a comprehension binds in the function
    ("import os\ndef f(xs):\n    os.getcwd()\n    return [(os := x) for x in xs]\n", 1),
    # a nested def's default runs in the outer scope
    ("import os\ndef f():\n    def g(p=os.sep):\n        return p\n    import os\n", 1),
    # dominated reads (must not flag): after a local import, in a for / with / except / match body
    ("import os\ndef f():\n    import os\n    return os.getcwd()\n", 0),
    ("import os\ndef f(xs):\n    for os in xs:\n        print(os)\n", 0),
    ("import os\ndef f():\n    with open('x') as os:\n        return os.read()\n", 0),
    ("import os\ndef f():\n    try:\n        pass\n    except OSError as os:\n        return os\n", 0),
    ("import os\ndef f(v):\n    match v:\n        case [os]:\n            return os\n", 0),
    ("import os\ndef f(a):\n    if a:\n        import os\n        return os.getcwd()\n", 0),
    # not the bug: global, parameter, nested def's own local, unrelated local
    ("import os\ndef f():\n    global os\n    os.getcwd()\n    os = None\n", 0),
    ("import os\ndef f(os):\n    return os\n", 0),
    ("import os\ndef f():\n    def g():\n        os = 1\n        return os\n    return os.getcwd()\n", 0),
    ("import os\ndef f():\n    from os import path\n    return os.getcwd()\n", 0),
    ("def f():\n    total = 0\n    return total\n", 0),
])
def test_checker_finds_the_bug_class(tmp_path, body, expect):
    p = tmp_path / "m.py"
    p.write_text(body)
    got = find_shadowing(p, tmp_path)
    assert len(got) == expect, got
