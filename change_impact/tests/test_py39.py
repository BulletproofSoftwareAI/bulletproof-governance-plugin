#!/usr/bin/env python3
"""REQ-016 / REQ-017: every module runs under /usr/bin/python3 3.9, stdlib only,
no network or process-spawning surface in the runtime modules (spec §1, §16 L-2).

Run: /usr/bin/python3 tests/test_py39.py
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import GOV_DIR, PY, check, main  # noqa: E402

RUNTIME = ["change_impact_classifier.py", "impact_ledger.py", "change_impact_gate.py"]

FORBIDDEN_IMPORTS = {
    "socket", "ssl", "urllib", "http", "subprocess", "asyncio", "requests",
    "pty", "ctypes", "smtplib", "importlib", "multiprocessing",
}
FORBIDDEN_BARE_CALLS = {"eval", "exec", "compile", "__import__"}
FORBIDDEN_OS_PREFIXES = ("system", "popen", "exec", "spawn", "fork")


def _all_py_files():
    out = []
    for name in sorted(os.listdir(GOV_DIR)):
        if name.endswith(".py"):
            out.append(os.path.join(GOV_DIR, name))
    return out


def _forbidden_in(path):
    """Return a list of human-readable violations in one file."""
    with open(path, "rb") as fh:
        tree = ast.parse(fh.read(), path)
    bad = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name.split(".")[0] in FORBIDDEN_IMPORTS:
                    bad.append("import %s (line %d)" % (a.name, node.lineno))
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".")[0]
            if mod in FORBIDDEN_IMPORTS:
                bad.append("from %s import (line %d)" % (node.module, node.lineno))
            if mod == "os":
                for a in node.names:
                    if a.name.startswith(FORBIDDEN_OS_PREFIXES):
                        bad.append("from os import %s (line %d)" % (a.name, node.lineno))
        elif isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name) and f.id in FORBIDDEN_BARE_CALLS:
                bad.append("call %s() (line %d)" % (f.id, node.lineno))
            if (isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name)
                    and f.value.id == "os" and f.attr.startswith(FORBIDDEN_OS_PREFIXES)):
                bad.append("call os.%s() (line %d)" % (f.attr, node.lineno))
    return bad


def case_runtime_files_exist():
    missing = [f for f in RUNTIME if not os.path.isfile(os.path.join(GOV_DIR, f))]
    check(not missing, "missing runtime files: %s" % missing)


def case_compile_under_system_python():
    r = subprocess.run([PY, "-c", "import sys;print(sys.version_info[:2])"],
                       capture_output=True, text=True, timeout=30)
    check(r.stdout.strip() == "(3, 9)", "interpreter is %r, expected (3, 9)" % r.stdout.strip())
    files = _all_py_files()
    check(len(files) >= len(RUNTIME), "no python files found in %s" % GOV_DIR)
    code = ("import sys\nfor p in sys.argv[1:]:\n"
            "    compile(open(p,'rb').read(), p, 'exec')\n")
    r = subprocess.run([PY, "-I", "-c", code] + files, capture_output=True, text=True, timeout=60)
    check(r.returncode == 0, "compile failed under /usr/bin/python3: %s" % r.stderr[-800:])


def case_future_annotations_first():
    bad = []
    for path in _all_py_files():
        with open(path, "rb") as fh:
            tree = ast.parse(fh.read(), path)
        body = list(tree.body)
        if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
                and isinstance(body[0].value.value, str):
            body = body[1:]
        first = body[0] if body else None
        ok = (isinstance(first, ast.ImportFrom) and first.module == "__future__"
              and any(a.name == "annotations" for a in first.names))
        if not ok:
            bad.append(os.path.basename(path))
    check(not bad, "first statement is not 'from __future__ import annotations': %s" % bad)


def case_ast_forbidden_scan():
    problems = {}
    for name in RUNTIME:
        path = os.path.join(GOV_DIR, name)
        if os.path.isfile(path):
            v = _forbidden_in(path)
            if v:
                problems[name] = v
    check(not problems, "forbidden imports/calls in runtime modules: %s" % problems)


def case_runtime_import_probe():
    for name in RUNTIME:
        mod = name[:-3]
        code = "import sys; sys.path.insert(0, %r); import %s" % (GOV_DIR, mod)
        r = subprocess.run([PY, "-I", "-B", "-c", code], capture_output=True, text=True,
                           timeout=30, cwd="/")
        check(r.returncode == 0 and r.stderr == "",
              "import probe %s: rc=%s stderr=%r" % (mod, r.returncode, r.stderr[-500:]))


CASES = [
    ("runtime_files_exist", case_runtime_files_exist),
    ("compile_under_system_python", case_compile_under_system_python),
    ("future_annotations_first", case_future_annotations_first),
    ("ast_forbidden_scan", case_ast_forbidden_scan),
    ("runtime_import_probe", case_runtime_import_probe),
]

if __name__ == "__main__":
    main("test_py39", CASES)
