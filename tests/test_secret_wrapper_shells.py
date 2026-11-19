"""The secret-output guard's rewrite RUNS, in every shell Claude Code's Bash tool may use.

guards/secret_output_guard.py rewrites a secret-touching command so that its output goes
through guards/redact-secrets.py. From 0.3.4 to 0.3.8 the rewrite was
'{ cmd\\n; } 2>&1 | ...': bash refuses a line that starts with ";" ("syntax error near
unexpected token `;'", exit 2), so every rewritten command failed to run under bash, the
shell of the Bash tool in the Bulletproof workspace. Nothing leaked; nothing ran either.

Each test here takes the command the guard itself emits and runs it under /bin/bash, bash
invoked as sh (POSIX mode), and zsh where one is installed, then checks three things: the
command ran (its marker line is in the output), its exit code is the original one, and the
key-shaped value in the file it printed came back redacted. One command ends in a
"# comment", which is why the rewrite keeps a newline before "}".

The mutant tests run the same check on the two earlier shapes and require it to FAIL: the
0.3.8 shape under bash, and the shape without zsh's pipestatus under zsh (it exits 0 for a
command that exited 3).
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GUARD = ROOT / "guards" / "secret_output_guard.py"

# A value of the shape the redactor masks as aws-key, built here so that no key-shaped
# literal sits in the repository. It is a fixture, not a credential for anything.
FAKE_KEY = "AKIA" + "Q" * 16
MARKER = "the-command-ran"

OLD_TEMPLATE = '{ %s\n; } 2>&1 | python3 %s ; exit "${PIPESTATUS[0]}"'           # 0.3.4-0.3.8
BASH_ONLY_TEMPLATE = '{ %s\n} 2>&1 | python3 %s ; exit "${PIPESTATUS[0]}"'       # no zsh code

CASES = [
    # (command, exit code it must keep)
    (f"echo {MARKER}; cat .env", 0),
    (f"echo {MARKER}; cat .env; (exit 3)", 3),
    (f"echo {MARKER}; cat .env # print it", 0),
    (f"echo {MARKER}; cat .env; false # and fail", 1),
    (f"echo {MARKER} >&2; cat .env >&2; (exit 4)", 4),
]


def _guard_module():
    spec = importlib.util.spec_from_file_location("secret_output_guard_under_test", GUARD)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _shells(tmp_path):
    """(label, argv prefix) for each shell to run the rewrite under."""
    shells = [("bash", ["/bin/bash", "-c"])]
    as_sh = tmp_path / "bin-sh" / "sh"
    as_sh.parent.mkdir()
    as_sh.symlink_to("/bin/bash")          # bash started under the name sh: POSIX mode
    shells.append(("bash-as-sh", [str(as_sh), "-c"]))
    zsh = shutil.which("zsh")
    if zsh:
        shells.append(("zsh", [zsh, "-c"]))
    return shells


def _workdir(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    (work / ".env").write_text("PLAIN=1\nAWS_KEY_ID=%s\n" % FAKE_KEY)
    return work


def _env():
    # python3 on PATH is this interpreter, as the rewrite calls "python3" by name.
    bindir = Path(sys.executable).parent
    return {"PATH": f"{bindir}:/usr/bin:/bin", "HOME": "/nonexistent",
            "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1"}


def _run(argv, wrapped, work):
    p = subprocess.run(argv + [wrapped], cwd=str(work), env=_env(), capture_output=True,
                       text=True, timeout=60)
    return p.returncode, p.stdout + p.stderr


def _problems(argv, wrapped, rc_want, work):
    """What is wrong with running WRAPPED under ARGV; empty when it ran as it must."""
    rc, out = _run(argv, wrapped, work)
    bad = []
    if MARKER not in out:
        bad.append(f"the command did not run (rc={rc}): {out[-300:]!r}")
    if rc != rc_want:
        bad.append(f"exit code {rc}, the command's own is {rc_want}")
    if FAKE_KEY in out:
        bad.append("the key-shaped value came back unredacted")
    if MARKER in out and "AWS_KEY_ID=<redacted:" not in out:
        bad.append("the output carries no redaction")
    return bad


def _guard_rewrite(cmd):
    p = subprocess.run([sys.executable, str(GUARD)],
                       input=json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}}),
                       capture_output=True, text=True, timeout=30)
    hso = json.loads(p.stdout)["hookSpecificOutput"]
    assert hso["hookEventName"] == "PreToolUse" and hso["permissionDecision"] == "allow", hso
    return hso["updatedInput"]["command"]


@pytest.mark.parametrize("cmd, rc_want", CASES)
def test_the_rewrite_runs_keeps_the_exit_code_and_redacts(tmp_path, cmd, rc_want):
    wrapped = _guard_rewrite(cmd)
    assert wrapped == _guard_module().wrap(cmd)
    work = _workdir(tmp_path)
    failures = {label: bad for label, argv in _shells(tmp_path)
                if (bad := _problems(argv, wrapped, rc_want, work))}
    assert not failures, failures


def test_the_unwrapped_command_does_print_the_key(tmp_path):
    """Control: without the rewrite the fixture value is printed, so the redaction check
    above can fail."""
    work = _workdir(tmp_path)
    rc, out = _run(["/bin/bash", "-c"], CASES[0][0], work)
    assert rc == 0 and FAKE_KEY in out and MARKER in out


def _mutant_failures(tmp_path, template, shell_label):
    mod = _guard_module()
    work = _workdir(tmp_path)
    argv = dict(_shells(tmp_path))[shell_label]
    return [bad for cmd, rc_want in CASES
            if (bad := _problems(argv, template % (cmd, mod.REDACTOR), rc_want, work))]


def test_mutant_the_0_3_8_shape_fails_under_bash(tmp_path):
    failures = _mutant_failures(tmp_path, OLD_TEMPLATE, "bash")
    assert len(failures) == len(CASES), failures
    assert all(any("did not run" in b for b in bad) for bad in failures), failures


def test_mutant_the_0_3_8_shape_fails_under_bash_as_sh(tmp_path):
    failures = _mutant_failures(tmp_path, OLD_TEMPLATE, "bash-as-sh")
    assert len(failures) == len(CASES), failures


@pytest.mark.skipif(not shutil.which("zsh"), reason="no zsh on this host")
def test_mutant_without_pipestatus_zsh_loses_the_exit_code(tmp_path):
    failures = _mutant_failures(tmp_path, BASH_ONLY_TEMPLATE, "zsh")
    # Every case with a non-zero code fails, on its exit code alone.
    nonzero = [c for c in CASES if c[1] != 0]
    assert len(failures) == len(nonzero), failures
    assert all(len(bad) == 1 and "exit code 0" in bad[0] for bad in failures), failures


def test_the_template_is_the_one_the_guard_uses():
    mod = _guard_module()
    assert mod.wrap("x") == mod.WRAP_TEMPLATE % ("x", mod.REDACTOR)
    assert "\n;" not in mod.WRAP_TEMPLATE
