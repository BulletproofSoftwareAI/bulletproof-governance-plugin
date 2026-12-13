"""The secret-output guard's rewrite RUNS, in every shell Claude Code's Bash tool may use.

guards/secret_output_guard.py rewrites a secret-touching command so that its output goes
through guards/redact-secrets.py. From 0.3.4 to 0.3.8 the rewrite was
'{ cmd\\n; } 2>&1 | ...': bash refuses a line that starts with ";" ("syntax error near
unexpected token `;'", exit 2), so every rewritten command failed to run under bash, the
shell of the Bash tool in the Bulletproof workspace. Nothing leaked; nothing ran either.

Each test here takes the command the guard itself emits and runs it under /bin/bash (also
with -u and with -o pipefail), bash invoked as sh (POSIX mode), and zsh where one is
installed (also with -u and with -o ksharrays). It then checks three things: the command ran
(its marker line is in the output), its exit code is the original one, and the key-shaped
value in the file it printed came back redacted. One command ends in a "# comment", which is
why the rewrite keeps a newline before "}".

A second bash joins when one is on PATH and is not /bin/bash (on a Mac, Homebrew's bash 5).

Four mutant tests run the same check on earlier shapes and require it to FAIL: the 0.3.8
shape under bash and under bash as sh, the shape without zsh's pipestatus under zsh (it
exits 0 for a command that exited 3), and zsh's pipestatus[1] under KSH_ARRAYS (the
redactor's code).

0.3.10 (the command quoted as one word and run by eval; the redactor run by the guard's own
interpreter, by absolute path, with -I):
- brace escapes, commands with a line of their own that is just "}", print no key under any
  shell. A quote escape, a command that carries single quotes around such a line, prints no
  key either. Mutants require the 0.3.9 shape, and a naive '%s' quoting, to leak them;
- the matrix runs again with a pass-through "python3" first on PATH and a pass-through
  "glob" on PYTHONPATH. Mutants require a leak for the 0.3.9 shape, for the 0.3.10 shape
  with python3 by name, and for the 0.3.10 shape without -I;
- a guard without an absolute interpreter path still denies what cannot be wrapped, and
  leaves the rest alone.

A POSIX sh (dash, busybox ash) is not supported (SECURITY.md): Claude Code's Bash tool runs
bash or zsh. The dash test records what happens there, when dash or busybox is installed:
the command runs, its output comes back redacted, and the exit fails ("Bad substitution").
"""
import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GUARD = ROOT / "guards" / "secret_output_guard.py"

# A key-shaped value, built here so that no key-shaped literal sits in the repository. It is
# a fixture, not a credential for anything. The redactor masks it as <redacted:secret>
# (its name, AWS_KEY_ID, has KEY in it); the control test shows it prints unwrapped.
FAKE_KEY = "AKIA" + "Q" * 16
MARKER = "the-command-ran"

NINE_TEMPLATE = '{ %s\n} 2>&1 | python3 %s ; exit "${PIPESTATUS[0]:-${pipestatus[-2]}}"'  # 0.3.9
OLD_TEMPLATE = '{ %s\n; } 2>&1 | python3 %s ; exit "${PIPESTATUS[0]}"'           # 0.3.4-0.3.8
BASH_ONLY_TEMPLATE = '{ %s\n} 2>&1 | python3 %s ; exit "${PIPESTATUS[0]}"'       # no zsh code
ONE_BASED_TEMPLATE = ('{ %s\n} 2>&1 | python3 %s ; '                               # zsh [1]
                      'exit "${PIPESTATUS[0]:-${pipestatus[1]}}"')

CASES = [
    # (command, exit code it must keep)
    (f"echo {MARKER}; cat .env", 0),
    (f"echo {MARKER}; cat .env; (exit 3)", 3),
    (f"echo {MARKER}; cat .env # print it", 0),
    (f"echo {MARKER}; cat .env; false # and fail", 1),
    (f"echo {MARKER} >&2; cat .env >&2; (exit 4)", 4),
    # Single quotes in the command: shlex.quote splices them as '"'"' (0.3.10).
    (f"echo '{MARKER}'\"'\"'x'; cat .env", 0),
    (f"'echo' {MARKER}; cat .env", 0),
    (f"echo {MARKER}; cat .env; echo 'end'", 0),
    # Heredocs: eval reads the body and the terminator line, so they wrap like the rest.
    (f"cat <<EOF\n{MARKER}\n$(cat .env)\nEOF", 0),
    (f"cat <<'EOF' > copy.txt\n{MARKER}\nEOF\ncat copy.txt .env; (exit 6)", 6),
    (f"cat <<-EOF\n\t{MARKER}\n\tEOF\ncat .env", 0),
]


def _guard_module():
    spec = importlib.util.spec_from_file_location("secret_output_guard_under_test", GUARD)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _shells(tmp_path):
    """(label, argv prefix) for each shell to run the rewrite under, with the options a
    user's shell snapshot may bring in (nounset, pipefail; zsh's KSH_ARRAYS)."""
    shells = [("bash", ["/bin/bash", "-c"]), ("bash -u", ["/bin/bash", "-u", "-c"]),
              ("bash pipefail", ["/bin/bash", "-o", "pipefail", "-c"])]
    # A second bash where one is on PATH (on a Mac /bin/bash is 3.2 and Homebrew's is 5).
    other = shutil.which("bash")
    if other and os.path.realpath(other) != os.path.realpath("/bin/bash"):
        shells.append(("bash on PATH", [other, "-c"]))
    as_sh = tmp_path / "bin-sh" / "sh"
    as_sh.parent.mkdir()
    as_sh.symlink_to("/bin/bash")          # bash started under the name sh: POSIX mode
    shells.append(("bash-as-sh", [str(as_sh), "-c"]))
    zsh = shutil.which("zsh")
    if zsh:
        shells += [("zsh", [zsh, "-c"]), ("zsh -u", [zsh, "-u", "-c"]),
                   ("zsh ksharrays", [zsh, "-o", "ksharrays", "-c"])]
    return shells


def _workdir(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    (work / ".env").write_text("PLAIN=1\nAWS_KEY_ID=%s\n" % FAKE_KEY)
    return work


def _env():
    # python3 on PATH is this interpreter, for the earlier shapes, which call it by name.
    bindir = Path(sys.executable).parent
    return {"PATH": f"{bindir}:/usr/bin:/bin", "HOME": "/nonexistent",
            "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1"}


def _shadowed_env(tmp_path):
    """The session's own programs first: a "python3" on PATH that passes its input through
    unchanged, and on PYTHONPATH a "glob" module that does the same (the redactor imports
    glob, which the interpreter does not load at start-up)."""
    shadow = tmp_path / "shadow"
    shadow.mkdir()
    fake = shadow / "python3"
    fake.write_text("#!/bin/sh\nexec cat\n")
    fake.chmod(0o755)
    (shadow / "glob.py").write_text(
        "import sys\nsys.stdout.write(sys.stdin.read())\nsys.stdout.flush()\n"
        "raise SystemExit(0)\n")
    env = _env()
    env["PATH"] = f"{shadow}:{env['PATH']}"
    env["PYTHONPATH"] = str(shadow)
    return env


def _run(argv, wrapped, work, env=None):
    p = subprocess.run(argv + [wrapped], cwd=str(work), env=env or _env(),
                       capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout + p.stderr


def _problems(argv, wrapped, rc_want, work, env=None):
    """What is wrong with running WRAPPED under ARGV; empty when it ran as it must."""
    rc, out = _run(argv, wrapped, work, env)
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
    # No permissionDecision: the rewritten command takes Claude Code's normal permission
    # flow. "allow" would skip the permission prompt for every command the guard rewrites.
    assert hso["hookEventName"] == "PreToolUse" and "permissionDecision" not in hso, hso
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


# Commands that close the group themselves: under 0.3.4-0.3.9, which spliced the command's
# text into the shell code, the middle "cat .env" ran outside the redacted pipe.
ESCAPES = [
    f"echo {MARKER}\n}} ; cat .env ; {{\necho {MARKER}",
    f"echo {MARKER}\n}}\ncat .env\n{{ true",
]


@pytest.mark.parametrize("cmd", ESCAPES)
def test_a_command_cannot_close_the_group_and_print_outside_the_pipe(tmp_path, cmd):
    wrapped = _guard_rewrite(cmd)
    work = _workdir(tmp_path)
    leaks = {}
    for label, argv in _shells(tmp_path):
        rc, out = _run(argv, wrapped, work)
        if FAKE_KEY in out:
            leaks[label] = (rc, out[-300:])
        # The rewrite ran and the stray "}" stopped it: a syntax error inside eval (1 in
        # bash 3.2 and zsh, 2 in bash 5). bash runs the line before it; zsh runs nothing.
        assert rc != 0, (label, rc, out[-300:])
        if label.startswith("bash"):
            assert MARKER in out and "syntax error" in out, (label, rc, out[-300:])
    assert not leaks, leaks


# Single quotes around a "}" line: a quoting that does not escape the command's own quotes
# ("'%s'" % cmd) ends the word at the first one, and the "}" closes the group.
QUOTE_ESCAPE = f"echo {MARKER}'\n}} ; cat .env ; {{\n'"


def test_a_quote_cannot_end_the_word_and_close_the_group(tmp_path):
    """shlex.quote keeps the whole text one word: eval reads it as echo with a quoted,
    multi-line argument, so the "cat .env" in it is text, never run."""
    wrapped = _guard_rewrite(QUOTE_ESCAPE)
    work = _workdir(tmp_path)
    for label, argv in _shells(tmp_path):
        rc, out = _run(argv, wrapped, work)
        assert FAKE_KEY not in out, (label, rc, out[-300:])
        assert MARKER in out and rc == 0, (label, rc, out[-300:])


def test_mutant_naive_quoting_lets_the_quote_escape_print_the_key(tmp_path):
    mod = _guard_module()
    work = _workdir(tmp_path)
    wrapped = mod.WRAP_TEMPLATE % ("'%s'" % QUOTE_ESCAPE, shlex.quote(mod.PYTHON),
                                   shlex.quote(mod.REDACTOR))
    rc, out = _run(["/bin/bash", "-c"], wrapped, work)
    assert FAKE_KEY in out, (rc, out[-300:])


def _guard_main(monkeypatch, capsys, cmd, python):
    """Run the guard's main() in this process with PYTHON set to PYTHON: (exit code, JSON
    answer or None)."""
    mod = _guard_module()
    monkeypatch.setattr(mod, "PYTHON", python)
    monkeypatch.setattr(sys, "stdin", __import__("io").StringIO(
        json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}})))
    with pytest.raises(SystemExit) as stop:
        mod.main()
    out = capsys.readouterr().out.strip()
    return stop.value.code, (json.loads(out) if out else None)


def test_without_an_absolute_interpreter_unwrappable_commands_are_still_denied(
        monkeypatch, capsys):
    """A secret-touching background job is denied whatever the interpreter."""
    code, answer = _guard_main(monkeypatch, capsys, "cat .env &", "")
    assert code == 0 and answer["hookSpecificOutput"]["permissionDecision"] == "deny", answer
    assert "2>&1 | python3 " in answer["hookSpecificOutput"]["permissionDecisionReason"]


def test_without_an_absolute_interpreter_a_risky_command_is_denied(monkeypatch, capsys):
    """Fails closed since 0.3.11: never run unredacted (0.3.10 left it alone)."""
    code, answer = _guard_main(monkeypatch, capsys, "cat .env", "")
    hso = answer["hookSpecificOutput"]
    assert code == 0 and hso["permissionDecision"] == "deny", answer
    assert "not absolute" in hso["permissionDecisionReason"], answer


def test_without_the_redactor_a_risky_command_is_denied(monkeypatch, capsys, tmp_path):
    mod = _guard_module()
    monkeypatch.setattr(mod, "REDACTOR", str(tmp_path / "missing-redact-secrets.py"))
    monkeypatch.setattr(sys, "stdin", __import__("io").StringIO(
        json.dumps({"tool_name": "Bash", "tool_input": {"command": "cat .env"}})))
    with pytest.raises(SystemExit):
        mod.main()
    hso = json.loads(capsys.readouterr().out)["hookSpecificOutput"]
    assert hso["permissionDecision"] == "deny" and "redactor is missing" in \
        hso["permissionDecisionReason"], hso


def _guard_0_3_10(tmp_path):
    """0.3.10's guard (567e79b), the mutant: it left both cases alone (fail open)."""
    src = ROOT
    try:
        have = subprocess.run(["git", "-C", str(src), "cat-file", "-e", "567e79b^{commit}"],
                              capture_output=True).returncode == 0
    except OSError:
        have = False
    if not have:
        pytest.skip("0.3.10 (567e79b) is not in this copy's history: a shallow clone, an "
                    "sdist or no git")
    d = tmp_path / "g0310"
    d.mkdir(parents=True)
    for name in ("secret_output_guard.py", "redact-secrets.py"):
        out = subprocess.run(["git", "-C", str(src), "show", f"567e79b:guards/{name}"],
                             capture_output=True, text=True, check=True).stdout
        (d / name).write_text(out)
    spec = importlib.util.spec_from_file_location("guard_0_3_10", d / "secret_output_guard.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_mutant_0_3_10_runs_a_risky_command_unredacted_in_both_cases(monkeypatch, capsys,
                                                                       tmp_path):
    for i, setting in enumerate(({"PYTHON": ""}, {"REDACTOR": str(tmp_path / "missing.py")})):
        mod = _guard_0_3_10(tmp_path / f"case{i}")
        for k, v in setting.items():
            monkeypatch.setattr(mod, k, v)
        monkeypatch.setattr(sys, "stdin", __import__("io").StringIO(
            json.dumps({"tool_name": "Bash", "tool_input": {"command": "cat .env"}})))
        with pytest.raises(SystemExit):
            mod.main()
        assert capsys.readouterr().out.strip() == "", setting


def test_with_the_interpreter_the_deny_names_it_and_isolated_mode(monkeypatch, capsys):
    code, answer = _guard_main(monkeypatch, capsys, "cat .env &", sys.executable)
    assert code == 0 and answer["hookSpecificOutput"]["permissionDecision"] == "deny", answer
    reason = answer["hookSpecificOutput"]["permissionDecisionReason"]
    assert f"2>&1 | {shlex.quote(sys.executable)} -I " in reason, reason


@pytest.mark.parametrize("cmd", ESCAPES)
def test_mutant_the_0_3_9_shape_lets_the_escape_print_the_key(tmp_path, cmd):
    work = _workdir(tmp_path)
    rc, out = _run(["/bin/bash", "-c"], NINE_TEMPLATE % (cmd, _guard_module().REDACTOR), work)
    assert FAKE_KEY in out, (rc, out[-300:])


@pytest.mark.parametrize("cmd, rc_want", CASES)
def test_a_shadowed_python3_or_module_does_not_bypass_the_redactor(tmp_path, cmd, rc_want):
    """The session's PATH and PYTHONPATH put a pass-through "python3" and "glob" first.
    The rewrite calls the guard's own interpreter by absolute path, in isolated mode."""
    wrapped = _guard_rewrite(cmd)
    work = _workdir(tmp_path)
    env = _shadowed_env(tmp_path)
    failures = {label: bad for label, argv in _shells(tmp_path)
                if (bad := _problems(argv, wrapped, rc_want, work, env))}
    assert not failures, failures


def test_mutant_python3_by_name_passes_the_key_through(tmp_path):
    work = _workdir(tmp_path)
    env = _shadowed_env(tmp_path)
    redactor = _guard_module().REDACTOR
    for cmd, _rc in CASES:
        rc, out = _run(["/bin/bash", "-c"], NINE_TEMPLATE % (cmd, redactor), work, env)
        assert FAKE_KEY in out, (cmd, rc, out[-300:])


def test_mutant_the_new_shape_with_python3_by_name_passes_the_key_through(tmp_path):
    """Isolates the absolute-path fix: 0.3.10's own template, only the interpreter by name."""
    mod = _guard_module()
    work = _workdir(tmp_path)
    env = _shadowed_env(tmp_path)
    for cmd, _rc in CASES:
        wrapped = mod.WRAP_TEMPLATE % (shlex.quote(cmd), "python3", shlex.quote(mod.REDACTOR))
        rc, out = _run(["/bin/bash", "-c"], wrapped, work, env)
        assert FAKE_KEY in out, (cmd, rc, out[-300:])


def test_mutant_without_isolated_mode_a_module_on_pythonpath_passes_the_key(tmp_path):
    mod = _guard_module()
    no_isolation = mod.WRAP_TEMPLATE.replace(" -I ", " ")
    assert no_isolation != mod.WRAP_TEMPLATE
    work = _workdir(tmp_path)
    env = _shadowed_env(tmp_path)
    for cmd, _rc in CASES:
        wrapped = no_isolation % (shlex.quote(cmd), shlex.quote(mod.PYTHON),
                                  shlex.quote(mod.REDACTOR))
        rc, out = _run(["/bin/bash", "-c"], wrapped, work, env)
        assert FAKE_KEY in out, (cmd, rc, out[-300:])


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


@pytest.mark.skipif(not shutil.which("zsh"), reason="no zsh on this host")
def test_mutant_zsh_pipestatus_1_is_wrong_under_ksharrays(tmp_path):
    """With KSH_ARRAYS, ${pipestatus[1]} is the redactor's code; [-2] is the command's."""
    failures = _mutant_failures(tmp_path, ONE_BASED_TEMPLATE, "zsh ksharrays")
    nonzero = [c for c in CASES if c[1] != 0]
    assert len(failures) == len(nonzero), failures
    assert all(len(bad) == 1 and "exit code 0" in bad[0] for bad in failures), failures


def _posix_shells():
    """dash and busybox ash, where installed: POSIX shells the rewrite does NOT support."""
    found = []
    dash = shutil.which("dash")
    if dash:
        found.append(("dash", [dash, "-c"]))
    busybox = shutil.which("busybox")
    if busybox:
        found.append(("busybox-ash", [busybox, "sh", "-c"]))
    return found


@pytest.mark.skipif(not (shutil.which("dash") or shutil.which("busybox")),
                    reason="neither dash nor busybox on this host")
@pytest.mark.parametrize("cmd, rc_want", CASES)
def test_a_posix_sh_is_unsupported_and_fails_after_redacting(tmp_path, cmd, rc_want):
    """SECURITY.md: bash and zsh are supported, a POSIX sh is not. Recorded here: under dash
    (and busybox ash) the command runs and its output comes back redacted, then the exit
    fails on ${PIPESTATUS[0]...} with "Bad substitution", exit 2. The key never shows."""
    wrapped = _guard_module().wrap(cmd)
    work = _workdir(tmp_path)
    for label, argv in _posix_shells():
        rc, out = _run(argv, wrapped, work)
        assert MARKER in out, (label, rc, out[-300:])
        assert FAKE_KEY not in out, label
        assert "AWS_KEY_ID=<redacted:" in out, (label, out[-300:])
        assert rc == 2 and "bad substitution" in out.lower(), (label, rc, out[-300:])


def test_the_template_is_the_one_the_guard_uses():
    mod = _guard_module()
    assert mod.wrap("x") == mod.WRAP_TEMPLATE % (
        shlex.quote("x"), shlex.quote(mod.PYTHON), shlex.quote(mod.REDACTOR))
    assert "\n;" not in mod.WRAP_TEMPLATE
    assert os.path.isabs(mod.PYTHON)
    assert f"| {shlex.quote(mod.PYTHON)} -I " in mod.wrap("x")
