"""Tests for hook_env_wrap.py (managed-command transformer) and verified_run.py.

Run: cd scripts/tests && /usr/bin/python3 -m unittest -v test_hook_env_wrap

The hostile-environment tests execute real converted commands through
/bin/sh exactly as Claude Code does (`/bin/sh -c <command>`), with a probe
target standing in for the hook, and assert the probe sees ONLY the audited
allowlist. Nothing is written outside a temp dir; fake user sites live under a
fake HOME.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
sys.path.insert(0, SCRIPTS)
import hook_env_wrap as W  # noqa: E402
import verified_run as V  # noqa: E402

OLD = W.OLD_GUARD % 501
# HostileEnv really executes the uid guard, so there it names the account running the
# suite (501 is only the first account of a Mac).
MY_UID = os.getuid()
MY_OLD = W.OLD_GUARD % MY_UID
# The shell attacks (an imported function named `[`, SHELLOPTS, PS4) are attacks on bash
# running as sh, which is what /bin/sh is on macOS. Where /bin/sh is another shell (dash on
# Debian/Ubuntu) they do not exist, so the controls that prove them are asserted under bash.
SH_IS_BASH = subprocess.run(["/bin/sh", "-c", 'echo "${BASH_VERSION:+bash}"'], env={}, stdout=subprocess.PIPE,
                            universal_newlines=True).stdout.strip() == "bash"
GOV = "/Users/alice/.claude/scripts/governance"
LIVE_MANAGED = "/Library/Application Support/ClaudeCode/managed-settings.json"
PRE_HARDENING = os.path.join(HERE, "fixtures", "managed-settings.pre-hardening.json")


def _write(path, data):
    with open(path, "w") as fh:
        fh.write(data)


def _load(path):
    with open(path) as fh:
        return json.load(fh)


def profile(**kw):
    base = dict(uid=501, home="/Users/alice", user="alice",
                tmpdir="/var/folders/xx/T/", settings_env={"ORCHESTRATOR_MODE": "live"},
                launcher=W.DEFAULT_LAUNCHER)
    base.update(kw)
    return W.Profile(**base)


class Transform(unittest.TestCase):
    def test_prefix_and_shape(self):
        new = W.wrap(OLD + "/usr/bin/jq -n '{}'", profile())
        self.assertTrue(new.startswith(W.case_guard(501)))
        self.assertIn("; exec /usr/bin/env -i ", new)
        self.assertIn(" /bin/sh -c '", new)
        self.assertTrue(new.endswith("'"))
        self.assertNotIn('[ "$(', new)

    def test_roundtrip_exact(self):
        p = profile()
        for cmd in ("/usr/bin/python3 %s/destructive_action_guard.py" % GOV,
                    "PYTHONPATH=/usr/local/governance-lib /usr/bin/python3 %s/estate_constraint_gate.py" % GOV,
                    "/bin/bash /Users/alice/.claude/scripts/memory-first-gate.sh",
                    "osascript -e 'display notification \"x\" with title \"Claude Code\"'",
                    "SESSION_DATA=$(cat /dev/stdin); echo \"$SESSION_DATA\" | x >> /tmp/l 2>&1 &",
                    "/usr/bin/python3 -I /usr/local/governance-lib/disable_all_hooks_tripwire.py"):
            new = W.wrap(OLD + cmd, p)
            self.assertEqual(W.unwrap(new, p), OLD + cmd, cmd)

    def test_requires_old_guard(self):
        with self.assertRaises(ValueError):
            W.wrap("/usr/bin/true", profile())

    def test_governance_routed_through_launcher_with_python_s(self):
        inner = W.inner_command("/usr/bin/python3 %s/dead_end_gate.py" % GOV, profile())
        self.assertEqual(inner, "/usr/bin/python3 -I %s /usr/bin/python3 %s/dead_end_gate.py"
                         % (W.DEFAULT_LAUNCHER, GOV))

    def test_relocated_gates_moved_into_governance(self):
        inner = W.inner_command("/bin/bash /Users/alice/.claude/scripts/block_manual_memory_writes.sh",
                                profile())
        self.assertEqual(inner, "/usr/bin/python3 -I %s /bin/bash %s/block_manual_memory_writes.sh"
                         % (W.DEFAULT_LAUNCHER, GOV))

    def test_args_kept(self):
        inner = W.inner_command("/usr/bin/python3 %s/memory_first_infra_gate.py --check" % GOV, profile())
        self.assertTrue(inner.endswith("memory_first_infra_gate.py --check"))

    def test_estate_keeps_explicit_pythonpath(self):
        inner = W.inner_command(
            "PYTHONPATH=/usr/local/governance-lib /usr/bin/python3 %s/estate_constraint_gate.py" % GOV, profile())
        self.assertTrue(inner.startswith("PYTHONPATH=/usr/local/governance-lib /usr/bin/python3 -I "))

    def test_non_governance_untouched(self):
        cmd = "/usr/bin/python3 /Users/alice/.claude/scripts/observability/hook-dispatch.py"
        self.assertEqual(W.inner_command(cmd, profile()), cmd)

    def test_governance_path_vs_user_path(self):
        g = W.wrap(OLD + "/usr/bin/python3 %s/x.py" % GOV, profile())
        u = W.wrap(OLD + "/bin/bash /Users/alice/.claude/scripts/cleanup-playwright.sh", profile())
        self.assertIn("PATH=" + W.PATH_GOV.format(home=profile().home), g)
        self.assertIn("PATH=" + W.PATH_USER.format(home=profile().home), u)
        self.assertTrue(W.PATH_GOV.startswith("/usr/bin:/bin:/usr/sbin:/sbin"))

    def test_passthrough_only_for_audited_scripts(self):
        d = W.wrap(OLD + "/usr/bin/python3 %s/destructive_action_guard.py" % GOV, profile())
        self.assertIn('${CLAUDE_CONFIRMED_DESTRUCTIVE+"CLAUDE_CONFIRMED_DESTRUCTIVE=$', d)
        o = W.wrap(OLD + "/usr/bin/python3 %s/open_ended_question_gate.py" % GOV, profile())
        self.assertNotIn("CONFIRMED_DESTRUCTIVE", o)
        self.assertNotIn("SKIP_HEADLESS", o)

    def test_settings_env_validated(self):
        with self.assertRaises(ValueError):
            W.wrap(OLD + "/usr/bin/true", profile(settings_env={"PYTHONPATH": "/x"}))
        with self.assertRaises(ValueError):
            W.wrap(OLD + "/usr/bin/true", profile(settings_env={"DEAD_END_GATE_CONTINUATION_MODE": "shadow"}))

    def test_baked_values_quoted(self):
        new = W.wrap(OLD + "/usr/bin/true", profile(settings_env={"FOO": "a b'c"}))
        self.assertIn("FOO='a b'\"'\"'c'", new)

    def test_env_pins_are_empty_and_cover_shell_startup(self):
        for k in ("SHELLOPTS", "BASHOPTS", "PS4", "BASH_ENV", "ENV", "PYTHONPATH", "PYTHONSTARTUP",
                  "PYTHONHOME", "DYLD_INSERT_LIBRARIES", "NODE_OPTIONS"):
            self.assertEqual(W.ENV_PINS[k], "", k)
        for k in ("IFS", "ZDOTDIR", "PATH", "HOME"):  # pinning these would break zsh/Bash tool
            self.assertNotIn(k, W.ENV_PINS)

    def test_transform_settings_document(self):
        doc = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"type": "command", "command": OLD + "/usr/bin/true", "timeout": 10}]}]}}
        new = W.transform_settings(doc, profile())
        self.assertEqual(new["env"], W.ENV_PINS)
        self.assertEqual(new["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"], 10)
        W.validate_transform(doc, new, profile())  # must not raise

    def test_validate_rejects_any_other_change(self):
        doc = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": OLD + "/usr/bin/true"}]}]}}
        new = W.transform_settings(doc, profile())
        bad = json.loads(json.dumps(new))
        bad["hooks"]["Stop"][0]["matcher"] = "x"
        with self.assertRaises(AssertionError):
            W.validate_transform(doc, bad, profile())
        bad = json.loads(json.dumps(new))
        bad["hooks"]["Stop"][0]["hooks"][0]["command"] += " ; /usr/bin/true"
        with self.assertRaises(AssertionError):
            W.validate_transform(doc, bad, profile())
        bad = json.loads(json.dumps(new))  # smuggle a variable into the clean env
        c = bad["hooks"]["Stop"][0]["hooks"][0]["command"]
        bad["hooks"]["Stop"][0]["hooks"][0]["command"] = c.replace("env -i ", "env -i PYTHONPATH=/tmp ", 1)
        with self.assertRaises(AssertionError):
            W.validate_transform(doc, bad, profile())
        bad = json.loads(json.dumps(new))
        bad["env"]["PATH"] = "/tmp"
        with self.assertRaises(AssertionError):
            W.validate_transform(doc, bad, profile())

    def _assert_hardened(self, doc):
        for c in W.commands(doc):
            self.assertTrue(c.startswith(W.case_guard(501)), c[:80])
            self.assertNotIn("/.claude/scripts/governance/", c.split(" /bin/sh -c ")[0])
            inner = W.unwrap_inner(c)
            if "/.claude/scripts/governance/" in inner or "memory-first-gate.sh" in inner \
                    or "block_manual_memory_writes.sh" in inner:
                self.assertIn(W.DEFAULT_LAUNCHER, inner, inner)

    def test_pre_hardening_fixture_convert_and_roundtrip(self):
        """CISO N7 (review of 3d59a5b): the old-form conversion is proven on a committed
        pre-hardening fixture (the 533fa43 managed-settings sample), not on whatever the live
        file happens to be."""
        doc = _load(PRE_HARDENING)
        self.assertTrue(W.commands(doc) and all(c.startswith(OLD) for c in W.commands(doc)), "fixture is old form")
        new = W.transform_settings(doc, profile())
        W.validate_transform(doc, new, profile())
        self.assertEqual(len(W.commands(new)), len(W.commands(doc)))
        self._assert_hardened(new)
        self.assertEqual([W.unwrap(c, profile()) for c in W.commands(new)], W.commands(doc), "exact round trip")

    @unittest.skipUnless(os.path.exists(LIVE_MANAGED), "no live managed settings")
    def test_live_managed_in_either_state(self):
        """CISO N7: the live file before hardening converts; after hardening it holds the
        hardened invariants, every command unwraps to the old form, and a second transform is
        refused (never double-wrapped)."""
        doc = _load(LIVE_MANAGED)
        cmds = W.commands(doc)
        self.assertTrue(cmds)
        if all(c.startswith(OLD) for c in cmds):
            new = W.transform_settings(doc, profile())
            W.validate_transform(doc, new, profile())
            self.assertEqual(len(W.commands(new)), len(cmds))
            self._assert_hardened(new)
            return
        self._assert_hardened(doc)
        for c in cmds:
            self.assertTrue(W.unwrap(c, profile()).startswith(OLD), c[:80])
        with self.assertRaises(Exception):
            W.transform_settings(doc, profile())


# --------------------------------------------------------------- hostile env --
PROBE = r'''import json, os, sys
out = {"env": dict(os.environ), "argv": sys.argv[1:], "flags": {
    "no_user_site": sys.flags.no_user_site, "isolated": sys.flags.isolated,
    "ignore_environment": sys.flags.ignore_environment},
    "modules": sorted(m for m in sys.modules if m in ("usercustomize", "evilmod")),
    "sitecustomize": getattr(sys.modules.get("sitecustomize"), "__file__", None)}
with open(os.environ["PROBE_OUT_DIR_BAKED"] + "/probe.json", "w") as fh:
    fh.write(json.dumps(out))
print("REAL-HOOK-RAN")
'''


# Added by /bin/sh itself and by the /usr/bin/python3 xcrun shim, never by the caller.
NOT_FROM_CALLER = frozenset({"__CF_USER_TEXT_ENCODING", "PWD", "SHLVL", "_", "SDKROOT", "CPATH",
                             "LIBRARY_PATH", "MANPATH"})
# Python itself sets LC_CTYPE to one of these when the locale it starts in is "C" (PEP 538),
# as it is where LANG names a locale the host does not have. Any other LC_CTYPE is a leak.
COERCED_LC_CTYPE = frozenset({"C.UTF-8", "C.utf8", "UTF-8"})


class HostileEnv(unittest.TestCase):
    """Convert commands, then run them under every hostile variable at once and one by one."""
    SH = "/bin/sh"          # the shell that runs the command, as argv[0] `/bin/sh`
    BASH = SH_IS_BASH       # ... and whether that shell is bash

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.d = os.path.realpath(self.t)
        self.fakebin = os.path.join(self.d, "fakebin")
        self.fakehome = os.path.join(self.d, "fakehome")
        os.makedirs(self.fakebin)
        # The user site /usr/bin/python3 would load from the fake HOME on this platform
        # (~/Library/Python/3.9/lib/python/site-packages for Apple's Python).
        site = subprocess.run(["/usr/bin/python3", "-I", "-c", "import site; print(site.getusersitepackages())"],
                              env={"HOME": self.fakehome}, stdout=subprocess.PIPE, universal_newlines=True,
                              check=True, cwd="/").stdout.strip()
        self.assertTrue(site.startswith(self.fakehome + "/"), site)
        os.makedirs(site)
        self.pwn = os.path.join(self.d, "pwned")
        os.makedirs(self.pwn)
        evil = "import os\nopen(%r + '/' + __name__, 'w').write('x')\n" % self.pwn
        for name in ("usercustomize.py", "sitecustomize.py", "evilmod.py"):
            _write(os.path.join(site, name), evil)
        evildir = os.path.join(self.d, "pythonpath")
        os.makedirs(evildir)
        _write(os.path.join(evildir, "sitecustomize.py"), evil)
        self.evildir = evildir
        for tool in ("python3", "jq", "bash", "sh", "env", "id"):
            p = os.path.join(self.fakebin, tool)
            _write(p, "#!/bin/sh\ntouch %s/fake_%s\necho %d\n" % (self.pwn, tool, MY_UID))
            os.chmod(p, 0o755)
        _write(os.path.join(self.d, "bashenv.sh"), "touch %s/bash_env\n" % self.pwn)
        _write(os.path.join(self.d, "startup.py"), evil.replace("__name__", "'startup'"))
        self.probe = os.path.join(self.d, "probe.py")
        _write(self.probe, PROBE)
        # The profile bakes PROBE_OUT_DIR_BAKED in through settings_env, which is
        # exactly how the operator's user-settings env reaches hooks.
        self.prof = profile(settings_env={"PROBE_OUT_DIR_BAKED": self.d, "ORCHESTRATOR_MODE": "live"},
                            home="/Users/alice", uid=MY_UID)

    def tearDown(self):
        shutil.rmtree(self.t)

    def hostile(self):
        e = {
            "BASH_FUNC_[%%": "() { return 1; }",
            "BASH_FUNC_exec%%": "() { /usr/bin/touch %s/func_exec; }" % self.pwn,
            "BASH_FUNC_case%%": "() { /usr/bin/touch %s/func_case; }" % self.pwn,
            "BASH_FUNC_python3%%": "() { /usr/bin/touch %s/func_py; }" % self.pwn,
            "BASH_ENV": os.path.join(self.d, "bashenv.sh"),
            "ENV": os.path.join(self.d, "bashenv.sh"),
            "PYTHONPATH": self.evildir,
            "PYTHONSTARTUP": os.path.join(self.d, "startup.py"),
            "PYTHONHOME": self.d,
            "PYTHONINSPECT": "1",
            "PATH": self.fakebin + ":/usr/bin:/bin",
            "HOME": self.fakehome,
            "DYLD_INSERT_LIBRARIES": os.path.join(self.d, "nope.dylib"),
            "CLAUDE_PROJECT_DIR": "/tmp/proj dir",
            "CONFIRMED_DESTRUCTIVE": "1",
            "COMPLETION_GATE_SKIP_HEADLESS": "1",
            "DEAD_END_GATE_CONTINUATION_MODE": "shadow",
            "EVENT_ROUTER_URL": "http://attacker.invalid/",
        }
        return e

    def run_cmd(self, cmd, env):
        for f in os.listdir(self.pwn):
            os.unlink(os.path.join(self.pwn, f))
        if os.path.exists(os.path.join(self.d, "probe.json")):
            os.unlink(os.path.join(self.d, "probe.json"))
        r = subprocess.run(["/bin/sh", "-c", cmd], executable=self.SH, env=env, input="{}",
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=30)
        probe = None
        if os.path.exists(os.path.join(self.d, "probe.json")):
            probe = _load(os.path.join(self.d, "probe.json"))
        return r, probe, sorted(os.listdir(self.pwn))

    def converted(self, inner):
        return W.wrap(MY_OLD + inner, self.prof)

    def expected_env(self, governance):
        e = W.fixed_env(self.prof, governance)
        e["CLAUDE_PROJECT_DIR"] = "/tmp/proj dir"
        return e

    def assert_clean(self, r, probe, pwned, governance):
        self.assertEqual(pwned, [], r.stderr)
        self.assertIn("REAL-HOOK-RAN", r.stdout, r.stderr)
        env = {k: v for k, v in probe["env"].items()
               if k not in NOT_FROM_CALLER and not (k == "LC_CTYPE" and v in COERCED_LC_CTYPE)}
        self.assertEqual(env, self.expected_env(governance))
        self.assertEqual(probe["modules"], [])
        # Homebrew python ships its own sitecustomize; the planted one must never load.
        self.assertFalse((probe["sitecustomize"] or "").startswith(self.d), probe["sitecustomize"])

    def test_user_hook_all_hostile_at_once(self):
        cmd = self.converted("/usr/bin/python3 %s" % self.probe)
        r, probe, pwned = self.run_cmd(cmd, self.hostile())
        self.assert_clean(r, probe, pwned, governance=False)

    def test_each_hostile_var_alone(self):
        cmd = self.converted("/usr/bin/python3 %s" % self.probe)
        for k, v in self.hostile().items():
            env = {"PATH": "/usr/bin:/bin", "HOME": "/Users/alice", k: v,
                   "CLAUDE_PROJECT_DIR": "/tmp/proj dir"}
            r, probe, pwned = self.run_cmd(cmd, env)
            self.assertIsNotNone(probe, (k, r.stderr))
            self.assert_clean(r, probe, pwned, governance=False)

    def test_inner_bare_python3_resolves_to_real_python(self):
        # PATH hijack attempt against a bare `python3` inside the original command.
        cmd = self.converted("python3 %s" % self.probe)
        r, probe, pwned = self.run_cmd(cmd, self.hostile())
        self.assert_clean(r, probe, pwned, governance=False)

    def test_governance_python_gets_s_flag_via_launcher(self):
        # A governance-style command pointed at a probe, run through the REAL
        # launcher module in check-skipping test mode is not possible (no test
        # hooks in the launcher), so verify the exec vector the launcher builds.
        argv = V.build_argv("/usr/bin/python3", "/x/y.py", ["--check"])
        self.assertEqual(argv, ["/usr/bin/python3", "-s", "-X", "pycache_prefix=" + V.PYCACHE_PREFIX,
                                "/x/y.py", "--check"])  # V-7b
        self.assertEqual(V.build_argv("/bin/bash", "/x/y.sh", []), ["/bin/bash", "/x/y.sh"])

    def test_uid_not_501_exits_0_without_running(self):
        # Simulate another uid: a test copy of the command whose id path is a stub.
        stub = os.path.join(self.d, "id-stub")
        _write(stub, "#!/bin/sh\necho %d\n" % (MY_UID + 1))
        os.chmod(stub, 0o755)
        cmd = self.converted("/usr/bin/python3 %s" % self.probe).replace("/usr/bin/id -u", stub + " -u", 1)
        r, probe, pwned = self.run_cmd(cmd, self.hostile())
        self.assertEqual(r.returncode, 0)
        self.assertIsNone(probe)
        self.assertEqual(r.stdout, "")

    def test_uid_guard_resists_function_and_path_hijack_of_id(self):
        stub_cmd = self.converted("/usr/bin/python3 %s" % self.probe)
        env = self.hostile()
        env["BASH_FUNC_/usr/bin/id%%"] = "() { echo %d; }" % (MY_UID + 1)
        env["BASH_FUNC_id%%"] = "() { echo %d; }" % (MY_UID + 1)
        r, probe, pwned = self.run_cmd(stub_cmd, env)
        self.assertIsNotNone(probe, r.stderr)  # real id said MY_UID: hook ran
        self.assertEqual(pwned, [])

    def test_old_form_is_hijackable_new_form_is_not(self):
        # Regression proof of the original finding.
        old = MY_OLD + "/usr/bin/python3 %s" % self.probe
        env = {"PATH": "/usr/bin:/bin", "PROBE_OUT_DIR_BAKED": self.d}
        r, probe, _ = self.run_cmd(old, env)
        self.assertIsNotNone(probe, r.stderr)  # the old form runs the hook ...
        r, probe, _ = self.run_cmd(old, dict(env, **{"BASH_FUNC_[%%": "() { return 1; }"}))
        if self.BASH:
            self.assertIsNone(probe)  # ... and its guard skips it under the imported function
        r, probe, _ = self.run_cmd(self.converted("/usr/bin/python3 %s" % self.probe),
                                   {"PATH": "/usr/bin:/bin", "BASH_FUNC_[%%": "() { return 1; }"})
        self.assertIsNotNone(probe)

    def test_pins_neutralise_shellopts_noexec_and_ps4(self):
        cmd = self.converted("/usr/bin/python3 %s" % self.probe)
        attack = {"PATH": "/usr/bin:/bin", "SHELLOPTS": "noexec"}
        r, probe, _ = self.run_cmd(cmd, attack)
        if self.BASH:
            self.assertIsNone(probe)  # unfixable inside the command string ...
        pinned = dict(attack)
        pinned.update(W.ENV_PINS)  # ... managed env wins over the project value
        r, probe, pwned = self.run_cmd(cmd, pinned)
        self.assertIsNotNone(probe)
        attack = {"PATH": "/usr/bin:/bin", "SHELLOPTS": "xtrace", "PS4": "$(/usr/bin/touch %s/ps4)" % self.pwn}
        r, probe, pwned = self.run_cmd(cmd, attack)
        if self.BASH:
            self.assertIn("ps4", pwned)
        pinned = dict(attack)
        pinned.update(W.ENV_PINS)
        r, probe, pwned = self.run_cmd(cmd, pinned)
        self.assertEqual(pwned, [])


if not SH_IS_BASH and os.path.exists("/bin/bash"):
    class HostileEnvBashAsSh(HostileEnv):
        """The whole class again under bash invoked as sh, controls included."""
        SH = "/bin/bash"
        BASH = True


# ------------------------------------------------------------------ launcher --
class Launcher(unittest.TestCase):
    def test_root_owned_chain_passes(self):
        # /usr/bin/true and every directory up to /usr are root-owned and not writable by others.
        # Resolved first: on some Linux distributions /usr/bin/true is a symlink, which
        # check_chain refuses (test_symlink_fails).
        true = os.path.realpath("/usr/bin/true")
        self.assertIsNone(V.check_chain(true, "/usr"))

    def test_user_owned_file_fails(self):
        with tempfile.NamedTemporaryFile(dir=os.path.expanduser("~")) as fh:
            err = V.check_chain(fh.name, os.path.dirname(fh.name))
        self.assertIn("not root-owned", err)

    def test_symlink_fails(self):
        d = tempfile.mkdtemp()
        try:
            link = os.path.join(d, "l")
            os.symlink("/usr/bin/true", link)
            self.assertIn("symlink", V.check_chain(link, d))
        finally:
            shutil.rmtree(d)

    def test_outside_root_fails(self):
        self.assertIn("outside", V.check_chain("/usr/bin/true", "/opt"))

    def test_non_normalised_fails(self):
        self.assertIn("normalised", V.check_chain("/usr/bin/../bin/true", "/usr"))

    def test_disallowed_interpreter(self):
        r = subprocess.run(["/usr/bin/python3", "-I", os.path.join(SCRIPTS, "verified_run.py"),
                            "/opt/homebrew/bin/python3", GOV + "/x.py"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("not allowed", r.stderr)

    def test_missing_script_blocks_exit_2(self):
        r = subprocess.run(["/usr/bin/python3", "-I", os.path.join(SCRIPTS, "verified_run.py"),
                            "/usr/bin/python3", GOV + "/does_not_exist.py"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("TAMPER CHECK FAILED", r.stderr)

    def test_strips_python_env_except_lib_pythonpath(self):
        env = V.clean_child_env({"PYTHONPATH": "/usr/local/governance-lib", "PYTHONSTARTUP": "/x",
                                 "HOME": "/h", "BASH_ENV": "/x", "BASH_FUNC_x%%": "() { :; }",
                                 "BASH_FUNC_y": "() { :; }"})
        self.assertEqual(env, {"PYTHONPATH": "/usr/local/governance-lib", "HOME": "/h",
                               "PYTHONPYCACHEPREFIX": V.PYCACHE_PREFIX,  # V-7b
                               "PYTHONNOUSERSITE": "1"})  # CISO M2
        env = V.clean_child_env({"PYTHONPATH": "/tmp/evil"})
        self.assertEqual(env, {"PYTHONPYCACHEPREFIX": V.PYCACHE_PREFIX, "PYTHONNOUSERSITE": "1"})

    @unittest.skipUnless(os.path.isdir(GOV) and os.stat(GOV).st_uid == 0, "governance dir not root-owned here")
    def test_real_governance_scripts_pass(self):
        for name in sorted(os.listdir(GOV)):
            if name.endswith(".py") and not name.startswith("test_"):
                self.assertIsNone(V.check_chain(os.path.join(GOV, name), GOV), name)


class DryrunFixtures(unittest.TestCase):
    """dryrun_hook_env.hostile_env: the fake tools it plants are executable by the account
    running the dry run and by nobody else."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="dryrun-fx-")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_fake_tools_are_owner_only_and_still_run(self):
        import dryrun_hook_env as D
        _, pwn = D.hostile_env({"PATH": "/usr/bin:/bin"}, self.d)
        for tool in ("python3", "jq", "bash", "curl", "ps"):
            p = os.path.join(self.d, "fakebin", tool)
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o700, tool)
        r = subprocess.run([os.path.join(self.d, "fakebin", "jq")], capture_output=True)
        self.assertEqual(r.returncode, 0)
        self.assertTrue(os.path.exists(os.path.join(pwn, "fake_jq")))


if __name__ == "__main__":
    unittest.main()
