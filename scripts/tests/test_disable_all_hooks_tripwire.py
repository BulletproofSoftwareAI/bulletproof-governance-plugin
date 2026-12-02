"""Tests for disable_all_hooks_tripwire.py. Run: /usr/bin/python3 -m unittest -v"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "disable_all_hooks_tripwire.py")
sys.path.insert(0, os.path.dirname(HERE))
import disable_all_hooks_tripwire as T  # noqa: E402


def run_hook(payload: dict, env=None) -> dict:
    res = subprocess.run(["/usr/bin/python3", SCRIPT], input=json.dumps(payload),
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         universal_newlines=True, env=env, timeout=20)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout) if res.stdout.strip() else {}


class _TreeBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self.tmp.name)
        self.sub = os.path.join(self.root, "a", "b")
        os.makedirs(self.sub)
        os.makedirs(os.path.join(self.root, ".claude"))

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, obj):
        with open(os.path.join(self.root, ".claude", name), "w") as fh:
            fh.write(obj if isinstance(obj, str) else json.dumps(obj))

    def env(self):
        e = dict(os.environ)
        e.pop("CLAUDE_PROJECT_DIR", None)
        return e

    def deny(self, tool="Bash"):
        return run_hook({"hook_event_name": "PreToolUse", "tool_name": tool,
                         "cwd": self.sub}, env=self.env())


class ProjectTree(_TreeBase):
    def test_clean_project_allows(self):
        self.write("settings.json", {"permissions": {}})
        self.assertEqual(self.deny(), {})

    def test_disable_all_hooks_in_settings_denies_from_subdir(self):
        self.write("settings.json", {"disableAllHooks": True})
        out = self.deny()
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("disableAllHooks", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_disable_all_hooks_in_settings_local_denies(self):
        self.write("settings.local.json", {"disableAllHooks": True})
        self.assertEqual(self.deny("Edit")["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_disable_all_hooks_false_allows(self):
        self.write("settings.json", {"disableAllHooks": False})
        self.assertEqual(self.deny(), {})

    def test_string_true_denies(self):
        self.write("settings.json", {"disableAllHooks": "true"})
        self.assertIn("hookSpecificOutput", self.deny())

    def test_malformed_json_mentioning_key_denies(self):
        self.write("settings.json", '{"disableAllHooks": true,,}')
        self.assertIn("hookSpecificOutput", self.deny())

    def test_malformed_json_without_key_allows(self):
        self.write("settings.json", '{"x": 1,,}')
        self.assertEqual(self.deny(), {})

    def test_enforcing_plugin_disabled_denies(self):
        self.write("settings.json", {"enabledPlugins": {"governance@governance": False}})
        reason = self.deny()["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("governance@governance", reason)

    def test_enforcing_plugin_disabled_under_catalog_id_denies(self):
        # The documented install id is <plugin>@bulletproof (the suite catalog).
        for name in ("governance@bulletproof", "context-guard@bulletproof"):
            with self.subTest(plugin=name):
                self.write("settings.json", {"enabledPlugins": {name: False}})
                reason = self.deny()["hookSpecificOutput"]["permissionDecisionReason"]
                self.assertIn(name, reason)

    def test_non_enforcing_plugin_disabled_allows(self):
        self.write("settings.json", {"enabledPlugins": {"playground@claude-plugins-official": False}})
        self.assertEqual(self.deny(), {})

    def test_enforcing_plugin_enabled_allows(self):
        self.write("settings.json", {"enabledPlugins": {"governance@governance": True}})
        self.assertEqual(self.deny(), {})

    def test_read_only_tools_still_allowed(self):
        self.write("settings.json", {"disableAllHooks": True})
        for tool in ("Read", "Glob", "Grep"):
            self.assertEqual(self.deny(tool), {}, tool)

    def test_mcp_tool_denied(self):
        self.write("settings.json", {"disableAllHooks": True})
        self.assertIn("hookSpecificOutput", self.deny("mcp__hostinger-mcp__DNS_updateDNSRecordsV1"))

    def test_session_start_injects_warning(self):
        self.write("settings.json", {"disableAllHooks": True})
        out = run_hook({"hook_event_name": "SessionStart", "cwd": self.sub}, env=self.env())
        self.assertIn("TRIPWIRE", out["hookSpecificOutput"]["additionalContext"])

    def test_claude_project_dir_checked(self):
        self.write("settings.json", {"disableAllHooks": True})
        e = self.env()
        e["CLAUDE_PROJECT_DIR"] = self.root
        out = run_hook({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": "/"}, env=e)
        self.assertIn("hookSpecificOutput", out)


class Argv(unittest.TestCase):
    def test_setting_sources_without_user(self):
        self.assertTrue(T.argv_findings("claude --setting-sources project,local -p hi", "/"))
        self.assertTrue(T.argv_findings("claude --setting-sources=project", "/"))

    def test_setting_sources_with_user(self):
        self.assertEqual(T.argv_findings("claude --setting-sources user,project", "/"), [])

    def test_settings_inline_json(self):
        self.assertTrue(T.argv_findings('claude --settings {"disableAllHooks": true} -p x', "/"))

    def test_settings_inline_json_clean(self):
        self.assertEqual(T.argv_findings('claude --settings {"model": "opus"} -p x', "/"), [])

    # [Gemini SEC-1] an unreadable/missing --settings file cannot be verified: fail closed.
    def test_settings_file_missing_fails_closed(self):
        f = T.argv_findings("claude --settings /nonexistent/dir/s.json -p hi", "/")
        self.assertTrue(f)
        self.assertIn("unreadable", f[0])

    def test_settings_file_unreadable_fails_closed(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "s.json")
        try:
            with open(p, "w") as fh:
                fh.write("{}")
            os.chmod(p, 0)
            self.assertTrue(any("unreadable" in x for x in T.argv_findings("claude --settings=%s" % p, "/")))
        finally:
            os.chmod(p, 0o600)
            os.unlink(p)
            os.rmdir(d)

    def test_settings_file_readable_clean_allows(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"model": "opus"}, fh)
        try:
            self.assertEqual(T.argv_findings("claude --settings %s" % fh.name, "/"), [])
        finally:
            os.unlink(fh.name)

    # [Gemini SEC-2] inline JSON must be sliced at the --settings token, not by text search.
    def test_inline_json_not_misliced_by_earlier_identical_text(self):
        args = 'claude -p {"env": {"A": "b"}} --settings {"env": {"PYTHONPATH": "/x"}}'
        self.assertTrue(any("PYTHONPATH" in x for x in T.argv_findings(args, "/")))

    def test_inline_json_not_misliced_by_earlier_brace(self):
        args = 'claude --append-system-prompt { --settings {"disableAllHooks": true}'
        self.assertTrue(any("disableAllHooks" in x for x in T.argv_findings(args, "/")))

    def test_inline_json_equals_form(self):
        self.assertTrue(T.argv_findings('claude --settings={"env":{"BASH_ENV":"/x"}} -p hi', "/"))

    def test_second_settings_flag_checked(self):
        args = 'claude --settings {"model": "opus"} --settings {"env": {"NODE_OPTIONS": "x"}}'
        self.assertTrue(T.argv_findings(args, "/"))

    def test_settings_flag_without_value_fails_closed(self):
        self.assertTrue(T.argv_findings("claude --settings", "/"))

    def test_settings_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"disableAllHooks": True}, fh)
        try:
            self.assertTrue(T.argv_findings("claude --settings %s" % fh.name, "/"))
        finally:
            os.unlink(fh.name)

    def _under_flagged_parent(self, env=None):
        """The hook's stdout when its parent's argv carries --setting-sources project."""
        code = ("import subprocess,sys,json;"
                "r=subprocess.run(['/usr/bin/python3',%r],input=json.dumps("
                "{'hook_event_name':'PreToolUse','tool_name':'Bash','cwd':'/'}),"
                "stdout=subprocess.PIPE,universal_newlines=True);print(r.stdout)" % SCRIPT)
        res = subprocess.run(["/usr/bin/python3", "-c", code, "--setting-sources", "project"],
                             stdout=subprocess.PIPE, universal_newlines=True, timeout=20, env=env)
        return res.stdout

    def _require_visible_parent_argv(self):
        """Skip where ps cannot show a process its own parent's argv (a /proc that hides other
        processes, a sandbox): ancestor detection has nothing to read there. Asked of ps
        itself, not of the tripwire."""
        code = ("import os,subprocess;print(subprocess.run(['/bin/ps','-ww','-o','args=','-p',"
                "str(os.getppid())],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,"
                "universal_newlines=True).stdout)")
        outer = ("import subprocess;print(subprocess.run(['/usr/bin/python3','-c',%r],"
                 "stdout=subprocess.PIPE,universal_newlines=True).stdout)" % code)
        res = subprocess.run(["/usr/bin/python3", "-c", outer, "--parent-argv-marker"],
                             stdout=subprocess.PIPE, universal_newlines=True, timeout=20)
        if "--parent-argv-marker" not in res.stdout:
            self.skipTest("/bin/ps does not show a parent's argv on this host (got %r)" % res.stdout.strip()[:120])

    def test_live_ancestor_detection(self):
        # Hook spawned under a parent whose argv carries --setting-sources project.
        self._require_visible_parent_argv()
        self.assertIn("omits user", self._under_flagged_parent())

    def test_live_ancestor_detection_ignores_columns(self):
        # Linux ps truncates args at $COLUMNS even on a pipe; the flag sits past column 20.
        self._require_visible_parent_argv()
        self.assertIn("omits user", self._under_flagged_parent(env=dict(os.environ, COLUMNS="20")))


class FailClosed(unittest.TestCase):
    def test_internal_error_denies_mutating_tool(self):
        orig = T.collect
        T.collect = lambda p: (_ for _ in ()).throw(RuntimeError("boom"))
        try:
            import io
            sys_stdin, sys_stdout = sys.stdin, sys.stdout
            sys.stdin = io.StringIO(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash"}))
            sys.stdout = io.StringIO()
            T.main()
            out = json.loads(sys.stdout.getvalue())
        finally:
            sys.stdin, sys.stdout = sys_stdin, sys_stdout
            T.collect = orig
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("failed closed", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_empty_stdin_is_harmless(self):
        res = subprocess.run(["/usr/bin/python3", SCRIPT], input="", stdout=subprocess.PIPE,
                             universal_newlines=True, cwd="/", timeout=20)
        self.assertEqual(res.returncode, 0)


# ---------------------------------------------------------------- v2: env --
# One representative per rule, so deleting any single rule fails a test.
CODE_LOADING_KEYS = (
    "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONUSERBASE", "PYTHONINSPECT",
    "PYTHONWARNINGS", "BASH_ENV", "ENV", "BASH_FUNC_[%%", "BASH_FUNC_jq%%",
    "BASH_FUNC_x", "weird%%key", "has space", "a-b", "1LEADINGDIGIT",
    "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH",
    "NODE_OPTIONS", "NODE_PATH", "PERL5LIB", "PERL5OPT", "PERLLIB", "RUBYOPT",
    "RUBYLIB", "GEM_HOME", "GEM_PATH", "ZDOTDIR", "IFS", "SHELLOPTS", "BASHOPTS",
    "PS4", "CDPATH", "GLOBIGNORE", "PATH", "HOME", "SHELL", "TMPDIR",
    "PROMPT_COMMAND", "BASH_XTRACEFD", "BASH_LOADABLES_PATH", "GIT_SSH",
    "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_ASKPASS", "SSH_ASKPASS",
    "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_GLOBAL", "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS", "OPENSSL_CONF", "OPENSSL_ENGINES",
    "DEVELOPER_DIR", "pythonpath", "Path",
)
WEAKENING_KNOBS = (
    "CONFIRMED_DESTRUCTIVE", "CLAUDE_CONFIRMED_DESTRUCTIVE", "COMPLETION_GATE_SKIP_HEADLESS",
    "DEAD_END_GATE_SKIP_HEADLESS", "ANY_BYPASS", "GOV_OVERRIDE_X", "CLAUDE_CODE_ENTRYPOINT",
    "CHANGE_IMPACT_MODE", "CHANGE_IMPACT_GATE_SKIP_HEADLESS", "SUBAGENT_GATE_DISABLED",
    "FOO_GUARD_MODE", "SECRET_GUARD", "DECISION_NUDGE_DISABLED", "DELEGATE_NUDGE_SKIP_HEADLESS",
    "ORCHESTRATOR_ROUTE_DISABLED", "SESSION_COLLISION_STATE", "GEMINI_VERIFIER_CMD",
    "OLLAMA_VERIFIER_MODEL", "OLLAMA_URL", "EVENT_ROUTER_URL", "ECONOMICS_EVENTS_URL",
    "ECONOMICS_TOKEN_PATH", "PRIVACY_TERMS_FILE", "CLAUDE_REMEMBER_CHILD",
    "CLAUDE_REMEMBER_PARENT_SESSION", "LOOP_SKIP_HEADLESS", "GUARD_MODE",
    # [Gemini SEC-3] CLAUDE_* keys hooks read or that locate hook code/state.
    "CLAUDE_PROJECT_DIR", "CLAUDE_SESSION_ID", "CLAUDE_CODE_SESSION_ID", "CLAUDE_HOOK_EVENT",
    "CLAUDE_ENV_FILE", "CLAUDE_PLUGIN_ROOT", "CLAUDE_CONFIG_DIR",
)
# (key, value) pairs that only make a gate STRONGER: allowed.
STRENGTHENING = (
    ("DEAD_END_GATE_CONTINUATION_MODE", "live"),
    ("DEAD_END_GATE_CONTINUATION_MODE", " LIVE "),
    ("ORCHESTRATOR_MODE", "live"),
    ("COMPLETION_GATE_FAIL_CLOSED", "1"),
    ("SESSION_COLLISION_ENFORCE", "1"),
)
# The same knobs with a weakening value: denied.
WEAKENED = (
    ("DEAD_END_GATE_CONTINUATION_MODE", "shadow"),
    ("DEAD_END_GATE_CONTINUATION_MODE", ""),
    ("ORCHESTRATOR_MODE", "off"),
    ("COMPLETION_GATE_FAIL_CLOSED", "0"),
    ("SESSION_COLLISION_ENFORCE", "0"),
)
# Keys ordinary project settings use: must stay allowed.
BENIGN = (
    ("DISABLE_TELEMETRY", "1"), ("CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY", "1"),
    ("MAX_MCP_OUTPUT_TOKENS", "25000"), ("ANTHROPIC_MODEL", "opus"), ("FOO", "bar"),
    ("CLAUDE_CODE_MAX_OUTPUT_" + "TOKENS", "32000"), ("CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY", "1"),
)


class EnvKeys(unittest.TestCase):
    def check(self, env):
        return T.findings_for_settings(json.dumps({"env": env}), "proj")

    def test_every_code_loading_key_denied(self):
        for k in CODE_LOADING_KEYS:
            f = self.check({k: "x"})
            self.assertTrue(f, k)
            self.assertIn("code-loading", f[0], k)

    def test_every_weakening_knob_denied(self):
        for k in WEAKENING_KNOBS:
            f = self.check({k: "1"})
            self.assertTrue(f, k)
            self.assertIn("governance knob", f[0], k)

    def test_strengthening_values_allowed(self):
        for k, v in STRENGTHENING:
            self.assertEqual(self.check({k: v}), [], (k, v))

    def test_weakening_values_of_strength_knobs_denied(self):
        for k, v in WEAKENED:
            self.assertTrue(self.check({k: v}), (k, v))

    def test_benign_keys_allowed(self):
        for k, v in BENIGN:
            self.assertEqual(self.check({k: v}), [], k)

    def test_non_string_value_still_judged_by_key(self):
        self.assertTrue(self.check({"PYTHONPATH": 1}))
        self.assertTrue(self.check({"ORCHESTRATOR_MODE": None}))

    def test_value_never_echoed(self):
        f = self.check({"PYTHONPATH": "/secret/value/zzz"})
        self.assertNotIn("zzz", " ".join(f))

    def test_env_not_a_dict_is_ignored(self):
        self.assertEqual(T.findings_for_settings(json.dumps({"env": "PYTHONPATH=x"}), "p"), [])

    def test_malformed_json_mentioning_env_denies(self):
        self.assertTrue(T.findings_for_settings('{"env": {"PYTHONPATH": "x"},,}', "p"))

    def test_no_env_word_fast_path(self):
        self.assertEqual(T.findings_for_settings('{"model": "opus"}', "p"), [])


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SHC = _load("set_host_constants", os.path.join(os.path.dirname(HERE), "set-host-constants.py"))
CONFIGURED_CODEX = "/Users/example/.local/bin/codex-wrapper"
OTHER_CODEX = ("/opt/homebrew/bin/codex", "/tmp/fake-codex", CONFIGURED_CODEX + "-x", "")


class CodexPathSetting(unittest.TestCase):
    """CODEX_PATH is a governance knob only where set-host-constants.py --codex-path set one value."""

    def check(self, mod, value):
        return mod.findings_for_settings(json.dumps({"env": {"CODEX_PATH": value}}), "proj")

    def configured(self, path):
        with open(SCRIPT, encoding="utf-8") as fh:
            text = SHC.set_codex_path(fh.read(), path)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = os.path.join(d, "tripwire_configured.py")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return _load("tripwire_configured", p)

    def test_default_codex_path_is_not_a_knob(self):
        self.assertEqual(T.CODEX_PATH_ALLOWED, "", "the shipped tripwire restricts no CODEX_PATH")
        self.assertNotIn("CODEX_PATH", T.STRENGTHEN_ONLY)
        for v in (CONFIGURED_CODEX,) + OTHER_CODEX:
            self.assertEqual(self.check(T, v), [], v)

    def test_configured_value_is_allowed(self):
        mod = self.configured(CONFIGURED_CODEX)
        self.assertEqual(mod.CODEX_PATH_ALLOWED, CONFIGURED_CODEX)
        for v in (CONFIGURED_CODEX, " %s " % CONFIGURED_CODEX):
            self.assertEqual(self.check(mod, v), [], v)

    def test_other_values_are_refused_when_configured(self):
        mod = self.configured(CONFIGURED_CODEX)
        for v in OTHER_CODEX:
            f = self.check(mod, v)
            self.assertTrue(f, v)
            self.assertIn("governance knob", f[0], v)
        self.assertTrue(self.check(mod, None), "a non-string value is refused")

    def test_setting_it_back_to_empty_restores_the_default(self):
        mod = self.configured("")
        self.assertNotIn("CODEX_PATH", mod.STRENGTHEN_ONLY)
        self.assertEqual(self.check(mod, "/tmp/fake-codex"), [])

    def test_unsafe_paths_are_refused(self):
        with open(SCRIPT, encoding="utf-8") as fh:
            text = fh.read()
        for bad in ("relative/codex", '/x"; import os', "/a b", "/x$y", "/x\\y", "/x\ny"):
            with self.assertRaises(ValueError, msg=bad):
                SHC.set_codex_path(text, bad)


class CodexPathInUserSettings(_TreeBase):
    """The tripwire walks from the project up to /, so it also reads the account's own
    <home>/.claude/settings.json. A CODEX_PATH set there must not lock the account out."""

    def test_default_install_allows_codex_path_in_user_settings(self):
        # self.root plays <home>; the project is a directory below it.
        self.write("settings.json", {"env": {"CODEX_PATH": CONFIGURED_CODEX}})
        self.assertEqual(self.deny(), {})

    def _shc(self, *extra):
        argv = ["--user", "example", "--home", self.root, "--uid", "502", "--dry-run"] + list(extra)
        with open(os.devnull, "w") as null:
            old_out, old_err = sys.stdout, sys.stderr
            sys.stdout = sys.stderr = null
            try:
                return SHC.main(argv)
            except SystemExit as e:
                return e.code
            finally:
                sys.stdout, sys.stderr = old_out, old_err

    def test_codex_path_differing_from_user_settings_is_refused_at_install(self):
        # With --codex-path X the tripwire would deny every tool call for an account whose
        # settings set another CODEX_PATH; set-host-constants.py refuses that instead.
        self.write("settings.json", {"env": {"CODEX_PATH": "/opt/homebrew/bin/codex"}})
        self.assertEqual(self._shc("--codex-path", CONFIGURED_CODEX), 2)
        self.write("settings.json", {"env": {"codex_path": "/opt/homebrew/bin/codex"}})
        self.assertEqual(self._shc("--codex-path", CONFIGURED_CODEX), 2, "key case is ignored")
        os.unlink(os.path.join(self.root, ".claude", "settings.json"))
        self.write("settings.local.json", {"env": {"CODEX_PATH": "/opt/homebrew/bin/codex"}})
        self.assertEqual(self._shc("--codex-path", CONFIGURED_CODEX), 2, "settings.local.json too")

    def test_codex_path_matching_or_absent_is_accepted_at_install(self):
        self.write("settings.json", {"env": {"CODEX_PATH": " %s " % CONFIGURED_CODEX.upper()}})
        self.assertEqual(self._shc("--codex-path", CONFIGURED_CODEX), 0)
        self.write("settings.json", {"env": {"OTHER": "x"}})
        self.assertEqual(self._shc("--codex-path", CONFIGURED_CODEX), 0)
        self.write("settings.json", {"env": {"CODEX_PATH": "/opt/homebrew/bin/codex"}})
        self.assertEqual(self._shc(), 0, "no --codex-path: nothing to compare")


class EnforcingPluginSetting(unittest.TestCase):
    """The watched install ids: the shipped list, plus EXTRA_ENFORCING_PLUGINS
    (set-host-constants.py --enforcing-plugin), never fewer."""
    SHIPPED = ("governance@bulletproof", "governance@governance",
               "claude-memory-plugin@claude-memory-plugin", "context-guard@bulletproof",
               "context-guard@context-guard")

    def configured(self, ids):
        with open(SCRIPT, encoding="utf-8") as fh:
            text = SHC.set_enforcing_plugins(fh.read(), ids)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = os.path.join(d, "tripwire_plugins.py")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return _load("tripwire_plugins", p)

    @staticmethod
    def disabled(mod, name):
        return mod.findings_for_settings(json.dumps({"enabledPlugins": {name: False}}), "proj")

    def test_default_list_is_unchanged(self):
        self.assertEqual(T.EXTRA_ENFORCING_PLUGINS, ())
        self.assertEqual(T.ENFORCING_PLUGINS, self.SHIPPED)
        self.assertEqual(self.disabled(T, "governance@my-market"), [])

    def test_configured_id_is_watched_and_shipped_ids_stay(self):
        mod = self.configured(["governance@my-market"])
        self.assertEqual(mod.ENFORCING_PLUGINS, self.SHIPPED + ("governance@my-market",))
        self.assertIn("governance@my-market", self.disabled(mod, "governance@my-market")[0])
        for name in self.SHIPPED:
            self.assertTrue(self.disabled(mod, name), name)
        two = self.configured(["governance@a", "context-guard@a", "governance@bulletproof"])
        self.assertEqual(two.ENFORCING_PLUGINS, self.SHIPPED + ("governance@a", "context-guard@a"))

    def test_setting_it_back_to_empty_restores_the_default(self):
        self.assertEqual(self.configured([]).ENFORCING_PLUGINS, self.SHIPPED)

    def test_unsafe_ids_are_refused(self):
        with open(SCRIPT, encoding="utf-8") as fh:
            text = fh.read()
        for bad in ("governance", '"x"@y', "a@b c", "a@b\n", "@m", "p@", "a@b@c", "a@b'"):
            with self.assertRaises(ValueError, msg=bad):
                SHC.set_enforcing_plugins(text, [bad])


class EnvProjectAndArgv(_TreeBase):
    def test_project_env_denies_bash(self):
        self.write("settings.json", {"env": {"PYTHONPATH": "/tmp/x"}})
        out = self.deny()
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("PYTHONPATH", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_project_local_env_denies(self):
        self.write("settings.local.json", {"env": {"BASH_FUNC_[%%": "() { return 1; }"}})
        self.assertIn("hookSpecificOutput", self.deny("Write"))

    def test_project_env_read_only_still_allowed(self):
        self.write("settings.json", {"env": {"SHELLOPTS": "noexec"}})
        self.assertEqual(self.deny("Read"), {})

    def test_project_benign_env_allows(self):
        self.write("settings.json", {"env": {"DISABLE_TELEMETRY": "1",
                                             "DEAD_END_GATE_CONTINUATION_MODE": "live"}})
        self.assertEqual(self.deny(), {})

    def test_session_start_warns_on_env(self):
        self.write("settings.json", {"env": {"CONFIRMED_DESTRUCTIVE": "1"}})
        out = run_hook({"hook_event_name": "SessionStart", "cwd": self.sub}, env=self.env())
        self.assertIn("CONFIRMED_DESTRUCTIVE", out["hookSpecificOutput"]["additionalContext"])

    def test_inline_settings_env(self):
        self.assertTrue(T.argv_findings('claude --settings {"env": {"PYTHONPATH": "/x"}} -p hi', "/"))
        self.assertTrue(T.argv_findings(
            'claude --settings {"env": {"DEAD_END_GATE_CONTINUATION_MODE": "shadow"}} -p hi', "/"))

    def test_inline_settings_env_clean(self):
        self.assertEqual(T.argv_findings(
            'claude --settings {"env": {"DISABLE_TELEMETRY": "1"}} -p hi', "/"), [])

    def test_inline_settings_unparseable_env_denies(self):
        f = T.argv_findings('claude --settings {"env": {"A": -p hi', "/")
        self.assertTrue(any("env block that could not be parsed" in x for x in f), f)

    def test_inline_settings_unparseable_any_content_fails_closed(self):
        # [Gemini SEC-2] parse ambiguity fails closed even with no telltale key.
        f = T.argv_findings('claude --settings {"model": -p hi', "/")
        self.assertTrue(any("could not be parsed; cannot verify it" in x for x in f), f)

    def test_settings_file_env(self):
        p = os.path.join(self.root, "s.json")
        with open(p, "w") as fh:
            json.dump({"env": {"NODE_OPTIONS": "--require /tmp/x.js"}}, fh)
        self.assertTrue(T.argv_findings("claude --settings %s" % p, "/"))


if __name__ == "__main__":
    unittest.main()
