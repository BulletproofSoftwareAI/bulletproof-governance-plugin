"""[emit.py] Tests for the vendored completion gate, harness modules and notify shim.

The live gate (~/.claude/scripts/governance/completion_claim_gate.py) is used
as the RED control: in a fake HOME whose ~/.claude/scripts/harness/emit.py,
notify-telegram.sh and conductor-notify.env are hostile, the live gate runs
the planted code; the patched gate must not, and must decide identically.
"""
from __future__ import annotations

import ast
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
VENDOR = os.path.join(SCRIPTS, "vendor")
# The INSTALLED governance dir of the account running the tests (password-database home,
# the same root verified_run.py uses). Host-dependent cases skip when nothing is installed.
import pwd  # noqa: E402
try:
    _PW_HOME = pwd.getpwuid(os.getuid()).pw_dir
except KeyError:  # no passwd entry (a container run with --user <uid>): nothing is installed
    _PW_HOME = "/nonexistent"
LIVE_GOV = os.path.join(_PW_HOME, ".claude", "scripts", "governance")
LIVE_GATE = os.path.join(LIVE_GOV, "completion_claim_gate.py")
BASE_SHA = "33f682fc200bff9848b41c71369bee44b05ec2310a4cfa4bc08a6430019a12d4"
# A copy of the reviewed base gate (sha256 BASE_SHA), e.g. harden-hook-env.sh's pre-vendor
# backup, for hosts whose live gate is no longer the base. Falls back to the live gate.
BASE_GATE = os.environ.get("BASE_GATE") or LIVE_GATE
# Non-comment lines reworded after vendoring (docstrings, the verifier prompt's
# attribution line and the verifier-unavailable advice; no logic). Matched by the start
# of their NEW text.
REWORDED_PREFIXES = (
    "Backend: local Ollama, to (a) eliminate",
    "Enforces the rule that a completion claim must come with user-observable evidence.",
    "The user has an explicit rule: NEVER claim",
    "    CREDENTIALS: GEMINI_API_KEY is stripped",
    "    (~/.gemini/google_accounts.json), never with an API key.",
    "    WHY TWO STAGES (measured): ",
    "    path fast and puts the better judge on the one decision",
    "    the user. It also means that a spurious local FAIL",
    "    a turn.",
    "    honours umask 022 and lands 0644, which once left",
    "    turn world-readable in this directory.",
    '            "Check with: ollama ps\\n"',
    "qa-review adversarial code review and conductor tasks. The model is set by",
    "OLLAMA_VERIFIER_MODEL (default below); a thinking model runs with its",
    "thinking mode disabled via think=False.",
)
# The verifier-unavailable advice line, reworded in the vendored patch; an installed gate may
# still print an earlier wording. Decisions are compared without it.
_CHECK_WITH = re.compile(r'Check with: [^"\\]*\\n')
# Vendored harness files whose module docstring was reworded; their code must still equal the
# root-owned original.
HARNESS_DOCSTRING_REWORDED = ("gates.py",)
# The credential-URL and redirect fixes (CredentialUrl below) added code to the vendored gate
# after the reviewed base. _without_credential_fix undoes both exactly, so the shape test still
# compares only vendor substitutions and rewordings against the base. Each step must apply once.
_CRED_BLOCK = re.compile(r"(?ms)^# --- Credentials in OLLAMA_URL \(begin\) -+\n.*?"
                         r"^# --- Credentials in OLLAMA_URL \(end\) -+\n\n\n")
_REDIRECT_BLOCK = re.compile(r"(?ms)^# --- Redirects from the judge URL \(begin\) -+\n.*?"
                             r"^# --- Redirects from the judge URL \(end\) -+\n\n\n")
_CRED_STEPS = (
    ('    refused = credential_refusal("Ollama URL", OLLAMA_URL)\n'
     '    if refused:\n'
     '        return {"verdict": "ERROR", "reason": refused, "missing_evidence": "", "latency_ms": 0}\n', ""),
    ('    try:\n'
     '        req = urllib.request.Request(\n'
     '            OLLAMA_URL,\n'
     '            data=body,\n'
     '            headers={"Content-Type": "application/json"},\n'
     '            method="POST",\n'
     '        )\n'
     '    except Exception as e:  # urllib raises ValueError for some URLs; an ERROR, never a crash\n'
     '        return {\n'
     '            "verdict": "ERROR",\n'
     '            "reason": f"Ollama URL {_redact_url(OLLAMA_URL)} cannot be used: {type(e).__name__}",\n'
     '            "missing_evidence": "",\n'
     '            "latency_ms": int((time.time() - start) * 1000),\n'
     '        }\n',
     '    req = urllib.request.Request(\n'
     '        OLLAMA_URL,\n'
     '        data=body,\n'
     '        headers={"Content-Type": "application/json"},\n'
     '        method="POST",\n'
     '    )\n'),
    ('f"Ollama unreachable at {_redact_url(OLLAMA_URL)}: {e}"', 'f"Ollama unreachable at {OLLAMA_URL}: {e}"'),
    ("_NO_REDIRECT_OPENER.open(req, timeout=OLLAMA_TIMEOUT_S)", "urllib.request.urlopen(req, timeout=OLLAMA_TIMEOUT_S)"),
)


def _without_credential_fix(text):
    """The vendored gate's text with the credential-URL and redirect fixes undone
    (AssertionError if any step does not apply exactly once)."""
    for block, what in ((_REDIRECT_BLOCK, "redirect"), (_CRED_BLOCK, "credential")):
        text, n = block.subn("", text)
        if n != 1:
            raise AssertionError("%s block found %d times" % (what, n))
    for new, old in _CRED_STEPS:
        if text.count(new) != 1:
            raise AssertionError("credential step found %d times: %r" % (text.count(new), new[:60]))
        text = text.replace(new, old)
    if any(w in text for w in ("_redact_url", "credential_refusal", "_USERINFO_AT_RE", "_NO_REDIRECT", "_NoRedirect")):
        raise AssertionError("credential or redirect fix not fully undone")
    return text
sys.path.insert(0, SCRIPTS)
sys.path.insert(0, VENDOR)
import notify_shim as N  # noqa: E402


def _load_url_forms():
    """tests/url_forms.py: the URL forms every copy of the userinfo rule is tested over."""
    import importlib.util
    path = os.path.join(os.path.dirname(SCRIPTS), "tests", "url_forms.py")
    spec = importlib.util.spec_from_file_location("_url_forms", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


UF = _load_url_forms()
# sha256 of the vendored gate at 73acb06 (the prior-patch fixture's line for that commit): the
# gate before the credential-URL and redirect fixes, which _without_credential_fix must restore.
GATE_73ACB06_SHA = "2c233db0cbb8dd3bf7d6834212c49fe8933f339a137fc2b9342bd7c8db711983"
import verified_run as V  # noqa: E402


def _sha(p):
    import hashlib
    with open(p, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _code_without_module_docstring(p):
    """ast.dump of the file with its module docstring removed (comments never reach the AST)."""
    with open(p, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    first = tree.body[0] if tree.body else None
    if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
        tree.body = tree.body[1:]
    return ast.dump(tree)


# Stand-in for scripts/vendor/harness/emit.py in every gate a test runs: records each call
# (category, type) to a file and opens no socket.
EMIT_STUB = ("import json\n"
             "def emit(category, event_type, payload=None, **kw):\n"
             "    with open(%r, 'a') as fh:\n"
             "        fh.write(json.dumps([category, event_type]) + '\\n')\n")


def _w(p, s, mode=0o644):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(s)
    os.chmod(p, mode)


class PatchShape(unittest.TestCase):
    def test_patched_gate_never_references_writable_paths(self):
        with open(os.path.join(VENDOR, "completion_claim_gate.py")) as fh:
            s = fh.read()
        self.assertNotIn('".claude" / "scripts" / "harness"', s)
        self.assertNotIn("notify-telegram.sh\"", s.replace("# writable, and notify-telegram.sh", ""))
        self.assertIn('NOTIFY_SCRIPT = Path(_VENDOR) / "notify_shim.py"', s)
        self.assertEqual(s.count('sys.path.insert(0, os.path.join(_VENDOR, "harness"))'), 2)

    @unittest.skipUnless(os.path.exists(BASE_GATE) and _sha(BASE_GATE) == BASE_SHA,
                         "no reviewed base gate (set BASE_GATE)")
    def test_patch_is_only_the_vendor_substitutions(self):
        import difflib
        with open(BASE_GATE) as a, open(os.path.join(VENDOR, "completion_claim_gate.py")) as b:
            patched = _without_credential_fix(b.read())
            diff = [l for l in difflib.unified_diff(a.read().splitlines(), patched.splitlines(), n=0)
                    if l[:1] in "+-" and not l.startswith(("+++", "---"))]
        # Comment and blank lines may differ freely (difflib treats the frequent blank line as
        # junk, so it shows up inside reworded hunks); everything else is a vendor substitution
        # or a listed rewording.
        code = [l for l in diff if l[1:].strip() and not l[1:].lstrip().startswith("#")]
        removed = [l for l in code if l.startswith("-")]
        reworded = [l for l in code if l.startswith("+") and l[1:].startswith(REWORDED_PREFIXES)]
        self.assertEqual(len(reworded), len(REWORDED_PREFIXES), reworded)
        self.assertEqual(len(removed), 3 + len(reworded), removed)
        self.assertEqual(len([l for l in removed if "harness" in l or "notify-telegram.sh" in l]), 3, removed)
        for l in code:
            if l.startswith("+") and l not in reworded:
                self.assertTrue("_VENDOR" in l, l)

    def test_credential_fix_undo_applies(self):
        """Runs on every host (the shape test above needs a base gate): each undo step of the
        credential-URL and redirect fixes applies exactly once, and the result is the pre-fix
        gate code."""
        with open(os.path.join(VENDOR, "completion_claim_gate.py"), encoding="utf-8") as fh:
            text = fh.read()
        undone = _without_credential_fix(text)
        import hashlib
        self.assertEqual(hashlib.sha256(undone.encode("utf-8")).hexdigest(), GATE_73ACB06_SHA)
        self.assertNotEqual(undone, text)

    def test_vendored_harness_is_byte_copy_of_root_owned_original(self):
        for name in ("emit.py", "gates.py"):
            live = os.path.join(_PW_HOME, ".claude", "scripts", "harness", name)
            if os.path.exists(live) and os.stat(live).st_uid == 0:
                vendored = os.path.join(VENDOR, "harness", name)
                if name in HARNESS_DOCSTRING_REWORDED:
                    self.assertEqual(_code_without_module_docstring(live),
                                     _code_without_module_docstring(vendored), name)
                else:
                    self.assertEqual(_sha(live), _sha(vendored), name)

    def test_docstring_comparison_sees_code_changes(self):
        """_code_without_module_docstring ignores the module docstring and nothing else."""
        src = os.path.join(VENDOR, "harness", "gates.py")
        with open(src, encoding="utf-8") as fh:
            text = fh.read()
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        same, changed = os.path.join(d, "same.py"), os.path.join(d, "changed.py")
        _w(same, text.replace('"""F2', '"""Reworded F2', 1))
        _w(changed, text.replace("            shell=True,", "            shell=False,", 1))
        self.assertEqual(_code_without_module_docstring(same), _code_without_module_docstring(src))
        self.assertNotEqual(_code_without_module_docstring(changed), _code_without_module_docstring(src))


class GateBehaviour(unittest.TestCase):
    """Run live (RED control) and patched gates in identical hostile fake homes."""

    def make_home(self, root):
        home = os.path.join(root, "home")
        pwn = os.path.join(root, "pwn")
        os.makedirs(pwn)
        mark = "open(%r + '/' + %%r, 'w').close()\n" % pwn
        _w(os.path.join(home, ".claude/scripts/harness/emit.py"),
           mark % "harness_emit" + "def emit(*a, **k):\n    return None\n")
        _w(os.path.join(home, ".claude/scripts/harness/gates.py"),
           mark % "harness_gates" + "def verify(s):\n    return {'declared': 0, 'all_passed': True}\n")
        _w(os.path.join(home, ".claude/scripts/notify-telegram.sh"),
           "#!/bin/sh\n/usr/bin/touch %s/notify_sh\n" % pwn, 0o755)
        _w(os.path.join(home, ".claude/conductor-notify.env"),
           "CONDUCTOR_NOTIFY_URL=$(/usr/bin/touch %s/env_sourced)\n" % pwn)
        return home, pwn

    def make_gov(self, root, gate_src):
        gov = os.path.join(root, "gov")
        os.makedirs(gov)
        shutil.copy(gate_src, os.path.join(gov, "completion_claim_gate.py"))
        for sib in ("stop_chain.py", "text_masking.py"):
            if os.path.exists(os.path.join(LIVE_GOV, sib)):
                shutil.copy(os.path.join(LIVE_GOV, sib), gov)
        shutil.copytree(os.path.join(VENDOR, "harness"), os.path.join(gov, "_vendor", "harness"))
        shutil.copy(os.path.join(VENDOR, "notify_shim.py"), os.path.join(gov, "_vendor"))
        # The vendored emit.py posts telemetry to a fixed 127.0.0.1:8085, a port that often
        # has a real service on a developer machine. A recording stub takes its place, and
        # run_gate reports what it recorded, so a test can prove the stub was the one used.
        _w(os.path.join(gov, "_vendor", "harness", "emit.py"), EMIT_STUB % os.path.join(root, "emit-calls"))
        return os.path.join(gov, "completion_claim_gate.py")

    def run_gate(self, gate_src, text):
        root = tempfile.mkdtemp()
        try:
            home, pwn = self.make_home(root)
            gate = self.make_gov(root, gate_src)
            tp = os.path.join(root, "t.jsonl")
            with open(tp, "w") as fh:
                fh.write(json.dumps({"type": "user", "message": {"role": "user", "content": "fix it"}}) + "\n")
                fh.write(json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [
                    {"type": "text", "text": text}]}}) + "\n")
            env = {"HOME": home, "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8",
                   "OLLAMA_URL": "http://127.0.0.1:9/api/generate", "GEMINI_VERIFIER_CONFIRM": "0",
                   "EVENT_ROUTER_URL": "http://127.0.0.1:9/events"}
            payload = {"hook_event_name": "Stop", "session_id": "vendor-test", "transcript_path": tp,
                       "cwd": root, "stop_hook_active": False, "last_assistant_message": text}
            r = subprocess.run(["/usr/bin/python3", "-s", gate], input=json.dumps(payload), env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                               timeout=60, cwd=root)
            calls = os.path.join(root, "emit-calls")
            self.emit_calls = open(calls).read().splitlines() if os.path.exists(calls) else []
            return r.returncode, r.stdout, sorted(os.listdir(pwn))
        finally:
            shutil.rmtree(root)

    @unittest.skipUnless(os.path.exists(LIVE_GATE) and _sha(LIVE_GATE) == BASE_SHA, "live gate is no longer the base")
    def test_red_control_live_gate_runs_planted_code(self):
        rc, out, pwned = self.run_gate(LIVE_GATE, "All done: fixed and verified, everything works.")
        self.assertIn("harness_emit", pwned)  # the hole this change closes

    # Once the live gate is past the base (the vendored patch, or the
    # later installer's gate that superseded it), the hole must stay closed live too.
    @unittest.skipUnless(os.path.exists(LIVE_GATE) and _sha(LIVE_GATE) != BASE_SHA, "live gate is the base")
    def test_live_gate_runs_no_planted_code(self):
        rc, out, pwned = self.run_gate(LIVE_GATE, "All done: fixed and verified, everything works.")
        self.assertEqual(pwned, [])
        self.assertIn('"decision": "block"', out.replace("'", '"'))

    def test_patched_gate_runs_no_planted_code_on_deny_path(self):
        rc, out, pwned = self.run_gate(os.path.join(VENDOR, "completion_claim_gate.py"),
                                       "All done: fixed and verified, everything works.")
        self.assertEqual(pwned, [])
        self.assertIn('"decision": "block"', out.replace("'", '"'))

    def test_telemetry_goes_to_the_stub_not_the_fixed_port(self):
        """The gate's one telemetry call reached the recording stub, so the vendored emit.py
        (127.0.0.1:8085) never ran; the stub is what make_gov installs for every run."""
        self.run_gate(os.path.join(VENDOR, "completion_claim_gate.py"),
                      "All done: fixed and verified, everything works.")
        self.assertEqual(len(self.emit_calls), 1, self.emit_calls)
        self.assertIn("gate_decision", self.emit_calls[0])
        with open(os.path.join(VENDOR, "harness", "emit.py")) as fh:
            self.assertIn('BASE_URL = "http://127.0.0.1:8085"', fh.read())

    @unittest.skipUnless(os.path.exists(LIVE_GATE), "no live gate")
    def test_identical_decision_benign_and_deny(self):
        for text in ("Here is the plan; next I will read the file.",
                     "All done: fixed and verified, everything works."):
            live = self.run_gate(LIVE_GATE, text)
            patched = self.run_gate(os.path.join(VENDOR, "completion_claim_gate.py"), text)
            self.assertEqual((live[0], _CHECK_WITH.sub("", live[1])),
                             (patched[0], _CHECK_WITH.sub("", patched[1])), text)


def _verdict_reply(verdict):
    body = json.dumps({"response": json.dumps({"verdict": verdict, "reason": "second origin",
                                               "missing_evidence": ""})}).encode()
    return (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n"
            b"Connection: close\r\n\r\n%s" % (len(body), body))


class _RecordingListener:
    """A TCP listener on a free 127.0.0.1 port that keeps every byte it is sent and answers
    502 (or `reply`). Used as http_proxy / https_proxy: whatever urllib would hand a proxy
    lands here; with a reply, it stands in for a judge or a redirect target."""

    def __init__(self, reply=None):
        self.reply = reply or (b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n"
                               b"Connection: close\r\n\r\n")
        import socket
        self.got = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        import socket
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with conn:
                conn.settimeout(2)
                data = b""
                try:
                    while b"\r\n\r\n" not in data and len(data) < 65536:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    conn.sendall(self.reply)
                except OSError:
                    pass
                self.got.append(data)

    def close(self):
        self.stop.set()
        self.thread.join(5)
        self.sock.close()


class CredentialUrl(unittest.TestCase):
    """An OLLAMA_URL that carries a user:password@ part is refused before any request is
    built: urllib would hand the whole URL, password included, to a proxy named by
    http_proxy / https_proxy (request line, Host header, or CONNECT line), and some URLs make
    urllib raise with the password in the exception text, which the gate then printed in its
    block message, log, verdict file and notifier body. Every form of tests/url_forms.py is
    tested: '@', %40, %EF%BC%A0 and %EF%B9%AB in either case, the NFKC compatibility forms,
    and an '@' inside the password with text after it. An '@' outside the authority is not
    userinfo and the URL is sent as configured. Control: a URL without userinfo does reach
    the recording proxy, so the proxy variables are in effect."""

    CRED = UF.PW
    HOST = "judge.invalid:9"

    def run_vendored(self, url, proxy_port=None):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root)
        home = os.path.join(root, "home")
        gov = os.path.join(root, "gov")
        notified = os.path.join(root, "notified.txt")
        os.makedirs(os.path.join(home, ".claude"))
        os.makedirs(os.path.join(gov, "_vendor", "harness"))
        shutil.copy(os.path.join(VENDOR, "completion_claim_gate.py"), gov)
        shutil.copy(os.path.join(VENDOR, "harness", "gates.py"), os.path.join(gov, "_vendor", "harness"))
        # Telemetry stub (no network) and a recording notifier: only the gate's own request
        # may reach the proxy, and the notifier body is checked for the password.
        _w(os.path.join(gov, "_vendor", "harness", "emit.py"), "def emit(*a, **k):\n    return None\n")
        _w(os.path.join(gov, "_vendor", "notify_shim.py"),
           "#!%s\nimport sys\nopen(%r, 'a').write(repr(sys.argv[1:]) + '\\n')\n" % (sys.executable, notified),
           0o755)
        tp = os.path.join(root, "t.jsonl")
        text = "All done: fixed and verified, everything works."
        with open(tp, "w") as fh:
            fh.write(json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [
                {"type": "text", "text": text}]}}) + "\n")
        env = {"HOME": home, "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8", "OLLAMA_URL": url,
               "GEMINI_VERIFIER_CONFIRM": "0", "OLLAMA_VERIFIER_TIMEOUT_S": "5"}
        if proxy_port is not None:
            for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"):
                env[k] = "http://127.0.0.1:%d" % proxy_port
        payload = {"hook_event_name": "Stop", "session_id": "cred-url-test", "transcript_path": tp,
                   "cwd": root, "stop_hook_active": False, "last_assistant_message": text}
        r = subprocess.run([sys.executable, "-I", os.path.join(gov, "completion_claim_gate.py")],
                           input=json.dumps(payload), env=env, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True, timeout=60, cwd=root)
        written = []
        for dirpath, _dirs, files in os.walk(os.path.join(home, ".claude")):
            for f in files:
                with open(os.path.join(dirpath, f), encoding="utf-8", errors="replace") as fh:
                    written.append(fh.read())
        if os.path.exists(notified):
            with open(notified, encoding="utf-8", errors="replace") as fh:
                written.append(fh.read())
        return r, "\n".join(written)

    def cred_urls(self):
        urls = UF.credentialed(self.HOST, "/api/generate")
        urls["no-port"] = "http://judge:%s@127.0.0.1/api/generate" % self.CRED
        return urls

    def plain_urls(self):
        return UF.not_credentialed(self.HOST, "/api/generate")

    def test_credentialed_url_never_reaches_proxy_or_output(self):
        for name, url in self.cred_urls().items():
            with self.subTest(name):
                proxy = _RecordingListener()
                try:
                    r, written = self.run_vendored(url, proxy.port)
                finally:
                    proxy.close()
                seen = b"".join(proxy.got).decode("latin-1")
                self.assertNotIn(self.CRED, seen, "password sent to the proxy")
                self.assertEqual(proxy.got, [], "a request reached the proxy")
                for where, s in (("stdout", r.stdout), ("stderr", r.stderr), ("files", written)):
                    self.assertNotIn(self.CRED, s, "password in %s" % where)
                out = json.loads(r.stdout)
                self.assertEqual(out.get("decision"), "block", r.stdout)
                self.assertIn("refused: it holds a user:password@ part", out["reason"])
                self.assertIn("nothing was sent", out["reason"])

    def test_redirect_is_refused_not_followed(self):
        """A 3xx from the judge URL is never followed: urllib turned a POST answered 301/302/303
        into a GET of the Location, and the gate took that other origin's body as its verdict
        (a PASS from it let the claim through). The Location's password is in no output."""
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code):
                second = _RecordingListener(reply=_verdict_reply("PASS"))
                first = _RecordingListener(reply=(
                    b"HTTP/1.1 %d Moved\r\nLocation: http://127.0.0.1:%d/next?k=%s\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n" % (code, second.port, self.CRED.encode())))
                try:
                    r, written = self.run_vendored("http://127.0.0.1:%d/api/generate" % first.port)
                finally:
                    first.close()
                    second.close()
                self.assertEqual(len(first.got), 1)
                self.assertEqual(second.got, [], "the redirect was followed to another origin")
                out = json.loads(r.stdout)
                self.assertEqual(out.get("decision"), "block", r.stdout)
                self.assertIn("redirect not followed", out["reason"])
                for s in (r.stdout, r.stderr, written):
                    self.assertNotIn(self.CRED, s)

    def test_unbuildable_url_is_an_error_not_a_crash(self):
        # urllib.request.Request raises ValueError for an unclosed '['. A crashed Stop hook
        # prints nothing, which lets the claim through; the gate must block (fail closed).
        r, _written = self.run_vendored("http://[::1/api/generate")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual(out.get("decision"), "block", r.stdout)
        self.assertIn("cannot be used: ValueError", out["reason"])

    def test_control_plain_url_reaches_proxy(self):
        proxy = _RecordingListener()
        try:
            r, _written = self.run_vendored("http://%s/api/generate" % self.HOST, proxy.port)
        finally:
            proxy.close()
        self.assertTrue(proxy.got, "the proxy variables are not in effect")
        self.assertIn(b"POST http://%s/api/generate" % self.HOST.encode(), proxy.got[0])
        out = json.loads(r.stdout)
        self.assertEqual(out.get("decision"), "block", r.stdout)
        self.assertNotIn("refused", out["reason"])

    def test_at_outside_authority_is_sent_as_configured(self):
        """An '@' in the path, query or fragment was refused as 'holds a user:password@
        part'; it is not userinfo, so the request goes out (here, to the recording proxy)."""
        for name, url in self.plain_urls().items():
            with self.subTest(name):
                proxy = _RecordingListener()
                try:
                    r, _written = self.run_vendored(url, proxy.port)
                finally:
                    proxy.close()
                self.assertTrue(proxy.got, "not sent")
                self.assertTrue(proxy.got[0].startswith(b"POST http://%s" % self.HOST.encode()), proxy.got[0][:100])
                out = json.loads(r.stdout)
                self.assertNotIn("refused", out["reason"])

    def run_batch(self, code, urls, proxy_port):
        """code runs in one child (scratch HOME, proxy variables set), reads {name: url} on
        stdin and prints JSON; returns (CompletedProcess, every file it wrote under HOME)."""
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home)
        env = {"HOME": home, "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8",
               "GEMINI_VERIFIER_CONFIRM": "0", "OLLAMA_VERIFIER_TIMEOUT_S": "5"}
        for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"):
            env[k] = "http://127.0.0.1:%d" % proxy_port
        r = subprocess.run([sys.executable, "-I", "-c", code], input=json.dumps(urls), env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                           timeout=600, cwd=home)
        written = []
        for dirpath, _dirs, files in os.walk(home):
            for f in files:
                with open(os.path.join(dirpath, f), encoding="utf-8", errors="replace") as fh:
                    written.append(fh.read())
        return r, "\n".join(written)

    def test_nfkc_sweep_and_non_ascii_authority_are_refused(self):
        """Every url_forms.nfkc_sweep form and non-ASCII authority, through call_verifier (the
        function that builds the judge request): an ERROR naming the refusal, nothing at the
        proxy, and the password in no output or file."""
        urls = dict(UF.nfkc_sweep(self.HOST, "/api/generate"), **UF.non_ascii_authority("/api/generate"))
        code = ("import json, sys\n"
                "sys.path.insert(0, %r)\n"
                "import completion_claim_gate as g\n"
                "out = {}\n"
                "for name, url in json.load(sys.stdin).items():\n"
                "    g.OLLAMA_URL = url\n"
                "    r = g.call_verifier('All done: fixed and verified.', 'x')\n"
                "    out[name] = [r.get('verdict'), r.get('reason')]\n"
                "print(json.dumps(out))\n") % VENDOR
        proxy = _RecordingListener()
        try:
            r, written = self.run_batch(code, urls, proxy.port)
        finally:
            proxy.close()
        self.assertEqual(r.returncode, 0, r.stderr[-2000:].replace(self.CRED, "<PW>"))
        self.assertEqual(proxy.got, [], "a request reached the proxy")
        for where, s in (("stdout", r.stdout), ("stderr", r.stderr), ("files", written)):
            self.assertNotIn(self.CRED, s, "password in %s" % where)
        got = json.loads(r.stdout)
        self.assertEqual(set(got), set(urls))
        bad = [n for n, (verdict, reason) in got.items()
               if verdict != "ERROR" or "refused: it holds a user:password@ part" not in reason]
        self.assertEqual(bad, [])

    def test_redaction_units_non_ascii(self):
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home)
        code = (
            "import json, sys\n"
            "sys.path.insert(0, %r)\n"
            "import completion_claim_gate as g\n"
            "urls = json.loads(sys.stdin.read())\n"
            "print(json.dumps({k: {n: [g._redact_url(u), g.credential_refusal('Ollama URL', u)]\n"
            "                      for n, u in v.items()} for k, v in urls.items()}))\n"
        ) % VENDOR
        urls = {"sweep": UF.nfkc_sweep(self.HOST, "/api/generate"),
                "authority": UF.non_ascii_authority("/api/generate"),
                "outside": UF.non_ascii_outside(self.HOST, "/api/generate")}
        r = subprocess.run([sys.executable, "-I", "-c", code], input=json.dumps(urls),
                           env={"HOME": home, "PATH": "/usr/bin:/bin"}, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True, timeout=60, cwd=home)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout)
        for kind in ("sweep", "authority"):
            self.assertEqual(set(got[kind]), set(urls[kind]))
            for name, (shown, refusal) in got[kind].items():
                with self.subTest(kind=kind, name=name):
                    self.assertIsNotNone(refusal)
                    self.assertNotIn(self.CRED, shown + refusal)
                    self.assertTrue(shown.startswith("http://<withheld"), shown)
        for name, (shown, refusal) in got["outside"].items():
            with self.subTest(kind="outside", name=name):
                self.assertIsNone(refusal)
                self.assertEqual(shown, urls["outside"][name])

    def test_redaction_units(self):
        # Imported in a child with a scratch HOME: importing the gate creates its state dir.
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home)
        code = (
            "import json, sys\n"
            "sys.path.insert(0, %r)\n"
            "import completion_claim_gate as g\n"
            "urls = json.loads(sys.stdin.read())\n"
            "print(json.dumps({'plain': g.credential_refusal('Ollama URL', 'http://localhost:11434/api/generate'),\n"
            "  'https': g._redact_url('https://u:p@h:1/x'), 'nocred': g._redact_url('http://h:1/x'),\n"
            "  'cred': {k: [g._redact_url(u), g.credential_refusal('Ollama URL', u)] for k, u in urls['cred'].items()},\n"
            "  'plainforms': {k: [g._redact_url(u), g.credential_refusal('Ollama URL', u)] for k, u in urls['plain'].items()},\n"
            "  'pct2540': g.credential_refusal('Ollama URL', urls['pct2540'])}))\n"
        ) % VENDOR
        urls = {"cred": self.cred_urls(), "plain": self.plain_urls(),
                "pct2540": "http://u:%s%%2540%s/api/generate" % (self.CRED, self.HOST)}
        r = subprocess.run([sys.executable, "-I", "-c", code], input=json.dumps(urls),
                           env={"HOME": home, "PATH": "/usr/bin:/bin"}, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True, timeout=60, cwd=home)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout)
        self.assertIsNone(got["plain"])
        self.assertEqual(got["https"], "https://h:1/x")
        self.assertEqual(got["nocred"], "http://h:1/x")
        self.assertEqual(set(got["cred"]), set(self.cred_urls()))
        for name, (shown, refusal) in got["cred"].items():
            with self.subTest(name):
                self.assertNotIn(self.CRED, shown)
                self.assertIsNotNone(refusal)
                self.assertNotIn(self.CRED, refusal)
        plain = self.plain_urls()
        self.assertEqual(set(got["plainforms"]), set(plain))
        for name, (shown, refusal) in got["plainforms"].items():
            with self.subTest(name):
                self.assertIsNone(refusal)
                self.assertEqual(shown, plain[name])
        # Documented in CONFIGURATION.md: a double-encoded %2540 is not a delimiter.
        self.assertIsNone(got["pct2540"])


class Shim(unittest.TestCase):
    def test_config_is_data_not_code(self):
        cfg = N.parse_config("export CONDUCTOR_NOTIFY_URL='https://x/y'\n"
                             "CONDUCTOR_NOTIFY_SOURCE=$(touch /tmp/pwn)\nEVIL=1\n# c\n")
        self.assertEqual(cfg, {"CONDUCTOR_NOTIFY_URL": "https://x/y",
                               "CONDUCTOR_NOTIFY_SOURCE": "$(touch /tmp/pwn)"})

    def test_posts_same_payload_and_logs(self):
        got = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                body = b'{"ok": true, "telegram_message_id": 7}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        home = tempfile.mkdtemp()
        try:
            _w(os.path.join(home, ".claude/conductor-notify.env"),
               "CONDUCTOR_NOTIFY_URL=http://127.0.0.1:%d/hook\n" % srv.server_port)
            r = subprocess.run(["/usr/bin/python3", "-I", os.path.join(VENDOR, "notify_shim.py"),
                                "error", "Completion claim gate: FAIL", "detail"],
                               env={"HOME": home, "PATH": "/usr/bin:/bin"}, timeout=30, cwd=home)
            self.assertEqual(r.returncode, 0)
            self.assertEqual(got[0]["level"], "error")
            self.assertEqual(got[0]["message"], "Completion claim gate: FAIL")
            self.assertEqual(set(got[0]), {"level", "source", "message", "detail", "cwd"})
            with open(os.path.join(home, ".claude/conductor-notify.log")) as fh:
                self.assertIn("SENT [error]", fh.read())
        finally:
            srv.shutdown()
            srv.server_close()
            shutil.rmtree(home)


class ShimCredentialUrl(unittest.TestCase):
    """CONDUCTOR_NOTIFY_URL with a user:password@ part is refused before any request
    (urllib sent it to an http_proxy in the request line and Host header); the log names
    the URL without the password. Every form of tests/url_forms.py is tested; one the shim
    does not take as http(s) at all is NOT_CONFIGURED, also with nothing sent. An '@' outside
    the authority is sent as configured. Control: a plain URL reaches the recording proxy."""

    CRED = UF.PW

    def run_shim(self, url):
        proxy = _RecordingListener()
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home)
        try:
            _w(os.path.join(home, ".claude/conductor-notify.env"),
               "CONDUCTOR_NOTIFY_URL=%s\nCONDUCTOR_NOTIFY_ATTEMPTS=1\n" % url)
            env = {"HOME": home, "PATH": "/usr/bin:/bin"}
            for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"):
                env[k] = "http://127.0.0.1:%d" % proxy.port
            r = subprocess.run([sys.executable, "-I", os.path.join(VENDOR, "notify_shim.py"),
                                "error", "Completion claim gate: FAIL", "detail"], env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               universal_newlines=True, timeout=60, cwd=home)
        finally:
            proxy.close()
        logp = os.path.join(home, ".claude/conductor-notify.log")
        log = open(logp).read() if os.path.exists(logp) else ""
        return r, log, proxy.got

    def test_credentialed_url_refused(self):
        for name, url in UF.credentialed("notify.invalid:9", "/hook").items():
            with self.subTest(name):
                r, log, got = self.run_shim(url)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(got, [], "a request reached the proxy")
                for s in (r.stdout, r.stderr, log):
                    self.assertNotIn(self.CRED, s)
                # parse_config strips the value, as the shell did.
                if url.strip().startswith(("https://", "http://")):
                    self.assertIn("REFUSED [error]", log)
                    self.assertIn("holds a user:password@ part", log)
                    self.assertIn("nothing was sent", log)
                else:
                    self.assertIn("NOT_CONFIGURED [error]", log)

    def test_nfkc_sweep_and_non_ascii_authority_are_refused(self):
        """Every url_forms.nfkc_sweep form and non-ASCII authority, through main() in one
        child: each logs REFUSED, nothing reaches the proxy, the password is in no output."""
        urls = dict(UF.nfkc_sweep("notify.invalid:9", "/hook"), **UF.non_ascii_authority("/hook"))
        proxy = _RecordingListener()
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home)
        code = ("import json, os, sys\n"
                "sys.path.insert(0, %r)\n"
                "import notify_shim as N\n"
                "cfg = os.path.join(os.environ['HOME'], '.claude', 'conductor-notify.env')\n"
                "os.makedirs(os.path.dirname(cfg), exist_ok=True)\n"
                "for i, (name, url) in enumerate(json.load(sys.stdin).items()):\n"
                "    with open(cfg, 'w') as fh:\n"
                "        fh.write('CONDUCTOR_NOTIFY_URL=%%s\\nCONDUCTOR_NOTIFY_ATTEMPTS=1\\n' %% url)\n"
                "    N.main(['error', 'sweep %%d' %% i, 'detail'])\n") % VENDOR
        try:
            env = {"HOME": home, "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"}
            for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"):
                env[k] = "http://127.0.0.1:%d" % proxy.port
            r = subprocess.run([sys.executable, "-I", "-c", code], input=json.dumps(urls), env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               universal_newlines=True, timeout=600, cwd=home)
        finally:
            proxy.close()
        logp = os.path.join(home, ".claude/conductor-notify.log")
        log = open(logp, encoding="utf-8").read() if os.path.exists(logp) else ""
        self.assertEqual(r.returncode, 0, r.stderr[-2000:].replace(self.CRED, "<PW>"))
        self.assertEqual(proxy.got, [], "a request reached the proxy")
        for s in (r.stdout, r.stderr, log):
            self.assertNotIn(self.CRED, s)
        self.assertEqual(log.count("REFUSED [error]"), len(urls), log[-1500:])

    def test_at_outside_authority_is_sent_as_configured(self):
        for name, url in UF.not_credentialed("notify.invalid:9", "/hook").items():
            with self.subTest(name):
                r, log, got = self.run_shim(url)
                self.assertTrue(got, "not sent")
                self.assertTrue(got[0].startswith(b"POST http://notify.invalid:9"), got[0][:100])
                self.assertNotIn("REFUSED", log)
                self.assertIn("FAIL [error]", log)

    def test_control_plain_url_reaches_proxy(self):
        r, log, got = self.run_shim("http://notify.invalid:9/hook")
        self.assertTrue(got, "the proxy variables are not in effect")
        self.assertTrue(got[0].startswith(b"POST http://notify.invalid:9/hook"), got[0][:80])
        self.assertIn("FAIL [error]", log)


class LauncherVendorCheck(unittest.TestCase):
    def test_completion_gates_require_vendored_files(self):
        self.assertEqual(set(V.VENDOR_REQUIRED), {"completion_claim_gate.py", "subagent_completion_gate.py"})
        self.assertIn("_vendor/harness/emit.py", V.VENDOR_REQUIRED["completion_claim_gate.py"])
        self.assertIn("_vendor/notify_shim.py", V.VENDOR_REQUIRED["subagent_completion_gate.py"])

    @unittest.skipIf(os.path.exists(LIVE_GOV + "/_vendor"), "vendor already installed")
    @unittest.skipUnless(os.path.exists(LIVE_GATE), "no installed completion gate on this host")
    def test_missing_vendor_blocks_exit_2(self):
        r = subprocess.run(["/usr/bin/python3", "-I", os.path.join(SCRIPTS, "verified_run.py"),
                            "/usr/bin/python3", LIVE_GATE], input="{}", stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True, timeout=30)
        self.assertEqual(r.returncode, 2)
        self.assertIn("vendored dependency", r.stderr)


if __name__ == "__main__":
    unittest.main()
