"""Fixes from the 2026-11-04 release audit (0.3.4).

  * scripts/create_security_collections.py reads the documented BPM_ENV_FILE (default
    ~/.bulletproof-memory/.env) and reports a missing key without a NameError;
  * the default Qdrant URL is the REST port 6333 (qdrant-client's `url=` speaks REST;
    6334 is Qdrant's gRPC port);
  * scripts/run-audit-ingest.sh finds the `.venv` the docs create.

No test here talks to a real Qdrant: the one that gets past the credential step points
QDRANT_URL at 127.0.0.1:1, where nothing listens.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tests import url_forms

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "create_security_collections.py"
KEY_VAR = "QDRANT_" + "API_KEY"


def _run_collections(tmp_path, **extra):
    env = {"HOME": str(tmp_path), "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "PYTHONDONTWRITEBYTECODE": "1", "QDRANT_URL": "http://127.0.0.1:1"}
    env.update({k: str(v) for k, v in extra.items()})
    return subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True,
                          env=env, timeout=120, cwd=str(tmp_path))


def test_collections_script_reports_missing_key_in_bpm_env_file(tmp_path):
    env_file = tmp_path / "bpm.env"
    env_file.write_text("OTHER=1\n")
    p = _run_collections(tmp_path, BPM_ENV_FILE=env_file)
    out = p.stdout + p.stderr
    assert p.returncode == 1, out
    assert "NameError" not in out and "Traceback" not in out, out
    assert "not found in %s" % env_file in out, out


def test_collections_script_reads_bpm_env_file(tmp_path):
    env_file = tmp_path / "bpm.env"
    env_file.write_text("%s=placeholder-not-a-key\n" % KEY_VAR)
    p = _run_collections(tmp_path, BPM_ENV_FILE=env_file)
    out = p.stdout + p.stderr
    # Past the credential step: it tried to connect to the URL it was given.
    assert p.returncode == 1, out
    assert "Cannot connect to Qdrant at http://127.0.0.1:1" in out, out


def test_collections_script_default_env_file_is_documented_one(tmp_path):
    p = _run_collections(tmp_path)
    out = p.stdout + p.stderr
    assert p.returncode == 1, out
    assert str(tmp_path / ".bulletproof-memory" / ".env") in out, out
    assert "Traceback" not in out, out


def test_default_qdrant_url_is_the_rest_port(monkeypatch):
    monkeypatch.delenv("QDRANT_URL", raising=False)
    from governance.lib.security.qdrant_client import SecurityQdrantClient
    from governance.lib.security.security_config import SecurityConfig
    assert SecurityQdrantClient()._url == "http://localhost:6333"
    assert SecurityConfig().qdrant_url == "http://localhost:6333"
    shipped = yaml.safe_load((ROOT / "state" / "security-config.yaml").read_text())
    assert shipped["qdrant_url"] == "http://localhost:6333"


def _ingest_launch(tmp_path, venv_name):
    root = tmp_path / "plugin"
    (root / "scripts").mkdir(parents=True)
    script = root / "scripts" / "run-audit-ingest.sh"
    script.write_text((ROOT / "scripts" / "run-audit-ingest.sh").read_text())
    venv_bin = root / venv_name / "bin"
    venv_bin.mkdir(parents=True)
    py = venv_bin / "python"
    # A stub interpreter that records its arguments, so the test sees what was launched.
    py.write_text('#!/bin/sh\nprintf "%%s\\n" "$*" > "%s"\nexit 0\n' % (tmp_path / "argv"))
    py.chmod(0o755)
    env = {"HOME": str(tmp_path), "PATH": "/usr/bin:/bin",
           "AUDIT_INGEST_ENV_FILE": str(tmp_path / "none.env")}
    p = subprocess.run(["/bin/bash", str(script)], capture_output=True, text=True,
                       env=env, timeout=60, cwd=str(root))
    argv = (tmp_path / "argv").read_text() if (tmp_path / "argv").exists() else ""
    return p, argv


def test_audit_ingest_launcher_finds_dot_venv(tmp_path):
    """README/INSTALL create `.venv`; the launcher used to require `./venv` and exit 78."""
    p, argv = _ingest_launch(tmp_path, ".venv")
    assert p.returncode == 0, p.stdout + p.stderr
    assert "-m governance.lib.audit_ingest_api" in argv, argv


def test_audit_ingest_launcher_still_accepts_venv(tmp_path):
    p, argv = _ingest_launch(tmp_path, "venv")
    assert p.returncode == 0, p.stdout + p.stderr
    assert "-m governance.lib.audit_ingest_api" in argv, argv


class _RecordingProxy:
    """A listener on a free 127.0.0.1 port that keeps every byte it is sent and answers 502
    (or `reply`)."""

    def __init__(self, reply=None):
        self.reply = reply or (b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n"
                               b"Connection: close\r\n\r\n")
        import socket
        import threading
        self.got = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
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
                    while b"\r\n\r\n" not in data:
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


_EMBED_CRED = "pw-not-a-real-secret-7Q"

# Every form of tests/url_forms.py, for each client built on the shared rule in
# security_config.py and for the two standalone copies in this repo's scripts and guards
# (the vendored gate and notifier are covered in scripts/tests/test_vendor_gates.py).
# _CRED_FORMS carry url_forms.PW in their userinfo: it must reach no proxy (raw or as a
# Basic credential), log, exception or output. _PLAIN_FORMS have an '@' only outside the
# authority: they are not refused and are sent as configured.
_CRED_FORMS = url_forms.credentialed("embed.invalid:9")
_PLAIN_FORMS = url_forms.not_credentialed("embed.invalid:9")
_PW = url_forms.PW
# The generated NFKC sweep, and the non-ASCII sets: refused (sweep, authority) or used (outside).
_SWEEP = url_forms.nfkc_sweep("embed.invalid:9")
_NON_ASCII_OUTSIDE = url_forms.non_ascii_outside("embed.invalid:9")
_NON_ASCII_AUTHORITY = url_forms.non_ascii_authority()
# Every URL an in-process client must refuse.
_REFUSED = dict(_CRED_FORMS, **_SWEEP, **_NON_ASCII_AUTHORITY)


def _holds_pw(text):
    """url_forms.PW in text, raw or inside a base64 token (a Basic Authorization credential)."""
    import base64
    import binascii
    if _PW in text:
        return True
    for tok in re.findall(r"[A-Za-z0-9+/]{12,}={0,2}", text):
        try:
            if _PW in base64.b64decode(tok + "=" * (-len(tok) % 4)).decode("latin-1"):
                return True
        except (binascii.Error, ValueError):
            pass
    return False


def test_holds_pw_sees_a_basic_credential():
    import base64
    assert _holds_pw("Proxy-Authorization: Basic " + base64.b64encode(("u:" + _PW).encode()).decode())
    assert _holds_pw("x %s y" % _PW)
    assert not _holds_pw("Basic " + base64.b64encode(b"u:other-password").decode())


def _proxy_env(monkeypatch, port):
    for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"):
        monkeypatch.setenv(k, "http://127.0.0.1:%d" % port)
    for k in ("no_proxy", "NO_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(k, raising=False)


def _no_leak(proxy, *texts):
    seen = b"".join(proxy.got).decode("latin-1")
    assert proxy.got == [], seen[:300].replace(_PW, "<PW>")
    for t in texts:
        assert not _holds_pw(t), t.replace(_PW, "<PW>")


def _load_copy(name, path):
    """A module loaded from path under a private name (sys.modules is left alone)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rule_copies():
    """{copy: (split_userinfo, redact)} for every copy importable in this process."""
    from governance.lib.security import security_config as sc
    coll = _load_copy("_r11_collections", SCRIPT)
    tg = _load_copy("_r11_telegram_approval", ROOT / "guards" / "telegram_approval.py")
    shim = _load_copy("_r11_notify_shim", ROOT / "scripts" / "vendor" / "notify_shim.py")
    return {"security_config": (sc._split_userinfo, sc.redact_url),
            "create_security_collections": (coll._split_userinfo, coll._redact_url),
            "telegram_approval": (tg._split_userinfo, tg._redact_url),
            "notify_shim": (shim._split_userinfo, shim._redact_url)}


_COPIES = ("security_config", "create_security_collections", "telegram_approval", "notify_shim")


@pytest.fixture(scope="module")
def rule_copies():
    return _rule_copies()


@pytest.mark.parametrize("name", sorted(_CRED_FORMS))
@pytest.mark.parametrize("copy", _COPIES)
def test_rule_copy_finds_userinfo_in_every_form(copy, name, rule_copies):
    split, redact = rule_copies[copy]
    url = _CRED_FORMS[name]
    assert split(url)[1], "%s: no userinfo found in %s" % (copy, name)
    assert _PW not in redact(url), "%s: %s shown with the password" % (copy, name)


@pytest.mark.parametrize("name", sorted(_PLAIN_FORMS))
@pytest.mark.parametrize("copy", _COPIES)
def test_rule_copy_keeps_an_at_outside_the_authority(copy, name, rule_copies):
    """An '@' in a webhook's path or query (?to=ops@example.com) is not userinfo."""
    split, redact = rule_copies[copy]
    url = _PLAIN_FORMS[name]
    assert split(url)[1] == "", "%s refused %s" % (copy, url)
    assert redact(url) == url


@pytest.mark.parametrize("name", sorted(_SWEEP))
@pytest.mark.parametrize("copy", _COPIES)
def test_rule_copy_refuses_every_nfkc_sweep_form(copy, name, rule_copies):
    """A compatibility character that NFKC turns into a URL delimiter, around the userinfo."""
    split, redact = rule_copies[copy]
    url = _SWEEP[name]
    assert split(url)[1], "%s: no userinfo found in %s" % (copy, name)
    assert _PW not in redact(url), "%s: %s shown with the password" % (copy, name)


@pytest.mark.parametrize("name", sorted(_NON_ASCII_OUTSIDE))
@pytest.mark.parametrize("copy", _COPIES)
def test_rule_copy_keeps_non_ascii_outside_the_authority(copy, name, rule_copies):
    split, redact = rule_copies[copy]
    url = _NON_ASCII_OUTSIDE[name]
    assert split(url)[1] == "", "%s refused %s" % (copy, url)
    assert redact(url) == url


@pytest.mark.parametrize("name", sorted(_NON_ASCII_AUTHORITY))
@pytest.mark.parametrize("copy", _COPIES)
def test_rule_copy_refuses_a_non_ascii_authority(copy, name, rule_copies):
    """Documented in CONFIGURATION.md: write an IDN host in punycode. The refused URL is
    shown as its scheme part only."""
    split, redact = rule_copies[copy]
    url = _NON_ASCII_AUTHORITY[name]
    assert split(url)[1], "%s used %s" % (copy, url)
    assert redact(url).startswith("http://<withheld") and "example" not in redact(url)


def _parsers_reading_userinfo(url):
    """The parsers that read userinfo in url (raw or NFKC), or raise with the password in
    their message. 'whatwg-like' also ends the authority at a backslash."""
    import unicodedata
    import urllib.parse
    import httpx
    seen = []
    for label, text in (("raw", url), ("nfkc", unicodedata.normalize("NFKC", url))):
        try:
            if "@" in urllib.parse.urlsplit(text).netloc:
                seen.append("urllib " + label)
        except ValueError as e:
            if _PW in str(e):
                seen.append("urllib error " + label)
        try:
            if httpx.URL(text).userinfo:
                seen.append("httpx " + label)
        except Exception as e:  # noqa: BLE001 - any httpx error that quotes the password
            if _PW in str(e):
                seen.append("httpx error " + label)
        bare = re.sub(r"[\t\r\n]", "", text)
        after = re.sub(r"^[\x00-\x20]*(?:[A-Za-z][A-Za-z0-9+.\-]*:)?[/\\]*", "", bare)
        if "@" in re.split(r"[/?#\\]", after, maxsplit=1)[0]:
            seen.append("whatwg-like " + label)
    return seen


_ORACLE = dict(_CRED_FORMS, **_SWEEP, **_PLAIN_FORMS, **_NON_ASCII_OUTSIDE, **_NON_ASCII_AUTHORITY)


@pytest.mark.parametrize("name", sorted(_ORACLE))
def test_every_copy_refuses_what_any_parser_reads_as_userinfo(name, rule_copies):
    """Either reading: urllib and httpx on the raw string and on its NFKC form, and a parser
    that also stops at a backslash. Whenever one of them reads userinfo (or raises with the
    password in its message), every copy refuses the URL."""
    url = _ORACLE[name]
    seen = _parsers_reading_userinfo(url)
    for copy, (split, _redact) in rule_copies.items():
        if seen:
            assert split(url)[1], "%s used %s, which %s reads as userinfo" % (copy, name, seen)


@pytest.mark.parametrize("copy", _COPIES)
def test_rule_copy_double_encoded_at_is_not_a_delimiter(copy, rule_copies):
    """Documented in CONFIGURATION.md: %2540 is no parser's '@', so it is not userinfo."""
    split, redact = rule_copies[copy]
    url = "http://u:%s%%2540embed.invalid:9/p" % _PW
    assert split(url)[1] == ""
    assert redact(url) == url


@pytest.mark.parametrize("name", sorted(_REFUSED))
def test_embedding_url_with_credentials_is_refused(name, monkeypatch, caplog):
    """An ollama_url / OLLAMA_URL holding user:password@ is never used: httpx sends the
    userinfo to a proxy named by HTTP_PROXY (as a Basic Authorization header) and puts it in
    its exception text, which EmbeddingClient logged. Both embedding paths refuse it before
    any request, and the refusal names the URL without the password."""
    import logging
    from governance.lib.security.memory_integrity import EmbeddingClient
    from governance.lib.security.security_config import SecurityConfig
    from governance.lib.security.threat_detection import PromptInjectionDetector
    proxy = _RecordingProxy()
    try:
        _proxy_env(monkeypatch, proxy.port)
        cfg = SecurityConfig()
        cfg.ollama_url = _REFUSED[name]
        with caplog.at_level(logging.DEBUG):
            assert EmbeddingClient(cfg).embed("text") is None
            assert PromptInjectionDetector(None, cfg)._embed("text") is None
    finally:
        proxy.close()
    _no_leak(proxy, caplog.text)
    assert "refused: it holds a user:password@ part" in caplog.text, caplog.text.replace(_PW, "<PW>")


def test_embedding_url_without_credentials_still_reaches_proxy(monkeypatch):
    """Control: the proxy variables are in effect, so the refusal test above is not vacuous."""
    from governance.lib.security.memory_integrity import EmbeddingClient
    from governance.lib.security.security_config import SecurityConfig
    proxy = _RecordingProxy()
    try:
        _proxy_env(monkeypatch, proxy.port)
        cfg = SecurityConfig()
        cfg.ollama_url = "http://embed.invalid:9"
        assert EmbeddingClient(cfg).embed("text") is None
    finally:
        proxy.close()
    assert proxy.got and proxy.got[0].startswith(b"POST http://embed.invalid:9/api/embeddings")


@pytest.mark.parametrize("name", sorted(_PLAIN_FORMS))
def test_embedding_url_with_at_outside_authority_is_sent(name, monkeypatch, caplog):
    import logging
    from governance.lib.security.memory_integrity import EmbeddingClient
    from governance.lib.security.security_config import SecurityConfig
    proxy = _RecordingProxy()
    try:
        _proxy_env(monkeypatch, proxy.port)
        cfg = SecurityConfig()
        cfg.ollama_url = _PLAIN_FORMS[name]
        with caplog.at_level(logging.WARNING):
            assert EmbeddingClient(cfg).embed("text") is None  # the proxy answers 502
    finally:
        proxy.close()
    assert proxy.got and proxy.got[0].startswith(b"POST http://embed.invalid:9"), proxy.got[:1]
    assert "refused" not in caplog.text, caplog.text


# ---------------------------------------------------------------------------
# Every other client built from an env or config URL: a URL whose authority
# holds user:password@ is refused before any request, and messages name it redacted.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(_REFUSED))
def test_guardian_webhook_with_credentials_is_refused(name, monkeypatch, caplog):
    """httpx sent the userinfo to an HTTP_PROXY as Basic auth, and 'Notification failed'
    logged it; the webhook is now refused before any request."""
    import logging
    from unittest.mock import MagicMock
    from governance.lib.security.guardian_agent import GuardianAgent, GuardianDecision
    from governance.lib.security.security_config import SecurityConfig
    proxy = _RecordingProxy()
    try:
        _proxy_env(monkeypatch, proxy.port)
        cfg = SecurityConfig()
        cfg.guardian.webhook_url = _REFUSED[name]
        d = GuardianDecision(decision_id="d1", evidence_summary="x")
        with caplog.at_level(logging.DEBUG):
            GuardianAgent(MagicMock(), MagicMock(), cfg)._notify_operator(d)
    finally:
        proxy.close()
    _no_leak(proxy, caplog.text)
    assert d.notification_sent is False
    assert "refused: it holds a user:password@ part" in caplog.text, caplog.text.replace(_PW, "<PW>")


def test_guardian_webhook_without_credentials_reaches_proxy(monkeypatch):
    from unittest.mock import MagicMock
    from governance.lib.security.guardian_agent import GuardianAgent, GuardianDecision
    from governance.lib.security.security_config import SecurityConfig
    proxy = _RecordingProxy()
    try:
        _proxy_env(monkeypatch, proxy.port)
        cfg = SecurityConfig()
        cfg.guardian.webhook_url = "http://embed.invalid:9/hook"
        GuardianAgent(MagicMock(), MagicMock(), cfg)._notify_operator(
            GuardianDecision(decision_id="d1", evidence_summary="x"))
    finally:
        proxy.close()
    assert proxy.got and proxy.got[0].startswith(b"POST http://embed.invalid:9/hook")


@pytest.mark.parametrize("name", sorted(_PLAIN_FORMS))
def test_guardian_webhook_with_at_outside_authority_is_sent(name, monkeypatch, caplog):
    """A Teams-style webhook with '@' in its path, or ?to=ops@example.com, was refused as
    'holds a user:password@ part'; it is sent as configured."""
    import logging
    from unittest.mock import MagicMock
    from governance.lib.security.guardian_agent import GuardianAgent, GuardianDecision
    from governance.lib.security.security_config import SecurityConfig
    proxy = _RecordingProxy()
    try:
        _proxy_env(monkeypatch, proxy.port)
        cfg = SecurityConfig()
        cfg.guardian.webhook_url = _PLAIN_FORMS[name]
        with caplog.at_level(logging.WARNING):
            GuardianAgent(MagicMock(), MagicMock(), cfg)._notify_operator(
                GuardianDecision(decision_id="d1", evidence_summary="x"))
    finally:
        proxy.close()
    assert proxy.got and proxy.got[0].startswith(b"POST http://embed.invalid:9"), proxy.got[:1]
    assert "refused" not in caplog.text, caplog.text


@pytest.mark.parametrize("name", sorted(_REFUSED))
def test_security_qdrant_url_with_credentials_is_refused(name, monkeypatch, caplog):
    """qdrant-client silently dropped the userinfo and connected anyway; a QDRANT_URL with
    user:password@ is now refused (Qdrant takes its key from QDRANT_API_KEY, as a header)."""
    import logging
    from governance.lib.security.qdrant_client import SecurityQdrantClient
    proxy = _RecordingProxy()
    try:
        _proxy_env(monkeypatch, proxy.port)
        with caplog.at_level(logging.DEBUG):
            c = SecurityQdrantClient(url=_REFUSED[name])
            assert c.available is False
            assert c.ensure_collections() and not any(c.ensure_collections().values())
    finally:
        proxy.close()
    _no_leak(proxy, caplog.text)
    assert "refused: it holds a user:password@ part" in caplog.text, caplog.text.replace(_PW, "<PW>")


def test_security_qdrant_api_key_is_a_header_and_never_logged(monkeypatch, caplog):
    import logging
    from governance.lib.security.qdrant_client import SecurityQdrantClient
    key = "qk-not-a-real-key-41"
    proxy = _RecordingProxy()
    try:
        _proxy_env(monkeypatch, proxy.port)
        with caplog.at_level(logging.DEBUG):
            assert SecurityQdrantClient(url="http://embed.invalid:9", api_key=key).available is False
    finally:
        proxy.close()
    heads = [g.split(b"\r\n\r\n")[0] for g in proxy.got]
    assert heads and all(b"api-key: " + key.encode() in h for h in heads), heads
    assert all(key.encode() not in h.split(b"\r\n")[0] for h in heads), "key in a request line"
    assert key not in caplog.text


@pytest.mark.parametrize("name", sorted(_CRED_FORMS))
def test_collections_script_refuses_credentialed_url(name, tmp_path):
    """The script printed 'Cannot connect to Qdrant at <url>' with the password."""
    proxy = _RecordingProxy()
    try:
        p = _run_collections(tmp_path, QDRANT_URL=_CRED_FORMS[name], **{
            KEY_VAR: "qk-not-a-real-key-41", "HTTP_PROXY": "http://127.0.0.1:%d" % proxy.port,
            "http_proxy": "http://127.0.0.1:%d" % proxy.port,
            "HTTPS_PROXY": "http://127.0.0.1:%d" % proxy.port,
            "https_proxy": "http://127.0.0.1:%d" % proxy.port})
    finally:
        proxy.close()
    out = p.stdout + p.stderr
    _no_leak(proxy, out)
    assert p.returncode == 1, out.replace(_PW, "<PW>")
    assert "refused: it holds a user:password@ part" in out, out.replace(_PW, "<PW>")


def _run_telegram_api(tmp_path, base, proxy_port):
    # The API base is a module constant since the 2026-11-10 review (TELEGRAM_API_BASE is
    # no longer read); the userinfo refusal in _api is still exercised by setting it here.
    code = ("import json, sys; sys.path.insert(0, %r); import telegram_approval as T; "
            "T.API = %r; "
            "print(json.dumps(T._api('123:not-a-token', 'getMe', timeout=5)))"
            % (str(ROOT / "guards"), base))
    env = {"HOME": str(tmp_path), "PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1",
           "HTTP_PROXY": "http://127.0.0.1:%d" % proxy_port, "http_proxy": "http://127.0.0.1:%d" % proxy_port,
           "HTTPS_PROXY": "http://127.0.0.1:%d" % proxy_port, "https_proxy": "http://127.0.0.1:%d" % proxy_port}
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env,
                          timeout=60, cwd=str(tmp_path))


@pytest.mark.parametrize("name", sorted(_CRED_FORMS))
def test_telegram_api_base_with_credentials_is_refused(name, tmp_path):
    """urllib sent TELEGRAM_API_BASE's userinfo to the proxy (request line and Host)."""
    import json
    proxy = _RecordingProxy()
    try:
        p = _run_telegram_api(tmp_path, _CRED_FORMS[name], proxy.port)
    finally:
        proxy.close()
    out = p.stdout + p.stderr
    _no_leak(proxy, out)
    assert p.returncode == 0, out.replace(_PW, "<PW>")
    got = json.loads(p.stdout)
    assert got["ok"] is False and "refused: it holds a user:password@ part" in got["description"], got


def _batch_child(tmp_path, code, urls, proxy_port, extra_env=None):
    """Run code in one child with the proxy variables set; it reads {name: url} on stdin and
    prints {name: result} as JSON."""
    import json
    env = {"HOME": str(tmp_path), "PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1",
           KEY_VAR: "qk-not-a-real-key-41"}
    for k in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        env[k] = "http://127.0.0.1:%d" % proxy_port
    env.update(extra_env or {})
    return subprocess.run([sys.executable, "-c", code], input=json.dumps(urls), capture_output=True,
                          text=True, env=env, timeout=600, cwd=str(tmp_path))


_SWEEP_AND_AUTHORITY = dict(_SWEEP, **_NON_ASCII_AUTHORITY)


def test_collections_script_refuses_every_sweep_form(tmp_path):
    """All of url_forms.nfkc_sweep and the non-ASCII authorities, in one child."""
    import json
    code = ("import contextlib, importlib.util, io, json, os, sys\n"
            "spec = importlib.util.spec_from_file_location('csc', %r)\n"
            "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
            "out = {}\n"
            "for name, url in json.load(sys.stdin).items():\n"
            "    os.environ['QDRANT_URL'] = url\n"
            "    buf = io.StringIO()\n"
            "    with contextlib.redirect_stdout(buf):\n"
            "        try:\n"
            "            m.main(); rc = 0\n"
            "        except SystemExit as e:\n"
            "            rc = e.code\n"
            "    out[name] = [rc, buf.getvalue()]\n"
            "print(json.dumps(out))\n") % str(SCRIPT)
    proxy = _RecordingProxy()
    try:
        p = _batch_child(tmp_path, code, _SWEEP_AND_AUTHORITY, proxy.port)
    finally:
        proxy.close()
    _no_leak(proxy, p.stdout + p.stderr)
    assert p.returncode == 0, p.stderr[-2000:].replace(_PW, "<PW>")
    got = json.loads(p.stdout)
    bad = [n for n, (rc, text) in got.items() if rc != 1 or "refused: it holds a user:password@ part" not in text]
    assert set(got) == set(_SWEEP_AND_AUTHORITY) and not bad, bad


def test_telegram_api_base_refuses_every_sweep_form(tmp_path):
    import json
    code = ("import json, sys; sys.path.insert(0, %r); import telegram_approval as T\n"
            "out = {}\n"
            "for name, url in json.load(sys.stdin).items():\n"
            "    T.API = url\n"
            "    out[name] = T._api('123:not-a-token', 'getMe', timeout=5)\n"
            "print(json.dumps(out))\n") % str(ROOT / "guards")
    proxy = _RecordingProxy()
    try:
        p = _batch_child(tmp_path, code, _SWEEP_AND_AUTHORITY, proxy.port)
    finally:
        proxy.close()
    _no_leak(proxy, p.stdout + p.stderr)
    assert p.returncode == 0, p.stderr[-2000:].replace(_PW, "<PW>")
    got = json.loads(p.stdout)
    bad = [n for n, r in got.items() if r.get("ok") is not False
           or "refused: it holds a user:password@ part" not in r.get("description", "")]
    assert set(got) == set(_SWEEP_AND_AUTHORITY) and not bad, bad


@pytest.mark.parametrize("name", sorted(_PLAIN_FORMS))
def test_telegram_api_base_with_at_outside_authority_is_sent(name, tmp_path):
    import json
    proxy = _RecordingProxy()
    try:
        p = _run_telegram_api(tmp_path, _PLAIN_FORMS[name], proxy.port)
    finally:
        proxy.close()
    assert p.returncode == 0, p.stdout + p.stderr
    assert proxy.got and proxy.got[0].startswith(b"POST http://embed.invalid:9"), proxy.got[:1]
    assert "refused" not in json.loads(p.stdout).get("description", ""), p.stdout


# ---------------------------------------------------------------------------
# Redirects: a 3xx is never followed, its Location is never logged, and a
# webhook that did not answer 2xx is not reported as sent.
# ---------------------------------------------------------------------------

def _redirect_pair(code):
    second = _RecordingProxy(reply=b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                   b"Content-Length: 16\r\nConnection: close\r\n\r\n{\"embedding\":[1]}")
    first = _RecordingProxy(reply=b"HTTP/1.1 %d Moved\r\nLocation: http://srvuser:%s@127.0.0.1:%d/next\r\n"
                                  b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                            % (code, _EMBED_CRED.encode(), second.port))
    return first, second


@pytest.mark.parametrize("code", [301, 302, 307, 308])
def test_embedding_redirect_is_refused_and_location_not_logged(code, monkeypatch, caplog):
    """httpx does not follow it, but the warning quoted 'Redirect location: <Location>', with
    the server-supplied password."""
    import logging
    from governance.lib.security.memory_integrity import EmbeddingClient
    from governance.lib.security.security_config import SecurityConfig
    for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(k, raising=False)
    first, second = _redirect_pair(code)
    try:
        cfg = SecurityConfig()
        cfg.ollama_url = "http://127.0.0.1:%d" % first.port
        with caplog.at_level(logging.WARNING, logger="governance"):
            assert EmbeddingClient(cfg).embed("text") is None
    finally:
        first.close()
        second.close()
    assert len(first.got) == 1 and second.got == []
    gov = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("governance"))
    assert _EMBED_CRED not in gov, gov
    assert "redirect, never followed" in gov, gov


@pytest.mark.parametrize("code", [302, 307, 500])
def test_guardian_webhook_non_2xx_is_not_reported_sent(code, monkeypatch, caplog):
    """A redirect or an error answer was recorded as notification_sent=True."""
    import logging
    from unittest.mock import MagicMock
    from governance.lib.security.guardian_agent import GuardianAgent, GuardianDecision
    from governance.lib.security.security_config import SecurityConfig
    for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(k, raising=False)
    first, second = _redirect_pair(code)
    try:
        cfg = SecurityConfig()
        cfg.guardian.webhook_url = "http://127.0.0.1:%d/hook" % first.port
        d = GuardianDecision(decision_id="d1", evidence_summary="x")
        with caplog.at_level(logging.WARNING, logger="governance"):
            GuardianAgent(MagicMock(), MagicMock(), cfg)._notify_operator(d)
    finally:
        first.close()
        second.close()
    assert d.notification_sent is False
    assert len(first.got) == 1 and second.got == []
    gov = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("governance"))
    assert _EMBED_CRED not in gov, gov
    assert "answered HTTP %d" % code in gov, gov
