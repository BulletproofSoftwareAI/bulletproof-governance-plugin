"""The root conftest.py keeps tests off service ports on this machine (see its docstring).

No test here connects to a real service port. Each connection case binds its own listener on
an ephemeral port (never one of SERVICE_PORTS), makes that port the only listed one with
monkeypatch, checks that the guard is installed BEFORE it connects, and then proves both that
the connection was refused by the guard and that the listener received nothing. The listed
ports themselves are checked without connecting: `_blocked` is a pure decision.
"""
import asyncio
import os
import socket
import subprocess
import sys
import urllib.request

import pytest

guard = sys.modules["conftest"]

# The ports the guard must list (a copy, so that dropping one from conftest.py fails here).
EXPECTED_PORTS = frozenset({
    3005, 5432, 5438, 5678, 6333, 6334, 6381, 7002, 8085, 8086, 8090, 8096, 8097, 8420, 11434,
})


def _armed(monkeypatch, port):
    """Assert the guard is installed, then make `port` (this test's own) the only listed one."""
    assert socket.socket.connect is guard._connect
    assert socket.socket.connect_ex is guard._connect_ex
    assert port not in EXPECTED_PORTS and port not in guard.SERVICE_PORTS
    monkeypatch.setattr(guard, "SERVICE_PORTS", frozenset({port}))


class _Listener:
    """A non-blocking listener of this test's own; `reached()` says whether a connection came in."""

    def __init__(self, family, host, dual_stack=False):
        self.sock = socket.socket(family, socket.SOCK_STREAM)
        if family == socket.AF_INET6:
            self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0 if dual_stack else 1)
        self.sock.bind((host, 0))
        self.sock.listen(8)
        self.sock.setblocking(False)
        self.port = self.sock.getsockname()[1]

    def reached(self):
        try:
            conn, _ = self.sock.accept()
        except (BlockingIOError, InterruptedError):
            return False
        conn.close()
        return True

    def close(self):
        self.sock.close()


def _chain(e):
    """e, its causes and contexts, and a URLError's reason."""
    out, seen = [], e
    while isinstance(seen, BaseException) and len(out) < 10 and all(seen is not x for x in out):
        out.append(seen)
        nxt = seen.__cause__ or seen.__context__
        if nxt is None and isinstance(getattr(seen, "reason", None), BaseException):
            nxt = seen.reason
        seen = nxt
    return out


def _attempt(fn):
    """Run one connection attempt; 'guard' when the guard refused it, else what happened."""
    try:
        fn()
    except Exception as e:  # noqa: BLE001 - every client wraps the refusal differently
        if any("test guard" in str(x) for x in _chain(e)):
            return "guard"
        return "error %s: %s" % (type(e).__name__, e)
    return "connected"


def _raw(family, addr):
    def go():
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(2)
        try:
            s.connect(addr)
        finally:
            s.close()
    return go


def _lowlevel(family, addr):
    def go():
        import _socket
        s = _socket.socket(family, _socket.SOCK_STREAM)
        s.settimeout(2)
        try:
            s.connect(addr)
        finally:
            s.close()
    return go


def _class_level(addr):
    def go():
        import _socket
        s = socket.socket()
        s.settimeout(2)
        try:
            _socket.socket.connect(s, addr)
        finally:
            s.close()
    return go


def _create_connection(host, port):
    return lambda: socket.create_connection((host, port), timeout=2).close()


def _urllib(url):
    def go():
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url, timeout=2) as r:
            r.read()
    return go


def _httpx(url):
    def go():
        import httpx
        with httpx.Client(trust_env=False, timeout=2) as c:
            c.get(url)
    return go


def _asyncio(host, port):
    async def connect():
        _r, w = await asyncio.wait_for(asyncio.open_connection(host, port), 2)
        w.close()
    return lambda: asyncio.run(connect())


V4, V6, ANY = "v4", "v6", "any"

# (listener, how to connect given the listener's port). V4 = 127.0.0.1, V6 = ::1 (v6only),
# ANY = :: with v4 too (every interface). Each was reached by the earlier guard, which
# matched the host's spelling, except where noted.
CASES = {
    "socket 127.0.0.1": (V4, lambda p: _raw(socket.AF_INET, ("127.0.0.1", p))),
    "socket LOCALHOST": (V4, lambda p: _raw(socket.AF_INET, ("LOCALHOST", p))),
    "socket localhost.": (V4, lambda p: _raw(socket.AF_INET, ("localhost.", p))),
    "socket bytes 127.0.0.1": (V4, lambda p: _raw(socket.AF_INET, (b"127.0.0.1", p))),
    "socket 2130706433": (V4, lambda p: _raw(socket.AF_INET, ("2130706433", p))),
    "socket 0x7f000001": (V4, lambda p: _raw(socket.AF_INET, ("0x7f000001", p))),
    "socket 127.1": (V4, lambda p: _raw(socket.AF_INET, ("127.1", p))),
    "socket6 ::ffff:127.0.0.1": (V4, lambda p: _raw(socket.AF_INET6, ("::ffff:127.0.0.1", p, 0, 0))),
    "socket6 ::ffff:7f00:1": (V4, lambda p: _raw(socket.AF_INET6, ("::ffff:7f00:1", p, 0, 0))),
    "_socket.socket 127.0.0.1": (V4, lambda p: _lowlevel(socket.AF_INET, ("127.0.0.1", p))),
    "_socket.socket.connect on the class": (V4, lambda p: _class_level(("127.0.0.1", p))),
    "create_connection localhost": (V4, lambda p: _create_connection("localhost", p)),
    "create_connection ::ffff:127.0.0.1": (V4, lambda p: _create_connection("::ffff:127.0.0.1", p)),
    "urllib 127.0.0.1": (V4, lambda p: _urllib("http://127.0.0.1:%d/" % p)),
    "urllib [::ffff:127.0.0.1]": (V4, lambda p: _urllib("http://[::ffff:127.0.0.1]:%d/" % p)),
    "httpx [::ffff:127.0.0.1]": (V4, lambda p: _httpx("http://[::ffff:127.0.0.1]:%d/" % p)),
    "asyncio ::ffff:127.0.0.1": (V4, lambda p: _asyncio("::ffff:127.0.0.1", p)),
    "socket6 ::1": (V6, lambda p: _raw(socket.AF_INET6, ("::1", p, 0, 0))),
    "socket6 0:0:0:0:0:0:0:1": (V6, lambda p: _raw(socket.AF_INET6, ("0:0:0:0:0:0:0:1", p, 0, 0))),
    "socket6 ::0001": (V6, lambda p: _raw(socket.AF_INET6, ("::0001", p, 0, 0))),
    "_socket.socket ::1": (V6, lambda p: _lowlevel(socket.AF_INET6, ("::1", p, 0, 0))),
    "socket 0.0.0.0": (ANY, lambda p: _raw(socket.AF_INET, ("0.0.0.0", p))),
    "socket 0": (ANY, lambda p: _raw(socket.AF_INET, ("0", p))),
    "socket6 ::": (ANY, lambda p: _raw(socket.AF_INET6, ("::", p, 0, 0))),
    "httpx [::]": (ANY, lambda p: _httpx("http://[::]:%d/" % p)),
}


def _listener(kind):
    if kind == V4:
        return _Listener(socket.AF_INET, "127.0.0.1")
    if kind == V6:
        return _Listener(socket.AF_INET6, "::1")
    return _Listener(socket.AF_INET6, "::", dual_stack=True)


@pytest.mark.parametrize("name", sorted(CASES))
def test_connection_to_a_listed_port_on_this_machine_is_refused(name, monkeypatch):
    kind, make = CASES[name]
    lst = _listener(kind)
    try:
        _armed(monkeypatch, lst.port)
        before = len(guard._ATTEMPTS)
        got = _attempt(make(lst.port))
        reached = lst.reached()
        made = guard._ATTEMPTS[before:]
        del guard._ATTEMPTS[before:]  # made on purpose
    finally:
        lst.close()
    assert not reached, "%s reached the listener" % name
    assert got == "guard", got
    assert made and all(a[1] == lst.port for a in made), made


def _own_addresses():
    """{label: address} for this machine's own hostname and outward LAN address, when known."""
    out = {}
    try:
        host = socket.gethostname()
        socket.getaddrinfo(host, None)
        out["hostname " + host] = host
    except OSError:
        pass
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))  # UDP: picks the outward interface, sends nothing
        lan = probe.getsockname()[0]
        if not lan.startswith("127.") and lan != "0.0.0.0":
            out["LAN " + lan] = lan
    except OSError:
        pass
    finally:
        probe.close()
    return out


def test_this_machines_own_names_and_addresses_are_refused(monkeypatch):
    own = _own_addresses()
    if not own:
        pytest.skip("no hostname or outward address on this host")
    lst = _listener(ANY)
    try:
        _armed(monkeypatch, lst.port)
        for label, host in own.items():
            before = len(guard._ATTEMPTS)
            got = _attempt(_create_connection(host, lst.port))
            reached = lst.reached()
            del guard._ATTEMPTS[before:]
            assert not reached and got == "guard", (label, got, reached)
    finally:
        lst.close()


def test_connect_ex_returns_refused_and_records(monkeypatch):
    lst = _listener(V4)
    try:
        _armed(monkeypatch, lst.port)
        before = len(guard._ATTEMPTS)
        s = socket.socket()
        try:
            rc = s.connect_ex(("127.0.0.1", lst.port))
        finally:
            s.close()
        made = guard._ATTEMPTS[before:]
        del guard._ATTEMPTS[before:]
        assert rc == 111 and made == [("127.0.0.1", lst.port)]
        assert not lst.reached()
    finally:
        lst.close()


def test_unlisted_port_and_remote_address_are_not_blocked(monkeypatch):
    lst = _listener(V4)
    other = _listener(V4)
    try:
        _armed(monkeypatch, other.port)  # lst's port is not listed
        c = socket.socket()
        try:
            c.settimeout(2)
            assert c.connect_ex(("127.0.0.1", lst.port)) == 0
        finally:
            c.close()
        assert lst.reached()
    finally:
        lst.close()
        other.close()
    # Decisions only, nothing is sent: an address that is not this machine's is not blocked.
    assert not guard._blocked(("192.0.2.1", 8085))
    assert not guard._blocked(("2001:db8::1", 8085, 0, 0))
    assert not guard._blocked(("name.invalid", 8085))
    assert not guard._blocked("/tmp/unix.sock")


class _IndexPort:
    """A port that is not an int but converts to one, as connect() accepts."""

    def __init__(self, n):
        self.n = n

    def __index__(self):
        return self.n


def _port_forms(n):
    import enum
    return {"int subclass": type("PortInt", (int,), {})(n),
            "IntEnum": enum.IntEnum("Ports", {"P": n}).P,
            "__index__ object": _IndexPort(n)}


@pytest.mark.parametrize("kind", ["int subclass", "IntEnum", "__index__ object"])
def test_a_port_that_is_not_a_plain_int_is_judged_by_its_value(kind, monkeypatch):
    lst = _listener(V4)
    try:
        _armed(monkeypatch, lst.port)
        port = _port_forms(lst.port)[kind]
        before = len(guard._ATTEMPTS)
        got = _attempt(_raw(socket.AF_INET, ("127.0.0.1", port)))
        reached = lst.reached()
        del guard._ATTEMPTS[before:]
    finally:
        lst.close()
    assert not reached, "%s port reached the listener" % kind
    assert got == "guard", got


@pytest.mark.parametrize("kind", ["int subclass", "IntEnum", "__index__ object"])
def test_listed_port_as_a_non_plain_int_is_blocked(kind):
    """A decision, not a connection."""
    assert guard._blocked(("127.0.0.1", _port_forms(8085)[kind])) is True
    assert guard._blocked(("127.0.0.1", "8085")) is False  # connect() refuses a str port itself


def test_guard_lists_exactly_the_service_ports():
    assert guard.SERVICE_PORTS == EXPECTED_PORTS


@pytest.mark.parametrize("port", sorted(EXPECTED_PORTS))
@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.2", "::1", "localhost", "LOCALHOST",
                                  "0.0.0.0", "::", "", "::ffff:127.0.0.1", b"localhost",
                                  "0:0:0:0:0:0:0:1", 2130706433, "[::1]", "::ffff:127.0.0.2"])
def test_every_listed_port_is_blocked_on_every_loopback_form(host, port):
    """A decision, not a connection: no test connects to a real service port."""
    assert guard._blocked((host, port)) is True


def test_ipv4_mapped_address_is_judged_as_its_ipv4_address():
    """Some Pythons the repo supports (requires-python >= 3.11) have an ipaddress that does not
    call ::ffff:127.0.0.2 loopback, and this machine cannot bind it; the guard unwraps a mapped
    address first. Simulated with that older is_loopback; a decision only, nothing is sent."""
    import ipaddress

    class OlderIPv6Address(ipaddress.IPv6Address):
        @property
        def is_loopback(self):
            return int(self) == 1

    ip = OlderIPv6Address("::ffff:127.0.0.2")
    assert ip.is_loopback is False and ip.ipv4_mapped == ipaddress.IPv4Address("127.0.0.2")
    assert guard._is_local(ip) is True


def test_audit_hook_is_the_one_installed():
    """The audit hook is what covers _socket.socket; the connection cases above prove it acts."""
    assert guard._AUDIT_HOOK is guard._audit


CHILD_TEST = '''
import socket, sys

guard = sys.modules["conftest"]


def test_makes_a_guarded_connection(monkeypatch):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    assert socket.socket.connect is guard._connect
    monkeypatch.setattr(guard, "SERVICE_PORTS", frozenset({port}))
    c = socket.socket()
    try:
        c.connect(("127.0.0.1", port))
    except ConnectionRefusedError:
        pass
    finally:
        c.close()
        srv.close()


def test_control_makes_no_connection():
    assert socket.socket.connect is guard._connect
'''


def test_a_test_that_tried_fails_at_teardown(tmp_path):
    """Run this repo's conftest.py over a child test that makes (and swallows) one guarded
    connection to its own listener: the child must fail at teardown, naming the address."""
    import shutil
    shutil.copy(guard.__file__, tmp_path / "conftest.py")
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    (tmp_path / "test_child.py").write_text(CHILD_TEST)
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rA",
                        str(tmp_path / "test_child.py")], capture_output=True, text=True,
                       timeout=120, cwd=str(tmp_path), env=env)
    out = r.stdout + r.stderr
    assert r.returncode == 1, out
    assert "test tried to connect to a service port on this machine" in out, out
    assert "ERROR at teardown of test_makes_a_guarded_connection" in out, out
    assert "PASSED test_child.py::test_control_makes_no_connection" in out, out


def test_children_inherit_closed_service_urls():
    r = subprocess.run([sys.executable, "-c", "import os; print(os.environ['QDRANT_URL'], os.environ['OLLAMA_URL'])"],
                       capture_output=True, text=True, timeout=30)
    assert r.stdout.split() == [guard.CLOSED_URL, guard.CLOSED_URL + "/api/generate"]
    assert os.environ["QDRANT_URL"] == guard.CLOSED_URL
