"""Keep the test suite off services that run on the test host.

Several clients in this repo default to a fixed loopback port: the vendored telemetry
emitter (`scripts/vendor/harness/emit.py`, 127.0.0.1:8085), Qdrant (`QDRANT_URL`,
localhost:6333), Ollama (`OLLAMA_URL`, localhost:11434). On a developer machine those
ports often have a real service behind them, and a test that reaches one writes into it.

Two layers, applied to every test under `tests/` and `scripts/tests/`:

1. In-process: a connection to any port in SERVICE_PORTS on an address of this machine is
   refused with ConnectionRefusedError, as a closed port would, and the attempt is
   recorded; the test that made it then FAILS at teardown, naming the address.
   - "An address of this machine" is judged on the parsed address, never on the spelling:
     the host (str or bytes) is parsed with `ipaddress`, or resolved when it is a name
     (so `LOCALHOST`, `localhost.`, `127.1`, `2130706433`, `0x7f000001` and the machine's
     own hostname all count). The port is judged as the int connect() takes from it
     (`operator.index`: an int subclass, an IntEnum or any `__index__` object). An
     IPv4-mapped IPv6 address (`::ffff:127.0.0.1`) counts as
     its IPv4 address. Loopback addresses count, and so does any address a socket can bind
     to here: the unspecified `0.0.0.0` and `::`, and the LAN and mesh addresses.
   - `socket.socket.connect` / `connect_ex` are patched (connect_ex returns 111), and an
     audit hook on "socket.connect" covers every other way in: `_socket.socket` objects
     and `_socket.socket.connect(sock, addr)` called on the class.
2. Child processes: QDRANT_URL and OLLAMA_URL point at 127.0.0.1:9 (discard, closed on
   every host) for the whole session, so a hook or script a test runs inherits a closed
   port unless the test sets its own. Children that run the vendored completion gate
   (scripts/tests/test_vendor_gates.py) install a stub emit.py and assert it was used.
"""
import ipaddress
import operator
import os
import socket
import sys

import pytest

SERVICE_PORTS = frozenset({
    3005, 5432, 5438, 5678, 6333, 6334, 6381, 7002, 8085, 8086, 8090, 8096, 8097, 8420, 11434,
})
CLOSED_URL = "http://127.0.0.1:9"

os.environ["QDRANT_URL"] = CLOSED_URL
os.environ["OLLAMA_URL"] = CLOSED_URL + "/api/generate"

_ATTEMPTS = []
_LOCAL = {}  # (address, IPv6 scope id) -> a socket can bind to it here
_real_connect = socket.socket.connect
_real_connect_ex = socket.socket.connect_ex


def _addresses(host, scope=0):
    """[(ip_address, scope)] that host names: itself when it parses as an address, else
    whatever the resolver returns for it ([] when it does not resolve). scope is the IPv6
    scope (zone) of the address: the "%zone" in host, else the one the caller passed."""
    if isinstance(host, (bytes, bytearray)):
        host = bytes(host).decode("ascii", "replace")
    text = str(host).strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if text == "":
        return [(ipaddress.ip_address("0.0.0.0"), 0)]  # "" is INADDR_ANY to connect()
    bare, _, zone = text.partition("%")
    try:
        return [(ipaddress.ip_address(bare), zone or scope)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(text, None, 0, socket.SOCK_STREAM)
    except (OSError, UnicodeError, ValueError):
        return []
    out = []
    for info in infos:
        sa = info[4]
        try:
            out.append((ipaddress.ip_address(str(sa[0]).partition("%")[0]), sa[3] if len(sa) > 3 else 0))
        except ValueError:
            pass
    return out


def _scope_id(scope):
    """An IPv6 zone ("en0", "4" or 4) as an interface index; 0 when there is none."""
    if isinstance(scope, int):
        return scope
    if not scope:
        return 0
    if scope.isdigit():
        return int(scope)
    try:
        return socket.if_nametoindex(scope)
    except OSError:
        return 0


def _is_local(ip, scope=0):
    """True for a loopback address, or one a socket can bind to here: the unspecified
    0.0.0.0 and ::, and every address of this machine (an IPv6 address with its scope, so
    that a link-local address of this machine counts)."""
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip, scope = ip.ipv4_mapped, 0
    if ip.is_loopback:
        return True
    key = (str(ip), _scope_id(scope) if ip.version == 6 else 0)
    if key not in _LOCAL:
        family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        s = socket.socket(family, socket.SOCK_DGRAM)
        try:
            s.bind((key[0], 0, 0, key[1]) if ip.version == 6 else (key[0], 0))
            _LOCAL[key] = True
        except OSError:
            _LOCAL[key] = False
        finally:
            s.close()
    return _LOCAL[key]


def _blocked(address):
    if not isinstance(address, tuple) or len(address) < 2:
        return False
    try:
        port = operator.index(address[1])  # what connect() takes: int, its subclasses, __index__
    except TypeError:
        return False
    if port not in SERVICE_PORTS:
        return False
    scope = address[3] if len(address) >= 4 and isinstance(address[3], int) else 0
    return any(_is_local(ip, sc) for ip, sc in _addresses(address[0], scope))


def _refuse(address):
    _ATTEMPTS.append(tuple(address[:2]))
    return ConnectionRefusedError(111, "test guard: service port %s on this machine is off limits" % address[1])


def _connect(self, address):
    if _blocked(address):
        raise _refuse(address)
    return _real_connect(self, address)


def _connect_ex(self, address):
    if _blocked(address):
        _refuse(address)
        return 111
    return _real_connect_ex(self, address)


def _audit(event, args):
    # Every connect and connect_ex in the process raises this event (CPython's socket
    # module), so a path around the patched methods is caught here; raising aborts it.
    if event == "socket.connect" and _blocked(args[1]):
        raise _refuse(args[1])


socket.socket.connect = _connect
socket.socket.connect_ex = _connect_ex
sys.addaudithook(_audit)
_AUDIT_HOOK = _audit  # what sys.addaudithook was given (audit hooks cannot be listed)


@pytest.fixture(autouse=True)
def _no_service_port_traffic():
    start = len(_ATTEMPTS)
    yield
    hit = _ATTEMPTS[start:]
    if hit:
        pytest.fail("test tried to connect to a service port on this machine: %s"
                    % sorted(set(map(repr, hit))))
