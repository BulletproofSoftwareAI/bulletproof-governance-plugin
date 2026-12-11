"""YAML loading without a hard dependency on PyYAML.

The governance policy files (state/*.yaml and agent manifests) are YAML. Up to 0.4.1 every
module that read one imported PyYAML at load time, so on a machine without it (a clean
macOS or Linux install, where the plugin runs under the system python3) the whole library
failed to import: no hook evaluated anything and no audit row was written.

``safe_load`` uses PyYAML when it is importable. Otherwise it parses the subset of YAML
the policy files use, with the standard library only:

  * block mappings and block sequences (including a sequence of mappings, ``- key: v``);
  * flow sequences ``[a, b]`` and flow mappings ``{k: v}`` whose items are scalars;
  * single- and double-quoted scalars, and plain scalars resolved the way PyYAML's
    SafeLoader resolves them (YAML 1.1 booleans, null, decimal/hex/octal ints, floats);
  * ``#`` comments, blank lines and an optional ``---`` start marker.

Anything outside the subset (anchors, aliases, tags, block scalars, multi-line flow
collections, multi-line scalars, complex keys, several documents) raises
``YamlSubsetError`` naming the line. It never guesses: a policy file that this parser
cannot read exactly is an error the caller reports, not a silently different policy.
tests/test_yamlcompat.py checks that the subset parser and PyYAML agree on every shipped
policy file and on a corpus of edge cases.
"""

from __future__ import annotations

import re
from typing import Any, List, Optional, Tuple

__all__ = ["YamlSubsetError", "safe_load", "subset_load", "have_pyyaml", "YAMLError"]


class YamlSubsetError(ValueError):
    """The text is not in the YAML subset this parser reads exactly."""


try:  # pragma: no cover - which branch runs depends on the interpreter
    import yaml as _pyyaml  # type: ignore[import-not-found]
except Exception:  # noqa: BLE001 - any import failure means "not available"
    _pyyaml = None

# The error type callers catch. PyYAML's when it is present, so existing
# ``except yaml.YAMLError`` style handling keeps its meaning.
YAMLError: tuple = (YamlSubsetError,) + ((_pyyaml.YAMLError,) if _pyyaml is not None else ())


def have_pyyaml() -> bool:
    return _pyyaml is not None


def safe_load(stream: Any) -> Any:
    """Parse one YAML document. ``stream`` is a str, bytes or a text file object."""
    if hasattr(stream, "read"):
        stream = stream.read()
    if isinstance(stream, bytes):
        stream = stream.decode("utf-8")
    if _pyyaml is not None:
        return _pyyaml.safe_load(stream)
    return subset_load(stream)


# ---------------------------------------------------------------------------
# Scalar resolution (PyYAML SafeLoader, YAML 1.1 implicit resolvers)
# ---------------------------------------------------------------------------
_BOOL_TRUE = {"yes", "Yes", "YES", "true", "True", "TRUE", "on", "On", "ON"}
_BOOL_FALSE = {"no", "No", "NO", "false", "False", "FALSE", "off", "Off", "OFF"}
_NULL = {"", "~", "null", "Null", "NULL"}
_INT_DEC = re.compile(r"[-+]?(?:0|[1-9][0-9_]*)\Z")
_INT_HEX = re.compile(r"[-+]?0x[0-9a-fA-F_]+\Z")
_INT_OCT = re.compile(r"[-+]?0[0-7_]+\Z")
_INT_BIN = re.compile(r"[-+]?0b[0-1_]+\Z")
_FLOAT = re.compile(
    r"(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?"
    r"|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?)\Z")
_FLOAT_SPECIAL = re.compile(r"(?:[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))\Z")
_SEXAGESIMAL = re.compile(r"[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?\Z")
# PyYAML's timestamp resolver: such values load as date/datetime objects there.
_TIMESTAMP = re.compile(
    r"(?:[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]"
    r"|[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?(?:[Tt]|[ \t]+)[0-9][0-9]?:[0-9][0-9]:[0-9][0-9]"
    r"(?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9][0-9]?(?::[0-9][0-9])?))?)\Z")
# A plain scalar must not start with an indicator character (YAML 1.1 §4.3).
_BAD_PLAIN_START = set("[]{},#&*!|>'\"%@`")


def _resolve_plain(text: str, line_no: int) -> Any:
    if text in ("=", "<<"):
        # YAML 1.1's "value" and "merge" keys; PyYAML cannot construct them as values.
        raise YamlSubsetError("line %d: a bare %r is not a value" % (line_no, text))
    if text in _NULL:
        return None
    if text in _BOOL_TRUE:
        return True
    if text in _BOOL_FALSE:
        return False
    if _INT_DEC.match(text):
        return int(text.replace("_", ""))
    if _INT_HEX.match(text):
        return int(text.replace("_", ""), 16)
    if _INT_BIN.match(text):
        sign = -1 if text.startswith("-") else 1
        return sign * int(text.lstrip("+-")[2:].replace("_", ""), 2)
    if _INT_OCT.match(text):
        sign = -1 if text.startswith("-") else 1
        return sign * int(text.lstrip("+-").replace("_", ""), 8)
    if _FLOAT.match(text):
        return float(text.replace("_", ""))
    if _FLOAT_SPECIAL.match(text):
        low = text.lower()
        if "nan" in low:
            return float("nan")
        return float("-inf") if low.startswith("-") else float("inf")
    if _SEXAGESIMAL.match(text):
        raise YamlSubsetError("line %d: sexagesimal number %r is not supported" % (line_no, text))
    if _TIMESTAMP.match(text):
        # PyYAML turns these into date/datetime objects; quote the value to keep a string.
        raise YamlSubsetError("line %d: unquoted date/time %r is not supported; quote it"
                              % (line_no, text))
    if text[0] in _BAD_PLAIN_START:
        raise YamlSubsetError("line %d: unsupported YAML syntax at %r" % (line_no, text))
    if text.startswith(("- ", "? ", ": ")) or text in ("-", "?", ":"):
        raise YamlSubsetError("line %d: unsupported YAML syntax at %r" % (line_no, text))
    if ": " in text or text.endswith(":") or " #" in text:
        raise YamlSubsetError("line %d: ambiguous plain scalar %r; quote it" % (line_no, text))
    return text


_DQ_ESCAPES = {
    "0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": "\n", "v": "\v",
    "f": "\f", "r": "\r", "e": "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\",
    "N": "\x85", "_": "\xa0", "L": " ", "P": " ",
}


def _scan_quoted(s: str, i: int, line_no: int) -> Tuple[str, int]:
    """Parse a quoted scalar starting at s[i]. Returns (value, index after the quote)."""
    q = s[i]
    out: List[str] = []
    j = i + 1
    n = len(s)
    if q == "'":
        while j < n:
            c = s[j]
            if c == "'":
                if j + 1 < n and s[j + 1] == "'":
                    out.append("'")
                    j += 2
                    continue
                return "".join(out), j + 1
            out.append(c)
            j += 1
        raise YamlSubsetError("line %d: unterminated or multi-line quoted scalar" % line_no)
    while j < n:
        c = s[j]
        if c == '"':
            return "".join(out), j + 1
        if c == "\\":
            if j + 1 >= n:
                raise YamlSubsetError("line %d: multi-line double-quoted scalar" % line_no)
            e = s[j + 1]
            if e in _DQ_ESCAPES:
                out.append(_DQ_ESCAPES[e])
                j += 2
                continue
            width = {"x": 2, "u": 4, "U": 8}.get(e)
            if width is None:
                raise YamlSubsetError("line %d: unknown escape \\%s" % (line_no, e))
            hexpart = s[j + 2:j + 2 + width]
            if len(hexpart) != width or not re.fullmatch(r"[0-9a-fA-F]+", hexpart):
                raise YamlSubsetError("line %d: bad \\%s escape" % (line_no, e))
            out.append(chr(int(hexpart, 16)))
            j += 2 + width
            continue
        out.append(c)
        j += 1
    raise YamlSubsetError("line %d: unterminated or multi-line quoted scalar" % line_no)


def _strip_comment(s: str, line_no: int) -> str:
    """Remove a trailing comment (a # at the start or after whitespace, outside quotes)."""
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c in "'\"" and (i == 0 or s[i - 1] in " \t[{,:-"):
            _, i = _scan_quoted(s, i, line_no)
            continue
        if c == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
        i += 1
    return s.rstrip()


def _parse_scalar_token(tok: str, line_no: int) -> Any:
    tok = tok.strip()
    if not tok:
        return None
    if tok[0] in "'\"":
        value, end = _scan_quoted(tok, 0, line_no)
        if tok[end:].strip():
            raise YamlSubsetError("line %d: text after a quoted scalar" % line_no)
        return value
    return _resolve_plain(tok, line_no)


def _split_flow(body: str, line_no: int) -> List[str]:
    """Split the inside of a one-line flow collection on top-level commas."""
    items: List[str] = []
    cur: List[str] = []
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c in "'\"":
            _, end = _scan_quoted(body, i, line_no)
            cur.append(body[i:end])
            i = end
            continue
        if c in "[]{}":
            raise YamlSubsetError("line %d: nested flow collections are not supported" % line_no)
        if c == ",":
            items.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(c)
        i += 1
    last = "".join(cur)
    if last.strip() or items:
        items.append(last)
    if items and not items[-1].strip():
        items.pop()  # a trailing comma, as YAML allows
    if any(not it.strip() for it in items):
        raise YamlSubsetError("line %d: empty item in a flow collection" % line_no)
    return items


def _split_key(text: str, line_no: int) -> Optional[Tuple[str, str]]:
    """(key, rest) when text is ``key: rest`` / ``key:``; None when it is not a mapping entry."""
    if text[0] in "'\"":
        key, end = _scan_quoted(text, 0, line_no)
        rest = text[end:]
        if rest.startswith(":") and (len(rest) == 1 or rest[1] in " \t"):
            return key, rest[1:].strip()
        return None
    m = re.match(r"([^\s#'\"\[\]{},][^#]*?)\s*:(?:\s+|\Z)", text)
    if not m:
        return None
    key = m.group(1)
    if key.startswith(("? ", "- ")) or key in ("?", "-"):
        raise YamlSubsetError("line %d: complex mapping keys are not supported" % line_no)
    return key, text[m.end():].strip()


def _parse_value_inline(text: str, line_no: int) -> Any:
    """A value that sits on the same line as its key or dash."""
    if not text:
        return None
    if text[0] in "&*!":
        raise YamlSubsetError("line %d: anchors, aliases and tags are not supported" % line_no)
    if text[0] in "|>":
        raise YamlSubsetError("line %d: block scalars (| and >) are not supported" % line_no)
    if text[0] == "[":
        if not text.endswith("]"):
            raise YamlSubsetError("line %d: multi-line flow sequences are not supported" % line_no)
        return [_parse_scalar_token(t, line_no) for t in _split_flow(text[1:-1], line_no)]
    if text[0] == "{":
        if not text.endswith("}"):
            raise YamlSubsetError("line %d: multi-line flow mappings are not supported" % line_no)
        out = {}
        for item in _split_flow(text[1:-1], line_no):
            kv = _split_key(item.strip(), line_no)
            if kv is None:
                raise YamlSubsetError("line %d: flow mapping item %r has no key" % (line_no, item))
            k, v = kv
            out[_key(k, line_no)] = _parse_scalar_token(v, line_no)
        return out
    return _parse_scalar_token(text, line_no)


def _key(raw: str, line_no: int) -> Any:
    raw = raw.strip()
    if raw == "<<":
        raise YamlSubsetError("line %d: merge keys (<<) are not supported" % line_no)
    if raw and raw[0] in "'\"":
        return _parse_scalar_token(raw, line_no)
    value = _resolve_plain(raw, line_no)
    try:
        hash(value)
    except TypeError:  # pragma: no cover - scalars are hashable
        raise YamlSubsetError("line %d: unhashable key" % line_no) from None
    return value


# Anything outside YAML's printable set, a tab anywhere, a lone CR or a Unicode line break.
# PyYAML refuses some of these and reads others differently (as a line break, or as
# separating white space), so the subset refuses them all rather than guess.
_NOT_ALLOWED = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f\ud800-\udfff\ufffe\uffff"
    "\t\x85\u2028\u2029]|\r(?!\n)")


class _Lines:
    def __init__(self, text: str):
        self.items: List[Tuple[int, int, str]] = []  # (line_no, indent, content)
        started = False
        bad = _NOT_ALLOWED.search(text)
        if bad:
            no = text.count("\n", 0, bad.start()) + 1
            raise YamlSubsetError("line %d: character %r is not supported (tabs, control "
                                  "characters and Unicode line breaks)" % (no, bad.group()))
        for no, raw in enumerate(text.replace("\r\n", "\n").split("\n"), start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("%"):
                raise YamlSubsetError("line %d: YAML directives are not supported" % no)
            if stripped == "---" or stripped.startswith("--- "):
                if started:
                    raise YamlSubsetError("line %d: several YAML documents are not supported" % no)
                rest = _strip_comment(stripped[3:].strip(), no)
                if rest:
                    raise YamlSubsetError("line %d: content after '---' is not supported" % no)
                started = True
                continue
            if stripped == "...":
                raise YamlSubsetError("line %d: document end markers are not supported" % no)
            content = _strip_comment(raw.strip(), no)
            if not content:
                continue
            started = True
            indent = len(raw) - len(raw.lstrip(" "))
            self.items.append((no, indent, content))
        self.pos = 0

    def peek(self) -> Optional[Tuple[int, int, str]]:
        return self.items[self.pos] if self.pos < len(self.items) else None


def _parse_block(lines: _Lines, indent: int) -> Any:
    first = lines.peek()
    if first is None:
        return None
    no, ind, content = first
    if ind != indent:
        raise YamlSubsetError("line %d: unexpected indentation" % no)
    if content == "-" or content.startswith("- "):
        return _parse_seq(lines, indent)
    if _split_key(content, no) is not None:
        return _parse_map(lines, indent)
    # A lone scalar (a document, or a value on the line below its key).
    lines.pos += 1
    nxt = lines.peek()
    if nxt is not None and nxt[1] >= ind:
        raise YamlSubsetError("line %d: multi-line scalars are not supported" % nxt[0])
    return _parse_value_inline(content, no)


def _child(lines: _Lines, parent_indent: int, no: int, allow_seq_same_indent: bool) -> Any:
    """The block value nested under a key or dash that had nothing after it."""
    nxt = lines.peek()
    if nxt is None:
        return None
    nno, nind, ncontent = nxt
    if nind > parent_indent:
        return _parse_block(lines, nind)
    if allow_seq_same_indent and nind == parent_indent and \
            (ncontent == "-" or ncontent.startswith("- ")):
        # YAML lets a block sequence sit at its parent key's indentation.
        return _parse_seq(lines, nind)
    return None


def _parse_map(lines: _Lines, indent: int) -> dict:
    out: dict = {}
    while True:
        item = lines.peek()
        if item is None:
            return out
        no, ind, content = item
        if ind < indent:
            return out
        if ind > indent:
            raise YamlSubsetError("line %d: unexpected indentation" % no)
        if content == "-" or content.startswith("- "):
            return out  # a sequence at this indent belongs to the caller
        kv = _split_key(content, no)
        if kv is None:
            raise YamlSubsetError("line %d: expected 'key: value'" % no)
        k, rest = kv
        key = _key(k, no)
        if key in out:
            raise YamlSubsetError("line %d: duplicate key %r" % (no, key))
        lines.pos += 1
        if rest:
            out[key] = _parse_value_inline(rest, no)
            nxt = lines.peek()
            if nxt is not None and nxt[1] > indent:
                raise YamlSubsetError("line %d: multi-line scalars are not supported" % nxt[0])
        else:
            out[key] = _child(lines, indent, no, allow_seq_same_indent=True)


def _parse_seq(lines: _Lines, indent: int) -> list:
    out: list = []
    while True:
        item = lines.peek()
        if item is None:
            return out
        no, ind, content = item
        if ind < indent:
            return out
        if ind > indent:
            raise YamlSubsetError("line %d: unexpected indentation" % no)
        if not (content == "-" or content.startswith("- ")):
            return out
        rest = content[1:].lstrip(" ")
        lines.pos += 1
        if not rest:
            out.append(_child(lines, indent, no, allow_seq_same_indent=False))
            continue
        if rest == "-" or rest.startswith("- "):
            raise YamlSubsetError("line %d: nested inline sequences are not supported" % no)
        kv = _split_key(rest, no) if rest[0] not in "[{" else None
        if kv is None:
            out.append(_parse_value_inline(rest, no))
            nxt = lines.peek()
            if nxt is not None and nxt[1] > indent:
                raise YamlSubsetError("line %d: multi-line scalars are not supported" % nxt[0])
            continue
        # "- key: value" opens a mapping whose keys sit at the column after "- ".
        inner = indent + (len(content) - len(rest))
        lines.items[lines.pos - 1] = (no, inner, rest)
        lines.pos -= 1
        out.append(_parse_map(lines, inner))


def subset_load(text: str) -> Any:
    """Parse ``text`` with the standard-library subset parser (never PyYAML)."""
    if not isinstance(text, str):
        raise TypeError("subset_load expects str")
    if text.startswith("﻿"):
        text = text[1:]
    lines = _Lines(text)
    first = lines.peek()
    if first is None:
        return None
    value = _parse_block(lines, first[1])
    rest = lines.peek()
    if rest is not None:
        raise YamlSubsetError("line %d: unexpected content (check the indentation)" % rest[0])
    return value
