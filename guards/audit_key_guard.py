"""Refuse a tool call that would read, copy or change the audit write gate's key.

Not a hook of its own: guards/plugin_guard.py asks refusal() on the destructive-action
guard's hook (matcher "", every tool), before that guard's off switch and override are read.

The key is <data dir>/audit.token (governance/lib/paths.py says where that is). It is in a
file and not in the environment, because every command the session runs inherits that.
Nothing is refused while there is no key and GOVERNANCE_AUDIT_REQUIRE_TOKEN is off.

REFUSED
  * Bash and Monitor: a command that names audit.token, by name, glob, brace, link, or a
    variable or `cd` set in the same command; one that reads or copies a whole directory
    the key is in (grep -r, cp -R, tar, find -exec ...); `governance-audit init-token`.
  * Every other tool: a path argument that is the key, and a Grep over a directory the key
    is in, whatever its output mode and file filter: a count or a file name answers a
    question about the content too. Of an MCP tool every text is judged, whatever its field
    is called, but only as one path. Its server may resolve a relative path against a
    folder of its own, so there a relative path is refused when it contains the key's name
    or its last part is a pattern that takes the name in.
  * With a key there, a call that cannot be judged: a path or command with a NUL byte or
    text that cannot be encoded, arguments of the wrong type, more than MAX_DIRS
    directories or MAX_TEXT characters to follow, or no answer in time (plugin_guard.py).
ALLOWED: ls, stat and test on the key, and a plain grep for its name in other files.

LIMIT: this reads the text of the call. A script file, or a name built or encoded at run
time, gets past it, as does any process outside the session that runs as the same user. It
covers the key file, not the audit store or what is copied or unpacked over the folder.
Not judged for an MCP tool: a relative pattern made only of wildcards (`src/*`; a brace that
splits the name, `{audit,x}.{token,md}`, counts as one); and, in a field not named like a
path, a path inside a longer text, or a relative one with a space that leads to the key only
from a folder of the server's own.
Quoted text that itself looks like a recursive search (`echo 'rg x'`) is judged as one.
"""
import fnmatch
import glob
import importlib.util
import os
import re
import shlex

NAME = "audit.token"
SHELL_TOOLS = ("Bash", "Monitor")
NAME_ONLY_TOOLS = ("Glob", "LS")   # they list names, never content
REASON = (
    "Refused: this call could read, copy or change the governance audit key (audit.token), "
    "which only the governance hooks and the operator use. Do not retry it another way. If "
    "it searches or copies a larger folder, leave the governance data directory out; if it "
    "only mentions the name, say so to the operator and let them run it.")

UNCLEAR = (
    "Refused: the check that protects the governance audit key (audit.token) could not judge "
    "this call: it is malformed, too long or too complex. Make it shorter or simpler. If it "
    "is refused again, tell the operator.")
MAX_DIRS = 128        # working directories a command may be in, over all its `cd`s
MAX_TEXT = 100_000    # characters of a word after its variables are filled in
MAX_PATH = 4096       # characters; a longer text in a field not named like a path is none

_MARKS = re.compile(r"[;|&<>`\n]|\$\(")
_GLOB = re.compile(r"[*?\[]")
_BRACES = re.compile(r"\{[^{}]*,[^{}]*\}")
_ASSIGN = re.compile(r"([A-Za-z_]\w*)=(.*)\Z", re.S)
_VAR = re.compile(r"\$(?:\{(\w+)\}|(\w+))")
_INIT = re.compile(r"audit(?:_cli(?:\.py)?)?\s+(?:-\S+\s+){0,4}init-token\b")
_SEARCH = ("grep", "egrep", "fgrep", "rg", "ag", "ack")
_ALWAYS_RECURSIVE = ("rg", "ag", "ack", "tar", "bsdtar", "zip", "rsync", "ditto", "mv", "ln",
                     "7z", "cpio", "pax")
_COPY = ("cp", "scp", "mv", "ln", "rsync", "ditto")
_WITH_FLAG = ("grep", "egrep", "fgrep", "cp", "scp", "diff")
_RECURSIVE_FLAG = re.compile(r"-[a-zA-Z]*[rRa][a-zA-Z]*\Z|--(?:dereference-)?recursive\Z"
                             r"|--archive\Z|--no-index\Z")
# These look a program's name up or print it, and never run it; so does `command -v`.
_NAME_ONLY = ("which", "type", "man", "whatis", "whereis", "echo", "printf")


def key_files():
    """(files to protect, whether a key is there). The files are the key and what a key
    set-up that was cut short left beside it; with the write gate on, the key's place counts
    before there is one, so that the session cannot put a key it knows there."""
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "governance", "lib", "paths.py")
    spec = importlib.util.spec_from_file_location("_governance_paths", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    data = os.path.realpath(str(mod.data_dir()))
    try:
        names = os.listdir(data)
    except (FileNotFoundError, NotADirectoryError):
        names = []
    except OSError:       # it cannot be listed: take the key to be there
        names = [NAME]
    found = [n for n in names if n.lower() == NAME or n.startswith("." + NAME + ".")]
    files = []
    for name in found or ([NAME] if gate_on() else []):
        path = os.path.join(data, name)
        files += [path] if os.path.realpath(path) == path else [path, os.path.realpath(path)]
    return files, bool(found)


def gate_on():
    """As audit_bus._is_token_required()."""
    return os.environ.get("GOVERNANCE_AUDIT_REQUIRE_TOKEN", "").strip().lower() in (
        "1", "true", "yes", "on")


def _sound(text):
    """The text, when the system could take it as a path; else ValueError."""
    if "\0" in text:
        raise ValueError("NUL byte")
    os.fsencode(text)
    return text


def _absolute(text, cwd):
    return os.path.normpath(os.path.join(cwd, os.path.expanduser(_sound(text))))


def _places(text, cwds):
    """Where the text can lead: `link/..` is the parent of the link's target when the system
    opens it, and the link's own directory when a program shortens the path first."""
    for cwd in cwds:
        yield _absolute(text, cwd)
        joined = os.path.join(cwd, os.path.expanduser(text))
        if ".." in joined:
            yield os.path.realpath(joined)


def _is_key(text, cwds, keys):
    """True when the path text is the key: its place, a glob that takes it in, or a link."""
    for full in _places(text, cwds):   # as it is written: a folder's name may hold a `[`
        for key in keys:
            if os.path.realpath(full).lower() == key.lower() or (
                    os.path.exists(full) and os.path.exists(key) and os.path.samefile(full, key)):
                return True   # samefile: a hard link
    for full in _places(_BRACES.sub("*", text), cwds):
        for key in keys:
            if _GLOB.search(full):
                folder, last = os.path.split(full)
                if os.path.isdir(folder):   # there as written: its name is no pattern
                    folder = glob.escape(os.path.realpath(folder))
                want, have = (folder + "/" + last).lower().split("/"), key.lower().split("/")
                real = os.path.realpath(full.split("*")[0].split("?")[0].split("[")[0]
                                        .rpartition("/")[0] or "/")
                if "**" in full and _above(real, key) and fnmatch.fnmatchcase(NAME, want[-1]):
                    return True
                if _glob_parts(want, have):
                    return True
                # The directory before the first wildcard may be reached through a link.
                rest = full[len(re.split(r"[*?\[]", full)[0].rpartition("/")[0]) + 1:]
                if _glob_parts((glob.escape(real.rstrip("/")) + "/" + rest).lower().split("/"),
                               have):
                    return True
    return False


def _glob_parts(want, have):
    return len(want) == len(have) and all(
        fnmatch.fnmatchcase(h, w) for h, w in zip(have, want))


def _names_key(text):
    """True when the name is in it, or the last part is a pattern for it with a letter of it."""
    last = os.path.basename(os.path.normpath(_BRACES.sub("*", text))).lower()
    return NAME in text.lower() or bool(re.search(r"[a-z]", last)) and _glob_parts([last], [NAME])


def _above(directory, key):
    return key.lower().startswith(directory.lower().rstrip("/") + "/")


def _holds_key(text, cwds, keys):
    """True when the path text is a directory with the key somewhere under it."""
    return any(_above(os.path.realpath(full), key)
               for full in _places(text, cwds) for key in keys)


def _words(cmd):
    lex = shlex.shlex(cmd.replace("`", " ; ").replace("\n", " ; "), posix=True,
                      punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        words = list(lex)
    except ValueError:   # an open quote: read it as plain words
        words = re.sub(r"[\"'\\]", "", cmd).replace(";", " ; ").split()
    return words


def _segments(cmd, depth=0):
    """The command's words, one list per simple command, with those of a quoted command
    (sh -c '...') as segments of their own."""
    segments, inner = [[]], []
    for word in _words(cmd):
        if word and not word.strip(";|&()"):
            segments.append([])
            continue
        segments[-1].append(word)
        if depth < 3 and re.search(r"\s", word):
            inner.extend(_segments(word, depth + 1))
    return [s for s in segments if s] + inner


def _mention_only(cmd):
    """ls, stat or test on the key; or one plain grep that has the name as its pattern."""
    if _MARKS.search(cmd):
        return False
    words = _words(cmd)
    if not words:
        return True
    if words[0] in ("ls", "stat", "test", "["):
        return True
    if words[0] in ("grep", "rg"):
        operands = [w for w in words[1:] if not w.startswith("-")]
        flags = [w for w in words[1:] if w.startswith("-")]
        pattern = operands[0].replace("\\", "").lower() if operands else ""
        return ((NAME in pattern or "init-token" in pattern)
                and not any(NAME in w.lower() for w in operands[1:] + flags)
                and all(re.match(r"-[rRnilcowEF]+\Z", f) for f in flags))
    return False


def _shell_refused(cmd, cwd, keys):
    _sound(cmd)
    flat = re.sub(r"[\"'\\]", "", cmd).lower()
    mention = _mention_only(cmd)
    if not mention and (NAME in flat or _INIT.search(flat)):
        return True
    values, cwds = dict(os.environ), [cwd]

    def expand(word):
        size = len(word)

        def value(m):
            nonlocal size
            text = values.get(m.group(1) or m.group(2), m.group(0))
            size += len(text)
            if size > MAX_TEXT:
                raise ValueError("a word that is too long")
            return text
        return _VAR.sub(value, word)

    searching = mention and _words(cmd)[:1] and _words(cmd)[0] in ("grep", "rg")
    listing = mention and not searching
    segments = _segments(cmd)
    text = " ".join(w for s in segments for w in s)
    for seg in segments:
        seg = [expand(w) for w in seg]
        while seg and _ASSIGN.match(seg[0]):
            name, value = _ASSIGN.match(seg.pop(0)).groups()
            values[name] = os.path.expanduser(value)
        if not seg:
            continue
        if seg[0] in ("export", "local", "declare", "readonly"):
            for word in seg[1:]:
                m = _ASSIGN.match(word)
                if m:
                    values[m.group(1)] = os.path.expanduser(m.group(2))
            continue
        if seg[0] in ("cd", "pushd"):
            target = next((w for w in seg[1:] if not w.startswith("-")), "~")
            cwds = list(dict.fromkeys(cwds + [_absolute(target, c) for c in cwds]))
            if len(cwds) > MAX_DIRS:
                raise ValueError("too many directories")
            continue
        if searching:   # its pattern is no path
            del seg[next(i for i, w in enumerate(seg) if i and not w.startswith("-"))]
        # A path can follow =, @ or : inside a word (if=PATH, @PATH, host:PATH).
        paths = [p for w in seg for p in [w] + re.split(r"[=@:]", w)[1:] if p]
        if not listing and any(_is_key(p, cwds, keys) for p in paths):
            return True
        if _reads_tree(seg, text) and any(
                _holds_key(p, cwds, keys) for p in _roots(seg, paths, searching)):
            return True
    return False


def _reads_tree(seg, text):
    """True when this simple command reads or copies whole directories."""
    for i, word in enumerate(seg):
        prog = os.path.basename(word)
        if prog in _ALWAYS_RECURSIVE:
            return True
        if prog in _WITH_FLAG and any(_RECURSIVE_FLAG.match(w) for w in seg[i + 1:]):
            return True
        if prog == "find":
            names = [seg[j + 1] for j, w in enumerate(seg[:-1])
                     if w in ("-name", "-iname", "-path", "-ipath")]
            return bool(re.search(r"-exec|-ok|\bxargs\b|\bread\b|\$ ", text)) and (
                not names or "!" in seg or "-not" in seg or any(
                    fnmatch.fnmatch(NAME, n.lower().rpartition("/")[2]) for n in names))
    return False


def _roots(seg, paths, no_pattern):
    """The paths a recursive command reads from: a search without one reads the working
    directory; the last operand of a copy is where it goes; tar -x and -t read an archive."""
    if os.path.basename(seg[0]) in _COPY and not any(
            re.match(r"-[a-zA-Z]*t|--target", w) for w in seg):
        operands = [w for w in seg[1:] if not w.startswith("-")]
        return operands[:-1] or operands
    if os.path.basename(seg[0]) in ("tar", "bsdtar") and len(seg) > 1 and re.match(
            r"-?[a-bd-qs-tv-zA-Z]*[xt][a-bd-qs-tv-zA-Z]*\Z", seg[1]):
        return []
    at = next((i for i, w in enumerate(seg) if os.path.basename(w) in _SEARCH), None)
    if at is None or os.path.basename(seg[0]) in _NAME_ONLY or (
            seg[0] == "command" and seg[1] in ("-v", "-V")):
        return [p for p in paths if not p.startswith("-")]
    operands = [w for w in seg[at + 1:] if not w.startswith("-")]
    return (operands if no_pattern else operands[1:]) or ["."]


def _paths_in(value, every):
    """(string, whether its field is named like a path) at any depth; every: also those whose
    field is not."""
    left = [(value, "")]
    while left:
        value, key = left.pop()
        if isinstance(value, dict):
            left.extend((v, str(k).lower()) for k, v in value.items())
        elif isinstance(value, list):
            left.extend((v, key) for v in value)
        elif isinstance(value, str):
            named = any(p in key for p in ("path", "file", "dest", "target", "source", "uri"))
            if not named and (not every or len(os.path.normpath(value)) > MAX_PATH):
                continue
            value = value.strip()
            if value.startswith("file://"):
                from urllib.parse import unquote
                value = unquote(re.sub(r"\Afile://(?:localhost(?=/))?", "", value))
            yield value, named


def refusal(payload, keys, installed):
    """The reason this tool call must not run, else None. keys and installed: key_files().
    May raise: the caller then refuses with UNCLEAR when a key is installed."""
    unclear = UNCLEAR if installed else None
    if not isinstance(payload, dict):
        return unclear
    tool, tool_input = payload.get("tool_name"), payload.get("tool_input")
    if tool in NAME_ONLY_TOOLS or tool_input is None:
        return None
    if not isinstance(tool, str) or not isinstance(tool_input, dict):
        return unclear
    cwd = payload.get("cwd")
    cwd = cwd if isinstance(cwd, str) and os.path.isabs(cwd) else os.getcwd()
    if tool in SHELL_TOOLS:
        cmd = tool_input.get("command")
        if cmd is None:
            return None
        if not isinstance(cmd, str):
            return unclear
        return REASON if _shell_refused(cmd, cwd, keys) else None
    mcp = tool.startswith("mcp__")
    checks = [(_is_key, path, named) for path, named in _paths_in(tool_input, mcp)]
    if tool == "Grep":
        checks.append((_holds_key, tool_input.get("path") or ".", True))
    reason = None
    for check, path, named in checks:   # each on its own: one bad entry does not hide the others
        try:
            if check(path, [cwd], keys) or (
                    mcp and not os.path.isabs(os.path.expanduser(path))
                    and (named or not re.search(r"\s", path)) and _names_key(path)):
                return REASON
        except (ValueError, TypeError, AttributeError, OSError):
            reason = unclear if named else reason   # other text need not be a path
    return reason
