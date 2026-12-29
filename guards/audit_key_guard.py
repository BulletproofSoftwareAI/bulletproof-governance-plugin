"""Refuse a tool call that would read, copy or change the audit write gate's key.

Not a hook of its own: guards/plugin_guard.py asks refusal() on the destructive-action
guard's hook (matcher "", every tool), before that guard's off switch and override are read.

The key is <data dir>/audit.token (governance/lib/paths.py says where that is). It is in a
file and not in the environment, because every command the session runs inherits that.

REFUSED
  * Bash and Monitor: a command that names audit.token, by name, glob, brace, link, or a
    variable or `cd` set in the same command; one that reads or copies a whole directory
    the key is in (grep -r, cp -R, tar, find -exec ...); `governance-audit init-token`.
  * Every other tool: a path argument that is the key, and a Grep that shows lines from a
    directory the key is in.
ALLOWED: ls, stat and test on the key, and a plain grep for its name in other files.

LIMIT: this reads the text of the call. A script file, or a name built or encoded at run
time, gets past it, as does any process outside the session that runs as the same user.
"""
import fnmatch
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

_MARKS = re.compile(r"[;|&<>`\n]|\$\(")
_GLOB = re.compile(r"[*?\[]")
_ASSIGN = re.compile(r"([A-Za-z_]\w*)=(.*)\Z", re.S)
_VAR = re.compile(r"\$(?:\{(\w+)\}|(\w+))")
_INIT = re.compile(r"audit(?:_cli(?:\.py)?)?\s+(?:-\S+\s+){0,4}init-token\b")
_SEARCH = ("grep", "egrep", "fgrep", "rg", "ag", "ack")
_ALWAYS_RECURSIVE = ("rg", "ag", "ack", "tar", "bsdtar", "zip", "rsync", "ditto", "mv", "ln",
                     "7z", "cpio", "pax")
_COPY = ("cp", "scp", "mv", "ln", "rsync", "ditto")
_WITH_FLAG = ("grep", "egrep", "fgrep", "cp", "scp", "diff")
_RECURSIVE_FLAG = re.compile(r"-[a-zA-Z]*[rRa][a-zA-Z]*\Z|--(?:dereference-)?recursive\Z"
                             r"|--archive\Z")


def _key_files():
    """The key files that exist, by the plugin's own data-directory rule."""
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "governance", "lib", "paths.py")
    spec = importlib.util.spec_from_file_location("_governance_paths", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    key = os.path.join(str(mod.data_dir()), NAME)
    return [os.path.realpath(key)] if os.path.exists(key) else []


def _absolute(text, cwd):
    return os.path.normpath(os.path.join(cwd, os.path.expanduser(text)))


def _is_key(text, cwds, keys):
    """True when the path text is the key: its name, a glob that takes it in, or a link."""
    text = re.sub(r"\{[^{}]*,[^{}]*\}", "*", text)
    base = os.path.basename(text.rstrip("/"))
    if base.lower() == NAME:
        return True
    for cwd in cwds if keys else ():
        full = _absolute(text, cwd)
        for key in keys:
            if _GLOB.search(full):
                want, have = full.lower().split("/"), key.lower().split("/")
                real = os.path.realpath(full.split("*")[0].split("?")[0].split("[")[0]
                                        .rpartition("/")[0] or "/")
                if "**" in full and _above(real, key) and fnmatch.fnmatchcase(NAME, want[-1]):
                    return True
                if _glob_parts(want, have):
                    return True
                # The directory before the first wildcard may be reached through a link.
                rest = full[len(re.split(r"[*?\[]", full)[0].rpartition("/")[0]) + 1:]
                if _glob_parts((real.rstrip("/") + "/" + rest).lower().split("/"), have):
                    return True
            elif os.path.exists(full) and os.path.samefile(full, key):
                return True
    return False


def _glob_parts(want, have):
    return len(want) == len(have) and all(
        fnmatch.fnmatchcase(h, w) for h, w in zip(have, want))


def _above(directory, key):
    return key.startswith(directory.rstrip("/") + "/")


def _holds_key(text, cwds, keys):
    """True when the path text is a directory with the key somewhere under it."""
    return any(_above(os.path.realpath(_absolute(text, cwd)), key)
               for cwd in cwds for key in keys)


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


def _shell_refused(cmd, cwd):
    flat = re.sub(r"[\"'\\]", "", cmd).lower()
    mention = _mention_only(cmd)
    if not mention and (NAME in flat or _INIT.search(flat)):
        return True
    keys = _key_files()
    if not keys:
        return False
    values, cwds = dict(os.environ), [cwd]

    def expand(word):
        return _VAR.sub(lambda m: values.get(m.group(1) or m.group(2), m.group(0)), word)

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
            cwds.extend([_absolute(target, c) for c in cwds])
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
                not names or any(fnmatch.fnmatch(NAME, n.lower().rpartition("/")[2])
                                 for n in names))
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
    prog = next((os.path.basename(w) for w in seg if os.path.basename(w) in _SEARCH), None)
    if prog is None:
        return [p for p in paths if not p.startswith("-")]
    at = [os.path.basename(w) for w in seg].index(prog)
    operands = [w for w in seg[at + 1:] if not w.startswith("-")]
    return (operands if no_pattern else operands[1:]) or ["."]


def _grep_refused(tool_input, cwd):
    if tool_input.get("output_mode") != "content":
        return False   # file names and counts only
    glob = tool_input.get("glob")
    if isinstance(glob, str) and glob and not any(
            fnmatch.fnmatch(NAME, g.strip().rpartition("/")[2])
            for g in re.sub(r"\{[^{}]*\}", "*", glob).split(",")):
        return False
    if tool_input.get("type"):
        return False   # no file type covers *.token
    path = tool_input.get("path")
    return _holds_key(path if isinstance(path, str) and path else ".", [cwd], _key_files())


def _paths_in(value, key="", depth=0):
    """Strings held under a key that names a path, at any depth."""
    if isinstance(value, str):
        if any(p in key for p in ("path", "file", "dest", "target", "source", "uri")):
            yield value[7:] if value.startswith("file://") else value
    elif depth < 6 and isinstance(value, dict):
        for k, v in value.items():
            yield from _paths_in(v, str(k).lower(), depth + 1)
    elif depth < 6 and isinstance(value, list):
        for v in value:
            yield from _paths_in(v, key, depth + 1)


def refusal(payload):
    """REASON when this tool call must not run, else None."""
    if not isinstance(payload, dict):
        return None
    tool, tool_input = payload.get("tool_name"), payload.get("tool_input")
    if not isinstance(tool, str) or not isinstance(tool_input, dict) or tool in NAME_ONLY_TOOLS:
        return None
    cwd = payload.get("cwd")
    cwd = cwd if isinstance(cwd, str) and os.path.isabs(cwd) else os.getcwd()
    if tool in SHELL_TOOLS:
        cmd = tool_input.get("command")
        return REASON if isinstance(cmd, str) and _shell_refused(cmd, cwd) else None
    paths = list(_paths_in(tool_input))
    if paths and any(_is_key(p.strip(), [cwd], _key_files()) for p in paths):
        return REASON
    return REASON if tool == "Grep" and _grep_refused(tool_input, cwd) else None
