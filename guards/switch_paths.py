"""Would a tool call replace the folder that holds the guards' settings as a whole?

``plugin_guard.py`` refuses a call that names the settings file. This looks at calls that
reach it without the name: a recursive copy, a move, a link, a sync or an unpacked archive
onto ``~/.claude/governance`` or a folder above it, its removal, and a pattern that can match
the file. A single file with another name, and every other folder, stay free.

It reads the text of a command and is no shell parser and no sandbox: what it cannot resolve
passes, unless it points into that folder. It only adds refusals to the check on the name, so
an error here (the caller catches it) leaves that check's decision. Standard library only.
"""

import fnmatch
import os
import re
import shlex

SETTINGS = (".claude", "governance", "guards.json")
MAX_COMMAND = 50000
_SEPARATORS = ";|&()\n"
_COPY = ("cp", "mv", "ln", "rsync", "ditto", "install", "scp")
_REMOVE = ("rm", "rmdir", "unlink", "trash")
_UNPACK = ("tar", "bsdtar", "gtar", "unzip")
_PATTERN_WRITERS = ("tee", "touch", "truncate", "sed", "perl", "chmod", "chown", "dd")
_WRAPPERS = ("sudo", "command", "env", "exec", "nohup", "time", "nice", "builtin", "if", "then", "else", "elif", "do", "while", "until", "!", "{")
_SHELLS = ("sh", "bash", "zsh", "dash", "ksh")
_VALUE_OPTIONS = {"cp": "tS", "mv": "tS", "ln": "tS", "install": "tSmog", "rsync": "efT", "scp": "FiloPcS", "ditto": ""}
_HEREDOC = re.compile(r"(?<!<)<<-?[ \t]*(['\"]?)(\w+)\1")
_CHANGES = re.compile(r"move|rename|copy|delete|remove|link|extract|unzip|unpack|sync|trash", re.IGNORECASE)
_DESTINATION = re.compile(r"dest|target|^to$|new", re.IGNORECASE)


def _bodies_removed(cmd):
    """``cmd`` without the text of its heredocs."""
    if "<<" not in cmd:
        return cmd
    kept, waiting = [], []
    for line in cmd.split("\n"):
        if waiting:
            if line.strip("\t") == waiting[0]:
                waiting.pop(0)
            continue
        kept.append(line)
        waiting = [m.group(2) for m in _HEREDOC.finditer(line)]
    return "\n".join(kept)


def _segments(cmd):
    """The simple commands of ``cmd``: (words, redirect targets) each."""
    lexer = shlex.shlex(_bodies_removed(cmd).replace("\\\n", " "), posix=True, punctuation_chars=_SEPARATORS + "<>")
    lexer.whitespace, lexer.whitespace_split, lexer.commenters = " \t", True, ""
    words, targets, redirect = [], [], False
    try:
        for word in lexer:
            if word and not word.strip(_SEPARATORS + "<>"):
                redirect = ">" in word or "<" in word
                if redirect and not word.strip("<>&|"):
                    redirect = "w" if ">" in word else "r"
                    continue
                redirect = False
                yield words, targets
                words, targets = [], []
            elif redirect:
                if redirect == "w":
                    targets.append(word)
                redirect = False
            else:
                words.append(word)
    except ValueError:   # an open quote: what came before it still counts
        pass
    yield words, targets


class _Judge(object):
    def __init__(self, home, cwd):
        self.home = os.path.normpath(home)
        self.parts = [p.lower() for p in (self.home + "/" + "/".join(SETTINGS)).split("/") if p]
        self.cwd = cwd if isinstance(cwd, str) and cwd.startswith("/") else None

    def path(self, word):
        """The absolute path of ``word`` as lower-case parts, patterns kept; None when unknown."""
        if word == "~" or word.startswith("~/"):
            word = self.home + word[1:]
        for name in ("$HOME", "${HOME}"):
            if word == name or word.startswith(name + "/"):
                word = self.home + word[len(name):]
        if not word.startswith("/"):
            if self.cwd is None or word.startswith("~"):
                return None
            word = self.cwd + "/" + word
        return [p for p in os.path.normpath(re.sub(r"\{[^{}/]*\}", "*", word)).lower().split("/") if p]

    def level(self, path):
        """2 for the settings file, 1 for its folder, 0 for ``.claude``, below 0 for a folder
        above that; None for any other place. A pattern counts as what it can match."""
        if path is None or len(path) > len(self.parts):
            return None
        for part, want in zip(path, self.parts):
            hidden = want.startswith(".") and not part.startswith(".")   # * does not match .claude
            unknown = "$" in part or "`" in part
            if part != want and not (unknown and len(path) == len(self.parts)) and (hidden or not fnmatch.fnmatchcase(want, part)):
                return None
        return len(path) - len(self.parts) + 2

    def folder_from(self, source, level, contents):
        """Can copying or moving ``source`` into the folder at ``level`` bring in the next part
        of the settings path? ``contents``: what is inside ``source`` lands there, not itself."""
        want = self.parts[level + len(self.parts) - 2]
        name = os.path.basename(source.rstrip("/")).lower()
        if name in (".", ".."):
            contents = True
        if contents:
            real = self.path(source)
            if level < 0 and real is not None and not re.search(r"[*?\[{$`]", source):
                place = os.path.normpath(os.path.join(self.cwd or "/", os.path.expanduser(source)))
                if os.path.isdir(place):
                    return os.path.lexists(os.path.join(place, want))
            return True
        if "$" in name or "`" in name:
            return level == 1
        if want.startswith(".") and not name.startswith("."):
            return False
        return name == want or fnmatch.fnmatchcase(want, re.sub(r"\{[^{}]*\}", "*", name))

    def copy(self, tool, args):
        flags, places, target, k = "", [], None, 0
        while k < len(args):
            a = args[k]
            k += 1
            if a == "--":
                places += args[k:]
                break
            if a.startswith("--"):
                if a.startswith("--target-directory="):
                    target = a.split("=", 1)[1]
                elif a == "--target-directory" and k < len(args):
                    target = args[k]
                    k += 1
                flags += "R" if a in ("--recursive", "--archive") else ""
            elif a.startswith("-") and len(a) > 1:
                flags += a[1:]
                if a[-1] in _VALUE_OPTIONS[tool]:
                    if a[-1] == "t" and k < len(args) and tool != "rsync":
                        target = args[k]
                    k += 1
            else:
                places.append(a)
        if target is None:
            if len(places) < 2:
                return False
            target = places.pop()
        if tool == "mv" and any(self.level(self.path(p)) is not None for p in places):
            return True
        level = self.level(self.path(target))
        if level is None:
            return False
        if level == 2:
            return True
        tree = tool in ("rsync", "ditto") or bool(set(flags) & set("rRa"))
        for source in places:
            if tool in ("mv", "ln") or not tree:
                named_file = "." in os.path.basename(source.rstrip("/"))[1:]
                if self.folder_from(source, level, False) or (level == 1 and tool in ("mv", "ln") and not named_file):
                    return True
                if tool == "ln" and level == 0 and not named_file:   # ln -s /x/dot ~/.claude
                    return True
            elif level == 1 or self.folder_from(source, level, tool == "ditto" or source.endswith(("/", "/."))):
                return True
        return False

    def unpack(self, tool, args):
        place, named, k = ".", [], 0
        if tool == "unzip":
            if not args or any(a.startswith("-") and set(a[1:]) & set("lptvzZ") for a in args[:1]):
                return False
            while k < len(args):
                if re.match(r"-\w*[dx]$", args[k]) and k + 1 < len(args):
                    place = args[k + 1] if args[k][-1] == "d" else place
                    k += 1
                elif not args[k].startswith("-"):
                    named.append(args[k])
                k += 1
            named = named[1:]   # the first one is the archive
        else:
            first = args[0] if args else ""
            if len(args) < 2 or not ("--extract" in args or "--get" in args or "x" in re.sub(r"^--.*", "", first).split("=")[0]
                                     or any(re.match(r"-[a-zA-Z]*x", a) for a in args)):
                return False
            if any(a == "--to-stdout" or re.match(r"-[a-zA-Z]*O", a) for a in args) or (first[:1] != "-" and "O" in first):
                return False   # prints, writes nothing
            if not first.startswith("-"):   # tar xzf a.tgz
                k = 2 if "f" in first else 1
            while k < len(args):
                a = args[k]
                if a.startswith("--directory="):
                    place = a.split("=", 1)[1]
                elif a in ("-C", "--directory", "--cd") and k + 1 < len(args):
                    place = args[k + 1]
                    k += 1
                elif re.match(r"-C.", a):
                    place = a[2:]
                elif re.match(r"-[a-zA-Z]*[fTXb]$", a):
                    k += 1
                elif not a.startswith("-"):
                    named.append(a)
                k += 1
        level = self.level(self.path(place))
        if level is None or not named or level > 0:
            return level is not None
        want = self.parts[level + len(self.parts) - 2]
        return any(fnmatch.fnmatchcase(want, re.sub(r"^(?:\./)+", "", n).split("/")[0].lower()) for n in named)

    def command(self, cmd, depth=0):
        for words, targets in _segments(cmd):
            if any(self.level(self.path(t)) == 2 for t in targets):
                return True
            k = 0
            while k < len(words) and (words[k] in _WRAPPERS or re.match(r"\w+=", words[k]) or (k and words[k].startswith("-"))):
                k += 1
            if k == len(words):
                continue
            tool, args = os.path.basename(words[k]), words[k + 1:]
            if tool in ("cd", "pushd"):
                to = self.path(args[-1] if args else "~")
                self.cwd = "/" + "/".join(to) if to is not None and args[-1:] != ["-"] else None
            elif tool in _SHELLS and depth < 2:
                for n, a in enumerate(args[:-1]):
                    if re.match(r"-\w*c$", a) and self.command(args[n + 1], depth + 1):
                        return True
            elif tool in _COPY and self.copy(tool, args):
                return True
            elif tool in _REMOVE and any(self.level(self.path(a)) is not None for a in args if not a.startswith("-")):
                return True
            elif tool in _UNPACK and self.unpack(tool, args):
                return True
            elif tool in _PATTERN_WRITERS and any(self.level(self.path(a)) == 2 for a in args if not a.startswith("-")):
                return True
        return False


def replaces_settings(payload, home):
    """True when this tool call would replace, move away or remove the settings folder, or
    write to a name that can be the settings file."""
    if not isinstance(payload, dict) or not home or os.path.normpath(home) == "/":
        return False
    tool, tool_input = payload.get("tool_name"), payload.get("tool_input")
    if not isinstance(tool, str) or not isinstance(tool_input, dict):
        return False
    judge = _Judge(home, payload.get("cwd"))
    if tool in ("Bash", "Monitor"):
        cmd = tool_input.get("command")
        return isinstance(cmd, str) and len(cmd) <= MAX_COMMAND and judge.command(cmd)
    if not tool.startswith("mcp__") or not _CHANGES.search(tool.rsplit("__", 1)[-1]):
        return False
    found = [(k, v) for k, v in tool_input.items() if isinstance(v, str) and v.startswith(("/", "~", "$HOME"))]
    sources = [v for k, v in found if not _DESTINATION.search(k)]
    for key, value in found:
        level = judge.level(judge.path(value))
        if level is None:
            continue
        if level >= 0 or not _DESTINATION.search(key):
            return True
        if any(judge.folder_from(s, level, False) for s in sources):
            return True
    return False
