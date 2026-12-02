"""harden-hook-env.sh and a superseding completion gate.

A later installer (not shipped here) replaced the vendored completion_claim_gate.py patch
this script installs. The live gate then showed "DIFFERS from pin", and --revert would
have copied the pre-vendor backup over it, stripping both the emit.py fix and that
installer's fixes. revert_gate / install_gate are extracted from the real script and run under
/bin/sh with a stub safe_copy, so the decisions are tested without root.
"""
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
HARDEN = os.path.join(SCRIPTS, "harden-hook-env.sh")
import pwd  # noqa: E402
try:
    _PW_HOME = pwd.getpwuid(os.getuid()).pw_dir
except KeyError:  # no passwd entry (a container run with --user <uid>): nothing is installed
    _PW_HOME = "/nonexistent"
# Host-dependent: the installed gate of the running account, and (optionally) the source of
# the gate that supersedes it, named by SUPERSEDING_GATE. Cases skip when either is absent.
LIVE_GATE = os.path.join(_PW_HOME, ".claude", "scripts", "governance", "completion_claim_gate.py")
SUPERSEDING_GATE = os.environ.get("SUPERSEDING_GATE") or os.path.join(os.sep, "nonexistent-superseding-gate")


def _text():
    with open(HARDEN, encoding="utf-8") as fh:
        return fh.read()


def _sha_bytes(b):
    return hashlib.sha256(b).hexdigest()


def _sha(p):
    with open(p, "rb") as fh:
        return _sha_bytes(fh.read())


def _func(name):
    m = re.search(r"(?ms)^%s\(\) \{\n.*?^\}\n" % name, _text())
    if m is None:
        raise AssertionError("%s() not found in harden-hook-env.sh" % name)
    return m.group(0)


def _superseded_sha():
    m = re.search(r"(?m)^GATE_SUPERSEDED_SHA=([0-9a-f]{64})$", _text())
    return m.group(1) if m else None


def _prior_patched_shas():
    m = re.search(r'(?m)^GATE_PRIOR_PATCHED_SHAS="([0-9a-f ]+)"$', _text())
    return m.group(1).split() if m else None


class GateFunctions(unittest.TestCase):
    BASE, PATCHED, SUPERSEDING, OTHER = b"base\n", b"patched\n", b"superseding\n", b"other\n"
    PRIOR_A, PRIOR_B = b"prior patch a\n", b"prior patch b\n"

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.gate = os.path.join(self.d, "completion_claim_gate.py")
        self.backup = os.path.join(self.d, "completion_claim_gate.py.pre-vendor")
        self.stage = os.path.join(self.d, "stage")
        os.mkdir(self.stage)
        self._w(os.path.join(self.stage, "completion_claim_gate.py"), self.PATCHED)

    def tearDown(self):
        shutil.rmtree(self.d)

    def _w(self, p, b):
        with open(p, "wb") as fh:
            fh.write(b)

    def _r(self, p):
        with open(p, "rb") as fh:
            return fh.read()

    def _sh(self, call):
        q = shlex.quote
        script = "\n".join([
            "set -eu",
            "GATE=%s; GATE_BACKUP=%s; STAGE=%s; LIB=/usr/local/governance-lib" % (
                q(self.gate), q(self.backup), q(self.stage)),
            "GATE_PATCHED_SHA=%s; GATE_SUPERSEDED_SHA=%s" % (
                _sha_bytes(self.PATCHED), _sha_bytes(self.SUPERSEDING)),
            'GATE_PRIOR_PATCHED_SHAS="%s %s"' % (_sha_bytes(self.PRIOR_A), _sha_bytes(self.PRIOR_B)),
            'safe_copy() { /bin/cp "$1" "$3"; echo "COPY $1 -> $3"; }',
            _func("gate_is_prior_patch"), _func("revert_gate"), _func("install_gate"), call, ""])
        return subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=30,
                              env={"PATH": "/usr/bin:/bin"})

    def test_revert_restores_backup_over_own_patch(self):
        self._w(self.gate, self.PATCHED)
        self._w(self.backup, self.BASE)
        r = self._sh("revert_gate")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self._r(self.gate), self.BASE)
        self.assertIn("REVERTED", r.stdout)

    def test_revert_leaves_superseding_gate_in_place(self):
        self._w(self.gate, self.SUPERSEDING)
        self._w(self.backup, self.BASE)
        r = self._sh("revert_gate")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self._r(self.gate), self.SUPERSEDING)
        self.assertIn("LEFT IN PLACE", r.stdout)
        self.assertIn("roll it back with the installer that installed it", r.stdout)
        self.assertNotIn("COPY", r.stdout)

    def test_revert_leaves_unknown_gate_in_place(self):
        self._w(self.gate, self.OTHER)
        self._w(self.backup, self.BASE)
        r = self._sh("revert_gate")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self._r(self.gate), self.OTHER)
        self.assertIn("LEFT IN PLACE", r.stdout)

    def test_revert_without_backup_is_a_noop(self):
        self._w(self.gate, self.PATCHED)
        r = self._sh("revert_gate")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self._r(self.gate), self.PATCHED)
        self.assertEqual(r.stdout, "")

    def test_revert_copy_failure_returns_nonzero(self):
        self._w(self.gate, self.PATCHED)
        self._w(self.backup, self.BASE)
        r = self._sh('safe_copy() { return 1; }\nrevert_gate || { echo "caller exit 1"; exit 1; }')
        self.assertEqual(r.returncode, 1)
        self.assertIn("Could not restore", r.stderr)

    def test_install_keeps_superseding_gate_and_takes_no_backup(self):
        self._w(self.gate, self.SUPERSEDING)
        r = self._sh('install_gate "$(/usr/bin/shasum -a 256 "$GATE" | /usr/bin/awk \'{print $1}\')"')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self._r(self.gate), self.SUPERSEDING)
        self.assertFalse(os.path.exists(self.backup))
        self.assertIn("KEPT", r.stdout)

    def test_install_over_base_backs_up_then_patches(self):
        self._w(self.gate, self.BASE)
        r = self._sh('install_gate "$(/usr/bin/shasum -a 256 "$GATE" | /usr/bin/awk \'{print $1}\')"')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self._r(self.backup), self.BASE)
        self.assertEqual(self._r(self.gate), self.PATCHED)

    def test_revert_restores_backup_over_each_prior_patch(self):
        for prior in (self.PRIOR_A, self.PRIOR_B):
            self._w(self.gate, prior)
            self._w(self.backup, self.BASE)
            r = self._sh("revert_gate")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(self._r(self.gate), self.BASE)
            self.assertIn("REVERTED", r.stdout)

    def test_install_over_prior_patch_updates_and_keeps_first_backup(self):
        for prior in (self.PRIOR_A, self.PRIOR_B):
            self._w(self.gate, prior)
            self._w(self.backup, self.BASE)
            r = self._sh('install_gate "$(/usr/bin/shasum -a 256 "$GATE" | /usr/bin/awk \'{print $1}\')"')
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(self._r(self.backup), self.BASE)
            self.assertEqual(self._r(self.gate), self.PATCHED)

    def test_prior_patch_match_is_exact(self):
        a = _sha_bytes(self.PRIOR_A)
        for probe, want in ((a, 0), (a[:63], 1), (a + "0", 1), ("", 1), ("*", 1),
                            (_sha_bytes(self.OTHER), 1), (_sha_bytes(self.PATCHED), 1)):
            r = self._sh('gate_is_prior_patch %s' % shlex.quote(probe))
            self.assertEqual(r.returncode, want, probe)

    def test_install_over_patch_keeps_first_backup(self):
        self._w(self.gate, self.PATCHED)
        self._w(self.backup, self.BASE)
        r = self._sh('install_gate "$(/usr/bin/shasum -a 256 "$GATE" | /usr/bin/awk \'{print $1}\')"')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self._r(self.backup), self.BASE)
        self.assertEqual(self._r(self.gate), self.PATCHED)


class Wiring(unittest.TestCase):
    def test_revert_path_goes_through_revert_gate(self):
        t = _text()
        m = re.search(r'(?ms)^if \[ "\$\{1:-\}" = "--revert" \]; then\n(.*?)^fi\n', t)
        self.assertIsNotNone(m)
        self.assertIn("revert_gate || exit 1", m.group(1))
        self.assertNotIn('safe_copy "$GATE_BACKUP"', m.group(1))

    def test_install_accepts_superseded_gate_and_calls_install_gate(self):
        t = _text()
        self.assertIn('"$GATE_BASE_SHA"|"$GATE_PATCHED_SHA"|"$GATE_SUPERSEDED_SHA") ;;\n'
                      '    *) gate_is_prior_patch "$gate_now" || { echo "Refusing:', t)
        self.assertRegex(t, r'(?m)^install_gate "\$gate_now"$')
        # The only direct writes of the gate and its backup are inside the two functions.
        outside = t.replace(_func("revert_gate"), "").replace(_func("install_gate"), "")
        self.assertNotRegex(outside, r'safe_copy "[^"]*" 0 "\$GATE(_BACKUP)?" ')

    def test_prior_patched_shas_are_distinct_full_hashes(self):
        prior = _prior_patched_shas()
        self.assertTrue(prior, "GATE_PRIOR_PATCHED_SHAS not found")
        for s in prior:
            self.assertRegex(s, r"^[0-9a-f]{64}$")
        current = set(re.findall(r"(?m)^GATE_(?:PATCHED|BASE|SUPERSEDED)_SHA=([0-9a-f]{64})$", _text()))
        self.assertEqual(len(current), 3, current)
        self.assertEqual(len(set(prior)), len(prior))
        self.assertFalse(set(prior) & current, "a prior patch sha must not equal a current one")

    def test_syntax(self):
        r = subprocess.run(["/bin/sh", "-n", HARDEN], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


VENDORED_GATE_REL = "scripts/vendor/completion_claim_gate.py"
REPO = os.path.dirname(SCRIPTS)
# sha256 of every earlier committed vendored patch, with the short commit that introduced it.
PRIOR_FIXTURE = os.path.join(HERE, "fixtures", "gate_prior_patched_shas.txt")
_FIXTURE_LINE = re.compile(r"^([0-9a-f]{64})  # ([0-9a-f]{7,40})$")
# The history boundary: lines above it name commits that predate the published history.
_HISTORY_MARKER = re.compile(r"^# history-starts-at: \S")


def _prior_fixture(path=PRIOR_FIXTURE):
    """[(sha256, short commit, published)] from the fixture at path.

    published is False for a line above the '# history-starts-at: <description>' marker (its
    commit predates the published history) and True below it. The fixture must hold exactly
    one marker. A malformed line raises.
    """
    out, markers = [], 0
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh.read().splitlines(), 1):
            if _HISTORY_MARKER.match(line):
                markers += 1
                continue
            if not line.strip() or line.startswith("#"):
                continue
            m = _FIXTURE_LINE.match(line)
            if m is None:
                raise AssertionError("%s:%d is not '<sha256>  # <commit>': %r" % (path, n, line))
            out.append((m.group(1), m.group(2), markers > 0))
    if markers != 1:
        raise AssertionError("%s must hold exactly one '# history-starts-at: <description>' line, not %d"
                             % (path, markers))
    return out


# sha256 of the fixture's pre-squash block (_pre_squash_block): every non-comment line above
# the history marker, line endings included. After the release squash no git history reaches
# those commits, so this pin is what keeps them from changing unseen. It changes only with a
# reviewed edit of that block (see the fixture header).
PRE_SQUASH_BLOCK_SHA256 = "3be5c56b694104ca0cf6c2e467f2eb880cfd00f7fddd9640af3fc6ffb1500567"


def _pre_squash_block(path=PRIOR_FIXTURE):
    """Raw bytes of every non-comment line above the '# history-starts-at:' marker, with line endings."""
    out = []
    with open(path, "rb") as fh:
        for line in fh.read().splitlines(keepends=True):
            if _HISTORY_MARKER.match(line.decode("utf-8")):
                return b"".join(out)
            if not line.startswith(b"#"):
                out.append(line)
    raise AssertionError("%s has no '# history-starts-at: <description>' line" % path)


def _history_verdict(hist, fixture, current, shallow):
    """(skip reason or None, [problem]) for HEAD's history of the vendored gate vs the fixture.

    hist is {full commit: sha256 of the vendored gate there}; fixture is _prior_fixture();
    current is GATE_PATCHED_SHA. A line above the history marker is exempt from reach; a line
    below it must be reachable unless the clone is shallow, which is the only skip. Every
    reachable fixture commit must hold exactly its sha, and every reachable version of the
    gate must be in the fixture or be current.
    """
    found = {short: [c for c in hist if c.startswith(short)] for _, short, _ in fixture}
    unreachable = sorted(short for _, short, published in fixture if published and not found[short])
    if unreachable and shallow:
        return ("shallow clone: history does not reach fixture commit(s) %s" % ", ".join(unreachable), [])
    problems = []
    if unreachable:
        problems.append("fixture line(s) below the history marker name commit(s) not on HEAD's history of %s: %s"
                        % (VENDORED_GATE_REL, ", ".join(unreachable)))
    for sha, short, _ in fixture:
        cs = found[short]
        if len(cs) > 1:
            problems.append("fixture commit %s is ambiguous: %s" % (short, ", ".join(sorted(cs))))
        elif cs and hist[cs[0]] != sha:
            problems.append("fixture sha for %s is not the gate committed there" % short)
    allowed = {s for s, _, _ in fixture} | {current}
    stray = sorted("%s %s" % (c[:7], s) for c, s in hist.items() if s not in allowed)
    if stray:
        problems.append("committed vendored gate(s) neither in the fixture nor current: %s" % ", ".join(stray))
    return (None, problems)


def _current_patched():
    m = re.search(r"(?m)^GATE_PATCHED_SHA=([0-9a-f]{64})$", _text())
    if m is None:
        raise AssertionError("GATE_PATCHED_SHA not found in harden-hook-env.sh")
    return m.group(1)


def _altered(sha):
    """sha with its last hex digit changed: a one-character typo."""
    return sha[:-1] + ("0" if sha[-1] != "0" else "1")


class PriorPatchFixture(unittest.TestCase):
    """GATE_PRIOR_PATCHED_SHAS is exactly the committed fixture of earlier vendored patches.

    A host that installed any earlier committed version of scripts/vendor/completion_claim_gate.py
    must still install and --revert, so every one must be in GATE_PRIOR_PATCHED_SHAS and nothing
    else may be. The fixture holds those shas, so this needs no git history (a release squash
    leaves none). GitHistoryCrossCheck ties the fixture to history wherever history exists.
    """

    def test_fixture_is_well_formed(self):
        fx = _prior_fixture()
        self.assertTrue(fx, "fixture lists no earlier patch")
        shas = [s for s, _, _ in fx]
        self.assertEqual(len(set(shas)), len(shas), "duplicate sha in fixture")

    def test_prior_list_equals_fixture(self):
        prior = _prior_patched_shas()
        self.assertIsNotNone(prior, "GATE_PRIOR_PATCHED_SHAS not found")
        self.assertEqual(len(set(prior)), len(prior), "duplicate sha in GATE_PRIOR_PATCHED_SHAS")
        self.assertEqual(set(prior), {s for s, _, _ in _prior_fixture()},
                         "GATE_PRIOR_PATCHED_SHAS must list every earlier vendored patch in %s, exactly"
                         % os.path.relpath(PRIOR_FIXTURE, REPO))

    def test_current_patch_is_the_vendored_file_and_not_prior(self):
        current = _current_patched()
        self.assertEqual(current, _sha(os.path.join(REPO, VENDORED_GATE_REL)), "GATE_PATCHED_SHA is the vendored file")
        self.assertNotIn(current, {s for s, _, _ in _prior_fixture()}, "the current patch is listed as a prior one")

    def test_real_predicate_accepts_fixture_and_rejects_altered(self):
        m = re.search(r'(?m)^GATE_PRIOR_PATCHED_SHAS="[0-9a-f ]*"$', _text())
        self.assertIsNotNone(m, "GATE_PRIOR_PATCHED_SHAS not found")
        fx = [s for s, _, _ in _prior_fixture()]
        probes = [(s, "OK") for s in fx] + [(_altered(s), "NO") for s in fx] + [(_current_patched(), "NO")]
        # The loop variable is not "s": gate_is_prior_patch assigns the global $s.
        script = "\n".join([m.group(0), _func("gate_is_prior_patch"),
                            'for p in "$@"; do gate_is_prior_patch "$p" && echo "OK $p" || echo "NO $p"; done', ""])
        r = subprocess.run(["/bin/sh", "-c", script, "sh"] + [s for s, _ in probes], capture_output=True,
                           text=True, timeout=30, env={"PATH": "/usr/bin:/bin"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split("\n")[:-1], ["%s %s" % (want, s) for s, want in probes])


class PreSquashBlock(unittest.TestCase):
    """The fixture lines above the history marker are pinned byte for byte.

    They are exempt from GitHistoryCrossCheck's reach rule, so in a squashed clone nothing
    else ties them to the gate versions they name: adding, dropping, reordering or editing
    one there (and the same change to GATE_PRIOR_PATCHED_SHAS) would otherwise pass.
    """

    def test_pre_squash_block_is_pinned(self):
        got = _sha_bytes(_pre_squash_block())
        self.assertEqual(got, PRE_SQUASH_BLOCK_SHA256,
                         "the fixture lines above '# history-starts-at:' changed (sha256 %s). Those lines "
                         "name commits the release squash removed and must not change; a new earlier patch "
                         "goes BELOW the marker." % got)

    def _block(self, text):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = os.path.join(d, "fixture.txt")
        with open(p, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        return _pre_squash_block(p)

    def test_block_is_the_data_lines_above_the_marker_with_their_endings(self):
        a, b = "a" * 64 + "  # 1111111\n", "b" * 64 + "  # 2222222\n"
        base = self._block("# header\n%s# history-starts-at: x\n%s" % (a, b))
        self.assertEqual(base, a.encode())
        # Comments and the lines below the marker are not part of it.
        self.assertEqual(self._block("# other header\n# more\n%s# history-starts-at: y\n" % a), base)
        # A changed, added, dropped or moved data line, a blank line or CRLF endings are.
        for text in ("%s%s# history-starts-at: x\n" % (a, b), "# history-starts-at: x\n%s" % a,
                     "%s\n# history-starts-at: x\n" % a, a.replace("\n", "\r\n") + "# history-starts-at: x\n",
                     a.replace("1111111", "1111112") + "# history-starts-at: x\n"):
            self.assertNotEqual(self._block(text), base, text)
        with self.assertRaisesRegex(AssertionError, "no '# history-starts-at"):
            self._block(a)


def _git(*args):
    return subprocess.run(["git", "-C", REPO] + list(args), capture_output=True, timeout=60,
                          env={"PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
                               "GIT_CONFIG_NOSYSTEM": "1", "HOME": REPO})


def _in_git_checkout():
    try:
        r = _git("rev-parse", "--is-inside-work-tree")
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0 and r.stdout.strip() == b"true"


def _is_shallow():
    r = _git("rev-parse", "--is-shallow-repository")
    return r.returncode == 0 and r.stdout.strip() == b"true"


class HistoryBoundary(unittest.TestCase):
    """The '# history-starts-at:' marker and _history_verdict, on synthetic fixtures and history."""
    PRE, PUB, NEW = "a" * 64, "b" * 64, "c" * 64
    C_PRE, C_PUB = "1111111" + "0" * 33, "2222222" + "0" * 33

    def _fixture(self, text):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = os.path.join(d, "fixture.txt")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return _prior_fixture(p)

    def _fx(self):
        return self._fixture("# header\n%s  # 1111111\n# history-starts-at: the squash\n%s  # 2222222\n"
                             % (self.PRE, self.PUB))

    def test_marker_splits_prehistory_from_published(self):
        self.assertEqual(self._fx(), [(self.PRE, "1111111", False), (self.PUB, "2222222", True)])

    def test_fixture_needs_exactly_one_marker(self):
        for text in ("%s  # 1111111\n" % self.PRE,
                     "# history-starts-at: a\n%s  # 1111111\n# history-starts-at: b\n" % self.PRE,
                     "%s  # 1111111\n#  history-starts-at: not the marker\n" % self.PRE):
            with self.assertRaisesRegex(AssertionError, "exactly one"):
                self._fixture(text)

    def test_unreachable_line_above_marker_is_exempt(self):
        """A squashed clone: only the published commit is on HEAD's history."""
        self.assertEqual(_history_verdict({self.C_PUB: self.PUB}, self._fx(), self.NEW, False), (None, []))

    def test_unreachable_line_below_marker_fails_in_full_clone(self):
        skip, problems = _history_verdict({self.C_PRE: self.PRE}, self._fx(), self.NEW, False)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("below the history marker", problems[0])
        self.assertIn("2222222", problems[0])

    def test_shallow_skip_is_for_shallow_clones_only(self):
        hist = {self.C_PRE: self.PRE}
        self.assertIsNone(_history_verdict(hist, self._fx(), self.NEW, False)[0], "a full clone must not skip")
        skip, problems = _history_verdict(hist, self._fx(), self.NEW, True)
        self.assertIn("shallow clone", skip)
        self.assertEqual(problems, [])
        # Nothing below the marker unreachable: even a shallow clone runs the check.
        self.assertEqual(_history_verdict({self.C_PUB: self.PUB}, self._fx(), self.NEW, True), (None, []))

    def test_reachable_fixture_commit_must_hold_its_sha(self):
        for hist in ({self.C_PRE: self.NEW, self.C_PUB: self.PUB}, {self.C_PRE: self.PRE, self.C_PUB: self.NEW}):
            skip, problems = _history_verdict(hist, self._fx(), self.NEW, False)
            self.assertIsNone(skip)
            self.assertTrue(any("is not the gate committed there" in p for p in problems), problems)

    def test_reachable_version_outside_fixture_and_current_fails(self):
        hist = {self.C_PUB: self.PUB, "3333333" + "0" * 33: "d" * 64}
        skip, problems = _history_verdict(hist, self._fx(), self.NEW, False)
        self.assertIsNone(skip)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("neither in the fixture nor current: 3333333", problems[0])


@unittest.skipUnless(_in_git_checkout(), "not a git checkout (source archive): no history to read")
class GitHistoryCrossCheck(unittest.TestCase):
    """Where git history exists, the fixture matches it (rules: _history_verdict).

    A fixture line above the '# history-starts-at:' marker names a commit that predates the
    published history, so it is exempt from reach (a squashed release has none of them); a line
    below it must be reachable in a full clone. Every reachable fixture commit must hold exactly
    its sha, and every committed version of the vendored gate on HEAD's history must be in the
    fixture or be the current patch. Only a shallow clone skips; PriorPatchFixture still runs.
    """

    def _historical(self):
        """{full commit: sha256 of the vendored gate there}, for HEAD's history of the file."""
        r = _git("log", "--format=%H", "HEAD", "--", VENDORED_GATE_REL)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = {}
        for c in r.stdout.decode().split():
            blob = _git("show", "%s:%s" % (c, VENDORED_GATE_REL))
            if blob.returncode == 0:
                out[c] = _sha_bytes(blob.stdout)
        return out

    def test_history_matches_fixture(self):
        skip, problems = _history_verdict(self._historical(), _prior_fixture(), _current_patched(), _is_shallow())
        if skip:
            self.skipTest(skip)
        self.assertEqual(problems, [])


class LivePins(unittest.TestCase):
    @unittest.skipUnless(os.path.exists(SUPERSEDING_GATE), "SUPERSEDING_GATE not set")
    def test_superseded_sha_is_the_superseding_gate(self):
        self.assertEqual(_superseded_sha(), _sha(SUPERSEDING_GATE))

    @unittest.skipUnless(os.path.exists(SUPERSEDING_GATE), "SUPERSEDING_GATE not set")
    def test_superseding_gate_keeps_the_vendored_emit_import(self):
        with open(SUPERSEDING_GATE, encoding="utf-8") as fh:
            s = fh.read()
        self.assertIn('sys.path.insert(0, os.path.join(_VENDOR, "harness"))', s)
        self.assertNotIn('".claude" / "scripts" / "harness"', s)

    @unittest.skipUnless(os.path.exists(LIVE_GATE) and _sha(LIVE_GATE) == _superseded_sha(),
                         "live gate is not the superseding gate")
    @unittest.skipUnless(re.search(r"(?m)^U=%s$" % re.escape(_PW_HOME), open(HARDEN).read()),
                         "harden-hook-env.sh HOST CONSTANTS do not name this account (docs/HARDENED-MODE.md)")
    def test_status_reports_live_superseding_gate_as_superseded(self):
        r = subprocess.run(["/bin/sh", HARDEN, "--status"], capture_output=True, text=True, timeout=120,
                           env={"PATH": "/usr/bin:/bin", "HOME": os.path.expanduser("~")}, cwd="/")
        line = [l for l in r.stdout.splitlines() if l.rstrip().endswith(")") and "completion_claim_gate.py" in l]
        self.assertEqual(len(line), 1, r.stdout)
        self.assertIn("(superseded by a later installer's gate, accepted)", line[0])


if __name__ == "__main__":
    unittest.main()
