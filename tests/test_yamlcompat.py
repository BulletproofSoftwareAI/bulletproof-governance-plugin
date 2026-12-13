"""The stdlib YAML subset parser: it must read every shipped policy file exactly as PyYAML
does, agree with PyYAML on the subset, and refuse (loudly) everything outside it."""

import glob
from pathlib import Path

import pytest

from governance.lib import yamlcompat
from governance.lib.yamlcompat import YamlSubsetError, subset_load

ROOT = Path(__file__).resolve().parent.parent
yaml = pytest.importorskip("yaml")

SHIPPED = sorted(glob.glob(str(ROOT / "state" / "*.yaml"))
                 + glob.glob(str(ROOT / "state" / "manifests" / "*.yaml")))

AGREE = [
    "a: 1\nb: -2\nc: 0x1F\nd: 010\ne: 1_000\nf: 3.5\ng: .5\nh: 1.0e+3\ni: 1e5\n",
    "t: [yes, No, on, OFF, true, False, ~, null, '', \"\"]\n",
    "s: plain text here\nq: 'it''s'\nd: \"tab\\there \\u00e9 \\x41\"\n",
    "k: v # comment\n# full line\nl: 'a # not a comment'\nm: \"b # nor this\"\n",
    "list:\n  - one\n  - 'two'\n  - 3\nsame_indent:\n- x\n- y\n",
    "nested:\n  a:\n    b:\n      c: deep\n  d: [1, 2, 3]\n  e: {x: 1, 'y': two, z: null}\n",
    "people:\n  - name: a\n    role: admin\n  - name: b\n    tags: [t1, t2]\n",
    "---\nkey: value\n",
    "empty_map: {}\nempty_list: []\nnull_value:\n",
    "url: http://localhost:11434\nport: 8101\nneg: -0.5\ninf: .inf\n",
    "'quoted key': 1\n\"dq key\": 2\n",
    "- top\n- level\n- list\n",
    "just a scalar\n",
    "regexes:\n  - '\\b(password|secret)\\s*[:=]\\s*\\S+'\n  - \"\\\\d{3}\"\n",
    "trailing: [a, b, ]\n",
    "x: y\n\n\n# tail comment\n",
]

REFUSE = [
    # Where PyYAML would merge, reject or split differently, the subset refuses.
    "a: 1\n<<: {b: 2}\n",
    "a: x\t#c\n",
    "a: [x,\ty]\n",
    "a: =\n",
    "a: x\x1cb: y\n",
    "a: x b: y\n",
    "a: x\rb: y\n",
    "a: \x07\n",
    "a: &anchor 1\nb: *anchor\n",
    "a: !!str 1\n",
    "a: |\n  block\n",
    "a: >\n  folded\n",
    "a: [1,\n  2]\n",
    "a: [[1, 2]]\n",
    "? complex\n: key\n",
    "---\na: 1\n---\nb: 2\n",
    "a: multi\n  line plain\n",
    "a: 'multi\n  line'\n",
    "a: 1\na: 2\n",
    "a: 2026-12-11\n",
    "a: 1:30\n",
    "\ta: 1\n",
    "%YAML 1.1\n---\na: 1\n",
    "a: b: c\n",
]


@pytest.mark.parametrize("path", SHIPPED, ids=lambda p: Path(p).name)
def test_shipped_policy_files_agree_with_pyyaml(path):
    text = Path(path).read_text(encoding="utf-8")
    assert subset_load(text) == yaml.safe_load(text)


def test_every_shipped_policy_file_is_covered():
    names = {Path(p).name for p in SHIPPED}
    assert {"tool-tiers.yaml", "classification-patterns.yaml", "security-config.yaml",
            "host-allowlist.yaml", "unknown.yaml"} <= names


@pytest.mark.parametrize("text", AGREE)
def test_subset_agrees_with_pyyaml(text):
    assert subset_load(text) == yaml.safe_load(text)


@pytest.mark.parametrize("text", REFUSE)
def test_outside_the_subset_is_refused_with_a_line_number(text):
    with pytest.raises(YamlSubsetError) as exc:
        subset_load(text)
    assert "line" in str(exc.value)


def test_safe_load_falls_back_to_the_subset_without_pyyaml(monkeypatch):
    monkeypatch.setattr(yamlcompat, "_pyyaml", None)
    assert not yamlcompat.have_pyyaml()
    text = (ROOT / "state" / "tool-tiers.yaml").read_text(encoding="utf-8")
    assert yamlcompat.safe_load(text) == yaml.safe_load(text)
    with open(ROOT / "state" / "manifests" / "unknown.yaml", encoding="utf-8") as fh:
        assert yamlcompat.safe_load(fh)["agent_id"] == "unknown"
    with pytest.raises(YamlSubsetError):
        yamlcompat.safe_load("a: &x 1\n")


def test_loaders_work_and_report_loudly_without_pyyaml(monkeypatch, tmp_path, capsys):
    """With no PyYAML the policy loaders still read the shipped files; a missing or broken
    file is reported on stderr and in policy-errors.log instead of being skipped."""
    monkeypatch.setattr(yamlcompat, "_pyyaml", None)
    from governance.lib import paths
    from governance.lib.memory_governor import load_classification_patterns
    from governance.lib.policy_engine import load_tool_tiers
    monkeypatch.setattr(paths, "_config_reported", set())
    monkeypatch.setattr(paths, "_reported", set())
    tiers = load_tool_tiers()
    assert "Read" in tiers["exempt"] and "Bash" in tiers["standard"]
    assert "restricted" in load_classification_patterns()

    d = paths.ensure_data_dir()
    (d / "tool-tiers.yaml").write_text("exempt: &a [Read]\n", encoding="utf-8")
    assert load_tool_tiers() == {}
    err = capsys.readouterr().err
    assert "tool-tiers.yaml" in err and "does not parse" in err and "line 1" in err
    log = (paths.log_dir() / paths.POLICY_LOG_NAME).read_text(encoding="utf-8")
    assert "tool-tiers.yaml: does not parse" in log
    (d / "classification-patterns.yaml").write_text("restricted: |\n  x\n", encoding="utf-8")
    assert load_classification_patterns() == {}
    assert "classification-patterns.yaml: does not parse" in capsys.readouterr().err
