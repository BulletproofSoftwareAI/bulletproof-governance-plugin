"""One version, four places. `claude plugin update` skips an install whose version is
unchanged, so a release whose manifests disagree can leave users on stale hooks."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_all_version_sources_agree():
    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())["version"]
    root_plugin = json.loads((ROOT / "plugin.json").read_text())["version"]
    market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())["plugins"][0]["version"]
    pyproject = re.search(r'(?m)^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text()).group(1)
    assert plugin == root_plugin == market == pyproject, (plugin, root_plugin, market, pyproject)
    assert re.fullmatch(r"\d+\.\d+\.\d+", plugin)


def test_changelog_has_current_version():
    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())["version"]
    assert f"## {plugin} " in (ROOT / "CHANGELOG.md").read_text()
