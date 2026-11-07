"""scripts/verify-governance-venv.sh checks the checkout it ships in, not a fixed path.

It used to check $HOME/Code/plugins/governance-plugin whatever checkout it was run from.
The script is copied into a skeleton checkout in a temporary directory (stub hook wrappers
and data-dir helper, so no real hook runs) and run with a scratch HOME; every path it
reports must be inside that skeleton. GOVERNANCE_PLUGIN_DIR overrides the location.
"""
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "verify-governance-venv.sh")


def _skeleton(root):
    """A minimal plugin checkout: the real script plus stubs for what it reads and runs."""
    os.makedirs(os.path.join(root, "scripts"))
    os.makedirs(os.path.join(root, "hooks", "lib"))
    os.makedirs(os.path.join(root, "governance"))
    shutil.copy(SCRIPT, os.path.join(root, "scripts", "verify-governance-venv.sh"))
    for w in ("pre_tool_security_wrapper.sh", "pre_tool_check_wrapper.sh"):
        with open(os.path.join(root, "hooks", w), "w") as fh:
            fh.write("#!/bin/bash\ncat >/dev/null\necho '{\"skeleton\": \"%s\"}'\n" % w)
    with open(os.path.join(root, "hooks", "lib", "data-dir.sh"), "w") as fh:
        fh.write('governance_data_dir() { printf "%s/data" "$HOME"; }\n')
    with open(os.path.join(root, "hooks", "hooks.json"), "w") as fh:
        fh.write("{}\n")
    with open(os.path.join(root, "governance", "__init__.py"), "w") as fh:
        fh.write("")


class VerifyVenvLocation(unittest.TestCase):
    def run_script(self, script, cwd, extra_env=None):
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home)
        env = {"HOME": home, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C"}
        env.update(extra_env or {})
        r = subprocess.run(["/bin/bash", script], cwd=cwd, env=env, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
        return r.stdout + r.stderr

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.clone = os.path.join(self.tmp, "elsewhere", "governance-plugin")
        _skeleton(self.clone)

    def test_checks_the_checkout_it_ships_in(self):
        # Run by relative path from an unrelated working directory.
        out = self.run_script(os.path.join("elsewhere", "governance-plugin", "scripts",
                                           "verify-governance-venv.sh"), self.tmp)
        self.assertIn("Checking plugin checkout: %s\n" % self.clone, out)
        # Section 5 ran the skeleton's stub wrappers, so HOOKS is inside the skeleton.
        self.assertIn('pre_tool_security_wrapper exit=0 stdout={"skeleton"', out)
        self.assertIn('pre_tool_check_wrapper exit=0 stdout={"skeleton"', out)
        self.assertNotIn("Code/plugins/governance-plugin", out)

    def test_env_override(self):
        other = os.path.join(self.tmp, "other-checkout")
        _skeleton(other)
        out = self.run_script(os.path.join(self.clone, "scripts", "verify-governance-venv.sh"),
                              self.tmp, {"GOVERNANCE_PLUGIN_DIR": other})
        self.assertIn("Checking plugin checkout: %s\n" % other, out)
        self.assertIn('pre_tool_security_wrapper exit=0 stdout={"skeleton"', out)
        # The checks never look at the script's own checkout (its remedy line may still name
        # the build script next to it).
        self.assertNotIn(os.path.join(self.clone, "hooks"), out)
        self.assertNotIn(os.path.join(self.clone, "governance"), out)
        self.assertNotIn("Checking plugin checkout: %s\n" % self.clone, out)


if __name__ == "__main__":
    unittest.main()
