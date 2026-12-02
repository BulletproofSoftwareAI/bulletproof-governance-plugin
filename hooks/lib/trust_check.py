"""Policy-mode trust checks for the hook wrappers (hooks/lib/data-dir.sh).

Usage: /usr/bin/python3 -I trust_check.py interpreter|file <absolute path>
Exit 0 when the path may be used; otherwise exit 1 and print why. Standard library only;
the rules are governance/lib/paths.py interpreter_refusal and root_file_refusal.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))


def main(argv) -> int:
    if len(argv) != 3 or argv[1] not in ("interpreter", "file"):
        print("usage: trust_check.py interpreter|file <path>")
        return 2
    try:
        from governance.lib import paths
        why = (paths.interpreter_refusal(argv[2]) if argv[1] == "interpreter"
               else paths.root_file_refusal(argv[2]))
    except Exception as e:  # fail closed: an unchecked path is never used
        why = "%s refused (check failed: %s)" % (argv[2], type(e).__name__)
    if why:
        print(why)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
