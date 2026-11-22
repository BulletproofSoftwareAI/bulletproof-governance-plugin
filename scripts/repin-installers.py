#!/usr/bin/env python3
"""Recompute the sha256 pins the hardened-mode installers carry for the files they install.

The root installers refuse to install a file whose sha256 differs from the pin written in
the installer itself, so the pins must describe THIS tree. Run this after changing any
pinned file (including after editing the HOST CONSTANTS block of an installer, see
docs/HARDENED-MODE.md), then REVIEW the diff before running any installer with sudo:
a pin is only as trustworthy as the commit it was computed from.

    python3 scripts/repin-installers.py           # rewrite pins in place, print what changed
    python3 scripts/repin-installers.py --check   # exit 1 if any pin is stale (CI)

Pins this tool does NOT manage (left as written): files that live outside this repo
($USCRIPTS/... memory gates), LAUNCHER_PREV_SHA256 / GATE_BASE_SHA / GATE_SUPERSEDED_SHA /
GATE_PRIOR_PATCHED_SHAS (historical versions recognised on an installed host), and add-tripwire-to-managed.sh
(superseded by harden-hook-env.sh).
"""
import hashlib
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def sha(rel):
    with open(os.path.join(ROOT, rel), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


# installer -> list of (regex with one hex group, repo-relative source)
CIG = "scripts/install-change-impact-gate.sh"
HHE = "scripts/harden-hook-env.sh"
WS2 = "scripts/install-second-workstation-core-guards.sh"
H = r"([0-9a-f]{64})"
RULES = {
    CIG: [
        (r"(?m)^LAUNCHER_SHA256=" + H + r"$", "scripts/verified_run.py"),
        (r"(?m)^change_impact/change_impact_gate\.py " + H + r"$", "change_impact/change_impact_gate.py"),
        (r"(?m)^change_impact/impact_ledger\.py " + H + r"$", "change_impact/impact_ledger.py"),
        (r"(?m)^change_impact/change_impact_classifier\.py " + H + r"$", "change_impact/change_impact_classifier.py"),
        (r"(?m)^change_impact/change_impact_fingerprint\.py " + H + r"$", "change_impact/change_impact_fingerprint.py"),
        (r"(?m)^change_impact/change_impact_probe\.py " + H + r"$", "change_impact/change_impact_probe.py"),
        (r"(?m)^change_impact/\$BSC\.py " + H + r"$", "change_impact/build_settings_candidate.py"),
        (r"(?m)^change_impact/\$SMK\.py " + H + r"$", "change_impact/smoke.py"),
        (r"(?m)^scripts/change-impact-ctl\.sh " + H + r"$", "scripts/change-impact-ctl.sh"),
        (r"(?m)^SHARED_SHA256_stop_chain=" + H + r"$", "guards/_vendor/stop_chain.py"),
        (r"(?m)^SHARED_SHA256_text_masking=" + H + r"$", "guards/text_masking.py"),
    ],
    HHE: [
        (r"(?m)^(?:PINS=\")?\$SRCDIR/disable_all_hooks_tripwire\.py " + H, "scripts/disable_all_hooks_tripwire.py"),
        (r"(?m)^\$SRCDIR/verified_run\.py " + H, "scripts/verified_run.py"),
        (r"(?m)^\$SRCDIR/hook_env_wrap\.py " + H, "scripts/hook_env_wrap.py"),
        (r"(?m)^\$SRCDIR/governance_pycache\.py " + H, "scripts/governance_pycache.py"),
        (r"(?m)^\$SRCDIR/vendor/completion_claim_gate\.py " + H, "scripts/vendor/completion_claim_gate.py"),
        (r"(?m)^\$SRCDIR/vendor/harness/emit\.py " + H, "scripts/vendor/harness/emit.py"),
        (r"(?m)^\$SRCDIR/vendor/harness/gates\.py " + H, "scripts/vendor/harness/gates.py"),
        (r"(?m)^\$SRCDIR/vendor/notify_shim\.py " + H, "scripts/vendor/notify_shim.py"),
        # The vendored patch IS the "already patched" gate the installer recognises.
        (r"(?m)^GATE_PATCHED_SHA=" + H + r"$", "scripts/vendor/completion_claim_gate.py"),
    ],
    WS2: [
        (r"(?m)^(?:PINS=\")?destructive_action_guard\.py " + H, "guards/destructive_action_guard.py"),
        (r"(?m)^credential_write_guard\.py " + H, "guards/credential_write_guard.py"),
        (r"(?m)^secret_output_guard\.py " + H, "guards/secret_output_guard.py"),
        (r"(?m)^redact-secrets\.py " + H, "guards/redact-secrets.py"),
        (r"(?m)^disable_all_hooks_tripwire\.py " + H, "scripts/disable_all_hooks_tripwire.py"),
        (r"(?m)^verified_run\.py " + H, "scripts/verified_run.py"),
        (r"(?m)^hook_env_wrap\.py " + H, "scripts/hook_env_wrap.py"),
        (r"(?m)^governance_pycache\.py " + H, "scripts/governance_pycache.py"),
        (r"(?m)^stop_chain\.py " + H, "guards/_vendor/stop_chain.py"),
        (r"(?m)^text_masking\.py " + H, "guards/text_masking.py"),
    ],
}


def main(argv):
    check = "--check" in argv
    stale = 0
    for installer, rules in RULES.items():
        path = os.path.join(ROOT, installer)
        text = open(path, encoding="utf-8").read()
        new = text
        for pattern, src in rules:
            want = sha(src)
            m = re.search(pattern, new)
            if not m:
                print("MISSING pin for %s in %s" % (src, installer))
                stale += 1
                continue
            if m.group(1) != want:
                stale += 1
                print("%s %s: %s -> %s" % ("STALE" if check else "REPIN", installer, src, want[:16]))
                new = new[:m.start(1)] + want + new[m.end(1):]
        if new != text and not check:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(new)
    if check:
        print("repin-installers: %s" % ("OK" if not stale else "%d stale pin(s)" % stale))
        return 1 if stale else 0
    print("repin-installers: %d pin(s) updated" % stale)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
