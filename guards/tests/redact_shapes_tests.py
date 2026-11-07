#!/usr/bin/env python3
"""Regression suite for the SHAPES layer of redact-secrets.py.

A key outside every registered .env file (in a notes file, say) is caught only by
its shape, so SHAPES must cover vendor-prefixed key formats (Anthropic sk-ant-...,
ElevenLabs, Gamma, Google AIza and AQ., ...), not just generic hex.

Every fake below is built at runtime from repeated characters, so no real-looking
secret is stored in this file. The run uses an empty temp dir as cwd and HOME so
the LITERALS layer has nothing to harvest: a pass here is the SHAPES layer alone.

REDACTOR=<path> tests a candidate copy before it is installed.
"""
import os
import subprocess
import sys
import tempfile

REDACTOR = os.environ.get("REDACTOR") or os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "redact-secrets.py")

A = "A1b2" * 30  # mixed-case alnum filler
H = "0a1b" * 20  # lowercase hex filler

# (label, text, must_be_masked)
CASES = [
    ("anthropic api03 108 chars",  "sk-ant-api03-" + (A + "-_")[:95],          True),
    ("anthropic short",            "sk-ant-api03-" + A[:40],                   True),
    ("anthropic oauth token",      "sk-ant-oat01-" + A[:80],                   True),
    ("openai project key",         "sk-proj-" + A[:60] + "_" + A[:20],         True),
    ("openai service account",     "sk-svcacct-" + A[:60],                     True),
    ("openai legacy",              "sk-" + A[:48],                             True),
    ("gamma",                      "sk-gamma-" + A[:42],                       True),
    ("elevenlabs",                 "sk_" + H[:48],                             True),
    ("google api key",             "AIza" + (A + "-_")[:35],                   True),
    # AI Studio also issues AQ.-prefixed keys; the AIza shape misses them.
    ("google api key, AQ. format", "AQ." + (A + "-_")[:50],                    True),
    ("AQ. key in an env line",     "GEMINI_API_KEY=AQ." + A[:50],              True),
    ("google oauth client secret", "GOCSPX-" + A[:28],                         True),
    ("github fine-grained pat",    "github_pat_" + (A + "_")[:82],             True),
    ("stripe live secret",         "sk_live_" + A[:40],                        True),
    ("in a key: value line",       "Claude: sk-ant-api03-" + A[:90],           True),
    ("in a url",                   "https://x.test/v1?key=AIza" + A[:35],      True),
    # must stay untouched
    ("git sha",                    H[:40],                                     False),
    ("prose with sk-",             "the sk-learn library and risk-free",       False),
    ("short sk- id",               "sk-1234",                                  False),
    ("model name",                 "gemini-3.5-flash-lite",                    False),
    ("uuid",                       "669b9fa5-4ffc-4a45-81f5-9d22fbcc2b71",     False),
    ("AIza too short",             "AIza" + A[:10],                            False),
    ("AQ. too short",              "AQ." + A[:20],                             False),
    ("prose AQ.",                  "Quality AQ. Next sentence starts here.",   False),
]


def redact(text, cwd):
    env = {"HOME": cwd, "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"}
    r = subprocess.run([sys.executable, "-I", REDACTOR], input=text.encode(), capture_output=True,
                       cwd=cwd, env=env, timeout=10)
    return r.stdout.decode()


def main():
    fails = 0
    with tempfile.TemporaryDirectory() as cwd:
        for label, text, masked in CASES:
            out = redact(text, cwd)
            ok = (text not in out and "<redacted:" in out) if masked else (out == text)
            fails += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {label}{'' if ok else ' (expected ' + ('masked' if masked else 'unchanged') + ')'}")
    print(f"{len(CASES) - fails}/{len(CASES)} passed ({REDACTOR})")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
