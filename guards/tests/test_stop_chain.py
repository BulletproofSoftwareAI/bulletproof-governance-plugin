#!/usr/bin/env python3
"""Tests for stop_chain.own_block_in_chain (OI-18).

The walk decides whether a gate's one-block-per-chain budget is already spent.
Get it wrong toward True and a gate misses a nag; wrong toward False and a
non-idempotent gate (e.g. one that mirrors specs to a notes vault) blocks forever. Both directions
are covered here.

Run: python3 guards/tests/test_stop_chain.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_vendor"))  # vendored copy
from stop_chain import is_stop_feedback, own_block_in_chain  # noqa: E402

FAILURES = []

MINE = ["DEAD END. You are ending the turn"]
THEIRS = "COMPLETION CLAIM BLOCKED. Verifier (gemma4:26b-32k) verdict: FAIL"


def user(text):
    return {"type": "user", "message": {"role": "user", "content": text}}


def feedback(text):
    """The harness's injected shape: bare string, isMeta, 'Stop hook feedback:'."""
    return {"type": "user", "isMeta": True,
            "message": {"role": "user", "content": f"Stop hook feedback:\n{text}"}}


def tool_result():
    return {"type": "user",
            "message": {"role": "user",
                        "content": [{"type": "tool_result", "content": "ok"}]}}


def assistant(text="ok"):
    return {"type": "assistant",
            "message": {"role": "assistant",
                        "content": [{"type": "text", "text": text}]}}


def check(name, entries, sigs, expect):
    try:
        got = own_block_in_chain(entries, sigs)
    except Exception as exc:  # noqa: BLE001
        FAILURES.append(f"{name}: raised {exc!r}")
        print(f"  ERROR {name}: {exc!r}")
        return
    if got != expect:
        FAILURES.append(f"{name}: expected {expect}, got {got}")
        print(f"  FAIL  {name}: expected {expect}, got {got}")
    else:
        print(f"  ok    {name} -> {got}")


def main():
    # 1. Nothing blocked yet: our budget is untouched.
    check("clean chain, no feedback at all",
          [user("do it"), assistant()], MINE, False)

    # 2. THE OI-18 CASE. A sibling blocked; that is not our budget.
    check("a DIFFERENT gate's block does not spend ours",
          [user("do it"), assistant(), feedback(THEIRS), assistant()],
          MINE, False)

    # 3. Our own block: spent, must never fire twice.
    check("our own block spends the budget",
          [user("do it"), assistant(), feedback(MINE[0] + " ... rest"), assistant()],
          MINE, True)

    # 4. The walk STOPS at a genuine user message. An older chain's block of
    #    ours must not silence this chain.
    check("our signature before the last real user message does not count",
          [user("first"), feedback(MINE[0]), assistant(),
           user("second"), feedback(THEIRS), assistant()],
          MINE, False)

    # 5. Both gates fired in one chain: ours is still spent, whatever order.
    check("ours plus a sibling, ours first",
          [user("do it"), feedback(MINE[0]), assistant(),
           feedback(THEIRS), assistant()],
          MINE, True)
    check("ours plus a sibling, sibling first",
          [user("do it"), feedback(THEIRS), assistant(),
           feedback(MINE[0]), assistant()],
          MINE, True)

    # 6. tool_result carriers are not turn boundaries -- they must not end the
    #    walk early and hide our own block behind them.
    check("tool_result carriers do not end the walk",
          [user("do it"), feedback(MINE[0]), assistant(), tool_result(),
           assistant(), tool_result()],
          MINE, True)

    # 7. Multi-signature gates (the completion gate has two block shapes).
    two = ["verdict: FAIL", "PRE-REGISTERED GATE NOT MET"]
    check("second signature of a multi-shape gate matches",
          [user("do it"), feedback("PRE-REGISTERED GATE NOT MET — test X"), assistant()],
          two, True)
    check("multi-shape gate not matched by a sibling",
          [user("do it"), feedback(MINE[0]), assistant()], two, False)

    # 8. Degenerate inputs must not raise -- these run on every turn.
    check("empty entries", [], MINE, False)
    check("no signatures given", [feedback(MINE[0])], [], False)
    check("malformed entries are skipped",
          [None, "junk", 42, feedback(MINE[0])], MINE, True)
    check("user message with list content and no text blocks",
          [{"type": "user", "message": {"role": "user", "content": []}}], MINE, False)

    # 9. is_stop_feedback itself.
    for name, entry, expect in [
        ("feedback entry", feedback(THEIRS), True),
        ("ordinary user message", user("hello"), False),
        ("assistant message", assistant("Stop hook feedback: quoted"), False),
        ("tool_result carrier", tool_result(), False),
        ("malformed", None, False),
    ]:
        try:
            got = is_stop_feedback(entry)
        except Exception as exc:  # noqa: BLE001
            FAILURES.append(f"is_stop_feedback/{name}: raised {exc!r}")
            print(f"  ERROR is_stop_feedback/{name}: {exc!r}")
            continue
        if got != expect:
            FAILURES.append(f"is_stop_feedback/{name}: expected {expect}, got {got}")
            print(f"  FAIL  is_stop_feedback/{name}: expected {expect}, got {got}")
        else:
            print(f"  ok    is_stop_feedback/{name} -> {got}")

    if FAILURES:
        print(f"\n{len(FAILURES)} FAILURE(S):")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print("\nAll cases passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
