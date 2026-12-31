# bulletproof-governance-plugin 0.8.0: system overview

This page describes bulletproof-governance-plugin 0.8.0, released 2026-12-29. The [README](../README.md),
[`SECURITY.md`](../SECURITY.md) and [`docs/`](../docs/) are the reference; where they differ from this page, they are right.

## What it is

A plugin for Claude Code that looks at each tool call before it runs. It can refuse the call, ask a person first, or let it
through, and it writes down what happened. It consists of hooks, a policy engine, an audit trail and three commands.

It protects against accidents. It is not a sandbox: not every way to do something harmful in a shell is recognized.

## What runs after the install

| Part | Looks at | What it does |
|---|---|---|
| Approval gate | outbound sends: publishing, mail, calendar invites | refuses until a person has approved exactly this content |
| Policy check | every tool | checks the agent's manifest, the allowed hosts and the limits for delegation |
| Destructive-action guard | every tool | stops irreversible actions until you confirm |
| Secret-output guard | `Bash`, `Monitor` | sends the output of commands that touch secrets through a redactor |
| Credential-write guard | file writes, `memory_store` | stops a real-looking credential in such a write; `Bash` is not covered |
| Self-kill guard | `Bash` | stops `kill` or `pkill` aimed at the Claude Code session |
| Audit recorder | every step | writes a record, and never blocks |

Each of the four guards has its own switch in `~/.claude/governance/guards.json`. Edit that file by hand: the session's own
attempts to change it are refused.

## When something breaks

| Part | Without its needs |
|---|---|
| Approval gate | refuses publishing, web requests and every MCP tool, mail and calendar among them; shell commands pass |
| Secret-output guard | refuses when its redactor is missing |
| Policy check | lets the call through and says so once per session when it finds no Python |
| Guards | let the call through when there is no Python 3.9 or later |

## The approval

The person who approves is asked outside the session: through Telegram, or in a local web page run by another account.
When both are set up, both are asked and the first decision counts. The approval belongs to the hash of the content,
so changed content needs a new one. With no approver set up, publishing, mail and calendar sends are refused.

Other outbound calls, such as a push or a deploy, are only recorded. With `CLAUDE_DATA_CLASSIFICATION_GATE=1` they
wait for a person too.

## The audit trail

Records go into a SQLite file, `audit.db`. Each record carries the hash of the one before it, and the database refuses edits.
`scripts/governance-audit verify` names the first broken link. `governance-audit export` writes one session as JSONL or
Markdown.

Since 0.7.0 `governance-audit init-token` makes a key for writing to the trail. With the setting
`GOVERNANCE_AUDIT_REQUIRE_TOKEN` on, records without the key are refused. This does not hold back another process of the
same user.

**Uninstalling deletes the trail.** Claude Code removes the plugin's data directory without a word. Use
`claude plugin uninstall --keep-data governance@<marketplace>`, or set `GOVERNANCE_DATA_DIR` to a folder outside it
before the first session.

## What you can add

- **Change-impact gate.** Refuses risky changes, such as to keys, hooks, scheduled jobs or the firewall, until a ledger
  says what depends on them. It has its own installer.
- **More guards.** For example the install gate, or the gates against open-ended questions and dead ends. You register them one
  at a time. The list is in [`guards/README.md`](../guards/README.md).
- **Suppression guard.** A command for CI. It refuses a change that switches off a check or skips a test.
- **Root-owned policy.** With `GOVERNANCE_POLICY_DIR`, policies come only from a folder that belongs to root.
- **Hardened mode, macOS only.** The gates run from root-owned copies, so the session cannot change them.

## bulletproof-core

Since 0.8.0 the four armed guards, two optional ones (the install gate and the session-collision guard), the approval
gate and the policy engine decide with the shared library `bulletproof-core`, of which the plugin carries a copy. The decisions are meant to be the same as before. When the
library cannot be loaded, the hook's own code decides.

## Commands

| Command | Shows |
|---|---|
| `/governance-status` | health, the audit trail, waiting reviews |
| `/governance-audit` | records, by agent, type or result |
| `/governance-review` | confidential memory writes that wait for a person |

## Install

```
claude plugin marketplace add BulletproofSoftwareAI/bulletproof-marketplace
claude plugin install governance@bulletproof
```

The hooks need Python 3.9 or later. The Python package itself, for the services and the optional parts, needs 3.11.

## Known limits

- With a plugin-only install, the session can rewrite the approver's configuration. Only the root-owned file closes this.
- A file that is replaced between the approval and the send is not noticed.
- The guards read the text of a command. A command that hides what it does can pass.
- The hard stop for third-party data is off until you set `CLAUDE_DATA_CLASSIFICATION_GATE=1`.
