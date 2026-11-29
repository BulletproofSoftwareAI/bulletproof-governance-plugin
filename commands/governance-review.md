---
name: governance-review
description: Review pending governance items — confidential memory writes awaiting approval
user_invocable: true
---

# /governance-review — Pending Approval Queue

You are reviewing memory writes that were classified as **confidential** and tagged with `gov_approval_status: "pending_review"`.

## Steps

1. **Load governance singletons:**
   ```python
   import os, sys
   sys.path.insert(0, os.environ.get("GOVERNANCE_PLUGIN_ROOT") or "${CLAUDE_PLUGIN_ROOT}")
   # Read the same per-user data dir the hooks write (Claude Code fills in both paths).
   if not "${CLAUDE_PLUGIN_DATA}".startswith("$"):
       os.environ.setdefault("GOVERNANCE_DATA_DIR", "${CLAUDE_PLUGIN_DATA}")
   from governance.lib.singletons import get_audit_bus
   ```

2. **Query audit bus for pending items:**
   ```python
   bus = get_audit_bus()
   pending = bus.query({"event_type": "human_gate", "outcome": "escalate"}, limit=50)
   ```
   This returns every escalated `human_gate`: confidential memory writes and the
   policy engine's own human gates alike. Show each event's `detail` so the two can be
   told apart.

3. **For each pending event, display:**
   - Agent ID and manifest ID
   - Content classification
   - Gate reason
   - Timestamp
   - Event detail (truncated to 200 chars)

4. **For each item, ask the user:**
   - **Approve**: Update the memory's metadata `gov_approval_status` to `"approved"` via `memory_store` (`mcp__bulletproof-memory__memory_store` or `mcp__claude-memory__memory_store`, depending on how the memory server is registered)
   - **Deny**: Remove the memory from Qdrant via the memory plugin's purge capability
   - **Skip**: Move to next item

5. **Concurrency guard:** Before processing each item, verify the event hasn't already been processed by checking for a subsequent `POLICY_CHECK` event with the same `event_id` reference.

6. **Summary:** After processing all items, display:
   - Items approved
   - Items denied
   - Items skipped
   - Remaining pending count

## If no pending items:
Report: "No pending governance reviews. All clear."
