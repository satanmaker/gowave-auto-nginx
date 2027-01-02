# Handling a Report That Isn't DONE

Part of superpowers:subagent-driven-development.

**DONE_WITH_CONCERNS:** The implementer completed the work but flagged doubts. Read the concerns before proceeding. If the concerns are about correctness or scope, address them before review. If they're observations (e.g., "this file is getting large"), note them and proceed to review. Neither DONE status is approval.

**NEEDS_CONTEXT:** Provide the missing OpenSpec references or role constraints to the same worker. Confirm its identity and task/copy ledger first. Do not send parent history, sensitive data or raw logs.

**BLOCKED:** The implementer cannot complete the task. Assess the blocker:
1. If context is missing, supply it without expanding the write set.
2. If more capability is required, check actual model availability and confirm the previous worker is no longer active before handing over the same evidence and attempt record.
3. If the task is too large, clarify its boundaries against `tasks.md`. Scope changes require agreement in OpenSpec, not a replacement plan.
4. If a cause recurs after repair, stop with both observations. No reassignment to retry the same failure.

**Never** ignore an escalation. Record the result, evidence gaps and cleanup ownership in the task/copy ledger. Keep dependencies blocked. Without delegation follow `openspec-apply-change` sequentially for permitted work; stop at mandatory independent review until external reviewers are available.
