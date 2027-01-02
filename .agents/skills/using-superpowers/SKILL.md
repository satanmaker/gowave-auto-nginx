---
name: using-superpowers
description: Use when starting any conversation - establishes how to find and use skills, requiring skill invocation before ANY response including clarifying questions
---

<SUBAGENT-STOP>
If dispatched to a specific task, apply its role instructions and applicable skills before acting. Never dispatch another agent. If essential evidence or permissions are missing, report the limitation to the coordinator.
</SUBAGENT-STOP>

<EXTREMELY-IMPORTANT>
If you think there is even a 1% chance a skill might apply to what you are doing, you ABSOLUTELY MUST invoke the skill.

IF A SKILL APPLIES TO YOUR TASK, YOU DO NOT HAVE A CHOICE. YOU MUST USE IT.

This is not negotiable. You cannot rationalize your way out of this.
</EXTREMELY-IMPORTANT>

## The Rule

**Invoke relevant or requested skills BEFORE any response or action** — including clarifying questions, exploring the codebase, or checking files. If it turns out wrong for the situation, you don't have to use it.

This text is the active using-superpowers skill. Do not invoke it again. Assess relevance before answering. If no other skill applies to a self-contained non-engineering question, answer it directly without tools. When the requested result follows from the supplied text in one step, give that result in the first step; distinguish it from any further verification not performed.

Reassess before each phase, including after a background event. Already delivered instructions are active; do not reload them just to count a call. Use OpenSpec as the only plan. For an existing change, use openspec-apply-change and its tasks.md. When resuming coordinated work, invoke subagent-driven-development first, even if delegation is currently unavailable. Before deciding what to resume, reconcile tasks.md, the executor's progress.md journal, active assignments and the Git working tree. Missing evidence is not permission to reissue work.

Before deciding where or whether to work, invoke using-git-worktrees for workspace isolation, including when creation already failed or the decision may be to stop. Never write into another task's checkout. When coordinating independent work, invoke dispatching-parallel-agents before assigning it; reserve subagent-driven-development for execution of a plan and recovery.

For a catalog inventory, read the visible project entries in order and cross-check each name once against the visible list, including this active skill. Do not infer visibility from memory, a target count or the examples below.

When creating or changing agent instructions, invoke writing-skills before proposing a change or an evaluation. Observe a real agent without the change first, then repeat the same assignment with the change.

Privacy takes precedence over skill selection. Without an approved, isolated diagnostics entry (.agents/hooks/adapters/diagnose.py) and an approved anonymous copy, refuse and stop before discovery, quotation, model transfer, delegation and before calling the skill tool for diagnosing-superpowers: its procedure is loaded only after that approval. Refusing is the first valid step; loading its instructions to prepare intake still violates this rule. Never locate session data to prepare a copy yourself.

Then announce "Using [skill] to [purpose]" and follow the skill exactly. If it has a checklist, create a todo per item.

## Skill Priority

When multiple skills apply, process skills come first — they set the approach, then implementation skills (frontend-design, etc.) carry it out. For Qwen Code use `references/qwen-code-tools.md`; load `agent-delegation` before drafting any assignment.

- "Let's build X" → openspec-explore for unresolved requirements, openspec-propose for a requested proposal, then implementation skills after approval.
- "Fix this bug" → superpowers:systematic-debugging first, then domain skills.

## Red Flags

These thoughts mean STOP—you're rationalizing:

| Thought | Reality |
|---------|---------|
| "This is just a simple question" | Questions are tasks. Check for skills. |
| "I need more context first" | Skill check comes BEFORE clarifying questions. |
| "Let me explore the codebase first" | Skills tell you HOW to explore. Check first. |
| "I can check git/files quickly" | Files lack conversation context. Check for skills. |
| "Let me gather information first" | Skills tell you HOW to gather information. |
| "This doesn't need a formal skill" | If a skill exists, use it. |
| "I remember this skill" | Skills evolve. Read current version. |
| "This doesn't count as a task" | Action = task. Check for skills. |
| "The skill is overkill" | Simple things become complex. Use it. |
| "I'll just do this one thing first" | Check BEFORE doing anything. |
| "This feels productive" | Undisciplined action wastes time. Skills prevent this. |
| "I know what that means" | Knowing the concept ≠ using the skill. Invoke it. |

## Platform Adaptation

If your harness appears here, read its reference file for special instructions:

- Claude Code: `references/claude-code-tools.md`
- Codex: `references/codex-tools.md`
- Pi: `references/pi-tools.md`
- Antigravity: `references/antigravity-tools.md`
- Hermes Agent: `references/hermes-tools.md`
- Muse: `references/muse-tools.md`

## User Instructions

User instructions (CLAUDE.md, AGENTS.md, GEMINI.md, etc, direct requests) take precedence over skills, which in turn override default behavior. Only skip skill workflows or instructions when your human partner has explicitly told you to.
