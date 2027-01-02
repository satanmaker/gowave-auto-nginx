# Flowcharts in Skills

Part of superpowers:writing-skills.

## Flowchart Usage

```dot
digraph when_flowchart {
    "Need to show information?" [shape=diamond];
    "Decision where I might go wrong?" [shape=diamond];
    "Use markdown" [shape=box];
    "Small inline flowchart" [shape=box];

    "Need to show information?" -> "Decision where I might go wrong?" [label="yes"];
    "Decision where I might go wrong?" -> "Small inline flowchart" [label="yes"];
    "Decision where I might go wrong?" -> "Use markdown" [label="no"];
}
```

**Use flowcharts ONLY for:**
- Non-obvious decision points
- Process loops where you might stop too early
- "When to use A vs B" decisions

**Never use flowcharts for:**
- Reference material → Tables, lists
- Code examples → Markdown blocks
- Linear instructions → Numbered lists
- Labels without semantic meaning (step1, helper2)

See `graphviz-conventions.dot` in this directory for graphviz style rules.

**Visualizing for your human partner:** From the writing-skills directory, use a fresh temporary copy of the target skill outside the checkout. Set `SKILL_COPY` to that copy's absolute path. The renderer writes `diagrams/` there. Keep requested output outside the managed catalog and release the temporary copy after handoff, including on failure.
```bash
node ./render-graphs.js "${SKILL_COPY:?}"           # Each diagram separately
node ./render-graphs.js "${SKILL_COPY:?}" --combine # All diagrams in one SVG
```
