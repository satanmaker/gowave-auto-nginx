# Design

## Context

See [proposal.md](proposal.md). This change implements requirements the harness already states; it specifies no new product behaviour, which is why it carries `skip_specs: true`. The review's findings are independent defects, but they are repaired under one rule taken from `acceptance-evidence-integrity`.

## Goals / Non-Goals

**Goals.** Every touched case measures the product and can go red. Fixtures are deterministic and isolated. Cleanup is run-scoped. Dead checks are removed rather than left looking like coverage.

**Non-Goals.** Adding new acceptance cases, changing the product, or re-baselining the suite's expected counts.

## Decisions

1. **One rule for all touched cases.** Apply `Acceptance assertions are falsifiable`: revert or delete the product branch the case pins and require the case to fail. A case that stays green is repaired in the same task.
2. **Evidence from measurement.** Any evidence field written from a constant or from the harness wrapper is replaced by the observed value (status code, parsed payload, process status) or removed.
3. **Deterministic ports.** A fixture that binds a port retries within a bounded budget and reports the attempt count; a race that fails a correct product is the defect, not the product.
4. **State per test.** Mock servers and shared fixtures reset in `setUp`/`addCleanup`; a test that depends on another test's order is rewritten to own its state.
5. **Run-scoped cleanup.** Every temporary directory is registered with the existing temp-dir tracker, every spawned process is terminated in cleanup, every lock is released in a `finally`, and no cleanup touches a sibling run's resources.
6. **Dead code is deleted.** A helper or duplicated test that no path reaches is removed with its stale docstring; a duplicated test keeps the stronger copy.
7. **Grouping is for review only.** Tasks are grouped by theme; each finding keeps its own acceptance line so a skipped item is visible rather than absorbed by the group.

## Risks / Trade-offs

- Repairing a race can change a suite's timing. The task records the new budget and the retry count.
- Deleting a duplicated test can drop an assertion the weaker copy had. Keep the stronger copy and verify the surviving assertions cover both.
- A mutation probe per touched case costs time. It is bounded to the cases this change touches, not the whole suite.
