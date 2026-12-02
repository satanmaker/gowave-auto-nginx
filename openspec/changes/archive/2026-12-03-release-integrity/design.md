# Design

## Context

See [proposal.md](proposal.md). `modules/node.sh` has two install paths: a pinned fetch with digest verification and a floating `main` fetch executed as-is, with the pinned requirement defaulting to `0`. `tools/prepare_release.py` writes a `tar.gz` from the working tree. `tools/pre_push_e2e.py` runs the acceptance gate before push.

## Goals / Non-Goals

**Goals.** What ships is what was reviewed, and the operator can prove it. A reproducible archive is actually reproducible. A failure is reported with the status it is.

**Non-Goals.** Publishing to a registry, signing the archive with a new key, or changing the upstream installer's contents.

## Decisions

1. **Digest verification is the default; the floating fetch is opt-in.** The manager fetches the pinned installer, verifies its SHA-256 against the authoritative pin and only then executes it. A missing or mismatched pin fails the install. `GOWAVE_NODE_ALLOW_FLOATING_INSTALLER=1` is the explicit opt-out, prints a warning naming the mutable branch, and is never set by the manager. This is a deliberate behaviour change: an installation without network access to the pin fails loudly instead of silently executing an unverified script.
2. **One pin.** The installer commit and digest live in one table consumed by both the manager and the harness; the duplicate constant is removed and a test asserts the two readers agree.
3. **Release binding.** `prepare_release.py` refuses when the working tree is dirty, resolves the requested commit, exports the tree at that commit into a temporary directory, builds from there, and records the commit and tree id in the archive name and sidecar.
4. **Reproducibility.** Set `SOURCE_DATE_EPOCH` to the commit time when unset, normalise member `mtime`, `uid/gid`, `uname/gname`, sort names, and write gzip with `mtime=0`. Two builds of one commit produce identical SHA-256; a test builds twice and compares.
5. **Status fidelity.** A prerequisite failure is `INCOMPLETE` in both the exit code and the artifact; a verification failure names the case and fails the run. No bare `except` may convert a verification error into a skipped case.
6. **Dirty gate.** The pre-push gate runs against the commit that would be pushed and refuses a dirty worktree, naming the modified paths.

## Risks / Trade-offs

- The default pin can block an install when the pin host is unreachable. That is the intended trade: an unverified root script is worse than a failed install.
- Reproducibility requires normalising metadata; an archive built by an older tool remains valid but is not claimed reproducible.
- Refusing a dirty worktree slows a quick local gate run. `--allow-dirty` exists for local experiments and records the override in the run artifact.
