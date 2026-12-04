# Design

## Context

See [proposal.md](proposal.md). `gowave-node-auto.sh` already has `require_tree_under` for recursive deletion; `gowave-cleanup.sh` does not use it. The backup script passes journal updates through `sys.argv` correctly but interpolates paths in two other calls. The harness has both value-based redaction (a registry of known sentinels) and no key-based masking in probe payloads.

## Goals / Non-Goals

**Goals.** No destructive command runs on an unresolved path. No operator value becomes code. A scan that reports "absent" has actually searched for the value. Fixtures do not leak material.

**Non-Goals.** Changing the cleanup's purpose or its confirmation flow; replacing the redaction registry.

## Decisions

1. **Cleanup guard.** `gowave-cleanup.sh` resolves each configured path with `realpath -m`, requires it to be strictly below one of the managed roots (`/opt/gowave`, `/opt/gowave-node`, `/var/lib/gowave-auto-nginx`, `/var/www/gowave-auto-nginx`, `/var/www/gowave-acme`) or equal to it, prints the resolved list, and refuses any path that escapes or resolves to `/`, `..`, or `$HOME`. Environment overrides are honoured only after that check.
2. **Arguments, not source.** Any value that came from an argument or environment is passed to `python3`/`bash` through `sys.argv`/positional parameters or the environment, with the program read from a heredoc. The backup create and prune calls are converted; the rule applies to every new call site.
3. **Serializer for payloads.** `hosts_block.py` builds its JSON with `json.dumps` on a structure; no address is concatenated into a literal.
4. **Scan coverage.** Credential scanning derives forms from the actual secret length: the raw value, base64, urlsafe-base64 and percent-encoded forms for every length, including shorter than sixteen bytes and shorter than eight characters. A scan result may say the secret was found or not found; it may not say "not applicable because short".
5. **Fixture permissions.** A fixture that writes private material creates its directory `0700` and the file `0600`, and removes both in a `finally`/`addCleanup`.
6. **Symlink-safe redaction.** `write_redacted_text` creates a sibling temporary file with `O_CREAT|O_EXCL|O_NOFOLLOW`, mode `0600`, writes, fsyncs and renames over the target.

## Risks / Trade-offs

- A stricter cleanup refuses an override an operator relied on. The message names the resolved path and the allowed roots, and the operator can move the data deliberately.
- Key-based masking can over-redact a harmless field. For a probe that is the safe direction.
- Length-independent scanning costs a few more comparisons per trace; negligible against the value of not reporting a false all-clear.
