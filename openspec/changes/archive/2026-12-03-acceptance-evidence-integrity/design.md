# Design

## Context

See [proposal.md](proposal.md). The Podman harness already requires structured evidence, sanitized diagnostics and fail-closed verdicts (`Trustworthy result and diagnostics`, `Harness ceilings never decide a product verdict`). Those requirements govern what a report may say; they do not govern whether an assertion is capable of saying anything. The review's dominant class is exactly that gap: checks whose oracle is a constant, a fixture default or the harness wrapper itself.

## Goals / Non-Goals

**Goals.** A green case means the product was measured. A redaction rule holds for credential values the registry does not know. Interruption evidence identifies the process it observed.

**Non-Goals.** Changing the product, adding a new topology, or requiring an external mutation-testing service. The falsifiability gate is local and deterministic.

## Decisions

1. **Falsifiability is a contract, not advice.** A new requirement states that an assertion must fail when the property is removed and that evidence must be a measurement. It is enforced by a mutation probe on the cases this change touches: revert the product branch the case claims to test and require the case to fail; keep the case green and the case is the defect. Where a full revert is impractical, delete the guard or the branch the case pins and require the same failure.
2. **Evidence carries its provenance.** Evidence fields must be written from a measured value — an observed status code, a parsed payload, a process status — and never from a constant that the fixture also asserts. A field that repeats a constant is replaced by the measured value or removed.
3. **Interruption is attributed by PID.** The retry starts the product in a way that yields its PID inside the container; the signal is delivered to that PID (or its process group, when the product must also cancel children); the case records the product's exit status. A wrapper exit status is not evidence. If the product traps SIGTERM and exits 0, the case fails, because the claim was that the signal terminated it.
4. **Probes never print credential values.** `scan_mihomo` keeps counts, transport families and non-secret endpoint names. Any value under a key that names a credential — `password`, `uuid`, `token`, `key`, `secret`, `auth` — is replaced before it can reach `facts`. Masking is by key, so a credential field the registry has never seen is still masked. The existing redaction registry remains the second line for values that leak through a non-credential field.
5. **The gate is cheap and local.** The mutation probe runs only for cases this change touches and for newly added cases; it is not a full-suite requirement. Its result is recorded in the case evidence so the next reviewer can see that the assertion was shown to be capable of failing.

## Risks / Trade-offs

- A mutation probe adds a few minutes per touched case. The alternative is a green suite that cannot distinguish a working product from a broken one, which the review measured.
- Key-based masking can over-mask a harmless field whose name contains `key`. That is the safe direction for a probe; the field can be renamed if its value is genuinely useful evidence.
- Some assertions cannot be mutated without a rebuild (for example a comment or documentation check). Those are exempt when the probe is inapplicable, and the exemption is recorded rather than assumed.
