# Design

## Context

`gowave-auto.sh` calls `verify_renewal_dry_run` from `modules/nginx.sh` after reloading the production NGINX configuration. The Worker runs its own copy inside the `RUNNER_FUNCS` SSH payload in `gowave-node-auto.sh`. Each Certbot invocation receives one selected live lineage, including its suffix if an existing lineage was adopted. The same extra arguments currently carry issuance endpoint settings to verification. Certbot applies its non-interactive random sleep once per invocation; the sleep is not part of HTTP-01 validation.

## Goals / Non-Goals

**Goals:** Remove only the artificial wait; retain real ACME verification through the recorded authenticator and the live HTTP-01 webroot, on both roles.

**Non-Goals:** Parallel Certbot against one store, changes to certificate count or ownership, fleet scheduling, new retry policy, fixed end-to-end time targets, or deploy-hook execution as part of the dry run.

## Decisions

1. Pass `--no-random-sleep-on-renew` on the named installation-time `renew --dry-run` command in both helper copies. Do not write it into Certbot configuration, renewal files, issuance calls or a systemd unit. An unscoped `renew --dry-run` would include certificates managed by other software; parallel Certbot processes on one host would contend for its locks.
2. Separate dry-run endpoint selection from issuance arguments at the verification boundary. Use the fixed Let's Encrypt staging endpoint for public ACME and keep the existing validated Pebble endpoint and pinned CA path in fixture mode. Do not forward arbitrary issuance arguments or change the saved renewal endpoint. Certbot's `--server` can override its dry-run default, so dropping the delay alone does not enforce this boundary.
3. Keep the existing per-lineage loops after production NGINX reload, fail on the same nonzero result, and preserve rollback handling. Do not add `--run-deploy-hooks`: the dry run proves ACME validation, not activation of a newly renewed certificate. The scheduled deployment hook remains covered independently.

## Risks / Trade-offs

- External DNS and CA latency remain variable. Compare only the renewal stage in equivalent before/after runs and show that the random-delay log entry disappeared while the expected ACME challenges still ran. Do not infer the gain from the total suite time.
- A test of only the Panel helper can miss the Worker copy. Capture actual Certbot arguments from local invocation and the rendered SSH payload, distinguishing every named dry run from every issuance call. Cover default and explicit production issuance, as well as pinned Pebble with its CA trust. Keep separate real-Pebble evidence that ACME still runs and that a challenge failure during the dry run itself fails installation; a post-install renewal failure does not prove that boundary.
- Faster dry runs remove idle time, not production order limits. Fleet rollout and certificate consolidation remain separate work.

## Migration Plan

No host migration, reissue or timer edit. The behavior applies on subsequent installs that reach the TLS bootstrap check. Reverting the installer change restores the prior check behavior without converting certificate files or renewal schedules.
