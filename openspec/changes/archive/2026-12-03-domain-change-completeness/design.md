# Design

## Context

See [proposal.md](proposal.md). `cmd_domain_change` in `gowave-auto.sh` starts from a recovery snapshot, creates the bootstrap ACME vhost, issues both lineages, regenerates the stream, HTTP, Panel and decoy vhosts, records domain ownership, rewrites `PANEL_DOMAIN`/`SUB_PUBLIC_DOMAIN` in `.env` and `PANEL_LOGIN_URL` in the credentials file, restarts the Panel and verifies TLS/SNI. Nothing in that sequence writes `state.json`, Panel Host records or the compiled profile. `record_domain_ownership` writes only the `domainOwnership` key (`modules/nginx.sh`), and `user links` reads `panelDomain` from `state.json`, so the persisted answer and the served answer diverge.

## Goals / Non-Goals

**Goals.** A rename either ends with every persisted and served reference naming the new domains, or ends rolled back with a non-zero status. An interruption is recoverable. The operator sees which records changed and which were left alone.

**Non-Goals.** Renaming a remote edge node's own domain, migrating Host records this installation does not own, changing the ACME flow or the Admin API contract.

## Decisions

1. **One new requirement, not a rewrite of the existing one.** `Atomic Domain Reconfiguration with Rollback` already owns DNS preflight, certificate issuance, vhost deployment and rollback; rewriting it here would restate that scope and risk dropping the `--expand`/SAN clauses. The persisted-identity rule is separately observable, so it is added as its own requirement and the existing one stays untouched.
2. **Write order and interruption.** Prepare the existing recovery snapshot, then write Panel-side records (Hosts, profile), then `state.json`, then read all of them back. Register the previous and target identity in the existing transaction journal before the first Panel write so a SIGKILL is visible to `recover`: the journal names what was attempted, and recovery either finishes the remaining writes idempotently or restores the previous identity. A rename must never end with new certificates and old persisted identity and no journal entry.
3. **Which node entries follow the rename.** Only entries whose persisted `realityDomain` equals the previous REALITY domain of this host. Remote edges keep their own domains and are listed in the output, not rewritten.
4. **Host records fail closed.** Every Host record owned by this installation and pointing at the old Panel or REALITY domain is updated. If another record already claims the target address or remark, the rename refuses and rolls back instead of creating a second indistinguishable record.
5. **Read-back is the success gate.** After writing, the command reloads `state.json`, re-reads Hosts and the compiled profile from the Panel API, and derives the subscription base from the new state. `Domain change completed and verified successfully` is printed only when all of them agree; otherwise the existing rollback runs and the command exits non-zero.
6. **Rollback covers the new writes.** The snapshot taken before the change already carries the credentials file and the NGINX/ACME trees; it must also carry the identity fields and the Host payloads that this command may rewrite, so rollback restores them rather than only reverting files.

## Risks / Trade-offs

- A Panel API that accepts a PATCH but returns a stale read makes read-back disagree; that is treated as failure, not as success. The cost is a refused rename, which is the safe direction.
- Remote edges that intentionally share the Panel's domain today are not rewritten; the output names them so the operator can rename them explicitly.
- Journal-driven completion adds one recovery branch. It is bounded: the journal names the target identity, and the writes are idempotent PATCHes.

## Migration Plan

Ship the identity rewrite and its read-back together with the rollback extension. Existing installations gain the behaviour on the next domain change; no backfill is needed because `state.json` already holds the current identity.
