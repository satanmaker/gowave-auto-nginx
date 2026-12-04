# Lifecycle management delta

## ADDED Requirements

### Requirement: Domain change rewrites every persisted reference before reporting success

A panel or REALITY domain change SHALL rewrite the deployment's persisted identity — `state.json` domains, node entries bound to the renamed REALITY domain, owned Panel Host records and the compiled profile — and SHALL print success only after reading them back. An interrupted rename SHALL be completed or rolled back by recovery, never left silently partial.

#### Scenario: Successful rename updates subscriptions and links

- **GIVEN** an installed All-in-One host whose `state.json` records `panelDomain=old.example.com` and `realityDomain=oldcam.example.com`
- **WHEN** `gowave-auto.sh domain-change new.example.com newcam.example.com` completes
- **THEN** `state.json` records the new panel and REALITY domains, owned Host records and the compiled profile name the new domains, and `gowave-auto.sh user links` prints subscription links for `new.example.com`

#### Scenario: A dependent record that cannot be rewritten aborts the rename

- **GIVEN** a rename whose Panel API accepts certificates and vhosts but cannot update a Host record or the compiled profile
- **WHEN** the command finishes its writes
- **THEN** it exits non-zero without printing `Domain change completed and verified successfully`, and the rollback restores the previous domains in NGINX, `.env`, `state.json`, the Host records and the profile

#### Scenario: An interrupted rename is not silently partial

- **GIVEN** a rename interrupted after certificates were issued but before every persisted reference was written
- **WHEN** recovery or the next manager invocation inspects the transaction journal
- **THEN** it either completes the remaining identity writes idempotently or restores the previous identity, and in both cases reports what it did

#### Scenario: Remote edges keep their own domains

- **GIVEN** a Panel host with a remote edge node whose own REALITY domain differs from the Panel host's
- **WHEN** the Panel host's domains are renamed
- **THEN** that edge node's persisted domain is unchanged and the command output names it as left untouched
