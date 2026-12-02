# Spec Delta

## MODIFIED Requirements

### Requirement: Durable secret-free deployment draft
The interactive flow SHALL persist accepted non-secret answers and reviewed plan revisions atomically with restrictive permissions. Restart and correctable preflight errors SHALL offer continuation or targeted correction without recollecting unrelated answers. Passwords, tokens, private keys and temporary SSH access SHALL NOT be retained in the draft. A plan draft SHALL hold topology, hosts and domains only: node display names are asked during onboarding and SHALL NOT be persisted with the plan.

#### Scenario: Restart during collection
- **WHEN** the process stops after accepting the second remote node's domain
- **THEN** a new invocation offers the saved draft, restores accepted non-secret answers after operator selection and asks again for any needed credentials.

#### Scenario: Correctable plan failure
- **WHEN** domain, name, DNS or certificate-budget validation fails before execution
- **THEN** the offending field and reason are shown, correction preserves other answers and dependent checks rerun before review.

#### Scenario: Abandon draft
- **WHEN** the operator selects a new plan instead of continuing
- **THEN** abandoning the draft does not uninstall, compensate or rerun any completed deployment operation.

#### Scenario: Saved plan carries no display names
- **WHEN** the operator reviews and saves a plan for several nodes
- **THEN** the stored draft holds their topology, hosts and domains, and no node display name appears in it.
