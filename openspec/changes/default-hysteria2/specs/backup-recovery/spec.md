# Spec Delta

## ADDED Requirements

### Requirement: Restore preserves the archived Hysteria2 state
Format v1 backup and restore SHALL preserve managed Hysteria2 state within each supported scope. Any Hysteria2-specific archive member SHALL be optional for legacy archives. Restore SHALL NOT infer Hysteria2 from the defaults for newly provisioned nodes or accept inconsistent Hysteria2 state as successful recovery.

#### Scenario: An enabled deployment is restored
- **WHEN** the supported Panel and applicable Node restore scopes are restored to their intended deployment
- **THEN** the restored profile, Host, squad and Node associations retain the recorded Hysteria2 identity; the owning node uses its selected primary certificate and owned UDP rule and accepts a validated client connection. No private key is made more broadly readable.

#### Scenario: A legacy archive without Hysteria2 remains valid
- **WHEN** an otherwise valid Format v1 archive has no Hysteria2 state
- **THEN** it passes archive preflight and restores without creating a Hysteria2 endpoint or UDP allowance from the current installer defaults. Restore remains limited to resources owned by its scope.
