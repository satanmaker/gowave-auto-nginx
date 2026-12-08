# Spec Delta

## ADDED Requirements

### Requirement: Resolver package preparation preserves working DNS
Master and Worker SHALL preserve recoverable DNS state before a prerequisite can change it. After the package transition, each host SHALL verify working system resolution or restore and verify the prior resolver path before attempting any subsequent DNS-dependent install step. Unverified recovery SHALL stop the install with a resolver-specific diagnostic.

#### Scenario: Clean Debian resolver transition
- **GIVEN** working DNS through a provider-supplied resolver file and no `systemd-resolved` package
- **WHEN** package setup redirects system resolution to a nonfunctional stub
- **THEN** the installer verifies a working replacement or restores the previous resolver path before it fetches the NGINX signing key or repository metadata.

#### Scenario: Resolver policy remains authoritative
- **WHEN** strict DoT is disabled, best-effort, or required on either role
- **THEN** resolver package setup does not bypass that policy, and the installer reports restoration separately from enabling strict DoT.
