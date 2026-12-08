# Spec Delta

## MODIFIED Requirements

### Requirement: UDP ingress belongs only to provisioned Hysteria2 nodes
Managed firewall policy SHALL admit the Hysteria2 UDP port, 8443 by default and never 443, on each enabled address family for a node whose installation provisions Hysteria2. It SHALL NOT create this allowance on Panel-only or during binary-only updates. The allowance SHALL use the existing transactional role policy without widening Node API or SSH access.

#### Scenario: Role policy applies before the new listener starts
- **WHEN** a new All-in-One or Worker provisions Hysteria2
- **THEN** the role policy is applied and verified before Node startup; the dedicated UDP port is admitted on the intended families, and the previous TCP and Node API isolation rules are unchanged.

#### Scenario: Firewall failure leaves no new endpoint
- **WHEN** policy or effective enforcement cannot be verified
- **THEN** installation fails without publishing Hysteria2, and any changed firewall configuration and activation state are restored and verified.
