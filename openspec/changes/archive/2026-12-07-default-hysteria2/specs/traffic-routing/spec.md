# Spec Delta

## ADDED Requirements

### Requirement: Hysteria2 uses the node primary TLS identity
Xray supervised by GoWave Node SHALL terminate Hysteria2 QUIC/TLS on public UDP/443 using the owning node's selected primary certificate lineage. TCP/443 routing SHALL remain unchanged. Vision SHALL NOT be a dependency. The UDP listener SHALL NOT forward unauthenticated requests to the Panel, subscription API or other internal services.

#### Scenario: Each traffic node serves its own primary identity without Vision
- **GIVEN** a new All-in-One or Worker without Vision
- **WHEN** a client connects to that node's primary public name over Hysteria2
- **THEN** the local node presents the certificate selected for the primary Panel hostname, or the Worker presents the certificate selected for its own public transport hostname. The client verifies the chain and hostname, including when the owned lineage has a suffix. No Vision certificate or new hostname is needed.

#### Scenario: Subjects outside the advertised name are refused
- **WHEN** a QUIC client supplies unknown SNI, or the advertised hostname does not match the served certificate
- **THEN** the listener or validating client rejects the connection; no administrative or subscription response is served by that UDP listener.

#### Scenario: Primary renewal is visible to an external QUIC client
- **WHEN** the selected primary certificate is renewed through the established ACME lifecycle
- **THEN** a fresh external QUIC connection sees the renewed certificate within one hour of successful deployment plus probe allowance and still transfers traffic with hostname and chain verification enabled. Renewal requires no Node restart and the same hostname's existing TCP routes keep serving. The result is not inferred solely from an NGINX reload or a file change.
