# Spec Delta

## MODIFIED Requirements

### Requirement: Domain questions explain role and observable routing
The wizard SHALL distinguish the Master cover apex, Panel UI hostname, Worker transport hostname, REALITY and optional Vision in RU and EN. It SHALL explain each name before collection and never describe the Worker transport name as a Panel. Hysteria2 SHALL use the node's primary name without requiring another hostname or Vision.

#### Scenario: Master domain explanation
- **WHEN** the operator plans `example.com`, `panel.example.com`, `reality.example.com` and optional `xtls.example.com`
- **THEN** the wizard identifies apex as static cover, panel as UI/API/subscriptions and shared TLS transports, and REALITY/Vision as protocol endpoints whose unauthenticated fallback exposes only cover content. With a local node, it also identifies the Panel hostname as the Hysteria2 endpoint over UDP.

#### Scenario: Worker domain explanation
- **WHEN** a Worker with Vision is planned
- **THEN** the wizard asks for three distinct names: the primary for XHTTP/WS/gRPC, static cover and Hysteria2 over UDP, the second for REALITY and the third for Vision. It states that no Panel is installed there.

#### Scenario: Worker without Vision
- **WHEN** Vision is disabled for a Worker
- **THEN** only primary transport and REALITY names are required; all five default inbounds remain available and no Vision certificate or listener is planned.
