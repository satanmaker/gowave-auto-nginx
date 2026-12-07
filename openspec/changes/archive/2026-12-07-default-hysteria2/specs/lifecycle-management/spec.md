# Spec Delta

## MODIFIED Requirements

### Requirement: Health verdict reflects every managed listener

The `health` command SHALL derive its verdict and exit status from every managed listener it inspects, including the local GoWave Node and Xray when managed. An unreachable managed listener SHALL NOT yield HEALTHY or exit 0. If the local deployment records Hysteria2 as provisioned, health SHALL require its Node-managed Xray listener on UDP/443 on the recorded address families.

#### Scenario: A dead local Node is not healthy

- **GIVEN** an All-in-One host whose Panel answers but whose local Node listener on port 3002 is down
- **WHEN** `gowave-auto.sh health` runs
- **THEN** the summary names the unreachable listener, does not print `Overall health status: HEALTHY`, and the command exits non-zero

#### Scenario: Healthy host stays healthy

- **GIVEN** an All-in-One host whose Panel, local Node, Xray and NGINX listeners are all up
- **WHEN** `gowave-auto.sh health` runs
- **THEN** it prints HEALTHY and exits 0

#### Scenario: Remote edges are reported separately

- **GIVEN** a host with remote edge nodes
- **WHEN** local health runs
- **THEN** the local verdict covers only listeners on this host and remote edges are reported separately when known, without changing the local exit status

#### Scenario: Missing managed UDP listener is not healthy

- **GIVEN** a provisioned local Hysteria2 endpoint with its expected UDP socket absent on an enabled family or owned by an unrelated process
- **WHEN** local health runs
- **THEN** it identifies the missing managed UDP listener and exits non-zero without reporting HEALTHY, even when TCP/443 is healthy

#### Scenario: Existing deployment without local Hysteria2 does not require UDP

- **WHEN** local health checks Panel-only or an existing node not provisioned with managed Hysteria2
- **THEN** the absence of an Hysteria2 socket does not affect its verdict

## ADDED Requirements

### Requirement: Binary updates preserve the Hysteria2 inventory
A binary-only Panel or Node update SHALL preserve whether Hysteria2 is provisioned, its associations and its managed firewall policy. It SHALL NOT apply the defaults for newly provisioned nodes to an existing deployment.

#### Scenario: Binary update retains the recorded enablement
- **WHEN** a binary-only update completes on deployments with and without managed Hysteria2
- **THEN** the existing endpoint stays available and keeps its identity where present; where absent, no inbound, Host or new UDP allowance is created.
