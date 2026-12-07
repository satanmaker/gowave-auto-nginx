# Spec Delta

## MODIFIED Requirements

### Requirement: Stable labels reach subscription clients
A managed profile's label SHALL read the confirmed country's flag, the node's display name and one transport token, separated by single spaces: `VLESS-REALITY`, `VLESS-XTLS`, `VLESS-XHTTP`, `VLESS-WS`, `TROJAN-GRPC` or `HYSTERIA2`. Relabelling SHALL preserve managed Host identity, connectivity settings and unrelated Hosts.

#### Scenario: Confirmed labels survive import
- **WHEN** Xray JSON and Mihomo YAML subscriptions for a named node are imported with Vision enabled
- **THEN** all six entries read the flag, the node name and one distinct transport token, REALITY Vision is distinct from TLS Vision, and Mihomo group references resolve to the renamed entries.

#### Scenario: Labels stay distinguishable within a node
- **WHEN** the default profiles of one node are rendered with or without Vision
- **THEN** each label differs from every other in its transport token, including `HYSTERIA2`, and no label carries the Panel's duplicate-remark suffix.

#### Scenario: Reconcile an existing deployment twice
- **WHEN** a legacy managed Host is reconciled with confirmed country metadata and reconciliation is repeated
- **THEN** the old Host is updated in place, no duplicate appears, and a similarly named unmanaged Host remains untouched.

#### Scenario: No interactive metadata
- **WHEN** a positional operation runs without confirmed country metadata
- **THEN** it neither prompts nor requires a GeoIP service, does not invent a flag and does not erase a previously confirmed label.
