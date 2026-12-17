# subscription-labels Specification

## Purpose

Identify a managed profile's protocol, node and operator-confirmed exit country without changing connection settings or duplicating subscription entries.

## Requirements

### Requirement: Country belongs to the traffic node
The wizard SHALL offer an exit country detected using the node's own outbound connection, not the Panel address, hostname or operator location, and SHALL store the confirmed code in that node's Panel record as `countryCode`. Enter confirms a displayed suggestion; an assigned ISO 3166-1 alpha-2 code overrides it case-insensitively. Failed detection SHALL fall back to manual input, not abort installation.

#### Scenario: Remote egress differs from Panel
- **WHEN** the Panel and a Remote node exit in different countries and the operator presses Enter on the Remote node's suggestion
- **THEN** the Remote node's country is saved as that node's `countryCode`; a Panel-only server receives no country prompt.

#### Scenario: Manual correction on a local node
- **WHEN** a local AIO node suggests NL and the operator enters de
- **THEN** the wizard shows Germany, DE and 🇩🇪, stores DE as that node's `countryCode` and changes no network routing.

#### Scenario: No valid suggestion
- **WHEN** the lookup times out or returns an invalid code
- **THEN** the wizard asks for a valid code, repeats only that question for empty or invalid input and never silently substitutes a country.

### Requirement: Stable labels reach subscription clients
A direct managed profile's label SHALL read the confirmed country's flag, the node's display name and one transport token, separated by single spaces: `VLESS-REALITY`, `VLESS-VISION`, `VLESS-XHTTP`, `VLESS-WS`, `TROJAN-GRPC` or `HYSTERIA2`; Cascade profiles SHALL follow the Cascade Host label contract. Relabelling SHALL preserve managed Host identity, connectivity settings and unrelated Hosts.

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

### Requirement: Cascade Host labels use country pair and deterministic node-name disambiguation
A Cascade Host label SHALL render `<entry_flag> <ENTRY_CC> → <exit_flag> <EXIT_CC> <TOKEN>` using confirmed `countryCode` values and the five Cascade tokens (`VLESS-REALITY`, `VLESS-VISION`, `VLESS-XHTTP`, `VLESS-WS`, `HYSTERIA2`) with no dot separator. Whenever either country is unconfirmed or collides across active Cascades, each side SHALL render `<flag> <node_name>` (or `<node_name>` if unconfirmed) in `<entry_part> → <exit_part> <TOKEN>`.

#### Scenario: Distinct confirmed countries render compact Cascade pair label
- **WHEN** an Entry node has confirmed `countryCode` `RU` and an Exit node has confirmed `countryCode` `NL` with one active Cascade for that country pair
- **THEN** Cascade Host labels render as `🇷🇺 RU → 🇳🇱 NL VLESS-REALITY` (and the other four Cascade transport tokens) with no dot separator or city, while direct Host labels keep `<flag> <node-name> <TOKEN>`.

#### Scenario: Same-country Exit fan-out or unconfirmed countries use deterministic disambiguation
- **WHEN** either node lacks a confirmed `countryCode`, or `ENTRY_CC == EXIT_CC`, or one Entry connects to multiple Exits in the same country (e.g., `RU → NL-1` and `RU → NL-2`)
- **THEN** each side renders `<flag> <node_name>` if confirmed or `<node_name>` if unconfirmed in `<entry_part> → <exit_part> <TOKEN>`, preventing duplicate Mihomo proxy names without guessing countries from IP addresses.
