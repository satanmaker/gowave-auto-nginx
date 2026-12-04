# Spec Delta

## ADDED Requirements

### Requirement: Node country is a Panel attribute
The installer SHALL write a node's confirmed exit country to the Panel node record as its two-letter `countryCode`, and SHALL NOT encode that country as an emoji in the node's name. A node whose country was never confirmed SHALL keep the Panel's own unset value and SHALL NOT receive a country guessed from its address.

#### Scenario: Registration carries the country
- **WHEN** a node's exit country is confirmed as NL
- **THEN** the Panel record holds `countryCode` NL, the node name contains no flag emoji, and the Panel shows one flag before that name.

#### Scenario: A known country reaches an existing node
- **WHEN** a repeated run reconciles a node whose country is already recorded
- **THEN** its `countryCode` is set and its name, address, port, config profile and Host records are left as they were.

#### Scenario: Unknown country stays unknown
- **WHEN** no country was confirmed for a node
- **THEN** `countryCode` keeps the Panel's unset value, no flag is shown, and nothing is derived from the address.
