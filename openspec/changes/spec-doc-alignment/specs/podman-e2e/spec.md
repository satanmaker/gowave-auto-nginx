# Podman E2E delta

## MODIFIED Requirements

### Requirement: Live scenario parity

The Podman suite MUST provide a case for every live acceptance scenario whose behavior is reproducible in containers. Partial cases MUST state which part the container proves and which part only the live run proves. The checked-in parity inventory MUST be the only record of classification counts and MUST fail when a live scenario has neither a Podman case nor a justified classification. This requirement MUST NOT restate a count.

#### Scenario: Parity inventory matches both suites

- **WHEN** the audit compares live scenario IDs against catalog entries
- **THEN** every scenario is classified as container, partial, or live-only
- **AND** an unclassified scenario fails the audit

#### Scenario: Partial case splits the proof

- **GIVEN** a partial case such as real Let's Encrypt issuance
- **WHEN** the Podman suite runs it
- **THEN** the container asserts the operator and lineage mechanics against the fixture CA
- **AND** the live run remains the only source of truth for public issuance

#### Scenario: Podman-first case has a promotion target

- **WHEN** a Podman case asserts a contract the live suite does not cover yet
- **THEN** the catalog records its promotion target and owning live requirement
- **AND** the case is still executed in the pre-push gate

#### Scenario: The specification does not restate counts

- **WHEN** the requirement text and the parity inventory are compared
- **THEN** the requirement quotes no classification count
- **AND** the audit compares the inventory with the catalog, and any disagreement fails there rather than being discovered by a reader

### Requirement: Panel subscription representations

The framework MUST consume every representation the Panel serves with a pinned client and MUST NOT treat one as a substitute for another. Base64 share links at `/api/sub/<shortUuid>` are what Xray-family clients import; `/v2ray-json` is served as one config object or as a list of complete per-profile configs; `/mihomo` and `/clash` serve the Mihomo YAML. The sing-box representation is inventoried and not consumed, because no sing-box client is pinned in `tests/cases/matrix.yaml`.

#### Scenario: Base64 share-link list matches the profile inventory

- **GIVEN** a test client with subscriptions issued by the real Panel
- **WHEN** the suite fetches `/api/sub/<shortUuid>` with a client-identifying User-Agent and decodes the base64 payload
- **THEN** it contains one share link per proxy entry with the expected protocol, host, SNI, and fingerprint
- **AND** an Xray-family mobile client imports that list, and the JSON body is never substituted for it as the client's subscription

#### Scenario: Xray JSON is validated in both served shapes

- **GIVEN** the Panel returns either a single config object or a list of complete per-profile configs
- **WHEN** the suite validates the payload with the pinned Xray binary
- **THEN** each list entry is validated as the complete config it is
- **AND** only a bare outbound object is wrapped with a minimal runtime wrapper
- **AND** no Panel-issued outbound field is replaced with a hand-built equivalent
