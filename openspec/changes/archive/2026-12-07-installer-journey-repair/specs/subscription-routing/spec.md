# Spec Delta

## MODIFIED Requirements

### Requirement: Client routing is an explicit opt-in
The wizard SHALL offer exactly three choices: leave templates unchanged (default), full tunnel for Mihomo only, and RU split for Xray JSON, Mihomo, sing-box and Stash. Displayed choices, accepted numbers and retry guidance SHALL agree. A positional install and every non-interactive invocation SHALL neither ask for a preset nor change a subscription template.

#### Scenario: The default leaves templates unchanged
- **WHEN** the operator selects the no-change choice and installs
- **THEN** no template row is patched and no upstream routing template is fetched.

#### Scenario: A non-interactive install never applies a preset
- **WHEN** a complete positional install runs without a terminal
- **THEN** it asks no preset question, sends no `PATCH /api/subscription-templates`, and leaves the Panel's `Default` rows unchanged.

#### Scenario: An unoffered answer repeats only the preset question
- **WHEN** the operator enters `4` or any other unoffered answer
- **THEN** the wizard repeats only the preset question, says `1–3`, and keeps earlier answers intact.

#### Scenario: The plan names the effect per family
- **WHEN** the routing menu and review are shown
- **THEN** they name the scope of each choice and distinguish Xray full-config import from ordinary connection links, which do not carry routing rules.

### Requirement: A preset replaces the Default row of each covered family
The system SHALL update only the `Default` template rows covered by the selected preset: `MIHOMO` for full tunnel and `XRAY_JSON`, `MIHOMO`, `SINGBOX`, and `STASH` for RU split. It SHALL preserve unrelated rows, compiled-in seeds and ordinary share links.

#### Scenario: The three covered rows change and the others do not
- **WHEN** RU split is applied and the template list is read back
- **THEN** exactly the four covered `Default` rows carry the compatible preset, and all other rows are unchanged.

#### Scenario: No duplicate Default row appears
- **WHEN** a preset is applied to a Panel with one `Default` row per type
- **THEN** there remains exactly one `Default` row per type.

#### Scenario: A subscription serves the preset content
- **WHEN** a provisioned test user fetches each covered representation with the required User-Agent
- **THEN** the response is nonempty, preserves the user's intended proxy endpoints and credentials, and contains the requested routing policy.

### Requirement: Presets come from upstream main and are recorded, not pinned

The system SHALL fetch each chosen template from `raw.githubusercontent.com/remnawave/templates/main/by-legiz/subscription-templates/` at install time, SHALL record the SHA-256 of the applied bytes in installation state and install evidence, SHALL NOT compare against a pre-recorded digest, and SHALL abort the preset step without changing any template when a fetch, parse or family-contract check fails.

#### Scenario: Fetched main bytes are recorded
- **WHEN** a chosen template from upstream `main` is applied
- **THEN** `state.json` and installation evidence carry the source URL and SHA-256 of those exact bytes, without comparison to a pre-recorded digest.

#### Scenario: A failed fetch changes nothing
- **WHEN** the upstream file cannot be fetched or does not parse
- **THEN** no template row is patched, every `Default` row keeps its previous content, and the error names the source URL.

#### Scenario: A malformed template is refused before any patch
- **WHEN** a fetched template lacks its family's required structure, injection or route targets
- **THEN** the preset step stops before the first `PATCH` and reports the failed contract.

### Requirement: The Xray JSON preset is self-contained
The RU-split Xray JSON preset SHALL serve complete per-profile configs with the correct proxy outbound, direct routes and no dependency on separately installed `geoip.dat` or `geosite.dat` files. Ordinary share-link subscriptions SHALL NOT be described as carrying these rules.

#### Scenario: The Xray preset loads without geodata
- **WHEN** a returned profile is validated with the supported Xray core without local geodata files
- **THEN** the full configuration passes validation and retains its generated proxy outbound and routing rules.

#### Scenario: A geosite or geoip Xray template is not offered
- **WHEN** an Xray candidate references `geosite:` or `geoip:` data not included in the config
- **THEN** the installer does not apply the candidate.

#### Scenario: The served Xray JSON remains a full-config import
- **WHEN** a user fetches `/v2ray-json` after RU split is applied
- **THEN** the response is a nonempty array of full per-profile configs and the summary explains how to import a complete config.

## ADDED Requirements

### Requirement: RU-split compatibility is verified per client family
RU split SHALL be released only after each emitted family is either observed to route from a client or recorded as unverified in the release. A family SHALL NOT be described as working without that observation. A preset application with empty, invalid or incomplete output SHALL fail and restore all rows touched by that application instead of reporting partial success.

#### Scenario: Real clients route the two control requests differently
- **WHEN** supported clients for Xray JSON, Mihomo and sing-box consume their respective emitted configs
- **THEN** a matched RU control request exits directly and an unmatched control request exits via the selected node, as observed from the receiving side.

#### Scenario: An unobserved family is recorded, not claimed
- **WHEN** a family's routing could not be observed from a client, because no official client runs on the test platform or the receiving-side check was not performed
- **THEN** the release names that family as unverified and no other family inherits the claim.

#### Scenario: One broken representation rolls back the preset
- **WHEN** one covered representation is empty or loses its required routing or working outbound after a change
- **THEN** the application reports the affected family and restores all rows it changed, without exposing subscription URLs or credentials.
