# subscription-routing Specification

## Purpose

Lets the operator choose a ready-made client routing policy during installation and applies it to the Panel's per-family subscription templates, without changing server routing or any non-interactive install.

## Requirements

### Requirement: Client routing is an explicit opt-in

The interactive wizard SHALL offer a client-routing preset choice whose default leaves every Panel subscription template unchanged. It SHALL name each choice, the traffic that enters the tunnel and the families whose template changes. A positional install and every non-interactive invocation SHALL neither ask for a preset nor change a subscription template.

#### Scenario: The default leaves templates unchanged

- **GIVEN** the operator reaches the client-routing question and selects the no-change choice
- **WHEN** the install runs
- **THEN** no subscription template row is patched and no upstream routing template is fetched

#### Scenario: A non-interactive install never applies a preset

- **GIVEN** `gowave-auto.sh install` is invoked with complete positional arguments and no terminal
- **WHEN** the install runs
- **THEN** it asks no preset question, sends no `PATCH /api/subscription-templates`, and leaves the Panel's `Default` rows unchanged

#### Scenario: An unoffered answer repeats only the preset question

- **GIVEN** the wizard is waiting for the client-routing choice
- **WHEN** the operator answers anything outside the offered choices
- **THEN** it repeats only that question and keeps every earlier answer intact

#### Scenario: The plan names the effect per family

- **GIVEN** the operator selected a preset
- **WHEN** the plan is shown before mutation
- **THEN** it names the chosen preset, which of `XRAY_JSON`, `MIHOMO`, `SINGBOX` and `STASH` change, which stay unchanged, and why Xray and sing-box are never among them: their representations are rendered from the Panel's own profile blocks

### Requirement: A preset replaces the Default row of each covered family

When a preset is chosen, the system SHALL replace the `Default` row of the families a preset can carry — `MIHOMO` and `STASH` — through `PATCH /api/subscription-templates`, SHALL leave `XRAY_JSON`, `SINGBOX`, `CLASH` and every other row unchanged, and SHALL NOT create a second row or alter the compiled-in seed. `/v2ray-json` and `/singbox` are rendered from the Panel's own profile blocks, so a replaced row made both answer zero bytes.

#### Scenario: The three covered rows change and the others do not

- **GIVEN** a chosen preset covers Mihomo and Stash
- **WHEN** the preset is applied
- **THEN** exactly those two `Default` rows carry the preset content, and the `XRAY_JSON`, `SINGBOX` and `CLASH` rows are byte-identical to their pre-install content
- **AND** the reason is the one measured on an All-in-One host: `/api/sub/<shortUuid>/v2ray-json` is rendered from the Panel's own profile blocks, so replacing that row answered zero bytes

#### Scenario: No duplicate Default row appears

- **GIVEN** the Panel already holds one `Default` row per type
- **WHEN** the preset is applied and the template list is read back
- **THEN** each type still holds exactly one row named `Default`, carrying the preset content

#### Scenario: A subscription serves the preset content

- **GIVEN** the preset was applied successfully
- **WHEN** the Panel serves `/api/sub/<shortUuid>/<representation>` for a covered family
- **THEN** the body carries the preset routing rules rather than the compiled-in default rules

### Requirement: Presets come from upstream main and are recorded, not pinned

The system SHALL fetch each chosen template from `raw.githubusercontent.com/remnawave/templates/main/by-legiz/subscription-templates/` at install time, SHALL record the SHA-256 of the applied bytes in installation state and install evidence, SHALL NOT compare against a pre-recorded digest, and SHALL abort the preset step without changing any template when a fetch, parse or family-contract check fails.

#### Scenario: Fetched main bytes are recorded

- **GIVEN** a chosen preset file is fetched from the upstream `main` branch
- **WHEN** its bytes are applied
- **THEN** `state.json` and the install evidence carry the source URL and the SHA-256 of those exact bytes, and no expected digest was required to proceed

#### Scenario: A failed fetch changes nothing

- **GIVEN** the upstream file cannot be fetched or does not parse
- **WHEN** the preset step handles that failure
- **THEN** no template row is patched, every `Default` row keeps its previous content, and the error names the source URL

#### Scenario: A malformed template is refused before any patch

- **GIVEN** a fetched Mihomo or Stash body lacks the `proxies:` injection anchor, or an Xray body references neither `proxy` nor a complete `outbounds` list
- **WHEN** the family-contract check runs
- **THEN** the preset step stops before the first `PATCH` and reports which contract the body failed

### Requirement: The Xray JSON preset is self-contained

The system SHALL offer only the self-contained Xray JSON preset whose domain list is inlined, SHALL NOT apply an Xray template that references `geosite:` or `geoip:` because the installer supplies no geodata, and SHALL leave `/v2ray-json` an array of complete per-profile configs.

#### Scenario: The Xray preset loads without geodata

- **GIVEN** only the pinned Xray binary is present and no `geosite.dat` or `geoip.dat` exists beside it
- **WHEN** the served Xray JSON preset is validated with `xray run -test`
- **THEN** the configuration is accepted, because its domain list is inlined in the document

#### Scenario: A geosite or geoip Xray template is not offered

- **GIVEN** the operator asks for an Xray routing preset
- **WHEN** the available choices are listed
- **THEN** no choice applies a template that references `geosite:` or `geoip:`

#### Scenario: The served Xray JSON remains a full-config import

- **GIVEN** the Xray preset was applied
- **WHEN** a user fetches `/api/sub/<shortUuid>/v2ray-json`
- **THEN** the body is an array of complete per-profile configs, not a base64 share-link list, and the summary says so

### Requirement: Preset application is idempotent and rollback-safe

The system SHALL compare the desired content with the current `Default` row before writing, SHALL journal every template update with its previous content and restore it when the install transaction rolls back, SHALL treat a repeated install with the same choice as a no-op, and SHALL preserve a recorded choice when a re-run does not name one.

#### Scenario: The same choice is a no-op

- **GIVEN** the recorded preset and a `Default` row already carry the same content
- **WHEN** the install is repeated with the same choice
- **THEN** it sends no `PATCH` and records no new template digest

#### Scenario: Rollback restores every updated row

- **GIVEN** the first of four template updates succeeded and a later install step fails
- **WHEN** the install transaction rolls back
- **THEN** every updated `Default` row is restored to its recorded previous content and the journal ends rolled back rather than applying

#### Scenario: A re-run without a choice preserves the preset

- **GIVEN** a preset was recorded by an earlier install
- **WHEN** the operator re-runs the install without naming a routing choice
- **THEN** the recorded preset and its templates stay in place and are not silently reset to the compiled-in default

### Requirement: The applied preset is recorded and reported

The system SHALL record the chosen preset identifier and the SHA-256 of each applied template in `state.json`, and SHALL name the preset in the install summary and status output, including which families stayed unchanged and that the Xray JSON representation is a full-config import.

#### Scenario: Status names the preset and its digests

- **GIVEN** a preset was applied
- **WHEN** the operator asks for status
- **THEN** the output names the preset and the recorded SHA-256 for each covered family

#### Scenario: The summary names the unchanged families

- **GIVEN** a preset does not cover every family, for example the full-tunnel choice covers only Mihomo
- **WHEN** the install summary is printed
- **THEN** it names the families that kept the Panel default and why the Xray JSON representation is imported as a full config
