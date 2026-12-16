# project-terminology Specification

## Purpose
Defines the authoritative bilingual terminology, server/component vocabulary, domain/cover naming, clean-cut machine contract identifiers, and CI enforcement for GoWave Auto NGINX.

## Requirements

### Requirement: Authoritative Bilingual Project Glossary
The repository SHALL maintain a canonical glossary in `docs/GLOSSARY.md` defining approved English and Russian terms and explicitly prohibiting deprecated synonyms (`master`, `worker`, `cover apex`, `camouflage`, `decoy`, `XTLS domain`). <!-- terminology-guard: allow --> Top-level documentation (`README.md`, `README.ru.md`, `AGENTS.md`) SHALL link to that glossary.

#### Scenario: Operator or contributor looks up canonical terms
- **WHEN** an operator or contributor opens `docs/GLOSSARY.md`
- **THEN** they find one authoritative table mapping English and Russian terms across components, servers, topologies, domains, Panel API entities, and lifecycle artifacts alongside prohibited legacy terms.

#### Scenario: Entry documentation references the glossary
- **WHEN** `README.md`, `README.ru.md`, or `AGENTS.md` introduces deployment topology or domain concepts
- **THEN** each document links to `docs/GLOSSARY.md` and uses its canonical English or Russian terms consistently.

### Requirement: Canonical Component, Server, and Topology Vocabulary
Documentation, interactive prompts, CLI help, and specifications SHALL name the two software components `Panel` and `Node` (`Панель` and `Нода` in Russian), name machines `Panel server` / `Node server` (`Сервер панели` / `Сервер ноды`), distinguish placement solely as `Local node` vs `Remote node`, and reserve `Host` for Panel API `Host record`.

#### Scenario: Russian terminology uses node consistently
- **WHEN** Russian UI strings in `modules/i18n.sh` or `README.ru.md` refer to a traffic node or Setup Wizard
- **THEN** they use `нода` (never `узел` or `воркер`), use `сервер` for VPS machines, and reserve `мастер` exclusively for `Мастер настройки` (`Setup Wizard`). <!-- terminology-guard: allow -->

#### Scenario: Server machines and Panel API Host records are distinct
- **WHEN** documentation, prompts, or specs refer to a VPS machine versus a Panel subscription route entry
- **THEN** VPS machines are referred to as `Panel server`, `Node server`, or `VPS`, while Panel API route entries are referred to as `Host record`.

### Requirement: Canonical Domain and Cover Site Vocabulary
All documentation, prompts, and specifications SHALL use `Panel domain`, `Node domain`, `REALITY domain`, `Vision domain`, `Cover domain`, and `Cover site` (`сайт-прикрытие`), eliminating `cover apex`, `camouflage`, `decoy`, and wizard `XTLS domain` labels. <!-- terminology-guard: allow -->

#### Scenario: Vision naming matches CLI and environment flags
- **WHEN** the Setup Wizard, documentation, or specifications introduce the optional `VLESS TLS Vision` endpoint
- **THEN** they name it `VLESS TLS Vision` on first mention and `Vision` / `Vision domain` thereafter, matching `--vision-domain` and `GOWAVE_VISION_DOMAIN` without calling the field `XTLS domain`. <!-- terminology-guard: allow -->

#### Scenario: Cover site and REALITY domain roles are unambiguous
- **WHEN** the Setup Wizard, NGINX routing, or documentation describes the Cover site, the Cover domain, and REALITY fallback
- **THEN** the static asset site is called `Cover site` (`сайт-прикрытие`), the REALITY SNI domain is called `REALITY domain`, and `Cover domain` refers to the Panel server public domain that is required in the interactive new-Panel Setup Wizard plan and optional via `GOWAVE_COVER_DOMAIN` in positional CLI installation (without inference when omitted).

### Requirement: Clean-Cut Machine Contract Naming
Machine-readable identifiers, environment variables, persisted state roles, security report schemas, recovery journals, machine bindings, SSH wire markers, remote node NGINX filenames, Panel API profile names, subscription tokens, and catalog Case IDs SHALL use `panel`, `node`, `cover`, and `vision` without retaining `master`, `worker`, `decoy`, `camouflage`, or `XTLS` legacy aliases. <!-- terminology-guard: allow -->

#### Scenario: Environment variables, Panel API profile, and subscription tokens use clean naming
- **WHEN** an operator or orchestrator configures deployment, Panel API profiles, or subscription labels
- **THEN** it uses `GOWAVE_NODE_DOMAIN`, `GOWAVE_NODE_PRIMARY_CERT_DIR`, `GOWAVE_NODE_INTERACTIVE_DEPLOYMENT`, `GOWAVE_NODE_LEASE_TOKEN`, `GOWAVE_PODMAN_PANEL_ADDRESS`, `PANEL_*`/`NODE_*` in `tools/live_vps/`, `--node-vision`, `VLESS-VISION`, clean `COVER-*`/`MN-NODE-*`/`NODE-*` Case IDs, and names EVERY managed Panel Config Profile `GoWave Node <name> Profile` (replacing `GoWave MVP Unified Profile - <name>` and `GoWave Worker <name> Profile`). <!-- terminology-guard: allow -->

#### Scenario: State, security reports, recovery journals, and remote NGINX configs use panel/node schemas
- **WHEN** `state.json`, `security-report.json`, `security-report-aggregate.json`, recovery journals, machine bindings, SSH stage markers, ACME transaction IDs, or managed NGINX configurations are written and verified
- **THEN** `state.json` uses `"panel"`/`"node"` and `"nodeDomain"`, `security-report.json` uses `role: "node"` and `panel_sources`, `security-report-aggregate.json` uses `"panel"`/`"nodes"`, `decided_by: "panel"`, stdin `{"nodes"}`, and `NODE_READBACK_FAILED`, recovery journals use `rollback_sides.node`, `node-targets-before-image`, and `node-install-ownership.json`, machine binding uses `gowave-node-binding-v1`, SSH stage markers use `GOWAVE-NODE-STAGE:`, ACME transactions use `panel_install`/`^node_install_`, Panel cover uses `gowave-cover.conf` and `gowave-cover-access.log`, and remote node NGINX configs use `00-node-acme-challenge.conf`, `00-bootstrap-node-acme.conf`, `00-gowave-node-log-formats.conf`, `gowave-node-https.conf`, `gowave-node-cover.conf`, `gowave-node-vision-fallback.conf`, and `gowave-node-stream.conf` with `gowave_node_*` log variables.

### Requirement: Automated Terminology Guard in CI
The test suite SHALL include an automated terminology guard registered in `tests/run_ci.py` that scans scripts, modules, assets, active documentation, workflows, skills, active OpenSpec specifications, tests, and tools and fails on unapproved legacy terms outside a narrow explicit technical allowlist and frozen historical paths.

#### Scenario: Legacy term introduced in active files fails CI
- **WHEN** a deprecated EN/RU term (`master`, `worker`, `воркер`, `cover apex`, `camouflage`, `decoy`, `XTLS domain`, `VLESS-XTLS`, `узел`, `камуфляж*`, `заглушк*`, `маскировочн*`, `апекс*`, or `мастер` outside the five case forms of `Мастер настройки`) appears outside the explicit allowlist in active repository files (`*.sh`, `*.py`, `README*`, `AGENTS.md`, active `docs/`, `openspec/specs/`, `tests/cases/`, `.github/workflows/`, `.agents/skills/`) <!-- terminology-guard: allow -->
- **THEN** `tests/test_terminology_guard.py` fails during `python3 tests/run_ci.py` and names the offending file, line, and term.

#### Scenario: Legitimate technical tokens and excluded historical paths remain allowed
- **WHEN** active files reference NGINX process architecture (`master process`, `to the master:`, `worker_processes`, `worker_connections`, `worker generation`, `worker process`), CI parallel execution pools (`tests/run_ci.py`, `tests/test_run_ci_parallel.py`, `max_workers`, `--workers`), git floating-branch guards (`"master"`), `xtls-rprx-vision`, `XTLS/Xray-core`, `github.com/XTLS/`, or explicitly excluded paths (`openspec/changes/`, `openspec/changes/archive/`, `docs/TRIAGE-*.md`, `docs/research/`, `docs/NETBIRD_*.md`, `docs/DECOY_ROTATION_EVALUATION.md`, `TECHNICAL_AUDIT.md`, `XRAY_CORE_PIN_SWAP_STUDY.md`) <!-- terminology-guard: allow -->
- **THEN** the terminology guard allows those explicit entries without false positives.

#### Scenario: Marked normative prohibition lists and negative self-tests pass without exempting prose
- **WHEN** `docs/GLOSSARY.md`, `openspec/specs/project-terminology/spec.md`, or negative regression assertions in `tests/` and `tools/tests/` (such as `tests/test_terminology_guard.py`) contain explicitly delimited prohibition lists or inline markers (`<!-- terminology-guard: allow-legacy-list-start -->` / `<!-- terminology-guard: allow-legacy-list-end -->`, inline `<!-- terminology-guard: allow -->`, or Python `# terminology-guard: allow`)
- **THEN** the guard allows those marked lines without excluding the whole file, and still fails with filename and line number if an unmarked legacy term (such as `worker`) appears in ordinary prose of the same document. <!-- terminology-guard: allow -->

### Requirement: Canonical bilingual Cascade routing vocabulary and guard exemptions
Глоссарий и проверка терминологии SHALL закреплять `Cascade` / «Каскад», `Entry node` / «Входная нода», `Exit node` / «Выходная нода», `Trunk` / «Магистраль» и запрещать устаревшие синонимы (`Bridge` / «Мост») в действующей документации. Исторический документ остаётся в `FROZEN`, технические сетевые выражения — в `TECHNICAL`. <!-- terminology-guard: allow -->

#### Scenario: Glossary and CI terminology guard pass with frozen research and Podman bridge exemptions
- **WHEN** `docs/GLOSSARY.md` and `tests/test_terminology_guard.py` are evaluated in CI
- **THEN** проверка применяет канонические термины к действующей документации и спецификациям, исключает `docs/BRIDGE_NODE_STUDY.md` через `FROZEN` и не отклоняет сетевые выражения из `TECHNICAL`. <!-- terminology-guard: allow -->
