# Proposal

## Why

Operators in restricted networks need two-hop deployments where clients connect to an in-country Entry node relaying over an encrypted Trunk to an Exit node, keeping one user identity, one subscription link, and fail-closed egress. Live validation (`docs/BRIDGE_NODE_STUDY.md`) verified these mechanics on GoWave v1.4.1 and Xray v26.11.9, so this change codifies them into an automated, pure-API v1 contract without NGINX, firewall, or SSH plumbing.

## What Changes

- Добавить каскады (`cascade-routing`) с двудольным графом `M × N`: `Entry ∩ Exit = ∅`, уникальные пары `(entry_node, exit_node)`, 1..N выходов на вход и 1..M входов на выход. Магистраль `VLESS + REALITY + xtls-rprx-vision-udp443` использует штатный вход REALITY выхода и общий служебный аккаунт без лимита с учётом ссылок.
- Рекомендовать три отдельных сервера: Панель, вход и выход. Поддерживать обе двухсерверные схемы — Панель с локальным входом или с локальным выходом; при локальном входе предупреждать без запрета. Магистраль использует публичный `exit_dial_address`, а не `127.0.0.1`.
- Multiplex routes under one GoWave user across the 5 `vlessRouteId`-native transports (`VLESS-REALITY`, `VLESS-VISION`, `VLESS-XHTTP`, `VLESS-WS`, `HYSTERIA2`), validated `1..65535` and matched by `inboundTag` + string `"<id>"`, with Entry/Exit ref-counting on `cascade remove`.
- Enforce fail-closed Entry routing (`BLOCK` `[0]`, `AsIs`, `DIRECT` `freedom.settings.finalRules`, `routeOnly: true`, SSRF/BitTorrent blocks, единая политика входной ноды `server-routing` для всех каскадов: десять RU-суффиксов `domain:` плюс `geosite:category-ru` и отдельное `geoip:ru`, без дополнительных суффиксов CN/IR и без per-Cascade настроек, раздельные доменные/IP-правила, проверенные данные Loyalsoldier и стандартный запрет рекламы из `server-routing`, без собственной доставки `.dat`).
- Support `cascade-only`, default `cascade+direct-exit`, and `custom` (явный выбор прямых путей по группе, без отзыва прежнего доступа), labels (`<entry_flag> <ENTRY_CC> → <exit_flag> <EXIT_CC> <TOKEN>`), pure-API `gowave-auto.sh cascade add|remove|reapply|status`, Wizard flow, `state.json` v2 `cascades`, `node remove`/`rollback` refusal, `node reapply`/`domain-change`/`channel`/binary update sync, Format v1 backup/restore preflight, `docs/GLOSSARY.md` terms, Podman E2E, and Live VPS E2E gates.

**Out of scope for v1:** `TROJAN-GRPC` over Cascade (`Trojan` and `gRPC` are deprecated in Xray 26.11.9; direct `TROJAN-GRPC` remains unchanged), 3+ node chains, `observatory` failover, XHTTP trunks, `Host.mapper` shadows, and unpinned geodata downloads.

## Capabilities

### New Capabilities
- `cascade-routing`: `M × N` Entry → Exit orchestration, Trunk, fail-closed/bypass routing, 5-transport `vlessRouteId` multiplexing, pure-API CLI, ref-counted state, and upstream bounds.

### Modified Capabilities
- `protocol-profiles`: Pinned geodata in both installers (and live nodes), `routeOnly: true`, 4-tuple `host_ownership`, multi-Cascade reconciliation.
- `subscription-labels`: 5-token Cascade Host label contract (`<entry_flag> <ENTRY_CC> → <exit_flag> <EXIT_CC> <TOKEN>`) with deterministic disambiguation.
- `setup-wizard`: Optional 1..N Cascade prompts, non-terminal guards, warning, pure-API post-node flow, and draft persistence.
- `lifecycle-management`: защита каскадов и выведенных меток при повторных `install` и `node add`, `node remove`/`rollback` refusal, `.dat`-aware `node reapply`, `cascade reapply`, local-Exit `domain-change` sync, `channel`/binary update preservation.
- `backup-recovery`: Optional `.dat` in Format v1 node backups and fail-closed staged Panel SQLite preflight before startup.
- `project-terminology`: Canonical Cascade terms and guard exemptions (`FROZEN` and network phrases).
- `podman-e2e`: одна пара и схемы 1 → 2 и 2 → 1 с отдельной Панелью, обе двухсерверные схемы, пять транспортов, Hysteria2 на UDP/443, `BLOCK` и проверки жизненного цикла.
- `live-vps-e2e`: обе двухсерверные схемы и опциональная трёхсерверная (`EXIT_*`), проверки пяти транспортов клиентами Xray и Mihomo и очистка после прогона.

## Impact

- **Scripts & modules**: `gowave-auto.sh`, `gowave-node-auto.sh`, `modules/api_client.py`, `modules/xray_core.sh`, `modules/node.sh`, `modules/wizard.sh`, `modules/draft.sh`, `modules/deployment_state.py`, `modules/recovery.py`, `modules/recovery.sh`, `modules/resume_reconcile.py`, `modules/i18n.sh`.
- **Assets & tests**: `assets/xray/*.json`, `assets/backup/gowave-backup.sh`, `docs/GLOSSARY.md`, `tests/`, `tests/cases/`, `tools/podman_e2e/`, `tools/live_vps/`.
