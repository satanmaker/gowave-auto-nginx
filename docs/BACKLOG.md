# Backlog

Open work only. IDs are stable local references, not GitHub issue numbers. When an OpenSpec change takes ownership, link it instead of copying its tasks. Remove completed work; history belongs in the [archive](../openspec/changes/archive/). Branch links below point to reviewed revisions, not shipped features.

## Already planned

- **#9a Separate installer access from administrator sign-in.** [split-panel-credentials](https://github.com/satanmaker/gowave-auto-nginx/tree/d4a74303e7d93785caace53487cdb6415d0b365c/openspec/changes/split-panel-credentials) owns migration, scoped management access, recovery and continued operation after a password change. It retains a separate, restricted subscription token for external integrations. [panel-login-guide](https://github.com/satanmaker/gowave-auto-nginx/tree/2899cb880c260d45c5beb2bb46ddf5c8c575b4b2/openspec/changes/panel-login-guide) owns first-login guidance and the menu. Deleting the administrator note depends on acceptance of the split. No separate token project or portal.

## P1 — Reliable operation

### #7a Panel service after updates (includes #27)

[GoWave's service installer](https://github.com/aaaSaZaN/gowave/blob/v1.5.0/backend/internal/serviceunit/install.sh) adds a writable path also declared by [our unit](../modules/panel.sh). Capture effective systemd properties after an in-panel update and resume. If duplicate entries cause a false rejection, accept only an equivalent set of approved paths. Reject extra write access and preserve operator settings. Check both Panel roles after update, restore and rollback; report effective isolation separately from service health. Verify why `CAP_NET_BIND_SERVICE` is needed before changing either policy.

### #1 Reapply only what changed

[Node reapply](../gowave-auto.sh) sends the full provisioning payload and reconciles the profile. Preserve that command's responsibilities for profiles, routing, geodata and cascades; do not turn it into an NGINX-only repair. Coordinate with [Xray modernization](https://github.com/satanmaker/gowave-auto-nginx/tree/ec9e8149f9335a68d25697e03d96641c524d00b9/openspec/changes/modernize-xray-profiles-and-geodata) before defining an unchanged installation.

On a healthy, unchanged Node, prove no package or certificate work, file rewrite, reload or restart. Repair only owned differences, disclose interruptions before consent and verify rollback. Check process identity, served certificates and client traffic. Preserve SSH trust, locking and recovery; never silently reinstall a missing Node.

### #25 Management mTLS expiry

[GoWave issues](https://github.com/aaaSaZaN/gowave/blob/v1.5.0/backend/internal/keygen/keygen.go) Node and Panel client certificates with different lifetimes. Extend [connection diagnostics](../modules/verify_node_mtls.py) to report actual validity and the earliest expiry across the active Node, Panel client and CA certificates. Distinguish missing evidence, not yet valid, expiring and expired. Test boundary dates and document verified renewal, revocation and recovery options or their absence. Do not infer dates from installation time or confuse certificates with API tokens.

## P2 — Targeted checks

| ID | Question | Completion criteria |
|---|---|---|
| #12 | Does the running Xray match the selected release? | Compare the [selected version](../modules/xray_core.sh), installed binary and running process on Local and Remote nodes after update and clean restore. Confirm traffic and Format v1 compatibility. Record any reproducibility gap before proposing version switching. |
| #8 + #29 | Do public names reach only intended services? | Reuse existing [routing cases](../tests/cases/catalog.yaml). Cover Panel and Node names, aliases, HTTP/1.1 Host, HTTP/2 authority, intended Cover responses and internal listener isolation. Preserve ACME, subscriptions and transports. Require evidence before changing routing; no blanket `421`. |
| #28 + #30 | What protection is missing at administrative sign-in? | [GoWave's auth routes](https://github.com/aaaSaZaN/gowave/blob/v1.5.0/backend/internal/server/server.go) limit body size, which is not an attempt limit. Check effective login protections before adding route-specific limits. Preserve shared-IP access and subscription refreshes. Extend the [existing bilingual guidance](SETUP_WIZARD.md) with when to contact the provider about link saturation, not another DDoS feature. |
| #22 | Is a proposed Panel or Node upgrade compatible? | Before changing pins, test the changed component against its pinned counterpart and the intended pair on Debian 13. Record versions, digests, revision, install and upgrade results, registration, applied configuration and real client transfer. Retain normal release checks. [Installer publication](https://github.com/satanmaker/gowave-auto-nginx/tree/034dd86e5c4daec0c302e27852406dc2772313c3/openspec/changes/unified-release-pipeline) does not test dependency candidates. |

## Acceptance gaps

Reuse [the user-journey test work](https://github.com/satanmaker/gowave-auto-nginx/tree/74d03b4317b2c43786e2882b2f7bb8eeef1c3748/openspec/changes/replace-mocked-tests-with-user-journeys). A container run, a VM reboot and a live installation prove different things.

- **#2 Environment-driven Node registration.** Keep one `MN-ENV-CONTRACT` installation. Use non-default SSH settings and a distinct Vision name; prove the actual connection and exact Node → profile → inbound → Host associations, not a global count. Verify cleanup on failure. Interactive wizard coverage does not exercise these inputs.
- **#10 Live Panel inventory.** [Xray modernization owns the expected object graph](https://github.com/satanmaker/gowave-auto-nginx/blob/ec9e8149f9335a68d25697e03d96641c524d00b9/openspec/changes/modernize-xray-profiles-and-geodata/specs/live-vps-e2e/spec.md). Close the [container-only CLUS-01…03 gap](../tests/cases/PARITY.md) in live verification. Compare both nodes, computed profiles, Host fields and exact Internal Squad membership against the installation plan, not fixed counts or another API response. Distinguish mismatches from unreadable evidence; retain no raw configurations.
- **#26 Node API isolation across transitions.** Extend existing firewall and cold-boot checks through restart, full reboot, update and rollback. Observe effective rules and allowed and denied connections throughout transitions on IPv4 and enabled IPv6. Require local-only access on All-in-One, configured Panel sources plus local checks on Remote nodes, and no Local node on Panel-only. A new boot ID or working subscription alone is insufficient.

### #24 Release-stage live VPS acceptance for both installer journeys

Owns [deferred tasks 4.2–4.4](../openspec/changes/archive/2026-12-07-installer-journey-repair/tasks.md). On two clean disposable Debian 13 VPSs, use the same frozen release candidate and the documented wizard without manual repairs:

1. **Quick start:** begin with provider DNS and no `systemd-resolved`. Verify the package transition, next DNS-dependent download, served certificates, both registrations, usable subscriptions and temporary SSH cleanup.
2. **Add a Node to a ready Panel:** use a DNS name for SSH and `NL 2` as the display name. Verify the exact name and resolved address in the Panel API, working access and removal of temporary keys and timers.

Record revision, topology, initial conditions and sanitized results for each journey. Do not publish addresses, credentials or subscription URLs. An unfinished journey is not a pass.

## На потом: проверка в условиях эксплуатации

После приоритетных работ по безопасности. Расширять [существующие сценарии](../tests/cases/catalog.yaml), а не дублировать их. Учёт и замену изолированных проверок ведёт [отдельный план](https://github.com/satanmaker/gowave-auto-nginx/tree/05cf6969ae54cd07b5acfd53bb83ef2c4eb2f1bc/openspec/changes/enforce-integration-only-verification).

- **#31 Диагностика отказов.** До очистки сохранить обезличенную хронологию по идентификатору передачи: клиент, сеть, нода, получатель, ответ, состояние служб и ресурсов. Отличать отсутствие наблюдений от нулевых показаний. Сохранить первый отказ даже после восстановления.
- **#32 Жизнь сервера.** На Debian 13 без сброса состояния пройти путь от интерактивной установки и выдачи подписок через добавление ноды, ручные изменения, обновление с поддерживаемых опубликованных релизов, продление сертификатов, перезагрузку и аварию до восстановления на новом сервере. Сверять прежние подключения, права, идентификаторы, отсутствие дублей и сохранность чужих настроек. Снимки — для диагностики, приёмка — с исходной установки.
- **#33 Изоляция пользователей.** Проверить разные права на ноды, сроки, лимиты и отзыв во время разрыва связи с панелью. После синхронизации и восстановления сверить новые и открытые соединения с заявленной политикой, исключить доступ к чужим данным и сбои у остальных пользователей.
- **#34 Сеть и аварии.** В изолированной сети варьировать потери, задержку, полосу, MTU, DNS и доступность IPv4/IPv6; обрывать SSH. В QEMU отключать питание в подтверждённой фазе записи, обновления, регистрации, копирования и восстановления. Проверять целостность и штатное продолжение либо безопасный отказ без ручного ремонта.
- **#35 Нагрузка и утечки.** Во время обслуживания держать параллельные и длительные TCP/UDP-сеансы. За 6–24 часа и после снятия нагрузки сравнить ошибки, задержки, время восстановления, память, процессор, процессы, дескрипторы, журналы, SQLite/WAL и остатки ресурсов. Различать утечки продукта и стенда.
- **#36 Приложения — отложено.** Вернуться при отдельном решении о совместимости. Отличать проверку формата и движка от импорта, обновления, передачи и отзыва в официальном приложении. Начать с проверки осуществимости на v2rayNG в одном Android-эмуляторе; Linux-приложения запускать по очереди. Windows, Apple и отдельный тестовый роутер — только по потребности. Не заявлять поддержку непроверенных платформ.

Тяжёлые проверки — по расписанию или перед выпуском, с ограничением ресурсов, без умножения матрицы каждого PR. Внешнюю сеть проверять на одноразовых VPS только по команде оператора.

## Revisit only when triggered

| ID | Trigger | Boundary |
|---|---|---|
| #5 + #23 | Repeated repository outages or measured duplicate downloads materially delay acceptance. | Separate APT availability from release caching. Preserve signed metadata and freshness; recheck archive digests on every use. Keep real download and rejection tests uncached. |
| #11 | A supported deployment cannot use HTTP-01. | Evaluate DNS-01 for one provider, with scoped credentials, renewal, recovery and verification of the served certificate. |
| #18 | Measured sequential setup time blocks a real multi-node deployment. | Overlap only independent host work. Keep prompts and shared writes serialized; prove stable identities, per-node cleanup and resume after partial failure. |
