# Tasks

## 1. Glossary and Terminology Guard

- [ ] 1.1 Update `docs/GLOSSARY.md` with canonical bilingual Cascade terms (`Cascade` / «Каскад», `Entry node` / «Входная нода», `Exit node` / «Выходная нода», `Trunk` / «Магистраль`) and forbid `Bridge` / «Мост» in active prose.
- [ ] 1.2 Добавить `docs/BRIDGE_NODE_STUDY.md` в `FROZEN`, а сетевые выражения (`Podman bridge`, `bridge network`, `network bridge`, `internal bridge`) — в `TECHNICAL` в `tests/test_terminology_guard.py`. В `tools/podman_e2e/topology.py` использовать одно из этих выражений. Проверить, что каноническая спека проходит после переноса дельты и что исключения не скрывают устаревшие термины в другой действующей документации.

## 2. Early Protocol & Core Verification Gate

- [ ] 2.1 Verify live Mihomo v1.19.34 YAML generation from GoWave v1.4.1 with `Host.vlessRouteId` on Hysteria2 and end-to-end UDP/443 delivery over `vision-udp443` до реализации раздела 4. Отдельно доказать сопоставление прежней прямой записи по точной исходной метке UUID и резервирование диапазона 16384..20479, отказ для чужой действующей метки и согласование изменений членств с правилами Xray. Если закреплённые версии не обеспечивают эти условия, не начинать зависимую реализацию до пересмотра дизайна.

## 3. Pinned Xray Geodata and Entry Sniffing Contract

- [ ] 3.1 Использовать установленный `add-server-routing` комплект Loyalsoldier, без второй доставки; проверить, что подготовка каскада не заменяет обновлённый выпуск данных, сохраняет `geodata.cron` и не конфликтует с локальным обновлением или восстановлением.
- [ ] 3.2 Проверить отказ с подсказкой `node reapply` при неготовой стандартной политике, а также блокировку рекламы на входе и на полезной нагрузке магистрали при её наличии в профиле выхода.
- [ ] 3.3 Support `routeOnly: true` sniffing for compiled Entry node inbounds without altering non-cascade `assets/xray/*.json` defaults, and verify with unit tests.

## 4. Persistent `M × N` Cascade State and Panel API Engine

- [ ] 4.1 Extend `state.json` (`schemaVersion: 2`) validation and `atomic_write_state` in `modules/api_client.py` with additive `cascades` schema (`M × N` bipartite `Entry ∩ Exit = ∅`, с локальным или удалённым входом, unique `(entry_node, exit_node)` pairs, `exit_dial_address != 127.0.0.1`, per-Entry unique `1..65535` `vlessRouteId`, zero secrets), plus graph validation unit tests.
- [ ] 4.2 Implement `provision_trunk_service_user` and Exit service squad (`GoWave Cascade Trunk Squad (<exit_name>)`) with unmanaged-user collision refusal, live `vlessUuid` lookup (never persisted in `state.json`), and Exit ref-counted deletion on `cascade remove`, verified by mocked Panel API unit tests.
- [ ] 4.3 Расширить `host_ownership()` до `(profile_uuid, inbound_uuid, node_ids, vless_route_id)`. Сопоставлять теги точно там, где входы ищут по тегу; в `provision_internal_squad` сверять уже разрешённые UUID входов. В `verify_node_associations()` и `modules/resume_reconcile.py` сверять прямые `nodes[].hostUuids` отдельно от `cascades[].managed_host_uuids`, не требуя одного Host на UUID входа. Проверить `1..N` каскадов и сохранение действующих прямых Host, включая `trojan-grpc`.
- [ ] 4.4 Implement fail-closed multi-Cascade Entry profile compilation in `modules/api_client.py`: `BLOCK` outbound `[0]`, `1..N` `cascade-trunk-<id>` outbounds (`vision-udp443`, `firefox`), `routing.domainStrategy: "AsIs"`, `DIRECT` `freedom.settings.finalRules`, SSRF/BitTorrent blocks, единая политика `server-routing` входной ноды для всех её каскадов (RU: десять `domain:`-суффиксов и `geosite:category-ru`, отдельно `geoip:ru`; CN/IR без новых суффиксов), с раздельными доменными и IP-правилами и без per-Cascade `entry_bypass`, string `vlessRoute: "<id>"` across the 5 `vlessRouteId`-native transports (excluding `trojan-grpc`), с непустыми списками десятичных строк `user` по матрице групп для каскада, обхода и прямых маршрутов; при пустом списке не генерировать разрешающее правило; verify via unit tests and `xray run -test`.
- [ ] 4.5 Implement Cascade Host projection (5 transports), Entry-ref-counted согласование допуска и выдачи по матрице групп без отключения прежних прямых Host; сохранение выведенных из обращения меток, and `subscription-labels` (`<entry_flag> <ENTRY_CC> → <exit_flag> <EXIT_CC> <TOKEN>` plus deterministic `<entry_part> → <exit_part> <TOKEN>` disambiguation) across `cascade-only`, `cascade+direct-exit`, and `custom` compositions with unit tests.
- [ ] 4.6 Не генерировать разрешающее правило без непустого списка строковых `user`; отказ при пустом списке, числах и отсутствующем поле. Проверить на закреплённом ядре, что правило без `user` не ограничивает выбор, `user: []` совпадает со всеми, а отсутствие правил уводит в первое исходящее `BLOCK`. Добавить модульные тесты компилятора.

## 5. Pure-API Cascade CLI, Recovery Transactions, and Lifecycle Integration

- [ ] 5.1 Add `cascade_add`, `cascade_remove`, and `cascade_reapply` (`VALID_OPS`, `OP_ALLOWED_STATES`, `record_rollback_sides`) to `modules/recovery.py` with unit tests for journal validation and multi-side rollback state transitions.
- [ ] 5.2 Реализовать `cascade status` и предварительные проверки аргументов и графа для `cascade add|remove|reapply`: без флагов SSH, с проверкой состава и чтением общей политики ноды без каскадных флагов обхода, кодами `0`/`1`/`2`. Обновить справку, `main_menu()` и сводку `cmd_status()`. Проверить выбор каждого прямого пути в `custom` независимо от другого. В `cascade add` показывать неблокирующее предупреждение для локального входа до изменений, включая запуск с `--yes`.
- [ ] 5.3 Implement pure-API transactional `cascade add|remove|reapply` in `gowave-auto.sh`: recovery snapshotting, Exit service provisioning, fail-closed Entry profile push, Step 6 Panel REST API convergence wait, Step 7 live Trunk/tamper probes (diagnosing missing legacy `.dat` assets with `node reapply` hint), Entry/Exit ref-counted cleanup, and reverse compensation; verify with mocked transaction/fault-injection tests.
- [ ] 5.4 Enforce fail-safe refusal on both `node remove` and `node rollback` in `gowave-auto.sh` resolving target nodes from `state.json` by IP or domain (failing closed if `state.json` is unreadable), verified with CLI unit tests.
- [ ] 5.5 Integrate Cascade preservation into `.dat`-backfilling `node reapply`, local-Exit `1..M` `domain-change` propagation (`domain_change_identity` + joint rollback), `channel` switching, and in-panel binary updates, verified with lifecycle unit tests.

- [ ] 5.6 Закрыть повторные `install` и `node add` для операций, которые перезаписывают профиль, ключи или права Host действующих каскадов либо защиту выведенных меток. Проверить отказ до изменений для локального входа, локального выхода и удалённых нод, а также успешное добавление независимой новой ноды.
- [ ] 5.7 Завершать пересборкой профиля входной ноды каждое изменение состава групп, которое выполняет установщик, и требовать `cascade reapply` после правок через Web UI. В ответе `cascade status` показывать, когда профиль собран и какие членства в него не попали. Проверить приёмочный сценарий отзыва: после пересборки сохранённая каскадная запись отклоняется, прямая продолжает работать.

## 6. Setup Wizard and Format v1 Backup/Restore

- [ ] 6.1 Сохранять план каскадов без секретов в `modules/deployment_state.py` и согласовать чтение черновиков в `modules/draft.sh`. Проверить сохранение и возобновление новых планов, а также чтение прежних черновиков без каскадов без изменения их сохранённой контрольной суммы.
- [ ] 6.2 Integrate optional 1..N Cascade Wizard prompts (`-t 0` terminal guard, `cascade+direct-exit` default, явный выбор прямых путей и просмотр итоговых прав до применения, локальный или удалённый вход и неблокирующее предупреждение для локального входа) in `modules/wizard.sh` and `modules/i18n.sh` using pure Panel API after normal `node add` SSH cleanup; verify with `bash -n`, `shellcheck`, and wizard unit tests.
- [ ] 6.3 Extend `assets/backup/gowave-backup.sh` Format v1 `node` scope with optional `geosite.dat`/`geoip.dat` (keeping legacy `.env`-only archives valid) and до остановки служб проверить итоговую пару архивной SQLite (`gowave.db`) и архивного либо сохраняемого `state.json`; покрыть отказ при несовместимости, неизвестной схеме и невозможности сохранить резервирование меток.

## 7. Podman E2E and Live VPS E2E Gates

- [ ] 7.1 Расширить `tools/podman_e2e/` для трёх и четырёх серверных ролей с отдельной Панелью. Добавить изолированный контрольный получатель HTTPS и UDP/443. Проверить построение топологии и зарегистрировать новые наборы в `tests/run_ci.py`.
- [ ] 7.2 Оформить в `tests/cases/` и пройти приёмку одной пары с отдельной Панелью: состав подписки, права и сохранение прежних подключений, учёт, входной QUIC и доставка UDP-нагрузки, отказ магистрали и отзыв.
- [ ] 7.3 Проверить 1 → 2 и 2 → 1 на четырёх серверах с отдельной Панелью: изоляцию выходов, сохранение другой связи и общего служебного доступа при удалении одной связи.
- [ ] 7.4 Проверить обе двухсерверные схемы: каскад и сохранение действующего прямого доступа в каждой, неблокирующее предупреждение для локального входа в мастере и `cascade add --yes`, смену домена локального выхода и совместный откат, восстановление Панели по дельте `backup-recovery`.
- [ ] 7.5 Extend `tools/live_vps/config.py` (`EXIT_*` optional keys in `WHITELIST_KEYS`) and `tools/live_vps/` runner for Cascade live E2E в обеих двухсерверных схемах и опциональной трёхсерверной across the 5 Cascade transports (real Xray & Mihomo subscriptions, Exit IP egress, отдельные доказательства входного QUIC и доставки UDP-нагрузки на конечный UDP/443, отсутствие переключения на прямой или другой выход при отказе магистрали, clean rollback/teardown); verify runner unit tests and run live gate when target hosts are attached (or explicitly report as unrun).

Для 7.2 и 7.5: подтвердить успешные прямую и каскадную передачи одним ID, превышение лимита только их суммой, переход в `LIMITED` без повторного начисления магистрали и отказ свежих соединений по обеим записям. Отдельно записать результат и окно наблюдения уже открытого Hysteria2/QUIC-соединения; не засчитывать его за доставку UDP-нагрузки на конечный UDP/443. Замеры в [§§5.8–5.12 исследования](../../../docs/BRIDGE_NODE_STUDY.md#58-отзыв-для-одного-id-подтверждён-в-изолированном-xray) — частичные доказательства, не основание закрывать эти задачи.

## Workflow follow-up

- Archive the change with `openspec archive add-cascade-routing` once implementation and acceptance gates pass, then verify `tests/test_spec_statements.py`, `tests/test_terminology_guard.py`, and `python3 tests/run_ci.py`.
