# Приёмка ограничения проверок — 25 декабря 2026 года

Ревизия `6f98e49691926f9285baebec858c0cefb7317854` (чистое дерево; это коммит реализации, отчёт и отметки задач добавлены следующим коммитом). Полный набор Podman и живая приёмка не запускались: проверялись только затронутые сценарии и статический контур.

## Итоговая матрица затронутых сценариев

Чистое дерево `6f98e49691926f9285baebec858c0cefb7317854`, `--topology aio --all-distributions --only AIO-INSTALL,REACH-OPT-IN,REACH-PROVIDER,PROBE-CAPTURE,PROBE-DEGRADED`, каталог `matrix-189b24aa25914a14874bd57c0d217486`. В каждой ячейке 5/5 PASS, всего 20/20 исходов; `overall: PASS`, `reused: false`. Идентификаторы кандидата в `result.json` совпадают с `6f98e496...`.

| ОС | run_id | Результат |
| --- | --- | --- |
| Debian 12 | `podman-aio-20261225T193309-d66b97df` | PASS 5/5 |
| Debian 13 | `podman-aio-20261225T193309-f151052c` | PASS 5/5 |
| Ubuntu 24.04 | `podman-aio-20261225T193309-5d2f7a9d` | PASS 5/5 |
| Ubuntu 26.04 | `podman-aio-20261225T193309-7be4a419` | PASS 5/5 |

Прочитаны все четыре `summary.json`, все четыре `result.json` (по пять записей кейсов), `evidence/PROBE-DEGRADED.json` на Debian 13 целиком (8 измерений) и `evidence/PROBE-CAPTURE.json` выборочно для singular-сводки. Журналы внутри контейнеров по каждому шагу не перечитывались. В рабочем дереве `--artifact-root` не использовался; каталог прогона лежит в `/tmp/gowave-acceptance-clean`.

## Замена исходных изолированных проверок

Исходная база `fa3b57c` дала 5 единиц нарушения (в `tests/cases/check-inventory.yaml` — `resolved_violations`, `baseline_violations: []`). Все заменены до приёмки:

| Исходное нарушение | Замена и наблюдение |
| --- | --- |
| `tools/mock_audit.py:self_check` — прямой `audit(root)` в процессе | `self_check` запускает CLI `--root` отдельными процессами на временных деревьях; 8 сценариев: чистая копия, комментарии/документация/статический контракт, неизменённый исторический остаток, изолированный вызов без подмен, скрытый код в embedded/CI, неизвестный формат, неполный перечень. Негативные сценарии возвращают 1 с указанием места и причины. |
| `tools/podman_e2e/harness_audit.py:_heavy_timeout_synthetic_controls` | `check_heavy_timeout_controls` копирует реальные `tools/podman_e2e/*.py`, удаляет/уменьшает один реальный `timeout=` в `multi_node.py` и запускает CLI `--heavy-timeout-only --root`: чистая копия — 0, обе мутации — 1 с разными сообщениями. `harness_audit --self-check` PASS. |
| `check_traffic_capture_parser` — вызов парсера на литеральных сводках | Дубликат удалён. Реальные `PROBE-CAPTURE`/`PROBE-DEGRADED` читают настоящие сводки tcpdump: `1 packet captured` (singular), `5 packets captured`, `0` и отсутствие сводки после реального завершения tcpdump; все четыре ОС PASS. |
| `pathprobe_case.py:_DRIVER` — четыре вызова `evaluate_path` с готовыми словарями | Оставшиеся легальные вычисления идут по реальным наблюдениям: для отсутствующей UDP/TCP-сводки процесс tcpdump реально убивается после готовности (SIGKILL по дочернему PID), для «чужой датаграммы рядом» параллельный поток шлёт датаграммы с реального чужого alias, для foreign-only — реальный SNAT-only. Ошибка `send` по-прежнему обрабатывает настоящий отказ. На Debian 13 в чистом прогоне: порт 22/4449/4451/4452 — `unknown/capture_missing`, 4450 — `unknown/control_not_from_control_address`, 443 — `unknown/send_failed`, 4453 — `arrived/direct`, 4454 — `arrived/relayed`. |
| `reachability_case.py:_SERVER_SCRIPT` — `finished_result` по режиму | Сервер фикстуры вызывает отдельный `probe.py`: DNS-запрос по UDP к DNS-серверу стенда, реальный ICMP echo (сырой сокет, 3 отправки), реальный TLS/HTTP HEAD на цель `plan.target_ip:443`. Условия меняются реально: доступная цель, недоступный IP, DNS NXDOMAIN, DNS-ответ на чёрную дыру, отсутствующий probe-процесс, отсутствие покрытия страны, HTTP 503 и остановленный сервер. `REACH-OPT-IN` и `REACH-PROVIDER` 4/4 PASS; в `result.json` все ключи фактов истинны. Локальная проба подписана `LOCAL, Isolated test stand` и не выдаётся за другую страну. |

Дефектный прогон Debian 13 до исправления (`podman-aio-20261225T183928-9ba3db7a`): `REACH-OPT-IN`, `REACH-PROVIDER`, `PROBE-CAPTURE` прошли, `PROBE-DEGRADED` упал на драйвере из-за неразрешённой переменной и неверного разделителя NUL в фоновом процессе; исправленный повтор `podman-aio-20261225T184808-ea154b22` дал `PROBE-DEGRADED` PASS. Это подтверждает, что расширенный стенд различает сломанное и исправленное состояние.

## Переходы 3.1 в отдельной копии

В `/tmp/gowave-transition-copy` (рабочие изменения и активные дельты не архивировались) дельты применены по порядку. В каждом состоянии строки трассировки подготовлены без преждевременных строк в рабочем дереве; повторно использованные истории перенесены из `journeys_by_requirement` в сценарные строки, чтобы каждая пара имела одно место. Сценарий измерений связан с `REACH-OPT-IN` и `REACH-PROVIDER`.

| Состояние | Строк / пробелов | Проверки |
| --- | --- | --- |
| 1. `replace-mocked-tests-with-user-journeys` | 145 / 145 / 0 | trace strict, catalog, test_map, migration check+self-check, terminology, openspec 26/26 — PASS |
| 2. `fix-ci-green-after-acceptance-migration` | 147 / 147 / 0 | те же проверки — PASS |
| 3. `split-panel-credentials` | 147 / 147 / 0 | те же проверки — PASS; каталог перегенерирован под изменённые утверждения live-спеки, контракт redaction обновлён под новую формулировку, терминологические исключения восстановлены |
| 4. `enforce-integration-only-verification` | 152 / 152 / 0 | те же проверки — PASS; openspec 27/27 (добавлена основная `panel-service-access`) |

Для переходов исправлены только согласующие изменения: в тексте требований заменено запрещённое «заглушками» на «подменами», возвращён inline-маркер терминологии для замороженного пути и обновлены цитаты `shared_contracts.redaction`. Повторный запуск `catalog generate`, `catalog behaviors --write`, `trace --markdown`, `test_map generate` дал побайтно те же шесть файлов (`catalog.yaml`, `behaviors.yaml`, `PARITY.md`, `PODMAN_E2E_TRACEABILITY.md`, `PODMAN_E2E_BEHAVIORS.md`, `TEST_MAP.md`), без потери строк.

Подготовленные строки приведены в конце отчёта.

## Миграция и архивация 3.3

В действующем `migration.yaml` обновлены только три записи изменённых источников (`harness_audit.py`, `pathprobe_case.py`, `reachability_case.py`): baseline SHA-256; `closed_sources` сохранён (179 записей). `verification_migration check` и `self-check` PASS.

В копии `/tmp/gowave-archive-copy`: перенос изменения в `openspec/changes/archive/2026-12-25-replace-mocked-tests-with-user-journeys` — выбор однозначен, `MIGRATION: PASS` (122 источника, 179 закрытых); копирование в `tests/cases/verification-migration.yaml` — выбирается действующий файл, архив не изменён (SHA-256 `bf202ecab61219e5be9b83febdc9c4eb639cf43570d8d3004e86aa1a8ca48e8f`); после изменения `trace.py` проверка ожидаемо падает с указанием строки, обновление только этой записи в действующем файле возвращает PASS при неизменном архиве. Два активных кандидата отвергаются как неоднозначные (проверено self-check).

## Статический контур рабочего дерева

Пройдены: `source_syntax --self-check`, `terminology_guard --self-check` (0 нарушений), `readme_audit --self-check`, `ci_audit --self-check`, `mock_audit` (386 проверок, 0 остатка) и `mock_audit --self-check`, `runtime_inventory --self-check`, `verification_migration check` и `self-check`, `catalog check`, `trace --strict` (127/127, 0 пробелов), `gate --check` (5 обязательных проверок), `harness_audit --self-check`, `test_map check`, `openspec validate --all --strict` (26/26), `git diff --check` (чисто). Изменённые Bash-файлы отсутствуют; `bash -n`/ShellCheck не требовались. Не запускались: полный AIO, другие топологии, QEMU cold boot, живая VPS-приёмка, GitHub Actions.

## Подготовленные строки переходов

#### После replace-mocked-tests-with-user-journeys

| Требование / сценарий | Истории и аудиты | Задания |
| --- | --- | --- |
| Product acceptance follows the unmodified user journey: Interactive installation is driven through a real terminal | истории: AIO-INSTALL-WIZARD, PO-INSTALL-WIZARD, MN-CASCADE-INITIAL | All-in-One Podman Acceptance, Multi-Node Podman Acceptance, Panel-only Podman Acceptance |
| Product acceptance follows the unmodified user journey: Noninteractive installation is a separate supported path | истории: AIO-INSTALL, MN-INSTALL, PO-INSTALL | All-in-One Podman Acceptance, Multi-Node Podman Acceptance, Panel-only Podman Acceptance |
| Product acceptance follows the unmodified user journey: Test environment cannot prepare the application for the installer | истории: ENV-01, ENV-02, AIO-PACKAGES | All-in-One Podman Acceptance, Multi-Node Podman Acceptance |
| Acceptance never repairs the claimed installation result: Fresh Cascade uses the installer default user without supplementation | истории: PO-CASCADE-AUTO, MN-CASCADE-INITIAL | Multi-Node Podman Acceptance, Panel-only Podman Acceptance |
| Acceptance never repairs the claimed installation result: Explicit administration remains a legitimate user action | истории: PANEL-ACCESS-LIFECYCLE, PO-SQUAD, AIO-SERVICE-ACCESS | All-in-One Podman Acceptance, Multi-Node Podman Acceptance, Panel-only Podman Acceptance |
| User journey coverage spans deployment and lifecycle outcomes: Deployment variants produce their promised subscriptions | истории: AIO-INSTALL, MN-INSTALL, PO-INSTALL, AIO-CLIENT, SUB-SERVED, PO-HOST | All-in-One Podman Acceptance, Multi-Node Podman Acceptance, Panel-only Podman Acceptance |
| User journey coverage spans deployment and lifecycle outcomes: Fresh planned Cascade and interactive menu run without controlled probe setup | истории: PO-CASCADE-AUTO, PO-CASCADE-PAIR, PO-CASCADE-SHARED | Panel-only Podman Acceptance |
| User journey coverage spans deployment and lifecycle outcomes: Adding a node preserves the existing user experience | истории: MN-WIZARD-FLOW, MN-PARTIAL-SUCCESS, MN-NODE-NAME | Multi-Node Podman Acceptance |
| User journey coverage spans deployment and lifecycle outcomes: Routing and access changes are visible at the consumer | истории: AIO-SERVER-ROUTING, MN-SERVER-ROUTING, PO-CASCADE-PAIR, MN-CASCADE-2SERVER, AIO-NEG-DEST | All-in-One Podman Acceptance, Multi-Node Podman Acceptance, Panel-only Podman Acceptance |
| User journey coverage spans deployment and lifecycle outcomes: Lifecycle operations preserve usable access | истории: AIO-IDEMPOTENT, AIO-DOMAIN-CHANGE, AIO-DOMAIN-CHANGE-NEG, MN-RESTORE, MN-BACKUP, AIO-INTERRUPT, PANEL-ACCESS-LIFECYCLE | All-in-One Podman Acceptance, Multi-Node Podman Acceptance, Panel-only Podman Acceptance |
| Independent consumers prove delivery and deny bypass: Every expected connection is individually usable | истории: AIO-DP-REALITY-xray, AIO-DP-WS-mihomo, AIO-DP-XHTTP-xray, AIO-DP-TROJAN-GRPC-mihomo, AIO-DP-HYSTERIA2-xray, MN-DP-panel-WS-xray, MN-DP-node-REALITY-mihomo, MN-DP-node-HYSTERIA2-xray | All-in-One Podman Acceptance, Multi-Node Podman Acceptance |
| Independent consumers prove delivery and deny bypass: Cascade and UDP are attributed to the actual path | истории: PO-CASCADE-PAIR, MN-CASCADE-2SERVER, PROBE-CAPTURE, PROBE-DEGRADED | All-in-One Podman Acceptance, Multi-Node Podman Acceptance, Panel-only Podman Acceptance |
| Independent consumers prove delivery and deny bypass: A negative observation requires healthy controls | истории: PROBE-CAPTURE, PROBE-DEGRADED, AIO-NEG-DEST, AIO-NEG-PORT, AIO-PKT-02, MN-PKT-03 | All-in-One Podman Acceptance, Multi-Node Podman Acceptance |
| Test replacement is complete and falsifiable: A missing default permission makes fresh installation red | истории: PO-CASCADE-AUTO, MN-CASCADE-INITIAL, PO-SQUAD-REFUSED | Multi-Node Podman Acceptance, Panel-only Podman Acceptance |
| Test replacement is complete and falsifiable: Mocked coverage cannot survive migration under a new name | аудиты: mock-audit, harness-audit | Static Lint & Contracts |
| Traceability resolves executable journeys without unit registries: Catalog identities resolve through execution and reporting | аудиты: catalog-check, test-map | Static Lint & Contracts |
| Traceability resolves executable journeys without unit registries: Removing old tests does not leave hidden trace dependencies | аудиты: trace-check, mock-audit, verification-migration | Static Lint & Contracts |
| Cold boot evidence uses the installed disk: Installation and restore survive a genuine boot | аудиты: ci-audit | QEMU Cold Boot (${{ matrix.name }}) |

#### После fix-ci-green-after-acceptance-migration

| Требование / сценарий | Истории и аудиты | Задания |
| --- | --- | --- |
| All-in-One routing recovery requires observed evidence: Routing recovery is observed on the node | истории: AIO-SERVER-ROUTING-NEG | All-in-One Podman Acceptance |
| All-in-One routing recovery requires observed evidence: Diagnostic reuse does not replace clean acceptance | истории: AIO-SERVER-ROUTING-NEG, AIO-INSTALL | All-in-One Podman Acceptance |

#### После enforce-integration-only-verification

| Требование / сценарий | Истории и аудиты | Задания |
| --- | --- | --- |
| Podman journeys demonstrate changed behavior: Operator and client outcomes are observed directly | истории: PO-CASCADE-SHARED, PANEL-LOGIN-GUIDE, AIO-DP-WS-xray | All-in-One Podman Acceptance, Panel-only Podman Acceptance |
| Podman journeys demonstrate changed behavior: A regression journey distinguishes the faulty version | истории: PROBE-DEGRADED, AIO-SERVER-ROUTING-NEG, AIO-CHANNEL-ROLLBACK | All-in-One Podman Acceptance |
| Podman journeys demonstrate changed behavior: A container cannot reproduce a required condition | аудиты: catalog-check | QEMU Cold Boot (${{ matrix.name }}), Static Lint & Contracts |
| Podman journeys demonstrate changed behavior: Reachability verdicts follow measurements | истории: REACH-OPT-IN, REACH-PROVIDER | All-in-One Podman Acceptance |
| Podman journeys preserve observable coverage during replacement: An existing journey contains isolated assertions | истории: PROBE-DEGRADED, PROBE-CAPTURE, REACH-PROVIDER; аудиты: harness-audit, mock-audit | All-in-One Podman Acceptance, Static Lint & Contracts |

