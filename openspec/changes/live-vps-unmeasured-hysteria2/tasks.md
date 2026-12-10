# Tasks

## 1. Замер пути UDP/443

- [x] 1.1 Добавить `tools/live_vps/pathprobe.py` с неизменяемым `PathVerdict` и чистой функцией `evaluate_path(...)` по таблице D2, включая смешанный захват, `undetermined` и причину `unknown`; проверить `tests/test_live_vps_pathprobe.py`: шесть строк таблицы, «чужая UDP-датаграмма рядом с нашей → direct», «чужой SYN без нашего TCP → unknown», «нет сводки → unknown, не blocked».
- [x] 1.2 Добавить `probe_udp_path(ssh, port, ...)`: два захвата (`udp` и `tcp`) на одном порту через `start_ingress_capture`/`stop_ingress_capture`, залп из пяти 1200-байтных датаграмм формы QUIC long header и одна TCP-попытка с таймаутом 5 с, остановка в `finally`; проверить тестом на фейковом SSH: оба захвата стартуют на одном порту, оба гасятся в `finally`, `datagrams_sent`/`datagrams_received` в записи, неудачная отправка даёт `unknown/send_failed`.
- [x] 1.3 Определить ожидаемый источник на каждом хосте через `get_control_ingress_ip` и записать наблюдённые адреса; проверить тестом, где Panel и Node сообщают разные адреса: вердикты независимы, `relayed` называет именно тот адрес, с которого пришли пакеты, а отчёт отдельно фиксирует, что общий адрес атрибуции (`resolve_attribution_source`) недоступен.
- [x] 1.4 Ключевать вердикт парой (хост, порт) и брать порт из инвентаря UDP-кейсов, а не из константы; проверить тестом с портом, отличным от 443: два порта дают две независимые записи.
- [x] 1.5 Зарегистрировать новые классы `TestCase` в `SUITES` файла `tests/run_ci.py`; проверить `python3 tests/run_ci.py --check-completeness` → `COMPLETENESS: PASS`.

## 2. Предупреждения и отчёт

- [x] 2.1 Добавить `tools/live_vps/advisories.py` (`acme_advisory`, `path_advisory`, `banner_lines(..., color)`) с единственным экземпляром текста на русском, рамкой ASCII и цветом только по явному параметру; проверить тестами: `staging` даёт блок об ACME, `production` с прямыми путями — одну нейтральную строку, `blocked` называет Panel/Node и оба счётчика, `color=False` не содержит `\x1b`.
- [x] 2.2 Переставить предупреждения в `tools/live_vps/reporting.py::write_summary_txt` (`:87`) перед `Phases Breakdown`, убрать ACME из подвала (`:113`), добавить счётчик не измеренных по причинам с ведёрком `unclassified` и состояние `path_probe: "not-run"`; проверить тестом, который читает `summary.txt` и сверяет порядок строк, счётчик и отсутствие escape-кодов.
- [x] 2.3 Сливать `unmeasured_reason` в сообщение JUnit в `build_test_cases_from_state` (`tools/test_live_vps.py:243`); проверить тестом: кейс с `unmeasured_reason: udp_path_blocked` даёт непустое `message`, содержащее причину.
- [x] 2.4 Зарегистрировать новые классы в `SUITES`; проверить `python3 tests/run_ci.py --check-completeness` → `COMPLETENESS: PASS`.

## 3. Классификация кейсов Hysteria2

- [x] 3.1 Заменить две inline-проверки транспорта (`tools/live_vps/traffic.py:427`, `:690`) одним помощником, возвращающим транспорт и порт; проверить тестами на обеих формах подписки (Xray `protocol: hysteria`, Mihomo `type: hysteria2`/`hysteria`) и на порту, отличном от 443.
- [x] 3.2 Сделать вердикт пути обязательным именованным параметром классификации кейса, чтобы забытый проброс не давал `PASS` для `relayed`; проверить тестом: вызов без вердикта падает, а `relayed` без явного согласия не даёт `PASS`.
- [x] 3.3 Пропускать UDP-кейс с вердиктом `blocked` до запуска клиента и записывать `INCOMPLETE` с `udp_path_blocked`; проверить тестом, что запрос не отправлялся, кейс остался в матрице, `expected_case_count` не нарушен, а TCP-кейс той же цели запустился.
- [x] 3.4 `relayed`, `undetermined` и `unknown` запускают кейс, но дают `INCOMPLETE` с собственной причиной и при успехе, и при провале; `direct` с провалом остаётся `FAIL`; проверить четырьмя тестами, включая `unknown` с причиной.
- [x] 3.5 Проверить `offload` раньше вердикта пути: кейс с `offload_packets > 0` остаётся `FAIL` при `relayed` и `unknown`, и агрегат даёт `FAIL`; проверить тестом `evaluate_traffic_suite_status` с записью `INCOMPLETE + offload_packets: 3` → `FAIL`.
- [x] 3.6 Хранить доказательство по сторонам (`panel_evidence`, `node_evidence`) и прикладывать его к любому не-`PASS` кейсу; `ingress_evidence: null` только когда не ответила ни одна сторона; проверить тестом на форме записи: завершившаяся сторона сохраняет счётчики при умершей второй.
- [x] 3.7 Зарегистрировать новые классы в `SUITES`; проверить `python3 tests/run_ci.py --check-completeness` → `COMPLETENESS: PASS`.

## 4. Проводка в фазах, повтор и оператор

- [x] 4.1 В `tools/test_live_vps.py` выполнить замер в `preflight` после сборки записи (`:529`) и до проверки `preflight_pass`, записать `results.preflight.udp_path` присваиванием по ключу и напечатать предупреждения; проверить `RunnerCase`-тестом: `result.json` несёт `udp_path`, а первые строки вывода — блок предупреждений.
- [x] 4.2 Выполнить замер в начале `traffic` после `sweep_stale_captures` (`:733`) и после получения подписок, записать `results.traffic.udp_path`, а `path_changed_since_preflight` — только при совпадении `run_id`, иначе `preflight_path_stale: true`; проверить `RunnerCase`-тестом с двумя разными вердиктами.
- [x] 4.3 Разрешить повтор фазы `traffic`, записанной `INCOMPLETE`, при совпадении run-id, коммита и отпечатка конфигурации (`tools/live_vps/runstate.py:38`, `:173`), оставив `PASS`/`FAIL` терминальными; проверить тестом: `INCOMPLETE` повторяется, `PASS` — нет, чужой run-id — нет.
- [x] 4.4 В `tools/live_vps/operator.py` показать следствие выбора ACME как часть вопроса и не печатать второй экземпляр баннера (раннер — единственный печатник); проверить тестом, что в выводе оператора нет блока предупреждений, а в выводе раннера он есть.
- [x] 4.5 Зарегистрировать новые классы в `SUITES`; проверить `python3 tests/run_ci.py --check-completeness` → `COMPLETENESS: PASS`.

## 5. Каталог приёмки и документ

- [x] 5.1 Добавить префиксы для двух новых требований (`ADV`, `PROBE`; `DP` и `PKT` уже существуют, поэтому четыре префикса добавить нельзя) и двенадцать строк в `tests/cases/scenarios.yaml` с `environment: live-only` и причиной; проверить `python3 -m tools.podman_e2e.catalog generate` и `check` → `CATALOG: PASS` при `live_total: 143`.
- [x] 5.2 Сдвинуть литеральные счётчики: `tools/podman_e2e/catalog.py:2475`, `tests/test_podman_catalog.py:517` (набор и число `live-only`), `docs/PODMAN_E2E_DISCOVERY.md:921`; проверить `python3 -m unittest tests.test_podman_catalog tests.test_podman_docs` зелёным.
- [x] 5.3 Проверить, что `tools/podman_e2e/skip_policy.py` (DP-14) не пинит изменившийся контракт `PASS`; при расхождении обновить фикстуры; проверить `python3 -m unittest tests.test_podman_skip_policy` зелёным.
- [x] 5.4 Добавить в `docs/LIVE_VPS_TESTING.md` раздел «When Hysteria2 is not measured»: три вердикта, причины `INCOMPLETE`, значения кода возврата 2 (включая «прогон не состоялся»), что `staging` — норма для приёмки, что production-пара нужна только для проверки импорта обычным клиентом, что приёмочный гейт с грязного пути не выполняется, и что правок роутера/VPN не предлагается; проверить `python3 -m unittest -v tests.test_terminology_guard`.
- [x] 5.5 Прогнать `python3 -m unittest discover -s tools/tests`, `python3 tests/run_ci.py --suite nonroot`, `python3 tests/run_ci.py --check-completeness` и `openspec validate live-vps-unmeasured-hysteria2 --strict`; приложить Ran/OK, `COMPLETENESS: PASS` и вердикт validate.

## Workflow follow-up

- После ревью синхронизировать дельту в `openspec/specs/live-vps-e2e/spec.md` и архивировать change (`openspec archive <name> -y`).
  Дельта уже синхронизирована 2026-12-10 (131 → 143 сценария), потому что каталог приёмки читает основную спеку;
  поэтому архивировать с `--skip-specs`, иначе дельта применится второй раз.
- Живой прогон на VPS не является задачей этого change: он проверяет поведение раннера на управляющей машине.
