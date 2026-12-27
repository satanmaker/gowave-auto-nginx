# Глоссарий / Glossary

Единый словарь GoWave Auto NGINX для интерфейса, документации, спецификаций и машинных контрактов. Английские названия компонентов и идентификаторы API не переводятся в коде. Русская проза использует русские термины из таблицы.

## Компоненты, серверы и топологии

| English | Русский | Определение |
| --- | --- | --- |
| Panel | Панель | GoWave UI, REST API, пользователи, подписки и SQLite; служба `gowave.service`. Управляет конфигурацией всех нод через mTLS. |
| Node | Нода | GoWave Node и управляемый им Xray-core. Отдельная служба наблюдения за Xray не создаётся. |
| Server / VPS | Сервер / VPS | Машина, на которой размещены компоненты. |
| Panel server | Сервер панели | Сервер с Панелью и NGINX; может содержать локальную ноду. |
| Node server | Сервер ноды | Сервер с нодой и NGINX без Панели. |
| Local node | Локальная нода | Нода на сервере панели. |
| Remote node | Удалённая нода | Нода на отдельном сервере; использует тот же контракт управления, что локальная. |
| Panel-only | Только панель | Панель и NGINX без локальной ноды и трафиковых входящих подключений. |
| All-in-One (AIO) | Всё на одном сервере | Панель, NGINX и локальная нода на одном сервере. |
| Multi-node | Мультинодовая схема | Панель управляет несколькими нодами; размещение каждой задаётся отдельно. |
| Setup Wizard | Мастер настройки | Интерактивный сбор, проверка и подтверждение плана. Допустимые формы: Мастер настройки, мастера настройки, мастеру настройки, мастером настройки, мастере настройки. |

## Домены и сайт-прикрытие

| English | Русский | Определение |
| --- | --- | --- |
| Panel domain | Домен панели | UI/API/подписки и TLS-транспорты локальной ноды; её основной TLS-сертификат также используется Hysteria2 на UDP/443. Например, `panel.example.com`. |
| Node domain | Домен ноды | Основное публичное имя удалённой ноды: XHTTP/WS/gRPC, сайт-прикрытие и Hysteria2 на UDP/443. Например, `node.example.com`. |
| REALITY domain | Домен REALITY | SNI для VLESS REALITY и его неаутентифицированного перехода на сайт-прикрытие. Например, `cdn.example.com`, отдельно от домена сайта-прикрытия. |
| Vision domain | Домен Vision | Отдельное имя опционального VLESS TLS Vision; соответствует `--vision-domain` и `GOWAVE_VISION_DOMAIN`. Например, `vision.example.com`. |
| Protocol pack | Набор протоколов | Набор входящих подключений сервера: `1` — базовый (REALITY, XHTTP, Hysteria2), `2` — с Vision, `3` — с совместимыми транспортами (WebSocket, Trojan gRPC), `4` — с Vision и совместимыми транспортами; задаётся `--protocol-pack`, `GOWAVE_NODE_PROTOCOL_PACK` и `state.json` (`protocolPack`). |
| Cover domain | Домен сайта-прикрытия | Явно выбранное публичное имя на сервере панели, например `example.com`. Обязательно в интерактивном плане нового сервера панели в Мастере настройки. При позиционной установке опционально через `GOWAVE_COVER_DOMAIN`: если не задано, не выводится из других имён и не добавляется в маршруты или SAN. |
| Cover site | Сайт-прикрытие | Статический многофайловый сайт из `assets/cover-sites/`, не открытый прокси и не интерфейс Панели. |
| www alias | Псевдоним www | Опциональное имя `www.example.com`, подтверждённое DNS и владением сервера панели; перенаправляет на домен сайта-прикрытия. |
| Certificate lineage | Линия сертификата | Выбранный каталог Certbot с сертификатом, ключом и политикой продления; путь может содержать числовой суффикс. |

## Panel API и жизненный цикл

| English | Русский | Определение |
| --- | --- | --- |
| Host record | Запись Host | Запись маршрута подписки в Panel API, связывающая публичное имя/IP и входящее подключение. Не сервер. |
| Config Profile | Профиль конфигурации | Набор входящих подключений одной ноды в Panel API; управляемое имя — `GoWave Node <name> Profile`. |
| Inbound | Входящее подключение | Конфигурация серверного протокола Xray, принадлежащая активному профилю ноды. |
| Internal Squad | Внутренняя группа | Объединение входящих подключений для выдачи пользователям. |
| Deployment plan | План развёртывания | Подтверждаемые роли, имена, адреса, настройки и владение сертификатами до изменений сервера. |
| Draft | Черновик | Сохранённый план без секретов; сам по себе не доказывает готовность сервера. |
| State | Состояние | Версионированный `state.json` с идентичностью и UUID управляемых ресурсов. |
| Recovery journal | Журнал восстановления | Долговечные сведения о стадиях транзакции и восстановлении. |
| Before-image | Снимок до изменений | Состояние принадлежащих транзакции ресурсов до их изменения. |
| Rollback / compensation | Откат / компенсация | Восстановление принадлежащих транзакции изменений без удаления чужих ресурсов. |
| Reconcile | Сверка состояния | Сопоставление записанного состояния с независимым чтением Панели и сервера. |
| Resume / retry | Продолжение / повтор | Выполнение подтверждённой незавершённой работы с проверкой идентичности сервера. |
| Readback | Контрольное чтение | Проверка фактически применённого состояния со стороны, о которой делается утверждение. |

В описании VPS используется «сервер», `Panel server` или `Node server`. Слово `Host` в модели Панели означает только `Host record`. Технические конструкции сохраняют своё значение: HTTP `Host` header, SSH `host key`, `known_hosts`, а также `Per-host` и `on fresh host` в технических заголовках. Это не названия ролей серверов.

Токены подписки: `VLESS-REALITY`, `VLESS-VISION`, `VLESS-XHTTP`, `VLESS-WS`, `TROJAN-GRPC`, `HYSTERIA2`. При первом упоминании опционального профиля используется полное название VLESS TLS Vision, далее — Vision.

## Каскадная маршрутизация

| English | Русский | Определение |
| --- | --- | --- |
| Cascade | Каскад | Двухзвенная связь маршрутизации `Entry node -> Trunk -> Exit node` (двудольный граф `M × N`, `Entry ∩ Exit = ∅`). |
| Entry node | Входная нода | Нода, принимающая клиентские подключения и направляющая разрешённый трафик в магистраль к выходной ноде либо локально по общей политике `server-routing`. |
| Exit node | Выходная нода | Нода, принимающая трафик магистрали на свой штатный вход REALITY и выпускающая его в интернет. |
| Trunk | Магистраль | Шифрованное соединение `VLESS + REALITY + xtls-rprx-vision-udp443` от входной ноды к выходной через общий служебный аккаунт. |

## Запрещённые синонимы

Следующая таблица предназначена только для распознавания прежних обозначений, а не для их использования в обычной прозе.

<!-- terminology-guard: allow-legacy-list-start -->
| Не использовать | Каноническая замена |
| --- | --- |
| master, Master server, мастер как роль сервера | Panel, Panel server / Панель, сервер панели |
| worker, Edge Worker, воркер, узел, узлы | Node, Remote node / нода, удалённая нода |
| хост в значении VPS | Сервер |
| cover apex, camouflage domain | Cover domain либо REALITY domain — по действительной роли |
| camouflage, decoy, static cover, камуфляж, заглушка, маскировочный сайт | Cover site / сайт-прикрытие |
| апекс в названии роли | Cover domain / домен сайта-прикрытия |
| XTLS domain, Домен XTLS, VLESS-XTLS | Vision domain / домен Vision, VLESS-VISION |
| Голое «мастер» в интерфейсе | Полная форма «Мастер настройки» в нужном падеже |
| Bridge, Bridge node, Мост, мост в значении каскадной роли | Cascade / Каскад, Entry node / Входная нода |
<!-- terminology-guard: allow-legacy-list-end -->

## Карта переименований машинных контрактов

Чистый срез не предусматривает алиасов, двойного чтения или автоматической миграции старых установок. Существующие установки требуют повторного развёртывания либо ручного обновления согласованного набора контрактов.

<!-- terminology-guard: allow-legacy-list-start -->
| Область | Прежний контракт | Новый контракт |
| --- | --- | --- |
| Env | `GOWAVE_WORKER_DOMAIN` | `GOWAVE_NODE_DOMAIN` |
| Env | `GOWAVE_WORKER_PRIMARY_CERT_DIR` | `GOWAVE_NODE_PRIMARY_CERT_DIR` |
| Env | `GOWAVE_WORKER_INTERACTIVE_DEPLOYMENT` | `GOWAVE_NODE_INTERACTIVE_DEPLOYMENT` |
| Env | `GOWAVE_WORKER_LEASE_TOKEN` | `GOWAVE_NODE_LEASE_TOKEN` |
| Podman env | `GOWAVE_PODMAN_MASTER_ADDRESS` | `GOWAVE_PODMAN_PANEL_ADDRESS` |
| Живая приёмка, 22 env | `MASTER_*`, `WORKER_*`, `EXPECTED_MASTER_EGRESS_IP`, `EXPECTED_WORKER_EGRESS_IP` | `PANEL_*`, `NODE_*`, `EXPECTED_PANEL_EGRESS_IP`, `EXPECTED_NODE_EGRESS_IP` |
| `state.json` | роли `master` / `worker`, `workerDomain` | `panel` / `node`, `nodeDomain` |
| Отчёт безопасности | `role: worker`, `master_sources` | `role: node`, `panel_sources`; остальные роли `aio` / `panel-only` |
| CLI безопасности | `--worker-security-readback` | `--node-security-readback` |
| Агрегат безопасности | `master`, `workers`, `decided_by: master`, stdin `{"workers"}` | `panel`, `nodes`, `decided_by: panel`, stdin `{"nodes"}` |
| CLI агрегата и код отказа | `--master`, `--workers`, `WORKER_READBACK_FAILED` | `--panel`, `--nodes`, `NODE_READBACK_FAILED` |
| Журнал отката | `rollback_sides.worker` | `rollback_sides.node` |
| Снимки и владение | `worker-targets-before-image`, `.worker-targets.`, `worker-install-ownership.json`, `.worker-ownership.` | `node-targets-before-image`, `.node-targets.`, `node-install-ownership.json`, `.node-ownership.` |
| Привязка сервера | `gowave-worker-binding-v1` | `gowave-node-binding-v1` |
| SSH-стадии | `GOWAVE-WORKER-STAGE:{hardening,acme,verification}` | `GOWAVE-NODE-STAGE:{hardening,acme,verification}` |
| ACME-транзакции | `master_install`, `^worker_install_[A-Za-z0-9._-]{1,100}$` | `panel_install`, `^node_install_[A-Za-z0-9._-]{1,100}$` |
| NGINX HTTP-01 ноды | `00-worker-acme-challenge.conf`, `00-bootstrap-worker-acme.conf` | `00-node-acme-challenge.conf`, `00-bootstrap-node-acme.conf` |
| NGINX журналы ноды | `00-gowave-worker-log-formats.conf` | `00-gowave-node-log-formats.conf` |
| NGINX HTTPS ноды | `gowave-worker-https.conf` | `gowave-node-https.conf` |
| NGINX сайт ноды | `gowave-worker-decoy.conf` | `gowave-node-cover.conf` |
| NGINX Vision ноды | `gowave-worker-vision-fallback.conf` | `gowave-node-vision-fallback.conf` |
| NGINX Stream ноды | `gowave-worker-stream.conf` | `gowave-node-stream.conf` |
| NGINX форматы и переменные | `gowave_worker_http_refusal`, `$gowave_worker_http_refused`, `gowave_worker_refusal`, `gowave_worker_cover` | `gowave_node_http_refusal`, `$gowave_node_http_refused`, `gowave_node_refusal`, `gowave_node_cover` |
| NGINX сайт и журнал | `gowave-decoy.conf`, `gowave-decoy-access.log`, `DECOY_ACCESS_LOG` | `gowave-cover.conf`, `gowave-cover-access.log`, `COVER_ACCESS_LOG` |
| План | `GOWAVE_PLAN_CAMOUFLAGE_NAME`, `GOWAVE_PLAN_NODE_CAMOUFLAGE` | `GOWAVE_PLAN_REALITY_NAME`, `GOWAVE_PLAN_NODE_REALITY` |
| Миграция и ввод | `rendered.decoy_names`, `NODE_INPUT_WORKER_DOMAIN`, `PREFLIGHT_WORKER_*` | `rendered.cover_names`, `NODE_INPUT_NODE_DOMAIN`, `PREFLIGHT_NODE_PAYLOAD_*`; компонент `node-payload`, отдельно от `PREFLIGHT_NODE_*` / `node` для `node add` |
| Профиль Panel API | `GoWave MVP Unified Profile - <name>`, `GoWave Worker <name> Profile` | `GoWave Node <name> Profile` |
| Подписка | `VLESS-XTLS` | `VLESS-VISION` |
| E2E CLI | `--worker-vision`, `--vision` | `--node-protocol-pack`, `--protocol-pack` |
| Матрица | `nodes: [master, worker]`, `vision_combinations: [neither, master-only, worker-only, both]` | `nodes: [panel, node]`, `protocol_packs: [1, 2, 3, 4]`, `protocol_pack_pairs: ["1-1", "1-2", …]` |
| Runtime живой приёмки | `/run/live_vps_worker_lease`, `/run/live_vps_strace/worker_dispatch.trace` | `/run/live_vps_node_lease`, `/run/live_vps_strace/node_dispatch.trace` |
| Ключи отчётов | `master_*`, `worker_*`, `is_decoy`, `cover_apex` | `panel_*`, `node_*`, `is_cover`, `cover_domain` |
| Модуль E2E | `tools/podman_e2e/worker_journal.py` | `tools/podman_e2e/node_journal.py` |
| Три тестовых модуля | `tests/test_podman_worker_{journal,state,subscriptions}.py` | `tests/test_podman_node_{journal,state,subscriptions}.py` |
| Два тестовых модуля | `tests/test_worker_{journal_reconcile,rollback_intent}.py` | `tests/test_node_{journal_reconcile,rollback_intent}.py` |
| Case ID (36) | `DECOY-01`, `NGX-DECOY-ROUTE`, `MN-WORKER-*`, `NGX-WORKER-ACME80`, `PODNET-MASTER-ADDR`, `MN-DP-master-*`, `MN-DP-worker-*`, `WRK-01..06` | `COVER-01`, `NGX-COVER-ROUTE`, `MN-NODE-*`, `NGX-NODE-ACME80`, `PODNET-PANEL-ADDR`, `MN-DP-panel-*`, `MN-DP-node-*`, `NODE-01..06` |
<!-- terminology-guard: allow-legacy-list-end -->

## Технические исключения и контроль

Термины процессов и директив NGINX, параллельного исполнения CI и внешние протокольные идентификаторы не обозначают роли GoWave и сохраняются:

<!-- terminology-guard: allow-legacy-list-start -->
- NGINX: `master process`, `to the master:`, `worker_processes`, `worker_connections`, `worker generation`, `worker process`, а также идентификаторы перезагрузки NGINX (`NGINX master`, `after_workers`, `before_workers`, `worker_pids`, `wait_for_new_workers`, `read no worker`, `master_pid`, `Master running`, `master running`).
- Параллельное исполнение CI: `--workers` и `max_workers` в запуске Podman-приёмки; старая параллельная обвязка unittest удалена.
- Системные и протокольные термины: `ControlMaster` (SSH), `sqlite_master` (SQLite), защита от плавающей git-ветки `"master"`.
- Протоколы и внешние проекты: `xtls-rprx-vision`, `XTLS/Xray-core`, `github.com/XTLS/`.
- Сетевые выражения (не роли GoWave): `Podman bridge`, `bridge network`, `network bridge`, `internal bridge`.
<!-- terminology-guard: allow-legacy-list-end -->

## Проверка и доказательства

| Термин | Значение | Не путать с |
|---|---|---|
| Перечень проверок | `tests/cases/check-inventory.yaml`: одна запись на исполняемую проверку с путём, местом, отпечатком, категорией, поведением, решением и обоснованием. Сверяется `python3 -m tools.mock_audit` по всему дереву (Python AST, Bash, heredoc, `run:` CI). | Историческая миграция `migration.yaml` (только прежние источники и `closed_sources`). |
| Реальное измерение | Результат, полученный действующим процессом, файлом или сетью (DNS, ICMP, HTTPS, код возврата дочернего процесса) на настоящей цели стенда. | Подготовленный ответ или подмена системной команды; локальное измерение не подтверждает доступность из другой страны. |
| Статический контракт | Проверка реальных файлов, манифестов, схем и связей каталога без запуска проверяемого поведения. | Доказательство работоспособности функции; для неё нужна интеграционная история. |
| Требование анализа PR | Для неоднозначного случая до принятия описаны взаимодействие, реальное наблюдение и отсутствие потери наблюдаемых исходов. | Ослабление утверждения или удаление покрытия до подтверждения замены. |

Автоматическая проверка терминологии запускается командой `python3 -m tools.terminology_guard --self-check`. Нормативные перечни прежних обозначений разрешены только внутри явно размеченных блоков или строк; остальная проза того же документа проверяется. Исторические изменения, исследовательские материалы и документы разбора инцидентов не переписываются.
