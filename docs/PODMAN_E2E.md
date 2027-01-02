# Podman Product E2E

`tools/run_podman_e2e.py` runs the shipped installer and the shipped Node
orchestrator on disposable systemd hosts and reports every acceptance case as a
structured result. The hosts are containers on the workstation; the checkout is
mounted read-only at `/repo`, and each run owns its own networks, volumes and
containers. No live host, live credential or public DNS name is involved.

What the suite accepts — the product's operator entrypoints, its install modes,
the topologies and which of them a case actually invokes, and the Panel API the
product's own client and the probes are written to — is recorded in
`docs/PODMAN_E2E_DISCOVERY.md`, a hand-maintained snapshot kept in step with
`gowave-auto.sh`, `modules/api_client.py`, the vendored Panel,
`tests/cases/matrix.yaml` and `tests/cases/catalog.yaml`; the nonroot suite
audits those sources rather than parsing this page.

## План одной истории

Чтобы увидеть путь до передачи через удалённую ноду, смените только среду:

```bash
python3 -m tools.run_acceptance --profile diagnostic --environment podman --distribution debian-13 --only MN-DP-node-REALITY-xray --plan
python3 -m tools.run_acceptance --profile diagnostic --environment qemu --distribution debian-13 --only MN-DP-node-REALITY-xray --plan
```

`--plan` читает реестр без обращения к целям. В `cells[].steps` сверяйте `step_id`, `input_state`, `depends_on` и `output_state`. Для выбора архива укажите `--runtime-archive PATH`: показ плана не проверяет его байты и не доказывает установку. Прежний `tools.run_podman_e2e --topology multi-node --only MN-DP-node-REALITY-xray` выбирает ровно один случай, а не все его предпосылки. По этому выбору нельзя подтвердить восстановление до расширения или регистрацию второй ноды. Новая диагностика включает зависимости, но не даёт допуска даже без фильтра.

## Осмотр до установки

На выделенном стенде с Podman и подготовленным образом Debian 13 из чистого рабочего дерева:

```bash
sudo python3 -m tools.run_acceptance --profile diagnostic --environment podman --distribution debian-13 --only local/traffic --identity-source local --preflight --output-dir artifacts/acceptance-inspection
```

Укажите новый каталог. Перед обращением к целям команда записывает `preparation.json` и для каждой ОС `expected-execution.json`. Без `--runtime-archive` поставка собирается из текущего коммита, с архивом — сверяется с воспроизводимой сборкой его ревизии. Отдельно записываются деревья продукта и средств проверки. Для `--identity-source github` нужны архив, переменные попытки GitHub Actions и `--preparation` с независимой записью подготовки, а не файл из проверяемого результата.

В `preflight.json` состояние `READY` означает готовность к шагу, а не прохождение истории. `INCOMPLETE` указывает на недостающее условие, `BLOCKED` — на зависимость от такого шага. Заранее неприменимые переходы перечислены отдельно в `not_applicable` полного плана. Осмотр не устанавливает продукт и не заменяет проверку установленной Панели.

### Подготовка отдельной пары Debian 13

```bash
sudo python3 -m tools.run_acceptance --profile diagnostic --environment podman --distribution debian-13 --only pilot/remote-exit --identity-source local --preflight --output-dir artifacts/pilot-inspection
```

Это отдельная проверка условий установки, регистрации и выхода одной удалённой ноды. Она не заменяет полный путь с восстановлением и двумя удалёнными нодами. Для осмотра нужны OpenSSH, `nsenter` и `curl` на машине запуска. Серверы получают разные ключи хоста. В `facts.targets` проверьте `access` для `panel` и `remote-node-1`: новый вход с терминалом проходит, после временного отзыва ключа он отклонён (`key_rejected`, не таймаут), прежний сеанс отвечает (`old_session_alive`), затем снова доступны новый вход и передача файла. Со стороны Панели отдельно сверяется ключ удалённой ноды.

В `facts.clients` указаны закреплённые версия и сумма архива клиента. В `facts.egress.samples` у клиента, Панели и удалённой ноды должны различаться источники, а каждому идентификатору запроса должна соответствовать одна запись получателя с той же суммой тела. Это контрольные запросы в отдельной сети, не передача через Xray. Осмотр удаляет одноразовые цели и ключи до выхода. Проверьте `cleanup` и `facts.leftovers`, затем по значению `facts.owner` сверьте метку `gowave.e2e.run` у контейнеров, сетей, томов и образов в том же привилегированном хранилище. Не удаляйте общий кэш.

### Передача через удалённую ноду

```bash
sudo env GOWAVE_PILOT_BLOCK_REMOTE=1 python3 -m tools.run_acceptance --profile diagnostic --environment podman --distribution debian-13 --only pilot/remote-exit --identity-source local --output-dir artifacts/pilot-denied
sudo python3 -m tools.run_acceptance --profile diagnostic --environment podman --distribution debian-13 --only pilot/remote-exit --identity-source local --output-dir artifacts/pilot-fresh
```

Первый запуск должен завершиться с кодом 1. Правило действует только внутри одноразовой удалённой ноды для TCP/443 от клиента. В `debian-13/result.json` проверьте у последнего шага `FAIL`, `facts.remote_block.outcome=REFUSED`, ненулевой счётчик `facts.remote_block.packets`, отсутствие записи с ID запроса клиента (`facts.receiver.matches=0`), доступность HTTPS-подписки (200), запрет прямого обхода (403) и отдельные контрольные записи получателя от обеих нод. Вторую команду запускайте после сверки уборки первой пары по `pair-state.json` и метке `gowave.e2e.run` из `owner`, отдельно от осмотра.

На чистой паре `install` и `node add` идут через новые терминалы SSH. Для `pilot/register` проверьте два профиля, Host и права обеих нод, коды отказа API выпусков на основной и контрольной целях, версию из статуса и бинарного файла, отказ без закрепления и отсутствие ядра на контрольной цели. Для `pilot/remote-exit` сопоставьте ID, длину и SHA-256 тела у `facts.client` и `facts.receiver`, а источник получателя — с `sources.node` в `before-transfer.json`. Нужны единственная запись и одно измерение. Это только Xray REALITY набора 1, не полный набор клиентов и не допуск к выпуску.

## Диагностическая установка из архива

```bash
sudo python3 -m tools.run_acceptance --profile diagnostic --environment podman --distribution debian-13 --only AIO-INSTALL --identity-source local --runtime-archive "$RUNTIME_ARCHIVE" --output-dir artifacts/acceptance-install
```

Рядом с архивом нужен его файл `.sha256`. До установки проверяются состав, суммы и соответствие сборке из указанной ревизии. В каталоге `/repo` на цели находится только содержимое поставки. `/harness` содержит средства наблюдения, а не запасную копию продукта. Для перехода `aio/install` в `legacy_observations` перечислены установка, ответ Панели с отдельного клиента и сверка файлов и суммы исходных байтов `distribution.json` на цели. `installation.json` ссылается на прежний отчёт. Это не исполнение `install.sh`: для будущей поставки установщика потребуются его собственные байты, контрольная сумма и независимая запись сборки.

## Управление нодами на чистой установке

Для каждого запуска укажите новый каталог. Первая команда проверяет отдельную Панель до и после первой регистрации. Вторая расширяет All-in-One двумя удалёнными нодами той же ОС. Клиент и получатель работают отдельно от трёх серверов.

```bash
sudo python3 -m tools.run_acceptance --profile diagnostic --environment podman --distribution debian-13 --identity-source local --only PO-SQUAD,PO-SQUAD-REFUSED --output-dir artifacts/panel-first
sudo python3 -m tools.run_acceptance --profile diagnostic --environment podman --distribution debian-13 --identity-source local --only MTLS-01,MTLS-02,MTLS-03,MTLS-04,MTLS-05,MTLS-06,MTLS-07,MTLS-08,MN-SSHKEY,MN-DUP-ADD,node-two/mn-add-node-refused,MN-OUTAGE,node-two/remove-and-return --output-dir artifacts/node-management
```

В GitHub Actions выберите `systemd-acceptance.yml` → `management` → `panel-only` или `expansion`. В `result.json` проверьте `saved` и `renewed` у каждого изменения состава, `control` при остановке, а у `MTLS-02` — здоровье с авторизацией и отдельный `control_http=401` без неё. `argv.remote.samples` — число выборок на ноде, а не число уникальных процессов; кратковременный запуск между выборками можно пропустить. На Панели отдельно учитываются вызовы `execve`. В `installation-state.json` проверьте уборку для каждой установки, в `preflight.json` — для осмотра. Эти проверки не заменяют матрицу клиентских протоколов.

## Подписки и права

В `systemd-acceptance.yml` выберите `subscriptions` → `edge`, `rights` или `packs`. Для локальной проверки Debian 13 используйте соответствующую команду:

```bash
sudo python3 -m tools.run_acceptance --profile diagnostic --environment podman --distribution debian-13 --identity-source local --only SUB-UA-ABSENT,SUB-UA-BLANK,SUB-EDGE,SUB-EDGE-BAD,SUB-COMPAT --output-dir artifacts/sub-edge
sudo python3 -m tools.run_acceptance --profile diagnostic --environment podman --distribution debian-13 --identity-source local --only SUB-SERVED,SUB-B64,AIO-REVOKE,MN-REVOKE --output-dir artifacts/sub-rights
sudo python3 -m tools.run_acceptance --profile diagnostic --environment podman --distribution debian-13 --identity-source local --only subscriptions/pack-2,subscriptions/pack-3,subscriptions/pack-4 --output-dir artifacts/sub-packs
```

`edge` проверяет заголовки и тела отказов на пяти адресах, предпросмотр, неверные цели и возврат шаблонов. `rights` начинает с локальной ноды и добавляет удалённую. `packs` создаёт три независимые установки для остальных наборов. В `result.json` у `SUB-B64` поле `source` указывает на единственную проверку импорта в `SUB-SERVED`. Сравните `client.imported.link_count` с `cross_representation_matches`, а у отзыва — `old_status` и `transfers` по каждому клиенту: старый профиль не оставляет метки, контрольный даёт одну запись. Пустой список Clash ожидается без Trojan и не считается успешной загрузкой Mihomo. Исходные профили доступны потребителю только до смены прав или шаблона, они не публикуются.

## Прямые подключения Xray и Mihomo

В `systemd-acceptance.yml` выберите `protocols` → `aio` для четырёх одиночных установок или `1-x`, `2-x`, `3-x`, `4-x` для пар. Первая цифра задаёт набор локальной ноды, вторая — удалённой. Например, чтобы проверить Vision поочерёдно на каждой стороне в Podman:

```bash
sudo python3 -m tools.run_acceptance --profile diagnostic --environment podman --distribution debian-13 --identity-source local --only protocols/1-2,protocols/2-1 --output-dir artifacts/protocols-vision
```

Каждый вариант начинается с чистой установки. Полный состав: `1`, `2`, `3`, `4`, `1-1`, `1-2`, `2-1`, `2-2`, `3-3`, `3-4`, `4-3`, `4-4`. Для двух пользователей проверяются исходная выдача (`create`) и `split-ru` (`split`); ссылки из base64 передаются только на первом шаге. Xray 26.11.9 дополнительно принимает `/json-old`. Сверьте `facts.controller` и `facts.identity` с закреплёнными архивами и процессами. В `combinations` у каждого сочетания должны быть `measurement_count=1` и уникальный `request_id`, совпадающий с записью `tcp` или `udp` в `facts.exchanges`. `catalog_step_id` обозначает исходный переход реестра, а `step_id` — фактическую установку. Контрольные попытки `control` не заменяют однократное измерение. Получатель видит выход ноды до NAT. Для одиночных наборов 3 и 4 у Trojan gRPC сверяйте также `bulk1`–`bulk3`: 512 КиБ, 2 МиБ и 16 МиБ в каждую сторону.

## Чтение результатов единой приёмки

`result.json` в каталоге ОС связывает шаг с `journey_id`, `step_id`, исходным и ожидаемым состояниями. Выходное состояние не достигнуто при отказе. Сочетания без измерений помечаются `NOT_RUN`. Сверяйте `expected_sha256` с исходным `expected-execution.json`, а `source_tree` и `harness_tree` — с деревьями соответствующих коммитов. `resource_observations` предназначены для измерений QEMU при установке, перезагрузках и изменении ресурсов; пустой список не доказывает минимум. Подробный результат Podman остаётся в `legacy/<run_id>/result.json` в закрытом формате v2. В JUnit `FAIL` — нарушение, `INCOMPLETE` — ошибка условий, `BLOCKED` и `NOT_RUN` — пропуски.

При первом `FAIL` исполнитель Podman до сбора диагностики записывает `first-failure.json`: границы времени UTC, объём выборки в выполненных случаях относительно плана и число файлов свидетельств. В `samples` для каждого доступного файла указаны байты и строки до диагностики, без самих журналов и аргументов. Сопоставляйте только общие шаги с одинаковыми входным состоянием, поставкой и сочетанием матрицы. Совпадения итоговых статусов недостаточно. При прерывании родитель передаёт сигнал дочернему процессу и ждёт завершения очистки. В `facts` смотрите `first_failure`, `interrupted`, `skipped`, `cleanup`. Принудительное уничтожение всей группы процессов не гарантирует завершения отчёта. Повторные сообщения одного отказа не являются новыми отказами.

```bash
python3 -m tools.acceptance_report --source "$RESULT" --require-profile development
python3 -m tools.acceptance_report --source "$COLD_BOOT_JSON" --environment qemu --output-dir artifacts/import-qemu
python3 -m tools.acceptance_report --source "$VPS_JSON" --environment live-vps --output-dir artifacts/import-vps
```

Первая команда отсекает диагностику, даже если нет фильтра и ревизии совпадают. Это не независимая проверка полноты. Две другие читают сохранённые материалы без обращения к целям, записывают `import.json` с суммой источника и не дают допуска. В QEMU сохраняется исходный файл; он подтверждает только записанные наблюдения. Для VPS создаются JSON, JUnit и сводка; отзыв доступа показан отдельно. Заблокированный шаг становится `NOT_RUN` с причиной. `PARTIAL` и `TEARDOWN_FAILED` не означают успех. Для VPS код 0 означает успех, 1 — отказ, 2 — неполноту либо ошибку входа. Сравнение старых отчётов проверяет преобразование, не работу текущей поставки.

## Добавление истории

1. Сверьте [исходные планы](../tests/cases/BASELINE.md) и `python3 -m tools.podman_e2e.registry show`. Найдите прежний `id`, `source`, действие и наблюдение. Ссылка на уже существующее наблюдение ведёт к тому же переходу, а не ко второму исполнителю. Разные условия (например, блокировка API выпусков при регистрации) сохраняйте отдельно.
2. В `tests/cases/` согласуйте `behaviors.yaml`, `traceability.yaml`, `matrix.yaml`, при необходимости `scenarios.yaml`, `promotions.yaml` и `gates.yaml`. Измените объявление исполнителя и источник генерации каталога. Для наблюдений вне каталога укажите место в `external_observations.py`. Учитывайте изменённые проверки в `check-inventory.yaml` и ведомости переноса.
3. В `acceptance_transitions.py` задайте предшественника, вход, штатное действие, ожидаемое состояние, роли, возможности, разрешения и профиль. `state` — классификация каталога, а не вход стенда. Для новой чистой установки нужен собственный ID. Не подменяйте пользовательскую команду вызовом среды. Прежние части AIO видны для сверки, выбирать их в новом пути не нужно.
4. Выполните `python3 -m tools.podman_e2e.catalog generate`, `python3 -m tools.test_map generate`, затем `python3 -m tools.podman_e2e.catalog check`, `python3 -m tools.podman_e2e.trace --strict`, `python3 -m tools.test_map check`, `python3 -m tools.podman_e2e.registry check`, `python3 -m tools.mock_audit` и `python3 -m tools.verification_migration check`.
5. В PR укажите реальные отказ и успешный результат, сторону измерения и пропуски. Статическая сверка не доказывает выполнение, не разрешает удалять старую проверку и не закрывает отложенные сочетания RC-1…RC-5.

Аудит проверяет граф и привязки по исходным файлам, прямые импорты и буквальные команды в описании переходов, `tools/acceptance`, `tests/acceptance` и `tools/stories` вне адаптеров и реализаций сред. Он не разрешает произвольные динамические импорты, сборку команды из переменных и косвенные вызовы. Для таких случаев в PR обязателен разбор пути от пользователя до процесса и внешнего наблюдения. Ссылки на прежние исполнители служат для сравнения и не разрешают засчитать повторный запуск.

## Проверка установочного комплекта

Режим `--runtime-archive /absolute/path/runtime.tar.gz` проверяет и распаковывает
конкретный комплект перед запуском контейнеров. В этом режиме `/repo` содержит
только файлы установочного комплекта, а не исходный checkout. Тестовые помощники
поставляются отдельно через `/harness`; рабочие `modules/` и `assets/` туда не
копируются. Исходный режим без этого параметра сохраняется для разработки.

Каталог поддерживающих файлов `/harness` перечислен в
`tools/podman_e2e/runtime_distribution.py::SUPPORT_FILES` и включает пробы, их
клиентские/redaction-зависимости и `tools/podman_e2e/terminal_driver.py` —
терминальный водитель bootstrap/Мастера настройки. Водитель использует только
stdlib и запускается из изолированной копии `/harness` без импорта продуктовых
модулей из рабочего дерева; его самостоятельная проверка на настоящем PTY:

```bash
python3 -I /harness/tools/podman_e2e/terminal_driver.py --self-check
```

Отсутствующий или небезопасный файл из `SUPPORT_FILES` останавливает подготовку
`/harness` ошибкой `missing or unsafe harness support file` до запуска
контейнеров.

```bash
sudo python3 -m tools.run_podman_e2e --topology aio --runtime-archive /absolute/path/runtime.tar.gz
sudo python3 -m tools.run_podman_e2e --topology aio --all-distributions --runtime-archive /absolute/path/runtime.tar.gz
```

Матрицы выполняются последовательно: одна матрица из четырёх дистрибутивов
занимает доступный сетевой пул. Обычный CI собирает один комплект и передаёт
одинаковые байты всем 12 ячейкам.

В `result.json` объект `environment.product` связывает результат с продуктом:
`product_source_kind=runtime`, `product_commit`, `runtime_archive_sha256`,
`runtime_manifest_sha256`. Последнее поле — SHA-256 точных байтов содержимого
`distribution.json` в проверенном архиве, включая завершающий LF. Состояние Git
в `environment.repository` описывает тестовый контроллер и не подменяет
идентичность комплекта.

Порядок сборки и проверки перед публикацией описан в `docs/DISTRIBUTION.md`.
Успешная статическая проверка не заменяет завершённые результаты всех 12 ячеек.

## Подготовка клиентских движков и получателя

До первой истории `run_podman_e2e` вызывает
`tools/podman_e2e/preparation.py`: он скачивает или перепроверяет каждый
закреплённый в `tests/cases/matrix.yaml` клиентский архив, сверяет SHA-256 и
ASCII-версию движка через настоящий запуск бинарника и отклоняет испорченный
кэшированный файл вместо повторной загрузки. Кэш по умолчанию —
`/tmp/gowave-e2e-client-artifacts-<uid>`, переопределяется
`GOWAVE_E2E_CLIENT_CACHE`. Из проверенных байтов собирается контекст образа
`client-artifacts/<id>.artifact`, который затем использует
`tests/Containerfile.client`; Containerfile больше не скачивает клиентов во
время сборки.

Подготовка также связывает `expected-execution.json` с действующим каталогом и
проверяет получателя: для исходного `tests/fixtures/echo_server.py`
фиксируются harness commit и SHA-256 фактически запускаемого файла, для
готового образа или архива — неизменяемый digest. Обязательные базовые образы
и `client-base` проверяются по своим digest до старта историй: `podman load`
не сохраняет у загруженного из кэша архива ссылку и `RepoDigests`, поэтому
`Podman.ensure_image` для каждого обязательного alias сверяет закреплённую
ссылку в локальном store, при её отсутствии тянет закреплённый
`repository@sha256:...` (уже загруженные слои повторно не скачиваются) и
требует совпадение `RepoDigests`; несовпадение блокирует ячейку с ненулевым
исходом до запуска первой истории, а не превращается в отказ продуктовой
пробы.

```bash
python3 -m tools.podman_e2e.preparation --matrix tests/cases/matrix.yaml --cache /tmp/gowave-e2e-client-artifacts
```

## Первоначальный каскад (`MN-CASCADE-INITIAL`)

```bash
sudo python3 -m tools.run_podman_e2e --topology multi-node --distribution debian-12 --runtime-archive /absolute/path/runtime.tar.gz --only MN-CASCADE-INITIAL
```

Сценарий поднимает отдельную чистую пару и проверяет чистоту обеих целей до
подготовки. Сначала `install` без аргументов и терминала должен вернуть код
`2` и не создать состояние, черновик или журнал восстановления. Затем на
Панели устанавливаются документированные зависимости
запуска (`python3`, `curl`, `ca-certificates`, `util-linux`), а одноразовая
нода получает тестовый пароль SSH. В Мастере настройки выбираются локальная
входная нода и удалённая выходная нода. На экране проверки плана сценарий
проверяет состав по умолчанию (`cascade+direct-exit`) и `custom` с прямым
входом без прямого выхода. В первом развёртывании через меню правки
сценарий выбирает и применяет `cascade-only`. Сценарий
проверяет, что предупреждение о локальной входной ноде появляется до вопроса
о выходной ноде и не блокирует развёртывание. `MN-CASCADE-2SERVER` отдельно
проверяет предупреждение административной команды `cascade add`.

После установки сценарий не назначает группы и не вызывает `reapply`.
Внешние Xray и Mihomo получают подписку штатного `default-user`, сравнивают
точный набор записей и отправляют запросы по каждой из них. Получатель
фиксирует источник на выходной ноде и отдельно подтверждает помеченный
UDP-пакет на порту 443, отправленный через Hysteria2. Счётчик служебного
пользователя магистрали должен вырасти после внешних проб. Вердикт встроенной
пробы установщика не заменяет эти измерения.

На второй чистой паре сценарий намеренно заменяет записанный целочисленный
`defaultUserId` на JSON-значение `true` перед завершением регистрации удалённой
ноды. Настоящий установщик должен после регистрации вернуть код `2` и назвать
ошибочное поле. Сценарий читает обе регистрации и штатного пользователя из API
Панели, а из файла состояния — отсутствие каскадов и выведенных меток.

На третьей чистой паре применяется `custom` с прямым входом и без прямого
выхода. Xray и Mihomo проверяют точный состав, а получатель различает адреса
обеих нод: каскадные записи выходят через выходную ноду, прямые — через
входную. Этот вариант требует продуктового исправления
`fix-cascade-probe-direct-entry-egress`. Выборочный прогон Debian 12
`podman-multi-node-20261219T012403-bc6674f4` прошёл с runtime `1335b7b` за
739 секунд. Этот результат не относится к сборке без исправления.

На четвёртой чистой паре применяется состав по умолчанию (`cascade+direct-exit`).
Точная подписка содержит каскадные и прямые записи выходной ноды, но не прямые
записи входной. Прогон Debian 12 `podman-multi-node-20261219T113519-7ce0a3ca`
на runtime `1335b7b` со всеми четырьмя парами занял 988 секунд и подтвердил для
состава по умолчанию 18 доставок, из них четыре помеченные UDP-доставки.
На Debian 13 выборочный прогон `podman-multi-node-20261219T115526-36a082e2`
с тем же runtime прошёл за 1056 секунд: `cascade-only` — 8 доставок,
`custom` — 18, `cascade+direct-exit` — 18. Из них 10 — помеченные UDP-доставки.
В проверке невалидного `defaultUserId` установщик вернул код `2`, каскадов нет.

Сценарий дополнительно поднимает три чистые пары для обратной позиции
2 → 1 (удалённая входная нода, локальная выходная): `cascade-only`,
`cascade+direct-exit` и `custom` с прямыми входами и выходами одновременно.
Таким образом обе двухсерверные позиции покрывают все три состава и все
поддерживаемые сочетания прямых прав; для каждой пары внешние Xray и Mihomo
проверяют точный набор записей, источник выхода и рост счётчика магистрали.

На парах `cascade-only` обеих позиций после первичной проверки настоящая
Панель добавляет штатному пользователю существующую группу `Default MVP Squad`
рядом с клиентской группой каскада, после чего документированный
`gowave-auto.sh cascade reapply --yes` применяет изменение состава групп.
Подписка должна стать точным объединением без дублей и лишних записей: прежние
прямые Hosts и каскадные записи продолжают передавать трафик через получателя.
Это проверяет пересечение групп и сохранение прежних прямых прав; первичный
вердикт свежей установки от этой административной проверки не зависит.

На Debian 13 выборочный прогон `podman-multi-node-20261219T221011-8609be13`
на runtime `23bcd54` прошёл все семь пар и обе проверки пересечения за 2026
секунд: `cascade-only` 1 → 2 — 8 доставок, `custom` с прямым входом — 18,
`cascade+direct-exit` — 18; обратная позиция 2 → 1: `cascade-only` — 8,
`custom` с обоими прямыми правами — 28, `cascade+direct-exit` — 18. Каждое
пересечение групп дало 28 доставок точного объединения без дублей; всего
подтверждено 28 помеченных UDP-доставок через Hysteria2.

### Отрицательный контроль первоначальных прав

На Debian 12 один и тот же `MN-CASCADE-INITIAL` запущен с проверяющим кодом
`94dd2a1ae8f8041bb64c17f764f178bb62bad759` на двух отдельных чистых парах.
Контрольный комплект собран отдельным коммитом: единственное изменение —
Мастер настройки не передаёт `--default-user-id` при первоначальном `cascade add`.
Штатный комплект не менялся; ни один прогон не исправлял установленное состояние.

| Комплект | Коммит продукта | SHA-256 архива | SHA-256 манифеста | Результат |
| --- | --- | --- | --- | --- |
| Штатный | `94dd2a1ae8f8041bb64c17f764f178bb62bad759` | `c2a18ac6e18a2b51887b4e394d959da129ca00bf63b4ced5975a53deb0dbd52d` | `8f6ebbe15f4c14659f155b9000e27b967873cdfb3e973773f532f09565e49f68` | `PASS`, `podman-multi-node-20261218T232609-0e25f251` |
| Без первоначальных прав | `7f0e4d4106fabe0e2c1b9afad684fc5b83ee0a1e` | `51e40f7ca5a6e387f09a236dfc1a7f5a1d2205afbced3172655a9132aaa5a57b` | `21848d7b88e540a7e6f5a3b1af0209d94c441d9e3fa8f2a8cf7c9d84d132898e` | `FAIL`, `podman-multi-node-20261218T233019-ff8381f9` |

Причина отказа: `default-user lacks the selected Cascade-only membership`.
Мастер настройки завершился, но независимое чтение Панели обнаружило, что установочный
пользователь не получил выбранную группу. Оба `result.json` завершены;
это сравнение одной истории, а не подтверждение полной матрицы.

## Серверная маршрутизация

Каталог делит `AIO-SERVER-ROUTING` и `AIO-SERVER-ROUTING-NEG` на отдельные
шаги, чтобы отказ до замены файлов, сохранение неизменённых `.dat`, отсутствие
перезапуска ядра, отсутствие понижения набора и восстановление после
прерывания проверялись и читались независимо. Положительный шаг
`aio-server-routing-cli` проходит включение `RU`, изменение на `CN` и
выключение `off` и сверяет живые правила домена и IP на ноде, а не только
статус; `aio-server-routing-timer`, `aio-server-routing-no-downgrade` и
`aio-server-routing-manual` проверяют обновление таймером, пропуск неизменного
и более старого выпуска без изменения содержимого и mtime обоих `.dat`, ручное
обновление и сохранение открытых TCP (VLESS-REALITY) и QUIC (HYSTERIA2)
сессий без переподключений. На удалённой ноде те же шаги проверяют смену
пресета и живые правила.

На Debian 13 выборочный прогон `podman-aio-20261220T001752-0191dade`
на runtime `23bcd54` прошёл `AIO-INSTALL`, `AIO-SERVER-ROUTING` (364 с) и
`AIO-SERVER-ROUTING-NEG` (228 с); `podman-multi-node-20261220T003737-da7b3376`
прошёл `MN-INSTALL`, `NODE-04`, `MN-SERVER-ROUTING` и
`MN-SERVER-ROUTING-NEG`. Отрицательный шаг подтверждает неизменность
содержимого и mtime обоих `.dat`, манифеста и бинарника ядра при плохом
SHA-256, а также восстановление согласованных доменных и IP-маршрутов
`RU` после намеренного прерывания смены на `CN`. На дефектной сборке
`88d7420` с проверкой хеша после замены файлов прогон
`podman-aio-20261220T004856-f70e895d` дал ожидаемый красный исход:
`AIO-SERVER-ROUTING-NEG` упал на шаге `bad_sha_files_preserved`
(`files_unchanged: false`), тогда как на исправном `23bcd54` шаг зелёный.

Дефектные сборки 5.4 подтверждают чувствительность историй:

- `64fbee0` без выдачи ожидаемой XHTTP-записи (runtime `9488580…`):
  `podman-aio-20261220T010131-292f6c1c` — `AIO-INSTALL` PASS, `SUB-SERVED`
  FAIL («base64 list carries 4 links, expected one per inbound (5)»); на
  исправном `23bcd54` `SUB-SERVED` зелёный в
  `podman-aio-20261219T201552-92cd9351`.
- `45043fb` без запрета чужой метки (runtime `6cc5219…`):
  `podman-panel-only-20261220T011126-beef9544` — `PO-CASCADE-FANOUT` FAIL
  («foreign vlessRouteId 1099 bypassed block», выход с локального Entry);
  на исправном `23bcd54` `PO-CASCADE-FANOUT` зелёный и получатель
  подтверждает отсутствие событий для чужих и отозванных меток в
  `podman-panel-only-20261219T231651-3e46e741`.
- `fb9235c` без применения политики к профилю ноды (runtime `aef91f6…`):
  `podman-aio-20261220T010655-466fe1cf` — `AIO-INSTALL` PASS,
  `AIO-SERVER-ROUTING` FAIL («live RU routing rules are incomplete»,
  `domains_ok: false`, `ips_ok: false`); на исправном `23bcd54`
  `AIO-SERVER-ROUTING` зелёный в `podman-aio-20261220T001752-0191dade`.

## Жизненный цикл и восстановление

Связанные recovery-истории проверяют после каждого действия вход
администратора, прежнюю подписку и права, идентичности и отсутствие дублей.
`AIO-IDEMPOTENT` сравнивает байты всех представлений подписки, счётчики и
дайджесты инвентаря, идентичности и группы пользователей и дайджест
`/opt/gowave/.env`. `AIO-DOMAIN-CHANGE` после переименования подтверждает
вход, сохранность идентичностей и групп, отсутствие дублей Host/profile/node
и прежний набор записей подписки; `AIO-DOMAIN-CHANGE-NEG` подтверждает то же
после отката вместе с побайтовым восстановлением подписки.
`AIO-CHANNEL-DEV`, `AIO-CHANNEL-ROLLBACK` и `AIO-INTERRUPT` проверяют вход и
байты представлений после поддерживаемой смены канала, отката неудавшегося
обновления и восстановления после убитого оператора.

На Debian 13 выборочный прогон `podman-aio-20261220T014443-e08aa607`
на runtime `23bcd54` прошёл `AIO-INSTALL`, `AIO-IDEMPOTENT`,
`AIO-CHANNEL-ROLLBACK`, `AIO-INTERRUPT`, `AIO-CHANNEL-DEV`,
`AIO-DOMAIN-CHANGE` и `AIO-DOMAIN-CHANGE-NEG` за 278 секунд (product
`23bcd54`, harness `9ba5f7f`): во всех случаях вход после действия 200,
представления подписки и права сохранены, дублей нет. Удалены заменённые
mock-проверки повторной установки и записей смены домена; их
обязанности закрыты реальными историями AIO-INSTALL/AIO-IDEMPOTENT/смены домена.

`MN-RESTORE` восстанавливает настоящие архивы Panel и Node на чистую
совместимую цель: удалены `.env`, NGINX-конфигурации, ACME-линии, `state.json`,
файл учётных данных и данные Node, а исходная база Panel заменена пустой
базой-заполнителем без таблиц продукта; бинарники и юниты совместимого продукта и
работающий nginx остаются. После восстановления оператор возвращает файл
учётных данных, вход администратора работает, клиент и его права, инвентарь
и байты представлений подписки возвращаются без дублей, Node поднимается, и трафик идёт через обе Node. Попутно исправлен дефект восстановления:
сертификаты Let's Encrypt теперь применяются до `nginx -t`, иначе на чистой
цели проверка конфигурации падала до восстановления сертификатов.
`MN-BACKUP-BAD` подтверждает отказ повреждённых архивов до изменения рабочей
системы.

На Debian 13 выборочный прогон `podman-multi-node-20261220T024401-6e8d4b17`
на исправленном runtime `6351ee7` (`88a5fb1…`) прошёл `MN-INSTALL`,
`NODE-04`, `MN-BACKUP-BAD` и `MN-RESTORE` (PASS, 36 с у `MN-RESTORE`;
product `6351ee7`, harness `68bd775`): чистая цель восстановлена, вход 200,
права и подписка восстановлены, обе Node подключены (2 из 2), дублей нет.

## Защитные обещания и реальные отказы

Задача 6.3 перенесла защитные обещания старых root/nonroot/tools-тестов в
настоящие файловые, процессные и сетевые истории без подмен системных команд.
Аварии вводятся извне: APT-пином запрещается пакет (`FAIL-STEP`), неверный
dpkg-query делает инвентарь недоступным (`HOOK-04`), симлинк на месте
управляемой политики отвергается (`AIO-PACKAGES`), реальные `ufw`/`iptables`
восстанавливаются на одноразовом хосте (`OWN-03`), реальный установщик Node
падает после создания целей и компенсирует их (`OWN-04`), настоящий `flock`
и systemd-юнит откатывают файлы из снимка (`TXN-02`), а `remote_rollback`
выполняется по SSH на одноразовом Node-хосте (`TXN-03`). Для `DOT-853` и
`DOT-RESTORE` порт 853 закрывается реальной цепочкой iptables, а отказ DNS в
откате создаёт настоящий watcher перезапуска `systemd-resolved`; для
`PRE-PROXY-CIDR` используется настоящий DNS-фикстур и `getent` в приватном
mount-namespace, а проверка firewall `PRE-05`/`PRE-06` читает установленную
Panel. `MN-ARGV-OBSERVER` сканирует короткие секреты в настоящем `strace`-следе
в raw/base64/base64url и подтверждает отсутствие в чистом следе; `SUB-SERVED`
проверяет, что вывод probe не содержит учётных данных, а неизвестное поле с
именем секрета маскируется по ключу. `REDWRITE-01`/`REDWRITE-02` запускают
настоящий CLI redaction над реальными файлами: symlink во временном пути
отвергается, а редакция публикуется с режимом `0600` без временного соседа.
`CLEANUP-RUN-LABEL` и `CLEANUP-FOREIGN` проверяют настоящий rootful Podman:
очистка старого запуска удаляет его контейнеры, тома, сети и тег образа без
контейнера, а молодой и текущий запуск, чужой контейнер/том/сеть и нечитаемая
метка `started` остаются нетронутыми и не попадают в отчёт. `NONROOT-REFUSAL`
запускает настоящий `pre_push_e2e` под uid 65534: отказ с кодом 2 до запуска
набора и без заявления о пройденном прогоне, при этом статические `--list` и
`catalog check` проходят. `REACH-OPT-IN` на настоящем pty и `REACH-PROVIDER`
как отдельный процесс против локального HTTPS-провайдера проверяют, что без
согласия, терминала, при `never` и неверной стране запросов нет. Фикстура
провайдера не подставляет результат: отдельный probe-процесс измеряет DNS,
ICMP и HTTPS на действующих целях стенда (`panel.testbed.internal` и
`plan.target_ip`), а условия меняются реально — недоступный адрес, DNS-имя на
чёрную дыру, отсутствующее имя, отсутствующий probe-процесс, отсутствие
покрытия страны и настоящий HTTP 503. Вывод клиента сопоставляется с
измерениями в журнале провайдера, а измерение локального стенда никогда не
выдаётся за подтверждение из другой страны. `PROBE-CAPTURE` и `PROBE-DEGRADED`
запускают настоящие `tcpdump`-захваты на одноразовой цели через реальный SSH:
direct, relayed через NAT, blocked через egress-drop UDP при дошедшем TCP,
undetermined через loopback SSH; неполный захват, отсутствующий `tcpdump`,
чужой TCP, настоящая ошибка send, а также реально завершённые UDP/TCP-захваты
без сводки и чужой датаграммой рядом с нашей остаются `unknown`/`direct` по
фактическим наблюдениям.

Задача 6.4 вынесла контроллер из подмен: `LOCAL-01` проверяет независимый
статический аудит всей CI-цепочки (работы, композитные действия, отсутствие
`secrets.`/`vars.` и GitHub Environment, четыре AIO-ячейки и обязательный
статус `All-in-One Podman Acceptance`) и затем запускает настоящий контроллер
в одноразовом контейнере без внешнего маршрута, с пустым HOME и очищенным
окружением. Две одноразовые цели получают глобальные адреса из data-сети и
обслуживаются двумя локальными DNS-фикстурами 1.1.1.1/8.8.8.8; неизменённые
`load_config`, `verify_all_domains` и `dig` отказывают на частном адресе и
неверном ответе одного резолвера до SSH и не оставляют ключей или таймеров,
положительный путь ставит ограниченный ключ и двухчасовой таймер через
реальные paramiko/sshd/systemd и снимает их при отзыве. `LOCAL-03` на тех же
целях проверяет неверный отпечаток, ошибку второй цели с отзывом первой,
SIGINT/SIGTERM во время отзыва, ограниченный срок и неотменяемый отзыв с
остатком ключа/таймера и статусом `INCOMPLETE`; `REV-01`/`REV-02` переведены
на реальные цели и читают ключ и таймер из файлов самой цели. Прежние
проверки контроллера и отзыва заменены этими реальными историями.

Задача 6.5 расширила QEMU-контур: `tests/systemd/cold_boot.sh` загружает ядро
проверенного облачного образа, ставит тот же runtime-кандидат, делает Format v1
бэкап Panel и Node, холодно загружает тот же диск, стирает и восстанавливает
архивы и холодно загружает снова. Каждая загрузка проверяет новый boot ID,
свежий вход в Панель, побайтное совпадение всех пяти представлений подписки и
реальную передачу Xray через прежнюю подписку внешним клиентом; отказ
`gowave-recover`-юнитов после загрузки теперь исключён установкой launcher
`/usr/local/sbin/gowave-auto.sh`, а найденные дефекты (`SCRIPT_DIR` через
symlink, порядок restore Node→Panel) исправлены. Ограничения ВМ — сеть QEMU
user-mode с пробросом портов, фикстур Pebble ACME и внешняя передача через
Hysteria2; TCP SNI-пути остаются за контейнерным контуром.

Попутно исправлены три дефекта продукта: при пустом выводе `iptables-save` на
чистом хосте возврат UFW оставлял её цепочки, и сверка объявляла откат
неполным — `firewall_image` теперь применяет каноническую пустую таблицу
filter, которая удаляет созданные цепочки и совпадает с контрольным чтением;
`detect_local_panel` на хосте без установленной Panel возвращал 2 («панель
остановлена»), теперь он различает отсутствие установки и остановленную
службу; разбор сводки `tcpdump` в `traffic.py` и `cascade.py` принимал только
`packets captured` и терял `1 packet captured` единственного числа, из-за
чего TCP-контроль положительного контроля пути читался как отсутствующий —
теперь принимается и единственное число.

На Debian 13 с runtime коммита `050606d` (`a84db2e9…`) выборочные финальные
прогоны прошли: `podman-aio-20261220T055100-0b060630` — 38/38 PASS
(`AIO-INSTALL`, `AIO-PACKAGES`, `ACME-01`, `ACME-02`, `SUB-SERVED`,
`PRE-INPUTS`, `PRE-INPUTS-BAD`, `TLS-VERIFY-ANCHORS`, `AIO-NEG-ACME`, `FW-08`,
`DOT-853`, `DOT-RESTORE`, `DOT-TRANSITION`, `CLEANUP-GUARD`,
`PANEL-ENV-ATOMIC`, `REDWRITE-01`, `REDWRITE-02`, `PRE-05`, `PRE-06`,
`PRE-PROXY-CIDR`, `PRE-PROXY-CIDR-OVERRIDE`, `HOOK-02`, `HOOK-01`, `OWN-01`,
`OWN-02`, `OWN-03`, `FW-05`, `OWN-04`, `HOOK-04`, `TXN-01`, `TXN-02`, `TXN-03`,
`VERIFIED-ARTIFACT-FETCH`, `PINNED-INSTALLER-HOSTS`, `HOSTS-BLOCK-QUOTE`,
`HOSTS-BLOCK-ROUNDTRIP`, `PANEL-ASSET-VERIFICATION`, `FAIL-STEP`);
`podman-multi-node-20261220T055146-ee140244` — 35/36 PASS (`MN-INSTALL`,
`NODE-04`, `MN-DOT-TRANSITION`, `MN-ADD-NODE-REFUSED`, `MN-ARGV-OBSERVER`,
`MN-LOCK`, `MN-LOCK-LOSS`, `MTLS-01`–`MTLS-08`, `FW-01`–`FW-04`, `FW-06`,
`FW-07`, `CLEANUP-GUARD`, `PANEL-ENV-ATOMIC`, `REDWRITE-01/02`, `HOOK-02/03/04`,
`OWN-01`–`OWN-04`, `TXN-01`–`TXN-03`, `NEG-13`), при этом `TXN-01` отдельно
прошёл в `podman-multi-node-20261220T060130-d8b66bc9` (`MN-INSTALL`, `TXN-01`
PASS) после инфраструктурного таймаута SSH; `podman-panel-only-20261220T055813-bba75b12`
— 2/2 PASS (`PO-INSTALL`, `MN-ADD-NODE-REFUSED`). На коммите `d72b98e`
(runtime `953d4123…`, manifest `26b43fc5…`) выборочный прогон
`podman-aio-20261220T140913-ebe801bf` прошёл 8/8 PASS (`AIO-INSTALL`,
`CLEANUP-RUN-LABEL`, `CLEANUP-FOREIGN`, `NONROOT-REFUSAL`, `REACH-OPT-IN`,
`REACH-PROVIDER`, `PROBE-CAPTURE`, `PROBE-DEGRADED`). На коммите `35e2f02`
(runtime `6a3edd27…`, manifest `b7d9ffa2…`) выборочный прогон
`podman-aio-20261220T160506-bfda2cf3` прошёл 5/5 PASS (`AIO-INSTALL`,
`LOCAL-01`, `LOCAL-03`, `REV-01`, `REV-02`). Задача 6.5 подтверждена на коммите
`25d2413` (runtime `8fcba8e0…`, manifest `15368752…`): `tests/systemd/cold_boot.sh`
прошёл на `debian-12`, `debian-13`, `ubuntu-24.04`, `ubuntu-26.04`; JSON-доказательства
лежат в `docs/qemu-cold-boot/`. В `migration.yaml`
закрыты все строки с задачей 6.3; шесть прежних проверок и
`tools/podman_e2e/preconditions.py` перенесены в `closed_sources` с доказанной заменой; live-only сценарии
`PROBE-01..05` остаются описанными как live-only по своей причине.

Повторная проверка QEMU-стенда 2026-12-21 на финальном коммите `74d03b4`
(runtime `9f881b1b…`, manifest `79f0c845…`) прошла на всех четырёх ОС с
исправленным echo-адресом: `203.0.113.30` из RFC 5737 блокируется Xray 26.11.9,
поэтому фикстура слушает глобальный `198.51.99.30:18080` вне специальных
диапазонов и Podman-подсетей. На каждой ОС три разных boot ID, вход в Панель
200, побайтное равенство пяти подписок и реальная передача Hysteria2 1/1 до и
после восстановления; JSON-доказательства обновлены в `docs/qemu-cold-boot/`.

## What a run builds

- One host (All-in-One) or two hosts (Panel server and Node) booted as rootful
  Podman containers with systemd as PID 1.
- A private control network carrying a stub resolver, an ACME directory pinned
  to a fixture, the client containers and both probes.
- A second network whose addresses are read as public by the product, so egress
  and the public listener paths are exercised instead of short-circuited.
- A local ACME directory instead of Let's Encrypt, and a resolver that answers
  the run's own names from a fixture zone.

Each stand takes a pair of free /26 subnets from the existing /24 pools.
The allocator skips overlapping Podman networks. Splitting the existing pools
leaves room for temporary stands inside parallel cells without adding public
address ranges or changing the isolation of the data network.

## Allowed target image preparation

`tests/Containerfile.target` is not a prepared GoWave host. Its base image is
pinned by digest in `tests/cases/images.lock.yaml`, and the only package
additions permitted on top of that base are the ones listed under
`testbed_dependencies` in the same manifest: `systemd`, `systemd-sysv`, `dbus`
and `openssh-server`. They provide the service manager, package manager and
host SSH baseline a VPS would have; every package the product itself installs
stays absent.

The image preparation also removes `policy-rc.d` so installing a package
starts its units like on a VPS, points Ubuntu's apt sources at the Azure mirror,
masks container-only units that need udev or logind, enables `ssh.service`, and
boots `multi-user.target` as PID 1. Those steps add no product package, path or
service. `target_image.containerfile()` parses the Containerfile's
`apt-get install` commands and refuses both a product package and any package
outside `testbed_dependencies`; `target_image.cleanliness_probe()` runs on each
target before any history starts and `assert_clean()` refuses the target unless
systemd is PID 1, sshd is active, every allowed testbed dependency is present,
no product package is installed, and none of the product-owned paths
(`/opt/gowave`, `/opt/gowave-node`, `/var/lib/gowave-auto-nginx`,
`/var/lib/gowave-node`, `/root/gowave-credentials.txt`, the GoWave units, NGINX
GoWave routes or `/usr/local/bin/xray`) exists. A contaminated target stops the
history before the operator's installation runs.

## Prerequisites

- Linux host with **rootful** Podman (`sudo`), cgroup v2, the netavark network
  backend, nftables and `iproute2`. Rootless Podman cannot bind 80/443 or read
  the host rule set back, so it cannot claim product acceptance.
- Python 3.12 and PyYAML (the catalog, the matrix and the image lock are YAML).
- `git` in the checkout: the run records the commit and tree state it measured,
  and a run started before a fix cannot contain it.
- Outbound network to the container registry and to GoWave's release endpoints:
  the operator install under test downloads its own release assets. A blocked
  or rate-limited GitHub makes `AIO-INSTALL` / `MN-INSTALL` red, and that is an
  external limit rather than a product defect.
- The command is a module, so run it from the repository root.

The host itself is checked with the fingerprint probe, which prints the facts a
run is only meaningful with and exits `1` when one of them is wrong (rootless
Podman, cgroup v1, an unpinned image lock):

```bash
sudo python3 -m tools.podman_e2e.environment
```

The product suite does not repeat that probe. It asserts nothing about the host
before spending the budget, so a rootless or cgroup-v1 machine shows up as a red
case rather than as a refusal; CI performs the same two assertions (`cgroup v2`,
`netavark`) as its own step before running the suite.

## Invocation

Чистые установки из проверенного комплекта можно воспроизвести отдельно:

```bash
sudo python3 -m tools.run_podman_e2e --topology aio --distribution debian-13 --runtime-archive "$archive" --only AIO-INSTALL-WIZARD
sudo python3 -m tools.run_podman_e2e --topology panel-only --distribution debian-13 --runtime-archive "$archive" --only PO-INSTALL-WIZARD
```

`$archive` — архив `installer-dev-<commit>` с соседним `.sha256`. Стенд
раздаёт проверенный архив и контрольную сумму по изолированному HTTPS;
штатный `install.sh` проверяет их и печатает точный путь повторного входа.
Мастер настройки запускается по этому пути в настоящем терминале, а не
через `/repo`. AIO проходит наборы протоколов 1–4 на разных целях. Panel-only
использует отдельную удалённую ноду и проверяет отсутствие локальной. После установки сценарии не назначают группы и не правят профили:
Панель проверяется с выданными данными, а штатную подписку используют Xray
и Mihomo. Позиционные `AIO-INSTALL` и `PO-INSTALL` остаются отдельными случаями.

```bash
sudo python3 -m tools.run_podman_e2e --topology aio
sudo python3 -m tools.run_podman_e2e --topology multi-node
sudo python3 -m tools.run_podman_e2e --topology aio --distribution debian-13
sudo python3 -m tools.run_podman_e2e --topology multi-node --protocol-pack 4 --node-protocol-pack 4
sudo python3 -m tools.run_podman_e2e --topology aio --require-group recovery
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--runtime-archive PATH` | — | Verify and install the product from an exact runtime archive; `/repo` then holds only distributable files and test probes move to `/harness`. |
| `--topology` | `aio` | `aio` (one host), `multi-node` (Panel server and Node) or `panel-only` (Panel and the Cover site, no traffic plane). |
| `--distribution` | `ubuntu-24.04` | Target alias from `tests/cases/images.lock.yaml`: `ubuntu-24.04`, `ubuntu-26.04`, `debian-12`, `debian-13`. |
| `--protocol-pack` | `1` | Protocol pack installed on the All-in-One host or the Multi-Node Panel: `1` basic (REALITY, XHTTP, Hysteria2), `2` adds TLS Vision, `3` adds compatibility (WebSocket, Trojan gRPC), `4` adds both. The matrix owes 6, 8, 10 or 12 positive cases on an All-in-One node accordingly. Refused on `panel-only`, which has no traffic plane to configure one on. For `--reuse` the kept run's pack is used and asking for another is refused. |
| `--node-protocol-pack` | `1` | Protocol pack configured on the Multi-Node Remote node, chosen separately from the Panel's pack; a pair owes the sum of both nodes' positive cases (12, 14 or 16 for the base packs 1 and 2, 20, 22 or 24 for the compatibility packs 3 and 4). Refused on `aio`, which has no Remote node, and on `panel-only`, which has no node. |
| `--artifact-root` | `artifacts/podman-e2e` | Directory the run's own run directory is created under. |
| `--budget-seconds` | the matrix's `runtime_budget_seconds`: `3600` (AIO), `6300` (Multi-Node), `5400` (Panel-only) | Wall-clock deadline for the whole suite. It may be lowered, never raised. On exhaustion the cases that did not run are reported `INCOMPLETE`, never dropped and never made green. |
| `--all-distributions` | off | Run the selected suite concurrently on all four pinned distributions, each in its own run directory; the exit status is `0` only if every cell passes and left a `PASS` result. |
| `--only CASE[,CASE...]` | every declared case | Run only the named cases, in the suite's declared order. An id the suite does not declare exits `2` before any container is created (also honoured by each cell of `--all-distributions`). |
| `--keep` | off | Leave the run's hosts, network, volumes and run directory in place and print the run id and how to reuse it. Nothing else about the verdict changes. |
| `--reuse RUN_ID` | — | Adopt a kept run instead of installing again. The run writes `run-setup.json` (0600) at creation — network plan, role addresses, image references, fixture and secret directories — and `--keep` leaves those resources in place. Adoption verifies every recorded container, both networks with their subnets, the secret directory and the fixture paths, and refuses with the first missing item named, never reinstalling under the name of reuse. The adopted run gets a new artifact directory that records `reused: true` and the source run id, starts no install, and excludes the provisioning cases (naming one explicitly is an error). Chained adoption is refused. |
| `--require-group` | — | Fail the run unless every case id of a declared group was present and passed. Today the only group is `recovery`. |
| `--routing-preset {none,full-tunnel,split-ru,split-ru-strict-ads}` | `none` | Install with this client-routing preset: the install applies it to the Panel's `Default` subscription templates, and `SUB-SERVED` asserts the served bodies carry it. The choice reaches the install as `GOWAVE_PLAN_ROUTING_PRESET` in its environment, the same variable the wizard sets; omitted, the install keeps the Panel's own templates. |
| `--panel-version VERSION` | `product.panel_version` in `tests/cases/matrix.yaml` | Single expected Panel version forwarded to installation (`GOWAVE_PANEL_VERSION`), install-time version verification (`VER-01` / `PO-INSTALL`), and the cell report (`panel_version_expected` / `panel_version_actual`); fails when the running Panel binary reports a different version. |

Exit status is `0` only when `result.json` says `overall: PASS`; every other
state exits `1`. Argument errors, including `--node-protocol-pack` on the AIO
topology, `--protocol-pack` on Panel-only, an unknown group and a `--budget-seconds`
above the declared budget, exit `2` before any container is created.

`panel-only` drives the operator's own command — `gowave-auto.sh install
--panel-only <panel> <cover> <email>`, with no fourth positional argument
— and declares the Panel-only cases: the positional install (`PO-INSTALL`), the independent
bootstrap and terminal install (`PO-INSTALL-WIZARD`), runtime
distribution checks (`DIST-RUNTIME`, `DIST-RUNTIME-REFUSED`), the shape of the
host it leaves (`PO-HOST`), unreachable Panel refusal (`PO-UNREACHABLE`),
firewall state (`PO-FIREWALL`), the Panel's read surface and `state.json`
(`PO-API`), the squad the first registration creates (`PO-SQUAD`), the Panel's
answer to a null squad entry (`PO-SQUAD-REFUSED`), the wizard's refusal to add a
node to an unverifiable Panel (`MN-ADD-NODE-REFUSED`, which the topology runs
beside the Multi-Node suite), and the Cascade pair, upgrade, direct-probe and
fanout suites (`PO-CASCADE-PAIR`, `PO-CASCADE-UPGRADE`, `PO-CASCADE-PAIR-NEG`,
`PO-CASCADE-FANOUT`, `PO-CASCADE-FANOUT-NEG`, `PO-CASCADE-DIRECT`,
`PO-CASCADE-AUTO`, `PO-CASCADE-SHARED`). The registration and Cascade checks run through the
operator's own `node add` / `cascade` flows against clean remote hosts;
`PO-CASCADE-AUTO` and `PO-CASCADE-SHARED` run on their own fresh clean-panel
targets through the delivery entrypoint instead of reusing the shared Panel.

Каскадные истории Panel-only подтверждают права настоящей Панелью и
получателем. На Debian 13 выборочный прогон
`podman-panel-only-20261219T231651-3e46e741` на runtime `23bcd54` прошёл
шесть случаев за 1481 секунду. `PO-CASCADE-PAIR` проверяет, что служебный
пользователь магистрали состоит только в служебной группе и отсутствует в
клиентской группе, а сама группа содержит ровно двух клиентских
пользователей; после `LIMITED` прямые и каскадные попытки блокируются без
новых событий у получателя, тогда как прямой положительный контроль
доставляется и фиксируется; уже открытая QUIC-сессия Hysteria2 продолжает
доставлять маркер после исчерпания квоты (подтверждено получателем), новая
HY2-сессия блокируется без событий у получателя, и положительный контроль
снова фиксируется. `PO-CASCADE-PAIR-NEG` читает отзыв групп из Панели,
убеждается, что свежая подписка больше не содержит каскадных записей,
блокирует кэшированную каскадную попытку без событий у получателя на фоне
зафиксированного прямого положительного контроля и удаляет служебного
пользователя при последнем удалении. `PO-CASCADE-FANOUT` проверяет
исключение служебных пользователей из клиентских групп и блокировку чужих
и отозванных `vlessRouteId` без событий у получателя между двумя
зафиксированными положительными контролями локального обхода.

A data-plane case proves that a request reached the intended host by reading
that host's own stream access log — `/var/log/nginx/gowave-edge-access.log`, one
line per connection with the SNI, the protocol, the client address and the port
— and requiring a line naming the request's SNI. This is the file an operator
reads after a real deployment, and it is the product's own router that writes it.
A missing line fails the case instead of returning `INCOMPLETE`. The raw packet
capture remains only as a fallback for a host that predates the log: inside an
unprivileged container namespace it can observe nothing at all, so an empty
capture no longer decides a verdict.

The deadline is the `runtime_budget_seconds` the manifest declares for the
topology — 3600 s, 6300 s and 3600 s — and it is a ceiling rather than a
default: a run that asks for more wall clock than the matrix promises has left
the envelope the `pre-push` and `pr` tiers are defined by, so the entrypoint
refuses it (`--budget-seconds` may only tighten). Every run also executes `GATE-BUDGET`
first, which asserts that deadline is inside the declared one and then produces
an exhausted run of the real runner with no container at all, reading its report
back to prove the unexecuted case is named and `overall` is `INCOMPLETE` rather
than a shorter green.

The tier totals in the same manifest are enforced where the tier runs:
`runtime_budget.pre_push_total_seconds` (10500 s) is measured across both suites
by `tools/pre_push_e2e.py` and blocks the push when exceeded, and
`runtime_budget.pr_total_seconds` (7200 s) bounds one full wave plus recovery
audit headroom of the required checks; the Multi-Node deadline covers the
four-distribution concurrent mode, where the slowest cell finished at 62-70
minutes — `python3 -m tools.podman_e2e.gate --check` refuses
a job timeout that does not leave those budgets room, because a job GitHub kills
at its timeout reports nothing at all.

## Pre-push gate

The pull request gate is not the first place a regression should be caught.
`tools/pre_push_e2e.py` runs the two full suites before a push leaves the
machine, and installs the hook that runs it:

```bash
python3 -m tools.pre_push_e2e --install-hook   # writes .git/hooks/pre-push
python3 -m tools.pre_push_e2e --list           # what the gate would run
sudo python3 -m tools.pre_push_e2e             # same thing, now
```

Which topologies it runs is read from the `gate:` list of
`tests/cases/matrix.yaml`, so a topology the manifest puts behind `pre-push` is
run without editing the gate, and one it does not gate is never silently skipped
into a shorter green. Each run is the same
`python3 -m tools.run_podman_e2e --topology <t>` the acceptance jobs invoke,
with the fixtures pinned by the matrix — no live host, no credential, no public
DNS name — and it prints the commit and tree it judges. Neither the gate nor the
required checks pass `--distribution`, `--protocol-pack`, `--node-protocol-pack` or
`--budget-seconds`, so a pushed commit is judged against the same pinned target
image, client releases and deadline the pull request will be judged against.

A failing topology stops the gate and the remaining ones are printed as
`not run`: a later green suite would not change the verdict, and reporting it as
checked when it was not is the one thing a gate must not do. The suites
provision privileged systemd containers, so the gate runs as root, which is why
the installed hook is `exec sudo python3 -m tools.pre_push_e2e`; `sudo` may
prompt, and `git push --no-verify` bypasses the hook — the pull request gate
then judges the change, which is where the required checks live. The installer
owns only a hook carrying its own marker and refuses to replace a foreign one.

## Reading a result

Every run writes `artifacts/podman-e2e/<run_id>/` where the run id is
`podman-<topology>-<UTC timestamp>-<8 hex>`:

```
expected-execution.json           the independent plan written before the first case
result.json                       the machine-readable report (result/v2)
junit.xml                         the same results for a CI viewer
evidence/<name>                   per-case logs written through the redactor
evidence/diagnostics/<CASE-ID>/   the failure bundle, when a case failed
```

`expected-execution.json` (schema `gowave-podman-e2e-expected/v2`) is built
before any case starts from the catalog, matrix, options, campaign context and
candidate identity. `result.json` (schema `gowave-podman-e2e-result/v2`) carries
`execution` (`campaign_id`, optional CI `ci_run_id`/`ci_run_attempt`, unique
`cell_id`, `started_at`, `finished_at`, `completed`), `candidate`
(`product_commit`, `harness_commit`, `runtime_archive_sha256`,
`runtime_manifest_sha256`), `plan` (`catalog_sha256`, topology, distribution,
options, selection mode, filters, reuse), `tools` (pinned client versions and
SHA-256 plus the receiver identity), `journeys` with nested `steps` and explicit
`tuples` (each with `status` and `executed`), and `overall`. A missing expected
journey or an uncompleted run cannot report `overall: PASS`. The earlier v1
`cases[]` view remains beside these blocks as a diagnostic projection: it keeps
`assertion_sha256`, `status`, `duration`, `message`, `evidence_files`, and the
`environment` block with the commit and tree state the run measured, the image
digests it resolved, the selected protocol packs, the `required_groups`
audit and the `redaction_audit`.

`environment.protocol_pack` is the matrix's own combination key — `1`–`4`
on All-in-One, `1-1`…`4-4` (Panel and Node packs) on Multi-Node — so a
run can be matched to the positive-case count the matrix owes it (6/8/10/12
on an All-in-One node, 12–24 on a pair). `overall: PASS` is an aggregate and says nothing about how many
data-plane cases contributed, so the count is read back from the artifact:

```bash
sudo python3 -m tools.podman_e2e.trace --verify-run artifacts/podman-e2e
```

It exits `1` naming the run, the count and the shortfall; CI runs it after every
acceptance suite. A topology with no data plane owes no count — the manifest
states none for Panel-only — so its run is read against the case list its suite
declares instead, and a case that did not run or did not pass is refused the
same way. The full requirement → scenario → matrix row → case → test →
CI job mapping, and the count itself, are published in
[`docs/PODMAN_E2E_TRACEABILITY.md`](PODMAN_E2E_TRACEABILITY.md). That page also
carries a `Named behaviours` table: one row per promise too narrow to be a
scenario — a subscription request with no User-Agent, one Vision combination,
one kind of DNS answer — with the `tests/cases/matrix.yaml` declaration each one
quotes. The audit refuses a behaviour that quotes a value the manifest does not
state, and refuses the table when a declaration the report is supposed to cover
is named by no behaviour, so the page cannot keep describing a policy the
matrix has moved away from.

Coverage is audited from the other side as well. `tests/cases/behaviors.yaml`
maps every catalog case to exactly one behaviour — installation, provisioning,
subscription representations, data plane, cover, TLS/DNS/ACME, network policy,
lifecycle, failure injection — and names the cases that exercise each
behaviour's error paths, the topologies it is proven in and the gate tier that
blocks on it. The rendered view is
[`docs/PODMAN_E2E_BEHAVIORS.md`](PODMAN_E2E_BEHAVIORS.md):

```bash
python3 -m tools.podman_e2e.catalog behaviors --write   # regenerate the report
python3 -m tools.podman_e2e.catalog check               # audit the inventory
```

`check` fails on a behaviour with no case, a behaviour covered only on its happy
path, a case no behaviour names, a case two behaviours claim, an area the
requirement lists but no entry covers, a gate the named cases are not gated by,
and a topology none of the behaviour's cases reaches. The report is a fixed
point: editing the YAML without regenerating it fails the same check.

The same audit maps the contracts this suite shares with the live capability in
`openspec/specs/live-vps-e2e/spec.md` — subscription policy, case counts, Vision
independence, firewall evidence, redaction and result semantics — and publishes
them in the traceability report. Each contract quotes the live sentences it
rests on, names the `live-parity` catalog cases a container reproduces, and
resolves every count against `tests/cases/matrix.yaml` (`20/22/24` runtime cases
for the compatibility Multi-Node packs 3/4, `6/7/8` outbounds for a base pair and
`10/11/12` for a compatibility pair, port `3002`). A live
sentence that was dropped or reworded, a case that is only partly reproducible,
and a count whose numbers disagree are refusals: a divergence is a defect here,
not a container-only variant.

States are never collapsed: `PASS`, `FAIL`, `BLOCKED`, `SKIP`,
`NOT_APPLICABLE`, `INCOMPLETE`. Any `SKIP` fails the run, `BLOCKED` and
`INCOMPLETE` never read as `PASS`, and a run in which nothing applied is
`INCOMPLETE`.

### Bounded readiness evidence (`AIO-IDEMPOTENT`)

After repeated installation, `AIO-IDEMPOTENT` waits for receiver-confirmed
data-plane readiness inside a bounded monotonic window (capped by remaining
case and run budgets) before running its independent final transfer check.
Before every probe dispatch, after each completed probe, and before returning
or raising, it writes a sanitized allowlisted summary to
`evidence/AIO-IDEMPOTENT-readiness.json` and links that file in
`cases[].evidence_files`:

- `outcome` — `ready`, `not_ready`, `incomplete`, or `in_progress` (if
  interrupted mid-attempt).
- `reason` — allowlisted category (`confirmed`, `pending_tuples`,
  `probe_timeout`, `probe_exit_nonzero`, `probe_malformed`,
  `missing_expected_tuples`, `readiness_window_overrun`,
  `case_budget_exhausted`, `run_budget_exhausted`, `case_timeout`,
  `engine_setup_failed`).
- `elapsed_seconds`, `window_seconds`, `attempts`, `expected_tuple_count` —
  how long readiness waited, what window bound applied, how many warmup probes
  were dispatched, and how many `client:transport/security` tuples were
  required.
- `pending_tuples` — sorted unresolved `client:transport/security` tuples from
  the last valid receiver-confirmed observation (`[]` when ready, or
  `"unknown"` if no valid observation completed). No raw probe JSON, command
  output, request IDs or subscription material are recorded.

Read `result.json` together with `evidence/AIO-IDEMPOTENT-readiness.json`:

- `PASS` — `outcome` is `ready` (`reason: confirmed`, `pending_tuples: []`),
  the same summary fields appear in `cases[].evidence` (`readiness_*`), and
  the independent final transfer assertions still proved both clients.
- `FAIL` — the readiness window expired with a conclusive negative observation
  (`outcome: not_ready`, `reason: pending_tuples`) and no later unresolved
  measurement error; the final transfer was skipped.
- `INCOMPLETE` — a probe failure, malformed or missing tuple report, command
  ceiling, exhausted case/run budget, or outer case timeout left readiness
  inconclusive (`outcome: incomplete`); any earlier valid `pending_tuples`
  stay as diagnostic context only and the final transfer was skipped.

### Failure diagnostics

A failing case leaves `evidence/diagnostics/<CASE-ID>/` with one file per area
and an `index.txt` naming the case, the containers it probed and what was
skipped:

- `operator.txt` — what the install left behind, with values withheld
- `service.txt` — unit state of the managed services
- `systemd.txt` — system state, failed units and service journals
- `network.txt` — interfaces, routes, listeners, resolvers and firewall rules
- `tls.txt` — issued certificates and the one served on 443
- `dns.txt` — resolver configuration and the product's names as resolved there
- `client.txt` — client engines, their listeners and their last journal lines
- `endpoint.txt` — the product's own endpoints as that host sees them

The bundle is a reading, not a second test: probes assert nothing, a container
that already exited is reported as such, and each file ends with
`[bundle complete: N container(s) probed]` or an explicit truncation marker. It is
time-bounded end to end — 25 s per probe, 90 s for the whole bundle, 64 KiB per
output — so a wedged host cannot turn a one-minute failure into a stalled run.
Secrets are listed by key name only and every byte goes through the redactor.

Containers of a run in progress are labelled, so a case can be watched while it
is still running:

```bash
sudo podman ps -a --filter label=gowave.e2e.run=<run_id>
sudo podman logs <container>
```

The smallest unit a run can execute is a topology. There is no `--case`; narrow
with `--topology`, `--distribution` and the protocol-pack flags, and use
`--require-group recovery` when the point of the run is that a named set of case
ids existed at all.

## Retention

- Locally the suite never deletes a run directory: the evidence of a red run is
  the reason the next commit exists. Run directories are ignored by
  `.gitignore` and are mode `0700`. A run started with `sudo` hands its tree
  back to the invoking operator (`SUDO_UID`/`SUDO_GID`), so the evidence is
  readable without root; a run started from a root shell leaves ownership alone.
- Each run directory is small — the three Multi-Node runs retained during this
  change total 536 KB — because evidence is logs and probe output, not images.
- Secrets never live under the artifact tree: they are materialized in a
  `mktemp -d` directory with mode `0700` outside it and removed when the run
  ends. Every artifact writer passes text through `redact()`, and a file that
  changes when redacted is scrubbed and fails the run.
- The workflow builds one `installer-runtime-<run_id>` artifact and every
  cell downloads those exact bytes before it runs. Names carry no attempt
  number and uploads set `overwrite: true`, so a partial rerun of failed cells
  reuses the base artifact from the first attempt and replaces the same
  per-run names instead of colliding with them.
- CI uploads `artifacts/podman-e2e/` on every outcome (`if: always()`) as
  `podman-aio-<distribution>-<run_id>`,
  `podman-multi-node-<distribution>-<run_id>`, or
  `podman-panel-only-<distribution>-<run_id>`, retained for 14 days.

Prune local runs explicitly when their evidence is no longer needed:

```bash
ls artifacts/podman-e2e
rm -rf artifacts/podman-e2e/<run_id>
```

## Cleanup

The run removes what it created, by its own label, on every exit path:

- containers, volumes and networks labelled `gowave.e2e.run=<run_id>`;
- the testbed images it built, by tag;
- the secret directory outside the artifact tree.

`SIGINT`/`SIGTERM` are turned into an in-band abort: the case that was running
and every case after it are reported `INCOMPLETE`, cleanup still runs, and
`result.json` is still written. A cleanup that fails is itself reported as a
`CLEANUP` case with `FAIL`, so a leak cannot pass as a green run.

A run killed with `SIGKILL` cannot clean up after itself. The next invocation
reclaims the containers, volumes and networks of runs of this suite older than
6 hours before it starts its own, and prints what it reclaimed:

```
reclaimed from stale runs: container:..., volume:..., network:...
```

The filter is this suite's labels plus that age, so a young run, another tool's
container, or a container with no label is never touched. Images built by a
killed run are not reclaimed automatically; remove the residue of one run by
hand:

```bash
sudo podman ps -a --filter label=gowave.e2e.run
sudo podman volume ls --filter label=gowave.e2e.run
sudo podman network ls --filter label=gowave.e2e.run
sudo podman images --filter label=gowave.e2e.run
```

## CI

`.github/workflows/podman-acceptance.yml` runs three single-wave four-distribution
matrices (12 logical cells, 16 jobs via `.github/actions/podman-acceptance-cell`) and
publishes the five required status checks of repository ruleset `28304491`:

| Job | Command |
| --- | --- |
| All-in-One Podman Acceptance | `sudo python3 -m tools.run_podman_e2e --topology aio --distribution "$os" --runtime-archive "$archive"` with `--aio-part access` and separately `--aio-part lifecycle --require-group recovery` |
| Multi-Node Podman Acceptance | `sudo python3 -m tools.run_podman_e2e --topology multi-node --require-group recovery` |
| Panel-only Podman Acceptance | `sudo python3 -m tools.run_podman_e2e --topology panel-only` |
| All-in-One Lifecycle and Recovery Acceptance | `python3 -m tools.podman_e2e.gate --verify-group recovery --topology aio --split-aio --artifacts downloaded-artifacts --runtime-archive "$archive"` |
| Multi-Node Lifecycle and Recovery Acceptance | `python3 -m tools.podman_e2e.gate --verify-group recovery --topology multi-node --artifacts downloaded-artifacts` |

For each distribution, AIO runs `--aio-part access` and `--aio-part lifecycle`
in parallel with the same runtime archive. The first runs the wizard and access
checks on its own installation. The second runs the remaining cases, including
all recovery cases. Each part keeps the 3600-second budget. Omitting `--aio-part`
still runs the full local suite. A part alone cannot prove full acceptance.

The recovery audits download eight AIO reports and four Multi-Node reports.
The AIO audit requires both parts per OS, matching options, one CI attempt,
campaign and candidate. It rebuilds both case lists from the catalog. Only the
lifecycle part and Multi-Node run `--require-group recovery`. Panel-only has no
recovery group: it provisions no traffic plane whose restart or revocation could
be recovered, so a check requiring that group would pass by having nothing to
run. The QEMU cold-boot matrix stays in
`.github/workflows/systemd-acceptance.yml` as an independent gate and is not
replaced by this workflow.

Those five names are also a contract that is checked in, because a required
check is written down in three places and a name that drifts in one of them
leaves the gate open: `tests/cases/gates.yaml` names each check, its mode
(`matrix` or `recovery-audit`), its topology, its case group, its timeout and
the prefix its report is uploaded under; `podman-acceptance.yml` publishes them;
and the repository ruleset decides what GitHub requires. The audit reads all
three:

```bash
python3 -m tools.podman_e2e.gate --check   # contract vs workflow, offline
python3 -m tools.podman_e2e.gate --live    # also reads ruleset 28304491 back
```

`--check` runs in the nonroot suite, so a renamed job, a job that runs the other
topology, a job that runs both, a raised timeout, a path filter on the
`pull_request` trigger or a suite-running job the ruleset does not require fails
a test rather than a review. `--live` additionally refuses a disabled ruleset, a
widened branch list or a changed bypass actor, and exits `2` when `gh` cannot
answer, because an unread ruleset is not a passing one.

An omitted topology cannot read as PASS because no job aggregates them: the
ruleset requires five names — the full suite of each topology, one of which is
Panel-only, and a recovery check for each traffic-plane topology. The same
question can be asked of a directory of finished runs, where `PASS` is a claim
about every topology a required check proves — the newest run of each must
exist, pass, carry the positive-case count the matrix owes it (Panel-only owes
the case list its suite declares), and measure one commit:

```bash
python3 -m tools.podman_e2e.gate --artifacts artifacts/podman-e2e
```

The harness itself is checked without root by the standalone audits and the
real-process `harness_audit`. New unit tests and substitutes are prohibited;
`mock_audit` parses the whole tree and verifies `tests/cases/check-inventory.yaml`:

```bash
python3 -m tools.mock_audit
python3 -m tools.mock_audit --self-check
python3 -m tools.podman_e2e.harness_audit --self-check
python3 -m tools.podman_e2e.catalog check
python3 -m tools.podman_e2e.trace --strict
```
