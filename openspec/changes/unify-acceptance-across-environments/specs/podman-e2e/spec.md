## MODIFIED Requirements

### Requirement: Independent topology CI gates

До переключения правил CI SHALL сохранять пять отдельных обязательных проверок: All-in-One, Multi-Node, Panel-only и Lifecycle and Recovery для All-in-One и Multi-Node. На каждой ОС две независимые части AIO дают единый вердикт. Восстановление проверяется по исходным отчётам без повторного развёртывания. Новый отчёт не заменяет прежние обязательные проверки.

#### Scenario: One topology job is absent or incomplete

- **WHEN** CI оценивает изменение, требующее приёмки Podman
- **THEN** опубликованы все пять отдельных обязательных статусов; отсутствие, пропуск, блокировка или неполнота задания, ячейки ОС либо части AIO исключают успех соответствующей проверки и общий PASS

#### Scenario: Single-wave matrix proves both full suite and recovery contract without duplicate execution

- **WHEN** `podman-acceptance.yml` выполняется для `push` или `pull_request` в `develop` либо по `workflow_dispatch` на Debian 12/13 и Ubuntu 24.04/26.04
- **THEN** на каждой ОС параллельно выполняются `access` (независимые установки, Мастер, первоначальный доступ и авторизация) и `lifecycle` (основной жизненный цикл, маршрутизация, DNS, восстановление и смена доменов) на разных стендах с отдельными отчётами и бюджетом 3600 с на часть при пределе задания 75 минут
- **AND** все ID полного плана AIO данной ОС учтены ровно один раз. Только `lifecycle` и единственный запуск Multi-Node на каждой ОС получают `--require-group recovery`. Превышение срока даёт неполный результат, а не успех
- **AND** на `pull_request` и `workflow_dispatch` обе проверки Lifecycle and Recovery скачивают исходные `result.json` вместе с исходным архивом проверяемой поставки и запускают `python3 -m tools.podman_e2e.gate --verify-group recovery` с этим архивом через `--runtime-archive`: для AIO с `--split-aio` по восьми отчётам, для Multi-Node без него по четырём. Каждая ОС должна пройти на одной ревизии и объявить и пройти все обязательные ID восстановления в соответствующем запуске

#### Scenario: Частичный повтор Podman

- **WHEN** GitHub повторяет часть заданий Podman
- **THEN** сохраняются имена выгрузок по `run_id` и `overwrite: true`; запуск и `trace --verify-run` сверяют назначенную часть с заданием и каталогом, а получатель проверяет принадлежность материалов одной попытке по содержимому, не по имени выгрузки

#### Scenario: Deleted or failing recovery case fails the recovery audit check

- **WHEN** для AIO или Multi-Node не передан `--runtime-archive`, отсутствует или подменён исходный архив, пропущен или повторён отчёт либо ID, обязательный ID не объявлен или не имеет PASS, `plan.selection_mode` не соответствует заданию, вместо части передан выборочный запуск, несовместимы параметры пары либо в наборе смешаны ревизии, кампании, запуски, попытки или поставки
- **THEN** разбор возвращает ненулевой код с указанием ОС, затронутой части или ID и причины расхождения, включая несовпадение SHA; обязательная проверка не проходит

#### Scenario: Contract audit rejects unaligned single-wave recovery gates

- **WHEN** `python3 -m tools.podman_e2e.gate --check` сопоставляет `tests/cases/gates.yaml`, `.github/workflows/podman-acceptance.yml` и локальные составные действия
- **THEN** проверка отклоняет отсутствие части, нарушение назначения `--require-group recovery` только для `lifecycle` и Multi-Node, неуникальные имена отчётов, отсутствие скачивания и сверки всех восьми отчётов AIO с `--split-aio` или четырёх Multi-Node без него, потерю контроля полноты, ревизии или попытки
- **AND** для каждой из двух матриц отказ обязателен, если задание не скачивает исходный архив или не передаёт именно его через `--runtime-archive` в `--verify-group recovery`

#### Scenario: Recovery audit requires routing and Cascade recovery cases

- **WHEN** CI проверяет группу `recovery` существующих матриц
- **THEN** All-in-One требует `AIO-SERVER-ROUTING-NEG`, а Multi-Node требует `MN-CASCADE-2SERVER` и `MN-CASCADE-2SERVER-NEG` в дополнение к прежним сценариям
- **AND** Panel-only остаётся без отдельной группы восстановления; дополнительные прогоны не запускаются

#### Scenario: Части AIO не подменяют единый путь

- **WHEN** исходные отчёты сопоставляют с переходами нового плана по `implement-acceptance-engine`
- **THEN** ни отдельная часть, ни объединение отчётов независимых стендов не подтверждают прохождение переходов на одном стенде

## ADDED Requirements

### Requirement: Изоляция локального стенда при смене состояния

В едином плане Podman SHALL предоставлять чистые цели для независимых установок и локальные средства наблюдения без доступа к публичным VPS. Профиль полноты определяется в `acceptance-journeys`.

#### Scenario: Локальный прогон не требует публичных серверов

- **WHEN** разработчик запускает `development` без выделенных VPS и публичных доменов
- **THEN** применимые шаги исполняются на изолированных целях без подтверждения ПСИ или публичного выпуска сертификатов

#### Scenario: Чистая Панель в составе единого плана

- **WHEN** после расширенной установки план переходит к `install --panel-only`
- **THEN** на новых чистых целях проверяются все условия `Independent Panel-only acceptance topology` по `acceptance-installation`, `acceptance-node-management` и для `PO-FIREWALL` по `acceptance-security` (этап 11); остановка служб или установка поверх All-in-One не доказывают чистоту и блокируют успех

#### Scenario: Передача локального результата

- **WHEN** завершён единый локальный прогон
- **THEN** среда предоставляет его материалы без повторного развёртывания для [независимой сверки полноты на этапе N](../unify-acceptance-evidence/spec.md), включая разбор восстановления
