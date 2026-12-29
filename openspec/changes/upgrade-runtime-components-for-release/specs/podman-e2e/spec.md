## MODIFIED Requirements

### Requirement: Independent topology CI gates

Приёмка SHALL сохранять отдельные обязательные проверки All-in-One, Multi-Node, Panel-only и обе проверки восстановления. Для каждой ОС GitHub Actions SHALL параллельно выполнять две независимые части AIO с единым вердиктом. Основная часть AIO и Multi-Node выполняют `--require-group recovery` однократно. Неполный результат исключает успех.

#### Scenario: One topology job is absent or incomplete
- **WHEN** отсутствует, пропущено, заблокировано или не завершилось задание любой топологии, включая одну часть AIO
- **THEN** обязательная проверка соответствующей топологии не проходит

#### Scenario: Single-wave matrix proves both full suite and recovery contract without duplicate execution
- **WHEN** GitHub запускает матрицы для четырёх ОС
- **THEN** в AIO `access` проверяет независимые установки, мастер, первоначальный доступ и авторизацию; `lifecycle` проверяет основной жизненный цикл, маршрутизацию, DNS, восстановление и смену доменов
- **AND** каждая часть имеет отдельный стенд, отчёт и бюджет 3600 с при пределе задания 75 минут; полный набор каталога (сейчас 148 сценариев) учитывается ровно один раз на ОС
- **AND** проверка `--verify-group recovery` читает восемь исходных отчётов AIO или четыре Multi-Node без повторного запуска сценариев

#### Scenario: Deleted or failing recovery case fails the recovery audit check
- **WHEN** результаты содержат пропуск, дубликат, неуспешное восстановление, выборочную проверку вместо части либо разные ревизии, кампании, попытки или поставки
- **THEN** проверка завершается ненулевым кодом с указанием несоответствия

#### Scenario: Contract audit rejects unaligned single-wave recovery gates
- **WHEN** `python3 -m tools.podman_e2e.gate --check` сопоставляет контракт, задание и составное действие
- **THEN** отсутствие части, обязательной группы восстановления, уникальных имён отчётов или проверки полноты и ревизии приводит к отказу

#### Scenario: Recovery audit requires routing and Cascade recovery cases
- **WHEN** CI проверяет группу `recovery` существующих матриц
- **THEN** All-in-One требует `AIO-SERVER-ROUTING-NEG`, а Multi-Node требует `MN-CASCADE-2SERVER` и `MN-CASCADE-2SERVER-NEG` в дополнение к прежним сценариям
- **AND** Panel-only остаётся без отдельной группы восстановления; дополнительные прогоны не запускаются.
