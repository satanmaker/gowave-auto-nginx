# Spec Delta

## MODIFIED Requirements

### Requirement: Independent topology CI gates

До согласованной миграции CI MUST сохранять обязательные статусы и их применимость. После перехода `development` SHALL требовать локально три топологии Podman на Debian 13 и два разбора восстановления, без функциональных статусов PR в `develop`. Для подготовки выпуска SHALL требоваться QEMU в GitHub Actions на четырёх ОС в каждой топологии без повторной матрицы Podman. Для обоих профилей восстановление проверяется по первичным результатам без повторного развёртывания.

#### Scenario: До перехода нужны обе части All-in-One

- **WHEN** действует матрица из 16 ячеек Podman на четырёх ОС
- **THEN** общий шаг условно добавляет `--aio-part` и `--require-group`, а `trace --verify-run` проверяет ту же часть; в `aio` группа `recovery` нужна только для `lifecycle`
- **AND** `gate --verify-group recovery --topology aio --split-aio` требует восемь отчётов одной попытки; потеря `access` или `lifecycle` на любой ОС исключает успех

#### Scenario: Полная ячейка QEMU заменяет обе части без потери покрытия

- **WHEN** перед переходом проверяют 12 полных ячеек QEMU без `--aio-part` и `--split-aio`
- **THEN** для каждой ОС независимый план и доказательства `aio` покрывают объединение обязательных ID, шагов и наблюдений `access` и `lifecycle`, включая восстановление; для остальных топологий сохраняется их обязательное покрытие
- **AND** потеря любой части блокирует допуск даже при 12 отчётах PASS; переход требует замеров времени полного прогона и выгрузки в GitHub Actions с запасом не менее 900 с сверх бюджета каждой ячейки
- **AND** `AIO-SERVER-DNS`, `AIO-SERVER-DNS-NEG`, `MN-SERVER-DNS`, `MN-SERVER-DNS-NEG` остаются `incubating` и не становятся обязательными при переходе

#### Scenario: One topology job is absent or incomplete

- **WHEN** отсутствует, пропущено, заблокировано или неполно обязательное задание или ячейка профиля
- **THEN** общий успех невозможен; результат называет топологию и систему

#### Scenario: Single-wave matrix proves both full suite and recovery contract without duplicate execution

- **WHEN** выполняется локальный `development` или `release` в GitHub Actions
- **THEN** `aio` и `multi-node` используют `--require-group recovery` в основном прогоне; `gate --verify-group recovery` с явным `--profile` проверяет все результаты соответствующей топологии (один или четыре) на одной ревизии и попытке, с полным набором успешных ID
- **AND** push после слияния в `develop` не запускает эту матрицу; ручная диагностика не публикует обязательные статусы

#### Scenario: Deleted or failing recovery case fails the recovery audit check

- **WHEN** пропущен ID восстановления, исход не PASS или ревизия отличается
- **THEN** проверка завершается ненулево, указывает систему и причину, блокирует допуск

#### Scenario: Contract audit rejects unaligned single-wave recovery gates

- **WHEN** `gate --check` сверяет `tests/cases/gates.yaml`, процессы CI и общую операцию
- **THEN** отсутствие группы, проверки полноты, ревизии или любого ожидаемого результата соответствующего профиля даёт отказ

#### Scenario: Recovery audit requires routing and Cascade recovery cases

- **WHEN** CI проверяет группу `recovery`
- **THEN** All-in-One требует `AIO-SERVER-ROUTING-NEG`, Multi-Node требует `MN-CASCADE-2SERVER` и `MN-CASCADE-2SERVER-NEG` в дополнение к прежним сценариям
- **AND** Panel-only остаётся без отдельной группы восстановления

### Requirement: Pre-push and pull-request acceptance gate

После согласованного перехода отправка в `feature/*` MUST NOT автоматически запускать функциональную приёмку. Перед слиянием в `develop` разработчик или агент SHALL локально проверить полный `development` без боевых доступов на чистой голове PR. Пропуски и исчерпание бюджета MUST давать INCOMPLETE без допуска.

#### Scenario: Pre-push run blocks a regressed change

- **WHEN** разработчик добровольно подключил прежний `pre-push` и проверка обнаружила регрессию
- **THEN** выбранный обработчик блокирует отправку с указанием топологии и ID; проект не подключает его автоматически и не требует его для `feature/*`

#### Scenario: Локальная сверка перед слиянием

- **WHEN** есть успешный отчёт для точной головы PR, того же каталога, поставки и параметров
- **THEN** повтор не нужен; при изменении входов требуется свежая проверка, при регрессии указываются топология и ID отказов; отправка промежуточного коммита не блокируется
- **AND** добровольный запуск прежнего `pre-push` сохраняет проверку чистоты дерева; эксперимент с обходом не засчитывается

#### Scenario: Budget overrun is not a truncated pass

- **WHEN** время истекло до завершения всех проверок
- **THEN** перечислены невыполненные ID, итог INCOMPLETE не превращается в PASS

#### Scenario: Raised All-in-One budget prevents slow-runner exhaustion

- **WHEN** полный `aio` с Hysteria2 занимает больше `2700s`, но укладывается в `3600s`
- **THEN** проверка завершается без усечения; бюджет не менее `3600s`, предел задания не менее `75m`, `gate --check` требует минимум `900s` запаса для каждого обязательного задания приёмки

#### Scenario: Panel-only budget leaves time for evidence publication

- **WHEN** GitHub Actions запускает полную ячейку Panel-only с каскадом
- **THEN** исходный бюджет `3600s`, предел `75m`, запас не менее `900s`; увеличение по замерам QEMU сохраняет этот запас

#### Scenario: Cascade case ceiling does not mask an incomplete run

- **WHEN** исполняется один из шести сценариев `PO-CASCADE-*` или `MN-CASCADE-2SERVER*`
- **THEN** применяется меньший из пределов `1200s` и остатка бюджета; исчерпание даёт INCOMPLETE с причиной, нарушение продукта остаётся FAIL, для остальных сценариев классификация не меняется

### Requirement: Parallel distribution acceptance with isolated evidence

Стенд SHALL сохранять возможность локальных параллельных запусков Podman на Debian 12/13 и Ubuntu 24.04/26.04 с независимыми ресурсами и доказательствами. После перехода обязательная локальная приёмка ограничена Debian 13. Матрица в GitHub Actions SHALL выполняться в QEMU для выпуска, не в Podman.

#### Scenario: GitHub Actions runs the distribution matrix

- **WHEN** в GitHub выбран `release`
- **THEN** все 12 ячеек QEMU могут выполняться независимо, выгружают уникальные материалы даже при ошибке; успех требует PASS каждой ожидаемой пары

#### Scenario: Four local runs start together

- **WHEN** локально параллельно запущены четыре ОС на одном хосте Podman
- **THEN** сети управления и трафика резервируются без гонок и пересечений, результаты независимы, пропуск или ошибка дают ненулевой общий код, очистка не удаляет чужие ресурсы

#### Scenario: NGINX package policy is verified

- **WHEN** проверяется закреплённый пакет NGINX
- **THEN** сверяются установленная ревизия, источник и Stream в применимых ролях, официальный путь, допустимый запасной вариант и отказ без активации

#### Scenario: Data-plane evidence is read from the edge's own log

- **WHEN** проверяется доставка запроса на конкретный сервер
- **THEN** новые строки журнала Stream этого сервера должны подтвердить SNI и адрес клиента; отсутствие записи означает отказ, пустой захват пакетов в непривилегированном окружении не определяет вердикт
