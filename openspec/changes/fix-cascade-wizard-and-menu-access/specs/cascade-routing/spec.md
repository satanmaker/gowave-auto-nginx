# Cascade routing delta

## MODIFIED Requirements

### Requirement: Subscription composition and route permissions
Установщик SHALL предлагать `cascade-only`, `cascade+direct-exit` по умолчанию и `custom` с явно выбранным прямым входом и/или выходом. Состав определяет разрешения каскадной группы и её выдачу, не отменяя независимые прямые права. При нескольких группах разрешения объединяются; одинаковые прямые записи не дублируются.

#### Scenario: Existing direct connections survive adding a Cascade
- **WHEN** оператор добавляет каскад к действующей установке
- **THEN** старый пользователь сохраняет ранее выданные прямые подключения на обеих нодах, включая Trojan-gRPC; отдельный пользователь только каскадной группы не может использовать прямой вход или выход.

#### Scenario: Fresh default user receives exactly the selected paths
- **WHEN** установщик создаёт учётную запись `default-user` со включённым каскадом
- **THEN** мастер адресно передаёт её числовой `id` в `cascade add --default-user-id`; до компиляции членство в выбранной каскадной группе подтверждено без массового назначения и потери прежних членств.
- **AND** `default-user` получает одну подписку с ровно выбранными каскадными и прямыми путями для нод каскада (до 5, 11 или 17 записей на одну пару при полной поддержке транспортов; опциональные транспорты и формат могут уменьшить число записей) без включения в общую группу `Default MVP Squad`.
- **AND** на установке с запланированным каскадом для всех развёрнутых нод, не участвующих ни в одном запланированном каскаде, `default-user` автоматически получает прямые подключения через отдельную группу прямого доступа ноды.

#### Scenario: Missing or ambiguous default user cannot be granted Cascade access
- **WHEN** числовой ID отсутствует, недействителен, не соответствует единственной активной `default-user` либо однозначность не подтверждена
- **THEN** мастер не активирует каскад и сообщает причину до изменения членств, Host или профилей; поиск по общей группе не используется как запасной путь.

#### Scenario: Access is additive across explicitly granted groups
- **WHEN** пользователю явно назначены две каскадные группы или отдельно предоставлен прямой доступ
- **THEN** он получает объединение этих разрешений, но не права иных групп; при конфликте выбора для существующей записи установщик не отзывает её прежние права молча и до применения показывает итоговый состав.

## ADDED Requirements

### Requirement: Automatic zero-setup Cascade self-probe
При добавлении каскада с активным получателем без `GOWAVE_PROBE_RECEIVER_HOST` установщик SHALL автоматически подготавливать проверенный клиентский бинарник Xray, определять исходящие IPv4-адреса сторон и проверять подписку через публичные HTTPS- и UDP/443-сервисы. Проба SHALL работать без резервного `DIRECT`, а для Hysteria2 подтверждать TCP-ответ и маркированную UDP/443-доставку. При сбое каскад откатывается; недоступность UDP-проверки HY2 — недоступность пробы, а не успех.

#### Scenario: Installer stages pinned client and verifies egress automatically
- **WHEN** `cascade add` запускается с активным получателем без заранее размещённого клиентского бинарника и без переменных `GOWAVE_PROBE_RECEIVER_HOST` и `GOWAVE_PROBE_EXPECTED_EGRESS`
- **THEN** установщик самостоятельно размещает и проверяет по SHA-256 закреплённый клиентский бинарник, определяет ожидаемый исходящий IPv4 выходной ноды и (при выбранном прямом входе) входной ноды, проверяет опубликованные каскадные записи (для HY2 — TCP-ответ и маркированную UDP/443-доставку через публичный STUN-эндпоинт) и выбранные прямые записи через резервный список публичных сервисов определения внешнего IP, подтверждает прирост счётчика служебного аккаунта магистрали и недоставку запрещённой маршрутной метки, и лишь затем фиксирует каскад в `state.json`.
- **AND** сгенерированный конфигурацией клиентской пробы Xray не содержит резервного исходящего `DIRECT` (`freedom`).

#### Scenario: HY2 record with TCP response but undelivered UDP marker fails the route
- **WHEN** положительная проверка HY2-записи получает корректный TCP-ответ через SOCKS5, а маркированная UDP/443-нагрузка не доставляется или возвращает иной наблюдаемый адрес выхода при доступном UDP/443-эндпоинте
- **THEN** проба завершается `ProbeRouteFailure` с указанием стороны, записи и наблюдаемого/ожидаемого адреса, а не считает запись успешной.

#### Scenario: Unreachable public UDP/443 endpoint leaves the automatic probe incomplete
- **WHEN** для HY2-записи невозможно получить проверенный UDP/443-ответ ни от одного эндпоинта из `GOWAVE_UDP_PROBE_ENDPOINTS`, потому что сама инфраструктура UDP-проверки недоступна
- **THEN** автоматический режим завершается недоступностью пробы, отличает её от доказанного сбоя маршрута и не подтверждает каскад как рабочий.

#### Scenario: Mismatched egress or failed route rolls back the Cascade
- **WHEN** опубликованная запись выходит с неожиданного IPv4-адреса, не доставляет ответ, пропускает запрещённую маршрутную метку либо не увеличивает счётчик служебного аккаунта магистрали
- **THEN** операция различает сбой маршрута и недоступность пробы, компенсирует все изменения в Панели по журналу транзакции и оставляет `state.json` без неудачного каскада.

#### Scenario: Private or loopback fallback address is not accepted as expected egress
- **WHEN** в `state.json` нет `egressIp`/`localEgressIp`, а `address`, `nodeDomain` или `exit_dial_address` стороны разрешаются в приватный, loopback, link-local, CGNAT, документационный или иной не глобально маршрутизируемый IPv4-адрес
- **THEN** предварительная проверка завершается недоступностью пробы до любых мутаций в Панели и `state.json` и называет сторону.

#### Scenario: Explicit controlled-receiver overrides remain supported
- **WHEN** у каскада есть активный получатель и задана хотя бы одна из переменных `GOWAVE_PROBE_RECEIVER_HOST` и `GOWAVE_PROBE_EXPECTED_EGRESS`
- **THEN** при полной паре проба использует режим контролируемого получателя с проверкой TCP и маркированной UDP-нагрузки, `GOWAVE_PROBE_EXPECTED_EGRESS` обязателен и разбирается по контракту скаляра и JSON (скаляр и JSON только с ключами выходной ноды допустимы при `direct_entry == false`; при `direct_entry == true` отсутствие или пустое значение адреса входной ноды отклоняется до мутаций).
- **AND** задание `GOWAVE_PROBE_EXPECTED_EGRESS` без `GOWAVE_PROBE_RECEIVER_HOST` или `GOWAVE_PROBE_RECEIVER_HOST` без `GOWAVE_PROBE_EXPECTED_EGRESS` завершается недоступностью пробы до изменений в Панели и `state.json`.

#### Scenario: Explicit client binary paths do not change the probe mode
- **WHEN** у каскада есть активный получатель и задан `GOWAVE_PROBE_XRAY_BIN` или `GOWAVE_PROBE_MIHOMO_BIN` без `GOWAVE_PROBE_RECEIVER_HOST`
- **THEN** автоматический режим сохраняется, автоматическая загрузка Xray отключается только для явно заданного пути, а отсутствие или несовпадение SHA-256 явно заданного бинарника завершает операцию до мутаций; `mihomo` проверяется только при явно заданном `GOWAVE_PROBE_MIHOMO_BIN`.

### Requirement: Explicit recipient decision on Cascade creation
Команда `cascade add` SHALL требовать `--default-user-id`, `--squad` или `--no-recipients`; вызов без них SHALL завершаться ошибкой использования до обращений к Панели и изменений `state.json`. `--squad` на служебную группу магистрали `GoWave Cascade Trunk Squad (<exit-name>)` SHALL отклоняться до мутаций; целевой пользователь `--squad` выбирается детерминированно, а при пустом `compiled_member_ids` клиентская проба трафика пропускается.

#### Scenario: Bare cascade add without recipient decision is refused before mutation
- **WHEN** `cascade add` вызывается без `--default-user-id`, без `--squad` и без `--no-recipients`
- **THEN** команда завершается с кодом `2` до обращений к API Панели и изменений `state.json` и перечисляет допустимые флаги выбора получателя.

#### Scenario: Explicit no-recipients flag creates an unassigned Cascade
- **WHEN** `cascade add` вызывается с `--no-recipients` без `--default-user-id` и без `--squad`
- **THEN** каскад создаётся с пустым `compiled_member_ids`, профиль входной ноды с политикой `BLOCK`-first не добавляет разрешающее клиентское правило для этого каскада, а сочетание `--no-recipients` с `--default-user-id` или `--squad` отклоняется с кодом `2`.

#### Scenario: Squad pointing at a Trunk service squad is refused before mutation
- **WHEN** `cascade add --squad` указывает на группу со служебным именем `GoWave Cascade Trunk Squad (<exit-name>)`
- **THEN** команда завершается ошибкой использования с кодом `2` до любых мутаций в Панели и `state.json` и сообщает, что служебная группа магистрали не может быть получателем клиентского доступа.

#### Scenario: Squad probe selects a deterministic active participant
- **WHEN** `cascade add --squad <name|uuid>` выбирает клиентскую внутреннюю группу с несколькими активными участниками, имеющими `shortUuid`
- **THEN** проба проверяет подписку активного участника с наименьшим числовым Panel `id` и использует одного и того же пользователя в `preflight_probe` и `run_probe`, не требуя активного `default-user`.

#### Scenario: Empty recipients skip the client traffic probe
- **WHEN** `cascade add` выполняется с `--no-recipients` или выбранная группа `--squad` не содержит активных участников с `shortUuid`
- **THEN** `compiled_member_ids` пуст, клиентская проверка бинарника, получателя или автоматического зонда и проба трафика не выполняются, интернет и Xray не требуются, а проверка сходимости Панели `/computed-config` сохраняется.
- **AND** если задана только одна из переменных `GOWAVE_PROBE_RECEIVER_HOST` и `GOWAVE_PROBE_EXPECTED_EGRESS`, неполная пара не препятствует созданию каскада: без получателей `preflight_probe` не вызывается.

### Requirement: Standalone nodes remain accessible to the default user
На установках с запланированным или активным каскадом, где `default-user` не состоит в `Default MVP Squad`, ноды вне всех каскадов SHALL выдаваться `default-user` через отдельную группу `Direct: <node-name>` без включения в `Default MVP Squad`. На установках без каскадов поведение `Default MVP Squad` SHALL оставаться неизменным; членство `Direct:` меняется по жизненному циклу.

#### Scenario: Non-cascade node in a fresh plan is granted without Default MVP Squad
- **WHEN** свежий план установки содержит каскадную пару `A -> B` и отдельную ноду `C` вне каскада
- **THEN** `default-user` получает отдельную группу прямого доступа для ноды `C` и выбранную группу каскада для `A -> B`, не состоит в `Default MVP Squad` и сохраняет рабочие прямые записи для ноды `C` даже при откате `A -> B`.

#### Scenario: Adding a standalone node to a Panel with Cascade grants direct access
- **WHEN** `node add` регистрирует новую ноду `C` на Панели, где `default-user` имеет клиентские группы каскадов и не состоит в `Default MVP Squad`
- **THEN** `default-user` получает прямой доступ к ноде `C` через её отдельную группу прямого доступа без изменения прав доступа к нодам `A` и `B` и без включения в `Default MVP Squad`.

#### Scenario: Installation without Cascades keeps the single Default MVP Squad
- **WHEN** на установке нет запланированных и активных каскадов
- **THEN** создаётся только группа `Default MVP Squad`, прямые Host-записи ссылаются только на неё, а группы `Direct: <node-name>` и изменение состава `default-user` не выполняются.

#### Scenario: Adding a Cascade removes default-user from Direct access to its nodes
- **WHEN** `cascade add` делает ноду участником нового каскада, а `default-user` состоит в её группе `Direct: <node-name>`
- **THEN** членство `default-user` в этой группе снимается с записью в журнал транзакции и восстанавливается при откате операции; прямые права других нод не меняются.

#### Scenario: Removing the last Cascade restores direct access to standalone nodes
- **WHEN** `cascade remove` удаляет последний каскад, а `default-user` не состоит в `Default MVP Squad` и не имеет других каскадных клиентских групп
- **THEN** `default-user` получает группы `Direct: <node-name>` для всех нод, не участвующих в оставшихся каскадах, а при откате операции прежние членства восстанавливаются.

#### Scenario: Removing a node cleans its Direct squad
- **WHEN** `node remove` (`node rollback|remove`) удаляет ноду, для которой создана группа `Direct: <node-name>`
- **THEN** членство `default-user` в этой группе и сама группа очищаются с компенсацией при откате, а подписка `default-user` не ссылается на удалённую ноду.
