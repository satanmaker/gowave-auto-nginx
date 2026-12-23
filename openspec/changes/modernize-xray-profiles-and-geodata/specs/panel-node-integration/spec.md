## MODIFIED Requirements

### Requirement: Exact Node Config Profile and Inbound Association Payload
Установщик SHALL привязывать к локальной и удалённой ноде один `GoWave Node <name> Profile` через `configProfile.activeConfigProfileUuid` и `configProfile.activeInbounds` со всеми и только UUID выбранных входов этого профиля. Инвариант API: all active inbounds assigned to the Node belong to that single active Config Profile.

#### Scenario: Successful node profile association
- **WHEN** POST `/api/nodes` или PATCH `/api/nodes/{uuid}` передаёт указанные поля
- **THEN** ответ 200/201 подтверждает привязки, нода получает скомпилированный профиль.

#### Scenario: Rejection of inbounds from differing config profiles (negative test)
- **WHEN** передан UUID из другого профиля
- **THEN** API объясняет отказ и сохраняет профиль и входы ноды.

#### Scenario: Algorithmic idempotency and state reconciliation via state.json
- **WHEN** развёртывание повторяется
- **THEN** установщик сверяет `/var/lib/gowave-auto-nginx/state.json` и API по имени и подписи, принимает существующие UUID без дубликатов и атомарно сохраняет состояние.

#### Scenario: Verification checklist for compiled Xray config
- **WHEN** запрошен `GET /api/config-profiles/{uuid}/computed-config`
- **THEN** ответ 200 содержит корректный JSON без ошибок верхнего уровня, с `streamSettings.security`, ключами REALITY на 8443 и точно выбранными 3/4/5/6 входами для новой ноды. GoWave Node применяет Hysteria2 на UDP/443 наряду с выбранными TCP-входами.

#### Scenario: Internal squad inbound union update via PATCH /api/internal-squads
- **WHEN** в `Default MVP Squad` добавляются входы удалённой ноды
- **THEN** PATCH `/api/internal-squads` (не `/{uuid}`) передаёт `uuid`, `name` и полное объединение UUID входов локальной и удалённых нод. Панель подтверждает состав без изменения членства пользователей.

### Requirement: Version-Based Idempotency of the Pinned Core Step
При установке с перезапуском ноды комплект SHALL включать закреплённое ядро и проверенные `geoip.dat` XTLS Lite и `geosite.dat` Loyalsoldier в каталоге данных службы. Стартовые выпуски закрепляются отдельно. Исправление данных не заменяет исправное ядро и не понижает рабочие базы.

#### Scenario: A repeat installation does not download the core again
- **WHEN** версия ядра совпадает и обе действующие базы подтверждены
- **THEN** архив не скачивается повторно, ядро и данные не заменяются.

#### Scenario: A foreign core is replaced instead of accepted
- **WHEN** установлена другая версия, а запрошена штатная
- **THEN** до установки GoWave Node доставлен закреплённый комплект из проверенного для архитектуры архива.

#### Scenario: Missing geodata is not a successful fast path
- **WHEN** ядро исправно, но база отсутствует или повреждена
- **THEN** готовность не объявляется до доставки файлов с правами `0644`, проверки их содержимого и зависимого профиля. Доставка не зависит от ещё не запущенного Xray.

### Requirement: Geodata hashes support offline fast path
Таблица закреплённых выпусков SHALL содержать SHA-256 стартовых баз обоих поставщиков во всех копиях, матрице и тестах соответствия. Исправление данных не заменяет ядро. Повторная установка действующей локальной ноды не подменяет файлы скрыто; явное обслуживание проверяет их до активации профиля.

#### Scenario: Default provisioning needs no release discovery
- **WHEN** новая нода получает начальную пару
- **THEN** оба файла проверяются по заранее известным SHA-256 без запроса к `api.github.com`. После активации только Xray получает новые данные по расписанию, без отдельной проверки опубликованного SHA-256.

#### Scenario: Data repair leaves running executable intact
- **WHEN** исправляется только геофайл
- **THEN** rw-core не заменяется, исправный комплект проверяется без скачивания ZIP и без подмены обновлённых баз стартовыми.

### Requirement: Local geodata timer readiness tolerates transient Panel-Node resync
Установка SHALL ограниченно повторять чтение применённого профиля при временной рассинхронизации, не создавая таймер для встроенной загрузки. Восстановление UFW по снимку сохраняет остановку Fail2ban и нормализованное сравнение правил во всех копиях обработчика.

#### Scenario: Transient empty geodata.cron converges within retry window
- **WHEN** сразу после применения `/internal/get-config` временно показывает старые данные
- **THEN** в пределах конечного срока сверяются ожидаемые `cron`, `assets` и `outbound` из собственного профиля либо явное отключение оператором; по истечении срока — отказ и компенсация, не ложный успех.

#### Scenario: Firewall before-image rollback stops fail2ban and surfaces diffs
- **WHEN** восстанавливаются снимки iptables/ip6tables при установленном Fail2ban или обнаружено расхождение
- **THEN** все четыре копии останавливают Fail2ban до восстановления и при несовпадении выводят единое нормализованное сравнение.
