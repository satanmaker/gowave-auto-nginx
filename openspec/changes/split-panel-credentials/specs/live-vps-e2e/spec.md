# Spec Delta

## MODIFIED Requirements

### Requirement: All-in-One Panel VPS Installation Verification

После `gowave-auto.sh install` на VPS Панели стенд SHALL проверить код 0, соответствие версии Панели настройкам, активность служб, порты Панели и ноды, NGINX на 443, SAN и цепочки TLS, локальную проверку mTLS, готовность встроенного обновления Панели и результат `HEALTHY` от `gowave-auto.sh health`.

#### Scenario: Panel service active and API ready
- **GIVEN** `gowave-auto.sh install` завершился с кодом 0
- **WHEN** стенд проверяет установку Панели
- **THEN** `gowave.service` активна, авторизованный запрос API проходит на `127.0.0.1:3000`, тот же ресурс доступен управляющей машине по HTTPS через NGINX

#### Scenario: Installer TLS/SNI probe trusts only the per-run CA bundle
- **GIVEN** `ACME_MODE=staging` и проверен набор CA для режима D9 данного прогона
- **WHEN** установщик выполняет `verify_public_tls_sni` на Панели
- **THEN** стенд размещает набор в доступном только root файле `/run` и передаёт `GOWAVE_TLS_CA_FILE`; проверка с `-CAfile`, `-verify_return_error` и `-verify_hostname` принимает тестовый сертификат без добавления тестовых корней в систему, чужой набор отклоняется, временный файл удаляется при успехе и ошибке

#### Scenario: Credentials file has correct permissions and content
- **GIVEN** новая установка успешно завершена
- **WHEN** стенд проверяет по SSH `/root/gowave-credentials.txt` и `/var/lib/gowave-auto-nginx/credentials.env` на Панели
- **THEN** оба файла принадлежат root с режимом `0600`; памятка содержит адрес входа, логин и начальный пароль без токенов, служебный файл содержит адрес API и два разных токена без пароля; значения не попадают в журналы и отчёты

#### Scenario: Panel services active and listeners correct
- **GIVEN** `gowave-auto.sh install` завершился с кодом 0
- **WHEN** стенд проверяет службы, порты и встроенное обновление Панели
- **THEN** активны `gowave.service`, `gowave-node.service`, `nginx.service` и `fail2ban.service`; Панель слушает `127.0.0.1:3000`, нода — `3002`, NGINX — публичный `443`; существуют `gowave-update.service` и `gowave-update.path`, слежение за `/run/gowave` включено, каталог имеет режим `0700` и владельца `gowave`, до первого обновления из Панели нет `gowave.service.d/90-unprivileged.conf`

#### Scenario: TLS certificate valid and shortUuid retrievable
- **GIVEN** установка Панели успешно завершена
- **WHEN** стенд проверяет сертификаты и получает идентификатор пользователя по умолчанию
- **THEN** цепочки и SAN верны для `PANEL_PANEL_DOMAIN` и `PANEL_REALITY_DOMAIN`; `shortUuid` получен через `GET /api/users/by-username/default-user` либо подтверждён в `state.json`, а не прочитан из памятки

### Requirement: Redacted Diagnostic Artifact Collection

Стенд SHALL сохранять `result.json`, `junit.xml`, `summary.txt` и структурированную диагностику в `artifacts/live-vps/<TEST_RUN_ID>/`. Разрешены только заранее определённые факты. Исключены учётные данные, значения `.env`, ключи, пароли, токены, закрытые параметры и идентификаторы подписок, префиксы Панели, исходные HTTP-запросы и чувствительные заголовки. Нельзя экспортировать журналы или запись команд с последующей очисткой.

#### Scenario: Redacted copy of credentials file
- **GIVEN** диагностика выполняется на сервере Панели
- **WHEN** проверяются `/root/gowave-credentials.txt` и `/var/lib/gowave-auto-nginx/credentials.env`
- **THEN** отдельно сообщаются только наличие файлов, известные названия полей и признаки их наличия, без значений; логин и начальный пароль относятся к памятке, оба токена — к служебному файлу, удалённая памятка не считается потерей доступа

#### Scenario: Diagnostic files contain required safe fields
- **GIVEN** прогон завершён с любым результатом
- **WHEN** стенд публикует диагностику
- **THEN** включены версии ОС, ядра и пакетов, состояние служб, протоколы и порты, проверка NGINX, сведения о межсетевом экране и публичных сертификатах, сводки объектов API, результаты передачи трафика и замеры времени
- **AND** недоступные сведения обозначены без копирования сообщений журнала и вывода команд

#### Scenario: Collector failure cannot publish request data
- **WHEN** источник содержит тестовые метки запросов или удалённая команда завершается ошибкой с произвольным текстом
- **THEN** диагностика и итоговые файлы содержат только разрешённые факты или ограниченную категорию ошибки без сырого вывода и меток
