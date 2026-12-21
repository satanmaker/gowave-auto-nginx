# Spec Delta

## MODIFIED Requirements

### Requirement: Scoped API Token Generation for External Frontends

Установщик SHALL поддерживать выпуск долгоживущего токена с ограниченными правами через `POST /api/tokens` для внешних страниц подписки и интеграций с ботами. Этот токен не заменяет служебный доступ управления.

#### Scenario: Provisioning long-lived API token with defined scopes
- **GIVEN** подтверждён административный сеанс GoWave
- **WHEN** установщик запрашивает токен через `POST /api/tokens` с правами на настройки страниц подписки и поиск пользователей
- **THEN** полученное от GoWave значение `SCOPED_API_TOKEN` и адрес API сохраняются в `/var/lib/gowave-auto-nginx/credentials.env` с правами `0600`, а не в пользовательской памятке; полномочия не расширяются
