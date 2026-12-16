# Spec Delta

## ADDED Requirements

### Requirement: Server policy never rewrites client routing templates
Серверная политика SHALL настраиваться независимо от клиентского `routing_preset`. Её применение, отключение и восстановление не меняют строки шаблонов подписки и не добавляют клиентские DNS, LAN или UDP/443 правила. Клиентские маршруты не подменяют серверную проверку прав.

#### Scenario: Applying server routing preserves subscription templates
- **WHEN** на ноде включается или выключается серверная политика
- **THEN** содержимое клиентских шаблонов, их идентичность и выбранный клиентский пресет остаются прежними; запросы к API изменения шаблонов не выполняются.
