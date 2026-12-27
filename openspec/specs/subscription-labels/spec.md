# subscription-labels Specification

## Purpose

Identify a managed profile's protocol, node and operator-confirmed exit country without changing connection settings or duplicating subscription entries.

## Requirements

### Requirement: Country belongs to the traffic node
The wizard SHALL offer an exit country detected using the node's own outbound connection, not the Panel address, hostname or operator location, and SHALL store the confirmed code in that node's Panel record as `countryCode`. Enter confirms a displayed suggestion; an assigned ISO 3166-1 alpha-2 code overrides it case-insensitively. Failed detection SHALL fall back to manual input, not abort installation.

#### Scenario: Remote egress differs from Panel
- **WHEN** the Panel and a Remote node exit in different countries and the operator presses Enter on the Remote node's suggestion
- **THEN** the Remote node's country is saved as that node's `countryCode`; a Panel-only server receives no country prompt.

#### Scenario: Manual correction on a local node
- **WHEN** a local AIO node suggests NL and the operator enters de
- **THEN** the wizard shows Germany, DE and 🇩🇪, stores DE as that node's `countryCode` and changes no network routing.

#### Scenario: No valid suggestion
- **WHEN** the lookup times out or returns an invalid code
- **THEN** the wizard asks for a valid code, repeats only that question for empty or invalid input and never silently substitutes a country.

### Requirement: Stable labels reach subscription clients
Прямая запись SHALL сохранять подтверждённый флаг, отображаемое имя ноды и один токен выбранного транспорта через одиночные пробелы: `VLESS-REALITY`, `VLESS-VISION`, `VLESS-XHTTP`, `VLESS-WS`, `TROJAN-GRPC` или `HYSTERIA2`. Название набора не добавляется. При согласовании сохраняются идентичность Host, параметры связи, порядок и чужие Host. Для каскада действует отдельное правило.

#### Scenario: Confirmed labels survive import
- **WHEN** импортированы Xray JSON и Mihomo YAML для ноды с Vision и полным прямым доступом
- **THEN** набор 2 даёт четыре подписи, 4 — шесть; у каждой флаг, имя и уникальный токен, REALITY отличается от TLS Vision, ссылки групп Mihomo разрешаются в выданные записи.

#### Scenario: Labels stay distinguishable within a node
- **WHEN** отображаются выбранные протоколы с Vision или без него
- **THEN** токены различны, включая `HYSTERIA2`, нет суффикса дублирования Панели, у наборов 1/3 соответственно три/пять подписей при полном доступе.

#### Scenario: Reconcile an existing deployment twice
- **WHEN** старый управляемый Host дважды согласован с подтверждённой страной
- **THEN** он обновлён на месте, дубликатов нет, похожий неуправляемый Host не изменён.

#### Scenario: No interactive metadata
- **WHEN** позиционная команда не имеет подтверждённой страны
- **THEN** она не задаёт вопрос, не требует GeoIP-сервиса, не выдумывает флаг и не стирает подтверждённое имя.

### Requirement: Cascade Host labels use country pair and deterministic node-name disambiguation
Подпись каскада SHALL сохранять `<entry_flag> <ENTRY_CC> → <exit_flag> <EXIT_CC> <TOKEN>` без точек. Используются только разрешённые активные токены из `VLESS-REALITY`, `VLESS-VISION`, `VLESS-XHTTP`, `VLESS-WS`, `HYSTERIA2`. При неподтверждённой стране или совпадении пар действуют подписи по именам обеих нод.

#### Scenario: Distinct confirmed countries render compact Cascade pair label
- **WHEN** пара подтверждённых разных стран уникальна
- **THEN** формат `🇷🇺 RU → 🇳🇱 NL VLESS-REALITY` применяется к каждому доступному транспорту без города или точки. При полном доступе наборы 1–4 дают 3/4/4/5 токенов, Trojan отсутствует; прямые записи сохраняют прежний формат.

#### Scenario: Same-country Exit fan-out or unconfirmed countries use deterministic disambiguation
- **WHEN** страна неизвестна, `ENTRY_CC == EXIT_CC` либо у входа несколько выходов одной страны
- **THEN** каждая сторона в `<entry_part> → <exit_part> <TOKEN>` имеет вид `<flag> <node_name>` при подтверждении или `<node_name>` без него; нет повторов Mihomo и догадок о стране по IP.
