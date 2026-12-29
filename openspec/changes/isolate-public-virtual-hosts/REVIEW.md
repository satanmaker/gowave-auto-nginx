# Code Review — local

- **Timestamp:** 2026-12-29 19:01:05
- **Target:** локальные изменения рабочего дерева (`local`)
- **Effort:** medium (сбалансированный проход; реверс-аудит не запускался — вердикт ограничен Comment)
- **Provenance:** HEAD `53cbef4c3acf54985cdfaf9f98ab54c5614ef82c` (ветка detached; последний коммит `53cbef4 feat(dns): серверный DNS нод через DoH в Xray и передача доменных имён через VLESS (#44)`). Изменение — 5 неотслеживаемых файлов под `openspec/changes/isolate-public-virtual-hosts/`, диф против `/dev/null`.
- **Diff stats:** 5 файлов, +173 / −0 строк (173 source; 0 test, 0 docs, 0 generated). Файлы: `.openspec.yaml`, `design.md`, `proposal.md`, `specs/traffic-routing/spec.md`, `tasks.md`.

## Build & Test

- `qwen review build-test` → `"toolchain": "unsupported"` (в репозитории нет универсального npm/pytest-таргета); `script-lint` → «No executable scripts changed — nothing to lint».
- Agent 7 прогнал детерминированные гейты из `.github/workflows/lint-and-nonroot.yml`: `openspec validate --all --strict` (29/29), `tools.source_syntax`, `tools.terminology_guard --self-check`, `tools.readme_audit --self-check`, `tools.ci_audit --self-check`, `tools.mock_audit` (393 проверки, 0 baseline), `tools.test_map check`, `tools.podman_e2e.harness_audit --self-check`, `tools.runtime_inventory`, `tools.verification_migration check`, `tools.podman_e2e.catalog check`, `tools.podman_e2e.trace --strict` (148/148), `tools.podman_e2e.gate --check`, `shellcheck --severity=error` — все с кодом 0.
- Runtime-приёмка Podman/QEMU для диффа из одних openspec-планировочных документов не запускалась.

## Findings

Проверено: 5 находок подтверждены верификатором (0 Critical, 5 Suggestion; 2 high-confidence, 3 low-confidence). Проверка покрытия: 1/1 чанк, 12 агентских запусков (9 ролей + 3 repair), все роли доставлены.

### Suggestion (high confidence)

1. **R1-1 — `openspec/changes/isolate-public-virtual-hosts/specs/traffic-routing/spec.md:43`** `[review]`
   - **Что не так:** перечень внутренних портов в сценарии «Обращение с другого узла» не содержит `3001` (Panel Metrics), хотя продукт относит его к внутренним слушателям (`assets/security/managed.py:114`, `openspec/specs/panel-node-integration/spec.md:15`, `modules/preflight.sh:5`).
   - **Failure scenario:** задача 1.5/2.2 проверяет «внутренние порты из спецификации». При `METRICS_ENABLED=true` слушатель `127.0.0.1:3001` не будет ни проверен внешним зондом, ни сопоставлен с привязкой в сценарии; если 3001 окажется доступен извне, сценарий пройдёт.
   - **Witness:** not run — статическое сопоставление текста спеки с перечнями в коде/спеках (`managed.py:114`, `preflight.sh:5`, `vps-security/spec.md:74`, `panel-node-integration/spec.md:10,15`).
   - **Suggested fix:** добавить `3001` в перечень или ссылаться на канонический перечень.
   - **Fix witness:** N/A — правка строки спецификации.
   - **Fix constraint:** перечень должен совпадать с `assets/security/managed.py:114` (`protected = [3000, 3001, 7443, 8443, 8444, 9443, 9444, 10001, 10002, 10003]`).

2. **R1-4 — `openspec/changes/isolate-public-virtual-hosts/tasks.md:10`** `[review]`
   - **Что не так:** задача 1.6 предписывает править сгенерированный `tests/cases/catalog.yaml`, не называя источник — `tools/podman_e2e/catalog.py` и команды `catalog generate` / `check` (и `behaviors --write`).
   - **Failure scenario:** `tests/cases/catalog.yaml` генерируется из `tools/podman_e2e/catalog.py`; в `.github/workflows/lint-and-nonroot.yml:92-93` шаг «Podman catalog check» выполняет `catalog check`. Если исполнитель поправит `catalog.yaml`, но не `catalog.py`, CI упадёт, а следующий `catalog generate` молча затрёт ручную правку.
   - **Witness:** not run — статическая трассировка `catalog.py` (docstring, `CATALOG_PATH`, `build_catalog`, `write_catalog`, `main`) и workflow-шага.
   - **Suggested fix:** заменить в задаче 1.6 `tests/cases/catalog.yaml` на `tools/podman_e2e/catalog.py` как место правки метаданных; дописать `catalog generate`, `catalog behaviors --write` и `catalog check`.
   - **Fix witness:** N/A — правка текста задачи.
   - **Fix constraint:** `tools/podman_e2e/catalog.py:11` — команда `catalog check`, запускаемая в `.github/workflows/lint-and-nonroot.yml:92-93`.

### Suggestion (low confidence)

3. **R1-2 — `openspec/changes/isolate-public-virtual-hosts/specs/traffic-routing/spec.md:40`** `[review]`
   - **Что не так:** безусловное «активные внутренние слушатели привязаны только к петлевому интерфейсу» и ручной перечень портов расходятся с контрактно разрешённым внешним управляющим путём Панель→нода на 3002 (`panel-node-integration/spec.md:15`, `vps-security/spec.md:74`) и с `managed.py:114`.
   - **Failure scenario:** буквальное применение «только loopback» в задаче 1.5 к слушателям обеих ролей потребует перевести Node API 3002 на loopback или отметит его как нарушение, сломав удалённое управление Panel→Node; из нового перечня 3001/3002 выпадают.
   - **Witness:** not run — статическое сопоставление текста дельты с `vps-security/spec.md:74` и `panel-node-integration/spec.md:15`.
   - **Suggested fix:** сузить фразу о loopback до управляемых NGINX/Xray-слушателей, оговорить 3002 со ссылкой на контрактные спеки.

4. **R1-3 — `openspec/changes/isolate-public-virtual-hosts/specs/traffic-routing/spec.md:21`** `[review]`
   - **Что не так:** три из четырёх сценариев нового требования дублируют уже существующие сценарии целевой `openspec/specs/traffic-routing/spec.md` (Node edge, Route cover domain website, Route default or missing SNI, Routing probes).
   - **Failure scenario:** после архивации в целевой спеке окажутся два требования про одну гарантию разными словами; правка потребует синхронного редактирования обоих, расхождение не ловится `openspec validate`, а исполнитель может зачесть уже покрытые `MN-NODE-EDGE`/`NGX-COVER-ROUTE` за новый сценарий.
   - **Witness:** not run — статическое сравнение текстов дельты и `openspec/specs/traffic-routing/spec.md` (сопоставлены сценарии spec.md:23-37 с существующими строками 20-22, 32-38, 64-67, 69-75).
   - **Suggested fix:** оформить как `## MODIFIED Requirements` либо оставить в `ADDED` только новую формулировку и её сценарии.

5. **R1-5 — `openspec/changes/isolate-public-virtual-hosts/tasks.md:6`** `[review]`
   - **Что не так:** задача 1.2 требует проверить смену `:authority` во втором потоке одного HTTP/2-соединения, но в стенде `tools/podman_e2e/` нет HTTP/2-клиента, и ни `tasks.md`, ни `design.md` не называют инструмент.
   - **Failure scenario:** единственный HTTP/2-код — серверная фикстура `H2Fixture` (`server_routing.py:4007`); пробы ходят через HTTP/1.1, а `client_image.py` запрещает `curl`/`wget`/`apt-get`/`apk add` в `Containerfile.client`. Задача может закрыться HTTP/1.1-замером (что `design.md` §2 запрещает засчитывать) или останется невыполненной.
   - **Witness:** not run — статический поиск клиентского HTTP/2 в стенде и чтение `H2Fixture`/`http_probe.py`/`client_image.py`/`Containerfile.client`.
   - **Suggested fix:** добавить в `tasks.md` отдельный пункт о клиентской HTTP/2-пробе на Python `ssl` с ALPN `h2` и двумя HEADERS-потоками разного `:authority` в одном соединении.

### Needs Human Review

Низко-конфиденциальные находки R1-2, R1-3 и R1-5 вынесены выше как «Possibly»-кандидаты; они подтверждены верификатором, но с низкой уверенностью и в терминальном отчёте должны рассматриваться человеком.

### Not reviewed

- Reverse audit не выполнялся: сбалансированный (medium) уровень пропускает второй проход, поэтому вердикт ограничен `Comment`.
- Бюджетный пробел Agent 5: не проверял, доступны ли в host-образе выполнения (вне `tests/Containerfile.client`) бинарники с HTTP/2-клиентом (`h2load`/`nghttp`/`curl --http2`) — это могло бы закрыть находку R1-5 штатным инструментом. Относится к необязательной глубине, не к обязательной трассировке.

## Verdict

Verdict: Comment

## Cost ledger

```
Cost ledger: 180 model calls · 10.7M input (94% cached) · 222k output (158k thinking) · 18 min wall
  main loop: 24 calls · 3.6M in · 19k out
  agent runs: 14
    agent verify (×2): 31 calls · 2.2M in · 53k out
    agent 3b (×2): 24 calls · 1.1M in · 35k out
    agent 3c (×2): 23 calls · 1.0M in · 28k out
    agent 1a: 18 calls · 810k in · 24k out
    agent 1c: 13 calls · 750k in · 27k out
    agent 3a: 15 calls · 584k in · 14k out
    agent 5 (×2): 14 calls · 352k in · 13k out
    agent 7: 11 calls · 244k in · 6k out
    …and 2 more agents · 121k in combined
```
