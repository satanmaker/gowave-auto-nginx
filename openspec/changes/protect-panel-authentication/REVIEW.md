# Ревью локальных изменений — 2026-12-29 19:13:46

**Цель:** локальные изменения в рабочем дереве (новый untracked-каталог `openspec/changes/protect-panel-authentication/`)
**Уровень усилий:** medium (сбалансированный проход; обратный аудит не запускался)
**Платформа:** Linux 7.3.9-arch1-1; Node v22.24.0; Python 3.14.10

## Происхождение

- **HEAD:** `53cbef4c3acf54985cdfaf9f98ab54c5614ef82c` (`develop`, отсоединённый указатель)
- **База диффа:** HEAD; в дифф вошли неотслеживаемые файлы нового изменения OpenSpec (локальный захват `capture-local`, включая untracked).
- **Изменения:** 5 файлов, +156 строк, −0 (все — документация/план OpenSpec; исполняемого кода нет).
- **Покрытие:** 1/1 чанк; 9 агентов отработали, `check-coverage` — `ok: true`; недочитанных или необследованных измерений нет.
- **Agent 7 (сборка и тесты):** `qwen review build-test` → `toolchain: "unsupported"` (npm/Python-проекта нет). Ручные проверки из CI-шага «Static Lint & Contracts»: все зелёные (RC=0) — `tools.source_syntax`, `--self-check`, `tools.terminology_guard --self-check`, `tools.readme_audit --self-check`, `tools.ci_audit --self-check`, `tools.mock_audit --self-check` и `tools.mock_audit` (393 проверки, 0 baseline), `tools.podman_e2e.harness_audit --self-check`, `tools.runtime_inventory` (+ self-check), `shellcheck --severity=error` на исполняемых скриптах, `tools.verification_migration check` (+ self-check), `tools.podman_e2e.catalog check`, `tools.podman_e2e.trace --strict` (148 сценариев, 0 пробелов), `tools.podman_e2e.gate --check`, `tools.test_map check`, `openspec validate --all --strict` (29 passed, 0 failed).
- **`script-lint`:** `ok: true`, «No executable scripts changed — nothing to lint».

## Статистика проверки

Необработанных кандидатов от 9 агентов: 3 (все Suggestion). Верификатор: 2 подтверждено, 1 отклонено (F1, Security: предполагаемый обход квоты через `//api/auth/login` и `/api/auth/./login` не воспроизводится — проба на chi v5.5.0 `StripSlashes` показала 404 до обработчика входа; принимаются только канонический путь и завершающий слеш/`%2f`).

## Находки

### Подтверждённые (high-confidence)

- **R1-1 — Suggestion [probe]** — `openspec/changes/protect-panel-authentication/specs/traffic-routing/spec.md:7`
  - **Что не так:** нормативное требование смешивает поведение системы с одноразовым правилом принятия решения и оставляет измеряемый контракт квоты только в документации, не возвращая измеренные параметры в дельту.
  - **Сценарий отказа:** после `openspec archive` дельта становится постоянным контрактом `openspec/specs/traffic-routing/spec.md`. Если измерение (задачи 1.1–1.3) подтвердит пробел, установщик получит конкретную квоту (6 запросов/мин, `burst=5 nodelay`, `429`), но в спеке останется только «с документированными порогом…»: измеримой границы, типа счётчика и кода для добавленного правила в спеке нет, а `tasks.md` не содержит шага обновления дельты измеренными константами. Фраза «Дополнительное правило допустимо только при доказанном пробеле…» навсегда остаётся в поведенческой спеке как правило разовой исследовательской процедуры; сценарий `Действующая защита достаточна` оставляет `THEN` в виде «руководство описывает фактические условия отказа».
  - **Witness:** `openspec archive protect-panel-authentication -y --json` на копии дерева: `specsUpdated: true, added: 4`; в `openspec/specs/traffic-routing/spec.md:306` дословно сохранено требование с «Дополнительное правило допустимо только при доказанном пробеле…», а `tasks.md` не содержит шага обновления дельты измеренными константами.
  - **Suggested fix:** правило выбора (измерение → ветка решения) оставить в `design.md` (решения 1–2) и убрать второе предложение из текста требования. После измерения добавить в `tasks.md` 2.1/2.2 отдельный шаг «внести измеренные параметры в дельту до архивации» и привести требование к измеримому виду: тип счётчика, порог на адрес, допустимая серия, время возврата, код отказа (для добавленного правила — `429`), со ссылкой на документированные значения явным именем раздела руководства. Сценарии переписать так, чтобы `THEN` содержал проверяемые константы, а не «фактические условия».
  - **Fix witness:** N/A (изменение текста спецификации; охранного ветвления код не добавляет).

### Needs Human Review (low-confidence)

- **R1-2 — Suggestion [probe]** — `openspec/changes/protect-panel-authentication/specs/traffic-routing/spec.md:44`
  - **Что не так:** требование о содержании `docs/SETUP_WIZARD.md` размещено в возможностях `traffic-routing`, хотя документ принадлежит возможности `setup-wizard`.
  - **Сценарий отказа:** после архивации `openspec/specs/traffic-routing/spec.md` получает единственное требование без маршрутизационного поведения — «Руководство SHALL…». Следующий, кто правит раздел руководства о входе в `docs/SETUP_WIZARD.md`, загрузит `openspec/specs/setup-wizard/spec.md` и не увидит контракта «отказ ограничения vs неверный пароль vs насыщение канала»; требование останется невидимым владельцу документа.
  - **Witness:** `openspec archive` на копии: `### Requirement: Объяснение временного отказа и границ защиты` появляется в `specs/traffic-routing/spec.md:341`, тогда как `setup-wizard` Purpose (`openspec/specs/setup-wizard/spec.md:5`) заявляет владение `docs/SETUP_WIZARD.md`.
  - **Suggested fix:** перенести требование «Объяснение временного отказа и границ защиты» в дельту `specs/setup-wizard/spec.md`, как это сделано в `openspec/changes/panel-login-guide/specs/setup-wizard/spec.md`; в `traffic-routing` оставить только поведение квоты.
  - **Fix witness:** N/A (перенос требования между спеками; охранного ветвления код не добавляет).

## Не проверено / ограничения

- Обратный аудит (reverse audit) не запускался: сбалансированный medium-уровень его пропускает, поэтому вердикт ограничен `Comment`, а не `Approve`.
- Отклонённый кандидат F1 (Security, low-confidence) — не подтверждён пробой на chi v5.5.0; в опубликованные находки не входит.

## Вердикт

Verdict: Comment

## Стоимостной отчёт

```
Cost ledger: 142 model calls · 7.7M input (95% cached) · 151k output (104k thinking) · 11 min wall
  main loop: 20 calls · 2.9M in · 14k out
  agent runs: 10
    agent verify: 26 calls · 1.6M in · 23k out
    agent 3c: 18 calls · 863k in · 37k out
    agent 3b: 17 calls · 646k in · 29k out
    agent 1a: 16 calls · 588k in · 19k out
    agent 3a: 15 calls · 518k in · 10k out
    agent 7: 13 calls · 264k in · 5k out
    agent 1c: 6 calls · 128k in · 4k out
    agent 2: 4 calls · 76k in · 6k out
    …and 2 more agents · 122k in combined
```
