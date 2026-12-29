# Ревью локальных изменений — 2026-12-29 19:01:07

## Цель и происхождение

- Цель: `local` (неотслеживаемые файлы рабочего дерева относительно `HEAD`).
- `HEAD`: `53cbef4` (`develop`), база: тот же `HEAD`; diff — 5 новых файлов в `openspec/changes/enforce-node-api-isolation/`.
- Уровень: medium (сбалансированный, без обратного аудита).
- Платформа: Linux.
- Гейты: `build` — неприменимо (Agent 7: `toolchain: unsupported`, npm-проекта нет); `test` — неприменимо (изменений кода нет); `script-lint` — чисто (`No executable scripts changed — nothing to lint.`); `test-efficacy`, `test-plan` — не запускались (нет исполняемых изменений / не PR). Agent 7 также зафиксировал прохождение статического контура CI (`openspec validate --all --strict` 29/29, `source_syntax`, `terminology_guard`, `readme_audit`, `ci_audit`, `mock_audit` 393 проверки, `harness_audit`, `runtime_inventory`, `verification_migration`, `podman_e2e.catalog`, `podman_e2e.trace --strict` 148/148, `podman_e2e.gate`, `test_map`, `shellcheck --severity=error`).

## Статистика diff

181 строка, 5 файлов (все — документация/спецификация OpenSpec, неотслеживаемые):
`.openspec.yaml`, `design.md`, `proposal.md`, `specs/vps-security/spec.md`, `tasks.md`.

## Сборка и тесты

Исполняемого кода, скриптов и тестов diff не меняет; npm/иных тестовых наборов в репозитории нет. Статические проверки CI, запущенные Agent 7, прошли (см. выше). Podman/QEMU-приёмка не запускалась.

## Находки

Всего 6 предложений (0 Critical), 4 подтверждены с высокой уверенностью, 2 — низкая уверенность. Все 6 прошли проверку (medium), обратный аудит не выполнялся.

### Высокая уверенность (подтверждены)

1. **R1-4** — `openspec/changes/enforce-node-api-isolation/design.md:7` — [review] **[Suggestion]**
   design.md ссылается на коммит `a87b56f`, не являющийся предком проверяемого дерева.
   Проверяемое дерево — HEAD `53cbef4` (`develop`); `a87b56f` не его предок и существует только на невлитой ветке `feature/upgrade-runtime-components-for-release`. По `AGENTS.md` §7 слияние идёт `gh pr merge --squash --delete-branch`, поэтому хеш не войдёт в историю `develop`, а удаление ветки сделает его недостижимым. В дереве на `53cbef4` нет ни `modules/component_update.sh`, ни `COMPONENT_UPDATE_ROLLED_BACK`, так что утверждение о «зафиксированных результатах» по проверяемому дереву не проверить.
   Свидетельство: `git merge-base --is-ancestor a87b56f HEAD` → exit=1; `git branch -a --contains a87b56f` → `+ feature/upgrade-runtime-components-for-release`.
   Исправление: сослаться на артефакт/change по имени либо переписать фразу без привязки к хешу.
   Fix witness: N/A.

2. **R1-1** — `openspec/changes/enforce-node-api-isolation/specs/vps-security/spec.md:5` — [review] **[Suggestion]**
   Новое требование дублирует существующее `UFW Firewall Port Lockdown` вместо MODIFIED.
   Дельта объявляет `ADDED Requirements`, и четыре из пяти сценариев повторяют существующее `UFW Firewall Port Lockdown` (`openspec/specs/vps-security/spec.md:68`) и его сценарии `Node control port whitelisting`, `Firewall persistence and dual-stack isolation across reboots`, `Panel-only role`, `Conditional UFW IPv6 handling when IPv6 is disabled in kernel`. После архивации в `openspec/specs/vps-security/spec.md` останутся два требования с одним ролевым правилом (подтверждено архивным `2026-12-07-default-hysteria2`, чьё ADDED-требование лежит отдельной записью на `:283`); правка одного не затронет другое.
   Свидетельство: not run — применимых прогонных возможностей для сверки текста спецификации нет; механизм подтверждён архивом.
   Исправление: заменить `ADDED` на `MODIFIED` для `UFW Firewall Port Lockdown`, перенеся полное существующее требование и добавив только новые сценарии.
   Fix witness: N/A.

3. **R1-2** — `openspec/changes/enforce-node-api-isolation/specs/vps-security/spec.md:34` — [review] **[Suggestion]**
   Приёмочное требование дублирует контракт `UFW Firewall Isolation Verification` и добавлено мимо `podman-e2e`/`live-vps-e2e`.
   Требование повторяет контракт `UFW Firewall Isolation Verification` (`openspec/specs/live-vps-e2e/spec.md:432`), но помещено в `vps-security`. `tools/podman_e2e/trace.py:90-97` читает требования только из `openspec/specs/podman-e2e/spec.md`, `live-vps-e2e/spec.md` и `lifecycle-management/spec.md`, а сценарии `FW-05`…`FW-08`/`PO-FIREWALL` привязаны к `Security and network isolation verification` (`openspec/specs/podman-e2e/spec.md:301`). Новое требование невозможно внести в таблицу трассировки без правки `podman-e2e/spec.md`, а после архивации строки каталога по-прежнему ссылаются на старый текст.
   Свидетельство: PYTHONDONTWRITEBYTECODE=1 python3 по `tools.podman_e2e.trace`: `new req in trace vocabulary: False`; `SPEC_PATH: .../openspec/specs/podman-e2e/spec.md`.
   Исправление: перенести приёмочное требование в дельту `specs/podman-e2e/spec.md` (и при необходимости в `specs/live-vps-e2e/spec.md`), в `vps-security` оставить только продуктовое требование.
   Fix witness: N/A. Fix constraint: `tools/podman_e2e/trace.py:90` (`SPEC_PATH`) и `:93` (`LIVE_SPEC_PATH`) задают три читаемых спецификации; `:625-637` отвергает требование вне их множества.

4. **R1-5** — `openspec/changes/enforce-node-api-isolation/tasks.md:23` — [review] **[Suggestion]**
   Задачи 3.1–3.2 и требование спеки опираются на операции обновления/отката, которых нет в проверяемом дереве.
   В дереве `53cbef4` нет подкоманды `update` в `gowave-auto.sh`, нет `modules/component_update.sh` и маркера `COMPONENT_UPDATE_ROLLED_BACK`; из обновлений есть только `switch_channel` (`modules/recovery.sh:594`) и in-panel `gowave-update.service` (`modules/panel.sh:433-478`), а в `tests/cases/catalog.yaml` нет сценариев возврата версий удалённой ноды и Panel-only. Команды и маркер существуют только на невлитой ветке `feature/upgrade-runtime-components-for-release`, которую change нигде не называет, а `design.md:23` прямо запрещает зависимость от ещё не включённой ветки.
   Свидетельство: `git merge-base --is-ancestor feature/upgrade-runtime-components-for-release HEAD` → NOT-ancestor a301dfa; `git grep COMPONENT_UPDATE_ROLLED_BACK HEAD` пуст, на ветке — `modules/component_update.sh:620 …`; `ls modules/` без `component_update.sh`.
   Исправление: назвать предпосылку явно либо ограничить раздел 3 текущими операциями Панели (`AIO-CHANNEL-ROLLBACK`), а задачи для удалённой ноды и Panel-only пометить зависимыми от влития ветки.
   Fix witness: N/A. Fix constraint: `design.md:23`: «Не создавать второй каталог или зависимость от ещё не включённой ветки.»

### Требует проверки человеком (низкая уверенность)

5. **R1-6** — `openspec/changes/enforce-node-api-isolation/design.md:23` — [review] **[Suggestion]**
   design.md опирается на план ветки `feature/unify-acceptance-across-environments`, не являющейся предком HEAD.
   Ветка (вершина `e1ed02d`) не предок проверяемого дерева; design в одном абзаце ссылается на план невлитой ветки и запрещает зависимость от невлитой ветки. Упомянутые `tests/systemd/cold_boot.sh` и `tests/systemd/guest/qcold.sh` в HEAD уже есть.

6. **R1-3** — `openspec/changes/enforce-node-api-isolation/tasks.md:8` — [review] **[Suggestion]**
   В задаче 1.2 не назван `firewall_runtime.py`, хотя он расширяется по design.md и обслуживает FW-07/FW-08.
   `design.md:23` перечисляет три расширяемых модуля (`denial.py`, `ingress_matrix.py`, `firewall_runtime.py`), но в `tasks.md` имя `firewall_runtime.py` не встречается. Его драйверы обслуживают `FW-07` (`tests/cases/catalog.yaml:12368`) и `FW-08` (`:12339`), которые задача 2.1 обязывает расширить. Harm ограничен этапом 1: на этапе 2 задача 2.1 всё же откроет эти драйверы.

## Не проверено

- Обратный аудит (reverse audit) — не выполнялся: сбалансированный уровень (medium) его пропускает; поэтому вердикт ограничен `Comment`.
- Интеграционные прогоны Podman/QEMU и полный `prepare_release.py` — не запускались (вне статического контура, изменений кода нет).
- Неотслеживаемые файлы включены в обзор (5 файлов из `untrackedFiles`); пропущенных (`skippedFiles`) нет.

## Итог

Verdict: Comment

Стоимость: Cost ledger: 301 model calls · 19.7M input (96% cached) · 289k output (196k thinking) · 27 min wall
  main loop: 36 calls · 5.4M in · 21k out
  agent runs: 25
    agent 3c (×3): 71 calls · 6.6M in · 108k out
    agent 1c (×3): 51 calls · 3.0M in · 50k out
    agent verify (×2): 38 calls · 2.4M in · 48k out
    agent 3a (×3): 24 calls · 638k in · 22k out
    agent 7 (×3): 26 calls · 558k in · 12k out
    agent 1a (×3): 21 calls · 473k in · 10k out
    agent 3b (×2): 11 calls · 241k in · 7k out
    agent 5 (×2): 10 calls · 215k in · 6k out
    …and 4 more agents · 220k in combined
