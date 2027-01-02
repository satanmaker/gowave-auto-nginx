---
name: acceptance-case
description: 'Связывает сценарий приёмки Podman с каталогом и исполнением. Запросы: добавить проверку, покрыть отказ, add an acceptance case, orphaned case, traceability gap.'
---

## От требования до наблюдения

1. Назови проверяемую ветвь продукта, реальный результат и изменение, при котором проверка должна упасть. Для статического требования выбери самостоятельный аудит.
2. Для сценария OpenSpec сверь спецификацию и классификацию в `tests/cases/scenarios.yaml`. Для проверки, появившейся сначала в Podman, начни с `tools/podman_e2e/catalog.py`.
3. Объяви `Case` и реализуй его в `tools/podman_e2e/{aio,multi_node,panel_only}.py`. Ключи возвращаемых доказательств укажи литералами: их читает генератор. Значения получи с проверяемого компонента. Восстанови нарушенное состояние стенда в этой же проверке, включая выход по ошибке.
4. В `tests/cases/behaviors.yaml` выбери ровно одно поведение: `cases` для штатного пути, `error_paths` для границы, отказа или отката. Меняй `matrix.yaml` только для нового сочетания условий передачи трафика.
5. В `traceability.yaml` привяжи сценарий к `journeys`, `audits` или `jobs`. Для живого пути заполни `journeys_by_requirement` (`steps`, `topologies`, `reason`). Для аудита сверь идентификатор в `tools/podman_e2e/trace.py::AUDITS` и команду в `lint-and-nonroot.yml`.

## Пересборка и проверка

Не редактируй `catalog.yaml` и производные таблицы вручную. Проверь изменения чисел в `docs/PODMAN_E2E_DISCOVERY.md` и учёт проверок по AGENTS.md §5.

```bash
python3 -m tools.podman_e2e.catalog generate
python3 -m tools.podman_e2e.catalog behaviors --write
python3 -m tools.podman_e2e.trace --markdown
python3 -m tools.test_map generate
python3 -m tools.podman_e2e.catalog check
python3 -m tools.podman_e2e.trace --strict
python3 -m tools.podman_e2e.gate --check
python3 -m tools.mock_audit
python3 -m tools.mock_audit --self-check
python3 -m tools.podman_e2e.harness_audit --self-check
```

Сверь полученный каталог с фактическим выполнением по `podman-run`: укажи каталог прогона, топологию, число и идентификаторы проверок. Без прогона подтверждена только связь деклараций.
