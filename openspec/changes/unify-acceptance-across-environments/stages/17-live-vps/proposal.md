# Публичная сеть вне ПСИ

## Why

[Испытания в QEMU](../04-qemu/proposal.md) дают необходимый путь для сравнения, но не подтверждают публичный DNS, боевой ACME и публичный IP выхода. Это необязательная ветвь [общего плана](../../proposal.md#what-changes).

## What Changes

Только по разрешению оператора с рабочей станции повторить общие шаги на выделенных серверах, подтвердить доверие к предъявленной сервером цепочке сертификатов TLS для проверяемого имени, проверить сетевой путь и отзыв доступа. Сохранить пару по умолчанию, поддержать три базовые цели и временную четвёртую для каскадов 1 → 2 и 2 → 1 с отдельной Панелью. Различать текущий архив и будущую пару файлов `installer-artifact`. Не передавать доступы в GitHub, не менять ПСИ, подтверждение кандидата или продукт.

## Capabilities

### New Capabilities

- [`implement-live-vps-acceptance-environment`](../../specs/implement-live-vps-acceptance-environment/spec.md): отдельное доказательство публичной доступности и публичного IP выхода у независимого получателя.

### Modified Capabilities

- [`live-vps-e2e`](../../specs/live-vps-e2e/spec.md): распространить допуск, проверку доменов и доверия SSH, блокировки, проверки нод и подключений, захваты, каскады, завершение и отзыв доступа на каждую цель выбранной истории.

## Impact

Затронуты `tools/run_live_vps.py`, `tools/test_live_vps.py`, `tools/live_vps/` (включая `operator.py`, `config.py`, `deployment.py`, `teardown.py`), `tools/live_vps_config.env.example`, `tools/podman_e2e/controller_lifecycle.py` (`LOCAL-03`), `tools/podman_e2e/local_ci.py` (`LOCAL-01`), `tests/cases/catalog.yaml` (`LOCAL-01`, `LOCAL-03`), `tests/cases/check-inventory.yaml` и `docs/LIVE_VPS_TESTING.md`. В PR разобрать различимость источников при VPN/NAT и границы выводов при недоступном наблюдении.
