# Proposal

## Why

Выпуск стабильной версии сейчас — набор ручных шагов из `docs/DISTRIBUTION.md`: номер версии передаётся аргументом в `tools/prepare_release.py` для любого коммита (инструмент не требует `main`), 12-ячеечная матрица Podman гоняется локально на рабочей станции на общем пуле `/24` и конкурирует с рабочими сессиями, а черновик Release, загрузка ассетов и обратная сверка SHA-256 выполняются руками. Версия при этом зашита литералом в `README.md`, `README.ru.md`, `docs/DISTRIBUTION.md` и `tools/readme_audit.py` и догоняется отдельным PR уже после публикации.

Выпуск v0.4.2 показал цену этой схемы: локальная матрица заняла часы, две ячейки проиграли гонку за `/24`, а результаты PR-матрицы (`installer-dev-<sha>`) не подходят для релизного архива, потому что другой `release_id` меняет манифест и SHA-256. Нужен один упорядоченный конвейер: релиз собирается из `main`, номер присваивается на этапе выпуска, приёмка идёт в CI на точном публикуемом self-extracting `install.sh` и байтах встроенного в него payload.

Кроме того, пользователь запускает один скрипт, а не устанавливает приклад: публикация двух tar.gz-архивов (runtime и source) заставляет скачивать загрузчик, который затем скачивает второй файл, а source-архив дублирует то, что GitHub и так отдаёт по тегу. Единицей поставки должен стать один самодостаточный `install.sh` со встроенным runtime-payload; runtime-архив остаётся внутренним артефактом приёмки и в Release не публикуется.

## What Changes

- После squash в `develop` рабочая ветка удаляется. Новый стабильный выпуск собирается только с тега на вершине `main` — merge-коммите из `develop`. После продвижения `main` разрешён полный повтор того же подтверждённого выпуска, но не новый тег на произвольном предке. Кандидат `installer-dev-<sha>` по-прежнему собирается из любого коммита.
- Номер версии присваивается на этапе выпуска тегом `vX.Y.Z` на линии `main` и больше не хранится в исходниках; версия тега должна быть строго новее всех прочих стабильных тегов.
- Единицей поставки становится один самодостаточный `install.sh` со встроенным runtime-payload: `tools/prepare_release.py --kind installer` собирает runtime-payload и упаковывает его в шаблон `install.sh`; рядом пишется sidecar `install.sh.sha256`. Source-архив и runtime-архив tar.gz не публикуются как ассеты Release (исходники GitHub отдаёт по тегу; автоматический `Source code (tar.gz)` на странице Release остаётся и workflow не управляется; runtime-архив остаётся внутренним артефактом CI для матрицы).
- Шаблон `install.sh` использует встроенный payload своей версии без селектора, а с `--installer-version`/`--installer-dev-commit` скачивает self-extracting `install.sh` выбранного Release; legacy-выпуски без `install.sh.sha256` остаются выбираемыми по прежней схеме. Проверяются SHA-256 sidecar, SHA-256 встроенного payload и перечень файлов.
- Добавляется workflow выпуска `.github/workflows/release.yml` на push тега `vX.Y.Z`: тег проверяется на semver, происхождение из подтверждённого слияния в `main` и новизну относительно прочих тегов; прогревается кэш базовых образов; runtime-payload и `install.sh` собираются дважды с побайтовым сравнением; 12 ячеек Podman (aio, multi-node, panel-only × Debian 12/13, Ubuntu 24.04/26.04) выполняются в GitHub Actions на точном релизном payload, а aio-ячейки дополнительно исполняют собранный self-extracting `install.sh`; `tools/verify_distribution.py --installer install.sh` даёт `install.sh.acceptance.json`; создаётся черновик Release с `install.sh`, `install.sh.sha256` и `install.sh.acceptance.json` без публикации.
- Публикация остаётся отдельным ручным действием сопровождающего после скачивания и сверки байтов.
- `README.md` и `README.ru.md` перестают пинить версию: Quick Start ведёт на загрузчик последнего стабильного Release (`releases/latest/download/install.sh`), а для запуска ещё не выпущенных возможностей документируется установщик из ветки `develop`.
- Интеграционная проверка включает реальные сборки и `DIST-BOOTSTRAP`; для всех 12 ячеек сверяются `result/v2` и независимый `expected-execution.json` текущих `run_id` и `run_attempt`. `tools.ci_audit` проверяет ограничения: workflow выпуска сохраняет `contents: read` на уровне workflow и даёт `contents: write` только job'у `verify-and-draft` (черновик создаётся встроенным `GITHUB_TOKEN`, без `secrets.`), со своим `concurrency` и положительными таймаутами.
- `docs/DISTRIBUTION.md` описывает новый порядок выпуска и формат единственного ассета `install.sh`; `tools/readme_audit.py` проверяет latest-stable ссылку и отсутствие пина версии.

## Capabilities

### New Capabilities

Нет.

### Modified Capabilities

- `release-artifacts`: сборка стабильного релиза только из `main`, назначение номера тегом на этапе выпуска, единый self-extracting `install.sh` вместо публикуемых tar.gz-архивов, workflow выпуска с матрицей в CI, черновик Release и ручная публикация.
- `installer-distribution`: Quick Start без пина версии (последний стабильный загрузчик), один самодостаточный `install.sh` со встроенным payload, выбор версии через self-extracting установщик и отдельный документированный вход для `develop`.
- `ci-pipeline`: контракт workflow выпуска (триггер по тегу, `permissions`, `concurrency`, таймауты, сборка и проверка `install.sh`) и его исключение из read-only проверки.

## Impact

`tools/prepare_release.py`, `install.sh`, `tools/verify_distribution.py`, `tools/podman_e2e/distribution_cases.py`, `tools/podman_e2e/distribution_bootstrap_probe.py`, новый `.github/workflows/release.yml`, `.github/actions/podman-acceptance-cell/action.yml`, `tools/ci_audit.py`, `tools/readme_audit.py`, `README.md`, `README.ru.md`, `docs/DISTRIBUTION.md`.
