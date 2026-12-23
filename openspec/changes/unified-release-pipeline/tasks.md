# Tasks

## 1. Сборка стабильного выпуска из main

- [ ] 1.1 В `tools/prepare_release.py` для нового `vX.Y.Z` требовать совпадения коммита тега и запрошенного SHA с вершиной `origin/main` после продвижения `develop` через merge-коммит. Без удалённой ссылки использовать локальную `main`, при расхождении ссылок отказать с обоими SHA. Предка разрешить только при повторе того же подтверждённого выпуска после продвижения `main`. Для `installer-dev-<commit>` ограничений по ветке нет.
- [ ] 1.2 Проверять формат semver и числовое превосходство над всеми прочими стабильными тегами, исключая собственный тег. При отказе называть максимальный тег.
- [ ] 1.3 В отдельном чистом клоне собрать `python3 tools/prepare_release.py "$TAG" "$SHA" "$OUT" --kind runtime` с тега на вершине после слияния и dev-кандидат с `develop`. Проверить отказ без записи для грязного дерева, расхождения ссылок, ветки вне `main`, нового тега на предке и устаревшей версии; отдельно подтвердить повтор того же выпуска после продвижения `main`.
- [ ] 1.4 Добавить `--kind installer`: встроить в шаблон из коммита байты `--kind runtime` между `# __GOWAVE_PAYLOAD_BEGIN__` и `# __GOWAVE_PAYLOAD_END__` с заголовком `release`, `commit`, `tree`, `digest` и base64 с префиксом `# `. Записать `install.sh.sha256` с `kind installer`, commit, tree и release. Дважды собрать оба вида в разные каталоги, сравнить файлы и sidecar через `cmp`, сверить извлечённый payload с архивом и проверить отказ перезаписи другими байтами.

## 2. Самодостаточный install.sh и проверка поставки

- [ ] 2.1 В `install.sh` передать путь к себе через `exec python3 - "$0" "$@" <<'PY'`, учесть сдвиг аргументов. Без селектора использовать встроенный payload, проверяя SHA-256, release, commit, tree и перечень файлов до размещения. Шаблон без payload и `--installer-version stable` выбирают последний стабильный выпуск; точный тег и `--installer-dev-commit SHA40` — только выбранный `install.sh` с sidecar. Сохранить путь runtime-архива прежних выпусков, обновить `--help`. Проверить `bash -n install.sh` и `shellcheck --severity=error install.sh`.
- [ ] 2.2 В одноразовом контейнере выполнить `bash install.sh --installer-version v0.4.2 -- status` с настоящего прежнего выпуска и проверить размещённый комплект. Для опубликованных выпусков нового формата сверить выбор stable, точного тега и доступного dev по манифесту и суммам скачанных файлов. Проверить отказ для неопубликованной версии без смены `current`. До публикации нового формата не засчитывать его сетевую проверку.
- [ ] 2.3 Добавить `python3 tools/verify_distribution.py --installer install.sh --results "$RESULTS"`, сохранив `--archive`. Проверять sidecar, SHA-256 файла, заголовок и встроенный архив. Для каждой из 12 уникальных пар топологии и системы повторно проверить `result.json` (`result/v2`) по независимому `expected-execution.json`, каталогу, точному payload и текущим `run_id`, `run_attempt`, кампании. Требовать разные `cell_id`, PASS и подтверждение исполнения этого `install.sh` во всех четырёх aio. Записать `install.sh.acceptance.json` с `installer_sha256` и доказательствами каждой ячейки только при полном успехе.
- [ ] 2.4 В `DIST-BOOTSTRAP` при заданном `GOWAVE_RELEASE_INSTALLER` через `distribution_cases.case_bootstrap` смонтировать файл в одноразовый контейнер и передать путь в `distribution_bootstrap_probe.py`. Выполнить `bash install.sh -- status` без доступа к загрузкам; сравнить код с прямым `gowave-auto.sh status`, проверить `/opt/gowave-auto-nginx-dist/releases/<commit>-<payload-sha256>` и ссылку `current`. Изменить байт payload в копии, подтвердить отказ без смены `current`. Записать SHA-256 установщика и оба исхода в доказательства. Без переменной сохранить обычный сценарий.

## 3. Выпуск в GitHub Actions

- [ ] 3.1 В `.github/actions/podman-acceptance-cell/action.yml` добавить `runtime-artifact` (по умолчанию `installer-runtime-${{ github.run_id }}`) и необязательный `installer-artifact`. Скачать требуемые файлы, проверить наличие установщика при заданном входе. В обоих вызовах набора с группой и без неё передать абсолютный путь через `sudo env GOWAVE_RELEASE_INSTALLER="$GOWAVE_RELEASE_INSTALLER" …`, сохранив `GITHUB_RUN_ID`, `GITHUB_RUN_ATTEMPT`, `GOWAVE_E2E_CAMPAIGN_ID`. Для выпуска включить номер попытки и в имена результатов, не меняя имён PR.
- [ ] 3.2 Создать `.github/workflows/release.yml`: `push: tags: ['v*.*.*']`, `concurrency` по тегу с `cancel-in-progress: false`, `contents: read`, `GOWAVE_E2E_CAMPAIGN_ID: ${{ github.run_id }}-${{ github.run_attempt }}`. Все задания с положительными таймаутами:
  - `validate-and-build` (20 минут): полная история и теги, обновление `origin/main`, проверка условий 1.1–1.2, двойная сборка и сравнение по 1.4. Загрузить `release-runtime-<run_id>-<run_attempt>` и `release-installer-<run_id>-<run_attempt>`;
  - `base-images` (25 минут): как в `podman-acceptance.yml`, кэш по `tests/cases/images.lock.yaml`, при промахе `sudo python3 -m tools.podman_e2e.image_cache --save /tmp/gowave-base-images`;
  - три матрицы `needs: [validate-and-build, base-images]` по четыре системы через общую action с обоими артефактами текущей попытки; `require-group: recovery` только для `aio` и `multi-node`. В каждой ячейке выполнить `tools.podman_e2e.trace --verify-run`, сохранить результат, независимый план и доказательства отдельно;
  - `verify-and-draft` (20 минут, зависит от всех матриц, `contents: write`): Python 3.12 и PyYAML, раздельное скачивание 12 комплектов и сборки только текущей попытки, проверка 2.3. Только после PASS создать `gh release create --verify-tag --draft` с `install.sh`, `install.sh.sha256`, `install.sh.acceptance.json`. Без публикации и загрузки tar.gz.
- [ ] 3.3 Расширить `tools.ci_audit`: разрешить запись только заданию `release.yml` → `verify-and-draft`, сохранить запреты `secrets.`, `vars.`, удалённых программ, `run_live_vps` и `schedule`. Проверить `python3 -m tools.ci_audit --self-check`.
- [ ] 3.4 Тем же аудитом проверить триггер тега, отмену, таймауты, зависимости, входы action и их значения для PR, передачу через `sudo env`, изоляцию попыток, PyYAML, обязательную проверку до черновика и состав файлов без команд публикации. Проверить `python3 -m tools.ci_audit --self-check`.

## 4. README и документация выпуска

- [ ] 4.1 В Quick Start и повторном блоке установки обоих README заменить закреплённый URL на `https://github.com/satanmaker/gowave-auto-nginx/releases/latest/download/install.sh` и убрать номер версии.
- [ ] 4.2 В обоих README и `docs/DISTRIBUTION.md` описать запуск `gowave-auto.sh` из клона `develop` с предупреждением о нестабильности. В активной инструкции заменить URL, описать порядок слияния, тег, полный повтор и ручную публикацию после сверки, отличить три загружаемых файла от автоматических ссылок GitHub на исходники. Сохранить историю выпусков.
- [ ] 4.3 Обновить `tools.readme_audit`: проверить оба языка, ссылку latest без фиксированной версии в активной инструкции и отдельный раздел про `develop`. Запустить `python3 -m tools.readme_audit --self-check`.

## 5. Интеграционная проверка

- [ ] 5.1 На чистом дереве выполнить оба аудита и сборки 1.3–1.4. Начать с `sudo env GOWAVE_RELEASE_INSTALLER="$INSTALLER" python3 -m tools.run_podman_e2e --distribution debian-13 --topology aio --runtime-archive "$ARCHIVE" --require-group recovery` с абсолютными путями. Проверить фактические доказательства `DIST-BOOTSTRAP`, `DIST-RUNTIME` и `DIST-RUNTIME-REFUSED`.
- [ ] 5.2 Выполнить `openspec validate --all --strict`. На копиях реальных результатов проверить отказ 2.3 при пропуске, дубле, отсутствии плана, чужой попытке, подмене файла или несовпадении сумм; отказ не оставляет отчёта PASS.
- [ ] 5.3 Проверить `python3 -m tools.test_map check` и `python3 -m tools.podman_e2e.gate --check`; при необходимости перегенерировать `docs/TEST_MAP.md`.

## После слияния

- После squash в `develop` удалить рабочую ветку. Продвинуть `develop` в `main` через merge-коммит, поставить на него тег `vX.Y.Z`. На первом выпуске проверить все 12 комплектов, отчёт и три файла черновика. Повторять весь запуск, а не только упавшие задания.
- Публиковать вручную после обратной сверки SHA-256. После публикации завершить сетевую проверку 2.2 для нового формата.
