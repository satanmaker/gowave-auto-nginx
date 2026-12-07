# Design

## Context

Мотивация и границы — в `proposal.md`; нормативное поведение — в двух delta specs. Этот документ задаёт решения, которые исполнитель не должен додумывать самостоятельно.

Проверенное исходное состояние на 2026-12-07:

- README обоих языков использует `git clone --branch main` без `--depth`; пользователь получает разработческое дерево и историю.
- `tools/prepare_release.py`: `prepare_release(tag, commit, output_dir)`, `exported_tree()`, `write_archive()`; старый CLI принимает три позиционных аргумента, только tag вида `vX.Y.Z` и полный lowercase SHA. Состав source равен `git archive <commit>`; нормализуются tar/gzip-метаданные, есть SHA-256 sidecar. Сборщик не публикует файлы в GitHub.
- `tests/test_release_artifacts.py`: две TestCase-класса `TestReleaseIsBoundToACleanCommit` и `TestReleaseArchiveIsReproducible`; реальные временные Git-репозитории, проверки грязного дерева, исходного состава, sidecar и воспроизводимости. Их смысл и существующий API сохраняются.
- `modules/draft.sh::draft_installer_revision()` уже использует digest содержимого `gowave-auto.sh` и файлов `modules/`, а не Git HEAD. Отсутствие Git не требует нового механизма revision.
- `gowave-node-auto.sh` передаёт Worker stdin-payload и нужные ресурсы; Worker не должен получать весь комплект на `/opt/gowave-auto-nginx`.
- `tests/test_ci_isolation.py` требует `permissions: {contents: read}`, запрещает secrets/vars и вызовы live VPS из CI. Нельзя решать публикацию добавлением write-permission workflow или ослаблением этих проверок.
- Активный `optimize-github-ci` затрагивает runner, каталоги и workflows. На момент исследования его proposal описывает незавершённые работы; фактическое состояние перед реализацией необходимо сверить, не откатывая его изменения.

## Goals / Non-Goals

**Goals:** разделить исходный и пользовательский артефакты; сделать состав обозримым; убрать Git из пути получения комплекта; обеспечить проверку до исполнения; подтвердить полноценную работу из распакованного runtime; сохранить существующие команды и сохранённые планы.

**Non-Goals:** перенос тестов в другой репозиторий; Python-пакет, DEB/RPM и собственный сервер обновлений; изменение бинарников upstream; изменение Panel `channel`; синхронизация всех Worker; автоматическое обновление установщика; автоматическая публикация; удаление старых версий/checkout; внедрение PKI или обещание независимой подписи.

## Decisions

### D1. Два артефакта, старый API не меняется

Сохранить без изменения старый вызов:

```text
python3 tools/prepare_release.py v1.2.3 <40-hex-SHA> <output-dir>
```

Он по-прежнему создаёт `gowave-auto-nginx-v1.2.3-<SHA12>.tar.gz` и `.sha256` с полным экспортом source. Не превращать source в runtime под старым именем; не удалять существующие тесты на полный `git archive`.

Добавить режим:

```text
python3 tools/prepare_release.py v1.2.3 <40-hex-SHA> <output-dir> --kind runtime
python3 tools/prepare_release.py installer-dev-<40-hex-SHA> <тот-же-SHA> <output-dir> --kind runtime
```

Новый режим создаёт:

```text
gowave-auto-nginx-runtime-<release-id>-<SHA12>.tar.gz
gowave-auto-nginx-runtime-<release-id>-<SHA12>.tar.gz.sha256
```

`release-id` строго `v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` либо `installer-dev-[0-9a-f]{40}`. Dev SHA в id обязан равняться commit. Не расширять старый source-вызов на произвольные строки. Новый Python API: `prepare_runtime_release(release_id, commit, output_dir)`; существующий `prepare_release()` не переименовывать.

Общую нормализацию архива переиспользовать, не дублировать весь writer. Все проверки до создания окончательных файлов. Отказ не оставляет архив, который можно принять за готовый. Архив и sidecar писать через временных соседей с fsync/rename и sync каталога; при публикации неполной пары загрузчик обязан отказывать. Если готовое имя занято: разрешить только байт-в-байт идентичный результат; при другом содержимом — отказ без overwrite.

### D2. Разрешённый состав читается из целевого коммита

Новый `packaging/runtime-files.txt`: UTF-8, LF, один точный относительный POSIX-путь на строку, пустые строки и `#`-комментарии допустимы. Никаких glob, directory-recursion, автоматического включения новых файлов или prefix-only разрешений. Рабочий список и blobs читать из **запрошенного коммита**, не с диска текущей ветки. Отсутствие списка в старом коммите означает «runtime формат ещё не поддерживается», а не fallback на текущий список.

Начальный список состоит из:

1. `gowave-auto.sh`, `gowave-node-auto.sh`, `gowave-cleanup.sh`, новый `install.sh`.
2. Все 31 текущий отслеживаемый файл `modules/`, каждый отдельной строкой: `acme.sh`, `address.sh`, `api_client.py`, `artifact.sh`, `deployment_state.py`, `draft.sh`, `firewall.sh`, `geoip.sh`, `i18n.sh`, `install_args.sh`, `lock.sh`, `migration.sh`, `nginx.sh`, `nginx_package.sh`, `node.sh`, `node_installer_pin.sh`, `os.sh`, `panel.sh`, `preflight.sh`, `reachability.py`, `recovery.py`, `recovery.sh`, `resume_reconcile.py`, `security.sh`, `security_report.py`, `ssh_bootstrap.sh`, `subscription_presets.py`, `tempdir.sh`, `verify_node_mtls.py`, `wizard.sh`, `xray_core.sh`.
3. Все текущие 26 отслеживаемых файлов `assets/`, также отдельными строками: backup script; все 17 файлов cover-sites/cover-reality (включая nested demo/guides/principles/product, static CSS/JS/SVG/ICO); `assets/security/firewall_image.py`, `assets/security/managed.py`; шесть `assets/xray/*.json` с точными именами из Git. Это описание начального наполнения, **не разрешение рекурсивно включать будущие файлы**.
4. `LICENSE`, `THIRD_PARTY_NOTICES.md`, `README.md`, `README.ru.md`. README сохраняются как пользовательские руководства; разработческие ссылки в них допустимы, их цели не включаются в комплект.

Итого на исследованном дереве: 65 payload-файлов (4 + 31 + 26 + 4), плюс генерируемый `distribution.json`. Если к началу реализации появляются новые рабочие зависимости, добавить их явно с тестом, а не подгонять дерево под историческое число 65. Проверить реальные числа тестом; не делать историческое число вечным контрактом.

Сам `packaging/runtime-files.txt` не поставлять: его SHA-256 записывается в манифест, точный список payload уже находится там. Исходный commit содержит список для воспроизводимости.

Независимый denylist блокирует `.git`, `.github`, `.agents`, `.qwen`, `.idea`, `tests`, `tools`, `openspec`, `skills`, `artifacts`, `.venv`, `__pycache__`, `.pyc`, `.env`, секретные материалы и корневые `AGENTS.md`/`QWEN.md`, даже если ошибочно внесены в allowlist. Не запрещать строку `test` во всём пути: запрет должен относиться к конкретным служебным путям, не произвольным именам рабочего ресурса.

Для всех payload записей принимать только Git modes `100644` и `100755`; symlinks `120000` и gitlinks `160000` отклонять. Путь должен быть каноническим, без начального `/`, `..`, `.`, пустых компонентов, backslash, управляющих символов и дубликатов. Допускаются только перечисленные корневые entrypoints/документы и пути внутри `modules/`/`assets/`. Сборка не исполняет Git hooks и не читает локальные игнорируемые файлы.

Почему не `.gitattributes export-ignore`: требуется отдельно сохранить полный source-экспорт, строгий проверяемый список и отсутствие автопопадания новых файлов. Почему не второй репозиторий: код и тест остаются одним атомарным изменением.

### D3. Формат runtime v1

Архив содержит плоский корень: `gowave-auto.sh`, `modules/...`, `assets/...`, без произвольного внешнего каталога. Только обычные файлы и явные необходимые родительские директории; parent dirs 0755, payload modes 0644/0755 из Git. Члены отсортированы по имени; uid/gid=0, uname/gname=root, mtime=эффективный SOURCE_DATE_EPOCH, gzip mtime=0 и пустое имя, как в существующей сборке.

`distribution.json` (обычный файл 0644) содержит ровно эти поля:

```json
{
  "format_version": 1,
  "kind": "runtime",
  "release_id": "v1.2.3",
  "commit": "<40 lowercase hex>",
  "tree": "<40 lowercase hex>",
  "selection_sha256": "<64 lowercase hex>",
  "files": [
    {"path": "LICENSE", "sha256": "<64 lowercase hex>", "size": 1234, "mode": "0644"}
  ]
}
```

Пример иллюстрирует схему, не реальные digest/размеры. `selection_sha256` — digest **исходных байтов** `packaging/runtime-files.txt` целевого коммита. `files` сортируется по `path`, покрывает каждый payload и исключает сам `distribution.json`. Сериализация: UTF-8, `sort_keys=True`, `indent=2`, один завершающий LF; без wall-clock, hostname, cwd, username, случайных UUID и digest собственного контейнера. Не генерировать revision override из commit.

`runtime_manifest_sha256` — SHA-256 точных байтов содержимого единственной обычной записи `distribution.json` в проверенном архиве, включая завершающий LF. Заголовки tar, gzip и повторная сериализация JSON не входят в вычисление. Сумма вычисляется после проверки SHA-256 архива и безопасной структуры; распакованный файл обязан сохранить те же байты и дать ту же сумму. Пробелы и переводы строк значимы: семантически одинаковые JSON с другими байтами имеют разные суммы. Это поле результата приёмки, а не поле самого манифеста: самохеширование не добавлять. Средство проверки перед публикацией самостоятельно вычисляет эту сумму из архива и сверяет её с каждой ячейкой приёмки, а не только сравнивает отчёты между собой.

Внешний `.sha256`:

```text
<archive-sha256>  <archive-basename>
# commit <full-SHA>
# tree <full-tree>
# kind runtime
# release <release-id>
```

Парсер не выполняет `eval`, `source` или команды из sidecar; разбирает только объявленный формат и проверяет точное basename. Дубликат поля, неподдерживаемая версия и посторонние non-comment строки — отказ. Это новый sidecar runtime; старый sidecar source не изменять.

Ограничения runtime v1: сжатый архив не более 64 МиБ, суммарный payload не более 128 МиБ, отдельный файл не более 32 МиБ, не более 4096 tar members, манифест не более 2 МиБ. Сборщик и загрузчик согласованы; превышение требует явного будущего изменения формата/лимитов, а не снятия защит. В отчёте сборки показывать фактические count, bytes и digest, не обещать заранее конкретный размер сжатия.

### D4. Автономный загрузчик, не исполняющий непроверенный helper

Новый корневой `install.sh` начинает с `#!/usr/bin/env bash` и `set -Eeuo pipefail`. Содержит минимальную shell-обвязку и **встроенный Python stdlib helper** для GitHub JSON, проверки tar/манифеста и безопасного извлечения. Не скачивать отдельный helper из ещё не проверенного комплекта и не импортировать его. Для такого bootstrap одна встроенная реализация безопаснее нескольких плавающих загрузок. После проверки helper можно тестировать через реальный entrypoint; тест, извлекающий только кусок heredoc, недостаточен.

Предпосылки: поддерживаемая Debian/Ubuntu, Bash, Python 3, curl, ca-certificates, util-linux flock, стандартные coreutils. `--help` не требует root и не ходит в сеть. Реальный запуск требует EUID 0; загрузчик не запускает sudo самостоятельно. При отсутствии bootstrap-зависимостей — точная ошибка и готовая команда установки пакетов из README; сам загрузчик не делает APT и не меняет DNS. Git, PyYAML, OpenSpec и Podman пользователю не нужны.

CLI загрузчика:

```text
install.sh [--installer-version stable|vX.Y.Z] [--installer-dev-commit <SHA40>] [--] [gowave-auto.sh args...]
install.sh --help
```

Дефолт `stable`; `--installer-dev-commit` несовместим с явно указанным `--installer-version`. Не принимать короткий SHA, branch name, arbitrary URL или shell fragment. Параметры продукта принимаются после `--`, включая `-- --help`. До `--` неизвестный флаг — ошибка. При пустом product argv запускается существующее меню. Shell передаёт массив через `"${array[@]}"`, без eval и строковой сборки команды.

Сеть: только HTTPS, `curl --fail --show-error --location --proto '=https' --proto-redir '=https'`; connect timeout 15s, max-time 300s на скачивание, максимум 3 попытки для временных transport/5xx/429 ошибок с ограниченной задержкой, без бесконечных циклов и без повторов структурных/digest ошибок. Ограничить число редиректов пятью; release JSON не более 2 МиБ, sidecar не более 16 КиБ, приёмочный sidecar не более 2 МиБ, архив — по лимиту D3. Лимит загрузки применять и при отсутствии Content-Length, не только после полного скачивания. Не читать stdin; ответ писать в приватный файл. Суммарная сеть ограничена числом запросов/попыток; не опрашивать GitHub бесконечно.

Источник по умолчанию фиксирован: `satanmaker/gowave-auto-nginx`. Stable разрешается через `https://api.github.com/repos/satanmaker/gowave-auto-nginx/releases/latest`, точный tag — `/releases/tags/<validated-tag>`. Ответ обязан быть опубликованным release, не draft; stable/exact stable — не prerelease; dev — prerelease с точным `installer-dev-<SHA>`. Выбрать ровно одну runtime пару по строгому имени, а не первый `.tar.gz`; source archive не подходит. Проверить `browser_download_url` на HTTPS и префикс выбранного repository/release tag; curl вправе следовать HTTPS-редиректу GitHub на asset delivery host. Не брать URL из пользовательских аргументов.

Получить sidecar, зафиксировать полные commit/tree, проверить согласие release-id, SHA12 в имени и полного SHA. Затем скачать архив в файл с ограничением размера, проверить внешний SHA-256, tar и манифест. Согласовать commit/tree в sidecar и manifest; для dev дополнительно SHA из CLI и prerelease tag. Для stable sidecar/manifest связывают происхождение, но не являются независимым доказательством подписанного Git tag.

Доверие к начальному `install.sh`: README скачивает его с фиксированного `main` официального репозитория по HTTPS в файл, затем запускает. Это доверие к официальному GitHub-источнику, а не криптографическая подпись. Для воспроизводимого bootstrap документировать ссылку с полным commit SHA вместо `main`. Не утверждать, что проверка архива защищает от уже подменённого загрузчика.

### D5. Безопасное извлечение и размещение

Структура размещения:

```text
/opt/gowave-auto-nginx-dist/                root:root 0755
  .delivery.lock                          root:root 0600
  releases/                               root:root 0755
    <full-commit>-<archive-sha256>/        root:root 0755
      distribution.json
      gowave-auto.sh
      modules/...
      assets/...
  current -> releases/<commit>-<digest>     только указатель для просмотра
```

`current` не является точкой запуска: ни доставка, ни документация, ни повторный вход не исполняют файлы по пути через эту изменяемую ссылку. Запускается всегда полный каталог `releases/<full-commit>-<archive-sha256>/`, поэтому переключение указателя не может смешать главный скрипт одной версии с модулями другой.

Новое имя намеренно отличается от встречающегося в старом коде `/opt/gowave-auto-nginx` и от пользовательского checkout. Не переносить в него старые файлы и не менять recovery fallback только ради переименования пути.

Алгоритм:

1. Проверить аргументы и предпосылки. Проверить родителей и существующее managed root через lstat: не symlink, root-owned, не group/world writable. Новый root пометить собственным format marker `.distribution-root` с содержимым `gowave-auto-nginx-distribution-v1\n`; непустой каталог без такого marker — отказ. Marker не является разрешением удалить каталог.
2. Получить неблокирующий flock на `.delivery.lock`; отказ busy — exit 75. Lock fd не наследуется дочерним установщиком. Замок защищает доставку и указатель, не подменяет существующий product mutation lock.
3. До создания scratch установить idempotent EXIT/HUP/INT/TERM cleanup. Bootstrap не может source `modules/tempdir.sh` до загрузки; поэтому его собственный фиксированный scratch-handler — необходимое исключение. После проверки комплекта рабочий код продолжает использовать существующий tempdir механизм.
4. Создать приватный scratch sibling внутри managed root, режим 0700, чтобы rename оставался на одной filesystem. Выполнять только bounded cleanup собственного зарегистрированного scratch после проверки canonical path строго ниже managed root; не удалять `releases`, `current` или чужой каталог при ошибке.
5. Проверить весь список tar до извлечения: нормальные относительные пути, уникальность, допустимые типы и режимы, отсутствие symlink/hardlink/sparse/device/FIFO, разумные размеры. Отклонить конфликт file/dir, PAX path overrides и неожиданные служебные записи. Не использовать `tar -x` от root на непроверенном архиве или `extractall` с широким доверием.
6. Прочитать и проверить манифест, его schema и допустимые payload paths независимо от allowlist исходников. Затем писать обычные файлы только под новым scratch tree с exclusive-create, не следовать ссылкам, проверять размер и digest в потоке; выставить ожидаемые modes. Сверить точное множество путей, а не только наличие нескольких entrypoints.
7. Fsync файлов и директорий, rename готового tree в `releases/<commit>-<archive-digest>`, sync parent. Никакого копирования поверх существующей версии. Если версия уже есть — полная проверка её манифеста и inventory; совпадение разрешает reuse, расхождение требует отказа, не «лечения» файлов поверх.
8. Создать временную относительную ссылку и атомарно заменить только принадлежащий нам `current`; sync managed root. Существующий `current` допустим только как ссылка внутрь собственного `releases`; обычный файл, внешний или неизвестный symlink — отказ. Смена указателя не удаляет старую версию.
9. Освободить delivery lock, удалить scratch и запустить **конкретный полный путь версии**, не `current/gowave-auto.sh`: параллельная доставка не должна менять модули уже запущенного процесса. Передать исходные fd и product argv; `exec` возвращает код продукта.

На новый комплект выставлять `PYTHONDONTWRITEBYTECODE=1` при запуске продукта. Иначе импорт Python создаст `modules/__pycache__`, который `draft_installer_revision()` тоже считает, что изменит идентичность плана и нарушит неизменяемость комплекта. Не менять существующий алгоритм revision на SHA коммита. При прямом offline-запуске использовать тот же env в документированной команде. Сама доставка не должна импортировать модули продукта и создавать кэш.

Если product-команда упала **после** доставки, `current` обозначает последнюю успешно проверенную доставку, а не «доказанно работающий deployment». Не откатывать сервисы или `current` по коду любой команды меню. Это не транзакция обновления Panel; предыдущая версия доступна по прямому пути для ручного выбора. Если доставка упала **до** переключения — указатель прежний. Режимы и правила должны быть проверены тестами на прерывание.

### D6. Публикация без изменения модели безопасности CI

Сборка, приёмка и публикация — три разных действия:

```text
clean commit --> source/runtime build --> test exact runtime digest
                                             |
                                             v
                                   local publication verifier
                                             |
                                  explicit maintainer publish
                                             |
                                   download and verify asset
```

Добавить локальный инструмент `tools/verify_distribution.py`, который проверяет архив/sidecar, полноту matrix evidence и совпадение commit/digest. По решению оператора 2026-12-07 этому разработческому инструменту разрешён существующий PyYAML для чтения канонического каталога обязательных случаев; второй список полноты не создавать. Это не зависимость пользовательского `install.sh`: загрузчик и runtime по-прежнему используют только стандартную библиотеку Python. Инструмент ничего не публикует. CLI:

```text
python3 tools/verify_distribution.py --archive <runtime.tar.gz> --results <matrix-results-dir>
```

Выход 0 только при полной успешной матрице; 1 при повреждённых/несогласованных доказательствах; 2 при отсутствующих обязательных результатах (отчёт INCOMPLETE). В stdout — краткий итог; рядом с архивом — детерминированный `<archive>.acceptance.json` с commit, archive_sha256 и 12 ячейками (topology, distro, verdict, result digest). Не включать секреты или сырые логи; путь локального run не переносить в публичный отчёт. Отчёт не включать внутрь архива во избежание циклической зависимости digest.

Публикационный runbook: собрать чистый exact commit; проверить source совместимость; прогнать runtime матрицу; выполнить verifier; создать draft release вручную; загрузить точные готовые archive/sidecar/acceptance.json и отдельный `install.sh` из этого коммита; проверить скачанные байты; только затем опубликовать. Для stable tag должен указывать на exact commit; для dev prerelease `installer-dev-<SHA>` также. Не заменять уже опубликованные assets и не использовать `--clobber` как исправление.

Этот change создаёт инструмент/runbook, **не даёт исполнителю автоматического разрешения публиковать релизы**, двигать tags или менять GitHub settings. Если на стадии реализации такой отдельный запрос не получен, публичный rollout остаётся блокирующим незакрытым пунктом с точным описанием требуемого действия. Нельзя помечать его выполненным на основании локальной сборки.

Stable `/releases/latest` может указывать на старый релиз без runtime: это понятный отказ, не поиск «какого-нибудь» старого совместимого релиза и не git fallback. Quick Start переключать только после первой проверенной runtime публикации.

### D7. Проверки с разделением test root и product root

Unit и contract tests продолжают читать полный checkout. Новый режим приёмочного runner принимает `--runtime-archive <path>` и создаёт независимый распакованный product root; test catalogs и Python harness остаются в source root на хосте. Нельзя просто заменить единственный `REPO_ROOT` во всех модулях: потеряются cases и инструменты тестирования.

В целевом контейнере путь `/repo`, если он нужен существующим тестовым командам, должен содержать **распакованный runtime**, не source. Из `PYTHONPATH` продукта исключить исходный checkout. Если отдельным probe-командам действительно нужен harness helper, доставлять только конкретный helper в отдельный test-only каталог, не исходные modules/assets; продукт не должен иметь fallback туда. Host-контроллер вправе читать cases, fixtures и pin values из своих исходников, но вызовы установщика/backup/worker/resources обязаны идти в product root. Конкретные места изменения перечислены в карте интеграции ниже; это не разрешение на глобальную замену путей.

Все 12 runtime cells: aio, multi-node, panel-only x Debian 12/13, Ubuntu 24.04/26.04. Не запускать одновременно две конкурирующие матрицы при ограниченном пуле сетей; не менять исходное дерево во время read-only bind mount. Предшествующие source проверки сохраняются. Обычный CI не обязан удваивать тяжёлую матрицу на каждом PR: runtime-режим интегрировать в существующие ячейки после проверки эквивалентности, не менять обязательные check names и состав проверок.

Каждый `result.json` в runtime-режиме содержит `product_source_kind: runtime`, `product_commit`, `runtime_archive_sha256`, `runtime_manifest_sha256`; старый source-режим остаётся совместимым. Проверяющий gate отвергает смесь source/runtime, разных commits/digests, отсутствующие поля, дублирующие ячейки, отсутствующий distro и неполные verdict. Брать evidence только из фактически завершившихся result.json, не из exit status shell и не из хвоста лога.

Новые случаи: `DIST-RUNTIME` для каждой из трёх топологий (проверенная структура/происхождение, отсутствие dev дерева, запуск из product root), `DIST-BOOTSTRAP` для aio (доставка локально предоставленного проверяемого fixture, повторный вход, argv/stdin/отказы без модификации сервисов). HTTP fixture допустим **только тестовым сервером внутри изолированного testbed**, production URL-политика не ослабляется; предпочтительнее HTTPS fixture с тестовым CA через окружение curl, без флага insecure. Каталоги и traceability обновляются по принятому пятиартефактному процессу, группы recovery не переназначаются.

### D8. Тесты, достаточные для передачи менее опытному исполнителю

Новые файлы: `tests/test_runtime_distribution.py` и `tests/test_distribution_bootstrap.py`; TestCase классы явно зарегистрировать в `tests/run_ci.py`. Для release builder продолжить использовать реальные временные Git-репозитории с фиксированным временем/identity, а не mock `git archive`.

Обязательные группы unit/contract проверок:

- Source regression: все нынешние `tests.test_release_artifacts` без ослабления утверждений.
- Runtime selection: запрещённые/отсутствующие/дублированные записи, links/gitlinks, неизвестный корневой файл, новый unlisted файл не попадает; содержимое и allowlist целевого старого коммита, не HEAD.
- Reproducibility: разные каталоги/umask/время; source epoch override; file modes; exact JSON/sidecar; отсутствие случайных метаданных.
- Verification: corrupt gzip/tar, traversal, backslash/absolute, дубли, file/dir collision, links/devices/FIFO/sparse, подмена manifest path/digest/size/mode, лишний файл, неизвестная schema, лимиты до аллокации/записи больших данных.
- Resolver: latest stable, explicit tag, exact dev, draft/prerelease mismatch, несколько похожих assets, source вместо runtime, 404/403/429/5xx, timeout и ограниченность повторов. Мокать transport допустимо для ошибок протокола, но не заменять реальную проверку архива mock-успехом.
- Bootstrap entrypoint: запуск реального `install.sh` с test transport fixture в отдельном subprocess; значения аргументов со spaces/метасимволами; сохранение stdin; exit code продукта; `--help` offline/nonroot; неизвестные флаги; отсутствие root; missing prerequisites; no eval.
- Local state: занятый чужой root/current, symlink parents, неправильный owner/mode, concurrent busy, сигнал в download/extract/publish, unchanged current при отказе; reuse проверенной версии; повреждённая существующая версия отвергается; ни один отказ не трогает существующий checkout или deployment state.
- Draft identity parity: runtime без Git и source с одинаковыми рабочими байтами дают один revision; запуск Python не создаёт cache; изменение рабочего файла меняет revision и не обходится bootstrap override.
- Publication verifier: полная матрица accepted, missing/duplicate distro, mixed digest/commit/source-kind, fail/incomplete, rebuilt archive mismatch; без сетевых write операций.

Проверки root-owned путей и flock, требующие root, регистрировать в существующем подходящем root/integration suite, не маскировать их целиком mocks в nonroot. Общую filesystem логику можно проверять на временном каталоге, но реальный production root не должен быть произвольно меняемым пользовательским env-флагом ради тестов. Передача тестовых fixtures выполняется на уровне test transport/process isolation, не production `--url http://...`.

### Карта интеграции harness и рабочих зависимостей

Проверено непосредственно в исходниках; имена использовать как точки входа, номера строк не считать вечными:

| Место | Что сейчас происходит | Требуемое изменение |
|---|---|---|
| `tools/podman_e2e/podman.py::Podman.run_container(..., read_only_repo=True)` | Всегда монтирует `Path(__file__).resolve().parent.parent.parent` в `/repo:ro` | Выбирать `context.product_root` для runtime; дополнительно монтировать подготовленный узкий harness support tree в `/harness:ro`, не весь checkout |
| `tools/run_podman_e2e.py::main`, `run_distribution_matrix` | CLI создаёт `RunContext`, передаёт флаги дочерним cells | Добавить и передавать runtime archive во все distro subprocesses; проверить и распаковать до запуска контейнеров, lifetime product_root до их teardown |
| `tools/podman_e2e/runner.py::RunContext`, `Runner.report` | Состояние исполнения и `environment.repository` относятся к harness Git | Добавить product root/identity отдельно, записывать четыре поля runtime identity в `environment.product`, не подменять harness repository metadata |
| `tools/podman_e2e/aio.py::AioProduct.repo` | Возвращает полный source REPO_ROOT для host-side helpers | Возвращать product root для чтения рабочего shell/resources; matrix/catalog по-прежнему из harness root |
| `tools/podman_e2e/topology.py` | Installer paths уже `/repo/gowave-auto.sh`; fixture/probe constants смотрят `/repo/tests/fixtures` и `/repo/tools/podman_e2e` | Product paths оставить `/repo`; DNS/ECHO fixtures и HTTP/subscription/traffic/DNS probes перенести на `/harness/tests/fixtures` и `/harness/tools/podman_e2e` соответственно |
| `tools/podman_e2e/aio.py` | `PANEL_SURFACE_SCRIPT`, template_compat invocation, `HTTP_LOG_PROBE_SCRIPT`, `PKT_MISSING_PROBE` смотрят `/repo/tools/...` | Test-only вызовы перенести на `/harness/tools/...`; `/repo/modules/...` и backup resources оставить продуктом |
| `tools/podman_e2e/panel_only.py` | В streamed Python есть `sys.path.insert(0, '/repo/tools/podman_e2e')` | Перенести только test-helper imports на `/harness`; не менять product Python imports |
| `tools/podman_e2e/multi_node.py` | Некоторые templates читаются через `matrix_data.REPO_ROOT`, команды policy используют `/repo` | Template для продукта читать из product root; `/repo` policy commands остаются продуктом; параметры matrix читать из test root |
| `tools/podman_e2e/run_setup.py` и entrypoint adoption | `--reuse` восстанавливает ранее созданные контейнеры | Сохранить archive/product identity в setup; reuse с другим digest или source-kind отвергать, не заменять mount на лету; kept product_root хранить до явного teardown |
| `modules/node.sh::install_local_node()` | `sources/gowave-node/install.sh` — необязательный developer bundle; при его отсутствии используется digest-pinned download | Не добавлять `sources/` в комплект; приёмка подтверждает штатный pinned download и прежние проверки digest |
| `modules/i18n.sh` | Локализация является рабочим модулем | Поставлять сам модуль; не придумывать несуществующий отдельный каталог locales |
| `gowave-node-auto.sh` | Читает pin, security/preflight/artifact/nginx modules и cover assets перед stdin streaming | Поставлять эти реальные ресурсы и сохранять stdin orchestration; не копировать `/repo` на Worker |

Точная запись result identity: `environment.product = {product_source_kind, product_commit, runtime_archive_sha256, runtime_manifest_sha256}`. Источник истины — проверенный archive/manifest, а не Git HEAD harness. Gate/verifier и unit fixtures должны читать именно этот объект. Для source-mode сохранить прежние результаты и не требовать runtime digest; публикационный verifier source-mode всегда отвергает.

Harness support tree готовить по отдельному явному списку Python probes и fixtures с их импортируемыми test-only зависимостями, а не копировать туда modules/assets или весь repository. Список тестовой поддержки не является payload allowlist и никогда не публикуется в runtime. Включить contract test, перечисляющий `/harness` и доказывающий отсутствие product modules/assets, и runtime-case, проверяющий mount source через реальный container inspect/чтение изнутри.

Тестирование bootstrap без production URL override: unit subprocess получает fake `curl` через временный PATH, который обслуживает заранее сформированные JSON/sidecar/archive fixtures; это проверяет настоящий parser/verifier и argv, не доверие к реальному transport. Дополнительно rootful acceptance запускает реальный curl через изолированный HTTPS proxy/fixture с локальным доверенным CA и CONNECT-маршрутизацией фиксированных GitHub hostnames; это не меняет правила URL и не требует `--insecure`. Документировать настройку только в harness; не добавлять публичный флаг обхода HTTPS. Для root/path state тестов используется disposable container namespace, не альтернативный production install-root из env.

## Risks / Trade-offs

- [Независимой подписи нет] --> честно описать trust к GitHub HTTPS; не называть sidecar подписью. Подпись — отдельное будущее изменение.
- [Слишком большая обвязка для простого архива] --> сохранить существующий source API; один allowlist, один автономный bootstrap; не добавлять generic package manager, автообновление и удаление старых версий.
- [Полный README содержит разработческие ссылки] --> это небольшая пользовательская документация, не основание тащить весь docs/tests tree.
- [Pycache меняет content revision] --> запускать продукт с `PYTHONDONTWRITEBYTECODE=1`, проверять parity и отсутствие новых файлов.
- [Готовый runtime тестируется с незаметным доступом к source] --> отдельный product mount, проверка mount source внутри контейнера, негативный missing-resource test.
- [Поддержка dev превращается в слежение за HEAD] --> только явно опубликованный exact SHA; отсутствие asset — отказ.
- [Релиз latest без runtime] --> явная ошибка и rollout до изменения Quick Start.
- [Старые версии занимают место] --> показать пути/размеры и ручной direct run; автоматическая уборка вне объёма, ничего не удалять молча.
- [Одновременное изменение CI] --> интегрировать поверх `optimize-github-ci`, не копировать старые workflow целиком и не ослаблять security gates.

## Migration Plan

1. Реализовать и проверить сборку, bootstrap и локальную приёмку; существующий способ установки остаётся работоспособным.
2. Собрать чистый кандидат из exact commit; runtime матрица на всех 12 cells, полный обязательный suite и completeness; сохранить digest-ориентированные результаты.
3. После отдельного разрешения сопровождающего опубликовать первый совместимый release и скачать опубликованные assets для сверки. Без разрешения остановиться перед внешней публикацией, оставить пункт открытым.
4. Только после подтверждения наличия опубликованного runtime переключить основной Quick Start обоих языков. До этого подготовленные инструкции держать в `docs/DISTRIBUTION.md` как предстоящий путь, не выдавать его за уже работающий основной.
5. Пример основного интерактивного запуска: скачать `install.sh` HTTPS в отдельный временный файл, затем `sudo bash <file>`; не `curl | sudo bash`, которое занимает stdin. Предварительная установка пакетов через APT описана отдельно. Прямой повторный запуск: `sudo env PYTHONDONTWRITEBYTECODE=1 /opt/gowave-auto-nginx-dist/releases/<full-commit>-<archive-sha256>/gowave-auto.sh`. После успешной доставки загрузчик выводит готовую команду с фактическим полным путём этой версии. `current` служит только указателем для просмотра: ни главный скрипт, ни его модули не должны запускаться по пути через эту изменяемую ссылку. Документация и проверка повторного входа используют конкретный каталог версии; переключение `current` параллельной доставкой не меняет выбранные рабочие файлы.
6. Раздел разработки сохраняет clone, тесты, OpenSpec и инструменты; существующие checkout не мигрируют автоматически.
7. Откат документации возможен отдельно; откат выбора установщика — прямой запуск ранее проверенного полного каталога версии. Это не откат продукта/БД; для него применяются существующие процедуры backup/recovery. Повреждённую публикацию не «исправлять» перезаписью immutable asset: новый исправленный release.
