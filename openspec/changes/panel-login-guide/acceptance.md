# Приёмка руководства первого входа в Панель (`panel-login-guide`) — 24 декабря 2026 года

Базовая ревизия ветки `feature/panel-login-guide`: `15940800f56530cafc413f9c35520351605f6ecb` (`tree: dirty` — локальные прогоны выполнены на замороженном рабочем дереве change до создания коммита; после них изменены только файлы тестовой обвязки `tools/podman_e2e/runtime_distribution.py` (`SUPPORT_FILES` для фикстур `--runtime-archive`) и `tools/podman_e2e/login_guide.py` (восстановление владельца `.env` и согласование хоста в `finally:` для полных прогонов), продуктовые файлы остались побайтно неизменны, полная матрица 4 ОС выполняется в GitHub CI на PR).
Предпосылка `split-panel-credentials` закрыта (`17/17`, влито в `6701f82`, отчёт `openspec/changes/split-panel-credentials/acceptance.md`).
Компоненты в прогонах: GoWave `v1.5.0`, `gowave-node v1.1.7`, Xray `26.11.9` (закреплённый SHA-256 `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82`).
Локальные артефакты: `artifacts/podman-e2e/<run_id>/result.json` (схема `gowave-podman-e2e-result/v2`, `catalog_sha256`: `52f905e928150e61a70109e4a66085bfc17d2c9d954d171a587e7c6e45a1394d`).

## Сквозные прогоны на Debian 13 (Podman)

На чистых контейнерах Debian 13 выполнены выбранные наборы `aio` и `panel-only` с историями `PANEL-LOGIN-GUIDE` и `PANEL-LOGIN-GUIDE-NEG` (не полный набор и не release-архив).

| Топология | ОС | Идентификатор прогона | Кейсы | Итог | Длительность / бюджет |
| --- | --- | --- | --- | --- | --- |
| `aio` | Debian 13 | `podman-aio-20261224T122425-8b4c3a82` | `AIO-INSTALL`, `AIO-AUTH`, `PANEL-LOGIN-GUIDE`, `PANEL-LOGIN-GUIDE-NEG` | `4/4 PASS` | 459,1 с / 3600 с |
| `panel-only` | Debian 13 | `podman-panel-only-20261224T122426-41a34fe2` | `PO-INSTALL`, `PO-HOST`, `PANEL-LOGIN-GUIDE`, `PANEL-LOGIN-GUIDE-NEG` | `4/4 PASS` | 348,6 с / 5400 с |

## Подтверждённые факты со стороны целевой системы

### `PANEL-LOGIN-GUIDE` (`aio` и `panel-only`)
- Позиционная установка `gowave-auto.sh install` при `GOWAVE_WIZARD_LANG=ru` остаётся полностью английской без запроса ввода и обращений к каталогу переводов, выводит ровно один блок `Panel Web UI:` с настроенным префиксом (подтверждено извлечение префикса шаблоном из `tools/podman_e2e/aio.py`), пункт `[i] Panel login credentials`, команду `cat /root/gowave-credentials.txt` без `sudo`, предупреждение о неизменности пароля, без секретов и без команды повторного запуска.
- Интерактивная установка в реальном PTY из пункта `[2]` главного меню и командой `gowave-auto.sh install` без аргументов пройдена на русском и английском языках (включая частичный результат подключения удалённой ноды с сохранением кода возврата `2` и одного блока входа).
- Ручной `cat /root/gowave-credentials.txt` от `root` без `sudo` на проверенной памятке v1 выводит полный адрес, логин и начальный пароль, не содержит служебных токенов и завершается сам.
- Реальное меню в PTY: предупреждение о записи сеанса выводится до выбора `i`, показываются полный адрес, логин, начальный пароль, предупреждение о неизменности и порядок «менеджер паролей → проверка входа → удаление», без служебных токенов. Возврат по Enter и `0` происходит за один ввод без второй паузы; следующая команда (`1`, `r`/`R`, `c`/`C`, `0`) принимается главным меню сразу.
- Реальный браузерный маршрут `login_url` отвечает HTTP `200` (HTML), HTTPS-вход с начальным паролем отвечает `200`. После смены пароля штатным `./gowave-server rescue` от пользователя `gowave` (с сохранением режима `0600` и владельца `gowave.db`) вход с новым паролем возвращает `200`, старый пароль отклоняется (`401`/`403`).
- Повторное открытие `[i]` после смены пароля не меняет файл, показывает неизменный начальный пароль с предупреждением. Удаление через `[i] -> 1 -> д` удаляет `/root/gowave-credentials.txt` и синхронизирует каталог; `/var/lib/gowave-auto-nginx/credentials.env` остаётся побайтно и по `st_ctime_ns` неизменным; повторный `[i]` без TXT показывает актуальный адрес и совет использовать менеджер паролей (`inspect-install` возвращает `absent`); `gowave-auto.sh status`, `gowave-auto.sh health` и `verify_pair` работают без TXT и не пересоздают памятку.

### `PANEL-LOGIN-GUIDE-NEG` (`aio` и `panel-only`)
- Проверены общие образцы `tests/fixtures/panel-note-ru.txt` и `tests/fixtures/panel-note-en.txt` через общий читатель `read_note` и паритет ключей EN/RU в `modules/i18n.sh`.
- Проверены все 4 сочетания языка файла и языка меню (`ru:ru`, `ru:en`, `en:ru`, `en:en`): файл не меняется побайтно и по `st_ctime_ns`, переход не запускается, служебные токены не выводятся.
- До чтения файла (подтверждено `strace` — отсутствие `openat`/`newfstatat`/`statx` для `gowave-credentials.txt`): отказ для не-root (`nobody`), отсутствия управляющего терминала (`no-ctty`) и перенаправления каждого стандартного потока (`stdin`, `stdout`, `stderr`) при `GOWAVE_WIZARD_LANG=ru`.
- Защищённый вывод в `/dev/tty` подтверждён `strace` и `BASH_XTRACEFD`: пароль записан исключительно в дескриптор, открытый на `/dev/tty`, 0 байт пароля в fd `1`/`2`, `execve` argv/env, трассировке Bash `xtrace`, `state.json`, журнале восстановления и отчёте безопасности.
- Проверены 16 отказов с единственным объяснением (без `menu.action.failed`, без второй паузы, без предложения удаления и `cat`, `inspect-install` возвращает `unverified`): оба старых формата (`legacy-env`, `legacy-colon`), нечитаемый файл, символическая ссылка, FIFO, режим `0640`, чужой владелец, пустое поле, дублирующееся поле, управляющие символы/CRLF, чужой домен, голый адрес API без префикса, незавершённый переход (`migration-incomplete`), старое состояние без запуска перехода (`migration-required`), незавершённая установка (`incomplete-install`) и отсутствие установки (`no-install`).
- Проверены 9 защит удаления: Enter по умолчанию, явный отказ `н`, неизвестный ответ, ответ на другом языке (`y` в `ru`, `д` в `en`), EOF до подтверждения, занятая блокировка `flock`, подмена файла во время диалога (TOCTOU) и реальная ошибка `unlink` (`EROFS` через read-only bind mount `/root`). Служебный файл `credentials.env` остался побайтно неизменным.

## Выборка и аудит редакции

- Встроенный `redaction_audit`: 7 файлов в `podman-aio-20261224T122425-8b4c3a82` (0 нарушений, 0 пропущенных не-UTF-8) и 7 файлов в `podman-panel-only-20261224T122426-41a34fe2` (0 нарушений, 0 пропущенных не-UTF-8).
- Независимая проверка всех обычных файлов обоих зелёных каталогов прогона: всего прочитано **14 файлов / 144 973 байта** (7 файлов / 75 428 байт `aio` и 7 файлов / 69 545 байт `panel-only`) на JWT, закрытые ключи PEM, строки `Initial password:` / `Начальный пароль:` и `ADMIN_PASSWORD=` / `MANAGEMENT_API_TOKEN=` / `SCOPED_API_TOKEN=`. Совпадений: **0**.

## Статические проверки

Все проверки завершены с кодом 0:
- `bash -n` и `shellcheck --severity=error` по всем скриптам репозитория (`gowave-auto.sh`, `gowave-node-auto.sh`, `gowave-cleanup.sh`, `install.sh`, `assets/backup/gowave-backup.sh`, `modules/*.sh`, `tests/systemd/cold_boot.sh`, `tests/systemd/guest/*.sh`).
- `tools.source_syntax` (181 файл), `tools.podman_e2e.catalog check`, `tools.podman_e2e.trace --strict` (127 сценариев, 127 строк, 0 пробелов), `tools.readme_audit --self-check`, `tools.terminology_guard --self-check` (0 нарушений), `tools.test_map check`, `tools.runtime_inventory --self-check`, `tools.mock_audit --self-check`, `tools.verification_migration check`, `tools.podman_e2e.gate --check` (5 обязательных проверок), `tools.podman_e2e.harness_audit --self-check`.
- `openspec validate panel-login-guide --strict` и `openspec validate --all --strict`.

## Исторические отладочные прогоны зонда (до исправления `login_guide.py`)

- Первые прогоны (`podman-aio-20261224T111305-ba57f65b`, `podman-panel-only-20261224T111306-5bca3cae`): ошибки только в зонде `tools/podman_e2e/login_guide.py` — вызов `save_note` без `previous=NOTE.lstat()` при перезаписи существующего файла и поиск подстроки `"sign in"` внутри предупреждения до шага 1.
- Вторые прогоны (`podman-aio-20261224T121256-64ffdc47`, `podman-panel-only-20261224T121256-1f45405e`): ошибка только в двух вызовах `python3 -P -m modules.panel_credentials inspect-install` внутри зонда без `PYTHONPATH=/repo` (флаг `-P` исключает `cwd` из `sys.path`). После исправления оба прогона завершились `4/4 PASS`.

## Что не запускалось

- Дистрибутивы Podman: `debian-12`, `ubuntu-24.04`, `ubuntu-26.04`.
- Топология Podman `multi-node` и невыбранные кейсы полных наборов `aio` и `panel-only`.
- Проверка release-архива `tools.podman_e2e.trace --verify-run` (требует полного прогона `selection_mode=full` на собранном `--runtime-archive`; для выборочных `--only`-прогонов неприменима и закономерно отклонила `selection_mode=selected`).
- Стенды QEMU cold-boot и выделенная боевая пара VPS.
