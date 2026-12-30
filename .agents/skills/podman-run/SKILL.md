---
name: podman-run
description: 'Запускает и контролирует приёмку Podman от root для aio, multi-node и panel-only. Запросы: запустить матрицу, проверить четыре дистрибутива, run E2E, live cell, cleanup.'
---

## До старта

Сними [исходные показатели](#cleanup). Назначь ответственного за фоновое задание до его запуска. Здесь `gsudo` — местная обёртка для `sudo` с защищённым вводом. Без неё используй штатный `sudo` по AGENTS.md §4.

```bash
python3 -m tools.podman_e2e.live_status
gsudo env PYTHONPATH=. python3 -m tools.podman_e2e.environment
```

Сверь процессы исполнителей и строки `up=`. Пул из четырёх `/24` нужен целиком одной матрице. Пока занят хотя бы один диапазон, матрицу не запускай. `no free /24` означает занятый пул, а не отказ установки продукта.

## Запуск одной топологии

Выбери `aio`, `multi-node` или `panel-only`. Запусти все четыре ячейки параллельно:

```bash
gsudo env PYTHONPATH=. python3 -u -m tools.run_podman_e2e \
  --topology multi-node --all-distributions --artifact-root "$PWD/artifacts/podman-e2e"
```

- Подтверди по `live_status`, что одновременно работают Debian 12, Debian 13, Ubuntu 24.04 и Ubuntu 26.04. Пропавшую ячейку отметь отдельно. Для разбора одного вопроса замени `--all-distributions` на `--distribution debian-13`, при необходимости добавь `--only` со списком идентификаторов через запятую. Укажи сокращённый охват.
- `--budget-seconds` только сокращает срок из `tests/cases/matrix.yaml`. Сообщение `did not finish within Ns` требует сначала проверить срок исполнителя.
- Не меняй смонтированное дерево: скрипты, проверки Python и каталоги читаются на разных шагах. Сверяй шаг и длительность по дочернему процессу и `live_status`, а не по пустому журналу. `diag=?` может означать недоступную диагностику, а обычный `podman ps` не видит хранилища root.
- Для завершившихся ячеек прочти [сводку](../podman-triage/scripts/run_summary.py) из корня проекта:

```bash
python3 .agents/skills/podman-triage/scripts/run_summary.py "$run_or_matrix_dir"
```

В матрице результаты вложены в `matrix-<uuid>/<distribution>/<run_id>/`. Сверь состав с четырьмя ожидаемыми дистрибутивами. До записи отчёта вердикта нет. По каждой ячейке укажи путь, длительность, статусы и отличные от `PASS` идентификаторы; разбор — `podman-triage`.

## Cleanup

До запуска, при контроле долгого прогона и после уборки:

```bash
store=$(gsudo podman info --format '{{.Store.GraphRoot}}')
gsudo df -h /tmp "$PWD" "$store"
free -h
swapon --show
ps -eo pid,ppid,stat,etime,comm
```

Запиши номер задания, PID, время старта, временные пути и полные `run_id` ячеек, включая вложенные. При росте числа зомби `conmon` приостанови очередь и проверь родителя: сигнал зомби не поможет.

1. При любом исходе сохрани отчёты и обезличенную диагностику вне временного каталога. При отмене отключи зависимые запуски, останови своё задание и дождись штатной уборки. Сверь PID и время старта потомков: остановка оболочки не останавливает все процессы `sudo`.
2. Для каждой завершённой ячейки запроси ресурсы по её точной метке, не по префиксу или идентификатору матрицы:

```bash
label="gowave.e2e.run=${run_id:?нужен полный run_id ячейки}"
gsudo podman ps -a --filter "label=$label" --format '{{.ID}} {{.Names}}'
gsudo podman volume ls --filter "label=$label" --format '{{.Name}}'
gsudo podman network ls --filter "label=$label" --format '{{.Name}}'
```

3. Проверь метки и подключения через `inspect`. Удали только подтверждённые остатки своей ячейки по точным идентификаторам, сначала контейнеры, затем свободные тома и сети:

```bash
gsudo podman rm "${container_id:?}"
gsudo podman volume rm "${volume_name:?}"
gsudo podman network rm "${network_name:?}"
```

4. Повтори все три запроса: нужны успешные команды с пустым выводом. Сверь процессы, временные каталоги, свои SSH-агенты и ключи по AGENTS.md §5. Для согласованного `--keep` назови `run_id`, ответственного и условие удаления; после осмотра повтори уборку.

Не применяй глобальный `prune`, массовый `pkill` и не меняй права `/run/lock/gowave-podman-e2e-networks.lock`.
