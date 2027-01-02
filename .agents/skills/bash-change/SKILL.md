---
name: bash-change
description: 'Проводит правку Bash и копий heredoc в установщике, modules, assets и tests. Запросы: правка скрипта, edit shell script, fix gowave-auto.sh, gowave-node-auto.sh.'
---

## До правки

Из корня проекта найди определения и места вызова, включая текст, который `gowave-node-auto.sh` передаёт по SSH. Для функций продукта используй [поиск копий](scripts/payload_copies.py):

```bash
python3 .agents/skills/bash-change/scripts/payload_copies.py "$name" --root "$PWD"
```

Прочти каждый диапазон, отдели намеренные варианты от дубликатов. До массовой замены задай ожидаемое число определений по области задачи и отдельно проверь число совпадений самого заменяемого фрагмента по AGENTS.md §3.7. Для `tests/` ищи вручную: помощник проверяет только продукт.

```bash
python3 .agents/skills/bash-change/scripts/payload_copies.py "$name" --root "$PWD" --expect "$count" --require-identical
```

При расхождении остановись. Если тела обязаны различаться, опиши причину и используй только `--expect`. После правки повтори сверку. Проверь пути отказа, отката и передачи секретов по AGENTS.md §§3–4.

## Проверки из корня проекта

Для каждого изменённого файла выполни `bash -n "$file"`. Синтаксис внешнего скрипта не подтверждает исполнимость передаваемого текста. Затем выполни:

```bash
shellcheck --severity=error gowave-auto.sh gowave-node-auto.sh gowave-cleanup.sh \
  install.sh assets/backup/gowave-backup.sh modules/*.sh \
  tests/systemd/cold_boot.sh tests/systemd/guest/*.sh
python3 -m tools.source_syntax --self-check
python3 -m tools.terminology_guard --self-check
python3 -m tools.mock_audit
python3 -m tools.verification_migration check
```

Для поставляемых файлов добавь `python3 -m tools.runtime_inventory --self-check`, для документации — `python3 -m tools.readme_audit --self-check`. Проверь также изменённые скрипты вне списка ShellCheck. Если утилита недоступна, назови пропуск.

В отчёте свяжи файл, функцию и число копий с реальным наблюдением до и после правки, например состоянием удалённой ноды после выполнения переданного скрипта.
