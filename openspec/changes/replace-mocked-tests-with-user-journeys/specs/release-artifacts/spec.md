# Spec Delta

## MODIFIED Requirements

### Requirement: Cascade runtime modules and CLI documentation stay synchronized
Разрешённый список `packaging/runtime-files.txt` SHALL содержать все поставляемые Python-модули каскада, включая `modules/cascade.py`, `modules/cascade_backup.py`, `modules/cascade_cli.py`. Оба README MUST согласованно документировать `cascade`: исполняемые Bash-блоки, ASCII-идентификаторы и канонические термины. Самостоятельные статические проверки MUST сохранять эти гарантии без зависимости от удаляемых unit-классов.

#### Scenario: Runtime selection and paired bilingual documentation pass CI checks
- **WHEN** самостоятельные проверки состава runtime, парности README и терминологии запускаются в быстром контуре CI
- **THEN** все поставляемые файлы `modules/` и `assets/` соответствуют `packaging/runtime-files.txt`, а `gowave-auto.sh cascade` согласованно описан в `README.md` и `README.ru.md`
- **AND** команды и технические идентификаторы двух README согласованы, запрещённая терминология отсутствует; проверки не требуют `tests.test_runtime_distribution`, `tests.test_readme` или `tests.test_terminology_guard`.

#### Scenario: Broken runtime inventory or paired documentation fails static acceptance
- **WHEN** поставляемый модуль отсутствует в разрешённом списке, из README удалена команда `gowave-auto.sh cascade` либо нарушена парность исполняемых блоков или технических идентификаторов
- **THEN** соответствующая самостоятельная проверка завершается ненулевым исходом с указанием нарушения до продуктового развёртывания; успешные остальные проверки не скрывают отказ.
