# Backlog

Open work only. IDs are stable local references, not GitHub issue numbers. When an OpenSpec change takes ownership, link it instead of copying its tasks. Remove completed work; history belongs in the [archive](../openspec/changes/archive/). Branch links below point to reviewed revisions, not shipped features.

## Already planned

- **#9a Separate installer access from administrator sign-in.** [split-panel-credentials](https://github.com/satanmaker/gowave-auto-nginx/tree/d4a74303e7d93785caace53487cdb6415d0b365c/openspec/changes/split-panel-credentials) owns migration, scoped management access, recovery and continued operation after a password change. It retains a separate, restricted subscription token for external integrations. [panel-login-guide](https://github.com/satanmaker/gowave-auto-nginx/tree/2899cb880c260d45c5beb2bb46ddf5c8c575b4b2/openspec/changes/panel-login-guide) owns first-login guidance and the menu. Deleting the administrator note depends on acceptance of the split. No separate token project or portal.

## P1 — Reliable operation

### #38 Передача через удалённую ноду после перезагрузки пары Debian

[Матрица QEMU 27.12.2026](https://github.com/satanmaker/gowave-auto-nginx/actions/runs/52146248633) на `8236691`: после загрузки на Debian 12 и 13 подписка выдаётся, но передача Xray REALITY не подтверждена; обе Ubuntu прошли. В [диагностике](https://github.com/satanmaker/gowave-auto-nginx/actions/runs/52147241074) на [eec38f9](https://github.com/satanmaker/gowave-auto-nginx/blob/eec38f9b3b95287f0579781de10ff4c07ab2d573/tests/systemd/pair.py) на Debian 12 при слушающих портах повторился отказ (`503`, `eof`), Debian 13 прошёл. Причина не установлена; это не подтверждение дефекта продукта или его исправления.

Воспроизвести на тех же образах локально, раздельно проверить сохранённую и новую подписки. По одному запросу сопоставить время готовности Панели, NGINX и действующего Xray на ноде, факт доставки конфигурации, вход, выход и наблюдение получателя. Сохранить первое расхождение до очистки, отличить отказ стенда от продукта. Закрыть только после объяснения и воспроизведения исходного сбоя и успешного прохождения того же пути без ручного ремонта на обеих Debian после исправления. Для невоспроизведённого исхода оставить пробел. Это отдельное расследование, не замена [плана общей приёмки](../openspec/changes/unify-acceptance-across-environments/design.md).

### #7a Panel service after updates (includes #27)

[GoWave's service installer](https://github.com/aaaSaZaN/gowave/blob/v1.5.0/backend/internal/serviceunit/install.sh) adds a writable path also declared by [our unit](../modules/panel.sh). Capture effective systemd properties after an in-panel update and resume. If duplicate entries cause a false rejection, accept only an equivalent set of approved paths. Reject extra write access and preserve operator settings. Check both Panel roles after update, restore and rollback; report effective isolation separately from service health. Verify why `CAP_NET_BIND_SERVICE` is needed before changing either policy.

### #1 Reapply only what changed

[Node reapply](../gowave-auto.sh) sends the full provisioning payload and reconciles the profile. Preserve that command's responsibilities for profiles, routing, geodata and cascades; do not turn it into an NGINX-only repair. Coordinate with [Xray modernization](https://github.com/satanmaker/gowave-auto-nginx/tree/ec9e8149f9335a68d25697e03d96641c524d00b9/openspec/changes/modernize-xray-profiles-and-geodata) before defining an unchanged installation.

On a healthy, unchanged Node, prove no package or certificate work, file rewrite, reload or restart. Repair only owned differences, disclose interruptions before consent and verify rollback. Check process identity, served certificates and client traffic. Preserve SSH trust, locking and recovery; never silently reinstall a missing Node.

### #25 Management mTLS expiry

[GoWave issues](https://github.com/aaaSaZaN/gowave/blob/v1.5.0/backend/internal/keygen/keygen.go) Node and Panel client certificates with different lifetimes. Extend [connection diagnostics](../modules/verify_node_mtls.py) to report actual validity and the earliest expiry across the active Node, Panel client and CA certificates. Distinguish missing evidence, not yet valid, expiring and expired. Test boundary dates and document verified renewal, revocation and recovery options or their absence. Do not infer dates from installation time or confuse certificates with API tokens.

## P2 — Targeted checks

| ID | Question | Completion criteria |
|---|---|---|
| #12 | Does the running Xray match the selected release? | Compare the [selected version](../modules/xray_core.sh), installed binary and running process on Local and Remote nodes after update and clean restore. Confirm traffic and Format v1 compatibility. Record any reproducibility gap before proposing version switching. |
| #8 + #29 | Do public names reach only intended services? | Reuse existing [routing cases](../tests/cases/catalog.yaml). Cover Panel and Node names, aliases, HTTP/1.1 Host, HTTP/2 authority, intended Cover responses and internal listener isolation. Preserve ACME, subscriptions and transports. Require evidence before changing routing; no blanket `421`. |
| #28 + #30 | What protection is missing at administrative sign-in? | [GoWave's auth routes](https://github.com/aaaSaZaN/gowave/blob/v1.5.0/backend/internal/server/server.go) limit body size, which is not an attempt limit. Check effective login protections before adding route-specific limits. Preserve shared-IP access and subscription refreshes. Extend the [existing bilingual guidance](SETUP_WIZARD.md) with when to contact the provider about link saturation, not another DDoS feature. |
| #22 | Is a proposed Panel or Node upgrade compatible? | Before changing pins, test the changed component against its pinned counterpart and the intended pair on Debian 13. Record versions, digests, revision, install and upgrade results, registration, applied configuration and real client transfer. Retain normal release checks. [Installer publication](https://github.com/satanmaker/gowave-auto-nginx/tree/034dd86e5c4daec0c302e27852406dc2772313c3/openspec/changes/unified-release-pipeline) does not test dependency candidates. |

## Acceptance gaps

Reuse [the user-journey test work](https://github.com/satanmaker/gowave-auto-nginx/tree/74d03b4317b2c43786e2882b2f7bb8eeef1c3748/openspec/changes/replace-mocked-tests-with-user-journeys). A container run, a VM reboot and a live installation prove different things.

- **#2 Environment-driven Node registration.** Keep one `MN-ENV-CONTRACT` installation. Use non-default SSH settings and a distinct Vision name; prove the actual connection and exact Node → profile → inbound → Host associations, not a global count. Verify cleanup on failure. Interactive wizard coverage does not exercise these inputs.
- **#10 Live Panel inventory.** [Xray modernization owns the expected object graph](https://github.com/satanmaker/gowave-auto-nginx/blob/ec9e8149f9335a68d25697e03d96641c524d00b9/openspec/changes/modernize-xray-profiles-and-geodata/specs/live-vps-e2e/spec.md). Close the [container-only CLUS-01…03 gap](../tests/cases/PARITY.md) in live verification. Compare both nodes, computed profiles, Host fields and exact Internal Squad membership against the installation plan, not fixed counts or another API response. Distinguish mismatches from unreadable evidence; retain no raw configurations.
- **#26 Node API isolation across transitions.** Extend existing firewall and cold-boot checks through restart, full reboot, update and rollback. Observe effective rules and allowed and denied connections throughout transitions on IPv4 and enabled IPv6. Require local-only access on All-in-One, configured Panel sources plus local checks on Remote nodes, and no Local node on Panel-only. A new boot ID or working subscription alone is insufficient.

### #24 Release-stage live VPS acceptance for both installer journeys

Owns [deferred tasks 4.2–4.4](../openspec/changes/archive/2026-12-07-installer-journey-repair/tasks.md). On two clean disposable Debian 13 VPSs, use the same frozen release candidate and the documented wizard without manual repairs:

1. **Quick start:** begin with provider DNS and no `systemd-resolved`. Verify the package transition, next DNS-dependent download, served certificates, both registrations, usable subscriptions and temporary SSH cleanup.
2. **Add a Node to a ready Panel:** use a DNS name for SSH and `NL 2` as the display name. Verify the exact name and resolved address in the Panel API, working access and removal of temporary keys and timers.

Record revision, topology, initial conditions and sanitized results for each journey. Do not publish addresses, credentials or subscription URLs. An unfinished journey is not a pass.

<a id="runtime-compatibility"></a>

### Дополнительная совместимость после обновления компонентов

[Исходные условия PR #45](https://github.com/satanmaker/gowave-auto-nginx/blob/983b11df5bc288beaad2b4ad92d0baf08b2683fd/openspec/changes/upgrade-runtime-components-for-release/tasks.md). Ниже — отдельные исследования, не результаты приёмки. Не удалять действующие проверки. Воспроизводимая потеря доступа, данных или защиты блокирует выпуск независимо от места обнаружения.

- **RC-1. Историческая установка и архитектуры (1.2, 2.1, 4.3, 5.1, 5.5).** При подготовке образов старых выпусков собрать одновременно Панель 1.5.0, Node 1.1.7, NGINX 1.30.8, Xray 26.11.9 и Mihomo 1.19.34. Снять копию v1, сравнить оба порядка перехода, смешанные версии, восстановление и возврат. Отдельно измерить работающие процессы на arm64; проверка подписи не заменяет запуск.
- **RC-2. Обслуживание под нагрузкой (2.2–2.5, 5.2).** На изолированных машинах удержать старое поколение NGINX соединением, провести длительную передачу на каждой роли, оборвать SSH в разных фазах. Сравнить журнал и повтор. Отдельно пройти все сочетания языка, подтверждения, роли и терминала. Каждый самостоятельный отказ и безопасный возврат остаются обязательными для PR.
- **RC-3. Клиенты и открытые сеансы (3.3–3.7, 5.4).** Для расширения таблицы совместимости сравнить версии Mihomo на обоих шаблонах, импорт ссылок старыми клиентами и все сочетания транспортов с правами. Измерить уже открытый QUIC отдельно от нового, длительный XHTTP `stream-up` и фактическое объединение потоков ручным `mux`. До доказательства совместимости ручной `mux` не переносить автоматически.
- **RC-4. Подготовка чистых VPS (3.8).** На выделенной чистой паре с согласованным парольным доступом пройти штатный `tools/run_live_vps.py`: SSH, SFTP, временный Ed25519, повторный вход, отзыв и проверка отсутствия ключа после сбоя. Не менять пароль работающей пары ради испытания и не ослаблять проверку отпечатка.
- **RC-5. Расширенная матрица маршрутов (4.1–4.2, 5.1–5.3, 5.6–5.7).** При расширении поддержки проверить оба порядка обновления и смены домена, разные размеры общих профилей, каждую форму номера ядра на обеих ролях, RU/CN/IR × DNS × `blockIps` × версию и режим `off`. Сравнить плановую и горячую смену баз, недоступный источник и перезапуск. Не заменять этим обязательные проверки запретов, отказа без обхода, защиты ручных изменений и сохранности пары при ошибке хеша.

## На потом: проверка в условиях эксплуатации

После приоритетных работ по безопасности. Расширять [существующие сценарии](../tests/cases/catalog.yaml), а не дублировать их. Учёт и замену изолированных проверок ведёт [отдельный план](https://github.com/satanmaker/gowave-auto-nginx/tree/05cf6969ae54cd07b5acfd53bb83ef2c4eb2f1bc/openspec/changes/enforce-integration-only-verification).

- **#31 Диагностика отказов.** До очистки сохранить обезличенную хронологию по идентификатору передачи: клиент, сеть, нода, получатель, ответ, состояние служб и ресурсов. Отличать отсутствие наблюдений от нулевых показаний. Сохранить первый отказ даже после восстановления.
- **#32 Жизнь сервера.** На Debian 13 без сброса состояния пройти путь от интерактивной установки и выдачи подписок через добавление ноды, ручные изменения, обновление с поддерживаемых опубликованных релизов, продление сертификатов, перезагрузку и аварию до восстановления на новом сервере. Сверять прежние подключения, права, идентификаторы, отсутствие дублей и сохранность чужих настроек. Снимки — для диагностики, приёмка — с исходной установки.
- **#33 Изоляция пользователей.** Проверить разные права на ноды, сроки, лимиты и отзыв во время разрыва связи с панелью. После синхронизации и восстановления сверить новые и открытые соединения с заявленной политикой, исключить доступ к чужим данным и сбои у остальных пользователей.
- **#34 Сеть и аварии.** В изолированной сети варьировать потери, задержку, полосу, MTU, DNS и доступность IPv4/IPv6; обрывать SSH. В QEMU отключать питание в подтверждённой фазе записи, обновления, регистрации, копирования и восстановления. Проверять целостность и штатное продолжение либо безопасный отказ без ручного ремонта.
- **#35 Нагрузка и утечки.** Во время обслуживания держать параллельные и длительные TCP/UDP-сеансы. За 6–24 часа и после снятия нагрузки сравнить ошибки, задержки, время восстановления, память, процессор, процессы, дескрипторы, журналы, SQLite/WAL и остатки ресурсов. Различать утечки продукта и стенда.
- **#36 Приложения — отложено.** Вернуться при отдельном решении о совместимости. Отличать проверку формата и движка от импорта, обновления, передачи и отзыва в официальном приложении. Начать с проверки осуществимости на v2rayNG в одном Android-эмуляторе; Linux-приложения запускать по очереди. Windows, Apple и отдельный тестовый роутер — только по потребности. Не заявлять поддержку непроверенных платформ.

Тяжёлые проверки — по расписанию или перед выпуском, с ограничением ресурсов, без умножения матрицы каждого PR. Внешнюю сеть проверять на одноразовых VPS только по команде оператора.

## Revisit only when triggered

### #37 Серверные права на отдельные маршруты общего входа

**Вернуться после выпуска совместимых версий GoWave Panel и GoWave Node с серверной проверкой прав на `vlessRouteId`** ([предложение GoWave №28](https://github.com/aaaSaZaN/gowave/issues/28)). Закрытия обращения или фильтрации Host в подписке недостаточно. До появления поддержки не планировать отдельное изменение и не переносить синхронизацию пользователей в установщик.

**Граница общего доступа.** Группы определяют состав подписки, но на общем входе нельзя обещать индивидуальный запрет направления. Общий доступ допустим только при явном согласии оператора, если всем пользователям входа разрешены все его направления. Не ослаблять защиту действующих установок при обновлении и не переписывать каскады, созданные оператором в Панели.

**Результаты исследования 24.12.2026** ([подробные опыты и ограничения](../openspec/changes/cascade-access-without-extra-domains/design.md)). Debian 13, Podman, Панель 1.5.0, нода 1.1.7, Xray 26.11.9, три ноды. [Панель объединяет назначения по пользователю и тегу входа](https://github.com/aaaSaZaN/gowave/blob/v1.5.0/backend/internal/nodes/resync.go#L220-L269). Метка выбирает выход, но не подтверждает право на него. В [Remnawave](https://github.com/remnawave/backend/blob/6853666801d6d1925b6aec55824106100485777a/src/modules/users/repositories/users.repository.ts#L751-L779) обнаружено сходное ограничение по исходникам, без прогона.

- После снятия группы без пересборки старые записи дали **10/10 новых подключений через отозванный выход** (пять транспортов × Xray и Mihomo), контрольный выход — 10/10. Четыре `cascade reapply`, включая два без изменений, оборвали 12/12 TCP-соединений; между успешными ответами после переподключения 2,645–3,019 с. Фоновая пересборка не подходит.
- Раздельные входы XHTTP и WebSocket за прежним TLS дали 26/26 разрешённых доставок и 0/4 отозванных в серии Xray. Это не решение для всех пяти транспортов: по ALPN Mihomo направил прямой Vision через каскад; для REALITY и Hysteria2 на прежних адресах не нашли штатного разделения. `loopback` не повторяет авторизацию, выходная нода видит служебную личность магистрали.

**При появлении поддержки** проверить через Панель частичный отзыв RU → NL при сохранении RU и RU → DE, затем отдельно прямого выхода. Сверить свежую подписку и фактическую доставку по сохранённым записям у обоих клиентов на REALITY, TLS Vision, XHTTP, WebSocket и Hysteria2. Проверить подмену метки, повторную выдачу, массовые изменения, перезапуск, восстановление связи и общую квоту без двойного списания. Отдельно оценить уже открытые QUIC-сеансы. Сохранить магистраль REALITY Vision, одну учётную запись и подписку, прежние IP, домены, SNI и TCP/UDP 443; без дополнительных служб и ручного применения прав.

#### Xray: уровни доступа и повторное подключение Hysteria2 — отложено, 27.12.2026

[Обращение Xray-core №7763](https://github.com/XTLS/Xray-core/issues/7763) → [предложение №7790](https://github.com/XTLS/Xray-core/pull/7790). Вместо списка разрешённых меток на учётной записи предложено совмещать `userLevel` и `vlessRoute` в одном правиле. В опыте прямой выход разрешён уровням `1,3`, каскадный — `2-3`, остальные сочетания блокируются. Уровень пользователя `0` здесь не означает правило `userLevel: 0`. Уровни назначали через API Xray при приостановленной синхронизации, а не через группы Панели. **Пока не менять установщик, политику доступа и состав поставки.**

- [Первый опыт](https://github.com/XTLS/Xray-core/issues/7763#issuecomment-8119761592): на исходном `ad1faa9` после удаления и повторного добавления той же учётной записи Hysteria2 теряла даже разрешённый выход. Только местная сборка `ad1faa9` с закрытием QUIC-соединения при отмене учётной записи дала 16/16 успешных первых разрешённых запросов без перезапуска клиента. Это не исправление в составе исходных ревизий.
- [Повтор по просьбе разработчика](https://github.com/XTLS/Xray-core/issues/7763#issuecomment-8128509701): две VPS, вход `4392a904` без правок, выход 26.11.9. Два прогона по 316 HTTPS-запросов: клиент Xray 26.11.9, затем 26.12.22, в обоих — также Mihomo 1.19.34. В каждом прогоне два цикла `3 → 1 → 2 → 0 → 3` без перезапуска серверного ядра. Через `HandlerService` подтверждены уровень и личность на пяти входах, 90/90 сверок. Внешний адрес сверяли по Cloudflare Trace. VLESS: 254/256 разрешённых запросов через нужный выход, два отказа WebSocket. По всем транспортам ни один из 276 запрещённых запросов не достиг выхода.
- Hysteria2 на `4392a904`: у каждого клиента за прогон 0/8 первых разрешённых запросов, 0/8 повторных и 0/1 через 12 секунд; до смены уровня и после перезапуска клиентов — 8/8. Отказ есть и на прямом пути, и на изолированном местном стенде. Возможная причина — существующее QUIC-соединение сохраняет отменённую учётную запись; это гипотеза, не доказанный дефект самого `userLevel`.

**[Проверка Hysteria2 без `userLevel`](https://github.com/XTLS/Xray-core/issues/7763#issuecomment-8129949583).** На изолированном местном стенде клиенты Xray 26.11.9, Xray 26.12.22 и Mihomo 1.19.34 отправили 132 HTTPS-запроса, по 33 на каждую серверную сборку. Удаление и возврат той же учётной записи сверяли через `HandlerService`, доставку — на получателе. Ниже — успешные новые запросы уже запущенных клиентов на каждую сборку.

| Сервер Xray | Пользователь удалён | После возврата без перезапуска клиента |
|---|---:|---:|
| 26.11.9 и `9e4260f6` (родитель) | 6/6 | 15/15 |
| `760df396` ([№7545](https://github.com/XTLS/Xray-core/pull/7545)) и 26.12.22 | 0/6 | 0/15 |

На всех сборках новые клиенты при удалённом пользователе получили 0/3, после возврата и перезапуска — 6/6. Различие сохранилось и при немедленном возврате без промежуточного запроса. Откат на 26.11.9 не решает проблему: у уже подключённых клиентов доступ не прекращался.

**[Ответ RPRX от 27.12.2026](https://github.com/XTLS/Xray-core/issues/7763#issuecomment-8130134277).** По его оценке, поведение изменилось в №7545, а не при последующей переработке архитектуры. Он попросил @Fangliding подготовить отдельное исправление Hysteria2. Не считать №7790 исправлением этой ошибки.

**Статус на 28.12.2026:** [№7790](https://github.com/XTLS/Xray-core/pull/7790) принят. Для Hysteria2 ждём слияния отдельного [PR №7797](https://github.com/XTLS/Xray-core/pull/7797) и стабильного выпуска Xray с этой правкой. Это не блокирует наш выпуск: сохраняем план перехода на 26.12.22 без собственной сборки. На 26.12.22 после возврата учётной записи может потребоваться перезапуск клиента.

**[Местная проверка №7797](https://github.com/XTLS/Xray-core/pull/7797#issuecomment-8131163915):** на `1ac21f7c` без изменений при удалённой записи доставлено 0/9 HTTPS-запросов, после возврата — 15/15 против 0/15 на 26.12.22. Клиенты автоматически устанавливают новое QUIC-соединение без ручного переподключения или перезапуска. Отдельно с той же правкой поверх принятого №7790 — 76/76 ожидаемых результатов за два цикла смены уровней, включая 0/34 доставленных запрещённых запросов.

**Когда повторять:** на стабильном выпуске с №7797 повторить местный опыт в обоих вариантах. Пока пользователь удалён, новые запросы не должны доходить ни от работающих, ни от новых клиентов. После возврата доступ должен восстановиться без перезапуска. Затем повторить смену уровней на двух VPS. Активные передачи и пересылку UDP ещё не проверяли. Для внедрения по-прежнему требуется штатное назначение и сохранение прав через Панель и ноду по условиям №37 выше.

**Где найти стенд:** на машине оператора, в **основной** рабочей копии (первая строка `git worktree list`), а не в каталоге текущей ветки. От её корня открыть `.qwen/stands/xray-7763/README.md` — там контрольные суммы, условия повторного запуска и возврата серверов. Рядом `stand-20261227.tar.gz` (сценарии, ядра, клиенты и обезличенные `observations.json` и `results-stable.json`) и `xray-src-4392a904.tar.gz` (исходники). Сценарий сравнения четырёх сборок, журналы и два промежуточных ядра — в `stable-20261227/comparison.tar.gz`. Каталог исключён из Git, в новом клоне его нет. Перед запуском сверить пути и параметры по памятке.

### Другие условия возврата

| ID | Trigger | Boundary |
|---|---|---|
| #5 + #23 | Repeated repository outages or measured duplicate downloads materially delay acceptance. | Separate APT availability from release caching. Preserve signed metadata and freshness; recheck archive digests on every use. Keep real download and rejection tests uncached. |
| #11 | A supported deployment cannot use HTTP-01. | Evaluate DNS-01 for one provider, with scoped credentials, renewal, recovery and verification of the served certificate. |
| #18 | Measured sequential setup time blocks a real multi-node deployment. | Overlap only independent host work. Keep prompts and shared writes serialized; prove stable identities, per-node cleanup and resume after partial failure. |
