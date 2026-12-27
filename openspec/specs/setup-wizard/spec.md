# setup-wizard Specification

## Purpose

Defines the operator-facing setup wizard behind `docs/SETUP_WIZARD.md`: the language-first question order, the editable deployment plan and its preflight boundary, Panel discovery and API identity verification for adding nodes, and the Russian and English prompt catalog every interactive message renders through.

## Requirements

### Requirement: Language selection precedes every other question
The interactive entrypoint SHALL ask for the display language, Russian or English, before any other question and before displaying any menu, unless `GOWAVE_WIZARD_LANG` already names one of the two, apply the choice to every message the interactive surface prints afterwards, and accept only one of the two offered answers. Every non-interactive invocation and every command reached without the interactive menu SHALL remain in English.

#### Scenario: Russian wizard prints Russian prompts
- **GIVEN** the operator starts the wizard and chooses Russian
- **WHEN** the wizard asks for the deployment variant and then for host names
- **THEN** every question, validation error, warning, and summary is printed in Russian, and the English sentence that names a file path, a command, or an error echoed from a subprocess stays verbatim

#### Scenario: English wizard prints English prompts
- **GIVEN** the operator starts the wizard and chooses English
- **WHEN** the wizard runs to completion
- **THEN** every wizard message is English

#### Scenario: An unoffered answer is refused
- **GIVEN** the wizard is waiting for the language choice
- **WHEN** the operator answers anything other than one of the two offered choices
- **THEN** the wizard repeats the question and does not advance to the deployment variant

#### Scenario: Non-interactive invocation is never asked for a language
- **GIVEN** `gowave-auto.sh install` is invoked with complete positional arguments and no terminal on stdin
- **WHEN** the installer runs
- **THEN** no language question is asked and every line it prints is English

#### Scenario: Language is selected before the top-level menu
- **GIVEN** the user starts the unified interactive entrypoint without `GOWAVE_WIZARD_LANG`
- **WHEN** the interface starts
- **THEN** it requests Russian or English before displaying any operation menu or other prompt

### Requirement: Remote node onboarding uses temporary access
The wizard SHALL onboard a remote node only after the operator confirms the presented host-key fingerprint by typing it in full, SHALL read the password without echo, SHALL authorise a temporary key that a host timer removes within two hours, SHALL run the existing node registration under that access, SHALL revoke the key and the timer when the registration ends, succeeds or not, and SHALL abort before any key is authorised when the timer cannot be installed or enabled.

#### Scenario: An incompletely typed fingerprint stops onboarding
- **GIVEN** the wizard presents the SHA-256 fingerprint of a node's host key
- **WHEN** the operator answers with a different value, a prefix, or an empty line
- **THEN** that attempt authorises no key and runs no command on any host of the plan

#### Scenario: A successful onboarding leaves no temporary access
- **GIVEN** the fingerprint was confirmed and the node registration succeeded
- **WHEN** the wizard finishes that node
- **THEN** the node appears in the Panel, the temporary key is absent from the node's `authorized_keys`, the expiry timer no longer exists, and the password is not retained anywhere on the Panel host

#### Scenario: A failed registration still revokes access
- **GIVEN** the temporary key was installed and the node registration exits non-zero
- **WHEN** the wizard handles that failure
- **THEN** it revokes the key and the timer before reporting the failure, and the failure message names the node

#### Scenario: The password never reaches a process argument list
- **GIVEN** the wizard is onboarding a node
- **WHEN** the Panel host's process arguments are inspected while the password is held
- **THEN** no argument of any spawned process contains the password, and the password is not written to a file that outlives that node's onboarding

#### Scenario: Onboarding aborts when the expiry timer cannot be installed
- **GIVEN** the wizard is onboarding a node whose expiry timer cannot be installed or enabled
- **WHEN** the wizard reaches the point where the temporary key would be authorised
- **THEN** it aborts that node before any key is written and leaves no temporary access or timer artefacts on any host

### Requirement: The wizard is the only interactive surface
The interactive menu and the wizard it reaches SHALL be the only surfaces that ask questions. The positional `install` and `node add` commands SHALL keep their existing argument contract and SHALL perform no prompt when their arguments are complete. An invocation with no arguments and no terminal SHALL print the usage text and exit non-zero instead of printing a menu, blocking on input, or starting an installation with empty values.

#### Scenario: A container drive never enters the wizard
- **GIVEN** an acceptance run invokes `gowave-auto.sh install <panel> <reality> <email>` with stdin that is not a terminal
- **WHEN** the install runs
- **THEN** no wizard question is asked, the command behaves as it did before this change, and its output is English

#### Scenario: Missing arguments without a terminal fail fast
- **GIVEN** `gowave-auto.sh install` is invoked with no arguments and stdin that is not a terminal
- **WHEN** the command runs
- **THEN** it exits non-zero with a usage message naming the expected arguments and modifies nothing on the host

#### Scenario: A bare invocation without a terminal prints usage instead of the menu
- **GIVEN** `gowave-auto.sh` is invoked with no arguments and stdin that is not a terminal
- **WHEN** the command runs
- **THEN** it prints the usage text, exits non-zero, and neither prints the menu nor blocks on input

### Requirement: Topology choices describe placement and failure isolation
The RU and EN menus SHALL distinguish deploying a Panel from connecting a remote server to an existing Panel. The topology menu SHALL require an explicit selection, describe what runs here versus on other servers, and provide a return action.

#### Scenario: Compare three schemes
- **WHEN** the operator opens new deployment
- **THEN** local Panel plus node is labelled for evaluation and personal use only; Panel here plus remote nodes is recommended for failure isolation; local Panel plus local and remote nodes is not recommended because a single host failure takes out the Panel and one node. No option promises automatic failover.

### Requirement: Questions reflect the role and preserve prior answers
The wizard SHALL identify the current server role, remote node ordinal and total, distinguish the certificate contact from Panel login and the display name from DNS, and ask traffic-profile questions only for traffic nodes. On invalid input it SHALL explain the constraint and reprompt the offending field before proceeding.

#### Scenario: Conflicting cover domain on the second node
- **WHEN** the operator enters the Remote node's Node domain again as its REALITY domain
- **THEN** the wizard names the conflicting role and repeats only the REALITY domain prompt before asking about Vision; language, Panel, first Remote node and current Remote node answers remain intact.

#### Scenario: Panel-only local server
- **WHEN** the operator chooses a Panel here and nodes elsewhere
- **THEN** the wizard does not ask for local node name, country or local Vision and still offers optional Vision separately for each remote node, including a node added later.

### Requirement: Node names are operator-selected and unique
The wizard SHALL ask each node's display name once, during that node's own onboarding after its exit country is confirmed, trim surrounding whitespace and accept any non-blank name. An empty answer SHALL default to `<ISO code> <N>`. A name already held by the Panel or the pending plan SHALL be answered with the next free number as a new suggestion the operator may accept or edit, not by discarding other answers.

#### Scenario: Collision within a new plan
- **WHEN** a remote node is given the local node's name padded with spaces
- **THEN** the wizard proposes the next free number for that name, states which node holds it, and asks the operator to accept or edit it without discarding other answers.

#### Scenario: Adding to an existing Panel
- **WHEN** the requested name already exists or inventory cannot be verified
- **THEN** a collision is answered with a proposed incremented name that the operator may accept or edit; failed verification offers retry or return, without claiming the name is free or changing the remote server.

#### Scenario: Default name for a country's first node
- **WHEN** the operator presses Enter on an empty name for the first node confirmed in NL
- **THEN** the wizard proposes `NL 1`, and the second such node is proposed `NL 2`.

#### Scenario: Operator rewrites the whole name
- **WHEN** the operator erases the suggestion and types an unrelated name
- **THEN** that name is accepted as typed, and no ISO code or flag is added to it.

### Requirement: Domain questions explain role and observable routing
Мастер настройки SHALL на RU и EN до ввода пояснять назначение доменов сайта-прикрытия сервера Панели, Панели, ноды, REALITY и необязательного Vision. Домен ноды не называется Панелью. Hysteria2 использует основное имя ноды без отдельного имени и без зависимости от Vision.

#### Scenario: Panel domain explanation
- **WHEN** планируются example.com, panel.example.com, cdn.example.com и необязательный vision.example.com
- **THEN** отдельно указаны сайт-прикрытие, интерфейс/API/подписки Панели и включённые веб-транспорты, REALITY и Vision с переходом только на сайт-прикрытие. При локальной ноде имя Панели также обслуживает Hysteria2 по UDP. Счётчик имён ноды не подменяет общее число имён сервера.

#### Scenario: Node domain explanation
- **WHEN** для удалённой ноды выбран 2 или 4
- **THEN** нужны три разных имени: основное для XHTTP, выбранных веб-транспортов, сайта и Hysteria2, второе для REALITY, третье для Vision. На этом сервере Панели нет.

#### Scenario: Node without Vision
- **WHEN** выбран 1 или 3
- **THEN** удалённой ноде нужны два имени, основное и REALITY, для трёх или пяти входов соответственно; сертификат и обработчики Vision не планируются.

### Requirement: Domain and certificate ownership review
Before mutation the plan SHALL show each hostname's target server, role, expected ordinary-client behavior, protocol address versus SNI, and certificate SAN ownership. Cover names SHALL be explicit rather than guessed from DNS suffix labels. A same-zone Remote node SHALL NOT implicitly claim the Panel server's Cover domain or www certificate names.

#### Scenario: Shared zone on distinct hosts
- **WHEN** the Panel server owns `example.com` and a Remote node on another IP uses `node-1.example.com`, `reality-node-1.example.com` and `vision-node-1.example.com`
- **THEN** review assigns the Cover domain and optional www to the Panel server only, shows three Remote node certificate identities without Panel Cover domain SANs and does not ask to move Cover domain DNS to the Remote node.

#### Scenario: Multi-label public suffix
- **WHEN** the Panel server uses `panel.example.co.uk` with explicit Cover domain `example.co.uk`
- **THEN** review retains that Cover domain, never substitutes `co.uk`, and validates each chosen name against its target server.

#### Scenario: Conflicting ownership or certificate validation
- **WHEN** a name conflicts with another role, target or unsuitable certificate lineage
- **THEN** the wizard explains the owner and conflict, returns to the affected field or certificate choice and preserves the remaining plan; no certificate is silently reassigned.

#### Scenario: Existing deployment preview
- **WHEN** existing domains or certificate paths differ from the proposed model
- **THEN** the wizard shows the existing-to-proposed routing and SAN changes and requires explicit migration confirmation before mutation.

### Requirement: Remote node fingerprint prompt explains independent verification
Onboarding SHALL explain in the selected language how to obtain the Ed25519 fingerprint from a trusted source, compare it with the network result, submit the complete trusted value, and cancel when verification is impossible.

#### Scenario: Operator verifies the Node key
- **GIVEN** onboarding reaches the fingerprint question for a Remote node server
- **WHEN** the prompt is shown
- **THEN** it names the server, shows the network fingerprint, and tells the operator to run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256` on that Node server through the provider console or an already trusted SSH session
- **AND** it says to compare both values and enter only the complete `SHA256:...` from the trusted source when they match, not the network value copied blindly

#### Scenario: The fingerprint cannot be verified
- **GIVEN** onboarding reaches the fingerprint question and the operator cannot obtain a trusted value
- **WHEN** the operator cancels the prompt or submits a value that does not match
- **THEN** the prompt states how to cancel, and the flow authorises no key and runs no command on that server

### Requirement: One onboarding order serves local and remote nodes
The wizard SHALL take a local node and a remote node through one order: the node's address, the reachability check from the operator's users' country, the node answering, its exit country, its display name, and its registration. No step SHALL be skipped for one node type, and no later step SHALL be asked before an earlier one.

#### Scenario: Local node follows the same order
- **WHEN** an All-in-One installation reaches its local node
- **THEN** the address is the Panel's own address, and the reachability check, the exit country and the display name are asked in that order before registration.

#### Scenario: Unreachable node addresses the operator first
- **WHEN** the reachability check reports that a node's address is unreachable from the chosen country
- **THEN** the wizard offers continuing, skipping that node or stopping, and asks for no name before that answer.

#### Scenario: One consent covers every node
- **WHEN** several nodes are planned and the operator consents once to the external check
- **THEN** each node's address is probed without a further consent question, and a refusal sends no address at all.

#### Scenario: Country cannot be established
- **WHEN** the node's exit country lookup fails or returns no assigned code
- **THEN** the wizard asks the operator for a code, accepts manual input, and proceeds only with a country the operator supplied.

### Requirement: New installations review a required cover domain and a DNS-verified www alias
The new-Panel wizard SHALL require a distinct registered Cover domain, and SHALL show the name and destination before deployment. An unambiguous suggestion can be accepted with Enter. The wizard SHALL preselect `www` only when DNS verifies it belongs to the same server and it does not conflict with another role. Review SHALL show the decision and allow exclusion without a separate required prompt.

#### Scenario: An eligible www alias redirects to the Cover domain
- **WHEN** a new Panel plan with the required Cover domain and its verified `www` alias is approved
- **THEN** the Cover domain serves the built-in Cover site, the certificate covers both names, and browser HTTPS requests to `www` redirect to the Cover domain while HTTP-01 challenges remain reachable.

#### Scenario: Missing, conflicting or foreign www does not block the Cover domain
- **WHEN** the Cover domain is valid but `www` is absent, unverified, assigned to another role or resolves to another server
- **THEN** the wizard explains the omission and deploys the Cover domain without claiming `www` in routes or certificates.

#### Scenario: No suggestion requires an explicit Cover domain
- **WHEN** no unambiguous Cover domain can be suggested during initial collection
- **THEN** the wizard requires a nonempty explicit answer and rejects a conflicting name or wrong DNS destination before issuance.

#### Scenario: Review can exclude a verified alias
- **WHEN** the operator excludes a preselected `www` alias before approving the plan
- **THEN** the Cover domain is still deployed and `www` is not claimed in routes or certificates.

#### Scenario: Existing cover ownership is preserved
- **WHEN** the operator resumes a reviewed plan, adds a node, or repeats an existing installation without requesting a cover change
- **THEN** the wizard does not recollect reviewed cover ownership or silently adopt `www`.

### Requirement: Both entry points use the same remote-node card
Initial deployment and add-to-existing-Panel SHALL ask for the same remote-node fields in the same order and use the same labels in collection, review and correction. The card SHALL distinguish Node domain, REALITY domain, optional Vision domain and SSH address. The Panel domain and Cover domain SHALL NOT be described as the REALITY domain.

#### Scenario: An existing Panel supports the same Node Vision choice
- **WHEN** a remote-node card is entered by either route
- **THEN** the operator sees the same field names and can select Vision in both; Panel-specific choices are not requested when adding only a Remote node.

### Requirement: Wizard inputs reach registration without changing their meaning
The wizard SHALL normalize a Remote node SSH hostname to a validated registration IP before granting temporary access, pin the intended SSH identity, and use that validated IP at registration. Display names SHALL use a shared wizard and registration contract, preserving internal spaces after trimming surrounding whitespace.

#### Scenario: An SSH hostname is not passed as an IP
- **WHEN** the operator enters a resolvable SSH hostname
- **THEN** the wizard displays the selected address before access and supplies the same validated IP to registration; an unavailable or ambiguous address is corrected before issuing a key.

#### Scenario: A display name accepted in the wizard reaches the Panel
- **WHEN** the operator confirms exit country and gives an unused display name such as `NL 2`
- **THEN** the wizard and CLI accept it and the exact display name is read back from the Panel separately from the country code.

### Requirement: Operator-facing Vision terminology is consistent
Operator-facing prompts, review, retry, and documentation SHALL introduce VLESS TLS Vision at first mention and use Vision as the short label, matching `--vision-domain` and `GOWAVE_VISION_DOMAIN` without using `XTLS domain` as a separate label. Existing Xray flow values (`xtls-rprx-vision`) SHALL retain their protocol meaning. <!-- terminology-guard: allow -->

#### Scenario: An existing plan keeps its Vision selection under the new labels
- **WHEN** a deployment plan with `--vision-domain`-equivalent settings is reviewed or restored
- **THEN** the wizard displays the configured Vision domain under the canonical Vision label without changing its selection or Xray flow.

### Requirement: Keeping Vision and disabling Vision are different actions
In review or preflight correction the wizard SHALL preserve the current Vision selection on an empty answer. Replacing the domain and disabling Vision SHALL be explicit actions on either role.

#### Scenario: Retrying a Vision name keeps Vision enabled
- **WHEN** the operator presses Enter at a Vision correction question with a current value
- **THEN** Vision remains enabled with the same domain and certificate count.

#### Scenario: Explicit disabling updates the plan
- **WHEN** the operator explicitly disables Vision on a Panel server or Remote node
- **THEN** the reviewed plan drops that Vision name and updates the certificate count before deployment.

### Requirement: Server policy selection is distinct from client routing
Мастер настройки SHALL предлагать `off`, `RU`, `CN`, `IR` отдельно от клиентских шаблонов после параметров соответствующей ноды и до итогового подтверждения. Итог показывает локальные исключения, обычный выход и общую область действия на все каскады ноды. Геопресет по умолчанию `off`; итог отдельно показывает, что стандартная блокировка рекламы остаётся включённой.

#### Scenario: Operator can review server and client choices independently
- **WHEN** оператор выбирает серверный RU и оставляет клиентские шаблоны без изменений
- **THEN** план сохраняет server_routing_preset независимо от клиентского выбора; поле добавляется в ANSWER_FIELDS только при явном ответе, локальный panel-only вопрос не получает. Итог показывает десять RU-суффиксов и геокатегории, подписочные шаблоны не меняются.

#### Scenario: Old drafts retain their identity
- **WHEN** читается прежний черновик без поля серверной политики
- **THEN** его сохранённая контрольная сумма остаётся действительной; новое развёртывание не включает политику, а обслуживание не стирает уже действующую настройку ноды.

#### Scenario: Menu uses the same wizard
- **WHEN** оператор выбирает настройку серверной маршрутизации в меню
- **THEN** используется общий диалог с текущими значениями и итоговым подтверждением, без создания install/node_add-черновика и нового kind; интерактивный SSH использует временный ключ с таймером и отзывом.

### Requirement: Setup Wizard configures optional M x N Cascade routing cleanly
После настройки нод Мастер настройки SHALL позволять интерактивно добавить 1..N каскадов, выбирая локальный или удалённый вход, отдельный выход и понятный набор подключений (`cascade+direct-exit` по умолчанию, `cascade-only` или `custom`); доступны обход и свои правила. Применение идёт через API Панели с автоматической проверкой маршрута без ручных переменных пробы и без сохранения временных ключей SSH; без терминала вопросов нет.

#### Scenario: Choosing the local Entry shows a warning without blocking
- **WHEN** оператор выбирает входную ноду на сервере Панели
- **THEN** Мастер настройки показывает предупреждение из `cascade-routing` и позволяет продолжить настройку.

#### Scenario: Recommended defaults and review of effective route permissions
- **WHEN** the operator enables one or more Cascades in the Setup Wizard
- **THEN** по умолчанию выбран `cascade+direct-exit` (каскад и прямой выход без прямого входа), а в режиме `custom` прямой вход и прямой выход выбираются независимо; на установке с каскадами ноды вне каскадов получают прямой доступ для `default-user` автоматически. Выбранные пути каскадных нод добавляют права и записи только соответствующей группе; перед применением установщик показывает все пары и итоговые права с учётом пересечения групп.

#### Scenario: Non-terminal and secret-free draft behavior without SSH handoff hacks
- **WHEN** a draft containing planned Cascade answers is saved/resumed via `modules/deployment_state.py` or fed from a non-terminal stream (`! -t 0`), or when `cascade add` runs after `node add`
- **THEN** черновик хранит параметры каскада без секретов и `vlessUuid`; прежние черновики без каскадов читаются с исходной контрольной суммой. Неинтерактивный запуск не ждёт ввода, а `node add` отзывает временный ключ SSH до запуска `cascade add`.

#### Scenario: Fresh Wizard Cascade completes without manual probe setup
- **WHEN** оператор выполняет установку с запланированным каскадом через Мастер настройки на чистых серверах без каталога `/opt/gowave-auto-nginx-probe/` и без переменных `GOWAVE_PROBE_*`
- **THEN** регистрация локальной и удалённых нод фиксирует их исходящие IPv4-адреса, этап применения каскадов автоматически подготавливает закреплённый клиент и проверяет маршруты подписки `default-user`, включая HY2 TCP и маркированную UDP/443-доставку, а итоговая сводка установки выводит краткое напоминание о том, что после ручного изменения пользователей или групп в веб-интерфейсе Панели нужно выполнить `cascade reapply`.

### Requirement: Выбор набора протоколов ноды
Мастер настройки SHALL на одном экране предлагать четыре набора отдельно для каждой новой локальной и удалённой ноды, включая добавление к существующей Панели. Название, число доменов, полный перечень и отдельная строка дополнительных транспортов видны до выбора. По умолчанию выбран пункт 1. Для Панели без локальной ноды локального вопроса нет. Вопрос о наборе не меняет и не заменяет уже действующие в Мастере настройки согласие общего доступа каскада и вывод руководства первого входа.

#### Scenario: Новая нода без терминала
- **WHEN** при установке или добавлении новой ноды не указан `--protocol-pack 1|2|3|4`
- **THEN** без `--vision-domain` выбирается 1, с непустым доменом — 2. Существующий план и повторное применение сохраняют прежний состав.

#### Scenario: Явный набор несовместим с параметрами
- **WHEN** переданы неизвестный набор, домен Vision для 1/3 или набор 2/4 без обязательного имени Vision в неинтерактивном вызове
- **THEN** код 2 до SSH, изменений состояния и обращения к API, без уточняющих вопросов.

#### Scenario: Четыре варианта без подменю
- **WHEN** оператор выбирает набор
- **THEN** 1 и 3 содержат REALITY, XHTTP, Hysteria2; 2 и 4 также TLS Vision. Только 3 и 4 добавляют WebSocket и Trojan gRPC. Под списком поясняются совместимость и рекомендация Xray использовать XHTTP. В подписке не появляются эти пояснения.

#### Scenario: Изменение плана не меняет соседнюю ноду
- **WHEN** при проверке плана оператор заменяет набор 4 на 1 и возобновляет план
- **THEN** исчезают только зависимые параметры выбранной ноды; для неё нет Vision и транспортов совместимости, у остальных нод сохраняются их наборы. Сохранённый старый план не превращается молча в базовый.
