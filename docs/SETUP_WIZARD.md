# Setup wizard and deployment variants

`gowave-auto.sh` has a unified interactive entrypoint and positional forms that ask nothing when every
installation input is given. The interactive entrypoint selects the language first, then presents a menu
that routes to all lifecycle operations. The positional forms remain English-only; in a terminal a
missing input is prompted for, while a non-terminal run with a partial set is refused.

```bash
# Unified interactive entrypoint: selects language, shows menu, routes to operations
sudo ./gowave-auto.sh

# Interactive install (legacy, still works):
sudo ./gowave-auto.sh install

# Non-interactive install (prompt-free):
sudo ./gowave-auto.sh install [--panel-only | --mode panel-only] \
    <panel-domain> <REALITY-domain> <acme-email> [vision-domain]
```

`--panel-only` and `--mode panel-only` are the same flag. Panel-only accepts no Vision domain: it deploys
no traffic plane, so the fourth positional argument is refused.

## Interactive menu

Running `gowave-auto.sh` without arguments (and with a terminal) enters the interactive mode:

1. **Language selection** — `ru` or `en`, before any menu text is rendered
2. **Menu** — numbered and lettered options for all lifecycle operations:
   - `1` Show installation status
   - `2` Deploy a new Panel (and optional nodes)
   - `3` Connect a remote server as a node to the existing Panel
   - `4` Change domains
   - `5` Switch channel (stable ↔ dev)
   - `6` Create Backup
   - `7` Restore Backup
   - `8` Show User Subscription Links
   - `9` Uninstall
   - `i` Panel login credentials (with a pre-selection warning that viewing displays the initial password on screen and saves it in any session recording)
   - `r` Configure server routing
   - `c` Manage Cascade routing (M x N)
   - `0` Exit

Every standard action stays on screen until Enter is pressed, and only then does the menu redraw: the
menu starts with a clear, so a status report or a result that ended the branch would otherwise be
erased before it could be read. Menu option `i` manages its own protected dialog directly on
`/dev/tty` and returns to the main menu on a single `Enter` or `0` without a second pause, so the next
keystroke is read directly by the main menu. End of input (Ctrl-D) leaves the menu the way Exit does.
The positional `status` command never waits, because a script or a CI case has nobody to press Enter.

## First Panel login, menu option `i` and note removal / Первый вход в Панель, пункт `i` и удаление памятки

After Panel installation finishes, `install_finish` prints a single first-login block without
displaying the password or tokens and without adding an installer re-run command. Interactive runs
started from the menu or via `gowave-auto.sh install` without arguments translate this block to the
selected wizard language; positional `install` runs with arguments stay in English (preserving
`Panel Web UI:` with the full prefixed URL) even when `GOWAVE_WIZARD_LANG=ru` is set, and never prompt
for input. On a partial multi-node result (Panel installed, at least one remote node failed), the
login block stays available alongside the onboarding summary and preserves exit code `2`.

Manual reading via `cat /root/gowave-credentials.txt` (without `sudo` in a private root session on the
Panel server; finishes on its own and leaves the text on screen) is recommended **only** when the
versioned `[v1:ru]` / `[v1:en]` login note has been verified after completed credential separation.
For a missing, legacy mixed (`ADMIN_USERNAME=` / `Admin Username:`), unfinished-migration, or
suspicious file, neither the `cat` hint nor note removal is offered.

Menu option `i` (**Panel login credentials** / **Данные для входа в Панель**) reads `/root/gowave-credentials.txt`
through the shared `Versioned administrator note` validator without modifying the file or launching
migration:

- **Protected terminal gate:** before opening any credential file, `i` verifies root privilege, a
  controlling terminal, and that streams `0`, `1` and `2` all belong to that controlling terminal.
  Non-root calls, missing controlling terminals, and redirected streams are refused before reading
  `/root/gowave-credentials.txt`. Verified output is written exclusively to `/dev/tty`, never to
  stdout, stderr, process arguments, Bash trace, journals, drafts, or reports.
- **Language independence:** the note is validated using the language declared in its first line
  (`[v1:ru]` or `[v1:en]`), while the `i` screen renders in the active menu language without rewriting
  the file.
- **Initial password notice:** changing the administrator password in GoWave does not update
  `/root/gowave-credentials.txt`; `i` always labels the stored value as the initial password and
  advises saving the URL, username and current password in a password manager on your own device,
  verifying sign-in, and only then deleting the note from the VPS.
- **Explicit deletion (`1` inside `i`) — consequences and limitations:** deletion is enabled only
  after confirmed credential separation (`split-panel-credentials`) on a verified v1 note, requires
  separate explicit confirmation in the dialog language with default refusal (`[y/N]` / `[д/Н]`), and
  re-verifies locks, incomplete recovery journal, state, service credentials and file identity before
  unlinking and syncing `/root`. After deletion, viewing the initial password via `i` is no longer
  possible (`i` stays available, shows the active Panel URL and advises using your password manager,
  and neither recovers the password nor recreates the note). Deleting the note does **not** change the
  administrator password, does **not** alter `/var/lib/gowave-auto-nginx/credentials.env`, does **not**
  stop the Panel or Nodes, and does **not** erase earlier copies, off-host backups, or terminal session
  recordings.

После завершения установки Панели `install_finish` один раз выводит блок первого входа без пароля,
токенов и команды повторного запуска установщика. Интерактивный запуск из меню или через
`gowave-auto.sh install` без аргументов переводит этот блок на выбранный язык Мастера настройки;
позиционный `install` с аргументами остаётся на английском (сохраняет `Panel Web UI:` с полным
адресом и префиксом) даже при `GOWAVE_WIZARD_LANG=ru` и не запрашивает ввод. При частичном результате
(Панель установлена, часть удалённых нод не подключена) подсказка входа остаётся доступной вместе со
сводкой и сохраняет код завершения `2`.

Ручной просмотр командой `cat /root/gowave-credentials.txt` (без `sudo` в личном сеансе root на
сервере Панели; команда завершается сама и оставляет вывод на экране) рекомендуется **только** для
новой проверенной памятки `[v1:ru]` / `[v1:en]` после завершённого разделения данных. Для
отсутствующего, старого смешанного (`ADMIN_USERNAME=` / `Admin Username:`), незавершённого или
подозрительного файла подсказка `cat` и совет удаления не показываются.

Пункт меню `i` (**Данные для входа в Панель**) читает `/root/gowave-credentials.txt` общим
валидатором `Versioned administrator note`, не изменяя файл и не запуская переход:

- **Защищённый вывод в терминал:** до открытия любых файлов учётных данных пункт `i` проверяет права
  root, наличие управляющего терминала и принадлежность потоков `0`, `1` и `2` этому терминалу. Вызов
  без root, без управляющего терминала или при перенаправлении любого потока отклоняется до чтения
  файла. Проверенные данные пишутся непосредственно в `/dev/tty` и не попадают в stdout, stderr,
  аргументы процессов, трассировку Bash, журналы, черновики и отчёты.
- **Независимость языка:** формат памятки проверяется по языку её заголовка (`[v1:ru]` или `[v1:en]`),
  а экран `i` отображается на языке меню без перезаписи файла.
- **Предупреждение о начальном пароле:** при смене пароля администратора файл
  `/root/gowave-credentials.txt` не обновляется; экран `i` подписывает значение как начальный пароль и
  рекомендует сначала сохранить адрес, логин и действующий пароль в менеджере паролей на своём
  устройстве, проверить вход и только затем удалить памятку с сервера.
- **Подтверждённое удаление (`1` внутри `i`) — последствия и ограничения:** удаление доступно только
  после подтверждённого разделения данных (`split-panel-credentials`) для проверенной памятки v1,
  требует отдельного явного согласия на языке диалога с отказом по умолчанию (`[д/Н]` / `[y/N]`) и под
  блокировкой повторно сверяет отсутствие незавершённой операции, состояние, служебный файл и
  идентичность файла перед удалением и синхронизацией `/root`. После удаления посмотреть начальный
  пароль через `i` больше нельзя (пункт `i` остаётся доступным, показывает актуальный адрес Панели и
  советует использовать менеджер паролей, не восстанавливая пароль и не создавая памятку заново).
  Удаление памятки **не** меняет пароль администратора, **не** затрагивает
  `/var/lib/gowave-auto-nginx/credentials.env`, **не** останавливает Панель и ноды и **не** стирает
  ранее сделанные копии, резервные копии или записи терминального сеанса.

## The three deployment variants

| Variant | What runs on this host | Production use |
| --- | --- | --- |
| Panel only | Panel and a static REALITY site; stream `default` goes to the cover at `:9443` | Recommended: control plane only, no client traffic |
| Panel and one node | Panel and a local Node, with Xray/REALITY/Vision on `:8443`/`:8444` | Evaluation and personal use only |
| Panel and one node plus remote nodes | The same host, then each Node onboarded over SSH | Not recommended: one host is both control plane and one of the traffic endpoints |

The recommended shape is Panel-only on this host with every node on a separate server: losing the
Panel host then costs the control plane but no client endpoint. Every variant that runs a node here
puts one traffic endpoint on the same host as the control plane, and no scheme moves clients between
nodes automatically when one fails — failover is a property of the client configuration and the node
inventory, not of this installer.

## Naming servers

Every server in the plan is given a name of the operator's own choosing, asked separately from its
domain: the local node right after the Panel card, each remote node right after its own card. A
Panel-only host runs no local node, so it asks for no local name and no Vision. The name is what the
Panel, the subscriptions and the Host records call the server, so it is not derived from DNS and does
not have to look like one — `ams-01` is a fine name for a host whose domain is `node1.example.com`.

The same rules apply wherever a name is asked — during collection, in the review editor, and when
adding a node to an existing Panel:

- surrounding spaces are removed, so a pasted name is accepted as typed;
- a blank name is refused and only that question is repeated;
- any non-blank name is accepted, spaces included, up to the 64 characters the Panel stores in the
  node record; a control character is refused. The wizard and the registration share the rule, so a
  name the wizard accepts is a name `node add` registers instead of failing after the SSH session
  opened;
- two servers cannot share a name, and a difference in case alone is a shared name. The refusal names
  the server that already holds it.

The accepted name reaches everything the server is registered with: profile tags, Host remarks, the
`node add` argument and `state.json`. An installation that collects no plan — a positional
`gowave-auto.sh install …` run — keeps the historical `local-node` name, so a repeated non-interactive
install does not register a second local node under a new name.

## Reviewing the plan

Collecting the answers builds a plan; nothing on a server changes until the review is started. A name
the plan already holds — the Panel host, the Panel REALITY, a node's own two other names, or the
name another server was given — is refused at the field that typed it and asked again, so a second
node's cover domain cannot cost the Panel and the first node. The review prints the summary and four
kinds of action:

```
  1) Start deployment with this plan
  2) Edit the Panel and plan settings
  3) Edit node 1
  0) Cancel and return to the menu
```

Adding remote nodes puts one `Edit node N` line per node, so node 2 is always action 4 and cannot
reach node 1's fields. Each editor lists that group's fields with their current values and a number
for each, and `0` returns to the action list. An empty answer keeps the current value everywhere,
including the Vision domain and the node's protocol pack: Enter preserves the selection the plan
already holds, typing `off` disables Vision explicitly, and an invalid pack is refused in the editor. A refused value prints its reason and leaves the editor open, so the
operator fixes that one field instead of retyping the whole card.

Every server line says what its names serve, so a Node is never read as a second Panel:

- the Panel server shows `panel=` (the browser address, API and subscriptions), `REALITY=` (the
  REALITY SNI) and `Vision=`;
- a Node shows `transport=` — XHTTP, WS and gRPC plus the cover site its primary name answers —
  `REALITY=` (the REALITY SNI) and `Vision=`, and never `panel=`;
- the Panel server cover domain is its own owned name on its own line: `Panel server cover site:` shows the
  selected domain and, when chosen, its `www` alias, or `none selected — no domain is inferred`.

The Node question carries the same distinction: the primary name is asked as the XHTTP/WS/gRPC and
cover-site name "no Panel runs here", and the second name as the REALITY SNI. Each new node then
shows the protocol-pack screen (pack 1 default): pack 1 keeps REALITY, XHTTP and Hysteria2 with two
names; pack 2 adds VLESS TLS Vision and asks the Vision name (three names); packs 3/4 also add the
compatibility transports WebSocket and Trojan gRPC without asking a separate question. Pack 2/4
requires Vision, packs 1/3 exclude it, and a Panel-only host asks no pack question at all. Editing a
pack field to 1/3 from 4/2 clears that node's Vision selection; setting 2/4 requires a Vision name
first. The chosen pack is stored with the node in the draft, plan summary and `state.json`.

The reviewed names are not only a screen: before the first certificate is ordered they are written
to `state.json` as `domainOwnership` — the role (`panel` or `node`), each name by role, and the
SAN set each certificate has to carry — so a later domain change or resume reads the selection the
operator made instead of re-deriving one.

Start re-runs the DNS check and the certificate-budget check, so a plan refused during editing cannot
be started anyway. A failure that belongs to one answer is routed back to the field that holds it
instead of restarting the plan:

- a name that does not answer while the same resolver answers control names prints
  `Back to <field>: <name> does not resolve here, while this server resolves other names — fix this
  record.` and asks only for that field — the Panel, the other nodes, the language and every earlier
  answer stay;
- when no name answers at all, the installing host's resolver is the problem, not the record: the
  wizard keeps every answer, says the names are unproven rather than wrong, and offers a recheck
  instead of opening a field editor. Repair DNS on this host first; do not change records that
  answer from another resolver;
- a shared domain whose certificate count exceeds the ceiling prints the ceiling and asks for the
  node count, which is the field that produced the count; lowering it to the ceiling meets the
  budget, and the shared consent is then asked for the new count.

The shared-domain consent is remembered for the reviewed names and the certificate count together, so
a repeated check with the same plan does not ask twice, while editing any covered domain — the Panel,
a node, its REALITY or Vision name, or the cover domain — asks again even when the count is unchanged.
Cancel prints `Deployment cancelled. No server was changed.` and returns to the menu with the plan
discarded: no lock is taken, and no install step runs.

## Adding nodes to an existing Panel (menu option 3)

The "Connect a remote server as a node to the existing Panel" menu option onboards a new Node to a
Panel that is already deployed. The flow is:

1. **Local Panel detection** — If a `gowave.service` is active on this host, its domain is read
   from NGINX config, `state.json`, or `.env` and printed with a `Ctrl+C` hint; the flow continues
   with that Panel without asking a question whose only answer is yes. A Panel that is installed
   here but whose service is not active is a refusal that names `gowave.service`, and a host with
   no Panel installed is refused too: this installer manages one Panel, adds Nodes only from the
   Panel host, and there is no second Panel to name.
2. **Panel API verification** — Before any SSH credentials are collected or the Node is mutated,
   the Panel API this host runs is verified over the loopback: plaintext HTTP to
   `127.0.0.1:3000/api/system/health`, followed by a node inventory request using the management
   token in `/var/lib/gowave-auto-nginx/credentials.env`. The initial password note and subscription
   token are not required. The Panel itself speaks plaintext on 3000; NGINX terminates TLS.
   A health response alone does not pass. Incomplete setup, unavailable management access and an
   unreadable node list are reported separately. The wizard stops before asking for the Node
   password or authorising a key. Resume means finishing the
   Panel install (`install` and the authenticated readback it already performs) or repairing
   `gowave.service`; there is no partial add-node state to undo because nothing was sent.
3. **Node details** — Node domain, REALITY domain, protocol pack (1–4; packs 2/4 ask for a Vision
   domain), IP and server-routing preset are prompted. The name is read with the same rules as in a
   deployment plan: trimmed, never blank, and only the characters the Panel accepts, so a rejected
   name costs one question instead of a finished SSH session. An existing Node keeps the composition
   of its active Panel profile; a legacy Node without Hysteria2 is not extended. The question also
   holds the Panel's own node list: a name the Panel already lists is refused there and answered with
   the address of the node that holds it, because registering it again would rewrite that server's
   address and move its traffic. A list that cannot be read says so and offers to read it again
   before the question, never treating an unread list as a free name.
4. **Onboarding** — The Node is registered via the Panel API and provisioned over SSH with
   temporary key authorisation (same process as initial deployment). The registration repeats the
   name check against the live Panel, and a name held by a different address or port is refused
   before any profile, inbound or Host record exists, so a collision that appeared since the
   question costs no rollback.

## The result screen

The install does not announce completion because the Panel started. The Panel step is reported in its
own words (`Panel installed: …`), then every planned Node is onboarded and the run ends with a
summary that states what the Panel itself holds:

```
=== Node Onboarding Summary ===
  Panel installed: https://panel.example.com
  ams-01: registered and verified in the Panel (uuid 3d5c9a71-6f24-4b8e-9c07-2a1f5e8d4b63)
  fra-01: failed (phase: scan, reason: Could not read the SSH host key of fra-01.)
  Registered and verified in the Panel: 1 of 2.
The Panel and the verified nodes stay as they are. The wizard then offers the failed nodes for a
retry, and one can also be added from the menu (option 3).
```

Each node is one of three states:

- **registered and verified in the Panel** — `node add` succeeded *and* the Panel's own `/api/nodes`
  list, read from this server with this server's token, answered with the same name, address and port, and
  its own uuid. The uuid on the screen is that answer, not a value the installer chose.
- **registered; a Panel on another server cannot confirm it from here** — `node add` succeeded but the
  Panel is remote, so no read-back is possible: its token is not this server's to hold. Nothing was
  disproved, so the node is not reported as a failure and no retry is offered for it — but an
  unconfirmed registration is not readiness either, so the run does not exit zero.
- **failed, with the stage and a reason** — the Node's own failing stage (`prepare_key`, `scan`,
  `fingerprint`, `confirm_fingerprint`, `resolve_ip`, `pin_host_key`, `prepare_password`,
  `authorise`, `start_agent`, `add_node`, `revoke`, `stop_agent`), or the stage `verify` when the Panel
  answered and does not hold what `node add` claimed — either the name is absent
  (`the Panel's node list does not hold this node`) or it is held at another address
  (`the Panel lists it at <address>:<port>`). A failure at `add_node`, `revoke` or `stop_agent` runs
  after the registration, so the reason starts with `registered in the Panel as <uuid> at
  <address>:<port>` when the Panel holds the node: the registration and the cleanup that did not
  finish are two different facts and are reported as such.

The `Registered and verified in the Panel: N of M.` line counts only the first state. The install
exits `0` only when every node is verified and its required cleanup is verified too; a ready Panel with
any failed or unconfirmed node exits `2`, including when no node registered at all. Exit `1` belongs to
a Panel that did not deploy, which ends the run before node onboarding starts. The completion banner is
printed only for `0`.

A `verify` failure is a real failure: the Panel is the authority on what it registered, and a read-back
that contradicts `node add` means the traffic path the operator expects does not exist. A node reported
this way may still need a manual `node rollback` before it is retried.

Registration evidence has a stated limit: it proves the Panel lists the node at that name, address,
port and uuid. It does not prove that a client's traffic crossed that node — `node add` connects the
node's control plane, and the data path is proved by a client request, which the summary does not
attempt.

After a partial failure the wizard offers a retry that names only the failed nodes; a successful
sibling is not offered, and the Panel step is not repeated:

```
Some nodes failed. Select a node to retry, or skip:
  1) fra-01
  2) Skip retry for all failed nodes
Choice: 1
```

Choosing a node prints that node's read-only diagnostics — whether the recovery journal names it,
whether its SSH server answers, and whether the server already holds a managed install — and then asks
`Retry onboarding for fra-01 now? [y/N]: `. Nothing is mutated before that `y`. A confirmed retry
prints `Retrying fra-01...` and reruns the onboarding for that node alone: the Panel step and the
sibling that succeeded are not touched, and the retried node's row in the summary and in the saved
results file is the one that is replaced. The reply is `Retry succeeded: fra-01` followed by a
reprinted summary of the Panel and every node with its state, or `Retry failed: fra-01` with the stage
and reason of the new attempt. Declining answers `Retry declined, fra-01 was not touched.` and returns
to the same list. The list is printed again under the summary after every attempt and holds only the
nodes that still failed, so the numbers always name the node the next answer is about.

A node that neither record answered for is refused before the question is asked: `Refusing to retry
fra-01: neither its recovery journal nor its SSH server answered, so its state cannot be verified
from here.` Its failed attempt may have left the server half-provisioned, and rerunning the onboarding
over that is exactly what the inspection exists to prevent — finish a `node rollback` on it first.
`Skip retry for all failed nodes` prints `Retry skipped.` and leaves everything as it was.

The retry is offered after every failed batch, not only after a mixed one: the Panel is already
installed and serving, so with every node failed the alternative to a retry is a second installation
over work that succeeded. A batch whose retries all verify exits `0`; one that still has a failed node
keeps exit `2`. Declining a retry changes nothing and leaves that code where it was.

A node that failed at `revoke` or `stop_agent` was already registered by the attempt that failed, so
retrying it must not ask the Panel for a second node by the same name. The wizard reads the Panel's
node list before it onboards such a node, and when the Panel holds the planned name it keeps that
registration instead:

```
Retry kept the registration the failed attempt made: the Panel holds fra-01 at 203.0.113.7:3002
(uuid 3d5c9a71-6f24-4b8e-9c07-2a1f5e8d4b63), so the node was not registered again. Whether the
temporary key was removed cannot be checked from here, so the run stays incomplete.
```

The temporary key is bounded by its own revoke timer on the Node, which removes it at the end of
`GOWAVE_SSH_LIFETIME_MINUTES` whether or not the panel-side revoke ran; what cannot be done from here
is confirming that it went early. The node therefore keeps its failed row and the run keeps exit `2`
— a registration is not a completed cleanup.

Menu option 3 prints its own outcome in the same vocabulary — a node addition that the Panel confirmed,
one it could not confirm, or one that failed at a named stage — and never a Panel installation
statement.

## The exit country of a node

Each traffic node is asked once, after it serves, which country its traffic leaves from:

```
Exit country check: one request from the node itself to https://ipinfo.io/country, which sees the node's address and nothing else.
Exit country of ams-01: 🇳🇱 Netherlands (NL)
Press Enter to confirm, or type a two-letter country code:
```

The request is made by the node, not by the Panel on its behalf: on the local node it leaves through
this host's own outbound route, and on a Node it runs over the SSH session the temporary key was
already authorised for. That is why the two nodes of one deployment can be offered different
countries even when the Panel is somewhere else entirely. No name, domain, token or password is sent;
the service necessarily sees the node's source address, and that disclosure is the sentence printed
above the question. `GOWAVE_COUNTRY_LOOKUP_URL` moves the request to another service,
`GOWAVE_COUNTRY_LOOKUP_TIMEOUT` (default 5 seconds) bounds it.

Enter accepts the suggestion. A typed ISO 3166-1 alpha-2 code overrides it, in any case: `de` on a
node offered `NL` is accepted as `DE` and shown as `🇩🇪 Germany (DE)`. Only assigned codes are
countries, so `UK`, `EU` or a fragment of prose is refused with `That is not an assigned two-letter
country code; try again.` and the same question is repeated — the answer is never replaced by a
guess. The country is a label for the subscription and nothing else: no routing, firewall rule or
inbound is changed by it.

A lookup that does not answer asks for the code directly (`The country lookup did not answer for
ams-01. Enter the two-letter code of its exit country: `) instead of ending the installation. The
confirmed code is stored in the node entry of `state.json` and carried forward by a later run, so an
install that asks nothing keeps the label the operator already confirmed.

Only the interactive wizard and the add-node menu ask. A positional install — `gowave-auto.sh
install …`, a scripted run, a CI case — neither prompts nor contacts the service, and a Panel-only
host asks nothing because it runs no traffic node of its own; its Nodes are asked when they are
onboarded. The plan review names the country as still to come rather than opening SSH to a server
before the operator starts the deployment.

The exit country is confirmed **before** the node name, on every node including the local one. The
name is the operator's own word, trimmed at both ends: `  NL 2  ` becomes `NL 2`, and an internal
space is allowed because the Panel stores a `varchar(64)` and the same name reaches profile tags and
Host remarks. Previously valid positional names such as `NL-1` and `US-East` keep working, and the
CLI applies the same normalization the wizard does, so a name the wizard accepts is not refused by
`node add`. A blank name, a control character or more than 64 characters is refused, and a name the
Panel already lists is answered with the node that holds it instead of being registered twice. The
country itself is stored in its own field, not prefixed to the name.

The label is carried by the node's Host records, so changing it — a country, a node name — updates
the records the deployment already published instead of adding a second set. The deployment
recognises its own Hosts by the UUIDs it recorded in `state.json` and, for records written before it
kept them, by the profile inbound and node they belong to; a remark on its own proves nothing. A
Host it cannot claim that way stops the run and names it, and the rollback puts the previous labels
back, so a refused relabel leaves the Panel as it was.

### What a client sees

The remark of a Host record is the name a subscription shows, so the country and the node name are
in the client's proxy list: one line per enabled profile, in the same order on every node.

The flag comes from the node record's `countryCode`, the field the Panel also draws its own cards and
tables from; the node name is stored plain, without the emoji. The remark renders the same code, so
one field produces one flag everywhere, and a name rewritten in the Panel does not move the country.

```
🇳🇱 ams-01 VLESS-REALITY
🇳🇱 ams-01 VLESS-VISION
🇳🇱 ams-01 VLESS-XHTTP
🇳🇱 ams-01 VLESS-WS
🇳🇱 ams-01 TROJAN-GRPC
🇳🇱 ams-01 HYSTERIA2
```

The Vision line is the optional profile: a deployment that was not given a third domain publishes
the other five, and a node whose country was never confirmed — a positional install, a scripted run
— carries the same names without a flag rather than with a guessed one. Two nodes that exit through
one country are told apart by the last part of the line, which is the node's name and nothing else.

The wizard introduces the mode once as **VLESS TLS Vision** and then calls it **Vision** in both
languages. This is a label change only: `--vision-domain`, the saved-plan `vision` fields, the
`xtls-rprx-vision` flow and every managed identifier keep their names, so an existing plan shows its
current Vision selection under the new label and no migration is needed.

Only the label changes with either of them. The address a client dials, the SNI it presents, the
ALPN it offers, the transport path and the protocol settings are the same records as before, and
the deployment updates the Host it already owns. The Panel names the proxy in both the Xray JSON and
the Mihomo YAML from that remark and lists the same names in the proxy group, so a client that had
selected a proxy may need to reselect it once after the labels change and a refresh.

## Client routing presets / Пресеты маршрутизации клиентов

The wizard offers three routing choices: leave every template as it is (the default, and the answer a
non-interactive run keeps), a full tunnel through the exit node for Mihomo, or a RU split for every
family. The split covers **Xray JSON, Mihomo, sing-box and Stash**: each family's template is fetched
and validated before the first `PATCH`, and a family that fails its contract leaves every template row
unchanged.

The Xray template carries explicit domains and routes them to the `proxy` outbound the Panel injects
per profile; it names no `geosite:` or `geoip:` list, so a client needs no geodata files beside the
binary. The sing-box template uses remote `.srs` rule sets with their own URLs and is written for
**sing-box 1.14.6 or newer**; the served body is loaded by that pinned client, not merely parsed. The
Mihomo and Stash bundles keep their proxy groups and rules.

A RU-split Xray JSON subscription is a list of complete configurations, so it is imported as a
configuration rather than added as a share link. The ordinary share links of every profile —
`vless://`, `ss://` and the rest — are not rewritten by any preset: they are built from the same Hosts
and credentials before and after the split.

Мастер настройки предлагает три варианта: оставить шаблоны как есть (по умолчанию и для неинтерактивного
запуска), полный туннель через выходную ноду для Mihomo или RU-сплит для всех семейств. Сплит
покрывает **Xray JSON, Mihomo, sing-box и Stash**: шаблон каждого семейства загружается и
проверяется до первого `PATCH`, а сбой любого семейства оставляет все строки шаблонов без изменений.

Шаблон Xray содержит явные домены и направляет их в исходящее `proxy`, которое панель добавляет для
каждого профиля; списков `geosite:` и `geoip:` в нём нет, поэтому клиенту не нужны файлы геоданных
рядом с двоичным файлом. Шаблон sing-box использует удалённые наборы правил `.srs` со своими
адресами и рассчитан на **sing-box 1.14.6 или новее**; выданное тело загружается этим закреплённым
клиентом, а не только разбирается. Пакеты Mihomo и Stash сохраняют свои группы и правила.

Подписка Xray JSON в режиме RU-сплита — это список готовых конфигураций, поэтому она импортируется
как конфигурация, а не добавляется ссылкой подписки. Обычные ссылки профилей — `vless://`, `ss://` и
остальные — ни один пресет не переписывает: они строятся из тех же Hosts и учётных данных до и после
включения сплита.

## Server routing presets / Серверная маршрутизация и белые списки

Independently of client subscription templates, the setup wizard asks for each traffic node's **server-side local bypass preset** (`off`, `RU`, `CN`, `IR`; default `off`) immediately after that node's parameters and before the final plan review. A **Panel-only** host runs no local traffic node, so it never asks or stores a local `server_routing_preset`.

When saved to a deployment draft, `server_routing_preset` is written to `ANSWER_FIELDS` (and per-node entries under `nodes`) only when explicitly answered, leaving legacy drafts and their `reviewed_digest` intact. Selecting a server preset never patches Panel subscription templates (`routingTemplates` / `routingPreset`).

Before confirmation, the plan summary shows for each node:

- the selected preset (`RU` lists all 10 RU suffixes `.ru`, `.su`, `.xn--p1ai` / `.рф`, `.xn--p1acf` / `.рус`, `.xn--80asehdb` / `.онлайн`, `.xn--c1avg` / `.орг`, `.xn--80aswg` / `.сайт`, `.xn--80adxhks` / `.москва`, `.moscow`, `.xn--d1acj3b` / `.дети` plus `geosite:category-ru` and `geoip:ru`; `CN` lists `geosite:cn` and `geoip:cn`; `IR` lists `domain:ir`, `geosite:category-ir` and `geoip:ir`; `off` uses no geo whitelist);
- that matching exclusions exit from the node itself while remaining permitted traffic uses its normal outbound or selected cascade trunk;
- that the policy applies uniformly to every cascade configured on that node;
- that standard server ads blocking (`geosite:category-ads-all -> BLOCK`) stays enabled separately even when the geo whitelist preset is `off`;
- the TLS SNI / plaintext hostname spoofing warning whenever domain-based local exclusions are active (`off` excluded).

Menu option `r` (**Configure server routing**) reuses the same interactive preset selector, summary renderer, and confirmation prompt without creating a `deployment_state` draft or introducing a new draft kind. For remote nodes, interactive maintenance uses the temporary SSH bootstrap (host-key fingerprint confirmation, time-bounded expiry timer, and explicit revocation) or operator-provided SSH key options.

Мастер настройки предлагает серверный пресет локального обхода (`off`, `RU`, `CN`, `IR`, по умолчанию `off`) независимо от клиентских шаблонов подписок — после параметров соответствующей ноды и до итогового подтверждения. Сервер **Panel-only** не запускает локальную ноду и не получает вопрос про локальный `server_routing_preset`. В черновиках это поле сохраняется в `ANSWER_FIELDS` только при явном ответе, сохраняя прежний `digest` старых черновиков. Пункт меню `r` использует тот же общий диалог и итог без создания черновика `install`/`node_add`, а для удалённых нод применяет временный SSH-ключ с таймером и отзывом.

## User-traffic Node DNS / Серверный DNS пользовательского трафика (DoH в Xray)

Independently of host OS DNS-over-TLS (`systemd-resolved`) and independently of each node's server-routing geo whitelist, GoWave Auto NGINX manages Xray built-in DoH resolution per traffic node (`state.json.serverDns`).

- **No extra mandatory wizard question:** during normal installation, the Setup Wizard prints a per-node user-traffic DNS summary (distinct from OS DoT). A **Panel-only** host runs no local traffic node and receives no local node DNS profile.
- **Confirmed node country only:** only the Setup Wizard and interactive `Add node` may suggest an exit country via GeoIP. Positional `install` / `node add` never queries GeoIP or prompts; without an explicit confirmed country code or stored `countryCode`, installation continues with previous system resolution and prints a clear diagnostic pointing to `gowave-auto.sh dns set` or menu option `d`.
- **Verified groups only & fail-closed isolation:** a regional split profile (`RU`, `CN`, `IR`) activates only when both local and international DoH groups are verified, the required GeoSite category is present, and the live node probe passes. Unverified regions (including `IR` and any region without regional VPS verification) fail closed with an explicit reason instead of silently substituting another provider or OS DNS. When a managed DoH group fails in operation, fallback stays strictly within that group without crossing groups or falling back to OS DNS.
- **Menu option `d` (`Configure node DNS`) and CLI `gowave-auto.sh dns`:** allow read-only `status`/`check` and switching a single node between five modes (`auto`, `regional`, `international`, `custom`, `system`) without changing OS DoT or client subscriptions.
- **Domain-over-VLESS vs client DNS boundary:** passing a domain destination over VLESS lets the actual exit node resolve it via its managed Xray DoH profile. If the user's device resolved the domain locally first and sent a literal IP address, the server cannot rewrite that earlier client DNS query.

Независимо от системного DNS-over-TLS ОС (`systemd-resolved`) и серверного белого списка (`server-routing`), установщик управляет встроенным DoH-разрешением Xray отдельно для каждой трафиковой ноды (`state.json.serverDns`):

- **Без нового обязательного вопроса в Мастере настройки:** в сводке плана и по завершении установки выводится профиль DNS пользовательского трафика каждой создаваемой ноды (отдельно от DoT ОС). Серверу **Panel-only** профиль ноды не назначается.
- **Только подтверждённый код ноды:** только Мастер настройки и интерактивное добавление ноды предлагают страну по GeoIP; позиционная установка не вызывает GeoIP и не задаёт вопросов (без кода установка продолжается с прежним системным разрешением и подсказкой про `gowave-auto.sh dns` / пункт меню `d`).
- **Только проверенные группы и изоляция отказов:** комбинированный региональный профиль (`RU`, `CN`, `IR`) включается лишь при подтверждённых местной и международной группах, наличии категории GeoSite и успешной проверке с ноды. Неподтверждённые регионы (включая `IR` и регионы без проверки с целевой VPS) отклоняются с явной причиной. В работе отказ группы DoH не переключает запросы на другую группу или DNS ОС.
- **Пункт меню `d` («Настроить DNS ноды») и CLI `gowave-auto.sh dns`:** позволяют выполнить проверку без изменений (`check`) и переключить одну ноду между пятью режимами (`auto`, `regional`, `international`, `custom`, `system`) без изменения DoT ОС и подписок.
- **Граница между передачей домена и клиентским DNS:** передача доменного назначения через VLESS позволяет разрешать его на фактической точке выхода через DoH Xray. Если устройство клиента уже разрешило домен у себя и передало готовый IP, сервер не может изменить этот предыдущий DNS-запрос клиента.

## Edge access log / Журнал соединений на краю

The port-443 stream router writes one line per connection to
`/var/log/nginx/gowave-edge-access.log` on the Panel server and on every Node:

```
panel.testbed.internal TLSv1.3 203.0.113.7 443 2026-11-27T13:45:01+00:00
```

SNI, negotiated protocol, client address, local port, time. This is the file to
read when a client reports "the node does not answer": if the line is there, the
connection reached that host under that name and the fault is behind the edge; if
it is absent, the client never arrived — check DNS, the provider firewall and the
port. The Panel and the transport locations stay unlogged, so a line means an
edge connection, not a proxied request. The file records client addresses; it is
rotated by the `gowave-*.log` rule.

`tail -f /var/log/nginx/gowave-edge-access.log` while the client retries is the
fastest way to tell "wrong node" from "no connection".

Managed HTTP configuration uses a separate refusal log,
`/var/log/nginx/gowave-http-refusal.log`, with a fixed `refusal` category and
numeric outcome. Cover logs retain only the category, time, PROXY-restored client
address and outcome; they do not carry the request target. HTTP request-context
errors are not persisted by managed listeners. Check service state and the local
`nginx -t` result for operational failures; the Stream log is connection evidence,
not an HTTP request log.

The policy is applied when installer-managed NGINX configuration is generated and
activated, including installation and domain changes; a binary-only update does
not itself regenerate it. Activation validates the generated configuration
before reload. Existing and rotated logs are not rewritten or deleted; retain or
remove them under the operator's own retention policy. Restoring an older
configuration can restore its earlier logging behaviour.

## Temporary SSH access for remote nodes

The wizard authorises an Ed25519 key on a Node only after the operator types the Node's host-key
fingerprint in full. The flow prints the fingerprint the Node presents, then asks for it, so the operator
confirms that value against the one the provider's console shows; the question and the password prompt are
written to the terminal, not to the captured diagnostic stream. The fingerprint is printed alone on its
line, with no trailing punctuation, so copying that line yields exactly the value the console shows:

```
The host node.example.com presents this SSH host-key fingerprint:
SHA256:<fingerprint-from-your-provider-console>

Compare it with the provider console or a session you already trust. Type the confirmed fingerprint in full (Ctrl+C to cancel):
```

Onboarding and its retry render the same block. A mismatch, a different key or Ctrl+C refuses before
`authorized_keys` is touched. A completed registration and a refused one both remove the temporary key
and its expiry timer on the Node; the timer is the bound when the cleanup itself cannot run. Two
variables provide the non-interactive inputs:

- `GOWAVE_SSH_FINGERPRINT` — the SHA-256 fingerprint the operator read from the Node. It must equal the
  key the Node presents; a mismatch refuses the onboarding before `authorized_keys` is touched.
- `GOWAVE_SSH_PASSWORD_FILE` — a file containing the SSH password, mode `0600`. A file with any other mode
  is refused. The password is read once, written into the private key directory, and never placed in a
  command line: `ssh` reads it through an `SSH_ASKPASS` helper.

```bash
sudo GOWAVE_SSH_FINGERPRINT='SHA256:...' \
     GOWAVE_SSH_PASSWORD_FILE=/root/node-password.txt \
     ./gowave-auto.sh install
```

The plan questions still come from the terminal; the two variables replace only the SSH prompts of the
onboarding step. The wizard reads them around the `node add` it runs, so the operator is asked once per
Node.

The SSH address is decided before the host-key question: a literal IPv4 is used as typed, and a DNS name
must answer with exactly one IPv4. A name that answers with several addresses is refused with the list
and the sentence that this action will not choose one, because the key that is pinned, the session that
is opened and the address `node add` registers must all be the same. A name that does not resolve is
refused the same way. Both refusals happen before any key is generated or authorised, so there is no
partial Node state to clean up. Enter the address the Node answers on, or a name with a single
`A` record.

A systemd timer on the Node removes the temporary entry within two hours, and the entry is also revoked
at the end of `node add` on success and on failure.

After country entry, the wizard announces Panel registration, SSH deployment, hardening, ACME
and NGINX, service and security verification, and temporary-access cleanup. The remote deployment
SSH session has a 60-minute budget. During a silent interval, the terminal reports the last known
stage after a minute, at most 59 times for that session. If the budget expires, the installer reports
the timeout and attempts recovery. A disconnected SSH session does not prove that the Node stopped
or rolled back. Inspect the transaction journal before retrying. A registration in the Panel does
not by itself prove that traffic reaches the Node or that its security controls are effective.

Each onboarding and Node stage that appears in the budget map is bounded; `name` and
`machine_binding` carry no budget and no timeout. If a bounded stage exceeds its budget,
the operator sees a timeout notice naming the stage, the host, elapsed seconds and the budget.
Budgets (minutes): `prepare_key` 2, `resolve_ip` 2, `reachability` 5, `scan` 2, `fingerprint` 1,
`confirm_fingerprint` 5, `pin_host_key` 1, `prepare_password` 3, `authorise` 3, `start_agent` 2,
`country` 3, `registration` 2, `add_node` 3, `deployment` 60, `hardening` 10, `acme` 15,
`verification` 5, `revoke` 2, `stop_agent` 1. Timeout attribution survives SSH disconnects —
the final check runs when the session ends so the operator always sees which stage overran.

После выбора страны Мастер настройки сообщает о регистрации в панели, удалённом развёртывании, настройке
защиты, выпуске сертификатов и настройке NGINX, проверке служб и защиты, а также об отзыве временного
доступа. SSH-сеанс развёртывания ограничен 60 минутами. Если нода минуту не выдаёт новых строк,
терминал показывает последний известный этап — не более 59 таких сообщений за сеанс. По истечении
лимита установщик сообщает об этом и пытается выполнить восстановление. Разрыв SSH не доказывает,
что нода остановилась или откатилась. Перед повтором проверьте журнал транзакции. Регистрация в панели
сама по себе не доказывает, что нода принимает трафик или что её настройки защиты действуют.

Каждый этап подключения и этап ноды имеет фиксированный бюджет таймаута. Если этап превышает
свой бюджет, оператор видит уведомление с именем этапа, сервером, затраченными секундами и бюджетом.
Бюджеты (минуты): `prepare_key` 2, `scan` 2, `fingerprint` 1, `confirm_fingerprint` 5,
`resolve_ip` 2, `pin_host_key` 1, `prepare_password` 3, `authorise` 3, `start_agent` 2,
`country` 3, `registration` 2, `add_node` 3, `deployment` 60, `hardening` 10, `acme` 15,
`verification` 5, `revoke` 2, `stop_agent` 1. Атрибуция таймаутов сохраняется при разрыве SSH —
финальная проверка запускается при завершении сессии, поэтому оператор всегда видит, какой этап
превысил лимит.

## Restored answers on resume / Восстановленные ответы при возобновлении

The draft stores the answers that describe the plan, not only the domains: the shared-domain answer
and the routing choice are written with the rest. A resumed run therefore restores them instead of
asking again, the same way it restores the Panel and node names. Only a question the draft never
reached is asked, and the review shows the restored values before anything is built. The routing
choice falls back to no change only when the draft holds none; an answered `none` is a recorded
answer, not an empty field. An empty answer on an Vision field keeps the selection, and `off` is the
explicit way to remove it. A draft written before protocol packs existed has no pack recorded: when
its plan already holds domains it resumes with the compatibility packs 3 or 4 (4 when Vision was
selected), never silently as the new base pack. A repeated installation preserves the active
profile's composition and does not add Hysteria2 to a Node that never had it.

Черновик хранит ответы, описывающие план, а не только домены: ответ про общий домен и выбор
маршрутизации записываются вместе с остальными. Поэтому возобновлённый запуск восстанавливает их, а
не спрашивает заново, — так же, как восстанавливает имена панели и нод. Спрашивается только то,
до чего черновик не дошёл, а обзор показывает восстановленные значения до начала работ. Маршрутизация
считается «без изменений» только когда в черновике её нет; записанный ответ `none` — это ответ, а не
пустое поле. Пустой ответ в поле Vision сохраняет выбор, а `off` — явный способ его убрать.
Черновик, сохранённый до появления наборов протоколов, не содержит номера набора: если в его плане
уже заданы домены, он возобновляется с совместимыми наборами 3 или 4 (4 при выбранном Vision) и не
превращается молча в новый базовый набор. Повторная установка сохраняет состав действующего профиля
и не добавляет Hysteria2 ноде, у которой его никогда не было.

## Held Nodes on resume / Удержанные ноды при возобновлении

Before a planned Node is registered, the wizard reads its machine identity over
the already authorised SSH session and records only a versioned digest in the
protected draft. A resume compares that record with the machine answering now
before it accepts a saved registration, repairs its Panel association or marks
it for recreation. A Node the check cannot vouch for is held out of the batch,
shown in the summary, and never offered for retry.

The outcomes are separate. `not the one this Node was registered from` means a
different machine answers; `no recorded machine binding` means the draft predates
the binding or never recorded one; `could not be read over trusted SSH` means the
machine was not reachable under a pinned host key. An ambiguous Panel ownership
is reported on its own. In every case the Node's Panel records are left
untouched and the rest of the deployment continues.

Reconcile explicitly: check the original machine in the provider console, compare
the Panel's node name, UUID, profile and Host associations, restore trusted access
to the machine you intend to keep, and run the resume again. Do not approve a new
host key without checking it out of band, do not keep temporary credentials or a
temporary key for later, and do not delete Panel records merely to make the
resume pass.

До регистрации запланированной ноды Мастер настройки читает идентичность её машины по
уже разрешённой сессии SSH и записывает в защищённый черновик только версию и
дайджест. При возобновлении эта запись сверяется с машиной, которая отвечает
сейчас, — до того как принять сохранённую регистрацию, исправить её привязку в
панели или пометить ноду на пересоздание. Нода, за которую проверка не
ручается, удерживается вне пакета, показывается в итогах и не предлагается для
повтора.

Исходы различаются. `отвечающая машина — не та, что записана` означает другую
машину; `нет записанной привязки к машине` — черновик старше этой записи или её
никогда не было; `не удалось прочитать по доверенному SSH` — машина недоступна
при закреплённом ключе хоста. Неоднозначная принадлежность записей в панели
сообщается отдельно. Во всех случаях записи ноды в панели не меняются, а
остальное развёртывание продолжается.

Согласуйте вручную: проверьте исходную машину в консоли провайдера, сверьте имя
ноды, UUID, профиль и привязки Host в панели, восстановите доверенный доступ к
той машине, которую хотите оставить, и повторите возобновление. Не подтверждайте
новый ключ хоста без проверки по другому каналу, не сохраняйте временные учётные
данные или временный ключ на будущее и не удаляйте записи панели только ради
того, чтобы возобновление прошло.

## Deployment persistence and security-report formats / Форматы состояния и отчёта

The security report is written by every role this installer hardens. An All-in-One or Panel-only
installation writes it after the firewall has been applied and read back; a Node writes it after its
own ingress, SSH jail, update schedule and resolver have been verified. The helper re-reads every
control — the live ruleset, the SSH jail, the update schedule and the resolver — and writes
`/var/lib/gowave-auto-nginx/security-report.json` atomically, so the file describes the host at the end
of hardening rather than restating what an earlier step printed. A report that cannot be produced, or
whose verdict is `failed`, stops the installation.

After a successful multi-node deployment, the Panel server aggregates all Node reports into
`/var/lib/gowave-auto-nginx/security-report-aggregate.json`. The aggregate contains the Panel server's own
report under `panel` and one entry per Node under `nodes`, keyed by the planned host name. During
onboarding the Panel captures each Node report while the temporary SSH key is still authorized and keeps
a root-only copy under `/var/lib/gowave-auto-nginx/node-security-reports/<host>.json`; aggregation prefers
a live SSH readback and falls back to that copy when SSH is unavailable, so revoking the temporary key
does not turn a verified Node into a missing row. A Node whose report could not be fetched or is invalid
is recorded with `status: "fetch_failed"` or `"invalid"` so the operator sees the gap. The aggregate is
written atomically (tmp → sync → rename → sync) at mode 0600 and is produced only after all requested
Nodes have been onboarded.

A Node derives its ingress from the same helper as the Panel server: the rules are the role policy, not a
hand-written set, so a Node that would expose an internal port or an unrestricted Node API port is
refused by the preflight before the first rule changes instead of passing as hardened.

The setup wizard saves accepted answers and offers three actions when it finds a compatible draft:

1. **Continue** restores the answers, asks for missing fields, and shows the plan for review before changes. You can edit pending work, but you cannot change the identity of a completed component or remove a Node whose registration was already recorded. Use a separate migration for identity changes. An unfinished transaction blocks deployment until recovery is complete.
2. **Start over** discards the draft before collecting new answers. It does not uninstall or roll back anything the previous run deployed.
3. **Leave without installing** keeps the draft for another run and makes no deployment changes.

For a plan started in the wizard, exit `0` means all requested components were confirmed. Exit `1` means the Panel could not be deployed or verified, or a pre-deployment check blocked the run. Exit `2` means the Panel is ready but at least one requested Node remains failed or unconfirmed. Inspect the per-Node result before retrying: an existing registration with unfinished cleanup is not a reason to register the Node again.

A recorded Node is checked against its registered UUID, profile and Host associations, then against its public TLS listeners and effective security controls. The security check needs existing non-interactive root SSH access with a trusted host key (`GOWAVE_SSH_PORT`, default `22`); it does not install another temporary key. If access or a check fails, the Node stays unconfirmed and is not rebuilt. Check the affected Node before resuming. A previous best-effort DNS recovery verdict is not reused as evidence of current readiness.

Отчёт защиты записывает каждая роль, которую этот установщик защищает. Установка All-in-One или
Panel-only пишет его после того, как файрвол применён и прочитан обратно; нода — после проверки
своего входящего трафика, jail SSH, расписания обновлений и резолвера. Хелпер заново читает каждый
контроль — действующий набор правил, jail SSH, расписание обновлений и резолвер — и атомарно пишет
`/var/lib/gowave-auto-nginx/security-report.json`, так что файл описывает сервер в конце настройки защиты,
а не пересказывает вывод предыдущего шага. Если отчёт не удалось создать или его вердикт `failed`,
установка останавливается.

После успешного развёртывания в режиме multi-node Мастер настройки агрегирует все отчёты нод в
`/var/lib/gowave-auto-nginx/security-report-aggregate.json`. Агрегат содержит собственный отчёт
сервера панели под `panel` и по одной записи на ноду под `nodes`, ключ — запланированное имя сервера.
Во время онбординга панель забирает отчёт каждой ноды, пока временный ключ SSH ещё авторизован, и
хранит копию только для root в `/var/lib/gowave-auto-nginx/node-security-reports/<host>.json`;
агрегация предпочитает живой SSH-отбор и при его недоступности берёт эту копию, поэтому отзыв
временного ключа не превращает подтверждённую ноду в пропущенную строку. Нода, чей отчёт не удалось
получить или он невалиден, записывается со статусом `fetch_failed` или `invalid`, чтобы оператор
увидел пробел. Агрегат пишется атомарно (tmp → sync → rename → sync) с правом 0600 и создаётся только
после того, как все запрошенные ноды подключены.

Нода выводит входящий трафик тем же хелпером, что и сервер панели: правила — это ролевая политика, а не
написанный вручную набор, поэтому нода, которая открыла бы внутренний порт или Node API без
ограничения источника, отклоняется префлайтом до изменения первого правила, а не проходит как
защищённый.

Мастер настройки сохраняет принятые ответы и предлагает три действия, если найдёт совместимый черновик:

1. **Продолжить** — восстановить ответы, заполнить пропуски и проверить план до внесения изменений. Можно править ещё не выполненную часть плана, но нельзя менять идентичность готового компонента или исключать ноду, регистрация которой уже записана. Для смены идентичности нужна отдельная миграция. Если прежняя транзакция не завершена, сначала нужно закончить восстановление.
2. **Начать заново** — удалить черновик перед сбором новых ответов. Уже развёрнутые компоненты не удаляются и не откатываются.
3. **Выйти без установки** — оставить черновик для следующего запуска и ничего не менять в развёртывании.

Для плана, запущенного из Мастера настройки, код `0` означает, что все запрошенные компоненты подтверждены. Код `1` означает, что панель не удалось развернуть или подтвердить либо проверка остановила запуск до установки. Код `2` означает, что панель готова, но как минимум одна запрошенная нода завершилась с ошибкой или не подтверждена. Перед повтором проверьте итог по конкретной ноде: незавершённая очистка после регистрации не повод регистрировать ноду повторно.

Для записанной в черновике ноды Мастер настройки сверяет UUID, профиль и привязки Host-записей, затем проверяет публичные TLS-слушатели и действующие настройки безопасности. Для проверки настроек нужен уже настроенный неинтерактивный SSH-доступ от root с доверенным ключом хоста (`GOWAVE_SSH_PORT`, по умолчанию `22`); новый временный ключ не устанавливается. Если доступ или одна из проверок не сработали, нода остаётся неподтверждённой, а Мастер настройки не развёртывает её повторно. Проверьте эту ноду перед продолжением. Старый результат восстановления DNS при `best-effort` не считается подтверждением текущей готовности.

| File / Файл | Format / Формат | Access / Доступ |
| --- | --- | --- |
| `/var/lib/gowave-auto-nginx/deployment/active.json` | Deployment schema 1 / Схема развёртывания 1 | Root-owned directory 0700, file 0600 / Каталог root 0700, файл 0600 |
| `/var/lib/gowave-auto-nginx/security-report.json` | Security schema 1 / Схема защиты 1 | File 0600; root-owned parent without group/world-write, existing 0755 preserved / Файл 0600; родитель root без записи для группы и остальных, существующий 0755 сохраняется |
| `/var/lib/gowave-auto-nginx/security-report-aggregate.json` | Aggregate schema 1 / Схема агрегата 1 | File 0600; root-owned parent, same as per-host / Файл 0600; родитель root, как у хостового отчёта |

New directories use 0700. The shared report parent is not chmodded: this preserves existing state/recovery
consumers. Its file names may be visible, but report contents remain root-only. Writable parents, even
with a sticky bit, are refused; the dedicated draft directory always requires 0700.

Новые каталоги создаются с 0700. Права общего родителя отчёта не меняются, чтобы не затрагивать
потребителей state/recovery. Имена файлов могут быть видны, но содержимое отчёта доступно только root.
Каталог с записью для группы или остальных отклоняется даже со sticky bit; отдельный каталог черновика
всегда требует 0700.

Deployment fields are `schema_version`, `revision`, `installer_revision`, `operation_id`, `kind`,
`topology`, `language`, `answers`, `nodes`, `reviewed_digest` and `checkpoints`. The digest authorizes
only the reviewed plan, not changed answers. Each write uses an expected revision and a non-blocking
writer lock; stale revisions and a different active operation are refused. Files are written to private
siblings, synced, atomically renamed and followed by a directory sync. Symlinks and non-regular files
are refused. Passwords, tokens, private keys, temporary access and raw logs have no schema fields.

Поля черновика перечислены выше без перевода, как в JSON. `reviewed_digest` относится только к
проверенному плану; изменение ответов требует нового подтверждения. Запись проверяет ожидаемую
ревизию и блокировку: устаревшая ревизия или другая активная операция отклоняется. Запись идёт через
временный файл с синхронизацией, атомарным переименованием и синхронизацией каталога. Символические
ссылки и специальные файлы отклоняются. Полей для паролей, токенов, приватных ключей, временного
доступа и сырых логов в схеме нет.

Security fields are `schema_version`, `host_id`, `role`, `installer_revision`, `observed_at` and
`controls`. Required control names are `firewall`, `ssh_protection`, `security_updates` and `dot`.
Each control has `policy`, `status`, `reason_code`, `recovery` and `evidence_codes`. Reasons/evidence
are codes, not captured command output. Default freshness is 300 seconds; future or older reports
are rejected for readiness. Stale reports may remain historical files but are not current evidence.
A failed required control blocks readiness; best-effort DoT failure permits warnings only after
verified DNS recovery. Registration, readiness, cleanup and recovery remain separate final outcomes.

Отчёт защиты содержит указанные поля и четыре контроля. Причины и доказательства записываются кодами,
не выводом команд. По умолчанию отчёт пригоден для проверки готовности в течение 300 секунд; будущая
дата и более старый отчёт отклоняются. Старый файл может остаться историей, но не доказывает текущее
состояние. Ошибка обязательного контроля блокирует готовность. Ошибка необязательного DoT допускает
продолжение с предупреждением только после проверенного восстановления DNS. Регистрация, готовность,
очистка доступа и восстановление учитываются отдельно.

On a long multi-node install, the first Node's captured report can expire while later Nodes are being installed. If live SSH is no longer available, aggregation names the stale Node and its age and does not replace the previous aggregate. A fresh report from a sibling does not extend this window.

При длительной установке нескольких нод сохранённый отчёт первой ноды может устареть до окончания установки остальных. Если получить новый отчёт по SSH уже нельзя, агрегатор укажет ноду и возраст отчёта и не заменит предыдущий сводный отчёт. Свежий ответ другой ноды этот срок не продлевает.

Files have no automatic expiry or deletion in the storage layer. Retain a failed operation until its
actual state is reconciled; a stored success is not permission to skip readback. Abandoning a draft
must never uninstall components or compensate completed nodes. The storage layer intentionally does
not implement abandonment, resource rollback or automatic switching to a new operation; those are
orchestration responsibilities. Do not delete an active file to bypass a writer conflict.

Слой хранения сам не удаляет и не просрочивает файлы. Сохраняйте неуспешную операцию до сверки с
реальным состоянием; сохранённый успех не заменяет повторную проверку. Отказ от черновика не должен
удалять компоненты или откатывать готовые ноды. Отказ, rollback ресурсов и переход к новой операции
пока не реализованы в слое хранения: это задачи оркестратора. Не удаляйте активный файл ради обхода
конфликта записи.

### What the report proves / Что отчёт доказывает

`ready` means every control was read back as effective at `observed_at`. `ready-with-warnings` means an
optional control could not be applied and the host was left working: DoT is reported `failed` with
`recovery` `verified`, and the host is not described as fully hardened. `failed` means a required
control, or DoT asked as `required`, was not effective — or a rollback was not proven, which is
`recovery` `unknown` or `failed`. Readiness is blocked in that case.

`ready` означает, что каждый контроль прочитан обратно как действующий на момент `observed_at`.
`ready-with-warnings` — необязательный контроль применить не удалось, но хост остался рабочим: DoT
записан как `failed` с `recovery` `verified`, и хост не называется полностью защищённым. `failed` —
обязательный контроль или DoT в режиме `required` не действует, либо откат не доказан (`recovery`
`unknown` или `failed`). В этом случае готовность блокируется.

Control and recovery are never merged. `verified` is reserved for a control that needed no recovery;
a failed control that was put back stays `failed` and says `recovery` `verified`, and a control that
could not be read at all is `failed` with `recovery` `unknown`. `skipped` is the honest status of a
policy that writes nothing — `off` is `skipped`, never `verified`. `unsupported` marks a control this
host cannot run; it is never a pass, and a required `unsupported` control blocks readiness.

Контроль и восстановление не сливаются. `verified` зарезервирован за контролем, которому не требовался
откат; неуспешный контроль, который вернули, остаётся `failed` и указывает `recovery` `verified`, а
контроль, который вообще не удалось прочитать, — `failed` с `recovery` `unknown`. `skipped` — честный
статус политики, которая ничего не пишет: `off` это `skipped`, а не `verified`. `unsupported` отмечает
контроль, который на этом хосте выполнить нельзя; это не успех, и обязательный `unsupported` блокирует
готовность.

Preserved APT origins are proven by the configuration step, which reads the schedule before the managed
policy is written. The report re-verifies that the required security origin is effective and that the
periodic schedule and timers are enabled; it does not claim a preservation it did not witness. The same
limit applies to DoT: the `dot` control covers the system resolver only, applications that speak DNS
themselves bypass it, DNSSEC validation is a separate control this policy does not enable, and neither
DoT nor the firewall promises DPI invisibility or upstream DDoS protection.

Сохранение исходных origin APT доказывает шаг настройки: он читает расписание до записи управляемой
политики. Отчёт заново проверяет, что обязательный origin безопасности действует, а периодическое
расписание и таймеры включены, но не заявляет о сохранении, свидетелем которого не был. То же
ограничение у DoT: контроль `dot` охватывает только системный резолвер, приложения со своим DNS его
обходят, проверка DNSSEC — отдельный контроль, который эта политика не включает, и ни DoT, ни файрвол
не обещают невидимости для DPI или защиты от DDoS на стороне провайдера.

## Node API ingress and firewall recovery / Входящий доступ к Node API и восстановление файрвола

UFW is the only firewall this installer manages, and it refuses to change one it could not put back.
A host with `firewalld` or `nftables` active is rejected before any mutation, because two managers
writing the same tables leave no state that can be named or restored. The rendered policy is a role
matrix: every SSH port discovered from sshd and its socket (normally `22`), plus `80` and `443`, stays
open to every source; the internal listeners `3000`, `3001`, `7443`, `8443`, `8444`, `9443`, `9444`,
`10001`, `10002` and `10003` are denied to every source; and the Node API port depends on the role.

UFW — единственный файрвол, которым управляет установщик, и он отказывается менять тот, который не
сможет вернуть. Хост с активными `firewalld` или `nftables` отклоняется до любых изменений: два
менеджера на одних таблицах не оставляют состояния, которое можно назвать и восстановить.
Отрисованная политика — матрица ролей: каждый найденный порт SSH (из sshd и его сокета, обычно `22`),
а также `80` и `443` открыты любому источнику; внутренние слушатели `3000`, `3001`, `7443`, `8443`,
`8444`, `9443`, `9444`, `10001`, `10002` и `10003` закрыты для всех; порт Node API зависит от роли.

| Role / Роль | Node API | Rule / Правило | Verdict / Вердикт |
| --- | --- | --- | --- |
| `aio` | `3002`, the only port this role installs / единственный порт этой роли | source-independent deny, no public allow / deny независимо от источника, публичного allow нет | `denied-to-every-source` |
| `node` | the port `node add` returned, `3002` by default / порт, который вернул `node add`, по умолчанию `3002` | allow from the Panel server's single addresses, then deny the same port to everyone / allow с одиночных адресов Panel server, затем deny того же порта всем | `allowed-only-from-the-panel` |
| `panel-only` | none: no Node and no listener / нет: ноды и слушателя нет | no rule and no listener / ни правила, ни слушателя | `no-rule-and-no-listener` |

A Node registered on a non-default port gets the same protection: the acceptance case asks the
shipped renderer for `3302`, a port the install never uses, and requires the answer to differ in the
port number and in nothing else. On a Panel-only host both answers name no Node port at all. The
All-in-One role reads only `3002`, because `install_local_node` hardwires it; a non-default port has
no installed counterpart there, and the case says so instead of inventing one.

Нода, зарегистрированная не на стандартном порту, получает ту же защиту: приёмочный кейс
запрашивает у отгруженного рендерера `3302` — порт, который установка не использует, — и требует,
чтобы ответ отличался номером порта и ничем больше. На Panel-only оба ответа не содержат порта Node
вовсе. Роль All-in-One читает только `3002`, потому что `install_local_node` жёстко его задаёт: у
нестандартного порта там нет установленного двойника, и кейс это называет, а не выдумывает.

### Conflicts and preserved exceptions / Конфликты и сохранённые исключения

Before any mutation the preflight reads the persisted `/etc/ufw/user.rules` and `user6.rules` and
classifies them. An ACCEPT rule that reaches a protected port from a broad, range or single-port
source is refused unless it is exactly the Node's allow from its own Panel server; a rule shape this
installer does not model is refused rather than guessed at, as is a symlinked rules file. Remediate by
scoping the rule to the source that needs it, removing it, or stopping the competing manager — not by
disabling UFW and not by widening a managed rule. Allows outside the managed ports, and allows for
protocols other than TCP, are kept and reported as `preserved_exceptions`; the SSH and web allows this
installer wrote itself are not reported back to the operator on a rerun.

До любых изменений preflight читает сохранённые `/etc/ufw/user.rules` и `user6.rules` и
классифицирует их. Правило ACCEPT, открывающее защищённый порт широкому, диапазонному или одиночному
источнику, отклоняется, кроме ровно того allow ноды с его Panel server; форма правила, которую установщик
не моделирует, отклоняется, а не угадывается, как и файл правил, являющийся символической ссылкой.
Лечится это сужением правила до нужного источника, его удалением или остановкой конкурирующего
менеджера — не отключением UFW и не расширением управляемого правила. Allow вне управляемых портов и
allow для протоколов кроме TCP сохраняются и попадают в отчёт как `preserved_exceptions`; правила SSH
и веб-портов, которые установщик написал сам, на повторном запуске оператору не выдаются.

`ufw status` saying `active` is not evidence that the policy landed: after applying, the installer
reads the live ruleset back on both families and compares it with the policy the preflight approved.
A host where only one family is checked is a host whose second family is unknown.

`active` в выводе `ufw status` не доказывает, что политика применилась: после применения установщик
перечитывает действующий набор правил в обоих семействах и сравнивает его с политикой, одобренной
preflight. Хост, у которого проверено только одно семейство, — это хост, второе семейство которого
неизвестно.

### Recovery route / Маршрут восстановления

The baseline is captured to
`/var/lib/gowave-auto-nginx/recovery/<transaction>/firewall-before-image` before the first mutation.
If the capture fails, the run stops with the firewall untouched: it will not change a firewall it
cannot save. A later failure gets exactly one restore attempt, followed by a read-back; a failed
restore keeps the image and prints a `CRITICAL` line naming the step that failed, so the operator
restores by hand instead of re-running over an unknown state. A verified install removes the image:
its absence is the record that nothing is pending.

Базовый снимок сохраняется в
`/var/lib/gowave-auto-nginx/recovery/<transaction>/firewall-before-image` до первого изменения. Если
снимок не удался, запуск останавливается, не трогая файрвол: установщик не меняет то, что не сможет
сохранить. При последующей ошибке делается ровно одна попытка восстановления с последующим
перечитыванием; неудачное восстановление сохраняет снимок и печатает строку `CRITICAL` с названием
сбойного шага, чтобы оператор восстановил вручную, а не перезапускал установку поверх неизвестного
состояния. Проверенная установка удаляет снимок: его отсутствие и есть запись о том, что ничего не
висит.

The matrix above is enforced by `FW-05` (All-in-One), `FW-06` (Node) and `PO-FIREWALL` (Panel-only)
in the disposable Podman suite. They read the applied rules, the declared policy for the installed and
for a non-default port, the discovered SSH ports, and the rules again after `systemctl restart
ufw.service`, the unit a boot runs. Container acceptance proves the host rule set; it does not prove
the provider firewall or a real internet path, which remain live-host checks.

Матрицу выше проверяют `FW-05` (All-in-One), `FW-06` (Нода) и `PO-FIREWALL` (Panel-only) в
одноразовом наборе Podman. Они читают применённые правила, объявленную политику для установленного и
для нестандартного порта, найденные порты SSH и правила снова после `systemctl restart ufw.service`,
той самой службы, которую запускает загрузка. Приёмка в контейнере доказывает набор правил хоста, но
не файрвол провайдера и не реальный интернет-путь: это остаётся проверкой на живом хосте.

## Non-interactive answers

`GOWAVE_WIZARD_LANG=ru` or `en` selects the wizard's message catalog. It is read per invocation and is
never written to `state.json`, because the language is not installation state. Unknown values fall back
to English.

## DNS-over-TLS policy / Политика DNS-over-TLS

Both roles run one control through `assets/security/managed.py`, and the policy is selected with the
`GOWAVE_DOT_POLICY` environment variable. It is an environment variable rather than a positional
argument so the command line keeps its shape, a rerun reads the same value, and the streamed Node
payload receives it without a new flag. The default is `best-effort`.

The step runs before the pinned NGINX package is fetched. Installing `systemd-resolved` on a fresh
Debian host moves `/etc/resolv.conf` to the stub resolver, and the vendor key is the next download;
the verification therefore resolves the vendor host itself (`nginx.org`) and a control name, so a
host that lost DNS is stopped — or, under `best-effort`, continued only after the previous resolver
path and service state were restored and resolution was proven again. `systemd-resolved` is not part
of the general prerequisite list: this step owns the package transition.

| `GOWAVE_DOT_POLICY` | Managed drop-in | Verified state | When it fails |
| --- | --- | --- | --- |
| `best-effort` (default) | `DNSOverTLS=opportunistic` in `/etc/systemd/resolved.conf.d/90-gowave-auto-nginx.conf` | the opportunistic mode is read back and uncached queries resolve | restore the original files and service state, verify resolution, then continue with the control reported as failed |
| `required` | `DNSOverTLS=yes` in the same file | the strict mode is read back and uncached queries resolve | stop the host |
| `off` | no document this installer owns; a drop-in an earlier run wrote is removed | resolution alone is verified, and no mode is claimed | stop the host |

Continuation is allowed only when the rollback is verified: the original resolver files and
`systemd-resolved` state came back and a query resolves. An unverified restoration stops the deployment
in every mode, and `required` stops even after a verified one. The control and the recovery are
reported as separate facts, so a host that continued after a `best-effort` failure is never called
fully hardened.

Обе роли выполняют один и тот же шаг через `assets/security/managed.py`, а политика выбирается
переменной окружения `GOWAVE_DOT_POLICY`. Переменная, а не позиционный аргумент: командная строка
сохраняет свою форму, повторный запуск читает то же значение, а потоковый payload ноды получает
его без нового флага. По умолчанию — `best-effort`.

Шаг выполняется до загрузки закреплённого пакета NGINX. Установка `systemd-resolved` на свежем
Debian переводит `/etc/resolv.conf` на stub-резолвер, а следующий шаг скачивает ключ вендора; поэтому
проверка разрешает сам домен вендора (`nginx.org`) и контрольное имя. Хост, потерявший DNS,
останавливается — либо при `best-effort` продолжает только после того, как прежний путь резолвера и
состояние службы восстановлены, а разрешение имён доказано повторно. `systemd-resolved` не входит в
общий список предварительных пакетов: переходом пакета владеет этот шаг.

| `GOWAVE_DOT_POLICY` | Управляемый drop-in | Проверенное состояние | При сбое |
| --- | --- | --- | --- |
| `best-effort` (по умолчанию) | `DNSOverTLS=opportunistic` в `/etc/systemd/resolved.conf.d/90-gowave-auto-nginx.conf` | режим opportunistic читается обратно, запросы без кэша разрешаются | вернуть исходные файлы и состояние службы, проверить разрешение имён и продолжить, отчитавшись о сбое контроля |
| `required` | `DNSOverTLS=yes` в том же файле | строгий режим читается обратно, запросы без кэша разрешаются | остановить сервер |
| `off` | ни одного документа, которым владеет установщик; drop-in прошлого запуска удаляется | проверяется только разрешение имён, режим не заявляется | остановить сервер |

Продолжать можно только при проверенном откате: исходные файлы резолвера и состояние
`systemd-resolved` вернулись, а запрос разрешается. Непроверенное восстановление останавливает
установку в любом режиме, а `required` — даже после проверенного. Контроль и восстановление
отчитываются раздельно, поэтому сервер, продолживший после сбоя `best-effort`, никогда не называется
полностью защищённым.

Three limits are part of the choice and not footnotes. The control covers the global
`systemd-resolved` resolver only: a link or VPN DNS route and an application with its own resolver
bypass it, so `resolvectl status` is worth reading after the install. It is not DNSSEC, which is a
separate chain of trust. And it is not invisibility: encrypted DNS over TCP/853 is not proof that DPI
or an upstream flood cannot see the host. On a rerun over the already installed package the same files
are rewritten and read back, so the policy can be changed without uninstalling anything.

Три ограничения входят в сам выбор, а не в сноски. Контроль охватывает только глобальный резолвер
`systemd-resolved`: DNS-маршрут link или VPN и приложение со своим резолвером его обходят, поэтому
после установки стоит посмотреть `resolvectl status`. Это не DNSSEC — у него своя цепочка доверия. И
это не невидимость: шифрованный DNS по TCP/853 не доказывает, что DPI или апстрим-флуд не видят сервер.
На повторном запуске поверх уже установленного пакета те же файлы перезаписываются и читаются
обратно, поэтому политику можно сменить, ничего не удаляя.

## Domain and certificate policy

The preflight counts `C = 2 + v_panel + 2N + k` certificates, where `v_panel` is 1 when the Panel host has
Vision, `N` is the number of Nodes, and `k` is the number of Nodes with Vision. The 50-per-7-days
Let's Encrypt limit for a registered domain yields four node ceilings:

| Vision placement | Ceiling under one registered domain |
| --- | --- |
| None | 24 nodes |
| Panel host only | 23 nodes |
| Everywhere, Panel-only Panel | 16 nodes |
| Everywhere, Panel and one node on this host | 15 nodes |

Separate registered domains proceed without a question because each host spends its own budget. A shared
domain within the ceiling proceeds only after an explicit confirmation that names the count and the
ceiling; above the ceiling the plan is refused and one registered domain per host is recommended.

Three limits are stated rather than worked around:

1. **The remaining budget cannot be queried.** Let's Encrypt exposes no endpoint for it, so the preflight
   counts only the plan in front of it.
2. **The Cover domain and `www` certificate belongs to a single server.** A second server on the same domain
   cannot serve that website; it can only run a cover at its own subdomain.
3. **Wildcard is not a remedy for a shared domain.** Every host would order the identical
   `[domain, *.domain]` set, and the five-per-exact-set limit caps a shared-domain cluster at about five
   hosts per week.

**The Panel server cover domain is required in the interactive new-Panel plan and is never derived.** A
positional run may leave `GOWAVE_COVER_DOMAIN` unset, and the installer then renders no cover site; a
Panel-only plan asks nothing. The plan asks for it as
one owned name (`GOWAVE_COVER_DOMAIN` for a positional install). It offers a suggestion only when the
Panel name sits under a role label (`panel.`, `ui.`, `admin.`, `cp.`, `dashboard.`, `control.`) and the
remainder still has at least two labels, so `panel.example.co.uk` suggests `example.co.uk`; any other
name offers no guess instead of presenting its last two labels as a registration. Enter accepts the
shown suggestion; without one the answer is mandatory. A value that is not a fully qualified name, a
name that repeats another planned role, or a name that does not resolve here is refused with the record
to fix.

`www.<domain>` is not a second question. After the domain is entered, the wizard reads both names' IPv4
answers: `www` joins the certificate and redirects to the domain only when it answers on the same
addresses and no other planned role owns it. A missing alias, an alias on another address, or a name
already used by the Panel or a node is omitted with its reason printed, and the review can exclude the
verified alias explicitly. Nothing is added silently later: the approved names are revalidated before
issuance. Over HTTPS the alias answers with a redirect to the domain rather than a second copy of the
site, while port 80 keeps serving `/.well-known/acme-challenge/` for both names without a redirect, so
a renewal is never sent to the certificate it is trying to obtain.

An existing installation, a resumed plan and an add-node run keep the cover ownership they already
have; the question is asked only for a new Panel whose plan holds no Cover domain. A Node has no Cover domain at
all: it serves the REALITY site under its own REALITY name, which is also its REALITY SNI.

DNS-to-host examples:

| Topology | Records | Ownership |
| --- | --- | --- |
| Panel server with cover in its own zone | `panel.example.com`, `cdn.example.com`, `example.com`, optional `www.example.com` → `203.0.113.10` | The Panel server owns the Cover domain pair and its Panel names |
| Node in the Panel server's zone | `node1.example.com`, `cdn1.example.com`, `vision1.example.com` → `203.0.113.20` | The Node issues only its own names; the Cover domain and `www` stay on the Panel server |
| Node in its own zone | `node2.example.net`, `cdn2.example.net` → `203.0.113.30` | The Node owns its primary and REALITY names, not `example.net` or another zone's Cover domain |

Never move the Panel server's Cover domain or its `www` to a Node: two servers cannot validate the same HTTP-01
names, and the certificate would be issued on the wrong machine.

## DNS preflight

Every planned name must resolve before the first ACME order. The check runs before any host is modified
and names the names that do not resolve. `GOWAVE_WIZARD_RESOLVER` overrides the resolver command (default
`getent`) for test harnesses.

The check separates a broken local resolver from a wrong record. When the planned names fail but a
control name (`debian.org`, `nginx.org`) answers from the same resolver, the wrong record is the finding
and only its field is re-asked. When no name answers, the installing host's resolver is the problem: the
wizard keeps every answer, says the names are unproven rather than wrong, and offers a recheck instead of
opening a field editor. `GOWAVE_WIZARD_CONTROL_NAMES` and `GOWAVE_PREFLIGHT_CONTROL_NAMES` override the
control list for a host that resolves neither. Do not change a record that answers from another
resolver until the local resolver is repaired.

## The ACME contact is not the Panel login

The email the wizard collects is the ACME account contact. The CA uses it for expiry and policy notices;
it is not a Panel user, not a login, and it does not receive the generated admin password. A positional
install passes the same address as its third argument.

Let's Encrypt rejects a contact whose domain does not end in a valid public suffix, and it returns
`invalidContact` before any certificate is issued. On an interactive install the wizard rolls the
certificate lineages back, reports the rejection, and asks for one corrected address; the rest of the
plan is kept and the order is retried once. A second rejection, any other CA error, and every
non-interactive run stop with the actionable cause instead of prompting. Certbot's own output carries
the contact and the account identity, so it is classified from a private log that is never printed.

Проверка имён различает сломанный локальный резолвер и неверную запись. Если запланированные имена не
разрешаются, а контрольное имя (`debian.org`, `nginx.org`) тем же резолвером разрешается — виновата
запись, и Мастер настройки переспрашивает только её поле. Если не разрешается ни одно имя, проблема в резолвере
устанавливающего хоста: Мастер настройки сохраняет все ответы, сообщает, что имена не проверены, а не признаны
неверными, и предлагает повторную проверку вместо редактора поля. Списки контрольных имён задаются
через `GOWAVE_WIZARD_CONTROL_NAMES` и `GOWAVE_PREFLIGHT_CONTROL_NAMES`. Не меняйте запись, которая
разрешается с другого резолвера, пока не исправлен локальный.

Email, который собирает Мастер настройки, — это контакт аккаунта ACME. Центр сертификации использует его для
уведомлений об истечении и политике; это не пользователь панели, не логин и не адрес для пароля
администратора. Позиционная установка передаёт тот же адрес третьим аргументом. Let's Encrypt
отклоняет контакт, домен которого не заканчивается действительным публичным суффиксом, и возвращает
`invalidContact` до выдачи сертификата. В интерактивной установке Мастер настройки откатывает цепочки
сертификатов, сообщает об отказе и просит один исправленный адрес; остальной план сохраняется, а
заказ повторяется один раз. Повторный отказ, любая другая ошибка ЦС и каждый неинтерактивный запуск
останавливаются с конкретной причиной и ничего не спрашивают. Вывод Certbot содержит контакт и
идентичность аккаунта, поэтому он классифицируется по приватному журналу, который никогда не
печатается.
