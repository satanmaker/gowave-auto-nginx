# Spec Delta

## MODIFIED Requirements

### Requirement: Granular CLI & Interactive Management Interface
The management script (`gowave-auto.sh`) SHALL provide explicit subcommands and an interactive menu for: `install`, `channel`, `node`, `cascade`, `status`, `health`, `domain-change`, `backup`, `restore`, and `uninstall`.

#### Scenario: Status and diagnostics inspection
- **GIVEN** an active GoWave installation
- **WHEN** `gowave-auto.sh status` is executed
- **THEN** it checks and displays the systemd status and port bindings of GoWave Panel (:3000), GoWave Node (:3002 with UFW firewall loopback isolation), Xray core, NGINX, Let's Encrypt certificate expiry dates, and active Cascade status summaries.

### Requirement: Atomic Domain Reconfiguration with Rollback
The manager SHALL support changing the panel domain or REALITY domain with DNS preflight validation, proper variable scoping (`new_panel_domain` and `new_reality_domain`), recomputing the cover domain from the new panel domain, reissuing the REALITY lineage with `--expand` so it also carries the Cover domain and `www.<cover_domain>`, verifying that SAN before deploying production vhosts, and rolling back cleanly (including dependent Entry Trunks) if issuance or validation fails.

#### Scenario: Failed domain change rollback
- **GIVEN** an operator requesting a domain change to `new.example.com`
- **WHEN** ACME challenge verification fails due to misconfigured DNS
- **THEN** NGINX configurations and `.env` are restored to the previous domain, NGINX is reloaded, and active traffic to the old domain continues uninterrupted.

#### Scenario: Domain change carries the cover domain along
- **GIVEN** an operator changing the panel domain from `dns.old.example` to `panel.new.example`, with the new cover domain `new.example` resolving to this host
- **WHEN** the manager provisions certificates for the new names
- **THEN** it derives the new cover domain `new.example`, issues the panel lineage for `panel.new.example`, issues the REALITY lineage for the REALITY domain together with `new.example` and `www.new.example` using `--expand`, verifies the REALITY certificate covers that Cover domain SAN, deploys stream, port 80, and cover vhosts naming the new Cover domain and `www.<cover_domain>`, and rolls the whole change back if issuance or SAN verification fails.

#### Scenario: Domain change on a local Cascade Exit node synchronizes dependent Entry Trunks
- **GIVEN** a 2-server Cascade whose local node is the Exit node referenced by 1..M Entry nodes
- **WHEN** команда `domain-change` меняет домен REALITY локальной выходной ноды
- **THEN** операция и журнал восстановления охватывают профили всех зависимых входных нод; публичный адрес магистрали и её REALITY SNI обновляются и проверяются вместе с локальной конфигурацией либо откатываются вместе с ней. Ключи REALITY этой операцией не меняются, клиентские Host входных нод не переименовываются.

## ADDED Requirements

### Requirement: Repeated provisioning preserves Cascade state
> При повторных `install` и `node add` защитить уже настроенные каскады и запреты выведенных меток.

Повторные `install` и `node add` SHALL до изменений отказаться от операции, если она перезапишет профиль, ключи REALITY или разрешения Host узла, от которых зависит активный каскад или блокировка выведенных меток. Отказ указывает затронутый узел и поддерживаемую команду обслуживания.

#### Scenario: Repeating provisioning cannot overwrite protected state
- **WHEN** оператор повторяет установку с защищённой локальной входной или выходной нодой либо регистрацию существующей удалённой ноды с защитой каскада
- **THEN** профиль, ключи, группы, Host и `state.json` остаются прежними; регистрация независимой новой ноды не блокируется этим ограничением.

### Requirement: Fail-safe node remove and rollback refusal while Cascade is active
Both `gowave-auto.sh node remove` and `gowave-auto.sh node rollback` SHALL inspect `state.json` before mutating remote or Panel state (failing closed if `state.json` is unreadable when Cascade state may exist), resolve the target node from its positional `<node-ip>`, `<node-domain>`, or `<reality-domain>`, and refuse with a non-zero exit code if the node is referenced as Entry or Exit by any active Cascade, printing dependent Cascade IDs and `gowave-auto.sh cascade remove`.

#### Scenario: Removing or rolling back an active Entry or Exit node by IP/domain is refused
- **WHEN** an operator invokes `node remove` or `node rollback` with `<ip> <node-domain> <reality-domain>` matching an active Cascade's Entry or Exit node
- **THEN** both commands abort before deleting or mutating the node, profile, or Hosts, display the dependent Cascade IDs, and print `gowave-auto.sh cascade remove <id>`.

### Requirement: Cascade-aware node reapply, cascade reapply, channel switching, and binary updates
`node reapply` (backfilling pinned `.dat` assets and preserving REALITY keys), `cascade reapply`, `channel`, and in-panel binary updates (`gowave-update.service`) SHALL preserve `state.json` Cascade bindings and Entry `BLOCK`-first routing while syncing updated Exit REALITY parameters into dependent Entry Trunks. `modules/recovery.py` SHALL register `cascade_add`, `cascade_remove`, and `cascade_reapply` journal operations.

#### Scenario: Node reapply backfills geodata and cascade reapply reconciles Entry routing
- **WHEN** `node reapply <entry_name>` runs on an Entry node followed by `cascade reapply <id>` (or all Cascades on that Entry)
- **THEN** `node reapply` delivers/verifies pinned `geosite.dat`/`geoip.dat` without mutating Panel Cascade state, and `cascade reapply` reconciles `BLOCK`-first rules, scoped bypass, `exit_dial_address`, and Trunk REALITY keys from `state.json`.
