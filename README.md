# GoWave Auto NGINX

**English** | [Русский — полный перевод](README.ru.md)

A native Linux installer and lifecycle manager for the [GoWave](https://github.com/aaaSaZaN/gowave)
Panel and [GoWave Node](https://github.com/aaaSaZaN/gowave-node), with NGINX, per-user subscriptions and
SSH-based remote node provisioning. Start with the domain plan, deploy on the Panel VPS, then import a
subscription into a compatible client and verify traffic—not just service status.

Canonical component, server and domain names are defined in the [bilingual glossary](docs/GLOSSARY.md).

## Quick start

Run this in an SSH terminal on the Panel VPS as root (`sudo -i`, or `su -` without sudo).
You need [DNS records pointing to the VPS](#domains). The loader downloads and verifies only the
installation package: no Git history, tests or development tools. It runs from a temporary file,
not a pipe, so the interactive menu keeps your terminal input. The loader below comes from v0.4.2;
by default it selects the latest stable package. See [distribution details](docs/DISTRIBUTION.md)
for exact versions, dev builds, checksum trust and offline reentry.

```bash
(
  set -e
  apt-get update && apt-get install -y python3 curl ca-certificates util-linux
  installer=$(mktemp)
  trap 'rm -f -- "$installer"' EXIT
  curl --fail --show-error --location --proto '=https' --proto-redir '=https' \
    https://github.com/satanmaker/gowave-auto-nginx/releases/download/v0.4.2/install.sh \
    --output "$installer"
  bash "$installer"
)
```

Choose a language, then select **Deploy a new Panel (and optional nodes)**. After installation, the
summary shows the full Panel login URL and points to menu item `i` (**Panel login credentials**) to
view the initial password in `/dev/tty`, save your current credentials in a password manager, verify
sign-in, and then optionally delete the initial login note from the VPS.

**Before you deploy.** Check the VPS from the network your users are in, not only from the VPS itself: resolve the domain and try the port that already answers (`ssh` before installation), then after installation open the panel URL and connect one real client. A server that answers you is no proof that it answers your users.

**No warranty; lawful use only.** The project is provided for evaluation and self-directed use, as is, without warranties to the extent the law allows. Proxy and privacy tooling may be restricted where you live, so check applicable law and your provider's terms before deploying. Licensing terms are in [LICENSE](LICENSE).

The installer can also check reachability from the country your users are in. It asks first and, only if you agree, sends your public address and domain to `api.globalping.io`, whose measurement data — targets and output — is public by design and retained under its privacy policy: choose `RU`, `CN`, `IR` or any ISO 3166-1 code. You get individual probes, not country-wide coverage; declining sends nothing, and `GOWAVE_REACHABILITY=never` disables the prompt. The consent is asked once per run and names every host it covers: each planned node's own address is then probed without a second question, and an address no probe reaches is put to you as continue, skip that node, or stop the run.

## Contents

1. [Purpose and scope](#purpose)
2. [Features, profiles and clients](#features)
3. [Architecture and topology](#architecture)
4. [Requirements and preparation](#requirements)
5. [Domains, DNS, ports and certificates](#domains)
6. [Installation](#installation)
7. [First login and first connection](#first-connection)
8. [Remote nodes](#remote-nodes)
9. [Day-to-day operations and recovery](#operations)
10. [CLI and environment reference](#reference)
11. [Files, services and security](#security)
12. [Troubleshooting](#troubleshooting)
13. [Testing and evidence](#testing)
14. [Project and contribution links](#project)

<a id="purpose"></a>
## 1. Purpose and scope

This repository integrates upstream GoWave with a public NGINX entrypoint and host lifecycle tooling.
It is intended for operators who control their VPS, DNS and firewall, can maintain root access, and
need a guided route from a clean server to a working client connection. It does not replace the Panel's
user-management interface or the Node's Xray supervisor.

Production installation is **native systemd**, not Docker Compose: the installer downloads Panel
release assets, installs GoWave Node where needed, renders NGINX configuration, obtains certificates
and provisions profiles, nodes, Internal Squads, Host records and an initial user through the Panel API.
Docker and Podman are **not production prerequisites**; Podman is used by the acceptance testbed.

Upstream binaries are treated as external, unmodified components. The Panel owns users, subscriptions
and node configuration; GoWave Node supervises Xray-core. This project manages the surrounding ports,
services, certificates, provisioning and recovery. It sets `GOWAVE_PROXY=external` in the Panel's
`.env` so GoWave does not manage NGINX itself.

<a id="features"></a>
## 2. Features, profiles and clients

- Interactive English/Russian setup and lifecycle menu, plus complete positional commands for automation.
- Panel-only, All-in-One and multi-server deployment plans; remote Nodes provisioned over SSH stdin.
- NGINX Stream SNI routing on public TCP 443, TLS termination for web transports, and a static REALITY
  site/REALITY loopback fallback. The cover site is not an open proxy.
- Per-node profiles and Host records, per-user subscriptions, optional confirmed egress-country labels.
- Certificate renewal integration, UFW, Fail2ban, DNS-over-TLS (opportunistic `best-effort` by default; `GOWAVE_DOT_POLICY=required` for strict), swap and BBR configuration.
- Mutation locking, snapshots, SQLite Online Backup, recovery journals and Format v1 backup/restore.
  These reduce failure risk; they do not guarantee reversal of every external or host-side change.

Each newly provisioned traffic node receives one of four protocol packs below (chosen in the wizard or with `--protocol-pack 1|2|3|4`). All packs include REALITY, XHTTP and Hysteria2; packs 2/4 add a dedicated Vision domain, packs 3/4 add the compatibility transports WebSocket and Trojan gRPC. A Panel-only host receives no traffic inbounds and no pack question:

| Profile | Transport/security | Client-facing endpoint |
| --- | --- | --- |
| VLESS REALITY (always) | TCP + REALITY, `xtls-rprx-vision` | Node entry domain:443, REALITY domain as SNI |
| VLESS XHTTP (always) | XHTTP + TLS | Node entry domain:443, `/xhttp-down/` |
| Hysteria2 (always) | QUIC + TLS over UDP | Node primary hostname:443 (UDP) |
| VLESS TLS Vision (packs 2/4) | TCP + TLS, `xtls-rprx-vision` | Separate Vision domain:443 |
| VLESS WebSocket (packs 3/4) | WebSocket + TLS | Node entry domain:443, `/ws` |
| Trojan gRPC (packs 3/4) | gRPC + TLS | Node entry domain:443, service `trojan-grpc` |

Interactive collection asks the protocol-pack screen once for every new local or remote node,
including the menu action that adds a node to an existing Panel: item 1 is the default, items 2 and
4 ask for the Vision domain, and items 1 and 3 refuse it. The same screen explains why WebSocket and
Trojan gRPC are kept for compatibility and why Xray recommends XHTTP. Without a terminal, a new node
uses pack 1, or pack 2 when `--vision-domain` (or the legacy `VISION_DOMAIN`) is given;
`--protocol-pack` overrides that default. A Panel-only host receives no local pack question. A
repeated install and an already registered Node keep the composition of the active Panel profile in
`state.json` (`protocolPack`): an old Node without Hysteria2 does not gain it, and a draft saved
before protocol packs resumes with the compatibility packs 3 or 4 instead of silently becoming a base
pack. Editing one node's pack in the plan changes only that node.

Each managed profile schedules its own daily Xray geodata download (`geodata.cron`,
`CRON_TZ=UTC`) derived from the node UUID once `associate_node` issues it
(`finalize_profile_geodata`); the profile selects a permitted outbound, using `DIRECT` when no trunk
exists, and never requires a separate proxy.

The four subscription families are base64 share links, Xray JSON, Mihomo YAML and compact Clash YAML.
Use the family your application actually imports; a JSON configuration array is not a v2rayNG
subscription. The [acceptance matrix](tests/cases/matrix.yaml) pins **Xray 26.12.22** and
**Mihomo 1.19.36**, with artifact digests. These are the maintained test-engine builds, not a promise
that every application embedding them is compatible. The current REALITY server requires modern
hybrid-key-share support; an old embedded core can fail even when the subscription parses. Prefer an
up-to-date client with the required transports and check its actual core version.

**Non-goals:** automatic client failover, a managed DNS service, universal GUI-client support,
automatic migration from arbitrary existing installations, or guarantees against detection, blocking,
outages or data loss. No performance capacity is promised by a profile count.

<a id="architecture"></a>
## 3. Architecture and topology

Recommended separation:

```text
Operator/browser ---- HTTPS ---- Panel VPS (Panel-only)
                                  NGINX -> GoWave Panel :3000
                                  Panel -- restricted mTLS :3002 --> Node VPS
Client --------------------------- TCP :443 ---------------------> Node VPS: NGINX -> Node/Xray; Cover site
Client (Hysteria2) --------------- UDP :443 ---------------------> Node VPS: native Xray
```

On a traffic server, TCP-based client protocols share TCP 443 through NGINX Stream. Hysteria2 uses UDP 443 directly on Xray.

```text
Public :443 -> NGINX Stream (SNI)
  entry domain       -> loopback TLS frontend :7443 -> web transports / Panel where present
  REALITY domain  -> Xray REALITY :8443 -> unauthenticated fallback -> Cover site :9443
  Vision domain      -> Xray TLS Vision :8444 (optional)
  unknown SNI        -> Cover site, not the Panel or a general-purpose proxy
```

| Topology | Panel host | Other hosts | Recommendation and failure boundary |
| --- | --- | --- | --- |
| Panel-only + remote nodes | Panel and static REALITY site; no local Xray traffic plane | One or more Nodes | Recommended for production isolation: losing the control host does not itself remove a separate traffic endpoint |
| All-in-One | Panel and local Node/Xray | None required | Evaluation/personal use: one failure affects both management and traffic |
| All-in-One + remote nodes | Panel and one traffic endpoint | Additional Nodes | Supported, but still couples one traffic endpoint to the control plane |

Panel-only by itself cannot carry VPN traffic: add at least one Node before expecting a usable
subscription. A Panel outage can still affect subscriptions and management; isolation is not a promise
that every existing session survives. **No topology automatically moves clients to another node.**
That depends on client selection/failover settings and reachable configured nodes.

<a id="requirements"></a>
## 4. Requirements and preparation

Before starting, check **each** planned server:

| Requirement | Operator preparation |
| --- | --- |
| Supported OS | Ubuntu **24.04 / 26.04 LTS**, Debian **12 / 13**, with systemd and APT |
| CPU architecture | `x86_64` → `amd64`; `aarch64`/`arm64` → `arm64`. Other architectures are refused |
| Privilege | Root, or `sudo`, on the Panel VPS and on every Node host. A non-root call is refused before the first change; keep provider console/recovery access |
| Clean host | Prefer a fresh dedicated VPS, without another Panel, proxy, web server or conflicting listener/configuration |
| Resources | Budget RAM/CPU for the Panel plus actual node traffic; disk for release staging, database, logs, snapshots and off-host backups. This guide does not assert an unmeasured universal minimum |
| Public network | Stable reachable public address; DNS records must reach the actual installation host. Publish IPv6 only when it really works |
| Inbound access | Provider firewall/security group and host firewall must permit the roles in the port table below |
| Outbound access | APT repositories, DNS/DoT, ACME, GitHub release/raw endpoints and their asset delivery hosts must be reachable |
| Local tools | A terminal; Git comes from the Quick start's first line, and the installer bootstraps the remaining runtime packages |

Installation can change networking and system services. Take a provider snapshot/backup first when the
host has anything valuable, and leave a second administrative session or provider console available.
The installer inspects SSH non-destructively; this is not a substitute for checking that the intended
SSH port remains reachable through **both** firewalls.

The low-memory swap branch may create a **1 GiB** `/swapfile` when memory is at most about 1 GiB and
no swap is active; it skips container allocation and refuses to overwrite an unmanaged existing file.
That behavior is not a recommended RAM sizing target. Check free disk space before deployment and
before backups/updates.

<a id="domains"></a>
## 5. Domains, DNS, ports and certificates

### Plan names before installation

All examples below use reserved documentation addresses and domains. Replace them with names and
addresses you control; `203.0.113.10`, `203.0.113.20` and `example.com` are not deployable examples.
A domain argument is a hostname, not a URL, path or IP address.

| Name/record | Example | A record target | Purpose |
| --- | --- | --- | --- |
| Panel entry | `panel.example.com` | Panel VPS, e.g. `203.0.113.10` | Browser, API and subscriptions; local web transports in All-in-One |
| Panel REALITY | `cdn.example.com` | Same Panel VPS | Cover site; REALITY SNI if a local node exists |
| Optional Panel Vision | `vision.example.com` | Same Panel VPS | Local TLS Vision only; not accepted in Panel-only mode |
| Node entry | `node1.example.net` | Node VPS, e.g. `203.0.113.20` | Remote client endpoint, not another Panel UI |
| Node REALITY | `cdn1.example.net` | Same Node VPS | Node REALITY SNI/Cover site |
| Optional Node Vision | `vision1.example.net` | Same Node VPS | Node's TLS Vision endpoint |
| Panel server cover domain | `example.com` | The Panel server VPS you select | Cover site for the bare address; required in the interactive new-Panel plan, optional for a positional run via `GOWAVE_COVER_DOMAIN`; selected explicitly, never inferred |
| Optional Panel server `www` alias | `www.example.com` | Same Panel server VPS | Second cover name, only when enabled with `GOWAVE_COVER_WWW=yes` (default `no`) |

Use distinct entry, REALITY and optional Vision names for each server. The wizard refuses duplicate
names in the deployment plan and lets you correct the offending field. A Node does not reuse the
Panel's REALITY name on a different address. If sharing a registered domain across servers, assign
separate subdomains and account for the shared issuance budget.

Use **DNS-only** records, not Cloudflare orange-cloud/proxied records: the preflight refuses known
proxied answers. HTTP-01 validation must reach this server on port 80. Do not add a speculative AAAA
record; a stale IPv6 answer can break validation and clients despite a correct A record.

**The Panel server cover domain is selected, not derived.** The reviewed plan picks it, or a positional
install sets `GOWAVE_COVER_DOMAIN`; `www` is a separate alias (`GOWAVE_COVER_WWW`, default `no`).
There is no public-suffix guessing: a deployment that selects no Cover domain serves no cover under an
inferred one, and a selection that is not a hostname, repeats the Panel name, or does not resolve to
this server is refused with its reason. A Node has no Cover domain at all: it serves its cover site
under its own REALITY name, which is also its REALITY SNI, so a Node never claims the Panel server's
Cover domain.

DNS-to-host examples:

| Topology | Records | Result |
| --- | --- | --- |
| Panel server with cover, own zone | `panel.example.com`, `cdn.example.com`, `example.com`, optional `www.example.com` → `203.0.113.10` | One server owns the Cover domain pair; the cover certificate names the names you selected |
| Same-zone Node | `node1.example.com`, `cdn1.example.com`, `vision1.example.com` → `203.0.113.20` | Node issues only its own names; the Panel server Cover domain/`www` stay on the Panel server |
| Node in its own zone | `node2.example.net`, `cdn2.example.net` → `203.0.113.30` | Node REALITY lives under its own `cdn2.example.net`; it does not claim `example.net` or another zone's Cover domain |

Never move the Panel server's Cover domain or its `www` to a Node: two servers cannot validate the same HTTP-01
names, and the certificate would be issued on the wrong machine.

### Port plan

All ports listed here are TCP unless noted as UDP. These are roles, not instructions to expose every listener publicly.

| Port | Host/role | Allowed reachability |
| --- | --- | --- |
| SSH port, normally `22` | Every host | Your administrative source; Panel-to-Node for provisioning |
| `80` | Every deployed web/traffic host | Public HTTP-01 challenge and web handling; allow at provider firewall too |
| `443` (TCP) | Panel and Nodes | Public HTTPS/SNI/client traffic |
| `443` (UDP) | All-in-One and Nodes (not Panel-only) | Public native Xray Hysteria2 QUIC/TLS traffic on the node's primary hostname (reuses the selected primary certificate; no Vision domain required) |
| `3000` | Panel HTTP API/UI backend | Loopback behind NGINX; do not expose directly |
| `3002` | Node management API (All-in-One local node or remote Node; not Panel-only) | Local node: isolated from external access. Remote node: allow only the Panel's address, with mTLS |
| `7443` | NGINX TLS frontend | Loopback, behind the stream entrypoint |
| `8443` | Xray REALITY (All-in-One and Nodes; not Panel-only) | Loopback bind: the template binds REALITY to `127.0.0.1:8443`, so only NGINX Stream reaches it |
| `8444` | Xray TLS Vision (packs 2 and 4 only, All-in-One/Nodes) | Loopback, behind NGINX Stream; absent in packs 1 and 3 |
| `9443` | Cover site/fallback | Loopback, not a separate public management interface |
| `9444` | Vision fallback site (packs 2 and 4 only, All-in-One) | Loopback, not a separate public management interface; absent in packs 1 and 3 |
| `10001` | VLESS XHTTP backend (All-in-One and Nodes; Panel-only has no Xray listener) | Loopback behind NGINX |
| `10002`, `10003` | WebSocket and Trojan gRPC backends (packs 3 and 4 only, All-in-One/Nodes) | Loopback behind NGINX; absent in packs 1 and 2 |

On both Panel server and Node, `/xhttp-down/` carries VLESS XHTTP `stream-up`. NGINX terminates TLS and forwards this location over cleartext HTTP/2 to Xray at `127.0.0.1:10001` using `grpc_pass`. This is an internal hop, not a gRPC subscription or another public port.

The port-443 stream router writes one line per connection to `/var/log/nginx/gowave-edge-access.log`: the SNI the client sent, the negotiated protocol, the client address and the local port. This is the file to read when you need to know which host carried a connection and under which name. It contains client addresses, so treat it like any other access log; the `gowave-*.log` rotation rule already covers it. The Panel and the transport locations stay unlogged.

The preflight also reserves `3001` and `9444` along with the above managed ports. A free/reserved port
does not mean a service should be listening on it. On Nodes, replicate the Panel-only restriction for
3002 in the provider firewall; allowing it globally is not required. For strict DoT, outbound TCP 853
must work. Restrict inbound rules without blocking established outbound connections and ACME/downloads.
The per-role rule matrix, the conflicts the preflight refuses, the exceptions it preserves and the
route back from a failed firewall change are documented in
[Node API ingress and firewall recovery](docs/SETUP_WIZARD.md#node-api-ingress-and-firewall-recovery--входящий-доступ-к-node-api-и-восстановление-файрвола).

### Certificate policy

The wizard estimates the planned certificate budget as `2 + v_panel + 2N + k`: the Panel and REALITY
orders, optional Panel Vision, two orders per remote node, and the optional Node Vision orders.
The REALITY certificate covers the REALITY domain, while the Cover domain certificate may include the owning Cover domain and `www` as SANs, rather than separate orders.
Let's Encrypt's **50 certificates per registered domain per 7 days** budget is shared by the cluster
and any other service using that registered domain. The conservative plan ceilings are **24** nodes
without Vision, **23** with Vision on the Panel server only, **16** with Vision on every Node under a
Panel-only server, and **15** with Vision everywhere under an All-in-One server. These are planning limits,
not evidence that issuance is available now; other CA limits also apply.

- **The remaining budget cannot be queried.** Preflight counts this plan, not previous issuance by you
  or other services. Do not repeatedly reinstall to investigate an ACME error.
- **The Cover domain and `www` certificate belongs to a single server.** Another server sharing that
  registered domain can serve a cover site at its own subdomain, not independently own the same Cover domain website.
- **Wildcard is not a remedy for a shared domain.** Repeating `[domain, *.domain]` across servers reaches
  the five-per-exact-set limit at about five servers per week; it does not remove the shared budget.

Prepare DNS first, allow propagation, and review the names and count before confirming deployment.

### Browser fallback and what the REALITY listener serves

The REALITY name is where a browser, a scanner or an unauthenticated TLS probe lands; it is not a
control surface. Over HTTPS on any traffic server it serves the Cover site rendered from the
bundled assets — the same site on the public listener, on the REALITY fallback through
`127.0.0.1:9443` and on the Node's own edge. A known asset comes from the rendered tree, an unknown
ordinary path returns the site's branded `404` page, and a malformed ClientHello may be closed
without any HTTP answer at all.

- **No management content on that path.** On the Node's primary listener `/api/` — management and
  subscription paths alike — is refused before the static handler, and the cover site listener declares no
  Panel, API or subscription location at all. An unauthenticated probe never reads control data,
  however it names the host.
- **Unknown, absent or mismatched names fall back, they do not escalate.** An SNI the stream map does
  not list, an absent SNI and a request whose `Host` differs from the presented SNI end in cover or in
  a closed connection, never in Panel content.
- **The fallback listeners are not public.** `9443` and the cover site are reachable on loopback only; do
  not open them at the provider or in the host firewall, and do not read the cover site's
  availability as evidence that the Panel is healthy.

### Certificate names and who owns them

Each role issues only the names it owns and serves them from the lineage it selected:

| Role | Names in its lineages | Never included |
| --- | --- | --- |
| Panel server | `panel_domain`, the REALITY name, optional Vision; the selected cover domain and `www` only when this server owns them | Names of another server |
| Node | Its entry name, its REALITY name, optional Vision | The Panel server's Cover domain, `www` or REALITY name |

An existing certificate is adopted only when it covers the intended name, names the expected issuing
directory and is still valid; the listener is then rendered from the live path that lineage actually
uses, not from an assumed directory name. Wrong SANs, an expired leaf, a key that does not match or a
name the host does not own are refused before activation, and after activation the served certificate
is read back from the client side. A same-zone Node renews only its own lineages; the Panel server's pair
is never touched by a Node step.

### Renewal and what a successful install proves

Renewal is HTTP-01 through the port 80 vhost, so that vhost is production state: it serves
`/.well-known/acme-challenge/` for every name this host owns, redirects other requests on those names
to their HTTPS endpoint and refuses every other host. Once the production configuration is live, the
installer runs `certbot renew --dry-run --cert-name <lineage>` for each lineage the run owns, through
NGINX and the recorded authenticator, before it reports success; a dry run that fails fails the step.
Later renewals come from `certbot.timer`, and the deploy hook
`/etc/letsencrypt/renewal-hooks/deploy/gowave-nginx.sh` runs `nginx -t` and reloads only when the
configuration validates.

Do not reinstall to investigate a renewal failure: the remaining CA budget cannot be queried, so read
the Certbot logs, the renewal configuration and the port 80 path first.

<a id="installation"></a>
## 6. Installation

### Interactive path (recommended)

**Execution host:** the VPS that will run the Panel, not your laptop and not the future Node.
**Prerequisites:** the checklist and DNS/port plan above. This procedure installs packages and changes
host services/firewall; do not run it merely to inspect the menu on an unrelated production server.

Obtain the **installation package**: `gowave-auto.sh` needs its sibling modules and assets,
so downloading that script alone is insufficient. The verified package includes those dependencies,
but not tests, development tools or Git history. The root-first block below is the same as Quick start:

```bash
(
  set -e
  apt-get update && apt-get install -y python3 curl ca-certificates util-linux
  installer=$(mktemp)
  trap 'rm -f -- "$installer"' EXIT
  curl --fail --show-error --location --proto '=https' --proto-redir '=https' \
    https://github.com/satanmaker/gowave-auto-nginx/releases/download/v0.4.2/install.sh \
    --output "$installer"
  bash "$installer"
)
```

1. Select English or Russian, then the deployment action. An argument-less `install` on a terminal
   also starts the setup wizard.
2. Choose topology. For production isolation, choose **Panel-only** and request remote nodes; for
   evaluation, All-in-One gives one local traffic node.
3. Enter Panel/REALITY domains, the protocol pack (2/4 ask for Vision), ACME email and optional Vision
   where a traffic node exists. Give each node a unique name: any non-blank text up to 64
   characters without control characters, spaces included. The wizard trims names, rejects blanks
   and case-insensitive duplicates, and asks country confirmation for labels when applicable.
4. Enter remote node cards and prepare their SSH access. The temporary password/key flow is described
   in [Remote nodes](#remote-nodes); verify fingerprints through an independent trusted channel.
5. Review **every host, domain, topology, name and certificate count**. Edit the relevant card if wrong.
   Start rechecks DNS and the budget. Cancel at plan review changes no server.
6. Confirm deployment and keep the terminal open. Package/download/ACME/provisioning steps can take
   time; a Panel-installed banner can precede remote node onboarding. Wait for the final summary.

**Expected result:** a reachable HTTPS Panel, a first-login summary naming the full prefixed Panel
URL and menu item `i`, a versioned initial login note (`/root/gowave-credentials.txt`) plus separate
service credentials (`/var/lib/gowave-auto-nginx/credentials.env`), and an onboarding result for each
planned Node. A verified registration means the Panel returned the expected node identity; it is not
proof that a client can carry traffic. Follow the next section before declaring deployment done.

**On failure:** preserve the named stage and sanitized diagnostics. Do not erase the host or repeatedly
reinstall. A Panel can be installed while one Node fails; retain successful components and use the
selective retry route. A critical/incomplete rollback message requires inspection of the recovery
journal before another mutation.

### Complete positional installations

Run these **alternative** examples on a prepared Panel VPS, not one after another. The positional path
asks nothing when every installation input is given; in a terminal the missing ones are prompted for
rather than the run being refused. Without a terminal, bare `install` prints usage and exits rather than
guessing a plan.

```bash
# Panel-only; add remote traffic nodes separately.
sudo ./gowave-auto.sh install --panel-only panel.example.com cdn.example.com admin@example.com

# All-in-One; local node name defaults to local-node.
sudo ./gowave-auto.sh install panel.example.com cdn.example.com admin@example.com

# All-in-One with an additional local TLS Vision domain.
sudo ./gowave-auto.sh install panel.example.com cdn.example.com admin@example.com vision.example.com
```

`--mode panel-only` is equivalent to `--panel-only`. Panel-only refuses the fourth Vision domain
because there is no local traffic plane. Do not use `install` as the normal Panel upgrade command.

<a id="first-connection"></a>
## 7. First login and first client connection

### Sign in privately

**Execution host:** inspect credentials on the Panel VPS; open the Panel from your own browser.
New installations store the full browser URL (including the random dashboard prefix), username and
initial password in `/root/gowave-credentials.txt`. Changing the password does not update this note.
Save the URL, username and current password in a password manager on your device, verify that you can
sign in, and only then delete the note from the VPS. The separate
`/var/lib/gowave-auto-nginx/credentials.env` holds the public API origin and independent management
and subscription tokens. Both files are root-only (**0600**). Never share the service file.

The primary way to view and remove the note is menu item `i` (**Panel login credentials**) in an
interactive root terminal on the Panel server. Before selection, the menu warns that viewing displays
the password on screen and saves it in any session recording. Item `i` writes directly to `/dev/tty`
and returns to the main menu on a single `Enter` or `0`. Inside `i`, option `1` deletes the verified
note only after explicit confirmation (default no); deleting it removes the ability to view the
initial password here, leaves the administrator password, `/var/lib/gowave-auto-nginx/credentials.env`,
Panel and Nodes untouched, and does not erase earlier copies or session recordings.

If you have already exited the menu and have a **new verified v1 note** after completed credential
separation, you can also view it manually in a private root session on the Panel server without `sudo`
(the command finishes on its own and leaves the output on screen):

```bash
cat /root/gowave-credentials.txt
```

Do **not** use `cat /root/gowave-credentials.txt` or delete `/root/gowave-credentials.txt` if the note
is missing, uses a legacy combined format (`ADMIN_USERNAME=` or `Admin Username:`), belongs to an
unfinished migration, or looks suspicious or modified. To migrate a legacy combined file, run
`sudo bash gowave-auto.sh recover --panel-access` on the Panel
server. Confirm the split. If the original password no longer works, enter the current credentials
in the terminal. The current password is not saved. A verified subscription token is retained;
replacing it requires separate consent and reconfiguring external integrations. After migration,
do not roll back to an installer that reads passwords from the note.

For management or subscription access failures, run the same command in a root terminal. It checks both
roles. Confirm replacement of the failed token and enter your current login and password. Update external
integrations after subscription token replacement. If the network fails, restore Panel connectivity and retry.
If retirement of a managed token was interrupted, repeat the command to reconcile it.

If issuance was interrupted, repeat the command. Review every matching entry in the Panel. Names
alone do not prove ownership. Remove only confirmed unused records manually. When in doubt, keep
them. Retry after reconciliation: issuing again requires no matches and your explicit consent.

Do not paste that file into tickets, chat, screenshots or logs. Open the saved Panel URL, verify the
browser's certificate and sign in using the saved credentials. Secure your admin account and store
recovery credentials privately. A browser certificate warning on a normal production deployment is a
reason to investigate DNS/issuance, not to disable verification globally.

### Check the initial user and available hosts

Provisioning creates/adopts `default-user`. A newly created user is `ACTIVE`, uses `NO_RESET` traffic
strategy and has expiry `2099-01-01T00:00:00.000Z`; this is bootstrap behavior, **not a recommended
access policy**. Review its limits, expiry and squad membership in the Panel, and create separate
users for distribution instead of sharing the bootstrap account.

A Panel-only install initially has no traffic squad/Hosts. Its first successful node registration
creates the managed squad and attaches an unassigned `default-user`; an already assigned user is not
silently reassigned. For other users, select the intended Internal Squad yourself in the Panel. If the
subscription says no hosts are available, first check that at least one node/Host exists and the user
is assigned to its squad.

### Retrieve and import the right subscription

On the Panel VPS, print the initial user's links in a **private** terminal:

```bash
sudo ./gowave-auto.sh user links
```

The command reads the stored initial `defaultUserShortUuid`. It is not a general username-to-user
lookup: if that stored ID exists, `user links <id>` still uses it. For another user, retrieve that
user's actual subscription URL from the Panel UI instead of assuming an argument changes the owner.
A subscription URL contains a bearer-like per-user identifier; treat the entire URL and its QR code
as a secret. Do not put real subscription URLs in shell arguments or public diagnostics.

| URL path after the Panel origin | Use |
| --- | --- |
| `/api/sub/<shortUuid>` | Base64 share links: subscription import in v2rayNG, NekoBox, Hiddify, v2rayN 6+ where supported |
| `/api/sub/<shortUuid>/v2ray-json` | Xray JSON configuration array: JSON/file import, **not** a v2rayNG subscription updater |
| `/api/sub/<shortUuid>/mihomo` | Mihomo/Meta YAML: applications such as Clash Verge Rev or FlClash with compatible cores |
| `/api/sub/<shortUuid>/clash` | Compact Clash YAML: compatible Clash/Clash Meta clients; supported transports still depend on the core |

Use `/v2ray-json` to import JSON into Xray 26.11.9 or 26.12.22. Without a format override, Panel 1.5.1 serves the same profiles at `/json`. Reserve `/json-old` for legacy clients: Xray 26.12.22 rejects nested VLESS `vnext` and Trojan `servers`. A Panel upgrade does not require a new personal link.

The Panel applies Host Mapper rules before flattening the fields. If `xray run -test` rejects a profile, match its name to the Host and check the rule's path and value type. For example, `settings.vnext.0.port` must set a number. Editing the downloaded JSON only hides the problem until the next subscription refresh.

In the application, add the appropriate subscription URL privately, update it, select one node/profile
and enable its proxy/VPN routing. **GoWave requires a non-empty `User-Agent` header.** Use a real client
or a diagnostic client with an explicit appropriate User-Agent; an empty header can cause refusal
regardless of TLS and authentication. Choosing YAML does not give an old Clash core XHTTP or modern
REALITY support. For GUI applications, inspect the actual embedded core rather than relying on the
application name alone.

### Client routing presets

The Panel seeds one generic `Default` subscription template per client type, so every user receives
the same routing. The installer offers a preset at review and applies it to those four `Default` rows
— `XRAY_JSON`, `MIHOMO`, `SINGBOX` and `STASH` — and leaves `CLASH` alone:

| Choice | What changes |
| --- | --- |
| 1 — leave the templates alone (default) | Nothing; the Panel's own templates keep serving |
| 2 — full tunnel | Mihomo only: all traffic through the exit node; the other three families keep their templates |
| 3 — RU split | All four families — Xray JSON, Mihomo, sing-box and Stash: RU domains direct, everything else through the exit |

The bodies come from the [legiz-ru](https://github.com/remnawave/templates) collection on its `main`
branch, fetched at install time at your request: nothing is vendored, nothing is redistributed, and
the installer records the SHA-256 of exactly what it applied in `/var/lib/gowave-auto-nginx/state.json`
and in the install evidence. There is no pinned digest, because the upstream rules grow daily — a
changed file is applied and its digest recorded, not refused.

Two caveats travel with the choice. **The split's Xray JSON is a list of complete configurations**, so a
client imports it as a configuration rather than adding it as a subscription link; the ordinary share
links of every profile are unchanged by any preset. The Xray template carries explicit domains and no
geosite or geoip lists, so a client needs no geodata files beside the binary. **sing-box needs 1.14.6
or newer**: the split template uses remote SRS rule sets, and the acceptance matrix loads the served
body with that pinned binary rather than only parsing it.

A preset is applied after the Panel answered a login and before the completion summary. A body that
fails its contract stops the step before the first write, and a write that fails restores the rows
already changed, so a failed apply leaves the Panel's templates as it found them. The status command
prints the recorded preset and one line per changed template:

```bash
sudo ./gowave-auto.sh status
```

### Verify an actual connection

**Execution host:** your client device, on the network where you will use it.

1. Refresh the subscription and confirm expected node/profile labels, addresses and port 443.
2. Select one profile and load an HTTPS site you trust through the enabled client. Compare the observed
   public egress with the selected Node's expected outbound route, not the Panel's location.
3. Review the client's handshake/connection log and the Panel's node/user traffic indications. Repeat
   for the other profiles you intend to use and for each node, including optional Vision separately.
4. Confirm that disabling the client changes the route as expected. Do not publish raw client configs,
   subscription bodies, keys or user identifiers while diagnosing a failure.

A successful subscription download proves delivery/format only; a parser check proves syntax only;
`health` proves local listeners only. Actual proxied HTTPS traffic is the next required check. If import
works but traffic does not, use the [troubleshooting table](#troubleshooting) rather than regenerating
keys or reinstalling immediately.

<a id="remote-nodes"></a>
## 8. Remote nodes

### Interactive temporary access

**Execution host:** the Panel VPS, in its repository checkout. Start the menu and choose
**Connect a remote server as a node to the existing Panel**. This is not an instruction to install a
second Panel on the Node. The flow detects the Panel this host runs, verifies its API over the
loopback before collecting Node credentials, and refuses when no Panel is installed here: there is
no second Panel to name, and one installer manages one Panel.

Before onboarding, prepare the Node's supported OS, unique domains, DNS, SSH/root access and provider
firewall rules. Through the provider console or another **already trusted** Node session, obtain
its Ed25519 host-key fingerprint:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256
```

Run that command **on the Node**. Compare its `SHA256:...` value with the wizard's scanned fingerprint
and type the full value when requested. A key obtained by scanning the same untrusted connection is
not independent verification. Stop on mismatch; do not disable host-key checks.

The wizard authorizes a temporary key using the SSH password, runs onboarding, then revokes that
specific `authorized_keys` entry on success **and** failure. A Node systemd timer removes it within
**two hours** if normal cleanup is interrupted; normal cleanup also disables/deletes that timer.
The password is read once and is not put in argv. This is temporary automation access, not a change
to your permanent SSH administration policy.

For unattended bootstrap inputs, `GOWAVE_SSH_FINGERPRINT` must contain the independently verified
fingerprint, and `GOWAVE_SSH_PASSWORD_FILE` must name a password file with mode **0600** (`0644` is
refused). Create/transfer it privately, never pass a password literal in argv, and remove it securely
when finished. These are bootstrap inputs; they do **not** turn bare positional `node add` into a
password-authentication command.

### Positional onboarding with existing SSH access

**Execution host:** the Panel VPS. Positional `node add` uses existing key-only SSH access and strict
host-key verification. Ensure the root execution context has the correct trusted known-host entry and
usable key/agent before running it. The remote payload needs root privileges; merely naming an
unprivileged SSH user is not a privilege-elevation mechanism.

```bash
sudo ./gowave-auto.sh node add node-1 203.0.113.20 node1.example.net cdn1.example.net

# Alternative: a Node with its own optional TLS Vision endpoint.
sudo ./gowave-auto.sh node add --vision-domain vision1.example.net \
  node-1 203.0.113.20 node1.example.net cdn1.example.net root 22
```

Without `--protocol-pack`, a new Node receives pack 1, or pack 2 with `--vision-domain`; adding an
existing Node or repeating an install keeps the active profile's pack and does not add Hysteria2 to a
legacy Node that has none. The interactive add-node action asks the same protocol-pack screen.

The two commands describe alternatives for the same Node, not a batch to run blindly. Panel API
credentials and the Node secret are obtained locally; no secret is a positional input. Remote variables
and secrets are serialized over SSH stdin to `bash -s`, not included in the remote command line.

### Read the final result and retry only the failed node

- **Registered and verified in the Panel:** successful onboarding plus local authenticated `/api/nodes`
  readback matching name, address, port and the Panel's own UUID. Still verify client traffic.
- **Registered; a Panel on another host cannot confirm it from here:** onboarding returned success, but
  authoritative local readback was unavailable. Check that Panel yourself; do not call it verified.
- **Failed:** the result identifies a stage/reason (SSH scan/fingerprint, authorization, provisioning,
  cleanup or Panel verification). A missing/wrong Panel registration is not reported as success.

A failed Node does not require deleting the installed Panel or verified nodes. The wizard offers
individual failed nodes for retry; fix that node's cause, confirm its identity again, and retry it or
use the menu's add-node action later. Do not retry an unverified remote result as if it were a proven
failure: first inspect the actual Panel to avoid conflicting registrations. `node list` shows stored
state; also check the live Panel inventory and the Node's service/logs.

<a id="progress-stages"></a>
## Progress stages, budgets and recovery actions

The wizard and onboarding flow report safe, allowlisted stages with finite budgets. Stages are
machine-readable markers on stderr; raw credential-bearing output is never used as progress. When
no controlling terminal exists, safe events go to the documented event sink instead of `/dev/null`.

### Stage catalog and budgets (onboarding SSH path)

| Stage | Budget | Description | Recovery on timeout/failure |
| --- | --- | --- | --- |
| `prepare_key` | 2 min | Generate temporary Ed25519 key for bootstrap | Retry; key is disposable |
| `resolve_ip` | 2 min | DNS resolve Node address | Fix DNS; retry |
| `reachability` | 5 min | Confirm the resolved address answers on the SSH port | Check firewall/route; retry |
| `scan` | 2 min | Read Node SSH host public key | Verify network/DNS; retry |
| `fingerprint` | 1 min | Compute SHA256 fingerprint | Retry; local operation |
| `confirm_fingerprint` | 5 min | Wait for operator fingerprint confirmation | Operator action required |
| `pin_host_key` | 1 min | Pin confirmed host key to known_hosts | Retry; local operation |
| `prepare_password` | 3 min | Read SSH password for key authorization | Provide password file 0600 |
| `authorise` | 3 min | Authorize temporary key on Node | Verify password/key; retry |
| `start_agent` | 2 min | Load key into SSH agent | Retry; local operation |
| `country` | 3 min | Collect country entry for GeoIP | Operator input required |
| `name` | no budget | Collect the display name when the plan has none | Operator input required |
| `machine_binding` | no budget | Record the onboarded machine identity in the checkpoint | Retry; an unreadable identity stays unverified |
| `registration` | 2 min | Register Node in Panel API | Check Panel health; retry |
| `add_node` | 3 min | Panel node provisioning call | Verify Panel API; retry |
| `deployment` | 60 min | Full SSH payload deployment | Check network; node logs; budget notice |
| `hardening` | 10 min | Prerequisites, firewall, Fail2ban, DoT, sysctl | Check target logs; retry |
| `acme` | 15 min | Certificates and NGINX configuration | Check DNS/port 80; Certbot logs |
| `verification` | 5 min | Service checks and security readback | Check service status; SSH access |
| `revoke` | 2 min | Revoke temporary key on Node | Automatic; timer cleanup ≤ 2 h |
| `stop_agent` | 1 min | Unload temporary key from agent | Automatic |

A stage absent from the budget map (`name`, `machine_binding`) has no timeout; every stage listed above
is bounded.

### Multi-node onboarding progress display

During the 60-minute `deployment` stage the wizard prints heartbeat notices:
```
Still waiting for node-1 (stage: hardening).
```
The notice shows the last reported stage. A timeout notice appears when a stage exceeds its budget:
```
Stage hardening on node-1 exceeded its budget: 720 seconds elapsed (budget: 10 minutes).
```

### Wizard exit codes

| Code | Meaning | Action |
| --- | --- | --- |
| `0` | All requested components confirmed | Proceed to traffic verification |
| `1` | Panel failed or pre-deployment check blocked | Inspect Panel logs; do not retry Nodes |
| `2` | Panel ready but ≥1 Node failed/unconfirmed | Inspect per-Node result; retry only failed nodes |

### Recovery actions by failed stage

| Failed stage | Evidence to collect | Recovery action |
| --- | --- | --- |
| SSH scan/fingerprint | Provider console key, network reachability | Fix network/DNS; confirm key independently |
| Authorization | Password file 0600, key/agent in root context | Correct credentials; retry |
| Country entry | Operator input | Re-enter country; plan preserved |
| Panel registration | Panel API health, `/api/nodes` | Fix Panel; retry node |
| Provisioning/deployment | Node service logs, SSH session log | Fix cause; retry failed node |
| ACME | DNS A/AAAA, port 80, Certbot journal | Fix reachability/CA error; retry |
| Verification | `systemctl status`, security report JSON | Fix service/control; retry verification |
| Cleanup/revoke | Node `authorized_keys`, timer status | Timer auto-cleans ≤ 2 h; verify |

### Important distinctions

- **Registration ≠ data-plane verification:** A Node reported "registered and verified in the Panel"
  means the Panel API accepted the registration and local readback matched. You must still verify
  actual client traffic through the Node's port 443.
- **Security report freshness:** The security report is valid for 300 seconds by default. Future or
  older reports are rejected for readiness checks.
- **Partial completion:** Exit code 2 means the Panel is ready. Inspect the per-Node result before
  retrying; an existing registration with unfinished cleanup is not a reason to register again.
- **Draft preservation:** The wizard saves accepted answers to
  `/var/lib/gowave-auto-nginx/deployment/active.json` and keys that file to the installer's own
  content — a digest over `gowave-auto.sh` and `modules/`, not the git commit — so a plan survives
  commits that change only documentation or tests. A draft written by a different installer is not
  refused: the wizard names the file and both identities and offers three answers — **continue that
  plan** (adopting its identity for this run), **start a new plan** (the saved file is removed; the
  deployment it described is not touched), or **leave the file and return to the menu**. Abandoning
  a draft never uninstalls components.

### Pinned Xray core

Local and remote node installations stage the digest-verified **Xray 26.12.22** core at
`<install_dir>/rw-core` **before** running the upstream installer. With the default pin, that installer
need not query `api.github.com` to discover/download a missing core. This is a narrow node-install
property, not a promise that every Panel download, update or lifecycle command avoids GitHub's API.

- An unavailable or unverifiable pinned artifact stops installation and names the artifact/version;
  there is no silent fallback. `XRAY_SERVER_VERSION=latest` explicitly opts out and lets the upstream
  installer choose/fetch the core, restoring its network/API behavior and losing pinned reproducibility.
- On a host without an earlier managed stock core, `gowave-node core reset` answers
  `no managed stock core is available`: staging `rw-core` does not manufacture a `.stock` backup.
- The Node's own release archive and missing `geoip.dat`/`geosite.dat` are still downloaded from
  `github.com`. Core pinning skips neither; these direct downloads themselves do not consume GitHub
  API quota. It also does not remove existing geodata.

<a id="operations"></a>
## 9. Day-to-day operations and recovery

Unless noted otherwise, run these commands **on the Panel VPS from the complete repository**. Retain
a compatible checkout for installed helpers and take an off-host backup before maintenance. Do not
start concurrent mutations on the same deployment.

### Status, health and node inventory

```bash
sudo ./gowave-auto.sh status
sudo ./gowave-auto.sh health
sudo ./gowave-auto.sh node list
sudo ./gowave-auto.sh routing status
sudo ./gowave-auto.sh dns status
sudo ./gowave-auto.sh cascade status
```

Targeted component updates (without redeploying the Panel or other nodes):

```bash
sudo ./gowave-auto.sh nginx update panel [--yes]
sudo ./gowave-auto.sh nginx update <node-uuid> [--yes]
sudo ./gowave-auto.sh xray update <node-uuid> [--yes]
```

Interactive maintenance menu also exposes **Update NGINX** (`n`) and **Update Xray** (`x`). Without a terminal, `--yes` is required (otherwise exit code `2`). Existing unresolved recovery journals block further mutations until reconciled; NGINX switch failures preserve the serving instance and restore compatible configuration without automatic package downgrade.

`status` prints services, selected listeners and certificate expiry. In Panel-only mode an absent local
Node is expected. `health` checks the local Panel HTTP listener (with a root-page fallback) and reports
UNHEALTHY when a node-mode host's Node listener is silent; **HEALTHY is not a public TLS, Node,
subscription or traffic test**.
`node list` prints stored node state, not an independent live traffic measurement. `routing status`
inspects the node-level geographic whitelist preset and custom routing rules documented in
[`docs/SERVER_ROUTING.md`](docs/SERVER_ROUTING.md). `dns status` and `dns check` inspect and verify
per-node Xray built-in DoH resolution (managed via `gowave-auto.sh dns set` or interactive menu option
`d`, independent of host OS DoT, client subscriptions, and server routing; failing DoH groups stay
isolated without falling back to another group or OS DNS, and literal IP requests already resolved on
the client device are not rewritten). `cascade status` inspects active Entry-to-Exit
Cascade tunnels and retired route marks without modifying Panel or node state. Combine these with
the Panel UI and a real client connection after every meaningful change.

### Choose Cascade access for an Entry node

The Setup Wizard and the `cascade` → `add` menu ask about shared access **separately** from
subscription contents and the recipient. Review all affected routes, including direct access,
before confirming each new Exit. Check the mode with `sudo ./gowave-auto.sh cascade status`.

- **Protected (`protected`, default):** choose this if users need different route permissions.
  After editing users or groups in the Panel, run `sudo ./gowave-auto.sh cascade reapply <cascade-id> --yes`
  to rebuild the Entry profile. Until then, a saved record may still work and a new one may not.
- **Shared (`shared`):** every client admitted to the same Inbound can use **all its active routes**,
  including direct access through the Entry node and every new Exit, even with `cascade-only`.
  Manage users and groups in the Panel without `cascade reapply`, the installer or an extra service.
  A group determines which Host records appear in the subscription and which Inbounds the client can use.

**Hiding a Host does not revoke a shared route.** For example, removing the RU → NL group can hide
NL from the next subscription, but the saved NL record still works if RU → DE grants the same Inbound.
Remove the user's last grant to that Inbound to block new connections once the node applies the change.
This does not guarantee that an open QUIC session ends immediately. Removing the Cascade itself retires
its route for everyone.

On the command line, pass `--shared-access` on **each** `cascade add` for a shared Entry node.
Neither `--yes` nor a previous choice implies consent. `--no-recipients` assigns no group, but does
not restrict clients already admitted to a shared Inbound. Without `--shared-access` the request is
protected. Mixing modes on one Entry node is refused. Upgrades and restores keep existing protected
installations protected. The installer does not take over Cascades created manually in the Panel.

What a Cascade offers follows the Entry node's protocol pack: REALITY, XHTTP and Hysteria2 in every pack, TLS Vision in packs 2/4, and WebSocket plus Trojan gRPC in packs 3/4. Trojan gRPC is direct only and never joins a Cascade. The Trunk uses only VLESS REALITY Vision over TCP/443. Clients keep TCP/443 and UDP/443; no extra public IP, domain, SNI or port is needed. Three direct nodes (RU, NL, DE) and two Cascades (RU → NL, RU → DE) give up to 28 records in each format (Xray JSON and Mihomo YAML), under one account, subscription and quota (fewer with packs 1–2).

### Repair a v0.4.0 Cascade without `default-user` access

A Cascade created by an installer v0.4.0 wizard can have published Hosts and a Trunk outbound but
no allow rule for `default-user`: `compiled_member_ids` is empty and `cascade status` reports
`no-access` (or `DRIFT` after a later group change). Repair it in place without recreating the
Cascade or changing its route label:

1. Snapshot the Panel and `/var/lib/gowave-auto-nginx/state.json` first.
2. In the Panel, open `default-user` and add only the Cascade client group
   `GoWave Cascade Squad (<cascade-id>)`, keeping every existing group and direct Host access.
   Never add the user to the Trunk service group `GoWave Cascade Trunk Squad (<exit-name>)`.
3. Confirm the membership with `sudo ./gowave-auto.sh cascade status <cascade-id>`, then rebuild
   the Entry profile: `sudo ./gowave-auto.sh cascade reapply <cascade-id> --yes`. `reapply` applies
   the confirmed membership and does not grant groups on its own.
4. Verify with a real client that the Cascade subscription record connects and the direct record
   still works. If verification fails, restore the recorded memberships, profiles and state from
   the snapshot; do not report the recovery as successful before the traffic check.

### Automatic fresh-Cascade probe

When there is an active recipient, both the Setup Wizard and `gowave-auto.sh cascade add` verify
the route with a real client before committing the Cascade. In the default automatic mode the
probe needs no manually supplied binaries, receiver, or `GOWAVE_PROBE_*` variables.

- `cascade add` requires an explicit recipient decision: exactly one of `--default-user-id <id>`,
  `--squad <name|uuid>` or `--no-recipients`. A bare call exits with code 2 before touching the
  Panel. `--squad` refuses a Trunk service squad (`GoWave Cascade Trunk Squad (<exit-name>)`) and
  deterministically probes the active participant with a non-empty `shortUuid` and the lowest
  numeric Panel id. `--no-recipients` (or a squad without such participants) skips the client
  binary, recipient and traffic probe while still checking `/computed-config` convergence.
- On installs with planned or active Cascades, `default-user` (when not in `Default MVP Squad`)
  receives standalone nodes through per-node `Direct: <node-name>` groups instead of the broad
  MVP squad. The group is added additively to the node's direct Host records next to
  `Default MVP Squad`; `cascade add` removes `default-user` from `Direct:` groups of its Entry and
  Exit nodes with a journal entry, `cascade remove` restores them when the last Cascade is gone,
  and `node remove`/`node rollback` clean the removed node's `Direct:` group. Installations without
  Cascades keep the single `Default MVP Squad` unchanged.
- The interactive `cascade` menu lists registered nodes, uses the same numbered connection-set
  choice as the setup wizard, offers `default-user` access with `[Y/n]` (default yes) and, on
  refusal, a numbered list of client internal squads with Trunk service squads filtered out. It
  prints the final recipient. Both the menu and the installation summary remind operators to run
  `gowave-auto.sh cascade reapply` after manual Panel edits only for protected Entry nodes. For
  shared access they explain that no rebuild is needed and hiding a record does not revoke access.
- The pinned `Xray 26.12.22` client is staged automatically into
  `/opt/gowave-auto-nginx-probe/xray`. If the binary is absent or its SHA-256 differs, the probe
  copies `/usr/local/bin/rw-core` or `/opt/gowave-node/rw-core` when the checksum matches, or
  downloads the pinned release archive from GitHub or from the base URL in
  `GOWAVE_PROBE_RELEASE_MIRROR`. Archive SHA-256, executable SHA-256 and `xray version` are verified
  before an atomic `fsync` + rename install. `GOWAVE_PROBE_XRAY_BIN` overrides staging explicitly
  in either mode. `Mihomo` is verified only when `GOWAVE_PROBE_MIHOMO_BIN` is explicitly set.
- Network prerequisites: outbound HTTPS to GitHub release assets or `GOWAVE_PROBE_RELEASE_MIRROR`;
  HTTPS to the public IP echo services in `GOWAVE_IP_ECHO_URLS` (defaults
  `https://1.1.1.1/cdn-cgi/trace`, `https://api.ipify.org?format=json`,
  `https://checkip.amazonaws.com`, `https://ifconfig.me/ip`); and UDP/443 to the STUN endpoints in
  `GOWAVE_UDP_PROBE_ENDPOINTS` (defaults `stun.cloudflare.com:443`, `stun.nextcloud.com:443`,
  `stun.sipgate.net:443`). `GOWAVE_TLS_CA_FILE` (or `GOWAVE_PROBE_CA_FILE`) adds a private CA to
  the system roots for install-time egress measurement, archive download, subscription and echo
  requests.
- During installation the node measures its outbound IPv4 through `GOWAVE_IP_ECHO_URLS` (bounded to
  3 s connect / 5 s request per service) and records `localEgressIp` for the local node or
  `nodes[i].egressIp` for a remote node reported through the `GOWAVE_NODE_RESULT` marker. A failed
  lookup warns and never aborts the node installation. The probe resolves the expected egress of a
  side in this order: recorded `egressIp`/`localEgressIp` in `state.json`, a direct measurement for
  the local node, then the public address of `address`/`nodeDomain` (Exit also accepts
  `exit_dial_address`). Only a globally routable IPv4 is accepted; private, loopback, CGNAT and
  documentation addresses are rejected, and a missing acceptable address makes the probe unavailable
  before any Panel mutation, naming the side.
- Automatic mode forces IPv4 through SOCKS5, pins the first HTTPS echo service that answers for a
  record, and retries a mismatched observed address within a 45-second readiness window; budget
  exhaustion is a probe-unavailable result. HY2 records must also answer a STUN Binding Request
  over SOCKS5 `UDP ASSOCIATE` on UDP/443 with the expected `XOR-MAPPED-ADDRESS`; a TCP answer
  without the marked UDP delivery when the STUN endpoint is available is a route failure, while an
  unreachable UDP probe infrastructure is a probe-unavailable result. Positive delivery must be
  accompanied by an increase in the Trunk service user's `userTraffic.usedTrafficBytes` read from
  the Panel API; the negative label check treats any delivered response, even from a different
  `source_ip`, as a route failure. Direct Host records and computed profiles are checked separately.
  The negative probe uses an unknown label or, only in protected mode, another Cascade's label
  that the user is not permitted to use. A hidden active route is valid on a shared Inbound.
- Explicit overrides remain available. Set both `GOWAVE_PROBE_RECEIVER_HOST` (a non-loopback
  controlled receiver, not the entry dial name) and `GOWAVE_PROBE_EXPECTED_EGRESS`; setting only one
  of them is refused before mutation. `GOWAVE_PROBE_RECEIVER_TCP_PORT`/`GOWAVE_PROBE_RECEIVER_UDP_PORT`
  override the receiver ports (default 443). Its TCP endpoint answers `GET /gowave-probe/<nonce>`
  with JSON carrying `path` and `source_ip`; its UDP endpoint echoes a marked payload as JSON with
  `marker` and `source_ip` (`tests/fixtures/echo_server.py` implements this contract). The receiver
  must be reachable from the Panel host and allow both node egress addresses. `GOWAVE_PROBE_EXPECTED_EGRESS`
  accepts a scalar exit address or a JSON object mapping node identifiers to observed addresses;
  keys match the Entry node by UUID, name, address or domain and the Exit node by UUID, name,
  address, domain or `exit_dial_address`. A scalar or exit-only object is valid only when
  `direct_entry == false`; with direct Entry a missing Entry key or empty value makes the probe
  unavailable before any mutation and names the Entry side. For a local Entry use its name, UUID or
  domain, not `127.0.0.1`. `GOWAVE_PROBE_PANEL_URL` overrides the subscription base
  `https://<panelDomain>`.
- Every request is bounded to 5 seconds with at most two attempts and 300 seconds for the whole
  check; a wrong path, a record from the wrong side, an empty selected direct side or a delivered
  negative label is a route failure, while a missing client, malformed subscription, incomplete
  override pair, private fallback address, unreachable receiver or absent Trunk counter is a
  probe-unavailable result. In both cases the wizard does not declare the Cascade working: a started
  `cascade add` is compensated from its journal, and `cascade status` reports `unknown` rather than
  `in-sync` when membership cannot be confirmed.
- After fixing the environment for a saved plan, rerun the same `gowave-auto.sh install` or
  `gowave-auto.sh cascade add` command. Failed preflight leaves the Panel, profiles, Hosts and
  `state.json` unchanged; existing nodes remain installed and retired route labels only shift the
  next label.

### Panel releases versus channels

Use the **Panel's own update interface** for Panel release upgrades. This installer provisions
`gowave-update.path` watching `/run/gowave/update-request` and a root `gowave-update.service` helper.
Do not hand-create update-request files as a normal update interface, and do not assume an updater
button's return means the new release is live: read the helper log, actual running version, Panel health,
public HTTPS and a subscription/client connection afterward.

A channel operation is different: it snapshots local state, changes `GOWAVE_CHANNEL` and restarts/checks
the Panel. It does **not** itself download a new release binary or upgrade every Node.

```bash
sudo ./gowave-auto.sh channel dev
```

The default channel is `stable`. A return from `dev` to `stable` may encounter irreversible schema
migrations. The current CLI implementation requires the literal second argument `true` to acknowledge
that risk: `channel stable true`. Despite the diagnostic saying `--force`, `--force` is **not** the
accepted confirmation value in this implementation. Do not infer a schema downgrade from a successful
channel switch. Preserve a tested pre-dev backup and compatible binaries before attempting a return.

### Change the Panel host's domains

**Prerequisites:** new unique DNS names already reach this Panel VPS; port 80/443 and certificate budget
are available. Schedule disruption and back up first.

```bash
sudo ./gowave-auto.sh domain-change panel-new.example.com cover-new.example.com
```

This obtains certificates, rewrites this host's NGINX/Panel environment and restarts/verifies the Panel
with snapshot-based rollback on handled failures. It is **not a cluster-wide domain migration**: do
not assume it updates remote Node DNS, all stored API Host records, optional Vision endpoints,
previously distributed subscription URLs or client caches. Inspect live records and reissue/reimport
links as needed. Keep old DNS available until external HTTPS and client verification succeed. If rollback
is reported incomplete, retain the journal/snapshot and investigate before changing DNS again.

### Replace an existing deployment (explicit migration)

An install, or a `node reapply`, that finds a managed deployment already on the host does not
overwrite it silently. The installer inspects the recorded identity and what the host actually serves,
prints the preview of the identity it would adopt — the Node's primary and REALITY routes, the
vhosts and the lineages — and waits for you. Nothing mutates before that confirmation.

- At a terminal the confirmation is the prompt's answer; in automation it is
  `GOWAVE_MIGRATE_EXISTING=yes` in the environment of the same command. Declining leaves the host
  exactly as it was, and a run with no terminal to ask on exits non-zero instead of guessing.
- A Node re-provision is refused for the same reason and names the command to rerun, so an
  unattended `node reapply` cannot rewrite an edge nobody confirmed.
- Registration, the node UUID, its profile and the Panel's Host records are reused; a migration does
  not create a second node for the same host.
- The confirmed run keeps the transaction that owns it: the ACME snapshot, the before-image and the
  recovery journal. A step that fails restores the previous routes, vhosts and certificate references
  rather than leaving half of the new identity live, and a rollback it reports as incomplete keeps its
  journal for you to inspect instead of being retried blindly.

To apply the Panel service policy to an existing installation, start a new install run with the
existing deployment settings and confirm migration if prompted. Plan for a Panel restart if its
startup inputs or running policy change. Repairing only the SQLite file permissions does not
require a restart. Resuming an interrupted draft checks policy without restarting the Panel;
if that check fails, the draft is left in place for you to inspect.

### Backup, verify and restore

**Execution host:** the host whose state is being saved/restored. Panel backups are not full disk images
and do not back up every Node. Format v1 Panel archives contain a SQLite Online Backup, Panel `.env`,
managed NGINX snippets, state and the included Let's Encrypt archive/live/renewal tree. Node archives
contain the Node's mandatory `.env` plus optional installed `geosite.dat`, `geoip.dat`, and
verified `geodata-manifest.json` (never node binaries or the full Panel database; legacy `.env`-only
archives remain valid). Keep the repository, compatible upstream releases and a host/DNS inventory
available for rebuilding services.

Format v1 excludes the login note and `credentials.env`. Restore neither replaces nor creates them.
On the original host check both paths and the separate management and subscription access results.
On a clean compatible host or if access fails, run `sudo bash gowave-auto.sh recover --panel-access`
with the restored Panel's current administrator login. Update integrations after replacing a subscription token.
Restoring an old database can reactivate revoked tokens. Review the warnings and check the Panel for prior
revocations, including those not recorded locally. A successful restore does not imply access is ready.

Panel restore preflight validates SQLite schema compatibility via column introspection
(`config_profiles`, `nodes`), reconciles the archived DB against archived `state.json` (or preserved
live `state.json` if omitted), and checks local `.dat` categories only for an All-in-One local Node
without requiring remote node `.dat` files on the Panel host or opening hidden SSH. Node restore
restores `.env` and any included `.dat`/manifest atomically (requiring a non-empty `SECRET_KEY`,
accepting legacy v1 and v2 manifests with matching saved-byte hashes and prefixed Xray updates with
`release: null`, refusing an inconsistent snapshot without publishing an archive, preserving existing
`.dat` for legacy archives, restoring the previous presence of `.env`/state/geodata on rollback or
`INT`/`TERM`/`HUP`, and never re-enabling a disabled refresh timer). See
[`docs/SERVER_ROUTING.md`](docs/SERVER_ROUTING.md#8-backup-and-restore-format-v1) for the full scope rules.

The manifest describes the SQLite snapshot inside the archive. Restore publishes the live
Panel database as `0600 gowave:gowave` before startup, including when restoring an older v1 archive.

**Archives are unencrypted and secret-bearing**, including credentials/database/private TLS material.
They are published mode **0600**; permissions are not encryption. Encrypt and store an off-host copy
using your own trusted backup process. Do not upload one as a troubleshooting attachment.

```bash
# On the Panel VPS: save to an explicit protected location.
sudo ./gowave-auto.sh backup /var/backups/gowave/panel-before-maintenance.tar.gz
sudo ./assets/backup/gowave-backup.sh verify /var/backups/gowave/panel-before-maintenance.tar.gz panel

# On a Node, from a complete checkout: separate credential backup.
sudo ./assets/backup/gowave-backup.sh backup --type node /var/backups/gowave/node-before-maintenance.tar.gz
sudo ./assets/backup/gowave-backup.sh verify /var/backups/gowave/node-before-maintenance.tar.gz node
```

Without an explicit output, the default store is `/var/backups/gowave` with timestamped archive names.
The validator checks Format v1/type, paths, allowed members, metadata, hashes, symlinks and size/member
limits before application. A successful `verify`/`inspect` validates the archive contract; it is **not**
a successful restore rehearsal or evidence that external DNS/clients will work.

Restore overwrites covered state and can stop/restart services. Use a maintenance window, keep a
separate copy of the current state, and rehearse on a disposable compatible host first. Existing service
binaries, units and host prerequisites still matter; restoring an archive alone is not bare-metal
provisioning. Only after making that decision, on the target host:

```bash
# Panel restore (overwrites covered Panel state).
sudo ./gowave-auto.sh restore /var/backups/gowave/panel-before-maintenance.tar.gz

# Node restore (overwrites covered Node credentials).
sudo ./assets/backup/gowave-backup.sh restore /var/backups/gowave/node-before-maintenance.tar.gz --type node
```

Afterward inspect services, served certificates, Panel data, node identity, subscriptions and actual
traffic. A failed restore can attempt compensating rollback and retain recovery state; do not delete
the journal to suppress its warning. A backup taken after damage is not a substitute for a known-good
pre-change backup.

### Recovery and uninstall boundaries

Recovery services use `/var/lib/gowave-auto-nginx/recovery/journal.json` and retained snapshots to
recover interrupted **covered** file/provision operations. Preserve them and inspect the failing phase,
logs and both Panel/Node state before manual recovery. The `recover --boot-files` and
`recover --boot-provision` forms are boot/service repair entrypoints, not a generic user-facing
“repair everything” command. A bare `recover` performs no repair.

**Uninstall is disruptive**, even though it deliberately preserves data:

```bash
sudo ./gowave-auto.sh uninstall
```

The prompt requires `YES`; `uninstall --yes`/`-y` bypasses that confirmation. It stops/removes managed
services and NGINX configuration, so the Panel and local traffic can become unavailable. It preserves
application data, node binaries, backups, state and webroots for manual review; it is not a clean-room
factory reset, a restoration of all pre-install hardening, or remote-Node removal. Inspect preserved
contents and keep backups before deleting anything yourself. `gowave-cleanup.sh` is a separate,
aggressive tool—not the normal uninstall/retry procedure.

<a id="reference"></a>
## 10. CLI and environment reference

Commands below assume the repository root and administrative execution on the Panel host unless the
row says otherwise. Angle brackets denote required values; square brackets optional values. **Do not
paste the notation literally.** The no-argument terminal entrypoint selects language and opens the
menu; positional commands remain a separate automation interface.

| Command after `sudo ./gowave-auto.sh` | Purpose / important qualification |
| --- | --- |
| *(no arguments)* | Interactive language selection and lifecycle menu; needs a terminal for normal use |
| `install` | Interactive installation wizard on a terminal; without one, usage/refusal |
| `install [--panel-only \| --mode panel-only] [--protocol-pack 1\|2\|3\|4] <panel-domain> <REALITY-domain> <acme-email> [vision-domain]` | Complete positional install; default pack is 1, or 2 when a Vision domain is given; packs 2/4 require Vision, packs 1/3 exclude it; Panel-only takes no pack |
| `status` | Local service/listener/certificate report |
| `health` | Local Panel health; a silent Node listener makes a node-mode host UNHEALTHY, which is still not an end-to-end verdict |
| `node add [--protocol-pack 1\|2\|3\|4] [--vision-domain <domain>] <node-name> <node-ip> <node-domain> <reality-domain> [ssh-user] [ssh-port]` | Provision/register a Node using existing trusted key-only SSH; defaults `root`, `22`; default pack 1 or 2 with `--vision-domain` |
| `node list` | Read stored node inventory |
| `node reapply <node-name> [ssh-user] [ssh-port]` | Reapply the stored Node's deployment; mutates that host and needs working SSH/DNS |
| `node rollback [--vision-domain <domain>] <node-ip> <node-domain> <reality-domain> [ssh-user] [ssh-port]` | Specialist remote compensating cleanup; not a general node-delete API; inspect ownership/state first |
| `channel <stable\|dev>` | Change Panel update channel and restart/check; not a release download |
| `channel stable true` | Risk acknowledgement for dev → stable; cannot undo schema migrations |
| `domain-change <panel-domain> <reality-domain>` | Change local Panel/NGINX domains, not all cluster records |
| `backup [--type panel\|node] [output]` | Format v1 archive; defaults to type `panel` |
| `restore <archive> [--type panel\|node]` | Restore covered state on this host; defaults to type `panel` |
| `user links [id]` | Print secret-bearing URLs; stored initial short UUID wins, so not arbitrary username lookup |
| `uninstall [--yes\|-y]` | Disrupt managed services/configuration; preserve data for review |
| `recover --boot-files` | Internal/boot recovery of covered file transactions |
| `recover --boot-provision` | Internal/boot recovery of covered provisioning transactions |

Additional backup-only interfaces are `sudo ./assets/backup/gowave-backup.sh verify <archive> [panel|node]`
and `inspect <archive> [panel|node]`; both validate rather than apply. `gowave-node-auto.sh` payload,
rollback and finalize entrypoints are internal orchestration machinery, not a standalone quick-start
replacement for `node add`.

### Node input precedence and defaults

| Variable | Positional/flag equivalent | Default |
| --- | --- | --- |
| `GOWAVE_NODE_NAME` | `<node-name>` | Required |
| `GOWAVE_NODE_IP` | `<node-ip>` | Required |
| `GOWAVE_NODE_DOMAIN` | `<node-domain>` | Required |
| `GOWAVE_REALITY_DOMAIN` | `<reality-domain>` | Required |
| `GOWAVE_SSH_USER` | `[ssh-user]` | `root` |
| `GOWAVE_SSH_PORT` | `[ssh-port]` | `22` |
| `GOWAVE_VISION_DOMAIN` | `--vision-domain <domain>` | None; legacy `VISION_DOMAIN` is a fallback |
| `GOWAVE_NODE_PROTOCOL_PACK` | `--protocol-pack 1\|2\|3\|4` | `auto`: pack 2 with `--vision-domain`, otherwise pack 1; `--panel-only` accepts no pack |
| `XRAY_SERVER_VERSION` | No positional | `26.12.22` when unset; `latest` explicitly opts out of the pin |

A non-empty positional input (or Vision flag) wins over its environment variable. An empty variable
counts as unset. Both paths use the same field validation. No Node secret is accepted through this
input contract: the secret is read from the Panel's `.env` and passed over stdin, never as a node-add
argument or an exported Node-secret input.

```bash
sudo GOWAVE_NODE_NAME=node-1 GOWAVE_NODE_IP=203.0.113.20 \
  GOWAVE_NODE_DOMAIN=node1.example.net GOWAVE_REALITY_DOMAIN=cdn1.example.net \
  ./gowave-auto.sh node add
```

### Other operator-facing configuration

Use explicit `sudo NAME=value ...` assignments for the non-secret overrides you intend; do not rely on
`sudo` preserving your shell environment, and do not use broad environment forwarding to pass secrets.

| Identifier | Meaning/default and caution |
| --- | --- |
| `GOWAVE_WIZARD_LANG` | `en` or `ru`; otherwise terminal language selection |
| `GOWAVE_PANEL_VERSION` | Panel release selector at install; default `1.5.1`, with checksum verification. `latest` is the explicit opt-out |
| `GOWAVE_NODE_VERSION` | Node release selector during deployment; default `1.1.7`, separate from the pinned installer/core. `latest` is the explicit opt-out |
| `VISION_DOMAIN` | Legacy local-install optional Vision fallback; explicit fourth domain wins |
| `GOWAVE_SSH_FINGERPRINT` | Independently verified Node fingerprint for temporary-access bootstrap |
| `GOWAVE_SSH_PASSWORD_FILE` | Private mode-0600 password file for bootstrap; not a password value |
| `GOWAVE_REALITY_FINGERPRINT` | REALITY uTLS preset; default `firefox`. Changing presets can affect compatibility |
| `GOWAVE_MIHOMO_X25519` | Advanced subscription compatibility override; automatic behavior follows the pinned server. Do not change to mask an outdated client |
| `GOWAVE_ACME_SERVER` | Override the default Let's Encrypt production directory; certificate lineages must remain consistent with the selected CA |
| `GOWAVE_TLS_CA_FILE` | Additional explicit trust input for applicable TLS verification; regular non-symlink CA file, not a “skip verification” switch |
| `GOWAVE_CHANNEL` | Installed Panel `.env` channel; initial default `stable`, changed with `channel` |
| `BACKUP_STORE` | Backup helper's default output directory, `/var/backups/gowave` |

Artifact-file, installer-commit/checksum, state-path and ACME/Podman-test overrides exist for maintainers
and isolated testbeds. They are not required production settings; use the owning source/test guide
before changing them. Never put `SECRET_KEY`, admin passwords, JWTs, private keys or subscription URLs
in argv, issue attachments or diagnostic logs. Redact values, not just variable names.

#### Pinned Panel and Node releases

This release is written against GoWave Panel `1.5.1` and GoWave Node `1.1.7`, and the installers
configure exactly those two releases when `GOWAVE_PANEL_VERSION` and `GOWAVE_NODE_VERSION` are unset.
The pin moves with a script release: a newer Panel or Node arrives when a GoWave Auto NGINX release
names it, together with the acceptance cases written against it. Pointing either variable at another
release — `latest` included — is unsupported and carries no guarantee. The node API surface, the
configuration the installer expects the node to keep and the subscription templates are all written
for the pinned pair, and a deployment that follows upstream can change under you between two runs.

<a id="security"></a>
## 11. Files, services and security model

| Path/service | Owner/purpose |
| --- | --- |
| `/opt/gowave` | Panel executable/frontend, `.env` and `gowave.db`; sensitive application state |
| `/opt/gowave-node` | Node installation, `.env` and `rw-core`; Xray supervised by Node, not a second watchdog unit |
| `/root/gowave-credentials.txt` | Optional initial login note for the administrator (root only) |
| `/var/lib/gowave-auto-nginx/credentials.env` | API origin, management and subscription tokens, UUIDs and expiry dates (root only) |
| `/var/lib/gowave-auto-nginx/state.json` | Installer inventory and initial-user identifier; keep private |
| `/var/lib/gowave-auto-nginx/recovery` | Recovery journal and snapshots; do not discard during unresolved failure |
| `/var/backups/gowave` | Default unencrypted secret-bearing Format v1 archives |
| `/etc/nginx/conf.d/gowave-*.conf`, `/etc/nginx/stream-enabled/gowave-*.conf` | Managed HTTP/TLS/stream configuration |
| `/etc/letsencrypt` | Certificate lineages, private keys, renewal configuration/hooks |
| `/var/www/gowave-auto-nginx/cover-reality`, `/var/www/gowave-acme` | Cover site assets and HTTP-01 webroot |
| `gowave.service` | Native Panel service, unprivileged `gowave` account |
| `gowave-node.service` | Node/Xray supervision on traffic hosts; absent on Panel-only |
| `gowave-update.path`, `gowave-update.service` | Panel-requested root update helper; installed repository/helper paths must remain usable |
| `gowave-recover.service`, `gowave-recover-provision.service` | Boot recovery integration |
| `nginx.service`, `fail2ban.service`, `systemd-resolved.service` | Public routing, SSH abuse protection and DNS resolution |

Installation also enables/configures UFW, Fail2ban with the systemd backend, DoT (`best-effort` by
default; `GOWAVE_DOT_POLICY=required` makes it strict) and resolver
settings, BBR/sysctl tuning, conditional swap, log rotation and unattended security updates without
automatic reboot. SSH is inspected without rewriting its authentication policy. These are host-wide
side effects: applications outside GoWave may be affected by firewall, DNS or kernel-setting changes.
A successful application rollback does not imply all these host changes were reversed.

Trust boundaries matter: the Panel's Node secret and authenticated API control configuration; Nodes
accept management only from the Panel address and require mTLS; SSH host-key confirmation anchors
bootstrap trust. A compromised root/Panel account or leaked backup/subscription is outside the protection
of “hidden” ports or a cover site. The cover site does not make an endpoint invisible or guarantee safety
from scanning or blocking.

### Security reports and readiness

Every hardened host writes `/var/lib/gowave-auto-nginx/security-report.json`; after a multi-node
deployment the Panel server combines those documents into
`/var/lib/gowave-auto-nginx/security-report-aggregate.json`. During onboarding the Panel captures each
Node report before the temporary SSH key is revoked and keeps a root-only copy under
`/var/lib/gowave-auto-nginx/node-security-reports/<host>.json`; aggregation prefers a live SSH readback
and falls back to that copy. Both are built from effective state — the
live ruleset, the SSH jail, the update timers and the resolver are read back, not restated from the step
that configured them — and both appear by atomic replacement (private temporary file, `fsync`, rename,
directory `fsync`) at mode `0600`. Reading an existing report is read-only; a rerun produces a new
document, never a patched one.

The readiness verdict is the weakest of the aggregate's hosts. A control declared `required` that is not
`verified` blocks that host; a `best-effort` control can lower readiness to `ready-with-warnings` only
when its rollback was verified. The aggregate names the host and the control that decided its verdict in
`decided_by`, and each Node entry lists its `blocking` and `warnings` controls, so a `failed` verdict is
never anonymous. A Node whose report could not be read stays as an explicit `fetch_failed` entry
instead of disappearing from the document.

Freshness is part of the verdict: a report is evidence for 300 seconds. An older report, or one dated in
the future, is stale, and an aggregate that would mix a stale host with fresh ones is refused rather
than published; the refusal names the host and its age. When the Panel server's own report is outside the
window it is regenerated from effective state before combining, and a failed regeneration writes no
aggregate. Stale files may remain on disk as history, but they are not current evidence.

Two limits are deliberate. Security updates: only the distribution security origin is added and
verified; other APT origins and pinned repositories are preserved, and the report re-verifies that the
security origin is effective and the periodic timers are enabled — it does not claim to have witnessed a
preservation it did not observe. DNS-over-TLS: the `dot` control covers the system resolver only.
Applications that speak DNS themselves bypass it, a network that blocks outbound `853` is a working-DNS
failure rather than proof of encryption, and DNSSEC validation is a separate control that this policy
does not enable. Neither DoT nor the firewall promises DPI invisibility or upstream DDoS protection.

Mutations use an exclusive lock, staged/atomic file publication where implemented, snapshots and
journaling. Handled failures attempt rollback of covered resources; the code can explicitly report
**incomplete rollback** and retain evidence for operator recovery. CA issuance/rate limits, DNS changes,
external API effects, upstream schema migrations, disk failures and lost hosts cannot be universally
undone. Keep independent backups and provider recovery access.

Panel release assets are verified against release `SHA256SUMS`; Node installer content is pinned by
commit/digest, and the default Xray archive by version/digest. Panel and Node **release versions** are
pinned by default (`1.5.1` and `1.1.7`); `latest` is the explicit opt-out. Checksums establish
correspondence with the selected source, not an independent security audit. This repository neither
vendors nor modifies the upstream binaries.

<a id="troubleshooting"></a>
## 12. Troubleshooting

Start with the smallest read-only check on the host named in the failure. Preserve the failing phase
and a bounded log window; sanitize credentials, URLs and identifiers before sharing. Do not “fix” a
certificate or SSH error by globally disabling verification.

| Symptom | Safe check / execution host | Interpretation and next action |
| --- | --- | --- |
| Bare install exits with usage | Check terminal and complete syntax on Panel VPS | Wizard needs a terminal; automation must supply all positional inputs |
| OS/architecture refused | `uname -m` and OS release on the failing host | Use a supported target; changing a displayed version does not add artifact support |
| Preflight reports occupied ports | `sudo ss -ltnp` on that host | Identify the owner; do not kill an unrelated service or flush its firewall blindly |
| DNS mismatch/proxied answer | `getent ahostsv4 panel.example.com` on Panel VPS; check authoritative records separately | Point DNS-only A records at the actual host, remove stale AAAA, then wait for propagation |
| ACME refused/connection timed out | DNS plus provider inbound 80 and local NGINX/Certbot logs on the named host | Fix reachability/CA error; budget is not queryable, and repeat orders can consume limits |
| HTTPS serves cover site instead of Panel | Check requested hostname/SNI and DNS from the client | An IP-only request/unknown SNI can intentionally reach the cover site; use the Panel domain |
| Panel banner appeared but install seems unfinished | Keep terminal; inspect final onboarding summary | Panel completion can precede SSH node steps; do not start a second install |
| SSH fingerprint mismatch | Independently read Node host key in provider console | Confirm rebuild/key rotation or investigate interception; stop before credentials are sent |
| Password file refused | `stat -c '%a %U %n'` on your private password file | Require 0600; never solve by placing the password on the command line |
| Positional SSH authentication fails | Check root-context key/agent and pinned known-host entry on Panel VPS | Bare `node add` is key-only, unlike wizard bootstrap; repair intended access first |
| Node registered but absent/unverified in Panel | Read live Panel nodes and the failed verification phase | Do not equate stored state or SSH success with live registration; retry only after identity/conflict is resolved |
| Empty/no-host subscription | Panel user squad, node/profile and Host inventory | Panel-only needs a Node; other users need appropriate squad membership |
| Subscription download refused | Client logs: HTTPS, identifier and non-empty User-Agent | Correct family/header/user state without publishing the secret URL |
| Import succeeds, traffic fails | Client core/version/handshake log; selected Node's 443 and outbound route | Check modern REALITY support, transport availability, SNI and correct Node; parser success is insufficient |
| Pinned Xray archive unavailable/mismatched | Installer's named version/artifact error | Repair download/integrity cause; `XRAY_SERVER_VERSION=latest` is an explicit reproducibility/API opt-out, not silent repair |
| `core reset` says no stock core | Check whether this host ever had a managed stock core | Expected on a fresh staged-core install; do not invent a `.stock` file |
| `health` is green but public access fails | External HTTPS and real client on another network | Local Panel liveness does not prove provider firewall, SNI, subscription or data plane |
| Update/restart failed or rollback incomplete | Helper/service journal and recovery journal on Panel VPS | Keep snapshots; resolve recorded phase before another mutation; a successful restart alone does not establish new version |
| Restore validation fails | Run `verify` for the correct archive type | Do not extract/force an untrusted archive into `/`; obtain a valid matching backup |

Useful bounded diagnostics, on the **affected** Panel or Node host:

```bash
sudo ./gowave-auto.sh status
sudo nginx -t
sudo ss -ltnp
sudo ufw status verbose
sudo journalctl -u gowave.service -u gowave-node.service -u nginx.service --since '30 minutes ago' -n 200 --no-pager
sudo journalctl -u gowave-update.service --since '30 minutes ago' -n 100 --no-pager
```

A Node need not have `gowave.service`. The selected window and `-n` caps can truncate relevant events;
state that limitation when reporting a problem. Review output privately before attaching it. For
renewal problems also inspect the local Certbot logs and renewal configuration; a live certificate
served on 443 is stronger evidence than merely finding a PEM file on disk.

<a id="testing"></a>
## 13. Testing and evidence

Tests are for development/acceptance, **not a post-install checklist to execute on production**.
Supported targets, declared scenarios, CI jobs and a specific measured PASS are different claims.
This README does not claim a current runtime PASS or convert specification counts into results.

### Standalone static contracts and real user-journey acceptance

The old privilege-separated unittest suites and their class registry were removed
during the user-journey migration. New unit tests and semantic substitutes are
prohibited in every language and form, including inside self-checks, audits,
embedded heredocs and CI steps; behaviour is proved by a real Podman/QEMU/live
journey or a public tool process on real files. Every executable check is
accounted in `tests/cases/check-inventory.yaml` and checked by `tools.mock_audit`
(its transitional baseline may only shrink and is empty before acceptance).
The fast checks are standalone commands that read real files, the checked-in
case catalog and the CI chain:

```bash
python3 -m tools.source_syntax --self-check
python3 -m tools.terminology_guard --self-check
python3 -m tools.readme_audit --self-check
python3 -m tools.ci_audit --self-check
python3 -m tools.mock_audit
python3 -m tools.mock_audit --self-check
python3 -m tools.runtime_inventory --self-check
openspec validate --all --strict
python3 -m tools.verification_migration check
python3 -m tools.podman_e2e.catalog check
python3 -m tools.podman_e2e.trace --strict
python3 -m tools.podman_e2e.gate --check
python3 -m tools.podman_e2e.harness_audit --self-check
python3 -m tools.test_map check
```

[test_map / the user-history map](docs/TEST_MAP.md) is generated from the case
catalog, behaviors and traceability (`python3 -m tools.test_map generate`); it is
not a registry of unittest classes. Behavioral claims are proved only by real
Podman and QEMU journeys below; a static command never claims product acceptance.

### Rootful Podman product acceptance

The container testbed runs the shipped installers against disposable systemd hosts, local DNS and an
ACME fixture, then reads back state and drives client traffic. It supports `aio`, `multi-node` and
`panel-only` topologies and the Ubuntu/Debian aliases in [images.lock.yaml](tests/cases/images.lock.yaml).
Panel-only tests include onboarding to a separate Node; they do not invent a local traffic plane.
The client image installs the matrix's digest-verified real Xray and Mihomo engines, not just YAML/JSON
parsers. Tuple coverage and topology are defined in [matrix.yaml](tests/cases/matrix.yaml), with case
mapping in [traceability.yaml](tests/cases/traceability.yaml).

**Execution host:** a dedicated Linux test machine with rootful Podman, cgroup v2, netavark/nftables,
Python/PyYAML, sufficient disk and outbound artifact access. These commands create privileged test
infrastructure; do not run them on the deployed Panel/Node. From the repository root:

```bash
sudo python3 -m tools.podman_e2e.environment
sudo python3 -m tools.run_podman_e2e --topology aio
sudo python3 -m tools.run_podman_e2e --topology multi-node
sudo python3 -m tools.run_podman_e2e --topology panel-only
```

Read [Podman E2E](docs/PODMAN_E2E.md) for prerequisites, distributions, Vision flags, budget ceilings,
retention, failures and cleanup before starting. Do not run overlapping suites against shared test
infrastructure without the harness's explicit support. Registry/download outages and GitHub limits
can prevent acceptance from completing; distinguish them from an observed product defect.

The default artifact root is `artifacts/podman-e2e`; inspect the run's **`result.json`**, per-case
outcomes, logs and diagnostics, not just the last console lines. A missing/unrun case, exhausted budget
or `INCOMPLETE` is not a pass. Record the tested commit/tree, topology/distribution, optional features,
run directory, case outcomes and bounded diagnostic sample. An older or unrelated run cannot prove
that a later change works, and a clean exit alone is not readback from the affected system.

The [Podman acceptance workflow](.github/workflows/podman-acceptance.yml) covers PRs into `develop`,
pushes to `develop` and manual dispatch; do not assume every repository workflow has the same triggers.
Its product-acceptance invocations run `aio`, `multi-node` and `panel-only` on all four pinned
distributions; the separate compatibility and systemd checks are not a substitute for a live VPS run.
See [discovery](docs/PODMAN_E2E_DISCOVERY.md), [behavior index](docs/PODMAN_E2E_BEHAVIORS.md) and
[traceability guide](docs/PODMAN_E2E_TRACEABILITY.md) for the maintained coverage route rather than
relying on a prose scenario total.

### Live VPS acceptance

[Live VPS testing](docs/LIVE_VPS_TESTING.md) describes `tools/run_live_vps.py`, its interactive operator
workflow and private environment/configuration inputs. Use dedicated clean-room VPSs and test domains:
this layer spends real infrastructure/CA/network resources and can change firewall/services. It is not
an unattended smoke test to point at a working production server. Keep real addresses, SSH material,
credentials and results out of tracked examples.

Container acceptance cannot prove provider routing/firewall behavior, public DNS/ACME availability or
GUI application compatibility. Live acceptance and your first-client checks complement it; neither
justifies a blanket promise across every client/network/version. Cite the actual measured scope and
what was not run.

<a id="project"></a>
## 14. Project and contribution links

| Location | Contents |
| --- | --- |
| [gowave-auto.sh](gowave-auto.sh) | Main lifecycle/menu/CLI entrypoint |
| [gowave-node-auto.sh](gowave-node-auto.sh) | Remote Node orchestrator and streamed payloads |
| [modules/](modules/) | OS/preflight, API, NGINX, security, locking and recovery helpers |
| [assets/](assets/) | Backup helper, hardening tools, REALITY assets and canonical Xray profiles |
| [tests/](tests/) and [tools/](tools/) | Suite registry, contracts, acceptance catalogs/runners and release tooling |
| [openspec/specs/](openspec/specs/) | Behavioral requirements; declarations are not test results |
| [Setup wizard guide](docs/SETUP_WIZARD.md) | Detailed plan editing, bootstrap and result/retry behavior |
| [Server routing guide](docs/SERVER_ROUTING.md) | Node-level geographic whitelist presets, custom rules and `state.json.serverRouting` |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup, checks and contribution route |
| [AGENTS.md](AGENTS.md) | Repository engineering and credential-handling rules |

Linked specialist guides are primarily English; the essential installation-to-client and maintenance
procedures are included in both README languages. Contribute on a focused branch through a PR into
`develop`, run the relevant cheap checks first and report actual evidence and limitations. Bash changes
use `set -Eeuo pipefail`, syntax checks and ShellCheck; never weaken a safety assertion merely to make
a suite green. Do not include real server identities, passwords, tokens or secret-bearing archives in
issues or pull requests.

External upstream projects: [GoWave Panel](https://github.com/aaaSaZaN/gowave),
[GoWave Node](https://github.com/aaaSaZaN/gowave-node), [Xray-core](https://github.com/XTLS/Xray-core)
and [Mihomo](https://github.com/MetaCubeX/mihomo). Their documentation and licenses govern their own
components; this repository's integration does not imply upstream endorsement.

This project is licensed under [GPL-3.0](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
for third-party notices; external components remain under their respective licenses.
