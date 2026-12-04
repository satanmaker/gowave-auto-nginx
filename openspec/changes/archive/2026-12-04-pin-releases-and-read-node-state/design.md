# Design

## 1. Where a pin lives

The Xray core already has one authoritative table
(`modules/node_installer_pin.sh`, `modules/xray_core.sh`) and a matrix field that
must name the same bytes. The Panel and the Node get the mirror-image rule:

| What | Product default | Matrix field | Opt-out |
| --- | --- | --- | --- |
| Panel | `GOWAVE_DEFAULT_VERSION` in `modules/panel.sh` | `product.panel_version` | `GOWAVE_PANEL_VERSION=latest` |
| Node | `GOWAVE_NODE_DEFAULT_VERSION` in `modules/node.sh` | `product.node_version` | `GOWAVE_NODE_VERSION=latest` |

A pin is only honest if both sides name the same release, because the matrix's
number is what the acceptance case compares the installed binary against. The
existing core-pin requirement already states that shape; the new requirement
extends it to the two binaries that were left floating.

`latest` stays reachable because an operator may have a reason to run a build
this tree has not been written against. It is an explicit opt-out, not a
default, and the documentation says what it costs: the applied-config path, the
API surface the cases read and the subscription templates are all written for
the pinned release.

## 2. Reading the Node's applied configuration on 1.1.7

1.1.6 wrote the Panel-sent configuration to `<runtime>/xray.json`. 1.1.7 does
not, unless the s6 run script is custom:

```go
// internal/xray/process.go, NewProcessManager
if configPath == "" && s6Available {
    if run, err := os.ReadFile(filepath.Join(serviceDir, "run")); err == nil && !managedS6Run(run) {
        configPath = filepath.Join(config.RuntimeDir(), "xray.json")
    }
}
```

With no `configPath`, the config is validated and started through a config
socket, and the node keeps it in memory. It is not unobservable, though:

- `internal/config/runtime.go` publishes `<runtime>/connection.json`
  (`{"socket": ..., "token": ..., "pid": ...}`) with mode `0600` through
  `WritePrivate`, and `internal/internalapi/server.go` writes it as soon as the
  internal listener is up.
- `internal/internalapi/server.go` serves `GET /internal/get-config?token=...`
  from `stateMgr.GetXrayConfig()`.
- `internal/xray/controller.go` stores the *generated* config there
  (`ExtractUsersFromConfig(..., full)`), i.e. the object that carries the API
  inbound, the `StatsService` entry, the routing rule, `policy` and the
  Panel-sent inbounds with their users.

So the harness reads the same object it used to read from the file, through the
route the product itself documents for machine consumption. That is the
stronger claim of the two: a file can be stale, and this one is the config the
node activated.

The probe keeps the file as a fallback and reports which side answered, so the
case stays true for a host pinned to 1.1.6 and a later release that restores the
file gets read without editing the case again.

What the fallback cannot preserve is the *file-mode* assertion, because on 1.1.7
there is no config file to mode-check. The claim that matters — REALITY keys,
client identifiers and the internal token are not readable by other local users
— is kept and re-pointed at the two files that do exist: the runtime directory
(`0700`) and `connection.json` (`0600`), which carries the internal REST token
and is therefore exactly as sensitive as the config it can be exchanged for.

## 3. The ACME outage baseline

The renewal probe retries an attempt that produced a certificate *without*
performing a challenge, because Pebble reuses one authorization in a hundred and
a success that never used the challenge route proves nothing about it. In an
outage phase that reuse has a different meaning: the first attempt is a genuine
success, it installs a leaf, and the retry is the attempt that meets the closed
webroot. Comparing the phase's opening reading with its closing one then
attributes the silent success to the failure.

The fix is a baseline, not a retry policy: the probe reads the lineage before
*each* attempt and reports the reading that immediately precedes the attempt
whose result it returns. The outage assertion compares that with the post-attempt
reading and reports the attempt list beside it, so a reader can see the silent
success and the failure as the two separate events they are. The claim stays
"the attempt that failed mutated nothing", which is what the case exists for.

## 4. What is deliberately not done

- No general version-upgrade interface is introduced. Changing the pinned
  release means a new script release; a hand-edit of the version variable is
  documented as unsupported.
- The suite does not mint a Panel JWT for the Node API. The token in
  `connection.json` is the token the node itself uses for its internal listener,
  and reading it is what an operator with root on the host can do.
