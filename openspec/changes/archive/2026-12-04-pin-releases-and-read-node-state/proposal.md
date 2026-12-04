# Pin the Panel and Node releases, and read the Node's applied config from the Node

## Why

Two defects surfaced in the same acceptance run on 2026-12-03/04:

1. **The suite measured an unpinned upstream.** The installer pinned the Xray core
   but installed the Panel and the Node as `latest`. Upstream published
   `gowave-node` 1.1.7 at 19:10Z, and the next run of the same commit failed
   `WRK-06` and `MN-VISION` on all four images because 1.1.7 no longer leaves the
   config the Panel sent at `/run/gowave-node/xray.json`: it hands the config to
   Xray over `/run/gowave-node/xray.sock` and keeps no copy on disk
   (`internal/xray/process.go`, `internal/xray/config.go`).
2. **A failed renewal was blamed for a certificate that a successful attempt
   had replaced.** `ACME-02`'s outage phase runs the same retry loop as the
   success phase. When the fixture reused a valid authorization, the first
   attempt *succeeded* without performing a challenge, installed a new leaf and
   was retried; the retry failed on the closed webroot and the case then
   reported that "a failed renewal changed the installed certificate"
   (`debian-13`, run `47222039349`).

## What changes

- The Panel and the Node are pinned to the releases current at the time of
  writing (`gowave` 1.4.1, `gowave-node` 1.1.7), in the product and in the
  acceptance matrix, with the same explicit opt-out the Xray pin has
  (`GOWAVE_PANEL_VERSION=latest`, `GOWAVE_NODE_VERSION=latest`).
- `WRK-06` and `MN-VISION` read the applied configuration through the Node's own
  internal route — `connection.json` in its runtime directory names the socket
  and token, `GET /internal/get-config` returns the configuration the node
  handed to Xray — and fall back to the runtime file for a release that still
  writes one. The claims stay the ones the cases already made; only the side the
  config is read from moves to the interface the pinned release actually
  provides.
- `ACME-02` measures the lineage from the reading taken immediately before the
  attempt whose failure it reports, so a silent success in an earlier attempt of
  the same phase can neither be attributed to the failing attempt nor turn the
  case red.
- Documentation states the pins, that they move with a script release, and that
  a manual version change is unsupported and carries no guarantee.

## Impact

- `modules/panel.sh`, `modules/node.sh`, `gowave-auto.sh` (default versions),
  `tests/cases/matrix.yaml` (product block).
- `tools/podman_e2e/multi_node.py` (worker state and Vision probes),
  `tools/podman_e2e/aio.py` (renewal probe and the outage baseline),
  `tools/podman_e2e/catalog.py` (assertion text).
- `README.md`, `README.ru.md`, `docs/BACKLOG.md` §19.
- `tests/test_podman_aio.py`, `tests/test_podman_multi_node.py`.
