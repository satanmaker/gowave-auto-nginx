# Tasks

## 1. Pin the releases

- [x] 1.1 `modules/node.sh`: `GOWAVE_NODE_DEFAULT_VERSION="1.1.7"`, comment naming the drift and the opt-out.
  Done: `bash -n modules/node.sh` → exit 0; `shellcheck --severity=error modules/node.sh` → clean.
- [x] 1.2 `tests/cases/matrix.yaml`: `product.node_version: "1.1.7"` (Panel already `1.4.1`).
  Done: `python3 -m tools.podman_e2e.catalog check` → `CATALOG: PASS`.
- [x] 1.3 A unit test that reads the product defaults and the guides and requires the same release.
  Done: `tests.test_readme.TestThePinsAreTheDocumentedOnes` → 21 tests OK; proven red by setting
  `GOWAVE_NODE_DEFAULT_VERSION="1.1.6"` alone, which failed 3 assertions (product vs matrix, both guides).

## 2. Read the Node's applied configuration

- [x] 2.1 `tools/podman_e2e/multi_node.py`: worker-state and Vision probes read `connection.json`, then
  `GET /internal/get-config?token=…` over the named socket (abstract or path), with the runtime file as
  the fallback; the report names the source.
  Done: `tests.test_podman_worker_state.TestWorkerProbeContract` incl. the stub-route test → 53 tests OK.
- [x] 2.2 `WRK-06`: the inbound, API-inbound, stats-service and outbound claims are unchanged; the
  private-state claim moved to the runtime directory and `connection.json`.
  Done: `tests.test_podman_worker_state.TestWorkerConfigCase` → all green, including the new
  internal-source, public-discovery and nothing-published cases.
- [x] 2.3 `MN-VISION`: reads the same source and keeps the per-node Vision assertions.
  Done: `tests.test_podman_worker_state` + `tests.test_podman_multi_node` → 750 tests OK.

## 3. Repair the ACME outage baseline

- [x] 3.1 `ACME_RENEWAL_SCRIPT`: reads the lineage before each attempt and reports
  `live_before_renewal` for the attempt whose result it returns, plus the attempt list.
- [x] 3.2 `require_failure_left_the_lineage_alone` and `require_failure_left_the_certificate_serving`
  compare against that adjacent reading.
  Done: `tests.test_podman_aio.TestAcmeRenewalProbe` (7 tests) and `TestAcmeOutageCase` (18 tests) → OK;
  the old guard re-executed from `HEAD` on the same facts reports the debian-13 message, the new one
  accepts it.
- [x] 3.3 Unit tests: a silent success followed by a failure does not fail the case; a mutating failure
  still does.

## 4. Documentation

- [x] 4.1 `README.md` / `README.ru.md`: settings tables show 1.4.1 / 1.1.7 as defaults, plus the
  "updates arrive with a script release; a manual change is unsupported" paragraph.
  Done: `tests.test_readme` → 21 tests OK (structure, links and the pin guard).
- [x] 4.2 `docs/BACKLOG.md` §19 rewritten from "deferred" to the applied adaptation;
  `docs/LIVE_VPS_TESTING.md` and `docs/PODMAN_E2E_DISCOVERY.md` no longer call Panel/Node floating.

## 5. Verify

- [x] 5.1 `bash -n` + `shellcheck --severity=error` on every touched script.
  Done: `gowave-auto.sh`, `modules/node.sh`, `modules/panel.sh` → exit 0, clean.
- [x] 5.2 nonroot suite green; `--check-completeness` PASS; `catalog check` and trace `--check` green.
  Done: `python3 -m tests.run_ci --check-completeness` → `COMPLETENESS: PASS`;
  `python3 -m tools.podman_e2e.trace --check` → `88 scenarios, 88 rows, 0 gaps`;
  `python3 -m tools.podman_e2e.catalog check` → `CATALOG: PASS`; full nonroot suite verdict recorded in
  the commit that carries it.
- [x] 5.3 Four-image acceptance run with the pins in place.
  Done: PR #8 run `47248246688` → 36/36 checks green after one rerun of three cells
  that died on vendor egress (`azure.archive.ubuntu.com` unreachable, a partial
  `systemd-resolved` dependency set, and a failed `SHA256SUMS` fetch from the
  releases host); `WRK-06` and `MN-VISION` passed on the real 1.1.7 node in the
  multi-node cells of debian-12, debian-13, ubuntu-24.04 and ubuntu-26.04.
