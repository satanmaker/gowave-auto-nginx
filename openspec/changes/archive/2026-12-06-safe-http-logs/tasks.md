# Tasks

## 1. Managed NGINX logging

- [x] 1.1 Apply explicit safe access and request-context error policies to the Master renderer: bootstrap/production HTTP, primary HTTPS, cover and optional Vision. Add render tests for inherited/default-server handling, fixed refusal events, safe cover fields and unchanged Stream format; validate the generated tree with `nginx -t`.
- [x] 1.2 Apply the same policy to the Worker payload without changing APIs, transport routing or package/Node lifecycle. Test the shipped payload and generated configuration, including disabled/enabled Vision and effective logging on port 80. Run `bash -n`, ShellCheck at error severity and the targeted repository lint/routing tests for both renderers.
- [x] 1.3 Document the operator-visible HTTP/cover fields, separate Stream evidence, config activation paths and treatment of historical logs. Verify a managed regeneration activates the safe policy and failed activation retains the previous config without changing unrelated vhosts or old logs.

- [x] 1.4 Проверить первичную установку и смену домена с одновременными временным и постоянным ACME-серверами: фактический сервер по умолчанию для IPv4 и доступного IPv6, ошибки до выбора имени и отсутствие повторного `default_server`. При конфликте с чужим vhost доказать отказ активации, сохранение прежней конфигурации и неизменность чужого vhost.

## 2. Diagnostic collectors

- [x] 2.1 Replace free-form Podman diagnostic exports with allowed facts and bounded failure outcomes. Update the bundle documentation and exercise collection with contaminated input and failing commands; assert that service, listener and probe facts survive while no raw text reaches files, result fields or captured failure output.
- [x] 2.2 Apply the same output boundary to live VPS Master/Worker diagnostics and their result envelope. Test normal, missing and failed SSH evidence with synthetic private fields in stdout and stderr; inspect written artifacts and verify required safe facts remain available without contacting production VPSs.

## 3. Acceptance evidence

- [x] 3.1 Update `SUB-EDGE-BAD`, its focused tests and catalog metadata: keep its existing wire assertions, require a new fixed refusal event for each probe and replace raw request-line matching with non-exported host-local checks. Verify that an empty or lost audit window cannot pass.
- [x] 3.2 Add runtime evidence for successful traffic, refusals, HTTP parser errors and an unavailable upstream on the relevant listeners. Read new HTTP access/error and journal records on Master and Worker; exercise port 80, primary HTTPS, cover and enabled Vision, and prove the Stream and cover positive controls. Maintain case behavior, traceability and parity artifacts with the runtime checks.
- [x] 3.3 Run the affected acceptance cases on the four supported distributions using disposable Podman installations; record the tested roles, Vision coverage, sample boundaries and collector failure evidence. Run `python3 tests/run_ci.py --suite nonroot`, `python3 tests/run_ci.py --check-completeness` and `openspec validate safe-http-logs --strict`; record any check that could not run as an open verification gap.
  - Recorded evidence: `matrix-dfc9017b9f5e4c068cf59f71e63e24d5` (AIO, five cases) and
    `matrix-14553ab2462f4b7787109bedb6d6f637` (Multi-Node, three cases) — every case
    PASS on Debian 12, Debian 13, Ubuntu 24.04 and Ubuntu 26.04, exit 0.
    Roles: Master and Worker, each reading its own records; `MN-LOG-SAFE` published
    `master_marker_occurrences = 0` and `worker_marker_occurrences = 0`.
    Vision: disabled in both four-distribution runs (`vision_exercised = false`) and
    covered by two dedicated runs — `podman-aio-20261206T185655-1134acfc` (Master,
    6 logs) and `podman-multi-node-20261206T191541-c70a6cf7` (both roles,
    `master_vision_exercised = true`, `worker_vision_exercised = true`, 6 logs per role).
    Sample boundaries: five to six managed logs plus the service journal per role,
    every window complete, zero marker occurrences across them, with positive controls
    that grew — refusal events 1, cover audit 2 on Master and 4 on Worker, Stream log
    8-9 on Master and 5-6 on Worker — and `upstream_down_status = 502` with
    `upstream_restored = true`.
    Collector failure evidence: `RED-02` PASS in the same AIO cells, publishing typed
    facts only, and a probe that cannot run is reported rather than passing empty.
