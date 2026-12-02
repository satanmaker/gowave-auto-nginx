# Tasks

## 1. Destructive cleanup resolves its paths (1 task)

- [x] 1.1 B05-03 `gowave-cleanup.sh:9` — `gowave-cleanup.sh` builds its delete list straight from `GOWAVE_DIR`, `NODE_DIR`, `STATE_DIR`, `WWW_GOWAVE` and `WWW_ACME` and runs `rm -rf -- "$d"` with no `realpath -m` / `require_tree_under` guard, while the banner shows only the defaults (+1 more). Acceptance: a test exports `GOWAVE_DIR=/srv/data` and asserts the run refuses before deleting anything, and that the defaults and an override below an owned root are printed and removed; red before the fix, green after.
  - Done: `gowave-cleanup.sh` gained `require_tree_under` (the `realpath -m` shape `gowave-node-auto.sh` already uses), a
    `cleanup_owned_root` table (`GOWAVE_DIR`/`NODE_DIR` → `/opt`, `STATE_DIR` → `/var/lib`, both www trees →
    `/var/www`, `CREDENTIALS_FILE` → `/root`) and `require_owned_targets`, which runs in `main` **before** the
    banner and before any service is stopped; the banner prints the effective targets through
    `print_owned_targets` instead of only the defaults. The credentials file — the finding's "+1 more" — is
    guarded too.
    `tests/test_cleanup_guard.py` (7 cases, suite nonroot) drives the script with `rm`/`rmdir`/`shred`/
    `systemctl`/`crontab`/`sysctl`/`ufw` replaced by recorders and `id` answering 0: `GOWAVE_DIR=/srv/data`
    refuses with the value and the root named; a real foreign tree keeps its marker and records **no**
    external call at all; `CREDENTIALS_FILE=/etc/passwd` refuses; `/opt` itself (the boundary) refuses;
    `/opt/gowave/../../srv` refuses after `realpath`; the banner prints every effective target including an
    accepted `/opt/gowave-override`; a declined `YES` prompt deletes nothing. On the pre-fix script 6 of the
    7 are red (`Ran 7 … FAILED (failures=6)`), green after.
    The other half of the rule — an accepted override is really removed — needs a directory below `/opt`:
    `tests/test_cleanup_guard_root.py` (suite root) creates `/opt/gowave-cleanup-case-<pid>`, runs the script
    with every host path neutralised by a shim and `rm` forwarded only for that argv, and asserts the banner
    prints it, the recorder saw `rm -rf -- /opt/…` and the directory is gone. Under sudo: `Ran 1 test … OK`.
    `bash -n gowave-cleanup.sh` and `shellcheck --severity=error gowave-cleanup.sh` clean;
    `python3 tests/run_ci.py --check-completeness` → `COMPLETENESS: PASS`.

## 2. No operator value becomes code (1 task)

- [x] 2.1 B03-02 `assets/backup/gowave-backup.sh:321` — `$gowave_dir` and `$RECOVERY_STORE` are interpolated into the `python3 -c` source inside single-quoted literals instead of reaching the program through `sys.argv`, so an apostrophe or a newline in a path closes the literal and runs as Python (+1 more). Acceptance: a test backs up a `dir` containing a quote and a newline and asserts the backup completes with the injected payload not executed, failing on the current code (SyntaxError, or the payload's marker written); red before the fix, green after.
  - Done: all three `python3 -c` sites now take their paths through `sys.argv` with the program on a quoted heredoc, so the
    pocket path never appears in Python source: the staged database copy (`sqlite_online_backup`), the staged
    integrity pre-check (`sqlite3.connect`), and the recovery prune (`prune_snapshots` with `$RECOVERY_STORE` —
    the finding's second value). The script's own comment now says why.
    `tests/test_backup_path_injection.py` (2 cases, suite nonroot) drives the shipped CLI
    `backup --type panel <out> <dir>` with `cp` forwarded only for paths inside the case's tree: a directory
    named `panel'+open(<marker>,'w').write('x')+'` must not create the marker and must still produce its
    archive, and a directory with a newline in its name must complete without a `SyntaxError`. On the
    pre-fix script both are red for exactly the two mechanisms — the interpolation is visible in the
    recorded `sqlite_online_backup('/tmp/…/panel'+open('…/PWNED','w')…` call, and the newline gives
    `SyntaxError: unterminated string literal` — green after: `Ran 2 tests … OK`.
    `bash -n assets/backup/gowave-backup.sh` and `shellcheck --severity=error` clean;
    `python3 tests/run_ci.py --check-completeness` → `COMPLETENESS: PASS`.

## 3. Host payloads are serialized (1 task)

- [x] 3.1 B51-03 `tools/podman_e2e/hosts_block.py:100` — the probe's `printf` drops `"$address"` into a JSON string position without `json_string`, unlike `$HOST` and `$resolution`, so a quote or backslash in the address yields invalid JSON. Acceptance: a test calls `hosts_block_facts` with an address holding a quote and a newline and asserts the emitted report parses and carries the address verbatim; red before the fix, green after.
  - Done: the address now goes through `json_string` like every other string field, and `json_string` itself is
    bash-native and escapes the backslash, the quote, tab, **newline and carriage return** — the sed version
    could not see a newline at all, so a multi-line value still broke the document after the address was fixed.
    `tests/test_hosts_block_json.py` (2 cases, suite nonroot) renders the script with its documented
    `hosts_file` parameter pointed at a temporary file and feeds `probe_json` the real run: an address
    `10.0.0.1"quoted` and an address with a backslash, a newline and a CR both parse, and the report carries
    each verbatim alongside `host`. On the pre-fix helper both cases are red — `probe_json` cannot parse the
    document and raises, which is exactly how the case used to lose its evidence; green after
    (`Ran 2 tests … OK`). `python3 -c "import tools.podman_e2e.hosts_block"` clean;
    `python3 tests/run_ci.py --check-completeness` → `COMPLETENESS: PASS`.

## 4. Credential scans cover every length and encoding (2 tasks)

- [x] 4.1 B57-01 `tools/podman_e2e/panel_surface.py:702` — `server_secret_values` drops admin passwords shorter than `MIN_SCANNED_SECRET_LENGTH` (8) without reporting the drop, so a 1–7 character password never becomes a needle while `secret_needles >= 2` still passes on `APP_SECRET` and `SECRET_KEY` (+2 more). Acceptance: a test feeds a six-character admin password through `server_secret_values` and asserts it comes back as a needle and that a subscription carrying it reports `secret_hits >= 1`; red before the fix, green after.
  - Done: the length floor now applies only to values read out of the product's environment files, where a short string is
    ordinary prose; the administrator's password is a needle at any length, because the operator chose it and a
    six-character one is still the Panel login. `server_secret_values_and_skips` returns the values **and** the
    number the floor dropped, so a narrower scan is reported instead of passing as a complete one: the
    subscription facts gained `secret_skipped`, and `SUB-SERVED` refuses a run where it is non-zero (the
    finding's "+2 more": the silent drop and the `secret_needles >= 2` threshold that made it invisible).
    `tests/test_secret_scan_coverage.py` (4 cases, suite nonroot): a six-character password is a needle; a
    payload carrying it reports one hit while a payload without it reports zero; a short env value is
    counted as skipped beside a long one that is kept; a long password is scanned once with nothing
    skipped. On the pre-fix code 2 fail and 2 error (`server_secret_values_and_skips` did not exist, and the
    password was dropped); green after (`Ran 4 tests … OK`). `import tools.podman_e2e.aio` clean;
    `COMPLETENESS: PASS`.

- [x] 4.2 B48-01 `tools/podman_e2e/argv_probe.py:303` — `secret_forms` adds the base64 and base64url forms only when `len(encoded) >= 16`, so a short secret leaked in encoded form is scanned as absent. Acceptance: a test passes the base64 form of a 15-byte secret to `scan_trace_text` and expects `secret_found` true; red before the fix, green after.
  - Done: the sixteen-byte gate is gone; both encodings are built for every non-empty secret, with and without padding,
    and the docstring says why a floor here only chooses which leaks are invisible. A false hit fails a case
    loudly, a missed one reports a clean trace about a leak.
    `tests/test_argv_probe_short_secret.py` (4 cases, suite nonroot): a fifteen-byte secret is found raw, in
    base64, and in unpadded base64url through the shipped `scan_trace_text`, and an absent secret is not
    reported. On the pre-fix helper the two encoded cases fail (`secret_found` false); green after
    (`Ran 4 tests … OK`).

## 5. Fixtures hold no other-readable private material (1 task)

- [x] 5.1 B40-02 `tests/test_podman_traffic.py:2060` — the endpoint-fixture test asserts the copied TLS private key is exactly `0644`, pinning the world-readable mode `AioTopology.create()` applies instead of demanding `0600` (+1 more). Acceptance: with the fixture key written `0600` inside a `0700` directory the test asserts `0600` and fails on a `0644` key; red before the change, green after.
  - Done: `AioTopology.create()` copies the fixture certificate at `0644` and its **key** at `0600` (the directory was
    already `0700`), and the test names the mode it expects per file instead of `0644` for both, plus a new
    assertion that the directory itself is `0700`. The finding's "+1 more" was the fixture's own copy, not just
    the test's expectation: fixing only the assertion would have made it red on every run.
    `tests.test_podman_traffic.TestTrafficTopology.test_the_endpoint_leaf_is_issued_by_the_fixture_ca` is red
    on the pre-fix copy with `AssertionError: 420 != 384 : echo.key carries mode 0o644; the fixture's private
    key must not be readable by anyone but its owner`, green after (`Ran 1 test … OK`).

## 6. Redaction writes do not follow symlinks (1 task)

- [x] 6.1 B45-03 `tools/live_vps/redaction.py:65` — `write_redacted_text` creates the predictable `.<name>.tmp` through `write_text` with the default umask and no `O_CREAT|O_EXCL|O_NOFOLLOW`, applying `0600` only after the content is on disk (+1 more). Acceptance: a test plants a symlink at the temporary path and asserts the link target is left untouched and the write refused; red before the fix, green after.
  - Done: `write_redacted_text` creates the sibling with `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW` (and `O_CLOEXEC`),
    `fchmod`s that descriptor to the caller's mode **before** writing, writes and `fsync`s through it, renames,
    then `fsync`s the directory. A symlink at the path is refused with an `OSError` that names it; a regular
    leftover from an interrupted run is removed and retried once; on any failure the temporary is unlinked.
    `import os` moved to module level — the writer's own `os` call was the finding's "+1 more".
    `tests/test_redacted_writer_link.py` (3 cases, suite nonroot): a planted symlink is refused, its target keeps
    its bytes, the destination is not published and the link is not replaced; a normal write is `0600` with no
    temporary left; a stale regular temporary is replaced. On the pre-fix writer the symlink case is red (the
    content went through the link, and the link was published as the destination); green after
    (`Ran 3 tests … OK`).

## 7. Acceptance (2 tasks)

- [x] 7.1 Run the nonroot suite and the affected Podman/live cells; record the run directory and commit.
  - Done: on `c237756` (the merge of this branch into `spec/review-remediation`), which is the tree these
    runs mounted:
    `python3 tests/run_ci.py --suite nonroot` → `Ran 4043 tests in 3829.299s`, `OK (skipped=6)`, `rc=0`
    (log `/tmp/nonroot-suite-4.log`) — 22 tests more than the pre-merge tree, all new ones here;
    `artifacts/podman-e2e/podman-aio-20261202T004152-e5c30698` — `overall: PASS`, 124 cases, including
    `SUB-SERVED` (the short-password scan and the `secret_skipped` fact), `PINNED-INSTALLER-HOSTS` (the
    hosts-block report) and `AIO-UNREACHABLE`;
    `artifacts/podman-e2e/podman-multi-node-20261202T011455-77fda0c4` — `overall: PASS`, 136 cases,
    including `MN-ARGV-OBSERVER` (the encoded secret forms) and `MN-NODE-NAME`.
    Panel-only was not re-run: this branch edits no case or product file that topology exercises.
  - Not run: the live-VPS cells. The live runner is interactive-only (it prompts for the pair's addresses and
    confirmations), and the change's live-relevant edit — `write_redacted_text` — is covered by
    `tests.test_redacted_writer_link`; a live pair is the operator's contour, not this session's.
- [x] 7.2 Record, per finding, the failing assertion observed before the fix.
  - Red forms observed, in the order the tasks were closed:
    B05-03 — `tests.test_cleanup_guard` on the pre-guard script: `Ran 7 … FAILED (failures=6)`, with
    `GOWAVE_DIR=/srv/data` reaching `rm -rf` and a foreign tree's marker surviving only because the shim
    intercepted it.
    B03-02 — `tests.test_backup_path_injection`: both cases red, one showing the rendered
    `sqlite_online_backup('/tmp/…/panel'+open('…/PWNED','w')…` call, the other
    `SyntaxError: unterminated string literal`.
    B51-03 — `tests.test_hosts_block_json`: `ERROR` on both cases — `probe_json` cannot parse the report,
    which is exactly how the case lost its evidence.
    B57-01 — `tests.test_secret_scan_coverage`: 2 `FAIL` + 2 `ERROR`; `server_secret_values("abc123")`
    returned `[]` and the scan reported zero hits for a payload carrying it.
    B48-01 — `tests.test_argv_probe_short_secret`: the base64 and unpadded-base64url cases both `FAIL` with
    `secret_found` false for a fifteen-byte secret.
    B40-02 — `TestTrafficTopology.test_the_endpoint_leaf_is_issued_by_the_fixture_ca`:
    `AssertionError: 420 != 384 : echo.key carries mode 0o644; the fixture's private key must not be
    readable by anyone but its owner`.
    B45-03 — `tests.test_redacted_writer_link`: the symlink case `FAIL` — the content was written through
    the planted link and the link was published as the destination.
