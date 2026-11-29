# Tasks

## 1. Destructive cleanup resolves its paths (1 task)

- [ ] 1.1 B05-03 `gowave-cleanup.sh:9` — `gowave-cleanup.sh` builds its delete list straight from `GOWAVE_DIR`, `NODE_DIR`, `STATE_DIR`, `WWW_GOWAVE` and `WWW_ACME` and runs `rm -rf -- "$d"` with no `realpath -m` / `require_tree_under` guard, while the banner shows only the defaults (+1 more). Acceptance: a test exports `GOWAVE_DIR=/srv/data` and asserts the run refuses before deleting anything, and that the defaults and an override below an owned root are printed and removed; red before the fix, green after.

## 2. No operator value becomes code (1 task)

- [ ] 2.1 B03-02 `assets/backup/gowave-backup.sh:321` — `$gowave_dir` and `$RECOVERY_STORE` are interpolated into the `python3 -c` source inside single-quoted literals instead of reaching the program through `sys.argv`, so an apostrophe or a newline in a path closes the literal and runs as Python (+1 more). Acceptance: a test backs up a `dir` containing a quote and a newline and asserts the backup completes with the injected payload not executed, failing on the current code (SyntaxError, or the payload's marker written); red before the fix, green after.

## 3. Host payloads are serialized (1 task)

- [ ] 3.1 B51-03 `tools/podman_e2e/hosts_block.py:100` — the probe's `printf` drops `"$address"` into a JSON string position without `json_string`, unlike `$HOST` and `$resolution`, so a quote or backslash in the address yields invalid JSON. Acceptance: a test calls `hosts_block_facts` with an address holding a quote and a newline and asserts the emitted report parses and carries the address verbatim; red before the fix, green after.

## 4. Credential scans cover every length and encoding (2 tasks)

- [ ] 4.1 B57-01 `tools/podman_e2e/panel_surface.py:702` — `server_secret_values` drops admin passwords shorter than `MIN_SCANNED_SECRET_LENGTH` (8) without reporting the drop, so a 1–7 character password never becomes a needle while `secret_needles >= 2` still passes on `APP_SECRET` and `SECRET_KEY` (+2 more). Acceptance: a test feeds a six-character admin password through `server_secret_values` and asserts it comes back as a needle and that a subscription carrying it reports `secret_hits >= 1`; red before the fix, green after.

- [ ] 4.2 B48-01 `tools/podman_e2e/argv_probe.py:303` — `secret_forms` adds the base64 and base64url forms only when `len(encoded) >= 16`, so a short secret leaked in encoded form is scanned as absent. Acceptance: a test passes the base64 form of a 15-byte secret to `scan_trace_text` and expects `secret_found` true; red before the fix, green after.

## 5. Fixtures hold no other-readable private material (1 task)

- [ ] 5.1 B40-02 `tests/test_podman_traffic.py:2060` — the endpoint-fixture test asserts the copied TLS private key is exactly `0644`, pinning the world-readable mode `AioTopology.create()` applies instead of demanding `0600` (+1 more). Acceptance: with the fixture key written `0600` inside a `0700` directory the test asserts `0600` and fails on a `0644` key; red before the change, green after.

## 6. Redaction writes do not follow symlinks (1 task)

- [ ] 6.1 B45-03 `tools/live_vps/redaction.py:65` — `write_redacted_text` creates the predictable `.<name>.tmp` through `write_text` with the default umask and no `O_CREAT|O_EXCL|O_NOFOLLOW`, applying `0600` only after the content is on disk (+1 more). Acceptance: a test plants a symlink at the temporary path and asserts the link target is left untouched and the write refused; red before the fix, green after.

## 7. Acceptance (2 tasks)

- [ ] 7.1 Run the nonroot suite and the affected Podman/live cells; record the run directory and commit.
- [ ] 7.2 Record, per finding, the failing assertion observed before the fix.
