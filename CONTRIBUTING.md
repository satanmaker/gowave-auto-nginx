# Contributing to GoWave Auto NGINX

## Branching & Pull Request Workflow

- Target development pull requests at `develop`. `main` carries releases only; its release guard accepts pull requests only from this repository's `develop` branch.
- Merge pull requests into `develop` with a squash merge (one commit per pull request) and delete the source branch after a successful merge. Do not keep or reuse merged feature branches.
- Promote releases with a merge commit from `develop` into `main` (not a squash), so `develop` remains an ancestor of `main`; the release tag points to that merge commit.
- Feature branches should follow the naming scheme: `feature/<topic>`, `fix/<topic>`, or `docs/<topic>`.
- The Podman product-acceptance workflow runs on pull requests into `develop`, pushes to `develop`, and manual dispatch (recovery jobs exclude pushes). Lint/nonroot and root/integration workflows run on pull requests into `develop` and manual dispatch, not every feature-branch push.
- Keep pull requests focused on specific tasks or issues.
- All commits should have clear, descriptive commit messages referencing related tasks or specs.

---

## Developer checkout versus installation package

End users follow the installation-package commands in README. To change the
installer or run its tests, clone the complete source tree instead:

```bash
git clone --branch develop https://github.com/satanmaker/gowave-auto-nginx.git
cd gowave-auto-nginx
```

Keep product code and tests in the same commit. Only exact reviewed paths in
`packaging/runtime-files.txt` enter the user package; adding a runtime dependency
requires updating that list and testing the unpacked package without source-tree
fallback. Release formats, verification and the explicit publication procedure
are documented in [DISTRIBUTION.md](docs/DISTRIBUTION.md).

## Code & Engineering Standards

### 1. Shell Script Standards
- Target environment: `bash` on Ubuntu 24.04, Ubuntu 26.04, Debian 12, and Debian 13.
- Always include `set -Eeuo pipefail`, including in payloads streamed over SSH. `-E` propagates `ERR` traps into functions so failure-path rollback runs there too.
- Validate syntax using `bash -n <script>`.
- All shell scripts must pass `shellcheck --severity=error`.
- Always use `local` variables inside functions.

### 2. Python Standards
- Python code must be compatible with Python 3.10+; CI runs it on 3.12 (the default in Ubuntu 24.04).
- Use standard library modules wherever possible; minimize third-party pip dependencies.
- Follow PEP 8 style conventions.

### 3. Zero-Leak Credential Policy
- **Never expose secrets in `argv`**: CLI options must never accept passwords, private keys, or tokens directly in command arguments.
- Use `stdin` streaming or temporary mode `0600` files with automated cleanup traps.
- Remote node orchestration must use SSH stdin streaming (`remote_payload`) without creating unmanaged temporary files on remote hosts.

---

## 5-Suite Testing & Verification

The test suite enforces strict EUID privilege separation:

| Suite | Description | EUID Requirement | Runner |
|---|---|---|---|
| `nonroot` | ShellCheck, Python linting, NGINX compilation, config validation | `EUID != 0` | Host or CI Container |
| `root` | System user creation, permissions, UFW rules, Fail2ban | `EUID == 0` | Privileged CI Container |
| `integration` | SQLite online backup concurrency, GoWave REST API provisioning | `EUID != 0` | Host or Container |
| `services` | Live daemons, Xray handshakes, proxy streaming, subscription validation | `EUID != 0` | Unprivileged CI User |
| `systemd` | PID 1 cold boot, service persistence, crash recovery, reboot acceptance | `EUID == 0` (VM) | QEMU TCG Guest or Podman |

### Running Local Validation

Run commands from the repository root. Run `root` and `systemd` suites only in a
disposable test container or VM, never on an installed production host: they
exercise privileged host configuration and service changes. Rootful Podman
acceptance also provisions privileged systemd containers; use a dedicated test
host with the prerequisites in [the Podman guide](docs/PODMAN_E2E.md#prerequisites).
Do not treat a privilege check or a container boundary as proof of safety on a
production host.

0. **Prepare the Python environment** (the suite imports PyYAML; the CI job
   installs it explicitly, so a bare interpreter may lack it):
   ```bash
   python3 -m venv .venv && . .venv/bin/activate
   python3 -m pip install PyYAML
   ```

1. **Syntax & Completeness**:
   ```bash
   python3 -m tools.source_syntax
   python3 -m tools.source_syntax --self-check
   shellcheck --severity=error gowave-auto.sh gowave-node-auto.sh gowave-cleanup.sh install.sh assets/backup/gowave-backup.sh modules/*.sh tests/*.sh
   openspec validate --all --strict
   python3 -m tools.terminology_guard --self-check
   python3 -m tools.readme_audit --self-check
   python3 -m tools.ci_audit --self-check
   python3 -m tools.runtime_inventory
   python3 -m tools.runtime_inventory --self-check
   python3 -m tools.podman_e2e.catalog check
   python3 -m tools.podman_e2e.trace --strict
   python3 -m tools.podman_e2e.gate --check
   python3 tests/run_ci.py --check-completeness
   ```

   During the user-journey migration, audit the full source inventory separately:
   ```bash
   python3 -m tools.verification_migration check
   python3 -m tools.verification_migration self-check
   ```
   The change's `migration.yaml` records each original file, its SHA-256 and test
   methods, promises, substitutions, replacement decision and required evidence.
   A passing inventory check proves coverage of source files only: `pending`
   replacements do not prove product acceptance. Review the mapping whenever a
   source changes. Move a removed source to `closed_sources` only after recording
   its proven replacement; do not discard its original baseline.

2. **Unprivileged CI Suite**:
   ```bash
   python3 tests/run_ci.py --suite nonroot
   python3 tests/run_ci.py --suite integration
   ```
   Every class of both suites is listed with the behaviour it proves, its file
   and its line in [the test map](docs/TEST_MAP.md); read that page before
   searching `tests/` for the class that covers a change. The page is generated
   from `tests/run_ci.py` — `python3 -m tools.test_map generate` after adding a
   class, and `python3 -m tools.test_map check` is the gate that notices a stale
   page.

3. **Local Podman Product Acceptance** (dedicated test host only):
   ```bash
   sudo python3 -m tools.run_podman_e2e --topology aio
   sudo python3 -m tools.run_podman_e2e --topology multi-node
   sudo python3 -m tools.run_podman_e2e --topology panel-only
   ```
   These are the product-acceptance entrypoints used by CI; the older transport
   testbed under `tests/` remains separate and is not a substitute for them. The
   default distribution is `debian-13`; use `--distribution`
   explicitly for the other targets. See [the invocation reference](docs/PODMAN_E2E.md#invocation)
   for the supported aliases, matrix-defined budget ceilings and artifact checks.
   A passing run proves only the selected topology, distribution and options,
   not all four supported operating systems or a live VPS deployment.

4. **Pre-Push Acceptance Gate**:
   Install the hook once per clone; from then on `git push` runs both full
   Podman suites (`aio`, then `multi-node`) against the pinned fixtures before
   anything leaves the machine, and blocks the push on the first failure:
   ```bash
   python3 -m tools.pre_push_e2e --install-hook
   ```
   The suites provision privileged systemd containers, so the hook runs the gate
   as root and `sudo` may prompt interactively. `git push --no-verify` bypasses
   the hook; the required pull-request checks then judge the change. The gate
   reads which topologies it covers from the `gate:` list in
   `tests/cases/matrix.yaml` — never edit the list to make a push pass.

---

## Licensing & Third-Party Notices

- Original code is licensed under **GNU GPL-3.0-only**.
- Interactions with upstream GoWave components (licensed under AGPL-3.0) occur exclusively across external network and REST APIs.
- Retain upstream attribution for `mozaroc` and `MHSanaei` in `THIRD_PARTY_NOTICES.md`.
