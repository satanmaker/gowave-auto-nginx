# Contributing to GoWave Auto NGINX

## Branching & Pull Request Workflow

| Вид изменения | Порядок интеграции |
|---|---|
| Самостоятельное изменение | `feature/<topic> → develop` |
| Составное изменение с зависимыми этапами | `feature/<stage> → feature/<topic> → develop` |
| Выпуск версии | `develop → main` |

- Самостоятельную и общую ветки создавайте от актуального `develop`. Для каждого этапа создавайте дочернюю ветку от актуальной общей ветки и направляйте PR обратно в неё. Начинайте зависимый этап после принятия предшественников в общую ветку и прохождения предусмотренных контрольных точек. В `develop` направляйте один итоговый PR готового изменения.
- До слияния дочернего PR проверьте затронутые сценарии, проведите независимое ревью и анализ влияния. Приложите результаты к PR: проверки для `develop` могут не запускаться на общей ветке. Используйте тот же порядок squash, что для PR в `develop`; удаляйте только принятую исходную ветку, не общую ветку назначения.
- `main` carries releases only; its release guard accepts pull requests only from this repository's `develop` branch.
- Use `feature/<topic>` for every working branch, including fixes, documentation and tests. Only `develop` and `main` are exempt.
- Never push directly to `develop` or `main`, including documentation and task checkoffs. The `develop` ruleset requires a pull request, allows only a squash merge (`allowed_merge_methods: ["squash"]`) and has no bypass actor.
- Merge pull requests into `develop` only after every required check is green and only with a squash merge, deleting the source branch: `gh pr merge <N> --squash --delete-branch`. Never use `--merge`, `--rebase` or `--admin`, and never keep or reuse merged feature branches. A red required check is fixed with another commit on the pull request branch.
- Never rewrite the history of `develop` or `main` (no force-push, `reset` or `rebase`). Squash your own commits inside the feature branch before merging.
- After a feature PR merges, run `git fetch --prune`, fast-forward the local target branch (the shared feature branch for a stage, `develop` for the final PR), and delete only the merged local source branch.
- Promote releases with a merge commit from `develop` into `main` (not a squash), so `develop` remains an ancestor of `main`; the release tag points to that merge commit.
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

## Standalone Static Contracts and Real Acceptance

The former five unittest suites, their `tests/run_ci.py` registry and the unit
CI jobs were removed. Behaviour is proved by real Podman topologies and the QEMU
cold-boot stand; static obligations are standalone commands that read real files,
the case catalog and the CI chain.

### Integration-Only Verification

- Do not add unit tests in any language or form: no test library, fake, mock,
  shadowed system command, prepared verdict dictionary, or isolated helper call
  — inside a test, a self-check, an audit, a heredoc or a CI step. A fault is
  proved by a real file, process or network condition and a real observable
  outcome; a fix reports the failing observation before and the passing one
  after.
- Every executable check is entered in `tests/cases/check-inventory.yaml`
  (path, location, fingerprint, category, behaviour, decision, rationale).
  `python3 -m tools.mock_audit` parses Python AST, Bash, heredocs and workflow
  `run:` steps over the whole tree. It rejects an unlisted check, a duplicate,
  a stale fingerprint and a new violation; `baseline_violations` may only shrink
  and must be empty before acceptance. Update the affected fingerprints when a
  check changes.
- Static audits and self-checks run their public command as a separate process
  on real temporary files. When a check or its interaction cannot be classified
  statically, the pull request must explain the real scenario, the observed
  result and why nothing observable is lost before acceptance.
- Controlled DNS, ACME, receiver and provider fixtures may vary the environment
  but must not replace the measured result. A local isolated measurement never
  confirms availability from another country or provider.

### Running Static Contracts

Run commands from the repository root on a development checkout as an ordinary
user. Prepare PyYAML explicitly when the interpreter does not ship it:

```bash
python3 -m venv .venv && . .venv/bin/activate
python3 -m pip install PyYAML

python3 -m tools.source_syntax --self-check
shellcheck --severity=error gowave-auto.sh gowave-node-auto.sh gowave-cleanup.sh \
  install.sh assets/backup/gowave-backup.sh modules/*.sh \
  tests/systemd/cold_boot.sh tests/systemd/guest/*.sh
openspec validate --all --strict
python3 -m tools.terminology_guard --self-check
python3 -m tools.readme_audit --self-check
python3 -m tools.ci_audit --self-check
python3 -m tools.mock_audit
python3 -m tools.mock_audit --self-check
python3 -m tools.runtime_inventory --self-check
python3 -m tools.verification_migration check
python3 -m tools.verification_migration self-check
python3 -m tools.podman_e2e.catalog check
python3 -m tools.podman_e2e.trace --strict
python3 -m tools.podman_e2e.gate --check
python3 -m tools.podman_e2e.harness_audit --self-check
python3 -m tools.test_map check
```

The change's `migration.yaml` records each original file, its baseline, promise,
substitution, decision and evidence. A closed source no longer in the tree is
kept in `closed_sources` with a replacement record; `replacement: pending` is
allowed there while real-run evidence is outstanding, and archiving requires
every row to be `proven`. `tools/podman_e2e/harness_audit.py`
checks result/v2 blocked descendants, `summary.json`, live status, `--only` and
`--reuse`, heavy-step budgets, image-cache pinning and the real pre-push CLI with
real files and child processes. [The test map](docs/TEST_MAP.md) is rendered from
the catalog, behaviors and traceability with `python3 -m tools.test_map generate`;
it is not a class registry.

### Local Podman Product Acceptance

Product acceptance provisions privileged systemd containers on a dedicated test
host with rootful Podman, cgroup v2, netavark/nftables, Python/PyYAML, disk and
outbound artifact access. Never run it on a deployed Panel or Node:

```bash
sudo python3 -m tools.run_podman_e2e --topology aio
sudo python3 -m tools.run_podman_e2e --topology multi-node
sudo python3 -m tools.run_podman_e2e --topology panel-only
```

The default distribution is `debian-13`; pass `--distribution` for the other
supported targets. See [the invocation reference](docs/PODMAN_E2E.md#invocation)
for aliases, matrix-defined budget ceilings and artifact checks. A passing run
proves only the selected topology, distribution and options, not all four
operating systems or a live VPS deployment.

### QEMU Install, Restore and Cold Boot

`tests/systemd/cold_boot.sh <distribution>` creates a writable overlay on the
verified cloud image in `tests/cases/qemu-images.lock.yaml`, installs the exact
runtime archive, backs up Panel and Node, cold-boots the same disk, restores the
archives and cold-boots again; it checks three distinct boot IDs, a fresh Panel
login, identical subscription bytes and a real external Xray transfer. It needs
QEMU with `qemu-img`, KVM for acceptance, Python with PyYAML and a container engine (see
`systemd-acceptance.yml`). The VM limits (QEMU user networking, Pebble fixture,
Hysteria2 external outbound) are in [discovery](docs/PODMAN_E2E_DISCOVERY.md).

### Pre-Push Acceptance Gate

Install the hook once per clone; from then on `git push` runs both full Podman
suites (`aio`, then `multi-node`) against the pinned fixtures before anything
leaves the machine, and blocks the push on the first failure:

```bash
python3 -m tools.pre_push_e2e --install-hook
```

The hook runs the gate as root because the suites provision privileged systemd
containers. `git push --no-verify` bypasses the hook; the required pull-request
checks then judge the change. The gate reads which topologies it covers from the
`gate:` list in `tests/cases/matrix.yaml`; never edit that list to make a push
pass.

---

## Licensing & Third-Party Notices

- Original code is licensed under **GNU GPL-3.0-only**.
- Interactions with upstream GoWave components (licensed under AGPL-3.0) occur exclusively across external network and REST APIs.
- Retain upstream attribution for `mozaroc` and `MHSanaei` in `THIRD_PARTY_NOTICES.md`.
