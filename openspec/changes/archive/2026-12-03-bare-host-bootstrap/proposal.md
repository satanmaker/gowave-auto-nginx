# Proposal

## Why

All four base images this project supports are minimal. Measured on 2026-11-30 in the four references pinned by `tests/cases/images.lock.yaml` (amd64, rootful Podman, inventory taken with `--network=none`): `debian:12` (`Debian GNU/Linux 12 (bookworm)`), `debian:13` (`Debian GNU/Linux 13 (trixie)`), `ubuntu:24.04` (`Ubuntu 24.04.5 LTS`) and `ubuntu:26.04` (`Ubuntu 26.04.1 LTS`) all ship only `bash`, `apt-get`, `dpkg`, `tar` and `gzip` from the set this project needs — `git`, `sudo`, `curl`, `wget`, `python3` and `openssl` are absent from every one of them. A host without `sudo` is therefore the normal case, not a Debian quirk, and every documented way to obtain the tree begins with a tool the host does not have: the Quick start runs `git clone` and `sudo ./gowave-auto.sh`, and the installation section's fallback starts with `sudo apt-get`. A root login without `sudo` has no working documented route at all.

Two measured facts fix the documentation's shape:

- `apt-get update && apt-get install -y git ca-certificates` is sufficient. It installs Git (2.39.5 on Debian 12, 2.47.3 on Debian 13, 2.43.0 on Ubuntu 24.04, 2.53.0 on Ubuntu 26.04), and cloning over HTTPS succeeds on all four: `git ls-remote` returns the same `HEAD` (`12cd4528…`).
- `ca-certificates` must be named. On `debian:12`, `apt-get install -y --no-install-recommends git` leaves `ca-certificates` uninstalled and the clone fails with `server certificate verification failed. CAfile: none` (exit 128), while the default `APT::Install-Recommends "1"` pulls it in implicitly. A host that disables Recommends would otherwise fail on the documented line.

The installer itself never calls `sudo`: it needs root (`apt-get`, `systemctl`, `/run/lock`) and already bootstraps its own runtime packages (`python3`, `curl`, `ca-certificates`, `openssl`). A non-root run therefore gets as far as the first package installation and dies with a permission error instead of naming the precondition. For the record, the git-less alternative was measured too and deferred: `git` pulls 46–55 package records (about 118 MiB installed on Debian 12) against 17–26 for `curl` + `ca-certificates` (about 14 MiB on Debian 12).

## What Changes

- The Quick start block in both READMEs becomes root-first: one APT line installs `git` together with `ca-certificates`, then the clone, then the installer without `sudo`. Prose names the two variants — a sudo user prefixes the APT line and the installer with `sudo`; a host without `sudo` uses `su -` or installs `sudo` — without adding a second executable block.
- The installation section's "If Git is missing" fallback and the requirements row stop presenting `sudo` as the only route and stop naming Git as a prerequisite the installer cannot satisfy.
- New `require_root` guard in `modules/preflight.sh`, called by each mutating action (`install`, `node add`, `node rollback|remove`, `node reapply`, `channel`, `domain-change`, `uninstall`, `recover`) at the mutation boundary: after the argument/terminal contract and before the mutation lock, package installation or any systemd change. It exits `1` and writes an English stderr message naming root, `sudo` and `su -`. `status`, `health` and `node list` stay available without root.
- Tests: the pinned Quick start token list in `tests/test_readme.py` follows the new block, a new `TestRootPrecondition` proves the refusal happens before the fake `apt-get` is called and is registered in `tests/run_ci.py`, and the existing exit-`2` argument-contract tests stay unchanged.

Explicitly out of scope: a git-less tarball route, a `curl | bash` bootstrap script, a root guard on `backup`/`restore` (the backup script already names root where it needs it), and the stale image digests noticed while measuring (see Impact).

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `lifecycle-management`: a mutating subcommand refuses a non-root caller before the first mutation and names the supported route, while read-only subcommands stay available.

## Impact

`README.md`, `README.ru.md`, `modules/preflight.sh`, `gowave-auto.sh`, `modules/recovery.sh`, `tests/test_readme.py`, `tests/test_install_mode.py`, `tests/run_ci.py`. No new runtime dependency and no change to the package bootstrap: the installer keeps installing its own prerequisites, and the guard only replaces a later permission error with an earlier, named refusal.

Out of scope but observed: for `debian:12`, `debian:13` and `ubuntu:24.04`, the digest `tests/cases/images.lock.yaml` pins does not match the manifest a forced `podman pull --policy=always` wrote for the tag on 2026-11-30 (`sha256:1d04200c…`, `sha256:1c2fd309…`, `sha256:562111b8…` against pinned `sha256:268fb24c…`, `sha256:9c6e3814…`, `sha256:2198e4c6…`); `ubuntu:26.04` matches. Whether that is a stale pin or a manifest-list against platform-manifest difference is unsettled without a registry manifest query (`skopeo` is absent on this workstation). Regenerating the pins is a separate change, not this one.
