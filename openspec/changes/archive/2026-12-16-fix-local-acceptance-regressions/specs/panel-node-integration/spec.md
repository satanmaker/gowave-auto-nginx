# Spec Delta: Panel-Node Integration

## ADDED Requirements

### Requirement: Remote node compensation confines geodata timer cleanup to NODE_HOST_ROOT
Remote node rollback compensation (`compensate_remote_node`) SHALL prefix all geodata refresh systemd unit, executor script, and state marker deletions with the resolved `NODE_HOST_ROOT` root so isolated tests and root-prefixed runs cannot delete files from `/`.

#### Scenario: Isolated NODE_HOST_ROOT compensation preserves live host files
- **GIVEN** `compensate_remote_node` executes with `NODE_HOST_ROOT` set to an isolated directory and `_NODE_SERVICE_WAS_ACTIVE=0`
- **WHEN** compensation removes geodata refresh timer artifacts
- **THEN** only paths beneath `NODE_HOST_ROOT` are deleted and `/usr/local/lib/gowave-node/geodata_refresh.py` and systemd units on `/` remain untouched

#### Scenario: Default production NODE_HOST_ROOT cleans host units
- **GIVEN** `NODE_HOST_ROOT` is unset or `/` on a failed initial Remote node install
- **WHEN** `compensate_remote_node` runs
- **THEN** `/etc/systemd/system/gowave-geodata-refresh.{timer,service}`, `/usr/local/lib/gowave-node/geodata_refresh.py`, and `/var/lib/gowave-node/geodata-refresh/timer-initialized` are removed

### Requirement: Local geodata timer readiness tolerates transient Panel-Node resync
Timer installation (`_install_local_geodata_timer_locked`) MUST perform a bounded retry when `read_node_internal_config` or `check_hot_reload_ready` reports a transient `GeodataHotReloadUnsupportedError` immediately after profile reconciliation, and UFW before-image rollback MUST quiesce `fail2ban` and emit a normalized ruleset diff on mismatch across all shipped `firewall_image.py` copies.

#### Scenario: Transient empty geodata.cron converges within retry window
- **WHEN** `/internal/get-config` transiently returns an empty or pre-sync `geodata.cron` immediately after profile convergence and stabilizes within the retry deadline
- **THEN** `_install_local_geodata_timer_locked` retries, observes `@every 15m`, and installs and enables the geodata refresh timer

#### Scenario: Firewall before-image rollback stops fail2ban and surfaces diffs
- **WHEN** UFW rollback restores `iptables`/`ip6tables` before-images while `fail2ban` is installed or when a post-restore ruleset differs
- **THEN** all four synchronized firewall helper copies quiesce `fail2ban` before restoring rules and print the unified normalized diff if verification still fails
