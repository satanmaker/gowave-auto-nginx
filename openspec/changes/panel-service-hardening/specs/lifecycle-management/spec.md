# lifecycle-management delta

## ADDED Requirements

### Requirement: Panel service policy established at installation

The installation module SHALL write the Panel service policy into the base unit it authors — `ProtectSystem=strict`, `ProtectHome`, `PrivateDevices`, `PrivateTmp`, `NoNewPrivileges`, `MemoryDenyWriteExecute`, `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`, `RestrictSUIDSGID`, `LockPersonality`, `UMask=0077`, and a capability bounding set limited to `CAP_NET_BIND_SERVICE` — and SHALL verify the effective values after the service starts. It SHALL NOT create a drop-in.

#### Scenario: A fresh installation serves the Panel under the policy

- **GIVEN** a fresh host whose Panel directory is `root:gowave` with mode `1770`
- **WHEN** the installation completes and the Panel is running
- **THEN** `systemctl show gowave.service` reports `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateDevices=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `MemoryDenyWriteExecute=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `UMask=0077` and `CapabilityBoundingSet=cap_net_bind_service`, and `/opt/gowave/gowave.db` is `0600 gowave:gowave`

#### Scenario: The policy is read from systemd, not from the unit file

- **GIVEN** an installation whose unit file states the policy
- **WHEN** the verification step reads the effective values and systemd reports a directive the unit did not set, or a value different from the declared one
- **THEN** the installation exits non-zero, names the directive that differs, and does not report the host as installed

#### Scenario: The first in-panel update leaves the effective policy unchanged

- **GIVEN** an installed host where the Panel offers an in-panel update
- **WHEN** the update runs to completion and the upstream `gowave.service.d/90-unprivileged.conf` appears
- **THEN** every value read from `systemctl show` before the update equals the value read after it, and `/opt/gowave/gowave.db` keeps the mode it had

#### Scenario: The installation creates no service drop-in

- **GIVEN** a completed installation
- **WHEN** the systemd unit directory is inspected
- **THEN** no `gowave.service.d/90-unprivileged.conf` exists, the declared policy lives in the base unit, and the upstream drop-in that a later in-panel update writes carries the same values

#### Scenario: A rerun keeps the policy and the data mode

- **GIVEN** an installed host whose Panel serves and whose database is `0600 gowave:gowave`
- **WHEN** the installation is rerun
- **THEN** the effective policy is unchanged, the database mode is unchanged, and the serving Panel is not restarted
