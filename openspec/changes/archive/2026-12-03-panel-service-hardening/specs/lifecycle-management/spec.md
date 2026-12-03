# lifecycle-management delta

## ADDED Requirements

### Requirement: Panel service policy established at installation

The installer SHALL establish the Panel sandbox in the project-owned base unit and verify the loaded policy and running Panel after installation. The policy SHALL keep the installation and update runtime directories writable to the service account without making other managed system paths writable. The installer SHALL NOT create a service drop-in.

#### Scenario: A fresh installation serves the Panel under the policy

- **GIVEN** a fresh host with a `root:gowave` Panel directory of mode `1770`
- **WHEN** installation completes
- **THEN** the running Panel is healthy, and systemd reports `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateDevices=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `MemoryDenyWriteExecute=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `UMask=0077`, `CapabilityBoundingSet=cap_net_bind_service`, and `ReadWritePaths` includes the managed Panel installation directory with no broader writable exception
- **AND** the service can write its database and update request directory; the live database is `0600 gowave:gowave`

#### Scenario: The policy is read from systemd, not from the unit file

- **GIVEN** an installation whose unit file states the policy
- **WHEN** systemd read-back is unavailable or a required property, writable path or database permission does not match
- **THEN** installation exits non-zero, identifies the missing or mismatched evidence and does not report success

#### Scenario: Resume does not restart an unverified Panel

- **GIVEN** a draft with a verified Panel checkpoint from an interrupted installation
- **WHEN** the operator resumes the draft
- **THEN** the installer rechecks the running service and its database without rewriting the unit or restarting the Panel
- **AND** if evidence is missing or does not match, resume exits non-zero, preserves the checkpoint and directs the operator to an explicit installer rerun to apply the policy

#### Scenario: The first in-panel update leaves the effective policy unchanged

- **GIVEN** a fresh compliant installation with a known eligible update whose policy matches the installer baseline
- **WHEN** the shipped helper completes the update and the Panel serves the target release
- **THEN** the upstream drop-in exists, the effective sandbox values (including writable paths) equal the pre-update values, and the database remains `0600 gowave:gowave`

#### Scenario: The installation creates no service drop-in

- **GIVEN** a fresh installation
- **WHEN** the systemd unit directory is inspected
- **THEN** the declared policy lives in the base unit and no `gowave.service.d/90-unprivileged.conf` exists

#### Scenario: A rerun migrates a legacy Panel

- **GIVEN** a running legacy Panel without the required sandbox or with a database more permissive than `0600`
- **WHEN** the operator reruns the installer
- **THEN** the database and existing SQLite sidecars become `0600 gowave:gowave`; if startup inputs or the running policy must change, installation restarts the Panel once to apply them and verifies the resulting invocation and health
- **AND** a pre-existing upstream drop-in is not deleted or rewritten by the installer; conflicting effective policy prevents a success result

#### Scenario: A rerun keeps the policy and the data mode

- **GIVEN** an already compliant running Panel with unchanged startup inputs
- **WHEN** installation is rerun
- **THEN** the database permissions and effective policy stay unchanged and the Panel keeps its systemd invocation
