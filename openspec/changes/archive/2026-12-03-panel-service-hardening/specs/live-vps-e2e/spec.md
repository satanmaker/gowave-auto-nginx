# live-vps-e2e delta

## ADDED Requirements

### Requirement: Effective Panel service policy on the Master

The live runner SHALL verify the running Panel's effective sandbox and database permissions after fresh installation on the Master in All-in-One and Multi-Node deployments. The equivalent Podman probe SHALL run in both topologies. The live probe SHALL NOT trigger an update.

#### Scenario: Master reports the effective service policy

- **GIVEN** a fresh Master installation completed with exit code 0
- **WHEN** the runner reads `systemctl show gowave.service` on Master and stats `/opt/gowave/gowave.db`
- **THEN** the service is active, `ProtectSystem` is `strict`, `ProtectHome`, `PrivateDevices`, `PrivateTmp`, `NoNewPrivileges`, `MemoryDenyWriteExecute`, `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`, `RestrictSUIDSGID` and `LockPersonality` are `yes`, `UMask` is `0077`, `CapabilityBoundingSet` is `cap_net_bind_service`, and `ReadWritePaths` includes `/opt/gowave` without a broader writable exception
- **AND** no `gowave.service.d/90-unprivileged.conf` exists and the database is `0600 gowave:gowave`
