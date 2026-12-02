# live-vps-e2e delta

## ADDED Requirements

### Requirement: Effective Panel service policy on the Master

After installation the live runner SHALL read the Panel's effective service policy from systemd on the Master and the database mode, so a policy the unit file states but systemd did not apply is a failure rather than a pass.

#### Scenario: Master reports the effective service policy

- **GIVEN** `gowave-auto.sh install` completed with exit code 0
- **WHEN** the runner reads `systemctl show gowave.service` on Master and stats `/opt/gowave/gowave.db`
- **THEN** `ProtectSystem` is `strict`, `ProtectHome`, `PrivateDevices`, `PrivateTmp`, `NoNewPrivileges`, `MemoryDenyWriteExecute`, `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`, `RestrictSUIDSGID` and `LockPersonality` are `yes`, `UMask` is `0077`, `CapabilityBoundingSet` is `cap_net_bind_service`, no `gowave.service.d/90-unprivileged.conf` exists, and the database is `0600 gowave:gowave`
