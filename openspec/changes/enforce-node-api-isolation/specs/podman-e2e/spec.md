## MODIFIED Requirements

### Requirement: Security and network isolation verification

The framework MUST test SSH trust, mTLS authentication, and network policy from independent trusted and untrusted origins. It MUST verify Node API isolation across the transitions defined by `UFW Firewall Port Lockdown` in `vps-security`.

#### Scenario: Unauthorized management access

- **WHEN** an untrusted client attempts SSH or management-plane access to the Node
- **THEN** the connection is denied
- **AND** an allowed management client continues to connect using the configured trust material
- **AND** до, во время и после перехода новые подключения сопоставляются с действующими правилами и слушателями для каждой включённой семьи адресов; отказ mTLS после успешного запрещённого TCP-подключения не засчитывается как сетевая изоляция
- **AND** на сервере «Только панель» вместо разрешённого подключения к локальной ноде проверяются контрольный порт, отсутствие ноды, её слушателя и разрешения; неполные наблюдения исключают успех

#### Scenario: SSH host-key pinning rejects mismatch and supports rotation

- **GIVEN** the Control-to-Panel or Panel-to-Node SSH connection uses a pinned host key
- **WHEN** the peer presents a different key without an authorized rotation procedure
- **THEN** the SSH operation fails before executing a remote command
- **AND** after the expected key is rotated through an explicit trust-update step, the new key is accepted and the old key is rejected

#### Scenario: mTLS rejects invalid client certificates

- **WHEN** the caller presents a missing, untrusted, or expired client certificate
- **THEN** the Node rejects the TLS handshake before the application handler
- **AND** a valid replacement certificate restores the authorized path
- **AND** certificate revocation is tested only when the deployed trust mechanism actually enforces CRL/OCSP or an equivalent denylist; otherwise the revocation case is NOT_APPLICABLE with the mechanism limitation recorded
