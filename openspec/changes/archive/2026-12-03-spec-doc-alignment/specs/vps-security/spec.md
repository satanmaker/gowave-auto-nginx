# VPS security delta

## MODIFIED Requirements

### Requirement: Optional Swap Space Management

The security subsystem SHALL provide filesystem-aware swap allocation (1 GiB): `dd if=/dev/zero` on XFS, `btrfs filesystem mkswapfile` on Btrfs, and `fallocate` with a `dd` fallback on other filesystems, safely detecting existing swap and container virtualization limitations.

#### Scenario: Swap creation on low-memory VPS

- **GIVEN** a KVM VPS with <= 1GB RAM and no active swap
- **WHEN** swap configuration is evaluated
- **THEN** it verifies that unmanaged `/swapfile` does not exist (refusing to overwrite), creates a 1GB swap file using the filesystem-appropriate tool (Btrfs via `btrfs filesystem mkswapfile`, XFS via `dd`, others via `fallocate` with a `dd` fallback), sets mode 0600, activates via `swapon`, and persists to `/etc/fstab` atomically only after successful activation.

#### Scenario: Skip swap on containerized environments

- **GIVEN** an LXC or OpenVZ container where `swapon` is restricted
- **WHEN** swap configuration is evaluated
- **THEN** swap creation is skipped gracefully without raising a fatal error.
