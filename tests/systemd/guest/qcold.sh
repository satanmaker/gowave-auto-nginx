#!/usr/bin/env bash
set -Eeuo pipefail

phase="$(cat /var/lib/qemu/phase 2>/dev/null || printf 'install')"
boot_id="$(cat /proc/sys/kernel/random/boot_id)"
printf 'QCOLD_PHASE=%s BOOT_ID=%s\n' "$phase" "$boot_id"

case "$phase" in
    install)
        export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
        export DEBIAN_FRONTEND=noninteractive
        ca_sha="$(sha256sum /etc/gowave-fixture/fixture-root.crt | awk '{print $1}')"
        export GOWAVE_ACME_SERVER="https://pebble.testbed.internal:14000/dir"
        export GOWAVE_ACME_TEST_MODE=1
        export GOWAVE_ACME_TEST_CA_FILE=/etc/gowave-fixture/fixture-root.crt
        export GOWAVE_ACME_TEST_CA_SHA256="$ca_sha"
        export GOWAVE_TLS_CA_FILE=/etc/gowave-fixture/issued-root.crt
        export GOWAVE_PODMAN_TEST_MODE=1
        export GOWAVE_PODMAN_PANEL_ADDRESS=10.0.2.15
        export GOWAVE_PODMAN_NETWORK_CIDR=10.0.2.0/24
        export GOWAVE_PANEL_VERSION="${GOWAVE_PANEL_VERSION:-1.5.1}"
        export GOWAVE_NODE_VERSION="${GOWAVE_NODE_VERSION:-1.1.7}"
        export XRAY_SERVER_VERSION="${XRAY_SERVER_VERSION:-26.12.22}"
        export GOWAVE_COVER_DOMAIN="cover.qemu.testbed.internal"
        export GOWAVE_COVER_WWW=yes
        export GOWAVE_REACHABILITY=never
        bash /opt/gowave-runtime/gowave-auto.sh install \
            panel.qemu.testbed.internal reality.qemu.testbed.internal e2e@testbed.internal
        install -d -m 0700 /var/lib/qemu/backup
        (
            umask 077
            bash /opt/gowave-runtime/gowave-auto.sh backup --type panel \
                /var/lib/qemu/backup/panel.tar.gz
            bash /opt/gowave-runtime/gowave-auto.sh backup --type node \
                /var/lib/qemu/backup/node.tar.gz
        ) >/var/lib/qemu/backup.log 2>&1
        chmod 0600 /var/lib/qemu/backup/panel.tar.gz /var/lib/qemu/backup/node.tar.gz
        printf '%s\n' "$boot_id" > /var/lib/qemu/install.boot
        printf 'coldboot-installed\n' > /var/lib/qemu/phase
        sync
        printf 'QCOLD_INSTALL_OK install_boot_id=%s\n' "$boot_id"
        systemctl poweroff -f
        ;;
    coldboot-installed|coldboot-restored)
        printf 'QCOLD_READY phase=%s boot_id=%s\n' "$phase" "$boot_id"
        exit 0
        ;;
    *)
        printf 'QCOLD_UNKNOWN_PHASE=%s\n' "$phase" >&2
        exit 1
        ;;
esac
