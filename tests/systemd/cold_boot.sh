#!/usr/bin/env bash
# QEMU cold-boot acceptance: install and restore from one runtime candidate,
# power-cycle the same disk, and verify the new boot ID, a fresh Panel login
# and the same subscription from outside the VM.
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GUEST_DIR="$REPO_ROOT/tests/systemd/guest"
HOST_CHECKS="$REPO_ROOT/tests/systemd/qemu_host_checks.py"
DISTRO="${1:-all}"
RUNTIME_ARCHIVE="${RUNTIME_ARCHIVE:-}"
EVIDENCE_DIR="${EVIDENCE_DIR:-/tmp/gowave-qemu-evidence}"
KEEP_WORK="${KEEP_WORK:-0}"

hosts_marker="# gowave-qemu-cold-$$"

cleanup() {
    local rc=$?
    set +e
    for pid in "${TUNNEL_PIDS[@]:-}"; do
        [[ -n "$pid" ]] && kill "$pid" 2>/dev/null
    done
    for pid in "${QEMU_PIDS[@]:-}"; do
        [[ -n "$pid" ]] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null
    done
    if [[ -n "${ECHO_PID:-}" ]]; then
        kill "$ECHO_PID" 2>/dev/null
        wait "$ECHO_PID" 2>/dev/null
    fi
    if [[ -n "${ENGINE:-}" ]]; then
        for cid in "${TRACKED_CONTAINERS[@]:-}"; do
            [[ -n "$cid" ]] && "$ENGINE" rm -f "$cid" >/dev/null 2>&1
        done
        for tag in "${TRACKED_TAGS[@]:-}"; do
            [[ -n "$tag" ]] && "$ENGINE" rmi -f "$tag" >/dev/null 2>&1
        done
        if [[ -n "${PEBBLE_NAME:-}" ]]; then
            "$ENGINE" rm -f "$PEBBLE_NAME" >/dev/null 2>&1
        fi
    fi
    if [[ -n "${ECHO_ALIAS:-}" && "${ECHO_ALIAS_ADDED:-0}" == "1" ]]; then
        ip addr del "${ECHO_ALIAS}/32" dev lo >/dev/null 2>&1
    fi
    hosts_remove "$hosts_marker"
    if [[ -n "${CREDENTIALS_DIR:-}" ]]; then
        case "$CREDENTIALS_DIR" in
            /run/gowave-qemu-credentials-*)
                rm -f -- "$CREDENTIALS_DIR"/credentials-*.txt
                rmdir -- "$CREDENTIALS_DIR" 2>/dev/null
                ;;
        esac
    fi
    local unmount_failed=0
    for mount_point in "${MOUNTS[@]:-}"; do
        [[ -n "$mount_point" ]] || continue
        if ! awk -v target="$mount_point" '$2 == target { found = 1 } END { exit(found ? 0 : 1) }' /proc/mounts; then
            continue
        fi
        if ! umount "$mount_point" 2>/dev/null && ! umount -l "$mount_point" 2>/dev/null; then
            unmount_failed=1
            echo "cleanup: could not unmount $mount_point; keeping $WORK_DIR_CUR" >&2
        fi
    done
    if [[ "$unmount_failed" == "0" && -n "${WORK_DIR_CUR:-}" && "$KEEP_WORK" != "1" ]]; then
        if [[ "$WORK_DIR_CUR" == /tmp/gowave-qemu-cold-* && "$WORK_DIR_CUR" != "/tmp" ]]; then
            rm -rf -- "$WORK_DIR_CUR"
        fi
    fi
    exit "$rc"
}

hosts_write() {
    python3 - "$1" <<'PY'
import os
import sys
import tempfile

path = "/etc/hosts"
try:
    lines = open(path, encoding="utf-8").read().splitlines()
except OSError:
    lines = []
lines = [line for line in lines if "gowave-qemu-cold-" not in line]
marker = sys.argv[1]
if marker:
    lines.append(
        "127.0.0.1 panel.qemu.testbed.internal reality.qemu.testbed.internal "
        "cover.qemu.testbed.internal " + marker
    )
text = "\n".join(lines) + "\n"
directory = os.path.dirname(path) or "."
fd, temporary = tempfile.mkstemp(prefix=".hosts-gowave-", dir=directory)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temporary, 0o644)
    os.replace(temporary, path)
except Exception:
    try:
        os.unlink(temporary)
    except OSError:
        pass
    raise
PY
}

hosts_add() {
    hosts_write "$1"
}

hosts_remove() {
    local marker="$1"
    [[ -z "$marker" ]] && return 0
    [[ -r /etc/hosts ]] || return 0
    hosts_write ""
}

require_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        echo "cold_boot.sh must run as root (QEMU port forwarding and the loop disk)" >&2
        exit 1
    fi
}

detect_engine() {
    if [[ -n "${CONTAINER_ENGINE:-}" ]]; then
        ENGINE="$CONTAINER_ENGINE"
    elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
        ENGINE="docker"
    elif command -v podman >/dev/null 2>&1 && podman info >/dev/null 2>&1; then
        ENGINE="podman"
    else
        echo "no working container engine is available" >&2
        exit 1
    fi
}

distro_params() {
    case "$1" in
        ubuntu-24.04|ubuntu24)
            SLUG="ubuntu-24.04"
            KERNEL_PACKAGES="linux-image-virtual initramfs-tools"
            ;;
        ubuntu-26.04|ubuntu26)
            SLUG="ubuntu-26.04"
            KERNEL_PACKAGES="linux-image-virtual initramfs-tools"
            ;;
        debian-12|debian12)
            SLUG="debian-12"
            KERNEL_PACKAGES="linux-image-amd64 initramfs-tools"
            ;;
        debian-13|debian13)
            SLUG="debian-13"
            KERNEL_PACKAGES="linux-image-amd64 initramfs-tools"
            ;;
        *)
            echo "usage: $0 [ubuntu24|ubuntu26|debian12|debian13|all]" >&2
            exit 2
            ;;
    esac
    BASE_IMAGE="$(python3 - "$REPO_ROOT" "$SLUG" <<'PY'
import sys
from pathlib import Path
import yaml

root = Path(sys.argv[1])
lock = yaml.safe_load((root / "tests/cases/images.lock.yaml").read_text(encoding="utf-8"))
image = lock["images"][sys.argv[2]]
print(f"{image['reference']}@{image['digest']}")
PY
)"
}

prepare_fixture() {
    local fixture="$1"
    mkdir -p "$fixture"
    chmod 0700 "$fixture"
    PYTHONPATH="$REPO_ROOT" python3 - "$fixture" <<'PY'
import sys
from pathlib import Path
from tools.podman_e2e import acme_fixture

acme_fixture.prepare_acme_directory(Path(sys.argv[1]))
PY
}

start_pebble() {
    local fixture="$1"
    PEBBLE_NAME="gowave-qemu-pebble-$$"
    PEBBLE_IMAGE="$(python3 - "$REPO_ROOT" <<'PY'
import sys
from pathlib import Path
import yaml
lock = yaml.safe_load(Path(sys.argv[1], "tests/cases/images.lock.yaml").read_text(encoding="utf-8"))
image = lock["images"]["acme-pebble"]
print(image["reference"] + "@" + image["digest"])
PY
)"
    "$ENGINE" rm -f "$PEBBLE_NAME" >/dev/null 2>&1 || true
    if ! "$ENGINE" image inspect "$PEBBLE_IMAGE" >/dev/null 2>&1; then
        "$ENGINE" pull -q "$PEBBLE_IMAGE" >/dev/null
    fi
    python3 - "$fixture/pebble-config.json" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
data = json.loads(path.read_text(encoding="utf-8"))
data["pebble"]["listenAddress"] = "127.0.0.1:14000"
data["pebble"]["managementListenAddress"] = "127.0.0.1:15000"
path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
PY
    "$ENGINE" run -d --name "$PEBBLE_NAME" --network host \
        --add-host panel.qemu.testbed.internal:127.0.0.1 \
        --add-host reality.qemu.testbed.internal:127.0.0.1 \
        --add-host cover.qemu.testbed.internal:127.0.0.1 \
        -v "$fixture:/fixtures/acme:ro" \
        -e PEBBLE_WFE_NONCEREJECT=0 -e PEBBLE_AUTHZREUSE=0 \
        "$PEBBLE_IMAGE" -config /fixtures/acme/pebble-config.json >/dev/null
    local issued="$2"
    local bundle="$3"
    PYTHONPATH="$REPO_ROOT" python3 - "$fixture/fixture-root.crt" "$issued" "$bundle" <<'PY'
import sys
import time
from pathlib import Path
from tools.podman_e2e import acme_fixture

ca = Path(sys.argv[1])
issued_path = Path(sys.argv[2])
bundle_path = Path(sys.argv[3])
deadline = time.monotonic() + 60
last = None
while time.monotonic() < deadline:
    try:
        root = acme_fixture.fetch_issued_root("127.0.0.1", ca, timeout=5, port=15000)
        issued_path.write_text(root, encoding="utf-8")
        bundle_path.write_text(
            ca.read_text(encoding="utf-8").rstrip("\n") + "\n" + root.rstrip("\n") + "\n",
            encoding="utf-8",
        )
        break
    except Exception as exc:  # the fixture needs a moment after start
        last = exc
        time.sleep(1)
else:
    raise SystemExit(f"Pebble did not publish its issued root: {last}")
PY
}

build_rootfs() {
    local work="$1"
    local tag="gowave-qemu-cold:$SLUG"
    "$ENGINE" build -q -t "$tag" \
        -f "$REPO_ROOT/tests/Containerfile.qemu" \
        --build-arg "BASE_IMAGE=$BASE_IMAGE" \
        --build-arg "KERNEL_PACKAGES=$KERNEL_PACKAGES" \
        "$REPO_ROOT/tests"
    TRACKED_TAGS+=("$tag")
    local cid
    cid="$("$ENGINE" create "$tag")"
    TRACKED_CONTAINERS+=("$cid")
    "$ENGINE" export "$cid" -o "$work/rootfs.tar"
    "$ENGINE" rm "$cid" >/dev/null
    "$ENGINE" rmi "$tag" >/dev/null 2>&1 || true
    mkdir -p "$work/rootfs"
    tar -xf "$work/rootfs.tar" -C "$work/rootfs"
    rm -f "$work/rootfs.tar"
    KERNEL="$(find "$work/rootfs/boot" -maxdepth 1 -name 'vmlinuz-*' | sort -V | tail -1)"
    local version="${KERNEL##*/vmlinuz-}"
    INITRD="$work/rootfs/boot/initrd.img-$version"
    [[ -s "$KERNEL" && -s "$INITRD" ]] || {
        echo "rootfs for $SLUG carries no kernel/initrd" >&2
        exit 1
    }
}

prepare_guest_rootfs() {
    local work="$1"
    local fixture="$2"
    local issued="$3"
    local bundle="$4"
    local root="$work/rootfs"
    local ssh_key="$work/ssh-key"
    rm -f "$root/etc/machine-id" "$root/etc/resolv.conf" "$root/.dockerenv"
    mkdir -p "$root/etc/systemd/network" \
        "$root/etc/systemd/system/multi-user.target.wants" \
        "$root/etc/gowave-fixture" "$root/opt/gowave-runtime" \
        "$root/var/lib/qemu" "$root/usr/local/sbin" "$root/root/.ssh"
    chmod 0700 "$root/root/.ssh"
    cat > "$root/etc/systemd/network/20-eth.network" <<'NET'
[Match]
Name=eth0
[Network]
Address=10.0.2.15/24
Gateway=10.0.2.2
DNS=10.0.2.3
NET
    local networkd=/lib/systemd/system/systemd-networkd.service
    [[ -e "$root$networkd" ]] || networkd=/usr/lib/systemd/system/systemd-networkd.service
    ln -sf "$networkd" "$root/etc/systemd/system/multi-user.target.wants/systemd-networkd.service"
    printf 'nameserver 10.0.2.3\n' > "$root/etc/resolv.conf"
    printf '%s\n' "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" > "$root/etc/machine-id"
    chmod 0444 "$root/etc/machine-id"
    ln -sf /dev/null "$root/etc/systemd/system/systemd-firstboot.service"
    cat > "$root/etc/hosts" <<'HOSTS'
127.0.0.1 localhost
10.0.2.2 pebble.testbed.internal
10.0.2.15 panel.qemu.testbed.internal
10.0.2.15 reality.qemu.testbed.internal
10.0.2.15 cover.qemu.testbed.internal
10.0.2.15 qemu.testbed.internal
HOSTS
    cp "$fixture/fixture-root.crt" "$root/etc/gowave-fixture/fixture-root.crt"
    cp "$issued" "$root/etc/gowave-fixture/issued-root.crt"
    cp "$bundle" "$root/etc/gowave-fixture/ca-bundle.crt"
    tar -xzf "$RUNTIME_ARCHIVE" -C "$root/opt/gowave-runtime"
    chmod +x "$root/opt/gowave-runtime/gowave-auto.sh" \
        "$root/opt/gowave-runtime/gowave-node-auto.sh" \
        "$root/opt/gowave-runtime/gowave-cleanup.sh" 2>/dev/null || true
    cp "$GUEST_DIR/qcold.sh" "$root/usr/local/sbin/qcold.sh"
    cp "$GUEST_DIR/qrestore.sh" "$root/usr/local/sbin/qrestore.sh"
    chmod 0755 "$root/usr/local/sbin/qcold.sh" "$root/usr/local/sbin/qrestore.sh"
    local ssh_service=/lib/systemd/system/ssh.service
    [[ -e "$root$ssh_service" ]] || ssh_service=/usr/lib/systemd/system/ssh.service
    ln -sf "$ssh_service" "$root/etc/systemd/system/multi-user.target.wants/ssh.service"
    if [[ ! -e "$root/etc/ssh/ssh_host_ed25519_key" ]]; then
        ssh-keygen -q -t ed25519 -N '' -f "$root/etc/ssh/ssh_host_ed25519_key"
    fi
    ssh-keygen -q -t ed25519 -N '' -f "$ssh_key"
    cp "$ssh_key.pub" "$root/root/.ssh/authorized_keys"
    chmod 0600 "$root/root/.ssh/authorized_keys"
    cat > "$root/etc/systemd/system/qcold.service" <<'UNIT'
[Unit]
Description=gowave QEMU cold boot phase
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/qcold.sh
StandardOutput=journal+console
StandardError=journal+console
[Install]
WantedBy=multi-user.target
UNIT
    ln -sf ../qcold.service "$root/etc/systemd/system/multi-user.target.wants/qcold.service"
    printf 'install\n' > "$root/var/lib/qemu/phase"
    chmod 0700 "$root/var/lib/qemu"
}

ssh_run() {
    ssh -i "$SSH_KEY" -p 2222 \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o ConnectTimeout=5 -o BatchMode=yes \
        root@127.0.0.1 "$@"
}

wait_marker() {
    local log="$1"
    local pattern="$2"
    local deadline=$((SECONDS + 180))
    while (( SECONDS < deadline )); do
        if grep -qE "$pattern" "$log" 2>/dev/null; then
            return 0
        fi
        sleep 1
    done
    echo "guest did not print $pattern in $log" >&2
    tail -60 "$log" >&2
    return 1
}

wait_ssh() {
    local deadline=$((SECONDS + 180))
    while (( SECONDS < deadline )); do
        if ssh_run true >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    echo "guest ssh did not become reachable" >&2
    return 1
}

wait_services() {
    local deadline=$((SECONDS + 180))
    while (( SECONDS < deadline )); do
        if ssh_run "systemctl is-active --quiet nginx.service && systemctl is-active --quiet gowave.service && systemctl is-active --quiet gowave-node.service" >/dev/null 2>&1; then
            return 0
        fi
        sleep 2
    done
    echo "guest services did not become active" >&2
    ssh_run "systemctl --no-pager --lines=0 status nginx.service gowave.service gowave-node.service || true" >&2
    return 1
}

wait_data_plane() {
    local deadline=$((SECONDS + 180))
    while (( SECONDS < deadline )); do
        if ssh_run "ss -ltn 2>/dev/null | grep -q ':8443 ' && ss -lun 2>/dev/null | grep -q ':443 '" >/dev/null 2>&1; then
            return 0
        fi
        sleep 2
    done
    echo "guest Xray listeners did not become ready" >&2
    return 1
}

wait_panel_http() {
    local bundle="$1"
    local deadline=$((SECONDS + 180))
    while (( SECONDS < deadline )); do
        if curl -fsS --max-time 10 -o /dev/null \
            --resolve panel.qemu.testbed.internal:443:127.0.0.1 \
            --cacert "$bundle" \
            https://panel.qemu.testbed.internal/api/system/health >/dev/null 2>&1; then
            return 0
        fi
        sleep 2
    done
    echo "Panel HTTPS edge did not answer 200" >&2
    return 1
}

start_tunnel() {
    local key="$1"
    local port="$2"
    ssh -i "$key" -p 2222 \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o ConnectTimeout=5 -o ExitOnForwardFailure=yes \
        -N -L "127.0.0.1:${port}:127.0.0.1:3000" root@127.0.0.1 \
        >/dev/null 2>&1 &
    local pid=$!
    TUNNEL_PIDS+=("$pid")
    local deadline=$((SECONDS + 30))
    while (( SECONDS < deadline )); do
        if python3 -c "import socket, sys; socket.create_connection(('127.0.0.1', int(sys.argv[1])), 0.5).close()" "$port" 2>/dev/null; then
            TUNNEL_PID_LAST="$pid"
            return 0
        fi
        sleep 0.2
    done
    echo "ssh loopback tunnel did not open" >&2
    kill "$pid" 2>/dev/null || true
    return 1
}

stop_tunnel() {
    local pid="$1"
    [[ -z "$pid" ]] && return 0
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}

start_echo_fixture() {
    local work="$1"
    ECHO_CONTROL="$work/echo-control.json"
    ECHO_LOG="$work/echo-requests.jsonl"
    printf '{"status": 0, "delay_ms": 0, "close": false, "body": null}\n' > "$ECHO_CONTROL"
    : > "$ECHO_LOG"
    ECHO_ALIAS="198.51.99.30"
    if ! ip addr show dev lo | grep -qF "$ECHO_ALIAS/32"; then
        ip addr add "$ECHO_ALIAS/32" dev lo
        ECHO_ALIAS_ADDED=1
    fi
    python3 "$REPO_ROOT/tests/fixtures/echo_server.py" \
        --listen "$ECHO_ALIAS" --http-port 18080 \
        --control "$ECHO_CONTROL" --log "$ECHO_LOG" \
        >"$work/echo.log" 2>&1 &
    ECHO_PID=$!
    local deadline=$((SECONDS + 30))
    while (( SECONDS < deadline )); do
        if curl -fsS --max-time 2 "http://${ECHO_ALIAS}:18080/diagnostics" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.2
    done
    echo "echo fixture did not listen" >&2
    return 1
}

extract_guest_xray() {
    local disk="$1"
    local work="$2"
    mkdir -p "$work/mnt" "$work/bin"
    if mount -o loop,ro "$disk" "$work/mnt" 2>/dev/null; then
        MOUNTS+=("$work/mnt")
        if [[ ! -f "$work/mnt/opt/gowave-node/rw-core" ]]; then
            echo "installed guest has no /opt/gowave-node/rw-core" >&2
            return 1
        fi
        cp "$work/mnt/opt/gowave-node/rw-core" "$work/bin/xray"
        umount "$work/mnt"
        MOUNTS=()
    else
        debugfs -R "dump /opt/gowave-node/rw-core $work/bin/xray" "$disk" >/dev/null 2>&1
    fi
    chmod 0700 "$work/bin/xray" 2>/dev/null || true
    [[ -f "$work/bin/xray" ]] || {
        echo "cannot extract the guest Xray client binary" >&2
        return 1
    }
    chmod 0700 "$work/bin/xray"
}

qemu_base_args() {
    local disk="$1"
    local log="$2"
    QEMU_ARGS=(
        -display none -monitor none -no-reboot
        -m 3072 -smp 2
        -serial "file:$log"
        -kernel "$KERNEL"
        -initrd "$INITRD"
        -append "root=/dev/vda rw console=ttyS0 net.ifnames=0 systemd.unit=multi-user.target"
        -drive "file=${disk},format=raw,if=virtio"
        -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:80-:80,hostfwd=tcp:127.0.0.1:443-:443,hostfwd=udp:127.0.0.1:443-:443,hostfwd=tcp:127.0.0.1:2222-:22"
        -device virtio-net-pci,netdev=n0
    )
    if [[ -e /dev/kvm && -r /dev/kvm && -w /dev/kvm ]]; then
        QEMU_ARGS=(-enable-kvm -cpu host "${QEMU_ARGS[@]}")
    else
        QEMU_ARGS=(-accel tcg -cpu max "${QEMU_ARGS[@]}")
    fi
}

run_install_boot() {
    local work="$1"
    local disk="$2"
    local log="$work/boot1.log"
    qemu_base_args "$disk" "$log"
    qemu-system-x86_64 "${QEMU_ARGS[@]}" &
    local pid=$!
    QEMU_PIDS+=("$pid")
    local deadline=$((SECONDS + 900))
    while kill -0 "$pid" 2>/dev/null; do
        if (( SECONDS >= deadline )); then
            echo "install boot timed out" >&2
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
            tail -80 "$log" >&2
            exit 1
        fi
        sleep 2
    done
    wait "$pid"
    grep -q 'QCOLD_INSTALL_OK' "$log" || {
        echo "install boot did not complete" >&2
        tail -80 "$log" >&2
        exit 1
    }
    grep -q 'Installation Complete' "$log" || {
        echo "install boot did not report the product's success line" >&2
        exit 1
    }
}

start_verify_boot() {
    local work="$1"
    local disk="$2"
    local log="$3"
    local phase="$4"
    qemu_base_args "$disk" "$log"
    qemu-system-x86_64 "${QEMU_ARGS[@]}" >/dev/null 2>&1 &
    local pid=$!
    QEMU_PIDS+=("$pid")
    wait_marker "$log" "QCOLD_READY phase=${phase} boot_id=[0-9a-f-]+"
    VERIFY_PID="$pid"
    VERIFY_BOOT_ID="$(grep -oE "QCOLD_READY phase=${phase} boot_id=[0-9a-f-]+" "$log" | tail -1 | awk '{print $NF}' | cut -d= -f2)"
    wait_ssh
    wait_services
    if ssh_run "systemctl is-failed --quiet gowave-recover.service || systemctl is-failed --quiet gowave-recover-provision.service" >/dev/null 2>&1; then
        echo "a Panel recovery unit failed after cold boot" >&2
        ssh_run "systemctl --no-pager --lines=5 status gowave-recover.service gowave-recover-provision.service || true" >&2
        return 1
    fi
    wait_data_plane
    wait_panel_http "$work/ca-bundle.crt"
}

finish_boot() {
    local pid="$1"
    ssh_run "systemctl poweroff -f" >/dev/null 2>&1 || true
    local deadline=$((SECONDS + 120))
    while kill -0 "$pid" 2>/dev/null && (( SECONDS < deadline )); do
        sleep 1
    done
    if kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
    fi
    wait "$pid" 2>/dev/null || true
}

host_subscriptions() {
    local label="$1"
    local work="$2"
    local tunnel_pid="$3"
    local payloads="$work/payloads-$label"
    local result="$work/subscriptions-$label.json"
    mkdir -p "$payloads"
    chmod 0700 "$payloads"
    local creds_dir
    creds_dir="$(mktemp -d /run/gowave-qemu-credentials-XXXXXX)"
    CREDENTIALS_DIR="$creds_dir"
    ssh_run "cat /root/gowave-credentials.txt" > "$creds_dir/credentials-$label.txt"
    chmod 0600 "$creds_dir/credentials-$label.txt"
    PYTHONPATH="$REPO_ROOT" python3 "$HOST_CHECKS" subscriptions \
        --panel-url "http://127.0.0.1:13002" \
        --credentials "$creds_dir/credentials-$label.txt" \
        --edge-base "https://panel.qemu.testbed.internal" \
        --ca "$work/ca-bundle.crt" \
        --payload-dir "$payloads" \
        --result "$result" >/dev/null
    rm -f -- "$creds_dir/credentials-$label.txt"
    rmdir -- "$creds_dir"
    CREDENTIALS_DIR=""
    stop_tunnel "$tunnel_pid"
    SUBS_RESULT="$result"
}

host_traffic() {
    local label="$1"
    local work="$2"
    local result="$work/traffic-$label.json"
    echo "QEMU_TRAFFIC distribution=$SLUG phase=$label" >&2
    PYTHONPATH="$REPO_ROOT" python3 "$HOST_CHECKS" traffic \
        --distribution "$SLUG" --phase "$label" \
        --failure-report "$EVIDENCE_DIR/qemu-traffic-failure-${SLUG}.json" \
        --payload-dir "$work/payloads-$label" \
        --ca "$work/ca-bundle.crt" \
        --xray "$work/bin/xray" \
        --destination "198.51.99.30:18080" \
        --result "$result" >/dev/null
    TRAFFIC_RESULT="$result"
}

run_one() {
    local requested="$1"
    distro_params "$requested"
    [[ -n "$RUNTIME_ARCHIVE" && -f "$RUNTIME_ARCHIVE" ]] || {
        echo "RUNTIME_ARCHIVE must point to the runtime archive under test" >&2
        exit 2
    }
    local work="${WORK_DIR:-/tmp/gowave-qemu-cold-${SLUG}-$$}"
    work="$(realpath -m -- "$work")"
    if [[ "$work" != /tmp/gowave-qemu-cold-* || "$work" == "/tmp" ]]; then
        echo "WORK_DIR must resolve under /tmp/gowave-qemu-cold-* (got: $work)" >&2
        exit 2
    fi
    WORK_DIR_CUR="$work"
    rm -rf -- "$work"
    mkdir -p "$work"
    chmod 0700 "$work"
    local fixture="$work/fixture"
    local issued="$work/issued-root.crt"
    local bundle="$work/ca-bundle.crt"
    local disk="$work/disk.raw"
    local log1="$work/boot1.log"
    local log2="$work/boot2.log"
    local log3="$work/boot3.log"
    local tunnel_pid2="" tunnel_pid3=""

    prepare_fixture "$fixture"
    start_pebble "$fixture" "$issued" "$bundle"
    build_rootfs "$work"
    prepare_guest_rootfs "$work" "$fixture" "$issued" "$bundle"
    truncate -s 5G "$disk"
    mke2fs -F -q -t ext4 -d "$work/rootfs" "$disk"
    cp "$KERNEL" "$work/vmlinuz"
    cp "$INITRD" "$work/initrd"
    KERNEL="$work/vmlinuz"
    INITRD="$work/initrd"
    rm -rf "$work/rootfs"

    run_install_boot "$work" "$disk"
    local install_boot_id
    install_boot_id="$(grep -oE 'QCOLD_INSTALL_OK install_boot_id=[0-9a-f-]+' "$log1" | tail -1 | awk '{print $NF}' | cut -d= -f2)"
    [[ -n "$install_boot_id" ]]

    extract_guest_xray "$disk" "$work"
    hosts_add "$hosts_marker"
    start_echo_fixture "$work"
    SSH_KEY="$work/ssh-key"

    start_verify_boot "$work" "$disk" "$log2" "coldboot-installed"
    local qemu_pid2="$VERIFY_PID"
    local cold_boot_id="$VERIFY_BOOT_ID"
    [[ "$cold_boot_id" != "$install_boot_id" ]] || {
        echo "cold boot kept the install boot ID" >&2
        exit 1
    }
    start_tunnel "$SSH_KEY" 13002
    local tunnel_pid2="$TUNNEL_PID_LAST"
    host_subscriptions install "$work" "$tunnel_pid2"
    local subs2="$SUBS_RESULT"
    tunnel_pid2=""
    host_traffic install "$work"
    local traffic2="$TRAFFIC_RESULT"

    if ! ssh_run "bash /usr/local/sbin/qrestore.sh" > "$work/restore.log" 2>&1; then
        echo "restore command failed" >&2
        tail -80 "$work/restore.log" >&2
        exit 1
    fi
    grep -q 'QRESTORE_OK' "$work/restore.log" || {
        echo "restore did not report completion" >&2
        tail -80 "$work/restore.log" >&2
        exit 1
    }
    finish_boot "$qemu_pid2"

    start_verify_boot "$work" "$disk" "$log3" "coldboot-restored"
    local qemu_pid3="$VERIFY_PID"
    local restored_boot_id="$VERIFY_BOOT_ID"
    [[ "$restored_boot_id" != "$cold_boot_id" && "$restored_boot_id" != "$install_boot_id" ]] || {
        echo "restored cold boot kept an earlier boot ID" >&2
        exit 1
    }
    start_tunnel "$SSH_KEY" 13002
    local tunnel_pid3="$TUNNEL_PID_LAST"
    host_subscriptions restored "$work" "$tunnel_pid3"
    local subs3="$SUBS_RESULT"
    tunnel_pid3=""
    host_traffic restored "$work"
    local traffic3="$TRAFFIC_RESULT"
    finish_boot "$qemu_pid3"

    local evidence_dir="${EVIDENCE_DIR:-$work}"
    mkdir -p "$evidence_dir"
    local evidence="$evidence_dir/qemu-cold-boot-${SLUG}.json"
    python3 - "$SLUG" "$install_boot_id" "$cold_boot_id" "$restored_boot_id" \
        "$subs2" "$subs3" "$traffic2" "$traffic3" "$evidence" <<'PY'
import json
import sys
from pathlib import Path

slug, boot1, boot2, boot3, subs2_path, subs3_path, traffic2_path, traffic3_path, out = sys.argv[1:10]
subs2 = json.loads(Path(subs2_path).read_text(encoding="utf-8"))
subs3 = json.loads(Path(subs3_path).read_text(encoding="utf-8"))
traffic2 = json.loads(Path(traffic2_path).read_text(encoding="utf-8"))
traffic3 = json.loads(Path(traffic3_path).read_text(encoding="utf-8"))
same = subs2.get("payload_digests") == subs3.get("payload_digests")
result = {
    "distribution": slug,
    "install_boot_id": boot1,
    "cold_boot_id": boot2,
    "restored_boot_id": boot3,
    "all_boot_ids_distinct": len({boot1, boot2, boot3}) == 3,
    "installed_login_status": subs2.get("login_status"),
    "restored_login_status": subs3.get("login_status"),
    "installed_subscriptions_ok": subs2.get("representations_ok"),
    "restored_subscriptions_ok": subs3.get("representations_ok"),
    "subscription_bytes_preserved": same,
    "installed_subscription_digests": subs2.get("payload_digests"),
    "restored_subscription_digests": subs3.get("payload_digests"),
    "installed_traffic": traffic2,
    "restored_traffic": traffic3,
}
Path(out).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
if not (
    result["all_boot_ids_distinct"]
    and result["installed_login_status"] == 200
    and result["restored_login_status"] == 200
    and result["installed_subscriptions_ok"]
    and result["restored_subscriptions_ok"]
    and result["subscription_bytes_preserved"]
    and traffic2.get("profile_count", 0) > 0
    and traffic2.get("delivered_count") == traffic2.get("profile_count")
    and traffic3.get("delivered_count") == traffic3.get("profile_count")
    and traffic3.get("profile_count", 0) > 0
):
    raise SystemExit(1)
print(json.dumps(result, sort_keys=True))
PY
    echo "QEMU_COLD_BOOT_OK $SLUG $evidence"
}

require_root
detect_engine
TUNNEL_PIDS=()
QEMU_PIDS=()
TRACKED_CONTAINERS=()
TRACKED_TAGS=()
MOUNTS=()
echo "cold_boot starting" >/dev/null
trap cleanup EXIT HUP INT TERM

if [[ "$DISTRO" == "all" ]]; then
    for one in ubuntu-24.04 ubuntu-26.04 debian-12 debian-13; do
        "$0" "$one"
    done
else
    run_one "$DISTRO"
fi
