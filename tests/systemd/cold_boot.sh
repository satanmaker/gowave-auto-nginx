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
DISK_GB="${GOWAVE_QEMU_DISK_GB:-5}"
ACCEL="${GOWAVE_QEMU_ACCEL:-kvm}"

case "${GOWAVE_QEMU_COLD_ROLES:-panel}" in
    panel)
        MEMORY_MB="${GOWAVE_QEMU_MEMORY_MB:-3072}"
        VCPUS="${GOWAVE_QEMU_VCPUS:-2}"
        ;;
    panel,remote-node-1,remote-node-2)
        MEMORY_MB="${GOWAVE_QEMU_MEMORY_MB:-1024}"
        VCPUS="${GOWAVE_QEMU_VCPUS:-1}"
        if [[ "$ACCEL" != kvm || "$DISK_GB" != 5 || "$MEMORY_MB" != 1024 || "$VCPUS" != 1 ]]; then
            echo 'Для испытания вместимости каждой ВМ нужны KVM, 1 vCPU, 1024 МиБ ОЗУ и диск 5 ГиБ' >&2
            exit 2
        fi
        capacity_args=(--distribution "$DISTRO" --runtime-archive "$RUNTIME_ARCHIVE" --output "$EVIDENCE_DIR"
                       --cold-roles "$GOWAVE_QEMU_COLD_ROLES")
        if [[ -n "${GOWAVE_PREPARATION:-}" ]]; then
            capacity_args+=(--preparation "$GOWAVE_PREPARATION")
        fi
        if [[ -n "${JOB_START:-}" ]]; then
            capacity_args+=(--job-start "$JOB_START")
        fi
        PYTHONPATH="$REPO_ROOT" exec python3 -m tools.acceptance.environments.qemu_capacity "${capacity_args[@]}"
        ;;
    *) echo 'Ожидается panel или panel,remote-node-1,remote-node-2' >&2; exit 2 ;;
esac

hosts_marker="# gowave-qemu-cold-$$"

interrupt_cold() {
    if [[ -z "${cleanup_status+x}" ]]; then
        exit "$1"
    fi
    if (( cleanup_status == 0 )); then
        cleanup_status="$1"
    fi
}

cleanup() {
    local cleanup_status=$? recorded=0
    trap - EXIT
    set +e
    if (( cleanup_status != 0 )) && [[ -n "${WORK_DIR_CUR:-}" && -d "$WORK_DIR_CUR" ]]; then
        local rc="$cleanup_status"
        PYTHONPATH="$REPO_ROOT" python3 - "$WORK_DIR_CUR" "$EVIDENCE_DIR" "$SLUG" "$rc" "${COLD_PHASE:-prepare}" "${QEMU_LAST_PID:-0}" <<'PY'
import os
from pathlib import Path
import sys
from tools.acceptance.preparation import write_record

work, output, distro, code, phase, pid = sys.argv[1:]
root = Path(work)
logs = {}
markers = (b'Kernel panic', b'Out of memory', b'No space left on device', b'Failed to fetch',
           b'Temporary failure resolving', b'Permission denied', b'Installation Complete',
           b'QCOLD_INSTALL_OK', b'QRESTORE_OK', b'Could not set up host forwarding rule')
for name in ('boot1.log', 'boot2.log', 'boot3.log', 'install.log', 'restore.log', 'qemu.stderr'):
    path = root / name
    if path.is_file():
        with path.open('rb') as stream:
            size = os.fstat(stream.fileno()).st_size
            stream.seek(max(0, size - 1048576))
            data = stream.read(1048576)
        logs[name] = {'bytes': size, 'sampled_bytes': len(data), 'lines': len(data.splitlines()),
                      'markers': {m.decode(): data.count(m) for m in markers if m in data}}
Path(output).mkdir(parents=True, exist_ok=True)
report = Path(output) / f'qemu-cold-failure-{distro}.json'
write_record(report, {'distribution': distro, 'phase': phase, 'exit': int(code), 'pid': int(pid),
                      'qmp_socket': (root / 'qmp').is_socket(), 'logs': logs})
report.chmod(0o644)
PY
        recorded=1
    fi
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
        if [[ "$(realpath -m -- "$WORK_DIR_CUR")" == "$WORK_DIR_CUR" && "${WORK_DIR_CUR%/*}" == "$WORK_PARENT" && "${WORK_DIR_CUR##*/}" == gowave-qemu-cold-* ]]; then
            rm -rf -- "$WORK_DIR_CUR"
        fi
    fi
    if (( cleanup_status != 0 && recorded == 0 )) && [[ -n "${WORK_DIR_CUR:-}" ]]; then
        PYTHONPATH="$REPO_ROOT" python3 - "$EVIDENCE_DIR" "$SLUG" "$cleanup_status" <<'PY'
from pathlib import Path
import sys
from tools.acceptance.preparation import write_record

output, distro, code = sys.argv[1:]
report = Path(output) / f'qemu-cold-failure-{distro}.json'
report.parent.mkdir(parents=True, exist_ok=True)
write_record(report, {'distribution': distro, 'phase': 'cleanup', 'exit': int(code)})
report.chmod(0o644)
PY
    fi
    exit "$cleanup_status"
}

hosts_write() {
    python3 - "$1" "$hosts_marker" <<'PY'
import os
import sys
import tempfile

path = "/etc/hosts"
lines = open(path, encoding="utf-8").read().splitlines()
marker, owner = sys.argv[1:]
retained = [line for line in lines if not line.endswith(" " + owner)]
if not marker and retained == lines:
    sys.exit(0)
lines = retained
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
    descriptor = os.open(directory, os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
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
            ;;
        ubuntu-26.04|ubuntu26)
            SLUG="ubuntu-26.04"
            ;;
        debian-12|debian12)
            SLUG="debian-12"
            ;;
        debian-13|debian13)
            SLUG="debian-13"
            ;;
        *)
            echo "usage: $0 [ubuntu24|ubuntu26|debian12|debian13|all]" >&2
            exit 2
            ;;
    esac
    mapfile -t CLOUD_PIN < <(python3 - "$REPO_ROOT" "$SLUG" <<'PY'
import sys
from pathlib import Path
import yaml

root = Path(sys.argv[1])
lock = yaml.safe_load((root / "tests/cases/qemu-images.lock.yaml").read_text(encoding="utf-8"))
image = lock["images"][sys.argv[2]]
print(image["url"])
print(image["sha256"])
PY
)
    IMAGE_URL="${CLOUD_PIN[0]}"
    IMAGE_SHA256="${CLOUD_PIN[1]}"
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
    local base="$work/base.qcow2"
    if [[ -n "${GOWAVE_QEMU_IMAGE:-}" ]]; then
        base="$(realpath -- "$GOWAVE_QEMU_IMAGE")"
    else
        curl -fsSL --proto '=https' --max-time 1800 --output "$base.part" "$IMAGE_URL"
        mv -- "$base.part" "$base"
        chmod 0400 "$base"
    fi
    local actual
    actual="$(sha256sum "$base" | awk '{print $1}')"
    if [[ "$actual" != "$IMAGE_SHA256" ]]; then
        echo "cloud image SHA-256 mismatch for $SLUG: $actual" >&2
        exit 1
    fi
    CLOUD_BASE="$base"
    DISK_SERIAL="$(od -An -N9 -tx1 /dev/urandom | tr -d ' \n')"
    SEED_DIR="$work/seed"
    SSH_KEY="$work/ssh-key"
    mkdir -p "$SEED_DIR"
    chmod 0700 "$SEED_DIR"
    ssh-keygen -q -t ed25519 -N '' -C "$DISK_SERIAL" -f "$SSH_KEY"
    local public
    public="$(cat "$SSH_KEY.pub")"
    printf '{"instance-id": "%s"}' "$DISK_SERIAL" > "$SEED_DIR/meta-data"
    printf '#cloud-config\n{"disable_root": false, "ssh_pwauth": false, "users": [{"name": "root", "ssh_authorized_keys": ["%s"]}]}\n' "$public" > "$SEED_DIR/user-data"
    bsdtar -cf "$SEED_DIR/seed.iso" --format iso9660 --options iso9660:volume-id=cidata -C "$SEED_DIR" meta-data user-data
    chmod 0400 "$SEED_DIR/seed.iso"
    PYTHONPATH="$REPO_ROOT" python3 -m tools.acceptance.environments.qemu --verify-seed "$SEED_DIR/seed.iso" --serial "$DISK_SERIAL" >/dev/null
    SEED_ISO="$SEED_DIR/seed.iso"
    DISK="$work/disk.qcow2"
    qemu-img create -f qcow2 -F qcow2 -b "$CLOUD_BASE" "$DISK" "${DISK_GB}G" >/dev/null
}

start_guest() {
    local work="$1"
    local log="$2"
    rm -f "$work/qmp"
    QEMU_ARGS=(
        -display none -monitor none -no-shutdown
        -m "$MEMORY_MB" -smp "$VCPUS"
        -serial "file:$log"
        -qmp "unix:$work/qmp,server=on,wait=off"
        -drive "file=${DISK},if=none,id=root,format=qcow2"
        -device "virtio-blk-pci,drive=root,serial=${DISK_SERIAL}"
        -cdrom "$SEED_ISO"
        -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:80-:80,hostfwd=tcp:127.0.0.1:443-:443,hostfwd=udp:127.0.0.1:443-:443,hostfwd=tcp:127.0.0.1:2222-:22"
        -device virtio-net-pci,netdev=n0
    )
    case "$ACCEL" in
        kvm)
            if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
                echo "KVM is required; set GOWAVE_QEMU_ACCEL=tcg only for local diagnostics" >&2
                exit 1
            fi
            QEMU_ARGS=(-accel kvm -cpu host "${QEMU_ARGS[@]}")
            ;;
        tcg)
            QEMU_ARGS=(-accel tcg -cpu max "${QEMU_ARGS[@]}")
            ;;
        *)
            echo "unknown GOWAVE_QEMU_ACCEL: $ACCEL" >&2
            exit 2
            ;;
    esac
    local cpu_list
    cpu_list="$(python3 - "$WORK_DIR_CUR" "$MEMORY_MB" "$DISK_GB" <<'PY'
import os
import shutil
import sys

work, memory, disk = sys.argv[1:]
cpus = sorted(os.sched_getaffinity(0))[1:]
available = next(int(line.split()[1]) for line in open('/proc/meminfo') if line.startswith('MemAvailable:'))
if not cpus or available < (int(memory) + 2304) * 1024:
    raise SystemExit('Недостаточно CPU или памяти для резерва хоста')
if shutil.disk_usage(work).free < (int(disk) + 2) * 2**30:
    raise SystemExit('Недостаточно места для диска ВМ и резерва хоста')
print(','.join(map(str, cpus)))
PY
)"
    taskset -c "$cpu_list" qemu-system-x86_64 "${QEMU_ARGS[@]}" >/dev/null 2>"$work/qemu.stderr" &
    QEMU_LAST_PID=$!
    QEMU_PIDS+=("$QEMU_LAST_PID")
}

wait_qmp() {
    local work="$1"
    local pid="$2"
    local deadline=$((SECONDS + 60))
    while (( SECONDS < deadline )); do
        if [[ -S "$work/qmp" ]]; then
            local state
            state="$(PYTHONPATH="$REPO_ROOT" python3 -m tools.acceptance.environments.qemu --qmp-dir "$work" --qmp-method query-kvm)"
            if grep -q '"enabled": true' <<<"$state"; then
                KVM_ENABLED=true
            else
                KVM_ENABLED=false
            fi
            if [[ "$ACCEL" == "kvm" && "$KVM_ENABLED" != "true" ]]; then
                echo "QEMU did not enable KVM" >&2
                exit 1
            fi
            return 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "QEMU exited before QMP became reachable" >&2
            exit 1
        fi
        sleep 0.2
    done
    echo "QEMU QMP did not become reachable" >&2
    exit 1
}

prepare_guest_runtime() {
    local fixture="$1"
    local issued="$2"
    local bundle="$3"
    ssh_run 'set -eu; cloud-init status --wait >/dev/null; for item in /opt/gowave /opt/gowave-node /usr/local/bin/xray /etc/nginx; do test ! -e "$item"; done; ip -4 -o addr show | grep -q "10.0.2.15/"'
    ssh_run 'cat > /etc/hosts' <<'HOSTS'
127.0.0.1 localhost
10.0.2.2 pebble.testbed.internal
10.0.2.15 panel.qemu.testbed.internal
10.0.2.15 reality.qemu.testbed.internal
10.0.2.15 cover.qemu.testbed.internal
10.0.2.15 qemu.testbed.internal
HOSTS
    ssh_run 'mkdir -p /etc/gowave-fixture /opt/gowave-runtime /var/lib/qemu && chmod 0700 /var/lib/qemu'
    ssh_run 'cat > /etc/gowave-fixture/fixture-root.crt' < "$fixture/fixture-root.crt"
    ssh_run 'cat > /etc/gowave-fixture/issued-root.crt' < "$issued"
    ssh_run 'cat > /etc/gowave-fixture/ca-bundle.crt' < "$bundle"
    ssh_run 'umask 077; cat > /var/lib/qemu/runtime.tar.gz' < "$COLD_PLAN/runtime.tar.gz"
    ssh_run 'umask 077; cat > /var/lib/qemu/identity.json' < "$COLD_PLAN/identity.json"
    ssh_run 'tar -xzf /var/lib/qemu/runtime.tar.gz -C /opt/gowave-runtime'
    ssh_run 'sha256sum --strict --quiet -c -' < "$COLD_PLAN/placement.sha256"
    ssh_run 'chmod +x /opt/gowave-runtime/gowave-auto.sh /opt/gowave-runtime/gowave-node-auto.sh /opt/gowave-runtime/gowave-cleanup.sh'
    ssh_run 'cat > /usr/local/sbin/qcold.sh && chmod 0755 /usr/local/sbin/qcold.sh' < "$GUEST_DIR/qcold.sh"
    ssh_run 'cat > /usr/local/sbin/qrestore.sh && chmod 0755 /usr/local/sbin/qrestore.sh' < "$GUEST_DIR/qrestore.sh"
    ssh_run "printf 'install\\n' > /var/lib/qemu/phase"
    ssh_run 'getent hosts pebble.testbed.internal >/dev/null'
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
    mkdir -p "$work/bin"
    if ! ssh_run "cat /opt/gowave-node/rw-core" > "$work/bin/xray"; then
        echo "installed guest has no /opt/gowave-node/rw-core" >&2
        return 1
    fi
    [[ -s "$work/bin/xray" ]] || {
        echo "cannot extract the guest Xray client binary" >&2
        return 1
    }
    chmod 0700 "$work/bin/xray"
}

guest_identity() {
    GUEST_BOOT_ID="$(ssh_run "cat /proc/sys/kernel/random/boot_id" | tr -d '\r\n')"
    GUEST_KERNEL="$(ssh_run "uname -r" | tr -d '\r\n')"
    GUEST_SERIAL="$(ssh_run "lsblk -dnro SERIAL /dev/vda" | tr -d '\r\n')"
    GUEST_CPUS="$(ssh_run "getconf _NPROCESSORS_ONLN" | tr -d '\r\n')"
    GUEST_MEMORY_KIB="$(ssh_run "awk '/^MemTotal:/ {print \$2}' /proc/meminfo" | tr -d '\r\n')"
    GUEST_DISK_BYTES="$(ssh_run "lsblk -bdnro SIZE /dev/vda" | tr -d '\r\n')"
    if [[ -z "$GUEST_BOOT_ID" || "$GUEST_SERIAL" != "$DISK_SERIAL" ]]; then
        echo "guest did not confirm boot identity" >&2
        return 1
    fi
    if [[ "$GUEST_CPUS" != "$VCPUS" ]] || (( GUEST_MEMORY_KIB < MEMORY_MB * 1024 - 262144 || GUEST_MEMORY_KIB > MEMORY_MB * 1024 )) \
        || (( GUEST_DISK_BYTES != DISK_GB * 1073741824 )); then
        echo "guest resources differ from requested" >&2
        return 1
    fi
}

run_install_boot() {
    local work="$1"
    local disk="$2"
    local fixture="$3"
    local issued="$4"
    local bundle="$5"
    local log="$work/boot1.log"
    local install_log="$work/install.log"
    COLD_PHASE=install
    start_guest "$work" "$log"
    local pid="$QEMU_LAST_PID"
    wait_qmp "$work" "$pid"
    INSTALL_KVM="$KVM_ENABLED"
    wait_ssh
    guest_identity
    INSTALL_BOOT_ID="$GUEST_BOOT_ID"
    INSTALL_KERNEL="$GUEST_KERNEL"
    INSTALL_MEMORY_KIB="$GUEST_MEMORY_KIB"
    INSTALL_CPUS="$GUEST_CPUS"
    prepare_guest_runtime "$fixture" "$issued" "$bundle"
    if ! ssh_run "bash /usr/local/sbin/qcold.sh" >"$install_log" 2>&1; then
        echo "install script failed" >&2
        printf 'install: log_bytes=%s\n' "$(stat -c %s "$install_log")" >&2
        exit 1
    fi
    grep -q 'Installation Complete' "$install_log" || {
        echo "install boot did not report the product's success line" >&2
        printf 'install: log_bytes=%s\n' "$(stat -c %s "$install_log")" >&2
        exit 1
    }
    grep -q 'QCOLD_INSTALL_OK' "$install_log" || {
        echo "install script did not report completion" >&2
        printf 'install: log_bytes=%s\n' "$(stat -c %s "$install_log")" >&2
        exit 1
    }
    INSTALL_BOOT_ID="$(ssh_run "cat /var/lib/qemu/install.boot" | tr -d '\r\n')"
    grep -q "QCOLD_INSTALL_OK install_boot_id=${INSTALL_BOOT_ID}" "$install_log" || {
        echo "install boot ID does not match the recorded completion" >&2
        exit 1
    }
    extract_guest_xray "$disk" "$work"
    finish_boot "$pid"
}

start_verify_boot() {
    local work="$1"
    local disk="$2"
    local log="$3"
    local phase="$4"
    COLD_PHASE="$phase"
    start_guest "$work" "$log"
    local pid="$QEMU_LAST_PID"
    wait_qmp "$work" "$pid"
    VERIFY_KVM="$KVM_ENABLED"
    wait_ssh
    guest_identity
    ssh_run 'sha256sum --strict --quiet -c -' < "$COLD_PLAN/placement.sha256"
    ssh_run 'cat /var/lib/qemu/identity.json' | cmp - "$COLD_PLAN/identity.json"
    VERIFY_PID="$pid"
    VERIFY_BOOT_ID="$GUEST_BOOT_ID"
    VERIFY_KERNEL="$GUEST_KERNEL"
    VERIFY_MEMORY_KIB="$GUEST_MEMORY_KIB"
    VERIFY_CPUS="$GUEST_CPUS"
    wait_services
    if ssh_run "systemctl is-failed --quiet gowave-recover.service || systemctl is-failed --quiet gowave-recover-provision.service" >/dev/null 2>&1; then
        echo "a Panel recovery unit failed after cold boot" >&2
        ssh_run 'systemctl show -p ActiveState -p Result gowave-recover.service gowave-recover-provision.service' >&2
        return 1
    fi
    wait_data_plane
    wait_panel_http "$work/ca-bundle.crt"
}

finish_boot() {
    local pid="$1" state=unknown status=0
    local -a qmp=(python3 -m tools.acceptance.environments.qemu --qmp-dir "$WORK_DIR_CUR" --qmp-method)
    ssh_run 'systemctl --no-block poweroff' >/dev/null 2>&1 || status=$?
    if [[ "$status" != 0 && "$status" != 255 ]]; then
        printf 'poweroff: pid=%s ssh_exit=%s\n' "$pid" "$status" >&2
        return 1
    fi
    local deadline=$((SECONDS + 120))
    while kill -0 "$pid" 2>/dev/null && (( SECONDS < deadline )); do
        state="$(PYTHONPATH="$REPO_ROOT" "${qmp[@]}" query-status | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')" || break
        [[ "$state" == shutdown ]] && break
        sleep 1
    done
    printf 'poweroff: pid=%s ssh_exit=%s qmp=%s\n' "$pid" "$status" "$state" >&2
    [[ "$state" == shutdown ]] || return 1
    PYTHONPATH="$REPO_ROOT" "${qmp[@]}" quit >/dev/null
    status=0
    wait "$pid" || status=$?
    QEMU_LAST_EXIT="$status"
    printf 'poweroff: pid=%s qemu_exit=%s\n' "$pid" "$status" >&2
    [[ "$status" == 0 ]]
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
    WORK_PARENT="$(realpath -e -- "${TMPDIR:-/tmp}")"
    local work="${WORK_DIR:-$WORK_PARENT/gowave-qemu-cold-${SLUG}-$$}"
    work="$(realpath -m -- "$work")"
    if [[ "${work%/*}" != "$WORK_PARENT" || "${work##*/}" != gowave-qemu-cold-* ]]; then
        echo 'WORK_DIR must be a direct child of TMPDIR named gowave-qemu-cold-*' >&2
        exit 2
    fi
    mkdir -m 0700 -- "$work"
    WORK_DIR_CUR="$work"
    if [[ ! "$MEMORY_MB" =~ ^[1-9][0-9]*$ || ! "$VCPUS" =~ ^[1-9][0-9]*$ || ! "$DISK_GB" =~ ^[1-9][0-9]*$ ]]; then
        echo "GOWAVE_QEMU_MEMORY_MB, GOWAVE_QEMU_VCPUS and GOWAVE_QEMU_DISK_GB must be positive integers" >&2
        exit 2
    fi
    local fixture="$work/fixture"
    local issued="$work/issued-root.crt"
    local bundle="$work/ca-bundle.crt"
    local log1="$work/boot1.log"
    local log2="$work/boot2.log"
    local log3="$work/boot3.log"
    local tunnel_pid2="" tunnel_pid3=""

    local -a trusted=()
    if [[ -n "${GOWAVE_PREPARATION:-}" ]]; then
        trusted=(--trusted "$GOWAVE_PREPARATION")
    fi
    PYTHONPATH="$REPO_ROOT" python3 -m tools.acceptance.environments.cold "$RUNTIME_ARCHIVE" "$SLUG" "$work/plan" "${trusted[@]}"
    COLD_PLAN="$work/plan/$SLUG"
    mkdir -p "$EVIDENCE_DIR"
    install -m 0644 "$COLD_PLAN/expected-execution.json" "$EVIDENCE_DIR/expected-cold-${SLUG}.json"
    prepare_fixture "$fixture"
    start_pebble "$fixture" "$issued" "$bundle"
    build_rootfs "$work"
    local disk="$DISK"
    local disk_inode
    disk_inode="$(stat -c %i "$disk")"

    run_install_boot "$work" "$disk" "$fixture" "$issued" "$bundle"
    local install_boot_id="$INSTALL_BOOT_ID"
    local install_kernel="$INSTALL_KERNEL"
    local install_kvm="$INSTALL_KVM"
    local install_cpus="$INSTALL_CPUS"
    local install_memory_kib="$INSTALL_MEMORY_KIB"
    local qemu_pid1="$QEMU_LAST_PID"
    local install_exit="$QEMU_LAST_EXIT"

    hosts_add "$hosts_marker"
    start_echo_fixture "$work"
    SSH_KEY="$work/ssh-key"

    start_verify_boot "$work" "$disk" "$log2" "coldboot-installed"
    local qemu_pid2="$VERIFY_PID"
    local cold_boot_id="$VERIFY_BOOT_ID"
    local cold_kernel="$VERIFY_KERNEL"
    local cold_kvm="$VERIFY_KVM"
    local cold_cpus="$VERIFY_CPUS"
    local cold_memory_kib="$VERIFY_MEMORY_KIB"
    if [[ "$cold_boot_id" == "$install_boot_id" ]]; then
        echo "cold boot kept the install boot ID" >&2
        exit 1
    fi
    if [[ "$cold_kernel" != "$install_kernel" ]]; then
        printf 'cold boot changed the kernel: %q -> %q\n' "$install_kernel" "$cold_kernel" >&2
        ssh_run "dpkg-query -W 'linux-image-*'" >&2 || true
        exit 1
    fi
    local cold_inode
    cold_inode="$(stat -c %i "$disk")"
    [[ "$cold_inode" == "$disk_inode" ]] || {
        echo "cold boot did not use the same change disk" >&2
        exit 1
    }
    start_tunnel "$SSH_KEY" 13002
    local tunnel_pid2="$TUNNEL_PID_LAST"
    host_subscriptions install "$work" "$tunnel_pid2"
    local subs2="$SUBS_RESULT"
    tunnel_pid2=""
    host_traffic install "$work"
    local traffic2="$TRAFFIC_RESULT"

    COLD_PHASE=restore
    if ! ssh_run "bash /usr/local/sbin/qrestore.sh" > "$work/restore.log" 2>&1; then
        echo "restore command failed" >&2
        printf 'restore: log_bytes=%s\n' "$(stat -c %s "$work/restore.log")" >&2
        exit 1
    fi
    grep -q 'QRESTORE_OK' "$work/restore.log" || {
        echo "restore did not report completion" >&2
        printf 'restore: log_bytes=%s\n' "$(stat -c %s "$work/restore.log")" >&2
        exit 1
    }
    finish_boot "$qemu_pid2"
    local cold_exit="$QEMU_LAST_EXIT"

    start_verify_boot "$work" "$disk" "$log3" "coldboot-restored"
    local qemu_pid3="$VERIFY_PID"
    local restored_boot_id="$VERIFY_BOOT_ID"
    local restored_kernel="$VERIFY_KERNEL"
    local restored_kvm="$VERIFY_KVM"
    local restored_cpus="$VERIFY_CPUS"
    local restored_memory_kib="$VERIFY_MEMORY_KIB"
    [[ "$restored_boot_id" != "$cold_boot_id" && "$restored_boot_id" != "$install_boot_id" ]] || {
        echo "restored cold boot kept an earlier boot ID" >&2
        exit 1
    }
    local restored_inode
    restored_inode="$(stat -c %i "$disk")"
    [[ "$restored_kernel" == "$install_kernel" && "$restored_inode" == "$disk_inode" ]] || {
        echo "restored cold boot changed the kernel or the change disk" >&2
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
    local restored_exit="$QEMU_LAST_EXIT"

    local evidence_dir="${EVIDENCE_DIR:-$work}"
    mkdir -p "$evidence_dir"
    local evidence="$evidence_dir/qemu-cold-boot-${SLUG}.json"
    python3 - "$SLUG" "$install_boot_id" "$cold_boot_id" "$restored_boot_id" \
        "$subs2" "$subs3" "$traffic2" "$traffic3" "$evidence" \
        "$install_kernel" "$cold_kernel" "$restored_kernel" \
        "$install_kvm" "$cold_kvm" "$restored_kvm" \
        "$install_cpus" "$cold_cpus" "$restored_cpus" \
        "$install_memory_kib" "$cold_memory_kib" "$restored_memory_kib" \
        "$qemu_pid1" "$qemu_pid2" "$qemu_pid3" \
        "$install_exit" "$cold_exit" "$restored_exit" "$disk_inode" "$cold_inode" "$restored_inode" \
        "$ACCEL" "$COLD_PLAN/identity.json" "$DISK_SERIAL" "$EVIDENCE_DIR/expected-cold-${SLUG}.json" <<'PY'
import json
import sys
from pathlib import Path

(slug, boot1, boot2, boot3, subs2_path, subs3_path, traffic2_path, traffic3_path, out,
 kernel1, kernel2, kernel3, kvm1, kvm2, kvm3, cpus1, cpus2, cpus3,
 mem1, mem2, mem3, pid1, pid2, pid3, exit1, exit2, exit3, inode1, inode2, inode3, accel,
 identity_path, disk_serial, expected_path) = sys.argv[1:]
subs2 = json.loads(Path(subs2_path).read_text(encoding="utf-8"))
subs3 = json.loads(Path(subs3_path).read_text(encoding="utf-8"))
traffic2 = json.loads(Path(traffic2_path).read_text(encoding="utf-8"))
traffic3 = json.loads(Path(traffic3_path).read_text(encoding="utf-8"))
same = subs2.get("payload_digests") == subs3.get("payload_digests")
identity = json.loads(Path(identity_path).read_bytes())
expected = json.loads(Path(expected_path).read_bytes())
if any(expected[key] != value for key, value in identity.items() if key != 'payload_files'):
    raise SystemExit('Изменилась поставка или попытка холодной загрузки')
result = {
    **identity,
    "disk_serial": disk_serial,
    "placement_verified": ["install", "coldboot-installed", "coldboot-restored"],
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
    "boots": [
        {"phase": "install", "kernel": kernel1, "kvm": kvm1 == "true", "cpus": int(cpus1),
         "memory_kib": int(mem1), "pid": int(pid1), "exit": int(exit1), "disk_inode": int(inode1)},
        {"phase": "coldboot-installed", "kernel": kernel2, "kvm": kvm2 == "true", "cpus": int(cpus2),
         "memory_kib": int(mem2), "pid": int(pid2), "exit": int(exit2), "disk_inode": int(inode2)},
        {"phase": "coldboot-restored", "kernel": kernel3, "kvm": kvm3 == "true", "cpus": int(cpus3),
         "memory_kib": int(mem3), "pid": int(pid3), "exit": int(exit3), "disk_inode": int(inode3)},
    ],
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
    and len({item["pid"] for item in result["boots"]}) == 3
    and len({item["disk_inode"] for item in result["boots"]}) == 1
    and all(item["exit"] == 0 and item["kvm"] == (accel == "kvm") for item in result["boots"])
    and all(item["kernel"] == kernel1 for item in result["boots"])
):
    raise SystemExit(1)
print(json.dumps(result, sort_keys=True))
PY
    echo "QEMU_COLD_BOOT_OK $SLUG $evidence"
}

if [[ -n "${CI:-}${GITHUB_ACTIONS:-}" && ( "$ACCEL" != kvm || "$KEEP_WORK" != 0 ) ]]; then
    echo 'CI требует KVM и удаления временных дисков' >&2
    exit 2
fi
if [[ "$DISK_GB" != 5 ]]; then
    echo 'Для холодной загрузки требуется диск 5 ГиБ' >&2
    exit 2
fi
require_root
detect_engine
TUNNEL_PIDS=()
QEMU_PIDS=()
TRACKED_CONTAINERS=()
TRACKED_TAGS=()
MOUNTS=()
echo "cold_boot starting" >/dev/null
trap cleanup EXIT
trap 'interrupt_cold 129' HUP
trap 'interrupt_cold 130' INT
trap 'interrupt_cold 143' TERM

if [[ "$DISTRO" == "all" ]]; then
    for one in ubuntu-24.04 ubuntu-26.04 debian-12 debian-13; do
        "$0" "$one"
    done
else
    run_one "$DISTRO"
fi
