#!/usr/bin/env bash
set -Eeuo pipefail

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
boot_id="$(cat /proc/sys/kernel/random/boot_id)"
printf 'QRESTORE_START boot_id=%s\n' "$boot_id"

cp -p /root/gowave-credentials.txt /var/lib/qemu/credentials.txt
chmod 0600 /var/lib/qemu/credentials.txt

systemctl stop gowave.service 2>/dev/null || true
rm -f /opt/gowave/gowave.db /opt/gowave/gowave.db-wal /opt/gowave/gowave.db-shm \
    /opt/gowave/.env /var/lib/gowave-auto-nginx/state.json /root/gowave-credentials.txt
rm -f /etc/nginx/conf.d/gowave-*.conf /etc/nginx/stream-enabled/gowave-*.conf
rm -rf /etc/letsencrypt/archive /etc/letsencrypt/live /etc/letsencrypt/renewal
nginx -t
systemctl reload nginx
rm -f /var/lib/gowave-auto-nginx/recovery/journal.json
rm -rf /var/lib/gowave-auto-nginx/recovery/update-* \
    /var/lib/gowave-auto-nginx/recovery/domain-change-* 2>/dev/null || true
python3 - <<'PY'
import sqlite3
conn = sqlite3.connect('/opt/gowave/gowave.db')
conn.execute('CREATE TABLE clean_target_marker (id INTEGER PRIMARY KEY)')
conn.commit()
conn.close()
PY
qrestore_require_absent() {
    local path="$1"
    if [[ -e "$path" || -L "$path" ]]; then
        printf 'QRESTORE_WIPE_INCOMPLETE: %s still exists\n' "$path" >&2
        exit 1
    fi
}
if [[ ! -s /opt/gowave/gowave.db ]]; then
    printf 'QRESTORE_WIPE_INCOMPLETE: clean target database is missing\n' >&2
    exit 1
fi
qrestore_require_absent /opt/gowave/.env
qrestore_require_absent /var/lib/gowave-auto-nginx/state.json
qrestore_require_absent /root/gowave-credentials.txt
# Certbot keeps accounts/ and renewal-hooks/ (the product installs its deploy
# hook there); only the issued material is wiped before restore.
qrestore_require_absent /etc/letsencrypt/archive
qrestore_require_absent /etc/letsencrypt/live
qrestore_require_absent /etc/letsencrypt/renewal
if find /etc/nginx -name 'gowave-*.conf' -type f -print -quit 2>/dev/null | grep -q .; then
    printf 'QRESTORE_WIPE_INCOMPLETE: nginx gowave configuration remains\n' >&2
    exit 1
fi

systemctl stop gowave-node.service 2>/dev/null || true
rm -f /opt/gowave-node/.env /opt/gowave-node/geosite.dat /opt/gowave-node/geoip.dat \
    /opt/gowave-node/geodata-manifest.json
qrestore_require_absent /opt/gowave-node/.env
qrestore_require_absent /opt/gowave-node/geosite.dat
qrestore_require_absent /opt/gowave-node/geoip.dat
qrestore_require_absent /opt/gowave-node/geodata-manifest.json
printf 'QRESTORE_WIPED\n'

bash /opt/gowave-runtime/gowave-auto.sh restore \
    /var/lib/qemu/backup/node.tar.gz --type node
bash /opt/gowave-runtime/gowave-auto.sh restore \
    /var/lib/qemu/backup/panel.tar.gz --type panel

cp -p /var/lib/qemu/credentials.txt /root/gowave-credentials.txt
chmod 0600 /root/gowave-credentials.txt
rm -f /var/lib/qemu/credentials.txt
systemctl daemon-reload
systemctl start gowave.service nginx.service gowave-node.service
cat /proc/sys/kernel/random/boot_id > /var/lib/qemu/restore.boot
printf 'coldboot-restored\n' > /var/lib/qemu/phase
sync
printf 'QRESTORE_OK restore_boot_id=%s\n' "$boot_id"
