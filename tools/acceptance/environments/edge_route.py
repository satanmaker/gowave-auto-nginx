"""Отдельная проба публичного входа с тем же ошибочным именем, что у MTLS-08."""
import time


def observe(host, facts):
    log = '/var/log/nginx/gowave-edge-access.log'
    position = host.remote.run(f'stat -c %s {log}')
    position.check_returncode()
    offset = int(position.stdout) + 1
    command = (f'timeout 12 openssl s_client -connect {host.plan.node_ip}:443 '
               '-servername wrong-sni.example.com -tls1_3 -brief </dev/null')
    result = host.operator.run(command)
    facts['edge_exit'] = result.returncode
    facts['edge_tls13'] = b'TLSv1.3' in result.stderr
    deadline = time.monotonic() + 10
    while True:
        events = host.remote.run(f'tail -c +{offset} {log}')
        events.check_returncode()
        rows = [line.split() for line in events.stdout.splitlines()]
        facts['edge_lines'] = len(rows)
        facts['matches'] = sum(len(row) >= 5 and row[0] == b'wrong-sni.example.com'
                               and row[2] == host.plan.target_ip.encode() and row[3] == b'443' for row in rows)
        if facts['matches'] or time.monotonic() >= deadline:
            break
        time.sleep(0.25)
    config = host.remote.run('nginx -T')
    config.check_returncode()
    import re
    mapping, = re.findall(rb'map\s+\$ssl_preread_server_name\s+\$node_dest\s*\{([^}]*)\}', config.stdout)
    if (facts['matches'] != 1 or b'wrong-sni.example.com' in mapping
            or not re.search(rb'default\s+127\.0\.0\.1:8443;', mapping)
            or not re.search(rb'proxy_pass\s+\$node_dest;', config.stdout)):
        raise AssertionError('Не подтверждён маршрут неизвестного SNI на входе NGINX')
    facts['edge_default_port'] = 8443
