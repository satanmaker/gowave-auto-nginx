"""Исполнение неизменённых выходов и импортированных ссылок в роли клиента."""
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

if __package__:
    from . import subscription_probe as subscriptions, traffic_probe as traffic
    from .protocol_udp import exchange
else:
    import subscription_probe as subscriptions
    import traffic_probe as traffic
    from protocol_udp import exchange


def xray(folder, ca, destination, work, udp, preset, bulk, result):
    if preset == 'split':
        destination = 'receiver.gstatic.com:' + destination.split(':')[1]
        udp = 'receiver.gstatic.com:' + udp.split(':')[1]
    for representation in ('xray-json', 'json', 'json-old', 'base64'):
        if representation == 'base64' and preset == 'split':
            continue
        raw = subscriptions.read_payload(str(folder), representation)
        if representation == 'base64':
            links = subscriptions.share_links(subscriptions.decode_share_list(raw))
            profiles = [{'outbounds': [subscriptions.outbound_from_link(subscriptions.parse_link(link), 'proxy')]}
                        for link in links]
        else:
            _, profiles = subscriptions.load_profiles(raw)
        for profile in profiles:
            config, wrapped = subscriptions.prepare_config(profile, ca)
            if wrapped and representation != 'base64':
                raise ValueError('wrapper')
            label = traffic.xray_label(config)
            outbound = traffic.proxy_outbound(config)
            if label['protocol'] == 'hysteria' and representation in ('json', 'json-old'):
                continue
            if label['protocol'] in ('vless', 'trojan'):
                nested = any(field in outbound['settings'] for field in ('vnext', 'servers'))
                if nested != (representation == 'json-old'):
                    raise AssertionError('shape')
            protocol, port = traffic.xray_proxy(config)
            socks = next((entry['port'] for entry in config['inbounds'] if entry['protocol'] in ('socks', 'mixed')), None)
            if not socks:
                raise ValueError('socks')
            path = work / 'profile.json'
            traffic.write_private(path, json.dumps(config))
            binaries = ['xray-old'] if representation == 'json-old' else ['xray']
            if representation in ('xray-json', 'json') and label['protocol'] != 'hysteria':
                binaries.append('xray-old')
            for binary in binaries:
                result['current'] = {'binary': binary, 'format': representation, 'network': label['network']}
                with traffic.Engine([binary, 'run', '-c', str(path)], work / 'engine.log', work / 'pid', port, binary) as engine:
                    exe = Path(f'/proc/{engine.process.pid}/exe')
                    if not exe.samefile('/usr/local/bin/' + binary):
                        raise ValueError('binary')
                    sample = {'binary': binary, 'format': representation, 'label': label,
                              'binary_sha256': sha256(exe.read_bytes()).hexdigest()}
                    result['current']['phase'] = 'control'
                    sample['control'] = traffic.ready_path(port, destination, label, binary, work / 'engine.log',
                                                           use_socks=protocol != 'http')

                    def measured(**options):
                        try:
                            return traffic.measured_transfer(
                                port, destination, label, binary, work / 'engine.log', **options)
                        except traffic.TransferFailure as error:
                            cause = error.__context__
                            error.diagnostic.update(
                                history=sample['control'], engine_alive=traffic.process_alive(engine.process),
                                exception=type(cause).__name__ if cause is not None else None)
                            raise

                    result['current']['phase'] = 'tcp'
                    sample['tcp'] = measured(use_socks=protocol != 'http')
                    if binary == 'xray' and representation == 'xray-json':
                        result['current']['phase'] = 'udp'
                        sample['udp'] = exchange(socks, udp)
                        if bulk and label['network'] == 'grpc':
                            result['current']['phase'] = 'bulk'
                            sample['bulk'] = []
                            for size in (524288, 2097152, 16777216):
                                result['current']['bytes'] = size
                                sample['bulk'].append(measured(timeout=120, body_bytes=size,
                                                               use_socks=protocol != 'http', bidirectional=True))
                    result['rows'].append(sample)
            path.unlink()


def main():
    directory, ca, destination, udp, preset, bulk = sys.argv[1:]
    result = {'rows': [], 'current': {}}
    try:
        with TemporaryDirectory() as work:
            folder = Path(directory)
            xray(folder, ca, destination, Path(work), udp, preset, bulk == 'yes', result)
            result['current'] = {'binary': 'mihomo'}
            import os
            import protocol_mihomo
            os.environ['SSL_CERT_FILE'] = ca
            for row in protocol_mihomo.run(folder, ca, destination, Path(work), udp):
                result['rows'].append(dict(row, binary='mihomo', format='mihomo'))
    except (Exception, SystemExit) as error:
        trace = error.__traceback__
        frames = []
        while trace:
            frames.append(f'{trace.tb_frame.f_code.co_name}:{trace.tb_lineno}')
            trace = trace.tb_next
        print(json.dumps({'error': type(error).__name__, 'frames': frames, 'completed': len(result['rows']),
                          'diagnostic': getattr(error, 'diagnostic', {}),
                          'current': result['current'], 'markers': [marker for marker in (
                              'refused', 'timeout', 'failed', 'certificate', 'no such host', 'routing', 'unsupported',
                              'unknown field', 'TLS', 'EOF', 'denied', 'broken pipe', 'socks', 'shape', 'wrapper',
                              '502', '503', '403', 'resolve', 'dns', 'connection', 'lookup', 'dial', 'rule-set',
                              'network is unreachable', 'deadline', 'i/o', 'x509', '853', 'reset', 'handshake',
                              'match', 'no ip', 'proxy', 'direct', 'reject', 'stream', 'blocked')
                              if marker.lower() in str(error).lower()]}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == '__main__':
    sys.exit(main())
