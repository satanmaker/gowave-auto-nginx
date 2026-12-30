"""Измерения на отдельной сети передачи до установки продукта."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import time
from uuid import uuid4

from tools.podman_e2e import client_image, preparation


def start_client(engine, name, network, clients):
    prepared = preparation.prepare_clients()
    context = preparation.materialize_context(prepared, engine.context.secret_dir / 'clients')
    client_image.containerfile()
    image = engine.build('localhost/' + engine.context.run_id + '-client', client_image.BASE_ALIAS,
                         client_image.CONTAINERFILE, context, client_image.build_args())
    engine.run(name, image, network, read_only_repo=False, privileged=False, systemd='false')
    observed = {}
    pins = {item['id']: item for item in prepared['pins']}
    for spec in client_image.engine_list():
        key = spec['id']
        if key not in clients:
            continue
        result = engine.exec(name, [spec['binary'], spec['argument']], check=False)
        observed[key] = {**pins[key], 'exit': result.returncode,
                         'verified': result.returncode == 0 and spec['contains'] in result.stdout + result.stderr}
    return observed


def _request(engine, name, address, request_id, port=8080):
    pid = int(engine._run(['inspect', '--format', '{{.State.Pid}}', name]).stdout)
    if pid <= 1:
        raise ValueError('Нет сетевого пространства источника')
    # На чистом сервере нет curl. Берём его сеть, не устанавливая пакеты.
    result = subprocess.run(['nsenter', '-t', str(pid), '-n', '--', 'curl', '-q', '--noproxy', '*',
                             '--max-time', '5', '--fail', '--silent', '-H', 'X-Request-Id: ' + request_id,
                             '--data-binary', '@-', f'http://{address}:{port}/measure'],
                            input=request_id.encode(), capture_output=True, timeout=10, check=True)
    return json.loads(result.stdout)


def measure_sources(engine, names, network):
    fixture = Path(__file__).resolve().parents[3] / 'tests/fixtures/echo_server.py'
    receiver = names['receiver']
    engine.run(receiver, 'fixture-echo', network, read_only_repo=False, privileged=False, systemd='false',
               volumes=[f'{fixture}:/receiver.py:ro'], command=['python3', '/receiver.py'])
    address = engine.address(receiver, network)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        ready = engine.exec(receiver, ['python3', '-c', 'from http.client import HTTPConnection; '
                             'c=HTTPConnection("127.0.0.1",8080,timeout=2); c.request("GET","/healthz"); '
                             'raise SystemExit(c.getresponse().status!=200)'], check=False)
        if ready.returncode == 0:
            break
        time.sleep(0.2)
    else:
        raise TimeoutError('Получатель не готов')
    sources = set()
    samples = {}
    for role, name in names.items():
        if role not in ('client', 'panel', 'panel-only') and not role.startswith('remote-node-'):
            continue
        engine.network_connect(name, network)
        request_id = uuid4().hex
        reply = _request(engine, name, address, request_id)
        events = engine.exec(receiver, ['cat', '/fixtures/echo-requests.jsonl']).stdout.splitlines()
        matches = [event for event in map(json.loads, events) if event['request_id'] == request_id]
        digest = sha256(request_id.encode()).hexdigest()
        if len(matches) != 1 or not all(item.get('request_id') == request_id and item.get('body_sha256') == digest
                                        and item.get('source_ip') == reply.get('source_ip')
                                        and item.get('source_ip') for item in (reply, matches[0])):
            raise ValueError('Передача не подтверждена журналом получателя')
        source = reply['source_ip']
        sources.add(source)
        samples[role] = {'request_id': request_id, 'body_sha256': digest, 'records': len(matches),
                         'source_sha256': sha256(source.encode()).hexdigest()}
    return {'samples': samples, 'distinct': len(samples) == len(sources) and {'client', 'panel'} <= samples.keys()}
