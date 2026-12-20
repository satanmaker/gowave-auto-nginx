"""Exercise the unmodified bootstrap through curl and an isolated TLS fixture."""
import argparse
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import socketserver
import ssl
import subprocess
import tarfile
import tempfile
import threading

COMMIT = 'a' * 40
TREE = 'b' * 40
TAG = 'v1.2.3'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='distribution-bootstrap-') as temporary:
        scratch = Path(temporary)
        key, certificate = scratch / 'ca.key', scratch / 'ca.crt'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', str(key), '-out', str(certificate), '-days', '1',
                        '-subj', '/CN=api.github.com', '-addext',
                        'subjectAltName=DNS:api.github.com,DNS:github.com'],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        key.chmod(0o600)
        payload = {name: b'fixture\n' for name in ('LICENSE', 'README.md', 'README.ru.md',
                   'THIRD_PARTY_NOTICES.md', 'install.sh', 'gowave-node-auto.sh', 'gowave-cleanup.sh')}
        payload['gowave-auto.sh'] = b'#!/bin/bash\nread -r answer\nprintf "input=%s arg=%s cache=%s\\n" "$answer" "$1" "$PYTHONDONTWRITEBYTECODE"\nexit 23\n'
        manifest = {'format_version': 1, 'kind': 'runtime', 'release_id': TAG,
                    'commit': COMMIT, 'tree': TREE, 'selection_sha256': 'c' * 64,
                    'files': [{'path': name, 'size': len(data), 'mode': '0644',
                               'sha256': hashlib.sha256(data).hexdigest()}
                              for name, data in sorted(payload.items())]}
        raw_manifest = (json.dumps(manifest, sort_keys=True, indent=2) + '\n').encode()
        payload['distribution.json'] = raw_manifest
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w:gz') as archive:
            for name, data in payload.items():
                info = tarfile.TarInfo(name)
                info.mode, info.size = 0o644, len(data)
                archive.addfile(info, io.BytesIO(data))
        archive_bytes = buffer.getvalue()
        digest = hashlib.sha256(archive_bytes).hexdigest()
        name = f'gowave-auto-nginx-runtime-{TAG}-{COMMIT[:12]}.tar.gz'
        prefix = f'https://github.com/satanmaker/gowave-auto-nginx/releases/download/{TAG}/'
        checksum = (f'{digest}  {name}\n# commit {COMMIT}\n# tree {TREE}\n# kind runtime\n# release {TAG}\n').encode()
        metadata = json.dumps({'tag_name': TAG, 'draft': False, 'prerelease': False,
                               'assets': [{'name': item, 'browser_download_url': prefix + item}
                                          for item in (name, name + '.sha256')]}).encode()
        responses = {'/repos/satanmaker/gowave-auto-nginx/releases/latest': metadata,
                     '/satanmaker/gowave-auto-nginx/releases/download/' + TAG + '/' + name: archive_bytes,
                     '/satanmaker/gowave-auto-nginx/releases/download/' + TAG + '/' + name + '.sha256': checksum}
        if options.candidate is not None:
            candidate = options.candidate
            manifest = json.loads(Path('/repo/distribution.json').read_text(encoding='utf-8'))
            commit, tag = manifest['commit'], manifest['release_id']
            name = candidate.name
            base = f'/satanmaker/gowave-auto-nginx/releases/download/{tag}/{name}'
            metadata = json.dumps({
                'tag_name': tag, 'draft': False, 'prerelease': True,
                'assets': [{'name': name + suffix, 'browser_download_url': 'https://github.com' + base + suffix}
                           for suffix in ('', '.sha256')],
            }).encode()
            responses = {
                f'/repos/satanmaker/gowave-auto-nginx/releases/tags/{tag}': metadata,
                base: candidate.read_bytes(),
                base + '.sha256': candidate.with_name(name + '.sha256').read_bytes(),
            }
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certificate, key)
        requests = []

        class Request(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def do_GET(self):
                requests.append(self.path)
                body = responses.get(self.path)
                self.send_response(200 if body is not None else 404)
                body = body or b'not found'
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

            def log_message(self, *args):
                pass

        class Proxy(socketserver.StreamRequestHandler):
            def handle(self):
                first = self.rfile.readline(4096)
                if first not in (b'CONNECT api.github.com:443 HTTP/1.1\r\n',
                                 b'CONNECT github.com:443 HTTP/1.1\r\n'):
                    return
                for _ in range(100):
                    if self.rfile.readline(4096) == b'\r\n':
                        break
                self.wfile.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
                self.wfile.flush()
                with tls.wrap_socket(self.connection, server_side=True) as connection:
                    Request(connection, self.client_address, self.server)

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        root = Path('/opt/gowave-auto-nginx-dist')
        if root.exists() or root.is_symlink():
            raise RuntimeError('bootstrap probe requires an unused distribution directory')
        with Server(('127.0.0.1', 0), Proxy) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            env = dict(os.environ, HTTPS_PROXY=f'http://127.0.0.1:{server.server_address[1]}',
                       https_proxy=f'http://127.0.0.1:{server.server_address[1]}',
                       NO_PROXY='', no_proxy='', CURL_CA_BUNDLE=str(certificate))
            try:
                if options.candidate is not None:
                    result = subprocess.run(
                        ['bash', '/repo/install.sh', '--installer-dev-commit', commit, '--', 'install'],
                        stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, timeout=60,
                    )
                    digest = hashlib.sha256(responses[base]).hexdigest()
                    selected = root / 'releases' / (commit + '-' + digest)
                    entrypoint = selected / 'gowave-auto.sh'
                    if ((root / 'current').resolve() != selected or not entrypoint.is_file()
                            or len(requests) != 3 or 'Reentry: sudo env' not in result.stdout):
                        raise RuntimeError('bootstrap did not deliver the verified runtime')
                    if (result.returncode != 2
                            or 'needs a terminal to run the setup wizard' not in result.stderr):
                        raise RuntimeError('verified runtime did not refuse argument-free install without a terminal')
                    print(json.dumps({'entrypoint': str(entrypoint), 'archive_sha256': digest,
                                      'https_requests': len(requests), 'no_terminal_exit': result.returncode}))
                    return
                results = []
                for _ in range(2):
                    result = subprocess.run(['bash', '/repo/install.sh', '--', 'space ; literal'],
                                            input='terminal input\n', text=True, capture_output=True,
                                            env=env, timeout=60)
                    if result.returncode != 23 or 'input=terminal input arg=space ; literal cache=1' not in result.stdout:
                        raise RuntimeError('bootstrap did not preserve payload execution: ' + result.stderr[-1000:])
                    results.append(result.returncode)
                selected = root / 'releases' / (COMMIT + '-' + digest)
                if (root / 'current').resolve() != selected or len(list((root / 'releases').iterdir())) != 1:
                    raise RuntimeError('repeat delivery did not reuse the exact version')
                responses['/satanmaker/gowave-auto-nginx/releases/download/' + TAG + '/' + name] = b'corrupt'
                failed = subprocess.run(['bash', '/repo/install.sh'], capture_output=True, text=True,
                                        env=env, timeout=60)
                if failed.returncode != 1 or 'SHA-256 mismatch' not in failed.stderr:
                    raise RuntimeError('damaged archive was not refused at its digest')
                if (root / 'current').resolve() != selected:
                    raise RuntimeError('refusal changed the selected version')
                current = root / 'current'
                current.unlink()
                current.symlink_to('releases/not-selected')
                offline = subprocess.run(['bash', str(selected / 'gowave-auto.sh'), 'literal'],
                                         input='offline\n', capture_output=True, text=True,
                                         env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'), timeout=10)
                if offline.returncode != 23 or 'input=offline arg=literal cache=1' not in offline.stdout:
                    raise RuntimeError('offline exact-version reentry failed')
                if list(root.rglob('__pycache__')):
                    raise RuntimeError('bootstrap created Python cache')
                print(json.dumps({'delivery_codes': results, 'damaged_archive_code': failed.returncode,
                                  'offline_code': offline.returncode, 'https_requests': len(requests),
                                  'archive_sha256': digest}))
            finally:
                server.shutdown()
                thread.join(timeout=5)


if __name__ == '__main__':
    main()
