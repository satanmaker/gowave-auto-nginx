"""Операции с временными пользователями внутри одноразовой Панели."""
from hashlib import sha256
import json
from pathlib import Path
import sys

from tools.podman_e2e import panel_surface as surface


def main():
    step, root, edge, ca, *names = sys.argv[1:]
    path = Path(root)
    panel = surface.Panel()
    login, password = surface.read_credentials(Path('/root/gowave-credentials.txt'))
    if not surface.login(panel, login, password)['token_present']:
        raise ValueError('login')
    journal = path / 'state.json'
    state = json.loads(journal.read_bytes()) if journal.exists() else {'users': {}, 'hosts': []}
    facts = {'step': step}

    def save():
        surface.write_state(journal, state)

    def request(method, url, data=None, expected=(200,)):
        status, body = panel.call(method, url, data)
        facts['api_status'] = status
        if status not in expected:
            raise AssertionError('api')
        return surface.payload(body)

    def records(key, url):
        result = request('GET', url)
        return result[key] if isinstance(result, dict) else result

    def restore():
        from modules.api_client import GoWaveClient
        from tools.podman_e2e.template_compat import restore as restore_templates
        client = GoWaveClient.management('/var/lib/gowave-auto-nginx/state.json')
        if set(restore_templates(client, state['templates'])) != set(state['templates']):
            raise AssertionError('restore')
        del state['templates']
        save()

    def cleanup():
        errors = []
        if 'templates' in state:
            try:
                restore()
            except Exception as error:
                errors.append(type(error).__name__)
        for user in state['users'].values():
            try:
                request('DELETE', '/api/users/' + user['id'], expected=(204,))
                request('GET', '/api/users/by-username/' + user['name'], expected=(404,))
            except Exception as error:
                errors.append(type(error).__name__)
        for row in state['hosts']:
            try:
                request('PATCH', '/api/hosts', row)
            except Exception as error:
                errors.append(type(error).__name__)
        if 'restricted' in state:
            try:
                request('DELETE', '/api/internal-squads/' + state['restricted'], expected=(204,))
            except Exception as error:
                errors.append(type(error).__name__)
        if errors:
            raise RuntimeError('cleanup')
        for file in path.iterdir():
            file.unlink()
        path.rmdir()
        facts['removed'] = len(state['users'])

    try:
        if step == 'cleanup':
            cleanup()
            return
        if step == 'create':
            path.mkdir(mode=0o700)
            save()
            squads = records('internalSquads', '/api/internal-squads')
            state['full'], = [row['uuid'] for row in squads if row['name'] == surface.MVP_SQUAD]
            hosts = records('hosts', '/api/hosts')
            selected = [row for row in hosts if row['sni'] in names]
            if sorted(row['sni'] for row in selected) != sorted(names):
                raise AssertionError('reality-hosts')
            inbounds = [row['inbound']['configProfileInboundUuid'] for row in selected]
            squad = request('POST', '/api/internal-squads', {'name': path.name, 'inbounds': inbounds}, (200, 201))
            state['restricted'] = squad['uuid']
            save()
            for row in selected:
                policy = row['internalSquads']
                if policy['mode'] != 'ALLOW_ONLY' or policy['squads'] != [state['full']]:
                    raise AssertionError('initial-policy')
                state['hosts'].append({'uuid': row['uuid'], 'internalSquads': policy})
                save()
                request('PATCH', '/api/hosts', {'uuid': row['uuid'], 'internalSquads': {
                    'mode': 'ALLOW_ONLY', 'squads': [state['full'], state['restricted']]}})
            for role, group in (('subject', 'full'), ('control', 'restricted')):
                name = path.name + '-' + role
                user = request('POST', '/api/users', {'username': name, 'status': 'ACTIVE',
                               'trafficLimitStrategy': 'NO_RESET', 'expireAt': '2099-01-01T00:00:00Z',
                               'activeInternalSquads': [state[group]]}, (201,))
                state['users'][role] = {'id': str(user.get('id') or user['uuid']), 'name': name,
                                       'short': user['shortUuid'], 'group': group}
                save()
        subject = state['users']['subject']
        endpoint = '/api/users/' + subject['id']
        if step == 'split':
            from modules import subscription_presets
            from modules.api_client import GoWaveClient
            from tools.podman_e2e.template_compat import snapshot_rows
            client = GoWaveClient.management('/var/lib/gowave-auto-nginx/state.json')
            state['templates'] = snapshot_rows(client.get_subscription_templates())
            save()
            changes = subscription_presets.apply_preset(client, subscription_presets.prepare('split-ru'))
            facts['templates'] = len(changes)
            if len(changes) != 4:
                raise AssertionError('preset')
        if step == 'restore':
            restore()
        if step == 'patch':
            request('PATCH', endpoint, {'activeInternalSquads': [state['restricted']]})
            subject['group'] = 'restricted'
            save()
        if step == 'revoke':
            revoked = request('POST', endpoint + '/actions/revoke', {})
            facts['old_status'] = {name: surface.fetch(edge, template.format(short_uuid=subject['short']),
                                                       agent, ca_file=ca)['status']
                                   for name, template, agent in surface.REPRESENTATIONS}
            if (not revoked.get('subRevokedAt') or set(facts['old_status'].values()) != {404}
                    or revoked['shortUuid'] == subject['short']):
                raise AssertionError('rotation')
            subject['short'] = revoked['shortUuid']
            save()
        secrets, skipped = surface.server_secret_values_and_skips(password)
        if skipped or len(secrets) < 2:
            raise ValueError('scan')
        hosts = records('hosts', '/api/hosts')
        for row in hosts:
            expected = [state['full']] + ([state['restricted']] if row['sni'] in names else [])
            policy = row['internalSquads']
            if policy['mode'] != 'ALLOW_ONLY' or sorted(policy['squads']) != sorted(expected):
                raise AssertionError('host-policy')
        for role, user in state['users'].items():
            current = request('GET', '/api/users/' + user['id'])
            groups = [item['uuid'] if isinstance(item, dict) else item for item in current['activeInternalSquads']]
            if groups != [state[user['group']]] or user['short'] != current['shortUuid']:
                raise AssertionError('membership')
            sample = facts[role] = {}
            for name, template, agent in surface.REPRESENTATIONS:
                url = template.format(short_uuid=user['short'])
                local = surface.fetch(panel.base_url, url, agent)
                public = surface.fetch(edge, url, agent, ca_file=ca)
                foreign = surface.fetch(edge, url, surface.FOREIGN_USER_AGENT, ca_file=ca)
                body = public['body']
                sample[name] = {'status': public['status'], 'type': surface.media_type(public['content_type']),
                                'bytes': len(body), 'foreign': foreign['status'], 'sha256': sha256(body).hexdigest()}
                if not body or any(reply['status'] != 200 or reply['body'] != body for reply in (local, public, foreign)):
                    raise AssertionError('delivery')
                if surface.scan_payload_for_secrets(body, secrets) or (name == 'base64' and
                        surface.scan_payload_for_secrets(surface.decode_subscription_list(body), secrets)):
                    raise AssertionError('leak')
                if name == 'xray-json':
                    digest = surface.subscription_credentials(body)
                    if not digest or (step == 'revoke' and role == 'subject' and user['digest'] == digest):
                        raise AssertionError('credentials')
                    user['digest'] = digest
                surface.write_payload(path / (role + '-' + name), body)
        if subject['digest'] == state['users']['control']['digest']:
            raise AssertionError('shared-credentials')
        save()
    except Exception as error:
        facts['error'] = type(error).__name__
        facts['line'] = error.__traceback__.tb_lineno
        raise SystemExit(1) from None
    finally:
        print(json.dumps(facts))


if __name__ == '__main__':
    main()
