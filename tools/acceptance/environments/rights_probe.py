"""Операции с временными пользователями внутри одноразовой Панели."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys

from tools.podman_e2e import panel_surface as surface

PROTOCOLS_FLAG = '--protocols'
PROTOCOL_REPRESENTATIONS = (
    ('json', '/api/sub/{short_uuid}/json', surface.XRAY_USER_AGENT),
    ('json-old', '/api/sub/{short_uuid}/json-old', 'Xray/26.11.9'),
)


class LoginFailure(RuntimeError):
    label = 'login'


class ApiFailure(RuntimeError):
    label = 'api'


def describe(error):
    return getattr(error, 'label', None) or type(error).__name__


def main():
    step, root, edge, ca, *rest = sys.argv[1:]
    protocols = bool(rest) and rest[0] == PROTOCOLS_FLAG
    names = rest[1:] if protocols else rest
    path = Path(root)
    journal = path / 'state.json'
    panel = surface.Panel()
    facts = {'step': step}
    state = {'users': {}, 'hosts': []}
    failed = False

    def save():
        temp = path / 'state.json.tmp'
        descriptor = os.open(
            temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600
        )
        with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(state, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, journal)
        directory = os.open(path, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def remove_own_files():
        if not path.exists():
            return
        if path.is_symlink() or not re.fullmatch(r'/run/sub-[0-9a-f]{10}', str(path)):
            raise ValueError('path')
        files = {'state.json', 'state.json.tmp'}
        for role in ('subject', 'control'):
            files.update(role + '-' + name for name, _, _ in surface.REPRESENTATIONS)
            files.update(role + '-' + name for name, _, _ in PROTOCOL_REPRESENTATIONS)
        for name in files:
            (path / name).unlink(missing_ok=True)
        path.rmdir()

    def request(method, url, data=None, expected=(200,)):
        status, body = panel.call(method, url, data)
        facts['api_status'] = status
        if status not in expected:
            raise ApiFailure()
        return surface.payload(body)

    def records(key, url):
        result = request('GET', url)
        return result[key] if isinstance(result, dict) else result

    def lookup_user(name):
        status, body = panel.call('GET', '/api/users/by-username/' + name)
        facts['api_status'] = status
        if status == 404:
            return None
        if status != 200:
            raise ApiFailure()
        user = surface.payload(body)
        if not isinstance(user, dict):
            raise AssertionError('user-lookup')
        return user

    def restore():
        from modules.api_client import GoWaveClient
        from tools.podman_e2e.template_compat import restore as restore_templates
        client = GoWaveClient.management('/var/lib/gowave-auto-nginx/state.json')
        if set(restore_templates(client, state['templates'])) != set(state['templates']):
            raise AssertionError('restore')
        del state['templates']
        save()

    def remove_user(user):
        name = user.get('name')
        identifier = user.get('id')
        if not identifier and name:
            found = lookup_user(name)
            if found:
                identifier = str(found.get('id') or found.get('uuid') or '')
                if not identifier:
                    raise AssertionError('user-lookup')
        if identifier:
            request('DELETE', '/api/users/' + identifier, expected=(204, 404))
        if name:
            request('GET', '/api/users/by-username/' + name, expected=(404,))
        elif identifier:
            request('GET', '/api/users/' + identifier, expected=(404,))

    def remove_squad():
        identifier = state.get('restricted')
        name = state.get('restricted_name')
        if not identifier and name:
            squads = records('internalSquads', '/api/internal-squads')
            row = next((item for item in squads
                        if isinstance(item, dict) and item.get('name') == name), None)
            if row:
                identifier = str(row.get('uuid') or '')
        if identifier:
            request('DELETE', '/api/internal-squads/' + identifier,
                    expected=(200, 204, 404))
        squads = records('internalSquads', '/api/internal-squads')
        for row in squads:
            if not isinstance(row, dict):
                continue
            if ((identifier and str(row.get('uuid')) == identifier)
                    or (name and row.get('name') == name)):
                raise AssertionError('squad-restore')

    def verify_hosts_restored():
        hosts = records('hosts', '/api/hosts')
        by_uuid = {str(row.get('uuid')): row for row in hosts if isinstance(row, dict)}
        for saved in state['hosts']:
            row = by_uuid.get(str(saved.get('uuid')))
            policy = row.get('internalSquads') if isinstance(row, dict) else None
            expected = saved.get('internalSquads')
            if (not isinstance(policy, dict) or not isinstance(expected, dict)
                    or policy.get('mode') != 'ALLOW_ONLY'
                    or expected.get('mode') != 'ALLOW_ONLY'
                    or sorted(policy.get('squads') or [])
                    != sorted(expected.get('squads') or [])):
                raise AssertionError('restore-hosts')

    def cleanup():
        errors = []

        def attempt(action):
            try:
                action()
            except Exception as error:
                errors.append(describe(error))

        try:
            if 'templates' in state:
                attempt(restore)
            for row in state.get('hosts', []):
                attempt(lambda row=row: request('PATCH', '/api/hosts', row))
            if state.get('hosts'):
                attempt(verify_hosts_restored)
            for user in state.get('users', {}).values():
                attempt(lambda user=user: remove_user(user))
            if state.get('restricted') or state.get('restricted_name'):
                attempt(remove_squad)
        finally:
            try:
                remove_own_files()
            except Exception as error:
                errors.append(describe(error))
        if errors:
            facts['cleanup_errors'] = errors
            raise RuntimeError('cleanup')
        facts['removed'] = len(state.get('users', {}))

    try:
        try:
            login, password = surface.read_credentials(Path('/root/gowave-credentials.txt'))
            authentication = surface.login(panel, login, password)
        except Exception as error:
            facts['login_error'] = type(error).__name__
            raise LoginFailure() from error
        if authentication['status'] != 200 or not authentication['token_present']:
            facts['login_status'] = authentication['status']
            raise LoginFailure()
        if journal.exists():
            loaded = json.loads(journal.read_bytes())
            if not isinstance(loaded, dict):
                raise AssertionError('journal')
            state['users'] = loaded.get('users') if isinstance(loaded.get('users'), dict) else {}
            state['hosts'] = loaded.get('hosts') if isinstance(loaded.get('hosts'), list) else []
            for key in ('full', 'restricted', 'restricted_name', 'templates'):
                if key in loaded:
                    state[key] = loaded[key]
        if step == 'cleanup':
            cleanup()
        else:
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
                state['restricted_name'] = path.name
                save()
                squad = request('POST', '/api/internal-squads',
                                {'name': path.name, 'inbounds': inbounds}, (200, 201))
                identifier = str(squad.get('uuid') or '')
                if not identifier:
                    raise AssertionError('squad-create')
                state['restricted'] = identifier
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
                    state['users'][role] = {'name': name, 'group': group}
                    save()
                    user = request('POST', '/api/users', {'username': name, 'status': 'ACTIVE',
                                   'trafficLimitStrategy': 'NO_RESET', 'expireAt': '2099-01-01T00:00:00Z',
                                   'activeInternalSquads': [state[group]]}, (201,))
                    identifier = str(user.get('id') or user.get('uuid') or '')
                    if not identifier or not user.get('shortUuid'):
                        raise AssertionError('user-create')
                    state['users'][role] = {'id': identifier, 'name': name,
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
            facts['host_count'] = len(hosts)
            for row in hosts:
                if row.get('host') not in (None, '', row['address']) or row.get('isDisabled'):
                    raise AssertionError('host-override')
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
                entries = surface.REPRESENTATIONS
                if protocols:
                    entries = entries + PROTOCOL_REPRESENTATIONS
                for name, template, agent in entries:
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
        facts['error'] = describe(error)
        facts['error_type'] = type(error).__name__
        trace = error.__traceback__
        facts['line'] = trace.tb_lineno if trace else 0
        failed = True
    finally:
        if step == 'cleanup':
            try:
                remove_own_files()
            except Exception as error:
                facts.setdefault('cleanup_errors', []).append(describe(error))
                facts.setdefault('error', 'files')
                failed = True
        print(json.dumps(facts))
    if failed:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
