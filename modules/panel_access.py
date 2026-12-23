"""Local Panel bootstrap. Persist intent before issuing any one-time secret."""
import datetime
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import sys
import warnings

from modules.api_client import GoWaveAPIError, GoWaveClient, atomic_write_state
from modules.panel_credentials import (
    NOTE, SERVICE, CredentialError, panel_origin, read_document, read_legacy, read_note,
    read_service, read_service_fields, require, save_note, save_service, service_text, token_metadata, write_document,
)

LOCAL = 'http://127.0.0.1:3000'
SCOPES = {
    'MANAGEMENT': [f'{resource}:{action}' for resource in
                   ('nodes', 'config-profiles', 'hosts', 'internal-squads', 'users')
                   for action in ('create', 'list', 'update', 'delete')] + [
        'users:by-username', 'config-profiles:get-computed', 'config-profiles:list-profile-inbounds',
        'system:generate-x25519', 'subscription-template:list', 'subscription-template:update',
    ],
    'SCOPED': ['subscription-page-configs:list', 'subscription-page-configs:get',
               'subscriptions:subpage-config', 'system:metadata', 'users:by-username'],
}
NAMES = {'MANAGEMENT': 'gowave-auto-management', 'SCOPED': 'gowave-auto-sub-token'}


def records(admin):
    result = admin.request('GET', '/api/tokens')['response']
    rows = result['tokens'] if isinstance(result, dict) else result
    require(isinstance(rows, list) and all(isinstance(row, dict) and row.get('uuid')
                                          and isinstance(row.get('name'), str) for row in rows))
    require(len({row['uuid'] for row in rows}) == len(rows))
    return rows


def fields(prefix, token, row):
    ident, expiry = token_metadata(token)
    require(ident == row['uuid'] and sorted(row['scopes']) == sorted(SCOPES[prefix]))
    stamp = datetime.datetime.fromisoformat(row['expireAt'].replace('Z', '+00:00'))
    require(stamp.tzinfo and int(stamp.timestamp()) == expiry)
    return {prefix + '_API_TOKEN': token, prefix + '_TOKEN_UUID': ident,
            prefix + '_TOKEN_EXPIRES_AT': row['expireAt']}


def verify_pair(values):
    client = GoWaveClient(token=values['MANAGEMENT_API_TOKEN'])
    client.list_nodes()
    scoped = GoWaveClient(token=values['SCOPED_API_TOKEN'])
    result = scoped.request('GET', '/api/system/metadata')
    require(isinstance(result.get('response'), dict) and result['response'].get('version'))
    return client


class AccessStopped(Exception):
    pass


def prompt(lang, ru, en, *, hidden=False):
    message = ru if lang == 'ru' else en
    try:
        with open('/dev/tty', 'w', encoding='utf-8') as out, warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            if hidden:
                return getpass.getpass(message, stream=out)
            out.write(message)
            out.flush()
            with open('/dev/tty', encoding='utf-8') as inp:
                return inp.readline().strip()
    except (OSError, EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        raise AccessStopped('Нужен интерактивный терминал.' if lang == 'ru' else 'Interactive terminal required.') from None


def consent(lang, ru, en):
    if prompt(lang, ru + ' [д/Н] ', en + ' [y/N] ').casefold() not in ('д', 'да', 'y', 'yes'):
        raise AccessStopped('Операция отменена.' if lang == 'ru' else 'Operation cancelled.')


def require_password_login(lang, status):
    if status.get('isLoginAllowed') is not True or status.get('authentication', {}).get('password', {}).get('enabled') is not True:
        raise AccessStopped('Вход по паролю недоступен. Восстановите штатный административный доступ в Панели.'
                            if lang == 'ru' else 'Password login unavailable. Restore administrator access in the Panel first.')


def administrator(lang):
    client = GoWaveClient()
    require_password_login(lang, client.request('GET', '/api/auth/status', authenticate=False)['response'])
    user = prompt(lang, 'Логин администратора: ', 'Administrator username: ')
    require(user)
    password = prompt(lang, 'Пароль: ', 'Password: ', hidden=True)
    require(password)
    try:
        client.login(user, password)
    finally:
        client.username = client.password = None
    return client


def check_pending(admin, progress, lang):
    name = progress['operation']
    require(re.fullmatch(NAMES[progress['pending']] + r'-[A-Za-z0-9_-]{7}', name))
    for attempt in range(2):
        if any(row['name'] == name for row in records(admin)):
            with open('/dev/tty', 'w', encoding='utf-8') as tty:
                print(('Проверьте в Панели все токены с меткой ' if lang == 'ru' else
                       'Review all Panel tokens marked ') + name, file=tty)
            raise AccessStopped('Удаляйте только подтверждённо лишние записи. Не трогайте чужие. Повторите после сверки.'
                                if lang == 'ru' else 'Remove only confirmed unused records. Keep unrelated tokens. Retry after reconciliation.')
        if not attempt:
            consent(lang, 'Совпадений нет. Повторить выпуск?', 'No matching records. Retry issuance?')


def previous_subscription(admin, token):
    try:
        ident, _ = token_metadata(token)
        client = GoWaveClient(token=token)
        result = client.request('GET', '/api/system/metadata')
    except CredentialError:
        return None
    except GoWaveAPIError as exc:
        if exc.status_code in (401, 403):
            return None
        raise
    require(isinstance(result.get('response'), dict) and result['response'].get('version'))
    row = next((r for r in records(admin) if r['uuid'] == ident), None)
    if not row or row['name'] != NAMES['SCOPED']:
        return None
    try:
        return fields('SCOPED', token, row)
    except CredentialError:
        return None


def probe(values, prefix):
    token = values.get(prefix + '_API_TOKEN')
    if not token:
        return 'missing'
    try:
        ident, expiry = token_metadata(token)
        if values.get(prefix + '_TOKEN_UUID') != ident:
            return 'invalid'
        stamp = values.get(prefix + '_TOKEN_EXPIRES_AT', '')
        when = datetime.datetime.fromisoformat(stamp.replace('Z', '+00:00'))
        if not when.tzinfo or int(when.timestamp()) != expiry:
            return 'invalid'
    except (ValueError, OverflowError, OSError):
        return 'invalid'
    if when <= datetime.datetime.now(datetime.timezone.utc):
        return 'expired'
    client = GoWaveClient(token=token)
    try:
        if prefix == 'MANAGEMENT':
            client.list_nodes()
        else:
            response = client.request('GET', '/api/system/metadata')['response']
            require(isinstance(response, dict) and response.get('version'))
    except GoWaveAPIError as exc:
        if exc.status_code in (401, 403):
            return str(exc.status_code)
        raise
    return None


def finish_retirement(admin, progress, state, path, values):
    job = progress['rotation']
    prefix = job['pending']
    ident = values[prefix + '_TOKEN_UUID']
    require(job['replacement'] == ident and not probe(values, prefix))
    old = job.get('old')
    if old:
        require(old != ident and progress['issued'].get(prefix) == old)
        row = next((r for r in records(admin) if r['uuid'] == old), None)
        if row:
            require(row['name'] == job['old_name'] and sorted(row['scopes']) == sorted(SCOPES[prefix]))
            admin.request('DELETE', '/api/tokens/' + old)
            require(not any(r['uuid'] == old for r in records(admin)))
        progress.setdefault('retired', []).append(old)
    progress.setdefault('issued', {})[prefix] = ident
    del progress['rotation']
    atomic_write_state(state, path)


def recover_access(path, state, origin, lang):
    progress = state['panelAccess']
    require(progress['version'] == 1 and state['panelDomain'] == origin[8:])
    try:
        values, info = read_service_fields(origin)
    except FileNotFoundError:
        values, info = {'PANEL_URL': origin}, None
    job = progress.get('rotation')
    failures = {p: probe(values, p) for p in SCOPES}
    if not any(failures.values()) and not job:
        return
    if not job:
        for prefix, reason in failures.items():
            if not reason:
                continue
            label = 'управления' if prefix == 'MANAGEMENT' else 'подписок (обновите интеграции)'
            consent(lang, f'Токен {label}: {reason}. Заменить?', f'{prefix} token: {reason}. Replace?')
    admin = administrator(lang)
    if job:
        prefix = job['pending']
        require(prefix in SCOPES)
        if 'replacement' in job and values.get(prefix + '_TOKEN_UUID') == job['replacement']:
            finish_retirement(admin, progress, state, path, values)
            verify_pair(read_service(origin)[0])
            return
        check_pending(admin, job, lang)
    for prefix in SCOPES:
        if job and prefix != job['pending'] or not job and not failures[prefix]:
            continue
        if not job:
            task = {'pending': prefix, 'operation': NAMES[prefix] + '-' + secrets.token_urlsafe(5)}
            old = progress.get('issued', {}).get(prefix)
            if old:
                row = next((r for r in records(admin) if r['uuid'] == old), None)
                if row and re.fullmatch(NAMES[prefix] + r'-[A-Za-z0-9_-]{7}', row['name']) and sorted(row['scopes']) == sorted(SCOPES[prefix]):
                    task.update(old=old, old_name=row['name'])
            progress['rotation'] = task
            atomic_write_state(state, path)
        task = progress['rotation']
        response = admin.request('POST', '/api/tokens', {
            'name': task['operation'], 'scopes': SCOPES[prefix], 'expiresInDays': 365,
        })['response']
        values.update(fields(prefix, response['token'], response))
        task['replacement'] = response['uuid']
        atomic_write_state(state, path)
        require(not probe(values, prefix))
        if prefix == 'MANAGEMENT' and failures['SCOPED']:
            write_document(SERVICE, service_text(values, origin, management_only=True), info)
            values, info = read_service(origin, management_only=True)
        else:
            info = save_service(values, origin, info)
        finish_retirement(admin, progress, state, path, values)
    verify_pair(read_service(origin)[0])


def bootstrap(state_path, domain, login_url, lang):
    origin = panel_origin(LOCAL)
    require(origin == 'https://' + domain and (login_url == origin or login_url.startswith(origin + '/')))
    state = json.loads(read_document(Path(state_path))[0])
    require(isinstance(state, dict) and state.get('panelDomain', domain) == domain)
    progress = state.get('panelAccess')
    if progress is not None:
        require(isinstance(progress, dict) and progress.get('version') == 1)
        if progress.get('phase') == 'ready':
            client = GoWaveClient.management(state_path)
            client.list_nodes()
            return client
    admin = GoWaveClient()
    status = admin.request('GET', '/api/auth/status', authenticate=False)['response']
    legacy = {}
    note_info = None
    retained = None
    active_admin = None
    if progress is None:
        require(not os.path.lexists(SERVICE))
        if status.get('isRegisterAllowed') is True and 'installationMode' not in state:
            require(not os.path.lexists(NOTE))
            progress = {'version': 1, 'phase': 'initial', 'language': lang}
        else:
            require(status.get('isRegisterAllowed') is False and state.get('panelDomain') == domain)
            if os.path.lexists(NOTE):
                legacy, note_info = read_legacy(NOTE)
                require(legacy.get('PANEL_URL', origin).rstrip('/') == origin)
            consent(lang, 'Разделить доступ? Пароль останется только в памятке. Откат на старый установщик станет невозможен.',
                    'Split access? Only the note will hold the password. Old installers cannot be used for rollback.')
            require_password_login(lang, status)
            if legacy:
                try:
                    admin.login(legacy['ADMIN_USERNAME'], legacy['ADMIN_PASSWORD'])
                    active_admin = admin
                except GoWaveAPIError as exc:
                    if exc.status_code not in (401, 403):
                        raise
                finally:
                    admin.username = admin.password = None
            if active_admin is None:
                active_admin = administrator(lang)
            retained = previous_subscription(active_admin, legacy.get('SCOPED_API_TOKEN', ''))
            if not retained:
                consent(lang, 'Внешние интеграции потребуется перенастроить. Создать новый токен подписок?',
                        'External integrations will need reconfiguration. Create a new subscription token?')
            progress = {'version': 1, 'phase': 'issue', 'language': lang, 'migration': True,
                        'note': bool(legacy), 'retain': retained is not None}
        state['panelAccess'] = progress
        state['panelDomain'] = domain
        atomic_write_state(state, state_path)
    require(progress['phase'] in ('initial', 'register', 'issue', 'verify', 'note'))
    if progress['phase'] == 'initial':
        require(status.get('isRegisterAllowed') is True)
        if not NOTE.exists():
            save_note(progress['language'], login_url, 'admin', secrets.token_hex(16))
        progress['phase'] = 'register'
        atomic_write_state(state, state_path)
    values = {'PANEL_URL': origin}
    previous = None
    pending = progress.get('pending')
    if pending:
        require(pending in SCOPES)
        active_admin = administrator(lang)
    if os.path.lexists(SERVICE):
        require(progress['phase'] in ('issue', 'verify', 'note'))
        raw, previous = read_document(SERVICE)
        partial = not any(line.startswith('SCOPED_') for line in raw.splitlines())
        values, previous = read_service(origin, management_only=partial)
        if pending and pending + '_API_TOKEN' in values:
            matches = [r for r in records(active_admin) if r['uuid'] == values[pending + '_TOKEN_UUID']]
            require(len(matches) == 1 and matches[0]['name'] == progress['operation'])
            fields(pending, values[pending + '_API_TOKEN'], matches[0])
            if pending == 'MANAGEMENT':
                GoWaveClient(token=values['MANAGEMENT_API_TOKEN']).list_nodes()
            else:
                verify_pair(values)
            progress.pop('pending')
            progress.pop('operation')
            progress['phase'] = 'verify'
            atomic_write_state(state, state_path)
    else:
        require(progress['phase'] in ('register', 'issue') and pending != 'SCOPED')
    if progress.get('migration'):
        if progress['note'] and not legacy:
            try:
                legacy, note_info = read_legacy(NOTE)
            except CredentialError:
                require(progress['phase'] == 'note')
                read_note(login_url)
        if 'SCOPED_API_TOKEN' not in values:
            active_admin = active_admin or administrator(lang)
            if progress['retain'] and retained is None:
                retained = previous_subscription(active_admin, legacy.get('SCOPED_API_TOKEN', ''))
                require(retained)
    elif active_admin is None and 'SCOPED_API_TOKEN' not in values:
        (_, username, password), _ = read_note(login_url)
        if progress['phase'] == 'register' and status.get('isRegisterAllowed') is True:
            admin.request('POST', '/api/auth/register', {'username': username, 'password': password}, authenticate=False)
        admin.login(username, password)
        admin.username = admin.password = None
        active_admin = admin
    admin = active_admin
    for prefix in SCOPES:
        if prefix + '_API_TOKEN' in values:
            continue
        if prefix == 'SCOPED' and retained:
            values.update(retained)
            save_service(values, origin, previous)
            continue
        if progress.get('pending'):
            require(progress['pending'] == prefix)
            check_pending(admin, progress, lang)
        else:
            progress.update(phase='issue', pending=prefix, operation=NAMES[prefix] + '-' + secrets.token_urlsafe(5))
            atomic_write_state(state, state_path)
        response = admin.request('POST', '/api/tokens', {
            'name': progress['operation'], 'scopes': SCOPES[prefix], 'expiresInDays': 365,
        })['response']
        values.update(fields(prefix, response['token'], response))
        if prefix == 'MANAGEMENT':
            write_document(SERVICE, service_text(values, origin, management_only=True), previous)
            values, previous = read_service(origin, management_only=True)
        else:
            previous = save_service(values, origin, previous)
        progress.pop('pending')
        progress.pop('operation')
        progress['phase'] = 'verify'
        atomic_write_state(state, state_path)
    values, _ = read_service(origin)
    client = verify_pair(values)
    if legacy:
        progress['phase'] = 'note'
        atomic_write_state(state, state_path)
        save_note(progress['language'], login_url, legacy['ADMIN_USERNAME'], legacy['ADMIN_PASSWORD'], note_info)
    issued = {p: values[p + '_TOKEN_UUID'] for p in SCOPES if not (p == 'SCOPED' and progress.get('retain'))}
    state['panelAccess'] = {'version': 1, 'phase': 'ready', 'issued': issued}
    atomic_write_state(state, state_path)
    return client


if __name__ == '__main__':
    from modules.panel_credentials import panel_settings
    path, language, mode = sys.argv[1:]
    try:
        current = json.loads(read_document(Path(path))[0])
        if 'panelAccess' not in current and not current.get('panelDomain') and mode == 'install':
            sys.exit(0)
        require(current.get('panelDomain'))
        public, prefix = panel_settings(LOCAL)
        if mode != 'recover' and current.get('panelAccess', {}).get('phase') == 'ready':
            require(current['panelDomain'] == public[8:])
            if mode != 'wizard':
                values, _ = read_service_fields(public)
                failure = probe(values, 'MANAGEMENT')
                if failure:
                    raise AccessStopped(f'Panel management: {failure}. Run recover --panel-access.')
            sys.exit(0)
        if mode == 'recover' and current.get('panelAccess', {}).get('phase') == 'ready':
            recover_access(path, current, public, language)
        else:
            bootstrap(path, public[8:], public + (prefix.rstrip('/') + '/' if prefix else ''), language)
    except FileNotFoundError:
        sys.exit('Missing Panel configuration or service file. Check installation and run recover --panel-access.')
    except CredentialError:
        sys.exit('CredentialError: check Panel domain, loopback, file permissions and format. Run recover --panel-access.')
    except GoWaveAPIError as exc:
        if exc.status_code in (401, 403):
            sys.exit(f'HTTP {exc.status_code}: check Panel access (recover --panel-access).')
        sys.exit('Panel API unavailable or invalid response. Restore connectivity and retry.')
    except AccessStopped as exc:
        sys.exit(str(exc))
    except Exception as exc:
        sys.exit(f'Panel access check failed ({type(exc).__name__}).')
