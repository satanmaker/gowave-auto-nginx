"""Root-owned Panel credentials. Never interpret either document as shell code."""
import base64
import contextlib
import datetime
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import uuid

NOTE = Path('/root/gowave-credentials.txt')
SERVICE = Path('/var/lib/gowave-auto-nginx/credentials.env')
LIMIT = 65536
FIELDS = ('PANEL_URL', 'MANAGEMENT_API_TOKEN', 'MANAGEMENT_TOKEN_UUID',
          'MANAGEMENT_TOKEN_EXPIRES_AT', 'SCOPED_API_TOKEN', 'SCOPED_TOKEN_UUID',
          'SCOPED_TOKEN_EXPIRES_AT')
NOTES = {
    'ru': ('GoWave — Вход в Панель [v1:ru]', ('Адрес Панели', 'Логин', 'Начальный пароль'),
           '''Если вы изменили пароль администратора, в этом файле он не обновится.
Для входа используйте новый пароль. Не передавайте содержимое файла другим.

1. Сохраните адрес, логин и действующий пароль в менеджере паролей на своём устройстве.
2. Проверьте, что можете войти с сохранёнными данными.
3. После этого рекомендуем удалить памятку с сервера через пункт [i].
Удаление памятки не изменит пароль и не остановит Панель или ноды.'''),
    'en': ('GoWave — Panel login [v1:en]', ('Panel URL', 'Username', 'Initial password'),
           '''If you change the administrator password, this file will not be updated.
Use your new password to sign in. Do not share the contents of this file.

1. Save the URL, username and current password in a password manager on your device.
2. Check that you can sign in with the saved credentials.
3. We then recommend deleting this note from the server via menu item [i].
Deleting the note will not change the password or stop the Panel or Nodes.'''),
}


class CredentialError(ValueError):
    pass


def require(condition):
    if not condition:
        raise CredentialError('Unsafe or invalid Panel credential document')


@contextlib.contextmanager
def directory(path, writing=False, panel_config=False):
    require(os.geteuid() == 0 and path.is_absolute() and '..' not in path.parts)
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    fd = os.open('/', flags)
    try:
        for part in path.parent.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            # The Panel's sticky directory permits SQLite sidecars but protects root's .env.
            sticky = panel_config and path == Path('/opt/gowave/.env') and part == 'gowave' and info.st_mode & stat.S_ISVTX
            require(info.st_uid == 0 and not info.st_mode & (0o002 if sticky else 0o022))
        fcntl.flock(fd, fcntl.LOCK_EX if writing else fcntl.LOCK_SH)
        yield fd
    finally:
        os.close(fd)


def snapshot(parent, name):
    try:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= LIMIT)
    return info


def unchanged(old, current):
    if old is None or current is None:
        require(old is current)
        return
    require(os.path.samestat(old, current) and old.st_ctime_ns == current.st_ctime_ns
            and old.st_size == current.st_size)


def read_document(path):
    with directory(path) as parent:
        info = snapshot(parent, path.name)
        if info is None:
            raise FileNotFoundError(path)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, 'rb') as stream:
            unchanged(info, os.fstat(fd))
            raw = stream.read(LIMIT + 1)
            require(len(raw) == info.st_size)
            unchanged(info, os.fstat(fd))
            unchanged(info, snapshot(parent, path.name))
            require(os.path.samestat(os.fstat(parent), path.parent.lstat()))
    try:
        return raw.decode('utf-8'), info
    except UnicodeError:
        raise CredentialError('Invalid credential encoding') from None


def write_document(path, text, previous=None):
    raw = text.encode('utf-8')
    require(0 < len(raw) <= LIMIT)
    with directory(path, writing=True) as parent:
        unchanged(previous, snapshot(parent, path.name))
        tmp = '.' + path.name + '.' + secrets.token_hex(16)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
                os.fchmod(fd, 0o600)
                stream.write(raw)
                stream.flush()
                os.fsync(fd)
                unchanged(os.fstat(fd), snapshot(parent, tmp))
                require(os.path.samestat(os.fstat(parent), path.parent.lstat()))
                unchanged(previous, snapshot(parent, path.name))
                os.replace(tmp, path.name, src_dir_fd=parent, dst_dir_fd=parent)
                os.fsync(parent)
                unchanged(os.fstat(fd), snapshot(parent, path.name))
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp, dir_fd=parent)


def panel_settings(base_url):
    require(base_url == 'http://127.0.0.1:3000' and os.environ.get('GOWAVE_PANEL_BASE_URL', base_url) == base_url)
    path = Path('/opt/gowave/.env')
    with directory(path, panel_config=True) as parent:
        info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) in (0o600, 0o640) and info.st_size <= LIMIT)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, 'rb') as stream:
            unchanged(info, os.fstat(fd))
            raw = stream.read(LIMIT + 1)
            require(len(raw) == info.st_size)
            unchanged(info, os.stat(path.name, dir_fd=parent, follow_symlinks=False))
    settings = {}
    for line in raw.decode('utf-8').splitlines():
        key, sep, value = line.partition('=')
        if key.strip().removeprefix('export ') in ('APP_HOST', 'APP_PORT', 'PANEL_DOMAIN', 'PANEL_BASE_PATH'):
            require(sep and key == key.strip() and key not in settings and not key.startswith('export '))
            settings[key] = value
    require(settings.get('APP_HOST') == '127.0.0.1' and settings.get('APP_PORT') == '3000')
    domain = settings.get('PANEL_DOMAIN', '')
    require(re.fullmatch(r'[A-Za-z0-9.-]+', domain))
    prefix = settings.get('PANEL_BASE_PATH', '')
    require(not prefix or re.fullmatch('/[a-zA-Z0-9]{16,}/?', prefix))
    return 'https://' + domain, prefix


def panel_origin(base_url):
    return panel_settings(base_url)[0]


def local_origin(state_path, base_url):
    origin = panel_origin(base_url)
    state = json.loads(read_document(Path(state_path))[0])
    require(isinstance(state, dict) and state.get('panelDomain') == origin[8:])
    return origin


def valid_value(value):
    require(isinstance(value, str) and value.strip() and value.isprintable())


def note_text(lang, url, username, password):
    require(lang in NOTES)
    header, labels, footer = NOTES[lang]
    require(re.fullmatch(r'https://[A-Za-z0-9.-]+(?:/[A-Za-z0-9._/-]*)?', url))
    lines = [header]
    for key, value in zip(labels, (url, username, password)):
        valid_value(value)
        lines.append(f'{key}: {value}')
    return '\n'.join([*lines, '', footer, ''])


def read_note(login_url, path=NOTE):
    text, info = read_document(path)
    lines = text.split('\n')
    require(len(lines) >= 5)
    for lang, (header, _, _) in NOTES.items():
        if lines[0] == header:
            username, password = (line.partition(': ')[2] for line in lines[2:4])
            require(text == note_text(lang, login_url, username, password))
            return (lang, username, password), info
    raise CredentialError('Unknown Panel login note version')


def token_metadata(value):
    # These claims only check local consistency. Ownership needs a live API check.
    require(re.fullmatch(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', value))
    payload = value.split('.')[1]
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))
        require(claims['role'] == 'API' and type(claims['exp']) is int)
        return str(uuid.UUID(claims['uuid'])), claims['exp']
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise CredentialError('Invalid Panel token metadata') from None


def service_text(values, public_url, *, management_only=False):
    fields = FIELDS[:4] if management_only else FIELDS
    require(set(fields) <= set(values) <= set(FIELDS) and values['PANEL_URL'] == public_url)
    require(re.fullmatch(r'https://[a-zA-Z0-9.-]+', public_url))
    require(values['MANAGEMENT_TOKEN_UUID'] != values.get('SCOPED_TOKEN_UUID'))
    for key in fields:
        valid_value(values[key])
    for prefix in (('MANAGEMENT',) if management_only else ('MANAGEMENT', 'SCOPED')):
        ident, expiry = token_metadata(values[prefix + '_API_TOKEN'])
        require(ident == values[prefix + '_TOKEN_UUID'])
        stamp = values[prefix + '_TOKEN_EXPIRES_AT']
        try:
            when = datetime.datetime.fromisoformat(stamp.removesuffix('Z') + ('+00:00' if stamp.endswith('Z') else ''))
            require(when.tzinfo and int(when.timestamp()) == expiry)
        except (ValueError, OverflowError, OSError):
            raise CredentialError('Invalid Panel token expiry') from None
    return ''.join(f'{key}={values[key]}\n' for key in fields)


def read_service_fields(public_url, path=SERVICE):
    text, info = read_document(path)
    values = {}
    for line in text.removesuffix('\n').split('\n'):
        key, sep, value = line.partition('=')
        require(sep and key in FIELDS and key not in values)
        values[key] = value
    require(values.get('PANEL_URL') == public_url)
    return values, info


def read_service(public_url, path=SERVICE, *, management_only=False):
    values, info = read_service_fields(public_url, path)
    service_text(values, public_url, management_only=management_only)
    if management_only:
        return {key: values[key] for key in FIELDS[:4]}, info
    return values, info


def save_service(values, public_url, previous=None, path=SERVICE):
    write_document(path, service_text(values, public_url), previous)
    saved, info = read_service(public_url, path)
    require(saved == values)
    return info


def save_note(lang, url, username, password, previous=None, path=NOTE):
    write_document(path, note_text(lang, url, username, password), previous)
    saved, info = read_note(url, path)
    require(saved == (lang, username, password))
    return info


def reconcile_domain(state_path, previous, prefix):
    origin = local_origin(state_path, 'http://127.0.0.1:3000')
    old = 'https://' + previous
    require(not prefix or re.fullmatch('/[a-zA-Z0-9]{16,}/?', prefix))
    suffix = prefix.rstrip('/') + '/' if prefix else ''
    try:
        data, info = read_service(old)
    except CredentialError:
        data, info = read_service(origin)
    if data['PANEL_URL'] != origin:
        data['PANEL_URL'] = origin
        save_service(data, origin, info)
    try:
        (lang, username, password), info = read_note(old + suffix)
    except FileNotFoundError:
        return
    except CredentialError:
        read_note(origin + suffix)
    else:
        if old != origin:
            save_note(lang, origin + suffix, username, password, info)


def read_legacy(path):
    text, info = read_document(path)
    values = {}
    aliases = {'Admin Username': 'ADMIN_USERNAME', 'Admin Password': 'ADMIN_PASSWORD',
               'Panel URL': 'PANEL_URL', 'Panel Web UI': 'PANEL_LOGIN_URL',
               'Scoped API Token': 'SCOPED_API_TOKEN'}
    for line in text.split('\n'):
        if not line or line.startswith('#'):
            continue
        valid_value(line)
        key, sep, value = line.partition('=')
        if key not in aliases.values():
            label, sep, value = line.partition(': ')
            key = aliases.get(label)
        require(key and sep and key not in values)
        valid_value(value)
        values[key] = value
    require('ADMIN_USERNAME' in values and 'ADMIN_PASSWORD' in values)
    return values, info
