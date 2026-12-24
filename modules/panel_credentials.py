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
import sys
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


LOCAL_PANEL_BASE = 'http://127.0.0.1:3000'
DEFAULT_LOCK_FILE = Path('/run/lock/gowave-managed-mutation.lock')
LEGACY_MARKERS = (
    'ADMIN_USERNAME=', 'ADMIN_PASSWORD=', 'SCOPED_API_TOKEN=',
    'Admin Username:', 'Admin Password:', 'Scoped API Token:',
)


def _normalize_menu_lang(lang):
    return 'ru' if str(lang or '').strip().lower() == 'ru' else 'en'


def _tty_write(fd, text):
    data = text.encode('utf-8')
    view = memoryview(data)
    written = 0
    while written < len(data):
        step = os.write(fd, view[written:])
        if step <= 0:
            raise OSError('short write to controlling terminal')
        written += step


def _tty_readline(fd):
    chunks = bytearray()
    while True:
        byte = os.read(fd, 1)
        if not byte:
            return None if not chunks else chunks.decode('utf-8', errors='replace')
        if byte == b'\n':
            return chunks.decode('utf-8', errors='replace').rstrip('\r')
        if len(chunks) < 4096:
            chunks.extend(byte)


def _controlling_tty_nr():
    try:
        raw = Path('/proc/self/stat').read_text(encoding='ascii')
        fields = raw.rsplit(') ', 1)[1].split()
        tty_nr = int(fields[4])
        return tty_nr if tty_nr > 0 else 0
    except (OSError, ValueError, IndexError):
        return 0


def verify_interactive_root_tty():
    """Verify controlling terminal ownership for streams 0/1/2 before any file access.

    Returns ``(tty_fd, is_root)``. ``tty_fd`` is ``None`` when no controlling
    terminal is attached or any standard stream (0, 1, 2) does not point to it.
    """
    is_root = os.geteuid() == 0 and os.getuid() == 0
    if not (os.isatty(0) and os.isatty(1) and os.isatty(2)):
        return None, is_root
    tty_nr = _controlling_tty_nr()
    if tty_nr <= 0:
        return None, is_root
    try:
        if any(os.fstat(fd).st_rdev != tty_nr for fd in (0, 1, 2)):
            return None, is_root
        tty_fd = os.open('/dev/tty', os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError:
        return None, is_root
    try:
        info = os.fstat(tty_fd)
        if not stat.S_ISCHR(info.st_mode) or os.tcgetpgrp(tty_fd) != os.tcgetpgrp(0):
            os.close(tty_fd)
            return None, is_root
    except OSError:
        os.close(tty_fd)
        return None, is_root
    return tty_fd, is_root


def _classify_note_content(text, expected_login_url):
    lines = text.split('\n')
    for lang, (header, _, _) in NOTES.items():
        if lines and lines[0] == header and len(lines) >= 5:
            username, password = (line.partition(': ')[2] for line in lines[2:4])
            try:
                if text == note_text(lang, expected_login_url, username, password):
                    return {'status': 'verified', 'note_lang': lang,
                            'login_url': expected_login_url,
                            'username': username, 'password': password}
            except CredentialError:
                pass
            break

    headers = {header for header, _, _ in NOTES.values()}
    first = lines[0] if lines else ''
    if first not in headers:
        if any(line.startswith(LEGACY_MARKERS) for line in lines):
            return {'status': 'legacy_format', 'login_url': expected_login_url}
        if '\r' in text or any(not line.isprintable() for line in lines):
            return {'status': 'note_control_chars', 'login_url': expected_login_url}
        return {'status': 'note_bad_header', 'login_url': expected_login_url}

    if '\r' in text or any(not line.isprintable() for line in lines):
        return {'status': 'note_control_chars', 'login_url': expected_login_url}

    note_lang = next(lang for lang, (header, _, _) in NOTES.items() if header == first)
    labels = NOTES[note_lang][1]
    all_labels = {lbl for _, lbls, _ in NOTES.values() for lbl in lbls}
    seen_labels = set()
    for line in lines[1:]:
        key, sep, _ = line.partition(': ')
        if sep and key in all_labels:
            if key in seen_labels:
                return {'status': 'note_duplicate_field', 'login_url': expected_login_url}
            seen_labels.add(key)

    if len(lines) < 5:
        return {'status': 'note_corrupt', 'login_url': expected_login_url}

    for idx, label in enumerate(labels, start=1):
        line = lines[idx]
        if line == label + ':' or (line.startswith(label + ':') and not line.partition(':')[2].strip()):
            return {'status': 'note_empty_field', 'login_url': expected_login_url}
        key, sep, value = line.partition(': ')
        if key == label and sep:
            if not value.strip():
                return {'status': 'note_empty_field', 'login_url': expected_login_url}
            if idx == 1 and value != expected_login_url:
                return {'status': 'note_url_mismatch', 'login_url': expected_login_url}

    return {'status': 'note_corrupt', 'login_url': expected_login_url}


def inspect_login_state(state_path, *, note_path=NOTE, service_path=SERVICE,
                        env_path=Path('/opt/gowave/.env')):
    """Inspect Panel installation, separation and login note without mutating anything."""
    state_file = Path(state_path)
    env_exists = os.path.lexists(env_path)
    state_exists = os.path.lexists(state_file)
    if not env_exists and not state_exists:
        return {'status': 'no_install'}
    if not env_exists or not state_exists:
        return {'status': 'incomplete_install'}

    try:
        origin, prefix = panel_settings(LOCAL_PANEL_BASE)
    except FileNotFoundError:
        return {'status': 'incomplete_install'}
    except (CredentialError, OSError, UnicodeError):
        return {'status': 'config_invalid'}

    try:
        state = json.loads(read_document(state_file)[0])
    except FileNotFoundError:
        return {'status': 'incomplete_install'}
    except (CredentialError, OSError, ValueError):
        return {'status': 'config_invalid'}
    if not isinstance(state, dict):
        return {'status': 'config_invalid'}

    panel_domain = state.get('panelDomain')
    panel_access = state.get('panelAccess')
    install_mode = state.get('installationMode')
    if not isinstance(panel_domain, str) or not panel_domain:
        if isinstance(panel_access, dict) and panel_access.get('migration'):
            return {'status': 'migration_incomplete'}
        return {'status': 'incomplete_install'}
    if panel_domain != origin[8:]:
        return {'status': 'config_url_mismatch'}

    expected_login_url = origin + (prefix.rstrip('/') + '/' if prefix else '')
    if panel_access is None:
        if not install_mode:
            return {'status': 'incomplete_install', 'login_url': expected_login_url}
        return {'status': 'migration_required', 'login_url': expected_login_url}
    if not isinstance(panel_access, dict) or panel_access.get('version') != 1:
        return {'status': 'service_unverified', 'login_url': expected_login_url}
    phase = panel_access.get('phase')
    if phase != 'ready':
        if panel_access.get('migration'):
            return {'status': 'migration_incomplete', 'login_url': expected_login_url}
        return {'status': 'incomplete_install', 'login_url': expected_login_url}
    if not install_mode:
        return {'status': 'incomplete_install', 'login_url': expected_login_url}

    try:
        read_service(origin, service_path)
    except (FileNotFoundError, CredentialError, OSError):
        return {'status': 'service_unverified', 'login_url': expected_login_url}

    try:
        with directory(note_path) as parent:
            try:
                info = os.stat(note_path.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return {'status': 'note_absent', 'login_url': expected_login_url}
            if stat.S_ISLNK(info.st_mode):
                return {'status': 'note_symlink', 'login_url': expected_login_url}
            if stat.S_ISFIFO(info.st_mode):
                return {'status': 'note_fifo', 'login_url': expected_login_url}
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                return {'status': 'note_non_regular', 'login_url': expected_login_url}
            if info.st_uid != 0:
                return {'status': 'note_bad_owner', 'login_url': expected_login_url}
            if stat.S_IMODE(info.st_mode) != 0o600:
                return {'status': 'note_bad_mode', 'login_url': expected_login_url}
            if info.st_size <= 0 or info.st_size > LIMIT:
                return {'status': 'note_unreadable', 'login_url': expected_login_url}
            try:
                fd = os.open(note_path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            except OSError:
                return {'status': 'note_unreadable', 'login_url': expected_login_url}
            with os.fdopen(fd, 'rb') as stream:
                try:
                    unchanged(info, os.fstat(fd))
                    raw = stream.read(LIMIT + 1)
                    if len(raw) != info.st_size:
                        return {'status': 'note_replaced', 'login_url': expected_login_url}
                    unchanged(info, os.fstat(fd))
                    unchanged(info, os.stat(note_path.name, dir_fd=parent, follow_symlinks=False))
                    require(os.path.samestat(os.fstat(parent), note_path.parent.lstat()))
                except (CredentialError, FileNotFoundError):
                    return {'status': 'note_replaced', 'login_url': expected_login_url}
                except OSError:
                    return {'status': 'note_unreadable', 'login_url': expected_login_url}
    except (CredentialError, OSError):
        return {'status': 'note_unreadable', 'login_url': expected_login_url}

    try:
        text = raw.decode('utf-8')
    except UnicodeError:
        return {'status': 'note_unreadable', 'login_url': expected_login_url}

    classified = _classify_note_content(text, expected_login_url)
    if classified['status'] == 'verified':
        try:
            (verified_lang, verified_user, verified_pass), verified_info = read_note(expected_login_url, note_path)
            unchanged(info, verified_info)
            require((verified_lang, verified_user, verified_pass) == (
                classified['note_lang'], classified['username'], classified['password']))
        except (FileNotFoundError, CredentialError, OSError):
            return {'status': 'note_replaced', 'login_url': expected_login_url}
        classified['info'] = verified_info
    return classified


def _open_mutation_lock_nonblocking(lock_path):
    path = Path(lock_path)
    parent = path.parent
    if not parent.exists():
        parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    if parent.is_symlink() or not parent.is_dir():
        raise CredentialError('Unsafe mutation lock directory')
    if os.path.islink(path):
        raise CredentialError('Mutation lock path is a symlink')
    if os.path.lexists(path) and not os.path.isfile(path):
        raise CredentialError('Mutation lock path is not a regular file')
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CredentialError('Mutation lock descriptor is not a regular file')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextlib.contextmanager
def _exclusive_note_directory(path):
    require(os.geteuid() == 0 and path.is_absolute() and '..' not in path.parts)
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    fd = os.open('/', flags)
    try:
        for part in path.parent.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            require(info.st_uid == 0 and not info.st_mode & 0o022)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def _delete_verified_note(state_path, journal_path, expected_login_url, note_lang,
                          username, password, initial_info, *,
                          note_path=NOTE, service_path=SERVICE, lock_path=None):
    target_lock = Path(lock_path or os.environ.get('MUTATION_LOCK_FILE') or DEFAULT_LOCK_FILE)
    try:
        lock_fd = _open_mutation_lock_nonblocking(target_lock)
    except BlockingIOError:
        return 'busy'
    except (CredentialError, OSError):
        return 'unlink_failed'

    try:
        if journal_path and os.path.lexists(journal_path):
            from modules.recovery import is_journal_incomplete
            incomplete, _, _ = is_journal_incomplete(str(journal_path))
            if incomplete:
                return 'incomplete_operation'

        try:
            origin, prefix = panel_settings(LOCAL_PANEL_BASE)
            recheck_url = origin + (prefix.rstrip('/') + '/' if prefix else '')
            require(recheck_url == expected_login_url)
            state = json.loads(read_document(Path(state_path))[0])
            pa = state.get('panelAccess') if isinstance(state, dict) else None
            require(isinstance(state, dict) and state.get('panelDomain') == origin[8:]
                    and isinstance(pa, dict) and pa.get('version') == 1)
            if pa.get('phase') != 'ready' or 'pending' in pa or 'rotation' in pa:
                return 'incomplete_operation'
            read_service(origin, service_path)
        except (FileNotFoundError, CredentialError, ValueError, OSError):
            return 'state_changed'

        try:
            with _exclusive_note_directory(note_path) as parent:
                current_info = snapshot(parent, note_path.name)
                if current_info is None:
                    return 'replaced'
                unchanged(initial_info, current_info)
                fd = os.open(note_path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
                with os.fdopen(fd, 'rb') as stream:
                    unchanged(initial_info, os.fstat(fd))
                    raw = stream.read(LIMIT + 1)
                    require(len(raw) == initial_info.st_size)
                    unchanged(initial_info, os.fstat(fd))
                    unchanged(initial_info, snapshot(parent, note_path.name))
                    require(os.path.samestat(os.fstat(parent), note_path.parent.lstat()))
                require(raw.decode('utf-8') == note_text(note_lang, expected_login_url, username, password))
                try:
                    os.unlink(note_path.name, dir_fd=parent)
                    os.fsync(parent)
                except OSError:
                    return 'unlink_failed'
                try:
                    os.stat(note_path.name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    return 'deleted'
                return 'unlink_failed'
        except BlockingIOError:
            return 'busy'
        except (CredentialError, UnicodeError):
            return 'replaced'
        except OSError:
            return 'unlink_failed'
    finally:
        os.close(lock_fd)


def _dialog_texts(lang):
    if lang == 'ru':
        return {
            'title': '=== Данные для входа в Панель ===',
            'url': 'Адрес Панели',
            'username': 'Логин',
            'password': 'Начальный пароль',
            'pw_warn': (
                'Если вы изменили пароль администратора, в памятке остаётся начальный пароль,\n'
                'а для входа нужен новый пароль. Не передавайте эти данные другим.'
            ),
            'steps': (
                'Рекомендуемый порядок действий:\n'
                '1. Сохраните адрес, логин и действующий пароль в менеджере паролей на своём устройстве.\n'
                '2. Проверьте, что можете войти в Панель с сохранёнными данными.\n'
                '3. Только после этого удалите памятку с сервера.\n'
                'Удаление памятки не изменит пароль и не остановит Панель или ноды.'
            ),
            'actions': (
                'Действия:\n'
                '  1) Удалить памятку с сервера\n'
                '  0) Вернуться в главное меню (или Enter)'
            ),
            'action_prompt': 'Выбор [0]: ',
            'invalid_choice': 'Неверный выбор. Введите 1, 0 или нажмите Enter.',
            'delete_confirm': (
                f'Путь: {NOTE}\n'
                'После удаления посмотреть начальный пароль здесь больше не получится.\n'
                'Вы сохранили данные и проверили вход? Удалить памятку? [д/Н]: '
            ),
            'yes_answers': ('д', 'да'),
            'delete_cancelled': 'Удаление отменено. Памятка сохранена.',
            'delete_done': (
                f'Памятка {NOTE} удалена.\n'
                'Пароль администратора, служебные токены, Панель и ноды не изменялись.\n'
                'Удаление файла не стирает старые копии, резервные копии или записи терминального сеанса.'
            ),
            'delete_busy': 'Удаление отклонено: сейчас выполняется другая операция установщика. Дождитесь её завершения и повторите.',
            'delete_incomplete': 'Удаление отклонено: обнаружена незавершённая операция или восстановление. Сначала завершите восстановление и повторите.',
            'delete_replaced': 'Удаление отклонено: файл памятки был изменён или подменён во время проверки. Файл не удалён.',
            'delete_state_changed': 'Удаление отклонено: конфигурация или служебный доступ изменились. Файл не удалён.',
            'delete_failed': f'Не удалось удалить памятку {NOTE}. Проверьте права каталога или атрибуты файла и повторите.',
            'note_absent': (
                'Памятки с начальными данными нет. Используйте данные из менеджера паролей.\n'
                'Пароль не восстанавливается автоматически, и памятка повторно не создаётся.'
            ),
            'return_prompt': '0) Вернуться в главное меню (или Enter): ',
            'need_root_tty': (
                'Просмотр и удаление памятки доступны только в интерактивном сеансе root на сервере Панели\n'
                'с управляющим терминалом и без перенаправления стандартных потоков.\n'
                'Следующий шаг: откройте личный SSH-терминал от root на сервере Панели и выберите пункт [i] снова.'
            ),
            'refusal': {
                'no_install': (
                    'Панель GoWave на этом сервере ещё не установлена.\n'
                    'Следующий шаг: выберите пункт [2] в главном меню для установки Панели.'
                ),
                'incomplete_install': (
                    'Установка Панели не завершена, поэтому данные для входа и удаление памятки недоступны.\n'
                    'Следующий шаг: завершите установку через пункт [2] или gowave-auto.sh install.'
                ),
                'migration_required': (
                    'Обнаружена старая установка до разделения служебных токенов и памятки.\n'
                    'Просмотр и удаление через [i] отключены и не запускают переход автоматически.\n'
                    'Следующий шаг: выполните gowave-auto.sh recover --panel-access от root на сервере Панели.'
                ),
                'migration_incomplete': (
                    'Переход на раздельные файлы доступа не завершён.\n'
                    'Просмотр и удаление памятки недоступны до подтверждения разделения.\n'
                    'Следующий шаг: выполните gowave-auto.sh recover --panel-access от root на сервере Панели.'
                ),
                'service_unverified': (
                    'Служебный доступ Панели (/var/lib/gowave-auto-nginx/credentials.env) отсутствует или повреждён.\n'
                    'Просмотр и удаление памятки отклонены.\n'
                    'Следующий шаг: восстановите служебный доступ командой gowave-auto.sh recover --panel-access.'
                ),
                'config_invalid': (
                    'Конфигурация Панели (/opt/gowave/.env или state.json) повреждена или имеет небезопасные права.\n'
                    'Следующий шаг: проверьте целостность и права конфигурации установки от root.'
                ),
                'config_url_mismatch': (
                    'Домен в состоянии установки противоречит активной конфигурации Панели.\n'
                    'Следующий шаг: согласуйте домен и конфигурацию Панели перед просмотром данных входа.'
                ),
                'legacy_format': (
                    'Файл /root/gowave-credentials.txt имеет старый смешанный формат и может содержать токены.\n'
                    'Просмотр, ручное чтение и удаление через [i] отклонены; переход не запускался.\n'
                    'Следующий шаг: проверьте состояние разделения командой gowave-auto.sh recover --panel-access.'
                ),
                'note_symlink': (
                    'Файл памятки подменён символической ссылкой. Просмотр и удаление отклонены.\n'
                    'Следующий шаг: проверьте /root/gowave-credentials.txt от root и устраните подмену.'
                ),
                'note_fifo': (
                    'По пути памятки найден именованный канал (FIFO), а не обычный файл. Просмотр и удаление отклонены.\n'
                    'Следующий шаг: проверьте /root/gowave-credentials.txt от root и устраните посторонний объект.'
                ),
                'note_non_regular': (
                    'Путь памятки не является обычным файлом с одной ссылкой. Просмотр и удаление отклонены.\n'
                    'Следующий шаг: проверьте /root/gowave-credentials.txt от root.'
                ),
                'note_bad_owner': (
                    'Владелец файла памятки не root. Просмотр и удаление отклонены.\n'
                    'Следующий шаг: проверьте происхождение и владельца /root/gowave-credentials.txt.'
                ),
                'note_bad_mode': (
                    'Права доступа файла памятки отличаются от 0600. Просмотр и удаление отклонены.\n'
                    'Следующий шаг: проверьте /root/gowave-credentials.txt и восстановите режим 0600, если файл доверенный.'
                ),
                'note_unreadable': (
                    'Файл памятки нечитаем, пуст или имеет неверную кодировку. Просмотр и удаление отклонены.\n'
                    'Следующий шаг: проверьте /root/gowave-credentials.txt от root.'
                ),
                'note_replaced': (
                    'Файл памятки изменился во время проверки. Просмотр и удаление отклонены.\n'
                    'Следующий шаг: убедитесь, что файл не модифицируется другим процессом, и повторите.'
                ),
                'note_control_chars': (
                    'В файле памятки обнаружены управляющие символы или перевод строк CRLF. Просмотр и удаление отклонены.\n'
                    'Следующий шаг: проверьте целостность файла памятки.'
                ),
                'note_bad_header': (
                    'Заголовок или версия файла памятки не распознаны. Просмотр и удаление отклонены.\n'
                    'Следующий шаг: проверьте содержимое файла; для старых установок выполните gowave-auto.sh recover --panel-access.'
                ),
                'note_duplicate_field': (
                    'В файле памятки обнаружены повторяющиеся поля. Просмотр и удаление отклонены.\n'
                    'Следующий шаг: проверьте целостность файла памятки.'
                ),
                'note_empty_field': (
                    'В файле памятки обнаружено пустое обязательное поле. Просмотр и удаление отклонены.\n'
                    'Следующий шаг: проверьте целостность файла памятки.'
                ),
                'note_url_mismatch': (
                    'Адрес в памятке не совпадает с активным адресом входа Панели (доменом и префиксом).\n'
                    'Просмотр и удаление отклонены, адрес API не подменяет страницу входа.\n'
                    'Следующий шаг: сверьте конфигурацию Панели (/opt/gowave/.env) и состояние установки.'
                ),
                'note_corrupt': (
                    'Структура, язык полей или текст файла памятки повреждены. Просмотр и удаление отклонены.\n'
                    'Следующий шаг: проверьте целостность файла памятки; используйте данные из менеджера паролей.'
                ),
            },
        }
    return {
        'title': '=== Panel Login Credentials ===',
        'url': 'Panel URL',
        'username': 'Username',
        'password': 'Initial password',
        'pw_warn': (
            'If you changed the administrator password, this note still holds the initial password;\n'
            'use your new password to sign in. Do not share these credentials.'
        ),
        'steps': (
            'Recommended steps:\n'
            '1. Save the URL, username and current password in a password manager on your device.\n'
            '2. Check that you can sign in to the Panel with the saved credentials.\n'
            '3. Only then delete this note from the server.\n'
            'Deleting the note will not change the password or stop the Panel or Nodes.'
        ),
        'actions': (
            'Actions:\n'
            '  1) Delete the login note from the server\n'
            '  0) Return to the main menu (or press Enter)'
        ),
        'action_prompt': 'Choice [0]: ',
        'invalid_choice': 'Invalid choice. Enter 1, 0, or press Enter.',
        'delete_confirm': (
            f'Path: {NOTE}\n'
            'After deletion, you will no longer be able to view the initial password here.\n'
            'Have you saved your credentials and verified sign-in? Delete the login note? [y/N]: '
        ),
        'yes_answers': ('y', 'yes'),
        'delete_cancelled': 'Deletion cancelled. The login note was kept.',
        'delete_done': (
            f'Login note {NOTE} has been deleted.\n'
            'The administrator password, service tokens, Panel and Nodes were not changed.\n'
            'Deleting this file does not erase earlier copies, backups or terminal session recordings.'
        ),
        'delete_busy': 'Deletion refused: another installer operation currently holds the lock. Wait for it to finish and retry.',
        'delete_incomplete': 'Deletion refused: an unfinished operation or recovery is pending. Complete recovery first and retry.',
        'delete_replaced': 'Deletion refused: the login note was modified or replaced during verification. Nothing was deleted.',
        'delete_state_changed': 'Deletion refused: Panel configuration or service access changed. Nothing was deleted.',
        'delete_failed': f'Failed to delete login note {NOTE}. Check directory permissions or file attributes and retry.',
        'note_absent': (
            'The initial login note is not present. Use the credentials from your password manager.\n'
            'The password is not recovered automatically and the note is not recreated.'
        ),
        'return_prompt': '0) Return to the main menu (or press Enter): ',
        'need_root_tty': (
            'Viewing and deleting the login note requires an interactive root session on the Panel server\n'
            'with a controlling terminal and without redirected standard streams.\n'
            'Next step: open a private root SSH terminal on the Panel server and select [i] again.'
        ),
        'refusal': {
            'no_install': (
                'GoWave Panel is not installed on this server yet.\n'
                'Next step: select option [2] in the main menu to deploy the Panel.'
            ),
            'incomplete_install': (
                'Panel installation is incomplete, so login viewing and note removal are unavailable.\n'
                'Next step: finish installation via option [2] or gowave-auto.sh install.'
            ),
            'migration_required': (
                'A legacy installation before credential separation was detected.\n'
                'Viewing and deletion via [i] are refused and do not start migration automatically.\n'
                'Next step: run gowave-auto.sh recover --panel-access as root on the Panel server.'
            ),
            'migration_incomplete': (
                'Credential separation migration is unfinished.\n'
                'Viewing and deleting the login note are unavailable until separation is confirmed.\n'
                'Next step: run gowave-auto.sh recover --panel-access as root on the Panel server.'
            ),
            'service_unverified': (
                'Panel service access (/var/lib/gowave-auto-nginx/credentials.env) is missing or damaged.\n'
                'Viewing and deleting the login note are refused.\n'
                'Next step: restore service access with gowave-auto.sh recover --panel-access.'
            ),
            'config_invalid': (
                'Panel configuration (/opt/gowave/.env or state.json) is damaged or has unsafe permissions.\n'
                'Next step: inspect installation configuration integrity and permissions as root.'
            ),
            'config_url_mismatch': (
                'The domain in installation state contradicts the active Panel configuration.\n'
                'Next step: reconcile the Panel domain and configuration before viewing login credentials.'
            ),
            'legacy_format': (
                'File /root/gowave-credentials.txt uses a legacy combined format and may contain tokens.\n'
                'Viewing, manual reading and deletion via [i] are refused; migration was not started.\n'
                'Next step: check separation state with gowave-auto.sh recover --panel-access.'
            ),
            'note_symlink': (
                'The login note path was replaced by a symbolic link. Viewing and deletion are refused.\n'
                'Next step: inspect /root/gowave-credentials.txt as root and remove the substitution.'
            ),
            'note_fifo': (
                'A named pipe (FIFO) was found at the login note path instead of a regular file. Viewing and deletion are refused.\n'
                'Next step: inspect /root/gowave-credentials.txt as root and remove the unexpected entry.'
            ),
            'note_non_regular': (
                'The login note path is not a regular file with a single link. Viewing and deletion are refused.\n'
                'Next step: inspect /root/gowave-credentials.txt as root.'
            ),
            'note_bad_owner': (
                'The login note is not owned by root. Viewing and deletion are refused.\n'
                'Next step: verify the origin and ownership of /root/gowave-credentials.txt.'
            ),
            'note_bad_mode': (
                'The login note permissions are not 0600. Viewing and deletion are refused.\n'
                'Next step: inspect /root/gowave-credentials.txt and restore mode 0600 if trusted.'
            ),
            'note_unreadable': (
                'The login note is unreadable, empty or has invalid encoding. Viewing and deletion are refused.\n'
                'Next step: inspect /root/gowave-credentials.txt as root.'
            ),
            'note_replaced': (
                'The login note changed during verification. Viewing and deletion are refused.\n'
                'Next step: ensure no other process is modifying the file and try again.'
            ),
            'note_control_chars': (
                'Control characters or CRLF line endings were found in the login note. Viewing and deletion are refused.\n'
                'Next step: inspect the login note integrity.'
            ),
            'note_bad_header': (
                'The login note header or version is unrecognized. Viewing and deletion are refused.\n'
                'Next step: inspect the file; for legacy installs run gowave-auto.sh recover --panel-access.'
            ),
            'note_duplicate_field': (
                'Duplicate fields were found in the login note. Viewing and deletion are refused.\n'
                'Next step: inspect the login note integrity.'
            ),
            'note_empty_field': (
                'An empty required field was found in the login note. Viewing and deletion are refused.\n'
                'Next step: inspect the login note integrity.'
            ),
            'note_url_mismatch': (
                'The URL in the login note does not match the active Panel login URL (domain and prefix).\n'
                'Viewing and deletion are refused; the API URL is not substituted for the login page.\n'
                'Next step: check /opt/gowave/.env and installation state.'
            ),
            'note_corrupt': (
                'The login note structure, field language or text is damaged. Viewing and deletion are refused.\n'
                'Next step: inspect the note integrity and use the credentials from your password manager.'
            ),
        },
    }


def _wait_return(tty_fd, texts):
    while True:
        _tty_write(tty_fd, '\n' + texts['return_prompt'])
        answer = _tty_readline(tty_fd)
        if answer is None or answer.strip() in ('', '0'):
            return
        _tty_write(tty_fd, texts['invalid_choice'] + '\n')


def menu_view_dialog(state_path, menu_lang, journal_path=''):
    lang = _normalize_menu_lang(menu_lang)
    texts = _dialog_texts(lang)
    tty_fd, is_root = verify_interactive_root_tty()
    if tty_fd is None:
        sys.stderr.write('\n' + texts['need_root_tty'] + '\n')
        sys.stderr.flush()
        return 0
    try:
        if not is_root:
            _tty_write(tty_fd, '\n' + texts['need_root_tty'] + '\n')
            _wait_return(tty_fd, texts)
            return 0

        state = inspect_login_state(state_path)
        status = state['status']
        if status == 'note_absent':
            _tty_write(
                tty_fd,
                f"\n{texts['title']}\n"
                f"{texts['url']}: {state['login_url']}\n\n"
                f"{texts['note_absent']}\n",
            )
            _wait_return(tty_fd, texts)
            return 0

        if status != 'verified':
            reason = texts['refusal'].get(status, texts['refusal']['note_corrupt'])
            _tty_write(tty_fd, f"\n{texts['title']}\n{reason}\n")
            _wait_return(tty_fd, texts)
            return 0

        _tty_write(
            tty_fd,
            f"\n{texts['title']}\n"
            f"{texts['url']}: {state['login_url']}\n"
            f"{texts['username']}: {state['username']}\n"
            f"{texts['password']}: {state['password']}\n\n"
            f"{texts['pw_warn']}\n\n"
            f"{texts['steps']}\n\n"
            f"{texts['actions']}\n",
        )
        while True:
            _tty_write(tty_fd, texts['action_prompt'])
            choice = _tty_readline(tty_fd)
            if choice is None or choice.strip() in ('', '0'):
                return 0
            if choice.strip() == '1':
                _tty_write(tty_fd, '\n' + texts['delete_confirm'])
                confirm = _tty_readline(tty_fd)
                if confirm is None:
                    _tty_write(tty_fd, '\n' + texts['delete_cancelled'] + '\n')
                    return 0
                if confirm.strip().casefold() not in texts['yes_answers']:
                    _tty_write(tty_fd, texts['delete_cancelled'] + '\n')
                    _wait_return(tty_fd, texts)
                    return 0
                outcome = _delete_verified_note(
                    state_path, journal_path, state['login_url'],
                    state['note_lang'], state['username'], state['password'], state['info'],
                )
                outcome_map = {
                    'deleted': texts['delete_done'],
                    'busy': texts['delete_busy'],
                    'incomplete_operation': texts['delete_incomplete'],
                    'replaced': texts['delete_replaced'],
                    'state_changed': texts['delete_state_changed'],
                    'unlink_failed': texts['delete_failed'],
                }
                _tty_write(tty_fd, outcome_map.get(outcome, texts['delete_failed']) + '\n')
                _wait_return(tty_fd, texts)
                return 0
            _tty_write(tty_fd, texts['invalid_choice'] + '\n')
    finally:
        os.close(tty_fd)


def inspect_install_summary(state_path, login_url):
    """Return non-secret note state for install_finish: verified/absent/unverified and username."""
    state = inspect_login_state(state_path)
    if state['status'] == 'verified' and state.get('login_url') == login_url:
        return 'verified', state['username']
    if state['status'] == 'note_absent' and state.get('login_url') == login_url:
        return 'absent', ''
    return 'unverified', ''


if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else ''
    if cmd == 'menu-view' and len(sys.argv) in (4, 5):
        journal = sys.argv[4] if len(sys.argv) == 5 else ''
        raise SystemExit(menu_view_dialog(sys.argv[2], sys.argv[3], journal))
    if cmd == 'inspect-install' and len(sys.argv) == 4:
        status_name, admin_user = inspect_install_summary(sys.argv[2], sys.argv[3])
        sys.stdout.write(f'{status_name}\t{admin_user}\n')
        raise SystemExit(0)
    raise SystemExit(2)
