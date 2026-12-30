"""Привязки наблюдений вне каталога. Не импортируем и не запускаем старые стенды.

check-inventory учитывает файлы, отдельные функции и встроенные программы,
а не обещания. Поэтому у одной записи бывает несколько наблюдений, а у
наблюдения без записи — адрес в исходнике, но не выдуманный CHK или результат.
"""
from __future__ import annotations

import ast
from pathlib import Path

import yaml


_COLD = 'tests/systemd/cold_boot.sh'
_INSTALL = 'tests/systemd/guest/qcold.sh'
_RESTORE = 'tests/systemd/guest/qrestore.sh'
_HOST = 'tests/systemd/qemu_host_checks.py'
_RUNNER = 'tools/test_live_vps.py'
_PAIR = 'controller panel remote-node'
_LOCAL = 'controller panel local-node'
_CLIENT = 'controller panel client'
_TRAFFIC = _PAIR + ' client receiver'


def _symbols(tree: ast.AST, prefix: str = '') -> dict[str, int]:
    locations = {}
    for node in ast.iter_child_nodes(tree):
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            name = prefix + node.name
            locations[name] = node.lineno
            locations.update(_symbols(node, name + '.'))
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    locations[prefix + target.id] = node.lineno
        else:
            locations.update(_symbols(node, prefix))
    return locations


def observations(root: Path) -> list[dict]:
    """Вернуть ожидаемые наблюдения; потерянное место привязки — ошибка генерации."""
    inventory = yaml.safe_load((root / 'tests/cases/check-inventory.yaml').read_text(encoding='utf-8'))
    entries = {}
    for item in inventory['entries']:
        path = item['path']
        if path == _RUNNER or path.startswith(('tools/live_vps/', 'tests/systemd/')):
            key = path, item['location']
            if key in entries:
                raise ValueError(f'{path}:{key[1]}: повторная запись проверки')
            entries[key] = item['id']

    files = {_RUNNER}
    for directory in ('tools/live_vps', 'tests/systemd'):
        files.update(p.relative_to(root).as_posix() for p in (root / directory).rglob('*')
                     if p.suffix in {'.py', '.sh'} and p.name != '__init__.py')
    texts = {p: (root / p).read_text(encoding='utf-8') for p in sorted(files)}
    trees = {p: ast.parse(text, filename=p) for p, text in texts.items() if p.endswith('.py')}
    symbols = {p: _symbols(tree) for p, tree in trees.items()}
    rows = []
    used = set()
    covered = set()
    owners = {}
    role_names = {'controller': 'operator', 'remote-node': 'remote-node-1'}

    def add(module, symbol, journey, step, roles, action, fact, proof, *, legacy='', gap=''):
        path = module if '/' in module else f'tools/live_vps/{module}.py'
        if path not in texts:
            raise ValueError(f'{path}: отсутствует источник наблюдения {step}')
        covered.add(path)
        if path in symbols:
            line = symbols[path].get(symbol)
        else:
            matches = [i for i, text in enumerate(texts[path].splitlines(), 1) if symbol in text]
            line = matches[0] if len(matches) == 1 else None
        if not line:
            raise ValueError(f'{path}:{symbol}: нет однозначной привязки {step}')
        ids = []
        for key, check_id in entries.items():
            filename, loc = key
            if filename != path:
                continue
            scope, _, embedded = loc.partition(':')
            if scope == 'file' or scope == symbol or (scope == 'module' and embedded == symbol):
                used.add(key)
                ids.append(check_id)
        step_id = f'{journey}-{step}'
        source = f'{path}:{line}#{step_id}'
        location = f'{path}:{symbol}'
        owner = owners.setdefault(step_id, location)
        links = [{'id': entries[key], 'location': key[1], 'source': 'tests/cases/check-inventory.yaml#' + entries[key]}
                 for key in entries if entries[key] in ids]
        reasons = ['Нет проверенного результата для этого перехода.']
        if not ids:
            reasons.append('Нет отдельной записи check-inventory для этого места.')
        if gap:
            reasons.append(gap)
        rows.append({
            'source': source, 'id': legacy or (ids[0] if ids else f'{path}:{symbol}'),
            'inventory_ids': ids, 'journey_id': journey, 'step_id': step_id,
            'owner': owner, 'input': action, 'observation': fact,
            'conditions': {'given': conditions, 'environment': 'qemu' if path.startswith('tests/') else 'live-vps'},
            'evidence': [proof], 'gap': ' '.join(reasons),
            'roles': [role_names.get(role, role) for role in roles.split()],
            'transfer': 'reference' if owner != location else transfer,
            'links': {'inventory': links, 'declaration': location},
        })

    # Один и тот же наблюдатель вызывается на двух разных состояниях диска.
    transfer = 'split'
    conditions = 'Отдельный диск и ядро, systemd, архив кандидата, изолированный ACME; первая загрузка.'
    add(_COLD, 'build_rootfs() {', 'cold-boot', 'kernel', 'controller', 'Проверить облачный образ и выделить диск изменений',
        'Образ сверен по SHA-256, основа только для чтения', 'CLOUD_BASE, sha256sum и qemu-img create')
    add(_COLD, 'start_pebble() {', 'cold-boot', 'ca', 'controller', 'Запросить корень выпуска',
        'Доступен корень локального центра сертификации', 'issued-root.crt; не публичное доверие')
    add(_INSTALL, 'gowave-auto.sh install', 'cold-boot', 'install', _LOCAL, 'gowave-auto.sh install',
        'Установка завершается до создания копий', 'Код установки и Installation Complete')
    for kind in ('panel', 'node'):
        add(_INSTALL, f'backup --type {kind}', 'cold-boot', f'backup-{kind}', _LOCAL,
            f'backup --type {kind}', f'Создан архив {kind}', f'Код backup и {kind}.tar.gz')
    add(_COLD, 'run_install_boot() {', 'cold-boot', 'poweroff', _LOCAL, 'Дождаться штатного выключения',
        'Гость завершил установку, сохранил ID загрузки и штатно выключился', 'install.log: QCOLD_INSTALL_OK, install_boot_id; выход процесса QEMU')
    add(_COLD, 'extract_guest_xray() {', 'cold-boot', 'client', _LOCAL + ' client',
        'Скопировать клиент из установленной ноды', 'Клиент взят из установленной ноды', '/opt/gowave-node/rw-core')
    add(_COLD, 'start_echo_fixture() {', 'cold-boot', 'receiver', 'controller receiver',
        'Запросить /diagnostics', 'Получатель доступен до передачи', 'Код curl получателя')
    for phase in ('installed', 'restored'):
        if phase == 'restored':
            conditions = 'После первой холодной загрузки, обе копии доступны; учётная записка сохранена отдельно.'
            for marker, part, fact in (
                ('clean target database is missing', 'db', 'Создана отдельная непустая целевая БД'),
                ('qrestore_require_absent /opt/gowave/.env', 'panel', 'Нет .env, состояния и записки Панели'),
                ('qrestore_require_absent /etc/letsencrypt/live', 'tls', 'Нет выпущенных сертификатов и настроек продления'),
                ('nginx gowave configuration remains', 'nginx', 'Нет конфигурации GoWave в NGINX'),
                ('qrestore_require_absent /opt/gowave-node/.env', 'node', 'Нет .env и геоданных ноды'),
            ):
                add(_RESTORE, marker, 'cold-boot', f'wipe-{part}', _LOCAL, 'Очистить цель восстановления',
                    fact, 'Проверка путей до QRESTORE_WIPED')
            for kind in ('node', 'panel'):
                add(_RESTORE, f'{kind}.tar.gz --type {kind}', 'cold-boot', f'restore-{kind}', _LOCAL,
                    f'restore --type {kind}', f'Восстановление {kind} завершается без ошибки',
                    'Код restore и QRESTORE_OK; записка скопирована отдельно')
        conditions = f'Холодная загрузка того же диска: coldboot-{phase}; внешний клиент, доверие к локальному CA.'
        for anchor, name, fact, proof in (
            ('start_verify_boot() {', 'ready', 'Гость подтверждает новую загрузку, ядро и диск', 'boot_id, uname -r, lsblk SERIAL и QMP query-kvm'),
            ('wait_ssh() {', 'ssh', 'Возможен новый вход по SSH', 'Код ssh_run true'),
            ('wait_services() {', 'units', 'Активны Панель, нода и NGINX', 'systemctl is-active по каждой службе'),
            ('a Panel recovery unit failed', 'recovery', 'Не обнаружен сбой служб восстановления', 'systemctl is-failed для обеих служб'),
            ('wait_data_plane() {', 'ports', 'Открыты TCP/8443 и UDP/443', 'ss -ltn и ss -lun'),
            ('wait_panel_http() {', 'https', 'Доступна проверка здоровья по HTTPS', 'curl --cacert /api/system/health'),
            ('start_tunnel() {', 'tunnel', 'Открылся туннель к Панели', 'Новое соединение с локальным портом'),
            ('cold boot kept' + (' the install' if phase == 'installed' else ' an earlier'), 'boot-id',
             'ID загрузки отличается от всех предыдущих', 'qemu-cold-boot-<ОС>.json: all_boot_ids_distinct'),
        ):
            add(_COLD, anchor, 'cold-boot', f'{phase}-{name}', _LOCAL, 'Запустить выключенный диск', fact, proof)
        for name, fact, proof in (
            ('login', 'Новый вход возвращает HTTP 200 и токен', 'login_status, token_present'),
            ('complete', 'Получены все непустые представления подписки', 'representation_names, payload_digests'),
            ('edge', 'Ответы Панели и HTTPS совпадают побайтно', 'status, edge_status, edge_identical'),
            ('secrets', 'Нет обнаруженных секретов и пропусков сканирования', 'secret_hits, secret_skipped'),
        ):
            add(_HOST, 'subscriptions_command', 'cold-boot', f'{phase}-{name}', _LOCAL + ' client',
                'Войти и получить подписки через туннель и HTTPS', fact, f'{phase}: {proof}')
        for name, fact, proof in (
            ('delivery', 'Каждый профиль Hysteria2 доставляет тело и ID с HTTP 200', 'profile_count, delivered_count'),
            ('receipt', 'Получатель записал все ID запросов', 'missing_request_ids, source_ips'),
        ):
            add(_HOST, 'traffic_command', 'cold-boot', f'{phase}-{name}', _LOCAL + ' client receiver',
                'Передать данные через Xray из гостевой системы', fact, f'{phase}_traffic: {proof}',
                gap='Передача после холодной загрузки требует отдельного подтверждения.')
    add(_COLD, 'same = subs2.get', 'cold-boot', 'preserved', _LOCAL + ' client', 'Сопоставить две выдачи',
        'Байты подписок сохранены после восстановления', 'subscription_bytes_preserved и оба набора дайджестов')

    transfer = 'environment'
    conditions = 'До изменений на выделенной паре серверов; отдельный контроллер и явный допуск оператора.'
    for module, symbol, step, action, fact, proof in (
        ('config', 'load_config', 'config', 'Загрузить настройки', 'Проверены права файла, адреса, домены и режимы', 'Диагностика конфигурации'),
        ('runstate', 'validate_run_id', 'run-id', 'Задать ID запуска', 'Недопустимый ID отвергается', 'Причина отказа до открытия каталога'),
        ('runstate', 'artifact_path', 'directory', 'Открыть каталог запуска', 'Путь ограничен корнем отчётов', 'Проверенный путь'),
        ('preflight', 'check_tool_available', 'binary', 'Найти инструмент', 'Исполняемый файл доступен на контроллере', 'Имя и наличие инструмента'),
        ('preflight', 'check_control_machine_tools', 'tools', 'Проверить инструменты контроллера', 'Проверены наличие и закреплённые версии', 'Результаты по инструментам'),
        ('versions', 'output_matches_expected_version', 'version', 'Сравнить вывод версии', 'Совпадает полный номер версии', 'Ожидаемая и обнаруженная версии'),
        ('tls', 'build_runtime_ca_bundle', 'trust', 'Выбрать доверенные CA', 'Источник доверия соответствует режиму ACME', 'Режим и состав цепочки доверия'),
        ('tls', 'verify_staging_roots', 'legacy-ca', 'Только прежний режим staging', 'Проверены закреплённые корни; не боевой выпуск', 'Отпечатки проверенных корней'),
        ('ssh', 'assert_no_secrets_in_argv', 'argv', 'Сформировать SSH-команду', 'Запрещённые аргументы не передаются', 'Отказ до старта процесса без значений секретов'),
        ('preflight', 'LocalLock.acquire', 'local-lock', 'Занять цель на контроллере', 'Исключён второй локальный владелец', 'Результат захвата блокировки'),
        ('runstate', 'resume_gate', 'resume', 'Продолжить прежний запуск', 'Проверена совместимость сохранённого состояния', 'Причина допуска или отказа resume'),
    ):
        add(module, symbol, 'admission', step, 'controller', action, fact, proof)
    for role in ('panel', 'remote-node'):
        for symbol, step, fact, proof in (
            ('check_private_key_file', 'key', 'Обычный файл ключа с безопасными правами и владельцем', 'Метаданные без ключа'),
            ('check_ssh_trust', 'pin', 'Адрес сервера и порт закреплены в безопасном known_hosts', 'Результат проверки привязки'),
            ('collect_remote_baseline', 'baseline', 'Получено исходное состояние сервера', 'Манифест до установки'),
            ('check_disposable_gate', 'paths', 'Нет прежних каталогов GoWave', 'existing_gowave_dirs'),
            ('check_disposable_gate', 'services', 'Нет работающих служб GoWave', 'running_services'),
            ('check_disposable_gate', 'ports', 'Порты свободны, доступен ss или netstat', 'listening_ports, listener_tool'),
            ('check_disposable_gate', 'capture', 'Установлены tcpdump и timeout', 'required_tools'),
        ):
            add('preflight', symbol, 'admission', f'{role}-{step}', f'controller {role}',
                f'Проверить доступ и исходное состояние: {role}', fact, proof)
    for module, symbol, step, action, fact, proof in (
        ('operator', '_bootstrap_one', 'temporary-access', 'Открыть временный доступ', 'Установлен помеченный ключ с ограниченным сроком', 'Отпечаток и срок доступа'),
        ('preflight', 'LOCK_HOLDER_SCRIPT', 'lease', 'Удерживать блокировку на сервере', 'Блокировка принадлежит текущему запуску', 'ID и PID владельца без токена'),
        ('preflight', 'RemotePairLock.acquire', 'acquire', 'Занять пару', 'Захвачены обе цели', 'Ответы обоих держателей'),
        ('preflight', 'RemotePairLock.check_alive', 'holders', 'Проверить держателей', 'Живы обе SSH-сессии', 'Статусы процессов'),
        ('runstate', 'LockHolder.check_alive', 'holders', 'Проверить держателей', 'Контракт живой пары, не отдельное измерение', 'Реализация RemotePairLock.check_alive'),
        ('runstate', 'pair_lock_gate', 'phase-lock', 'Начать изменяющую фазу', 'При потере пары изменение не разрешено', 'Причина запрета фазы'),
        ('dns', 'verify_domain_dns', 'dns', 'Запросить записи доменов', 'Адреса A и включённых AAAA соответствуют целям', 'Ответы настроенных резолверов'),
        ('dns', 'verify_domain_no_aaaa', 'no-ipv6', 'Запросить AAAA без IPv6', 'Отсутствуют лишние AAAA', 'Ответы по каждому домену'),
        (_RUNNER, 'evaluate_preflight_eligibility', 'eligibility', 'Запросить допуск', 'Факты обеих целей и DNS учтены до установки', 'results.preflight'),
        ('runstate', 'baseline_drift', 'drift', 'Повторно прочитать обе цели', 'Существенные факты не изменились после допуска', 'Различия манифестов'),
    ):
        add(module, symbol, 'admission', step, _PAIR, action, fact, proof)

    transfer = 'split'
    conditions = 'Чистая установка выбранного режима на допущенной цели; закреплённые версии, действующая блокировка.'
    for mode, roles, symbol in (('aio', _LOCAL, 'install_panel'), ('panel-only', 'controller panel', '_verify_panel_only_panel')):
        for location, name, fact, proof in (
            (symbol, 'services', 'Активны службы выбранного режима', 'systemctl is-active'),
            (symbol, 'listeners', 'Порты Панели и ноды соответствуют режиму', 'Список TCP-сокетов'),
            (symbol, 'health', 'Команда здоровья возвращает HEALTHY', 'Код и ответ gowave-auto.sh health'),
            (symbol, 'version', 'Версия Панели совпадает с заданной', 'panel_version_output'),
            ('panel_policy_command', 'policy', 'Проверены защита службы, права БД и отсутствие лишнего drop-in', 'panel_policy'),
            ('verify_panel_files', 'access', 'Вход администратора и обе пары токенов согласованы с API', 'Код локальной проверки записей API'),
            ('verify_panel_files', 'separation', 'Служебные токены и пароль хранятся раздельно', 'Проверка записки и служебного файла без значений'),
        ):
            add('deployment', location, f'install-{mode}', name, roles, f'gowave-auto.sh install ({mode})', fact, proof)
    for name, fact, proof in (
        ('unit', 'Нет установленной службы ноды', 'systemctl list-unit-files'),
        ('process', 'Нет Xray и rw-core', 'ps -eo comm='),
        ('state', 'Режим panel-only, пустой список нод и нет локальных полей', 'state.json'),
        ('cover', 'Сайт прикрытия отдаёт HTML', 'cover.http_status, cover.is_cover'),
        ('certificates', 'Проверен состав выпущенных сертификатов', 'certificate_lineages'),
    ):
        add('deployment', '_verify_panel_only_panel', 'install-panel-only', name, 'controller panel',
            'Установить только Панель до добавления ноды', fact, proof)
    for component in ('node', 'xray_server'):
        add('deployment', 'install_panel', 'install-aio', component.replace('_', '-'), _LOCAL,
            'Установить Панель с локальной нодой', f'Совпадает версия {component}', f'{component}_version_output')
    conditions = 'После установки Панели; отдельная цель ноды, разрешённое добавление через SSH, блокировки обоих серверов.'
    for name, fact, proof in (
        ('length', 'Виден маркер после 32 байт', 'Вывод strace с вычисленным пределом'),
        ('control', 'При -s32 маркер скрыт', 'Контроль усечения'),
        ('array', 'Последний из 128 аргументов виден', 'Маркер конца массива argv'),
    ):
        add('deployment', 'run_panel_acceptance_fixtures', 'node-add', name, 'controller panel', 'Проверить полноту strace', fact, proof)
    for name, fact, proof in (
        ('dispatch', 'Команда добавления завершена', 'dispatch_exit_code'),
        ('secrets', 'Полный захват argv не содержит секрета', 'observer без исходной трассы'),
        ('registered', 'Панель хранит node-1 и squadUuid', 'state.json на Панели'),
        ('services', 'Активны нода и NGINX', 'systemctl is-active на ноде'),
        ('nginx', 'Настройки NGINX проходят проверку', 'nginx -t на ноде'),
        ('hook', 'Обработчик продления исполним', 'Код test -x'),
        ('cover', 'Установлен index.html сайта прикрытия', 'Путь и наличие файла'),
        ('version', 'Совпадает версия ноды', 'Вывод gowave-node version'),
        ('core', 'Совпадает версия управляемого Xray', 'Вывод rw-core version'),
    ):
        add('deployment', 'deploy_node', 'node-add', name, _PAIR, 'Добавить node-1 с Панели', fact, proof)

    conditions = 'После успешной установки и добавления ноды; доступ к API и независимая внешняя точка наблюдения.'
    add('panel_api', 'E2EPanelClient.poll_node_ready', 'node-control', 'ready', _PAIR,
        'Опросить API Панели', 'Нода подключена и Xray запущен', 'isConnected и состояние Xray')
    add('mtls', 'verify_node_mtls', 'node-control', 'mtls', _PAIR, 'Обратиться с Панели к ноде',
        'Состояние mTLS отличено от чтения с авторизацией', 'Вердикт проверяющей программы и ответ API')
    for key, fact in (
        ('untrusted_client_rejected', 'Недоверенный клиент отвергнут'), ('absent_client_rejected', 'Клиент без сертификата отвергнут'),
        ('mismatched_crypto_failed', 'Несовместимые ключ и сертификат отвергнуты'), ('untrusted_ca_rejected', 'Чужой CA не подтверждает сервер'),
        ('wrong_sni_observation', 'Записан отказ TLS либо фактический HTTP-ответ на неверный SNI'),
    ):
        add('mtls', 'run_mtls_negative_tests', 'node-control', key.replace('_', '-'), _PAIR,
            'Выполнить отрицательные пробы mTLS', fact, f'verify.mtls_negative.{key}')
    for role, name, fact, proof in (
        ('panel', 'absent', 'В Panel-only нет слушателя', 'listener_absent'),
        ('panel', 'local', 'Локальная нода доступна через loopback', 'loopback_accessible'),
        ('panel', 'bind', 'Есть локальная привязка или явный запрет порта', 'local_only_bind, explicit_port_3002_deny'),
        ('node', 'positive', 'Панель соединяется с нодой', 'positive_control_ok'),
        ('node', 'source', 'Адрес контроллера отличен от адреса Панели', 'panel_public_ip, control_machine_ip'),
        ('node', 'policy', 'Разрешена Панель, нет общего разрешения', 'node_allow_list_evidence, broad_allow_rule'),
    ):
        add('firewall', f'verify_{role}_firewall', 'node-control', f'{role}-{name}', _PAIR + ' untrusted-client',
            f'Проверить TCP/3002 на {role}', fact, proof)
    for role in ('panel', 'node'):
        for family in ('IPv4', 'IPv6'):
            add('firewall', f'verify_{role}_firewall', 'node-control', f'{role}-{family.lower()}', _PAIR + ' untrusted-client',
                f'Внешнее соединение с {role} по {family}, если включён', 'TCP/3002 недоступен постороннему', f'Результат пробы {family}')
        add('nginx', 'verify_nginx_config_syntax', 'edge', role, _PAIR, f'nginx -t на {role}',
            'Синтаксис и итог проверки успешны', f'verify.nginx_{role}')
    for symbol, name, fact, proof in (
        ('verify_panel_https', 'api', 'Доверенный HTTPS /api/nodes отвечает 200 или 401', 'HTTP-код'),
        ('verify_reality_cover_fallback', 'html', 'Без реквизитов REALITY возвращается HTML с HTTP 200', 'HTTP-код и тип тела'),
        ('verify_reality_cover_fallback', 'isolation', 'Ответ сайта прикрытия не содержит признаков API', 'Проверка тела ответа'),
    ):
        add('nginx', symbol, 'edge', name, _CLIENT, 'Подключиться к Панели на 443 с заданным SNI', fact, proof,
            gap='Прежний контроллер учитывает вердикт, но не сохраняет отдельный ответ в results.verify.')
    for key, agent, code in (('absent', 'без заголовка', 403), ('blank', 'пустой', 403), ('xray', 'v2rayNG', 200), ('mihomo', 'clash.meta', 200)):
        add('subscriptions', 'verify_user_agent_policy', 'subscriptions', f'ua-{key}', _CLIENT,
            f'Получить подписку: User-Agent {agent}', f'Ожидается HTTP {code}', f'user_agent_policy.{key}_code')
    add('subscriptions', 'get_default_user_short_uuid', 'subscriptions', 'user', _CLIENT, 'Найти default-user',
        'Пользователь имеет идентификатор подписки', 'Наличие shortUuid без его значения')
    for client in ('xray', 'mihomo'):
        symbol = f'fetch_and_validate_{client}_subscription'
        for name, fact, proof in (
            ('format', 'Документ разбирается в клиентском формате', 'Структура выданного документа'),
            ('cache', 'Кеширование запрещено', 'Cache-Control: no-store'),
            ('count', 'Число точек соответствует режиму, наборам и Vision', 'Ожидаемое и фактическое количество'),
            ('fingerprint', 'Отпечаток клиента соответствует транспорту', 'Параметры REALITY, TLS и Hysteria2'),
            ('cli', 'Клиент принял конфигурацию; отсутствие клиента не считается проверкой', 'Факт запуска и код клиента'),
        ):
            add('subscriptions', symbol, 'subscriptions', f'{client}-{name}', _CLIENT, f'Получить подписку {client}', fact, proof)
    for name, fact, proof in (('rules', 'Заданы правила маршрутизации', 'rules'), ('hybrid', 'REALITY объявляет гибридный обмен', 'Параметры REALITY'),
                              ('endpoint', 'Записаны фактические параметры прокси', 'Порт и ALPN')):
        add('subscriptions', 'fetch_and_validate_mihomo_subscription', 'subscriptions', f'mihomo-{name}', _CLIENT, 'Получить YAML Mihomo', fact, proof)

    conditions = 'До установки и перед трафиком; фактические UDP-порты и TCP-контроль на каждой применимой цели.'
    for symbol, name, fact, proof in (
        ('probe_udp_paths', 'baseline', 'До установки измерен путь UDP/443', 'preflight.udp_path'),
        ('probe_udp_paths', 'traffic', 'Повторная проба проведена по портам подписок', 'traffic.udp_path'),
        ('evaluate_path', 'arrival', 'Доставка отделена от блокировки и отсутствия измерения', 'Числа отправленных и принятых датаграмм'),
        ('evaluate_path', 'source', 'Установлен прямой путь, посредник или неопределённость', 'Источник UDP и контрольного TCP'),
        ('PathVerdict.case_reason', 'reason', 'Указана причина отсутствия измерения', 'Причина по цели и порту'),
        ('compare_path_measurements', 'drift', 'Изменение пути между фазами явно отражено', 'Сопоставление двух измерений'),
    ):
        add('pathprobe', symbol, 'network-path', name, _PAIR + ' client', 'Сопоставить UDP-пробу с TCP-контролем', fact, proof)
    conditions = 'Включена проверка трафика; профили текущей подписки, одновременный захват на обеих целях и независимый получатель.'
    add(_RUNNER, 'fetch_v2ray_json_outbounds', 'traffic', 'profiles', _CLIENT, 'Повторно получить v2ray-json',
        'Извлечены исходящие профили либо записана ошибка получения', 'traffic.xray_subscription и состав профилей')
    add('traffic', 'case_transport', 'traffic', 'transport', _TRAFFIC, 'Разобрать точку подписки', 'Выбраны транспорт и порт захвата', 'Протокол и порт назначения')
    add('traffic', 'get_remote_egress_ip', 'traffic', 'reference', _TRAFFIC, 'При отсутствии заданного выхода опросить сервер',
        'Определён адрес выхода для сравнения', 'Адрес из независимого запроса с цели')
    for client, symbol in (('xray', 'run_xray_endpoint_test'), ('mihomo', 'run_mihomo_traffic_suite')):
        for name, fact, proof in (
            ('ingress', 'Видны входящие пакеты на выбранной цели', 'target_packets, target_ingress_ok'),
            ('offload', 'На другой цели отсутствуют пакеты этой передачи', 'offload_packets, offload_ok'),
            ('attribution', 'Источник пакетов подтверждён, недостаток захвата не считается успехом', 'evidence_method, attribution_error'),
            ('egress', 'Получатель наблюдает назначенный адрес выхода', 'egress_matches и фактический выход'),
        ):
            add('traffic', symbol, 'traffic', f'{client}-{name}', _TRAFFIC, f'Запустить {client} для каждой точки', fact, f'{client}_results: {proof}')
    add('traffic', 'evaluate_traffic_suite_status.case_evidence_status', 'traffic', 'facts', _TRAFFIC, 'Сверить факты каждой передачи',
        'Вердикт без подтверждённых счётчиков и выхода не принимается', 'Счётчики tcpdump, метод, совпадение выхода')
    add('traffic', 'evaluate_traffic_suite_status', 'traffic', 'coverage', _TRAFFIC, 'Сверить состав обоих клиентов',
        'По каждому клиенту есть ожидаемое число измерений', 'expected_case_count и оба списка результатов')

    conditions = 'Включён TEST_NEGATIVE_SUITE, выполнены предпосылки сценария; пропуск или нарушение допуска не доказывают отказ продукта.'
    negative = {node.name[8:10]: node for node in trees['tools/live_vps/negative.py'].body
                if isinstance(node, ast.FunctionDef) and node.name.startswith('run_neg_')}
    cases = {
        '01': ('controller', 'Не закрепить ключ SSH', 'Доверие отклонено'),
        '02': ('controller', 'Подключиться к недоступному порту SSH', 'Соединение не установлено'),
        '03': ('controller', 'Ожидать неверный адрес DNS', 'Несовпадение обнаружено резолверами'),
        '04': ('controller', 'Потребовать отсутствующую AAAA', 'Для разрешимого имени выявлено отсутствие IPv6'),
        '05': ('controller panel', 'Указать недопустимый каталог ACME', 'Ненулевой код сопровождается отказом именно ACME'),
        '06': ('controller panel', 'Внести ошибку в отдельную конфигурацию NGINX', 'nginx -t отвергает конфигурацию'),
        '07': (_PAIR, 'Остановить подключённую ноду', 'Панель наблюдает отключение'),
        '08': (_PAIR, 'Запустить остановленную ноду', 'Панель наблюдает повторное подключение'),
        '09': (_CLIENT, 'Запросить подписку без User-Agent', 'Ожидается HTTP 403'),
        '10': (_PAIR, 'Предъявить недоверенный сертификат', 'Недоверенный клиент отвергнут'),
        '11': ('controller panel', 'Восстановить архив с испорченным заголовком', 'Архив отвергнут проверкой, а не блокировкой'),
        '12': ('controller panel', 'Восстановить архив с верными суммами и повреждённой SQLite', 'Архив отвергнут проверкой целостности'),
        '13': (_PAIR, 'Прервать добавление ноды', 'Прерывание подтверждено и журнал не достиг COMMITTED'),
        '14': (_PAIR, 'Повторить имя ноды с другим адресом', 'Получен явный отказ из-за дубликата'),
        '15': (_CLIENT, 'Передать недействительный JWT', 'Защищённый API отвечает HTTP 401'),
    }
    if negative.keys() != cases.keys():
        raise ValueError(f'tools/live_vps/negative.py: несогласованные сценарии {sorted(negative.keys() ^ cases.keys())}')
    for number, (roles, action, fact) in cases.items():
        node = negative[number]
        legacy = f'NEG-{number}'
        if not any(isinstance(n, ast.Constant) and n.value == legacy for n in ast.walk(node)):
            raise ValueError(f'tools/live_vps/negative.py:{node.lineno}: нет {legacy}')
        journey, step = {'09': ('subscriptions', 'ua-absent'), '10': ('node-control', 'untrusted-client-rejected')}.get(
            number, ('negative', f'neg-{number}'))
        facts = [('', fact, 'status, message')]
        if number == '06':
            facts.append(('-cleanup', 'После удаления временной конфигурации синтаксис верен', 'cleanup_ok и повторный nginx -t'))
        if number in ('11', '12'):
            facts.extend([('-db', 'База не изменилась', 'live_data_unchanged'), ('-service', 'Служба активна до и после', 'service_kept_active'),
                          ('-journal', 'Журнал не изменился', 'journal_untouched')])
        if number == '13':
            facts.extend([('-lock', 'Держатель блокировки не сменился', 'lock_kept_by_the_run'), ('-state', 'Состояние восстановлено', 'state_restored'),
                          ('-rollback', 'Сопоставлены код отката и состояние журнала', 'api_rollback, rollback_journal_state')])
        if number == '14':
            facts.extend([('-pin', 'Временная привязка SSH удалена', 'known_hosts_restored'), ('-state', 'Состояние не изменилось', 'state_unchanged'),
                          ('-api', 'Идентификаторы объектов API не изменились', 'api_ids_unchanged')])
        for suffix, observation, evidence in facts:
            add('negative', node.name, journey, step + suffix, roles, action, observation, f'{legacy}: {evidence}', legacy=legacy)
    add('negative', 'run_negative_suite', 'negative', 'coverage', _PAIR, 'Свести сценарии отказов',
        'Неполнота и пропуски отделены от подтверждённых отказов', 'Счётчики сценариев и причины пропусков')

    conditions = 'Включены каскады; каждое выбранное размещение входа и выхода, отдельный пользователь и разрешение на остановку ноды.'
    cascade = trees['tools/live_vps/cascade.py']
    transports = next(ast.literal_eval(n.value) for n in cascade.body if isinstance(n, ast.Assign)
                      and any(isinstance(t, ast.Name) and t.id == 'CASCADE_TRANSPORTS' for t in n.targets))
    for client in ('xray', 'mihomo'):
        for transport in transports:
            for name, fact, proof in (
                ('entry', 'Видны входящие пакеты клиента на входной ноде', 'Захват входа на 443'),
                ('trunk', 'На выходной ноде видна магистраль от входной', 'Источник TCP/443'),
                ('exit', 'Получатель видит адрес выходной ноды', 'Ожидаемый и наблюдаемый выход'),
            ):
                add('cascade', '_live_probe_one', 'cascade', f'{client}-{transport.lower()}-{name}', _TRAFFIC,
                    f'Передать данные через {client} и {transport}', fact, proof + ' по размещению и клиенту',
                    gap='Сводный transports_verified не заменяет исходный захват.')
        for name, fact in (('entry', 'Вход видит QUIC'), ('exit', 'Метка видна на выходе'), ('leak', 'Метка не вышла напрямую со входа')):
            add('cascade', '_probe_live_hy2_udp443', 'cascade', f'{client}-udp-{name}', _TRAFFIC,
                f'Передать метку по UDP/443 через {client}', fact, 'udp443_observations')
    for name, action, fact, proof in (
        ('placement', 'Добавить каскад', 'Определены ноды и группа клиентов', 'placements_verified и состояние каскада'),
        ('reapply', 'Повторно применить после добавления пользователя', 'Ноды готовы и подписки доступны', 'Код reapply и записи API'),
        ('direct', 'Передать прямую часть объёма', 'Одна прямая передача не исчерпывает квоту', 'Статус до каскадной передачи'),
        ('usage', 'Сложить прямую и каскадную передачу', 'Учтён объём без двойного списания', 'quota_result и изменение счётчика'),
        ('limit', 'Достичь общей квоты', 'Пользователь переходит в LIMITED', 'Статус пользователя API'),
        ('fresh', 'Открыть новые соединения после LIMITED', 'Прямой и каскадный доступ закрыты', 'quota_result по обоим путям'),
        ('quic', 'Сравнить открытую сессию QUIC до и после лимита', 'Зафиксировано поведение прежней сессии', 'open_quic_observation'),
        ('outage', 'Остановить выходную ноду', 'Нет обхода через DIRECT', 'outage_fail_closed'),
        ('cleanup', 'Удалить каскад и временных пользователей', 'Отражены ошибки отката', 'rollback_clean и диагностика'),
    ):
        add('cascade', 'run_live_cascade_suite', 'cascade', name, _TRAFFIC, action, fact, proof)

    transfer = 'environment'
    conditions = 'Завершение запуска или аварийный выход; политика оператора и только ресурсы этого запуска.'
    for module, symbol, name, action, fact, proof in (
        ('reporting', 'collect_diagnostics', 'diagnostics', 'Снять диагностику', 'Собраны сведения с обеих целей', 'Обезличенные диагностические файлы'),
        ('teardown', 'read_package_changes', 'packages', 'PRESERVE: прочитать изменения пакетов', 'Нет сведений не означает отсутствие изменений', 'Перечень пакетов или причина недоступности'),
        ('teardown', 'validate_restore_hook', 'hook', 'RESTORE_SNAPSHOT: проверить программу', 'Путь, права и SHA-256 соответствуют допуску', 'Результат проверки до вызова'),
        ('teardown', 'execute_teardown', 'snapshots', 'Запросить восстановление снимков', 'Проверены схема, ответ и ID снимка каждого сервера', 'Ответ обработчика и код выхода'),
        ('teardown', 'compare_captured_baseline', 'baseline', 'Снова подключиться к серверам', 'Сравнены исходные и конечные манифесты', 'Различия по целям; частичное сравнение не доказывает полное восстановление'),
        ('operator', '_remote_cleanup_script', 'expiry', 'Завершить срок доступа', 'Удаляется только помеченный ключ', 'Метка временного доступа и код удаления'),
        ('operator', '_cleanup_access', 'revoke', 'Отозвать временный доступ', 'Результат очистки известен по каждой цели', 'Отчёт оператора об отзыве доступа'),
    ):
        add(module, symbol, 'cleanup', name, _PAIR, action, fact, proof)
    transfer = 'preserve'
    conditions = 'Контроллер формирует совместимый отчёт из фактических записей фаз, включая незавершённые.'
    for module, symbol, name, fact, proof in (
        (_RUNNER, 'prerequisite_exit_status', 'prerequisite', 'Код выхода различает отказ и неполноту предпосылки', 'Код процесса и состояние предыдущей фазы'),
        (_RUNNER, 'case_message', 'reason', 'Сохранена причина вердикта', 'Текст случая в отчёте'),
        (_RUNNER, 'build_test_cases_from_state', 'cases', 'В отчёт попадают результаты фаз и отдельных случаев', 'Состав JUnit'),
        (_RUNNER, 'main', 'final', 'Сбой очистки учитывается в конечном состоянии', 'Код процесса и статус запуска'),
        ('advisories', 'acme_advisory', 'trust', 'Указаны ограничения режима ACME', 'Предупреждение оператора'),
        ('advisories', 'path_advisory', 'path', 'Видны ограничения сетевого пути', 'Предупреждение по измерениям пути'),
        ('redaction', 'write_redacted_text', 'redaction', 'Зарегистрированные секреты удалены перед записью', 'Обезличенные файлы и права доступа'),
        ('reporting', 'write_result_json', 'json', 'Сохранены измерения фаз', 'result.json'),
        ('reporting', 'write_junit_report', 'junit', 'Отдельно отражены ошибки и пропуски', 'JUnit XML'),
        ('reporting', 'write_summary_txt', 'summary', 'Сводка различает неизмеренные случаи', 'summary.txt'),
    ):
        add(module, symbol, 'reporting', name, 'controller', 'Сформировать итог запуска', fact, proof)
    missing = [f'{p}:{loc}' for p, loc in sorted(entries.keys() - used)] + sorted(files - covered)
    if missing:
        raise ValueError('Не указаны наблюдения для: ' + ', '.join(missing))
    return rows
