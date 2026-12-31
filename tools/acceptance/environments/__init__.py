"""Подключение реализованных действий без подмены среды."""


def actions(environment, keys):
    supported = {'aio/install', 'panel/install', 'empty-panel/po-host', 'empty-panel/po-api',
                 'installation/mn-env-contract', 'installation/aio-install-wizard', 'installation/po-install-wizard'}
    if environment == 'podman':
        from .podman import install, preflight
        from .podman_pair import execute
        supported.update(('installation/aio-install-wizard', 'installation/po-install-wizard',
                          'installation/mn-partial-success', 'installation/mn-wizard-flow'))
    elif environment == 'qemu':
        from .qemu import preflight
        from .qemu_pair import execute
    else:
        return None, {}
    pair = ('aio/install', 'pilot/register')
    handlers = {pair: execute, (*pair, 'pilot/remote-exit'): execute}
    if environment == 'podman' and keys == ('aio/install',):
        handlers['aio/install'] = install
    elif keys and set(keys) <= supported:
        from .installation import execute as installation
        handlers[keys] = installation
    return preflight, handlers
