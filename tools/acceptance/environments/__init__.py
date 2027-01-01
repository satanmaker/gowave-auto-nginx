"""Подключение реализованных действий без подмены среды."""


def actions(environment, keys):
    supported = {'aio/install', 'panel/install', 'empty-panel/po-host', 'empty-panel/po-api',
                 'installation/mn-env-contract', 'installation/aio-install-wizard', 'installation/po-install-wizard',
                 'installation/mn-partial-success', 'installation/mn-wizard-flow'}
    supported.update({'panel/first', 'panel-one/po-squad', 'panel-one/po-squad-refused'})
    if environment == 'podman':
        from .podman import preflight
        from .podman_pair import execute
    elif environment == 'qemu':
        from .qemu import preflight
        from .qemu_pair import execute
    else:
        return None, {}
    pair = ('aio/install', 'pilot/register')
    handlers = {pair: execute, (*pair, 'pilot/remote-exit'): execute}
    if keys and set(keys) <= supported:
        from .installation import execute as installation
        handlers[keys] = installation
    return preflight, handlers
