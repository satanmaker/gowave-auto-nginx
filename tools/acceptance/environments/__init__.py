"""Подключение реализованных действий без подмены среды."""


def actions(environment):
    if environment == 'podman':
        from .podman import install, preflight
        from .podman_pair import execute
        pair = ('aio/install', 'pilot/register')
        from .installation import execute as installation
        return preflight, {'aio/install': install, pair: execute, (*pair, 'pilot/remote-exit'): execute,
                           ('installation/aio-install-wizard',): installation,
                           ('installation/po-install-wizard',): installation,
                           ('installation/mn-partial-success',): installation,
                           ('installation/mn-wizard-flow',): installation,
                           ('installation/mn-env-contract',): installation,
                           ('installation/po-install-wizard', 'installation/mn-partial-success'): installation,
                           ('aio/install', 'panel/install', 'empty-panel/po-host', 'empty-panel/po-api'): installation}
    if environment == 'qemu':
        from .qemu import preflight
        from .qemu_pair import execute
        pair = ('aio/install', 'pilot/register')
        from .installation import execute as installation
        return preflight, {pair: execute, (*pair, 'pilot/remote-exit'): execute,
                           ('installation/mn-env-contract',): installation,
                           ('aio/install', 'panel/install', 'empty-panel/po-host', 'empty-panel/po-api'): installation}
    return None, {}
