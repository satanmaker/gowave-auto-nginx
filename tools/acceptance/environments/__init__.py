"""Подключение реализованных действий без подмены среды."""


def actions(environment):
    if environment == 'podman':
        from .podman import install, preflight
        from .podman_pair import execute
        pair = ('aio/install', 'pilot/register')
        return preflight, {'aio/install': install, pair: execute, (*pair, 'pilot/remote-exit'): execute}
    if environment == 'qemu':
        from .qemu import preflight
        from .qemu_pair import execute
        pair = ('aio/install', 'pilot/register')
        return preflight, {pair: execute, (*pair, 'pilot/remote-exit'): execute}
    return None, {}
