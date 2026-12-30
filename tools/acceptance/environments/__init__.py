"""Подключение реализованных действий без подмены среды."""


def actions(environment):
    if environment == 'podman':
        from .podman import install, preflight
        return preflight, {'aio/install': install}
    return None, {}
