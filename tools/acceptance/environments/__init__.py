"""Подключение реализованных действий без подмены среды."""


def actions(environment, keys):
    supported = {'aio/install', 'panel/install', 'empty-panel/po-host', 'empty-panel/po-api',
                 'installation/mn-env-contract', 'installation/aio-install-wizard', 'installation/po-install-wizard',
                 'installation/mn-partial-success', 'installation/mn-wizard-flow'}
    supported.update({'local-proven/sub-compat', 'local-proven/aio-revoke', 'node-one/mn-revoke',
                      'local-proven/sub-served', 'local-proven/sub-b64', 'node-one/sub-served', 'node-one/sub-b64'})
    supported.update({'local/traffic', 'local-proven/sub-ua-absent', 'local-proven/sub-ua-blank',
                      'local-proven/sub-edge', 'local-proven/sub-edge-bad', 'empty-panel/mn-add-node-refused'})
    supported.update({'empty-panel/po-unreachable', 'panel/first', 'panel/second', 'panel/third',
                      'installation/po-cascade-auto', 'installation/po-cascade-shared',
                      'panel-one/po-squad', 'panel-one/po-squad-refused',
                      'node-management/add-first', 'node-management/add-second',
                      'node-two/mn-dup-add', 'node-two/mn-add-node-refused', 'node-two/mn-sshkey',
                      'node-two/outage', 'node-two/remove-and-return'})
    from .cascades import supported_keys as cascade_keys
    supported.update(cascade_keys())
    supported.update(f'node-two/mtls-{index:02d}' for index in range(1, 9))
    supported.update(f'subscriptions/pack-{pack}' for pack in (2, 3, 4))
    supported.update(key for key in keys if key.startswith('protocols/'))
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
