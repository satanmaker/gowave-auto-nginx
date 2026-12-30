import json
import math
import subprocess

from .events import Decision, Event


def policy_for(root):
    policy = json.loads((root / '.agents/hooks/policy.json').read_text())
    for key in ('minDiskFreeGiB', 'warnPodmanFreeGiB', 'minMemAvailableGiB', 'warnSwapFreeMiB', 'maxPodmanRootRunners'):
        value = policy[key]
        if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
            raise ValueError('Некорректный порог политики')
    if type(policy['maxPodmanRootRunners']) is not int or policy['warnPodmanFreeGiB'] < policy['minDiskFreeGiB']:
        raise ValueError('Несогласованные пороги политики')
    return policy


def dispatch(event: Event) -> Decision:
    if event.kind == 'start':
        from .resources import start
        return start(event, policy_for(event.root))
    if event.kind == 'before_command':
        from .policy import before
        try:
            return before(event, policy_for(event.root))
        except (OSError, ValueError, KeyError, TypeError, OverflowError, subprocess.TimeoutExpired):
            return Decision('deny', 'Не удалось проверить политику, состояние или ресурсы')
    if event.kind == 'after_write':
        from .validation import after
        return after(event)
    if event.kind == 'before_finish':
        from .cleanup import stop
        return stop(event)
    raise ValueError('Неизвестное событие')
