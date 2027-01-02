from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal


Kind = Literal['start', 'before_command', 'after_write', 'before_finish']
Action = Literal['pass', 'confirm', 'deny', 'notify', 'hold']


@dataclass(frozen=True)
class Decision:
    action: Action
    reason: str = ''

    def as_dict(self):
        data = {'version': 1, 'action': self.action}
        if self.action != 'pass':
            if not self.reason.strip():
                raise ValueError('Не указана причина')
            data['reason'] = self.reason
        return data


@dataclass(frozen=True, kw_only=True)
class Event:
    kind: Kind
    root: Path
    directory: Path
    client: str
    session: str
    resume: bool = False
    command: str = field(default='', repr=False)
    can_confirm: bool = False
    path: Path | None = None
    replacement: str | None = field(default=None, repr=False)
    retry: bool = False
    busy: bool = False

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict) or type(data.get('version')) is not int or data['version'] != 1:
            raise ValueError('Неизвестная версия события')
        kind = data['kind']
        fields = {'start': ('resume',), 'before_command': ('command', 'can_confirm'),
                  'after_write': ('path', 'replacement'), 'before_finish': ('retry', 'busy')}[kind]
        if data.keys() - {'version', 'kind', 'client', 'session', 'root', 'directory', *fields}:
            raise ValueError('Неизвестное поле события')
        for key in ('root', 'directory', 'client', 'session', *fields):
            if key == 'replacement' and data.get(key) is None:
                continue
            value = data[key]
            if key in ('resume', 'can_confirm', 'retry', 'busy'):
                if type(value) is not bool:
                    raise ValueError('Ожидался логический признак')
            elif not isinstance(value, str) or '\0' in value or (key != 'replacement' and not value.strip()):
                raise ValueError('Недопустимое поле события')
        root = Path(data['root']).resolve(strict=True)
        if not root.is_dir():
            raise ValueError('Недоступен корень проекта')
        directory = (root / data['directory']).resolve()
        values = {key: data[key] for key in fields if key in data}
        if kind == 'after_write':
            values['path'] = (root / data['path']).resolve()
        return cls(kind=kind, root=root, directory=directory, client=data['client'], session=data['session'], **values)
