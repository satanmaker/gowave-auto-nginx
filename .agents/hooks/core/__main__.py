import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core import Event, dispatch


if __name__ == '__main__':
    try:
        event = Event.from_dict(json.load(sys.stdin))
        print(json.dumps(dispatch(event).as_dict(), ensure_ascii=False))
    except Exception:
        print('Не удалось прочитать или обработать событие', file=sys.stderr)
        sys.exit(1)
