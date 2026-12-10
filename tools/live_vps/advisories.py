"""The run's own statements about what it cannot measure.

Two things make a live run unable to prove anything about Hysteria2, and both are
known before the first case runs: the ACME mode decides whether an ordinary client
will trust the delivered link at all, and the UDP path decides whether the runner's
datagrams reach the target. The runner owns this text and is its only printer — the
operator shows the consequence of its ACME choice inside the question, so the same
banner never appears twice.

Colour is a parameter and never ``sys.stdout.isatty()`` read inside the builder:
the same lines go to ``summary.txt``, where an escape code would be noise.
"""
from __future__ import annotations

import textwrap
from typing import Any, Dict, List, Optional

#: Inner width of the framed blocks, in characters. The terminal has no large
#: font; weight comes from position, a frame and repetition in the report.
FRAME_WIDTH = 78

RESET = "\x1b[0m"
WARNING_COLOUR = "\x1b[1;33m"

ROLE_LABEL = {"panel": "Panel", "node": "Node"}

NEUTRAL_LINE = "Условия прогона: ACME {mode}, путь UDP/{port} прямой на всех целях."
NEUTRAL_LOSS_LINE = (
    "Условия прогона: ACME {mode}, путь UDP/{port} прямой, но теряет датаграммы: {loss}."
)

UNKNOWN_REASON_TEXT = {
    "capture_missing": "нет сводки захвата",
    "attribution_missing": "хост не назвал наш адрес, пакеты не с чем сопоставить",
    "send_failed": "не удалось отправить датаграммы",
    "control_not_from_control_address": "TCP-контроль пришёл не с нашего адреса",
}


def acme_advisory(mode: str) -> List[str]:
    """Why the delivered links will not open in an ordinary client, if they will not."""
    if str(mode or "").lower() != "staging":
        return []
    return [
        "Ссылки этого прогона обычный клиент не примет:",
        "сертификаты подписаны тестовым центром Let's Encrypt Staging.",
        "Это режим приёмки, а не дефект продукта.",
    ]


def _target_name(record: Dict[str, Any]) -> str:
    role = str(record.get("role") or "")
    label = ROLE_LABEL.get(role, role or "цель")
    host = record.get("host")
    return f"{label} ({host})" if host else label


def _counts(record: Dict[str, Any]) -> str:
    return (
        f"отправлено {record.get('datagrams_sent', 0)}, "
        f"получено {record.get('datagrams_received', 0)}"
    )


def _loss_sentences(verdicts: Optional[Dict[str, Any]]) -> List[str]:
    """Direct paths that dropped part of the burst, named with both numbers."""
    losses: List[str] = []
    for _key, record in sorted(
        (verdicts or {}).items(),
        key=lambda item: (str(item[1].get("role") or ""), item[1].get("port") or 0),
    ):
        if not isinstance(record, dict):
            continue
        if record.get("verdict") != "arrived" or record.get("attribution") != "direct":
            continue
        sent = record.get("datagrams_sent") or 0
        received = record.get("datagrams_received") or 0
        if sent and received < sent:
            losses.append(
                f"{_target_name(record)} {received} из {sent} на UDP/{record.get('port') or 0}"
            )
    return losses


def path_advisory(
    verdicts: Optional[Dict[str, Any]], acme_mode: str = "unknown",
) -> List[str]:
    """One line per target and port whose UDP path is not our own.

    Every line carries both counters, so "does not arrive" and "arrives from
    somewhere else" cannot be read as the same observation. The ACME mode leads
    the block: a run that measured nothing must still say which certificates it
    delivered.
    """
    mode_line = f"Режим ACME: {acme_mode}."
    if not verdicts:
        return [
            mode_line,
            "Замер пути UDP не запускался: неизмеренный Hysteria2 неотличим от дефекта.",
        ]
    lines: List[str] = [mode_line]
    for _key, record in sorted(
        verdicts.items(),
        key=lambda item: (str(item[1].get("role") or ""), item[1].get("port") or 0),
    ):
        if not isinstance(record, dict):
            continue
        verdict = record.get("verdict")
        attribution = record.get("attribution")
        port = record.get("port") or 0
        name = _target_name(record)
        counts = _counts(record)
        if verdict == "blocked":
            lines.append(
                f"UDP/{port} до {name} не доходит: {counts}, "
                f"TCP-контроль дошёл ({record.get('control_packets', 0)})."
            )
        elif attribution == "relayed":
            sources = record.get("observed_sources") or {}
            address = next(iter(sources), "чужой адрес")
            lines.append(
                f"UDP/{port} до {name} идёт через {address}: {counts}."
            )
        elif attribution == "undetermined":
            lines.append(
                f"UDP/{port} до {name}: цель не сообщает наш адрес, путь не атрибутирован "
                f"({counts})."
            )
        elif verdict == "unknown":
            reason = UNKNOWN_REASON_TEXT.get(
                str(record.get("unknown_reason") or ""), "причина не установлена"
            )
            lines.append(f"UDP/{port} до {name} не измерен: {reason} ({counts}).")
    lines.extend(f"UDP-путь теряет датаграммы: {loss}." for loss in _loss_sentences(verdicts))
    if len(lines) == 1 and _all_direct(verdicts):
        ports = sorted({int(record.get("port") or 0) for record in verdicts.values()
                        if isinstance(record, dict)})
        lines.append(f"UDP/{ports[0] if ports else 443} прямой на всех целях.")
    return lines


def _all_direct(verdicts: Optional[Dict[str, Any]]) -> bool:
    if not verdicts:
        return False
    for record in verdicts.values():
        if not isinstance(record, dict):
            return False
        if record.get("verdict") != "arrived" or record.get("attribution") != "direct":
            return False
    return True


def neutral_line(acme_mode: str, verdicts: Optional[Dict[str, Any]]) -> str:
    ports = sorted({int(record.get("port") or 0) for record in (verdicts or {}).values()
                    if isinstance(record, dict)})
    port = ports[0] if ports else 443
    losses = _loss_sentences(verdicts)
    if losses:
        return NEUTRAL_LOSS_LINE.format(
            mode=str(acme_mode or "unknown"), port=port, loss="; ".join(losses),
        )
    return NEUTRAL_LINE.format(mode=str(acme_mode or "unknown"), port=port)


def _render_block(title: str, body: List[str], color: bool) -> List[str]:
    wrapped: List[str] = []
    for line in body:
        wrapped.extend(textwrap.wrap(line, width=FRAME_WIDTH) or [""])
    width = max([len(title), *(len(line) for line in wrapped)])
    border = "+" + "-" * (width + 2) + "+"

    def row(text: str) -> str:
        return "| " + text.ljust(width) + " |"

    lines = [border, row(title), border, *(row(line) for line in wrapped), border]
    if color:
        return [WARNING_COLOUR + line + RESET for line in lines]
    return lines


def acme_question_note(acme_mode: str) -> str:
    """The consequence, as one line inside the operator's ACME question.

    The runner prints the framed block; the operator only says what the choice
    costs, so the same banner never appears twice in one terminal.
    """
    if not acme_advisory(acme_mode):
        return ""
    return "ACME staging: ссылки этого прогона обычный клиент не примет."


def acme_block(acme_mode: str, *, color: bool = False) -> List[str]:
    """The framed ACME statement, or nothing when the mode needs no warning."""
    body = acme_advisory(acme_mode)
    if not body:
        return []
    return _render_block("ВНИМАНИЕ: ACME STAGING", body, color)


def path_block(
    acme_mode: str,
    verdicts: Optional[Dict[str, Any]],
    *,
    color: bool = False,
) -> List[str]:
    """The path statement: one neutral line for a clean run, a frame otherwise."""
    if _all_direct(verdicts) and not acme_advisory(acme_mode):
        return [neutral_line(acme_mode, verdicts)]
    return _render_block(
        "ВНИМАНИЕ: ПУТЬ UDP ДЛЯ HYSTERIA2",
        path_advisory(verdicts, acme_mode),
        color,
    )


def banner_lines(
    acme_mode: str,
    verdicts: Optional[Dict[str, Any]],
    *,
    color: bool = False,
) -> List[str]:
    """The startup statement: an ACME block, a path block, or one neutral line.

    A production run whose every measured path is direct says so in one line and
    prints no frame; anything else is framed, because it changes how the result
    may be read.
    """
    if _all_direct(verdicts) and not acme_advisory(acme_mode):
        return [neutral_line(acme_mode, verdicts)]

    lines: List[str] = []
    acme = acme_block(acme_mode, color=color)
    if acme:
        lines.extend(acme)
        lines.append("")
    lines.extend(path_block(acme_mode, verdicts, color=color))
    return lines


def unmeasured_counts(cases: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    """The unmeasured cases by reason, with the old reason-less ones in their own bucket."""
    buckets: Dict[str, List[str]] = {}
    for case in cases:
        if not isinstance(case, dict) or case.get("status") != "INCOMPLETE":
            continue
        reason = str(case.get("unmeasured_reason") or "unclassified")
        name = (
            case.get("tag")
            or case.get("proxy")
            or case.get("name")
            or case.get("id")
            or "unnamed"
        )
        buckets.setdefault(reason, []).append(str(name))
    return buckets
