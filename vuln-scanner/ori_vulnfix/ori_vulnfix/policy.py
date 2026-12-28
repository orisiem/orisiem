"""Politica de janela de manutencao, canario e plano.

Define o que o plano pode fazer e quando. Nada aqui executa nada: sao apenas
regras e validacoes consumidas pelo planejador (PARTE 2) e pelo executor
(PARTE 3).
"""
from __future__ import annotations

import dataclasses as dc
import datetime as dt
import math

from .models import UTC

#: Estados de plano acrescentados nesta parte (alem de PlanStatus da PARTE 1).
PLAN_BLOCKED = "bloqueado"
PLAN_WAITING_WINDOW = "aguardando_janela"


class PolicyError(Exception):
    pass


def _parse_hhmm(text: str) -> dt.time:
    if not isinstance(text, str) or ":" not in text:
        raise PolicyError(f"horario invalido (use HH:MM): {text!r}")
    head, _, tail = text.partition(":")
    try:
        hour, minute = int(head), int(tail)
    except ValueError as exc:
        raise PolicyError(f"horario invalido (use HH:MM): {text!r}") from exc
    if not (0 <= hour < 24 and 0 <= minute < 60):
        raise PolicyError(f"horario fora do dia: {text!r}")
    return dt.time(hour, minute)


def _parse_tz(text: str | None) -> dt.timezone:
    """Converte fuso textual em `datetime.timezone`.

    Formatos aceitos:
      - vazio / None                        -> UTC
      - "UTC" / "Z" / "GMT" / "UTC+0"       -> UTC
      - "UTC-03:00" / "GMT+02:00"           -> prefixo de nome + deslocamento
      - "-03:00" / "+05:30"                 -> deslocamento horas:minutos
      - "-03" / "+03"                       -> deslocamento em horas
      - "-0300" / "+0530"                   -> deslocamento HHMM
    """
    if not text:
        return dt.timezone.utc
    raw = str(text).strip().upper().replace(" ", "")
    if raw in ("", "UTC", "GMT", "Z", "UTC+0", "UTC-0", "UTC+00", "UTC-00",
               "UTC+00:00", "UTC-00:00", "GMT+00:00", "GMT-00:00"):
        return dt.timezone.utc

    body = raw
    for prefix in ("UTC", "GMT"):
        if body.startswith(prefix):
            body = body[len(prefix):]
            break
    if body in ("", "Z"):
        return dt.timezone.utc

    sign = -1 if body.startswith("-") else 1
    body = body.lstrip("+-")
    if not body:
        return dt.timezone.utc

    if ":" in body:
        parts = body.split(":")
    elif len(body) == 4 and body.isdigit():
        parts = [body[:2], body[2:]]
    else:
        parts = [body]

    hours_text = parts[0]
    minutes_text = parts[1] if len(parts) > 1 and parts[1] else "0"
    try:
        hours = int(hours_text)
        minutes = int(minutes_text)
    except ValueError as exc:
        raise PolicyError(
            f"fuso invalido (use -03:00, UTC ou UTC-03:00): {text!r}") from exc
    if not (0 <= hours <= 14 and 0 <= minutes < 60):
        raise PolicyError(f"fuso fora do intervalo: {text!r}")
    return dt.timezone(sign * dt.timedelta(hours=hours, minutes=minutes))


@dc.dataclass(frozen=True)
class MaintenanceWindow:
    """Janela semanal de manutencao.

    Se `start` > `end`, a janela cruza a meia-noite e o dia em `weekdays`
    refere-se ao dia em que a janela comeca.
    """
    weekdays: tuple = (0, 1, 2, 3, 4)   # 0 = segunda
    start: str = "22:00"
    end: str = "05:00"
    tz: str = "-03:00"

    def __post_init__(self):
        days = tuple(int(d) for d in (self.weekdays or ()))
        if not days:
            raise PolicyError("janela sem dias da semana")
        if any(d < 0 or d > 6 for d in days):
            raise PolicyError("dia da semana fora de 0..6")
        object.__setattr__(self, "weekdays", days)
        start, end = _parse_hhmm(self.start), _parse_hhmm(self.end)
        if start == end:
            raise PolicyError("inicio e fim da janela iguais")
        _parse_tz(self.tz)

    # ------------------------------------------------------------ interno
    def _tzinfo(self) -> dt.timezone:
        return _parse_tz(self.tz)

    def _times(self) -> tuple[dt.time, dt.time]:
        return _parse_hhmm(self.start), _parse_hhmm(self.end)

    # ------------------------------------------------------------- publico
    def contains(self, now: dt.datetime) -> bool:
        local = now.astimezone(self._tzinfo())
        start, end = self._times()
        cur = local.time()
        weekday = local.weekday()
        if start <= end:
            return weekday in self.weekdays and start <= cur <= end
        if cur >= start:
            return weekday in self.weekdays
        if cur <= end:
            return ((weekday - 1) % 7) in self.weekdays
        return False

    def next_open(self, now: dt.datetime) -> dt.datetime | None:
        """Proxima abertura da janela (ou o proprio `now` se ja estiver aberta)."""
        if self.contains(now):
            return now
        local = now.astimezone(self._tzinfo())
        start, _ = self._times()
        for offset in range(0, 9):
            day = (local + dt.timedelta(days=offset)).date()
            if day.weekday() not in self.weekdays:
                continue
            candidate = dt.datetime.combine(day, start, tzinfo=self._tzinfo())
            if candidate > local:
                return candidate.astimezone(UTC)
        return None

    def to_dict(self) -> dict:
        return {"weekdays": list(self.weekdays), "start": self.start,
                "end": self.end, "tz": self.tz}

    @classmethod
    def from_dict(cls, data: dict | None) -> "MaintenanceWindow | None":
        if not data:
            return None
        return cls(weekdays=tuple(data.get("weekdays") or (0, 1, 2, 3, 4)),
                   start=data.get("start", "22:00"), end=data.get("end", "05:00"),
                   tz=data.get("tz", "-03:00"))


@dc.dataclass(frozen=True)
class CanaryPolicy:
    """Regra de selecao do grupo canario.

    mode='hosts'   -> canary.hosts hosts (padrao 1)
    mode='percent' -> percent% dos hosts afetados, limitado a max_hosts
    """
    mode: str = "hosts"
    hosts: int = 1
    percent: int = 10
    max_hosts: int = 5

    def __post_init__(self):
        if self.mode not in ("hosts", "percent"):
            raise PolicyError("canary.mode deve ser 'hosts' ou 'percent'")
        if int(self.hosts) < 1:
            raise PolicyError("canary.hosts deve ser >= 1")
        if not (0 < int(self.percent) <= 100):
            raise PolicyError("canary.percent deve estar em 1..100")
        if int(self.max_hosts) < 1:
            raise PolicyError("canary.max_hosts deve ser >= 1")

    def count(self, total: int) -> int:
        if total <= 0:
            return 0
        if total == 1:
            return 1
        if self.mode == "percent":
            chosen = math.ceil(total * self.percent / 100.0)
        else:
            chosen = int(self.hosts)
        chosen = max(1, min(chosen, total))
        return min(chosen, int(self.max_hosts))

    def to_dict(self) -> dict:
        return {"mode": self.mode, "hosts": int(self.hosts),
                "percent": int(self.percent), "max_hosts": int(self.max_hosts)}

    @classmethod
    def from_dict(cls, data: dict | None) -> "CanaryPolicy":
        if not data:
            return cls()
        return cls(mode=data.get("mode", "hosts"), hosts=int(data.get("hosts", 1)),
                   percent=int(data.get("percent", 10)),
                   max_hosts=int(data.get("max_hosts", 5)))


@dc.dataclass
class PlanPolicy:
    """Politica do plano de remediacao."""
    max_hosts_por_lote: int = 10
    exigir_snapshot: bool = True
    exigir_aprovacao: bool = True
    parar_em_falha: bool = True
    permitir_reboot: bool = False
    dry_run: bool = True
    pilot_percent: int = 20
    max_steps: int = 200
    window: MaintenanceWindow | None = None
    canary: CanaryPolicy = dc.field(default_factory=CanaryPolicy)

    def validate(self) -> None:
        if int(self.max_hosts_por_lote) < 1:
            raise PolicyError("max_hosts_por_lote deve ser >= 1")
        if int(self.max_steps) < 1:
            raise PolicyError("max_steps deve ser >= 1")
        if not (0 <= int(self.pilot_percent) <= 100):
            raise PolicyError("pilot_percent deve estar em 0..100")
        if self.window is not None and not isinstance(self.window, MaintenanceWindow):
            raise PolicyError("window deve ser MaintenanceWindow")
        if not isinstance(self.canary, CanaryPolicy):
            raise PolicyError("canary deve ser CanaryPolicy")

    def to_dict(self) -> dict:
        return {
            "max_hosts_por_lote": int(self.max_hosts_por_lote),
            "exigir_snapshot": bool(self.exigir_snapshot),
            "exigir_aprovacao": bool(self.exigir_aprovacao),
            "parar_em_falha": bool(self.parar_em_falha),
            "permitir_reboot": bool(self.permitir_reboot),
            "dry_run": bool(self.dry_run),
            "pilot_percent": int(self.pilot_percent),
            "max_steps": int(self.max_steps),
            "window": self.window.to_dict() if self.window else None,
            "canary": self.canary.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict | None) -> "PlanPolicy":
        data = data or {}
        return cls(
            max_hosts_por_lote=int(data.get("max_hosts_por_lote", 10)),
            exigir_snapshot=bool(data.get("exigir_snapshot", True)),
            exigir_aprovacao=bool(data.get("exigir_aprovacao", True)),
            parar_em_falha=bool(data.get("parar_em_falha", True)),
            permitir_reboot=bool(data.get("permitir_reboot", False)),
            dry_run=bool(data.get("dry_run", True)),
            pilot_percent=int(data.get("pilot_percent", 20)),
            max_steps=int(data.get("max_steps", 200)),
            window=MaintenanceWindow.from_dict(data.get("window")),
            canary=CanaryPolicy.from_dict(data.get("canary")),
        )