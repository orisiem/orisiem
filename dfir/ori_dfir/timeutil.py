# ori_dfir/timeutil.py
"""Normalizacao de timestamps para UTC preservando o fuso original.

Funcoes publicas usadas pelos demais modulos do ORI DFIR:
  - utc_now() -> str  (data/hora atual em UTC, formato canonico)
  - parse_timestamp(raw, tz_offset_minutes=0, default_year=None) -> (iso_utc, offset_minutos)

Formatos reconhecidos:
  - epoch em segundos (9 a 10 digitos, com ou sem fracao)
  - epoch em milissegundos (13 digitos)
  - ISO-8601 com ou sem fuso ("2026-12-27T06:00:00Z", "2026-12-27 06:00:00", "2026-12-27T06:00:00+02:00")
  - DD/MM/AAAA HH:MM:SS
  - syslog "Mon dd HH:MM:SS" (exige default_year)

Timestamp sem fuso recebe tz_offset_minutes, e esse offset fica registrado no
evento (coluna tz_offset_minutes), garantindo proveniencia temporal.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
_SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$")
_BR_RE = re.compile(r"^(\d{2})/(\d{2})/(\d{4})[ T](\d{2}):(\d{2}):(\d{2})$")


def utc_now() -> str:
    """Data/hora atual em UTC no formato canonico do modulo (YYYY-MM-DDTHH:MM:SSZ)."""
    return datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fmt(dt: datetime) -> str:
    """Formata um datetime com fuso para o canonico UTC do modulo."""
    return dt.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_timestamp(raw, tz_offset_minutes: int = 0, default_year: int | None = None):
    """Converte um timestamp para UTC.

    Retorna (timestamp_utc_iso, offset_aplicado_em_minutos).

    - Timestamp com fuso explicito: o proprio offset e registrado.
    - Timestamp sem fuso: aplica tz_offset_minutes e registra esse offset.
    - Syslog sem ano: exige default_year (nao infere silenciosamente).
    - Valor invalido levanta ValueError.
    """
    if raw is None:
        raise ValueError("timestamp ausente")
    s = str(raw).strip()
    if not s:
        raise ValueError("timestamp ausente")

    # epoch segundos (com ou sem fracao)
    if re.fullmatch(r"\d{9,10}(\.\d+)?", s):
        return _fmt(datetime.fromtimestamp(float(s), tz=timezone.utc)), 0

    # epoch milissegundos
    if re.fullmatch(r"\d{13}", s):
        return _fmt(datetime.fromtimestamp(int(s) / 1000.0, tz=timezone.utc)), 0

    # ISO-8601 (com ou sem fuso)
    cand = s.replace("Z", "+00:00").replace("z", "+00:00")
    attempts = [cand]
    if " " in cand[:11]:
        attempts.append(cand.replace(" ", "T", 1))
    for attempt in attempts:
        try:
            dt = datetime.fromisoformat(attempt)
        except ValueError:
            continue
        if dt.tzinfo is None:
            applied = int(tz_offset_minutes or 0)
            dt = dt.replace(tzinfo=timezone(timedelta(minutes=applied)))
        else:
            applied = int(dt.utcoffset().total_seconds() // 60)
        return _fmt(dt), applied

    # DD/MM/AAAA HH:MM:SS
    m = _BR_RE.match(s)
    if m:
        day, mon, year, hh, mm, ss = map(int, m.groups())
        applied = int(tz_offset_minutes or 0)
        dt = datetime(year, mon, day, hh, mm, ss, tzinfo=timezone(timedelta(minutes=applied)))
        return _fmt(dt), applied

    # syslog RFC3164 "Mon dd HH:MM:SS" (sem ano)
    m = _SYSLOG_RE.match(s)
    if m:
        mon_name, day, hh, mm, ss = m.groups()
        if default_year is None:
            raise ValueError("timestamp syslog sem ano exige default_year")
        applied = int(tz_offset_minutes or 0)
        dt = datetime(
            int(default_year), _MONTHS[mon_name], int(day),
            int(hh), int(mm), int(ss), tzinfo=timezone(timedelta(minutes=applied)),
        )
        return _fmt(dt), applied

    raise ValueError(f"formato de timestamp nao reconhecido: {raw!r}")