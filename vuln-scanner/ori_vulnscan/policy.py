"""Autorizacao de alvo, janela de varredura, exclusoes e expansao de escopo."""
from __future__ import annotations

import datetime as dt
import ipaddress

from .models import Policy, Target


class PolicyViolation(Exception):
    """Tentativa de varrer algo que a politica nao autoriza."""


def _parse_tz(tz: str | None) -> dt.timezone:
    """Converte fuso textual em `datetime.timezone`.

    Aceita: vazio/None, "UTC", "GMT", "Z", "UTC+00", "UTC-03:00", "GMT+02:00",
    "-03:00", "+05:30", "-03", "+03", "-0300", "+0530".
    """
    if not tz:
        return dt.timezone.utc
    raw = str(tz).strip().upper().replace(" ", "")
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

    hour_text = parts[0]
    minute_text = parts[1] if len(parts) > 1 and parts[1] else "0"
    try:
        hours = int(hour_text)
        minutes = int(minute_text)
    except ValueError as exc:
        raise ValueError(
            f"fuso invalido (use -03:00, UTC ou UTC-03:00): {tz!r}") from exc
    if not (0 <= hours <= 14 and 0 <= minutes < 60):
        raise ValueError(f"fuso fora do intervalo: {tz!r}")
    return dt.timezone(sign * dt.timedelta(hours=hours, minutes=minutes))


def in_window(window: dict | None, now: dt.datetime) -> bool:
    """Janela semanal de varredura.

    `window` = {"weekdays": [0..6], "start": "HH:MM", "end": "HH:MM", "tz": str}.
    - start <= end: janela no mesmo dia; o dia em `weekdays` e o dia local.
    - start > end: a janela cruza a meia-noite; o dia em `weekdays` e o dia
      em que a janela comeca (o trecho depois da meia-noite pertence ao dia
      seguinte).
    - `weekdays` ausente = todos os dias; `start`/`end` ausentes = sem
      restricao de horario (so o dia).
    """
    if not window:
        return True
    tzinfo = _parse_tz(window.get("tz"))
    local = now.astimezone(tzinfo)
    weekdays = window.get("weekdays")
    if weekdays is not None:
        weekdays = [int(d) for d in weekdays]
    weekday = local.weekday()

    start, end = window.get("start"), window.get("end")
    if not start or not end:
        return True if weekdays is None else weekday in weekdays

    cur = local.time()
    begin = dt.time.fromisoformat(str(start))
    finish = dt.time.fromisoformat(str(end))

    if begin <= finish:
        if weekdays is not None and weekday not in weekdays:
            return False
        return begin <= cur <= finish

    # janela cruzando a meia-noite
    if weekdays is None:
        return cur >= begin or cur <= finish
    if cur >= begin:
        return weekday in weekdays
    if cur <= finish:
        return ((weekday - 1) % 7) in weekdays
    return False


def _ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def is_excluded(host: str, port: int | None, exclusions: list) -> bool:
    ip = _ip(host)
    for item in exclusions or []:
        ex_host, _, ex_port = str(item).partition(":")
        if ex_port and (port is None or int(ex_port) != port):
            continue
        if "/" in ex_host:
            net = ipaddress.ip_network(ex_host, strict=False)
            if ip is not None and ip in net:
                return True
            continue
        ex_ip = _ip(ex_host)
        if ex_ip is not None and ip is not None and ex_ip == ip:
            return True
        if ex_ip is None and ex_host.lower() == host.lower():
            return True
    return False


def authorize_target(target: Target, policy: Policy) -> None:
    """Sem autorizacao formal registrada, o alvo nao e varrido."""
    if not target.authorized or not target.authorization_ref.strip():
        raise PolicyViolation(
            f"alvo {target.value} sem autorizacao formal (authorized + authorization_ref)"
        )
    nets = []
    for item in policy.authorized_networks:
        try:
            nets.append(ipaddress.ip_network(str(item), strict=False))
        except ValueError:
            continue
    if not nets:
        raise PolicyViolation("politica sem redes autorizadas")

    try:
        net = ipaddress.ip_network(target.value, strict=False)
    except ValueError:
        # hostname: exige mencao explicita na lista de redes autorizadas
        if target.value.lower() not in {str(n).lower() for n in policy.authorized_networks}:
            raise PolicyViolation(
                f"hostname {target.value} nao listado explicitamente em authorized_networks"
            )
        return
    if not any(net.subnet_of(base) for base in nets):
        raise PolicyViolation(f"alvo {target.value} fora das redes autorizadas da politica")


def expand_target(target: Target, policy: Policy) -> list[str]:
    """Expande um alvo em hosts concretos, respeitando exclusoes e limite."""
    authorize_target(target, policy)
    limit = int(policy.intensity.get("max_hosts", 64))
    hosts: list[str] = []
    try:
        net = ipaddress.ip_network(target.value, strict=False)
    except ValueError:
        hosts.append(target.value)
    else:
        if net.num_addresses == 1:
            hosts.append(str(net.network_address))
        elif net.num_addresses == 2:
            hosts.extend(str(ip) for ip in net)
        else:
            hosts.extend(str(ip) for ip in net.hosts())
    hosts = [h for h in hosts if not is_excluded(h, None, policy.exclusions)]
    if len(hosts) > limit:
        raise PolicyViolation(
            f"expansao de {target.value} gera {len(hosts)} hosts, acima do limite {limit}"
        )
    return hosts


def expand_hosts(targets: list, policy: Policy) -> list[str]:
    out: list[str] = []
    for target in targets:
        out.extend(expand_target(target, policy))
    limit = int(policy.intensity.get("max_hosts", 64))
    if len(out) > limit:
        raise PolicyViolation(f"total de hosts ({len(out)}) acima do limite {limit}")
    return out