# ori_discover/osguess.py
"""Heurística de estimativa de sistema operacional com nível de confiança."""
from __future__ import annotations

LINUX_PORTS = {22: 0.35, 111: 0.10, 631: 0.05, 548: 0.05, 2049: 0.05}
WINDOWS_PORTS = {3389: 0.35, 445: 0.30, 135: 0.20, 139: 0.15, 5985: 0.30,
                 5986: 0.30, 1433: 0.05, 88: 0.05}
NETWORK_PORTS = {161: 0.35, 23: 0.20, 514: 0.10, 830: 0.15, 9100: 0.05}

# Sinais genéricos de banner (conceitos públicos, sem nomes de fabricantes)
BANNER_SIGNALS = (
    ("openssh", "linux", 0.25, "banner de SSH de implementação aberta"),
    ("ssh-2.0", "linux", 0.10, "protocolo SSH versão 2"),
    ("linux", "linux", 0.15, "texto de banner menciona núcleo Linux"),
    ("unix", "linux", 0.10, "texto de banner indica sistema tipo Unix"),
    ("microsoft", "windows", 0.30, "texto de banner indica pilha Windows"),
    ("windows", "windows", 0.20, "texto de banner menciona Windows"),
    ("smb", "windows", 0.10, "texto de banner indica serviço de compartilhamento"),
    ("snmp", "network", 0.20, "texto de banner indica serviço de gerência"),
    ("router", "network", 0.15, "texto de banner indica equipamento de rede"),
    ("switch", "network", 0.15, "texto de banner indica equipamento de rede"),
)

MIN_SIGNAL = 0.25
MAX_CONFIDENCE = 0.95


def guess_os(services, hostname: str = "", liveness: str = "icmp"):
    """Devolve (família, confiança, evidências).

    Famílias possíveis: "linux", "windows", "network" e "unknown".
    A confiança é reduzida quando há sinais concorrentes de famílias diferentes.
    """
    scores = {"linux": 0.0, "windows": 0.0, "network": 0.0}
    evidence = []
    seen = set()

    def add(family: str, weight: float, note: str) -> None:
        key = (family, note)
        if key in seen:
            return
        seen.add(key)
        scores[family] += weight
        evidence.append(note)

    for service in services or []:
        banner = (service.banner or "").lower()
        if banner:
            for token, family, weight, note in BANNER_SIGNALS:
                if token in banner:
                    add(family, weight, f"porta {service.port}: {note}")
        for family, table in (("linux", LINUX_PORTS), ("windows", WINDOWS_PORTS), ("network", NETWORK_PORTS)):
            weight = table.get(service.port)
            if weight:
                add(family, weight, f"porta {service.port} é característica de {family}")

    if not evidence:
        return "unknown", 0.0, ["sem sinais suficientes para estimar o sistema operacional"]

    best = max(scores, key=lambda key: scores[key])
    top = scores[best]
    if top < MIN_SIGNAL:
        return "unknown", round(min(top, MIN_SIGNAL - 0.01), 2), evidence[:8]

    rival = max((value for key, value in scores.items() if key != best), default=0.0)
    confidence = top - 0.5 * rival
    if 22 in {s.port for s in (services or [])} and best != "linux":
        confidence -= 0.05
    confidence = round(max(0.05, min(MAX_CONFIDENCE, confidence)), 2)
    if confidence < MIN_SIGNAL:
        return "unknown", confidence, evidence[:8] + ["sinais ambíguos entre famílias de sistema"]
    if hostname:
        evidence.append(f"nome de host resolvido: {hostname}")
    if liveness == "icmp":
        evidence.append("respondeu a ICMP echo")
    elif liveness == "tcp":
        evidence.append("respondeu a TCP connect (ICMP indisponível)")
    return best, confidence, evidence[:10]