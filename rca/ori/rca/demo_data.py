"""Caso sintético de demonstração. IPs da faixa de documentação (RFC 5737)."""
from __future__ import annotations

from .models import Entity, TimelineEvent


def synthetic_case() -> dict:
    user = Entity.make("user", "ana.souza")
    asset = Entity.make("asset", "srv-fin-02")
    ip = Entity.make("ip", "198.51.100.77")
    ip_ok = Entity.make("ip", "198.51.100.20")
    proc = Entity.make("process", "powershell.exe")
    doc = Entity.make("file", "relatorio-financeiro.pdf")
    bucket = Entity.make("cloud_resource", "s3://ori-fin-docs")
    c2 = Entity.make("ip", "203.0.113.45")

    seed = TimelineEvent(
        event_id="ALRT-9001",
        ts="2026-11-18T02:14:00Z",
        source="ori.detection.baseline",
        summary="Autenticação bem-sucedida fora do horário seguida de criação de processo suspeito",
        severity="high",
        entities=[user, asset, ip],
        mitre=["T1078"],
        tags=["auth", "alert"],
    )

    def ev(eid, ts, source, summary, severity, entities, mitre=(), tags=()):
        return TimelineEvent(event_id=eid, ts=ts, source=source, summary=summary,
                             severity=severity, entities=list(entities),
                             mitre=list(mitre), tags=list(tags))

    events = [
        ev("EVT-1001", "2026-11-18T01:40:00Z", "ori.idp",
           "8 falhas de autenticação para ana.souza a partir de 198.51.100.77",
           "medium", [user, ip], ["T1110"], ["auth"]),
        ev("EVT-1002", "2026-11-18T02:05:00Z", "ori.idp",
           "Autenticação bem-sucedida de ana.souza a partir de 198.51.100.77",
           "high", [user, ip], ["T1078"], ["auth"]),
        ev("EVT-1003", "2026-11-18T02:09:00Z", "ori.edr",
           "Criação de powershell.exe com argumento codificado em srv-fin-02",
           "high", [user, asset, proc], ["T1059"], ["process"]),
        ev("EVT-1004", "2026-11-18T02:11:00Z", "ori.edr",
           "Conexão de saída de srv-fin-02 para 203.0.113.45 na porta 443",
           "high", [asset, c2], ["T1041"], ["network"]),
        ev("EVT-1005", "2026-11-18T02:16:00Z", "ori.dlp",
           "Leitura em massa de arquivos financeiros em srv-fin-02",
           "medium", [user, asset, doc], ["T1005"], ["data"]),
        ev("EVT-1006", "2026-11-18T02:21:00Z", "ori.cloud",
           "Acesso ao bucket s3://ori-fin-docs por ana.souza",
           "medium", [user, bucket], [], ["data", "cloud"]),
        ev("EVT-1007", "2026-11-18T02:24:00Z", "ori.change",
           "Alteração: política de MFA do perfil financeiro desativada",
           "medium", [asset], ["T1562"], ["change"]),
        ev("EVT-1008", "2026-11-18T01:30:00Z", "ori.idp",
           "Autenticação de ana.souza a partir do IP corporativo habitual",
           "info", [user, ip_ok], [], ["auth"]),
        # ruído proposital: outro usuário/ativo — deve sair da timeline
        ev("EVT-2001", "2026-11-18T02:12:00Z", "ori.idp",
           "Autenticação de bruno.lima em estacao-rh-04",
           "info", [Entity.make("user", "bruno.lima"), Entity.make("asset", "estacao-rh-04")],
           [], ["auth"]),
        # ruído proposital: fora da janela
        ev("EVT-2002", "2026-11-18T06:30:00Z", "ori.idp",
           "Autenticação de ana.souza em estacao-rh-04 fora da janela",
           "info", [user, Entity.make("asset", "estacao-rh-04")], [], ["auth"]),
    ]

    cti = [
        {"indicator": "203.0.113.45", "type": "ip", "verdict": "malicious", "score": 0.92,
         "source": "ori.cti.synthetic", "tags": ["c2", "exfiltracao"]},
        {"indicator": "198.51.100.20", "type": "ip", "verdict": "benign", "score": 0.02,
         "source": "ori.cti.synthetic", "tags": ["corporativo"]},
    ]

    observability = [
        {"key": "auth_failure_rate", "service": "idp", "deviation": 0.82,
         "summary": "taxa de falha de autenticação 6x acima da linha de base"},
        {"key": "egress_volume", "service": "srv-fin-02", "deviation": 0.65,
         "summary": "volume de saída 3,4x acima da linha de base"},
        {"key": "process_anomaly", "service": "srv-fin-02", "deviation": 0.71,
         "summary": "powershell.exe nunca visto em srv-fin-02 nos últimos 30 dias"},
    ]

    changes = [
        {"change_id": "CHG-7781", "ts": "2026-11-18T02:24:00Z", "asset": "srv-fin-02",
         "summary": "Política de MFA do perfil financeiro desativada"},
    ]

    return {
        "case_id": "CASE-2026-1118-007",
        "seed": seed,
        "events": events,
        "cti": cti,
        "observability": observability,
        "changes": changes,
        "baseline": {"known_benign": False},
    }
