# ori_drp/cli.py
"""CLI do ORI DRP & TAKEDOWN. Uso: python -m ori_drp <comando> [opções]"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from .app import OriDrp
from .models import AssetType, Confidence, Criticality, FindingType, Severity


def _print(obj: Any) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ori_drp", description="ORI DRP & TAKEDOWN (CLI)")
    p.add_argument("--db", default="ori_drp.db", help="Caminho do banco SQLite")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("seed", help="Semeia o catálogo base de canais oficiais")
    s.add_argument("--actor", default="sistema")

    s = sub.add_parser("tenant-add", help="Cria um tenant")
    s.add_argument("--name", required=True)
    s.add_argument("--id", default=None)
    s.add_argument("--actor", default="sistema")

    s = sub.add_parser("asset-add", help="Registra ativo protegido")
    s.add_argument("--tenant", required=True)
    s.add_argument("--type", required=True, choices=[t.value for t in AssetType])
    s.add_argument("--value", required=True)
    s.add_argument("--label", default=None)
    s.add_argument("--criticality", default="media", choices=[c.value for c in Criticality])
    s.add_argument("--actor", default="sistema")

    s = sub.add_parser("finding-add", help="Registra achado")
    s.add_argument("--tenant", required=True)
    s.add_argument("--type", required=True, choices=[t.value for t in FindingType])
    s.add_argument("--title", required=True)
    s.add_argument("--source", default=None)
    s.add_argument("--source-url", default=None)
    s.add_argument("--asset", default=None)
    s.add_argument("--severity", default="media", choices=[x.value for x in Severity])
    s.add_argument("--confidence", default="media", choices=[x.value for x in Confidence])
    s.add_argument("--description", default=None)
    s.add_argument("--actor", default="sistema")

    s = sub.add_parser("evidence-add", help="Adiciona evidência a um achado")
    s.add_argument("--finding", required=True)
    s.add_argument("--kind", required=True)
    s.add_argument("--value", default=None)
    s.add_argument("--source-url", default=None)
    s.add_argument("--personal", action="store_true")
    s.add_argument("--actor", default="sistema")

    s = sub.add_parser("channels", help="Lista canais oficiais")
    s.add_argument("--platform", default=None)

    s = sub.add_parser("case-open", help="Abre caso de takedown para um achado")
    s.add_argument("--tenant", required=True)
    s.add_argument("--finding", required=True)
    s.add_argument("--channel", default=None)
    s.add_argument("--actor", required=True)

    for name, help_text in (
        ("triage", "Conclui triagem e envia para aprovação"),
        ("approve", "Aprova o caso (humano, papel autorizado)"),
        ("package", "Gera o pacote de evidências"),
        ("submit", "Registra envio pelo canal oficial"),
        ("in-review", "Marca em análise"),
        ("removed", "Marca removido"),
        ("refused", "Marca recusado"),
        ("recurrence", "Marca reincidente"),
        ("close", "Encerra o caso"),
    ):
        s = sub.add_parser(name, help=help_text)
        s.add_argument("--case", required=True)
        s.add_argument("--actor", required=True)
        if name == "approve":
            s.add_argument("--role", required=True)
            s.add_argument("--justification", required=True)
        if name == "package":
            s.add_argument("--include-personal", action="store_true")
            s.add_argument("--out-dir", default="ori_drp_pacotes")
        if name in ("refused", "recurrence", "close", "triage"):
            s.add_argument("--reason", default=None)

    s = sub.add_parser("case-list", help="Lista casos do tenant")
    s.add_argument("--tenant", required=True)

    s = sub.add_parser("sla", help="Alertas de SLA")
    s.add_argument("--tenant", default=None)

    s = sub.add_parser("audit-verify", help="Verifica integridade da trilha de auditoria")

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    app = OriDrp(args.db)
    try:
        if args.cmd == "seed":
            _print({"canais_criados": app.bootstrap(actor=args.actor)})
        elif args.cmd == "tenant-add":
            _print(app.assets.create_tenant(args.name, tenant_id=args.id, actor=args.actor))
        elif args.cmd == "asset-add":
            _print(app.assets.register_asset(
                args.tenant, AssetType(args.type), args.value,
                label=args.label, criticality=Criticality(args.criticality), actor=args.actor))
        elif args.cmd == "finding-add":
            _print(app.findings.record_finding(
                args.tenant, FindingType(args.type), args.title,
                source=args.source, source_url=args.source_url, asset_id=args.asset,
                severity=Severity(args.severity), confidence=Confidence(args.confidence),
                description=args.description, actor=args.actor))
        elif args.cmd == "evidence-add":
            _print(app.evidence.add_evidence(
                args.finding, args.kind, value=args.value, source_url=args.source_url,
                contains_personal_data=args.personal, actor=args.actor))
        elif args.cmd == "channels":
            _print(app.channels.list())
        elif args.cmd == "case-open":
            _print(app.takedown.open_case(args.tenant, args.finding, args.actor,
                                          channel_id=args.channel))
        elif args.cmd == "triage":
            _print(app.takedown.triage(args.case, args.actor, reason=args.reason))
        elif args.cmd == "approve":
            _print(app.takedown.approve(args.case, args.actor, args.role, args.justification))
        elif args.cmd == "package":
            _print(app.takedown.build_package(args.case, args.actor,
                                              include_personal_data=args.include_personal,
                                              out_dir=args.out_dir))
        elif args.cmd == "submit":
            _print(app.takedown.submit(args.case, args.actor))
        elif args.cmd == "in-review":
            _print(app.takedown.mark_in_review(args.case, args.actor))
        elif args.cmd == "removed":
            _print(app.takedown.mark_removed(args.case, args.actor))
        elif args.cmd == "refused":
            _print(app.takedown.mark_refused(args.case, args.actor, reason=args.reason))
        elif args.cmd == "recurrence":
            _print(app.takedown.mark_recurrence(args.case, args.actor, reason=args.reason))
        elif args.cmd == "close":
            _print(app.takedown.close(args.case, args.actor, reason=args.reason))
        elif args.cmd == "case-list":
            _print(app.takedown.list_cases(args.tenant))
        elif args.cmd == "sla":
            _print(app.takedown.sla_alerts(args.tenant))
        elif args.cmd == "audit-verify":
            _print(app.store.verify_audit())
        return 0
    finally:
        app.close()