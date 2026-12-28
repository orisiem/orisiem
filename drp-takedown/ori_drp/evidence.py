# ori_drp/evidence.py
"""Evidências do achado e montagem automática do pacote de takedown."""
from __future__ import annotations

import hashlib
import json
import os
from typing import Any

from . import governance
from .errors import NotFoundError, ValidationError, WorkflowError
from .models import (
    CaseStatus,
    EvidenceItem,
    Finding,
    FindingType,
    new_id,
    utcnow,
)
from .store import Store

VALID_KINDS = (
    "url", "hash", "screenshot_ref", "whois", "rdap", "dns", "mx",
    "html_capture", "headers", "text", "archive_ref",
)

# Checklist mínimo por tipo de achado (o que deve estar no pacote).
REQUIRED_EVIDENCE: dict[FindingType, tuple[str, ...]] = {
    FindingType.PHISHING_SITE: ("url", "screenshot_ref"),
    FindingType.SIMILAR_DOMAIN: ("url", "rdap"),
    FindingType.FAKE_PROFILE: ("url", "screenshot_ref"),
    FindingType.FAKE_APP: ("url", "screenshot_ref"),
    FindingType.BRAND_MISUSE: ("url", "screenshot_ref"),
    FindingType.MALICIOUS_AD: ("url", "screenshot_ref"),
    FindingType.CREDENTIAL_LEAK: ("url", "hash"),
    FindingType.DARK_WEB_MENTION: ("url", "screenshot_ref"),
}


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _canon(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class EvidencePackageBuilder:
    def __init__(self, store: Store) -> None:
        self.store = store

    # ---- evidências -----------------------------------------------------------
    def add_evidence(
        self,
        finding_id: str,
        kind: str,
        *,
        value: str | None = None,
        captured_at: str | None = None,
        source_url: str | None = None,
        contains_personal_data: bool = False,
        description: str | None = None,
        actor: str = "sistema",
    ) -> dict[str, Any]:
        finding = self.store.require("findings", finding_id, "achado")
        if kind not in VALID_KINDS:
            raise ValidationError(f"Tipo de evidência inválido: {kind}. Válidos: {', '.join(VALID_KINDS)}")
        if value is None and kind not in ("screenshot_ref", "archive_ref"):
            raise ValidationError("Valor da evidência é obrigatório para este tipo.")
        item = EvidenceItem(
            id=new_id("evd"),
            tenant_id=finding["tenant_id"],
            finding_id=finding_id,
            kind=kind,
            value=value,
            sha256=_sha256_text(value) if value else None,
            captured_at=captured_at or utcnow(),
            source_url=source_url,
            contains_personal_data=contains_personal_data,
            description=description,
        )
        self.store.insert("evidence_items", item.to_row())
        self.store.audit(actor=actor, action="evidencia.adicionada", entity="evidence_item",
                         entity_id=item.id, tenant_id=finding["tenant_id"],
                         payload={"achado": finding_id, "tipo": kind,
                                  "pessoal": contains_personal_data})
        self.store.commit()
        return self.store.require("evidence_items", item.id, "evidência")

    def list_evidence(self, finding_id: str) -> list[dict[str, Any]]:
        return self.store.query(
            "SELECT * FROM evidence_items WHERE finding_id = ? ORDER BY captured_at", (finding_id,)
        )

    # ---- pacote ---------------------------------------------------------------
    def check_readiness(self, finding_id: str) -> dict[str, Any]:
        """Verifica se o achado tem a evidência mínima para o tipo."""
        finding = self.store.require("findings", finding_id, "achado")
        ftype = FindingType(finding["finding_type"])
        needed = REQUIRED_EVIDENCE.get(ftype, ("url",))
        present = {e["kind"] for e in self.list_evidence(finding_id)}
        missing = [k for k in needed if k not in present]
        return {"ready": not missing, "missing": missing, "required": list(needed)}

    def build_package(
        self,
        case_id: str,
        actor: str,
        *,
        include_personal_data: bool = False,
        out_dir: str = "ori_drp_pacotes",
        force: bool = False,
    ) -> dict[str, Any]:
        """Gera o pacote de evidências (JSON + Markdown) do caso aprovado."""
        case = self.store.require("cases", case_id, "caso")
        if CaseStatus(case["status"]) is not CaseStatus.APPROVED:
            raise WorkflowError(
                "Pacote só pode ser gerado com o caso no estado 'aprovado'. "
                f"Estado atual: {case['status']}."
            )
        finding = self.store.require("findings", case["finding_id"], "achado")
        ftype = FindingType(finding["finding_type"])
        asset = self.store.get("protected_assets", finding["asset_id"]) if finding["asset_id"] else None
        channel = self.store.get("channels", case["channel_id"]) if case["channel_id"] else None

        evidence = self.list_evidence(finding["id"])
        present = {e["kind"] for e in evidence}
        missing = [k for k in REQUIRED_EVIDENCE.get(ftype, ("url",)) if k not in present]

        items_out: list[dict[str, Any]] = []
        for ev in evidence:
            raw_value = ev["value"]
            if ev["contains_personal_data"] and not include_personal_data:
                shown = governance.redact(raw_value)
                minimization = "redigido"
            else:
                shown = raw_value
                minimization = "integral" if include_personal_data else "nao_aplicavel"
            items_out.append(
                {
                    "id": ev["id"],
                    "tipo": ev["kind"],
                    "valor": shown,
                    "sha256": ev["sha256"],
                    "capturado_em": ev["captured_at"],
                    "url_origem": ev["source_url"],
                    "contem_dado_pessoal": bool(ev["contains_personal_data"]),
                    "minimizacao": minimization,
                    "descricao": governance.redact(ev["description"]) if ev["description"] else None,
                }
            )

        narrative = self._statement_of_facts(finding, asset, channel)
        checklist = [
            {"item": "URL completa do recurso abusivo", "atendido": "url" in present},
            {"item": "Captura visual (screenshot) referenciada", "atendido": "screenshot_ref" in present},
            {"item": "Dados de registro do domínio (RDAP)", "atendido": "rdap" in present or "whois" in present},
            {"item": "Identificação do titular/ativo da marca", "atendido": bool(asset)},
            {"item": "Canal oficial de destino selecionado", "atendido": bool(channel)},
            {"item": "Aprovação humana registrada", "atendido": bool(case["approved_by"])},
        ]

        manifest: dict[str, Any] = {
            "versao_pacote": "1.0",
            "gerado_em": utcnow(),
            "gerado_por": actor,
            "caso_id": case["id"],
            "tenant_id": case["tenant_id"],
            "achado": {
                "id": finding["id"],
                "tipo": finding["finding_type"],
                "titulo": finding["title"],
                "descricao": governance.redact(finding["description"]),
                "fonte": finding["source"],
                "url_fonte": finding["source_url"],
                "severidade": finding["severity"],
                "confianca": finding["confidence"],
                "score": finding["score"],
                "origem": finding["origin"],
                "referencia_hunting": finding["hunting_ref"],
                "indicadores": finding["indicators"],
                "criado_em": finding["created_at"],
            },
            "ativo_protegido": (
                {
                    "id": asset["id"],
                    "tipo": asset["asset_type"],
                    "valor": asset["value"],
                    "rotulo": asset["label"],
                    "criticidade": asset["criticality"],
                }
                if asset
                else None
            ),
            "canal_oficial": (
                {
                    "id": channel["id"],
                    "plataforma": channel["platform_name"],
                    "tipo_plataforma": channel["platform_type"],
                    "tipo_canal": channel["channel_kind"],
                    "contato": channel["contact"],
                    "fundamento": channel["policy_basis"],
                    "sla_primeira_resposta_h": channel["sla_first_response_hours"],
                    "sla_resolucao_h": channel["sla_resolution_hours"],
                    "escalonamento": channel["escalation_path"],
                    "oficial": bool(channel["official"]),
                }
                if channel
                else None
            ),
            "aprovacao": {
                "aprovado_por": case["approved_by"],
                "aprovado_em": case["approved_at"],
                "solicitado_por": case["requested_by"],
            },
            "evidencias": items_out,
            "checklist": checklist,
            "evidencia_faltante": missing,
            "declaracao_dos_fatos": narrative,
            "minimizacao_lgpd": {
                "dados_pessoais_incluidos": include_personal_data,
                "observacao": (
                    "Pacote com dado pessoal integral por decisão explícita do aprovador."
                    if include_personal_data
                    else "Dados pessoais redigidos por padrão; hashes preservados para integridade."
                ),
            },
        }

        package_hash = hashlib.sha256(_canon(manifest).encode("utf-8")).hexdigest()
        manifest["hash_pacote"] = package_hash

        os.makedirs(out_dir, exist_ok=True)
        case_dir = os.path.join(out_dir, case["id"])
        os.makedirs(case_dir, exist_ok=True)
        json_path = os.path.join(case_dir, f"pacote_{case['id']}.json")
        md_path = os.path.join(case_dir, f"pacote_{case['id']}.md")
        if os.path.exists(json_path) and not force:
            raise WorkflowError(
                "Pacote já existe para este caso. Use force=True para regerar (será auditado)."
            )
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, ensure_ascii=False, indent=2)
        with open(md_path, "w", encoding="utf-8") as fh:
            fh.write(self._render_markdown(manifest))

        self.store.update(
            "cases", "id", case_id,
            {"package_hash": package_hash, "package_path": json_path},
        )
        self.store.audit(actor=actor, action="caso.pacote_gerado", entity="case",
                         entity_id=case_id, tenant_id=case["tenant_id"],
                         payload={"hash": package_hash, "faltante": missing,
                                  "dado_pessoal_integral": include_personal_data})
        self.store.commit()
        return {
            "caso_id": case_id,
            "hash_pacote": package_hash,
            "arquivo_json": json_path,
            "arquivo_md": md_path,
            "evidencia_faltante": missing,
            "total_evidencias": len(items_out),
        }

    # ---- textos ---------------------------------------------------------------
    def _statement_of_facts(self, finding: dict[str, Any], asset: dict[str, Any] | None,
                            channel: dict[str, Any] | None) -> str:
        ftype = FindingType(finding["finding_type"])
        asset_desc = (
            f"ativo oficial '{asset['label'] or asset['value']}' ({asset['asset_type']})"
            if asset
            else "ativo protegido do titular"
        )
        base = (
            f"Declara-se que o recurso indicado foi identificado em {finding['created_at']} "
            f"como {ftype.value.replace('_', ' ')} contra {asset_desc}. "
            f"A evidência foi preservada com data/hora e hash de integridade. "
            f"O pedido é encaminhado pelo canal oficial informado, com fundamento em "
            f"'{channel['policy_basis'] if channel and channel.get('policy_basis') else 'política de abuso da plataforma'}'. "
            "Solicita-se a análise e a remoção do conteúdo abusivo, bem como a confirmação de recebimento."
        )
        if finding.get("origin") == "hunting":
            base += " O achado origina-se de atividade interna de threat hunting."
        return base

    def _render_markdown(self, manifest: dict[str, Any]) -> str:
        lines: list[str] = []
        lines.append(f"# Pacote de takedown — {manifest['caso_id']}")
        lines.append("")
        lines.append(f"- Gerado em: {manifest['gerado_em']}")
        lines.append(f"- Gerado por: {manifest['gerado_por']}")
        lines.append(f"- Hash do pacote: `{manifest['hash_pacote']}`")
        lines.append("")
        a = manifest["achado"]
        lines.append("## Achado")
        lines.append(f"- Tipo: {a['tipo']}")
        lines.append(f"- Título: {a['titulo']}")
        lines.append(f"- Severidade: {a['severidade']} | Confiança: {a['confianca']} | Score: {a['score']}")
        lines.append(f"- Fonte: {a['fonte']} ({a['url_fonte']})")
        lines.append("")
        if manifest.get("canal_oficial"):
            c = manifest["canal_oficial"]
            lines.append("## Canal oficial")
            lines.append(f"- Plataforma: {c['plataforma']} ({c['tipo_plataforma']})")
            lines.append(f"- Canal: {c['tipo_canal']} — {c['contato']}")
            lines.append(f"- Fundamento: {c['fundamento']}")
            lines.append(f"- SLA: primeira resposta {c['sla_primeira_resposta_h']}h / resolução {c['sla_resolucao_h']}h")
            lines.append("")
        lines.append("## Evidências")
        for ev in manifest["evidencias"]:
            lines.append(f"- [{ev['tipo']}] {ev['valor']} (sha256: {ev['sha256']}, capturado: {ev['capturado_em']})")
        lines.append("")
        lines.append("## Declaração dos fatos")
        lines.append(manifest["declaracao_dos_fatos"])
        lines.append("")
        lines.append("## Checklist")
        for chk in manifest["checklist"]:
            lines.append(f"- [{'x' if chk['atendido'] else ' '}] {chk['item']}")
        lines.append("")
        return "\n".join(lines)