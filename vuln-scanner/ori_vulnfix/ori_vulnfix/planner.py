"""RemediationPlanner: achado + correcao -> plano controlado.

O planejador NAO executa nada. Ele monta o plano, com:
- dry-run por padrao (`policy.dry_run`);
- passos ordenados por grupo (canario -> piloto -> producao) e por risco
  (KEV > EPSS > CVSS > criticidade do ativo);
- sequencia obrigatoria por host: validar alvo/inventario, snapshot previo,
  aplicar correcao, verificacao local, re-teste agendado;
- janela de manutencao: fora da janela o plano fica 'aguardando_janela' e
  nunca e liberado para execucao;
- impacto estimado por passo (servico, reinicio, tempo, risco de quebra);
- plano de rollback embutido por host;
- bloqueio do plano quando: host fora do inventario, host desabilitado,
  tenant divergente, snapshot impossivel, reinicio nao permitido, correcao
  sem versao alvo (ou sem valor de configuracao).

O digest do plano usa `approvals.compute_plan_digest` (conteudo imutavel),
para que planejador, aprovacao e executor falem a mesma lingua.
"""
from __future__ import annotations

import dataclasses as dc

from .approvals import compute_plan_digest
from .models import (FindingRef, GROUP_ORDER, Plan, PlanStatus, PlanStep,
                     RemediationKind, StepStatus, iso, new_id, utcnow)
from .policy import (PLAN_BLOCKED, PLAN_WAITING_WINDOW, PlanPolicy)
from .resolver import (FixResolver, TARGET_CONFIG, TARGET_OS, TARGET_PACKAGE)

ACTION_VALIDATE = "validar_alvo"
ACTION_SNAPSHOT = "snapshot"
ACTION_APPLY = "aplicar_correcao"
ACTION_VERIFY = "verificar_local"
ACTION_RETEST = "agendar_reteste"

CRITICALITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


class PlannerError(Exception):
    pass


@dc.dataclass
class PlannedStep(PlanStep):
    """Passo do plano: estende PlanStep com acao, ordem, impacto e rollback.

    `kind` = natureza do passo:
      - nos passos de ciclo: "validacao" | "snapshot" | "verificacao" | "reteste"
      - no passo de aplicacao: o tipo de correcao (patch | config | mitigation)
    `action` = acao canonica do ciclo (constantes ACTION_*).
    """
    action: str = ACTION_APPLY
    order: int = 0
    impact: dict = dc.field(default_factory=dict)
    rollback: dict = dc.field(default_factory=dict)
    depends_on: list = dc.field(default_factory=list)


def inventory_index(inventory) -> dict:
    """Aceita lista de HostTarget/dicts ou dict host -> dict."""
    out: dict = {}
    if isinstance(inventory, dict):
        items = list(inventory.values())
    else:
        items = list(inventory or [])
    for item in items:
        data = dc.asdict(item) if dc.is_dataclass(item) else dict(item)
        host = data.get("host")
        if host:
            out[str(host)] = data
    return out


class RemediationPlanner:
    """Monta o plano de remediacao a partir de achados e inventario."""

    def __init__(self, policy: PlanPolicy | None = None,
                 resolver: FixResolver | None = None, clock=utcnow):
        self.policy = policy or PlanPolicy()
        self.resolver = resolver
        self.clock = clock

    # ------------------------------------------------------------ publico
    def build_plan(self, findings, inventory, resolver=None, policy=None, *,
                   actor: str = "sistema", now=None, title: str = "",
                   plan_id: str | None = None) -> Plan:
        resolver = resolver or self.resolver
        if resolver is None:
            raise PlannerError("resolver obrigatorio para montar o plano")
        policy = policy or self.policy
        policy.validate()
        now = now or self.clock()
        inv = inventory_index(inventory)

        blockers: list = []
        warnings: list = []
        mitigations: list = []
        planned: dict = {}          # host -> [(finding, resolution)]
        finding_ids: list = []
        tenants: set = set()

        for raw in findings or []:
            finding = raw if isinstance(raw, FindingRef) else FindingRef.from_scanner(dict(raw))
            finding_ids.append(finding.id)
            if finding.tenant_id:
                tenants.add(finding.tenant_id)
            host_data = inv.get(finding.host)
            if host_data is None:
                blockers.append({"tipo": "host_fora_do_inventario",
                                 "host": finding.host, "finding": finding.id})
                continue
            if not host_data.get("enabled", True):
                blockers.append({"tipo": "host_desabilitado", "host": finding.host})
                continue
            host_tenant = host_data.get("tenant_id")
            if host_tenant and finding.tenant_id and host_tenant != finding.tenant_id:
                blockers.append({"tipo": "tenant_divergente", "host": finding.host,
                                 "finding": finding.id})
                continue

            resolution = resolver.resolve(finding, host_data)
            if not resolution.found:
                mitigations.append({"finding_id": finding.id, "host": finding.host,
                                    "motivo": resolution.reason,
                                    "mitigacao": resolution.mitigation})
                warnings.append({"tipo": "sem_correcao", "host": finding.host,
                                 "finding": finding.id, "motivo": resolution.reason})
                continue

            option = resolution.option
            target = resolution.target or {}
            if policy.exigir_snapshot and (not option.pre_snapshot or
                                           host_data.get("snapshot_supported", True) is False):
                blockers.append({"tipo": "sem_snapshot", "host": finding.host,
                                 "finding": finding.id})
            if option.requires_reboot and not policy.permitir_reboot:
                blockers.append({"tipo": "reinicio_nao_permitido",
                                 "host": finding.host, "finding": finding.id})
            if target.get("type") in (TARGET_PACKAGE, TARGET_OS) and not target.get("to_version"):
                blockers.append({"tipo": "sem_versao_alvo", "host": finding.host,
                                 "finding": finding.id})
            if target.get("type") == TARGET_CONFIG and not target.get("config_value"):
                blockers.append({"tipo": "sem_valor_config", "host": finding.host,
                                 "finding": finding.id})
            planned.setdefault(finding.host, []).append((finding, resolution))

        if len(tenants) > 1:
            blockers.append({"tipo": "tenant_multiplo", "tenants": sorted(tenants)})

        hosts = sorted(planned)
        groups = self._assign_groups(hosts, inv, policy)
        steps: list = []
        rollback_by_host: dict = {}

        for host in sorted(hosts, key=lambda h: (GROUP_ORDER.get(groups[h], 9), h)):
            items = sorted(
                planned[host],
                key=lambda pair: tuple(-x for x in (pair[1].risk.get("order") or (0, 0, 0, 0))))
            host_steps = self._steps_for_host(host, items, groups[host], policy, inv[host])
            steps.extend(host_steps)
            rollback_by_host[host] = {
                "snapshot_obrigatorio": any(s.action == ACTION_SNAPSHOT and
                                            s.snapshot_required for s in host_steps),
                "itens": [s.rollback for s in host_steps
                          if s.action == ACTION_APPLY and s.rollback],
            }

        if len(steps) > int(policy.max_steps):
            blockers.append({"tipo": "passos_acima_do_limite",
                             "passos": len(steps), "limite": int(policy.max_steps)})

        window = policy.window
        in_window = True if window is None else window.contains(now)
        next_open = None if in_window else window.next_open(now)

        if blockers:
            status = PLAN_BLOCKED
        elif not steps:
            status = PlanStatus.DRAFT.value
        elif not in_window:
            status = PLAN_WAITING_WINDOW
        else:
            status = PlanStatus.PENDING.value

        batch_size = max(1, int(policy.max_hosts_por_lote))
        ordered_hosts = [h for name in ("canario", "piloto", "producao")
                         for h in hosts if groups.get(h) == name]
        lotes = [ordered_hosts[i:i + batch_size]
                 for i in range(0, len(ordered_hosts), batch_size)]

        plan = Plan(
            id=plan_id or new_id("pln"),
            tenant_id=sorted(tenants)[0] if len(tenants) == 1 else "",
            title=title or f"Plano de remediacao ({len(steps)} passos)",
            finding_ids=sorted(set(finding_ids)),
            steps=steps,
            status=status,
            created_by=actor,
            created_at=iso(now),
            window=window.to_dict() if window else None,
            canary_host=next((h for h in hosts if groups.get(h) == "canario"), None),
            risk={
                "dry_run": bool(policy.dry_run),
                "bloqueios": blockers,
                "avisos": warnings,
                "mitigacoes": mitigations,
                "lotes": lotes,
                "grupos": {h: groups[h] for h in hosts},
                "rollback_por_host": rollback_by_host,
                "exigir_aprovacao": bool(policy.exigir_aprovacao),
                "parar_em_falha": bool(policy.parar_em_falha),
                "janela": window.to_dict() if window else None,
                "na_janela": bool(in_window),
                "proxima_janela": iso(next_open) if next_open else None,
                "resumo": {"achados": len(set(finding_ids)), "hosts": len(hosts),
                           "passos": len(steps), "mitigacoes": len(mitigations),
                           "bloqueios": len(blockers)},
            },
            notes=("dry-run: nenhuma alteracao sera aplicada" if policy.dry_run else ""),
        )
        # Digest pelo conteudo imutavel (mesma regra da aprovacao/execucao).
        plan.digest = compute_plan_digest(plan)
        return plan

    # ------------------------------------------------------------ interno
    def _assign_groups(self, hosts, inv, policy) -> dict:
        explicit = {}
        for host in hosts:
            value = str(inv[host].get("group") or "").strip().lower()
            if value in GROUP_ORDER:
                explicit[host] = value

        canary = [h for h in hosts if explicit.get(h) == "canario"]
        rest = [h for h in hosts if h not in canary]
        if not canary and rest:
            count = policy.canary.count(len(rest))
            ordered = sorted(rest, key=lambda h: (
                CRITICALITY_RANK.get(str(inv[h].get("criticality") or "medium").lower(), 2), h))
            canary = ordered[:count]
        rest = [h for h in hosts if h not in canary]

        pilot = [h for h in rest if explicit.get(h) == "piloto"]
        remaining = [h for h in rest if h not in pilot]
        if not pilot and remaining and policy.pilot_percent > 0:
            count = int(round(len(remaining) * policy.pilot_percent / 100.0))
            if count > 0:
                pilot = remaining[:count]

        groups = {}
        for host in hosts:
            if host in canary:
                groups[host] = "canario"
            elif host in pilot:
                groups[host] = "piloto"
            else:
                groups[host] = "producao"
        return groups

    def _steps_for_host(self, host, items, group, policy, host_data) -> list:
        steps: list = []
        all_findings = [f.id for f, _ in items]
        snapshot_required = bool(policy.exigir_snapshot) or any(
            r.option.pre_snapshot for _, r in items)

        validate = PlannedStep(
            id=new_id("stp"), host=host, kind="validacao", action=ACTION_VALIDATE,
            finding_ids=list(all_findings), group=group, snapshot_required=False,
            impact={"servico_afetado": "", "reinicio": False, "tempo_estimado_min": 0,
                    "risco_quebra": "nulo",
                    "motivo": "confere inventario, tenant e escopo antes de tocar no host"},
            rollback={})
        steps.append(validate)

        snapshot = PlannedStep(
            id=new_id("stp"), host=host, kind="snapshot", action=ACTION_SNAPSHOT,
            finding_ids=list(all_findings), group=group,
            snapshot_required=snapshot_required,
            impact={"servico_afetado": "host", "reinicio": False,
                    "tempo_estimado_min": 5, "risco_quebra": "baixo",
                    "motivo": "ponto de restauracao antes de qualquer mudanca"},
            rollback={"acao": "restaurar_snapshot", "obrigatorio": True})
        steps.append(snapshot)

        previous = snapshot.id
        for finding, resolution in items:
            option = resolution.option
            target = resolution.target or {}
            impact = self._impact(finding, resolution, host_data)
            rollback = self._rollback_for(finding, resolution, host_data)

            apply_step = PlannedStep(
                id=new_id("stp"), host=host, kind=option.kind, action=ACTION_APPLY,
                package=str(target.get("package") or ""),
                from_version=str(target.get("from_version") or finding.version or ""),
                to_version=str(target.get("to_version") or ""),
                requires_reboot=bool(option.requires_reboot),
                snapshot_required=snapshot_required,
                finding_ids=[finding.id], group=group,
                status=StepStatus.PENDING.value,
                output=("dry-run: nenhuma alteracao aplicada" if policy.dry_run else ""),
                impact=impact, rollback=rollback, depends_on=[previous])
            steps.append(apply_step)

            verify_step = PlannedStep(
                id=new_id("stp"), host=host, kind="verificacao", action=ACTION_VERIFY,
                package=str(target.get("package") or ""),
                from_version=str(target.get("from_version") or ""),
                to_version=str(target.get("to_version") or ""),
                finding_ids=[finding.id], group=group, snapshot_required=False,
                impact={"servico_afetado": impact["servico_afetado"], "reinicio": False,
                        "tempo_estimado_min": 2, "risco_quebra": "nulo",
                        "motivo": "confere versao/configuracao local apos a correcao"},
                rollback={}, depends_on=[apply_step.id])
            steps.append(verify_step)
            previous = verify_step.id

        retest = PlannedStep(
            id=new_id("stp"), host=host, kind="reteste", action=ACTION_RETEST,
            finding_ids=list(all_findings), group=group, snapshot_required=False,
            impact={"servico_afetado": "host", "reinicio": False,
                    "tempo_estimado_min": 0, "risco_quebra": "nulo",
                    "motivo": "novo scan confirma ou reabre o achado (nada fecha por declaracao)"},
            rollback={}, depends_on=[previous])
        steps.append(retest)

        for index, step in enumerate(steps, start=1):
            step.order = index
        return steps

    def _impact(self, finding, resolution, host_data) -> dict:
        option = resolution.option
        target = resolution.target or {}
        evidence = resolution.evidence or {}
        service = (target.get("service") or finding.product or
                   host_data.get("host") or "")
        reboot = bool(option.requires_reboot)
        minutes = int(evidence.get("tempo_estimado_min") or (8 if reboot else 3))
        break_risk = str(evidence.get("risco_quebra") or
                         ("medio" if reboot else "baixo"))
        return {"servico_afetado": service, "reinicio": reboot,
                "tempo_estimado_min": minutes, "risco_quebra": break_risk,
                "motivo": ("reinicio necessario" if reboot
                           else "mudanca sem reinicio do host")}

    def _rollback_for(self, finding, resolution, host_data) -> dict:
        option = resolution.option
        target = resolution.target or {}
        data = dict(option.rollback or {})
        if target.get("type") == TARGET_CONFIG:
            data.setdefault("acao", "restaurar_config")
            data.setdefault("chave", str(target.get("config_key") or ""))
            data.setdefault("valor_anterior", "valor_anterior_desconhecido")
        elif target.get("type") == TARGET_OS:
            data.setdefault("acao", "restaurar_snapshot")
        else:
            data.setdefault("acao", "reverter_pacote")
            data.setdefault("pacote", str(target.get("package") or ""))
            data.setdefault("versao", str(target.get("from_version") or ""))
            data.setdefault("gerenciador", str(host_data.get("package_manager") or ""))
        data["snapshot_obrigatorio"] = bool(option.pre_snapshot)
        return data