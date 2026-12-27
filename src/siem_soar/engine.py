"""Orquestração: evento -> regras -> correlação -> alerta -> SOAR."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable

from .connectors import default_registry
from .correlation import Correlator
from .cti import IndicatorStore
from .models import Alert, Event
from .playbooks import (Approval, Execution, Playbook, PlaybookExecutor,
                        load_playbooks)
from .rules import Rule, load_rules
from .tenancy import normalize_tenant_id


class Engine:
    """Orquestra regras de detecção, correlação, CTI opcional e playbooks SOAR por evento."""
    def __init__(self, rules: list[Rule], playbooks: list[Playbook] | None = None,
                 dry_run: bool = True, base_dir: str | Path = "saida-soar",
                 cti_store: IndicatorStore | None = None,
                 tenant_id: str = "", environment: str = "prod"):
        """Separa regras de detecção/correlação e monta executor SOAR e contadores; CTI é opt-in."""
        # Engine é por tenant: correlação/CTI nunca misturam clientes.
        # Slug validado ("all"/"../x"/caixa alta não viram tenant) e
        # saída SOAR em namespace próprio tenant/ambiente.
        self.tenant_id = normalize_tenant_id(tenant_id) if tenant_id else ""
        self.environment = (normalize_tenant_id(environment)
                            if self.tenant_id else "")
        self.detection_rules = [r for r in rules if not r.is_correlation]
        self.correlator = Correlator(rules)
        self.playbooks = playbooks or []
        out_dir = (Path(base_dir) / self.tenant_id / self.environment
                   if self.tenant_id else base_dir)
        self.executor = PlaybookExecutor(
            default_registry(dry_run=dry_run, base_dir=out_dir))
        self.dry_run = dry_run
        # CTI é opt-in: sem store, comportamento idêntico ao MVP anterior
        self.cti_store = cti_store
        self.stats = {"events": 0, "detections": 0, "alerts": 0, "executions": 0,
                      "cti_matches": 0, "refused_cross_tenant": 0}

    @classmethod
    def from_paths(cls, rules_dir: str | Path, playbooks_dir: str | Path | None = None,
                   **kwargs: Any) -> "Engine":
        """Carrega regras e playbooks dos diretórios dados e constrói o Engine."""
        return cls(load_rules([rules_dir]),
                   load_playbooks([playbooks_dir]) if playbooks_dir else [], **kwargs)

    def process(self, event: Event, approved_steps: Iterable[str] = (),
                approvals: Iterable[Approval] = (),
                approved_by: str = "") -> dict[str, Any]:
        """Retorna detecções, alertas (detecção+correlação) e execuções SOAR.

        Aprovação é de uso único no executor: a mesma aprovação não
        libera o passo destrutivo p/ todos os alertas do lote.
        """
        if self.tenant_id:
            # TODAS as marcas de escopo presentes precisam concordar:
            # tenant_id, ori.tenant_id, atributo e ambiente idem.
            marks = [(event.tenant_id, self.tenant_id),
                     (event.fields.get("tenant_id"), self.tenant_id),
                     (event.fields.get("ori.tenant_id"), self.tenant_id),
                     (event.environment, self.environment),
                     (event.fields.get("environment"), self.environment),
                     (event.fields.get("ori.environment"), self.environment)]
            for marked, expected in marks:
                if marked not in (None, "") and str(marked) != expected:
                    self.stats["refused_cross_tenant"] += 1
                    raise ValueError(
                        f"evento de outro escopo ({marked}) recusado em "
                        f"{self.tenant_id}/{self.environment} "
                        "(isolamento cross-tenant)")
            event.tenant_id, event.environment = self.tenant_id, self.environment
            event.fields.update({"ori.tenant_id": self.tenant_id,
                                 "tenant_id": self.tenant_id,
                                 "ori.environment": self.environment,
                                 "environment": self.environment})
        self.stats["events"] += 1
        # CTI antes das regras: threat.* já está no evento quando a
        # detecção roda (regra pode exigir IOC conhecido) e o contexto
        # do alerta carrega o indicador. Ordem dos alertas preservada.
        cti_matches = []
        if self.cti_store is not None:
            cti_matches = self.cti_store.enrich_event(event)
            self.stats["cti_matches"] += len(cti_matches)
        detections: list[Alert] = []
        alerts: list[Alert] = []
        for rule in self.detection_rules:
            if rule.match(event):
                alert = rule.alert_for(event)
                detections.append(alert)
                # regra com `alert: true` (ou level high/critical) alerta sozinha;
                # as demais alimentam só a correlação, sem ruído no SOC.
                if rule.raw.get("alert") or rule.level in ("high", "critical"):
                    alerts.append(alert)
                alerts.extend(self.correlator.feed(rule.id, event))
        self.stats["detections"] += len(detections)
        # match de IOC vira alerta (kind=cti) e pode disparar playbook
        alerts.extend(m.alert_for(event) for m in cti_matches)
        for alert in alerts:
            alert.tenant_id, alert.environment = self.tenant_id, self.environment
        executions: list[Execution] = []
        for alert in alerts:
            for playbook in self.playbooks:
                if playbook.triggered_by(alert):
                    executions.append(self.executor.run(
                        playbook, alert, approved_steps,
                        approvals=approvals, approved_by=approved_by))
        self.stats["alerts"] += len(alerts)
        self.stats["executions"] += len(executions)
        return {"event": event.to_dict(), "detections": [a.to_dict() for a in detections],
                "alerts": [a.to_dict() for a in alerts],
                "cti_matches": [m.to_dict() for m in cti_matches],
                "executions": [e.to_dict() for e in executions]}

    def process_many(self, events: Iterable[Event], **kwargs: Any) -> list[dict[str, Any]]:
        """Processa vários eventos em sequência e devolve a lista de resultados."""
        return [self.process(event, **kwargs) for event in events]
