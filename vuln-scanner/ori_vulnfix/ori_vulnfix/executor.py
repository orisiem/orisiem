"""Execucao controlada do plano de remediacao (ORI VULN REMEDIATION).

Garantias:
- so executa plano APROVADO, com aprovacao valida (digest do conteudo +
  prazo) e dentro da janela de manutencao;
- dry-run por padrao: simula, registra a Execution e NAO altera o plano
  (nem passos, nem status) — a simulacao nao pode invalidar a aprovacao;
- ordem canario -> piloto -> producao;
- parada automatica em falha: lote travado, hosts restantes 'pulado';
- verificacao local apos cada aplicacao antes de avancar;
- rollback automatico por host quando a verificacao falha (modo real);
- cada passo auditado; Execution/StepResult gravados no store.
"""
from __future__ import annotations

import dataclasses as dc

from . import audit as A
from . import rbac
from .approvals import (ApprovalService, compute_plan_digest,
                        steps_as_dicts)
from .audit import AuditLog
from .models import (Execution, FindingRef, GROUP_ORDER, PlanStatus,
                     RemediationKind, StepResult, StepStatus, iso, new_id,
                     utcnow)
from .planner import (ACTION_APPLY, ACTION_RETEST, ACTION_SNAPSHOT,
                      ACTION_VALIDATE, ACTION_VERIFY)
from .policy import MaintenanceWindow, PlanPolicy, PolicyError
from .rbac import AccessDenied
from .resolver import TARGET_CONFIG, TARGET_OS, TARGET_PACKAGE
from .rollback import RollbackService, config_adjustment, target_type
from .vault import VaultError, validate_ref
from .versions import VersionError, compare

HOST_PENDING = "pendente"
HOST_RUNNING = "em_andamento"
HOST_DONE = "concluido"
HOST_FAILED = "falhou"
HOST_SKIPPED = "pulado"

EXEC_RUNNING = "executando"
EXEC_DONE = "concluida"
EXEC_PARTIAL = "parcial"
EXEC_FAILED = "falhou"
EXEC_SIMULATED = "simulacao"


class ExecutorError(Exception):
    pass


def step_as_dict(step) -> dict:
    if dc.is_dataclass(step):
        return dc.asdict(step)
    return dict(step)


def hydrate_config_steps(plan: dict, findings, resolver) -> dict:
    """Compatibilidade aditiva com o planejador (PARTE 2).

    O planejador grava a chave da configuracao em `rollback.chave`, mas nao
    grava o valor alvo no passo. Esta funcao re-resolve os achados no
    catalogo e completa `config_key`, `config_value` e `to_version` nos
    passos de APLICAR e de VERIFICAR (marcando `kind = config`). Recusa
    plano ja aprovado (trava por digest) e recalcula o digest. Deve ser
    chamada antes da submissao/aprovacao.
    """
    if plan.get("approvals"):
        raise ExecutorError(
            "plano ja aprovado: hidratacao recusada (trava por digest)")
    by_id = {}
    for item in findings or []:
        doc = item if isinstance(item, dict) else dc.asdict(item)
        if doc.get("id"):
            by_id[doc["id"]] = doc
    changed = False
    for step in plan.get("steps") or []:
        if not isinstance(step, dict):
            continue
        action = step.get("action")
        if action not in (ACTION_APPLY, ACTION_VERIFY):
            continue
        if action == ACTION_APPLY and \
                step.get("kind") != RemediationKind.CONFIG.value:
            continue
        if step.get("config_value"):
            continue
        for fid in step.get("finding_ids") or []:
            doc = by_id.get(fid)
            if doc is None:
                continue
            resolution = resolver.resolve(FindingRef.from_scanner(doc))
            if resolution.found and (resolution.target or {}).get("type") == TARGET_CONFIG:
                step["kind"] = RemediationKind.CONFIG.value
                step["config_key"] = resolution.target.get("config_key", "")
                step["config_value"] = resolution.target.get("config_value", "")
                step["to_version"] = resolution.target.get("config_value", "")
                changed = True
                break
    if changed:
        plan["digest"] = compute_plan_digest(plan)
    return plan


class RemediationExecutor:
    def __init__(self, store, agent, policy=None, audit=None, clock=utcnow):
        self.store = store
        self.agent = agent
        self.policy = policy or PlanPolicy()
        self.audit = audit or AuditLog(store)
        self.clock = clock
        self.approvals = ApprovalService(store, audit=self.audit, clock=clock)
        self.rollback = RollbackService(store, agent, audit=self.audit,
                                        clock=clock)

    # ------------------------------------------------------------ helpers
    def _role(self, role) -> str:
        return getattr(role, "value", str(role))

    def _deny(self, tenant_id, plan_id, actor, role, motivo):
        self.audit.record(action=A.A_ACCESS_DENIED, actor=actor,
                          role=self._role(role), tenant_id=tenant_id,
                          subject=plan_id,
                          detail={"acao": "executar", "motivo": motivo})
        raise AccessDenied(motivo)

    def _block(self, tenant_id, plan_id, actor, role, motivo):
        self.audit.record(action=A.A_PLAN_BLOCKED, actor=actor,
                          role=self._role(role), tenant_id=tenant_id,
                          subject=plan_id, detail={"motivo": motivo})
        raise ExecutorError(motivo)

    # -------------------------------------------------------------- run
    def run(self, tenant_id, plan_id, actor, role="operator", dry_run=None,
            now=None, auto_rollback=True) -> dict:
        now = now or self.clock()
        plan = self.store.get(tenant_id, "plan", plan_id)
        if plan is None:
            raise ExecutorError(f"plano {plan_id} nao encontrado")

        ok, why = rbac.can_execute_plan(role, plan.get("created_by", ""), actor,
                                        plan.get("status", ""))
        if not ok:
            self._deny(tenant_id, plan_id, actor, role, why)

        risk = plan.get("risk") or {}
        exigir_aprovacao = bool(risk.get("exigir_aprovacao",
                                         self.policy.exigir_aprovacao))
        parar_em_falha = bool(risk.get("parar_em_falha",
                                       self.policy.parar_em_falha))

        computed = compute_plan_digest(plan)
        if exigir_aprovacao:
            approval, why = self.approvals.approval_state(plan, now)
            if approval is None:
                self._block(tenant_id, plan_id, actor, role,
                            f"execucao recusada: {why}")
            if approval.get("plan_digest") != computed:
                self._block(tenant_id, plan_id, actor, role,
                            "execucao recusada: plano alterado apos aprovacao "
                            "(digest divergente)")
        elif plan.get("digest") and plan["digest"] != computed:
            self._block(tenant_id, plan_id, actor, role,
                        "execucao recusada: plano alterado apos criacao "
                        "(digest divergente)")

        window_doc = plan.get("window") or risk.get("janela")
        if window_doc:
            try:
                window = MaintenanceWindow.from_dict(window_doc)
            except PolicyError as exc:
                raise ExecutorError(f"janela invalida no plano: {exc}") from exc
            if not window.contains(now):
                nxt = window.next_open(now)
                self.audit.record(action=A.A_EXEC_ABORT, actor=actor,
                                  role=self._role(role), tenant_id=tenant_id,
                                  subject=plan_id,
                                  detail={"motivo": "fora_da_janela",
                                          "proxima": iso(nxt) if nxt else ""})
                raise ExecutorError("fora da janela de manutencao: execucao recusada")

        dry_default = bool(risk.get("dry_run", self.policy.dry_run))
        dry = dry_default if dry_run is None else bool(dry_run)
        mode = EXEC_SIMULATED if dry else "real"

        # Copias locais: em dry-run nada disso e gravado no plano.
        steps = [step_as_dict(s) for s in (plan.get("steps") or [])]
        groups = risk.get("grupos") or {}

        def _order(step):
            host = step.get("host", "")
            group = step.get("group") or groups.get(host, "producao")
            return (GROUP_ORDER.get(group, 9), host, int(step.get("order") or 0))

        steps.sort(key=_order)

        execution = dc.asdict(Execution(
            id=new_id("exe"), plan_id=plan_id, tenant_id=tenant_id, actor=actor,
            mode=mode, status=EXEC_RUNNING, started_at=iso(now), finished_at="",
            results=[], aborted_reason=""))
        execution["host_status"] = {}
        execution["dry_run"] = dry
        execution["rollbacks"] = []

        self.audit.record(action=A.A_EXEC_DRYRUN if dry else A.A_EXEC_START,
                          actor=actor, role=self._role(role), tenant_id=tenant_id,
                          subject=plan_id,
                          detail={"execucao": execution["id"], "passos": len(steps),
                                  "modo": mode})

        results: list = []
        host_status: dict = {}
        aborted = ""
        hosts_order: list = []
        for step in steps:
            if step["host"] not in hosts_order:
                hosts_order.append(step["host"])

        for host in hosts_order:
            host_steps = [s for s in steps if s["host"] == host]
            if aborted:
                host_status[host] = HOST_SKIPPED
                for step in host_steps:
                    results.append(self._result(step, StepStatus.SKIPPED.value,
                                                "lote travado por falha anterior"))
                    step["status"] = StepStatus.SKIPPED.value
                    step["output"] = "lote travado por falha anterior"
                continue

            host_status[host] = HOST_RUNNING
            host_doc = self.store.get(tenant_id, "host", host) or {}
            self._bind(host, host_doc, tenant_id, actor, role)
            failed = False

            for step in host_steps:
                if aborted:
                    results.append(self._result(step, StepStatus.SKIPPED.value,
                                                "lote travado por falha anterior"))
                    step["status"] = StepStatus.SKIPPED.value
                    step["output"] = "lote travado por falha anterior"
                    continue

                res = self._run_step(step, host_doc, dry, tenant_id, actor, role)
                results.append(res)
                step["status"] = res["status"]
                step["output"] = res["output"]
                step["exit_code"] = res.get("exit_code")
                step["started_at"] = res.get("started_at")
                step["finished_at"] = res.get("finished_at")
                if res.get("snapshot_id"):
                    step["snapshot_id"] = res["snapshot_id"]
                self.audit.record(action=A.A_EXEC_STEP, actor=actor,
                                  role=self._role(role), tenant_id=tenant_id,
                                  subject=step["id"],
                                  detail={"host": host, "acao": step.get("action"),
                                          "status": res["status"]})

                if res["status"] == StepStatus.FAILED.value:
                    failed = True
                    if not dry and auto_rollback:
                        # Errata A: rollback recebe a visao do plano com os
                        # status correntes dos passos (nao o documento antigo).
                        plan_view = dict(plan)
                        plan_view["steps"] = steps
                        record = self.rollback.rollback_host(
                            tenant_id, plan_view, host, actor=actor, role=role,
                            reason=(f"falha no passo {step['id']} "
                                    f"({step.get('action')})"),
                            now=now)
                        execution["rollbacks"].append(record)
                        if record.get("status") in ("revertido", "parcial"):
                            for hs in host_steps:
                                if hs.get("action") == ACTION_APPLY and \
                                        hs.get("status") in (
                                            StepStatus.DONE.value,
                                            StepStatus.FAILED.value):
                                    hs["status"] = StepStatus.ROLLED_BACK.value
                    if parar_em_falha:
                        aborted = (f"falha no host {host}: passo {step['id']} "
                                   f"({step.get('action')})")

            host_status[host] = HOST_FAILED if failed else HOST_DONE

        execution["results"] = results
        execution["host_status"] = host_status
        execution["finished_at"] = iso(self.clock())

        # ------------------------------------------------ dry-run: nao grava plano
        if dry:
            execution["status"] = EXEC_SIMULATED
            execution["plan_status_preservado"] = plan.get("status")
            self.store.put(tenant_id, "execution", execution, execution["id"])
            self.audit.record(action=A.A_EXEC_END, actor=actor,
                              role=self._role(role), tenant_id=tenant_id,
                              subject=plan_id,
                              detail={"execucao": execution["id"],
                                      "status": execution["status"],
                                      "modo": "simulacao",
                                      "plano_alterado": False})
            return execution

        # ------------------------------------------------ execucao real
        failed_hosts = [h for h, v in host_status.items() if v == HOST_FAILED]
        if aborted:
            any_done = any(v == HOST_DONE for v in host_status.values())
            rollbacks = execution.get("rollbacks") or []
            all_rolled = bool(rollbacks) and all(
                r.get("status") == "revertido" for r in rollbacks)
            execution["aborted_reason"] = aborted
            if any_done:
                execution["status"] = EXEC_PARTIAL
                plan_status = PlanStatus.PARTIAL.value
            elif all_rolled:
                execution["status"] = EXEC_FAILED
                plan_status = PlanStatus.ROLLED_BACK.value
            else:
                execution["status"] = EXEC_FAILED
                plan_status = PlanStatus.FAILED.value
        elif failed_hosts:
            any_done = any(v == HOST_DONE for v in host_status.values())
            execution["status"] = EXEC_PARTIAL if any_done else EXEC_FAILED
            plan_status = (PlanStatus.PARTIAL.value if any_done
                           else PlanStatus.FAILED.value)
        else:
            execution["status"] = EXEC_DONE
            plan_status = PlanStatus.EXECUTED.value

        plan["status"] = plan_status
        plan["steps"] = steps
        plan["last_execution_id"] = execution["id"]
        plan["executed_at"] = iso(now)
        # O digest do conteudo nao muda (campos de execucao ficam fora dele).
        self.store.put(tenant_id, "plan", plan, plan_id)
        self.store.put(tenant_id, "execution", execution, execution["id"])

        self.audit.record(action=A.A_EXEC_ABORT if aborted else A.A_EXEC_END,
                          actor=actor, role=self._role(role), tenant_id=tenant_id,
                          subject=plan_id,
                          detail={"execucao": execution["id"],
                                  "status": execution["status"],
                                  "hosts": host_status, "abortado": aborted})
        return execution

    # ------------------------------------------------------------ interno
    def _bind(self, host, host_doc, tenant_id, actor, role):
        if hasattr(self.agent, "bind_host"):
            try:
                self.agent.bind_host(host, host_doc)
            except Exception:
                pass
        ref = (host_doc or {}).get("credential_ref")
        if ref:
            try:
                validate_ref(ref)
            except VaultError as exc:
                raise ExecutorError(
                    f"credencial invalida para {host}: {exc}") from exc
            self.audit.record(action=A.A_CRED_USE, actor=actor,
                              role=self._role(role), tenant_id=tenant_id,
                              subject=host,
                              detail={"tipo_referencia": ref.split(":", 1)[0],
                                      "segredo_exposto": False})

    def _result(self, step, status, output, exit_code=None,
                snapshot_id=None) -> dict:
        stamp = iso(self.clock())
        return dc.asdict(StepResult(step_id=step["id"], host=step["host"],
                                    status=status, exit_code=exit_code,
                                    output=output, started_at=stamp,
                                    finished_at=stamp, snapshot_id=snapshot_id))

    def _run_step(self, step, host_doc, dry, tenant_id, actor, role) -> dict:
        action = step.get("action")
        host = step["host"]
        started = iso(self.clock())

        def done(output, exit_code=0, snapshot_id=None):
            return dc.asdict(StepResult(
                step_id=step["id"], host=host, status=StepStatus.DONE.value,
                exit_code=exit_code, output=output, started_at=started,
                finished_at=iso(self.clock()), snapshot_id=snapshot_id))

        def failed(output, exit_code=1):
            return dc.asdict(StepResult(
                step_id=step["id"], host=host, status=StepStatus.FAILED.value,
                exit_code=exit_code, output=output, started_at=started,
                finished_at=iso(self.clock()), error=output))

        if dry:
            snap = (f"sim_{step['id']}"
                    if action == ACTION_SNAPSHOT and step.get("snapshot_required")
                    else None)
            return done(f"simulacao (dry-run): {action} nao aplicado",
                        snapshot_id=snap)

        try:
            if action == ACTION_VALIDATE:
                if not host_doc:
                    return failed("host fora do inventario")
                if not host_doc.get("enabled", True):
                    return failed("host desabilitado no inventario")
                if host_doc.get("tenant_id") and host_doc["tenant_id"] != tenant_id:
                    return failed("host pertence a outro tenant")
                return done("alvo validado contra o inventario")

            if action == ACTION_SNAPSHOT:
                if not step.get("snapshot_required"):
                    return done("snapshot nao exigido pelo plano")
                out = self.agent.snapshot(host)
                if not out.get("ok"):
                    return failed(out.get("output") or "falha ao criar snapshot",
                                  out.get("exit_code") or 1)
                snapshot_id = out.get("snapshot_id", "")
                self.audit.record(action=A.A_SNAPSHOT, actor=actor,
                                  role=self._role(role), tenant_id=tenant_id,
                                  subject=host,
                                  detail={"snapshot": snapshot_id,
                                          "passo": step["id"]})
                return done(out.get("output") or f"snapshot {snapshot_id} criado",
                            snapshot_id=snapshot_id)

            if action == ACTION_APPLY:
                kind = target_type(step)
                if kind == TARGET_CONFIG:
                    ajuste = config_adjustment(step)
                    if not ajuste["chave"] or not ajuste["valor"]:
                        return failed(
                            "passo de configuracao incompleto (chave/valor)")
                    out = self.agent.aplicar_config(host, ajuste)
                elif kind == TARGET_OS:
                    try:
                        out = self.agent.aplicar_atualizacao_so(
                            host, step.get("to_version") or None)
                    except TypeError:
                        out = self.agent.aplicar_atualizacao_so(host)
                else:
                    if not step.get("package") or not step.get("to_version"):
                        return failed("passo de pacote sem pacote/versao alvo")
                    out = self.agent.aplicar_pacote(host, step["package"],
                                                    step["to_version"])
                if not out.get("ok"):
                    return failed(out.get("output") or "falha ao aplicar correcao",
                                  out.get("exit_code") or 1)
                return done(out.get("output") or "correcao aplicada")

            if action == ACTION_VERIFY:
                kind = target_type(step)
                if kind == TARGET_CONFIG:
                    ajuste = config_adjustment(step)
                    out = self.agent.verificar_config(host, ajuste)
                    if out.get("ok") is False:
                        return failed(out.get("output") or "falha na verificacao")
                    valor = str(out.get("valor") or "")
                    if valor != ajuste["valor"]:
                        return failed(
                            f"configuracao nao confirmada: esperado "
                            f"{ajuste['valor']!r}, encontrado {valor!r}")
                    return done(f"configuracao confirmada: "
                                f"{ajuste['chave']}={valor}")

                pacote = str(step.get("package") or "")
                out = self.agent.verificar_versao(host, pacote)
                if out.get("ok") is False:
                    return failed(out.get("output") or "falha na verificacao")
                versao = str(out.get("versao") or "")
                alvo = str(step.get("to_version") or "")
                if alvo:
                    if not versao:
                        return failed(
                            f"verificacao nao retornou versao de {pacote}")
                    try:
                        if compare(versao, alvo) < 0:
                            return failed(
                                f"versao {versao} ainda inferior ao alvo {alvo}")
                    except VersionError:
                        if versao != alvo:
                            return failed(
                                f"versao {versao} diferente do alvo {alvo}")
                return done(f"versao confirmada: {pacote} {versao or 'ok'}")

            if action == ACTION_RETEST:
                return done("re-teste agendado (RetestService)")

            return failed(f"acao desconhecida: {action!r}")
        except ExecutorError:
            raise
        except Exception as exc:          # falha do agente nao derruba o executor
            return failed(f"erro no adaptador: {exc}")

    def history(self, tenant_id, plan_id=None) -> list:
        items = self.store.list(tenant_id, "execution")
        if plan_id:
            items = [e for e in items if e.get("plan_id") == plan_id]
        return items