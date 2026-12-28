"""Ponte com o ORI VULN SCANNER (ori_vulnscan) — contrato por injecao.

Nao importa o pacote do scanner de forma rigida: recebe funcoes/objetos
(providers e callbacks). Assim, o pacote continua funcionando se o scanner
nao estiver instalado, e o scanner continua fonte unica de deteccao.

Leitura: `ScannerReader` le o banco do scanner em modo somente-leitura
(tabela `docs`, kinds `finding` e `target`). Nao ha escrita no banco do
scanner por esta classe.

Escrita no ciclo de vida do achado: `make_finding_updater` devolve um
callback que atualiza o documento do achado no banco do scanner (status +
evento). O status 'mitigado' (da mitigacao) NAO e um estado do ciclo de vida
do scanner: por padrao ele NAO altera `status`; apenas registra
`mitigation_status` e o evento. 'resolvido'/'aberto' do re-teste sao
aplicados normalmente.
"""
from __future__ import annotations

import json
import os
import sqlite3

from .models import FindingRef, iso, utcnow
from .retest import RetestService

#: Mapeia status do remediador -> status do ciclo de vida do scanner.
#: None = nao altera o status do scanner (registra so o evento/field extra).
DEFAULT_STATUS_MAP = {"mitigado": None}


class AdapterError(Exception):
    pass


class ScannerReader:
    """Leitura somente-leitura do banco do ori_vulnscan."""

    def __init__(self, path: str):
        self.path = os.path.abspath(path)
        if not os.path.isfile(self.path):
            raise AdapterError(f"banco do scanner nao encontrado: {path}")

    def _connect(self):
        conn = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        return conn

    def docs(self, tenant_id: str, kind: str) -> list:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT data FROM docs WHERE tenant_id=? AND kind=? ORDER BY created_at",
                (tenant_id, kind)).fetchall()
        except sqlite3.Error as exc:
            raise AdapterError(f"erro ao ler banco do scanner: {exc}") from exc
        finally:
            conn.close()
        out = []
        for row in rows:
            try:
                out.append(json.loads(row["data"]))
            except (TypeError, ValueError):
                continue
        return out

    def findings(self, tenant_id: str) -> list:
        return self.docs(tenant_id, "finding")

    def targets(self, tenant_id: str) -> list:
        return self.docs(tenant_id, "target")


def load_findings(provider, tenant_id: str, host: str | None = None,
                  status: str | None = None) -> list:
    """Converte achados do scanner em `FindingRef` via FindingRef.from_scanner."""
    if provider is None:
        raise AdapterError("finding_provider nao injetado")
    raw = provider(tenant_id) if callable(provider) else provider.findings(tenant_id)
    out = []
    for doc in raw or []:
        ref = FindingRef.from_scanner(dict(doc))
        if host and ref.host != host:
            continue
        if status and ref.status != status:
            continue
        out.append(ref)
    return out


def load_inventory(store, tenant_id: str, reader=None,
                   provider=None) -> list:
    """Inventario gerenciavel: hosts do ori_vulnfix + alvos do scanner.

    Hosts cadastrados no ori_vulnfix (`kind='host'`) tem prioridade. Alvos do
    scanner entram como fallback (grupo producao, gerenciador padrao).
    """
    out: dict = {}
    if reader is not None or provider is not None:
        raw = provider(tenant_id) if callable(provider) else reader.targets(tenant_id)
        for doc in raw or []:
            value = str(doc.get("value") or "").strip()
            if not value or "/" in value:
                continue                      # CIDR nao e host gerenciavel
            out[value] = {
                "id": value, "host": value, "tenant_id": tenant_id,
                "asset_id": doc.get("asset_id"),
                "os_family": "linux", "package_manager": "apt",
                "criticality": doc.get("criticality", "medium"),
                "exposure": doc.get("exposure", "internal"),
                "group": "producao", "credential_ref": None,
                "enabled": bool(doc.get("enabled", True)),
                "snapshot_supported": True,
            }
    for doc in store.list(tenant_id, "host"):
        host = doc.get("host") or doc.get("id")
        if host:
            out[str(host)] = doc
    return list(out.values())


def make_finding_updater(scanner_db: str, status_map: dict | None = None):
    """Callback que aplica o resultado no documento do achado no scanner.

    Assinatura: updater(tenant_id, finding_id, status, detail) -> bool
    """
    path = os.path.abspath(scanner_db)
    mapping = dict(DEFAULT_STATUS_MAP)
    mapping.update(status_map or {})

    def updater(tenant_id, finding_id, status, detail=None) -> bool:
        if not os.path.isfile(path):
            return False
        conn = sqlite3.connect(path)
        try:
            row = conn.execute(
                "SELECT data, version FROM docs WHERE id=? AND tenant_id=? "
                "AND kind='finding'", (finding_id, tenant_id)).fetchone()
            if row is None:
                return False
            try:
                doc = json.loads(row[0])
            except (TypeError, ValueError):
                return False
            mapped = mapping.get(status, status)
            now = iso(utcnow())
            event = {"at": now, "event": f"remediacao.{status}",
                     "detalhe": detail or {}}
            if mapped is None:
                doc["mitigation_status"] = status
                doc["mitigation_deadline"] = (detail or {}).get("prazo", "")
            else:
                doc["status"] = mapped
                if mapped == "resolvido":
                    doc["closed_at"] = now
            doc.setdefault("events", []).append(event)
            conn.execute(
                "UPDATE docs SET data=?, version=?, updated_at=? WHERE id=?",
                (json.dumps(doc, ensure_ascii=False, sort_keys=True),
                 int(row[1]) + 1, now, finding_id))
            conn.commit()
            return True
        except sqlite3.Error:
            return False
        finally:
            conn.close()

    return updater


class ScannerBridge:
    """Integracao com o scanner por injecao de contrato.

    Parametros:
      finding_provider(tenant_id) -> list[dict]   achados do scanner
      inventory_provider(tenant_id) -> list[dict] alvos do scanner (opcional)
      finding_updater(tenant_id, finding_id, status, detail) -> bool
      scan_runner(tenant_id, hosts) -> {"scan_id": str, "findings": list[dict]}
        executa uma nova varredura do ori_vulnscan (injecao da plataforma).
    """

    def __init__(self, store, audit=None, clock=utcnow, finding_provider=None,
                 finding_updater=None, inventory_provider=None,
                 scan_runner=None):
        self.store = store
        self.audit = audit
        self.clock = clock
        self.finding_provider = finding_provider
        self.finding_updater = finding_updater
        self.inventory_provider = inventory_provider
        self.scan_runner = scan_runner

    def findings(self, tenant_id, host=None, status=None) -> list:
        return load_findings(self.finding_provider, tenant_id, host=host,
                             status=status)

    def inventory(self, tenant_id, reader=None) -> list:
        return load_inventory(self.store, tenant_id, reader=reader,
                              provider=self.inventory_provider)

    def run_retest(self, tenant_id, hosts) -> dict:
        """Executa o novo scan do alvo (injecao da plataforma)."""
        if self.scan_runner is None:
            raise AdapterError(
                "scan_runner nao injetado: o re-teste usa o ori_vulnscan")
        result = self.scan_runner(tenant_id, list(hosts))
        if not isinstance(result, dict) or not result.get("scan_id"):
            raise AdapterError("scan_runner deve retornar {'scan_id', 'findings'}")
        return result

    def apply_retest(self, tenant_id, plan_id, scan_result, actor,
                     note="") -> dict:
        """Registra o resultado do novo scan e fecha/reabre os achados."""
        service = RetestService(self.store, audit=self.audit, clock=self.clock,
                                finding_updater=self.finding_updater)
        return service.register_result(
            tenant_id, plan_id, scan_result.get("scan_id"),
            scan_result.get("findings") or [], actor, note=note)