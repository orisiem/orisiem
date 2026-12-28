# ori_vulnscan/engine.py
"""Motor de varredura seguro: policia escopo, taxa e audita tudo."""
from __future__ import annotations

import dataclasses as dc
import time

from . import audit as A
from . import policy as policy_mod
from .checks import all_checks, destructive_checks
from .discovery import (HTTP_PORTS, TLS_PORTS, SocketTransport, parse_service)
from .findings import FindingService, fingerprint
from .intel import IntelStore
from .models import (Lifecycle, Policy, ScanStatus, Severity, Target, new_id,
                     iso, utcnow)
from .prioritization import compute_priority, ssvc_from_intel
from .ratelimit import TokenBucket


@dc.dataclass
class ScanResult:
    scan_id: str
    tenant_id: str
    policy_id: str
    status: str
    hosts: list
    services: list
    findings_new: int
    findings_updated: int
    findings_resolved: int
    finding_ids: list
    started_at: str
    finished_at: str


class ScanEngine:
    def __init__(self, store, transport=None, intel=None, clock=utcnow,
                 sleeper=time.sleep, monotonic=time.monotonic):
        self.store = store
        self.transport = transport or SocketTransport()
        self.intel = intel or IntelStore()
        self.clock = clock
        self.sleeper = sleeper
        self.monotonic = monotonic
        self.audit = A.AuditLog(store)
        self.findings = FindingService(store, self.audit, clock=clock)

    # ------------------------------------------------------------- publico
    def run(self, tenant_id: str, policy_id: str, target_ids=None, actor: str = "cli",
            force_window: bool = False, dry_run: bool = False) -> ScanResult:
        policy_doc = self.store.get(tenant_id, "policy", policy_id)
        if policy_doc is None:
            raise policy_mod.PolicyViolation(f"politica {policy_id} nao encontrada")
        policy = Policy(**{k: v for k, v in policy_doc.items()
                           if k in {f.name for f in dc.fields(Policy)}})

        destructive = destructive_checks()
        if destructive:
            # defesa em profundidade: nenhum check destrutivo pode rodar
            self.audit.record(action=A.A_SCAN_BLOCK, actor=actor, tenant_id=tenant_id,
                              detail={"checks_destrutivos": destructive})
            raise policy_mod.PolicyViolation(
                f"checks destrutivos registrados e bloqueados: {destructive}")

        targets = []
        for doc in self.store.list(tenant_id, "target"):
            if target_ids and doc["id"] not in target_ids:
                continue
            if not doc.get("enabled", True):
                continue
            targets.append(Target(**{k: v for k, v in doc.items()
                                     if k in {f.name for f in dc.fields(Target)}}))
        if not targets:
            raise policy_mod.PolicyViolation("nenhum alvo habilitado para a varredura")

        pairs: list = []
        for target in targets:
            hosts = policy_mod.expand_target(target, policy)
            pairs.extend((host, target) for host in hosts)
        if not pairs:
            raise policy_mod.PolicyViolation("nenhum host elegivel apos exclusoes")

        now = self.clock()
        if not force_window and not policy_mod.in_window(policy.scan_window, now):
            self.audit.record(action=A.A_SCAN_BLOCK, actor=actor, tenant_id=tenant_id,
                              detail={"motivo": "fora da janela", "janela": policy.scan_window})
            raise policy_mod.PolicyViolation("fora da janela de varredura autorizada")

        scan_id = new_id("scan")
        started = iso(now)
        self.audit.record(action=A.A_SCAN_START, actor=actor, tenant_id=tenant_id,
                          subject=scan_id,
                          detail={"policy": policy_id, "hosts": len(pairs),
                                  "dry_run": dry_run,
                                  "intensidade": policy.intensity})

        if dry_run:
            return ScanResult(scan_id, tenant_id, policy_id, ScanStatus.DRY_RUN.value,
                              [h for h, _ in pairs], [], 0, 0, 0, [], started, iso(self.clock()))

        bucket = TokenBucket(rate=float(policy.intensity.get("port_rate", 100)),
                             burst=int(policy.intensity.get("burst", 20)),
                             clock=self.monotonic, sleep=self.sleeper)
        timeout = float(policy.intensity.get("timeout_s", 1.5))
        cache = self.findings.index(tenant_id)
        seen: set = set()
        new = updated = 0
        services: list = []

        for host, target in pairs:
            for port in policy.ports:
                if policy_mod.is_excluded(host, port, policy.exclusions):
                    continue
                bucket.acquire()
                service = self._scan_port(host, port, timeout, policy)
                if service is None:
                    continue
                services.append(dc.asdict(service))
                self.audit.record(action=A.A_PORT_OPEN, actor=actor, tenant_id=tenant_id,
                                  subject=f"{host}:{port}",
                                  detail={"servico": service.service,
                                          "produto": service.product,
                                          "versao": service.version})
                for draft in self._evaluate(service, policy, target, host, port):
                    fp = draft["fingerprint"]
                    seen.add(fp)
                    _, outcome = self.findings.upsert(
                        tenant_id, draft, scan_id, actor, cache)
                    new += outcome == "novo"
                    updated += outcome in ("atualizado", "regressao")

        resolved = self.findings.auto_resolve_retested(tenant_id, scan_id, seen, actor, cache)
        finished = iso(self.clock())
        self.audit.record(action=A.A_SCAN_END, actor=actor, tenant_id=tenant_id,
                          subject=scan_id,
                          detail={"novos": new, "atualizados": updated,
                                  "resolvidos": len(resolved)})
        return ScanResult(scan_id, tenant_id, policy_id, ScanStatus.COMPLETED.value,
                          [h for h, _ in pairs], services, new, updated, len(resolved),
                          [cache[fp]["id"] for fp in seen if fp in cache],
                          started, finished)

    # ------------------------------------------------------------ interno
    def _scan_port(self, host: str, port: int, timeout: float, policy: Policy):
        if not self.transport.connect(host, port, timeout):
            return None
        banner = self.transport.banner(host, port, timeout)
        http = None
        if policy.allow_http_probe and port in HTTP_PORTS:
            http = self.transport.http_probe(host, port, timeout)
        tls = None
        if policy.allow_tls_probe and port in TLS_PORTS:
            tls = self.transport.tls_probe(host, port, timeout)
            if tls is not None:
                tls.legacy_protocols = self.transport.legacy_tls_protocols(host, port, timeout)
        return parse_service(host, port, banner, tls=tls, http=http)

    def _evaluate(self, service, policy, target, host, port) -> list:
        from .checks import CheckContext
        ctx = CheckContext(host=host, port=port, service=service,
                           transport=self.transport, policy=policy,
                           target=target, now=self.clock())
        drafts = []
        for check in all_checks():
            if check.meta.destructive:
                continue
            if check.meta.requires_credential and not policy.credentialed:
                continue
            if not check.applies(ctx):
                continue
            for result in check.run(ctx):
                drafts.append(self._draft(result, service, policy, target, host, port))
        # cruzamento automatico com a base CVE
        for entry in self.intel.cves_for_product(service.product, service.version):
            drafts.append(self._intel_draft(entry, service, policy, target, host, port))
        return drafts

    def _enrich(self, cves: list) -> dict:
        cvss_values = [v for v in (self.intel.cvss_for(c) for c in cves) if v is not None]
        epss_values = [self.intel.epss_for(c) for c in cves]
        kev = any(self.intel.is_kev(c) for c in cves)
        cvss = max(cvss_values) if cvss_values else None
        epss = max(epss_values) if epss_values else 0.0
        return {"cvss": cvss, "epss": epss, "kev": kev,
                "ssvc": ssvc_from_intel(kev, cvss) if cves else "Track"}

    def _draft(self, result, service, policy, target, host, port) -> dict:
        intel = self._enrich(result.cves)
        score, tier = compute_priority(
            kev=intel["kev"], cvss=intel["cvss"], epss=intel["epss"],
            ssvc=intel["ssvc"], exposure=target.exposure,
            criticality=target.criticality)
        return {
            "fingerprint": fingerprint(host, port, result.check_id, result.cves),
            "check_id": result.check_id,
            "title": result.title,
            "family": result.family,
            "severity": result.severity.value,
            "host": host,
            "port": port,
            "service": service.service,
            "asset_id": target.asset_id,
            "exposure": target.exposure,
            "criticality": target.criticality,
            "evidence": result.evidence,
            "cves": list(result.cves),
            "remediation": result.remediation,
            "references": list(result.references),
            "cvss": intel["cvss"],
            "epss": intel["epss"],
            "kev": intel["kev"],
            "ssvc": intel["ssvc"],
            "priority_score": score,
            "priority_tier": tier,
        }

    def _intel_draft(self, entry, service, policy, target, host, port) -> dict:
        cve = entry["id"]
        intel = self._enrich([cve])
        score, tier = compute_priority(
            kev=intel["kev"], cvss=intel["cvss"], epss=intel["epss"],
            ssvc=intel["ssvc"], exposure=target.exposure,
            criticality=target.criticality)
        cvss = intel["cvss"] or 0.0
        severity = (Severity.CRITICAL if cvss >= 9 else
                    Severity.HIGH if cvss >= 7 else
                    Severity.MEDIUM if cvss >= 4 else Severity.LOW)
        return {
            "fingerprint": fingerprint(host, port, "ORI-INTEL-CVE", [cve]),
            "check_id": "ORI-INTEL-CVE",
            "title": f"{cve}: {entry.get('description', '')[:120]}",
            "family": "cve",
            "severity": severity.value,
            "host": host,
            "port": port,
            "service": service.service,
            "asset_id": target.asset_id,
            "exposure": target.exposure,
            "criticality": target.criticality,
            "evidence": {"cve": cve, "produto": service.product,
                         "versao": service.version, "cvss": intel["cvss"],
                         "epss": intel["epss"], "kev": intel["kev"]},
            "cves": [cve],
            "remediation": "Aplique a atualizacao publicada pelo fabricante para esta CVE.",
            "references": entry.get("references", []),
            "cvss": intel["cvss"],
            "epss": intel["epss"],
            "kev": intel["kev"],
            "ssvc": intel["ssvc"],
            "priority_score": score,
            "priority_tier": tier,
        }