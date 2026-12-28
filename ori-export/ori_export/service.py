"""Orquestração da exportação: autorização, mascaramento, proveniência,
renderização, auditoria e promoção automática para job assíncrono."""
from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any, Dict, List, Optional, Tuple

from . import governance, masking, provenance as prov_mod
from .audit import AuditSink, MemoryAuditSink, make_event
from .config import ExportPolicy
from .formats import render as render_bytes
from .jobs import AsyncRunner, DONE, Job
from .models import (
    EXTENSIONS, FORMATS, MIME, Actor, Column, Download, ExportDenied, ExportError,
    ExportRequest, ExportResult,
)
from .profiles import PROFILES, Profile, get_profile

DEFAULT_TITLES = {
    "search": "Resultados da busca",
    "dashboard": "Dashboard",
    "widget": "Widget",
    "alerts": "Fila de alertas",
    "cases": "Casos e investigações",
    "audit": "Trilha de auditoria",
    "assets": "Inventário de ativos",
    "report": "Relatório",
}


class ExportService:
    def __init__(self, policy: Optional[ExportPolicy] = None,
                 audit_sink: Optional[AuditSink] = None,
                 jobs: Optional[AsyncRunner] = None):
        self.policy = policy or ExportPolicy()
        self.audit = audit_sink or MemoryAuditSink()
        self.jobs = jobs or AsyncRunner(store=None, audit=self.audit, policy=self.policy)

    # ------------------------------------------------------------------ #
    # API pública
    # ------------------------------------------------------------------ #
    def export(self, request: ExportRequest) -> ExportResult:
        actor = request.actor
        profile = get_profile(request.context)
        fmt = (request.fmt or profile.default_format).lower()
        if fmt not in FORMATS:
            raise ExportDenied("unsupported_format", f"Formato não suportado: '{fmt}'.")

        governance.authorize(actor, profile, fmt, self.policy)
        tenant_id = governance.check_tenant(actor, request.tenant_id)

        columns = self._resolve_columns(profile, request)
        rows_in = list(request.dataset.rows)
        rows_requested = len(rows_in)
        governance.check_row_budget(rows_requested, self.policy)

        # Projeção estrita: campos fora do perfil nunca são exportados.
        projected = [{col.name: row.get(col.name) for col in columns} for row in rows_in]

        masking_option = (request.options.get("masking") or "default").lower()
        if masking_option == "none":
            if self.policy.level(actor.role) < self.policy.level(self.policy.unmasked_min_role):
                raise ExportDenied(
                    "masking_not_allowed",
                    f"Papel '{actor.role}' não pode exportar dados sem mascaramento "
                    f"(mínimo: '{self.policy.unmasked_min_role}').",
                )
            rows_out = projected
            masked_fields: List[str] = []
            masking_level = "desativado (autorizado)"
        else:
            rows_out, masked_fields = masking.mask_rows(
                columns, projected, self.policy.masking_level if masking_option == "default" else masking_option
            )
            masking_level = self.policy.masking_level if masking_option == "default" else masking_option

        export_id = prov_mod.new_id()
        cap = governance.sync_cap(profile, self.policy)
        mode = "sync" if rows_requested <= cap else "async"

        title = request.title or f"{DEFAULT_TITLES.get(profile.key, profile.label)} — ORI SIEM"
        provenance = prov_mod.build(
            export_id=export_id,
            actor=actor,
            tenant_id=tenant_id,
            context=profile.key,
            fmt=fmt,
            dataset_name=request.dataset.name or profile.key,
            rows_requested=rows_requested,
            rows_exported=len(rows_out),
            masked_fields=masked_fields,
            masking_level=masking_level,
            mode=mode,
            filters=request.filters,
            sign=self.policy.provenance_signature,
        )

        meta = self._build_meta(profile, columns, title, provenance, request, rows_out)
        filename = self._filename(profile.key, fmt, provenance["generated_at"], export_id)
        warnings: List[str] = []
        if len(rows_out) < rows_requested:
            warnings.append("Colunas fora do perfil do contexto foram descartadas.")

        if mode == "async":
            job = self.jobs.store.new_job(
                job_id=prov_mod.new_id(),
                export_id=export_id,
                tenant_id=tenant_id,
                actor_id=actor.id,
                actor_role=actor.role,
                context=profile.key,
                fmt=fmt,
                filename=filename,
                rows_total=len(rows_out),
            )
            self._audit(actor, tenant_id, profile.key, fmt, "async", "queued",
                        rows_requested, len(rows_out), masked_fields, provenance, export_id,
                        job.job_id, None, None)
            self.jobs.submit(job, lambda: render_bytes(fmt, columns, rows_out, meta))
            return ExportResult(
                export_id=export_id, context=profile.key, fmt=fmt, mode="async",
                status="queued", filename=filename, mime=MIME[fmt], job_id=job.job_id,
                download_token=job.token, rows_requested=rows_requested,
                rows_exported=len(rows_out), masked_fields=masked_fields,
                provenance=provenance, warnings=warnings,
            )

        content = render_bytes(fmt, columns, rows_out, meta)

        # Volume grande em bytes: promove para job já processado.
        if len(content) > self.policy.max_sync_bytes:
            job = self.jobs.store.new_job(
                job_id=prov_mod.new_id(), export_id=export_id, tenant_id=tenant_id,
                actor_id=actor.id, actor_role=actor.role, context=profile.key, fmt=fmt,
                filename=filename, rows_total=len(rows_out), rows_done=len(rows_out),
                status=DONE, size_bytes=len(content),
                content_sha256=hashlib.sha256(content).hexdigest(), content=content,
                finished_at=time.time(),
            )
            job.expires_at = job.finished_at + self.policy.job_ttl_seconds
            self._audit(actor, tenant_id, profile.key, fmt, "async", "completed",
                        rows_requested, len(rows_out), masked_fields, provenance, export_id,
                        job.job_id, job.content_sha256, job.size_bytes)
            warnings.append("Artefato grande: use o job assíncrono para baixar o arquivo.")
            return ExportResult(
                export_id=export_id, context=profile.key, fmt=fmt, mode="async",
                status="completed", filename=filename, mime=MIME[fmt], job_id=job.job_id,
                download_token=job.token, rows_requested=rows_requested,
                rows_exported=len(rows_out), masked_fields=masked_fields,
                provenance=provenance, size_bytes=job.size_bytes,
                content_sha256=job.content_sha256, warnings=warnings,
            )

        digest = hashlib.sha256(content).hexdigest()
        audit_id = self._audit(actor, tenant_id, profile.key, fmt, "sync", "completed",
                               rows_requested, len(rows_out), masked_fields, provenance,
                               export_id, None, digest, len(content))
        return ExportResult(
            export_id=export_id, context=profile.key, fmt=fmt, mode="sync",
            status="completed", filename=filename, mime=MIME[fmt], content=content,
            rows_requested=rows_requested, rows_exported=len(rows_out),
            masked_fields=masked_fields, provenance=provenance, audit_id=audit_id,
            size_bytes=len(content), content_sha256=digest, warnings=warnings,
        )

    def get_job(self, job_id: str, actor: Actor) -> Job:
        job = self.jobs.store.get(job_id)
        if job is None:
            raise ExportDenied("job_not_found", "Job de exportação não encontrado.")
        if job.tenant_id != actor.tenant_id:
            raise ExportDenied("cross_tenant_denied", "Job pertence a outro tenant.")
        return job

    def download(self, job_id: str, token: str, actor: Actor) -> Download:
        job = self.get_job(job_id, actor)
        if job.status != DONE or job.content is None:
            raise ExportError("job_not_ready",
                              f"Job ainda não está pronto (status: {job.status}).")
        if not token or not hmac.compare_digest(str(token), str(job.token)):
            raise ExportDenied("invalid_token", "Token de download inválido.")
        if job.expires_at and job.expires_at < time.time():
            job.content = None
            job.status = "expired"
            self.jobs.store.save(job)
            raise ExportError("job_expired", "Artefato expirado; refaça a exportação.")

        self.audit.record(make_event(
            audit_id=prov_mod.new_id(),
            timestamp=prov_mod.now_iso(),
            tenant_id=job.tenant_id,
            actor_id=actor.id,
            actor_role=actor.role,
            context=job.context,
            format=job.fmt,
            mode="async",
            status="downloaded",
            rows_requested=job.rows_total,
            rows_exported=job.rows_done,
            masked_fields=[],
            filters={},
            export_id=job.export_id,
            job_id=job.job_id,
            content_sha256=job.content_sha256 or None,
            size_bytes=job.size_bytes or None,
            source_app="ori_export",
        ))
        return Download(filename=job.filename, mime=MIME[job.fmt], content=job.content,
                        sha256=job.content_sha256, size_bytes=job.size_bytes)

    # ------------------------------------------------------------------ #
    # Internals
    # ------------------------------------------------------------------ #
    def _resolve_columns(self, profile: Profile, request: ExportRequest) -> List[Column]:
        dataset = request.dataset
        provided = {col.name for col in dataset.columns} if dataset.columns else set()
        if not provided and dataset.rows:
            provided = set(dataset.rows[0].keys())

        columns = [col for col in profile.columns if not provided or col.name in provided]
        if not columns and dataset.columns:
            columns = list(dataset.columns)
        if not columns:
            raise ExportError("no_columns",
                              "Nenhuma coluna do perfil está presente no dataset.")
        return columns

    def _build_meta(self, profile: Profile, columns, title, provenance, request, rows_out):
        options = dict(request.options or {})
        options.setdefault("max_rows", self.policy.max_png_rows)
        options.setdefault("scale", 2)

        chart: Optional[Dict[str, Any]] = None
        if profile.chart:
            label_col = profile.chart.get("label")
            value_col = profile.chart.get("value")
            pairs = [(row.get(label_col), row.get(value_col)) for row in rows_out]
            pairs = [(label, float(value or 0)) for label, value in pairs if label is not None]
            pairs.sort(key=lambda item: item[1], reverse=True)
            limit = self.policy.max_chart_points
            note = ""
            if len(pairs) > limit:
                note = f"exibindo as {limit} maiores de {len(pairs)} categorias"
                pairs = pairs[:limit]
            chart = {
                "type": profile.chart.get("type", "bar"),
                "title": title,
                "labels": [str(label) for label, _ in pairs],
                "values": [value for _, value in pairs],
                "note": note,
            }
            if note:
                options["chart_note"] = note

        return {
            "title": title,
            "context": profile.key,
            "dataset_name": request.dataset.name or profile.key,
            "provenance": provenance,
            "provenance_text": prov_mod.as_text(provenance),
            "provenance_json": prov_mod.json_meta(provenance),
            "options": options,
            "chart": chart,
        }

    def _filename(self, context: str, fmt: str, generated_at: str, export_id: str) -> str:
        stamp = (generated_at or prov_mod.now_iso()).replace("-", "").replace(":", "").replace("T", "-").replace("Z", "")
        return f"ori-{context}-{stamp}-{export_id[:8]}.{EXTENSIONS[fmt]}"

    def _audit(self, actor, tenant_id, context, fmt, mode, status, rows_requested,
               rows_exported, masked_fields, provenance, export_id, job_id,
               content_sha256, size_bytes) -> str:
        audit_id = prov_mod.new_id()
        self.audit.record(make_event(
            audit_id=audit_id,
            timestamp=prov_mod.now_iso(),
            tenant_id=tenant_id,
            actor_id=actor.id,
            actor_role=actor.role,
            context=context,
            format=fmt,
            mode=mode,
            status=status,
            rows_requested=rows_requested,
            rows_exported=rows_exported,
            masked_fields=masked_fields,
            filters=provenance.get("filters") or {},
            export_id=export_id,
            job_id=job_id,
            content_sha256=content_sha256,
            size_bytes=size_bytes,
            source_app="ori_export",
        ))
        return audit_id