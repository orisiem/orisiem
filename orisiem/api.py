"""API HTTP opcional (extra `api`): FastAPI + RBAC por chave de API."""
from __future__ import annotations

from typing import Any

from .errors import ConnectorError
from .executions import PersistentRunner
from .pipeline import Pipeline
from .ratelimit import FixedWindowLimiter
from .store import Store
from .tenancy import Principal, lookup

try:  # pragma: no cover - dependencia opcional
    from fastapi import Depends, FastAPI, Header, HTTPException, Query
    from pydantic import BaseModel, Field
    _HAS_FASTAPI = True
except ImportError:  # pragma: no cover
    _HAS_FASTAPI = False


if _HAS_FASTAPI:  # pragma: no cover - exercitado em tests/test_api.py

    class IngestBody(BaseModel):
        """Corpo do POST /v1/ingest."""
        records: list[str | dict[str, Any]] = Field(min_length=1, max_length=5000)

    class CaseBody(BaseModel):
        """Corpo do POST /v1/cases."""
        title: str = Field(min_length=3, max_length=300)
        severity: str = "medium"
        alert_ids: list[str] = Field(default_factory=list)
        assignee: str | None = None

    class CasePatch(BaseModel):
        """Corpo do PATCH /v1/cases/{id}."""
        status: str | None = None
        assignee: str | None = None
        note: str | None = None

    class ApproveBody(BaseModel):
        """Corpo do POST /v1/executions/{id}/approve."""
        step_id: str = Field(min_length=1, max_length=120)

    def create_app(pipeline: Pipeline, store: Store,
                   principals: dict[str, Principal],
                   rate_limit_per_minute: int = 0,
                   execution_store: Any = None,
                   playbooks: list[Any] | None = None,
                   registry: Any = None) -> "FastAPI":
        """Monta a aplicacao com as rotas do nucleo.

        `rate_limit_per_minute` > 0 ativa limite por chave (janela fixa de 60 s)
        e responde 429 quando excedido. Quando `execution_store` e informado,
        as rotas de execucao de playbook (listar, detalhar, aprovar) sao
        montadas; `playbooks` e `registry` sao necessarios para aprovar.
        """
        app = FastAPI(title="ORI SIEM", version="1.0.12")
        limiter = FixedWindowLimiter(rate_limit_per_minute) if rate_limit_per_minute > 0 else None
        by_id = {pb.id: pb for pb in (playbooks or [])}

        def current(x_api_key: str = Header(..., alias="X-API-Key")) -> Principal:
            principal = lookup(principals, x_api_key)
            if principal is None:
                raise HTTPException(status_code=401, detail="chave de API invalida")
            if limiter is not None and not limiter.allow(x_api_key):
                raise HTTPException(status_code=429, detail="limite de requisicoes excedido")
            return principal

        def require(principal: Principal, permission: str) -> None:
            if not principal.can(permission):
                raise HTTPException(status_code=403, detail="permissao insuficiente")

        @app.get("/healthz")
        def healthz() -> dict[str, str]:
            return {"status": "ok", "service": "orisiem"}

        @app.post("/v1/ingest")
        def ingest(body: IngestBody, p: Principal = Depends(current)) -> dict[str, Any]:
            require(p, "ingest")
            return pipeline.ingest(p.tenant_id, body.records)

        @app.get("/v1/events")
        def events(limit: int = Query(100, ge=1, le=1000),
                   p: Principal = Depends(current)) -> dict[str, Any]:
            require(p, "read")
            return {"items": store.events(p.tenant_id, limit)}

        @app.get("/v1/alerts")
        def alerts(limit: int = Query(100, ge=1, le=1000),
                   p: Principal = Depends(current)) -> dict[str, Any]:
            require(p, "read")
            return {"items": store.alerts(p.tenant_id, limit)}

        @app.get("/v1/cases")
        def list_cases(limit: int = Query(100, ge=1, le=1000),
                       p: Principal = Depends(current)) -> dict[str, Any]:
            require(p, "read")
            return {"items": store.list_cases(p.tenant_id, limit)}

        @app.post("/v1/cases")
        def create_case(body: CaseBody, p: Principal = Depends(current)) -> dict[str, Any]:
            require(p, "case:write")
            case = store.create_case(p.tenant_id, body.title, body.severity,
                                     body.alert_ids, body.assignee)
            store.audit(p.tenant_id, p.subject, "case.create", case["id"])
            return case

        @app.get("/v1/cases/{case_id}")
        def get_case(case_id: str, p: Principal = Depends(current)) -> dict[str, Any]:
            require(p, "read")
            case = store.get_case(p.tenant_id, case_id)
            if not case:
                raise HTTPException(status_code=404, detail="caso nao encontrado")
            return case

        @app.patch("/v1/cases/{case_id}")
        def patch_case(case_id: str, body: CasePatch,
                       p: Principal = Depends(current)) -> dict[str, Any]:
            require(p, "case:write")
            case = store.update_case(p.tenant_id, case_id, body.status,
                                     body.assignee, body.note)
            if not case:
                raise HTTPException(status_code=404, detail="caso nao encontrado")
            store.audit(p.tenant_id, p.subject, "case.update", case_id)
            return case

        if execution_store is not None:

            @app.get("/v1/executions")
            def list_executions(limit: int = Query(100, ge=1, le=1000),
                                p: Principal = Depends(current)) -> dict[str, Any]:
                require(p, "read")
                return {"items": execution_store.list(p.tenant_id, limit)}

            @app.get("/v1/executions/{execution_id}")
            def get_execution(execution_id: str,
                              p: Principal = Depends(current)) -> dict[str, Any]:
                require(p, "read")
                execution = execution_store.get(p.tenant_id, execution_id)
                if not execution:
                    raise HTTPException(status_code=404,
                                        detail="execucao nao encontrada")
                return execution

            @app.post("/v1/executions/{execution_id}/approve")
            def approve_execution(execution_id: str, body: ApproveBody,
                                  p: Principal = Depends(current)) -> dict[str, Any]:
                require(p, "case:write")
                execution = execution_store.get(p.tenant_id, execution_id)
                if not execution:
                    raise HTTPException(status_code=404,
                                        detail="execucao nao encontrada")
                playbook = by_id.get(execution["playbook_id"])
                if playbook is None:
                    raise HTTPException(status_code=409,
                                        detail="playbook nao carregado na API")
                if registry is None:
                    raise HTTPException(status_code=409,
                                        detail="registro de acoes nao configurado")
                runner = PersistentRunner(registry, execution_store,
                                          tenant_id=p.tenant_id)
                try:
                    result = runner.approve(playbook, execution_id, body.step_id)
                except ConnectorError as exc:
                    raise HTTPException(status_code=400, detail=str(exc)) from exc
                store.audit(p.tenant_id, p.subject, "execution.approve", execution_id)
                return result

        return app

else:  # pragma: no cover

    def create_app(*_args: Any, **_kwargs: Any) -> Any:
        """Falha explicita quando o extra `api` nao esta instalado."""
        raise RuntimeError("instale o extra 'api': pip install 'orisiem[api]'")
