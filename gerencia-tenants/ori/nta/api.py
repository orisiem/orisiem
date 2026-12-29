"""Camada de API conceitual: tabela de rotas -> serviço (sem framework)."""
from __future__ import annotations

from .errors import NotFoundError

ROTAS = {
    ("POST", "/tenants"): "iniciar_rascunho",
    ("POST", "/tenants/{id}/provisionar"): "confirmar_provisionamento",
    ("POST", "/tenants/{id}/suspender"): "suspender",
    ("POST", "/tenants/{id}/reativar"): "reativar",
    ("POST", "/tenants/{id}/encerrar"): "iniciar_encerramento",
    ("POST", "/tenants/{id}/exportar"): "exportar_dados",
    ("POST", "/tenants/{id}/descartar"): "descartar",
    ("POST", "/tenants/{id}/modulos/{modulo}"): "habilitar_modulo",
    ("DELETE", "/tenants/{id}/modulos/{modulo}"): "desabilitar_modulo",
    ("POST", "/tenants/{id}/cotas"): "definir_cota",
    ("POST", "/users/invitations"): "convidar",
    ("POST", "/users/invitations/{token}/accept"): "aceitar_convite",
    ("PUT", "/users/{id}/role"): "definir_papel",
    ("GET", "/users/{id}/xray"): "raio_x",
    ("POST", "/access-reviews"): "abrir_campanha",
    ("POST", "/access-reviews/{item}/decision"): "decidir",
    ("POST", "/access-reviews/{campanha}/close"): "fechar_campanha",
    ("POST", "/break-glass"): "solicitar_breakglass",
    ("POST", "/break-glass/{id}/approve"): "aprovar_breakglass",
}


def despachar(servico, metodo: str, rota: str, ctx, payload: dict | None = None):
    alvo = ROTAS.get((metodo.upper(), rota))
    if alvo is None:
        raise NotFoundError(f"Rota inexistente: {metodo} {rota}.")
    fn = getattr(servico, alvo)
    return fn(ctx, **(payload or {}))