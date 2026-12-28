"""TenantContext assinado e Autoridade de Identidade (IAM) interna."""
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass, replace

from .erros import ContextoInvalido


@dataclass(frozen=True)
class TenantContext:
    tenant_id: str
    ambiente: str = "producao"
    ator: str = "sistema"
    escopo: str = "leitura,escrita"
    jti: str = ""
    emitido_em: float = 0.0
    assinatura: str = ""

    def tem_escopo(self, nome):
        return nome in [e.strip() for e in (self.escopo or "").split(",") if e.strip()]

    def _corpo(self):
        return json.dumps(
            {
                "tenant_id": self.tenant_id,
                "ambiente": self.ambiente,
                "ator": self.ator,
                "escopo": self.escopo,
                "jti": self.jti,
                "emitido_em": self.emitido_em,
            },
            sort_keys=True,
            separators=(",", ":"),
        )

    def assinar_com(self, segredo):
        return hmac.new(segredo, self._corpo().encode("utf-8"), hashlib.sha256).hexdigest()


class IAM:
    """Emite e verifica contextos. O segredo nasce em memoria por processo."""

    def __init__(self, validade_s=3600, segredo=None):
        if isinstance(segredo, (bytes, bytearray)):
            self._segredo = bytes(segredo)
        else:
            self._segredo = secrets.token_bytes(32)
        self.validade_s = validade_s
        self._revogados = set()
        self._emitidos = {}

    def emitir(self, tenant_id, ambiente="producao", ator="sistema", escopo="leitura,escrita"):
        if not tenant_id or not isinstance(tenant_id, str):
            raise ContextoInvalido("tenant_id obrigatorio para emitir contexto")
        base = TenantContext(
            tenant_id=tenant_id,
            ambiente=ambiente,
            ator=ator,
            escopo=escopo,
            jti=secrets.token_hex(8),
            emitido_em=time.time(),
        )
        ctx = replace(base, assinatura=base.assinar_com(self._segredo))
        self._emitidos[ctx.jti] = ctx.tenant_id
        return ctx

    def verificar(self, ctx):
        if ctx is None or not isinstance(ctx, TenantContext):
            raise ContextoInvalido("contexto de tenant ausente")
        if not ctx.tenant_id:
            raise ContextoInvalido("tenant_id vazio no contexto")
        esperado = hmac.new(self._segredo, ctx._corpo().encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(esperado, ctx.assinatura or ""):
            raise ContextoInvalido("assinatura do contexto invalida")
        if ctx.jti in self._revogados:
            raise ContextoInvalido("contexto revogado")
        if ctx.emitido_em and (time.time() - ctx.emitido_em) > self.validade_s:
            raise ContextoInvalido("contexto expirado")
        return ctx

    def revogar(self, ctx):
        if ctx is not None:
            self._revogados.add(ctx.jti)