"""Motor ABAC: atributos restringem, nunca ampliam. Negar por padrão, fail-closed."""
from __future__ import annotations

from .errors import ValidationError

OPERADORES = ("igual", "diferente", "em", "nao_em", "menor_que", "maior_que")


class MotorAbac:
    def __init__(self, svc) -> None:
        self.svc = svc

    # ------------------------------------------------------------------ #
    def atributos(self, ctx, modulo: str, acao: str, recurso: dict | None) -> dict:
        attrs = {
            "ambiente": ctx.ambiente,
            "origem_rede": ctx.origem_rede,
            "dispositivo_confiavel": ctx.dispositivo_confiavel,
            "mfa_level": ctx.mfa_level,
            "papel": ctx.papel,
            "modulo": modulo,
            "acao": acao,
            "hora": ctx.hora if ctx.hora is not None else self.svc.relogio.agora().hour,
        }
        if recurso:
            attrs.update(recurso)
        return attrs

    # ------------------------------------------------------------------ #
    def avaliar(self, ctx, modulo: str, acao: str, recurso: dict | None = None) -> bool:
        """True = permitido pelas políticas; False = negado."""
        try:
            politicas = [
                p for p in self.svc.store.politicas_do_tenant(ctx.tenant_id)
                if p.ativa and (not p.modulos or modulo in p.modulos)
            ]
            if not politicas:
                return True
            attrs = self.atributos(ctx, modulo, acao, recurso)
            for p in politicas:
                if self._casa(p, attrs):
                    return False          # efeito é sempre NEGAR
            return True
        except Exception:
            return False                  # fail-closed

    # ------------------------------------------------------------------ #
    def _casa(self, politica, attrs: dict) -> bool:
        if politica.atributo not in attrs:
            return False
        valor = attrs[politica.atributo]
        esperado = politica.valor
        op = politica.operador
        if op == "igual":
            return valor == esperado
        if op == "diferente":
            return valor != esperado
        if op == "em":
            return valor in esperado
        if op == "nao_em":
            return valor not in esperado
        if op == "menor_que":
            return valor is not None and valor < esperado
        if op == "maior_que":
            return valor is not None and valor > esperado
        raise ValidationError(f"Operador ABAC desconhecido: {op}.")