"""Fachada unica do ori_sync: tudo passa pelo Portao de tenant."""
from .armazenamento import Banco, agora
from .auditoria import Auditoria
from .barramento import Barramento
from .blindagem import CacheTenant, Exportador, Portao, SessaoTenant
from .contratos import Validador
from .indice import IndiceEntidades
from .modulos import RegistroModulos
from .sincronia import Sincronia
from .tenant import IAM


class OriSync:
    def __init__(self, banco=None, iam=None, modulos=None):
        self.banco = banco or Banco()
        self.auditoria = Auditoria(self.banco)
        self.iam = iam or IAM()
        self.portao = Portao(self.iam, self.auditoria)
        self.validador = Validador(self.banco, self.auditoria)
        self.barramento = Barramento(self.banco, self.auditoria, self.validador, self.portao)
        self.sincronia = Sincronia(self.banco, self.auditoria, self.validador, self.portao)
        self.indice = IndiceEntidades(self.banco, self.auditoria, self.portao, self.validador)
        self.cache = CacheTenant(self.banco, self.auditoria, self.portao)
        self.exportador = Exportador(self.banco, self.auditoria, self.portao, self.indice)
        self.modulos = modulos or RegistroModulos()

    # ---------- contexto ----------
    def emitir_contexto(self, tenant_id, ator="sistema", escopo="leitura,escrita",
                        ambiente="producao"):
        return self.iam.emitir(tenant_id, ambiente=ambiente, ator=ator, escopo=escopo)

    def abrir_sessao(self, ctx):
        return SessaoTenant(self.portao, ctx)

    # ---------- barramento ----------
    def publicar(self, ctx, topico, payload, chave, esquema, modulo, versao=1):
        ctx = self.portao.abrir(ctx, "evento.publicar", topico)
        topico = self.barramento.normalizar_topico(ctx, topico)
        return self.barramento.publicar(ctx, topico, payload, chave, esquema, modulo, versao)

    def _handler_padrao(self, ctx, topico, payload, linha):
        return None

    def drenar(self, ctx, modulo, handler=None, topico=None, limite=200):
        ctx = self.portao.abrir(ctx, "evento.drenar", modulo)
        mod = self.modulos.obter(modulo)
        if not mod.disponivel:
            retidos = self.barramento.contar_pendentes(ctx, topico)
            self.auditoria.registrar(ctx.tenant_id, ctx.ator, "evento.retido", modulo,
                                     resultado="retido", detalhe={"retidos": retidos})
            return {"modulo": modulo, "entregues": 0, "falhas": 0, "retidos": retidos,
                    "motivo": "modulo_indisponivel"}
        usar = handler or self._handler_padrao
        topicos = [topico] if topico else list(mod.assinaturas)
        agregado = {"modulo": modulo, "entregues": 0, "falhas": 0}
        for nome_topico in topicos:
            parcial = self.barramento.drenar(ctx, modulo, usar, nome_topico, limite)
            agregado["entregues"] += parcial["entregues"]
            agregado["falhas"] += parcial["falhas"]
        agregado["retidos"] = self.barramento.contar_pendentes(ctx, topico)
        agregado["motivo"] = "ok"
        return agregado

    def replay(self, ctx, modulo, topico, handler, desde_id=0, ate_id=None, tenant_alvo=None):
        ctx = self.portao.abrir(ctx, "evento.replay", topico)
        return self.barramento.replay(ctx, modulo, topico, handler, desde_id, ate_id, tenant_alvo)

    def listar_dlq(self, ctx, limite=100):
        ctx = self.portao.abrir(ctx, "evento.listar_dlq")
        return self.barramento.listar_dlq(ctx, limite)

    def listar_quarentena(self, ctx, limite=100):
        ctx = self.portao.abrir(ctx, "contrato.listar_quarentena")
        return self.validador.listar_quarentena(ctx, limite)

    # ---------- sincronia ----------
    def escrever(self, ctx, modulo, objeto, objeto_id, payload, relogio=None):
        ctx = self.portao.abrir(ctx, "sync.escrever", f"{objeto}:{objeto_id}")
        return self.sincronia.escrever(ctx, modulo, objeto, objeto_id, payload, relogio=relogio)

    def ler(self, ctx, objeto, objeto_id):
        ctx = self.portao.abrir(ctx, "sync.ler", f"{objeto}:{objeto_id}")
        return self.sincronia.ler(ctx, objeto, objeto_id)

    def consumir(self, ctx, modulo, objeto=None, limite=200):
        ctx = self.portao.abrir(ctx, "sync.consumir", objeto or "*")
        return self.sincronia.mudancas_desde(ctx, modulo, objeto, limite)

    # ---------- indice de entidades ----------
    def indexar(self, ctx, tipo, entidade_id, nome, atributos=None, risco=0.0, origem="indice"):
        ctx = self.portao.abrir(ctx, "indice.indexar", f"{tipo}:{entidade_id}")
        return self.indice.indexar(ctx, tipo, entidade_id, nome, atributos, risco, origem)

    def relacionar(self, ctx, origem, destino, relacao):
        ctx = self.portao.abrir(ctx, "indice.relacionar", relacao)
        return self.indice.relacionar(ctx, origem, destino, relacao)

    def obter_entidade(self, ctx, tipo, entidade_id):
        ctx = self.portao.abrir(ctx, "indice.obter", f"{tipo}:{entidade_id}")
        return self.indice.obter(ctx, tipo, entidade_id)

    def buscar(self, ctx, termo, tipos=None, limite=50):
        ctx = self.portao.abrir(ctx, "federada.buscar", termo)
        return self.indice.buscar(ctx, termo, tipos, limite)

    def busca_federada(self, ctx, termo, finalidade=None, agregado=False):
        ctx = self.portao.abrir(ctx, "federada.executar", termo)
        return self.indice.busca_federada(ctx, termo, finalidade, agregado)

    def enriquecer_alerta(self, ctx, alerta):
        ctx = self.portao.abrir(ctx, "indice.enriquecer", f"alerta:{alerta.get('id')}")
        return self.indice.enriquecer_alerta(ctx, alerta)

    # ---------- cache e exportacao ----------
    def cache_definir(self, ctx, chave, valor):
        ctx = self.portao.abrir(ctx, "cache.definir", chave)
        return self.cache.definir(ctx, chave, valor)

    def cache_obter(self, ctx, chave):
        ctx = self.portao.abrir(ctx, "cache.obter", chave)
        return self.cache.obter(ctx, chave)

    def cache_obter_chave_completa(self, ctx, chave_completa):
        ctx = self.portao.abrir(ctx, "cache.obter_chave_completa", chave_completa)
        return self.cache.obter_por_chave_completa(ctx, chave_completa)

    def exportar(self, ctx, tipos=None, itens=None, tenant_alvo=None):
        ctx = self.portao.abrir(ctx, "export.executar", tenant_alvo)
        return self.exportador.exportar(ctx, itens=itens, tipos=tipos, tenant_alvo=tenant_alvo)

    # ---------- operacao ----------
    def modulos_ausentar(self, nome):
        self.modulos.ausentar(nome)

    def modulos_restaurar(self, nome):
        self.modulos.restaurar(nome)

    def painel_saude(self, ctx):
        ctx = self.portao.abrir(ctx, "observabilidade.painel")
        sync = self.sincronia.saude(ctx)
        bus = self.barramento.saude(ctx)
        return {
            "tenant_id": ctx.tenant_id,
            "gerado_em": agora(),
            "relogio": sync["relogio"],
            "registros": sync["registros"],
            "conflitos": sync["conflitos"],
            "cursores": sync["cursores"],
            "pendentes": bus["pendentes"],
            "entregues": bus["entregues"],
            "dead_letters": bus["dead_letters"],
            "quarentena": bus["quarentena"],
            "fila_por_topico": bus["fila_por_topico"],
            "modulos": self.modulos.situacao(),
        }

    def verificar_auditoria(self):
        return self.auditoria.verificar_cadeia()