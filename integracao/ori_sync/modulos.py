"""Catalogo dos modulos do ORI SIEM e suas assinaturas de topico."""
from .erros import ErroSync

CATALOGO = (
    ("nucleo", ("modulo.registrado",)),
    ("ingestao", ("ingestao.lote_recebido",)),
    ("deteccao", ("deteccao.regra_disparada", "alerta.criado")),
    ("soar", ("alerta.criado", "caso.atualizado")),
    ("cti", ("cti.indicador_novo",)),
    ("feeds", ("feeds.indicador_ingerido",)),
    ("vuln_scanner", ("vuln.achado_criado",)),
    ("vuln_fix", ("vuln.achado_corrigido",)),
    ("dfir", ("dfir.ioc_extraido",)),
    ("drp", ("drp.plano_executado",)),
    ("discover_oriql", ("discover.consulta_registrada",)),
    ("risco_entidade", ("risco.recalculado",)),
    ("rca", ("alerta.criado",)),
    ("observabilidade", ("capacidade.ajustada",)),
    ("export", ("export.solicitado",)),
    ("cloud_scaling", ("capacidade.ajustada",)),
    ("discover_deploy", ("deploy.homologado",)),
    ("agente", ("agente.decisao",)),
    ("atualizacoes", ("versao.publicada",)),
    ("modulos", ("modulo.registrado",)),
    ("grc", ("grc.achado_vinculado", "vuln.achado_criado")),
    ("cti_pro", ("cti.indicador_novo",)),
)


class Modulo:
    def __init__(self, nome, assinaturas, disponivel=True):
        self.nome = nome
        self.assinaturas = tuple(assinaturas)
        self.disponivel = disponivel


class RegistroModulos:
    def __init__(self):
        self._mods = {nome: Modulo(nome, tuple(assinaturas)) for nome, assinaturas in CATALOGO}

    def obter(self, nome):
        modulo = self._mods.get(nome)
        if modulo is None:
            raise ErroSync(f"modulo desconhecido: {nome}")
        return modulo

    def ausentar(self, nome):
        self.obter(nome).disponivel = False

    def restaurar(self, nome):
        self.obter(nome).disponivel = True

    def nomes(self):
        return sorted(self._mods)

    def situacao(self):
        return {nome: {"disponivel": mod.disponivel, "assinaturas": list(mod.assinaturas)}
                for nome, mod in sorted(self._mods.items())}