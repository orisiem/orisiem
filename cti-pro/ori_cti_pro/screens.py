"""Esquema de dados e carga da tela de CTI do console do ORI SIEM."""
from .actors import AtorServico, CampanhaServico
from .collect import Coletor
from .core import Sessao
from .correlate import CorrelacaoServico
from .coverage import CoberturaServico
from .indicators import IndicadorServico
from .sources import FonteServico


def esquema_tela_cti() -> dict:
    return {
        "tela": "cti",
        "titulo": "ORI SIEM — Inteligência de Ameaças",
        "versao": "1.0.0",
        "filtros": [
            {"campo": "tipo", "rotulo": "Tipo de indicador", "componente": "select",
             "opcoes": ["ip", "dominio", "url", "hash_md5", "hash_sha1", "hash_sha256", "arquivo",
                        "email", "cve", "asn", "carteira", "chave_registro", "processo"]},
            {"campo": "estado", "rotulo": "Estado", "componente": "select",
             "opcoes": ["ativo", "expirado", "revogado", "em_revisao"]},
            {"campo": "min_confianca", "rotulo": "Confiança mínima", "componente": "range",
             "min": 0, "max": 100},
            {"campo": "texto", "rotulo": "Busca", "componente": "texto"},
        ],
        "paineis": [
            {"id": "resumo", "tipo": "cartoes", "rotulo": "Resumo",
             "campos": ["total_indicadores", "ativos", "falsos_positivos", "alertas_abertos"]},
            {"id": "indicadores", "tipo": "tabela", "rotulo": "Indicadores",
             "colunas": [
                 {"campo": "id", "rotulo": "ID", "tipo": "inteiro"},
                 {"campo": "tipo", "rotulo": "Tipo", "tipo": "texto"},
                 {"campo": "valor_norm", "rotulo": "Valor", "tipo": "texto"},
                 {"campo": "confianca_efetiva", "rotulo": "Confiança", "tipo": "percentual"},
                 {"campo": "severidade", "rotulo": "Severidade", "tipo": "etiqueta"},
                 {"campo": "estado", "rotulo": "Estado", "tipo": "etiqueta"},
                 {"campo": "tlp", "rotulo": "TLP", "tipo": "etiqueta"},
                 {"campo": "expira_em", "rotulo": "Expira em", "tipo": "datahora"}]},
            {"id": "atores", "tipo": "tabela", "rotulo": "Atores de ameaça",
             "colunas": [{"campo": "nome", "rotulo": "Ator", "tipo": "texto"},
                         {"campo": "indicadores", "rotulo": "Indicadores", "tipo": "inteiro"}]},
            {"id": "campanhas", "tipo": "tabela", "rotulo": "Campanhas",
             "colunas": [{"campo": "nome", "rotulo": "Campanha", "tipo": "texto"},
                         {"campo": "indicadores", "rotulo": "Indicadores", "tipo": "inteiro"}]},
            {"id": "cobertura_attack", "tipo": "mapa_calor", "rotulo": "Cobertura ATT&CK",
             "colunas": [{"campo": "tactic_id", "rotulo": "Tática", "tipo": "texto"},
                         {"campo": "cobertas", "rotulo": "Cobertas", "tipo": "inteiro"},
                         {"campo": "total_tecnicas", "rotulo": "Total", "tipo": "inteiro"},
                         {"campo": "percentual", "rotulo": "%", "tipo": "percentual"}]},
            {"id": "fila_revisao", "tipo": "tabela", "rotulo": "Fila de revisão do analista",
             "colunas": [{"campo": "id", "rotulo": "Alerta", "tipo": "inteiro"},
                         {"campo": "event_uid", "rotulo": "Evento", "tipo": "texto"},
                         {"campo": "severidade", "rotulo": "Severidade", "tipo": "etiqueta"},
                         {"campo": "score", "rotulo": "Score", "tipo": "decimal"},
                         {"campo": "estado", "rotulo": "Estado", "tipo": "etiqueta"}]},
            {"id": "fontes", "tipo": "tabela", "rotulo": "Fontes de coleta",
             "colunas": [{"campo": "nome", "rotulo": "Fonte", "tipo": "texto"},
                         {"campo": "tipo", "rotulo": "Tipo", "tipo": "texto"},
                         {"campo": "confiabilidade", "rotulo": "Confiabilidade", "tipo": "etiqueta"},
                         {"campo": "bytes_usados", "rotulo": "Disco (bytes)", "tipo": "inteiro"}]},
        ],
    }


def montar_tela_cti(sessao: Sessao, filtros: dict | None = None) -> dict:
    """Retorna esquema + dados que a tela de CTI do console consome."""
    indicadores = IndicadorServico(sessao).listar(filtros or {}, limite=500)
    correlacao = CorrelacaoServico(sessao)
    fila = correlacao.fila_revisao()
    itens = indicadores["itens"]
    return {
        "esquema": esquema_tela_cti(),
        "dados": {
            "resumo": {
                "total_indicadores": indicadores["total"],
                "ativos": sum(1 for i in itens if i["estado"] == "ativo"),
                "falsos_positivos": sum(1 for i in itens if i["falso_positivo"]),
                "alertas_abertos": len(fila["alertas"]),
            },
            "indicadores": itens,
            "atores": AtorServico(sessao).listar_com_contagem(20),
            "campanhas": CampanhaServico(sessao).listar_com_contagem(20),
            "cobertura_attack": CoberturaServico(sessao).mapa_calor(),
            "fila_revisao": fila["alertas"],
            "fontes": FonteServico(sessao).listar(),
        },
    }