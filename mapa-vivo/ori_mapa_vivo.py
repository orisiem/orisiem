"""ORI Mapa Vivo - nucleo do modulo de QA e Mapa de Processos.

Python 3.10+, somente biblioteca padrao (sem dependencias externas).

Conteudo:
  * Topologia: Disciplina -> Modulo -> Servico -> Agente -> Etapa (8 disciplinas / 27 modulos)
  * Eventos de ciclo de vida (processo/etapa iniciou, concluiu, falhou, retentou, ignorada)
  * Heartbeat de servicos e agentes
  * Saude e indice de QA 0-100 com justificativa rastreavel (ok/degradado/falha/desconhecido)
  * Deteccao de processo travado por prazo de etapa
  * Replay deterministico a partir dos eventos gravados
  * Recorte por tenant e permissao por modulo
  * MAPA COMPLETO + 27 MAPAS INDIVIDUAIS (um por modulo): mapa_modulo, indice_modulos,
    navegacao_modulo (voltar ao mapa completo, modulo anterior, proximo), execucoes_modulo,
    replay_modulo
  * Fabrica de mundo sintetico para demonstracao (sintetico=True)

Observacao de compatibilidade: as entidades de topologia (Module, Service, Agent, Step,
Process) aceitam acesso por chave (entidade["id"]), alem do acesso por atributo, para
comparacao direta com os dicionarios serializados do mapa.
"""

from __future__ import annotations

import hashlib
import json
import random
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

__all__ = [
    "STATUS_OK", "STATUS_DEGRADADO", "STATUS_FALHA", "STATUS_DESCONHECIDO",
    "TIPOS_EVENTO", "EV_PROCESSO_INICIOU", "EV_PROCESSO_CONCLUIU", "EV_PROCESSO_FALHOU",
    "EV_ETAPA_INICIOU", "EV_ETAPA_CONCLUIU", "EV_ETAPA_FALHOU", "EV_ETAPA_RETENTOU",
    "EV_ETAPA_IGNORADA", "Acesso", "Autor", "Module", "Service", "Agent", "Step",
    "Process", "Topology", "Limiares", "Event", "StepRun", "Execution", "StuckAlert",
    "ReplayFrame", "TestLink", "HealthReport", "MapaVivo", "agora_ms", "digest_replay",
    "gerar_demo",
]

# ------------------------------------------------------------------ estados
STATUS_OK = "ok"
STATUS_DEGRADADO = "degradado"
STATUS_FALHA = "falha"
STATUS_DESCONHECIDO = "desconhecido"
STATUS_PRECEDENCIA = (STATUS_FALHA, STATUS_DESCONHECIDO, STATUS_DEGRADADO, STATUS_OK)
TETO_POR_STATUS = {STATUS_FALHA: 35, STATUS_DESCONHECIDO: 50, STATUS_DEGRADADO: 79, STATUS_OK: 100}

# ------------------------------------------------------------------ eventos
EV_PROCESSO_INICIOU = "processo_iniciou"
EV_PROCESSO_CONCLUIU = "processo_concluiu"
EV_PROCESSO_FALHOU = "processo_falhou"
EV_ETAPA_INICIOU = "etapa_iniciou"
EV_ETAPA_CONCLUIU = "etapa_concluiu"
EV_ETAPA_FALHOU = "etapa_falhou"
EV_ETAPA_RETENTOU = "etapa_retentou"
EV_ETAPA_IGNORADA = "etapa_ignorada"
TIPOS_EVENTO = frozenset({
    EV_PROCESSO_INICIOU, EV_PROCESSO_CONCLUIU, EV_PROCESSO_FALHOU,
    EV_ETAPA_INICIOU, EV_ETAPA_CONCLUIU, EV_ETAPA_FALHOU,
    EV_ETAPA_RETENTOU, EV_ETAPA_IGNORADA,
})


def agora_ms() -> int:
    return int(time.time() * 1000)


def _percentil(valores: Sequence[int], p: float) -> Optional[int]:
    if not valores:
        return None
    s = sorted(int(v) for v in valores)
    k = max(0, min(len(s) - 1, int(round((p / 100.0) * (len(s) - 1)))))
    return s[k]


class _AcessoPorChave:
    """Mixin: permite ler campos por chave (entidade["id"]) alem de atributo."""

    def __getitem__(self, chave: str) -> Any:
        try:
            return getattr(self, chave)
        except AttributeError:
            raise KeyError(chave)

    def get(self, chave: str, padrao: Any = None) -> Any:
        return getattr(self, chave, padrao)

    def keys(self) -> List[str]:
        return [f for f in self.__dataclass_fields__]  # type: ignore[attr-defined]


# ------------------------------------------------------------------ catalogo (8 disciplinas / 27 modulos)
DISCIPLINAS: Tuple[Tuple[str, str], ...] = (
    ("plat", "Plataforma"),
    ("coleta", "Coleta e Dados"),
    ("deteccao", "Detecção e Hunting"),
    ("cti", "Inteligência/CTI"),
    ("vuln", "Vulnerabilidades"),
    ("resposta", "Resposta e Automação"),
    ("grc", "Governança/GRC"),
    ("exp", "Experiência e Relatórios"),
)

_MODULOS_TABELA: Tuple[Tuple[str, Tuple[Tuple[str, str], ...]], ...] = (
    ("plat", (
        ("plat.identidade", "Núcleo de Identidade e Tenancy"),
        ("plat.barramento", "Barramento de Eventos e Integração"),
        ("plat.orquestrador", "Orquestrador de Fluxos"),
        ("plat.admin", "Administração e Configuração"),
    )),
    ("coleta", (
        ("coleta.logs", "Coleta de Logs"),
        ("coleta.ingestao", "Ingestão e Normalização"),
        ("coleta.enriquecimento", "Pipeline de Enriquecimento"),
        ("coleta.armazenamento", "Armazenamento e Retenção de Dados"),
    )),
    ("deteccao", (
        ("deteccao.regras", "Motor de Regras e Correlação"),
        ("deteccao.comportamental", "Detecção Comportamental"),
        ("deteccao.hunting", "Caça a Ameaças (Hunting)"),
        ("deteccao.conteudo", "Gestão de Conteúdo de Detecção"),
    )),
    ("cti", (
        ("cti.indicadores", "Coleta de Indicadores"),
        ("cti.enriquecimento", "Enriquecimento e Correlação de Inteligência"),
        ("cti.catalogo", "Catálogo de Táticas e Técnicas"),
    )),
    ("vuln", (
        ("vuln.ativos", "Descoberta de Ativos"),
        ("vuln.priorizacao", "Priorização de Vulnerabilidades"),
        ("vuln.exposicao", "Gestão de Exposição e Correção"),
    )),
    ("resposta", (
        ("resposta.orquestracao", "Orquestração de Resposta"),
        ("resposta.playbooks", "Playbooks e Conteúdos"),
        ("resposta.contencao", "Execução de Contenção"),
        ("resposta.escalonamento", "Escalonamento e Comunicação"),
    )),
    ("grc", (
        ("grc.riscos", "Riscos, Controles e Conformidade"),
        ("grc.politicas", "Políticas e Privacidade"),
        ("grc.auditoria", "Auditoria e Retenção"),
    )),
    ("exp", (
        ("exp.paineis", "Painéis e Experiência Analítica"),
        ("exp.relatorios", "Relatórios e Exportação"),
    )),
)

# contagem esperada por disciplina (ordem de DISCIPLINAS)
CONTAGEM_ESPERADA_POR_DISCIPLINA: Tuple[int, ...] = (4, 4, 4, 3, 3, 4, 3, 2)


# ------------------------------------------------------------------ autores / entidades
@dataclass(frozen=True)
class Autor:
    id: str
    nome: str
    logo_tipo: str = "oficial"   # oficial | parceiro | reservado
    logo_ref: str = "ori-siem"


AUTOR_ORI = Autor("ori", "ORI SIEM", "oficial", "ori-siem")


def autor_reservado(partner_id: str, nome: str = "Parceiro") -> Autor:
    return Autor(id=partner_id, nome=nome, logo_tipo="reservado", logo_ref="reservado")


@dataclass(frozen=True)
class Module(_AcessoPorChave):
    id: str
    nome: str
    disciplina_id: str
    ordem: int = 0
    autor_id: str = "ori"


@dataclass(frozen=True)
class Service(_AcessoPorChave):
    id: str
    nome: str
    module_id: str
    autor_id: str = "ori"


@dataclass(frozen=True)
class Agent(_AcessoPorChave):
    id: str
    nome: str
    module_id: str
    workflow: str = ""
    gatilho: str = "agendado"
    service_id: str = ""
    autor_id: str = "ori"


@dataclass(frozen=True)
class Step(_AcessoPorChave):
    id: str
    nome: str
    ordem: int
    esperado_ms: int
    opcional: bool = False


@dataclass(frozen=True)
class Process(_AcessoPorChave):
    id: str
    nome: str
    module_id: str
    steps: Tuple[Step, ...]
    service_id: str = ""
    agent_id: str = ""

    def esperado_ms(self) -> int:
        return sum(s.esperado_ms for s in self.steps)

    def step(self, step_id: str) -> Optional[Step]:
        for s in self.steps:
            if s.id == step_id:
                return s
        return None


class Topology:
    """Catalogo compartilhado (sem tenant) do mapa de processos."""

    def __init__(self) -> None:
        self.autores: Dict[str, Autor] = {"ori": AUTOR_ORI}
        self.disciplinas: Dict[str, str] = dict(DISCIPLINAS)
        self.modulos: Dict[str, Module] = {}
        for disc_id, itens in _MODULOS_TABELA:
            for i, (mid, mname) in enumerate(itens):
                self.modulos[mid] = Module(mid, mname, disc_id, i)
        self.servicos: Dict[str, Service] = {}
        self.agentes: Dict[str, Agent] = {}
        self.processos: Dict[str, Process] = {}

    def add_autor(self, a: Autor) -> None:
        self.autores[a.id] = a

    def add_servico(self, s: Service) -> None:
        self.servicos[s.id] = s

    def add_agente(self, a: Agent) -> None:
        self.agentes[a.id] = a

    def add_processo(self, p: Process) -> None:
        self.processos[p.id] = p

    def modulos_da_disciplina(self, disc_id: str) -> List[Module]:
        return sorted((m for m in self.modulos.values() if m.disciplina_id == disc_id), key=lambda m: m.ordem)

    def processos_da_entidade(self, tipo: str, entidade_id: str) -> List[str]:
        if tipo == "servico":
            return [p.id for p in self.processos.values() if p.service_id == entidade_id]
        if tipo == "agente":
            return [p.id for p in self.processos.values() if p.agent_id == entidade_id]
        if tipo == "modulo":
            return [p.id for p in self.processos.values() if p.module_id == entidade_id]
        return []

    def validar(self) -> List[str]:
        erros: List[str] = []
        if len(self.disciplinas) != 8:
            erros.append(f"esperado 8 disciplinas, encontrado {len(self.disciplinas)}")
        if len(self.modulos) != 27:
            erros.append(f"esperado 27 modulos, encontrado {len(self.modulos)}")
        contagem = tuple(len(self.modulos_da_disciplina(d)) for d in self.disciplinas)
        if contagem != CONTAGEM_ESPERADA_POR_DISCIPLINA:
            erros.append(f"distribuicao por disciplina invalida: {contagem}")
        for s in self.servicos.values():
            if s.module_id not in self.modulos:
                erros.append(f"servico {s.id}: modulo inexistente ({s.module_id})")
            if s.autor_id not in self.autores:
                erros.append(f"servico {s.id}: autor inexistente ({s.autor_id})")
        for a in self.agentes.values():
            if a.module_id not in self.modulos:
                erros.append(f"agente {a.id}: modulo inexistente ({a.module_id})")
            if a.service_id:
                sv = self.servicos.get(a.service_id)
                if sv is None:
                    erros.append(f"agente {a.id}: servico inexistente ({a.service_id})")
                elif sv.module_id != a.module_id:
                    erros.append(f"agente {a.id}: servico de outro modulo")
            if a.autor_id not in self.autores:
                erros.append(f"agente {a.id}: autor inexistente ({a.autor_id})")
        for p in self.processos.values():
            if p.module_id not in self.modulos:
                erros.append(f"processo {p.id}: modulo inexistente ({p.module_id})")
            if not p.steps:
                erros.append(f"processo {p.id}: sem etapas")
            ordens = [s.ordem for s in p.steps]
            if ordens != list(range(len(p.steps))):
                erros.append(f"processo {p.id}: ordem das etapas invalida")
            ids = [s.id for s in p.steps]
            if len(set(ids)) != len(ids):
                erros.append(f"processo {p.id}: etapas com id duplicado")
            for s in p.steps:
                if s.esperado_ms <= 0:
                    erros.append(f"processo {p.id}: etapa {s.id} com prazo invalido")
            if p.service_id:
                sv = self.servicos.get(p.service_id)
                if sv is None:
                    erros.append(f"processo {p.id}: servico inexistente ({p.service_id})")
                elif sv.module_id != p.module_id:
                    erros.append(f"processo {p.id}: servico de outro modulo")
            if p.agent_id:
                ag = self.agentes.get(p.agent_id)
                if ag is None:
                    erros.append(f"processo {p.id}: agente inexistente ({p.agent_id})")
                elif ag.module_id != p.module_id:
                    erros.append(f"processo {p.id}: agente de outro modulo")
        return erros


# ------------------------------------------------------------------ eventos / execucoes
@dataclass(frozen=True)
class Event:
    event_id: str
    ts: int
    tipo: str
    tenant: str
    process_id: str
    module_id: str = ""
    execution_id: str = ""
    step_id: str = ""
    service_id: str = ""
    agent_id: str = ""
    sintetico: bool = False
    dados: Dict[str, Any] = field(default_factory=dict)


def novo_evento(tipo: str, tenant: str, process_id: str, module_id: str, ts: Optional[int] = None,
                execution_id: str = "", step_id: str = "", sintetico: bool = False,
                **dados: Any) -> Event:
    return Event(
        event_id=uuid.uuid4().hex, ts=ts if ts is not None else agora_ms(), tipo=tipo,
        tenant=tenant, process_id=process_id, module_id=module_id,
        execution_id=execution_id or uuid.uuid4().hex, step_id=step_id,
        sintetico=sintetico, dados=dict(dados),
    )


@dataclass
class StepRun:
    step_id: str
    estado: str = "aguardando"   # aguardando|executando|concluida|falha|ignorada
    iniciou_ts: int = 0
    terminou_ts: int = 0
    tentativas: int = 0
    duracao_ms: int = 0
    estourada: bool = False


@dataclass
class Execution:
    execution_id: str
    tenant: str
    process_id: str
    module_id: str
    iniciou_ts: int
    terminou_ts: int = 0
    estado: str = "executando"   # executando|concluida|falha
    passos: Dict[str, StepRun] = field(default_factory=dict)
    evento_ids: List[str] = field(default_factory=list)
    sintetico: bool = False
    iniciado_por: str = ""
    agente_id: str = ""

    def duracao_ms(self) -> int:
        if not self.terminou_ts:
            return 0
        return max(0, self.terminou_ts - self.iniciou_ts)


@dataclass(frozen=True)
class StuckAlert:
    tenant: str
    execution_id: str
    process_id: str
    module_id: str
    step_id: str
    step_nome: str
    iniciou_ts: int
    esperado_ms: int
    decorrido_ms: int
    atraso_ms: int
    detectado_em: int


@dataclass(frozen=True)
class ReplayFrame:
    index: int
    at: int
    offset_ms: int
    tipo: str
    step_id: str
    step_state: str
    snapshot: Tuple[Tuple[str, str], ...]
    execution_state: str
    sintetico: bool

    def como_tupla(self) -> tuple:
        return (self.index, self.at, self.offset_ms, self.tipo, self.step_id,
                self.step_state, self.snapshot, self.execution_state, self.sintetico)


def digest_replay(frames: Sequence[ReplayFrame]) -> str:
    payload = json.dumps([f.como_tupla() for f in frames], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class TestLink:
    test_id: str
    process_id: str
    step_id: str = ""
    ultimo_resultado: str = "nunca"   # passou|falhou|pulado|nunca
    ultima_execucao_ts: int = 0
    tenant: str = ""


@dataclass
class RuntimeEntidade:
    heartbeat_ts: int = 0
    heartbeat_meta: Dict[str, Any] = field(default_factory=dict)
    ultima_execucao_ts: int = 0
    ultima_execucao_id: str = ""
    ultima_execucao_ok: Optional[bool] = None
    ultimo_erro: str = ""
    ultimo_erro_ts: int = 0
    evidencias: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class HealthReport:
    entity_id: str
    entity_kind: str
    tenant: str
    status: str
    qa_index: int
    latencia_p50_ms: Optional[int]
    latencia_p95_ms: Optional[int]
    taxa_erro: float
    fila: int
    execucoes_janela: int
    falhas_janela: int
    ultima_execucao_ts: int
    ultima_execucao_id: str
    ultima_execucao_estado: str
    testes_total: int
    testes_falhando: int
    cobertura: float
    cobertura_verde: float
    razoes: List[str]
    evidencias: List[Dict[str, str]]
    avaliado_em: int

    def para_dict(self) -> Dict[str, Any]:
        return {
            "entidade_id": self.entity_id, "tipo": self.entity_kind, "tenant": self.tenant,
            "status": self.status, "qa_index": self.qa_index,
            "latencia_p50_ms": self.latencia_p50_ms, "latencia_p95_ms": self.latencia_p95_ms,
            "taxa_erro": self.taxa_erro, "fila": self.fila,
            "execucoes_janela": self.execucoes_janela, "falhas_janela": self.falhas_janela,
            "ultima_execucao_ts": self.ultima_execucao_ts, "ultima_execucao_id": self.ultima_execucao_id,
            "ultima_execucao_estado": self.ultima_execucao_estado,
            "testes_total": self.testes_total, "testes_falhando": self.testes_falhando,
            "cobertura": self.cobertura, "cobertura_verde": self.cobertura_verde,
            "razoes": list(self.razoes), "evidencias": list(self.evidencias),
            "avaliado_em": self.avaliado_em,
        }


@dataclass(frozen=True)
class Limiares:
    janela_ms: int = 15 * 60 * 1000
    heartbeat_ttl_ms: int = 60 * 1000
    taxa_erro_falha: float = 0.10
    taxa_erro_degradado: float = 0.03
    fator_latencia_degradado: float = 1.5
    fila_degradada: int = 50


@dataclass(frozen=True)
class Acesso:
    usuario: str
    tenant: str
    modulos: FrozenSet[str]
    admin: bool = False
    somente_leitura: bool = True

    @classmethod
    def total(cls, usuario: str, tenant: str) -> "Acesso":
        return cls(usuario=usuario, tenant=tenant, modulos=frozenset(), admin=True)

    @classmethod
    def para_modulos(cls, usuario: str, tenant: str, modulos: Sequence[str]) -> "Acesso":
        return cls(usuario=usuario, tenant=tenant, modulos=frozenset(modulos))


# ------------------------------------------------------------------ nucleo
class MapaVivo:
    def __init__(self, topologia: Topology, limiares: Optional[Limiares] = None) -> None:
        erros = topologia.validar()
        if erros:
            raise ValueError("topologia invalida: " + "; ".join(erros))
        self.topo = topologia
        self.lim = limiares or Limiares()
        self._eventos: List[Event] = []
        self._indice: Dict[str, int] = {}
        self._execucoes: Dict[str, Execution] = {}
        self._rt: Dict[str, RuntimeEntidade] = {}
        self._testes: Dict[str, TestLink] = {}

    # ---------------- utilitarios
    def _chave(self, tenant: str, tipo: str, eid: str) -> str:
        return f"{tenant}|{tipo}|{eid}"

    def _rt_get(self, tenant: str, tipo: str, eid: str, criar: bool = True) -> Optional[RuntimeEntidade]:
        k = self._chave(tenant, tipo, eid)
        rt = self._rt.get(k)
        if rt is None and criar:
            rt = RuntimeEntidade()
            self._rt[k] = rt
        return rt

    def _anotar(self, tenant: str, tipo: str, eid: str, tipo_ev: str, ref: str, detalhe: str) -> None:
        rt = self._rt_get(tenant, tipo, eid)
        assert rt is not None
        rt.evidencias.append({"tipo": tipo_ev, "ref": ref, "detalhe": detalhe})
        if len(rt.evidencias) > 50:
            del rt.evidencias[:-50]

    def _autor_dict(self, autor_id: str) -> Dict[str, str]:
        a = self.topo.autores.get(autor_id) or AUTOR_ORI
        return {"id": a.id, "nome": a.nome, "logo_tipo": a.logo_tipo, "logo_ref": a.logo_ref}

    def ordem_modulos(self) -> List[str]:
        """Ordem canonica dos 27 modulos: disciplina (ordem do desenho) e ordem interna."""
        pos = {d: i for i, d in enumerate(self.topo.disciplinas)}
        mods = sorted(self.topo.modulos.values(), key=lambda m: (pos[m.disciplina_id], m.ordem))
        return [m.id for m in mods]

    # ---------------- ingestao de eventos
    def processar(self, evento: Event) -> bool:
        """Aplica um evento. Retorna False se for duplicado (idempotente)."""
        if evento.tipo not in TIPOS_EVENTO:
            raise ValueError(f"tipo de evento invalido: {evento.tipo}")
        if not evento.tenant:
            raise ValueError("evento sem tenant")
        proc = self.topo.processos.get(evento.process_id)
        if proc is None:
            raise KeyError(f"processo desconhecido: {evento.process_id}")
        if evento.module_id and evento.module_id != proc.module_id:
            raise ValueError("evento com modulo divergente do processo")
        if evento.event_id in self._indice:
            return False
        self._indice[evento.event_id] = len(self._eventos)
        self._eventos.append(evento)
        self._aplicar(evento, proc)
        return True

    def _abrir_execucao(self, ev: Event, proc: Process) -> Execution:
        ex = Execution(
            execution_id=ev.execution_id, tenant=ev.tenant, process_id=proc.id,
            module_id=proc.module_id, iniciou_ts=ev.ts,
            sintetico=ev.sintetico, iniciado_por=str(ev.dados.get("iniciado_por", "")),
            agente_id=proc.agent_id,
        )
        for s in proc.steps:
            ex.passos[s.id] = StepRun(step_id=s.id)
        self._execucoes[ev.execution_id] = ex
        return ex

    def _aplicar(self, ev: Event, proc: Process) -> None:
        ex = self._execucoes.get(ev.execution_id) if ev.execution_id else None
        if ex is not None and ex.tenant != ev.tenant:
            raise PermissionError("evento de outro tenant sobre a mesma execucao")
        if ex is None and ev.execution_id:
            ex = self._abrir_execucao(ev, proc)
        if ex is None:
            return
        ex.evento_ids.append(ev.event_id)
        sr = ex.passos.get(ev.step_id) if ev.step_id else None

        if ev.tipo == EV_PROCESSO_INICIOU:
            ex.iniciou_ts = min(ex.iniciou_ts or ev.ts, ev.ts)
        elif ev.tipo == EV_ETAPA_INICIOU and sr is not None:
            sr.estado = "executando"
            if not sr.iniciou_ts:
                sr.iniciou_ts = ev.ts
            sr.tentativas = max(1, sr.tentativas)
        elif ev.tipo == EV_ETAPA_CONCLUIU and sr is not None:
            sr.estado = "concluida"
            sr.terminou_ts = ev.ts
            sr.duracao_ms = max(0, ev.ts - (sr.iniciou_ts or ev.ts))
            sr.estourada = False
        elif ev.tipo == EV_ETAPA_FALHOU and sr is not None:
            sr.estado = "falha"
            sr.terminou_ts = ev.ts
            sr.duracao_ms = max(0, ev.ts - (sr.iniciou_ts or ev.ts))
        elif ev.tipo == EV_ETAPA_RETENTOU and sr is not None:
            sr.tentativas += 1
            sr.estado = "executando"
            sr.estourada = False
        elif ev.tipo == EV_ETAPA_IGNORADA and sr is not None:
            sr.estado = "ignorada"
        elif ev.tipo == EV_PROCESSO_CONCLUIU:
            ex.estado = "concluida"
            ex.terminou_ts = ev.ts
        elif ev.tipo == EV_PROCESSO_FALHOU:
            ex.estado = "falha"
            ex.terminou_ts = ev.ts

        for tipo_ent, eid in (("processo", proc.id), ("servico", proc.service_id), ("agente", proc.agent_id)):
            if not eid:
                continue
            rt = self._rt_get(ev.tenant, tipo_ent, eid)
            assert rt is not None
            rt.ultima_execucao_ts = ev.ts
            rt.ultima_execucao_id = ex.execution_id
            if ex.terminou_ts:
                rt.ultima_execucao_ok = ex.estado != "falha"
            if ev.tipo in (EV_ETAPA_FALHOU, EV_PROCESSO_FALHOU):
                rt.ultimo_erro = str(ev.dados.get("erro", ev.tipo))
                rt.ultimo_erro_ts = ev.ts
                self._anotar(ev.tenant, tipo_ent, eid, "evento", ev.event_id,
                             f"{ev.tipo} em {ex.execution_id}" + (f"/{ev.step_id}" if ev.step_id else ""))

    # ---------------- heartbeat
    def heartbeat(self, tenant: str, entidade_id: str, tipo: str, ts: int,
                  meta: Optional[Dict[str, Any]] = None, sintetico: bool = False) -> None:
        if not tenant:
            raise ValueError("heartbeat sem tenant")
        if tipo not in ("servico", "agente"):
            raise ValueError("tipo de heartbeat invalido")
        rt = self._rt_get(tenant, tipo, entidade_id)
        assert rt is not None
        if ts >= rt.heartbeat_ts:
            rt.heartbeat_ts = ts
            rt.heartbeat_meta = dict(meta or {})
        vivo = bool((meta or {}).get("vivo", True))
        self._anotar(tenant, tipo, entidade_id, "heartbeat", f"{entidade_id}@{ts}",
                     "sinal de vida recebido" if vivo else "sem resposta (vivo=false)")

    # ---------------- testes
    def registrar_teste(self, vinculo: TestLink) -> None:
        if vinculo.process_id and vinculo.process_id not in self.topo.processos:
            raise KeyError(f"processo desconhecido: {vinculo.process_id}")
        if not vinculo.tenant:
            raise ValueError("vinculo de teste sem tenant")
        if vinculo.ultimo_resultado not in ("passou", "falhou", "pulado", "nunca"):
            raise ValueError("resultado de teste invalido")
        k = f"{vinculo.tenant}|{vinculo.test_id}"
        atual = self._testes.get(k)
        if atual is not None and vinculo.ultima_execucao_ts < atual.ultima_execucao_ts:
            return   # resultado antigo nunca sobrescreve o mais recente
        self._testes[k] = vinculo

    # ---------------- sinal de vida
    def _tem_sinal(self, tenant: str, tipo: str, entidade_id: str, agora: int) -> Tuple[bool, Optional[int]]:
        if tipo in ("servico", "agente"):
            rt = self._rt_get(tenant, tipo, entidade_id, criar=False)
            if rt is None or rt.heartbeat_ts == 0:
                return False, None
            if not bool(rt.heartbeat_meta.get("vivo", True)):
                return False, rt.heartbeat_ts
            if (agora - rt.heartbeat_ts) > self.lim.heartbeat_ttl_ms:
                return False, rt.heartbeat_ts
            return True, rt.heartbeat_ts
        if tipo == "processo":
            proc = self.topo.processos.get(entidade_id)
            if proc is None:
                return False, None
            for tipo_pai, pid in (("servico", proc.service_id), ("agente", proc.agent_id)):
                if pid:
                    ok, ts = self._tem_sinal(tenant, tipo_pai, pid, agora)
                    if ok:
                        return True, ts
            rt = self._rt_get(tenant, "processo", entidade_id, criar=False)
            if rt is not None and rt.ultima_execucao_ts and (agora - rt.ultima_execucao_ts) <= self.lim.heartbeat_ttl_ms:
                return True, rt.ultima_execucao_ts
            return False, None
        if tipo == "modulo":
            for p in self.topo.processos.values():
                if p.module_id == entidade_id and self._tem_sinal(tenant, "processo", p.id, agora)[0]:
                    return True, None
            for sv in self.topo.servicos.values():
                if sv.module_id == entidade_id and self._tem_sinal(tenant, "servico", sv.id, agora)[0]:
                    return True, None
            return False, None
        return False, None

    def _motivo_sem_sinal(self, tenant: str, tipo: str, entidade_id: str, agora: int) -> str:
        rt = self._rt_get(tenant, tipo, entidade_id, criar=False)
        if rt is None or rt.heartbeat_ts == 0:
            return "sem sinal de vida registrado - estado desconhecido (nunca ok)"
        idade = agora - rt.heartbeat_ts
        return (f"heartbeat vencido: ultimo sinal ha {idade} ms "
                f"(limite {self.lim.heartbeat_ttl_ms} ms) - estado desconhecido (nunca ok)")

    # ---------------- travado
    def _passo_corrente(self, ex: Execution, proc: Process) -> Tuple[Optional[StepRun], Optional[Step]]:
        ordem = {s.id: s for s in proc.steps}
        executando = sorted((r for r in ex.passos.values() if r.estado == "executando"),
                            key=lambda r: ordem[r.step_id].ordem)
        if executando:
            return executando[0], ordem[executando[0].step_id]
        aguardando = sorted((r for r in ex.passos.values() if r.estado == "aguardando"),
                            key=lambda r: ordem[r.step_id].ordem)
        if aguardando:
            return aguardando[0], ordem[aguardando[0].step_id]
        return None, None

    def _avaliar_travado(self, ex: Execution, agora: int) -> Optional[StuckAlert]:
        if ex.estado != "executando":
            return None
        proc = self.topo.processos[ex.process_id]
        sr, step = self._passo_corrente(ex, proc)
        if sr is None or step is None:
            return None
        if sr.estado == "executando":
            ref = sr.iniciou_ts or ex.iniciou_ts
        else:
            anteriores = [r.terminou_ts for r in ex.passos.values() if r.terminou_ts]
            ref = max(anteriores) if anteriores else ex.iniciou_ts
        decorrido = agora - ref
        if decorrido <= step.esperado_ms:
            return None
        return StuckAlert(
            tenant=ex.tenant, execution_id=ex.execution_id, process_id=ex.process_id,
            module_id=ex.module_id, step_id=step.id, step_nome=step.nome,
            iniciou_ts=ref, esperado_ms=step.esperado_ms, decorrido_ms=decorrido,
            atraso_ms=decorrido - step.esperado_ms, detectado_em=agora,
        )

    def detectar_travados(self, agora: int, acesso: Optional[Acesso] = None,
                          marcar: bool = False) -> List[StuckAlert]:
        out: List[StuckAlert] = []
        for ex in self._execucoes.values():
            if acesso is not None:
                if ex.tenant != acesso.tenant or not self.posso_ver(acesso, ex.module_id):
                    continue
            al = self._avaliar_travado(ex, agora)
            if al is not None:
                out.append(al)
                if marcar:
                    sr, _ = self._passo_corrente(ex, self.topo.processos[ex.process_id])
                    if sr is not None:
                        sr.estourada = True
        out.sort(key=lambda a: a.atraso_ms, reverse=True)
        return out

    # ---------------- saude / QA
    def saude(self, tenant: str, tipo: str, entidade_id: str, agora: int) -> HealthReport:
        if tipo == "processo":
            proc = self.topo.processos.get(entidade_id)
            if proc is None:
                raise KeyError(entidade_id)
            proc_ids = [entidade_id]
            esperado: Optional[int] = proc.esperado_ms()
        elif tipo == "modulo":
            if entidade_id not in self.topo.modulos:
                raise KeyError(entidade_id)
            proc_ids = self.topo.processos_da_entidade("modulo", entidade_id)
            esp = [self.topo.processos[p].esperado_ms() for p in proc_ids]
            esperado = int(sum(esp) / len(esp)) if esp else None
        elif tipo in ("servico", "agente"):
            if tipo == "servico" and entidade_id not in self.topo.servicos:
                raise KeyError(entidade_id)
            if tipo == "agente" and entidade_id not in self.topo.agentes:
                raise KeyError(entidade_id)
            proc_ids = self.topo.processos_da_entidade(tipo, entidade_id)
            esp = [self.topo.processos[p].esperado_ms() for p in proc_ids]
            esperado = int(sum(esp) / len(esp)) if esp else None
        else:
            raise ValueError(f"tipo invalido: {tipo}")

        execs = [e for e in self._execucoes.values() if e.tenant == tenant and e.process_id in proc_ids]
        janela_ini = agora - self.lim.janela_ms
        na_janela = [e for e in execs if e.iniciou_ts >= janela_ini]
        total = len(na_janela)
        falhas = sum(1 for e in na_janela if e.estado == "falha")
        taxa = round(falhas / total, 4) if total else 0.0
        duracoes = [e.duracao_ms() for e in na_janela if e.terminou_ts]
        p50 = _percentil(duracoes, 50)
        p95 = _percentil(duracoes, 95)

        rt = self._rt_get(tenant, tipo, entidade_id, criar=False)
        if rt is not None and rt.heartbeat_meta.get("fila") is not None:
            fila = int(rt.heartbeat_meta["fila"])
        else:
            fila = sum(1 for e in execs if e.estado == "executando")

        ultima = max(execs, key=lambda e: e.iniciou_ts) if execs else None

        vinculos = [t for t in self._testes.values() if t.tenant == tenant and t.process_id in proc_ids]
        testes_total = len(vinculos)
        testes_falhando = [t for t in vinculos if t.ultimo_resultado == "falhou"]
        total_etapas = 0
        etapas_cobertas = 0
        etapas_verdes = 0
        for pid in proc_ids:
            for s in self.topo.processos[pid].steps:
                total_etapas += 1
                ligados = [t for t in vinculos if t.step_id == s.id]
                if ligados:
                    etapas_cobertas += 1
                    if any(t.ultimo_resultado == "passou" for t in ligados):
                        etapas_verdes += 1
        cobertura = round(etapas_cobertas / total_etapas, 4) if total_etapas else 0.0
        cobertura_verde = round(etapas_verdes / total_etapas, 4) if total_etapas else 0.0

        travados = [a for a in self.detectar_travados(agora)
                    if a.tenant == tenant and a.process_id in proc_ids]

        razoes: List[str] = []
        evidencias: List[Dict[str, str]] = []

        sinal, _ = self._tem_sinal(tenant, tipo, entidade_id, agora)
        if not sinal:
            razoes.append(self._motivo_sem_sinal(tenant, tipo, entidade_id, agora))
            evidencias.append({"tipo": "heartbeat", "ref": f"{entidade_id}@{agora}",
                               "detalhe": "nenhum sinal de vida valido na janela"})

        falha_ultima = ultima is not None and ultima.estado == "falha"
        if falha_ultima and ultima is not None:
            razoes.append(f"ultima execucao ({ultima.execution_id}) falhou em {ultima.terminou_ts}")
            evidencias.append({"tipo": "evento", "ref": ultima.execution_id,
                               "detalhe": "execucao terminou em falha"})
        falha_taxa = total > 0 and taxa >= self.lim.taxa_erro_falha
        if falha_taxa:
            razoes.append(f"taxa de erro {taxa:.0%} ({falhas}/{total}) atingiu o limite de falha "
                          f"{self.lim.taxa_erro_falha:.0%}")
            evidencias.append({"tipo": "indicador", "ref": f"taxa_erro:{tenant}:{entidade_id}",
                               "detalhe": f"{falhas}/{total} execucoes falharam na janela"})

        if travados:
            t0 = travados[0]
            razoes.append(f"{len(travados)} execucao(oes) travada(s): etapa {t0.step_id} excedeu "
                          f"{t0.esperado_ms} ms em {t0.atraso_ms} ms")
            evidencias.append({"tipo": "evento", "ref": t0.execution_id,
                               "detalhe": f"etapa {t0.step_id} estourada em {t0.atraso_ms} ms"})

        latencia_ruim = esperado is not None and p95 is not None and p95 > esperado * self.lim.fator_latencia_degradado
        if latencia_ruim:
            razoes.append(f"p95 de latencia {p95} ms excede {self.lim.fator_latencia_degradado:g}x "
                          f"o esperado ({esperado} ms)")
            evidencias.append({"tipo": "indicador", "ref": f"latencia_p95:{tenant}:{entidade_id}",
                               "detalhe": f"p95 {p95} ms vs esperado {esperado} ms"})

        fila_ruim = fila > self.lim.fila_degradada
        if fila_ruim:
            razoes.append(f"fila {fila} acima do limite {self.lim.fila_degradada}")
            evidencias.append({"tipo": "indicador", "ref": f"fila:{tenant}:{entidade_id}",
                               "detalhe": f"fila {fila}"})

        if testes_falhando:
            razoes.append(f"{len(testes_falhando)} teste(s) falhando: "
                          + ", ".join(t.test_id for t in testes_falhando[:3]))
            for t in testes_falhando[:3]:
                evidencias.append({"tipo": "teste", "ref": t.test_id, "detalhe": "ultimo resultado: falhou"})

        taxa_media = total > 0 and self.lim.taxa_erro_degradado <= taxa < self.lim.taxa_erro_falha
        if taxa_media:
            razoes.append(f"taxa de erro {taxa:.0%} acima do limite de atencao "
                          f"{self.lim.taxa_erro_degradado:.0%}")
        if cobertura < 1.0 and total_etapas:
            razoes.append(f"cobertura de testes {cobertura:.0%} "
                          f"({etapas_cobertas}/{total_etapas} etapas)")

        if falha_ultima or falha_taxa:
            status = STATUS_FALHA
        elif not sinal:
            status = STATUS_DESCONHECIDO
        elif travados or latencia_ruim or fila_ruim or testes_falhando or taxa_media:
            status = STATUS_DEGRADADO
        else:
            status = STATUS_OK

        score = 100.0
        if total:
            score -= min(40.0, 40.0 * (taxa / max(self.lim.taxa_erro_falha, 1e-9)))
        if esperado and p95 and p95 > esperado:
            score -= min(25.0, 25.0 * (p95 / esperado - 1.0))
        if fila_ruim:
            score -= min(10.0, 10.0 * (fila / max(1, self.lim.fila_degradada) - 1.0))
        if testes_falhando:
            score -= min(15.0, 15.0 * len(testes_falhando) / max(1, testes_total))
        if travados:
            score -= 15.0
        score -= 10.0 * (1.0 - cobertura)
        qa_index = int(round(max(0.0, min(float(TETO_POR_STATUS[status]), score))))

        return HealthReport(
            entity_id=entidade_id, entity_kind=tipo, tenant=tenant, status=status, qa_index=qa_index,
            latencia_p50_ms=p50, latencia_p95_ms=p95, taxa_erro=taxa, fila=fila,
            execucoes_janela=total, falhas_janela=falhas,
            ultima_execucao_ts=(ultima.iniciou_ts if ultima else 0),
            ultima_execucao_id=(ultima.execution_id if ultima else ""),
            ultima_execucao_estado=(ultima.estado if ultima else ""),
            testes_total=testes_total, testes_falhando=len(testes_falhando),
            cobertura=cobertura, cobertura_verde=cobertura_verde,
            razoes=razoes, evidencias=evidencias, avaliado_em=agora,
        )

    # ---------------- replay
    def _replay_interno(self, ex: Execution) -> List[ReplayFrame]:
        proc = self.topo.processos[ex.process_id]
        evs = sorted((self._eventos[self._indice[i]] for i in ex.evento_ids),
                     key=lambda e: (e.ts, self._indice[e.event_id]))
        passos = {s.id: "aguardando" for s in proc.steps}
        estado = "executando"
        frames: List[ReplayFrame] = []
        base = evs[0].ts if evs else ex.iniciou_ts
        for i, e in enumerate(evs):
            if e.tipo == EV_ETAPA_INICIOU:
                passos[e.step_id] = "executando"
            elif e.tipo == EV_ETAPA_CONCLUIU:
                passos[e.step_id] = "concluida"
            elif e.tipo == EV_ETAPA_FALHOU:
                passos[e.step_id] = "falha"
            elif e.tipo == EV_ETAPA_RETENTOU:
                passos[e.step_id] = "executando"
            elif e.tipo == EV_ETAPA_IGNORADA:
                passos[e.step_id] = "ignorada"
            elif e.tipo == EV_PROCESSO_CONCLUIU:
                estado = "concluida"
            elif e.tipo == EV_PROCESSO_FALHOU:
                estado = "falha"
            frames.append(ReplayFrame(
                index=i, at=e.ts, offset_ms=e.ts - base, tipo=e.tipo, step_id=e.step_id,
                step_state=passos.get(e.step_id, ""), snapshot=tuple(sorted(passos.items())),
                execution_state=estado, sintetico=e.sintetico,
            ))
        return frames

    def replay(self, acesso: Acesso, execution_id: str) -> List[ReplayFrame]:
        ex = self._execucoes.get(execution_id)
        if ex is None:
            raise KeyError(execution_id)
        if ex.tenant != acesso.tenant:
            raise PermissionError("execucao de outro tenant")
        if not self.posso_ver(acesso, ex.module_id):
            raise PermissionError("sem permissao para o modulo da execucao")
        return self._replay_interno(ex)

    def replay_modulo(self, acesso: Acesso, module_id: str, execution_id: str) -> List[ReplayFrame]:
        """Replay restrito ao mapa individual do modulo: a execucao precisa ser daquele modulo."""
        if module_id not in self.topo.modulos:
            raise KeyError(module_id)
        if not self.posso_ver(acesso, module_id):
            raise PermissionError("sem permissao para este modulo")
        ex = self._execucoes.get(execution_id)
        if ex is None:
            raise KeyError(execution_id)
        if ex.tenant != acesso.tenant:
            raise PermissionError("execucao de outro tenant")
        if ex.module_id != module_id:
            raise PermissionError("execucao pertence a outro modulo")
        return self._replay_interno(ex)

    # ---------------- recorte por permissao / tenant
    def posso_ver(self, acesso: Acesso, module_id: str) -> bool:
        if not acesso.tenant:
            raise ValueError("acesso sem tenant")
        return bool(acesso.admin or module_id in acesso.modulos)

    def execucoes_visiveis(self, acesso: Acesso, agora: Optional[int] = None, limite: int = 50,
                           somente_ativas: bool = False) -> List[Execution]:
        _ = agora
        out = [e for e in self._execucoes.values()
               if e.tenant == acesso.tenant and self.posso_ver(acesso, e.module_id)]
        if somente_ativas:
            out = [e for e in out if e.estado == "executando"]
        out.sort(key=lambda e: e.iniciou_ts, reverse=True)
        return out[:limite]

    def execucoes_modulo(self, acesso: Acesso, module_id: str, agora: Optional[int] = None,
                         limite: int = 20, somente_ativas: bool = False) -> List[Execution]:
        if module_id not in self.topo.modulos:
            raise KeyError(module_id)
        if not self.posso_ver(acesso, module_id):
            raise PermissionError("sem permissao para este modulo")
        _ = agora
        out = [e for e in self._execucoes.values()
               if e.tenant == acesso.tenant and e.module_id == module_id]
        if somente_ativas:
            out = [e for e in out if e.estado == "executando"]
        out.sort(key=lambda e: e.iniciou_ts, reverse=True)
        return out[:limite]

    def busca(self, acesso: Acesso, termo: str) -> List[Dict[str, str]]:
        t = (termo or "").strip().lower()
        if not t:
            return []
        out: List[Dict[str, str]] = []
        for m in self.topo.modulos.values():
            if self.posso_ver(acesso, m.id) and t in m.nome.lower():
                out.append({"tipo": "modulo", "id": m.id, "nome": m.nome})
        for s in self.topo.servicos.values():
            if self.posso_ver(acesso, s.module_id) and t in s.nome.lower():
                out.append({"tipo": "servico", "id": s.id, "nome": s.nome})
        for a in self.topo.agentes.values():
            if self.posso_ver(acesso, a.module_id) and t in a.nome.lower():
                out.append({"tipo": "agente", "id": a.id, "nome": a.nome})
        for p in self.topo.processos.values():
            if not self.posso_ver(acesso, p.module_id):
                continue
            if t in p.nome.lower() or t in p.id.lower():
                out.append({"tipo": "processo", "id": p.id, "nome": p.nome})
            for s in p.steps:
                if t in s.nome.lower():
                    out.append({"tipo": "etapa", "id": s.id, "nome": s.nome, "processo_id": p.id})
        return out

    # ---------------- serializacao
    def _exec_dict(self, e: Execution) -> Dict[str, Any]:
        return {
            "execution_id": e.execution_id, "processo_id": e.process_id, "modulo_id": e.module_id,
            "estado": e.estado, "iniciou_ts": e.iniciou_ts, "terminou_ts": e.terminou_ts,
            "duracao_ms": e.duracao_ms(), "sintetico": e.sintetico, "iniciado_por": e.iniciado_por,
            "passos": [
                {"step_id": r.step_id, "estado": r.estado, "iniciou_ts": r.iniciou_ts,
                 "terminou_ts": r.terminou_ts, "tentativas": r.tentativas,
                 "estourada": r.estourada, "duracao_ms": r.duracao_ms}
                for r in sorted(e.passos.values(),
                                key=lambda r: next((s.ordem for s in self.topo.processos[e.process_id].steps
                                                    if s.id == r.step_id), 0))
            ],
        }

    def _alerta_dict(self, a: StuckAlert) -> Dict[str, Any]:
        return {
            "tipo": "processo_travado", "tenant": a.tenant, "execution_id": a.execution_id,
            "processo_id": a.process_id, "modulo_id": a.module_id, "etapa_id": a.step_id,
            "etapa_nome": a.step_nome, "esperado_ms": a.esperado_ms, "decorrido_ms": a.decorrido_ms,
            "atraso_ms": a.atraso_ms, "detectado_em": a.detectado_em,
        }

    def _ultima_execucao(self, tenant: str, process_id: str) -> Optional[Execution]:
        exs = [e for e in self._execucoes.values() if e.tenant == tenant and e.process_id == process_id]
        if not exs:
            return None
        return max(exs, key=lambda e: e.iniciou_ts)

    def _etapas_com_estado(self, tenant: str, proc: Process) -> List[Dict[str, Any]]:
        ex = self._ultima_execucao(tenant, proc.id)
        out: List[Dict[str, Any]] = []
        for s in proc.steps:
            sr = ex.passos.get(s.id) if ex else None
            out.append({
                "id": s.id, "nome": s.nome, "ordem": s.ordem, "esperado_ms": s.esperado_ms,
                "opcional": s.opcional,
                "estado": sr.estado if sr else "aguardando",
                "tentativas": sr.tentativas if sr else 0,
                "estourada": bool(sr.estourada) if sr else False,
                "iniciou_ts": sr.iniciou_ts if sr else 0,
                "terminou_ts": sr.terminou_ts if sr else 0,
                "execucao_id": ex.execution_id if ex else "",
            })
        return out

    # ---------------- mapa completo
    def mapa(self, acesso: Acesso, agora: Optional[int] = None) -> Dict[str, Any]:
        agora = agora if agora is not None else agora_ms()
        if not acesso.tenant:
            raise ValueError("acesso sem tenant")
        ordem_disc = {d: i for i, d in enumerate(self.topo.disciplinas)}
        mods = [m for m in self.topo.modulos.values() if self.posso_ver(acesso, m.id)]
        mods.sort(key=lambda m: (ordem_disc[m.disciplina_id], m.ordem))
        ids_mod = {m.id for m in mods}
        disc = [{"id": d, "nome": n} for d, n in self.topo.disciplinas.items()
                if any(m.disciplina_id == d for m in mods)]

        modulos = []
        for m in mods:
            h = self.saude(acesso.tenant, "modulo", m.id, agora)
            modulos.append({
                "id": m.id, "nome": m.nome, "disciplina_id": m.disciplina_id, "ordem": m.ordem,
                "autor": self._autor_dict(m.autor_id), "status": h.status, "qa_index": h.qa_index,
                "processos": sorted(p.id for p in self.topo.processos.values() if p.module_id == m.id),
                "link": f"#/modulo/{m.id}",
            })

        servicos = []
        for s in self.topo.servicos.values():
            if s.module_id not in ids_mod:
                continue
            h = self.saude(acesso.tenant, "servico", s.id, agora)
            servicos.append({"id": s.id, "nome": s.nome, "modulo_id": s.module_id,
                             "autor": self._autor_dict(s.autor_id),
                             "status": h.status, "qa_index": h.qa_index})

        agentes = []
        for a in self.topo.agentes.values():
            if a.module_id not in ids_mod:
                continue
            h = self.saude(acesso.tenant, "agente", a.id, agora)
            agentes.append({"id": a.id, "nome": a.nome, "modulo_id": a.module_id,
                            "workflow": a.workflow, "gatilho": a.gatilho, "servico_id": a.service_id,
                            "autor": self._autor_dict(a.autor_id),
                            "status": h.status, "qa_index": h.qa_index})

        processos = []
        for p in self.topo.processos.values():
            if p.module_id not in ids_mod:
                continue
            h = self.saude(acesso.tenant, "processo", p.id, agora)
            processos.append({
                "id": p.id, "nome": p.nome, "modulo_id": p.module_id,
                "servico_id": p.service_id, "agente_id": p.agent_id,
                "etapas": [{"id": s.id, "nome": s.nome, "ordem": s.ordem,
                            "esperado_ms": s.esperado_ms, "opcional": s.opcional} for s in p.steps],
                "status": h.status, "qa_index": h.qa_index,
                "latencia_p50_ms": h.latencia_p50_ms, "latencia_p95_ms": h.latencia_p95_ms,
                "taxa_erro": h.taxa_erro, "fila": h.fila,
                "ultima_execucao_ts": h.ultima_execucao_ts,
                "testes": {"total": h.testes_total, "falhando": h.testes_falhando},
                "cobertura": h.cobertura, "cobertura_verde": h.cobertura_verde,
                "razoes": h.razoes,
            })

        execs = [self._exec_dict(e) for e in self.execucoes_visiveis(acesso, agora, limite=100)]
        alertas = [self._alerta_dict(a) for a in self.detectar_travados(agora, acesso=acesso)]
        sintetico = any(e.sintetico for e in self._execucoes.values())
        return {
            "meta": {"gerado_em": agora, "tenant": acesso.tenant, "usuario": acesso.usuario,
                     "somente_leitura": acesso.somente_leitura, "sintetico": sintetico,
                     "eventos": len(self._eventos), "links": {"indice_modulos": "#/modulos"}},
            "disciplinas": disc, "modulos": modulos, "servicos": servicos,
            "agentes": agentes, "processos": processos, "execucoes": execs, "alertas": alertas,
        }

    # ---------------- indice dos 27 mapas individuais
    def indice_modulos(self, acesso: Acesso, agora: Optional[int] = None) -> Dict[str, Any]:
        agora = agora if agora is not None else agora_ms()
        if not acesso.tenant:
            raise ValueError("acesso sem tenant")
        ordem = self.ordem_modulos()
        disciplinas: List[Dict[str, Any]] = []
        total = 0
        for d, n in self.topo.disciplinas.items():
            itens: List[Dict[str, Any]] = []
            for mid in ordem:
                m = self.topo.modulos[mid]
                if m.disciplina_id != d or not self.posso_ver(acesso, mid):
                    continue
                h = self.saude(acesso.tenant, "modulo", mid, agora)
                svs = sorted(s.id for s in self.topo.servicos.values() if s.module_id == mid)
                ags = sorted(a.id for a in self.topo.agentes.values() if a.module_id == mid)
                prs = sorted(p.id for p in self.topo.processos.values() if p.module_id == mid)
                etapas = sum(len(self.topo.processos[p].steps) for p in prs)
                itens.append({
                    "id": mid, "nome": m.nome, "ordem": m.ordem, "disciplina_id": d,
                    "autor": self._autor_dict(m.autor_id), "status": h.status,
                    "qa_index": h.qa_index, "cobertura": h.cobertura,
                    "servicos": len(svs), "agentes": len(ags),
                    "processos": len(prs), "etapas": etapas,
                    "link": f"#/modulo/{mid}",
                })
            if itens:
                disciplinas.append({"id": d, "nome": n, "modulos": itens, "total": len(itens)})
                total += len(itens)
        return {
            "meta": {"gerado_em": agora, "tenant": acesso.tenant, "usuario": acesso.usuario,
                     "total_modulos": total, "total_disciplinas": len(disciplinas),
                     "links": {"mapa_completo": "#/mapa"},
                     "sintetico": any(e.sintetico for e in self._execucoes.values())},
            "disciplinas": disciplinas,
        }

    # ---------------- navegacao do mapa individual
    def navegacao_modulo(self, acesso: Acesso, module_id: str) -> Dict[str, Any]:
        if module_id not in self.topo.modulos:
            raise KeyError(module_id)
        if not self.posso_ver(acesso, module_id):
            raise PermissionError("sem permissao para este modulo")
        ordem = self.ordem_modulos()
        i = ordem.index(module_id)

        def vizinho(passo: int) -> Tuple[Optional[str], bool]:
            """Vizinho na direcao pedida (passo = -1 anterior, +1 proximo).

            Varre TODA a ordem canonica naquela direcao ate encontrar o primeiro
            modulo VISIVEL pelo usuario (pula qualquer quantidade de modulos sem
            permissao). So quando nao existe nenhum modulo visivel naquela direcao
            devolve o vizinho imediato do catalogo com acessivel=False; nas
            extremidades da ordem devolve (None, False).
            """
            # 1) primeiro modulo visivel em qualquer ponto da ordem, na direcao pedida
            j = i + passo
            while 0 <= j < len(ordem):
                if self.posso_ver(acesso, ordem[j]):
                    return ordem[j], True
                j += passo
            # 2) nenhum visivel naquela direcao: vizinho imediato do catalogo (nao acessivel)
            viz = i + passo
            if 0 <= viz < len(ordem):
                return ordem[viz], False
            # 3) extremidade da ordem canonica
            return None, False

        m = self.topo.modulos[module_id]
        ant, ant_ok = vizinho(-1)
        prox, prox_ok = vizinho(1)

        def saida(mid: Optional[str], acessivel: bool = True) -> Optional[Dict[str, Any]]:
            if mid is None:
                return None
            mm = self.topo.modulos[mid]
            return {"id": mid, "nome": mm.nome, "disciplina_id": mm.disciplina_id,
                    "link": f"#/modulo/{mid}", "acessivel": bool(acessivel)}

        return {
            "atual": module_id,
            "disciplina_id": m.disciplina_id,
            "disciplina_nome": self.topo.disciplinas[m.disciplina_id],
            "posicao": i + 1,
            "total": len(ordem),
            "anterior": saida(ant, ant_ok),
            "proximo": saida(prox, prox_ok),
            "voltar_mapa_completo": "#/mapa",
            "indice": "#/modulos",
        }

    # ---------------- mapa individual de um modulo (mesmo padrao do mapa completo)
    def mapa_modulo(self, acesso: Acesso, module_id: str, agora: Optional[int] = None) -> Dict[str, Any]:
        agora = agora if agora is not None else agora_ms()
        if module_id not in self.topo.modulos:
            raise KeyError(module_id)
        if not self.posso_ver(acesso, module_id):
            raise PermissionError("sem permissao para este modulo")
        m = self.topo.modulos[module_id]
        h = self.saude(acesso.tenant, "modulo", module_id, agora)

        servicos = []
        for s in sorted(self.topo.servicos.values(), key=lambda x: x.id):
            if s.module_id != module_id:
                continue
            hs = self.saude(acesso.tenant, "servico", s.id, agora)
            servicos.append({
                "id": s.id, "nome": s.nome, "modulo_id": s.module_id,
                "autor": self._autor_dict(s.autor_id),
                "status": hs.status, "qa_index": hs.qa_index,
                "latencia_p50_ms": hs.latencia_p50_ms, "latencia_p95_ms": hs.latencia_p95_ms,
                "fila": hs.fila, "taxa_erro": hs.taxa_erro,
                "razoes": hs.razoes,
            })

        agentes = []
        for a in sorted(self.topo.agentes.values(), key=lambda x: x.id):
            if a.module_id != module_id:
                continue
            ha = self.saude(acesso.tenant, "agente", a.id, agora)
            agentes.append({
                "id": a.id, "nome": a.nome, "modulo_id": a.module_id,
                "workflow": a.workflow, "gatilho": a.gatilho, "servico_id": a.service_id,
                "autor": self._autor_dict(a.autor_id),
                "status": ha.status, "qa_index": ha.qa_index, "razoes": ha.razoes,
            })

        processos = []
        contem: List[Dict[str, str]] = [{"de": module_id, "para": s["id"], "tipo": "contem"} for s in servicos]
        aciona: List[Dict[str, str]] = []
        sequencia: List[Dict[str, str]] = []
        for p in sorted((x for x in self.topo.processos.values() if x.module_id == module_id),
                        key=lambda x: x.id):
            hp = self.saude(acesso.tenant, "processo", p.id, agora)
            etapas = self._etapas_com_estado(acesso.tenant, p)
            processos.append({
                "id": p.id, "nome": p.nome, "modulo_id": p.module_id,
                "servico_id": p.service_id, "agente_id": p.agent_id,
                "etapas": etapas, "esperado_ms": p.esperado_ms(),
                "status": hp.status, "qa_index": hp.qa_index,
                "latencia_p50_ms": hp.latencia_p50_ms, "latencia_p95_ms": hp.latencia_p95_ms,
                "taxa_erro": hp.taxa_erro, "fila": hp.fila,
                "ultima_execucao_ts": hp.ultima_execucao_ts,
                "ultima_execucao_estado": hp.ultima_execucao_estado,
                "testes": {"total": hp.testes_total, "falhando": hp.testes_falhando},
                "cobertura": hp.cobertura, "cobertura_verde": hp.cobertura_verde,
                "razoes": hp.razoes,
            })
            if p.service_id:
                contem.append({"de": p.service_id, "para": p.id, "tipo": "contem"})
            if p.agent_id:
                aciona.append({"de": p.agent_id, "para": p.id, "tipo": "aciona"})
            for k in range(len(etapas) - 1):
                sequencia.append({"de": etapas[k]["id"], "para": etapas[k + 1]["id"], "tipo": "sequencia"})
        for a in agentes:
            if a["servico_id"]:
                contem.append({"de": a["servico_id"], "para": a["id"], "tipo": "contem"})

        testes = [
            {"test_id": t.test_id, "processo_id": t.process_id, "step_id": t.step_id,
             "ultimo_resultado": t.ultimo_resultado, "ultima_execucao_ts": t.ultima_execucao_ts}
            for t in sorted(self._testes.values(), key=lambda x: x.test_id)
            if t.tenant == acesso.tenant and t.process_id in {p["id"] for p in processos}
        ]

        execs = [self._exec_dict(e) for e in self.execucoes_modulo(acesso, module_id, agora, limite=20)]
        alertas = [self._alerta_dict(a) for a in self.detectar_travados(agora, acesso=acesso)
                   if a.module_id == module_id]
        sintetico = any(e.sintetico for e in self._execucoes.values())

        return {
            "meta": {"gerado_em": agora, "tenant": acesso.tenant, "usuario": acesso.usuario,
                     "tipo": "modulo", "modulo_id": module_id, "somente_leitura": acesso.somente_leitura,
                     "sintetico": sintetico},
            "navegacao": self.navegacao_modulo(acesso, module_id),
            "modulo": {
                "id": m.id, "nome": m.nome, "ordem": m.ordem,
                "disciplina_id": m.disciplina_id,
                "disciplina_nome": self.topo.disciplinas[m.disciplina_id],
                "autor": self._autor_dict(m.autor_id),
                "servicos": len(servicos), "agentes": len(agentes),
                "processos": len(processos),
                "etapas": sum(len(p["etapas"]) for p in processos),
            },
            "saude": h.para_dict(),
            "servicos": servicos, "agentes": agentes, "processos": processos,
            "conexoes": {"contem": contem, "aciona": aciona, "sequencia": sequencia},
            "testes": testes, "execucoes": execs, "alertas": alertas,
        }

    def detalhe_processo(self, acesso: Acesso, processo_id: str, agora: int) -> Dict[str, Any]:
        p = self.topo.processos.get(processo_id)
        if p is None:
            raise KeyError(processo_id)
        if not self.posso_ver(acesso, p.module_id):
            raise PermissionError("sem permissao para o modulo do processo")
        h = self.saude(acesso.tenant, "processo", processo_id, agora)
        execs = [e for e in self._execucoes.values()
                 if e.tenant == acesso.tenant and e.process_id == processo_id]
        execs.sort(key=lambda e: e.iniciou_ts, reverse=True)
        vinculos = [t for t in self._testes.values()
                    if t.tenant == acesso.tenant and t.process_id == processo_id]
        return {
            "processo": {
                "id": p.id, "nome": p.nome, "module_id": p.module_id,
                "servico_id": p.service_id, "agente_id": p.agent_id,
                "etapas": [{"id": s.id, "nome": s.nome, "ordem": s.ordem,
                            "esperado_ms": s.esperado_ms, "opcional": s.opcional} for s in p.steps],
                "modulo": self.topo.modulos[p.module_id].nome,
                "disciplina_id": self.topo.modulos[p.module_id].disciplina_id,
            },
            "saude": h.para_dict(),
            "execucoes": [self._exec_dict(e) for e in execs[:20]],
            "testes": [
                {"test_id": t.test_id, "step_id": t.step_id, "ultimo_resultado": t.ultimo_resultado,
                 "ultima_execucao_ts": t.ultima_execucao_ts}
                for t in vinculos
            ],
        }


# ------------------------------------------------------------------ mundo sintetico (demo)
def gerar_demo(seed: int = 7, agora: Optional[int] = None, tenant: str = "demo") -> MapaVivo:
    rnd = random.Random(seed)
    agora = agora if agora is not None else agora_ms()
    topo = Topology()
    for mid, m in topo.modulos.items():
        topo.add_servico(Service(f"{mid}.nucleo", f"{m.nome} - nucleo", mid))
    agentes_def = (
        ("plat.barramento", "qa-01", "QA-01 Coletor de Heartbeat de Servicos", "agendado"),
        ("plat.barramento", "qa-02", "QA-02 Coletor de Heartbeat de Agentes", "agendado"),
        ("plat.barramento", "qa-03", "QA-03 Ingestor de Eventos de Etapa", "webhook"),
        ("coleta.ingestao", "coleta.ingestao.agente", "Agente de Ingestao", "continuo"),
        ("deteccao.regras", "deteccao.regras.agente", "Agente de Correlacao", "evento"),
        ("resposta.playbooks", "resposta.playbooks.agente", "Agente de Playbooks", "manual"),
        ("exp.relatorios", "exp.relatorios.agente", "Agente de Relatorios", "agendado"),
    )
    agente_do_modulo: Dict[str, str] = {}
    for mod, aid, nome, gat in agentes_def:
        topo.add_agente(Agent(aid, nome, mod, workflow=aid, gatilho=gat, service_id=f"{mod}.nucleo"))
        agente_do_modulo[mod] = aid
    for mid, m in topo.modulos.items():
        passos = (
            Step(f"{mid}.principal.e1", "Receber entrada", 0, 2000),
            Step(f"{mid}.principal.e2", "Processar", 1, 8000),
            Step(f"{mid}.principal.e3", "Persistir", 2, 3000),
            Step(f"{mid}.principal.e4", "Publicar resultado", 3, 2000),
        )
        topo.add_processo(Process(f"{mid}.principal", f"{m.nome} - ciclo principal", mid, passos,
                                  service_id=f"{mid}.nucleo", agent_id=agente_do_modulo.get(mid, "")))
    mv = MapaVivo(topo)

    for sid in topo.servicos:
        atraso = rnd.randint(1000, 30000) if rnd.random() > 0.07 else rnd.randint(120000, 600000)
        mv.heartbeat(tenant, sid, "servico", agora - atraso,
                     {"vivo": True, "fila": rnd.randint(0, 30), "versao": "1.0"}, sintetico=True)
    for aid in topo.agentes:
        atraso = rnd.randint(1000, 45000) if rnd.random() > 0.10 else rnd.randint(120000, 600000)
        mv.heartbeat(tenant, aid, "agente", agora - atraso, {"vivo": True}, sintetico=True)

    procs = list(topo.processos.values())
    for k in range(60):
        p = rnd.choice(procs)
        ex = f"exec-{k:04d}"
        t = agora - rnd.randint(30_000, 800_000)
        mv.processar(Event(f"{ex}-0", t, EV_PROCESSO_INICIOU, tenant, p.id, p.module_id,
                           execution_id=ex, sintetico=True, dados={"iniciado_por": "agenda"}))
        falhou = False
        for i, s in enumerate(p.steps):
            if t > agora:
                break
            mv.processar(Event(f"{ex}-{i * 3 + 1}", t, EV_ETAPA_INICIOU, tenant, p.id, p.module_id,
                               execution_id=ex, step_id=s.id, sintetico=True))
            if i == 1 and k % 11 == 3:
                t += rnd.randint(100, s.esperado_ms)
                mv.processar(Event(f"{ex}-{i * 3 + 2}", t, EV_ETAPA_FALHOU, tenant, p.id, p.module_id,
                                   execution_id=ex, step_id=s.id, sintetico=True,
                                   dados={"erro": "timeout_do_passo"}))
                falhou = True
                break
            t += rnd.randint(200, max(300, int(s.esperado_ms * 1.1)))
            mv.processar(Event(f"{ex}-{i * 3 + 2}", t, EV_ETAPA_CONCLUIU, tenant, p.id, p.module_id,
                               execution_id=ex, step_id=s.id, sintetico=True))
        if falhou:
            mv.processar(Event(f"{ex}-fim", t, EV_PROCESSO_FALHOU, tenant, p.id, p.module_id,
                               execution_id=ex, sintetico=True, dados={"erro": "etapa falhou"}))
        elif t <= agora and rnd.random() > 0.25:
            mv.processar(Event(f"{ex}-fim", t, EV_PROCESSO_CONCLUIU, tenant, p.id, p.module_id,
                               execution_id=ex, sintetico=True))

    # garante ao menos uma execucao concluida por modulo (mapas individuais sempre tem dados)
    for p in procs:
        ex = f"base-{p.module_id}"
        ini = agora - 300_000
        mv.processar(Event(f"{ex}-0", ini, EV_PROCESSO_INICIOU, tenant, p.id, p.module_id,
                           execution_id=ex, sintetico=True, dados={"iniciado_por": "agenda"}))
        t = ini
        for i, s in enumerate(p.steps):
            mv.processar(Event(f"{ex}-{i * 3 + 1}", t, EV_ETAPA_INICIOU, tenant, p.id, p.module_id,
                               execution_id=ex, step_id=s.id, sintetico=True))
            t += max(100, s.esperado_ms // 2)
            mv.processar(Event(f"{ex}-{i * 3 + 2}", t, EV_ETAPA_CONCLUIU, tenant, p.id, p.module_id,
                               execution_id=ex, step_id=s.id, sintetico=True))
        mv.processar(Event(f"{ex}-fim", t, EV_PROCESSO_CONCLUIU, tenant, p.id, p.module_id,
                           execution_id=ex, sintetico=True))

    for j in range(2):   # execucoes travadas de proposito (etapa estourada)
        p = procs[j * 7 % len(procs)]
        ex = f"travada-{j:02d}"
        ini = agora - 30_000
        mv.processar(Event(f"{ex}-0", ini, EV_PROCESSO_INICIOU, tenant, p.id, p.module_id,
                           execution_id=ex, sintetico=True))
        mv.processar(Event(f"{ex}-1", ini, EV_ETAPA_INICIOU, tenant, p.id, p.module_id,
                           execution_id=ex, step_id=p.steps[0].id, sintetico=True))

    for k, p in enumerate(procs[:9]):
        for s in p.steps[: rnd.randint(1, 3)]:
            mv.registrar_teste(TestLink(
                test_id=f"teste-{p.id}-{s.id}", process_id=p.id, step_id=s.id,
                ultimo_resultado=("falhou" if k == 2 and s.ordem == 0 else "passou"),
                ultima_execucao_ts=agora - rnd.randint(60_000, 3_600_000), tenant=tenant,
            ))
    return mv


if __name__ == "__main__":
    mv = gerar_demo()
    acesso = Acesso.total("demo", "demo")
    p = mv.mapa(acesso)
    idx = mv.indice_modulos(acesso)
    mm = mv.mapa_modulo(acesso, "coleta.ingestao")
    print("mapa completo -> disciplinas:", len(p["disciplinas"]), "| modulos:", len(p["modulos"]),
          "| processos:", len(p["processos"]), "| execucoes:", len(p["execucoes"]),
          "| alertas:", len(p["alertas"]), "| sintetico:", p["meta"]["sintetico"])
    print("indice de modulos -> total:", idx["meta"]["total_modulos"],
          "| disciplinas:", idx["meta"]["total_disciplinas"])
    print("mapa individual ->", mm["modulo"]["nome"], "| servicos:", mm["modulo"]["servicos"],
          "| processos:", mm["modulo"]["processos"], "| qa:", mm["saude"]["qa_index"],
          "| anterior:", (mm["navegacao"]["anterior"] or {}).get("id"),
          "| proximo:", (mm["navegacao"]["proximo"] or {}).get("id"))