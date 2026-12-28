"""Catálogo público de táticas e técnicas (MITRE ATT&CK) e TTPs por tenant."""
from __future__ import annotations

from .core import NaoEncontrado, Sessao, ValidacaoError, para_iso

TATICAS = {
    "TA0043": "Reconnaissance",
    "TA0042": "Resource Development",
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0011": "Command and Control",
    "TA0010": "Exfiltration",
    "TA0040": "Impact",
}

TECNICAS = {
    "T1589": {"nome": "Gather Victim Identity Information", "taticas": ["TA0043"]},
    "T1595": {"nome": "Active Scanning", "taticas": ["TA0043"]},
    "T1590": {"nome": "Gather Victim Network Information", "taticas": ["TA0043"]},
    "T1592": {"nome": "Gather Victim Host Information", "taticas": ["TA0043"]},
    "T1598": {"nome": "Phishing for Information", "taticas": ["TA0043"]},
    "T1583": {"nome": "Acquire Infrastructure", "taticas": ["TA0042"]},
    "T1587": {"nome": "Develop Capabilities", "taticas": ["TA0042"]},
    "T1608": {"nome": "Stage Capabilities", "taticas": ["TA0042"]},
    "T1078": {"nome": "Valid Accounts", "taticas": ["TA0001", "TA0003", "TA0004", "TA0005"]},
    "T1190": {"nome": "Exploit Public-Facing Application", "taticas": ["TA0001"]},
    "T1566": {"nome": "Phishing", "taticas": ["TA0001"]},
    "T1059": {"nome": "Command and Scripting Interpreter", "taticas": ["TA0002"]},
    "T1053": {"nome": "Scheduled Task/Job", "taticas": ["TA0002", "TA0003", "TA0004"]},
    "T1547": {"nome": "Boot or Logon Autostart Execution", "taticas": ["TA0003", "TA0004"]},
    "T1068": {"nome": "Exploitation for Privilege Escalation", "taticas": ["TA0004"]},
    "T1562": {"nome": "Impair Defenses", "taticas": ["TA0005"]},
    "T1070": {"nome": "Indicator Removal", "taticas": ["TA0005"]},
    "T1110": {"nome": "Brute Force", "taticas": ["TA0006"]},
    "T1003": {"nome": "OS Credential Dumping", "taticas": ["TA0006"]},
    "T1057": {"nome": "Process Discovery", "taticas": ["TA0007"]},
    "T1046": {"nome": "Network Service Discovery", "taticas": ["TA0007"]},
    "T1021": {"nome": "Remote Services", "taticas": ["TA0008"]},
    "T1560": {"nome": "Archive Collected Data", "taticas": ["TA0009"]},
    "T1071": {"nome": "Application Layer Protocol", "taticas": ["TA0011"]},
    "T1105": {"nome": "Ingress Tool Transfer", "taticas": ["TA0011"]},
    "T1041": {"nome": "Exfiltration Over C2 Channel", "taticas": ["TA0010"]},
    "T1486": {"nome": "Data Encrypted for Impact", "taticas": ["TA0040"]},
    "T1490": {"nome": "Inhibit System Recovery", "taticas": ["TA0040"]},
}

CATALOGO = {
    "taticas": TATICAS,
    "tecnicas": TECNICAS,
    "fonte": "matriz pública de táticas e técnicas de adversário (ATT&CK)",
}


class Taticas:
    @staticmethod
    def listar() -> list[dict]:
        return [{"id": k, "nome": v} for k, v in TATICAS.items()]


class Tecnicas:
    @staticmethod
    def listar() -> list[dict]:
        return [{"id": k, "nome": v["nome"], "taticas": v["taticas"]} for k, v in TECNICAS.items()]

    @staticmethod
    def obter(technique_id: str) -> dict:
        t = TECNICAS.get(str(technique_id).upper())
        if t is None:
            raise ValidacaoError(f"técnica fora do catálogo público: {technique_id}")
        return {"id": str(technique_id).upper(), "nome": t["nome"], "taticas": t["taticas"]}


class TtpServico:
    def __init__(self, sessao: Sessao):
        self.s = sessao
        self.b = sessao.banco

    def registrar(self, technique_id: str, ator_id: int | None = None,
                  campaign_id: int | None = None, fonte: str = "interno") -> dict:
        self.s.exigir("cti.escrever")
        if ator_id is None and campaign_id is None:
            raise ValidacaoError("informe ator_id ou campaign_id")
        tec = Tecnicas.obter(technique_id)
        tactic_id = tec["taticas"][0]
        agora = para_iso(self.s.agora())
        cur = self.b.x(
            "INSERT INTO cti_ttp (tenant_id, ator_id, campaign_id, technique_id, tecnica_nome,"
            " tactic_id, tatica_nome, fonte, criado_em) VALUES (?,?,?,?,?,?,?,?,?)",
            (self.s.tenant_id, ator_id, campaign_id, tec["id"], tec["nome"], tactic_id,
             TATICAS[tactic_id], fonte, agora))
        self.s.auditar("ttp.registrado", "cti_ttp", cur.lastrowid,
                       {"technique_id": tec["id"], "ator_id": ator_id, "campanha_id": campaign_id})
        linha = self.b.um("SELECT * FROM cti_ttp WHERE id=?", (cur.lastrowid,))
        return dict(linha)

    def listar(self, ator_id: int | None = None, campaign_id: int | None = None) -> list[dict]:
        self.s.exigir("cti.ler")
        sql = "SELECT * FROM cti_ttp WHERE tenant_id=?"
        params: list = [self.s.tenant_id]
        if ator_id is not None:
            sql += " AND ator_id=?"; params.append(int(ator_id))
        if campaign_id is not None:
            sql += " AND campaign_id=?"; params.append(int(campaign_id))
        return [dict(l) for l in self.b.q(sql + " ORDER BY id ASC", params)]

    def tecnicas_do_tenant(self) -> set[str]:
        linhas = self.b.q("SELECT DISTINCT technique_id FROM cti_ttp WHERE tenant_id=?",
                          (self.s.tenant_id,))
        return {l["technique_id"] for l in linhas}