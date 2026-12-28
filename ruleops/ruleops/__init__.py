"""ori_ruleops - automacao regra -> playbook + runbook do ORI SIEM.

Pacote 100% original. Somente biblioteca padrao do Python e SQLite.
Sem rede, sem dependencias externas, sem nomes de fornecedores de mercado.
"""

__version__ = "1.0.0"
__all__ = ["config", "util", "db", "audit", "events", "rbac", "yamlwriter",
           "generator", "documents", "rules", "operations", "coverage",
           "console", "seed"]