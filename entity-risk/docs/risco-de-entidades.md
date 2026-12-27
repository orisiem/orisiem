# Risco de entidades (entity risk scoring) — ORI SIEM
Versão: 1.0.0 · Data: 2026-12-27 · Módulo: `ori_siem/risk_engine.py`

## O que é
Score 0–100 por entidade (host, usuário, IP, processo, recurso de nuvem) que resume o
risco atual com base nos sinais observados, criticidade do ativo e vínculos declarados.

## De qual conceito público veio
Score de risco de host/usuário/serviço com faixas de nível, alimentado por alertas,
criticidade de ativo e watchlists (entity analytics de mercado) e priorização
por risco de ativo (XDRs de mercado). Apenas o conceito; nenhuma fórmula ou código copiado.

## Como foi implementado de forma original
- base(sinal) = peso × peso_severidade × confiança × amortecimento_rajada
- contribuição(sinal, entidade) = base × 0,5^(idade/meia_vida) × peso_tática × peso_criticidade
- raw(entidade) = soma das contribuições próprias + propagação por vínculo (1 salto padrão)
- score = 100 × (1 − e^(−raw/escala)) — saturação assintótica, nunca passa de 100
- amortecimento de rajada: N ocorrências da mesma regra em até 30 min recebem
  fator (1 + ln N)/N, limitado a 2,5 — evita inflar o score por repetição.
- explicação: cada avaliação lista as contribuições por sinal (id, regra, base,
  decaimento, efeito, motivo) e a origem da propagação.

## Uso
```python
from ori_siem.risk_engine import RiskEngine, RiskConfig
engine = RiskEngine(config=RiskConfig(), entities=entities, relations=relations)
for a in engine.assess(signals, now="2026-12-27T12:00:00Z"):
    print(a.entity.key, round(a.score, 1), a.band)