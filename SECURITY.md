# Política de Segurança

## Versões suportadas

O ORI SIEM está em fase de MVP. Até a primeira release estável, apenas a branch principal recebe correções de segurança.

| Versão | Suporte |
|---|---|
| `main` | Sim |
| Versões anteriores ao MVP | Não |

## Como reportar uma vulnerabilidade

Não abra issue pública com detalhes exploráveis.

Use o recurso privado de reporte de vulnerabilidade do [repositório oficial no GitHub](https://github.com/orisiem/orisiem) (**Security → Report a vulnerability**), se habilitado; se não estiver, contate os mantenedores por canal privado, sem detalhe explorável em público. Inclua:

- descrição do impacto;
- versão/commit afetado;
- passos mínimos de reprodução com dados sintéticos;
- evidências sem segredos ou dados reais;
- sugestão de correção, se houver.

Não acesse dados de terceiros, não interrompa serviços e não execute testes destrutivos para demonstrar uma falha.

## Práticas do projeto

- Segredos nunca devem ser commitados.
- Fixtures e exemplos devem ser sintéticos.
- Entradas de log, IOC e feed são tratadas como não confiáveis.
- Ações SOAR destrutivas exigem dry-run, aprovação humana e auditoria.
- Dependências e licenças devem ser revisadas antes da inclusão
  (matriz e política em `docs/supply-chain-licencas.md`).
- Dependabot, CodeQL e `pip-audit` rodam no CI; na publicação, ativar
  também secret scanning, push protection e Dependabot alerts no GitHub
  (configuração do repositório).
- Releases devem incluir SBOM (CycloneDX), checksums e assinatura.

## Divulgação

A divulgação pública deve ocorrer após correção ou mitigação razoável, com crédito ao pesquisador quando autorizado.
