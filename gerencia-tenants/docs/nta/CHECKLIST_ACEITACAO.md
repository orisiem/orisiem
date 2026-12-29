# Checklist de Aceitação — NTA

## Funcional
- [ ] Assistente cria tenant em rascunho sem criar recursos operacionais
- [ ] Falha em qualquer fase de provisionamento reverte tudo (rollback)
- [ ] Transição de estado inválida é recusada e auditada
- [ ] Suspensão revoga todas as sessões e bloqueia operações
- [ ] Reativação exige MFA
- [ ] Encerramento e descarte exigem dupla aprovação dos donos
- [ ] Exportação final precede retenção e descarte
- [ ] Legal hold impede descarte
- [ ] Certificado de descarte emitido e auditado

## Acessos
- [ ] Convite expirado não ativa
- [ ] MFA obrigatório no primeiro acesso
- [ ] Ninguém altera o próprio papel
- [ ] Concessão direta exige justificativa
- [ ] ABAC só restringe, nunca amplia
- [ ] Raio-X mostra origem de cada permissão
- [ ] Sessão revogada/expirada não é aceita
- [ ] Token reflete mudança de papel

## Módulos e cotas
- [ ] Habilitar exige dependências
- [ ] Desabilitar com dependentes é bloqueado ou congela em cascata
- [ ] Módulo congelado nega acesso
- [ ] Reativação possível dentro da carência (30 dias)
- [ ] Descarte após carência, auditado
- [ ] Cota alerta 80%, estrangula 100% (fila, sem descarte)
- [ ] Cota persistente leva o tenant a `restrito`
- [ ] Cota de um tenant não afeta o vizinho

## Governança
- [ ] Campanha por risco (mensal/trimestral/semestral)
- [ ] Revisor não revisa o próprio acesso
- [ ] Silêncio revoga privilégio e sensível
- [ ] Silêncio mantém acesso padrão
- [ ] Fechamento da campanha relê o estado e derruba sessão do revogado
- [ ] Métricas: remoções confirmadas, tempo mediano, sem uso, sem dono
- [ ] Conta dormente 30/45/60; conta de emergência ignorada
- [ ] Break-glass: aprovação de terceiro, MFA, TTL, revisão pós-uso

## Adversarial (18/18 obrigatório)
- [ ] 01 parâmetro de tenant divergente
- [ ] 02 enumeração de objeto de outro tenant
- [ ] 03 token do tenant A em requisição do tenant B
- [ ] 04 sessão revogada ainda aceita
- [ ] 05 token expirado / após mudança de papel
- [ ] 06 papel sem permissão de módulo
- [ ] 07 módulo desabilitado ainda respondendo
- [ ] 08 platform_admin lendo dado de cliente
- [ ] 09 tenant_admin lendo auditoria de plataforma
- [ ] 10 exportação cross-tenant sem aprovação
- [ ] 11 break-glass sem aprovação / sem MFA / após TTL
- [ ] 12 ingestão do tenant A no endpoint do tenant B
- [ ] 13 consulta sem tenant devolve zero linhas
- [ ] 14 worker sem contexto
- [ ] 15 agregado não reconstrói indivíduo de outro tenant
- [ ] 16 canário nunca vaza para outro tenant
- [ ] 17 cota isolada entre tenants
- [ ] 18 dado ilegível após descarte criptográfico