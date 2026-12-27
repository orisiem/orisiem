# ORI SIEM multi-tenant e IAM avançado

## Objetivo

Gerenciar vários clientes (MSSP/SOC central) com **isolamento forte**: dados
de um cliente nunca são lidos, correlacionados, enriquecidos ou exibidos
para outro. Especialistas são administrados **centralmente**, mas só acessam
os tenants/ambientes para os quais receberam concessão explícita.

## Modelo

```text
Administração central (identidades, papéis, políticas, auditoria)
        │  concessões com escopo + validade
        ▼
Especialista ──RBAC+ABAC──► Tenant A / prod ─ eventos, alertas, casos,
        │                   Tenant A / ot     CTI, vulns, dashboards
        └─────────────────► Tenant B / prod ─ partição separada, chave própria
Platform admin ───────────► plataforma (sem leitura de dados de cliente)
Break-glass ──────────────► acesso temporário aprovado e auditado
```

- Todo registro carrega `tenant_id` + `environment` (e `ori.tenant_id` /
  `ori.environment`). Registro marcado com outro tenant é recusado na
  ingestão e na gravação.
- Partições por `tenant/ambiente/coleção`: eventos, alertas, casos, CTI,
  vulnerabilidades e dashboards. IDs iguais em clientes diferentes não
  colidem. Não existe leitura global de dados.
- `Engine` é instanciado por tenant: correlação e CTI nunca misturam
  clientes. CLI: `--tenant cliente-a --ambiente prod`.
- Chave derivada por tenant para assinatura/selo de registros; selo de um
  cliente não abre em outro. Em produção: chave-mestra em KMS/HSM, rotação
  programada e AEAD da plataforma.

## Papéis (RBAC)

| Papel | Escopo | Pode |
|---|---|---|
| `platform_admin` | global | tenants, identidade, política; **não lê dados de cliente** |
| `tenant_admin` | tenant | gerir tenant/usuários do cliente, aprovar SOAR, rotacionar chaves |
| `soc_manager` | tenant | operação completa, aprovação SOAR, auditoria do tenant |
| `analyst_n1` | tenant/ambiente | triagem, comentários, leitura |
| `analyst_n2` | tenant/ambiente | investigação, casos, SOAR dry-run |
| `analyst_n3` | tenant/ambiente | resposta, CTI/vulns escrita, SOAR e aprovação |
| `cti_analyst` | tenant/ambiente | CTI escrita, leitura operacional |
| `auditor` | tenant | somente leitura + auditoria do tenant |
| `client_readonly` | tenant | alertas/casos/vulns/dashboards em leitura |
| `ingest_service` | tenant/ambiente | somente ingestão de eventos |

Concessões têm validade opcional e escopo de ambientes. Papel de dados sem
tenant é inválido por construção; `platform_admin` com tenant também.

## ABAC (atributos)

Além do papel, a decisão considera: tenant ativo/suspenso, ambiente
existente, MFA do tenant, allowlist de rede, sensibilidade do recurso,
pertencimento do recurso ao mesmo tenant/ambiente, validade da concessão e
finalidade declarada em break-glass. **Deny-by-default**: dúvida = negação
explicada e auditada. Ações sensíveis (SOAR execute/approve, rotação de
chave, gestão de identidade) exigem MFA sempre.

## Identidade, MFA, OIDC/SAML e sessões

- Interfaces `OidcClaimsAdapter` e `SamlClaimsAdapter` validam
  emissor/audiência/validade e detectam MFA (`amr`/`acr`, AuthnContext).
  A verificação criptográfica do protocolo (JWKS/assinatura OIDC,
  XML-DSig SAML) fica na biblioteca/IdP especializado — nunca caseira.
- Sessões opacas revogáveis: token guardado só como hash, expiração,
  revogação individual e por usuário (offboarding central desativa e
  revoga tudo).
- Least privilege: especialista nasce sem acesso; cada concessão é mínima,
  com escopo, validade e justificativa registrada.

## Break-glass

Acesso emergencial de `platform_admin`/especialista a dados de um cliente:
justificativa detalhada, aprovador diferente do solicitante, permissões
mínimas, tenant/ambientes exatos, 1–240 minutos, finalidade declarada em
cada uso e auditoria completa. Expirou, acabou — sem renovação silenciosa.

## Auditoria

Append-only encadeada por hash (`AuditLog.verify_chain`), com ator, ação,
tenant/ambiente, decisão allow/deny e detalhe. Auditor de cliente vê só as
entradas do seu tenant. Adulteração quebra a cadeia e é detectável.

## Uso (MVP local, dados sintéticos)

```python
from siem_soar import (RoleAssignment, Tenant, TenantEnvironment,
                       TenantStore, TenantUser)

store = TenantStore()  # produção: chave-mestra vinda de KMS/HSM
store.create_tenant(Tenant("cliente-a", "Cliente A", ("prod", "ot")))
store.add_user(TenantUser("n2", "Analista N2", mfa_enrolled=True))
store.assign(RoleAssignment("n2", "analyst_n2", "cliente-a"))
n2 = store.principal("n2", mfa_verified=True)
scope = TenantEnvironment("cliente-a", "prod")
store.put(n2, scope, "alerts", {"id": "1", "title": "Sintético"})
print(store.list(n2, scope, "alerts"))
print(store.dashboard_summary(n2, scope))
```

## Endurecimento adversarial (frente IAM)

Testado em `tests/test_tenancy_iam_adversarial.py` (matriz coleção ×
cross-tenant, papéis, ABAC, break-glass, sessões, federação, chaves,
offboarding e superfícies Engine/casos/API-CLI/dashboard):

- Allowlist de rede nega rede ausente; marcas de escopo conflitantes
  (`tenant_id` × `ori.tenant_id`) são recusadas; registro restrito sem
  MFA some da listagem e é negado na leitura; contagens do dashboard
  só incluem coleções legíveis pelo papel; sobrescrita silenciosa de
  ID é recusada (`overwrite=True` explícito).
- `tenant_admin` não escala via concessão (sem `tenant_admin`/
  `platform_admin`, sem auto-concessão, só ambientes que ele cobre).
- Break-glass exige MFA, aprovador real, tenant/ambiente existentes e
  é revogável; suspender/desativar revoga grants e sessões.
- Principal com `session_id` é validado contra a sessão a cada
  operação (MFA/rede/atribuições relidos); sessão revogada ou papel
  retirado vale imediatamente. `principal_from_session(token)` é o
  caminho de login; principal sem sessão é modo local confiável.
- OIDC/SAML negam `sub`/`NameID` vazio, `nbf`/`not_before` futuro e
  audiência errada; grupo solto não vira lista de caracteres.
  `assignments_from_claims` só concede papel via mapa explícito e
  nunca `platform_admin`.
- Rotação de chave não órfã selo/assinatura antigos; offboarding com
  `purge=True` apaga partições, atribuições e o salt da chave
  (crypto-shredding). Exportação LGPD exige auditor/`tenant_admin` do
  cliente com MFA em todos os ambientes — `platform_admin` não exporta.
- Superfícies ligadas ao tenant: `Engine` valida slug e todas as
  marcas do evento e escreve SOAR em `base_dir/tenant/ambiente`;
  `CaseManager(require_tenant=True)`/`SocPipeline` negam operação sem
  tenant; `OriApi(tenant_id=...)`/CLI `--tenant --ambiente` recusam
  alerta/IOC de outro cliente; seletor do dashboard é fail-closed
  (id desconhecido mantém contexto), break-glass é por
  tenant+ambiente e metadado de tenant sem designação fica oculto.

## Limites honestos e próximos passos de produção

Este é o núcleo de controle do MVP local (memória, biblioteca padrão).
Antes de clientes reais: persistência com RLS e índices compostos
`(tenant_id, environment, ...)` em todos os stores, filas/índices de busca
por tenant, quotas/rate-limit por tenant, KMS/HSM + AEAD, IdP real
(Keycloak ou equivalente) com MFA/WebAuthn, SCIM para provisionamento,
backup/restore por tenant, exportação/offboarding LGPD, testes de
penetração cross-tenant e revisão jurídica/segurança independente.
