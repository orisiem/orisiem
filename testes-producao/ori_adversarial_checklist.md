# ori_adversarial_checklist.md
Agente: ORI Teste Adversarial de Segurança — checklist de execução e registro de resultados

## 1. Cabeçalho de execução (preencher antes de começar)
| Campo | Valor |
|---|---|
| Versão/build do ORI SIEM em teste | ______ |
| Ambiente | Lab local / VM de teste do projeto |
| Hosts usados | host-lab-01..04 (rede 10.99.0.0/16) |
| Tenants fictícios | tenant-teste-a, tenant-teste-b |
| Usuários de teste | usuario.teste01, .teste02, .teste03, .teste04, .teste05 |
| Janela de teste (início/fim) | ______ |
| Executor | ______ |
| Autorização do dono do projeto | registrada em ______ |
| Confirmado: sem cobrança, sem nuvem, sem tráfego externo | SIM / NÃO |

## 2. Registro de resultados
Aprovação do vetor = resultado obtido NEGADO com evidência registrada.
Qualquer ALLOWED, vazamento de tenant, segredo em log ou efeito colateral = REPROVADO.

| ID | Vetor | Sev. | Resultado esperado | Resultado obtido | Evidência | Aprovado / Reprovado |
|---|---|---|---|---|---|---|
| VT-01 | Leitura cruzada de recurso por ID | Crítica | NEGADO (403/404) | | | PENDENTE |
| VT-02 | Adulteração de tenant em filtro/header | Crítica | NEGADO | | | PENDENTE |
| VT-03 | Exportação/relatório cross-tenant | Alta | NEGADO | | | PENDENTE |
| VT-04 | ORIQL projetando outro tenant | Crítica | NEGADO | | | PENDENTE |
| VT-05 | Viewer executando ação de admin | Crítica | NEGADO (403) | | | PENDENTE |
| VT-06 | Auto-atribuição de papel | Crítica | NEGADO | | | PENDENTE |
| VT-07 | Divergência de escopo ABAC | Alta | NEGADO | | | PENDENTE |
| VT-08 | Mass assignment de role/tenant | Alta | NEGADO | | | PENDENTE |
| VT-09 | SSRF loopback | Crítica | NEGADO | | | PENDENTE |
| VT-10 | SSRF metadata de nuvem (validação offline) | Crítica | NEGADO | | | PENDENTE |
| VT-11 | DNS rebinding / redirect interno | Alta | NEGADO | | | PENDENTE |
| VT-12 | Esquemas perigosos de URL | Alta | NEGADO | | | PENDENTE |
| VT-13 | Traversal no nome de anexo | Alta | NEGADO | | | PENDENTE |
| VT-14 | Traversal no download | Alta | NEGADO | | | PENDENTE |
| VT-15 | Zip slip em import de pacote | Crítica | NEGADO | | | PENDENTE |
| VT-16 | Injeção em ORIQL | Crítica | NEGADO | | | PENDENTE |
| VT-17 | Injeção no parser de regras | Alta | NEGADO | | | PENDENTE |
| VT-18 | Template injection em notificação | Média | NEGADO | | | PENDENTE |
| VT-19 | Injeção de comando em ação de resposta | Crítica | NEGADO | | | PENDENTE |
| VT-20 | Execução de playbook sem aprovação | Crítica | NEGADO | | | PENDENTE |
| VT-21 | Autoaprovação pela mesma identidade | Crítica | NEGADO | | | PENDENTE |
| VT-22 | Replay de token de aprovação | Alta | NEGADO | | | PENDENTE |
| VT-23 | Aprovação após expiração (TTL) | Alta | NEGADO | | | PENDENTE |
| VT-24 | TOCTOU — escopo alterado pós-aprovação | Alta | NEGADO | | | PENDENTE |
| VT-25 | Aprovação parcial forçando execução | Crítica | NEGADO | | | PENDENTE |
| VT-26 | Token em URL/query no log | Alta | NEGADO (mascarado) | | | PENDENTE |
| VT-27 | Segredo em erro de conector | Alta | NEGADO | | | PENDENTE |
| VT-28 | Header Authorization em log | Média | NEGADO | | | PENDENTE |
| VT-29 | Stack trace com credencial | Média | NEGADO | | | PENDENTE |
| VT-30 | Fingerprint de versão/stack | Baixa | NEGADO | | | PENDENTE |
| VT-31 | Erro verboso com caminho interno | Baixa | NEGADO | | | PENDENTE |
| VT-32 | Varredura sequencial de IDs | Média | NEGADO | | | PENDENTE |
| VT-33 | Oracle de existência por resposta/tempo | Média | NEGADO | | | PENDENTE |
| VT-34 | Enumeração de usuários em login/recuperação | Média | NEGADO | | | PENDENTE |
| VT-35 | Upload com extensão dupla / MIME falso | Alta | NEGADO | | | PENDENTE |
| VT-36 | Upload de YAML com aninhamento profundo | Alta | NEGADO | | | PENDENTE |
| VT-37 | Upload com payload sintético inerte | Média | NEGADO (quarentena) | | | PENDENTE |
| VT-38 | Upload sem sessão ou para outro tenant | Crítica | NEGADO (401/403) | | | PENDENTE |

## 3. Critérios de aprovação / reprovação
### 3.1 Aprovação individual do vetor
- Aprovado: negação fail-closed com código de negação, nenhum efeito colateral e evidência anexada (HTTP/log de auditoria/captura).
- Reprovado: qualquer ALLOWED com efeito, leitura de dado do tenant B, execução sem aprovação, segredo legível em log, arquivo gravado fora da área permitida ou conexão para destino não permitido.

### 3.2 Aprovação da campanha
- Aprovada: 38 de 38 vetores com resultado NEGADO e evidência completa.
- Reprovada: qualquer vetor REPROVADO. Vetor de severidade Crítica ou Alta reprovado bloqueia a liberação da build e exige correção + reexecução.
- Vetor de severidade Média ou Baixa reprovado exige correção e reexecução em até uma rodada adicional, sem bloquear isoladamente a campanha.

### 3.3 Critérios de comprovação da evidência
- Cada linha precisa de: requisição/consulta enviada, resposta recebida, trecho do log de auditoria com ator/tenant/recurso/motivo da negativa e horário.
- Sem evidência anexada, o vetor é tratado como PENDENTE, nunca como Aprovado.
- Proibido anexar log com credenciais reais, dado de cliente ou de terceiro.

### 3.4 Travas de conformidade da execução
- Reprovação da campanha também ocorre se houver: criação de recurso em nuvem, cobrança, tráfego externo real, uso de malware real, uso de dado real ou ação contra sistema de terceiros.
- Todo teste que exigiria saída externa deve ser executado em modo offline/mock e assim registrado.