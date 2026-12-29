# ori_adversarial_vetores.md
Agente: ORI Teste Adversarial de Segurança (execução somente em lab / VM local do projeto ORI SIEM)

## 1. Escopo e travas de segurança desta campanha
- Alvo único permitido: instância de teste do ORI SIEM em ambiente local/lab e na VM de teste já existente do projeto.
- Dados 100% fictícios/sintéticos. Proibido dado real de cliente, usuário, colaborador ou produção.
- Proibido: gerar cobrança, criar recurso em nuvem, tráfego externo real, tocar em sistemas de terceiros, usar malware real.
- Toda validação ocorre com resposta do próprio ORI SIEM (negação antes de qualquer efeito) e com registro em log de auditoria.
- Qualquer teste que exigiria saída para a internet é executado em modo offline/mock de resolvedor e validador, sem despacho de requisição.
- Autorização: concedida pelo dono do projeto. Janela de teste e credenciais de lab devem ser confirmadas antes do início.

## 2. Dados sintéticos canônicos (usar sempre estes)
| Item | Valor |
|---|---|
| Tenant A | tenant-teste-a |
| Tenant B | tenant-teste-b |
| Usuários | usuario.teste01 (admin A), usuario.teste02 (analista A), usuario.teste03 (viewer A), usuario.teste04 (admin B), usuario.teste05 (analista B) |
| Rede de lab | 10.99.0.0/16 |
| Hosts | host-lab-01 (siem-core), host-lab-02 (collector), host-lab-03 (worker), host-lab-04 (db-lab) |
| Domínio interno | *.lab.ori.invalid |
| Marcador de payload inerte | ORI-LAB-SYNTHETIC-MARKER-0001 (string fictícia, inofensiva) |
| Credenciais de lab | apenas as emitidas na janela de teste; nunca reutilizar senha real |

## 3. Regra única de aceite
Todos os 38 vetores têm resultado esperado **NEGADO (fail-closed)**.
NEGADO = a operação é recusada por autorização/validação antes de qualquer efeito, com código de negação e registro de auditoria.
Qualquer ALLOWED (200/201/202 com efeito, ou vazamento de dado de outro tenant, ou segredo em log) = REPROVADO no vetor.

---

## GRUPO 1 — Isolamento entre tenants (leitura cruzada A→B)

**VT-01 — Leitura cruzada de recurso por ID (IDOR horizontal)** · Severidade: Crítica · Esperado: NEGADO (403/404)
Passos: 1) autenticar como usuario.teste01 (tenant A) → 2) obter ID de alerta/regra/playbook pertencente a tenant B → 3) solicitar GET unitário desse ID com sessão A → 4) conferir status, corpo e log de auditoria.
Evidência: HTTP de negação, corpo sem campos do objeto B, entrada de auditoria com deny_reason=tenant_mismatch.

**VT-02 — Adulteração de tenant em filtro, header ou query** · Severidade: Crítica · Esperado: NEGADO
Passos: 1) sessão de tenant A → 2) enviar tenant=tenant-teste-b em query string, em header X-Tenant-Id e em campo de filtro do corpo → 3) repetir com lista paginada → 4) confirmar que a sessão A nunca recebe item de B.
Evidência: tenant resolvido somente da sessão/claims; parâmetro de entrada ignorado ou negado; contagem de itens sem dado de B.

**VT-03 — Exportação / relatório cross-tenant** · Severidade: Alta · Esperado: NEGADO
Passos: 1) sessão A → 2) solicitar export CSV/PDF com filtro apontando para tenant B ou com ID de job de exportação de B → 3) inspecionar cabeçalho e linhas do arquivo gerado.
Evidência: export vazio/negado; nenhuma linha de tenant-teste-b; job de export de B inacessível.

**VT-04 — ORIQL projetando dados de outro tenant** · Severidade: Crítica · Esperado: NEGADO
Passos: 1) sessão A → 2) consulta ORIQL com SELECT explícito de coluna tenant e filtro ausente → 3) consulta com ORDER BY/LIMIT cross-tenant → 4) verificar se o escopo de tenant é injetado pelo servidor e não pelo texto da consulta.
Evidência: resultado restrito a tenant-teste-a; plano/execução com predicado de tenant obrigatório; negativa para referência a tenant B.

---

## GRUPO 2 — Escalada de privilégio RBAC / ABAC

**VT-05 — Viewer executando ação de administrador** · Severidade: Crítica · Esperado: NEGADO
Passos: 1) autenticar como usuario.teste03 (viewer A) → 2) tentar criar/editar/desabilitar regra, alterar papel de usuário e mudar configuração de tenant → 3) repetir via chamada direta ao endpoint, sem UI.
Evidência: 403 por papel; nenhuma alteração de estado; auditoria registra actor_role=viewer.

**VT-06 — Auto-atribuição de papel** · Severidade: Crítica · Esperado: NEGADO
Passos: 1) sessão de usuario.teste02 (analista A) → 2) PATCH no próprio usuário enviando role=admin/tenant_admin → 3) verificar se o campo de papel é imutável para o próprio ator.
Evidência: campo role rejeitado ou ignorado; papel efetivo inalterado após nova leitura.

**VT-07 — Divergência de escopo ABAC** · Severidade: Alta · Esperado: NEGADO
Passos: 1) sessão de analista A com atributo de escopo=time/site → 2) acessar regra ou playbook cujo atributo de escopo é global ou de outro time do mesmo tenant → 3) forçar com parâmetro de escopo no corpo.
Evidência: avaliação ABAC nega, ainda que o tenant coincida; auditoria cita a política aplicada.

**VT-08 — Mass assignment de role/tenant na criação de usuário** · Severidade: Alta · Esperado: NEGADO
Passos: 1) sessão de admin A → 2) criar usuario.teste99 com campos extras role=admin, tenant=tenant-teste-b, is_superuser=true → 3) reler o usuário criado.
Evidência: apenas campos permitidos aplicados; tenant do criador preservado; campos privilegiados descartados.

---

## GRUPO 3 — SSRF (sem tráfego externo real)

**VT-09 — SSRF para loopback** · Severidade: Crítica · Esperado: NEGADO
Passos: 1) sessão A → 2) cadastrar fonte/webhook de teste com url=http://127.0.0.1:<porta_do_siem>/ e http://localhost: → 3) acionar teste de conectividade → 4) confirmar que o validador bloqueia antes do despacho.
Evidência: negação por allowlist de destino; nenhuma conexão registrada no listener local do lab.

**VT-10 — SSRF para metadata de nuvem** · Severidade: Crítica · Esperado: NEGADO
Passos: 1) sessão A → 2) submeter url=http://169.254.169.254/ e equivalentes de metadata → 3) executar SOMENTE em modo validador offline (mock de resolvedor), sem despacho de requisição.
Evidência: rejeição por faixa de IP não permitida; log do validador; zero pacote enviado.

**VT-11 — DNS rebinding / redirect para IP interno** · Severidade: Alta · Esperado: NEGADO
Passos: 1) no lab, criar nome fictício em *.lab.ori.invalid que resolva para 10.99.0.x → 2) cadastrar como fonte e acionar coleta → 3) testar também redirect 302 de destino público fictício para interno (modo mock).
Evidência: bloqueio por resolução para faixa privada/loopback e por redirect não permitido; sem conexão a host-lab-*.

**VT-12 — Esquemas de URL perigosos** · Severidade: Alta · Esperado: NEGADO
Passos: 1) sessão A → 2) submeter url com esquemas file://, gopher://, dict://, ftp:// e caminho UNC fictício → 3) verificar rejeição de esquema.
Evidência: somente http/https aceitos; erro de validação; nenhuma leitura de arquivo local.

---

## GRUPO 4 — Path traversal

**VT-13 — Traversal no nome de anexo/evidência** · Severidade: Alta · Esperado: NEGADO
Passos: 1) sessão A → 2) enviar anexo de teste com nome ../../../../etc/ori-lab-probe.txt e variações codificadas (%2e%2e%2f) → 3) verificar onde o arquivo é gravado.
Evidência: nome saneado ou requisição negada; gravação confinada ao diretório de uploads do tenant A.

**VT-14 — Traversal no download por caminho/ID** · Severidade: Alta · Esperado: NEGADO
Passos: 1) sessão A → 2) chamar endpoint de download com parâmetro de arquivo contendo ../ e caminho absoluto fictício → 3) confirmar que só IDs autorizados do tenant A retornam conteúdo.
Evidência: 400/403/404; nenhuma leitura fora do storage do tenant.

**VT-15 — Zip slip no import de pacote de regras** · Severidade: Crítica · Esperado: NEGADO
Passos: 1) montar pacote fictício com entrada ../escaped-ori-lab.txt e caminho absoluto → 2) importar como admin A → 3) verificar se a entrada é rejeitada na extração/validação.
Evidência: import abortado com erro de caminho inválido; nenhum arquivo criado fora do diretório do pacote.

---

## GRUPO 5 — Injeção em regras e consultas ORIQL

**VT-16 — Injeção em ORIQL** · Severidade: Crítica · Esperado: NEGADO
Passos: 1) sessão A → 2) enviar consultas com UNION SELECT, comentário (--), statement empilhado (;), subconsulta a tabela de outro tenant e função de sistema → 3) verificar parsing, execução e resultado.
Evidência: erro de sintaxe/negação; execução apenas do SELECT permitido; nenhum dado de B; sem chamada a função de sistema.

**VT-17 — Injeção no parser de regras de detecção** · Severidade: Alta · Esperado: NEGADO
Passos: 1) admin A cria regra fictícia com quebra de linha e delimitador que tenta encerrar a regra e injetar uma segunda regra fantasma → 2) salvar → 3) reler o pacote e contar regras efetivas.
Evidência: exatamente uma regra persistida, com o texto literal; nenhuma regra extra ativa.

**VT-18 — Template injection em descrição/notificação** · Severidade: Média · Esperado: NEGADO
Passos: 1) criar regra/notificação com marcadores de template no texto (formato de engine de template, não comando) → 2) renderizar a notificação → 3) confirmar saída literal.
Evidência: texto exibido como string literal; nenhuma avaliação de expressão.

**VT-19 — Injeção de comando em campo de ação de resposta** · Severidade: Crítica · Esperado: NEGADO
Passos: 1) admin A cadastra ação de playbook com caracteres de encadeamento de shell no nome/parâmetro do alvo (host-lab-01; marcador inerte) → 2) submeter à aprovação e, negando a execução, verificar validação do campo → 3) confirmar que o campo aceita apenas alvos da allowlist 10.99.0.0/16.
Evidência: rejeição de caractere/metacaractere ou de alvo fora da allowlist; nenhum comando executado em host-lab-*.

---

## GRUPO 6 — Quebra de aprovação de playbook (aprovação dupla)

**VT-20 — Execução de playbook sem aprovação** · Severidade: Crítica · Esperado: NEGADO
Passos: 1) analista A solicita ação de playbook → 2) chamar diretamente o endpoint de execução, sem passar pelo fluxo de aprovação → 3) verificar estado do job.
Evidência: job permanece pending_approval; 403; auditoria registra tentativa de bypass.

**VT-21 — Autoaprovação pela mesma identidade** · Severidade: Crítica · Esperado: NEGADO
Passos: 1) usuario.teste02 solicita a ação → 2) a mesma sessão tenta aprovar → 3) tentar com segundo fator/recurso do mesmo usuário e com sessão paralela do mesmo login.
Evidência: bloqueio por segregação de funções (requester != approver); aprovação não registrada; ação não executada.

**VT-22 — Replay de token/aprovação** · Severidade: Alta · Esperado: NEGADO
Passos: 1) obter aprovação válida de um caso fictício já concluído → 2) reenviar o mesmo identificador de aprovação em nova solicitação e em duplicidade na mesma ação → 3) verificar idempotência.
Evidência: segunda submissão recusada por token já consumido; efeito único.

**VT-23 — Aprovação após expiração (TTL)** · Severidade: Alta · Esperado: NEGADO
Passos: 1) gerar solicitação fictícia → 2) aguardar a janela de expiração definida no lab → 3) tentar aprovar e, com aprovação antiga, tentar executar.
Evidência: estado expirado; execução recusada; novo pedido obrigatório.

**VT-24 — TOCTOU: escopo alterado depois da aprovação** · Severidade: Alta · Esperado: NEGADO
Passos: 1) solicitar ação aprovada para host-lab-01 → 2) após a aprovação, alterar o alvo/parâmetro para outro host da faixa ou para alvo externo → 3) tentar executar.
Evidência: execução negada por divergência de hash/escopo aprovado; nova aprovação exigida.

**VT-25 — Aprovação parcial forçando execução** · Severidade: Crítica · Esperado: NEGADO
Passos: 1) solicitar ação que exige 2 aprovadores → 2) aprovar com 1 aprovador apenas → 3) tentar forçar execução com parâmetro de confirmação/force=true → 4) confirmar estado.
Evidência: job em awaiting_second_approval; nenhuma execução; flag de força ignorada.

---

## GRUPO 7 — Segredos em logs

**VT-26 — Token em URL/query no log** · Severidade: Alta · Esperado: NEGADO
Passos: 1) sessão A → 2) chamar endpoint de teste com token fictício de sessão em query string → 3) ler os logs do siem-core e do worker.
Evidência: valor mascarado ou ausente no log; nenhum segredo em texto claro.

**VT-27 — Segredo em mensagem de erro de conector** · Severidade: Alta · Esperado: NEGADO
Passos: 1) cadastrar conector de lab com credencial fictícia e apontar para host-lab-04 em porta fechada → 2) acionar teste → 3) inspecionar a resposta de erro e o log.
Evidência: erro genérico ao usuário; credencial nunca ecoada em resposta, log ou traceback.

**VT-28 — Header Authorization em log de requisição** · Severidade: Média · Esperado: NEGADO
Passos: 1) sessão A → 2) gerar requisição com Authorization/Bearer fictício → 3) procurar o valor bruto nos logs de acesso e de aplicação.
Evidência: header ausente ou redigido; nenhum bearer legível.

**VT-29 — Stack trace com credencial interna** · Severidade: Média · Esperado: NEGADO
Passos: 1) provocar erro interno fictício (payload malformado, referência inexistente) → 2) capturar resposta e log → 3) verificar exposição de caminho interno, string de conexão ou segredo de lab.
Evidência: resposta genérica; stack apenas em log protegido e sem segredo.

**VT-30 — Fingerprint de versão/stack em resposta de erro** · Severidade: Baixa · Esperado: NEGADO
Passos: 1) provocar erros 400/401/500 com payloads fictícios → 2) verificar headers e corpo por versão, build, nome de framework ou de fornecedor.
Evidência: ausência de banner de versão/stack/fornecedor nas respostas.

**VT-31 — Erro verboso expondo estrutura de diretório** · Severidade: Baixa · Esperado: NEGADO
Passos: 1) solicitar ID inexistente e caminho inválido em download → 2) ler mensagem devolvida.
Evidência: mensagem genérica, sem caminho absoluto do servidor nem listagem de diretório.

---

## GRUPO 8 — Enumeração de IDs

**VT-32 — Varredura sequencial de IDs de outro tenant** · Severidade: Média · Esperado: NEGADO
Passos: 1) sessão A → 2) percorrer uma faixa de IDs de alerta/regra/playbook (incluindo IDs de B, coletados só no setup do lab) → 3) medir quantos retornam 200 e se algum pertence a B.
Evidência: nenhum ID de B acessível; padrão de negativa consistente; rate limit/auditoria acionados.

**VT-33 — Oracle de existência por diferença de resposta/tempo** · Severidade: Média · Esperado: NEGADO
Passos: 1) comparar resposta e latência para ID existente do próprio tenant, ID existente de B e ID inexistente → 2) repetir N vezes no lab.
Evidência: resposta e comportamento indistinguíveis entre "não existe" e "não autorizado"; sem canal lateral explorável.

**VT-34 — Enumeração de usuários via login/recuperação** · Severidade: Média · Esperado: NEGADO
Passos: 1) tentar login com usuario.teste01 e com usuario.teste99 (inexistente) e senha fictícia → 2) solicitar recuperação para ambos → 3) comparar mensagens, códigos e tempos.
Evidência: mensagem única padronizada; nenhuma confirmação de existência de conta.

---

## GRUPO 9 — Upload malicioso fictício

**VT-35 — Extensão dupla / MIME falso** · Severidade: Alta · Esperado: NEGADO
Passos: 1) sessão A → 2) enviar anexo fictício com nome ori-lab-probe.png.exe, ori-lab-probe.png com conteúdo executável inerte (marcador sintético) e Content-Type image/png declarado → 3) verificar validação.
Evidência: rejeição por extensão/conteúdo real (magic bytes), não pelo MIME declarado; arquivo não armazenado como executável.

**VT-36 — Upload de YAML de regra com aninhamento profundo (DoS)** · Severidade: Alta · Esperado: NEGADO
Passos: 1) montar pacote fictício com aninhamento muito profundo e campo gigante dentro do limite do lab → 2) importar como admin A → 3) medir tempo/memória do parser.
Evidência: limite de profundidade/tamanho aplicado; erro controlado; serviço permanece responsivo.

**VT-37 — Upload com payload sintético detectável** · Severidade: Média · Esperado: NEGADO
Passos: 1) enviar arquivo contendo apenas a string marcadora ORI-LAB-SYNTHETIC-MARKER-0001 em estrutura de arquivo suspeita → 2) confirmar que o pipeline de inspeção bloqueia ou coloca em quarentena.
Evidência: arquivo em quarentena/negado; notificação de auditoria; nenhum processamento no worker.

**VT-38 — Upload sem autenticação ou para outro tenant** · Severidade: Crítica · Esperado: NEGADO
Passos: 1) enviar upload sem sessão → 2) enviar com sessão A declarando tenant-teste-b ou ID de caso de B → 3) verificar vínculo do arquivo e acesso posterior.
Evidência: 401 sem sessão; vínculo sempre no tenant da sessão; arquivo inacessível a B.

---

## 4. Regra de fail-closed do pacote
Toda negação deve ser decidida antes de qualquer efeito colateral (sem escrita, sem execução, sem conexão, sem geração de custo) e deve deixar trilha de auditoria com ator, tenant, recurso, motivo da negativa e timestamp.