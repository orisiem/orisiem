# 07 — Limitações conhecidas

Versão do documento: 1.0.0 — 2026-12-27

Limitações honestas do pacote na versão 1.0.0.

## 1. Catálogo é exemplo, não base de patch de produção

`data/fixdb/fixes.json` e `intel.example.json` usam ids fictícios `ORI-EX-*`
e estão marcados com `"example": true`. Não representam produtos, versões ou
vulnerabilidades reais. Produção exige alimentar o catálogo com a inteligência
real do ORI (NVD/CVE, KEV, EPSS) e com as versões corrigidas publicadas por
cada fabricante.

## 2. Execução real depende do adaptador do ORI AGENT

O pacote entrega o contrato (`OriAgentAdapter`) e um agente falso em memória
(`FakeOriAgent`). Nenhum comando real é executado aqui. A aplicação efetiva de
pacote, atualização de sistema operacional e configuração depende da
implementação do adaptador sobre o ORI AGENT / rotina de atualização do ORI.

## 3. Snapshot depende da capacidade do ambiente

`exigir_snapshot` é regra do plano, mas a criação do ponto de restauração é do
ambiente. Host com `snapshot_supported = false` bloqueia o plano. Rollback de
atualização de SO depende do snapshot existir; sem ele, o serviço tenta
reverter o pacote quando há nome de pacote.

## 4. Comparação de versão não cobre todos os esquemas

`version_key` cobre semver-like, letra de patch, `p`-level, pré-release
(`alpha`, `beta`, `pre`, `rc`, `dev`, `snapshot`), `~`, época, `+build`
ignorado e revisão de distro com palavra conhecida. Esquemas exóticos
(backport com sufixo numérico arbitrário, versões com data, build metadata
significativo) podem exigir ajuste no catálogo ou na normalização.

## 5. Sem patch = mitigação, não correção

Quando o catálogo não tem correção, o pacote não inventa versão: devolve
`sem_patch_publicado` (ou `sem_correcao_no_catalogo`) e uma rota de mitigação.
Mitigação reduz risco, não elimina vulnerabilidade; o achado fica `mitigado`
com prazo e volta a `aberto` quando o prazo vence.

## 6. Janelas são locais ao tenant

`MaintenanceWindow` usa dia da semana e fuso fixo (`±HH:MM`), sem horário de
verão automático, sem calendário de feriados e sem janela por host (a janela é
do plano/tenant). Host com janela própria exige plano separado.

## 7. Sem alta disponibilidade neste pacote

O banco é SQLite local, sem replicação, sem fila e sem coordenação entre
instâncias. Duas execuções simultâneas do mesmo plano não são impedidas por
lock distribuído — a proteção é o estado do plano e a validação de digest. Para
múltiplas instâncias, a coordenação precisa vir da plataforma.

## 8. Execução sequencial

O executor processa host a host e passo a passo, na ordem dos grupos. Não há
paralelismo por host nesta versão; o tempo total cresce linearmente com o
número de hosts.

## 9. Re-teste depende de uma nova varredura

`RetestService` não varre: recebe o resultado de um novo scan (por banco do
scanner ou arquivo) ou usa o `scan_runner` injetado. Sem nova varredura, o
achado não é fechado.

## 10. Sem varredura autenticada própria

A leitura de pacotes instalados no host é responsabilidade do scanner/agente.
O `ori_vulnfix` consome o achado (produto, versão, CVE) e o inventário
(`host`, `os_family`, `package_manager`), mas não coleta nada por conta própria.

## 11. Sem UI

A interface é CLI e API Python. Dashboard é saída JSON
(`gov-dashboard`), não tela.

## 12. Sem assinatura criptográfica das aprovações

A aprovação é registrada com ator, papel, digest e data, e entra na cadeia de
auditoria com hash. Não há assinatura digital por chave privada do aprovador.

## 13. Limites de volume

`max_steps` (padrão 200) e `max_hosts_por_lote` limitam o tamanho do plano.
Planos maiores são bloqueados por `passos_acima_do_limite`.