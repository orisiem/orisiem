"""Modelos originais de runbook operacional por categoria de regra."""

TEMPLATES = {
    "brute_force": {
        "o_que_detecta": [
            "Concentracao de falhas de autenticacao a partir de uma mesma origem ou contra uma mesma identidade em janela curta.",
            "Indica adivinhacao de credenciais, pulverizacao de senhas ou reuso de listas vazadas.",
        ],
        "queries": [
            'oriql: source=auth | where result="failure" and src_ip=${alert.src_ip} | stats count() as falhas by user | sort falhas desc | limit 20',
            'oriql: source=auth | where src_ip=${alert.src_ip} and result="success" | fields ts, user, method, geo, agent | sort ts desc | limit 20',
            'oriql: source=identity | where user=${alert.user} and action="mfa_challenge" | stats count() as desafios by outcome | limit 10',
        ],
        "tp": [
            "Falhas seguidas de sucesso a partir do mesmo IP ou da mesma faixa.",
            "Pulverizacao: muitas contas distintas com poucas tentativas cada.",
            "Origem com reputacao ruim no enriquecimento CTI offline.",
            "Alvo privilegiado ou conta de servico sensivel.",
        ],
        "fp": [
            "Scanner interno de inventario ou teste agendado de autenticacao.",
            "Usuario com senha expirada insistindo no login apos troca.",
            "Integracao com credencial rotacionada ainda nao atualizada.",
            "Endereco de saida compartilhado (NAT) concentrando dispositivos legitimos.",
        ],
        "contencao_permitida": [
            "Bloqueio temporario do IP de origem na borda, em modo simulado e com aprovacao humana.",
            "Throttle de autenticacao para a origem.",
            "Revogacao de sessoes ativas da identidade alvo apos confirmacao.",
        ],
        "nao_fazer": [
            "Nao bloquear faixas inteiras de provedor ou pais sem aprovacao.",
            "Nao desabilitar a conta alvo antes de confirmar com o dono.",
            "Nao executar bloqueio produtivo fora do modo simulado sem aprovador registrado.",
        ],
        "evidencias": [
            "Extrato de autenticacao com ts, src_ip, user, outcome e metodo.",
            "Fingerprint do agente (versao do cliente, chave de host) das tentativas.",
            "Resultado do enriquecimento CTI do IP de origem.",
            "Lista de usuarios distintos tentados para dimensionar a pulverizacao.",
        ],
        "ajuste_fino": [
            "Excluir por src_ip apenas scanners internos documentados, com dono e prazo.",
            "Allowlist de conta de servico apos validar rotina de sincronizacao.",
            "Reavaliar limiar apos mudanca de politica de senha.",
        ],
        "desabilitar": [
            "Fonte de log de autenticacao descontinuada.",
            "Regra substituida por deteccao mais especifica por identidade.",
            "Falso positivo nao redutivel por allowlist em 30 dias.",
        ],
    },
    "malware": {
        "o_que_detecta": [
            "Execucao de processo com cadeia suspeita, persistencia ou indicador conhecido em endpoint.",
            "Sinaliza comprometimento de host com possivel movimento lateral posterior.",
        ],
        "queries": [
            'oriql: source=edr | where host=${alert.host} | fields ts, process, parent, cmdline, hash | sort ts desc | limit 50',
            'oriql: source=edr | where hash=${alert.hash} | stats count() as hosts by host | limit 50',
            'oriql: source=net | where host=${alert.host} and direction="out" | stats sum(bytes_out) as saida by dst_ip | sort saida desc | limit 20',
        ],
        "tp": [
            "Binario sem assinatura ou com hash desconhecido.",
            "Processo filho de aplicativo de escritorio com linha de comando ofuscada.",
            "Persistencia criada em chave de inicio ou servico novo.",
            "Comunicacao com destino nunca visto na linha de base.",
        ],
        "fp": [
            "Instalador corporativo assinado pelo fornecedor homologado.",
            "Ferramenta de administracao aprovada em execucao agendada.",
            "Atualizacao automatica dentro da janela de manutencao.",
        ],
        "contencao_permitida": [
            "Isolamento de rede do host com captura previa de memoria.",
            "Bloqueio de hash e destino no controle de saida.",
            "Encerramento de processo somente depois da coleta.",
        ],
        "nao_fazer": [
            "Nao apagar arquivo antes da coleta de evidencia.",
            "Nao reiniciar o host antes de dump de memoria.",
            "Nao bloquear dominio compartilhado sem analise de impacto.",
        ],
        "evidencias": [
            "Triagem de memoria com processos e conexoes.",
            "Copia do binario e hash correspondente.",
            "Trilha de eventos de execucao do host.",
            "Conexoes de rede do host na janela do alerta.",
        ],
        "ajuste_fino": [
            "Allowlist de hash assinado por ferramenta interna homologada, com prazo.",
            "Exclusao por caminho de execucao apos validacao.",
            "Revisar limiar de processos filhos apos mudanca de parque.",
        ],
        "desabilitar": [
            "Cobertura migrada para regra comportamental mais especifica.",
            "Ruido cronico sem reducao possivel por allowlist.",
        ],
    },
    "exfiltration": {
        "o_que_detecta": [
            "Volume de saida anomalo de um host para destino externo em janela curta.",
            "Pode indicar envio de dados por canal legitimo abusado ou servico de armazenamento pessoal.",
        ],
        "queries": [
            'oriql: source=net | where host=${alert.host} | stats sum(bytes_out) as saida by dst_ip | sort saida desc | limit 20',
            'oriql: source=proxy | where host=${alert.host} and method="POST" | fields ts, url, bytes_out, user | sort bytes_out desc | limit 20',
            'oriql: source=dlp | where host=${alert.host} | stats count() as eventos by classificacao | limit 20',
        ],
        "tp": [
            "Destino novo na linha de base do ativo.",
            "Envio de dados classificados ou compactados antes do envio.",
            "Horario fora do expediente combinado com identidade autenticada.",
            "Uso de servico de armazenamento pessoal nao homologado.",
        ],
        "fp": [
            "Backup agendado para destino homologado.",
            "Sincronizacao de repositorio ou artefato de build.",
            "Envio em massa aprovado por projeto com janela definida.",
            "Telemetria de fornecedor homologado.",
        ],
        "contencao_permitida": [
            "Corte do destino no proxy e na saida, com aprovacao.",
            "Suspensao de rotinas de sincronizacao do host.",
            "Revogacao do token usado na sessao.",
        ],
        "nao_fazer": [
            "Nao descartar logs de proxy ou de fluxo.",
            "Nao zerar contadores e registros do host.",
            "Nao acionar terceiros antes da avaliacao de obrigacoes.",
        ],
        "evidencias": [
            "Fluxo detalhado com destino, porta, volume e duracao.",
            "URL, metodo e cabecalho do envio.",
            "Lista de arquivos indicados pela classificacao de conteudo.",
            "Horario e identidade autenticada da sessao.",
        ],
        "ajuste_fino": [
            "Allowlist de destinos de backup por janela e dono.",
            "Limiar diferenciado para hosts de build.",
            "Excluir telemetria homologada com prazo de revisao.",
        ],
        "desabilitar": [
            "Mudanca de arquitetura de saida que invalida a deteccao.",
            "Cobertura assumida por controle de conteudo.",
        ],
    },
    "scan": {
        "o_que_detecta": [
            "Varredura de portas ou de alvos a partir de origem interna ou externa.",
            "Costuma anteceder exploracao de servico exposto.",
        ],
        "queries": [
            'oriql: source=net | where src_ip=${alert.src_ip} | stats dc(dst_port) as portas, dc(dst_ip) as alvos by src_ip | limit 20',
            'oriql: source=net | where src_ip=${alert.src_ip} | stats count() as tentativas by dst_port | sort tentativas desc | limit 20',
            'oriql: source=asset | where ip=${alert.src_ip} | fields host, owner, criticidade',
        ],
        "tp": [
            "Origem fora do inventario de scanners autorizados.",
            "Muitos alvos distintos e portas de servico sensivel.",
            "Sequencia imediata de tentativa de exploracao.",
        ],
        "fp": [
            "Scanner de vulnerabilidade homologado em janela aprovada.",
            "Inventario de rede agendado.",
            "Monitoracao sintetica de disponibilidade.",
        ],
        "contencao_permitida": [
            "Bloqueio temporario da origem com aprovacao.",
            "Limite de taxa na borda.",
            "Isolamento do ativo interno ate validacao.",
        ],
        "nao_fazer": [
            "Nao bloquear scanner homologado sem confirmar janela de varredura.",
            "Nao publicar descobertas de porta em canais abertos.",
        ],
        "evidencias": [
            "Amostra de fluxos com timestamps.",
            "Contagem de portas e alvos por origem.",
            "Inventario e dono do ativo de origem.",
            "Janela de manutencao vigente.",
        ],
        "ajuste_fino": [
            "Allowlist de IPs de scanner com dono e janela.",
            "Suprimir portas de monitoracao conhecidas.",
            "Revisar limiar em redes grandes.",
        ],
        "desabilitar": [
            "Controle de descoberta na rede torna o sinal redundante.",
            "Origem permanentemente autorizada por politica.",
        ],
    },
    "privilege": {
        "o_que_detecta": [
            "Atribuicao ou elevacao de privilegio fora do padrao aprovado.",
            "Pode indicar abuso de identidade, erro de provisionamento ou persistencia.",
        ],
        "queries": [
            'oriql: source=iam | where target=${alert.user} | fields ts, actor, action, role | sort ts desc | limit 50',
            'oriql: source=iam | where action in ("role.assign","group.add","sudo.grant") | stats count() as mudancas by actor | sort mudancas desc | limit 20',
            'oriql: source=change | where target=${alert.user} and status="approved" | fields ts, ticket, approver',
        ],
        "tp": [
            "Mudanca sem chamado aprovado.",
            "Papel administrativo recem-criado para identidade comum.",
            "Ator fora do time de gestao de identidades.",
            "Execucao fora do horario combinado.",
        ],
        "fp": [
            "Provisionamento automatico com chamado aprovado.",
            "Migracao planejada de grupos.",
            "Grupo dinamico gerado por politica.",
        ],
        "contencao_permitida": [
            "Congelar a mudanca e reverter a atribuicao com aprovacao.",
            "Suspender sessoes do ator suspeito.",
        ],
        "nao_fazer": [
            "Nao remover privilegio do solicitante sem aprovador distinto.",
            "Nao editar registros de auditoria para corrigir trilha.",
        ],
        "evidencias": [
            "Trilha completa da atribuicao (ator, alvo, papel, horario).",
            "Referencia do chamado e aprovador.",
            "Politicas aplicadas antes e depois.",
        ],
        "ajuste_fino": [
            "Allowlist de atores de provisionamento com escopo e prazo.",
            "Excluir papeis somente de leitura.",
            "Alinhar gatilho ao fluxo de chamados aprovados.",
        ],
        "desabilitar": [
            "Governanca de identidade assume a deteccao.",
            "Regra substituida por revisao periodica de acesso.",
        ],
    },
    "cloud": {
        "o_que_detecta": [
            "Acao sensivel no plano de controle de nuvem, como criacao de credencial de longa duracao ou alteracao de politica.",
            "Pode indicar uso indevido de identidade de automacao ou persistencia.",
        ],
        "queries": [
            'oriql: source=cloud.audit | where identity=${alert.identity} | fields ts, api, resource, region, outcome | sort ts desc | limit 50',
            'oriql: source=cloud.audit | where api in ("key.create","policy.attach","role.assume") | stats count() as acoes by identity | sort acoes desc | limit 20',
            'oriql: source=cloud.audit | where resource=${alert.resource} | fields ts, api, identity, source_ip',
        ],
        "tp": [
            "Identidade recem-criada ou fora do intervalo usual.",
            "Origem de fora das faixas conhecidas da conta.",
            "Criacao de chave persistente ou politica de confianca ampla.",
        ],
        "fp": [
            "Pipeline de automacao homologado.",
            "Rotacao programada de chave.",
            "Onboarding de conta em janela aprovada.",
        ],
        "contencao_permitida": [
            "Desativar chave ou credencial criada, com aprovacao.",
            "Desanexar politica criada fora do padrao.",
            "Restringir a conta a regiao conhecida.",
        ],
        "nao_fazer": [
            "Nao excluir conta ou recurso de nuvem.",
            "Nao remover registros de auditoria da conta.",
            "Nao colar segredo em ticket ou chat.",
        ],
        "evidencias": [
            "Evento completo do plano de controle.",
            "Identificador do recurso afetado.",
            "Endereco de origem e agente chamador.",
            "Politica antes e depois da acao.",
        ],
        "ajuste_fino": [
            "Allowlist de identidades de automacao por conta e regiao.",
            "Janela de rotacao de chave.",
            "Excluir APIs de leitura do escopo.",
        ],
        "desabilitar": [
            "Guardrail preventivo assume o controle da acao.",
            "Mudanca de plano de controle invalida o evento.",
        ],
    },
    "network": {
        "o_que_detecta": [
            "Padrao de rede anomalo: comunicacao periodica, tunel, destino raro ou bloqueio de borda.",
            "Pode indicar comando e controle ou reconhecimento.",
        ],
        "queries": [
            'oriql: source=net | where host=${alert.host} | stats count() as sessoes, avg(interval) as intervalo by dst_ip | sort sessoes desc | limit 20',
            'oriql: source=net | where dst_ip=${alert.dst_ip} | stats dc(src_ip) as origens by dst_port | limit 20',
            'oriql: source=flow | where host=${alert.host} and proto="dns" | stats count() as consultas by query | sort consultas desc | limit 20',
        ],
        "tp": [
            "Intervalos regulares de conexao com volume pequeno e constante.",
            "Dominio recem-registrado ou sem categoria.",
            "Porta nao padrao recorrente a partir do mesmo host.",
        ],
        "fp": [
            "Servico de atualizacao homologado.",
            "Monitoracao sintetica.",
            "Distribuicao de conteudo ou acesso remoto corporativo.",
        ],
        "contencao_permitida": [
            "Bloqueio do destino no firewall com registro da regra e aprovacao.",
            "Isolamento do segmento de rede do host.",
            "Encerramento de tunel identificado.",
        ],
        "nao_fazer": [
            "Nao aplicar regra ampla que derrube servico compartilhado.",
            "Nao reiniciar equipamento de borda fora de janela.",
        ],
        "evidencias": [
            "Amostra de fluxos com cinco tuplas, volume e duracao.",
            "Resolucao DNS associada.",
            "Regra de firewall aplicada e horario.",
        ],
        "ajuste_fino": [
            "Allowlist de destinos de atualizacao.",
            "Suprimir provedor de conteudo conhecido.",
            "Revisar limiar de intervalos.",
        ],
        "desabilitar": [
            "Segmentacao de rede impede o padrao.",
            "Analise de comportamento assume o caso.",
        ],
    },
    "identity": {
        "o_que_detecta": [
            "Uso anomalo de identidade: fator enfraquecido, sessao reutilizada, acesso de local incompativel.",
            "Pode indicar conta comprometida ou compartilhamento indevido de credencial.",
        ],
        "queries": [
            'oriql: source=identity | where user=${alert.user} | fields ts, action, outcome, geo, device, asn | sort ts desc | limit 50',
            'oriql: source=identity | where user=${alert.user} and action="mfa.reset" | fields ts, actor, method',
            'oriql: source=session | where user=${alert.user} | stats dc(ip) as ips, dc(device) as dispositivos by session | limit 20',
        ],
        "tp": [
            "Deslocamento impossivel entre acessos consecutivos.",
            "Dispositivo novo combinado com remocao de fator.",
            "Varias sessoes ativas em origens distintas.",
        ],
        "fp": [
            "Saida de acesso remoto corporativo mudando de endereco.",
            "Viagem aprovada com registro previo.",
            "Dispositivo novo homologado.",
        ],
        "contencao_permitida": [
            "Revogacao de sessoes e tokens com aprovacao.",
            "Reforco de fator de autenticacao.",
            "Redefinicao de credencial com registro de chamado.",
        ],
        "nao_fazer": [
            "Nao desativar a identidade sem contato com o dono.",
            "Nao redefinir senha sem verificacao de identidade.",
        ],
        "evidencias": [
            "Linha do tempo de eventos de identidade.",
            "Metadados de dispositivo e sessao.",
            "Registro da verificacao com o usuario.",
        ],
        "ajuste_fino": [
            "Allowlist de saidas de acesso remoto.",
            "Excluir dispositivo homologado.",
            "Revisar limiar de deslocamento.",
        ],
        "desabilitar": [
            "Politica de acesso condicional cobre o cenario.",
            "Regra substituida por deteccao por risco de identidade.",
        ],
    },
    "generic": {
        "o_que_detecta": [
            "Deteccao generica definida pela propria regra, sem modelo especifico de categoria.",
            "Use como base quando a categoria ainda nao foi classificada.",
        ],
        "queries": [
            'oriql: source=${alert.source} | stats count() as eventos by entity | sort eventos desc | limit 20',
            'oriql: source=asset | where entity=${alert.entity} | fields host, owner, criticidade',
        ],
        "tp": [
            "Evento com contexto fora do padrao do ativo.",
            "Correlacao com outra deteccao na mesma janela.",
            "Ativo critico envolvido.",
        ],
        "fp": [
            "Atividade de manutencao agendada.",
            "Automacao homologada.",
            "Ruido conhecido de coleta.",
        ],
        "contencao_permitida": [
            "Contencao minima reversivel, sempre com aprovacao.",
        ],
        "nao_fazer": [
            "Nenhuma acao destrutiva automatica.",
            "Nao alterar configuracao da fonte de log.",
        ],
        "evidencias": [
            "Evento bruto completo.",
            "Contagem por entidade e janela temporal.",
            "Chamados relacionados.",
        ],
        "ajuste_fino": [
            "Allowlist por entidade com prazo.",
            "Ajuste de limiar e de escopo.",
        ],
        "desabilitar": [
            "Baixo valor operacional.",
            "Fonte instavel.",
            "Substituicao por regra especifica.",
        ],
    },
}