# ORI SIEM — Instaladores (Completo, Seletivo e Assistente Gráfico)

| Campo | Valor |
|---|---|
| Documento | doc/ori-siem/modulos-instaladores |
| Versão | 2.16.0 |
| Pacote | Pacote 2.15 — ORI MÓDULOS (complemento: instaladores) |
| Data | 27/12/2026 |
| Aplica-se a | ORI SIEM (base Fase 1 + Pacotes 2.1 a 2.15) |
| Pacote Python | `ori_modules` (Python 3.10+, apenas biblioteca padrão) |
| Sistemas | Ubuntu Server (padrão) e demais Linux com systemd; Windows Server 2016+ |

## 1. Escopo e situação

### 1.1 Implantado neste complemento (v2.16.0)
- Instalador **COMPLETO** (`ori_modules.installers.full`): instala todos os 22 módulos do catálogo.
- Instalador **SELETIVO** (`ori_modules.installers.selective`): usa o resolvedor do ORI MÓDULOS
  (perfil, lista de módulos ou descritor de pacote por cliente).
- **Assistente gráfico** (`ori_modules.installers.wizard`): servidor HTTP local (127.0.0.1),
  aberto no navegador do servidor, com 8 telas: boas-vindas/requisitos, modo, seleção de módulos
  (dependências marcadas automaticamente, conflito bloqueado com explicação), pasta/porta, resumo,
  progresso, conclusão e log.
- Pré-verificações nos dois sistemas: SO, versão do Python, espaço em disco, porta livre,
  privilégios de administrador/root, escrita na pasta, systemd / ferramentas do Windows.
- Linux: unidade systemd, launcher, usuário de serviço `ori`, hook idempotente no `install.sh`.
- Windows Server: Serviço do Windows via `New-Service`/`sc.exe` (PowerShell nativo), host de
  serviço em Python puro (ctypes), atalhos no Menu Iniciar/Desktop, `uninstall.cmd`/`uninstall.ps1`.
- Desinstalação limpa nos dois sistemas, preservando `data/`, `config/` e `logs/` por padrão;
  `--purge` remove tudo.
- Modo silencioso/CLI unificado (`ori_modules.installers.silent`) com `install`, `uninstall`,
  `package`, `plan`, `preflight`, `status` — inclusive instalação por descritor de pacote do cliente.
- Testes automatizados e esta documentação.

### 1.2 Pendente (fora de escopo deste complemento)
- Payloads reais por módulo (`<payload_dir>/<id>.tar.gz`) e o entrypoint do serviço do produto
  (`app/ori-siem`, `app/ori-siem-service.py` ou módulo `ori_service`).
- Interface de seleção no instalador nativo existente (o hook no `install.sh` já chama o modo silencioso).
- Assinatura assimétrica do descritor de pacote.
- Fluxo de atualização in-place (hoje: reinstalação com `--force`).
- Teste de execução real do Serviço do Windows em ambiente Windows (o host é validado por compilação
  e os scripts por conteúdo; a execução depende de máquina Windows).

## 2. Arquitetura

```text
              ┌──────────────────────────────────────────────────────────────┐
              │  Instalador COMPLETO │ SELETIVO │ WIZARD │ SILENCIOSO         │
              └───────────────┬──────────────────────────────┬───────────────┘
                              │ InstallRequest               │
                              ▼                              ▼
                   ┌─────────────────────────────────────────────────────┐
                   │ common.run_install()  (pipeline único)              │
                   │  resolve → preflight → diretórios → módulos         │
                   │  → config → serviço → conclusão                     │
                   └───────┬───────────────────────┬─────────────────────┘
                           │                       │
                 ┌─────────▼─────────┐   ┌─────────▼─────────┐
                 │ installer.install_│   │ linux.py /        │
                 │ order (on_event)  │   │ windows.py        │
                 └───────────────────┘   └───────────────────┘