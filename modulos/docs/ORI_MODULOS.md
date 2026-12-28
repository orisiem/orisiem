# ORI SIEM — ORI MÓDULOS (ORI SIEM Modular)

| Campo | Valor |
|---|---|
| Documento | doc/ori-siem/modulos |
| Versão | 2.15.0 |
| Pacote | Pacote 2.15 — ORI MÓDULOS |
| Data | 27/12/2026 |
| Aplica-se a | ORI SIEM (base Fase 1 + Pacotes 2.1 a 2.14) |
| Pacote Python | `ori_modules` (Python 3.10+, apenas biblioteca padrão) |

## 1. Escopo e situação

### 1.1 Implantado neste pacote (Pacote 2.15)
- Manifesto por módulo com validação estrita (`manifest.py`).
- Registro único com os 22 módulos reais do ORI e suas dependências reais (`registry.py`).
- Resolvedor com fechamento de dependências, modo auto-include/strict, conflito, ciclo e
  ordem topológica determinística (`resolver.py`, `graph.py`).
- Perfis Essencial, SOC Completo, Enterprise/Completo, Forense e Vulnerabilidades (`profiles.py`).
- Descritor de pacote por cliente em JSON com hash SHA-256 canônico e fingerprint do catálogo (`packaging.py`).
- Instalador seletivo por descritor + instalação completa preservada (`installer.py`, `cli.py`).
- Testes automatizados `unittest` (manifesto, registro, resolução, conflito, ciclo, perfis,
  pacote por cliente, ordem topológica, instalador, CLI).
- Esta documentação.

### 1.2 Pendente (fora de escopo deste pacote)
- Build dos payloads reais por módulo (`<id>.tar.gz`): o instalador consome payloads quando
  existirem; sem payload o módulo fica `registered_without_payload`.
- Assinatura criptográfica do descritor (hoje: hash de integridade; assinatura assimétrica fica para pacote futuro).
- Tela/web de seleção interativa de módulos.
- Download remoto de pacotes e catálogo de módulos por licença.
- Integração do subcomando ao binário/script principal de instalação do ORI (a CLI aqui é a
  implementação de referência e pode ser chamada pelo instalador atual).
- Migração de instalações legadas (sem estado) para o estado `ori-install-state.json`.

## 2. Arquitetura
