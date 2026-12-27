# Instalação automática no Ubuntu Server

O ORI SIEM possui um instalador idempotente para **Ubuntu Server** e Debian:
[`install.sh`](../install.sh). Ele prepara o dashboard operacional, usuário de
serviço, diretórios, permissões, unidades `systemd`, healthcheck periódico,
backup com checksum/cifra, restore validado, upgrade e desinstalação.

> **Estado do produto:** MVP em desenvolvimento. O dashboard atual é estático e
> usa dados sintéticos. Não exponha dados reais de clientes sem concluir os
> gates de segurança, privacidade/LGPD, autenticação, TLS e operação.

## Requisitos

- Ubuntu Server ou Debian com `systemd`;
- acesso `sudo`/root;
- Python 3.11+ disponível nos repositórios da distribuição;
- acesso aos repositórios APT para instalar dependências;
- para Docker/Podman, permissão para instalar e executar o runtime escolhido.

O instalador não cria senhas, tokens ou segredos padrão.

## Revisar antes de instalar (dry-run)

O modo `--dry-run` não altera o host e não exige root:

```bash
./install.sh install --dry-run --mode lab --yes
./install.sh install --dry-run --mode production --runtime docker --yes
./install.sh install --dry-run --mode production --runtime podman \
  --enable-ufw --ufw-source 192.168.1.0/24 --yes
```

## Instalação de laboratório

Por padrão, o dashboard escuta somente em `127.0.0.1:8080`:

```bash
sudo ./install.sh install --mode lab --yes
sudo ./install.sh healthcheck
```

Acesse localmente ou por túnel SSH:

```bash
ssh -L 8080:127.0.0.1:8080 usuario@servidor
# Navegador local: http://127.0.0.1:8080/
```

## Produção recomendada

Mantenha o ORI SIEM em `127.0.0.1` e publique somente por proxy reverso HTTPS
(Nginx, Caddy ou Apache), com certificado válido, autenticação forte/MFA,
rate limiting, logs de acesso e regras de rede restritas.

Instalação nativa:

```bash
sudo ./install.sh install --mode production \
  --runtime native --bind 127.0.0.1 --port 8080 --yes
```

Docker:

```bash
sudo ./install.sh install --mode production \
  --runtime docker --bind 127.0.0.1 --port 8080 --yes
```

Podman:

```bash
sudo ./install.sh install --mode production \
  --runtime podman --bind 127.0.0.1 --port 8080 --yes
```

Se for indispensável escutar fora de `localhost` sem proxy, o instalador exige
confirmação consciente e recomenda UFW restrito por origem:

```bash
sudo ./install.sh install --mode production --bind 0.0.0.0 --port 8080 \
  --enable-ufw --ufw-source 192.168.1.0/24 \
  --acknowledge-no-tls --yes
```

Isso **não** adiciona TLS nem autenticação ao dashboard. Não use essa forma na
internet pública.

## O que é criado

| Caminho | Finalidade | Permissão típica |
|---|---|---:|
| `/opt/ori-siem/app` | código e dashboard instalados | `0750` |
| `/opt/ori-siem/venv` | ambiente Python nativo | `0750` |
| `/opt/ori-siem/compose.yml` | Compose para Docker/Podman | `0640` |
| `/etc/ori-siem/ori-siem.env` | configuração local sem segredo padrão | `0640` |
| `/var/lib/ori-siem` | dados persistentes | `0750` |
| `/var/log/ori-siem` | logs da aplicação | `0750` |
| `/var/backups/ori-siem` | backups locais | `0700` |
| `/etc/systemd/system/ori-siem.service` | serviço principal | `0644` |
| `/etc/systemd/system/ori-siem-healthcheck.timer` | healthcheck a cada 5 min | `0644` |

O usuário de sistema `ori-siem` não possui shell de login. No modo nativo, o
serviço roda como esse usuário com hardening do `systemd`. Em contêiner, o
processo interno também usa o UID/GID de `ori-siem`, filesystem somente leitura,
`cap_drop: ALL` e `no-new-privileges`.

## Operação

```bash
sudo systemctl status ori-siem.service
sudo systemctl restart ori-siem.service
sudo journalctl -u ori-siem.service -n 100 --no-pager
sudo systemctl status ori-siem-healthcheck.timer
sudo ./install.sh status
sudo ./install.sh healthcheck
```

O healthcheck verifica serviço, arquivos do dashboard, importação do pacote
Python/PyYAML quando o venv existe, permissões da configuração e resposta
HTTP local (via `curl`, com fallback para Python). Na instalação/upgrade/
restore ele aguarda o serviço responder (30s nativo, 120s contêiner;
ajustável com `--wait SEGUNDOS`) para não falhar na corrida de subida/pull
da imagem.

## Upgrade idempotente

Atualize o checkout para a versão desejada e execute novamente. Antes de
sincronizar o código, o instalador cria backup se já houver instalação:

```bash
git pull --ff-only
sudo ./install.sh upgrade --mode production --runtime native --yes
sudo ./install.sh healthcheck
```

Configuração gerenciada é atualizada sem apagar linhas extras do administrador.
Dados em `/var/lib/ori-siem` e logs em `/var/log/ori-siem` são preservados.
`upgrade` (e reinstalar) **preserva** mode/runtime/bind/porta/regra UFW já
instalados: só muda o que for passado explicitamente. Trocar de runtime
derruba o contêiner antigo antes de subir o novo, e mudar origem/porta do
UFW remove a regra anterior (`--disable-ufw` remove sem recriar).

## Backup, checksum, cifra e restore

```bash
sudo ./install.sh backup --yes
sudo ls -lh /var/backups/ori-siem/
```

O arquivo `.tar.gz` (modo `0600`, diretório `0700`) contém app, `compose.yml`,
`VERSION`, configuração, dados, logs, units do systemd e um manifesto
(`ori-siem-backup-manifest.txt` com data, label, mode/runtime/bind/porta e
versão), sem o venv. Todo backup gera sidecar `.sha256` ao lado.

Backup cifrado (GPG simétrico AES-256, S2K SHA-512) e retenção:

```bash
# frase-senha em arquivo 0600 (1 linha, mínimo de 12 caracteres);
# alternativas: variável ORI_SIEM_BACKUP_PASSPHRASE ou prompt interativo.
# Nunca passe a frase-senha como argumento (fica visível em ps/histórico).
sudo install -m 600 /dev/null /root/ori-backup.pass  # depois edite com a frase
sudo ./install.sh backup --passphrase-file /root/ori-backup.pass --keep 7 --yes
```

`--keep N` mantém só os N backups mais recentes (com os sidecars).

Verificar integridade sem restaurar (checksum + decifra + valida que o
arquivo só contém as árvores do ORI SIEM, sem links, setuid ou `../`):

```bash
sudo ./install.sh verify-backup \
  --backup-file /var/backups/ori-siem/ori-siem-manual-AAAAMMDDTHHMMSSZ.tar.gz.gpg \
  --passphrase-file /root/ori-backup.pass
```

Restaurar (valida checksum/conteúdo antes, cria backup `pre-restore` da
instalação atual, para o serviço, extrai, corrige permissões/donos, recria
venv/compose/units que faltarem, recarrega o systemd e roda healthcheck):

```bash
sudo ./install.sh restore \
  --backup-file /var/backups/ori-siem/ori-siem-manual-AAAAMMDDTHHMMSSZ.tar.gz.gpg \
  --passphrase-file /root/ori-backup.pass --yes
```

Sem o sidecar `.sha256` o restore é recusado; `--allow-missing-checksum`
só deve ser usado para backup antigo de origem confiável. Copie backups
para fora do servidor, guarde a frase-senha separada e **teste a
restauração em ambiente isolado** (ex.: `--root-prefix`, abaixo) com
regularidade: backup local no mesmo disco não protege contra perda do host,
e backup nunca testado não é backup.

## Staging/teste sem instalar no host (`--root-prefix`)

Para revisar a árvore instalada, testar restore ou preparar chroot, sem
apt/systemd/UFW/usuário do host e sem root:

```bash
./install.sh install --root-prefix /tmp/ori-stage --mode lab --yes
./install.sh healthcheck --root-prefix /tmp/ori-stage
./install.sh backup --root-prefix /tmp/ori-stage --yes
./install.sh restore --root-prefix /tmp/ori-restore \
  --backup-file /tmp/ori-stage/var/backups/ori-siem/ori-siem-manual-....tar.gz --yes
./install.sh uninstall --root-prefix /tmp/ori-stage --purge --yes
```

Os arquivos são escritos sob o prefixo, mas units/config/compose já contêm
os caminhos finais (`/opt/ori-siem`, `/etc/ori-siem`, ...). Em staging o
healthcheck valida arquivos/import/permissões, sem systemd nem HTTP.

## UFW opcional

O instalador só cria regra quando `--enable-ufw` e `--ufw-source CIDR` são
informados. Ele não abre a porta para qualquer origem e não ativa o UFW
automaticamente:

```bash
sudo ufw status verbose
# Ative somente após revisar SSH e demais regras:
sudo ufw enable
```

## Desinstalação

Preservando configuração, dados, logs e backups:

```bash
sudo ./install.sh uninstall --yes
```

Removendo também dados, configuração, backups e usuário/grupo:

```bash
sudo ./install.sh uninstall --purge --yes
```

A origem da regra UFW fica gravada na configuração
(`ORI_SIEM_UFW_SOURCE`), então o `uninstall` remove a regra automaticamente.
Origem `0.0.0.0/0`/`::/0` é recusada: a regra é sempre restrita.

## Solução de problemas

```bash
sudo systemctl status ori-siem.service --no-pager
sudo journalctl -u ori-siem.service -b --no-pager
sudo ss -ltnp | grep 8080
sudo ./install.sh healthcheck
```

- **Porta ocupada:** escolha outra com `--port`.
- **Docker sem permissão/socket:** verifique `systemctl status docker`.
- **Podman Compose ausente:** confirme o pacote `podman-compose` da distribuição.
- **Dashboard inacessível remotamente:** por padrão ele escuta só em
  `127.0.0.1`; use túnel SSH ou proxy reverso HTTPS.
- **Healthcheck HTTP falhou:** confira bind/porta em
  `/etc/ori-siem/ori-siem.env` e os logs do serviço.
