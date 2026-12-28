<#
.SYNOPSIS
    ORI AGENT - instalador conceitual para Windows Server.

.DESCRIPTION
    Registra o agente como servico do sistema, cria usuario dedicado, copia os
    arquivos e grava a configuracao inicial.

    IMPORTANTE: este script e CONCEITUAL. Os backends nativos de eventos do
    sistema operacional, de telemetria de endpoint e de leitura da protecao
    instalada ainda nao foram implementados nesta fase (ver docs/10). O agente
    sobe, aplica politica e transporta, mas os modulos que dependem de backend
    nativo permanecem desabilitados.

.EXAMPLE
    .\install.ps1 -Install -TenantId "tnt_9f2c" -HostId "srv-app-01" `
                  -ServerUrl "https://ingest.ori.local" -Token "..." `
                  -PolicyKeyId "k1" -PolicyKeyHex "0011..."
.EXAMPLE
    .\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [switch]$Install,
    [switch]$Uninstall,
    [switch]$Status,
    [string]$TenantId = "",
    [string]$HostId = $env:COMPUTERNAME,
    [string]$ServerUrl = "https://ingest.ori.local",
    [string]$Token = "",
    [string]$PolicyKeyId = "k1",
    [string]$PolicyKeyHex = "",
    [string]$InstallDir = "C:\Program Files\ORI Agent",
    [string]$ConfigDir  = "C:\ProgramData\ORI Agent",
    [string]$DataDir    = "C:\ProgramData\ORI Agent\data",
    [string]$PythonExe  = "C:\Program Files\Python311\python.exe"
)

$ErrorActionPreference = "Stop"
$ServiceName = "ORI Agent"
$ServiceUser = "ori-agent$"

function Write-Log([string]$Message) { Write-Host "[ori-agent] $Message" }

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "execute como administrador."
    }
}

function Test-Python {
    if (-not (Test-Path $PythonExe)) { throw "interpretador nao encontrado: $PythonExe" }
    $version = & $PythonExe -c "import sys; print('%d.%d' % sys.version_info[:2])"
    Write-Log "Python detectado: $version"
}

function New-AgentUser {
    if (Get-LocalUser -Name $ServiceUser -ErrorAction SilentlyContinue) {
        Write-Log "usuario $ServiceUser ja existe."
        return
    }
    $password = ConvertTo-SecureString -String ([Guid]::NewGuid().ToString("N") + "Aa1!") -AsPlainText -Force
    New-LocalUser -Name $ServiceUser -Password $password -PasswordNeverExpires `
                  -UserMayNotChangePassword -AccountNeverExpires `
                  -Description "Conta de servico do ORI AGENT" | Out-Null
    Write-Log "usuario de servico $ServiceUser criado."
}

function Install-Code {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $source = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) "ori_agent"
    if (-not (Test-Path $source)) { throw "diretorio ori_agent/ nao encontrado: $source" }
    Copy-Item -Recurse -Force $source (Join-Path $InstallDir "ori_agent")
    Get-ChildItem -Recurse -Directory -Path (Join-Path $InstallDir "ori_agent") -Filter "__pycache__" |
        Remove-Item -Recurse -Force
    Write-Log "codigo copiado para $InstallDir."
}

function Install-Configuration {
    New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
    $configPath = Join-Path $ConfigDir "config.json"
    if (Test-Path $configPath) {
        Write-Log "configuracao existente preservada: $configPath"
    } else {
        $config = @{
            tenant_id = $TenantId
            host_id   = $HostId
            data_dir  = $DataDir
            server    = @{
                base_url         = $ServerUrl
                ca_file          = (Join-Path $ConfigDir "ca.pem")
                client_cert      = (Join-Path $ConfigDir "client.pem")
                client_key       = (Join-Path $ConfigDir "client.key")
                timeout_seconds  = 15
                verify           = $true
            }
            token_file          = "token"
            heartbeat_seconds   = 60
            policy_poll_seconds = 60
            log_level           = "info"
            quiet_mode          = $false
            max_queue_mb        = 500
            min_free_mb         = 200
            batch_bytes         = 524288
            batch_events        = 500
            flush_seconds       = 5
            policy_keys         = @{ $PolicyKeyId = $PolicyKeyHex }
        }
        $config | ConvertTo-Json -Depth 6 | Set-Content -Path $configPath -Encoding UTF8
        Write-Log "configuracao criada em $configPath"
    }
    if ($Token -ne "") {
        Set-Content -Path (Join-Path $DataDir "token") -Value $Token -Encoding ASCII
        Write-Log "token gravado em $DataDir\token"
    }
    # Permissoes: somente administradores e a conta de servico
    icacls $ConfigDir /inheritance:r /grant:r "Administrators:(OI)(CI)F" "${ServiceUser}:(OI)(CI)R" | Out-Null
    icacls $DataDir   /inheritance:r /grant:r "Administrators:(OI)(CI)F" "${ServiceUser}:(OI)(CI)F" | Out-Null
}

function Register-AgentService {
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        Write-Log "servico $ServiceName ja existe; reiniciando."
        Restart-Service -Name $ServiceName -Force
        return
    }
    $binary = Join-Path $PythonExe ""
    $arguments = "-m ori_agent run --config `"$(Join-Path $ConfigDir 'config.json')`""
    New-Service -Name $ServiceName -BinaryPathName "`"$binary`" $arguments" `
                -DisplayName "ORI AGENT" `
                -Description "Agente universal unico do ORI SIEM" `
                -StartupType Automatic | Out-Null
    # Ajustes conceituais de recuperacao e ambiente
    sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/10000/none/0 | Out-Null
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" `
                     -Name "AppDirectory" -Value $InstallDir
    Start-Service -Name $ServiceName
    Write-Log "servico registrado e iniciado."
}

function Uninstall-Agent {
    $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($service) {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        sc.exe delete $ServiceName | Out-Null
        Write-Log "servico removido."
    }
    foreach ($path in @($InstallDir, $ConfigDir, $DataDir)) {
        if (Test-Path $path) { Remove-Item -Recurse -Force $path }
    }
    if (Get-LocalUser -Name $ServiceUser -ErrorAction SilentlyContinue) {
        Remove-LocalUser -Name $ServiceUser
        Write-Log "usuario $ServiceUser removido."
    }
    Write-Log "desinstalacao concluida."
}

function Show-Status {
    Get-Service -Name $ServiceName -ErrorAction SilentlyContinue | Format-List Name, Status, StartType
    $configPath = Join-Path $ConfigDir "config.json"
    if (Test-Path $configPath) {
        Write-Log "configuracao: $configPath"
    }
    Write-Log "dados: $DataDir"
}

Assert-Administrator

if ($Install) {
    Test-Python
    New-AgentUser
    Install-Code
    Install-Configuration
    Register-AgentService
    Write-Log "instalacao concluida."
    Write-Log "AVISO: backends nativos do Windows sao conceituais nesta fase (ver docs/10)."
} elseif ($Uninstall) {
    Uninstall-Agent
} elseif ($Status) {
    Show-Status
} else {
    Write-Host "Uso: .\install.ps1 -Install [-TenantId ...] [-HostId ...] [-ServerUrl ...] [-Token ...]"
    Write-Host "     .\install.ps1 -Status"
    Write-Host "     .\install.ps1 -Uninstall"
}