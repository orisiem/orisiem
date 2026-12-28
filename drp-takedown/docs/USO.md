# Uso

## CLI (exemplo de fluxo completo)
```bash
python -m ori_drp seed
python -m ori_drp tenant-add --name "Cliente X" --id ten_cliente_x
python -m ori_drp asset-add --tenant ten_cliente_x --type dominio_oficial --value marca.com.br --criticality alta
python -m ori_drp finding-add --tenant ten_cliente_x --type phishing --title "Clone da página de login" --source coleta_sintetica --source-url "hxxps://marca-falsa[.]com/login" --severity alta --confidence alta
python -m ori_drp evidence-add --finding ach_xxx --kind url --value "hxxps://marca-falsa[.]com/login"
python -m ori_drp evidence-add --finding ach_xxx --kind screenshot_ref --value "capturas/login.png"
python -m ori_drp case-open --tenant ten_cliente_x --finding ach_xxx --channel canal_xxx --actor analista
python -m ori_drp triage --case caso_xxx --actor analista
python -m ori_drp approve --case caso_xxx --actor coordenador --role coordenador --justification "Phishing ativo com captura de credenciais"
python -m ori_drp package --case caso_xxx --actor analista
python -m ori_drp submit --case caso_xxx --actor analista
python -m ori_drp in-review --case caso_xxx --actor coordenador
python -m ori_drp removed --case caso_xxx --actor coordenador
python -m ori_drp recurrence --case caso_xxx --actor coordenador --reason "Reapareceu em novo domínio"
python -m ori_drp sla --tenant ten_cliente_x
python -m ori_drp audit-verify