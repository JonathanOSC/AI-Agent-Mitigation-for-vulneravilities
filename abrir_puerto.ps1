# Abre el puerto 8000 en el Firewall de Windows para permitir acceso desde otros PCs.
# EJECUTAR COMO ADMINISTRADOR (clic derecho > "Ejecutar como administrador"),
# o desde una terminal elevada:
#   powershell -ExecutionPolicy Bypass -File abrir_puerto.ps1
#
# Para QUITAR la regla cuando termines la demo:
#   powershell -ExecutionPolicy Bypass -File abrir_puerto.ps1 -Remove

param([switch]$Remove)

$ruleName = "AgenteIA_Servidor_8000"

if ($Remove) {
    Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    Write-Host "Regla '$ruleName' eliminada. El puerto 8000 ya no esta expuesto." -ForegroundColor Yellow
    return
}

# Verifica privilegios de administrador
$admin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $admin) {
    Write-Host "ERROR: debes ejecutar este script COMO ADMINISTRADOR." -ForegroundColor Red
    Write-Host "Clic derecho sobre PowerShell > 'Ejecutar como administrador' y vuelve a correrlo." -ForegroundColor Red
    return
}

if (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue) {
    Write-Host "La regla ya existe. Puerto 8000 abierto." -ForegroundColor Green
    return
}

New-NetFirewallRule -DisplayName $ruleName `
    -Direction Inbound -Action Allow `
    -Protocol TCP -LocalPort 8000 `
    -Profile Any | Out-Null

Write-Host "Regla creada: puerto 8000 abierto para conexiones entrantes TCP." -ForegroundColor Green
Write-Host "Recuerda quitarla al terminar con:  .\abrir_puerto.ps1 -Remove" -ForegroundColor DarkGray
