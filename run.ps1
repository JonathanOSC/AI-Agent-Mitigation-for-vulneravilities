# Arranque rapido del Agente IA de Respuesta a Incidentes.
# Uso (Windows PowerShell):  powershell -ExecutionPolicy Bypass -File run.ps1
# Uso (PowerShell Core/pwsh): ./run.ps1
#
# Parametros opcionales:
#   (por defecto escucha en 0.0.0.0 -> accesible desde otros PCs de la red)
#   -BindHost 0.0.0.0   -> escuchar en toda la red (acceso desde otros PCs)
#   -BindHost 127.0.0.1 -> solo local (mas seguro, no accesible desde la red)
#   -Port  8000
param(
    [string]$BindHost = "0.0.0.0",
    [int]$Port = 8000
)

Write-Host "== Agente IA - Respuesta a Incidentes ==" -ForegroundColor Cyan

if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "Creado .env desde la plantilla. Edita GEMINI_API_KEY si quieres usar Gemini." -ForegroundColor Yellow
}

python -m pip install -r requirements.txt --quiet

if ($BindHost -eq "0.0.0.0") {
    Write-Host ""
    Write-Host "Servidor accesible desde otros PCs de la MISMA red. Usa una de estas URLs:" -ForegroundColor Green
    Get-NetIPAddress -AddressFamily IPv4 |
        Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
        ForEach-Object { Write-Host ("   http://{0}:{1}    ({2})" -f $_.IPAddress, $Port, $_.InterfaceAlias) -ForegroundColor Green }
    Write-Host ""
    Write-Host "En este PC puedes usar: http://127.0.0.1:$Port" -ForegroundColor DarkGray
} else {
    Write-Host "Abriendo http://${BindHost}:$Port" -ForegroundColor Green
}

python -m uvicorn backend.app:app --host $BindHost --port $Port
