# Arranque rapido del Agente IA de Respuesta a Incidentes.
# Uso (Windows PowerShell):  powershell -ExecutionPolicy Bypass -File run.ps1
# Uso (PowerShell Core/pwsh): ./run.ps1

Write-Host "== Agente IA - Respuesta a Incidentes ==" -ForegroundColor Cyan

if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "Creado .env desde la plantilla. Edita GEMINI_API_KEY si quieres usar Gemini." -ForegroundColor Yellow
}

python -m pip install -r requirements.txt --quiet
Write-Host "Abriendo http://127.0.0.1:8000" -ForegroundColor Green
python -m uvicorn backend.app:app --host 127.0.0.1 --port 8000
