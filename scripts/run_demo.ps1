param(
    [string]$DbPath = "data/demo/audit_demo.db",
    [int]$ApiPort = 8000,
    [int]$WebPort = 3000
)

if (-not $env:DEMO_PASSWORD) {
    Write-Error "DEMO_PASSWORD env var must be set (not a known default)."
    exit 1
}

$env:DB_PATH = $DbPath
$env:ADMIN_USERNAME = "admin"
$env:ADMIN_PASSWORD = $env:DEMO_PASSWORD
if (-not $env:JWT_SECRET) {
    $env:JWT_SECRET = "demo-local-jwt-secret-key-0123456789abcdef"
}
$env:GUI_ORIGIN = "http://localhost:$WebPort"
$env:API_ORIGIN = "http://localhost:$ApiPort"
$env:NEXT_PUBLIC_API_ORIGIN = "http://localhost:$ApiPort"
if (-not $env:DISABLE_LLM) { $env:DISABLE_LLM = "1" }

Write-Host "Starting Cyber Defense API (single worker) on http://127.0.0.1:$ApiPort ..."
$apiProc = Start-Process -FilePath python -ArgumentList "-m", "uvicorn", "api.main:app", "--host", "127.0.0.1", "--port", "$ApiPort", "--workers", "1" -PassThru -NoNewWindow

Write-Host "Starting Next.js SOC Cockpit on http://localhost:$WebPort ..."
Push-Location web
try {
    npm run dev -- -p $WebPort
} finally {
    Pop-Location
    Stop-Process -Id $apiProc.Id -Force -ErrorAction SilentlyContinue
}
