# End-to-end demo for Windows PowerShell.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$Port  = if ($env:PORT) { $env:PORT } else { "8099" }
$Audit = "audit.log.jsonl"
Remove-Item $Audit -ErrorAction SilentlyContinue

Write-Host "==> starting mock warehouse feed on port $Port"
$server = Start-Process -PassThru -NoNewWindow python `
  -ArgumentList "-m","uvicorn","mock_service.server:app","--port",$Port,"--log-level","warning"

try {
    for ($i = 0; $i -lt 40; $i++) {
        try {
            Invoke-WebRequest "http://127.0.0.1:$Port/health" -UseBasicParsing -TimeoutSec 2 | Out-Null
            break
        } catch { Start-Sleep -Milliseconds 250 }
    }

    Write-Host "`n==> 1. agent against the live feed over HTTP"
    python run.py --url "http://127.0.0.1:$Port/feed/batch" --audit $Audit

    Write-Host "`n==> 2. same agent, CSV feed (different format, identical guarantees)"
    python run.py --url "http://127.0.0.1:$Port/feed/batch.csv" --audit $Audit

    Write-Host "`n==> 3. server lies about its content type; ingestion refuses to guess"
    python run.py --url "http://127.0.0.1:$Port/feed/lying"

    Write-Host "`n==> 4. audit chain verification"
    python run.py --verify-audit $Audit

    Write-Host "`n==> 5. test suite"
    python -m pytest -q
}
finally {
    if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id -Force }
}

Write-Host "`ndemo complete."
