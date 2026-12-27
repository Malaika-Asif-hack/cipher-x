$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
foreach ($script in @('evaluate_receipts.py','evaluate_defensive.py','evaluate_database.py','evaluate_keys.py','evaluate_performance.py')) {
    & '.venv/Scripts/python.exe' (Join-Path $PSScriptRoot $script)
    if ($LASTEXITCODE -ne 0) { throw "Evaluation failed: $script" }
}
