$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
if (-not (Test-Path -LiteralPath '.venv/Scripts/python.exe')) { python -m venv .venv }
& '.venv/Scripts/python.exe' -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed.' }
if (-not (Test-Path -LiteralPath 'tools/ocr/tesseract.exe') -or -not (Test-Path -LiteralPath 'tools/ocr/tessdata/eng.traineddata')) {
    & "$PSScriptRoot/scripts/Setup-OCR.ps1"
}
& 'tools/ocr/tesseract.exe' --version
Write-Output 'Setup complete. Run ./Launch-Final.ps1 and open http://localhost:5000/secure'
