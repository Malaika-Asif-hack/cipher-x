$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$toolsRoot = Join-Path $projectRoot 'tools'
$ocrRoot = Join-Path $toolsRoot 'ocr'
$cacheRoot = Join-Path $toolsRoot 'downloads'
New-Item -ItemType Directory -Force -Path $cacheRoot | Out-Null
$installer = Join-Path $cacheRoot 'tesseract-5.5.3.exe'
$installerUrl = 'https://github.com/tesseract-ocr/tesseract/releases/download/5.5.3/tesseract-ocr-w64-setup-5.5.3.20260724.exe'
$installerHash = 'BEE9E3434BD94FD65387D9BE28CD467A41F61B1275383B55B0F59A1331270AE4'
if (-not (Test-Path -LiteralPath $installer)) { Invoke-WebRequest -Uri $installerUrl -OutFile $installer }
if ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash -ne $installerHash) { throw 'Tesseract download integrity mismatch.' }
if (-not (Test-Path -LiteralPath (Join-Path $ocrRoot 'tesseract.exe'))) {
    & (Join-Path $toolsRoot '7zip/7z.exe') x $installer "-o$ocrRoot" -y | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Tesseract extraction failed.' }
}
$model = Join-Path $ocrRoot 'tessdata/eng.traineddata'
if (-not (Test-Path -LiteralPath $model)) {
    Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/tesseract-ocr/tessdata_fast/87416418657359cb625c412a48b6e1d6d41c29bd/eng.traineddata' -OutFile $model
}
if ((Get-FileHash -LiteralPath $model -Algorithm SHA256).Hash -ne '7D4322BD2A7749724879683FC3912CB542F19906C83BCC1A52132556427170B2') { throw 'English OCR model integrity mismatch.' }
& (Join-Path $ocrRoot 'tesseract.exe') --version
if ($LASTEXITCODE -ne 0) { throw 'Tesseract did not launch.' }
Write-Output 'Project-local OCR is ready. No system installation was changed.'
