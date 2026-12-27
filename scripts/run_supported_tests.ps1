$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
& '.venv/Scripts/python.exe' -m pytest tests -k 'not attack and not frequency and not analysis_report and not report_missing' -q --junitxml=results/final-tests.xml
exit $LASTEXITCODE
