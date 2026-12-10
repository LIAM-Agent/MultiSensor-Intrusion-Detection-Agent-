$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
. .\activate-intrusion.ps1
python -m streamlit run frontend/app.py --server.address 127.0.0.1 --server.port 8501
exit $LASTEXITCODE
