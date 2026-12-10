# Charger avec . .\activate-intrusion.ps1
if ($env:CONDA_DEFAULT_ENV -ne 'intrusion_ai') {
    $roots = @($env:SENTINEL_CONDA_ROOT)
    if ($env:CONDA_EXE) {
        $roots += Split-Path -Parent (Split-Path -Parent $env:CONDA_EXE)
    }
    $condaCommand = Get-Command conda.exe -ErrorAction SilentlyContinue
    if ($condaCommand) {
        $roots += Split-Path -Parent (Split-Path -Parent $condaCommand.Source)
    }
    $roots += @('anaconda3', 'miniconda3', 'miniforge3') | ForEach-Object { Join-Path $env:USERPROFILE $_ }
    $base = $roots | Where-Object { $_ } | ForEach-Object { Join-Path $_ 'python.exe' } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (-not $base) {
        throw 'Conda introuvable. Utiliser un terminal Conda ou définir SENTINEL_CONDA_ROOT.'
    }
    $setup = & $base -m conda shell.powershell activate intrusion_ai
    if ($LASTEXITCODE -ne 0) { throw 'Créer l’environnement intrusion_ai avant le lancement.' }
    $setup | Out-String | Invoke-Expression
}
