$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
if (-not (Test-Path -LiteralPath .env.elastic)) {
    $secrets = foreach ($name in 'ELASTIC_PASSWORD', 'KIBANA_PASSWORD', 'KIBANA_ENCRYPTION_KEY') {
        $bytes = New-Object byte[] 32
        $random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $random.GetBytes($bytes) } finally { $random.Dispose() }
        "$name=$([BitConverter]::ToString($bytes).Replace('-', ''))"
    }
    Set-Content -LiteralPath .env.elastic -Encoding ascii -Value $secrets
}
docker compose --env-file .env.elastic up -d --wait --wait-timeout 300
if ($LASTEXITCODE -ne 0) { throw 'Le démarrage de la pile Elastic a échoué.' }
docker compose --env-file .env.elastic cp elasticsearch:/usr/share/elasticsearch/config/certs/ca.crt .env.elastic-ca.crt
if ($LASTEXITCODE -ne 0) { throw 'La copie du certificat CA a échoué.' }
