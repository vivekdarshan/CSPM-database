<#
.SYNOPSIS
  Runs a private PostgreSQL for local development (127.0.0.1:5433 only).
.EXAMPLE
  .\scripts\local-db.ps1 setup     # first time: create, start, migrate
  .\scripts\local-db.ps1 start     # after a reboot
  .\scripts\local-db.ps1 migrate   # after adding a migration
  .\scripts\local-db.ps1 stop
#>
param([Parameter(Mandatory)][ValidateSet('setup', 'start', 'stop', 'status', 'migrate')][string]$Command)
$ErrorActionPreference = 'Stop'

$Root = Split-Path $PSScriptRoot -Parent
$Api = Join-Path (Split-Path $Root -Parent) 'CSPM-api'
$Bin = Join-Path $Root '.local\pgsql\bin'
$Data = Join-Path $Root '.local\data'
$Log = Join-Path $Root '.local\postgres.log'
$Port = 5433

if (-not (Test-Path "$Bin\pg_ctl.exe")) {
    throw "PostgreSQL binaries not found in $Bin. See README.md to install them."
}

function New-Secret([int]$Bytes = 24) {
    $buffer = New-Object byte[] $Bytes
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($buffer)
    $rng.Dispose()
    -join ($buffer | ForEach-Object { $_.ToString('x2') })
}

# Windows PowerShell's own UTF-8 writes a BOM, which breaks .env parsers
function Write-TextFile([string]$Path, [string[]]$Lines) {
    [IO.File]::WriteAllText($Path, (($Lines -join "`n") + "`n"), (New-Object Text.UTF8Encoding $false))
}

function Start-Database {
    & "$Bin\pg_isready.exe" -q -h 127.0.0.1 -p $Port
    if ($LASTEXITCODE -eq 0) { Write-Output "Already running on 127.0.0.1:$Port."; return }
    # Start-Process keeps the server from holding this console open
    $startArgs = "start -w -D `"$Data`" -l `"$Log`" -o `"-p $Port -c listen_addresses=127.0.0.1`""
    Start-Process "$Bin\pg_ctl.exe" -ArgumentList $startArgs -WindowStyle Hidden
    foreach ($i in 1..30) {
        & "$Bin\pg_isready.exe" -q -h 127.0.0.1 -p $Port
        if ($LASTEXITCODE -eq 0) { Write-Output "Running on 127.0.0.1:$Port."; return }
        Start-Sleep -Seconds 1
    }
    throw "PostgreSQL did not start. See $Log."
}

function Invoke-Migrations {
    $line = Get-Content "$Root\.env" | Where-Object { $_ -like 'MIGRATION_DATABASE_URL=*' }
    $env:MIGRATION_DATABASE_URL = $line.Substring('MIGRATION_DATABASE_URL='.Length)
    $uv = (Get-Command uv -ErrorAction SilentlyContinue).Source
    if (-not $uv) { throw 'uv not found. Open a new terminal, or see README.md to install it.' }
    Push-Location $Root
    try { & $uv run --quiet alembic upgrade head } finally {
        Pop-Location
        Remove-Item Env:MIGRATION_DATABASE_URL
    }
    if ($LASTEXITCODE -ne 0) { throw 'Migration failed.' }
    Write-Output 'Migrations are up to date.'
}

function Initialize-Database {
    foreach ($path in $Data, "$Root\.env", "$Api\.env", "$Api\.env.test") {
        if (Test-Path $path) { throw "$path already exists. Use 'start' and 'migrate', or remove it first." }
    }
    $admin = New-Secret; $owner = New-Secret; $app = New-Secret; $worker = New-Secret
    $pwFile = Join-Path $Root '.local\pw.tmp'
    Write-TextFile $pwFile @($admin)
    try {
        & "$Bin\initdb.exe" -D $Data -U postgres -E UTF8 --locale=C --auth=scram-sha-256 --pwfile=$pwFile | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'initdb failed.' }
    } finally { Remove-Item $pwFile -Confirm:$false }

    $base = "127.0.0.1:$Port"
    Write-TextFile "$Root\.env" @("MIGRATION_DATABASE_URL=postgresql+psycopg://cspm_owner:$owner@$base/cspm")
    Write-TextFile "$Api\.env" @(
        '# Local development settings. See .env.example for every option.'
        'ENVIRONMENT=development'
        "API_DATABASE_URL=postgresql+psycopg://cspm_app:$app@$base/cspm"
        "WORKER_DATABASE_URL=postgresql+psycopg://cspm_worker:$worker@$base/cspm"
        "JWT_SECRET=$(New-Secret 48)"
        '# The AWS account the platform scans from. Required to connect accounts.'
        'AWS_PRINCIPAL_ACCOUNT_ID='
    )
    # Tests use their own database (cspm_test), never the development one
    Write-TextFile "$Api\.env.test" @(
        "TEST_ADMIN_DATABASE_URL=postgresql+psycopg://postgres:$admin@$base/postgres"
        "TEST_OWNER_DATABASE_URL=postgresql+psycopg://cspm_owner:$owner@$base/cspm_test"
        "TEST_API_DATABASE_URL=postgresql+psycopg://cspm_app:$app@$base/cspm_test"
        "TEST_WORKER_DATABASE_URL=postgresql+psycopg://cspm_worker:$worker@$base/cspm_test"
    )

    Start-Database
    $env:PGPASSWORD = $admin
    try {
        # Secrets go through stdin, so they never appear in the process list
        $vars = "\set db cspm`n\set owner_pw $owner`n\set app_pw $app`n\set worker_pw $worker`n"
        ($vars + (Get-Content "$Root\bootstrap.sql" -Raw)) |
            & "$Bin\psql.exe" -q -X -v ON_ERROR_STOP=1 -h 127.0.0.1 -p $Port -U postgres -d postgres
        if ($LASTEXITCODE -ne 0) { throw 'bootstrap.sql failed.' }
    } finally { Remove-Item Env:PGPASSWORD }
    Invoke-Migrations
}

switch ($Command) {
    'setup' { Initialize-Database }
    'start' { Start-Database }
    'migrate' { Invoke-Migrations }
    'stop' { & "$Bin\pg_ctl.exe" stop -D $Data -m fast }
    'status' { & "$Bin\pg_ctl.exe" status -D $Data }
}
