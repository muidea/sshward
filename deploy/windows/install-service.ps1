param(
  [string]$ServiceName = "SSHWard",
  [string]$WorkDir = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path,
  [string]$BinaryPath = ""
)

$ErrorActionPreference = "Stop"

if (-not $BinaryPath) {
  $ReleaseBin = Join-Path $WorkDir "sshward.exe"
  $CargoBin = Join-Path $WorkDir "target\release\sshward.exe"
  if (Test-Path $ReleaseBin) {
    $BinaryPath = $ReleaseBin
  } else {
    $BinaryPath = $CargoBin
  }
}
if (-not (Test-Path $BinaryPath)) {
  throw "Binary not found: $BinaryPath. Extract a release zip or build with 'cargo build --release --locked'."
}

$DataDir = Join-Path $WorkDir "data"
$EnvFile = Join-Path $DataDir "secrets.env"
if (-not (Test-Path $EnvFile)) {
  New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  $b1 = New-Object byte[] 32; $rng.GetBytes($b1)
  $b2 = New-Object byte[] 32; $rng.GetBytes($b2)
  $jwt = ($b1 | ForEach-Object { "{0:x2}" -f $_ }) -join ""
  $key = ($b2 | ForEach-Object { "{0:x2}" -f $_ }) -join ""
  $envContent = @"
SSHWARD_JWT_SECRET="$jwt"
SSHWARD_VAULT_MASTER_KEY="$key"
SSHWARD_INIT_ADMIN_USER="admin"
SSHWARD_INIT_ADMIN_PASSWORD="ChangeMe@2026!"
RUST_LOG="info"
"@
  [System.IO.File]::WriteAllText($EnvFile, $envContent, [System.Text.UTF8Encoding]::new($false))
  Write-Host "Generated $EnvFile with random secrets (default initial login: admin / ChangeMe@2026!). Back up SSHWARD_VAULT_MASTER_KEY safely."
}

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
  Write-Host "Removing existing service '$ServiceName' before reinstalling..."
  & $BinaryPath service uninstall --name $ServiceName | Out-Null
  Start-Sleep -Milliseconds 500
}

& $BinaryPath --work-dir $WorkDir --env-file $EnvFile service install --name $ServiceName
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$ErrLog = Join-Path $DataDir "service-error.log"
if (Test-Path $ErrLog) { Remove-Item $ErrLog -Force -ErrorAction SilentlyContinue }

try {
  Start-Service -Name $ServiceName -ErrorAction Stop
} catch {
  if (Test-Path $ErrLog) {
    Write-Host "=== Service Error Log ($ErrLog) ===" -ForegroundColor Red
    Get-Content $ErrLog | Write-Host
  }
  throw
}

Get-Service -Name $ServiceName
