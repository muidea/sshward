param(
  [string]$ServiceName = "BastionGateway",
  [string]$WorkDir = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path,
  [string]$BinaryPath = ""
)

if (-not $BinaryPath) {
  $ReleaseBin = Join-Path $WorkDir "bastion-gateway.exe"
  $CargoBin = Join-Path $WorkDir "target\release\bastion-gateway.exe"
  if (Test-Path $ReleaseBin) {
    $BinaryPath = $ReleaseBin
  } else {
    $BinaryPath = $CargoBin
  }
}
if (-not (Test-Path $BinaryPath)) {
  throw "Binary not found: $BinaryPath. Extract a release zip or build with 'cargo build --release --locked'."
}

$EnvFile = Join-Path $WorkDir "data\secrets.env"
if (-not (Test-Path $EnvFile)) {
  throw "Missing secrets file: $EnvFile. Copy deploy\secrets.env.example to data\secrets.env and set BASTION_JWT_SECRET / BASTION_VAULT_MASTER_KEY first."
}

& $BinaryPath --work-dir $WorkDir --env-file $EnvFile service install --name $ServiceName
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Start-Service -Name $ServiceName
Get-Service -Name $ServiceName
