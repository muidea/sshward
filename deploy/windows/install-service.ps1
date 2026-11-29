param(
  [string]$ServiceName = "BastionGateway",
  [string]$WorkDir = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path,
  [string]$BinaryPath = ""
)

if (-not $BinaryPath) {
  $BinaryPath = Join-Path $WorkDir "target\release\bastion-gateway.exe"
}
if (-not (Test-Path $BinaryPath)) {
  throw "Binary not found: $BinaryPath. Build first with 'cargo build --release --locked'."
}

$EnvFile = Join-Path $WorkDir "data\secrets.env"
& $BinaryPath --work-dir $WorkDir --env-file $EnvFile service install --name $ServiceName
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Start-Service -Name $ServiceName
Get-Service -Name $ServiceName
