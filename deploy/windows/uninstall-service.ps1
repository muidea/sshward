param(
  [string]$ServiceName = "BastionGateway",
  [string]$WorkDir = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path,
  [string]$BinaryPath = ""
)

if (-not $BinaryPath) {
  $BinaryPath = Join-Path $WorkDir "target\release\bastion-gateway.exe"
}
if (Test-Path $BinaryPath) {
  & $BinaryPath service uninstall --name $ServiceName
} else {
  sc.exe stop $ServiceName | Out-Null
  sc.exe delete $ServiceName
}
