param(
  [string]$ServiceName = "SSHWard",
  [string]$WorkDir = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path,
  [string]$BinaryPath = ""
)

if (-not $BinaryPath) {
  $ReleaseBin = Join-Path $WorkDir "sshward.exe"
  $CargoBin = Join-Path $WorkDir "target\release\sshward.exe"
  if (Test-Path $ReleaseBin) {
    $BinaryPath = $ReleaseBin
  } else {
    $BinaryPath = $CargoBin
  }
}
if (Test-Path $BinaryPath) {
  & $BinaryPath service uninstall --name $ServiceName
} else {
  sc.exe stop $ServiceName | Out-Null
  sc.exe delete $ServiceName
}
