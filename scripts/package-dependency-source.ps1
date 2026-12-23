param([Parameter(Mandatory=$true)][string]$OutputPath, [switch]$Verify, [switch]$NativeDevelopment, [string]$ContainerPath)
$ErrorActionPreference = 'Stop'
$repoRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$archivePath = [IO.Path]::GetFullPath($OutputPath)
. (Join-Path $PSScriptRoot 'package-paths.ps1')
$targetRoot = Join-Path $repoRoot 'target'
Assert-EmbercordPlainPath $archivePath $targetRoot
if ([IO.Path]::GetExtension($archivePath) -ne '.zip') { throw 'Dependency source output must be a ZIP under this workspace target directory.' }
$cargoCommand = Get-Command cargo -ErrorAction SilentlyContinue
$cargoPath = if ($cargoCommand) { $cargoCommand.Source } else { Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' }
if (-not (Test-Path -LiteralPath $cargoPath)) { throw 'Cargo is required for the locked offline dependency census.' }
$pythonCommand = Get-Command python -ErrorAction Stop
$arguments = @((Join-Path $repoRoot 'tools/package-dependency-source.py'), '--repo', $repoRoot, '--output', $archivePath, '--cargo', $cargoPath)
if ($Verify) { $arguments += '--verify' }
if ($ContainerPath) {
    if (-not $Verify) { throw 'ContainerPath is supported only for verification.' }
    $container = [IO.Path]::GetFullPath($ContainerPath)
    Assert-EmbercordPlainPath $container $targetRoot
    $arguments += @('--container', $container)
}
if ($NativeDevelopment) { $arguments += '--native-development' }
& $pythonCommand.Source @arguments
if ($LASTEXITCODE -ne 0) { throw 'Dependency source packaging failed; no release-completeness claim is established.' }
