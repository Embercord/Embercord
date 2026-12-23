param([switch]$Release, [string]$DiscordExe, [switch]$Restart, [switch]$TemporarySunbirdGate, [switch]$ModalDiagnostics, [switch]$NativeDevelopment, [switch]$SkipTests, [switch]$StageOnly, [switch]$RuntimeTrial)
$ErrorActionPreference = 'Stop'
if ($RuntimeTrial -and ($Release -or $Restart -or $DiscordExe)) { throw 'RuntimeTrial stages only a development DLL and its source for an official UI trial.' }
if ($StageOnly -and $Restart) { throw 'StageOnly cannot restart a client; use the built target artifacts explicitly.' }
if ($Release -and $SkipTests) { throw 'Release builds must run the workspace checks.' }
$repoRoot = Split-Path -Parent $PSScriptRoot
# A release may reuse workspace checks that already passed on this exact commit in another profile.
# The marker must name the commit being built; the log records it.
$testedCommit = $env:EMBERCORD_RELEASE_TESTED_COMMIT
if ($Release -and $testedCommit) {
    $head = (& git -C $repoRoot rev-parse HEAD).Trim()
    $dirty = & git -C $repoRoot status --porcelain
    if ($testedCommit -ne $head -or $dirty) { throw 'EMBERCORD_RELEASE_TESTED_COMMIT does not match a clean HEAD.' }
    $SkipTests = $true
    Write-Output "Workspace checks recorded as passed for $head; release-profile test compile skipped."
}
. (Join-Path $PSScriptRoot 'package-paths.ps1')
if ($Restart) {
    . (Join-Path $PSScriptRoot 'official-phoenix.ps1')
    $selection = Resolve-EmbercordOfficialSelection
    try {
        Assert-EmbercordOfficialSelectionUnchanged $selection
        if ($DiscordExe -and [IO.Path]::GetFullPath($DiscordExe) -ne $selection.RuntimePath) { throw '-DiscordExe must match the selected official Phoenix runtime for -Restart.' }
        if ($TemporarySunbirdGate) { throw 'Official Phoenix restart does not accept a Sunbird gate.' }
        throw '-Restart cannot launch this unmanifested adjacent dist runtime on official Phoenix. Build with -StageOnly and use the explicit authenticated official acceptance fixture, or install an authenticated compatible release and launch it normally. No client was stopped or artifacts copied.'
    } finally { Close-EmbercordOfficialSelection $selection }
}
$cargoCommand = Get-Command cargo -ErrorAction SilentlyContinue
$cargoPath = if ($cargoCommand) { $cargoCommand.Source } else { Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' }
if (-not (Test-Path -LiteralPath $cargoPath)) { throw 'Rust/MSVC is required to build Embercord.' }
$profileName = if ($Release) { 'release' } else { 'dev-fast' }
$targetRoot = Join-Path $repoRoot 'target'
$targetTriple = 'x86_64-pc-windows-msvc'
$buildRoot = Join-Path $targetRoot ($targetTriple + '\' + $profileName)
$cargoTargetArgs = @('--target-dir', $targetRoot, '--target', $targetTriple)
Assert-EmbercordPlainPath $buildRoot $repoRoot
$previousPayload = $env:EMBERCORD_PAYLOAD_DIR
$previousSource = $env:EMBERCORD_SOURCE_ARCHIVE
$previousEncodedRustFlags = $env:CARGO_ENCODED_RUSTFLAGS
$sourceArchive = Join-Path $buildRoot 'Embercord-source.zip'
$nativeFeatureArgs = if ($NativeDevelopment) { @('--features', 'embercord-desktop/native-development-hooks') } else { @() }
Push-Location -LiteralPath $repoRoot
try {
    if ($Release) {
        $cargoDirectory = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
        $rustupDirectory = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE '.rustup' }
        $releasePaths = [ordered]@{}
        $releasePaths[[IO.Path]::GetFullPath($env:USERPROFILE, $repoRoot)] = '/build/profile'
        $releasePaths[[IO.Path]::GetFullPath($cargoDirectory, $repoRoot)] = '/build/cargo'
        $releasePaths[[IO.Path]::GetFullPath($rustupDirectory, $repoRoot)] = '/build/rustup'
        $releasePaths[$repoRoot] = '/build/embercord'
        $separator = [char]0x1f
        $compilerFlags = @(
            if ($null -ne $previousEncodedRustFlags) { $previousEncodedRustFlags.Split($separator, [StringSplitOptions]::RemoveEmptyEntries) }
            elseif ($env:RUSTFLAGS) { $env:RUSTFLAGS -split '\s+' | Where-Object { $_ } }
        )
        $remaps = foreach ($path in $releasePaths.Keys) {
            "--remap-path-prefix=$path=$($releasePaths[$path])"
        }
        $env:CARGO_ENCODED_RUSTFLAGS = ($compilerFlags + $remaps) -join $separator
    }

    & (Join-Path $PSScriptRoot 'package-source.ps1') -OutputPath $sourceArchive -Profile $profileName -NativeDevelopment:$NativeDevelopment
    if ($RuntimeTrial) {
        & $cargoPath build --locked --profile $profileName -p embercord-desktop @cargoTargetArgs @nativeFeatureArgs
        if ($LASTEXITCODE -ne 0) { throw 'Native trial runtime build failed.' }
        & (Join-Path $PSScriptRoot 'package-source.ps1') -OutputPath $sourceArchive -Verify -Profile $profileName -NativeDevelopment:$NativeDevelopment
        Write-Output ('Staged the trial runtime and corresponding source in ' + $buildRoot)
        return
    }
    & $cargoPath build --locked --profile $profileName -p embercord-desktop -p embercord-launcher -p embercord-check @cargoTargetArgs @nativeFeatureArgs
    if ($LASTEXITCODE -ne 0) { throw 'Native runtime or launcher build failed.' }
    $env:EMBERCORD_PAYLOAD_DIR = $buildRoot
    $env:EMBERCORD_SOURCE_ARCHIVE = $sourceArchive
    & $cargoPath build --locked --profile $profileName -p embercord-setup @cargoTargetArgs
    if ($LASTEXITCODE -ne 0) { throw 'Installer build failed.' }
    if ($Release) {
        # Stripping symbols leaves some source paths in panic locations and other runtime strings.
        foreach ($name in @('Embercord.exe', 'embercord.dll', 'EmbercordSetup.exe', 'embercord-check.exe')) {
            $path = Join-Path $buildRoot $name
            Assert-EmbercordPlainPath $path $buildRoot
            $bytes = [IO.File]::ReadAllBytes($path)
            $encodings = @(
                [Text.Encoding]::UTF8.GetString($bytes)
                [Text.Encoding]::Unicode.GetString($bytes)
                [Text.Encoding]::Unicode.GetString($bytes, 1, $bytes.Length - 1)
            )
            foreach ($localPath in $releasePaths.Keys) {
                foreach ($binaryText in $encodings) {
                    if ($binaryText.IndexOf($localPath, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                        $binaryText.IndexOf($localPath.Replace('\', '/'), [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                        throw "Release artifact $name contains a local build path."
                    }
                }
            }
        }
        Write-Output 'Release executables passed the local build-path check.'
    }
    if (-not $SkipTests) {
        & $cargoPath test --locked --workspace --profile $profileName @cargoTargetArgs @nativeFeatureArgs
        if ($LASTEXITCODE -ne 0) { throw 'Tests failed.' }
    } else {
        Write-Output 'Workspace tests not rerun; reuse the recorded checks and focused checks for this iteration.'
    }
    if ($DiscordExe) {
        & (Join-Path $buildRoot 'embercord-check.exe') $DiscordExe
        if ($LASTEXITCODE -ne 0) { throw 'Phoenix binary signatures did not validate.' }
    }
    & (Join-Path $PSScriptRoot 'package-source.ps1') -OutputPath $sourceArchive -Verify -Profile $profileName -NativeDevelopment:$NativeDevelopment
    if ($StageOnly) {
        Write-Output ('Built Embercord staged artifacts in ' + $buildRoot)
        return
    }
    $distRoot = Join-Path $repoRoot 'dist'
    $distFiles = @('Embercord.exe','embercord.dll','EmbercordSetup.exe','LICENSE','THIRD_PARTY_NOTICES.md','README.md','Embercord-source.zip','SUNBIRD-LICENSE.txt','catalog.json')
    Assert-EmbercordPlainPath $distRoot $repoRoot
    foreach ($name in $distFiles + @('SHA256SUMS.json')) { Assert-EmbercordPlainPath (Join-Path $distRoot $name) $distRoot }
    if (Test-Path -LiteralPath $distRoot) {
        $unexpected = @(Get-ChildItem -LiteralPath $distRoot -Force | Where-Object { $_.PSIsContainer -or $_.Name -notin ($distFiles + @('SHA256SUMS.json')) })
        if ($unexpected.Count) { throw 'Unexpected dist entries; review them before packaging this directory.' }
    }
    New-Item -ItemType Directory -Path $distRoot -Force | Out-Null
    Assert-EmbercordPlainPath $distRoot $repoRoot
    foreach ($fileName in @('Embercord.exe', 'embercord.dll', 'EmbercordSetup.exe')) {
        Assert-EmbercordPlainPath (Join-Path $buildRoot $fileName) $buildRoot
        Assert-EmbercordPlainPath (Join-Path $distRoot $fileName) $distRoot
        Copy-Item -LiteralPath (Join-Path $buildRoot $fileName) -Destination (Join-Path $distRoot $fileName) -Force
    }
    foreach ($fileName in @('LICENSE', 'THIRD_PARTY_NOTICES.md', 'README.md')) {
        Assert-EmbercordPlainPath (Join-Path $repoRoot $fileName) $repoRoot
        Assert-EmbercordPlainPath (Join-Path $distRoot $fileName) $distRoot
        Copy-Item -LiteralPath (Join-Path $repoRoot $fileName) -Destination (Join-Path $distRoot $fileName) -Force
    }
    Copy-Item -LiteralPath $sourceArchive -Destination (Join-Path $distRoot 'Embercord-source.zip') -Force
    Copy-Item -LiteralPath (Join-Path $repoRoot 'vendor\SUNBIRD-LICENSE.txt') -Destination (Join-Path $distRoot 'SUNBIRD-LICENSE.txt') -Force
    Copy-Item -LiteralPath (Join-Path $repoRoot 'catalog\experimental\plugins.json') -Destination (Join-Path $distRoot 'catalog.json') -Force
    $distFiles | ForEach-Object { Get-FileHash -LiteralPath (Join-Path $distRoot $_) -Algorithm SHA256 } | Select-Object @{Name='File';Expression={Split-Path -Leaf $_.Path}}, Hash | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $distRoot 'SHA256SUMS.json') -Encoding utf8
    Write-Output ('Built Embercord development artifacts in ' + $distRoot)
} finally {
    $env:EMBERCORD_PAYLOAD_DIR = $previousPayload
    $env:EMBERCORD_SOURCE_ARCHIVE = $previousSource
    if ($Release) { $env:CARGO_ENCODED_RUSTFLAGS = $previousEncodedRustFlags }
    Pop-Location
}
