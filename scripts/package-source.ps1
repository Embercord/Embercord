# Dependency export defaults on: retain a reviewable sibling ZIP and embed its
# identical bytes at dependencies/Embercord-dependency-source.zip in this ZIP.
# SOURCE_MANIFEST.json binds the generated entry. Distribute this source ZIP.
# This retains locked package sources/notices; package-specific legal review is
# still required. Python 3.11+ is required. -IncludeDependencies:$false is only
# for bounded own-source fixtures, never a release-completeness claim.
param([Parameter(Mandatory=$true)][string]$OutputPath, [switch]$Verify, [string]$Profile = 'dev-fast', [switch]$NativeDevelopment, [switch]$IncludeDependencies = $true)
$ErrorActionPreference = 'Stop'
$repoRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$archivePath = [IO.Path]::GetFullPath($OutputPath)
$targetPrefix = [IO.Path]::GetFullPath((Join-Path $repoRoot 'target')) + [IO.Path]::DirectorySeparatorChar
if (-not $archivePath.StartsWith($targetPrefix, [StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetExtension($archivePath) -ne '.zip') { throw 'Source archive must be a ZIP under this workspace target directory.' }
Add-Type -AssemblyName System.IO.Compression
# ZIP timestamps describe source retention, not the wall-clock packaging run.
# Match the dependency bundle's DOS-epoch timestamp for byte-identical rebuilds.
$sourceTimestamp = [DateTimeOffset]::new(1980, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
. (Join-Path $PSScriptRoot 'package-paths.ps1')
function Assert-PlainPath([string]$fullPath) {
    Assert-EmbercordPlainPath $fullPath $repoRoot
}
Assert-PlainPath $archivePath
$dependencyNoticePaths = @()
$dependencyNoticeMappingPath = Join-Path $repoRoot 'tools/dependency-notices.json'
Assert-PlainPath $dependencyNoticeMappingPath
if (Test-Path -LiteralPath $dependencyNoticeMappingPath) {
    $dependencyNoticeMapping = Get-Content -Raw -LiteralPath $dependencyNoticeMappingPath | ConvertFrom-Json
    foreach ($document in $dependencyNoticeMapping.documents) {
        if ($document.source_file -notmatch '^(tools/dependency-notices|docs/third-party)/[A-Za-z0-9._-]+\.txt$') { throw 'Supplemental notice path is outside reviewed text directories.' }
        $dependencyNoticePaths += $document.source_file
    }
} elseif ($IncludeDependencies) {
    throw 'Reviewed dependency notice mapping is required for default source packaging.'
}

function Test-SourcePath([string]$name) {
    if ($name -eq 'catalog/experimental/public-trust.json') { return $true }
    if ($name -match '(^|/)(target|dist|\.git|private|node_modules|profiles|backup)(/|$)' -or $name -match '(^|/)(profile\.json|settings\.json|import-report\.json)$' -or $name.Contains('\') -or $name.Contains(':') -or $name -match '(^|/)\.\.(/|$)') { return $false }
    if ($name -in @('Cargo.toml','Cargo.lock','LICENSE','THIRD_PARTY_NOTICES.md')) { return $true }
    if ($name -eq 'tools/dependency-notices.json' -or $name -in $dependencyNoticePaths) { return $true }
    if ($name -in @('docs/INSTALLER_DEPENDENCY_NOTICES.md','docs/third-party/eframe-0.38.0-LICENSE-MIT.txt','docs/third-party/eframe-0.38.0-LICENSE-APACHE.txt')) { return $true }
    if ($name -in @('crates/setup/assets/embercord-avatar.png','crates/setup/assets/embercord.ico','crates/launcher/assets/embercord.ico','crates/setup/assets/NunitoSans-Latin-400.ttf','crates/setup/assets/NunitoSans-Latin-800.ttf','crates/setup/assets/NunitoSans-OFL.txt')) { return $true }
    if ($name -in @('catalog/plugins.json','catalog/experimental/plugins.json','catalog/plugin-exclusions.json','catalog/plugin-migrations.json','tools/package-dependency-source.py')) { return $true }
    if ($name -in @('crates/check/fixtures/native-port-acceptance.json','crates/features/tests/fixtures/link-inspector-original.json','crates/desktop/COMMAND_SURFACES.md','crates/plugin-api/NATIVE_PLUGINS.md')) { return $true }
    if ($name -match '^crates/[^/]+/(Cargo\.toml|build\.rs|(?:src|tests|examples)/.+\.rs)$') { return $true }
    if ($name -match '^vendor/(SUNBIRD-LICENSE\.txt|(?:hook|sigs)/(Cargo\.toml|[^/]+\.md|src/.+\.rs))$') { return $true }
    if ($name -match '^examples/[^/]+/(Cargo\.(toml|lock)|[^/]+\.ps1|src/.+\.rs)$') { return $true }
    if ($name -match '^(scripts/[^/]+\.ps1|tools/[^/]+\.mjs|docs/third-party/[^/]+-LICENSE\.txt)$' -or $name -eq 'docs/LINK_INSPECTOR_DISTRIBUTION.md') { return $true }
    return $false
}
function Get-Sha256([byte[]]$bytes) {
    $hash = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($hash.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant() } finally { $hash.Dispose() }
}
function Get-SourceFiles {
    $selected = [Collections.Generic.List[string]]::new()
    foreach ($name in @('Cargo.toml','Cargo.lock','LICENSE','THIRD_PARTY_NOTICES.md')) {
        Assert-PlainPath (Join-Path $repoRoot $name)
        $selected.Add($name)
    }
    foreach ($directory in @('crates','vendor','examples','scripts','tools','docs','catalog')) {
        foreach ($file in Get-ChildItem -LiteralPath (Join-Path $repoRoot $directory) -File -Recurse) {
            $name = $file.FullName.Substring($repoRoot.Length + 1).Replace('\','/')
            if ($name -match '^crates/[^/]+/(src|tests|examples|fixtures)/' -and $name -notmatch '(^|/)(target|dist|\.git|private|node_modules|profiles|backup)(/|$)' -and $name -match '\.(json|txt|csv|db|sqlite|bin)$' -and -not (Test-SourcePath $name)) { throw ('Unreviewed source data file: ' + $name) }
            if (Test-SourcePath $name) {
                Assert-PlainPath $file.FullName
                $selected.Add($name)
            }
        }
    }
    return @($selected | Sort-Object -Unique)
}
$dependencyRecord = $null
$dependencyEntryName = 'dependencies/Embercord-dependency-source.zip'
if ($IncludeDependencies) {
    $dependencyPath = Join-Path (Split-Path -Parent $archivePath) (([IO.Path]::GetFileNameWithoutExtension($archivePath)) + '-dependencies.zip')
    if ($Verify) {
        # A distributed own-source ZIP is self-contained: verification reads the
        # embedded input bundle and does not require the review-only sibling.
        & (Join-Path $PSScriptRoot 'package-dependency-source.ps1') -OutputPath $dependencyPath -Verify -ContainerPath $archivePath -NativeDevelopment:$NativeDevelopment
        $dependencyStream = [IO.File]::OpenRead($archivePath)
        try {
            $dependencyContainer = [IO.Compression.ZipArchive]::new($dependencyStream, [IO.Compression.ZipArchiveMode]::Read, $false)
            try {
                $input = $dependencyContainer.GetEntry($dependencyEntryName).Open()
                $memory = [IO.MemoryStream]::new()
                try { $input.CopyTo($memory); $dependencyBytes = $memory.ToArray() } finally { $input.Dispose(); $memory.Dispose() }
            } finally { $dependencyContainer.Dispose() }
        } finally { $dependencyStream.Dispose() }
    } else {
        & (Join-Path $PSScriptRoot 'package-dependency-source.ps1') -OutputPath $dependencyPath -NativeDevelopment:$NativeDevelopment
        $dependencyBytes = [IO.File]::ReadAllBytes($dependencyPath)
    }
    $dependencyRecord = [ordered]@{ path = $dependencyEntryName; bytes = $dependencyBytes.Length; sha256 = (Get-Sha256 $dependencyBytes) }
}
$sourceFiles = @(Get-SourceFiles)
$expectedFiles = @($sourceFiles)
if ($IncludeDependencies) { $expectedFiles += $dependencyEntryName }
if ($Verify) {
    $stream = [IO.File]::OpenRead($archivePath)
    try {
        $zip = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Read, $false)
        try {
            $manifestEntry = $zip.GetEntry('SOURCE_MANIFEST.json')
            if (-not $manifestEntry) { throw 'Source manifest missing.' }
            $reader = [IO.StreamReader]::new($manifestEntry.Open())
            try { $manifest = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
            if ($manifest.schema_version -ne 1 -or $manifest.product -ne 'Embercord' -or $manifest.target -ne 'x86_64-pc-windows-msvc' -or $manifest.profile -ne $Profile -or $manifest.native_development_hooks -ne [bool]$NativeDevelopment) { throw 'Source build declaration does not match this package.' }
            if ([bool]$manifest.dependency_source -ne [bool]$IncludeDependencies) { throw 'Source dependency-bundle declaration does not match this package.' }
            if ($IncludeDependencies -and ($manifest.dependency_source.path -cne $dependencyRecord.path -or $manifest.dependency_source.bytes -ne $dependencyRecord.bytes -or $manifest.dependency_source.sha256 -cne $dependencyRecord.sha256)) { throw 'Paired dependency source archive changed.' }
            $entries = @($zip.Entries | Where-Object FullName -ne 'SOURCE_MANIFEST.json')
            $names = @($entries.FullName | Sort-Object)
            if ($zip.Entries.Count -ne $expectedFiles.Count + 1 -or $names.Count -ne $expectedFiles.Count -or (Compare-Object $expectedFiles $names -CaseSensitive) -or $manifest.files.Count -ne $expectedFiles.Count) { throw 'Source archive file list changed or contains duplicates.' }
            $byPath = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
            foreach ($record in $manifest.files) {
                if ($record.path -isnot [string] -or $byPath.ContainsKey($record.path)) { throw 'Source manifest entry is absent or duplicated.' }
                $byPath.Add($record.path, $record)
            }
            foreach ($entry in $entries) {
                $isDependency = $IncludeDependencies -and $entry.FullName -ceq $dependencyEntryName
                if (-not $isDependency -and -not (Test-SourcePath $entry.FullName)) { throw 'Unexpected source archive entry.' }
                $record = $byPath[$entry.FullName]
                if (!$byPath.Remove($entry.FullName)) { throw 'Source manifest entry is absent or duplicated.' }
                $memory = [IO.MemoryStream]::new()
                $input = $entry.Open()
                try { $input.CopyTo($memory); $bytes = $memory.ToArray() } finally { $input.Dispose(); $memory.Dispose() }
                if ($isDependency) { $currentBytes = $dependencyBytes } else { $currentBytes = [IO.File]::ReadAllBytes((Join-Path $repoRoot $entry.FullName)) }
                if ($bytes.Length -ne $record.bytes -or (Get-Sha256 $bytes) -ne $record.sha256 -or (Get-Sha256 $currentBytes) -ne $record.sha256) { throw ('Source bytes changed: ' + $entry.FullName) }
            }
            Write-Output ('Verified source ZIP allowlist and hashes: ' + $entries.Count + ' files.')
        } finally { $zip.Dispose() }
    } finally { $stream.Dispose() }
    return
}
$parent = Split-Path -Parent $archivePath
New-Item -ItemType Directory -Path $parent -Force | Out-Null
$temporary = Join-Path $parent ('source-' + [Guid]::NewGuid().ToString('N') + '.zip')
$stream = [IO.File]::Open($temporary, [IO.FileMode]::CreateNew)
try {
    $zip = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Create, $false)
    try {
        $records = @()
        foreach ($name in $sourceFiles) {
            $bytes = [IO.File]::ReadAllBytes((Join-Path $repoRoot $name))
            $records += [ordered]@{ path = $name; bytes = $bytes.Length; sha256 = (Get-Sha256 $bytes) }
            $entry = $zip.CreateEntry($name, [IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = $sourceTimestamp
            $output = $entry.Open()
            try { $output.Write($bytes, 0, $bytes.Length) } finally { $output.Dispose() }
        }
        if ($IncludeDependencies) {
            $records += $dependencyRecord
            $entry = $zip.CreateEntry($dependencyEntryName, [IO.Compression.CompressionLevel]::NoCompression)
            $entry.LastWriteTime = $sourceTimestamp
            $output = $entry.Open()
            try { $output.Write($dependencyBytes, 0, $dependencyBytes.Length) } finally { $output.Dispose() }
        }
        $manifestRecord = [ordered]@{ schema_version = 1; product = 'Embercord'; target = 'x86_64-pc-windows-msvc'; profile = $Profile; native_development_hooks = [bool]$NativeDevelopment; files = $records }
        if ($IncludeDependencies) { $manifestRecord.dependency_source = $dependencyRecord }
        $manifest = $manifestRecord | ConvertTo-Json -Depth 5
        $entry = $zip.CreateEntry('SOURCE_MANIFEST.json')
        $entry.LastWriteTime = $sourceTimestamp
        $output = $entry.Open()
        try { $bytes = [Text.Encoding]::UTF8.GetBytes($manifest + "`n"); $output.Write($bytes, 0, $bytes.Length) } finally { $output.Dispose() }
    } finally { $zip.Dispose() }
} finally { $stream.Dispose() }
Move-Item -LiteralPath $temporary -Destination $archivePath -Force
Write-Output ('Packaged Embercord own source: ' + $sourceFiles.Count + ' allowlisted files.')
if ($IncludeDependencies) { Write-Output 'Embedded checksum-verified dependency source/notice ZIP; package-specific release review remains open.' }
