# Read-only development-script counterpart of core/phoenix_installation.rs. Functions only.
# No executable discovery CLI exists yet. Keep the same bounded flat TOML subset and selected
# `next` version; never enumerate versions, inspect private data or fall back to DiscordPhoenix.
. (Join-Path $PSScriptRoot 'package-paths.ps1')

function Read-EmbercordOfficialState([string]$Path, [string]$Root) {
    Assert-EmbercordPlainPath $Path $Root
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if ($stream.Length -gt 16384) { throw 'Official Phoenix metadata exceeds the bounded format.' }
        $modified = [IO.File]::GetLastWriteTimeUtc($Path).Ticks
        $bytes = [byte[]]::new([int]$stream.Length)
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $count = $stream.Read($bytes, $offset, $bytes.Length - $offset)
            if ($count -eq 0) { throw 'Official Phoenix metadata changed while reading.' }
            $offset += $count
        }
        foreach ($byte in $bytes) {
            if ($byte -gt 127 -or ($byte -lt 32 -and $byte -notin @(9,10,13)) -or $byte -eq 127) { throw 'Unsupported official Phoenix metadata bytes.' }
        }
        $lines = [Text.Encoding]::ASCII.GetString($bytes) -split '\r?\n'
        # A final newline does not add a Rust str::lines() entry.
        $lineCount = $lines.Count
        if ($lineCount -gt 0 -and $lines[-1] -eq '') { $lineCount-- }
        if ($lineCount -gt 128) { throw 'Official Phoenix metadata has too many lines.' }
        $values = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        foreach ($line in $lines) {
            $text = $line.Trim()
            if (-not $text -or $text.StartsWith('#')) { continue }
            if ($text -cnotmatch '^([A-Za-z0-9_-]+)\s*=\s*"([^"\\\x00-\x1f\x7f]*)"\s*(?:#.*)?$') { throw 'Unsupported official Phoenix metadata syntax.' }
            if ($values.ContainsKey($Matches[1])) { throw 'Duplicate official Phoenix metadata key.' }
            $values.Add($Matches[1], $Matches[2])
        }
        if ($stream.Length -ne $bytes.Length -or [IO.File]::GetLastWriteTimeUtc($Path).Ticks -ne $modified) { throw 'Official Phoenix metadata changed while reading.' }
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
        return [pscustomobject]@{ Path=$Path; Values=$values; Bytes=$bytes.Length; Modified=$modified; Hash=$hash; Guard=$stream }
    } catch { $stream.Dispose(); throw }
}

function Close-EmbercordOfficialSelection($Selection) {
    if ($Selection) {
        if ($Selection.RuntimeGuard) { $Selection.RuntimeGuard.Dispose() }
        foreach ($state in $Selection.States) { $state.Guard.Dispose() }
    }
}

function Assert-EmbercordOfficialSelectionUnchanged($Selection) {
    if (-not $Selection -or $Selection.Distribution -cne 'OfficialPhoenix') { throw 'An official Phoenix selection is required.' }
    Assert-EmbercordPlainPath $Selection.RuntimePath $Selection.InstallRoot
    Assert-EmbercordPlainPath (Join-Path $Selection.InstallRoot 'phoenix') $Selection.InstallRoot
    foreach ($state in $Selection.States) {
        $current = Read-EmbercordOfficialState $state.Path $Selection.InstallRoot
        try {
            if ($current.Bytes -ne $state.Bytes -or $current.Modified -ne $state.Modified -or $current.Hash -cne $state.Hash) { throw 'Official Phoenix selection changed; resolve it again.' }
        } finally { $current.Guard.Dispose() }
    }
}

function Resolve-EmbercordOfficialSelection([string]$LocalAppData = $env:LOCALAPPDATA) {
    if (-not $LocalAppData -or $LocalAppData -notmatch '^[A-Za-z]:[\\/]') { throw 'An absolute local LOCALAPPDATA path is required.' }
    if ($LocalAppData -match '(?:^|[\\/])\.{1,2}(?:[\\/]|$)') { throw 'LOCALAPPDATA must use a normalized path without dot components.' }
    $root = [IO.Path]::GetFullPath((Join-Path $LocalAppData 'Discord'))
    Assert-EmbercordPlainPath $root $root
    $states = [Collections.Generic.List[object]]::new()
    $selection = [pscustomobject]@{ Distribution='OfficialPhoenix'; InstallRoot=$root; RuntimePath=$null; Version=$null; States=$states; RuntimeGuard=$null }
    try {
        $launcher = Read-EmbercordOfficialState (Join-Path $root 'launcher_settings.toml') $root
        $states.Add($launcher)
        if (-not $launcher.Values.ContainsKey('distribution') -or $launcher.Values['distribution'] -cne 'phoenix') { throw 'Discord has not selected the official Phoenix distribution.' }
        $component = Read-EmbercordOfficialState (Join-Path $root 'install-state/phoenix.toml') $root
        $states.Add($component)
        if (-not $component.Values.ContainsKey('next')) { throw 'Official Phoenix install-state has no selected next version.' }
        $version = $component.Values['next']
        if ($version.Length -gt 32 -or $version -cnotmatch '^(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})$') { throw 'Unsafe official Phoenix version.' }
        foreach ($part in $version.Split('.')) {
            $number = [uint32]0
            if (-not [uint32]::TryParse($part, [ref]$number)) { throw 'Official Phoenix version component exceeds u32.' }
        }
        $selection.Version = $version
        $selection.RuntimePath = Join-Path $root ('phoenix-' + $version + '\Discord.exe')
        Assert-EmbercordPlainPath $selection.RuntimePath $root
        $selection.RuntimeGuard = [IO.File]::Open($selection.RuntimePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        Assert-EmbercordOfficialSelectionUnchanged $selection
        return $selection
    } catch { Close-EmbercordOfficialSelection $selection; throw }
}

function Assert-EmbercordOfficialIdle($Selection) {
    Assert-EmbercordOfficialSelectionUnchanged $Selection
    foreach ($client in @(Get-Process -ErrorAction Stop | Where-Object ProcessName -eq 'Discord')) {
        $path = $client.Path
        if (-not $path) { throw 'An existing Discord process could not be identified safely.' }
        $prefix = $Selection.InstallRoot.TrimEnd('\') + '\'
        if ($path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
            $relative = $path.Substring($prefix.Length)
            if ($relative -match '^phoenix-[^\\]+\\Discord\.exe$') { throw 'Official Phoenix is running. Close it normally before using this development helper.' }
        }
    }
}
