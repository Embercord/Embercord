# Shared build-output guard. This file defines functions only.
function Assert-EmbercordPlainPath([string]$Path, [string]$Within) {
    $full = [IO.Path]::GetFullPath($Path)
    $boundary = [IO.Path]::GetFullPath($Within).TrimEnd([IO.Path]::DirectorySeparatorChar)
    if (-not [IO.Path]::IsPathRooted($Path) -or ($full -ne $boundary -and -not $full.StartsWith($boundary + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase))) { throw 'Package path is outside its owned directory.' }
    $cursor = $full
    while ($cursor) {
        # Inspect every ancestor on every call, including parents of missing
        # output files. Avoid constructing a PowerShell provider item per hop.
        try {
            $attributes = [IO.File]::GetAttributes($cursor)
            if ($attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Package reparse points are not allowed.' }
        } catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
            # A build output may not exist yet. Its ancestors still matter.
        }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
}
