$ErrorActionPreference = 'Stop'
$Repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$CargoCommand = Get-Command cargo -ErrorAction SilentlyContinue
$CargoPath = if ($CargoCommand) { $CargoCommand.Source } else { Join-Path $env:USERPROFILE '.cargo/bin/cargo.exe' }
& $CargoPath build --manifest-path (Join-Path $PSScriptRoot 'Cargo.toml') --release --offline --target-dir (Join-Path $Repo 'target/native-example')
if ($LASTEXITCODE -ne 0) { throw 'Example build failed.' }
$Package = Join-Path $Repo 'target/native-example/package'
New-Item -ItemType Directory -Force $Package | Out-Null
Copy-Item -LiteralPath (Join-Path $Repo 'target/native-example/release/embercord_example_settings.dll') -Destination (Join-Path $Package 'plugin.dll')
$Manifest = [ordered]@{ id='example-native-settings'; name='Native settings example'; version='0.1.0'; api_version=1; architecture='windows-x86_64'; sha256=(Get-FileHash -LiteralPath (Join-Path $Package 'plugin.dll') -Algorithm SHA256).Hash.ToLowerInvariant(); license='GPL-3.0-or-later'; description='Native initialization, settings change and disable example. Does not implement a Vencord feature.'; defaults=@{greeting='Hello from native Rust'}; options=@(@{key='greeting';kind='string';description='Example greeting held only in native plugin memory';sensitive=$false}) }
[IO.File]::WriteAllText((Join-Path $Package 'plugin.json'), ($Manifest | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
Write-Output $Package

