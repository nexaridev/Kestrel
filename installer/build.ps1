param([string]$Version = 'v0.2.2')
$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $project
$buildPython = Join-Path $project '.venv\Scripts\python.exe'
& $buildPython -m PyInstaller --clean --noconfirm installer/KestrelBundle.spec
if ($LASTEXITCODE -ne 0) { throw 'Standalone GUI/CLI/MCP build failed' }
$expectedVersion = 'Kestrel ' + $Version.TrimStart('v')
$actualVersion = (& ./dist/Kestrel/kestrel-cli.exe --version | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $actualVersion -ne $expectedVersion) { throw "Standalone version mismatch: expected $expectedVersion, got $actualVersion" }
dotnet publish installer/bootstrapper/Kestrel.Setup.csproj -c Release -o dist/release --nologo
if ($LASTEXITCODE -ne 0) { throw 'C# installer build failed' }
& $buildPython installer/package_release.py --version $Version
if ($LASTEXITCODE -ne 0) { throw 'Release packaging failed' }
Write-Output 'Built dist/release/KestrelSetup.exe, Kestrel-windows-x64.zip, and SHA256SUMS.txt'
