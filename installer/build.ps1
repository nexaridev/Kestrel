param([string]$Version = 'v0.2.1')
$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $project
$buildPython = Join-Path $project '.venv\Scripts\python.exe'
& $buildPython -m PyInstaller --noconfirm installer/KestrelBundle.spec
if ($LASTEXITCODE -ne 0) { throw 'Standalone GUI/CLI/MCP build failed' }
dotnet publish installer/bootstrapper/Kestrel.Setup.csproj -c Release -o dist/release --nologo
if ($LASTEXITCODE -ne 0) { throw 'C# installer build failed' }
& $buildPython installer/package_release.py --version $Version
if ($LASTEXITCODE -ne 0) { throw 'Release packaging failed' }
Write-Output 'Built dist/release/KestrelSetup.exe, Kestrel-windows-x64.zip, and SHA256SUMS.txt'
