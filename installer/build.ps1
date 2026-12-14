param([string]$Version = 'v0.2.5', [switch]$Classic)
$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $project
$buildPython = Join-Path $project '.venv\Scripts\python.exe'
& $buildPython scripts/build_network_tools.py
if ($LASTEXITCODE -ne 0) { throw 'Network tools preparation failed' }
$backendDist = if ($Classic) { 'dist' } else { 'dist/electron-backend' }
& $buildPython -m PyInstaller --clean --noconfirm --distpath $backendDist installer/KestrelBundle.spec
if ($LASTEXITCODE -ne 0) { throw 'Standalone GUI/CLI/MCP build failed' }
$expectedVersion = 'Kestrel ' + $Version.TrimStart('v')
$backendCli = Join-Path $project "$backendDist/Kestrel/kestrel-cli.exe"
$actualVersion = (& $backendCli --version | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $actualVersion -ne $expectedVersion) { throw "Standalone version mismatch: expected $expectedVersion, got $actualVersion" }
$bundleDirectory = Join-Path $project "$backendDist/Kestrel"
if (-not $Classic) {
    $frontendVersion = (Get-Content -LiteralPath 'electron/package.json' -Raw | ConvertFrom-Json).version
    if ($frontendVersion -ne $Version.TrimStart('v')) { throw 'Electron package version does not match release version' }
    npm --prefix electron ci
    if ($LASTEXITCODE -ne 0) { throw 'Electron dependency install failed' }
    npm --prefix electron run build
    if ($LASTEXITCODE -ne 0) { throw 'Electron TypeScript/Vite build failed' }
    npm --prefix electron test
    if ($LASTEXITCODE -ne 0) { throw 'Electron functional checks failed' }
    npm --prefix electron run package
    if ($LASTEXITCODE -ne 0) { throw 'Electron package failed' }
    $bundleDirectory = Join-Path $project 'dist/electron/Kestrel-win32-x64'
}
dotnet publish installer/bootstrapper/Kestrel.Setup.csproj -c Release -o dist/release --nologo
if ($LASTEXITCODE -ne 0) { throw 'C# installer build failed' }
& $buildPython installer/package_release.py --version $Version --directory $bundleDirectory
if ($LASTEXITCODE -ne 0) { throw 'Release packaging failed' }
Write-Output 'Built dist/release/KestrelSetup.exe, Kestrel-windows-x64.zip, and SHA256SUMS.txt'
