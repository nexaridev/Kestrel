$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $project
$python = Join-Path $project '.venv\Scripts\python.exe'
$luaData = @()
if (Test-Path -LiteralPath (Join-Path $project 'tools\die\diec.exe')) {
    $luaData += @('--add-data', 'tools/die;tools/die')
}
if (Test-Path -LiteralPath (Join-Path $project 'tools\unluac.jar')) {
    $luaData += @('--add-data', 'tools/unluac.jar;tools')
    if (Test-Path -LiteralPath (Join-Path $project 'tools\unluac-LICENSE.txt')) {
        $luaData += @('--add-data', 'tools/unluac-LICENSE.txt;tools')
    }
}
& $python -m PyInstaller --noconfirm --clean --windowed --name Kestrel --collect-all capstone --add-data 'kestrel/ui/assets;kestrel/ui/assets' --add-data 'kestrel/sandbox_guest.ps1;kestrel' @luaData kestrel_launcher.py
if ($LASTEXITCODE -ne 0) { throw 'GUI build failed' }
& $python -m PyInstaller --noconfirm --clean --console --name KestrelAgent --collect-all capstone --collect-submodules mcp.server.fastmcp --copy-metadata mcp @luaData kestrel_agent_launcher.py
if ($LASTEXITCODE -ne 0) { throw 'Agent build failed' }
$compiler = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if (-not $compiler) { throw 'Install Inno Setup 6 and put ISCC.exe on PATH to compile Kestrel.iss' }
& $compiler.Source (Join-Path $PSScriptRoot 'Kestrel.iss')
if ($LASTEXITCODE -ne 0) { throw 'Installer compilation failed' }
