$ErrorActionPreference = 'Continue'
$events = [System.Collections.Generic.List[object]]::new()
$started = Get-Date
$duration = 30
$configuration = Get-Content -LiteralPath 'C:\KestrelInput\session.json' -Raw | ConvertFrom-Json
$duration = [Math]::Min(120, [Math]::Max(10, [int]$configuration.duration))
$monitorErrors = [System.Collections.Generic.List[string]]::new()
# All commands in this script run inside the disposable Windows Sandbox guest.
& auditpol.exe /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
if ($LASTEXITCODE -ne 0) { $monitorErrors.Add('Process audit could not be enabled') }
& auditpol.exe /set /subcategory:'{0CCE9226-69AE-11D9-BED3-505054503030}' /failure:enable | Out-Null
if ($LASTEXITCODE -ne 0) { $monitorErrors.Add('Connection audit could not be enabled') }
New-Item -ItemType Directory -Path 'C:\KestrelSample' -Force | Out-Null
$watchers = @()
foreach ($directory in @('C:\Users', 'C:\ProgramData', 'C:\KestrelSample')) {
    $watcher = [IO.FileSystemWatcher]::new($directory)
    $watcher.IncludeSubdirectories = $true
    $watcher.EnableRaisingEvents = $true
    foreach ($kind in @('Created', 'Changed', 'Deleted', 'Renamed', 'Error')) {
        Register-ObjectEvent -InputObject $watcher -EventName $kind -SourceIdentifier "Kestrel-$directory-$kind" | Out-Null
    }
    $watchers += $watcher
}
$runKeys = @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run')
function Read-RunKeys {
    $items = @()
    foreach ($key in $runKeys) {
        if (Test-Path -LiteralPath $key) {
            $items += @{ path = $key; values = ((Get-ItemProperty -LiteralPath $key) | Out-String) }
        }
    }
    return $items
}
$before = Read-RunKeys
New-Item -ItemType Directory -Path 'C:\KestrelSample' -Force | Out-Null
Copy-Item -LiteralPath 'C:\KestrelInput\sample.exe' -Destination 'C:\KestrelSample\sample.exe'
$launchError = $null
$sampleId = $null
try {
    $process = Start-Process -FilePath 'C:\KestrelSample\sample.exe' -WorkingDirectory 'C:\KestrelSample' -PassThru
    $sampleId = $process.Id
} catch { $launchError = $_.Exception.Message }
$deadline = (Get-Date).AddSeconds($duration)
while ((Get-Date) -lt $deadline) {
    foreach ($event in @(Get-Event -ErrorAction SilentlyContinue)) {
        if ($events.Count -lt 2000) {
            if ($event.SourceEventArgs -is [IO.ErrorEventArgs]) {
                $monitorErrors.Add('File watcher dropped events or failed')
            } else {
                $events.Add(@{ time = $event.TimeGenerated.ToUniversalTime().ToString('o');
                    kind = [string]$event.SourceEventArgs.ChangeType; path = [string]$event.SourceEventArgs.FullPath })
            }
        }
        Remove-Event -EventIdentifier $event.EventIdentifier -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 150
}
$audits = @()
try {
    foreach ($event in @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688,5157; StartTime=$started} -MaxEvents 1000 -ErrorAction Stop)) {
        $xml = [xml]$event.ToXml()
        $fields = @{}
        foreach ($field in $xml.Event.EventData.Data) { $fields[[string]$field.Name] = [string]$field.'#text' }
        $audits += @{ id = $event.Id; time = $event.TimeCreated.ToUniversalTime().ToString('o'); fields = $fields }
    }
} catch { $monitorErrors.Add('Security audit records unavailable or no matching events') }
$report = @{ schema = 1; sample_sha256 = $configuration.sha256; started_utc = $started.ToUniversalTime().ToString('o');
    duration_seconds = $duration; sample_pid = $sampleId; launch_error = $launchError;
    file_events = @($events.ToArray()); audit_events = @($audits); startup_keys_before = @($before); startup_keys_after = @(Read-RunKeys);
    monitor_errors = @($monitorErrors.ToArray());
    coverage = 'Guest-wide observations include background activity. Short-lived events may be missed. Guest software can interfere with telemetry.' }
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath 'C:\KestrelOutput\report.json' -Encoding UTF8
Get-EventSubscriber | Unregister-Event
foreach ($watcher in $watchers) { $watcher.Dispose() }
# This shutdown command executes only inside the disposable guest.
& shutdown.exe /s /t 15 /f | Out-Null
