# Run on your own Windows host only. No messages, usernames or credentials exported.
param(
    [string]$OutDir = "$env:USERPROFILE\MiniSOC-Share",
    [int]$Interval = 15,
    [switch]$IncludeSecurity,
    [switch]$Once
)
$ErrorActionPreference = 'Stop'
if ($Interval -lt 5) { throw 'Interval must be at least 5 seconds.' }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$channels = @('System', 'Application')
if ($IncludeSecurity) { $channels += 'Security' }
$utf8 = New-Object System.Text.UTF8Encoding($false)
function Write-Snapshot([string]$Name, [string[]]$Lines) {
    $dest = Join-Path $OutDir $Name
    $tmp = "$dest.tmp"
    [System.IO.File]::WriteAllLines($tmp, $Lines, $utf8)
    if ([System.IO.File]::Exists($dest)) { [System.IO.File]::Replace($tmp, $dest, $null) }
    else { [System.IO.File]::Move($tmp, $dest) }
}
do {
    $rows = New-Object 'System.Collections.Generic.List[string]'
    $successful = 0
    foreach ($channel in $channels) {
        try {
            $records = @(Get-WinEvent -FilterHashtable @{LogName=$channel;StartTime=(Get-Date).AddMinutes(-10)} -MaxEvents 2000 -ErrorAction Stop)
            foreach ($e in $records) {
                $rows.Add((@{timestamp=$e.TimeCreated.ToUniversalTime().ToString('o');channel=$channel;event_id=$e.Id;record_id=$e.RecordId;provider=$e.ProviderName;level=$e.Level} | ConvertTo-Json -Compress))
            }
            $successful++
        } catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $successful++ }
            else { Write-Warning "Cannot read $channel : $($_.Exception.Message)" }
        }
    }
    if ($successful -gt 0) {
        Write-Snapshot 'windows.jsonl' ($rows.ToArray())
        Write-Snapshot 'windows-heartbeat.jsonl' @((@{timestamp=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json -Compress))
        Write-Host "Exported $($rows.Count) event metadata records; $successful channel(s) read."
    } else { Write-Warning 'No channels readable; previous snapshot retained.' }
    if (-not $Once) { Start-Sleep -Seconds $Interval }
} while (-not $Once)
