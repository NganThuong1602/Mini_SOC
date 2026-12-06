
# Mini SOC - Windows Loopback Metadata Exporter

param(
    [string]$OutDir = "D:\ANM\MiniSOC-Share\wireshark-live",
    [int]$Interval = 15
)

$ErrorActionPreference = "Stop"

$TShark = "C:\Program Files\Wireshark\tshark.exe"
$Interface = "\Device\NPF_Loopback"

if (-not (Test-Path $TShark)) {
    throw "TShark not found."
}

if ($Interval -lt 5) {
    throw "Interval must be at least 5 seconds."
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$Output = Join-Path $OutDir "packets.csv"
$Temp = Join-Path $OutDir "packets.tmp"

Write-Host "========================================" -ForegroundColor Cyan
Write-Host " MINI SOC - WIRESHARK EXPORTER" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Source: Windows Loopback only"
Write-Host "Interval: $Interval seconds"
Write-Host "Press Ctrl+C to stop."

while ($true) {

    $Rows = @(& $TShark `
        -i $Interface `
        -p `
        -f "host 127.0.0.1" `
        -a "duration:$Interval" `
        -n `
        -T fields `
        -e frame.number `
        -e frame.time_epoch `
        -e _ws.col.Protocol `
        -e frame.len `
        -E "separator=," `
        -E "quote=d")

    if ($LASTEXITCODE -eq 0) {

        $Lines = [string[]](
            @("No.,Time,Protocol,Length") + $Rows
        )

        [System.IO.File]::WriteAllLines(
            $Temp,
            $Lines,
            [System.Text.Encoding]::ASCII
        )

        if (Test-Path $Output) {
            [System.IO.File]::Replace(
                $Temp,
                $Output,
                [NullString]::Value
            )
        }
        else {
            [System.IO.File]::Move($Temp, $Output)
        }

        $Now = Get-Date -Format "HH:mm:ss"

        Write-Host "[$Now] Exported $($Rows.Count) packet metadata records." -ForegroundColor Green
    }
    else {
        Write-Warning "TShark export failed."
        Start-Sleep -Seconds 5
    }
}
