# Summarize only process-level performance counters. No text, device IDs or files.
[CmdletBinding()]
param(
    [ValidateSet('welite', 'wetype')][string]$Product = 'welite',
    [ValidateRange(1, 120)][int]$Samples = 6,
    [ValidateRange(1, 120)][int]$IntervalSeconds = 5
)

$ErrorActionPreference = 'Stop'
$parts = @('server', 'renderer', 'update', 'service')
for ($i = 1; $i -le $Samples; $i++) {
    if ($i -gt 1) { Start-Sleep -Seconds $IntervalSeconds }
    $workers = @(Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -Filter "Name LIKE '$Product%'" |
        Where-Object Name -Match "^$($Product)_(server|renderer|update|service)(#\d+)?$")
    if (!$workers.Count) { throw "No matching $Product processes are running" }
    $row = [ordered]@{ Sample = $i; Product = $Product; Processes = $workers.Count }
    foreach ($part in $parts) {
        $group = @($workers | Where-Object Name -Match "^$($Product)_$part(#\d+)?$")
        $row[$part + 'MiB'] = if ($group.Count) {
            [math]::Round(($group | Measure-Object WorkingSetPrivate -Sum).Sum / 1MB, 1)
        } else { 0 }
    }
    $row['PrivateWSMiB'] = [math]::Round(($workers | Measure-Object WorkingSetPrivate -Sum).Sum / 1MB, 1)
    $row['PrivateCommitMiB'] = [math]::Round(($workers | Measure-Object PrivateBytes -Sum).Sum / 1MB, 1)
    [pscustomobject]$row
}
