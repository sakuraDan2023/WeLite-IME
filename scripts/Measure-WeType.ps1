param(
    [ValidateRange(1, 86400)][int]$Samples = 6,
    [ValidateRange(1, 3600)][int]$IntervalSeconds = 10
)

$ErrorActionPreference = 'Stop'
for ($i = 0; $i -lt $Samples; $i++) {
    if ($i) { Start-Sleep -Seconds $IntervalSeconds }
    $rows = @(Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -Filter "Name LIKE 'wetype%'" |
        Where-Object Name -Match '^wetype_')
    if (!$rows.Count) { Write-Warning 'No WeType processes found.'; continue }
    $time = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $sample = [ordered]@{ Time = $time; Processes = $rows.Count }
    foreach ($name in 'server','update','renderer','service') {
        $group = @($rows | Where-Object Name -Match "^wetype_$name(#\d+)?$")
        $sample[$name + 'MiB'] = if ($group.Count) {
            [math]::Round(($group | Measure-Object WorkingSetPrivate -Sum).Sum / 1MB, 1)
        }
    }
    $sample['TotalPrivateWSMiB'] = [math]::Round(($rows | Measure-Object WorkingSetPrivate -Sum).Sum / 1MB, 1)
    $sample['TotalCommitMiB'] = [math]::Round(($rows | Measure-Object PrivateBytes -Sum).Sum / 1MB, 1)
    [pscustomobject]$sample
}
