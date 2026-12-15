# Explicit opt-in. End one verified process once and restore it after the trial.
param([switch]$RunTest, [ValidateRange(10,180)][int]$Seconds = 120)
$requested = $RunTest.IsPresent
. "$PSScriptRoot\Test-WeTypeUpdate.ps1" -RunTest:$false
if (!$requested) { return }
$u = @(Get-WeTypeSessionProcess wetype_update)
$s = @(Get-WeTypeSessionProcess wetype_server)
if ($u.Count -ne 1 -or $s.Count -ne 1 -or $u[0].Path -ne $exe) { throw 'Unexpected processes' }
$clock = [Diagnostics.Stopwatch]::StartNew()
try {
    $u[0].Kill()
    if (!$u[0].WaitForExit(3000)) { throw 'Exit timeout' }
    $next = 0
    do {
        $new = Get-WeTypeSessionProcess wetype_update
        if ($new -or $s[0].HasExited -or $clock.Elapsed.TotalSeconds -ge $next) {
            Write-Host "Elapsed ms: $($clock.ElapsedMilliseconds) Update: $($new.Id) Engine exited: $($s[0].HasExited)"
            Show-WeTypeStatus
            $next += 15
        }
        if ($new -or $s[0].HasExited) { break }
        Start-Sleep -Milliseconds 250
    } while ($clock.Elapsed.TotalSeconds -lt $Seconds)
} finally {
    if (!(Get-WeTypeSessionProcess wetype_update)) {
        Assert-WeTypeBinary
        Write-Host 'Restoring update'
        Start-Process -FilePath $exe -WorkingDirectory $folder -WindowStyle Hidden
    }
    Start-Sleep -Seconds 4
    Show-WeTypeStatus
}
