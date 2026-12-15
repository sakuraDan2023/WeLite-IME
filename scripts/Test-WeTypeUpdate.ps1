# One-shot, current-session experiment. Never suppress automatic relaunch.
[CmdletBinding()]
param([switch]$RunTest)
$ErrorActionPreference = 'Stop'
$folder = Join-Path $env:ProgramFiles 'Tencent\WeType\3.0.3.11'
$exe = Join-Path $folder 'wetype_update.exe'
$session = (Get-Process -Id $PID).SessionId
function Get-WeTypeSessionProcess([string]$Name) {
    Get-Process -Name $Name -ErrorAction SilentlyContinue | Where-Object SessionId -eq $session
}
function Assert-WeTypeBinary {
    if ((Get-FileHash -LiteralPath $exe).Hash -ne 'CA6A28AD11F1918F72E4EAF2E2B8224A3F55686A08BAD6962C6206D31A51210A' -or
        (Get-AuthenticodeSignature -LiteralPath $exe).Status -ne 'Valid') {
        throw 'Unexpected update binary or signature. Test cancelled.'
    }
}
function Show-WeTypeStatus {
    Get-WeTypeSessionProcess 'wetype_*' | Select-Object Name,Id,StartTime | Format-Table | Out-Host
    & "$PSScriptRoot\Measure-WeType.ps1" -Samples 1 | Format-List | Out-Host
}
Assert-WeTypeBinary
Show-WeTypeStatus
if (!$RunTest) { return }
$target = @(Get-WeTypeSessionProcess wetype_update)
$engine = @(Get-WeTypeSessionProcess wetype_server)
if ($target.Count -ne 1 -or $engine.Count -ne 1 -or $target[0].Path -ne $exe) {
    throw 'Expected one known update process and one engine in this session.'
}
$expected = [string][char]0x4F60 + [char]0x597D
function Test-WeTypePhrase {
    $value = Read-Host 'Using WeType, type nihao and choose the Chinese greeting, then press Enter'
    return ($value -ceq $expected)
}
if (!(Test-WeTypePhrase)) { throw 'Baseline failed. Nothing changed.' }
if ((Read-Host 'Save work and finish transfers. Type STOP to end update once. Input may be interrupted') -cne 'STOP') { return }
Assert-WeTypeBinary
if ($target[0].HasExited -or $engine[0].HasExited) { throw 'Process changed. Retry.' }
$stopped = $false
try {
    $target[0].Kill()
    $stopped = $true
    if (!$target[0].WaitForExit(5000)) { throw 'Update did not exit.' }
    Start-Sleep -Seconds 3
    Show-WeTypeStatus
    if ((Get-WeTypeSessionProcess wetype_update) -or $engine[0].HasExited) {
        Write-Warning 'Update returned or engine exited. Cannot confirm independent typing.'
        return
    }
    $passed = Test-WeTypePhrase
    $returned = [bool](Get-WeTypeSessionProcess wetype_update)
    Write-Host "Phrase matched: $passed. Update present: $returned. Original engine exited: $($engine[0].HasExited)."
    Show-WeTypeStatus
} finally {
    if ($stopped -and !(Get-WeTypeSessionProcess wetype_update)) {
        Assert-WeTypeBinary
        Start-Process -FilePath $exe -WorkingDirectory $folder -WindowStyle Hidden
        Start-Sleep -Seconds 4
    }
    Show-WeTypeStatus
    if (!(Get-WeTypeSessionProcess wetype_update) -or !(Get-WeTypeSessionProcess wetype_server)) {
        Write-Warning 'Recovery incomplete. Save work and sign out and back in.'
    } else {
        Write-Host "Recovery phrase matched: $(Test-WeTypePhrase)"
    }
}
