# Run in a normal desktop PowerShell. Elevate only the fixed TSF metadata helper.
[CmdletBinding()]
param([switch]$RegistrationOnly,[switch]$UserCom)
$ErrorActionPreference='Stop'
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Start this test in an ordinary PowerShell window.'}
$tool=Join-Path $PSScriptRoot '..\dist\WeLiteSwitch.exe'
$pad=Join-Path $PSScriptRoot '..\dist\WeLitePad.exe'
$sha='B97BFBF6423AAAFA5A827CBE1BFD82B8605FE5CC993A1A3094926712DDB417E7'
$comTool=Join-Path $PSScriptRoot '..\dist\WeLiteTrialCom.exe'
if($UserCom){
    if($RegistrationOnly){throw 'Select only one test mode'}
    if((Get-FileHash -LiteralPath $comTool).Hash -ne '5E1802521CE6C81F3C5750477DF4169814D64D1C87AF41BA11177F1D846DF16C'){
        throw 'Unknown COM guard'
    }
}
$cls='{445C3C7A-FD1F-51DF-9935-55872FA0FBA0}'
$profile='{EBE9B42B-1356-5CB4-8700-5E75E8F80CA4}'
$target="0804:$cls$profile"
if((Get-FileHash -LiteralPath $tool).Hash -ne $sha){throw 'Unknown switch helper'}
function Get-WeLiteInstalledTips {
    $items=Get-WinUserLanguageList
    foreach($lang in $items){foreach($tip in $lang.InputMethodTips){$tip}}
}
function Assert-WeLiteClean {
    foreach($base in 'HKLM:\SOFTWARE','HKCU:\SOFTWARE','HKLM:\SOFTWARE\Wow6432Node','HKCU:\SOFTWARE\Wow6432Node'){
        foreach($key in 'Microsoft\CTF\TIP','Classes\CLSID'){
            if(Test-Path -LiteralPath "$base\$key\$cls"){throw "Existing test entry in $base\$key"}
        }
    }
}
function New-WeLiteEvent([string]$Label) {
    $fresh=$false
    $obj=[Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,"Local\WeLite.Switch.445C3C7A.$Label",[ref]$fresh)
    if(!$fresh){$obj.Dispose();throw 'Switch test already active'}
    return $obj
}
function Get-WeLiteDefault {
    (Get-WinDefaultInputMethodOverride).InputMethodTip
}
function Test-WeLiteTips([string[]]$Expected) {
    for($i=0;$i -lt 20;$i++){
        $current=@(Get-WeLiteInstalledTips)
        if(($current -join '|') -eq ($Expected -join '|')){return $true}
        Start-Sleep -Milliseconds 150
    }
    return $false
}
$before=@(Get-WeLiteInstalledTips)
$default=Get-WeLiteDefault
if(!$before.Count -or $before -contains $target -or $default -eq $target){throw 'Unexpected baseline'}
Assert-WeLiteClean
if(!$RegistrationOnly){
    & (Join-Path $PSScriptRoot 'Start-WeLite.cmd') --tsf-check
    if($LASTEXITCODE){throw 'Offline kit integrity check failed'}
}
$ready=New-WeLiteEvent Ready
$done=New-WeLiteEvent Finish
$listed=New-WeLiteEvent Enabled
$bound=New-WeLiteEvent Bound
$unbind=New-WeLiteEvent Unbind
$comGuard=$null
$guard=$null
$check=0
try{
    $guard=Start-Process -FilePath $tool -Verb RunAs -ArgumentList '--guard' -WindowStyle Hidden -WorkingDirectory $env:SystemRoot -PassThru
    for($i=0;$i -lt 120 -and !$guard.HasExited -and !$ready.WaitOne(100);$i++){}
    if(!$ready.WaitOne(0) -or $guard.HasExited){throw "Profile helper did not register ($($guard.ExitCode))"}
    & $tool --read
    if(!$RegistrationOnly){
        if($UserCom){
            $comGuard=Start-Process -FilePath $comTool -WindowStyle Hidden -WorkingDirectory $env:SystemRoot -PassThru
            for($i=0;$i -lt 50 -and !$comGuard.HasExited -and !$bound.WaitOne(100);$i++){}
            if(!$bound.WaitOne(0) -or $comGuard.HasExited){throw "Trial COM unavailable ($($comGuard.ExitCode))"}
        }
        & $tool --enable
        if($LASTEXITCODE){throw "Profile enable error $LASTEXITCODE"}
        for($i=0;$i -lt 20;$i++){
            $current=@(Get-WeLiteInstalledTips)
            if($current -contains $target){break}
            Start-Sleep -Milliseconds 150
        }
        $preserved=(@($current|Where-Object {$_ -ne $target}) -join '|') -eq ($before -join '|')
        "system list includes trial=$($current -contains $target) originals preserved=$preserved"
        & $tool --read
        if(!$preserved -or (Get-WeLiteDefault) -ne $default){throw 'Unexpected change in input preferences'}
        if($current -notcontains $target){throw 'Windows did not list the temporary keyboard'}
        'In the trial editor, press Win + Space and select WeLite. Fixed keys will run automatically.'
        # No ActivateProfile or keyboard layout selection by the test. The
        # external selection must precede all ten key events.
        $output=@(& $pad --switch)
        $check=$LASTEXITCODE
        $output
        if(!$check -and ($output -notcontains 'pad foreground confirmed external_selection=1' -or
            $output -notcontains 'pad service=1 sink=1 keyboard=1 focus=1' -or
            $output -notcontains 'pad fixed sequence events=10 commits=2 readback=1' -or
            $output -notcontains 'pad sink visits=20' -or
            $output -notcontains 'pad restored layout=1' -or
            $output -notcontains 'Disposable profile removed')){
            $check=40
        }
    }
}finally{
    try{
        if($listed.WaitOne(0)){
            & $tool --remove
            if($LASTEXITCODE){Write-Warning "Unlist failed ($LASTEXITCODE). Guard will retry."}
        }
    }finally{
        [void]$unbind.Set()
        if($null -ne $comGuard -and $comGuard.WaitForExit(5000)){
            "user COM rollback code=$($comGuard.ExitCode)"
        }
        [void]$done.Set()
        if($null -ne $guard){
            if(!$guard.WaitForExit(15000)){throw 'Registration helper did not exit'}
            "rollback code=$($guard.ExitCode)"
        }
        $listed.Dispose()
        $bound.Dispose()
        $unbind.Dispose()
        $ready.Dispose()
        $done.Dispose()
    }
    if(!(Test-WeLiteTips $before) -or (Get-WeLiteDefault) -ne $default){throw 'Input method baseline differs after rollback'}
    & $tool --read
    Assert-WeLiteClean
    'Baseline restored. No test profile or COM registration remains.'
    if($null -ne $guard -and $guard.ExitCode){throw "Guard error $($guard.ExitCode)"}
    if($null -ne $comGuard -and (!$comGuard.HasExited -or $comGuard.ExitCode)){throw 'User COM guard error'}
}
if($check){throw "Keyboard activation not verified ($check)"}
if(!$RegistrationOnly){'External selection, TSF dispatch, candidate commit and rollback verified.'}
