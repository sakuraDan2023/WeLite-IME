# Run from an ordinary Windows PowerShell or pwsh session. Only the small metadata
# helper asks for elevation. The activation and COM tests remain in the AppContainer.
$ErrorActionPreference='Stop'
$tool=Join-Path $PSScriptRoot '..\dist\WeLiteCategory.exe'
$trial=Join-Path $PSScriptRoot '..\dist\WeLiteValidation.exe'
$path='HKLM:\SOFTWARE\Microsoft\CTF\TIP\{445C3C7A-FD1F-51DF-9935-55872FA0FBA0}'
$member=Join-Path $path 'Category\Category\{34745C63-B2F0-4784-8B67-5E12C8701A31}\{445C3C7A-FD1F-51DF-9935-55872FA0FBA0}'
if((Get-FileHash -LiteralPath $tool).Hash -ne '22AA2C76A729D92CFA321FA57A31EF66DBDB62B47AD20FB9D311DF286F67B222'){throw 'category helper mismatch'}
if((Get-FileHash -LiteralPath $trial).Hash -ne '8A978CA535A9AADCCF02BBD18B380999C16123100F81FD4979DDC9E4741A7D64'){throw 'validation helper mismatch'}
if(Test-Path -LiteralPath $path){throw 'This class already exists. Nothing changed.'}
function Get-WeLiteLanguageSnapshot {
    $items=@(Get-WinUserLanguageList | ForEach-Object {$_.InputMethodTips})
    $override=(Get-WinDefaultInputMethodOverride).InputMethodTip
    return (@($override)+$items) -join '|'
}
$before=Get-WeLiteLanguageSnapshot
$created=$false
$stop=[Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,'Local\WeLite.TempCategory.445c3c7a.Exit',[ref]$created)
if(-not $created){$stop.Dispose();throw 'A category test is already running.'}
$helper=$null
try{
    $helper=Start-Process -FilePath $tool -ArgumentList '--test' -Verb RunAs -WindowStyle Hidden -WorkingDirectory $env:SystemRoot -PassThru
    for($i=0;$i -lt 100 -and !$helper.HasExited -and !(Test-Path -LiteralPath $member);$i++){Start-Sleep -Milliseconds 100}
    if(!(Test-Path -LiteralPath $member)){throw "Category unavailable. Helper code $($helper.ExitCode)"}
    'Temporary keyboard category registered'
    & $trial --temporary
    $code=$LASTEXITCODE
}finally{
    [void]$stop.Set()
    if($null -ne $helper){[void]$helper.WaitForExit(48000); "category cleanup code $($helper.ExitCode)"}
    $stop.Dispose()
    if(Test-Path -LiteralPath $path){throw 'Test category remains. Run the fixed helper with --undo as administrator.'}
    if((Get-WeLiteLanguageSnapshot) -ne $before){throw 'Language settings differ after the trial.'}
    'No test category remains. The default and installed input method list match the baseline.'
}
if($code){throw "Local TSF profile check returned $code"}
