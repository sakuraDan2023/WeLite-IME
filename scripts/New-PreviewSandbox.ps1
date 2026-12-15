# Run in the extracted kit. Only writes the .wsb file. Never starts the VM.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$folder = Join-Path $PSScriptRoot 'Sandbox'
$setup = 'WeTypeSetup_3.0.3.11_3.exe'
$expected = @{
    'WeTypeSetup_3.0.3.11_3.exe' = '7ec49332039ab4c049191b66558f4568d5e33c35d97439ac02a64f1d69ad8f3a'
    'Install-Preview.ps1' = '1a92ee5c451747b890475e12c136ba186369229adff4428543549a4422c3c434'
    'Patch.json' = '66ffcc87bc886441c12acc94314af310e1385406821a5a6a839b868908165ae6'
}
foreach ($p in @($PSScriptRoot,$folder)) {
    $dir = Get-Item -LiteralPath $p -Force
    if (!$dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Extract the kit to a local folder without links.'
    }
}
$contents = @(Get-ChildItem -LiteralPath $folder -Force)
if ($contents.Count -ne $expected.Count) { throw 'Unexpected Sandbox contents' }
foreach ($f in $contents) {
    if ($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        !$expected.ContainsKey($f.Name) -or
        (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash -ne $expected[$f.Name]) {
        throw 'Unexpected file in Sandbox. Please extract a fresh kit.'
    }
}
$signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $folder $setup)
if ($signature.Status -ne 'Valid') { throw 'Original installer signature could not be verified' }
$path = [Security.SecurityElement]::Escape($folder)
$config = @"
<Configuration>
  <Networking>Disable</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <AudioInput>Disable</AudioInput>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$path</HostFolder>
      <SandboxFolder>C:\WeTypeLab</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoLogo -NoProfile -NoExit -ExecutionPolicy RemoteSigned -File C:\WeTypeLab\Install-Preview.ps1 -InstallInSandbox</Command>
  </LogonCommand>
</Configuration>
"@
$null = [xml]$config
$out = Join-Path $PSScriptRoot 'WeType-Lite.wsb'
if (Test-Path -LiteralPath $out) {
    if (((Get-Item -LiteralPath $out -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        [IO.File]::ReadAllText($out) -cne $config) { throw 'Existing .wsb differs. Use a fresh extraction.' }
} else {
    $bytes = [Text.Encoding]::UTF8.GetBytes($config)
    $stream = [IO.File]::Open($out,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
}
Write-Host ('Verified. Offline configuration saved to ' + $out)
Write-Host 'Open it only on a test PC with Windows Sandbox already enabled. No VM has been started.'
