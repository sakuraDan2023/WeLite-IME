# Generate a portable, offline Windows Sandbox configuration after extraction.
$ErrorActionPreference = 'Stop'
$folder = Join-Path $PSScriptRoot 'payload'
if (!(Test-Path -LiteralPath $folder -PathType Container)) { throw 'Extract the ZIP first.' }
$path = [Security.SecurityElement]::Escape($folder)
[xml]$config = @"
<Configuration>
  <Networking>Disable</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <AudioInput>Disable</AudioInput>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$path</HostFolder>
      <SandboxFolder>C:\Lab</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
</Configuration>
"@
$config.Save((Join-Path $PSScriptRoot 'Offline.wsb'))
