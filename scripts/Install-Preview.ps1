# Windows PowerShell 5.1. With no arguments this script only verifies the kit.
[CmdletBinding(DefaultParameterSetName='Check')]
param(
    [Parameter(ParameterSetName='Guest',Mandatory=$true)][switch] $InstallInSandbox,
    [Parameter(ParameterSetName='Offline',Mandatory=$true)][string] $CheckExtractedRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$recipePath = Join-Path $PSScriptRoot 'Patch.json'
$setup = Join-Path $PSScriptRoot 'WeTypeSetup_3.0.3.11_3.exe'
$recipeHash = '66ffcc87bc886441c12acc94314af310e1385406821a5a6a839b868908165ae6'
$vendorHash = '7ec49332039ab4c049191b66558f4568d5e33c35d97439ac02a64f1d69ad8f3a'

function Test-PreviewFileHash([string]$Path, [string]$Expected) {
    $file = Get-Item -LiteralPath $Path
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne $Expected) {
        throw ('File identity check failed for ' + $file.Name)
    }
}

function Get-PreviewDigest([byte[]]$Data) {
    $provider = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($provider.ComputeHash($Data)).Replace('-','') }
    finally { $provider.Dispose() }
}

function Get-PreviewTarget([string]$RootPath, [string]$Relative) {
    if ($Relative -notmatch '^3\.0\.3\.11/[A-Za-z0-9._/-]+$' -or $Relative.Contains('..')) {
        throw 'Invalid vendor relative name'
    }
    $base = [IO.Path]::GetFullPath($RootPath).TrimEnd('\') + '\'
    $target = [IO.Path]::GetFullPath((Join-Path $base $Relative))
    if (!$target.StartsWith($base,[StringComparison]::OrdinalIgnoreCase)) { throw 'Invalid target' }
    $folder = [IO.Path]::GetDirectoryName($target)
    while ($folder -and $folder.Length -ge ($base.Length - 1)) {
        if ([IO.Directory]::Exists($folder) -and
            ([IO.File]::GetAttributes($folder) -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected link in the installation path'
        }
        $folder = [IO.Path]::GetDirectoryName($folder)
    }
    return $target
}

function New-PreviewImages([string]$RootPath, [string]$Stage) {
    # Never enumerate installed files. Only read fixed versioned program binaries.
    foreach ($entry in $recipe.modules) {
        $path = Get-PreviewTarget $RootPath $entry.path
        Test-PreviewFileHash $path $entry.before
        [byte[]]$bytes = [IO.File]::ReadAllBytes($path)
        if ((Get-PreviewDigest $bytes) -ne $entry.before) { throw 'Source changed' }
        if ($entry.length -ge $bytes.Length -or $entry.length -le 0) { throw 'Invalid image length' }
        [byte[]]$result = New-Object byte[] $entry.length
        [Array]::Copy($bytes,$result,$result.Length)
        foreach ($fix in $entry.edits) {
            if ($fix.hex.Length % 2 -or $fix.offset -lt 0 -or
                $fix.offset + $fix.hex.Length / 2 -gt $result.Length) { throw 'Invalid patch range' }
            for ($n = 0; $n -lt $fix.hex.Length; $n += 2) {
                $result[$fix.offset + [int]($n/2)] = [Convert]::ToByte($fix.hex.Substring($n,2),16)
            }
        }
        if ((Get-PreviewDigest $result) -ne $entry.after) { throw 'Preview image did not reproduce' }
        if ($Stage) {
            $out = Join-Path $Stage ([IO.Path]::GetFileName($path))
            [IO.File]::WriteAllBytes($out,$result)
            Test-PreviewFileHash $out $entry.after
        }
        Write-Host ('Verified ' + [IO.Path]::GetFileName($path))
    }
    foreach ($entry in $recipe.omit) {
        $path = Get-PreviewTarget $RootPath $entry.path
        if ([IO.File]::Exists($path)) { Test-PreviewFileHash $path $entry.before }
    }
}

Test-PreviewFileHash $recipePath $recipeHash
$recipe = Get-Content -Raw -LiteralPath $recipePath -Encoding UTF8 | ConvertFrom-Json
if ($recipe.version -ne '3.0.3.11' -or $recipe.setup -ne $vendorHash -or
    $recipe.modules.Count -ne 6 -or $recipe.omit.Count -ne 12) { throw 'Unexpected kit version' }
if ($PSCmdlet.ParameterSetName -eq 'Offline') {
    New-PreviewImages (Get-Item -LiteralPath $CheckExtractedRoot).FullName ''
    Write-Host 'Read-only rebuild completed. No files written.'
    return
}
Test-PreviewFileHash $setup $vendorHash
if (!$InstallInSandbox) {
    Write-Host 'Kit verified. Installation is available only in a new disposable Windows Sandbox.'
    return
}

# Deny deployment on the host, in an existing installation or in a non-sandbox desktop.
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if ($env:USERNAME -ne 'WDAGUtilityAccount' -or $identity.Name.Split('\')[-1] -ne 'WDAGUtilityAccount' -or
    $PSScriptRoot -ne 'C:\WeTypeLab' -or ![Environment]::Is64BitProcess -or
    $env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or
    !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Only an elevated disposable x64 Windows Sandbox may run the setup stage.'
}
$root = 'C:\Program Files\Tencent\WeType'
$app = Join-Path $root '3.0.3.11'
$work = 'C:\WeTypePreviewWork'
foreach ($path in @($root,$work,'C:\Program Files (x86)\Tencent\WeType',
                     'C:\Windows\System32\wetype_tip.dll','C:\Windows\SysWOW64\wetype_tip.dll')) {
    if (Test-Path -LiteralPath $path) { throw 'Use an empty Windows Sandbox. Previous installation detected.' }
}
if (Get-Process -Name 'wetype_*' -ErrorAction SilentlyContinue) { throw 'Not an empty desktop' }
if ([IO.Directory]::Exists('C:\Program Files\Tencent') -and
    ([IO.File]::GetAttributes('C:\Program Files\Tencent') -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Unexpected vendor folder link'
}
$null = New-Item -ItemType Directory -Path $work
$localSetup = Join-Path $work 'WeTypeSetup_3.0.3.11_3.exe'
Copy-Item -LiteralPath $setup -Destination $localSetup
Test-PreviewFileHash $localSetup $vendorHash
Write-Host 'Install to the default path in this guest. Finish setup and close its window. Do not bind a device.'
$installer = Start-Process -FilePath $localSetup -WorkingDirectory $work -PassThru
$installer.WaitForExit()
if ($installer.ExitCode -ne 0) { throw 'Original setup did not complete successfully' }
if (!(Test-Path -LiteralPath $app -PathType Container)) { throw 'No fresh installation at the expected location' }
$stage = Join-Path $work 'Stage'
$backup = Join-Path $work 'Original'
$null = New-Item -ItemType Directory -Path $stage,$backup
New-PreviewImages $root $stage
# Limit process handling to new guest workers whose full path and original digest match.
foreach ($item in $recipe.modules) {
    if (!$item.path.EndsWith('.exe')) { continue }
    $expected = Get-PreviewTarget $root $item.path
    $name = [IO.Path]::GetFileNameWithoutExtension($expected)
    foreach ($proc in @(Get-Process -Name $name -ErrorAction SilentlyContinue)) {
        if ($proc.Path -ne $expected) { throw 'Unexpected worker path' }
        Test-PreviewFileHash $expected $item.before
        if (!$proc.HasExited) { Stop-Process -InputObject $proc -ErrorAction Stop }
        if (!$proc.WaitForExit(5000)) { throw 'Worker still busy' }
    }
}
$undo = New-Object System.Collections.Stack
try {
    foreach ($item in $recipe.modules) {
        $path = Get-PreviewTarget $root $item.path
        Test-PreviewFileHash $path $item.before
        $name = [IO.Path]::GetFileName($path)
        $save = Join-Path $backup $name
        [IO.File]::Replace((Join-Path $stage $name),$path,$save)
        $undo.Push(@{Original=$save; Target=$path; WasRemoved=$false})
        Test-PreviewFileHash $path $item.after
    }
    foreach ($item in $recipe.omit) {
        $path = Get-PreviewTarget $root $item.path
        if (![IO.File]::Exists($path)) { continue }
        Test-PreviewFileHash $path $item.before
        $save = Join-Path $backup ([IO.Path]::GetFileName($path))
        [IO.File]::Move($path,$save)
        $undo.Push(@{Original=$save; Target=$path; WasRemoved=$true})
    }
    foreach ($item in $recipe.modules) {
        Test-PreviewFileHash (Get-PreviewTarget $root $item.path) $item.after
    }
} catch {
    $reason = $_
    while ($undo.Count) {
        $entry = $undo.Pop()
        try {
            if ($entry.WasRemoved) { [IO.File]::Move($entry.Original,$entry.Target) }
            else { [IO.File]::Replace($entry.Original,$entry.Target,[string]($entry.Original+'.rejected')) }
        } catch { Write-Warning 'Rollback incomplete. Close and discard this disposable sandbox.' }
    }
    throw $reason
}
Write-Host 'Preview files verified. Select WeType in a guest editor and test typing. The guest is offline.'
Write-Host 'If Windows or the vendor refuses the unsigned files, stop testing and discard the guest.'
