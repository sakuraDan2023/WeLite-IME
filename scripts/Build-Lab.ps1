$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$folder = Join-Path $root 'dist'
$name = 'WeTypeSetup_3.0.3.11_3.exe'
$setup = Join-Path $folder $name
$sha = '7EC49332039AB4C049191B66558F4568D5E33C35D97439AC02A64F1D69AD8F3A'
if ((Get-FileHash -LiteralPath $setup).Hash -ne $sha) { throw 'Unexpected installer hash' }
if ((Get-AuthenticodeSignature -LiteralPath $setup).Status -ne 'Valid') { throw 'Invalid installer signature' }
$files = 'Test-WeTypeUpdate.ps1','Get-WeTypeImports.ps1','Get-WeTypeMaps.ps1','Measure-WeType.ps1','README.md','Analysis.md'
$paths = @($files | ForEach-Object {
    if ($_ -like '*.md') { Join-Path "$root\audit" $_ } else { Join-Path $PSScriptRoot $_ }
})
$paths += $setup
$approved = (Get-Content -LiteralPath "$root\manifests\approved-files.json" -Raw | ConvertFrom-Json).lab
if (@($approved.PSObject.Properties).Count -ne $paths.Count) { throw 'Unexpected lab file list' }
foreach ($file in $paths) {
    $item = Get-Item -LiteralPath $file
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint -or
        (Get-FileHash -LiteralPath $file).Hash -ne $approved.($item.Name)) {
        throw "Unapproved lab file: $($item.Name)"
    }
}
$temp = Join-Path $folder ("lab-" + [guid]::NewGuid().ToString() + ".zip")
try {
    Compress-Archive -LiteralPath $paths -DestinationPath $temp -CompressionLevel NoCompression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($temp)
    try {
        $seen = @{}
        foreach ($entry in $zip.Entries) {
            $key = $entry.FullName
            if ($seen.ContainsKey($key)) { throw "Duplicate entry: $key" }
            $seen[$key] = $true
            $stream = $entry.Open()
            try {
                if ((Get-FileHash -InputStream $stream).Hash -ne $approved.$key) { throw "Invalid entry: $key" }
            } finally { $stream.Dispose() }
        }
        if ($seen.Count -ne $paths.Count) { throw 'Incomplete archive' }
    } finally { $zip.Dispose() }
    Move-Item -LiteralPath $temp -Destination "$folder\WeType-Lab-3.0.3.11.zip" -Force
} finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp }
}
