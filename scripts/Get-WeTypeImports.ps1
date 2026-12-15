# Read PE import directories without loading any vendor code.
param([string]$Root = "$env:ProgramFiles\Tencent\WeType")
$ErrorActionPreference = 'Stop'
function Get-WeTypeImport($File) {
    $b = [IO.File]::ReadAllBytes($File.FullName)
    $pe = [BitConverter]::ToInt32($b,60)
    if ([BitConverter]::ToUInt32($b,$pe) -ne 17744) { throw "Invalid PE: $File" }
    $opt = $pe + 24
    $dir = $opt + $(if ([BitConverter]::ToUInt16($b,$opt) -eq 523) {112} else {96})
    $section = $opt + [BitConverter]::ToUInt16($b,($pe+20))
    $sections = for ($i=0; $i -lt [BitConverter]::ToUInt16($b,($pe+6)); $i++) {
        $p = $section + 40*$i
        @{ start=[BitConverter]::ToUInt32($b,($p+12)); size=[BitConverter]::ToUInt32($b,($p+16)); raw=[BitConverter]::ToUInt32($b,($p+20)) }
    }
    function Convert-WeTypeRva($rva) {
        foreach ($s in $sections) {
            if ($rva -ge $s.start -and $rva -lt ($s.start + $s.size)) { return ($rva - $s.start + $s.raw) }
        }
        throw "Unmapped RVA in $File"
    }
    foreach ($index in 1,13) {
        $rva = [BitConverter]::ToUInt32($b,($dir+8*$index))
        if (!$rva) { continue }
        $pos = Convert-WeTypeRva $rva
        $step,$offset,$kind = if ($index -eq 1) { 20,12,'Direct' } else { 32,4,'Delay' }
        while ($nameRva = [BitConverter]::ToUInt32($b,($pos+$offset))) {
            $start = Convert-WeTypeRva $nameRva
            $end = [Array]::IndexOf($b,[byte]0,[int]$start)
            $name = [Text.Encoding]::ASCII.GetString($b,$start,($end-$start))
            if ($local -contains $name) {
                [pscustomobject]@{ File=$File.FullName.Substring($Root.Length); Kind=$kind; Import=$name }
            }
            $pos += $step
        }
    }
}
$files = Get-ChildItem -LiteralPath $Root -File -Recurse | Where-Object Extension -In '.exe','.dll'
$local = $files.Name
foreach ($file in $files) { Get-WeTypeImport $file }
