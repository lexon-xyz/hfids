# Rebuilds the large recordings in data\pcaps after a git clone.
# GitHub refuses files over 100 MB, so they are stored compressed (.gz),
# and bigFlows is also split into parts (.gz.part1, .part2, ...).
# Runs from START-HFIDS.bat; does nothing when the .pcap files already exist.
$ErrorActionPreference = 'Stop'
$dir = Join-Path $PSScriptRoot '..\data\pcaps'

function Expand-Recording([string]$name) {
    $pcap  = Join-Path $dir $name
    if (Test-Path $pcap) { return }
    $gz    = Join-Path $dir "$name.gz"
    $parts = @(Get-ChildItem $dir -Filter "$name.gz.part*" -ErrorAction SilentlyContinue |
               Sort-Object { [int]($_.Name -replace '.*\.part', '') })
    if (-not (Test-Path $gz) -and $parts.Count -eq 0) { return }

    Write-Host "Unpacking $name (first start only)..."
    $tmp = "$pcap.tmp"
    if (Test-Path $gz) {
        $in = [IO.File]::OpenRead($gz)
        $streams = @($in)
    } else {
        $joined = New-Object IO.MemoryStream
        foreach ($p in $parts) { $s = [IO.File]::OpenRead($p.FullName); $s.CopyTo($joined); $s.Dispose() }
        $joined.Position = 0
        $in = $joined
        $streams = @($joined)
    }
    try {
        $gzs = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress)
        $out = [IO.File]::Create($tmp)
        $gzs.CopyTo($out)
        $out.Dispose(); $gzs.Dispose()
    } finally {
        foreach ($s in $streams) { $s.Dispose() }
    }
    Move-Item $tmp $pcap
}

Expand-Recording 'largeFiles.pcap'
Expand-Recording 'bigFlows.pcap'
