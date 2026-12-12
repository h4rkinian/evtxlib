# Benchmark the decode paths at varying thread counts.
#
# Output goes to NUL so the figures measure parsing and rendering rather than
# the disk and whatever the antivirus does to a freshly written 38 MB file.
# Best of three, because run-to-run variance can be wide enough to
# invert a comparison if you take a single sample.
param(
    [string]$File = "$PSScriptRoot\..\tests\samples\System.evtx",
    [int[]]$Threads = @(1, 2, 4, 8, 16),
    [int]$Repeats = 3
)

$exe = Join-Path (Split-Path -Parent $PSScriptRoot) 'build\Release\evtxdump.exe'
if (-not (Test-Path $exe)) { throw "not built: $exe" }

$records = 0
& (Join-Path (Split-Path -Parent $PSScriptRoot) 'build\Release\evtxinfo.exe') $File 2>&1 |
    Select-String 'records              :' | ForEach-Object {
        if ($_ -match 'records\s+:\s+(\d+)') { $records = [int]$matches[1] }
    }

Write-Host ("file    : {0}" -f (Split-Path -Leaf $File))
Write-Host ("records : {0:N0}" -f $records)
Write-Host ("cores   : {0}" -f [Environment]::ProcessorCount)
Write-Host ''

$modes = @(
    @{ name = 'parse only';         args = @('-c', '-q') },
    @{ name = 'parse + JSON';       args = @('-q') },
    @{ name = 'parse + XML';        args = @('-q', '-x') },
    @{ name = 'parse + resolve+msg'; args = @('-c', '-q', '--resolve', '--message') }
)

Write-Host ("{0,-22} {1}" -f 'mode', (($Threads | ForEach-Object { "{0,9}" -f "-j $_" }) -join ''))
foreach ($m in $modes) {
    $row = "{0,-22}" -f $m.name
    foreach ($j in $Threads) {
        $best = [double]::MaxValue
        for ($i = 0; $i -lt $Repeats; $i++) {
            $t = Measure-Command {
                & $exe @($m.args) '-j' $j $File > $null 2>&1
            }
            if ($t.TotalSeconds -lt $best) { $best = $t.TotalSeconds }
        }
        $row += "{0,9:N2}" -f $best
    }
    Write-Host $row
}
Write-Host ''
Write-Host 'seconds, best of ' -NoNewline; Write-Host $Repeats
