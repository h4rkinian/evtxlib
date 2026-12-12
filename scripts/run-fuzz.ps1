# Run a libFuzzer target.
#
#   .\scripts\run-fuzz.ps1 chunk -Seconds 120
#   .\scripts\run-fuzz.ps1 file  -Seconds 600 -Jobs 4
#
# The ASan runtime is staged next to the executable by the build, so nothing
# needs to be on PATH here.
param(
    [Parameter(Mandatory = $true)][ValidateSet('chunk', 'file', 'wevt', 'carve', 'integrity', 'evt', 'pe', 'registry')][string]$Target,
    [int]$Seconds = 60,
    [int]$Jobs = 0,
    [int]$MaxLen = 0,
    [string[]]$Extra = @()
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "build-fuzz\Release\fuzz_$Target.exe"
if (-not (Test-Path $exe)) {
    throw "not built: $exe`nConfigure with -DEVTXLIB_FUZZ=ON and build build-fuzz first."
}

$corpus   = Join-Path $root "fuzz\corpus\$Target"
$findings = Join-Path $root 'fuzz\findings'
New-Item -ItemType Directory -Force -Path $corpus, $findings | Out-Null
if (-not (Get-ChildItem $corpus -File -ErrorAction SilentlyContinue)) {
    Write-Host 'corpus is empty; generating seeds'
    python (Join-Path $PSScriptRoot 'make_fuzz_corpus.py')
}

# A whole-file input needs the 4 KiB header plus a 64 KiB chunk before it can
# carry a record, so the two targets want different ceilings. Capping the file
# target at 65536 would truncate every seed below that and confine it to the
# truncated-file paths.
if ($MaxLen -le 0) {
    $MaxLen = switch ($Target) {
        'file' { 139264 } 'integrity' { 139264 } 'carve' { 196608 }
        'wevt' { 262144 } 'pe' { 262144 } 'registry' { 131072 } default { 65536 } }
}

$env:ASAN_OPTIONS = 'print_stacktrace=1:detect_leaks=0'

$flags = @(
    $corpus,
    "-max_total_time=$Seconds",
    "-max_len=$MaxLen",
    '-rss_limit_mb=2048',  # per worker: size -Jobs to the machine's memory
    '-timeout=25',
    "-artifact_prefix=$findings\",
    '-print_final_stats=1'
)
if ($Jobs -gt 0) { $flags += @("-jobs=$Jobs", "-workers=$Jobs") }
$flags += $Extra

Write-Host "target : $exe"
Write-Host "corpus : $corpus ($((Get-ChildItem $corpus -File | Measure-Object).Count) seeds)"
Write-Host ''

# libFuzzer writes one fuzz-N.log per -jobs worker into the *current*
# directory. Run from fuzz/logs so those never land in the project root.
# One directory per target, so targets running side by side keep their logs.
$logs = Join-Path $root "fuzz\logs\$Target"
New-Item -ItemType Directory -Force -Path $logs | Out-Null
Push-Location $logs
try {
    & $exe @flags
    $rc = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $rc
