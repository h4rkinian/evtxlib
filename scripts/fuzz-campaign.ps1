# Longer fuzzing run across every target, one target at a time.
#
#   .\scripts\fuzz-campaign.ps1 -Seconds 900 -Jobs 2
#   .\scripts\fuzz-campaign.ps1 -Targets carve,pe -Seconds 600
#
# Each AddressSanitizer worker settles around 500 MB and may grow to the
# -rss_limit below before libFuzzer stops it, so size -Jobs to the machine:
# on 16 GB, two workers leave room for everything else.
param([int]$Seconds = 600, [int]$Jobs = 2,
      [string[]]$Targets = @('chunk', 'file', 'wevt', 'carve', 'integrity', 'evt', 'pe', 'registry'))

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$findings = Join-Path $root 'fuzz\findings'
$logs = Join-Path $root 'fuzz\logs'
New-Item -ItemType Directory -Force -Path $findings, $logs | Out-Null

$env:ASAN_OPTIONS = 'print_stacktrace=1:detect_leaks=0'
Push-Location $logs

# max_len has to differ per target. A chunk is 64 KiB, but a whole-file input
# needs the 4 KiB header plus at least one chunk -- 69632 bytes -- before it
# can carry a single record. Capping the file target at 65536 would truncate
# every seed below that and confine it to the truncated-file paths.
$maxLen = @{ chunk = 65536; file = 139264; wevt = 262144; carve = 196608; integrity = 139264
            evt = 65536; pe = 262144; registry = 131072 }

foreach ($t in $Targets) {
    $exe = Join-Path $root "build-fuzz\Release\fuzz_$t.exe"
    $corpus = Join-Path $root "fuzz\corpus\$t"
    if (-not (Test-Path $exe)) { Write-Host "skip $t (not built)"; continue }

    Write-Host "=== fuzz_$t : ${Seconds}s, $Jobs workers, max_len=$($maxLen[$t]) ==="
    & $exe $corpus `
        "-max_total_time=$Seconds" "-max_len=$($maxLen[$t])" "-rss_limit_mb=2048" `
        "-timeout=25" "-artifact_prefix=$findings\" "-print_final_stats=1" `
        "-jobs=$Jobs" "-workers=$Jobs" 2>&1 | Select-String 'Done|stat::|ERROR|crash|oom|timeout|SUMMARY'
}

Pop-Location

$crashes = @(Get-ChildItem $findings -File -ErrorAction SilentlyContinue |
             Where-Object { $_.Name -match '^(crash|oom|timeout|leak)-' })
Write-Host ''
Write-Host "artifacts in $findings : $($crashes.Count)"
foreach ($c in $crashes) { Write-Host "  $($c.Name)  $($c.Length) bytes" }
