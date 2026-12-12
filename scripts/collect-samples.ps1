# Export event logs from this machine into tests/samples for testing.
# Live logs under C:\Windows\System32\winevt\Logs cannot be read without
# elevation, so export a copy instead. Run elevated to include Security.
$ErrorActionPreference = 'Continue'
$dest = Join-Path $PSScriptRoot '..\tests\samples'
New-Item -ItemType Directory -Force -Path $dest | Out-Null

$logs = @(
    'Application', 'System', 'Setup', 'Security',
    'Microsoft-Windows-AppLocker/EXE and DLL',
    'Microsoft-Windows-Windows Defender/Operational',
    'Microsoft-Windows-PowerShell/Operational',
    'Microsoft-Windows-Sysmon/Operational',
    'Microsoft-Windows-TaskScheduler/Operational'
)

foreach ($log in $logs) {
    $name = ($log -replace '[\/ ]', '_') + '.evtx'
    $out  = Join-Path $dest $name
    if (Test-Path $out) { Remove-Item $out -Force }
    & wevtutil epl "$log" "$out" 2>$null
    if (Test-Path $out) {
        $kb = [math]::Round((Get-Item $out).Length / 1KB)
        Write-Host ("  ok    {0,8} KB  {1}" -f $kb, $name)
    } else {
        Write-Host ("  skip            {0}  (absent or access denied)" -f $log)
    }
}
