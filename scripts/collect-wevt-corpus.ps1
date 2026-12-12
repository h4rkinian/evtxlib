# Extract WEVT_TEMPLATE resources from this machine's registered event
# providers, as a fuzzing corpus for the manifest parser.
#
# These are real third-party inputs: every offset and count in them is
# attacker-controlled from the parser's point of view, which is exactly what
# makes them good seeds.
param(
    [string]$Out = "$PSScriptRoot\..\fuzz\corpus\wevt",
    [int]$Max = 150
)

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $Out | Out-Null

Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
public static class WevtDump {
  [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
  public static extern IntPtr LoadLibraryExW(string f, IntPtr h, uint flags);
  [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)]
  public static extern IntPtr FindResourceW(IntPtr h, string name, string type);
  [DllImport("kernel32", SetLastError=true)]
  public static extern IntPtr LoadResource(IntPtr h, IntPtr res);
  [DllImport("kernel32", SetLastError=true)]
  public static extern IntPtr LockResource(IntPtr data);
  [DllImport("kernel32", SetLastError=true)]
  public static extern uint SizeofResource(IntPtr h, IntPtr res);
  [DllImport("kernel32", SetLastError=true)]
  public static extern bool FreeLibrary(IntPtr h);

  public static int Dump(string dll, string outPath) {
    // AS_DATAFILE | AS_IMAGE_RESOURCE: resources only, no code runs.
    IntPtr h = LoadLibraryExW(dll, IntPtr.Zero, 0x00000002 | 0x00000020);
    if (h == IntPtr.Zero) return -1;
    try {
      IntPtr r = FindResourceW(h, "#1", "WEVT_TEMPLATE");
      if (r == IntPtr.Zero) return -2;
      uint n = SizeofResource(h, r);
      IntPtr d = LockResource(LoadResource(h, r));
      if (d == IntPtr.Zero || n == 0) return -3;
      byte[] buf = new byte[n];
      Marshal.Copy(d, buf, 0, (int)n);
      File.WriteAllBytes(outPath, buf);
      return (int)n;
    } finally { FreeLibrary(h); }
  }
}
"@

$seen = @{}
$written = 0

Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Publishers' -ErrorAction SilentlyContinue |
  ForEach-Object {
    if ($written -ge $Max) { return }
    $props = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    if ($null -eq $props) { return }

    $file = $props.ResourceFileName
    if ([string]::IsNullOrWhiteSpace($file)) { $file = $props.MessageFileName }
    if ([string]::IsNullOrWhiteSpace($file)) { return }
    $file = [Environment]::ExpandEnvironmentVariables($file)
    if (-not (Test-Path $file)) { return }
    if ($seen.ContainsKey($file)) { return }
    $seen[$file] = $true

    $stem = ([IO.Path]::GetFileNameWithoutExtension($file)) -replace '[^A-Za-z0-9_]', '_'
    $target = Join-Path $Out "$stem.wevt"
    if (Test-Path $target) { return }

    $n = [WevtDump]::Dump($file, $target)
    if ($n -gt 0) { $written++ } elseif (Test-Path $target) { Remove-Item $target -Force }
  }

$total = (Get-ChildItem $Out -Filter '*.wevt' -ErrorAction SilentlyContinue | Measure-Object)
Write-Host "extracted $written new; corpus now $($total.Count) manifests in $Out"
