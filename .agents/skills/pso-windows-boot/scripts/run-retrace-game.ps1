param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$Out,
    [Parameter(Mandatory)][string]$Sdl,
    [ValidateRange(1, 3600)][int]$Seconds = 20
)
$ErrorActionPreference = 'Stop'
$exePath = (Resolve-Path -LiteralPath $Exe).Path
$outPath = (New-Item -ItemType Directory -Path $Out).FullName
$env:GCRECOMP_TRACE = '1'
$env:RUST_BACKTRACE = '1'
$env:RUST_LOG = 'info,gcrecomp_core::runtime=debug,wgpu_core=warn,wgpu_hal=warn'
$env:Path = "$(Split-Path -Parent (Resolve-Path -LiteralPath $Sdl).Path);$env:Path"
$run = Start-Process -FilePath $exePath -WorkingDirectory $outPath -WindowStyle Hidden -PassThru -RedirectStandardOutput "$outPath/stdout.log" -RedirectStandardError "$outPath/stderr.log"
$done = $run.WaitForExit($Seconds * 1000)
if ($done) {
    "Process exited with $($run.ExitCode)."
} else {
    $run.Refresh()
    "Process reached the observation timeout. Window: $($run.MainWindowTitle)"
    $handle = $run.MainWindowHandle
    if ($handle -ne 0) {
        Add-Type -AssemblyName System.Drawing
        if (-not ('GameCapture' -as [type])) { Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class GameCapture {
    [StructLayout(LayoutKind.Sequential)]
    public struct Rect { public int X0, Y0, X1, Y1; }
    [DllImport("user32.dll")]
    public static extern bool GetClientRect(IntPtr window, out Rect rect);
    [DllImport("user32.dll")]
    public static extern bool PrintWindow(IntPtr window, IntPtr target, uint flags);
}
'@
        }
        $rect = [GameCapture+Rect]::new()
        if ([GameCapture]::GetClientRect($handle, [ref]$rect) -and $rect.X1 -gt 0 -and $rect.Y1 -gt 0) {
            $bitmap = [Drawing.Bitmap]::new($rect.X1, $rect.Y1)
            $graphics = [Drawing.Graphics]::FromImage($bitmap)
            $hdc = $graphics.GetHdc()
            try { $captured = [GameCapture]::PrintWindow($handle, $hdc, 3) }
            finally { $graphics.ReleaseHdc($hdc); $graphics.Dispose() }
            if ($captured) { $bitmap.Save("$outPath/window.png", [Drawing.Imaging.ImageFormat]::Png) }
            $bitmap.Dispose()
        }
    }
    if (-not $run.HasExited) { Stop-Process -Id $run.Id }
    $run.WaitForExit()
}
Get-Content -LiteralPath "$outPath/stderr.log" -Encoding UTF8 -Tail 25
if ($done -and $run.ExitCode -ne 0) { exit $run.ExitCode }
