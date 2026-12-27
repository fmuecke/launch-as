# SPDX-FileCopyrightText: 2026 Florian Mücke
# SPDX-License-Identifier: GPL-3.0-only
# Project: https://github.com/fmuecke/launch-as

# Guest-only: runs as the signed-in desktop owner before the synthetic-caller fixture.
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $BinaryDirectory,
    [Parameter(Mandatory)] [string] $ReportRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$account = 'LaunchAsThemeTest'
$admin = Join-Path $BinaryDirectory 'launch-as-admin.exe'
$launcher = Join-Path $BinaryDirectory 'launch-as.exe'
$probe = Join-Path $BinaryDirectory 'LauncherInteractiveTargetProbe.exe'
$reportPath = Join-Path $ReportRoot 'shared-sid-appearance-target.txt'
$finishPath = "$reportPath.finish"
$resultPath = Join-Path $ReportRoot 'shared-sid-appearance-result.txt'
$imagePath = Join-Path $ReportRoot 'shared-sid-appearance.png'
$stdoutPath = Join-Path $ReportRoot 'shared-sid-appearance.stdout.txt'
$stderrPath = Join-Path $ReportRoot 'shared-sid-appearance.stderr.txt'
$exitCodePath = Join-Path $ReportRoot 'shared-sid-appearance.exit-code.txt'
$wrapperPath = Join-Path $ReportRoot 'shared-sid-appearance.cmd'
$logPath = Join-Path $ReportRoot 'shared-sid-appearance.log'
$windowTitle = 'launch-as shared SID appearance ' + [guid]::NewGuid().ToString('N')
$callerLogonSid = (& whoami /logonid | Select-Object -Last 1).Trim()
$callerEventName = 'Local\launch-as-appearance-' + [guid]::NewGuid().ToString('N')
$callerEvent = [Threading.EventWaitHandle]::new(
    $false, [Threading.EventResetMode]::ManualReset, $callerEventName)
$callerProcess = $null
$callerProcessReadyPath = Join-Path $ReportRoot ('caller-process-' + [guid]::NewGuid().ToString('N') + '.txt')
$process = $null
$installed = $false
$created = $false
Start-Transcript -Path $logPath -Force | Out-Null

try {
    if (Get-Service -Name 'launch-as-broker' -ErrorAction SilentlyContinue) {
        throw 'The appearance test requires a fresh guest without an installed broker.'
    }
    if (Get-LocalUser -Name $account -ErrorAction SilentlyContinue) {
        throw "The reserved appearance account already exists: $account"
    }
    & $admin install
    if ($LASTEXITCODE -ne 0) { throw 'Appearance broker installation failed.' }
    $installed = $true
    & $admin create $account
    if ($LASTEXITCODE -ne 0) { throw 'Appearance account creation failed.' }
    $created = $true
    $targetSid = (Get-LocalUser -Name $account).SID.Value
    & icacls.exe $BinaryDirectory /grant "*${targetSid}:(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Appearance binary access grant failed.' }
    & icacls.exe $ReportRoot /grant "*${targetSid}:(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Appearance report access grant failed.' }

    $callerProcess = Start-Process -FilePath $probe -WindowStyle Hidden -PassThru `
        -ArgumentList @('--caller-process', ('"{0}"' -f $callerProcessReadyPath))
    $callerProcessDeadline = [DateTime]::UtcNow.AddSeconds(10)
    while (-not (Test-Path -LiteralPath $callerProcessReadyPath) -and -not $callerProcess.HasExited -and
        [DateTime]::UtcNow -lt $callerProcessDeadline) {
        Start-Sleep -Milliseconds 50
    }
    if ($callerProcess.HasExited -or -not (Test-Path -LiteralPath $callerProcessReadyPath)) {
        throw 'The controlled caller process did not start.'
    }

    $arguments = '--mode interactive --share-logon-sid --user {0} --working-directory "{1}" -- "{2}" "{3}" "{4}" 30000 "{5}" deny-caller-access {6}' -f `
        $account, $BinaryDirectory, $probe, $reportPath, $windowTitle, $callerEventName, $callerProcess.Id
    @('@echo off', ('"{0}" {1}' -f $launcher, $arguments),
        'set "launcherExitCode=%ERRORLEVEL%"',
        ('> "{0}" echo %launcherExitCode%' -f $exitCodePath),
        'exit /b %launcherExitCode%') | Set-Content -LiteralPath $wrapperPath -Encoding Ascii
    $process = Start-Process -FilePath $env:ComSpec `
        -ArgumentList @('/d', '/s', '/c', ('"{0}"' -f $wrapperPath)) -WindowStyle Hidden `
        -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath -PassThru
    $deadline = [DateTime]::UtcNow.AddSeconds(12)
    do {
        $window = Get-Process | Where-Object { $_.MainWindowTitle -eq $windowTitle } |
            Select-Object -First 1
        $targetReport = Get-Content -LiteralPath $reportPath -Raw -ErrorAction SilentlyContinue
        if ($targetReport -match '(?m)^probeSucceeded=(true|false)\r?$' -and $null -ne $window) { break }
        Start-Sleep -Milliseconds 100
        $process.Refresh()
    } while (-not $process.HasExited -and [DateTime]::UtcNow -lt $deadline)
    if ($null -eq $window -or $targetReport -notmatch '(?m)^probeSucceeded=(true|false)\r?$') {
        throw 'The appearance target did not create its report and visible window.'
    }
    foreach ($line in @('probeSucceeded=true', 'windowThemed=true', 'tokenAppContainer=false',
            'callerEventError=5',
            'callerProcessReadError=5', 'callerProcessTerminateError=5', 'tokenIntegrityRid=8192', "tokenLogonSid=$callerLogonSid")) {
        if ($targetReport -notmatch ('(?m)^{0}\s*$' -f [regex]::Escape($line))) {
            throw "Appearance target is missing $line.`n$targetReport"
        }
    }

    Add-Type -AssemblyName System.Drawing
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SharedSidAppearance {
    [StructLayout(LayoutKind.Sequential)]
    public struct Rect { public int Left, Top, Right, Bottom; }
    [DllImport("dwmapi.dll")]
    public static extern int DwmGetWindowAttribute(IntPtr window, int attribute,
        out Rect rect, int bytes);
    [DllImport("user32.dll")]
    public static extern bool SetForegroundWindow(IntPtr window);
}
'@
    $null = [SharedSidAppearance]::SetForegroundWindow($window.MainWindowHandle)
    # Allow the 250 ms account-border poll and the compositor to paint the foreground frame.
    Start-Sleep -Milliseconds 750
    $rect = [SharedSidAppearance+Rect]::new()
    $frameStatus = [SharedSidAppearance]::DwmGetWindowAttribute(
        $window.MainWindowHandle, 9, [ref] $rect, 16) # DWMWA_EXTENDED_FRAME_BOUNDS
    if ($frameStatus -ne 0) { throw "Could not read the window frame: $frameStatus" }
    $width = $rect.Right - $rect.Left
    $height = $rect.Bottom - $rect.Top
    if ($width -le 0 -or $height -le 0) { throw 'The window frame is empty.' }
    $bitmap = [Drawing.Bitmap]::new($width, $height)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    try {
        $graphics.CopyFromScreen($rect.Left, $rect.Top, 0, 0, $bitmap.Size)
        $bitmap.Save($imagePath, [Drawing.Imaging.ImageFormat]::Png)
        $orangePixels = 0
        for ($x = 0; $x -lt $width; $x++) {
            for ($y = 0; $y -lt $height; $y++) {
                if ($x -ge 12 -and $x -lt $width - 12 -and
                    $y -ge 12 -and $y -lt $height - 12) { continue }
                $color = $bitmap.GetPixel($x, $y)
                if ($color.R -eq 255 -and $color.G -eq 140 -and $color.B -eq 0) {
                    $orangePixels++
                }
            }
        }
    }
    finally {
        $graphics.Dispose()
        $bitmap.Dispose()
    }
    if ($orangePixels -lt 20) {
        throw "Expected the orange account border; found $orangePixels orange frame pixels."
    }
    Set-Content -LiteralPath $finishPath -Value 'finish' -Encoding Ascii
    if (-not $process.WaitForExit(20000) -or -not (Test-Path -LiteralPath $exitCodePath) -or
        [int](Get-Content -LiteralPath $exitCodePath -Raw).Trim() -ne 0) {
        throw 'The shared-SID launcher did not complete successfully.'
    }
    if (-not (Select-String -LiteralPath $reportPath -Pattern '^finishAcknowledged=true$' -Quiet)) {
        throw 'The appearance target exited without acknowledging the finish signal.'
    }
    @('PASS', 'Desktop-owner native theming and orange account border verified.',
        "orangeFramePixels=$orangePixels", $targetReport) |
        Set-Content -LiteralPath $resultPath -Encoding utf8
}
catch {
    @('FAIL', $_.Exception.Message, $_.ScriptStackTrace) |
        Set-Content -LiteralPath $resultPath -Encoding utf8
    throw
}
finally {
    if ($null -ne $process -and -not $process.HasExited) {
        Set-Content -LiteralPath $finishPath -Value 'finish' -Encoding Ascii -ErrorAction SilentlyContinue
        if (-not $process.WaitForExit(3000)) {
            Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
            $null = $process.WaitForExit(5000)
        }
    }
    if ($null -ne $callerProcess -and -not $callerProcess.HasExited) {
        Stop-Process -Id $callerProcess.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $callerProcessReadyPath, $finishPath -Force -ErrorAction SilentlyContinue
    $callerEvent.Dispose()
    try {
        if ($created) {
            & $admin delete $account --force
            if ($LASTEXITCODE -ne 0) { throw 'Appearance account cleanup failed.' }
        }
    }
    finally {
        try {
            if ($installed) {
                # SCM can report STOPPED before the broker's executable is unmapped. Wait for
                # the actual guest process before uninstalling files for the next fixture.
                $service = Get-CimInstance Win32_Service -Filter "Name='launch-as-broker'"
                if ($null -ne $service -and $service.ProcessId -ne 0) {
                    $brokerProcess = Get-Process -Id $service.ProcessId -ErrorAction Stop
                    $null = $brokerProcess.Handle
                    Stop-Service -Name 'launch-as-broker' -ErrorAction Stop
                    if (-not $brokerProcess.WaitForExit(10000)) {
                        throw 'The appearance broker process did not exit.'
                    }
                }
                & $admin uninstall --force
                if ($LASTEXITCODE -ne 0) { throw "Appearance broker cleanup failed: $LASTEXITCODE" }
            }
        }
        finally {
            Stop-Transcript | Out-Null
        }
    }
}
