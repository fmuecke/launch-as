# SPDX-FileCopyrightText: 2026 Florian Mücke
# SPDX-License-Identifier: GPL-3.0-only
# Project: https://github.com/fmuecke/launch-as

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $Account,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $LauncherPath,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $ProbePath,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $ReportRoot,

    # Runs only the interactive AppContainer case.
    [Parameter()]
    [switch] $AppContainer,

    [string] $AppContainerWorkspace
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$caller = [Security.Principal.WindowsPrincipal]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if ($caller.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this acceptance test from the authorised non-elevated user session.'
}

$launcher = Resolve-Path -LiteralPath $LauncherPath
$probe = Resolve-Path -LiteralPath $ProbePath
$aclLeaseProbe = Join-Path (Split-Path -Parent $launcher.Path) 'LauncherInteractiveAclLeaseProbe.exe'
$null = Resolve-Path -LiteralPath $aclLeaseProbe
$reportDirectory = Join-Path $ReportRoot (
    'launch-as-interactive-{0}' -f [guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($reportDirectory) | Out-Null
$authenticatedUsersSid = [Security.Principal.SecurityIdentifier]::new(
    [Security.Principal.WellKnownSidType]::AuthenticatedUserSid, $null)
$reportAcl = Get-Acl -LiteralPath $reportDirectory
$reportAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $authenticatedUsersSid,
        [Security.AccessControl.FileSystemRights]::Modify,
        [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
        [Security.AccessControl.InheritanceFlags]::ObjectInherit,
        [Security.AccessControl.PropagationFlags]::None,
        [Security.AccessControl.AccessControlType]::Allow))
Set-Acl -LiteralPath $reportDirectory -AclObject $reportAcl

$aclLeaseReportPath = Join-Path $reportDirectory 'acl-lease.txt'
$aclLeaseContainerReportPath = Join-Path $reportDirectory 'acl-lease-container.txt'
$callerLogonSid = (& whoami /logonid | Select-Object -Last 1).Trim()
$callerSessionId = (Get-Process -Id $PID).SessionId
$launcherProcess = $null
$finishPath = $null
$callerProcess = $null
$callerProcessReadyPath = Join-Path $reportDirectory ('caller-process-' + [guid]::NewGuid().ToString('N') + '.txt')
$callerEventName = 'Local\launch-as-caller-event-' + [guid]::NewGuid().ToString('N')
$callerEvent = [Threading.EventWaitHandle]::new(
    $false, [Threading.EventResetMode]::ManualReset, $callerEventName)
# A synthetic logon need not put its logon SID in the default event DACL. Grant it explicitly
# so these cases test the documented SID-based authorization, independent of that default.
$callerEventAcl = $callerEvent.GetAccessControl()
$callerEventAcl.AddAccessRule([Security.AccessControl.EventWaitHandleAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new($callerLogonSid),
        [Security.AccessControl.EventWaitHandleRights]::Synchronize,
        [Security.AccessControl.AccessControlType]::Allow))
$callerEvent.SetAccessControl($callerEventAcl)

# Launches the target on the caller desktop and asserts placement, identity and isolation.
# An AppContainer target shares the caller's logon SID for theming; the container must still
# deny the controlled caller event.
function Invoke-InteractiveTarget(
    [string] $Name, [string[]] $LauncherOptions, [bool] $Container, [bool] $SharedLogonSid = $false,
    [string[]] $ConflictingOptions = @()) {
    $workspace = if ($Container) { $AppContainerWorkspace } else { $reportDirectory }
    if ($LauncherOptions -contains '--low-integrity') {
        # Labelling the workspace Low needs full control, unlike the shared report directory.
        $workspace = Join-Path $reportDirectory "$Name-workspace"
        [IO.Directory]::CreateDirectory($workspace) | Out-Null
        & icacls.exe $workspace /grant "${Account}:(OI)(CI)F" /Q | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not grant the Low workspace to the account.' }
    }
    $reportPath = Join-Path $workspace "$Name-target.txt"
    $script:finishPath = "$reportPath.finish"
    $stdoutPath = Join-Path $reportDirectory "$Name-launcher.stdout.txt"
    $stderrPath = Join-Path $reportDirectory "$Name-launcher.stderr.txt"
    $exitCodePath = Join-Path $reportDirectory "$Name-launcher.exit-code.txt"
    $wrapperPath = Join-Path $reportDirectory "$Name-launch-interactive.cmd"
    $windowTitle = "launch-as-interactive-acceptance-$Name-" + [guid]::NewGuid().ToString('N')
    $callerAccess = $LauncherOptions -contains '--allow-caller-access'
    $callerAccessArgument = if ($callerAccess) { 'allow-caller-access' } else { 'deny-caller-access' }
    @(
        '@echo off'
        ('"{0}" --mode interactive {1} --user "{2}" --workspace "{3}" -- "{4}" "{5}" "{6}" 30000 "{7}" {8} {9}' -f `
                $launcher.Path, ($LauncherOptions -join ' '), $Account, $workspace, $probe.Path,
            $reportPath, $windowTitle, $callerEventName, $callerAccessArgument, $callerProcess.Id)
        'set "launcherExitCode=%ERRORLEVEL%"'
        ('> "{0}" echo %launcherExitCode%' -f $exitCodePath)
        'exit /b %launcherExitCode%'
    ) | Set-Content -LiteralPath $wrapperPath -Encoding Ascii
    $script:launcherProcess = Start-Process `
        -FilePath $env:ComSpec `
        -ArgumentList @('/d', '/s', '/c', ('"{0}"' -f $wrapperPath)) `
        -NoNewWindow `
        -RedirectStandardOutput $stdoutPath `
        -RedirectStandardError $stderrPath `
        -PassThru

    $reportDeadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        $targetReport = Get-Content -LiteralPath $reportPath -Raw -ErrorAction SilentlyContinue
        if ($targetReport -match '(?m)^probeSucceeded=(true|false)\r?$') { break }
        Start-Sleep -Milliseconds 100
        $launcherProcess.Refresh()
    } while (-not $launcherProcess.HasExited -and [DateTime]::UtcNow -lt $reportDeadline)
    if ($targetReport -notmatch '(?m)^probeSucceeded=(true|false)\r?$') {
        throw "The installed $Name interactive target did not finish writing its report."
    }
    function Get-TargetValue([string] $ValueName) {
        $match = [regex]::Match(
            $targetReport, '(?im)^' + [regex]::Escape($ValueName) + '\s*=\s*(.+)$')
        if ($match.Success) {
            return $match.Groups[1].Value.Trim()
        }
        return ''
    }

    if ((Get-TargetValue 'probeSucceeded') -ne 'true') {
        throw "The installed $Name interactive target reported failure.`n$targetReport"
    }
    $expectedCallerEventError = if ($callerAccess) { '0' } else { '5' }
    if ((Get-TargetValue 'callerEventChecked') -ne 'true' -or
        (Get-TargetValue 'callerEventError') -ne $expectedCallerEventError) {
        throw "The $Name interactive target has unexpected caller-event access.`n$targetReport"
    }
    $expectedCallerProcessError = if ($callerAccess) { '0' } else { '5' }
    if ((Get-TargetValue 'callerProcessReadError') -ne $expectedCallerProcessError -or
        (Get-TargetValue 'callerProcessTerminateError') -ne $expectedCallerProcessError) {
        throw "The $Name interactive target has unexpected caller-process access.`n$targetReport"
    }
    # AppContainer tokens are Low too.
    $expectedIntegrityRid = if ($Container -or $LauncherOptions -contains '--low-integrity') { '4096' } else { '8192' }
    if ((Get-TargetValue 'tokenIntegrityRid') -ne $expectedIntegrityRid) {
        throw "The $Name interactive target does not have integrity $expectedIntegrityRid.`n$targetReport"
    }
    if ([int](Get-TargetValue 'processSessionId') -ne $callerSessionId -or
        (Get-TargetValue 'processWindowStation') -ne 'WinSta0' -or
        (Get-TargetValue 'threadDesktop') -ne 'Default') {
        throw "The installed $Name interactive target was not placed on the caller desktop.`n$targetReport"
    }
    $targetLogonSid = Get-TargetValue 'tokenLogonSid'
    if ($Container) {
        # Theming needs the desktop owner's logon SID; this synthetic caller is not the owner,
        # so windowThemed is reported only. The denied caller event above proves confinement.
        if ((Get-TargetValue 'tokenAppContainer') -ne 'true' -or
            $targetLogonSid -ne $callerLogonSid) {
            throw "The installed interactive container was not confined and sharing the caller logon SID.`n$targetReport"
        }
    }
    elseif ($SharedLogonSid) {
        if ($targetLogonSid -ne $callerLogonSid -or
            (Get-TargetValue 'tokenAppContainer') -ne 'false') {
            throw "The shared-SID target must share the caller logon SID without becoming an AppContainer.`n$targetReport"
        }
        $warned = [string](Get-Content -LiteralPath $stderrPath -Raw) -match
            'Warning: --allow-caller-access exposes caller processes and named objects'
        if ($warned -ne $callerAccess) {
            throw "Unexpected caller-access warning state for $Name (warned: $warned)."
        }
    }
    elseif ($targetLogonSid -notmatch '^S-1-5-5-\d+-\d+$' -or
        $targetLogonSid -eq $callerLogonSid -or
        (Get-TargetValue 'tokenAppContainer') -ne 'false') {
        throw "The installed interactive target did not use an independent logon SID.`n$targetReport"
    }
    $visibleWindow = Get-Process | Where-Object { $_.MainWindowTitle -eq $windowTitle }
    if ($null -eq $visibleWindow) {
        throw "The installed $Name interactive target did not expose its expected shared-desktop window."
    }
    if ($ConflictingOptions.Count -ne 0) {
        $conflictPath = Join-Path $reportDirectory "$Name-conflict.stderr.txt"
        $conflict = Start-Process -FilePath $launcher.Path -NoNewWindow -PassThru `
            -RedirectStandardError $conflictPath -ArgumentList (@('--mode', 'interactive') +
                $ConflictingOptions + @('--user', $Account, '--workspace',
                    ('"{0}"' -f $reportDirectory), '--', "$env:SystemRoot\System32\whoami.exe"))
        if (-not $conflict.WaitForExit(10000)) {
            Stop-Process -Id $conflict.Id -Force -ErrorAction SilentlyContinue
            throw "The conflicting launch beside $Name did not finish."
        }
        if ($conflict.ExitCode -eq 0 -or [string](Get-Content -LiteralPath $conflictPath -Raw) -notmatch
            'cannot mix') {
            throw "A session with $ConflictingOptions was admitted next to $Name."
        }
    }

    Set-Content -LiteralPath $finishPath -Value 'finish' -Encoding Ascii
    if (-not $launcherProcess.WaitForExit(15000)) {
        throw "The $Name interactive launcher did not finish after the target process tree exited."
    }
    if (-not (Select-String -LiteralPath $reportPath -Pattern '^finishAcknowledged=true$' -Quiet)) {
        throw "The $Name interactive target exited without acknowledging the finish signal."
    }
    if (-not (Test-Path -LiteralPath $exitCodePath -PathType Leaf)) {
        throw "The $Name interactive launcher did not write its exit-code result."
    }
    $launcherExitCode = [int](Get-Content -LiteralPath $exitCodePath -Raw).Trim()
    if ($launcherExitCode -ne 0) {
        throw "The $Name interactive launcher returned exit code $launcherExitCode."
    }
    if ($Container) {
        $stdout = Get-Content -LiteralPath $stdoutPath -Raw
        if ($stdout -notmatch '(?m)^AppContainer SID: (S-1-15-2-(?:\d+-)*\d+)\s*$') {
            throw 'The launcher did not report the interactive AppContainer SID.'
        }
        $containerSid = $Matches[1]
        foreach ($path in @($workspace, $reportPath)) {
            if ((Get-Acl -LiteralPath $path).Sddl.Contains($containerSid)) {
                throw "Interactive workspace path still grants ${containerSid}: $path"
            }
        }
    }
}

try {
    $callerProcess = Start-Process -FilePath $probe.Path -WindowStyle Hidden -PassThru `
        -ArgumentList @('--caller-process', ('"{0}"' -f $callerProcessReadyPath))
    $callerProcessDeadline = [DateTime]::UtcNow.AddSeconds(10)
    while (-not (Test-Path -LiteralPath $callerProcessReadyPath) -and -not $callerProcess.HasExited -and
        [DateTime]::UtcNow -lt $callerProcessDeadline) {
        Start-Sleep -Milliseconds 50
    }
    if ($callerProcess.HasExited -or -not (Test-Path -LiteralPath $callerProcessReadyPath)) {
        throw 'The controlled caller process did not start.'
    }
    if ($AppContainer) {
        $profilesParent = Split-Path -Parent $env:PUBLIC
        $profilesParentAcl = (Get-Acl -LiteralPath $profilesParent).Sddl
        Invoke-InteractiveTarget -Name 'appcontainer' -LauncherOptions @('--appcontainer-experimental') -Container $true
        if ((Get-Acl -LiteralPath $profilesParent).Sddl -ne $profilesParentAcl) {
            throw 'The interactive job left a profile-parent traversal grant.'
        }
        Write-Host 'Installed interactive AppContainer launch passed: AppContainer token, shared caller logon SID, and denied caller event.'
        return
    }
    foreach ($aclLeaseRun in @(
            @{ Path = $aclLeaseReportPath; Arguments = @(); Container = 'false' },
            @{
                Path = $aclLeaseContainerReportPath
                Arguments = @('--allow-container-creation')
                Container = 'true'
            })) {
        & $aclLeaseProbe $aclLeaseRun.Path @($aclLeaseRun.Arguments)
        $aclLeaseExitCode = $LASTEXITCODE
        if (-not (Test-Path -LiteralPath $aclLeaseRun.Path -PathType Leaf)) {
            throw "The installed caller ACL lease probe $($aclLeaseRun.Arguments) did not write its report."
        }
        $aclLeaseReport = Get-Content -LiteralPath $aclLeaseRun.Path -Raw
        $expectedLines = @(
            'probeSucceeded=true',
            'leaseMasksMatch=true',
            'independentDaclSemanticallyRestored=true',
            "allowContainerCreation=$($aclLeaseRun.Container)")
        if ($aclLeaseRun.Container -eq 'true') {
            $expectedLines += @(
                'appContainerNamedObjectDirectoryLeaseAdded=true',
                'appContainerNamedObjectDirectoryLeaseRemoved=true',
                'appContainerNamedObjectDirectoryDaclSemanticallyRestored=true')
        }
        foreach ($expectedLine in $expectedLines) {
            if ($aclLeaseExitCode -ne 0 -or
                $aclLeaseReport -notmatch ('(?m)^{0}\s*$' -f [regex]::Escape($expectedLine))) {
                throw "The installed caller could not lease its desktop $($aclLeaseRun.Arguments) (exit $aclLeaseExitCode, missing $expectedLine).`n$aclLeaseReport"
            }
        }
    }

    Invoke-InteractiveTarget -Name 'shared-desktop' -LauncherOptions @() -Container $false
    Write-Host 'Installed interactive launch passed: caller session, WinSta0\Default, independent logon SID, visible window, and lease release.'
    Invoke-InteractiveTarget -Name 'shared-logon-sid' -LauncherOptions @('--share-logon-sid') -Container $false -SharedLogonSid $true -ConflictingOptions @('--share-logon-sid', '--allow-caller-access')
    Invoke-InteractiveTarget -Name 'shared-logon-sid-low' -LauncherOptions @('--share-logon-sid', '--low-integrity') -Container $false -SharedLogonSid $true
    Invoke-InteractiveTarget -Name 'shared-logon-sid-caller-access' -LauncherOptions @('--share-logon-sid', '--allow-caller-access', '--allow-container-creation') -Container $false -SharedLogonSid $true -ConflictingOptions @('--share-logon-sid')
    Write-Host 'Installed shared-logon-SID launch passed: shared identity, denied caller event and process, explicit caller access with its warning, and mixed-session rejection.'
}
finally {
    if ($null -ne $launcherProcess -and -not $launcherProcess.HasExited) {
        Set-Content -LiteralPath $finishPath -Value 'finish' -Encoding Ascii -ErrorAction SilentlyContinue
        if (-not $launcherProcess.WaitForExit(3000)) {
            Stop-Process -Id $launcherProcess.Id -Force -ErrorAction SilentlyContinue
        }
    }
    if ($null -ne $callerProcess -and -not $callerProcess.HasExited) {
        Stop-Process -Id $callerProcess.Id -Force -ErrorAction SilentlyContinue
    }
    $callerEvent.Dispose()
    Get-ChildItem -LiteralPath $reportDirectory -Filter '*.txt' -File -Recurse -ErrorAction SilentlyContinue |
        ForEach-Object {
            Write-Host $_.Name
            Get-Content -LiteralPath $_.FullName | Write-Host
        }
    Remove-Item -LiteralPath $reportDirectory -Recurse -Force -ErrorAction SilentlyContinue
}
