# SPDX-FileCopyrightText: 2026 Florian Mücke
# SPDX-License-Identifier: GPL-3.0-only
# Project: https://github.com/fmuecke/launch-as

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $SourceDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$workDirectory = 'C:\LaunchAsInteractiveSessionProbe'
$sharedResultPath = Join-Path $SourceDirectory 'interactive-session-probe-result.txt'
$callerResultPath = Join-Path $workDirectory 'caller-session.txt'
$systemResultPath = Join-Path $workDirectory 'system-session.txt'
$probePath = Join-Path $workDirectory 'LauncherInteractiveSessionProbe.exe'
$targetProbePath = Join-Path $workDirectory 'LauncherInteractiveTargetProbe.exe'
$aclProbePath = Join-Path $workDirectory 'LauncherInteractiveAclLeaseProbe.exe'
$aclConcurrencyProbePath = Join-Path $workDirectory 'LauncherInteractiveAclLeaseConcurrencyProbe.exe'
$handshakeProbePath = Join-Path $workDirectory 'LauncherInteractiveLeaseHandshakeProbe.exe'
$windowScriptPath = Join-Path $workDirectory 'Show-LauncherAcceptanceWindow.ps1'
$canaryTitle = 'launch-as Sandbox acceptance caller'
$taskName = 'launch-as-interactive-session-probe-' + [guid]::NewGuid().ToString('N')
$handshakeTaskName = 'launch-as-interactive-handshake-probe-' + [guid]::NewGuid().ToString('N')
$windowProcess = $null
$handshakeCoordinator = $null
$taskRegistered = $false
$handshakeTaskRegistered = $false
$callerAccount = 'LaunchAsDevCaller'
$callerCreated = $false
$callerNamespaceAcl = $null
$aclResultPath = $null
$aclExitCodePath = $null
$aclContainerResultPath = $null
$aclContainerExitCodePath = $null
$aclConcurrencyResultPath = $null
$aclConcurrencyExitCodePath = $null
$handshakeCoordinatorResultPath = $null
$handshakeClientResultPath = $null
$handshakeCoordinatorExitCodePath = $null
$targetResultPath = $null

function Read-ProbeResult {
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $Path
    )

    $result = @{}
    foreach ($line in Get-Content -LiteralPath $Path) {
        $parts = $line -split '=', 2
        if ($parts.Count -eq 2) {
            $result[$parts[0]] = $parts[1]
        }
    }
    return $result
}

# Runs the ACL lease probe as the standard caller and returns its exit code and parsed result.
function Invoke-AclLeaseProbe {
    param(
        [Parameter(Mandatory)] [string] $ResultPath,
        [Parameter(Mandatory)] [string] $ExitCodePath,
        [Parameter(Mandatory)] [string] $WrapperPath,
        [Parameter(Mandatory)] [PSCredential] $Credential,
        [switch] $AllowContainerCreation
    )

    $mode = if ($AllowContainerCreation) { ' --allow-container-creation' } else { '' }
    @(
        '@echo off'
        ('"{0}" "{1}"{2}' -f $aclProbePath, $ResultPath, $mode)
        'set "probeExitCode=%ERRORLEVEL%"'
        ('> "{0}" echo %probeExitCode%' -f $ExitCodePath)
        'exit /b %probeExitCode%'
    ) | Set-Content -LiteralPath $WrapperPath -Encoding Ascii
    $aclProbe = Start-Process `
        -FilePath $env:ComSpec `
        -ArgumentList @('/d', '/s', '/c', ('"{0}"' -f $WrapperPath)) `
        -Credential $Credential `
        -LoadUserProfile `
        -WorkingDirectory $workDirectory `
        -WindowStyle Hidden `
        -PassThru
    if (-not $aclProbe.WaitForExit(30000)) {
        Stop-Process -Id $aclProbe.Id -Force -ErrorAction SilentlyContinue
        throw "The standard-caller ACL lease probe$mode timed out."
    }
    $aclProbe.Refresh()
    if (-not (Test-Path -LiteralPath $ResultPath -PathType Leaf)) {
        throw "The standard-caller ACL lease probe$mode did not create its result."
    }
    if (-not (Test-Path -LiteralPath $ExitCodePath -PathType Leaf)) {
        throw "The standard-caller ACL lease probe$mode did not create its exit-code result."
    }
    $probeExitCode = [int] (Get-Content -LiteralPath $ExitCodePath -Raw).Trim()
    $result = Read-ProbeResult -Path $ResultPath
    $requiredKeys = @(
        'callerIsAdministrator',
        'callerElevated',
        'callerSid',
        'windowStationLeaseAdded',
        'windowStationLeaseRemoved',
        'desktopLeaseAdded',
        'desktopLeaseRemoved',
        'namedObjectDirectoryLeaseAdded',
        'namedObjectDirectoryLeaseRemoved',
        'allowContainerCreation',
        'leaseMasksMatch',
        'daclSemanticallyRestored',
        'independentDaclSemanticallyRestored',
        'probeSucceeded')
    if ($AllowContainerCreation) {
        $requiredKeys += @(
            'appContainerNamedObjectDirectoryLeaseAdded',
            'appContainerNamedObjectDirectoryLeaseRemoved',
            'appContainerNamedObjectDirectoryDaclSemanticallyRestored')
    }
    foreach ($key in $requiredKeys) {
        if (-not $result.ContainsKey($key)) {
            throw "The ACL lease probe$mode omitted the required field '$key'."
        }
    }
    $expectedFlags = @{
        callerIsAdministrator = 'false'
        callerElevated = 'false'
        allowContainerCreation = if ($AllowContainerCreation) { 'true' } else { 'false' }
    }
    if ($probeExitCode -ne 0) {
        throw "The standard-caller ACL lease probe$mode failed with exit code '$probeExitCode'.`n$((Get-Content -LiteralPath $ResultPath) -join [Environment]::NewLine)"
    }
    foreach ($key in $requiredKeys) {
        if ($key -eq 'callerSid') {
            continue
        }
        $expected = if ($expectedFlags.ContainsKey($key)) { $expectedFlags[$key] } else { 'true' }
        if ($result[$key] -ne $expected) {
            throw "The standard-caller ACL lease probe$mode failed with exit code '$probeExitCode' ($key=$($result[$key]), expected $expected).`n$((Get-Content -LiteralPath $ResultPath) -join [Environment]::NewLine)"
        }
    }
    return @{ ExitCode = $probeExitCode; Result = $result }
}

Remove-Item -LiteralPath $sharedResultPath -Force -ErrorAction SilentlyContinue
try {
    $principal = [Security.Principal.WindowsPrincipal]::new(
        [Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'The interactive-session probe driver must run as the elevated existing login.'
    }
    if (Test-Path -LiteralPath $workDirectory) {
        throw "The disposable probe work directory already exists: $workDirectory"
    }
    $null = New-Item -ItemType Directory -Path $workDirectory
    Copy-Item -LiteralPath (Join-Path $SourceDirectory 'LauncherInteractiveSessionProbe.exe') `
        -Destination $probePath
    Copy-Item -LiteralPath (Join-Path $SourceDirectory 'LauncherInteractiveTargetProbe.exe') `
        -Destination $targetProbePath
    Copy-Item -LiteralPath (Join-Path $SourceDirectory 'LauncherInteractiveAclLeaseProbe.exe') `
        -Destination $aclProbePath
    Copy-Item -LiteralPath (Join-Path $SourceDirectory 'LauncherInteractiveAclLeaseConcurrencyProbe.exe') `
        -Destination $aclConcurrencyProbePath
    Copy-Item -LiteralPath (Join-Path $SourceDirectory 'LauncherInteractiveLeaseHandshakeProbe.exe') `
        -Destination $handshakeProbePath
    Copy-Item -LiteralPath (Join-Path $SourceDirectory 'Show-LauncherAcceptanceWindow.ps1') `
        -Destination $windowScriptPath

    $windowProcess = Start-Process `
        -FilePath (Join-Path $PSHOME 'powershell.exe') `
        -ArgumentList @(
            '-NoProfile'
            '-Sta'
            '-ExecutionPolicy'
            'Bypass'
            '-File'
            ('"{0}"' -f $windowScriptPath)
        ) `
        -PassThru
    $windowDeadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        Start-Sleep -Milliseconds 100
        $windowProcess.Refresh()
    } while ($windowProcess.MainWindowHandle -eq 0 -and
        -not $windowProcess.HasExited -and
        [DateTime]::UtcNow -lt $windowDeadline)
    if ($windowProcess.HasExited -or $windowProcess.MainWindowHandle -eq 0) {
        throw 'The interactive-session probe could not create its controlled window.'
    }

    $canaryDeadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        & $probePath $canaryTitle $callerResultPath
        if ($LASTEXITCODE -ne 0) {
            throw "The caller-session probe failed with exit code $LASTEXITCODE."
        }
        $callerResult = Read-ProbeResult -Path $callerResultPath
        if ($callerResult['canaryVisible'] -ne 'true') {
            Start-Sleep -Milliseconds 100
            $windowProcess.Refresh()
        }
    } while ($callerResult['canaryVisible'] -ne 'true' -and
        -not $windowProcess.HasExited -and
        [DateTime]::UtcNow -lt $canaryDeadline)

    $action = New-ScheduledTaskAction `
        -Execute $probePath `
        -Argument ('"{0}" "{1}"' -f $canaryTitle, $systemResultPath)
    $taskPrincipal = New-ScheduledTaskPrincipal `
        -UserId 'SYSTEM' `
        -LogonType ServiceAccount `
        -RunLevel Highest
    $null = Register-ScheduledTask `
        -TaskName $taskName `
        -Action $action `
        -Principal $taskPrincipal
    $taskRegistered = $true
    Start-ScheduledTask -TaskName $taskName

    $taskDeadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        Start-Sleep -Milliseconds 100
        $task = Get-ScheduledTask -TaskName $taskName
        $taskInfo = Get-ScheduledTaskInfo -TaskName $taskName
    } while (($task.State -eq 'Running' -or
            -not (Test-Path -LiteralPath $systemResultPath -PathType Leaf)) -and
        [DateTime]::UtcNow -lt $taskDeadline)
    if (-not (Test-Path -LiteralPath $systemResultPath -PathType Leaf)) {
        throw 'The SYSTEM probe did not create its result before the timeout.'
    }
    if ($taskInfo.LastTaskResult -ne 0) {
        throw "The SYSTEM probe failed with exit code $($taskInfo.LastTaskResult)."
    }

    $systemResult = Read-ProbeResult -Path $systemResultPath
    foreach ($key in @(
            'processSessionId',
            'activeConsoleSessionId',
            'processWindowStation',
            'openWinSta0Error',
            'setWinSta0Error',
            'openDefaultDesktopError',
            'enumerateWindowsError',
            'restoreWindowStationError',
            'canaryVisible')) {
        if (-not $callerResult.ContainsKey($key) -or -not $systemResult.ContainsKey($key)) {
            throw "A probe result omitted the required field '$key'."
        }
    }
    foreach ($key in @(
            'openWinSta0Error',
            'setWinSta0Error',
            'openDefaultDesktopError',
            'enumerateWindowsError',
            'restoreWindowStationError')) {
        if ($callerResult[$key] -ne '0') {
            throw "The caller-session probe reported ${key}=$($callerResult[$key])."
        }
    }
    foreach ($key in @(
            'openWinSta0Error',
            'setWinSta0Error',
            'openDefaultDesktopError',
            'enumerateWindowsError',
            'restoreWindowStationError')) {
        if ($systemResult[$key] -ne '0') {
            throw "The Session-0 probe reported ${key}=$($systemResult[$key])."
        }
    }
    if ($callerResult['canaryVisible'] -ne 'true') {
        throw 'The caller-session probe could not see its controlled window.'
    }
    if ($systemResult['canaryVisible'] -ne 'false') {
        throw 'The Session-0 SYSTEM probe unexpectedly saw the caller-session window.'
    }
    $callerSessionId = [uint32] $callerResult['processSessionId']
    $systemSessionId = [uint32] $systemResult['processSessionId']
    if ($callerSessionId -eq 0) {
        throw 'The visible probe unexpectedly ran in Session 0.'
    }
    if ($systemSessionId -ne 0) {
        throw "The scheduled SYSTEM probe ran in session $systemSessionId instead of Session 0."
    }
    if ([string]::Equals(
            $systemResult['processWindowStation'],
            'WinSta0',
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The Session-0 SYSTEM probe unexpectedly started on the interactive window station.'
    }

    if (Get-LocalUser -Name $callerAccount -ErrorAction SilentlyContinue) {
        throw "The reserved Sandbox caller already exists: $callerAccount"
    }
    $callerPassword = 'LaunchAsAclProbe!' + [guid]::NewGuid().ToString('N')
    $securePassword = ConvertTo-SecureString $callerPassword -AsPlainText -Force
    $callerUser = New-LocalUser `
        -Name $callerAccount `
        -Password $securePassword `
        -PasswordNeverExpires `
        -UserMayNotChangePassword
    $callerCreated = $true
    Add-Type -Path (Join-Path $SourceDirectory 'LauncherAcceptanceLogon.cs')
    $callerNamespaceAcl = [LaunchAs.InteractiveObjectAclV1]::GrantNamedObjectDirectory(
        $callerUser.SID.Value)
    $callerCredential = [PSCredential]::new(
        "$env:COMPUTERNAME\$callerAccount", $securePassword)
    $aclResultDirectory = 'C:\Users\Public\Documents\LaunchAsInteractiveAclProbe'
    $null = New-Item -ItemType Directory -Path $aclResultDirectory -Force
    $aclResultPath = Join-Path $aclResultDirectory 'acl-lease-result.txt'
    $aclExitCodePath = Join-Path $aclResultDirectory 'acl-probe-exit-code.txt'
    $aclWrapperPath = Join-Path $workDirectory 'Run-InteractiveAclLeaseProbe.cmd'
    & icacls.exe $workDirectory /grant "*$($callerUser.SID):(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Granting the standard probe caller access to $workDirectory failed."
    }
    & icacls.exe $aclResultDirectory /grant "*$($callerUser.SID):(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Granting the standard probe caller access to $aclResultDirectory failed."
    }
    & icacls.exe $aclResultDirectory /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Granting standard target accounts access to $aclResultDirectory failed."
    }
    $aclRun = Invoke-AclLeaseProbe `
        -ResultPath $aclResultPath `
        -ExitCodePath $aclExitCodePath `
        -WrapperPath $aclWrapperPath `
        -Credential $callerCredential
    $probeExitCode = $aclRun.ExitCode
    $aclResult = $aclRun.Result
    $aclContainerResultPath = Join-Path $aclResultDirectory 'acl-lease-container-result.txt'
    $aclContainerExitCodePath = Join-Path $aclResultDirectory 'acl-probe-container-exit-code.txt'
    $aclContainerRun = Invoke-AclLeaseProbe `
        -ResultPath $aclContainerResultPath `
        -ExitCodePath $aclContainerExitCodePath `
        -WrapperPath (Join-Path $workDirectory 'Run-InteractiveAclLeaseContainerProbe.cmd') `
        -Credential $callerCredential `
        -AllowContainerCreation
    $aclContainerResult = $aclContainerRun.Result

    $aclConcurrencyResultPath = Join-Path $aclResultDirectory 'acl-concurrency-result.txt'
    $aclConcurrencyExitCodePath = Join-Path $aclResultDirectory 'acl-concurrency-exit-code.txt'
    $aclConcurrencyWrapperPath = Join-Path $workDirectory 'Run-InteractiveAclLeaseConcurrencyProbe.cmd'
    @(
        '@echo off'
        ('"{0}" "{1}"' -f $aclConcurrencyProbePath, $aclConcurrencyResultPath)
        'set "probeExitCode=%ERRORLEVEL%"'
        ('> "{0}" echo %probeExitCode%' -f $aclConcurrencyExitCodePath)
        'exit /b %probeExitCode%'
    ) | Set-Content -LiteralPath $aclConcurrencyWrapperPath -Encoding Ascii
    $aclConcurrencyProbe = Start-Process `
        -FilePath $env:ComSpec `
        -ArgumentList @('/d', '/s', '/c', ('"{0}"' -f $aclConcurrencyWrapperPath)) `
        -Credential $callerCredential `
        -LoadUserProfile `
        -WorkingDirectory $workDirectory `
        -WindowStyle Hidden `
        -PassThru
    if (-not $aclConcurrencyProbe.WaitForExit(120000)) {
        Stop-Process -Id $aclConcurrencyProbe.Id -Force -ErrorAction SilentlyContinue
        throw 'The overlapping ACL lease probe timed out.'
    }
    if (-not (Test-Path -LiteralPath $aclConcurrencyResultPath -PathType Leaf) -or
        -not (Test-Path -LiteralPath $aclConcurrencyExitCodePath -PathType Leaf)) {
        throw 'The overlapping ACL lease probe omitted its result or exit code.'
    }
    $aclConcurrencyExitCode = [int] (Get-Content -LiteralPath $aclConcurrencyExitCodePath -Raw).Trim()
    $aclConcurrencyResult = Read-ProbeResult -Path $aclConcurrencyResultPath
    if ($aclConcurrencyExitCode -ne 0 -or
        $aclConcurrencyResult['probeRounds'] -ne '40' -or
        $aclConcurrencyResult['probeSucceeded'] -ne 'true') {
        throw "Overlapping ACL leases failed with exit code '$aclConcurrencyExitCode'.`n$((Get-Content -LiteralPath $aclConcurrencyResultPath) -join [Environment]::NewLine)"
    }

    $handshakeCoordinatorResultPath = Join-Path $aclResultDirectory 'handshake-coordinator-result.txt'
    $handshakeClientResultPath = Join-Path $aclResultDirectory 'handshake-client-result.txt'
    $handshakeCoordinatorExitCodePath = Join-Path $aclResultDirectory 'handshake-coordinator-exit-code.txt'
    $handshakeReadyPath = Join-Path $aclResultDirectory 'handshake-ready.txt'
    $targetResultPath = Join-Path $aclResultDirectory 'interactive-target-result.txt'
    $handshakeWrapperPath = Join-Path $workDirectory 'Run-InteractiveLeaseHandshakeCoordinator.cmd'
    $handshakeId = [guid]::NewGuid().ToString('D')
    $handshakePipeName = '\\.\pipe\launch-as-interactive-' + [guid]::NewGuid().ToString('N')
    $targetWindowTitle = 'launch-as managed target ' + [guid]::NewGuid().ToString('N')
    @(
        '@echo off'
        ('"{0}" --coordinator-target "{1}" "{2}" "{3}" "{4}" "{5}"' -f `
            $handshakeProbePath,
            $handshakePipeName,
            $handshakeId,
            $handshakeCoordinatorResultPath,
            $handshakeReadyPath,
            $targetWindowTitle)
        'set "probeExitCode=%ERRORLEVEL%"'
        ('> "{0}" echo %probeExitCode%' -f $handshakeCoordinatorExitCodePath)
        'exit /b %probeExitCode%'
    ) | Set-Content -LiteralPath $handshakeWrapperPath -Encoding Ascii
    $handshakeCoordinator = Start-Process `
        -FilePath $env:ComSpec `
        -ArgumentList @('/d', '/s', '/c', ('"{0}"' -f $handshakeWrapperPath)) `
        -Credential $callerCredential `
        -LoadUserProfile `
        -WorkingDirectory $workDirectory `
        -WindowStyle Hidden `
        -PassThru
    $readyDeadline = [DateTime]::UtcNow.AddSeconds(15)
    while (-not (Test-Path -LiteralPath $handshakeReadyPath -PathType Leaf) -and
        -not $handshakeCoordinator.HasExited -and
        [DateTime]::UtcNow -lt $readyDeadline) {
        Start-Sleep -Milliseconds 100
        $handshakeCoordinator.Refresh()
    }
    if (-not (Test-Path -LiteralPath $handshakeReadyPath -PathType Leaf)) {
        throw 'The standard-caller lease coordinator did not become ready.'
    }
    $handshakeReady = Read-ProbeResult -Path $handshakeReadyPath
    if ($handshakeReady['callerSessionId'] -ne [string] $callerSessionId -or
        [string]::IsNullOrWhiteSpace($handshakeReady['callerUserSid']) -or
        [string]::IsNullOrWhiteSpace($handshakeReady['callerLogonSid'])) {
        throw "The standard-caller lease coordinator reported an invalid identity.`n$((Get-Content -LiteralPath $handshakeReadyPath) -join [Environment]::NewLine)"
    }

    $handshakeAction = New-ScheduledTaskAction `
        -Execute $handshakeProbePath `
        -Argument ('--broker-target "{0}" "{1}" "{2}" "{3}" "{4}" "{5}" "{6}" "{7}" "{8}" "{9}"' -f `
            $handshakePipeName,
            $handshakeId,
            $handshakeClientResultPath,
            $handshakeReady['callerSessionId'],
            $handshakeReady['callerLogonSid'],
            $handshakeReady['callerUserSid'],
            $targetProbePath,
            $workDirectory,
            $targetResultPath,
            $targetWindowTitle)
    $null = Register-ScheduledTask `
        -TaskName $handshakeTaskName `
        -Action $handshakeAction `
        -Principal $taskPrincipal
    $handshakeTaskRegistered = $true
    Start-ScheduledTask -TaskName $handshakeTaskName
    $handshakeDeadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        Start-Sleep -Milliseconds 100
        $handshakeTask = Get-ScheduledTask -TaskName $handshakeTaskName
        $handshakeTaskInfo = Get-ScheduledTaskInfo -TaskName $handshakeTaskName
    } while (($handshakeTask.State -eq 'Running' -or
            -not (Test-Path -LiteralPath $handshakeClientResultPath -PathType Leaf)) -and
        [DateTime]::UtcNow -lt $handshakeDeadline)
    if (-not (Test-Path -LiteralPath $handshakeClientResultPath -PathType Leaf)) {
        throw 'The Session-0 SYSTEM handshake client did not create its result.'
    }
    if ($handshakeTaskInfo.LastTaskResult -ne 0) {
        throw "The Session-0 SYSTEM handshake client failed with exit code $($handshakeTaskInfo.LastTaskResult)."
    }
    if (-not $handshakeCoordinator.WaitForExit(15000)) {
        Stop-Process -Id $handshakeCoordinator.Id -Force -ErrorAction SilentlyContinue
        throw 'The standard-caller lease coordinator did not finish after release.'
    }
    if (-not (Test-Path -LiteralPath $handshakeCoordinatorResultPath -PathType Leaf) -or
        -not (Test-Path -LiteralPath $handshakeCoordinatorExitCodePath -PathType Leaf)) {
        throw 'The standard-caller lease coordinator omitted its result or exit code.'
    }
    $handshakeCoordinatorExitCode = [int] (
        Get-Content -LiteralPath $handshakeCoordinatorExitCodePath -Raw).Trim()
    $handshakeCoordinatorResult = Read-ProbeResult -Path $handshakeCoordinatorResultPath
    $handshakeClientResult = Read-ProbeResult -Path $handshakeClientResultPath
    if ($handshakeCoordinatorExitCode -ne 0 -or
        $handshakeCoordinatorResult['createPipeError'] -ne '0' -or
        $handshakeCoordinatorResult['connectError'] -ne '0' -or
        $handshakeCoordinatorResult['serveError'] -ne '0' -or
        $handshakeCoordinatorResult['targetWindowVisible'] -ne 'true' -or
        $handshakeCoordinatorResult['independentDaclSemanticallyRestored'] -ne 'true' -or
        $handshakeCoordinatorResult['probeSucceeded'] -ne 'true' -or
        $handshakeClientResult['clientIsLocalSystem'] -ne 'true' -or
        $handshakeClientResult['connectionHeldAfterAcquire'] -ne 'true' -or
        $handshakeClientResult['acquireError'] -ne '0' -or
        $handshakeClientResult['unconfirmedReleaseError'] -ne '170' -or
        $handshakeClientResult['releaseError'] -ne '0' -or
        $handshakeClientResult['sessionIdMatchesCaller'] -ne 'true' -or
        $handshakeClientResult['windowStationIsWinSta0'] -ne 'true' -or
        $handshakeClientResult['desktopIsDefault'] -ne 'true' -or
        $handshakeClientResult['logonSidMatchesLease'] -ne 'true' -or
        $handshakeClientResult['windowCreated'] -ne 'true' -or
        $handshakeClientResult['jobTreeExitedBeforeRelease'] -ne 'true' -or
        $handshakeClientResult['probeSucceeded'] -ne 'true') {
        throw "The authenticated interactive lease handshake failed.`n$((Get-Content -LiteralPath $handshakeCoordinatorResultPath) -join [Environment]::NewLine)`n$((Get-Content -LiteralPath $handshakeClientResultPath) -join [Environment]::NewLine)"
    }

    @(
        'PASS'
        "caller.processSessionId=$callerSessionId"
        "caller.activeConsoleSessionId=$($callerResult['activeConsoleSessionId'])"
        "caller.processWindowStation=$($callerResult['processWindowStation'])"
        "caller.canaryVisible=$($callerResult['canaryVisible'])"
        "system.processSessionId=$systemSessionId"
        "system.activeConsoleSessionId=$($systemResult['activeConsoleSessionId'])"
        "system.processWindowStation=$($systemResult['processWindowStation'])"
        "system.openWinSta0Error=$($systemResult['openWinSta0Error'])"
        "system.setWinSta0Error=$($systemResult['setWinSta0Error'])"
        "system.openDefaultDesktopError=$($systemResult['openDefaultDesktopError'])"
        "system.canaryVisible=$($systemResult['canaryVisible'])"
        "acl.callerIsAdministrator=$($aclResult['callerIsAdministrator'])"
        "acl.callerElevated=$($aclResult['callerElevated'])"
        "acl.callerSid=$($aclResult['callerSid'])"
        "acl.exitCode=$probeExitCode"
        "acl.windowStationLeaseAdded=$($aclResult['windowStationLeaseAdded'])"
        "acl.windowStationLeaseRemoved=$($aclResult['windowStationLeaseRemoved'])"
        "acl.desktopLeaseAdded=$($aclResult['desktopLeaseAdded'])"
        "acl.desktopLeaseRemoved=$($aclResult['desktopLeaseRemoved'])"
        "acl.namedObjectDirectoryLeaseAdded=$($aclResult['namedObjectDirectoryLeaseAdded'])"
        "acl.namedObjectDirectoryLeaseRemoved=$($aclResult['namedObjectDirectoryLeaseRemoved'])"
        "acl.daclSemanticallyRestored=$($aclResult['daclSemanticallyRestored'])"
        "acl.independentDaclSemanticallyRestored=$($aclResult['independentDaclSemanticallyRestored'])"
        "acl.probeSucceeded=$($aclResult['probeSucceeded'])"
        "acl.container.exitCode=$($aclContainerRun.ExitCode)"
        "acl.container.appContainerNamedObjectDirectoryMask=$($aclContainerResult['appContainerNamedObjectDirectoryMask'])"
        "acl.container.appContainerNamedObjectDirectoryLeaseAdded=$($aclContainerResult['appContainerNamedObjectDirectoryLeaseAdded'])"
        "acl.container.appContainerNamedObjectDirectoryLeaseRemoved=$($aclContainerResult['appContainerNamedObjectDirectoryLeaseRemoved'])"
        "acl.container.independentDaclSemanticallyRestored=$($aclContainerResult['independentDaclSemanticallyRestored'])"
        "acl.container.probeSucceeded=$($aclContainerResult['probeSucceeded'])"
        "acl.concurrentProbeSucceeded=$($aclConcurrencyResult['probeSucceeded'])"
        "handshake.clientIsLocalSystem=$($handshakeClientResult['clientIsLocalSystem'])"
        "handshake.acquireError=$($handshakeClientResult['acquireError'])"
        "handshake.unconfirmedReleaseError=$($handshakeClientResult['unconfirmedReleaseError'])"
        "handshake.releaseError=$($handshakeClientResult['releaseError'])"
        "handshake.independentDaclSemanticallyRestored=$($handshakeCoordinatorResult['independentDaclSemanticallyRestored'])"
        "handshake.probeSucceeded=$($handshakeClientResult['probeSucceeded'])"
        "target.sessionIdMatchesCaller=$($handshakeClientResult['sessionIdMatchesCaller'])"
        "target.windowStationIsWinSta0=$($handshakeClientResult['windowStationIsWinSta0'])"
        "target.desktopIsDefault=$($handshakeClientResult['desktopIsDefault'])"
        "target.logonSidMatchesLease=$($handshakeClientResult['logonSidMatchesLease'])"
        "target.windowVisible=$($handshakeCoordinatorResult['targetWindowVisible'])"
        "target.jobTreeExitedBeforeRelease=$($handshakeClientResult['jobTreeExitedBeforeRelease'])"
        "target.releaseError=$($handshakeClientResult['releaseError'])"
        "target.probeSucceeded=$($handshakeClientResult['probeSucceeded'])"
    ) | Out-File -LiteralPath $sharedResultPath -Encoding utf8
}
catch {
    $failure = @(
        'FAIL'
        $_.Exception.Message
        $_.ScriptStackTrace
    )
    foreach ($probeResultPath in @(
            $callerResultPath,
            $systemResultPath,
            $aclResultPath,
            $aclExitCodePath,
            $aclContainerResultPath,
            $aclContainerExitCodePath,
            $aclConcurrencyResultPath,
            $aclConcurrencyExitCodePath,
            $handshakeCoordinatorResultPath,
            $handshakeClientResultPath,
            $handshakeCoordinatorExitCodePath,
            $targetResultPath)) {
        if (-not [string]::IsNullOrEmpty($probeResultPath) -and
            (Test-Path -LiteralPath $probeResultPath -PathType Leaf)) {
            $failure += "--- $(Split-Path -Leaf $probeResultPath) ---"
            $failure += Get-Content -LiteralPath $probeResultPath
        }
    }
    $failure | Out-File -LiteralPath $sharedResultPath -Encoding utf8
    throw
}
finally {
    if ($null -ne $handshakeCoordinator -and -not $handshakeCoordinator.HasExited) {
        Stop-Process -Id $handshakeCoordinator.Id -Force -ErrorAction SilentlyContinue
    }
    if ($taskRegistered) {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    }
    if ($handshakeTaskRegistered) {
        Unregister-ScheduledTask `
            -TaskName $handshakeTaskName `
            -Confirm:$false `
            -ErrorAction SilentlyContinue
    }
    if ($callerCreated) {
        if ($null -ne $callerNamespaceAcl) {
            $callerNamespaceAcl.Dispose()
        }
        Remove-LocalUser -Name $callerAccount -ErrorAction SilentlyContinue
    }
    if ($null -ne $windowProcess -and -not $windowProcess.HasExited) {
        Stop-Process -Id $windowProcess.Id -Force -ErrorAction SilentlyContinue
    }
}
