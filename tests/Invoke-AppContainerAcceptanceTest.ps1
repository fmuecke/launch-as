# SPDX-FileCopyrightText: 2026 Florian Mücke
# SPDX-License-Identifier: GPL-3.0-only
# Project: https://github.com/fmuecke/launch-as

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $Account,
    [Parameter(Mandatory)][string] $LauncherPath,
    [Parameter(Mandatory)][string] $WorkspaceParent
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$probe = Join-Path (Split-Path -Parent $LauncherPath) 'LauncherAppContainerProbe.exe'
$unconfinedProbe = $probe
$scope = $WorkspaceParent
$work = Join-Path $scope 'work'
$outside = Join-Path $scope 'outside'
New-Item -ItemType Directory -Path $work, $outside -Force | Out-Null
$probe = Join-Path $work 'probe.exe'
& icacls.exe $outside /grant "${Account}:(OI)(CI)M" /Q
if ($LASTEXITCODE -ne 0) { throw 'Could not grant target account fixture access.' }
& icacls.exe $work /setintegritylevel 'M' /T /Q
if ($LASTEXITCODE -ne 0) { throw 'Could not set fixture baseline.' }
$output = & $LauncherPath --user $Account --workspace $work -- $unconfinedProbe --check-modify $work 2>&1
$exitCode = $LASTEXITCODE
$output | Write-Host
if ($exitCode -ne 0) { throw 'The workspace is not a Modify-only fixture.' }
function Initialize-ManagedWorkspaceFiles([string] $Workspace) {
    # Existing contents belong to the managed account, while the root remains Modify-only.
    $command = ('mkdir existing & copy /Y "{0}" probe.exe >nul & ' +
        'echo existing>existing\old.txt & echo previous workspace>outside.txt & ' +
        'if not exist "%USERPROFILE%\appcontainer-existing" mkdir "%USERPROFILE%\appcontainer-existing"') -f $unconfinedProbe
    $output = & $LauncherPath --user $Account --workspace $Workspace -- `
        C:\Windows\System32\cmd.exe /d /c $command 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'Could not create managed-account-owned workspace fixtures.' }
    $output | Write-Host
    $output = & $LauncherPath --user $Account --workspace $Workspace -- `
        C:\Windows\System32\cmd.exe /d /c 'echo history>"%USERPROFILE%\appcontainer-existing\history.txt"' 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the existing profile fixture.' }
    $output | Write-Host
}
Initialize-ManagedWorkspaceFiles $work
# The folder owner can prepare this label; the created file then inherits Low.
& icacls.exe $outside /setintegritylevel '(OI)(CI)L' /Q
if ($LASTEXITCODE -ne 0) { throw 'Could not establish the Low outside-directory baseline.' }
# A Low outside file owned by the managed account isolates the AppContainer ACL check from MIC.
$output = & $LauncherPath --user $Account --workspace $outside -- `
    C:\Windows\System32\cmd.exe /d /c 'echo outside>outside.txt' 2>&1
if ($LASTEXITCODE -ne 0) { throw 'Could not create the managed-account-owned outside file.' }
$output | Write-Host
$outsideFile = Join-Path $outside 'outside.txt'
$expectedOwner = ([Security.Principal.NTAccount]::new("$env:COMPUTERNAME\$Account")).Translate(
    [Security.Principal.SecurityIdentifier]).Value
if ((Get-Acl $outsideFile).GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $expectedOwner) {
    throw 'Outside fixture is not owned by the managed account.'
}
$outsideAcl = (Get-Acl $outsideFile).Sddl
# SYSTEM propagation must leave the external file behind a hard link untouched.
Set-Content (Join-Path $outside 'shared.txt') 'caller-owned shared file'
$sharedAcl = (Get-Acl (Join-Path $outside 'shared.txt')).Sddl
New-Item -ItemType HardLink -Path (Join-Path $work 'hardlink.txt') -Value (Join-Path $outside 'shared.txt') | Out-Null
& cmd.exe /d /c mklink /J (Join-Path $work 'junction') $outside
if ($LASTEXITCODE -ne 0) { throw 'Could not create junction fixture.' }

$callerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function New-ProtectedCanary([string] $Path) {
    Set-Content $Path 'protected child'
    & icacls.exe $Path /inheritance:r /grant:r "*${callerSid}:F" '*S-1-5-18:F' /deny "${Account}:F" /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not protect the child canary.' }
    return (Get-Acl $Path).Sddl
}
$protectedPath = Join-Path $work 'protected.txt'
$protectedAcl = New-ProtectedCanary $protectedPath

$publicAcl = (Get-Acl -LiteralPath $env:PUBLIC).Sddl
$profilesParent = Split-Path -Parent $env:PUBLIC
$profilesParentAcl = (Get-Acl -LiteralPath $profilesParent).Sddl
$names = @()
$containerSids = @()
foreach ($capability in @('', 'internetClient', 'S-1-15-3-1')) {
    $options = @('--appcontainer-experimental')
    $expected = 'minimal'
    if ($capability) { $options += @('--appcontainer-capability', $capability); $expected = 'capability' }
    $output = & $LauncherPath --user $Account @options --workspace $work -- $probe $work $outside $expected 2>&1
    $exitCode = $LASTEXITCODE
    $text = $output | Out-String
    $output | Write-Host
    if ($exitCode -ne 0 -or $text -notmatch 'AppContainer token, file, process and descendant probes passed') {
        & icacls.exe (Split-Path -Parent $env:PUBLIC) | Write-Host
        throw "AppContainer acceptance failed for '$capability' (exit $exitCode)."
    }
    if ($text -notmatch 'AppContainer: (launch-as-[0-9a-f]{48})') { throw 'Missing AppContainer identity.' }
    $names += $Matches[1]
    if ($text -notmatch 'AppContainer SID: (S-1-15-2-(?:\d+-)*\d+)') { throw 'Missing AppContainer SID.' }
    $containerSids += $Matches[1]
}
if ($names[0] -eq $names[1] -or $names[1] -ne $names[2]) { throw 'Capability identities are not stable and distinct.' }
if ((Get-Acl -LiteralPath $env:PUBLIC).Sddl -ne $publicAcl) {
    throw 'AppContainer traversal setup changed the Public profile ACL.'
}

# Relaunch must prepare both managed-account-owned and caller-owned files between leases.
New-Item -ItemType Directory -Path (Join-Path $work 'late') | Out-Null
Set-Content (Join-Path $work 'late\inherited.txt') 'caller-owned directory and file'
$moveStaging = Join-Path $scope 'move-staging'
$null = New-Item -ItemType Directory -Path $moveStaging
& icacls.exe $moveStaging /grant "${Account}:(OI)(CI)M" /Q
if ($LASTEXITCODE -ne 0) { throw 'Could not grant access to the move staging directory.' }
$moved = Join-Path $moveStaging 'moved-in.txt'
Set-Content $moved 'keep original permissions'
$movedAcl = (Get-Acl $moved).Sddl
Move-Item -LiteralPath $moved -Destination $work
$output = & $LauncherPath --user $Account --workspace $moveStaging -- `
    C:\Windows\System32\cmd.exe /d /c 'echo moved>managed-moved-in.txt' 2>&1
if ($LASTEXITCODE -ne 0) { throw 'Could not create the managed moved-in fixture.' }
$output | Write-Host
Move-Item -LiteralPath (Join-Path $moveStaging 'managed-moved-in.txt') -Destination $work
$output = & $LauncherPath --user $Account --appcontainer-experimental --workspace $work -- `
    $probe --check-relaunch $work 2>&1
$exitCode = $LASTEXITCODE
$output | Write-Host
if ($exitCode -ne 0 -or ($output | Out-String) -notmatch 'AppContainer inheritance and relaunch propagation probes passed' -or
    (Get-Acl (Join-Path $work 'moved-in.txt')).Sddl -ne $movedAcl) {
    throw 'AppContainer relaunch failed propagation or left a grant on the caller-owned file.'
}

# A directory without workspace rights cannot be used as a workspace.
$second = Join-Path $scope 'second-work'
New-Item -ItemType Directory -Path $second -Force | Out-Null
$secondAcl = (Get-Acl $second).Sddl
try {
    $ErrorActionPreference = 'Continue'
    $output = & $LauncherPath --user $Account --appcontainer-experimental --workspace $second -- `
        C:\Windows\System32\cmd.exe /d /c exit 0 2>&1
} finally { $ErrorActionPreference = 'Stop' }
if ($LASTEXITCODE -eq 0 -or (Get-Acl $second).Sddl -ne $secondAcl) {
    throw 'The broker accepted a workspace without account access or changed its ACL.'
}
$output | Write-Host

# Check a system console executable independently of the native probe runtime.
$output = & $LauncherPath --user $Account --appcontainer-experimental --workspace $work -- `
    C:\Windows\System32\cmd.exe /d /c cd 2>&1
$exitCode = $LASTEXITCODE
$output | Write-Host
if ($exitCode -ne 0 -or ($output | Out-String) -notmatch [regex]::Escape($work)) {
    throw "AppContainer cmd.exe did not start in the workspace (exit $exitCode)."
}

# An explicit inheritable Medium label cannot be assigned to new files by a Low creator.
# Minimal AppContainer preparation must preserve that policy instead of lowering it.
$mediumInheritance = Join-Path $work 'medium-inheritance'
$null = New-Item -ItemType Directory -Path $mediumInheritance
$output = & icacls.exe $mediumInheritance /setintegritylevel '(OI)(CI)M' /Q
$exitCode = $LASTEXITCODE
$output | Write-Host
if ($exitCode -ne 0) { throw 'Could not create the explicit label fixture.' }
$output = & $LauncherPath --user $Account --appcontainer-experimental --workspace $work -- `
    $probe --check-medium-create-denied $mediumInheritance 2>&1
$exitCode = $LASTEXITCODE
$output | Write-Host
if ($exitCode -ne 0 -or ($output | Out-String) -notmatch 'Explicit inheritable Medium label preserved') {
    throw 'AppContainer preparation did not preserve explicit integrity policy.'
}

# A broker metadata operation must not turn a read-only workspace into an allowed one.
$readOnly = Join-Path $scope 'readonly-work'
New-Item -ItemType Directory $readOnly -Force | Out-Null
$callerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& icacls.exe $readOnly /inheritance:r /grant "*${callerSid}:F" '*S-1-5-18:F' "${Account}:RX" /Q | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not create the read-only workspace fixture.' }
$readOnlyAcl = (Get-Acl $readOnly).Sddl
$lastEvent = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'launch-as-broker' } -MaxEvents 1
foreach ($mode in @('console', 'interactive')) {
    foreach ($restriction in @('--appcontainer-experimental', '--restrict-access')) {
        try {
            $ErrorActionPreference = 'Continue'
            $output = & $LauncherPath --user $Account --mode $mode $restriction --workspace $readOnly -- `
                C:\Windows\System32\cmd.exe /d /c exit 0 2>&1
        } finally { $ErrorActionPreference = 'Stop' }
        $exitCode = $LASTEXITCODE
        # Compare the native messages before PowerShell wraps ErrorRecord output for display.
        $message = ($output | ForEach-Object { $_.ToString() }) -join "`n"
        if ($exitCode -eq 0 -or (Get-Acl $readOnly).Sddl -ne $readOnlyAcl -or
            -not $message.Contains("Workspace '$readOnly' is missing write access for '$Account'.") -or
            -not $message.Contains('launch-as-admin workspace provision')) {
            throw "The $mode $restriction launch did not explain the missing workspace access. $message"
        }
        if ($restriction -eq '--appcontainer-experimental') {
            $aclEvent = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'launch-as-broker' } -MaxEvents 20 |
                Where-Object {
                    $_.RecordId -gt $lastEvent.RecordId -and @($_.Properties | ForEach-Object Value |
                        Where-Object { $_ -like 'readScopePath=*\readonly-work (missing write access)' }).Count -gt 0
                } | Select-Object -First 1
            if ($null -eq $aclEvent) { throw "The $mode AppContainer rejection did not audit the workspace ACL failure." }
            $lastEvent = $aclEvent
        }
        Write-Host $message
    }
}

# Non-capability SIDs must fail without falling back to an unrestricted launch.
try {
    $ErrorActionPreference = 'Continue'
    $output = & $LauncherPath --user $Account --appcontainer-experimental --appcontainer-capability 'S-1-5-18' `
        --workspace $work -- C:\Windows\System32\cmd.exe /d /c exit 0 2>&1
} finally { $ErrorActionPreference = 'Stop' }
if ($LASTEXITCODE -eq 0) { throw 'A non-capability SID was accepted.' }
$output | Write-Host
try {
    $ErrorActionPreference = 'Continue'
    $output = & $LauncherPath --user $Account --appcontainer-experimental --workspace C:\Windows -- `
        C:\Windows\System32\cmd.exe /d /c exit 0 2>&1
} finally { $ErrorActionPreference = 'Stop' }
if ($LASTEXITCODE -eq 0) { throw 'A protected system workspace was prepared.' }
$output | Write-Host
if ((Get-Content (Join-Path $outside 'outside.txt') -Raw).Trim() -ne 'outside') { throw 'Outside file changed.' }
if ((Get-Acl $outsideFile).Sddl -ne $outsideAcl) { throw 'Outside ACL changed through an alias.' }
if ((Get-Acl (Join-Path $outside 'shared.txt')).Sddl -ne $sharedAcl) { throw 'A foreign-owned hard-link ACL changed.' }
if ((Get-Acl $protectedPath).Sddl -ne $protectedAcl) { throw 'The broker changed an unauthorized child ACL.' }
if ((Get-Acl -LiteralPath $profilesParent).Sddl -ne $profilesParentAcl) {
    throw 'The console jobs left profile-parent traversal grants.'
}
foreach ($path in @($work, (Join-Path $work 'existing\old.txt'))) {
    $sddl = (Get-Acl -LiteralPath $path).Sddl
    foreach ($sid in $containerSids) {
        if ($sddl.Contains($sid)) { throw "Workspace path still grants ${sid}: $path" }
    }
}
$output = & $LauncherPath --user $Account --workspace $work -- `
    $unconfinedProbe --check-profile-lease-cleanup @containerSids 2>&1
$exitCode = $LASTEXITCODE
$output | Write-Host
if ($exitCode -ne 0 -or ($output | Out-String) -notmatch 'AppContainer profile lease cleanup passed') {
    throw "Profile lease cleanup check failed (exit $exitCode)."
}
Write-Host 'AppContainer installed acceptance passed'
