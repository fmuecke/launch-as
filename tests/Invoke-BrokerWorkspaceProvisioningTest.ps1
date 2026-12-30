# SPDX-FileCopyrightText: 2026 Florian Mücke
# SPDX-License-Identifier: GPL-3.0-only
# Project: https://github.com/fmuecke/launch-as

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $BinaryDirectory,
    [Parameter(Mandatory)][string] $Account
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$admin = Join-Path $BinaryDirectory 'launch-as-admin.exe'
$launcher = Join-Path $BinaryDirectory 'launch-as.exe'
$cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
$root = "$env:SystemDrive\workspace-provision-$([guid]::NewGuid().ToString('N'))"
$first = Join-Path $root 'first'
$second = Join-Path $root 'second'
$outside = Join-Path $root 'outside'
$junction = Join-Path $first 'junction'

function Assert-NativeResult {
    param([string] $File, [string[]] $Arguments, [switch] $Reject, [string] $Match)
    try {
        $ErrorActionPreference = 'Continue'
        $output = & $File @Arguments 2>&1
        $code = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = 'Stop' }
    $message = $output | Out-String
    if (($Reject -and $code -eq 0) -or (-not $Reject -and $code -ne 0) -or
        ($Match -and $message -notmatch $Match)) {
        throw "Unexpected exit $code from $File $Arguments. $message"
    }
    $message
}

function Invoke-WorkspaceAdmin {
    param([string] $Operation, [string[]] $Arguments, [switch] $Reject, [string] $Match)
    Assert-NativeResult $admin (@('workspace', $Operation, $Account) + $Arguments) -Reject:$Reject -Match $Match
}

function Wait-WorkspaceMarker {
    param([string] $Path, [Diagnostics.Process] $Client, [string] $ClientLog)
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    while (-not (Test-Path -LiteralPath $Path)) {
        if ($Client.HasExited -or [DateTime]::UtcNow -ge $deadline) {
            $diagnostic = Get-Content -LiteralPath $ClientLog, "$ClientLog.err" -Raw
            throw "Workspace job never wrote $Path. $diagnostic"
        }
        Start-Sleep -Milliseconds 100
    }
}

function Assert-WorkspaceAccountLifecycle {
    $suffix = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $name = "ws$([char]0x00e4)$suffix"
    $alternateCase = "ws$([char]0x00c4)$suffix"
    $renamed = "ws-old-$suffix"
    $workspace = Join-Path $root 'account-lifecycle'
    $null = New-Item -ItemType Directory -Path $workspace
    $probe = Join-Path $workspace 'hold-probe.exe'
    Copy-Item -LiteralPath (Join-Path $BinaryDirectory 'LauncherAppContainerProbe.exe') -Destination $probe
    $log = Join-Path $root 'account-lifecycle.log'
    $client = $null
    try {
        $null = Assert-NativeResult $admin @('create', $name)
        $oldSid = (Get-LocalUser -Name $name).SID.Value
        $null = Assert-NativeResult $admin @('workspace', 'provision', $name, $workspace)
        $arguments = @('--user', $name, '--appcontainer-experimental', '--workspace', $workspace,
            '--', $probe, '--hold-workspace', '-')
        $client = Start-Process -FilePath $launcher -ArgumentList $arguments -PassThru -NoNewWindow `
            -RedirectStandardOutput $log -RedirectStandardError "$log.err"
        $null = $client.Handle
        Wait-WorkspaceMarker (Join-Path $workspace 'ready.txt') $client $log
        $null = Assert-NativeResult $admin @('workspace', 'revoke', $alternateCase, $workspace) `
            -Reject -Match 'active sessions'
        Set-Content -LiteralPath (Join-Path $workspace 'release.txt') -Value 'release'
        if (-not $client.WaitForExit(20000) -or $client.ExitCode -ne 0) {
            throw "Could not finish the account lifecycle job. $(Get-Content -LiteralPath $log, "$log.err" -Raw)"
        }

        Rename-LocalUser -Name $name -NewName $renamed
        $null = New-LocalUser -Name $name -NoPassword -Disabled
        $null = Assert-NativeResult $admin @('workspace', 'revoke', $name, $workspace)
        if ((Get-Acl -LiteralPath $workspace).Sddl -match [regex]::Escape($oldSid)) {
            throw 'The broker left the previous account workspace grant behind.'
        }
        $null = Assert-NativeResult $admin @('create', $name, '--takeover', '--force')
        $null = Assert-NativeResult $admin @('delete', $name, '--force')
    }
    finally {
        if ($null -ne $client) {
            if (-not $client.HasExited) { Stop-Process -Id $client.Id -Force -ErrorAction SilentlyContinue }
            $client.Dispose()
        }
        foreach ($testAccount in @($name, $renamed)) {
            Remove-LocalUser -Name $testAccount -ErrorAction SilentlyContinue
        }
    }
}

try {
    $null = New-Item -ItemType Directory -Path $root
    $null = Assert-NativeResult 'icacls.exe' @(
        $root, '/inheritance:r', '/grant', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-1-0:RX', '/Q')
    $null = New-Item -ItemType Directory -Path (Join-Path $first 'existing'), $second, $outside
    $firstFile = Join-Path $first 'existing\old.txt'
    Set-Content -LiteralPath $firstFile -Value 'original'
    $probe = Join-Path $first 'hold-probe.exe'
    $secondProbe = Join-Path $second 'hold-probe.exe'
    Copy-Item -LiteralPath (Join-Path $BinaryDirectory 'LauncherAppContainerProbe.exe') -Destination $probe
    Copy-Item -LiteralPath $probe -Destination $secondProbe
    $secondRelease = Join-Path $second 'release.txt'
    Set-Content -LiteralPath $secondRelease -Value 'release'

    $accountSid = (Get-LocalUser -Name $Account).SID.Value
    $manual = Join-Path $first 'independent-grant'
    $null = New-Item -ItemType Directory -Path $manual
    $null = Assert-NativeResult 'icacls.exe' @($manual, '/grant', ('*{0}:(OI)(CI)M' -f $accountSid), '/Q')
    $manualFile = Join-Path $manual 'before.txt'
    Set-Content -LiteralPath $manualFile -Value 'independently granted'
    $manualAcl = (Get-Acl -LiteralPath $manualFile).Sddl
    $foreign = Join-Path $outside 'foreign.txt'
    Set-Content -LiteralPath $foreign -Value 'external file'
    $foreignAcl = (Get-Acl -LiteralPath $foreign).Sddl
    $null = New-Item -ItemType HardLink -Path (Join-Path $first 'hardlink.txt') -Value $foreign
    $null = Assert-NativeResult $cmd @('/d', '/c', 'mklink', '/J', $junction, $outside)
    $protected = Join-Path $first 'protected.txt'
    Set-Content -LiteralPath $protected -Value 'protected'
    $null = Assert-NativeResult 'icacls.exe' @($protected, '/inheritance:d', '/Q')
    $protectedAcl = (Get-Acl -LiteralPath $protected).Sddl

    foreach ($mode in @('--restrict-access', '--appcontainer-experimental')) {
        $null = Assert-NativeResult $launcher @('--user', $Account, $mode,
            '--', $cmd, '/d', '/c', 'exit', '0') -Reject -Match 'Specify --workspace'
    }

    $enrollmentDirectory = Join-Path $env:ProgramData 'launch-as\enrollments'
    $enrollmentFiles = @(Get-ChildItem -LiteralPath $enrollmentDirectory -File -Name)
    $null = Invoke-WorkspaceAdmin 'revoke' @($first)
    $null = Invoke-WorkspaceAdmin 'provision' @("$first\")
    $rootAcl = (Get-Acl -LiteralPath $first).Sddl
    $childAcl = (Get-Acl -LiteralPath $firstFile).Sddl
    $null = Invoke-WorkspaceAdmin 'provision' @($first)
    if ((Get-Acl -LiteralPath $first).Sddl -ne $rootAcl -or
        (Get-Acl -LiteralPath $firstFile).Sddl -ne $childAcl) {
        throw 'Repeating provisioning changed an existing workspace grant.'
    }
    if ((Get-Acl -LiteralPath $firstFile).Sddl -notmatch [regex]::Escape($accountSid)) {
        throw 'The existing child did not receive the workspace grant.'
    }
    if ((Get-Acl -LiteralPath $foreign).Sddl -ne $foreignAcl -or
        (Get-Acl -LiteralPath $protected).Sddl -ne $protectedAcl) {
        throw 'Provisioning changed a protected or external hard-linked ACL.'
    }
    Restart-Service -Name 'launch-as-broker'
    foreach ($mode in @('--restrict-access', '--appcontainer-experimental')) {
        $null = Assert-NativeResult $launcher @('--user', $Account, $mode, '--workspace', $first, '--',
            $cmd, '/d', '/c', 'cd') -Match ([regex]::Escape($first))
        $null = Assert-NativeResult $launcher @('--user', $Account, $mode, '--workspace', $second,
            '--', $cmd, '/d', '/c', 'exit', '0') -Reject
    }
    $null = Invoke-WorkspaceAdmin 'provision' @($second)
    if (Compare-Object $enrollmentFiles @(Get-ChildItem -LiteralPath $enrollmentDirectory -File -Name)) {
        throw 'Workspace provisioning created an enrollment record.'
    }
    $null = Assert-NativeResult $launcher @('--user', $Account, '--restrict-access',
        '--workspace', $second, '--', $cmd, '/d', '/c', 'cd') -Match ([regex]::Escape($second))
    $null = Assert-NativeResult $launcher @('--user', $Account, '--restrict-access',
        '--workspace', $first, '--', $cmd, '/d', '/c',
        '(echo changed)>existing\old.txt && ren existing\old.txt renamed.txt && del existing\renamed.txt && echo new>new.txt')
    $new = Join-Path $first 'new.txt'
    if ((Test-Path -LiteralPath $firstFile) -or
        (Get-Acl -LiteralPath $new).Sddl -notmatch [regex]::Escape($accountSid)) {
        throw 'Workspace root creation or descendant editing failed.'
    }
    $null = Assert-NativeResult $launcher @('--user', $Account, '--workspace', $second,
        '--', $cmd, '/d', '/c', "type $new && type release.txt") -Match '(?s)new.*release'

    $log = Join-Path $root 'active.log'
    $arguments = @('--user', $Account, '--appcontainer-experimental', '--workspace', $first,
        '--', $probe, '--hold-workspace', $secondRelease)
    $client = Start-Process -FilePath $launcher -ArgumentList $arguments -PassThru -NoNewWindow `
        -RedirectStandardOutput $log -RedirectStandardError "$log.err"
    $null = $client.Handle
    try {
        Wait-WorkspaceMarker (Join-Path $first 'ready.txt') $client $log
        $activeAcl = (Get-Acl -LiteralPath $first).Sddl
        $null = Invoke-WorkspaceAdmin 'provision' @($first) -Reject -Match 'active sessions'
        $null = Invoke-WorkspaceAdmin 'revoke' @($first) -Reject -Match 'active sessions'
        $null = Invoke-WorkspaceAdmin 'revoke' @($second) -Reject -Match 'active sessions'
        if ((Get-Acl -LiteralPath $first).Sddl -ne $activeAcl) {
            throw 'Rejected workspace commands changed the active workspace ACL.'
        }
        $sidPattern = 'AppContainer SID: (S-1-15-2-(?:\d+-)*\d+)'
        $secondOutput = Assert-NativeResult $launcher @('--user', $Account,
            '--appcontainer-experimental', '--workspace', $second, '--', $secondProbe,
            '--hold-workspace', $new) -Match $sidPattern
        if ($client.HasExited) { throw 'The first AppContainer exited before the isolation check finished.' }
        Set-Content -LiteralPath (Join-Path $first 'release.txt') -Value 'release'
        if (-not $client.WaitForExit(20000) -or $client.ExitCode -ne 0) {
            throw "The first workspace job did not finish successfully. $(Get-Content -LiteralPath $log, "$log.err" -Raw)"
        }
        $firstSid = [regex]::Match((Get-Content -LiteralPath $log -Raw), $sidPattern)
        $secondSid = [regex]::Match($secondOutput, $sidPattern)
        if (-not $firstSid.Success -or $firstSid.Groups[1].Value -eq $secondSid.Groups[1].Value) {
            throw 'The two AppContainer workspaces did not use distinct package SIDs.'
        }
        Write-Host 'AppContainer access was isolated between two provisioned workspaces.'
    }
    finally {
        if (-not $client.HasExited) { Stop-Process -Id $client.Id -Force -ErrorAction SilentlyContinue }
        $client.Dispose()
    }
    $null = Invoke-WorkspaceAdmin 'revoke' @($second)

    Rename-Item -LiteralPath $first -NewName 'moved'
    $moved = Join-Path $root 'moved'
    $null = New-Item -ItemType Directory -Path $first
    $replacementAcl = (Get-Acl -LiteralPath $first).Sddl
    $null = Assert-NativeResult $launcher @('--user', $Account, '--restrict-access',
        '--workspace', $first, '--', $cmd, '/d', '/c', 'exit', '0') -Reject
    $null = Invoke-WorkspaceAdmin 'revoke' @($first)
    if ((Get-Acl -LiteralPath $first).Sddl -ne $replacementAcl) {
        throw 'Revoking the stale workspace changed its replacement ACL.'
    }
    if ((Get-Acl -LiteralPath (Join-Path $moved 'new.txt')).Access | Where-Object {
            $_.IsInherited -and $_.IdentityReference.Translate(
                [Security.Principal.SecurityIdentifier]).Value -eq $accountSid
        }) {
        throw 'Revoking the original path did not remove the inherited grant from the moved directory.'
    }
    $null = Invoke-WorkspaceAdmin 'revoke' @($moved)
    if ((Get-Acl -LiteralPath (Join-Path $moved 'independent-grant\before.txt')).Sddl -ne $manualAcl -or
        (Get-Acl -LiteralPath (Join-Path $moved 'protected.txt')).Sddl -ne $protectedAcl -or
        (Get-Acl -LiteralPath $foreign).Sddl -ne $foreignAcl) {
        throw 'Workspace propagation changed an independent, protected, or hard-linked ACL.'
    }

    $manualRoot = Join-Path $root 'administrator-managed'
    $null = New-Item -ItemType Directory -Path $manualRoot
    $null = Assert-NativeResult 'icacls.exe' @($manualRoot, '/grant',
        ('*{0}:(RX,WD,AD,WEA,WA)' -f $accountSid), '/grant',
        ('*{0}:(OI)(CI)(IO)M' -f $accountSid), '/Q')
    $manualRootChild = Join-Path $manualRoot 'existing.txt'
    Set-Content -LiteralPath $manualRootChild -Value 'administrator-managed grant'
    $manualRootBefore = (Get-Acl -LiteralPath $manualRoot).Sddl
    $manualChildBefore = (Get-Acl -LiteralPath $manualRootChild).Sddl
    $null = Invoke-WorkspaceAdmin 'revoke' @($manualRoot)
    $null = Invoke-WorkspaceAdmin 'provision' @($manualRoot)
    $null = Invoke-WorkspaceAdmin 'revoke' @($manualRoot)
    if ((Get-Acl -LiteralPath $manualRoot).Sddl -ne $manualRootBefore -or
        (Get-Acl -LiteralPath $manualRootChild).Sddl -ne $manualChildBefore) {
        throw 'Workspace revocation removed permissions established by the administrator.'
    }

    $deleted = Join-Path $root 'deleted-workspace'
    $null = New-Item -ItemType Directory -Path $deleted
    $null = Invoke-WorkspaceAdmin 'provision' @($deleted)
    Remove-Item -LiteralPath $deleted
    $null = Invoke-WorkspaceAdmin 'revoke' @($deleted)

    $relocated = Join-Path $root 'relocated-workspace'
    $protectedDestination = Join-Path $env:ProgramData (Split-Path -Leaf $root)
    $null = New-Item -ItemType Directory -Path $relocated
    Set-Content -LiteralPath (Join-Path $relocated 'child.txt') -Value 'test grant cleanup after a move'
    $null = Invoke-WorkspaceAdmin 'provision' @($relocated)
    try {
        Move-Item -LiteralPath $relocated -Destination $protectedDestination
        $null = Invoke-WorkspaceAdmin 'revoke' @($relocated)
        foreach ($path in @($protectedDestination, (Join-Path $protectedDestination 'child.txt'))) {
            if ((Get-Acl -LiteralPath $path).Sddl -match [regex]::Escape($accountSid)) {
                throw "Revocation left the recorded grant on $path."
            }
        }
    }
    finally {
        if (Test-Path -LiteralPath $protectedDestination) {
            Remove-Item -LiteralPath (Join-Path $protectedDestination 'child.txt') -Force
            [IO.Directory]::Delete($protectedDestination)
        }
    }

    $caseParent = Join-Path $root 'case-sensitive'
    $null = New-Item -ItemType Directory -Path $caseParent
    try {
        $ErrorActionPreference = 'Continue'
        $caseResult = & fsutil.exe file setCaseSensitiveInfo $caseParent enable 2>&1
        $caseExit = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = 'Stop' }
    if ($caseExit -eq 0) {
        $upper = Join-Path $caseParent 'Repo'
        $lower = Join-Path $caseParent 'repo'
        [IO.Directory]::CreateDirectory($upper) | Out-Null
        [IO.Directory]::CreateDirectory($lower) | Out-Null
        $null = Invoke-WorkspaceAdmin 'provision' @($upper)
        $upperAcl = (Get-Acl -LiteralPath $upper).Sddl
        $null = Invoke-WorkspaceAdmin 'revoke' @($lower)
        if ((Get-Acl -LiteralPath $upper).Sddl -ne $upperAcl) {
            throw 'Revocation changed the ACL of a case-distinct workspace.'
        }
        $null = Invoke-WorkspaceAdmin 'provision' @($lower)
        $lowerAcl = (Get-Acl -LiteralPath $lower).Sddl
        $null = Invoke-WorkspaceAdmin 'revoke' @($upper)
        if ((Get-Acl -LiteralPath $lower).Sddl -ne $lowerAcl -or
            (Get-Acl -LiteralPath $upper).Sddl -match [regex]::Escape($accountSid)) {
            throw 'Revocation did not select the intended workspace identity.'
        }
        $null = Invoke-WorkspaceAdmin 'revoke' @($lower)
        Write-Host 'Case-sensitive workspace revocation passed.'
    }
    else {
        Write-Host "Case-sensitive workspace test skipped because enabling it failed. $caseResult"
    }

    $denied = Join-Path $root 'denied'
    $null = New-Item -ItemType Directory -Path $denied
    $null = Assert-NativeResult 'icacls.exe' @($denied, '/deny', ('*{0}:(WD)' -f $accountSid), '/Q')
    $deniedAcl = (Get-Acl -LiteralPath $denied).Sddl
    $null = Invoke-WorkspaceAdmin 'provision' @($denied) -Reject
    if ((Get-Acl -LiteralPath $denied).Sddl -ne $deniedAcl) {
        throw 'A failed provision left an account grant on the workspace.'
    }
    $null = Invoke-WorkspaceAdmin 'revoke' @($denied)
    Assert-WorkspaceAccountLifecycle
    Write-Host 'Workspace ACL provisioning, launch, and revocation passed.'
}
finally {
    if (Test-Path -LiteralPath $root) {
        $resolved = (Resolve-Path -LiteralPath $root).ProviderPath
        if ($resolved -ne $root -or (Split-Path -Leaf $resolved) -notmatch '^workspace-provision-[a-f0-9]{32}$') {
            throw "Unexpected workspace provisioning fixture path: $resolved"
        }
        foreach ($link in @($junction, (Join-Path $root 'moved\junction'))) {
            if (Test-Path -LiteralPath $link) { [IO.Directory]::Delete($link) }
        }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
