# SPDX-FileCopyrightText: 2026 Florian Mücke
# SPDX-License-Identifier: GPL-3.0-only
# Project: https://github.com/fmuecke/launch-as

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $BuildDirectory,

    [Parameter()]
    [ValidateSet('Debug', 'Release')]
    [string] $Configuration = 'Release'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repositoryRoot = Split-Path -Parent $PSScriptRoot
$runRoot = Join-Path $repositoryRoot 'out\windows-sandbox-integration'
$windowsSandboxTestModuleUri = 'https://gist.githubusercontent.com/fmuecke/2a53528dba05cd208c2cfbef2c547e2a/raw/499128a7989340fc6e929b4693c5824002dd0593/WindowsSandboxTest.psm1'
$windowsSandboxTestModuleSha256 = 'A4A1813B857E634D071D80155A3296003FB8B6C77280831C86B7AC96852AAF8F'
# Keyed by hash so a pin change never reuses another revision's cached bytes.
$windowsSandboxTestModulePath = Join-Path $runRoot "WindowsSandboxTest-$windowsSandboxTestModuleSha256.psm1"
$windowsSandboxTestDownloadPath = "$windowsSandboxTestModulePath.download"

$null = New-Item -ItemType Directory -Path $runRoot -Force
if (Test-Path -LiteralPath $windowsSandboxTestModulePath -PathType Leaf) {
    $moduleHash = (Get-FileHash -LiteralPath $windowsSandboxTestModulePath -Algorithm SHA256).Hash
    if ($moduleHash -ne $windowsSandboxTestModuleSha256) {
        throw "Cached WindowsSandboxTest module hash mismatch. Expected $windowsSandboxTestModuleSha256, got $moduleHash."
    }
}
else {
    try {
        Invoke-WebRequest -Uri $windowsSandboxTestModuleUri -OutFile $windowsSandboxTestDownloadPath
        $downloadedHash = (Get-FileHash -LiteralPath $windowsSandboxTestDownloadPath -Algorithm SHA256).Hash
        if ($downloadedHash -ne $windowsSandboxTestModuleSha256) {
            throw "WindowsSandboxTest module hash mismatch. Expected $windowsSandboxTestModuleSha256, got $downloadedHash."
        }
        Move-Item -LiteralPath $windowsSandboxTestDownloadPath `
            -Destination $windowsSandboxTestModulePath -Force
    }
    finally {
        if (Test-Path -LiteralPath $windowsSandboxTestDownloadPath) {
            Remove-Item -LiteralPath $windowsSandboxTestDownloadPath -Force
        }
    }
}
Import-Module $windowsSandboxTestModulePath -Force

$configurationDirectory = Join-Path $BuildDirectory $Configuration
$artifactPaths = @(
    (Join-Path $configurationDirectory 'LauncherBrokerAuditTests.exe')
    (Join-Path $configurationDirectory 'LauncherBrokerAccountProvisioningTests.exe')
    (Join-Path $configurationDirectory 'LauncherBrokerServiceInstallerTests.exe')
    (Join-Path $configurationDirectory 'LauncherBrokerProcessLauncherTests.exe')
    (Join-Path $configurationDirectory 'launch-as-broker.exe')
)
foreach ($artifactPath in $artifactPaths) {
    if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) {
        throw "The sandbox integration-test artifact does not exist: $artifactPath"
    }
}

$successMarker = 'launch-as Windows Sandbox integration tests passed'
$sandboxResult = Invoke-WindowsSandboxTest `
    -RunRoot $runRoot `
    -ArtifactPath $artifactPaths `
    -PassThru `
    -TestScript {
        param($sandbox)

        $auditTestPath = Join-Path $sandbox.GuestMountPath 'LauncherBrokerAuditTests.exe'
        $accountTestPath = Join-Path `
            $sandbox.GuestMountPath `
            'LauncherBrokerAccountProvisioningTests.exe'
        $installerTestPath = Join-Path `
            $sandbox.GuestMountPath `
            'LauncherBrokerServiceInstallerTests.exe'
        $brokerPath = Join-Path $sandbox.GuestMountPath 'launch-as-broker.exe'
        $testCases = @(
            [PSCustomObject]@{
                Name       = 'Broker session privilege test'
                Executable = Join-Path $sandbox.GuestMountPath 'LauncherBrokerProcessLauncherTests.exe'
                Arguments  = @('--session-privilege')
                ResultFile = 'session-privilege-result.txt'
                Marker     = 'Broker session privilege tests passed'
            }
            [PSCustomObject]@{
                Name       = 'Broker audit integration test'
                Executable = $auditTestPath
                Arguments  = @()
                ResultFile = 'audit-result.txt'
                Marker     = 'Broker audit integration tests passed'
            }
            [PSCustomObject]@{
                Name       = 'Broker account-provisioning integration test'
                Executable = $accountTestPath
                Arguments  = @()
                ResultFile = 'account-provisioning-result.txt'
                Marker     = 'Broker account-provisioning integration tests passed'
            }
            [PSCustomObject]@{
                Name       = 'Broker service-installer integration test'
                Executable = $installerTestPath
                Arguments  = @($brokerPath)
                ResultFile = 'service-installer-result.txt'
                Marker     = 'Broker service-installer integration tests passed'
            }
        )
        foreach ($testCase in $testCases) {
            $resultPath = Join-Path $sandbox.HostDirectory $testCase.ResultFile
            $guestResultPath = Join-Path $sandbox.GuestMountPath $testCase.ResultFile
            $argumentText = @(
                foreach ($argument in $testCase.Arguments) {
                    '"' + $argument.Replace('"', '""') + '"'
                }
            )
            $argumentSuffix = if ($argumentText.Count -eq 0) {
                ''
            }
            else {
                ' ' + ($argumentText -join ' ')
            }
            # A shared image can inherit host Low/Medium labels and lower the SYSTEM token's
            # integrity. A guest-local copy inherits guest security instead; results stay shared.
            $guestExecutablePath = '%TEMP%\' + [IO.Path]::GetFileName($testCase.Executable)
            $testCommand = (
                'cmd.exe /d /s /c "copy /b /y "{0}" "{1}" > "{3}" 2>&1 && ' +
                '"{1}"{2} >> "{3}" 2>&1"'
            ) -f $testCase.Executable, $guestExecutablePath, $argumentSuffix, $guestResultPath
            $execution = & $sandbox.InvokeCommand `
                -Command $testCommand `
                -Phase $testCase.Name `
                -CaptureFailure
            if (-not (Test-Path -LiteralPath $resultPath -PathType Leaf)) {
                throw "$($testCase.Name) did not create $resultPath.`n$($execution.Output)"
            }
            $result = Get-Content -LiteralPath $resultPath -Raw
            if ($execution.ExitCode -ne 0) {
                throw "$($testCase.Name) failed with exit code $($execution.ExitCode).`n$result"
            }
            $markerPattern = '(?m)^{0}\s*$' -f [regex]::Escape($testCase.Marker)
            if ($result -notmatch $markerPattern) {
                throw "$($testCase.Name) did not report success.`n$result"
            }
            Write-Output $result.TrimEnd()
        }
        Write-Output $successMarker
    }

$sandboxOutput = $sandboxResult.Output | Out-String
if ($sandboxOutput -notmatch [regex]::Escape($successMarker)) {
    throw "Windows Sandbox integration tests did not report their success marker. Output:`n$sandboxOutput"
}
Write-Output $sandboxOutput.TrimEnd()
Write-Host "Windows Sandbox artifacts retained at $($sandboxResult.HostDirectory)"
