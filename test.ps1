# Manual smoke test: verifies the broker is installed, then launches cmd.exe as LaunchAsUser.
# Run .\build.ps1 and .\Setup-LaunchAs.ps1 first. Create C:\launch-as-workspace, then
# provision it once from an elevated PowerShell:
# .\out\build\Release\launch-as-admin.exe workspace provision LaunchAsUser C:\launch-as-workspace
# WARNING: Requires installation on the current system!

function Test-BrokerServiceInstalled {
    $serviceControl = Join-Path $env:SystemRoot 'System32\sc.exe'
    $query = @(& $serviceControl query launch-as-broker 2>&1)
    if ($LASTEXITCODE -eq 0) {
        return $true
    }
    $queryText = $query | Out-String
    if ($queryText -match '(?i)failed\s+1060') {
        return $false
    }
    if ($queryText -match '(?i)failed\s+5') {
        Write-Verbose 'The service DACL denies query status; continuing so the launcher can use delegated SERVICE_START.'
        return $true
    }
    throw "Could not query launch-as-broker: $queryText"
}

if (-not (Test-BrokerServiceInstalled)) {
    Write-Host 'launch-as-broker is not installed.'
    Write-Host 'Build the project, then run .\Setup-LaunchAs.ps1 to install and create its account.'
    exit 1
}

.\out\build\Release\launch-as.exe `
    --user LaunchAsUser `
    --restrict-access `
    --workspace C:\launch-as-workspace\ `
    -- C:\Windows\System32\cmd.exe /d /k

.\out\build\Release\launch-as.exe `
    --mode interactive `
    --appcontainer-experimental `
    --user LaunchAsUser `
    --workspace C:\launch-as-workspace\ `
    -- 'C:\Program Files\PowerShell\7\pwsh.exe'

#    --share-logon-sid `
#    --allow-container-creation `
#    -- C:\Windows\System32\notepad.exe
