#Requires -Version 5.1
# avd-swarm fixed Run Command script: read-only AVD and Azure Arc service diagnostics.
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
# Strictly parameterless and pinned by SHA-256 in catalog/actions/host.arc-diagnostics.yml.
<#
.SYNOPSIS
Collects read-only service status for core AVD and Azure Connected Machine agent services without emitting hostnames, IPs, GUIDs, or secrets.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$serviceNames = @(
    'RDAgentBootLoader',
    'RDAgent',
    'himds',
    'GCArcService',
    'ExtensionService'
)

$services = foreach ($name in $serviceNames) {
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    [pscustomobject]@{
        name   = $name
        status = if ($null -ne $svc) { [string]$svc.Status } else { 'NotFound' }
    }
}

$azcmagentPath = Join-Path -Path $env:ProgramFiles -ChildPath 'AzureConnectedMachineAgent\azcmagent.exe'
$azcmagentPresent = Test-Path -LiteralPath $azcmagentPath

[pscustomobject]@{
    schema           = 'avd-arc-diagnostics/v1'
    services         = @($services)
    azcmagentPresent = [bool]$azcmagentPresent
} | ConvertTo-Json -Compress -Depth 3
