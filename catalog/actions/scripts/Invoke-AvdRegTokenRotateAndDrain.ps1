#Requires -Version 5.1
# avd-swarm P2 governed action script: Registration Token Rotate & Bounded Cohort Drain (AVD-T04, AVD-T05, AVD-T09).
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
# Pinned by SHA-256 in catalog/actions/host.rotate-and-drain.yml.
# STRICT SECRET INVARIANT: registrationInfo.token / registrationToken is NEVER persisted, logged, or emitted.
<#
.SYNOPSIS
Rotates the AVD host pool registration token (irreversible) and drains a bounded cohort of healthy active session hosts (reversible) with FSLogix dataLossGuard, auto-shutdown safety check, and partial-failure state machine.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string]$PlanId,

    [Parameter(Mandatory = $true)]
    [string]$SubscriptionId,

    [Parameter(Mandatory = $true)]
    [string]$ResourceGroupName,

    [Parameter(Mandatory = $true)]
    [string]$HostPoolName,

    [ValidateSet('commercial', 'usgov')]
    [string]$CloudEnvironment = 'commercial',

    [double]$MaxDrainedFraction = 0.25,

    [int]$MaxDrainHours = 12,

    [int]$MinAvailableHosts = 1,

    [switch]$AllowSingleHostDrainOverride,

    [switch]$DataLossGuardVerified,

    [switch]$AutoShutdownSafe,

    [int]$TokenValidityHours = 4,

    [string]$SnapshotPath = '',

    [scriptblock]$ArmExecutor
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-NoForbiddenSecrets {
    param([object]$Node, [string]$Path = '$')
    if ($null -eq $Node) { return }
    if ($Node -is [System.Collections.IDictionary]) {
        foreach ($key in $Node.Keys) {
            $keyStr = [string]$key
            if ($keyStr -imatch '^(registrationToken|registrationInfo\.token|token|secret|password|keyVaultSecretValue)$') {
                throw "Strict secret invariant violated: forbidden key '$keyStr' at $Path."
            }
            Test-NoForbiddenSecrets -Node $Node[$key] -Path "$Path.$keyStr"
        }
        return
    }
    if ($Node -is [System.Collections.IEnumerable] -and -not ($Node -is [string])) {
        $idx = 0
        foreach ($item in $Node) {
            Test-NoForbiddenSecrets -Node $item -Path "$Path[$idx]"
            $idx++
        }
        return
    }
    if ($Node -is [psobject] -and $Node.PSObject -and $Node.PSObject.Properties -and -not ($Node -is [string])) {
        foreach ($prop in $Node.PSObject.Properties) {
            if ($prop.Name -imatch '^(registrationToken|registrationInfo\.token|token|secret|password|keyVaultSecretValue)$') {
                throw "Strict secret invariant violated: forbidden key '$($prop.Name)' at $Path."
            }
            Test-NoForbiddenSecrets -Node $prop.Value -Path "$Path.$($prop.Name)"
        }
    }
}

function Remove-TokenFromObject {
    param([object]$Node)
    if ($null -eq $Node) { return $null }
    if ($Node -is [System.Collections.IDictionary]) {
        $clean = [ordered]@{}
        foreach ($k in $Node.Keys) {
            $ks = [string]$k
            if ($ks -imatch '^(registrationToken|registrationInfo\.token|token|secret|password|keyVaultSecretValue)$') { continue }
            $clean[$ks] = Remove-TokenFromObject -Node $Node[$k]
        }
        return $clean
    }
    if ($Node -is [System.Collections.IEnumerable] -and -not ($Node -is [string])) {
        $items = @()
        foreach ($item in $Node) {
            $items += ,(Remove-TokenFromObject -Node $item)
        }
        return ,$items
    }
    if ($Node -is [psobject] -and $Node.PSObject -and $Node.PSObject.Properties -and -not ($Node -is [string])) {
        $clean = [ordered]@{}
        foreach ($prop in $Node.PSObject.Properties) {
            if ($prop.Name -imatch '^(registrationToken|registrationInfo\.token|token|secret|password|keyVaultSecretValue)$') { continue }
            $clean[$prop.Name] = Remove-TokenFromObject -Node $prop.Value
        }
        return $clean
    }
    return $Node
}

function Get-ArmEndpoint {
    param([string]$Cloud)
    if ($Cloud -eq 'usgov') { return 'https://management.usgovcloudapi.net' }
    return 'https://management.azure.com'
}

function Invoke-ArmCall {
    param(
        [string]$Method,
        [string]$Uri,
        [object]$Body,
        [hashtable]$Headers = @{}
    )
    $rawResp = if ($null -ne $ArmExecutor) {
        & $ArmExecutor $Method $Uri $Body $Headers
    } else {
        $azArgs = @('rest', '--method', $Method.ToLowerInvariant(), '--url', $Uri)
        if ($Headers.Count -gt 0) {
            $headerPairs = foreach ($h in $Headers.GetEnumerator()) { "$($h.Key)=$($h.Value)" }
            $azArgs += '--headers'
            $azArgs += ($headerPairs -join ' ')
        }
        if ($null -ne $Body) {
            $jsonBody = $Body | ConvertTo-Json -Depth 10 -Compress
            $azArgs += '--body'
            $azArgs += $jsonBody
        }
        $raw = & az @azArgs -o json
        if ($LASTEXITCODE -ne 0) {
            throw "az rest $Method failed for $Uri with exit code $LASTEXITCODE."
        }
        if ([string]::IsNullOrWhiteSpace(($raw -join ''))) { $null } else { ($raw -join "`n") | ConvertFrom-Json }
    }
    # Immediately strip registrationInfo.token / token from ARM response in memory.
    return Remove-TokenFromObject -Node $rawResp
}

if ($MaxDrainedFraction -le 0 -or $MaxDrainedFraction -gt 0.25) {
    throw "P2 refusal: MaxDrainedFraction ($MaxDrainedFraction) must be in (0, 0.25]."
}
if ($MaxDrainHours -lt 1 -or $MaxDrainHours -gt 24) {
    throw "P2 refusal: MaxDrainHours ($MaxDrainHours) must be in 1..24."
}
if (-not $AutoShutdownSafe) {
    throw 'P2 refusal: auto-shutdown safety check failed or was not confirmed (-AutoShutdownSafe).'
}
if ($MinAvailableHosts -lt 1) {
    throw 'P2 refusal: MinAvailableHosts must be >= 1.'
}

$armBase = Get-ArmEndpoint -Cloud $CloudEnvironment
$apiVersion = '2024-04-03'
$poolUri = "$armBase/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.DesktopVirtualization/hostPools/${HostPoolName}?api-version=$apiVersion"
$hostsUri = "$armBase/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.DesktopVirtualization/hostPools/${HostPoolName}/sessionHosts?api-version=$apiVersion"

$poolBefore = Invoke-ArmCall -Method 'GET' -Uri $poolUri -Body $null -Headers @{}
if ($null -eq $poolBefore) {
    throw "P2 refusal: unable to read host pool '$HostPoolName'."
}
$priorExpiration = if ($null -ne $poolBefore.properties -and $null -ne $poolBefore.properties.registrationInfo) {
    [string]$poolBefore.properties.registrationInfo.expirationTime
} else {
    ''
}

$hostsResp = Invoke-ArmCall -Method 'GET' -Uri $hostsUri -Body $null -Headers @{}
$allHosts = @()
if ($null -ne $hostsResp -and $null -ne $hostsResp.value) {
    $allHosts = @($hostsResp.value)
}

$healthyActive = @($allHosts | Where-Object {
    $_.properties.status -eq 'Available' -and $_.properties.allowNewSession -eq $true
})
$healthyActiveCount = $healthyActive.Count
$maxDrainCount = [int][math]::Floor($healthyActiveCount * $MaxDrainedFraction)

if ($maxDrainCount -lt 1) {
    if ($AllowSingleHostDrainOverride -and $healthyActiveCount -ge 1 -and ($healthyActiveCount - 1) -ge $MinAvailableHosts) {
        $maxDrainCount = 1
    } else {
        $insufficientResult = [ordered]@{
            schema                    = 'avd-p2-rotate-drain-result/v1'
            planId                    = $PlanId
            status                    = 'insufficient_capacity'
            healthyActiveHosts        = $healthyActiveCount
            maxDrainedFraction        = $MaxDrainedFraction
            maxDrainCount             = 0
            minAvailableHosts         = $MinAvailableHosts
            tokenRotated              = $false
            tokenRotationIrreversible = $true
            drainedCount              = 0
        }
        Test-NoForbiddenSecrets -Node $insufficientResult -Path 'result'
        $insufficientResult | ConvertTo-Json -Depth 6 -Compress
        return
    }
}

$availableAfterDrain = $healthyActiveCount - $maxDrainCount
if ($availableAfterDrain -lt $MinAvailableHosts) {
    $maxDrainCount = [math]::Max(0, $healthyActiveCount - $MinAvailableHosts)
    if ($maxDrainCount -lt 1) {
        $insufficientResult = [ordered]@{
            schema                    = 'avd-p2-rotate-drain-result/v1'
            planId                    = $PlanId
            status                    = 'insufficient_capacity'
            healthyActiveHosts        = $healthyActiveCount
            maxDrainedFraction        = $MaxDrainedFraction
            maxDrainCount             = 0
            minAvailableHosts         = $MinAvailableHosts
            tokenRotated              = $false
            tokenRotationIrreversible = $true
            drainedCount              = 0
        }
        Test-NoForbiddenSecrets -Node $insufficientResult -Path 'result'
        $insufficientResult | ConvertTo-Json -Depth 6 -Compress
        return
    }
}

$cohort = @($healthyActive | Select-Object -First $maxDrainCount)
$totalActiveSessions = 0
foreach ($sh in $cohort) {
    if ($null -ne $sh.properties.sessions) {
        $totalActiveSessions += [int]$sh.properties.sessions
    }
}
if ($totalActiveSessions -gt 0 -and -not $DataLossGuardVerified) {
    throw "P2 refusal: dataLossGuard blocked drain because $totalActiveSessions active FSLogix/user session(s) exist without verified protection."
}

$newExpiration = (Get-Date).ToUniversalTime().AddHours($TokenValidityHours).ToString('yyyy-MM-ddTHH:mm:ssZ')
$tokenRotated = $false
$tokenVerified = $false

# Phase 1: Irreversible registration token rotation (never restored on partial failure).
if ($PSCmdlet.ShouldProcess($HostPoolName, 'Rotate host pool registration token (irreversible)')) {
    $rotateBody = @{
        properties = @{
            registrationInfo = @{
                expirationTime             = $newExpiration
                registrationTokenOperation = 'Update'
            }
        }
    }
    [void](Invoke-ArmCall -Method 'PATCH' -Uri $poolUri -Body $rotateBody -Headers @{})
    $tokenRotated = $true

    $poolAfter = Invoke-ArmCall -Method 'GET' -Uri $poolUri -Body $null -Headers @{}
    $afterExp = if ($null -ne $poolAfter.properties -and $null -ne $poolAfter.properties.registrationInfo) {
        [string]$poolAfter.properties.registrationInfo.expirationTime
    } else {
        ''
    }
    if ([string]::IsNullOrWhiteSpace($afterExp) -or $afterExp -eq $priorExpiration) {
        throw 'P2 verification failed: post-rotation read-back did not confirm updated expirationTime / prior token invalidation.'
    }
    $tokenVerified = $true
}

# Phase 2: Reversible cohort drain with partial-failure rollback of drain flags ONLY.
$drainedHosts = @()
$drainRevertSnapshots = @()
$partialFailure = $false
$revertFailed = $false

try {
    foreach ($sh in $cohort) {
        $rawName = [string]$sh.name
        $shortName = if ($rawName -match '/([^/]+)$') { $Matches[1] } else { $rawName }
        $priorAllow = [bool]$sh.properties.allowNewSession
        $shUri = "$armBase/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.DesktopVirtualization/hostPools/${HostPoolName}/sessionHosts/${shortName}?api-version=$apiVersion"
        if ($PSCmdlet.ShouldProcess($shortName, 'Drain session host (allowNewSession = false)')) {
            [void](Invoke-ArmCall -Method 'PATCH' -Uri $shUri -Body @{ properties = @{ allowNewSession = $false } } -Headers @{})
        }
        $drainedHosts += $shortName
        $drainRevertSnapshots += [ordered]@{
            hostIndex            = $drainRevertSnapshots.Count
            hostKey              = $shortName
            priorAllowNewSession = $priorAllow
        }
    }
} catch {
    $partialFailure = $true
    # Partial-failure state machine: revert ONLY drain flags if safe; rotated token is NEVER restored.
    foreach ($snap in $drainRevertSnapshots) {
        try {
            $shUri = "$armBase/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.DesktopVirtualization/hostPools/${HostPoolName}/sessionHosts/$($snap.hostKey)?api-version=$apiVersion"
            [void](Invoke-ArmCall -Method 'PATCH' -Uri $shUri -Body @{ properties = @{ allowNewSession = [bool]$snap.priorAllowNewSession } } -Headers @{})
        } catch {
            $revertFailed = $true
        }
    }
}

$snapshotPayload = [ordered]@{
    schema                    = 'avd-p2-rotate-drain-snapshot/v1'
    planId                    = $PlanId
    maxDrainHours             = $MaxDrainHours
    tokenRotationIrreversible = $true
    rotationStatus            = if ($tokenVerified) { 'rotated-and-verified' } elseif ($tokenRotated) { 'rotated-unverified' } else { 'not-rotated' }
    expirationTime            = $newExpiration
    priorExpirationTime       = $priorExpiration
    drainedCohort             = $drainRevertSnapshots
}
Test-NoForbiddenSecrets -Node $snapshotPayload -Path 'snapshot'
if (-not [string]::IsNullOrWhiteSpace($SnapshotPath)) {
    $snapDir = Split-Path -Parent $SnapshotPath
    if (-not [string]::IsNullOrWhiteSpace($snapDir) -and -not (Test-Path -LiteralPath $snapDir)) {
        New-Item -ItemType Directory -Path $snapDir -Force | Out-Null
    }
    ($snapshotPayload | ConvertTo-Json -Depth 6 -Compress) | Set-Content -LiteralPath $SnapshotPath -Encoding utf8
}

$finalStatus = if ($partialFailure) {
    if ($revertFailed) { 'rollback_failed' } else { 'partial_failure_drain_reverted' }
} else {
    'applied-and-verified'
}

$result = [ordered]@{
    schema                    = 'avd-p2-rotate-drain-result/v1'
    planId                    = $PlanId
    status                    = $finalStatus
    healthyActiveHosts        = $healthyActiveCount
    maxDrainedFraction        = $MaxDrainedFraction
    maxDrainCount             = $maxDrainCount
    maxDrainHours             = $MaxDrainHours
    drainedCount              = $drainedHosts.Count
    tokenRotated              = $tokenRotated
    tokenVerified             = $tokenVerified
    tokenRotationIrreversible = $true
    tokenRestored             = $false
    rotationStatus            = $snapshotPayload.rotationStatus
    expirationTime            = $newExpiration
}
Test-NoForbiddenSecrets -Node $result -Path 'result'
$result | ConvertTo-Json -Depth 6 -Compress
if ($partialFailure) {
    throw "P2 partial failure ($finalStatus): drain flags reverted=$((-not $revertFailed)); rotated registration token was NOT restored."
}
