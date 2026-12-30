#Requires -Version 5.1
# avd-swarm P1 governed action script: Emergency RDP Lockdown on AVD Host Pool (AVD-T06, AVD-T08).
# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
# Pinned by SHA-256 in catalog/actions/host.rdp-lockdown.yml.
<#
.SYNOPSIS
Applies or reverts allowlisted emergency customRdpProperty lockdown settings on up to 3 AVD host pools with ARM ETag concurrency checks and post-write read-back diff auto-revert.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet('Apply', 'Revert')]
    [string]$Mode = 'Apply',

    [Parameter(Mandatory = $true)]
    [string]$PlanId,

    [Parameter(Mandatory = $true)]
    [string]$SubscriptionId,

    [Parameter(Mandatory = $true)]
    [string]$ResourceGroupName,

    [Parameter(Mandatory = $true)]
    [string[]]$HostPoolNames,

    [ValidateSet('commercial', 'usgov')]
    [string]$CloudEnvironment = 'commercial',

    [hashtable]$LockdownProperties = @{
        'redirectclipboard'          = 'i:0'
        'drivestoredirect'           = 's:'
        'redirectprinters'           = 'i:0'
        'redirectcomports'           = 'i:0'
        'redirectsmartcards'         = 'i:0'
        'enablecredsspsupport'       = 'i:1'
        'authentication level'       = 'i:2'
    },

    [ValidateRange(1, 72)]
    [int]$RevertAfterHours = 24,

    [ValidateRange(1, 3)]
    [int]$MaxPoolsPerRun = 3,

    [string]$SnapshotPath = '',

    [scriptblock]$ArmExecutor
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:AllowedRdpKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
foreach ($k in @(
    'drivestoredirect',
    'redirectclipboard',
    'redirectprinters',
    'redirectcomports',
    'redirectsmartcards',
    'enablecredsspsupport',
    'authentication level',
    'audiocapturemode',
    'camerastoredirect',
    'usbdevicestoredirect',
    'redirectwebauthn'
)) {
    [void]$script:AllowedRdpKeys.Add($k)
}

function Test-ForbiddenSecretKeys {
    param([object]$Node, [string]$Path = '$')
    if ($null -eq $Node) { return }
    if ($Node -is [System.Collections.IDictionary]) {
        foreach ($key in $Node.Keys) {
            $keyStr = [string]$key
            if ($keyStr -imatch '^(registrationToken|registrationInfo\.token|token|secret|password|keyVaultSecretValue)$') {
                throw "Strict secret invariant violated: forbidden key '$keyStr' at $Path."
            }
            Test-ForbiddenSecretKeys -Node $Node[$key] -Path "$Path.$keyStr"
        }
        return
    }
    if ($Node -is [System.Collections.IEnumerable] -and -not ($Node -is [string])) {
        $idx = 0
        foreach ($item in $Node) {
            Test-ForbiddenSecretKeys -Node $item -Path "$Path[$idx]"
            $idx++
        }
        return
    }
    if ($Node -is [psobject] -and $Node.PSObject -and $Node.PSObject.Properties -and -not ($Node -is [string])) {
        foreach ($prop in $Node.PSObject.Properties) {
            if ($prop.Name -imatch '^(registrationToken|registrationInfo\.token|token|secret|password|keyVaultSecretValue)$') {
                throw "Strict secret invariant violated: forbidden key '$($prop.Name)' at $Path."
            }
            Test-ForbiddenSecretKeys -Node $prop.Value -Path "$Path.$($prop.Name)"
        }
    }
}

function ConvertTo-ValidatedCustomRdpString {
    param(
        [string]$Existing,
        [hashtable]$PatchMap
    )
    if ($null -eq $PatchMap -or $PatchMap.Count -eq 0) {
        throw 'P1 lockdown requires at least one allowlisted customRdpProperty entry.'
    }
    $ordered = [ordered]@{}
    if (-not [string]::IsNullOrWhiteSpace($Existing)) {
        foreach ($segment in ($Existing -split ';')) {
            $trimmed = $segment.Trim()
            if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
            $colonIdx = $trimmed.IndexOf(':')
            if ($colonIdx -lt 1) { continue }
            $propName = $trimmed.Substring(0, $colonIdx).Trim()
            $propRest = $trimmed.Substring($colonIdx + 1).Trim()
            $ordered[$propName] = $propRest
        }
    }
    foreach ($key in $PatchMap.Keys) {
        $kStr = [string]$key
        if (-not $script:AllowedRdpKeys.Contains($kStr)) {
            throw "P1 refusal: customRdpProperty key '$kStr' is not in the allowlist."
        }
        $valStr = [string]$PatchMap[$key]
        if ($valStr -match '[\r\n\x00;]') {
            throw "P1 refusal: customRdpProperty value for '$kStr' contains forbidden delimiter or control character."
        }
        if ($valStr -notmatch '^(i|s):[A-Za-z0-9._:,*-]*$') {
            throw "P1 refusal: customRdpProperty value for '$kStr' must match '<i|s>:<value>'."
        }
        $ordered[$kStr] = $valStr
    }
    $parts = foreach ($entry in $ordered.GetEnumerator()) {
        "$($entry.Key):$($entry.Value)"
    }
    return ($parts -join ';') + ';'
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
    if ($null -ne $ArmExecutor) {
        return & $ArmExecutor $Method $Uri $Body $Headers
    }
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
    if ([string]::IsNullOrWhiteSpace(($raw -join ''))) {
        return $null
    }
    return ($raw -join "`n") | ConvertFrom-Json
}

function Get-ObjectFlatMap {
    param([object]$Node, [string]$Prefix = '')
    $map = @{}
    if ($null -eq $Node) {
        $map[$Prefix] = $null
        return $map
    }
    if ($Node -is [System.Collections.IDictionary]) {
        foreach ($k in $Node.Keys) {
            $childKey = if ($Prefix) { "$Prefix.$k" } else { [string]$k }
            $childMap = Get-ObjectFlatMap -Node $Node[$k] -Prefix $childKey
            foreach ($ck in $childMap.Keys) { $map[$ck] = $childMap[$ck] }
        }
        return $map
    }
    if ($Node -is [psobject] -and $Node.PSObject -and $Node.PSObject.Properties -and -not ($Node -is [string])) {
        foreach ($prop in $Node.PSObject.Properties) {
            $childKey = if ($Prefix) { "$Prefix.$($prop.Name)" } else { $prop.Name }
            $childMap = Get-ObjectFlatMap -Node $prop.Value -Prefix $childKey
            foreach ($ck in $childMap.Keys) { $map[$ck] = $childMap[$ck] }
        }
        return $map
    }
    $map[$Prefix] = ($Node | ConvertTo-Json -Depth 10 -Compress)
    return $map
}

function Get-UnexpectedHostPoolDiffs {
    param(
        [object]$BeforeObj,
        [object]$AfterObj
    )
    $ignoredPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in @(
        'properties.customRdpProperty',
        'etag',
        'systemData.lastModifiedAt',
        'systemData.lastModifiedBy',
        'systemData.lastModifiedByType'
    )) {
        [void]$ignoredPaths.Add($p)
    }

    $beforeMap = Get-ObjectFlatMap -Node $BeforeObj
    $afterMap = Get-ObjectFlatMap -Node $AfterObj
    $allKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($k in $beforeMap.Keys) { [void]$allKeys.Add($k) }
    foreach ($k in $afterMap.Keys) { [void]$allKeys.Add($k) }

    $diffs = @()
    foreach ($k in ($allKeys | Sort-Object)) {
        if ($ignoredPaths.Contains($k)) { continue }
        $hasBefore = $beforeMap.ContainsKey($k)
        $hasAfter = $afterMap.ContainsKey($k)
        if (-not $hasBefore -or -not $hasAfter -or ($beforeMap[$k] -ne $afterMap[$k])) {
            $diffs += $k
        }
    }
    return @($diffs)
}

if ($HostPoolNames.Count -lt 1 -or $HostPoolNames.Count -gt $MaxPoolsPerRun) {
    throw "P1 refusal: HostPoolNames count ($($HostPoolNames.Count)) must be between 1 and $MaxPoolsPerRun."
}
if ($MaxPoolsPerRun -gt 3) {
    throw 'P1 refusal: maxPoolsPerRun must be <= 3.'
}

$armBase = Get-ArmEndpoint -Cloud $CloudEnvironment
$apiVersion = '2024-04-03'
$poolResults = @()
$snapshotPools = [ordered]@{}

if ($Mode -eq 'Revert') {
    if ([string]::IsNullOrWhiteSpace($SnapshotPath) -or -not (Test-Path -LiteralPath $SnapshotPath)) {
        throw 'P1 Revert requires an existing -SnapshotPath.'
    }
    $snapData = Get-Content -LiteralPath $SnapshotPath -Raw | ConvertFrom-Json
    Test-ForbiddenSecretKeys -Node $snapData -Path 'snapshot'
    foreach ($poolName in $HostPoolNames) {
        $priorScalar = [string]$snapData.pools.$poolName
        $uri = "$armBase/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.DesktopVirtualization/hostPools/${poolName}?api-version=$apiVersion"
        $livePool = Invoke-ArmCall -Method 'GET' -Uri $uri -Body $null -Headers @{}
        $etag = [string]$livePool.etag
        if ([string]::IsNullOrWhiteSpace($etag)) {
            throw "P1 Revert refusal: host pool '$poolName' did not return an ARM ETag."
        }
        $patchBody = @{ properties = @{ customRdpProperty = $priorScalar } }
        if ($PSCmdlet.ShouldProcess($poolName, 'Revert customRdpProperty from scalar snapshot')) {
            [void](Invoke-ArmCall -Method 'PATCH' -Uri $uri -Body $patchBody -Headers @{ 'If-Match' = $etag })
        }
        $readBack = Invoke-ArmCall -Method 'GET' -Uri $uri -Body $null -Headers @{}
        $unexpected = @(Get-UnexpectedHostPoolDiffs -BeforeObj $livePool -AfterObj $readBack)
        if ($unexpected.Count -gt 0) {
            throw "P1 Revert detected unexpected host pool diff on ${poolName}: $($unexpected -join ', ')"
        }
        $poolResults += [ordered]@{
            poolIndex            = $poolResults.Count
            status               = 'reverted'
            unexpectedDiffFields = @()
        }
    }
    [pscustomobject]@{
        schema       = 'avd-p1-rdp-lockdown-result/v1'
        planId       = $PlanId
        mode         = 'Revert'
        status       = 'reverted'
        poolsUpdated = $poolResults.Count
        results      = $poolResults
    } | ConvertTo-Json -Depth 6 -Compress
    return
}

foreach ($poolName in $HostPoolNames) {
    $uri = "$armBase/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.DesktopVirtualization/hostPools/${poolName}?api-version=$apiVersion"
    $beforePool = Invoke-ArmCall -Method 'GET' -Uri $uri -Body $null -Headers @{}
    if ($null -eq $beforePool) {
        throw "P1 refusal: failed to read host pool '$poolName'."
    }
    $etag = [string]$beforePool.etag
    if ([string]::IsNullOrWhiteSpace($etag)) {
        throw "P1 refusal: host pool '$poolName' missing ARM ETag for If-Match concurrency check."
    }
    $priorRdp = if ($null -ne $beforePool.properties -and $null -ne $beforePool.properties.customRdpProperty) {
        [string]$beforePool.properties.customRdpProperty
    } else {
        ''
    }
    # Snapshot stores prior customRdpProperty scalar string ONLY.
    $snapshotPools[$poolName] = $priorRdp
    $newRdp = ConvertTo-ValidatedCustomRdpString -Existing $priorRdp -PatchMap $LockdownProperties

    if ($PSCmdlet.ShouldProcess($poolName, 'Apply allowlisted customRdpProperty lockdown')) {
        $patchBody = @{ properties = @{ customRdpProperty = $newRdp } }
        [void](Invoke-ArmCall -Method 'PATCH' -Uri $uri -Body $patchBody -Headers @{ 'If-Match' = $etag })
    }

    $afterPool = Invoke-ArmCall -Method 'GET' -Uri $uri -Body $null -Headers @{}
    $unexpected = @(Get-UnexpectedHostPoolDiffs -BeforeObj $beforePool -AfterObj $afterPool)
    if ($unexpected.Count -gt 0) {
        $revertFailed = $false
        try {
            $revertEtag = [string]$afterPool.etag
            if ([string]::IsNullOrWhiteSpace($revertEtag)) {
                throw 'Missing ETag for auto-revert.'
            }
            $revertBody = @{ properties = @{ customRdpProperty = $priorRdp } }
            [void](Invoke-ArmCall -Method 'PATCH' -Uri $uri -Body $revertBody -Headers @{ 'If-Match' = $revertEtag })
        } catch {
            $revertFailed = $true
        }
        if ($revertFailed) {
            [pscustomobject]@{
                schema               = 'avd-p1-rdp-lockdown-result/v1'
                planId               = $PlanId
                mode                 = 'Apply'
                status               = 'rollback_failed'
                incidentEscalation   = 'rollback_failed'
                unexpectedDiffFields = $unexpected
            } | ConvertTo-Json -Depth 6 -Compress
            throw "rollback_failed: unexpected host-pool field changes ($($unexpected -join ', ')) and automatic revert failed."
        }
        throw "P1 auto-reverted: unexpected host-pool field changes detected ($($unexpected -join ', '))."
    }

    $actualRdp = [string]$afterPool.properties.customRdpProperty
    if ($actualRdp -ne $newRdp) {
        throw "P1 verification failed: post-write customRdpProperty did not match expected lockdown string."
    }

    $poolResults += [ordered]@{
        poolIndex            = $poolResults.Count
        status               = 'applied-and-verified'
        unexpectedDiffFields = @()
        revertAfterHours     = $RevertAfterHours
    }
}

$snapshotPayload = [ordered]@{
    schema           = 'avd-p1-rdp-lockdown-snapshot/v1'
    planId           = $PlanId
    revertAfterHours = $RevertAfterHours
    pools            = $snapshotPools
}
Test-ForbiddenSecretKeys -Node $snapshotPayload -Path 'snapshot'
if (-not [string]::IsNullOrWhiteSpace($SnapshotPath)) {
    $snapDir = Split-Path -Parent $SnapshotPath
    if (-not [string]::IsNullOrWhiteSpace($snapDir) -and -not (Test-Path -LiteralPath $snapDir)) {
        New-Item -ItemType Directory -Path $snapDir -Force | Out-Null
    }
    ($snapshotPayload | ConvertTo-Json -Depth 4 -Compress) | Set-Content -LiteralPath $SnapshotPath -Encoding utf8
}

[pscustomobject]@{
    schema           = 'avd-p1-rdp-lockdown-result/v1'
    planId           = $PlanId
    mode             = 'Apply'
    status           = 'applied-and-verified'
    poolsUpdated     = $poolResults.Count
    revertAfterHours = $RevertAfterHours
    results          = $poolResults
} | ConvertTo-Json -Depth 6 -Compress
