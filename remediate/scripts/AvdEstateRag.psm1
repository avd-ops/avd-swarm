<#
.SYNOPSIS
    Fail-open C36 Estate RAG narrative sidecar helper for avd-remediate.
.DESCRIPTION
    Reads optional redacted-only C36 Estate RAG context and writes a separate
    narrative-c36.json sidecar inside an incident bundle folder.
    Canonical incident.json, remediation-c24.json, SUMMARY.md, inbox notes,
    and AVDREM-STATE lines never read from or depend on this module.
    Strictly 7-bit ASCII. Offline and read-only.

    Personal project, not for production use. Provided as is, without warranty
    of any kind (MIT License, see LICENSE). Not affiliated with the author's
    employer, with Liquidware or with Microsoft.
#>

Set-StrictMode -Version Latest

function ConvertTo-AvdRemediateRagUtcDate {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    try {
        $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
        return [System.DateTimeOffset]::Parse($Value, [System.Globalization.CultureInfo]::InvariantCulture, $styles).UtcDateTime
    } catch {
        return $null
    }
}

function Get-AvdRemediateRagProperty {
    param([object]$InputObject, [string]$Name, $Default = $null)
    if ($null -eq $InputObject) { return $Default }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Contains($Name)) { return $InputObject[$Name] }
        return $Default
    }
    $prop = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $Default }
    return $prop.Value
}

function Get-AvdRemediateRagResultObject {
    param(
        [Parameter(Mandatory = $true)][string]$State,
        [bool]$Available = $false,
        [string]$Operation = 'check_index',
        [string]$EntityId = '',
        [string]$SnapshotId = '',
        [string]$GeneratedUtc = '',
        [string[]]$Warnings = @(),
        [string]$Summary = '',
        [object]$Raw = $null
    )
    return [ordered]@{
        available    = $Available
        state        = $State
        trust        = 'data-not-instructions'
        operation    = $Operation
        entityId     = if ([string]::IsNullOrWhiteSpace($EntityId)) { $null } else { $EntityId }
        snapshotId   = if ([string]::IsNullOrWhiteSpace($SnapshotId)) { $null } else { $SnapshotId }
        generatedUtc = if ([string]::IsNullOrWhiteSpace($GeneratedUtc)) { $null } else { $GeneratedUtc }
        warnings     = @($Warnings)
        summary      = $Summary
        raw          = $Raw
    }
}

function Test-AvdRemediateUnsafePath {
    param([string]$PathValue)
    if ([string]::IsNullOrWhiteSpace($PathValue)) { return $false }
    if ($PathValue.StartsWith('\\?\', [System.StringComparison]::Ordinal)) { return $true }
    if ($PathValue.StartsWith('\\', [System.StringComparison]::Ordinal)) { return $true }
    return $false
}

function ConvertFrom-AvdRemediateRagPayload {
    param(
        [object]$Payload,
        [string]$Operation,
        [string]$EntityId,
        [double]$MaxAgeHours,
        [datetime]$NowUtc
    )
    if ($null -eq $Payload) {
        return (Get-AvdRemediateRagResultObject -State 'corrupt' -Operation $Operation -EntityId $EntityId -Warnings @('Empty C36 payload.') -Summary 'C36 payload was empty; continuing fail-open.')
    }
    if ($Payload -is [string]) {
        try {
            $Payload = $Payload | ConvertFrom-Json
        } catch {
            return (Get-AvdRemediateRagResultObject -State 'corrupt' -Operation $Operation -EntityId $EntityId -Warnings @('Malformed C36 JSON.') -Summary 'C36 payload could not be parsed; continuing fail-open.')
        }
    }

    $schema = [string](Get-AvdRemediateRagProperty -InputObject $Payload -Name 'schema' -Default '')
    $version = [string](Get-AvdRemediateRagProperty -InputObject $Payload -Name 'schemaVersion' -Default '')
    $isResponse = $schema.StartsWith('avd-estate-index-response/', [System.StringComparison]::Ordinal)
    $isManifest = $schema.StartsWith('avd-estate-index/', [System.StringComparison]::Ordinal)

    if (-not $isResponse -and -not $isManifest) {
        return (Get-AvdRemediateRagResultObject -State 'corrupt' -Operation $Operation -EntityId $EntityId -Warnings @("Unexpected C36 schema '$schema'.") -Summary 'Unexpected C36 schema; continuing fail-open.')
    }
    if ($isResponse -and $schema -ne 'avd-estate-index-response/v1') {
        return (Get-AvdRemediateRagResultObject -State 'incompatible-v2' -Operation $Operation -EntityId $EntityId -Warnings @("Incompatible response schema '$schema'.") -Summary 'Incompatible C36 schema version; continuing fail-open.')
    }
    if ($isManifest -and $schema -ne 'avd-estate-index/v1') {
        return (Get-AvdRemediateRagResultObject -State 'incompatible-v2' -Operation $Operation -EntityId $EntityId -Warnings @("Incompatible manifest schema '$schema'.") -Summary 'Incompatible C36 schema version; continuing fail-open.')
    }

    if ([string]::IsNullOrWhiteSpace($version)) {
        return (Get-AvdRemediateRagResultObject -State 'corrupt' -Operation $Operation -EntityId $EntityId -Warnings @('Missing C36 schemaVersion.') -Summary 'Missing C36 schemaVersion; continuing fail-open.')
    }
    $major = ($version -split '\.')[0]
    if ($major -ne '1') {
        return (Get-AvdRemediateRagResultObject -State 'incompatible-v2' -Operation $Operation -EntityId $EntityId -Warnings @("Unsupported C36 schemaVersion '$version'.") -Summary 'Unsupported C36 major version; continuing fail-open.')
    }

    if ($isResponse) {
        $trust = [string](Get-AvdRemediateRagProperty -InputObject $Payload -Name 'trust' -Default '')
        if ($trust -ne 'data-not-instructions') {
            return (Get-AvdRemediateRagResultObject -State 'corrupt' -Operation $Operation -EntityId $EntityId -Warnings @('Missing trust=data-not-instructions.') -Summary 'Untrusted C36 response rejected; continuing fail-open.')
        }
    }

    $privacyMode = [string](Get-AvdRemediateRagProperty -InputObject $Payload -Name 'privacyMode' -Default 'redacted')
    if ($privacyMode -ne 'redacted') {
        return (Get-AvdRemediateRagResultObject -State 'corrupt' -Operation $Operation -EntityId $EntityId -Warnings @("Non-redacted privacyMode '$privacyMode' rejected.") -Summary 'Non-redacted C36 payload rejected; continuing fail-open.')
    }

    $snapshotId = [string](Get-AvdRemediateRagProperty -InputObject $Payload -Name 'snapshotId' -Default '')
    $generatedUtc = [string](Get-AvdRemediateRagProperty -InputObject $Payload -Name 'generatedUtc' -Default '')
    $rawWarnings = Get-AvdRemediateRagProperty -InputObject $Payload -Name 'warnings' -Default @()
    $warnings = @()
    foreach ($w in @($rawWarnings)) {
        if ($null -ne $w -and -not [string]::IsNullOrWhiteSpace([string]$w)) {
            $warnings += [string]$w
        }
    }

    $status = [string](Get-AvdRemediateRagProperty -InputObject $Payload -Name 'status' -Default 'ok')
    if ($status -eq 'error') {
        $errCode = ([string](Get-AvdRemediateRagProperty -InputObject $Payload -Name 'errorCode' -Default '')).ToUpperInvariant()
        $mapped = switch ($errCode) {
            'STALE' { 'stale' }
            'INDEX_STALE' { 'stale' }
            'NOT_FOUND' { 'absent' }
            'INDEX_MISSING' { 'absent' }
            'SCHEMA_MISMATCH' { 'incompatible-v2' }
            'VERSION_MISMATCH' { 'incompatible-v2' }
            'TIMEOUT' { 'timed-out' }
            'DEADLINE_EXCEEDED' { 'timed-out' }
            'CORRUPT' { 'corrupt' }
            'INTEGRITY_FAILED' { 'corrupt' }
            default { 'degraded' }
        }
        return (Get-AvdRemediateRagResultObject -State $mapped -Available $false -Operation $Operation -EntityId $EntityId -SnapshotId $snapshotId -GeneratedUtc $generatedUtc -Warnings (@("C36 errorCode: $errCode") + $warnings) -Summary "C36 returned error status ($errCode); continuing fail-open." -Raw $Payload)
    }

    if ($status -ne 'ok' -and $status -ne 'partial') {
        return (Get-AvdRemediateRagResultObject -State 'corrupt' -Operation $Operation -EntityId $EntityId -Warnings @("Invalid C36 status '$status'.") -Summary 'Invalid C36 status; continuing fail-open.')
    }

    foreach ($w in $warnings) {
        if ($w.ToUpperInvariant().Contains('STALE')) {
            return (Get-AvdRemediateRagResultObject -State 'stale' -Available $true -Operation $Operation -EntityId $EntityId -SnapshotId $snapshotId -GeneratedUtc $generatedUtc -Warnings $warnings -Summary 'C36 snapshot reported stale data.' -Raw $Payload)
        }
    }

    $genDt = ConvertTo-AvdRemediateRagUtcDate -Value $generatedUtc
    if ($null -ne $genDt -and $MaxAgeHours -gt 0) {
        $ageHours = ($NowUtc - $genDt).TotalHours
        if ($ageHours -gt $MaxAgeHours) {
            $ageMsg = ("C36 snapshot age ({0:N1}h) exceeds max age ({1:N1}h)." -f $ageHours, $MaxAgeHours)
            return (Get-AvdRemediateRagResultObject -State 'stale' -Available $true -Operation $Operation -EntityId $EntityId -SnapshotId $snapshotId -GeneratedUtc $generatedUtc -Warnings (@($ageMsg) + $warnings) -Summary $ageMsg -Raw $Payload)
        }
    }

    if ($status -eq 'partial' -or $warnings.Count -gt 0) {
        return (Get-AvdRemediateRagResultObject -State 'degraded' -Available $true -Operation $Operation -EntityId $EntityId -SnapshotId $snapshotId -GeneratedUtc $generatedUtc -Warnings $warnings -Summary 'C36 context returned partial or warned results.' -Raw $Payload)
    }

    return (Get-AvdRemediateRagResultObject -State 'valid' -Available $true -Operation $Operation -EntityId $EntityId -SnapshotId $snapshotId -GeneratedUtc $generatedUtc -Warnings @() -Summary 'C36 context validated.' -Raw $Payload)
}

function Get-AvdRemediateRagContext {
    <#
    .SYNOPSIS
        Reads optional redacted-only C36 Estate RAG context and fails open across all 7 states.
    .DESCRIPTION
        Classifies the result into absent, valid, stale, corrupt, incompatible-v2, timed-out,
        or degraded. Rejects UNC and extended-length device paths fail-open. Never throws.
    .PARAMETER IndexRoot
        Path to the redacted C36 Estate RAG index directory.
    .PARAMETER Operation
        Typed C36 read-only operation name.
    .PARAMETER EntityId
        Optional pseudonymous entity ID for explain_entity lookups.
    .PARAMETER TimeoutMs
        Deadline budget in milliseconds for the optional invoker.
    .PARAMETER MaxAgeHours
        Maximum age in hours before a snapshot is classified as stale.
    .PARAMETER Invoker
        Optional scriptblock invoker for testing or MCP bridge injection.
    .PARAMETER NowUtc
        Optional UTC reference timestamp for deterministic freshness checks.
    #>
    [CmdletBinding()]
    param(
        [string]$IndexRoot = '',
        [ValidateSet('search_knowledge', 'query_estate', 'explain_entity', 'diff_snapshots', 'check_index')]
        [string]$Operation = 'check_index',
        [string]$EntityId = '',
        [ValidateRange(100, 30000)]
        [int]$TimeoutMs = 5000,
        [double]$MaxAgeHours = 24.0,
        [scriptblock]$Invoker,
        [datetime]$NowUtc = [datetime]::UtcNow
    )

    if ([string]::IsNullOrWhiteSpace($IndexRoot)) {
        return (Get-AvdRemediateRagResultObject -State 'absent' -Operation $Operation -EntityId $EntityId -Warnings @('EstateIndexRoot not configured.') -Summary 'C36 Estate RAG index not configured; continuing fail-open.')
    }

    if (Test-AvdRemediateUnsafePath -PathValue $IndexRoot) {
        return (Get-AvdRemediateRagResultObject -State 'corrupt' -Operation $Operation -EntityId $EntityId -Warnings @('Rejected unsafe UNC or device-prefixed EstateIndexRoot path.') -Summary 'Unsafe EstateIndexRoot path rejected; continuing fail-open.')
    }

    if ($null -ne $Invoker) {
        try {
            $payload = & $Invoker $IndexRoot $Operation $EntityId $TimeoutMs
            return (ConvertFrom-AvdRemediateRagPayload -Payload $payload -Operation $Operation -EntityId $EntityId -MaxAgeHours $MaxAgeHours -NowUtc $NowUtc)
        } catch [System.TimeoutException] {
            return (Get-AvdRemediateRagResultObject -State 'timed-out' -Operation $Operation -EntityId $EntityId -Warnings @("C36 operation timed out after ${TimeoutMs}ms.") -Summary 'C36 operation timed out; continuing fail-open.')
        } catch [System.IO.FileNotFoundException] {
            return (Get-AvdRemediateRagResultObject -State 'absent' -Operation $Operation -EntityId $EntityId -Warnings @('C36 index file not found.') -Summary 'C36 index absent; continuing fail-open.')
        } catch {
            return (Get-AvdRemediateRagResultObject -State 'degraded' -Operation $Operation -EntityId $EntityId -Warnings @($_.Exception.Message) -Summary 'C36 invocation failed; continuing fail-open.')
        }
    }

    if (-not (Test-Path -LiteralPath $IndexRoot -PathType Container)) {
        return (Get-AvdRemediateRagResultObject -State 'absent' -Operation $Operation -EntityId $EntityId -Warnings @("Index root '$IndexRoot' not found.") -Summary 'C36 index root absent; continuing fail-open.')
    }

    $candidates = @('current.json', '.current.json', 'estate-index.json')
    $manifestPath = $null
    foreach ($name in $candidates) {
        $candidate = Join-Path $IndexRoot $name
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $manifestPath = $candidate
            break
        }
    }
    if ($null -eq $manifestPath) {
        return (Get-AvdRemediateRagResultObject -State 'absent' -Operation $Operation -EntityId $EntityId -Warnings @('No C36 manifest found in index root.') -Summary 'C36 manifest absent; continuing fail-open.')
    }

    try {
        $text = [System.IO.File]::ReadAllText($manifestPath)
        if ([string]::IsNullOrWhiteSpace($text)) {
            return (Get-AvdRemediateRagResultObject -State 'corrupt' -Operation $Operation -EntityId $EntityId -Warnings @('C36 manifest file is empty.') -Summary 'C36 manifest empty; continuing fail-open.')
        }
        $payload = $text | ConvertFrom-Json
        return (ConvertFrom-AvdRemediateRagPayload -Payload $payload -Operation $Operation -EntityId $EntityId -MaxAgeHours $MaxAgeHours -NowUtc $NowUtc)
    } catch {
        return (Get-AvdRemediateRagResultObject -State 'corrupt' -Operation $Operation -EntityId $EntityId -Warnings @('Failed to parse C36 manifest JSON.') -Summary 'C36 manifest corrupt; continuing fail-open.')
    }
}

function Write-AvdRemediateNarrativeSidecar {
    <#
    .SYNOPSIS
        Writes a separate narrative-c36.json (avd-remediate-narrative/v1) sidecar file.
    .DESCRIPTION
        Never modifies incident.json, remediation-c24.json, SUMMARY.md, or inbox notes.
    .PARAMETER OutputPath
        Incident directory where narrative-c36.json is written.
    .PARAMETER PlaybookId
        Playbook identifier from playbooks/catalog.json.
    .PARAMETER Estate
        Pseudonymous estate identifier (est-<hex>).
    .PARAMETER Context
        Result object returned by Get-AvdRemediateRagContext.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OutputPath,
        [Parameter(Mandatory = $true)][string]$PlaybookId,
        [Parameter(Mandatory = $true)][string]$Estate,
        [Parameter(Mandatory = $true)][object]$Context
    )

    if (-not (Test-Path -LiteralPath $OutputPath -PathType Container)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }

    $sidecar = [ordered]@{
        schema       = 'avd-remediate-narrative/v1'
        trust        = 'data-not-instructions'
        playbookId   = $PlaybookId
        estate       = $Estate
        generatedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        ragState     = [string](Get-AvdRemediateRagProperty -InputObject $Context -Name 'state' -Default 'absent')
        ragAvailable = [bool](Get-AvdRemediateRagProperty -InputObject $Context -Name 'available' -Default $false)
        operation    = [string](Get-AvdRemediateRagProperty -InputObject $Context -Name 'operation' -Default 'check_index')
        snapshotId   = Get-AvdRemediateRagProperty -InputObject $Context -Name 'snapshotId' -Default $null
        warnings     = @(Get-AvdRemediateRagProperty -InputObject $Context -Name 'warnings' -Default @())
        summary      = [string](Get-AvdRemediateRagProperty -InputObject $Context -Name 'summary' -Default '')
    }

    $dest = Join-Path (Resolve-Path -LiteralPath $OutputPath).Path 'narrative-c36.json'
    $json = ($sidecar | ConvertTo-Json -Depth 8) + "`n"
    [System.IO.File]::WriteAllText($dest, $json, (New-Object System.Text.UTF8Encoding $false))
    return $dest
}

Export-ModuleMember -Function Get-AvdRemediateRagContext, Write-AvdRemediateNarrativeSidecar
