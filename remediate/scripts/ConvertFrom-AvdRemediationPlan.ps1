# Personal project, not for production use. Provided as is, without warranty of any kind (MIT License, see LICENSE). Not affiliated with the author's employer, Liquidware or Microsoft.

<#
.SYNOPSIS
    Converts a C24 (avd-remediation-plan/v1) remediation plan from avd-remediate or avd-current-state
    into deployment-agnostic remediation guidance or a target-specific handoff block.
.DESCRIPTION
    Validates the input JSON against contracts/schemas/remediation-plan.schema.json, resolves each
    item's control plane against contracts/control-planes.json (Stage 1: entra -> Stage 2: intune,
    m365, azure -> Stage 3: power-platform), emits a self-contained dry-run remediation block for the
    selected -TargetAdapter (GenericAvd, FederalAvd, AvdSwarm, or LandingZone), and prints a
    machine-readable <<<AVDREM-STATE ...>>> line. Changes nothing in Azure.
.PARAMETER Path
    Path to the C24 (avd-remediation-plan/v1) JSON file to validate and convert.
.PARAMETER TargetAdapter
    Target handoff format: GenericAvd (default, deployment-agnostic Azure CLI/PowerShell guidance plus
    optional non-Azure control-plane overlays), FederalAvd (Azure/FederalAVD Bicep parameter and
    what-if handoff), AvdSwarm (redacted avd-swarm-action-draft/v1 handoff with C35 fitness hook), or
    LandingZone (legacy 3-stage avd-landing-zone orchestrator and Bicep flag overrides).
.PARAMETER LandingZonePath
    Local path to avd-landing-zone used by the LandingZone adapter and optional non-Azure overlay
    instructions.
.PARAMETER ParameterFile
    Target Bicep parameter file path referenced in parameter override comments for LandingZone or
    FederalAvd handoffs.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9_./:\\~-]{1,240}$')]
    [string]$Path,

    [Parameter(Mandatory = $false)]
    [ValidateSet('GenericAvd', 'FederalAvd', 'AvdSwarm', 'LandingZone')]
    [string]$TargetAdapter = 'GenericAvd',

    [Parameter(Mandatory = $false)]
    [ValidatePattern('^[A-Za-z0-9_./:\\~-]{1,240}$')]
    [string]$LandingZonePath = '../avd-landing-zone',

    [Parameter(Mandatory = $false)]
    [ValidatePattern('^[A-Za-z0-9_./:\\~-]{1,240}$')]
    [string]$ParameterFile = 'parameters/dev.bicepparam'
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$schemaFile = Join-Path $repoRoot 'contracts/schemas/remediation-plan.schema.json'
$cpFile = Join-Path $repoRoot 'contracts/control-planes.json'

if (-not (Test-Path -LiteralPath $Path)) {
    throw "Remediation plan not found at '$Path'."
}

$rawJson = Get-Content -Raw -LiteralPath $Path
if (Get-Command Test-Json -ErrorAction SilentlyContinue) {
    $errs = $null
    if (-not (Test-Json -Json $rawJson -SchemaFile $schemaFile -ErrorAction SilentlyContinue -ErrorVariable errs)) {
        $msg = (@($errs) | ForEach-Object { $_.Exception.Message } | Select-Object -First 2) -join ' | '
        throw "C24 plan at '$Path' does not conform to remediation-plan.schema.json: $msg"
    }
}

$plan = $rawJson | ConvertFrom-Json
if ($plan.schema -ne 'avd-remediation-plan/v1') {
    throw "Expected schema 'avd-remediation-plan/v1', got '$($plan.schema)'."
}

$cp = Get-Content -Raw -LiteralPath $cpFile | ConvertFrom-Json
$planeMap = @{}
foreach ($prop in $cp.planes.PSObject.Properties) {
    $planeMap[[string]$prop.Name] = $prop.Value
}

$items = @(if ($null -ne $plan.PSObject.Properties['items']) { $plan.items })
$planesUsed = [System.Collections.Generic.List[string]]::new()
$bicepFlags = [System.Collections.Generic.List[string]]::new()
$stageCommands = [System.Collections.Generic.List[object]]::new()
$genericCommands = [System.Collections.Generic.List[string]]::new()
$federalCommands = [System.Collections.Generic.List[string]]::new()
$swarmActions = [System.Collections.Generic.List[object]]::new()

function Resolve-SwarmCatalogAction {
    param(
        [string]$CheckId,
        [string]$ChangeKind,
        [string]$ChangeCode
    )
    if ($CheckId -match 'drain') { return 'host.drain' }
    if ($CheckId -match 'agent') { return 'host.restart-agent' }
    if ($CheckId -match 'recycle|idle|empty') { return 'host.recycle-empty' }
    if ($CheckId -match 'reregister') { return 'host.reregister' }
    if ($ChangeKind -eq 'manual' -and $ChangeCode -eq 'rebuild-hosts') { return 'host.recycle-empty' }
    return 'operator.review-required'
}

foreach ($it in $items) {
    $itemPlane = if ($null -ne $it.PSObject.Properties['plane'] -and $it.plane) { [string]$it.plane } else { 'azure' }
    if (-not $planesUsed.Contains($itemPlane) -and $planeMap.ContainsKey($itemPlane)) {
        $planesUsed.Add($itemPlane)
        $pDef = $planeMap[$itemPlane]
        $stageNum = if ($itemPlane -eq 'entra') { 1 } elseif ($itemPlane -eq 'power-platform') { 3 } else { 2 }
        $stageCommands.Add([ordered]@{
            stage               = $stageNum
            plane               = $itemPlane
            repo                = [string]$pDef.repo
            deployEntrypoint    = [string]$pDef.entryPoint
            manifest            = [string]$pDef.handoffManifest
            orchestratorCommand = "./scripts/deploy/Invoke-AvdControlPlanes.ps1 -Planes $itemPlane -DryRun"
        })
    }

    $checkId = if ($null -ne $it.PSObject.Properties['check']) { [string]$it.check } else { '' }
    $chg = if ($null -ne $it.PSObject.Properties['change']) { $it.change } else { $null }
    $chgKind = if ($null -ne $chg -and $null -ne $chg.PSObject.Properties['kind']) { [string]$chg.kind } else { 'manual' }
    $chgCode = if ($null -ne $chg -and $null -ne $chg.PSObject.Properties['code']) { [string]$chg.code } else { '' }
    $chgName = if ($null -ne $chg -and $null -ne $chg.PSObject.Properties['name']) { [string]$chg.name } else { '' }
    $hasTo = ($null -ne $chg -and $null -ne $chg.PSObject.Properties['to'])
    $toVal = if ($hasTo) { $chg.to } else { $null }

    if ($null -ne $chg -and $chgKind -eq 'lz-parameter' -and $chgName -and $hasTo) {
        switch ($chgName) {
            'sessionHostVmSize' {
                $bicepFlags.Add("--vm-size '$toVal'")
                $genericCommands.Add("# Azure ($checkId): rebuild or resize session hosts to SKU '$toVal' with rollback snapshot before draining.")
                $federalCommands.Add("# FederalAVD ($checkId): set sessionHostVmSize = '$toVal' in $ParameterFile and run az deployment sub what-if.")
            }
            'sessionHostCount' {
                $bicepFlags.Add("--host-count $toVal")
                $genericCommands.Add("# Azure ($checkId): scale session host count to $toVal via your deployment pipeline or Az PowerShell.")
                $federalCommands.Add("# FederalAVD ($checkId): set sessionHostCount = $toVal in $ParameterFile and run az deployment sub what-if.")
            }
            'maxSessionLimit' {
                $bicepFlags.Add("--max-sessions $toVal")
                $genericCommands.Add("az desktopvirtualization hostpool update --name '<host-pool>' --resource-group '<resource-group>' --max-session-limit $toVal  # $checkId (preflight/dry-run review)")
                $federalCommands.Add("# FederalAVD ($checkId): set maxSessionLimit = $toVal in $ParameterFile and run az deployment sub what-if.")
            }
            'profileQuotaGiB' {
                $bicepFlags.Add("--profile-quota-gib $toVal")
                $genericCommands.Add("az storage share-rm update --resource-group '<resource-group>' --storage-account '<storage-account>' --name '<share>' --quota $toVal  # $checkId (preflight/dry-run review)")
                $federalCommands.Add("# FederalAVD ($checkId): set profileShareQuotaGiB = $toVal in $ParameterFile and run az deployment sub what-if.")
            }
            'profileShareQuotaGiB' {
                $bicepFlags.Add("--profile-quota-gib $toVal")
                $genericCommands.Add("az storage share-rm update --resource-group '<resource-group>' --storage-account '<storage-account>' --name '<share>' --quota $toVal  # $checkId (preflight/dry-run review)")
                $federalCommands.Add("# FederalAVD ($checkId): set profileShareQuotaGiB = $toVal in $ParameterFile and run az deployment sub what-if.")
            }
            default {
                $valJson = $toVal | ConvertTo-Json -Compress
                $bicepFlags.Add("# parameter $chgName = $valJson")
                $genericCommands.Add("# Azure ($checkId): update setting '$chgName' -> $valJson using your existing AVD deployment tool (verify rollback first).")
                $federalCommands.Add("# FederalAVD ($checkId): map parameter '$chgName' = $valJson in $ParameterFile and run az deployment sub what-if.")
            }
        }
    } elseif ($itemPlane -eq 'azure') {
        $label = if ($chgKind -eq 'manual' -and $chgCode) { "manual:$chgCode" } elseif ($chgName) { "${chgKind}:$chgName" } else { $chgKind }
        $genericCommands.Add("# Azure ($checkId): apply '$label' with preflight check and rollback record.")
        $federalCommands.Add("# FederalAVD ($checkId): review '$label' overlay against Azure/FederalAVD template before deployment.")
    }

    $swarmAction = Resolve-SwarmCatalogAction -CheckId $checkId -ChangeKind $chgKind -ChangeCode $chgCode
    $swarmActions.Add([ordered]@{
        order         = [int]$it.order
        check         = $checkId
        plane         = $itemPlane
        outcome       = [string]$it.outcome
        pillar        = [string]$it.pillar
        severity      = [string]$it.severity
        catalogAction = $swarmAction
        changeKind    = $chgKind
        changeRef     = if ($chgName) { $chgName } elseif ($chgCode) { $chgCode } else { 'none' }
        c35FitnessHook = $true
    })
}

$orderedStages = @($stageCommands | Sort-Object stage)
$orderedPlanes = @($orderedStages | ForEach-Object { $_.plane } | Select-Object -Unique)
$nonAzurePlanes = @($orderedPlanes | Where-Object { $_ -ne 'azure' })

$orchestratorDryRun = if ($orderedPlanes.Count -gt 0) {
    "./scripts/deploy/Invoke-AvdControlPlanes.ps1 -Planes $($orderedPlanes -join ',') -DryRun"
} else {
    './scripts/deploy/Invoke-AvdControlPlanes.ps1 -DryRun'
}

$lines = [System.Collections.Generic.List[string]]::new()
$adapterCommands = [System.Collections.Generic.List[string]]::new()
$swarmDraft = $null

switch ($TargetAdapter) {
    'GenericAvd' {
        $lines.Add("# Deployment-agnostic C24 remediation plan (adapter: GenericAvd, estate: $($plan.estate))")
        $lines.Add("# Preflight: capture current config snapshot and verify rollback path before applying any change.")
        foreach ($cmd in $genericCommands) {
            $lines.Add($cmd)
            $adapterCommands.Add($cmd)
        }
        if ($nonAzurePlanes.Count -gt 0) {
            $overlayCmd = "./scripts/deploy/Invoke-AvdControlPlanes.ps1 -Planes $($nonAzurePlanes -join ',') -DryRun"
            $orchestratorDryRun = $overlayCmd
            $lines.Add("# Optional non-Azure control-plane overlay ($($nonAzurePlanes -join ', ')):")
            $lines.Add($overlayCmd)
            $adapterCommands.Add($overlayCmd)
        }
    }
    'FederalAvd' {
        $lines.Add("# Azure/FederalAVD C24 remediation handoff (adapter: FederalAvd, estate: $($plan.estate))")
        $lines.Add("# Run parameter updates through Azure/FederalAVD Bicep templates with what-if review:")
        $whatIfCmd = "az deployment sub what-if --location '<region>' --template-file './main.bicep' --parameters '$ParameterFile'"
        $lines.Add($whatIfCmd)
        $adapterCommands.Add($whatIfCmd)
        foreach ($cmd in $federalCommands) {
            $lines.Add($cmd)
            $adapterCommands.Add($cmd)
        }
        if ($nonAzurePlanes.Count -gt 0) {
            $overlayCmd = "./scripts/deploy/Invoke-AvdControlPlanes.ps1 -Planes $($nonAzurePlanes -join ',') -DryRun"
            $orchestratorDryRun = $overlayCmd
            $lines.Add("# Optional non-Azure control-plane overlay ($($nonAzurePlanes -join ', ')) via avd-landing-zone:")
            $lines.Add($overlayCmd)
            $adapterCommands.Add($overlayCmd)
        }
    }
    'AvdSwarm' {
        $swarmDraft = [ordered]@{
            schema          = 'avd-swarm-action-draft/v1'
            estate          = [string]$plan.estate
            plannedOn       = [string]$plan.plannedOn
            sourceC24Schema = [string]$plan.schema
            c35FitnessHook  = $true
            actions         = @($swarmActions)
        }
        $lines.Add("# avd-swarm C24 handoff draft (adapter: AvdSwarm, estate: $($plan.estate))")
        $lines.Add("# Redacted draft only: zero resource IDs, hostnames, or secrets. Gate evaluates L0-L3 oversight + C35 fitness hooks.")
        $lines.Add(($swarmDraft | ConvertTo-Json -Depth 6))
        $adapterCommands.Add("python3 -m avd_gate oversight --plan '<draft-plan.json>' --evidence '<gate-evidence.json>'")
    }
    'LandingZone' {
        $lines.Add("# avd-landing-zone C24 remediation plan execution block (estate: $($plan.estate))")
        $lines.Add("Set-Location '$LandingZonePath'")
        $lines.Add($orchestratorDryRun)
        $adapterCommands.Add($orchestratorDryRun)
        foreach ($st in $orderedStages) {
            $lines.Add("# Stage $($st.stage) ($($st.plane) -> $($st.repo)): $($st.deployEntrypoint) (manifest: $($st.manifest))")
        }
        if ($bicepFlags.Count -gt 0) {
            $lines.Add("# Bicep parameter / deploy.sh overrides ($ParameterFile):")
            foreach ($flag in $bicepFlags) {
                $lines.Add("#   $flag")
            }
        }
    }
}

$blockText = $lines -join "`n"
Write-Output $blockText

$state = [ordered]@{
    v                  = 1
    stage              = 'c24-bridge'
    targetAdapter      = $TargetAdapter
    schema             = $plan.schema
    estate             = $plan.estate
    itemCount          = $items.Count
    planes             = $orderedPlanes
    controlPlaneStages = $orderedStages
    bicepOverrides     = @($bicepFlags)
    adapterCommands    = @($adapterCommands)
    orchestratorDryRun = $orchestratorDryRun
    status             = 'pass'
    summary            = "Validated C24 plan for estate '$($plan.estate)' using adapter '$TargetAdapter' ($($items.Count) item(s) across plane(s): $($orderedPlanes -join ', '))."
}
if ($null -ne $swarmDraft) {
    $state['swarmDraft'] = $swarmDraft
}

$json = $state | ConvertTo-Json -Compress -Depth 8
Write-Output "<<<AVDREM-STATE $json AVDREM-STATE>>>"
