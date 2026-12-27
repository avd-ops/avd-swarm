# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.

<#
.SYNOPSIS
    Thin Cloud Shell wrapper for adapters/foundry/bootstrap_access.py (--plan, --apply, --revoke).

.DESCRIPTION
    Delegates post-creation Entra Agent ID RBAC verification, idempotent assignment, and
    receipt-scoped revocation to bootstrap_access.py using strict --flag=$value forwarding
    to prevent CLI argument and Windows shell injection.

.PARAMETER Plan
    Run read-only discovery, forbidden-role auditing, and diff planning (default mode).

.PARAMETER Apply
    Create missing unconditional assignments after verifying the plan has zero blockers.

.PARAMETER Revoke
    Delete only assignments recorded in the JSON receipt's created[] array.

.PARAMETER ReceiptPath
    Path to the JSON receipt emitted by -Apply (required when -Revoke is used).

.PARAMETER Specialist
    Foundry hosted-agent specialist class ('hosts' or 'cost').

.PARAMETER AgentPrincipalId
    Entra Agent ID object ID (GUID) returned after hosted-agent creation.

.PARAMETER AvdResourceGroupIds
    One or more AVD resource group ARM IDs (/subscriptions/<id>/resourceGroups/<rg>).

.PARAMETER FoundryAccountId
    Optional Microsoft.CognitiveServices/accounts ARM ID for the Foundry account.

.PARAMETER ContentSafetyAccountId
    Optional Microsoft.CognitiveServices/accounts ARM ID for Prompt Shields (requires disableLocalAuth=true).

.PARAMETER McpAppSpId
    Optional service principal object ID (GUID) for the avd-swarm MCP server app.

.PARAMETER McpAppRoleId
    Optional app role ID (GUID) matching mcp.foundry on the MCP server app.

.EXAMPLE
    ./Bootstrap-HostedAccess.ps1 -Plan -Specialist hosts -AgentPrincipalId '00000000-0000-0000-0000-000000000000' -AvdResourceGroupIds '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-avd-lab'

.EXAMPLE
    ./Bootstrap-HostedAccess.ps1 -Revoke -ReceiptPath './receipt.json'
#>
[CmdletBinding(DefaultParameterSetName = 'Plan')]
param(
    [Parameter(ParameterSetName = 'Plan')]
    [switch] $Plan,

    [Parameter(ParameterSetName = 'Apply', Mandatory)]
    [switch] $Apply,

    [Parameter(ParameterSetName = 'Revoke', Mandatory)]
    [switch] $Revoke,

    [Parameter(ParameterSetName = 'Revoke', Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string] $ReceiptPath,

    [Parameter(ParameterSetName = 'Plan')]
    [Parameter(ParameterSetName = 'Apply')]
    [ValidateSet('hosts', 'cost')]
    [string] $Specialist = 'hosts',

    [Parameter(ParameterSetName = 'Plan', Mandatory)]
    [Parameter(ParameterSetName = 'Apply', Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
    [string] $AgentPrincipalId,

    [Parameter(ParameterSetName = 'Plan', Mandatory)]
    [Parameter(ParameterSetName = 'Apply', Mandatory)]
    [ValidateCount(1, 20)]
    [ValidatePattern('^/subscriptions/[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}/resourceGroups/[A-Za-z0-9._()-]{1,90}$')]
    [string[]] $AvdResourceGroupIds,

    [Parameter(ParameterSetName = 'Plan')]
    [Parameter(ParameterSetName = 'Apply')]
    [ValidatePattern('^$|^/subscriptions/[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}/resourceGroups/[A-Za-z0-9._()-]{1,90}/providers/Microsoft\.CognitiveServices/accounts/[A-Za-z0-9-]{2,64}$')]
    [string] $FoundryAccountId = '',

    [Parameter(ParameterSetName = 'Plan')]
    [Parameter(ParameterSetName = 'Apply')]
    [ValidatePattern('^$|^/subscriptions/[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}/resourceGroups/[A-Za-z0-9._()-]{1,90}/providers/Microsoft\.CognitiveServices/accounts/[A-Za-z0-9-]{2,64}$')]
    [string] $ContentSafetyAccountId = '',

    [Parameter(ParameterSetName = 'Plan')]
    [Parameter(ParameterSetName = 'Apply')]
    [ValidatePattern('^$|^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
    [string] $McpAppSpId = '',

    [Parameter(ParameterSetName = 'Plan')]
    [Parameter(ParameterSetName = 'Apply')]
    [ValidatePattern('^$|^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
    [string] $McpAppRoleId = ''
)

$ErrorActionPreference = 'Stop'

$scriptPath = Join-Path $PSScriptRoot 'bootstrap_access.py'
if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
    throw "Missing bootstrap_access.py at $scriptPath"
}

$pythonExe = $null
$pythonPrefix = @()
if (Get-Command py -ErrorAction SilentlyContinue) {
    $pythonExe = 'py'
    $pythonPrefix = @('-3')
}
elseif (Get-Command python3 -ErrorAction SilentlyContinue) {
    $pythonExe = 'python3'
}
else {
    throw 'Python 3 interpreter not found (expected py -3 or python3).'
}

$cliArgs = @($pythonPrefix + @($scriptPath))
if ($PSCmdlet.ParameterSetName -eq 'Revoke') {
    $cliArgs += '--revoke'
    $cliArgs += "--receipt=$ReceiptPath"
}
else {
    $cliArgs += $(if ($Apply) { '--apply' } else { '--plan' })
    $cliArgs += "--specialist=$Specialist"
    $cliArgs += "--agent-principal-id=$AgentPrincipalId"
    foreach ($rgId in $AvdResourceGroupIds) {
        $cliArgs += "--avd-resource-group-id=$rgId"
    }
    if ($FoundryAccountId) { $cliArgs += "--foundry-account-id=$FoundryAccountId" }
    if ($ContentSafetyAccountId) { $cliArgs += "--content-safety-account-id=$ContentSafetyAccountId" }
    if ($McpAppSpId) { $cliArgs += "--mcp-app-sp-id=$McpAppSpId" }
    if ($McpAppRoleId) { $cliArgs += "--mcp-app-role-id=$McpAppRoleId" }
}

& $pythonExe @cliArgs
exit $LASTEXITCODE
