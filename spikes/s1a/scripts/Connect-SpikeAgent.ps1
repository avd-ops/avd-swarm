# avd-swarm S1a spike: let the hosted agent's identity call the MCP server. Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
<#
.SYNOPSIS
Gives the hosted agent's identity (deploy_agent.py's identityPrincipalId) the MCP server's app
role, so it can get a token for the server. Its result is Q5 evidence either way: whether an
agent identity can hold an app role at all.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string] $AgentPrincipalId,
    [Parameter(Mandatory)][string] $McpAppSpId,
    [Parameter(Mandatory)][string] $McpAppRoleId,
    [string] $ContentSafetyId = '',
    [string] $FoundryId = '',
    [ValidateRange(0, 600)][int] $PropagationWaitSeconds = 60
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Spike.psm1') -Force

Write-SpikeStep "Reading the agent identity $AgentPrincipalId from Graph"
$agent = Invoke-SpikeAz -Step 'get-agent-identity' -Arguments @('rest', '--method', 'get', '--url',
    "https://graph.microsoft.com/v1.0/servicePrincipals/$($AgentPrincipalId)?`$select=id,appId,displayName,servicePrincipalType,tags")
Write-Host ($agent | ConvertTo-Json -Compress)

Write-SpikeStep 'Assigning the MCP app role to it'
$body = @{ principalId = $AgentPrincipalId; resourceId = $McpAppSpId; appRoleId = $McpAppRoleId } | ConvertTo-Json -Compress
$bodyFile = New-TemporaryFile
Set-Content -LiteralPath $bodyFile.FullName -Value $body
try {
    if ($PSCmdlet.ShouldProcess($AgentPrincipalId, 'assign MCP app role')) {
        $assignment = Invoke-SpikeAz -Step 'assign-app-role' -Arguments @('rest', '--method', 'post', '--url',
            "https://graph.microsoft.com/v1.0/servicePrincipals/$AgentPrincipalId/appRoleAssignments", '--body', "@$($bodyFile.FullName)")
        Write-Host ($assignment | ConvertTo-Json -Compress)
        Write-Host 'RESULT Q5 app role: assigned to the agent identity'
    }
}
finally {
    Remove-Item -LiteralPath $bodyFile.FullName -ErrorAction SilentlyContinue
}

if ($ContentSafetyId) {
    $cognitiveServicesUserRoleId = 'a97b65f3-24c7-4388-baec-2e87135dc908'
    Write-SpikeStep "Granting Cognitive Services User on $ContentSafetyId to $AgentPrincipalId (Prompt Shields)"
    if ($PSCmdlet.ShouldProcess($ContentSafetyId, 'assign Cognitive Services User')) {
        $null = Invoke-SpikeAz -Step 'assign-content-safety' -Arguments @(
            'role', 'assignment', 'create',
            '--assignee-object-id', $AgentPrincipalId,
            '--assignee-principal-type', 'ServicePrincipal',
            '--role', $cognitiveServicesUserRoleId,
            '--scope', $ContentSafetyId
        )
    }
}

if ($FoundryId) {
    $foundryUserRoleId = Get-SpikeRoleId -Names @('Foundry User', 'Azure AI User')
    $openAiUserRoleId = '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd'
    foreach ($grant in @(
        @{ Name = 'Foundry User'; Id = $foundryUserRoleId; Step = 'assign-foundry-user' },
        @{ Name = 'Cognitive Services OpenAI User'; Id = $openAiUserRoleId; Step = 'assign-openai-user' }
    )) {
        Write-SpikeStep "Granting $($grant.Name) on $FoundryId to $AgentPrincipalId (Foundry inference)"
        if ($PSCmdlet.ShouldProcess($FoundryId, "assign $($grant.Name)")) {
            $null = Invoke-SpikeAz -Step $grant.Step -Arguments @(
                'role', 'assignment', 'create',
                '--assignee-object-id', $AgentPrincipalId,
                '--assignee-principal-type', 'ServicePrincipal',
                '--role', $grant.Id,
                '--scope', $FoundryId
            )
        }
    }
}

if ($PropagationWaitSeconds -gt 0 -and $PSCmdlet.ShouldProcess($AgentPrincipalId, "wait ${PropagationWaitSeconds}s for propagation")) {
    Write-SpikeStep "Waiting ${PropagationWaitSeconds}s for Entra app role and Azure RBAC propagation"
    for ($w = 15; $w -le $PropagationWaitSeconds; $w += 15) {
        Start-Sleep -Seconds 15
        Write-Host "  [$w/${PropagationWaitSeconds}s] Waiting for Entra app role and Azure RBAC propagation..."
    }
    $rem = $PropagationWaitSeconds % 15
    if ($rem -gt 0) {
        Start-Sleep -Seconds $rem
        Write-Host "  [$PropagationWaitSeconds/${PropagationWaitSeconds}s] Waiting for Entra app role and Azure RBAC propagation..."
    }
}
