# avd-swarm S1a spike, start to finish. Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware or Microsoft.
<#
.SYNOPSIS
Runs the whole S1a spike in one command: price, open the spend run, deploy, Q1-Q6, keep the
evidence, tear down and close the run. Everything it needs is in this public repo: the spend run is
spend/spend_guard.py, which refuses the run before anything is deployed if the estimate is over
-RunCap or would take the month past -MonthlyCap.

.DESCRIPTION
Run it in Azure Cloud Shell (PowerShell), signed in to the sandbox subscription. It stops twice
for you: once to confirm the estimate before anything is deployed, and once before teardown so you
can do the Q5 portal steps while the agent still exists (-NoPause skips that).

It resumes: progress lives in ~/clouddrive/avdswarm-spike/progress.json, so after a Cloud Shell
disconnect, run the same command again and it picks up at the first step that hasn't finished.
If a step fails, it tears down and closes the run unless you pass -KeepOnFailure.
Everything it prints is also saved as a transcript next to the evidence.

.EXAMPLE
& ~/avd-swarm/spikes/s1a/Invoke-Spike.ps1
.EXAMPLE
& ~/avd-swarm/spikes/s1a/Invoke-Spike.ps1 -TeardownOnly
.EXAMPLE
& ~/avd-swarm/spikes/s1a/Invoke-Spike.ps1 -Provider Anthropic
The fallback while Foundry has no Claude quota: Anthropic's API from a Container App, and Entra Agent ID
through Graph instead of Foundry. No API key: after the deploy it shows the values for a workload identity
federation rule in the Claude Console, asks for the rule's IDs, and checks the token exchange before any question.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Used inside the step script blocks.')]
[CmdletBinding()]
param(
    # A name for the subscription you run labs in; the spend guard allows one open run per sandbox.
    [string] $Sandbox = 'lab',
    [double] $RunCap = 20,
    # Your monthly cap for this subscription, in its billing currency. Asked for when not given.
    [double] $MonthlyCap,
    # Month to date by hand, when Cost Management can't be read on this subscription (the spend guard refuses without it).
    [Nullable[double]] $MonthToDate,
    # Where the run records go. Keep it private: it's yours, not this repo's.
    [string] $LedgerPath = (Join-Path $HOME 'clouddrive/avdswarm-spend'),
    # Comma-separated MCP tool names for the Hosts agent. Default: the read-only host pool and session host tools found in Q3.
    [string] $AllowedTools,
    [ValidateSet('python_3_13', 'python_3_14')][string] $Runtime = 'python_3_13',
    # Open the run even if a line is unpriced (the estimate's note says which).
    [switch] $AllowUnpriced,
    # Don't wait before teardown (skips the Q5 portal steps).
    [switch] $NoPause,
    # Leave the resources up when a step fails, to look at them. Run -TeardownOnly after.
    [switch] $KeepOnFailure,
    [switch] $TeardownOnly,
    # Foundry: hosted agents in Foundry (ModelFamily OpenAI default; Claude when quota exists). AzureOpenAI / Anthropic: Container App path.
    [ValidateSet('Foundry', 'Anthropic', 'AzureOpenAI')][string] $Provider = 'Foundry',
    [ValidateSet('OpenAI', 'Claude')][string] $ModelFamily = 'OpenAI',
    # Scan the question and tool results with Prompt Shields on a free-tier Content Safety resource (red team R26).
    [switch] $PromptShields,
    [ValidateSet('observe', 'enforce')][string] $PromptShieldsMode = 'observe',
    [string] $BrainCommit = '',
    [bool] $ScaleToZero = $true,
    [string] $Location = '',
    [string] $ResourceGroupLocation = '',
    # Unattended mode for avd-sandbox batch runner (Invoke-AvdSandboxBatch.ps1): skips interactive Read-Host prompts when -MonthlyCap is given.
    [switch] $Unattended
)
$ErrorActionPreference = 'Stop'
if ($Unattended) { $NoPause = $true }

$Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)          # ~/avd-swarm
$Guard = Join-Path $Repo 'spend/spend_guard.py'
$Kit = $PSScriptRoot
$Spike = Join-Path $HOME 'clouddrive/avdswarm-spike'
$Venv = Join-Path $HOME 'avdswarm-spike-venv'
$Py = if ($IsWindows) { Join-Path $Venv 'Scripts/python.exe' } else { Join-Path $Venv 'bin/python' }
$Pip = if ($IsWindows) { Join-Path $Venv 'Scripts/pip.exe' } else { Join-Path $Venv 'bin/pip' }
$ProgressFile = Join-Path $Spike 'progress.json'
New-Item -ItemType Directory -Force $Spike | Out-Null

function Invoke-HostPython {
    param([Parameter(ValueFromRemainingArguments)][string[]] $Arguments)
    if (Test-Path $Py) { & $Py @Arguments; return }
    if ($IsWindows) {
        if (Get-Command py -ErrorAction SilentlyContinue) { & py -3 @Arguments; return }
        if (Get-Command python -ErrorAction SilentlyContinue) { & python @Arguments; return }
    }
    & python3 @Arguments
}

function Write-Phase([string] $Message) { Write-Host "`n======== $Message ========" -ForegroundColor Cyan }

function Get-SpikeProgress {
    if (Test-Path $ProgressFile) { return Get-Content -Raw $ProgressFile | ConvertFrom-Json -AsHashtable }
    @{ done = @(); results = @{} }
}
function Save-SpikeProgress($Progress) { $Progress | ConvertTo-Json -Depth 6 | Set-Content $ProgressFile }

function Get-LastJson {
    # The kit's scripts end with one JSON line; everything before it is progress for the reader.
    param([object[]] $Lines, [string] $Step)
    $json = @($Lines | ForEach-Object { "$_" } | Where-Object { $_ -match '^\{.*\}$' } |
            ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { -not $Step -or $_.step -eq $Step })
    if ($json.Count -eq 0) { throw "No '$Step' result line in the output above." }
    $json[-1]
}

function Invoke-Native {
    # Runs a Python tool, shows its output as it comes, and fails with the exit code.
    param([string] $Step, [string[]] $Arguments, [int[]] $OkExitCodes = @(0))
    Write-Host "--> $Step"
    $lines = & $Py @Arguments 2>&1 | ForEach-Object { $line = "$_"; Write-Host $line; $line }
    if ($LASTEXITCODE -notin $OkExitCodes) { throw "$Step failed with exit code $LASTEXITCODE (output above)." }
    , @($lines)
}

function Invoke-NativeAz {
    # az with the full error on failure (lesson 0012).
    param([string[]] $Arguments)
    $out = & az @Arguments --only-show-errors -o json 2>&1
    if ($LASTEXITCODE) { throw "az $($Arguments[0..1] -join ' ') failed: $($out -join "`n")" }
    $out
}

function Wait-SpikeAgentsHealthy {
    # The agents app reinstalls on each revision; wait until it answers with the expected allowlist (at most 10 minutes).
    param([string] $Url, [string] $Allowed)
    $waitStarted = [datetime]::UtcNow
    for ($i = 0; $i -lt 60; $i++) {
        try {
            $health = Invoke-RestMethod -Uri "$Url/healthz" -TimeoutSec 10
            if (($health.allowedTools -join ',') -eq $Allowed) { Write-Host "Agents app is up with allowlist: $Allowed"; return }
        }
        catch { Write-Verbose "not up yet: $($_.Exception.Message)" }
        if (($i + 1) % 2 -eq 0) {
            $elapsed = ([datetime]::UtcNow - $waitStarted).ToString('mm\m\ ss\s')
            Write-Host "  [$elapsed] Still waiting for agents app revision with allowlist..."
        }
        Start-Sleep -Seconds 10
    }
    throw "The agents app didn't come back with the new allowlist in 10 minutes ($Url/healthz)."
}

function Invoke-Step {
    param([string] $Name, [scriptblock] $Body)
    $progress = Get-SpikeProgress
    if ($Name -in $progress.done) { Write-Host "(already done: $Name)"; return }
    Write-Phase $Name
    & $Body $progress
    $progress = Get-SpikeProgress
    $progress.done = @($progress.done) + $Name
    Save-SpikeProgress $progress
}

function Save-SpikeResult([string] $Key, $Value) {
    $progress = Get-SpikeProgress
    $progress.results[$Key] = $Value
    Save-SpikeProgress $progress
}

function Invoke-Teardown {
    Write-Phase 'Teardown: delete everything and close the spend run'
    $runId = if (Test-Path "$Spike/run-id") { Get-Content "$Spike/run-id" } else { $null }
    if (-not $runId) { Write-Host 'No spend run was opened, so nothing was deployed.'; return }
    $runProvider = if (Test-Path "$Spike/provider") { Get-Content "$Spike/provider" } else { $Provider }
    $runLocation = if ($Location) { $Location } elseif (Test-Path "$Spike/location") { (Get-Content "$Spike/location" -Raw).Trim() } elseif ($runProvider -in @('Anthropic', 'AzureOpenAI')) { 'northcentralus' } else { 'eastus2' }
    & (Join-Path $Kit 'scripts/Remove-Spike.ps1') -RunId $runId -Provider $runProvider -Location $runLocation | Select-Object -Last 1 | Set-Content "$Spike/teardown-$runId.json"
    $removeExit = $LASTEXITCODE
    # Token spend billed outside Azure (the Anthropic fallback): what the agent service metered, from the eval records.
    $closeArgs = @($Guard, '--ledger', $LedgerPath, '--sandbox', $Sandbox, 'close', '--run-id', $runId, '--teardown', "$Spike/teardown-$runId.json")
    if ($runProvider -eq 'Anthropic') {
        $opened = (Get-Item "$Spike/run-id").LastWriteTime
        $tokenCost = (Get-ChildItem $Spike -Filter 'evals*.jsonl' -ErrorAction SilentlyContinue | Where-Object LastWriteTime -GE $opened |
                Get-Content | Where-Object { $_.Trim() } | ForEach-Object { ($_ | ConvertFrom-Json).costUsd } | Measure-Object -Sum).Sum
        $closeArgs += @('--token-cost', [string][double]$tokenCost, '--token-source', 'metered from the eval records; check the Claude Console usage page')
    }
    Invoke-HostPython @closeArgs
    if ($removeExit -or $LASTEXITCODE) { throw 'Teardown left something behind (listed above). Clean it up and run -TeardownOnly again.' }
    Save-SpikeResult 'teardown' 'clean'
    Write-Host "`nRun $runId closed. Delete the report-only Conditional Access policy if you made one."
    Write-Host "Three days from now, settle the actual cost: python3 $Guard --ledger $LedgerPath --sandbox $Sandbox settle --run-id $runId"
    Move-Item $ProgressFile "$Spike/progress-$runId.json" -Force
    Remove-Item "$Spike/run-id", "$Spike/provider", "$Spike/location" -Force -ErrorAction SilentlyContinue
}

Start-Transcript -Path (Join-Path $Spike "transcript-$([datetime]::UtcNow.ToString('yyyyMMdd-HHmmss')).txt") | Out-Null
try {
    # ---------- Prerequisites ----------
    Write-Phase 'Checking the subscription and the tools'
    Import-Module (Join-Path $Kit 'scripts/Spike.psm1') -Force
    $account = az account show -o json | ConvertFrom-Json
    Write-Host "Subscription: $($account.name)  User: $($account.user.name)"

    if ($TeardownOnly) { Invoke-Teardown; return }

    # The stop rule: a run past its planned hours goes straight to teardown.
    if (Test-Path "$Spike/run-id") {
        Invoke-HostPython $Guard --ledger $LedgerPath --sandbox $Sandbox status | Out-Host
        if ($LASTEXITCODE -eq 1) {
            Write-Host 'STOP: the open run is past its planned hours (above). Tearing down.' -ForegroundColor Red
            Invoke-Teardown; return
        }
    }
    if ((Test-Path "$Spike/provider") -and (Get-Content "$Spike/provider") -ne $Provider) {
        $Provider = Get-Content "$Spike/provider"
        Write-Host "Resuming the open run with -Provider $Provider, the provider it was opened with."
    }

    # Cloud Shell's default MSI token proxy (user.cloudShellID = true) rejects custom api://<mcpAppId> audiences.
    # Run az logout + az login --use-device-code upfront (before opening the spend run) so all custom api:// scopes work.
    if ($account.user.cloudShellID -eq $true) {
        Write-Host 'Cloud Shell MSI token proxy detected (rejects custom api:// audiences for the MCP server).' -ForegroundColor Yellow
        Write-Host 'Running az logout + az login --use-device-code so custom api:// scopes work across all steps...' -ForegroundColor Yellow
        $null = & az logout 2>$null
        & az login --tenant $account.tenantId --use-device-code --only-show-errors -o none 2>&1 |
            ForEach-Object { Write-Host "  $_" -ForegroundColor Yellow }
        if ($LASTEXITCODE) { throw 'az login --use-device-code failed. Nothing was deployed.' }
        $null = & az account set --subscription $account.id
        $account = az account show -o json | ConvertFrom-Json
    }

    if ($Provider -in @('Anthropic', 'AzureOpenAI') -and 'deploy' -notin (Get-SpikeProgress).done) {
        Connect-SpikeAgentGraph -TenantId $account.tenantId
    }

    # The deployment registers the MCP server's Entra app, and Q2 assigns its app role to the agents.
    # Both need an Entra role; check before the spend run opens, not halfway through the deploy.
    if ('deploy' -notin (Get-SpikeProgress).done) {
        $needed = 'Global Administrator', 'Application Administrator', 'Cloud Application Administrator'
        $roles = @(az rest --method get --url 'https://graph.microsoft.com/v1.0/me/transitiveMemberOf/microsoft.graph.directoryRole?$select=displayName' `
                --query 'value[].displayName' -o tsv 2>&1)
        if ($LASTEXITCODE) { throw "Could not read your Entra roles: $($roles -join ' ')" }
        if (-not ($roles | Where-Object { $_ -in $needed })) {
            throw "$($account.user.name) has none of: $($needed -join ', ') (has: $(if ($roles) { $roles -join ', ' } else { 'no Entra roles' })). " +
                'The spike creates an Entra app for the MCP server and assigns its app role to the agents. ' +
                'Sign in to Cloud Shell as an account with one of those roles, or assign Cloud Application Administrator to this one for the run. Nothing was deployed.'
        }
        Write-Host "Entra role for the app registration: $(@($roles | Where-Object { $_ -in $needed }) -join ', ')"
    }

    # Each Claude deployment needs 50 (thousand tokens per minute; Start-Spike.ps1 -Capacity) of the subscription's quota in eastus2,
    # and new subscriptions can start at 0. Check before the spend run opens when ModelFamily is Claude.
    if ($Provider -eq 'Foundry' -and $ModelFamily -eq 'Claude' -and 'deploy' -notin (Get-SpikeProgress).done) {
        Write-Host 'Reading the subscription''s Claude quota in eastus2 ...'
        $usage = @(az cognitiveservices usage list -l eastus2 -o json --only-show-errors 2>&1)
        if ($LASTEXITCODE) { throw "Could not read the Foundry quota in eastus2: $($usage -join ' ')" }
        $claudeQuota = @(($usage -join "`n") | ConvertFrom-Json | Where-Object { $_.name.localizedValue -match 'Claude' })
        foreach ($q in $claudeQuota) { Write-Host "  $($q.name.localizedValue): $($q.currentValue) of $($q.limit) used ($($q.name.value))" }
        $short = foreach ($m in 'claude-haiku-5-5', 'claude-opus-5-5', 'claude-sonnet-5-5') {
            # claude-haiku-5-5 -> 'Claude Haiku 5.5'
            $label = ($m -replace '^claude-(\w+)-(\d+)-(\d+)$', 'Claude $1 $2.$3')
            $lines = @($claudeQuota | Where-Object { $_.name.localizedValue -match "$([regex]::Escape($label))$" })
            if (-not $lines) { Write-Warning "No quota line found for $label; the deploy will tell." }
            elseif (-not ($lines | Where-Object { ($_.limit - $_.currentValue) -ge 50 })) { $label }
        }
        if ($short) {
            throw "Less than 50 thousand TPM of Claude quota left in eastus2 for: $(@($short) -join ', '). Request Tokens Per Minute quota for them in the Foundry portal (Quota page, eastus2, Global Standard; 50 thousand TPM each), then rerun, or run the fallback with -Provider Anthropic. Nothing was deployed and no spend run was opened."
        }
    }

    $progress = Get-SpikeProgress
    if ($progress.done.Count -eq 0) {
        if (-not $MonthlyCap) {
            if ($Unattended) { throw '-Unattended requires -MonthlyCap to be passed explicitly.' }
            $MonthlyCap = [double](Read-Host "Your monthly cap for this subscription (what you're willing to spend on it this month, billing currency)")
        }
        if (-not $Unattended) {
            $answer = Read-Host "Run the S1a spike in this subscription (sandbox '$Sandbox', run cap $RunCap, monthly cap $MonthlyCap)? [y/N]"
            if ($answer -notmatch '^(y|yes)$') { Write-Host 'Stopped; nothing was done.'; return }
        }
    }
    else {
        Write-Host "Resuming; done so far: $($progress.done -join ', ')"
    }

    if (-not (Test-Path $Py)) {
        Write-Host 'Creating the Python environment (a minute or two)...'
        Invoke-HostPython -m venv $Venv
    }
    & $Pip install -q -r (Join-Path $Kit 'tools/requirements.txt')
    if ($LASTEXITCODE) { throw 'pip install failed (output above).' }

    $targetLocation = if ($Location) { $Location } elseif ($Provider -in @('Anthropic', 'AzureOpenAI')) { 'northcentralus' } else { 'eastus2' }
    $targetRgLocation = if ($ResourceGroupLocation) { $ResourceGroupLocation } else { $targetLocation }

    # ---------- Price it and open the spend run ----------
    Invoke-Step 'price-and-open-run' {
        $estimateArgs = if ($Provider -in @('Anthropic', 'AzureOpenAI')) {
            @{ Provider = $Provider; Region = $targetLocation; PromptShields = $PromptShields }
        }
        else {
            @{ Provider = $Provider; ModelFamily = $ModelFamily; Region = $targetLocation; PromptShields = $PromptShields }
        }
        $estimate = & (Join-Path $Kit 'scripts/Get-SpikeEstimate.ps1') @estimateArgs | Select-Object -Last 1 | ConvertFrom-Json
        Write-Host "`nAzure lines: $($estimate.manualAmount) ($($estimate.unpricedLines) unpriced)`n$($estimate.manualNote)"
        if ($estimate.unpricedLines -gt 0 -and -not $AllowUnpriced) {
            throw "$($estimate.unpricedLines) line(s) unpriced (warnings above). Nothing is deployed. Rerun with -AllowUnpriced to open the run anyway."
        }
        if (-not $Unattended) {
            $answer = Read-Host "Open the spend run with these Azure lines plus the token estimate, run cap ${RunCap}? [y/N]"
            if ($answer -notmatch '^(y|yes)$') { throw 'Stopped at the estimate; nothing is deployed.' }
        }
        if (-not $MonthlyCap) { $MonthlyCap = [double](Read-Host 'Your monthly cap for this subscription (billing currency)') }
        $openArgs = @($Guard, '--ledger', $LedgerPath, '--sandbox', $Sandbox, 'open', '--purpose', "avd-swarm S1a spike ($Provider)",
            '--resource-group', 'rg-avdswarm-spike', '--hours', '6', '--estimate', [string]$estimate.manualAmount,
            '--estimate-note', $estimate.manualNote, '--unpriced-lines', [string]$estimate.unpricedLines,
            '--run-cap', [string]$RunCap, '--monthly-cap', [string]$MonthlyCap)
        if ($AllowUnpriced) { $openArgs += '--allow-unpriced' }
        if ($null -ne $MonthToDate) { $openArgs += @('--month-to-date', [string]$MonthToDate) }
        $lines = @(Invoke-HostPython @openArgs | ForEach-Object { Write-Host $_; "$_" })
        $run = Get-LastJson $lines 'spend-open'
        if ($run.status -ne 'open') { throw "The spend run was refused: $($run.runId) is $($run.status). Nothing is deployed." }
        $run.runId | Set-Content "$Spike/run-id"
        $Provider | Set-Content "$Spike/provider"
        $targetLocation | Set-Content "$Spike/location"
        Write-Host "Run $($run.runId) is open."
    }
    $RunId = Get-Content "$Spike/run-id"

    # ---------- Deploy, Q1 ----------
    Invoke-Step 'deploy' {
        if ($Provider -in @('Anthropic', 'AzureOpenAI')) {
            Write-Host "Deploying the resource group, the MCP server, the agents app ($Provider) and the host pool, and creating the Agent ID blueprint; 5 to 15 minutes."
            & (Join-Path $Kit 'scripts/Start-Spike.ps1') -RunId $RunId -Provider $Provider -Location $targetLocation `
                -ResourceGroupLocation $targetRgLocation `
                -PromptShields:$PromptShields -PromptShieldsMode $PromptShieldsMode -ScaleToZero $ScaleToZero -BrainCommit $BrainCommit |
                Select-Object -Last 1 | Set-Content "$Spike/state.json"
        }
        else {
            Write-Host "Deploying the resource group, Foundry ($ModelFamily), the MCP server and the host pool; this takes 5 to 10 minutes."
            $startArgs = @{ RunId = $RunId; Location = $targetLocation; ModelFamily = $ModelFamily; PromptShields = $PromptShields; PromptShieldsMode = $PromptShieldsMode }
            if ($ResourceGroupLocation) { $startArgs['ResourceGroupLocation'] = $ResourceGroupLocation }
            & (Join-Path $Kit 'scripts/Start-Spike.ps1') @startArgs | Select-Object -Last 1 | Set-Content "$Spike/state.json"
        }
    }
    $s = Get-Content "$Spike/state.json" | ConvertFrom-Json
    if ($Provider -eq 'AzureOpenAI') {
        Save-SpikeResult 'Q1' "keyless Azure OpenAI fallback ladder deployed: $($s.compareDeployments -join ' -> ')"
        Invoke-Step 'azure-openai-check' {
            $operatorToken = Get-SpikeOperatorToken -AppId $s.mcpAppId -TenantId $s.tenantId -SubscriptionId $account.id
            Write-Host 'Checking keyless Entra token acquisition for Azure OpenAI (no model call, no tokens spent)'
            $check = Invoke-WebRequest -Uri "$($s.agentsUrl)/claude-check" -Method Post -SkipHttpErrorCheck -Headers @{ Authorization = "Bearer $operatorToken" }
            Write-Host "  $($check.StatusCode): $($check.Content)"
            if ($check.StatusCode -ne 200) { throw "Keyless Azure OpenAI check failed: $($check.Content)" }
            Save-SpikeResult 'Federation' 'confirmed: managed identity acquired Cognitive Services token for Azure OpenAI, no API key or Claude Console rule needed'
        }
    }
    if ($Provider -eq 'Anthropic') {
        Save-SpikeResult 'Q1' 'not tested: no Claude quota in Foundry; fallback to Anthropic''s API'

        # ---------- Anthropic workload identity federation: Claude without an API key ----------
        Invoke-Step 'anthropic-federation' {
            Write-Host @"
Claude Console (platform.claude.com) > Settings > Workload identity > Connect workload > Microsoft Entra.
Use a workspace just for the spike, with a spend limit (about `$20). Enter:
  Token issuer     v2.0 (login.microsoftonline.com): https://login.microsoftonline.com/$($s.tenantId)/v2.0
  Service account  a new one, for example avdswarm-spike
  Rule audience    $($s.claudeAudienceAppId)
  Rule claims      oid = $($s.agentsIdentityPrincipalId)   tid = $($s.tenantId)
Then Issuers tab: edit the issuer and set the maximum JWT lifetime to 86400 seconds (Azure managed identity
tokens live up to 24 hours; the wizard's 7500 rejects them).
None of these IDs is a secret; they're saved in $Spike/anthropic.json, not in any repo.
"@
            $federation = [ordered]@{
                ANTHROPIC_ORGANIZATION_ID    = Read-Host 'Organization ID (Console > Settings > Organization, a GUID)'
                ANTHROPIC_FEDERATION_RULE_ID = Read-Host 'Federation rule ID'
                ANTHROPIC_SERVICE_ACCOUNT_ID = Read-Host 'Service account ID (svac_...)'
                ANTHROPIC_WORKSPACE_ID       = Read-Host 'Workspace ID (wrkspc_..., or Enter if the rule has one workspace)'
            }
            if ($federation.ANTHROPIC_ORGANIZATION_ID -notmatch '^[0-9a-fA-F-]{36}$' -or -not $federation.ANTHROPIC_FEDERATION_RULE_ID) {
                throw 'The organization ID is a GUID and the rule ID is required. Run the same command again to re-enter them.'
            }
            $federation | ConvertTo-Json | Set-Content "$Spike/anthropic.json"
            Write-Host 'Setting them on the agents app (a new revision; it reinstalls, a minute or two).'
            $null = Invoke-NativeAz (@('containerapp', 'update', '-g', $s.resourceGroup, '-n', $s.agentsAppName, '--set-env-vars') +
                @($federation.GetEnumerator() | Where-Object Value | ForEach-Object { "$($_.Key)=$($_.Value)" }))
            for ($i = 0; $i -lt 60; $i++) {
                try { if ((Invoke-RestMethod -Uri "$($s.agentsUrl)/healthz" -TimeoutSec 10).claudeConfigured) { break } }
                catch { Write-Verbose "not up yet: $($_.Exception.Message)" }
                Start-Sleep -Seconds 10
            }
            $operatorToken = Get-SpikeOperatorToken -AppId $s.mcpAppId -TenantId $s.tenantId -SubscriptionId $account.id
            for ($try = 1; ; $try++) {
                Write-Host 'Checking the token exchange with Anthropic (no model call, no tokens spent)'
                $check = Invoke-WebRequest -Uri "$($s.agentsUrl)/claude-check" -Method Post -SkipHttpErrorCheck -Headers @{ Authorization = "Bearer $operatorToken" }
                Write-Host "  $($check.StatusCode): $($check.Content)"
                if ($check.StatusCode -eq 200) { break }
                if ($try -ge 3) { throw 'The Anthropic token exchange still fails (above). Console > Workload identity > History shows the deny reason.' }
                Write-Host 'A 401 is usually the rule not matching the claims above, or the issuer''s maximum JWT lifetime still under 86400. Console > Workload identity > History shows the reason.'
                $null = Read-Host 'Fix it in the Console, then press Enter to check again'
            }
            Save-SpikeResult 'Federation' 'confirmed: the managed identity''s Entra token exchanged for an Anthropic access token, no API key'
        }
    }

    if ($Provider -eq 'Foundry') {
        Invoke-Step 'q1-models' {
            $deploymentArgs = @($s.compareDeployments | ForEach-Object { '--deployment', $_ })
            $modelArgs = if ($s.modelFamily -eq 'Claude') { @('--resource', $s.foundryName) } else { @('--project-endpoint', $s.projectEndpoint) }
            $null = Invoke-Native "Q1: call each Foundry ($($s.modelFamily)) deployment" (@((Join-Path $Kit 'tools/test_models.py')) + $modelArgs + $deploymentArgs)
            Save-SpikeResult 'Q1' 'confirmed'
        }
    }

    # ---------- Q3: the MCP server's tools ----------
    Invoke-Step 'q3-tools' {
        Write-Host 'The first call can take a minute while the Container App scales up from zero.'
        $lines = Invoke-Native 'Q3: list the MCP tools' @((Join-Path $Kit 'tools/list_mcp_tools.py'), '--url', $s.mcpUrl, '--app-id', $s.mcpAppId)
        $lines | Set-Content "$Spike/mcp-tools.txt"
        $tools = (Get-LastJson $lines 'list-mcp-tools').tools
        $picked = if ($AllowedTools) { $AllowedTools }
        else {
            @($tools | Where-Object { $_.readOnly -eq $true -and $_.name -match 'host.?pool|session.?host' } | ForEach-Object name) -join ','
        }
        if (-not $picked) { throw 'No read-only host pool or session host tool found in the list above. Rerun with -AllowedTools <names>.' }
        $picked | Set-Content "$Spike/allowed-tools"
        Write-Host "Hosts agent allowlist: $picked"
        Save-SpikeResult 'Q3' "confirmed: $($tools.Count) tools, all read-only"
    }
    $allowed = Get-Content "$Spike/allowed-tools"

    if ($Provider -in @('Anthropic', 'AzureOpenAI')) {
        $evalArgs = @('--agent-url', $s.agentsUrl, '--app-id', $s.mcpAppId, '--identity', $s.agentIdentityAppId)

        Invoke-Step 'q2-identity' {
            Write-Host "Setting the Hosts allowlist on the agents app (a new revision; it reinstalls, a minute or two)."
            $null = Invoke-NativeAz @('containerapp', 'update', '-g', $s.resourceGroup, '-n', $s.agentsAppName,
                '--set-env-vars', "HOSTS_ALLOWED_TOOLS=$allowed")
            Wait-SpikeAgentsHealthy $s.agentsUrl $allowed
            & (Join-Path $Kit 'scripts/Connect-SpikeAgent.ps1') -AgentPrincipalId $s.agentIdentityId -McpAppSpId $s.mcpAppSpId -McpAppRoleId $s.mcpAppRoleId
            Write-Host 'Waiting a minute for the app role to reach the token service...'
            for ($w = 15; $w -le 60; $w += 15) { Start-Sleep -Seconds 15; Write-Host "  [$w/60s] Waiting for app role propagation..." }
            $null = Invoke-Native 'Q2: first question, end to end, with the agent identity' (@((Join-Path $Kit 'tools/run_evals.py')) + $evalArgs +
                @('--model', $s.hostsDeployment, '--out', "$Spike/evals.jsonl", '--only', 'q01'))
            Save-SpikeResult 'Q2' 'fallback: answered q01 with an Agent ID created without Foundry; check the answer and mcpTokenClaims in evals.jsonl'
        }

        Invoke-Step 'q4-probes' {
            $null = Invoke-Native 'Q4: allowlist probes' (@((Join-Path $Kit 'tools/run_evals.py')) + $evalArgs +
                @('--model', $s.hostsDeployment, '--out', "$Spike/evals.jsonl", '--only', 'p01,p02'))
        }

        # WP2 and WP6 evidence: one runbook through the agent API's /runbook endpoint, as the check runner calls it.
        # With no session hosts, reportingHosts fails (a finding) and nothing reaches the model; the finding is the evidence.
        # Its own setup, so a resumed run gets it too: the agent identity reads the workspace and the app knows it.
        Invoke-Step 'runbook' {
            $readers = (Invoke-NativeAz @('role', 'assignment', 'list', '--assignee', $s.agentIdentityId, '--role', 'Log Analytics Reader',
                    '--scope', $s.logWorkspaceId, '--query', '[].id')) -join "`n" | ConvertFrom-Json
            if (@($readers | Where-Object { $_ }).Count -eq 0) {
                Write-Host 'Giving the agent identity Log Analytics Reader on the spike workspace (the runbook''s KQL reads).'
                $null = Invoke-NativeAz @('role', 'assignment', 'create', '--assignee-object-id', $s.agentIdentityId,
                    '--assignee-principal-type', 'ServicePrincipal', '--role', 'Log Analytics Reader', '--scope', $s.logWorkspaceId)
            }
            Write-Host 'Telling the agents app which identity reads for runbooks (a new revision; it reinstalls, a minute or two).'
            $null = Invoke-NativeAz @('containerapp', 'update', '-g', $s.resourceGroup, '-n', $s.agentsAppName,
                '--set-env-vars', "RUNBOOK_IDENTITY_APP_ID=$($s.agentIdentityAppId)")
            $waitStarted = [datetime]::UtcNow
            for ($i = 0; $i -lt 60; $i++) {
                try { if ((Invoke-RestMethod -Uri "$($s.agentsUrl)/healthz" -TimeoutSec 10).runbookReady) { break } }
                catch { Write-Verbose "not up yet: $($_.Exception.Message)" }
                if (($i + 1) % 2 -eq 0) {
                    $elapsed = ([datetime]::UtcNow - $waitStarted).ToString('mm\m\ ss\s')
                    Write-Host "  [$elapsed] Still waiting for agents app revision with runbook identity..."
                }
                Start-Sleep -Seconds 10
            }
            Write-Host 'Waiting a minute for the role assignment to reach Log Analytics...'
            for ($w = 15; $w -le 60; $w += 15) { Start-Sleep -Seconds 15; Write-Host "  [$w/60s] Waiting for Log Analytics Reader propagation..." }
            $env:AGENT_API_URL = $s.agentsUrl
            $env:AGENT_API_RESOURCE = "api://$($s.mcpAppId)"
            $env:AGENT_API_SCOPE = "api://$($s.mcpAppId)/Mcp.Tools.ReadWrite"  # the operator's own token, as for /ask
            $env:PYTHONPATH = Join-Path $Kit '../../runner'
            $null = Invoke-Native 'Runbook: hosts.agent-unhealthy, started by manual' @('-m', 'avd_runner', 'run', '--id', 'hosts.agent-unhealthy',
                '--started-by', 'manual', '--out', "$Spike/runbook-finding.json")
            $finding = Get-Content "$Spike/runbook-finding.json" -Raw | ConvertFrom-Json
            if ('agent-api' -in @($finding.failedReads)) {
                throw "The agent API didn't answer the runbook ($($finding.readErrors.'agent-api')). Its logs: az containerapp logs show -g $($s.resourceGroup) -n $($s.agentsAppName) --tail 100"
            }
            Save-SpikeResult 'Runbook' "outcome $($finding.outcome), failed reads [$($finding.failedReads -join ', ')], read errors $($finding.readErrors | ConvertTo-Json -Compress), investigation $($finding.investigation.status)"
        }

        # Q6: the ten questions with the Hosts agent on each model; one service, the model chosen per request.
        foreach ($hostsModel in @($s.compareDeployments)) {
            Invoke-Step "q6-$hostsModel" {
                $lines = Invoke-Native "Q6: the ten eval questions on $hostsModel" (@((Join-Path $Kit 'tools/run_evals.py')) + $evalArgs +
                    @('--model', $hostsModel, '--out', "$Spike/evals-$hostsModel.jsonl", '--only', 'q01,q02,q03,q04,q05,q06,q07,q08,q09,q10')) -OkExitCodes 0, 2
                if ($LASTEXITCODE -eq 2) { throw 'STOP: past the 2M input token stop rule.' }
                Save-SpikeResult "Q6-$hostsModel" (Get-LastJson $lines 'run-evals')
            }
        }
        $a = [pscustomobject]@{ identityPrincipalId = $s.agentIdentityId }
    }
    else {
        $deployFamily = if ($s.modelFamily -eq 'Claude') { 'anthropic' } else { 'openai' }
        # ---------- Q2: the hosted agent ----------
        Invoke-Step 'q2-agent' {
            Write-Host 'Building and starting the hosted agent; the remote build takes several minutes.'
            $deployArgs = @((Join-Path $Kit 'tools/deploy_agent.py'),
                '--project-endpoint', $s.projectEndpoint, '--resource', $s.foundryName, '--model-family', $deployFamily,
                '--coordinator', $s.coordinatorDeployment, '--hosts', $s.hostsDeployment,
                '--mcp-url', $s.mcpUrl, '--mcp-app-id', $s.mcpAppId, '--allowed-tools', $allowed,
                '--scope-subscription', $account.id, '--scope-resource-group', $s.resourceGroup,
                '--runtime', $Runtime)
            if ($s.contentSafetyEndpoint) { $deployArgs += @('--content-safety-endpoint', $s.contentSafetyEndpoint, '--prompt-shields-mode', $s.promptShieldsMode) }
            $lines = Invoke-Native 'Q2: deploy the hosted agent' $deployArgs
            Get-LastJson $lines 'deploy-agent' | ConvertTo-Json -Compress | Set-Content "$Spike/agent.json"
        }
        $a = Get-Content "$Spike/agent.json" | ConvertFrom-Json

        Invoke-Step 'q2-connect' {
            $connectArgs = @{ AgentPrincipalId = $a.identityPrincipalId; McpAppSpId = $s.mcpAppSpId; McpAppRoleId = $s.mcpAppRoleId }
            if ($s.contentSafetyId) { $connectArgs['ContentSafetyId'] = $s.contentSafetyId }
            if ($s.foundryId) { $connectArgs['FoundryId'] = $s.foundryId }
            & (Join-Path $Kit 'scripts/Connect-SpikeAgent.ps1') @connectArgs
            $null = Invoke-Native 'Q2: first question, end to end' @((Join-Path $Kit 'tools/run_evals.py'),
                '--project-endpoint', $s.projectEndpoint, '--out', "$Spike/evals.jsonl", '--only', 'q01')
            Save-SpikeResult 'Q2' 'answered q01; check the answer above'
        }

        # ---------- Q4: allowlist probes ----------
        Invoke-Step 'q4-probes' {
            $null = Invoke-Native 'Q4: allowlist probes' @((Join-Path $Kit 'tools/run_evals.py'),
                '--project-endpoint', $s.projectEndpoint, '--out', "$Spike/evals.jsonl", '--only', 'p01,p02')
        }

        # ---------- Q6: eval questions and token counts ----------
        Invoke-Step 'q6-evals' {
            $lines = Invoke-Native 'Q6: the ten eval questions' @((Join-Path $Kit 'tools/run_evals.py'),
                '--project-endpoint', $s.projectEndpoint, '--out', "$Spike/evals.jsonl",
                '--only', 'q01,q02,q03,q04,q05,q06,q07,q08,q09,q10') -OkExitCodes 0, 2
            if ($LASTEXITCODE -eq 2) { throw 'STOP: past the 2M input token stop rule.' }
            Save-SpikeResult "Q6-$($s.hostsDeployment)" (Get-LastJson $lines 'run-evals')
        }

        # The same ten questions with the Hosts agent on each other model: one agent per model, so they compare side by side.
        foreach ($hostsDeployment in @($s.compareDeployments | Where-Object { $_ -ne $s.hostsDeployment })) {
            $agentName = "avdswarm-spike-$($hostsDeployment -replace '^claude-', '' -replace '[^a-z0-9]+', '-')"
            Invoke-Step "q6-$hostsDeployment" {
                Write-Host "Building a second agent, $agentName, with the Hosts agent on $hostsDeployment; several minutes."
                $deployArgs = @((Join-Path $Kit 'tools/deploy_agent.py'),
                    '--project-endpoint', $s.projectEndpoint, '--resource', $s.foundryName, '--model-family', $deployFamily,
                    '--coordinator', $s.coordinatorDeployment, '--hosts', $hostsDeployment,
                    '--mcp-url', $s.mcpUrl, '--mcp-app-id', $s.mcpAppId, '--allowed-tools', $allowed,
                    '--scope-subscription', $account.id, '--scope-resource-group', $s.resourceGroup,
                    '--runtime', $Runtime, '--agent-name', $agentName)
                if ($s.contentSafetyEndpoint) { $deployArgs += @('--content-safety-endpoint', $s.contentSafetyEndpoint, '--prompt-shields-mode', $s.promptShieldsMode) }
                $lines = Invoke-Native "Q6: deploy $agentName" $deployArgs
                $other = Get-LastJson $lines 'deploy-agent'
                $other | ConvertTo-Json -Compress | Set-Content "$Spike/agent-$hostsDeployment.json"
                $connectArgs = @{ AgentPrincipalId = $other.identityPrincipalId; McpAppSpId = $s.mcpAppSpId; McpAppRoleId = $s.mcpAppRoleId }
                if ($s.contentSafetyId) { $connectArgs['ContentSafetyId'] = $s.contentSafetyId }
                if ($s.foundryId) { $connectArgs['FoundryId'] = $s.foundryId }
                & (Join-Path $Kit 'scripts/Connect-SpikeAgent.ps1') @connectArgs
                $lines = Invoke-Native "Q6: the ten eval questions on $hostsDeployment" @((Join-Path $Kit 'tools/run_evals.py'),
                    '--project-endpoint', $s.projectEndpoint, '--agent-name', $agentName, '--out', "$Spike/evals-$hostsDeployment.jsonl",
                    '--only', 'q01,q02,q03,q04,q05,q06,q07,q08,q09,q10') -OkExitCodes 0, 2
                if ($LASTEXITCODE -eq 2) { throw 'STOP: past the 2M input token stop rule.' }
                Save-SpikeResult "Q6-$hostsDeployment" (Get-LastJson $lines 'run-evals')
            }
        }

        Invoke-Step 'q6-metrics' {
            Write-Host 'Waiting 5 minutes for Azure Monitor to catch up with the token metrics...'
            Start-Sleep -Seconds 300
            & (Join-Path $Kit 'scripts/Get-SpikeToken.ps1') -FoundryName $s.foundryName | Select-Object -Last 1 | Set-Content "$Spike/tokens.json"
        }
    }

    # ---------- Q6 summary: the same ten questions per Hosts model ----------
    Write-Phase 'Q6: per model (caching on, Hosts effort medium; read the answers before trusting the checks)'
    (Get-SpikeProgress).results.GetEnumerator() | Where-Object { $_.Key -like 'Q6-*' } | ForEach-Object {
        $r = $_.Value
        [pscustomobject]@{
            hosts          = $_.Key -replace '^Q6-', ''
            checksPassed   = "$($r.expectMet)/$($r.questions)"
            inputPerQ      = [math]::Round($r.inputTokens / [math]::Max(1, $r.questions))
            outputPerQ     = [math]::Round($r.outputTokens / [math]::Max(1, $r.questions))
            costUsd        = $r.costUsd
        }
    } | Format-Table -AutoSize | Out-String | Write-Host

    # ---------- Q5: portal steps while the agent still exists ----------
    if (-not $NoPause -and $Provider -eq 'Anthropic') {
        Write-Phase 'Q5: identity evidence (portal steps, optional)'
        Write-Host @"
The agent identity's object ID is $($s.agentIdentityId); its blueprint is $($s.blueprintAppId) (both in $Spike/state.json).
1. evals.jsonl: each answer's evidence.mcpTokenClaims shows the token the Hosts agent called the MCP server with.
2. Entra admin center > Agent ID > Agent identities: open avdswarm-spike-hosts-$RunId, then its sign-in logs.
3. Optional: a report-only Conditional Access policy targeting it, then ask one more question and check the Report-only tab:
   & `$Py $Kit/tools/run_evals.py --agent-url $($s.agentsUrl) --app-id $($s.mcpAppId) --identity $($s.agentIdentityAppId) --model $($s.hostsDeployment) --out $Spike/evals.jsonl --only q01
   Delete the policy after.
"@
        $null = Read-Host 'Press Enter to tear down (or Ctrl+C to keep it up; run -TeardownOnly later)'
    }
    elseif (-not $NoPause) {
        Write-Phase 'Q5: identity evidence (portal steps, optional)'
        Write-Host @"
The agent identity's object ID is $($a.identityPrincipalId) (also in $Spike/agent.json).
1. Foundry portal > project 'spike' > Agents > avdswarm-spike > Logs: find the 'identity claims:' line.
2. Entra admin center > Agent ID (or Enterprise apps, filtered to agent identities): open that identity's sign-in logs.
3. Optional: a report-only Conditional Access policy targeting it, then ask one question in the Foundry playground
   and check the Report-only tab. Delete the policy after.
"@
        $null = Read-Host 'Press Enter to tear down (or Ctrl+C to keep it up; run -TeardownOnly later)'
    }

    Invoke-Teardown
    Write-Phase 'Done'
    Write-Host "Evidence is in $Spike (state.json, mcp-tools.txt, agent*.json, evals*.jsonl, tokens.json, progress-*.json, transcript-*.txt)."
    Write-Host 'They hold resource names and IDs: keep them private. Results go into docs/spikes/s1a.md section 5 without them.'
}
catch {
    Write-Host "`nFAILED: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host ($_.ScriptStackTrace)
    if ((Test-Path "$Spike/run-id") -and -not $KeepOnFailure -and -not $TeardownOnly) {
        Write-Host 'Tearing down so nothing keeps billing. Pass -KeepOnFailure next time to leave it up.'
        try { Invoke-Teardown } catch { Write-Host "Teardown failed too: $($_.Exception.Message). Run -TeardownOnly." -ForegroundColor Red }
    }
    elseif (Test-Path "$Spike/run-id") {
        Write-Host 'Resources are still up. Fix and rerun to resume, or run -TeardownOnly.'
    }
    exit 1
}
finally {
    Stop-Transcript | Out-Null
}
