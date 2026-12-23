#requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Personal project, not for production, as is; not affiliated with the author's employer, Liquidware or Microsoft. MIT.
# Gate 7 tests for optional fail-open C36 Estate RAG narrative sidecar enrichment in avd-remediate.
# Proves canonical remediation-c24.json is 100% byte-for-byte identical and incident.json is
# byte-for-byte identical (normalizing capturedAt) across baseline and all C36 index states.

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:SaveScript = Join-Path $script:RepoRoot 'scripts/Save-AvdIncidentBundle.ps1'
    $script:RagModulePath = Join-Path $script:RepoRoot 'scripts/AvdEstateRag.psm1'
    Import-Module $script:RagModulePath -Force

    function Write-FixtureJson {
        param([string]$Path, $Data)
        $parent = Split-Path -Parent $Path
        if (-not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Force -Path $parent | Out-Null
        }
        $json = ($Data | ConvertTo-Json -Depth 8) + "`n"
        [System.IO.File]::WriteAllText($Path, $json, (New-Object System.Text.UTF8Encoding $false))
    }

    function Get-NormalizedIncidentJson {
        param([string]$Path)
        $raw = [System.IO.File]::ReadAllText($Path)
        return ($raw -replace '"capturedAt"\s*:\s*"[^"]+"', '"capturedAt": "<NORMALIZED>"')
    }
}

Describe 'AvdEstateRag Gate 7 fail-open parity (avd-remediate)' {
    It 'classifies all 7 fail-open states and rejects unsafe UNC paths without throwing' {
        $now = [datetime]::Parse('2026-12-22T18:00:00Z').ToUniversalTime()

        $absent = Get-AvdRemediateRagContext -IndexRoot (Join-Path $TestDrive 'missing-idx') -NowUtc $now
        $absent.state | Should -Be 'absent'
        $absent.available | Should -BeFalse
        $absent.trust | Should -Be 'data-not-instructions'

        $unc = Get-AvdRemediateRagContext -IndexRoot '\\server\share\idx' -NowUtc $now
        $unc.state | Should -Be 'corrupt'
        $unc.available | Should -BeFalse

        $devPath = Get-AvdRemediateRagContext -IndexRoot '\\?\C:\idx' -NowUtc $now
        $devPath.state | Should -Be 'corrupt'
        $devPath.available | Should -BeFalse

        $validDir = Join-Path $TestDrive 'idx-valid'
        Write-FixtureJson (Join-Path $validDir 'current.json') @{
            schema = 'avd-estate-index/v1'; schemaVersion = '1.0.0'; privacyMode = 'redacted'
            snapshotId = 'snap-1'; generatedUtc = '2026-12-22T17:00:00Z'
        }
        $valid = Get-AvdRemediateRagContext -IndexRoot $validDir -NowUtc $now
        $valid.state | Should -Be 'valid'
        $valid.available | Should -BeTrue

        $staleDir = Join-Path $TestDrive 'idx-stale'
        Write-FixtureJson (Join-Path $staleDir 'current.json') @{
            schema = 'avd-estate-index/v1'; schemaVersion = '1.0.0'; privacyMode = 'redacted'
            snapshotId = 'snap-old'; generatedUtc = '2026-12-20T00:00:00Z'
        }
        $stale = Get-AvdRemediateRagContext -IndexRoot $staleDir -MaxAgeHours 24 -NowUtc $now
        $stale.state | Should -Be 'stale'
        $stale.available | Should -BeTrue

        $corruptDir = Join-Path $TestDrive 'idx-corrupt'
        New-Item -ItemType Directory -Force -Path $corruptDir | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $corruptDir 'current.json'), '{not-valid-json')
        $corrupt = Get-AvdRemediateRagContext -IndexRoot $corruptDir -NowUtc $now
        $corrupt.state | Should -Be 'corrupt'
        $corrupt.available | Should -BeFalse

        $v2Dir = Join-Path $TestDrive 'idx-v2'
        Write-FixtureJson (Join-Path $v2Dir 'current.json') @{
            schema = 'avd-estate-index/v2'; schemaVersion = '2.0.0'; privacyMode = 'redacted'
            snapshotId = 'snap-v2'; generatedUtc = '2026-12-22T17:00:00Z'
        }
        $v2 = Get-AvdRemediateRagContext -IndexRoot $v2Dir -NowUtc $now
        $v2.state | Should -Be 'incompatible-v2'
        $v2.available | Should -BeFalse

        $timedOut = Get-AvdRemediateRagContext -IndexRoot $validDir -Invoker { throw [System.TimeoutException]::new('deadline') } -NowUtc $now
        $timedOut.state | Should -Be 'timed-out'
        $timedOut.available | Should -BeFalse

        $degraded = Get-AvdRemediateRagContext -IndexRoot $validDir -Invoker {
            @{
                schema = 'avd-estate-index-response/v1'; schemaVersion = '1.0.0'; status = 'partial'
                trust = 'data-not-instructions'; privacyMode = 'redacted'; generatedUtc = '2026-12-22T17:00:00Z'
                warnings = @('FTS_UNAVAILABLE')
            }
        } -NowUtc $now
        $degraded.state | Should -Be 'degraded'
        $degraded.available | Should -BeTrue
    }

    It 'keeps remediation-c24.json byte-for-byte identical and incident.json normalized-identical across all C36 states' {
        $baseVault = Join-Path $TestDrive 'vault-baseline'
        $baseLine = & $script:SaveScript -PlaybookId 'pb-fsx-kerberos-smb-auth' -VaultPath $baseVault -Environment 'lab-alpha'
        $baseState = ([regex]::Match($baseLine, '^<<<AVDREM-STATE (\{.*\}) AVDREM-STATE>>>$').Groups[1].Value) | ConvertFrom-Json
        $baseDir = Join-Path $baseVault $baseState.incidentDir
        $baseC24Bytes = [System.IO.File]::ReadAllBytes((Join-Path $baseDir 'remediation-c24.json'))
        $baseIncidentNorm = Get-NormalizedIncidentJson -Path (Join-Path $baseDir 'incident.json')
        (Test-Path -LiteralPath (Join-Path $baseDir 'narrative-c36.json')) | Should -BeFalse

        $nowIso = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        $validDir = Join-Path $TestDrive 'r-valid'
        Write-FixtureJson (Join-Path $validDir 'current.json') @{
            schema = 'avd-estate-index/v1'; schemaVersion = '1.0.0'; privacyMode = 'redacted'
            snapshotId = 'snap-valid'; generatedUtc = $nowIso
        }

        $staleDir = Join-Path $TestDrive 'r-stale'
        Write-FixtureJson (Join-Path $staleDir 'current.json') @{
            schema = 'avd-estate-index/v1'; schemaVersion = '1.0.0'; privacyMode = 'redacted'
            snapshotId = 'snap-stale'; generatedUtc = '2025-01-01T00:00:00Z'
        }

        $corruptDir = Join-Path $TestDrive 'r-corrupt'
        New-Item -ItemType Directory -Force -Path $corruptDir | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $corruptDir 'current.json'), '{broken')

        $v2Dir = Join-Path $TestDrive 'r-v2'
        Write-FixtureJson (Join-Path $v2Dir 'current.json') @{
            schema = 'avd-estate-index/v2'; schemaVersion = '2.0.0'; privacyMode = 'redacted'
            snapshotId = 'snap-v2'; generatedUtc = $nowIso
        }

        $degradedDir = Join-Path $TestDrive 'r-degraded'
        Write-FixtureJson (Join-Path $degradedDir 'current.json') @{
            schema = 'avd-estate-index/v1'; schemaVersion = '1.0.0'; privacyMode = 'redacted'
            snapshotId = 'snap-deg'; generatedUtc = $nowIso; status = 'partial'; warnings = @('FTS_DEGRADED')
        }

        $cases = @(
            @{ name = 'absent'; dir = (Join-Path $TestDrive 'r-missing'); expected = 'absent' }
            @{ name = 'valid'; dir = $validDir; expected = 'valid' }
            @{ name = 'stale'; dir = $staleDir; expected = 'stale' }
            @{ name = 'corrupt'; dir = $corruptDir; expected = 'corrupt' }
            @{ name = 'v2'; dir = $v2Dir; expected = 'incompatible-v2' }
            @{ name = 'degraded'; dir = $degradedDir; expected = 'degraded' }
        )

        foreach ($c in $cases) {
            $vaultDir = Join-Path $TestDrive "vault-$($c.name)"
            $line = & $script:SaveScript -PlaybookId 'pb-fsx-kerberos-smb-auth' -VaultPath $vaultDir -Environment 'lab-alpha' -EstateIndexRoot $c.dir
            $state = ([regex]::Match($line, '^<<<AVDREM-STATE (\{.*\}) AVDREM-STATE>>>$').Groups[1].Value) | ConvertFrom-Json
            $incDir = Join-Path $vaultDir $state.incidentDir

            $runC24Bytes = [System.IO.File]::ReadAllBytes((Join-Path $incDir 'remediation-c24.json'))
            [System.Convert]::ToBase64String($runC24Bytes) | Should -BeExactly ([System.Convert]::ToBase64String($baseC24Bytes))

            $runIncidentNorm = Get-NormalizedIncidentJson -Path (Join-Path $incDir 'incident.json')
            $runIncidentNorm | Should -BeExactly $baseIncidentNorm

            $sidecarPath = Join-Path $incDir 'narrative-c36.json'
            (Test-Path -LiteralPath $sidecarPath) | Should -BeTrue
            $sidecar = Get-Content -LiteralPath $sidecarPath -Raw | ConvertFrom-Json
            $sidecar.schema | Should -Be 'avd-remediate-narrative/v1'
            $sidecar.trust | Should -Be 'data-not-instructions'
            $sidecar.ragState | Should -Be $c.expected
        }
    }

    It 'uses strictly 7-bit ASCII in scripts/AvdEstateRag.psm1' {
        $bytes = [System.IO.File]::ReadAllBytes($script:RagModulePath)
        @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
    }
}
