<#
.SYNOPSIS
  Read-only check of a Windows server for CVE-2026-142748 ("NemesIIS"): inventory, patch status, risky
  web.config settings and public indicators of compromise. It changes nothing.

.DESCRIPTION
  Run it in an elevated PowerShell (5.1 or 7) on each server with IIS. It writes findings.csv and
  report.md to -OutDir and exits with:
    0  no high-severity findings
    2  at least one high-severity finding (missing update, unpatched OS or an indicator)
    1  the check itself failed

.EXAMPLE
  .\Invoke-NemesIISCheck.ps1 -OutDir C:\nemesiis-report
.EXAMPLE
  .\Invoke-NemesIISCheck.ps1 -OutDir C:\nemesiis-report -Since 2026-12-01 -LogDays 30
#>
[CmdletBinding()]
param(
    [string]$OutDir = (Join-Path (Get-Location) 'nemesiis-report'),
    [datetime]$Since = '2026-12-08',
    [int]$LogDays = 14,
    [switch]$SkipLogs
)
$ErrorActionPreference = 'Stop'
try {
    Import-Module (Join-Path $PSScriptRoot 'src/NemesIISCheck.psm1') -Force
    $findings = @(Get-HostFinding -Since $Since -LogDays $LogDays -SkipLogs:$SkipLogs -AdvisoryPath (Join-Path $PSScriptRoot 'data/advisory.json'))
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    $findings | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'findings.csv')
    ConvertTo-MarkdownReport -Findings $findings -HostName $env:COMPUTERNAME -Since $Since |
        Set-Content -Encoding UTF8 -Path (Join-Path $OutDir 'report.md')
    $high = @($findings | Where-Object Severity -eq 'high').Count
    $medium = @($findings | Where-Object Severity -eq 'medium').Count
    Write-Host "NemesIIS check: $high high, $medium medium. Report: $(Join-Path $OutDir 'report.md')"
    if ($high -gt 0) { exit 2 } else { exit 0 }
} catch {
    Write-Error "NemesIIS check failed: $_"
    exit 1
}
