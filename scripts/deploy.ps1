<#
.SYNOPSIS
    Turnkey deployment helper for CloudShield FinOps & SecOps Bot (Windows PowerShell).
.EXAMPLE
    .\scripts\deploy.ps1 -Target dev -Action plan
    .\scripts\deploy.ps1 -Target dev -Action apply
    .\scripts\deploy.ps1 -Target fixtures -Action apply
    .\scripts\deploy.ps1 -Target fixtures -Action destroy
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("bootstrap", "dev", "prod", "fixtures")]
    [string]$Target,

    [Parameter(Mandatory = $false)]
    [ValidateSet("init", "plan", "apply", "destroy")]
    [string]$Action = "plan",

    [switch]$AutoApprove
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$ZipPath = Join-Path $RepoRoot "dist\cloudshield-lambda.zip"

$TargetDirs = @{
    "bootstrap" = Join-Path $RepoRoot "terraform\bootstrap"
    "dev"       = Join-Path $RepoRoot "terraform\environments\dev"
    "prod"      = Join-Path $RepoRoot "terraform\environments\prod"
    "fixtures"  = Join-Path $RepoRoot "test-fixtures"
}

$WorkDir = $TargetDirs[$Target]

if (($Target -in @("dev", "prod")) -and ($Action -in @("plan", "apply"))) {
    Write-Host "Building AWS Lambda ARM64 deployment package..." -ForegroundColor Cyan
    python (Join-Path $RepoRoot "scripts\build_lambda.py") --output $ZipPath
}

Write-Host "Running Terraform '$Action' in $WorkDir" -ForegroundColor Cyan
Push-Location $WorkDir
try {
    terraform init
    if ($Action -eq "init") { return }

    $TfArgs = @($Action)
    if ($Target -in @("dev", "prod")) {
        $TfArgs += "-var=lambda_zip_path=$ZipPath"
    }
    if ($AutoApprove -and ($Action -in @("apply", "destroy"))) {
        $TfArgs += "-auto-approve"
    }

    & terraform @TfArgs
}
finally {
    Pop-Location
}
