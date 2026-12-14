[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$TargetOrg,
    [switch]$DryRun
)

Set-StrictMode -Version Latest

$deployArguments = @(
    "project",
    "deploy",
    "start",
    "--manifest",
    "manifest/security-observatory-configured-runtime.xml",
    "--target-org",
    $TargetOrg
)

if ($DryRun) {
    $deployArguments += "--dry-run"
}

& sf @deployArguments
exit $LASTEXITCODE
