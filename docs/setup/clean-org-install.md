# Fortmilo Security Observatory — clean-org installation

This guide covers source deployment into a disposable Salesforce sandbox. This repository does not currently provide a released managed-package version. Do not use a production org for first installation.

## Requirements

- Salesforce CLI (sf) with project deploy and Apex test commands.
- Node.js 20 or newer and npm.
- A disposable Developer Edition or sandbox org on API 67.0 or newer.
- A user authorized to deploy metadata and run Apex tests.

## Local validation

From the project root:

```bash
npm ci
npm run validate:repo
npm audit
```

The repository checks include package-boundary, persona-access, app-navigation, principal-access and sensitive-data gates. LWC tests run locally. Apex validation requires a Salesforce org.
At this snapshot, `npm audit` reported 29 findings (27 moderate and 2 low) in development-only dependencies; there are no runtime npm dependencies.

Run the LWC suite serially with enough heap for the dashboard test:

```powershell
$env:NODE_OPTIONS = "--max-old-space-size=4096"
node ./node_modules/@salesforce/sfdx-lwc-jest/bin/sfdx-lwc-jest -- --runInBand
```

For Bash, prefix the same Node command with `NODE_OPTIONS=--max-old-space-size=4096`.

## Fresh clean-org source setup

Authenticate to a new, disposable sandbox and verify its identity:

```powershell
sf org login web --instance-url https://test.salesforce.com --alias so-clean-sandbox
sf org display --target-org so-clean-sandbox
```

The following helper is the supported source bootstrap path. It requires an explicit target org, checks existing metadata, avoids overwriting subscriber-sensitive OAuth configuration, and never assigns permission sets automatically:

```powershell
.\scripts\deploy-security-observatory-sandbox.ps1 -TargetOrg so-clean-sandbox
```

On a fresh target, the helper deploys the dependency-safe core and stops for the subscriber-owned OAuth setup. This stop is expected and is not a readiness pass.

Complete the required Salesforce Setup steps without placing consumer keys or secrets in this repository:

1. Create and configure the External Client Application for the sandbox. Use its Salesforce-generated callback URL.
2. Complete the subscriber Auth Provider and OAuth settings, then configure the consumer values in Salesforce Setup.
3. Set the self-callout Named Credential URL to the target org My Domain base URL and enable callouts only after the OAuth chain is configured.
4. Manually assign Security_Observatory_Admin to the intended administrator and authenticate the Security_Observatory_Self_Principal. Assign exactly one product persona to each user; do not stack Admin, Finance, and Viewer.
5. Confirm the self-callout principal can make the required read-only Tooling API request.

After these steps are complete, resume the helper with operator-confirmed prerequisites:

```powershell
.\scripts\deploy-security-observatory-sandbox.ps1 -TargetOrg so-clean-sandbox -ResumeSelfCalloutSetup -SelfCalloutPrincipalExists -AdminPrincipalReady
```

The helper runs Security_Observatory_All with coverage checks and stops for the final Tooling-backed application smoke. Verify in the sandbox UI that a scan runs and unavailable Tooling evidence is never shown as a clean or zero result.

The package's disabled Named Credential skeleton uses the placeholder URL https://security-observatory.invalid. Replace it only in the target sandbox after reviewing the configured OAuth flow. Security_Observatory_Self_EAIP and Security_Observatory_Self_EC metadata are part of the protected self-callout setup; their presence alone does not prove that the route is configured or authenticated.

## Updating a configured subscriber

For an already configured subscriber, use only the configured-runtime manifest:

```powershell
.\scripts\deploy-security-observatory-configured-runtime.ps1 -TargetOrg so-clean-sandbox -DryRun
```

Remove -DryRun only after reviewing a successful validation and verifying the target. Full source/core/package paths are only for check-only validation, fresh-install preparation, or package input. Never real-deploy broad `force-app/main/default` or `manifest/security-observatory-core.xml` over a configured subscriber.

The configured-runtime manifest excludes the self-callout credential skeletons. It must not be used as a substitute for the fresh-install bootstrap.

## Release boundary

This source snapshot does not claim that clean-org setup, OAuth configuration, Apex tests, Tooling smoke, package install or upgrade, or independent security review has passed. Each remains a separate validation gate.
