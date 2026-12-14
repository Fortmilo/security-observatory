# Fortmilo Security Observatory quickstart

This guide is for Salesforce administrators installing the public source snapshot in a **disposable Developer Edition org or sandbox**. Use an org on API 67.0 or newer. Do not use production for a first installation. The source snapshot is not production-certified, and an installation is not complete until the live Tooling API check and scan succeed.

## Before you start

- **Salesforce CLI:** [Download Salesforce CLI](https://developer.salesforce.com/tools/salesforcecli/). On Windows, choose the Windows installer matching your computer. Close and reopen PowerShell after installing.
- **A test org:** a disposable Salesforce sandbox or Developer Edition org. The user who deploys needs metadata deployment and Apex test permissions.
- **Node.js and npm:** [Download the current Node.js LTS release](https://nodejs.org/en/download/). These are for optional local repository checks; the deployment helper itself uses Salesforce CLI and PowerShell.
- **The application files:** [Download the public source ZIP](https://github.com/Fortmilo/security-observatory/archive/refs/heads/main.zip).

Salesforce’s [CLI installation guide](https://developer.salesforce.com/docs/platform/sfdx-setup/guide/sfdx-setup-install-cli.html) and [External Client App OAuth guide](https://help.salesforce.com/s/articleView?id=sf.configure_external_client_app_oauth_settings.htm&language=en_US&release=246.9.0&type=5) provide official reference material.

## Download and extract the application

1. Download the source ZIP from the link above.
2. In File Explorer, open **Downloads**, right-click `security-observatory-main.zip`, choose **Extract All…**, and extract it. Keep the extracted folder; do not run commands from inside the ZIP preview.
3. Open the extracted `security-observatory-main` folder. Click the File Explorer address bar, type `powershell`, and press Enter. A PowerShell window opens in the project folder.

Commands below go in that PowerShell window, not in a browser or Salesforce Setup. If you extracted to another location, change the `cd` path to that folder first.

```powershell
cd "$env:USERPROFILE\Downloads\security-observatory-main"
sf --version
```

The first command should return to the extracted project folder; the second should print a Salesforce CLI version. If PowerShell says `sf` is not recognized, close and reopen PowerShell. If it still fails, rerun the Salesforce CLI installer and confirm it completed.

## Sign in to the disposable org

In the same PowerShell window, run:

```powershell
sf org login web --instance-url https://test.salesforce.com --alias so-clean-sandbox
```

Your browser opens Salesforce sign-in. Sign in to the **sandbox**, approve the access request, and return to PowerShell. The CLI should report a successful login. Then confirm the account and org:

```powershell
sf org display --target-org so-clean-sandbox
```

Check the username, org ID, and instance in the output before continuing. If this is the wrong org, stop and sign in again with a different alias. Never substitute a production URL.

## Start the source deployment

From the project folder in PowerShell, run:

```powershell
.\scripts\deploy-security-observatory-sandbox.ps1 -TargetOrg so-clean-sandbox
```

The helper checks the target and deploys the dependency-safe source. A fresh installation is expected to pause with `SELF_CALLOUT_SETUP_REQUIRED` and exit code `20` because the OAuth app must be configured in the subscriber org. This is a setup checkpoint, **not** a completed installation. Do not treat metadata deployment alone as success.

## Assign the administrator permission set

In Salesforce Setup, open **Setup → Users → Users**, select the intended administrator, and choose **Permission Set Assignments → Edit Assignments**. Add **Security Observatory Admin** and save. Assign this Admin persona only to the intended operator; do not stack Admin, Finance, and Viewer on one user. The helper never assigns permission sets automatically.

The Admin set is required for app setup actions and grants the exact self-callout principal. Finance and Viewer do not grant that principal. Salesforce’s [Named Credentials overview](https://developer.salesforce.com/docs/platform/named-credentials/guide/get-started.html) explains how external credential principals are permission-mapped.

## OAuth and Named Credential setup

The package identifiers and fields present in the deployment helper and metadata are:

| Salesforce Setup item | Verified name/value |
| --- | --- |
| External Client App required by the deployment helper | API name `Security_Observatory_Self_Client`; label `Security Observatory Self Client` |
| Auth Provider | `Security_Observatory_Self_Auth` |
| External Auth Identity Provider | `Security_Observatory_Self_EAIP` |
| External Credential | `Security_Observatory_Self_EC` |
| Named Principal | `Security_Observatory_Self_Principal` |
| Named Credential | `Security_Observatory_Self` |
| External Credential scope | `api refresh_token` |
| OAuth flow properties in metadata | Authorization Code, PKCE enabled, client authentication `ClientSecretBasic` |

The Salesforce Setup navigation is **Setup → External Client Apps → External Client App Manager** for an app, **Setup → Auth. Providers** for `Security_Observatory_Self_Auth`, and **Setup → Named Credentials** for `Security_Observatory_Self_EAIP`, `Security_Observatory_Self_EC`, and `Security_Observatory_Self`. In the External Credential, open **Principals → Security_Observatory_Self_Principal → Actions → Authenticate**. The Named Credential placeholder URL is `https://security-observatory.invalid`; it must be replaced with the target org’s **My Domain base URL**, with no path, and callouts enabled only after OAuth is ready. The OAuth authorize and token paths are `/services/oauth2/authorize` and `/services/oauth2/token`; the org-specific base URL is not a fixed project value.

### Stop before entering OAuth secrets

The published source currently gives two different OAuth recipes. The deployment script requires `Security_Observatory_Self_Client` and says to configure Consumer Key/Consumer Secret on Auth Provider `Security_Observatory_Self_Auth`. The dashboard’s Setup OAuth instructions instead say to create an app named `Security_Observatory_Local_Tooling` and put its Client ID/Client Secret on `Security_Observatory_Self_EAIP`. The metadata does not reconcile these names or secret destinations.

For reference, the dashboard wizard’s current instructions are: open **Setup → External Client Apps → External Client App Manager → New**; it says to use `Security_Observatory_Local_Tooling` for both Name and API Name, enable OAuth, use the callback URL shown by **Security Observatory → Dashboard → setup instructions → Copy callback URL**, select **Manage user data via APIs (api)** and **Perform requests at any time (refresh_token, offline_access)**, and turn on **Require Secret for Web Server Flow** and **Require Secret for Refresh Token Flow**. It then says to retrieve the new app’s Consumer Key/Secret and save them as Client ID/Client Secret on `Security_Observatory_Self_EAIP`. These steps conflict with the deployment helper’s required app name and credential destination above; they are included to identify the discrepancy, **not as safe instructions to execute**.

Because these recipes conflict, do not create a second app, copy secrets into both records, or guess which recipe is correct. Ask the Fortmilo maintainer to align the public setup instructions before completing OAuth or resuming deployment. Keep consumer secrets out of source files, chat, and command history. The dashboard’s **Prepare Endpoints** action can derive org-specific endpoints, but it does not resolve the app-name/secret-destination conflict.

Once the published instructions are aligned, the helper’s later checkpoints are:

```powershell
.\scripts\deploy-security-observatory-sandbox.ps1 -TargetOrg so-clean-sandbox -ResumeSelfCalloutSetup
```

After OAuth, the Named Credential URL, and callout enablement are complete:

```powershell
.\scripts\deploy-security-observatory-sandbox.ps1 -TargetOrg so-clean-sandbox -ResumeSelfCalloutSetup -SelfCalloutPrincipalExists
```

After manually assigning the Admin permission set and authenticating the named principal:

```powershell
.\scripts\deploy-security-observatory-sandbox.ps1 -TargetOrg so-clean-sandbox -ResumeSelfCalloutSetup -SelfCalloutPrincipalExists -AdminPrincipalReady
```

The final command runs the `Security_Observatory_All` Apex test suite, then reports `TOOLING_SMOKE_REQUIRED` (exit code `24`). That state means a live application smoke check is still required; passing Apex tests alone is not readiness proof. These later commands are documented for after the OAuth instructions have been reconciled; do not use them to bypass the stop above.

## First scan and success indicators

After setup is aligned and the helper has completed its gates, open the Salesforce App Launcher, choose **Security Observatory**, and open **Dashboard**. In the setup checklist, select **Verify Tooling connection** and confirm the live readiness state is **READY**. Then select **Run Scan**. The app reports **Security scan queued** and, after completion, **The scan completed. Results have been refreshed.** Review Evidence health and warnings; unavailable evidence must not be treated as a clean result.

The source metadata and this guide have not been used to claim that a clean-org installation, OAuth flow, Apex suite, Tooling smoke, or production certification has passed. A finished deployment requires successful target-org checks, authenticated principal, live Tooling readiness, and a completed scan.

## Common installation errors

| Message or symptom | What to do |
| --- | --- |
| `sf` is not recognized | Reopen PowerShell after installing Salesforce CLI. If needed, rerun its official installer. |
| `Target org access` fails or the alias is unknown | Run `sf org list`, then repeat the sandbox login command and confirm `so-clean-sandbox` appears. |
| `SELF_CALLOUT_SETUP_REQUIRED` (20) | Expected fresh-org pause. OAuth setup is incomplete; follow the stop above and do not treat it as ready. |
| `SELF_CALLOUT_PRINCIPAL_REQUIRED` (22) | The helper cannot confirm the OAuth app, principal, My Domain URL, and callout settings. Verify each in Setup after instructions are aligned. |
| `PRINCIPAL_AUTH_REQUIRED` (23) | Manually assign **Security Observatory Admin** to the intended administrator and authenticate `Security_Observatory_Self_Principal` from its External Credential page. |
| `TOOLING_SMOKE_REQUIRED` (24) | The helper’s Apex validation stage ended; complete the dashboard’s live Tooling verification and first-scan steps. |
| OAuth fails or the dashboard remains blocked | Confirm the org-specific My Domain URL, OAuth callback/scopes, saved client credentials, and principal authentication. Do not paste secrets into the repository. Resolve the documented app/secret-destination mismatch first. |
| Deployment reports missing API access or metadata permissions | Use an API 67.0+ disposable org and a deploying user with metadata deployment and Apex test permissions. |
