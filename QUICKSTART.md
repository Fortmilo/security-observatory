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

| `SELF_CALLOUT_SETUP_REQUIRED` (20) | Expected fresh-org pause. Complete the External Client App and `Security_Observatory_Self_EAIP` setup above; the status alone does not establish readiness. |

## Assign the administrator permission set

In Salesforce Setup, open **Setup → Users → Users**, select the intended administrator, and choose **Permission Set Assignments → Edit Assignments**. Add **Security Observatory Admin** and save. Assign this Admin persona only to the intended operator; do not stack Admin, Finance, and Viewer on one user. The helper never assigns permission sets automatically.

The Admin set is required for app setup actions and grants the exact self-callout principal. Finance and Viewer do not grant that principal. Salesforce’s [Named Credentials overview](https://developer.salesforce.com/docs/platform/named-credentials/guide/get-started.html) explains how external credential principals are permission-mapped.

## OAuth and Named Credential setup

The packaged OAuth chain has these names and settings:

| Salesforce Setup item | Verified name/value |
| --- | --- |
| External Client App | API name `Security_Observatory_Self_Client`; label `Security Observatory Self Client` |
| External Auth Identity Provider | `Security_Observatory_Self_EAIP` |
| External Credential | `Security_Observatory_Self_EC` |
| Named Principal | `Security_Observatory_Self_Principal` |
| Named Credential | `Security_Observatory_Self` |
| External Credential scope | `api refresh_token` |
| OAuth flow properties in metadata | Authorization Code, PKCE enabled, client authentication `ClientSecretBasic` |

Follow this procedure:

1. In Salesforce Setup, open **External Client Apps > External Client App Manager > New**. Set the app name and API name to `Security_Observatory_Self_Client` (label `Security Observatory Self Client`). Do not create `Security_Observatory_Local_Tooling`.
2. Expand **API (Enable OAuth Settings)** and enable OAuth. Use the callback URL shown in **Security Observatory > Dashboard > setup instructions > Copy callback URL**. Select **Manage user data via APIs (api)** and **Perform requests at any time (refresh_token, offline_access)**. Turn on **Require Secret for Web Server Flow** and **Require Secret for Refresh Token Flow**, then create the app.
3. On the new app, open **Settings > OAuth Settings** and copy its Consumer Key and Consumer Secret. In Setup, open **Named Credentials > External Auth Identity Providers > Security_Observatory_Self_EAIP**, edit it, and enter Consumer Key as **Client ID** and Consumer Secret as **Client Secret**. Save. This is the credential destination for the packaged OAuth flow: the packaged `Security_Observatory_Self_EC` explicitly references `Security_Observatory_Self_EAIP`.
4. In `Security_Observatory_Self_EAIP`, set the Authorize URL and Token URL to the target org's My Domain base URL followed by `/services/oauth2/authorize` and `/services/oauth2/token`. The packaged `.invalid` URLs are placeholders. The dashboard's **Prepare Endpoints** action can populate org-specific endpoints; review the saved values in Setup.
5. In **Setup > Named Credentials > External Credentials > Security_Observatory_Self_EC**, confirm the `Security_Observatory_Self_Principal` principal and `api refresh_token` scope. Open the principal's **Actions > Authenticate** and complete Salesforce consent. Assign **Security Observatory Admin** only to the intended administrator; that permission set grants access to the named principal.
6. Open **Setup > Named Credentials > Security_Observatory_Self**. Replace `https://security-observatory.invalid` with the My Domain base URL only (no path), enable callouts, and save after the OAuth chain is configured.

**Deployment-helper note:** `Security_Observatory_Self_Auth` is a separate source-development bootstrap dependency, not the packaged OAuth credential destination. The helper checkpoints identify `Security_Observatory_Self_EAIP` for the External Client App Consumer Key / Consumer Secret as Client ID / Client Secret. Its `SELF_CALLOUT_*` statuses and resume flags are deployment checkpoints, not live proof that OAuth, principal authentication, endpoint URLs, or callouts work. Keep secrets out of source files, chat, and command history.

After completing and verifying the OAuth and Named Credential setup in Salesforce, the helper's later checkpoints are:

```powershell
.\scripts\deploy-security-observatory-sandbox.ps1 -TargetOrg so-clean-sandbox -ResumeSelfCalloutSetup
```

After confirming the OAuth, principal, My Domain URL, and callout settings in Setup:

```powershell
.\scripts\deploy-security-observatory-sandbox.ps1 -TargetOrg so-clean-sandbox -ResumeSelfCalloutSetup -SelfCalloutPrincipalExists
```

After assigning the Admin permission set and authenticating the named principal:

```powershell
.\scripts\deploy-security-observatory-sandbox.ps1 -TargetOrg so-clean-sandbox -ResumeSelfCalloutSetup -SelfCalloutPrincipalExists -AdminPrincipalReady
```

The final command runs the `Security_Observatory_All` Apex test suite, then reports `TOOLING_SMOKE_REQUIRED` (exit code `24`). That state means a live application smoke check is still required; passing Apex tests alone is not readiness proof. The resume flags are operator assertions; proceed only after checking the corresponding state in Salesforce Setup.
## First scan and success indicators

After completing the OAuth procedure and the helper checkpoints, open the Salesforce App Launcher, choose **Security Observatory**, and open **Dashboard**. In the setup checklist, select **Verify Tooling connection** and confirm the live readiness state is **READY**. Then select **Run Scan**. The app reports **Security scan queued** and, after completion, **The scan completed. Results have been refreshed.** Review Evidence health and warnings; unavailable evidence must not be treated as a clean result.

The source metadata and this guide have not been used to claim that a clean-org installation, OAuth flow, Apex suite, Tooling smoke, or production certification has passed. A finished deployment requires successful target-org checks, authenticated principal, live Tooling readiness, and a completed scan.

## Common installation errors

| Message or symptom | What to do |
| --- | --- |
| `sf` is not recognized | Reopen PowerShell after installing Salesforce CLI. If needed, rerun its official installer. |
| `Target org access` fails or the alias is unknown | Run `sf org list`, then repeat the sandbox login command and confirm `so-clean-sandbox` appears. |
| `SELF_CALLOUT_SETUP_REQUIRED` (20) | Expected fresh-org pause. Complete the External Client App and `Security_Observatory_Self_EAIP` setup above; the status alone does not establish readiness. |
| `SELF_CALLOUT_PRINCIPAL_REQUIRED` (22) | Verify the OAuth app, EAIP credentials and endpoints, principal, My Domain URL, and callout setting directly in Setup before resuming. |
| `PRINCIPAL_AUTH_REQUIRED` (23) | Manually assign **Security Observatory Admin** to the intended administrator and authenticate `Security_Observatory_Self_Principal` from its External Credential page. |
| `TOOLING_SMOKE_REQUIRED` (24) | The helper’s Apex validation stage ended; complete the dashboard’s live Tooling verification and first-scan steps. |
| OAuth fails or the dashboard remains blocked | Confirm the app name, callback/scopes, Client ID/Secret on `Security_Observatory_Self_EAIP`, org-specific endpoints, and principal authentication. Do not paste secrets into the repository. |
| Deployment reports missing API access or metadata permissions | Use an API 67.0+ disposable org and a deploying user with metadata deployment and Apex test permissions. |
