#!/usr/bin/env node

import {
  existsSync,
  readdirSync,
  readFileSync,
  statSync
} from "node:fs";
import path from "node:path";
import process from "node:process";

const TEST_FLAG = "--test-managed-auth-boundary";
const METADATA_ROOT = "force-app/main/default";
const PATHS = {
  project: "sfdx-project.json",
  manifest: "manifest/security-observatory-core.xml",
  configuredRuntimeManifest: "manifest/security-observatory-configured-runtime.xml",
  configuredRuntimeHelper: "scripts/deploy-security-observatory-configured-runtime.ps1",
  configuredRuntimeDocumentation: "docs/setup/clean-org-install.md",
  eca: `${METADATA_ROOT}/externalClientApps/Security_Observatory_Self_Client.eca-meta.xml`,
  oauth: `${METADATA_ROOT}/extlClntAppOauthSettings/Security_Observatory_Self_Client_OAuth.ecaOauth-meta.xml`,
  eaip: `${METADATA_ROOT}/externalAuthIdentityProviders/Security_Observatory_Self_EAIP.externalAuthIdentityProvider-meta.xml`,
  externalCredential: `${METADATA_ROOT}/externalCredentials/Security_Observatory_Self_EC.externalCredential-meta.xml`,
  namedCredential: `${METADATA_ROOT}/namedCredentials/Security_Observatory_Self.namedCredential-meta.xml`,
  admin: `${METADATA_ROOT}/permissionsets/Security_Observatory_Admin.permissionset-meta.xml`,
  finance: `${METADATA_ROOT}/permissionsets/Security_Observatory_Finance.permissionset-meta.xml`,
  viewer: `${METADATA_ROOT}/permissionsets/Security_Observatory_Viewer.permissionset-meta.xml`,
  service: `${METADATA_ROOT}/classes/SecurityToolingPreflightService.cls`,
  controller: `${METADATA_ROOT}/classes/SecurityObservatoryController.cls`,
  selfCalloutEndpoint: `${METADATA_ROOT}/classes/SecuritySelfCalloutEndpoint.cls`,
  selfCalloutEndpointTest: `${METADATA_ROOT}/classes/SecuritySelfCalloutEndpointTest.cls`,
  healthCheckScanner: `${METADATA_ROOT}/classes/HealthCheckScanner.cls`,
  certificateScanner: `${METADATA_ROOT}/classes/CertificateScanner.cls`,
  namedCredentialScanner: `${METADATA_ROOT}/classes/NamedCredentialScanner.cls`,
  dashboardJs: `${METADATA_ROOT}/lwc/securityObservatoryDashboard/securityObservatoryDashboard.js`,
  dashboardHtml: `${METADATA_ROOT}/lwc/securityObservatoryDashboard/securityObservatoryDashboard.html`
};

const PRINCIPAL_REFERENCE =
  "fortmilo__Security_Observatory_Self_EC-Security_Observatory_Self_Principal";
const EXTERNAL_CREDENTIAL_REFERENCE_ASSIGNMENT =
  /\bexternalCredentialInput\.developerName\s*=\s*sourceExternalCredential\.developerName\s*;/u;
// Managed subscriber ConnectApi read-back targets: runtime proved that only the
// namespace-qualified package identities resolve inside an installed package.
const NAMED_CREDENTIAL_INSPECTION_GETTER =
  /protected virtual ConnectApi\.NamedCredential getNamedCredentialForInspection\(\)\s*\{([\s\S]*?)\n        \}/u;
const EXTERNAL_CREDENTIAL_INSPECTION_GETTER =
  /protected virtual ConnectApi\.ExternalCredential getExternalCredentialForInspection\(\)\s*\{([\s\S]*?)\n        \}/u;
// Beta 1.0.0.13 managed subscriber runtime proved that the bare self-callout
// reference fails with System.CalloutException before HTTP while the
// namespace-qualified reference returns the Tooling response. Every packaged
// self-callout must therefore come from the single central resolver.
const PACKAGE_DIRECTORY = "force-app";
const SELF_CALLOUT_RESOLVER_CALL = "SecuritySelfCalloutEndpoint.calloutPrefix()";
const MANAGED_SELF_CALLOUT_REFERENCE = "callout:fortmilo__Security_Observatory_Self";
const SOURCE_SELF_CALLOUT_REFERENCE = "callout:Security_Observatory_Self";
const SELF_CALLOUT_CONSUMERS = [
  "service",
  "healthCheckScanner",
  "certificateScanner",
  "namedCredentialScanner"
];
const QUALIFIED_SELF_CALLOUT_RETURN =
  /return\s+CALLOUT_SCHEME\s*\+\s*PACKAGE_NAMESPACE\s*\+\s*NAMESPACE_SEPARATOR\s*\+\s*NAMED_CREDENTIAL_DEVELOPER_NAME\s*;/gu;
const BARE_SELF_CALLOUT_RETURN =
  /return\s+CALLOUT_SCHEME\s*\+\s*NAMED_CREDENTIAL_DEVELOPER_NAME\s*;/gu;
const EXPECTED_MANIFEST_MEMBERS = new Map([
  ["ExternalClientApplication", []],
  ["ExtlClntAppOauthSettings", []],
  ["ExternalAuthIdentityProvider", ["Security_Observatory_Self_EAIP"]],
  ["ExternalCredential", ["Security_Observatory_Self_EC"]],
  ["NamedCredential", ["Security_Observatory_Self"]],
  [
    "PermissionSet",
    [
      "Security_Observatory_Admin",
      "Security_Observatory_Finance",
      "Security_Observatory_Viewer"
    ]
  ]
]);
const CONFIGURED_RUNTIME_EXCLUSIONS = new Map([
  ["ExternalAuthIdentityProvider", ["Security_Observatory_Self_EAIP"]],
  ["ExternalCredential", ["Security_Observatory_Self_EC"]],
  ["NamedCredential", ["Security_Observatory_Self"]]
]);

function main() {
  const argumentsList = process.argv.slice(2);
  if (argumentsList.length === 0) {
    const state = loadRepositoryState(process.cwd());
    const findings = validateState(state);
    report(findings);
    return;
  }
  if (argumentsList.length === 1 && argumentsList[0] === TEST_FLAG) {
    runRegressionFixtures();
    return;
  }
  throw new Error(`Unsupported argument. Expected no argument or ${TEST_FLAG}.`);
}

function loadRepositoryState(repoRoot) {
  const files = new Map();
  for (const [key, filePath] of Object.entries(PATHS)) {
    const resolved = path.resolve(repoRoot, filePath);
    files.set(
      key,
      existsSync(resolved) && statSync(resolved).isFile()
        ? readFileSync(resolved, "utf8")
        : null
    );
  }
  const apexClasses = new Map();
  for (const filePath of listFiles(repoRoot, PACKAGE_DIRECTORY)) {
    if (filePath.endsWith(".cls")) {
      apexClasses.set(filePath, readFileSync(path.resolve(repoRoot, filePath), "utf8"));
    }
  }
  return {
    files,
    sourceFiles: listFiles(repoRoot, METADATA_ROOT),
    apexClasses
  };
}

function validateState(state) {
  const findings = [];
  for (const [key, filePath] of Object.entries(PATHS)) {
    if (!["eca", "oauth"].includes(key) && state.files.get(key) === null) {
      findings.push(`Required file missing: ${filePath}.`);
    }
  }
  if (findings.length > 0) {
    return findings;
  }

  validateProject(state.files.get("project"), findings);
  requireCondition(state.files.get("eca") === null && state.files.get("oauth") === null, "Subscriber-local V1 must not package an ECA or its OAuth settings.", findings);
  validateEaip(state.files.get("eaip"), findings);
  validateExternalCredential(state.files.get("externalCredential"), findings);
  validateNamedCredential(state.files.get("namedCredential"), findings);
  validatePermissionSets(state.files, findings);
  validateEndpointPreparation(state.files, findings);
  validateManagedInspectionTargets(state.files, findings);
  validateAuthenticationLaunch(state.files, findings);
  validateAcceptedSetupLifecycle(state.files, findings);
  validateCallbackRendering(state.files, findings);
  validateSelfCalloutResolver(state.files, findings);
  validateSelfCalloutContract(state, findings);
  validateManifest(state.files.get("manifest"), findings);
  validateConfiguredRuntimeDeploymentBoundary(state.files, findings);
  validateSourceBoundary(state.sourceFiles, findings);
  return findings;
}

function validateProject(content, findings) {
  let project;
  try {
    project = JSON.parse(content);
  } catch {
    findings.push(`${PATHS.project} must contain valid JSON.`);
    return;
  }
  const directories = project.packageDirectories ?? [];
  const production = directories.filter(
    (entry) => entry.path === "force-app" && entry.default === true
  );
  requireCondition(
    production.length === 1 &&
      production[0].package === "Security Observatory" &&
      production[0].versionNumber === "1.1.0.NEXT",
    "The default force-app package directory must target Security Observatory 1.1.0.NEXT.",
    findings
  );
  requireCondition(
    project.namespace === "fortmilo" && project.sourceApiVersion === "67.0",
    "The project must retain namespace fortmilo and API 67.0.",
    findings
  );
  requireCondition(
    project.packageAliases?.["Security Observatory"] ===
      "0Hod30000000Fn3CAE",
    "Security Observatory must remain bound to 0Hod30000000Fn3CAE.",
    findings
  );
}

function validateEaip(content, findings) {
  requireRoot(content, "ExternalAuthIdentityProvider", PATHS.eaip, findings);
  requireExactValue(content, "authenticationProtocol", "OAuth", PATHS.eaip, findings);
  requireExactValue(content, "authenticationFlow", "AuthorizationCode", PATHS.eaip, findings);
  const parameters = new Map(
    blocks(content, "externalAuthIdentityProviderParameters").map((block) => [
      firstTagValue(block, "parameterName"),
      firstTagValue(block, "parameterValue")
    ])
  );
  requireCondition(
    [...parameters.keys()].sort().join(",") ===
      "AuthorizeUrl,ClientAuthentication,PkceEnabled,TokenUrl",
    `${PATHS.eaip} must contain only the approved four structural parameters.`,
    findings
  );
  requireCondition(
    parameters.get("AuthorizeUrl") ===
      "https://security-observatory.invalid/services/oauth2/authorize" &&
      parameters.get("TokenUrl") ===
        "https://security-observatory.invalid/services/oauth2/token" &&
      parameters.get("ClientAuthentication") === "ClientSecretBasic" &&
      parameters.get("PkceEnabled") === "true",
    `${PATHS.eaip} structural placeholder configuration changed.`,
    findings
  );
  forbidCredentialMaterial(content, PATHS.eaip, findings);
}

function validateExternalCredential(content, findings) {
  requireRoot(content, "ExternalCredential", PATHS.externalCredential, findings);
  requireExactValue(content, "authenticationProtocol", "Oauth", PATHS.externalCredential, findings);
  const parameters = blocks(content, "externalCredentialParameters");
  requireCondition(
    parameters.length === 3,
    `${PATHS.externalCredential} must contain exactly EAIP, scope and Named Principal parameters.`,
    findings
  );
  const byName = new Map(
    parameters.map((block) => [firstTagValue(block, "parameterName"), block])
  );
  requireCondition(
    [...byName.keys()].sort().join(",") ===
      "ExternalAuthIdentityProvider,Scope,Security_Observatory_Self_Principal",
    `${PATHS.externalCredential} parameter graph changed.`,
    findings
  );
  requireExactValue(
    byName.get("ExternalAuthIdentityProvider") ?? "",
    "externalAuthIdentityProvider",
    "Security_Observatory_Self_EAIP",
    PATHS.externalCredential,
    findings
  );
  requireExactValue(
    byName.get("Scope") ?? "",
    "parameterValue",
    "api refresh_token",
    PATHS.externalCredential,
    findings
  );
  const principal = byName.get("Security_Observatory_Self_Principal") ?? "";
  requireExactValue(principal, "parameterType", "NamedPrincipal", PATHS.externalCredential, findings);
  requireExactValue(principal, "sequenceNumber", "1", PATHS.externalCredential, findings);
  forbidCredentialMaterial(content, PATHS.externalCredential, findings);
}

function validateNamedCredential(content, findings) {
  requireRoot(content, "NamedCredential", PATHS.namedCredential, findings);
  requireExactValue(content, "calloutStatus", "Disabled", PATHS.namedCredential, findings);
  requireExactValue(content, "namedCredentialType", "SecuredEndpoint", PATHS.namedCredential, findings);
  requireExactValue(content, "generateAuthorizationHeader", "true", PATHS.namedCredential, findings);
  const parameters = blocks(content, "namedCredentialParameters");
  const byName = new Map(
    parameters.map((block) => [firstTagValue(block, "parameterName"), block])
  );
  requireExactValue(
    byName.get("Url") ?? "",
    "parameterValue",
    "https://security-observatory.invalid",
    PATHS.namedCredential,
    findings
  );
  requireExactValue(
    byName.get("ExternalCredential") ?? "",
    "externalCredential",
    "Security_Observatory_Self_EC",
    PATHS.namedCredential,
    findings
  );
  requireExactValue(
    byName.get("ManagedByNamespace") ?? "",
    "parameterValue",
    '["SubscriberMode"]',
    PATHS.namedCredential,
    findings
  );
  forbidCredentialMaterial(content, PATHS.namedCredential, findings);
}

function validatePermissionSets(files, findings) {
  const admin = files.get("admin");
  const refs = tagValues(admin, "externalCredentialPrincipal");
  requireCondition(
    refs.length === 1 && refs[0] === PRINCIPAL_REFERENCE,
    `${PATHS.admin} must grant exactly ${PRINCIPAL_REFERENCE}.`,
    findings
  );
  const accessBlock = blocks(admin, "externalCredentialPrincipalAccesses")[0] ?? "";
  requireExactValue(accessBlock, "enabled", "true", PATHS.admin, findings);
  for (const key of ["finance", "viewer"]) {
    requireCondition(
      blocks(files.get(key), "externalCredentialPrincipalAccesses").length === 0,
      `${PATHS[key]} must not grant External Credential principal access.`,
      findings
    );
  }
}

function validateEndpointPreparation(files, findings) {
  const service = files.get("service");
  const controller = files.get("controller");
  const dashboardJs = files.get("dashboardJs");
  const dashboardHtml = files.get("dashboardHtml");
  const requiredServiceFragments = [
    "URL.getOrgDomainUrl().toExternalForm()",
    "'fortmilo__Security_Observatory_Self_EAIP'",
    "'fortmilo__Security_Observatory_Self'",
    "ConnectApi.NamedCredentials.getExternalAuthIdentityProvider(",
    "ConnectApi.NamedCredentials.updateExternalAuthIdentityProvider(",
    "ConnectApi.NamedCredentials.updateNamedCredential(",
    "input.authorizeUrl = buildEndpointPreparationAuthorizeUrl(baseUrl);",
    "eaip.callbackUrl",
    "namedCredential.calloutStatus",
    "principal.authenticationStatus",
    "input.tokenUrl = buildEndpointPreparationTokenUrl(baseUrl);",
    "input.calloutUrl = baseUrl;",
    "input.fullName = source.fullName;",
    "input.authenticationProtocol = source.authenticationProtocol;",
    "input.authenticationFlow = source.authenticationFlow;",
    "input.clientAuthentication = source.clientAuthentication;",
    "input.standardExternalIdentityProvider = source.standardExternalIdentityProvider;",
    "input.userInfoUrl = source.userInfoUrl;",
    "parameterInput.parameterName = sourceParameter.parameterName;",
    "parameterInput.parameterType = sourceParameter.parameterType;",
    "parameterInput.parameterValue = sourceParameter.parameterValue;",
    "parameterInput.sequenceNumber = sourceParameter.sequenceNumber;",
    "input.developerName = source.developerName;",
    "input.masterLabel = source.masterLabel;",
    "input.description = source.description;",
    "input.type = source.type;",
    "calloutOptions.allowMergeFieldsInBody = source.calloutOptions.allowMergeFieldsInBody;",
    "calloutOptions.allowMergeFieldsInHeader = source.calloutOptions.allowMergeFieldsInHeader;",
    "calloutOptions.generateAuthorizationHeader = source.calloutOptions.generateAuthorizationHeader;",
    "input.parameters = new List<ConnectApi.NamedCredentialParameterInput>();",
    "ConnectApi.NamedCredentialParameter sourceParameter : source.parameters",
    "normaliseNamedCredentialParameterValue(",
    "parameterName != MANAGED_BY_NAMESPACE_PARAMETER",
    "decodedValue == SUBSCRIBER_MODE_PARAMETER_VALUE",
    "fullName.startsWith(MANAGED_NAMESPACE_PREFIX)"
  ];
  for (const fragment of requiredServiceFragments) {
    requireCondition(
      service.includes(fragment),
      `${PATHS.service} is missing required structural endpoint-preparation behavior: ${fragment}`,
      findings
    );
  }
  requireCondition(
    EXTERNAL_CREDENTIAL_REFERENCE_ASSIGNMENT.test(service),
    `${PATHS.service} must copy the nested External Credential developerName verbatim from the getter; the managed subscriber updateNamedCredential rejects a namespace-stripped reference.`,
    findings
  );
  const forbiddenMethods = [
    "getExternalAuthIdentityProviderCredentials",
    "createExternalAuthIdentityProviderCredentials",
    "updateExternalAuthIdentityProviderCredentials",
    "createCredential",
    "replaceCredential",
    "getCredential",
    "getOAuthTokenFlowUrl"
  ];
  for (const method of forbiddenMethods) {
    requireCondition(
      ![service, controller].some(source => source.includes(`ConnectApi.NamedCredentials.${method}`)),
      `Setup Apex must not call credential-material API ${method}.`,
      findings
    );
  }
  for (const pattern of [
    /\bapplyPreflightEvidence\s*\(/u,
    /\.credentials\b/u,
    /\.credentialValue\b/u,
    /\bPermissionSetAssignment\b/u,
    /\b(?:Queueable|Database\.AllowsCallouts|System\.enqueueJob|@future|Batchable|Schedulable)\b/u,
    /\bSystem\.debug\b/u
  ]) {
    requireCondition(
      !pattern.test(service),
      `${PATHS.service} contains prohibited endpoint-preparation automation.`,
      findings
    );
  }
  requireCondition(
    !hasCalloutStatusMutation(service),
    `${PATHS.service} must inspect callout status read-only; automatic callout enablement is prohibited.`,
    findings
  );
  requireCondition(
    controller.includes("prepareSetupEndpoints()") &&
      controller.includes("enforceAdminAccess();") &&
      controller.includes(
        "SecurityToolingPreflightService.prepareSubscriberEndpoints()"
      ),
    `${PATHS.controller} must expose endpoint preparation through the existing Admin gate.`,
    findings
  );
  requireCondition(
    dashboardJs.includes(
      "@salesforce/apex/SecurityObservatoryController.prepareSetupEndpoints"
    ) &&
      dashboardJs.includes("handlePrepareSetupEndpoints()") &&
      dashboardHtml.includes('data-id="prepare-setup-endpoints-button"'),
    "The existing Complete Setup flow must expose Prepare Endpoints.",
    findings
  );
  const modalStart = dashboardHtml.indexOf(
    'data-id="health-check-setup-instructions-modal"'
  );
  const modalEnd = dashboardHtml.indexOf("</section>", modalStart);
  const setupModal = dashboardHtml.slice(modalStart, modalEnd);
  requireCondition(
    !/<lightning-input\b|<input\b|<textarea\b/iu.test(setupModal),
    "Complete Setup must not contain credential input controls.",
    findings
  );
}

function validateAuthenticationLaunch(files, findings) {
  const controller = files.get("controller");
  const dashboardJs = files.get("dashboardJs");
  const dashboardHtml = files.get("dashboardHtml");
  const method = controller.match(/@AuraEnabled\s+public static String getSetupAuthenticationUrl\(\)\s*\{([\s\S]*?)\n    \}/u)?.[1] ?? "";
  requireCondition(
    /^\s*enforceAdminAccess\(\);\s*try\s*\{/u.test(method) &&
      method.includes("input.externalCredential = 'fortmilo__Security_Observatory_Self_EC';") &&
      method.includes("input.principalType = ConnectApi.CredentialPrincipalType.NamedPrincipal;") &&
      method.includes("input.principalName = 'Security_Observatory_Self_Principal';") &&
      method.includes("return output.authenticationUrl.unescapeHtml4();") &&
      (controller.match(/ConnectApi\.NamedCredentials\.getOAuthCredentialAuthUrl\(/gu) ?? []).length === 1,
    "Authentication URL launch must be non-cacheable, Admin-gated and use exactly one ConnectApi request with the runtime-proven qualified External Credential and bare principal identifiers.",
    findings
  );
  requireCondition(
    (method.match(/input\.externalCredential\s*=/gu) ?? []).length === 1 &&
      (method.match(/input\.principalName\s*=/gu) ?? []).length === 1 &&
      !/input\.externalCredential\s*=\s*'Security_Observatory_Self_EC'/u.test(method) &&
      !/input\.principalName\s*=\s*'fortmilo__/u.test(method) &&
      !/resolvePackageDeveloperName|MANAGED_NAMESPACE_PREFIX/u.test(method),
    "Authentication URL launch must not strip the External Credential namespace, qualify the principal name or retry identifiers; managed runtime proved qualified EC + bare principal is the only working pair.",
    findings
  );
  requireCondition(
    !/System\.debug|\.getMessage\(|JSON\.serialize|\b(?:insert|update|upsert|delete)\s|\b(?:for|while)\s*\(/u.test(method),
    "Authentication URL launch must not log, persist, expose errors or loop.",
    findings
  );
  const handler = dashboardJs.match(/async handleSetupAuthentication\(\)\s*\{([\s\S]*?)\n  \}/u)?.[1] ?? "";
  requireCondition(
    handler.includes("if (this.isSetupAuthenticationDisabled) return;") &&
      handler.includes("const authenticationUrl = await getSetupAuthenticationUrl();") &&
      handler.includes("this[NavigationMixin.Navigate]({") &&
      handler.includes('type: "standard__webPage"') &&
      handler.includes("attributes: { url: authenticationUrl }") &&
      !/console\.|(?:local|session)Storage|this\.\w+\s*=\s*authenticationUrl|setTimeout|setInterval|visibilitychange|verifySetupReadiness\(/u.test(handler),
    "Authentication capability URL must go directly to navigation without logging, storage, polling or Tooling verification.",
    findings
  );
  requireCondition(
    dashboardHtml.includes('data-id="authentication-setup-fallback"') &&
      dashboardHtml.includes('data-id="setup-authentication-error"') &&
      dashboardJs.includes(
        "Authentication could not be opened. Use the Salesforce Setup authentication link, then Recheck status."
      ),
    "Setup must retain manual authentication fallback and sanitised failure feedback.",
    findings
  );
}

function validateAcceptedSetupLifecycle(files, findings) {
  const service = files.get("service");
  const dashboardJs = files.get("dashboardJs");
  const dashboardHtml = files.get("dashboardHtml");
  const recheckHandler = dashboardJs.match(
    /async handleRecheckSetupStatus\(\)\s*\{([\s\S]*?)\n  \}/u
  )?.[1] ?? "";
  const scanHandler = dashboardJs.match(
    /async handleRunScan\(\)\s*\{([\s\S]*?)\n  \}/u
  )?.[1] ?? "";
  const callbackHandler = dashboardJs.match(
    /async handleCopySetupCallbackUrl\(\)\s*\{([\s\S]*?)\n  \}/u
  )?.[1] ?? "";
  const endpointPreparation = service.match(
    /public static EndpointPreparationResult prepareSubscriberEndpoints\(\)\s*\{([\s\S]*?)\n    \}/u
  )?.[1] ?? "";

  requireCondition(
    service.includes("return CHECKLIST_PREVIOUSLY_VERIFIED_STATUS;") &&
      dashboardJs.includes("get hasHistoricallyVerifiedToolingConnection()") &&
      dashboardJs.includes('toolingStatus.startsWith("previously verified")') &&
      dashboardJs.includes("!this.hasHistoricallyVerifiedToolingConnection &&") &&
      dashboardJs.includes("this.showToolingVerificationAction"),
    "Historical READY must reopen as Previously verified and suppress the normal primary Verify action.",
    findings
  );
  requireCondition(
    dashboardHtml.includes('data-id="recheck-setup-status-button"') &&
      (recheckHandler.match(/await verifySetupReadiness\(\)/gu) ?? []).length === 1 &&
      recheckHandler.includes('endpointStatus === "Configured"') &&
      recheckHandler.includes('calloutEnableStatus === "Enabled"') &&
      recheckHandler.includes('oauthAuthenticationStatus === "Authenticated"'),
    "Recheck must perform exactly one live Tooling verification only after current setup prerequisites are complete.",
    findings
  );
  requireCondition(
    dashboardJs.includes("setupReturnRecheckPending = true;") &&
      dashboardJs.includes("this.setupReturnRecheckTimeout = window.setTimeout(") &&
      dashboardJs.includes("this.handleRecheckSetupStatus({ automatic: true });") &&
      dashboardJs.includes("!this.setupReturnRecheckPending") &&
      dashboardJs.includes("!this.isHealthCheckSetupInstructionsOpen") &&
      dashboardJs.includes("this.setupReturnRecheckTimeout"),
    "A direct Salesforce Setup return must debounce to exactly one Recheck without a verification loop.",
    findings
  );
  requireCondition(
    callbackHandler.includes("const callbackUrl = this.localAppCallbackUrl;") &&
      callbackHandler.includes("await navigator.clipboard.writeText(callbackUrl);") &&
      !callbackHandler.includes("navigator.clipboard.writeText(this."),
    "Callback Copy must copy the callback URL only.",
    findings
  );
  requireCondition(
    scanHandler.includes("liveReadiness = await verifySetupReadiness();") &&
      scanHandler.indexOf("liveReadiness = await verifySetupReadiness();") <
        scanHandler.indexOf("await startManualScan") &&
      scanHandler.includes('toolingConnectionStatus !== "Verified"'),
    "Run Scan must retain its live Tooling guard before it can queue a scan.",
    findings
  );
  requireCondition(
    service.includes("if (eaipDiffers == true) {") &&
      service.includes("return hasEverReachedReady != true &&") &&
      service.includes("principalAuthenticated == false;") &&
      service.includes("return namedCredentialDiffers == true;") &&
      service.includes("ENDPOINT_PREPARATION_READY_ALREADY_REACHED") &&
      service.includes("ENDPOINT_PREPARATION_AUTHENTICATED_PROTECTED"),
    "NC-only mismatch must remain explicitly repairable, while EAIP mismatch stays protected after READY or authentication.",
    findings
  );
  const protectedFailureIndex = endpointPreparation.indexOf(
    "return buildEndpointPreparationFailureResult("
  );
  const firstEndpointWriteIndex = Math.min(
    ...["gateway.updateEaip(", "gateway.updateNamedCredential("].map((fragment) => {
      const index = endpointPreparation.indexOf(fragment);
      return index === -1 ? Number.MAX_SAFE_INTEGER : index;
    })
  );
  requireCondition(
    protectedFailureIndex !== -1 &&
      protectedFailureIndex < firstEndpointWriteIndex &&
      endpointPreparation.includes("if (!eaipDiffers && !namedCredentialDiffers) {") &&
      endpointPreparation.indexOf("if (!eaipDiffers && !namedCredentialDiffers) {") <
        firstEndpointWriteIndex,
    "Protected EAIP repair must perform zero writes, while a full endpoint match remains a no-op.",
    findings
  );
}

function validateManagedInspectionTargets(files, findings) {
  const service = files.get("service");
  requireCondition(
    service.includes("private static final String PACKAGED_NAMED_CREDENTIAL_FULL_NAME = 'fortmilo__Security_Observatory_Self';") &&
      service.includes("private static final String PACKAGED_EXTERNAL_CREDENTIAL_FULL_NAME = 'fortmilo__Security_Observatory_Self_EC';"),
    `${PATHS.service} must declare the qualified packaged Named Credential and External Credential inspection constants.`,
    findings
  );
  const namedCredentialGetter = service.match(NAMED_CREDENTIAL_INSPECTION_GETTER)?.[1] ?? "";
  requireCondition(
    /ConnectApi\.NamedCredentials\.getNamedCredential\(\s*PACKAGED_NAMED_CREDENTIAL_FULL_NAME\s*\)/u.test(namedCredentialGetter) &&
      !/NAMED_CREDENTIAL_DEVELOPER_NAME|resolvePackageDeveloperName|MANAGED_NAMESPACE_PREFIX|'Security_Observatory_Self'/u.test(namedCredentialGetter),
    `${PATHS.service} getNamedCredentialForInspection must read fortmilo__Security_Observatory_Self; the bare developer name fails in managed subscriber runtime.`,
    findings
  );
  const externalCredentialGetter = service.match(EXTERNAL_CREDENTIAL_INSPECTION_GETTER)?.[1] ?? "";
  requireCondition(
    /ConnectApi\.NamedCredentials\.getExternalCredential\(\s*PACKAGED_EXTERNAL_CREDENTIAL_FULL_NAME\s*\)/u.test(externalCredentialGetter) &&
      !/EXTERNAL_CREDENTIAL_DEVELOPER_NAME|resolvePackageDeveloperName|MANAGED_NAMESPACE_PREFIX|'Security_Observatory_Self_EC'/u.test(externalCredentialGetter),
    `${PATHS.service} getExternalCredentialForInspection must read fortmilo__Security_Observatory_Self_EC; the bare developer name fails in managed subscriber runtime.`,
    findings
  );
}

function validateCallbackRendering(files, findings) {
  const dashboardJs = files.get("dashboardJs");
  const dashboardHtml = files.get("dashboardHtml");
  requireCondition(
    /data-id="local-app-callback-url"\s*>\{localAppCallbackUrl\}</u.test(dashboardHtml) &&
      /data-id="local-app-callback-message"[^>]*>\{localAppCallbackMessage\}</u.test(dashboardHtml) &&
      dashboardJs.includes("get localAppCallbackUrl()") &&
      dashboardJs.includes("return this.currentSetupReadiness.eaipCallbackUrl;"),
    "Complete Setup must render the live EAIP callback from localAppCallbackUrl with the localAppCallbackMessage fallback.",
    findings
  );
  requireCondition(
    !/(?:login|test)\.salesforce\.com|services\/extidp\/callback/u.test(dashboardHtml),
    "Complete Setup must not hard-code a Salesforce callback host authority; the live EAIP callback is the only source.",
    findings
  );
}

function validateSelfCalloutResolver(files, findings) {
  const resolver = stripApexComments(files.get("selfCalloutEndpoint"));
  const projectNamespace = readProjectNamespace(files.get("project"));
  const constants = new Map(
    [...resolver.matchAll(/private\s+static\s+final\s+String\s+(\w+)\s*=\s*'((?:\\.|[^'\\])*)'\s*;/gu)].map(
      (match) => [match[1], match[2]]
    )
  );
  requireCondition(
    constants.get("CALLOUT_SCHEME") === "callout:" &&
      constants.get("NAMED_CREDENTIAL_DEVELOPER_NAME") === "Security_Observatory_Self" &&
      constants.get("NAMESPACE_SEPARATOR") === "__" &&
      constants.get("PACKAGE_NAMESPACE") === projectNamespace,
    `${PATHS.selfCalloutEndpoint} must build the self-callout reference only from callout:, Security_Observatory_Self, the __ separator and the ${projectNamespace} project namespace.`,
    findings
  );
  const managedReference = [
    "CALLOUT_SCHEME",
    "PACKAGE_NAMESPACE",
    "NAMESPACE_SEPARATOR",
    "NAMED_CREDENTIAL_DEVELOPER_NAME"
  ].map((name) => constants.get(name)).join("");
  const sourceReference = ["CALLOUT_SCHEME", "NAMED_CREDENTIAL_DEVELOPER_NAME"]
    .map((name) => constants.get(name))
    .join("");
  requireCondition(
    managedReference === MANAGED_SELF_CALLOUT_REFERENCE &&
      sourceReference === SOURCE_SELF_CALLOUT_REFERENCE,
    `${PATHS.selfCalloutEndpoint} must resolve managed runtime to ${MANAGED_SELF_CALLOUT_REFERENCE} and no-namespace source runtime to ${SOURCE_SELF_CALLOUT_REFERENCE}.`,
    findings
  );
  requireCondition(
    /public static String calloutPrefix\(\)\s*\{\s*return buildCalloutPrefix\(runtimeNamespacePrefix\(\)\);\s*\}/u.test(resolver) &&
      /if\s*\(\s*String\.isBlank\(namespacePrefix\)\s*\)\s*\{\s*return\s+CALLOUT_SCHEME\s*\+\s*NAMED_CREDENTIAL_DEVELOPER_NAME\s*;/u.test(resolver) &&
      /if\s*\(\s*namespacePrefix\s*==\s*PACKAGE_NAMESPACE\s*\)\s*\{\s*return\s+CALLOUT_SCHEME\s*\+\s*PACKAGE_NAMESPACE\s*\+\s*NAMESPACE_SEPARATOR\s*\+\s*NAMED_CREDENTIAL_DEVELOPER_NAME\s*;/u.test(resolver) &&
      /throw new SelfCalloutEndpointException\(/u.test(resolver) &&
      (resolver.match(QUALIFIED_SELF_CALLOUT_RETURN) ?? []).length === 1 &&
      (resolver.match(BARE_SELF_CALLOUT_RETURN) ?? []).length === 1 &&
      (resolver.match(/\bCALLOUT_SCHEME\b/gu) ?? []).length === 3,
    `${PATHS.selfCalloutEndpoint} must return exactly one qualified reference for the package namespace, exactly one bare reference for a blank namespace, and fail closed for any other namespace.`,
    findings
  );
  requireCondition(
    resolver.includes("String typeName = SecuritySelfCalloutEndpoint.class.getName();") &&
      !/\bOrganization\b|\.NamespacePrefix\b|\[\s*SELECT\b|\bUserInfo\b|\bType\.forName\b|getGlobalDescribe/iu.test(resolver),
    `${PATHS.selfCalloutEndpoint} must derive the namespace from its own packaged class type. The org namespace is blank in a no-namespace subscriber and would reproduce the beta 1.0.0.13 bare-reference failure.`,
    findings
  );
  requireCondition(
    /if\s*\(\s*Test\.isRunningTest\(\)\s*&&\s*namespacePrefixOverride\s*!=\s*null\s*\)/u.test(resolver) &&
      !/namespacePrefixOverride\s*=(?!=)/u.test(resolver),
    `${PATHS.selfCalloutEndpoint} may honour the namespace override only under Test.isRunningTest() and must never assign it.`,
    findings
  );
  const literals = [...resolver.matchAll(/'((?:\\.|[^'\\])*)'/gu)].map((match) => match[1]);
  requireCondition(
    literals.filter((value) => /callout:/iu.test(value)).every((value) => value === "callout:") &&
      literals.filter((value) => value.includes("Security_Observatory")).every((value) => value === "Security_Observatory_Self") &&
      literals.filter((value) => value.includes("__")).every((value) => value === "__") &&
      literals.filter((value) => value === projectNamespace).length === 1,
    `${PATHS.selfCalloutEndpoint} must not hard-code a complete or alternative Named Credential reference; it assembles the reference only from the approved constants.`,
    findings
  );
  const resolverTest = files.get("selfCalloutEndpointTest");
  requireCondition(
    resolverTest.includes(`'${MANAGED_SELF_CALLOUT_REFERENCE}'`) &&
      resolverTest.includes(`'${SOURCE_SELF_CALLOUT_REFERENCE}'`) &&
      resolverTest.includes("SecuritySelfCalloutEndpoint.buildCalloutPrefix('fortmilo')") &&
      resolverTest.includes("SecuritySelfCalloutEndpoint.namespacePrefixOverride = null;"),
    `${PATHS.selfCalloutEndpointTest} must pin ${MANAGED_SELF_CALLOUT_REFERENCE}, ${SOURCE_SELF_CALLOUT_REFERENCE} and production resolution without a test override.`,
    findings
  );
}

function validateSelfCalloutContract(state, findings) {
  const apexClasses = new Map(state.apexClasses);
  for (const [key, filePath] of Object.entries(PATHS)) {
    if (!filePath.endsWith(".cls")) continue;
    const content = state.files.get(key);
    if (content === null) apexClasses.delete(filePath);
    else apexClasses.set(filePath, content);
  }
  const productionClasses = [];
  const testClasses = [];
  for (const [filePath, content] of apexClasses) {
    const code = stripApexComments(content);
    (/^\s*@isTest\b/iu.test(code) ? testClasses : productionClasses).push([filePath, code]);
  }
  const independentReferences = productionClasses
    .filter(([filePath, code]) => filePath !== PATHS.selfCalloutEndpoint && /callout:/iu.test(code))
    .map(([filePath]) => filePath);
  requireCondition(
    independentReferences.length === 0,
    `Only ${PATHS.selfCalloutEndpoint} may construct a Named Credential callout reference; packaged production Apex must call ${SELF_CALLOUT_RESOLVER_CALL}: ${independentReferences.join(", ")}.`,
    findings
  );
  const unresolvedEndpoints = productionClasses
    .filter(([, code]) => /\.setEndpoint\s*\((?!\s*SecuritySelfCalloutEndpoint\.calloutPrefix\(\)\s*[+)])/u.test(code))
    .map(([filePath]) => filePath);
  requireCondition(
    unresolvedEndpoints.length === 0,
    `Every packaged production HttpRequest endpoint must start with ${SELF_CALLOUT_RESOLVER_CALL}; V1 packages one Named Credential and no other callout target: ${unresolvedEndpoints.join(", ")}.`,
    findings
  );
  for (const key of SELF_CALLOUT_CONSUMERS) {
    const code = stripApexComments(state.files.get(key));
    const endpointCalls = (code.match(/\.setEndpoint\s*\(/gu) ?? []).length;
    const resolvedCalls = (code.match(/\.setEndpoint\s*\(\s*SecuritySelfCalloutEndpoint\.calloutPrefix\(\)\s*\+/gu) ?? []).length;
    requireCondition(
      endpointCalls > 0 && endpointCalls === resolvedCalls && !/\bNAMED_CREDENTIAL_ENDPOINT\b/u.test(code),
      `${PATHS[key]} must send its self-callout through ${SELF_CALLOUT_RESOLVER_CALL}; a class-local Named Credential endpoint is prohibited.`,
      findings
    );
  }
  const lockedTests = testClasses
    .filter(([, code]) => code.includes(`${SOURCE_SELF_CALLOUT_REFERENCE}/`))
    .map(([filePath]) => filePath);
  requireCondition(
    lockedTests.length === 0,
    `Apex tests must derive self-callout request prefixes from ${SELF_CALLOUT_RESOLVER_CALL}; a hard-coded bare request path locks in the reference disproven by beta 1.0.0.13: ${lockedTests.join(", ")}.`,
    findings
  );
}

function readProjectNamespace(content) {
  try {
    return JSON.parse(content).namespace ?? "";
  } catch {
    return "";
  }
}

function stripApexComments(source) {
  // Preserve literals (including URLs) but remove comments between tokens.
  return source.replace(
    /'(?:\\.|[^'\\])*'|\/\/[^\r\n]*|\/\*[\s\S]*?\*\//gu,
    (token) => token.startsWith("'") ? token : " "
  );
}

function reintroduceBareSelfCalloutConstant(source) {
  return source
    .replace(
      /(public inherited sharing class \w+ \{)/u,
      `$1\n    private static final String NAMED_CREDENTIAL_ENDPOINT = '${SOURCE_SELF_CALLOUT_REFERENCE}';`
    )
    .replaceAll(SELF_CALLOUT_RESOLVER_CALL, "NAMED_CREDENTIAL_ENDPOINT");
}

function syntheticSelfCalloutClass(endpointStatement) {
  return [
    "public inherited sharing class FutureSelfCalloutScanner {",
    "    private static final String TOOLING_QUERY_PATH = '/services/data/v66.0/tooling/query/?q=';",
    "    private static final String NAMED_CREDENTIAL = 'Security_Observatory_Self';",
    "    public static HttpResponse probe(String endpoint) {",
    "        HttpRequest request = new HttpRequest();",
    `        ${endpointStatement}`,
    "        return new Http().send(request);",
    "    }",
    "}",
    ""
  ].join("\n");
}

function hasCalloutStatusMutation(service) {
  const code = stripApexComments(service);
  return [
    /\bcalloutStatus\s*(?:[+*/%&|^-]?=(?!=)|\+\+|--)/iu,
    /\b(?:setCalloutStatus|enableCallouts)\s*\(/iu,
    /\.put\s*\(\s*['"](?:calloutStatus|ConnectionStatus)['"]/iu,
    /['"]calloutStatus['"]\s*(?:=>|:)/iu,
    /<calloutStatus\b/iu,
    /\bparameter(?:Name|Type)\s*=\s*(?:'ConnectionStatus'|[\w.]+\.ConnectionStatus\b)/iu
  ].some((pattern) => pattern.test(code));
}

function validateManifest(content, findings) {
  const types = manifestMembersByType(content);
  for (const [typeName, members] of EXPECTED_MANIFEST_MEMBERS) {
    requireCondition(
      (types.get(typeName) ?? []).join(",") === [...members].sort().join(","),
      `${PATHS.manifest} ${typeName} members must be exactly ${members.join(", ")}.`,
      findings
    );
  }
  requireCondition(
    !(types.get("AuthProvider") ?? []).length &&
      !(types.get("ExtlClntAppGlobalOauthSettings") ?? []).length,
    `${PATHS.manifest} must exclude AuthProvider and ExtlClntAppGlobalOauthSettings.`,
    findings
  );
}

function validateConfiguredRuntimeDeploymentBoundary(files, findings) {
  const coreManifest = files.get("manifest");
  const configuredRuntimeManifest = files.get("configuredRuntimeManifest");
  const helper = files.get("configuredRuntimeHelper");
  const documentation = files.get("configuredRuntimeDocumentation");
  const coreTypes = manifestMembersByType(coreManifest);
  const configuredRuntimeTypes = manifestMembersByType(configuredRuntimeManifest);

  for (const [typeName, protectedMembers] of CONFIGURED_RUNTIME_EXCLUSIONS) {
    const coreMembers = coreTypes.get(typeName) ?? [];
    requireCondition(
      protectedMembers.every((member) => coreMembers.includes(member)),
      `${PATHS.manifest} must retain the package/fresh-install ${typeName} skeletons: ${protectedMembers.join(", ")}.`,
      findings
    );
  }

  const expectedConfiguredRuntimeTypes = new Map();
  for (const [typeName, members] of coreTypes) {
    const protectedMembers = CONFIGURED_RUNTIME_EXCLUSIONS.get(typeName) ?? [];
    const retainedMembers = members.filter(
      (member) => !protectedMembers.includes(member)
    );
    if (retainedMembers.length > 0) {
      expectedConfiguredRuntimeTypes.set(typeName, retainedMembers);
    }
  }
  requireCondition(
    serialiseManifestMembers(configuredRuntimeTypes) ===
      serialiseManifestMembers(expectedConfiguredRuntimeTypes) &&
      firstTagValue(configuredRuntimeManifest, "version") ===
        firstTagValue(coreManifest, "version"),
    `${PATHS.configuredRuntimeManifest} must equal ${PATHS.manifest} except for exactly the three protected credential skeletons.`,
    findings
  );
  requireCondition(
    [...CONFIGURED_RUNTIME_EXCLUSIONS].every(
      ([typeName, protectedMembers]) =>
        protectedMembers.every(
          (member) => !(configuredRuntimeTypes.get(typeName) ?? []).includes(member)
        )
    ),
    `${PATHS.configuredRuntimeManifest} must exclude Security_Observatory_Self_EAIP, Security_Observatory_Self_EC and Security_Observatory_Self.`,
    findings
  );
  requireCondition(
    helper.includes('"--manifest"') &&
      helper.includes('"manifest/security-observatory-configured-runtime.xml"') &&
      helper.includes('"--target-org"') &&
      helper.includes("exit $LASTEXITCODE") &&
      !helper.includes("--source-dir") &&
      !helper.includes("force-app/main/default") &&
      !helper.includes("security-observatory-core.xml"),
    `${PATHS.configuredRuntimeHelper} must deploy only the configured-runtime manifest, never broad source or the core manifest, and preserve the Salesforce CLI exit status.`,
    findings
  );
  requireCondition(
    documentation.includes(
      "Full source/core/package paths are only for check-only validation, fresh-install preparation, or package input."
    ) &&
      documentation.includes(
        "Never real-deploy broad `force-app/main/default` or `manifest/security-observatory-core.xml` over a configured subscriber"
      ) &&
      documentation.includes("Security_Observatory_Self_EAIP") &&
      documentation.includes("Security_Observatory_Self_EC") &&
      !hasUnsafeConfiguredRuntimeDeploymentGuidance(documentation),
    `${PATHS.configuredRuntimeDocumentation} must direct configured subscribers to the safe manifest and must not recommend a broad real source deploy.`,
    findings
  );
}

function manifestMembersByType(content) {
  const types = new Map();
  for (const block of blocks(content, "types")) {
    types.set(firstTagValue(block, "name"), tagValues(block, "members").sort());
  }
  return types;
}

function serialiseManifestMembers(types) {
  return [...types.entries()]
    .map(([typeName, members]) => `${typeName}:${[...members].sort().join(",")}`)
    .sort()
    .join("|");
}

function hasUnsafeConfiguredRuntimeDeploymentGuidance(content) {
  return content.split(/\r?\n\s*\r?\n/u).some((paragraph) => {
    const normalised = paragraph.toLowerCase();
    return (
      normalised.includes("configured") &&
      normalised.includes("force-app/main/default") &&
      /\b(?:real[- ]deploy|deploy)\b/u.test(normalised) &&
      !/\b(?:never|do not|must not|only for check-only)\b/u.test(normalised)
    );
  });
}

function validateSourceBoundary(sourceFiles, findings) {
  const globalOauthFiles = sourceFiles.filter((filePath) =>
    /\.(?:eca|ecaoauth|ecaglbloauth)-meta\.xml$/iu.test(filePath)
  );
  requireCondition(
    globalOauthFiles.length === 0,
    `Packaged source must not contain any External Client App or OAuth settings: ${globalOauthFiles.join(", ")}.`,
    findings
  );
  const installHandlers = sourceFiles.filter((filePath) => {
    if (!filePath.endsWith(".cls")) return false;
    return /\bimplements\s+InstallHandler\b/u.test(
      readFileSync(path.resolve(process.cwd(), filePath), "utf8")
    );
  });
  requireCondition(
    installHandlers.length === 0,
    `InstallHandler endpoint bootstrap is prohibited: ${installHandlers.join(", ")}.`,
    findings
  );
  const syntheticFiles = sourceFiles.filter((filePath) =>
    filePath.includes("FM_Managed_Auth_Spike_")
  );
  requireCondition(
    syntheticFiles.length === 0,
    `Synthetic managed-spike metadata must not enter production: ${syntheticFiles.join(", ")}.`,
    findings
  );
}

function runRegressionFixtures() {
  const baseline = loadRepositoryState(process.cwd());
  const baselineFindings = validateState(baseline);
  if (baselineFindings.length > 0) {
    throw new Error(
      `Canonical managed-auth boundary must pass before fixtures: ${baselineFindings.join(" | ")}`
    );
  }
  const fixtures = [
    ["authentication missing Admin gate", "controller", value => value.replace(/(getSetupAuthenticationUrl\(\)\s*\{\s*)enforceAdminAccess\(\);/u, "$1")],
    ["authentication cacheable capability", "controller", value => value.replace(/@AuraEnabled\r?\n    public static String getSetupAuthenticationUrl/u, "@AuraEnabled(cacheable=true)\n    public static String getSetupAuthenticationUrl")],
    ["authentication External Credential namespace stripping", "controller", value => value.replace("input.externalCredential = 'fortmilo__Security_Observatory_Self_EC';", "input.externalCredential = 'Security_Observatory_Self_EC';")],
    ["authentication principal namespace qualification", "controller", value => value.replace("input.principalName = 'Security_Observatory_Self_Principal';", "input.principalName = 'fortmilo__Security_Observatory_Self_Principal';")],
    ["authentication identifier retry", "controller", value => value.replace("input.principalName = 'Security_Observatory_Self_Principal';", "input.principalName = 'Security_Observatory_Self_Principal';\n            input.externalCredential = 'Security_Observatory_Self_EC';")],
    ["authentication capability logging", "controller", value => value.replace("return output.authenticationUrl.unescapeHtml4();", "System.debug(output.authenticationUrl);\n                return output.authenticationUrl.unescapeHtml4();")],
    ["authentication raw error", "controller", value => value.replace("// Never expose exception text, which can contain the capability URL.", "throw new AuraHandledException(ignoredAuthenticationUrlException.getMessage());")],
    ["authentication browser storage", "dashboardJs", value => value.replace("attributes: { url: authenticationUrl }", "attributes: { url: authenticationUrl },\n        unsafe: localStorage.setItem('auth', authenticationUrl)")],
    ["authentication component storage", "dashboardJs", value => value.replace("this[NavigationMixin.Navigate]({", "this.savedUrl = authenticationUrl;\n      this[NavigationMixin.Navigate]({")],
    ["authentication fallback removed", "dashboardHtml", value => value.replace('data-id="authentication-setup-fallback"', 'data-id="removed-auth-fallback"')],
    ["historical READY primary Verify restored", "dashboardJs", value => value.replace("!this.hasHistoricallyVerifiedToolingConnection &&", "")],
    ["Recheck duplicate live verification", "dashboardJs", value => value.replace("this.setupRecheckFeedback =", "await verifySetupReadiness();\n      this.setupRecheckFeedback =")],
    ["return-to-tab recheck debounce removed", "dashboardJs", value => value.replace("this.setupReturnRecheckTimeout = window.setTimeout(", "this.handleRecheckSetupStatus({ automatic: true });\n    // removed debounce\n    window.setTimeout(")],
    ["callback Copy copies non-callback content", "dashboardJs", value => value.replace("navigator.clipboard.writeText(callbackUrl)", "navigator.clipboard.writeText(this.setupCallbackCopyFeedback)")],
    ["Run Scan live guard removed", "dashboardJs", value => value.replace("liveReadiness = await verifySetupReadiness();", "liveReadiness = this.currentSetupReadiness;")],
    ["NC-only historical repair removed", "service", value => value.replace("return namedCredentialDiffers == true;", "return namedCredentialDiffers == true && hasEverReachedReady != true;")],
    ["protected EAIP path writes before rejection", "service", value => value.replace(/if \(\r?\n                !canPrepareEndpointDifferences\(/u, "gateway.updateEaip(null);\n            if (\n                !canPrepareEndpointDifferences(")],
    ["full endpoint match no-op removed", "service", value => value.replace("if (!eaipDiffers && !namedCredentialDiffers) {", "if (false) {")],
    ["configured runtime retains protected EAIP", "configuredRuntimeManifest", value => insertBefore(value, "Package", "<types><members>Security_Observatory_Self_EAIP</members><name>ExternalAuthIdentityProvider</name></types>")],
    ["configured runtime helper broad source deployment", "configuredRuntimeHelper", value => `${value}\n# --source-dir force-app/main/default`],
    ["configured runtime helper core manifest deployment", "configuredRuntimeHelper", value => value.replace("security-observatory-configured-runtime.xml", "security-observatory-core.xml")],
    ["configured runtime documentation unsafe broad deploy", "configuredRuntimeDocumentation", value => `${value}\n\nFor a configured org, deploy force-app/main/default for the real runtime update.`],
    ["core EAIP skeleton removed", "manifest", value => value.replace("<members>Security_Observatory_Self_EAIP</members>\n        <name>ExternalAuthIdentityProvider</name>", "<members>Different_EAIP</members>\n        <name>ExternalAuthIdentityProvider</name>")],
    ["core External Credential skeleton removed", "manifest", value => value.replace("<members>Security_Observatory_Self_EC</members>\n        <name>ExternalCredential</name>", "<members>Different_EC</members>\n        <name>ExternalCredential</name>")],
    ["core Named Credential skeleton removed", "manifest", value => value.replace("<members>Security_Observatory_Self</members>\n        <name>NamedCredential</name>", "<members>Different_NC</members>\n        <name>NamedCredential</name>")],
    ["packaged ECA", "eca", () => "<ExternalClientApplication/>"],
    ["packaged OAuth", "oauth", () => "<ExtlClntAppOauthSettings/>"],
    ["PKCE disabled", "eaip", value => value.replace("<parameterValue>true</parameterValue>", "<parameterValue>false</parameterValue>")],
    ["wrong OAuth flow", "eaip", value => value.replace("AuthorizationCode", "ClientCredentials")],
    ["missing EAIP", "eaip", () => null],
    ["EAIP secret material", "eaip", value => insertBefore(value, "ExternalAuthIdentityProvider", "<clientSecret>placeholder</clientSecret>")],
    ["credential value inspection", "service", value => `${value}\nObject unsafe = source.credentials;`],
    ["missing EAIP binding", "externalCredential", (value) => value.replace(/\s*<externalCredentialParameters>\s*<externalAuthIdentityProvider>[\s\S]*?<\/externalCredentialParameters>/u, "")],
    ["wrong Named Credential binding", "namedCredential", (value) => value.replace("Security_Observatory_Self_EC", "Different_EC")],
    ["enabled callouts", "namedCredential", (value) => value.replace("Disabled", "Enabled")],
    ["missing Admin grant", "admin", (value) => value.replace(/\s*<externalCredentialPrincipalAccesses>[\s\S]*?<\/externalCredentialPrincipalAccesses>/u, "")],
    ["Finance grant", "finance", (value) => insertBefore(value, "PermissionSet", `<externalCredentialPrincipalAccesses><enabled>true</enabled><externalCredentialPrincipal>${PRINCIPAL_REFERENCE}</externalCredentialPrincipal></externalCredentialPrincipalAccesses>`)],
    ["Viewer grant", "viewer", (value) => insertBefore(value, "PermissionSet", `<externalCredentialPrincipalAccesses><enabled>true</enabled><externalCredentialPrincipal>${PRINCIPAL_REFERENCE}</externalCredentialPrincipal></externalCredentialPrincipalAccesses>`)],
    ["Tooling-derived setup status", "service", value => `${value}\napplyPreflightEvidence(metadata, preflight);`],
    ["credential API", "service", (value) => `${value}\nConnectApi.NamedCredentials.getExternalAuthIdentityProviderCredentials('synthetic');`],
    ["callout enablement", "service", (value) => `${value}\nString calloutStatus = 'Enabled';`],
    ["callout property assignment", "service", (value) => `${value}\ninput.calloutStatus = ConnectApi.CalloutStatus.Enabled;`],
    ["callout commented assignment", "service", (value) => `${value}\ninput.calloutStatus /* structural update */ = ConnectApi.CalloutStatus.Enabled;`],
    ["callout map mutation", "service", (value) => `${value}\ninput.put('calloutStatus', 'Enabled');`],
    ["callout JSON mutation", "service", (value) => `${value}\nString input = '{"calloutStatus":"Enabled"}';`],
    ["callout structural mutation", "service", (value) => `${value}\nparameter.parameterType = ConnectApi.NamedCredentialParameterType.ConnectionStatus;`],
    ["callout structural name mutation", "service", (value) => `${value}\nparameter.parameterName = 'ConnectionStatus';`],
    ["permission assignment", "service", (value) => `${value}\nPermissionSetAssignment assignment;`],
    ["async bootstrap", "service", (value) => `${value}\nSystem.enqueueJob(null);`],
    ["missing org-domain derivation", "service", (value) => value.replaceAll("URL.getOrgDomainUrl().toExternalForm()", "'https://fixed.example.invalid'")],
    ["EAIP parameter loss", "service", (value) => value.replace("parameterInput.parameterValue = sourceParameter.parameterValue;", "")],
    ["Named Credential parameter loss", "service", (value) => value.replace("input.parameters = new List<ConnectApi.NamedCredentialParameterInput>();", "")],
    ["Named Credential own name loss", "service", (value) => value.replace("input.developerName = source.developerName;", "")],
    ["Named Credential own name namespace stripping", "service", (value) => value.replace("input.developerName = source.developerName;", "input.developerName = resolvePackageDeveloperName(source.developerName);")],
    ["Named Credential relation loss", "service", (value) => value.replace(EXTERNAL_CREDENTIAL_REFERENCE_ASSIGNMENT, "")],
    ["External Credential reference namespace stripping", "service", (value) => value.replace(EXTERNAL_CREDENTIAL_REFERENCE_ASSIGNMENT, "externalCredentialInput.developerName = resolvePackageDeveloperName(sourceExternalCredential.developerName);")],
    ["Named Credential inspection namespace stripping", "service", (value) => value.replace(NAMED_CREDENTIAL_INSPECTION_GETTER, (getter) => getter.replace(/getNamedCredential\(\s*PACKAGED_NAMED_CREDENTIAL_FULL_NAME/u, "getNamedCredential(\n                NAMED_CREDENTIAL_DEVELOPER_NAME"))],
    ["Named Credential inspection prefix resolution", "service", (value) => value.replace(NAMED_CREDENTIAL_INSPECTION_GETTER, (getter) => getter.replace(/getNamedCredential\(\s*PACKAGED_NAMED_CREDENTIAL_FULL_NAME\s*\)/u, "getNamedCredential(resolvePackageDeveloperName(PACKAGED_NAMED_CREDENTIAL_FULL_NAME))"))],
    ["External Credential inspection namespace stripping", "service", (value) => value.replace(EXTERNAL_CREDENTIAL_INSPECTION_GETTER, (getter) => getter.replace(/getExternalCredential\(\s*PACKAGED_EXTERNAL_CREDENTIAL_FULL_NAME/u, "getExternalCredential(\n                'Security_Observatory_Self_EC'"))],
    ["External Credential inspection prefix resolution", "service", (value) => value.replace(EXTERNAL_CREDENTIAL_INSPECTION_GETTER, (getter) => getter.replace(/getExternalCredential\(\s*PACKAGED_EXTERNAL_CREDENTIAL_FULL_NAME\s*\)/u, "getExternalCredential(resolvePackageDeveloperName(PACKAGED_EXTERNAL_CREDENTIAL_FULL_NAME))"))],
    ["packaged External Credential constant stripping", "service", (value) => value.replace("PACKAGED_EXTERNAL_CREDENTIAL_FULL_NAME = 'fortmilo__Security_Observatory_Self_EC';", "PACKAGED_EXTERNAL_CREDENTIAL_FULL_NAME = 'Security_Observatory_Self_EC';")],
    ["hard-coded callback host", "dashboardHtml", (value) => value.replace(">{localAppCallbackUrl}<", ">https://test.salesforce.com/services/extidp/callback<")],
    ["callback runtime binding removed", "dashboardHtml", (value) => value.replace(">{localAppCallbackUrl}<", ">{localAppCallbackMessage}<")],
    ["callback fallback removed", "dashboardHtml", (value) => value.replace(">{localAppCallbackMessage}<", "><")],
    ["missing endpoint UI", "dashboardHtml", (value) => value.replace('data-id="prepare-setup-endpoints-button"', 'data-id="removed-endpoint-action"')],
    ["credential input UI", "dashboardHtml", (value) => value.replace('data-id="setup-readiness-heading"', 'data-id="setup-readiness-heading"><lightning-input></lightning-input><div')],
    ["manifest global OAuth", "manifest", (value) => insertBefore(value, "Package", "<types><members>Security_Observatory_Self_Global</members><name>ExtlClntAppGlobalOauthSettings</name></types>")],
    ["self-callout resolver missing", "selfCalloutEndpoint", () => null],
    ["self-callout resolver test missing", "selfCalloutEndpointTest", () => null],
    ["self-callout managed namespace stripping", "selfCalloutEndpoint", (value) => value.replace(QUALIFIED_SELF_CALLOUT_RETURN, "return CALLOUT_SCHEME + NAMED_CREDENTIAL_DEVELOPER_NAME;")],
    ["self-callout dotted namespace separator", "selfCalloutEndpoint", (value) => value.replace("NAMESPACE_SEPARATOR = '__';", "NAMESPACE_SEPARATOR = '.';")],
    ["self-callout different package namespace", "selfCalloutEndpoint", (value) => value.replace("PACKAGE_NAMESPACE = 'fortmilo';", "PACKAGE_NAMESPACE = 'acme';")],
    ["self-callout hard-coded different namespace branch", "selfCalloutEndpoint", (value) => value.replace("        throw new SelfCalloutEndpointException(", "        return CALLOUT_SCHEME + 'acme' + NAMESPACE_SEPARATOR + NAMED_CREDENTIAL_DEVELOPER_NAME;\n        throw new SelfCalloutEndpointException(")],
    ["self-callout hard-coded complete managed reference", "selfCalloutEndpoint", (value) => value.replace("return buildCalloutPrefix(runtimeNamespacePrefix());", `return '${MANAGED_SELF_CALLOUT_REFERENCE}';`)],
    ["self-callout unrecognised namespace accepted", "selfCalloutEndpoint", (value) => value.replace(/if\s*\(\s*namespacePrefix\s*==\s*PACKAGE_NAMESPACE\s*\)/u, "if (namespacePrefix != null)")],
    ["self-callout org namespace detection", "selfCalloutEndpoint", (value) => value.replace("SecuritySelfCalloutEndpoint.class.getName()", "[SELECT NamespacePrefix FROM Organization LIMIT 1].NamespacePrefix")],
    ["self-callout org namespace fallback", "selfCalloutEndpoint", (value) => value.replace("String typeName = SecuritySelfCalloutEndpoint.class.getName();", "String typeName = SecuritySelfCalloutEndpoint.class.getName();\n        String orgNamespace = [SELECT NamespacePrefix FROM Organization LIMIT 1].NamespacePrefix;")],
    ["self-callout override outside tests", "selfCalloutEndpoint", (value) => value.replace("Test.isRunningTest() && namespacePrefixOverride != null", "namespacePrefixOverride != null")],
    ["self-callout resolver test managed pin removed", "selfCalloutEndpointTest", (value) => value.replaceAll(`'${MANAGED_SELF_CALLOUT_REFERENCE}'`, `'${SOURCE_SELF_CALLOUT_REFERENCE}'`)],
    ["Step 3 bare self-callout reintroduced", "service", (value) => value.replace(`${SELF_CALLOUT_RESOLVER_CALL} +`, `'${SOURCE_SELF_CALLOUT_REFERENCE}' +`)],
    ["Step 3 class-local self-callout constant", "service", reintroduceBareSelfCalloutConstant],
    ["Health Check bare self-callout reintroduced", "healthCheckScanner", (value) => value.replace(`${SELF_CALLOUT_RESOLVER_CALL} +`, `'${SOURCE_SELF_CALLOUT_REFERENCE}' +`)],
    ["Certificate bare self-callout reintroduced", "certificateScanner", (value) => value.replace(`${SELF_CALLOUT_RESOLVER_CALL} +`, `'${SOURCE_SELF_CALLOUT_REFERENCE}' +`)],
    ["Named Credential scanner bare self-callout reintroduced", "namedCredentialScanner", (value) => value.replace(`${SELF_CALLOUT_RESOLVER_CALL} +`, `'${SOURCE_SELF_CALLOUT_REFERENCE}' +`)],
    ["scanner hard-coded qualified self-callout", "certificateScanner", (value) => value.replace(`${SELF_CALLOUT_RESOLVER_CALL} +`, `'${MANAGED_SELF_CALLOUT_REFERENCE}' +`)],
    ["scanner dotted namespace self-callout", "namedCredentialScanner", (value) => value.replace(`${SELF_CALLOUT_RESOLVER_CALL} +`, "'callout:fortmilo.Security_Observatory_Self' +")],
    ["scanner assembled callout scheme", "healthCheckScanner", (value) => value.replace(`${SELF_CALLOUT_RESOLVER_CALL} +`, "'callout:' + 'fortmilo__Security_Observatory_Self' +")]
  ];
  let passed = 0;
  for (const [name, key, mutate] of fixtures) {
    const state = cloneState(baseline);
    state.files.set(key, mutate(state.files.get(key)));
    const findings = validateState(state);
    if (findings.length === 0) {
      throw new Error(`Fixture did not fail closed: ${name}.`);
    }
    passed++;
  }
  const futureClassPath = `${METADATA_ROOT}/classes/FutureSelfCalloutScanner.cls`;
  const stateFixtures = [
    ["only Step 3 fixed; scanners keep bare self-callout constants", (state) => {
      for (const key of ["healthCheckScanner", "certificateScanner", "namedCredentialScanner"]) {
        state.files.set(key, reintroduceBareSelfCalloutConstant(state.files.get(key)));
      }
    }],
    ["future packaged class builds a bare self-callout", (state) => state.apexClasses.set(futureClassPath, syntheticSelfCalloutClass(`request.setEndpoint('${SOURCE_SELF_CALLOUT_REFERENCE}' + TOOLING_QUERY_PATH);`))],
    ["future packaged class builds a qualified self-callout", (state) => state.apexClasses.set(futureClassPath, syntheticSelfCalloutClass(`request.setEndpoint('${MANAGED_SELF_CALLOUT_REFERENCE}' + TOOLING_QUERY_PATH);`))],
    ["future packaged class assembles the callout scheme", (state) => state.apexClasses.set(futureClassPath, syntheticSelfCalloutClass("request.setEndpoint('callout:' + NAMED_CREDENTIAL + TOOLING_QUERY_PATH);"))],
    ["future packaged class routes an unresolved endpoint", (state) => state.apexClasses.set(futureClassPath, syntheticSelfCalloutClass("request.setEndpoint(endpoint);"))],
    ["Apex test locks the bare request path", (state) => state.apexClasses.set(`${METADATA_ROOT}/classes/FutureSelfCalloutScannerTest.cls`, `@IsTest\nprivate class FutureSelfCalloutScannerTest {\n    static final String PATH = '${SOURCE_SELF_CALLOUT_REFERENCE}/services/data/v66.0/tooling/query/?q=';\n}\n`)]
  ];
  for (const [name, mutate] of stateFixtures) {
    const state = cloneState(baseline);
    mutate(state);
    if (validateState(state).length === 0) {
      throw new Error(`Fixture did not fail closed: ${name}.`);
    }
    passed++;
  }
  const readOnlyFixtures = [
    "Boolean enabled = source.calloutStatus == ConnectApi.CalloutStatus.Enabled;",
    "if (source.calloutStatus != ConnectApi.CalloutStatus.Disabled) { inspect(); }",
    "ConnectApi.CalloutStatus observed = source.calloutStatus;",
    "Boolean enabled = source.calloutStatus /* observation */ == ConnectApi.CalloutStatus.Enabled;"
  ];
  for (const readOnlyInspection of readOnlyFixtures) {
    const state = cloneState(baseline);
    state.files.set("service", `${state.files.get("service")}\n${readOnlyInspection}`);
    if (validateState(state).length > 0) {
      throw new Error("Read-only callout-status fixture was rejected.");
    }
    passed++;
  }
  const wrappedReference = cloneState(baseline);
  wrappedReference.files.set(
    "service",
    wrappedReference.files.get("service").replace(
      EXTERNAL_CREDENTIAL_REFERENCE_ASSIGNMENT,
      "externalCredentialInput.developerName =\n                    sourceExternalCredential.developerName;"
    )
  );
  if (validateState(wrappedReference).length > 0) {
    throw new Error("Wrapped External Credential reference assignment was rejected.");
  }
  passed++;
  const selfCalloutPositiveFixtures = [
    ["future packaged class uses the resolver", (state) => state.apexClasses.set(futureClassPath, syntheticSelfCalloutClass(`request.setEndpoint(${SELF_CALLOUT_RESOLVER_CALL} + TOOLING_QUERY_PATH);`))],
    ["historical reference in a comment", (state) => state.files.set("healthCheckScanner", state.files.get("healthCheckScanner").replace("public inherited sharing class HealthCheckScanner {", `// Historical: ${SOURCE_SELF_CALLOUT_REFERENCE} failed in managed runtime.\npublic inherited sharing class HealthCheckScanner {`))]
  ];
  for (const [name, mutate] of selfCalloutPositiveFixtures) {
    const state = cloneState(baseline);
    mutate(state);
    if (validateState(state).length > 0) {
      throw new Error(`Self-callout positive fixture was rejected: ${name}.`);
    }
    passed++;
  }
  const negativeCount = fixtures.length + stateFixtures.length;
  const total = negativeCount + readOnlyFixtures.length + 1 + selfCalloutPositiveFixtures.length;
  console.log(`Managed-auth boundary regression fixtures passed: ${passed}/${total} (${negativeCount} negative, ${readOnlyFixtures.length} read-only positive, 1 formatting positive, ${selfCalloutPositiveFixtures.length} self-callout positive).`);
}

function cloneState(state) {
  return {
    files: new Map(state.files),
    sourceFiles: [...state.sourceFiles],
    apexClasses: new Map(state.apexClasses)
  };
}

function report(findings) {
  if (findings.length > 0) {
    console.error("Managed-auth package boundary check failed.");
    for (const finding of findings) console.error(`- ${finding}`);
    process.exitCode = 1;
    return;
  }
  console.log("Managed-auth package boundary check passed.");
  console.log(
    "Subscriber-local V1 boundary verified: no packaged ECA/OAuth; packaged EAIP uses Authorization Code and PKCE with EC/Named Principal/NC/Admin bindings retained. Credential APIs, InstallHandler bootstrap and security-gate automation remain prohibited. Every packaged self-callout resolves through SecuritySelfCalloutEndpoint."
  );
}

function requireRoot(content, root, label, findings) {
  requireCondition(
    new RegExp(`<${root}\\b`, "u").test(content),
    `${label} must use ${root} as its metadata root.`,
    findings
  );
}

function requireExactValue(content, tag, expected, label, findings) {
  const values = tagValues(content, tag);
  requireCondition(
    values.length === 1 && values[0] === expected,
    `${label} ${tag} must be exactly ${expected}.`,
    findings
  );
}

function forbidElements(content, tags, label, findings) {
  for (const tag of tags) {
    requireCondition(
      tagValues(content, tag).length === 0,
      `${label} must omit ${tag}.`,
      findings
    );
  }
}

function forbidCredentialMaterial(content, label, findings) {
  const forbiddenTags = [
    "clientId",
    "clientSecret",
    "consumerKey",
    "consumerSecret",
    "accessToken",
    "refreshToken",
    "sessionId",
    "authorizationHeader",
    "privateKey",
    "certificateBody"
  ];
  forbidElements(content, forbiddenTags, label, findings);
}

function tagValues(content, tag) {
  const pattern = new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)<\\/${tag}>`, "giu");
  return [...content.matchAll(pattern)].map((match) => decodeXml(match[1]));
}

function firstTagValue(content, tag) {
  return tagValues(content, tag)[0] ?? "";
}

function blocks(content, tag) {
  const pattern = new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)<\\/${tag}>`, "giu");
  return [...content.matchAll(pattern)].map((match) => match[1]);
}

function decodeXml(value) {
  return value
    .replace(/<[^>]*>/gu, "")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&quot;", '"')
    .replaceAll("&apos;", "'")
    .replaceAll("&amp;", "&")
    .trim();
}

function insertBefore(content, root, fragment) {
  return content.replace(`</${root}>`, `${fragment}</${root}>`);
}

function requireCondition(condition, message, findings) {
  if (!condition) findings.push(message);
}

function listFiles(repoRoot, relativeRoot) {
  const root = path.resolve(repoRoot, relativeRoot);
  if (!existsSync(root)) return [];
  const output = [];
  walk(repoRoot, root, output);
  return output.sort((left, right) => left.localeCompare(right));
}

function walk(repoRoot, directory, output) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const fullPath = path.join(directory, entry.name);
    if (entry.isDirectory()) walk(repoRoot, fullPath, output);
    else if (entry.isFile())
      output.push(path.relative(repoRoot, fullPath).split(path.sep).join("/"));
  }
}

try {
  main();
} catch (error) {
  console.error(
    `Managed-auth package boundary check failed to run: ${
      error instanceof Error ? error.message : String(error)
    }`
  );
  process.exitCode = 1;
}
