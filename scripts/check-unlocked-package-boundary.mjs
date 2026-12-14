#!/usr/bin/env node

import { readdirSync, readFileSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import ignore from "ignore";
import path from "node:path";
import process from "node:process";

const PROJECT_CONFIG_PATH = "sfdx-project.json";
const CORE_SOURCE_ROOT = "force-app";
const GUARDED_SOURCE_ROOT = "unpackaged/self-callout";
const TEST_SUPPORT_SOURCE_ROOT = "unpackaged/test-support";
const CORE_MANIFEST_PATH = "manifest/security-observatory-core.xml";
const DEPLOY_SCRIPT_PATH = "scripts/deploy-security-observatory-sandbox.ps1";
const SCRATCH_DEFINITION_PATH = "config/project-scratch-def.json";
const PACKAGE_NAME = "Security Observatory";
const PACKAGE_ALIAS = "Security Observatory";
const PACKAGE_ID = "0Hod30000000Fn3CAE";
const MANAGED_NAMESPACE = "fortmilo";
const VERSION_NAME = "Version 1.0";
const VERSION_NUMBER = "1.1.0.NEXT";
const ANCESTOR_VERSION = "HIGHEST";
const SOURCE_API_VERSION = "67.0";
const FORCE_IGNORE_PATH = ".forceignore";
const PACKAGE_ID_REGRESSION_FLAG = "--test-package-id-validation";
const PACKAGE_BOUNDARY_REGRESSION_FLAG = "--test-package-boundary-validation";
const PROJECT_CONFIG_REGRESSION_FLAG = "--test-project-configuration-validation";
const APP_NAVIGATION_REGRESSION_FLAG = "--test-app-navigation-validation";
const PERSONA_ACCESS_CHECK_FLAG = "--check-persona-access";
const PERSONA_ACCESS_REGRESSION_FLAG = "--test-persona-access-validation";
const PRODUCT_IP_FIELD_CHECK_FLAG = "--check-no-product-ip-field";
const EXPECTED_CONTACT_EMAIL = "info@fortmilo.co.uk";
const EXPECTED_ECA_LABEL = "Security Observatory Self Client";
const APPLICATION_PATH =
  "force-app/main/default/applications/Security_Observatory.app-meta.xml";
const DASHBOARD_TAB_PATH =
  "force-app/main/default/tabs/Security_Observatory.tab-meta.xml";
const LEGACY_DASHBOARD_FLEXIPAGE_PATH =
  "force-app/main/default/flexipages/Security_Observatory.flexipage-meta.xml";
const DASHBOARD_TAB = "Security_Observatory";
const APPLICATION_LABEL = "Security Observatory";
const DASHBOARD_TAB_LABEL = "Dashboard";
const DASHBOARD_COMPONENT = "securityObservatoryDashboard";
const DASHBOARD_COMPONENT_METADATA_PATH =
  "force-app/main/default/lwc/securityObservatoryDashboard/securityObservatoryDashboard.js-meta.xml";
const ADMIN_PERMISSION_SET_PATH =
  "force-app/main/default/permissionsets/Security_Observatory_Admin.permissionset-meta.xml";
const VIEWER_PERMISSION_SET_PATH =
  "force-app/main/default/permissionsets/Security_Observatory_Viewer.permissionset-meta.xml";
const FINANCE_PERMISSION_SET_PATH =
  "force-app/main/default/permissionsets/Security_Observatory_Finance.permissionset-meta.xml";
const SETTINGS_SERVICE_PATH =
  "force-app/main/default/classes/SecurityObservatorySettingsService.cls";
const CONTROLLER_TEST_PATH =
  "force-app/main/default/classes/SecurityObservatoryControllerTest.cls";
const TEST_ACCESS_PATH =
  "force-app/main/default/classes/SecurityObservatoryTestAccess.cls";
const TOOLING_READINESS_MARKER_FIELD =
  "Security_Source_Org__c.Tooling_Connection_Verified_At__c";
const TOOLING_READINESS_MARKER_FIELD_PATH =
  "force-app/main/default/objects/Security_Source_Org__c/fields/Tooling_Connection_Verified_At__c.field-meta.xml";
const TOOLING_CONNECTION_ATTENTION_FIELD =
  "Security_Source_Org__c.Tooling_Connection_Attention_At__c";
const TOOLING_CONNECTION_ATTENTION_FIELD_PATH =
  "force-app/main/default/objects/Security_Source_Org__c/fields/Tooling_Connection_Attention_At__c.field-meta.xml";
const REQUIRED_PACKAGED_SECURITY_SCAN_FIELDS = [
  {
    apiName: "CorrelationId__c",
    type: "Text",
    path: "force-app/main/default/objects/Security_Scan__c/fields/CorrelationId__c.field-meta.xml"
  },
  {
    apiName: "ScanDate__c",
    type: "Date",
    path: "force-app/main/default/objects/Security_Scan__c/fields/ScanDate__c.field-meta.xml"
  },
  {
    apiName: "ScanStatus__c",
    type: "Picklist",
    path: "force-app/main/default/objects/Security_Scan__c/fields/ScanStatus__c.field-meta.xml"
  }
];
const EVIDENCE_ROOT_OBJECTS = [
  {
    apiName: "Security_Scan__c",
    path: "force-app/main/default/objects/Security_Scan__c/Security_Scan__c.object-meta.xml"
  },
  {
    apiName: "Security_Asset__c",
    path: "force-app/main/default/objects/Security_Asset__c/Security_Asset__c.object-meta.xml"
  }
];
const RETAINED_EVIDENCE_OBJECT_PATHS = [
  ...EVIDENCE_ROOT_OBJECTS.map(({ path: objectPath }) => objectPath),
  "force-app/main/default/objects/Security_Metric__c/Security_Metric__c.object-meta.xml",
  "force-app/main/default/objects/Security_Finding__c/Security_Finding__c.object-meta.xml",
  "force-app/main/default/objects/Security_Scan_Detail__c/Security_Scan_Detail__c.object-meta.xml",
  "force-app/main/default/objects/Security_Asset_Snapshot__c/Security_Asset_Snapshot__c.object-meta.xml",
  "force-app/main/default/objects/Security_Asset_Usage__c/Security_Asset_Usage__c.object-meta.xml",
  "force-app/main/default/objects/Security_Asset_Source__c/Security_Asset_Source__c.object-meta.xml",
  "force-app/main/default/objects/Security_Asset_Required_Role__c/Security_Asset_Required_Role__c.object-meta.xml",
  "force-app/main/default/objects/Security_Source_Org__c/Security_Source_Org__c.object-meta.xml",
  "force-app/main/default/objects/Security_SBS_Registry__c/Security_SBS_Registry__c.object-meta.xml",
  "force-app/main/default/objects/Security_SBS_Control__c/Security_SBS_Control__c.object-meta.xml",
  "force-app/main/default/objects/Security_SBS_Upload_Audit__c/Security_SBS_Upload_Audit__c.object-meta.xml"
];
const CONTROLLED_BY_PARENT_EVIDENCE_CHILDREN = [
  {
    apiName: "Security_Metric__c",
    objectPath:
      "force-app/main/default/objects/Security_Metric__c/Security_Metric__c.object-meta.xml",
    relationshipPath:
      "force-app/main/default/objects/Security_Metric__c/fields/SecurityScan__c.field-meta.xml",
    parentApiName: "Security_Scan__c"
  },
  {
    apiName: "Security_Finding__c",
    objectPath:
      "force-app/main/default/objects/Security_Finding__c/Security_Finding__c.object-meta.xml",
    relationshipPath:
      "force-app/main/default/objects/Security_Finding__c/fields/SecurityScan__c.field-meta.xml",
    parentApiName: "Security_Scan__c"
  },
  {
    apiName: "Security_Asset_Snapshot__c",
    objectPath:
      "force-app/main/default/objects/Security_Asset_Snapshot__c/Security_Asset_Snapshot__c.object-meta.xml",
    relationshipPath:
      "force-app/main/default/objects/Security_Asset_Snapshot__c/fields/SecurityScan__c.field-meta.xml",
    parentApiName: "Security_Scan__c"
  },
  {
    apiName: "Security_Asset_Usage__c",
    objectPath:
      "force-app/main/default/objects/Security_Asset_Usage__c/Security_Asset_Usage__c.object-meta.xml",
    relationshipPath:
      "force-app/main/default/objects/Security_Asset_Usage__c/fields/SecurityScan__c.field-meta.xml",
    parentApiName: "Security_Scan__c"
  },
  {
    apiName: "Security_SBS_Control__c",
    objectPath:
      "force-app/main/default/objects/Security_SBS_Control__c/Security_SBS_Control__c.object-meta.xml",
    relationshipPath:
      "force-app/main/default/objects/Security_SBS_Control__c/fields/Registry__c.field-meta.xml",
    parentApiName: "Security_SBS_Registry__c"
  }
];
const CONFIG_OBJECT_API_NAME = "Security_Observatory_Config__c";
const CONFIG_FIELD_METADATA_ROOT =
  "force-app/main/default/objects/Security_Observatory_Config__c/fields";
const ADMIN_CUSTOM_METADATA_TYPES = [
  "SBS_Control_Mapping__mdt",
  "Security_Observatory_Setting__mdt"
];
const REQUIRED_RUNTIME_CONFIG_FIELDS = [
  `${CONFIG_OBJECT_API_NAME}.Active__c`,
  `${CONFIG_OBJECT_API_NAME}.AllowEverythingInProduction__c`,
  `${CONFIG_OBJECT_API_NAME}.DefaultEvidenceLevel__c`,
  `${CONFIG_OBJECT_API_NAME}.IntendedScanCadence__c`,
  `${CONFIG_OBJECT_API_NAME}.MaxRetentionCompletedScans__c`,
  `${CONFIG_OBJECT_API_NAME}.PreserveMonthlyBaseline__c`,
  `${CONFIG_OBJECT_API_NAME}.RetentionCompletedScans__c`
];
const NAMED_CREDENTIAL_PATH =
  "force-app/main/default/namedCredentials/Security_Observatory_Self.namedCredential-meta.xml";
const EXTERNAL_CREDENTIAL_PATH =
  "force-app/main/default/externalCredentials/Security_Observatory_Self_EC.externalCredential-meta.xml";
const AUTH_PROVIDER_PATH =
  "unpackaged/self-callout/main/default/authproviders/Security_Observatory_Self_Auth.authprovider-meta.xml";
const ECA_SOURCE_PATH = `${GUARDED_SOURCE_ROOT}/main/default/externalClientApps/Security_Observatory_Self_Client.eca-meta.xml`;
const BOOTSTRAP_ECA_SOURCE_PATH =
  "source-org-bootstrap/force-app/main/default/externalClientApps/Security_Observatory_Self_Client.eca-meta.xml";
const BOOTSTRAP_OAUTH_SOURCE_PATH =
  "source-org-bootstrap/force-app/main/default/extlClntAppOauthSettings/Security_Observatory_Self_Client_OAuth.ecaOauth-meta.xml";
const NAMED_CREDENTIAL_NAME = "Security_Observatory_Self";
const EXTERNAL_CREDENTIAL_NAME = "Security_Observatory_Self_EC";
const AUTH_PROVIDER_NAME = "Security_Observatory_Self_Auth";
const PRINCIPAL_NAME = "Security_Observatory_Self_Principal";
const APPROVED_NAMED_CREDENTIAL_URL = "https://security-observatory.invalid";
const METADATA_NAMESPACE_URL = "http://soap.sforce.com/2006/04/metadata";
const PRINCIPAL_REFERENCE =
  "fortmilo__Security_Observatory_Self_EC-Security_Observatory_Self_Principal";
const COPIED_SBS_MAPPING_FIELDS = [
  "Security_SBS_Control__c.Coverage_Status__c",
  "Security_SBS_Control__c.Scanner_Family_Key__c",
  "Security_Scan__c.SBS_Mapping_Revision__c",
  "Security_Scan_Detail__c.SBS_Coverage_Status__c"
];
const SCANNER_ATTRIBUTION_FIELDS = [
  "Security_Finding__c.ScannerFamilyKey__c",
  "Security_Scan_Detail__c.ScannerFamilyKey__c"
];
const RAW_STORAGE_OBJECT_TABS = [
  "Security_Scan__c",
  "Security_Metric__c",
  "Security_Asset__c",
  "Security_Asset_Snapshot__c",
  "Security_Asset_Usage__c",
  "Security_Finding__c"
];
const DASHBOARD_PERSONA_PERMISSION_SET_PATHS = [
  ADMIN_PERMISSION_SET_PATH,
  FINANCE_PERMISSION_SET_PATH,
  VIEWER_PERMISSION_SET_PATH
];

const PACKAGED_SELF_CALLOUT_COMPONENTS = [
  NAMED_CREDENTIAL_PATH,
  EXTERNAL_CREDENTIAL_PATH
];
const GUARDED_COMPONENTS = [AUTH_PROVIDER_PATH, ECA_SOURCE_PATH];
const APPROVED_SUPPORT_EMAIL_PATHS = new Set([
  "force-app/main/default/lwc/securityObservatoryProjectInfo/securityObservatoryProjectInfo.html",
  "force-app/main/default/lwc/securityObservatoryProjectInfo/__tests__/securityObservatoryProjectInfo.test.js"
]);

const GUARDED_COMPONENT_FILE_NAMES = new Set(
  GUARDED_COMPONENTS.map((filePath) => path.posix.basename(filePath))
);
const UNIQUE_BOUNDARY_COMPONENT_FILE_NAMES = new Set([
  ...PACKAGED_SELF_CALLOUT_COMPONENTS.map((filePath) =>
    path.posix.basename(filePath)
  ),
  ...GUARDED_COMPONENT_FILE_NAMES,
  path.posix.basename(ADMIN_PERMISSION_SET_PATH)
]);
const REVIEWED_BOOTSTRAP_METADATA_PATHS = [
  BOOTSTRAP_ECA_SOURCE_PATH,
  BOOTSTRAP_OAUTH_SOURCE_PATH
];
const BOUNDARY_COMPONENT_PATHS_BY_FILE_NAME = new Map([
  [path.posix.basename(NAMED_CREDENTIAL_PATH), [NAMED_CREDENTIAL_PATH]],
  [path.posix.basename(EXTERNAL_CREDENTIAL_PATH), [EXTERNAL_CREDENTIAL_PATH]],
  [path.posix.basename(AUTH_PROVIDER_PATH), [AUTH_PROVIDER_PATH]],
  [
    path.posix.basename(ECA_SOURCE_PATH),
    [ECA_SOURCE_PATH, BOOTSTRAP_ECA_SOURCE_PATH]
  ],
  [
    path.posix.basename(ADMIN_PERMISSION_SET_PATH),
    [ADMIN_PERMISSION_SET_PATH]
  ]
]);

const CORE_PERMISSION_SETS = [
  "Security_Observatory_Admin",
  "Security_Observatory_Finance",
  "Security_Observatory_Viewer"
];
const PACKAGED_PERMISSION_SETS = [...CORE_PERMISSION_SETS];
const RETIRED_CORE_PERMISSION_SETS = [
  "Security_Observatory_Finance_Edit",
  "Security_Observatory_Finance_Read",
  "Security_Observatory_Governance_Editor",
  "Security_Observatory_Operator",
  "Security_Observatory_Self_Callout_Principal_Access",
  "Security_Observatory_Settings_Manager"
];
const VIEWER_APEX_CLASSES = ["SecurityObservatoryController"];
const ADMIN_APEX_CLASSES = [
  "SecurityObservatoryController",
  "SecuritySbsUploadController",
  "SecurityScanService"
];
const ADMIN_CUSTOM_PERMISSIONS = [
  "SecurityObservatory_Run_Scan",
  "Security_Observatory_Admin_Access",
  "Security_Observatory_Manage_Settings",
  "Security_Observatory_SBS_Metadata_Upload"
];
const FINANCE_EDITABLE_FIELDS = [
  "Security_Asset__c.AnnualCost__c",
  "Security_Asset__c.BusinessDescription__c",
  "Security_Asset__c.BusinessOwner__c",
  "Security_Asset__c.CommercialComments__c",
  "Security_Asset__c.CommittedCost2026__c",
  "Security_Asset__c.ContractCost2025__c",
  "Security_Asset__c.ContractEndDate__c",
  "Security_Asset__c.ContractLink__c",
  "Security_Asset__c.DecommissionCandidate__c",
  "Security_Asset__c.ExternalAppUrl__c",
  "Security_Asset__c.InYearSpend__c",
  "Security_Asset__c.LicenceCountAfter__c",
  "Security_Asset__c.LicenceCountBefore__c",
  "Security_Asset__c.PayType__c",
  "Security_Asset__c.ProviderContact__c",
  "Security_Asset__c.PurchasedLicenceCount__c",
  "Security_Asset__c.RenewalDate__c",
  "Security_Asset__c.RenewalTotalCost__c",
  "Security_Asset__c.UsedByDepartment__c",
  "Security_Asset__c.Vendor__c"
];
const FINANCE_READ_ONLY_DERIVED_FIELDS = [
  "Security_Asset__c.UpliftAmount__c",
  "Security_Asset__c.UpliftPercent__c"
];
const ADMIN_GOVERNANCE_FIELDS = [
  "Security_Asset__c.BusinessOwner__c",
  "Security_Asset__c.LastReviewedDate__c",
  "Security_Asset__c.Notes__c",
  "Security_Asset__c.Purpose__c",
  "Security_Asset__c.ReviewStatus__c",
  "Security_Asset__c.TechnicalOwner__c",
  "Security_Asset__c.Vendor__c"
];
const ADMIN_FINDING_REVIEW_FIELDS = [
  "Security_Finding__c.Status__c",
  "Security_Finding__c.Review_Notes__c",
  "Security_Finding__c.ReviewedBy__c",
  "Security_Finding__c.ReviewedAt__c",
  "Security_Finding__c.Risk_Accepted_Until__c"
];

const FORBIDDEN_CORE_METADATA_DIRECTORIES = new Set([
  "externalClientApps",
  "extlClntAppOauthSettings",
  "externalClientApplicationOauthSettings",
  "externalAuthIdentityProviders",
  "connectedApps"
]);
const APPROVED_CORE_CREDENTIAL_PATHS = new Set([
  NAMED_CREDENTIAL_PATH,
  EXTERNAL_CREDENTIAL_PATH
]);

const FORBIDDEN_MANIFEST_MEMBERS = new Set([
  "Security_Observatory_Self_Auth"
]);
const FORBIDDEN_MANIFEST_TYPES = new Set([
  "AuthProvider",
  "ExtlClntAppGlobalOauthSettings",
  "ConnectedApp"
]);

const PACKAGE_ALIAS_ID_PATTERN =
  /^(?:0Ho|04t)(?:[A-Za-z0-9]{12}|[A-Za-z0-9]{15})$/;
const SALESFORCE_TARGET_URL_PATTERN =
  /https?:\/\/[A-Za-z0-9.-]+\.(?:(?:my\.)?salesforce|force|site|salesforce-sites)\.com(?=[:/\s"'<>]|$)/gi;
const HTTP_URL_PATTERN = /https?:\/\/[^\s"'<>]+/gi;
const SALESFORCE_RECORD_ID_PATTERN = /\b0[A-Za-z0-9]{14}(?:[A-Za-z0-9]{3})?\b/g;
const SESSION_VALUE_PATTERN = /\b00D[A-Za-z0-9]{12,15}![A-Za-z0-9._-]{8,}\b/g;
const BEARER_VALUE_PATTERN = /\bBearer\s+[A-Za-z0-9._~+\/-]{12,}=*/gi;
const EMAIL_PATTERN =
  /(?<![:/])\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const SENSITIVE_KEY_VALUE_PATTERN =
  /\b(?:consumer[_-]?(?:key|secret)|client[_-]?(?:id|secret)|access[_-]?token|refresh[_-]?token|session[_-]?id|auth[_-]?token|password|passwd|api[_-]?key|private[_-]?key|certificate[_-]?body)\b\s*["']?\s*[:=]\s*["']?([^\s,"'<>\\[\](){}?*+|]{8,})/gi;
const GENERIC_SECRET_TOKEN_VALUE_PATTERN =
  /\b[A-Za-z0-9_-]*(?:secret|token)\b\s*[:=]\s*["']?([A-Za-z0-9._~+/!#-]{8,})(?=["'\s,;&#]|$)/gi;
const AUTHENTICATION_STATE_VALUE_PATTERN =
  /\b(?:authentication[_-]?(?:status|state)|principal[_-]?status|auth[_-]?status|(?:is[_-]?)?authenticated)\b\s*["']?\s*[:=]\s*["']?([^\s,"'<>]{2,})/gi;
const CREDENTIAL_BODY_BLOCK_PATTERN =
  /-----BEGIN ((?:RSA |EC |OPENSSH )?PRIVATE KEY|CERTIFICATE)-----([A-Za-z0-9+/='".\s+-]{1,16384}?)-----END \1-----/gi;
const CREDENTIAL_HEADER_PATTERN =
  /-----BEGIN (?:[A-Z0-9]+ )*(?:PRIVATE KEY|CERTIFICATE)-----/gi;
const SYNTHETIC_SECRET_VALUES_BY_TEST_FILE = new Map([
  [
    "force-app/main/default/classes/CertificateScannerTest.cls",
    new Set(["raw-secret-from-error"])
  ],
  [
    "force-app/main/default/classes/ExternalEndpointScannerTest.cls",
    new Set(["bad#frag"])
  ],
  [
    "force-app/main/default/classes/HealthCheckScannerTest.cls",
    new Set(["raw-secret-from-error", "super-secret-value"])
  ],
  [
    "force-app/main/default/classes/NamedCredentialScannerTest.cls",
    new Set([
      "raw-password",
      "raw-secret-from-error",
      "token-in-query",
      "raw-secret"
    ])
  ],
  [
    "force-app/main/default/classes/SecurityObservatoryDashboardReadTest.cls",
    new Set(["token-value", "refresh-value", "secret-value"])
  ],
  [
    "force-app/main/default/classes/SecurityLivePostureServiceTest.cls",
    new Set(["00Dsecret"])
  ],
  [
    "force-app/main/default/classes/SiteExposureScannerTest.cls",
    new Set([
      "00D000000000020!AQ0AQexample", // sensitive-data-scan: ignore
      "raw-secret",
      "bad#frag",
      "abc#frag"
    ])
  ]
]);
const SENSITIVE_XML_TAG_PATTERN =
  /<([A-Za-z0-9_.:-]*(?:consumerkey|secret|token|password|privatekey|certificatebody|sessionid|apikey)[A-Za-z0-9_.:-]*)\b[^>]*>\s*([^<\s][^<]*)<\/\1>/gi;
const AUTHENTICATION_STATE_TAG_PATTERN =
  /<(authenticationStatus|authenticationState|principalStatus|authStatus|isAuthenticated)\b[^>]*>\s*([^<\s][^<]*)<\/\1>/gi;

function main() {
  const cliArguments = process.argv.slice(2);
  if (cliArguments.length === 1) {
    if (cliArguments[0] === PRODUCT_IP_FIELD_CHECK_FLAG) {
      const repoRoot = process.cwd();
      const findings = [];
      checkNoProductIpField(
        repoRoot,
        [...listFiles(repoRoot, CORE_SOURCE_ROOT), ...listFiles(repoRoot, "manifest")],
        findings
      );
      if (findings.length > 0) {
        for (const finding of findings) console.error(finding);
        process.exitCode = 1;
      } else {
        console.log("REQ-049D product IP-field boundary check passed.");
      }
      return;
    }
    if (cliArguments[0] === PACKAGE_ID_REGRESSION_FLAG) {
      runPackageIdRegressionChecks();
      return;
    }
    if (cliArguments[0] === PACKAGE_BOUNDARY_REGRESSION_FLAG) {
      runPackageBoundaryRegressionChecks();
      return;
    }
    if (cliArguments[0] === PROJECT_CONFIG_REGRESSION_FLAG) {
      runPackageBoundaryRegressionChecks(true);
      return;
    }
    if (cliArguments[0] === APP_NAVIGATION_REGRESSION_FLAG) {
      runApplicationNavigationRegressionChecks();
      return;
    }
    if (cliArguments[0] === PERSONA_ACCESS_CHECK_FLAG) {
      runPersonaAccessCheck();
      return;
    }
    if (cliArguments[0] === PERSONA_ACCESS_REGRESSION_FLAG) {
      runPersonaAccessRegressionChecks();
      return;
    }
  }
  if (cliArguments.length > 0) {
    throw new Error(
      `Unsupported argument(s): ${cliArguments.join(" ")}. Supported focused modes: ${PACKAGE_ID_REGRESSION_FLAG}, ${PACKAGE_BOUNDARY_REGRESSION_FLAG}, ${PROJECT_CONFIG_REGRESSION_FLAG}, ${APP_NAVIGATION_REGRESSION_FLAG}, ${PERSONA_ACCESS_CHECK_FLAG}, ${PERSONA_ACCESS_REGRESSION_FLAG}, ${PRODUCT_IP_FIELD_CHECK_FLAG}.`
    );
  }

  const repoRoot = process.cwd();
  const findings = [];
  const projectConfig = readProjectConfig(repoRoot, findings);

  if (projectConfig) {
    checkProjectConfiguration(repoRoot, projectConfig, findings);
  }

  const coreFiles = listFiles(repoRoot, CORE_SOURCE_ROOT);
  const guardedFiles = listFiles(repoRoot, GUARDED_SOURCE_ROOT);
  const repositoryFiles = listRepositoryFiles(repoRoot, findings);
  const stagedFiles = listStagedRepositoryFiles(repoRoot, findings);

  checkGuardedComponents(
    repoRoot,
    coreFiles,
    guardedFiles,
    repositoryFiles,
    findings
  );
  checkCoreMetadataBoundary(coreFiles, findings);
  checkNoProductIpField(repoRoot, [...coreFiles, ...listFiles(repoRoot, "manifest")], findings);
  checkPackagedSelfCalloutCredentialContract(repoRoot, findings);
  checkRequiredSecurityScanPackageContract(repoRoot, coreFiles, findings);
  checkRetainedEvidenceSharingContract(repoRoot, coreFiles, findings);
  checkPermissionSetBoundary(
    repoRoot,
    coreFiles,
    guardedFiles,
    repositoryFiles,
    findings
  );
  checkApplicationNavigationContract(repoRoot, findings);
  checkManifestBoundary(repoRoot, findings);
  checkDeploymentBoundary(repoRoot, findings);
  checkStagedGlobalOauthBoundary(stagedFiles, findings);
  checkSensitiveValues(repoRoot, [...coreFiles, ...guardedFiles], findings);

  if (findings.length > 0) {
    console.error("Managed package boundary check failed.");
    console.error("");
    for (const finding of findings) {
      console.error(`- ${finding}`);
    }
    process.exitCode = 1;
    return;
  }

  const aliasCount = Object.keys(projectConfig?.packageAliases ?? {}).length;
  console.log("Managed package boundary check passed.");
  console.log(
    `Packaged source: ${CORE_SOURCE_ROOT} -> ${PACKAGE_ALIAS} -> ${PACKAGE_NAME} ${VERSION_NUMBER} (${VERSION_NAME}).`
  );
  console.log(`Guarded non-package source: ${GUARDED_SOURCE_ROOT}.`);
  console.log(
    `Required packaged self-callout components verified: ${PACKAGED_SELF_CALLOUT_COMPONENTS.length}.`
  );
  console.log(
    `Required guarded non-package components verified: ${GUARDED_COMPONENTS.length}.`
  );
  console.log(
    "Product personas and packaged permission sets remain exactly Admin, Finance and Viewer; Admin alone carries the self-callout principal grant and every assignment remains manual."
  );
  console.log(
    "Copied SBS mapping FLS: Admin, Finance and Viewer are readable/non-editable; no other source-managed permission set or profile grants access."
  );
  console.log(
    "Scanner attribution FLS: Admin is readable/editable, Finance and Viewer are readable/non-editable, and no other source-managed persona grants access."
  );
  console.log(
    "Required Security_Scan__c package schema: CorrelationId__c, ScanDate__c and ScanStatus__c metadata, effective .forceignore inclusion and exact Admin/Finance/Viewer FLS verified."
  );
  console.log(
    "Retained evidence sharing: Security_Scan__c and Security_Asset__c are ReadWrite; master-detail children remain ControlledByParent; external sharing, root View All/Modify All and Apex-managed sharing shortcuts are rejected."
  );
  console.log(
    "Application navigation: Security_Observatory is the sole permanent app tab; raw storage-object tabs remain packaged but are excluded from the app."
  );
  console.log(
    `Package alias: ${PACKAGE_ALIAS} -> ${PACKAGE_ID}; valid alias entries verified: ${aliasCount}.`
  );
}

function readProjectConfig(repoRoot, findings) {
  try {
    return JSON.parse(readRepoFile(repoRoot, PROJECT_CONFIG_PATH));
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    findings.push(
      `${PROJECT_CONFIG_PATH} is missing or invalid JSON: ${message}.`
    );
    return null;
  }
}

function checkProjectConfiguration(repoRoot, config, findings) {
  if (config.namespace !== MANAGED_NAMESPACE) {
    findings.push(
      `${PROJECT_CONFIG_PATH} namespace must remain ${MANAGED_NAMESPACE}.`
    );
  }
  if (config.sourceApiVersion !== SOURCE_API_VERSION) {
    findings.push(
      `${PROJECT_CONFIG_PATH} sourceApiVersion must remain ${SOURCE_API_VERSION}.`
    );
  }

  const packageDirectories = Array.isArray(config.packageDirectories)
    ? config.packageDirectories
    : [];
  if (packageDirectories.length !== 3) {
    findings.push(
      `${PROJECT_CONFIG_PATH} must define exactly three source directories: ${CORE_SOURCE_ROOT}, ${GUARDED_SOURCE_ROOT}, and ${TEST_SUPPORT_SOURCE_ROOT}.`
    );
  }

  const paths = packageDirectories.map((entry) => entry?.path);
  if (new Set(paths).size !== paths.length) {
    findings.push(
      `${PROJECT_CONFIG_PATH} packageDirectories paths must be unique.`
    );
  }

  const coreDirectory = packageDirectories.find(
    (entry) => entry?.path === CORE_SOURCE_ROOT
  );
  const guardedDirectory = packageDirectories.find(
    (entry) => entry?.path === GUARDED_SOURCE_ROOT
  );
  const testSupportDirectory = packageDirectories.find(
    (entry) => entry?.path === TEST_SUPPORT_SOURCE_ROOT
  );
  const {
    unpackagedMetadata: coreUnpackagedMetadata,
    ...coreDirectoryScalars
  } = coreDirectory ?? {};

  checkExactObject(
    coreDirectory ? coreDirectoryScalars : undefined,
    {
      path: CORE_SOURCE_ROOT,
      default: true,
      package: PACKAGE_ALIAS,
      versionName: VERSION_NAME,
      versionNumber: VERSION_NUMBER,
      ancestorVersion: ANCESTOR_VERSION,
      definitionFile: SCRATCH_DEFINITION_PATH,
      versionDescription: ""
    },
    `${PROJECT_CONFIG_PATH} packaged directory`,
    findings
  );
  checkExactObject(
    coreUnpackagedMetadata,
    {
      path: TEST_SUPPORT_SOURCE_ROOT
    },
    `${PROJECT_CONFIG_PATH} packaged directory unpackagedMetadata`,
    findings
  );
  checkExactObject(
    guardedDirectory,
    {
      path: GUARDED_SOURCE_ROOT,
      default: false
    },
    `${PROJECT_CONFIG_PATH} guarded non-package directory`,
    findings
  );
  checkExactObject(
    testSupportDirectory,
    {
      path: TEST_SUPPORT_SOURCE_ROOT,
      default: false
    },
    `${PROJECT_CONFIG_PATH} test-support non-package directory`,
    findings
  );

  const defaultDirectories = packageDirectories.filter(
    (entry) => entry?.default === true
  );
  if (
    defaultDirectories.length !== 1 ||
    defaultDirectories[0] !== coreDirectory
  ) {
    findings.push(
      `${CORE_SOURCE_ROOT} must be the only default source directory.`
    );
  }

  const scratchDefinition = statSync(
    path.resolve(repoRoot, SCRATCH_DEFINITION_PATH),
    { throwIfNoEntry: false }
  );
  if (!scratchDefinition?.isFile()) {
    findings.push(
      `${PROJECT_CONFIG_PATH} definitionFile must resolve to existing file ${SCRATCH_DEFINITION_PATH}.`
    );
  }

  checkPackageAliases(config, findings);
}

function checkExactObject(actual, expected, label, findings) {
  if (!actual || typeof actual !== "object" || Array.isArray(actual)) {
    findings.push(`${label} is missing.`);
    return;
  }

  const actualKeys = Object.keys(actual).sort();
  const expectedKeys = Object.keys(expected).sort();
  if (JSON.stringify(actualKeys) !== JSON.stringify(expectedKeys)) {
    findings.push(
      `${label} must contain only ${expectedKeys.join(", ")}; found ${actualKeys.join(", ") || "no keys"}.`
    );
  }

  for (const [key, value] of Object.entries(expected)) {
    if (actual[key] !== value) {
      findings.push(
        `${label} ${key} must be ${JSON.stringify(value)}; found ${JSON.stringify(actual[key])}.`
      );
    }
  }
}

function checkPackageAliases(config, findings) {
  if (!("packageAliases" in config)) {
    findings.push(
      `${PROJECT_CONFIG_PATH} packageAliases must define ${PACKAGE_ALIAS} -> ${PACKAGE_ID}.`
    );
    return;
  }

  const aliases = config.packageAliases;
  if (!aliases || typeof aliases !== "object" || Array.isArray(aliases)) {
    findings.push(
      `${PROJECT_CONFIG_PATH} packageAliases must be absent or an object.`
    );
    return;
  }

  const entries = Object.entries(aliases);
  if (entries.length === 0) {
    findings.push(
      `${PROJECT_CONFIG_PATH} must not contain an empty placeholder packageAliases object.`
    );
    return;
  }

  if (aliases[PACKAGE_ALIAS] !== PACKAGE_ID) {
    findings.push(
      `${PROJECT_CONFIG_PATH} packageAliases.${PACKAGE_ALIAS} must map to registered package ID ${PACKAGE_ID}.`
    );
  }

  for (const [alias, packageId] of entries) {
    if (alias !== PACKAGE_ALIAS && !alias.startsWith(`${PACKAGE_ALIAS}@`)) {
      findings.push(
        `${PROJECT_CONFIG_PATH} package alias ${alias} does not use registered base alias ${PACKAGE_ALIAS}.`
      );
    }
    if (!isValidPackageAliasId(packageId)) {
      findings.push(
        `${PROJECT_CONFIG_PATH} packageAliases.${alias} must be a genuine 15- or 18-character 0Ho/04t Salesforce package ID, not a placeholder.`
      );
    }
    if (
      alias === PACKAGE_ALIAS &&
      (typeof packageId !== "string" || !packageId.startsWith("0Ho"))
    ) {
      findings.push(
        `${PROJECT_CONFIG_PATH} base package alias ${alias} must map to a 0Ho package ID.`
      );
    }
    if (
      alias !== PACKAGE_ALIAS &&
      (!new RegExp(
        `^${escapeRegExp(PACKAGE_ALIAS)}@\\d+\\.\\d+\\.\\d+(?:-\\d+(?:-managed-package-partner)?)?$`,
        "u"
      ).test(alias) ||
        typeof packageId !== "string" ||
        !packageId.startsWith("04t"))
    ) {
      findings.push(
        `${PROJECT_CONFIG_PATH} version alias ${alias} must use ${PACKAGE_ALIAS}@<major>.<minor>.<patch>[-<build>[-managed-package-partner]] and map to a 04t version ID.`
      );
    }
  }
}

function checkGuardedComponents(
  repoRoot,
  coreFiles,
  guardedFiles,
  repositoryFiles,
  findings
) {
  const expected = new Set(GUARDED_COMPONENTS);

  for (const requiredPath of PACKAGED_SELF_CALLOUT_COMPONENTS) {
    const stat = statSync(path.resolve(repoRoot, requiredPath), {
      throwIfNoEntry: false
    });
    if (
      !stat?.isFile() ||
      stat.size === 0 ||
      !coreFiles.includes(requiredPath)
    ) {
      findings.push(
        `Required packaged self-callout component is missing or empty: ${requiredPath}.`
      );
    }
  }

  for (const requiredPath of GUARDED_COMPONENTS) {
    const stat = statSync(path.resolve(repoRoot, requiredPath), {
      throwIfNoEntry: false
    });
    if (!stat?.isFile() || stat.size === 0) {
      findings.push(
        `Required guarded component is missing or empty: ${requiredPath}.`
      );
    }
    if (!guardedFiles.includes(requiredPath)) {
      findings.push(
        `Required guarded component is outside the guarded source boundary: ${requiredPath}.`
      );
    }
  }

  for (const filePath of guardedFiles) {
    if (!expected.has(filePath)) {
      findings.push(
        `Unexpected file in guarded self-callout source: ${filePath}. Only the subscriber-owned Auth Provider shell and External Client App contract are allowed.`
      );
    }
  }

  const adminStat = statSync(
    path.resolve(repoRoot, ADMIN_PERMISSION_SET_PATH),
    {
      throwIfNoEntry: false
    }
  );
  if (!adminStat?.isFile() || adminStat.size === 0) {
    findings.push(
      `Packaged Admin permission set is missing or empty: ${ADMIN_PERMISSION_SET_PATH}.`
    );
  }

  checkBoundaryComponentUniqueness(repositoryFiles, findings);
  checkExactBootstrapMetadataTree(repositoryFiles, findings);

  const ecaContent = readRequiredFile(repoRoot, ECA_SOURCE_PATH, findings);
  if (ecaContent !== null) {
    const contactEmails = extractBlocks(ecaContent, "contactEmail").map(
      decodeXml
    );
    const labels = extractBlocks(ecaContent, "label").map(decodeXml);
    if (
      contactEmails.length !== 1 ||
      contactEmails[0] !== EXPECTED_CONTACT_EMAIL
    ) {
      findings.push(
        `${ECA_SOURCE_PATH} contactEmail must be exactly ${EXPECTED_CONTACT_EMAIL}; found [${contactEmails.join(", ")}].`
      );
    }
    if (labels.length !== 1 || labels[0] !== EXPECTED_ECA_LABEL) {
      findings.push(
        `${ECA_SOURCE_PATH} label must be exactly ${EXPECTED_ECA_LABEL}; found [${labels.join(", ")}].`
      );
    }
  }
}

function checkNoProductIpField(repoRoot, files, findings) {
  for (const file of files) {
    if (
      /MaskedIpAddress__c|Masked IP Address|maskedIpAddress|maskedIp/iu.test(
        file
      ) ||
      /MaskedIpAddress__c|Masked IP Address|maskedIpAddress|maskedIp/iu.test(
        readFileSync(path.join(repoRoot, file), "utf8")
      )
    ) {
      findings.push(
        "REQ-049D prohibits an IP storage field or active reference: " + file
      );
    }
  }
}

function checkCoreMetadataBoundary(coreFiles, findings) {
  for (const filePath of coreFiles) {
    const relativeToDefault = filePath.replace(
      `${CORE_SOURCE_ROOT}/main/default/`,
      ""
    );
    const topDirectory = relativeToDefault.split("/")[0];
    if (
      ["namedCredentials", "externalCredentials", "authproviders"].includes(
        topDirectory
      ) &&
      !APPROVED_CORE_CREDENTIAL_PATHS.has(filePath)
    ) {
      findings.push(
        `Unapproved credential metadata must not be package-owned: ${filePath}.`
      );
    }
    if (FORBIDDEN_CORE_METADATA_DIRECTORIES.has(topDirectory)) {
      findings.push(
        `Subscriber-specific OAuth metadata must not be package-owned: ${filePath}.`
      );
    }
    if (GUARDED_COMPONENT_FILE_NAMES.has(path.posix.basename(filePath))) {
      findings.push(
        `Guarded component returned to packaged source: ${filePath}.`
      );
    }
  }
}

function checkPackagedSelfCalloutCredentialContract(repoRoot, findings) {
  const namedCredentialContent = readRequiredFile(
    repoRoot,
    NAMED_CREDENTIAL_PATH,
    findings
  );
  const externalCredentialContent = readRequiredFile(
    repoRoot,
    EXTERNAL_CREDENTIAL_PATH,
    findings
  );
  const authProviderContent = readRequiredFile(
    repoRoot,
    AUTH_PROVIDER_PATH,
    findings
  );

  if (namedCredentialContent !== null) {
    checkNamedCredentialMetadata(
      namedCredentialContent,
      NAMED_CREDENTIAL_PATH,
      findings
    );
  }
  if (externalCredentialContent !== null) {
    checkExternalCredentialMetadata(
      externalCredentialContent,
      EXTERNAL_CREDENTIAL_PATH,
      findings
    );
  }
  if (authProviderContent !== null) {
    checkAuthProviderMetadata(
      authProviderContent,
      AUTH_PROVIDER_PATH,
      findings
    );
  }
}

function checkAuthProviderMetadata(content, label, findings) {
  checkExactMetadataTopLevelShape(
    content,
    "AuthProvider",
    [
      ["friendlyName", 1],
      ["providerType", 1]
    ],
    label,
    findings
  );
  checkExactElementValue(
    content,
    "friendlyName",
    AUTH_PROVIDER_NAME,
    label,
    findings
  );
  checkExactElementValue(
    content,
    "providerType",
    "Salesforce",
    label,
    findings
  );

  const urls = findHttpUrls(content);
  if (urls.length > 0) {
    findings.push(
      `${label} must not contain an HTTP(S) endpoint or callback URL; found ${urls.length}.`
    );
  }
}

function checkNamedCredentialMetadata(content, label, findings) {
  checkExactMetadataTopLevelShape(
    content,
    "NamedCredential",
    [
      ["allowMergeFieldsInBody", 1],
      ["allowMergeFieldsInHeader", 1],
      ["calloutStatus", 1],
      ["generateAuthorizationHeader", 1],
      ["label", 1],
      ["namedCredentialParameters", 3],
      ["namedCredentialType", 1]
    ],
    label,
    findings
  );
  checkExactElementValue(
    content,
    "allowMergeFieldsInBody",
    "false",
    label,
    findings
  );
  checkExactElementValue(
    content,
    "allowMergeFieldsInHeader",
    "false",
    label,
    findings
  );
  checkExactElementValue(content, "calloutStatus", "Disabled", label, findings);
  checkExactElementValue(
    content,
    "generateAuthorizationHeader",
    "true",
    label,
    findings
  );
  checkExactElementValue(
    content,
    "label",
    NAMED_CREDENTIAL_NAME,
    label,
    findings
  );
  checkExactElementValue(
    content,
    "namedCredentialType",
    "SecuredEndpoint",
    label,
    findings
  );

  const parameterBlocks = extractBlocks(content, "namedCredentialParameters");
  checkExactStringSet(
    parameterBlocks.map((block) => extractTagValue(block, "parameterName")),
    ["ExternalCredential", "ManagedByNamespace", "Url"],
    `${label} namedCredentialParameters`,
    findings
  );
  for (const block of parameterBlocks) {
    const parameterName = extractTagValue(block, "parameterName");
    if (parameterName === "Url") {
      checkExactXmlFragmentShape(
        block,
        ["parameterName", "parameterType", "parameterValue"],
        `${label} Url parameter`,
        findings
      );
      checkExactElementValue(
        block,
        "parameterType",
        "Url",
        `${label} Url parameter`,
        findings
      );
      checkExactElementValue(
        block,
        "parameterValue",
        APPROVED_NAMED_CREDENTIAL_URL,
        `${label} Url parameter`,
        findings
      );
    } else if (parameterName === "ExternalCredential") {
      checkExactXmlFragmentShape(
        block,
        ["externalCredential", "parameterName", "parameterType"],
        `${label} ExternalCredential parameter`,
        findings
      );
      checkExactElementValue(
        block,
        "externalCredential",
        EXTERNAL_CREDENTIAL_NAME,
        `${label} ExternalCredential parameter`,
        findings
      );
      checkExactElementValue(
        block,
        "parameterType",
        "Authentication",
        `${label} ExternalCredential parameter`,
        findings
      );
    } else if (parameterName === "ManagedByNamespace") {
      checkExactXmlFragmentShape(
        block,
        ["parameterName", "parameterType", "parameterValue"],
        `${label} ManagedByNamespace parameter`,
        findings
      );
      checkExactElementValue(
        block,
        "parameterType",
        "ManagedByNamespace",
        `${label} ManagedByNamespace parameter`,
        findings
      );
      checkExactElementValue(
        block,
        "parameterValue",
        '["SubscriberMode"]',
        `${label} ManagedByNamespace parameter`,
        findings
      );
    }
  }

  const urls = findHttpUrls(content);
  checkExactStringSet(
    urls,
    [APPROVED_NAMED_CREDENTIAL_URL],
    `${label} HTTP(S) URLs`,
    findings
  );
  checkPatternMatches(
    content,
    SALESFORCE_TARGET_URL_PATTERN,
    label,
    "target-org Salesforce URL",
    findings
  );
}

function checkExternalCredentialMetadata(content, label, findings) {
  checkExactMetadataTopLevelShape(
    content,
    "ExternalCredential",
    [
      ["authenticationProtocol", 1],
      ["externalCredentialParameters", 2],
      ["label", 1]
    ],
    label,
    findings
  );
  checkExactElementValue(
    content,
    "authenticationProtocol",
    "Oauth",
    label,
    findings
  );
  checkExactElementValue(
    content,
    "label",
    EXTERNAL_CREDENTIAL_NAME,
    label,
    findings
  );

  const parameterBlocks = extractBlocks(
    content,
    "externalCredentialParameters"
  );
  checkExactStringSet(
    parameterBlocks.map((block) => extractTagValue(block, "parameterName")),
    ["Scope", PRINCIPAL_NAME],
    `${label} externalCredentialParameters`,
    findings
  );
  for (const block of parameterBlocks) {
    const parameterName = extractTagValue(block, "parameterName");
    if (parameterName === "Scope") {
      checkExactXmlFragmentShape(
        block,
        ["parameterGroup", "parameterName", "parameterType", "parameterValue"],
        `${label} Scope parameter`,
        findings
      );
      checkExactElementValue(
        block,
        "parameterGroup",
        "DefaultGroup",
        `${label} Scope parameter`,
        findings
      );
      checkExactElementValue(
        block,
        "parameterType",
        "AuthParameter",
        `${label} Scope parameter`,
        findings
      );
      checkExactElementValue(
        block,
        "parameterValue",
        "api refresh_token",
        `${label} Scope parameter`,
        findings
      );
    } else if (parameterName === PRINCIPAL_NAME) {
      checkExactXmlFragmentShape(
        block,
        ["parameterGroup", "parameterName", "parameterType", "sequenceNumber"],
        `${label} named-principal parameter`,
        findings
      );
      checkExactElementValue(
        block,
        "parameterGroup",
        PRINCIPAL_NAME,
        `${label} named-principal parameter`,
        findings
      );
      checkExactElementValue(
        block,
        "parameterType",
        "NamedPrincipal",
        `${label} named-principal parameter`,
        findings
      );
      checkExactElementValue(
        block,
        "sequenceNumber",
        "1",
        `${label} named-principal parameter`,
        findings
      );
    }
  }

  const urls = findHttpUrls(content);
  if (urls.length > 0) {
    findings.push(
      `${label} must not contain an HTTP(S) endpoint; found ${urls.length}.`
    );
  }
  if (extractBlocks(content, "authProvider").length > 0) {
    findings.push(
      `${label} must remain unbound and must not contain an authProvider element.`
    );
  }
}

function checkBoundaryComponentUniqueness(repositoryFiles, findings) {
  for (const fileName of UNIQUE_BOUNDARY_COMPONENT_FILE_NAMES) {
    const matches = repositoryFiles.filter(
      (filePath) => path.posix.basename(filePath) === fileName
    );
    const expectedPaths = BOUNDARY_COMPONENT_PATHS_BY_FILE_NAME.get(fileName);
    checkExactStringSet(
      matches,
      expectedPaths,
      `${fileName} exact repository locations`,
      findings
    );
  }
}

function checkExactBootstrapMetadataTree(repositoryFiles, findings) {
  const bootstrapMetadataFiles = repositoryFiles.filter(
    (filePath) =>
      filePath.startsWith("source-org-bootstrap/force-app/main/default/") &&
      /\.(?:authprovider|eca|ecaoauth|ecaglbloauth|externalauthidentityprovider|externalcredential|namedcredential)-meta\.xml$/iu.test(
        filePath
      )
  );
  checkExactStringSet(
    bootstrapMetadataFiles,
    REVIEWED_BOOTSTRAP_METADATA_PATHS,
    "source-org-bootstrap exact reviewed metadata tree",
    findings
  );
}

function checkExactElementValue(
  content,
  tagName,
  expectedValue,
  label,
  findings
) {
  const values = extractBlocks(content, tagName).map(decodeXml);
  if (values.length !== 1 || values[0] !== expectedValue) {
    findings.push(
      `${label} ${tagName} must be exactly ${JSON.stringify(expectedValue)}; found [${values.join(", ")}].`
    );
  }
}

function checkExactMetadataTopLevelShape(
  content,
  rootTag,
  expectedElements,
  label,
  findings
) {
  let body = content
    .replace(/^\uFEFF?\s*<\?xml[^>]*\?>/u, "")
    .replace(
      new RegExp(
        `^\\s*<${rootTag}\\s+xmlns="http:\\/\\/soap\\.sforce\\.com\\/2006\\/04\\/metadata">`,
        "u"
      ),
      ""
    )
    .replace(new RegExp(`<\\/${rootTag}>\\s*$`, "u"), "");

  for (const [tagName, expectedCount] of expectedElements) {
    const blocks = extractBlocks(content, tagName);
    if (blocks.length !== expectedCount) {
      findings.push(
        `${label} must contain exactly ${expectedCount} ${tagName} element(s); found ${blocks.length}.`
      );
    }
    body = body.replace(
      new RegExp(`<${tagName}\\b[^>]*>[\\s\\S]*?<\\/${tagName}>`, "gu"),
      ""
    );
  }
  if (body.trim() !== "") {
    findings.push(`${label} contains an unapproved top-level metadata value.`);
  }
}

function checkExactXmlFragmentShape(content, expectedTags, label, findings) {
  let body = content;
  for (const tagName of expectedTags) {
    const blocks = extractBlocks(content, tagName);
    if (blocks.length !== 1) {
      findings.push(
        `${label} must contain exactly one ${tagName} element; found ${blocks.length}.`
      );
    }
    body = body.replace(
      new RegExp(`<${tagName}\\b[^>]*>[\\s\\S]*?<\\/${tagName}>`, "gu"),
      ""
    );
  }
  if (body.trim() !== "") {
    findings.push(`${label} contains an unapproved parameter value.`);
  }
}

function findHttpUrls(content) {
  HTTP_URL_PATTERN.lastIndex = 0;
  return [...content.matchAll(HTTP_URL_PATTERN)]
    .map((match) => match[0])
    .filter((url) => url !== METADATA_NAMESPACE_URL);
}

function checkRequiredSecurityScanPackageContract(
  repoRoot,
  coreFiles,
  findings
) {
  checkForceIgnoreMatcherContract(findings);
  const forceIgnoreContent = readRequiredFile(
    repoRoot,
    FORCE_IGNORE_PATH,
    findings
  );
  const securityScanObjectPath = EVIDENCE_ROOT_OBJECTS.find(
    ({ apiName }) => apiName === "Security_Scan__c"
  )?.path;
  if (
    forceIgnoreContent !== null &&
    securityScanObjectPath &&
    isForceIgnored(securityScanObjectPath, forceIgnoreContent)
  ) {
    findings.push(
      `${securityScanObjectPath} is excluded by the effective ${FORCE_IGNORE_PATH} rules and would be absent from packaged source.`
    );
  }
  const personaContracts = [
    {
      label: "Admin",
      path: ADMIN_PERMISSION_SET_PATH,
      editable: "true"
    },
    {
      label: "Finance",
      path: FINANCE_PERMISSION_SET_PATH,
      editable: "false"
    },
    {
      label: "Viewer",
      path: VIEWER_PERMISSION_SET_PATH,
      editable: "false"
    }
  ].map((persona) => ({
    ...persona,
    content: readRequiredFile(repoRoot, persona.path, findings)
  }));
  for (const persona of personaContracts) {
    if (
      forceIgnoreContent !== null &&
      isForceIgnored(persona.path, forceIgnoreContent)
    ) {
      findings.push(
        `${persona.path} is excluded by the effective ${FORCE_IGNORE_PATH} rules and would remove required ${persona.label} field access from packaged source.`
      );
    }
  }

  for (const fieldContract of REQUIRED_PACKAGED_SECURITY_SCAN_FIELDS) {
    const fieldContent = readRequiredFile(
      repoRoot,
      fieldContract.path,
      findings
    );
    if (fieldContent === null) {
      continue;
    }
    if (!coreFiles.includes(fieldContract.path)) {
      findings.push(
        `Required packaged Security_Scan__c field is outside the ${CORE_SOURCE_ROOT} boundary: ${fieldContract.path}.`
      );
    }
    if (extractTagValue(fieldContent, "fullName") !== fieldContract.apiName) {
      findings.push(
        `${fieldContract.path} fullName must be exactly ${fieldContract.apiName}.`
      );
    }
    const fieldTypes = extractBlocks(fieldContent, "type").map(decodeXml);
    if (fieldTypes.length !== 1 || fieldTypes[0] !== fieldContract.type) {
      findings.push(
        `${fieldContract.path} type must be exactly ${fieldContract.type}; found [${fieldTypes.join(", ")}].`
      );
    }
    if (
      forceIgnoreContent !== null &&
      isForceIgnored(fieldContract.path, forceIgnoreContent)
    ) {
      findings.push(
        `${fieldContract.path} is excluded by the effective ${FORCE_IGNORE_PATH} rules and would be absent from packaged source.`
      );
    }

    const qualifiedFieldName = `Security_Scan__c.${fieldContract.apiName}`;
    for (const persona of personaContracts) {
      if (persona.content === null) {
        continue;
      }
      const matchingPermissions = extractBlocks(
        persona.content,
        "fieldPermissions"
      ).filter(
        (block) => extractTagValue(block, "field") === qualifiedFieldName
      );
      if (matchingPermissions.length !== 1) {
        findings.push(
          `${persona.path} must grant ${qualifiedFieldName} exactly once; found ${matchingPermissions.length}.`
        );
        continue;
      }
      const permission = matchingPermissions[0];
      if (
        extractTagValue(permission, "readable") !== "true" ||
        extractTagValue(permission, "editable") !== persona.editable
      ) {
        findings.push(
          `${persona.label} ${qualifiedFieldName} FLS must be readable=true and editable=${persona.editable}.`
        );
      }
    }
  }
}

function checkRetainedEvidenceSharingContract(repoRoot, coreFiles, findings) {
  const fixture = loadRetainedEvidenceSharingFixture(repoRoot, findings);
  if (fixture === null) {
    return;
  }

  const personaContents = {
    adminContent: readRequiredFile(
      repoRoot,
      ADMIN_PERMISSION_SET_PATH,
      findings
    ),
    viewerContent: readRequiredFile(
      repoRoot,
      VIEWER_PERMISSION_SET_PATH,
      findings
    ),
    financeContent: readRequiredFile(
      repoRoot,
      FINANCE_PERMISSION_SET_PATH,
      findings
    )
  };
  if (Object.values(personaContents).some((content) => content === null)) {
    return;
  }

  checkRetainedEvidenceSharingFixture(
    { ...fixture, ...personaContents },
    findings
  );
  checkRetainedEvidenceSharingSourceBoundary(repoRoot, coreFiles, findings);
}

function loadRetainedEvidenceSharingFixture(repoRoot, findings) {
  const evidenceObjectContents = {};
  const relationshipContents = {};

  for (const objectPath of RETAINED_EVIDENCE_OBJECT_PATHS) {
    evidenceObjectContents[objectPath] = readRequiredFile(
      repoRoot,
      objectPath,
      findings
    );
  }
  for (const { relationshipPath } of CONTROLLED_BY_PARENT_EVIDENCE_CHILDREN) {
    relationshipContents[relationshipPath] = readRequiredFile(
      repoRoot,
      relationshipPath,
      findings
    );
  }

  if (
    Object.values(evidenceObjectContents).some((content) => content === null) ||
    Object.values(relationshipContents).some((content) => content === null)
  ) {
    return null;
  }

  return { evidenceObjectContents, relationshipContents };
}

function checkRetainedEvidenceSharingFixture(
  {
    evidenceObjectContents,
    relationshipContents,
    adminContent,
    viewerContent,
    financeContent
  },
  findings
) {
  for (const { apiName, path: objectPath } of EVIDENCE_ROOT_OBJECTS) {
    const content = evidenceObjectContents[objectPath];
    if (extractTagValue(content, "sharingModel") !== "ReadWrite") {
      findings.push(
        `${objectPath} ${apiName} sharingModel must be exactly ReadWrite.`
      );
    }
    if (extractBlocks(content, "sharingReasons").length > 0) {
      findings.push(
        `${objectPath} must not define Apex-managed sharing reasons for ${apiName}.`
      );
    }
  }

  for (const objectPath of RETAINED_EVIDENCE_OBJECT_PATHS) {
    const externalSharingModel = extractTagValue(
      evidenceObjectContents[objectPath],
      "externalSharingModel"
    );
    if (externalSharingModel && externalSharingModel !== "Private") {
      findings.push(
        `${objectPath} must not widen externalSharingModel; found ${externalSharingModel}.`
      );
    }
  }

  for (const child of CONTROLLED_BY_PARENT_EVIDENCE_CHILDREN) {
    const objectContent = evidenceObjectContents[child.objectPath];
    const relationshipContent = relationshipContents[child.relationshipPath];
    if (
      extractTagValue(objectContent, "sharingModel") !== "ControlledByParent"
    ) {
      findings.push(
        `${child.objectPath} ${child.apiName} must remain ControlledByParent.`
      );
    }
    if (
      extractTagValue(relationshipContent, "type") !== "MasterDetail" ||
      extractTagValue(relationshipContent, "referenceTo") !==
        child.parentApiName
    ) {
      findings.push(
        `${child.relationshipPath} must remain a MasterDetail relationship to ${child.parentApiName}.`
      );
    }
  }

  for (const [personaPath, content] of [
    [ADMIN_PERMISSION_SET_PATH, adminContent],
    [VIEWER_PERMISSION_SET_PATH, viewerContent],
    [FINANCE_PERMISSION_SET_PATH, financeContent]
  ]) {
    const objectMap = extractPermissionMap(
      content,
      "objectPermissions",
      "object",
      personaPath,
      findings
    );
    for (const { apiName } of EVIDENCE_ROOT_OBJECTS) {
      const block = objectMap.get(apiName);
      if (
        block === undefined ||
        extractTagValue(block, "viewAllRecords") !== "false" ||
        extractTagValue(block, "modifyAllRecords") !== "false"
      ) {
        findings.push(
          `${personaPath} must keep View All and Modify All false for ${apiName}.`
        );
      }
    }
  }
}

function checkRetainedEvidenceSharingSourceBoundary(
  repoRoot,
  coreFiles,
  findings
) {
  const prohibitedShareObjects = [
    "Security_Scan__Share",
    "Security_Asset__Share"
  ];
  const rootApiNames = new Set(
    EVIDENCE_ROOT_OBJECTS.map(({ apiName }) => apiName)
  );

  const inspectableSourceFiles = coreFiles.filter(
    (filePath) =>
      filePath.endsWith(".cls") ||
      filePath.endsWith(".trigger") ||
      filePath.includes("/sharingRules/")
  );

  for (const filePath of inspectableSourceFiles) {
    const content = readRequiredFile(repoRoot, filePath, findings);
    if (content === null) {
      continue;
    }
    for (const shareObject of prohibitedShareObjects) {
      if (content.includes(shareObject)) {
        findings.push(
          `${filePath} must not reference ${shareObject}; Apex-managed or per-record sharing is outside the approved design.`
        );
      }
    }
    if (
      filePath.includes("/sharingRules/") &&
      [...rootApiNames].some((apiName) => content.includes(apiName))
    ) {
      findings.push(
        `${filePath} must not add subscriber-configured sharing rules for Security_Scan__c or Security_Asset__c.`
      );
    }
  }
}

function checkApplicationNavigationContract(repoRoot, findings) {
  const applicationContent = readRequiredFile(
    repoRoot,
    APPLICATION_PATH,
    findings
  );
  if (applicationContent !== null) {
    checkApplicationNavigationMetadata(
      applicationContent,
      APPLICATION_PATH,
      findings
    );
  }

  const dashboardTabContent = readRequiredFile(
    repoRoot,
    DASHBOARD_TAB_PATH,
    findings
  );
  if (dashboardTabContent !== null) {
    checkDashboardTabMetadata(
      dashboardTabContent,
      DASHBOARD_TAB_PATH,
      findings
    );
  }

  const dashboardComponentContent = readRequiredFile(
    repoRoot,
    DASHBOARD_COMPONENT_METADATA_PATH,
    findings
  );
  if (dashboardComponentContent !== null) {
    checkDashboardComponentMetadata(
      dashboardComponentContent,
      DASHBOARD_COMPONENT_METADATA_PATH,
      findings
    );
  }

  const legacyFlexiPageStat = statSync(
    path.resolve(repoRoot, LEGACY_DASHBOARD_FLEXIPAGE_PATH),
    { throwIfNoEntry: false }
  );
  if (legacyFlexiPageStat !== undefined) {
    findings.push(
      `${LEGACY_DASHBOARD_FLEXIPAGE_PATH} must remain absent; the packaged dashboard tab opens the LWC directly.`
    );
  }

  for (const permissionSetPath of DASHBOARD_PERSONA_PERMISSION_SET_PATHS) {
    const permissionSetContent = readRequiredFile(
      repoRoot,
      permissionSetPath,
      findings
    );
    if (permissionSetContent !== null) {
      checkDashboardTabPermission(
        permissionSetContent,
        permissionSetPath,
        findings
      );
    }
  }

  const manifestContent = readRequiredFile(
    repoRoot,
    CORE_MANIFEST_PATH,
    findings
  );
  if (manifestContent === null) {
    return;
  }
  const manifestTypes = extractTypeBlocks(manifestContent);
  const packagedObjects = new Set(
    manifestTypes
      .filter((block) => block.name === "CustomObject")
      .flatMap((block) => block.members)
  );
  const packagedTabs = new Set(
    manifestTypes
      .filter((block) => block.name === "CustomTab")
      .flatMap((block) => block.members)
  );

  for (const objectName of RAW_STORAGE_OBJECT_TABS) {
    const objectMetadataPath = `force-app/main/default/objects/${objectName}/${objectName}.object-meta.xml`;
    const objectTabPath = `force-app/main/default/tabs/${objectName}.tab-meta.xml`;
    for (const metadataPath of [objectMetadataPath, objectTabPath]) {
      const metadataStat = statSync(path.resolve(repoRoot, metadataPath), {
        throwIfNoEntry: false
      });
      if (!metadataStat?.isFile() || metadataStat.size === 0) {
        findings.push(
          `Underlying storage metadata must remain packaged and non-empty: ${metadataPath}.`
        );
      }
    }
    if (!packagedObjects.has(objectName)) {
      findings.push(
        `${CORE_MANIFEST_PATH} must continue to package underlying object ${objectName}.`
      );
    }
    if (!packagedTabs.has(objectName)) {
      findings.push(
        `${CORE_MANIFEST_PATH} must continue to package underlying custom tab ${objectName}.`
      );
    }
  }
}

function checkApplicationNavigationMetadata(content, label, findings) {
  const applicationLabels = extractBlocks(content, "label").map(decodeXml);
  if (
    applicationLabels.length !== 1 ||
    applicationLabels[0] !== APPLICATION_LABEL
  ) {
    findings.push(
      `${label} label must be exactly ${APPLICATION_LABEL}; found [${applicationLabels.join(", ")}].`
    );
  }

  const applicationTabs = extractBlocks(content, "tabs").map(decodeXml);
  if (JSON.stringify(applicationTabs) !== JSON.stringify([DASHBOARD_TAB])) {
    findings.push(
      `${label} tabs must be exactly [${DASHBOARD_TAB}]; found [${applicationTabs.join(", ")}].`
    );
  }

  const temporaryTabsDisabled = extractTagValue(
    content,
    "isNavAutoTempTabsDisabled"
  );
  if (temporaryTabsDisabled !== "false") {
    findings.push(
      `${label} isNavAutoTempTabsDisabled must remain false so safe drill-downs outside the product shell can use temporary tabs.`
    );
  }
}

function checkDashboardTabMetadata(content, label, findings) {
  const tabLabels = extractBlocks(content, "label").map(decodeXml);
  if (tabLabels.length !== 1 || tabLabels[0] !== DASHBOARD_TAB_LABEL) {
    findings.push(
      `${label} label must be exactly ${DASHBOARD_TAB_LABEL}; found [${tabLabels.join(", ")}].`
    );
  }

  const lwcComponents = extractBlocks(content, "lwcComponent").map(decodeXml);
  if (lwcComponents.length !== 1 || lwcComponents[0] !== DASHBOARD_COMPONENT) {
    findings.push(
      `${label} must reference exactly one LWC component named ${DASHBOARD_COMPONENT}.`
    );
  }
  if (extractBlocks(content, "flexiPage").length > 0) {
    findings.push(`${label} must not reference a FlexiPage.`);
  }
}

function checkDashboardComponentMetadata(content, label, findings) {
  const tabTargets = extractBlocks(content, "target")
    .map(decodeXml)
    .filter((target) => target === "lightning__Tab");
  if (tabTargets.length !== 1) {
    findings.push(`${label} must expose lightning__Tab exactly once.`);
  }
}

function checkDashboardTabPermission(content, label, findings) {
  const expectedVisibility =
    label === ADMIN_PERMISSION_SET_PATH ? "Visible" : "Available";
  const matchingSettings = extractBlocks(content, "tabSettings").filter(
    (block) => extractTagValue(block, "tab") === DASHBOARD_TAB
  );
  if (
    matchingSettings.length !== 1 ||
    extractTagValue(matchingSettings[0], "visibility") !== expectedVisibility
  ) {
    findings.push(
      `${label} must grant ${DASHBOARD_TAB} tab visibility ${expectedVisibility} exactly once.`
    );
  }
}

function checkPermissionSetBoundary(
  repoRoot,
  coreFiles,
  guardedFiles,
  repositoryFiles,
  findings
) {
  const corePermissionSets = coreFiles
    .filter((filePath) =>
      filePath.startsWith(`${CORE_SOURCE_ROOT}/main/default/permissionsets/`)
    )
    .map((filePath) =>
      path.posix.basename(filePath).replace(/\.permissionset-meta\.xml$/u, "")
    )
    .sort();
  checkExactStringSet(
    corePermissionSets,
    PACKAGED_PERMISSION_SETS,
    `${CORE_SOURCE_ROOT} permission sets`,
    findings
  );
  for (const retiredPermissionSet of RETIRED_CORE_PERMISSION_SETS) {
    if (corePermissionSets.includes(retiredPermissionSet)) {
      findings.push(
        `${CORE_SOURCE_ROOT} must not retain retired permission set ${retiredPermissionSet}.`
      );
    }
  }

  const guardedPermissionSets = guardedFiles
    .filter((filePath) => filePath.includes("/permissionsets/"))
    .map((filePath) =>
      path.posix.basename(filePath).replace(/\.permissionset-meta\.xml$/u, "")
    );
  checkExactStringSet(
    guardedPermissionSets,
    [],
    `${GUARDED_SOURCE_ROOT} permission sets`,
    findings
  );

  const sourcePermissionMetadataFiles = [...coreFiles, ...guardedFiles].filter(
    (filePath) =>
      filePath.endsWith(".permissionset-meta.xml") ||
      filePath.endsWith(".profile-meta.xml")
  );
  checkPrincipalAccessContainerBoundary(repoRoot, repositoryFiles, findings);
  checkCopiedSbsMappingFieldPermissions(
    repoRoot,
    sourcePermissionMetadataFiles,
    findings
  );
  checkScannerAttributionFieldPermissions(
    repoRoot,
    sourcePermissionMetadataFiles,
    findings
  );
  checkCorePersonaContracts(repoRoot, findings);
}

function checkNonAdminPersonaPrincipalAccess(content, label, findings) {
  if (
    content.includes("<externalCredentialPrincipalAccesses>") ||
    content.includes(PRINCIPAL_REFERENCE)
  ) {
    findings.push(
      `${label} must not grant External Credential principal access.`
    );
  }
}

function checkAdminPrincipalAccess(content, label, findings) {
  const accessBlocks = extractBlocks(
    content,
    "externalCredentialPrincipalAccesses"
  );
  if (accessBlocks.length !== 1) {
    findings.push(
      `${label} must contain exactly one External Credential principal-access grant; found ${accessBlocks.length}.`
    );
    return;
  }

  const accessBlock = accessBlocks[0];
  const enabledBlocks = extractBlocks(accessBlock, "enabled");
  const principalBlocks = extractBlocks(
    accessBlock,
    "externalCredentialPrincipal"
  );
  if (enabledBlocks.length !== 1 || decodeXml(enabledBlocks[0]) !== "true") {
    findings.push(`${label} principal access must set enabled=true exactly once.`);
  }
  if (
    principalBlocks.length !== 1 ||
    decodeXml(principalBlocks[0]) !== PRINCIPAL_REFERENCE
  ) {
    findings.push(
      `${label} must grant only ${PRINCIPAL_REFERENCE}.`
    );
  }

  const unrelatedAccessContent = accessBlock
    .replace(/<enabled\b[^>]*>[\s\S]*?<\/enabled>/u, "")
    .replace(
      /<externalCredentialPrincipal\b[^>]*>[\s\S]*?<\/externalCredentialPrincipal>/u,
      ""
    )
    .trim();
  if (unrelatedAccessContent !== "") {
    findings.push(`${label} principal-access block contains an unrelated value.`);
  }

  const descriptionEnd = content.indexOf("</description>");
  const accessStart = content.indexOf("<externalCredentialPrincipalAccesses>");
  const firstFieldPermission = content.indexOf("<fieldPermissions>");
  if (
    descriptionEnd < 0 ||
    accessStart <= descriptionEnd ||
    (firstFieldPermission >= 0 && accessStart >= firstFieldPermission)
  ) {
    findings.push(
      `${label} principal access must follow description and precede fieldPermissions in API-v67 PermissionSet source order.`
    );
  }
}

function checkCorePersonaContracts(repoRoot, findings) {
  const adminContent = readRequiredFile(
    repoRoot,
    ADMIN_PERMISSION_SET_PATH,
    findings
  );
  const viewerContent = readRequiredFile(
    repoRoot,
    VIEWER_PERMISSION_SET_PATH,
    findings
  );
  const financeContent = readRequiredFile(
    repoRoot,
    FINANCE_PERMISSION_SET_PATH,
    findings
  );
  const settingsServiceContent = readRequiredFile(
    repoRoot,
    SETTINGS_SERVICE_PATH,
    findings
  );
  const controllerTestContent = readRequiredFile(
    repoRoot,
    CONTROLLER_TEST_PATH,
    findings
  );
  const testAccessContent = readRequiredFile(
    repoRoot,
    TEST_ACCESS_PATH,
    findings
  );
  const toolingReadinessMarkerContent = readRequiredFile(
    repoRoot,
    TOOLING_READINESS_MARKER_FIELD_PATH,
    findings
  );
  const toolingConnectionAttentionContent = readRequiredFile(
    repoRoot,
    TOOLING_CONNECTION_ATTENTION_FIELD_PATH,
    findings
  );

  if (
    adminContent === null ||
    viewerContent === null ||
    financeContent === null ||
    settingsServiceContent === null ||
    controllerTestContent === null ||
    testAccessContent === null ||
    toolingReadinessMarkerContent === null ||
    toolingConnectionAttentionContent === null
  ) {
    return;
  }

  checkToolingReadinessMarkerMetadata(toolingReadinessMarkerContent, findings);
  checkToolingConnectionAttentionMetadata(
    toolingConnectionAttentionContent,
    findings
  );

  const runtimeConfigContract = classifyRuntimeConfigWriteFields(
    repoRoot,
    settingsServiceContent,
    findings
  );
  checkPersonaTriplet(
    {
      adminContent,
      viewerContent,
      financeContent,
      runtimeConfigContract
    },
    findings
  );
  checkTestPersonaFactories(testAccessContent, findings);
  checkRetiredPermissionSetTestReferences(
    repoRoot,
    listFiles(repoRoot, CORE_SOURCE_ROOT),
    findings
  );
  checkSettingsPersonaRuntimeTests(controllerTestContent, findings);
  checkFindingReviewPersonaRuntimeTests(controllerTestContent, findings);
}

function checkToolingReadinessMarkerMetadata(content, findings) {
  if (
    extractTagValue(content, "fullName") !==
      "Tooling_Connection_Verified_At__c" ||
    extractTagValue(content, "type") !== "DateTime" ||
    extractTagValue(content, "required") !== "false" ||
    extractTagValue(content, "trackHistory") !== "true"
  ) {
    findings.push(
      `${TOOLING_READINESS_MARKER_FIELD_PATH} must remain an optional, history-tracked DateTime readiness marker.`
    );
  }
}

function checkToolingConnectionAttentionMetadata(content, findings) {
  if (
    extractTagValue(content, "fullName") !==
      "Tooling_Connection_Attention_At__c" ||
    extractTagValue(content, "type") !== "DateTime" ||
    extractTagValue(content, "required") !== "false" ||
    extractTagValue(content, "trackHistory") !== "true"
  ) {
    findings.push(
      `${TOOLING_CONNECTION_ATTENTION_FIELD_PATH} must remain an optional, history-tracked DateTime connection-attention signal.`
    );
  }
}

function checkTestPersonaFactories(content, findings) {
  for (const retiredPermissionSet of RETIRED_CORE_PERMISSION_SETS) {
    if (content.includes(`'${retiredPermissionSet}'`)) {
      findings.push(
        `${TEST_ACCESS_PATH} must not reference retired permission set ${retiredPermissionSet}.`
      );
    }
  }
  if (content.includes("getSystemAdministratorProfileId")) {
    findings.push(
      `${TEST_ACCESS_PATH} persona factories must not hide access behind a System Administrator profile.`
    );
  }
  const profileSelectorBody = extractApexMethodBody(
    content,
    "getStandardUserProfileId"
  );
  const portableProfileSelectorFragments = [
    "UserType = 'Standard'",
    "PermissionsModifyAllData = FALSE",
    "PermissionsViewAllData = FALSE",
    "UserLicense.LicenseDefinitionKey = 'SFDC'",
    "UserLicense.Status = 'Active'",
    "ORDER BY Name ASC, Id ASC",
    "!profiles.isEmpty()"
  ];
  if (
    profileSelectorBody === null ||
    content.includes("Name = 'Standard User'") ||
    portableProfileSelectorFragments.some(
      (fragment) => !profileSelectorBody.includes(fragment)
    )
  ) {
    findings.push(
      `${TEST_ACCESS_PATH} must select one deterministic active Salesforce/UserType Standard profile, exclude Modify All Data and View All Data, avoid a hard-coded profile name and fail clearly when none exists.`
    );
  }
  for (const [methodName, expectedPermissionConstant] of [
    ["createAdminUser", "ADMIN_PERMISSION_SET"],
    ["createFinanceReaderUser", "FINANCE_PERMISSION_SET"],
    ["createViewerUser", "VIEWER_PERMISSION_SET"]
  ]) {
    const body = extractApexMethodBody(content, methodName);
    if (body === null) {
      findings.push(
        `${TEST_ACCESS_PATH} ${methodName} could not be inspected.`
      );
      continue;
    }
    const permissionConstants = [
      ...body.matchAll(/\b[A-Z][A-Z_]*_PERMISSION_SET\b/gu)
    ].map((match) => match[0]);
    if (
      !body.includes("getStandardUserProfileId()") ||
      permissionConstants.length !== 1 ||
      permissionConstants[0] !== expectedPermissionConstant
    ) {
      findings.push(
        `${TEST_ACCESS_PATH} ${methodName} must use the deterministic non-admin Salesforce profile selector plus exactly ${expectedPermissionConstant}.`
      );
    }
  }
}

function checkRetiredPermissionSetTestReferences(
  repoRoot,
  coreFiles,
  findings
) {
  const testSourceFiles = coreFiles.filter(
    (filePath) =>
      filePath.startsWith(`${CORE_SOURCE_ROOT}/main/default/classes/`) &&
      (filePath.endsWith("Test.cls") || filePath.endsWith("TestAccess.cls"))
  );

  for (const filePath of testSourceFiles) {
    const content = readRequiredFile(repoRoot, filePath, findings);
    if (content === null) {
      continue;
    }
    for (const retiredPermissionSet of RETIRED_CORE_PERMISSION_SETS) {
      if (content.includes(retiredPermissionSet)) {
        findings.push(
          `${filePath} must not reference retired permission set ${retiredPermissionSet}.`
        );
      }
    }
  }
}

function checkSettingsPersonaRuntimeTests(content, findings) {
  const adminTestBody = extractApexMethodBody(
    content,
    "saveAdminConfigurationAllowsStandaloneAdminAndReturnsRuntimeSettings"
  );
  const adminFactoryBody = extractApexMethodBody(content, "createAdminUser");
  if (
    adminTestBody === null ||
    !adminTestBody.includes("createAdminUser") ||
    !adminTestBody.includes(
      "SecurityObservatoryController.saveAdminConfiguration"
    ) ||
    adminFactoryBody === null ||
    !adminFactoryBody.includes("SecurityObservatoryTestAccess.createAdminUser")
  ) {
    findings.push(
      `${CONTROLLER_TEST_PATH} must preserve the standalone Admin runtime Settings save test through the shared Admin persona factory.`
    );
  }

  for (const [methodName, expectedFactoryCall, label] of [
    [
      "saveAdminConfigurationRejectsUserWithoutCustomPermission",
      "SecurityObservatoryTestAccess.createViewerUser",
      "Viewer"
    ],
    [
      "saveAdminConfigurationRejectsStandaloneFinancePersona",
      "SecurityObservatoryTestAccess.createFinanceReaderUser",
      "Finance"
    ]
  ]) {
    const body = extractApexMethodBody(content, methodName);
    if (
      body === null ||
      !body.includes(expectedFactoryCall) ||
      !body.includes("assertSettingsSaveRejected")
    ) {
      findings.push(
        `${CONTROLLER_TEST_PATH} must preserve the standalone ${label} runtime Settings rejection test through the shared ${label} persona factory.`
      );
    }
  }
}

function checkFindingReviewPersonaRuntimeTests(content, findings) {
  const adminTestBody = extractApexMethodBody(
    content,
    "updateFindingReviewNormalisesBlankAndLongInputs"
  );
  if (
    adminTestBody === null ||
    !adminTestBody.includes("SecurityObservatoryTestAccess.createAdminUser") ||
    !adminTestBody.includes("System.runAs(adminUser)") ||
    !adminTestBody.includes("SecurityObservatoryController.updateFindingReview")
  ) {
    findings.push(
      `${CONTROLLER_TEST_PATH} must preserve standalone Admin finding-review success coverage with the fixture created in the Admin user context.`
    );
  }

  const viewerTestBody = extractApexMethodBody(
    content,
    "updateFindingReviewRejectsViewerWithoutEditAccess"
  );
  if (
    viewerTestBody === null ||
    !viewerTestBody.includes(
      "SecurityObservatoryTestAccess.createViewerUser"
    ) ||
    !viewerTestBody.includes("System.runAs(viewerUser)") ||
    !viewerTestBody.includes(
      "SecurityObservatoryController.updateFindingReview"
    )
  ) {
    findings.push(
      `${CONTROLLER_TEST_PATH} must preserve standalone Viewer finding-review rejection coverage through the shared Viewer persona factory.`
    );
  }
}

function checkPersonaTriplet(
  { adminContent, viewerContent, financeContent, runtimeConfigContract },
  findings
) {
  checkPersonaShell(
    adminContent,
    ADMIN_PERMISSION_SET_PATH,
    ADMIN_APEX_CLASSES,
    ADMIN_CUSTOM_PERMISSIONS,
    findings
  );
  checkPersonaShell(
    viewerContent,
    VIEWER_PERMISSION_SET_PATH,
    VIEWER_APEX_CLASSES,
    [],
    findings
  );
  checkPersonaShell(
    financeContent,
    FINANCE_PERMISSION_SET_PATH,
    VIEWER_APEX_CLASSES,
    [],
    findings
  );
  checkAdminPrincipalAccess(
    adminContent,
    ADMIN_PERMISSION_SET_PATH,
    findings
  );
  checkNonAdminPersonaPrincipalAccess(
    viewerContent,
    VIEWER_PERMISSION_SET_PATH,
    findings
  );
  checkNonAdminPersonaPrincipalAccess(
    financeContent,
    FINANCE_PERMISSION_SET_PATH,
    findings
  );
  checkNamedBooleanBlocks(
    adminContent,
    "customMetadataTypeAccesses",
    "name",
    "enabled",
    ADMIN_CUSTOM_METADATA_TYPES,
    `${ADMIN_PERMISSION_SET_PATH} Custom Metadata access`,
    findings
  );
  for (const [personaPath, content] of [
    [VIEWER_PERMISSION_SET_PATH, viewerContent],
    [FINANCE_PERMISSION_SET_PATH, financeContent]
  ]) {
    if (
      extractBlocks(content, "customMetadataTypeAccesses").some(
        (block) =>
          extractTagValue(block, "name") === "Security_Observatory_Setting__mdt"
      )
    ) {
      findings.push(
        `${personaPath} must not grant Security_Observatory_Setting__mdt access.`
      );
    }
  }

  const viewerFields = extractPermissionMap(
    viewerContent,
    "fieldPermissions",
    "field",
    VIEWER_PERMISSION_SET_PATH,
    findings
  );
  const financeFields = extractPermissionMap(
    financeContent,
    "fieldPermissions",
    "field",
    FINANCE_PERMISSION_SET_PATH,
    findings
  );
  const adminFields = extractPermissionMap(
    adminContent,
    "fieldPermissions",
    "field",
    ADMIN_PERMISSION_SET_PATH,
    findings
  );
  const viewerObjects = extractPermissionMap(
    viewerContent,
    "objectPermissions",
    "object",
    VIEWER_PERMISSION_SET_PATH,
    findings
  );
  const financeObjects = extractPermissionMap(
    financeContent,
    "objectPermissions",
    "object",
    FINANCE_PERMISSION_SET_PATH,
    findings
  );
  const adminObjects = extractPermissionMap(
    adminContent,
    "objectPermissions",
    "object",
    ADMIN_PERMISSION_SET_PATH,
    findings
  );

  for (const [personaPath, fieldMap, expectedEditable] of [
    [ADMIN_PERMISSION_SET_PATH, adminFields, "true"],
    [VIEWER_PERMISSION_SET_PATH, viewerFields, "false"],
    [FINANCE_PERMISSION_SET_PATH, financeFields, "false"]
  ]) {
    for (const connectionStateField of [
      TOOLING_READINESS_MARKER_FIELD,
      TOOLING_CONNECTION_ATTENTION_FIELD
    ]) {
      const fieldPermission = fieldMap.get(connectionStateField);
      if (
        fieldPermission === undefined ||
        extractTagValue(fieldPermission, "readable") !== "true" ||
        extractTagValue(fieldPermission, "editable") !== expectedEditable
      ) {
        findings.push(
          `${personaPath} must grant ${connectionStateField} readable=true and editable=${expectedEditable}.`
        );
      }
    }
  }

  checkReadOnlyPermissionMap(
    viewerFields,
    VIEWER_PERMISSION_SET_PATH,
    "field",
    findings
  );
  checkReadOnlyObjectMap(viewerObjects, VIEWER_PERMISSION_SET_PATH, findings);

  const approvedFinanceFields = new Set([
    ...FINANCE_EDITABLE_FIELDS,
    ...FINANCE_READ_ONLY_DERIVED_FIELDS
  ]);
  checkExactStringSet(
    [...financeFields.keys()],
    [...new Set([...viewerFields.keys(), ...approvedFinanceFields])],
    `${FINANCE_PERMISSION_SET_PATH} fields`,
    findings
  );
  const financeEditableFields = [...financeFields]
    .filter(([, block]) => extractTagValue(block, "editable") === "true")
    .map(([fieldName]) => fieldName);
  checkExactStringSet(
    financeEditableFields,
    FINANCE_EDITABLE_FIELDS,
    `${FINANCE_PERMISSION_SET_PATH} editable fields`,
    findings
  );
  for (const [fieldName, block] of financeFields) {
    if (extractTagValue(block, "readable") !== "true") {
      findings.push(
        `${FINANCE_PERMISSION_SET_PATH} field ${fieldName} must remain readable.`
      );
    }
  }
  for (const fieldName of FINANCE_READ_ONLY_DERIVED_FIELDS) {
    const block = financeFields.get(fieldName);
    if (
      block === undefined ||
      extractTagValue(block, "readable") !== "true" ||
      extractTagValue(block, "editable") !== "false"
    ) {
      findings.push(
        `${FINANCE_PERMISSION_SET_PATH} derived field ${fieldName} must be readable=true and editable=false.`
      );
    }
  }

  checkExactStringSet(
    [...financeObjects.keys()],
    [...viewerObjects.keys()],
    `${FINANCE_PERMISSION_SET_PATH} objects`,
    findings
  );
  for (const [objectName, block] of financeObjects) {
    const expectedEdit = objectName === "Security_Asset__c" ? "true" : "false";
    if (
      extractTagValue(block, "allowRead") !== "true" ||
      extractTagValue(block, "allowCreate") !== "false" ||
      extractTagValue(block, "allowEdit") !== expectedEdit ||
      extractTagValue(block, "allowDelete") !== "false" ||
      extractTagValue(block, "modifyAllRecords") !== "false"
    ) {
      findings.push(
        `${FINANCE_PERMISSION_SET_PATH} object ${objectName} must be read-only except allowEdit=true on Security_Asset__c; create/delete/Modify All must remain false.`
      );
    }
  }

  for (const [objectName, block] of adminObjects) {
    if (
      extractTagValue(block, "allowDelete") !== "false" ||
      extractTagValue(block, "modifyAllRecords") !== "false"
    ) {
      findings.push(
        `${ADMIN_PERMISSION_SET_PATH} object ${objectName} must not grant delete or Modify All.`
      );
    }
  }
  const configObject = adminObjects.get(CONFIG_OBJECT_API_NAME);
  if (
    configObject === undefined ||
    extractTagValue(configObject, "allowCreate") !== "true" ||
    extractTagValue(configObject, "allowRead") !== "true" ||
    extractTagValue(configObject, "allowEdit") !== "true" ||
    extractTagValue(configObject, "allowDelete") !== "false" ||
    extractTagValue(configObject, "modifyAllRecords") !== "false"
  ) {
    findings.push(
      `${ADMIN_PERMISSION_SET_PATH} must grant create/read/edit and deny delete/Modify All on ${CONFIG_OBJECT_API_NAME}.`
    );
  }
  const findingObject = adminObjects.get("Security_Finding__c");
  if (
    findingObject === undefined ||
    extractTagValue(findingObject, "allowCreate") !== "true" ||
    extractTagValue(findingObject, "allowRead") !== "true" ||
    extractTagValue(findingObject, "allowEdit") !== "true" ||
    extractTagValue(findingObject, "allowDelete") !== "false" ||
    extractTagValue(findingObject, "modifyAllRecords") !== "false"
  ) {
    findings.push(
      `${ADMIN_PERMISSION_SET_PATH} must grant create/read/edit and deny delete/Modify All on Security_Finding__c.`
    );
  }

  for (const [personaPath, objectMap] of [
    [VIEWER_PERMISSION_SET_PATH, viewerObjects],
    [FINANCE_PERMISSION_SET_PATH, financeObjects]
  ]) {
    const block = objectMap.get(CONFIG_OBJECT_API_NAME);
    if (block !== undefined) {
      findings.push(
        `${personaPath} must not grant any object access to ${CONFIG_OBJECT_API_NAME}.`
      );
    }
  }

  for (const fieldName of runtimeConfigContract.nonRequiredFields) {
    const block = adminFields.get(fieldName);
    if (
      block === undefined ||
      extractTagValue(block, "readable") !== "true" ||
      extractTagValue(block, "editable") !== "true"
    ) {
      findings.push(
        `${ADMIN_PERMISSION_SET_PATH} must grant readable=true and editable=true for non-required runtime Settings field ${fieldName}.`
      );
    }
  }
  for (const fieldName of runtimeConfigContract.requiredFields) {
    if (adminFields.has(fieldName)) {
      findings.push(
        `${ADMIN_PERMISSION_SET_PATH} must not grant explicit fieldPermissions for required runtime Settings field ${fieldName}; Salesforce supplies its access through ${CONFIG_OBJECT_API_NAME} object CRUD.`
      );
    }
  }
  checkExactStringSet(
    [...adminFields.keys()].filter((fieldName) =>
      runtimeConfigContract.allFields.includes(fieldName)
    ),
    runtimeConfigContract.nonRequiredFields,
    `${ADMIN_PERMISSION_SET_PATH} explicit seven-field runtime Settings contract`,
    findings
  );
  for (const fieldName of [
    ...FINANCE_EDITABLE_FIELDS,
    ...ADMIN_GOVERNANCE_FIELDS,
    ...ADMIN_FINDING_REVIEW_FIELDS
  ]) {
    const block = adminFields.get(fieldName);
    if (
      block === undefined ||
      extractTagValue(block, "readable") !== "true" ||
      extractTagValue(block, "editable") !== "true"
    ) {
      findings.push(
        `${ADMIN_PERMISSION_SET_PATH} must grant readable=true and editable=true for required operational field ${fieldName}.`
      );
    }
  }
  for (const persona of [
    [VIEWER_PERMISSION_SET_PATH, viewerFields],
    [FINANCE_PERMISSION_SET_PATH, financeFields]
  ]) {
    const [personaPath, fieldMap] = persona;
    for (const fieldName of fieldMap.keys()) {
      if (fieldName.startsWith(`${CONFIG_OBJECT_API_NAME}.`)) {
        findings.push(
          `${personaPath} must not grant field permissions for ${CONFIG_OBJECT_API_NAME}; found ${fieldName}.`
        );
      }
    }
  }
}

function checkPersonaShell(
  content,
  label,
  expectedApexClasses,
  expectedCustomPermissions,
  findings
) {
  const description = extractTagValue(content, "description");
  if (description.length === 0 || description.length > 255) {
    findings.push(`${label} description must be from 1 to 255 characters.`);
  }
  checkNamedBooleanBlocks(
    content,
    "applicationVisibilities",
    "application",
    "visible",
    [DASHBOARD_TAB],
    `${label} application visibility`,
    findings
  );
  checkNamedBooleanBlocks(
    content,
    "classAccesses",
    "apexClass",
    "enabled",
    expectedApexClasses,
    `${label} Apex class access`,
    findings
  );
  checkNamedBooleanBlocks(
    content,
    "customPermissions",
    "name",
    "enabled",
    expectedCustomPermissions,
    `${label} custom permissions`,
    findings
  );
  checkExactStringSet(
    extractBlocks(content, "userPermissions").map((block) =>
      extractTagValue(block, "name")
    ),
    [],
    `${label} user permissions`,
    findings
  );
  checkDashboardTabPermission(content, label, findings);
}

function checkNamedBooleanBlocks(
  content,
  blockTag,
  nameTag,
  booleanTag,
  expectedNames,
  label,
  findings
) {
  const blocks = extractBlocks(content, blockTag);
  const names = blocks.map((block) => extractTagValue(block, nameTag));
  checkExactStringSet(names, expectedNames, label, findings);
  for (const block of blocks) {
    if (extractTagValue(block, booleanTag) !== "true") {
      findings.push(
        `${label} ${extractTagValue(block, nameTag) || "unnamed entry"} must set ${booleanTag}=true.`
      );
    }
  }
}

function extractPermissionMap(content, blockTag, nameTag, label, findings) {
  const result = new Map();
  for (const block of extractBlocks(content, blockTag)) {
    const name = extractTagValue(block, nameTag);
    if (!name) {
      findings.push(`${label} contains an unnamed ${blockTag} entry.`);
      continue;
    }
    if (result.has(name)) {
      findings.push(`${label} contains duplicate ${blockTag} for ${name}.`);
      continue;
    }
    result.set(name, block);
  }
  return result;
}

function checkReadOnlyPermissionMap(permissionMap, label, type, findings) {
  for (const [name, block] of permissionMap) {
    if (
      extractTagValue(block, "readable") !== "true" ||
      extractTagValue(block, "editable") !== "false"
    ) {
      findings.push(`${label} ${type} ${name} must remain read-only.`);
    }
  }
}

function checkReadOnlyObjectMap(objectMap, label, findings) {
  for (const [objectName, block] of objectMap) {
    if (
      extractTagValue(block, "allowRead") !== "true" ||
      extractTagValue(block, "allowCreate") !== "false" ||
      extractTagValue(block, "allowEdit") !== "false" ||
      extractTagValue(block, "allowDelete") !== "false" ||
      extractTagValue(block, "modifyAllRecords") !== "false"
    ) {
      findings.push(
        `${label} object ${objectName} must remain read-only with create/edit/delete/Modify All false.`
      );
    }
  }
}

function extractRuntimeConfigWriteFields(settingsServiceContent, findings) {
  const methodBody = extractApexMethodBody(
    settingsServiceContent,
    "enforceRuntimeConfigWriteAccess"
  );
  if (methodBody === null) {
    findings.push(
      `${SETTINGS_SERVICE_PATH} enforceRuntimeConfigWriteAccess method could not be inspected.`
    );
    return [];
  }
  const fieldNames = [
    ...methodBody.matchAll(/'([A-Za-z][A-Za-z0-9_]*__c)'/gu)
  ].map((match) => `Security_Observatory_Config__c.${match[1]}`);
  if (
    fieldNames.length === 0 ||
    new Set(fieldNames).size !== fieldNames.length
  ) {
    findings.push(
      `${SETTINGS_SERVICE_PATH} enforceRuntimeConfigWriteAccess must expose a non-empty unique field contract for deterministic persona validation.`
    );
  }
  return [...new Set(fieldNames)];
}

function classifyRuntimeConfigWriteFields(
  repoRoot,
  settingsServiceContent,
  findings
) {
  const allFields = extractRuntimeConfigWriteFields(
    settingsServiceContent,
    findings
  );
  checkExactStringSet(
    allFields,
    REQUIRED_RUNTIME_CONFIG_FIELDS,
    `${SETTINGS_SERVICE_PATH} runtime Config write fields`,
    findings
  );
  const requiredFields = [];
  const nonRequiredFields = [];

  for (const fieldName of allFields) {
    const [objectApiName, fieldApiName, unexpectedSegment] =
      fieldName.split(".");
    if (
      objectApiName !== CONFIG_OBJECT_API_NAME ||
      !fieldApiName ||
      unexpectedSegment !== undefined
    ) {
      findings.push(
        `${SETTINGS_SERVICE_PATH} runtime Settings field ${fieldName} must belong directly to ${CONFIG_OBJECT_API_NAME}.`
      );
      continue;
    }

    const metadataPath = `${CONFIG_FIELD_METADATA_ROOT}/${fieldApiName}.field-meta.xml`;
    const metadataContent = readRequiredFile(repoRoot, metadataPath, findings);
    if (metadataContent === null) {
      continue;
    }
    if (extractTagValue(metadataContent, "fullName") !== fieldApiName) {
      findings.push(
        `${metadataPath} must declare fullName ${fieldApiName} for runtime Settings validation.`
      );
      continue;
    }

    const requiredValues = extractBlocks(metadataContent, "required").map(
      decodeXml
    );
    if (
      requiredValues.length > 1 ||
      requiredValues.some((value) => value !== "true" && value !== "false")
    ) {
      findings.push(
        `${metadataPath} must contain at most one boolean required value.`
      );
      continue;
    }

    if (requiredValues[0] === "true") {
      requiredFields.push(fieldName);
    } else {
      nonRequiredFields.push(fieldName);
    }
  }

  return {
    allFields,
    requiredFields,
    nonRequiredFields
  };
}

function extractApexMethodBody(content, methodName) {
  const signature = new RegExp(
    `\\b${methodName}\\s*\\([^)]*\\)\\s*\\{`,
    "u"
  ).exec(content);
  if (signature === null) {
    return null;
  }
  const bodyStart = content.indexOf("{", signature.index);
  if (bodyStart < 0) {
    return null;
  }
  let depth = 0;
  for (let index = bodyStart; index < content.length; index += 1) {
    if (content[index] === "{") {
      depth += 1;
    } else if (content[index] === "}") {
      depth -= 1;
      if (depth === 0) {
        return content.slice(bodyStart + 1, index);
      }
    }
  }
  return null;
}

function checkCopiedSbsMappingFieldPermissions(
  repoRoot,
  permissionMetadataFiles,
  findings
) {
  const expectedReadOnlyPersonas = new Set([
    ADMIN_PERMISSION_SET_PATH,
    FINANCE_PERMISSION_SET_PATH,
    VIEWER_PERMISSION_SET_PATH
  ]);

  for (const filePath of permissionMetadataFiles) {
    const content = readRequiredFile(repoRoot, filePath, findings);
    if (content === null) {
      continue;
    }

    const fieldPermissionBlocks = extractBlocks(content, "fieldPermissions");
    for (const fieldName of COPIED_SBS_MAPPING_FIELDS) {
      const matchingBlocks = fieldPermissionBlocks.filter(
        (block) => extractTagValue(block, "field") === fieldName
      );

      if (!expectedReadOnlyPersonas.has(filePath)) {
        if (matchingBlocks.length > 0) {
          findings.push(
            `${filePath} must not grant access to copied SBS mapping field ${fieldName}.`
          );
        }
        continue;
      }

      if (matchingBlocks.length !== 1) {
        findings.push(
          `${filePath} must contain exactly one fieldPermissions entry for ${fieldName}.`
        );
        continue;
      }

      const fieldPermission = matchingBlocks[0];
      if (
        extractTagValue(fieldPermission, "readable") !== "true" ||
        extractTagValue(fieldPermission, "editable") !== "false"
      ) {
        findings.push(
          `${filePath} must grant readable=true and editable=false for ${fieldName}.`
        );
      }
    }
  }
}

function checkScannerAttributionFieldPermissions(
  repoRoot,
  permissionMetadataFiles,
  findings
) {
  const expectedPersonas = new Map([
    [
      ADMIN_PERMISSION_SET_PATH,
      {
        readable: "true",
        editable: "true"
      }
    ],
    [
      VIEWER_PERMISSION_SET_PATH,
      {
        readable: "true",
        editable: "false"
      }
    ],
    [
      FINANCE_PERMISSION_SET_PATH,
      {
        readable: "true",
        editable: "false"
      }
    ]
  ]);

  for (const filePath of permissionMetadataFiles) {
    const content = readRequiredFile(repoRoot, filePath, findings);
    if (content === null) {
      continue;
    }

    const fieldPermissionBlocks = extractBlocks(content, "fieldPermissions");
    for (const fieldName of SCANNER_ATTRIBUTION_FIELDS) {
      const matchingBlocks = fieldPermissionBlocks.filter(
        (block) => extractTagValue(block, "field") === fieldName
      );
      const expected = expectedPersonas.get(filePath);

      if (expected === undefined) {
        if (matchingBlocks.length > 0) {
          findings.push(
            `${filePath} must not grant access to scanner-attribution field ${fieldName}.`
          );
        }
        continue;
      }

      if (matchingBlocks.length !== 1) {
        findings.push(
          `${filePath} must contain exactly one fieldPermissions entry for ${fieldName}.`
        );
        continue;
      }

      const fieldPermission = matchingBlocks[0];
      if (
        extractTagValue(fieldPermission, "readable") !== expected.readable ||
        extractTagValue(fieldPermission, "editable") !== expected.editable
      ) {
        findings.push(
          `${filePath} must grant readable=${expected.readable} and editable=${expected.editable} for ${fieldName}.`
        );
      }
    }
  }
}

function checkPrincipalAccessContainerBoundary(
  repoRoot,
  sourceFiles,
  findings
) {
  for (const filePath of sourceFiles) {
    if (filePath.endsWith(".profile-meta.xml")) {
      checkProfilePrincipalAccessContent(
        readRepoFile(repoRoot, filePath),
        filePath,
        findings
      );
    }
    if (filePath.endsWith(".permissionsetgroup-meta.xml")) {
      checkPermissionSetGroupPrincipalAccessContent(
        readRepoFile(repoRoot, filePath),
        filePath,
        findings
      );
    }
  }
}

function checkProfilePrincipalAccessContent(content, label, findings) {
  const accessBlocks = extractBlocks(
    content,
    "externalCredentialPrincipalAccesses"
  );
  if (accessBlocks.length > 0) {
    findings.push(
      `${label} must not grant External Credential principal access; source-managed profiles are outside the approved self-callout boundary.`
    );
  }
}

function checkPermissionSetGroupPrincipalAccessContent(
  content,
  label,
  findings
) {
  const includedPermissionSets = extractBlocks(content, "permissionSets").map(
    decodeXml
  );
  if (includedPermissionSets.includes("Security_Observatory_Admin")) {
    findings.push(
      `${label} must not include Security_Observatory_Admin; the principal-bearing Admin persona must remain standalone and manually assigned.`
    );
  }
}

function checkManifestBoundary(repoRoot, findings) {
  const manifest = readRequiredFile(repoRoot, CORE_MANIFEST_PATH, findings);
  if (manifest === null) {
    return;
  }
  checkManifestContent(manifest, CORE_MANIFEST_PATH, findings);
}

function checkManifestContent(manifest, label, findings) {
  const typeBlocks = extractTypeBlocks(manifest);
  for (const block of typeBlocks) {
    if (FORBIDDEN_MANIFEST_TYPES.has(block.name)) {
      findings.push(
        `${label} must not select guarded subscriber OAuth metadata type ${block.name}.`
      );
    }
    for (const member of block.members) {
      if (FORBIDDEN_MANIFEST_MEMBERS.has(member)) {
        findings.push(
          `${label} must not select guarded subscriber OAuth member ${member}.`
        );
      }
    }
  }

  const permissionSetMembers = typeBlocks
    .filter((block) => block.name === "PermissionSet")
    .flatMap((block) => block.members)
    .sort();
  checkExactStringSet(
    permissionSetMembers,
    PACKAGED_PERMISSION_SETS,
    `${label} PermissionSet members`,
    findings
  );
  checkExactStringSet(
    typeBlocks
      .filter((block) => block.name === "NamedCredential")
      .flatMap((block) => block.members),
    [NAMED_CREDENTIAL_NAME],
    `${label} NamedCredential members`,
    findings
  );
  checkExactStringSet(
    typeBlocks
      .filter((block) => block.name === "ExternalCredential")
      .flatMap((block) => block.members),
    [EXTERNAL_CREDENTIAL_NAME],
    `${label} ExternalCredential members`,
    findings
  );
  checkExactStringSet(
    typeBlocks
      .filter((block) => block.name === "AuthProvider")
      .flatMap((block) => block.members),
    [],
    `${label} AuthProvider members`,
    findings
  );
  checkExactStringSet(
    typeBlocks
      .filter((block) => block.name === "ExternalClientApplication")
      .flatMap((block) => block.members),
    [],
    `${label} ExternalClientApplication members`,
    findings
  );
  checkExactStringSet(
    typeBlocks
      .filter((block) => block.name === "ExtlClntAppOauthSettings")
      .flatMap((block) => block.members),
    [],
    `${label} ExtlClntAppOauthSettings members`,
    findings
  );
  checkExactStringSet(
    typeBlocks
      .filter((block) => block.name === "ExternalAuthIdentityProvider")
      .flatMap((block) => block.members),
    ["Security_Observatory_Self_EAIP"],
    `${label} ExternalAuthIdentityProvider members`,
    findings
  );
  const customTabMembers = typeBlocks
    .filter((block) => block.name === "CustomTab")
    .flatMap((block) => block.members);
  if (!customTabMembers.includes(DASHBOARD_TAB)) {
    findings.push(
      `${label} must continue to package dashboard tab ${DASHBOARD_TAB}.`
    );
  }
  const componentMembers = typeBlocks
    .filter((block) => block.name === "LightningComponentBundle")
    .flatMap((block) => block.members);
  if (!componentMembers.includes(DASHBOARD_COMPONENT)) {
    findings.push(
      `${label} must continue to package dashboard component ${DASHBOARD_COMPONENT}.`
    );
  }
  const flexiPageMembers = typeBlocks
    .filter((block) => block.name === "FlexiPage")
    .flatMap((block) => block.members);
  if (flexiPageMembers.includes(DASHBOARD_TAB)) {
    findings.push(
      `${label} must not package legacy dashboard FlexiPage ${DASHBOARD_TAB}.`
    );
  }
}

function checkStagedGlobalOauthBoundary(stagedFiles, findings) {
  const stagedGlobalOauthFiles = stagedFiles.filter((filePath) =>
    filePath.toLowerCase().endsWith(".ecaglbloauth-meta.xml")
  );
  if (stagedGlobalOauthFiles.length > 0) {
    findings.push(
      `Global OAuth metadata must never be staged, including with git add -f; found ${stagedGlobalOauthFiles.length} staged *.ecaGlblOauth-meta.xml file(s).`
    );
  }
}

function checkDeploymentBoundary(repoRoot, findings) {
  const deployScript = readRequiredFile(repoRoot, DEPLOY_SCRIPT_PATH, findings);
  if (deployScript === null) {
    return;
  }

  const safeListMatch = deployScript.match(
    /\$safePermissionSets\s*=\s*@\(([\s\S]*?)\)/u
  );
  const safeList = [
    ...(safeListMatch?.[1] ?? "").matchAll(/"([A-Za-z0-9_]+)"/gu)
  ]
    .map((match) => match[1])
    .sort();
  checkExactStringSet(
    safeList,
    CORE_PERMISSION_SETS,
    `${DEPLOY_SCRIPT_PATH} safe permission-set list`,
    findings
  );

  const namedCredentialGate = deployScript.indexOf(
    "if (-not $namedCredentialExists)"
  );
  const principalExistenceGate = deployScript.indexOf(
    "if (-not $SelfCalloutPrincipalExists)",
    namedCredentialGate
  );
  const principalReadyGate = deployScript.indexOf(
    "if (-not $AdminPrincipalReady)",
    principalExistenceGate
  );
  if (
    namedCredentialGate < 0 ||
    principalExistenceGate <= namedCredentialGate ||
    principalReadyGate <= principalExistenceGate
  ) {
    findings.push(
      `${DEPLOY_SCRIPT_PATH} must pass the packaged Named Credential and explicit principal-existence gates before requesting manual Security_Observatory_Admin assignment and principal-authentication confirmation.`
    );
  }
  if (
    deployScript.includes("Invoke-SfPermsetAssign") ||
    deployScript.includes('"assign", "permset"') ||
    (deployScript.includes('"assign",') &&
      deployScript.includes('"permset",'))
  ) {
    findings.push(
      `${DEPLOY_SCRIPT_PATH} must not automatically assign any permission set; Security_Observatory_Admin assignment is an explicit operator action.`
    );
  }
}

function checkSensitiveValues(repoRoot, filePaths, findings) {
  for (const filePath of filePaths) {
    const content = readTextFile(repoRoot, filePath);
    if (content === null) {
      findings.push(
        `${filePath} is binary or contains NUL bytes; package-boundary sensitive-value inspection fails closed.`
      );
      continue;
    }
    checkSensitiveContent(content, filePath, findings);
  }
}

function checkSensitiveContent(content, filePath, findings) {
  checkPatternMatches(
    content,
    SALESFORCE_TARGET_URL_PATTERN,
    filePath,
    "target-org Salesforce URL",
    findings
  );
  checkPatternMatches(
    content,
    SESSION_VALUE_PATTERN,
    filePath,
    "session value",
    findings
  );
  checkPatternMatches(
    content,
    BEARER_VALUE_PATTERN,
    filePath,
    "bearer value",
    findings
  );
  checkPatternMatches(
    content,
    SALESFORCE_RECORD_ID_PATTERN,
    filePath,
    "Salesforce record/org ID",
    findings
  );
  checkPatternMatches(
    content,
    SENSITIVE_KEY_VALUE_PATTERN,
    filePath,
    "secret- or authentication-bearing key/value",
    findings
  );
  checkPatternMatches(
    content,
    GENERIC_SECRET_TOKEN_VALUE_PATTERN,
    filePath,
    "generic secret/token key/value",
    findings
  );
  checkPatternMatches(
    content,
    AUTHENTICATION_STATE_VALUE_PATTERN,
    filePath,
    "authentication-state key/value",
    findings
  );
  checkPatternMatches(
    content,
    CREDENTIAL_BODY_BLOCK_PATTERN,
    filePath,
    "certificate/private-key body",
    findings
  );
  checkCredentialHeaders(content, filePath, findings);

  EMAIL_PATTERN.lastIndex = 0;
  for (const emailMatch of content.matchAll(EMAIL_PATTERN)) {
    const value = emailMatch[0];
    if (
      value.endsWith("@example.test") ||
      (value === EXPECTED_CONTACT_EMAIL &&
        (filePath === ECA_SOURCE_PATH ||
          APPROVED_SUPPORT_EMAIL_PATHS.has(filePath)))
    ) {
      continue;
    }
    findings.push(
      `${filePath} contains customer/org-specific email value ${value}.`
    );
  }

  if (!isMetadataOrDataFile(filePath)) {
    return;
  }

  checkPatternMatches(
    content,
    SENSITIVE_XML_TAG_PATTERN,
    filePath,
    "secret- or authentication-bearing XML value",
    findings
  );
  checkPatternMatches(
    content,
    AUTHENTICATION_STATE_TAG_PATTERN,
    filePath,
    "authentication-state XML value",
    findings
  );

  for (const block of extractBlocks(content, "externalCredentialParameters")) {
    const parameterName = extractTagValue(block, "parameterName");
    const parameterValue = extractTagValue(block, "parameterValue");
    if (
      /(?:client|consumer).*(?:key|secret)|password|token|session|url|endpoint/iu.test(
        parameterName
      ) &&
      parameterValue
    ) {
      findings.push(
        `${filePath} contains forbidden target-specific External Credential parameter ${parameterName}.`
      );
    }
  }
}

function checkPatternMatches(content, pattern, filePath, label, findings) {
  pattern.lastIndex = 0;
  for (const match of content.matchAll(pattern)) {
    const candidateValue = match[1] ?? match[0];
    if (
      isAllowedSyntheticSensitiveMatch(
        filePath,
        label,
        candidateValue,
        match[0]
      )
    ) {
      continue;
    }
    const lineNumber = content.slice(0, match.index ?? 0).split("\n").length;
    findings.push(`${filePath}:${lineNumber} contains forbidden ${label}.`);
  }
}

function checkExactStringSet(actual, expected, label, findings) {
  const sortedActual = [...actual].sort();
  const sortedExpected = [...expected].sort();
  if (JSON.stringify(sortedActual) !== JSON.stringify(sortedExpected)) {
    findings.push(
      `${label} must be exactly [${sortedExpected.join(", ")}]; found [${sortedActual.join(", ")}].`
    );
  }
}

function extractTypeBlocks(manifest) {
  return [...manifest.matchAll(/<types>([\s\S]*?)<\/types>/gu)].map(
    (match) => ({
      name: extractTagValue(match[1], "name"),
      members: extractMembers(match[1])
    })
  );
}

function extractMembers(block) {
  return [...block.matchAll(/<members>([\s\S]*?)<\/members>/gu)].map((match) =>
    decodeXml(match[1])
  );
}

function extractBlocks(content, tagName) {
  const pattern = new RegExp(
    `<${tagName}\\b[^>]*>([\\s\\S]*?)<\\/${tagName}>`,
    "giu"
  );
  return [...content.matchAll(pattern)].map((match) => match[1]);
}

function extractTagValue(content, tagName) {
  const pattern = new RegExp(
    `<${tagName}\\b[^>]*>([\\s\\S]*?)<\\/${tagName}>`,
    "iu"
  );
  return decodeXml(content.match(pattern)?.[1] ?? "");
}

function decodeXml(value) {
  return value
    .replace(/<[^>]*>/gu, "")
    .replace(/&lt;/gu, "<")
    .replace(/&gt;/gu, ">")
    .replace(/&quot;/gu, '"')
    .replace(/&apos;/gu, "'")
    .replace(/&amp;/gu, "&")
    .trim();
}

function countOccurrences(content, value) {
  return content.split(value).length - 1;
}

function isAllowedSyntheticSensitiveMatch(filePath, label, value, fullMatch) {
  const isTestSource =
    /Test\.cls$/u.test(filePath) ||
    filePath.includes("/__tests__/") ||
    /\.test\.js$/u.test(filePath);
  if (!isTestSource) {
    return false;
  }
  if (label === "Salesforce record/org ID") {
    return isSyntheticSalesforceRecordId(value);
  }
  if (label === "session value") {
    return /^00D0{9}\d{3}!.*example$/iu.test(value);
  }
  if (
    label === "secret- or authentication-bearing key/value" ||
    label === "generic secret/token key/value" ||
    label === "authentication-state key/value"
  ) {
    return (
      SYNTHETIC_SECRET_VALUES_BY_TEST_FILE.get(filePath)?.has(value) ?? false
    );
  }
  if (label === "certificate/private-key body") {
    if (
      filePath === "force-app/main/default/classes/CertificateScannerTest.cls"
    ) {
      return (
        /^-----BEGIN CERTIFICATE-----'\s*\+\s*'abc123-----END CERTIFICATE-----$/u.test(
          fullMatch
        ) ||
        /^-----BEGIN PRIVATE KEY-----'\s*\+\s*'raw-private-key-----END PRIVATE KEY-----$/u.test(
          fullMatch
        )
      );
    }
    if (
      filePath ===
      "force-app/main/default/classes/SecurityAutomatedFreezeAuditServiceTest.cls"
    ) {
      return (
        fullMatch ===
          "-----BEGIN CERTIFICATE-----sensitive-----END CERTIFICATE-----" || // sensitive-data-scan: ignore
        fullMatch ===
          "-----BEGIN PRIVATE KEY-----sensitive-----END PRIVATE KEY-----" // sensitive-data-scan: ignore
      );
    }
    return (
      filePath ===
        "force-app/main/default/classes/SecurityLivePostureServiceTest.cls" &&
      fullMatch === "-----BEGIN CERTIFICATE-----secret-----END CERTIFICATE-----" // sensitive-data-scan: ignore
    );
  }
  return false;
}

function checkCredentialHeaders(content, filePath, findings) {
  CREDENTIAL_HEADER_PATTERN.lastIndex = 0;
  for (const match of content.matchAll(CREDENTIAL_HEADER_PATTERN)) {
    const index = match.index ?? 0;
    if (isAllowedSyntheticCredentialHeader(content, filePath, index)) {
      continue;
    }
    const lineNumber = content.slice(0, index).split("\n").length;
    findings.push(
      `${filePath}:${lineNumber} contains a forbidden or incomplete certificate/private-key header.`
    );
  }
}

function isAllowedSyntheticCredentialHeader(content, filePath, index) {
  const lineStart = content.lastIndexOf("\n", index) + 1;
  const lineEnd = content.indexOf("\n", index);
  const line = content
    .slice(lineStart, lineEnd < 0 ? content.length : lineEnd)
    .trim();
  const tail = content.slice(index);

  if (
    filePath === "force-app/main/default/classes/CertificateScannerTest.cls"
  ) {
    if (
      line === "safeValue.contains('-----BEGIN CERTIFICATE-----')," ||
      line === "safeValue.contains('-----BEGIN PRIVATE KEY-----'),"
    ) {
      return true;
    }
    return (
      /^-----BEGIN CERTIFICATE-----'\s*\+\s*'abc123-----END CERTIFICATE-----/u.test(
        tail
      ) ||
      /^-----BEGIN PRIVATE KEY-----'\s*\+\s*'raw-private-key-----END PRIVATE KEY-----/u.test(
        tail
      )
    );
  }
  if (
    filePath ===
    "force-app/main/default/classes/SecurityAutomatedFreezeAuditServiceTest.cls"
  ) {
    return (
      tail.startsWith(
        "-----BEGIN CERTIFICATE-----sensitive-----END CERTIFICATE-----" // sensitive-data-scan: ignore
      ) ||
      tail.startsWith(
        "-----BEGIN PRIVATE KEY-----sensitive-----END PRIVATE KEY-----" // sensitive-data-scan: ignore
      )
    );
  }
  if (
    filePath ===
    "force-app/main/default/classes/SecurityLivePostureServiceTest.cls"
  ) {
    return tail.startsWith(
      "-----BEGIN CERTIFICATE-----secret-----END CERTIFICATE-----" // sensitive-data-scan: ignore
    );
  }
  return (
    filePath ===
      "force-app/main/default/classes/SecuritySbsXmlParserServiceTest.cls" &&
    line === "'Category -----BEGIN CERTIFICATE-----',"
  );
}

function isSyntheticSalesforceRecordId(value) {
  if (/^00D(?:OTHER|REMOTE|DELETED)[A-Za-z0-9]*$/u.test(value)) {
    return true;
  }
  if (/0{7,}/u.test(value)) {
    return true;
  }
  return value.length === 18 && !hasValidSalesforceIdChecksum(value);
}

function hasValidSalesforceIdChecksum(value) {
  if (!/^[A-Za-z0-9]{18}$/u.test(value)) {
    return false;
  }
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
  let suffix = "";
  for (let chunk = 0; chunk < 3; chunk += 1) {
    let flags = 0;
    for (let offset = 0; offset < 5; offset += 1) {
      const character = value[chunk * 5 + offset];
      if (character >= "A" && character <= "Z") {
        flags += 1 << offset;
      }
    }
    suffix += alphabet[flags];
  }
  return value.slice(15) === suffix;
}

function isValidPackageAliasId(packageId) {
  return (
    typeof packageId === "string" &&
    PACKAGE_ALIAS_ID_PATTERN.test(packageId) &&
    (packageId.length !== 18 || hasValidSalesforceIdChecksum(packageId)) &&
    !isObviousPlaceholderPackageId(packageId)
  );
}

function isObviousPlaceholderPackageId(packageId) {
  if (typeof packageId !== "string" || packageId.length < 4) {
    return true;
  }
  const body = packageId.slice(3);
  return new Set(body.toLowerCase()).size <= 2;
}

function runPersonaAccessCheck() {
  const repoRoot = process.cwd();
  const findings = [];
  const coreFiles = listFiles(repoRoot, CORE_SOURCE_ROOT);
  const guardedFiles = listFiles(repoRoot, GUARDED_SOURCE_ROOT);
  const repositoryFiles = listRepositoryFiles(repoRoot, findings);
  checkRetainedEvidenceSharingContract(repoRoot, coreFiles, findings);
  checkPermissionSetBoundary(
    repoRoot,
    coreFiles,
    guardedFiles,
    repositoryFiles,
    findings
  );
  checkManifestBoundary(repoRoot, findings);

  if (findings.length > 0) {
    console.error("Persona access contract check failed.");
    for (const finding of findings) {
      console.error(`- ${finding}`);
    }
    process.exitCode = 1;
    return;
  }

  console.log("Persona access contract check passed.");
  console.log(
    "Core personas: exactly Admin, Finance and Viewer; standalone app/tab/Apex access and deterministic active non-admin Salesforce-profile plus one-persona test factories verified; Admin Settings/SBS Custom Metadata access, Config create/read/edit object CRUD, required Config fieldPermissions exclusion, non-required Config FLS, Tooling readiness/attention state FLS, finding-review CRUD/FLS and the exact self-callout principal grant enforced; Viewer/Finance Settings Custom Metadata, Config object/field access and principal access excluded; Admin-success and Viewer/Finance-rejection Apex coverage preserved; retired permission-set references excluded from Apex tests; Finance bounded to approved commercial fields; scan/asset View All and Modify All excluded."
  );
}

function runPersonaAccessRegressionChecks() {
  const repoRoot = process.cwd();
  const contractFindings = [];
  const settingsServiceContent = readRepoFile(repoRoot, SETTINGS_SERVICE_PATH);
  const runtimeConfigContract = classifyRuntimeConfigWriteFields(
    repoRoot,
    settingsServiceContent,
    contractFindings
  );
  const sharingFixture = loadRetainedEvidenceSharingFixture(
    repoRoot,
    contractFindings
  );
  if (contractFindings.length > 0 || sharingFixture === null) {
    console.error("Persona access regression setup failed.");
    for (const finding of contractFindings) {
      console.error(`- ${finding}`);
    }
    process.exitCode = 1;
    return;
  }
  const baseline = {
    adminContent: readRepoFile(repoRoot, ADMIN_PERMISSION_SET_PATH),
    viewerContent: readRepoFile(repoRoot, VIEWER_PERMISSION_SET_PATH),
    financeContent: readRepoFile(repoRoot, FINANCE_PERMISSION_SET_PATH),
    controllerTestContent: readRepoFile(repoRoot, CONTROLLER_TEST_PATH),
    testAccessContent: readRepoFile(repoRoot, TEST_ACCESS_PATH),
    runtimeConfigContract,
    ...sharingFixture
  };
  const cases = [
    {
      name: "canonical three-persona contract",
      mutate: (value) => value,
      expectedFinding: null
    },
    ...EVIDENCE_ROOT_OBJECTS.map(({ apiName, path: objectPath }) => ({
      name: `${apiName} Private sharing regression is rejected`,
      mutate(value) {
        return {
          ...value,
          evidenceObjectContents: {
            ...value.evidenceObjectContents,
            [objectPath]: replaceSingleTagValue(
              value.evidenceObjectContents[objectPath],
              "sharingModel",
              "Private"
            )
          }
        };
      },
      expectedFinding: `${apiName} sharingModel must be exactly ReadWrite`
    })),
    {
      name: "ControlledByParent evidence child regression is rejected",
      mutate(value) {
        const child = CONTROLLED_BY_PARENT_EVIDENCE_CHILDREN[0];
        return {
          ...value,
          evidenceObjectContents: {
            ...value.evidenceObjectContents,
            [child.objectPath]: replaceSingleTagValue(
              value.evidenceObjectContents[child.objectPath],
              "sharingModel",
              "ReadWrite"
            )
          }
        };
      },
      expectedFinding: "Security_Metric__c must remain ControlledByParent"
    },
    {
      name: "Master-detail evidence relationship downgrade is rejected",
      mutate(value) {
        const child = CONTROLLED_BY_PARENT_EVIDENCE_CHILDREN[0];
        return {
          ...value,
          relationshipContents: {
            ...value.relationshipContents,
            [child.relationshipPath]: replaceSingleTagValue(
              value.relationshipContents[child.relationshipPath],
              "type",
              "Lookup"
            )
          }
        };
      },
      expectedFinding:
        "must remain a MasterDetail relationship to Security_Scan__c"
    },
    {
      name: "Persona View All on an evidence root is rejected",
      mutate(value) {
        return {
          ...value,
          viewerContent: replaceMetadataBlockTagValue(
            value.viewerContent,
            "objectPermissions",
            "object",
            "Security_Scan__c",
            "viewAllRecords",
            "true"
          )
        };
      },
      expectedFinding:
        "must keep View All and Modify All false for Security_Scan__c"
    },
    {
      name: "Explicit external sharing widening is rejected",
      mutate(value) {
        const objectPath = EVIDENCE_ROOT_OBJECTS[0].path;
        return {
          ...value,
          evidenceObjectContents: {
            ...value.evidenceObjectContents,
            [objectPath]: value.evidenceObjectContents[objectPath].replace(
              "</CustomObject>",
              "<externalSharingModel>ReadWrite</externalSharingModel></CustomObject>"
            )
          }
        };
      },
      expectedFinding: "must not widen externalSharingModel"
    },
    ...[
      ["allowRead", "read"],
      ["allowCreate", "create"],
      ["allowEdit", "edit"]
    ].map(([permissionTag, permissionLabel]) => ({
      name: `Admin missing Config ${permissionLabel} object access is rejected`,
      mutate(value) {
        return {
          ...value,
          adminContent: replaceMetadataBlockTagValue(
            value.adminContent,
            "objectPermissions",
            "object",
            CONFIG_OBJECT_API_NAME,
            permissionTag,
            "false"
          )
        };
      },
      expectedFinding: `must grant create/read/edit and deny delete/Modify All on ${CONFIG_OBJECT_API_NAME}`
    })),
    {
      name: "Admin Config delete access is rejected",
      mutate(value) {
        return {
          ...value,
          adminContent: replaceMetadataBlockTagValue(
            value.adminContent,
            "objectPermissions",
            "object",
            CONFIG_OBJECT_API_NAME,
            "allowDelete",
            "true"
          )
        };
      },
      expectedFinding: `must grant create/read/edit and deny delete/Modify All on ${CONFIG_OBJECT_API_NAME}`
    },
    {
      name: "Viewer Config object access is rejected",
      mutate(value) {
        return {
          ...value,
          viewerContent: value.viewerContent.replace(
            "</PermissionSet>",
            `<objectPermissions><allowCreate>false</allowCreate><allowDelete>false</allowDelete><allowEdit>false</allowEdit><allowRead>true</allowRead><modifyAllRecords>false</modifyAllRecords><object>${CONFIG_OBJECT_API_NAME}</object></objectPermissions></PermissionSet>`
          )
        };
      },
      expectedFinding: `must not grant any object access to ${CONFIG_OBJECT_API_NAME}`
    },
    {
      name: "Finance unrelated field edit is rejected",
      mutate(value) {
        return {
          ...value,
          financeContent: replaceMetadataBlockTagValue(
            value.financeContent,
            "fieldPermissions",
            "field",
            "Security_Finding__c.ScannerFamilyKey__c",
            "editable",
            "true"
          )
        };
      },
      expectedFinding: "editable fields must be exactly"
    },
    {
      name: "Admin missing Tooling readiness marker FLS is rejected",
      mutate(value) {
        return {
          ...value,
          adminContent: removeMetadataBlock(
            value.adminContent,
            "fieldPermissions",
            "field",
            TOOLING_READINESS_MARKER_FIELD
          )
        };
      },
      expectedFinding: `${ADMIN_PERMISSION_SET_PATH} must grant ${TOOLING_READINESS_MARKER_FIELD}`
    },
    {
      name: "Viewer editable Tooling readiness marker is rejected",
      mutate(value) {
        return {
          ...value,
          viewerContent: replaceMetadataBlockTagValue(
            value.viewerContent,
            "fieldPermissions",
            "field",
            TOOLING_READINESS_MARKER_FIELD,
            "editable",
            "true"
          )
        };
      },
      expectedFinding: `${VIEWER_PERMISSION_SET_PATH} must grant ${TOOLING_READINESS_MARKER_FIELD}`
    },
    {
      name: "Admin missing Tooling connection attention FLS is rejected",
      mutate(value) {
        return {
          ...value,
          adminContent: removeMetadataBlock(
            value.adminContent,
            "fieldPermissions",
            "field",
            TOOLING_CONNECTION_ATTENTION_FIELD
          )
        };
      },
      expectedFinding: `${ADMIN_PERMISSION_SET_PATH} must grant ${TOOLING_CONNECTION_ATTENTION_FIELD}`
    },
    {
      name: "Finance editable Tooling connection attention is rejected",
      mutate(value) {
        return {
          ...value,
          financeContent: replaceMetadataBlockTagValue(
            value.financeContent,
            "fieldPermissions",
            "field",
            TOOLING_CONNECTION_ATTENTION_FIELD,
            "editable",
            "true"
          )
        };
      },
      expectedFinding: `${FINANCE_PERMISSION_SET_PATH} must grant ${TOOLING_CONNECTION_ATTENTION_FIELD}`
    },
    {
      name: "Finance derived uplift edit is rejected",
      mutate(value) {
        return {
          ...value,
          financeContent: replaceMetadataBlockTagValue(
            value.financeContent,
            "fieldPermissions",
            "field",
            "Security_Asset__c.UpliftAmount__c",
            "editable",
            "true"
          )
        };
      },
      expectedFinding: "derived field"
    },
    {
      name: "Finance Config object access is rejected",
      mutate(value) {
        return {
          ...value,
          financeContent: value.financeContent.replace(
            "</PermissionSet>",
            `<objectPermissions><allowCreate>false</allowCreate><allowDelete>false</allowDelete><allowEdit>false</allowEdit><allowRead>true</allowRead><modifyAllRecords>false</modifyAllRecords><object>${CONFIG_OBJECT_API_NAME}</object></objectPermissions></PermissionSet>`
          )
        };
      },
      expectedFinding: `must not grant any object access to ${CONFIG_OBJECT_API_NAME}`
    },
    {
      name: "Admin missing settings permission is rejected",
      mutate(value) {
        return {
          ...value,
          adminContent: removeMetadataBlock(
            value.adminContent,
            "customPermissions",
            "name",
            "Security_Observatory_Manage_Settings"
          )
        };
      },
      expectedFinding: "custom permissions must be exactly"
    },
    {
      name: "Admin missing scan Apex entry point is rejected",
      mutate(value) {
        return {
          ...value,
          adminContent: removeMetadataBlock(
            value.adminContent,
            "classAccesses",
            "apexClass",
            "SecurityScanService"
          )
        };
      },
      expectedFinding: "Apex class access must be exactly"
    },
    {
      name: "Admin missing application visibility is rejected",
      mutate(value) {
        return {
          ...value,
          adminContent: removeMetadataBlock(
            value.adminContent,
            "applicationVisibilities",
            "application",
            DASHBOARD_TAB
          )
        };
      },
      expectedFinding: "application visibility must be exactly"
    },
    {
      name: "Admin missing Settings Custom Metadata access is rejected",
      mutate(value) {
        return {
          ...value,
          adminContent: removeMetadataBlock(
            value.adminContent,
            "customMetadataTypeAccesses",
            "name",
            "Security_Observatory_Setting__mdt"
          )
        };
      },
      expectedFinding: "Custom Metadata access must be exactly"
    },
    {
      name: "Admin missing SBS mapping Custom Metadata access is rejected",
      mutate(value) {
        return {
          ...value,
          adminContent: removeMetadataBlock(
            value.adminContent,
            "customMetadataTypeAccesses",
            "name",
            "SBS_Control_Mapping__mdt"
          )
        };
      },
      expectedFinding: "Custom Metadata access must be exactly"
    },
    {
      name: "Viewer Settings Custom Metadata access is rejected",
      mutate(value) {
        return {
          ...value,
          viewerContent: value.viewerContent.replace(
            "</PermissionSet>",
            "<customMetadataTypeAccesses><enabled>true</enabled><name>Security_Observatory_Setting__mdt</name></customMetadataTypeAccesses></PermissionSet>"
          )
        };
      },
      expectedFinding: "must not grant Security_Observatory_Setting__mdt access"
    },
    {
      name: "Finance Settings Custom Metadata access is rejected",
      mutate(value) {
        return {
          ...value,
          financeContent: value.financeContent.replace(
            "</PermissionSet>",
            "<customMetadataTypeAccesses><enabled>true</enabled><name>Security_Observatory_Setting__mdt</name></customMetadataTypeAccesses></PermissionSet>"
          )
        };
      },
      expectedFinding: "must not grant Security_Observatory_Setting__mdt access"
    },
    ...runtimeConfigContract.nonRequiredFields.map((fieldName) => ({
      name: `Admin missing ${fieldName} FLS is rejected`,
      mutate(value) {
        return {
          ...value,
          adminContent: removeMetadataBlock(
            value.adminContent,
            "fieldPermissions",
            "field",
            fieldName
          )
        };
      },
      expectedFinding:
        "must grant readable=true and editable=true for non-required runtime Settings field"
    })),
    ...runtimeConfigContract.requiredFields.map((fieldName) => ({
      name: `Admin explicit ${fieldName} required-field FLS is rejected`,
      mutate(value) {
        return {
          ...value,
          adminContent: value.adminContent.replace(
            "</PermissionSet>",
            `<fieldPermissions><editable>true</editable><field>${fieldName}</field><readable>true</readable></fieldPermissions></PermissionSet>`
          )
        };
      },
      expectedFinding:
        "must not grant explicit fieldPermissions for required runtime Settings field"
    })),
    {
      name: "Viewer Config field access is rejected",
      mutate(value) {
        return {
          ...value,
          viewerContent: value.viewerContent.replace(
            "</PermissionSet>",
            `<fieldPermissions><editable>false</editable><field>${CONFIG_OBJECT_API_NAME}.Active__c</field><readable>true</readable></fieldPermissions></PermissionSet>`
          )
        };
      },
      expectedFinding: `must not grant field permissions for ${CONFIG_OBJECT_API_NAME}`
    },
    {
      name: "Finance Config field access is rejected",
      mutate(value) {
        return {
          ...value,
          financeContent: value.financeContent.replace(
            "</PermissionSet>",
            `<fieldPermissions><editable>false</editable><field>${CONFIG_OBJECT_API_NAME}.Active__c</field><readable>true</readable></fieldPermissions></PermissionSet>`
          )
        };
      },
      expectedFinding: `must not grant field permissions for ${CONFIG_OBJECT_API_NAME}`
    },
    {
      name: "Admin runtime Settings Apex coverage drift is rejected",
      mutate(value) {
        return {
          ...value,
          controllerTestContent: value.controllerTestContent.replace(
            "saveAdminConfigurationAllowsStandaloneAdminAndReturnsRuntimeSettings",
            "removedStandaloneAdminRuntimeSettingsCoverage"
          )
        };
      },
      expectedFinding:
        "must preserve the standalone Admin runtime Settings save test"
    },
    {
      name: "Admin missing consolidated commercial access is rejected",
      mutate(value) {
        return {
          ...value,
          adminContent: removeMetadataBlock(
            value.adminContent,
            "fieldPermissions",
            "field",
            "Security_Asset__c.BusinessDescription__c"
          )
        };
      },
      expectedFinding: "required operational field"
    },
    {
      name: "Admin missing finding-review object edit is rejected",
      mutate(value) {
        return {
          ...value,
          adminContent: replaceMetadataBlockTagValue(
            value.adminContent,
            "objectPermissions",
            "object",
            "Security_Finding__c",
            "allowEdit",
            "false"
          )
        };
      },
      expectedFinding:
        "must grant create/read/edit and deny delete/Modify All on Security_Finding__c"
    },
    {
      name: "hard-coded persona profile selection is rejected",
      mutate(value) {
        return {
          ...value,
          testAccessContent: value.testAccessContent.replace(
            "UserType = 'Standard'",
            "Name = 'Standard User'"
          )
        };
      },
      expectedFinding:
        "must select one deterministic active Salesforce/UserType Standard profile"
    },
    {
      name: "retired permission set test dependency is rejected",
      mutate(value) {
        return {
          ...value,
          testAccessContent: `${value.testAccessContent}\n// 'Security_Observatory_Operator'\n`
        };
      },
      expectedFinding:
        "must not reference retired permission set Security_Observatory_Operator"
    },
    {
      name: "Viewer principal access is rejected",
      mutate(value) {
        return {
          ...value,
          viewerContent: value.viewerContent.replace(
            "</PermissionSet>",
            `<externalCredentialPrincipalAccesses><enabled>true</enabled><externalCredentialPrincipal>${PRINCIPAL_REFERENCE}</externalCredentialPrincipal></externalCredentialPrincipalAccesses></PermissionSet>`
          )
        };
      },
      expectedFinding: "must not grant External Credential principal access"
    },
    {
      name: "Finance principal access is rejected",
      mutate(value) {
        return {
          ...value,
          financeContent: value.financeContent.replace(
            "</PermissionSet>",
            `<externalCredentialPrincipalAccesses><enabled>true</enabled><externalCredentialPrincipal>${PRINCIPAL_REFERENCE}</externalCredentialPrincipal></externalCredentialPrincipalAccesses></PermissionSet>`
          )
        };
      },
      expectedFinding: "must not grant External Credential principal access"
    },
    {
      name: "Finance excess Apex access is rejected",
      mutate(value) {
        return {
          ...value,
          financeContent: value.financeContent.replace(
            "</PermissionSet>",
            "<classAccesses><apexClass>SecuritySbsUploadController</apexClass><enabled>true</enabled></classAccesses></PermissionSet>"
          )
        };
      },
      expectedFinding: "Apex class access must be exactly"
    },
    {
      name: "Finance oversized description is rejected",
      mutate(value) {
        return {
          ...value,
          financeContent: value.financeContent.replace(
            "</description>",
            `${"x".repeat(256)}</description>`
          )
        };
      },
      expectedFinding: "description must be from 1 to 255 characters"
    }
  ];
  const failures = [];

  for (const regressionCase of cases) {
    const findings = [];
    const fixture = regressionCase.mutate(baseline);
    checkPersonaTriplet(fixture, findings);
    checkTestPersonaFactories(fixture.testAccessContent, findings);
    checkSettingsPersonaRuntimeTests(fixture.controllerTestContent, findings);
    checkFindingReviewPersonaRuntimeTests(
      fixture.controllerTestContent,
      findings
    );
    checkRetainedEvidenceSharingFixture(fixture, findings);
    const passed =
      regressionCase.expectedFinding === null
        ? findings.length === 0
        : findings.some((finding) =>
            finding.includes(regressionCase.expectedFinding)
          );
    if (!passed) {
      failures.push(
        `${regressionCase.name}: expected ${regressionCase.expectedFinding ?? "no finding"}; received ${findings.join(" | ") || "no finding"}.`
      );
    }
  }

  if (failures.length > 0) {
    console.error("Persona access regression coverage failed.");
    for (const failure of failures) {
      console.error(`- ${failure}`);
    }
    process.exitCode = 1;
    return;
  }

  console.log("Persona access regression coverage passed.");
  console.log(`Assertions: ${cases.length}`);
  console.log(
    "Covered: exact Apex/custom-permission/app floors, deterministic active non-admin Salesforce-profile selection, retired permission-set test-reference rejection, Admin Settings/SBS Custom Metadata access, Config create/read/edit object CRUD with delete denied, required Config fieldPermissions exclusion, non-required Config FLS, Tooling readiness/attention state persona FLS, Admin finding-review CRUD/FLS and exact self-callout principal access, Viewer/Finance Settings Custom Metadata, Config object/field and principal-access exclusion, Finance commercial-only edit boundary and derived-field read-only posture, Admin-only runtime Settings Apex coverage, retained-evidence ReadWrite roots, ControlledByParent children, master-detail relationships, external-sharing non-widening and root View All/Modify All exclusion."
  );
}

function removeMetadataBlock(content, blockTag, keyTag, keyValue) {
  const pattern = new RegExp(
    `<${blockTag}\\b[^>]*>([\\s\\S]*?)<\\/${blockTag}>`,
    "gu"
  );
  const matches = [...content.matchAll(pattern)].filter(
    (match) => extractTagValue(match[1], keyTag) === keyValue
  );
  if (matches.length !== 1) {
    throw new Error(
      `${blockTag} fixture block for ${keyValue} must exist exactly once.`
    );
  }
  return content.replace(matches[0][0], "");
}

function replaceMetadataBlockTagValue(
  content,
  blockTag,
  keyTag,
  keyValue,
  valueTag,
  replacementValue
) {
  const pattern = new RegExp(
    `<${blockTag}\\b[^>]*>([\\s\\S]*?)<\\/${blockTag}>`,
    "gu"
  );
  const matches = [...content.matchAll(pattern)].filter(
    (match) => extractTagValue(match[1], keyTag) === keyValue
  );
  if (matches.length !== 1) {
    throw new Error(
      `${blockTag} fixture block for ${keyValue} must exist exactly once.`
    );
  }
  const current = matches[0][0];
  const replacement = current.replace(
    new RegExp(`<${valueTag}\\b[^>]*>[\\s\\S]*?<\\/${valueTag}>`, "u"),
    `<${valueTag}>${replacementValue}</${valueTag}>`
  );
  return content.replace(current, replacement);
}

function replaceSingleTagValue(content, tagName, replacementValue) {
  const pattern = new RegExp(
    `<${tagName}\\b[^>]*>[\\s\\S]*?<\\/${tagName}>`,
    "gu"
  );
  const matches = [...content.matchAll(pattern)];
  if (matches.length !== 1) {
    throw new Error(
      `${tagName} fixture tag must exist exactly once; found ${matches.length}.`
    );
  }
  return content.replace(
    matches[0][0],
    `<${tagName}>${replacementValue}</${tagName}>`
  );
}

function runPackageBoundaryRegressionChecks(projectConfigurationOnly = false) {
  const repoRoot = process.cwd();
  const projectConfig = JSON.parse(readRepoFile(repoRoot, PROJECT_CONFIG_PATH));
  const namedCredentialContent = readRepoFile(repoRoot, NAMED_CREDENTIAL_PATH);
  const externalCredentialContent = readRepoFile(
    repoRoot,
    EXTERNAL_CREDENTIAL_PATH
  );
  const authProviderContent = readRepoFile(repoRoot, AUTH_PROVIDER_PATH);
  const adminPermissionSetContent = readRepoFile(
    repoRoot,
    ADMIN_PERMISSION_SET_PATH
  );
  const dashboardPersonaContents = [
    [
      FINANCE_PERMISSION_SET_PATH,
      readRepoFile(repoRoot, FINANCE_PERMISSION_SET_PATH)
    ],
    [
      VIEWER_PERMISSION_SET_PATH,
      readRepoFile(repoRoot, VIEWER_PERMISSION_SET_PATH)
    ]
  ];
  const manifestContent = readRepoFile(repoRoot, CORE_MANIFEST_PATH);
  const syntheticSalesforceUrl = "https://" + "tenant.my." + "salesforce.com";
  const syntheticEndpointUrl = "https://" + "endpoint.example.test";
  const syntheticCertificate = [
    "-----BEGIN CERTIFICATE-----",
    "U1lOVEhFVElDQk9EWQ==",
    "-----END CERTIFICATE-----"
  ].join("");
  const syntheticPrivateKey = [
    "-----BEGIN PRIVATE KEY-----",
    "U1lOVEhFVElDS0VZ",
    "-----END PRIVATE KEY-----"
  ].join("");
  const sensitiveParameterCases = [
    "ConsumerKey",
    "ConsumerSecret",
    "AccessToken",
    "RefreshToken",
    "SessionId"
  ].map((parameterName) => ({
    name: `${parameterName} External Credential parameter`,
    run(findings) {
      const mutated = insertBeforeClosingTag(
        externalCredentialContent,
        "ExternalCredential",
        `<externalCredentialParameters><parameterGroup>DefaultGroup</parameterGroup><parameterName>${parameterName}</parameterName><parameterType>AuthParameter</parameterType><parameterValue>synthetic-value</parameterValue></externalCredentialParameters>`
      );
      checkExternalCredentialMetadata(
        mutated,
        EXTERNAL_CREDENTIAL_PATH,
        findings
      );
      checkSensitiveContent(mutated, EXTERNAL_CREDENTIAL_PATH, findings);
    },
    expectedFindings: [
      "forbidden target-specific External Credential parameter"
    ]
  }));
  const authProviderSensitiveCases = [
    {
      name: "Consumer Key",
      tagName: "consumerKey",
      value: "synthetic-consumer-key",
      expectedFinding: "secret- or authentication-bearing XML value"
    },
    {
      name: "Consumer Secret",
      tagName: "consumerSecret",
      value: "synthetic-consumer-secret",
      expectedFinding: "secret- or authentication-bearing XML value"
    },
    {
      name: "endpoint URL",
      tagName: "endpoint",
      value: syntheticEndpointUrl,
      expectedFinding: "HTTP(S) endpoint or callback URL"
    },
    {
      name: "callback URL",
      tagName: "callbackUrl",
      value: `${syntheticEndpointUrl}/callback`,
      expectedFinding: "HTTP(S) endpoint or callback URL"
    },
    {
      name: "access token",
      tagName: "accessToken",
      value: "synthetic-access-token",
      expectedFinding: "secret- or authentication-bearing XML value"
    },
    {
      name: "session",
      tagName: "sessionId",
      value: "synthetic-session-value",
      expectedFinding: "secret- or authentication-bearing XML value"
    },
    {
      name: "certificate body",
      tagName: "certificateBody",
      value: syntheticCertificate,
      expectedFinding: "certificate/private-key body"
    },
    {
      name: "private key",
      tagName: "privateKey",
      value: syntheticPrivateKey,
      expectedFinding: "certificate/private-key body"
    }
  ].map(({ name, tagName, value, expectedFinding }) => ({
    name: `Auth Provider ${name}`,
    run(findings) {
      const mutated = insertBeforeClosingTag(
        authProviderContent,
        "AuthProvider",
        `<${tagName}>${value}</${tagName}>`
      );
      checkAuthProviderMetadata(mutated, AUTH_PROVIDER_PATH, findings);
      checkSensitiveContent(mutated, AUTH_PROVIDER_PATH, findings);
    },
    expectedFindings: [expectedFinding]
  }));
  const personaPrincipalAccessCases = dashboardPersonaContents.map(
    ([filePath, content]) => ({
      name: `${path.posix.basename(filePath)} principal access`,
      run(findings) {
        checkNonAdminPersonaPrincipalAccess(
          insertBeforeClosingTag(
            content,
            "PermissionSet",
            `<externalCredentialPrincipalAccesses><enabled>true</enabled><externalCredentialPrincipal>${PRINCIPAL_REFERENCE}</externalCredentialPrincipal></externalCredentialPrincipalAccesses>`
          ),
          filePath,
          findings
        );
      },
      expectedFindings: ["must not grant External Credential principal access"]
    })
  );
  const projectConfigurationCases = [
    {
      name: "canonical managed project binding and source-directory allowlist",
      run(findings) {
        checkProjectConfiguration(repoRoot, projectConfig, findings);
      },
      expectedFindings: []
    },
    {
      name: "managed namespace drift",
      run(findings) {
        checkProjectConfiguration(
          repoRoot,
          { ...projectConfig, namespace: "" },
          findings
        );
      },
      expectedFindings: ["namespace must remain fortmilo"]
    },
    {
      name: "packaged directory unpackagedMetadata omitted",
      run(findings) {
        const configWithoutUnpackagedMetadata = structuredClone(projectConfig);
        delete configWithoutUnpackagedMetadata.packageDirectories.find(
          (entry) => entry.path === CORE_SOURCE_ROOT
        ).unpackagedMetadata;
        checkProjectConfiguration(
          repoRoot,
          configWithoutUnpackagedMetadata,
          findings
        );
      },
      expectedFindings: [
        `${PROJECT_CONFIG_PATH} packaged directory unpackagedMetadata is missing.`
      ]
    },
    {
      name: "packaged directory unpackagedMetadata path drift",
      run(findings) {
        checkProjectConfiguration(
          repoRoot,
          {
            ...projectConfig,
            packageDirectories: projectConfig.packageDirectories.map((entry) =>
              entry.path === CORE_SOURCE_ROOT
                ? {
                    ...entry,
                    unpackagedMetadata: { path: GUARDED_SOURCE_ROOT }
                  }
                : entry
            )
          },
          findings
        );
      },
      expectedFindings: [
        `${PROJECT_CONFIG_PATH} packaged directory unpackagedMetadata path must be "${TEST_SUPPORT_SOURCE_ROOT}"`
      ]
    },
    {
      name: "packaged directory unpackagedMetadata extra setting",
      run(findings) {
        checkProjectConfiguration(
          repoRoot,
          {
            ...projectConfig,
            packageDirectories: projectConfig.packageDirectories.map((entry) =>
              entry.path === CORE_SOURCE_ROOT
                ? {
                    ...entry,
                    unpackagedMetadata: {
                      path: TEST_SUPPORT_SOURCE_ROOT,
                      extra: true
                    }
                  }
                : entry
            )
          },
          findings
        );
      },
      expectedFindings: [
        `${PROJECT_CONFIG_PATH} packaged directory unpackagedMetadata must contain only path`
      ]
    },
    {
      name: "test-support source directory omitted",
      run(findings) {
        checkProjectConfiguration(
          repoRoot,
          {
            ...projectConfig,
            packageDirectories: projectConfig.packageDirectories.filter(
              (entry) => entry.path !== TEST_SUPPORT_SOURCE_ROOT
            )
          },
          findings
        );
      },
      expectedFindings: ["must define exactly three source directories"]
    },
    {
      name: "production managed package binding drift",
      run(findings) {
        checkProjectConfiguration(
          repoRoot,
          {
            ...projectConfig,
            packageAliases: { [PACKAGE_ALIAS]: "0HoABABABABABAB" }
          },
          findings
        );
      },
      expectedFindings: [
        `packageAliases.${PACKAGE_ALIAS} must map to registered package ID ${PACKAGE_ID}`
      ]
    },
    {
      name: "packaged directory package binding drift",
      run(findings) {
        checkProjectConfiguration(
          repoRoot,
          {
            ...projectConfig,
            packageDirectories: projectConfig.packageDirectories.map((entry) =>
              entry.path === CORE_SOURCE_ROOT
                ? { ...entry, package: "Other Package" }
                : entry
            )
          },
          findings
        );
      },
      expectedFindings: [
        `${PROJECT_CONFIG_PATH} packaged directory package must be "${PACKAGE_ALIAS}"`
      ]
    }
  ];
  const cases = [
    ...projectConfigurationCases,
    {
      name: "canonical managed credential boundary",
      run(findings) {
        checkNamedCredentialMetadata(
          namedCredentialContent,
          NAMED_CREDENTIAL_PATH,
          findings
        );
        checkExternalCredentialMetadata(
          externalCredentialContent,
          EXTERNAL_CREDENTIAL_PATH,
          findings
        );
        checkAuthProviderMetadata(
          authProviderContent,
          AUTH_PROVIDER_PATH,
          findings
        );
        checkAdminPrincipalAccess(
          adminPermissionSetContent,
          ADMIN_PERMISSION_SET_PATH,
          findings
        );
        for (const [filePath, content] of dashboardPersonaContents) {
          checkNonAdminPersonaPrincipalAccess(content, filePath, findings);
        }
        checkManifestContent(manifestContent, CORE_MANIFEST_PATH, findings);
        checkCoreMetadataBoundary(
          [NAMED_CREDENTIAL_PATH, EXTERNAL_CREDENTIAL_PATH],
          findings
        );
      },
      expectedFindings: []
    },
    {
      name: "canonical reviewed bootstrap metadata duplicates",
      run(findings) {
        checkBoundaryComponentUniqueness(
          [
            NAMED_CREDENTIAL_PATH,
            EXTERNAL_CREDENTIAL_PATH,
            AUTH_PROVIDER_PATH,
            ECA_SOURCE_PATH,
            BOOTSTRAP_ECA_SOURCE_PATH,
            ADMIN_PERMISSION_SET_PATH
          ],
          findings
        );
        checkExactBootstrapMetadataTree(
          REVIEWED_BOOTSTRAP_METADATA_PATHS,
          findings
        );
      },
      expectedFindings: []
    },
    {
      name: "unreviewed bootstrap metadata duplicate",
      run(findings) {
        checkExactBootstrapMetadataTree(
          [
            ...REVIEWED_BOOTSTRAP_METADATA_PATHS,
            "source-org-bootstrap/force-app/main/default/namedCredentials/Unreviewed.namedCredential-meta.xml"
          ],
          findings
        );
      },
      expectedFindings: [
        "source-org-bootstrap exact reviewed metadata tree must be exactly"
      ]
    },
    {
      name: "custom External Auth Identity Provider added to bootstrap",
      run(findings) {
        checkExactBootstrapMetadataTree(
          [
            ...REVIEWED_BOOTSTRAP_METADATA_PATHS,
            "source-org-bootstrap/force-app/main/default/externalAuthIdentityProviders/Security_Observatory_Self_EAIP.externalAuthIdentityProvider-meta.xml"
          ],
          findings
        );
      },
      expectedFindings: [
        "source-org-bootstrap exact reviewed metadata tree must be exactly"
      ]
    },
    {
      name: "bootstrap ECA duplicate outside its reviewed path",
      run(findings) {
        checkBoundaryComponentUniqueness(
          [
            NAMED_CREDENTIAL_PATH,
            EXTERNAL_CREDENTIAL_PATH,
            AUTH_PROVIDER_PATH,
            ECA_SOURCE_PATH,
            BOOTSTRAP_ECA_SOURCE_PATH,
            "source-org-bootstrap/other/Security_Observatory_Self_Client.eca-meta.xml",
            ADMIN_PERMISSION_SET_PATH
          ],
          findings
        );
      },
      expectedFindings: [
        "Security_Observatory_Self_Client.eca-meta.xml exact repository locations must be exactly"
      ]
    },
    {
      name: "Auth Provider friendly name drift",
      run(findings) {
        checkAuthProviderMetadata(
          authProviderContent.replace(
            `<friendlyName>${AUTH_PROVIDER_NAME}</friendlyName>`,
            "<friendlyName>Different_Auth_Provider</friendlyName>"
          ),
          AUTH_PROVIDER_PATH,
          findings
        );
      },
      expectedFindings: ["friendlyName must be exactly"]
    },
    {
      name: "Auth Provider provider type drift",
      run(findings) {
        checkAuthProviderMetadata(
          authProviderContent.replace(
            "<providerType>Salesforce</providerType>",
            "<providerType>OpenIdConnect</providerType>"
          ),
          AUTH_PROVIDER_PATH,
          findings
        );
      },
      expectedFindings: ["providerType must be exactly"]
    },
    ...authProviderSensitiveCases,
    {
      name: "Named Credential placeholder drift",
      run(findings) {
        checkNamedCredentialMetadata(
          namedCredentialContent.replace(
            APPROVED_NAMED_CREDENTIAL_URL,
            syntheticEndpointUrl
          ),
          NAMED_CREDENTIAL_PATH,
          findings
        );
      },
      expectedFindings: ["parameterValue must be exactly"]
    },
    {
      name: "Named Credential Salesforce host",
      run(findings) {
        const mutated = namedCredentialContent.replace(
          APPROVED_NAMED_CREDENTIAL_URL,
          syntheticSalesforceUrl
        );
        checkNamedCredentialMetadata(mutated, NAMED_CREDENTIAL_PATH, findings);
        checkSensitiveContent(mutated, NAMED_CREDENTIAL_PATH, findings);
      },
      expectedFindings: [
        "parameterValue must be exactly",
        "target-org Salesforce URL"
      ]
    },
    {
      name: "Named Credential callouts enabled",
      run(findings) {
        checkNamedCredentialMetadata(
          namedCredentialContent.replace(
            "<calloutStatus>Disabled</calloutStatus>",
            "<calloutStatus>Enabled</calloutStatus>"
          ),
          NAMED_CREDENTIAL_PATH,
          findings
        );
      },
      expectedFindings: ["calloutStatus must be exactly"]
    },
    {
      name: "Named Credential wrong External Credential reference",
      run(findings) {
        checkNamedCredentialMetadata(
          namedCredentialContent.replace(
            `<externalCredential>${EXTERNAL_CREDENTIAL_NAME}</externalCredential>`,
            "<externalCredential>Different_External_Credential</externalCredential>"
          ),
          NAMED_CREDENTIAL_PATH,
          findings
        );
      },
      expectedFindings: ["externalCredential must be exactly"]
    },
    {
      name: "External Credential protocol drift",
      run(findings) {
        checkExternalCredentialMetadata(
          externalCredentialContent.replace(
            "<authenticationProtocol>Oauth</authenticationProtocol>",
            "<authenticationProtocol>Basic</authenticationProtocol>"
          ),
          EXTERNAL_CREDENTIAL_PATH,
          findings
        );
      },
      expectedFindings: ["authenticationProtocol must be exactly"]
    },
    {
      name: "External Credential scope drift",
      run(findings) {
        checkExternalCredentialMetadata(
          externalCredentialContent.replace(
            "<parameterValue>api refresh_token</parameterValue>",
            "<parameterValue>full</parameterValue>"
          ),
          EXTERNAL_CREDENTIAL_PATH,
          findings
        );
      },
      expectedFindings: ["parameterValue must be exactly"]
    },
    {
      name: "External Credential principal drift",
      run(findings) {
        checkExternalCredentialMetadata(
          externalCredentialContent.replaceAll(
            PRINCIPAL_NAME,
            "Different_Principal"
          ),
          EXTERNAL_CREDENTIAL_PATH,
          findings
        );
      },
      expectedFindings: ["externalCredentialParameters must be exactly"]
    },
    {
      name: "External Credential package binding added",
      run(findings) {
        checkExternalCredentialMetadata(
          insertBeforeClosingTag(
            externalCredentialContent,
            "ExternalCredential",
            `<externalCredentialParameters><authProvider>${AUTH_PROVIDER_NAME}</authProvider><parameterGroup>DefaultGroup</parameterGroup><parameterName>AuthProvider</parameterName><parameterType>AuthProvider</parameterType></externalCredentialParameters>`
          ),
          EXTERNAL_CREDENTIAL_PATH,
          findings
        );
      },
      expectedFindings: [
        "must contain exactly 2 externalCredentialParameters",
        "externalCredentialParameters must be exactly",
        "must remain unbound"
      ]
    },
    {
      name: "External Credential endpoint URL",
      run(findings) {
        checkExternalCredentialMetadata(
          insertBeforeClosingTag(
            externalCredentialContent,
            "ExternalCredential",
            `<endpoint>${syntheticEndpointUrl}</endpoint>`
          ),
          EXTERNAL_CREDENTIAL_PATH,
          findings
        );
      },
      expectedFindings: ["must not contain an HTTP(S) endpoint"]
    },
    ...sensitiveParameterCases,
    {
      name: "certificate body",
      run(findings) {
        const mutated = insertBeforeClosingTag(
          externalCredentialContent,
          "ExternalCredential",
          `<certificateBody>${syntheticCertificate}</certificateBody>`
        );
        checkExternalCredentialMetadata(
          mutated,
          EXTERNAL_CREDENTIAL_PATH,
          findings
        );
        checkSensitiveContent(mutated, EXTERNAL_CREDENTIAL_PATH, findings);
      },
      expectedFindings: ["certificate/private-key body"]
    },
    {
      name: "private-key body",
      run(findings) {
        const mutated = insertBeforeClosingTag(
          externalCredentialContent,
          "ExternalCredential",
          `<privateKey>${syntheticPrivateKey}</privateKey>`
        );
        checkExternalCredentialMetadata(
          mutated,
          EXTERNAL_CREDENTIAL_PATH,
          findings
        );
        checkSensitiveContent(mutated, EXTERNAL_CREDENTIAL_PATH, findings);
      },
      expectedFindings: ["certificate/private-key body"]
    },
    {
      name: "Admin principal-access reference drift",
      run(findings) {
        checkAdminPrincipalAccess(
          adminPermissionSetContent.replace(
            PRINCIPAL_REFERENCE,
            "Security_Observatory_Self_EC-Different_Principal"
          ),
          ADMIN_PERMISSION_SET_PATH,
          findings
        );
      },
      expectedFindings: ["must grant only"]
    },
    {
      name: "Admin principal access disabled",
      run(findings) {
        checkAdminPrincipalAccess(
          adminPermissionSetContent.replace(
            /(<externalCredentialPrincipalAccesses>[\s\S]*?<enabled>)true(<\/enabled>)/u,
            "$1false$2"
          ),
          ADMIN_PERMISSION_SET_PATH,
          findings
        );
      },
      expectedFindings: ["must set enabled=true exactly once"]
    },
    {
      name: "Admin principal access missing",
      run(findings) {
        checkAdminPrincipalAccess(
          adminPermissionSetContent.replace(
            /\s*<externalCredentialPrincipalAccesses>[\s\S]*?<\/externalCredentialPrincipalAccesses>/u,
            ""
          ),
          ADMIN_PERMISSION_SET_PATH,
          findings
        );
      },
      expectedFindings: ["must contain exactly one"]
    },
    {
      name: "Admin principal access duplicated",
      run(findings) {
        checkAdminPrincipalAccess(
          insertBeforeClosingTag(
            adminPermissionSetContent,
            "PermissionSet",
            `<externalCredentialPrincipalAccesses><enabled>true</enabled><externalCredentialPrincipal>${PRINCIPAL_REFERENCE}</externalCredentialPrincipal></externalCredentialPrincipalAccesses>`
          ),
          ADMIN_PERMISSION_SET_PATH,
          findings
        );
      },
      expectedFindings: ["must contain exactly one"]
    },
    {
      name: "profile principal-access grant",
      run(findings) {
        checkProfilePrincipalAccessContent(
          `<Profile xmlns="${METADATA_NAMESPACE_URL}"><externalCredentialPrincipalAccesses><enabled>true</enabled><externalCredentialPrincipal>${PRINCIPAL_REFERENCE}</externalCredentialPrincipal></externalCredentialPrincipalAccesses></Profile>`,
          "force-app/main/default/profiles/Synthetic.profile-meta.xml",
          findings
        );
      },
      expectedFindings: [
        "source-managed profiles are outside the approved self-callout boundary"
      ]
    },
    {
      name: "permission-set group includes principal-bearing Admin",
      run(findings) {
        checkPermissionSetGroupPrincipalAccessContent(
          `<PermissionSetGroup xmlns="${METADATA_NAMESPACE_URL}"><label>Synthetic</label><permissionSets>Security_Observatory_Admin</permissionSets><status>Updated</status></PermissionSetGroup>`,
          "force-app/main/default/permissionsetgroups/Synthetic.permissionsetgroup-meta.xml",
          findings
        );
      },
      expectedFindings: ["must remain standalone and manually assigned"]
    },
    ...personaPrincipalAccessCases,
    {
      name: "unapproved additional Named Credential",
      run(findings) {
        checkCoreMetadataBoundary(
          [
            "force-app/main/default/namedCredentials/Unapproved.namedCredential-meta.xml"
          ],
          findings
        );
      },
      expectedFindings: ["Unapproved credential metadata"]
    },
    {
      name: "unapproved additional External Credential",
      run(findings) {
        checkCoreMetadataBoundary(
          [
            "force-app/main/default/externalCredentials/Unapproved.externalCredential-meta.xml"
          ],
          findings
        );
      },
      expectedFindings: ["Unapproved credential metadata"]
    },
    {
      name: "unapproved additional Auth Provider",
      run(findings) {
        checkCoreMetadataBoundary(
          [
            "force-app/main/default/authproviders/Unapproved.authprovider-meta.xml"
          ],
          findings
        );
      },
      expectedFindings: ["Unapproved credential metadata"]
    },
    {
      name: "unapproved packaged custom External Auth Identity Provider",
      run(findings) {
        checkCoreMetadataBoundary(
          [
            "force-app/main/default/externalAuthIdentityProviders/Security_Observatory_Self_EAIP.externalAuthIdentityProvider-meta.xml"
          ],
          findings
        );
      },
      expectedFindings: ["Subscriber-specific OAuth metadata"]
    },
    {
      name: "guarded External Client App returned to core",
      run(findings) {
        checkCoreMetadataBoundary(
          [
            "force-app/main/default/externalClientApps/Security_Observatory_Self_Client.eca-meta.xml"
          ],
          findings
        );
      },
      expectedFindings: ["Subscriber-specific OAuth metadata"]
    },
    {
      name: "OAuth settings returned to core",
      run(findings) {
        checkCoreMetadataBoundary(
          [
            "force-app/main/default/extlClntAppOauthSettings/Security_Observatory_Self_Client.extlClntAppOauthSettings-meta.xml"
          ],
          findings
        );
      },
      expectedFindings: ["Subscriber-specific OAuth metadata"]
    },
    {
      name: "manifest omits packaged Named Credential",
      run(findings) {
        checkManifestContent(
          manifestContent.replace(
            /\s*<types>\s*<members>Security_Observatory_Self<\/members>\s*<name>NamedCredential<\/name>\s*<\/types>/u,
            ""
          ),
          CORE_MANIFEST_PATH,
          findings
        );
      },
      expectedFindings: ["NamedCredential members must be exactly"]
    },
    {
      name: "manifest includes legacy dashboard FlexiPage",
      run(findings) {
        checkManifestContent(
          manifestContent.replace(
            "</Package>",
            `<types><members>${DASHBOARD_TAB}</members><name>FlexiPage</name></types></Package>`
          ),
          CORE_MANIFEST_PATH,
          findings
        );
      },
      expectedFindings: ["must not package legacy dashboard FlexiPage"]
    },
    {
      name: "manifest includes guarded Auth Provider",
      run(findings) {
        checkManifestContent(
          manifestContent.replace(
            "</Package>",
            `<types><members>${AUTH_PROVIDER_NAME}</members><name>AuthProvider</name></types></Package>`
          ),
          CORE_MANIFEST_PATH,
          findings
        );
      },
      expectedFindings: [
        "must not select guarded subscriber OAuth metadata type AuthProvider",
        "must not select guarded subscriber OAuth member Security_Observatory_Self_Auth",
        "AuthProvider members must be exactly"
      ]
    },
    {
      name: "manifest includes guarded External Client App",
      run(findings) {
        checkManifestContent(
          manifestContent.replace(
            "</Package>",
            "<types><members>Security_Observatory_Self_Client</members><name>ExternalClientApplication</name></types></Package>"
          ),
          CORE_MANIFEST_PATH,
          findings
        );
      },
      expectedFindings: [
        "must not select guarded subscriber OAuth metadata type ExternalClientApplication",
        "must not select guarded subscriber OAuth member Security_Observatory_Self_Client"
      ]
    },
    {
      name: "manifest includes guarded OAuth settings",
      run(findings) {
        checkManifestContent(
          manifestContent.replace(
            "</Package>",
            "<types><members>Security_Observatory_Self_Client</members><name>ExtlClntAppOauthSettings</name></types></Package>"
          ),
          CORE_MANIFEST_PATH,
          findings
        );
      },
      expectedFindings: [
        "must not select guarded subscriber OAuth metadata type ExtlClntAppOauthSettings",
        "must not select guarded subscriber OAuth member Security_Observatory_Self_Client"
      ]
    },
    {
      name: "manifest includes custom External Auth Identity Provider",
      run(findings) {
        checkManifestContent(
          manifestContent.replace(
            "</Package>",
            "<types><members>Security_Observatory_Self_EAIP</members><name>ExternalAuthIdentityProvider</name></types></Package>"
          ),
          CORE_MANIFEST_PATH,
          findings
        );
      },
      expectedFindings: [
        "must not select guarded subscriber OAuth metadata type ExternalAuthIdentityProvider"
      ]
    },
    {
      name: "forced staged Global OAuth metadata",
      run(findings) {
        checkStagedGlobalOauthBoundary(
          [
            "source-org-bootstrap/force-app/main/default/extlClntAppGlobalOauthSets/Synthetic.ecaGlblOauth-meta.xml"
          ],
          findings
        );
      },
      expectedFindings: ["must never be staged, including with git add -f"]
    }
  ];
  const failures = [];

  const selectedCases = projectConfigurationOnly
    ? projectConfigurationCases
    : cases;
  for (const regressionCase of selectedCases) {
    const findings = [];
    regressionCase.run(findings);
    const passed =
      regressionCase.expectedFindings.length === 0
        ? findings.length === 0
        : regressionCase.expectedFindings.every((expectedFinding) =>
            findings.some((finding) => finding.includes(expectedFinding))
          );
    if (!passed) {
      failures.push(
        `${regressionCase.name}: expected [${regressionCase.expectedFindings.join(", ") || "no findings"}]; received ${findings.join(" | ") || "no findings"}.`
      );
    }
  }

  if (failures.length > 0) {
    console.error(
      projectConfigurationOnly
        ? "Project configuration regression coverage failed."
        : "Package boundary regression coverage failed."
    );
    for (const failure of failures) {
      console.error(`- ${failure}`);
    }
    process.exitCode = 1;
    return;
  }

  console.log(
    projectConfigurationOnly
      ? "Project configuration regression coverage passed."
      : "Package boundary regression coverage passed."
  );
  console.log(`Assertions: ${selectedCases.length}`);
  console.log(
    projectConfigurationOnly
      ? "Covered: exact managed-package binding, three source directories, and unpackaged/test-support package-version test metadata path."
      : "Covered: exact managed-package binding and source-directory allowlists; managed ownership for the disabled reserved-placeholder Named Credential and unbound OAuth External Credential / named principal; guarded current-lineage Auth Provider and External Client App contract ownership; current fail-closed ECA/OAuth/EAIP production-source exclusion pending separately reviewed allowlist relaxation plus positive regression coverage; exact reviewed bootstrap ECA/OAuth metadata locations with no general bootstrap exclusion; exact Admin-only principal access; manifest ownership; forced-staged Global OAuth rejection; and fail-closed endpoint/callback, consumer key/secret, token, session, certificate and private-key detection."
  );
}

function insertBeforeClosingTag(content, tagName, insertedContent) {
  const closingTag = `</${tagName}>`;
  if (countOccurrences(content, closingTag) !== 1) {
    throw new Error(
      `${tagName} fixture closing tag must exist exactly once before mutation.`
    );
  }
  return content.replace(closingTag, `${insertedContent}${closingTag}`);
}

function runApplicationNavigationRegressionChecks() {
  const validApplication = `
    <CustomApplication>
      <isNavAutoTempTabsDisabled>false</isNavAutoTempTabsDisabled>
      <label>${APPLICATION_LABEL}</label>
      <tabs>${DASHBOARD_TAB}</tabs>
    </CustomApplication>`;
  const validDashboardTab = `
    <CustomTab>
      <lwcComponent>${DASHBOARD_COMPONENT}</lwcComponent>
      <label>${DASHBOARD_TAB_LABEL}</label>
    </CustomTab>`;
  const validDashboardComponent = `
    <LightningComponentBundle>
      <isExposed>true</isExposed>
      <targets>
        <target>lightning__Tab</target>
        <target>lightning__AppPage</target>
      </targets>
    </LightningComponentBundle>`;
  const validPermissionSet = `
    <PermissionSet>
      <tabSettings>
        <tab>${DASHBOARD_TAB}</tab>
        <visibility>Available</visibility>
      </tabSettings>
    </PermissionSet>`;
  const cases = [
    {
      name: "canonical dashboard-only application",
      run(findings) {
        checkApplicationNavigationMetadata(
          validApplication,
          "fixture application",
          findings
        );
      },
      expectedFinding: null
    },
    {
      name: "incorrect application label",
      run(findings) {
        checkApplicationNavigationMetadata(
          validApplication.replace(
            `<label>${APPLICATION_LABEL}</label>`,
            "<label>Overview</label>"
          ),
          "fixture application",
          findings
        );
      },
      expectedFinding: `label must be exactly ${APPLICATION_LABEL}`
    },
    {
      name: "additional permanent application tab",
      run(findings) {
        checkApplicationNavigationMetadata(
          validApplication.replace(
            `<tabs>${DASHBOARD_TAB}</tabs>`,
            `<tabs>${DASHBOARD_TAB}</tabs><tabs>Another_Tab</tabs>`
          ),
          "fixture application",
          findings
        );
      },
      expectedFinding: "tabs must be exactly"
    },
    {
      name: "raw storage object in application navigation",
      run(findings) {
        checkApplicationNavigationMetadata(
          validApplication.replace(
            `<tabs>${DASHBOARD_TAB}</tabs>`,
            `<tabs>Security_Scan__c</tabs><tabs>${DASHBOARD_TAB}</tabs>`
          ),
          "fixture application",
          findings
        );
      },
      expectedFinding: "tabs must be exactly"
    },
    {
      name: "dashboard omitted from application navigation",
      run(findings) {
        checkApplicationNavigationMetadata(
          validApplication.replace(`<tabs>${DASHBOARD_TAB}</tabs>`, ""),
          "fixture application",
          findings
        );
      },
      expectedFinding: "tabs must be exactly"
    },
    {
      name: "temporary outside-app drill-down tabs disabled",
      run(findings) {
        checkApplicationNavigationMetadata(
          validApplication.replace(
            "<isNavAutoTempTabsDisabled>false</isNavAutoTempTabsDisabled>",
            "<isNavAutoTempTabsDisabled>true</isNavAutoTempTabsDisabled>"
          ),
          "fixture application",
          findings
        );
      },
      expectedFinding: "isNavAutoTempTabsDisabled must remain false"
    },
    {
      name: "dashboard custom tab targets its LWC directly",
      run(findings) {
        checkDashboardTabMetadata(
          validDashboardTab,
          "fixture custom tab",
          findings
        );
      },
      expectedFinding: null
    },
    {
      name: "duplicate Security Observatory custom-tab label",
      run(findings) {
        checkDashboardTabMetadata(
          validDashboardTab.replace(
            `<label>${DASHBOARD_TAB_LABEL}</label>`,
            `<label>${APPLICATION_LABEL}</label>`
          ),
          "fixture custom tab",
          findings
        );
      },
      expectedFinding: `label must be exactly ${DASHBOARD_TAB_LABEL}`
    },
    {
      name: "missing Dashboard custom-tab label",
      run(findings) {
        checkDashboardTabMetadata(
          validDashboardTab.replace(
            `<label>${DASHBOARD_TAB_LABEL}</label>`,
            ""
          ),
          "fixture custom tab",
          findings
        );
      },
      expectedFinding: `label must be exactly ${DASHBOARD_TAB_LABEL}`
    },
    {
      name: "dashboard custom tab targets another LWC",
      run(findings) {
        checkDashboardTabMetadata(
          validDashboardTab.replace(
            `<lwcComponent>${DASHBOARD_COMPONENT}</lwcComponent>`,
            "<lwcComponent>anotherComponent</lwcComponent>"
          ),
          "fixture custom tab",
          findings
        );
      },
      expectedFinding: "must reference exactly one LWC component"
    },
    {
      name: "dashboard custom tab retains legacy FlexiPage",
      run(findings) {
        checkDashboardTabMetadata(
          validDashboardTab.replace(
            `<lwcComponent>${DASHBOARD_COMPONENT}</lwcComponent>`,
            `<flexiPage>${DASHBOARD_TAB}</flexiPage>`
          ),
          "fixture custom tab",
          findings
        );
      },
      expectedFinding: "must not reference a FlexiPage"
    },
    {
      name: "dashboard component exposes the direct-tab target",
      run(findings) {
        checkDashboardComponentMetadata(
          validDashboardComponent,
          "fixture dashboard component",
          findings
        );
      },
      expectedFinding: null
    },
    {
      name: "dashboard component omits the direct-tab target",
      run(findings) {
        checkDashboardComponentMetadata(
          validDashboardComponent.replace(
            "<target>lightning__Tab</target>",
            ""
          ),
          "fixture dashboard component",
          findings
        );
      },
      expectedFinding: "must expose lightning__Tab exactly once"
    }
  ];
  for (const [permissionSetPath, expectedVisibility] of [
    [ADMIN_PERMISSION_SET_PATH, "Visible"],
    [VIEWER_PERMISSION_SET_PATH, "Available"],
    [FINANCE_PERMISSION_SET_PATH, "Available"]
  ]) {
    for (const visibility of [
      "Visible",
      "Available",
      "None",
      "DefaultOn",
      "DefaultOff"
    ]) {
      cases.push({
        name: `${permissionSetPath} dashboard tab ${visibility}`,
        run(findings) {
          checkDashboardTabPermission(
            validPermissionSet.replace(
              "<visibility>Available</visibility>",
              `<visibility>${visibility}</visibility>`
            ),
            permissionSetPath,
            findings
          );
        },
        expectedFinding:
          visibility === expectedVisibility
            ? null
            : `tab visibility ${expectedVisibility} exactly once`
      });
    }
    const validPersonaPermissionSet = validPermissionSet.replace(
      "<visibility>Available</visibility>",
      `<visibility>${expectedVisibility}</visibility>`
    );
    for (const [name, content] of [
      ["missing", "<PermissionSet></PermissionSet>"],
      [
        "duplicate",
        validPersonaPermissionSet.replace(
          "</PermissionSet>",
          `<tabSettings><tab>${DASHBOARD_TAB}</tab><visibility>${expectedVisibility}</visibility></tabSettings></PermissionSet>`
        )
      ]
    ]) {
      cases.push({
        name: `${permissionSetPath} dashboard tab ${name}`,
        run(findings) {
          checkDashboardTabPermission(content, permissionSetPath, findings);
        },
        expectedFinding: `tab visibility ${expectedVisibility} exactly once`
      });
    }
  }
  const failures = [];
  checkApplicationNavigationContract(process.cwd(), failures);

  for (const regressionCase of cases) {
    const findings = [];
    regressionCase.run(findings);
    const passed =
      regressionCase.expectedFinding === null
        ? findings.length === 0
        : findings.some((finding) =>
            finding.includes(regressionCase.expectedFinding)
          );
    if (!passed) {
      failures.push(
        `${regressionCase.name}: expected ${regressionCase.expectedFinding ?? "no finding"}; received ${findings.join(" | ") || "no finding"}.`
      );
    }
  }

  if (failures.length > 0) {
    console.error("Application navigation regression coverage failed.");
    for (const failure of failures) {
      console.error(`- ${failure}`);
    }
    process.exitCode = 1;
    return;
  }

  console.log("Application navigation regression coverage passed.");
  console.log(`Assertions: ${cases.length}`);
  console.log(
    "Covered: current repository navigation contract, exact app/tab labels, dashboard-only permanent navigation, raw storage-tab exclusion, direct dashboard LWC-tab binding and target exposure, legacy FlexiPage rejection, Admin Visible and Viewer/Finance Available tab settings, missing/duplicate tab rejection and safe temporary drill-down posture."
  );
}

function runPackageIdRegressionChecks() {
  const cases = [
    {
      name: "genuine package ID with a repeated-character run",
      packageId: PACKAGE_ID,
      expected: true
    },
    {
      name: "18-character package ID with an invalid checksum",
      packageId: "0HoWs000000CqyvKAB",
      expected: false
    },
    {
      name: "obvious low-entropy repetitive placeholder",
      packageId: "0HoABABABABABAB",
      expected: false
    }
  ];
  const failures = [];

  for (const regressionCase of cases) {
    const actual = isValidPackageAliasId(regressionCase.packageId);
    if (actual !== regressionCase.expected) {
      failures.push(
        `${regressionCase.name}: expected ${regressionCase.expected ? "accepted" : "rejected"}, received ${actual ? "accepted" : "rejected"}.`
      );
    }
  }

  if (failures.length > 0) {
    console.error("Package ID validation regression coverage failed.");
    for (const failure of failures) {
      console.error(`- ${failure}`);
    }
    process.exitCode = 1;
    return;
  }

  console.log("Package ID validation regression coverage passed.");
  console.log(`Assertions: ${cases.length}`);
  console.log(
    "Covered: genuine repeated-character package ID acceptance, invalid 18-character checksum rejection, and low-entropy repetitive placeholder rejection."
  );
}

function checkForceIgnoreMatcherContract(findings) {
  const requiredFieldPath = REQUIRED_PACKAGED_SECURITY_SCAN_FIELDS[0].path;
  const cases = [
    {
      label: "package-root exclusion",
      content: "force-app/**\n",
      expected: true
    },
    {
      label: "nested field-directory exclusion",
      content: "**/objects/**/fields/**\n",
      expected: true
    },
    {
      label: "exact field exclusion",
      content: `${requiredFieldPath}\n`,
      expected: true
    },
    {
      label: "case-insensitive field exclusion",
      content: `${requiredFieldPath.toLowerCase()}\n`,
      expected: true
    },
    {
      label: "character-class field exclusion",
      content: `${requiredFieldPath.replace(".field-meta", ".[f]ield-meta")}\n`,
      expected: true
    },
    {
      label: "blocked-parent reinclusion remains ignored",
      content: `force-app/**\n!${requiredFieldPath}\n`,
      expected: true
    },
    {
      label: "exact exclusion can be re-included",
      content: `${requiredFieldPath}\n!${requiredFieldPath}\n`,
      expected: false
    },
    {
      label: "unrelated Jest exclusion",
      content: "**/__tests__/**\n",
      expected: false
    }
  ];

  for (const matcherCase of cases) {
    const actual = isForceIgnored(requiredFieldPath, matcherCase.content);
    if (actual !== matcherCase.expected) {
      findings.push(
        `${FORCE_IGNORE_PATH} matcher regression failed for ${matcherCase.label}; expected ignored=${matcherCase.expected}, found ${actual}.`
      );
    }
  }
}

function isForceIgnored(filePath, forceIgnoreContent) {
  return ignore()
    .add(forceIgnoreContent.replace(/^\uFEFF/u, ""))
    .ignores(filePath.replaceAll("\\", "/"));
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
}

function isMetadataOrDataFile(filePath) {
  return /(?:-meta\.xml|\.xml|\.resource|\.json|\.csv)$/iu.test(filePath);
}

function listFiles(repoRoot, relativeRoot) {
  const absoluteRoot = path.resolve(repoRoot, relativeRoot);
  const rootStat = statSync(absoluteRoot, { throwIfNoEntry: false });
  if (!rootStat?.isDirectory()) {
    return [];
  }

  const files = [];
  walkDirectory(repoRoot, absoluteRoot, files);
  return files.sort((left, right) => left.localeCompare(right));
}

function listRepositoryFiles(repoRoot, findings) {
  try {
    return execFileSync(
      "git",
      ["ls-files", "--cached", "--others", "--exclude-standard", "-z"],
      {
        cwd: repoRoot,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true
      }
    )
      .split("\0")
      .filter(Boolean)
      .map((filePath) => filePath.replaceAll("\\", "/"))
      .filter((filePath) =>
        statSync(path.resolve(repoRoot, filePath), {
          throwIfNoEntry: false
        })?.isFile()
      );
  } catch (error) {
    throw new Error(
      describeGitEnumerationFailure(
        error,
        "tracked and nonignored repository files"
      )
    );
  }
}

function listStagedRepositoryFiles(repoRoot, findings) {
  try {
    return execFileSync(
      "git",
      ["diff", "--cached", "--name-only", "-z"],
      {
        cwd: repoRoot,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true
      }
    )
      .split("\0")
      .filter(Boolean)
      .map((filePath) => filePath.replaceAll("\\", "/"));
  } catch (error) {
    throw new Error(
      describeGitEnumerationFailure(error, "staged repository files")
    );
  }
}

function describeGitEnumerationFailure(error, subject) {
  const stderr =
    typeof error?.stderr === "string" && error.stderr.trim()
      ? error.stderr.trim()
      : "";
  if (/dubious ownership|safe\.directory/iu.test(stderr)) {
    return `Git repository ownership check failed while enumerating ${subject}. Correct repository ownership or configure Git safe.directory outside this validator; the protection was not bypassed.`;
  }
  const message =
    stderr || (error instanceof Error ? error.message : String(error));
  return `Unable to enumerate ${subject}: ${message}.`;
}

function walkDirectory(repoRoot, directoryPath, files) {
  for (const entry of readdirSync(directoryPath, { withFileTypes: true })) {
    const fullPath = path.join(directoryPath, entry.name);
    if (entry.isDirectory()) {
      walkDirectory(repoRoot, fullPath, files);
    } else if (entry.isFile()) {
      files.push(toDisplayPath(repoRoot, fullPath));
    }
  }
}

function readRequiredFile(repoRoot, relativePath, findings) {
  try {
    return readRepoFile(repoRoot, relativePath);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    findings.push(
      `Required file ${relativePath} is missing or unreadable: ${message}.`
    );
    return null;
  }
}

function readRepoFile(repoRoot, relativePath) {
  return readFileSync(path.resolve(repoRoot, relativePath), "utf8");
}

function readTextFile(repoRoot, relativePath) {
  const buffer = readFileSync(path.resolve(repoRoot, relativePath));
  return buffer.includes(0) ? null : buffer.toString("utf8");
}

function toDisplayPath(repoRoot, filePath) {
  return path.relative(repoRoot, filePath).split(path.sep).join("/");
}

try {
  main();
} catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  console.error(`Managed package boundary check failed to run: ${message}`);
  process.exitCode = 1;
}
