import { sanitiseIpPayload } from "c/socDashboardExportUtils";
import { LightningElement, wire } from "lwc";
import { refreshApex } from "@salesforce/apex";
import getScanObservation from "@salesforce/apex/SecurityObservatoryController.getScanObservation";
import { ScanRefreshCoordinator } from "./scanRefreshCoordinator";
import { ShowToastEvent } from "lightning/platformShowToastEvent";
import { NavigationMixin } from "lightning/navigation";
import SECURITY_ASSET_OBJECT from "@salesforce/schema/Security_Asset__c";
import PAY_TYPE_FIELD from "@salesforce/schema/Security_Asset__c.PayType__c";
import VENDOR_FIELD from "@salesforce/schema/Security_Asset__c.Vendor__c";
import BUSINESS_OWNER_FIELD from "@salesforce/schema/Security_Asset__c.BusinessOwner__c";
import TECHNICAL_OWNER_FIELD from "@salesforce/schema/Security_Asset__c.TechnicalOwner__c";
import RENEWAL_DATE_FIELD from "@salesforce/schema/Security_Asset__c.RenewalDate__c";
import PURCHASED_LICENCE_COUNT_FIELD from "@salesforce/schema/Security_Asset__c.PurchasedLicenceCount__c";
import ASSIGNED_LICENCE_COUNT_FIELD from "@salesforce/schema/Security_Asset__c.AssignedLicenceCount__c";
import LICENCE_MODEL_FIELD from "@salesforce/schema/Security_Asset__c.LicenceModel__c";
import NOTES_FIELD from "@salesforce/schema/Security_Asset__c.Notes__c";
import PURPOSE_FIELD from "@salesforce/schema/Security_Asset__c.Purpose__c";
import REVIEW_STATUS_FIELD from "@salesforce/schema/Security_Asset__c.ReviewStatus__c";
import LAST_REVIEWED_DATE_FIELD from "@salesforce/schema/Security_Asset__c.LastReviewedDate__c";

import getLatestDashboard from "@salesforce/apex/SecurityObservatoryController.getLatestDashboard";
import getFindingsPage from "@salesforce/apex/SecurityObservatoryController.getFindingsPage";
import getFindingsListPage from "@salesforce/apex/SecurityObservatoryController.getFindingsListPage";
import getAssetSourcesByTypePage from "@salesforce/apex/SecurityObservatoryController.getAssetSourcesByTypePage";
import getOAuthAssetUsagesPage from "@salesforce/apex/SecurityObservatoryController.getOAuthAssetUsagesPage";
import prepareSetupEndpoints from "@salesforce/apex/SecurityObservatoryController.prepareSetupEndpoints";
import getSetupAuthenticationUrl from "@salesforce/apex/SecurityObservatoryController.getSetupAuthenticationUrl";
import verifySetupReadiness from "@salesforce/apex/SecurityObservatoryController.verifySetupReadiness";
import getLatestComparison from "@salesforce/apex/SecurityObservatoryController.getLatestComparison";
import getComparisonScanOptions from "@salesforce/apex/SecurityObservatoryController.getComparisonScanOptions";
import compareScans from "@salesforce/apex/SecurityObservatoryController.compareScans";
import getAdminConfiguration from "@salesforce/apex/SecurityObservatoryController.getAdminConfiguration";
import getRetainedScanHistory from "@salesforce/apex/SecurityObservatoryController.getRetainedScanHistory";
import saveAdminConfiguration from "@salesforce/apex/SecurityObservatoryController.saveAdminConfiguration";
import getScheduledScanStatus from "@salesforce/apex/SecurityObservatoryController.getScheduledScanStatus";
import enableScheduledScans from "@salesforce/apex/SecurityObservatoryController.enableScheduledScans";
import disableScheduledScans from "@salesforce/apex/SecurityObservatoryController.disableScheduledScans";
import getActiveScanRecoveryStatus from "@salesforce/apex/SecurityObservatoryController.getActiveScanRecoveryStatus";
import closeStaleScanLock from "@salesforce/apex/SecurityObservatoryController.closeStaleScanLock";
import getLiveSecurityPosture from "@salesforce/apex/SecurityObservatoryController.getLiveSecurityPosture";
import getAutomatedFreezeAuditRows from "@salesforce/apex/SecurityObservatoryController.getAutomatedFreezeAuditRows";
import getEntitlementComparison from "@salesforce/apex/SecurityObservatoryController.getEntitlementComparison";
import getMetricDetailsPage from "@salesforce/apex/SecurityObservatoryController.getMetricDetailsPage";
import getAssetsForDashboard from "@salesforce/apex/SecurityObservatoryController.getAssetsForDashboard";
import getEntitlementsAssetSourcesForDashboard from "@salesforce/apex/SecurityObservatoryController.getEntitlementsAssetSourcesForDashboard";
import getSbsControlEvidence from "@salesforce/apex/SecurityObservatoryController.getSbsControlEvidence";
import updateFindingReview from "@salesforce/apex/SecurityObservatoryController.updateFindingReview";
import startManualScan from "@salesforce/apex/SecurityScanService.startManualScan";
import getUploadStatus from "@salesforce/apex/SecuritySbsUploadController.getUploadStatus";
import uploadSbsXml from "@salesforce/apex/SecuritySbsUploadController.uploadSbsXml";
import {
  buildComparisonAssetHighlights as buildComparisonAssetHighlightsHelper,
  buildComparisonFindingHighlights as buildComparisonFindingHighlightsHelper,
  buildComparisonMetricHighlights as buildComparisonMetricHighlightsHelper,
  buildComparisonResult as buildComparisonResultHelper,
  buildComparisonScanOptionChoices as buildComparisonScanOptionChoicesHelper,
  buildComparisonStats as buildComparisonStatsHelper,
  buildComparisonStatusClass as buildComparisonStatusClassHelper,
  buildComparisonStatusLabel as buildComparisonStatusLabelHelper,
  buildComparisonTruncationNotes as buildComparisonTruncationNotesHelper,
  formatComparisonMetricDelta as formatComparisonMetricDeltaHelper,
  getSelectedComparisonValidationMessage as getSelectedComparisonValidationMessageHelper,
  isComparisonReady as isComparisonReadyHelper,
  isSelectedComparisonActionDisabled as isSelectedComparisonActionDisabledHelper
} from "c/socDashboardComparisonUtils";
import {
  buildDashboardAssets as buildDashboardAssetsHelper,
  buildDashboardAssetSources as buildDashboardAssetSourcesHelper,
  buildDashboardAssetUsages as buildDashboardAssetUsagesHelper,
  canEditAssetCommercialDetails as canEditAssetCommercialDetailsHelper,
  findAssetForSource as findAssetForSourceHelper,
  findAssetSourcesForAsset as findAssetSourcesForAssetHelper,
  findAssetUsagesForAsset as findAssetUsagesForAssetHelper,
  findAssetUsagesForSource as findAssetUsagesForSourceHelper,
  getSelectedSourceAssetName as getSelectedSourceAssetNameHelper
} from "c/socDashboardAssetUtils";
import {
  buildActiveUserCsvContent as buildActiveUserCsvContentHelper,
  buildGenericMetricCsvContent as buildGenericMetricCsvContentHelper,
  buildSbsControlTraceabilityCsvContent as buildSbsControlTraceabilityCsvContentHelper,
  buildLivePostureCardCsvContent as buildLivePostureCardCsvContentHelper,
  buildSbsSupportingEvidenceCsvContent as buildSbsSupportingEvidenceCsvContentHelper,
  buildLivePostureCardExportRows as buildLivePostureCardExportRowsHelper,
  cleanMetricDetailDisplayValue as cleanMetricDetailDisplayValueHelper,
  getIsoDateStamp as getIsoDateStampHelper,
  hasSbsAttributionAndEvidenceRows as hasSbsAttributionAndEvidenceRowsHelper,
  sanitiseFileNameSegment as sanitiseFileNameSegmentHelper
} from "c/socDashboardExportUtils";
import {
  buildLivePostureCards as buildLivePostureCardsHelper,
  getLivePostureStatusClass as getLivePostureStatusClassHelper,
  getLivePostureStatusLabel as getLivePostureStatusLabelHelper
} from "c/socDashboardLivePostureUtils";
import {
  getSessionEvidenceGrain,
  buildSessionEvidenceRow,
  buildSetupAuditEvidenceRow,
  buildGroupedEvidenceRows,
  namedCredentialDetailPresentation,
  reconcileNamedCredentialMetrics,
  buildActiveUserDetailRow as buildActiveUserDetailRowHelper,
  buildEntitlementComparisonDetailRow as buildEntitlementComparisonDetailRowHelper,
  buildEntitlementComparisonWarningRows as buildEntitlementComparisonWarningRowsHelper,
  buildGenericMetricDetailRow as buildGenericMetricDetailRowHelper,
  buildDistinctUserMetricDetailCountDisplay as buildDistinctUserMetricDetailCountDisplayHelper,
  buildMetricDetailResult as buildMetricDetailResultHelper,
  buildMetricDetailRow as buildMetricDetailRowHelper,
  buildSelectedMetricDetailCountDisplay as buildSelectedMetricDetailCountDisplayHelper,
  buildStaticGenericMetricDetailRow as buildStaticGenericMetricDetailRowHelper,
  filterMetricDetailRows as filterMetricDetailRowsHelper,
  formatAvailableMetricBoolean as formatAvailableMetricBooleanHelper,
  getMeaningfulMetricDetailValue as getMeaningfulMetricDetailValueHelper,
  getSelectedMetricEmptyMessage as getSelectedMetricEmptyMessageHelper
} from "c/socDashboardMetricDetailUtils";
import {
  applyFindingReviewResult as applyFindingReviewResultHelper,
  buildDashboardFindings as buildDashboardFindingsHelper,
  buildFindingDetailsByKey as buildFindingDetailsByKeyHelper,
  buildFindingReviewState as buildFindingReviewStateHelper,
  buildNormalisedFindingDetail as buildNormalisedFindingDetailHelper,
  buildNormalisedFindingDetailRows as buildNormalisedFindingDetailRowsHelper,
  buildPermissionRiskFindingAssignmentDisplay as buildPermissionRiskFindingAssignmentDisplayHelper,
  buildPermissionRiskFindingPermissionDisplay as buildPermissionRiskFindingPermissionDisplayHelper,
  buildPermissionRiskFindingPrincipalContext as buildPermissionRiskFindingPrincipalContextHelper,
  buildPermissionRiskFindingSourceDisplay as buildPermissionRiskFindingSourceDisplayHelper,
  buildPermissionRiskFindingSourceTypeDisplay as buildPermissionRiskFindingSourceTypeDisplayHelper
} from "c/socDashboardFindingUtils";
import {
  SETTINGS_EVIDENCE_LEVEL_OPTIONS,
  buildAdminConfigurationRows as buildAdminConfigurationRowsHelper,
  buildAdminConfigurationStatusClass as buildAdminConfigurationStatusClassHelper,
  buildAdminConfigurationStatusLabel as buildAdminConfigurationStatusLabelHelper,
  buildAdminConfigurationWarnings as buildAdminConfigurationWarningsHelper,
  getAdminConfigurationExposureDefinitions as getAdminConfigurationExposureDefinitionsHelper,
  getAdminConfigurationSetupPath as getAdminConfigurationSetupPathHelper,
  hasAdminConfiguration as hasAdminConfigurationHelper
} from "c/socDashboardAdminConfigUtils";

const ENTITLEMENTS_ASSET_COLUMNS = [
  {
    label: "Asset",
    type: "button",
    typeAttributes: {
      label: { fieldName: "name" },
      name: "open_asset",
      title: "Open asset details",
      variant: "base"
    }
  },
  { label: "Type", fieldName: "assetType", type: "text" },
  { label: "Status", fieldName: "assetStatus", type: "text" },
  { label: "Risk", fieldName: "riskLevel", type: "text" },
  { label: "Cost type", fieldName: "payType", type: "text" },
  { label: "Vendor", fieldName: "vendor", type: "text", wrapText: true },
  { label: "Renewal", fieldName: "renewalDateDisplay", type: "text" },
  { label: "Licences", fieldName: "licenceSummary", type: "text" },
  { label: "Usage health", fieldName: "usageHealth", type: "text" }
];

const ENTITLEMENTS_ASSET_SOURCE_COLUMNS = [
  {
    label: "Source name",
    fieldName: "sourceNameDisplay",
    type: "text",
    wrapText: true
  },
  { label: "Source type", fieldName: "sourceTypeDisplay", type: "text" },
  { label: "Status", fieldName: "sourceStatusDisplay", type: "text" },
  {
    label: "Asset",
    fieldName: "securityAssetName",
    type: "text",
    wrapText: true
  },
  { label: "Organisation", fieldName: "sourceOrgDisplay", type: "text" },
  { label: "Last seen", fieldName: "lastSeenDisplay", type: "text" }
];

const CONNECTED_APP_INVENTORY_COLUMNS = [
  {
    label: "App / Name",
    fieldName: "sourceNameDisplay",
    type: "text",
    wrapText: true
  },
  { label: "Source Type", fieldName: "sourceTypeDisplay", type: "text" },
  { label: "Status", fieldName: "sourceStatusDisplay", type: "text" },
  { label: "Last Observed", fieldName: "lastSeenDisplay", type: "text" },
  {
    label: "Governance",
    type: "button",
    typeAttributes: {
      label: { fieldName: "governanceContextActionLabel" },
      name: "open_asset",
      title: { fieldName: "governanceContextActionTitle" },
      variant: "base",
      disabled: { fieldName: "isGovernanceContextActionDisabled" }
    }
  },
  {
    label: "Evidence",
    type: "button",
    typeAttributes: {
      label: { fieldName: "evidencePassportActionLabel" },
      name: "open_connected_app_evidence_passport",
      title: { fieldName: "evidencePassportActionTitle" },
      variant: "base",
      disabled: { fieldName: "isEvidencePassportActionDisabled" }
    }
  }
];

const USAGE_COLUMNS = [
  {
    label: "App / Licence",
    fieldName: "licenceName",
    type: "text",
    wrapText: true
  },
  { label: "Username", fieldName: "username", type: "text", wrapText: true },
  {
    label: "Evidence type",
    fieldName: "oauthEvidenceTypeDisplay",
    type: "text"
  },
  { label: "Status", fieldName: "usageStatus", type: "text" },
  { label: "Risk", fieldName: "riskLevel", type: "text" },
  { label: "Use Count", fieldName: "useCount", type: "number" },
  { label: "Last Used", fieldName: "lastUsedAt", type: "date" }
];

const REQUIRED_ROLE_COLUMNS = [
  {
    label: "Asset",
    fieldName: "securityAssetName",
    type: "text",
    wrapText: true
  },
  { label: "Functional Role", fieldName: "functionalRole", type: "text" },
  { label: "Entitlement Group", fieldName: "entitlementGroup", type: "text" },
  { label: "Access Level", fieldName: "requiredAccessLevel", type: "text" },
  { label: "Licence Type", fieldName: "expectedLicenceType", type: "text" },
  { label: "Required", fieldName: "isRequired", type: "boolean" }
];

const HEALTH_CHECK_CLASSIFICATION_AVAILABLE = "Available";
const HEALTH_CHECK_CLASSIFICATION_NAMED_CREDENTIAL_MISSING =
  "NamedCredentialMissing";
const HEALTH_CHECK_CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED =
  "PrincipalUnauthenticated";
const HEALTH_CHECK_CLASSIFICATION_FORBIDDEN = "ForbiddenOrInsufficientAccess";
const HEALTH_CHECK_CLASSIFICATION_UNAVAILABLE = "Unavailable";
const HEALTH_CHECK_CLASSIFICATION_UNKNOWN = "Unknown";
const HEALTH_CHECK_SETUP_WARNING_HREF = "/lightning/setup/NamedCredential/home";
const SETUP_READINESS_READY = "READY";
const SETUP_READINESS_CONNECTION_ATTENTION = "CONNECTION_ATTENTION";
const SETUP_STEP_ENDPOINT = "endpoint";
const SETUP_STEP_OAUTH = "oauth";
const SETUP_STEP_TOOLING = "tooling";
const SETUP_STEP_ORDER = [
  SETUP_STEP_ENDPOINT,
  SETUP_STEP_OAUTH,
  SETUP_STEP_TOOLING
];
const SETUP_STEP_COMPLETION_COPY = {
  [SETUP_STEP_ENDPOINT]: "Subscriber endpoints prepared.",
  [SETUP_STEP_OAUTH]:
    "Salesforce reports configured Named Principal authentication and enabled Named Credential callouts.",
  [SETUP_STEP_TOOLING]: "Tooling connection verified."
};
const SETUP_RETURN_RECHECK_DEBOUNCE_MS = 250;
const SETUP_READINESS_FALLBACK_MESSAGE =
  "Complete the self-callout setup and verify the Tooling connection before running the first scan.";
const SETUP_READINESS_COMPLETED_FAILURE_MESSAGE =
  "Connection check failed. Review the Named Credential authentication and callout settings before trying again.";
const SETUP_READINESS_CIRCULAR_MESSAGE =
  "Verify the Tooling connection before running the first scan.";
const SETUP_READINESS_VERIFY_ERROR =
  "Setup readiness could not be verified safely. Review the setup checklist and try again.";
const SETUP_ENDPOINT_PREPARATION_SUCCESS =
  "Endpoints prepared. Complete the highlighted step before continuing.";
const SETUP_ENDPOINT_PREPARATION_ERROR =
  "Endpoints could not be prepared. Confirm Security Observatory Admin access and review Salesforce Setup, then try again.";
const SETUP_ENDPOINT_PROTECTED_GUIDANCE =
  "The External Auth Identity Provider needs manual recovery. Open its Salesforce Setup record, correct the endpoints, then Recheck status. Prepare Endpoints becomes available if only the Named Credential still differs.";
const SETUP_ENDPOINT_AUTHENTICATION_UNKNOWN_GUIDANCE =
  "Salesforce could not confirm authentication. Open the External Auth Identity Provider in Setup, then Recheck status before preparing endpoints.";
const SETUP_RECHECK_ERROR =
  "Setup status could not be refreshed. Review the current Salesforce Setup step and try again.";

const SECTION_ORDER = [
  "Users",
  "Identity",
  "Connected Apps",
  "OAuth",
  "Sessions",
  "Logins",
  "Health Check",
  "Licences",
  "IPs",
  "Certificates",
  "Named Credentials",
  "External Credentials",
  "Sites",
  "Experience Cloud",
  "Permission Sets"
];
const IDENTITY_ACCESS_SECTION = "identityAccess";
const CONNECTED_APPS_OAUTH_SECTION = "connectedAppsOAuth";
const PERMISSIONS_DATA_EXPOSURE_SECTION = "permissionsDataExposure";
const OVERVIEW_METRIC_ACTION_SECTION_NAVIGATION = "section-navigation";
const OVERVIEW_METRIC_ACTION_DETAIL = "metric-detail";
const OAUTH_USER_EXPOSURE_SECTION_NAME = "OAuth authorisations";
const LICENCES_ENTITLEMENTS_SECTION = "licencesEntitlements";
const CREDENTIALS_ENDPOINTS_SECTION = "credentialsEndpoints";
const SITES_EXTERNAL_ACCESS_SECTION = "sitesExternalAccess";
const SCAN_RESULTS_DRIFT_SECTION = "scanResultsDrift";
const ADMIN_CONFIGURATION_SECTION = "adminConfiguration";
const ADMIN_SCAN_CONTROLS_SECTION = "adminScanControls";
const ADMIN_EVIDENCE_DETAIL_SECTION = "adminEvidenceDetail";
const ADMIN_SCHEDULED_SCANS_SECTION = "adminScheduledScans";
const ADMIN_SCAN_RECOVERY_SECTION = "adminScanRecovery";
const ADMIN_STORED_EVIDENCE_SECTION = "adminStoredEvidence";
const ADMIN_SBS_UPLOAD_SECTION = "adminSbsUpload";
const ADMIN_SBS_ASSESSMENT_SECTION = "adminSbsAssessment";
const ADMIN_CONFIGURATION_DATA_SECTIONS = [
  ADMIN_EVIDENCE_DETAIL_SECTION,
  ADMIN_SCHEDULED_SCANS_SECTION,
  ADMIN_SCAN_RECOVERY_SECTION,
  ADMIN_STORED_EVIDENCE_SECTION
];
const INTEGRATION_SURFACE_TAB = "integrationSurface";
const ENTITLEMENTS_ASSETS_TAB = "entitlementsAssets";
const HEALTH_CHECK_SCORE_METRIC_KEYS = new Set(["healthcheckscore"]);
const OVERVIEW_OAUTH_METRIC_SPECS = [
  {
    metricKey: "oauth.active_token_count",
    label: "OAuth grants",
    isRisk: false
  },
  {
    metricKey: "oauth.apps_with_tokens_count",
    label: "Connected Apps with OAuth usage",
    isRisk: false
  },
  {
    metricKey: "oauth.inactive_user_authorized_user_count",
    label: "Inactive or frozen users with OAuth authorisations",
    isRisk: true
  },
  {
    metricKey: "oauth.stale_token_count",
    label: "OAuth tokens not used in 90+ days",
    isRisk: true
  }
];
const OVERVIEW_SUPPORT_CARD_SPECS = [
  {
    key: "applications",
    dataId: "overview-support-applications",
    title: "Applications",
    sectionName: CONNECTED_APPS_OAUTH_SECTION,
    targetId: "connected-apps-oauth-content",
    footerLabel: "Open Applications & OAuth",
    metrics: [
      {
        metricKey: "connected_apps.total_count",
        label: "Connected Apps"
      },
      {
        metricKey: "oauth.apps_with_tokens_count",
        label: "Connected Apps with OAuth usage"
      },
      {
        metricKey: "oauth.inactive_user_app_authorization_count",
        label: "OAuth authorisations for inactive or frozen users",
        isRisk: true
      }
    ]
  },
  {
    key: "credentials-endpoints",
    dataId: "overview-support-credentials-endpoints",
    title: "Credentials & Endpoints",
    sectionName: CREDENTIALS_ENDPOINTS_SECTION,
    targetId: "credentials-endpoints-content",
    footerLabel: "Open External Connections",
    metrics: [
      {
        metricKey: "namedcredential.total_count",
        label: "Named Credentials"
      },
      {
        metricKey: "namedcredential.external_credential_count",
        label: "External Credentials"
      },
      {
        metricKey: "external_endpoints.remote_site_settings_count",
        label: "Remote Site Settings"
      },
      {
        metricKey: "external_endpoints.csp_trusted_sites_count",
        label: "CSP Trusted Sites"
      },
      {
        metricKey: "external_endpoints.cors_origins_count",
        label: "CORS origins"
      }
    ]
  },
  {
    key: "sites-external-access",
    dataId: "overview-support-sites-external-access",
    title: "Sites & External Access",
    sectionName: SITES_EXTERNAL_ACCESS_SECTION,
    targetId: "sites-external-access-content",
    footerLabel: "Open External Connections",
    metrics: [
      { metricKey: "site.total_count", label: "Salesforce Sites" },
      {
        metricKey: "site.public_exposure_count",
        label: "Publicly exposed Sites",
        isRisk: true
      },
      {
        metricKey: "experiencecloud.network_count",
        label: "Experience Cloud networks"
      }
    ]
  },
  {
    key: "privileged-access",
    dataId: "overview-support-privileged-access",
    title: "Privileged Access",
    sectionName: PERMISSIONS_DATA_EXPOSURE_SECTION,
    targetId: "permissions-data-exposure-content",
    footerLabel: "Open Identity & Access",
    metrics: [
      {
        metricKey: "permission_risk.high_risk_permission_set_count",
        label: "High-risk Permission Sets",
        isRisk: true
      },
      {
        metricKey: "permission_risk.high_risk_assignment_count",
        label: "High-risk assignments",
        isRisk: true
      },
      {
        metricKey: "permission_risk.high_risk_profile_grant_count",
        label: "High-risk Profile grants",
        isRisk: true
      }
    ]
  }
];
const SBS_UPLOAD_STATE_NO_PERMISSION = "no-permission";
const SBS_UPLOAD_STATE_READY = "ready";
const SBS_UPLOAD_STATE_FILE_SELECTED = "file-selected";
const SBS_UPLOAD_STATE_UPLOADING = "uploading";
const SBS_UPLOAD_STATE_APPLIED = "applied";
const SBS_UPLOAD_STATE_ALREADY_LOADED = "already-loaded";
const SBS_UPLOAD_STATE_UNSUPPORTED_VERSION = "unsupported-version";
const SBS_UPLOAD_STATE_VALIDATION_FAILED = "validation-failed";
const SBS_UPLOAD_STATE_LOAD_FAILED = "load-failed";
const SBS_UPLOAD_STATUS_APPLIED = "applied";
const SBS_UPLOAD_STATUS_ALREADY_LOADED = "already_loaded";
const SBS_UPLOAD_STATUS_UNSUPPORTED_VERSION = "unsupported_version";
const SBS_UPLOAD_STATUS_BLANK_XML = "blank_xml";
const SBS_UPLOAD_STATUS_SIZE_EXCEEDED = "size_exceeded";
const SBS_UPLOAD_STATUS_VALIDATION_FAILED = "validation_failed";
const SBS_UPLOAD_STATUS_LOAD_FAILED = "load_failed";
const SBS_UPLOAD_SUPPORTED_EXTENSION = ".xml";
const SBS_UPLOAD_CLIENT_XML_REQUIRED = "Select an XML file.";
const SBS_UPLOAD_CLIENT_SIZE_EXCEEDED =
  "Selected XML file exceeds the maximum supported size";
const SBS_UPLOAD_CLIENT_CONTENT_SIZE_EXCEEDED =
  "Selected XML content exceeds the maximum supported size";
const SBS_UPLOAD_CLIENT_LOAD_FAILED = "SBS upload could not be completed.";
const SBS_UPLOAD_RAW_XML_NOTE =
  "Uploaded XML is validated server-side and is not retained. Parsed SBS registry rows and version/source/import metadata are stored.";
const SBS_XML_SOURCE_REFERENCE_URL =
  "https://github.com/Salesforce-Security-Benchmark/docs-site/releases/latest/download/sbs-controls.xml";
const SBS_ATTRIBUTION_LICENCE_URL =
  "https://creativecommons.org/licenses/by-sa/4.0/";
const SBS_XML_SOURCE_REFERENCE_NOTE =
  "Load a verified release asset. The file is validated server-side and not retained.";
const SBS_UPLOAD_REGISTRY_UNCHANGED = "Registry left unchanged";
const SBS_UPLOAD_VALIDATION_STATUS_KEYS = new Set([
  SBS_UPLOAD_STATUS_BLANK_XML,
  SBS_UPLOAD_STATUS_SIZE_EXCEEDED,
  SBS_UPLOAD_STATUS_VALIDATION_FAILED
]);
const DASHBOARD_METRIC_DOMAIN_SECTION_ORDER = {
  [IDENTITY_ACCESS_SECTION]: [
    "Users",
    "Identity",
    "Sessions",
    "Logins",
    OAUTH_USER_EXPOSURE_SECTION_NAME
  ],
  [CONNECTED_APPS_OAUTH_SECTION]: ["Connected Apps", "OAuth"],
  [PERMISSIONS_DATA_EXPOSURE_SECTION]: [
    "API access",
    "Data Exposure Permissions",
    "Permission Sets"
  ],
  [LICENCES_ENTITLEMENTS_SECTION]: ["Licences"],
  [CREDENTIALS_ENDPOINTS_SECTION]: [
    "Named Credentials and Endpoints",
    "Certificates"
  ],
  [SITES_EXTERNAL_ACCESS_SECTION]: ["Sites", "Experience Cloud"],
  [SCAN_RESULTS_DRIFT_SECTION]: ["Health Check"]
};
const METRIC_DETAIL_PAGE_SIZE = 25;
const ACTIVE_USER_CSV_EXPORT_PAGE_SIZE = 25;
const ACTIVE_USER_CSV_EXPORT_ROW_LIMIT = 5000;
const GENERIC_METRIC_CSV_EXPORT_PAGE_SIZE = 25;
const GENERIC_METRIC_CSV_EXPORT_ROW_LIMIT = 5000;
const LIVE_POSTURE_CSV_EXPORT_ROW_LIMIT = GENERIC_METRIC_CSV_EXPORT_ROW_LIMIT;
const ENTITLEMENT_MISSING_ACCESS_METRIC_KEY =
  "entitlement.missing_access_count";
const ENTITLEMENT_UNEXPECTED_ACCESS_METRIC_KEY =
  "entitlement.unexpected_access_count";
const ENTITLEMENT_OVER_LICENSED_METRIC_KEY =
  "entitlement.over_licensed_user_count";
const ENTITLEMENT_WARNING_METRIC_KEY = "entitlement.warning_count";
const LICENCE_CAPACITY_METRIC_KEYS = new Set([
  "package_licences.tracked_count",
  "package_licences.low_available_count",
  "package_licences.expiring_soon_count",
  "package_licences.expired_count",
  "permission_set_licences.total_count",
  "permission_set_licences.low_available_count",
  "permission_set_licences.expiring_soon_count",
  "permission_set_licences.expired_count",
  "salesforce_user_licences.total_count",
  "salesforce_user_licences.low_available_count"
]);
const NORMALISED_LICENCE_CAPACITY_METRIC_KEYS = new Set(
  Array.from(LICENCE_CAPACITY_METRIC_KEYS).map((key) =>
    key.replace(/[^a-z0-9]/giu, "").toLowerCase()
  )
);
const LICENCE_ENTITLEMENT_METRIC_KEY_PREFIXES = [
  "packagelicence",
  "packagelicense",
  "permissionsetlicence",
  "permissionsetlicense",
  "salesforceuserlicence",
  "salesforceuserlicense"
];
const ENTITLEMENT_MISSING_ACCESS_STATUS = "Missing Access";
const ENTITLEMENT_UNEXPECTED_ACCESS_STATUS = "Unexpected Access";
const ENTITLEMENT_OVER_LICENSED_STATUS = "Over-Licensed";
const CONNECTED_APPS_TOTAL_METRIC_KEY = "connected_apps.total_count";
const INTEGRATION_OAUTH_AGGREGATE_METRIC_KEYS = new Set([
  "oauthactivetokencount",
  "oauthstaletokencount",
  "oauthappswithtokenscount"
]);
const AGGREGATE_ONLY_METRIC_MESSAGE =
  "Detail not retained at this evidence level.";
const IDENTITY_ACCESS_AGGREGATE_ONLY_METRIC_MESSAGE =
  "Aggregate count only; no safe detail rows were retained for this scan.";
const IDENTITY_ACCESS_RETENTION_DEPTH_LIMITED_MESSAGE =
  "Retained detail is limited by Top Issues. Run Balanced or Everything to review the complete affected-item list.";
const SESSION_RETENTION_LIMIT_MESSAGE =
  "Limited retained Session evidence. Rows are a bounded supporting population and may be fewer than the metric count.";
const LOGIN_RETENTION_LIMIT_MESSAGE =
  "Limited retained Login evidence. Rows are a bounded supporting population and may be fewer than the metric count.";
const ACTIVE_USERS_TOP_ISSUES_DETAIL_MESSAGE =
  "No retained detail at Top Issues. Run Balanced or Everything to retain Active User detail.";
const IDENTITY_ACCESS_EXACT_DETAIL_UNAVAILABLE_MESSAGE =
  "Unavailable — exact retained detail could not be verified.";
const IDENTITY_ACCESS_RETAINED_DETAIL_MISMATCH_MESSAGE =
  "Unavailable — retained detail does not match the aggregate count.";
const IDENTITY_ACCESS_METRIC_NOT_ASSESSED_MESSAGE =
  "Not assessed — source returned no value for this metric.";
const DETAIL_AVAILABILITY_STATE_AVAILABLE = "available";
const DETAIL_AVAILABILITY_STATE_RETENTION_DEPTH_LIMITED =
  "retention_depth_limited";
const DETAIL_AVAILABILITY_STATE_NOT_RETAINED = "not_retained";
const DETAIL_AVAILABILITY_STATE_NOT_ASSESSED = "not_assessed";
const DETAIL_AVAILABILITY_STATE_UNAVAILABLE = "unavailable";
const DETAIL_AVAILABILITY_REASON_EXACT_RETAINED_DETAIL =
  "exact_retained_detail";
const DETAIL_AVAILABILITY_REASON_RETENTION_DEPTH_LIMITED =
  "retention_depth_reached_by_design";
const DETAIL_AVAILABILITY_REASON_NO_RETAINED_EXACT_DETAIL =
  "no_retained_exact_detail";
const DETAIL_AVAILABILITY_REASON_METRIC_NOT_ASSESSED = "metric_not_assessed";
const DETAIL_AVAILABILITY_REASON_RETAINED_DETAIL_MISMATCH =
  "retained_detail_mismatch";
const DETAIL_AVAILABILITY_REASON_SCANNER_FAMILY_UNAVAILABLE =
  "scanner_family_unavailable";
const OAUTH_APPLICATION_DETAIL_NOT_RETAINED_MESSAGE =
  "Application-level detail not retained at this evidence level.";
const FAILED_LOGIN_ATTEMPTS_METRIC_KEY = "logins.failed_count";
const FAILED_LOGIN_USERS_METRIC_KEY = "logins.users_with_failed_login_count";
const FAILED_LOGIN_USERS_DETAIL_NOT_RETAINED_MESSAGE =
  "Per-user detail not retained at this evidence level.";
const SOURCE_NO_VALUE_METRIC_MESSAGE =
  "Unavailable — source returned no value.";
const CONNECTED_APP_INVENTORY_AGGREGATE_ONLY_MESSAGE =
  "No retained evidence — a Connected App aggregate was observed, but no safe current inventory rows are retained.";
const CONNECTED_APP_INVENTORY_EMPTY_MESSAGE =
  "No retained evidence — no application inventory rows are currently retained.";
const OAUTH_USER_EXPOSURE_METRIC_KEY_MARKERS = [
  "inactiveuser",
  "authorizeduser",
  "userauthorization",
  "userauthorisation",
  "userexposure"
];
const OAUTH_INACTIVE_USER_DISTINCT_METRIC_KEY =
  "oauthinactiveuserauthorizedusercount";
const DATA_EXPOSURE_DISTINCT_USER_METRIC_KEYS = new Set([
  "dataexfiltrationuserswithviewalldatacount",
  "dataexfiltrationuserswithmodifyalldatacount",
  "dataexfiltrationuserswithexportreportscount",
  "dataexfiltrationuserswithweeklydataexportcount",
  "dataexfiltrationuserswithqueryallfilescount",
  "dataexfiltrationhighriskpermissionuserscount",
  "dataexfiltrationstaleorinactivehighriskuserscount"
]);
const DIRECT_RECONCILED_DETAIL_METRIC_KEYS = new Set([
  "namedcredential.total_count",
  "namedcredential.external_credential_count",
  "namedcredential.anonymous_count",
  "namedcredential.merge_fields_header_count",
  "namedcredential.merge_fields_body_count",
  "namedcredential.missing_external_credential_count",
  "external_endpoints.named_credentials_count",
  "external_endpoints.external_credentials_count",
  "external_endpoints.remote_site_settings_count",
  "external_endpoints.cors_origins_count",
  "external_endpoints.csp_trusted_sites_count",
  "external_endpoints.broad_origin_or_csp_count",
  "site.total_count",
  "site.active_count",
  "site.inactive_count",
  "site.public_exposure_count",
  "experiencecloud.network_count",
  "experiencecloud.active_network_count",
  "setup_audit.changes_7_days_count",
  "setup_audit.changes_30_days_count",
  "setup_audit.changes_90_days_count",
  "setup_audit.sensitive_changes_7_days_count",
  "setup_audit.sensitive_changes_30_days_count",
  "setup_audit.sensitive_changes_90_days_count",
  "setup_audit.admin_or_delegated_admin_changes_count",
  "certificate.total_count",
  "certificate.expiring_30_days_count",
  "certificate.expiring_90_days_count",
  "certificate.expired_count",
  "healthcheck.risk_count"
]);
const STATIC_UNPINNED_EXTERNAL_ENDPOINT_METRIC_KEYS = new Set([
  "external_endpoints.hard_coded_apex_endpoint_count",
  "external_endpoints.non_named_credential_endpoint_count",
  "external_endpoints.http_endpoint_count"
]);
const OAUTH_INACTIVE_USER_AUTHORIZATION_DETAIL_TYPE =
  "Inactive User OAuth Authorisation";
const OAUTH_INACTIVE_USER_USAGE_SUMMARY_DETAIL_TYPE =
  "Inactive or Frozen User OAuth Usage Summary";
const OAUTH_INACTIVE_USER_AUTHORIZATION_DETAIL_TYPES = new Set([
  OAUTH_INACTIVE_USER_AUTHORIZATION_DETAIL_TYPE,
  "Inactive or Frozen User OAuth Authorisation",
  "Frozen User OAuth Authorisation",
  "Inactive and Frozen User OAuth Authorisation"
]);
const OAUTH_INACTIVE_USER_AUTHORIZATION_GRAIN_MESSAGE =
  "Rows are retained application/user OAuth usage-summary rows; they are not one row per distinct inactive or frozen user and not necessarily one row per authorisation.";
const OAUTH_INACTIVE_USER_USAGE_SUMMARY_NOT_RETAINED_MESSAGE =
  "Retained application/user OAuth usage-summary rows were not available for this scan.";
const OAUTH_INACTIVE_USER_USAGE_SUMMARY_AVAILABILITY_UNKNOWN_MESSAGE =
  "Retained application/user OAuth usage-summary availability could not be verified safely for this scan.";
const RETAINED_IDENTITY_ACCESS_DETAIL_LABELS = new Map([
  ["identitypolicycheckedcount", "Identity policy sources checked"],
  ["identitymfasensitivepermissioncount", "Sensitive permission grants"],
  [
    "identityuserswithbroadloginriskcount",
    "Users requiring identity assurance review"
  ],
  ["identitypolicydriftcount", "Policy drift reviews"],
  ["delegatedadmingroupcount", "Delegated admin groups"],
  ["delegatedadminactivemembercount", "Active delegated admin members"],
  ["delegatedadmingrantcount", "Delegated admin grants"],
  ["delegatedadminriskcount", "Delegated admin review items"],
  ["loginaccesscheckedcount", "Login access sources checked"],
  ["loginaccessgrantcount", "Login access grants"],
  ["loginaccessactiveusergrantcount", "Active users with login access grants"],
  ["loginaccessreviewrequiredcount", "Login access grants requiring review"]
]);
const IDENTITY_ACCESS_AGGREGATE_ONLY_METRIC_KEYS = new Set([
  "userstotalcount",
  "usersinactivecount"
]);
const LOGIN_RETAINED_METRIC_KEYS = new Set([
  "loginstotalattemptcount",
  "loginssuccesscount",
  "loginsfailedcount",
  "loginsuniqueusercount",
  "loginsuserswithfailedlogincount",
  "loginsapiattemptcount",
  "loginsssoattemptcount",
  "loginsunknowncountrycount",
  "loginslegacytlscount"
]);
const IDENTITY_ACCESS_SAFE_LAZY_METRIC_KEYS = new Set([
  ...RETAINED_IDENTITY_ACCESS_DETAIL_LABELS.keys(),
  "usersactivecount",
  "usersfrozencount",
  "usersactivefrozencount",
  "userssystemadmincount",
  "usersnorecentlogin90dayscount",
  "usersadminnorecentlogin90dayscount",
  "apiaccessuserswithapienabledcount",
  "apiaccessprofilesourceusercount",
  "apiaccesspermissionsetsourceusercount",
  "apiaccessadminusercount",
  "apiaccessstaleorneverloginusercount",
  "apiaccessintegrationusercount",
  OAUTH_INACTIVE_USER_DISTINCT_METRIC_KEY,
  "oauthinactiveuserappauthorizationcount",
  "sessionsactivecount",
  "sessionsuniqueusercount",
  "sessionslowsecuritycount",
  "sessionsstandardsecuritycount",
  "sessionsoauthcount",
  "sessionsapicount",
  "sessionsauracount",
  "sessionsunknownsourcecount",
  "sessionssalesforceipcount",
  "sessionsexternalsourcecount",
  "sessionsinactiveusercurrentsessioncount",
  ...LOGIN_RETAINED_METRIC_KEYS
]);
const IDENTITY_ACCESS_EXACT_DETAIL_LAZY_METRIC_KEYS = new Set(
  [...IDENTITY_ACCESS_SAFE_LAZY_METRIC_KEYS].filter(
    (metricKey) => metricKey !== OAUTH_INACTIVE_USER_DISTINCT_METRIC_KEY
  )
);
const IDENTITY_ACCESS_TRUTH_METRIC_KEYS = new Set([
  ...IDENTITY_ACCESS_SAFE_LAZY_METRIC_KEYS,
  ...IDENTITY_ACCESS_AGGREGATE_ONLY_METRIC_KEYS
]);
const CONNECTED_APPS_SCANNER_SCOPE_NOTE =
  "External Client Apps are not yet inventoried by this scanner.";
const SCANNER_FAMILY_STATUS_PENDING_MESSAGE =
  "Scanner-family evidence will appear after this scan completes.";
const SCANNER_FAMILY_SBS_MAPPING_NOTE =
  "Latest-scan mapping context only. It is not a score, gate or whole-posture claim.";
const SCANNER_FAMILY_SBS_FALLBACK_VALUE = "Not Available";
const SBS_REGISTRY_STATUS_FALLBACK = {
  statusKey: "no_current_registry",
  statusLabel: "No current registry",
  versionLabel: "Not available",
  sourceLabel: "Not available",
  limitation:
    "No current SBS registry is available; scanner-family mapping is unavailable and no runtime fallback is used.",
  lastLoadedLabel: "Not available"
};
const SBS_SCANNER_FAILURE_BANNER_MESSAGE =
  "Scanner issues were recorded for this scan. Evidence and SBS mapping may be incomplete.";
const SBS_CONTROL_AXIS_EMPTY_MESSAGE =
  "SBS registry not loaded. Scanner evidence can still be reviewed, but SBS control mapping is unavailable until an SBS registry is loaded.";
const SBS_REGISTRY_NOT_LOADED_MESSAGE =
  "SBS registry not loaded. Scanner evidence can still be reviewed, but SBS control mapping is unavailable until an SBS registry is loaded.";
const SBS_COVERAGE_SAFE_STATUSES = [
  "Automated",
  "Partial Evidence",
  "Manual Required",
  "Not Covered",
  "Extended Check",
  "Not Mapped",
  "Not Evaluated",
  "Needs review"
];
const SBS_COVERAGE_STATUS_CLASS_BY_LABEL = {
  Automated: "sbs-coverage-map-status-automated",
  "Partial Evidence": "sbs-coverage-map-status-partial-evidence",
  "Manual Required": "sbs-coverage-map-status-manual-required",
  "Not Covered": "sbs-coverage-map-status-not-covered",
  "Extended Check": "sbs-coverage-map-status-extended-check",
  "Not Mapped": "sbs-coverage-map-status-not-mapped",
  "Not Evaluated": "sbs-coverage-map-status-not-evaluated",
  "Needs review": "sbs-stamped-coverage-state-attention"
};
const SBS_CONTROL_INVENTORY_ROWS_HEADING = "SBS control rows";
const SBS_CONTROL_INVENTORY_ROWS_BASIS_LABEL = "Current registry controls";
const SBS_CONTROL_INVENTORY_ROW_CAP = 100;
const SBS_STAMPED_COVERAGE_HEADING = "Selected scan coverage";
const SBS_TRACE_OUTCOME_DEFINITIONS = [
  { key: "risk-evidence", label: "Risk evidence surfaced" },
  { key: "no-risk-evidence", label: "No risk evidence surfaced" },
  { key: "unknown-error", label: "Unknown/Error" },
  { key: "not-assessed", label: "Not assessed" },
  { key: "needs-review", label: "Needs review" }
];
function countSbsTraceOutcomes(rows) {
  const outcomeCounts = new Map(
    SBS_TRACE_OUTCOME_DEFINITIONS.map(({ label }) => [label, 0])
  );

  (Array.isArray(rows) ? rows : []).forEach((row) => {
    if (outcomeCounts.has(row?.presentationOutcome)) {
      outcomeCounts.set(
        row.presentationOutcome,
        outcomeCounts.get(row.presentationOutcome) + 1
      );
    }
  });

  return SBS_TRACE_OUTCOME_DEFINITIONS.map(({ key, label }) => ({
    key,
    label,
    rawCount: outcomeCounts.get(label)
  }));
}
const SBS_CURRENT_REGISTRY_CONTEXT_NOTE =
  "This is live configuration context and does not reinterpret the selected scan.";
const SBS_MAPPING_RECORD_EXPLANATION =
  "Custom Metadata records are mapping rows, not control totals; controls mapped to more than one scanner family can use more than one record.";
const SBS_STAMPED_COVERAGE_STATUS_NATIVE_ONLY = "native_only";
const SBS_STAMPED_COVERAGE_STATUS_AVAILABLE = "stamped_registry_available";
const SBS_STAMPED_COVERAGE_STATUS_EMPTY = "stamped_registry_empty";
const SBS_STAMPED_COVERAGE_STATUS_MISSING = "stamped_registry_missing";
const SBS_STAMPED_COVERAGE_STATUS_MISMATCH = "stamped_registry_mismatch";
const SBS_STAMPED_COVERAGE_STATUS_CONFLICT = "stamped_registry_conflict";
const SBS_STAMPED_COVERAGE_STATUS_RESOLVER_UNAVAILABLE = "resolver_unavailable";
const SBS_STAMPED_COVERAGE_STATUS_CONFIG = {
  [SBS_STAMPED_COVERAGE_STATUS_NATIVE_ONLY]: {
    label: "Native only",
    message: "SBS overlay was off for this scan."
  },
  [SBS_STAMPED_COVERAGE_STATUS_AVAILABLE]: {
    label: "SBS evidence available",
    message: "Selected-scan SBS evidence is available."
  },
  [SBS_STAMPED_COVERAGE_STATUS_EMPTY]: {
    label: "Needs review",
    message: "Selected-scan SBS evidence needs review."
  },
  [SBS_STAMPED_COVERAGE_STATUS_MISSING]: {
    label: "Needs review",
    message: "Selected-scan SBS evidence needs review."
  },
  [SBS_STAMPED_COVERAGE_STATUS_MISMATCH]: {
    label: "Needs review",
    message: "Selected-scan SBS evidence needs review."
  },
  [SBS_STAMPED_COVERAGE_STATUS_CONFLICT]: {
    label: "Needs review",
    message: "Selected-scan SBS evidence needs review."
  },
  [SBS_STAMPED_COVERAGE_STATUS_RESOLVER_UNAVAILABLE]: {
    label: "Needs review",
    message: "Selected-scan SBS evidence needs review."
  }
};
const SBS_STAMPED_COVERAGE_STATE_COUNT_CONFIG = [
  {
    key: "risk_evidence",
    label: "Risk evidence",
    fieldName: "riskEvidenceControlCount",
    toneClassName: "sbs-stamped-coverage-state-risk"
  },
  {
    key: "no_risk_evidence_surfaced",
    label: "No risk evidence surfaced",
    fieldName: "noRiskEvidenceSurfacedControlCount",
    toneClassName: "sbs-stamped-coverage-state-neutral"
  },
  {
    key: "unknown_error",
    label: "Needs review",
    fieldName: "unknownErrorControlCount",
    toneClassName: "sbs-stamped-coverage-state-attention"
  },
  {
    key: "not_assessed",
    label: "Not assessed",
    fieldName: "notAssessedControlCount",
    toneClassName: "sbs-stamped-coverage-state-muted"
  }
];
const NATIVE_CAPABILITY_CONTEXT_HEADING = "Manual review areas";
const NATIVE_CAPABILITY_CONTEXT_BASIS_LABEL =
  "Salesforce-native controls that need operator review";
const NATIVE_CAPABILITY_CONTEXT_EMPTY_STATE =
  "Manual review areas are not available for this dashboard response.";
const NATIVE_CAPABILITY_CONTEXT_CAVEAT =
  "Not evaluated means the Observatory does not check this control automatically. Not a failure, not a pass - verify it manually using the Setup path shown.";
const NATIVE_CAPABILITY_CONTEXT_ROW_CAP = 25;
const NATIVE_CAPABILITY_COVERAGE_TYPES = [
  "Salesforce Native Capability",
  "Observatory-added Visibility",
  "SBS-aligned Evidence",
  "Extended Check",
  "Manual Verification"
];
const NATIVE_CAPABILITY_POSTURE_STATES = [
  "Available",
  "Partial",
  "Not Enabled",
  "Not Licensed",
  "Unavailable",
  "Unsupported",
  "Not Determined",
  "Not Evaluated"
];
const NATIVE_CAPABILITY_SBS_ALIGNMENT_TYPES = [
  "SBS-aligned Evidence",
  "Partial Evidence",
  "Manual Required",
  "Not Covered",
  "Extended Check",
  "Not Evaluated"
];
const SBS_CONTROL_INVENTORY_FALLBACK = {
  statusKey: "controls_unavailable",
  statusLabel: "Control inventory not loaded",
  registryKey: "Not available",
  versionLabel: "Not available",
  sourceLabel: "Parsed SBS registry storage",
  limitation: "Control inventory is not loaded."
};
const SBS_CONTROL_INVENTORY_STATE_CONFIG = {
  current_controls_available: {
    statusLabel: "Current controls available",
    stateMessage:
      "Counts are inventory context only and are not scan findings.",
    showCounts: true,
    limitation: "Control inventory summary is advisory inventory only."
  },
  controls_available: {
    statusLabel: "Current controls available",
    stateMessage:
      "Counts are inventory context only and are not scan findings.",
    showCounts: true,
    limitation: "Control inventory summary is advisory inventory only."
  },
  no_current_registry: {
    statusLabel: "No current registry selected",
    stateMessage: SBS_REGISTRY_NOT_LOADED_MESSAGE,
    showCounts: false,
    limitation: "Control inventory counts are not shown."
  },
  registry_conflict: {
    statusLabel: "Registry selection needs review",
    stateMessage: "Registry selection needs review.",
    showCounts: false,
    limitation: "Control inventory counts are not shown."
  },
  controls_unavailable: {
    statusLabel: "Control inventory not loaded",
    stateMessage: "Control inventory is not loaded.",
    showCounts: false,
    limitation: "Internal details are not shown."
  },
  controls_empty: {
    statusLabel: "No active control rows found",
    stateMessage: "No active control rows found for the current registry.",
    showCounts: false,
    limitation: "Control inventory counts are zero for the current registry."
  }
};
const SBS_CONTROL_INVENTORY_ROWS_STATE_CONFIG = {
  current_controls_available: {
    stateMessage: "Read-only advisory inventory.",
    showRows: true,
    limitation:
      "Rows are read-only advisory inventory and are not scan findings."
  },
  controls_available: {
    stateMessage: "Read-only advisory inventory.",
    showRows: true,
    limitation:
      "Rows are read-only advisory inventory and are not scan findings."
  },
  no_current_registry: {
    stateMessage: SBS_REGISTRY_NOT_LOADED_MESSAGE,
    showRows: false,
    limitation: "Current registry controls are not shown."
  },
  registry_conflict: {
    stateMessage: "Registry selection needs review.",
    showRows: false,
    limitation: "Current registry controls are not shown."
  },
  controls_unavailable: {
    stateMessage: "Control rows are not loaded.",
    showRows: false,
    limitation: "Internal details are not shown."
  },
  controls_empty: {
    stateMessage: "No active control rows found for the current registry.",
    showRows: false,
    limitation: "Current registry has no active control rows to list."
  }
};
const SBS_CONTROL_INVENTORY_COUNT_CONFIG = [
  {
    key: "total_controls",
    label: "Total controls",
    fieldName: "controlCount"
  },
  {
    key: "returned_rows",
    label: "Returned rows",
    fieldName: "returnedRowCount"
  },
  {
    key: "automated",
    label: "Automated",
    fieldName: "automatedCount",
    toneLabel: "Automated"
  },
  {
    key: "partial_evidence",
    label: "Partial Evidence",
    fieldName: "partialEvidenceCount",
    toneLabel: "Partial Evidence"
  },
  {
    key: "manual_required",
    label: "Manual Required",
    fieldName: "manualRequiredCount",
    toneLabel: "Manual Required"
  },
  {
    key: "not_covered",
    label: "Not Covered",
    fieldName: "notCoveredCount",
    toneLabel: "Not Covered"
  },
  {
    key: "extended_check",
    label: "Extended Check",
    fieldName: "extendedCheckCount",
    toneLabel: "Extended Check"
  },
  {
    key: "not_evaluated",
    label: "Not Evaluated",
    fieldName: "notEvaluatedCount",
    toneLabel: "Not Evaluated"
  }
];
const RETENTION_FOOTPRINT_CAP_COPY =
  "The current server-reported completed-scan cap is shown below. This is an evidence-row policy limit, not a Salesforce storage-readiness result.";
const RETENTION_FOOTPRINT_HELP_TEXT =
  "Shows the Security Observatory records stored for completed scans. These are record counts, not Salesforce storage measurements.";
const RETENTION_FOOTPRINT_UNAVAILABLE_MESSAGE =
  "Stored evidence record counts are unavailable.";
const RETENTION_FOOTPRINT_ADMIN_COPY =
  "These counts are row-count previews for scan-owned retained evidence. They are not Salesforce storage bytes and are not a cleanup action.";
const RETENTION_FOOTPRINT_HISTORICAL_RECONCILIATION_COPY =
  "Historical retained trees are reconciled against the current effective policy. This does not prove the evidence detail used when each tree was created.";
const RETENTION_FOOTPRINT_PROTECTED_OVERFLOW_MESSAGE =
  "Some scan-owned evidence rows are outside the current completed-scan cleanup candidates. This does not extend the effective completed-scan policy.";
const RETENTION_PREFLIGHT_INACTIVE_COPY =
  "Storage preflight and replacement consent are not active.";
const GENERAL_RETENTION_WARNING =
  "Security Observatory does not determine whether your selected retention fits within your Salesforce data storage. Select a retention value appropriate for your org. When the maximum is reached, the oldest completed evidence is deleted before a replacement scan starts. If the replacement later fails, fewer completed baselines may remain.";
const DEVELOPER_EDITION_EVERYTHING_WARNING =
  "Full-detail scans retain one completed scan in Developer Edition. Starting another Full scan deletes the previous completed evidence before the replacement begins. If the replacement fails, no completed baseline may remain.";
const RETENTION_CLEANUP_STATES = new Set([
  "Complete",
  "Incomplete",
  "Deferred",
  "Unavailable"
]);
const RETENTION_CLEANUP_INCOMPLETE_WARNING =
  "Retention cleanup did not complete. The completed scan remains available, but older retained evidence may exceed the configured limit.";
const RETENTION_CLEANUP_DEFERRED_WARNING =
  "Retention cleanup was not performed because it exceeded the bounded synchronous limit. No background cleanup was started.";
const RETENTION_CLEANUP_UNAVAILABLE_WARNING =
  "Retention cleanup could not be confirmed. The completed scan remains available, but retention enforcement may be incomplete.";
const ORG_TYPE_WARNING_SEVERITY_INFORMATIONAL = "informational";
const RETENTION_FOOTPRINT_OBJECT_LABELS = {
  Security_Scan__c: "Scans",
  Security_Scan_Detail__c: "Scan details",
  Security_Metric__c: "Metrics",
  Security_Finding__c: "Findings",
  Security_Asset_Snapshot__c: "Asset snapshots",
  Security_Asset_Usage__c: "Asset usages",
  Security_Asset_Source__c: "Asset source links",
  Security_Asset__c: "Assets"
};
const INCOMPLETE_SCAN_STATUS_KEYS = [
  "queued",
  "running",
  "started",
  "inprogress",
  "processing",
  "pending",
  "preparing",
  "scanning"
];
const SCAN_OBSERVATION_IDLE = "idle";
const SCAN_OBSERVATION_STARTING = "starting";
const SCAN_OBSERVATION_QUEUED = "queued";
const SCAN_OBSERVATION_RUNNING = "running";
const SCAN_OBSERVATION_TERMINAL = "terminal";
const SCAN_OBSERVATION_READ_ERROR = "read-error";
const SCAN_OBSERVATION_TIMEOUT = "timeout";
const SCAN_OBSERVATION_REFRESH_ERROR = "refresh-error";
const ACTIVE_SCAN_OBSERVATION_STATES = new Set([
  SCAN_OBSERVATION_STARTING,
  SCAN_OBSERVATION_QUEUED,
  SCAN_OBSERVATION_RUNNING
]);
const SCAN_OBSERVATION_STATE_BY_STATUS = Object.freeze({
  Queued: SCAN_OBSERVATION_QUEUED,
  Running: SCAN_OBSERVATION_RUNNING,
  Completed: SCAN_OBSERVATION_TERMINAL,
  "Completed With Warnings": SCAN_OBSERVATION_TERMINAL,
  Failed: SCAN_OBSERVATION_TERMINAL
});
const SCANNER_FAMILY_OMITTED_STATES = new Set([
  "skipped",
  "selected_scan_omitted"
]);
const SCANNER_FAMILY_ISSUE_STATES = new Set([
  "not_returned",
  "unsupported",
  "scanner_error",
  "unavailable",
  "unknown"
]);
const SCANNER_FAMILY_LIMITED_EVIDENCE_STATES = new Set([
  "not_returned",
  "scanner_error",
  "unavailable",
  "unknown"
]);
const DOMAIN_SCANNER_FAMILIES = Object.freeze({
  [IDENTITY_ACCESS_SECTION]: Object.freeze([
    "api_access",
    "auth_sessions",
    "data_exfiltration",
    "delegated_admin",
    "identity_policy_drift",
    "login_access",
    "login_history",
    "oauth_tokens",
    "permission_risk",
    "user_security"
  ]),
  [INTEGRATION_SURFACE_TAB]: Object.freeze([
    "certificates",
    "connected_apps",
    "external_endpoints",
    "named_credentials",
    "site_exposure"
  ]),
  [ENTITLEMENTS_ASSETS_TAB]: Object.freeze([
    "package_licences",
    "permission_set_licences",
    "salesforce_user_licences"
  ])
});
const SCANNER_FAMILY_EVIDENCE_READ_FAILURE_REASON_CODE =
  "family_evidence_read_failed";
const SCANNER_FAMILY_EVIDENCE_READ_FAILURE_LIMITATION =
  "Some retained scanner-family evidence could not be read for this scan. Affected families are shown as Unknown and no clean or zero result is implied.";
const SCANNER_FAMILY_EVIDENCE_READ_FAILURE_NEXT_ACTION =
  "Reopen the dashboard for this scan. If the limitation persists, review least-privilege read access to retained scan evidence for this persona.";
const SCANNER_FAMILY_EVIDENCE_READ_WARNING_MAX_COUNT = 20;
const SCANNER_FAMILY_EVIDENCE_READ_FAILURE_PRESENTATION = Object.freeze({
  limitation: SCANNER_FAMILY_EVIDENCE_READ_FAILURE_LIMITATION,
  nextAction: SCANNER_FAMILY_EVIDENCE_READ_FAILURE_NEXT_ACTION
});
const GENERIC_SCANNER_ERROR_REASON_PRESENTATION = Object.freeze({
  cause: "The scanner did not complete reliably.",
  nextAction:
    "Review the safe scan error and source access, then rerun the complete scan."
});
const SCANNER_ERROR_REASON_PRESENTATIONS = Object.freeze({
  source_query_failed: Object.freeze({
    cause: "The scanner could not complete a source query.",
    nextAction:
      "Review least-privilege object and field access for the scanning persona, then rerun the complete scan."
  }),
  source_visibility_limited: Object.freeze({
    cause: "The scanner could not read all required source evidence.",
    nextAction:
      "Review object and field visibility for the scanning persona, then rerun the complete scan."
  }),
  dependency_unavailable: Object.freeze({
    cause: "A required scanner dependency was unavailable.",
    nextAction:
      "Verify the Security_Observatory_Self Named Credential and documented Tooling prerequisites, then rerun the complete scan."
  }),
  family_execution_failed: GENERIC_SCANNER_ERROR_REASON_PRESENTATION
});

function resolveScannerErrorReasonPresentation(evidenceState, safeReasonCode) {
  if (evidenceState !== "scanner_error") {
    return null;
  }

  const reasonCode = typeof safeReasonCode === "string" ? safeReasonCode : "";

  return Object.prototype.hasOwnProperty.call(
    SCANNER_ERROR_REASON_PRESENTATIONS,
    reasonCode
  )
    ? SCANNER_ERROR_REASON_PRESENTATIONS[reasonCode]
    : GENERIC_SCANNER_ERROR_REASON_PRESENTATION;
}

function resolveScannerFamilyEvidenceReadFailurePresentation(
  evidenceState,
  safeReasonCode
) {
  return evidenceState === "unknown" &&
    safeReasonCode === SCANNER_FAMILY_EVIDENCE_READ_FAILURE_REASON_CODE
    ? SCANNER_FAMILY_EVIDENCE_READ_FAILURE_PRESENTATION
    : null;
}

function lowerCaseSentenceStart(value) {
  return value ? `${value.charAt(0).toLowerCase()}${value.slice(1)}` : "";
}

const SCANNER_FAMILY_STATE_CONFIG = {
  observed: {
    label: "Evidence returned",
    message:
      "This included scanner family returned usable evidence for this scan.",
    className:
      "scanner-family-status-badge scanner-family-status-badge-observed",
    itemClassName: "scanner-family-status-item scanner-family-status-observed"
  },
  zero_observed: {
    label: "Zero observed",
    message: "This included scanner family returned an explicit zero result.",
    className:
      "scanner-family-status-badge scanner-family-status-badge-zero-observed",
    itemClassName:
      "scanner-family-status-item scanner-family-status-zero-observed"
  },
  not_returned: {
    label: "Scanner issue",
    reason: "expected scanner output was not retained.",
    message:
      "Evidence unavailable: the expected scanner-family output was not retained. Next action: review the selected scan status and scanner access, then rerun the complete scan.",
    className:
      "scanner-family-status-badge scanner-family-status-badge-not-determined",
    itemClassName:
      "scanner-family-status-item scanner-family-status-not-determined"
  },
  skipped: {
    label: "Not assessed",
    reason: "evidence was not retained for this selected scan.",
    message:
      "Evidence unavailable: this retained scan does not contain usable output for the scanner family. Next action: review the retained evidence level and run a current complete scan if deeper evidence is required.",
    className:
      "scanner-family-status-badge scanner-family-status-badge-not-determined",
    itemClassName:
      "scanner-family-status-item scanner-family-status-not-determined"
  },
  selected_scan_omitted: {
    label: "Not assessed",
    reason: "evidence was not retained for this selected scan.",
    message:
      "Evidence unavailable: this retained scan does not contain usable output for the scanner family. Next action: review the retained evidence level and run a current complete scan if deeper evidence is required.",
    className:
      "scanner-family-status-badge scanner-family-status-badge-not-determined",
    itemClassName:
      "scanner-family-status-item scanner-family-status-not-determined"
  },
  scanner_error: {
    label: "Scanner issue",
    reason: lowerCaseSentenceStart(
      GENERIC_SCANNER_ERROR_REASON_PRESENTATION.cause
    ),
    message: `Evidence unavailable: the scanner did not return reliable retained output. Next action: ${GENERIC_SCANNER_ERROR_REASON_PRESENTATION.nextAction}`,
    className:
      "scanner-family-status-badge scanner-family-status-badge-unknown-error",
    itemClassName:
      "scanner-family-status-item scanner-family-status-unknown-error"
  },
  unavailable: {
    label: "Scanner issue",
    reason: "the source query was unavailable.",
    message:
      "Evidence unavailable: the source could not be queried or verified. Next action: review least-privilege source access and required setup, then rerun the complete scan.",
    className:
      "scanner-family-status-badge scanner-family-status-badge-unknown-error",
    itemClassName:
      "scanner-family-status-item scanner-family-status-unknown-error"
  },
  unsupported: {
    label: "Scanner issue",
    reason: "the source is unsupported in the current org context.",
    message:
      "Evidence unavailable: the source is not supported for the current org, edition, API or permission context. Next action: verify the documented source prerequisites and review the evidence manually in Salesforce Setup.",
    className:
      "scanner-family-status-badge scanner-family-status-badge-not-determined",
    itemClassName:
      "scanner-family-status-item scanner-family-status-not-determined"
  },
  unknown: {
    label: "Scanner issue",
    reason: "no structured source status was retained.",
    message:
      "Evidence unavailable: no structured scanner-family status was retained. Next action: review the selected scan status and run a current complete scan before relying on this evidence area.",
    className:
      "scanner-family-status-badge scanner-family-status-badge-unknown-error",
    itemClassName:
      "scanner-family-status-item scanner-family-status-unknown-error"
  }
};
const SCANNER_FAMILY_LABELS = {
  connected_apps: "Connected Apps",
  oauth_tokens: "OAuth Tokens",
  user_security: "User Security",
  auth_sessions: "Auth Sessions",
  login_history: "Login History",
  identity_policy_drift: "Identity Policy Drift",
  delegated_admin: "Delegated Admin",
  login_access: "Login Access",
  health_check: "Health Check",
  certificates: "Certificates",
  named_credentials: "Named Credentials",
  site_exposure: "Sites and Experience",
  api_access: "API Access",
  external_endpoints: "External Endpoints",
  setup_audit: "Setup Audit Trail",
  data_exfiltration: "Data Exposure Permissions",
  permission_risk: "Permission Risk",
  package_licences: "Package Licence Capacity",
  permission_set_licences: "Permission Set Licences",
  salesforce_user_licences: "Salesforce User Licences"
};
const PERMISSION_RISK_COVERAGE_SOURCE_LABELS = {
  "permission_risk.permission_set_source_coverage_gap": "Permission Set",
  "permission_risk.permission_set_source_coverage_limited": "Permission Set",
  "permission_risk.profile_source_coverage_gap": "Profile",
  "permission_risk.profile_source_coverage_limited": "Profile",
  "permission_risk.permission_set_group_visibility_gap_count":
    "Permission Set Group",
  "permission_risk.permission_set_group_source_visibility_limited":
    "Permission Set Group"
};
const PERMISSION_RISK_REASON_CONFIG = {
  permission_fields_not_discoverable: {
    cause: "required high-risk permission fields were not discoverable safely",
    nextAction:
      "verify API v67 field availability and least-privilege field read access, then rerun the complete scan."
  },
  source_query_unavailable: {
    cause: "the required read-only source query did not complete",
    nextAction:
      "verify least-privilege object and field read access, then rerun the complete scan."
  },
  permission_set_group_component_unavailable: {
    sourceLabel: "Permission Set Group",
    cause: "Permission Set Group component visibility was unavailable",
    nextAction:
      "verify the documented Permission Set Group source prerequisites, then rerun the complete scan."
  },
  permission_set_group_component_query_unavailable: {
    sourceLabel: "Permission Set Group",
    cause: "the Permission Set Group component query did not complete",
    nextAction:
      "verify least-privilege component visibility, then rerun the complete scan."
  },
  permission_set_group_component_unresolved: {
    sourceLabel: "Permission Set Group",
    cause: "risky Permission Set Group components could not be resolved safely",
    nextAction:
      "review Permission Set Group component visibility, then rerun the complete scan."
  },
  permission_set_group_name_unavailable: {
    sourceLabel: "Permission Set Group",
    cause:
      "one or more Permission Set Group names could not be resolved safely",
    nextAction:
      "review Permission Set Group metadata visibility, then rerun the complete scan."
  },
  permission_set_assignment_query_unavailable: {
    sourceLabel: "Permission Set Assignment",
    cause: "Permission Set assignment attribution did not complete",
    nextAction:
      "verify least-privilege assignment visibility, then rerun the complete scan."
  },
  permission_set_group_assignment_query_unavailable: {
    sourceLabel: "Permission Set Group Assignment",
    cause:
      "direct Permission Set Group assignment attribution did not complete",
    nextAction:
      "verify the documented group-assignment source prerequisites, then rerun the complete scan."
  },
  permission_set_group_assignment_link_unavailable: {
    sourceLabel: "Permission Set Group Assignment",
    cause: "a safe assignee-to-group attribution path was unavailable",
    nextAction:
      "review the supported Permission Set Group attribution paths, then rerun the complete scan."
  },
  source_visibility_limited: {
    cause: "source visibility was limited",
    nextAction:
      "review documented least-privilege source prerequisites, then rerun the complete scan."
  },
  coverage_limited: {
    cause: "source coverage was limited",
    nextAction:
      "review documented least-privilege source prerequisites, then rerun the complete scan."
  }
};
const PERMISSION_RISK_DEFAULT_REASON_CONFIG = {
  cause: "source coverage was limited",
  nextAction:
    "review documented least-privilege source prerequisites, then rerun the complete scan."
};
const PERMISSION_RISK_DETAIL_SOURCE_LABELS = {
  permissionset: "Permission Set",
  permissionsetassignment: "Permission Set Assignment",
  permissionsetgroup: "Permission Set Group",
  permissionsetgroupassignment: "Permission Set Group Assignment",
  permissionsetgroupcomponent: "Permission Set Group",
  profile: "Profile"
};
const METRIC_SCANNER_FAMILY_RULES = [
  {
    familyKey: "connected_apps",
    prefixes: ["connected_apps."]
  },
  {
    familyKey: "oauth_tokens",
    prefixes: ["oauth."]
  },
  {
    familyKey: "user_security",
    prefixes: ["users."]
  },
  {
    familyKey: "auth_sessions",
    prefixes: ["auth_sessions.", "sessions."]
  },
  {
    familyKey: "login_history",
    prefixes: ["logins."]
  },
  {
    familyKey: "identity_policy_drift",
    prefixes: ["identity."]
  },
  {
    familyKey: "delegated_admin",
    prefixes: ["delegated_admin."]
  },
  {
    familyKey: "login_access",
    prefixes: ["login_access."]
  },
  {
    familyKey: "health_check",
    prefixes: ["healthcheck."]
  },
  {
    familyKey: "certificates",
    prefixes: ["certificate.", "certificates."]
  },
  {
    familyKey: "named_credentials",
    prefixes: [
      "namedcredential.",
      "named_credential.",
      "named_credentials.",
      "externalcredential.",
      "external_credential.",
      "external_credentials."
    ]
  },
  {
    familyKey: "site_exposure",
    prefixes: ["site.", "sites.", "experiencecloud.", "experience_cloud."]
  },
  {
    familyKey: "api_access",
    prefixes: ["api_access."]
  },
  {
    familyKey: "external_endpoints",
    prefixes: ["external_endpoints.", "externalendpoints."]
  },
  {
    familyKey: "setup_audit",
    prefixes: ["setup_audit.", "setupaudit."]
  },
  {
    familyKey: "data_exfiltration",
    prefixes: ["data_exfiltration.", "data_exposure."]
  },
  {
    familyKey: "permission_risk",
    prefixes: ["permission_risk."]
  },
  {
    familyKey: "package_licences",
    prefixes: ["package_licences.", "package_licenses."]
  },
  {
    familyKey: "permission_set_licences",
    prefixes: ["permission_set_licences.", "permission_set_licenses."]
  },
  {
    familyKey: "salesforce_user_licences",
    prefixes: ["salesforce_user_licences.", "salesforce_user_licenses."]
  }
];
const SOURCE_SCANNER_FAMILY_RULES = [
  {
    familyKey: "connected_apps",
    values: ["connectedapp", "connectedapps", "connectedapplication"]
  },
  {
    familyKey: "oauth_tokens",
    values: ["oauth", "oauthtoken", "oauthusage"]
  },
  {
    familyKey: "user_security",
    values: ["user", "users"]
  },
  {
    familyKey: "auth_sessions",
    values: ["authsession", "authsessions", "session", "sessions"]
  },
  {
    familyKey: "login_history",
    values: ["loginhistory", "loginhistories", "login"]
  },
  {
    familyKey: "identity_policy_drift",
    values: ["identity", "identitypolicy", "identitypolicydrift"]
  },
  {
    familyKey: "delegated_admin",
    values: ["delegatedadmin", "delegatedadministration", "delegatedgroup"]
  },
  {
    familyKey: "login_access",
    values: ["loginaccess", "userlogin"]
  },
  {
    familyKey: "health_check",
    values: ["healthcheck", "securityhealthcheck", "securityhealthcheckrisks"]
  },
  {
    familyKey: "certificates",
    values: ["certificate", "certificates"]
  },
  {
    familyKey: "named_credentials",
    values: [
      "namedcredential",
      "namedcredentials",
      "externalcredential",
      "externalcredentials"
    ]
  },
  {
    familyKey: "external_endpoints",
    values: [
      "externalendpoint",
      "externalendpoints",
      "remoteproxy",
      "remotesitesetting",
      "corswhitelistentry",
      "crossoriginresourcesharingorigin",
      "csptrustedsite",
      "contentsecuritypolicytrustedsite"
    ]
  },
  {
    familyKey: "site_exposure",
    values: [
      "site",
      "sites",
      "experiencecloud",
      "experiencecloudsite",
      "experiencecloudnetwork",
      "network"
    ]
  },
  {
    familyKey: "permission_set_licences",
    values: [
      "permissionsetlicense",
      "permissionsetlicenses",
      "permissionsetlicence",
      "permissionsetlicences"
    ]
  },
  {
    familyKey: "package_licences",
    values: [
      "packagelicense",
      "packagelicenses",
      "packagelicence",
      "packagelicences",
      "managedpackage"
    ]
  },
  {
    familyKey: "salesforce_user_licences",
    values: [
      "userlicense",
      "userlicenses",
      "userlicence",
      "userlicences",
      "salesforceuserlicense",
      "salesforceuserlicenses",
      "salesforceuserlicence",
      "salesforceuserlicences"
    ]
  },
  {
    familyKey: "permission_risk",
    values: [
      "permissionset",
      "permissionsets",
      "permissionsetgroup",
      "permissionsetgroups",
      "profile",
      "profiles",
      "profilepermissionset",
      "highriskpermission",
      "highriskpermissions"
    ]
  },
  {
    familyKey: "setup_audit",
    values: ["setupaudit", "setupaudittrail", "setupauditrail"]
  },
  {
    familyKey: "api_access",
    values: ["apiaccess", "apienabled"]
  },
  {
    familyKey: "data_exfiltration",
    values: ["dataexfiltration", "dataexposure", "viewallmodifyalldata"]
  }
];
const ADMIN_CONFIGURATION_HELP_TEXT =
  "Saved value is the organisation setting. Currently applied is the value used after validation and safety limits.";
const COMPARISON_HELP_SOURCE =
  "Stored Security_Scan__c, Security_Metric__c, Security_Finding__c and security inventory snapshot comparison output";
const COMPARISON_HELP_VALIDATION =
  "compare compatible scans from the same source-org context and review matching dashboard drill-down rows";
const FINDING_EVIDENCE_HELP_SOURCE =
  "Latest stored Security_Finding__c records and joined safe Security_Scan_Detail__c rows where available";
const FINDING_EVIDENCE_VERIFY_PATH =
  "Review latest Observatory scan findings and matching safe drill-down rows in this dashboard";
const METRIC_DETAIL_HELP_MEASURES =
  "safe retained Observatory metric detail rows or safe lazy detail rows for the selected metric";
const SETUP_AUDIT_LOWER_BOUND_LIMITATION =
  "The 90-day Setup Audit Trail source exceeded 1,000 rows. Only the newest 1,000 were evaluated; all persisted counts are lower bounds, and zero does not establish absence.";
const METRIC_DETAIL_HELP_LIMITATION =
  "Rows are advisory retained Observatory evidence and are not proof of full Security Benchmark for Salesforce coverage";
const METRIC_DETAIL_HELP_VALUE_ADD =
  "Keeps selected metric evidence, safe drill-down rows, search, pagination, export and source-link context together";
const LIVE_POSTURE_DETAIL_HELP_SOURCE =
  "Live read-only Observatory posture query for the selected live card, using safe generated rows only";
const LIVE_POSTURE_DETAIL_VERIFY_PATH =
  "Review the selected current live posture card and safe detail rows in this dashboard";
const EXPLAINABILITY_ALIGNMENT_PENDING_SBS_MAPPING = "Pending SBS Mapping";
const EXPLAINABILITY_ALIGNMENT_REFERENCE_NOT_MAPPED = "Not Mapped";
const EXPLAINABILITY_ALIGNMENT_EXTENDED_CHECK = "Extended Check";
const EXPLAINABILITY_COVERAGE_NOT_COVERED = "Not Covered";
const EXPLAINABILITY_COVERAGE_EXTENDED_CHECK = "Extended Check";
const EXPLAINABILITY_POSTURE_AVAILABLE = "Available";
const EXPLAINABILITY_POSTURE_NOT_DETERMINED = "Not Determined";
const COMPARISON_EVIDENCE_CAVEAT_TEXT =
  "Comparison evidence may be incomplete. One or more compared scans has warnings, errors or incomplete scanner evidence. Review scan status before relying on comparison deltas.";
const METRIC_SCANNER_FAMILY_STATE_CONFIG = {
  observed: {
    label: "Observed",
    title:
      "Structured scanner-family evidence was retained for this family. Evidence availability only.",
    className: "metric-evidence-state metric-evidence-state-observed"
  },
  zero_observed: {
    label: "Zero observed",
    title:
      "The scanner returned an explicit zero result. This is different from missing evidence.",
    className: "metric-evidence-state metric-evidence-state-zero-observed"
  },
  not_returned: {
    label: "Not assessed \u2014 expected scanner output was not retained.",
    title:
      "Cause: expected scanner output was not retained. Evidence unavailable: reliable retained output for this family. Next action: review the selected scan and source access, then rerun the complete scan.",
    className: "metric-evidence-state metric-evidence-state-not-returned"
  },
  unsupported: {
    label: "Not assessed \u2014 the source is unsupported in this org context.",
    title:
      "Cause: the source is unsupported for the current org context. Evidence unavailable: reliable retained output for this family. Next action: verify documented prerequisites and review the source manually in Salesforce Setup.",
    className: "metric-evidence-state metric-evidence-state-unsupported"
  },
  skipped: {
    label:
      "Not assessed \u2014 evidence was not retained for this selected scan.",
    title:
      "Cause: evidence was not retained for this selected scan. Evidence unavailable: usable retained output for this family. Next action: review the evidence level and run a current complete scan if deeper evidence is required.",
    className: "metric-evidence-state metric-evidence-state-skipped"
  },
  scanner_error: {
    label: "Not assessed \u2014 the scanner did not complete reliably.",
    title:
      "Cause: the scanner did not complete reliably. Evidence unavailable: reliable retained output for this family. Next action: review the safe scan error and source access, then rerun the complete scan.",
    className: "metric-evidence-state metric-evidence-state-scanner-error"
  },
  unavailable: {
    label: "Not assessed \u2014 the source query was unavailable.",
    title:
      "Cause: the source query was unavailable. Evidence unavailable: verified retained output for this family. Next action: review least-privilege source access and required setup, then rerun the complete scan.",
    className: "metric-evidence-state metric-evidence-state-unavailable"
  },
  unknown: {
    label: "Not assessed \u2014 no structured source status was retained.",
    title:
      "Cause: no structured source status was retained. Evidence unavailable: verified retained output for this family. Next action: review the selected scan status and run a current complete scan before relying on this evidence area.",
    className: "metric-evidence-state metric-evidence-state-unknown"
  }
};
const SCANNER_FAMILY_EVIDENCE_CAVEAT_TEXT_BY_STATE = {
  observed:
    "Structured scanner-family evidence was retained for this family. Evidence availability only.",
  zero_observed:
    "The scanner returned an explicit zero result. This is different from missing evidence.",
  not_returned:
    "Not assessed \u2014 expected scanner output was not retained. Evidence unavailable: reliable retained output for this family. Next action: review the selected scan and source access, then rerun the complete scan.",
  unsupported:
    "Not assessed \u2014 the source is unsupported in this org context. Evidence unavailable: reliable retained output for this family. Next action: verify documented prerequisites and review the source manually in Salesforce Setup.",
  skipped:
    "Not assessed \u2014 evidence was not retained for this selected scan. Evidence unavailable: usable retained output for this family. Next action: review the evidence level and run a current complete scan if deeper evidence is required.",
  scanner_error:
    "Not assessed \u2014 the scanner did not complete reliably. Evidence unavailable: reliable retained output for this family. Next action: review the safe scan error and source access, then rerun the complete scan.",
  unavailable:
    "Not assessed \u2014 the source query was unavailable. Evidence unavailable: verified retained output for this family. Next action: review least-privilege source access and required setup, then rerun the complete scan.",
  unknown:
    "Not assessed \u2014 no structured source status was retained. Evidence unavailable: verified retained output for this family. Next action: review the selected scan status and run a current complete scan before relying on this evidence area."
};
const SOURCE_DETAIL_RETENTION_DEPTH_LIMITATION =
  "Retained source evidence is limited by Top Issues. Run Balanced or Everything to review the complete source list.";
const METRIC_CSV_SCANNER_FAMILY_CAVEAT_CONFIG = {
  ...SCANNER_FAMILY_EVIDENCE_CAVEAT_TEXT_BY_STATE,
  observed: "",
  zero_observed: ""
};
const METRIC_DETAILS_SCANNER_FAMILY_CAVEAT_CONFIG = {
  observed: null,
  zero_observed: null,
  not_returned: {
    text: "Not assessed \u2014 expected scanner output was not retained. Evidence unavailable: reliable retained output for this family. Next action: review the selected scan and source access, then rerun the complete scan.",
    className:
      "metric-details-evidence-caveat metric-details-evidence-caveat-not-returned"
  },
  unsupported: {
    text: "Not assessed \u2014 the source is unsupported in this org context. Evidence unavailable: reliable retained output for this family. Next action: verify documented prerequisites and review the source manually in Salesforce Setup.",
    className:
      "metric-details-evidence-caveat metric-details-evidence-caveat-unsupported"
  },
  skipped: {
    text: "Not assessed \u2014 evidence was not retained for this selected scan. Evidence unavailable: usable retained output for this family. Next action: review the evidence level and run a current complete scan if deeper evidence is required.",
    className:
      "metric-details-evidence-caveat metric-details-evidence-caveat-skipped"
  },
  scanner_error: {
    text: "Not assessed \u2014 the scanner did not complete reliably. Evidence unavailable: reliable retained output for this family. Next action: review the safe scan error and source access, then rerun the complete scan.",
    className:
      "metric-details-evidence-caveat metric-details-evidence-caveat-scanner-error"
  },
  unavailable: {
    text: "Not assessed \u2014 the source query was unavailable. Evidence unavailable: verified retained output for this family. Next action: review least-privilege source access and required setup, then rerun the complete scan.",
    className:
      "metric-details-evidence-caveat metric-details-evidence-caveat-unavailable"
  },
  unknown: {
    text: "Not assessed \u2014 no structured source status was retained. Evidence unavailable: verified retained output for this family. Next action: review the selected scan status and run a current complete scan before relying on this evidence area.",
    className:
      "metric-details-evidence-caveat metric-details-evidence-caveat-unknown"
  }
};
const METRIC_HELP_BY_SECTION = {
  users: {
    source: "UserSecurityScanner using Salesforce User records",
    validation: "Setup > Users",
    zeroMeaning:
      "Zero means the scanner returned no matching users for this metric.",
    caveat:
      "The result is limited to the user posture represented by this scanner."
  },
  identity: {
    source:
      "IdentityPolicyDriftScanner, DelegatedAdminScanner and LoginAccessScanner using Salesforce identity and access records",
    validation:
      "Setup > Users, Delegated Administration, Profiles and Permission Sets",
    zeroMeaning:
      "Zero means no matching identity condition was returned by the available scanner sources.",
    caveat:
      "Partial or unavailable source visibility must not be interpreted as a clean identity posture."
  },
  sessions: {
    source: "AuthSessionScanner using AuthSession",
    validation: "Setup > Session Management",
    zeroMeaning:
      "Zero means no matching sessions were returned by the AuthSession source.",
    caveat: "No session IDs or raw session values are displayed."
  },
  logins: {
    source: "LoginHistoryScanner using LoginHistory",
    validation: "Setup > Login History",
    zeroMeaning:
      "Zero means no matching login events were returned for the scanner window.",
    caveat:
      "The metric is bounded by Salesforce LoginHistory visibility and the scanner window."
  },
  connectedapp: {
    source: "ConnectedAppScanner using ConnectedApplication",
    validation:
      "Setup > App Manager and Setup > Connected Apps > Manage Connected Apps",
    zeroMeaning:
      "Zero means the ConnectedApplication source returned zero records; it does not mean no OAuth apps are in use.",
    caveat: CONNECTED_APPS_SCANNER_SCOPE_NOTE
  },
  oauth: {
    source:
      "OAuthTokenScanner using retained OAuth authorisation records and observed OAuth usage rows",
    validation: "Setup > Connected Apps OAuth Usage",
    zeroMeaning:
      "Zero means no matching retained OAuth grants or observed OAuth usage rows were returned by the OAuth source.",
    caveat:
      "Observed authorisation evidence is not a current Connected App configuration review."
  },
  apiaccess: {
    source:
      "ApiAccessRiskScanner using Profile and Permission Set API access grants",
    validation: "Setup > Profiles and Setup > Permission Sets",
    zeroMeaning:
      "Zero means no matching API access exposure was returned by the available grant sources.",
    caveat:
      "Incomplete profile or permission-set visibility must be treated as partial rather than clean."
  },
  apienabled: {
    source:
      "ApiAccessRiskScanner using Profile and Permission Set API access grants",
    validation: "Setup > Profiles and Setup > Permission Sets",
    zeroMeaning:
      "Zero means no matching API access exposure was returned by the available grant sources.",
    caveat:
      "Incomplete profile or permission-set visibility must be treated as partial rather than clean."
  },
  dataexposure: {
    source:
      "DataExfiltrationRiskScanner using Profile and Permission Set permission evidence",
    validation: "Setup > Profiles and Setup > Permission Sets",
    zeroMeaning:
      "Zero means no matching broad data-access risk was returned by the available permission sources.",
    caveat:
      "Incomplete profile or permission-set visibility must be treated as partial rather than clean."
  },
  permissionsets: {
    source:
      "PermissionRiskScanner and DataExfiltrationRiskScanner using Profile, Permission Set and assignment evidence",
    validation: "Setup > Permission Sets and Setup > Profiles",
    zeroMeaning:
      "Zero means no matching permission risk was returned by the available scanner sources.",
    caveat:
      "The metric does not prove absence of risk outside the permissions and assignments inspected."
  },
  licences: {
    source:
      "PackageLicenceScanner, PermissionSetLicenceScanner, SalesforceUserLicenceScanner and entitlement comparison output",
    validation:
      "Setup > Company Information, Installed Packages and Permission Set Licenses",
    zeroMeaning:
      "Zero means no matching licence or entitlement condition was returned by the relevant source.",
    caveat:
      "Unavailable assignment counts remain unknown and are not converted into a clean zero."
  },
  namedcredentials: {
    source:
      "NamedCredentialScanner and ExternalEndpointScanner using Tooling API metadata",
    validation:
      "Setup > Named Credentials, External Credentials and Remote Site Settings",
    zeroMeaning:
      "Zero means the available metadata source returned no matching records.",
    caveat:
      "Unavailable or partial Tooling API visibility is not a clean posture result."
  },
  namedcredentialsandendpoints: {
    source:
      "NamedCredentialScanner and ExternalEndpointScanner using Tooling API metadata",
    validation:
      "Setup > Named Credentials, External Credentials and Remote Site Settings",
    zeroMeaning:
      "Zero means the available metadata source returned no matching credential or endpoint records.",
    caveat:
      "Unavailable or partial Tooling API visibility is not a clean posture result."
  },
  externalcredentials: {
    source: "NamedCredentialScanner using Tooling API metadata",
    validation: "Setup > Named Credentials > External Credentials",
    zeroMeaning:
      "Zero means the available metadata source returned no matching External Credential records.",
    caveat: "No secrets, principals or credential values are displayed."
  },
  certificates: {
    source: "CertificateScanner using Tooling API certificate metadata",
    validation: "Setup > Certificate and Key Management",
    zeroMeaning:
      "Zero means the certificate source returned no matching certificate condition.",
    caveat: "Certificate bodies and private key material are never displayed."
  },
  sites: {
    source: "SiteExposureScanner using Salesforce Site records",
    validation: "Setup > Sites",
    zeroMeaning:
      "Zero means no matching Site exposure was returned by the scanner source.",
    caveat: "The result covers Salesforce Site posture exposed to the scanner."
  },
  experiencecloud: {
    source: "SiteExposureScanner using Experience Cloud Network records",
    validation: "Setup > Digital Experiences > All Sites",
    zeroMeaning:
      "Zero means no matching Experience Cloud exposure was returned by the scanner source.",
    caveat:
      "The result is limited to Network and site posture available to the scanner."
  },
  healthcheck: {
    source:
      "HealthCheckScanner using the SecurityHealthCheck Tooling API source through Security_Observatory_Self",
    validation: "Setup > Health Check",
    zeroMeaning:
      "A displayed score of zero is an observed Health Check score. Auth, permission or source failures are shown as unavailable instead.",
    caveat:
      "Health Check is one Salesforce baseline and is not a complete security assessment."
  },
  setupaudittrail: {
    source: "SetupAuditTrailScanner using Salesforce Setup Audit Trail",
    validation: "Setup > View Setup Audit Trail",
    zeroMeaning:
      "Zero means no matching rows were returned in the inspected Setup Audit Trail window.",
    caveat:
      "The scanner reflects the inspected audit window only and stores sanitised evidence only."
  }
};
const METRIC_HELP_BY_KEY = {
  connectedappstotalcount: {
    meaning:
      "Count of Connected App inventory records returned by ConnectedApplication.",
    source: "ConnectedAppScanner using ConnectedApplication",
    validation:
      "Setup > App Manager and Setup > Connected Apps > Manage Connected Apps",
    zeroMeaning:
      "Zero means the ConnectedApplication source returned zero records. It does not mean no OAuth apps are being used.",
    caveat:
      "External Client Apps are not inventoried in v1. Non-zero OAuth usage with zero inventory is a coverage warning."
  },
  oauthappswithtokenscount: {
    meaning:
      "Count of distinct applications represented by retained OAuth authorisation rows.",
    source: "OAuthTokenScanner using observed OAuth usage rows",
    validation: "Setup > Connected Apps OAuth Usage",
    zeroMeaning:
      "Zero means no matching retained OAuth authorisation rows were returned by the OAuth source.",
    caveat:
      "Observed authorisation rows are not a current Connected App or External Client App configuration review."
  },
  oauthinactiveuserappauthorizationcount: {
    meaning:
      "Count of app authorisations associated with inactive or frozen users.",
    source: "OAuthTokenScanner using OAuthToken and safe user status evidence",
    validation: "Setup > Users and Setup > Connected Apps OAuth Usage",
    zeroMeaning:
      "Zero means no inactive or frozen-user app authorisation was returned by the available OAuth source.",
    caveat: "No tokens or raw session data are displayed."
  },
  oauthinactiveuserauthorizedusercount: {
    meaning:
      "Count of distinct inactive or frozen users associated with retained OAuth grants requiring review.",
    source: "OAuthTokenScanner using OAuthToken and safe user status evidence",
    validation: "Setup > Users and Setup > Connected Apps OAuth Usage",
    zeroMeaning:
      "Zero means no inactive or frozen user associated with a retained OAuth grant was returned by the available OAuth source.",
    caveat: "No tokens or raw session data are displayed."
  }
};
const METRIC_OBSERVATORY_VALUE_ADD_BY_SECTION = {
  users:
    "Adds stored, sanitised user-posture counts and drill-down beyond the raw Salesforce user list.",
  identity:
    "Adds combined identity policy, delegated admin and login-access visibility in one Observatory posture view.",
  sessions:
    "Adds sanitised live-session exposure counts without exposing session identifiers.",
  logins:
    "Adds stored failed-login evidence for drill-down and comparison beyond the transient Login History view.",
  connectedapp:
    "Adds Connected App inventory, OAuth usage correlation and blind-spot visibility in one dashboard card.",
  oauth:
    "Adds retained OAuth grant counts and inactive or frozen-user association evidence that are not visible in one native list.",
  apiaccess:
    "Adds API grant aggregation across profiles and permission sets for compound-risk review.",
  apienabled:
    "Adds API grant aggregation across profiles and permission sets for compound-risk review.",
  dataexposure:
    "Adds broad data-access risk aggregation across profile and permission-set evidence.",
  permissionsets:
    "Adds permission-risk aggregation and source-aware drill-down across profiles, permission sets and assignments.",
  licences:
    "Adds stored licence-capacity and entitlement-comparison evidence for drift review.",
  namedcredentials:
    "Adds stored credential posture and endpoint correlation beyond individual Setup pages.",
  namedcredentialsandendpoints:
    "Adds credential and endpoint correlation beyond isolated metadata pages.",
  externalcredentials:
    "Adds safe External Credential inventory visibility without exposing principals or secrets.",
  certificates:
    "Adds safe certificate lifecycle visibility without exposing certificate bodies or private keys.",
  sites: "Adds stored Site exposure visibility for release-gate review.",
  experiencecloud:
    "Adds stored Experience Cloud exposure visibility for release-gate review.",
  healthcheck:
    "Adds stored Health Check evidence alongside other Observatory posture signals in one dashboard view.",
  setupaudittrail:
    "Adds sanitised audit-window evidence for live posture review without storing raw audit content."
};
const FAILED_LOGIN_METRIC_KEYS = [
  FAILED_LOGIN_ATTEMPTS_METRIC_KEY,
  FAILED_LOGIN_USERS_METRIC_KEY
];
const CONNECTED_APPS_SECTION = "connectedapp";
const CONNECTED_APP_PASSPORT_GENERIC_MATCH_VALUES = new Set([
  "connected app",
  "not captured",
  "source not captured",
  "source record unavailable",
  "unknown",
  "unknown connected app",
  "unnamed source"
]);
const CONNECTED_APP_PASSPORT_FALLBACK_SOURCE_OBJECT_KEYS = new Set([
  "connectedapplication",
  "oauthtoken"
]);
const CONNECTED_APP_PASSPORT_FALLBACK_SCANNER_FAMILY_KEYS = new Set([
  "connected_apps",
  "oauth_tokens"
]);
const FINDINGS_PANEL_TARGET_ID = "findings-tab-panel";
const PHASE_ONE_TAB_CONFIG = [
  {
    key: "overview",
    label: "Overview",
    targetId: "command-centre-panel"
  },
  {
    key: "findings",
    label: "Findings",
    sectionName: SCAN_RESULTS_DRIFT_SECTION,
    targetId: FINDINGS_PANEL_TARGET_ID,
    requiresLatestScan: true
  },
  {
    key: IDENTITY_ACCESS_SECTION,
    label: "Identity & Access",
    targetId: "identity-access-tab-anchor",
    requiresIdentityAccessEvidence: true
  },
  {
    key: INTEGRATION_SURFACE_TAB,
    label: "External Connections",
    targetId: "integration-surface-tab-anchor",
    requiresIntegrationSurfaceEvidence: true
  },
  {
    key: ENTITLEMENTS_ASSETS_TAB,
    label: "Entitlements & Assets",
    targetId: "entitlements-assets-tab-anchor",
    requiresEntitlementsAssetsEvidence: true
  },
  {
    key: "sbsEvidence",
    label: "Evidence & Coverage",
    targetId: "phase-one-sbs-evidence-anchor",
    requiresLatestScan: true
  }
];
const OVERVIEW_TOP_FINDING_LIMIT = 5;
const OVERVIEW_TOP_FINDING_SEVERITY_RANK = {
  critical: 2,
  high: 1
};
const OVERVIEW_PERMISSION_RISK_DEFINITION_KEY_PREFIX =
  "permission_risk.high_risk_permission_set:";
const OVERVIEW_PERMISSION_RISK_GRANT_KEY_PREFIX =
  "permission.high_risk_assignment:";
const OVERVIEW_PERMISSION_RISK_GROUP_CONFIG = {
  permissionset: {
    key: "permission-set-definitions",
    label: "High-risk Permission Sets",
    preference: "definition"
  },
  permissionsetassignment: {
    key: "permission-set-assignments",
    label: "High-risk Permission Set assignments",
    preference: "assignment"
  },
  profile: {
    key: "profile-grants",
    label: "High-risk Profile grants",
    preference: "assignment"
  },
  permissionsetgroup: {
    key: "permission-set-group-grants",
    label: "High-risk Permission Set Group grants",
    preference: "assignment"
  }
};
const OVERVIEW_EXCLUDED_OPERATIONAL_FINDING_FAMILIES = new Set([
  "package_licences",
  "permission_set_licences",
  "salesforce_user_licences"
]);
const OVERVIEW_EXCLUDED_ENTITLEMENT_FINDING_KEYS = new Set([
  ENTITLEMENT_MISSING_ACCESS_METRIC_KEY,
  ENTITLEMENT_OVER_LICENSED_METRIC_KEY,
  ENTITLEMENT_WARNING_METRIC_KEY
]);
const OVERVIEW_EXCLUDED_ENTITLEMENT_FINDING_STATUS_TOKENS = new Set([
  "missing_access",
  "over_licensed",
  "warnings"
]);
const FINDING_DOMAIN_ALL = "all";
const FINDING_DOMAIN_UNCLASSIFIED = "Unclassified";
const FINDING_DOMAIN_CONFIG = [
  {
    key: "identityAccess",
    label: "Identity & Access",
    value: "Identity & Access"
  },
  {
    key: "integrationSurface",
    label: "Integration Surface",
    value: "Integration Surface"
  },
  {
    key: "entitlementsAssets",
    label: "Entitlements & Assets",
    value: "Entitlements & Assets"
  },
  {
    key: "unclassified",
    label: "Unclassified",
    value: FINDING_DOMAIN_UNCLASSIFIED
  }
];
const FINDING_SOURCE_ALL = "all";
const FINDING_SEVERITY_FILTER_ALL = "all";
const FINDING_SCANNER_FAMILY_NOT_CAPTURED = "not_captured";
const FINDING_SEVERITY_CONFIG = [
  {
    key: "critical",
    label: "Critical",
    value: "Critical"
  },
  {
    key: "high",
    label: "High",
    value: "High"
  },
  {
    key: "moderate",
    label: "Medium",
    value: "Moderate"
  }
];
const FINDING_EVIDENCE_GAP_STATES = new Set([
  "not_returned",
  "unsupported",
  "skipped",
  "selected_scan_omitted",
  "scanner_error",
  "unavailable",
  "unknown"
]);
const FINDING_NON_RISK_CHECK_OUTCOMES = new Set([
  "Unknown/Error",
  "Unknown",
  "Error",
  "Unavailable",
  "Not assessed"
]);
const FINDING_SEVERITY_INITIAL_VISIBLE_LIMIT = 10;
const FINDING_SEVERITY_VISIBLE_INCREMENT = 10;
const FINDING_DEFAULT_OPEN_DISCLOSURE_SECTIONS = [];
const FINDING_DISCLOSURE_SINCE_LAST_SCAN = "sinceLastScan";
const FINDING_DISCLOSURE_EVIDENCE_GAPS = "evidenceGaps";
const LICENCE_FINDING_GROUP_CONFIG = {
  salesforce_user_licences: {
    key: "salesforce_user_licences",
    label: "Salesforce user licence availability"
  },
  permission_set_licences: {
    key: "permission_set_licences",
    label: "Permission set licence availability"
  }
};
const FINDING_DOMAIN_OPTIONS_BASE = [
  {
    label: "All",
    value: FINDING_DOMAIN_ALL
  },
  ...FINDING_DOMAIN_CONFIG.filter(
    (domain) => domain.value !== FINDING_DOMAIN_UNCLASSIFIED
  ).map((domain) => ({
    label: domain.label,
    value: domain.value
  }))
];
const FINDING_DOMAIN_OPTION_UNCLASSIFIED = {
  label: "Unclassified",
  value: FINDING_DOMAIN_UNCLASSIFIED
};
const FINDING_FILTER_ALL_LABEL = "All";
const FINDING_QUEUE_FILTERED_LABEL = "Filtered finding counts";
const FINDING_QUEUE_SELECTED_SCAN_LABEL = "Selected scan finding counts";
const FINDING_DEFAULT_ACTION_LABEL = "Open details";
const FINDING_EMPTY_ROW_MESSAGE =
  "No findings matched this severity and filter set.";
const FINDING_CRITICAL_EMPTY_ROW_MESSAGE =
  "No Critical findings were returned for this scan.";
const FINDING_EVIDENCE_GAP_EMPTY_MESSAGE =
  "No scanner-family evidence gaps matched the current scanner family filter.";
const FINDING_SINCE_LAST_SCAN_EMPTY_MESSAGE =
  "No previous completed scan is available for comparison.";
const FINDING_HEALTH_CHECK_SETUP_TEXT = "Open Health Check in Salesforce Setup";
const FINDING_HEALTH_CHECK_CARD_NOTE =
  "Saved source counts; retained detail may be limited by scan level.";
const FINDING_DOMAIN_FILTER_LABELS = new Map(
  FINDING_DOMAIN_OPTIONS_BASE.concat(FINDING_DOMAIN_OPTION_UNCLASSIFIED).map(
    (option) => [option.value, option.label]
  )
);
const FINDING_SOURCE_HEALTH_CHECK_KEYS = new Set([
  "health_check",
  "healthcheck",
  "securityhealthcheck",
  "security_health_check"
]);
const FINDING_HEALTH_CHECK_RISK_METRIC_KEYS = [
  "healthcheck.risk_count",
  "healthcheckriskcount"
];
const FINDING_HEALTH_CHECK_HIGH_RISK_METRIC_KEYS = [
  "healthcheck.high_risk_count",
  "healthcheckhighriskcount"
];
const FINDING_HEALTH_CHECK_REVIEW_METRIC_KEYS = [
  "healthcheck.informational_review_count",
  "healthcheckinformationalreviewcount"
];
const FINDING_HEALTH_CHECK_METRIC_FALLBACK_LABEL = "Not captured";
const FINDING_SINCE_LAST_SCAN_RESOLVED_STATUSES = ["Resolved"];
const FINDING_SINCE_LAST_SCAN_INVENTORY_STATUSES = ["Removed"];
const COMPARISON_LATEST_METRIC_HIGHLIGHTS_TARGET_ID =
  "comparison-latest-metric-highlights";
const COMPARISON_LATEST_FINDING_HIGHLIGHTS_TARGET_ID =
  "comparison-latest-finding-highlights";
const COMPARISON_SELECTED_METRIC_HIGHLIGHTS_TARGET_ID =
  "selected-comparison-metric-highlights";
const COMPARISON_SELECTED_FINDING_HIGHLIGHTS_TARGET_ID =
  "selected-comparison-finding-highlights";
const COMPARISON_SELECTED_SECURITY_INVENTORY_HIGHLIGHTS_TARGET_ID =
  "selected-comparison-security-inventory-highlights";
const COMPARISON_FINDING_STAT_KEYS = [
  "new-findings",
  "resolved-findings",
  "repeated-findings",
  "worsened-findings",
  "improved-findings"
];
const COMPARISON_SECURITY_INVENTORY_STAT_KEYS = [
  "new-assets",
  "removed-assets",
  "changed-assets"
];
const FINDING_TABLE_COLUMNS = [
  "Severity",
  "Finding",
  "Scanner family",
  "Security area",
  "Open details"
];
const FINDING_TABLE_COLUMNS_WITH_EVIDENCE_STATE = [
  "Severity",
  "Finding",
  "Scanner family",
  "Security area",
  "Evidence state",
  "Open details"
];
const FINDING_EVIDENCE_GAP_COLUMNS = [
  "Scanner family",
  "Evidence state",
  "Action"
];
const FINDING_SINCE_LAST_SCAN_COLUMNS = [
  "Change",
  "Finding or security inventory",
  "Severity",
  "Context"
];
const FINDING_SOURCE_ROUTE_LABEL = "Review evidence";
const FINDING_DRIFT_DEFAULT_LABEL = "Latest scan";
const FINDING_DRIFT_RESOLVED_LABEL = "Resolved";
const FINDING_DRIFT_NEW_LABEL = "New";
const FINDING_DRIFT_CHANGED_LABEL = "Changed";
const FINDING_DRIFT_UNKNOWN_LABEL = "Not compared";
const FINDING_COMPARISON_STATUSES_BY_TITLE = new Map([
  ["resolved", FINDING_DRIFT_RESOLVED_LABEL],
  ["new", FINDING_DRIFT_NEW_LABEL],
  ["worsened", FINDING_DRIFT_CHANGED_LABEL],
  ["improved", FINDING_DRIFT_CHANGED_LABEL],
  ["repeated", FINDING_DRIFT_DEFAULT_LABEL]
]);
const FINDING_DOMAIN_CONFIG_BY_VALUE = new Map(
  FINDING_DOMAIN_CONFIG.map((domain) => [domain.value, domain])
);
const FINDING_SEVERITY_CONFIG_BY_VALUE = new Map(
  FINDING_SEVERITY_CONFIG.map((severity) => [severity.value, severity])
);
const FINDING_DOMAIN_UNCLASSIFIED_CONFIG = FINDING_DOMAIN_CONFIG_BY_VALUE.get(
  FINDING_DOMAIN_UNCLASSIFIED
);
const FINDING_DOMAIN_FILTER_LABEL_FALLBACK = FINDING_FILTER_ALL_LABEL;
const FINDING_SOURCE_FILTER_LABEL_FALLBACK = FINDING_FILTER_ALL_LABEL;
const FINDING_SEVERITY_EMPTY_COUNTS = FINDING_SEVERITY_CONFIG.map(
  (severity) => ({
    ...severity,
    rows: []
  })
);
const FINDING_CHECK_STATUS_ROUTE_TAB = "sbsEvidence";
const FINDING_DOMAIN_FILTER_ALL_VALUE = FINDING_DOMAIN_ALL;
const FINDING_SOURCE_FILTER_ALL_VALUE = FINDING_SOURCE_ALL;
const FINDING_CARD_COUNT_SELECTED_SCAN_LABEL = "selected scan";
const FINDING_CARD_COUNT_FILTERED_LABEL = "active filters";
const FINDING_SBS_EXTENDED_DISPLAY = "Pending Mapping";
const CHECK_OUTCOME_LABELS = [
  "Risk evidence",
  "No risk evidence surfaced",
  "Unknown/Error",
  "Unknown",
  "Error",
  "Unavailable",
  "Not assessed"
];
const COVERAGE_TYPE_LABELS = [
  "Automated",
  "Partial Evidence",
  "Manual Required",
  "Not Covered",
  "Extended Check"
];
const DEFAULT_FINDING_REVIEW_STATUS = "New";
const FINDING_REVIEW_STATUS_OPTIONS = [
  { label: "New", value: "New" },
  { label: "Reviewed", value: "Reviewed" },
  { label: "Accepted Risk", value: "Accepted Risk" },
  { label: "False Positive", value: "False Positive" },
  { label: "Needs Action", value: "Needs Action" }
];
const SCHEDULED_SCAN_FREQUENCY_OPTIONS = [
  { label: "Weekly", value: "Weekly" },
  { label: "Monthly", value: "Monthly" }
];
const SCHEDULED_SCAN_HELP_TEXT =
  "Scans run automatically only while a schedule is enabled.";
const SCHEDULED_SCAN_STORAGE_WARNING =
  "Scheduled and manual scans use the same retention setting.";
const SCAN_RECOVERY_HELP_TEXT =
  "Whether a scan is currently running or queued. Recovery clears a scan that has stalled.";
const PRODUCT_RAIL_OVERVIEW = "overview";
const PRODUCT_RAIL_PROJECT_INFORMATION = "projectInformation";
const PRODUCT_RAIL_SETTINGS = "settings";
const PROJECT_INFORMATION_GITHUB_URL =
  "https://github.com/Fortmilo/security-observatory";
const OBSERVATORY_RELEASE_VERSION = "v1";
const SBS_DISCLOSURE_EVIDENCE = "evidence";
const SBS_DISCLOSURE_SBS = "sbs";
const DASHBOARD_TRUST_EVIDENCE_HELP_TEXT =
  "Summarises the evidence returned by the latest scan. Caveats mean one or more scanner families were incomplete, unavailable or returned an error.";
const COMPACT_TRUST_STATUS_HELP_TEXT =
  "Whether the latest scan completed. It does not mean every scanner family returned usable evidence — check Evidence health for that.";
const COMPACT_TRUST_NON_PRODUCTION_ORG_HELP_TEXT =
  "This is a non-production org. Results may differ from production and do not prove production readiness.";
const COMPACT_TRUST_PRODUCTION_HELP_TEXT =
  "This is a production org. Results are advisory and do not prove production readiness.";
const COMPACT_TRUST_UNKNOWN_ORG_HELP_TEXT =
  "Security Observatory could not verify the org classification. Verify it outside the app before relying on these results.";
const TRUST_STATUS_DISPLAY_LABELS = Object.freeze({
  completed: "Completed",
  completedwithwarning: "Completed with warnings",
  completedwithwarnings: "Completed with warnings",
  evidencereturned: "Evidence returned",
  failed: "Failed",
  inprogress: "In Progress",
  limitedevidence: "Limited evidence",
  notcaptured: "Not captured",
  notemitted: "Not emitted",
  partial: "Partial",
  scanerror: "Scan error",
  scannerissue: "Scanner issue",
  statusunavailable: "Status unavailable",
  usable: "Usable",
  usablewithcaveats: "Usable with caveats"
});
const ORG_CLASSIFICATION_DISPLAY_LABELS = Object.freeze({
  developeredition: "Non-production org",
  nonproductiondeveloperedition: "Non-production org",
  production: "Production org",
  productionlike: "Production org",
  salesforcesandbox: "Non-production org",
  sandbox: "Non-production org"
});
const RETENTION_EXPLANATION =
  "This org keeps up to one completed scan. When the limit is reached, the oldest completed scan is deleted before a new scan starts. If the new scan fails, fewer completed scans may remain.";
const FULL_DETAIL_STORAGE_WARNING =
  "Everything stores the most sanitised evidence and uses the most storage.";
const UNSAFE_SETTINGS_RESAVE_MESSAGE =
  "The loaded configuration cannot be safely resaved. Reload the Admin settings before saving.";
const INSTALLED_DEFAULTS_MESSAGE = "This org uses the installed defaults.";
const DORMANT_ORGANISATION_SETTINGS_MESSAGE =
  "This org uses the installed defaults. Your previous settings are saved and can be reapplied.";
const ORGANISATION_SETTINGS_MESSAGE =
  "This org uses its own settings. It will not pick up new packaged defaults from future upgrades.";
const UNREADABLE_SAVED_SETTINGS_MESSAGE =
  "Your saved settings could not be read, so the installed defaults are in use. Try again shortly.";
const INVALID_SAVED_SETTINGS_RECOVERY_MESSAGE =
  "These saved settings are not valid for this version and cannot be saved as-is. Choose Use installed defaults to recover.";
const INVALID_SAVED_SETTINGS_MESSAGE =
  "These saved settings are not valid for this version. Reload the page or ask a Security Observatory administrator to review the configuration.";
const USE_INSTALLED_DEFAULTS_CONFIRMATION =
  "This org will go back to the settings that shipped with the package. Your current settings stay saved and you can reapply them at any time.";
const REAPPLY_PRODUCTION_EVERYTHING_CONFIRMATION =
  "This will re-enable full-detail evidence for this production org. Everything stores the most sanitised evidence and uses the most storage.";
const FORBIDDEN_SETTINGS_TERMS = [
  "runtime override",
  "custom metadata baseline",
  "active record",
  "inactive record",
  "default runtime settings override"
];
const SUPPORTED_SETTINGS_SCAN_CADENCES = new Set([
  "Manual",
  "Monthly",
  "Weekly"
]);
const MIN_SETTINGS_RETENTION_COMPLETED_SCANS = 1;
const MAX_SETTINGS_RETENTION_COMPLETED_SCANS = 10;

function formatEvidenceDetailDisplay(value) {
  const normalisedValue = String(value || "")
    .replaceAll(" ", "")
    .toUpperCase();

  if (normalisedValue === "TOPISSUES") {
    return "Top issues";
  }

  if (normalisedValue === "BALANCED") {
    return "Core posture";
  }

  if (normalisedValue === "EVERYTHING") {
    return "Everything";
  }

  return value;
}

function formatSentenceCaseDisplay(value, fallback) {
  const text = String(value || fallback || "").trim();
  return text.length > 0
    ? `${text.slice(0, 1).toUpperCase()}${text.slice(1).toLowerCase()}`
    : fallback;
}

function normalisePresentationKey(value) {
  return String(value || "")
    .replace(/[^a-z0-9]/giu, "")
    .toLowerCase();
}

function formatTrustStatusDisplay(value, fallback = "Status unavailable") {
  return (
    TRUST_STATUS_DISPLAY_LABELS[normalisePresentationKey(value)] || fallback
  );
}

function formatOrgClassificationDisplay(value) {
  return (
    ORG_CLASSIFICATION_DISPLAY_LABELS[normalisePresentationKey(value)] ||
    "Org classification unavailable"
  );
}
export default class SecurityObservatoryDashboard extends NavigationMixin(
  LightningElement
) {
  assetObject = SECURITY_ASSET_OBJECT;
  assetFields = {
    payType: PAY_TYPE_FIELD,
    vendor: VENDOR_FIELD,
    businessOwner: BUSINESS_OWNER_FIELD,
    technicalOwner: TECHNICAL_OWNER_FIELD,
    renewalDate: RENEWAL_DATE_FIELD,
    purchasedLicenceCount: PURCHASED_LICENCE_COUNT_FIELD,
    assignedLicenceCount: ASSIGNED_LICENCE_COUNT_FIELD,
    licenceModel: LICENCE_MODEL_FIELD,
    notes: NOTES_FIELD,
    purpose: PURPOSE_FIELD,
    reviewStatus: REVIEW_STATUS_FIELD,
    lastReviewedDate: LAST_REVIEWED_DATE_FIELD
  };
  dashboard;
  setupReadiness;
  latestComparison;
  errorMessage;
  comparisonNotice;
  adminConfiguration;
  adminConfigurationError;
  retainedScanHistory = [];
  retainedScanHistoryError;
  selectedRetainedScan;
  scheduledScanStatus;
  scheduledScanError;
  scanRecoveryStatus;
  scanRecoveryError;
  scanRecoveryActionMessage;
  scheduledScanPresetDraft = "Weekly";
  isLoading = true;
  isRefreshingPage = false;
  isComparisonLoading = true;
  isAdminConfigurationLoading = false;
  isRetainedScanHistoryLoading = false;
  isRetainedScanHistoryModalOpen = false;
  isScheduledScanLoading = false;
  isSavingScheduledScan = false;
  isScanRecoveryLoading = false;
  isClosingScanLock = false;
  isRetentionFootprintDetailsOpen = false;
  isSavingSettings = false;
  isUseInstalledDefaultsDialogOpen = false;
  isReapplyProductionEverythingDialogOpen = false;
  settingsSaveError;
  settingsDraft = {};
  isRunningScan = false;
  isPreparingSetupEndpoints = false;
  isVerifyingSetupReadiness = false;
  isRecheckingSetupStatus = false;
  setupRecheckFeedback;
  setupRecheckError;
  setupEndpointPreparationFeedback;
  setupEndpointPreparationError;
  setupCallbackCopyFeedback;
  setupReadinessError;
  setupVerificationFeedback;
  isAssetEditModalOpen = false;
  selectedAsset;
  selectedAssetContext;
  assetOpenRequestSequence = 0;
  isHealthCheckSetupInstructionsOpen = false;
  hasOpenedSetupInstructions = false;
  reviewedSetupSteps = [];
  isLaunchingSetupAuthentication = false;
  setupAuthenticationError;
  isConnectedAppEvidencePassportOpen = false;
  selectedConnectedAppEvidencePassportRow;
  isFindingDrawerOpen = false;
  selectedFinding;
  findingReviewStatus = DEFAULT_FINDING_REVIEW_STATUS;
  findingReviewNotes = "";
  findingRiskAcceptedUntil;
  findingReviewError;
  isSavingFindingReview = false;
  isSourceDetailModalOpen = false;
  selectedSource;
  isMetricDetailsModalOpen = false;
  isLivePostureDetailsModalOpen = false;
  metricDetailSearchTerm = "";
  selectedMetricPageRows = [];
  selectedMetricEvidenceRows = [];
  selectedMetricEvidenceGroups = [];
  selectedMetricUserRows = [];
  selectedMetricEvidenceKind;
  evidenceGroupOpenState = {};
  evidenceParentControlKeys = {};
  evidenceParentControlSequence = 0;
  metricDetailSearchTimer;
  metricDetailSearchResolve;
  metricDetailSearchPending = false;
  selectedLivePostureDetailRows = [];
  selectedMetricNextCursor;
  selectedMetricHasMore = false;
  selectedMetricIsLoading = false;
  selectedMetricError;
  selectedMetricReadFailed = false;
  selectedMetricReadPromise;
  selectedMetricAvailabilityState;
  selectedMetricUnavailableReason;
  entitlementsCurrentAssetRows = [];
  entitlementsCurrentAssetSourceRows = [];
  entitlementsAssetLoadState = "not_loaded";
  entitlementsAssetLoadReason;
  entitlementsAssetSourceLoadState = "not_loaded";
  entitlementsAssetSourceLoadReason;
  entitlementsAssetsLoadPromise;
  entitlementsAssetSourcesLoadPromise;
  isActiveUserCsvExporting = false;
  isGenericMetricCsvExporting = false;
  sbsTraceCoverageFilter = "All";
  sbsTraceOutcomeFilter = "All";
  sbsTraceFamilyFilter = "All";
  sbsTraceDegradedFilter = "All";
  isSbsControlBrowserOpen = false;
  isSbsCurrentRegistryOpen = false;
  isSbsEvidencePanelOpen = false;
  isSbsEvidenceLoading = false;
  hasSuccessfulSbsEvidencePayload = false;
  sbsEvidenceError;
  selectedSbsEvidence;
  sbsEvidenceGroups = [];
  sbsEvidenceTrigger;
  sbsEvidenceTriggerControlKey;
  sbsEvidenceRequestSequence = 0;
  sbsEvidenceRequestedControlKey;
  wiredDashboardResult;
  wiredComparisonResult;
  wiredSbsUploadStatusResult;
  comparisonScanOptions = [];
  hasLoadedComparisonScanOptions = false;
  isComparisonScanOptionsLoading = false;
  comparisonScanOptionsError;
  entitlementComparison;
  entitlementComparisonError;
  isEntitlementComparisonLoading = false;
  hasRequestedEntitlementComparison = false;
  selectedComparisonBaselineScanId;
  selectedComparisonCurrentScanId;
  selectedComparisonResult;
  selectedComparisonError;
  selectedComparisonValidationMessage;
  isSelectedComparisonLoading = false;
  livePosture;
  livePostureError;
  isLivePostureLoading = false;
  hasRequestedLivePosture = false;
  hasRequestedAdminConfiguration = false;
  hasRequestedRetainedScanHistory = false;
  hasRequestedScanRecovery = false;
  automatedFreezeAudit;
  automatedFreezeAuditError;
  isAutomatedFreezeAuditLoading = false;
  hasRequestedAutomatedFreezeAudit = false;
  selectedLivePostureCardKey;
  isLivePostureCsvExporting = false;
  uploadStatus;
  uploadStatusError;
  selectedSbsUploadFileName;
  selectedSbsUploadFileSize;
  sbsUploadResult;
  sbsUploadClientStatusKey;
  sbsUploadClientMessage;
  isSbsUploadUploading = false;
  isSbsUploadDetailsOpen = false;

  connectedAppInventoryColumns = CONNECTED_APP_INVENTORY_COLUMNS;
  usageColumns = USAGE_COLUMNS;
  requiredRoleColumns = REQUIRED_ROLE_COLUMNS;

  activeSections = [];
  activeMetricSections = [];
  activeSbsDisclosureSections = [];
  pendingSbsSectionFocus = false;
  pendingSbsOutcomeTileFocus = null;
  activePhaseOneTab = "overview";
  activeProductRailItem = "";
  findingDomainFilter = FINDING_DOMAIN_FILTER_ALL_VALUE;
  findingSourceFilter = FINDING_SOURCE_FILTER_ALL_VALUE;
  findingSeverityFilter = FINDING_SEVERITY_FILTER_ALL;
  findingPageCursor;
  findingHasMore = false;
  findingPageLoading = false;
  findingPageError;
  findingPageCounts;
  findingRequestSequence = 0;
  applicationPageCursor;
  applicationHasMore = false;
  applicationPageLoading = false;
  applicationPageInitialised = false;
  oauthUsagePageCursor;
  oauthUsageHasMore = false;
  oauthUsagePageLoading = false;
  oauthUsagePageInitialised = false;
  oauthUsageRetainedCount;
  integrationPageGeneration = 0;
  findingVisibleLimitsBySeverity = {};
  findingListStatusByKey = {};
  findingListPagesByKey = {};
  findingPagePromise;
  findingOpenDisclosureSections = [...FINDING_DEFAULT_OPEN_DISCLOSURE_SECTIONS];
  selectedMetricKey;
  selectedMetricSnapshot;
  selectedMetricScanContext;
  overviewSupportSelectedMetric;

  refreshCoordinator;
  refreshMessage;
  refreshError;
  scanObservationState = SCAN_OBSERVATION_IDLE;
  firstScanObservation = false;
  firstScanObservationProven = false;
  sourceDetailSnapshot;
  passportSnapshot;
  sourceDetailResolution;
  passportResolution;
  dashboardFindingPreviewRows = [];
  scanObservationError;
  dataGeneration = 0;
  readSequences = {};
  metricRequestSequence = 0;
  comparisonRequestSequence = 0;
  visibilityHandler;
  setupReturnRecheckPending = false;
  setupReturnRecheckTimeout;

  connectedCallback() {
    if (!this.refreshCoordinator) {
      this.refreshCoordinator = new ScanRefreshCoordinator({
        read: async (scanId) =>
          sanitiseIpPayload(await getScanObservation({ scanId })),
        refresh: () => {
          this.isRefreshingPage = true;
          if (!this.showScanProgress) {
            this.refreshMessage = "Refreshing results\u2026";
          }
          return this.refreshPageData().finally(() => {
            this.isRefreshingPage = false;
          });
        },
        notify: (state) => this.handleObservationState(state)
      });
    }
    this.refreshCoordinator.connect(document.hidden);
    this.visibilityHandler = () => {
      this.refreshCoordinator.setHidden(document.hidden);
      if (!document.hidden) this.queueReturnToTabSetupRecheck();
    };
    document.addEventListener("visibilitychange", this.visibilityHandler);
    this.refreshCoordinator.request();
  }

  renderedCallback() {
    this.focusPendingSbsSection();
  }

  disconnectedCallback() {
    this.clearMetricDetailSearchTimer();
    document.removeEventListener("visibilitychange", this.visibilityHandler);
    window.clearTimeout(this.setupReturnRecheckTimeout);
    this.setupReturnRecheckTimeout = undefined;
    this.refreshCoordinator?.disconnect();
    this.dataGeneration += 1;
    this.metricRequestSequence += 1;
    this.sbsEvidenceRequestSequence += 1;
    this.comparisonRequestSequence += 1;
  }

  handleObservationState({ kind, scan, stopped }) {
    if (kind === "status") {
      const nextState = SCAN_OBSERVATION_STATE_BY_STATUS[scan?.scanStatus];
      if (!nextState) return;
      if (
        nextState === SCAN_OBSERVATION_TERMINAL &&
        this.scanObservationState === SCAN_OBSERVATION_IDLE
      ) {
        this.scanObservationError = undefined;
        return;
      }
      this.scanObservationState = nextState;
      this.scanObservationError = undefined;
      this.refreshMessage =
        nextState === SCAN_OBSERVATION_TERMINAL
          ? `Scan ${scan.scanNumber || ""}: ${scan.scanStatus}.`
          : this.scanProgressMessage;
    } else if (kind === "timeout") {
      if (this.scanObservationState !== SCAN_OBSERVATION_IDLE) {
        this.scanObservationState = SCAN_OBSERVATION_TIMEOUT;
      }
      this.scanObservationError =
        "Automatic scan status checking stopped. Refresh to check the latest status.";
      this.refreshMessage = undefined;
    } else if (kind === "read-error") {
      if (this.scanObservationState !== SCAN_OBSERVATION_IDLE) {
        this.scanObservationState = SCAN_OBSERVATION_READ_ERROR;
      }
      this.scanObservationError = stopped
        ? "Scan status could not be checked. Refresh to check the latest status."
        : "Scan status could not be checked. Retrying automatically.";
      this.refreshMessage = undefined;
    } else if (kind === "refresh-error") {
      if (this.scanObservationState === SCAN_OBSERVATION_TERMINAL) {
        this.scanObservationState = SCAN_OBSERVATION_REFRESH_ERROR;
      }
      this.refreshError =
        "Some results could not be refreshed. Previously loaded evidence is retained; use Refresh to retry.";
      this.refreshMessage = undefined;
    } else if (kind === "refreshed") {
      this.refreshError = undefined;
      if (
        this.scanObservationState === SCAN_OBSERVATION_TERMINAL &&
        SCAN_OBSERVATION_STATE_BY_STATUS[scan?.scanStatus] ===
          SCAN_OBSERVATION_TERMINAL
      ) {
        this.refreshMessage =
          scan.scanStatus === "Failed"
            ? "The scan failed. Available retained results have been refreshed."
            : scan.scanStatus === "Completed With Warnings"
              ? "The scan completed with warnings. Results have been refreshed."
              : "The scan completed. Results have been refreshed.";
        this.resetScanObservationState();
      } else if (
        ACTIVE_SCAN_OBSERVATION_STATES.has(this.scanObservationState)
      ) {
        this.refreshMessage = this.scanProgressMessage;
      } else {
        this.refreshMessage = "Results refreshed.";
      }
    }
  }

  resetScanObservationState() {
    this.scanObservationState = SCAN_OBSERVATION_IDLE;
    this.firstScanObservation = false;
    this.firstScanObservationProven = false;
    this.scanObservationError = undefined;
  }

  get dashboardErrorMessage() {
    const failures = [this.refreshError, this.scanObservationError].filter(
      Boolean
    );
    const recovery = this.canRefreshDashboard
      ? "Use Refresh in Settings > Scan controls to retry."
      : "Reopen the dashboard to retry.";
    return (
      [this.errorMessage, ...failures, failures.length ? recovery : undefined]
        .filter(Boolean)
        .join(" ") || undefined
    );
  }

  beginRead(owner) {
    const generation = this.dataGeneration;
    const sequence = (this.readSequences[owner] || 0) + 1;
    this.readSequences[owner] = sequence;
    return () =>
      generation === this.dataGeneration &&
      sequence === this.readSequences[owner];
  }

  invalidateScanDetails({ preserveMetric = false } = {}) {
    if (!preserveMetric) this.resetSelectedMetricPageState();
    this.sbsEvidenceRequestSequence += 1;
    this.hasSuccessfulSbsEvidencePayload = false;
    this.sbsEvidenceGroups = [];
    if (this.isSbsEvidencePanelOpen) this.isSbsEvidenceLoading = true;
    const reference =
      this.latestScan.scanNumber || "the previously displayed scan";
    if (
      this.isSourceDetailModalOpen &&
      this.sourceDetailSnapshot &&
      !this.sourceDetailSnapshot.pinnedReference
    ) {
      this.sourceDetailSnapshot = {
        ...this.sourceDetailSnapshot,
        pinnedReference: reference,
        source: {
          ...this.sourceDetailSnapshot.source,
          provenanceWarning:
            "Pinned to " +
            reference +
            ". Close and reopen for current evidence."
        }
      };
    }
    if (
      this.isConnectedAppEvidencePassportOpen &&
      this.passportSnapshot &&
      !this.passportSnapshot.pinnedReference
    ) {
      this.passportSnapshot = {
        ...this.passportSnapshot,
        pinnedReference: reference,
        app: {
          ...this.passportSnapshot.app,
          passportTitle:
            "Connected App Evidence Passport — pinned to " + reference
        }
      };
    }
  }

  @wire(getLatestDashboard)
  wiredDashboard(result) {
    this.wiredDashboardResult = result;
    this.isLoading = false;

    const { error, data } = sanitiseIpPayload(result);

    if (data) {
      const previousScanId = this.dashboard?.latestScan?.scanId;
      const nextScanId = data.latestScan?.scanId;
      const nextObservationState =
        SCAN_OBSERVATION_STATE_BY_STATUS[data.latestScan?.scanStatus];
      if (previousScanId && nextScanId && previousScanId !== nextScanId) {
        this.firstScanObservation = false;
        this.firstScanObservationProven = false;
      }
      if (
        !previousScanId &&
        ACTIVE_SCAN_OBSERVATION_STATES.has(nextObservationState) &&
        Number(data.retentionFootprint?.retainedCompletedScanCount) === 0
      ) {
        this.firstScanObservation = true;
      }
      const scanChanged =
        previousScanId !== nextScanId ||
        this.dashboard?.latestScan?.scanStatus !== data.latestScan?.scanStatus;
      const pinnedMetricScanDiffers =
        this.isMetricDetailsModalOpen &&
        this.selectedMetricScanContext &&
        this.selectedMetricScanContext.scanId !== nextScanId;
      if (scanChanged)
        this.invalidateScanDetails({ preserveMetric: pinnedMetricScanDiffers });
      if (
        !this.isMetricDetailsModalOpen &&
        this.selectedMetricScanContext &&
        this.selectedMetricScanContext.scanId !== nextScanId
      ) {
        this.selectedMetricKey = undefined;
        this.selectedMetricSnapshot = undefined;
        this.selectedMetricScanContext = undefined;
      }
      this.dashboardFindingPreviewRows = Array.isArray(data.findings)
        ? data.findings
        : [];
      this.dashboard = {
        ...data,
        findings: this.dashboardFindingPreviewRows.slice(0, 50)
      };
      this.resetFindingPage();
      this.reloadOpenFindingSections();
      this.integrationPageGeneration += 1;
      this.applicationPageLoading = false;
      this.oauthUsagePageLoading = false;
      this.applicationPageCursor = undefined;
      this.applicationHasMore = false;
      this.applicationPageInitialised = false;
      this.oauthUsagePageCursor = undefined;
      this.oauthUsageHasMore = false;
      this.oauthUsagePageInitialised = false;
      this.oauthUsageRetainedCount = undefined;
      if (this.activePhaseOneTab === INTEGRATION_SURFACE_TAB) {
        this.ensureIntegrationPagesLoaded();
      }
      if (
        nextScanId &&
        !this.oauthUsagePageInitialised &&
        !this.oauthUsagePageLoading
      ) {
        this.loadOauthUsagePage({ initial: true });
      }
      this.setupReadiness = data.setupReadiness;
      if (data.setupReadiness?.oauthAuthenticationStatus === "Authenticated") {
        // Presentation only: server truth supersedes a stale launch failure.
        this.setupAuthenticationError = undefined;
      }
      this.setupReadinessError = undefined;
      this.errorMessage = undefined;
      this.refreshError = undefined;
      this.refreshCoordinator?.seed(data.latestScan);

      // Retain user filters, expanded groups and edit drafts across refresh.

      if (!nextScanId) {
        this.resetEntitlementComparisonState();
      } else if (this.entitlementComparison?.scanId !== nextScanId) {
        this.resetEntitlementComparisonState();
      }
      if (!pinnedMetricScanDiffers) this.refreshSelectedMetricSnapshot();

      this.normaliseActivePhaseOneTab();

      if (
        data.canViewAdminConfiguration !== true &&
        data.canManageSettings !== true
      ) {
        this.adminConfiguration = undefined;
        this.adminConfigurationError = undefined;
        this.isAdminConfigurationLoading = false;
        this.isRetentionFootprintDetailsOpen = false;
        this.hasRequestedAdminConfiguration = false;
        this.scanRecoveryStatus = undefined;
        this.scanRecoveryError = undefined;
        this.scanRecoveryActionMessage = undefined;
        this.isScanRecoveryLoading = false;
        this.hasRequestedScanRecovery = false;
        this.resetSettingsDraft();
      }

      if (!this.canShowSettingsRail && this.isSettingsRailSelected) {
        this.activeProductRailItem = "";
      }

      if (data.canViewAdminConfiguration !== true) {
        this.retainedScanHistory = [];
        this.retainedScanHistoryError = undefined;
        this.selectedRetainedScan = undefined;
        this.isRetainedScanHistoryLoading = false;
        this.isRetainedScanHistoryModalOpen = false;
        this.hasRequestedRetainedScanHistory = false;
        this.automatedFreezeAudit = undefined;
        this.automatedFreezeAuditError = undefined;
        this.isAutomatedFreezeAuditLoading = false;
        this.hasRequestedAutomatedFreezeAudit = false;
      } else if (data.latestScan) {
        this.ensureAutomatedFreezeAuditLoaded();
      }

      if (
        scanChanged &&
        !pinnedMetricScanDiffers &&
        !this.isRefreshingPage &&
        this.isMetricDetailsModalOpen
      ) {
        this.loadSelectedMetricDetailsPage();
      }
      return;
    }

    if (error) {
      if (this.isRecheckingSetupStatus) {
        this.setupRecheckError = SETUP_RECHECK_ERROR;
        return;
      }
      if (this.dashboard) {
        this.refreshError =
          "Dashboard refresh failed. Previously loaded evidence is shown; use Refresh to retry.";
        return;
      }
      this.setupReadiness = undefined;
      this.errorMessage =
        "The Security Observatory dashboard could not be loaded. Use Refresh to retry.";
      this.resetEntitlementComparisonState();
    }
  }

  @wire(getLatestComparison)
  wiredComparison(result) {
    this.wiredComparisonResult = result;
    this.isComparisonLoading = false;

    const { error, data } = sanitiseIpPayload(result);

    if (data) {
      this.latestComparison = data;
      this.comparisonNotice = undefined;
      return;
    }

    if (error) {
      this.comparisonNotice =
        "Latest comparison is temporarily unavailable. The latest dashboard data is still shown.";
    }
  }

  @wire(getUploadStatus)
  wiredSbsUploadStatus(result) {
    this.wiredSbsUploadStatusResult = result;

    const { error, data } = sanitiseIpPayload(result);

    if (data) {
      this.uploadStatus = data;
      this.uploadStatusError = undefined;
      return;
    }

    if (error) {
      this.uploadStatusError = "SBS upload status is temporarily unavailable.";
    }
  }

  get hasDashboard() {
    return Boolean(this.dashboard);
  }

  get hasLatestScan() {
    return Boolean(this.dashboard?.latestScan?.scanId);
  }

  get showZeroScanEmptyState() {
    return (
      this.hasDashboard &&
      (!this.hasLatestScan ||
        (this.firstScanObservation &&
          this.scanObservationState !== SCAN_OBSERVATION_IDLE))
    );
  }

  get currentSetupReadiness() {
    return this.setupReadiness || this.dashboard?.setupReadiness || {};
  }

  get setupReadinessState() {
    return String(this.currentSetupReadiness.state || "").trim();
  }

  get setupReadinessStateLabel() {
    switch (this.setupReadinessState) {
      case "INSTALLED":
        return "Setup required";
      case "SETUP_REQUIRED":
        return "Setup required";
      case "CALLOUT_ENABLE_REQUIRED":
        return "Enable callouts";
      case "AUTHENTICATION_REQUIRED":
        return "Authentication required";
      case "TOOLING_SMOKE_REQUIRED":
        if (this.wasSetupVerificationAttempted) {
          return this.isSetupVerificationRetryAvailable
            ? "Connection unavailable"
            : "Needs attention";
        }
        return "Tooling verification required";
      case SETUP_READINESS_READY:
        return "Ready";
      case SETUP_READINESS_CONNECTION_ATTENTION:
        return "Connection attention";
      default:
        return "Setup status unavailable";
    }
  }

  get setupReadinessMessage() {
    if (this.setupReadinessState === "INSTALLED") {
      return "Complete setup before running the first scan.";
    }

    const message = this.currentSetupReadiness.message;
    const normalisedMessage = typeof message === "string" ? message.trim() : "";

    if (
      this.wasSetupVerificationAttempted &&
      !this.isSetupRunAvailable &&
      (!normalisedMessage ||
        normalisedMessage === SETUP_READINESS_CIRCULAR_MESSAGE)
    ) {
      return SETUP_READINESS_COMPLETED_FAILURE_MESSAGE;
    }

    return normalisedMessage || SETUP_READINESS_FALLBACK_MESSAGE;
  }

  get setupModalHeadingLabel() {
    if (
      this.currentSetupReadiness.hasEverReachedReady === true &&
      (this.setupRecheckError ||
        this.hasEndpointProblem ||
        this.hasPackageComponentsProblem ||
        this.hasCalloutEnableActionRequired ||
        this.hasAuthenticationActionRequired)
    ) {
      return "Needs attention";
    }
    if (this.setupReadinessState === SETUP_READINESS_READY) {
      return this.isSetupChecklistStepComplete(SETUP_STEP_TOOLING)
        ? "Ready"
        : "Setup previously completed";
    }
    return this.showConnectionAttention
      ? "Connection attention"
      : "Prepare setup";
  }

  get setupModalSummary() {
    if (this.hasHistoricallyVerifiedToolingConnection) {
      return "Setup was previously verified. Recheck status is the current-health action; no live Tooling check ran on this dashboard load.";
    }
    if (
      this.setupReadinessState === SETUP_READINESS_READY &&
      this.setupModalHeadingLabel === "Setup previously completed"
    ) {
      return "Setup was previously completed. Recheck status to review current prerequisites; only Verify Tooling connection checks the live connection.";
    }
    if (
      (this.setupReadinessState === SETUP_READINESS_READY &&
        !this.currentSetupStepKey) ||
      this.showConnectionAttention
    ) {
      return this.setupReadinessMessage;
    }
    const blockers = {
      [SETUP_STEP_ENDPOINT]: "Prepare this org's self-callout endpoints.",
      [SETUP_STEP_OAUTH]:
        "Create and connect your OAuth app in Salesforce Setup, authenticate the principal, enable callouts, then Recheck status.",
      [SETUP_STEP_TOOLING]:
        "Verify the real Tooling connection to complete setup."
    };
    return this.currentSetupStepKey === SETUP_STEP_ENDPOINT &&
      !this.currentSetupReadiness.endpointPreparationAvailable
      ? this.currentNamedCredentialInstruction
      : blockers[this.currentSetupStepKey] || "Recheck setup status.";
  }

  get wasSetupVerificationAttempted() {
    return this.currentSetupReadiness.verificationAttempted === true;
  }

  get isSetupVerificationRetryAvailable() {
    return (
      this.wasSetupVerificationAttempted &&
      this.currentSetupReadiness.verificationRetryAvailable === true
    );
  }

  get showToolingVerificationAction() {
    return (
      !this.hasHistoricallyVerifiedToolingConnection &&
      this.currentSetupReadiness.toolingConnectionStatus !== "Verified"
    );
  }

  get hasHistoricallyVerifiedToolingConnection() {
    const toolingStatus = String(
      this.currentSetupReadiness.toolingConnectionStatus || ""
    )
      .trim()
      .toLowerCase();
    return (
      this.currentSetupReadiness.hasEverReachedReady === true &&
      this.setupReadinessState === SETUP_READINESS_READY &&
      toolingStatus.startsWith("previously verified") &&
      this.isSetupChecklistStepComplete(SETUP_STEP_ENDPOINT) &&
      this.isSetupChecklistStepComplete(SETUP_STEP_OAUTH)
    );
  }

  get isCurrentPrincipalReauthenticationRequired() {
    return (
      this.canPerformSetupActions &&
      this.wasSetupVerificationAttempted &&
      this.currentSetupReadiness.toolingClassification ===
        HEALTH_CHECK_CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED
    );
  }

  get isSetupRunAvailable() {
    return (
      this.currentSetupReadiness.runScanAvailable === true &&
      [SETUP_READINESS_READY, SETUP_READINESS_CONNECTION_ATTENTION].includes(
        this.setupReadinessState
      )
    );
  }

  get isPreReadySetupState() {
    return ![
      SETUP_READINESS_READY,
      SETUP_READINESS_CONNECTION_ATTENTION
    ].includes(this.setupReadinessState);
  }

  get showCompleteSetupAction() {
    return (
      this.hasDashboard &&
      this.canPerformSetupActions &&
      !this.isSetupRunAvailable &&
      this.isPreReadySetupState
    );
  }

  get setupActionLabel() {
    return this.showConnectionAttention
      ? "Review connection"
      : this.currentSetupStepKey === SETUP_STEP_ENDPOINT
        ? "Start setup"
        : "Review setup";
  }

  get showConnectionAttention() {
    return this.setupReadinessState === SETUP_READINESS_CONNECTION_ATTENTION;
  }

  get connectionAttentionMessage() {
    return `${this.setupReadinessMessage} Tooling-backed evidence may be unavailable until the connection is verified again. Existing retained evidence remains available for review.`;
  }

  get showOauthConnectionGuidance() {
    return this.isPreReadySetupState || this.showConnectionAttention;
  }

  get showOauthConnectionAction() {
    return this.showOauthConnectionGuidance && this.canPerformSetupActions;
  }

  get oauthConnectionGuidanceMessage() {
    if (this.showConnectionAttention) {
      return "The current Tooling connection needs review. Tooling-backed Health Check, Certificate and Named Credential evidence may be unavailable.";
    }

    return "Complete setup and verify the Tooling connection before relying on Tooling-backed Health Check, Certificate and Named Credential evidence.";
  }

  get setupChecklistRows() {
    const rows = [
      {
        key: SETUP_STEP_ENDPOINT,
        label: "Self-callout endpoint",
        instruction: this.currentNamedCredentialInstruction
      },
      {
        key: SETUP_STEP_OAUTH,
        label: "Create and connect your OAuth app",
        instruction:
          "Follow these steps in Salesforce Setup. Then Recheck status to confirm authentication and callout enablement."
      },
      {
        key: SETUP_STEP_TOOLING,
        label: "Tooling connection",
        instruction: this.verificationInstruction
      }
    ];
    const currentIndex = SETUP_STEP_ORDER.indexOf(this.currentSetupStepKey);
    return rows.map(({ key, label, instruction }, index) => {
      const isComplete = this.isSetupChecklistStepComplete(key);
      const isCurrent = key === this.currentSetupStepKey;
      const isWaiting = !isComplete && !isCurrent && index > currentIndex;
      const isReviewed = this.reviewedSetupSteps.includes(key);
      const showInstructions = isCurrent || isReviewed;
      const hasProblem = this.currentSetupStepHasProblem(key);
      return {
        key: "setup-step-" + key,
        stepKey: key,
        stepNumber: index + 1,
        label,
        isComplete,
        statusLabel: isComplete
          ? "Complete"
          : key === SETUP_STEP_ENDPOINT &&
              this.currentSetupReadiness.endpointPreparationAvailable !== true
            ? "Needs attention"
            : hasProblem
              ? this.currentSetupStepStatusLabel(key)
              : isWaiting
                ? "Waiting"
                : "Action required",
        statusClass:
          "setup-step-status setup-step-status-" +
          (isComplete
            ? "complete"
            : hasProblem
              ? "problem"
              : isWaiting
                ? "waiting"
                : "current"),
        rowClass:
          "setup-wizard-row" + (isCurrent ? " setup-wizard-row-current" : ""),
        ariaCurrent: isCurrent ? "step" : undefined,
        blockedBy: isWaiting ? rows[currentIndex]?.label : undefined,
        instruction:
          isComplete && !showInstructions
            ? key === SETUP_STEP_TOOLING &&
              this.hasHistoricallyVerifiedToolingConnection
              ? "Previously verified. Recheck status to check current connection health."
              : SETUP_STEP_COMPLETION_COPY[key]
            : instruction,
        showReview:
          this.canPerformSetupActions &&
          !isCurrent &&
          (isComplete ||
            isReviewed ||
            this.currentSetupReadiness.hasEverReachedReady === true),
        reviewLabel: isReviewed ? "Hide instructions" : "Review step",
        reviewExpanded: String(showInstructions),
        instructionsId: "setup-instructions-" + key,
        showInstructions,
        showOauthInstructions:
          this.canPerformSetupActions &&
          showInstructions &&
          key === SETUP_STEP_OAUTH,
        showEndpointLinks:
          this.canPerformSetupActions &&
          showInstructions &&
          key === SETUP_STEP_ENDPOINT,
        eaipLinkClass:
          key === SETUP_STEP_ENDPOINT &&
          !isComplete &&
          this.currentSetupReadiness.endpointPreparationAvailable !== true
            ? "setup-wizard-action"
            : undefined,
        showPrepareButton:
          this.canPerformSetupActions &&
          key === SETUP_STEP_ENDPOINT &&
          (isComplete ||
            this.currentSetupReadiness.endpointPreparationAvailable === true),
        showToolingInstructions: showInstructions && key === SETUP_STEP_TOOLING,
        showReauthenticatePrincipal:
          key === SETUP_STEP_TOOLING &&
          this.isCurrentPrincipalReauthenticationRequired,
        showVerifyButton:
          this.canPerformSetupActions &&
          showInstructions &&
          key === SETUP_STEP_TOOLING &&
          this.showToolingVerificationAction,
        showDisabledVerifyPlaceholder:
          this.canPerformSetupActions &&
          !isComplete &&
          key === SETUP_STEP_TOOLING &&
          (!showInstructions || !this.showToolingVerificationAction),
        disabledVerifyLabel:
          isCurrent && !this.showToolingVerificationAction
            ? "Review required"
            : "Verify Tooling connection",
        showRestrictedAction: !this.canPerformSetupActions
      };
    });
  }

  handleReviewSetupStep(event) {
    if (!this.canPerformSetupActions) return;
    const key = event.currentTarget.dataset.stepKey;
    if (!SETUP_STEP_ORDER.includes(key)) return;
    this.reviewedSetupSteps = this.reviewedSetupSteps.includes(key)
      ? this.reviewedSetupSteps.filter((step) => step !== key)
      : [...this.reviewedSetupSteps, key];
  }

  setupChecklistStatusHasProblem(fieldName) {
    const status = String(this.currentSetupReadiness[fieldName] || "")
      .trim()
      .toLowerCase();

    return (
      status.startsWith("problem") ||
      status.includes("action required") ||
      status.includes("attention required") ||
      status.includes("needs attention")
    );
  }

  get hasPackageComponentsProblem() {
    return this.setupChecklistStatusHasProblem("packageComponentsStatus");
  }

  get hasEndpointProblem() {
    return this.setupChecklistStatusHasProblem("endpointStatus");
  }

  get hasCalloutEnableActionRequired() {
    return this.setupChecklistStatusHasProblem("calloutEnableStatus");
  }

  get hasAuthenticationActionRequired() {
    return this.setupChecklistStatusHasProblem("oauthAuthenticationStatus");
  }

  get currentSetupStepKey() {
    if (this.hasPackageComponentsProblem) {
      return SETUP_STEP_ENDPOINT;
    }
    return SETUP_STEP_ORDER.find(
      (key) => !this.isSetupChecklistStepComplete(key)
    );
  }

  currentSetupStepHasProblem(stepKey) {
    if (stepKey === SETUP_STEP_ENDPOINT) {
      return (
        this.hasPackageComponentsProblem ||
        this.hasEndpointProblem ||
        (this.currentSetupReadiness.endpointPreparationAvailable !== true &&
          !this.isSetupChecklistStepComplete(SETUP_STEP_ENDPOINT))
      );
    }

    if (stepKey === SETUP_STEP_OAUTH) {
      return (
        this.hasCalloutEnableActionRequired ||
        this.hasAuthenticationActionRequired
      );
    }

    return (
      this.setupReadinessState === SETUP_READINESS_CONNECTION_ATTENTION ||
      (this.wasSetupVerificationAttempted &&
        this.setupReadinessState !== SETUP_READINESS_READY)
    );
  }

  currentSetupStepStatusLabel(stepKey) {
    if (this.currentSetupStepHasProblem(stepKey)) {
      return stepKey === SETUP_STEP_TOOLING
        ? "Needs attention"
        : "Action required";
    }

    return "Action required";
  }

  isSetupChecklistStepComplete(stepKey) {
    if (this.setupRecheckError) return false;
    if (stepKey === SETUP_STEP_OAUTH) {
      // Only the current safe Salesforce observations complete this step.
      return (
        this.currentSetupReadiness.oauthAuthenticationStatus ===
          "Authenticated" &&
        this.currentSetupReadiness.calloutEnableStatus === "Enabled"
      );
    }
    if (stepKey === SETUP_STEP_ENDPOINT) {
      return (
        !this.hasPackageComponentsProblem &&
        this.currentSetupReadiness.endpointStatus === "Configured"
      );
    }
    return (
      this.isSetupChecklistStepComplete(SETUP_STEP_ENDPOINT) &&
      this.isSetupChecklistStepComplete(SETUP_STEP_OAUTH) &&
      (this.currentSetupReadiness.toolingConnectionStatus === "Verified" ||
        this.hasHistoricallyVerifiedToolingConnection)
    );
  }

  get verifySetupReadinessButtonVariant() {
    return this.currentSetupStepKey === SETUP_STEP_TOOLING
      ? "brand"
      : "neutral";
  }

  get currentNamedCredentialInstruction() {
    if (this.isSetupChecklistStepComplete(SETUP_STEP_ENDPOINT)) {
      return "The packaged endpoints are configured. Review their settings in Salesforce Setup if needed, then Recheck status.";
    }
    if (this.setupEndpointPreparationError) {
      return "Review the packaged endpoint settings in Salesforce Setup, then click Retry Prepare.";
    }
    if (this.currentSetupReadiness.endpointPreparationAvailable !== true) {
      return "Open the packaged External Auth Identity Provider in Salesforce Setup and correct its endpoints. Recheck status afterward. If only the Named Credential still differs, Prepare Endpoints becomes available.";
    }
    if (this.currentSetupReadiness.eaipStatusMessage) {
      return this.currentSetupReadiness.eaipStatusMessage;
    }
    if (this.hasPackageComponentsProblem) {
      return "Confirm Security_Observatory_Self and Security_Observatory_Self_EC are present. If either record is missing, review the installation, then return here.";
    }
    return "Click Prepare Endpoints to derive this subscriber org's non-secret authorization, token and Named Credential URLs. Then complete the remaining Salesforce OAuth configuration in Setup; Security Observatory does not collect credential values.";
  }

  get oauthObservationMessage() {
    return [
      "Named Principal authentication: " +
        (this.currentSetupReadiness.oauthAuthenticationStatus || "Unknown") +
        ".",
      "Named Credential callouts: " +
        (this.currentSetupReadiness.calloutEnableStatus || "Unknown") +
        ".",
      this.currentSetupReadiness.authenticationStatusMessage,
      this.currentSetupReadiness.calloutStatusMessage
    ]
      .filter(Boolean)
      .join(" ");
  }

  get localAppCallbackUrl() {
    return this.currentSetupReadiness.eaipCallbackUrl;
  }

  get localAppCallbackMessage() {
    return (
      this.currentSetupReadiness.eaipStatusMessage ||
      "Callback URL unavailable. Open External Auth Identity Provider Security_Observatory_Self_EAIP in Named Credentials Setup and recheck status."
    );
  }

  get eaipSetupLink() {
    return (
      this.currentSetupReadiness.eaipSetupUrl ||
      "/lightning/setup/NamedCredential/home"
    );
  }

  get namedCredentialSetupLink() {
    return (
      this.currentSetupReadiness.namedCredentialSetupUrl ||
      "/lightning/setup/NamedCredential/home"
    );
  }

  get verificationInstruction() {
    if (this.hasHistoricallyVerifiedToolingConnection) {
      return "Previously verified. Recheck status performs the current live Tooling verification when the current prerequisites are satisfied.";
    }
    if (this.wasSetupVerificationAttempted) {
      return this.setupReadinessMessage;
    }
    return "Click Verify Tooling connection and wait for the result before continuing.";
  }

  get verifySetupReadinessButtonLabel() {
    return this.isVerifyingSetupReadiness
      ? "Verifying…"
      : this.isSetupVerificationRetryAvailable ||
          this.currentSetupReadiness.state ===
            SETUP_READINESS_CONNECTION_ATTENTION ||
          this.currentSetupReadiness.toolingConnectionStatus ===
            "Needs attention"
        ? "Retry Verify"
        : "Verify Tooling connection";
  }

  get prepareSetupEndpointsButtonLabel() {
    return this.isPreparingSetupEndpoints
      ? "Preparing..."
      : this.setupEndpointPreparationError
        ? "Retry Prepare"
        : "Prepare Endpoints";
  }

  get zeroScanEmptyStateMessage() {
    if (
      this.firstScanObservation &&
      this.scanObservationState !== SCAN_OBSERVATION_IDLE
    ) {
      return this.scanProgressMessage;
    }
    return this.isSetupRunAvailable
      ? "Setup is complete. Run your first scan."
      : "Complete setup before your first scan.";
  }

  get zeroScanEmptyStateHeading() {
    if (ACTIVE_SCAN_OBSERVATION_STATES.has(this.scanObservationState)) {
      return "In Progress";
    }
    if (!this.firstScanObservationProven) {
      switch (this.scanObservationState) {
        case SCAN_OBSERVATION_QUEUED:
          return "Security scan queued.";
        case SCAN_OBSERVATION_RUNNING:
          return "Security scan running.";
        case SCAN_OBSERVATION_TERMINAL:
          return "Refreshing scan results.";
        case SCAN_OBSERVATION_READ_ERROR:
        case SCAN_OBSERVATION_TIMEOUT:
          return "Scan status unavailable.";
        case SCAN_OBSERVATION_REFRESH_ERROR:
          return "Scan results could not be refreshed.";
        default:
          break;
      }
    }
    switch (this.scanObservationState) {
      case SCAN_OBSERVATION_STARTING:
        return "Starting your first security scan.";
      case SCAN_OBSERVATION_QUEUED:
        return "Your first security scan is queued.";
      case SCAN_OBSERVATION_RUNNING:
        return "Your first security scan is running.";
      case SCAN_OBSERVATION_TERMINAL:
        return "Refreshing your first scan results.";
      case SCAN_OBSERVATION_READ_ERROR:
      case SCAN_OBSERVATION_TIMEOUT:
        return "First scan status unavailable.";
      case SCAN_OBSERVATION_REFRESH_ERROR:
        return "First scan results could not be refreshed.";
      default:
        return "No scan has run yet.";
    }
  }

  get zeroScanEmptyStateAriaLabel() {
    return this.firstScanObservation &&
      this.scanObservationState !== SCAN_OBSERVATION_IDLE
      ? this.firstScanObservationProven
        ? "First scan progress"
        : "Scan progress"
      : "No scan has run yet";
  }

  get latestScan() {
    return this.dashboard?.latestScan || {};
  }

  get latestRetentionCleanupState() {
    const persistedState = this.latestScan.retentionCleanupState;

    if (typeof persistedState !== "string" || persistedState.length === 0) {
      return null;
    }

    return RETENTION_CLEANUP_STATES.has(persistedState)
      ? persistedState
      : "Unavailable";
  }

  get latestRetentionCleanupDisplayState() {
    return this.latestRetentionCleanupState || "Not recorded";
  }

  get latestRetentionCleanupWarning() {
    if (this.latestRetentionCleanupState === "Incomplete") {
      return RETENTION_CLEANUP_INCOMPLETE_WARNING;
    }

    if (this.latestRetentionCleanupState === "Deferred") {
      return RETENTION_CLEANUP_DEFERRED_WARNING;
    }

    if (this.latestRetentionCleanupState === "Unavailable") {
      return RETENTION_CLEANUP_UNAVAILABLE_WARNING;
    }

    return "";
  }

  get showLatestRetentionCleanupWarning() {
    return this.latestRetentionCleanupWarning.length > 0;
  }

  get currentHealthCheckMetric() {
    return this.findDashboardMetricByKeys([
      "healthcheck.score",
      "healthcheckscore"
    ]);
  }

  get currentHealthCheckScoreValue() {
    const score = this.parseSavedHealthCheckScore(
      this.currentHealthCheckMetric?.numberValue
    );
    return score === null ? undefined : score;
  }

  parseSavedHealthCheckScore(value) {
    if (
      typeof value !== "number" &&
      (typeof value !== "string" || !/^\d+(?:\.\d+)?$/.test(value))
    ) {
      return null;
    }

    const score = Number(value);
    return Number.isFinite(score) && score >= 0 && score <= 100 ? score : null;
  }

  formatSavedHealthCheckScore(value, unavailableLabel = "Not captured") {
    const score = this.parseSavedHealthCheckScore(value);
    return score === null ? unavailableLabel : `${score}%`;
  }

  get findingLatestHealthCheckScore() {
    if (!this.latestScan.scanId) return "Not captured";

    const unavailableLabel = this.isFindingHealthCheckEvidenceAvailable
      ? "Not captured"
      : this.healthCheckEvidenceStatusLabel;
    return this.formatSavedHealthCheckScore(
      this.currentHealthCheckMetric?.numberValue,
      unavailableLabel
    );
  }

  get findingComparedHealthCheckScore() {
    const result = this.comparisonResult;
    return this.hasLatestHealthCheckScorePair
      ? this.formatSavedHealthCheckScore(result.baselineHealthCheckScore)
      : "Not captured";
  }

  get hasLatestHealthCheckScorePair() {
    const result = this.comparisonResult;
    return Boolean(
      this.latestScan.scanId &&
      result?.currentScanId === this.latestScan.scanId &&
      result?.baselineScanId
    );
  }

  get latestComparisonHealthCheckScores() {
    return this.buildComparisonHealthCheckScores(this.comparisonResult);
  }

  get showLatestHealthCheckCountComparisonLimit() {
    return (
      this.hasLatestHealthCheckScorePair &&
      this.comparisonResult?.healthCheckCountComparisonLimited === true
    );
  }

  get selectedComparisonHealthCheckScores() {
    return this.buildComparisonHealthCheckScores(this.selectedComparisonResult);
  }

  get hasSelectedHealthCheckScorePair() {
    const result = this.selectedComparisonResult;
    return Boolean(
      result?.currentScanId &&
      result.currentScanId === this.selectedComparisonCurrentScanId &&
      result?.baselineScanId &&
      result.baselineScanId === this.selectedComparisonBaselineScanId
    );
  }

  get showSelectedHealthCheckCountComparisonLimit() {
    return (
      this.hasSelectedHealthCheckScorePair &&
      this.selectedComparisonResult?.healthCheckCountComparisonLimited === true
    );
  }

  buildComparisonHealthCheckScores(result) {
    const current = this.parseSavedHealthCheckScore(
      result?.currentHealthCheckScore
    );
    const baseline = this.parseSavedHealthCheckScore(
      result?.baselineHealthCheckScore
    );
    const rawChange = result?.healthCheckScoreChange;
    const change =
      typeof rawChange === "number" ||
      (typeof rawChange === "string" && /^-?\d+(?:\.\d+)?$/.test(rawChange))
        ? Number(rawChange)
        : null;
    const comparable =
      current !== null &&
      baseline !== null &&
      !result?.healthCheckScoreComparisonReason &&
      change !== null &&
      Number.isFinite(change) &&
      Math.abs(change) <= 100 &&
      Math.abs(change - (current - baseline)) < 0.001;
    const reason = result?.healthCheckScoreComparisonReason;

    return {
      current: this.formatSavedHealthCheckScore(
        result?.currentHealthCheckScore
      ),
      baseline: this.formatSavedHealthCheckScore(
        result?.baselineHealthCheckScore
      ),
      change: comparable
        ? `${change > 0 ? "+" : change < 0 ? "−" : ""}${Math.abs(change)} percentage points`
        : "Not comparable",
      reason:
        !comparable &&
        typeof reason === "string" &&
        reason.startsWith("Not comparable:")
          ? reason.slice("Not comparable:".length).trim()
          : !comparable
            ? "Saved scores or baseline context are unavailable."
            : "",
      hasReason: !comparable
    };
  }

  get hasCurrentHealthCheckScore() {
    return this.currentHealthCheckScoreValue !== undefined;
  }

  get currentHealthCheckStatus() {
    return this.dashboard?.healthCheckStatus || this.inferHealthCheckStatus();
  }

  get healthCheckEvidenceState() {
    return (
      this.scannerFamilyEvidenceStateByFamilyKey.get("health_check") ||
      "unknown"
    );
  }

  get healthCheckEvidenceStatusConfig() {
    return (
      SCANNER_FAMILY_STATE_CONFIG[this.healthCheckEvidenceState] ||
      SCANNER_FAMILY_STATE_CONFIG.unknown
    );
  }

  get healthCheckEvidenceDiagnostic() {
    return this.getScannerFamilyDiagnostic(
      "health_check",
      this.healthCheckEvidenceState
    );
  }

  get healthCheckEvidenceStatusLabel() {
    const config = this.healthCheckEvidenceStatusConfig;
    return (
      this.healthCheckEvidenceDiagnostic?.metricLabel ||
      (config.reason ? `Not assessed \u2014 ${config.reason}` : config.label)
    );
  }

  get healthCheckEvidenceStatusClass() {
    return this.healthCheckEvidenceStatusConfig.className;
  }

  get healthCheckEvidenceMessage() {
    const config = this.healthCheckEvidenceStatusConfig;

    if (this.healthCheckEvidenceDiagnostic) {
      return this.healthCheckEvidenceDiagnostic.message;
    }

    return config.reason
      ? config.message
      : "Scoreless Health Check source evidence remains available for SBS mapping, retained evidence review and sanitised export.";
  }

  get hasCurrentHealthCheckDegradedStatus() {
    return Boolean(
      !this.hasCurrentHealthCheckScore && this.currentHealthCheckStatus
    );
  }

  get hasCurrentHealthCheckActionableDegradedStatus() {
    return Boolean(
      this.hasCurrentHealthCheckDegradedStatus &&
      this.isHealthCheckActionableSetupStatus(this.currentHealthCheckStatus)
    );
  }

  get latestScanIdDisplay() {
    if (!this.hasLatestScan) {
      return "Not scanned yet";
    }

    return this.latestScan.scanNumber || "Not captured";
  }

  get latestScanIdMeta() {
    if (!this.hasLatestScan) {
      return "No stored scan record";
    }

    return this.latestScan.scanId || "Stored scan reference";
  }

  get latestScanUpdatedDisplay() {
    if (!this.hasLatestScan) {
      return undefined;
    }

    const updatedAt = this.latestScanTimestampIso;

    return updatedAt ? this.formatDateTime(updatedAt) : "Not captured";
  }

  get latestScanTimestampIso() {
    return (
      this.latestScan.completedAt ||
      this.latestScan.startedAt ||
      this.latestScan.scanDate ||
      undefined
    );
  }

  get latestScanTimestampLabel() {
    if (this.latestScan.completedAt) {
      return "Completed";
    }

    if (this.latestScan.startedAt) {
      return "Started";
    }

    if (this.latestScan.scanDate) {
      return "Scan date";
    }

    return "Scan time";
  }

  get latestScanEvidenceStatusLabel() {
    const status = this.latestScan.scanStatus;
    if (status === "Running" || status === "Queued") {
      return status;
    }

    return formatTrustStatusDisplay(status);
  }

  get latestScanEvidenceTimestampLabel() {
    if (this.latestScan.completedAt) {
      const status = normalisePresentationKey(this.latestScan.scanStatus);
      return [
        "completed",
        "completedwithwarning",
        "completedwithwarnings"
      ].includes(status)
        ? ""
        : "Ended";
    }

    if (this.latestScan.startedAt) {
      return "Started";
    }

    return this.latestScan.scanDate ? "Scan date" : "Time not captured";
  }

  get commandCentreStatusLabel() {
    if (
      [SCAN_OBSERVATION_READ_ERROR, SCAN_OBSERVATION_TIMEOUT].includes(
        this.scanObservationState
      )
    ) {
      return "Status unavailable";
    }
    if (this.isScanInProgress) {
      return "In Progress";
    }
    if (!this.hasLatestScan) {
      return "Not scanned yet";
    }

    return formatTrustStatusDisplay(this.latestScan.scanStatus);
  }

  get commandCentreStatusMeta() {
    if (!this.hasLatestScan) {
      return "Ready for first scan.";
    }

    return this.latestScan.summary || "Latest stored scan state.";
  }

  get commandCentreStatusClass() {
    const statusKey = this.normaliseMetricKey(this.latestScan.scanStatus);

    if (statusKey === "completed") {
      return "command-centre-status command-centre-status-completed";
    }

    if (statusKey === "completedwithwarnings") {
      return "command-centre-status command-centre-status-completed-with-warnings";
    }

    if (statusKey === "partial") {
      return "command-centre-status command-centre-status-partial";
    }

    if (statusKey === "failed") {
      return "command-centre-status command-centre-status-failed";
    }

    return "command-centre-status command-centre-status-default";
  }

  get latestScanStatusKey() {
    return this.normaliseMetricKey(this.latestScan.scanStatus);
  }

  get latestScanScannerErrorCount() {
    const errorCount = Number(this.latestScan.errorCount);

    return Number.isFinite(errorCount) && errorCount > 0 ? errorCount : 0;
  }

  get hasLatestScanScannerFailureStatus() {
    return [
      "completedwithwarning",
      "completedwithwarnings",
      "partial",
      "failed"
    ].includes(this.latestScanStatusKey);
  }

  get showScannerFailureBanner() {
    return Boolean(
      this.hasDashboard &&
      (this.hasLatestScanScannerFailureStatus ||
        this.latestScanScannerErrorCount > 0)
    );
  }

  get scannerFamilyEvidenceReadWarning() {
    const warning = this.dashboard?.scannerFamilyEvidenceReadWarning;

    return warning && typeof warning === "object" && !Array.isArray(warning)
      ? warning
      : null;
  }

  get scannerFamilyEvidenceReadWarningAffectedCount() {
    const affectedFamilyCount =
      this.scannerFamilyEvidenceReadWarning?.affectedFamilyCount;

    if (
      typeof affectedFamilyCount !== "number" ||
      !Number.isFinite(affectedFamilyCount) ||
      !Number.isInteger(affectedFamilyCount) ||
      affectedFamilyCount <= 0
    ) {
      return 0;
    }

    return Math.min(
      affectedFamilyCount,
      SCANNER_FAMILY_EVIDENCE_READ_WARNING_MAX_COUNT
    );
  }

  get showScannerFamilyEvidenceReadWarning() {
    return Boolean(
      this.hasDashboard &&
      this.scannerFamilyEvidenceReadWarning?.degraded === true &&
      this.scannerFamilyEvidenceReadWarning?.reasonCode ===
        SCANNER_FAMILY_EVIDENCE_READ_FAILURE_REASON_CODE &&
      this.scannerFamilyEvidenceReadWarningAffectedCount > 0
    );
  }

  get scannerFamilyEvidenceReadWarningHeading() {
    return "Retained evidence read limitation";
  }

  get scannerFamilyEvidenceReadWarningLimitation() {
    return SCANNER_FAMILY_EVIDENCE_READ_FAILURE_LIMITATION;
  }

  get scannerFamilyEvidenceReadWarningSafeNextAction() {
    return SCANNER_FAMILY_EVIDENCE_READ_FAILURE_NEXT_ACTION;
  }

  get scannerFamilyEvidenceReadWarningCountMessage() {
    const affectedFamilyCount =
      this.scannerFamilyEvidenceReadWarningAffectedCount;

    return affectedFamilyCount === 1
      ? "1 scanner family affected."
      : `${affectedFamilyCount} scanner families affected.`;
  }

  get showSbsScannerFailureBanner() {
    const scannerRows = this.scannerFamilyStatusAllRows;

    return (
      this.sbsScannerIssueCount > 0 ||
      (scannerRows.length === 0 && this.showScannerFailureBanner)
    );
  }

  get sbsScannerFailureBannerMessage() {
    return SBS_SCANNER_FAILURE_BANNER_MESSAGE;
  }

  get scannerFailureBannerHeading() {
    return "Latest stored scan has scanner warnings, errors, or incomplete evidence.";
  }

  get scannerFailureBannerGuidance() {
    return "Some affected metrics may be Unknown/Error/Unavailable rather than Pass. Review the latest scan status and summary before relying on metric tiles, comparison panels or exports.";
  }

  get showScannerFailureErrorCount() {
    return this.latestScanScannerErrorCount > 0;
  }

  get scannerFailureErrorCountMessage() {
    const errorCount = this.latestScanScannerErrorCount;
    const noun = errorCount === 1 ? "scanner error" : "scanner errors";

    return `Scanner errors reported: ${errorCount} ${noun}.`;
  }

  get scannerFailureSummary() {
    return this.latestScan.summary || "";
  }

  get showScannerFailureSummary() {
    return Boolean(this.scannerFailureSummary);
  }

  get scannerFailureSummaryMessage() {
    return `Latest scan summary: ${this.scannerFailureSummary}`;
  }

  get orgTypeWarning() {
    return this.dashboard?.orgTypeWarning || {};
  }

  get showOrgTypeWarning() {
    return Boolean(
      this.orgTypeWarning?.visible === true &&
      this.orgTypeWarningTitle &&
      this.orgTypeWarningMessage
    );
  }

  get showAdminOrgTypeWarning() {
    return (
      this.canShowAdminConfiguration &&
      this.showOrgTypeWarning &&
      !this.orgTypeWarningIsInformational
    );
  }

  get orgTypeWarningTitle() {
    return this.orgTypeWarning?.title || "";
  }

  get orgTypeWarningMessage() {
    const classification = this.orgTypeWarning?.classification;

    if (
      classification === "productionLike" ||
      classification === "production"
    ) {
      return "This org appears production-like. Results are advisory and do not prove production readiness.";
    }

    if (
      ["salesforceSandbox", "nonProductionDeveloperEdition"].includes(
        classification
      )
    ) {
      return COMPACT_TRUST_NON_PRODUCTION_ORG_HELP_TEXT;
    }

    if (classification === "unknown") {
      return "Security Observatory could not verify the org type. Verify it outside the app before relying on these results.";
    }

    return this.orgTypeWarning?.message || "";
  }

  get orgTypeWarningIsInformational() {
    return (
      this.orgTypeWarning?.severity === ORG_TYPE_WARNING_SEVERITY_INFORMATIONAL
    );
  }

  get adminOrgTypeWarningClass() {
    return this.orgTypeWarningIsInformational
      ? "admin-configuration-warning admin-configuration-warning-info"
      : "admin-configuration-warning";
  }

  get orgTypeWarningToastVariant() {
    return this.orgTypeWarningIsInformational ? "info" : "warning";
  }

  get retentionFootprint() {
    return this.dashboard?.retentionFootprint || {};
  }

  get retentionCompletedScanCap() {
    if (this.retentionFootprint?.available !== true) {
      return null;
    }

    const rawCap = this.retentionFootprint?.retentionCompletedScanCap;
    const numericCap = Number(rawCap);
    return rawCap !== null &&
      rawCap !== undefined &&
      rawCap !== "" &&
      Number.isInteger(numericCap) &&
      numericCap > 0
      ? numericCap
      : null;
  }

  get isRetentionFootprintAvailable() {
    return this.retentionCompletedScanCap !== null;
  }

  get retentionFootprintHelpText() {
    return RETENTION_FOOTPRINT_HELP_TEXT;
  }

  get retentionFootprintCapCopy() {
    return RETENTION_FOOTPRINT_CAP_COPY;
  }

  get retentionFootprintUnavailableMessage() {
    return RETENTION_FOOTPRINT_UNAVAILABLE_MESSAGE;
  }

  get showRetentionFootprintUnavailable() {
    return !this.isRetentionFootprintAvailable;
  }

  get showRetentionFootprintProtectedNote() {
    return (
      this.isRetentionFootprintAvailable &&
      this.retentionFootprint?.hasProtectedOverflow === true
    );
  }

  get retentionFootprintProtectedOverflowMessage() {
    return RETENTION_FOOTPRINT_PROTECTED_OVERFLOW_MESSAGE;
  }

  get retentionFootprintSummaryItems() {
    return [
      {
        key: "cap",
        dataId: "retention-footprint-cap",
        label: "Completed scan limit",
        valueLabel: this.isRetentionFootprintAvailable
          ? this.formatValue(this.retentionCompletedScanCap)
          : "Unavailable"
      },
      {
        key: "retained-scans",
        dataId: "retention-footprint-retained-scans",
        label: "Completed scans stored",
        valueLabel: this.formatValue(
          this.getRetentionFootprintNumber("retainedCompletedScanCount")
        )
      },
      {
        key: "candidate-scans",
        dataId: "retention-footprint-candidate-scans",
        label: "Completed scans awaiting deletion",
        valueLabel: this.formatValue(
          this.getRetentionFootprintNumber("cleanupCandidateCompletedScanCount")
        )
      },
      {
        key: "retained-rows",
        dataId: "retention-footprint-retained-rows",
        label: "Evidence records stored",
        valueLabel: this.formatValue(
          this.getRetentionFootprintNumber("retainedEvidenceRowCount")
        )
      },
      {
        key: "candidate-rows",
        dataId: "retention-footprint-candidate-rows",
        label: "Evidence records awaiting deletion",
        valueLabel: this.formatValue(
          this.getRetentionFootprintNumber("candidateEvidenceRowCount")
        )
      }
    ];
  }

  get showRetentionFootprintAdminPanel() {
    return this.canShowAdminConfiguration && this.hasDashboard;
  }

  get retentionFootprintAdminCopy() {
    return RETENTION_FOOTPRINT_ADMIN_COPY;
  }

  get retentionFootprintHistoricalReconciliationCopy() {
    return RETENTION_FOOTPRINT_HISTORICAL_RECONCILIATION_COPY;
  }

  get currentRetentionPolicyStatement() {
    return RETENTION_EXPLANATION;
  }

  get retentionPreflightInactiveCopy() {
    return RETENTION_PREFLIGHT_INACTIVE_COPY;
  }

  get generalRetentionWarning() {
    return GENERAL_RETENTION_WARNING;
  }

  get developerEditionEverythingWarning() {
    return DEVELOPER_EDITION_EVERYTHING_WARNING;
  }

  get retentionFootprintRetainedObjectRows() {
    return this.normaliseRetentionFootprintObjectRows(
      this.retentionFootprint?.retainedRowsByObject,
      "retained"
    );
  }

  get retentionFootprintCandidateObjectRows() {
    return this.normaliseRetentionFootprintObjectRows(
      this.retentionFootprint?.candidateRowsByObject,
      "candidate"
    );
  }

  get hasRetentionFootprintObjectRows() {
    return (
      this.retentionFootprintRetainedObjectRows.length > 0 ||
      this.retentionFootprintCandidateObjectRows.length > 0
    );
  }

  get showRetentionFootprintObjectRowDetails() {
    return (
      this.isRetentionFootprintDetailsOpen &&
      this.hasRetentionFootprintObjectRows
    );
  }

  get retentionFootprintDetailsButtonLabel() {
    return this.showRetentionFootprintObjectRowDetails
      ? "Hide record counts"
      : "Show record counts";
  }

  getRetentionFootprintNumber(fieldName, fallbackValue = 0) {
    const numericValue = Number(this.retentionFootprint?.[fieldName]);

    return Number.isFinite(numericValue) && numericValue >= 0
      ? numericValue
      : fallbackValue;
  }

  normaliseRetentionFootprintObjectRows(rows, scope) {
    if (!Array.isArray(rows)) {
      return [];
    }

    return rows
      .filter((row) => row?.objectApiName)
      .map((row, index) => {
        const objectApiName = String(row.objectApiName);
        const numericRowCount = Number(row.rowCount);
        const rowCount =
          Number.isFinite(numericRowCount) && numericRowCount >= 0
            ? numericRowCount
            : 0;

        return {
          key: `${scope}-${objectApiName}-${index}`,
          objectApiName,
          label:
            row.label ||
            RETENTION_FOOTPRINT_OBJECT_LABELS[objectApiName] ||
            objectApiName,
          rowCount,
          rowCountLabel: this.formatValue(rowCount)
        };
      });
  }

  get showScannerFamilyStatusPanel() {
    return this.hasDashboard;
  }

  get isLatestScanIncomplete() {
    return INCOMPLETE_SCAN_STATUS_KEYS.includes(this.latestScanStatusKey);
  }

  get showScannerFamilyStatusPendingMessage() {
    return this.hasDashboard && this.isLatestScanIncomplete;
  }

  get scannerFamilyStatusPendingMessage() {
    return SCANNER_FAMILY_STATUS_PENDING_MESSAGE;
  }

  get showScannerFamilyStatusSummary() {
    return this.hasDashboard && !this.isLatestScanIncomplete;
  }

  get scannerFamilyStatusRows() {
    return this.scannerFamilyStatusAllRows;
  }

  get scannerFamilyStatusAllRows() {
    if (!this.hasDashboard) {
      return [];
    }

    const statuses = Array.isArray(this.dashboard?.scannerFamilyStatuses)
      ? this.dashboard.scannerFamilyStatuses
      : [];

    return statuses
      .filter((status) => status?.familyKey)
      .map((status, index) => this.buildScannerFamilyStatusRow(status, index));
  }

  get scannerFamilySelectedStatusRows() {
    return this.scannerFamilyStatusAllRows.filter(
      (row) => !row.omittedFromScanPlan
    );
  }

  get scannerFamilyOmittedStatusRows() {
    return this.scannerFamilyStatusAllRows.filter(
      (row) => row.omittedFromScanPlan
    );
  }

  get showScannerFamilyOmittedDisclosure() {
    return this.scannerFamilyOmittedStatusRows.length > 0;
  }

  get scannerFamilyOmittedDisclosureLabel() {
    const count = this.scannerFamilyOmittedStatusRows.length;
    return `Not included in this scan plan (${this.formatValue(count)})`;
  }

  get showScannerFamilyScopeNote() {
    return this.scannerFamilySelectedStatusRows.length > 0;
  }

  get scannerFamilyScopeNote() {
    const selectedCount = this.scannerFamilySelectedStatusRows.length;
    const totalCount = this.scannerFamilyStatusAllRows.length;
    return `This scan included ${this.formatValue(selectedCount)} of ${this.formatValue(totalCount)} scanner families. SBS mapping is based only on evidence returned by included scanners.`;
  }

  get showSbsCoverageMap() {
    return this.hasDashboard && !this.isLatestScanIncomplete;
  }

  get sbsPageMetricCards() {
    const selectedRows = this.scannerFamilySelectedStatusRows;
    const evidenceReturnedCount = selectedRows.filter(
      (row) =>
        row.evidenceState === "observed" ||
        row.evidenceState === "zero_observed"
    ).length;

    return [
      {
        key: "includedScannerFamilies",
        dataId: "sbs-page-metric-included-scanner-families",
        label: "Included scanner families",
        value: this.formatValue(selectedRows.length)
      },
      {
        key: "evidenceReturned",
        dataId: "sbs-page-metric-evidence-returned",
        label: "Evidence returned",
        value: this.formatValue(evidenceReturnedCount)
      },
      {
        key: "scannerIssues",
        dataId: "sbs-page-metric-scanner-issues",
        label: "Scanner issues",
        value: this.formatValue(this.sbsScannerIssueCount)
      },
      {
        key: "sbsControlsLoaded",
        dataId: "sbs-page-metric-sbs-controls-loaded",
        label: "SBS controls loaded",
        value: this.sbsControlsLoadedCountLabel
      }
    ];
  }

  get sbsScannerIssueCount() {
    return this.scannerFamilySelectedStatusRows.filter((row) =>
      this.isScannerFamilyIssueRow(row)
    ).length;
  }

  get sbsControlAxisEmptyMessage() {
    return SBS_CONTROL_AXIS_EMPTY_MESSAGE;
  }

  get sbsCoverageMapCountLabel() {
    const count = this.sbsCurrentRegistryControlCount;
    return count === null
      ? "Not loaded"
      : `${this.formatValue(count)} ${count === 1 ? "control" : "controls"}`;
  }

  get sbsCurrentRegistryControlCount() {
    if (!this.showSbsControlInventorySummary) {
      return null;
    }

    const summary = this.sbsControlInventorySummaryContext;
    return summary.statusKey === "current_controls_available"
      ? summary.controlCount
      : null;
  }

  get sbsCoverageMapRegistryStatus() {
    const status = this.dashboard?.sbsRegistryStatus || {};

    return {
      statusKey: this.safeSbsRegistryValue(
        status.statusKey,
        SBS_REGISTRY_STATUS_FALLBACK.statusKey
      ),
      statusLabel: this.safeSbsRegistryValue(
        status.statusLabel,
        SBS_REGISTRY_STATUS_FALLBACK.statusLabel
      ),
      versionLabel: this.safeSbsRegistryValue(
        status.versionLabel,
        SBS_REGISTRY_STATUS_FALLBACK.versionLabel
      ),
      sourceLabel: this.safeSbsRegistryValue(
        status.sourceLabel,
        SBS_REGISTRY_STATUS_FALLBACK.sourceLabel
      ),
      limitation: this.safeSbsRegistryValue(
        status.limitation,
        SBS_REGISTRY_STATUS_FALLBACK.limitation
      )
    };
  }

  get sbsCurrentRegistryIdentityContext() {
    if (this.showSbsControlInventorySummary) {
      const summary = this.sbsControlInventorySummaryContext;

      return {
        statusLabel: summary.statusLabel,
        registryKey: summary.registryKey,
        versionLabel: summary.versionLabel,
        sourceLabel: summary.sourceLabel,
        mappingRevision: summary.mappingRevision,
        controlCount: summary.controlCount,
        mappingRecordCount: summary.mappingRecordCount
      };
    }

    const status = this.sbsCoverageMapRegistryStatus;

    return {
      statusLabel: status.statusLabel,
      registryKey: "Not available",
      versionLabel: status.versionLabel,
      sourceLabel: status.sourceLabel,
      mappingRevision: null,
      controlCount: null,
      mappingRecordCount: null
    };
  }

  get sbsCurrentRegistryIdentityItems() {
    const context = this.sbsCurrentRegistryIdentityContext;

    const items = [
      {
        key: "status",
        dataId: "sbs-current-registry-identity-status",
        label: "Status",
        value: context.statusLabel
      },
      {
        key: "registry",
        dataId: "sbs-current-registry-identity-registry",
        label: "Registry",
        value: context.registryKey
      },
      {
        key: "version",
        dataId: "sbs-current-registry-identity-version",
        label: "Registry version",
        value: context.versionLabel
      },
      {
        key: "source",
        dataId: "sbs-current-registry-identity-source",
        label: "Registry source",
        value: context.sourceLabel
      }
    ];

    if (context.controlCount !== null) {
      items.push({
        key: "controlCount",
        dataId: "sbs-current-registry-identity-control-count",
        label: "Official controls",
        value: this.formatValue(context.controlCount)
      });
    }

    if (context.mappingRecordCount !== null) {
      items.push({
        key: "mappingRecordCount",
        dataId: "sbs-current-registry-identity-mapping-record-count",
        label: "Mapping records",
        value: this.formatValue(context.mappingRecordCount)
      });
    }

    if (context.mappingRevision !== null) {
      items.push({
        key: "mappingRevision",
        dataId: "sbs-current-registry-identity-mapping-revision",
        label: "Mapping revision",
        value: `M${this.formatValue(context.mappingRevision)}`
      });
    }

    return items;
  }

  get sbsCurrentRegistryContextNote() {
    return SBS_CURRENT_REGISTRY_CONTEXT_NOTE;
  }

  get sbsMappingRecordExplanation() {
    return SBS_MAPPING_RECORD_EXPLANATION;
  }

  get sbsControlsLoadedCount() {
    const stampedContext = this.sbsStampedCoverageContext;
    if (
      stampedContext.hasContext &&
      stampedContext.resolverStatusKey !==
        SBS_STAMPED_COVERAGE_STATUS_NATIVE_ONLY &&
      stampedContext.officialControlCount !== null
    ) {
      return stampedContext.officialControlCount;
    }

    return null;
  }

  get sbsControlsLoadedCountLabel() {
    const count = this.sbsControlsLoadedCount;
    return count === null ? "Not loaded" : this.formatValue(count);
  }

  get showSbsRegistryNotLoadedMessage() {
    if (this.showSbsControlInventorySummary) {
      return (
        this.sbsControlInventorySummaryContext.statusKey ===
        "no_current_registry"
      );
    }

    if (
      Object.prototype.hasOwnProperty.call(
        this.dashboard || {},
        "sbsRegistryStatus"
      )
    ) {
      return (
        this.sbsCoverageMapRegistryStatus.statusKey === "no_current_registry"
      );
    }

    return true;
  }

  get showSbsCurrentRegistryContext() {
    return this.showSbsCoverageMap && !this.showSbsRegistryNotLoadedMessage;
  }

  get showSbsCoverageOmittedCaveat() {
    return (
      this.scannerFamilyOmittedStatusRows.length > 0 &&
      this.sbsStampedCoverageContext.unknownErrorControlCount > 0
    );
  }

  get sbsCoverageOmittedCaveat() {
    return "Some controls need review because their scanner families were not included in this scan plan.";
  }

  get showSbsStampedCoverageBlock() {
    const context = this.sbsStampedCoverageContext;

    return (
      this.showSbsCoverageMap &&
      context.hasContext &&
      context.resolverStatusKey !== SBS_STAMPED_COVERAGE_STATUS_NATIVE_ONLY
    );
  }

  get sbsStampedCoverageHeading() {
    return SBS_STAMPED_COVERAGE_HEADING;
  }

  get sbsStampedCoverageContext() {
    const rawContext = this.dashboard?.sbsStampedCoverage;
    const statusKey = this.safeSbsStampedCoverageStatusKey(
      rawContext?.resolverStatusKey
    );
    const statusConfig =
      SBS_STAMPED_COVERAGE_STATUS_CONFIG[statusKey] ||
      SBS_STAMPED_COVERAGE_STATUS_CONFIG[
        SBS_STAMPED_COVERAGE_STATUS_RESOLVER_UNAVAILABLE
      ];
    const assessedControlCountN = this.safeOptionalSbsStampedCoverageCount(
      rawContext?.assessedControlCountN
    );
    const totalControlCountM = this.safeOptionalSbsStampedCoverageCount(
      rawContext?.totalControlCountM
    );
    const computedNotAssessedCount =
      assessedControlCountN !== null && totalControlCountM !== null
        ? Math.max(totalControlCountM - assessedControlCountN, 0)
        : null;
    const notAssessedControlCount =
      this.safeOptionalSbsStampedCoverageCount(
        rawContext?.notAssessedControlCount
      ) ?? computedNotAssessedCount;
    const mappingRevision = this.safeOptionalSbsStampedCoverageCount(
      rawContext?.mappingRevision
    );
    const catalogueBacked = rawContext?.catalogueBacked === true;
    const legacyOrPreCatalogue = rawContext?.legacyOrPreCatalogue === true;
    const coverageCountsReconcile =
      rawContext?.coverageCountsReconcile === true;
    const needsCatalogueReview =
      statusKey === SBS_STAMPED_COVERAGE_STATUS_AVAILABLE &&
      (legacyOrPreCatalogue || !catalogueBacked || !coverageCountsReconcile);

    return {
      hasContext: Boolean(rawContext),
      resolverStatusKey: statusKey,
      statusLabel: needsCatalogueReview ? "Needs review" : statusConfig.label,
      statusMessage: needsCatalogueReview
        ? "Selected-scan SBS evidence needs review."
        : statusConfig.message,
      overlayMode: this.safeSbsStampedCoverageText(
        rawContext?.overlayMode,
        "Not captured"
      ),
      registryKey: this.safeSbsStampedCoverageText(
        rawContext?.registryKey,
        "Not captured"
      ),
      registryVersionLabel: this.safeSbsStampedCoverageText(
        rawContext?.registryVersionLabel,
        "Not captured"
      ),
      registryLoadedAt: rawContext?.registryLoadedAt,
      mappingRevision,
      catalogueBacked,
      legacyOrPreCatalogue,
      coverageCountsReconcile,
      officialControlCount: this.safeOptionalSbsStampedCoverageCount(
        rawContext?.officialControlCount
      ),
      partialEvidenceControlCount: this.safeSbsStampedCoverageCount(
        rawContext?.partialEvidenceControlCount
      ),
      manualRequiredControlCount: this.safeSbsStampedCoverageCount(
        rawContext?.manualRequiredControlCount
      ),
      notCoveredControlCount: this.safeSbsStampedCoverageCount(
        rawContext?.notCoveredControlCount
      ),
      assessedControlCountN,
      totalControlCountM,
      notAssessedControlCount,
      riskEvidenceControlCount: this.safeSbsStampedCoverageCount(
        rawContext?.riskEvidenceControlCount
      ),
      noRiskEvidenceSurfacedControlCount: this.safeSbsStampedCoverageCount(
        rawContext?.noRiskEvidenceSurfacedControlCount
      ),
      unknownErrorControlCount: this.safeSbsStampedCoverageCount(
        rawContext?.unknownErrorControlCount
      ),
      unresolvedOutcomeCount: this.safeSbsStampedCoverageCount(
        rawContext?.unresolvedOutcomeCount
      ),
      missingOutcomeCount: this.safeSbsStampedCoverageCount(
        rawContext?.missingOutcomeCount
      ),
      limitation: this.safeSbsStampedCoverageText(
        rawContext?.limitation,
        "Selected-scan stamped SBS context is unavailable."
      ),
      degradedReason: this.safeOptionalSbsStampedCoverageStatusKey(
        rawContext?.degradedReason
      ),
      derivationAvailable:
        rawContext?.derivationAvailable === true &&
        statusKey === SBS_STAMPED_COVERAGE_STATUS_AVAILABLE &&
        !needsCatalogueReview
    };
  }

  get sbsSelectedScanIdentityItems() {
    const context = this.sbsStampedCoverageContext;
    return [
      {
        key: "registry",
        dataId: "sbs-selected-scan-identity-registry",
        label: "Retained registry",
        value: context.registryKey
      },
      {
        key: "registryVersion",
        dataId: "sbs-selected-scan-identity-version",
        label: "Retained SBS version",
        value: context.registryVersionLabel
      },
      {
        key: "registryLoadedAt",
        dataId: "sbs-selected-scan-identity-loaded-at",
        label: "Registry loaded",
        value: context.registryLoadedAt
          ? this.formatDate(context.registryLoadedAt)
          : "Not captured"
      },
      {
        key: "mappingRevision",
        dataId: "sbs-selected-scan-identity-mapping-revision",
        label: "Retained mapping revision",
        value:
          context.mappingRevision === null
            ? "Not captured"
            : `M${this.formatValue(context.mappingRevision)}`
      },
      {
        key: "catalogueBacked",
        dataId: "sbs-selected-scan-identity-catalogue-backed",
        label: "Catalogue-backed mappings",
        value: context.catalogueBacked ? "Yes" : "Needs review"
      }
    ];
  }

  get sbsStampedCoverageBlockClass() {
    const context = this.sbsStampedCoverageContext;
    const toneClassName = context.derivationAvailable
      ? "sbs-stamped-coverage-block-available"
      : "sbs-stamped-coverage-block-attention";

    return `sbs-stamped-coverage-block ${toneClassName}`;
  }

  get sbsStampedCoverageStatusMessage() {
    return this.sbsStampedCoverageContext.statusMessage;
  }

  get sbsStampedCoverageAssessedCountLabel() {
    return this.formatValue(
      this.sbsStampedCoverageContext.assessedControlCountN
    );
  }

  get sbsStampedCoverageTotalCountLabel() {
    return this.formatValue(this.sbsStampedCoverageContext.totalControlCountM);
  }

  get sbsStampedCoverageNotAssessedDeltaLabel() {
    const count = this.sbsStampedCoverageContext.notAssessedControlCount;
    return this.formatValue(count);
  }

  get showSbsStampedCoverageAvailableContent() {
    return this.sbsStampedCoverageContext.derivationAvailable;
  }

  get showSbsStampedCoverageEmptyContent() {
    return (
      this.sbsStampedCoverageContext.resolverStatusKey ===
      SBS_STAMPED_COVERAGE_STATUS_EMPTY
    );
  }

  get showSbsStampedCoverageDegradedContent() {
    return (
      this.showSbsStampedCoverageBlock &&
      !this.showSbsStampedCoverageAvailableContent &&
      !this.showSbsStampedCoverageEmptyContent
    );
  }

  get sbsStampedCoverageNmItems() {
    const context = this.sbsStampedCoverageContext;
    return [
      {
        key: "official_controls",
        dataId: "sbs-stamped-coverage-count-official-controls",
        label: "Official SBS controls",
        countLabel:
          context.officialControlCount === null
            ? "Not available"
            : this.formatValue(context.officialControlCount)
      },
      {
        key: "partial_evidence",
        dataId: "sbs-stamped-coverage-count-partial-evidence",
        label: "Partial scanner evidence",
        countLabel: this.formatValue(context.partialEvidenceControlCount)
      },
      {
        key: "manual_review",
        dataId: "sbs-stamped-coverage-count-manual-review",
        label: "Manual review",
        countLabel: this.formatValue(context.manualRequiredControlCount)
      },
      {
        key: "outside_scanner_coverage",
        dataId: "sbs-stamped-coverage-count-outside-scanner-coverage",
        label: "Outside current scanner coverage",
        countLabel: this.formatValue(context.notCoveredControlCount)
      }
    ];
  }

  get sbsStampedCoverageStateCountItems() {
    const context = this.sbsStampedCoverageContext;

    if (!context.derivationAvailable) {
      return [];
    }

    return SBS_STAMPED_COVERAGE_STATE_COUNT_CONFIG.map((item) => ({
      key: item.key,
      dataId: `sbs-stamped-coverage-state-${item.key}`,
      label: item.label,
      countLabel: this.formatValue(context[item.fieldName]),
      className: `sbs-stamped-coverage-count-pill ${item.toneClassName}`
    }));
  }

  get sbsStampedCoverageAttentionItems() {
    const context = this.sbsStampedCoverageContext;
    return [
      {
        key: "unresolved_outcome",
        dataId: "sbs-stamped-coverage-attention-unresolved-outcome",
        label: "Unresolved outcome count",
        count: context.unresolvedOutcomeCount
      },
      {
        key: "missing_outcome",
        dataId: "sbs-stamped-coverage-attention-missing-outcome",
        label: "Missing outcome count",
        count: context.missingOutcomeCount
      }
    ]
      .filter((item) => item.count > 0)
      .map((item) => ({
        ...item,
        countLabel: this.formatValue(item.count),
        className:
          "sbs-stamped-coverage-count-pill sbs-stamped-coverage-state-attention"
      }));
  }

  get showSbsStampedCoverageAttentionItems() {
    return this.sbsStampedCoverageAttentionItems.length > 0;
  }

  get sbsStampedCoverageLimitation() {
    return this.sbsStampedCoverageContext.limitation;
  }

  get sbsStampedCoverageDegradedReasonLabel() {
    const reasonKey = this.sbsStampedCoverageContext.degradedReason;
    if (!reasonKey) {
      return this.sbsStampedCoverageContext.statusLabel;
    }

    const config = SBS_STAMPED_COVERAGE_STATUS_CONFIG[reasonKey];
    return config?.label || this.sbsStampedCoverageContext.statusLabel;
  }

  get sbsControlTraceabilityContext() {
    const context = this.dashboard?.sbsControlTraceability;
    return {
      ...(context || {}),
      rows: Array.isArray(context?.rows) ? context.rows : [],
      available: context?.available === true,
      exportAvailable: context?.exportAvailable === true
    };
  }

  get sbsAttributionLicenceUrl() {
    return SBS_ATTRIBUTION_LICENCE_URL;
  }

  get sbsAttributionRetainedVersionLabel() {
    return this.safeSbsStampedCoverageText(
      this.sbsControlTraceabilityContext.registryVersionLabel ||
        this.sbsStampedCoverageContext.registryVersionLabel,
      "Not captured"
    );
  }

  get showSbsControlTraceability() {
    return (
      this.showSbsStampedCoverageBlock &&
      this.sbsControlTraceabilityContext.available
    );
  }

  get isSbsTraceabilityExportDisabled() {
    return !this.sbsControlTraceabilityContext.exportAvailable;
  }

  get sbsTraceOutcomeTiles() {
    const filteredRows = this.sbsControlTraceabilityContext.rows
      .filter(
        (row) =>
          (this.sbsTraceFamilyFilter === "All" ||
            (row.mappedFamilyKeys || []).includes(this.sbsTraceFamilyFilter)) &&
          (this.sbsTraceDegradedFilter === "All" ||
            row.degraded === (this.sbsTraceDegradedFilter === "Yes"))
      );

    return countSbsTraceOutcomes(filteredRows).map(
      ({ key, label, rawCount }) => {
        const count = Number(rawCount) || 0;
        const isInteractive = count > 0;
        const isActive = isInteractive && this.sbsTraceOutcomeFilter === label;

        return {
          key,
          label,
          count: this.formatValue(count),
          outcome: label,
          isInteractive,
          isActive,
          dataId: `sbs-outcome-tile-${key}`,
          className: isActive
            ? "sbs-traceability-tile sbs-traceability-tile-active"
            : "sbs-traceability-tile"
        };
      }
    );
  }

  get sbsTraceCoverageOptions() {
    return [
      "All",
      "Automated",
      "Partial Evidence",
      "Manual Required",
      "Not Covered",
      "Extended Check"
    ].map((value) => ({ label: value, value }));
  }

  get sbsTraceOutcomeOptions() {
    return [
      "All",
      ...SBS_TRACE_OUTCOME_DEFINITIONS.map(({ label }) => label)
    ].map((value) => ({ label: value, value }));
  }

  get sbsTraceFamilyOptions() {
    const families = new Set();
    this.sbsControlTraceabilityContext.rows.forEach((row) =>
      (row?.mappedFamilyKeys || []).forEach((family) => families.add(family))
    );
    return ["All", ...Array.from(families).sort()].map((value) => ({
      label: value,
      value
    }));
  }

  get sbsTraceDegradedOptions() {
    return [
      { label: "All", value: "All" },
      { label: "Degraded", value: "Yes" },
      { label: "Not degraded", value: "No" }
    ];
  }

  get filteredSbsControlTraceabilityRows() {
    return this.sbsControlTraceabilityContext.rows
      .filter(
        (row) =>
          (this.sbsTraceCoverageFilter === "All" ||
            row.coverageType === this.sbsTraceCoverageFilter) &&
          (this.sbsTraceOutcomeFilter === "All" ||
            row.presentationOutcome === this.sbsTraceOutcomeFilter) &&
          (this.sbsTraceFamilyFilter === "All" ||
            (row.mappedFamilyKeys || []).includes(this.sbsTraceFamilyFilter)) &&
          (this.sbsTraceDegradedFilter === "All" ||
            row.degraded === (this.sbsTraceDegradedFilter === "Yes"))
      )
      .map((row) => {
        const retainedFindingCount = Number(row?.retainedFindingCount) || 0;
        const hasMappedFamily =
          Array.isArray(row?.mappedFamilyKeys) &&
          row.mappedFamilyKeys.some(
            (familyKey) => String(familyKey || "").trim().length > 0
          );
        const showDetails = Boolean(
          row?.degradedCause || row?.limitation || row?.safeNextAction
        );

        return {
          ...row,
          retainedFindingCount,
          hasSupportingEvidenceAction:
            row?.supportsSupportingEvidence === true &&
            retainedFindingCount > 0 &&
            hasMappedFamily &&
            row?.coverageType !== "Manual Required" &&
            row?.coverageType !== "Not Covered",
          supportingEvidenceAriaLabel: `Open supporting evidence for ${row?.controlKey}, ${retainedFindingCount} retained findings`,
          showDetails
        };
      });
  }

  get hasFilteredSbsControlTraceabilityRows() {
    return this.filteredSbsControlTraceabilityRows.length > 0;
  }

  get hasActiveSbsTraceFilters() {
    return [
      this.sbsTraceCoverageFilter,
      this.sbsTraceOutcomeFilter,
      this.sbsTraceFamilyFilter,
      this.sbsTraceDegradedFilter
    ].some((value) => value !== "All");
  }

  get sbsTraceActiveFilterLabel() {
    const filters = [
      ["Coverage", this.sbsTraceCoverageFilter],
      ["Outcome", this.sbsTraceOutcomeFilter],
      ["Scanner family", this.sbsTraceFamilyFilter],
      ["Degraded source", this.sbsTraceDegradedFilter]
    ]
      .filter(([, value]) => value !== "All")
      .map(([label, value]) => `${label} = ${value}`);

    return filters.length
      ? `Active filters: ${filters.join("; ")}.`
      : "Active filters: None.";
  }

  get sbsTraceMatchingRowCountLabel() {
    return `Matching retained controls: ${this.formatValue(
      this.filteredSbsControlTraceabilityRows.length
    )} of ${this.formatValue(this.sbsControlTraceabilityContext.rows.length)} retained controls.`;
  }

  get hasActiveFindingSourceFilter() {
    return this.findingSourceFilter !== FINDING_SOURCE_FILTER_ALL_VALUE;
  }

  get activeFindingSourceFilterLabel() {
    return (
      this.findingSourceOptions.find(
        (option) => option.value === this.findingSourceFilter
      )?.label || this.findingSourceFilter
    );
  }

  handleSbsTraceFilterChange(event) {
    const field = event.target?.dataset?.field;
    if (field) this[field] = event.detail.value;
  }

  handleSbsOutcomeDrilldown(event) {
    const outcome = event.currentTarget?.dataset?.outcome;
    if (!outcome) return;

    this.sbsTraceCoverageFilter = "All";
    this.sbsTraceOutcomeFilter = outcome;
  }

  handleOverviewSbsOutcomeClick(event) {
    const outcome = event.currentTarget?.dataset?.outcome;
    const overviewOutcome = this.overviewSbsOutcomeItems.find(
      (item) => item.outcome === outcome
    );
    if (!this.showSbsControlTraceability || !overviewOutcome?.isInteractive) {
      return;
    }

    this.sbsTraceCoverageFilter = "All";
    this.sbsTraceFamilyFilter = "All";
    this.sbsTraceDegradedFilter = "All";
    this.sbsTraceOutcomeFilter = outcome;
    this.isSbsControlBrowserOpen = true;
    this.pendingSbsOutcomeTileFocus =
      overviewOutcome.destinationTileDataId;
    this.routeToDashboardSection("sbsEvidence", "sbs-section-sbs");
  }

  handleClearSbsTraceFilters() {
    this.sbsTraceCoverageFilter = "All";
    this.sbsTraceOutcomeFilter = "All";
    this.sbsTraceFamilyFilter = "All";
    this.sbsTraceDegradedFilter = "All";
  }

  handleSbsControlBrowserToggle(event) {
    this.isSbsControlBrowserOpen = event.currentTarget?.open === true;
  }

  handleSbsCurrentRegistryToggle(event) {
    this.isSbsCurrentRegistryOpen = event.currentTarget?.open === true;
  }

  buildSbsEvidenceGroups(evidence) {
    const findingRows = Array.isArray(evidence.findingRows)
      ? evidence.findingRows
      : [];
    const detailRows = Array.isArray(evidence.detailRows)
      ? evidence.detailRows
      : [];
    const unlinkedDetailRows = Array.isArray(evidence.unlinkedDetailRows)
      ? evidence.unlinkedDetailRows
      : [];
    const findingIndexByKey = new Map();
    const hasFindingKey = (findingKey) =>
      findingKey !== undefined &&
      findingKey !== null &&
      String(findingKey).trim().length > 0;
    const groupedFindingRows = findingRows.map((finding, index) => {
      const findingKey = finding?.findingKey;
      if (hasFindingKey(findingKey) && !findingIndexByKey.has(findingKey)) {
        findingIndexByKey.set(findingKey, index);
      }
      return [];
    });
    const fallbackRowsByFamily = new Map();
    let renderRowSequence = 0;
    const decorateRow = (row) => ({
      ...row,
      renderKey: `sbs-evidence-row-${renderRowSequence++}`
    });
    const addFallbackRow = (row) => {
      const family =
        String(row?.attributedFamilyKey || "").trim() || "scanner family";
      if (!fallbackRowsByFamily.has(family)) {
        fallbackRowsByFamily.set(family, []);
      }
      fallbackRowsByFamily.get(family).push(decorateRow(row));
    };

    detailRows.forEach((row) => {
      const findingKey = row?.findingKey;
      if (hasFindingKey(findingKey) && findingIndexByKey.has(findingKey)) {
        groupedFindingRows[findingIndexByKey.get(findingKey)].push(
          decorateRow(row)
        );
      } else {
        addFallbackRow(row);
      }
    });
    unlinkedDetailRows.forEach(addFallbackRow);

    const groups = findingRows.map((finding, index) => ({
      ...finding,
      groupKey: `finding-${index}-${finding?.findingKey || "without-key"}`,
      heading: finding?.title || finding?.findingKey || "Retained finding",
      rows: groupedFindingRows[index]
    }));
    fallbackRowsByFamily.forEach((rows, family) => {
      const itemLabel = rows.length === 1 ? "item" : "items";
      groups.push({
        groupKey: `fallback-family-${groups.length}`,
        heading: `Attributed to ${family}, not to a specific rule — ${rows.length} ${itemLabel}`,
        rows
      });
    });
    return groups;
  }

  get showSuccessfulSbsEvidencePayload() {
    return (
      this.hasSuccessfulSbsEvidencePayload &&
      !this.isSbsEvidenceLoading &&
      !this.sbsEvidenceError &&
      Boolean(this.selectedSbsEvidence)
    );
  }

  get sbsEvidenceSummary() {
    const evidence = this.selectedSbsEvidence || {};
    const retainedFindingCount = this.formatSbsEvidenceCount(
      evidence.retainedFindingCount
    );
    const affectedItemCount = this.formatSbsEvidenceCount(
      evidence.affectedItemCount
    );
    return `${retainedFindingCount} retained findings · ${affectedItemCount} affected items`;
  }

  formatSbsEvidenceCount(value) {
    if (value === null || value === undefined || value === "") {
      return "Not captured";
    }

    const numericValue = Number(value);
    return Number.isFinite(numericValue)
      ? this.formatValue(numericValue)
      : "Not captured";
  }

  get showSbsEvidenceSourceCap() {
    const sourceDetailLimit = Number(
      this.selectedSbsEvidence?.sourceDetailLimit
    );
    return (
      this.showSuccessfulSbsEvidencePayload &&
      Number.isFinite(sourceDetailLimit) &&
      sourceDetailLimit > 0
    );
  }

  get sbsEvidenceSourceCapStatement() {
    return `Scanner detail retention is capped at ${this.formatValue(
      Number(this.selectedSbsEvidence?.sourceDetailLimit)
    )} rows per scanner family.`;
  }

  get showSbsEvidenceTruncationNotice() {
    return (
      this.showSuccessfulSbsEvidencePayload &&
      (this.selectedSbsEvidence?.findingRowsTruncated === true ||
        this.selectedSbsEvidence?.detailRowsTruncated === true)
    );
  }

  get sbsEvidenceTruncationNotice() {
    const findingRowsTruncated =
      this.selectedSbsEvidence?.findingRowsTruncated === true;
    const detailRowsTruncated =
      this.selectedSbsEvidence?.detailRowsTruncated === true;
    const returnedSubset =
      findingRowsTruncated && detailRowsTruncated
        ? "finding and detail rows"
        : findingRowsTruncated
          ? "finding rows"
          : "detail rows";
    return `Only the bounded returned subset of ${returnedSubset} is shown. Returned rows may differ from retained counts. The retained finding count remains authoritative and was not recalculated.`;
  }

  get showSbsEvidenceLimitation() {
    return (
      this.showSuccessfulSbsEvidencePayload &&
      Boolean(String(this.selectedSbsEvidence?.limitation || "").trim())
    );
  }

  get showSbsEvidenceState() {
    return (
      this.showSuccessfulSbsEvidencePayload &&
      Boolean(String(this.selectedSbsEvidence?.evidenceState || "").trim())
    );
  }

  get sbsEvidenceStateLabel() {
    const state = String(this.selectedSbsEvidence?.evidenceState || "").trim();
    const labels = {
      Available: "Available",
      PartiallyAvailable: "Partially available",
      AggregateOnly: "Aggregate only",
      HistoricalUnavailable: "Historical evidence unavailable",
      Unavailable: "Unavailable"
    };
    return (
      labels[state] ||
      state
        .replace(/([a-z])([A-Z])/g, "$1 $2")
        .replace(/[_-]+/g, " ")
        .replace(/^./, (character) => character.toUpperCase())
    );
  }

  get hasSbsEvidenceExportRows() {
    const evidence = this.selectedSbsEvidence;
    return (
      [
        evidence?.findingRows,
        evidence?.detailRows,
        evidence?.unlinkedDetailRows
      ].some((rows) => Array.isArray(rows) && rows.length > 0) ||
      Boolean(String(evidence?.limitation || "").trim())
    );
  }

  get isSbsEvidenceExportDisabled() {
    const evidence = this.selectedSbsEvidence;
    return (
      !this.showSuccessfulSbsEvidencePayload ||
      !this.hasSbsEvidenceExportRows ||
      !String(evidence?.controlKey || "").trim() ||
      !String(evidence?.scanNumber || "").trim()
    );
  }

  isCurrentSbsEvidenceRequest(requestSequence, controlKey) {
    return (
      requestSequence === this.sbsEvidenceRequestSequence &&
      this.isSbsEvidencePanelOpen &&
      this.sbsEvidenceRequestedControlKey === controlKey &&
      this.selectedSbsEvidence?.controlKey === controlKey
    );
  }

  async handleOpenSbsEvidence(event, automatic = false) {
    const controlKey = event.currentTarget?.dataset?.controlKey;
    if (!controlKey || !this.dashboard?.latestScan?.scanId) return;
    const requestSequence = ++this.sbsEvidenceRequestSequence;
    if (!automatic) {
      this.sbsEvidenceTrigger = event.currentTarget;
      this.sbsEvidenceTriggerControlKey = controlKey;
    }
    this.sbsEvidenceRequestedControlKey = controlKey;
    this.selectedSbsEvidence = { controlKey };
    this.sbsEvidenceGroups = [];
    this.isSbsEvidencePanelOpen = true;
    this.isSbsEvidenceLoading = true;
    this.hasSuccessfulSbsEvidencePayload = false;
    this.sbsEvidenceError = undefined;
    try {
      const evidence = sanitiseIpPayload(
        await getSbsControlEvidence({
          scanId: this.dashboard.latestScan.scanId,
          controlKey
        })
      );
      if (!this.isCurrentSbsEvidenceRequest(requestSequence, controlKey)) {
        return;
      }
      if (
        !evidence ||
        typeof evidence !== "object" ||
        evidence.controlKey !== controlKey
      ) {
        this.sbsEvidenceError = "Supporting evidence could not be loaded.";
        return;
      }
      this.selectedSbsEvidence = evidence;
      this.sbsEvidenceGroups = this.buildSbsEvidenceGroups(evidence);
      this.hasSuccessfulSbsEvidencePayload = true;
    } catch {
      if (!this.isCurrentSbsEvidenceRequest(requestSequence, controlKey)) {
        return;
      }
      this.sbsEvidenceError = "Supporting evidence could not be loaded.";
    } finally {
      if (this.isCurrentSbsEvidenceRequest(requestSequence, controlKey)) {
        this.isSbsEvidenceLoading = false;
        if (!automatic)
          Promise.resolve().then(() =>
            this.template
              .querySelector('[data-id="sbs-evidence-close"]')
              ?.focus()
          );
      }
    }
  }

  handleCloseSbsEvidence() {
    const controlKey = this.sbsEvidenceTriggerControlKey;
    const fallbackTrigger = this.sbsEvidenceTrigger;
    this.sbsEvidenceRequestSequence += 1;
    this.sbsEvidenceRequestedControlKey = undefined;
    this.isSbsEvidencePanelOpen = false;
    this.isSbsEvidenceLoading = false;
    this.hasSuccessfulSbsEvidencePayload = false;
    this.sbsEvidenceError = undefined;
    this.selectedSbsEvidence = undefined;
    this.sbsEvidenceGroups = [];
    this.sbsEvidenceTrigger = undefined;
    this.sbsEvidenceTriggerControlKey = undefined;
    Promise.resolve().then(() => {
      const currentTrigger = controlKey
        ? Array.from(
            this.template.querySelectorAll(".sbs-evidence-count-action")
          ).find((action) => action.dataset?.controlKey === controlKey)
        : undefined;
      const returnTarget = [
        currentTrigger,
        fallbackTrigger,
        this.template.querySelector(
          '.phase-one-tab-spine button[aria-current="page"]'
        ),
        this.template.querySelector(
          ".phase-one-tab-spine button:not([disabled])"
        )
      ].find(
        (target) =>
          target?.isConnected &&
          !target.disabled &&
          typeof target.focus === "function"
      );
      returnTarget?.focus();
    });
  }

  handleSbsEvidenceExport() {
    if (this.isSbsEvidenceExportDisabled) {
      return;
    }
    try {
      const evidence = this.selectedSbsEvidence;
      const csvContent = buildSbsSupportingEvidenceCsvContentHelper({
        ...evidence,
        registryVersionLabel: this.sbsAttributionRetainedVersionLabel
      });
      if (!hasSbsAttributionAndEvidenceRowsHelper(csvContent)) {
        throw new Error("Supporting evidence CSV contains no data rows.");
      }
      this.downloadCsv(
        csvContent,
        `sbs-supporting-evidence-${sanitiseFileNameSegmentHelper(evidence.controlKey)}-${sanitiseFileNameSegmentHelper(evidence.scanNumber)}-${getIsoDateStampHelper()}.csv`
      );
      this.showCsvExportToast(
        "CSV export complete",
        "Supporting evidence exported.",
        "success"
      );
    } catch {
      this.showCsvExportToast(
        "Unable to export CSV",
        "Supporting evidence could not be exported safely.",
        "error"
      );
    }
  }

  handleSbsTraceabilityExport() {
    const context = this.sbsControlTraceabilityContext;
    if (!context.exportAvailable) return;

    try {
      this.downloadCsv(
        buildSbsControlTraceabilityCsvContentHelper(context),
        `sbs-control-evidence-${sanitiseFileNameSegmentHelper(context.scanNumber)}-${getIsoDateStampHelper()}.csv`
      );
      this.showCsvExportToast(
        "CSV export complete",
        `Exported ${this.formatRecordCount(context.rows.length)}.`,
        "success"
      );
    } catch {
      this.showCsvExportToast(
        "Unable to export CSV",
        "The retained control traceability CSV could not be generated safely.",
        "error"
      );
    }
  }

  get showNativeCapabilityContext() {
    return this.showSbsCoverageMap;
  }

  get nativeCapabilityContextHeading() {
    return NATIVE_CAPABILITY_CONTEXT_HEADING;
  }

  get nativeCapabilityContextBasisLabel() {
    return NATIVE_CAPABILITY_CONTEXT_BASIS_LABEL;
  }

  get nativeCapabilityContextCaveat() {
    return NATIVE_CAPABILITY_CONTEXT_CAVEAT;
  }

  get nativeCapabilityManualVerificationSummary() {
    const count = this.nativeCapabilityContextRows.length;

    return `${this.formatValue(
      count
    )} Salesforce-native controls need manual verification`;
  }

  get manualReviewAreasDisclosureLabel() {
    const count = this.showNativeCapabilityContext
      ? this.nativeCapabilityContextRows.length
      : 0;
    return `Manual review areas (${this.formatValue(count)})`;
  }

  get nativeCapabilityContextEmptyState() {
    return NATIVE_CAPABILITY_CONTEXT_EMPTY_STATE;
  }

  get nativeCapabilityContextRows() {
    const rows = Array.isArray(this.dashboard?.nativeCapabilityRegisterRows)
      ? this.dashboard.nativeCapabilityRegisterRows
      : [];

    return rows
      .slice(0, NATIVE_CAPABILITY_CONTEXT_ROW_CAP)
      .map((row, index) => this.buildNativeCapabilityContextRow(row, index));
  }

  get hasNativeCapabilityContextRows() {
    return this.nativeCapabilityContextRows.length > 0;
  }

  get nativeCapabilityContextCountLabel() {
    const rows = Array.isArray(this.dashboard?.nativeCapabilityRegisterRows)
      ? this.dashboard.nativeCapabilityRegisterRows
      : [];
    const shownRowCount = Math.min(
      rows.length,
      NATIVE_CAPABILITY_CONTEXT_ROW_CAP
    );

    return `Capabilities shown: ${this.formatValue(
      shownRowCount
    )} of ${this.formatValue(
      rows.length
    )} available capability rows. Display cap: ${this.formatValue(NATIVE_CAPABILITY_CONTEXT_ROW_CAP)}.`;
  }

  get showNativeCapabilityContextCapNotice() {
    const rows = Array.isArray(this.dashboard?.nativeCapabilityRegisterRows)
      ? this.dashboard.nativeCapabilityRegisterRows
      : [];

    return rows.length > NATIVE_CAPABILITY_CONTEXT_ROW_CAP;
  }

  get nativeCapabilityContextCapNotice() {
    return `Only the first ${this.formatValue(
      NATIVE_CAPABILITY_CONTEXT_ROW_CAP
    )} capability rows are shown.`;
  }

  get showSbsControlInventorySummary() {
    return (
      this.showSbsCoverageMap &&
      Object.prototype.hasOwnProperty.call(
        this.dashboard || {},
        "sbsControlInventorySummary"
      )
    );
  }

  get sbsControlInventorySummaryContext() {
    const rawSummary = this.dashboard?.sbsControlInventorySummary || {};
    const statusKey = this.safeSbsControlInventoryText(
      rawSummary.statusKey,
      SBS_CONTROL_INVENTORY_FALLBACK.statusKey
    );
    const statusConfig =
      SBS_CONTROL_INVENTORY_STATE_CONFIG[statusKey] ||
      SBS_CONTROL_INVENTORY_STATE_CONFIG.controls_unavailable;

    return {
      statusKey,
      statusLabel: this.safeSbsControlInventoryText(
        rawSummary.statusLabel,
        statusConfig.statusLabel
      ),
      registryKey: this.safeSbsControlInventoryText(
        rawSummary.registryKey,
        SBS_CONTROL_INVENTORY_FALLBACK.registryKey
      ),
      versionLabel: this.safeSbsControlInventoryText(
        rawSummary.versionLabel,
        SBS_CONTROL_INVENTORY_FALLBACK.versionLabel
      ),
      sourceLabel: this.safeSbsControlInventoryText(
        rawSummary.sourceLabel,
        SBS_CONTROL_INVENTORY_FALLBACK.sourceLabel
      ),
      controlCount: this.safeSbsControlInventoryCount(rawSummary.controlCount),
      returnedRowCount: this.safeSbsControlInventoryCount(
        rawSummary.returnedRowCount
      ),
      mappingRevision: this.safeOptionalSbsStampedCoverageCount(
        rawSummary.mappingRevision
      ),
      mappingRecordCount: this.safeSbsControlInventoryCount(
        rawSummary.mappingRecordCount
      ),
      automatedCount: this.safeSbsControlInventoryCount(
        rawSummary.automatedCount
      ),
      partialEvidenceCount: this.safeSbsControlInventoryCount(
        rawSummary.partialEvidenceCount
      ),
      manualRequiredCount: this.safeSbsControlInventoryCount(
        rawSummary.manualRequiredCount
      ),
      notCoveredCount: this.safeSbsControlInventoryCount(
        rawSummary.notCoveredCount
      ),
      extendedCheckCount: this.safeSbsControlInventoryCount(
        rawSummary.extendedCheckCount
      ),
      notEvaluatedCount: this.safeSbsControlInventoryCount(
        rawSummary.notEvaluatedCount
      ),
      limitation: this.safeSbsControlInventoryText(
        rawSummary.limitation,
        statusConfig.limitation
      ),
      stateMessage: statusConfig.stateMessage,
      showCounts: statusConfig.showCounts === true
    };
  }

  get sbsControlInventoryCountItems() {
    const summary = this.sbsControlInventorySummaryContext;

    if (!summary.showCounts) {
      return [];
    }

    return SBS_CONTROL_INVENTORY_COUNT_CONFIG.map((item) => {
      const toneClassName = item.toneLabel
        ? this.getSbsCoverageMapStatusToneClassName(item.toneLabel)
        : "sbs-control-inventory-count-neutral";

      return {
        key: item.key,
        dataId: `sbs-control-inventory-count-${item.key}`,
        label: item.label,
        countLabel: this.formatValue(summary[item.fieldName]),
        className: `sbs-control-inventory-count-pill ${toneClassName}`
      };
    });
  }

  get showSbsControlInventoryCounts() {
    return this.sbsControlInventorySummaryContext.showCounts;
  }

  get sbsControlInventoryStateMessage() {
    return this.sbsControlInventorySummaryContext.stateMessage;
  }

  get sbsControlInventoryLimitation() {
    return this.sbsControlInventorySummaryContext.limitation;
  }

  get showSbsControlInventoryRows() {
    return (
      this.showSbsCoverageMap &&
      Object.prototype.hasOwnProperty.call(
        this.dashboard || {},
        "sbsControlInventoryRows"
      )
    );
  }

  get sbsControlInventoryRowsHeading() {
    return SBS_CONTROL_INVENTORY_ROWS_HEADING;
  }

  get sbsControlInventoryRowsBasisLabel() {
    return SBS_CONTROL_INVENTORY_ROWS_BASIS_LABEL;
  }

  get sbsControlInventoryRowsContext() {
    const rawContext = this.dashboard?.sbsControlInventoryRows || {};
    const statusKey = this.safeSbsControlInventoryText(
      rawContext.statusKey,
      SBS_CONTROL_INVENTORY_FALLBACK.statusKey
    );
    const statusConfig =
      SBS_CONTROL_INVENTORY_ROWS_STATE_CONFIG[statusKey] ||
      SBS_CONTROL_INVENTORY_ROWS_STATE_CONFIG.controls_unavailable;
    const rowLimit = this.safeSbsControlInventoryRowLimit(rawContext.rowLimit);
    const rawRows = Array.isArray(rawContext.rows) ? rawContext.rows : [];
    const rows = rawRows
      .slice(0, rowLimit)
      .map((row, index) => this.buildSbsControlInventoryRowItem(row, index));

    return {
      statusKey,
      controlCount: this.safeSbsControlInventoryCount(rawContext.controlCount),
      returnedRowCount: this.safeSbsControlInventoryCount(
        rawContext.returnedRowCount
      ),
      rowLimit,
      rows,
      showRows: statusConfig.showRows === true && rows.length > 0,
      stateMessage: statusConfig.stateMessage,
      limitation: statusConfig.limitation,
      truncated: rawContext.truncated === true || rawRows.length > rowLimit
    };
  }

  get sbsControlInventoryRowsCountLabel() {
    const context = this.sbsControlInventoryRowsContext;

    return `Control rows returned: ${this.formatValue(
      context.returnedRowCount
    )} of ${this.formatValue(context.controlCount)} current registry controls. Row cap: ${this.formatValue(
      context.rowLimit
    )}.`;
  }

  get sbsControlInventoryRowsStateMessage() {
    return this.sbsControlInventoryRowsContext.stateMessage;
  }

  get sbsControlInventoryRowsLimitation() {
    return this.sbsControlInventoryRowsContext.limitation;
  }

  get showSbsControlInventoryRowCapNotice() {
    return this.sbsControlInventoryRowsContext.truncated;
  }

  get sbsControlInventoryRowCapNotice() {
    const context = this.sbsControlInventoryRowsContext;

    return `Only the first ${this.formatValue(
      context.rowLimit
    )} rows are shown.`;
  }

  get showSbsControlInventoryRowItems() {
    return this.sbsControlInventoryRowsContext.showRows;
  }

  get sbsControlInventoryRowItems() {
    return this.sbsControlInventoryRowsContext.rows;
  }

  get scannerFamilyEvidenceStateByFamilyKey() {
    const statusesByFamilyKey = new Map();

    this.scannerFamilyStatusByFamilyKey.forEach((status, familyKey) => {
      statusesByFamilyKey.set(
        familyKey,
        this.normaliseScannerFamilyEvidenceState(status?.evidenceState)
      );
    });

    return statusesByFamilyKey;
  }

  get scannerFamilyStatusByFamilyKey() {
    const statuses = Array.isArray(this.dashboard?.scannerFamilyStatuses)
      ? this.dashboard.scannerFamilyStatuses
      : [];
    const statusesByFamilyKey = new Map();

    statuses.forEach((status) => {
      const familyKey = this.normaliseScannerFamilyKey(status?.familyKey);

      if (!familyKey) {
        return;
      }

      statusesByFamilyKey.set(familyKey, status);
    });

    return statusesByFamilyKey;
  }

  buildScannerFamilyStatusRow(status, index) {
    const recognisedState = this.normaliseRecognisedScannerFamilyEvidenceState(
      status?.evidenceState
    );
    const state = recognisedState || "unknown";
    const config = SCANNER_FAMILY_STATE_CONFIG[state];
    const familyKey = this.normaliseScannerFamilyKey(status?.familyKey);
    const familyLabel = this.getScannerFamilyLabel(familyKey);
    const diagnostic = this.getScannerFamilyDiagnostic(familyKey, state);
    const sbsMappingContext = this.buildScannerFamilySbsMappingContext(
      status?.sbsMapping,
      familyKey
    );
    const showStateMarker = !["observed", "zero_observed"].includes(state);
    const unavailableState = [
      "scanner_error",
      "unavailable",
      "unknown"
    ].includes(state);

    const dataId = `scanner-family-status-${familyKey
      .toLowerCase()
      .replace(/[^a-z0-9_-]/g, "-")}`;

    return {
      key: `${familyKey}-${state}-${index}`,
      dataId,
      omittedDataId: `${dataId}-omitted`,
      familyKey,
      familyLabel,
      evidenceState: state,
      safeReasonCode: status?.safeReasonCode,
      hasRecognisedEvidenceState: Boolean(recognisedState),
      omittedFromScanPlan: SCANNER_FAMILY_OMITTED_STATES.has(state),
      showStateMarker,
      stateIconName: unavailableState ? "utility:error" : "utility:dash",
      stateIconVariant: null,
      stateLabel:
        diagnostic?.stateLabel ||
        (config.reason
          ? `${config.label} \u2014 ${config.reason}`
          : config.label),
      message: diagnostic?.message || config.message,
      badgeClassName: config.className,
      itemClassName: config.itemClassName,
      ...sbsMappingContext
    };
  }

  buildSbsCoverageMapRow(status, index) {
    const familyKey = String(status?.familyKey || "unknown");
    const mapping = status?.sbsMapping || {};
    const coverageStatus = this.normaliseSbsCoverageMapCoverageStatus(
      mapping.coverageStatus
    );
    const mappingStatus = this.normaliseSbsCoverageMapMappingStatus(
      mapping,
      coverageStatus
    );
    const evaluationStatus =
      this.normaliseSbsCoverageMapEvaluationStatus(coverageStatus);

    return {
      key: `${familyKey}-${coverageStatus}-${index}`,
      dataId: `sbs-coverage-map-row-${this.normaliseScannerFamilyKey(
        familyKey
      )}`,
      familyLabel: this.getScannerFamilyLabel(familyKey),
      mappingStatus,
      coverageStatus,
      evaluationStatus,
      mappingStatusClassName:
        this.getSbsCoverageMapStatusClassName(mappingStatus),
      coverageStatusClassName:
        this.getSbsCoverageMapStatusClassName(coverageStatus),
      evaluationStatusClassName:
        this.getSbsCoverageMapStatusClassName(evaluationStatus)
    };
  }

  normaliseSbsCoverageMapMappingStatus(mapping, coverageStatus) {
    const mappingStatus = this.safeSbsCoverageMapStatus(
      mapping?.mappingStatus,
      null
    );
    const alignmentType = this.safeSbsCoverageMapStatus(
      mapping?.alignmentType,
      "Not Mapped"
    );

    if (coverageStatus === "Not Covered" || mappingStatus === "Not Mapped") {
      return "Not Mapped";
    }

    if (
      [
        "Automated",
        "Partial Evidence",
        "Manual Required",
        "Extended Check"
      ].includes(alignmentType)
    ) {
      return alignmentType;
    }

    return "Not Mapped";
  }

  normaliseSbsCoverageMapCoverageStatus(value) {
    const coverageStatus = this.safeSbsCoverageMapStatus(value, "Not Covered");

    return [
      "Automated",
      "Partial Evidence",
      "Manual Required",
      "Not Covered",
      "Extended Check"
    ].includes(coverageStatus)
      ? coverageStatus
      : "Not Covered";
  }

  normaliseSbsCoverageMapEvaluationStatus(coverageStatus) {
    return coverageStatus === "Manual Required"
      ? "Manual Required"
      : "Needs review";
  }

  safeSbsCoverageMapStatus(value, fallback) {
    const text = String(value || "").trim();

    return SBS_COVERAGE_SAFE_STATUSES.includes(text) ? text : fallback;
  }

  safeSbsRegistryValue(value, fallback) {
    const text = String(value || "").trim();
    return text || fallback;
  }

  safeSbsStampedCoverageStatusKey(value) {
    const text = String(value || "").trim();

    return Object.prototype.hasOwnProperty.call(
      SBS_STAMPED_COVERAGE_STATUS_CONFIG,
      text
    )
      ? text
      : SBS_STAMPED_COVERAGE_STATUS_RESOLVER_UNAVAILABLE;
  }

  safeOptionalSbsStampedCoverageStatusKey(value) {
    const text = String(value || "").trim();
    if (!text) {
      return null;
    }

    return this.safeSbsStampedCoverageStatusKey(text);
  }

  safeSbsStampedCoverageText(value, fallback) {
    const text = String(value || "").trim();
    return text || fallback;
  }

  safeSbsStampedCoverageCount(value) {
    const numberValue = Number(value);
    return Number.isFinite(numberValue) && numberValue > 0
      ? Math.trunc(numberValue)
      : 0;
  }

  safeOptionalSbsStampedCoverageCount(value) {
    if (value === null || value === undefined || value === "") {
      return null;
    }

    const numberValue = Number(value);
    return Number.isFinite(numberValue) && numberValue >= 0
      ? Math.trunc(numberValue)
      : null;
  }

  safeSbsControlInventoryText(value, fallback) {
    const text = String(value || "").trim();
    return text || fallback;
  }

  safeSbsControlInventoryCount(value) {
    const numberValue = Number(value);
    return Number.isFinite(numberValue) && numberValue > 0
      ? Math.trunc(numberValue)
      : 0;
  }

  safeSbsControlInventoryRowLimit(value) {
    const numberValue = Number(value);

    if (!Number.isFinite(numberValue) || numberValue <= 0) {
      return SBS_CONTROL_INVENTORY_ROW_CAP;
    }

    return Math.min(Math.trunc(numberValue), SBS_CONTROL_INVENTORY_ROW_CAP);
  }

  buildNativeCapabilityContextRow(row, index) {
    const coverageType = this.normaliseNativeCapabilityCoverageType(
      row?.coverageType
    );
    const postureState = this.normaliseNativeCapabilityPostureState(
      row?.postureState
    );
    const sbsAlignmentType = this.normaliseNativeCapabilitySbsAlignmentType(
      row?.sbsAlignmentType
    );

    return {
      key: `native-capability-context-row-${index}`,
      dataId: `native-capability-context-row-${index}`,
      capabilityLabel: this.safeNativeCapabilityText(
        row?.capabilityLabel,
        "Not available"
      ),
      nativeSource: this.safeNativeCapabilityText(
        row?.nativeSource,
        "Not available"
      ),
      coverageType,
      sbsAlignmentType,
      postureState,
      postureStateClassName:
        this.getNativeCapabilityPostureStateClassName(postureState),
      verificationPath: this.safeNativeCapabilityText(
        row?.verificationPath,
        "Not available"
      ),
      limitation: this.safeNativeCapabilityText(
        row?.limitation,
        "Not available"
      ),
      observatoryValue: this.safeNativeCapabilityText(
        row?.observatoryValue,
        "Not available"
      )
    };
  }

  safeNativeCapabilityText(value, fallback) {
    const text = String(value || "").trim();
    return text || fallback;
  }

  normaliseNativeCapabilityCoverageType(value) {
    const coverageType = this.safeNativeCapabilityText(value, "Not available");

    return NATIVE_CAPABILITY_COVERAGE_TYPES.includes(coverageType)
      ? coverageType
      : "Not available";
  }

  normaliseNativeCapabilityPostureState(value) {
    const postureState = this.safeNativeCapabilityText(value, "Not Evaluated");

    if (postureState === "Unavailable") {
      return "Needs review";
    }

    return NATIVE_CAPABILITY_POSTURE_STATES.includes(postureState)
      ? postureState
      : "Not Evaluated";
  }

  normaliseNativeCapabilitySbsAlignmentType(value) {
    const sbsAlignmentType = this.safeNativeCapabilityText(
      value,
      "Not Evaluated"
    );

    return NATIVE_CAPABILITY_SBS_ALIGNMENT_TYPES.includes(sbsAlignmentType)
      ? sbsAlignmentType
      : "Not Evaluated";
  }

  getNativeCapabilityPostureStateClassName(postureState) {
    return `sbs-coverage-map-status ${this.getNativeCapabilityPostureStateToneClassName(
      postureState
    )}`;
  }

  getNativeCapabilityPostureStateToneClassName(postureState) {
    if (postureState === "Needs review") {
      return "sbs-stamped-coverage-state-attention";
    }

    if (postureState === "Partial") {
      return "sbs-coverage-map-status-partial-evidence";
    }

    if (postureState === "Unsupported") {
      return "sbs-coverage-map-status-extended-check";
    }

    if (
      postureState === "Not Enabled" ||
      postureState === "Not Licensed" ||
      postureState === "Unavailable"
    ) {
      return "sbs-coverage-map-status-not-covered";
    }

    return "sbs-coverage-map-status-not-evaluated";
  }

  buildSbsControlInventoryRowItem(row, index) {
    const coverageStatus = this.normaliseSbsControlInventoryCoverageStatus(
      row?.coverageStatus
    );

    return {
      key: `sbs-control-inventory-row-${index}`,
      dataId: `sbs-control-inventory-row-${index}`,
      controlKey: this.safeSbsControlInventoryText(
        row?.controlKey,
        "Not available"
      ),
      controlTitle: this.safeSbsControlInventoryText(
        row?.controlTitle,
        "Not available"
      ),
      domainLabel: this.safeSbsControlInventoryText(
        row?.domainLabel,
        "Not available"
      ),
      categoryLabel: this.safeSbsControlInventoryText(
        row?.categoryLabel,
        "Not available"
      ),
      coverageStatus,
      coverageStatusClassName:
        this.getSbsCoverageMapStatusClassName(coverageStatus),
      scannerFamilyKey: this.normaliseSbsControlInventoryScannerFamilies(
        row?.scannerFamilyKey
      ),
      displayOrder: this.safeSbsControlInventoryDisplayOrder(row?.displayOrder)
    };
  }

  normaliseSbsControlInventoryCoverageStatus(value) {
    const coverageStatus = this.safeSbsControlInventoryText(
      value,
      "Not Evaluated"
    );

    const normalisedStatus = [
      "Automated",
      "Partial Evidence",
      "Manual Required",
      "Not Covered",
      "Extended Check",
      "Not Evaluated"
    ].includes(coverageStatus)
      ? coverageStatus
      : "Not Evaluated";

    return normalisedStatus === "Not Evaluated"
      ? "Needs review"
      : normalisedStatus;
  }

  normaliseSbsControlInventoryScannerFamilies(value) {
    const scannerFamilies = this.safeSbsControlInventoryText(
      value,
      "Needs review"
    );
    const normalisedValue = this.normaliseMetricKey(scannerFamilies);

    return ["notmapped", "pendingsbsmapping"].includes(normalisedValue)
      ? "Needs review"
      : scannerFamilies;
  }

  safeSbsControlInventoryDisplayOrder(value) {
    if (value === null || value === undefined || value === "") {
      return "Not available";
    }

    const numberValue = Number(value);
    return Number.isFinite(numberValue)
      ? this.formatValue(Math.trunc(numberValue))
      : "Not available";
  }

  getSbsCoverageMapStatusClassName(statusLabel) {
    return `sbs-coverage-map-status ${this.getSbsCoverageMapStatusToneClassName(
      statusLabel
    )}`;
  }

  getSbsCoverageMapStatusToneClassName(statusLabel) {
    const statusClass =
      SBS_COVERAGE_STATUS_CLASS_BY_LABEL[statusLabel] ||
      SBS_COVERAGE_STATUS_CLASS_BY_LABEL["Not Mapped"];

    return statusClass;
  }

  buildScannerFamilySbsMappingContext(mapping, familyKey) {
    if (!mapping) {
      return {
        hasSbsMappingContext: false
      };
    }

    const alignmentType = this.safeScannerFamilySbsValue(mapping.alignmentType);
    const alignmentReference = this.safeScannerFamilySbsValue(
      mapping.alignmentReference
    );
    const coverageStatus = this.safeScannerFamilySbsValue(
      mapping.coverageStatus
    );
    const evaluationStatus = this.safeScannerFamilySbsValue(
      mapping.evaluationStatus
    );
    const registryVersion = this.safeScannerFamilySbsValue(
      mapping.registryVersion
    );
    const limitation = this.safeScannerFamilySbsValue(mapping.limitation);
    const mappingDisplay =
      alignmentType === alignmentReference
        ? alignmentType
        : `${alignmentType} / ${alignmentReference}`;

    return {
      hasSbsMappingContext: true,
      sbsMappingDataId: `scanner-family-sbs-mapping-${this.normaliseScannerFamilyKey(
        familyKey
      )}`,
      sbsMappingDisplay: mappingDisplay,
      sbsMappingCoverageStatus: coverageStatus,
      sbsMappingEvaluationStatus: evaluationStatus,
      sbsMappingRegistryVersion: registryVersion,
      sbsMappingNote: `${SCANNER_FAMILY_SBS_MAPPING_NOTE} ${limitation}`
    };
  }

  safeScannerFamilySbsValue(value) {
    const text = String(value || "").trim();
    return text || SCANNER_FAMILY_SBS_FALLBACK_VALUE;
  }

  normaliseScannerFamilyEvidenceState(value) {
    return (
      this.normaliseRecognisedScannerFamilyEvidenceState(value) || "unknown"
    );
  }

  normaliseRecognisedScannerFamilyEvidenceState(value) {
    const state = String(value || "")
      .trim()
      .toLowerCase()
      .replace(/[-\s]+/g, "_");

    return Object.prototype.hasOwnProperty.call(
      SCANNER_FAMILY_STATE_CONFIG,
      state
    )
      ? state
      : null;
  }

  normaliseScannerFamilyKey(value) {
    return String(value || "")
      .trim()
      .toLowerCase()
      .replace(/[-\s]+/g, "_");
  }

  getScannerFamilyDiagnostic(familyKey, evidenceState) {
    const normalisedFamilyKey = this.normaliseScannerFamilyKey(familyKey);
    const state = this.normaliseScannerFamilyEvidenceState(evidenceState);
    const evidenceReadFailurePresentation =
      this.getScannerFamilyEvidenceReadFailurePresentation(
        normalisedFamilyKey,
        state
      );
    const scannerErrorReasonPresentation =
      this.getScannerErrorReasonPresentation(normalisedFamilyKey, state);

    if (evidenceReadFailurePresentation) {
      return {
        stateLabel: SCANNER_FAMILY_STATE_CONFIG.unknown.label,
        metricLabel: METRIC_SCANNER_FAMILY_STATE_CONFIG.unknown.label,
        message: `${evidenceReadFailurePresentation.limitation} ${evidenceReadFailurePresentation.nextAction}`,
        evidenceLimitation: evidenceReadFailurePresentation.limitation
      };
    }

    if (scannerErrorReasonPresentation) {
      const reasonLabel = lowerCaseSentenceStart(
        scannerErrorReasonPresentation.cause
      );

      return {
        stateLabel: `Scanner issue \u2014 ${reasonLabel}`,
        metricLabel: `Not assessed \u2014 ${reasonLabel}`,
        message: `Cause: ${scannerErrorReasonPresentation.cause} Evidence unavailable: reliable retained output for this family. Next action: ${scannerErrorReasonPresentation.nextAction}`
      };
    }

    const status = this.scannerFamilyStatusByFamilyKey.get(normalisedFamilyKey);
    if (
      status?.safeReasonCode === "capacity_truncated" &&
      state === "unavailable"
    ) {
      return {
        stateLabel: "Not assessed — scan read capacity reached",
        metricLabel: "Not assessed — scan read capacity reached",
        message:
          "The source population exceeded this scan’s safe read capacity, so complete evidence was not retained. This is not a zero result."
      };
    }
    if (
      state === "unsupported" &&
      status?.safeReasonCode === "source_not_exposed"
    ) {
      const siteEvidenceReturned =
        normalisedFamilyKey === "site_exposure" &&
        ((status.observedMetricCount || 0) > 0 ||
          (status.zeroObservedMetricCount || 0) > 0);
      return {
        stateLabel: siteEvidenceReturned
          ? "Evidence returned with caveat"
          : "Not assessed — source not exposed in this org.",
        metricLabel: siteEvidenceReturned
          ? "Evidence returned with caveat"
          : "Not assessed — source not exposed in this org.",
        message: siteEvidenceReturned
          ? "Salesforce Sites were assessed. Salesforce did not expose the Experience Cloud Network source to this Apex runtime at scan time. This is not a zero result or a scan failure."
          : "Salesforce did not expose the Experience Cloud Network source to this Apex runtime at scan time, so Network inventory was not assessed. This is not a zero result or a scan failure."
      };
    }

    if (normalisedFamilyKey !== "permission_risk" || state !== "unavailable") {
      return null;
    }

    const coverageKeys = Array.isArray(status?.coverageKeys)
      ? status.coverageKeys
      : [];
    const sourceLabels = [
      ...new Set(
        coverageKeys
          .map(
            (coverageKey) =>
              PERMISSION_RISK_COVERAGE_SOURCE_LABELS[
                String(coverageKey || "")
                  .trim()
                  .toLowerCase()
              ]
          )
          .filter(Boolean)
      )
    ];
    const sourceLabel =
      sourceLabels.length > 0 ? sourceLabels.join(" and ") : "Permission Risk";
    const sourceDescription =
      sourceLabels.length > 1
        ? `${sourceLabel} sources`
        : `${sourceLabel} source`;
    const reasonCode = String(status?.safeReasonCode || "")
      .trim()
      .toLowerCase();
    if (
      sourceLabels.length === 0 &&
      !PERMISSION_RISK_REASON_CONFIG[reasonCode]
    ) {
      return null;
    }
    const reasonConfig =
      PERMISSION_RISK_REASON_CONFIG[reasonCode] ||
      PERMISSION_RISK_DEFAULT_REASON_CONFIG;

    return {
      stateLabel: `Scanner issue \u2014 ${sourceDescription} unavailable.`,
      metricLabel: `Partial evidence \u2014 ${sourceDescription} unavailable.`,
      message: `Cause: ${sourceDescription} \u2014 ${reasonConfig.cause}. Evidence partial: successful Permission Risk evidence from other supported sources remains retained. Next action: ${reasonConfig.nextAction}`
    };
  }

  getScannerErrorReasonPresentation(familyKey, evidenceState) {
    const normalisedFamilyKey = this.normaliseScannerFamilyKey(familyKey);
    const state = this.normaliseScannerFamilyEvidenceState(evidenceState);
    const status = this.scannerFamilyStatusByFamilyKey.get(normalisedFamilyKey);

    return resolveScannerErrorReasonPresentation(state, status?.safeReasonCode);
  }

  getScannerFamilyEvidenceReadFailurePresentation(familyKey, evidenceState) {
    const normalisedFamilyKey = this.normaliseScannerFamilyKey(familyKey);
    const state = this.normaliseScannerFamilyEvidenceState(evidenceState);
    const status = this.scannerFamilyStatusByFamilyKey.get(normalisedFamilyKey);

    return resolveScannerFamilyEvidenceReadFailurePresentation(
      state,
      status?.safeReasonCode
    );
  }

  getScannerFamilyLabel(familyKey) {
    const key = String(familyKey || "").toLowerCase();

    if (SCANNER_FAMILY_LABELS[key]) {
      return SCANNER_FAMILY_LABELS[key];
    }

    return key
      .split("_")
      .filter(Boolean)
      .map((segment) => segment.charAt(0).toUpperCase() + segment.slice(1))
      .join(" ");
  }

  get showHealthCheckSetupWarning() {
    return this.hasCurrentHealthCheckActionableDegradedStatus;
  }

  get showHealthCheckSetupLink() {
    const classification = this.currentHealthCheckStatus?.classification;
    return (
      classification ===
        HEALTH_CHECK_CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED ||
      classification === HEALTH_CHECK_CLASSIFICATION_NAMED_CREDENTIAL_MISSING
    );
  }

  get healthCheckSetupLinkHref() {
    return HEALTH_CHECK_SETUP_WARNING_HREF;
  }

  get healthCheckSetupWarningLabel() {
    const classification = this.currentHealthCheckStatus?.classification;

    if (
      classification === HEALTH_CHECK_CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED
    ) {
      return "Health Check auth required";
    }

    if (
      classification === HEALTH_CHECK_CLASSIFICATION_NAMED_CREDENTIAL_MISSING
    ) {
      return "Health Check setup required";
    }

    if (classification === HEALTH_CHECK_CLASSIFICATION_FORBIDDEN) {
      return "Health Check permission review required";
    }

    return "Health Check review required";
  }

  get healthCheckSetupWarningMessage() {
    return (
      this.currentHealthCheckStatus?.message ||
      "Health Check availability requires review before relying on this posture area."
    );
  }

  async openHealthCheckSetupInstructions(event) {
    if (!this.canPerformSetupActions) {
      return;
    }

    this.isHealthCheckSetupInstructionsOpen = true;
    this.hasOpenedSetupInstructions = true;
    if (
      event?.currentTarget?.dataset?.setupEntry === "start" &&
      this.currentSetupStepKey === SETUP_STEP_ENDPOINT &&
      !this.isPrepareSetupEndpointsDisabled
    ) {
      await this.handlePrepareSetupEndpoints();
    }
  }

  handleReviewSetup() {
    if (!this.canPerformSetupActions) {
      return;
    }

    this.isHealthCheckSetupInstructionsOpen = true;
  }

  closeHealthCheckSetupInstructions() {
    this.isHealthCheckSetupInstructionsOpen = false;
  }

  handleSetupNavigation() {
    this.setupReturnRecheckPending = true;
  }

  queueReturnToTabSetupRecheck() {
    if (
      !this.setupReturnRecheckPending ||
      !this.isHealthCheckSetupInstructionsOpen ||
      this.isSetupActionBusy ||
      this.setupReturnRecheckTimeout
    ) {
      return;
    }

    this.setupReturnRecheckPending = false;
    // eslint-disable-next-line @lwc/lwc/no-async-operation
    this.setupReturnRecheckTimeout = window.setTimeout(() => {
      this.setupReturnRecheckTimeout = undefined;
      this.handleRecheckSetupStatus({ automatic: true });
    }, SETUP_RETURN_RECHECK_DEBOUNCE_MS);
  }

  get overviewEligibleFindings() {
    const rawFindingById = this.getRawFindingByIdMap();

    const eligibleFindings = this.dashboardPreviewFindings
      .filter((finding) => this.isOverviewPriorityFindingEligible(finding))
      .map((finding, originalIndex) => {
        const rawFinding = rawFindingById.get(finding.id) || {};
        const domain = this.getFindingDomainConfig(finding);

        return {
          ...finding,
          domainLabel: domain.label,
          topFindingDataId: `overview-top-finding-${finding.id}`,
          severityRank: this.getOverviewTopFindingSeverityRank(
            finding.severity
          ),
          observedSortValue: this.getFindingObservedSortValue(
            rawFinding.observedAt
          ),
          originalIndex
        };
      })
      .sort((left, right) => {
        const severityDelta = right.severityRank - left.severityRank;

        if (severityDelta !== 0) {
          return severityDelta;
        }

        const observedDelta = right.observedSortValue - left.observedSortValue;

        if (observedDelta !== 0) {
          return observedDelta;
        }

        const titleDelta = String(left.title || "").localeCompare(
          String(right.title || "")
        );

        return titleDelta !== 0
          ? titleDelta
          : left.originalIndex - right.originalIndex;
      });

    return this.preferOverviewAssignmentBackedFindings(eligibleFindings);
  }

  get overviewTopFindings() {
    const representedFindings = this.overviewEligibleFindings.slice(
      0,
      OVERVIEW_TOP_FINDING_LIMIT
    );
    const groupCounts = new Map();

    representedFindings.forEach((finding) => {
      const groupConfig = this.getOverviewPermissionRiskGroupConfig(finding);
      if (groupConfig) {
        groupCounts.set(
          groupConfig.key,
          Number(groupCounts.get(groupConfig.key) || 0) + 1
        );
      }
    });

    const items = [];
    const groupsByKey = new Map();

    representedFindings.forEach((finding) => {
      const groupConfig = this.getOverviewPermissionRiskGroupConfig(finding);
      const shouldGroup =
        groupConfig && Number(groupCounts.get(groupConfig.key) || 0) > 1;

      if (!shouldGroup) {
        items.push({
          ...finding,
          key: `overview-top-finding-item-${finding.id}`,
          isFinding: true,
          isGroup: false
        });
        return;
      }

      let group = groupsByKey.get(groupConfig.key);
      if (!group) {
        group = {
          key: `overview-top-finding-group-${groupConfig.key}`,
          dataId: `overview-top-finding-group-${groupConfig.key}`,
          isFinding: false,
          isGroup: true,
          label: groupConfig.label,
          severity: finding.severity,
          severityClass: finding.severityClass,
          domainLabel: finding.domainLabel,
          children: []
        };
        groupsByKey.set(groupConfig.key, group);
        items.push(group);
      } else if (group.domainLabel !== finding.domainLabel) {
        group.domainLabel = "";
      }

      group.children.push({
        ...finding,
        key: `overview-top-finding-child-${finding.id}`,
        childDataId: `overview-top-finding-child-${finding.id}`,
        childLabel: this.getOverviewTopFindingChildLabel(finding)
      });
    });

    return items;
  }

  get hasOverviewTopFindings() {
    return this.overviewTopFindings.length > 0;
  }

  get overviewCriticalFindingCount() {
    return Number(this.dashboard?.findingSeverityCounts?.critical || 0);
  }

  get overviewHighFindingCount() {
    return Number(this.dashboard?.findingSeverityCounts?.high || 0);
  }

  get overviewCriticalFindingCountDisplay() {
    return this.formatValue(this.overviewCriticalFindingCount);
  }

  get overviewHighFindingCountDisplay() {
    return this.formatValue(this.overviewHighFindingCount);
  }

  get overviewFindingPreviewCountDisplay() {
    return this.formatValue(
      this.overviewTopFindings.reduce(
        (count, item) => count + (item.isGroup ? item.children.length : 1),
        0
      )
    );
  }

  get hasOverviewCriticalFindingAction() {
    return this.overviewCriticalFindingCount > 0;
  }

  get hasOverviewHighFindingAction() {
    return this.overviewHighFindingCount > 0;
  }

  get hasOverviewPriorityFindingTotals() {
    return (
      this.overviewCriticalFindingCount + this.overviewHighFindingCount > 0
    );
  }

  get hasOverviewLowerSeverityFindings() {
    const counts = this.dashboard?.findingSeverityCounts;
    return (
      this.getMediumSeverityCount(counts) +
        Number(counts?.low || 0) +
        Number(counts?.info || 0) >
      0
    );
  }

  get showOverviewTopFindingsHeaderAction() {
    return this.hasOverviewTopFindings || this.hasOverviewPriorityFindingTotals;
  }

  get showOverviewTopFindingsEmptyAction() {
    return (
      !this.hasOverviewPriorityFindingTotals &&
      this.hasOverviewLowerSeverityFindings
    );
  }

  get overviewTopFindingsEmptyMessage() {
    return this.hasOverviewPriorityFindingTotals
      ? "Critical or High findings exist, but no preview items are available in this Overview."
      : "No Critical or High findings for this scan.";
  }

  get showOverviewSbsAssessmentSection() {
    return (
      this.sbsStampedCoverageContext.hasContext &&
      this.sbsStampedCoverageContext.resolverStatusKey !==
        SBS_STAMPED_COVERAGE_STATUS_NATIVE_ONLY
    );
  }

  get showOverviewSbsAssessmentAvailableContent() {
    const context = this.sbsStampedCoverageContext;

    return (
      context.derivationAvailable &&
      context.assessedControlCountN !== null &&
      context.totalControlCountM !== null &&
      context.notAssessedControlCount !== null
    );
  }

  get overviewSbsAssessmentPrimaryValue() {
    const context = this.sbsStampedCoverageContext;

    return `Scanner evidence available for ${this.formatValue(context.assessedControlCountN)} of ${this.formatValue(context.totalControlCountM)} SBS controls`;
  }

  get overviewSbsAssessmentSupportingText() {
    const count = this.sbsStampedCoverageContext.notAssessedControlCount;

    return `${this.formatValue(count)} controls require manual review or are outside current scanner coverage.`;
  }

  get overviewSbsAssessmentUnavailableMessage() {
    return (
      this.sbsStampedCoverageContext.statusMessage ||
      "Selected-scan SBS evidence coverage is not available for this scan."
    );
  }

  get showOverviewSbsOutcomes() {
    return this.showSbsControlTraceability;
  }

  get overviewSbsOutcomeItems() {
    return countSbsTraceOutcomes(this.sbsControlTraceabilityContext.rows).map(
      ({ key, label, rawCount }) => ({
        key,
        label,
        outcome: label,
        count: this.formatValue(rawCount),
        dataId: `overview-sbs-outcome-tile-${key}`,
        destinationTileDataId: `sbs-outcome-tile-${key}`,
        accessibleName: `${label}, ${this.formatValue(rawCount)} retained controls. Open Evidence & Coverage to browse matching controls.`,
        isInteractive: this.showSbsControlTraceability && rawCount > 0
      })
    );
  }

  get overviewSbsOutcomeUnavailableMessage() {
    return (
      this.sbsControlTraceabilityContext.limitation ||
      "Retained selected-scan SBS outcomes are unavailable or need review. Open Evidence & Coverage for the retained traceability status."
    );
  }

  get showOverviewSbsStateStrip() {
    return (
      this.showSbsControlInventorySummary &&
      this.overviewSbsStateCountItems.length > 0
    );
  }

  get overviewSbsStateCountItems() {
    return this.sbsControlInventoryCountItems.map((item) => ({
      ...item,
      dataId: `overview-${item.dataId}`,
      className: item.className.replace(
        "sbs-control-inventory-count-pill",
        "overview-sbs-state-count"
      )
    }));
  }

  get overviewSbsStateStripMeta() {
    return `Registry ${this.sbsControlInventorySummaryContext.versionLabel}. Counts only from existing current-control summary data.`;
  }

  get overviewOauthMetrics() {
    return OVERVIEW_OAUTH_METRIC_SPECS.map((spec) =>
      this.buildOverviewMetricPresentation(spec)
    );
  }

  get overviewSupportCards() {
    return OVERVIEW_SUPPORT_CARD_SPECS.map((card) => ({
      ...card,
      metrics: card.metrics.map((spec) =>
        this.buildOverviewMetricPresentation({
          ...spec,
          actionType: OVERVIEW_METRIC_ACTION_DETAIL
        })
      )
    }));
  }

  hasOverviewNamedCredentialCountMismatch(metricKey) {
    if (metricKey !== "namedcredential.total_count") {
      return false;
    }

    const toolingCount = this.getMetricNumericValue(
      this.findDashboardMetricByKeys("namedcredential.total_count")
    );
    const endpointCount = this.getMetricNumericValue(
      this.findDashboardMetricByKeys(
        "external_endpoints.named_credentials_count"
      )
    );

    return (
      Number.isFinite(toolingCount) &&
      Number.isFinite(endpointCount) &&
      toolingCount !== endpointCount
    );
  }

  buildOverviewMetricPresentation(spec) {
    const metric = this.findDashboardMetricByKeys(spec.metricKey);
    const numericValue = this.getMetricNumericValue(metric);
    const isSectionNavigationAction =
      spec.actionType === OVERVIEW_METRIC_ACTION_SECTION_NAVIGATION;
    const isOverviewSupportMetricAction =
      spec.actionType === OVERVIEW_METRIC_ACTION_DETAIL;
    const hasValidSectionRoute = Boolean(spec.sectionName && spec.targetId);
    const evidenceState = metric
      ? this.getMetricScannerFamilyEvidenceState(metric)
      : null;
    const hasNamedCredentialCountMismatch =
      this.hasOverviewNamedCredentialCountMismatch(spec.metricKey);
    const isUnavailable =
      hasNamedCredentialCountMismatch ||
      !metric ||
      numericValue === undefined ||
      ((isSectionNavigationAction || isOverviewSupportMetricAction) &&
        numericValue < 0) ||
      [
        "not_returned",
        "selected_scan_omitted",
        "skipped",
        "scanner_error",
        "unavailable",
        "unsupported"
      ].includes(evidenceState);
    const isZero = !isUnavailable && numericValue === 0;
    const drilldown = metric
      ? this.getMetricDrilldown(metric)
      : this.detailResult(spec.label, []);
    const isActionable = Boolean(
      !spec.alwaysStatic &&
      !isUnavailable &&
      numericValue > 0 &&
      (isSectionNavigationAction
        ? hasValidSectionRoute
        : isOverviewSupportMetricAction
          ? this.canSelectOverviewMetric(metric, drilldown.rows)
          : this.canSelectMetric(metric, drilldown.rows))
    );
    const stateClass = isUnavailable
      ? "overview-metric-unavailable"
      : isZero
        ? "overview-metric-zero"
        : spec.isRisk
          ? "overview-metric-risk"
          : "overview-metric-neutral";
    const authorisationState =
      this.normaliseMetricKey(spec.metricKey) === "oauthactivetokencount"
        ? this.buildMetricEvidenceStateBadge(metric)
        : null;

    return {
      ...spec,
      displayValue: isUnavailable
        ? hasNamedCredentialCountMismatch
          ? "Needs review"
          : "No data available"
        : this.formatValue(numericValue),
      isActionable,
      showAuthorisationChevron: Boolean(authorisationState && isActionable),
      showEvidenceIcon: authorisationState?.showEvidenceIcon,
      evidenceIconName: authorisationState?.iconName,
      evidenceStateLabel: authorisationState?.evidenceStateLabel,
      evidenceStateTitle: authorisationState?.evidenceStateTitle,
      actionLabel: isSectionNavigationAction
        ? `${spec.routeLabel} for ${spec.label}`
        : isOverviewSupportMetricAction
          ? `Open details for ${spec.label}`
          : `Open retained detail for ${spec.label}`,
      className: `overview-metric-block ${stateClass}${isActionable ? " overview-metric-actionable" : ""}`
    };
  }

  canSelectOverviewMetric(metric, rows) {
    if (
      this.normaliseMetricKey(metric?.metricKey) === "connectedappstotalcount"
    ) {
      return (
        this.getMetricNumericValue(metric) > 0 &&
        this.connectedAppInventoryRows.length > 0
      );
    }
    if (!this.isLazyMetricDetailSupported(metric)) return false;
    const hasSafeRows = Array.isArray(rows) && rows.length > 0;
    const hasExactDetail = this.hasExactRetainedMetricDetail(metric);
    if (this.canSelectMetric(metric, rows)) {
      return hasExactDetail || hasSafeRows;
    }
    return (
      hasExactDetail &&
      [
        "sitetotalcount",
        "sitepublicexposurecount",
        "experiencecloudnetworkcount"
      ].includes(this.normaliseMetricKey(metric.metricKey))
    );
  }

  get adminConfigurationHelpText() {
    return ADMIN_CONFIGURATION_HELP_TEXT;
  }

  get observatoryReleaseVersionLabel() {
    return `Release version: ${OBSERVATORY_RELEASE_VERSION}`;
  }

  get failedLoginMetric() {
    return this.findDashboardMetricByKeys(FAILED_LOGIN_METRIC_KEYS);
  }

  get automatedFreezeAuditHelpText() {
    return "Live Setup Audit Trail check for Automated Process user freezes in the last 24 hours. Rows are not stored.";
  }

  get automatedFreezeAuditSectionLabel() {
    return "User freeze audit events (Automated Process user)";
  }

  get comparisonStatsHelpText() {
    return "Compares retained findings and metrics between two completed scans. A previous completed scan is required.";
  }

  get comparisonFindingHighlightsHelpText() {
    return this.buildComparisonHelpText({
      measures:
        "Sample of the most significant new, worsened, repeated or resolved stored finding changes between comparable scans.",
      currentState:
        "Cards summarise the displayed subset of stored finding differences for review only.",
      limit:
        "The cards do not prove absence of change outside stored evidence. Compatible source-org context is required and the comparison does not provide remediation.",
      observatoryValueAdd:
        "Adds prioritised finding drift review without changing source data or providing remediation"
    });
  }

  get comparisonMetricHighlightsHelpText() {
    return this.buildComparisonHelpText({
      measures:
        "Sample of the largest calculated metric deltas between comparable stored scans.",
      currentState:
        "Delta values are arithmetic differences between the baseline and current stored values shown in this panel.",
      limit:
        "Zero delta means no calculated difference for that stored value, not proof that nothing changed outside the stored evidence. Compatible source-org context is required and the comparison remains advisory/read-only only.",
      observatoryValueAdd:
        "Adds the largest stored metric deltas for drift triage across retained scans"
    });
  }

  get comparisonAssetHighlightsHelpText() {
    return this.buildComparisonHelpText({
      measures:
        "Sample of stored security inventory snapshot additions, removals or changes between comparable scans.",
      currentState:
        "Cards reflect the security inventory snapshot comparison output for the displayed scan pair.",
      limit:
        "Only stored security inventory snapshot evidence is compared. Compatible source-org context is required and the comparison remains advisory/read-only only.",
      observatoryValueAdd:
        "Adds retained security inventory snapshot drift visibility beyond one-off Setup inspection"
    });
  }

  normaliseActivePhaseOneTab() {
    const activeTabAvailable = this.phaseOneTabs.some(
      (tab) => tab.key === this.activePhaseOneTab
    );

    if (!activeTabAvailable) {
      this.activePhaseOneTab = "overview";
    }
  }

  get phaseOneTabs() {
    return PHASE_ONE_TAB_CONFIG.filter(
      (tab) =>
        (!tab.requiresLatestScan || this.hasLatestScan) &&
        (!tab.requiresIdentityAccessEvidence ||
          this.hasIdentityAccessEvidence) &&
        (!tab.requiresIntegrationSurfaceEvidence ||
          this.hasIntegrationSurfaceEvidence) &&
        (!tab.requiresEntitlementsAssetsEvidence ||
          this.hasEntitlementsAssetsEvidence)
    ).map((tab) => {
      const isDisabled = false;
      const isActive =
        !this.isProductRailPanelSelected && this.activePhaseOneTab === tab.key;
      const classNames = ["phase-one-tab"];

      if (isActive) {
        classNames.push("phase-one-tab-active");
      }

      if (isDisabled) {
        classNames.push("phase-one-tab-disabled");
      }

      return {
        ...tab,
        sectionName: tab.sectionName || "",
        targetId: tab.targetId || "",
        isDisabled,
        ariaCurrent: isActive ? "page" : undefined,
        buttonClass: classNames.join(" "),
        dataId: `phase-one-tab-${tab.key}`
      };
    });
  }

  get showPhaseOneTabSpine() {
    return this.phaseOneTabs.length > 1;
  }

  get isOverviewTab() {
    return (
      !this.isProductRailPanelSelected && this.activePhaseOneTab === "overview"
    );
  }

  get isFindingsTab() {
    return (
      !this.isProductRailPanelSelected &&
      this.activePhaseOneTab === "findings" &&
      this.hasLatestScan
    );
  }

  get isSbsEvidenceTab() {
    return (
      !this.isProductRailPanelSelected &&
      this.activePhaseOneTab === "sbsEvidence" &&
      this.hasLatestScan
    );
  }

  get isIdentityAccessTab() {
    return (
      !this.isProductRailPanelSelected &&
      this.activePhaseOneTab === IDENTITY_ACCESS_SECTION &&
      this.hasIdentityAccessEvidence
    );
  }

  get isIntegrationSurfaceTab() {
    return (
      !this.isProductRailPanelSelected &&
      this.activePhaseOneTab === INTEGRATION_SURFACE_TAB &&
      this.hasIntegrationSurfaceEvidence
    );
  }

  get isEntitlementsAssetsTab() {
    return (
      !this.isProductRailPanelSelected &&
      this.activePhaseOneTab === ENTITLEMENTS_ASSETS_TAB &&
      this.hasEntitlementsAssetsEvidence
    );
  }

  get isAdminTab() {
    return this.isSettingsRailSelected;
  }

  get productRailActiveItem() {
    if (
      [PRODUCT_RAIL_SETTINGS, PRODUCT_RAIL_PROJECT_INFORMATION].includes(
        this.activeProductRailItem
      )
    ) {
      return this.activeProductRailItem;
    }

    return this.activePhaseOneTab === PRODUCT_RAIL_OVERVIEW
      ? PRODUCT_RAIL_OVERVIEW
      : "";
  }

  get isProductRailPanelSelected() {
    return this.isProjectInformationRailSelected || this.isSettingsRailSelected;
  }

  get isProjectInformationRailSelected() {
    return this.activeProductRailItem === PRODUCT_RAIL_PROJECT_INFORMATION;
  }

  get isSettingsRailSelected() {
    return this.activeProductRailItem === PRODUCT_RAIL_SETTINGS;
  }

  get projectInformationGithubUrl() {
    return PROJECT_INFORMATION_GITHUB_URL;
  }

  get isOverviewSbsOrIntegrationTab() {
    return (
      this.isOverviewTab ||
      this.isSbsEvidenceTab ||
      this.isIdentityAccessTab ||
      this.isIntegrationSurfaceTab ||
      this.isEntitlementsAssetsTab
    );
  }

  get phaseOneFocusPanelClass() {
    if (this.isOverviewTab) {
      return "dashboard-domain command-centre-panel";
    }

    if (this.isIdentityAccessTab) {
      return "dashboard-domain identity-access-detail-panel";
    }

    if (this.isIntegrationSurfaceTab) {
      return "dashboard-domain integration-surface-detail-panel";
    }

    if (this.isEntitlementsAssetsTab) {
      return "dashboard-domain entitlements-assets-detail-panel";
    }

    return "dashboard-domain sbs-evidence-detail-panel";
  }

  get phaseOneFocusPanelDataId() {
    if (this.isOverviewTab) {
      return "command-centre-panel";
    }

    if (this.isIdentityAccessTab) {
      return "identity-access-detail-panel";
    }

    if (this.isIntegrationSurfaceTab) {
      return "integration-surface-detail-panel";
    }

    if (this.isEntitlementsAssetsTab) {
      return "entitlements-assets-detail-panel";
    }

    return "sbs-evidence-detail-panel";
  }

  get isFindingsOrSbsEvidenceTab() {
    return this.isFindingsTab;
  }

  get showPhaseOneAccordionPanel() {
    return this.isFindingsTab || this.isAdminTab;
  }

  get hasIntegrationSurfaceEvidence() {
    return (
      this.hasIntegrationSurfaceRetainedEvidence ||
      this.hasDomainScannerIssueEvidence(INTEGRATION_SURFACE_TAB)
    );
  }

  get hasIntegrationSurfaceRetainedEvidence() {
    return (
      this.connectedAppsOAuthMetricSections.length > 0 ||
      this.credentialsEndpointsMetricSections.length > 0 ||
      this.sitesExternalAccessMetricSections.length > 0 ||
      this.assetUsages.length > 0
    );
  }

  get hasIdentityAccessEvidence() {
    return (
      this.hasIdentityAccessRetainedEvidence ||
      this.hasDomainScannerIssueEvidence(IDENTITY_ACCESS_SECTION)
    );
  }

  get hasIdentityAccessRetainedEvidence() {
    return (
      this.userExposureMetricSections.length > 0 ||
      this.apiEnabledMetricSections.length > 0 ||
      this.oauthUserExposureMetricSections.length > 0 ||
      this.permissionDataAccessMetricSections.length > 0
    );
  }

  get hasEntitlementsAssetsEvidence() {
    return (
      this.hasEntitlementsAssetsRetainedEvidence ||
      this.hasDomainScannerIssueEvidence(ENTITLEMENTS_ASSETS_TAB)
    );
  }

  get hasEntitlementsAssetsRetainedEvidence() {
    return (
      this.hasLicencePostureMetricEvidence ||
      this.hasEntitlementComparisonEvidence ||
      this.hasRequiredRoleEvidence ||
      this.hasAssetEvidence ||
      this.hasAssetSourceEvidence
    );
  }

  hasDomainScannerIssueEvidence(domainKey) {
    return this.getDomainScannerIssueRows(domainKey).length > 0;
  }

  getDomainScannerIssueRows(domainKey) {
    const familyKeys = DOMAIN_SCANNER_FAMILIES[domainKey];

    if (!this.hasLatestScan || !Array.isArray(familyKeys)) {
      return [];
    }

    return familyKeys
      .map((familyKey) =>
        this.scannerFamilyStatusAllRows.find((row) =>
          this.isDomainScannerIssueRow(row, familyKey)
        )
      )
      .filter(Boolean);
  }

  isDomainScannerIssueRow(row, familyKey) {
    return Boolean(
      row?.familyKey === familyKey &&
      row.hasRecognisedEvidenceState === true &&
      this.isScannerFamilyIssueRow(row) &&
      !SCANNER_FAMILY_OMITTED_STATES.has(row.evidenceState)
    );
  }

  isScannerFamilyIssueRow(row) {
    return Boolean(
      SCANNER_FAMILY_ISSUE_STATES.has(row?.evidenceState) &&
      !(
        row?.evidenceState === "unsupported" &&
        row?.safeReasonCode === "source_not_exposed"
      )
    );
  }

  get showIdentityAccessDomainScannerIssueNotice() {
    return (
      !this.hasIdentityAccessRetainedEvidence &&
      this.hasDomainScannerIssueEvidence(IDENTITY_ACCESS_SECTION)
    );
  }

  get identityAccessDomainScannerIssueRows() {
    return this.getDomainScannerIssueRows(IDENTITY_ACCESS_SECTION);
  }

  get showIntegrationSurfaceDomainScannerIssueNotice() {
    return (
      !this.hasIntegrationSurfaceRetainedEvidence &&
      this.hasDomainScannerIssueEvidence(INTEGRATION_SURFACE_TAB)
    );
  }

  get integrationSurfaceDomainScannerIssueRows() {
    return this.getDomainScannerIssueRows(INTEGRATION_SURFACE_TAB);
  }

  get showEntitlementsAssetsDomainScannerIssueNotice() {
    return (
      !this.hasEntitlementsAssetsRetainedEvidence &&
      this.hasDomainScannerIssueEvidence(ENTITLEMENTS_ASSETS_TAB)
    );
  }

  get entitlementsAssetsDomainScannerIssueRows() {
    return this.getDomainScannerIssueRows(ENTITLEMENTS_ASSETS_TAB);
  }

  get domainScannerIssueNoticeHeading() {
    return "Selected-scan evidence unavailable";
  }

  get domainScannerIssueNoticeSummary() {
    return "Applicable retained scanner-family issues are shown below; no metric, asset, zero, clean or pass state is implied.";
  }

  get hasLicencePostureMetricEvidence() {
    return this.licencesEntitlementsMetricSections.some(
      (section) => Array.isArray(section.metrics) && section.metrics.length > 0
    );
  }

  get hasEntitlementComparisonEvidence() {
    const comparison = this.entitlementComparison;

    if (!comparison) {
      return false;
    }

    const comparisonCounts = [
      comparison.activeUserCount,
      comparison.roleCount,
      comparison.policyAssetCount,
      comparison.missingAccessCount,
      comparison.unexpectedAccessCount,
      comparison.overLicensedUserCount
    ];

    return (
      comparisonCounts.some((count) => Number(count) > 0) ||
      this.entitlementComparisonWarnings.length > 0 ||
      (Array.isArray(comparison.userDeltas) && comparison.userDeltas.length > 0)
    );
  }

  get hasRequiredRoleEvidence() {
    return this.requiredRoles.length > 0;
  }

  get hasAssetEvidence() {
    return this.assets.length > 0 || this.entitlementsAssetsAssets.length > 0;
  }

  get hasAssetSourceEvidence() {
    return (
      this.assetSources.length > 0 ||
      this.entitlementsAssetsAssetSources.length > 0
    );
  }

  get dashboardTrustEvidenceHelpText() {
    return DASHBOARD_TRUST_EVIDENCE_HELP_TEXT;
  }

  get compactTrustOrgTypeLabel() {
    return formatOrgClassificationDisplay(this.orgTypeWarning?.classification);
  }

  get compactTrustOrgTypeMeta() {
    if (this.compactTrustOrgTypeLabel === "Non-production org") {
      return "Latest dashboard response classifies this as a non-production org.";
    }

    if (this.compactTrustOrgTypeLabel === "Production org") {
      return "Latest dashboard response classifies this as a production org.";
    }

    return "Org classification is unavailable. Verify it outside the app before relying on this evidence.";
  }

  get compactTrustOrgTypeHelpText() {
    if (this.compactTrustOrgTypeLabel === "Non-production org") {
      return COMPACT_TRUST_NON_PRODUCTION_ORG_HELP_TEXT;
    }

    if (this.compactTrustOrgTypeLabel === "Production org") {
      return COMPACT_TRUST_PRODUCTION_HELP_TEXT;
    }

    return COMPACT_TRUST_UNKNOWN_ORG_HELP_TEXT;
  }

  get compactTrustStatusHelpText() {
    return COMPACT_TRUST_STATUS_HELP_TEXT;
  }

  get compactTrustOrgTypeClass() {
    return this.compactTrustOrgTypeLabel !== "Org classification unavailable" &&
      this.orgTypeWarningIsInformational
      ? "org-type-warning-informational"
      : "org-type-warning-caution";
  }

  get scannerFamilyStatusDisclosureCountLabel() {
    if (this.showScannerFamilyStatusPendingMessage) {
      return "Pending";
    }

    const count = this.scannerFamilySelectedStatusRows.length;
    return `${this.formatValue(count)} ${count === 1 ? "family" : "families"}`;
  }

  get sbsCoverageDisclosureCountLabel() {
    return this.sbsControlsLoadedCount === null
      ? "Not loaded"
      : `${this.sbsControlsLoadedCountLabel} controls`;
  }

  get isSbsEvidenceDisclosureOpen() {
    return this.isSbsDisclosureSectionOpen(SBS_DISCLOSURE_EVIDENCE);
  }

  get isSbsDisclosureOpen() {
    return this.isSbsDisclosureSectionOpen(SBS_DISCLOSURE_SBS);
  }

  get dashboardTrustEvidenceLabel() {
    if (!this.hasDashboard) {
      return formatTrustStatusDisplay(undefined);
    }

    if (
      [SCAN_OBSERVATION_READ_ERROR, SCAN_OBSERVATION_TIMEOUT].includes(
        this.scanObservationState
      )
    ) {
      return formatTrustStatusDisplay("Status unavailable");
    }

    if (this.isScanInProgress) {
      return formatTrustStatusDisplay("In Progress");
    }

    if (this.latestScanStatusKey === "failed") {
      return formatTrustStatusDisplay("Scan error");
    }

    if (this.isLatestScanIncomplete) {
      return formatTrustStatusDisplay("Not emitted");
    }

    if (
      this.hasLatestScanScannerFailureStatus ||
      this.latestScanScannerErrorCount > 0
    ) {
      return formatTrustStatusDisplay("Limited evidence");
    }

    const familyStates = this.scannerFamilyStatusRows.map(
      (row) => row.evidenceState
    );

    if (!familyStates.length) {
      return formatTrustStatusDisplay("Not emitted");
    }

    if (
      familyStates.some((state) =>
        SCANNER_FAMILY_LIMITED_EVIDENCE_STATES.has(state)
      )
    ) {
      return formatTrustStatusDisplay("Limited evidence");
    }

    if (
      familyStates.some((state) =>
        ["skipped", "selected_scan_omitted", "unsupported"].includes(state)
      )
    ) {
      return formatTrustStatusDisplay("Usable with caveats");
    }

    return formatTrustStatusDisplay("Usable");
  }

  get dashboardTrustEvidenceMeta() {
    if (this.dashboardTrustEvidenceLabel === "Status unavailable") {
      return "Refresh to check the latest scan status.";
    }
    if (this.dashboardTrustEvidenceLabel === "In Progress") {
      return "Results will update automatically.";
    }

    if (this.dashboardTrustEvidenceLabel === "Not emitted") {
      return "Scanner-family state is unavailable for this view.";
    }

    if (this.dashboardTrustEvidenceLabel === "Limited evidence") {
      return "Unknown/Error/Unavailable states remain visible.";
    }

    if (this.dashboardTrustEvidenceLabel === "Scan error") {
      return "Review latest scan status before using evidence.";
    }

    return "Based on latest stored scanner-family states.";
  }

  get dashboardTrustEvidenceClass() {
    const classNames = ["dashboard-trust-state"];
    const labelKey = this.normaliseMetricKey(this.dashboardTrustEvidenceLabel);

    if (labelKey === "usable") {
      classNames.push("dashboard-trust-state-usable");
    } else if (labelKey === "usablewithcaveats") {
      classNames.push("dashboard-trust-state-caveat");
    } else if (labelKey === "limitedevidence") {
      classNames.push("dashboard-trust-state-limited");
    } else if (labelKey === "scanerror") {
      classNames.push("dashboard-trust-state-error");
    } else if (
      ["notemitted", "unknown", "inprogress", "statusunavailable"].includes(
        labelKey
      )
    ) {
      classNames.push("dashboard-trust-state-unknown");
    } else {
      classNames.push("dashboard-trust-state-caveat");
    }

    return classNames.join(" ");
  }

  get overviewEvidenceLimitationCause() {
    if (this.dashboardTrustEvidenceLabel !== "Limited evidence") {
      return "";
    }

    const issueRow = this.scannerFamilySelectedStatusRows.find((row) =>
      SCANNER_FAMILY_LIMITED_EVIDENCE_STATES.has(row?.evidenceState)
    );

    if (!issueRow) {
      return "";
    }

    const scannerErrorPresentation = this.getScannerErrorReasonPresentation(
      issueRow.familyKey,
      issueRow.evidenceState
    );
    const evidenceReadFailurePresentation =
      this.getScannerFamilyEvidenceReadFailurePresentation(
        issueRow.familyKey,
        issueRow.evidenceState
      );
    const reason =
      scannerErrorPresentation?.cause ||
      evidenceReadFailurePresentation?.limitation ||
      SCANNER_FAMILY_STATE_CONFIG[issueRow.evidenceState]?.reason;

    return reason
      ? `${issueRow.familyLabel}: ${lowerCaseSentenceStart(reason)}`
      : "";
  }

  get showOverviewEvidenceLimitationCause() {
    return Boolean(this.overviewEvidenceLimitationCause);
  }

  get comparisonResult() {
    return buildComparisonResultHelper({
      comparisonNotice: this.comparisonNotice,
      isComparisonLoading: this.isComparisonLoading,
      latestComparison: this.latestComparison
    });
  }

  get hasReadyComparison() {
    return isComparisonReadyHelper(this.comparisonResult);
  }

  get showLatestComparisonEvidenceCaveat() {
    return (
      this.hasReadyComparison &&
      this.comparisonResult?.comparisonEvidenceIncomplete === true
    );
  }

  get showSelectedComparisonEvidenceCaveat() {
    return (
      this.isSelectedComparisonReady &&
      this.selectedComparisonResult?.comparisonEvidenceIncomplete === true
    );
  }

  get comparisonEvidenceCaveatText() {
    return COMPARISON_EVIDENCE_CAVEAT_TEXT;
  }

  get showComparisonLoading() {
    return (
      this.hasDashboard && this.isComparisonLoading && !this.comparisonResult
    );
  }

  get comparisonStatusLabel() {
    return buildComparisonStatusLabelHelper({
      fallbackLabel: "Unavailable",
      isLoading: this.isComparisonLoading,
      isReady: this.hasReadyComparison,
      loadingLabel: "Loading comparison",
      readyLabel: "Latest vs previous successful scan",
      resultStatus: this.comparisonResult?.status
    });
  }

  get comparisonStatusClass() {
    return buildComparisonStatusClassHelper({
      isLoading: this.isComparisonLoading,
      isReady: this.hasReadyComparison
    });
  }

  get comparisonCurrentScanName() {
    return (
      this.comparisonResult?.currentScanName ||
      this.latestScan.scanNumber ||
      "Latest scan"
    );
  }

  get comparisonCurrentScanDate() {
    const currentScanDate =
      this.comparisonResult?.currentScanStartedAt ||
      this.latestScan.startedAt ||
      this.latestScan.completedAt ||
      this.latestScan.scanDate;
    return currentScanDate
      ? this.formatDateTime(currentScanDate)
      : "Not captured";
  }

  get comparisonBaselineScanName() {
    return this.comparisonResult?.baselineScanName || "No baseline available";
  }

  get comparisonBaselineScanDate() {
    const baselineScanDate = this.comparisonResult?.baselineScanStartedAt;
    return baselineScanDate
      ? this.formatDateTime(baselineScanDate)
      : "Not captured";
  }

  get comparisonPanelMessage() {
    if (this.showComparisonLoading) {
      return "Loading the latest scan comparison.";
    }

    const message = this.comparisonResult?.message;

    if (message && !this.isNoPreviousCompletedScanMessage(message)) {
      return message;
    }

    return "A previous completed scan is required before changes can be compared.";
  }

  get comparisonUnavailableHeading() {
    return this.showComparisonLoading
      ? "Loading comparison"
      : "Comparison unavailable";
  }

  isNoPreviousCompletedScanMessage(message) {
    const normalisedMessage = String(message || "").toLowerCase();

    return (
      normalisedMessage.includes("previous completed scan") ||
      normalisedMessage.includes("previous successful scan") ||
      normalisedMessage.includes("was not found")
    );
  }

  get comparisonStats() {
    return this.decorateComparisonStats({
      findingTargetId: COMPARISON_LATEST_FINDING_HIGHLIGHTS_TARGET_ID,
      hasFindingHighlights: this.hasComparisonFindingHighlights,
      hasMetricHighlights: this.hasComparisonMetricHighlights,
      hasSecurityInventoryHighlights: false,
      metricTargetId: COMPARISON_LATEST_METRIC_HIGHLIGHTS_TARGET_ID,
      prefix: "comparison",
      stats: buildComparisonStatsHelper({
        formatValue: (value) => this.formatValue(value),
        result: this.comparisonPresentationResult
      })
    });
  }

  get comparisonPresentationResult() {
    return this.buildComparisonPresentationResult(this.comparisonResult);
  }

  get comparisonTruncationNotes() {
    return this.normaliseComparisonTruncationNotes(
      buildComparisonTruncationNotesHelper(this.comparisonResult)
    );
  }

  get hasComparisonTruncationNotes() {
    return this.comparisonTruncationNotes.length > 0;
  }

  get comparisonFindingHighlights() {
    return this.decorateComparisonFindingHighlights({
      highlights: buildComparisonFindingHighlightsHelper({
        result: this.comparisonResult,
        limit: 5,
        statuses: ["Worsened", "New"]
      }),
      prefix: "comparison"
    });
  }

  get hasComparisonFindingHighlights() {
    return this.comparisonFindingHighlights.length > 0;
  }

  get comparisonMetricHighlights() {
    const limit = 5;

    return this.decorateComparisonMetricHighlights({
      highlights: buildComparisonMetricHighlightsHelper({
        formatMetricDelta: (delta) => this.formatComparisonMetricDelta(delta),
        limit,
        result: this.comparisonPresentationResult
      }),
      limit,
      prefix: "comparison",
      result: this.comparisonPresentationResult
    });
  }

  get hasComparisonMetricHighlights() {
    return this.comparisonMetricHighlights.length > 0;
  }

  get comparisonScanOptionChoices() {
    return buildComparisonScanOptionChoicesHelper(this.comparisonScanOptions);
  }

  get showComparisonScanOptionsLoading() {
    return this.isComparisonScanOptionsLoading;
  }

  get showComparisonScanOptionsError() {
    return Boolean(this.comparisonScanOptionsError);
  }

  get hasComparisonScanOptions() {
    return this.comparisonScanOptionChoices.length > 0;
  }

  get showComparisonScanOptionsEmpty() {
    return (
      this.hasLoadedComparisonScanOptions &&
      !this.isComparisonScanOptionsLoading &&
      !this.comparisonScanOptionsError &&
      !this.hasComparisonScanOptions
    );
  }

  get isSelectedComparisonReady() {
    return isComparisonReadyHelper(this.selectedComparisonResult);
  }

  get selectedComparisonStatusLabel() {
    return buildComparisonStatusLabelHelper({
      fallbackLabel: "Choose scans to compare",
      isLoading: this.isSelectedComparisonLoading,
      isReady: this.isSelectedComparisonReady,
      loadingLabel: "Comparing scans",
      readyLabel: "Selected scan comparison",
      resultStatus: this.selectedComparisonResult?.status
    });
  }

  get selectedComparisonStatusClass() {
    return buildComparisonStatusClassHelper({
      isLoading: this.isSelectedComparisonLoading,
      isReady: this.isSelectedComparisonReady
    });
  }

  get isCompareSelectedScansDisabled() {
    return isSelectedComparisonActionDisabledHelper({
      baselineScanId: this.selectedComparisonBaselineScanId,
      currentScanId: this.selectedComparisonCurrentScanId,
      isSelectedComparisonLoading: this.isSelectedComparisonLoading
    });
  }

  get showSelectedComparisonMessage() {
    return Boolean(
      this.isSelectedComparisonLoading ||
      this.selectedComparisonValidationMessage ||
      this.selectedComparisonError ||
      (this.selectedComparisonResult && !this.isSelectedComparisonReady)
    );
  }

  get selectedComparisonMessage() {
    if (this.isSelectedComparisonLoading) {
      return "Comparing the selected scans.";
    }

    if (this.selectedComparisonValidationMessage) {
      return this.selectedComparisonValidationMessage;
    }

    if (this.selectedComparisonError) {
      return this.selectedComparisonError;
    }

    return (
      this.selectedComparisonResult?.message ||
      "Selected comparison is not available."
    );
  }

  get hasSelectedComparisonResult() {
    return (
      this.isSelectedComparisonReady || this.hasSelectedHealthCheckScorePair
    );
  }

  get selectedComparisonBaselineScanName() {
    return (
      this.selectedComparisonResult?.baselineScanName || "No baseline selected"
    );
  }

  get selectedComparisonBaselineScanDate() {
    const baselineScanDate =
      this.selectedComparisonResult?.baselineScanStartedAt;
    return baselineScanDate
      ? this.formatDateTime(baselineScanDate)
      : "Not captured";
  }

  get selectedComparisonCurrentScanName() {
    return (
      this.selectedComparisonResult?.currentScanName ||
      "No current scan selected"
    );
  }

  get selectedComparisonCurrentScanDate() {
    const currentScanDate = this.selectedComparisonResult?.currentScanStartedAt;
    return currentScanDate
      ? this.formatDateTime(currentScanDate)
      : "Not captured";
  }

  get selectedComparisonStats() {
    return this.decorateComparisonStats({
      findingTargetId: COMPARISON_SELECTED_FINDING_HIGHLIGHTS_TARGET_ID,
      hasFindingHighlights: this.hasSelectedComparisonFindingHighlights,
      hasMetricHighlights: this.hasSelectedComparisonMetricHighlights,
      hasSecurityInventoryHighlights: this.hasSelectedComparisonAssetHighlights,
      metricTargetId: COMPARISON_SELECTED_METRIC_HIGHLIGHTS_TARGET_ID,
      prefix: "selected-comparison",
      securityInventoryTargetId:
        COMPARISON_SELECTED_SECURITY_INVENTORY_HIGHLIGHTS_TARGET_ID,
      stats: buildComparisonStatsHelper({
        formatValue: (value) => this.formatValue(value),
        result: this.selectedComparisonPresentationResult
      })
    });
  }

  get selectedComparisonPresentationResult() {
    return this.buildComparisonPresentationResult(
      this.selectedComparisonResult
    );
  }

  get selectedComparisonTruncationNotes() {
    return this.normaliseComparisonTruncationNotes(
      buildComparisonTruncationNotesHelper(this.selectedComparisonResult)
    );
  }

  get hasSelectedComparisonTruncationNotes() {
    return this.selectedComparisonTruncationNotes.length > 0;
  }

  get selectedComparisonFindingHighlights() {
    return this.decorateComparisonFindingHighlights({
      highlights: buildComparisonFindingHighlightsHelper({
        limit: 10,
        result: this.selectedComparisonResult
      }),
      prefix: "selected-comparison"
    });
  }

  get hasSelectedComparisonFindingHighlights() {
    return this.selectedComparisonFindingHighlights.length > 0;
  }

  get selectedComparisonMetricHighlights() {
    const limit = 10;

    return this.decorateComparisonMetricHighlights({
      highlights: buildComparisonMetricHighlightsHelper({
        formatMetricDelta: (delta) => this.formatComparisonMetricDelta(delta),
        limit,
        result: this.selectedComparisonPresentationResult
      }),
      limit,
      prefix: "selected-comparison",
      result: this.selectedComparisonPresentationResult
    });
  }

  get hasSelectedComparisonMetricHighlights() {
    return this.selectedComparisonMetricHighlights.length > 0;
  }

  get selectedComparisonAssetHighlights() {
    return buildComparisonAssetHighlightsHelper({
      limit: 10,
      result: this.selectedComparisonResult
    }).map((asset) => ({
      ...asset,
      cardClass: "comparison-highlight-card",
      dataId: `selected-comparison-security-inventory-${this.normaliseCssToken(asset.id)}`,
      displayStatus: this.getSecurityInventoryChangeLabel(asset.status),
      meta: this.normaliseSecurityInventoryText(asset.meta),
      title: this.normaliseSecurityInventoryText(asset.title)
    }));
  }

  get hasSelectedComparisonAssetHighlights() {
    return this.selectedComparisonAssetHighlights.length > 0;
  }

  get findingCount() {
    const counts = this.dashboard?.findingSeverityCounts;
    return (
      Number(counts?.critical || 0) +
      Number(counts?.high || 0) +
      this.getMediumSeverityCount(counts) +
      Number(counts?.low || 0) +
      Number(counts?.info || 0)
    );
  }

  get hasFindings() {
    return this.findingCount > 0;
  }

  get filteredFindings() {
    return this.findings.filter((finding) =>
      this.findingMatchesActiveFilters(finding)
    );
  }

  get hasFindingFilters() {
    return (
      this.findingDomainFilter !== FINDING_DOMAIN_FILTER_ALL_VALUE ||
      this.findingSourceFilter !== FINDING_SOURCE_FILTER_ALL_VALUE ||
      this.findingSeverityFilter !== FINDING_SEVERITY_FILTER_ALL
    );
  }

  get findingQueueCountScopeLabel() {
    return this.hasFindingFilters
      ? FINDING_QUEUE_FILTERED_LABEL
      : FINDING_QUEUE_SELECTED_SCAN_LABEL;
  }

  get findingQueueCountScopeToken() {
    return this.hasFindingFilters
      ? FINDING_CARD_COUNT_FILTERED_LABEL
      : FINDING_CARD_COUNT_SELECTED_SCAN_LABEL;
  }

  get findingActiveFilterLabel() {
    const domainLabel =
      FINDING_DOMAIN_FILTER_LABELS.get(this.findingDomainFilter) ||
      FINDING_DOMAIN_FILTER_LABEL_FALLBACK;
    const scannerFamilyLabel =
      this.findingScannerFamilyFilterLabels.get(this.findingSourceFilter) ||
      FINDING_SOURCE_FILTER_LABEL_FALLBACK;

    const severityLabel =
      this.findingSeverityFilter === FINDING_SEVERITY_FILTER_ALL
        ? "All"
        : this.getFindingPresentationSeverity(this.findingSeverityFilter);
    return `Severity: ${severityLabel} | Domain: ${domainLabel} | Scanner family: ${scannerFamilyLabel}`;
  }

  get findingSeverityOptions() {
    return [
      { label: "All severities", value: FINDING_SEVERITY_FILTER_ALL },
      ...["Critical", "High", "Medium", "Low", "Info"].map((value) => ({
        label: value,
        value
      }))
    ];
  }

  get findingDomainOptions() {
    return [...FINDING_DOMAIN_OPTIONS_BASE, FINDING_DOMAIN_OPTION_UNCLASSIFIED];
  }

  get findingSourceOptions() {
    return [
      {
        label: FINDING_FILTER_ALL_LABEL,
        value: FINDING_SOURCE_FILTER_ALL_VALUE
      },
      ...this.findingScannerFamilyOptions
    ];
  }

  get findingScannerFamilyOptions() {
    const optionsByValue = new Map();

    this.findings.forEach((finding) => {
      const config = this.getFindingSourceConfig(finding);
      if (config.key !== FINDING_SCANNER_FAMILY_NOT_CAPTURED) {
        optionsByValue.set(config.key, {
          label: config.label,
          value: config.key
        });
      }
    });
    this.scannerFamilyStatusRows.forEach((status) => {
      const config = this.getCheckStatusSourceConfig(status?.familyKey);

      if (config.key !== FINDING_SCANNER_FAMILY_NOT_CAPTURED) {
        optionsByValue.set(config.key, {
          label: config.label,
          value: config.key
        });
      }
    });

    return Array.from(optionsByValue.values()).sort((left, right) =>
      left.label.localeCompare(right.label, "en-GB")
    );
  }

  get findingScannerFamilyFilterLabels() {
    return new Map(
      this.findingSourceOptions.map((option) => [option.value, option.label])
    );
  }

  get hasUnclassifiedFindings() {
    return this.findings.some(
      (finding) =>
        this.getFindingDomainConfig(finding).value ===
        FINDING_DOMAIN_UNCLASSIFIED
    );
  }

  get filteredCriticalFindingCount() {
    return this.getFilteredSeverityCount("Critical");
  }

  get filteredHighFindingCount() {
    return this.getFilteredSeverityCount("High");
  }

  get filteredModerateFindingCount() {
    return this.getFilteredSeverityCount("Moderate");
  }

  get findingHeaderCountCards() {
    return [
      {
        key: "critical",
        label: "Critical",
        value:
          this.filteredCriticalFindingCount === null
            ? this.findingPageError
              ? "Unavailable"
              : "Loading..."
            : this.formatValue(this.filteredCriticalFindingCount),
        meta: this.findingQueueCountScopeToken,
        dataId: "findings-header-critical-count"
      },
      {
        key: "high",
        label: "High",
        value:
          this.filteredHighFindingCount === null
            ? this.findingPageError
              ? "Unavailable"
              : "Loading..."
            : this.formatValue(this.filteredHighFindingCount),
        meta: this.findingQueueCountScopeToken,
        dataId: "findings-header-high-count"
      },
      {
        key: "moderate",
        label: this.getLowerSeverityGroupLabel(),
        value:
          this.filteredModerateFindingCount === null
            ? this.findingPageError
              ? "Unavailable"
              : "Loading..."
            : this.formatValue(this.filteredModerateFindingCount),
        meta: this.findingQueueCountScopeToken,
        dataId: "findings-header-moderate-count"
      },
      {
        key: "evidenceGaps",
        label: "Evidence gaps",
        value: this.formatValue(this.evidenceGapCount),
        meta: this.findingQueueCountScopeToken,
        dataId: "findings-header-evidence-gaps-count"
      }
    ];
  }

  get findingLatestScanLabel() {
    return this.latestScan.scanNumber || "Latest scan";
  }

  get findingLatestScanMeta() {
    return this.latestScanUpdatedDisplay || "Timing not captured";
  }

  get findingComparedScanLabel() {
    return this.hasFindingComparedScan
      ? this.comparisonBaselineScanName
      : "No comparison selected";
  }

  get findingComparedScanMeta() {
    return this.hasFindingComparedScan
      ? this.comparisonBaselineScanDate
      : "Select two completed scans to compare changes.";
  }

  get hasFindingComparedScan() {
    return this.hasLatestHealthCheckScorePair;
  }

  get checkStatusRows() {
    const rows = Array.isArray(this.dashboard?.checkStatuses)
      ? this.dashboard.checkStatuses
      : [];

    return rows.map((row, index) => this.buildCheckStatusRow(row, index));
  }

  get findingSeverityGroups() {
    const rowsBySeverity = new Map(
      FINDING_SEVERITY_EMPTY_COUNTS.map((severity) => [severity.value, []])
    );

    this.filteredFindings.forEach((finding) => {
      const severityConfig = this.getFindingSeverityConfig(finding.severity);
      const rows = rowsBySeverity.get(severityConfig.value) || [];
      rows.push(this.buildFindingEvidenceRow(finding));
      rowsBySeverity.set(severityConfig.value, rows);
    });

    return FINDING_SEVERITY_CONFIG.map((severity) => {
      const displayLabel =
        severity.key === "moderate"
          ? this.getLowerSeverityGroupLabel()
          : severity.label;
      const rows = rowsBySeverity.get(severity.value) || [];
      const exactCount = this.getFilteredSeverityCount(severity.value);
      const presentation = this.buildFindingPresentationItems(
        rows,
        severity.key,
        displayLabel
      );
      const countLabel = this.findingPageError
        ? "Unavailable"
        : exactCount === null
          ? "Loading..."
          : exactCount === 1
            ? "1 finding"
            : `${this.formatValue(exactCount)} findings`;
      const isCriticalEmpty = severity.key === "critical" && exactCount === 0;
      const hasNonRiskRows = rows.some((row) => row.showEvidenceState);

      return {
        ...severity,
        label: displayLabel,
        ariaLabel: `${displayLabel} findings`,
        columns: hasNonRiskRows
          ? FINDING_TABLE_COLUMNS_WITH_EVIDENCE_STATE
          : FINDING_TABLE_COLUMNS,
        countLabel,
        dataId: `finding-severity-group-${severity.key}`,
        emptyDataId: `finding-severity-group-${severity.key}-empty`,
        emptyMessage: presentation.generalList.loading
          ? "Loading findings."
          : presentation.generalList.error
            ? "Findings unavailable. Retry loading."
            : this.findingPageError
              ? "Findings unavailable."
              : rows.length === 0 && exactCount > 0
                ? this.findingHasMore
                  ? "More retained findings may be available. Open this section to check additional pages."
                  : "The selected-scan count has no available detail rows in this view."
                : isCriticalEmpty
                  ? FINDING_CRITICAL_EMPTY_ROW_MESSAGE
                  : FINDING_EMPTY_ROW_MESSAGE,
        hasHiddenRows: presentation.generalList.showMore,
        hasRows:
          presentation.generalList.loadedCount > 0 ||
          presentation.licenceGroups.some(
            (item) =>
              item.list.loadedCount > 0 || item.list.loading || item.list.error
          ),
        isOpen: this.isFindingDisclosureSectionOpen(severity.key),
        licenceGroupsDataId: `finding-licence-groups-${severity.key}`,
        licenceGroups: presentation.licenceGroups,
        renderDisclosure: !isCriticalEmpty,
        renderStaticEmptyState: isCriticalEmpty,
        showEvidenceStateColumn: hasNonRiskRows,
        showFewer: presentation.generalList.showLess,
        generalList: presentation.generalList,
        standaloneRows: presentation.standaloneRows,
        hasLicenceGroups: presentation.licenceGroups.length > 0,
        hasStandaloneRows: presentation.standaloneRows.length > 0,
        tableClass: hasNonRiskRows
          ? "finding-evidence-table finding-severity-table finding-severity-table-with-state"
          : "finding-evidence-table finding-severity-table"
      };
    });
  }

  get evidenceGapRows() {
    return this.scannerFamilyStatusAllRows
      .filter((row) => this.isEvidenceGapRow(row))
      .filter((row) => this.checkStatusRowMatchesActiveSourceFilter(row))
      .map((row) => ({
        ...row,
        columns: FINDING_EVIDENCE_GAP_COLUMNS,
        evidenceStateLabel: row.stateLabel,
        evidenceStateClass: row.badgeClassName,
        routeLabel: FINDING_SOURCE_ROUTE_LABEL
      }));
  }

  get hasEvidenceGapRows() {
    return this.evidenceGapRows.length > 0;
  }

  get evidenceGapCount() {
    return this.evidenceGapRows.length;
  }

  get evidenceGapCountLabel() {
    return this.evidenceGapCount === 1
      ? "1 evidence gap"
      : `${this.formatValue(this.evidenceGapCount)} evidence gaps`;
  }

  get evidenceGapEmptyMessage() {
    return FINDING_EVIDENCE_GAP_EMPTY_MESSAGE;
  }

  get sinceLastScanRows() {
    return [
      ...this.sinceLastScanResolvedFindingRows,
      ...this.sinceLastScanSecurityInventoryRows
    ];
  }

  get hasSinceLastScanRows() {
    return this.sinceLastScanRows.length > 0;
  }

  get sinceLastScanCountLabel() {
    const count = this.sinceLastScanRows.length;
    return count === 1
      ? "1 retained change"
      : `${this.formatValue(count)} retained changes`;
  }

  get sinceLastScanEmptyMessage() {
    return FINDING_SINCE_LAST_SCAN_EMPTY_MESSAGE;
  }

  get findingSinceLastScanColumns() {
    return FINDING_SINCE_LAST_SCAN_COLUMNS;
  }

  get findingEvidenceGapColumns() {
    return FINDING_EVIDENCE_GAP_COLUMNS;
  }

  get sinceLastScanResolvedFindingRows() {
    return buildComparisonFindingHighlightsHelper({
      limit: 10,
      result: this.comparisonResult,
      statuses: FINDING_SINCE_LAST_SCAN_RESOLVED_STATUSES
    }).map((finding) => ({
      ...finding,
      columns: FINDING_SINCE_LAST_SCAN_COLUMNS,
      dataId: `since-last-scan-resolved-${this.normaliseCssToken(finding.id)}`,
      displayType: "Resolved finding",
      displayTitle: finding.title,
      displaySeverity: finding.severity,
      displayMeta: finding.meta
    }));
  }

  get sinceLastScanSecurityInventoryRows() {
    return buildComparisonAssetHighlightsHelper({
      limit: 10,
      result: this.comparisonResult
    })
      .filter((item) =>
        FINDING_SINCE_LAST_SCAN_INVENTORY_STATUSES.includes(item.status)
      )
      .map((item) => ({
        ...item,
        columns: FINDING_SINCE_LAST_SCAN_COLUMNS,
        dataId: `since-last-scan-inventory-${this.normaliseCssToken(item.id)}`,
        displayType: "No longer observed security inventory",
        displayTitle: this.normaliseSecurityInventoryText(item.title),
        displaySeverity: "Inventory",
        displayMeta: this.normaliseSecurityInventoryText(item.meta)
      }));
  }

  get findingHealthCheckValueItems() {
    return [
      this.buildFindingHealthCheckValueItem({
        key: "risk",
        label: "Finding-eligible risks",
        metric: this.findingHealthCheckRiskMetric
      }),
      this.buildFindingHealthCheckValueItem({
        key: "highRisk",
        label: "High-category risks",
        metric: this.findingHealthCheckHighRiskMetric
      }),
      this.buildFindingHealthCheckValueItem({
        key: "review",
        label: "Informational review",
        metric: this.findingHealthCheckReviewMetric
      })
    ];
  }

  get isFindingHealthCheckEvidenceAvailable() {
    const classification = this.currentHealthCheckStatus?.classification;

    return (
      ["observed", "zero_observed"].includes(this.healthCheckEvidenceState) ||
      classification === HEALTH_CHECK_CLASSIFICATION_AVAILABLE
    );
  }

  get showFindingHealthCheckValueItems() {
    return this.isFindingHealthCheckEvidenceAvailable;
  }

  get showFindingHealthCheckUnavailableNotice() {
    return !this.isFindingHealthCheckEvidenceAvailable;
  }

  get findingHealthCheckUnavailableHeading() {
    return "Health Check evidence unavailable";
  }

  get findingHealthCheckUnavailableDescription() {
    return "Health Check data could not be retrieved for this scan.";
  }

  get findingHealthCheckRiskMetric() {
    return this.findDashboardMetricByKeys(
      FINDING_HEALTH_CHECK_RISK_METRIC_KEYS
    );
  }

  get findingHealthCheckHighRiskMetric() {
    return this.findDashboardMetricByKeys(
      FINDING_HEALTH_CHECK_HIGH_RISK_METRIC_KEYS
    );
  }

  get findingHealthCheckReviewMetric() {
    return this.findDashboardMetricByKeys(
      FINDING_HEALTH_CHECK_REVIEW_METRIC_KEYS
    );
  }

  get findingHealthCheckCardNote() {
    return FINDING_HEALTH_CHECK_CARD_NOTE;
  }

  get findingHealthCheckSetupText() {
    return FINDING_HEALTH_CHECK_SETUP_TEXT;
  }

  get findingHealthCheckCardState() {
    return this.healthCheckEvidenceStatusLabel;
  }

  get findingHealthCheckCardMeta() {
    return this.hasFindingComparedScan
      ? `Compared with ${this.comparisonBaselineScanName}`
      : "Comparison shown only when retained output supports it.";
  }

  get findingsEvidenceHelpText() {
    return "Review the selected finding, its linked evidence and any available review context from the latest stored scan. This view is read-only and does not change Salesforce configuration.";
  }

  get findingsEvidenceExplainability() {
    return {
      source: FINDING_EVIDENCE_HELP_SOURCE,
      alignmentType: EXPLAINABILITY_ALIGNMENT_PENDING_SBS_MAPPING,
      alignmentReference: EXPLAINABILITY_ALIGNMENT_REFERENCE_NOT_MAPPED,
      coverageStatus: EXPLAINABILITY_COVERAGE_NOT_COVERED,
      postureStatus: this.hasFindings
        ? EXPLAINABILITY_POSTURE_AVAILABLE
        : EXPLAINABILITY_POSTURE_NOT_DETERMINED,
      salesforceSetupPath: FINDING_EVIDENCE_VERIFY_PATH,
      limitation:
        "Findings are scanner output from retained Observatory evidence; they are advisory and not proof of full Security Benchmark for Salesforce compliance",
      observatoryValueAdd:
        "Correlates scanner findings, severity, evidence, recommendation and safe drill-down context in one review surface"
    };
  }

  get entitlementsAssetsAssets() {
    return this.buildDisplayAssets(this.entitlementsCurrentAssetRows).filter(
      (asset) => this.isEntitlementsAssetsAsset(asset)
    );
  }

  get entitlementsAssetsAssetCount() {
    return this.entitlementsAssetsAssets.length;
  }

  get assetEvidenceHelpText() {
    return "Business asset register retained by the Observatory, linked to scanner evidence and ownership context. It is inventory context, not proof of complete coverage.";
  }

  get assetColumns() {
    return ENTITLEMENTS_ASSET_COLUMNS;
  }

  get selectedAssetId() {
    return this.selectedAsset?.assetId;
  }

  get selectedAssetName() {
    return this.selectedAsset?.name || "Asset";
  }

  get selectedSourceName() {
    return this.selectedSource?.sourceNameDisplay || "Source";
  }

  get selectedSourceDetail() {
    if (this.sourceDetailSnapshot) return this.sourceDetailSnapshot.source;
    if (!this.selectedSource) {
      return undefined;
    }

    return {
      sourceNameDisplay: this.selectedSourceName,
      linkedAssetNameDisplay: this.selectedSourceAssetName,
      sourceTypeDisplay: this.selectedSource.sourceTypeDisplay,
      sourceObjectLabel: this.selectedSourceObjectLabel,
      sourceStatusDisplay: this.selectedSource.sourceStatusDisplay,
      evidenceStateLabel: this.selectedSourceEvidenceStateLabel,
      evidenceStateClass: this.selectedSourceEvidenceStateClass,
      evidenceStateCaveat: this.selectedSourceEvidenceStateCaveat,
      showEvidenceState: this.showSelectedSourceEvidenceState,
      sourceOrgDisplay: this.selectedSource.sourceOrgDisplay,
      lastSeenDisplay: this.selectedSource.lastSeenDisplay
    };
  }

  get shouldShowSourceDetailModal() {
    return this.isSourceDetailModalOpen && Boolean(this.selectedSource);
  }

  get selectedSourceObjectLabel() {
    return this.getSourceObjectLabel(this.selectedSource?.sourceObjectApiName);
  }

  get selectedSourceScannerFamilyKey() {
    if (this.sourceDetailResolution)
      return this.sourceDetailResolution.familyKey;
    return this.getSourceScannerFamilyKey({
      source: this.selectedSource,
      selectedSourceAsset: this.selectedSourceAsset
    });
  }

  get selectedSourceEvidenceState() {
    if (this.sourceDetailResolution)
      return this.sourceDetailResolution.evidenceState;
    const familyKey = this.selectedSourceScannerFamilyKey;

    if (!familyKey) {
      return "unknown";
    }

    return (
      this.scannerFamilyEvidenceStateByFamilyKey.get(familyKey) || "unknown"
    );
  }

  get selectedSourceEvidenceStateConfig() {
    const baseConfig =
      METRIC_SCANNER_FAMILY_STATE_CONFIG[this.selectedSourceEvidenceState] ||
      METRIC_SCANNER_FAMILY_STATE_CONFIG.unknown;
    const diagnostic = this.getScannerFamilyDiagnostic(
      this.selectedSourceScannerFamilyKey,
      this.selectedSourceEvidenceState
    );

    if (this.selectedSourceIsRetentionDepthLimited) {
      return {
        ...baseConfig,
        label: "Limited",
        title: SOURCE_DETAIL_RETENTION_DEPTH_LIMITATION,
        className: "metric-evidence-state metric-evidence-state-not-determined"
      };
    }

    return diagnostic
      ? {
          ...baseConfig,
          label: diagnostic.metricLabel,
          title: diagnostic.message
        }
      : baseConfig;
  }

  get selectedSourceFamilyStatus() {
    if (this.sourceDetailResolution)
      return this.sourceDetailResolution.familyStatus;
    const familyKey = this.selectedSourceScannerFamilyKey;
    return familyKey
      ? this.scannerFamilyStatusByFamilyKey.get(familyKey)
      : undefined;
  }

  get selectedSourceIsRetentionDepthLimited() {
    return (
      ["observed", "zero_observed"].includes(
        this.selectedSourceEvidenceState
      ) &&
      this.selectedSourceFamilyStatus?.safeReasonCode ===
        "retention_depth_reached_by_design"
    );
  }

  get showSelectedSourceEvidenceState() {
    return (
      !["observed", "zero_observed"].includes(
        this.selectedSourceEvidenceState
      ) || this.selectedSourceIsRetentionDepthLimited
    );
  }

  get selectedSourceEvidenceStateLabel() {
    return this.selectedSourceEvidenceStateConfig.label;
  }

  get selectedSourceEvidenceStateClass() {
    return this.selectedSourceEvidenceStateConfig.className;
  }

  get selectedSourceEvidenceStateCaveat() {
    if (this.selectedSourceIsRetentionDepthLimited) {
      return SOURCE_DETAIL_RETENTION_DEPTH_LIMITATION;
    }

    const diagnostic = this.getScannerFamilyDiagnostic(
      this.selectedSourceScannerFamilyKey,
      this.selectedSourceEvidenceState
    );

    return (
      diagnostic?.message ||
      SCANNER_FAMILY_EVIDENCE_CAVEAT_TEXT_BY_STATE[
        this.selectedSourceEvidenceState
      ] ||
      SCANNER_FAMILY_EVIDENCE_CAVEAT_TEXT_BY_STATE.unknown
    );
  }

  get sourceDetailEvidenceHelpText() {
    return "Details for the selected retained source record, its linked asset and safe usage context.";
  }

  get selectedSourceAsset() {
    if (this.sourceDetailSnapshot) return this.sourceDetailSnapshot.asset;
    if (this.sourceDetailResolution) return this.sourceDetailResolution.asset;
    return findAssetForSourceHelper({
      assets: this.assets,
      selectedSource: this.selectedSource
    });
  }

  get selectedSourceAssetName() {
    return getSelectedSourceAssetNameHelper({
      selectedSource: this.selectedSource,
      selectedSourceAsset: this.selectedSourceAsset
    });
  }

  get selectedSourceUsages() {
    if (this.sourceDetailSnapshot) return this.sourceDetailSnapshot.usages;
    if (this.sourceDetailResolution) return this.sourceDetailResolution.usages;
    return findAssetUsagesForSourceHelper({
      assetUsages: this.assetUsages,
      selectedSource: this.selectedSource
    });
  }

  get shouldShowConnectedAppEvidencePassport() {
    return (
      this.isConnectedAppEvidencePassportOpen &&
      Boolean(this.selectedConnectedAppEvidencePassportRow)
    );
  }

  get selectedConnectedAppEvidencePassportSource() {
    if (this.passportResolution) return this.passportResolution.source;
    const row = this.selectedConnectedAppEvidencePassportRow;

    if (!row) {
      return undefined;
    }

    return (
      this.assetSources.find(
        (source) =>
          source.id === row.sourceId ||
          source.sourceId === row.sourceId ||
          source.id === row.id
      ) || row
    );
  }

  get selectedConnectedAppEvidencePassportAsset() {
    if (this.passportSnapshot) return this.passportSnapshot.asset;
    if (this.passportResolution) return this.passportResolution.asset;
    return this.findAssetForIntegrationSourceRow(
      this.selectedConnectedAppEvidencePassportRow
    );
  }

  get connectedAppEvidencePassportApp() {
    if (this.passportSnapshot) return this.passportSnapshot.app;
    const row = this.selectedConnectedAppEvidencePassportRow;
    const source = this.selectedConnectedAppEvidencePassportSource || row;
    const asset = this.selectedConnectedAppEvidencePassportAsset;
    const isOAuthObserved = this.isOAuthObservedSource(source || row);

    if (!row && !source && !asset) {
      return undefined;
    }

    return {
      passportTitle: "Connected App Evidence Passport",
      appName: this.cleanMetricDetailDisplayValue(
        source?.sourceNameDisplay ||
          source?.sourceRecordName ||
          asset?.name ||
          row?.sourceNameDisplay,
        isOAuthObserved ? "Unknown OAuth Client" : "Unknown Connected App"
      ),
      sourceName: this.cleanMetricDetailDisplayValue(
        source?.sourceNameDisplay ||
          source?.sourceRecordName ||
          row?.sourceNameDisplay ||
          asset?.name,
        isOAuthObserved ? "Unknown OAuth Client" : "Unknown Connected App"
      ),
      sourceType: isOAuthObserved
        ? "OAuth usage observed"
        : this.cleanMetricDetailDisplayValue(
            source?.sourceTypeDisplay || source?.sourceType || row?.sourceType,
            "Connected App"
          ),
      sourceObject: isOAuthObserved
        ? "OAuth usage observed"
        : this.getSourceObjectLabel(
            source?.sourceObjectApiName || row?.sourceObjectApiName
          ),
      sourceStatus: isOAuthObserved
        ? "Not assessed \u2014 App metadata not found; ConnectedApplication metadata was not returned."
        : this.cleanMetricDetailDisplayValue(
            source?.sourceStatusDisplay ||
              source?.sourceStatus ||
              row?.sourceStatusDisplay,
            "Not assessed \u2014 source status was not retained."
          ),
      lastObserved: this.cleanMetricDetailDisplayValue(
        source?.lastSeenDisplay || row?.lastSeenDisplay,
        "Not captured"
      ),
      sourceOrg: this.cleanMetricDetailDisplayValue(
        source?.sourceOrgDisplay || source?.sourceOrgName || row?.sourceOrgName,
        "Current org"
      ),
      evidenceState: isOAuthObserved
        ? "Not assessed \u2014 only OAuth-observed source evidence is available."
        : this.getConnectedAppEvidencePassportEvidenceState({
            source,
            asset
          }),
      nativeReference: isOAuthObserved
        ? "App metadata not found — ConnectedApplication metadata was not returned"
        : "No native setup link is available.",
      sourceBoundarySummary: isOAuthObserved
        ? "Not assessed \u2014 App metadata not found; ConnectedApplication metadata and policy evidence were not returned."
        : this.getConnectedAppEvidencePassportEvidenceState({
            source,
            asset
          }),
      sourceBoundaryAction: isOAuthObserved
        ? "Review the observed application name and OAuth context in Salesforce Setup; do not infer complete Connected App or External Client App metadata."
        : "Review the linked source rows and application configuration in Salesforce Setup before relying on unavailable evidence."
    };
  }

  get connectedAppEvidencePassportSources() {
    if (this.passportSnapshot) return this.passportSnapshot.sources;
    const asset = this.selectedConnectedAppEvidencePassportAsset;
    const selectedSource = this.selectedConnectedAppEvidencePassportSource;
    const sources = findAssetSourcesForAssetHelper({
      assetSources: this.passportResolution?.sources || this.assetSources,
      selectedAsset: asset
    });
    const rows =
      sources.length > 0 ? sources : selectedSource ? [selectedSource] : [];

    return rows.map((source) => {
      const isOAuthObserved = this.isOAuthObservedSource(source);
      return {
        ...source,
        sourceTypeDisplay: isOAuthObserved
          ? "OAuth usage observed"
          : source.sourceTypeDisplay,
        sourceStatusDisplay: isOAuthObserved
          ? "App metadata not found"
          : source.sourceStatusDisplay,
        sourceObjectLabel: isOAuthObserved
          ? "OAuth usage observed"
          : this.getSourceObjectLabel(source?.sourceObjectApiName)
      };
    });
  }

  get connectedAppEvidencePassportUsages() {
    if (this.passportSnapshot) return this.passportSnapshot.usages;
    return findAssetUsagesForAssetHelper({
      assetUsages: this.passportResolution?.usages || this.assetUsages,
      selectedAsset: this.selectedConnectedAppEvidencePassportAsset
    }).map((usage) => ({
      ...usage,
      usageContextDisplay: usage.usageType || "OAuth usage"
    }));
  }

  get connectedAppEvidencePassportFindings() {
    if (this.passportSnapshot) return this.passportSnapshot.findings;
    const selectedAssetId = this.selectedConnectedAppEvidencePassportAssetId;
    const matchValues = this.getConnectedAppEvidencePassportMatchValues();

    if (!selectedAssetId && matchValues.size === 0) {
      return [];
    }

    return (this.passportResolution?.findings || this.dashboardPreviewFindings)
      .filter((finding) =>
        this.isConnectedAppEvidencePassportFindingMatch({
          finding,
          matchValues,
          selectedAssetId
        })
      )
      .map((finding) =>
        this.buildConnectedAppEvidencePassportFindingRow(finding)
      );
  }

  get connectedAppEvidencePassportEvidenceGaps() {
    if (this.passportSnapshot) return this.passportSnapshot.gaps;
    if (
      this.isOAuthObservedSource(
        this.selectedConnectedAppEvidencePassportSource ||
          this.selectedConnectedAppEvidencePassportRow
      )
    ) {
      return [
        "Not assessed \u2014 App metadata not found. Review the observed application name in Salesforce Setup.",
        "Not assessed \u2014 Connected App and External Client App policy evidence is unavailable in this view. Review the application configuration manually.",
        "The retained shell was matched by observed application name; this does not prove a complete or unique native metadata match.",
        "No confident low-risk state is assigned from incomplete OAuth policy inputs."
      ];
    }

    return [
      "Not assessed \u2014 permitted-users policy, credential rotation, callback posture and IP relaxation are not evaluated in this slice. Review the relevant application policy in Salesforce Setup.",
      "Related findings are matched from retained dashboard evidence and may be incomplete where asset linkage is unavailable. Review linked source rows before relying on the correlation.",
      "No confident low-risk state is assigned from incomplete OAuth policy inputs."
    ];
  }

  get connectedAppEvidencePassportHelpText() {
    if (this.passportSnapshot) return this.passportSnapshot.help;
    if (
      this.isOAuthObservedSource(
        this.selectedConnectedAppEvidencePassportSource ||
          this.selectedConnectedAppEvidencePassportRow
      )
    ) {
      return "View limited evidence for OAuth usage observed without returned ConnectedApplication metadata. App metadata was not found, so the retained shell is matched by observed app name; this view does not score risk, remediate settings, or display sensitive credential or network values.";
    }

    return "Read-only retained evidence for a linked Connected App source. This view composes existing asset, source, OAuth usage and safely matched finding rows; it does not score risk, evaluate unavailable OAuth policies, remediate settings, or display sensitive credential or network values.";
  }

  get hasSelectedAssetEditAccess() {
    return canEditAssetCommercialDetailsHelper(this.selectedAsset);
  }

  get selectedAssetSources() {
    return this.selectedAssetContext?.sources || [];
  }

  get hasSelectedAssetSources() {
    return this.selectedAssetSources.length > 0;
  }

  get selectedAssetUsages() {
    return this.selectedAssetContext?.usages || [];
  }

  get hasSelectedAssetUsages() {
    return this.selectedAssetUsages.length > 0;
  }

  get selectedFindingDetails() {
    return this.selectedFinding?.details || [];
  }

  get selectedFindingSubjectDisplay() {
    return this.selectedFinding
      ? this.getFindingSubjectDisplay(this.selectedFinding)
      : "Not identified";
  }

  get selectedFindingSourceRecordDisplay() {
    if (!this.selectedFinding) {
      return "";
    }

    return this.getFindingSourceRecordDisplay(this.selectedFinding);
  }

  get showSelectedFindingSourceRecord() {
    return Boolean(this.selectedFindingSourceRecordDisplay);
  }

  get selectedFindingCheckOutcome() {
    return this.normaliseCheckOutcome(this.selectedFinding?.checkOutcome);
  }

  get selectedFindingCheckOutcomeClass() {
    return this.getCheckOutcomeClass(this.selectedFindingCheckOutcome);
  }

  get selectedFindingAssessmentResult() {
    return this.normaliseAssessmentResult(this.selectedFinding?.checkOutcome);
  }

  get selectedFindingAssessmentResultClass() {
    return this.getCheckOutcomeClass(this.selectedFindingCheckOutcome);
  }

  get selectedFindingCoverageType() {
    const coverageType = this.normaliseCoverageType(
      this.selectedFinding?.coverageType
    );

    return coverageType === "Not Covered"
      ? "Not covered by the current SBS mapping"
      : coverageType;
  }

  get selectedFindingCoverageTypeClass() {
    return this.getCoverageTypeClass(
      this.normaliseCoverageType(this.selectedFinding?.coverageType)
    );
  }

  get selectedFindingSetupPath() {
    return this.findingsEvidenceExplainability.salesforceSetupPath;
  }

  get selectedFindingLimitation() {
    return "Retained Observatory scanner output only; advisory context, not proof that every benchmark control is fully covered.";
  }

  get selectedFindingEvidenceBasisDisplay() {
    return this.hasMeaningfulFindingDisplayValue(
      this.selectedFinding?.evidenceType
    )
      ? "Derived from retained scan evidence."
      : "Not identified";
  }

  get selectedFindingReviewStatusDisplay() {
    return `Review status: ${this.selectedFinding?.status || DEFAULT_FINDING_REVIEW_STATUS}`;
  }

  get showSelectedFindingReviewedBy() {
    return this.hasMeaningfulFindingDisplayValue(
      this.selectedFinding?.reviewedByName
    );
  }

  get showSelectedFindingReviewedAt() {
    return this.hasMeaningfulFindingDisplayValue(
      this.selectedFinding?.reviewedAtDisplay
    );
  }

  get showSelectedFindingAcceptedUntil() {
    return this.hasMeaningfulFindingDisplayValue(
      this.selectedFinding?.riskAcceptedUntilDisplay
    );
  }

  get hasSelectedFindingDetails() {
    return this.selectedFindingDetails.length > 0;
  }

  get canEditSelectedFindingReview() {
    return Boolean(this.selectedFinding?.canEditReview);
  }

  get findingReviewStatusOptions() {
    return FINDING_REVIEW_STATUS_OPTIONS;
  }

  get isAcceptedRiskReviewStatus() {
    return this.findingReviewStatus === "Accepted Risk";
  }

  get selectedMetric() {
    return this.selectedMetricKey &&
      this.normaliseMetricKey(this.selectedMetricSnapshot?.metricKey) ===
        this.selectedMetricKey
      ? this.selectedMetricSnapshot
      : undefined;
  }

  prepareSelectedMetricSnapshot(metric) {
    if (
      [
        "namedcredential.total_count",
        "external_endpoints.named_credentials_count"
      ].includes(metric?.metricKey)
    ) {
      const credentials = this.credentialsEndpointsMetricSections.flatMap(
        (section) => section.metrics
      );
      const provenance =
        credentials.find((row) => row.metricKey === metric.metricKey) ||
        credentials.find((row) => row.sourceComparison);
      return {
        ...metric,
        metricLabel: "Named Credentials",
        sourceComparison: provenance?.sourceComparison
      };
    }
    return metric;
  }

  refreshSelectedMetricSnapshot() {
    this.selectedMetricSnapshot = undefined;
    if (!this.selectedMetricKey) return;

    if (this.overviewSupportSelectedMetric) {
      this.overviewSupportSelectedMetric = this.findDashboardMetricByKeys(
        this.overviewSupportSelectedMetric.metricKey
      );
    }
    const metric =
      this.findMetricByKey(this.selectedMetricKey) ||
      this.overviewSupportSelectedMetric;
    const overviewMetricIsStillAvailable =
      metric !== this.overviewSupportSelectedMetric ||
      (this.getMetricNumericValue(metric) > 0 &&
        this.canSelectOverviewMetric(
          metric,
          this.getMetricDrilldown(metric).rows
        ) &&
        this.isLazyMetricDetailSupported(metric));
    if (metric && overviewMetricIsStillAvailable) {
      this.selectedMetricSnapshot = this.prepareSelectedMetricSnapshot(metric);
    }
    if (!this.selectedMetricSnapshot) {
      this.selectedMetricScanContext = undefined;
      this.isMetricDetailsModalOpen = false;
    }
  }

  get hasSelectedMetricDetails() {
    return Boolean(this.selectedMetric);
  }

  get showMetricDetailsModal() {
    return this.isMetricDetailsModalOpen && this.hasSelectedMetricDetails;
  }

  get selectedMetricScanDisplay() {
    const context = this.selectedMetricScanContext;
    return context
      ? `${context.scanNumber} · ${context.timestamp} · ${context.label}`
      : "";
  }

  pinSelectedMetricScanContext() {
    const scan = this.dashboard?.latestScan;
    if (!scan?.scanId) {
      this.selectedMetricScanContext = undefined;
      return;
    }
    const timestampIso =
      scan.completedAt || scan.startedAt || scan.scanDate || "";
    this.selectedMetricScanContext = {
      scanId: scan.scanId,
      scanNumber: scan.scanNumber || scan.scanId,
      timestamp: timestampIso
        ? this.formatDateTime(timestampIso)
        : "Not captured",
      timestampIso,
      label: "Retained scan evidence"
    };
  }

  get showMetricDetailsEvidenceCaveat() {
    return (
      !this.isSelectedLicenceMetric &&
      Boolean(this.metricDetailsEvidenceCaveatText)
    );
  }

  get metricDetailsEvidenceCaveatConfig() {
    const selectedMetric = this.selectedMetric;

    if (selectedMetric?.sourceComparison) {
      return {
        className: "metric-details-evidence-caveat",
        text: selectedMetric.sourceComparison
      };
    }

    if (this.isSelectedOauthInactiveUserDistinctMetric) {
      return {
        className: "metric-details-evidence-caveat",
        text: OAUTH_INACTIVE_USER_AUTHORIZATION_GRAIN_MESSAGE
      };
    }

    if (this.selectedMetricKey === "oauthactivetokencount") {
      return {
        className: "metric-details-evidence-caveat",
        text: this.getOAuthAuthorisationRetentionMessage(selectedMetric)
      };
    }

    if (!selectedMetric?.evidenceState) {
      return null;
    }

    const baseConfig = Object.prototype.hasOwnProperty.call(
      METRIC_DETAILS_SCANNER_FAMILY_CAVEAT_CONFIG,
      selectedMetric.evidenceState
    )
      ? METRIC_DETAILS_SCANNER_FAMILY_CAVEAT_CONFIG[
          selectedMetric.evidenceState
        ]
      : METRIC_DETAILS_SCANNER_FAMILY_CAVEAT_CONFIG.unknown;
    const diagnostic = this.getScannerFamilyDiagnostic(
      this.getMetricScannerFamilyKey(selectedMetric),
      selectedMetric.evidenceState
    );

    return diagnostic
      ? {
          className: baseConfig?.className || "metric-details-evidence-caveat",
          text: diagnostic.message
        }
      : baseConfig;
  }

  get metricDetailsEvidenceCaveatText() {
    return this.metricDetailsEvidenceCaveatConfig?.text || "";
  }

  get metricDetailsEvidenceCaveatClass() {
    return (
      this.metricDetailsEvidenceCaveatConfig?.className ||
      "metric-details-evidence-caveat"
    );
  }

  get selectedMetricCsvEvidenceContext() {
    const selectedMetric = this.selectedMetric;
    if (this.selectedMetricKey === "oauthactivetokencount") {
      return {
        evidenceState:
          selectedMetric?.evidenceStateLabel === "Limited"
            ? "Limited"
            : "Observed",
        evidenceCaveat:
          this.getOAuthAuthorisationRetentionMessage(selectedMetric)
      };
    }
    if (this.isSelectedSessionMetric) {
      return {
        evidenceState:
          this.selectedMetricAvailabilityState ===
          DETAIL_AVAILABILITY_STATE_RETENTION_DEPTH_LIMITED
            ? "Limited"
            : "Observed",
        evidenceCaveat:
          this.selectedMetricUnavailableReason ||
          (selectedMetric?.detailAvailabilityState ===
          DETAIL_AVAILABILITY_STATE_RETENTION_DEPTH_LIMITED
            ? SESSION_RETENTION_LIMIT_MESSAGE
            : "Retained sanitised Session evidence for the selected scan.")
      };
    }
    if (this.isSelectedLoginMetric) {
      return {
        evidenceState:
          this.selectedMetricAvailabilityState ===
          DETAIL_AVAILABILITY_STATE_RETENTION_DEPTH_LIMITED
            ? "Limited"
            : "Observed",
        evidenceCaveat:
          this.selectedMetricUnavailableReason ||
          (selectedMetric?.detailAvailabilityState ===
          DETAIL_AVAILABILITY_STATE_RETENTION_DEPTH_LIMITED
            ? LOGIN_RETENTION_LIMIT_MESSAGE
            : "Retained sanitised Login evidence for the selected scan.")
      };
    }
    const evidenceState = selectedMetric?.evidenceState;
    const grainCaveat =
      selectedMetric?.sourceComparison ||
      (this.isSelectedOauthInactiveUserDistinctMetric
        ? OAUTH_INACTIVE_USER_AUTHORIZATION_GRAIN_MESSAGE
        : "");

    if (!evidenceState) {
      return {
        evidenceState: "",
        evidenceCaveat: grainCaveat
      };
    }

    const evidenceStateConfig =
      METRIC_SCANNER_FAMILY_STATE_CONFIG[evidenceState] ||
      METRIC_SCANNER_FAMILY_STATE_CONFIG.unknown;
    const diagnostic = this.getScannerFamilyDiagnostic(
      this.getMetricScannerFamilyKey(selectedMetric),
      evidenceState
    );
    const scannerFamilyCaveat = Object.prototype.hasOwnProperty.call(
      METRIC_CSV_SCANNER_FAMILY_CAVEAT_CONFIG,
      evidenceState
    )
      ? METRIC_CSV_SCANNER_FAMILY_CAVEAT_CONFIG[evidenceState]
      : METRIC_CSV_SCANNER_FAMILY_CAVEAT_CONFIG.unknown;

    return {
      evidenceState: diagnostic?.metricLabel || evidenceStateConfig.label,
      evidenceCaveat:
        grainCaveat ||
        diagnostic?.evidenceLimitation ||
        diagnostic?.message ||
        scannerFamilyCaveat
    };
  }

  get metricDetailsHelpText() {
    return this.buildExplainabilityHelpText({
      measures: METRIC_DETAIL_HELP_MEASURES,
      currentState: this.metricDetailsHelpCurrentState,
      explainability: this.metricDetailsExplainability
    });
  }

  get metricDetailsHelpCurrentState() {
    if (!this.selectedMetric) {
      return "No selected metric context is available.";
    }

    if (this.selectedMetricIsLoading) {
      return "Safe detail rows are loading for the selected metric.";
    }

    if (this.showMetricDetailsError) {
      return "Safe detail rows could not be loaded for the selected metric.";
    }

    if (this.hasFilteredMetricRows) {
      return "Safe detail rows are available for the selected metric.";
    }

    return "No safe detail rows are currently visible for the selected metric.";
  }

  get metricDetailsExplainability() {
    if (!this.selectedMetric) {
      return {
        source: "Selected metric context is not available",
        alignmentType: EXPLAINABILITY_ALIGNMENT_PENDING_SBS_MAPPING,
        alignmentReference: EXPLAINABILITY_ALIGNMENT_REFERENCE_NOT_MAPPED,
        coverageStatus: EXPLAINABILITY_COVERAGE_NOT_COVERED,
        postureStatus: EXPLAINABILITY_POSTURE_NOT_DETERMINED,
        salesforceSetupPath:
          "Open a safe metric detail from a selectable metric tile in this dashboard",
        limitation: METRIC_DETAIL_HELP_LIMITATION,
        observatoryValueAdd: METRIC_DETAIL_HELP_VALUE_ADD
      };
    }

    const explainability = this.selectedMetric.explainability
      ? { ...this.selectedMetric.explainability }
      : this.buildMetricExplainability({
          metric: this.selectedMetric,
          sectionName:
            this.selectedMetric.sectionName || this.selectedMetric.section
        });

    return {
      ...explainability,
      limitation: METRIC_DETAIL_HELP_LIMITATION,
      observatoryValueAdd: METRIC_DETAIL_HELP_VALUE_ADD
    };
  }

  get selectedLivePostureCard() {
    if (!this.selectedLivePostureCardKey) {
      return undefined;
    }

    return this.livePostureCards.find(
      (card) => card.key === this.selectedLivePostureCardKey
    );
  }

  get showLivePostureDetailsModal() {
    return (
      this.isLivePostureDetailsModalOpen &&
      Boolean(this.selectedLivePostureCard)
    );
  }

  get livePosturePanelHelpText() {
    return "Point-in-time, read-only view of current identity and session posture. Not retained scan evidence. Tokens, session IDs and raw IP addresses are never shown.";
  }

  get livePostureCardFamilyHelpText() {
    return "Each card is one live check. Unavailable means that source could not be read right now.";
  }

  get livePostureDetailsHelpText() {
    return this.buildExplainabilityHelpText({
      measures:
        "Live posture drill-down context for the selected safe live card.",
      currentState:
        this.selectedLivePostureCard && this.hasSelectedLivePostureDetailRows
          ? "A live posture card with safe details is selected."
          : "No live detail context is available.",
      explainability: this.livePostureDetailsExplainability
    });
  }

  get livePostureDetailsExplainability() {
    const hasSafeLiveDetailContext = Boolean(
      this.selectedLivePostureCard && this.hasSelectedLivePostureDetailRows
    );

    return {
      source: LIVE_POSTURE_DETAIL_HELP_SOURCE,
      alignmentType: EXPLAINABILITY_ALIGNMENT_EXTENDED_CHECK,
      alignmentReference: EXPLAINABILITY_ALIGNMENT_EXTENDED_CHECK,
      coverageStatus: EXPLAINABILITY_COVERAGE_EXTENDED_CHECK,
      postureStatus: hasSafeLiveDetailContext
        ? EXPLAINABILITY_POSTURE_AVAILABLE
        : EXPLAINABILITY_POSTURE_NOT_DETERMINED,
      salesforceSetupPath: LIVE_POSTURE_DETAIL_VERIFY_PATH,
      limitation:
        "Live posture details are point-in-time Observatory read-only observations and are not retained scan evidence or proof of full Security Benchmark for Salesforce compliance",
      observatoryValueAdd:
        "Safely exposes current posture drill-down context without storing tokens, session IDs, raw IP addresses or sensitive raw values"
    };
  }

  updateSelectedLivePostureDetailRows() {
    this.selectedLivePostureDetailRows = (
      this.selectedLivePostureCard?.detailRows || []
    ).map((row) => this.normaliseLivePostureDetailRow(row));
  }

  get hasSelectedLivePostureDetailRows() {
    return this.selectedLivePostureDetailRows.length > 0;
  }

  get selectedLivePostureDetailCountDisplay() {
    const rowCount = this.selectedLivePostureDetailRows.length;
    if (this.isSelectedLivePostureUserCount) {
      const counted = Number(this.selectedLivePostureCard?.countValue);
      const shown = `${this.formatValue(rowCount)} observed ${rowCount === 1 ? "user" : "users"} shown`;
      return Number.isFinite(counted) && counted > rowCount
        ? `${shown} of ${this.formatValue(counted)} counted matches`
        : shown;
    }
    return this.formatRecordCount(rowCount);
  }

  get isSelectedLivePostureUserCount() {
    return [
      "live.api.api_enabled_users_now",
      "live.identity.high_risk_permission_users_now"
    ].includes(this.selectedLivePostureCard?.key);
  }

  get selectedLivePostureCountLabel() {
    return this.isSelectedLivePostureUserCount
      ? "Observed active users"
      : "Count";
  }

  get selectedLivePostureDetailLabel() {
    return this.isSelectedLivePostureUserCount
      ? "Shown user details"
      : "Detail rows";
  }

  get showSelectedLivePostureProfileHelp() {
    const warning = this.selectedLivePostureCard?.warning;
    return (
      typeof warning === "string" &&
      warning.startsWith("Profile checks unavailable")
    );
  }

  get selectedLivePostureProfileHelpText() {
    return "The count shows confirmed matches and may understate the total. Permission Set evidence was still checked for active users.";
  }

  get hasSelectedLivePostureDetailMessage() {
    return Boolean(this.selectedLivePostureCard?.detailMessage);
  }

  get selectedLivePostureDetailMessage() {
    return this.selectedLivePostureCard?.detailMessage || "";
  }

  get selectedLivePostureGeneratedAtDisplay() {
    return this.livePosture?.generatedAt
      ? this.formatDateTime(this.livePosture.generatedAt)
      : "Not captured";
  }

  get selectedMetricRows() {
    if (this.isSelectedLazyMetricDetailSupported) {
      return this.selectedMetricPageRows;
    }

    return this.selectedMetric?.detailRows || [];
  }

  get selectedMetricDetailCountDisplay() {
    if (this.metricDetailSearchPending) return "Searching details...";
    if (this.selectedMetricIsLoading) {
      return "Loading details...";
    }
    if (this.selectedMetricReadFailed || this.selectedMetricError) {
      return `${this.formatValue(this.filteredMetricDetailRows.length)} loaded; detail read incomplete`;
    }

    if (this.isSelectedOauthInactiveUserDistinctMetric) {
      return buildDistinctUserMetricDetailCountDisplayHelper({
        rows: this.filteredMetricDetailRows,
        metricCount: this.selectedMetricTotal,
        rowGrain: "OAuth usage-summary",
        hasMore: this.selectedMetricHasMore,
        formatValue: (value) => this.formatValue(value)
      });
    }

    if (DATA_EXPOSURE_DISTINCT_USER_METRIC_KEYS.has(this.selectedMetricKey)) {
      return buildDistinctUserMetricDetailCountDisplayHelper({
        rows: this.filteredMetricDetailRows,
        metricCount: this.selectedMetricTotal,
        rowGrain: "permission-source evidence",
        hasMore: this.selectedMetricHasMore,
        formatValue: (value) => this.formatValue(value)
      });
    }

    if (this.selectedMetricHasMore) {
      return `${this.formatValue(this.filteredMetricDetailRows.length)} loaded so far`;
    }

    if (this.isSelectedSessionMetric) {
      const grain = [
        "sessionsuniqueusercount",
        "sessionsinactiveusercurrentsessioncount"
      ].includes(this.selectedMetricKey)
        ? "distinct users"
        : "session events";
      const limitation =
        this.selectedMetricAvailabilityState ===
        DETAIL_AVAILABILITY_STATE_RETENTION_DEPTH_LIMITED
          ? ` — ${this.selectedMetricUnavailableReason || SESSION_RETENTION_LIMIT_MESSAGE}`
          : "";
      return `${this.formatValue(this.filteredMetricDetailRows.length)} retained ${grain} loaded of ${this.formatValue(this.selectedMetricTotal)} counted${this.metricDetailSearchTerm ? " (search results)" : ""}${limitation}`;
    }

    if (this.isSelectedLoginMetric) {
      const grain = [
        "loginsuniqueusercount",
        "loginsuserswithfailedlogincount"
      ].includes(this.selectedMetricKey)
        ? "user summaries"
        : "login events";
      const total = this.formatValue(this.selectedMetricTotal);
      const limitation =
        this.selectedMetricAvailabilityState ===
        DETAIL_AVAILABILITY_STATE_RETENTION_DEPTH_LIMITED
          ? `; ${this.selectedMetricUnavailableReason || LOGIN_RETENTION_LIMIT_MESSAGE}`
          : `; ${total} retained of ${total} counted`;
      return `${this.formatValue(this.filteredMetricDetailRows.length)} retained ${grain} loaded of ${total} counted${this.metricDetailSearchTerm ? " (search results)" : ""}${limitation}`;
    }

    if (this.selectedMetricKey === "oauthactivetokencount") {
      return `${this.formatValue(this.filteredMetricDetailRows.length)} individual authorisation rows loaded${this.metricDetailSearchTerm ? " (search results)" : ""}`;
    }

    return buildSelectedMetricDetailCountDisplayHelper({
      filteredMetricDetailRows: this.filteredMetricDetailRows,
      formatRecordCount: (value) => this.formatRecordCount(value),
      formatValue: (value) => this.formatValue(value),
      isSelectedLazyMetricDetailSupported:
        this.isSelectedLazyMetricDetailSupported,
      metricDetailSearchTerm: this.metricDetailSearchTerm,
      selectedMetricRows: this.selectedMetricRows,
      selectedMetricHasMore: this.selectedMetricHasMore,
      selectedMetricTotal: this.selectedMetricTotal
    });
  }

  get filteredMetricDetailRows() {
    return filterMetricDetailRowsHelper({
      isSelectedLazyMetricDetailSupported:
        this.isSelectedLazyMetricDetailSupported,
      metricDetailSearchTerm: this.metricDetailSearchTerm,
      selectedMetricRows: this.selectedMetricRows
    });
  }

  get metricDetailBodyStatus() {
    if (this.metricDetailSearchPending) return "Searching retained evidence...";
    if (this.selectedMetricIsLoading && this.selectedMetricPageRows.length) {
      return "Loading more retained evidence...";
    }
    const count = this.formatValue(this.filteredMetricDetailRows.length);
    const isMatching = Boolean(this.metricDetailSearchTerm.trim());
    if (this.selectedMetricHasMore) {
      return `${count} ${isMatching ? "matching " : ""}loaded so far. More retained rows are available.`;
    }
    return isMatching ? `${count} matching rows.` : "";
  }

  get hasFilteredMetricRows() {
    return this.filteredMetricDetailRows.length > 0;
  }

  get showMetricDetailsSearch() {
    return (
      !this.isSelectedLicenceMetric &&
      (this.hasFilteredMetricRows ||
        this.isSelectedLazyMetricDetailSupported ||
        Boolean(this.metricDetailSearchTerm))
    );
  }

  get showMetricDetailsSpinner() {
    return this.selectedMetricIsLoading || this.metricDetailSearchPending;
  }

  get showMetricDetailsError() {
    return Boolean(this.selectedMetricError);
  }

  get showMetricDetailsEmpty() {
    return (
      !this.selectedMetricIsLoading &&
      !this.metricDetailSearchPending &&
      !this.selectedMetricError &&
      !this.hasFilteredMetricRows
    );
  }

  get selectedMetricEmptyMessage() {
    if (this.selectedMetricUnavailableReason) {
      return this.selectedMetricUnavailableReason;
    }

    if (String(this.metricDetailSearchTerm || "").trim()) {
      return "No detail rows visible for this metric.";
    }

    if (this.isSelectedFailedLoginUsersMetric && this.selectedMetricTotal > 0) {
      return FAILED_LOGIN_USERS_DETAIL_NOT_RETAINED_MESSAGE;
    }

    return getSelectedMetricEmptyMessageHelper({
      isSelectedActiveUserMetric: this.isSelectedActiveUserMetric
    });
  }

  get showMetricDetailsLoadMore() {
    return (
      this.selectedMetricHasMore &&
      !this.selectedMetricIsLoading &&
      !this.metricDetailSearchPending
    );
  }

  get showActiveUserCsvExport() {
    return this.isSelectedActiveUserMetric && this.hasFilteredMetricRows;
  }

  get isActiveUserCsvExportDisabled() {
    return this.isActiveUserCsvExporting || this.metricDetailSearchPending;
  }

  get showActiveUserCsvExportStatus() {
    return this.isActiveUserCsvExporting;
  }

  get showGenericMetricCsvExport() {
    return (
      !this.isSelectedActiveUserMetric &&
      !this.isSelectedLicenceMetric &&
      this.hasFilteredMetricRows &&
      (this.isSelectedLazyMetricDetailSupported ||
        (this.isSelectedInlineMetricDetailSupported &&
          this.hasFilteredMetricRows))
    );
  }

  get isGenericMetricCsvExportDisabled() {
    return this.isGenericMetricCsvExporting || this.metricDetailSearchPending;
  }

  get showGenericMetricCsvExportStatus() {
    return this.isGenericMetricCsvExporting;
  }

  get isSelectedActiveUserMetric() {
    return this.selectedMetricKey === "usersactivecount";
  }

  get isSelectedLicenceMetric() {
    return NORMALISED_LICENCE_CAPACITY_METRIC_KEYS.has(this.selectedMetricKey);
  }

  get showLicenceExpiryColumn() {
    return (
      this.isSelectedLicenceMetric &&
      this.filteredMetricDetailRows.length > 0 &&
      this.filteredMetricDetailRows.every((row) => row.hasExpiryDate)
    );
  }

  get isSelectedLazyMetricDetailSupported() {
    return this.isLazyMetricDetailSupported(this.selectedMetric);
  }

  get isSelectedFailedLoginUsersMetric() {
    return this.selectedMetricKey === "loginsuserswithfailedlogincount";
  }

  get isSelectedOauthInactiveUserDistinctMetric() {
    return this.selectedMetricKey === OAUTH_INACTIVE_USER_DISTINCT_METRIC_KEY;
  }

  isSessionMetric(metricKey) {
    return Boolean(getSessionEvidenceGrain(metricKey));
  }

  isLoginMetric(metricKey) {
    return LOGIN_RETAINED_METRIC_KEYS.has(this.normaliseMetricKey(metricKey));
  }

  get isSelectedLoginMetric() {
    return this.isLoginMetric(this.selectedMetricKey);
  }

  get isSelectedGroupedEvidenceMetric() {
    return (
      this.selectedMetricEvidenceKind === "event" ||
      this.selectedMetricEvidenceKind === "audit"
    );
  }

  get isSelectedSessionUserMetric() {
    return getSessionEvidenceGrain(this.selectedMetricKey) === "user";
  }

  get isSelectedSessionMetric() {
    return this.isSessionMetric(this.selectedMetricKey);
  }

  get isSelectedInlineMetricDetailSupported() {
    return (
      !this.isSelectedActiveUserMetric &&
      !this.isSelectedLazyMetricDetailSupported &&
      this.selectedMetricRows.length > 0
    );
  }

  get selectedMetricTotal() {
    return this.getMetricTotalValue(this.selectedMetric);
  }

  get activeUserCsvExportLimit() {
    const metricTotal = Math.ceil(this.selectedMetricTotal || 0);
    return metricTotal > 0
      ? Math.min(ACTIVE_USER_CSV_EXPORT_ROW_LIMIT, metricTotal)
      : ACTIVE_USER_CSV_EXPORT_ROW_LIMIT;
  }

  get genericMetricCsvExportLimit() {
    if (this.isSelectedOauthInactiveUserDistinctMetric) {
      return GENERIC_METRIC_CSV_EXPORT_ROW_LIMIT;
    }

    const metricTotal = Math.ceil(this.selectedMetricTotal || 0);
    return metricTotal > 0
      ? Math.min(GENERIC_METRIC_CSV_EXPORT_ROW_LIMIT, metricTotal)
      : GENERIC_METRIC_CSV_EXPORT_ROW_LIMIT;
  }

  get entitlementsAssetsAssetSources() {
    return buildDashboardAssetSourcesHelper({
      formatDateTime: (value) => this.formatDateTime(value),
      sources: this.entitlementsCurrentAssetSourceRows
    }).map((source) => ({
      ...source,
      sourceTypeDisplay: this.getEntitlementsSourceTypeDisplay(source)
    }));
  }

  get entitlementsAssetsAssetSourceColumns() {
    return ENTITLEMENTS_ASSET_SOURCE_COLUMNS;
  }

  getEntitlementsSourceTypeDisplay(source) {
    const labelsByObject = {
      PackageLicense: "Package licence",
      PermissionSetLicense: "Permission set licence",
      UserLicense: "Salesforce user licence"
    };

    return (
      labelsByObject[source?.sourceObjectApiName] ||
      source?.sourceTypeDisplay ||
      "Salesforce record"
    );
  }

  get usageCount() {
    return this.assetUsages.length;
  }

  get requiredRoleCount() {
    return this.requiredRoles.length;
  }

  get requiredRolesHelpText() {
    return "Expected functional-role access rows used as the policy baseline for entitlement comparison. Advisory context only.";
  }

  get identityAccessMetricFamilyHelpText() {
    return "Counts from the latest stored scan. Unknown, Error and Unavailable stay visible and never mean no risk.";
  }

  get connectedAppsOAuthSectionLabel() {
    return "Applications & OAuth";
  }

  get overviewOauthHelpText() {
    return "OAuth activity is observed evidence; it does not prove an application can currently access Salesforce.";
  }

  get connectedAppsOAuthMetricFamilyHelpText() {
    return "Review retained application and authorisation evidence for the selected scan. Tokens, secrets and session identifiers are never retained.";
  }

  get oauthUserExposureMetricFamilyHelpText() {
    return "Retained OAuth grants requiring review centred on users, including authorisation records associated with inactive or frozen users. App inventory lives under External Connections.";
  }

  get permissionsDataExposureMetricFamilyHelpText() {
    return "High-risk permission, broad data access and API access counts from the latest stored scan. No permissions are changed.";
  }

  get licencesEntitlementsMetricFamilyHelpText() {
    return "Licence and entitlement counts from the latest stored scan. Unknown, Error and Unavailable stay visible and never mean no risk.";
  }

  get credentialsEndpointsSectionLabel() {
    return "Credentials & Endpoints";
  }

  get credentialsEndpointsMetricFamilyHelpText() {
    return "Selected-scan Named Credential, External Credential, certificate and endpoint evidence is shown only where retained. Secrets, credential values, certificate bodies and private keys are never shown.";
  }

  get sitesExternalAccessSectionLabel() {
    return "Sites & Public Access";
  }

  get sitesExternalAccessMetricFamilyHelpText() {
    return "Selected-scan Sites, Experience Cloud and public-access evidence is limited to the sources returned by the existing scanners. Deep guest-user exposure is not assessed.";
  }

  get scanResultsDriftSectionLabel() {
    return "Scan details and comparison";
  }

  get scanResultsDriftMetricFamilyHelpText() {
    return "Shows retained totals for the selected scan. These values describe retained scan evidence and are not compliance results.";
  }

  get adminConfigurationSectionLabel() {
    return "Administration";
  }

  get adminScanControlsSectionLabel() {
    return "Scan controls";
  }

  get adminEvidenceDetailSectionLabel() {
    return "Evidence detail level";
  }

  get adminScheduledScansSectionLabel() {
    return "Scheduled scans";
  }

  get adminScanRecoverySectionLabel() {
    return "Scan recovery";
  }

  get adminStoredEvidenceSectionLabel() {
    return "Stored evidence";
  }

  get adminSbsUploadSectionLabel() {
    return "SBS registry upload";
  }

  get adminSbsAssessmentSectionLabel() {
    return "SBS evidence coverage";
  }

  get isIdentityAccessSectionOpen() {
    return this.isSectionOpen(IDENTITY_ACCESS_SECTION);
  }

  get hasEntitlementComparisonSummary() {
    return Boolean(this.entitlementComparison);
  }

  get showEntitlementComparisonLoading() {
    return this.isEntitlementComparisonLoading;
  }

  get showEntitlementComparisonError() {
    return Boolean(this.entitlementComparisonError);
  }

  get entitlementComparisonWarnings() {
    return this.entitlementComparison?.warnings || [];
  }

  get hasEntitlementComparisonWarnings() {
    return this.entitlementComparisonWarnings.length > 0;
  }

  get entitlementComparisonStatusLabel() {
    if (this.isEntitlementComparisonLoading) {
      return "Loading preview";
    }

    if (this.entitlementComparisonError) {
      return "Unavailable";
    }

    if (!this.entitlementComparison) {
      return "Not loaded";
    }

    return this.entitlementComparison.truncated
      ? "Preview truncated"
      : "Preview ready";
  }

  get entitlementComparisonHelpText() {
    return "Advisory comparison of expected role access against observed access from the latest scan. Review the output before acting; nothing is changed automatically.";
  }

  get entitlementComparisonSummaryText() {
    if (!this.entitlementComparison) {
      return "";
    }

    const parts = [
      `${this.formatValue(this.entitlementComparison.activeUserCount)} active users`,
      `${this.formatValue(this.entitlementComparison.roleCount)} functional roles`,
      `${this.formatValue(this.entitlementComparison.policyAssetCount)} governed assets`
    ];
    let summary = `Preview covers ${parts.join(", ")}.`;

    if (this.entitlementComparison.truncated) {
      summary += " Preview rows are truncated for safe display.";
    }

    return summary;
  }

  get isScanResultsDriftSectionOpen() {
    return this.isSectionOpen(SCAN_RESULTS_DRIFT_SECTION);
  }

  get isAdminConfigurationSectionOpen() {
    return this.isAnyAdminConfigurationDataSectionOpen;
  }

  get isAdminScanControlsSectionOpen() {
    return this.isSectionOpen(ADMIN_SCAN_CONTROLS_SECTION);
  }

  get isAdminEvidenceDetailSectionOpen() {
    return this.isSectionOpen(ADMIN_EVIDENCE_DETAIL_SECTION);
  }

  get isAdminScheduledScansSectionOpen() {
    return this.isSectionOpen(ADMIN_SCHEDULED_SCANS_SECTION);
  }

  get isAdminScanRecoverySectionOpen() {
    return this.isSectionOpen(ADMIN_SCAN_RECOVERY_SECTION);
  }

  get isAdminStoredEvidenceSectionOpen() {
    return this.isSectionOpen(ADMIN_STORED_EVIDENCE_SECTION);
  }

  get retainedScanHistoryRows() {
    return (this.retainedScanHistory || []).map((scan) => ({
      ...scan,
      key: scan.scanNumber,
      scannedAtDisplay: scan.scannedAt
        ? this.formatDateTime(scan.scannedAt)
        : "Not recorded",
      viewAriaLabel: `View retained family explanations for ${scan.scanNumber}`
    }));
  }

  get hasRetainedScanHistoryRows() {
    return this.retainedScanHistoryRows.length > 0;
  }

  get showRetainedScanHistoryEmpty() {
    return (
      !this.isRetainedScanHistoryLoading &&
      !this.retainedScanHistoryError &&
      !this.hasRetainedScanHistoryRows
    );
  }

  get showRetainedScanHistoryModal() {
    return (
      this.isRetainedScanHistoryModalOpen && Boolean(this.selectedRetainedScan)
    );
  }

  get selectedRetainedScanFamilies() {
    return this.selectedRetainedScan?.families || [];
  }

  get isAdminSbsUploadSectionOpen() {
    return this.isSectionOpen(ADMIN_SBS_UPLOAD_SECTION);
  }

  get isAdminSbsAssessmentSectionOpen() {
    return this.isSectionOpen(ADMIN_SBS_ASSESSMENT_SECTION);
  }

  get isAnyAdminConfigurationDataSectionOpen() {
    return ADMIN_CONFIGURATION_DATA_SECTIONS.some((sectionName) =>
      this.isSectionOpen(sectionName)
    );
  }

  get canRunScan() {
    return this.dashboard?.canRunScan === true;
  }

  get canStartScan() {
    return this.canRunScan && this.isSetupRunAvailable;
  }

  get canRefreshDashboard() {
    return (
      this.hasDashboard &&
      (this.canRunScan ||
        this.canViewAdminConfiguration ||
        this.dashboard?.canManageSettings === true)
    );
  }

  get canShowSettingsRail() {
    return this.canRunScan || this.canShowAdminConfiguration;
  }

  get canViewAdminConfiguration() {
    return this.dashboard?.canViewAdminConfiguration === true;
  }

  get canPerformSetupActions() {
    return this.currentSetupReadiness.canPerformSetupActions === true;
  }

  get canManageSettings() {
    return (
      this.dashboard?.canManageSettings === true &&
      this.adminConfiguration?.canManageSettings === true
    );
  }

  get canShowAdminConfiguration() {
    return (
      this.canViewAdminConfiguration ||
      this.dashboard?.canManageSettings === true
    );
  }

  get canShowAutomatedFreezeAuditSection() {
    return this.canViewAdminConfiguration;
  }

  get canUploadSbsXml() {
    return this.uploadStatus?.canUpload === true;
  }

  get isSbsUploadNoPermission() {
    return this.uploadStatus?.canUpload === false;
  }

  get sbsUploadMaxFileSizeBytes() {
    const maxFileSize = Number(this.uploadStatus?.maxFileSizeBytes);
    return Number.isFinite(maxFileSize) && maxFileSize > 0 ? maxFileSize : 0;
  }

  get sbsUploadMaxFileSizeLabel() {
    return this.sbsUploadMaxFileSizeBytes > 0
      ? this.formatFileSize(this.sbsUploadMaxFileSizeBytes)
      : "Not available";
  }

  get sbsUploadRawXmlNote() {
    return SBS_UPLOAD_RAW_XML_NOTE;
  }

  get sbsXmlReleaseFileUrl() {
    return SBS_XML_SOURCE_REFERENCE_URL;
  }

  get sbsXmlReleaseFileNote() {
    return SBS_XML_SOURCE_REFERENCE_NOTE;
  }

  get sbsUploadRegistryUnchangedMessage() {
    return SBS_UPLOAD_REGISTRY_UNCHANGED;
  }

  get sbsUploadRegistrySummaryItems() {
    return [
      {
        key: "currentRegistryStatus",
        label: "Current status",
        value: this.uploadStatus?.currentRegistryStatus || "Unavailable"
      },
      {
        key: "currentVersionLabel",
        label: "Current version",
        value: this.uploadStatus?.currentVersionLabel || "Not available"
      },
      {
        key: "currentRegistryKey",
        label: "Current registry",
        value: this.uploadStatus?.currentRegistryKey || "Not available"
      },
      {
        key: "maxFileSizeBytes",
        label: "Max file size",
        value: this.sbsUploadMaxFileSizeLabel
      }
    ];
  }

  get sbsUploadStatusMessage() {
    return (
      this.uploadStatus?.statusMessage ||
      this.uploadStatusError ||
      "Current SBS registry status is unavailable."
    );
  }

  get hasSelectedSbsUploadFile() {
    return Boolean(this.selectedSbsUploadFileName);
  }

  get selectedSbsUploadFileSizeLabel() {
    return this.selectedSbsUploadFileSize !== undefined
      ? this.formatValue(this.selectedSbsUploadFileSize)
      : "Not available";
  }

  get isSbsUploadInputDisabled() {
    return !this.canUploadSbsXml || this.isSbsUploadUploading;
  }

  get isSbsUploadButtonDisabled() {
    return (
      !this.canUploadSbsXml ||
      !this.hasSelectedSbsUploadFile ||
      this.isSbsUploadUploading
    );
  }

  get sbsUploadResultStatusKey() {
    return this.sbsUploadResult?.statusKey || this.sbsUploadClientStatusKey;
  }

  get sbsUploadState() {
    if (this.isSbsUploadNoPermission) {
      return SBS_UPLOAD_STATE_NO_PERMISSION;
    }

    if (this.isSbsUploadUploading) {
      return SBS_UPLOAD_STATE_UPLOADING;
    }

    const statusKey = this.sbsUploadResultStatusKey;

    if (statusKey === SBS_UPLOAD_STATUS_APPLIED) {
      return SBS_UPLOAD_STATE_APPLIED;
    }

    if (statusKey === SBS_UPLOAD_STATUS_ALREADY_LOADED) {
      return SBS_UPLOAD_STATE_ALREADY_LOADED;
    }

    if (statusKey === SBS_UPLOAD_STATUS_UNSUPPORTED_VERSION) {
      return SBS_UPLOAD_STATE_UNSUPPORTED_VERSION;
    }

    if (SBS_UPLOAD_VALIDATION_STATUS_KEYS.has(statusKey)) {
      return SBS_UPLOAD_STATE_VALIDATION_FAILED;
    }

    if (statusKey === SBS_UPLOAD_STATUS_LOAD_FAILED) {
      return SBS_UPLOAD_STATE_LOAD_FAILED;
    }

    if (this.hasSelectedSbsUploadFile) {
      return SBS_UPLOAD_STATE_FILE_SELECTED;
    }

    return SBS_UPLOAD_STATE_READY;
  }

  get sbsUploadStatusLabel() {
    switch (this.sbsUploadState) {
      case SBS_UPLOAD_STATE_NO_PERMISSION:
        return "Not authorised";
      case SBS_UPLOAD_STATE_UPLOADING:
        return "Uploading";
      case SBS_UPLOAD_STATE_APPLIED:
        return "Applied";
      case SBS_UPLOAD_STATE_ALREADY_LOADED:
        return "Already loaded";
      case SBS_UPLOAD_STATE_UNSUPPORTED_VERSION:
        return "Unsupported version";
      case SBS_UPLOAD_STATE_VALIDATION_FAILED:
        return "Validation failed";
      case SBS_UPLOAD_STATE_LOAD_FAILED:
        return "Load failed";
      default:
        return "Ready";
    }
  }

  get sbsUploadStatusClass() {
    if (this.sbsUploadState === SBS_UPLOAD_STATE_UPLOADING) {
      return "comparison-status comparison-status-loading";
    }

    if (this.sbsUploadState === SBS_UPLOAD_STATE_APPLIED) {
      return "comparison-status comparison-status-ready";
    }

    if (
      this.sbsUploadState === SBS_UPLOAD_STATE_VALIDATION_FAILED ||
      this.sbsUploadState === SBS_UPLOAD_STATE_LOAD_FAILED ||
      this.sbsUploadState === SBS_UPLOAD_STATE_ALREADY_LOADED ||
      this.sbsUploadState === SBS_UPLOAD_STATE_UNSUPPORTED_VERSION ||
      this.sbsUploadState === SBS_UPLOAD_STATE_NO_PERMISSION
    ) {
      return "comparison-status comparison-status-warning";
    }

    return "comparison-status comparison-status-unavailable";
  }

  get showSbsUploadDetails() {
    return this.isSbsUploadDetailsOpen;
  }

  get sbsUploadDetailsButtonLabel() {
    return this.showSbsUploadDetails ? "Hide SBS upload" : "Show SBS upload";
  }

  get hasSbsUploadOutcome() {
    return Boolean(this.sbsUploadOutcomeMessage);
  }

  get sbsUploadOutcomeMessage() {
    return (
      this.sbsUploadResult?.outcomeMessage || this.sbsUploadClientMessage || ""
    );
  }

  get sbsUploadResultSummaryItems() {
    if (!this.sbsUploadResult) {
      return [];
    }

    return [
      {
        key: "versionLabel",
        label: "Version",
        value: this.sbsUploadResult.versionLabel || "Not available"
      },
      {
        key: "registryKey",
        label: "Registry",
        value: this.sbsUploadResult.registryKey || "Not available"
      },
      {
        key: "parsedControlCount",
        label: "Parsed controls",
        value:
          this.sbsUploadResult.parsedControlCount !== null &&
          this.sbsUploadResult.parsedControlCount !== undefined
            ? this.formatValue(this.sbsUploadResult.parsedControlCount)
            : "Not available"
      }
    ];
  }

  get hasSbsUploadResultSummaryItems() {
    return this.sbsUploadResultSummaryItems.length > 0;
  }

  get sbsUploadValidationMessages() {
    const messages = Array.isArray(this.sbsUploadResult?.validationMessages)
      ? this.sbsUploadResult.validationMessages
      : [];

    return messages
      .filter((message) => Boolean(message))
      .map((message, index) => ({
        key: `${index}-${message}`,
        message
      }));
  }

  get hasSbsUploadValidationMessages() {
    return this.sbsUploadValidationMessages.length > 0;
  }

  get showSbsUploadRegistryUnchanged() {
    return (
      this.sbsUploadState === SBS_UPLOAD_STATE_VALIDATION_FAILED ||
      this.sbsUploadState === SBS_UPLOAD_STATE_LOAD_FAILED ||
      this.sbsUploadState === SBS_UPLOAD_STATE_ALREADY_LOADED ||
      this.sbsUploadState === SBS_UPLOAD_STATE_UNSUPPORTED_VERSION
    );
  }

  get runButtonLabel() {
    return "Run scan";
  }

  get isScanInProgress() {
    if (ACTIVE_SCAN_OBSERVATION_STATES.has(this.scanObservationState)) {
      return true;
    }
    return (
      this.scanObservationState === SCAN_OBSERVATION_IDLE &&
      ["queued", "running"].includes(this.latestScanStatusKey)
    );
  }

  get isRunDisabled() {
    return (
      !this.canStartScan ||
      this.isLoading ||
      this.isRunningScan ||
      this.isRefreshingPage ||
      this.scanObservationState !== SCAN_OBSERVATION_IDLE
    );
  }

  get showScanProgress() {
    return ACTIVE_SCAN_OBSERVATION_STATES.has(this.scanObservationState);
  }

  get showRefreshProgress() {
    return this.isRefreshingPage && !this.showScanProgress;
  }

  get isRefreshDisabled() {
    return this.isLoading || this.isRefreshingPage;
  }

  get scanProgressAlternativeText() {
    switch (this.scanObservationState) {
      case SCAN_OBSERVATION_STARTING:
        return "Starting security scan";
      case SCAN_OBSERVATION_QUEUED:
        return "Security scan queued";
      case SCAN_OBSERVATION_RUNNING:
        return "Security scan running";
      default:
        return "Checking security scan status";
    }
  }

  get scanProgressMessage() {
    if (this.scanObservationState === SCAN_OBSERVATION_STARTING) {
      return this.firstScanObservationProven
        ? "In Progress. Your first scan results will appear here automatically."
        : "In Progress. Results will update automatically.";
    }
    if (this.scanObservationState === SCAN_OBSERVATION_QUEUED) {
      return this.firstScanObservationProven
        ? "In Progress. Your first scan results will appear here automatically."
        : "In Progress. Results will update automatically.";
    }
    if (this.scanObservationState === SCAN_OBSERVATION_RUNNING) {
      return this.firstScanObservationProven
        ? "In Progress. Your first scan results will appear here automatically."
        : "In Progress. Results will update automatically.";
    }
    if (this.scanObservationState === SCAN_OBSERVATION_TERMINAL) {
      return "Refreshing results\u2026";
    }
    if (this.scanObservationState === SCAN_OBSERVATION_READ_ERROR) {
      return "Scan status could not be checked. Refresh to check the latest status.";
    }
    if (this.scanObservationState === SCAN_OBSERVATION_TIMEOUT) {
      return "Automatic scan status checking stopped. Refresh to check the latest status.";
    }
    if (this.scanObservationState === SCAN_OBSERVATION_REFRESH_ERROR) {
      return "Scan results could not be refreshed. Refresh to load the latest results.";
    }
    return "";
  }

  get isVerifySetupReadinessDisabled() {
    return (
      !this.canPerformSetupActions ||
      !this.isSetupChecklistStepComplete(SETUP_STEP_ENDPOINT) ||
      !this.isSetupChecklistStepComplete(SETUP_STEP_OAUTH) ||
      !this.showToolingVerificationAction ||
      this.isSetupActionBusy
    );
  }

  get isPrepareSetupEndpointsDisabled() {
    return (
      !this.canPerformSetupActions ||
      this.currentSetupReadiness.endpointPreparationAvailable !== true ||
      this.isSetupChecklistStepComplete(SETUP_STEP_ENDPOINT) ||
      this.isPreparingSetupEndpoints
    );
  }

  get isSetupAuthenticationDisabled() {
    return (
      !this.canPerformSetupActions ||
      !this.isSetupChecklistStepComplete(SETUP_STEP_ENDPOINT) ||
      this.isSetupActionBusy
    );
  }

  get isSetupActionBusy() {
    return (
      this.isLoading ||
      this.isPreparingSetupEndpoints ||
      this.isLaunchingSetupAuthentication ||
      this.isVerifyingSetupReadiness ||
      this.isRecheckingSetupStatus
    );
  }

  get isRecheckSetupStatusDisabled() {
    return !this.canPerformSetupActions || this.isSetupActionBusy;
  }

  get recheckSetupStatusButtonLabel() {
    return this.isRecheckingSetupStatus ? "Rechecking…" : "Recheck status";
  }

  get automatedFreezeAuditRows() {
    return (this.automatedFreezeAudit?.rows || []).map((row, index) => ({
      ...row,
      rowKey: `${row.observedAt || "unknown"}-${index}`
    }));
  }

  get hasAutomatedFreezeAuditRows() {
    return this.automatedFreezeAuditRows.length > 0;
  }

  get showAutomatedFreezeAuditUnavailableState() {
    return Boolean(
      this.automatedFreezeAuditError || this.automatedFreezeAudit?.isUnavailable
    );
  }

  get showAutomatedFreezeAuditEmptyState() {
    return (
      this.canShowAutomatedFreezeAuditSection &&
      this.hasRequestedAutomatedFreezeAudit &&
      !this.isAutomatedFreezeAuditLoading &&
      !this.showAutomatedFreezeAuditUnavailableState &&
      !this.hasAutomatedFreezeAuditRows
    );
  }

  get automatedFreezeAuditUnavailableMessage() {
    return (
      this.automatedFreezeAuditError ||
      this.automatedFreezeAudit?.unavailableReason ||
      "Live Setup Audit Trail is temporarily unavailable."
    );
  }

  get automatedFreezeAuditCaveatMessage() {
    return (
      this.automatedFreezeAudit?.caveatMessage ||
      "Live Setup Audit Trail view. No rows are stored. Source event cause is not inferred."
    );
  }

  get automatedFreezeAuditStatusLabel() {
    if (this.isAutomatedFreezeAuditLoading) {
      return "Loading";
    }

    if (this.showAutomatedFreezeAuditUnavailableState) {
      return "Unavailable";
    }

    if (this.automatedFreezeAudit?.generatedAtDisplay) {
      return `Updated ${this.automatedFreezeAudit.generatedAtDisplay}`;
    }

    return "Ready";
  }

  get automatedFreezeAuditStatusClass() {
    if (this.isAutomatedFreezeAuditLoading) {
      return "comparison-status comparison-status-loading";
    }

    if (this.showAutomatedFreezeAuditUnavailableState) {
      return "comparison-status comparison-status-unavailable";
    }

    return "comparison-status comparison-status-ready";
  }

  get showSelectedLivePostureCsvExport() {
    return (
      this.showLivePostureDetailsModal &&
      this.selectedLivePostureCard?.supportsDetail === true &&
      this.hasSelectedLivePostureDetailRows
    );
  }

  get isSelectedLivePostureCsvExportDisabled() {
    return (
      this.isLivePostureCsvExporting || !this.showSelectedLivePostureCsvExport
    );
  }

  get livePostureCards() {
    return buildLivePostureCardsHelper({
      cards: this.livePosture?.cards || [],
      formatOptionalValue: (value) => this.formatOptionalValue(value),
      getBadgeClass: (severity) => this.getBadgeClass(severity)
    });
  }

  get livePostureStatusLabel() {
    return getLivePostureStatusLabelHelper({
      isLivePostureLoading: this.isLivePostureLoading,
      livePostureError: this.livePostureError,
      livePostureStatus: this.livePosture?.status
    });
  }

  get livePostureStatusClass() {
    return getLivePostureStatusClassHelper({
      isLivePostureLoading: this.isLivePostureLoading,
      livePostureError: this.livePostureError,
      livePostureStatus: this.livePosture?.status
    });
  }

  get hasAdminConfiguration() {
    return hasAdminConfigurationHelper(this.adminConfiguration);
  }

  get adminConfigurationSetupPath() {
    return getAdminConfigurationSetupPathHelper(this.adminConfiguration);
  }

  get adminConfigurationWarnings() {
    if (this.needsSettingsReview) {
      return [];
    }

    return Array.from(
      new Set(
        buildAdminConfigurationWarningsHelper(this.adminConfiguration)
          .filter(
            (warning) =>
              !warning.startsWith(
                "Evidence detail level is set to Everything."
              ) &&
              !warning.includes("Intended scan cadence") &&
              !warning.includes("Recorded scan cadence") &&
              !FORBIDDEN_SETTINGS_TERMS.some((term) =>
                warning.toLowerCase().includes(term)
              )
          )
          .map((warning) => warning)
      )
    );
  }

  get hasAdminConfigurationWarnings() {
    return this.adminConfigurationWarnings.length > 0;
  }

  get adminConfigurationStatusLabel() {
    if (this.needsSettingsReview) {
      return "Review required";
    }

    return buildAdminConfigurationStatusLabelHelper({
      isAdminConfigurationLoading: this.isAdminConfigurationLoading,
      adminConfigurationError: this.adminConfigurationError,
      adminConfiguration: this.adminConfiguration
    });
  }

  get adminConfigurationStatusClass() {
    if (this.needsSettingsReview) {
      return "comparison-status comparison-status-warning";
    }

    return buildAdminConfigurationStatusClassHelper({
      isAdminConfigurationLoading: this.isAdminConfigurationLoading,
      adminConfigurationError: this.adminConfigurationError,
      adminConfiguration: this.adminConfiguration
    });
  }

  get showAdminConfigurationStatusBadge() {
    return Boolean(this.adminConfigurationError || this.adminConfiguration);
  }

  get isSavedSettingsUnreadable() {
    return (this.adminConfiguration?.warnings || []).some((warning) =>
      String(warning || "")
        .toLowerCase()
        .includes("saved settings could not be read")
    );
  }

  get hasInvalidSavedSettings() {
    return (
      (this.adminConfiguration?.usingFallback === true ||
        (this.adminConfiguration?.runtimeOverrideFound === true &&
          this.adminConfiguration?.configuredIsActive === false &&
          this.hasUnsafeConfiguredSettings)) &&
      !this.isSavedSettingsUnreadable
    );
  }

  get needsSettingsReview() {
    return Boolean(
      this.adminConfigurationError ||
      this.isSavedSettingsUnreadable ||
      this.hasInvalidSavedSettings
    );
  }

  get isOrganisationSettingsActive() {
    return (
      !this.needsSettingsReview &&
      this.adminConfiguration?.runtimeOverrideFound === true &&
      this.adminConfiguration?.configuredIsActive === true
    );
  }

  get hasDormantOrganisationSettings() {
    return (
      !this.needsSettingsReview &&
      this.adminConfiguration?.runtimeOverrideFound === true &&
      this.adminConfiguration?.configuredIsActive === false
    );
  }

  get adminConfigurationSourceMessage() {
    if (this.adminConfigurationError || this.isSavedSettingsUnreadable) {
      return UNREADABLE_SAVED_SETTINGS_MESSAGE;
    }

    if (this.hasInvalidSavedSettings) {
      return this.showUseInstalledDefaults
        ? INVALID_SAVED_SETTINGS_RECOVERY_MESSAGE
        : INVALID_SAVED_SETTINGS_MESSAGE;
    }

    if (this.isOrganisationSettingsActive) {
      return ORGANISATION_SETTINGS_MESSAGE;
    }

    if (this.hasDormantOrganisationSettings) {
      return DORMANT_ORGANISATION_SETTINGS_MESSAGE;
    }

    return INSTALLED_DEFAULTS_MESSAGE;
  }

  get useInstalledDefaultsConfirmation() {
    return USE_INSTALLED_DEFAULTS_CONFIRMATION;
  }

  get reapplyProductionEverythingConfirmation() {
    return REAPPLY_PRODUCTION_EVERYTHING_CONFIRMATION;
  }

  get adminConfigurationRows() {
    return buildAdminConfigurationRowsHelper({
      adminConfiguration: this.adminConfiguration,
      formatValue: (value) => this.formatValue(value)
    }).map((row) => {
      const presentationByKey = {
        configuredIsActive: {
          label: "Settings status",
          definition:
            "Shows whether the default Security Observatory settings are active.",
          helpText:
            "Saved setting is the value stored in Security Observatory. Currently applied is the value used after validation and safety limits."
        },
        configuredExposureLevel: {
          label: "Evidence detail level",
          definition: "Controls how much sanitised evidence each scan stores.",
          helpText:
            "Higher detail levels store more evidence and use more storage."
        },
        configuredScanCadence: {
          label: "Configured planning cadence",
          definition:
            "Planning information only. It does not control automated scans. Use Scheduled scans to set the actual frequency.",
          helpText:
            "Records the intended scan frequency for planning only. It does not schedule scans."
        }
      };
      const presentation = presentationByKey[row.key] || {};
      const configuredDisplay =
        row.key === "configuredExposureLevel"
          ? formatEvidenceDetailDisplay(row.configuredDisplay)
          : row.configuredDisplay;
      const effectiveDisplay =
        row.key === "configuredExposureLevel"
          ? formatEvidenceDetailDisplay(row.effectiveDisplay)
          : row.effectiveDisplay;

      return {
        ...row,
        ...presentation,
        configuredDisplay,
        effectiveDisplay,
        showCurrentlyApplied: configuredDisplay !== effectiveDisplay
      };
    });
  }

  get adminConfigurationPrimaryRows() {
    return this.adminConfigurationRows.filter(
      (row) => row.key !== "configuredScanCadence"
    );
  }

  get adminConfigurationSettingsSummaryRows() {
    return this.adminConfigurationRows.filter(
      (row) =>
        row.key !== "configuredIsActive" &&
        row.key !== "configuredExposureLevel" &&
        row.key !== "configuredScanCadence"
    );
  }

  get hasAdminConfigurationSettingsSummaryRows() {
    return this.adminConfigurationSettingsSummaryRows.length > 0;
  }

  get adminConfigurationPlanningRows() {
    return this.adminConfigurationRows.filter(
      (row) => row.key === "configuredScanCadence"
    );
  }

  get hasAdminConfigurationPlanningRows() {
    return this.adminConfigurationPlanningRows.length > 0;
  }

  get adminConfigurationExposureDefinitions() {
    const presentationByKey = {
      TopIssues: {
        label: "Top issues",
        definition: "Stores the highest-value sanitised evidence."
      },
      Balanced: {
        label: "Core posture",
        definition: "Adds safe drill-down evidence."
      },
      Everything: {
        label: "Everything",
        definition: FULL_DETAIL_STORAGE_WARNING
      }
    };

    return getAdminConfigurationExposureDefinitionsHelper().map(
      (definition) => ({
        ...definition,
        ...(presentationByKey[definition.key] || {})
      })
    );
  }

  get scheduledScanHelpText() {
    return SCHEDULED_SCAN_HELP_TEXT;
  }

  get scheduledScanStorageWarning() {
    return SCHEDULED_SCAN_STORAGE_WARNING;
  }

  get scheduledScanFrequencyOptions() {
    return SCHEDULED_SCAN_FREQUENCY_OPTIONS;
  }

  get hasScheduledScanStatus() {
    return Boolean(this.scheduledScanStatus);
  }

  get scheduledScanStatusLabel() {
    if (this.isScheduledScanLoading) {
      return "Loading";
    }

    if (this.scheduledScanError) {
      return "Unavailable";
    }

    return formatSentenceCaseDisplay(
      this.scheduledScanStatus?.statusLabel,
      "Disabled"
    );
  }

  get scheduledScanStatusClass() {
    const classes = ["scheduled-scan-status"];

    if (this.isScheduledScanLoading) {
      classes.push("scheduled-scan-status-loading");
    } else if (this.scheduledScanError) {
      classes.push("scheduled-scan-status-error");
    } else if (this.scheduledScanStatus?.enabled === true) {
      classes.push("scheduled-scan-status-enabled");
    } else {
      classes.push("scheduled-scan-status-disabled");
    }

    return classes.join(" ");
  }

  get scheduledScanSummaryItems() {
    const status = this.scheduledScanStatus || {};

    return [
      {
        key: "state",
        label: "State",
        value: formatSentenceCaseDisplay(status.statusLabel, "Disabled")
      },
      {
        key: "frequency",
        label: "Frequency",
        value: formatSentenceCaseDisplay(status.frequencyPreset, "Weekly")
      },
      {
        key: "next-run",
        label: "Next run",
        value: status.nextRun
          ? this.formatDateTime(status.nextRun)
          : "Not scheduled"
      },
      {
        key: "last-run",
        label: "Last run",
        value: status.lastRun ? this.formatDateTime(status.lastRun) : "Not run"
      },
      {
        key: "last-outcome",
        label: "Last outcome",
        value: formatSentenceCaseDisplay(status.lastOutcome, "Not run")
      }
    ];
  }

  get showScheduledScanSummary() {
    return this.hasScheduledScanStatus && !this.scheduledScanError;
  }

  get canManageScheduledScans() {
    return (
      this.dashboard?.canManageSettings === true &&
      this.adminConfiguration?.canManageSettings === true &&
      this.scheduledScanStatus?.canManage === true
    );
  }

  get showScheduledScanNoPermission() {
    return (
      this.hasScheduledScanStatus &&
      !this.canManageScheduledScans &&
      !this.scheduledScanError
    );
  }

  get isScheduledScanSetupRequired() {
    return !this.isSetupRunAvailable;
  }

  get showScheduledScanSetupRequired() {
    return (
      this.hasScheduledScanStatus &&
      !this.scheduledScanError &&
      this.isScheduledScanSetupRequired
    );
  }

  get scheduledScanSetupRequiredMessage() {
    return "Complete Setup and verify the Tooling connection before enabling or updating a schedule. An existing schedule can still be disabled.";
  }

  get isScheduledScanActionDisabled() {
    return (
      this.isScheduledScanLoading ||
      this.isSavingScheduledScan ||
      !this.canManageScheduledScans ||
      this.isScheduledScanSetupRequired
    );
  }

  get isScheduledScanDisableDisabled() {
    return (
      this.isScheduledScanLoading ||
      this.isSavingScheduledScan ||
      !this.canManageScheduledScans ||
      this.scheduledScanStatus?.enabled !== true
    );
  }

  get scheduledScanSaveButtonLabel() {
    if (this.isSavingScheduledScan) {
      return "Saving";
    }

    return "Enable schedule";
  }

  get showScheduledScanWarning() {
    const warningMessage = this.scheduledScanStatus?.warningMessage;
    const normalisedWarning = String(warningMessage || "").toLowerCase();
    return (
      Boolean(warningMessage) &&
      !(
        normalisedWarning.includes("existing read-only scan path") &&
        normalisedWarning.includes("completed-scan retention cap")
      )
    );
  }

  get scheduledScanWarningMessage() {
    return this.scheduledScanStatus?.warningMessage || "";
  }

  get scanRecoveryHelpText() {
    return SCAN_RECOVERY_HELP_TEXT;
  }

  get hasScanRecoveryStatus() {
    return Boolean(this.scanRecoveryStatus);
  }

  get scanRecoveryStatusLabel() {
    if (this.isScanRecoveryLoading) {
      return "Loading";
    }

    if (this.scanRecoveryError) {
      return "Unavailable";
    }

    if (this.scanRecoveryStatus?.hasLocks !== true) {
      return "Nothing to recover";
    }

    return this.scanRecoveryStatus?.statusLabel || "Recovery required";
  }

  get scanRecoveryStatusClass() {
    const classes = ["scan-recovery-status"];

    if (this.isScanRecoveryLoading) {
      classes.push("scan-recovery-status-loading");
    } else if (this.scanRecoveryError) {
      classes.push("scan-recovery-status-error");
    } else if (this.scanRecoveryStatus?.hasLocks === true) {
      classes.push("scan-recovery-status-warning");
    } else {
      classes.push("scan-recovery-status-none");
    }

    return classes.join(" ");
  }

  get scanRecoveryRows() {
    return (this.scanRecoveryStatus?.locks || []).map((lock, index) => {
      const lockState = String(lock.lockStateLabel || "Unknown")
        .trim()
        .toLowerCase();
      const scanName = lock.scanName || `scan-lock-${index}`;
      const ageMinutes = Number(lock.ageMinutes);

      return {
        ...lock,
        key: scanName,
        stateClass: `scan-recovery-lock-state scan-recovery-lock-state-${lockState.replaceAll(" ", "-")}`,
        ageLabel: Number.isFinite(ageMinutes)
          ? `${this.formatValue(ageMinutes)} min`
          : "Not captured",
        startedAtDisplay: lock.startedAt
          ? this.formatDateTime(lock.startedAt)
          : "Not captured",
        createdAtDisplay: lock.createdAt
          ? this.formatDateTime(lock.createdAt)
          : "Not captured",
        showCloseAction:
          lock.recoverable === true &&
          lock.recoveryActionLabel === "Close stale scan",
        closeDisabled:
          this.isClosingScanLock ||
          !this.canManageScanRecovery ||
          lock.recoverable !== true
      };
    });
  }

  get showScanRecoverySummary() {
    return this.hasScanRecoveryStatus && !this.scanRecoveryError;
  }

  get showScanRecoveryNoLocks() {
    return (
      this.showScanRecoverySummary && this.scanRecoveryStatus?.hasLocks !== true
    );
  }

  get showScanRecoveryLocks() {
    return this.scanRecoveryRows.length > 0 && !this.scanRecoveryError;
  }

  get canManageScanRecovery() {
    return (
      this.canViewAdminConfiguration &&
      this.canManageSettings &&
      this.scanRecoveryStatus?.canManage === true
    );
  }

  get showScanRecoveryNoPermission() {
    return (
      this.showScanRecoveryLocks &&
      !this.canManageScanRecovery &&
      !this.scanRecoveryError
    );
  }

  get settingsEvidenceLevelOptions() {
    return SETTINGS_EVIDENCE_LEVEL_OPTIONS.map((option) => ({
      ...option,
      label: formatEvidenceDetailDisplay(option.value)
    }));
  }

  get showEverythingSettingsWarning() {
    return this.settingsDraft.defaultEvidenceLevel === "Everything";
  }

  get adminOrgClassification() {
    const classification = this.adminConfiguration?.orgClassification;
    return ["Production", "Sandbox", "DeveloperEdition"].includes(
      classification
    )
      ? classification
      : "Unknown";
  }

  get isProductionAdminConfiguration() {
    return this.adminOrgClassification === "Production";
  }

  get isDeveloperEditionAdminConfiguration() {
    return this.adminOrgClassification === "DeveloperEdition";
  }

  get isNonProductionAdminConfiguration() {
    return ["Sandbox", "DeveloperEdition"].includes(
      this.adminOrgClassification
    );
  }

  get isUnknownAdminConfiguration() {
    return this.adminOrgClassification === "Unknown";
  }

  get showProductionEverythingOverride() {
    return this.isProductionAdminConfiguration;
  }

  get showNonProductionEverythingNotice() {
    return this.isNonProductionAdminConfiguration;
  }

  get showUnknownEverythingCaution() {
    return this.isUnknownAdminConfiguration;
  }

  get isUnknownEverythingSelection() {
    return (
      this.isUnknownAdminConfiguration && this.showEverythingSettingsWarning
    );
  }

  get showProductionEverythingConfirmation() {
    return (
      this.showEverythingSettingsWarning && this.isProductionAdminConfiguration
    );
  }

  get showEffectiveDeveloperEditionEverythingWarning() {
    return (
      this.isDeveloperEditionAdminConfiguration &&
      this.adminConfiguration?.effectiveExposureLevel === "Everything"
    );
  }

  get showSettingsDeveloperEditionEverythingWarning() {
    return (
      this.isDeveloperEditionAdminConfiguration &&
      this.showEverythingSettingsWarning
    );
  }

  get hasSettingsDraftChanges() {
    const configuration = this.adminConfiguration || {};

    return (
      this.settingsDraft.defaultEvidenceLevel !==
        configuration.effectiveExposureLevel ||
      this.settingsDraft.intendedScanCadence !==
        configuration.effectiveScanCadence ||
      this.settingsDraft.retentionCompletedScans !==
        configuration.effectiveRetentionCompletedScans ||
      this.settingsDraft.maxRetentionCompletedScans !==
        configuration.effectiveMaxRetentionCompletedScans ||
      this.settingsDraft.preserveMonthlyBaseline !==
        configuration.effectivePreserveMonthlyBaseline ||
      this.settingsDraft.allowEverythingInProduction !==
        configuration.effectiveAllowEverythingInProduction
    );
  }

  get showUseInstalledDefaults() {
    return (
      this.canManageSettings &&
      this.adminConfiguration?.runtimeOverrideFound === true &&
      this.adminConfiguration?.configuredIsActive === true
    );
  }

  get showReapplySavedSettings() {
    return (
      this.canManageSettings &&
      this.hasDormantOrganisationSettings &&
      !this.hasUnsafeConfiguredSettings
    );
  }

  get isUseInstalledDefaultsDisabled() {
    return this.isSavingSettings;
  }

  get isReapplySavedSettingsDisabled() {
    return this.isSavingSettings || this.hasUnsafeConfiguredSettings;
  }

  get isSettingsSaveDisabled() {
    return (
      this.isSavingSettings ||
      !this.hasSettingsDraftChanges ||
      this.isUnknownEverythingSelection ||
      this.hasUnsafeSettingsConfiguration ||
      this.needsSettingsReview
    );
  }

  get hasUnsafeSettingsConfiguration() {
    return this.isUnsafeSettingsValues(this.settingsDraft);
  }

  get hasUnsafeConfiguredSettings() {
    return this.isUnsafeSettingsValues(this.buildConfiguredSettingsValues());
  }

  isUnsafeSettingsValues(settingsValues = {}) {
    const retention = settingsValues.retentionCompletedScans;
    const maximum = settingsValues.maxRetentionCompletedScans;
    const hasValidRetention =
      Number.isInteger(retention) &&
      retention >= MIN_SETTINGS_RETENTION_COMPLETED_SCANS &&
      retention <= MAX_SETTINGS_RETENTION_COMPLETED_SCANS;
    const hasValidMaximum =
      Number.isInteger(maximum) &&
      maximum >= MIN_SETTINGS_RETENTION_COMPLETED_SCANS &&
      maximum <= MAX_SETTINGS_RETENTION_COMPLETED_SCANS;
    const supportedEvidenceLevels = new Set(
      SETTINGS_EVIDENCE_LEVEL_OPTIONS.map(({ value }) => value)
    );

    return (
      !supportedEvidenceLevels.has(settingsValues.defaultEvidenceLevel) ||
      !SUPPORTED_SETTINGS_SCAN_CADENCES.has(
        settingsValues.intendedScanCadence
      ) ||
      !hasValidRetention ||
      !hasValidMaximum ||
      retention > maximum ||
      typeof settingsValues.preserveMonthlyBaseline !== "boolean" ||
      typeof settingsValues.allowEverythingInProduction !== "boolean"
    );
  }

  buildConfiguredSettingsValues() {
    const configuration = this.adminConfiguration || {};
    return {
      defaultEvidenceLevel: configuration.configuredExposureLevel,
      intendedScanCadence: configuration.configuredScanCadence,
      retentionCompletedScans: configuration.configuredRetentionCompletedScans,
      maxRetentionCompletedScans:
        configuration.configuredMaxRetentionCompletedScans,
      preserveMonthlyBaseline: configuration.configuredPreserveMonthlyBaseline,
      allowEverythingInProduction:
        configuration.configuredAllowEverythingInProduction
    };
  }

  get detailsByFindingKey() {
    return buildFindingDetailsByKeyHelper({
      details: this.dashboard?.details || [],
      normaliseDetail: (detail) => this.normaliseDetail(detail)
    });
  }

  normaliseDetailRows(detailRows) {
    return buildNormalisedFindingDetailRowsHelper({
      detailRows,
      normaliseDetail: (detail) => this.normaliseDetail(detail)
    });
  }

  normaliseDetail(detail) {
    return buildNormalisedFindingDetailHelper({
      detail,
      formatDateTime: (value) => this.formatDateTime(value),
      getMeaningfulMetricDetailValue: (value) =>
        this.getMeaningfulMetricDetailValue(value),
      getSourceObjectLabel: (value) => this.getSourceObjectLabel(value),
      isPermissionRiskDetail: (candidate) =>
        this.isPermissionRiskDetail(candidate),
      permissionRiskAssignmentDisplay:
        this.getPermissionRiskFindingAssignmentDisplay(detail),
      permissionRiskFindingPrincipalContext:
        this.getPermissionRiskFindingPrincipalContext(detail),
      permissionRiskPermissionDisplay:
        this.getPermissionRiskFindingPermissionDisplay(detail),
      permissionRiskSourceDisplay:
        this.getPermissionRiskFindingSourceDisplay(detail),
      permissionRiskSourceTypeDisplay:
        this.getPermissionRiskFindingSourceTypeDisplay(detail)
    });
  }

  get findings() {
    const rawFindings = Array.isArray(this.dashboard?.findings)
      ? this.dashboard.findings
      : [];
    const byId = new Map(rawFindings.map((row) => [row.findingId, row]));
    Object.values(this.findingListPagesByKey).forEach((page) => {
      (page.rows || []).forEach((row) => byId.set(row.findingId, row));
    });
    return this.mapFindingRows([...byId.values()]);
  }

  get dashboardPreviewFindings() {
    return this.mapFindingRows(this.dashboardFindingPreviewRows);
  }

  mapFindingRows(rawFindings) {
    return buildDashboardFindingsHelper({
      defaultFindingReviewStatus: DEFAULT_FINDING_REVIEW_STATUS,
      detailsByFindingKey: this.detailsByFindingKey,
      findRelatedAssetName: (finding, details) =>
        this.findRelatedAssetName(finding, details),
      findings: rawFindings,
      formatDate: (value) => this.formatDate(value),
      formatDateTime: (value) => this.formatDateTime(value),
      formatOptionalValue: (value) => this.formatOptionalValue(value),
      getBadgeClass: (severity) => this.getBadgeClass(severity),
      getSourceObjectLabel: (value) => this.getSourceObjectLabel(value),
      normaliseDetailRows: (detailRows) => this.normaliseDetailRows(detailRows)
    }).map((finding, index) => {
      const storedSeverity =
        rawFindings[index]?.storedSeverity ||
        rawFindings[index]?.severity ||
        finding.severity;

      return {
        ...finding,
        canonicalDomain: rawFindings[index]?.canonicalDomain,
        severity: storedSeverity,
        severityClass: this.getBadgeClass(storedSeverity),
        storedSeverity
      };
    });
  }

  buildFindingEvidenceRow(finding) {
    const checkOutcome = this.normaliseCheckOutcome(finding.checkOutcome);
    const coverageType = this.normaliseCoverageType(finding.coverageType);
    const domain = this.getFindingDomainConfig(finding);
    const scannerFamily = this.getFindingSourceConfig(finding);
    const driftBadge = this.getFindingDriftBadgeLabel(finding);
    const showEvidenceState = this.shouldShowFindingEvidenceState(checkOutcome);

    return {
      ...finding,
      domainLabel: domain.label,
      sourceKey: scannerFamily.key,
      sourceLabel: scannerFamily.label,
      rowDataId: `finding-row-${finding.id}`,
      subjectDisplay: this.getFindingSubjectDisplay(finding),
      checkOutcome,
      checkOutcomeClass: this.getCheckOutcomeClass(checkOutcome),
      coverageType,
      coverageTypeClass: this.getCoverageTypeClass(coverageType),
      sbsExtendedDisplay: FINDING_SBS_EXTENDED_DISPLAY,
      sourceRecordDisplay: finding.sourceRecordName || "Source not captured",
      driftBadge,
      driftBadgeClass: `finding-drift-badge finding-drift-badge-${this.normaliseCssToken(
        driftBadge
      )}`,
      evidenceState: checkOutcome,
      evidenceStateClass: this.getFindingEvidenceStateClass(checkOutcome),
      showDriftBadge: this.shouldShowFindingDriftBadge(driftBadge),
      showEvidenceState,
      actionLabel: FINDING_DEFAULT_ACTION_LABEL
    };
  }

  buildFindingPresentationItems(rows, severityKey, displayLabel) {
    const standaloneRows = [];
    const groupedRowsByKey = new Map();
    const licenceGroups = [];
    const groupedItemByKey = new Map();

    rows.forEach((row) => {
      const groupConfig = this.getLicenceFindingGroupConfig(row);

      if (!groupConfig) {
        standaloneRows.push(row);
        return;
      }

      const existingRows = groupedRowsByKey.get(groupConfig.key) || [];
      existingRows.push(row);
      groupedRowsByKey.set(groupConfig.key, existingRows);

      if (!groupedItemByKey.has(groupConfig.key)) {
        const item = {
          key: `finding-licence-group-${groupConfig.key}`,
          dataId: `finding-licence-group-${groupConfig.key}`,
          isGroup: true,
          label: groupConfig.label,
          rows: existingRows,
          summaryLabel: ""
        };

        groupedItemByKey.set(groupConfig.key, item);
        licenceGroups.push(item);
      }
    });

    Object.values(LICENCE_FINDING_GROUP_CONFIG).forEach((config) => {
      const key = config.key;
      const listKey = `${severityKey}:${key}`;
      const page = this.findingListPagesByKey[listKey];
      if (
        !groupedItemByKey.has(key) &&
        (page?.loading || page?.error || page?.totalCount > 0)
      ) {
        const item = {
          key: `finding-licence-group-${key}`,
          dataId: `finding-licence-group-${key}`,
          isGroup: true,
          label: config.label
        };
        groupedItemByKey.set(key, item);
        licenceGroups.push(item);
      }
    });

    groupedItemByKey.forEach((item, key) => {
      const groupRows = groupedRowsByKey.get(key) || [];
      const list = this.buildFindingListState(
        `${severityKey}:${key}`,
        groupRows,
        item.label
      );
      item.rows = list.rows;
      item.list = list;
      item.summaryLabel = item.label;
    });

    const generalList = this.buildFindingListState(
      `${severityKey}:general`,
      standaloneRows,
      `${displayLabel} findings`
    );

    return {
      licenceGroups,
      generalList,
      standaloneRows: generalList.rows
    };
  }

  buildFindingListState(key, rows, label) {
    const page = this.findingListPagesByKey[key];
    const listRows = page?.initialized
      ? this.mapFindingRows(page.rows).map((row) =>
          this.buildFindingEvidenceRow(row)
        )
      : rows;
    const visibleRows = listRows.slice(0, this.getFindingVisibleLimit(key));
    const totalKnown =
      page?.initialized || (!this.findingHasMore && !this.findingPageError);
    const totalCount = page?.initialized ? page.totalCount : listRows.length;
    const mayHaveMore = page?.initialized ? page.hasMore : this.findingHasMore;
    return {
      key,
      moreAriaLabel: `Show more ${label}`,
      lessAriaLabel: `Show less ${label}`,
      rows: visibleRows,
      loadedCount: listRows.length,
      shownCount: visibleRows.length,
      showFooter: visibleRows.length > 0,
      showMore:
        visibleRows.length > 0 &&
        (listRows.length > visibleRows.length || mayHaveMore),
      showLess: visibleRows.length > FINDING_SEVERITY_INITIAL_VISIBLE_LIMIT,
      countLabel: totalKnown
        ? `${this.formatValue(visibleRows.length)} / ${this.formatValue(totalCount)} shown`
        : `${this.formatValue(visibleRows.length)} shown`,
      status: this.findingListStatusByKey[key] || "",
      loading:
        page?.loading === true ||
        (this.findingPageLoading &&
          this.isFindingDisclosureSectionOpen(key.split(":")[0])),
      error: page?.error === true,
      retryAriaLabel: `Retry loading ${label}`
    };
  }

  getLicenceFindingGroupConfig(row) {
    const familyKey = this.normaliseScannerFamilyKey(row?.scannerFamilyKey);
    return LICENCE_FINDING_GROUP_CONFIG[familyKey];
  }

  buildCheckStatusRow(row, index) {
    const familyKey = this.normaliseScannerFamilyKey(row?.familyKey);
    const checkOutcome = this.normaliseCheckOutcome(row?.checkOutcome);
    const coverageType = this.normaliseCoverageType(row?.coverageType);
    const source = this.getCheckStatusSourceConfig(familyKey);

    return {
      key: `check-status-${familyKey || "unknown"}-${index}`,
      dataId: `check-status-row-${familyKey || "unknown"}-${index}`,
      familyLabel: this.getScannerFamilyLabel(familyKey),
      familyKey,
      sourceKey: source.key,
      sourceLabel: source.label,
      checkOutcome,
      checkOutcomeClass: this.getCheckOutcomeClass(checkOutcome),
      coverageType,
      coverageTypeClass: this.getCoverageTypeClass(coverageType)
    };
  }

  normaliseCheckOutcome(value) {
    const text = String(value || "").trim();
    return CHECK_OUTCOME_LABELS.includes(text) ? text : "Unknown/Error";
  }

  normaliseAssessmentResult(value) {
    const text = String(value || "").trim();

    if (text === "Risk evidence") {
      return "Risk evidence surfaced";
    }

    if (text === "No risk evidence surfaced") {
      return "No risk evidence surfaced";
    }

    if (text === "Not assessed") {
      return "Not assessed";
    }

    return "Unknown \u2014 check could not complete";
  }

  normaliseCoverageType(value) {
    const text = String(value || "").trim();
    return COVERAGE_TYPE_LABELS.includes(text) ? text : "Not Covered";
  }

  getCheckOutcomeClass(checkOutcome) {
    return `check-outcome check-outcome-${this.normaliseCssToken(
      checkOutcome
    )}`;
  }

  getFindingEvidenceStateClass(checkOutcome) {
    return `finding-evidence-state finding-evidence-state-${this.normaliseCssToken(
      checkOutcome
    )}`;
  }

  getCoverageTypeClass(coverageType) {
    return `coverage-type coverage-type-${this.normaliseCssToken(
      coverageType
    )}`;
  }

  normaliseCssToken(value) {
    return String(value || "unknown")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "");
  }

  getFilteredSeverityCount(severity) {
    if (this.findingPageError) return null;
    const counts =
      this.findingPageCounts || this.dashboard?.findingSeverityCounts;
    const key = String(severity || "").toLowerCase();
    if (this.hasFindingFilters && !this.findingPageCounts) return null;
    if (this.findingSeverityFilter !== FINDING_SEVERITY_FILTER_ALL) {
      const selectedKey = this.findingSeverityFilter.toLowerCase();
      if (
        key !== selectedKey &&
        !(key === "moderate" && ["medium", "low", "info"].includes(selectedKey))
      ) {
        return 0;
      }
      return counts ? Number(counts[selectedKey] || 0) : null;
    }
    if (key === "moderate" && counts) {
      return (
        this.getMediumSeverityCount(counts) +
        Number(counts.low || 0) +
        Number(counts.info || 0)
      );
    }
    if (counts && Number.isFinite(Number(counts[key]))) {
      return Number(counts[key]);
    }
    return this.filteredFindings.filter(
      (finding) =>
        this.getFindingSeverityConfig(finding.severity).value === severity
    ).length;
  }

  getMediumSeverityCount(counts) {
    return Number(counts?.moderate || counts?.medium || 0);
  }

  getFindingSeverityConfig(severity) {
    const presentationKey = this.normaliseSeverity(severity);

    if (["medium", "moderate", "low", "info"].includes(presentationKey)) {
      return FINDING_SEVERITY_CONFIG_BY_VALUE.get("Moderate");
    }

    return (
      FINDING_SEVERITY_CONFIG_BY_VALUE.get(severity) ||
      FINDING_SEVERITY_CONFIG_BY_VALUE.get("Moderate")
    );
  }

  getFindingPresentationSeverity(severity) {
    const severityKey = this.normaliseSeverity(severity);

    if (severityKey === "critical") return "Critical";
    if (severityKey === "high") return "High";
    if (severityKey === "medium") return "Medium";
    if (severityKey === "moderate") return "Moderate";
    if (severityKey === "low") return "Low";
    if (severityKey === "info") return "Info";
    return String(severity || "");
  }

  getLowerSeverityGroupLabel() {
    if (["Medium", "Low", "Info"].includes(this.findingSeverityFilter)) {
      return this.getFindingPresentationSeverity(this.findingSeverityFilter);
    }

    const counts =
      this.findingPageCounts || this.dashboard?.findingSeverityCounts;
    return Number(counts?.low || 0) + Number(counts?.info || 0) > 0
      ? "Medium and lower"
      : "Medium";
  }

  getFindingDomainConfig(finding) {
    const canonicalDomain = String(finding?.canonicalDomain || "").trim();
    return (
      FINDING_DOMAIN_CONFIG_BY_VALUE.get(canonicalDomain) ||
      FINDING_DOMAIN_UNCLASSIFIED_CONFIG
    );
  }

  getFindingSourceConfig(finding) {
    return this.getCheckStatusSourceConfig(finding?.scannerFamilyKey);
  }

  getCheckStatusSourceConfig(familyKey) {
    const normalisedFamilyKey =
      this.normaliseScannerFamilyKey(familyKey) ||
      FINDING_SCANNER_FAMILY_NOT_CAPTURED;

    return {
      key: normalisedFamilyKey,
      label:
        normalisedFamilyKey === FINDING_SCANNER_FAMILY_NOT_CAPTURED
          ? "Not captured"
          : this.getScannerFamilyLabel(normalisedFamilyKey)
    };
  }

  findingMatchesActiveFilters(finding) {
    const domain = this.getFindingDomainConfig(finding);
    const scannerFamily = this.getFindingSourceConfig(finding);

    const domainMatches =
      this.findingDomainFilter === FINDING_DOMAIN_FILTER_ALL_VALUE ||
      domain.value === this.findingDomainFilter;
    const scannerFamilyMatches =
      this.findingSourceFilter === FINDING_SOURCE_FILTER_ALL_VALUE ||
      scannerFamily.key === this.findingSourceFilter;

    const storedSeverity = this.normaliseMetricKey(finding.storedSeverity);
    const selectedSeverity = this.normaliseMetricKey(
      this.findingSeverityFilter
    );
    const severityMatches =
      this.findingSeverityFilter === FINDING_SEVERITY_FILTER_ALL ||
      storedSeverity === selectedSeverity ||
      (selectedSeverity === "medium" && storedSeverity === "moderate");

    return severityMatches && domainMatches && scannerFamilyMatches;
  }

  isFindingHealthCheckSource(finding) {
    return (
      this.isHealthCheckSourceKey(finding?.scannerFamilyKey) ||
      this.normaliseMetricKey(finding?.sourceObjectApiName) ===
        "securityhealthcheck" ||
      this.normaliseMetricKey(finding?.category) === "healthcheck"
    );
  }

  isHealthCheckSourceKey(value) {
    return FINDING_SOURCE_HEALTH_CHECK_KEYS.has(
      this.normaliseScannerFamilyKey(value)
    );
  }

  isEvidenceGapRow(row) {
    return FINDING_EVIDENCE_GAP_STATES.has(row?.evidenceState);
  }

  checkStatusRowMatchesActiveSourceFilter(row) {
    return (
      this.findingSourceFilter === FINDING_SOURCE_FILTER_ALL_VALUE ||
      row?.familyKey === this.findingSourceFilter ||
      row?.sourceKey === this.findingSourceFilter
    );
  }

  shouldShowFindingEvidenceState(checkOutcome) {
    return FINDING_NON_RISK_CHECK_OUTCOMES.has(checkOutcome);
  }

  shouldShowFindingDriftBadge(driftBadge) {
    return (
      this.hasReadyComparison &&
      driftBadge !== FINDING_DRIFT_DEFAULT_LABEL &&
      driftBadge !== FINDING_DRIFT_UNKNOWN_LABEL
    );
  }

  getFindingVisibleLimit(severityKey) {
    const configuredLimit = Number(
      this.findingVisibleLimitsBySeverity[severityKey]
    );

    return Number.isFinite(configuredLimit) &&
      configuredLimit >= 0 &&
      Object.prototype.hasOwnProperty.call(
        this.findingVisibleLimitsBySeverity,
        severityKey
      )
      ? configuredLimit
      : FINDING_SEVERITY_INITIAL_VISIBLE_LIMIT;
  }

  isFindingDisclosureSectionOpen(sectionKey) {
    return this.findingOpenDisclosureSections.includes(sectionKey);
  }

  resetFindingPresentationState() {
    this.findingVisibleLimitsBySeverity = {};
    this.findingListStatusByKey = {};
    this.findingOpenDisclosureSections = [
      ...FINDING_DEFAULT_OPEN_DISCLOSURE_SECTIONS
    ];
  }

  setFindingDisclosureStateForSeverity(severity) {
    const severityKey = this.normaliseSeverity(severity);

    if (!severityKey || severityKey === FINDING_SEVERITY_FILTER_ALL) {
      this.findingOpenDisclosureSections = [];
      return;
    }

    this.findingOpenDisclosureSections = [
      ["critical", "high"].includes(severityKey) ? severityKey : "moderate"
    ];
  }

  get isFindingSinceLastScanOpen() {
    return this.isFindingDisclosureSectionOpen(
      FINDING_DISCLOSURE_SINCE_LAST_SCAN
    );
  }

  get isFindingEvidenceGapsOpen() {
    return this.isFindingDisclosureSectionOpen(
      FINDING_DISCLOSURE_EVIDENCE_GAPS
    );
  }

  resetFindingVisibleLimits() {
    this.findingVisibleLimitsBySeverity = {};
    this.findingListStatusByKey = {};
  }

  buildFindingHealthCheckValueItem({ key, label, metric }) {
    const numericValue = metric
      ? this.getMetricNumericValue(metric)
      : undefined;
    const value =
      numericValue !== undefined && numericValue >= 0
        ? this.formatValue(numericValue)
        : FINDING_HEALTH_CHECK_METRIC_FALLBACK_LABEL;

    return {
      key,
      label,
      value,
      dataId: `findings-health-check-${key}`
    };
  }

  normaliseSecurityInventoryText(value) {
    return String(value || "Security inventory")
      .replace(/\bAsset Changes\b/gi, "Security inventory changes")
      .replace(/\bNew Assets\b/gi, "New security inventory")
      .replace(/\bRemoved Assets\b/gi, "No longer observed security inventory")
      .replace(/\bChanged Assets\b/gi, "Changed security inventory")
      .replace(/\bAsset deltas\b/gi, "Security inventory deltas")
      .replace(/\basset snapshots\b/gi, "security inventory snapshots")
      .replace(/\basset snapshot\b/gi, "security inventory snapshot")
      .replace(/\bassets\b/gi, "security inventory")
      .replace(/\basset\b/gi, "security inventory");
  }

  normaliseComparisonTruncationNotes(notes = []) {
    return notes.map((note) => this.normaliseSecurityInventoryText(note));
  }

  getSecurityInventoryChangeLabel(status) {
    const normalisedStatus = this.normaliseMetricKey(status);

    if (normalisedStatus === "new") {
      return "New security inventory";
    }

    if (normalisedStatus === "removed") {
      return "No longer observed security inventory";
    }

    if (normalisedStatus === "changed") {
      return "Changed security inventory";
    }

    return this.normaliseSecurityInventoryText(status || "Security inventory");
  }

  decorateComparisonStats({
    findingTargetId,
    hasFindingHighlights,
    hasMetricHighlights,
    hasSecurityInventoryHighlights,
    metricTargetId,
    prefix,
    securityInventoryTargetId,
    stats
  }) {
    return (stats || []).map((stat) => {
      const targetId = this.getComparisonStatTargetId({
        findingTargetId,
        hasFindingHighlights,
        hasMetricHighlights,
        hasSecurityInventoryHighlights,
        metricTargetId,
        securityInventoryTargetId,
        statKey: stat.key
      });
      const isClickable = Boolean(targetId);
      const label = this.normaliseSecurityInventoryText(stat.label);

      return {
        ...stat,
        actionLabel: isClickable ? `Open ${label} details` : "",
        cssClass: this.getComparisonStatClass(stat.cssClass, isClickable),
        dataId: `${prefix}-stat-${this.normaliseCssToken(stat.key)}`,
        isClickable,
        label,
        targetId
      };
    });
  }

  getComparisonStatTargetId({
    findingTargetId,
    hasFindingHighlights,
    hasMetricHighlights,
    hasSecurityInventoryHighlights,
    metricTargetId,
    securityInventoryTargetId,
    statKey
  }) {
    if (statKey === "metric-deltas" && hasMetricHighlights) {
      return metricTargetId;
    }

    if (
      COMPARISON_FINDING_STAT_KEYS.includes(statKey) &&
      hasFindingHighlights
    ) {
      return findingTargetId;
    }

    if (
      COMPARISON_SECURITY_INVENTORY_STAT_KEYS.includes(statKey) &&
      hasSecurityInventoryHighlights
    ) {
      return securityInventoryTargetId;
    }

    return "";
  }

  getComparisonStatClass(baseClass, isClickable) {
    return isClickable ? `${baseClass} comparison-stat-action` : baseClass;
  }

  decorateComparisonMetricHighlights({ highlights, limit, prefix, result }) {
    const deltas = this.getComparableMetricDeltas(result, limit);

    return (highlights || []).map((highlight, index) => {
      const delta = deltas[index] || {};
      const metricKey = delta.metricKey || highlight.metricKey;
      const isClickable =
        Boolean(result?.currentScanId) &&
        result.currentScanId === this.dashboard?.latestScan?.scanId &&
        this.canOpenComparisonMetricDelta(metricKey);
      const label = highlight.label || "Metric";

      return {
        ...highlight,
        actionLabel: isClickable ? `Open metric details for ${label}` : "",
        cardClass: this.getComparisonHighlightCardClass(isClickable),
        dataId: `${prefix}-metric-delta-${this.normaliseCssToken(highlight.id || metricKey || index)}`,
        isClickable,
        metricKey
      };
    });
  }

  getComparableMetricDeltas(result, limit) {
    if (!isComparisonReadyHelper(result)) {
      return [];
    }

    return (result?.metricDeltas || [])
      .filter((delta) => delta?.direction && delta.direction !== "Unchanged")
      .slice(0, limit);
  }

  canOpenComparisonMetricDelta(metricKey) {
    return Boolean(this.findMetricByKey(metricKey));
  }

  decorateComparisonFindingHighlights({ highlights, prefix }) {
    return (highlights || []).map((highlight, index) => {
      const findingId = this.getComparisonFindingTargetId(highlight.id);
      const isClickable = Boolean(findingId);
      const title = highlight.title || "Security finding";

      return {
        ...highlight,
        actionLabel: isClickable ? `Open finding details for ${title}` : "",
        cardClass: this.getComparisonHighlightCardClass(isClickable),
        dataId: `${prefix}-finding-change-${this.normaliseCssToken(highlight.id || index)}`,
        findingId,
        isClickable
      };
    });
  }

  getComparisonFindingTargetId(findingId) {
    if (!findingId) {
      return "";
    }

    return this.dashboardPreviewFindings.some(
      (finding) => finding.id === findingId
    )
      ? findingId
      : "";
  }

  getComparisonHighlightCardClass(isClickable) {
    return isClickable
      ? "comparison-highlight-card comparison-highlight-card-action"
      : "comparison-highlight-card";
  }

  get findingComparisonStatusById() {
    const statusById = new Map();

    if (!this.hasReadyComparison) {
      return statusById;
    }

    (this.comparisonResult?.findingDeltas || []).forEach((delta) => {
      const status = delta?.status;

      if (!status) {
        return;
      }

      [delta.currentFindingId, delta.baselineFindingId]
        .filter(Boolean)
        .forEach((id) => statusById.set(id, status));

      if (delta.title) {
        statusById.set(this.normaliseMetricKey(delta.title), status);
      }
    });

    return statusById;
  }

  getFindingDriftBadgeLabel(finding) {
    if (!this.hasReadyComparison) {
      return FINDING_DRIFT_UNKNOWN_LABEL;
    }

    const status =
      this.findingComparisonStatusById.get(finding?.id) ||
      this.findingComparisonStatusById.get(
        this.normaliseMetricKey(finding?.title)
      );

    if (!status) {
      return FINDING_DRIFT_DEFAULT_LABEL;
    }

    return (
      FINDING_COMPARISON_STATUSES_BY_TITLE.get(
        this.normaliseMetricKey(status)
      ) || FINDING_DRIFT_CHANGED_LABEL
    );
  }

  getRawFindingByIdMap() {
    const rawFindings = this.dashboardFindingPreviewRows;
    const rawFindingById = new Map();

    rawFindings.forEach((finding, index) => {
      rawFindingById.set(
        finding?.findingId || `${finding?.title}-${index}`,
        finding || {}
      );
    });

    return rawFindingById;
  }

  getOverviewPermissionRiskGroupConfig(finding) {
    const findingKey = String(finding?.findingKey || "")
      .trim()
      .toLowerCase();
    const sourceObjectKey = this.normaliseMetricKey(
      finding?.sourceObjectApiName
    );
    const groupConfig = OVERVIEW_PERMISSION_RISK_GROUP_CONFIG[sourceObjectKey];

    if (!groupConfig) {
      return undefined;
    }

    let eligibleGroupConfig;

    if (sourceObjectKey === "permissionset") {
      eligibleGroupConfig =
        this.normaliseScannerFamilyKey(finding?.scannerFamilyKey) ===
          "permission_risk" &&
        findingKey.startsWith(OVERVIEW_PERMISSION_RISK_DEFINITION_KEY_PREFIX)
          ? groupConfig
          : undefined;
    } else {
      eligibleGroupConfig = findingKey.startsWith(
        OVERVIEW_PERMISSION_RISK_GRANT_KEY_PREFIX
      )
        ? groupConfig
        : undefined;
    }

    return eligibleGroupConfig
      ? {
          ...eligibleGroupConfig,
          key: `${eligibleGroupConfig.key}-${this.normaliseSeverity(
            finding?.severity
          )}`
        }
      : undefined;
  }

  preferOverviewAssignmentBackedFindings(findings) {
    const ordered = [];
    const bySeverity = new Map();

    findings.forEach((finding) => {
      const severityKey = this.normaliseSeverity(finding?.severity);
      if (!bySeverity.has(severityKey)) {
        bySeverity.set(severityKey, []);
        ordered.push(severityKey);
      }
      bySeverity.get(severityKey).push(finding);
    });

    return ordered.flatMap((severityKey) => {
      const severityFindings = bySeverity.get(severityKey) || [];
      const classifiedSlots = [];
      const classifiedFindings = [];

      severityFindings.forEach((finding, index) => {
        const groupConfig = this.getOverviewPermissionRiskGroupConfig(finding);
        if (!groupConfig) {
          return;
        }
        classifiedSlots.push(index);
        classifiedFindings.push({
          finding,
          preference: groupConfig.preference,
          originalIndex: index
        });
      });

      classifiedFindings.sort((left, right) => {
        if (left.preference === right.preference) {
          return left.originalIndex - right.originalIndex;
        }
        return left.preference === "assignment" ? -1 : 1;
      });

      const ranked = [...severityFindings];
      classifiedSlots.forEach((slot, index) => {
        ranked[slot] = classifiedFindings[index].finding;
      });
      return ranked;
    });
  }

  getOverviewTopFindingChildLabel(finding) {
    const subject = this.getFindingSubjectDisplay(finding);
    const source = this.getFindingSourceRecordDisplay(finding);
    const values = [source, subject].filter(
      (value, index, candidates) =>
        this.hasMeaningfulFindingDisplayValue(value) &&
        candidates.indexOf(value) === index
    );

    return values.length > 0 ? values.join(" — ") : finding.title;
  }

  isOverviewTopFindingSeverity(severity) {
    return this.getOverviewTopFindingSeverityRank(severity) > 0;
  }

  isOverviewPriorityFindingEligible(finding) {
    if (!this.isOverviewTopFindingSeverity(finding?.severity)) {
      return false;
    }

    const familyKey = this.normaliseScannerFamilyKey(finding?.scannerFamilyKey);

    return (
      !OVERVIEW_EXCLUDED_OPERATIONAL_FINDING_FAMILIES.has(familyKey) &&
      !this.isOverviewExcludedEntitlementFinding(finding?.findingKey)
    );
  }

  isOverviewExcludedEntitlementFinding(findingKey) {
    const key = String(findingKey || "")
      .trim()
      .toLowerCase();
    const keyParts = key.split(":");
    const statusToken = keyParts[keyParts.length - 1];

    return (
      OVERVIEW_EXCLUDED_ENTITLEMENT_FINDING_KEYS.has(key) ||
      (keyParts[0] === "entitlement.summary" &&
        OVERVIEW_EXCLUDED_ENTITLEMENT_FINDING_STATUS_TOKENS.has(statusToken))
    );
  }

  getOverviewTopFindingSeverityRank(severity) {
    return (
      OVERVIEW_TOP_FINDING_SEVERITY_RANK[
        String(severity || "")
          .trim()
          .toLowerCase()
      ] || 0
    );
  }

  getFindingObservedSortValue(value) {
    const parsed = Date.parse(value || "");

    return Number.isNaN(parsed) ? 0 : parsed;
  }

  getFindingSubjectDisplay(finding) {
    const subjectDisplay = this.cleanFindingSubjectDisplay(
      finding?.subjectUsernameDisplay
    );
    const titleKey = this.normaliseMetricKey(finding?.title);

    if (
      subjectDisplay &&
      this.normaliseMetricKey(subjectDisplay) !== titleKey
    ) {
      return subjectDisplay;
    }

    const sourceRecordDisplay = this.cleanFindingSubjectDisplay(
      finding?.sourceRecordName
    );

    if (
      this.canUseFindingSourceAsSubject(finding) &&
      sourceRecordDisplay &&
      this.normaliseMetricKey(sourceRecordDisplay) !== titleKey
    ) {
      return sourceRecordDisplay;
    }

    return "Not identified";
  }

  getFindingSourceRecordDisplay(finding) {
    const sourceRecordDisplay = this.cleanFindingSubjectDisplay(
      finding?.sourceRecordName
    );
    const titleKey = this.normaliseMetricKey(finding?.title);

    if (
      sourceRecordDisplay &&
      this.normaliseMetricKey(sourceRecordDisplay) !== titleKey
    ) {
      return sourceRecordDisplay;
    }

    const sourceObjectDisplay = this.cleanFindingSubjectDisplay(
      finding?.sourceObjectLabel
    );

    if (
      sourceObjectDisplay &&
      this.normaliseMetricKey(sourceObjectDisplay) !== titleKey
    ) {
      return sourceObjectDisplay;
    }

    return "";
  }

  hasMeaningfulFindingDisplayValue(value) {
    const displayKey = this.normaliseMetricKey(value);

    return Boolean(
      displayKey &&
      ![
        "notreviewed",
        "notset",
        "notcaptured",
        "sourcenotcaptured",
        "notidentified"
      ].includes(displayKey)
    );
  }

  cleanFindingSubjectDisplay(value) {
    const display = String(value || "").trim();
    const displayKey = this.normaliseMetricKey(display);

    if (
      !display ||
      ["nolinkeduser", "notcaptured", "sourcenotcaptured"].includes(displayKey)
    ) {
      return "";
    }

    return display;
  }

  canUseFindingSourceAsSubject(finding) {
    const sourceKey = this.normaliseMetricKey(finding?.sourceObjectLabel);

    if (
      ["permissionset", "profile", "user", "userrole"].some((keyword) =>
        sourceKey.includes(keyword)
      )
    ) {
      return false;
    }

    const searchable = [
      finding?.category,
      finding?.sourceObjectLabel,
      finding?.sourceRecordName
    ]
      .map((value) => this.normaliseMetricKey(value))
      .join(" ");

    return [
      "oauth",
      "connectedapp",
      "credential",
      "endpoint",
      "certificate",
      "licence",
      "license",
      "asset",
      "site",
      "experience",
      "network"
    ].some((keyword) => searchable.includes(keyword));
  }

  inferHealthCheckStatus() {
    if (this.hasCurrentHealthCheckScore) {
      return null;
    }

    const availabilityFinding = this.dashboardPreviewFindings.find((finding) =>
      this.isHealthCheckAvailabilityFinding(finding)
    );

    if (!availabilityFinding) {
      return null;
    }

    const classification = this.classifyHealthCheckStatusFromText(
      availabilityFinding.evidence,
      availabilityFinding.recommendation,
      availabilityFinding.title
    );

    return {
      classification,
      stateLabel:
        classification === HEALTH_CHECK_CLASSIFICATION_UNKNOWN
          ? "Unknown"
          : "Unavailable",
      detailLabel: this.getFallbackHealthCheckDetailLabel(classification),
      message:
        availabilityFinding.recommendation ||
        availabilityFinding.evidence ||
        "Health Check availability requires review.",
      warnBeforeScan:
        classification !== HEALTH_CHECK_CLASSIFICATION_AVAILABLE &&
        classification !== HEALTH_CHECK_CLASSIFICATION_UNKNOWN
    };
  }

  get assets() {
    return this.buildDisplayAssets(this.dashboard?.assets);
  }

  buildDisplayAssets(rows) {
    return buildDashboardAssetsHelper({
      assets: rows,
      formatOptionalValue: (value) => this.formatOptionalValue(value),
      formatValue: (value) => this.formatValue(value)
    }).map((asset) => ({
      ...asset,
      renewalDateDisplay: asset.renewalDate
        ? this.formatDate(asset.renewalDate)
        : asset.renewalDateDisplay
    }));
  }

  get assetSources() {
    return buildDashboardAssetSourcesHelper({
      formatDateTime: (value) => this.formatDateTime(value),
      sources: this.dashboard?.assetSources
    });
  }

  get connectedAppInventoryRows() {
    const sources = this.assetSources.filter((source) =>
      this.isConnectedAppSource(source)
    );
    const connectedNameCounts = new Map();
    sources
      .filter((source) => !this.isOAuthObservedSource(source))
      .forEach((source) => {
        const name = String(source.sourceRecordName || "")
          .trim()
          .replace(/\s+/g, " ")
          .toLowerCase();
        if (name)
          connectedNameCounts.set(
            name,
            (connectedNameCounts.get(name) || 0) + 1
          );
      });
    return sources
      .filter((source) => {
        if (!this.isOAuthObservedSource(source)) return true;
        const name = String(source.sourceRecordName || "")
          .trim()
          .replace(/\s+/g, " ")
          .toLowerCase();
        return !name || connectedNameCounts.get(name) !== 1;
      })
      .map((source, index) => {
        const isOAuthObserved = this.isOAuthObservedSource(source);
        const securityAssetId = source.securityAssetId;
        const hasLinkedGovernanceContext =
          this.hasRetainedAssetForSecurityAssetId(securityAssetId);
        const hasLinkedEvidencePassport =
          this.hasConnectedAppEvidencePassportContext(securityAssetId);

        return {
          id: source.id || `connected-app-inventory-${index}`,
          sourceId: source.sourceId || source.id,
          securityAssetId,
          securityAssetName: source.securityAssetName,
          sourceRecordName: source.sourceRecordName,
          sourceType: source.sourceType,
          sourceObjectApiName: source.sourceObjectApiName,
          sourceStatus: source.sourceStatus,
          sourceOrgName: source.sourceOrgName,
          sourceNameDisplay: this.cleanMetricDetailDisplayValue(
            source.sourceNameDisplay ||
              source.sourceRecordName ||
              source.securityAssetName,
            isOAuthObserved ? "Unknown OAuth Client" : "Unknown Connected App"
          ),
          sourceTypeDisplay: this.getConnectedAppInventorySourceType(source),
          sourceStatusDisplay: this.cleanMetricDetailDisplayValue(
            isOAuthObserved
              ? "App metadata not found"
              : source.sourceStatusDisplay || source.sourceStatus,
            "Unknown"
          ),
          lastSeenAt: source.lastSeenAt,
          lastSeenDisplay: this.cleanMetricDetailDisplayValue(
            source.lastSeenDisplay,
            "Not captured"
          ),
          governanceContextActionLabel: hasLinkedGovernanceContext
            ? "Governance context"
            : "Governance unavailable",
          governanceContextActionTitle: hasLinkedGovernanceContext
            ? "Open asset details"
            : "Linked retained asset required",
          isGovernanceContextActionDisabled: !hasLinkedGovernanceContext,
          evidencePassportActionLabel: hasLinkedEvidencePassport
            ? isOAuthObserved
              ? "View limited evidence"
              : "View evidence"
            : "Evidence unavailable",
          evidencePassportActionTitle: hasLinkedEvidencePassport
            ? isOAuthObserved
              ? "Open limited OAuth evidence passport"
              : "Open Connected App evidence passport"
            : "Linked retained asset required",
          isEvidencePassportActionDisabled: !hasLinkedEvidencePassport
        };
      });
  }

  hasRetainedAssetForSecurityAssetId(securityAssetId) {
    return Boolean(securityAssetId);
  }

  hasConnectedAppEvidencePassportContext(securityAssetId) {
    return Boolean(securityAssetId);
  }

  get connectedAppInventoryCount() {
    return this.connectedAppInventoryRows.length;
  }

  get observedConnectedAppMetadataCount() {
    return this.assetSources.filter(
      (source) =>
        this.isConnectedAppSource(source) && !this.isOAuthObservedSource(source)
    ).length;
  }

  get connectedAppInventoryLatestObservedDisplay() {
    const latestObservedAt = this.connectedAppInventoryRows
      .map((row) => Date.parse(row.lastSeenAt))
      .filter((timestamp) => Number.isFinite(timestamp))
      .reduce((latestTimestamp, timestamp) => {
        return timestamp > latestTimestamp ? timestamp : latestTimestamp;
      }, 0);

    return latestObservedAt
      ? this.formatDateTime(new Date(latestObservedAt).toISOString())
      : "";
  }

  get externalConnectionsSelectedScanReference() {
    return this.latestScan.scanNumber || this.latestScan.scanId || "";
  }

  get externalConnectionsSelectedScanTimestamp() {
    const timestamp =
      this.latestScan.completedAt ||
      this.latestScan.startedAt ||
      this.latestScan.scanDate;

    return timestamp ? this.formatDateTime(timestamp) : "";
  }

  get entitlementsSelectedScanReference() {
    return this.latestScan.scanNumber || this.latestScan.scanId || "";
  }

  get entitlementsSelectedScanTimestamp() {
    const timestamp =
      this.latestScan.completedAt ||
      this.latestScan.startedAt ||
      this.latestScan.scanDate;

    return timestamp ? this.formatDateTime(timestamp) : "";
  }

  get connectedAppInventoryHelpText() {
    return "Safe Connected App and OAuth-observed inventory retained by the Observatory. This inventory is current-state storage, not selected-scan evidence. Shows app/name label, source type, observed status and last observed date only; tokens, session IDs, secrets, certificate bodies and raw sensitive values are never shown.";
  }

  get connectedAppInventoryEmptyStateMessage() {
    return this.hasPositiveConnectedAppAggregateMetric
      ? CONNECTED_APP_INVENTORY_AGGREGATE_ONLY_MESSAGE
      : CONNECTED_APP_INVENTORY_EMPTY_MESSAGE;
  }

  get hasPositiveConnectedAppAggregateMetric() {
    return (
      this.getMetricTotalValue(
        this.findDashboardMetricByKeys(CONNECTED_APPS_TOTAL_METRIC_KEY)
      ) > 0
    );
  }

  get assetUsages() {
    return buildDashboardAssetUsagesHelper({
      formatDateTime: (value) => this.formatDateTime(value),
      formatOptionalValue: (value) => this.formatOptionalValue(value),
      usages: this.dashboard?.assetUsages
    });
  }

  isIndividualOAuthAuthorisation(usage) {
    return usage?.oauthEvidenceType === "authorisation";
  }

  get retainedOAuthAuthorisations() {
    return this.assetUsages.filter((usage) =>
      this.isIndividualOAuthAuthorisation(usage)
    );
  }

  isOAuthAuthorisationRetentionLimited(metric) {
    if (
      this.normaliseMetricKey(metric?.metricKey) !== "oauthactivetokencount"
    ) {
      return false;
    }
    const retainedCount = this.oauthUsageRetainedCount;
    return (
      Number.isFinite(retainedCount) &&
      retainedCount > 0 &&
      this.retainedOAuthAuthorisations.length > 0 &&
      retainedCount < this.getMetricTotalValue(metric)
    );
  }

  getOAuthAuthorisationRetentionMessage(metric) {
    const retainedCount = this.oauthUsageRetainedCount;
    const metricCount = this.getMetricTotalValue(metric);
    const canReconcile =
      !this.hasLegacyOauthUsageSummaryRows &&
      Number.isFinite(retainedCount) &&
      retainedCount <= metricCount;
    const diagnostic = this.getScannerFamilyDiagnostic(
      this.getMetricScannerFamilyKey(metric),
      this.getMetricScannerFamilyEvidenceState(metric)
    );
    const limitation = diagnostic?.evidenceLimitation || diagnostic?.message;
    const retention = canReconcile
      ? `${this.formatValue(retainedCount)} OAuth usage rows retained; metric counts ${this.formatValue(metricCount)} observed OAuth authorisations`
      : `${Number.isFinite(retainedCount) ? `${this.formatValue(retainedCount)} OAuth usage rows retained` : "OAuth usage retained-row count unavailable"}; metric counts ${this.formatValue(metricCount)} observed OAuth authorisations; these grains cannot be reconciled directly`;
    return `${retention}. ${this.formatValue(this.retainedOAuthAuthorisations.length)} individual authorisation rows loaded.${limitation ? ` ${limitation}` : ""}`;
  }

  get oauthAuthorisationObservedCount() {
    const observedCount = this.getMetricTotalValue(
      this.findDashboardMetricByKeys(["oauth.active_token_count"])
    );
    return Number.isFinite(observedCount) && observedCount >= 0
      ? observedCount
      : undefined;
  }

  get hasLegacyOauthUsageSummaryRows() {
    return this.dashboard?.hasLegacyOauthUsageSummaryRows === true;
  }

  get requiredRoles() {
    return (this.dashboard?.requiredRoles || []).map((role, index) => ({
      id:
        role.requiredRoleId ||
        `${role.securityAssetName}-${role.functionalRole}-${index}`,
      ...role
    }));
  }

  get entitlementComparisonMetrics() {
    if (!this.entitlementComparison) {
      return [];
    }

    return [
      this.buildEntitlementComparisonMetric({
        metricKey: ENTITLEMENT_MISSING_ACCESS_METRIC_KEY,
        metricLabel: "Missing entitlement access",
        count: this.entitlementComparison.missingAccessCount
      }),
      this.buildEntitlementComparisonMetric({
        metricKey: ENTITLEMENT_UNEXPECTED_ACCESS_METRIC_KEY,
        metricLabel: "Unexpected entitlement access",
        count: this.entitlementComparison.unexpectedAccessCount
      }),
      this.buildEntitlementComparisonMetric({
        metricKey: ENTITLEMENT_OVER_LICENSED_METRIC_KEY,
        metricLabel: "Over-licensed users",
        count: this.entitlementComparison.overLicensedUserCount
      }),
      this.buildEntitlementComparisonMetric({
        metricKey: ENTITLEMENT_WARNING_METRIC_KEY,
        metricLabel: "Entitlement policy warnings",
        count: this.entitlementComparisonWarnings.length
      })
    ];
  }

  get dashboardMetricsWithEntitlementComparison() {
    return [
      ...(this.dashboard?.metrics || []),
      ...this.entitlementComparisonMetrics
    ].filter(
      (metric) =>
        !HEALTH_CHECK_SCORE_METRIC_KEYS.has(
          this.normaliseMetricKey(metric?.metricKey)
        )
    );
  }

  get sections() {
    const metricsBySection = new Map();

    this.dashboardMetricsWithEntitlementComparison.forEach((metric) => {
      const sectionName = this.getMetricSectionName(metric);
      const metricLabel = this.getMetricLabel(metric);

      if (!metricsBySection.has(sectionName)) {
        metricsBySection.set(sectionName, []);
      }

      const drilldown = this.getMetricDrilldown(metric);
      const canSelect = this.canSelectMetric(metric, drilldown.rows);
      const aggregateOnlyMessage = this.getAggregateOnlyMetricMessage(
        metric,
        drilldown.rows
      );
      const isSelected =
        canSelect &&
        this.normaliseMetricKey(metric.metricKey) === this.selectedMetricKey;
      const severityDisplay = null;
      const showDetailBadge = false;
      const evidenceStateBadge = this.buildMetricEvidenceStateBadge(metric);
      const explainability = this.buildMetricExplainability({
        metric,
        sectionName
      });
      const helpText = this.buildMetricHelpText({
        metric,
        sectionName,
        metricLabel
      });

      metricsBySection.get(sectionName).push({
        ...metric,
        section: sectionName,
        metricLabel,
        displayValue: this.getMetricCardDisplayValue(
          metric,
          evidenceStateBadge.evidenceState
        ),
        severityDisplay,
        hasSeverityDisplay: Boolean(severityDisplay),
        showDetailBadge,
        hasFooterDisplay:
          Boolean(severityDisplay) ||
          showDetailBadge ||
          evidenceStateBadge.hasEvidenceStateBadge,
        showAggregateOnlyMessage: false,
        aggregateOnlyMessage,
        hasEvidenceStateBadge: evidenceStateBadge.hasEvidenceStateBadge,
        evidenceState: evidenceStateBadge.evidenceState,
        evidenceStateLabel: evidenceStateBadge.evidenceStateLabel,
        evidenceStateTitle: evidenceStateBadge.evidenceStateTitle,
        evidenceStateClass: evidenceStateBadge.evidenceStateClass,
        evidenceStateDataId: evidenceStateBadge.evidenceStateDataId,
        safeReasonCode: evidenceStateBadge.safeReasonCode,
        evidenceIconName: evidenceStateBadge.iconName,
        showEvidenceIcon: evidenceStateBadge.showEvidenceIcon,
        cssClass: `${this.getMetricClass(
          metric.severity,
          canSelect,
          isSelected
        )} ${evidenceStateBadge.cardStateClass}`,
        sourceArea: sectionName,
        canSelect,
        isNotSelectable: !canSelect,
        isSelected,
        hasDetailRows: canSelect,
        detailRows: drilldown.rows,
        detailLabel: drilldown.label,
        detailStatus: drilldown.status,
        detailBadge: this.getMetricDetailBadge(metric, drilldown.rows),
        detailStatusClass: drilldown.statusClass,
        hasHelpText: Boolean(helpText),
        helpText,
        explainability,
        helpDataId: `metric-help-${this.normaliseMetricKey(metric.metricKey)}`
      });
    });

    return Array.from(metricsBySection.entries())
      .map(([name, metrics]) => ({
        key: this.getMetricSectionKey(name),
        name,
        metrics,
        description: this.getSectionDescription(name),
        metricCountLabel: this.formatMetricCountLabel(metrics.length),
        isOpen: this.isMetricSectionOpen(name),
        toggleStateLabel: this.isMetricSectionOpen(name)
          ? "Hide metrics"
          : "Show metrics",
        contentDataId: `${this.getMetricSectionKey(name)}-content`
      }))
      .sort((left, right) => {
        const leftIndex = SECTION_ORDER.indexOf(left.name);
        const rightIndex = SECTION_ORDER.indexOf(right.name);

        return (
          this.normalisedIndex(leftIndex) - this.normalisedIndex(rightIndex)
        );
      });
  }

  get identityAccessMetricSections() {
    return this.buildMetricDomainSections(IDENTITY_ACCESS_SECTION);
  }

  get userExposureMetricSections() {
    return this.identityAccessMetricSections.filter(
      (section) => section.name !== OAUTH_USER_EXPOSURE_SECTION_NAME
    );
  }

  get oauthUserExposureMetricSections() {
    return this.identityAccessMetricSections.filter(
      (section) => section.name === OAUTH_USER_EXPOSURE_SECTION_NAME
    );
  }

  get connectedAppsOAuthMetricSections() {
    return this.buildMetricDomainSections(CONNECTED_APPS_OAUTH_SECTION);
  }

  get permissionsDataExposureMetricSections() {
    return this.buildMetricDomainSections(PERMISSIONS_DATA_EXPOSURE_SECTION);
  }

  get apiEnabledMetricSections() {
    return this.permissionsDataExposureMetricSections.filter(
      (section) => section.name === "API access"
    );
  }

  get permissionDataAccessMetricSections() {
    return this.permissionsDataExposureMetricSections.filter(
      (section) => section.name !== "API access"
    );
  }

  get licencesEntitlementsMetricSections() {
    return this.buildMetricDomainSections(LICENCES_ENTITLEMENTS_SECTION)
      .map((section) => {
        const metrics = section.metrics
          .filter((metric) =>
            LICENCE_CAPACITY_METRIC_KEYS.has(metric.metricKey)
          )
          .map((metric) => this.decorateLicenceCapacityMetric(metric));

        return {
          ...section,
          metrics,
          metricCountLabel: this.formatMetricCountLabel(metrics.length)
        };
      })
      .filter((section) => section.metrics.length > 0);
  }

  decorateLicenceCapacityMetric(metric) {
    const evidenceState = metric?.evidenceState;
    const isAssessedZero =
      this.getMetricNumericValue(metric) === 0 &&
      ["observed", "zero_observed"].includes(evidenceState);
    const hasEvidenceStateBadge =
      Boolean(metric?.hasEvidenceStateBadge) &&
      !["observed", "zero_observed"].includes(evidenceState);

    return {
      ...metric,
      displayValue: isAssessedZero ? "0" : metric.displayValue,
      hasEvidenceStateBadge,
      hasFooterDisplay: Boolean(
        metric?.hasSeverityDisplay ||
        hasEvidenceStateBadge ||
        metric?.showAggregateOnlyMessage ||
        metric?.showDetailBadge
      )
    };
  }

  getMetricCardDisplayValue(metric, evidenceState) {
    if (
      [
        "scanner_error",
        "unavailable",
        "unknown",
        "not_returned",
        "unsupported",
        "skipped"
      ].includes(evidenceState)
    ) {
      return "\u2014";
    }

    const displayValue = this.formatMetricDisplayValue(metric);

    if (
      this.isSetupAuditLowerBoundMetric(metric) &&
      this.getMetricNumericValue(metric) !== undefined
    ) {
      return `${displayValue}+`;
    }

    return displayValue;
  }

  isSetupAuditLowerBoundMetric(metric) {
    const familyKey = this.getMetricScannerFamilyKey(metric);

    return (
      familyKey === "setup_audit" &&
      this.getMetricScannerFamilyEvidenceState(metric) === "observed" &&
      this.scannerFamilyStatusByFamilyKey.get(familyKey)?.safeReasonCode ===
        "capacity_truncated"
    );
  }

  get credentialsEndpointsMetricSections() {
    return reconcileNamedCredentialMetrics(
      this.buildMetricDomainSections(CREDENTIALS_ENDPOINTS_SECTION)
    ).map((section) => ({
      ...section,
      metricCountLabel: this.formatMetricCountLabel(section.metrics.length)
    }));
  }

  get sitesExternalAccessMetricSections() {
    return this.buildMetricDomainSections(SITES_EXTERNAL_ACCESS_SECTION);
  }

  get scanResultsDriftMetricSections() {
    return this.buildMetricDomainSections(SCAN_RESULTS_DRIFT_SECTION).map(
      (section) => ({
        ...section,
        metrics: section.metrics.map((metric) => {
          const hasUsableEvidenceState =
            !metric.evidenceState ||
            ["observed", "zero_observed"].includes(metric.evidenceState);

          if (metric.isNotSelectable || hasUsableEvidenceState) {
            return metric;
          }

          return {
            ...metric,
            canSelect: false,
            isNotSelectable: true,
            cssClass: metric.cssClass
              .split(" ")
              .filter((className) => className !== "metric-selectable")
              .join(" ")
          };
        })
      })
    );
  }

  buildMetricDomainSections(domainKey) {
    const metricsBySection = new Map();

    this.sections.forEach((section) => {
      section.metrics.forEach((metric) => {
        const metricDomainKey = this.getMetricDomainKey(metric);

        if (metricDomainKey !== domainKey) {
          return;
        }

        const sectionName = this.getMetricDomainSectionName(metric);

        if (!metricsBySection.has(sectionName)) {
          metricsBySection.set(sectionName, []);
        }

        metricsBySection.get(sectionName).push(metric);
      });
    });

    return Array.from(metricsBySection.entries())
      .map(([name, metrics]) => {
        const sectionKey = this.getMetricPresentationSectionKey(
          domainKey,
          name
        );

        return {
          key: sectionKey,
          name,
          metrics,
          description: this.getMetricDomainSectionDescription(domainKey, name),
          metricCountLabel: this.formatMetricCountLabel(metrics.length),
          isOpen: this.isMetricPresentationSectionOpen(sectionKey),
          toggleStateLabel: this.isMetricPresentationSectionOpen(sectionKey)
            ? "Hide metrics"
            : "Show metrics",
          contentDataId: `${sectionKey}-content`
        };
      })
      .sort((left, right) => {
        const sectionOrder =
          DASHBOARD_METRIC_DOMAIN_SECTION_ORDER[domainKey] || [];
        const leftIndex = sectionOrder.indexOf(left.name);
        const rightIndex = sectionOrder.indexOf(right.name);

        return (
          this.normalisedIndex(leftIndex) - this.normalisedIndex(rightIndex)
        );
      });
  }

  getMetricDomainKey(metric) {
    const sectionKey = this.normaliseSourceType(metric?.section);
    const metricKey = this.normaliseMetricKey(metric?.metricKey);

    if (this.isHealthCheckMetric(metric?.metricKey)) {
      return SCAN_RESULTS_DRIFT_SECTION;
    }

    if (metricKey.startsWith("apiaccess") || sectionKey === "apiaccess") {
      return PERMISSIONS_DATA_EXPOSURE_SECTION;
    }

    if (
      metricKey.startsWith("dataexfiltration") ||
      sectionKey === "permissionsets"
    ) {
      return PERMISSIONS_DATA_EXPOSURE_SECTION;
    }

    if (
      metricKey.startsWith("users") ||
      sectionKey === "users" ||
      sectionKey === "identity" ||
      sectionKey === "sessions" ||
      sectionKey === "logins"
    ) {
      return IDENTITY_ACCESS_SECTION;
    }

    if (this.isOauthUserExposureMetric(metric)) {
      return IDENTITY_ACCESS_SECTION;
    }

    if (sectionKey === CONNECTED_APPS_SECTION || sectionKey === "oauth") {
      return CONNECTED_APPS_OAUTH_SECTION;
    }

    if (this.isLicenceOrEntitlementMetric(metric)) {
      return LICENCES_ENTITLEMENTS_SECTION;
    }

    if (
      sectionKey === "namedcredentials" ||
      sectionKey === "externalcredentials" ||
      sectionKey === "certificates"
    ) {
      return CREDENTIALS_ENDPOINTS_SECTION;
    }

    if (sectionKey === "sites" || sectionKey === "experiencecloud") {
      return SITES_EXTERNAL_ACCESS_SECTION;
    }

    return SCAN_RESULTS_DRIFT_SECTION;
  }

  getMetricDomainSectionName(metric) {
    const metricKey = this.normaliseMetricKey(metric?.metricKey);
    const sectionName = this.getMetricSectionName(metric);
    const sectionKey = this.normaliseSourceType(sectionName);

    if (this.isHealthCheckMetric(metric?.metricKey)) {
      return "Health Check";
    }

    if (metricKey.startsWith("setupaudit")) {
      return "Setup Audit Trail";
    }

    if (metricKey.startsWith("apiaccess") || sectionKey === "apiaccess") {
      return "API access";
    }

    if (metricKey.startsWith("dataexfiltration")) {
      return "Data Exposure Permissions";
    }

    if (this.isLicenceOrEntitlementMetric(metric)) {
      return "Licences";
    }

    if (
      sectionKey === "namedcredentials" ||
      sectionKey === "externalcredentials"
    ) {
      return "Named Credentials and Endpoints";
    }

    if (this.isOauthUserExposureMetric(metric)) {
      return OAUTH_USER_EXPOSURE_SECTION_NAME;
    }

    return sectionName;
  }

  isOauthUserExposureMetric(metric) {
    const sectionKey = this.normaliseSourceType(metric?.section);
    const metricKey = this.normaliseMetricKey(metric?.metricKey);

    return (
      sectionKey === "oauth" &&
      OAUTH_USER_EXPOSURE_METRIC_KEY_MARKERS.some((marker) =>
        metricKey.includes(marker)
      )
    );
  }

  isLicenceOrEntitlementMetric(metric) {
    const sectionKey = this.normaliseSourceType(metric?.section);
    const metricKey = this.normaliseMetricKey(metric?.metricKey);

    return (
      sectionKey === "licences" ||
      LICENCE_ENTITLEMENT_METRIC_KEY_PREFIXES.some((prefix) =>
        metricKey.startsWith(prefix)
      ) ||
      this.isEntitlementComparisonMetric(metric?.metricKey)
    );
  }

  getMetricDomainSectionDescription(domainKey, sectionName) {
    const sectionKey = this.normaliseSourceType(sectionName);

    if (domainKey === IDENTITY_ACCESS_SECTION && sectionKey === "identity") {
      return "Salesforce-side identity policy visibility, delegated admin exposure and login access review metrics.";
    }

    if (
      domainKey === LICENCES_ENTITLEMENTS_SECTION &&
      sectionKey === "licences"
    ) {
      return "Package, permission set and Salesforce user licence capacity, plus entitlement policy comparison preview, from the latest scan.";
    }

    if (
      domainKey === PERMISSIONS_DATA_EXPOSURE_SECTION &&
      sectionName === "API access"
    ) {
      return "API-enabled user posture and whether access is granted by profiles or permission sets.";
    }

    if (
      domainKey === PERMISSIONS_DATA_EXPOSURE_SECTION &&
      sectionName === "Data Exposure Permissions"
    ) {
      return "Broad data-access permissions and export-style risks from the latest stored scan.";
    }

    if (
      domainKey === PERMISSIONS_DATA_EXPOSURE_SECTION &&
      sectionName === "Permission Sets"
    ) {
      return "High-risk Permission Set definitions, grants and safe assignment-source posture from the latest stored scan.";
    }

    if (
      domainKey === CREDENTIALS_ENDPOINTS_SECTION &&
      sectionName === "Named Credentials and Endpoints"
    ) {
      return "Named Credential, External Credential and outbound endpoint posture from the latest scan.";
    }

    if (
      domainKey === SCAN_RESULTS_DRIFT_SECTION &&
      sectionKey === "healthcheck"
    ) {
      return "Stored Health Check scanner results from the latest scan.";
    }

    return undefined;
  }

  getMetricPresentationSectionKey(domainKey, sectionName) {
    return `${domainKey}-${this.normaliseSourceType(sectionName) || "other"}`;
  }

  isMetricPresentationSectionOpen(sectionKey) {
    return (this.activeMetricSections || []).includes(sectionKey);
  }

  getMetricDrilldown(metric) {
    const key = this.normaliseMetricKey(metric.metricKey);
    const section = this.normaliseSourceType(metric.section);

    if (this.isHealthCheckRiskMetric(metric.metricKey)) {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        this.hasCorrectedHealthCheckCountSemantics(metric)
          ? "Finding-eligible Health Check risks"
          : "Health Check count (legacy definition)"
      );
    }

    if (
      this.isHealthCheckHighRiskMetric(metric.metricKey) &&
      this.hasExactScanDetailRows(metric.metricKey)
    ) {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        this.hasCorrectedHealthCheckCountSemantics(metric)
          ? "High-category Health Check risks"
          : "Health Check high-risk count (legacy definition)"
      );
    }

    if (this.isHealthCheckMetric(metric.metricKey)) {
      return this.detailResult("Health Check summary", []);
    }

    if (this.isEntitlementComparisonMetric(metric.metricKey)) {
      return this.buildEntitlementComparisonDrilldown(metric);
    }

    if (key === "usersfrozencount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Frozen users",
        "Frozen User"
      );
    }

    if (key === "usersactivefrozencount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Active frozen users",
        "Active Frozen User"
      );
    }

    if (key === "userssystemadmincount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "System administrators",
        "System Administrator User"
      );
    }

    if (key === "usersinactivecount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Inactive users",
        "Inactive User"
      );
    }

    if (key === "usersnorecentlogin90dayscount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Users without recent login",
        "Stale Login User"
      );
    }

    if (key === "usersadminnorecentlogin90dayscount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Administrators without recent login",
        "Administrator Without Recent Login"
      );
    }

    if (key === "apiaccessuserswithapienabledcount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "API enabled users"
      );
    }

    if (key === "apiaccessprofilesourceusercount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Users with API access from profiles"
      );
    }

    if (key === "apiaccesspermissionsetsourceusercount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Users with API access from permission sets"
      );
    }

    if (key === "apiaccessadminusercount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Admin users with API access"
      );
    }

    if (key === "apiaccessstaleorneverloginusercount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Stale users with API access"
      );
    }

    if (key === "apiaccessintegrationusercount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Integration users with API access"
      );
    }

    if (key.startsWith("apiaccess")) {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "API access details"
      );
    }

    if (key === "namedcredentialtotalcount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Named Credentials",
        "Named Credential Inventory"
      );
    }

    if (key === "externalendpointsnamedcredentialscount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Named Credentials",
        "Named Credential Endpoint"
      );
    }

    if (key === "externalendpointsexternalcredentialscount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "External Credentials",
        "External Credential"
      );
    }

    if (key === "namedcredentialexternalcredentialcount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "External Credentials",
        "External Credential Inventory"
      );
    }

    if (key === "externalendpointsremotesitesettingscount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Remote Site Settings",
        "Remote Site Setting Endpoint"
      );
    }

    if (key === "externalendpointscorsoriginscount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Cross-Origin Resource Sharing origins",
        "Cross-Origin Resource Sharing Origin"
      );
    }

    if (key === "externalendpointscsptrustedsitescount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Content Security Policy Trusted Sites",
        "Content Security Policy Trusted Site"
      );
    }

    if (key === "externalendpointshardcodedapexendpointcount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Hard-coded Apex endpoints",
        "Hard-Coded Apex Endpoint"
      );
    }

    if (key === "externalendpointsnonnamedcredentialendpointcount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "External endpoints outside Named Credentials"
      );
    }

    if (key === "externalendpointshttpendpointcount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "HTTP external endpoints",
        "HTTP External Endpoint"
      );
    }

    if (key === "externalendpointsbroadoriginorcspcount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Broad Cross-Origin Resource Sharing or Content Security Policy entries"
      );
    }

    if (key.startsWith("externalendpoints")) {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "External endpoint details"
      );
    }

    if (key === "sitetotalcount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Salesforce Sites"
      );
    }

    if (key === "sitepublicexposurecount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Publicly exposed Sites"
      );
    }

    if (key === "experiencecloudnetworkcount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Experience Cloud networks"
      );
    }

    if (key.startsWith("setupaudit")) {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Setup audit details"
      );
    }

    if (key.startsWith("dataexfiltration")) {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Data exposure details"
      );
    }

    if (this.isPermissionRiskMetric(metric.metricKey, metric.section)) {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        this.getPermissionRiskDrilldownLabel(metric)
      );
    }

    if (RETAINED_IDENTITY_ACCESS_DETAIL_LABELS.has(key)) {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        RETAINED_IDENTITY_ACCESS_DETAIL_LABELS.get(key)
      );
    }

    if (key === "oauthinactiveuserauthorizedusercount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Retained application/user OAuth usage-summary rows",
        OAUTH_INACTIVE_USER_USAGE_SUMMARY_DETAIL_TYPE
      );
    }

    if (key === "oauthinactiveuserappauthorizationcount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "OAuth app authorisations for inactive or frozen users"
      );
    }

    if (key === "sessionsinactiveusercurrentsessioncount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Inactive users with current sessions",
        "Inactive User Current Session"
      );
    }

    if (this.isSessionMetric(key)) {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        metric.metricLabel || "Retained Session evidence"
      );
    }

    if (key === "connectedappstotalcount" || section === "connectedapps") {
      return this.buildConnectedAppDrilldown();
    }

    if (section === "oauth" || key.startsWith("oauth")) {
      return this.buildOAuthDrilldown(metric.metricKey || "");
    }

    if (key === "packagelicencestrackedcount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Package licences",
        "Package Licence"
      );
    }

    if (key === "packagelicenceslowavailablecount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Package licences with low availability",
        "Package Licence Low Availability"
      );
    }

    if (key === "packagelicencesexpiringsooncount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Package licences expiring soon",
        "Package Licence Expiring Soon"
      );
    }

    if (key === "packagelicencesexpiredcount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Package licences expired",
        "Package Licence Expired"
      );
    }

    if (key === "permissionsetlicencestotalcount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Permission set licences",
        "Permission Set Licence"
      );
    }

    if (key === "permissionsetlicenceslowavailablecount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Permission set licences with low availability",
        "Permission Set Licence Low Availability"
      );
    }

    if (key === "permissionsetlicencesexpiringsooncount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Permission set licences expiring soon",
        "Permission Set Licence Expiring Soon"
      );
    }

    if (key === "permissionsetlicencesexpiredcount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Permission set licences expired",
        "Permission Set Licence Expired"
      );
    }

    if (key === "salesforceuserlicencestotalcount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Salesforce user licences",
        "Salesforce User Licence"
      );
    }

    if (key === "salesforceuserlicenceslowavailablecount") {
      return this.buildScanDetailDrilldown(
        metric.metricKey,
        "Salesforce user licences with low availability",
        "Salesforce User Licence Low Availability"
      );
    }

    if (
      section === "licences" ||
      key.startsWith("packagelicence") ||
      key.startsWith("permissionsetlicence") ||
      key.startsWith("salesforceuserlicence")
    ) {
      return this.buildScanDetailDrilldown(metric.metricKey, "Licence details");
    }

    if (key === "usersactivecount") {
      return this.detailResult("Active users", []);
    }

    if (key === "loginsfailedcount") {
      return this.detailResult("Failed login attempts", []);
    }

    if (key === "loginsuserswithfailedlogincount") {
      return this.buildLoginDetailDrilldown();
    }

    return this.detailResult("Metric details", []);
  }

  buildScanDetailDrilldown(metricKey, label, detailType) {
    const requestedMetricKey = this.normaliseMetricKey(metricKey);
    const hasDetailType = Boolean(detailType);
    const rows = (this.dashboard?.details || [])
      .filter(
        (detail) =>
          this.normaliseMetricKey(detail.metricKey) === requestedMetricKey ||
          (hasDetailType && detail.detailType === detailType)
      )
      .map((detail) =>
        this.buildMetricDetailRow({
          ...this.buildScanDetailMetricRow(detail)
        })
      );

    return this.detailResult(label, rows);
  }

  buildScanDetailMetricRow(detail) {
    return {
      id: detail.detailId,
      canOpenSource: false,
      title: this.getScanDetailTitle(detail),
      subtitle: this.getScanDetailSubtitle(detail),
      status: this.getScanDetailStatus(detail),
      metaOne: this.getScanDetailMetaOne(detail),
      metaTwo: this.getScanDetailMetaTwo(detail)
    };
  }

  buildActiveUserDetailRow(detail) {
    return buildActiveUserDetailRowHelper({
      detail,
      formatAvailableBoolean: (value) => this.formatAvailableBoolean(value),
      formatDateTime: (value) => this.formatDateTime(value)
    });
  }

  buildGenericMetricDetailRow(detail) {
    if (
      detail?.sourceObjectApiName === "LoginHistory" &&
      ["Login Event", "Login User Summary"].includes(detail.detailType)
    ) {
      const isEvent = detail.detailType === "Login Event";
      const username = detail.subjectUsername || "Not captured";
      const safeStatus = ["Success", "Failed"].includes(detail.status)
        ? detail.status
        : "Unknown";
      return this.buildStaticGenericMetricDetailRow({
        id: detail.detailId,
        title:
          detail.subjectName ||
          detail.subjectUsername ||
          (isEvent ? "Login event" : "Login user"),
        detail: isEvent
          ? `Username ${username} | API ${detail.apiType === "API" ? "Yes" : "No"} | SSO ${detail.loginType === "SSO" ? "Yes" : "No"} | Country ${detail.countryIso === "Unknown" ? "Unknown" : "Known"} | Legacy TLS ${detail.riskLevel === "High" ? "Yes" : "No"}`
          : `Username ${username} | Observed attempts ${this.formatOptionalValue(detail.countValue)} | Failed login ${safeStatus === "Failed" ? "Yes" : "No"}`,
        status: safeStatus,
        type: isEvent ? "Login event" : "Login user summary",
        source: "Login History",
        date: detail.lastObservedAt
          ? this.formatDateTime(detail.lastObservedAt)
          : "",
        risk: isEvent && detail.riskLevel === "High" ? "High" : undefined
      });
    }
    if (detail?.sourceObjectApiName === "AuthSession") {
      // Session presentation is an allowlist: never render source identifiers
      // or technical evidence payloads, including historical rows.
      const isUser = detail.detailType === "User With Active Sessions";
      const sourceClass = ["Salesforce", "External", "Unknown"].includes(
        detail.platform
      )
        ? detail.platform
        : "Unknown";
      return this.buildStaticGenericMetricDetailRow({
        id: detail.detailId,
        title: detail.subjectName || detail.subjectUsername || "Unknown user",
        detail: `Username ${detail.subjectUsername || "Not captured"} | User type ${detail.userType || "Not captured"} | ${
          isUser
            ? `Observed sessions ${this.formatOptionalValue(detail.countValue)}`
            : `Login ${detail.loginType || "Not captured"} | Valid ${this.formatOptionalValue(detail.countValue)}s`
        }`,
        status:
          detail.status === "User state unknown" || detail.userActive == null
            ? "User state unknown"
            : detail.userActive === false
              ? "Inactive user"
              : detail.userActive === true
                ? "Active user"
                : "User state unknown",
        type: isUser
          ? "Distinct user"
          : `Session ${detail.application || "Not captured"} | Security ${detail.apiType || "Not captured"}`,
        source: isUser ? "Active Session users" : `Source ${sourceClass}`,
        date: detail.lastObservedAt
          ? this.formatDateTime(detail.lastObservedAt)
          : ""
      });
    }
    const safeDetail =
      detail?.detailType === "External Credential Inventory"
        ? {
            detailId: detail.detailId,
            metricKey: detail.metricKey,
            detailType: detail.detailType,
            sourceObjectApiName: "ExternalCredential",
            sourceRecordName: detail.sourceRecordName,
            status: detail.status,
            apiType: detail.apiType,
            application: detail.application,
            lastObservedAt: detail.lastObservedAt
          }
        : detail;
    return buildGenericMetricDetailRowHelper({
      cleanMetricDetailDisplayValue: (value, fallback = "") =>
        this.cleanMetricDetailDisplayValue(value, fallback),
      detail: safeDetail,
      formatDateTime: (value) => this.formatDateTime(value),
      getMeaningfulMetricDetailValue: (value) =>
        this.getMeaningfulMetricDetailValue(value),
      getPermissionRiskDetailSource: (detailRow, title) =>
        this.getPermissionRiskDetailSource(detailRow, title),
      getPermissionRiskDetailText: (detailRow) =>
        this.getPermissionRiskDetailText(detailRow),
      getPermissionRiskDetailTitle: (detailRow) =>
        this.getPermissionRiskDetailTitle(detailRow),
      getPermissionRiskDetailType: (detailRow) =>
        this.getPermissionRiskDetailType(detailRow),
      getScanDetailSource: (detailRow) => this.getScanDetailSource(detailRow),
      getScanDetailStatus: (detailRow) => this.getScanDetailStatus(detailRow),
      getScanDetailSubtitle: (detailRow) =>
        this.getScanDetailSubtitle(detailRow),
      getScanDetailTitle: (detailRow) => this.getScanDetailTitle(detailRow),
      isPermissionRiskDetail: (detailRow) =>
        this.isPermissionRiskDetail(detailRow),
      normaliseMetricKey: (value) => this.normaliseMetricKey(value)
    });
  }

  buildStaticGenericMetricDetailRow(row) {
    return buildStaticGenericMetricDetailRowHelper({
      cleanMetricDetailDisplayValue: (value, fallback = "") =>
        this.cleanMetricDetailDisplayValue(value, fallback),
      getMeaningfulMetricDetailValue: (value) =>
        this.getMeaningfulMetricDetailValue(value),
      row
    });
  }

  normaliseLivePostureDetailRow(row) {
    return this.buildStaticGenericMetricDetailRow({
      ...row,
      date: row?.observedAt
    });
  }

  buildSelectedMetricDetailPageRow(detail) {
    if (this.isSelectedActiveUserMetric) {
      return this.buildActiveUserDetailRow(detail);
    }

    if (this.isSelectedLicenceMetric) {
      return this.buildLicenceMetricDetailRow(detail);
    }

    return this.buildGenericMetricDetailRow(detail);
  }

  buildLicenceMetricDetailRow(detail) {
    const counts = this.extractLicenceDetailCounts(detail?.application);
    const expiryValue = String(detail?.platform || "").trim();
    const hasExpiryDate = /^\d{4}-\d{2}-\d{2}$/u.test(expiryValue);

    return {
      id:
        detail?.detailId ||
        detail?.id ||
        `${detail?.sourceRecordName || "licence"}-${detail?.lastObservedAt || "row"}`,
      licenceName:
        detail?.sourceRecordName || detail?.subjectName || "Unknown licence",
      total: this.formatRetainedLicenceValue(counts.total),
      used: this.formatRetainedLicenceValue(counts.used),
      remaining: this.formatRetainedLicenceValue(counts.available),
      availabilityStatus: detail?.status || "Not captured",
      expiryDate: hasExpiryDate ? this.formatDate(expiryValue) : undefined,
      hasExpiryDate
    };
  }

  extractLicenceDetailCounts(summary) {
    const values = {};

    String(summary || "")
      .split("|")
      .map((segment) => segment.trim())
      .forEach((segment) => {
        const match = segment.match(
          /^(Allowed|Total|Used|Available)\s+(.+)$/iu
        );

        if (!match) {
          return;
        }

        const label = match[1].toLowerCase();
        values[label === "allowed" ? "total" : label] = match[2].trim();
      });

    return values;
  }

  formatRetainedLicenceValue(value) {
    if (
      value === null ||
      value === undefined ||
      value === "" ||
      String(value).trim().toLowerCase() === "not exposed"
    ) {
      return "Not captured";
    }

    return String(value);
  }

  getScanDetailTitle(detail) {
    const credential = namedCredentialDetailPresentation(detail);
    if (credential) return credential.name;
    if (this.isHealthCheckDetail(detail)) {
      return detail.sourceRecordName || "Health Check setting";
    }

    if (this.isLicenceGovernanceDetail(detail)) {
      return detail.sourceRecordName || detail.subjectName || "Unknown licence";
    }

    if (this.isApiAccessDetail(detail)) {
      return detail.subjectName || detail.subjectUsername || "Unknown user";
    }

    if (this.isExternalEndpointDetail(detail)) {
      return (
        detail.sourceRecordName || detail.subjectName || "Unknown endpoint"
      );
    }

    if (this.isSetupAuditDetail(detail)) {
      return detail.sourceRecordName || detail.loginType || "Setup change";
    }

    if (this.isInactiveUserOauthDetail(detail)) {
      return (
        detail.application || detail.sourceRecordName || "Unknown OAuth app"
      );
    }

    return (
      detail.subjectName ||
      detail.subjectUsername ||
      detail.sourceRecordName ||
      "Unknown user"
    );
  }

  getScanDetailSubtitle(detail) {
    const credential = namedCredentialDetailPresentation(detail);
    if (credential) return credential.detail;
    if (detail.detailType === "External Credential Inventory") {
      return `${detail.apiType || "Protocol not captured"} | ${detail.application || "Created=Not captured"}`;
    }
    if (this.isHealthCheckDetail(detail)) {
      return [
        detail.platform || "Current value not captured",
        detail.recommendation || ""
      ]
        .filter(Boolean)
        .join(" | ");
    }

    if (this.isLicenceGovernanceDetail(detail)) {
      const namespace = detail.subjectUsername || "Identifier not exposed";
      const assetName = detail.loginType || "No linked asset";
      return `${namespace} | Asset ${assetName}`;
    }

    const username = detail.subjectUsername || "Unknown username";

    if (this.isInactiveUserOauthUsageSummaryDetail(detail)) {
      return username;
    }

    if (OAUTH_INACTIVE_USER_AUTHORIZATION_DETAIL_TYPES.has(detail.detailType)) {
      return `${detail.subjectName || username} | ${username}`;
    }

    if (this.isUserSecurityDetail(detail) || this.isApiAccessDetail(detail)) {
      return `${username} | ${detail.profileName || "Unknown profile"} | ${detail.userType || "Unknown user type"}`;
    }

    if (this.isExternalEndpointDetail(detail)) {
      const endpoint = detail.subjectUsername || "Endpoint not exposed";
      const endpointType =
        detail.apiType || detail.detailType || "External endpoint";
      return `${endpointType} | ${endpoint}`;
    }

    if (this.isSetupAuditDetail(detail)) {
      return `${detail.platform || "Setup"} | ${detail.subjectUsername || "Responsible user not exposed"}`;
    }

    return `${username} | ${detail.userType || "Unknown user type"}`;
  }

  getScanDetailStatus(detail) {
    const credential = namedCredentialDetailPresentation(detail);
    if (credential) return credential.status;
    if (this.isHealthCheckDetail(detail)) {
      return detail.riskLevel && detail.riskLevel !== "Info"
        ? detail.riskLevel
        : detail.status || "Review required";
    }

    if (this.isLicenceGovernanceDetail(detail)) {
      return detail.riskLevel && detail.riskLevel !== "Info"
        ? detail.riskLevel
        : detail.status || "Unknown";
    }

    if (this.isApiAccessDetail(detail)) {
      return detail.riskLevel && detail.riskLevel !== "Info"
        ? detail.riskLevel
        : detail.status || "Review required";
    }

    if (this.isExternalEndpointDetail(detail)) {
      return detail.riskLevel && detail.riskLevel !== "Info"
        ? detail.riskLevel
        : detail.status || "Inventory";
    }

    if (
      this.isSetupAuditDetail(detail) ||
      this.isDataExfiltrationDetail(detail)
    ) {
      return detail.riskLevel && detail.riskLevel !== "Info"
        ? detail.riskLevel
        : detail.status || "Review required";
    }

    return detail.status || detail.riskLevel || "Unknown";
  }

  getScanDetailMetaOne(detail) {
    if (this.isHealthCheckDetail(detail)) {
      return detail.apiType || "Health Check";
    }

    if (this.isLicenceGovernanceDetail(detail)) {
      return detail.application || "Licence counts not exposed";
    }

    if (this.isApiAccessDetail(detail)) {
      return `${detail.loginType || "Permission source not captured"} | ${detail.apiType || "Permission set not captured"}`;
    }

    if (this.isExternalEndpointDetail(detail)) {
      return `${detail.platform || "Protocol not exposed"} | ${detail.loginType || "Source not captured"}`;
    }

    if (this.isSetupAuditDetail(detail)) {
      return `${detail.platform || "Setup"} | ${detail.application || "Review required"}`;
    }

    if (this.isDataExfiltrationDetail(detail)) {
      return `${detail.loginType || "Permission source not captured"} | ${detail.apiType || "Permission set not captured"}`;
    }

    if (this.isUserSecurityDetail(detail)) {
      return `Active ${this.formatBoolean(detail.userActive)} | ${detail.application || "No extra context"}`;
    }

    if (this.isInactiveUserOauthUsageSummaryDetail(detail)) {
      return `Retained uses ${this.formatOptionalValue(detail.countValue)} | Application/user summary`;
    }

    if (OAUTH_INACTIVE_USER_AUTHORIZATION_DETAIL_TYPES.has(detail.detailType)) {
      return `Created ${detail.platform || "Not captured"} | Uses ${this.formatOptionalValue(detail.countValue)}`;
    }

    if (detail.detailType === "Inactive User Current Session") {
      return `Login ${detail.loginType || "Not captured"} | Type ${detail.application || "Not captured"}`;
    }

    return detail.evidence || "Detail captured";
  }

  getScanDetailMetaTwo(detail) {
    const observedAt = detail.lastObservedAt
      ? this.formatDateTime(detail.lastObservedAt)
      : "Not captured";

    if (this.isHealthCheckDetail(detail)) {
      return (
        detail.recommendation ||
        "Review this Health Check setting in Salesforce Setup"
      );
    }

    if (this.isLicenceGovernanceDetail(detail)) {
      const expiry = detail.platform || "No expiry exposed";
      const source = detail.apiType || "Licence source";
      return `${detail.status || "Unknown status"} | ${expiry} | ${source}`;
    }

    if (this.isApiAccessDetail(detail)) {
      return `Last login ${observedAt} | ${detail.application || "Review required"}`;
    }

    if (this.isExternalEndpointDetail(detail)) {
      return `${detail.status || "Unknown status"} | ${detail.application || "Inventory record"}`;
    }

    if (this.isSetupAuditDetail(detail)) {
      return `Changed ${observedAt} | ${detail.apiType || "Manual review required"}`;
    }

    if (this.isDataExfiltrationDetail(detail)) {
      return `Last login ${observedAt} | ${detail.application || "Review required"}`;
    }

    if (this.isUserSecurityDetail(detail)) {
      if (detail.detailType === "Inactive User") {
        return `Created ${detail.platform || "Not captured"} | Last login ${observedAt}`;
      }

      if (
        detail.detailType === "Stale Login User" ||
        detail.detailType === "Administrator Without Recent Login"
      ) {
        return `Last login ${observedAt} | Threshold ${this.formatOptionalValue(detail.countValue)} days`;
      }

      return `Last login ${observedAt}`;
    }

    if (this.isInactiveUserOauthDetail(detail)) {
      return `Last used ${observedAt}`;
    }

    if (detail.detailType === "Inactive User Current Session") {
      return `Created ${observedAt} | Valid ${this.formatOptionalValue(detail.countValue)}s`;
    }

    return observedAt;
  }

  isInactiveUserOauthDetail(detail) {
    return (
      OAUTH_INACTIVE_USER_AUTHORIZATION_DETAIL_TYPES.has(detail?.detailType) ||
      this.isInactiveUserOauthUsageSummaryDetail(detail)
    );
  }

  isInactiveUserOauthUsageSummaryDetail(detail) {
    return (
      detail?.detailType === OAUTH_INACTIVE_USER_USAGE_SUMMARY_DETAIL_TYPE ||
      detail?.detailType === "Inactive User OAuth Usage Summary"
    );
  }

  getScanDetailSource(detail) {
    if (detail.sourceObjectApiName) {
      return this.getSourceObjectLabel(detail.sourceObjectApiName);
    }

    return detail.application || detail.platform || "";
  }

  isEntitlementComparisonMetric(metricKey) {
    const key = this.normaliseMetricKey(metricKey);

    return [
      ENTITLEMENT_MISSING_ACCESS_METRIC_KEY,
      ENTITLEMENT_UNEXPECTED_ACCESS_METRIC_KEY,
      ENTITLEMENT_OVER_LICENSED_METRIC_KEY,
      ENTITLEMENT_WARNING_METRIC_KEY
    ]
      .map((candidate) => this.normaliseMetricKey(candidate))
      .includes(key);
  }

  buildEntitlementComparisonMetric({ metricKey, metricLabel, count }) {
    return {
      metricId: `metric-${this.sanitiseFileNameSegment(metricKey)}`,
      section: "Licences",
      metricKey,
      metricLabel,
      numberValue: count || 0,
      severity: this.getEntitlementComparisonMetricSeverity(metricKey, count)
    };
  }

  getEntitlementComparisonMetricSeverity(metricKey, count) {
    if (!count) {
      return "Info";
    }

    const key = this.normaliseMetricKey(metricKey);

    if (key === this.normaliseMetricKey(ENTITLEMENT_OVER_LICENSED_METRIC_KEY)) {
      return "High";
    }

    if (
      key === this.normaliseMetricKey(ENTITLEMENT_UNEXPECTED_ACCESS_METRIC_KEY)
    ) {
      return "Medium";
    }

    if (key === this.normaliseMetricKey(ENTITLEMENT_WARNING_METRIC_KEY)) {
      return "Low";
    }

    return count >= 10 ? "Medium" : "Low";
  }

  getEntitlementComparisonDrilldownLabel(metric) {
    const key = this.normaliseMetricKey(metric?.metricKey);

    if (
      key === this.normaliseMetricKey(ENTITLEMENT_MISSING_ACCESS_METRIC_KEY)
    ) {
      return "Users missing expected access";
    }

    if (
      key === this.normaliseMetricKey(ENTITLEMENT_UNEXPECTED_ACCESS_METRIC_KEY)
    ) {
      return "Users with unexpected access";
    }

    if (key === this.normaliseMetricKey(ENTITLEMENT_OVER_LICENSED_METRIC_KEY)) {
      return "Users with paid or controlled access outside policy";
    }

    return "Entitlement policy warnings";
  }

  buildEntitlementComparisonDrilldown(metric) {
    const key = this.normaliseMetricKey(metric?.metricKey);

    if (
      key === this.normaliseMetricKey(ENTITLEMENT_MISSING_ACCESS_METRIC_KEY)
    ) {
      return this.detailResult(
        this.getEntitlementComparisonDrilldownLabel(metric),
        this.buildEntitlementComparisonUserDeltaRows(
          [ENTITLEMENT_MISSING_ACCESS_STATUS],
          metric.metricKey
        )
      );
    }

    if (
      key === this.normaliseMetricKey(ENTITLEMENT_UNEXPECTED_ACCESS_METRIC_KEY)
    ) {
      return this.detailResult(
        this.getEntitlementComparisonDrilldownLabel(metric),
        this.buildEntitlementComparisonUserDeltaRows(
          [ENTITLEMENT_UNEXPECTED_ACCESS_STATUS],
          metric.metricKey
        )
      );
    }

    if (key === this.normaliseMetricKey(ENTITLEMENT_OVER_LICENSED_METRIC_KEY)) {
      return this.detailResult(
        this.getEntitlementComparisonDrilldownLabel(metric),
        this.buildEntitlementComparisonUserDeltaRows(
          [ENTITLEMENT_OVER_LICENSED_STATUS],
          metric.metricKey
        )
      );
    }

    return this.detailResult(
      this.getEntitlementComparisonDrilldownLabel(metric),
      this.buildEntitlementComparisonWarningRows(metric.metricKey)
    );
  }

  buildEntitlementComparisonUserDeltaRows(statuses, metricKey) {
    const requestedStatuses = new Set(
      (Array.isArray(statuses) ? statuses : [statuses]).filter(Boolean)
    );

    return (this.entitlementComparison?.userDeltas || [])
      .filter((delta) => requestedStatuses.has(delta?.status))
      .map((delta, index) =>
        this.buildEntitlementComparisonDetailRow(delta, metricKey, index)
      );
  }

  buildEntitlementComparisonDetailRow(delta, metricKey, index) {
    return buildEntitlementComparisonDetailRowHelper({
      cleanMetricDetailDisplayValue: (value, fallback = "") =>
        this.cleanMetricDetailDisplayValue(value, fallback),
      delta,
      getEntitlementComparisonRiskLabel: (status) =>
        this.getEntitlementComparisonRiskLabel(status),
      getMeaningfulMetricDetailValue: (value) =>
        this.getMeaningfulMetricDetailValue(value),
      index,
      metricKey,
      normaliseMetricKey: (value) => this.normaliseMetricKey(value)
    });
  }

  buildEntitlementComparisonWarningRows(metricKey) {
    return buildEntitlementComparisonWarningRowsHelper({
      cleanMetricDetailDisplayValue: (value, fallback = "") =>
        this.cleanMetricDetailDisplayValue(value, fallback),
      getMeaningfulMetricDetailValue: (value) =>
        this.getMeaningfulMetricDetailValue(value),
      metricKey,
      normaliseMetricKey: (value) => this.normaliseMetricKey(value),
      warnings: this.entitlementComparisonWarnings
    });
  }

  getEntitlementComparisonRiskLabel(status) {
    if (status === ENTITLEMENT_OVER_LICENSED_STATUS) {
      return "High";
    }

    if (status === ENTITLEMENT_UNEXPECTED_ACCESS_STATUS) {
      return "Medium";
    }

    if (status === ENTITLEMENT_MISSING_ACCESS_STATUS) {
      return "Low";
    }

    return "Info";
  }

  isPermissionRiskMetric(metricKey, sectionName) {
    const key = this.normaliseMetricKey(metricKey);
    const section = this.normaliseSourceType(sectionName);

    return key.startsWith("permissionrisk") || section === "permissionsets";
  }

  getPermissionRiskDrilldownLabel(metric) {
    const key = this.normaliseMetricKey(metric?.metricKey);

    if (key === "permissionriskhighriskpermissionsetcount") {
      return "High-risk permission sets";
    }

    if (key === "permissionriskhighriskassignmentcount") {
      return "High-risk permission assignments";
    }

    if (key === "permissionriskhighriskprofilegrantcount") {
      return "High-risk profile grants";
    }

    if (key === "permissionriskhighriskpermissionsetassignmentcount") {
      return "High-risk permission set assignments";
    }

    if (key === "permissionriskhighriskpermissionsetgroupassignmentcount") {
      return "High-risk permission set group assignments";
    }

    if (key === "permissionriskpermissionsetgroupvisibilitygapcount") {
      return "Permission Set Group visibility gaps";
    }

    return "Permission risk details";
  }

  isPermissionRiskDetail(detail) {
    return this.isPermissionRiskMetric(detail?.metricKey, detail?.section);
  }

  getPermissionRiskDetailTitle(detail) {
    return this.getScanDetailTitle(detail);
  }

  getPermissionRiskDetailText(detail) {
    const reasonPresentation = this.getPermissionRiskReasonPresentation(detail);
    if (reasonPresentation) {
      return `Affected source: ${reasonPresentation.sourceLabel} | Cause: ${reasonPresentation.cause}. | Next action: ${reasonPresentation.nextAction}`;
    }

    const principalContext = detail.profileName || detail.userType;
    const parts = [
      detail.subjectUsername,
      principalContext,
      detail.apiType
    ].filter(Boolean);

    return parts.join(" | ") || this.getScanDetailSubtitle(detail);
  }

  getPermissionRiskDetailType(detail) {
    const reasonPresentation = this.getPermissionRiskReasonPresentation(detail);
    if (reasonPresentation) {
      return `${reasonPresentation.sourceLabel} source limitation`;
    }

    return (
      detail.loginType ||
      detail.detailType ||
      detail.apiType ||
      this.getSourceObjectLabel(detail.sourceObjectApiName)
    );
  }

  getPermissionRiskReasonPresentation(detail) {
    const reasonCode = String(detail?.apiType || "")
      .trim()
      .toLowerCase();
    const reasonConfig = PERMISSION_RISK_REASON_CONFIG[reasonCode];
    const detailType = String(detail?.detailType || "").trim();
    const metricKey = String(detail?.metricKey || "")
      .trim()
      .toLowerCase();
    const isCoverageDetail =
      Boolean(PERMISSION_RISK_COVERAGE_SOURCE_LABELS[metricKey]) ||
      /source (?:coverage|visibility) gap/iu.test(detailType);
    const looksLikeStableReasonCode = /^[a-z0-9]+(?:_[a-z0-9]+)+$/u.test(
      reasonCode
    );

    if (!reasonConfig && !isCoverageDetail && !looksLikeStableReasonCode) {
      return null;
    }

    const boundedConfig = reasonConfig || PERMISSION_RISK_DEFAULT_REASON_CONFIG;
    return {
      sourceLabel:
        boundedConfig.sourceLabel ||
        this.getPermissionRiskDiagnosticSourceLabel(detail),
      cause: boundedConfig.cause,
      nextAction: boundedConfig.nextAction
    };
  }

  getPermissionRiskDiagnosticSourceLabel(detail) {
    const metricKey = String(detail?.metricKey || "")
      .trim()
      .toLowerCase();
    const metricSourceLabel = PERMISSION_RISK_COVERAGE_SOURCE_LABELS[metricKey];
    if (metricSourceLabel) {
      return metricSourceLabel;
    }

    const sourceObjectKey = String(detail?.sourceObjectApiName || "")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]/gu, "");
    const objectSourceLabel =
      PERMISSION_RISK_DETAIL_SOURCE_LABELS[sourceObjectKey];
    if (objectSourceLabel) {
      return objectSourceLabel;
    }

    const detailType = String(detail?.detailType || "").toLowerCase();
    if (detailType.includes("permission set group")) {
      return "Permission Set Group";
    }
    if (detailType.includes("profile")) {
      return "Profile";
    }
    if (detailType.includes("permission set")) {
      return "Permission Set";
    }

    return "Permission Risk";
  }

  getPermissionRiskDetailSource(detail, title) {
    const sourceRecordName = this.cleanMetricDetailDisplayValue(
      detail.sourceRecordName,
      ""
    );

    if (sourceRecordName && sourceRecordName !== title) {
      return sourceRecordName;
    }

    if (detail.sourceObjectApiName) {
      return this.getSourceObjectLabel(detail.sourceObjectApiName);
    }

    return detail.platform || detail.application || "";
  }

  getPermissionRiskFindingPrincipalContext(detail) {
    return buildPermissionRiskFindingPrincipalContextHelper({
      detail,
      getMeaningfulMetricDetailValue: (value) =>
        this.getMeaningfulMetricDetailValue(value)
    });
  }

  getPermissionRiskFindingSourceDisplay(detail) {
    return buildPermissionRiskFindingSourceDisplayHelper({
      detail,
      getMeaningfulMetricDetailValue: (value) =>
        this.getMeaningfulMetricDetailValue(value),
      getSourceObjectLabel: (value) => this.getSourceObjectLabel(value)
    });
  }

  getPermissionRiskFindingAssignmentDisplay(detail) {
    return buildPermissionRiskFindingAssignmentDisplayHelper({
      detail,
      getMeaningfulMetricDetailValue: (value) =>
        this.getMeaningfulMetricDetailValue(value)
    });
  }

  getPermissionRiskFindingPermissionDisplay(detail) {
    return buildPermissionRiskFindingPermissionDisplayHelper({
      detail,
      getMeaningfulMetricDetailValue: (value) =>
        this.getMeaningfulMetricDetailValue(value)
    });
  }

  getPermissionRiskFindingSourceTypeDisplay(detail) {
    return buildPermissionRiskFindingSourceTypeDisplayHelper({
      detail,
      getMeaningfulMetricDetailValue: (value) =>
        this.getMeaningfulMetricDetailValue(value),
      getSourceObjectLabel: (value) => this.getSourceObjectLabel(value)
    });
  }

  isLicenceGovernanceDetail(detail) {
    return [
      "Package Licence",
      "Paid or Controlled Package Licence",
      "Package Licence Low Availability",
      "Package Licence Expiring Soon",
      "Package Licence Expired",
      "Package Licence Expired or Near Expiry",
      "Permission Set Licence",
      "Permission Set Licence Low Availability",
      "Permission Set Licence Expiring Soon",
      "Permission Set Licence Expired",
      "Salesforce User Licence",
      "Salesforce User Licence Low Availability"
    ].includes(detail.detailType);
  }

  isApiAccessDetail(detail) {
    return [
      "API Enabled User",
      "API Enabled By Profile",
      "API Enabled By Permission Set",
      "API Enabled Admin User",
      "API Enabled Stale User",
      "API Enabled Integration User"
    ].includes(detail.detailType);
  }

  isExternalEndpointDetail(detail) {
    return [
      "Named Credential Endpoint",
      "External Credential",
      "Remote Site Setting Endpoint",
      "Cross-Origin Resource Sharing Origin",
      "Content Security Policy Trusted Site",
      "Hard-Coded Apex Endpoint",
      "External Endpoint Outside Named Credential",
      "HTTP External Endpoint",
      "Broad Cross-Origin Resource Sharing or Content Security Policy Entry"
    ].includes(detail.detailType);
  }

  isSetupAuditDetail(detail) {
    return [
      "Setup Change",
      "Sensitive Setup Change",
      "Admin Setup Change"
    ].includes(detail.detailType);
  }

  isDataExfiltrationDetail(detail) {
    return [
      "Data Permission Exposure",
      "High Risk Data Permission User",
      "Stale or Inactive Data Permission User"
    ].includes(detail.detailType);
  }

  isHealthCheckDetail(detail) {
    return (
      detail.detailType === "Health Check Risk" ||
      this.normaliseMetricKey(detail.metricKey).startsWith("healthcheck")
    );
  }

  isUserSecurityDetail(detail) {
    return [
      "Frozen User",
      "Active Frozen User",
      "System Administrator User",
      "Inactive User",
      "Stale Login User",
      "Administrator Without Recent Login"
    ].includes(detail.detailType);
  }

  formatBoolean(value) {
    if (value === true) {
      return "Yes";
    }

    if (value === false) {
      return "No";
    }

    return "Not captured";
  }

  formatAvailableBoolean(value) {
    return formatAvailableMetricBooleanHelper(value);
  }

  cleanMetricDetailDisplayValue(value, fallback = "") {
    return cleanMetricDetailDisplayValueHelper(value, fallback);
  }

  getMeaningfulMetricDetailValue(value) {
    return getMeaningfulMetricDetailValueHelper(
      value,
      (candidate, fallback = "") =>
        this.cleanMetricDetailDisplayValue(candidate, fallback)
    );
  }

  buildConnectedAppDrilldown() {
    const rows = this.assetSources
      .filter((source) => this.isConnectedAppSource(source))
      .map((source) =>
        this.buildMetricDetailRow({
          id: source.id,
          sourceId: source.id,
          canOpenSource: true,
          title:
            source.sourceRecordName ||
            source.securityAssetName ||
            "Unknown Connected App",
          subtitle: `${source.sourceType || this.getSourceObjectLabel(source.sourceObjectApiName)} | ${source.securityAssetName || "No linked asset"}`,
          status: source.sourceStatus || "Unknown",
          metaOne: source.sourceOrgName || "Current org",
          metaTwo: source.lastSeenAt
            ? this.formatDateTime(source.lastSeenAt)
            : "No last seen date"
        })
      );

    return this.detailResult("Connected apps", rows);
  }

  isConnectedAppSource(source) {
    if (!source) {
      return false;
    }

    return (
      this.normaliseSourceType(source.sourceType) === "connectedapp" ||
      this.normaliseSourceType(source.sourceObjectApiName) === "connectedapp" ||
      this.normaliseSourceType(source.sourceTypeDisplay) === "connectedapp" ||
      this.isOAuthObservedSource(source)
    );
  }

  isOAuthObservedSource(source) {
    if (!source) {
      return false;
    }

    return (
      this.normaliseSourceType(source.sourceObjectApiName) === "oauthtoken" ||
      this.normaliseSourceType(source.sourceType) === "oauthtoken" ||
      this.normaliseSourceType(source.sourceTypeDisplay) === "oauthusage"
    );
  }

  isConnectedAppAsset(asset) {
    if (!asset) {
      return false;
    }

    return [
      asset.assetType,
      asset.assetTypeDisplay,
      asset.type,
      asset.sourceType,
      asset.sourceObjectApiName
    ].some(
      (value) => this.normaliseSourceType(value) === CONNECTED_APPS_SECTION
    );
  }

  isEntitlementsAssetsAsset(asset) {
    return Boolean(asset) && !this.isConnectedAppAsset(asset);
  }

  getConnectedAppInventorySourceType(source) {
    if (this.isOAuthObservedSource(source)) {
      return "OAuth usage observed";
    }

    const sourceType =
      source?.sourceTypeDisplay && source.sourceTypeDisplay !== "Source"
        ? source.sourceTypeDisplay
        : this.getSourceObjectLabel(source?.sourceObjectApiName) ||
          source?.sourceType ||
          source?.sourceObjectApiName;

    return this.cleanMetricDetailDisplayValue(sourceType, "Connected App");
  }

  buildOAuthDrilldown(metricKey) {
    const normalisedMetricKey = this.normaliseMetricKey(metricKey);

    if (normalisedMetricKey === "oauthactivetokencount") {
      return this.detailResult(
        "OAuth grants",
        this.retainedOAuthAuthorisations.map((usage) => ({
          ...this.buildStaticGenericMetricDetailRow({
            id: usage.id,
            title:
              usage.licenceName ||
              usage.securityAssetName ||
              "Unknown OAuth app",
            detail: usage.username || "Unknown user",
            status: usage.usageStatus,
            type: "Observed authorisation",
            date: usage.lastUsedAt ? this.formatDateTime(usage.lastUsedAt) : "",
            risk: usage.riskLevel
          }),
          oauthEvidenceType: usage.oauthEvidenceType
        }))
      );
    }

    if (normalisedMetricKey === "oauthappswithtokenscount") {
      return this.detailResult(
        "Applications with retained OAuth authorisations",
        this.buildRetainedOAuthApplicationDetailRows()
      );
    }

    let rows = this.assetUsages;

    if (metricKey.includes("stale")) {
      rows = rows.filter((usage) => usage.usageStatus === "Stale");
    }

    if (metricKey.includes("inactive")) {
      rows = rows.filter((usage) => usage.userActive === false);
    }

    rows = rows.map((usage) =>
      this.buildMetricDetailRow({
        id: usage.id,
        canOpenSource: false,
        title:
          usage.licenceName || usage.securityAssetName || "Unknown OAuth app",
        subtitle: usage.username || "Unknown user",
        status: usage.usageStatus || "Unknown",
        metaOne: usage.riskLevel || "No risk level",
        metaTwo: usage.lastUsedAt
          ? this.formatDateTime(usage.lastUsedAt)
          : "No last used date"
      })
    );

    return this.detailResult("OAuth usage", rows);
  }

  buildRetainedOAuthApplicationDetailRows() {
    const applicationsByAssetId = new Map();

    this.assetUsages.forEach((usage) => {
      const stableApplicationId = usage?.securityAssetId;

      if (!stableApplicationId) {
        return;
      }

      const existing = applicationsByAssetId.get(stableApplicationId);
      const usageTimestamp = Date.parse(usage?.lastUsedAt);
      const existingTimestamp = Date.parse(existing?.lastUsedAt);

      if (
        !existing ||
        (Number.isFinite(usageTimestamp) &&
          (!Number.isFinite(existingTimestamp) ||
            usageTimestamp > existingTimestamp))
      ) {
        applicationsByAssetId.set(stableApplicationId, usage);
      }
    });

    return Array.from(applicationsByAssetId.entries())
      .sort(([leftId], [rightId]) =>
        String(leftId).localeCompare(String(rightId))
      )
      .map(([stableApplicationId, usage]) =>
        this.buildMetricDetailRow({
          id: stableApplicationId,
          canOpenSource: false,
          title:
            usage.securityAssetName ||
            usage.licenceName ||
            "Unknown OAuth application",
          subtitle: "Retained application",
          status: "Application-level evidence retained",
          metaOne: "User and grant detail not shown",
          metaTwo: usage.lastUsedAt
            ? this.formatDateTime(usage.lastUsedAt)
            : "No observed date"
        })
      );
  }

  buildLoginDetailDrilldown() {
    const rows = (this.dashboard?.details || [])
      .filter((detail) => detail.detailType === "Failed Login User")
      .map((detail) =>
        this.buildMetricDetailRow({
          id: detail.detailId,
          canOpenSource: false,
          title: detail.subjectName || detail.subjectUsername || "Unknown user",
          subtitle: detail.subjectUsername || "Unknown username",
          status: detail.status || "Unknown",
          metaOne: `${this.formatValue(detail.countValue)} failed attempts`,
          metaTwo: detail.lastObservedAt
            ? this.formatDateTime(detail.lastObservedAt)
            : "No observed date"
        })
      );

    return this.detailResult("Users with failed logins", rows);
  }

  buildMetricDetailRow(row) {
    return buildMetricDetailRowHelper(row);
  }

  detailResult(label, rows) {
    return buildMetricDetailResultHelper(label, rows, (value) =>
      this.formatRecordCount(value)
    );
  }

  hasSafeMetricEvidenceInteraction(metric, rows) {
    const metricValue = this.getMetricNumericValue(metric);
    const metricKey = this.normaliseMetricKey(metric?.metricKey);

    if (!metric || metricValue === undefined || metricValue <= 0) {
      return false;
    }

    if (STATIC_UNPINNED_EXTERNAL_ENDPOINT_METRIC_KEYS.has(metric.metricKey)) {
      return false;
    }

    if (
      this.isDirectReconciledMetric(metric.metricKey) &&
      metric.detailAvailabilityState
    ) {
      return (
        this.hasExactRetainedMetricDetail(metric) &&
        (this.isLazyMetricDetailSupported(metric) ||
          (Array.isArray(rows) && rows.length > 0))
      );
    }

    if (
      metricKey === "namedcredentialexternalcredentialcount" &&
      metric.detailAvailabilityState &&
      metric.detailAvailabilityState !== DETAIL_AVAILABILITY_STATE_AVAILABLE
    ) {
      return false;
    }

    if (
      IDENTITY_ACCESS_TRUTH_METRIC_KEYS.has(metricKey) &&
      !this.hasUsableIdentityAccessMetricEvidenceState(metric)
    ) {
      return false;
    }

    if (IDENTITY_ACCESS_AGGREGATE_ONLY_METRIC_KEYS.has(metricKey)) {
      return false;
    }

    if (
      this.isIdentityAccessExactDetailLazyMetric(metricKey) &&
      !this.hasExactRetainedMetricDetail(metric)
    ) {
      return false;
    }

    if (metricKey === "oauthactivetokencount") {
      return (
        this.getMetricScannerFamilyEvidenceState(metric) === "observed" &&
        Array.isArray(rows) &&
        rows.some((row) => this.isIndividualOAuthAuthorisation(row))
      );
    }

    if (
      metricKey === OAUTH_INACTIVE_USER_DISTINCT_METRIC_KEY &&
      !this.hasRetainedInactiveOauthUsageSummaryRows
    ) {
      return false;
    }

    const hasSafeRows = Array.isArray(rows) && rows.length > 0;

    if (this.isConnectedAppMetricKey(metric.metricKey)) {
      return hasSafeRows;
    }

    if (metricKey === "oauthappswithtokenscount") {
      if (!this.hasUsableOAuthApplicationEvidenceState(metric)) {
        return false;
      }

      return Number.isInteger(metricValue) && hasSafeRows;
    }

    if (this.isIntegrationOauthAggregateMetricKey(metric.metricKey)) {
      return hasSafeRows;
    }

    if (
      [
        "sitetotalcount",
        "sitepublicexposurecount",
        "experiencecloudnetworkcount"
      ].includes(metricKey)
    ) {
      return hasSafeRows;
    }

    if (this.isLazyMetricDetailSupported(metric)) {
      return true;
    }

    return hasSafeRows;
  }

  canSelectMetric(metric, rows) {
    return this.hasSafeMetricEvidenceInteraction(metric, rows);
  }

  hasUsableIdentityAccessMetricEvidenceState(metric) {
    const familyKey = this.getMetricScannerFamilyKey(metric);
    const evidenceStates = this.scannerFamilyEvidenceStateByFamilyKey;

    if (!familyKey || !evidenceStates.has(familyKey)) {
      return false;
    }

    return evidenceStates.get(familyKey) === "observed";
  }

  isIdentityAccessExactDetailLazyMetric(metricKey) {
    return IDENTITY_ACCESS_EXACT_DETAIL_LAZY_METRIC_KEYS.has(
      this.normaliseMetricKey(metricKey)
    );
  }

  isDirectReconciledMetric(metricKey) {
    return DIRECT_RECONCILED_DETAIL_METRIC_KEYS.has(String(metricKey || ""));
  }

  hasExactRetainedMetricDetail(metric) {
    if (
      (this.isSessionMetric(metric?.metricKey) ||
        this.isLoginMetric(metric?.metricKey)) &&
      metric?.detailAvailabilityState ===
        DETAIL_AVAILABILITY_STATE_RETENTION_DEPTH_LIMITED &&
      metric?.detailAvailabilityReasonCode ===
        DETAIL_AVAILABILITY_REASON_RETENTION_DEPTH_LIMITED
    ) {
      return true;
    }
    return (
      metric?.detailAvailabilityState === DETAIL_AVAILABILITY_STATE_AVAILABLE &&
      metric?.detailAvailabilityReasonCode ===
        DETAIL_AVAILABILITY_REASON_EXACT_RETAINED_DETAIL
    );
  }

  getIdentityAccessDetailAvailabilityMessage({ metricKey, state, reasonCode }) {
    if (
      state === DETAIL_AVAILABILITY_STATE_AVAILABLE &&
      reasonCode === DETAIL_AVAILABILITY_REASON_EXACT_RETAINED_DETAIL
    ) {
      return "";
    }

    if (
      state === DETAIL_AVAILABILITY_STATE_RETENTION_DEPTH_LIMITED &&
      reasonCode === DETAIL_AVAILABILITY_REASON_RETENTION_DEPTH_LIMITED
    ) {
      if (this.isSessionMetric(metricKey)) {
        return SESSION_RETENTION_LIMIT_MESSAGE;
      }
      if (this.isLoginMetric(metricKey)) {
        return LOGIN_RETENTION_LIMIT_MESSAGE;
      }
      return this.normaliseMetricKey(metricKey) === "usersactivecount"
        ? ACTIVE_USERS_TOP_ISSUES_DETAIL_MESSAGE
        : IDENTITY_ACCESS_RETENTION_DEPTH_LIMITED_MESSAGE;
    }

    if (
      state === DETAIL_AVAILABILITY_STATE_NOT_RETAINED &&
      reasonCode === DETAIL_AVAILABILITY_REASON_NO_RETAINED_EXACT_DETAIL
    ) {
      return IDENTITY_ACCESS_AGGREGATE_ONLY_METRIC_MESSAGE;
    }

    if (
      state === DETAIL_AVAILABILITY_STATE_NOT_ASSESSED &&
      reasonCode === DETAIL_AVAILABILITY_REASON_METRIC_NOT_ASSESSED
    ) {
      return IDENTITY_ACCESS_METRIC_NOT_ASSESSED_MESSAGE;
    }

    if (
      state === DETAIL_AVAILABILITY_STATE_UNAVAILABLE &&
      reasonCode === DETAIL_AVAILABILITY_REASON_RETAINED_DETAIL_MISMATCH
    ) {
      return IDENTITY_ACCESS_RETAINED_DETAIL_MISMATCH_MESSAGE;
    }

    if (
      state === DETAIL_AVAILABILITY_STATE_UNAVAILABLE &&
      reasonCode === DETAIL_AVAILABILITY_REASON_SCANNER_FAMILY_UNAVAILABLE
    ) {
      return IDENTITY_ACCESS_EXACT_DETAIL_UNAVAILABLE_MESSAGE;
    }

    return IDENTITY_ACCESS_EXACT_DETAIL_UNAVAILABLE_MESSAGE;
  }

  get hasRetainedInactiveOauthUsageSummaryRows() {
    return this.dashboard?.hasRetainedInactiveOauthUsageSummaryRows === true;
  }

  isLazyMetricDetailSupported(metric) {
    if (!metric || this.isConnectedAppMetricKey(metric.metricKey)) {
      return false;
    }

    if (STATIC_UNPINNED_EXTERNAL_ENDPOINT_METRIC_KEYS.has(metric.metricKey)) {
      return false;
    }

    const key = this.normaliseMetricKey(metric.metricKey);
    const section = this.normaliseSourceType(metric.section);

    if (this.isHealthCheckRiskMetric(metric.metricKey)) {
      return true;
    }

    if (this.isHealthCheckHighRiskMetric(metric.metricKey)) {
      return this.hasExactScanDetailRows(metric.metricKey);
    }

    if (this.isEntitlementComparisonMetric(metric.metricKey)) {
      return false;
    }

    if (this.isPermissionRiskMetric(metric.metricKey, metric.section)) {
      return true;
    }

    if (
      [
        "oauthappswithtokenscount",
        "oauthstaletokencount",
        "sitetotalcount",
        "sitepublicexposurecount",
        "experiencecloudnetworkcount"
      ].includes(key)
    ) {
      return true;
    }

    if (IDENTITY_ACCESS_SAFE_LAZY_METRIC_KEYS.has(key)) {
      return true;
    }

    return (
      section === "licences" ||
      key === "namedcredentialtotalcount" ||
      key === "namedcredentialexternalcredentialcount" ||
      key.startsWith("apiaccess") ||
      key.startsWith("externalendpoints") ||
      key.startsWith("setupaudit") ||
      key.startsWith("dataexfiltration") ||
      key.startsWith("packagelicence") ||
      key.startsWith("permissionsetlicence") ||
      key.startsWith("salesforceuserlicence")
    );
  }

  getMetricDetailBadge(metric, rows) {
    if (this.normaliseMetricKey(metric?.metricKey) === "usersactivecount") {
      return this.formatRecordCount(this.getMetricTotalValue(metric));
    }

    return this.formatRecordCount(rows.length);
  }

  getAggregateOnlyMetricMessage(metric, rows) {
    const metricValue = this.getMetricNumericValue(metric);
    const metricKey = this.normaliseMetricKey(metric?.metricKey);

    if (!metric || metricValue === undefined || metricValue <= 0) {
      return "";
    }

    if (
      IDENTITY_ACCESS_TRUTH_METRIC_KEYS.has(metricKey) &&
      !this.hasUsableIdentityAccessMetricEvidenceState(metric)
    ) {
      return "";
    }

    if (
      metricKey === OAUTH_INACTIVE_USER_DISTINCT_METRIC_KEY &&
      !this.hasRetainedInactiveOauthUsageSummaryRows
    ) {
      return this.dashboard?.hasRetainedInactiveOauthUsageSummaryRows === false
        ? OAUTH_INACTIVE_USER_USAGE_SUMMARY_NOT_RETAINED_MESSAGE
        : OAUTH_INACTIVE_USER_USAGE_SUMMARY_AVAILABILITY_UNKNOWN_MESSAGE;
    }

    if (this.isIdentityAccessExactDetailLazyMetric(metricKey)) {
      return this.getIdentityAccessDetailAvailabilityMessage({
        metricKey: metric.metricKey,
        state: metric.detailAvailabilityState,
        reasonCode: metric.detailAvailabilityReasonCode
      });
    }

    if (IDENTITY_ACCESS_AGGREGATE_ONLY_METRIC_KEYS.has(metricKey)) {
      return IDENTITY_ACCESS_AGGREGATE_ONLY_METRIC_MESSAGE;
    }

    if (metricKey === "oauthactivetokencount") {
      if (!this.retainedOAuthAuthorisations.length) {
        return this.latestScan.effectiveEvidenceLevel === "TopIssues"
          ? "The configured evidence level did not retain OAuth authorisation rows for this scan."
          : "No retained OAuth authorisation rows are available for this scan.";
      }

      return this.getOAuthAuthorisationRetentionMessage(metric);
    }

    if (metricKey === "oauthappswithtokenscount") {
      const evidenceStateLimitation =
        this.getOAuthApplicationEvidenceStateLimitation(metric);

      if (evidenceStateLimitation) {
        return evidenceStateLimitation;
      }

      if (Array.isArray(rows) && rows.length > 0) {
        return "";
      }

      return OAUTH_APPLICATION_DETAIL_NOT_RETAINED_MESSAGE;
    }

    if (
      !this.isConnectedAppMetricKey(metric.metricKey) &&
      !this.isIntegrationOauthAggregateMetricKey(metric.metricKey)
    ) {
      return "";
    }

    return Array.isArray(rows) && rows.length > 0
      ? ""
      : AGGREGATE_ONLY_METRIC_MESSAGE;
  }

  hasUsableOAuthApplicationEvidenceState(metric) {
    return this.getMetricScannerFamilyEvidenceState(metric) === "observed";
  }

  getOAuthApplicationEvidenceStateLimitation(metric) {
    const evidenceState = this.getMetricScannerFamilyEvidenceState(metric);

    if (evidenceState === "observed" || evidenceState === "zero_observed") {
      return "";
    }

    if (evidenceState === "scanner_error") {
      const diagnostic = this.getScannerFamilyDiagnostic(
        this.getMetricScannerFamilyKey(metric),
        evidenceState
      );

      return (
        diagnostic?.evidenceLimitation ||
        diagnostic?.message ||
        METRIC_CSV_SCANNER_FAMILY_CAVEAT_CONFIG.scanner_error
      );
    }

    const diagnostic = this.getScannerFamilyDiagnostic(
      this.getMetricScannerFamilyKey(metric),
      evidenceState
    );

    if (diagnostic?.evidenceLimitation) {
      return diagnostic.evidenceLimitation;
    }

    if (evidenceState === "unavailable") {
      return "Unavailable — the source query was unavailable.";
    }

    return (
      METRIC_SCANNER_FAMILY_STATE_CONFIG[evidenceState]?.label ||
      METRIC_SCANNER_FAMILY_STATE_CONFIG.unknown.label
    );
  }

  getMetricSectionName(metric) {
    if (this.isHealthCheckMetric(metric?.metricKey)) {
      return "Health Check";
    }

    return metric?.section || "Other";
  }

  getMetricLabel(metric) {
    const key = this.normaliseMetricKey(metric?.metricKey);

    if (key === "healthcheckscore") {
      return "Health Check Score";
    }

    if (key === "healthcheckriskcount") {
      return this.hasCorrectedHealthCheckCountSemantics(metric)
        ? "Finding-eligible Health Check risks"
        : "Health Check count (legacy definition)";
    }

    if (key === "healthcheckhighriskcount") {
      return this.hasCorrectedHealthCheckCountSemantics(metric)
        ? "High-category Health Check risks"
        : "Health Check high-risk count (legacy definition)";
    }

    if (key === "oauthactivetokencount") {
      return "Retained OAuth grant records requiring review";
    }

    if (key === "oauthstaletokencount") {
      return "Retained OAuth grants without recent observed use";
    }

    if (key === "oauthappswithtokenscount") {
      return "Applications with retained OAuth authorisations";
    }

    if (key === "oauthinactiveuserauthorizedusercount") {
      return "Inactive or frozen users with retained OAuth authorisations requiring review";
    }

    if (key === "oauthinactiveuserappauthorizationcount") {
      return "Retained OAuth authorisation records for inactive or frozen users";
    }

    if (key === "identitypolicycheckedcount") {
      return "Policy sources checked";
    }

    if (key === "identitymfasensitivepermissioncount") {
      return "Sensitive permission grants";
    }

    if (key === "identityuserswithbroadloginriskcount") {
      return "Users requiring assurance review";
    }

    if (key === "identitypolicydriftcount") {
      return "Policy drift reviews";
    }

    if (key === "delegatedadmingroupcount") {
      return "Delegated admin groups";
    }

    if (key === "delegatedadminactivemembercount") {
      return "Active delegated admin members";
    }

    if (key === "delegatedadmingrantcount") {
      return "Delegated admin grants";
    }

    if (key === "delegatedadminriskcount") {
      return "Delegated admin review items";
    }

    if (key === "loginaccesscheckedcount") {
      return "Login access sources checked";
    }

    if (key === "loginaccessgrantcount") {
      return "Observed login access grants";
    }

    if (key === "loginaccessactiveusergrantcount") {
      return "Active users with grants";
    }

    if (key === "loginaccessreviewrequiredcount") {
      return "Login access reviews required";
    }

    if (key === "loginsfailedcount") {
      return "Failed login attempts";
    }

    if (key === "loginsuserswithfailedlogincount") {
      return "Users with failed logins";
    }

    if (key === "apiaccessuserswithapienabledcount") {
      return "API enabled users";
    }

    if (key === "apiaccessprofilesourceusercount") {
      return "Users with API access from profiles";
    }

    if (key === "apiaccesspermissionsetsourceusercount") {
      return "Users with API access from permission sets";
    }

    if (key === "apiaccessadminusercount") {
      return "Admin users with API access";
    }

    if (key === "apiaccessstaleorneverloginusercount") {
      return "Stale users with API access";
    }

    if (key === "apiaccessintegrationusercount") {
      return "Integration users with API access";
    }

    if (key === "packagelicencestrackedcount") {
      return "Tracked package licence capacity";
    }

    if (key === "packagelicenceslowavailablecount") {
      return "Low availability package licences";
    }

    if (key === "packagelicencesexpiringsooncount") {
      return "Package licences expiring soon";
    }

    if (key === "packagelicencesexpiredcount") {
      return "Expired package licences";
    }

    if (key === "permissionsetlicencestotalcount") {
      return "Tracked permission set licences";
    }

    if (key === "permissionsetlicenceslowavailablecount") {
      return "Low availability permission set licences";
    }

    if (key === "permissionsetlicencesexpiringsooncount") {
      return "Permission set licences expiring soon";
    }

    if (key === "permissionsetlicencesexpiredcount") {
      return "Expired permission set licences";
    }

    if (key === "salesforceuserlicencestotalcount") {
      return "Tracked Salesforce user licences";
    }

    if (key === "salesforceuserlicenceslowavailablecount") {
      return "Low availability Salesforce user licences";
    }

    return (
      metric?.metricLabel || metric?.label || metric?.metricKey || "Metric"
    );
  }

  hasCorrectedHealthCheckCountSemantics(metric) {
    return String(metric?.evidence || "").includes(
      "HC_COUNT_SEMANTICS=NONCOMPLIANT_V2"
    );
  }

  buildMetricHelpText({ metric, sectionName, metricLabel }) {
    const helpDefinition = this.buildMetricHelpDefinition(metric, sectionName);
    const meaning =
      helpDefinition.meaning ||
      `Latest stored value for ${metricLabel || "this metric"}.`;
    const currentInterpretation = this.getMetricHelpInterpretation(
      metric,
      helpDefinition
    );
    const explainability = this.buildMetricExplainability({
      metric,
      sectionName,
      helpDefinition
    });

    const helpText = this.buildExplainabilityHelpText({
      measures: meaning,
      currentState: currentInterpretation,
      explainability
    });

    return this.isSetupAuditLowerBoundMetric(metric)
      ? `${helpText} Evidence limitation: ${SETUP_AUDIT_LOWER_BOUND_LIMITATION}`
      : helpText;
  }

  buildComparisonHelpText({
    measures,
    currentState,
    limit,
    observatoryValueAdd
  }) {
    return this.buildExplainabilityHelpText({
      measures,
      currentState,
      explainability: this.buildComparisonExplainability(
        limit,
        observatoryValueAdd
      )
    });
  }

  buildExplainabilityHelpText({ measures, currentState, explainability }) {
    return [
      this.formatHelpSentence("Measures", measures),
      this.formatHelpSentence("Source", explainability?.source),
      this.formatHelpSentence("Alignment", explainability?.alignmentType),
      this.formatHelpSentence(
        "Alignment reference",
        explainability?.alignmentReference
      ),
      this.formatHelpSentence("Coverage", explainability?.coverageStatus),
      this.formatHelpSentence("Posture", explainability?.postureStatus),
      this.formatHelpSentence("Current state", currentState),
      this.formatHelpSentence(
        "Verify path",
        explainability?.salesforceSetupPath
      ),
      this.formatHelpSentence("Limit", explainability?.limitation),
      this.formatHelpSentence(
        "Observatory adds",
        explainability?.observatoryValueAdd
      )
    ]
      .filter(Boolean)
      .join(" ");
  }

  buildMetricHelpDefinition(metric, sectionName) {
    const metricKey = this.normaliseMetricKey(metric?.metricKey);
    const sectionKey = this.normaliseSourceType(sectionName);

    return {
      ...this.buildFallbackMetricHelpDefinition(sectionName),
      ...(METRIC_HELP_BY_SECTION[sectionKey] || {}),
      ...(METRIC_HELP_BY_KEY[metricKey] || {})
    };
  }

  buildMetricExplainability({ metric, sectionName, helpDefinition }) {
    const definition =
      helpDefinition || this.buildMetricHelpDefinition(metric, sectionName);
    const alignmentType =
      definition.alignmentType || EXPLAINABILITY_ALIGNMENT_PENDING_SBS_MAPPING;

    return {
      source: definition.source,
      alignmentType,
      alignmentReference:
        definition.alignmentReference ||
        (alignmentType === EXPLAINABILITY_ALIGNMENT_EXTENDED_CHECK
          ? EXPLAINABILITY_ALIGNMENT_EXTENDED_CHECK
          : EXPLAINABILITY_ALIGNMENT_REFERENCE_NOT_MAPPED),
      coverageStatus:
        definition.coverageStatus ||
        (alignmentType === EXPLAINABILITY_ALIGNMENT_EXTENDED_CHECK
          ? EXPLAINABILITY_COVERAGE_EXTENDED_CHECK
          : EXPLAINABILITY_COVERAGE_NOT_COVERED),
      postureStatus: this.resolveMetricExplainabilityPostureStatus(
        metric,
        definition
      ),
      salesforceSetupPath:
        definition.salesforceSetupPath || definition.validation,
      limitation: definition.limitation || definition.caveat,
      observatoryValueAdd:
        definition.observatoryValueAdd ||
        this.getDefaultMetricObservatoryValueAdd(sectionName)
    };
  }

  buildComparisonExplainability(limitation, observatoryValueAdd) {
    return {
      source: COMPARISON_HELP_SOURCE,
      alignmentType: EXPLAINABILITY_ALIGNMENT_EXTENDED_CHECK,
      alignmentReference: EXPLAINABILITY_ALIGNMENT_EXTENDED_CHECK,
      coverageStatus: EXPLAINABILITY_COVERAGE_EXTENDED_CHECK,
      postureStatus:
        this.hasReadyComparison || this.isSelectedComparisonReady
          ? EXPLAINABILITY_POSTURE_AVAILABLE
          : EXPLAINABILITY_POSTURE_NOT_DETERMINED,
      salesforceSetupPath: COMPARISON_HELP_VALIDATION,
      limitation,
      observatoryValueAdd
    };
  }

  buildFallbackMetricHelpDefinition(sectionName) {
    return {
      source: `${sectionName || "Security Observatory"} scanner output stored in Security_Metric__c`,
      validation:
        "review the latest scan details and Security_Scan_Detail__c rows in this dashboard",
      zeroMeaning:
        "Zero means the scanner returned no matching records for this metric.",
      caveat:
        "The result applies only to the source and coverage represented by the latest stored scan.",
      observatoryValueAdd:
        "Adds stored, sanitised Observatory evidence and drill-down for this source area."
    };
  }

  formatHelpSentence(label, value) {
    if (!value) {
      return undefined;
    }

    return `${label}: ${this.ensureSentence(value)}`;
  }

  ensureSentence(value) {
    const text = String(value || "").trim();

    if (!text) {
      return "";
    }

    return /[.!?]$/.test(text) ? text : `${text}.`;
  }

  getDefaultMetricObservatoryValueAdd(sectionName) {
    const sectionKey = this.normaliseSourceType(sectionName);

    return (
      METRIC_OBSERVATORY_VALUE_ADD_BY_SECTION[sectionKey] ||
      "Adds stored, sanitised Observatory evidence and drill-down for this source area."
    );
  }

  resolveMetricExplainabilityPostureStatus(metric, helpDefinition) {
    if (helpDefinition?.postureStatus) {
      return helpDefinition.postureStatus;
    }

    const helpState = this.getMetricHelpState(metric);
    return helpState === "unavailable" || helpState === "partial"
      ? EXPLAINABILITY_POSTURE_NOT_DETERMINED
      : EXPLAINABILITY_POSTURE_AVAILABLE;
  }

  getMetricHelpState(metric) {
    if (!metric) {
      return "unavailable";
    }

    const sourceMessage = [
      metric?.evidence,
      metric?.recommendation,
      metric?.textValue
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();

    if (
      sourceMessage.includes("unavailable") ||
      sourceMessage.includes("could not be queried") ||
      sourceMessage.includes("could not be inspected")
    ) {
      return "unavailable";
    }

    if (
      sourceMessage.includes("partial") ||
      sourceMessage.includes("limited") ||
      sourceMessage.includes("incomplete") ||
      sourceMessage.includes("coverage gap")
    ) {
      return "partial";
    }

    if (this.getMetricNumericValue(metric) === 0) {
      return "zero";
    }

    return "observed";
  }

  normaliseMetricKeyForScannerFamily(value) {
    return String(value || "")
      .trim()
      .toLowerCase()
      .replace(/[-\s]+/g, "_");
  }

  getMetricScannerFamilyKey(metric) {
    const metricKey = this.normaliseMetricKeyForScannerFamily(
      metric?.metricKey
    );

    if (!metricKey) {
      return null;
    }

    const mappingRule = METRIC_SCANNER_FAMILY_RULES.find((rule) =>
      this.matchesMetricScannerFamilyRule(metricKey, rule)
    );

    return mappingRule?.familyKey || null;
  }

  matchesMetricScannerFamilyRule(metricKey, rule) {
    if (!rule) {
      return false;
    }

    if ((rule.exactMetricKeys || []).includes(metricKey)) {
      return true;
    }

    return (rule.prefixes || []).some((prefix) => metricKey.startsWith(prefix));
  }

  getMetricScannerFamilyEvidenceState(metric) {
    const familyKey = this.getMetricScannerFamilyKey(metric);

    if (!familyKey) {
      return null;
    }

    return (
      this.scannerFamilyEvidenceStateByFamilyKey.get(familyKey) || "unknown"
    );
  }

  getSourceScannerFamilyKey({ source, selectedSourceAsset } = {}) {
    const candidateGroups = [
      [source?.sourceType, source?.sourceTypeDisplay],
      [source?.sourceObjectApiName],
      [source?.assetType, selectedSourceAsset?.assetType]
    ];

    for (const candidates of candidateGroups) {
      const familyKey = this.findSourceScannerFamilyKey(candidates);

      if (familyKey) {
        return familyKey;
      }
    }

    return null;
  }

  findSourceScannerFamilyKey(candidates = []) {
    const normalisedCandidates = candidates
      .map((candidate) => this.normaliseSourceScannerFamilyCandidate(candidate))
      .filter(Boolean);

    if (normalisedCandidates.length === 0) {
      return null;
    }

    const mappingRule = SOURCE_SCANNER_FAMILY_RULES.find((rule) =>
      normalisedCandidates.some((candidate) =>
        (rule.values || []).includes(candidate)
      )
    );

    return mappingRule?.familyKey || null;
  }

  normaliseSourceScannerFamilyCandidate(value) {
    return String(value || "")
      .trim()
      .toLowerCase()
      .replace(/&/gu, "and")
      .replace(/[^a-z0-9]/gu, "");
  }

  buildMetricEvidenceStateBadge(metric) {
    const evidenceState = this.getMetricScannerFamilyEvidenceState(metric);
    const familyKey = this.getMetricScannerFamilyKey(metric);
    const familyStatus = familyKey
      ? this.scannerFamilyStatusByFamilyKey.get(familyKey)
      : null;
    const isLimited =
      ["observed", "zero_observed"].includes(evidenceState) &&
      (this.isOAuthAuthorisationRetentionLimited(metric) ||
        ((this.isSessionMetric(metric?.metricKey) ||
          this.isLoginMetric(metric?.metricKey)) &&
          this.getMetricNumericValue(metric) > 0 &&
          metric?.detailAvailabilityState ===
            DETAIL_AVAILABILITY_STATE_RETENTION_DEPTH_LIMITED &&
          metric?.detailAvailabilityReasonCode ===
            DETAIL_AVAILABILITY_REASON_RETENTION_DEPTH_LIMITED));
    const metricKey = this.normaliseMetricKey(metric?.metricKey);
    const baseMetadata = {
      hasEvidenceStateBadge: false,
      evidenceStateLabel: null,
      evidenceStateTitle: null,
      evidenceStateClass: null,
      evidenceState: null,
      safeReasonCode: familyStatus?.safeReasonCode || null,
      iconName: null,
      showEvidenceIcon: false,
      cardStateClass: "metric-state-normal",
      evidenceStateDataId: metricKey
        ? `metric-evidence-state-${metricKey}`
        : null
    };

    if (!evidenceState) {
      return baseMetadata;
    }

    if (["observed", "zero_observed"].includes(evidenceState) && !isLimited) {
      return {
        ...baseMetadata,
        evidenceState
      };
    }

    const config =
      METRIC_SCANNER_FAMILY_STATE_CONFIG[evidenceState] ||
      METRIC_SCANNER_FAMILY_STATE_CONFIG.unknown;
    const diagnostic = this.getScannerFamilyDiagnostic(
      familyKey,
      evidenceState
    );

    const isUnavailable = ["scanner_error", "unavailable", "unknown"].includes(
      evidenceState
    );
    const isNotAssessed = ["not_returned", "unsupported", "skipped"].includes(
      evidenceState
    );

    return {
      ...baseMetadata,
      hasEvidenceStateBadge: false,
      evidenceState,
      evidenceStateLabel: isLimited
        ? "Limited"
        : diagnostic?.metricLabel || config.label,
      evidenceStateTitle:
        isLimited && this.isOAuthAuthorisationRetentionLimited(metric)
          ? this.getOAuthAuthorisationRetentionMessage(metric)
          : isLimited &&
              (this.isSessionMetric(metric?.metricKey) ||
                this.isLoginMetric(metric?.metricKey)) &&
              metric?.detailAvailabilityState ===
                DETAIL_AVAILABILITY_STATE_RETENTION_DEPTH_LIMITED
            ? this.isLoginMetric(metric?.metricKey)
              ? LOGIN_RETENTION_LIMIT_MESSAGE
              : SESSION_RETENTION_LIMIT_MESSAGE
            : diagnostic?.message || config.title,
      evidenceStateClass: config.className,
      iconName: isLimited
        ? "utility:warning"
        : isUnavailable
          ? "utility:error"
          : "utility:dash",
      showEvidenceIcon: isLimited || isUnavailable || isNotAssessed,
      cardStateClass: isLimited
        ? "metric-state-limited"
        : isUnavailable
          ? "metric-state-unavailable"
          : "metric-state-not-assessed"
    };
  }

  getMetricHelpInterpretation(metric, helpDefinition) {
    const helpState = this.getMetricHelpState(metric);

    if (helpState === "unavailable") {
      return "Unavailable; the source did not provide a reliable result.";
    }

    if (helpState === "partial") {
      return "Partial; treat the result as degraded source coverage.";
    }

    if (helpState === "zero") {
      return helpDefinition.zeroMeaning;
    }

    return "Observed or derived from the latest stored scanner output for this source.";
  }

  getSectionDescription(sectionName) {
    const sectionKey = this.normaliseSourceType(sectionName);

    if (sectionKey === "identity") {
      return "Salesforce-side identity policy visibility, delegated admin exposure and login access review metrics.";
    }

    if (sectionKey === "licences") {
      return "Package, permission set and Salesforce user licence capacity, plus entitlement policy comparison preview, from the latest scan.";
    }

    return undefined;
  }

  getMetricSectionKey(sectionName) {
    const normalisedSectionName = this.normaliseSourceType(sectionName);
    return normalisedSectionName || "other";
  }

  formatMetricCountLabel(metricCount) {
    return metricCount === 1 ? "1 metric" : `${metricCount} metrics`;
  }

  isHealthCheckMetric(metricKey) {
    return this.normaliseMetricKey(metricKey).startsWith("healthcheck");
  }

  buildComparisonPresentationResult(result) {
    if (!isComparisonReadyHelper(result)) {
      return result;
    }

    const metricDeltas = (result?.metricDeltas || []).filter(
      (delta) =>
        delta?.direction &&
        delta.direction !== "Unchanged" &&
        !this.isHealthCheckScorePresentation(delta)
    );

    return {
      ...result,
      metricDeltaCount: metricDeltas.length,
      metricDeltas
    };
  }

  isHealthCheckScorePresentation(metric) {
    return [metric?.metricKey, metric?.label, metric?.metricLabel].some(
      (value) =>
        HEALTH_CHECK_SCORE_METRIC_KEYS.has(this.normaliseMetricKey(value))
    );
  }

  isHealthCheckRiskMetric(metricKey) {
    return this.normaliseMetricKey(metricKey) === "healthcheckriskcount";
  }

  isHealthCheckHighRiskMetric(metricKey) {
    return this.normaliseMetricKey(metricKey) === "healthcheckhighriskcount";
  }

  hasExactScanDetailRows(metricKey) {
    const requestedMetricKey = this.normaliseMetricKey(metricKey);

    return (this.dashboard?.details || []).some(
      (detail) =>
        this.normaliseMetricKey(detail.metricKey) === requestedMetricKey
    );
  }

  getMetricTotalValue(metric) {
    const parsedValue = this.getMetricNumericValue(metric);

    if (parsedValue !== undefined) {
      return parsedValue;
    }

    return 0;
  }

  formatMetricDisplayValue(metric) {
    const evidenceState = this.getMetricScannerFamilyEvidenceState(metric);
    const familyKey = this.getMetricScannerFamilyKey(metric);
    const familyStatus = familyKey
      ? this.scannerFamilyStatusByFamilyKey.get(familyKey)
      : null;
    const evidenceStateConfig = evidenceState
      ? METRIC_SCANNER_FAMILY_STATE_CONFIG[evidenceState]
      : null;

    if (
      evidenceState === "unavailable" &&
      familyStatus?.safeReasonCode === "capacity_truncated"
    ) {
      return (
        this.getScannerFamilyDiagnostic(familyKey, evidenceState)
          ?.metricLabel ||
        evidenceStateConfig?.label ||
        SOURCE_NO_VALUE_METRIC_MESSAGE
      );
    }

    const parsedValue = this.getMetricNumericValue(metric);

    if (parsedValue !== undefined) {
      return this.formatValue(parsedValue);
    }

    if (
      evidenceStateConfig &&
      !["observed", "zero_observed"].includes(evidenceState)
    ) {
      return (
        this.getScannerFamilyDiagnostic(
          this.getMetricScannerFamilyKey(metric),
          evidenceState
        )?.metricLabel || evidenceStateConfig.label
      );
    }

    return SOURCE_NO_VALUE_METRIC_MESSAGE;
  }

  // eslint-disable-next-line consistent-return
  getMetricNumericValue(metric) {
    const candidates = [
      metric?.numberValue,
      metric?.count,
      metric?.value,
      metric?.numericValue,
      metric?.total,
      metric?.recordCount,
      metric?.displayValue
    ];

    for (const candidate of candidates) {
      const parsedValue = this.parseMetricNumber(candidate);

      if (parsedValue !== undefined) {
        return parsedValue;
      }
    }
  }

  parseMetricNumber(value) {
    if (typeof value === "number" && Number.isFinite(value)) {
      return value;
    }

    if (value === null || value === undefined || value === "") {
      return undefined;
    }

    const match = String(value)
      .replace(/,/g, "")
      .match(/-?\d+(\.\d+)?/u);

    if (!match) {
      return undefined;
    }

    const parsedValue = Number(match[0]);
    return Number.isFinite(parsedValue) ? parsedValue : undefined;
  }

  formatRecordCount(count) {
    return count === 1 ? "1 record" : `${count} records`;
  }

  getIsoDateStamp() {
    return getIsoDateStampHelper();
  }

  sanitiseFileNameSegment(value) {
    return sanitiseFileNameSegmentHelper(value);
  }

  normaliseMetricKey(value) {
    return String(value || "")
      .toLowerCase()
      .replace(/[^a-z0-9]/g, "");
  }

  classifyHealthCheckStatusFromText(...values) {
    const combinedText = values.filter(Boolean).join(" ").toLowerCase();

    if (
      combinedText.includes(
        `classification=${HEALTH_CHECK_CLASSIFICATION_NAMED_CREDENTIAL_MISSING.toLowerCase()}`
      )
    ) {
      return HEALTH_CHECK_CLASSIFICATION_NAMED_CREDENTIAL_MISSING;
    }

    if (
      combinedText.includes(
        `classification=${HEALTH_CHECK_CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED.toLowerCase()}`
      ) ||
      combinedText.includes(
        "re-authenticate the security_observatory_self external credential principal"
      ) ||
      combinedText.includes("auth required")
    ) {
      return HEALTH_CHECK_CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED;
    }

    if (
      combinedText.includes(
        `classification=${HEALTH_CHECK_CLASSIFICATION_FORBIDDEN.toLowerCase()}`
      ) ||
      combinedText.includes("permission review required")
    ) {
      return HEALTH_CHECK_CLASSIFICATION_FORBIDDEN;
    }

    if (
      combinedText.includes(
        `classification=${HEALTH_CHECK_CLASSIFICATION_UNKNOWN.toLowerCase()}`
      )
    ) {
      return HEALTH_CHECK_CLASSIFICATION_UNKNOWN;
    }

    return combinedText
      ? HEALTH_CHECK_CLASSIFICATION_UNAVAILABLE
      : HEALTH_CHECK_CLASSIFICATION_UNKNOWN;
  }

  isHealthCheckActionableSetupStatus(status) {
    if (!status) {
      return false;
    }

    if (status.warnBeforeScan === true) {
      return true;
    }

    const classification = status.classification;

    if (
      classification === HEALTH_CHECK_CLASSIFICATION_NAMED_CREDENTIAL_MISSING ||
      classification ===
        HEALTH_CHECK_CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED ||
      classification === HEALTH_CHECK_CLASSIFICATION_FORBIDDEN
    ) {
      return true;
    }

    if (classification !== HEALTH_CHECK_CLASSIFICATION_UNAVAILABLE) {
      return false;
    }

    const statusText = [status.stateLabel, status.detailLabel, status.message]
      .map((value) => String(value || "").toLowerCase())
      .join(" ");

    return [
      "setup",
      "auth",
      "authenticate",
      "credential",
      "principal",
      "permission",
      "configure",
      "configuration"
    ].some((setupSignal) => statusText.includes(setupSignal));
  }

  getFallbackHealthCheckDetailLabel(classification) {
    if (
      classification === HEALTH_CHECK_CLASSIFICATION_NAMED_CREDENTIAL_MISSING
    ) {
      return "Setup required";
    }

    if (
      classification === HEALTH_CHECK_CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED
    ) {
      return "Auth required";
    }

    if (classification === HEALTH_CHECK_CLASSIFICATION_FORBIDDEN) {
      return "Permission review required";
    }

    if (classification === HEALTH_CHECK_CLASSIFICATION_UNKNOWN) {
      return "Setup visibility unconfirmed";
    }

    return "Review required";
  }

  isHealthCheckAvailabilityFinding(finding) {
    return (
      this.normaliseMetricKey(finding?.findingKey).startsWith(
        "healthcheckavailability"
      ) ||
      (this.normaliseMetricKey(finding?.category) === "healthcheck" &&
        this.normaliseMetricKey(finding?.sourceObjectApiName) ===
          "securityhealthcheck")
    );
  }

  normaliseSourceType(value) {
    const normalised = String(value || "")
      .toLowerCase()
      .replace(/[^a-z0-9]/g, "");

    if (
      normalised === "connectedapps" ||
      normalised === "connectedapplication" ||
      normalised === "connectedapp"
    ) {
      return CONNECTED_APPS_SECTION;
    }

    if (normalised === "packagelicense" || normalised === "packagelicence") {
      return "packagelicense";
    }

    if (
      normalised === "licence" ||
      normalised === "licences" ||
      normalised === "license" ||
      normalised === "licenses"
    ) {
      return "licences";
    }

    return normalised;
  }

  findDashboardMetricByKeys(metricKeys) {
    return this.findMetricInCollection(
      this.dashboard?.metrics || [],
      metricKeys
    );
  }

  findMetricInCollection(metrics, metricKeys) {
    const keys = Array.isArray(metricKeys) ? metricKeys : [metricKeys];
    const requestedKeys = new Set(
      keys.map((key) => this.normaliseMetricKey(key)).filter(Boolean)
    );

    if (!requestedKeys.size) {
      return undefined;
    }

    return (metrics || []).find((metric) =>
      requestedKeys.has(this.normaliseMetricKey(metric?.metricKey))
    );
  }

  findMetricByKey(metricKey) {
    const requestedMetricKey = this.normaliseMetricKey(metricKey);

    if (!requestedMetricKey) {
      return undefined;
    }

    for (const section of this.sections) {
      const metric = section.metrics.find(
        (item) => this.normaliseMetricKey(item.metricKey) === requestedMetricKey
      );

      if (metric?.canSelect) {
        return metric;
      }
    }

    return undefined;
  }

  openMetricDetails(event) {
    const metricKey =
      event.currentTarget.dataset.metricKey || event.currentTarget.dataset.key;

    if (!metricKey || event.currentTarget.disabled) {
      return;
    }

    this.openMetricDetailsByKey(metricKey);
  }

  handleComparisonStatSelect(event) {
    const targetId = event.currentTarget?.dataset?.targetId;

    if (!targetId) {
      return;
    }

    this.scrollToDashboardTarget(targetId);
  }

  handleComparisonMetricHighlightSelect(event) {
    const metricKey = event.currentTarget?.dataset?.metricKey;
    const comparison = event.currentTarget?.dataset?.id?.startsWith(
      "selected-comparison"
    )
      ? this.selectedComparisonPresentationResult
      : this.comparisonPresentationResult;

    if (
      !metricKey ||
      !comparison?.currentScanId ||
      comparison.currentScanId !== this.dashboard?.latestScan?.scanId
    ) {
      return;
    }

    this.openMetricDetailsByKey(metricKey);
  }

  handleComparisonFindingHighlightSelect(event) {
    const findingId = event.currentTarget?.dataset?.findingId;

    if (!findingId) {
      return;
    }

    this.openFindingDrawerById(findingId);
  }

  handleIntegrationSurfaceMetricSelect(event) {
    const metricKey = event.detail?.metricKey;

    if (!metricKey) {
      return;
    }

    this.openMetricDetailsByKey(metricKey);
  }

  handleConnectedAppInventoryExport() {
    const exportRows = this.connectedAppInventoryRows.map((row) => ({
      metric: "Connected Apps inventory",
      title: row.sourceNameDisplay,
      detail: row.sourceTypeDisplay,
      status: row.sourceStatusDisplay,
      type: row.sourceTypeDisplay,
      source: row.sourceObjectApiName || "ConnectedApplication",
      date: row.lastSeenDisplay,
      risk: "",
      evidenceState: row.sourceStatusDisplay,
      evidenceCaveat:
        "Safe Connected App and OAuth-observed inventory source row currently retained by the Observatory; not selected-scan evidence."
    }));

    if (!exportRows.length) {
      this.showCsvExportToast(
        "No rows to export",
        this.connectedAppInventoryEmptyStateMessage,
        "warning"
      );
      return;
    }

    try {
      const csvContent = this.buildGenericMetricCsvContent(exportRows);
      const fileName = `connected-apps-inventory-${this.getIsoDateStamp()}.csv`;

      this.downloadCsv(csvContent, fileName);
      this.showCsvExportToast(
        "CSV export complete",
        `Exported ${this.formatRecordCount(exportRows.length)}.`,
        "success"
      );
    } catch (error) {
      this.showCsvExportToast(
        "Unable to export CSV",
        this.reduceError(error),
        "error"
      );
    }
  }

  handleIdentityAccessMetricSelect(event) {
    const metricKey = event.detail?.metricKey;

    if (!metricKey) {
      return;
    }

    this.openMetricDetailsByKey(metricKey);
  }

  handleOverviewMetricSelect(event) {
    const metricKey = event.currentTarget?.dataset?.metricKey;
    const actionType = event.currentTarget?.dataset?.actionType;

    if (!metricKey) {
      return;
    }

    if (actionType === OVERVIEW_METRIC_ACTION_SECTION_NAVIGATION) {
      this.routeToDashboardSection(
        event.currentTarget?.dataset?.sectionName,
        event.currentTarget?.dataset?.targetId
      );
      return;
    }

    if (actionType === OVERVIEW_METRIC_ACTION_DETAIL) {
      if (this.normaliseMetricKey(metricKey) === "connectedappstotalcount") {
        const metric = this.findDashboardMetricByKeys(metricKey);
        if (this.canSelectOverviewMetric(metric, [])) {
          this.openConnectedAppSourcesSection();
        }
      } else {
        this.openOverviewSupportMetricDetailsByKey(metricKey);
      }
      return;
    }

    this.openMetricDetailsByKey(metricKey);
  }

  handleEntitlementsAssetsMetricSelect(event) {
    const metricKey = event.detail?.metricKey;

    if (!metricKey) {
      return;
    }

    this.openMetricDetailsByKey(metricKey);
  }

  openMetricDetailsByKey(metricKey) {
    this.selectedMetricScanContext = undefined;
    const metric = this.findMetricByKey(metricKey);

    if (!metric || !metric.canSelect) {
      return;
    }

    this.overviewSupportSelectedMetric = undefined;

    if (this.isConnectedAppMetricKey(metric.metricKey)) {
      this.openConnectedAppSourcesSection();
      return;
    }

    this.selectedMetricKey = this.normaliseMetricKey(metric.metricKey);
    this.metricDetailSearchTerm = "";
    this.resetSelectedMetricPageState();
    this.selectedMetricSnapshot = this.prepareSelectedMetricSnapshot(metric);
    const hasInlineDetailRows =
      Array.isArray(metric.detailRows) && metric.detailRows.length > 0;
    if (
      this.isSelectedLazyMetricDetailSupported ||
      (hasInlineDetailRows &&
        !this.isSelectedLicenceMetric &&
        !this.isEntitlementComparisonMetric(metric.metricKey))
    ) {
      this.pinSelectedMetricScanContext();
    }

    if (this.selectedMetricKey === "namedcredentialexternalcredentialcount") {
      const scanId = this.selectedMetricScanContext?.scanId;
      const generation = this.dataGeneration;
      const read = this.loadSelectedMetricDetailsPage();
      const sequence = this.metricRequestSequence;
      read.then(() => {
        if (
          generation !== this.dataGeneration ||
          sequence !== this.metricRequestSequence ||
          scanId !== this.dashboard?.latestScan?.scanId ||
          this.selectedMetricKey !== "namedcredentialexternalcredentialcount"
        ) {
          return;
        }
        if (
          this.selectedMetricPageRows.length > 0 &&
          !this.selectedMetricReadFailed &&
          (!this.selectedMetricAvailabilityState ||
            this.selectedMetricAvailabilityState ===
              DETAIL_AVAILABILITY_STATE_AVAILABLE)
        ) {
          this.isMetricDetailsModalOpen = true;
        } else {
          this.selectedMetricKey = undefined;
          this.selectedMetricSnapshot = undefined;
          this.selectedMetricScanContext = undefined;
          this.resetSelectedMetricPageState();
        }
      });
      return;
    }

    if (
      this.isSelectedActiveUserMetric ||
      this.isSelectedLazyMetricDetailSupported ||
      hasInlineDetailRows
    ) {
      this.isMetricDetailsModalOpen = true;

      if (
        this.isSelectedActiveUserMetric ||
        this.isSelectedLazyMetricDetailSupported
      ) {
        this.loadSelectedMetricDetailsPage();
      }
      return;
    }

    this.selectedMetricKey = undefined;
    this.selectedMetricSnapshot = undefined;
    this.selectedMetricScanContext = undefined;
    this.metricDetailSearchTerm = "";
    this.resetSelectedMetricPageState();
  }

  openOverviewSupportMetricDetailsByKey(metricKey) {
    this.selectedMetricScanContext = undefined;
    const metric = this.findDashboardMetricByKeys(metricKey);
    const numericValue = this.getMetricNumericValue(metric);

    if (
      !metric ||
      !OVERVIEW_SUPPORT_CARD_SPECS.some((card) =>
        card.metrics.some(
          (spec) =>
            this.normaliseMetricKey(spec.metricKey) ===
            this.normaliseMetricKey(metric.metricKey)
        )
      ) ||
      numericValue === undefined ||
      numericValue <= 0 ||
      !this.canSelectOverviewMetric(
        metric,
        this.getMetricDrilldown(metric).rows
      ) ||
      !this.isLazyMetricDetailSupported(metric)
    ) {
      return;
    }

    this.selectedMetricKey = this.normaliseMetricKey(metric.metricKey);
    this.overviewSupportSelectedMetric = metric;
    this.metricDetailSearchTerm = "";
    this.resetSelectedMetricPageState();
    this.selectedMetricSnapshot = this.prepareSelectedMetricSnapshot(
      this.findMetricByKey(metric.metricKey) || metric
    );
    this.pinSelectedMetricScanContext();
    this.isMetricDetailsModalOpen = true;
    this.loadSelectedMetricDetailsPage();
  }

  handleIdentityAccessLivePostureSelect(event) {
    const cardKey = event.detail?.cardKey;

    if (!cardKey) {
      return;
    }

    this.openLivePostureDetailsByKey(cardKey);
  }

  openLivePostureDetailsByKey(cardKey) {
    const card = this.livePostureCards.find(
      (livePostureCard) => livePostureCard.key === cardKey
    );

    if (!card || !card.isInteractive) {
      return;
    }

    this.selectedLivePostureCardKey = cardKey;
    this.updateSelectedLivePostureDetailRows();
    this.isLivePostureDetailsModalOpen = true;
  }

  handleExportSelectedLivePostureCardCsv() {
    const card = this.selectedLivePostureCard;

    if (!card || !this.showSelectedLivePostureCsvExport) {
      this.showCsvExportToast(
        "Unable to export CSV",
        "This current live posture card does not have safe export rows available.",
        "error"
      );
      return;
    }

    this.isLivePostureCsvExporting = true;

    try {
      const csvContent = this.buildLivePostureCardCsvContent(card);
      const fileName = `current-live-posture-${this.sanitiseFileNameSegment(card.label || card.key)}.csv`;

      this.downloadCsv(csvContent, fileName);
      this.showCsvExportToast(
        "CSV export complete",
        `Exported ${this.formatRecordCount(this.getLivePostureCardExportRows(card).length)}.`,
        "success"
      );
    } catch (error) {
      this.showCsvExportToast(
        "Unable to export CSV",
        this.reduceError(error),
        "error"
      );
    } finally {
      this.isLivePostureCsvExporting = false;
    }
  }

  isConnectedAppMetricKey(metricKey) {
    const key = this.normaliseMetricKey(metricKey);
    return (
      key.startsWith("connectedapp") ||
      key.startsWith("connectedapps") ||
      key.includes("connectedapplication")
    );
  }

  isIntegrationOauthAggregateMetricKey(metricKey) {
    return INTEGRATION_OAUTH_AGGREGATE_METRIC_KEYS.has(
      this.normaliseMetricKey(metricKey)
    );
  }

  handleCommandCentreRoute(event) {
    const sectionName = event.currentTarget?.dataset?.sectionName;
    const targetId = event.currentTarget?.dataset?.targetId;

    if (!sectionName || event.currentTarget?.disabled) {
      return;
    }

    this.routeToDashboardSection(sectionName, targetId);
  }

  routeToDashboardSection(sectionName, targetId) {
    if (!sectionName) {
      return;
    }

    this.activeProductRailItem = "";
    this.activePhaseOneTab = this.getPhaseOneTabForRoute(sectionName, targetId);

    if (sectionName === "sbsEvidence" && targetId === "sbs-section-sbs") {
      this.openSbsSectionTarget();
      return;
    }

    if (this.isFindingsTab) {
      this.resetFindingPresentationState();
      this.openFindingsPanel(targetId);
      return;
    }

    if (this.isIdentityAccessTab) {
      this.openIdentityAccessTabTarget(sectionName, targetId);
      return;
    }

    if (this.isIntegrationSurfaceTab) {
      this.openIntegrationSurfaceSection(sectionName);
      return;
    }

    if (this.isEntitlementsAssetsTab) {
      this.openEntitlementsAssetsTabTarget(sectionName, targetId);
      return;
    }

    this.openAccordionSection(sectionName, targetId);
  }

  handlePhaseOneTabRoute(event) {
    const tabKey = event.currentTarget?.dataset?.tabKey;

    if (!tabKey || event.currentTarget?.disabled) {
      return;
    }

    this.activeProductRailItem = "";
    this.activePhaseOneTab = tabKey;

    if (
      this.activePhaseOneTab === IDENTITY_ACCESS_SECTION &&
      this.hasIdentityAccessRetainedEvidence
    ) {
      this.ensureIdentityLiveEvidenceLoaded();
    }

    if (
      this.activePhaseOneTab === ENTITLEMENTS_ASSETS_TAB &&
      this.hasEntitlementsAssetsRetainedEvidence
    ) {
      this.ensureEntitlementsCurrentRecordsLoaded();
    }

    if (this.activePhaseOneTab === INTEGRATION_SURFACE_TAB) {
      this.ensureIntegrationPagesLoaded();
    }
  }

  handleProductRailSelect(event) {
    const itemKey = event.detail?.itemKey;

    if (
      !itemKey ||
      (itemKey === PRODUCT_RAIL_SETTINGS && !this.canShowSettingsRail)
    ) {
      return;
    }

    if (itemKey === PRODUCT_RAIL_OVERVIEW) {
      this.activeProductRailItem = "";
      this.activePhaseOneTab = PRODUCT_RAIL_OVERVIEW;
      return;
    }

    this.activeProductRailItem = itemKey;

    if (this.isSettingsRailSelected) {
      return;
    }

    if (this.isProjectInformationRailSelected) {
      this.scrollToDashboardTarget("project-information-panel");
    }
  }

  openIdentityAccessTabTarget(sectionName, targetId) {
    if (!this.hasIdentityAccessRetainedEvidence) {
      this.scrollToDashboardTarget("identity-access-tab-anchor");
      return;
    }

    this.ensureIdentityLiveEvidenceLoaded();

    const targetSectionKey =
      sectionName === PERMISSIONS_DATA_EXPOSURE_SECTION
        ? "permissionDataAccessRisk"
        : targetId === "api-enabled-exposure-content"
          ? "apiEnabled"
          : targetId === "oauth-user-exposure-content"
            ? "oauthUserExposure"
            : targetId === "identity-access-content" ||
                targetId === "identity-access-metric-list"
              ? "userExposure"
              : undefined;

    if (!targetSectionKey) {
      this.scrollToDashboardTarget("identity-access-tab-anchor");
      return;
    }

    // eslint-disable-next-line @lwc/lwc/no-async-operation
    window.setTimeout(() => {
      const identityTab = this.template.querySelector(
        "c-security-observatory-identity-access-tab"
      );

      if (identityTab?.openSection) {
        identityTab.openSection(targetSectionKey);
      }

      this.scrollToDashboardTarget(targetId || "identity-access-tab-anchor");
    }, 0);
  }

  openEntitlementsAssetsTabTarget(sectionName, targetId) {
    if (!this.hasEntitlementsAssetsRetainedEvidence) {
      this.scrollToDashboardTarget("entitlements-assets-tab-anchor");
      return;
    }

    this.ensureEntitlementsCurrentRecordsLoaded();

    const targetSectionKey =
      targetId === "assets-subsection"
        ? "assetRegister"
        : targetId === "asset-sources-subsection"
          ? "linkedSalesforceRecords"
          : sectionName === LICENCES_ENTITLEMENTS_SECTION ||
              sectionName === ENTITLEMENTS_ASSETS_TAB
            ? "licenceCapacity"
            : undefined;

    // eslint-disable-next-line @lwc/lwc/no-async-operation
    window.setTimeout(() => {
      const entitlementsTab = this.template.querySelector(
        "c-security-observatory-entitlements-assets-tab"
      );

      if (targetSectionKey && entitlementsTab?.openSection) {
        entitlementsTab.openSection(targetSectionKey);
      }

      this.scrollToDashboardTarget(
        targetId || "entitlements-assets-tab-anchor"
      );
    }, 0);
  }

  handleSbsDisclosureToggle(event) {
    this.updateDisclosureSections({
      collectionName: "activeSbsDisclosureSections",
      sectionKey: event.detail?.sectionKey,
      isOpen: event.detail?.open === true
    });
  }

  openSbsSectionTarget() {
    const sections = new Set(this.activeSbsDisclosureSections || []);
    sections.add(SBS_DISCLOSURE_SBS);
    this.activeSbsDisclosureSections = Array.from(sections);
    this.pendingSbsSectionFocus = true;
    this.focusPendingSbsSection();
  }

  focusPendingSbsSection() {
    if (!this.pendingSbsSectionFocus || !this.isSbsEvidenceTab) {
      return;
    }
    const disclosure = this.template.querySelector(
      '[data-id="sbs-section-sbs"]'
    );
    if (!disclosure || disclosure.open !== true) {
      return;
    }

    this.pendingSbsSectionFocus = false;

    const outcomeTile = this.pendingSbsOutcomeTileFocus
      ? this.template.querySelector(
          `[data-id="${this.pendingSbsOutcomeTileFocus}"]`
        )
      : null;
    this.pendingSbsOutcomeTileFocus = null;

    if (outcomeTile?.tagName === "BUTTON") {
      outcomeTile.focus();
      outcomeTile.scrollIntoView?.({ behavior: "smooth", block: "start" });
      return;
    }

    disclosure.focusToggle();
    disclosure.scrollIntoView?.({ behavior: "smooth", block: "start" });
  }

  handleIdentityAccessSectionToggle(event) {
    if (!event.detail?.open) {
      return;
    }

    this.ensureIdentityLiveEvidenceLoaded();
  }

  ensureIdentityLiveEvidenceLoaded() {
    this.ensureLivePostureLoaded();
    this.ensureAutomatedFreezeAuditLoaded();
  }

  updateDisclosureSections({ collectionName, sectionKey, isOpen }) {
    if (!sectionKey) {
      return;
    }

    const sections = new Set(this[collectionName] || []);

    if (isOpen) {
      sections.add(sectionKey);
    } else {
      sections.delete(sectionKey);
    }

    this[collectionName] = Array.from(sections);
  }

  isSbsDisclosureSectionOpen(sectionKey) {
    return (this.activeSbsDisclosureSections || []).includes(sectionKey);
  }

  getPhaseOneTabForRoute(sectionName, targetId) {
    if (
      sectionName === SCAN_RESULTS_DRIFT_SECTION &&
      targetId === FINDINGS_PANEL_TARGET_ID
    ) {
      return "findings";
    }

    if (sectionName === ADMIN_CONFIGURATION_SECTION) {
      this.activeProductRailItem = PRODUCT_RAIL_SETTINGS;
      return this.activePhaseOneTab;
    }

    if (
      [IDENTITY_ACCESS_SECTION, PERMISSIONS_DATA_EXPOSURE_SECTION].includes(
        sectionName
      ) &&
      this.hasIdentityAccessEvidence
    ) {
      return IDENTITY_ACCESS_SECTION;
    }

    if (
      [
        CONNECTED_APPS_OAUTH_SECTION,
        CREDENTIALS_ENDPOINTS_SECTION,
        SITES_EXTERNAL_ACCESS_SECTION
      ].includes(sectionName) &&
      this.hasIntegrationSurfaceEvidence
    ) {
      return INTEGRATION_SURFACE_TAB;
    }

    if (
      [ENTITLEMENTS_ASSETS_TAB, LICENCES_ENTITLEMENTS_SECTION].includes(
        sectionName
      ) &&
      this.hasEntitlementsAssetsEvidence
    ) {
      return ENTITLEMENTS_ASSETS_TAB;
    }

    return "sbsEvidence";
  }

  openFindingsPanel(targetId = FINDINGS_PANEL_TARGET_ID) {
    this.scrollToDashboardTarget(targetId);
  }

  openAccordionSection(sectionName, targetId) {
    const targetSectionName =
      sectionName === ADMIN_CONFIGURATION_SECTION
        ? ADMIN_SCAN_CONTROLS_SECTION
        : sectionName;
    const sections = new Set(this.activeSections || []);
    sections.add(targetSectionName);
    this.activeSections = Array.from(sections);

    if (targetSectionName === SCAN_RESULTS_DRIFT_SECTION) {
      this.ensureComparisonScanOptionsLoaded();
    }

    if (targetSectionName === IDENTITY_ACCESS_SECTION) {
      this.ensureLivePostureLoaded();
    }

    if (this.isAdminConfigurationDataSectionName(targetSectionName)) {
      this.ensureAdminConfigurationLoaded();
    }

    if (targetSectionName === ADMIN_STORED_EVIDENCE_SECTION) {
      this.ensureRetainedScanHistoryLoaded();
    }

    this.scrollToDashboardTarget(targetId, targetSectionName);
  }

  scrollToDashboardTarget(targetId, sectionName) {
    // eslint-disable-next-line @lwc/lwc/no-async-operation
    window.setTimeout(() => {
      const target = targetId
        ? this.template.querySelector(`[data-id="${targetId}"]`)
        : this.template.querySelector(
            `lightning-accordion-section[name="${sectionName}"]`
          );

      if (target && target.scrollIntoView) {
        target.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    }, 0);
  }

  focusFindingDisclosure(severityKey) {
    // eslint-disable-next-line @lwc/lwc/no-async-operation
    window.setTimeout(() => {
      const disclosure = this.template.querySelector(
        `[data-id="finding-severity-group-${severityKey}"]`
      );
      const summary = disclosure?.querySelector("summary");

      if (disclosure?.scrollIntoView) {
        disclosure.scrollIntoView({ behavior: "smooth", block: "start" });
      }
      if (summary?.focus) {
        summary.focus();
      }
    }, 0);
  }

  openConnectedAppSourcesSection() {
    if (!this.connectedAppInventoryRows.length) {
      return;
    }

    this.activeProductRailItem = "";
    this.activePhaseOneTab = INTEGRATION_SURFACE_TAB;
    this.ensureIntegrationPagesLoaded();
    this.openIntegrationSurfaceConnectedAppInventory();
  }

  openIntegrationSurfaceConnectedAppInventory() {
    // eslint-disable-next-line @lwc/lwc/no-async-operation
    window.setTimeout(() => {
      const integrationTab = this.template.querySelector(
        "c-security-observatory-integration-surface-tab"
      );

      if (integrationTab?.openConnectedAppInventory) {
        integrationTab.openConnectedAppInventory();
        return;
      }

      this.scrollToDashboardTarget("integration-surface-tab-anchor");
    }, 0);
  }

  openIntegrationSurfaceSection(sectionName) {
    const sectionKeyByName = {
      [CONNECTED_APPS_OAUTH_SECTION]: "connectedAppsOAuth",
      [CREDENTIALS_ENDPOINTS_SECTION]: "credentialsEndpoints",
      [SITES_EXTERNAL_ACCESS_SECTION]: "sitesExternalAccess"
    };
    const sectionKey = sectionKeyByName[sectionName];

    if (sectionName === CONNECTED_APPS_OAUTH_SECTION) {
      this.ensureIntegrationPagesLoaded();
    }

    // eslint-disable-next-line @lwc/lwc/no-async-operation
    window.setTimeout(() => {
      const integrationTab = this.template.querySelector(
        "c-security-observatory-integration-surface-tab"
      );

      if (sectionKey && integrationTab?.openSection) {
        integrationTab.openSection(sectionKey);
        return;
      }

      this.scrollToDashboardTarget("integration-surface-tab-anchor");
    }, 0);
  }

  ensureIntegrationPagesLoaded() {
    if (!this.applicationPageInitialised && !this.applicationPageLoading) {
      this.loadApplicationInventoryPage({ initial: true });
    }

    if (
      this.dashboard?.latestScan?.scanId &&
      !this.oauthUsagePageInitialised &&
      !this.oauthUsagePageLoading
    ) {
      this.loadOauthUsagePage({ initial: true });
    }
  }

  closeMetricDetails() {
    this.isMetricDetailsModalOpen = false;
    this.selectedMetricKey = undefined;
    this.selectedMetricSnapshot = undefined;
    this.selectedMetricScanContext = undefined;
    this.overviewSupportSelectedMetric = undefined;
    this.metricDetailSearchTerm = "";
    this.resetSelectedMetricPageState();
  }

  closeLivePostureDetails() {
    this.isLivePostureDetailsModalOpen = false;
    this.selectedLivePostureCardKey = undefined;
    this.selectedLivePostureDetailRows = [];
  }

  toggleMetricSection(event) {
    const sectionKey = event.currentTarget?.dataset?.sectionKey;

    if (!sectionKey) {
      return;
    }

    const openSections = new Set(this.activeMetricSections || []);

    if (openSections.has(sectionKey)) {
      openSections.delete(sectionKey);
    } else {
      openSections.add(sectionKey);
    }

    this.activeMetricSections = Array.from(openSections);
  }

  resetFindingPage(clearRows = false) {
    this.findingRequestSequence += 1;
    this.findingPageLoading = false;
    this.findingListPagesByKey = {};
    this.findingListStatusByKey = {};
    if (clearRows && this.dashboard)
      this.dashboard = { ...this.dashboard, findings: [] };
    this.findingPageCursor = undefined;
    this.findingHasMore = Boolean(this.dashboard?.latestScan?.scanId);
    this.findingPageCounts = undefined;
    this.findingPageError = undefined;
    if (this.findingHasMore) {
      this.findingPagePromise = this.loadFindingsPage(true);
      return this.findingPagePromise;
    }
    this.findingPagePromise = Promise.resolve();
    return this.findingPagePromise;
  }

  async loadFindingsPage(reset = false) {
    if (!reset && (this.findingPageLoading || !this.findingHasMore)) return;
    const scanId = this.dashboard?.latestScan?.scanId;
    if (!scanId) return;
    const sequence = this.findingRequestSequence;
    const severity = this.findingSeverityFilter;
    const domain = this.findingDomainFilter;
    const source = this.findingSourceFilter;
    const cursor = reset ? null : this.findingPageCursor;
    this.findingPageLoading = true;
    this.findingPageError = undefined;
    try {
      const page = sanitiseIpPayload(
        await getFindingsPage({
          scanId,
          severity,
          domain,
          source,
          cursor,
          pageSize: 50
        })
      );
      if (
        !page ||
        !Array.isArray(page.rows) ||
        typeof page.hasMore !== "boolean"
      ) {
        if (sequence === this.findingRequestSequence)
          this.findingPageError =
            "Finding page unavailable. Show more to retry.";
        return;
      }
      if (
        sequence !== this.findingRequestSequence ||
        scanId !== this.dashboard?.latestScan?.scanId ||
        severity !== this.findingSeverityFilter ||
        domain !== this.findingDomainFilter ||
        source !== this.findingSourceFilter
      )
        return;
      if (page.hasMore === true && !page.cursor) {
        this.findingPageError = "Finding page unavailable. Show more to retry.";
        return;
      }
      const rowsById = new Map();
      if (!reset) {
        (this.dashboard?.findings || []).forEach((row) =>
          rowsById.set(row.findingId, row)
        );
      }
      (page?.rows || []).forEach((row) => rowsById.set(row.findingId, row));
      this.dashboard = { ...this.dashboard, findings: [...rowsById.values()] };
      this.findingPageCursor = page?.cursor || undefined;
      this.findingHasMore = page?.hasMore === true;
      this.findingPageCounts = page?.severityCounts;
    } catch (error) {
      if (sequence === this.findingRequestSequence) {
        this.findingPageError = this.reduceError(error);
      }
    } finally {
      if (sequence === this.findingRequestSequence)
        this.findingPageLoading = false;
    }
  }

  async handleApplicationLoadMore() {
    return this.loadApplicationInventoryPage();
  }

  async loadApplicationInventoryPage({ initial = false } = {}) {
    if (this.applicationPageLoading || (!initial && !this.applicationHasMore))
      return;
    const generation = this.integrationPageGeneration;
    const sourceType = "Connected App";
    this.applicationPageLoading = true;
    try {
      const page = sanitiseIpPayload(
        await getAssetSourcesByTypePage({
          sourceType,
          searchTerm: "",
          cursor: this.applicationPageCursor || null,
          pageSize: 25
        })
      );
      if (generation !== this.integrationPageGeneration || !page) return;
      const byId = new Map(
        (this.dashboard?.assetSources || []).map((row) => [row.sourceId, row])
      );
      (page.rows || []).forEach((row) => byId.set(row.sourceId, row));
      this.dashboard = { ...this.dashboard, assetSources: [...byId.values()] };
      this.applicationPageInitialised = true;
      this.applicationPageCursor = page.nextCursor || undefined;
      this.applicationHasMore =
        page.hasMore === true && Boolean(page.nextCursor);
    } catch (error) {
      if (generation === this.integrationPageGeneration) {
        this.applicationHasMore = false;
        this.dispatchEvent(
          new ShowToastEvent({
            title: "Application inventory unavailable",
            message: this.reduceError(error),
            variant: "error"
          })
        );
      }
    } finally {
      if (generation === this.integrationPageGeneration)
        this.applicationPageLoading = false;
    }
  }

  async handleOauthUsageLoadMore() {
    return this.loadOauthUsagePage();
  }

  async loadOauthUsagePage({ initial = false } = {}) {
    if (this.oauthUsagePageLoading || (!initial && !this.oauthUsageHasMore))
      return;
    const generation = this.integrationPageGeneration;
    const scanId = this.dashboard?.latestScan?.scanId;
    if (!scanId) return;
    this.oauthUsagePageLoading = true;
    try {
      const page = sanitiseIpPayload(
        await getOAuthAssetUsagesPage({
          scanId,
          searchTerm: "",
          cursor: this.oauthUsagePageCursor || null,
          pageSize: 25
        })
      );
      if (
        generation !== this.integrationPageGeneration ||
        scanId !== this.dashboard?.latestScan?.scanId ||
        !page
      )
        return;
      const byId = new Map(
        (this.dashboard?.assetUsages || []).map((row) => [row.usageId, row])
      );
      (page.rows || []).forEach((row) => byId.set(row.usageId, row));
      this.dashboard = { ...this.dashboard, assetUsages: [...byId.values()] };
      this.oauthUsagePageInitialised = true;
      this.oauthUsagePageCursor = page.nextCursor || undefined;
      this.oauthUsageHasMore =
        page.hasMore === true && Boolean(page.nextCursor);
      this.oauthUsageRetainedCount = Number.isFinite(Number(page.totalCount))
        ? Number(page.totalCount)
        : undefined;
    } catch (error) {
      if (generation === this.integrationPageGeneration) {
        this.oauthUsageHasMore = false;
        this.dispatchEvent(
          new ShowToastEvent({
            title: "OAuth Usage unavailable",
            message: this.reduceError(error),
            variant: "error"
          })
        );
      }
    } finally {
      if (generation === this.integrationPageGeneration)
        this.oauthUsagePageLoading = false;
    }
  }

  async handleFindingDomainFilterChange(event) {
    this.findingDomainFilter =
      event.detail?.value || FINDING_DOMAIN_FILTER_ALL_VALUE;
    this.resetFindingVisibleLimits();
    await this.resetFindingPage(true);
    await this.reloadOpenFindingSections();
  }

  async handleFindingSeverityFilterChange(event) {
    this.findingSeverityFilter =
      event.detail?.value || FINDING_SEVERITY_FILTER_ALL;
    this.resetFindingVisibleLimits();
    this.setFindingDisclosureStateForSeverity(this.findingSeverityFilter);
    await this.resetFindingPage(true);
    await this.reloadOpenFindingSections();
  }

  async handleFindingSourceFilterChange(event) {
    this.findingSourceFilter =
      event.detail?.value || FINDING_SOURCE_FILTER_ALL_VALUE;
    this.resetFindingVisibleLimits();
    await this.resetFindingPage(true);
    await this.reloadOpenFindingSections();
  }

  async handleFindingDisclosureToggle(event) {
    const disclosureKey =
      event.currentTarget?.dataset?.disclosureKey ||
      event.currentTarget?.dataset?.severityKey;

    if (!disclosureKey) {
      return;
    }

    const openSections = new Set(this.findingOpenDisclosureSections);

    if (event.currentTarget.open) {
      openSections.add(disclosureKey);
    } else {
      openSections.delete(disclosureKey);
    }

    this.findingOpenDisclosureSections = Array.from(openSections);
    if (
      event.currentTarget.open &&
      ["critical", "high", "moderate"].includes(disclosureKey)
    ) {
      await this.ensureFindingSectionLoaded(disclosureKey);
    }
  }

  async ensureFindingSectionLoaded(severityKey) {
    const sequence = this.findingRequestSequence;
    await this.findingPagePromise;
    if (sequence !== this.findingRequestSequence) return;
    const group = this.findingSeverityGroups.find(
      (item) => item.key === severityKey
    );
    if (!group || group.countLabel === "0 findings") return;
    const keys = [
      `${severityKey}:general`,
      `${severityKey}:salesforce_user_licences`,
      `${severityKey}:permission_set_licences`
    ];
    await Promise.all(keys.map((key) => this.ensureFindingListLoaded(key)));
  }

  async reloadOpenFindingSections() {
    const sequence = this.findingRequestSequence;
    await this.findingPagePromise;
    if (sequence !== this.findingRequestSequence) return;
    await Promise.all(
      [...this.findingOpenDisclosureSections].map((severityKey) =>
        this.ensureFindingSectionLoaded(severityKey)
      )
    );
  }

  async ensureFindingListLoaded(key) {
    if (
      this.findingListPagesByKey[key]?.initialized ||
      this.findingListPagesByKey[key]?.loading
    )
      return;
    if (!this.findingHasMore && !this.findingPageError) return;
    await this.loadFindingsListPage(key, true);
  }

  async loadFindingsListPage(key, initial = false) {
    const scanId = this.dashboard?.latestScan?.scanId;
    if (!scanId) return false;
    const sequence = this.findingRequestSequence;
    const severity = this.findingSeverityFilter;
    const domain = this.findingDomainFilter;
    const source = this.findingSourceFilter;
    const previous = this.findingListPagesByKey[key];
    if (previous?.loading) return false;
    this.findingListPagesByKey = {
      ...this.findingListPagesByKey,
      [key]: { ...previous, loading: true, error: false }
    };
    this.findingListStatusByKey = {
      ...this.findingListStatusByKey,
      [key]: "Loading findings."
    };
    try {
      const page = sanitiseIpPayload(
        await getFindingsListPage({
          scanId,
          severity,
          domain,
          source,
          listKey: key,
          cursor: initial ? null : previous?.cursor || null,
          pageSize: 50
        })
      );
      if (
        sequence !== this.findingRequestSequence ||
        scanId !== this.dashboard?.latestScan?.scanId ||
        severity !== this.findingSeverityFilter ||
        domain !== this.findingDomainFilter ||
        source !== this.findingSourceFilter
      )
        return false;
      if (
        !page ||
        !Array.isArray(page.rows) ||
        typeof page.hasMore !== "boolean" ||
        !Number.isFinite(Number(page.totalCount)) ||
        (page.hasMore && !page.cursor)
      )
        throw new Error("Finding list page unavailable.");
      const byId = new Map(
        (initial ? [] : previous?.rows || []).map((row) => [row.findingId, row])
      );
      page.rows.forEach((row) => byId.set(row.findingId, row));
      this.findingListPagesByKey = {
        ...this.findingListPagesByKey,
        [key]: {
          rows: [...byId.values()],
          cursor: page.cursor || null,
          hasMore: page.hasMore,
          totalCount: Number(page.totalCount),
          initialized: true,
          loading: false,
          error: false
        }
      };
      this.findingListStatusByKey = {
        ...this.findingListStatusByKey,
        [key]: `${Math.min(this.getFindingVisibleLimit(key), byId.size)} findings shown.`
      };
      return true;
    } catch (error) {
      if (sequence === this.findingRequestSequence) {
        this.findingListPagesByKey = {
          ...this.findingListPagesByKey,
          [key]: { ...previous, loading: false, error: true }
        };
        this.findingListStatusByKey = {
          ...this.findingListStatusByKey,
          [key]: `Findings unavailable. ${this.reduceError(error)} Retry loading.`
        };
      }
      return false;
    }
  }

  async handleFindingRetry(event) {
    const key = event.currentTarget?.dataset?.listKey;
    if (key)
      await this.loadFindingsListPage(
        key,
        !this.findingListPagesByKey[key]?.initialized
      );
  }

  async handleFindingShowMore(event) {
    const listKey = event.currentTarget?.dataset?.listKey;
    if (!listKey || this.findingListPagesByKey[listKey]?.loading) {
      return;
    }
    const before = this.getFindingListByKey(listKey);
    if (!before?.showMore) return;
    const sequence = this.findingRequestSequence;
    if (
      before.loadedCount <= this.getFindingVisibleLimit(listKey) &&
      (this.findingListPagesByKey[listKey]?.hasMore ||
        (!this.findingListPagesByKey[listKey]?.initialized &&
          this.findingHasMore))
    ) {
      const loaded = await this.loadFindingsListPage(
        listKey,
        !this.findingListPagesByKey[listKey]?.initialized
      );
      if (!loaded || sequence !== this.findingRequestSequence) return;
    }
    this.findingVisibleLimitsBySeverity = {
      ...this.findingVisibleLimitsBySeverity,
      [listKey]:
        this.getFindingVisibleLimit(listKey) +
        FINDING_SEVERITY_VISIBLE_INCREMENT
    };
    const after = this.getFindingListByKey(listKey);
    this.findingListStatusByKey = {
      ...this.findingListStatusByKey,
      [listKey]:
        after?.shownCount > before.shownCount
          ? `${after.shownCount} findings shown.`
          : "No more findings in this list."
    };
    this.restoreFindingListFocus(listKey);
  }

  handleFindingShowLess(event) {
    const listKey = event.currentTarget?.dataset?.listKey;
    if (!listKey) {
      return;
    }
    this.findingVisibleLimitsBySeverity = {
      ...this.findingVisibleLimitsBySeverity,
      [listKey]: FINDING_SEVERITY_INITIAL_VISIBLE_LIMIT
    };
    this.restoreFindingListFocus(listKey);
  }

  getFindingListByKey(key) {
    for (const group of this.findingSeverityGroups) {
      if (group.generalList.key === key) return group.generalList;
      const nested = group.licenceGroups.find((item) => item.list.key === key);
      if (nested) return nested.list;
    }
    return null;
  }

  freezeOtherFindingLists(activeKey) {
    const limits = { ...this.findingVisibleLimitsBySeverity };
    this.findingSeverityGroups.forEach((group) => {
      [
        group.generalList,
        ...group.licenceGroups.map((item) => item.list)
      ].forEach((list) => {
        if (list.key !== activeKey) limits[list.key] = list.shownCount;
      });
    });
    this.findingVisibleLimitsBySeverity = limits;
  }

  restoreFindingListFocus(listKey) {
    Promise.resolve().then(() => {
      const list = this.getFindingListByKey(listKey);
      const button = this.template.querySelector(
        `[data-list-key="${listKey}"][data-finding-action="more"]`
      );
      const fallback = this.template.querySelector(
        `[data-list-key="${listKey}"][data-finding-focus="fallback"]`
      );
      (button && list?.showMore ? button : fallback)?.focus({
        preventScroll: true
      });
    });
  }

  handleEvidenceGapRoute() {
    this.activeProductRailItem = "";
    this.activePhaseOneTab = FINDING_CHECK_STATUS_ROUTE_TAB;
    this.scrollToDashboardTarget("phase-one-sbs-evidence-anchor");
  }

  handleSectionToggle(event) {
    const openSections = event.detail?.openSections;

    if (Array.isArray(openSections)) {
      this.activeSections = [...openSections];
    } else {
      this.activeSections = openSections ? [openSections] : [];
    }

    if (this.isScanResultsDriftSectionOpen) {
      this.ensureComparisonScanOptionsLoaded();
    }

    if (this.isIdentityAccessSectionOpen) {
      this.ensureLivePostureLoaded();
    }

    if (this.isAnyAdminConfigurationDataSectionOpen) {
      this.ensureAdminConfigurationLoaded();
    }

    if (this.isAdminStoredEvidenceSectionOpen) {
      this.ensureRetainedScanHistoryLoaded();
    }
  }

  async ensureComparisonScanOptionsLoaded() {
    if (
      this.hasLoadedComparisonScanOptions ||
      this.isComparisonScanOptionsLoading
    ) {
      return;
    }

    const isCurrent = this.beginRead("ensureComparisonScanOptionsLoaded");
    this.isComparisonScanOptionsLoading = true;
    this.comparisonScanOptionsError = undefined;

    try {
      const options = sanitiseIpPayload(await getComparisonScanOptions());
      if (!isCurrent()) return;
      this.comparisonScanOptions = Array.isArray(options) ? options : [];
      this.hasLoadedComparisonScanOptions = true;
    } catch {
      if (!isCurrent()) return;

      this.comparisonScanOptionsError =
        "Unable to load comparison scan options right now.";
    } finally {
      if (isCurrent()) this.isComparisonScanOptionsLoading = false;
    }
  }

  async ensureLivePostureLoaded() {
    if (this.isLivePostureLoading) {
      return;
    }

    if (
      this.hasRequestedLivePosture &&
      this.livePosture &&
      !this.livePostureError
    ) {
      return;
    }

    await this.loadLivePosture();
  }

  async ensureEntitlementComparisonLoaded() {
    if (this.isEntitlementComparisonLoading) {
      return;
    }

    const scanId = this.dashboard?.latestScan?.scanId;

    if (!scanId) {
      return;
    }

    if (
      this.hasRequestedEntitlementComparison &&
      this.entitlementComparison?.scanId === scanId &&
      !this.entitlementComparisonError
    ) {
      return;
    }

    await this.loadEntitlementComparison(scanId);
  }

  async loadEntitlementComparison(scanId) {
    const isCurrent = this.beginRead("loadEntitlementComparison");
    if (!scanId) {
      return;
    }

    this.hasRequestedEntitlementComparison = true;
    this.isEntitlementComparisonLoading = true;
    this.entitlementComparisonError = undefined;

    try {
      const freshResponse = sanitiseIpPayload(
        await getEntitlementComparison({ scanId })
      );
      if (!isCurrent() || scanId !== this.dashboard?.latestScan?.scanId) return;
      this.entitlementComparison = freshResponse;
      if (this.isEntitlementComparisonMetric(this.selectedMetricKey)) {
        this.refreshSelectedMetricSnapshot();
      }
    } catch {
      if (!isCurrent()) return;
      // Keep the last successfully read value with the visible error.
      this.entitlementComparisonError =
        "Entitlement comparison is temporarily unavailable.";
    } finally {
      if (isCurrent()) this.isEntitlementComparisonLoading = false;
    }
  }

  async loadLivePosture() {
    const isCurrent = this.beginRead("loadLivePosture");
    this.hasRequestedLivePosture = true;
    this.isLivePostureLoading = true;
    this.livePostureError = undefined;

    try {
      const freshResponse = sanitiseIpPayload(await getLiveSecurityPosture());
      if (!isCurrent()) return;
      this.livePosture = freshResponse;
      this.updateSelectedLivePostureDetailRows();
    } catch {
      if (!isCurrent()) return;
      // Keep the last successfully read value with the visible error.
      this.livePostureError =
        "Live security posture is temporarily unavailable.";
    } finally {
      if (isCurrent()) this.isLivePostureLoading = false;
    }
  }

  async ensureAutomatedFreezeAuditLoaded() {
    if (
      !this.canShowAutomatedFreezeAuditSection ||
      this.isAutomatedFreezeAuditLoading
    ) {
      return;
    }

    if (
      this.hasRequestedAutomatedFreezeAudit &&
      this.automatedFreezeAudit &&
      !this.automatedFreezeAuditError
    ) {
      return;
    }

    await this.loadAutomatedFreezeAudit();
  }

  async loadAutomatedFreezeAudit() {
    const isCurrent = this.beginRead("loadAutomatedFreezeAudit");
    if (!this.canShowAutomatedFreezeAuditSection) {
      return;
    }

    this.hasRequestedAutomatedFreezeAudit = true;
    this.isAutomatedFreezeAuditLoading = true;
    this.automatedFreezeAuditError = undefined;

    try {
      const freshResponse = sanitiseIpPayload(
        await getAutomatedFreezeAuditRows()
      );
      if (!isCurrent()) return;
      this.automatedFreezeAudit = freshResponse;
    } catch {
      if (!isCurrent()) return;
      // Keep the last successfully read value with the visible error.
      this.automatedFreezeAuditError =
        "Automated user freeze audit rows are temporarily unavailable.";
    } finally {
      if (isCurrent()) this.isAutomatedFreezeAuditLoading = false;
    }
  }

  handleSbsUploadFileChange(event) {
    this.sbsUploadResult = undefined;
    this.sbsUploadClientStatusKey = undefined;
    this.sbsUploadClientMessage = undefined;

    const file = event.target?.files?.[0];
    if (!file) {
      this.clearSbsUploadSelection({ clearInput: false });
      return;
    }

    const fileName = this.sanitiseSbsUploadDisplayText(file.name, 255);
    const fileSize = Number(file.size) || 0;

    if (!this.isSupportedSbsUploadFileName(fileName)) {
      this.setSbsUploadClientValidation(SBS_UPLOAD_CLIENT_XML_REQUIRED);
      this.clearSbsUploadSelection();
      return;
    }

    if (
      this.sbsUploadMaxFileSizeBytes > 0 &&
      fileSize > this.sbsUploadMaxFileSizeBytes
    ) {
      this.setSbsUploadClientValidation(
        this.buildSbsUploadSizeExceededMessage(SBS_UPLOAD_CLIENT_SIZE_EXCEEDED)
      );
      this.clearSbsUploadSelection();
      return;
    }

    this.selectedSbsUploadFileName = fileName;
    this.selectedSbsUploadFileSize = fileSize;
  }

  async handleSbsUploadClick() {
    if (this.isSbsUploadButtonDisabled) {
      return;
    }

    const input = this.template.querySelector(
      '[data-id="sbs-upload-file-input"]'
    );
    const file = input?.files?.[0];
    const fileName = this.sanitiseSbsUploadDisplayText(
      file?.name || this.selectedSbsUploadFileName,
      255
    );

    if (!file || !this.isSupportedSbsUploadFileName(fileName)) {
      this.setSbsUploadClientValidation(SBS_UPLOAD_CLIENT_XML_REQUIRED);
      this.clearSbsUploadSelection();
      return;
    }

    const fileSize = Number(file.size) || 0;
    if (
      this.sbsUploadMaxFileSizeBytes > 0 &&
      fileSize > this.sbsUploadMaxFileSizeBytes
    ) {
      this.setSbsUploadClientValidation(
        this.buildSbsUploadSizeExceededMessage(SBS_UPLOAD_CLIENT_SIZE_EXCEEDED)
      );
      this.clearSbsUploadSelection();
      return;
    }

    this.isSbsUploadUploading = true;
    this.sbsUploadResult = undefined;
    this.sbsUploadClientStatusKey = undefined;
    this.sbsUploadClientMessage = undefined;

    let xmlBody;
    try {
      xmlBody = await this.readSbsUploadFileText(file);

      if (
        this.sbsUploadMaxFileSizeBytes > 0 &&
        xmlBody.length > this.sbsUploadMaxFileSizeBytes
      ) {
        this.setSbsUploadClientValidation(
          this.buildSbsUploadSizeExceededMessage(
            SBS_UPLOAD_CLIENT_CONTENT_SIZE_EXCEEDED
          )
        );
        return;
      }

      const result = sanitiseIpPayload(
        await uploadSbsXml({
          xmlBody,
          fileName
        })
      );
      this.sbsUploadResult =
        result || this.buildSafeSbsUploadLoadFailureResult();

      if (
        this.sbsUploadResult.statusKey === SBS_UPLOAD_STATUS_APPLIED &&
        this.wiredSbsUploadStatusResult
      ) {
        await refreshApex(this.wiredSbsUploadStatusResult);
      }
    } catch {
      this.sbsUploadResult = this.buildSafeSbsUploadLoadFailureResult();
    } finally {
      xmlBody = undefined;
      this.isSbsUploadUploading = false;
      this.clearSbsUploadSelection();
    }
  }

  readSbsUploadFileText(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        resolve(String(reader.result || ""));
      };
      reader.onerror = () => {
        reject(new Error("Unable to read selected XML file."));
      };
      reader.readAsText(file);
    });
  }

  setSbsUploadClientValidation(message) {
    this.sbsUploadResult = undefined;
    this.sbsUploadClientStatusKey = SBS_UPLOAD_STATUS_VALIDATION_FAILED;
    this.sbsUploadClientMessage = message;
  }

  buildSbsUploadSizeExceededMessage(messagePrefix) {
    const maxSizeLabel = this.sbsUploadMaxFileSizeLabel;
    return maxSizeLabel && maxSizeLabel !== "Not available"
      ? `${messagePrefix}. Maximum supported size: ${maxSizeLabel}.`
      : `${messagePrefix}.`;
  }

  clearSbsUploadSelection({ clearInput = true } = {}) {
    this.selectedSbsUploadFileName = undefined;
    this.selectedSbsUploadFileSize = undefined;

    if (!clearInput) {
      return;
    }

    const input = this.template.querySelector(
      '[data-id="sbs-upload-file-input"]'
    );
    if (input) {
      input.value = null;
    }
  }

  isSupportedSbsUploadFileName(fileName) {
    return (fileName || "")
      .trim()
      .toLowerCase()
      .endsWith(SBS_UPLOAD_SUPPORTED_EXTENSION);
  }

  buildSafeSbsUploadLoadFailureResult() {
    return {
      statusKey: SBS_UPLOAD_STATUS_LOAD_FAILED,
      versionLabel: null,
      registryKey: null,
      parsedControlCount: null,
      outcomeMessage: SBS_UPLOAD_CLIENT_LOAD_FAILED,
      validationMessages: []
    };
  }

  sanitiseSbsUploadDisplayText(value, maxLength) {
    if (!value) {
      return "";
    }

    const safeValue = String(value)
      .replace(/[\r\n\t]/g, " ")
      .replace(/[<>]/g, " ")
      .replace(/\s+/g, " ")
      .trim();

    return safeValue.length > maxLength
      ? safeValue.substring(0, maxLength)
      : safeValue;
  }

  formatFileSize(value) {
    const sizeInBytes = Number(value);
    if (!Number.isFinite(sizeInBytes) || sizeInBytes <= 0) {
      return "Not available";
    }

    const wholeBytes = Math.trunc(sizeInBytes);
    const megabyte = 1024 * 1024;
    const kilobyte = 1024;

    if (wholeBytes >= megabyte && wholeBytes % megabyte === 0) {
      return `${this.formatValue(wholeBytes / megabyte)} MB (${this.formatValue(wholeBytes)} bytes)`;
    }

    if (wholeBytes >= kilobyte && wholeBytes % kilobyte === 0) {
      return `${this.formatValue(wholeBytes / kilobyte)} KB (${this.formatValue(wholeBytes)} bytes)`;
    }

    return `${this.formatValue(wholeBytes)} bytes`;
  }

  async ensureAdminConfigurationLoaded() {
    if (!this.canShowAdminConfiguration || this.isAdminConfigurationLoading) {
      return;
    }

    if (
      this.hasRequestedAdminConfiguration &&
      this.adminConfiguration &&
      !this.adminConfigurationError
    ) {
      return;
    }

    await this.loadAdminConfiguration();
  }

  async ensureRetainedScanHistoryLoaded() {
    if (
      !this.canViewAdminConfiguration ||
      this.isRetainedScanHistoryLoading ||
      (this.hasRequestedRetainedScanHistory && !this.retainedScanHistoryError)
    ) {
      return;
    }

    const isCurrent = this.beginRead("ensureRetainedScanHistoryLoaded");
    this.hasRequestedRetainedScanHistory = true;
    this.isRetainedScanHistoryLoading = true;
    this.retainedScanHistoryError = undefined;

    try {
      const response = sanitiseIpPayload(await getRetainedScanHistory());
      if (!isCurrent()) return;
      this.retainedScanHistory = Array.isArray(response?.scans)
        ? response.scans
        : [];
    } catch {
      if (!isCurrent()) return;

      this.retainedScanHistoryError =
        "Unable to load retained scan history right now.";
    } finally {
      if (isCurrent()) this.isRetainedScanHistoryLoading = false;
    }
  }

  handleRetainedScanView(event) {
    const scanNumber = event.currentTarget?.dataset?.scanNumber;
    const selectedScan = this.retainedScanHistoryRows.find(
      (scan) => scan.scanNumber === scanNumber
    );
    if (!selectedScan) {
      return;
    }
    this.selectedRetainedScan = selectedScan;
    this.isRetainedScanHistoryModalOpen = true;
    Promise.resolve().then(() => {
      this.template
        .querySelector('[data-id="retained-scan-history-modal-close-icon"]')
        ?.focus();
    });
  }

  closeRetainedScanHistoryModal() {
    const scanNumber = this.selectedRetainedScan?.scanNumber;
    this.isRetainedScanHistoryModalOpen = false;
    this.selectedRetainedScan = undefined;
    Promise.resolve().then(() => {
      Array.from(
        this.template.querySelectorAll('[data-id="retained-scan-history-view"]')
      )
        .find((button) => button.dataset.scanNumber === scanNumber)
        ?.focus();
    });
  }

  handleRetainedScanHistoryModalKeydown(event) {
    if (event.key === "Escape") {
      event.preventDefault();
      this.closeRetainedScanHistoryModal();
      return;
    }

    if (event.key !== "Tab") {
      return;
    }

    const closeIcon = this.template.querySelector(
      '[data-id="retained-scan-history-modal-close-icon"]'
    );
    const closeButton = this.template.querySelector(
      '[data-id="retained-scan-history-modal-close"]'
    );
    if (event.shiftKey && event.target === closeIcon) {
      event.preventDefault();
      closeButton?.focus();
    } else if (!event.shiftKey && event.target === closeButton) {
      event.preventDefault();
      closeIcon?.focus();
    }
  }

  async loadAdminConfiguration(preserveDraft = false) {
    const isCurrent = this.beginRead("loadAdminConfiguration");
    this.hasRequestedAdminConfiguration = true;
    this.isAdminConfigurationLoading = true;
    this.adminConfigurationError = undefined;

    try {
      const freshResponse = sanitiseIpPayload(await getAdminConfiguration());
      if (!isCurrent()) return;
      this.adminConfiguration = freshResponse;
      if (!preserveDraft) this.initialiseSettingsDraft();
    } catch {
      if (!isCurrent()) return;
      // Keep the last successfully read value with the visible error.
      if (!preserveDraft) this.resetSettingsDraft();
      this.adminConfigurationError =
        "Unable to load Security Observatory configuration right now.";
    } finally {
      if (isCurrent()) this.isAdminConfigurationLoading = false;
    }

    await this.loadScheduledScanStatus(preserveDraft);
    await this.loadScanRecoveryStatus();
  }

  async loadScheduledScanStatus(preserveDraft = false) {
    const isCurrent = this.beginRead("schedule");
    const draft = this.scheduledScanPresetDraft;
    this.isScheduledScanLoading = true;
    this.scheduledScanError = undefined;

    try {
      const response = sanitiseIpPayload(await getScheduledScanStatus());
      if (!isCurrent()) return;
      this.applyScheduledScanStatus(response);
      if (preserveDraft) this.scheduledScanPresetDraft = draft;
    } catch {
      if (!isCurrent()) return;

      this.scheduledScanError =
        "Unable to load scheduled scan status right now.";
    } finally {
      if (isCurrent()) this.isScheduledScanLoading = false;
    }
  }

  applyScheduledScanStatus(status) {
    this.scheduledScanStatus = status;
    this.scheduledScanPresetDraft = status?.frequencyPreset || "Weekly";
  }

  async loadScanRecoveryStatus() {
    const isCurrent = this.beginRead("loadScanRecoveryStatus");
    if (!this.canShowAdminConfiguration) {
      return;
    }

    this.hasRequestedScanRecovery = true;
    this.isScanRecoveryLoading = true;
    this.scanRecoveryError = undefined;

    try {
      const freshResponse = sanitiseIpPayload(
        await getActiveScanRecoveryStatus()
      );
      if (!isCurrent()) return;
      this.scanRecoveryStatus = freshResponse;
    } catch {
      if (!isCurrent()) return;
      // Keep the last successfully read value with the visible error.
      this.scanRecoveryError =
        "Unable to load scan lock recovery status right now.";
    } finally {
      if (isCurrent()) this.isScanRecoveryLoading = false;
    }
  }

  toggleRetentionFootprintDetails() {
    this.isRetentionFootprintDetailsOpen =
      !this.isRetentionFootprintDetailsOpen;
  }

  toggleSbsUploadDetails() {
    this.isSbsUploadDetailsOpen = !this.isSbsUploadDetailsOpen;

    if (!this.isSbsUploadDetailsOpen) {
      this.clearSbsUploadSelection();
    }
  }

  resetSettingsDraft() {
    this.isSavingSettings = false;
    this.isUseInstalledDefaultsDialogOpen = false;
    this.isReapplyProductionEverythingDialogOpen = false;
    this.settingsSaveError = undefined;
    this.settingsDraft = {};
  }

  initialiseSettingsDraft() {
    const configuration = this.adminConfiguration || {};
    this.settingsDraft = {
      defaultEvidenceLevel: configuration.effectiveExposureLevel,
      intendedScanCadence: configuration.effectiveScanCadence,
      retentionCompletedScans: configuration.effectiveRetentionCompletedScans,
      maxRetentionCompletedScans:
        configuration.effectiveMaxRetentionCompletedScans,
      preserveMonthlyBaseline: configuration.effectivePreserveMonthlyBaseline,
      allowEverythingInProduction:
        configuration.effectiveAllowEverythingInProduction,
      confirmProductionEverything: false
    };
    this.settingsSaveError = this.hasUnsafeSettingsConfiguration
      ? UNSAFE_SETTINGS_RESAVE_MESSAGE
      : undefined;
  }

  handleSettingsFieldChange(event) {
    const fieldName = event.target.dataset.field;
    if (!fieldName) {
      return;
    }

    const isCheckbox = event.target.type === "checkbox";
    const nextDraft = {
      ...this.settingsDraft,
      [fieldName]: isCheckbox
        ? event.target.checked
        : (event.detail?.value ?? event.target.value)
    };

    if (
      nextDraft.defaultEvidenceLevel !== "Everything" ||
      nextDraft.allowEverythingInProduction !== true ||
      !this.isProductionAdminConfiguration
    ) {
      nextDraft.confirmProductionEverything = false;
    }

    this.settingsDraft = nextDraft;
    this.settingsSaveError = this.hasUnsafeSettingsConfiguration
      ? UNSAFE_SETTINGS_RESAVE_MESSAGE
      : undefined;
  }

  handleScheduledScanPresetChange(event) {
    this.scheduledScanPresetDraft = event.detail?.value || "Weekly";
  }

  async handleEnableScheduledScan() {
    if (this.isScheduledScanActionDisabled) {
      return;
    }

    this.isSavingScheduledScan = true;
    this.scheduledScanError = undefined;

    try {
      this.applyScheduledScanStatus(
        sanitiseIpPayload(
          await enableScheduledScans({
            frequencyPreset: this.scheduledScanPresetDraft || "Weekly"
          })
        )
      );
      this.dispatchEvent(
        new ShowToastEvent({
          title: "Scheduled scans saved",
          message: "The scheduled scan preset was updated.",
          variant: "success"
        })
      );
    } catch (error) {
      this.scheduledScanError = this.reduceError(error);
      this.dispatchEvent(
        new ShowToastEvent({
          title: "Unable to save scheduled scans",
          message: this.scheduledScanError,
          variant: "error"
        })
      );
    } finally {
      this.isSavingScheduledScan = false;
    }
  }

  async handleDisableScheduledScan() {
    if (this.isScheduledScanDisableDisabled) {
      return;
    }

    this.isSavingScheduledScan = true;
    this.scheduledScanError = undefined;

    try {
      this.applyScheduledScanStatus(
        sanitiseIpPayload(await disableScheduledScans())
      );
      this.dispatchEvent(
        new ShowToastEvent({
          title: "Scheduled scans disabled",
          message: "The scheduled scan job was disabled.",
          variant: "success"
        })
      );
    } catch (error) {
      this.scheduledScanError = this.reduceError(error);
      this.dispatchEvent(
        new ShowToastEvent({
          title: "Unable to disable scheduled scans",
          message: this.scheduledScanError,
          variant: "error"
        })
      );
    } finally {
      this.isSavingScheduledScan = false;
    }
  }

  async handleCloseStaleScanLock(event) {
    const scanName = event.currentTarget?.dataset?.scanName;

    if (!scanName || this.isClosingScanLock) {
      return;
    }

    this.isClosingScanLock = true;
    this.scanRecoveryError = undefined;
    this.scanRecoveryActionMessage = undefined;

    try {
      this.scanRecoveryStatus = sanitiseIpPayload(
        await closeStaleScanLock({ scanName })
      );
      this.scanRecoveryActionMessage =
        this.scanRecoveryStatus?.message || "Stale scan lock closed.";
      this.dispatchEvent(
        new ShowToastEvent({
          title: "Scan lock closed",
          message: this.scanRecoveryActionMessage,
          variant: "success"
        })
      );
      await this.handleRefresh();
    } catch (error) {
      this.scanRecoveryError = this.reduceError(error);
      this.dispatchEvent(
        new ShowToastEvent({
          title: "Unable to close scan lock",
          message: this.scanRecoveryError,
          variant: "error"
        })
      );
    } finally {
      this.isClosingScanLock = false;
    }
  }

  validateSettingsDraft() {
    if (this.needsSettingsReview) {
      return this.adminConfigurationSourceMessage;
    }

    if (this.hasUnsafeSettingsConfiguration) {
      return UNSAFE_SETTINGS_RESAVE_MESSAGE;
    }

    if (this.isUnknownEverythingSelection) {
      return "Org classification could not be confirmed. Everything cannot be enabled until classification is available.";
    }

    if (
      this.showProductionEverythingConfirmation &&
      this.settingsDraft.allowEverythingInProduction !== true
    ) {
      return "Everything is not available for this production org's installed settings.";
    }

    if (
      this.showProductionEverythingConfirmation &&
      this.settingsDraft.confirmProductionEverything !== true
    ) {
      return "Confirm Everything before saving these production settings.";
    }

    return undefined;
  }

  async handleSaveSettings() {
    const validationMessage = this.validateSettingsDraft();
    if (validationMessage) {
      this.settingsSaveError = validationMessage;
      return;
    }

    await this.persistSettings({
      active: true,
      values: this.settingsDraft,
      confirmProductionEverything:
        this.settingsDraft.confirmProductionEverything === true,
      successTitle: "Settings saved",
      successMessage: "The saved settings are now applied."
    });
  }

  openUseInstalledDefaultsDialog() {
    if (this.isUseInstalledDefaultsDisabled) {
      return;
    }

    this.isUseInstalledDefaultsDialogOpen = true;
    Promise.resolve().then(() => {
      this.template
        .querySelector('[data-id="settings-use-defaults-cancel"]')
        ?.focus();
    });
  }

  closeUseInstalledDefaultsDialog() {
    this.isUseInstalledDefaultsDialogOpen = false;
    Promise.resolve().then(() => {
      this.template
        .querySelector('[data-id="settings-use-installed-defaults"]')
        ?.focus();
    });
  }

  handleUseInstalledDefaultsDialogKeydown(event) {
    if (event.key === "Escape") {
      event.preventDefault();
      this.closeUseInstalledDefaultsDialog();
      return;
    }

    if (event.key !== "Tab") {
      return;
    }

    const cancelButton = this.template.querySelector(
      '[data-id="settings-use-defaults-cancel"]'
    );
    const confirmButton = this.template.querySelector(
      '[data-id="settings-use-defaults-confirm"]'
    );

    if (event.shiftKey && event.target === cancelButton) {
      event.preventDefault();
      confirmButton?.focus();
    } else if (!event.shiftKey && event.target === confirmButton) {
      event.preventDefault();
      cancelButton?.focus();
    }
  }

  async handleConfirmUseInstalledDefaults() {
    if (this.isUseInstalledDefaultsDisabled) {
      return;
    }

    const saved = await this.persistSettings({
      active: false,
      values: this.buildConfiguredSettingsValues(),
      confirmProductionEverything: false,
      successTitle: "Installed defaults in use",
      successMessage:
        "Your organisation settings remain saved and can be reapplied."
    });

    if (saved) {
      this.isUseInstalledDefaultsDialogOpen = false;
      Promise.resolve().then(() => {
        this.template
          .querySelector('[data-id="admin-configuration-source-status"]')
          ?.focus();
      });
    }
  }

  async handleReapplySavedSettings() {
    const values = this.buildConfiguredSettingsValues();
    if (
      this.isReapplySavedSettingsDisabled ||
      this.isUnsafeSettingsValues(values)
    ) {
      this.settingsSaveError = INVALID_SAVED_SETTINGS_MESSAGE;
      return;
    }

    if (
      this.isUnknownAdminConfiguration &&
      values.defaultEvidenceLevel === "Everything"
    ) {
      this.settingsSaveError =
        "Org classification could not be confirmed. Everything cannot be enabled until classification is available.";
      return;
    }

    if (
      this.isProductionAdminConfiguration &&
      values.defaultEvidenceLevel === "Everything"
    ) {
      if (values.allowEverythingInProduction !== true) {
        this.settingsSaveError =
          "Everything is not available for this production org's installed settings.";
        return;
      }

      this.isReapplyProductionEverythingDialogOpen = true;
      Promise.resolve().then(() => {
        this.template
          .querySelector(
            '[data-id="settings-reapply-production-everything-cancel"]'
          )
          ?.focus();
      });
      return;
    }

    await this.persistSettings({
      active: true,
      values,
      confirmProductionEverything: false,
      successTitle: "Settings reapplied",
      successMessage: "Your saved organisation settings are now applied."
    });
  }

  closeReapplyProductionEverythingDialog() {
    this.isReapplyProductionEverythingDialogOpen = false;
    Promise.resolve().then(() => {
      this.template
        .querySelector('[data-id="settings-reapply-saved"]')
        ?.focus();
    });
  }

  handleReapplyProductionEverythingDialogKeydown(event) {
    if (event.key === "Escape") {
      event.preventDefault();
      this.closeReapplyProductionEverythingDialog();
      return;
    }

    if (event.key !== "Tab") {
      return;
    }

    const cancelButton = this.template.querySelector(
      '[data-id="settings-reapply-production-everything-cancel"]'
    );
    const confirmButton = this.template.querySelector(
      '[data-id="settings-reapply-production-everything-confirm"]'
    );

    if (event.shiftKey && event.target === cancelButton) {
      event.preventDefault();
      confirmButton?.focus();
    } else if (!event.shiftKey && event.target === confirmButton) {
      event.preventDefault();
      cancelButton?.focus();
    }
  }

  async handleConfirmReapplyProductionEverything() {
    const values = this.buildConfiguredSettingsValues();
    if (
      this.isReapplySavedSettingsDisabled ||
      !this.isProductionAdminConfiguration ||
      values.defaultEvidenceLevel !== "Everything" ||
      values.allowEverythingInProduction !== true
    ) {
      return;
    }

    const saved = await this.persistSettings({
      active: true,
      values,
      confirmProductionEverything: true,
      successTitle: "Settings reapplied",
      successMessage: "Your saved organisation settings are now applied."
    });

    if (saved) {
      this.isReapplyProductionEverythingDialogOpen = false;
    }
  }

  buildSettingsSaveRequest({ active, values, confirmProductionEverything }) {
    return {
      recordName: "Default",
      active: active === true,
      defaultEvidenceLevel: values.defaultEvidenceLevel,
      intendedScanCadence: values.intendedScanCadence,
      retentionCompletedScans: values.retentionCompletedScans,
      maxRetentionCompletedScans: values.maxRetentionCompletedScans,
      preserveMonthlyBaseline: values.preserveMonthlyBaseline,
      allowEverythingInProduction: values.allowEverythingInProduction,
      confirmProductionEverything: confirmProductionEverything === true
    };
  }

  async persistSettings({
    active,
    values,
    confirmProductionEverything,
    successTitle,
    successMessage
  }) {
    this.isSavingSettings = true;
    this.settingsSaveError = undefined;

    try {
      this.adminConfiguration = sanitiseIpPayload(
        await saveAdminConfiguration({
          requestJson: JSON.stringify(
            this.buildSettingsSaveRequest({
              active,
              values,
              confirmProductionEverything
            })
          )
        })
      );
      this.initialiseSettingsDraft();
      this.dispatchEvent(
        new ShowToastEvent({
          title: successTitle,
          message: successMessage,
          variant: "success"
        })
      );
      return true;
    } catch (error) {
      this.settingsSaveError = this.reduceError(error);
      this.dispatchEvent(
        new ShowToastEvent({
          title: "Unable to save settings",
          message: this.settingsSaveError,
          variant: "error"
        })
      );
      return false;
    } finally {
      this.isSavingSettings = false;
    }
  }

  handleSelectedComparisonBaselineChange(event) {
    this.selectedComparisonBaselineScanId = event.detail.value || undefined;
    this.resetSelectedComparisonState();
  }

  handleSelectedComparisonCurrentChange(event) {
    this.selectedComparisonCurrentScanId = event.detail.value || undefined;
    this.resetSelectedComparisonState();
  }

  resetSelectedComparisonState() {
    this.comparisonRequestSequence += 1;
    this.selectedComparisonResult = undefined;
    this.selectedComparisonError = undefined;
    this.selectedComparisonValidationMessage = undefined;
  }

  async handleCompareSelectedScans() {
    if (this.isCompareSelectedScansDisabled) {
      return;
    }

    this.resetSelectedComparisonState();

    const selectedComparisonValidationMessage =
      getSelectedComparisonValidationMessageHelper({
        baselineScanId: this.selectedComparisonBaselineScanId,
        currentScanId: this.selectedComparisonCurrentScanId
      });

    if (selectedComparisonValidationMessage) {
      this.selectedComparisonValidationMessage =
        selectedComparisonValidationMessage;
      return;
    }

    const sequence = this.comparisonRequestSequence;
    this.isSelectedComparisonLoading = true;
    try {
      const result = sanitiseIpPayload(
        await compareScans({
          baselineScanId: this.selectedComparisonBaselineScanId,
          currentScanId: this.selectedComparisonCurrentScanId
        })
      );
      if (sequence !== this.comparisonRequestSequence) return;
      this.selectedComparisonResult = result;
    } catch {
      if (sequence !== this.comparisonRequestSequence) return;
      this.selectedComparisonError =
        "Unable to compare the selected scans right now.";
    } finally {
      if (sequence === this.comparisonRequestSequence)
        this.isSelectedComparisonLoading = false;
    }
  }

  handleMetricDetailSearch(event) {
    this.metricDetailSearchTerm = event.target.value || "";

    if (this.isSelectedLazyMetricDetailSupported) {
      this.clearMetricDetailSearchTimer();
      // Invalidate an in-flight page immediately, including during the debounce.
      this.metricRequestSequence += 1;
      this.selectedMetricPageRows = [];
      this.selectedMetricEvidenceRows = [];
      this.selectedMetricEvidenceGroups = [];
      this.selectedMetricUserRows = [];
      this.selectedMetricHasMore = false;
      this.selectedMetricNextCursor = undefined;
      this.selectedMetricError = undefined;
      this.selectedMetricIsLoading = false;
      this.metricDetailSearchPending = true;
      const generation = this.dataGeneration;
      const metricKey = this.selectedMetricKey;
      const scanContext = this.selectedMetricScanContext;
      this.selectedMetricReadPromise = new Promise((resolve) => {
        this.metricDetailSearchResolve = resolve;
        // eslint-disable-next-line @lwc/lwc/no-async-operation -- Coalesce server searches; cleared on every detail lifecycle reset.
        this.metricDetailSearchTimer = window.setTimeout(() => {
          this.metricDetailSearchTimer = undefined;
          this.metricDetailSearchResolve = undefined;
          this.metricDetailSearchPending = false;
          if (
            generation === this.dataGeneration &&
            metricKey === this.selectedMetricKey &&
            scanContext === this.selectedMetricScanContext &&
            this.isMetricDetailsModalOpen
          ) {
            this.loadSelectedMetricDetailsPage().then(resolve);
          } else resolve();
        }, 300);
      });
    }
  }

  clearMetricDetailSearchTimer() {
    window.clearTimeout(this.metricDetailSearchTimer);
    this.metricDetailSearchTimer = undefined;
    this.metricDetailSearchPending = false;
    this.metricDetailSearchResolve?.();
    this.metricDetailSearchResolve = undefined;
  }

  rebuildSelectedMetricEvidenceGroups() {
    const groups = buildGroupedEvidenceRows({
      rows: this.selectedMetricEvidenceRows,
      openState: this.evidenceGroupOpenState,
      pagingState: {
        hasMore: this.selectedMetricHasMore,
        isMatching: Boolean(this.metricDetailSearchTerm.trim()),
        isRetained:
          this.selectedMetricAvailabilityState !==
          DETAIL_AVAILABILITY_STATE_AVAILABLE
      },
      noun: this.selectedMetricEvidenceKind === "audit" ? "changes" : "sessions"
    });
    const controlKeys = { ...this.evidenceParentControlKeys };
    this.selectedMetricEvidenceGroups = groups.map((group) => {
      if (!controlKeys[group.key])
        controlKeys[group.key] =
          `parent-${++this.evidenceParentControlSequence}`;
      return { ...group, controlKey: controlKeys[group.key] };
    });
    this.evidenceParentControlKeys = controlKeys;
  }

  handleEvidenceParentToggle(event) {
    const group = this.selectedMetricEvidenceGroups.find(
      (row) => row.controlKey === event.currentTarget.dataset.groupKey
    );
    if (!group) return;
    const isOpen = !group.isOpen;
    this.evidenceGroupOpenState = {
      ...this.evidenceGroupOpenState,
      [group.key]: isOpen
    };
    // Toggle only the cached body state; do not regroup or reformat events.
    this.selectedMetricEvidenceGroups = this.selectedMetricEvidenceGroups.map(
      (row) => {
        return row.key === group.key
          ? {
              ...row,
              isOpen,
              headingClass: isOpen
                ? "evidence-parent-toggle evidence-parent-toggle-open"
                : "evidence-parent-toggle"
            }
          : row;
      }
    );
  }

  handleMetricDetailsLoadMore(event) {
    if (!this.showMetricDetailsLoadMore) {
      return;
    }

    const hadFocus = this.template.activeElement === event.currentTarget;
    const generation = this.dataGeneration;
    const metricKey = this.selectedMetricKey;
    const read = this.loadSelectedMetricDetailsPage(
      this.selectedMetricNextCursor
    );
    const sequence = this.metricRequestSequence;
    read.then(() => {
      if (
        hadFocus &&
        sequence === this.metricRequestSequence &&
        generation === this.dataGeneration &&
        metricKey === this.selectedMetricKey &&
        this.isMetricDetailsModalOpen &&
        !this.selectedMetricHasMore
      ) {
        this.template
          .querySelector('[data-id="metric-detail-status"]')
          ?.focus();
      }
    });
  }

  async handleExportLoadedActiveUsersCsv() {
    await this.exportAllActiveUsersCsv();
  }

  async handleExportGenericMetricCsv() {
    await this.exportAllGenericMetricDetailsCsv();
  }

  async exportAllActiveUsersCsv() {
    if (this.isActiveUserCsvExporting) {
      return;
    }

    const generation = this.dataGeneration;
    const sequence = this.metricRequestSequence;
    const metric = this.selectedMetric;
    const scanContext = this.selectedMetricScanContext;
    const scanId = scanContext?.scanId;
    const evidenceContext = {
      ...this.selectedMetricCsvEvidenceContext,
      scanNumber: scanContext?.scanNumber,
      scanTimestamp: scanContext?.timestamp,
      scanTimestampIso: scanContext?.timestampIso,
      scanProvenance: scanContext?.label
    };

    if (!this.isSelectedActiveUserMetric || !metric || !scanId) {
      this.showCsvExportToast(
        "Unable to export CSV",
        "Active Users metric details are not available.",
        "error"
      );
      return;
    }

    this.isActiveUserCsvExporting = true;

    try {
      this.showCsvExportToast(
        "CSV export started",
        "Fetching Active Users rows for export.",
        "info"
      );

      const exportResult = await this.fetchAllActiveUserCsvRows({
        scanId,
        metricKey: metric.metricKey,
        searchTerm: this.metricDetailSearchTerm || "",
        rowLimit: this.activeUserCsvExportLimit
      });

      if (
        generation !== this.dataGeneration ||
        sequence !== this.metricRequestSequence
      ) {
        throw new Error(
          "Evidence changed during export. Reopen details and retry."
        );
      }
      if (!exportResult.rows.length) {
        this.showCsvExportToast(
          "No rows to export",
          "No Active Users rows matched the current search.",
          "warning"
        );
        return;
      }

      const exportRows = exportResult.rows.map((row) => ({
        ...row,
        ...evidenceContext
      }));
      const csvContent = this.buildActiveUserCsvContent(exportRows);
      this.downloadCsv(
        csvContent,
        `active-users-all-${this.sanitiseFileNameSegment(scanContext.scanNumber)}-${this.getIsoDateStamp()}.csv`
      );

      if (exportResult.wasCapped) {
        this.showCsvExportToast(
          "CSV export capped",
          `Exported the first ${this.formatValue(exportResult.rows.length)} matching Active Users rows.`,
          "warning"
        );
      } else {
        this.showCsvExportToast(
          "CSV export complete",
          `Exported ${this.formatRecordCount(exportResult.rows.length)}.`,
          "success"
        );
      }
    } catch (error) {
      this.showCsvExportToast(
        "Unable to export CSV",
        this.reduceError(error),
        "error"
      );
    } finally {
      this.isActiveUserCsvExporting = false;
    }
  }

  async fetchAllActiveUserCsvRows({ scanId, metricKey, searchTerm, rowLimit }) {
    const generation = this.dataGeneration;
    const sequence = this.metricRequestSequence;
    let cursor;
    let wasCapped = false;
    const rows = [];

    while (rows.length < rowLimit) {
      const page = sanitiseIpPayload(
        // eslint-disable-next-line no-await-in-loop
        await getMetricDetailsPage({
          scanId,
          metricKey,
          searchTerm,
          cursor: cursor || null,
          pageSize: ACTIVE_USER_CSV_EXPORT_PAGE_SIZE
        })
      );
      if (
        generation !== this.dataGeneration ||
        sequence !== this.metricRequestSequence
      ) {
        throw new Error(
          "Evidence changed during export. Reopen details and retry."
        );
      }
      const pageRows = (page?.rows || []).map((detail) =>
        this.buildActiveUserDetailRow(detail)
      );
      const remainingRows = rowLimit - rows.length;

      rows.push(...pageRows.slice(0, remainingRows));

      if (pageRows.length > remainingRows) {
        wasCapped = true;
        break;
      }

      if (!page?.hasMore) {
        break;
      }

      if (rows.length >= rowLimit) {
        wasCapped = true;
        break;
      }

      if (!page.nextCursor || page.nextCursor === cursor) {
        wasCapped = true;
        break;
      }

      cursor = page.nextCursor;
    }

    return {
      rows,
      wasCapped
    };
  }

  buildActiveUserCsvContent(rows) {
    return buildActiveUserCsvContentHelper(rows);
  }

  async exportAllGenericMetricDetailsCsv() {
    if (this.isGenericMetricCsvExporting) {
      return;
    }

    const generation = this.dataGeneration;
    const sequence = this.metricRequestSequence;
    const metric = this.selectedMetric;
    const scanContext = this.selectedMetricScanContext;
    const scanId = scanContext?.scanId;
    const metricLabel = metric?.metricLabel || metric?.metricKey || "Metric";
    const evidenceContext = {
      ...this.selectedMetricCsvEvidenceContext,
      scanNumber: scanContext?.scanNumber,
      scanTimestamp: scanContext?.timestamp,
      scanTimestampIso: scanContext?.timestampIso,
      scanProvenance: scanContext?.label
    };
    const scanFileToken = scanContext
      ? `-${this.sanitiseFileNameSegment(scanContext.scanNumber)}`
      : "";

    if (!metric || this.isSelectedActiveUserMetric) {
      this.showCsvExportToast(
        "Unable to export CSV",
        "Metric detail rows are not available for export.",
        "error"
      );
      return;
    }

    this.isGenericMetricCsvExporting = true;

    try {
      if (this.isSelectedInlineMetricDetailSupported) {
        const exportRows = this.filteredMetricDetailRows.map((row) => ({
          metric: metricLabel,
          ...row,
          ...evidenceContext
        }));

        if (!exportRows.length) {
          this.showCsvExportToast(
            "No rows to export",
            "No metric detail rows matched the current search.",
            "warning"
          );
          return;
        }

        const csvContent = this.buildGenericMetricCsvContent(
          exportRows,
          Boolean(scanContext)
        );
        const fileName = `metric-details-${this.sanitiseFileNameSegment(metric.metricKey)}${scanFileToken}-${this.getIsoDateStamp()}.csv`;

        this.downloadCsv(csvContent, fileName);
        this.showCsvExportToast(
          "CSV export complete",
          `Exported ${this.formatRecordCount(exportRows.length)}.`,
          "success"
        );
        return;
      }

      if (!scanId || !this.isSelectedLazyMetricDetailSupported) {
        this.showCsvExportToast(
          "Unable to export CSV",
          "Metric detail rows are not available for export.",
          "error"
        );
        return;
      }

      this.showCsvExportToast(
        "CSV export started",
        "Fetching metric detail rows for export.",
        "info"
      );

      const exportResult = await this.fetchAllGenericMetricCsvRows({
        scanId,
        metricKey: metric.metricKey,
        metricLabel,
        evidenceContext,
        searchTerm: this.metricDetailSearchTerm || "",
        rowLimit: this.genericMetricCsvExportLimit
      });

      if (
        generation !== this.dataGeneration ||
        sequence !== this.metricRequestSequence
      ) {
        throw new Error(
          "Evidence changed during export. Reopen details and retry."
        );
      }
      if (!exportResult.rows.length) {
        this.showCsvExportToast(
          "No rows to export",
          "No metric detail rows matched the current search.",
          "warning"
        );
        return;
      }

      const csvContent = this.buildGenericMetricCsvContent(
        exportResult.rows,
        true
      );
      const fileName = `metric-details-${this.sanitiseFileNameSegment(metric.metricKey)}${scanFileToken}-${this.getIsoDateStamp()}.csv`;

      this.downloadCsv(csvContent, fileName);

      if (exportResult.wasCapped) {
        this.showCsvExportToast(
          "CSV export capped",
          `Exported the first ${this.formatValue(exportResult.rows.length)} matching detail rows.`,
          "warning"
        );
      } else {
        this.showCsvExportToast(
          "CSV export complete",
          `Exported ${this.formatRecordCount(exportResult.rows.length)}.`,
          "success"
        );
      }
    } catch (error) {
      const isIdentityAccessTruthMetric = IDENTITY_ACCESS_TRUTH_METRIC_KEYS.has(
        this.normaliseMetricKey(metric.metricKey)
      );
      this.showCsvExportToast(
        "Unable to export CSV",
        isIdentityAccessTruthMetric
          ? "Metric detail CSV could not be exported safely."
          : this.reduceError(error),
        "error"
      );
    } finally {
      this.isGenericMetricCsvExporting = false;
    }
  }
  async fetchAllGenericMetricCsvRows({
    scanId,
    metricKey,
    metricLabel,
    evidenceContext = {},
    searchTerm,
    rowLimit
  }) {
    const generation = this.dataGeneration;
    const sequence = this.metricRequestSequence;
    let cursor;
    let wasCapped = false;
    const rows = [];

    while (rows.length < rowLimit) {
      const page = sanitiseIpPayload(
        // eslint-disable-next-line no-await-in-loop
        await getMetricDetailsPage({
          scanId,
          metricKey,
          searchTerm,
          cursor: cursor || null,
          pageSize: GENERIC_METRIC_CSV_EXPORT_PAGE_SIZE
        })
      );
      if (
        generation !== this.dataGeneration ||
        sequence !== this.metricRequestSequence
      ) {
        throw new Error(
          "Evidence changed during export. Reopen details and retry."
        );
      }
      const pageRows = (page?.rows || []).map((detail) => ({
        metric: metricLabel,
        ...this.buildGenericMetricDetailRow(detail),
        ...evidenceContext,
        ...(this.isSessionMetric(metricKey) || this.isLoginMetric(metricKey)
          ? {
              evidenceState:
                page?.availabilityState ===
                DETAIL_AVAILABILITY_STATE_RETENTION_DEPTH_LIMITED
                  ? "Limited"
                  : "Observed",
              evidenceCaveat:
                page?.unavailableReason || evidenceContext.evidenceCaveat
            }
          : {})
      }));
      const remainingRows = rowLimit - rows.length;

      rows.push(...pageRows.slice(0, remainingRows));

      if (pageRows.length > remainingRows) {
        wasCapped = true;
        break;
      }

      if (!page?.hasMore) {
        break;
      }

      if (rows.length >= rowLimit) {
        wasCapped = true;
        break;
      }

      if (!page.nextCursor || page.nextCursor === cursor) {
        wasCapped = true;
        break;
      }

      cursor = page.nextCursor;
    }

    return {
      rows,
      wasCapped
    };
  }

  buildGenericMetricCsvContent(rows, includeScanProvenance = false) {
    return buildGenericMetricCsvContentHelper(rows, includeScanProvenance);
  }

  getLivePostureCardExportRows(card) {
    return buildLivePostureCardExportRowsHelper(
      card,
      LIVE_POSTURE_CSV_EXPORT_ROW_LIMIT
    );
  }

  buildLivePostureCardCsvContent(card) {
    return buildLivePostureCardCsvContentHelper(
      card,
      LIVE_POSTURE_CSV_EXPORT_ROW_LIMIT
    );
  }

  showCsvExportToast(title, message, variant) {
    this.dispatchEvent(
      new ShowToastEvent({
        title,
        message,
        variant
      })
    );
  }

  downloadCsv(csvContent, filename) {
    if (
      typeof Blob === "undefined" ||
      typeof URL === "undefined" ||
      !URL.createObjectURL
    ) {
      throw new Error(
        "CSV download is blocked by this browser or Lightning runtime."
      );
    }

    const csvBlob = new Blob([csvContent], { type: "text/plain" });
    const objectUrl = URL.createObjectURL(csvBlob);

    if (!objectUrl) {
      throw new Error(
        "CSV download is blocked by this browser or Lightning runtime."
      );
    }

    const link = document.createElement("a");

    link.href = objectUrl;
    link.download = filename;
    link.target = "_self";
    link.style.display = "none";

    try {
      document.body.appendChild(link);
      link.click();
    } finally {
      if (link.parentNode) {
        link.parentNode.removeChild(link);
      }

      URL.revokeObjectURL(objectUrl);
    }
  }

  resetSelectedMetricPageState() {
    this.clearMetricDetailSearchTimer();
    this.metricRequestSequence += 1;
    this.selectedMetricPageRows = [];
    this.selectedMetricEvidenceRows = [];
    this.selectedMetricEvidenceGroups = [];
    this.selectedMetricUserRows = [];
    this.selectedMetricEvidenceKind = undefined;
    this.evidenceGroupOpenState = {};
    this.evidenceParentControlKeys = {};
    this.evidenceParentControlSequence = 0;
    this.selectedMetricNextCursor = undefined;
    this.selectedMetricHasMore = false;
    this.selectedMetricIsLoading = false;
    this.selectedMetricError = undefined;
    this.selectedMetricReadFailed = false;
    this.selectedMetricReadPromise = undefined;
    this.selectedMetricAvailabilityState = undefined;
    this.selectedMetricUnavailableReason = undefined;
  }

  resetEntitlementComparisonState() {
    this.entitlementComparison = undefined;
    this.entitlementComparisonError = undefined;
    this.isEntitlementComparisonLoading = false;
    this.hasRequestedEntitlementComparison = false;
  }

  loadSelectedMetricDetailsPage(cursor) {
    const read = this.readSelectedMetricDetailsPage(cursor);
    this.selectedMetricReadPromise = read;
    return read;
  }

  async readSelectedMetricDetailsPage(cursor) {
    const requestSequence = ++this.metricRequestSequence;
    const generation = this.dataGeneration;
    const scanContext = this.selectedMetricScanContext;
    const isCurrent = () =>
      requestSequence === this.metricRequestSequence &&
      generation === this.dataGeneration &&
      scanContext === this.selectedMetricScanContext;
    const metric = this.selectedMetric;
    const scanId = scanContext?.scanId;

    if (!metric || !scanId || !this.isSelectedLazyMetricDetailSupported) {
      return;
    }

    this.selectedMetricIsLoading = true;
    this.selectedMetricError = undefined;
    this.selectedMetricReadFailed = false;

    try {
      const page = sanitiseIpPayload(
        await getMetricDetailsPage({
          scanId,
          metricKey: metric.metricKey,
          searchTerm: this.metricDetailSearchTerm || "",
          cursor: cursor || null,
          pageSize: METRIC_DETAIL_PAGE_SIZE
        })
      );
      if (!isCurrent()) return;
      const rawRows = page?.rows || [];
      const grain = getSessionEvidenceGrain(metric.metricKey);
      this.selectedMetricEvidenceKind =
        grain ||
        (cursor
          ? this.selectedMetricEvidenceKind
          : rawRows.length &&
              rawRows.every((detail) => this.isSetupAuditDetail(detail))
            ? "audit"
            : undefined);
      const rows = rawRows.map((detail) => {
        return grain
          ? buildSessionEvidenceRow(detail)
          : this.selectedMetricEvidenceKind === "audit"
            ? buildSetupAuditEvidenceRow(detail)
            : this.buildSelectedMetricDetailPageRow(detail);
      });

      if (!cursor) {
        this.selectedMetricAvailabilityState = page?.availabilityState;
        this.selectedMetricUnavailableReason =
          this.isSessionMetric(metric.metricKey) ||
          this.isLoginMetric(metric.metricKey)
            ? page?.unavailableReason ||
              this.getIdentityAccessDetailAvailabilityMessage({
                metricKey: metric.metricKey,
                state: page?.availabilityState,
                reasonCode: page?.availabilityReasonCode
              })
            : this.isIdentityAccessExactDetailLazyMetric(metric.metricKey)
              ? this.getIdentityAccessDetailAvailabilityMessage({
                  metricKey: metric.metricKey,
                  state: page?.availabilityState,
                  reasonCode: page?.availabilityReasonCode
                })
              : page?.unavailableReason;
      }

      this.selectedMetricPageRows = cursor
        ? [...this.selectedMetricPageRows, ...rows]
        : rows;
      this.selectedMetricNextCursor = page?.nextCursor;
      this.selectedMetricHasMore = Boolean(page?.hasMore);
      if (this.isSelectedGroupedEvidenceMetric) {
        this.selectedMetricEvidenceRows = this.selectedMetricPageRows;
        this.rebuildSelectedMetricEvidenceGroups();
      } else if (grain === "user") {
        this.selectedMetricUserRows = this.selectedMetricPageRows.map(
          (row) => ({
            key: row.key,
            ...row.parent,
            // Only the unique-user DTO stores an observed-session count.
            // Inactive-user rows store duration, which is not a user count.
            observedSessions:
              this.selectedMetricKey === "sessionsuniqueusercount"
                ? row.observedSessions
                : undefined
          })
        );
      }
      if (
        page?.availabilityState === "unavailable" &&
        !this.selectedMetricPageRows.length
      ) {
        this.selectedMetricError = this.isIdentityAccessExactDetailLazyMetric(
          metric.metricKey
        )
          ? this.selectedMetricUnavailableReason
          : page?.unavailableReason || "Metric details unavailable.";
      }
    } catch (error) {
      if (!isCurrent()) return;
      this.selectedMetricReadFailed = true;
      this.selectedMetricError = IDENTITY_ACCESS_TRUTH_METRIC_KEYS.has(
        this.normaliseMetricKey(metric.metricKey)
      )
        ? "Metric details could not be loaded safely."
        : this.reduceError(error);
      this.selectedMetricHasMore = false;
      this.selectedMetricNextCursor = undefined;
    } finally {
      if (isCurrent()) this.selectedMetricIsLoading = false;
    }
  }

  handleAssetRowAction(event) {
    if (event.detail.action.name !== "open_asset") {
      return;
    }

    this.assetOpenRequestSequence += 1;
    this.openAssetEditModal(event.detail.row);
  }

  openAssetEditModal(asset) {
    this.selectedAssetContext = {
      asset,
      sources: findAssetSourcesForAssetHelper({
        assetSources: this.assetSources,
        selectedAsset: asset
      }),
      usages: findAssetUsagesForAssetHelper({
        assetUsages: this.assetUsages,
        selectedAsset: asset
      })
    };
    this.selectedAsset = asset;
    this.isAssetEditModalOpen = true;
  }

  refreshSelectedAssetContext() {
    if (!this.isAssetEditModalOpen || !this.selectedAssetId) return;
    if (this.entitlementsAssetLoadState !== "available") return;
    const asset = this.buildDisplayAssets(
      this.entitlementsCurrentAssetRows
    ).find((item) => item.assetId === this.selectedAssetId);
    if (asset) this.openAssetEditModal(asset);
    else this.closeAssetEditModal();
  }

  async handleIntegrationAssetDetail(event) {
    const actionName = event.detail?.action?.name;

    if (actionName === "open_connected_app_evidence_passport") {
      this.openConnectedAppEvidencePassport(event.detail?.row);
      return;
    }

    if (actionName !== "open_asset") {
      return;
    }

    const row = event.detail?.row;
    const requestedAssetId = row?.securityAssetId;
    const requestSequence = ++this.assetOpenRequestSequence;
    const generation = this.dataGeneration;
    const integrationGeneration = this.integrationPageGeneration;

    if (!requestedAssetId) {
      this.dispatchEvent(
        new ShowToastEvent({
          title: "Asset details unavailable",
          message:
            "This row is not linked to a retained asset record, so governance context is not available.",
          variant: "warning"
        })
      );
      return;
    }

    let asset;

    try {
      asset = await this.loadAssetForIntegrationSourceRow(row);
    } catch (error) {
      if (
        requestSequence !== this.assetOpenRequestSequence ||
        generation !== this.dataGeneration ||
        integrationGeneration !== this.integrationPageGeneration ||
        row?.securityAssetId !== requestedAssetId
      )
        return;
      this.dispatchEvent(
        new ShowToastEvent({
          title: "Unable to load asset context",
          message: this.reduceError(error),
          variant: "error"
        })
      );
      return;
    }

    if (
      requestSequence !== this.assetOpenRequestSequence ||
      generation !== this.dataGeneration ||
      integrationGeneration !== this.integrationPageGeneration ||
      row?.securityAssetId !== requestedAssetId
    )
      return;

    if (!asset) {
      this.dispatchEvent(
        new ShowToastEvent({
          title: "Asset details unavailable",
          message:
            "This row is linked to a retained asset record, but the full asset context is not available for your current access level.",
          variant: "warning"
        })
      );
      return;
    }

    this.openAssetEditModal(asset);
  }

  openConnectedAppEvidencePassport(row) {
    if (!row?.securityAssetId) {
      this.dispatchEvent(
        new ShowToastEvent({
          title: "Evidence passport unavailable",
          message:
            "This row is not linked to a retained asset record, so the Connected App evidence passport is not available.",
          variant: "warning"
        })
      );
      return;
    }

    if (this.isAssetEditModalOpen) {
      this.closeAssetEditModal();
    }

    if (this.isSourceDetailModalOpen) {
      this.closeSourceDetailModal();
    }

    this.assetOpenRequestSequence += 1;
    this.passportSnapshot = undefined;
    this.selectedConnectedAppEvidencePassportRow = row;
    const sources = this.assetSources;
    this.passportResolution = {
      source:
        sources.find(
          (source) =>
            source.id === row.sourceId ||
            source.sourceId === row.sourceId ||
            source.id === row.id
        ) || row,
      asset: this.findAssetForIntegrationSourceRow(row),
      sources,
      usages: this.assetUsages,
      findings: this.dashboardPreviewFindings
    };
    try {
      this.passportSnapshot = {
        app: this.connectedAppEvidencePassportApp,
        asset: this.selectedConnectedAppEvidencePassportAsset,
        sources: this.connectedAppEvidencePassportSources,
        usages: this.connectedAppEvidencePassportUsages,
        findings: this.connectedAppEvidencePassportFindings,
        gaps: this.connectedAppEvidencePassportEvidenceGaps,
        help: this.connectedAppEvidencePassportHelpText
      };
    } finally {
      this.passportResolution = undefined;
    }
    this.isConnectedAppEvidencePassportOpen = true;
  }

  findAssetForIntegrationSourceRow(row) {
    if (!row?.securityAssetId) {
      return undefined;
    }

    return (
      this.assets.find((asset) => asset?.assetId === row.securityAssetId) ||
      this.buildIntegrationSourceAssetShell(row)
    );
  }

  async loadAssetForIntegrationSourceRow(row) {
    if (!row?.securityAssetId) {
      return undefined;
    }

    const loadedAsset = this.findLoadedAssetForIntegrationSourceRow(row);

    if (loadedAsset) {
      return loadedAsset;
    }

    await this.ensureEntitlementsAssetsLoaded();
    return this.findLoadedAssetForIntegrationSourceRow(row);
  }

  ensureEntitlementsCurrentRecordsLoaded() {
    this.ensureEntitlementsAssetsLoaded();
    this.ensureEntitlementsAssetSourcesLoaded();
  }

  async ensureEntitlementsAssetsLoaded() {
    if (this.entitlementsAssetLoadState === "available") {
      return this.entitlementsCurrentAssetRows;
    }

    if (this.entitlementsAssetsLoadPromise) {
      return this.entitlementsAssetsLoadPromise;
    }

    const isCurrent = this.beginRead("ensureEntitlementsAssetsLoaded");
    this.entitlementsAssetLoadState = "loading";
    this.entitlementsAssetLoadReason = undefined;
    this.entitlementsAssetsLoadPromise = getAssetsForDashboard()
      .then((rows) => sanitiseIpPayload(rows))
      .then((rows) => {
        if (!isCurrent()) return [];
        const fetchedAssets = Array.isArray(rows) ? rows : [];
        this.entitlementsCurrentAssetRows = fetchedAssets;
        this.mergeDashboardAssets(fetchedAssets);
        this.entitlementsAssetLoadState = "available";
        return fetchedAssets;
      })
      .catch(() => {
        if (!isCurrent()) return [];
        // Retain prior rows with unavailable state.
        this.entitlementsAssetLoadState = "unavailable";
        this.entitlementsAssetLoadReason =
          "current asset records could not be retrieved";
        return [];
      })
      .finally(() => {
        if (!isCurrent()) return;
        this.entitlementsAssetsLoadPromise = undefined;
      });

    return this.entitlementsAssetsLoadPromise;
  }

  async ensureEntitlementsAssetSourcesLoaded() {
    if (this.entitlementsAssetSourceLoadState === "available") {
      return this.entitlementsCurrentAssetSourceRows;
    }

    if (this.entitlementsAssetSourcesLoadPromise) {
      return this.entitlementsAssetSourcesLoadPromise;
    }

    const isCurrent = this.beginRead("ensureEntitlementsAssetSourcesLoaded");
    this.entitlementsAssetSourceLoadState = "loading";
    this.entitlementsAssetSourceLoadReason = undefined;
    this.entitlementsAssetSourcesLoadPromise =
      getEntitlementsAssetSourcesForDashboard()
        .then((rows) => sanitiseIpPayload(rows))
        .then((rows) => {
          if (!isCurrent()) return [];
          const fetchedSources = Array.isArray(rows) ? rows : [];
          this.entitlementsCurrentAssetSourceRows = fetchedSources;
          this.entitlementsAssetSourceLoadState = "available";
          return fetchedSources;
        })
        .catch(() => {
          if (!isCurrent()) return [];
          // Retain prior rows with unavailable state.
          this.entitlementsAssetSourceLoadState = "unavailable";
          this.entitlementsAssetSourceLoadReason =
            "linked Salesforce records could not be retrieved";
          return [];
        })
        .finally(() => {
          if (!isCurrent()) return;
          this.entitlementsAssetSourcesLoadPromise = undefined;
        });

    return this.entitlementsAssetSourcesLoadPromise;
  }

  findLoadedAssetForIntegrationSourceRow(row) {
    if (!row?.securityAssetId) {
      return undefined;
    }

    return this.assets.find((asset) => asset?.assetId === row.securityAssetId);
  }

  mergeDashboardAssets(fetchedAssets = []) {
    const assetsById = new Map();

    (this.dashboard?.assets || []).forEach((asset) => {
      if (asset?.assetId) {
        assetsById.set(asset.assetId, asset);
      }
    });

    (fetchedAssets || []).forEach((asset) => {
      if (asset?.assetId) {
        assetsById.set(asset.assetId, asset);
      }
    });

    this.dashboard = {
      ...(this.dashboard || {}),
      assets: Array.from(assetsById.values())
    };
  }

  buildIntegrationSourceAssetShell(row) {
    const isOAuthObserved = this.isOAuthObservedSource(row);
    const assetName = this.cleanMetricDetailDisplayValue(
      row?.securityAssetName || row?.sourceRecordName || row?.sourceNameDisplay,
      isOAuthObserved ? "Unknown OAuth Client" : "Unknown Connected App"
    );
    const assetStatus = this.cleanMetricDetailDisplayValue(
      isOAuthObserved
        ? row?.sourceStatus
        : row?.sourceStatusDisplay || row?.sourceStatus,
      "Unknown"
    );
    const assetRows = buildDashboardAssetsHelper({
      assets: [
        {
          assetId: row.securityAssetId,
          name: assetName,
          assetType: isOAuthObserved ? "OAuth Client" : "Connected App",
          assetStatus,
          riskLevel: "Unknown",
          isRetainedAssetShell: true,
          canEditCommercialDetails: false,
          canEditGovernanceContext: false,
          canEditPayType: false,
          canEditVendor: false,
          canEditBusinessOwner: false,
          canEditTechnicalOwner: false,
          canEditRenewalDate: false,
          canEditPurchasedLicenceCount: false,
          canEditAssignedLicenceCount: false,
          canEditLicenceModel: false,
          canEditUsageHealth: false,
          canEditNotes: false,
          canEditPurpose: false,
          canEditReviewStatus: false,
          canEditLastReviewedDate: false
        }
      ],
      formatOptionalValue: (value) => this.formatOptionalValue(value),
      formatValue: (value) => this.formatValue(value)
    });

    return assetRows[0];
  }

  getConnectedAppEvidencePassportEvidenceState({ source, asset } = {}) {
    if (this.passportResolution?.evidenceState)
      return this.passportResolution.evidenceState;
    const familyKey = this.getSourceScannerFamilyKey({
      source,
      selectedSourceAsset: asset
    });
    const evidenceState = familyKey
      ? this.scannerFamilyEvidenceStateByFamilyKey.get(familyKey) || "unknown"
      : "unknown";
    const config =
      METRIC_SCANNER_FAMILY_STATE_CONFIG[evidenceState] ||
      METRIC_SCANNER_FAMILY_STATE_CONFIG.unknown;
    const diagnostic = this.getScannerFamilyDiagnostic(
      familyKey,
      evidenceState
    );

    const label = diagnostic?.metricLabel || config.label;
    if (this.passportResolution) this.passportResolution.evidenceState = label;
    return label;
  }

  getConnectedAppEvidencePassportMatchValues() {
    const row = this.selectedConnectedAppEvidencePassportRow;
    const source = this.selectedConnectedAppEvidencePassportSource;
    const asset = this.selectedConnectedAppEvidencePassportAsset;
    const values = [
      row?.sourceNameDisplay,
      row?.sourceRecordName,
      row?.securityAssetName,
      source?.sourceNameDisplay,
      source?.sourceRecordName,
      source?.securityAssetName,
      asset?.name
    ]
      .map((value) => this.normalisePassportMatchValue(value))
      .filter(Boolean);

    return new Set(values);
  }

  normalisePassportMatchValue(value) {
    return String(value || "")
      .trim()
      .replace(/\s+/g, " ")
      .toLowerCase();
  }

  get selectedConnectedAppEvidencePassportAssetId() {
    return (
      this.selectedConnectedAppEvidencePassportAsset?.assetId ||
      this.selectedConnectedAppEvidencePassportRow?.securityAssetId ||
      this.selectedConnectedAppEvidencePassportSource?.securityAssetId ||
      null
    );
  }

  isConnectedAppEvidencePassportFindingMatch({
    finding,
    matchValues,
    selectedAssetId
  }) {
    if (!finding) {
      return false;
    }

    if (finding.securityAssetId) {
      return (
        Boolean(selectedAssetId) && finding.securityAssetId === selectedAssetId
      );
    }

    return this.isConservativeConnectedAppPassportFallbackMatch({
      finding,
      matchValues
    });
  }

  isConservativeConnectedAppPassportFallbackMatch({ finding, matchValues }) {
    if (!finding || !(matchValues instanceof Set) || matchValues.size === 0) {
      return false;
    }

    if (!this.isConnectedAppPassportFallbackFamily(finding)) {
      return false;
    }

    return [
      finding.sourceRecordName,
      finding.sourceRecordDisplay,
      finding.relatedAssetName
    ].some((value) => {
      const normalisedValue = this.normalisePassportMatchValue(value);
      return (
        normalisedValue &&
        !CONNECTED_APP_PASSPORT_GENERIC_MATCH_VALUES.has(normalisedValue) &&
        matchValues.has(normalisedValue)
      );
    });
  }

  isConnectedAppPassportFallbackFamily(finding) {
    const sourceObjectKey = this.normalisePassportMatchValue(
      finding?.sourceObjectApiName
    );
    const familyKey = String(finding?.scannerFamilyKey || "")
      .trim()
      .toLowerCase();

    return (
      CONNECTED_APP_PASSPORT_FALLBACK_SOURCE_OBJECT_KEYS.has(sourceObjectKey) ||
      CONNECTED_APP_PASSPORT_FALLBACK_SCANNER_FAMILY_KEYS.has(familyKey)
    );
  }

  buildConnectedAppEvidencePassportFindingRow(finding) {
    const sourceRecordDisplay =
      finding.sourceRecordDisplay ||
      finding.sourceRecordName ||
      "Source record unavailable";

    return {
      id: finding.id,
      title: finding.title,
      categoryDisplay: this.cleanMetricDetailDisplayValue(
        finding.category,
        "Category not captured"
      ),
      severity: this.cleanMetricDetailDisplayValue(
        finding.severity,
        "Severity not captured"
      ),
      evidenceStatusDisplay:
        this.buildConnectedAppPassportFindingEvidenceStatus(finding),
      sourceRecordDisplay,
      sourceContextDisplay: this.buildConnectedAppPassportFindingSourceContext({
        finding,
        sourceRecordDisplay
      })
    };
  }

  buildConnectedAppPassportFindingEvidenceStatus(finding) {
    return [finding.evidenceType, finding.status]
      .map((value) => this.cleanMetricDetailDisplayValue(value, ""))
      .filter(Boolean)
      .join(" | ");
  }

  buildConnectedAppPassportFindingSourceContext({
    finding,
    sourceRecordDisplay
  }) {
    const sourceObjectLabel = this.getSourceObjectLabel(
      finding?.sourceObjectApiName
    );
    const candidates = [
      sourceObjectLabel,
      finding?.scannerFamilyKey
        ? this.formatSourceObjectLabel(finding.scannerFamilyKey)
        : null
    ];
    const existingValues = [
      sourceRecordDisplay,
      finding?.category,
      finding?.title,
      finding?.evidenceType,
      finding?.status
    ].map((value) => this.normalisePassportMatchValue(value));

    return (
      candidates.find((candidate) => {
        const normalisedCandidate = this.normalisePassportMatchValue(candidate);
        return (
          normalisedCandidate && !existingValues.includes(normalisedCandidate)
        );
      }) || "Retained finding row"
    );
  }

  handleAssetModalSourceSelect(event) {
    const sourceId =
      event.currentTarget.dataset.id || event.currentTarget.dataset.sourceId;
    const source = this.assetSources.find((item) => item.id === sourceId);

    if (!source) {
      return;
    }

    if (this.isAssetEditModalOpen) {
      this.closeAssetEditModal();
    }

    this.openSourceDetail(source);
  }

  openSourceDetail(source) {
    this.assetOpenRequestSequence += 1;
    this.sourceDetailSnapshot = undefined;
    this.selectedSource = source;
    const asset = findAssetForSourceHelper({
      assets: this.assets,
      selectedSource: source
    });
    const familyKey = this.getSourceScannerFamilyKey({
      source,
      selectedSourceAsset: asset
    });
    const familyStatus = familyKey
      ? this.scannerFamilyStatusByFamilyKey.get(familyKey)
      : undefined;
    this.sourceDetailResolution = {
      asset,
      usages: findAssetUsagesForSourceHelper({
        assetUsages: this.assetUsages,
        selectedSource: source
      }),
      familyKey,
      familyStatus,
      evidenceState: familyKey
        ? this.normaliseScannerFamilyEvidenceState(familyStatus?.evidenceState)
        : "unknown"
    };
    try {
      this.sourceDetailSnapshot = {
        source: this.selectedSourceDetail,
        asset,
        usages: this.sourceDetailResolution.usages
      };
    } finally {
      this.sourceDetailResolution = undefined;
    }
    this.isSourceDetailModalOpen = true;
  }

  closeSourceDetailModal() {
    this.isSourceDetailModalOpen = false;
    this.sourceDetailSnapshot = undefined;
    this.selectedSource = undefined;
  }

  closeAssetEditModal() {
    this.assetOpenRequestSequence += 1;
    this.isAssetEditModalOpen = false;
    this.selectedAssetContext = undefined;
    this.selectedAsset = undefined;
  }

  closeConnectedAppEvidencePassport() {
    this.isConnectedAppEvidencePassportOpen = false;
    this.passportSnapshot = undefined;
    this.selectedConnectedAppEvidencePassportRow = undefined;
  }

  async handleAssetEditSuccess() {
    this.dispatchEvent(
      new ShowToastEvent({
        title: "Asset updated",
        message: `${this.selectedAssetName} asset context was saved.`,
        variant: "success"
      })
    );

    this.closeAssetEditModal();
    await this.handleRefresh();
  }

  handleAssetEditError(event) {
    this.dispatchEvent(
      new ShowToastEvent({
        title: "Unable to update asset",
        message: this.reduceError(event.detail),
        variant: "error"
      })
    );
  }

  handleFindingSelect(event) {
    const findingId = event.currentTarget.dataset.id;
    this.openFindingDrawerById(findingId);
  }

  handleOverviewTopFindingSelect(event) {
    const findingId = event.currentTarget.dataset.id;

    if (!findingId) {
      return;
    }

    this.openFindingDrawerById(findingId);
  }

  async handleOverviewSeveritySelect(event) {
    const severity = event.currentTarget?.dataset?.severity;
    const exactCount =
      severity === "Critical"
        ? this.overviewCriticalFindingCount
        : severity === "High"
          ? this.overviewHighFindingCount
          : 0;

    if (!severity || exactCount <= 0) {
      return;
    }

    this.activeProductRailItem = "";
    this.activePhaseOneTab = "findings";
    this.findingDomainFilter = FINDING_DOMAIN_FILTER_ALL_VALUE;
    this.findingSourceFilter = FINDING_SOURCE_FILTER_ALL_VALUE;
    this.findingSeverityFilter = severity;
    this.resetFindingVisibleLimits();
    this.setFindingDisclosureStateForSeverity(severity);
    await this.resetFindingPage(true);

    if (
      this.isFindingsTab &&
      this.findingSeverityFilter === severity &&
      !this.findingPageError
    ) {
      this.focusFindingDisclosure(this.normaliseSeverity(severity));
    }
  }

  async handleOverviewViewAllFindings() {
    const filtersChanged =
      this.findingDomainFilter !== FINDING_DOMAIN_FILTER_ALL_VALUE ||
      this.findingSourceFilter !== FINDING_SOURCE_FILTER_ALL_VALUE ||
      this.findingSeverityFilter !== FINDING_SEVERITY_FILTER_ALL;

    this.activeProductRailItem = "";
    this.activePhaseOneTab = "findings";
    this.findingDomainFilter = FINDING_DOMAIN_FILTER_ALL_VALUE;
    this.findingSourceFilter = FINDING_SOURCE_FILTER_ALL_VALUE;
    this.findingSeverityFilter = FINDING_SEVERITY_FILTER_ALL;
    this.resetFindingPresentationState();
    if (filtersChanged) {
      await this.resetFindingPage(true);
    }
    this.scrollToDashboardTarget(FINDINGS_PANEL_TARGET_ID);
  }

  openFindingDrawerById(findingId) {
    const finding =
      this.findings.find((item) => item.id === findingId) ||
      this.dashboardPreviewFindings.find((item) => item.id === findingId);

    if (!finding) {
      return;
    }

    this.selectedFinding = finding;
    this.initialiseFindingReviewState(finding);
    this.isFindingDrawerOpen = true;
  }

  closeFindingDrawer() {
    this.isFindingDrawerOpen = false;
    this.selectedFinding = undefined;
    this.initialiseFindingReviewState();
  }

  handleFindingReviewStatusChange(event) {
    this.findingReviewStatus = event.detail.value;

    if (!this.isAcceptedRiskReviewStatus) {
      this.findingRiskAcceptedUntil = undefined;
    }
  }

  handleFindingReviewNotesChange(event) {
    this.findingReviewNotes = event.detail.value;
  }

  handleFindingRiskAcceptedUntilChange(event) {
    this.findingRiskAcceptedUntil = event.detail.value || undefined;
  }

  async handleSaveFindingReview() {
    if (!this.selectedFinding) {
      return;
    }

    this.isSavingFindingReview = true;
    this.findingReviewError = undefined;

    try {
      const result = sanitiseIpPayload(
        await updateFindingReview({
          findingId: this.selectedFinding.id,
          reviewStatus: this.findingReviewStatus,
          reviewNotes: this.findingReviewNotes,
          riskAcceptedUntil: this.isAcceptedRiskReviewStatus
            ? this.findingRiskAcceptedUntil || null
            : null
        })
      );

      this.updateFindingReviewState(result);

      this.dispatchEvent(
        new ShowToastEvent({
          title: "Finding review saved",
          message: result?.message || "The finding review was updated.",
          variant: "success"
        })
      );
    } catch (error) {
      this.findingReviewError = this.reduceError(error);
      this.dispatchEvent(
        new ShowToastEvent({
          title: "Unable to save finding review",
          message: this.findingReviewError,
          variant: "error"
        })
      );
    } finally {
      this.isSavingFindingReview = false;
    }
  }

  async handleVerifySetupReadiness() {
    if (this.isVerifySetupReadinessDisabled) {
      return;
    }

    this.isVerifyingSetupReadiness = true;
    this.setupReadinessError = undefined;
    this.setupVerificationFeedback = undefined;
    this.setupAuthenticationError = undefined;

    try {
      const result = await verifySetupReadiness();

      if (!result) {
        throw new Error("Setup readiness result unavailable.");
      }

      const completedResult = {
        ...result,
        verificationAttempted: true
      };
      this.setupReadiness = completedResult;

      try {
        await refreshApex(this.wiredDashboardResult);
      } catch {
        this.dispatchEvent(
          new ShowToastEvent({
            title: "Setup checked — dashboard refresh unavailable",
            message:
              "The latest setup result is shown, but the dashboard could not refresh automatically. Use Refresh to try again.",
            variant: "warning"
          })
        );
      }

      this.setupReadiness = completedResult;
      this.setupVerificationFeedback = `Verification completed. ${this.setupReadinessStateLabel}. ${this.setupReadinessMessage}`;
    } catch {
      this.setupReadiness = {
        ...this.currentSetupReadiness,
        state: this.currentSetupReadiness.hasEverReachedReady
          ? SETUP_READINESS_CONNECTION_ATTENTION
          : "TOOLING_SMOKE_REQUIRED",
        message: SETUP_READINESS_VERIFY_ERROR,
        toolingConnectionStatus: "Needs attention",
        toolingClassification: undefined,
        verificationAttempted: true,
        verificationRetryAvailable: true
      };
      this.setupReadinessError = SETUP_READINESS_VERIFY_ERROR;
      this.setupVerificationFeedback = undefined;
      this.dispatchEvent(
        new ShowToastEvent({
          title: "Unable to verify setup",
          message: SETUP_READINESS_VERIFY_ERROR,
          variant: "error"
        })
      );
    } finally {
      this.isVerifyingSetupReadiness = false;
    }
  }

  async handleSetupAuthentication() {
    if (this.isSetupAuthenticationDisabled) return;
    this.isLaunchingSetupAuthentication = true;
    this.setupAuthenticationError = undefined;
    try {
      const authenticationUrl = await getSetupAuthenticationUrl();
      if (typeof authenticationUrl !== "string" || !authenticationUrl.trim()) {
        throw new Error("Authentication URL unavailable.");
      }
      this.handleSetupNavigation();
      this[NavigationMixin.Navigate]({
        type: "standard__webPage",
        attributes: { url: authenticationUrl }
      });
    } catch {
      this.setupAuthenticationError =
        "Authentication could not be opened. Use the Salesforce Setup authentication link, then Recheck status.";
    } finally {
      this.isLaunchingSetupAuthentication = false;
    }
  }

  async handleCopySetupCallbackUrl() {
    const callbackUrl = this.localAppCallbackUrl;
    if (!callbackUrl) {
      return;
    }

    this.setupCallbackCopyFeedback = undefined;
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error("Clipboard unavailable.");
      }
      await navigator.clipboard.writeText(callbackUrl);
      this.setupCallbackCopyFeedback = "Callback URL copied.";
    } catch {
      this.setupCallbackCopyFeedback =
        "Copy is unavailable. Select and copy the callback URL manually.";
    }
  }

  async handlePrepareSetupEndpoints() {
    if (this.isPrepareSetupEndpointsDisabled) {
      return;
    }

    this.isPreparingSetupEndpoints = true;
    this.setupEndpointPreparationFeedback = undefined;
    this.setupEndpointPreparationError = undefined;
    this.setupCallbackCopyFeedback = undefined;
    try {
      const result = await prepareSetupEndpoints();
      if (result?.success !== true) {
        if (
          result?.failureCategory === "AUTHENTICATED_CONNECTION_PROTECTED" ||
          result?.failureCategory === "READY_ALREADY_REACHED"
        ) {
          this.setupReadiness = {
            ...this.currentSetupReadiness,
            endpointPreparationAvailable: false
          };
          this.setupEndpointPreparationFeedback =
            SETUP_ENDPOINT_PROTECTED_GUIDANCE;
          return;
        }
        if (result?.failureCategory === "AUTHENTICATION_STATUS_UNAVAILABLE") {
          this.setupReadiness = {
            ...this.currentSetupReadiness,
            endpointPreparationAvailable: false
          };
          this.setupEndpointPreparationFeedback =
            SETUP_ENDPOINT_AUTHENTICATION_UNKNOWN_GUIDANCE;
          return;
        }
        throw new Error("Endpoint preparation was not completed.");
      }

      this.setupReadiness = {
        ...this.currentSetupReadiness,
        endpointStatus: "Configured",
        endpointPreparationAvailable: false,
        ...(result.namedCredentialUpdated === true
          ? {
              calloutEnableStatus: "Not currently checked",
              calloutStatusMessage:
                "Recheck status to confirm whether Salesforce disabled Named Credential callouts after the endpoint update."
            }
          : {})
      };
      this.setupEndpointPreparationFeedback =
        SETUP_ENDPOINT_PREPARATION_SUCCESS;
      this.dispatchEvent(
        new ShowToastEvent({
          title: "Endpoints prepared",
          message: SETUP_ENDPOINT_PREPARATION_SUCCESS,
          variant: "success"
        })
      );

      try {
        await refreshApex(this.wiredDashboardResult);
      } catch {
        this.dispatchEvent(
          new ShowToastEvent({
            title: "Endpoints prepared - dashboard refresh unavailable",
            message:
              "The endpoint update completed, but the dashboard could not refresh automatically. Use Refresh to check setup again.",
            variant: "warning"
          })
        );
      }
    } catch {
      this.setupEndpointPreparationError = SETUP_ENDPOINT_PREPARATION_ERROR;
      this.dispatchEvent(
        new ShowToastEvent({
          title: "Unable to prepare endpoints",
          message: this.setupEndpointPreparationError,
          variant: "error"
        })
      );
    } finally {
      this.isPreparingSetupEndpoints = false;
    }
  }

  async handleRecheckSetupStatus() {
    if (this.isRecheckSetupStatusDisabled) {
      return;
    }
    this.isRecheckingSetupStatus = true;
    this.setupRecheckFeedback = undefined;
    this.setupRecheckError = undefined;
    this.setupVerificationFeedback = undefined;
    this.setupReadinessError = undefined;
    this.setupAuthenticationError = undefined;
    this.setupEndpointPreparationFeedback = undefined;
    this.setupEndpointPreparationError = undefined;
    this.setupCallbackCopyFeedback = undefined;
    let liveVerificationAttempted = false;
    try {
      await refreshApex(this.wiredDashboardResult);
      if (
        this.setupRecheckError ||
        !this.setupReadiness ||
        !this.hasDashboard
      ) {
        throw new Error("Setup status unavailable.");
      }
      if (
        this.currentSetupReadiness.endpointStatus === "Configured" &&
        this.currentSetupReadiness.calloutEnableStatus === "Enabled" &&
        this.currentSetupReadiness.oauthAuthenticationStatus === "Authenticated"
      ) {
        liveVerificationAttempted = true;
        const liveResult = await verifySetupReadiness();
        if (!liveResult) throw new Error("Tooling verification unavailable.");
        this.setupReadiness = { ...liveResult, verificationAttempted: true };
      }
      this.setupRecheckFeedback = `Setup status refreshed. ${this.setupModalSummary}`;
    } catch {
      if (liveVerificationAttempted) {
        this.setupReadiness = {
          ...this.currentSetupReadiness,
          state: SETUP_READINESS_CONNECTION_ATTENTION,
          message: SETUP_RECHECK_ERROR,
          toolingConnectionStatus: "Needs attention",
          toolingClassification: undefined,
          verificationAttempted: true,
          verificationRetryAvailable: true
        };
      }
      this.setupRecheckError = SETUP_RECHECK_ERROR;
    } finally {
      this.isRecheckingSetupStatus = false;
    }
  }

  async handleRunScan() {
    if (
      this.isRunningScan ||
      this.isRefreshingPage ||
      this.scanObservationState !== SCAN_OBSERVATION_IDLE
    ) {
      return;
    }

    if (!this.canStartScan) {
      if (this.canRunScan) {
        this.dispatchEvent(
          new ShowToastEvent({
            title: "Complete setup before running a scan",
            message: SETUP_READINESS_FALLBACK_MESSAGE,
            variant: "warning"
          })
        );
      }
      return;
    }

    this.isRunningScan = true;
    this.errorMessage = undefined;

    try {
      let liveReadiness;
      try {
        liveReadiness = await verifySetupReadiness();
        if (!liveReadiness)
          throw new Error("Tooling verification unavailable.");
        this.setupReadiness = {
          ...liveReadiness,
          verificationAttempted: true
        };
      } catch {
        this.setupReadiness = {
          ...this.currentSetupReadiness,
          state: SETUP_READINESS_CONNECTION_ATTENTION,
          message: SETUP_READINESS_VERIFY_ERROR,
          toolingConnectionStatus: "Needs attention",
          toolingClassification: undefined,
          verificationAttempted: true
        };
      }

      if (
        this.setupReadinessState !== SETUP_READINESS_READY ||
        this.currentSetupReadiness.toolingConnectionStatus !== "Verified"
      ) {
        this.refreshMessage = "Security scan was not queued.";
        this.dispatchEvent(
          new ShowToastEvent({
            title: this.isCurrentPrincipalReauthenticationRequired
              ? "Re-authenticate principal"
              : "Connection attention",
            message: this.setupReadinessMessage,
            variant: "warning"
          })
        );
        return;
      }

      this.firstScanObservation = !this.hasLatestScan;
      this.firstScanObservationProven = this.firstScanObservation;
      this.scanObservationState = SCAN_OBSERVATION_STARTING;
      this.scanObservationError = undefined;
      this.refreshMessage = this.scanProgressMessage;

      if (this.showOrgTypeWarning && !this.orgTypeWarningIsInformational) {
        this.dispatchEvent(
          new ShowToastEvent({
            title: this.orgTypeWarningTitle,
            message: this.orgTypeWarningMessage,
            variant: this.orgTypeWarningToastVariant
          })
        );
      }

      let result;

      try {
        result = sanitiseIpPayload(
          await startManualScan({ checksRequested: [] })
        );
      } catch (error) {
        this.errorMessage = this.reduceError(error);
        this.resetScanObservationState();
        this.refreshMessage = "Security scan was not queued.";

        this.dispatchEvent(
          new ShowToastEvent({
            title: "Unable to queue security scan",
            message: this.errorMessage,
            variant: "error"
          })
        );
        return;
      }

      const scanNumber =
        typeof result?.scanNumber === "string" ? result.scanNumber.trim() : "";

      this.dispatchEvent(
        new ShowToastEvent({
          title: "Security scan queued",
          message: scanNumber
            ? `Scan ${scanNumber} has been queued. Results will update automatically.`
            : "Your security scan has been queued. Results will update automatically.",
          variant: "success"
        })
      );

      this.refreshCoordinator.start(result?.scanId, result);
      try {
        await this.handleRefresh();
        if (this.refreshError) throw new Error("Refresh unavailable");
      } catch {
        this.dispatchEvent(
          new ShowToastEvent({
            title: "Scan queued — dashboard refresh failed",
            message:
              "The scan was queued, but the dashboard could not refresh automatically. Use Refresh to load the latest results.",
            variant: "warning"
          })
        );
      }
    } finally {
      this.isRunningScan = false;
    }
  }

  handleRefresh() {
    if (this.isRefreshingPage) return Promise.resolve();
    return this.refreshCoordinator.request({ full: true, retry: true });
  }

  async refreshPageData() {
    this.dataGeneration += 1;
    const generation = this.dataGeneration;
    this.invalidateScanDetails();
    const loaded = {
      options:
        this.hasLoadedComparisonScanOptions ||
        this.isComparisonScanOptionsLoading,
      history: this.hasRequestedRetainedScanHistory,
      entitlement: this.hasRequestedEntitlementComparison,
      assets: this.entitlementsAssetLoadState !== "not_loaded",
      sources: this.entitlementsAssetSourceLoadState !== "not_loaded"
    };
    this.hasLoadedComparisonScanOptions = false;
    this.isComparisonScanOptionsLoading = false;
    this.hasRequestedRetainedScanHistory = false;
    this.isRetainedScanHistoryLoading = false;
    this.hasRequestedEntitlementComparison = false;
    this.isEntitlementComparisonLoading = false;
    this.entitlementsAssetLoadState = "not_loaded";
    this.entitlementsAssetSourceLoadState = "not_loaded";
    this.entitlementsAssetsLoadPromise = undefined;
    this.entitlementsAssetSourcesLoadPromise = undefined;
    const wires = [
      this.wiredDashboardResult,
      this.wiredComparisonResult,
      this.wiredSbsUploadStatusResult
    ].filter(Boolean);
    const results = await Promise.allSettled(
      wires.map((value) => refreshApex(value))
    );
    if (!this.isConnected || generation !== this.dataGeneration) return;
    // refreshApex resolves only after the stored wire has received its DTO.
    // Its promise result is deliberately never treated as dashboard data.
    const requests = [];
    if (loaded.options) requests.push(this.ensureComparisonScanOptionsLoaded());
    if (loaded.history) requests.push(this.ensureRetainedScanHistoryLoaded());
    if (loaded.entitlement)
      requests.push(this.ensureEntitlementComparisonLoaded());
    if (loaded.assets) requests.push(this.ensureEntitlementsAssetsLoaded());
    if (loaded.sources)
      requests.push(this.ensureEntitlementsAssetSourcesLoaded());
    if (this.hasRequestedLivePosture) requests.push(this.loadLivePosture());
    if (this.canShowAutomatedFreezeAuditSection)
      requests.push(this.loadAutomatedFreezeAudit());
    if (this.hasRequestedAdminConfiguration)
      requests.push(this.loadAdminConfiguration(true));
    if (this.isMetricDetailsModalOpen)
      requests.push(this.loadSelectedMetricDetailsPage());
    if (this.isSbsEvidencePanelOpen && this.sbsEvidenceRequestedControlKey) {
      requests.push(
        this.handleOpenSbsEvidence(
          {
            currentTarget: {
              dataset: { controlKey: this.sbsEvidenceRequestedControlKey }
            }
          },
          true
        )
      );
    }
    if (this.selectedComparisonResult)
      requests.push(this.handleCompareSelectedScans());
    for (const child of this.template.querySelectorAll(
      "c-security-observatory-entitlements-assets-tab, c-security-observatory-integration-surface-tab"
    ))
      requests.push(child.refreshData());
    const loadedResults = await Promise.allSettled(requests);
    if (!this.isConnected || generation !== this.dataGeneration) return;
    this.refreshSelectedAssetContext();
    // A search can supersede the refresh-owned page while it is in flight.
    // Wait for the current page before classifying the coordinated refresh.
    let metricRead = this.selectedMetricReadPromise;
    while (this.isMetricDetailsModalOpen && metricRead) {
      // eslint-disable-next-line no-await-in-loop -- Follow only newer request ownership, never issue another read.
      await metricRead;
      if (metricRead === this.selectedMetricReadPromise) break;
      metricRead = this.selectedMetricReadPromise;
    }
    if (!this.isConnected || generation !== this.dataGeneration) return;
    const hasReadError =
      [
        this.comparisonScanOptionsError,
        this.retainedScanHistoryError,
        this.entitlementComparisonError,
        this.livePostureError,
        this.automatedFreezeAuditError,
        this.adminConfigurationError,
        this.isMetricDetailsModalOpen && this.selectedMetricReadFailed,
        this.sbsEvidenceError,
        this.selectedComparisonError,
        this.scheduledScanError,
        this.scanRecoveryError,
        this.comparisonNotice,
        this.uploadStatusError
      ].some(Boolean) ||
      this.entitlementsAssetLoadState === "unavailable" ||
      this.entitlementsAssetSourceLoadState === "unavailable";
    if (
      [...results, ...loadedResults].some(
        (result) => result.status === "rejected"
      ) ||
      this.wiredDashboardResult?.error ||
      hasReadError
    ) {
      throw new Error("Some views could not be refreshed");
    }
  }

  handleAutomatedFreezeAuditRefresh() {
    this.loadAutomatedFreezeAudit();
  }

  formatValue(value) {
    if (value === null || value === undefined || value === "") {
      return "0";
    }

    return Number(value).toLocaleString("en-GB");
  }

  formatSignedValue(value) {
    if (value === null || value === undefined || value === "") {
      return "0";
    }

    const numericValue = Number(value);

    if (!Number.isFinite(numericValue)) {
      return "0";
    }

    return `${numericValue > 0 ? "+" : ""}${numericValue.toLocaleString("en-GB")}`;
  }

  formatComparisonMetricDelta(delta) {
    return formatComparisonMetricDeltaHelper({
      delta,
      formatSignedValue: (value) => this.formatSignedValue(value),
      formatValue: (value) => this.formatValue(value)
    });
  }

  formatOptionalValue(value) {
    return value === null || value === undefined || value === ""
      ? "Not captured"
      : this.formatValue(value);
  }

  findRelatedAssetName(finding, details = []) {
    const sourceNames = new Set(
      [
        finding.sourceRecordName,
        ...details.map((detail) => detail.sourceRecordName)
      ].filter(Boolean)
    );

    const source = this.assetSources.find((assetSource) =>
      sourceNames.has(assetSource.sourceRecordName)
    );

    if (source?.securityAssetName) {
      return source.securityAssetName;
    }

    const asset = this.assets.find((item) => sourceNames.has(item.name));

    return asset?.name || "No linked asset found";
  }

  getSourceObjectLabel(sourceObjectApiName) {
    const sourceLabels = {
      ConnectedApplication: "Connected App",
      LoginHistory: "Login History",
      OAuthToken: "OAuth Usage",
      PackageLicense: "Package Licence",
      PermissionSetLicense: "Permission Set Licence",
      RemoteProxy: "Remote Site Setting",
      CorsWhitelistEntry: "Cross-Origin Resource Sharing Origin",
      CspTrustedSite: "Content Security Policy Trusted Site",
      ApexClass: "Apex Class",
      SecurityHealthCheckRisks: "Health Check Risk",
      UserLicense: "Salesforce User Licence",
      User: "User"
    };

    if (sourceLabels[sourceObjectApiName]) {
      return sourceLabels[sourceObjectApiName];
    }

    return this.formatSourceObjectLabel(sourceObjectApiName);
  }

  formatSourceObjectLabel(value) {
    if (!value) {
      return "Not captured";
    }

    return String(value)
      .replace(/__c$/u, "")
      .replace(/_/gu, " ")
      .replace(/([a-z])([A-Z])/gu, "$1 $2")
      .trim();
  }

  formatDateTime(value) {
    if (!value) {
      return "Not captured";
    }

    return new Intl.DateTimeFormat("en-GB", {
      dateStyle: "short",
      timeStyle: "short"
    }).format(new Date(value));
  }

  formatDate(value) {
    if (!value) {
      return "Not captured";
    }

    return new Intl.DateTimeFormat("en-GB", {
      dateStyle: "short"
    }).format(new Date(value));
  }

  getMetricSeverityDisplay(severity) {
    const normalisedSeverity = String(severity || "")
      .trim()
      .toLowerCase();

    if (
      !normalisedSeverity ||
      normalisedSeverity === "info" ||
      normalisedSeverity === "none"
    ) {
      return "";
    }

    return severity;
  }

  getMetricClass(severity, canSelect = false, isSelected = false) {
    const normalisedSeverity = String(severity || "None").toLowerCase();
    const classNames = [
      `metric metric-${normalisedSeverity.replaceAll(" ", "-")}`
    ];

    if (canSelect) {
      classNames.push("metric-selectable");
    }

    if (isSelected) {
      classNames.push("metric-selected");
    }

    return classNames.join(" ");
  }

  getBadgeClass(severity) {
    const normalisedSeverity = String(severity || "unknown").toLowerCase();

    return `severity-badge severity-${normalisedSeverity.replaceAll(" ", "-")}`;
  }

  normaliseSeverity(severity) {
    return String(severity || "")
      .trim()
      .toLowerCase();
  }

  normalisedIndex(index) {
    return index === -1 ? 999 : index;
  }

  initialiseFindingReviewState(finding) {
    const reviewState = buildFindingReviewStateHelper({
      defaultStatus: DEFAULT_FINDING_REVIEW_STATUS,
      finding,
      supportedStatuses: FINDING_REVIEW_STATUS_OPTIONS
    });

    this.findingReviewStatus = reviewState.findingReviewStatus;
    this.findingReviewNotes = reviewState.findingReviewNotes;
    this.findingRiskAcceptedUntil = reviewState.findingRiskAcceptedUntil;
    this.findingReviewError = undefined;
  }

  updateFindingReviewState(reviewResult) {
    if (!this.dashboard?.findings || !reviewResult?.findingId) {
      return;
    }

    const updatedFindings = applyFindingReviewResultHelper({
      findings: this.dashboard.findings,
      reviewResult
    });
    this.dashboardFindingPreviewRows = applyFindingReviewResultHelper({
      findings: this.dashboardFindingPreviewRows,
      reviewResult
    });
    this.findingListPagesByKey = Object.fromEntries(
      Object.entries(this.findingListPagesByKey).map(([key, page]) => [
        key,
        {
          ...page,
          rows: applyFindingReviewResultHelper({
            findings: page.rows || [],
            reviewResult
          })
        }
      ])
    );

    this.dashboard = {
      ...this.dashboard,
      findings: updatedFindings
    };
    this.selectedFinding =
      this.findings.find((finding) => finding.id === reviewResult.findingId) ||
      this.dashboardPreviewFindings.find(
        (finding) => finding.id === reviewResult.findingId
      );
    this.initialiseFindingReviewState(this.selectedFinding);
  }

  reduceError(error) {
    error = sanitiseIpPayload(error);
    if (Array.isArray(error?.body)) {
      return error.body.map((item) => item.message).join(", ");
    }

    return (
      error?.body?.message ||
      error?.message ||
      "Unable to load Security Observatory dashboard."
    );
  }

  isSectionOpen(sectionName) {
    return (this.activeSections || []).includes(sectionName);
  }

  isAdminConfigurationDataSectionName(sectionName) {
    return ADMIN_CONFIGURATION_DATA_SECTIONS.includes(sectionName);
  }

  isMetricSectionOpen(sectionName) {
    return (this.activeMetricSections || []).includes(
      this.getMetricSectionKey(sectionName)
    );
  }
}
