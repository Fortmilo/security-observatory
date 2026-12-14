public inherited sharing class SecurityObservatoryDetailReadService {
    private static Map<Id, List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus>> familyStatusesByScanId = new Map<Id, List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus>>();
    private static final Integer DEFAULT_PAGE_SIZE = 25;
    private static final Integer MAX_PAGE_SIZE = 50;
    private static final String EVIDENCE_LEVEL_TOP_ISSUES = 'TopIssues';
    private static final String EVIDENCE_LEVEL_BALANCED = 'Balanced';
    private static final String EVIDENCE_LEVEL_EVERYTHING = 'Everything';
    private static final String REASON_SOURCE_VISIBILITY_LIMITED = 'source_visibility_limited';
    private static final Map<String, String> LICENCE_FAMILY_BY_HOLDING_METRIC_KEY = new Map<String, String>{
        'package_licences.tracked_count' => SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
        'permission_set_licences.total_count' => SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
        'salesforce_user_licences.total_count' => SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER
    };
    private static final String CONNECTED_APPS_METRIC_KEY = 'connected_apps.total_count';
    private static final String OAUTH_ACTIVE_TOKEN_METRIC_KEY = 'oauth.active_token_count';
    private static final String OAUTH_STALE_TOKEN_METRIC_KEY = 'oauth.stale_token_count';
    private static final String OAUTH_INACTIVE_USER_METRIC_KEY = 'oauth.inactive_user_authorized_user_count';
    private static final String OAUTH_INACTIVE_AUTHORIZATION_METRIC_KEY = 'oauth.inactive_user_app_authorization_count';
    private static final String OAUTH_APPS_WITH_TOKENS_METRIC_KEY = 'oauth.apps_with_tokens_count';
    private static final String INACTIVE_USERS_METRIC_KEY = 'users.inactive_count';
    private static final String INACTIVE_CURRENT_SESSION_METRIC_KEY = 'sessions.inactive_user_current_session_count';
    private static final Map<String, String> SESSION_EVENT_FILTER_BY_METRIC_KEY = new Map<String, String>{
        'sessions.active_count' => '',
        'sessions.low_security_count' => 'AND ApiType__c = \'LOW\' ',
        'sessions.standard_security_count' => 'AND ApiType__c = \'STANDARD\' ',
        'sessions.oauth_count' => 'AND Application__c = \'Oauth2\' ',
        'sessions.api_count' => 'AND Application__c = \'API\' ',
        'sessions.aura_count' => 'AND Application__c = \'Aura\' ',
        'sessions.unknown_source_count' => 'AND Platform__c = \'Unknown\' ',
        'sessions.salesforce_ip_count' => 'AND Platform__c = \'Salesforce\' ',
        'sessions.external_source_count' => 'AND Platform__c = \'External\' '
    };
    private static final String SESSION_USER_METRIC_KEY = 'sessions.unique_user_count';
    private static final String SESSION_RETENTION_LIMIT_MESSAGE = 'Limited retained Session evidence. Rows are a bounded supporting population and may be fewer than the metric count.';
    private static final String FAILED_LOGIN_ATTEMPTS_METRIC_KEY = 'logins.failed_count';
    private static final String FAILED_LOGIN_USERS_METRIC_KEY = 'logins.users_with_failed_login_count';
    private static final String LOGIN_EVENT_METRIC_KEY = 'logins.total_attempt_count';
    private static final String LOGIN_USER_METRIC_KEY = 'logins.unique_user_count';
    private static final Map<String, String> LOGIN_EVENT_FILTER_BY_METRIC_KEY = new Map<String, String>{
        LOGIN_EVENT_METRIC_KEY => '',
        'logins.success_count' => 'AND Status__c = \'Success\' ',
        FAILED_LOGIN_ATTEMPTS_METRIC_KEY => 'AND Status__c = \'Failed\' ',
        'logins.api_attempt_count' => 'AND ApiType__c = \'API\' ',
        'logins.sso_attempt_count' => 'AND LoginType__c = \'SSO\' ',
        'logins.unknown_country_count' => 'AND CountryIso__c = \'Unknown\' ',
        'logins.legacy_tls_count' => 'AND RiskLevel__c = \'High\' '
    };
    private static final String LOGIN_RETENTION_LIMIT_MESSAGE = 'Limited retained Login evidence. Rows are a bounded supporting population and may be fewer than the metric count.';
    private static final Map<String, String> EXACT_SCAN_DETAIL_VISIBILITY_CLAUSE_BY_METRIC_KEY = new Map<String, String>{
        'users.frozen_count' => 'AND SourceObjectApiName__c = \'User\' AND DetailType__c = \'Frozen User\' ',
        'users.system_admin_count' => 'AND SourceObjectApiName__c = \'User\' AND DetailType__c = \'System Administrator User\' ',
        'identity.policy_checked_count' => 'AND UserActive__c = false AND SourceObjectApiName__c IN (\'Profile/PermissionSet\', \'AuthConfig\', \'LoginDiscoveryMethod\', \'SamlSsoConfig\') AND DetailType__c = \'Identity Policy Check\' ',
        'identity.mfa_sensitive_permission_count' => 'AND UserActive__c = true AND SourceObjectApiName__c IN (\'Profile\', \'PermissionSet\') AND DetailType__c = \'Sensitive Identity Permission\' ',
        'identity.users_with_broad_login_risk_count' => 'AND UserActive__c = true AND SourceObjectApiName__c = \'User\' AND DetailType__c = \'Broad Login Risk User\' ',
        'identity.policy_drift_count' => 'AND UserActive__c = true AND SourceObjectApiName__c = \'User\' AND DetailType__c = \'Identity Policy Drift User\' ',
        'delegated_admin.group_count' => 'AND UserActive__c = false AND SourceObjectApiName__c IN (\'DelegateGroup\', \'DelegatedGroup\') AND DetailType__c = \'Delegated Admin Group\' ',
        'delegated_admin.active_member_count' => 'AND UserActive__c = true AND SourceObjectApiName__c = \'User\' AND DetailType__c = \'Delegated Admin Member\' ',
        'delegated_admin.grant_count' => 'AND UserActive__c = false AND DetailType__c = \'Delegated Admin Grant\' ',
        'delegated_admin.risk_count' => 'AND ((UserActive__c = false AND SourceObjectApiName__c IN (\'DelegateGroup\', \'DelegatedGroup\') AND DetailType__c = \'Delegated Admin Risk\') ' +
        'OR (SourceObjectApiName__c = \'User\' AND DetailType__c = \'Delegated Admin Inactive Member\')) ',
        'login_access.checked_count' => 'AND UserActive__c = false AND SourceObjectApiName__c IN (\'LoginAccessPolicy\', \'UserLogin\') AND DetailType__c = \'Login Access Source Check\' ',
        'login_access.grant_count' => 'AND SourceObjectApiName__c = \'UserLogin\' AND DetailType__c = \'Login Access Grant\' ',
        'login_access.active_user_grant_count' => 'AND UserActive__c = true AND SourceObjectApiName__c = \'UserLogin\' AND DetailType__c = \'Active User Login Access\' ',
        'login_access.review_required_count' => 'AND UserActive__c = true AND SourceObjectApiName__c = \'UserLogin\' AND DetailType__c = \'Login Access Review Required\' ',
        INACTIVE_CURRENT_SESSION_METRIC_KEY => 'AND UserActive__c = false AND SourceObjectApiName__c = \'AuthSession\' AND DetailType__c = \'Inactive User Current Session\' ',
        FAILED_LOGIN_USERS_METRIC_KEY => 'AND SourceObjectApiName__c = \'LoginHistory\' AND DetailType__c = \'Failed Login User\' '
    };
    // These metrics count one source item per retained, sanitised row. Keep the
    // source and detail type in both the grouped count and the paged read so a
    // coverage/availability row cannot stand in for supporting evidence.
    private static final Map<String, String> DIRECT_SCAN_DETAIL_CLAUSE_BY_METRIC_KEY = new Map<String, String>{
        'namedcredential.total_count' => 'AND SourceObjectApiName__c = \'NamedCredential\' AND DetailType__c = \'Named Credential Inventory\' AND SensitiveDataRedacted__c = true ',
        'namedcredential.external_credential_count' => 'AND SourceObjectApiName__c = \'ExternalCredential\' AND DetailType__c = \'External Credential Inventory\' AND SensitiveDataRedacted__c = true ',
        'namedcredential.anonymous_count' => 'AND SourceObjectApiName__c = \'NamedCredential\' AND DetailType__c = \'Anonymous Named Credential\' AND SensitiveDataRedacted__c = true ',
        'namedcredential.merge_fields_header_count' => 'AND SourceObjectApiName__c = \'NamedCredential\' AND DetailType__c = \'Header Merge Fields Enabled\' AND SensitiveDataRedacted__c = true ',
        'namedcredential.merge_fields_body_count' => 'AND SourceObjectApiName__c = \'NamedCredential\' AND DetailType__c = \'Body Merge Fields Enabled\' AND SensitiveDataRedacted__c = true ',
        'namedcredential.missing_external_credential_count' => 'AND SourceObjectApiName__c = \'NamedCredential\' AND DetailType__c = \'Missing External Credential\' AND SensitiveDataRedacted__c = true ',
        'external_endpoints.named_credentials_count' => 'AND SourceObjectApiName__c = \'NamedCredential\' AND DetailType__c = \'Named Credential Endpoint\' AND SensitiveDataRedacted__c = true ',
        'external_endpoints.external_credentials_count' => 'AND SourceObjectApiName__c = \'ExternalCredential\' AND DetailType__c = \'External Credential\' AND SensitiveDataRedacted__c = true ',
        'external_endpoints.remote_site_settings_count' => 'AND SourceObjectApiName__c = \'RemoteProxy\' AND DetailType__c = \'Remote Site Setting Endpoint\' AND SensitiveDataRedacted__c = true ',
        'external_endpoints.cors_origins_count' => 'AND SourceObjectApiName__c = \'CorsWhitelistEntry\' AND DetailType__c = \'Cross-Origin Resource Sharing Origin\' AND SensitiveDataRedacted__c = true ',
        'external_endpoints.csp_trusted_sites_count' => 'AND SourceObjectApiName__c = \'CspTrustedSite\' AND DetailType__c = \'Content Security Policy Trusted Site\' AND SensitiveDataRedacted__c = true ',
        'external_endpoints.broad_origin_or_csp_count' => 'AND SourceObjectApiName__c IN (\'CorsWhitelistEntry\', \'CspTrustedSite\') AND DetailType__c = \'Broad Cross-Origin Resource Sharing or Content Security Policy Entry\' AND SensitiveDataRedacted__c = true ',
        'site.total_count' => 'AND SourceObjectApiName__c = \'Site\' AND DetailType__c = \'Site Inventory\' AND SensitiveDataRedacted__c = true ',
        'site.active_count' => 'AND SourceObjectApiName__c = \'Site\' AND DetailType__c = \'Active Site\' AND SensitiveDataRedacted__c = true ',
        'site.inactive_count' => 'AND SourceObjectApiName__c = \'Site\' AND DetailType__c = \'Inactive Site\' AND SensitiveDataRedacted__c = true ',
        'site.public_exposure_count' => 'AND SourceObjectApiName__c = \'Site\' AND DetailType__c = \'Public Site Exposure\' AND SensitiveDataRedacted__c = true ',
        'experiencecloud.network_count' => 'AND SourceObjectApiName__c = \'Network\' AND DetailType__c = \'Experience Cloud Network\' AND SensitiveDataRedacted__c = true ',
        'experiencecloud.active_network_count' => 'AND SourceObjectApiName__c = \'Network\' AND DetailType__c = \'Active Experience Cloud Network\' AND SensitiveDataRedacted__c = true ',
        'setup_audit.changes_7_days_count' => 'AND SourceObjectApiName__c = \'SetupAuditTrail\' AND DetailType__c = \'Setup Change\' AND SensitiveDataRedacted__c = true ',
        'setup_audit.changes_30_days_count' => 'AND SourceObjectApiName__c = \'SetupAuditTrail\' AND DetailType__c = \'Setup Change\' AND SensitiveDataRedacted__c = true ',
        'setup_audit.changes_90_days_count' => 'AND SourceObjectApiName__c = \'SetupAuditTrail\' AND DetailType__c = \'Setup Change\' AND SensitiveDataRedacted__c = true ',
        'setup_audit.sensitive_changes_7_days_count' => 'AND SourceObjectApiName__c = \'SetupAuditTrail\' AND DetailType__c = \'Sensitive Setup Change\' AND SensitiveDataRedacted__c = true ',
        'setup_audit.sensitive_changes_30_days_count' => 'AND SourceObjectApiName__c = \'SetupAuditTrail\' AND DetailType__c = \'Sensitive Setup Change\' AND SensitiveDataRedacted__c = true ',
        'setup_audit.sensitive_changes_90_days_count' => 'AND SourceObjectApiName__c = \'SetupAuditTrail\' AND DetailType__c = \'Sensitive Setup Change\' AND SensitiveDataRedacted__c = true ',
        'setup_audit.admin_or_delegated_admin_changes_count' => 'AND SourceObjectApiName__c = \'SetupAuditTrail\' AND DetailType__c = \'Admin Setup Change\' AND SensitiveDataRedacted__c = true ',
        'certificate.total_count' => 'AND SourceObjectApiName__c = \'Certificate\' AND DetailType__c = \'Certificate Inventory\' AND SensitiveDataRedacted__c = true ',
        'certificate.expiring_30_days_count' => 'AND SourceObjectApiName__c = \'Certificate\' AND DetailType__c = \'Certificate Expiring in 30 Days\' AND SensitiveDataRedacted__c = true ',
        'certificate.expiring_90_days_count' => 'AND SourceObjectApiName__c = \'Certificate\' AND DetailType__c = \'Certificate Expiring in 90 Days\' AND SensitiveDataRedacted__c = true ',
        'certificate.expired_count' => 'AND SourceObjectApiName__c = \'Certificate\' AND DetailType__c = \'Expired Certificate\' AND SensitiveDataRedacted__c = true ',
        'healthcheck.risk_count' => 'AND SourceObjectApiName__c = \'SecurityHealthCheckRisks\' AND DetailType__c = \'Health Check Risk\' AND SensitiveDataRedacted__c = true ',
        'healthcheck.informational_review_count' => 'AND SourceObjectApiName__c = \'SecurityHealthCheckRisks\' AND DetailType__c = \'Health Check Informational Review\' AND SensitiveDataRedacted__c = true '
    };
    private static final Set<String> RECONCILING_SCAN_DETAIL_METRIC_KEYS = new Set<String>{
        'users.active_count',
        'users.frozen_count',
        'users.system_admin_count',
        'users.no_recent_login_90_days_count',
        'users.admin_no_recent_login_90_days_count',
        'users.active_frozen_count',
        'api_access.users_with_api_enabled_count',
        'api_access.profile_source_user_count',
        'api_access.permission_set_source_user_count',
        'api_access.admin_user_count',
        'api_access.stale_or_never_login_user_count',
        'api_access.integration_user_count',
        'identity.policy_checked_count',
        'identity.mfa_sensitive_permission_count',
        'identity.users_with_broad_login_risk_count',
        'identity.policy_drift_count',
        'delegated_admin.group_count',
        'delegated_admin.active_member_count',
        'delegated_admin.grant_count',
        'delegated_admin.risk_count',
        'login_access.checked_count',
        'login_access.grant_count',
        'login_access.active_user_grant_count',
        'login_access.review_required_count',
        'sessions.active_count',
        'sessions.unique_user_count',
        'sessions.low_security_count',
        'sessions.standard_security_count',
        'sessions.oauth_count',
        'sessions.api_count',
        'sessions.aura_count',
        'sessions.unknown_source_count',
        'sessions.salesforce_ip_count',
        'sessions.external_source_count',
        INACTIVE_CURRENT_SESSION_METRIC_KEY,
        LOGIN_EVENT_METRIC_KEY,
        'logins.success_count',
        FAILED_LOGIN_ATTEMPTS_METRIC_KEY,
        LOGIN_USER_METRIC_KEY,
        FAILED_LOGIN_USERS_METRIC_KEY,
        'logins.api_attempt_count',
        'logins.sso_attempt_count',
        'logins.unknown_country_count',
        'logins.legacy_tls_count',
        OAUTH_INACTIVE_AUTHORIZATION_METRIC_KEY,
        'package_licences.tracked_count',
        'permission_set_licences.total_count',
        'salesforce_user_licences.total_count'
    };
    public static final String DETAIL_STATE_AVAILABLE = 'available';
    public static final String DETAIL_STATE_RETENTION_DEPTH_LIMITED = 'retention_depth_limited';
    public static final String DETAIL_STATE_NOT_RETAINED = 'not_retained';
    public static final String DETAIL_STATE_NOT_ASSESSED = 'not_assessed';
    public static final String DETAIL_STATE_UNAVAILABLE = 'unavailable';
    public static final String DETAIL_REASON_EXACT_RETAINED_DETAIL = 'exact_retained_detail';
    public static final String DETAIL_REASON_NO_RETAINED_EXACT_DETAIL = 'no_retained_exact_detail';
    public static final String DETAIL_REASON_METRIC_NOT_ASSESSED = 'metric_not_assessed';
    public static final String DETAIL_REASON_RETAINED_DETAIL_MISMATCH = 'retained_detail_mismatch';
    public static final String DETAIL_REASON_SCANNER_FAMILY_UNAVAILABLE = 'scanner_family_unavailable';
    private static final String DETAIL_FAILED_LOGIN_USERS_NOT_RETAINED = 'Per-user detail not retained at this evidence level.';
    private static final String DETAIL_METRIC_NOT_ASSESSED = 'Source returned no value for this metric.';
    private static final String DETAIL_AGGREGATE_ONLY = 'Aggregate count only; no safe detail rows were retained for this scan.';
    private static final String DETAIL_COUNT_MISMATCH = 'Unavailable - retained detail does not match the aggregate count.';
    private static final String DETAIL_RETENTION_DEPTH_LIMITED = 'Retained detail is limited by Top Issues. Run Balanced or Everything to review the complete affected-item list.';
    private static final String DETAIL_RETENTION_DEPTH_LIMITED_SOURCE_VISIBILITY = 'Retained detail is limited by Top Issues. Run Balanced or Everything to review deeper retained detail; caller-visible source evidence may still be incomplete.';
    private static final String DETAIL_SCANNER_FAMILY_UNAVAILABLE = 'Unavailable - exact retained detail could not be verified.';
    private static final String DETAIL_LICENCE_HOLDING_NOT_RETAINED = 'Licence holding detail was not retained at this evidence level.';
    private static final String OAUTH_GRANT_AGGREGATE_ONLY = 'No retained OAuth authorisation rows were available for this scan.';
    private static final String OAUTH_AUTHORIZATION_EVIDENCE_PREFIX = 'OAuth authorisation observed.';
    private static final String OAUTH_AUTHORIZATION_EVIDENCE_TYPE = 'OAuth authorisation';
    private static final String OAUTH_USAGE_SUMMARY_EVIDENCE_TYPE = 'OAuth usage summary';
    private static final String OAUTH_INACTIVE_USER_DETAIL_NOT_RETAINED = 'Inactive or frozen-user OAuth usage summary detail was not retained for this scan.';
    private static final String OAUTH_APPLICATION_DETAIL_NOT_RETAINED = 'Application-level detail not retained at this evidence level.';
    private static final String OAUTH_APPLICATION_DETAIL_NOT_ASSESSED = 'Not assessed — source returned no value for this metric.';
    private static final String OAUTH_APPLICATION_DETAIL_UNAVAILABLE = 'Unavailable — application-level detail could not be retrieved.';
    private static final String OAUTH_APPLICATION_DETAIL_MISMATCH = 'Unavailable — retained application detail does not match the aggregate count.';

    private class AssignmentSummaryEvidence {
        public Boolean captureSeen = false;
        public Boolean expectedSeen = false;
        public Boolean invalid = false;
        public String captureStatus;
        public Integer capturedCount;
        public Decimal expectedCount;
    }

    private class MetricDetailAvailability {
        String state;
        String reasonCode;
        String message;

        MetricDetailAvailability(
            String state,
            String reasonCode,
            String message
        ) {
            this.state = state;
            this.reasonCode = reasonCode;
            this.message = message;
        }
    }

    public static void applyMetricDetailAvailability(
        Id scanId,
        String effectiveEvidenceLevel,
        List<SecurityObservatoryController.MetricRow> metricRows,
        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatuses
    ) {
        classifyMetricRows(
            scanId,
            effectiveEvidenceLevel,
            metricRows,
            familyStatuses
        );
    }

    private static Map<String, MetricDetailAvailability> classifyMetricRows(
        Id scanId,
        String effectiveEvidenceLevel,
        List<SecurityObservatoryController.MetricRow> metricRows,
        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatuses
    ) {
        Map<String, MetricDetailAvailability> availabilities = new Map<String, MetricDetailAvailability>();
        if (scanId == null || metricRows == null || metricRows.isEmpty()) {
            return availabilities;
        }

        Set<String> requestedMetricKeys = new Set<String>();
        Set<String> directMetricKeys = new Set<String>();
        for (SecurityObservatoryController.MetricRow metricRow : metricRows) {
            if (
                metricRow != null &&
                (RECONCILING_SCAN_DETAIL_METRIC_KEYS.contains(
                    metricRow.metricKey
                ) ||
                DIRECT_SCAN_DETAIL_CLAUSE_BY_METRIC_KEY.containsKey(
                    metricRow.metricKey
                ))
            ) {
                requestedMetricKeys.add(metricRow.metricKey);
                if (
                    DIRECT_SCAN_DETAIL_CLAUSE_BY_METRIC_KEY.containsKey(
                        metricRow.metricKey
                    )
                ) {
                    directMetricKeys.add(metricRow.metricKey);
                }
            }
        }
        if (requestedMetricKeys.isEmpty()) {
            return availabilities;
        }

        Map<String, Integer> retainedCountByMetricKey = queryExactRetainedCounts(
            scanId,
            requestedMetricKeys
        );
        Map<String, Integer> allDirectCountByMetricKey = queryAllDirectRetainedCounts(
            scanId,
            directMetricKeys
        );
        Map<String, SecurityScannerFamilyEvidenceService.MetricEvidenceStatus> metricStatusByKey = new Map<String, SecurityScannerFamilyEvidenceService.MetricEvidenceStatus>();
        Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatusByKey = new Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus>();

        if (familyStatuses != null) {
            for (
                SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus familyStatus : familyStatuses
            ) {
                if (
                    familyStatus == null ||
                    String.isBlank(familyStatus.familyKey)
                ) {
                    continue;
                }
                familyStatusByKey.put(familyStatus.familyKey, familyStatus);
                if (familyStatus.metricStatuses == null) {
                    continue;
                }
                for (
                    SecurityScannerFamilyEvidenceService.MetricEvidenceStatus metricStatus : familyStatus.metricStatuses
                ) {
                    if (
                        metricStatus != null &&
                        requestedMetricKeys.contains(metricStatus.metricKey)
                    ) {
                        metricStatusByKey.put(
                            metricStatus.metricKey,
                            metricStatus
                        );
                    }
                }
            }
        }

        Boolean isTopIssues = SecurityObservatoryExposurePolicy.isTopIssues(
            effectiveEvidenceLevel
        );
        for (SecurityObservatoryController.MetricRow metricRow : metricRows) {
            if (
                metricRow == null ||
                !requestedMetricKeys.contains(metricRow.metricKey)
            ) {
                continue;
            }

            Integer safeCount = retainedCountByMetricKey.containsKey(
                    metricRow.metricKey
                )
                ? retainedCountByMetricKey.get(metricRow.metricKey)
                : 0;
            MetricDetailAvailability availability = allDirectCountByMetricKey.containsKey(
                    metricRow.metricKey
                ) &&
                allDirectCountByMetricKey.get(metricRow.metricKey) > safeCount
                ? new MetricDetailAvailability(
                      DETAIL_STATE_UNAVAILABLE,
                      DETAIL_REASON_RETAINED_DETAIL_MISMATCH,
                      DETAIL_COUNT_MISMATCH
                  )
                : classifyMetricDetailAvailability(
                      metricRow,
                      safeCount,
                      metricStatusByKey.get(metricRow.metricKey),
                      familyStatusByKey,
                      isTopIssues
                  );
            metricRow.detailAvailabilityState = availability.state;
            metricRow.detailAvailabilityReasonCode = availability.reasonCode;
            availabilities.put(metricRow.metricKey, availability);
        }
        return availabilities;
    }

    private static MetricDetailAvailability classifyMetricDetailAvailability(
        SecurityObservatoryController.MetricRow metricRow,
        Integer retainedCount,
        SecurityScannerFamilyEvidenceService.MetricEvidenceStatus metricStatus,
        Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatusByKey,
        Boolean isTopIssues
    ) {
        if (metricRow.numberValue == null) {
            if (
                (LICENCE_FAMILY_BY_HOLDING_METRIC_KEY.containsKey(
                    metricRow.metricKey
                ) ||
                DIRECT_SCAN_DETAIL_CLAUSE_BY_METRIC_KEY.containsKey(
                    metricRow.metricKey
                )) &&
                metricStatus != null &&
                (metricStatus.evidenceState ==
                SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR ||
                metricStatus.evidenceState ==
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE)
            ) {
                return new MetricDetailAvailability(
                    DETAIL_STATE_UNAVAILABLE,
                    DETAIL_REASON_SCANNER_FAMILY_UNAVAILABLE,
                    DETAIL_SCANNER_FAMILY_UNAVAILABLE
                );
            }
            return new MetricDetailAvailability(
                DETAIL_STATE_NOT_ASSESSED,
                DETAIL_REASON_METRIC_NOT_ASSESSED,
                DETAIL_METRIC_NOT_ASSESSED
            );
        }

        Integer expectedCount = normaliseNonNegativeInteger(
            metricRow.numberValue
        );
        if (expectedCount == null) {
            return new MetricDetailAvailability(
                DETAIL_STATE_UNAVAILABLE,
                DETAIL_REASON_RETAINED_DETAIL_MISMATCH,
                DETAIL_COUNT_MISMATCH
            );
        }

        Boolean isLegacyDelegatedAdminMetric =
            metricRow.metricKey != null &&
            metricRow.metricKey.startsWith('delegated_admin.');
        if (isLegacyDelegatedAdminMetric) {
            if (retainedCount == expectedCount) {
                return new MetricDetailAvailability(
                    DETAIL_STATE_AVAILABLE,
                    DETAIL_REASON_EXACT_RETAINED_DETAIL,
                    null
                );
            }
            if (retainedCount > 0) {
                return new MetricDetailAvailability(
                    DETAIL_STATE_UNAVAILABLE,
                    DETAIL_REASON_RETAINED_DETAIL_MISMATCH,
                    DETAIL_COUNT_MISMATCH
                );
            }
            return new MetricDetailAvailability(
                DETAIL_STATE_NOT_RETAINED,
                DETAIL_REASON_NO_RETAINED_EXACT_DETAIL,
                DETAIL_AGGREGATE_ONLY
            );
        }

        if (!hasUsableMetricEvidenceState(metricStatus, expectedCount)) {
            String evidenceState = metricStatus == null
                ? null
                : metricStatus.evidenceState;
            if (
                evidenceState ==
                SecurityScannerFamilyEvidenceService.STATE_NOT_RETURNED ||
                evidenceState ==
                SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED ||
                evidenceState ==
                SecurityScannerFamilyEvidenceService.STATE_SKIPPED
            ) {
                return new MetricDetailAvailability(
                    DETAIL_STATE_NOT_ASSESSED,
                    DETAIL_REASON_METRIC_NOT_ASSESSED,
                    DETAIL_METRIC_NOT_ASSESSED
                );
            }
            return new MetricDetailAvailability(
                DETAIL_STATE_UNAVAILABLE,
                DETAIL_REASON_SCANNER_FAMILY_UNAVAILABLE,
                DETAIL_SCANNER_FAMILY_UNAVAILABLE
            );
        }

        if (retainedCount == expectedCount) {
            return new MetricDetailAvailability(
                DETAIL_STATE_AVAILABLE,
                DETAIL_REASON_EXACT_RETAINED_DETAIL,
                null
            );
        }

        // A positive shortfall in a new direct-row family does not establish
        // that bounded retention caused it, even at Top Issues.
        if (
            DIRECT_SCAN_DETAIL_CLAUSE_BY_METRIC_KEY.containsKey(
                metricRow.metricKey
            )
        ) {
            return retainedCount == 0
                ? new MetricDetailAvailability(
                      DETAIL_STATE_NOT_RETAINED,
                      DETAIL_REASON_NO_RETAINED_EXACT_DETAIL,
                      DETAIL_AGGREGATE_ONLY
                  )
                : new MetricDetailAvailability(
                      DETAIL_STATE_UNAVAILABLE,
                      DETAIL_REASON_RETAINED_DETAIL_MISMATCH,
                      DETAIL_COUNT_MISMATCH
                  );
        }

        if (
            (isSessionMetric(metricRow.metricKey) ||
            isCanonicalLoginMetric(metricRow.metricKey)) &&
            retainedCount > 0 &&
            retainedCount < expectedCount
        ) {
            Boolean isLogin = isCanonicalLoginMetric(metricRow.metricKey);
            return new MetricDetailAvailability(
                DETAIL_STATE_RETENTION_DEPTH_LIMITED,
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN,
                'Limited retained ' +
                    (isLogin ? 'Login' : 'Session') +
                    ' evidence. Retained ' +
                    String.valueOf(retainedCount) +
                    ' of ' +
                    String.valueOf(expectedCount) +
                    (metricRow.metricKey == LOGIN_USER_METRIC_KEY ||
                        metricRow.metricKey == FAILED_LOGIN_USERS_METRIC_KEY
                        ? ' user summaries.'
                        : isLogin
                              ? ' login events.'
                              : metricRow.metricKey ==
                                    SESSION_USER_METRIC_KEY ||
                                    metricRow.metricKey ==
                                    INACTIVE_CURRENT_SESSION_METRIC_KEY
                                    ? ' distinct users.'
                                    : ' session events.')
            );
        }

        if (
            retainedCount == 0 &&
            LICENCE_FAMILY_BY_HOLDING_METRIC_KEY.containsKey(
                metricRow.metricKey
            )
        ) {
            return isTopIssues
                ? new MetricDetailAvailability(
                      DETAIL_STATE_NOT_RETAINED,
                      DETAIL_REASON_NO_RETAINED_EXACT_DETAIL,
                      DETAIL_LICENCE_HOLDING_NOT_RETAINED
                  )
                : new MetricDetailAvailability(
                      DETAIL_STATE_UNAVAILABLE,
                      DETAIL_REASON_RETAINED_DETAIL_MISMATCH,
                      DETAIL_COUNT_MISMATCH
                  );
        }

        if (
            isTopIssues == true &&
            retainedCount < expectedCount &&
            (provesRetentionDepthLimit(
                metricStatus,
                metricRow.metricKey,
                familyStatusByKey
            ) ||
            provesTopIssuesDetailRetentionDepth(
                isTopIssues,
                retainedCount,
                expectedCount,
                metricStatus,
                familyStatusByKey
            ))
        ) {
            return new MetricDetailAvailability(
                DETAIL_STATE_RETENTION_DEPTH_LIMITED,
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN,
                null
            );
        }

        if (retainedCount == 0) {
            return new MetricDetailAvailability(
                DETAIL_STATE_NOT_RETAINED,
                DETAIL_REASON_NO_RETAINED_EXACT_DETAIL,
                metricRow.metricKey == FAILED_LOGIN_USERS_METRIC_KEY
                    ? DETAIL_FAILED_LOGIN_USERS_NOT_RETAINED
                    : DETAIL_AGGREGATE_ONLY
            );
        }

        return new MetricDetailAvailability(
            DETAIL_STATE_UNAVAILABLE,
            DETAIL_REASON_RETAINED_DETAIL_MISMATCH,
            DETAIL_COUNT_MISMATCH
        );
    }

    private static Boolean hasUsableMetricEvidenceState(
        SecurityScannerFamilyEvidenceService.MetricEvidenceStatus metricStatus,
        Integer expectedCount
    ) {
        if (metricStatus == null) {
            return false;
        }
        if (expectedCount == 0) {
            return metricStatus.evidenceState ==
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED ||
                metricStatus.evidenceState ==
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED;
        }
        return metricStatus.evidenceState ==
            SecurityScannerFamilyEvidenceService.STATE_OBSERVED;
    }

    private static Boolean provesRetentionDepthLimit(
        SecurityScannerFamilyEvidenceService.MetricEvidenceStatus metricStatus,
        String metricKey,
        Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatusByKey
    ) {
        if (
            metricStatus == null &&
            metricKey != null &&
            metricKey.startsWith('delegated_admin.')
        ) {
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus legacyFamilyStatus = familyStatusByKey.get(
                'delegated_admin'
            );
            return legacyFamilyStatus != null &&
                legacyFamilyStatus.evidenceState ==
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED &&
                legacyFamilyStatus.safeReasonCode ==
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN;
        }
        if (
            metricStatus == null ||
            String.isBlank(metricStatus.familyKey) ||
            metricStatus.safeReasonCode !=
            SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN
        ) {
            return false;
        }
        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus familyStatus = familyStatusByKey.get(
            metricStatus.familyKey
        );
        return familyStatus != null &&
            familyStatus.evidenceState ==
            SecurityScannerFamilyEvidenceService.STATE_OBSERVED &&
            (familyStatus.safeReasonCode ==
            SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN ||
            (familyStatus.safeReasonCode == REASON_SOURCE_VISIBILITY_LIMITED &&
            metricStatus.safeReasonCode ==
            SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN));
    }

    private static Boolean provesTopIssuesDetailRetentionDepth(
        Boolean isTopIssues,
        Integer retainedCount,
        Integer expectedCount,
        SecurityScannerFamilyEvidenceService.MetricEvidenceStatus metricStatus,
        Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatusByKey
    ) {
        if (
            isTopIssues != true ||
            retainedCount !=
            SecurityObservatoryExposurePolicy.TOP_ISSUES_RETAINED_ROW_CAP ||
            expectedCount <= retainedCount ||
            metricStatus == null ||
            String.isBlank(metricStatus.familyKey)
        ) {
            return false;
        }
        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus familyStatus = familyStatusByKey.get(
            metricStatus.familyKey
        );
        return familyStatus != null &&
            familyStatus.evidenceState ==
            SecurityScannerFamilyEvidenceService.STATE_OBSERVED &&
            familyStatus.safeReasonCode == REASON_SOURCE_VISIBILITY_LIMITED;
    }

    private static Map<String, Integer> queryExactRetainedCounts(
        Id scanId,
        Set<String> metricKeys
    ) {
        Map<String, Integer> retainedCountByMetricKey = new Map<String, Integer>();
        List<String> visibilityTerms = new List<String>();
        List<String> orderedMetricKeys = new List<String>(metricKeys);
        orderedMetricKeys.sort();

        for (String metricKey : orderedMetricKeys) {
            if (
                isCanonicalSessionMetric(metricKey) ||
                isCanonicalLoginMetric(metricKey)
            ) {
                continue;
            }
            visibilityTerms.add(
                '(MetricKey__c = \'' +
                    String.escapeSingleQuotes(metricKey) +
                    '\' ' +
                    getScanDetailUserVisibilityClause(metricKey) +
                    ')'
            );
        }

        if (!visibilityTerms.isEmpty()) {
            String queryText =
                'SELECT MetricKey__c metricKey, COUNT(Id) retainedCount ' +
                'FROM Security_Scan_Detail__c ' +
                'WHERE SecurityScan__c = :scanId AND (' +
                String.join(visibilityTerms, ' OR ') +
                ') GROUP BY MetricKey__c';
            Map<String, Object> binds = new Map<String, Object>{
                'scanId' => scanId
            };
            List<SObject> countRows = Database.queryWithBinds(
                queryText,
                binds,
                AccessLevel.USER_MODE
            );
            for (SObject countRow : countRows) {
                retainedCountByMetricKey.put(
                    (String) countRow.get('metricKey'),
                    (Integer) countRow.get('retainedCount')
                );
            }
        }
        Boolean needsSessionCounts = false;
        for (String metricKey : orderedMetricKeys) {
            needsSessionCounts =
                needsSessionCounts || isCanonicalSessionMetric(metricKey);
        }
        if (needsSessionCounts) {
            // Count the canonical population once, without fetching event rows
            // on dashboard load or executing one count query per metric.
            for (AggregateResult row : [
                SELECT
                    MetricKey__c metricKey,
                    Application__c sessionType,
                    ApiType__c securityLevel,
                    Platform__c sourceClass,
                    COUNT(Id) retainedCount
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scanId
                    AND SourceObjectApiName__c = 'AuthSession'
                    AND SourceRecordId__c = NULL
                    AND SensitiveDataRedacted__c = TRUE
                    AND ((MetricKey__c = 'sessions.active_count'
                    AND DetailType__c = 'Session Event')
                    OR (MetricKey__c = 'sessions.unique_user_count'
                    AND DetailType__c = 'User With Active Sessions'
                    AND SubjectUser__c != NULL))
                WITH USER_MODE
                GROUP BY MetricKey__c, Application__c, ApiType__c, Platform__c
            ]) {
                for (String metricKey : orderedMetricKeys) {
                    if (sessionCountGroupMatches(metricKey, row)) {
                        Integer previous = retainedCountByMetricKey.get(
                            metricKey
                        );
                        retainedCountByMetricKey.put(
                            metricKey,
                            (previous == null ? 0 : previous) +
                            (Integer) row.get('retainedCount')
                        );
                    }
                }
            }
        }
        Boolean needsLoginCounts = false;
        for (String metricKey : orderedMetricKeys) {
            needsLoginCounts =
                needsLoginCounts || isCanonicalLoginMetric(metricKey);
        }
        if (needsLoginCounts) {
            Boolean hasCanonicalLoginUsers = false;
            for (AggregateResult row : [
                SELECT
                    MetricKey__c metricKey,
                    Status__c outcome,
                    ApiType__c apiClass,
                    LoginType__c loginClass,
                    CountryIso__c countryClass,
                    RiskLevel__c tlsClass,
                    COUNT(Id) retainedCount
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scanId
                    AND SourceObjectApiName__c = 'LoginHistory'
                    AND SourceRecordId__c = NULL
                    AND SensitiveDataRedacted__c = TRUE
                    AND ((MetricKey__c = :LOGIN_EVENT_METRIC_KEY
                    AND DetailType__c = 'Login Event')
                    OR (MetricKey__c = :LOGIN_USER_METRIC_KEY
                    AND DetailType__c = 'Login User Summary'))
                WITH USER_MODE
                GROUP BY
                    MetricKey__c,
                    Status__c,
                    ApiType__c,
                    LoginType__c,
                    CountryIso__c,
                    RiskLevel__c
            ]) {
                if ((String) row.get('metricKey') == LOGIN_USER_METRIC_KEY) {
                    hasCanonicalLoginUsers = true;
                }
                for (String metricKey : orderedMetricKeys) {
                    if (loginCountGroupMatches(metricKey, row)) {
                        Integer previous = retainedCountByMetricKey.get(
                            metricKey
                        );
                        retainedCountByMetricKey.put(
                            metricKey,
                            (previous == null ? 0 : previous) +
                            (Integer) row.get('retainedCount')
                        );
                    }
                }
            }
            if (
                !hasCanonicalLoginUsers &&
                orderedMetricKeys.contains(FAILED_LOGIN_USERS_METRIC_KEY)
            ) {
                Integer historicalFailedUsers = [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scanId
                        AND MetricKey__c = :FAILED_LOGIN_USERS_METRIC_KEY
                        AND SourceObjectApiName__c = 'LoginHistory'
                        AND DetailType__c = 'Failed Login User'
                    WITH USER_MODE
                ];
                retainedCountByMetricKey.put(
                    FAILED_LOGIN_USERS_METRIC_KEY,
                    historicalFailedUsers
                );
            }
        }
        return retainedCountByMetricKey;
    }

    private static Map<String, Integer> queryAllDirectRetainedCounts(
        Id scanId,
        Set<String> directMetricKeys
    ) {
        Map<String, Integer> counts = new Map<String, Integer>();
        if (directMetricKeys.isEmpty()) {
            return counts;
        }
        for (AggregateResult row : [
            SELECT MetricKey__c metricKey, COUNT(Id) retainedCount
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scanId
                AND MetricKey__c IN :directMetricKeys
            WITH USER_MODE
            GROUP BY MetricKey__c
        ]) {
            counts.put(
                (String) row.get('metricKey'),
                (Integer) row.get('retainedCount')
            );
        }
        return counts;
    }

    private static Boolean isCanonicalLoginMetric(String metricKey) {
        return metricKey == LOGIN_USER_METRIC_KEY ||
            metricKey == FAILED_LOGIN_USERS_METRIC_KEY ||
            LOGIN_EVENT_FILTER_BY_METRIC_KEY.containsKey(metricKey);
    }

    private static Boolean loginCountGroupMatches(
        String metricKey,
        AggregateResult row
    ) {
        String storedMetric = (String) row.get('metricKey');
        if (storedMetric == LOGIN_USER_METRIC_KEY) {
            return metricKey == LOGIN_USER_METRIC_KEY ||
                (metricKey == FAILED_LOGIN_USERS_METRIC_KEY &&
                (String) row.get('outcome') == 'Failed');
        }
        if (storedMetric != LOGIN_EVENT_METRIC_KEY) {
            return false;
        }
        return metricKey == LOGIN_EVENT_METRIC_KEY ||
            (metricKey == 'logins.success_count' &&
            (String) row.get('outcome') == 'Success') ||
            (metricKey == FAILED_LOGIN_ATTEMPTS_METRIC_KEY &&
            (String) row.get('outcome') == 'Failed') ||
            (metricKey == 'logins.api_attempt_count' &&
            (String) row.get('apiClass') == 'API') ||
            (metricKey == 'logins.sso_attempt_count' &&
            (String) row.get('loginClass') == 'SSO') ||
            (metricKey == 'logins.unknown_country_count' &&
            (String) row.get('countryClass') == 'Unknown') ||
            (metricKey == 'logins.legacy_tls_count' &&
            (String) row.get('tlsClass') == 'High');
    }

    private static String getLoginDetailClause(Id scanId, String metricKey) {
        String clause = 'AND SourceObjectApiName__c = \'LoginHistory\' AND SourceRecordId__c = null AND SensitiveDataRedacted__c = true ';
        if (metricKey == LOGIN_USER_METRIC_KEY) {
            return 'AND MetricKey__c = \'logins.unique_user_count\' AND DetailType__c = \'Login User Summary\' ' +
                clause;
        }
        if (metricKey == FAILED_LOGIN_USERS_METRIC_KEY) {
            if (!hasCanonicalLoginUserRows(scanId)) {
                return 'AND MetricKey__c = \'logins.users_with_failed_login_count\' AND DetailType__c = \'Failed Login User\' ' +
                    clause;
            }
            return 'AND MetricKey__c = \'logins.unique_user_count\' AND DetailType__c = \'Login User Summary\' AND Status__c = \'Failed\' ' +
                clause;
        }
        return 'AND MetricKey__c = \'logins.total_attempt_count\' AND DetailType__c = \'Login Event\' ' +
            clause +
            LOGIN_EVENT_FILTER_BY_METRIC_KEY.get(metricKey);
    }

    private static Boolean hasCanonicalLoginUserRows(Id scanId) {
        return ![
                SELECT Id
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scanId
                    AND MetricKey__c = :LOGIN_USER_METRIC_KEY
                    AND DetailType__c = 'Login User Summary'
                    AND SourceObjectApiName__c = 'LoginHistory'
                    AND SourceRecordId__c = NULL
                    AND SensitiveDataRedacted__c = TRUE
                WITH USER_MODE
                LIMIT 1
            ]
            .isEmpty();
    }

    private static Boolean isCanonicalSessionMetric(String metricKey) {
        return metricKey == SESSION_USER_METRIC_KEY ||
            SESSION_EVENT_FILTER_BY_METRIC_KEY.containsKey(metricKey);
    }

    private static Boolean isSessionMetric(String metricKey) {
        return isCanonicalSessionMetric(metricKey) ||
            metricKey == INACTIVE_CURRENT_SESSION_METRIC_KEY;
    }

    private static Boolean sessionCountGroupMatches(
        String metricKey,
        AggregateResult row
    ) {
        String storedMetric = (String) row.get('metricKey');
        if (metricKey == SESSION_USER_METRIC_KEY) {
            return storedMetric == SESSION_USER_METRIC_KEY;
        }
        if (storedMetric != 'sessions.active_count') {
            return false;
        }
        String level = (String) row.get('securityLevel');
        String sessionType = (String) row.get('sessionType');
        String sourceClass = (String) row.get('sourceClass');
        return metricKey == 'sessions.active_count' ||
            (metricKey == 'sessions.low_security_count' &&
            level == 'LOW') ||
            (metricKey == 'sessions.standard_security_count' &&
            level == 'STANDARD') ||
            (metricKey == 'sessions.oauth_count' &&
            sessionType == 'Oauth2') ||
            (metricKey == 'sessions.api_count' &&
            sessionType == 'API') ||
            (metricKey == 'sessions.aura_count' &&
            sessionType == 'Aura') ||
            (metricKey == 'sessions.unknown_source_count' &&
            sourceClass == 'Unknown') ||
            (metricKey == 'sessions.salesforce_ip_count' &&
            sourceClass == 'Salesforce') ||
            (metricKey == 'sessions.external_source_count' &&
            sourceClass == 'External');
    }

    private static String getSessionDetailClause(String metricKey) {
        String clause = 'AND SourceObjectApiName__c = \'AuthSession\' AND SourceRecordId__c = null AND SensitiveDataRedacted__c = true ';
        if (metricKey == SESSION_USER_METRIC_KEY) {
            return 'AND MetricKey__c = \'sessions.unique_user_count\' AND DetailType__c = \'User With Active Sessions\' AND SubjectUser__c != null ' +
                clause;
        }
        return 'AND MetricKey__c = \'sessions.active_count\' AND DetailType__c = \'Session Event\' ' +
            clause +
            SESSION_EVENT_FILTER_BY_METRIC_KEY.get(metricKey);
    }

    public static SecurityObservatoryController.PagedScanDetailResponse getMetricDetailsPage(
        Id scanId,
        String metricKey,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        if (scanId == null || String.isBlank(metricKey)) {
            return emptyScanDetailPage(pageSize);
        }

        String safeMetricKey = metricKey.trim();

        if (safeMetricKey == INACTIVE_USERS_METRIC_KEY) {
            return detailStatePage(
                pageSize,
                DETAIL_STATE_NOT_RETAINED,
                DETAIL_AGGREGATE_ONLY
            );
        }

        if (safeMetricKey == OAUTH_ACTIVE_TOKEN_METRIC_KEY) {
            if (hasRetainedOAuthUsageRows(scanId)) {
                return queryOAuthUsageDetailFallbackPage(
                    scanId,
                    safeMetricKey,
                    searchTerm,
                    cursor,
                    pageSize
                );
            }
            return detailStatePage(
                pageSize,
                DETAIL_STATE_NOT_RETAINED,
                OAUTH_GRANT_AGGREGATE_ONLY
            );
        }

        if (safeMetricKey == OAUTH_APPS_WITH_TOKENS_METRIC_KEY) {
            return getOAuthApplicationDetailsPage(
                scanId,
                searchTerm,
                cursor,
                pageSize
            );
        }

        Boolean isLicenceHolding = LICENCE_FAMILY_BY_HOLDING_METRIC_KEY.containsKey(
            safeMetricKey
        );
        MetricDetailAvailability detailAvailability = isLicenceHolding
            ? null
            : getMetricDetailAvailability(scanId, safeMetricKey);

        if (
            detailAvailability != null &&
            detailAvailability.state != DETAIL_STATE_AVAILABLE &&
            !((isSessionMetric(safeMetricKey) ||
            isCanonicalLoginMetric(safeMetricKey)) &&
            detailAvailability.state == DETAIL_STATE_RETENTION_DEPTH_LIMITED)
        ) {
            return detailStatePage(
                pageSize,
                detailAvailability.state,
                detailAvailability.reasonCode,
                detailAvailability.message
            );
        }

        SecurityObservatoryController.PagedScanDetailResponse detailPage = queryScanDetailPage(
            scanId,
            'MetricKey__c',
            safeMetricKey,
            searchTerm,
            cursor,
            pageSize
        );
        if (detailAvailability != null) {
            detailPage.availabilityState = detailAvailability.state;
            detailPage.availabilityReasonCode = detailAvailability.reasonCode;
            detailPage.unavailableReason = detailAvailability.message;
        }

        if (isLicenceHolding) {
            detailPage = applyLicenceAssignmentEvidence(
                scanId,
                safeMetricKey,
                detailPage
            );
            if (
                detailPage.rows.isEmpty() &&
                String.isBlank(searchTerm) &&
                String.isBlank(cursor)
            ) {
                MetricDetailAvailability holdingAvailability = getMetricDetailAvailability(
                    scanId,
                    safeMetricKey
                );
                detailPage.availabilityState = holdingAvailability.state;
                detailPage.availabilityReasonCode = holdingAvailability.reasonCode;
                detailPage.unavailableReason = holdingAvailability.message;
            }
            return detailPage;
        }

        if (
            isCanonicalLoginMetric(safeMetricKey) ||
            !detailPage.rows.isEmpty() ||
            hasScanDetailRowsForMetric(scanId, safeMetricKey)
        ) {
            return detailPage;
        }

        if (safeMetricKey == FAILED_LOGIN_USERS_METRIC_KEY) {
            return applyFailedLoginUserDetailAvailability(
                scanId,
                safeMetricKey,
                detailPage
            );
        }

        if (safeMetricKey == CONNECTED_APPS_METRIC_KEY) {
            return queryConnectedAppDetailFallbackPage(
                searchTerm,
                cursor,
                pageSize
            );
        }

        if (isOAuthMetricKey(safeMetricKey)) {
            SecurityObservatoryController.PagedScanDetailResponse oauthFallbackPage = queryOAuthUsageDetailFallbackPage(
                scanId,
                safeMetricKey,
                searchTerm,
                cursor,
                pageSize
            );

            if (
                safeMetricKey == OAUTH_INACTIVE_USER_METRIC_KEY &&
                String.isBlank(searchTerm) &&
                String.isBlank(cursor) &&
                oauthFallbackPage.rows.isEmpty()
            ) {
                Decimal inactiveUserMetricValue = getMetricNumberValue(
                    scanId,
                    safeMetricKey
                );

                if (
                    inactiveUserMetricValue != null &&
                    inactiveUserMetricValue > 0
                ) {
                    oauthFallbackPage.availabilityState = DETAIL_STATE_NOT_RETAINED;
                    oauthFallbackPage.unavailableReason = OAUTH_INACTIVE_USER_DETAIL_NOT_RETAINED;
                }
            }

            return oauthFallbackPage;
        }

        return detailPage;
    }

    public static SecurityObservatoryController.PagedScanDetailResponse getFindingDetailsPage(
        Id scanId,
        String findingKey,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        if (scanId == null || String.isBlank(findingKey)) {
            return emptyScanDetailPage(pageSize);
        }

        return queryScanDetailPage(
            scanId,
            'FindingKey__c',
            findingKey,
            searchTerm,
            cursor,
            pageSize
        );
    }

    private static SecurityObservatoryController.PagedScanDetailResponse queryScanDetailPage(
        Id scanId,
        String filterField,
        String filterValue,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        Integer effectivePageSize = normalisePageSize(pageSize);
        Integer queryLimit = effectivePageSize + 1;
        Id cursorId = parseCursor(cursor);
        String likeTerm = buildLikeTerm(searchTerm);
        String queryText =
            'SELECT Id, DetailKey__c, Section__c, MetricKey__c, FindingKey__c, DetailType__c, Evidence_Type__c, ' +
            'SubjectUser__c, SubjectUsername__c, SubjectName__c, UserActive__c, ProfileName__c, UserType__c, ' +
            'SourceObjectApiName__c, SourceRecordId__c, SourceRecordName__c, Status__c, ' +
            'LastObservedAt__c, Count__c, Browser__c, Platform__c, Application__c, ' +
            'LoginType__c, ApiType__c, CountryIso__c, RiskLevel__c, Evidence__c, Recommendation__c ' +
            'FROM Security_Scan_Detail__c ' +
            'WHERE SecurityScan__c = :scanId ' +
            (filterField == 'MetricKey__c' &&
                isCanonicalSessionMetric(filterValue)
                ? getSessionDetailClause(filterValue)
                : filterField == 'MetricKey__c' &&
                      isCanonicalLoginMetric(filterValue)
                      ? getLoginDetailClause(scanId, filterValue)
                      : 'AND ' +
                        filterField +
                        ' = :filterValue ' +
                        getScanDetailUserVisibilityClause(filterValue));

        if (cursorId != null) {
            queryText += 'AND Id > :cursorId ';
        }

        if (likeTerm != null) {
            queryText +=
                'AND (SubjectName__c LIKE :likeTerm ' +
                'OR SubjectUsername__c LIKE :likeTerm ' +
                'OR SourceRecordName__c LIKE :likeTerm ' +
                'OR DetailType__c LIKE :likeTerm ' +
                'OR Application__c LIKE :likeTerm ' +
                'OR LoginType__c LIKE :likeTerm ' +
                'OR ApiType__c LIKE :likeTerm ' +
                (filterField == 'MetricKey__c' &&
                    (isSessionMetric(filterValue) ||
                    isCanonicalLoginMetric(filterValue))
                    ? 'OR Platform__c LIKE :likeTerm OR UserType__c LIKE :likeTerm '
                    : '') +
                'OR RiskLevel__c LIKE :likeTerm) ';
        }

        queryText +=
            'ORDER BY Id ASC LIMIT ' +
            String.valueOf(queryLimit);
        Map<String, Object> binds = new Map<String, Object>{
            'scanId' => scanId,
            'filterValue' => filterValue,
            'cursorId' => cursorId,
            'likeTerm' => likeTerm
        };
        return buildScanDetailPage(
            Database.queryWithBinds(
                queryText,
                binds,
                AccessLevel.USER_MODE
            ),
            effectivePageSize
        );
    }

    private static Boolean hasScanDetailRowsForMetric(
        Id scanId,
        String metricKey
    ) {
        return ![
                SELECT Id
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scanId AND MetricKey__c = :metricKey
                WITH USER_MODE
                LIMIT 1
            ]
            .isEmpty();
    }

    private static SecurityObservatoryController.PagedScanDetailResponse applyFailedLoginUserDetailAvailability(
        Id scanId,
        String metricKey,
        SecurityObservatoryController.PagedScanDetailResponse detailPage
    ) {
        Decimal metricValue = getMetricNumberValue(scanId, metricKey);

        if (metricValue == null) {
            detailPage.availabilityState = DETAIL_STATE_NOT_ASSESSED;
            detailPage.unavailableReason = DETAIL_METRIC_NOT_ASSESSED;
            return detailPage;
        }

        if (metricValue > 0) {
            detailPage.availabilityState = DETAIL_STATE_NOT_RETAINED;
            detailPage.unavailableReason = DETAIL_FAILED_LOGIN_USERS_NOT_RETAINED;
            return detailPage;
        }

        return detailPage;
    }

    private static Decimal getMetricNumberValue(Id scanId, String metricKey) {
        List<Security_Metric__c> metricRecords = [
            SELECT NumberValue__c
            FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId AND MetricKey__c = :metricKey
            WITH USER_MODE
            ORDER BY Id DESC
            LIMIT 1
        ];

        return metricRecords.isEmpty() ? null : metricRecords[0].NumberValue__c;
    }

    private static MetricDetailAvailability getMetricDetailAvailability(
        Id scanId,
        String metricKey
    ) {
        if (
            !RECONCILING_SCAN_DETAIL_METRIC_KEYS.contains(metricKey) &&
            !DIRECT_SCAN_DETAIL_CLAUSE_BY_METRIC_KEY.containsKey(metricKey)
        ) {
            return null;
        }

        List<Security_Scan__c> scans = [
            SELECT EffectiveEvidenceLevel__c
            FROM Security_Scan__c
            WHERE Id = :scanId
            WITH USER_MODE
            LIMIT 1
        ];
        if (scans.isEmpty()) {
            return new MetricDetailAvailability(
                DETAIL_STATE_NOT_ASSESSED,
                DETAIL_REASON_METRIC_NOT_ASSESSED,
                DETAIL_METRIC_NOT_ASSESSED
            );
        }

        List<Security_Metric__c> metricRecords = [
            SELECT Id, NumberValue__c
            FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId AND MetricKey__c = :metricKey
            WITH USER_MODE
            ORDER BY Id DESC
            LIMIT 1
        ];
        SecurityObservatoryController.MetricRow metricRow = new SecurityObservatoryController.MetricRow();
        metricRow.metricKey = metricKey;
        metricRow.numberValue = metricRecords.isEmpty()
            ? null
            : metricRecords[0].NumberValue__c;
        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatuses = getCachedFamilyStatuses(
            scanId
        );
        MetricDetailAvailability availability = classifyMetricRows(
                scanId,
                scans[0].EffectiveEvidenceLevel__c,
                new List<SecurityObservatoryController.MetricRow>{ metricRow },
                familyStatuses
            )
            .get(metricKey);
        return new MetricDetailAvailability(
            metricRow.detailAvailabilityState,
            metricRow.detailAvailabilityReasonCode,
            availability != null &&
                availability.message != null
                ? availability.message
                : getMetricDetailAvailabilityMessage(
                      metricKey,
                      metricRow.detailAvailabilityState,
                      metricRow.detailAvailabilityReasonCode,
                      familyStatuses
                  )
        );
    }

    private static List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> getCachedFamilyStatuses(
        Id scanId
    ) {
        if (!familyStatusesByScanId.containsKey(scanId)) {
            familyStatusesByScanId.put(
                scanId,
                SecurityScannerFamilyEvidenceService.getFamilyStatuses(scanId)
            );
        }
        return familyStatusesByScanId.get(scanId);
    }

    private static String getMetricDetailAvailabilityMessage(
        String metricKey,
        String availabilityState,
        String reasonCode,
        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatuses
    ) {
        if (
            availabilityState == DETAIL_STATE_AVAILABLE &&
            reasonCode == DETAIL_REASON_EXACT_RETAINED_DETAIL
        ) {
            return null;
        }
        if (
            availabilityState == DETAIL_STATE_RETENTION_DEPTH_LIMITED &&
            reasonCode ==
            SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN
        ) {
            if (isSessionMetric(metricKey)) {
                return SESSION_RETENTION_LIMIT_MESSAGE;
            }
            if (isCanonicalLoginMetric(metricKey)) {
                return LOGIN_RETENTION_LIMIT_MESSAGE;
            }
            return hasSourceVisibilityLimitedMetricFamily(
                    metricKey,
                    familyStatuses
                )
                ? DETAIL_RETENTION_DEPTH_LIMITED_SOURCE_VISIBILITY
                : DETAIL_RETENTION_DEPTH_LIMITED;
        }
        if (
            availabilityState == DETAIL_STATE_NOT_RETAINED &&
            reasonCode == DETAIL_REASON_NO_RETAINED_EXACT_DETAIL
        ) {
            return metricKey == FAILED_LOGIN_USERS_METRIC_KEY
                ? DETAIL_FAILED_LOGIN_USERS_NOT_RETAINED
                : LICENCE_FAMILY_BY_HOLDING_METRIC_KEY.containsKey(metricKey)
                      ? DETAIL_LICENCE_HOLDING_NOT_RETAINED
                      : DETAIL_AGGREGATE_ONLY;
        }
        if (
            availabilityState == DETAIL_STATE_NOT_ASSESSED &&
            reasonCode == DETAIL_REASON_METRIC_NOT_ASSESSED
        ) {
            return DETAIL_METRIC_NOT_ASSESSED;
        }
        if (
            availabilityState == DETAIL_STATE_UNAVAILABLE &&
            reasonCode == DETAIL_REASON_RETAINED_DETAIL_MISMATCH
        ) {
            return DETAIL_COUNT_MISMATCH;
        }
        return DETAIL_SCANNER_FAMILY_UNAVAILABLE;
    }

    private static Boolean hasSourceVisibilityLimitedMetricFamily(
        String metricKey,
        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatuses
    ) {
        if (String.isBlank(metricKey) || familyStatuses == null) {
            return false;
        }
        for (
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus familyStatus : familyStatuses
        ) {
            if (
                familyStatus == null ||
                familyStatus.metricStatuses == null ||
                familyStatus.safeReasonCode != REASON_SOURCE_VISIBILITY_LIMITED
            ) {
                continue;
            }
            for (
                SecurityScannerFamilyEvidenceService.MetricEvidenceStatus metricStatus : familyStatus.metricStatuses
            ) {
                if (
                    metricStatus != null &&
                    metricStatus.metricKey == metricKey &&
                    metricStatus.familyKey == familyStatus.familyKey
                ) {
                    return true;
                }
            }
        }
        return false;
    }

    private static String getScanDetailUserVisibilityClause(
        String filterValue
    ) {
        if (DIRECT_SCAN_DETAIL_CLAUSE_BY_METRIC_KEY.containsKey(filterValue)) {
            return DIRECT_SCAN_DETAIL_CLAUSE_BY_METRIC_KEY.get(filterValue);
        }
        if (
            EXACT_SCAN_DETAIL_VISIBILITY_CLAUSE_BY_METRIC_KEY.containsKey(
                filterValue
            )
        ) {
            return EXACT_SCAN_DETAIL_VISIBILITY_CLAUSE_BY_METRIC_KEY.get(
                filterValue
            );
        }

        if (LICENCE_FAMILY_BY_HOLDING_METRIC_KEY.containsKey(filterValue)) {
            return '';
        }

        return 'AND (UserActive__c = true OR SourceObjectApiName__c = \'OAuthToken\'' +
            (filterValue == INACTIVE_USERS_METRIC_KEY
                ? ') '
                : ' OR UserActive__c = null) ');
    }

    private static Boolean isOAuthMetricKey(String metricKey) {
        return getOAuthMetricKeys().contains(metricKey);
    }

    private static Set<String> getOAuthMetricKeys() {
        return new Set<String>{
            OAUTH_ACTIVE_TOKEN_METRIC_KEY,
            OAUTH_STALE_TOKEN_METRIC_KEY,
            OAUTH_INACTIVE_USER_METRIC_KEY,
            OAUTH_INACTIVE_AUTHORIZATION_METRIC_KEY,
            OAUTH_APPS_WITH_TOKENS_METRIC_KEY
        };
    }

    private static SecurityObservatoryController.PagedScanDetailResponse queryConnectedAppDetailFallbackPage(
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        Integer effectivePageSize = normalisePageSize(pageSize);
        Integer queryLimit = effectivePageSize + 1;
        Id cursorId = parseCursor(cursor);
        String likeTerm = buildLikeTerm(searchTerm);
        String sourceType = 'Connected App';
        String sourceObjectApiName = 'ConnectedApplication';
        String queryText =
            'SELECT Id, SecurityAsset__c, SecurityAsset__r.Name, SourceType__c, ' +
            'SourceObjectApiName__c, SourceRecordId__c, SourceRecordName__c, SourceStatus__c, ' +
            'LastSeenAt__c, Evidence__c ' +
            'FROM Security_Asset_Source__c ' +
            'WHERE (SourceType__c = :sourceType OR SourceObjectApiName__c = :sourceObjectApiName) ';

        if (cursorId != null) {
            queryText += 'AND Id > :cursorId ';
        }

        if (likeTerm != null) {
            queryText +=
                'AND (SourceRecordName__c LIKE :likeTerm ' +
                'OR SourceType__c LIKE :likeTerm ' +
                'OR SourceStatus__c LIKE :likeTerm) ';
        }

        queryText +=
            'ORDER BY Id ASC LIMIT ' +
            String.valueOf(queryLimit);
        Map<String, Object> binds = new Map<String, Object>{
            'sourceType' => sourceType,
            'sourceObjectApiName' => sourceObjectApiName,
            'cursorId' => cursorId,
            'likeTerm' => likeTerm
        };
        List<SObject> records = Database.queryWithBinds(
            queryText,
            binds,
            AccessLevel.USER_MODE
        );
        SecurityObservatoryController.PagedScanDetailResponse response = emptyScanDetailPage(
            pageSize
        );
        Integer limitCount = records.size() > effectivePageSize
            ? effectivePageSize
            : records.size();

        for (Integer i = 0; i < limitCount; i++) {
            response.rows.add(
                buildConnectedAppFallbackDetailRow(
                    (Security_Asset_Source__c) records[i]
                )
            );
        }

        response.hasMore = records.size() > effectivePageSize;
        response.returnedCount = response.rows.size();
        response.nextCursor = response.rows.isEmpty()
            ? null
            : String.valueOf(response.rows[response.rows.size() - 1].detailId);
        return response;
    }

    private static SecurityObservatoryController.PagedScanDetailResponse queryOAuthUsageDetailFallbackPage(
        Id scanId,
        String metricKey,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        Integer effectivePageSize = normalisePageSize(pageSize);
        Integer queryLimit = effectivePageSize + 1;
        Id cursorId = parseCursor(cursor);
        String likeTerm = buildLikeTerm(searchTerm);
        String usageType = 'OAuth Token';
        Map<String, Object> binds = new Map<String, Object>{
            'scanId' => scanId,
            'usageType' => usageType,
            'cursorId' => cursorId,
            'likeTerm' => likeTerm
        };
        String queryText =
            'SELECT Id, LicenceName__c, Username__c, UserActive__c, UserFrozen__c, UsageStatus__c, ' +
            'LastUsedAt__c, UseCount__c, RiskLevel__c, Evidence__c ' +
            'FROM Security_Asset_Usage__c ' +
            'WHERE SecurityScan__c = :scanId ' +
            'AND UsageType__c = :usageType ';

        if (metricKey == OAUTH_STALE_TOKEN_METRIC_KEY) {
            Set<String> staleStatuses = new Set<String>{
                'Stale',
                'Not used in 90+ days',
                'No recorded use (90+ days old)'
            };
            binds.put('staleStatuses', staleStatuses);
            queryText += 'AND UsageStatus__c IN :staleStatuses ';
        } else if (
            metricKey == OAUTH_INACTIVE_USER_METRIC_KEY ||
            metricKey == OAUTH_INACTIVE_AUTHORIZATION_METRIC_KEY
        ) {
            queryText += 'AND (UserActive__c = false OR UserFrozen__c = true) ';
        }

        if (cursorId != null) {
            queryText += 'AND Id > :cursorId ';
        }

        if (likeTerm != null) {
            queryText +=
                'AND (LicenceName__c LIKE :likeTerm ' +
                'OR Username__c LIKE :likeTerm ' +
                'OR UsageStatus__c LIKE :likeTerm ' +
                'OR RiskLevel__c LIKE :likeTerm) ';
        }

        queryText +=
            'ORDER BY Id ASC LIMIT ' +
            String.valueOf(queryLimit);
        List<SObject> records = Database.queryWithBinds(
            queryText,
            binds,
            AccessLevel.USER_MODE
        );
        SecurityObservatoryController.PagedScanDetailResponse response = emptyScanDetailPage(
            pageSize
        );
        Integer limitCount = records.size() > effectivePageSize
            ? effectivePageSize
            : records.size();

        for (Integer i = 0; i < limitCount; i++) {
            response.rows.add(
                buildOAuthUsageFallbackDetailRow(
                    (Security_Asset_Usage__c) records[i],
                    metricKey
                )
            );
        }

        response.hasMore = records.size() > effectivePageSize;
        response.returnedCount = response.rows.size();
        response.nextCursor = response.rows.isEmpty()
            ? null
            : String.valueOf(response.rows[response.rows.size() - 1].detailId);
        return response;
    }

    private static Boolean hasRetainedOAuthUsageRows(Id scanId) {
        String usageType = 'OAuth Token';
        return ![
                SELECT Id
                FROM Security_Asset_Usage__c
                WHERE SecurityScan__c = :scanId AND UsageType__c = :usageType
                WITH USER_MODE
                LIMIT 1
            ]
            .isEmpty();
    }

    private static SecurityObservatoryController.PagedScanDetailResponse getOAuthApplicationDetailsPage(
        Id scanId,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        try {
            Decimal metricValue = getMetricNumberValue(
                scanId,
                OAUTH_APPS_WITH_TOKENS_METRIC_KEY
            );

            if (metricValue == null) {
                return detailStatePage(
                    pageSize,
                    DETAIL_STATE_NOT_ASSESSED,
                    OAUTH_APPLICATION_DETAIL_NOT_ASSESSED
                );
            }

            Integer expectedApplicationCount = metricValue.intValue();
            if (
                metricValue < 0 ||
                Decimal.valueOf(String.valueOf(expectedApplicationCount)) !=
                metricValue
            ) {
                return detailStatePage(
                    pageSize,
                    DETAIL_STATE_UNAVAILABLE,
                    OAUTH_APPLICATION_DETAIL_MISMATCH
                );
            }

            if (expectedApplicationCount == 0) {
                return emptyScanDetailPage(pageSize);
            }

            Integer retainedApplicationCount = getRetainedOAuthApplicationCount(
                scanId
            );

            if (retainedApplicationCount == 0) {
                return detailStatePage(
                    pageSize,
                    DETAIL_STATE_NOT_RETAINED,
                    OAUTH_APPLICATION_DETAIL_NOT_RETAINED
                );
            }

            if (retainedApplicationCount != expectedApplicationCount) {
                return detailStatePage(
                    pageSize,
                    DETAIL_STATE_UNAVAILABLE,
                    OAUTH_APPLICATION_DETAIL_MISMATCH
                );
            }

            return queryOAuthApplicationDetailPage(
                scanId,
                searchTerm,
                cursor,
                pageSize
            );
        } catch (Exception detailReadException) {
            return detailStatePage(
                pageSize,
                DETAIL_STATE_UNAVAILABLE,
                OAUTH_APPLICATION_DETAIL_UNAVAILABLE
            );
        }
    }

    private static Integer getRetainedOAuthApplicationCount(Id scanId) {
        String usageType = 'OAuth Token';
        AggregateResult summary = [
            SELECT COUNT_DISTINCT(SecurityAsset__c) applicationCount
            FROM Security_Asset_Usage__c
            WHERE
                SecurityScan__c = :scanId
                AND UsageType__c = :usageType
                AND SecurityAsset__c != NULL
            WITH USER_MODE
        ];
        Object applicationCount = summary.get('applicationCount');
        return applicationCount == null
            ? 0
            : Integer.valueOf(String.valueOf(applicationCount));
    }

    private static SecurityObservatoryController.PagedScanDetailResponse queryOAuthApplicationDetailPage(
        Id scanId,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        Integer effectivePageSize = normalisePageSize(pageSize);
        Integer queryLimit = effectivePageSize + 1;
        Id cursorId = parseCursor(cursor);
        String likeTerm = buildLikeTerm(searchTerm);
        String usageType = 'OAuth Token';
        String queryText =
            'SELECT SecurityAsset__c applicationId, MAX(LastUsedAt__c) latestObservedAt ' +
            'FROM Security_Asset_Usage__c ' +
            'WHERE SecurityScan__c = :scanId ' +
            'AND UsageType__c = :usageType ' +
            'AND SecurityAsset__c != null ';

        if (cursorId != null) {
            queryText += 'AND SecurityAsset__c > :cursorId ';
        }

        if (likeTerm != null) {
            queryText +=
                'AND (SecurityAsset__r.Name LIKE :likeTerm ' +
                'OR LicenceName__c LIKE :likeTerm) ';
        }

        queryText +=
            'GROUP BY SecurityAsset__c ' +
            'ORDER BY SecurityAsset__c ASC LIMIT ' +
            String.valueOf(queryLimit);
        Map<String, Object> binds = new Map<String, Object>{
            'scanId' => scanId,
            'usageType' => usageType,
            'cursorId' => cursorId,
            'likeTerm' => likeTerm
        };
        List<SObject> records = Database.queryWithBinds(
            queryText,
            binds,
            AccessLevel.USER_MODE
        );
        Integer limitCount = records.size() > effectivePageSize
            ? effectivePageSize
            : records.size();
        Set<Id> applicationIds = new Set<Id>();

        Integer processedCount = 0;
        for (SObject aggregateRow : records) {
            if (processedCount >= limitCount) {
                break;
            }
            applicationIds.add((Id) aggregateRow.get('applicationId'));
            processedCount++;
        }

        Map<Id, Security_Asset__c> applicationsById = applicationIds.isEmpty()
            ? new Map<Id, Security_Asset__c>()
            : new Map<Id, Security_Asset__c>(
                  [
                      SELECT Id, Name
                      FROM Security_Asset__c
                      WHERE Id IN :applicationIds
                      WITH USER_MODE
                  ]
              );
        SecurityObservatoryController.PagedScanDetailResponse response = emptyScanDetailPage(
            pageSize
        );

        processedCount = 0;
        for (SObject aggregateRow : records) {
            if (processedCount >= limitCount) {
                break;
            }
            Id applicationId = (Id) aggregateRow.get('applicationId');
            response.rows.add(
                buildOAuthApplicationDetailRow(
                    applicationId,
                    applicationsById.get(applicationId),
                    (Datetime) aggregateRow.get('latestObservedAt')
                )
            );
            processedCount++;
        }

        response.hasMore = records.size() > effectivePageSize;
        response.returnedCount = response.rows.size();
        response.nextCursor = response.rows.isEmpty()
            ? null
            : String.valueOf(response.rows[response.rows.size() - 1].detailId);
        return response;
    }

    private static SecurityObservatoryController.ScanDetailRow buildOAuthApplicationDetailRow(
        Id applicationId,
        Security_Asset__c applicationRecord,
        Datetime latestObservedAt
    ) {
        SecurityObservatoryController.ScanDetailRow row = new SecurityObservatoryController.ScanDetailRow();
        String applicationName = applicationRecord == null ||
            String.isBlank(applicationRecord.Name)
            ? 'Unknown OAuth application'
            : applicationRecord.Name;
        row.detailId = applicationId;
        row.detailKey = String.valueOf(applicationId);
        row.section = 'OAuth';
        row.metricKey = OAUTH_APPS_WITH_TOKENS_METRIC_KEY;
        row.detailType = 'Application With Retained OAuth Authorisations';
        row.subjectName = redactIp(applicationName);
        row.sourceObjectApiName = 'OAuthToken';
        row.sourceRecordName = redactIp(applicationName);
        row.status = 'Application-level evidence retained';
        row.lastObservedAt = latestObservedAt;
        row.application = redactIp(applicationName);
        row.apiType = 'OAuth application summary';
        row.riskLevel = 'Info';
        row.evidence = 'One application row derived from retained OAuth usage. User and grant detail is not included.';
        row.recommendation = 'Review retained application authorisations through an approved manual process.';
        return row;
    }

    private static SecurityObservatoryController.PagedScanDetailResponse applyLicenceAssignmentEvidence(
        Id scanId,
        String metricKey,
        SecurityObservatoryController.PagedScanDetailResponse detailPage
    ) {
        List<Security_Scan__c> selectedScans = [
            SELECT EffectiveEvidenceLevel__c
            FROM Security_Scan__c
            WHERE Id = :scanId
            WITH USER_MODE
            LIMIT 1
        ];

        if (selectedScans.isEmpty()) {
            return detailPage;
        }

        String effectiveEvidenceLevel = selectedScans[0]
            .EffectiveEvidenceLevel__c;
        detailPage.effectiveEvidenceLevel = effectiveEvidenceLevel;

        if (detailPage.rows.isEmpty()) {
            return detailPage;
        }

        if (String.isBlank(effectiveEvidenceLevel)) {
            for (
                SecurityObservatoryController.ScanDetailRow row : detailPage.rows
            ) {
                row.assignmentCaptureStatus = SecurityLicenceAssignmentCaptureService.STATUS_NOT_CAPTURED;
                row.assignmentExpectedCount = null;
                row.assignmentCapturedCount = 0;
                row.assignmentLegacy = true;
            }
            return detailPage;
        }

        if (
            effectiveEvidenceLevel == EVIDENCE_LEVEL_TOP_ISSUES ||
            effectiveEvidenceLevel == EVIDENCE_LEVEL_BALANCED
        ) {
            for (
                SecurityObservatoryController.ScanDetailRow row : detailPage.rows
            ) {
                row.assignmentCaptureStatus = SecurityLicenceAssignmentCaptureService.STATUS_NOT_CAPTURED;
                row.assignmentExpectedCount = null;
                row.assignmentCapturedCount = 0;
                row.assignmentLegacy = false;
            }
            return detailPage;
        }

        if (effectiveEvidenceLevel != EVIDENCE_LEVEL_EVERYTHING) {
            markAssignmentEvidenceUnavailable(detailPage.rows);
            return detailPage;
        }

        String licenceFamily = LICENCE_FAMILY_BY_HOLDING_METRIC_KEY.get(
            metricKey
        );
        String holdingSourceObject = SecurityLicenceAssignmentCaptureService.getHoldingSourceObject(
            licenceFamily
        );
        String assignmentSourceObject = SecurityLicenceAssignmentCaptureService.getAssignmentSourceObject(
            licenceFamily
        );
        Set<String> holdingIds = new Set<String>();

        markAssignmentEvidenceUnavailable(detailPage.rows);

        for (
            SecurityObservatoryController.ScanDetailRow row : detailPage.rows
        ) {
            if (!String.isBlank(row.sourceRecordId)) {
                holdingIds.add(row.sourceRecordId);
            }
        }

        if (holdingIds.isEmpty()) {
            return detailPage;
        }

        Set<String> summaryTypes = new Set<String>{
            SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE,
            SecurityLicenceAssignmentCaptureService.EXPECTED_DETAIL_TYPE
        };
        Integer summaryLimit = (holdingIds.size() * 2) + 1;
        List<Security_Scan_Detail__c> summaryRows = [
            SELECT SourceRecordId__c, DetailType__c, Status__c, Count__c
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scanId
                AND ApiType__c = :licenceFamily
                AND SourceObjectApiName__c = :holdingSourceObject
                AND SourceRecordId__c IN :holdingIds
                AND DetailType__c IN :summaryTypes
            WITH USER_MODE
            ORDER BY SourceRecordId__c, DetailType__c
            LIMIT :summaryLimit
        ];
        Map<String, AssignmentSummaryEvidence> summaryByHoldingId = new Map<String, AssignmentSummaryEvidence>();
        Boolean pageHasCaptureSummary = false;
        Boolean summaryResultOverflow =
            summaryRows.size() > holdingIds.size() * 2;

        for (Security_Scan_Detail__c summaryRow : summaryRows) {
            AssignmentSummaryEvidence evidence = summaryByHoldingId.get(
                summaryRow.SourceRecordId__c
            );

            if (evidence == null) {
                evidence = new AssignmentSummaryEvidence();
                summaryByHoldingId.put(summaryRow.SourceRecordId__c, evidence);
            }

            if (
                summaryRow.DetailType__c ==
                SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE
            ) {
                pageHasCaptureSummary = true;

                if (evidence.captureSeen) {
                    evidence.invalid = true;
                    continue;
                }

                evidence.captureSeen = true;
                evidence.captureStatus = normaliseAssignmentCaptureStatus(
                    summaryRow.Status__c
                );
                evidence.capturedCount = normaliseNonNegativeInteger(
                    summaryRow.Count__c
                );

                if (
                    evidence.captureStatus == null ||
                    evidence.capturedCount == null
                ) {
                    evidence.invalid = true;
                }
            } else {
                if (evidence.expectedSeen) {
                    evidence.invalid = true;
                    continue;
                }

                evidence.expectedSeen = true;
                evidence.expectedCount = normaliseExpectedAssignmentCount(
                    summaryRow.Count__c
                );

                if (
                    summaryRow.Count__c != null &&
                    evidence.expectedCount == null
                ) {
                    evidence.invalid = true;
                }
            }
        }

        Map<String, Integer> actualCapturedCountByHoldingId = new Map<String, Integer>();

        for (AggregateResult aggregateRow : [
            SELECT SourceRecordId__c holdingId, COUNT(Id) capturedCount
            FROM Security_Asset_Usage__c
            WHERE
                SecurityScan__c = :scanId
                AND LicenceSource__c = :licenceFamily
                AND UsageType__c = :licenceFamily
                AND SourceObjectApiName__c = :assignmentSourceObject
                AND SourceRecordId__c IN :holdingIds
                AND AssignmentKey__c != NULL
            WITH USER_MODE
            GROUP BY SourceRecordId__c
        ]) {
            actualCapturedCountByHoldingId.put(
                (String) aggregateRow.get('holdingId'),
                (Integer) aggregateRow.get('capturedCount')
            );
        }

        Boolean scanHasCaptureSummaries = pageHasCaptureSummary;

        if (!pageHasCaptureSummary) {
            String captureDetailType = SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE;
            scanHasCaptureSummaries =
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scanId
                        AND DetailType__c = :captureDetailType
                    WITH USER_MODE
                ] > 0;
        }

        for (
            SecurityObservatoryController.ScanDetailRow row : detailPage.rows
        ) {
            if (String.isBlank(row.sourceRecordId)) {
                continue;
            }

            AssignmentSummaryEvidence evidence = summaryByHoldingId.get(
                row.sourceRecordId
            );
            Integer actualCapturedCount = actualCapturedCountByHoldingId.containsKey(
                    row.sourceRecordId
                )
                ? actualCapturedCountByHoldingId.get(row.sourceRecordId)
                : 0;

            if (evidence == null || !evidence.captureSeen) {
                if (!scanHasCaptureSummaries && actualCapturedCount == 0) {
                    row.assignmentCaptureStatus = SecurityLicenceAssignmentCaptureService.STATUS_NOT_CAPTURED;
                    row.assignmentExpectedCount = null;
                    row.assignmentCapturedCount = 0;
                    row.assignmentLegacy = true;
                }
                continue;
            }

            row.assignmentCaptureStatus = evidence.captureStatus;
            row.assignmentExpectedCount = evidence.expectedCount;
            row.assignmentCapturedCount = actualCapturedCount;
            row.assignmentLegacy = false;

            if (
                summaryResultOverflow ||
                evidence.invalid ||
                !evidence.expectedSeen ||
                evidence.capturedCount != actualCapturedCount ||
                (evidence.captureStatus ==
                SecurityLicenceAssignmentCaptureService.STATUS_COMPLETE &&
                evidence.expectedCount != null &&
                evidence.expectedCount != actualCapturedCount) ||
                ((evidence.captureStatus ==
                SecurityLicenceAssignmentCaptureService.STATUS_NOT_CAPTURED ||
                evidence.captureStatus ==
                SecurityLicenceAssignmentCaptureService.STATUS_UNAVAILABLE) &&
                actualCapturedCount > 0)
            ) {
                row.assignmentCaptureStatus = SecurityLicenceAssignmentCaptureService.STATUS_UNAVAILABLE;
            }
        }

        return detailPage;
    }

    private static void markAssignmentEvidenceUnavailable(
        List<SecurityObservatoryController.ScanDetailRow> rows
    ) {
        for (SecurityObservatoryController.ScanDetailRow row : rows) {
            row.assignmentCaptureStatus = SecurityLicenceAssignmentCaptureService.STATUS_UNAVAILABLE;
            row.assignmentExpectedCount = null;
            row.assignmentCapturedCount = null;
            row.assignmentLegacy = false;
        }
    }

    private static String normaliseAssignmentCaptureStatus(String status) {
        return status ==
            SecurityLicenceAssignmentCaptureService.STATUS_COMPLETE ||
            status ==
            SecurityLicenceAssignmentCaptureService.STATUS_INCOMPLETE ||
            status ==
            SecurityLicenceAssignmentCaptureService.STATUS_UNAVAILABLE ||
            status ==
            SecurityLicenceAssignmentCaptureService.STATUS_NOT_CAPTURED
            ? status
            : null;
    }

    private static Integer normaliseNonNegativeInteger(Decimal value) {
        if (value == null || value < 0) {
            return null;
        }

        try {
            Integer integerValue = value.intValue();
            return Decimal.valueOf(String.valueOf(integerValue)) == value
                ? integerValue
                : null;
        } catch (Exception ignoredException) {
            return null;
        }
    }

    private static Decimal normaliseExpectedAssignmentCount(Decimal value) {
        if (value == null) {
            return null;
        }

        Integer integerValue = normaliseNonNegativeInteger(value);
        return integerValue == null
            ? null
            : Decimal.valueOf(String.valueOf(integerValue));
    }

    private static SecurityObservatoryController.PagedScanDetailResponse buildScanDetailPage(
        List<SObject> records,
        Integer pageSize
    ) {
        SecurityObservatoryController.PagedScanDetailResponse response = emptyScanDetailPage(
            pageSize
        );
        Integer limitCount = records.size() > pageSize
            ? pageSize
            : records.size();

        for (Integer i = 0; i < limitCount; i++) {
            response.rows.add(
                buildScanDetailRow((Security_Scan_Detail__c) records[i])
            );
        }

        response.hasMore = records.size() > pageSize;
        response.returnedCount = response.rows.size();
        response.nextCursor = response.rows.isEmpty()
            ? null
            : String.valueOf(response.rows[response.rows.size() - 1].detailId);
        return response;
    }

    private static SecurityObservatoryController.PagedScanDetailResponse emptyScanDetailPage(
        Integer pageSize
    ) {
        SecurityObservatoryController.PagedScanDetailResponse response = new SecurityObservatoryController.PagedScanDetailResponse();
        response.rows = new List<SecurityObservatoryController.ScanDetailRow>();
        response.hasMore = false;
        response.pageSize = normalisePageSize(pageSize);
        response.returnedCount = 0;
        response.nextCursor = null;
        response.availabilityState = DETAIL_STATE_AVAILABLE;
        response.availabilityReasonCode = null;
        response.unavailableReason = null;
        response.effectiveEvidenceLevel = null;
        return response;
    }

    private static SecurityObservatoryController.PagedScanDetailResponse detailStatePage(
        Integer pageSize,
        String availabilityState,
        String unavailableReason
    ) {
        return detailStatePage(
            pageSize,
            availabilityState,
            null,
            unavailableReason
        );
    }

    private static SecurityObservatoryController.PagedScanDetailResponse detailStatePage(
        Integer pageSize,
        String availabilityState,
        String availabilityReasonCode,
        String unavailableReason
    ) {
        SecurityObservatoryController.PagedScanDetailResponse response = emptyScanDetailPage(
            pageSize
        );
        response.availabilityState = availabilityState;
        response.availabilityReasonCode = availabilityReasonCode;
        response.unavailableReason = unavailableReason;
        return response;
    }

    private static Integer normalisePageSize(Integer pageSize) {
        if (pageSize == null || pageSize <= 0) {
            return DEFAULT_PAGE_SIZE;
        }

        return pageSize > MAX_PAGE_SIZE ? MAX_PAGE_SIZE : pageSize;
    }

    private static Id parseCursor(String cursor) {
        if (String.isBlank(cursor)) {
            return null;
        }

        try {
            return Id.valueOf(cursor);
        } catch (Exception ex) {
            return null;
        }
    }

    private static String buildLikeTerm(String searchTerm) {
        if (String.isBlank(searchTerm)) {
            return null;
        }

        return '%' + searchTerm.trim() + '%';
    }

    private static SecurityObservatoryController.ScanDetailRow buildConnectedAppFallbackDetailRow(
        Security_Asset_Source__c sourceRecord
    ) {
        SecurityObservatoryController.ScanDetailRow row = new SecurityObservatoryController.ScanDetailRow();
        row.detailId = sourceRecord.Id;
        row.detailKey = String.valueOf(sourceRecord.Id);
        row.section = 'Connected Apps';
        row.metricKey = CONNECTED_APPS_METRIC_KEY;
        row.detailType = 'Connected App';
        row.subjectName = String.isBlank(sourceRecord.SourceRecordName__c)
            ? 'Unknown Connected App'
            : redactIp(sourceRecord.SourceRecordName__c);
        row.subjectUsername = 'ConnectedApplication';
        row.sourceObjectApiName = redactIp(sourceRecord.SourceObjectApiName__c);
        row.sourceRecordId = redactIp(sourceRecord.SourceRecordId__c);
        row.sourceRecordName = redactIp(sourceRecord.SourceRecordName__c);
        row.status = redactIp(sourceRecord.SourceStatus__c);
        row.lastObservedAt = sourceRecord.LastSeenAt__c;
        row.application = sourceRecord.SecurityAsset__r == null
            ? 'Connected App'
            : redactIp(sourceRecord.SecurityAsset__r.Name);
        row.apiType = redactIp(sourceRecord.SourceObjectApiName__c);
        row.riskLevel = 'Info';
        row.evidence = redactIp(sourceRecord.Evidence__c);
        row.recommendation = 'Review connected app ownership, policy and OAuth usage manually.';
        return row;
    }

    private static SecurityObservatoryController.ScanDetailRow buildOAuthUsageFallbackDetailRow(
        Security_Asset_Usage__c usageRecord,
        String metricKey
    ) {
        SecurityObservatoryController.ScanDetailRow row = new SecurityObservatoryController.ScanDetailRow();
        row.detailId = usageRecord.Id;
        row.detailKey = String.valueOf(usageRecord.Id);
        row.section = 'OAuth';
        row.metricKey = metricKey;
        Boolean isAuthorisation = isOAuthAuthorisationEvidence(usageRecord);
        row.detailType = getOAuthFallbackDetailType(metricKey, isAuthorisation);
        row.subjectUsername = String.isBlank(usageRecord.Username__c)
            ? 'Unknown username'
            : redactIp(usageRecord.Username__c);
        row.subjectName = row.subjectUsername;
        row.userActive = usageRecord.UserActive__c;
        row.sourceObjectApiName = 'OAuthToken';
        row.sourceRecordName = redactIp(usageRecord.LicenceName__c);
        row.status = metricKey == OAUTH_INACTIVE_USER_METRIC_KEY ||
            metricKey == OAUTH_INACTIVE_AUTHORIZATION_METRIC_KEY
            ? (usageRecord.UserActive__c == false
                  ? (usageRecord.UserFrozen__c == true
                        ? 'Inactive and frozen user'
                        : 'Inactive user')
                  : 'Frozen user')
            : redactIp(usageRecord.UsageStatus__c);
        row.lastObservedAt = usageRecord.LastUsedAt__c;
        row.countValue = usageRecord.UseCount__c;
        row.application = String.isBlank(usageRecord.LicenceName__c)
            ? 'Unknown OAuth App'
            : redactIp(usageRecord.LicenceName__c);
        row.apiType = isAuthorisation
            ? OAUTH_AUTHORIZATION_EVIDENCE_TYPE
            : OAUTH_USAGE_SUMMARY_EVIDENCE_TYPE;
        row.platform = isAuthorisation
            ? 'Observed per-authorisation evidence'
            : 'Aggregated OAuth usage from earlier scan data';
        row.riskLevel = redactIp(usageRecord.RiskLevel__c);
        row.evidence = String.isBlank(usageRecord.Evidence__c)
            ? 'OAuth usage summary. Token values and token identifiers are not stored.'
            : redactIp(usageRecord.Evidence__c);
        row.recommendation = 'Review OAuth grants and revoke unexpected access only through an approved manual process.';
        return row;
    }

    private static String getOAuthFallbackDetailType(
        String metricKey,
        Boolean isAuthorisation
    ) {
        if (!isAuthorisation && metricKey == OAUTH_INACTIVE_USER_METRIC_KEY) {
            return 'Inactive or Frozen User OAuth Usage Summary';
        }

        if (!isAuthorisation) {
            return OAUTH_USAGE_SUMMARY_EVIDENCE_TYPE;
        }

        if (metricKey == OAUTH_STALE_TOKEN_METRIC_KEY) {
            return 'Stale OAuth Authorisation';
        }

        if (metricKey == OAUTH_INACTIVE_USER_METRIC_KEY) {
            return 'Inactive or Frozen User OAuth Usage Summary';
        }

        if (metricKey == OAUTH_INACTIVE_AUTHORIZATION_METRIC_KEY) {
            return 'Inactive or Frozen User OAuth Authorisation';
        }

        if (metricKey == OAUTH_APPS_WITH_TOKENS_METRIC_KEY) {
            return 'OAuth App With Tokens';
        }

        return 'Observed OAuth Authorisation';
    }

    private static Boolean isOAuthAuthorisationEvidence(
        Security_Asset_Usage__c usageRecord
    ) {
        return usageRecord != null &&
            usageRecord.Evidence__c != null &&
            usageRecord.Evidence__c.startsWith(
                OAUTH_AUTHORIZATION_EVIDENCE_PREFIX
            );
    }

    private static SecurityObservatoryController.ScanDetailRow buildScanDetailRow(
        Security_Scan_Detail__c detailRecord
    ) {
        SecurityObservatoryController.ScanDetailRow row = new SecurityObservatoryController.ScanDetailRow();
        row.detailId = detailRecord.Id;
        row.detailKey = redactIp(detailRecord.DetailKey__c);
        row.section = redactIp(detailRecord.Section__c);
        row.metricKey = redactIp(detailRecord.MetricKey__c);
        row.findingKey = redactIp(detailRecord.FindingKey__c);
        row.detailType = detailRecord.MetricKey__c ==
            OAUTH_INACTIVE_AUTHORIZATION_METRIC_KEY &&
            !isObservedOAuthAuthorisationDetail(detailRecord)
            ? OAUTH_USAGE_SUMMARY_EVIDENCE_TYPE
            : redactIp(detailRecord.DetailType__c);
        row.evidenceType = redactIp(detailRecord.Evidence_Type__c);
        row.subjectUserId = detailRecord.SubjectUser__c;
        row.subjectUsername = redactIp(detailRecord.SubjectUsername__c);
        row.subjectName = redactIp(detailRecord.SubjectName__c);
        row.userActive = detailRecord.UserActive__c;
        row.profileName = redactIp(detailRecord.ProfileName__c);
        row.userType = redactIp(detailRecord.UserType__c);
        row.sourceObjectApiName = redactIp(detailRecord.SourceObjectApiName__c);
        row.sourceRecordId = redactIp(detailRecord.SourceRecordId__c);
        row.sourceRecordName = redactIp(detailRecord.SourceRecordName__c);
        row.status = redactIp(detailRecord.Status__c);
        row.lastObservedAt = detailRecord.LastObservedAt__c;
        row.countValue = detailRecord.Count__c;
        row.browser = redactIp(detailRecord.Browser__c);
        row.platform = redactIp(detailRecord.Platform__c);
        row.application = redactIp(detailRecord.Application__c);
        row.loginType = redactIp(detailRecord.LoginType__c);
        row.apiType = redactIp(detailRecord.ApiType__c);
        row.countryIso = redactIp(detailRecord.CountryIso__c);
        row.riskLevel = redactIp(detailRecord.RiskLevel__c);
        row.evidence = redactIp(detailRecord.Evidence__c);
        row.recommendation = redactIp(detailRecord.Recommendation__c);
        return row;
    }

    private static Boolean isObservedOAuthAuthorisationDetail(
        Security_Scan_Detail__c detailRecord
    ) {
        String evidencePrefix;
        if (detailRecord.DetailType__c == 'Inactive User OAuth Authorisation') {
            evidencePrefix = 'Inactive user OAuth authorisation. App=';
        } else if (
            detailRecord.DetailType__c == 'Frozen User OAuth Authorisation'
        ) {
            evidencePrefix = 'Frozen user OAuth authorisation. App=';
        } else if (
            detailRecord.DetailType__c ==
            'Inactive and Frozen User OAuth Authorisation'
        ) {
            evidencePrefix = 'Inactive and Frozen user OAuth authorisation. App=';
        } else {
            return false;
        }
        return detailRecord.SourceObjectApiName__c == 'OAuthToken' &&
            detailRecord.Section__c == 'OAuth' &&
            detailRecord.Evidence__c != null &&
            detailRecord.Evidence__c.startsWith(evidencePrefix) &&
            detailRecord.Evidence__c.contains('; UserFrozen=') &&
            detailRecord.Evidence__c.contains('; TokenCreated=');
    }

    private static String redactIp(String value) {
        return SecurityIpAddressSanitizer.redact(value);
    }
}
