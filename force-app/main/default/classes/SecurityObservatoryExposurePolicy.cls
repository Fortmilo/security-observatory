public inherited sharing class SecurityObservatoryExposurePolicy {
    public static final Integer TOP_ISSUES_RETAINED_ROW_CAP = 25;

    @TestVisible
    private static final String EXPOSURE_TOP_ISSUES = 'TopIssues';
    @TestVisible
    private static final String EXPOSURE_BALANCED = 'Balanced';
    @TestVisible
    private static final String EXPOSURE_EVERYTHING = 'Everything';

    private static final Set<String> ALLOWED_EXPOSURE_LEVELS = new Set<String>{
        EXPOSURE_TOP_ISSUES,
        EXPOSURE_BALANCED,
        EXPOSURE_EVERYTHING
    };

    private static final Set<String> HIGH_VALUE_CATEGORY_FRAGMENTS = new Set<String>{
        'connectedapp',
        'oauth',
        'delegatedadmin',
        'loginaccess',
        'session',
        'certificate',
        'namedcredential',
        'externalcredential',
        'licence',
        'license',
        'entitlement',
        'healthcheck',
        'drift',
        'experiencecloud',
        'site'
    };

    private static final Set<String> TOP_ISSUES_TEXT_FRAGMENTS = new Set<String>{
        'systemadmin',
        'sysadmin',
        'modifyalldata',
        'viewalldata',
        'apienabled',
        'apiaccess',
        'oauth',
        'connectedapp',
        'delegatedadmin',
        'loginaccess',
        'failedlogin',
        'inactiveuser',
        'currentsession',
        'lowsecurity',
        'endpoint',
        'certificate',
        'expired',
        'expiring',
        'namedcredential',
        'externalcredential',
        'licence',
        'license',
        'overlicensed',
        'lowavailability',
        'unusedpaid',
        'entitlement',
        'missingaccess',
        'unexpectedaccess',
        'healthcheck',
        'drift',
        'worsened',
        'resolved',
        'introduced',
        'export'
    };

    private static final Set<String> BALANCED_SUPPORT_TEXT_FRAGMENTS = new Set<String>{
        'user',
        'permission',
        'access',
        'login',
        'session',
        'api',
        'oauth',
        'connectedapp',
        'delegatedadmin',
        'credential',
        'certificate',
        'licence',
        'license',
        'entitlement',
        'healthcheck',
        'drift',
        'endpoint',
        'export'
    };

    private static final Set<String> HIGH_RISK_SEVERITY_FRAGMENTS = new Set<String>{
        'critical',
        'high',
        'severe',
        'urgent'
    };

    private static final Set<String> MEDIUM_OR_HIGH_RISK_SEVERITY_FRAGMENTS = new Set<String>{
        'medium',
        'critical',
        'high',
        'severe',
        'urgent'
    };

    private static final Set<String> AUTH_SESSION_METRIC_KEYS = new Set<String>{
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
        'sessions.inactive_user_current_session_count'
    };

    private static final Set<String> LOGIN_HISTORY_METRIC_KEYS = new Set<String>{
        'logins.total_attempt_count',
        'logins.success_count',
        'logins.failed_count',
        'logins.unique_user_count',
        'logins.users_with_failed_login_count',
        'logins.api_attempt_count',
        'logins.sso_attempt_count',
        'logins.unknown_country_count',
        'logins.legacy_tls_count'
    };

    private static final Set<String> OAUTH_METRIC_KEYS = new Set<String>{
        'oauth.active_token_count',
        'oauth.stale_token_count',
        'oauth.inactive_user_authorized_user_count',
        'oauth.inactive_user_app_authorization_count',
        'oauth.apps_with_tokens_count'
    };

    private static final Set<String> CONNECTED_APP_METRIC_KEYS = new Set<String>{
        'connected_apps.total_count'
    };

    @TestVisible
    private static ExposureSettingsProvider settingsProvider = new ExposureSettingsProvider();
    @TestVisible
    private static String executionExposureLevelOverride;

    @TestVisible
    private virtual class ExposureSettingsProvider {
        protected virtual SecurityObservatorySettingsService.EffectiveSettings getEffectiveSettings() {
            return SecurityObservatorySettingsService.getEffectiveSettings();
        }
    }

    public static String getEffectiveExposureLevel() {
        if (!String.isBlank(executionExposureLevelOverride)) {
            return executionExposureLevelOverride;
        }
        ExposureSettingsProvider effectiveProvider = settingsProvider == null
            ? new ExposureSettingsProvider()
            : settingsProvider;
        SecurityObservatorySettingsService.EffectiveSettings settings = effectiveProvider.getEffectiveSettings();

        if (settings == null) {
            return EXPOSURE_TOP_ISSUES;
        }

        String canonicalLevel = canonicaliseExposureLevel(
            settings.exposureLevel
        );
        return canonicalLevel == null ? EXPOSURE_TOP_ISSUES : canonicalLevel;
    }

    public static void bindScanExecutionExposureLevel(String exposureLevel) {
        executionExposureLevelOverride = String.isBlank(exposureLevel)
            ? null
            : canonicaliseExposureLevel(exposureLevel);
    }

    public static Boolean isEverything() {
        return getEffectiveExposureLevel() == EXPOSURE_EVERYTHING;
    }

    public static Boolean isBalanced() {
        return getEffectiveExposureLevel() == EXPOSURE_BALANCED;
    }

    public static Boolean isTopIssues() {
        return getEffectiveExposureLevel() == EXPOSURE_TOP_ISSUES;
    }

    public static Boolean isTopIssues(String exposureLevel) {
        if (String.isBlank(exposureLevel)) {
            return false;
        }
        return canonicaliseExposureLevel(exposureLevel) == EXPOSURE_TOP_ISSUES;
    }

    public static Integer getRetainedRowLimit(Integer sourceRowLimit) {
        return getRetainedRowLimit(getEffectiveExposureLevel(), sourceRowLimit);
    }

    public static Integer getRetainedRowLimit(
        String exposureLevel,
        Integer sourceRowLimit
    ) {
        if (sourceRowLimit == null || sourceRowLimit < 0) {
            return 0;
        }

        String canonicalLevel = canonicaliseExposureLevel(exposureLevel);
        return canonicalLevel == EXPOSURE_TOP_ISSUES
            ? Math.min(TOP_ISSUES_RETAINED_ROW_CAP, sourceRowLimit)
            : sourceRowLimit;
    }

    public static List<Security_Finding__c> retainHighestPriorityFindings(
        List<Security_Finding__c> rows
    ) {
        return retainHighestPriorityFindings(
            rows,
            getRetainedRowLimit(rows == null ? 0 : rows.size())
        );
    }

    public static List<Security_Finding__c> retainHighestPriorityFindings(
        List<Security_Finding__c> rows,
        Integer rowLimit
    ) {
        List<Security_Finding__c> retained = new List<Security_Finding__c>();
        if (
            rows == null ||
            rows.isEmpty() ||
            rowLimit == null ||
            rowLimit <= 0
        ) {
            return retained;
        }

        List<FindingPriorityRow> rankedRows = new List<FindingPriorityRow>();
        for (Security_Finding__c row : rows) {
            if (row != null) {
                rankedRows.add(new FindingPriorityRow(row));
            }
        }
        rankedRows.sort();

        Integer retainedLimit = Math.min(rowLimit, rankedRows.size());
        for (Integer index = 0; index < retainedLimit; index++) {
            retained.add(rankedRows[index].row);
        }
        return retained;
    }

    public static void trimTopIssuesFindingCandidates(
        List<Security_Finding__c> rows
    ) {
        if (
            !isTopIssues() ||
            rows == null ||
            rows.size() <= TOP_ISSUES_RETAINED_ROW_CAP * 2
        ) {
            return;
        }

        List<Security_Finding__c> retained = retainHighestPriorityFindings(
            rows,
            TOP_ISSUES_RETAINED_ROW_CAP
        );
        rows.clear();
        rows.addAll(retained);
    }

    public static List<Security_Scan_Detail__c> retainHighestPriorityDetails(
        List<Security_Scan_Detail__c> rows
    ) {
        return retainHighestPriorityDetails(
            rows,
            getRetainedRowLimit(rows == null ? 0 : rows.size())
        );
    }

    public static List<Security_Scan_Detail__c> retainHighestPriorityDetails(
        List<Security_Scan_Detail__c> rows,
        Integer rowLimit
    ) {
        List<Security_Scan_Detail__c> retained = new List<Security_Scan_Detail__c>();
        if (
            rows == null ||
            rows.isEmpty() ||
            rowLimit == null ||
            rowLimit <= 0
        ) {
            return retained;
        }

        List<DetailPriorityRow> rankedRows = new List<DetailPriorityRow>();
        for (Security_Scan_Detail__c row : rows) {
            if (row != null) {
                rankedRows.add(new DetailPriorityRow(row));
            }
        }
        rankedRows.sort();

        Integer retainedLimit = Math.min(rowLimit, rankedRows.size());
        for (Integer index = 0; index < retainedLimit; index++) {
            retained.add(rankedRows[index].row);
        }
        return retained;
    }

    public static Boolean shouldStoreMetric(
        String metricKey,
        String severityOrRisk
    ) {
        if (isEverything()) {
            return true;
        }

        String normalisedMetricKey = normaliseText(metricKey);
        String normalisedSeverityOrRisk = normaliseText(severityOrRisk);

        if (normalisedMetricKey == null && normalisedSeverityOrRisk == null) {
            return false;
        }

        if (isTopIssues()) {
            return isHighRiskSeverity(severityOrRisk) ||
                containsAny(normalisedMetricKey, TOP_ISSUES_TEXT_FRAGMENTS);
        }

        return isHighRiskSeverity(severityOrRisk) ||
            containsAny(normalisedMetricKey, TOP_ISSUES_TEXT_FRAGMENTS) ||
            containsAny(normalisedMetricKey, BALANCED_SUPPORT_TEXT_FRAGMENTS) ||
            containsAny(
                normalisedSeverityOrRisk,
                MEDIUM_OR_HIGH_RISK_SEVERITY_FRAGMENTS
            );
    }

    public static Boolean shouldStoreAuthSessionMetric(
        String metricKey,
        String severityOrRisk
    ) {
        if (isEverything() || isBalanced()) {
            return true;
        }

        return AUTH_SESSION_METRIC_KEYS.contains(metricKey) ||
            isHighRiskSeverity(severityOrRisk);
    }

    public static Boolean shouldStoreLoginHistoryMetric(
        String metricKey,
        String severityOrRisk
    ) {
        if (isEverything() || isBalanced()) {
            return true;
        }

        return LOGIN_HISTORY_METRIC_KEYS.contains(metricKey) ||
            isHighRiskSeverity(severityOrRisk);
    }

    public static Boolean shouldStoreOAuthMetric(
        String metricKey,
        String severityOrRisk
    ) {
        if (isEverything() || isBalanced()) {
            return true;
        }

        return OAUTH_METRIC_KEYS.contains(metricKey) ||
            isHighRiskSeverity(severityOrRisk);
    }

    public static Boolean shouldStoreConnectedAppMetric(
        String metricKey,
        String severityOrRisk
    ) {
        if (isEverything() || isBalanced()) {
            return true;
        }

        return CONNECTED_APP_METRIC_KEYS.contains(metricKey) ||
            isHighRiskSeverity(severityOrRisk);
    }

    public static Boolean shouldStoreFinding(
        String category,
        String severity,
        String riskKey
    ) {
        if (isEverything()) {
            return true;
        }

        String normalisedCategory = normaliseText(category);
        String normalisedSeverity = normaliseText(severity);
        String normalisedRiskKey = normaliseText(riskKey);

        if (
            normalisedCategory == null &&
            normalisedSeverity == null &&
            normalisedRiskKey == null
        ) {
            return false;
        }

        if (isTopIssues()) {
            return isHighRiskSeverity(severity) ||
                isHighValueCategory(category) ||
                containsAny(normalisedRiskKey, TOP_ISSUES_TEXT_FRAGMENTS);
        }

        return isHighRiskSeverity(severity) ||
            isHighValueCategory(category) ||
            containsAny(normalisedRiskKey, TOP_ISSUES_TEXT_FRAGMENTS) ||
            containsAny(normalisedCategory, BALANCED_SUPPORT_TEXT_FRAGMENTS) ||
            containsAny(normalisedRiskKey, BALANCED_SUPPORT_TEXT_FRAGMENTS) ||
            containsAny(
                normalisedSeverity,
                MEDIUM_OR_HIGH_RISK_SEVERITY_FRAGMENTS
            );
    }

    public static Boolean shouldStoreAuthSessionFinding(
        String severity,
        String riskKey
    ) {
        return shouldStoreFinding('Session', severity, riskKey);
    }

    public static Boolean shouldStoreLoginHistoryFinding(
        String severity,
        String riskKey
    ) {
        if (isEverything() || isBalanced()) {
            return true;
        }

        return isHighRiskSeverity(severity);
    }

    public static Boolean shouldStoreOAuthFinding(
        String severity,
        String riskKey
    ) {
        if (isEverything() || isBalanced()) {
            return true;
        }

        return isHighRiskSeverity(severity);
    }

    public static Boolean shouldStoreDetail(
        String category,
        String detailType,
        String severityOrRisk
    ) {
        if (isEverything()) {
            return true;
        }

        String normalisedCategory = normaliseText(category);
        String normalisedDetailType = normaliseText(detailType);
        String normalisedSeverityOrRisk = normaliseText(severityOrRisk);

        if (
            normalisedCategory == null &&
            normalisedDetailType == null &&
            normalisedSeverityOrRisk == null
        ) {
            return false;
        }

        if (isTopIssues()) {
            return isHighRiskSeverity(severityOrRisk) ||
                isHighValueCategory(category) ||
                containsAny(normalisedDetailType, TOP_ISSUES_TEXT_FRAGMENTS);
        }

        return isHighRiskSeverity(severityOrRisk) ||
            isHighValueCategory(category) ||
            containsAny(normalisedDetailType, TOP_ISSUES_TEXT_FRAGMENTS) ||
            containsAny(normalisedCategory, BALANCED_SUPPORT_TEXT_FRAGMENTS) ||
            containsAny(
                normalisedDetailType,
                BALANCED_SUPPORT_TEXT_FRAGMENTS
            ) ||
            containsAny(
                normalisedSeverityOrRisk,
                MEDIUM_OR_HIGH_RISK_SEVERITY_FRAGMENTS
            );
    }

    public static Boolean shouldStoreAuthSessionInactiveCurrentSessionDetail() {
        return shouldStoreDetail(
            'Session',
            'Inactive User Current Session',
            'Critical'
        );
    }

    public static Boolean shouldStoreLoginHistoryFailedUserDetail() {
        return true;
    }

    public static Boolean shouldStoreLoginHistoryRecordReference() {
        return false;
    }

    public static Boolean shouldStoreLoginHistoryClientContext() {
        return false;
    }

    public static Boolean shouldStoreOAuthInactiveUserDetail() {
        return shouldStoreDetail(
            'OAuth',
            'Inactive User OAuth Authorisation',
            'Critical'
        );
    }

    public static Integer getOAuthAssetUsageRetentionTarget(
        Integer sourceAuthorisationCount
    ) {
        if (sourceAuthorisationCount == null || sourceAuthorisationCount <= 0) {
            return 0;
        }
        return isTopIssues()
            ? Math.min(TOP_ISSUES_RETAINED_ROW_CAP, sourceAuthorisationCount)
            : sourceAuthorisationCount;
    }

    public static Boolean shouldStoreConnectedAppSnapshot(String deltaStatus) {
        if (isEverything()) {
            return true;
        }

        String normalisedDeltaStatus = normaliseText(deltaStatus);
        return normalisedDeltaStatus == 'new' ||
            normalisedDeltaStatus == 'changed' ||
            normalisedDeltaStatus == 'removed';
    }

    public static Boolean shouldDisplayDetail(
        String category,
        String detailType,
        String severityOrRisk
    ) {
        return shouldStoreDetail(category, detailType, severityOrRisk);
    }

    public static Boolean isHighValueCategory(String category) {
        return containsAny(
            normaliseText(category),
            HIGH_VALUE_CATEGORY_FRAGMENTS
        );
    }

    public static Boolean isHighRiskSeverity(String severityOrRisk) {
        return containsAny(
            normaliseText(severityOrRisk),
            HIGH_RISK_SEVERITY_FRAGMENTS
        );
    }

    private static String canonicaliseExposureLevel(String exposureLevel) {
        if (String.isBlank(exposureLevel)) {
            return null;
        }

        String trimmedValue = exposureLevel.trim();

        for (String allowedValue : ALLOWED_EXPOSURE_LEVELS) {
            if (allowedValue.toLowerCase() == trimmedValue.toLowerCase()) {
                return allowedValue;
            }
        }

        return null;
    }

    private class FindingPriorityRow implements Comparable {
        Security_Finding__c row;
        Integer severityRank;
        String stableKey;

        FindingPriorityRow(Security_Finding__c row) {
            this.row = row;
            this.severityRank = getSeverityRank(
                row == null ? null : row.Severity__c
            );
            this.stableKey = buildStableKey(
                new List<String>{
                    row == null ? null : row.FindingKey__c,
                    row == null ? null : row.FindingFingerprint__c,
                    row == null ? null : row.Category__c,
                    row == null ? null : row.Title__c,
                    row == null ? null : row.SourceObjectApiName__c,
                    row == null ? null : row.SourceRecordId__c,
                    row == null ? null : row.SourceRecordName__c
                }
            );
        }

        public Integer compareTo(Object other) {
            FindingPriorityRow otherRow = (FindingPriorityRow) other;
            if (severityRank != otherRow.severityRank) {
                return severityRank < otherRow.severityRank ? -1 : 1;
            }
            return stableKey.compareTo(otherRow.stableKey);
        }
    }

    private class DetailPriorityRow implements Comparable {
        Security_Scan_Detail__c row;
        Integer severityRank;
        String stableKey;

        DetailPriorityRow(Security_Scan_Detail__c row) {
            this.row = row;
            this.severityRank = getSeverityRank(
                row == null ? null : row.RiskLevel__c
            );
            this.stableKey = buildStableKey(
                new List<String>{
                    row == null ? null : row.DetailKey__c,
                    row == null ? null : row.FindingKey__c,
                    row == null ? null : row.MetricKey__c,
                    row == null ? null : row.DetailType__c,
                    row == null ? null : row.SourceObjectApiName__c,
                    row == null ? null : row.SourceRecordId__c,
                    row == null ? null : row.SourceRecordName__c
                }
            );
        }

        public Integer compareTo(Object other) {
            DetailPriorityRow otherRow = (DetailPriorityRow) other;
            if (severityRank != otherRow.severityRank) {
                return severityRank < otherRow.severityRank ? -1 : 1;
            }
            return stableKey.compareTo(otherRow.stableKey);
        }
    }

    private static Integer getSeverityRank(String severityOrRisk) {
        String value = normaliseText(severityOrRisk);
        if (value == 'critical' || value == 'severe' || value == 'urgent') {
            return 0;
        }
        if (value == 'high') {
            return 1;
        }
        if (value == 'medium') {
            return 2;
        }
        if (value == 'low') {
            return 3;
        }
        if (value == 'info' || value == 'informational') {
            return 4;
        }
        if (value == 'none') {
            return 5;
        }
        return 6;
    }

    private static String buildStableKey(List<String> values) {
        List<String> safeValues = new List<String>();
        for (String value : values) {
            safeValues.add(
                String.isBlank(value) ? '' : value.trim().toLowerCase()
            );
        }
        return String.join(safeValues, '|');
    }

    private static Boolean containsAny(
        String inputValue,
        Set<String> fragments
    ) {
        if (inputValue == null || fragments == null || fragments.isEmpty()) {
            return false;
        }

        for (String fragment : fragments) {
            if (fragment != null && inputValue.contains(fragment)) {
                return true;
            }
        }

        return false;
    }

    private static String normaliseText(String inputValue) {
        if (String.isBlank(inputValue)) {
            return null;
        }

        return inputValue.trim().toLowerCase().replaceAll('[^a-z0-9]', '');
    }
}
