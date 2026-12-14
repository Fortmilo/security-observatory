public inherited sharing class SecurityFamilyStatusPersistService {
    @TestVisible
    private static final String STATUS_DETAIL_TYPE = 'Scanner Family Evidence Status';
    @TestVisible
    private static final String STATUS_METRIC_PREFIX = 'scanner_family.';
    @TestVisible
    private static final String STATUS_METRIC_SUFFIX = '.status';

    private static final String SECTION_NAME = 'Scanner Family Evidence';
    private static final String DETAIL_KEY_PREFIX = 'scanner_family_status:';
    private static final String REASON_METRICS_OBSERVED = 'metrics_observed';
    private static final String REASON_ZERO_METRICS_OBSERVED = 'zero_metrics_observed';
    private static final String REASON_NO_FAMILY_OUTPUT = 'no_family_output';
    private static final String REASON_SELECTED_SCAN_OMITTED = 'selected_scan_omitted';
    private static final String REASON_FAMILY_EXECUTION_FAILED = 'family_execution_failed';
    private static final String REASON_SOURCE_QUERY_FAILED = 'source_query_failed';
    private static final String REASON_SOURCE_VISIBILITY_LIMITED = 'source_visibility_limited';
    private static final String REASON_DEPENDENCY_UNAVAILABLE = 'dependency_unavailable';
    private static final String REASON_COVERAGE_LIMITED = 'coverage_limited';
    private static final String REASON_SOURCE_NOT_EXPOSED = 'source_not_exposed';
    private static final String REASON_UNKNOWN_STATE = 'unknown_state';
    private static final String REASON_RETENTION_DEPTH_REACHED_BY_DESIGN = SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN;
    private static final Map<String, Set<String>> REQUIRED_DETAIL_COVERAGE_KEYS_BY_FAMILY = new Map<String, Set<String>>{
        'connected_apps' => new Set<String>{
            'connected_apps.source_coverage_gap'
        },
        'site_exposure' => new Set<String>{
            'site.source_coverage_gap',
            'experiencecloud.source_coverage_gap'
        },
        'permission_risk' => new Set<String>{
            'permission_risk.permission_set_source_coverage_gap',
            'permission_risk.profile_source_coverage_gap'
        }
    };
    private static final String RECOMMENDATION_MANUAL_REVIEW = 'Review scanner-family evidence state and source prerequisites manually.';
    private static final Integer QUERY_LIMIT = 50000;

    private static final Set<String> SAFE_REASON_CODES = SecurityScannerFamilyEvidenceService.getSafeReasonCodes();

    private static final Set<String> SCANNER_FAILURE_REASON_CODES = new Set<String>{
        REASON_FAMILY_EXECUTION_FAILED,
        REASON_SOURCE_QUERY_FAILED,
        REASON_SOURCE_VISIBILITY_LIMITED,
        REASON_DEPENDENCY_UNAVAILABLE
    };

    private static final Set<String> UNSAFE_REASON_FRAGMENTS = new Set<String>{
        'token',
        'session',
        'bearer',
        'authorization',
        'auth_header',
        'password',
        'secret',
        'private',
        'certificate_body',
        'raw_tooling',
        'stacktrace',
        'stack_trace',
        'credential',
        'client_secret',
        'refresh',
        'raw',
        'scanner',
        'message',
        'tooling',
        'response',
        'exception'
    };

    private class EvidenceInputs {
        Map<String, Integer> observedMetricCountsByFamily = new Map<String, Integer>();
        Map<String, Integer> zeroObservedMetricCountsByFamily = new Map<String, Integer>();
        Map<String, Integer> coverageCountsByFamily = new Map<String, Integer>();
        Map<String, Integer> requiredCoverageCountsByFamily = new Map<String, Integer>();
        Map<String, Set<String>> requiredCoverageReasonCodesByFamily = new Map<String, Set<String>>();
        Map<String, Integer> sourceNotExposedCountsByFamily = new Map<String, Integer>();
    }

    private class DerivedFamilyStatus {
        String state;
        String reasonCode;
        Integer countValue;
        String riskLabel;
    }

    public static void persistForScan(
        Id scanId,
        List<String> plannedFamilyKeys,
        List<String> failedFamilyKeys
    ) {
        persistForScan(scanId, plannedFamilyKeys, failedFamilyKeys, null);
    }

    public static void persistForScan(
        Id scanId,
        List<String> plannedFamilyKeys,
        List<String> failedFamilyKeys,
        Map<String, String> failedFamilyReasons
    ) {
        persistForScan(scanId, plannedFamilyKeys, failedFamilyKeys, failedFamilyReasons, null, null);
    }

    public static void persistForScan(
        Id scanId,
        List<String> plannedFamilyKeys,
        List<String> failedFamilyKeys,
        Map<String, String> failedFamilyReasons,
        Map<String, String> nonFailureFamilyStates,
        Map<String, String> nonFailureFamilyStateReasons
    ) {
        if (scanId == null) {
            return;
        }

        List<SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> catalogue = SecurityScannerFamilyEvidenceService.getFamilyCatalogue();
        if (catalogue.isEmpty()) {
            return;
        }

        Security_Scan__c scanRecord = [
            SELECT
                Id,
                ScanDate__c,
                RetainUntil__c,
                Source_Org__c,
                EffectiveEvidenceLevel__c
            FROM Security_Scan__c
            WHERE Id = :scanId
            WITH USER_MODE
            LIMIT 1
        ];

        Map<String, SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> catalogueByFamilyKey = mapCatalogueByFamilyKey(
            catalogue
        );
        Set<String> validFamilyKeys = catalogueByFamilyKey.keySet();
        Set<String> plannedKeys = normaliseFamilyKeys(
            plannedFamilyKeys,
            validFamilyKeys
        );
        Set<String> failedKeys = normaliseFamilyKeys(
            failedFamilyKeys,
            validFamilyKeys
        );
        Boolean hasStructuredPlan =
            plannedFamilyKeys != null &&
            !plannedFamilyKeys.isEmpty() &&
            !plannedKeys.isEmpty();

        EvidenceInputs inputs = loadEvidenceInputs(scanId, catalogue);
        Map<String, Id> existingRowsByDetailKey = loadExistingStatusRows(
            scanId,
            buildStatusDetailKeys(scanId, catalogue)
        );

        List<Security_Scan_Detail__c> rowsToInsert = new List<Security_Scan_Detail__c>();
        List<Security_Scan_Detail__c> rowsToUpdate = new List<Security_Scan_Detail__c>();

        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : catalogue
        ) {
            DerivedFamilyStatus status = deriveStatus(
                entry.familyKey,
                hasStructuredPlan,
                plannedKeys,
                failedKeys,
                failedFamilyReasons,
                nonFailureFamilyStates,
                nonFailureFamilyStateReasons,
                inputs,
                SecurityObservatoryExposurePolicy.isTopIssues(
                    scanRecord.EffectiveEvidenceLevel__c
                )
            );
            Security_Scan_Detail__c detail = buildStatusDetail(
                scanRecord,
                entry.familyKey,
                status
            );
            Id existingId = existingRowsByDetailKey.get(detail.DetailKey__c);
            if (existingId == null) {
                rowsToInsert.add(detail);
            } else {
                detail.Id = existingId;
                rowsToUpdate.add(detail);
            }
        }

        if (!rowsToInsert.isEmpty()) {
            Database.insert(rowsToInsert, AccessLevel.USER_MODE);
        }
        if (!rowsToUpdate.isEmpty()) {
            Database.update(rowsToUpdate, AccessLevel.USER_MODE);
        }
    }

    private static EvidenceInputs loadEvidenceInputs(
        Id scanId,
        List<SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> catalogue
    ) {
        EvidenceInputs inputs = new EvidenceInputs();
        Map<String, String> familyByMetricKey = mapFamilyByMetricKey(catalogue);
        Map<String, String> familyByDetailCoverageKey = mapFamilyByDetailCoverageKey(
            catalogue
        );
        Map<String, String> familyByFindingCoverageKey = mapFamilyByFindingCoverageKey(
            catalogue
        );

        Set<String> metricKeys = familyByMetricKey.keySet();
        if (!metricKeys.isEmpty()) {
            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scanId AND MetricKey__c IN :metricKeys
                WITH USER_MODE
                ORDER BY MetricKey__c
                LIMIT :QUERY_LIMIT
            ]) {
                String familyKey = familyByMetricKey.get(metric.MetricKey__c);
                if (String.isBlank(familyKey)) {
                    continue;
                }
                String metricState = classifyMetric(metric);
                if (
                    metricState ==
                    SecurityScannerFamilyEvidenceService.STATE_OBSERVED
                ) {
                    incrementCount(
                        inputs.observedMetricCountsByFamily,
                        familyKey
                    );
                } else if (
                    metricState ==
                    SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED
                ) {
                    incrementCount(
                        inputs.zeroObservedMetricCountsByFamily,
                        familyKey
                    );
                }
            }
        }

        Set<String> detailCoverageKeys = familyByDetailCoverageKey.keySet();
        if (!detailCoverageKeys.isEmpty()) {
            for (Security_Scan_Detail__c detail : [
                SELECT MetricKey__c, ApiType__c, Status__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scanId
                    AND MetricKey__c IN :detailCoverageKeys
                WITH USER_MODE
                ORDER BY MetricKey__c
                LIMIT :QUERY_LIMIT
            ]) {
                String familyKey = familyByDetailCoverageKey.get(
                    detail.MetricKey__c
                );
                if (!String.isBlank(familyKey)) {
                    incrementCount(inputs.coverageCountsByFamily, familyKey);
                    Set<String> requiredCoverageKeys = REQUIRED_DETAIL_COVERAGE_KEYS_BY_FAMILY.get(
                        familyKey
                    );
                    if (
                        requiredCoverageKeys != null &&
                        requiredCoverageKeys.contains(detail.MetricKey__c)
                    ) {
                        if (
                            detail.Status__c ==
                            SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED &&
                            normaliseSafeReasonCode(detail.ApiType__c) ==
                            REASON_SOURCE_NOT_EXPOSED
                        ) {
                            incrementCount(
                                inputs.sourceNotExposedCountsByFamily,
                                familyKey
                            );
                        } else {
                            incrementCount(
                                inputs.requiredCoverageCountsByFamily,
                                familyKey
                            );
                            addCoverageReasonCode(
                                inputs.requiredCoverageReasonCodesByFamily,
                                familyKey,
                                detail.ApiType__c
                            );
                        }
                    }
                }
            }
        }

        Set<String> findingCoverageKeys = familyByFindingCoverageKey.keySet();
        if (!findingCoverageKeys.isEmpty()) {
            for (Security_Finding__c finding : [
                SELECT FindingKey__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scanId
                    AND FindingKey__c IN :findingCoverageKeys
                WITH USER_MODE
                ORDER BY FindingKey__c
                LIMIT :QUERY_LIMIT
            ]) {
                String familyKey = familyByFindingCoverageKey.get(
                    finding.FindingKey__c
                );
                if (!String.isBlank(familyKey)) {
                    incrementCount(inputs.coverageCountsByFamily, familyKey);
                }
            }
        }

        return inputs;
    }

    private static DerivedFamilyStatus deriveStatus(
        String familyKey,
        Boolean hasStructuredPlan,
        Set<String> plannedKeys,
        Set<String> failedKeys,
        Map<String, String> failedFamilyReasons,
        Map<String, String> nonFailureFamilyStates,
        Map<String, String> nonFailureFamilyStateReasons,
        EvidenceInputs inputs,
        Boolean retentionDepthReachedByDesign
    ) {
        DerivedFamilyStatus status = new DerivedFamilyStatus();

        if (failedKeys.contains(familyKey)) {
            String candidateReason = failedFamilyReasons == null
                ? null
                : failedFamilyReasons.get(familyKey);
            String safeFailureReason = normaliseSafeReasonCode(candidateReason);
            status.state = SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR;
            status.reasonCode = SCANNER_FAILURE_REASON_CODES.contains(
                    safeFailureReason
                )
                ? safeFailureReason
                : REASON_FAMILY_EXECUTION_FAILED;
            status.countValue = 1;
            status.riskLabel = 'Error';
            return status;
        }

        String explicitState = nonFailureFamilyStates == null
            ? null
            : nonFailureFamilyStates.get(familyKey);
        String nonFailureReason = nonFailureFamilyStateReasons == null
            ? null
            : nonFailureFamilyStateReasons.get(familyKey);
        if (
            familyKey == 'setup_audit' &&
            nonFailureReason == 'capacity_truncated'
        ) {
            status.state = SecurityScannerFamilyEvidenceService.STATE_OBSERVED;
            status.reasonCode = 'capacity_truncated';
            status.countValue =
                getCount(inputs.observedMetricCountsByFamily, familyKey) +
                getCount(inputs.zeroObservedMetricCountsByFamily, familyKey);
            status.riskLabel = 'Warning';
            return status;
        }
        if (
            (familyKey == 'oauth_tokens' ||
            familyKey == 'login_history' ||
            familyKey == 'user_security' ||
            familyKey == 'auth_sessions' ||
            familyKey == 'identity_policy_drift') &&
            explicitState == SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE &&
            nonFailureReason == 'capacity_truncated'
        ) {
            status.state = SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE;
            status.reasonCode = 'capacity_truncated';
            status.countValue = null;
            status.riskLabel = 'Warning';
            return status;
        }
        if (
            familyKey == 'delegated_admin' &&
            (explicitState == SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED ||
            explicitState == SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE)
        ) {
            status.state = explicitState;
            String explicitReason = nonFailureFamilyStateReasons == null
                ? null
                : nonFailureFamilyStateReasons.get(familyKey);
            status.reasonCode = SAFE_REASON_CODES.contains(explicitReason)
                ? explicitReason
                : REASON_SOURCE_NOT_EXPOSED;
            status.countValue = null;
            status.riskLabel = 'Info';
            return status;
        }

        if (hasStructuredPlan && !plannedKeys.contains(familyKey)) {
            status.state = SecurityScannerFamilyEvidenceService.STATE_SKIPPED;
            status.reasonCode = REASON_SELECTED_SCAN_OMITTED;
            status.countValue = 0;
            status.riskLabel = 'Info';
            return status;
        }

        Integer coverageCount = getCount(
            inputs.coverageCountsByFamily,
            familyKey
        );
        Integer requiredCoverageCount = getCount(
            inputs.requiredCoverageCountsByFamily,
            familyKey
        );
        if (requiredCoverageCount > 0) {
            status.state = SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE;
            status.reasonCode = getRequiredCoverageReasonCode(
                inputs,
                familyKey
            );
            status.countValue = requiredCoverageCount;
            status.riskLabel = 'Warning';
            return status;
        }

        Integer sourceNotExposedCount = getCount(
            inputs.sourceNotExposedCountsByFamily,
            familyKey
        );
        if (sourceNotExposedCount > 0) {
            status.state = SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED;
            status.reasonCode = REASON_SOURCE_NOT_EXPOSED;
            status.countValue = sourceNotExposedCount;
            status.riskLabel = 'Info';
            return status;
        }

        Integer observedCount = getCount(
            inputs.observedMetricCountsByFamily,
            familyKey
        );
        if (observedCount > 0) {
            status.state = SecurityScannerFamilyEvidenceService.STATE_OBSERVED;
            String limitationReason = nonFailureFamilyStateReasons == null
                ? null
                : nonFailureFamilyStateReasons.get(familyKey);
            status.reasonCode = limitationReason == REASON_SOURCE_VISIBILITY_LIMITED
                ? REASON_SOURCE_VISIBILITY_LIMITED
                : retentionDepthReachedByDesign == true
                      ? REASON_RETENTION_DEPTH_REACHED_BY_DESIGN
                      : REASON_METRICS_OBSERVED;
            status.countValue = observedCount;
            status.riskLabel = 'Info';
            return status;
        }

        Integer zeroObservedCount = getCount(
            inputs.zeroObservedMetricCountsByFamily,
            familyKey
        );
        if (zeroObservedCount > 0) {
            status.state = SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED;
            String limitationReason = nonFailureFamilyStateReasons == null
                ? null
                : nonFailureFamilyStateReasons.get(familyKey);
            status.reasonCode = limitationReason == REASON_SOURCE_VISIBILITY_LIMITED
                ? REASON_SOURCE_VISIBILITY_LIMITED
                : retentionDepthReachedByDesign == true
                      ? REASON_RETENTION_DEPTH_REACHED_BY_DESIGN
                      : REASON_ZERO_METRICS_OBSERVED;
            status.countValue = zeroObservedCount;
            status.riskLabel = 'Info';
            return status;
        }

        if (
            familyKey == 'delegated_admin' &&
            hasStructuredPlan &&
            plannedKeys.contains(familyKey)
        ) {
            status.state = SecurityScannerFamilyEvidenceService.STATE_SKIPPED;
            status.reasonCode = REASON_SOURCE_NOT_EXPOSED;
            status.countValue = 0;
            status.riskLabel = 'Info';
            return status;
        }

        if (
            coverageCount > 0 &&
            !REQUIRED_DETAIL_COVERAGE_KEYS_BY_FAMILY.containsKey(familyKey)
        ) {
            status.state = SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE;
            status.reasonCode = REASON_COVERAGE_LIMITED;
            status.countValue = coverageCount;
            status.riskLabel = 'Warning';
            return status;
        }

        if (hasStructuredPlan && plannedKeys.contains(familyKey)) {
            status.state = SecurityScannerFamilyEvidenceService.STATE_NOT_RETURNED;
            status.reasonCode = REASON_NO_FAMILY_OUTPUT;
            status.countValue = 0;
            status.riskLabel = 'Warning';
            return status;
        }

        status.state = SecurityScannerFamilyEvidenceService.STATE_UNKNOWN;
        status.reasonCode = REASON_UNKNOWN_STATE;
        status.riskLabel = 'Not Determined';
        return status;
    }

    private static Security_Scan_Detail__c buildStatusDetail(
        Security_Scan__c scanRecord,
        String familyKey,
        DerivedFamilyStatus status
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scanRecord.Id;
        detail.DetailKey__c = buildStatusDetailKey(scanRecord.Id, familyKey);
        detail.Section__c = SECTION_NAME;
        detail.DetailType__c = STATUS_DETAIL_TYPE;
        detail.MetricKey__c = buildStatusMetricKey(familyKey);
        detail.Status__c = status.state;
        detail.ApiType__c = normaliseSafeReasonCode(status.reasonCode);
        detail.Count__c = status.countValue;
        detail.RiskLevel__c = status.riskLabel;
        detail.Evidence__c = buildEvidenceSummary(
            familyKey,
            status.state,
            detail.ApiType__c
        );
        detail.Recommendation__c = RECOMMENDATION_MANUAL_REVIEW;
        detail.SensitiveDataRedacted__c = true;
        detail.LastObservedAt__c = System.now();
        detail.RetainUntil__c = scanRecord.RetainUntil__c == null
            ? Date.today().addDays(365)
            : scanRecord.RetainUntil__c;
        detail.Source_Org__c = scanRecord.Source_Org__c;
        return detail;
    }

    private static String classifyMetric(Security_Metric__c metric) {
        if (metric == null || metric.NumberValue__c == null) {
            return SecurityScannerFamilyEvidenceService.STATE_UNKNOWN;
        }
        if (metric.NumberValue__c > 0) {
            return SecurityScannerFamilyEvidenceService.STATE_OBSERVED;
        }
        if (metric.NumberValue__c == 0) {
            return SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED;
        }
        return SecurityScannerFamilyEvidenceService.STATE_OBSERVED;
    }

    private static Map<String, SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> mapCatalogueByFamilyKey(
        List<SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> catalogue
    ) {
        Map<String, SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> catalogueByFamilyKey = new Map<String, SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : catalogue
        ) {
            if (entry != null && !String.isBlank(entry.familyKey)) {
                catalogueByFamilyKey.put(entry.familyKey, entry);
            }
        }
        return catalogueByFamilyKey;
    }

    private static Map<String, String> mapFamilyByMetricKey(
        List<SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> catalogue
    ) {
        Map<String, String> familyByMetricKey = new Map<String, String>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : catalogue
        ) {
            for (String metricKey : safeList(entry.expectedMetricKeys)) {
                familyByMetricKey.put(metricKey, entry.familyKey);
            }
            for (String metricKey : safeList(entry.optionalMetricKeys)) {
                familyByMetricKey.put(metricKey, entry.familyKey);
            }
        }
        return familyByMetricKey;
    }

    private static Map<String, String> mapFamilyByDetailCoverageKey(
        List<SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> catalogue
    ) {
        Map<String, String> familyByCoverageKey = new Map<String, String>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : catalogue
        ) {
            for (String coverageKey : safeList(entry.detailCoverageKeys)) {
                familyByCoverageKey.put(coverageKey, entry.familyKey);
            }
        }
        return familyByCoverageKey;
    }

    private static Map<String, String> mapFamilyByFindingCoverageKey(
        List<SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> catalogue
    ) {
        Map<String, String> familyByCoverageKey = new Map<String, String>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : catalogue
        ) {
            for (String coverageKey : safeList(entry.findingCoverageKeys)) {
                familyByCoverageKey.put(coverageKey, entry.familyKey);
            }
        }
        return familyByCoverageKey;
    }

    private static Map<String, Id> loadExistingStatusRows(
        Id scanId,
        Set<String> statusDetailKeys
    ) {
        Map<String, Id> existingRowsByDetailKey = new Map<String, Id>();
        if (statusDetailKeys.isEmpty()) {
            return existingRowsByDetailKey;
        }

        for (Security_Scan_Detail__c detail : [
            SELECT Id, DetailKey__c
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scanId
                AND DetailKey__c IN :statusDetailKeys
            WITH USER_MODE
            ORDER BY DetailKey__c
            LIMIT :QUERY_LIMIT
        ]) {
            existingRowsByDetailKey.put(detail.DetailKey__c, detail.Id);
        }
        return existingRowsByDetailKey;
    }

    private static Set<String> buildStatusDetailKeys(
        Id scanId,
        List<SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> catalogue
    ) {
        Set<String> statusDetailKeys = new Set<String>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : catalogue
        ) {
            statusDetailKeys.add(buildStatusDetailKey(scanId, entry.familyKey));
        }
        return statusDetailKeys;
    }

    private static Set<String> normaliseFamilyKeys(
        List<String> rawFamilyKeys,
        Set<String> validFamilyKeys
    ) {
        Set<String> normalisedFamilyKeys = new Set<String>();
        if (rawFamilyKeys == null) {
            return normalisedFamilyKeys;
        }

        for (String rawFamilyKey : rawFamilyKeys) {
            if (String.isBlank(rawFamilyKey)) {
                continue;
            }
            String familyKey = rawFamilyKey.trim().toLowerCase();
            if (validFamilyKeys.contains(familyKey)) {
                normalisedFamilyKeys.add(familyKey);
            }
        }
        return normalisedFamilyKeys;
    }

    private static List<String> safeList(List<String> values) {
        return values == null ? new List<String>() : values;
    }

    private static Integer getCount(
        Map<String, Integer> countsByFamily,
        String familyKey
    ) {
        return countsByFamily.containsKey(familyKey)
            ? countsByFamily.get(familyKey)
            : 0;
    }

    private static void incrementCount(
        Map<String, Integer> countsByFamily,
        String familyKey
    ) {
        countsByFamily.put(familyKey, getCount(countsByFamily, familyKey) + 1);
    }

    private static void addCoverageReasonCode(
        Map<String, Set<String>> reasonCodesByFamily,
        String familyKey,
        String rawReasonCode
    ) {
        String reasonCode = normaliseSafeReasonCode(rawReasonCode);
        if (String.isBlank(familyKey) || String.isBlank(reasonCode)) {
            return;
        }
        if (!reasonCodesByFamily.containsKey(familyKey)) {
            reasonCodesByFamily.put(familyKey, new Set<String>());
        }
        reasonCodesByFamily.get(familyKey).add(reasonCode);
    }

    private static String getRequiredCoverageReasonCode(
        EvidenceInputs inputs,
        String familyKey
    ) {
        Set<String> reasonCodes = inputs != null &&
            inputs.requiredCoverageReasonCodesByFamily.containsKey(familyKey)
            ? inputs.requiredCoverageReasonCodesByFamily.get(familyKey)
            : new Set<String>();
        if (reasonCodes.size() != 1) {
            return REASON_COVERAGE_LIMITED;
        }
        List<String> orderedReasonCodes = new List<String>(reasonCodes);
        orderedReasonCodes.sort();
        return orderedReasonCodes[0];
    }

    @TestVisible
    private static String normaliseSafeReasonCode(String rawReasonCode) {
        if (String.isBlank(rawReasonCode)) {
            return null;
        }

        String reasonCode = rawReasonCode.trim()
            .toLowerCase()
            .replace(' ', '_');
        if (
            reasonCode.length() > 80 ||
            reasonCode.replaceAll('[^a-z0-9_.-]', '') != reasonCode
        ) {
            return null;
        }
        for (String unsafeFragment : UNSAFE_REASON_FRAGMENTS) {
            if (reasonCode.contains(unsafeFragment)) {
                return null;
            }
        }
        return SAFE_REASON_CODES.contains(reasonCode) ? reasonCode : null;
    }

    private static String buildStatusMetricKey(String familyKey) {
        return STATUS_METRIC_PREFIX + familyKey + STATUS_METRIC_SUFFIX;
    }

    private static String buildStatusDetailKey(Id scanId, String familyKey) {
        return DETAIL_KEY_PREFIX + String.valueOf(scanId) + ':' + familyKey;
    }

    private static String buildEvidenceSummary(
        String familyKey,
        String state,
        String reasonCode
    ) {
        String summary = 'Family ' + familyKey + ' recorded state ' + state;
        if (!String.isBlank(reasonCode)) {
            summary += ' with reason ' + reasonCode;
        }
        return summary + '.';
    }
}
