public inherited sharing class SecurityScannerFamilyEvidenceService {
    public static final String STATE_OBSERVED = 'observed';
    public static final String STATE_ZERO_OBSERVED = 'zero_observed';
    public static final String STATE_NOT_RETURNED = 'not_returned';
    public static final String STATE_UNSUPPORTED = 'unsupported';
    public static final String STATE_SKIPPED = 'skipped';
    public static final String STATE_SCANNER_ERROR = 'scanner_error';
    public static final String STATE_UNAVAILABLE = 'unavailable';
    public static final String STATE_UNKNOWN = 'unknown';
    public static final String REASON_FAMILY_EVIDENCE_READ_FAILED = 'family_evidence_read_failed';
    public static final String REASON_RETENTION_DEPTH_REACHED_BY_DESIGN = 'retention_depth_reached_by_design';

    @TestVisible
    private static final String FAMILY_STATUS_DETAIL_TYPE = 'Scanner Family Evidence Status';
    @TestVisible
    private static final String FAMILY_STATUS_METRIC_PREFIX = 'scanner_family.';
    @TestVisible
    private static final String FAMILY_STATUS_METRIC_SUFFIX = '.status';

    private static final String CAVEAT_UNKNOWN = 'state_unknown';
    private static final String CAVEAT_STRUCTURED_STATUS = 'scanner_family_status';
    private static final String CAVEAT_COVERAGE_LIMITED = 'coverage_limited';
    private static final String CAVEAT_OPTIONAL_ABSENT = 'optional_metric_absent';
    private static final String REASON_SOURCE_VISIBILITY_LIMITED = 'source_visibility_limited';

    private static final Integer QUERY_LIMIT = 50000;

    private static final Map<String, String> FAMILY_LABELS_BY_KEY = new Map<String, String>{
        'connected_apps' => 'Connected Apps',
        'oauth_tokens' => 'OAuth Tokens',
        'user_security' => 'User Security',
        'auth_sessions' => 'Auth Sessions',
        'login_history' => 'Login History',
        'identity_policy_drift' => 'Identity Policy Drift',
        'login_access' => 'Login Access',
        'health_check' => 'Health Check',
        'certificates' => 'Certificates',
        'named_credentials' => 'Named Credentials',
        'site_exposure' => 'Sites and Experience',
        'api_access' => 'API Access',
        'external_endpoints' => 'External Endpoints',
        'setup_audit' => 'Setup Audit Trail',
        'data_exfiltration' => 'Data Exposure Permissions',
        'permission_risk' => 'Permission Risk',
        'package_licences' => 'Package Licence Capacity',
        'permission_set_licences' => 'Permission Set Licences',
        'salesforce_user_licences' => 'Salesforce User Licences',
        'delegated_admin' => 'Delegated Admin'
    };

    private static final List<String> STATE_PRECEDENCE = new List<String>{
        STATE_SCANNER_ERROR,
        STATE_UNAVAILABLE,
        STATE_UNSUPPORTED,
        STATE_SKIPPED,
        STATE_NOT_RETURNED,
        STATE_OBSERVED,
        STATE_ZERO_OBSERVED,
        STATE_UNKNOWN
    };

    private static final Set<String> SAFE_EVIDENCE_STATES = new Set<String>(
        STATE_PRECEDENCE
    );

    private static final Set<String> SAFE_REASON_CODES = new Set<String>{
        'metrics_observed',
        'zero_metrics_observed',
        'no_family_output',
        'selected_scan_omitted',
        'family_execution_failed',
        'source_query_failed',
        'source_query_unavailable',
        'source_not_exposed',
        'source_unavailable',
        'capacity_truncated',
        REASON_RETENTION_DEPTH_REACHED_BY_DESIGN,
        REASON_SOURCE_VISIBILITY_LIMITED,
        'permission_fields_not_discoverable',
        'permission_set_group_component_unavailable',
        'permission_set_group_component_query_unavailable',
        'permission_set_group_component_unresolved',
        'permission_set_group_name_unavailable',
        'permission_set_assignment_query_unavailable',
        'permission_set_group_assignment_query_unavailable',
        'permission_set_group_assignment_link_unavailable',
        'api_not_supported',
        'dependency_unavailable',
        CAVEAT_COVERAGE_LIMITED,
        'unsupported_org_feature',
        'unknown_state',
        REASON_FAMILY_EVIDENCE_READ_FAILED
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

    @TestVisible
    private static Boolean forceStatusLayerReadFailureForTest = false;
    @TestVisible
    private static Boolean forceMetricLayerReadFailureForTest = false;
    @TestVisible
    private static Boolean forceCoverageLayerReadFailureForTest = false;

    private class EvidenceReadLayerException extends Exception {
    }

    public class FamilyCatalogueEntry {
        @AuraEnabled
        public String familyKey;
        @AuraEnabled
        public String scannerKey;
        @AuraEnabled
        public List<String> expectedMetricKeys;
        @AuraEnabled
        public List<String> optionalMetricKeys;
        @AuraEnabled
        public List<String> detailCoverageKeys;
        @AuraEnabled
        public List<String> findingCoverageKeys;
    }

    public class FamilyEvidenceStatus {
        @AuraEnabled
        public Id scanId;
        @AuraEnabled
        public String familyKey;
        @AuraEnabled
        public String scannerKey;
        @AuraEnabled
        public Boolean expectedForScan;
        @AuraEnabled
        public Boolean attemptedForScan;
        @AuraEnabled
        public String evidenceState;
        @AuraEnabled
        public String evidenceStateLabel;
        @AuraEnabled
        public String evidenceCaveatCode;
        @AuraEnabled
        public List<String> expectedMetricKeys;
        @AuraEnabled
        public List<String> returnedMetricKeys;
        @AuraEnabled
        public List<String> missingMetricKeys;
        @AuraEnabled
        public List<String> optionalMetricKeys;
        @AuraEnabled
        public List<String> detailCoverageKeys;
        @AuraEnabled
        public List<String> findingCoverageKeys;
        @AuraEnabled
        public List<String> coverageKeys;
        @AuraEnabled
        public Integer observedMetricCount;
        @AuraEnabled
        public Integer zeroObservedMetricCount;
        @AuraEnabled
        public Integer scannerErrorCount;
        @AuraEnabled
        public String safeReasonCode;
        @AuraEnabled
        public Datetime evaluatedAt;
        @AuraEnabled
        public List<MetricEvidenceStatus> metricStatuses;
    }

    public class MetricEvidenceStatus {
        @AuraEnabled
        public Id scanId;
        @AuraEnabled
        public String familyKey;
        @AuraEnabled
        public String metricKey;
        @AuraEnabled
        public Boolean expectedForScan;
        @AuraEnabled
        public Boolean optionalForScan;
        @AuraEnabled
        public String evidenceState;
        @AuraEnabled
        public String evidenceStateLabel;
        @AuraEnabled
        public String evidenceCaveatCode;
        @AuraEnabled
        public String safeReasonCode;
    }

    public class FamilyEvidenceSummary {
        @AuraEnabled
        public Integer totalFamilyCount;
        @AuraEnabled
        public Integer usableFamilyCount;
        @AuraEnabled
        public Integer caveatFamilyCount;
        @AuraEnabled
        public Integer attentionFamilyCount;
        @AuraEnabled
        public String evidenceHealthLabel;
        @AuraEnabled
        public String familySummaryLabel;
    }

    private class EvidenceInputs {
        Map<Id, Map<String, Security_Metric__c>> metricsByScanAndKey = new Map<Id, Map<String, Security_Metric__c>>();
        Map<Id, Map<String, List<Security_Scan_Detail__c>>> statusDetailsByScanAndFamily = new Map<Id, Map<String, List<Security_Scan_Detail__c>>>();
        Map<Id, Map<String, Set<String>>> detailCoverageByScanAndFamily = new Map<Id, Map<String, Set<String>>>();
        Map<Id, Map<String, Set<String>>> findingCoverageByScanAndFamily = new Map<Id, Map<String, Set<String>>>();
        Boolean statusLayerAvailable = true;
        Boolean metricLayerAvailable = true;
        Boolean coverageLayerAvailable = true;
    }

    private class StructuredStateResult {
        String evidenceState;
        String evidenceCaveatCode;
        String safeReasonCode;
        Integer scannerErrorCount = 0;
        Boolean hasStructuredStatus = false;
        Boolean hasCoverageStatus = false;
    }

    public static List<FamilyCatalogueEntry> getFamilyCatalogue() {
        return cloneCatalogue(buildCatalogue());
    }

    public static List<String> getSafeEvidenceStates() {
        return new List<String>(STATE_PRECEDENCE);
    }

    public static Set<String> getSafeReasonCodes() {
        return new Set<String>(SAFE_REASON_CODES);
    }

    public static String getFamilyLabel(String familyKey) {
        return FAMILY_LABELS_BY_KEY.get(familyKey);
    }

    public static FamilyEvidenceSummary summariseFamilyStatuses(
        List<FamilyEvidenceStatus> statuses,
        String scanStatus
    ) {
        FamilyEvidenceSummary summary = new FamilyEvidenceSummary();
        summary.totalFamilyCount = 0;
        summary.usableFamilyCount = 0;
        summary.caveatFamilyCount = 0;
        summary.attentionFamilyCount = 0;
        Set<String> currentFamilyKeys = new Set<String>();
        for (FamilyCatalogueEntry entry : getFamilyCatalogue()) {
            if (entry != null && !String.isBlank(entry.familyKey)) {
                currentFamilyKeys.add(entry.familyKey);
            }
        }

        for (
            FamilyEvidenceStatus status : statuses == null
                ? new List<FamilyEvidenceStatus>()
                : statuses
        ) {
            if (
                status == null || !currentFamilyKeys.contains(status.familyKey)
            ) {
                continue;
            }
            summary.totalFamilyCount++;
            Integer presentationPriority = status.familyKey ==
                'delegated_admin' &&
                status.evidenceState != STATE_SCANNER_ERROR
                ? 2
                : getPresentationPriority(status.evidenceState);
            if (presentationPriority == 0) {
                summary.attentionFamilyCount++;
            } else if (presentationPriority == 1) {
                summary.caveatFamilyCount++;
            } else {
                summary.usableFamilyCount++;
            }
        }

        if ('failed'.equalsIgnoreCase(scanStatus)) {
            summary.evidenceHealthLabel = 'Scan error';
        } else if (summary.attentionFamilyCount > 0) {
            summary.evidenceHealthLabel = 'Limited evidence';
        } else if (summary.caveatFamilyCount > 0) {
            summary.evidenceHealthLabel = 'Usable with caveats';
        } else if (summary.totalFamilyCount > 0) {
            summary.evidenceHealthLabel = 'Evidence returned';
        } else {
            summary.evidenceHealthLabel = 'Not emitted';
        }

        summary.familySummaryLabel =
            String.valueOf(summary.usableFamilyCount) +
            ' usable · ' +
            String.valueOf(summary.caveatFamilyCount) +
            (summary.caveatFamilyCount == 1 ? ' caveat · ' : ' caveats · ') +
            String.valueOf(summary.attentionFamilyCount) +
            ' needing attention';
        return summary;
    }

    public static Integer getPresentationPriority(String evidenceState) {
        if (
            String.isBlank(evidenceState) ||
            evidenceState == STATE_SCANNER_ERROR ||
            evidenceState == STATE_UNAVAILABLE ||
            evidenceState == STATE_NOT_RETURNED ||
            evidenceState == STATE_UNKNOWN
        ) {
            return 0;
        }
        if (
            evidenceState == STATE_UNSUPPORTED ||
            evidenceState == STATE_SKIPPED
        ) {
            return 1;
        }
        return 2;
    }

    public static List<FamilyEvidenceStatus> getFamilyStatuses(Id scanId) {
        if (scanId == null) {
            return new List<FamilyEvidenceStatus>();
        }

        return getFamilyStatuses(new Set<Id>{ scanId });
    }

    public static List<FamilyEvidenceStatus> getFamilyStatuses(
        Set<Id> scanIds
    ) {
        List<Id> orderedScanIds = normaliseScanIds(scanIds);
        if (orderedScanIds.isEmpty()) {
            return new List<FamilyEvidenceStatus>();
        }

        List<FamilyCatalogueEntry> catalogue = buildCatalogue();
        Datetime evaluatedAt = System.now();

        EvidenceInputs inputs = loadEvidenceInputs(orderedScanIds, catalogue);
        List<FamilyEvidenceStatus> statuses = deriveFamilyStatuses(
            orderedScanIds,
            catalogue,
            inputs,
            evaluatedAt
        );
        return statuses;
    }

    public static List<MetricEvidenceStatus> getMetricStatuses(Id scanId) {
        if (scanId == null) {
            return new List<MetricEvidenceStatus>();
        }

        return getMetricStatuses(new Set<Id>{ scanId });
    }

    public static List<MetricEvidenceStatus> getMetricStatuses(
        Set<Id> scanIds
    ) {
        List<MetricEvidenceStatus> metricStatuses = new List<MetricEvidenceStatus>();
        for (FamilyEvidenceStatus familyStatus : getFamilyStatuses(scanIds)) {
            metricStatuses.addAll(familyStatus.metricStatuses);
        }
        return metricStatuses;
    }

    private static List<FamilyEvidenceStatus> deriveFamilyStatuses(
        List<Id> orderedScanIds,
        List<FamilyCatalogueEntry> catalogue,
        EvidenceInputs inputs,
        Datetime evaluatedAt
    ) {
        List<FamilyEvidenceStatus> statuses = new List<FamilyEvidenceStatus>();

        for (Id scanId : orderedScanIds) {
            for (FamilyCatalogueEntry entry : catalogue) {
                statuses.add(
                    deriveFamilyStatus(scanId, entry, inputs, evaluatedAt)
                );
            }
        }

        return statuses;
    }

    private static FamilyEvidenceStatus deriveFamilyStatus(
        Id scanId,
        FamilyCatalogueEntry entry,
        EvidenceInputs inputs,
        Datetime evaluatedAt
    ) {
        FamilyEvidenceStatus status = initialiseFamilyStatus(
            scanId,
            entry,
            evaluatedAt
        );

        if (inputs.statusLayerAvailable != true) {
            return markFamilyEvidenceReadFailed(status, entry);
        }

        Map<String, Security_Metric__c> metricsByKey = getScanMetrics(
            inputs,
            scanId
        );
        Map<String, List<Security_Scan_Detail__c>> statusDetailsByFamily = getScanStatusDetails(
            inputs,
            scanId
        );
        Map<String, Set<String>> detailCoverageByFamily = getScanCoverage(
            inputs.detailCoverageByScanAndFamily,
            scanId
        );
        Map<String, Set<String>> findingCoverageByFamily = getScanCoverage(
            inputs.findingCoverageByScanAndFamily,
            scanId
        );

        List<Security_Scan_Detail__c> statusDetails = statusDetailsByFamily.get(
            entry.familyKey
        );
        Set<String> detailCoverageKeys = detailCoverageByFamily.get(
            entry.familyKey
        );
        Set<String> findingCoverageKeys = findingCoverageByFamily.get(
            entry.familyKey
        );
        Boolean hasCoverage =
            !isEmpty(detailCoverageKeys) || !isEmpty(findingCoverageKeys);
        status.coverageKeys = mergeCoverageKeys(
            detailCoverageKeys,
            findingCoverageKeys
        );

        StructuredStateResult structured = resolveStructuredState(
            statusDetails,
            inputs.coverageLayerAvailable == true &&
                inputs.metricLayerAvailable == true &&
                hasCoverage
        );
        if (
            entry.familyKey == 'delegated_admin' &&
            structured.safeReasonCode == REASON_SOURCE_VISIBILITY_LIMITED
        ) {
            structured.evidenceState = STATE_SKIPPED;
        }

        if (inputs.metricLayerAvailable != true) {
            return deriveWithoutMetricLayer(status, entry, structured);
        }

        Boolean familyHasReturnedMetric = hasReturnedMetric(
            entry,
            metricsByKey
        );
        Boolean skippedDelegatedAdmin =
            entry.familyKey == 'delegated_admin' &&
            structured.evidenceState == STATE_SKIPPED;
        Set<String> optionalMetricKeys = new Set<String>(
            entry.optionalMetricKeys
        );

        for (String metricKey : buildMetricKeyOrder(entry)) {
            Security_Metric__c metric = metricsByKey.get(metricKey);
            Boolean isOptional = optionalMetricKeys.contains(metricKey);
            MetricEvidenceStatus metricStatus = initialiseMetricStatus(
                scanId,
                entry.familyKey,
                metricKey,
                isOptional
            );

            if (metric != null) {
                status.returnedMetricKeys.add(metricKey);
                String rowState = classifyMetricRow(metric);
                metricStatus.evidenceState = applyHigherPriorityFamilyState(
                    rowState,
                    structured.evidenceState
                );
                if (rowState == STATE_OBSERVED) {
                    status.observedMetricCount++;
                } else if (rowState == STATE_ZERO_OBSERVED) {
                    status.zeroObservedMetricCount++;
                }
            } else {
                metricStatus.evidenceState = resolveMissingMetricState(
                    structured.evidenceState
                );
                if (
                    !isOptional &&
                    (familyHasReturnedMetric ||
                    (structured.hasStructuredStatus &&
                    !skippedDelegatedAdmin) ||
                    hasCoverage)
                ) {
                    status.missingMetricKeys.add(metricKey);
                }
            }

            metricStatus.expectedForScan =
                familyHasReturnedMetric ||
                (structured.hasStructuredStatus && !skippedDelegatedAdmin) ||
                hasCoverage;
            metricStatus.evidenceStateLabel = labelForState(
                metricStatus.evidenceState
            );
            metricStatus.evidenceCaveatCode = caveatForMetricState(
                metricStatus.evidenceState,
                isOptional,
                metric == null,
                structured
            );
            metricStatus.safeReasonCode = structured.safeReasonCode;
            status.metricStatuses.add(metricStatus);
        }

        if (structured.evidenceState != null) {
            status.evidenceState = structured.evidenceState;
            status.evidenceCaveatCode = structured.evidenceCaveatCode;
            status.safeReasonCode = structured.safeReasonCode;
        } else if (status.observedMetricCount > 0) {
            status.evidenceState = STATE_OBSERVED;
        } else if (status.zeroObservedMetricCount > 0) {
            status.evidenceState = STATE_ZERO_OBSERVED;
        } else {
            status.evidenceState = entry.familyKey == 'delegated_admin'
                ? STATE_SKIPPED
                : STATE_UNKNOWN;
            status.evidenceCaveatCode = entry.familyKey == 'delegated_admin'
                ? null
                : CAVEAT_UNKNOWN;
        }

        Boolean hasKnownContext =
            familyHasReturnedMetric ||
            structured.hasStructuredStatus ||
            structured.hasCoverageStatus;
        status.expectedForScan =
            hasKnownContext && status.evidenceState != STATE_SKIPPED;
        status.attemptedForScan =
            hasKnownContext && status.evidenceState != STATE_SKIPPED;
        status.evidenceStateLabel = labelForState(status.evidenceState);
        status.scannerErrorCount = structured.scannerErrorCount;

        if (
            inputs.coverageLayerAvailable != true &&
            structured.hasStructuredStatus != true &&
            status.observedMetricCount == 0 &&
            status.zeroObservedMetricCount == 0
        ) {
            return markFamilyEvidenceReadFailed(status, entry);
        }

        return status;
    }

    private static FamilyEvidenceStatus deriveWithoutMetricLayer(
        FamilyEvidenceStatus status,
        FamilyCatalogueEntry entry,
        StructuredStateResult structured
    ) {
        for (String metricKey : buildMetricKeyOrder(entry)) {
            MetricEvidenceStatus metricStatus = initialiseMetricStatus(
                status.scanId,
                entry.familyKey,
                metricKey,
                entry.optionalMetricKeys.contains(metricKey)
            );
            metricStatus.evidenceState = resolveMissingMetricState(
                structured.evidenceState
            );
            metricStatus.evidenceStateLabel = labelForState(
                metricStatus.evidenceState
            );
            metricStatus.evidenceCaveatCode = caveatForMetricState(
                metricStatus.evidenceState,
                metricStatus.optionalForScan,
                true,
                structured
            );
            metricStatus.safeReasonCode = structured.safeReasonCode;
            metricStatus.expectedForScan = structured.hasStructuredStatus;
            status.metricStatuses.add(metricStatus);
        }

        if (
            structured.hasStructuredStatus != true ||
            structured.evidenceState == null
        ) {
            return markFamilyEvidenceReadFailed(status, entry);
        }

        status.evidenceState = structured.evidenceState;
        status.evidenceStateLabel = labelForState(status.evidenceState);
        status.evidenceCaveatCode = structured.evidenceCaveatCode;
        status.safeReasonCode = structured.safeReasonCode;
        status.scannerErrorCount = structured.scannerErrorCount;
        status.expectedForScan = status.evidenceState != STATE_SKIPPED;
        status.attemptedForScan = status.evidenceState != STATE_SKIPPED;
        return status;
    }

    private static FamilyEvidenceStatus markFamilyEvidenceReadFailed(
        FamilyEvidenceStatus status,
        FamilyCatalogueEntry entry
    ) {
        status.evidenceState = STATE_UNKNOWN;
        status.evidenceStateLabel = labelForState(STATE_UNKNOWN);
        status.evidenceCaveatCode = CAVEAT_UNKNOWN;
        status.safeReasonCode = REASON_FAMILY_EVIDENCE_READ_FAILED;
        status.expectedForScan = true;
        status.attemptedForScan = true;
        status.returnedMetricKeys.clear();
        status.missingMetricKeys.clear();
        status.observedMetricCount = 0;
        status.zeroObservedMetricCount = 0;
        status.scannerErrorCount = 0;

        if (status.metricStatuses.isEmpty()) {
            for (String metricKey : buildMetricKeyOrder(entry)) {
                status.metricStatuses.add(
                    initialiseMetricStatus(
                        status.scanId,
                        entry.familyKey,
                        metricKey,
                        entry.optionalMetricKeys.contains(metricKey)
                    )
                );
            }
        }
        for (MetricEvidenceStatus metricStatus : status.metricStatuses) {
            metricStatus.expectedForScan = true;
            metricStatus.evidenceState = STATE_UNKNOWN;
            metricStatus.evidenceStateLabel = labelForState(STATE_UNKNOWN);
            metricStatus.evidenceCaveatCode = CAVEAT_UNKNOWN;
            metricStatus.safeReasonCode = REASON_FAMILY_EVIDENCE_READ_FAILED;
        }
        return status;
    }

    private static StructuredStateResult resolveStructuredState(
        List<Security_Scan_Detail__c> statusDetails,
        Boolean hasCoverage
    ) {
        StructuredStateResult result = new StructuredStateResult();

        if (statusDetails != null) {
            for (Security_Scan_Detail__c detail : statusDetails) {
                String detailState = normaliseEvidenceState(detail.Status__c);
                if (detailState == null) {
                    continue;
                }

                result.hasStructuredStatus = true;
                if (detailState == STATE_SCANNER_ERROR) {
                    result.scannerErrorCount += normaliseScannerErrorCount(
                        detail
                    );
                }

                if (isHigherPriority(detailState, result.evidenceState)) {
                    result.evidenceState = detailState;
                    result.evidenceCaveatCode = CAVEAT_STRUCTURED_STATUS;
                    result.safeReasonCode = normaliseSafeReasonCode(
                        detail.ApiType__c
                    );
                }
            }
        }

        if (result.evidenceState == null && hasCoverage) {
            result.evidenceState = STATE_UNAVAILABLE;
            result.evidenceCaveatCode = CAVEAT_COVERAGE_LIMITED;
            result.safeReasonCode = CAVEAT_COVERAGE_LIMITED;
            result.hasCoverageStatus = true;
        } else if (hasCoverage) {
            result.hasCoverageStatus = true;
        }

        return result;
    }

    private static EvidenceInputs loadEvidenceInputs(
        List<Id> scanIds,
        List<FamilyCatalogueEntry> catalogue
    ) {
        EvidenceInputs inputs = new EvidenceInputs();
        Set<String> metricKeys = collectMetricKeys(catalogue);
        Set<String> statusMetricKeys = collectStatusMetricKeys(catalogue);
        Map<String, String> familyByStatusMetricKey = mapFamilyByStatusMetricKey(
            catalogue
        );
        Map<String, String> familyByDetailCoverageKey = mapFamilyByDetailCoverageKey(
            catalogue
        );
        Map<String, String> familyByFindingCoverageKey = mapFamilyByFindingCoverageKey(
            catalogue
        );
        Set<String> detailCoverageKeys = familyByDetailCoverageKey.keySet();
        Set<String> findingCoverageKeys = familyByFindingCoverageKey.keySet();

        try {
            loadStatusLayer(
                inputs,
                scanIds,
                statusMetricKeys,
                familyByStatusMetricKey
            );
        } catch (Exception ignoredException) {
            inputs.statusLayerAvailable = false;
            inputs.statusDetailsByScanAndFamily.clear();
        }

        try {
            loadMetricLayer(inputs, scanIds, metricKeys);
        } catch (Exception ignoredException) {
            inputs.metricLayerAvailable = false;
            inputs.metricsByScanAndKey.clear();
        }

        try {
            loadCoverageLayer(
                inputs,
                scanIds,
                detailCoverageKeys,
                findingCoverageKeys,
                familyByDetailCoverageKey,
                familyByFindingCoverageKey
            );
        } catch (Exception ignoredException) {
            inputs.coverageLayerAvailable = false;
            inputs.detailCoverageByScanAndFamily.clear();
            inputs.findingCoverageByScanAndFamily.clear();
        }

        return inputs;
    }

    private static void loadMetricLayer(
        EvidenceInputs inputs,
        List<Id> scanIds,
        Set<String> metricKeys
    ) {
        if (
            Test.isRunningTest() && forceMetricLayerReadFailureForTest == true
        ) {
            throw new EvidenceReadLayerException();
        }

        for (Security_Metric__c metric : [
            SELECT SecurityScan__c, MetricKey__c, NumberValue__c
            FROM Security_Metric__c
            WHERE SecurityScan__c IN :scanIds AND MetricKey__c IN :metricKeys
            WITH USER_MODE
            ORDER BY SecurityScan__c, MetricKey__c
            LIMIT :QUERY_LIMIT
        ]) {
            if (
                metric.SecurityScan__c == null ||
                String.isBlank(metric.MetricKey__c)
            ) {
                continue;
            }
            getOrCreateMetricMap(inputs, metric.SecurityScan__c)
                .put(metric.MetricKey__c, metric);
        }
    }

    private static void loadStatusLayer(
        EvidenceInputs inputs,
        List<Id> scanIds,
        Set<String> statusMetricKeys,
        Map<String, String> familyByStatusMetricKey
    ) {
        if (
            Test.isRunningTest() && forceStatusLayerReadFailureForTest == true
        ) {
            throw new EvidenceReadLayerException();
        }

        for (Security_Scan_Detail__c detail : [
            SELECT
                SecurityScan__c,
                DetailType__c,
                MetricKey__c,
                Status__c,
                ApiType__c,
                Count__c
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c IN :scanIds
                AND DetailType__c = :FAMILY_STATUS_DETAIL_TYPE
                AND MetricKey__c IN :statusMetricKeys
            WITH USER_MODE
            ORDER BY SecurityScan__c, MetricKey__c
            LIMIT :QUERY_LIMIT
        ]) {
            if (
                detail.SecurityScan__c == null ||
                String.isBlank(detail.MetricKey__c)
            ) {
                continue;
            }

            String statusFamily = familyByStatusMetricKey.get(
                detail.MetricKey__c
            );
            if (
                detail.DetailType__c == FAMILY_STATUS_DETAIL_TYPE &&
                statusFamily != null
            ) {
                addStatusDetail(
                    inputs,
                    detail.SecurityScan__c,
                    statusFamily,
                    detail
                );
            }
        }
    }

    private static void loadCoverageLayer(
        EvidenceInputs inputs,
        List<Id> scanIds,
        Set<String> detailCoverageKeys,
        Set<String> findingCoverageKeys,
        Map<String, String> familyByDetailCoverageKey,
        Map<String, String> familyByFindingCoverageKey
    ) {
        for (Security_Scan_Detail__c detail : [
            SELECT SecurityScan__c, MetricKey__c
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c IN :scanIds
                AND MetricKey__c IN :detailCoverageKeys
            WITH USER_MODE
            ORDER BY SecurityScan__c, MetricKey__c
            LIMIT :QUERY_LIMIT
        ]) {
            if (
                detail.SecurityScan__c == null ||
                String.isBlank(detail.MetricKey__c)
            ) {
                continue;
            }

            String coverageFamily = familyByDetailCoverageKey.get(
                detail.MetricKey__c
            );
            if (coverageFamily != null) {
                addCoverageKey(
                    inputs.detailCoverageByScanAndFamily,
                    detail.SecurityScan__c,
                    coverageFamily,
                    detail.MetricKey__c
                );
            }
        }

        if (
            Test.isRunningTest() && forceCoverageLayerReadFailureForTest == true
        ) {
            throw new EvidenceReadLayerException();
        }

        if (findingCoverageKeys.isEmpty()) {
            return;
        }
        List<String> findingKeyConditions = new List<String>();
        for (String coverageKey : findingCoverageKeys) {
            findingKeyConditions.add(
                'FindingKey__c LIKE \'' +
                    String.escapeSingleQuotes(coverageKey) +
                    ':%\''
            );
        }
        String findingCoverageQuery =
            'SELECT SecurityScan__c, FindingKey__c ' +
            'FROM Security_Finding__c ' +
            'WHERE SecurityScan__c IN :scanIds ' +
            'AND (FindingKey__c IN :findingCoverageKeys OR (' +
            String.join(findingKeyConditions, ' OR ') +
            ')) ' +
            'ORDER BY SecurityScan__c, FindingKey__c ' +
            'LIMIT :QUERY_LIMIT';
        Map<String, Object> findingCoverageBinds = new Map<String, Object>{
            'scanIds' => scanIds,
            'findingCoverageKeys' => findingCoverageKeys,
            'QUERY_LIMIT' => QUERY_LIMIT
        };
        for (
            Security_Finding__c finding : (List<Security_Finding__c>) Database.queryWithBinds(
                findingCoverageQuery,
                findingCoverageBinds,
                AccessLevel.USER_MODE
            )
        ) {
            if (
                finding.SecurityScan__c == null ||
                String.isBlank(finding.FindingKey__c)
            ) {
                continue;
            }
            String family = familyByFindingCoverageKey.get(
                finding.FindingKey__c
            );
            if (family == null) {
                Integer ruleSeparator = finding.FindingKey__c.lastIndexOf(':');
                if (ruleSeparator > 0) {
                    family = familyByFindingCoverageKey.get(
                        finding.FindingKey__c.substring(0, ruleSeparator)
                    );
                }
            }
            if (family != null) {
                addCoverageKey(
                    inputs.findingCoverageByScanAndFamily,
                    finding.SecurityScan__c,
                    family,
                    finding.FindingKey__c
                );
            }
        }
    }

    private static FamilyEvidenceStatus initialiseFamilyStatus(
        Id scanId,
        FamilyCatalogueEntry entry,
        Datetime evaluatedAt
    ) {
        FamilyEvidenceStatus status = new FamilyEvidenceStatus();
        status.scanId = scanId;
        status.familyKey = entry.familyKey;
        status.scannerKey = entry.scannerKey;
        status.expectedForScan = false;
        status.attemptedForScan = false;
        status.evidenceState = STATE_UNKNOWN;
        status.evidenceStateLabel = labelForState(STATE_UNKNOWN);
        status.evidenceCaveatCode = CAVEAT_UNKNOWN;
        status.expectedMetricKeys = cloneList(entry.expectedMetricKeys);
        status.returnedMetricKeys = new List<String>();
        status.missingMetricKeys = new List<String>();
        status.optionalMetricKeys = cloneList(entry.optionalMetricKeys);
        status.detailCoverageKeys = cloneList(entry.detailCoverageKeys);
        status.findingCoverageKeys = cloneList(entry.findingCoverageKeys);
        status.coverageKeys = new List<String>();
        status.observedMetricCount = 0;
        status.zeroObservedMetricCount = 0;
        status.scannerErrorCount = 0;
        status.evaluatedAt = evaluatedAt;
        status.metricStatuses = new List<MetricEvidenceStatus>();
        return status;
    }

    private static MetricEvidenceStatus initialiseMetricStatus(
        Id scanId,
        String familyKey,
        String metricKey,
        Boolean optionalForScan
    ) {
        MetricEvidenceStatus status = new MetricEvidenceStatus();
        status.scanId = scanId;
        status.familyKey = familyKey;
        status.metricKey = metricKey;
        status.expectedForScan = false;
        status.optionalForScan = optionalForScan;
        status.evidenceState = STATE_UNKNOWN;
        status.evidenceStateLabel = labelForState(STATE_UNKNOWN);
        status.evidenceCaveatCode = CAVEAT_UNKNOWN;
        return status;
    }

    private static String classifyMetricRow(Security_Metric__c metric) {
        if (metric == null || metric.NumberValue__c == null) {
            return STATE_UNKNOWN;
        }
        if (metric.NumberValue__c > 0) {
            return STATE_OBSERVED;
        }
        if (metric.NumberValue__c == 0) {
            return STATE_ZERO_OBSERVED;
        }
        return STATE_OBSERVED;
    }

    private static Boolean hasReturnedMetric(
        FamilyCatalogueEntry entry,
        Map<String, Security_Metric__c> metricsByKey
    ) {
        for (String metricKey : buildMetricKeyOrder(entry)) {
            if (metricsByKey.containsKey(metricKey)) {
                return true;
            }
        }
        return false;
    }

    private static String applyHigherPriorityFamilyState(
        String rowState,
        String familyState
    ) {
        if (
            familyState != null &&
            getStateRank(familyState) < getStateRank(STATE_OBSERVED)
        ) {
            return familyState;
        }
        return rowState == null ? STATE_UNKNOWN : rowState;
    }

    private static String resolveMissingMetricState(String familyState) {
        if (
            familyState != null &&
            getStateRank(familyState) < getStateRank(STATE_OBSERVED)
        ) {
            return familyState;
        }
        return STATE_UNKNOWN;
    }

    private static String caveatForMetricState(
        String state,
        Boolean isOptional,
        Boolean metricMissing,
        StructuredStateResult structured
    ) {
        if (
            structured.evidenceState == state &&
            structured.evidenceCaveatCode != null
        ) {
            return structured.evidenceCaveatCode;
        }
        if (metricMissing && isOptional) {
            return CAVEAT_OPTIONAL_ABSENT;
        }
        if (state == STATE_UNKNOWN) {
            return CAVEAT_UNKNOWN;
        }
        return null;
    }

    private static String normaliseEvidenceState(String rawState) {
        if (String.isBlank(rawState)) {
            return null;
        }
        String state = rawState.trim()
            .toLowerCase()
            .replace('-', '_')
            .replace(' ', '_');
        return SAFE_EVIDENCE_STATES.contains(state) ? state : null;
    }

    @TestVisible
    private static String normaliseSafeReasonCode(String rawReason) {
        if (String.isBlank(rawReason)) {
            return null;
        }

        String reason = rawReason.trim().toLowerCase().replace(' ', '_');
        if (
            reason.length() > 80 ||
            reason.replaceAll('[^a-z0-9_.-]', '') != reason
        ) {
            return null;
        }

        for (String unsafeFragment : UNSAFE_REASON_FRAGMENTS) {
            if (reason.contains(unsafeFragment)) {
                return null;
            }
        }

        return SAFE_REASON_CODES.contains(reason) ? reason : null;
    }

    private static Integer normaliseScannerErrorCount(
        Security_Scan_Detail__c detail
    ) {
        if (detail == null || detail.Count__c == null || detail.Count__c <= 0) {
            return 1;
        }
        return detail.Count__c.intValue();
    }

    private static Boolean isHigherPriority(String candidate, String current) {
        return current == null ||
            getStateRank(candidate) < getStateRank(current);
    }

    private static Integer getStateRank(String state) {
        Integer index = STATE_PRECEDENCE.indexOf(state);
        return index == -1 ? STATE_PRECEDENCE.indexOf(STATE_UNKNOWN) : index;
    }

    private static String labelForState(String state) {
        if (state == STATE_OBSERVED) {
            return 'Observed';
        }
        if (state == STATE_ZERO_OBSERVED) {
            return 'Zero Observed';
        }
        if (state == STATE_NOT_RETURNED) {
            return 'Not Returned';
        }
        if (state == STATE_UNSUPPORTED) {
            return 'Unsupported';
        }
        if (state == STATE_SKIPPED) {
            return 'Skipped';
        }
        if (state == STATE_SCANNER_ERROR) {
            return 'Scanner Error';
        }
        if (state == STATE_UNAVAILABLE) {
            return 'Unavailable';
        }
        return 'Unknown';
    }

    private static List<Id> normaliseScanIds(Set<Id> scanIds) {
        List<String> orderedIdsAsStrings = new List<String>();
        if (scanIds == null) {
            return new List<Id>();
        }

        for (Id scanId : scanIds) {
            if (scanId != null) {
                orderedIdsAsStrings.add(String.valueOf(scanId));
            }
        }
        orderedIdsAsStrings.sort();

        List<Id> orderedIds = new List<Id>();
        for (String scanId : orderedIdsAsStrings) {
            orderedIds.add((Id) scanId);
        }
        return orderedIds;
    }

    private static Map<String, Security_Metric__c> getScanMetrics(
        EvidenceInputs inputs,
        Id scanId
    ) {
        return inputs.metricsByScanAndKey.containsKey(scanId)
            ? inputs.metricsByScanAndKey.get(scanId)
            : new Map<String, Security_Metric__c>();
    }

    private static Map<String, List<Security_Scan_Detail__c>> getScanStatusDetails(
        EvidenceInputs inputs,
        Id scanId
    ) {
        return inputs.statusDetailsByScanAndFamily.containsKey(scanId)
            ? inputs.statusDetailsByScanAndFamily.get(scanId)
            : new Map<String, List<Security_Scan_Detail__c>>();
    }

    private static Map<String, Set<String>> getScanCoverage(
        Map<Id, Map<String, Set<String>>> coverageByScanAndFamily,
        Id scanId
    ) {
        return coverageByScanAndFamily.containsKey(scanId)
            ? coverageByScanAndFamily.get(scanId)
            : new Map<String, Set<String>>();
    }

    private static Map<String, Security_Metric__c> getOrCreateMetricMap(
        EvidenceInputs inputs,
        Id scanId
    ) {
        if (!inputs.metricsByScanAndKey.containsKey(scanId)) {
            inputs.metricsByScanAndKey.put(
                scanId,
                new Map<String, Security_Metric__c>()
            );
        }
        return inputs.metricsByScanAndKey.get(scanId);
    }

    private static void addStatusDetail(
        EvidenceInputs inputs,
        Id scanId,
        String familyKey,
        Security_Scan_Detail__c detail
    ) {
        if (!inputs.statusDetailsByScanAndFamily.containsKey(scanId)) {
            inputs.statusDetailsByScanAndFamily.put(
                scanId,
                new Map<String, List<Security_Scan_Detail__c>>()
            );
        }
        Map<String, List<Security_Scan_Detail__c>> statusDetailsByFamily = inputs.statusDetailsByScanAndFamily.get(
            scanId
        );
        if (!statusDetailsByFamily.containsKey(familyKey)) {
            statusDetailsByFamily.put(
                familyKey,
                new List<Security_Scan_Detail__c>()
            );
        }
        statusDetailsByFamily.get(familyKey).add(detail);
    }

    private static void addCoverageKey(
        Map<Id, Map<String, Set<String>>> coverageByScanAndFamily,
        Id scanId,
        String familyKey,
        String coverageKey
    ) {
        if (!coverageByScanAndFamily.containsKey(scanId)) {
            coverageByScanAndFamily.put(scanId, new Map<String, Set<String>>());
        }
        Map<String, Set<String>> coverageByFamily = coverageByScanAndFamily.get(
            scanId
        );
        if (!coverageByFamily.containsKey(familyKey)) {
            coverageByFamily.put(familyKey, new Set<String>());
        }
        coverageByFamily.get(familyKey).add(coverageKey);
    }

    private static Boolean isEmpty(Set<String> values) {
        return values == null || values.isEmpty();
    }

    private static List<String> mergeCoverageKeys(
        Set<String> detailCoverageKeys,
        Set<String> findingCoverageKeys
    ) {
        Set<String> mergedKeys = new Set<String>();
        if (detailCoverageKeys != null) {
            mergedKeys.addAll(detailCoverageKeys);
        }
        if (findingCoverageKeys != null) {
            mergedKeys.addAll(findingCoverageKeys);
        }
        List<String> orderedKeys = new List<String>(mergedKeys);
        orderedKeys.sort();
        return orderedKeys;
    }

    private static List<String> buildMetricKeyOrder(
        FamilyCatalogueEntry entry
    ) {
        List<String> metricKeys = cloneList(entry.expectedMetricKeys);
        for (String optionalMetricKey : entry.optionalMetricKeys) {
            if (!metricKeys.contains(optionalMetricKey)) {
                metricKeys.add(optionalMetricKey);
            }
        }
        return metricKeys;
    }

    private static Set<String> collectMetricKeys(
        List<FamilyCatalogueEntry> catalogue
    ) {
        Set<String> metricKeys = new Set<String>();
        for (FamilyCatalogueEntry entry : catalogue) {
            metricKeys.addAll(entry.expectedMetricKeys);
            metricKeys.addAll(entry.optionalMetricKeys);
        }
        return metricKeys;
    }

    private static Set<String> collectStatusMetricKeys(
        List<FamilyCatalogueEntry> catalogue
    ) {
        Set<String> statusMetricKeys = new Set<String>();
        for (FamilyCatalogueEntry entry : catalogue) {
            statusMetricKeys.add(buildFamilyStatusMetricKey(entry.familyKey));
        }
        return statusMetricKeys;
    }

    private static Map<String, String> mapFamilyByStatusMetricKey(
        List<FamilyCatalogueEntry> catalogue
    ) {
        Map<String, String> familyByMetricKey = new Map<String, String>();
        for (FamilyCatalogueEntry entry : catalogue) {
            familyByMetricKey.put(
                buildFamilyStatusMetricKey(entry.familyKey),
                entry.familyKey
            );
        }
        return familyByMetricKey;
    }

    private static Map<String, String> mapFamilyByDetailCoverageKey(
        List<FamilyCatalogueEntry> catalogue
    ) {
        Map<String, String> familyByKey = new Map<String, String>();
        for (FamilyCatalogueEntry entry : catalogue) {
            for (String coverageKey : entry.detailCoverageKeys) {
                familyByKey.put(coverageKey, entry.familyKey);
            }
        }
        return familyByKey;
    }

    private static Map<String, String> mapFamilyByFindingCoverageKey(
        List<FamilyCatalogueEntry> catalogue
    ) {
        Map<String, String> familyByKey = new Map<String, String>();
        for (FamilyCatalogueEntry entry : catalogue) {
            for (String coverageKey : entry.findingCoverageKeys) {
                familyByKey.put(coverageKey, entry.familyKey);
            }
        }
        return familyByKey;
    }

    private static String buildFamilyStatusMetricKey(String familyKey) {
        return FAMILY_STATUS_METRIC_PREFIX +
            familyKey +
            FAMILY_STATUS_METRIC_SUFFIX;
    }

    private static List<FamilyCatalogueEntry> buildCatalogue() {
        return new List<FamilyCatalogueEntry>{
            catalogueEntry(
                'connected_apps',
                new List<String>{ 'connected_apps.total_count' },
                new List<String>(),
                new List<String>{ 'connected_apps.source_coverage_gap' },
                new List<String>()
            ),
            catalogueEntry(
                'oauth_tokens',
                new List<String>{
                    'oauth.active_token_count',
                    'oauth.stale_token_count',
                    'oauth.inactive_user_authorized_user_count',
                    'oauth.inactive_user_app_authorization_count',
                    'oauth.apps_with_tokens_count'
                },
                new List<String>(),
                new List<String>(),
                new List<String>()
            ),
            catalogueEntry(
                'user_security',
                new List<String>{
                    'users.total_count',
                    'users.active_count',
                    'users.inactive_count',
                    'users.frozen_count',
                    'users.system_admin_count',
                    'users.no_recent_login_90_days_count',
                    'users.admin_no_recent_login_90_days_count',
                    'users.active_frozen_count'
                },
                new List<String>(),
                new List<String>(),
                new List<String>()
            ),
            catalogueEntry(
                'auth_sessions',
                new List<String>{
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
                },
                new List<String>(),
                new List<String>(),
                new List<String>()
            ),
            catalogueEntry(
                'login_history',
                new List<String>{
                    'logins.failed_count',
                    'logins.users_with_failed_login_count',
                    'logins.legacy_tls_count'
                },
                new List<String>{
                    'logins.total_attempt_count',
                    'logins.success_count',
                    'logins.unique_user_count',
                    'logins.api_attempt_count',
                    'logins.sso_attempt_count',
                    'logins.unknown_country_count'
                },
                new List<String>(),
                new List<String>()
            ),
            catalogueEntry(
                'identity_policy_drift',
                new List<String>{
                    'identity.policy_checked_count',
                    'identity.mfa_sensitive_permission_count',
                    'identity.users_with_broad_login_risk_count',
                    'identity.policy_drift_count'
                },
                new List<String>{
                    'identity.mfa_sensitive_permission_count',
                    'identity.users_with_broad_login_risk_count',
                    'identity.policy_drift_count'
                },
                new List<String>(),
                new List<String>{ 'identity.policy_visibility_limited' }
            ),
            catalogueEntry(
                'delegated_admin',
                new List<String>{
                    'delegated_admin.group_count',
                    'delegated_admin.active_member_count',
                    'delegated_admin.grant_count',
                    'delegated_admin.risk_count'
                },
                new List<String>(),
                new List<String>(),
                new List<String>{
                    'delegated_admin.active_exposure',
                    'delegated_admin.broad_group_grant',
                    'delegated_admin.inactive_member'
                }
            ),
            catalogueEntry(
                'login_access',
                new List<String>{
                    'login_access.checked_count',
                    'login_access.grant_count',
                    'login_access.active_user_grant_count',
                    'login_access.review_required_count'
                },
                new List<String>{
                    'login_access.grant_count',
                    'login_access.active_user_grant_count',
                    'login_access.review_required_count'
                },
                new List<String>(),
                new List<String>{ 'login_access.visibility_unavailable' }
            ),
            catalogueEntry(
                'health_check',
                new List<String>{
                    'healthcheck.score',
                    'healthcheck.risk_count',
                    'healthcheck.high_risk_count'
                },
                new List<String>{
                    'healthcheck.score',
                    'healthcheck.risk_count',
                    'healthcheck.high_risk_count',
                    'healthcheck.informational_review_count'
                },
                new List<String>{
                    'healthcheck.score',
                    'healthcheck.risk_count',
                    'healthcheck.informational_review_count'
                },
                new List<String>{ 'healthcheck.availability' }
            ),
            catalogueEntry(
                'certificates',
                new List<String>{
                    'certificate.total_count',
                    'certificate.expiring_30_days_count',
                    'certificate.expiring_90_days_count',
                    'certificate.expired_count'
                },
                new List<String>(),
                new List<String>{ 'certificate.total_count' },
                new List<String>()
            ),
            catalogueEntry(
                'named_credentials',
                new List<String>{
                    'namedcredential.total_count',
                    'namedcredential.external_credential_count',
                    'namedcredential.anonymous_count',
                    'namedcredential.merge_fields_header_count',
                    'namedcredential.merge_fields_body_count',
                    'namedcredential.missing_external_credential_count'
                },
                new List<String>(),
                new List<String>{ 'namedcredential.total_count' },
                new List<String>()
            ),
            catalogueEntry(
                'site_exposure',
                new List<String>{
                    'site.total_count',
                    'site.active_count',
                    'site.inactive_count',
                    'site.public_exposure_count',
                    'experiencecloud.network_count',
                    'experiencecloud.active_network_count'
                },
                new List<String>(),
                new List<String>{
                    'site.source_coverage_gap',
                    'experiencecloud.source_coverage_gap'
                },
                new List<String>()
            ),
            catalogueEntry(
                'api_access',
                new List<String>{
                    'api_access.users_with_api_enabled_count',
                    'api_access.profile_source_user_count',
                    'api_access.permission_set_source_user_count',
                    'api_access.admin_user_count',
                    'api_access.stale_or_never_login_user_count',
                    'api_access.integration_user_count'
                },
                new List<String>(),
                new List<String>(),
                new List<String>()
            ),
            catalogueEntry(
                'external_endpoints',
                new List<String>{
                    'external_endpoints.named_credentials_count',
                    'external_endpoints.external_credentials_count',
                    'external_endpoints.remote_site_settings_count',
                    'external_endpoints.cors_origins_count',
                    'external_endpoints.csp_trusted_sites_count',
                    'external_endpoints.hard_coded_apex_endpoint_count',
                    'external_endpoints.non_named_credential_endpoint_count',
                    'external_endpoints.http_endpoint_count',
                    'external_endpoints.broad_origin_or_csp_count'
                },
                new List<String>{
                    'external_endpoints.named_credentials_count',
                    'external_endpoints.external_credentials_count',
                    'external_endpoints.remote_site_settings_count',
                    'external_endpoints.cors_origins_count',
                    'external_endpoints.csp_trusted_sites_count',
                    'external_endpoints.hard_coded_apex_endpoint_count',
                    'external_endpoints.non_named_credential_endpoint_count',
                    'external_endpoints.http_endpoint_count',
                    'external_endpoints.broad_origin_or_csp_count'
                },
                new List<String>{ 'external_endpoints.coverage_check' },
                new List<String>{ 'external_endpoints.source_coverage_limited' }
            ),
            catalogueEntry(
                'setup_audit',
                new List<String>{
                    'setup_audit.changes_7_days_count',
                    'setup_audit.changes_30_days_count',
                    'setup_audit.changes_90_days_count',
                    'setup_audit.sensitive_changes_7_days_count',
                    'setup_audit.sensitive_changes_30_days_count',
                    'setup_audit.sensitive_changes_90_days_count',
                    'setup_audit.admin_or_delegated_admin_changes_count'
                },
                new List<String>(),
                new List<String>{ 'setup_audit.coverage_check' },
                new List<String>{ 'setup_audit.visibility_limited' }
            ),
            catalogueEntry(
                'data_exfiltration',
                new List<String>{
                    'data_exfiltration.users_with_view_all_data_count',
                    'data_exfiltration.users_with_modify_all_data_count',
                    'data_exfiltration.users_with_export_reports_count',
                    'data_exfiltration.users_with_weekly_data_export_count',
                    'data_exfiltration.users_with_query_all_files_count',
                    'data_exfiltration.high_risk_permission_users_count',
                    'data_exfiltration.stale_or_inactive_high_risk_users_count'
                },
                new List<String>{
                    'data_exfiltration.users_with_view_all_data_count',
                    'data_exfiltration.users_with_modify_all_data_count',
                    'data_exfiltration.users_with_export_reports_count',
                    'data_exfiltration.users_with_weekly_data_export_count',
                    'data_exfiltration.users_with_query_all_files_count',
                    'data_exfiltration.high_risk_permission_users_count',
                    'data_exfiltration.stale_or_inactive_high_risk_users_count'
                },
                new List<String>{
                    'data_exfiltration.profile_source_coverage_gap',
                    'data_exfiltration.permission_set_source_coverage_gap'
                },
                new List<String>{
                    'data_exfiltration.profile_source_coverage_limited',
                    'data_exfiltration.permission_set_source_coverage_limited'
                }
            ),
            catalogueEntry(
                'permission_risk',
                new List<String>{
                    'permission_risk.high_risk_permission_set_count',
                    'permission_risk.high_risk_assignment_count',
                    'permission_risk.high_risk_profile_grant_count',
                    'permission_risk.high_risk_permission_set_assignment_count',
                    'permission_risk.high_risk_permission_set_group_assignment_count',
                    'permission_risk.permission_set_group_visibility_gap_count'
                },
                new List<String>{
                    'permission_risk.high_risk_permission_set_count',
                    'permission_risk.high_risk_assignment_count',
                    'permission_risk.high_risk_profile_grant_count',
                    'permission_risk.high_risk_permission_set_assignment_count',
                    'permission_risk.high_risk_permission_set_group_assignment_count'
                },
                new List<String>{
                    'permission_risk.permission_set_source_coverage_gap',
                    'permission_risk.profile_source_coverage_gap'
                },
                new List<String>{
                    'permission_risk.permission_set_source_coverage_limited',
                    'permission_risk.profile_source_coverage_limited',
                    'permission_risk.permission_set_group_source_visibility_limited'
                }
            ),
            catalogueEntry(
                'package_licences',
                new List<String>{
                    'package_licences.tracked_count',
                    'package_licences.low_available_count',
                    'package_licences.expiring_soon_count',
                    'package_licences.expired_count'
                },
                new List<String>(),
                new List<String>(),
                new List<String>()
            ),
            catalogueEntry(
                'permission_set_licences',
                new List<String>{
                    'permission_set_licences.total_count',
                    'permission_set_licences.low_available_count',
                    'permission_set_licences.expiring_soon_count',
                    'permission_set_licences.expired_count'
                },
                new List<String>{
                    'permission_set_licences.low_available_count'
                },
                new List<String>{
                    'permission_set_licences.assignment_count_coverage_check'
                },
                new List<String>{
                    'permission_set_licences.assignment_count_coverage_limited'
                }
            ),
            catalogueEntry(
                'salesforce_user_licences',
                new List<String>{
                    'salesforce_user_licences.total_count',
                    'salesforce_user_licences.low_available_count'
                },
                new List<String>(),
                new List<String>(),
                new List<String>()
            )
        };
    }

    private static FamilyCatalogueEntry catalogueEntry(
        String familyKey,
        List<String> expectedMetricKeys,
        List<String> optionalMetricKeys,
        List<String> detailCoverageKeys,
        List<String> findingCoverageKeys
    ) {
        FamilyCatalogueEntry entry = new FamilyCatalogueEntry();
        entry.familyKey = familyKey;
        entry.scannerKey = familyKey;
        entry.expectedMetricKeys = cloneList(expectedMetricKeys);
        entry.optionalMetricKeys = cloneList(optionalMetricKeys);
        entry.detailCoverageKeys = cloneList(detailCoverageKeys);
        entry.findingCoverageKeys = cloneList(findingCoverageKeys);
        return entry;
    }

    private static List<FamilyCatalogueEntry> cloneCatalogue(
        List<FamilyCatalogueEntry> catalogue
    ) {
        List<FamilyCatalogueEntry> cloned = new List<FamilyCatalogueEntry>();
        for (FamilyCatalogueEntry entry : catalogue) {
            cloned.add(
                catalogueEntry(
                    entry.familyKey,
                    entry.expectedMetricKeys,
                    entry.optionalMetricKeys,
                    entry.detailCoverageKeys,
                    entry.findingCoverageKeys
                )
            );
        }
        return cloned;
    }

    private static List<String> cloneList(List<String> values) {
        return values == null ? new List<String>() : new List<String>(values);
    }
}
