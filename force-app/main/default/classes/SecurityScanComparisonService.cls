public inherited sharing class SecurityScanComparisonService {
    private static final String STATUS_READY = 'Ready';
    private static final String STATUS_UNAVAILABLE = 'Unavailable';
    private static final String STATUS_REJECTED = 'Rejected';
    @TestVisible
    private static final String EVIDENCE_LEVEL_UNAVAILABLE_MESSAGE = 'Comparison is unavailable because both scans must have the same supported persisted evidence level. Select two completed scans with matching evidence levels.';
    private static final Set<String> SUPPORTED_EVIDENCE_LEVELS = new Set<String>{
        'TopIssues',
        'Balanced',
        'Everything'
    };
    private static final String COMPLETED_SCAN_STATUS = 'Completed';
    private static final String COMPLETED_WITH_WARNINGS_SCAN_STATUS = 'Completed With Warnings';
    private static final String FAILED_SCAN_STATUS = 'Failed';
    private static final String QUEUED_SCAN_STATUS = 'Queued';
    private static final String RUNNING_SCAN_STATUS = 'Running';
    private static final String EVIDENCE_STATE_COMPLETE = 'complete';
    private static final String EVIDENCE_STATE_RETENTION_BOUNDED = 'retention_depth_reached_by_design';
    private static final String EVIDENCE_STATE_LABEL_RETENTION_BOUNDED = 'Retention depth reached by design';
    private static final String EVIDENCE_STATE_WARNINGS = 'warnings';
    private static final String EVIDENCE_STATE_ERRORS = 'errors';
    private static final String EVIDENCE_STATE_UNKNOWN_ERROR = 'unknown_error';
    private static final String EVIDENCE_STATE_NOT_DETERMINED = 'not_determined';
    private static final String EVIDENCE_STATE_LABEL_COMPLETE = 'Complete';
    private static final String EVIDENCE_STATE_LABEL_WARNINGS = 'Warnings';
    private static final String EVIDENCE_STATE_LABEL_ERRORS = 'Errors';
    private static final String EVIDENCE_STATE_LABEL_UNKNOWN_ERROR = 'Unknown/Error';
    private static final String EVIDENCE_STATE_LABEL_NOT_DETERMINED = 'Not Determined';
    private static final String DIRECTION_INCREASED = 'Increased';
    private static final String DIRECTION_DECREASED = 'Decreased';
    private static final String DIRECTION_UNCHANGED = 'Unchanged';
    private static final String DIRECTION_NEW = 'New';
    private static final String DIRECTION_REMOVED = 'Removed';
    private static final String FINDING_STATUS_NEW = 'New';
    private static final String FINDING_STATUS_RESOLVED = 'Resolved';
    private static final String FINDING_STATUS_REPEATED = 'Repeated';
    private static final String FINDING_STATUS_WORSENED = 'Worsened';
    private static final String FINDING_STATUS_IMPROVED = 'Improved';
    private static final String ASSET_STATUS_CHANGED = 'Changed';
    private static final String ASSET_TYPE_CONNECTED_APP = 'Connected App';
    private static final String METRIC_KEY_CONNECTED_APPS_TOTAL = 'connected_apps.total_count';
    private static final String HEALTH_CHECK_SCORE_KEY = 'healthcheck.score';
    private static final String HEALTH_CHECK_RISK_COUNT_KEY = 'healthcheck.risk_count';
    private static final String HEALTH_CHECK_HIGH_RISK_COUNT_KEY = 'healthcheck.high_risk_count';
    private static final String HEALTH_CHECK_INFORMATIONAL_REVIEW_COUNT_KEY = 'healthcheck.informational_review_count';
    private static final String HEALTH_CHECK_COUNT_SEMANTICS = 'HC_COUNT_SEMANTICS=NONCOMPLIANT_V2';
    private static final String HEALTH_CHECK_STANDARD_BASELINE = 'HC_BASELINE_CONTEXT=STANDARD';
    private static final String HEALTH_CHECK_CUSTOM_BASELINE = 'HC_BASELINE_CONTEXT=CUSTOM';
    private static final String ASSET_STATUS_RETIRED = 'Retired';
    private static final String SNAPSHOT_STATUS_UNCHANGED = 'Unchanged';
    private static final String SNAPSHOT_STATUS_REMOVED = 'Removed';
    private static final String FAMILY_STATUS_DETAIL_TYPE = 'Scanner Family Evidence Status';
    private static final String FAMILY_STATUS_METRIC_PREFIX = 'scanner_family.';
    private static final String FAMILY_STATUS_METRIC_SUFFIX = '.status';
    private static final String FAMILY_EVIDENCE_STATE_OBSERVED = 'observed';
    private static final String FAMILY_EVIDENCE_STATE_ZERO_OBSERVED = 'zero_observed';
    @TestVisible
    private static final Integer MAX_METRIC_DELTAS = 100;
    @TestVisible
    private static final Integer MAX_FINDING_DELTAS = 200;
    @TestVisible
    private static final Integer MAX_ASSET_DELTAS = 200;
    @TestVisible
    private static final Integer METRIC_QUERY_LIMIT = 5000;
    @TestVisible
    private static final Integer FINDING_QUERY_LIMIT = 5000;
    @TestVisible
    private static final Integer ASSET_QUERY_LIMIT = 5000;

    private static final Map<String, Integer> SEVERITY_RANKS = new Map<String, Integer>{
        'unknown' => 0,
        'info' => 1,
        'low' => 2,
        'medium' => 3,
        'high' => 4,
        'critical' => 5
    };

    public class ComparisonResult {
        @AuraEnabled
        public Id baselineScanId;
        @AuraEnabled
        public Id currentScanId;
        @AuraEnabled
        public Id sourceOrgId;
        @AuraEnabled
        public String baselineScanName;
        @AuraEnabled
        public String currentScanName;
        @AuraEnabled
        public Datetime baselineScanStartedAt;
        @AuraEnabled
        public Datetime currentScanStartedAt;
        @AuraEnabled
        public Boolean currentScanHasIncompleteEvidence;
        @AuraEnabled
        public Boolean baselineScanHasIncompleteEvidence;
        @AuraEnabled
        public Boolean comparisonEvidenceIncomplete;
        @AuraEnabled
        public Decimal baselineHealthCheckScore;
        @AuraEnabled
        public Decimal currentHealthCheckScore;
        @AuraEnabled
        public Decimal healthCheckScoreChange;
        @AuraEnabled
        public String healthCheckScoreComparisonReason;
        @AuraEnabled
        public Boolean healthCheckCountComparisonLimited;
        @AuraEnabled
        public String currentScanEvidenceState;
        @AuraEnabled
        public String baselineScanEvidenceState;
        @AuraEnabled
        public String currentScanEvidenceStateLabel;
        @AuraEnabled
        public String baselineScanEvidenceStateLabel;
        @AuraEnabled
        public Integer currentScanScannerErrorCount;
        @AuraEnabled
        public Integer baselineScanScannerErrorCount;
        @AuraEnabled
        public Integer metricDeltaCount;
        @AuraEnabled
        public Integer newFindingCount;
        @AuraEnabled
        public Integer resolvedFindingCount;
        @AuraEnabled
        public Integer repeatedFindingCount;
        @AuraEnabled
        public Integer worsenedFindingCount;
        @AuraEnabled
        public Integer improvedFindingCount;
        @AuraEnabled
        public Integer newAssetCount;
        @AuraEnabled
        public Integer removedAssetCount;
        @AuraEnabled
        public Integer changedAssetCount;
        @AuraEnabled
        public Boolean metricDeltasTruncated;
        @AuraEnabled
        public Boolean findingDeltasTruncated;
        @AuraEnabled
        public Boolean assetDeltasTruncated;
        @AuraEnabled
        public List<MetricDelta> metricDeltas;
        @AuraEnabled
        public List<FindingDelta> findingDeltas;
        @AuraEnabled
        public List<AssetDelta> assetDeltas;
        @AuraEnabled
        public String status;
        @AuraEnabled
        public String message;
    }

    public class MetricDelta {
        @AuraEnabled
        public Id baselineMetricId;
        @AuraEnabled
        public Id currentMetricId;
        @AuraEnabled
        public String section;
        @AuraEnabled
        public String metricKey;
        @AuraEnabled
        public String metricLabel;
        @AuraEnabled
        public Decimal baselineValue;
        @AuraEnabled
        public Decimal currentValue;
        @AuraEnabled
        public Decimal delta;
        @AuraEnabled
        public Decimal deltaPercentage;
        @AuraEnabled
        public String direction;
    }

    public class FindingDelta {
        @AuraEnabled
        public Id baselineFindingId;
        @AuraEnabled
        public Id currentFindingId;
        @AuraEnabled
        public String findingKey;
        @AuraEnabled
        public String title;
        @AuraEnabled
        public String category;
        @AuraEnabled
        public String baselineSeverity;
        @AuraEnabled
        public String currentSeverity;
        @AuraEnabled
        public String baselineEvidenceType;
        @AuraEnabled
        public String currentEvidenceType;
        @AuraEnabled
        public String evidenceType;
        @AuraEnabled
        public String status;
        @AuraEnabled
        public String sourceObjectApiName;
        @AuraEnabled
        public String sourceRecordName;
        @AuraEnabled
        public Datetime baselineObservedAt;
        @AuraEnabled
        public Datetime currentObservedAt;
    }

    public class AssetDelta {
        @AuraEnabled
        public Id baselineAssetId;
        @AuraEnabled
        public Id currentAssetId;
        @AuraEnabled
        public String assetKey;
        @AuraEnabled
        public String assetName;
        @AuraEnabled
        public String assetType;
        @AuraEnabled
        public String status;
        @AuraEnabled
        public String changeSummary;
        @AuraEnabled
        public String baselineAssetStatus;
        @AuraEnabled
        public String currentAssetStatus;
        @AuraEnabled
        public String baselineRiskLevel;
        @AuraEnabled
        public String currentRiskLevel;
        @AuraEnabled
        public String baselineAuthenticationType;
        @AuraEnabled
        public String currentAuthenticationType;
        @AuraEnabled
        public Boolean baselinePubliclyExposed;
        @AuraEnabled
        public Boolean currentPubliclyExposed;
        @AuraEnabled
        public String baselineExternalSystem;
        @AuraEnabled
        public String currentExternalSystem;
        @AuraEnabled
        public String sourceObjectApiName;
    }

    private class ConnectedAppSnapshotCoverage {
        Integer connectedAppMetricCount;
        Integer capturedCurrentSnapshotCount;
        Boolean appearsSparse;
    }

    public class ScanEvidenceCompleteness {
        public Boolean hasIncompleteEvidence;
        public String evidenceState;
        public String evidenceStateLabel;
        public Integer scannerErrorCount;
    }

    public static ComparisonResult getLatestComparison() {
        String localOrgId = UserInfo.getOrganizationId();
        Security_Source_Org__c localSourceOrg = getCurrentLocalSourceOrg(
            localOrgId
        );
        List<Security_Scan__c> localCompletedScans = localSourceOrg == null
            ? new List<Security_Scan__c>()
            : queryLatestCompletedScansBySourceOrg(localSourceOrg.Id, 2);

        if (localCompletedScans.size() >= 2) {
            return buildComparison(
                localCompletedScans[1],
                localCompletedScans[0],
                null
            );
        }

        if (localCompletedScans.size() == 1) {
            return buildUnavailableComparison(
                null,
                localCompletedScans[0],
                localSourceOrg.Id,
                'A previous completed scan was not found for the current source org.'
            );
        }

        List<Security_Scan__c> legacyCompletedScans = queryLatestCompletedLegacyScans(
            localOrgId,
            2
        );

        if (legacyCompletedScans.size() >= 2) {
            return buildComparison(
                legacyCompletedScans[1],
                legacyCompletedScans[0],
                'Compared legacy scans without Source_Org__c lookup context.'
            );
        }

        if (legacyCompletedScans.size() == 1) {
            return buildUnavailableComparison(
                null,
                legacyCompletedScans[0],
                null,
                'A previous completed legacy scan was not found for the current source org.'
            );
        }

        return buildUnavailableComparison(
            null,
            null,
            localSourceOrg == null ? null : localSourceOrg.Id,
            'No completed scans were found for the current source org.'
        );
    }

    public static ComparisonResult compareScans(
        Id baselineScanId,
        Id currentScanId
    ) {
        if (baselineScanId == null || currentScanId == null) {
            return buildRejectedComparison(
                null,
                null,
                'Both baselineScanId and currentScanId are required.'
            );
        }

        Map<Id, Security_Scan__c> scansById = queryScansById(
            new Set<Id>{ baselineScanId, currentScanId }
        );
        Security_Scan__c baselineScan = scansById.get(baselineScanId);
        Security_Scan__c currentScan = scansById.get(currentScanId);

        if (baselineScan == null || currentScan == null) {
            return buildRejectedComparison(
                baselineScan,
                currentScan,
                'One or both scans were not found or are not accessible.'
            );
        }

        String validationMessage = validateComparableScans(
            baselineScan,
            currentScan
        );

        if (validationMessage != null) {
            return buildRejectedComparison(
                baselineScan,
                currentScan,
                validationMessage
            );
        }

        return buildComparison(baselineScan, currentScan, null);
    }

    private static ComparisonResult buildComparison(
        Security_Scan__c baselineScan,
        Security_Scan__c currentScan,
        String messagePrefix
    ) {
        ComparisonResult result = initialiseResult();
        populateScanContext(result, baselineScan, currentScan);
        String evidenceLevelValidationMessage = validateComparableEvidenceLevels(
            baselineScan,
            currentScan
        );
        if (evidenceLevelValidationMessage != null) {
            applyHealthCheckComparison(
                result,
                queryHealthCheckScoreMetric(baselineScan.Id),
                queryHealthCheckScoreMetric(currentScan.Id)
            );
            result.status = STATUS_UNAVAILABLE;
            result.message = evidenceLevelValidationMessage;
            return result;
        }

        List<Security_Metric__c> baselineMetrics = queryMetrics(
            baselineScan.Id
        );
        List<Security_Metric__c> currentMetrics = queryMetrics(currentScan.Id);
        applyHealthCheckComparison(result, baselineMetrics, currentMetrics);
        applyMetricComparison(result, baselineMetrics, currentMetrics);

        List<Security_Finding__c> baselineFindings = queryFindings(
            baselineScan.Id
        );
        List<Security_Finding__c> currentFindings = queryFindings(
            currentScan.Id
        );
        Map<String, String> currentFamilyEvidenceStates = queryFamilyEvidenceStates(
            currentScan.Id
        );
        Integer suppressedResolvedCount = applyFindingComparison(
            result,
            baselineFindings,
            currentFindings,
            !SecurityObservatoryExposurePolicy.isTopIssues(
                currentScan.EffectiveEvidenceLevel__c
            ),
            currentFamilyEvidenceStates,
            result.healthCheckCountComparisonLimited
        );

        List<Security_Asset_Snapshot__c> baselineSnapshots = queryAssetSnapshots(
            baselineScan.Id
        );
        List<Security_Asset_Snapshot__c> currentSnapshots = queryAssetSnapshots(
            currentScan.Id
        );
        String assetComparisonWarning = applyAssetComparison(
            result,
            baselineSnapshots,
            currentSnapshots,
            baselineMetrics,
            currentMetrics
        );

        result.status = STATUS_READY;
        result.message = buildReadyMessage(
            messagePrefix,
            result,
            assetComparisonWarning,
            suppressedResolvedCount
        );
        return result;
    }

    private static ComparisonResult buildUnavailableComparison(
        Security_Scan__c baselineScan,
        Security_Scan__c currentScan,
        Id sourceOrgId,
        String message
    ) {
        ComparisonResult result = initialiseResult();
        populateScanContext(result, baselineScan, currentScan);
        result.sourceOrgId = result.sourceOrgId == null
            ? sourceOrgId
            : result.sourceOrgId;
        result.status = STATUS_UNAVAILABLE;
        result.message = message;
        return result;
    }

    private static ComparisonResult buildRejectedComparison(
        Security_Scan__c baselineScan,
        Security_Scan__c currentScan,
        String message
    ) {
        ComparisonResult result = initialiseResult();
        populateScanContext(result, baselineScan, currentScan);
        result.status = STATUS_REJECTED;
        result.message = message;
        return result;
    }

    private static ComparisonResult initialiseResult() {
        ComparisonResult result = new ComparisonResult();
        result.metricDeltaCount = 0;
        result.newFindingCount = 0;
        result.resolvedFindingCount = 0;
        result.repeatedFindingCount = 0;
        result.worsenedFindingCount = 0;
        result.improvedFindingCount = 0;
        result.newAssetCount = 0;
        result.removedAssetCount = 0;
        result.changedAssetCount = 0;
        result.metricDeltasTruncated = false;
        result.findingDeltasTruncated = false;
        result.assetDeltasTruncated = false;
        result.healthCheckCountComparisonLimited = false;
        result.metricDeltas = new List<MetricDelta>();
        result.findingDeltas = new List<FindingDelta>();
        result.assetDeltas = new List<AssetDelta>();
        return result;
    }

    private static void populateScanContext(
        ComparisonResult result,
        Security_Scan__c baselineScan,
        Security_Scan__c currentScan
    ) {
        if (baselineScan != null) {
            result.baselineScanId = baselineScan.Id;
            result.baselineScanName = baselineScan.Name;
            result.baselineScanStartedAt = baselineScan.StartedAt__c;
            ScanEvidenceCompleteness baselineEvidence = buildScanEvidenceCompleteness(
                baselineScan
            );
            result.baselineScanHasIncompleteEvidence = baselineEvidence.hasIncompleteEvidence;
            result.baselineScanEvidenceState = baselineEvidence.evidenceState;
            result.baselineScanEvidenceStateLabel = baselineEvidence.evidenceStateLabel;
            result.baselineScanScannerErrorCount = baselineEvidence.scannerErrorCount;
        }

        if (currentScan != null) {
            result.currentScanId = currentScan.Id;
            result.currentScanName = currentScan.Name;
            result.currentScanStartedAt = currentScan.StartedAt__c;
            ScanEvidenceCompleteness currentEvidence = buildScanEvidenceCompleteness(
                currentScan
            );
            result.currentScanHasIncompleteEvidence = currentEvidence.hasIncompleteEvidence;
            result.currentScanEvidenceState = currentEvidence.evidenceState;
            result.currentScanEvidenceStateLabel = currentEvidence.evidenceStateLabel;
            result.currentScanScannerErrorCount = currentEvidence.scannerErrorCount;
        }

        if (baselineScan != null || currentScan != null) {
            result.comparisonEvidenceIncomplete =
                result.baselineScanHasIncompleteEvidence == true ||
                result.currentScanHasIncompleteEvidence == true;
        }

        if (currentScan != null && currentScan.Source_Org__c != null) {
            result.sourceOrgId = currentScan.Source_Org__c;
            return;
        }

        if (baselineScan != null && baselineScan.Source_Org__c != null) {
            result.sourceOrgId = baselineScan.Source_Org__c;
        }
    }

    public static ScanEvidenceCompleteness buildScanEvidenceCompleteness(
        Security_Scan__c scanRecord
    ) {
        if (scanRecord == null) {
            return null;
        }

        Integer scannerErrorCount = normaliseScannerErrorCount(
            scanRecord.ErrorCount__c
        );
        String scanStatus = normaliseScanStatus(scanRecord.ScanStatus__c);

        if (scanStatus == normaliseScanStatus(COMPLETED_SCAN_STATUS)) {
            if (scannerErrorCount > 0) {
                return newScanEvidenceCompleteness(
                    true,
                    EVIDENCE_STATE_ERRORS,
                    EVIDENCE_STATE_LABEL_ERRORS,
                    scannerErrorCount
                );
            }

            return SecurityObservatoryExposurePolicy.isTopIssues(
                    scanRecord.EffectiveEvidenceLevel__c
                )
                ? newScanEvidenceCompleteness(
                      true,
                      EVIDENCE_STATE_RETENTION_BOUNDED,
                      EVIDENCE_STATE_LABEL_RETENTION_BOUNDED,
                      scannerErrorCount
                  )
                : newScanEvidenceCompleteness(
                      false,
                      EVIDENCE_STATE_COMPLETE,
                      EVIDENCE_STATE_LABEL_COMPLETE,
                      scannerErrorCount
                  );
        }

        if (
            scanStatus ==
            normaliseScanStatus(COMPLETED_WITH_WARNINGS_SCAN_STATUS)
        ) {
            return newScanEvidenceCompleteness(
                true,
                EVIDENCE_STATE_WARNINGS,
                EVIDENCE_STATE_LABEL_WARNINGS,
                scannerErrorCount
            );
        }

        if (scanStatus == normaliseScanStatus(FAILED_SCAN_STATUS)) {
            return newScanEvidenceCompleteness(
                true,
                EVIDENCE_STATE_UNKNOWN_ERROR,
                EVIDENCE_STATE_LABEL_UNKNOWN_ERROR,
                scannerErrorCount
            );
        }

        if (
            scanStatus == normaliseScanStatus(QUEUED_SCAN_STATUS) ||
            scanStatus == normaliseScanStatus(RUNNING_SCAN_STATUS)
        ) {
            return newScanEvidenceCompleteness(
                true,
                EVIDENCE_STATE_NOT_DETERMINED,
                EVIDENCE_STATE_LABEL_NOT_DETERMINED,
                scannerErrorCount
            );
        }

        return newScanEvidenceCompleteness(
            true,
            EVIDENCE_STATE_NOT_DETERMINED,
            EVIDENCE_STATE_LABEL_NOT_DETERMINED,
            scannerErrorCount
        );
    }

    private static ScanEvidenceCompleteness newScanEvidenceCompleteness(
        Boolean hasIncompleteEvidence,
        String evidenceState,
        String evidenceStateLabel,
        Integer scannerErrorCount
    ) {
        ScanEvidenceCompleteness evidence = new ScanEvidenceCompleteness();
        evidence.hasIncompleteEvidence = hasIncompleteEvidence;
        evidence.evidenceState = evidenceState;
        evidence.evidenceStateLabel = evidenceStateLabel;
        evidence.scannerErrorCount = scannerErrorCount;
        return evidence;
    }

    private static String normaliseScanStatus(String scanStatus) {
        return String.isBlank(scanStatus)
            ? ''
            : scanStatus.trim().toLowerCase();
    }

    private static Integer normaliseScannerErrorCount(
        Decimal scannerErrorCount
    ) {
        if (scannerErrorCount == null || scannerErrorCount < 0) {
            return 0;
        }

        return scannerErrorCount.intValue();
    }

    private static Security_Source_Org__c getCurrentLocalSourceOrg(
        String localOrgId
    ) {
        List<Security_Source_Org__c> sourceOrgs = [
            SELECT Id, Org_Id__c
            FROM Security_Source_Org__c
            WHERE Org_Id__c = :localOrgId AND Is_Local__c = TRUE
            WITH USER_MODE
            ORDER BY Last_Seen_At__c DESC, CreatedDate DESC
            LIMIT 1
        ];

        return sourceOrgs.isEmpty() ? null : sourceOrgs[0];
    }

    private static List<Security_Scan__c> queryLatestCompletedScansBySourceOrg(
        Id sourceOrgId,
        Integer rowLimit
    ) {
        return [
            SELECT
                Id,
                Name,
                ScanStatus__c,
                StartedAt__c,
                CompletedAt__c,
                Source_Org__c,
                SourceOrgId__c,
                SourceOrgName__c,
                EffectiveEvidenceLevel__c,
                ErrorCount__c
            FROM Security_Scan__c
            WHERE
                Source_Org__c = :sourceOrgId
                AND ScanStatus__c = :COMPLETED_SCAN_STATUS
            WITH USER_MODE
            ORDER BY CompletedAt__c DESC, StartedAt__c DESC, CreatedDate DESC
            LIMIT :rowLimit
        ];
    }

    private static List<Security_Scan__c> queryLatestCompletedLegacyScans(
        String localOrgId,
        Integer rowLimit
    ) {
        return [
            SELECT
                Id,
                Name,
                ScanStatus__c,
                StartedAt__c,
                CompletedAt__c,
                Source_Org__c,
                SourceOrgId__c,
                SourceOrgName__c,
                EffectiveEvidenceLevel__c,
                ErrorCount__c
            FROM Security_Scan__c
            WHERE
                Source_Org__c = NULL
                AND SourceOrgId__c = :localOrgId
                AND ScanStatus__c = :COMPLETED_SCAN_STATUS
            WITH USER_MODE
            ORDER BY CompletedAt__c DESC, StartedAt__c DESC, CreatedDate DESC
            LIMIT :rowLimit
        ];
    }

    private static Map<Id, Security_Scan__c> queryScansById(Set<Id> scanIds) {
        Map<Id, Security_Scan__c> scansById = new Map<Id, Security_Scan__c>();

        if (scanIds == null || scanIds.isEmpty()) {
            return scansById;
        }

        for (Security_Scan__c scan : [
            SELECT
                Id,
                Name,
                ScanStatus__c,
                StartedAt__c,
                CompletedAt__c,
                Source_Org__c,
                SourceOrgId__c,
                SourceOrgName__c,
                EffectiveEvidenceLevel__c,
                ErrorCount__c
            FROM Security_Scan__c
            WHERE Id IN :scanIds
            WITH USER_MODE
        ]) {
            scansById.put(scan.Id, scan);
        }

        return scansById;
    }

    private static String validateComparableScans(
        Security_Scan__c baselineScan,
        Security_Scan__c currentScan
    ) {
        if (baselineScan == null || currentScan == null) {
            return 'Both scans must be accessible to compare.';
        }

        if (
            baselineScan.Source_Org__c != null ||
            currentScan.Source_Org__c != null
        ) {
            if (
                baselineScan.Source_Org__c == null ||
                currentScan.Source_Org__c == null
            ) {
                return 'Scans can only be compared when both Source_Org__c lookups match or both are null for legacy fallback.';
            }

            if (baselineScan.Source_Org__c != currentScan.Source_Org__c) {
                return 'Scans from different source orgs cannot be compared.';
            }

            return null;
        }

        String baselineLegacyOrgId = normaliseText(baselineScan.SourceOrgId__c);
        String currentLegacyOrgId = normaliseText(currentScan.SourceOrgId__c);

        if (baselineLegacyOrgId != currentLegacyOrgId) {
            return 'Legacy scans can only be compared when both Source_Org__c lookups are null and SourceOrgId__c matches.';
        }

        return null;
    }

    @TestVisible
    private static String validateComparableEvidenceLevels(
        Security_Scan__c baselineScan,
        Security_Scan__c currentScan
    ) {
        if (baselineScan == null || currentScan == null) {
            return EVIDENCE_LEVEL_UNAVAILABLE_MESSAGE;
        }

        String baselineEvidenceLevel = baselineScan.EffectiveEvidenceLevel__c;
        String currentEvidenceLevel = currentScan.EffectiveEvidenceLevel__c;
        if (
            String.isBlank(baselineEvidenceLevel) ||
            String.isBlank(currentEvidenceLevel) ||
            !SUPPORTED_EVIDENCE_LEVELS.contains(baselineEvidenceLevel) ||
            !SUPPORTED_EVIDENCE_LEVELS.contains(currentEvidenceLevel) ||
            baselineEvidenceLevel != currentEvidenceLevel
        ) {
            return EVIDENCE_LEVEL_UNAVAILABLE_MESSAGE;
        }

        return null;
    }

    private static List<Security_Metric__c> queryMetrics(Id scanId) {
        return [
            SELECT
                Id,
                Section__c,
                MetricKey__c,
                MetricLabel__c,
                NumberValue__c,
                Evidence__c,
                Severity__c,
                DisplayOrder__c
            FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId
            WITH USER_MODE
            ORDER BY
                Section__c,
                DisplayOrder__c,
                MetricLabel__c,
                CreatedDate DESC
            LIMIT :METRIC_QUERY_LIMIT
        ];
    }

    private static List<Security_Metric__c> queryHealthCheckScoreMetric(
        Id scanId
    ) {
        return [
            SELECT
                Id,
                Section__c,
                MetricKey__c,
                MetricLabel__c,
                NumberValue__c,
                Evidence__c,
                Severity__c,
                DisplayOrder__c
            FROM Security_Metric__c
            WHERE
                SecurityScan__c = :scanId
                AND MetricKey__c = :HEALTH_CHECK_SCORE_KEY
            WITH USER_MODE
            ORDER BY CreatedDate DESC
            LIMIT 1
        ];
    }

    private static List<Security_Finding__c> queryFindings(Id scanId) {
        return [
            SELECT
                Id,
                ScanDate__c,
                FindingKey__c,
                FindingFingerprint__c,
                Title__c,
                Severity__c,
                Category__c,
                ScannerFamilyKey__c,
                Evidence_Type__c,
                SourceObjectApiName__c,
                SourceRecordName__c,
                SourceRecordId__c,
                ObservedAt__c,
                RiskScore__c
            FROM Security_Finding__c
            WHERE SecurityScan__c = :scanId
            WITH USER_MODE
            ORDER BY RiskScore__c DESC, ObservedAt__c DESC, CreatedDate DESC
            LIMIT :FINDING_QUERY_LIMIT
        ];
    }

    private static Map<String, String> queryFamilyEvidenceStates(Id scanId) {
        Map<String, String> statesByFamily = new Map<String, String>();
        try {
            for (Security_Scan_Detail__c detail : [
                SELECT MetricKey__c, Status__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scanId
                    AND DetailType__c = :FAMILY_STATUS_DETAIL_TYPE
                WITH USER_MODE
                ORDER BY MetricKey__c, CreatedDate ASC
                LIMIT 5000
            ]) {
                String metricKey = detail.MetricKey__c;
                if (
                    String.isBlank(metricKey) ||
                    !metricKey.startsWith(FAMILY_STATUS_METRIC_PREFIX) ||
                    !metricKey.endsWith(FAMILY_STATUS_METRIC_SUFFIX)
                ) {
                    continue;
                }

                String familyKey = metricKey.substring(
                        FAMILY_STATUS_METRIC_PREFIX.length(),
                        metricKey.length() -
                        FAMILY_STATUS_METRIC_SUFFIX.length()
                    )
                    .trim()
                    .toLowerCase();
                if (String.isBlank(familyKey)) {
                    continue;
                }

                String evidenceState = String.isBlank(detail.Status__c)
                    ? 'unknown'
                    : detail.Status__c.trim().toLowerCase();
                String existingState = statesByFamily.get(familyKey);
                if (
                    existingState == null ||
                    (isResolvedEvidenceState(existingState) &&
                    !isResolvedEvidenceState(evidenceState))
                ) {
                    statesByFamily.put(familyKey, evidenceState);
                }
            }
        } catch (QueryException readFailure) {
            // Missing/unreadable status evidence leaves the map empty, which
            // suppresses every Resolved inference while preserving other deltas.
        }
        return statesByFamily;
    }

    private static List<Security_Asset_Snapshot__c> queryAssetSnapshots(
        Id scanId
    ) {
        return [
            SELECT
                Id,
                SecurityAsset__c,
                AssetKey__c,
                AssetName__c,
                AssetType__c,
                AssetStatus__c,
                ExternalSystem__c,
                AuthenticationType__c,
                PubliclyExposed__c,
                RiskLevel__c,
                DeltaStatus__c,
                SnapshotHash__c,
                SourceObjectApiName__c
            FROM Security_Asset_Snapshot__c
            WHERE SecurityScan__c = :scanId
            WITH USER_MODE
            ORDER BY AssetType__c, AssetName__c, CreatedDate DESC
            LIMIT :ASSET_QUERY_LIMIT
        ];
    }

    private static void applyMetricComparison(
        ComparisonResult result,
        List<Security_Metric__c> baselineMetrics,
        List<Security_Metric__c> currentMetrics
    ) {
        Map<String, Security_Metric__c> baselineByKey = indexMetrics(
            baselineMetrics
        );
        Map<String, Security_Metric__c> currentByKey = indexMetrics(
            currentMetrics
        );
        Set<String> processedKeys = new Set<String>();
        List<MetricDelta> deltas = new List<MetricDelta>();

        for (Security_Metric__c currentMetric : currentMetrics) {
            String compareKey = resolveMetricCompareKey(currentMetric);

            if (
                String.isBlank(compareKey) ||
                processedKeys.contains(compareKey) ||
                isHealthCheckMetricExcluded(result, compareKey)
            ) {
                continue;
            }

            processedKeys.add(compareKey);
            deltas.add(
                buildMetricDelta(baselineByKey.get(compareKey), currentMetric)
            );
        }

        for (Security_Metric__c baselineMetric : baselineMetrics) {
            String compareKey = resolveMetricCompareKey(baselineMetric);

            if (
                String.isBlank(compareKey) ||
                processedKeys.contains(compareKey) ||
                isHealthCheckMetricExcluded(result, compareKey)
            ) {
                continue;
            }

            processedKeys.add(compareKey);
            deltas.add(buildMetricDelta(baselineMetric, null));
        }

        result.metricDeltaCount = deltas.size();
        result.metricDeltasTruncated = deltas.size() > MAX_METRIC_DELTAS;
        result.metricDeltas = truncateMetricDeltas(deltas);
    }

    private static Boolean isHealthCheckMetricExcluded(
        ComparisonResult result,
        String compareKey
    ) {
        return compareKey == HEALTH_CHECK_SCORE_KEY ||
            (result.healthCheckCountComparisonLimited == true &&
            (compareKey == HEALTH_CHECK_RISK_COUNT_KEY ||
            compareKey == HEALTH_CHECK_HIGH_RISK_COUNT_KEY ||
            compareKey == HEALTH_CHECK_INFORMATIONAL_REVIEW_COUNT_KEY));
    }

    private static void applyHealthCheckComparison(
        ComparisonResult result,
        List<Security_Metric__c> baselineMetrics,
        List<Security_Metric__c> currentMetrics
    ) {
        Map<String, Security_Metric__c> baselineByKey = indexMetrics(
            baselineMetrics
        );
        Map<String, Security_Metric__c> currentByKey = indexMetrics(
            currentMetrics
        );
        Security_Metric__c baselineScore = baselineByKey.get(
            HEALTH_CHECK_SCORE_KEY
        );
        Security_Metric__c currentScore = currentByKey.get(
            HEALTH_CHECK_SCORE_KEY
        );
        result.baselineHealthCheckScore = validHealthCheckScore(baselineScore);
        result.currentHealthCheckScore = validHealthCheckScore(currentScore);

        Security_Metric__c baselineCount = baselineByKey.get(
            HEALTH_CHECK_RISK_COUNT_KEY
        );
        Security_Metric__c currentCount = currentByKey.get(
            HEALTH_CHECK_RISK_COUNT_KEY
        );
        Security_Metric__c baselineHighCount = baselineByKey.get(
            HEALTH_CHECK_HIGH_RISK_COUNT_KEY
        );
        Security_Metric__c currentHighCount = currentByKey.get(
            HEALTH_CHECK_HIGH_RISK_COUNT_KEY
        );
        Security_Metric__c baselineInformationalCount = baselineByKey.get(
            HEALTH_CHECK_INFORMATIONAL_REVIEW_COUNT_KEY
        );
        Security_Metric__c currentInformationalCount = currentByKey.get(
            HEALTH_CHECK_INFORMATIONAL_REVIEW_COUNT_KEY
        );
        result.healthCheckCountComparisonLimited =
            (baselineCount != null ||
            currentCount != null ||
            baselineHighCount != null ||
            currentHighCount != null ||
            baselineInformationalCount != null ||
            currentInformationalCount != null) &&
            !(hasEvidenceMarker(baselineCount, HEALTH_CHECK_COUNT_SEMANTICS) &&
            hasEvidenceMarker(currentCount, HEALTH_CHECK_COUNT_SEMANTICS) &&
            hasEvidenceMarker(
                baselineHighCount,
                HEALTH_CHECK_COUNT_SEMANTICS
            ) &&
            hasEvidenceMarker(currentHighCount, HEALTH_CHECK_COUNT_SEMANTICS) &&
            hasEvidenceMarker(
                baselineInformationalCount,
                HEALTH_CHECK_COUNT_SEMANTICS
            ) &&
            hasEvidenceMarker(
                currentInformationalCount,
                HEALTH_CHECK_COUNT_SEMANTICS
            ));

        if (
            result.baselineHealthCheckScore == null ||
            result.currentHealthCheckScore == null
        ) {
            result.healthCheckScoreComparisonReason = 'Not comparable: a saved score is not captured or is invalid.';
            return;
        }
        if (
            hasEvidenceMarker(baselineScore, HEALTH_CHECK_CUSTOM_BASELINE) ||
            hasEvidenceMarker(currentScore, HEALTH_CHECK_CUSTOM_BASELINE)
        ) {
            result.healthCheckScoreComparisonReason = 'Not comparable: a custom baseline definition was not retained.';
            return;
        }
        if (
            !hasEvidenceMarker(baselineScore, HEALTH_CHECK_STANDARD_BASELINE) ||
            !hasEvidenceMarker(currentScore, HEALTH_CHECK_STANDARD_BASELINE)
        ) {
            result.healthCheckScoreComparisonReason = 'Not comparable: retained baseline context is insufficient.';
            return;
        }
        result.healthCheckScoreChange =
            result.currentHealthCheckScore - result.baselineHealthCheckScore;
    }

    private static Decimal validHealthCheckScore(Security_Metric__c metric) {
        if (
            metric == null ||
            metric.NumberValue__c == null ||
            metric.NumberValue__c < 0 ||
            metric.NumberValue__c > 100
        ) {
            return null;
        }
        return metric.NumberValue__c;
    }

    private static Boolean hasEvidenceMarker(
        Security_Metric__c metric,
        String marker
    ) {
        return metric != null &&
            !String.isBlank(metric.Evidence__c) &&
            metric.Evidence__c.contains(marker);
    }

    private static Map<String, Security_Metric__c> indexMetrics(
        List<Security_Metric__c> metrics
    ) {
        Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

        for (Security_Metric__c metric : metrics) {
            String compareKey = resolveMetricCompareKey(metric);

            if (
                !String.isBlank(compareKey) &&
                !metricsByKey.containsKey(compareKey)
            ) {
                metricsByKey.put(compareKey, metric);
            }
        }

        return metricsByKey;
    }

    private static MetricDelta buildMetricDelta(
        Security_Metric__c baselineMetric,
        Security_Metric__c currentMetric
    ) {
        MetricDelta delta = new MetricDelta();
        delta.baselineMetricId = baselineMetric == null
            ? null
            : baselineMetric.Id;
        delta.currentMetricId = currentMetric == null ? null : currentMetric.Id;
        delta.section = firstNonBlank(
            currentMetric == null ? null : currentMetric.Section__c,
            baselineMetric == null ? null : baselineMetric.Section__c
        );
        delta.metricKey = firstNonBlank(
            currentMetric == null ? null : currentMetric.MetricKey__c,
            baselineMetric == null ? null : baselineMetric.MetricKey__c
        );
        delta.metricLabel = firstNonBlank(
            currentMetric == null ? null : currentMetric.MetricLabel__c,
            baselineMetric == null ? null : baselineMetric.MetricLabel__c,
            delta.metricKey
        );
        delta.baselineValue = getMetricValue(baselineMetric);
        delta.currentValue = getMetricValue(currentMetric);
        delta.direction = determineMetricDirection(
            delta.baselineValue,
            delta.currentValue,
            baselineMetric,
            currentMetric
        );
        delta.delta = calculateMetricDelta(
            delta.baselineValue,
            delta.currentValue,
            baselineMetric,
            currentMetric
        );
        delta.deltaPercentage = calculateMetricDeltaPercentage(
            delta.baselineValue,
            delta.currentValue,
            baselineMetric
        );
        return delta;
    }

    private static Decimal getMetricValue(Security_Metric__c metric) {
        if (metric == null) {
            return null;
        }

        return metric.NumberValue__c == null ? 0 : metric.NumberValue__c;
    }

    private static String determineMetricDirection(
        Decimal baselineValue,
        Decimal currentValue,
        Security_Metric__c baselineMetric,
        Security_Metric__c currentMetric
    ) {
        if (baselineMetric == null && currentMetric != null) {
            return DIRECTION_NEW;
        }

        if (baselineMetric != null && currentMetric == null) {
            return DIRECTION_REMOVED;
        }

        Decimal safeBaseline = baselineValue == null ? 0 : baselineValue;
        Decimal safeCurrent = currentValue == null ? 0 : currentValue;

        if (safeCurrent > safeBaseline) {
            return DIRECTION_INCREASED;
        }

        if (safeCurrent < safeBaseline) {
            return DIRECTION_DECREASED;
        }

        return DIRECTION_UNCHANGED;
    }

    private static Decimal calculateMetricDelta(
        Decimal baselineValue,
        Decimal currentValue,
        Security_Metric__c baselineMetric,
        Security_Metric__c currentMetric
    ) {
        if (baselineMetric == null && currentValue != null) {
            return currentValue;
        }

        if (currentMetric == null && baselineValue != null) {
            return 0 - baselineValue;
        }

        Decimal safeBaseline = baselineValue == null ? 0 : baselineValue;
        Decimal safeCurrent = currentValue == null ? 0 : currentValue;
        return safeCurrent - safeBaseline;
    }

    private static Decimal calculateMetricDeltaPercentage(
        Decimal baselineValue,
        Decimal currentValue,
        Security_Metric__c baselineMetric
    ) {
        if (
            baselineMetric == null ||
            baselineValue == null ||
            baselineValue == 0
        ) {
            return null;
        }

        Decimal effectiveCurrent = currentValue == null ? 0 : currentValue;
        return ((effectiveCurrent - baselineValue) / baselineValue) * 100;
    }

    private static Integer applyFindingComparison(
        ComparisonResult result,
        List<Security_Finding__c> baselineFindings,
        List<Security_Finding__c> currentFindings,
        Boolean allowResolvedInference,
        Map<String, String> currentFamilyEvidenceStates,
        Boolean healthCheckCountComparisonLimited
    ) {
        Map<String, Security_Finding__c> baselineByKey = indexFindings(
            baselineFindings
        );
        Map<String, Security_Finding__c> currentByKey = indexFindings(
            currentFindings
        );
        List<FindingDelta> newDeltas = new List<FindingDelta>();
        List<FindingDelta> worsenedDeltas = new List<FindingDelta>();
        List<FindingDelta> improvedDeltas = new List<FindingDelta>();
        List<FindingDelta> repeatedDeltas = new List<FindingDelta>();
        List<FindingDelta> resolvedDeltas = new List<FindingDelta>();
        Set<String> processedKeys = new Set<String>();
        Integer suppressedResolvedCount = 0;

        for (Security_Finding__c currentFinding : currentFindings) {
            if (
                healthCheckCountComparisonLimited &&
                isHealthCheckFinding(currentFinding)
            ) {
                continue;
            }
            String compareKey = resolveFindingCompareKey(currentFinding);

            if (
                String.isBlank(compareKey) || processedKeys.contains(compareKey)
            ) {
                continue;
            }

            processedKeys.add(compareKey);
            Security_Finding__c baselineFinding = baselineByKey.get(compareKey);

            if (baselineFinding == null) {
                newDeltas.add(
                    buildFindingDelta(null, currentFinding, FINDING_STATUS_NEW)
                );
                continue;
            }

            Integer severityComparison = compareSeverity(
                baselineFinding.Severity__c,
                currentFinding.Severity__c
            );

            if (severityComparison < 0) {
                worsenedDeltas.add(
                    buildFindingDelta(
                        baselineFinding,
                        currentFinding,
                        FINDING_STATUS_WORSENED
                    )
                );
            } else if (severityComparison > 0) {
                improvedDeltas.add(
                    buildFindingDelta(
                        baselineFinding,
                        currentFinding,
                        FINDING_STATUS_IMPROVED
                    )
                );
            } else {
                repeatedDeltas.add(
                    buildFindingDelta(
                        baselineFinding,
                        currentFinding,
                        FINDING_STATUS_REPEATED
                    )
                );
            }
        }

        if (allowResolvedInference == true) {
            for (Security_Finding__c baselineFinding : baselineFindings) {
                if (
                    healthCheckCountComparisonLimited &&
                    isHealthCheckFinding(baselineFinding)
                ) {
                    continue;
                }
                String compareKey = resolveFindingCompareKey(baselineFinding);

                if (
                    String.isBlank(compareKey) ||
                    currentByKey.containsKey(compareKey)
                ) {
                    continue;
                }

                String familyKey = String.isBlank(
                        baselineFinding.ScannerFamilyKey__c
                    )
                    ? SecurityScannerFamilyAttributionService.resolve(
                          baselineFinding
                      )
                    : baselineFinding.ScannerFamilyKey__c.trim().toLowerCase();
                String familyEvidenceState = String.isBlank(familyKey)
                    ? null
                    : currentFamilyEvidenceStates.get(familyKey);
                if (!isResolvedEvidenceState(familyEvidenceState)) {
                    suppressedResolvedCount++;
                    continue;
                }

                resolvedDeltas.add(
                    buildFindingDelta(
                        baselineFinding,
                        null,
                        FINDING_STATUS_RESOLVED
                    )
                );
            }
        }

        result.newFindingCount = newDeltas.size();
        result.worsenedFindingCount = worsenedDeltas.size();
        result.improvedFindingCount = improvedDeltas.size();
        result.repeatedFindingCount = repeatedDeltas.size();
        result.resolvedFindingCount = resolvedDeltas.size();

        List<FindingDelta> allDeltas = new List<FindingDelta>();
        allDeltas.addAll(worsenedDeltas);
        allDeltas.addAll(newDeltas);
        allDeltas.addAll(resolvedDeltas);
        allDeltas.addAll(improvedDeltas);
        allDeltas.addAll(repeatedDeltas);

        result.findingDeltasTruncated = allDeltas.size() > MAX_FINDING_DELTAS;
        result.findingDeltas = truncateFindingDeltas(allDeltas);
        return suppressedResolvedCount;
    }

    private static Boolean isResolvedEvidenceState(String evidenceState) {
        return evidenceState == FAMILY_EVIDENCE_STATE_OBSERVED ||
            evidenceState == FAMILY_EVIDENCE_STATE_ZERO_OBSERVED;
    }

    private static Boolean isHealthCheckFinding(Security_Finding__c finding) {
        return finding != null &&
            (finding.Category__c == 'Health Check' ||
            finding.SourceObjectApiName__c == 'SecurityHealthCheckRisks');
    }

    private static Map<String, Security_Finding__c> indexFindings(
        List<Security_Finding__c> findings
    ) {
        Map<String, Security_Finding__c> findingsByKey = new Map<String, Security_Finding__c>();

        for (Security_Finding__c finding : findings) {
            String compareKey = resolveFindingCompareKey(finding);

            if (
                !String.isBlank(compareKey) &&
                !findingsByKey.containsKey(compareKey)
            ) {
                findingsByKey.put(compareKey, finding);
            }
        }

        return findingsByKey;
    }

    private static FindingDelta buildFindingDelta(
        Security_Finding__c baselineFinding,
        Security_Finding__c currentFinding,
        String comparisonStatus
    ) {
        FindingDelta delta = new FindingDelta();
        delta.baselineFindingId = baselineFinding == null
            ? null
            : baselineFinding.Id;
        delta.currentFindingId = currentFinding == null
            ? null
            : currentFinding.Id;
        delta.findingKey = firstNonBlank(
            getExposedFindingKey(currentFinding),
            getExposedFindingKey(baselineFinding)
        );
        delta.title = firstNonBlank(
            currentFinding == null ? null : currentFinding.Title__c,
            baselineFinding == null ? null : baselineFinding.Title__c,
            'Security finding'
        );
        delta.category = firstNonBlank(
            currentFinding == null ? null : currentFinding.Category__c,
            baselineFinding == null ? null : baselineFinding.Category__c
        );
        delta.baselineSeverity = baselineFinding == null
            ? null
            : baselineFinding.Severity__c;
        delta.currentSeverity = currentFinding == null
            ? null
            : currentFinding.Severity__c;
        delta.baselineEvidenceType = baselineFinding == null
            ? null
            : baselineFinding.Evidence_Type__c;
        delta.currentEvidenceType = currentFinding == null
            ? null
            : currentFinding.Evidence_Type__c;
        delta.evidenceType = firstNonBlank(
            delta.currentEvidenceType,
            delta.baselineEvidenceType
        );
        delta.status = comparisonStatus;
        delta.sourceObjectApiName = firstNonBlank(
            currentFinding == null
                ? null
                : currentFinding.SourceObjectApiName__c,
            baselineFinding == null
                ? null
                : baselineFinding.SourceObjectApiName__c
        );
        delta.sourceRecordName = firstNonBlank(
            currentFinding == null ? null : currentFinding.SourceRecordName__c,
            baselineFinding == null ? null : baselineFinding.SourceRecordName__c
        );
        delta.baselineObservedAt = baselineFinding == null
            ? null
            : baselineFinding.ObservedAt__c;
        delta.currentObservedAt = currentFinding == null
            ? null
            : currentFinding.ObservedAt__c;
        return delta;
    }

    private static Integer compareSeverity(
        String baselineSeverity,
        String currentSeverity
    ) {
        Integer baselineRank = getSeverityRank(baselineSeverity);
        Integer currentRank = getSeverityRank(currentSeverity);

        if (baselineRank == currentRank) {
            return 0;
        }

        return baselineRank > currentRank ? 1 : -1;
    }

    private static Integer getSeverityRank(String severity) {
        String normalisedSeverity = normaliseText(severity);

        if (
            normalisedSeverity == null ||
            !SEVERITY_RANKS.containsKey(normalisedSeverity)
        ) {
            return SEVERITY_RANKS.get('unknown');
        }

        return SEVERITY_RANKS.get(normalisedSeverity);
    }

    private static String applyAssetComparison(
        ComparisonResult result,
        List<Security_Asset_Snapshot__c> baselineSnapshots,
        List<Security_Asset_Snapshot__c> currentSnapshots,
        List<Security_Metric__c> baselineMetrics,
        List<Security_Metric__c> currentMetrics
    ) {
        ConnectedAppSnapshotCoverage baselineCoverage = buildConnectedAppSnapshotCoverage(
            baselineMetrics,
            baselineSnapshots
        );
        ConnectedAppSnapshotCoverage currentCoverage = buildConnectedAppSnapshotCoverage(
            currentMetrics,
            currentSnapshots
        );
        Map<String, Security_Asset_Snapshot__c> baselineByKey = indexAssetSnapshots(
            baselineSnapshots
        );
        Map<String, Security_Asset_Snapshot__c> currentByKey = indexAssetSnapshots(
            currentSnapshots
        );
        List<AssetDelta> changedDeltas = new List<AssetDelta>();
        List<AssetDelta> newDeltas = new List<AssetDelta>();
        List<AssetDelta> removedDeltas = new List<AssetDelta>();
        Set<String> processedKeys = new Set<String>();
        Integer omittedConnectedAppComparisons = 0;

        for (Security_Asset_Snapshot__c currentSnapshot : currentSnapshots) {
            String compareKey = resolveAssetCompareKey(currentSnapshot);

            if (
                String.isBlank(compareKey) || processedKeys.contains(compareKey)
            ) {
                continue;
            }

            processedKeys.add(compareKey);
            Security_Asset_Snapshot__c baselineSnapshot = baselineByKey.get(
                compareKey
            );

            if (
                isConnectedAppRemovedSnapshot(currentSnapshot) &&
                baselineSnapshot != null
            ) {
                removedDeltas.add(
                    buildAssetDelta(
                        baselineSnapshot,
                        currentSnapshot,
                        DIRECTION_REMOVED
                    )
                );
                continue;
            }

            if (baselineSnapshot == null) {
                String sparseInferredStatus = inferSparseConnectedAppCurrentOnlyStatus(
                    currentSnapshot,
                    baselineCoverage
                );

                if (sparseInferredStatus == DIRECTION_NEW) {
                    newDeltas.add(
                        buildAssetDelta(null, currentSnapshot, DIRECTION_NEW)
                    );
                    continue;
                }

                if (sparseInferredStatus == ASSET_STATUS_CHANGED) {
                    changedDeltas.add(
                        buildAssetDelta(
                            null,
                            currentSnapshot,
                            ASSET_STATUS_CHANGED
                        )
                    );
                    continue;
                }

                if (sparseInferredStatus == DIRECTION_REMOVED) {
                    removedDeltas.add(
                        buildAssetDelta(
                            null,
                            currentSnapshot,
                            DIRECTION_REMOVED
                        )
                    );
                    continue;
                }

                if (
                    isConnectedAppSnapshot(currentSnapshot) &&
                    baselineCoverage.appearsSparse
                ) {
                    omittedConnectedAppComparisons++;
                    continue;
                }

                if (isConnectedAppRemovedSnapshot(currentSnapshot)) {
                    continue;
                }

                newDeltas.add(
                    buildAssetDelta(null, currentSnapshot, DIRECTION_NEW)
                );
                continue;
            }

            if (!assetSnapshotsMatch(baselineSnapshot, currentSnapshot)) {
                changedDeltas.add(
                    buildAssetDelta(
                        baselineSnapshot,
                        currentSnapshot,
                        ASSET_STATUS_CHANGED
                    )
                );
            }
        }

        for (Security_Asset_Snapshot__c baselineSnapshot : baselineSnapshots) {
            String compareKey = resolveAssetCompareKey(baselineSnapshot);

            if (
                String.isBlank(compareKey) ||
                currentByKey.containsKey(compareKey)
            ) {
                continue;
            }

            if (
                isConnectedAppSnapshot(baselineSnapshot) &&
                currentCoverage.appearsSparse
            ) {
                omittedConnectedAppComparisons++;
                continue;
            }

            removedDeltas.add(
                buildAssetDelta(baselineSnapshot, null, DIRECTION_REMOVED)
            );
        }

        result.changedAssetCount = changedDeltas.size();
        result.newAssetCount = newDeltas.size();
        result.removedAssetCount = removedDeltas.size();

        List<AssetDelta> allDeltas = new List<AssetDelta>();
        allDeltas.addAll(changedDeltas);
        allDeltas.addAll(newDeltas);
        allDeltas.addAll(removedDeltas);

        result.assetDeltasTruncated = allDeltas.size() > MAX_ASSET_DELTAS;
        result.assetDeltas = truncateAssetDeltas(allDeltas);
        return buildSparseConnectedAppComparisonWarning(
            baselineCoverage,
            currentCoverage,
            omittedConnectedAppComparisons
        );
    }

    private static Map<String, Security_Asset_Snapshot__c> indexAssetSnapshots(
        List<Security_Asset_Snapshot__c> snapshots
    ) {
        Map<String, Security_Asset_Snapshot__c> snapshotsByKey = new Map<String, Security_Asset_Snapshot__c>();

        for (Security_Asset_Snapshot__c snapshot : snapshots) {
            String compareKey = resolveAssetCompareKey(snapshot);

            if (
                !String.isBlank(compareKey) &&
                !snapshotsByKey.containsKey(compareKey)
            ) {
                snapshotsByKey.put(compareKey, snapshot);
            }
        }

        return snapshotsByKey;
    }

    private static AssetDelta buildAssetDelta(
        Security_Asset_Snapshot__c baselineSnapshot,
        Security_Asset_Snapshot__c currentSnapshot,
        String comparisonStatus
    ) {
        AssetDelta delta = new AssetDelta();
        delta.baselineAssetId = baselineSnapshot == null
            ? null
            : baselineSnapshot.SecurityAsset__c;
        delta.currentAssetId = currentSnapshot == null
            ? null
            : currentSnapshot.SecurityAsset__c;
        delta.assetKey = firstNonBlank(
            currentSnapshot == null ? null : currentSnapshot.AssetKey__c,
            baselineSnapshot == null ? null : baselineSnapshot.AssetKey__c
        );
        delta.assetName = firstNonBlank(
            currentSnapshot == null ? null : currentSnapshot.AssetName__c,
            baselineSnapshot == null ? null : baselineSnapshot.AssetName__c,
            'Security asset'
        );
        delta.assetType = firstNonBlank(
            currentSnapshot == null ? null : currentSnapshot.AssetType__c,
            baselineSnapshot == null ? null : baselineSnapshot.AssetType__c
        );
        delta.status = comparisonStatus;
        delta.baselineAssetStatus = baselineSnapshot == null
            ? null
            : baselineSnapshot.AssetStatus__c;
        delta.currentAssetStatus = currentSnapshot == null
            ? null
            : currentSnapshot.AssetStatus__c;
        delta.baselineRiskLevel = baselineSnapshot == null
            ? null
            : baselineSnapshot.RiskLevel__c;
        delta.currentRiskLevel = currentSnapshot == null
            ? null
            : currentSnapshot.RiskLevel__c;
        delta.baselineAuthenticationType = baselineSnapshot == null
            ? null
            : baselineSnapshot.AuthenticationType__c;
        delta.currentAuthenticationType = currentSnapshot == null
            ? null
            : currentSnapshot.AuthenticationType__c;
        delta.baselinePubliclyExposed = baselineSnapshot == null
            ? null
            : baselineSnapshot.PubliclyExposed__c;
        delta.currentPubliclyExposed = currentSnapshot == null
            ? null
            : currentSnapshot.PubliclyExposed__c;
        delta.baselineExternalSystem = baselineSnapshot == null
            ? null
            : baselineSnapshot.ExternalSystem__c;
        delta.currentExternalSystem = currentSnapshot == null
            ? null
            : currentSnapshot.ExternalSystem__c;
        delta.sourceObjectApiName = firstNonBlank(
            currentSnapshot == null
                ? null
                : currentSnapshot.SourceObjectApiName__c,
            baselineSnapshot == null
                ? null
                : baselineSnapshot.SourceObjectApiName__c
        );
        delta.changeSummary = buildAssetChangeSummary(
            baselineSnapshot,
            currentSnapshot,
            comparisonStatus
        );
        return delta;
    }

    private static Boolean assetSnapshotsMatch(
        Security_Asset_Snapshot__c baselineSnapshot,
        Security_Asset_Snapshot__c currentSnapshot
    ) {
        if (baselineSnapshot == null || currentSnapshot == null) {
            return false;
        }

        if (
            !String.isBlank(baselineSnapshot.SnapshotHash__c) ||
            !String.isBlank(currentSnapshot.SnapshotHash__c)
        ) {
            return baselineSnapshot.SnapshotHash__c ==
                currentSnapshot.SnapshotHash__c;
        }

        return areEqual(
                baselineSnapshot.AssetName__c,
                currentSnapshot.AssetName__c
            ) &&
            areEqual(
                baselineSnapshot.AssetType__c,
                currentSnapshot.AssetType__c
            ) &&
            areEqual(
                baselineSnapshot.AssetStatus__c,
                currentSnapshot.AssetStatus__c
            ) &&
            areEqual(
                baselineSnapshot.ExternalSystem__c,
                currentSnapshot.ExternalSystem__c
            ) &&
            areEqual(
                baselineSnapshot.AuthenticationType__c,
                currentSnapshot.AuthenticationType__c
            ) &&
            areEqual(
                baselineSnapshot.PubliclyExposed__c,
                currentSnapshot.PubliclyExposed__c
            ) &&
            areEqual(
                baselineSnapshot.RiskLevel__c,
                currentSnapshot.RiskLevel__c
            ) &&
            areEqual(
                baselineSnapshot.SourceObjectApiName__c,
                currentSnapshot.SourceObjectApiName__c
            );
    }

    private static String buildAssetChangeSummary(
        Security_Asset_Snapshot__c baselineSnapshot,
        Security_Asset_Snapshot__c currentSnapshot,
        String comparisonStatus
    ) {
        if (comparisonStatus == DIRECTION_NEW) {
            return 'Asset appeared in the current scan.';
        }

        if (comparisonStatus == DIRECTION_REMOVED) {
            return 'Asset was present in the baseline scan but not in the current scan.';
        }

        if (baselineSnapshot == null || currentSnapshot == null) {
            return 'Asset changed, but one compared scan did not capture a full baseline snapshot.';
        }

        List<String> changedFields = new List<String>();

        if (
            !areEqual(
                baselineSnapshot.AssetName__c,
                currentSnapshot.AssetName__c
            )
        ) {
            changedFields.add('Name');
        }

        if (
            !areEqual(
                baselineSnapshot.AssetStatus__c,
                currentSnapshot.AssetStatus__c
            )
        ) {
            changedFields.add('Status');
        }

        if (
            !areEqual(
                baselineSnapshot.RiskLevel__c,
                currentSnapshot.RiskLevel__c
            )
        ) {
            changedFields.add('Risk Level');
        }

        if (
            !areEqual(
                baselineSnapshot.AuthenticationType__c,
                currentSnapshot.AuthenticationType__c
            )
        ) {
            changedFields.add('Authentication Type');
        }

        if (
            !areEqual(
                baselineSnapshot.PubliclyExposed__c,
                currentSnapshot.PubliclyExposed__c
            )
        ) {
            changedFields.add('Public Exposure');
        }

        if (
            !areEqual(
                baselineSnapshot.ExternalSystem__c,
                currentSnapshot.ExternalSystem__c
            )
        ) {
            changedFields.add('External System');
        }

        if (
            !areEqual(
                baselineSnapshot.SourceObjectApiName__c,
                currentSnapshot.SourceObjectApiName__c
            )
        ) {
            changedFields.add('Source Object');
        }

        if (
            changedFields.isEmpty() &&
            baselineSnapshot.SnapshotHash__c != currentSnapshot.SnapshotHash__c
        ) {
            changedFields.add('Snapshot');
        }

        return changedFields.isEmpty()
            ? 'Safe asset fields changed.'
            : 'Changed fields: ' + String.join(changedFields, ', ') + '.';
    }

    private static String buildReadyMessage(
        String messagePrefix,
        ComparisonResult result,
        String assetComparisonWarning,
        Integer suppressedResolvedCount
    ) {
        List<String> messageParts = new List<String>();

        if (!String.isBlank(messagePrefix)) {
            messageParts.add(messagePrefix);
        }

        messageParts.add('Comparison ready.');

        if (result.metricDeltasTruncated) {
            messageParts.add(
                'Metric deltas truncated to ' +
                    String.valueOf(MAX_METRIC_DELTAS) +
                    ' rows.'
            );
        }

        if (result.findingDeltasTruncated) {
            messageParts.add(
                'Finding deltas truncated to ' +
                    String.valueOf(MAX_FINDING_DELTAS) +
                    ' rows.'
            );
        }

        if (result.assetDeltasTruncated) {
            messageParts.add(
                'Asset deltas truncated to ' +
                    String.valueOf(MAX_ASSET_DELTAS) +
                    ' rows.'
            );
        }

        if (!String.isBlank(assetComparisonWarning)) {
            messageParts.add(assetComparisonWarning);
        }

        if (suppressedResolvedCount > 0) {
            messageParts.add(
                'Resolved finding inferences were omitted because current scanner-family evidence was not usable.'
            );
        }

        if (result.healthCheckCountComparisonLimited == true) {
            messageParts.add(
                'Health Check finding and risk-count changes are omitted because retained scans use incompatible or unknown count semantics.'
            );
        }

        return String.join(messageParts, ' ');
    }

    private static String resolveMetricCompareKey(Security_Metric__c metric) {
        return normaliseText(metric == null ? null : metric.MetricKey__c);
    }

    private static String resolveFindingCompareKey(
        Security_Finding__c finding
    ) {
        if (finding == null) {
            return null;
        }

        String explicitKey = getCanonicalAggregateFindingKey(finding);

        if (!String.isBlank(explicitKey)) {
            return normaliseText(explicitKey);
        }

        return normaliseText(
            String.join(
                new List<String>{
                    safeKeyPart(finding.Category__c),
                    safeKeyPart(finding.Title__c),
                    safeKeyPart(finding.SourceObjectApiName__c),
                    safeKeyPart(finding.SourceRecordId__c),
                    safeKeyPart(finding.SourceRecordName__c)
                },
                '|'
            )
        );
    }

    @TestVisible
    private static String getCanonicalAggregateFindingKey(
        Security_Finding__c finding
    ) {
        String findingKey = finding.FindingKey__c;
        String fingerprint = finding.FindingFingerprint__c;
        if (
            String.isBlank(findingKey) ||
            String.isBlank(fingerprint) ||
            fingerprint.length() != 24 ||
            !Pattern.matches('^[0-9a-fA-F]{24}$', fingerprint) ||
            finding.ScanDate__c == null
        ) {
            return firstNonBlank(findingKey, fingerprint);
        }

        Integer separatorIndex = findingKey.lastIndexOf(':');
        if (separatorIndex <= 0) {
            return firstNonBlank(findingKey, fingerprint);
        }

        String ruleKey = findingKey.substring(0, separatorIndex);
        String keyFingerprint = findingKey.substring(separatorIndex + 1);
        if (
            keyFingerprint.length() != 24 ||
            !Pattern.matches('^[0-9a-fA-F]{24}$', keyFingerprint) ||
            keyFingerprint.toLowerCase() != fingerprint.toLowerCase() ||
            !isLegacyAggregateFindingRule(ruleKey)
        ) {
            return firstNonBlank(findingKey, fingerprint);
        }

        String legacyFingerprint = EncodingUtil.convertToHex(
                Crypto.generateDigest(
                    'SHA-256',
                    Blob.valueOf(
                        ruleKey + '|' + String.valueOf(finding.ScanDate__c)
                    )
                )
            )
            .left(24);
        if (fingerprint.toLowerCase() != legacyFingerprint.toLowerCase()) {
            return firstNonBlank(findingKey, fingerprint);
        }

        String stableFingerprint = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(ruleKey))
        );
        return ruleKey + ':' + stableFingerprint.left(24);
    }

    private static Boolean isLegacyAggregateFindingRule(String ruleKey) {
        return ruleKey == 'login.failed_attempts_detected' ||
            ruleKey == 'login.legacy_tls_detected' ||
            ruleKey == 'sessions.inactive_user_current_session';
    }

    private static String getExposedFindingKey(Security_Finding__c finding) {
        return finding == null
            ? null
            : firstNonBlank(
                  finding.FindingKey__c,
                  finding.FindingFingerprint__c
              );
    }

    private static String resolveAssetCompareKey(
        Security_Asset_Snapshot__c snapshot
    ) {
        return normaliseText(snapshot == null ? null : snapshot.AssetKey__c);
    }

    private static ConnectedAppSnapshotCoverage buildConnectedAppSnapshotCoverage(
        List<Security_Metric__c> metrics,
        List<Security_Asset_Snapshot__c> snapshots
    ) {
        ConnectedAppSnapshotCoverage coverage = new ConnectedAppSnapshotCoverage();
        coverage.connectedAppMetricCount = getConnectedAppMetricCount(metrics);
        coverage.capturedCurrentSnapshotCount = getConnectedAppCapturedCurrentSnapshotCount(
            snapshots
        );
        coverage.appearsSparse =
            coverage.connectedAppMetricCount != null &&
            coverage.connectedAppMetricCount >
            coverage.capturedCurrentSnapshotCount;
        return coverage;
    }

    private static Integer getConnectedAppMetricCount(
        List<Security_Metric__c> metrics
    ) {
        if (metrics == null) {
            return null;
        }

        for (Security_Metric__c metric : metrics) {
            if (
                metric != null &&
                metric.MetricKey__c == METRIC_KEY_CONNECTED_APPS_TOTAL &&
                metric.NumberValue__c != null
            ) {
                return metric.NumberValue__c.intValue();
            }
        }

        return null;
    }

    private static Integer getConnectedAppCapturedCurrentSnapshotCount(
        List<Security_Asset_Snapshot__c> snapshots
    ) {
        Integer capturedCount = 0;

        if (snapshots == null) {
            return capturedCount;
        }

        for (Security_Asset_Snapshot__c snapshot : snapshots) {
            if (
                isConnectedAppSnapshot(snapshot) &&
                !isConnectedAppRemovedSnapshot(snapshot)
            ) {
                capturedCount++;
            }
        }

        return capturedCount;
    }

    private static String inferSparseConnectedAppCurrentOnlyStatus(
        Security_Asset_Snapshot__c currentSnapshot,
        ConnectedAppSnapshotCoverage baselineCoverage
    ) {
        if (
            !isConnectedAppSnapshot(currentSnapshot) ||
            baselineCoverage == null ||
            !baselineCoverage.appearsSparse
        ) {
            return null;
        }

        if (isConnectedAppRemovedSnapshot(currentSnapshot)) {
            return DIRECTION_REMOVED;
        }

        String normalisedDeltaStatus = normaliseText(
            currentSnapshot.DeltaStatus__c
        );

        if (normalisedDeltaStatus == normaliseText(DIRECTION_NEW)) {
            return DIRECTION_NEW;
        }

        if (normalisedDeltaStatus == normaliseText(ASSET_STATUS_CHANGED)) {
            return ASSET_STATUS_CHANGED;
        }

        return null;
    }

    private static String buildSparseConnectedAppComparisonWarning(
        ConnectedAppSnapshotCoverage baselineCoverage,
        ConnectedAppSnapshotCoverage currentCoverage,
        Integer omittedConnectedAppComparisons
    ) {
        if (
            (baselineCoverage == null || !baselineCoverage.appearsSparse) &&
            (currentCoverage == null || !currentCoverage.appearsSparse)
        ) {
            return null;
        }

        List<String> messageParts = new List<String>{
            'Connected App asset comparison was limited because one or both scans used sparse snapshot capture.'
        };

        if (
            omittedConnectedAppComparisons != null &&
            omittedConnectedAppComparisons > 0
        ) {
            messageParts.add(
                String.valueOf(omittedConnectedAppComparisons) +
                ' Connected App comparison candidate(s) were treated as not captured instead of New/Removed.'
            );
        }

        messageParts.add(
            'Missing Connected App snapshots were not interpreted as New or Removed.'
        );
        return String.join(messageParts, ' ');
    }

    private static Boolean isConnectedAppSnapshot(
        Security_Asset_Snapshot__c snapshot
    ) {
        return snapshot != null &&
            (snapshot.AssetType__c == ASSET_TYPE_CONNECTED_APP ||
            snapshot.SourceObjectApiName__c == 'ConnectedApplication');
    }

    private static Boolean isConnectedAppRemovedSnapshot(
        Security_Asset_Snapshot__c snapshot
    ) {
        if (!isConnectedAppSnapshot(snapshot)) {
            return false;
        }

        return snapshot.AssetStatus__c == ASSET_STATUS_RETIRED ||
            snapshot.DeltaStatus__c == SNAPSHOT_STATUS_REMOVED;
    }

    private static List<MetricDelta> truncateMetricDeltas(
        List<MetricDelta> deltas
    ) {
        List<MetricDelta> truncated = new List<MetricDelta>();

        for (
            Integer index = 0;
            index < deltas.size() &&
            index < MAX_METRIC_DELTAS;
            index++
        ) {
            truncated.add(deltas[index]);
        }

        return truncated;
    }

    private static List<FindingDelta> truncateFindingDeltas(
        List<FindingDelta> deltas
    ) {
        List<FindingDelta> truncated = new List<FindingDelta>();

        for (
            Integer index = 0;
            index < deltas.size() &&
            index < MAX_FINDING_DELTAS;
            index++
        ) {
            truncated.add(deltas[index]);
        }

        return truncated;
    }

    private static List<AssetDelta> truncateAssetDeltas(
        List<AssetDelta> deltas
    ) {
        List<AssetDelta> truncated = new List<AssetDelta>();

        for (
            Integer index = 0;
            index < deltas.size() &&
            index < MAX_ASSET_DELTAS;
            index++
        ) {
            truncated.add(deltas[index]);
        }

        return truncated;
    }

    private static Boolean areEqual(Object left, Object right) {
        if (left == null && right == null) {
            return true;
        }

        if (left == null || right == null) {
            return false;
        }

        return String.valueOf(left) == String.valueOf(right);
    }

    private static String normaliseText(String value) {
        if (String.isBlank(value)) {
            return null;
        }

        return value.trim().toLowerCase();
    }

    private static String firstNonBlank(String firstValue, String secondValue) {
        return firstNonBlank(firstValue, secondValue, null);
    }

    private static String firstNonBlank(
        String firstValue,
        String secondValue,
        String thirdValue
    ) {
        if (!String.isBlank(firstValue)) {
            return firstValue;
        }

        if (!String.isBlank(secondValue)) {
            return secondValue;
        }

        return thirdValue;
    }

    private static String safeKeyPart(String value) {
        return String.isBlank(value) ? '-' : value.trim();
    }
}
