public inherited sharing class SecurityScanStoragePreflightService {
    public static final String STATE_READY = 'Ready';
    public static final String STATE_CONSENT_REQUIRED = 'ConsentRequired';
    public static final String STATE_BLOCKED = 'Blocked';
    public static final String STATE_UNAVAILABLE = 'Unavailable';

    private static final String LABEL_CAPACITY_AVAILABLE = 'Capacity available';
    private static final String LABEL_CONSENT_REQUIRED = 'Replacement consent required';
    private static final String LABEL_SCAN_BLOCKED = 'Scan blocked';
    private static final String LABEL_PREFLIGHT_UNAVAILABLE = 'Storage preflight unavailable';
    private static final Integer MAX_PUBLIC_SCAN_COUNT = 1000;
    private static final Integer SCOPED_SCAN_QUERY_LIMIT = 1001;
    private static final Decimal MAX_SAFE_STORAGE_MB = 2147483647;
    @TestVisible
    private static final Integer ORG_LIMIT_USAGE_GRANULARITY_CORRECTION_MB = 1;
    @TestVisible
    private static final Integer CUSTOM_OBJECT_STORAGE_KB = 2;
    @TestVisible
    private static final Integer KB_PER_MB = 1024;
    @TestVisible
    private static final Integer CONNECTED_APP_ROWS_PER_RETAINED_APP = 3;
    @TestVisible
    private static final Integer APEX_DML_ROWS_PER_TRANSACTION = 10000;
    @TestVisible
    private static final Integer CONNECTED_APP_TRANSACTION_FIXED_DML_ROWS = 3;
    @TestVisible
    private static final Integer FIXED_SCAN_AND_SOURCE_ORG_ROWS = 2;
    @TestVisible
    private static final Integer SCANNER_FAMILY_STATUS_ROWS = SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        .size();
    @TestVisible
    private static final Integer MAX_SBS_CONTROL_OUTCOME_ROWS = SecuritySbsControlOutcomeWriterService.MAX_CONTROL_COUNT;
    @TestVisible
    private static final Integer MAX_TOOLING_PREFLIGHT_STATUS_ROWS = 1;
    @TestVisible
    private static final Integer MAX_CONNECTED_APP_RETENTION_LIMIT =
        (APEX_DML_ROWS_PER_TRANSACTION -
        CONNECTED_APP_TRANSACTION_FIXED_DML_ROWS) /
        CONNECTED_APP_ROWS_PER_RETAINED_APP;

    private static final String UNPROVED_BOUND_MESSAGE = 'Storage preflight is unavailable because a safe replacement-size bound has not been proved. No scan was queued and no evidence was deleted.';
    private static final String CONSENT_MESSAGE = 'Storage preflight found that an existing retained scan tree must be deleted before a replacement can start. The old evidence becomes unavailable immediately after deletion. The replacement scan may fail, and a failed replacement may leave no completed comparison baseline. Continue only if you explicitly consent to this deletion and replacement attempt.';
    private static final String INSUFFICIENT_STORAGE_MESSAGE = 'Insufficient Salesforce data storage for the selected scan. No scan was queued. Free Salesforce data storage or select a lower evidence level before retrying.';

    @TestVisible
    private static StorageCapacityProvider storageCapacityProvider = new StorageCapacityProvider();
    @TestVisible
    private static CurrentStateProvider currentStateProvider = new CurrentStateProvider();
    @TestVisible
    private static CoexistenceBoundProvider coexistenceBoundProvider = new CoexistenceBoundProvider();
    @TestVisible
    private static SbsOutcomeRowReservationProvider sbsOutcomeRowReservationProvider = new SbsOutcomeRowReservationProvider();

    public class StoragePreflightResponse {
        @AuraEnabled
        public String state;
        @AuraEnabled
        public String classification;
        @AuraEnabled
        public String evidenceDetailLevel;
        @AuraEnabled
        public Integer completedTreeCap;
        @AuraEnabled
        public Integer retainedCompletedTreeCount;
        @AuraEnabled
        public Integer retainedFailedTreeCount;
        @AuraEnabled
        public Integer boundedDeletionCandidateCount;
        @AuraEnabled
        public String storageStateLabel;
        @AuraEnabled
        public String message;
        @AuraEnabled
        public Boolean requiresExplicitConsent;
        @AuraEnabled
        public Boolean scheduledExecutionAllowed;
    }

    public class ScanCapacityDecision {
        public String state;
        public String message;
        public Integer connectedAppRetentionLimit;
        public Integer fixedScanRows;
    }

    private class CapacityEvaluationResult {
        StoragePreflightResponse response;
        Integer connectedAppRetentionLimit;
        Integer fixedScanRows;
    }

    @TestVisible
    private class CurrentStateSnapshot {
        @TestVisible
        private String classification;
        @TestVisible
        private String evidenceDetailLevel;
        @TestVisible
        private Integer retainedCompletedTreeCount;
        @TestVisible
        private Integer retainedFailedTreeCount;
        @TestVisible
        private Integer boundedDeletionCandidateCount;
        @TestVisible
        private Boolean activeScanPresent;
        @TestVisible
        private Boolean available;
    }

    @TestVisible
    private class CoexistenceBoundSnapshot {
        Boolean proved;
        Boolean coexistenceSafe;
        Boolean replacementSafeAfterDeletion;
        Integer connectedAppRetentionLimit;
        Integer fixedScanRows;

        @TestVisible
        private CoexistenceBoundSnapshot(
            Boolean proved,
            Boolean coexistenceSafe,
            Boolean replacementSafeAfterDeletion
        ) {
            this.proved = proved;
            this.coexistenceSafe = coexistenceSafe;
            this.replacementSafeAfterDeletion = replacementSafeAfterDeletion;
        }

        @TestVisible
        private CoexistenceBoundSnapshot(
            Boolean proved,
            Boolean coexistenceSafe,
            Boolean replacementSafeAfterDeletion,
            Integer connectedAppRetentionLimit,
            Integer fixedScanRows
        ) {
            this(proved, coexistenceSafe, replacementSafeAfterDeletion);
            this.connectedAppRetentionLimit = connectedAppRetentionLimit;
            this.fixedScanRows = fixedScanRows;
        }
    }

    @TestVisible
    private class StorageCapacitySnapshot {
        @TestVisible
        Boolean available;
        @TestVisible
        Decimal maxStorageMb;
        @TestVisible
        Decimal usedStorageMb;
        @TestVisible
        Decimal conservativeAvailableStorageMb;
    }

    @TestVisible
    private class ScannerRowBound {
        @TestVisible
        String scannerKey;
        @TestVisible
        Integer metricRows;
        @TestVisible
        Integer findingRows;
        @TestVisible
        Integer detailRows;
        @TestVisible
        Integer assetUsageRows;
        @TestVisible
        Integer assetRows;
        @TestVisible
        Integer assetSourceRows;
        @TestVisible
        Integer assetSnapshotRows;

        private ScannerRowBound(
            String scannerKey,
            Integer metricRows,
            Integer findingRows,
            Integer detailRows,
            Integer assetUsageRows,
            Integer assetRows,
            Integer assetSourceRows,
            Integer assetSnapshotRows
        ) {
            this.scannerKey = scannerKey;
            this.metricRows = metricRows;
            this.findingRows = findingRows;
            this.detailRows = detailRows;
            this.assetUsageRows = assetUsageRows;
            this.assetRows = assetRows;
            this.assetSourceRows = assetSourceRows;
            this.assetSnapshotRows = assetSnapshotRows;
        }

        @TestVisible
        private Integer totalNewRows() {
            return metricRows +
                findingRows +
                detailRows +
                assetUsageRows +
                assetRows +
                assetSourceRows +
                assetSnapshotRows;
        }
    }

    @TestVisible
    private class ExecutionSegmentRowBound {
        @TestVisible
        List<String> scannerKeys = new List<String>();
        @TestVisible
        Integer sourceBoundRows;
        @TestVisible
        Integer boundedRows;
        @TestVisible
        Boolean includesToolingStatus;
        @TestVisible
        Boolean includesCompletionRows;
    }

    @TestVisible
    private virtual class StorageCapacityProvider {
        protected virtual StorageCapacitySnapshot loadDataStorageCapacity() {
            Map<String, System.OrgLimit> orgLimits = System.OrgLimits.getMap();
            if (
                orgLimits == null ||
                !orgLimits.containsKey('DataStorageMB') ||
                orgLimits.get('DataStorageMB') == null
            ) {
                return null;
            }

            System.OrgLimit dataStorageLimit = orgLimits.get('DataStorageMB');
            StorageCapacitySnapshot snapshot = new StorageCapacitySnapshot();
            snapshot.maxStorageMb = Decimal.valueOf(
                String.valueOf(dataStorageLimit.getLimit())
            );
            snapshot.usedStorageMb = Decimal.valueOf(
                String.valueOf(dataStorageLimit.getValue())
            );
            return snapshot;
        }
    }

    @TestVisible
    private virtual with sharing class CurrentStateProvider {
        protected virtual SecurityObservatorySettingsService.EffectiveSettings loadEffectiveSettings() {
            return SecurityObservatorySettingsService.getEffectiveSettings();
        }

        protected virtual String loadCurrentOrgId() {
            return UserInfo.getOrganizationId();
        }

        protected virtual List<Id> loadMatchingSourceOrgIds(
            String currentOrgId
        ) {
            List<Id> sourceOrgIds = new List<Id>();
            for (Security_Source_Org__c sourceOrg : [
                SELECT Id
                FROM Security_Source_Org__c
                WHERE Org_Id__c = :currentOrgId
                WITH USER_MODE
                LIMIT 2
            ]) {
                sourceOrgIds.add(sourceOrg.Id);
            }
            return sourceOrgIds;
        }

        protected virtual List<Security_Scan__c> loadSourceAwareScans(
            Id sourceOrgId
        ) {
            Set<String> relevantStatuses = scopedScanStatuses();
            return [
                SELECT ScanStatus__c
                FROM Security_Scan__c
                WHERE
                    Source_Org__c = :sourceOrgId
                    AND ScanStatus__c IN :relevantStatuses
                WITH USER_MODE
                ORDER BY CreatedDate ASC, Id ASC
                LIMIT :SCOPED_SCAN_QUERY_LIMIT
            ];
        }

        protected virtual List<Security_Scan__c> loadLegacyScans(
            String currentOrgId
        ) {
            Set<String> relevantStatuses = scopedScanStatuses();
            return [
                SELECT ScanStatus__c
                FROM Security_Scan__c
                WHERE
                    Source_Org__c = NULL
                    AND SourceOrgId__c = :currentOrgId
                    AND ScanStatus__c IN :relevantStatuses
                WITH USER_MODE
                ORDER BY CreatedDate ASC, Id ASC
                LIMIT :SCOPED_SCAN_QUERY_LIMIT
            ];
        }

        protected virtual CurrentStateSnapshot loadCurrentState() {
            try {
                SecurityObservatorySettingsService.EffectiveSettings settings = loadEffectiveSettings();
                if (settings == null) {
                    return unavailableCurrentState();
                }

                String currentOrgId = loadCurrentOrgId();
                if (String.isBlank(currentOrgId)) {
                    return unavailableCurrentState();
                }

                List<Id> sourceOrgIds = loadMatchingSourceOrgIds(currentOrgId);
                if (sourceOrgIds == null || sourceOrgIds.size() > 1) {
                    return unavailableCurrentState();
                }

                List<Security_Scan__c> scopedScans;
                if (sourceOrgIds.size() == 1 && sourceOrgIds[0] != null) {
                    scopedScans = loadSourceAwareScans(sourceOrgIds[0]);
                    if (scopedScans == null) {
                        return unavailableCurrentState();
                    }
                } else {
                    scopedScans = new List<Security_Scan__c>();
                }

                if (scopedScans.isEmpty()) {
                    scopedScans = loadLegacyScans(currentOrgId);
                }

                return buildCurrentStateSnapshot(settings, scopedScans);
            } catch (Exception ignoredException) {
                return unavailableCurrentState();
            }
        }
    }

    @TestVisible
    private virtual class CoexistenceBoundProvider {
        protected virtual CoexistenceBoundSnapshot evaluate(
            CurrentStateSnapshot currentState,
            SecurityScanRetentionPolicyService.RetentionPolicyResult policy,
            Decimal maxStorageMb,
            Decimal conservativeAvailableStorageMb,
            List<String> scannerKeys
        ) {
            Integer fixedScanRows = resolveFixedScanRows(
                policy == null ? null : policy.evidenceDetailLevel,
                scannerKeys
            );
            if (
                fixedScanRows == null ||
                conservativeAvailableStorageMb == null ||
                conservativeAvailableStorageMb < 0
            ) {
                return new CoexistenceBoundSnapshot(false, false, false);
            }

            Decimal conservativeAvailableKb =
                conservativeAvailableStorageMb * KB_PER_MB;
            Decimal fixedScanKb = fixedScanRows * CUSTOM_OBJECT_STORAGE_KB;
            Decimal remainingConnectedAppKb =
                conservativeAvailableKb - fixedScanKb;
            if (remainingConnectedAppKb < 0) {
                return new CoexistenceBoundSnapshot(
                    true,
                    false,
                    false,
                    0,
                    fixedScanRows
                );
            }

            Decimal connectedAppKbPerRetainedApp =
                CONNECTED_APP_ROWS_PER_RETAINED_APP * CUSTOM_OBJECT_STORAGE_KB;
            Decimal rawRetentionLimit = (remainingConnectedAppKb /
                connectedAppKbPerRetainedApp)
                .setScale(0, System.RoundingMode.FLOOR);
            Integer connectedAppRetentionLimit = rawRetentionLimit >=
                MAX_CONNECTED_APP_RETENTION_LIMIT
                ? MAX_CONNECTED_APP_RETENTION_LIMIT
                : Integer.valueOf(String.valueOf(rawRetentionLimit));

            return new CoexistenceBoundSnapshot(
                true,
                true,
                false,
                connectedAppRetentionLimit,
                fixedScanRows
            );
        }
    }

    @TestVisible
    private virtual class SbsOutcomeRowReservationProvider {
        protected virtual Integer loadReservedOutcomeRows() {
            return SecuritySbsScanStampService.resolveCurrentControlOutcomeRowReservation();
        }
    }

    public static StoragePreflightResponse evaluateManual() {
        return evaluate(false, defaultScannerKeys()).response;
    }

    public static StoragePreflightResponse evaluateScheduled() {
        return evaluate(true, defaultScannerKeys()).response;
    }

    public static ScanCapacityDecision evaluateForScanStart(Boolean scheduled) {
        return evaluateForScanStart(scheduled, defaultScannerKeys());
    }

    public static ScanCapacityDecision evaluateForScanStart(
        Boolean scheduled,
        List<String> scannerKeys
    ) {
        CapacityEvaluationResult evaluation = evaluate(
            scheduled == true,
            scannerKeys
        );
        ScanCapacityDecision decision = new ScanCapacityDecision();
        decision.state = evaluation.response.state;
        decision.message = evaluation.response.message;
        decision.connectedAppRetentionLimit = evaluation.connectedAppRetentionLimit;
        decision.fixedScanRows = evaluation.fixedScanRows;
        return decision;
    }

    public static ScanCapacityDecision recheckStampedSbsCapacity(
        String evidenceDetailLevel,
        List<String> scannerKeys,
        Integer stampedSbsOutcomeRowReservation
    ) {
        ScanCapacityDecision decision = new ScanCapacityDecision();
        StorageCapacitySnapshot capacitySnapshot = loadStorageCapacitySafely();
        Integer fixedScanRows = resolveFixedScanRows(
            evidenceDetailLevel,
            scannerKeys,
            normaliseSbsOutcomeRowReservation(stampedSbsOutcomeRowReservation)
        );
        decision.fixedScanRows = fixedScanRows;

        if (
            capacitySnapshot == null ||
            capacitySnapshot.available != true ||
            capacitySnapshot.conservativeAvailableStorageMb == null ||
            fixedScanRows == null
        ) {
            decision.state = STATE_UNAVAILABLE;
            decision.message = UNPROVED_BOUND_MESSAGE;
            return decision;
        }

        Decimal remainingConnectedAppKb =
            capacitySnapshot.conservativeAvailableStorageMb * KB_PER_MB -
            fixedScanRows * CUSTOM_OBJECT_STORAGE_KB;
        if (remainingConnectedAppKb < 0) {
            decision.state = STATE_BLOCKED;
            decision.message = INSUFFICIENT_STORAGE_MESSAGE;
            decision.connectedAppRetentionLimit = 0;
            return decision;
        }

        Decimal connectedAppKbPerRetainedApp =
            CONNECTED_APP_ROWS_PER_RETAINED_APP * CUSTOM_OBJECT_STORAGE_KB;
        Decimal rawRetentionLimit = (remainingConnectedAppKb /
            connectedAppKbPerRetainedApp)
            .setScale(0, System.RoundingMode.FLOOR);
        decision.connectedAppRetentionLimit = rawRetentionLimit >=
            MAX_CONNECTED_APP_RETENTION_LIMIT
            ? MAX_CONNECTED_APP_RETENTION_LIMIT
            : Integer.valueOf(String.valueOf(rawRetentionLimit));
        decision.state = STATE_READY;
        decision.message = 'Storage preflight confirmed the stamped SBS outcome bound.';
        return decision;
    }

    public static Integer getMaxConnectedAppRetentionLimit() {
        return MAX_CONNECTED_APP_RETENTION_LIMIT;
    }

    public static Integer getConnectedAppRowsPerRetainedApp() {
        return CONNECTED_APP_ROWS_PER_RETAINED_APP;
    }

    private static CapacityEvaluationResult evaluate(
        Boolean scheduled,
        List<String> scannerKeys
    ) {
        CurrentStateSnapshot currentState = loadCurrentStateSafely();
        if (!isValidCurrentState(currentState)) {
            return capacityEvaluation(
                unavailableResponse(
                    null,
                    null,
                    'Storage preflight is unavailable because retained scan state could not be validated safely. No scan was queued and no evidence was deleted.'
                ),
                null
            );
        }

        SecurityScanRetentionPolicyService.RetentionPolicyResult policy = SecurityScanRetentionPolicyService.resolve(
            currentState.classification,
            currentState.evidenceDetailLevel
        );
        if (policy.available != true) {
            return capacityEvaluation(
                unavailableResponse(
                    policy,
                    currentState,
                    'Storage preflight is unavailable because the retention policy could not be validated safely. No scan was queued and no evidence was deleted.'
                ),
                null
            );
        }

        if (currentState.activeScanPresent == true) {
            return capacityEvaluation(
                buildResponse(
                    STATE_BLOCKED,
                    policy,
                    currentState,
                    0,
                    LABEL_SCAN_BLOCKED,
                    'A Security Observatory scan is already queued or running. No scan was queued and no evidence was deleted.'
                ),
                null
            );
        }

        StorageCapacitySnapshot capacitySnapshot = loadStorageCapacitySafely();
        if (capacitySnapshot.available != true) {
            return capacityEvaluation(
                unavailableResponse(
                    policy,
                    currentState,
                    'Storage preflight is unavailable because native Salesforce data-storage capacity could not be validated safely. No scan was queued and no evidence was deleted.'
                ),
                null
            );
        }

        if (!retainDurableStorageMaxSafely(capacitySnapshot.maxStorageMb)) {
            return capacityEvaluation(
                unavailableResponse(
                    policy,
                    currentState,
                    'Storage preflight is unavailable because durable Salesforce storage-capacity context could not be retained safely. No scan was queued and no evidence was deleted.'
                ),
                null
            );
        }

        if (capacitySnapshot.conservativeAvailableStorageMb <= 0) {
            return capacityEvaluation(
                buildResponse(
                    STATE_BLOCKED,
                    policy,
                    currentState,
                    0,
                    LABEL_SCAN_BLOCKED,
                    INSUFFICIENT_STORAGE_MESSAGE
                ),
                null
            );
        }

        CoexistenceBoundSnapshot boundSnapshot = loadCoexistenceBoundSafely(
            currentState,
            policy,
            capacitySnapshot,
            scannerKeys
        );
        if (boundSnapshot == null || boundSnapshot.proved != true) {
            return capacityEvaluation(
                unavailableResponse(
                    policy,
                    currentState,
                    UNPROVED_BOUND_MESSAGE
                ),
                null
            );
        }

        if (boundSnapshot.coexistenceSafe == true) {
            return capacityEvaluation(
                buildResponse(
                    STATE_READY,
                    policy,
                    currentState,
                    0,
                    LABEL_CAPACITY_AVAILABLE,
                    'Storage preflight confirmed that retained evidence and a replacement can coexist safely. No evidence was deleted.'
                ),
                boundSnapshot
            );
        }

        if (
            boundSnapshot.fixedScanRows != null &&
            boundSnapshot.replacementSafeAfterDeletion != true
        ) {
            return capacityEvaluation(
                buildResponse(
                    STATE_BLOCKED,
                    policy,
                    currentState,
                    0,
                    LABEL_SCAN_BLOCKED,
                    INSUFFICIENT_STORAGE_MESSAGE
                ),
                boundSnapshot
            );
        }

        Integer boundedCandidateCount = boundSnapshot.replacementSafeAfterDeletion ==
            true &&
            currentState.boundedDeletionCandidateCount == 1
            ? 1
            : 0;

        if (boundedCandidateCount == 1 && scheduled != true) {
            return capacityEvaluation(
                buildResponse(
                    STATE_CONSENT_REQUIRED,
                    policy,
                    currentState,
                    1,
                    LABEL_CONSENT_REQUIRED,
                    CONSENT_MESSAGE
                ),
                boundSnapshot
            );
        }

        if (boundedCandidateCount == 1) {
            return capacityEvaluation(
                buildResponse(
                    STATE_BLOCKED,
                    policy,
                    currentState,
                    1,
                    LABEL_SCAN_BLOCKED,
                    'Scheduled scan was blocked because replacement consent would be required. No scan was queued and no evidence was deleted.'
                ),
                boundSnapshot
            );
        }

        return capacityEvaluation(
            buildResponse(
                STATE_BLOCKED,
                policy,
                currentState,
                0,
                LABEL_SCAN_BLOCKED,
                'Scan blocked because safe coexistence was not proved and no bounded replacement candidate is available. No scan was queued and no evidence was deleted.'
            ),
            boundSnapshot
        );
    }

    private static CapacityEvaluationResult capacityEvaluation(
        StoragePreflightResponse response,
        CoexistenceBoundSnapshot boundSnapshot
    ) {
        CapacityEvaluationResult result = new CapacityEvaluationResult();
        result.response = response;
        result.connectedAppRetentionLimit = boundSnapshot == null
            ? null
            : boundSnapshot.connectedAppRetentionLimit;
        result.fixedScanRows = boundSnapshot == null
            ? null
            : boundSnapshot.fixedScanRows;
        return result;
    }

    @TestVisible
    private static Integer resolveFixedScanRows(String evidenceDetailLevel) {
        return resolveFixedScanRows(evidenceDetailLevel, defaultScannerKeys());
    }

    @TestVisible
    private static Integer resolveFixedScanRows(
        String evidenceDetailLevel,
        List<String> scannerKeys
    ) {
        return resolveFixedScanRows(
            evidenceDetailLevel,
            scannerKeys,
            resolveSbsOutcomeRowReservation()
        );
    }

    private static Integer resolveFixedScanRows(
        String evidenceDetailLevel,
        List<String> scannerKeys,
        Integer sbsOutcomeRowReservation
    ) {
        if (!isSupportedEvidenceDetailLevel(evidenceDetailLevel)) {
            return null;
        }
        if (scannerKeys == null || scannerKeys.isEmpty()) {
            return null;
        }

        List<ExecutionSegmentRowBound> segmentBounds = buildExecutionSegmentRowBounds(
            evidenceDetailLevel,
            scannerKeys,
            sbsOutcomeRowReservation
        );
        if (segmentBounds == null || segmentBounds.isEmpty()) {
            return null;
        }

        // Source-org and scan creation happen before SecurityScanQueueable.
        // Every other maximum is applied to the real Queueable segment where
        // the corresponding NEW rows can be persisted successfully.
        Integer fixedRows = FIXED_SCAN_AND_SOURCE_ORG_ROWS;
        for (ExecutionSegmentRowBound segmentBound : segmentBounds) {
            fixedRows += segmentBound.boundedRows;
        }
        return fixedRows;
    }

    @TestVisible
    private static List<ExecutionSegmentRowBound> buildExecutionSegmentRowBounds(
        String evidenceDetailLevel,
        List<String> scannerKeys
    ) {
        return buildExecutionSegmentRowBounds(
            evidenceDetailLevel,
            scannerKeys,
            resolveSbsOutcomeRowReservation()
        );
    }

    private static List<ExecutionSegmentRowBound> buildExecutionSegmentRowBounds(
        String evidenceDetailLevel,
        List<String> scannerKeys,
        Integer sbsOutcomeRowReservation
    ) {
        if (!isSupportedEvidenceDetailLevel(evidenceDetailLevel)) {
            return null;
        }
        if (scannerKeys == null || scannerKeys.isEmpty()) {
            return null;
        }

        Map<String, ScannerRowBound> boundsByScanner = buildScannerRowBounds(
            evidenceDetailLevel
        );
        Set<String> seenScannerKeys = new Set<String>();
        List<String> selectedScannerKeys = new List<String>();
        for (String scannerKey : scannerKeys) {
            if (
                String.isBlank(scannerKey) ||
                !boundsByScanner.containsKey(scannerKey)
            ) {
                return null;
            }
            if (seenScannerKeys.add(scannerKey)) {
                selectedScannerKeys.add(scannerKey);
            }
        }

        List<ExecutionSegmentRowBound> result = new List<ExecutionSegmentRowBound>();
        Boolean toolingStatusCounted = false;
        Integer startIndex = 0;
        while (startIndex < selectedScannerKeys.size()) {
            Integer endIndex = SecurityScanQueueable.resolveExecutionSegmentEndIndex(
                selectedScannerKeys,
                startIndex
            );
            ExecutionSegmentRowBound segmentBound = new ExecutionSegmentRowBound();
            Integer sourceBoundRows = 0;

            for (
                Integer scannerIndex = startIndex;
                scannerIndex <= endIndex;
                scannerIndex++
            ) {
                String scannerKey = selectedScannerKeys[scannerIndex];
                segmentBound.scannerKeys.add(scannerKey);
                sourceBoundRows += boundsByScanner
                    .get(scannerKey)
                    .totalNewRows();
                if (
                    toolingStatusCounted != true && isToolingScanner(scannerKey)
                ) {
                    segmentBound.includesToolingStatus = true;
                }
            }

            if (segmentBound.includesToolingStatus == true) {
                sourceBoundRows += MAX_TOOLING_PREFLIGHT_STATUS_ROWS;
                toolingStatusCounted = true;
            } else {
                segmentBound.includesToolingStatus = false;
            }

            if (endIndex == selectedScannerKeys.size() - 1) {
                // Completion owns all family-status rows and one outcome per
                // parser-bounded SBS control. Both execute in the final
                // scanner transaction and are counted only there.
                sourceBoundRows +=
                    SCANNER_FAMILY_STATUS_ROWS +
                    normaliseSbsOutcomeRowReservation(sbsOutcomeRowReservation);
                segmentBound.includesCompletionRows = true;
            } else {
                segmentBound.includesCompletionRows = false;
            }

            segmentBound.sourceBoundRows = sourceBoundRows;
            segmentBound.boundedRows = Math.min(
                sourceBoundRows,
                APEX_DML_ROWS_PER_TRANSACTION
            );
            result.add(segmentBound);
            startIndex = endIndex + 1;
        }

        return result;
    }

    private static Boolean isToolingScanner(String scannerKey) {
        return scannerKey == 'health_check' ||
            scannerKey == 'certificates' ||
            scannerKey == 'named_credentials';
    }

    private static Integer resolveSbsOutcomeRowReservation() {
        try {
            SbsOutcomeRowReservationProvider provider = sbsOutcomeRowReservationProvider ==
                null
                ? new SbsOutcomeRowReservationProvider()
                : sbsOutcomeRowReservationProvider;
            return normaliseSbsOutcomeRowReservation(
                provider.loadReservedOutcomeRows()
            );
        } catch (Exception ignoredException) {
            return MAX_SBS_CONTROL_OUTCOME_ROWS;
        }
    }

    private static Integer normaliseSbsOutcomeRowReservation(
        Integer candidate
    ) {
        return candidate != null &&
            candidate >= 0 &&
            candidate <= MAX_SBS_CONTROL_OUTCOME_ROWS
            ? candidate
            : MAX_SBS_CONTROL_OUTCOME_ROWS;
    }

    @TestVisible
    private static Map<String, ScannerRowBound> buildScannerRowBounds(
        String evidenceDetailLevel
    ) {
        Map<String, ScannerRowBound> result = new Map<String, ScannerRowBound>();
        if (!isSupportedEvidenceDetailLevel(evidenceDetailLevel)) {
            return result;
        }

        Boolean balancedOrEverything =
            evidenceDetailLevel == 'Balanced' ||
            evidenceDetailLevel == 'Everything';
        Boolean everything = evidenceDetailLevel == 'Everything';
        Boolean topIssues = SecurityObservatoryExposurePolicy.isTopIssues(
            evidenceDetailLevel
        );
        Integer topIssuesRetainedRowCap = SecurityObservatoryExposurePolicy.getRetainedRowLimit(
            evidenceDetailLevel,
            APEX_DML_ROWS_PER_TRANSACTION
        );

        // Each entry is a maximum of NEW custom-object rows from production
        // persistence paths. Detail/finding/usage caps are the scanner source
        // caps; inventory assets/sources are bounded by their source queries.
        // Connected App inventory rows are excluded here and priced as 3 * Z.
        addScannerRowBound(result, 'connected_apps', 1, 0, 1, 0, 0, 0, 0);
        addScannerRowBound(
            result,
            'oauth_tokens',
            5,
            topIssues ? topIssuesRetainedRowCap : 1000,
            topIssues ? topIssuesRetainedRowCap : 1001,
            topIssues ? topIssuesRetainedRowCap : 8000,
            topIssues ? 0 : 50000,
            topIssues ? 0 : 50000,
            0
        );
        addScannerRowBound(
            result,
            'user_security',
            8,
            topIssues ? topIssuesRetainedRowCap : 1000,
            topIssues ? topIssuesRetainedRowCap : 1000,
            0,
            0,
            0,
            0
        );
        addScannerRowBound(
            result,
            'auth_sessions',
            11,
            1,
            topIssues ? topIssuesRetainedRowCap : 1000,
            0,
            0,
            0,
            0
        );
        addScannerRowBound(
            result,
            'login_history',
            9,
            2,
            topIssues ? topIssuesRetainedRowCap : 1000,
            0,
            0,
            0,
            0
        );
        addScannerRowBound(
            result,
            'identity_policy_drift',
            4,
            3,
            topIssues ? topIssuesRetainedRowCap : 1000,
            0,
            0,
            0,
            0
        );
        addScannerRowBound(
            result,
            'delegated_admin',
            7,
            topIssues ? topIssuesRetainedRowCap : 10002,
            topIssues ? topIssuesRetainedRowCap : 1000,
            0,
            0,
            0,
            0
        );
        addScannerRowBound(
            result,
            'login_access',
            4,
            2,
            topIssues ? topIssuesRetainedRowCap : 1000,
            0,
            0,
            0,
            0
        );
        addScannerRowBound(
            result,
            'health_check',
            4,
            topIssues ? topIssuesRetainedRowCap : 1000,
            topIssues ? topIssuesRetainedRowCap : 1000,
            0,
            0,
            0,
            0
        );
        addScannerRowBound(
            result,
            'certificates',
            4,
            topIssues ? topIssuesRetainedRowCap : 1000,
            topIssues ? topIssuesRetainedRowCap : 2000,
            0,
            0,
            0,
            0
        );
        addScannerRowBound(
            result,
            'named_credentials',
            6,
            topIssues ? topIssuesRetainedRowCap : 1000,
            topIssues ? topIssuesRetainedRowCap : 3000,
            0,
            0,
            0,
            0
        );
        addScannerRowBound(
            result,
            'site_exposure',
            6,
            topIssues ? topIssuesRetainedRowCap : 1000,
            topIssues ? topIssuesRetainedRowCap : 3000,
            0,
            0,
            0,
            0
        );
        addScannerRowBound(
            result,
            'api_access',
            6,
            3,
            topIssues ? topIssuesRetainedRowCap : 1000,
            0,
            0,
            0,
            0
        );
        addScannerRowBound(
            result,
            'external_endpoints',
            9,
            topIssues ? topIssuesRetainedRowCap : 200,
            topIssues ? topIssuesRetainedRowCap : 1000,
            0,
            topIssues ? 0 : 25000,
            topIssues ? 0 : 25000,
            0
        );
        addScannerRowBound(
            result,
            'setup_audit',
            7,
            4,
            topIssues ? topIssuesRetainedRowCap : 1000,
            0,
            0,
            0,
            0
        );
        addScannerRowBound(
            result,
            'data_exfiltration',
            7,
            topIssues ? topIssuesRetainedRowCap : 200,
            topIssues ? topIssuesRetainedRowCap : 1000,
            0,
            0,
            0,
            0
        );
        addScannerRowBound(
            result,
            'permission_risk',
            6,
            topIssues ? topIssuesRetainedRowCap : 200,
            topIssues ? topIssuesRetainedRowCap : 1000,
            0,
            0,
            0,
            0
        );
        addScannerRowBound(
            result,
            'package_licences',
            4,
            topIssues ? topIssuesRetainedRowCap : 100000,
            topIssues ? 0 : 101000,
            everything
                ? SecurityLicenceAssignmentCaptureService.MAX_ASSIGNMENT_ROWS_PER_FAMILY
                : 0,
            topIssues ? 0 : 50000,
            topIssues ? 0 : 50000,
            0
        );
        addScannerRowBound(
            result,
            'permission_set_licences',
            4,
            topIssues ? topIssuesRetainedRowCap : 100001,
            topIssues ? 0 : 101000,
            everything
                ? SecurityLicenceAssignmentCaptureService.MAX_ASSIGNMENT_ROWS_PER_FAMILY
                : 0,
            topIssues ? 0 : 50000,
            topIssues ? 0 : 50000,
            0
        );
        addScannerRowBound(
            result,
            'salesforce_user_licences',
            2,
            topIssues ? topIssuesRetainedRowCap : 50000,
            topIssues ? 0 : 101000,
            everything
                ? SecurityLicenceAssignmentCaptureService.MAX_ASSIGNMENT_ROWS_PER_FAMILY
                : 0,
            topIssues ? 0 : 50000,
            topIssues ? 0 : 50000,
            0
        );
        return result;
    }

    private static void addScannerRowBound(
        Map<String, ScannerRowBound> target,
        String scannerKey,
        Integer metricRows,
        Integer findingRows,
        Integer detailRows,
        Integer assetUsageRows,
        Integer assetRows,
        Integer assetSourceRows,
        Integer assetSnapshotRows
    ) {
        target.put(
            scannerKey,
            new ScannerRowBound(
                scannerKey,
                metricRows,
                findingRows,
                detailRows,
                assetUsageRows,
                assetRows,
                assetSourceRows,
                assetSnapshotRows
            )
        );
    }

    private static Boolean isSupportedEvidenceDetailLevel(String value) {
        return value == 'TopIssues' ||
            value == 'Balanced' ||
            value == 'Everything';
    }

    @TestVisible
    private static List<String> defaultScannerKeys() {
        return SecurityScanQueueable.getFullScanScannerKeys();
    }

    private static CurrentStateSnapshot loadCurrentStateSafely() {
        try {
            CurrentStateProvider provider = currentStateProvider == null
                ? new CurrentStateProvider()
                : currentStateProvider;
            return provider.loadCurrentState();
        } catch (Exception ignoredException) {
            return unavailableCurrentState();
        }
    }

    private static CoexistenceBoundSnapshot loadCoexistenceBoundSafely(
        CurrentStateSnapshot currentState,
        SecurityScanRetentionPolicyService.RetentionPolicyResult policy,
        StorageCapacitySnapshot capacitySnapshot,
        List<String> scannerKeys
    ) {
        try {
            CoexistenceBoundProvider provider = coexistenceBoundProvider == null
                ? new CoexistenceBoundProvider()
                : coexistenceBoundProvider;
            return provider.evaluate(
                currentState,
                policy,
                capacitySnapshot.maxStorageMb,
                capacitySnapshot.conservativeAvailableStorageMb,
                scannerKeys
            );
        } catch (Exception ignoredException) {
            return null;
        }
    }

    private static StorageCapacitySnapshot loadStorageCapacitySafely() {
        try {
            StorageCapacityProvider provider = storageCapacityProvider == null
                ? new StorageCapacityProvider()
                : storageCapacityProvider;
            return validateStorageCapacity(provider.loadDataStorageCapacity());
        } catch (Exception ignoredException) {
            return unavailableStorageCapacity();
        }
    }

    private static Boolean retainDurableStorageMaxSafely(Decimal maxStorageMb) {
        try {
            SecuritySourceOrgService.retainDataStorageMaxMb(maxStorageMb);
            return true;
        } catch (Exception ignoredException) {
            return false;
        }
    }

    @TestVisible
    private static StorageCapacitySnapshot validateStorageCapacity(
        StorageCapacitySnapshot rawSnapshot
    ) {
        if (
            rawSnapshot == null ||
            !isSafeWholeMegabyteValue(rawSnapshot.maxStorageMb) ||
            !isSafeWholeMegabyteValue(rawSnapshot.usedStorageMb) ||
            rawSnapshot.usedStorageMb > rawSnapshot.maxStorageMb
        ) {
            return unavailableStorageCapacity();
        }

        StorageCapacitySnapshot result = new StorageCapacitySnapshot();
        result.available = true;
        result.maxStorageMb = rawSnapshot.maxStorageMb;
        result.usedStorageMb = rawSnapshot.usedStorageMb;

        // OrgLimits exposes DataStorageMB usage in whole MB even when Setup
        // can show fractional use. Subtracting one additional MB is a
        // measurement-granularity correction, not a discretionary reserve.
        Decimal correctedAvailableMb =
            result.maxStorageMb -
            result.usedStorageMb -
            ORG_LIMIT_USAGE_GRANULARITY_CORRECTION_MB;
        result.conservativeAvailableStorageMb = correctedAvailableMb < 0
            ? 0
            : correctedAvailableMb;
        return result;
    }

    private static Boolean isSafeWholeMegabyteValue(Decimal value) {
        return value != null &&
            value >= 0 &&
            value <= MAX_SAFE_STORAGE_MB &&
            value == value.setScale(0);
    }

    private static CurrentStateSnapshot buildCurrentStateSnapshot(
        SecurityObservatorySettingsService.EffectiveSettings settings,
        List<Security_Scan__c> scopedScans
    ) {
        if (
            settings == null ||
            scopedScans == null ||
            scopedScans.size() > MAX_PUBLIC_SCAN_COUNT
        ) {
            return unavailableCurrentState();
        }

        CurrentStateSnapshot result = new CurrentStateSnapshot();
        result.classification = settings.orgClassification;
        result.evidenceDetailLevel = settings.exposureLevel;
        result.retainedCompletedTreeCount = 0;
        result.retainedFailedTreeCount = 0;
        result.boundedDeletionCandidateCount = 0;
        result.activeScanPresent = false;

        for (Security_Scan__c scan : scopedScans) {
            if (scan == null || String.isBlank(scan.ScanStatus__c)) {
                return unavailableCurrentState();
            }

            if (
                scan.ScanStatus__c.equals('Completed') ||
                scan.ScanStatus__c.equals('Completed With Warnings')
            ) {
                result.retainedCompletedTreeCount++;
                result.boundedDeletionCandidateCount = 1;
            } else if (
                scan.ScanStatus__c.equals('Failed') ||
                scan.ScanStatus__c.equals('Error')
            ) {
                result.retainedFailedTreeCount++;
            } else if (
                scan.ScanStatus__c.equals('Queued') ||
                scan.ScanStatus__c.equals('Running')
            ) {
                result.activeScanPresent = true;
            } else {
                return unavailableCurrentState();
            }
        }

        result.available = true;
        return result;
    }

    private static Boolean isValidCurrentState(
        CurrentStateSnapshot currentState
    ) {
        return currentState != null &&
            currentState.available == true &&
            currentState.retainedCompletedTreeCount != null &&
            currentState.retainedCompletedTreeCount >= 0 &&
            currentState.retainedCompletedTreeCount <= MAX_PUBLIC_SCAN_COUNT &&
            currentState.retainedFailedTreeCount != null &&
            currentState.retainedFailedTreeCount >= 0 &&
            currentState.retainedFailedTreeCount <= MAX_PUBLIC_SCAN_COUNT &&
            (currentState.boundedDeletionCandidateCount == 0 ||
            currentState.boundedDeletionCandidateCount == 1) &&
            currentState.activeScanPresent != null;
    }

    @TestVisible
    private static Set<String> scopedScanStatuses() {
        return new Set<String>{
            'Completed',
            'Completed With Warnings',
            'Failed',
            'Error',
            'Queued',
            'Running'
        };
    }

    private static CurrentStateSnapshot unavailableCurrentState() {
        CurrentStateSnapshot result = new CurrentStateSnapshot();
        result.retainedCompletedTreeCount = 0;
        result.retainedFailedTreeCount = 0;
        result.boundedDeletionCandidateCount = 0;
        result.activeScanPresent = false;
        result.available = false;
        return result;
    }

    private static StorageCapacitySnapshot unavailableStorageCapacity() {
        StorageCapacitySnapshot result = new StorageCapacitySnapshot();
        result.available = false;
        return result;
    }

    private static StoragePreflightResponse unavailableResponse(
        SecurityScanRetentionPolicyService.RetentionPolicyResult policy,
        CurrentStateSnapshot currentState,
        String message
    ) {
        return buildResponse(
            STATE_UNAVAILABLE,
            policy,
            currentState,
            0,
            LABEL_PREFLIGHT_UNAVAILABLE,
            message
        );
    }

    private static StoragePreflightResponse buildResponse(
        String state,
        SecurityScanRetentionPolicyService.RetentionPolicyResult policy,
        CurrentStateSnapshot currentState,
        Integer boundedDeletionCandidateCount,
        String storageStateLabel,
        String message
    ) {
        StoragePreflightResponse response = new StoragePreflightResponse();
        response.state = state;
        response.classification = policy == null
            ? 'Unknown'
            : policy.classification;
        response.evidenceDetailLevel = policy == null
            ? null
            : policy.evidenceDetailLevel;
        response.completedTreeCap = policy == null
            ? null
            : policy.completedTreeCap;
        response.retainedCompletedTreeCount = currentState == null
            ? 0
            : currentState.retainedCompletedTreeCount;
        response.retainedFailedTreeCount = currentState == null
            ? 0
            : currentState.retainedFailedTreeCount;
        response.boundedDeletionCandidateCount = boundedDeletionCandidateCount;
        response.storageStateLabel = storageStateLabel;
        response.message = message;
        response.requiresExplicitConsent = state == STATE_CONSENT_REQUIRED;
        response.scheduledExecutionAllowed = state == STATE_READY;
        return response;
    }

    @TestVisible
    private static void resetProviders() {
        storageCapacityProvider = new StorageCapacityProvider();
        currentStateProvider = new CurrentStateProvider();
        coexistenceBoundProvider = new CoexistenceBoundProvider();
        sbsOutcomeRowReservationProvider = new SbsOutcomeRowReservationProvider();
    }
}
