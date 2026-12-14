public inherited sharing class SecurityScanRetentionCleanupService {
    @TestVisible
    private static final Integer MIN_RETAIN_DAYS = 30;
    @TestVisible
    private static final Integer DEFAULT_MAX_SCANS = 100;
    @TestVisible
    private static final Integer MAX_EXECUTE_SCANS = 200;
    @TestVisible
    private static final Integer MAX_PREVIEW_SCANS = 1000;
    @TestVisible
    private static final Integer MAX_CANDIDATES = 200;
    @TestVisible
    private static final Integer MAX_WARNINGS = 20;
    @TestVisible
    private static final Integer DEFAULT_MAX_COMPLETED_SCANS_TO_KEEP = 3;
    @TestVisible
    private static final Integer MAX_AGGRESSIVE_SCANNED_SCANS = 1000;
    @TestVisible
    private static final Integer MAX_SYNCHRONOUS_AGGRESSIVE_DELETE_ROWS = 8000;
    private static final Integer FINAL_RETENTION_STATE_DML_ROWS = 1;
    @TestVisible
    private static final Integer MAX_RECOVERY_FAILED_SCAN_IDS = 10;
    @TestVisible
    private static final Integer MAX_RECOVERY_FAILED_SCANS_PER_SCOPE = 1000;
    @TestVisible
    private static final Integer MAX_RECOVERY_FAILED_SCAN_ROWS = 10000;
    @TestVisible
    private static Integer aggressiveSynchronousDeleteRowLimitOverride;
    @TestVisible
    private static Integer synchronousDeleteDmlHeadroomOverride;
    @TestVisible
    private static RuntimeRetentionOutcome lastRuntimeCompletedRetentionOutcomeForTest;
    @TestVisible
    private static RuntimeRetentionOutcome lastRuntimeFailedRetentionOutcomeForTest;
    @TestVisible
    private static RuntimeRetentionOutcome lastRuntimeRecoveryRetentionOutcomeForTest;
    @TestVisible
    private static String lastRuntimeCompletedClassificationForTest;
    @TestVisible
    private static String lastRuntimeCompletedEvidenceDetailForTest;
    @TestVisible
    private static Integer lastRuntimeCompletedConfiguredMaximumForTest;

    private static final String RUNTIME_RETENTION_COMPLETE_MESSAGE = 'Runtime retention enforcement completed.';
    private static final String RUNTIME_RETENTION_UNAVAILABLE_MESSAGE = 'Runtime retention enforcement was not attempted because the policy context was unavailable.';
    private static final String RUNTIME_RETENTION_INCOMPLETE_MESSAGE = 'Runtime retention enforcement is incomplete because the bounded cleanup could not be completed safely.';
    private static final String RUNTIME_RETENTION_DEFERRED_MESSAGE = 'Runtime retention enforcement was deferred because the bounded synchronous cleanup limit was exceeded.';
    private static final String RUNTIME_RECOVERY_RETENTION_UNAVAILABLE_MESSAGE = 'Runtime retention enforcement was not attempted because the recovered scan scope could not be resolved safely.';
    private static final String PRE_START_CLEANUP_READY_MESSAGE = 'Completed evidence is within the effective retention maximum. Scan start may continue.';
    private static final String PRE_START_CLEANUP_COMPLETE_MESSAGE = 'Required completed evidence cleanup finished. Scan start may continue.';
    private static final String PRE_START_CLEANUP_UNAVAILABLE_MESSAGE = 'Scan start is unavailable because the completed evidence retention context could not be validated safely.';
    private static final String PRE_START_CLEANUP_BLOCKED_MESSAGE = 'Scan start is blocked because completed evidence cleanup could not be completed safely. Try again or contact your Salesforce administrator.';
    private static final String PRE_START_CLEANUP_LIMIT_BLOCKED_MESSAGE = 'Scan start is blocked because completed evidence cleanup exceeds the bounded synchronous limit. Use the approved retention cleanup process before trying again.';
    private static final String AGGRESSIVE_RETENTION_CLIENT_CAP_WARNING = 'The supplied retention value was ignored because aggressive retention uses the authoritative server-owned completed-scan policy.';
    private static final String AGGRESSIVE_RETENTION_POLICY_UNAVAILABLE_WARNING = 'Aggressive retention is unavailable because the current retention policy could not be resolved safely. No candidates were selected and no records were deleted.';
    private static final String AGGRESSIVE_RETENTION_TRUNCATED_WARNING = 'Aggressive retention is unavailable because the complete retained scope could not be evaluated safely. No candidates were selected and no records were deleted.';
    private static final String AGGRESSIVE_RETENTION_INCOMPLETE_MESSAGE = 'Aggressive retention cleanup is incomplete because the candidate set could not be deleted safely. All attempted deletions were rolled back.';
    private static final String AGGRESSIVE_RETENTION_DEFERRED_MESSAGE = 'Aggressive retention cleanup is Deferred and incomplete because the candidate set cannot be completed safely in this request. No records were deleted.';

    private static final String OBJECT_SCAN_DETAIL = 'Security_Scan_Detail__c';
    private static final String OBJECT_METRIC = 'Security_Metric__c';
    private static final String OBJECT_FINDING = 'Security_Finding__c';
    private static final String OBJECT_ASSET_SNAPSHOT = 'Security_Asset_Snapshot__c';
    private static final String OBJECT_ASSET_USAGE = 'Security_Asset_Usage__c';
    private static final String OBJECT_ASSET_SOURCE = 'Security_Asset_Source__c';
    private static final String OBJECT_SCAN = 'Security_Scan__c';
    private static final String OBJECT_ASSET = 'Security_Asset__c';

    @TestVisible
    private static final Set<String> SUCCESSFUL_SCAN_STATUSES = new Set<String>{
        'Completed',
        'Completed With Warnings'
    };

    private static final Set<String> FAILED_SCAN_STATUSES = new Set<String>{
        'Failed',
        'Error'
    };

    private static final Set<String> REVIEWED_FINDING_STATUSES = new Set<String>{
        'Reviewed',
        'Accepted Risk',
        'False Positive',
        'Needs Action',
        'Resolved'
    };

    private static final Set<String> TERMINAL_SCAN_STATUS_KEYS = new Set<String>{
        'completed',
        'completedwithwarnings',
        'failed',
        'error'
    };

    @TestVisible
    private static Map<String, Set<Id>> simulatedDeleteFailuresByObjectName = new Map<String, Set<Id>>();
    @TestVisible
    private static List<String> deleteOrderLog = new List<String>();
    @TestVisible
    private static List<Integer> observedChildQueryRowLimitsForTest = new List<Integer>();
    @TestVisible
    private static RecoveryFailedScanProvider recoveryFailedScanProvider = new RecoveryFailedScanProvider();
    @TestVisible
    private static AggressiveRetentionPolicyContextProvider aggressiveRetentionPolicyContextProvider = new AggressiveRetentionPolicyContextProvider();

    public class CleanupResult {
        @AuraEnabled
        public Id sourceOrgId;
        @AuraEnabled
        public Integer retainDays;
        @AuraEnabled
        public Integer maxScans;
        @AuraEnabled
        public Boolean previewOnly;
        @AuraEnabled
        public Integer candidateScanCount;
        @AuraEnabled
        public Integer scanDeleteCount;
        @AuraEnabled
        public Integer detailDeleteCount;
        @AuraEnabled
        public Integer metricDeleteCount;
        @AuraEnabled
        public Integer findingDeleteCount;
        @AuraEnabled
        public Integer assetSnapshotDeleteCount;
        @AuraEnabled
        public Integer assetUsageDeleteCount;
        @AuraEnabled
        public Integer assetSourceDeleteCount;
        @AuraEnabled
        public Integer preservedScanCount;
        @AuraEnabled
        public Integer skippedScanCount;
        @AuraEnabled
        public Boolean truncatedInput;
        @AuraEnabled
        public List<CleanupCandidate> candidates;
        @AuraEnabled
        public List<String> warnings;
    }

    public class CleanupCandidate {
        @AuraEnabled
        public Id scanId;
        @AuraEnabled
        public String scanName;
        @AuraEnabled
        public Datetime createdDate;
        @AuraEnabled
        public Datetime scanStartedAt;
        @AuraEnabled
        public String scanStatus;
        @AuraEnabled
        public Id sourceOrgId;
        @AuraEnabled
        public Boolean preserved;
        @AuraEnabled
        public String preservationReason;
        @AuraEnabled
        public Integer childRowCount;
        @AuraEnabled
        public Boolean wouldDelete;
    }

    public class RetentionPreviewResult {
        @AuraEnabled
        public Id sourceOrgId;
        @AuraEnabled
        public String sourceOrgExternalId;
        @AuraEnabled
        public Integer maxCompletedScansToKeep;
        @AuraEnabled
        public Boolean policyAvailable;
        @AuraEnabled
        public Boolean previewOnly;
        @AuraEnabled
        public Boolean executionConfirmed;
        @AuraEnabled
        public Boolean confirmationRequired;
        @AuraEnabled
        public Boolean requiresBatch;
        @AuraEnabled
        public Boolean truncatedInput;
        @AuraEnabled
        public Id batchJobId;
        @AuraEnabled
        public Integer retainedScanCount;
        @AuraEnabled
        public Integer candidateScanCount;
        @AuraEnabled
        public Integer retentionCompletedScanCap;
        @AuraEnabled
        public Integer retainedCompletedScanCount;
        @AuraEnabled
        public Integer cleanupCandidateCompletedScanCount;
        @AuraEnabled
        public Integer retentionFailedScanCap;
        @AuraEnabled
        public Integer retainedFailedScanCount;
        @AuraEnabled
        public Integer cleanupCandidateFailedScanCount;
        @AuraEnabled
        public Integer retainedEvidenceRowCount;
        @AuraEnabled
        public Integer candidateEvidenceRowCount;
        @AuraEnabled
        public List<RetainedScanResult> retainedScans;
        @AuraEnabled
        public List<CandidateScanResult> candidateScans;
        @AuraEnabled
        public Map<String, Integer> retainedRowsByObject;
        @AuraEnabled
        public Map<String, Integer> candidateRowsByObject;
        @AuraEnabled
        public Map<String, Integer> deleteCountsByObject;
        @AuraEnabled
        public Map<String, Integer> deletedCountsByObject;
        @AuraEnabled
        public Map<String, Integer> skippedCountsByObject;
        @AuraEnabled
        public List<String> warnings;
    }

    public class RetainedScanResult {
        @AuraEnabled
        public Id scanId;
        @AuraEnabled
        public String scanName;
        @AuraEnabled
        public Datetime completedAt;
        @AuraEnabled
        public String reason;
    }

    public class CandidateScanResult {
        @AuraEnabled
        public Id scanId;
        @AuraEnabled
        public String scanName;
        @AuraEnabled
        public Datetime completedAt;
        @AuraEnabled
        public String reason;
    }

    public class RuntimeRetentionOutcome {
        public String state;
        public Boolean complete;
        public Boolean deferred;
        public Boolean policyAvailable;
        public Integer candidateScanCount;
        public Integer plannedDeleteRowCount;
        public Integer deletedScanCount;
        public String safeMessage;
    }

    public class PreStartCompletedTreeCleanupOutcome {
        public String state;
        public Boolean complete;
        public Boolean policyAvailable;
        public Integer effectiveCompletedTreeCap;
        public Integer existingCompletedTreeCount;
        public Integer requiredDeleteTreeCount;
        public Integer plannedDeleteRowCount;
        public Integer deletedTreeCount;
        public String safeMessage;
    }

    private class CleanupPlan {
        CleanupResult result;
        SourceScope sourceScope;
        Datetime cutoff;
        List<Security_Scan__c> inspectedScans = new List<Security_Scan__c>();
        List<Security_Scan__c> deleteEligibleScans = new List<Security_Scan__c>();
        List<Security_Scan__c> selectedScans = new List<Security_Scan__c>();
        Map<Id, String> suggestedPreservationReasonByScanId = new Map<Id, String>();
        Map<Id, Boolean> preservedByScanId = new Map<Id, Boolean>();
        Map<Id, String> reasonByScanId = new Map<Id, String>();
        Map<Id, Integer> detailCountByScanId = new Map<Id, Integer>();
        Map<Id, Integer> metricCountByScanId = new Map<Id, Integer>();
        Map<Id, Integer> findingCountByScanId = new Map<Id, Integer>();
        Map<Id, Integer> assetSnapshotCountByScanId = new Map<Id, Integer>();
        Map<Id, Integer> assetUsageCountByScanId = new Map<Id, Integer>();
        Map<Id, Integer> totalChildCountByScanId = new Map<Id, Integer>();
    }

    private class AggressiveRetentionPlan {
        RetentionPreviewResult result;
        SourceScope sourceScope;
        List<Security_Scan__c> completedScans = new List<Security_Scan__c>();
        List<Security_Scan__c> failedScans = new List<Security_Scan__c>();
        List<Security_Scan__c> candidateScans = new List<Security_Scan__c>();
        Map<Id, String> retainedReasonByScanId = new Map<Id, String>();
        Map<Id, String> candidateReasonByScanId = new Map<Id, String>();
        Map<Id, Integer> detailCountByScanId = new Map<Id, Integer>();
        Map<Id, Integer> metricCountByScanId = new Map<Id, Integer>();
        Map<Id, Integer> findingCountByScanId = new Map<Id, Integer>();
        Map<Id, Integer> assetSnapshotCountByScanId = new Map<Id, Integer>();
        Map<Id, Integer> assetUsageCountByScanId = new Map<Id, Integer>();
        Map<Id, Integer> reviewedFindingCountByScanId = new Map<Id, Integer>();
    }

    private class RuntimeRetentionPlan {
        Integer maxCompletedScansToKeep = DEFAULT_MAX_COMPLETED_SCANS_TO_KEEP;
        Id protectedCompletedScanId;
        List<Security_Scan__c> completedScans = new List<Security_Scan__c>();
        List<Security_Scan__c> candidateScans = new List<Security_Scan__c>();
    }

    private class RuntimeFailedRetentionPlan {
        Integer maxFailedScansToKeep = SecurityScanRetentionPolicyService.getFailedTreeCap();
        Id protectedFailedScanId;
        List<Security_Scan__c> failedScans = new List<Security_Scan__c>();
        List<Security_Scan__c> candidateScans = new List<Security_Scan__c>();
    }

    @TestVisible
    private virtual with sharing class RecoveryFailedScanProvider {
        protected virtual List<Security_Scan__c> queryRecoveredScans(
            Set<Id> recoveredFailedScanIds
        ) {
            return [
                SELECT
                    Id,
                    Name,
                    CreatedDate,
                    CompletedAt__c,
                    ScanStatus__c,
                    Source_Org__c,
                    SourceOrgId__c
                FROM Security_Scan__c
                WHERE Id IN :recoveredFailedScanIds
                WITH USER_MODE
                ORDER BY Id ASC
            ];
        }

        protected virtual List<Security_Scan__c> queryLookupScopedFailures(
            Set<Id> sourceOrgIds,
            Integer rowLimit
        ) {
            if (sourceOrgIds == null || sourceOrgIds.isEmpty()) {
                return new List<Security_Scan__c>();
            }

            return [
                SELECT
                    Id,
                    Name,
                    CreatedDate,
                    CompletedAt__c,
                    ScanStatus__c,
                    Source_Org__c,
                    SourceOrgId__c
                FROM Security_Scan__c
                WHERE
                    Source_Org__c IN :sourceOrgIds
                    AND ScanStatus__c IN :FAILED_SCAN_STATUSES
                WITH USER_MODE
                ORDER BY
                    CompletedAt__c DESC NULLS LAST,
                    CreatedDate DESC,
                    Id DESC
                LIMIT :rowLimit
            ];
        }

        protected virtual List<Security_Scan__c> queryLegacyScopedFailures(
            Set<String> sourceOrgExternalIds,
            Integer rowLimit
        ) {
            if (
                sourceOrgExternalIds == null || sourceOrgExternalIds.isEmpty()
            ) {
                return new List<Security_Scan__c>();
            }

            return [
                SELECT
                    Id,
                    Name,
                    CreatedDate,
                    CompletedAt__c,
                    ScanStatus__c,
                    Source_Org__c,
                    SourceOrgId__c
                FROM Security_Scan__c
                WHERE
                    Source_Org__c = NULL
                    AND SourceOrgId__c IN :sourceOrgExternalIds
                    AND ScanStatus__c IN :FAILED_SCAN_STATUSES
                WITH USER_MODE
                ORDER BY
                    CompletedAt__c DESC NULLS LAST,
                    CreatedDate DESC,
                    Id DESC
                LIMIT :rowLimit
            ];
        }
    }

    private class RuntimeCompletedScanSortWrapper implements Comparable {
        Security_Scan__c scan;

        RuntimeCompletedScanSortWrapper(Security_Scan__c scan) {
            this.scan = scan;
        }

        public Integer compareTo(Object other) {
            RuntimeCompletedScanSortWrapper otherWrapper = (RuntimeCompletedScanSortWrapper) other;
            Long thisMoment = getRuntimeRetentionMomentMillis(scan);
            Long otherMoment = getRuntimeRetentionMomentMillis(
                otherWrapper.scan
            );

            if (thisMoment > otherMoment) {
                return -1;
            }

            if (thisMoment < otherMoment) {
                return 1;
            }

            String thisId = scan == null ||
                scan.Id == null
                ? ''
                : String.valueOf(scan.Id);
            String otherId = otherWrapper.scan == null ||
                otherWrapper.scan.Id == null
                ? ''
                : String.valueOf(otherWrapper.scan.Id);
            return -1 * thisId.compareTo(otherId);
        }
    }

    private class AggressiveRetentionSettings {
        Boolean policyAvailable = false;
        Integer maxCompletedScansToKeep;
        Integer maxFailedScansToKeep;
    }

    @TestVisible
    private class AggressiveRetentionPolicyContext {
        String orgClassification;
        String evidenceDetailLevel;

        @TestVisible
        private AggressiveRetentionPolicyContext(
            String orgClassification,
            String evidenceDetailLevel
        ) {
            this.orgClassification = orgClassification;
            this.evidenceDetailLevel = evidenceDetailLevel;
        }
    }

    @TestVisible
    private virtual class AggressiveRetentionPolicyContextProvider {
        protected virtual AggressiveRetentionPolicyContext loadPolicyContext() {
            String orgClassification = String.valueOf(
                SecurityOrgClassificationService.getCurrentClassification()
            );
            SecurityObservatorySettingsService.EffectiveSettings effectiveSettings = SecurityObservatorySettingsService.getEffectiveSettings();
            return new AggressiveRetentionPolicyContext(
                orgClassification,
                effectiveSettings == null
                    ? null
                    : effectiveSettings.exposureLevel
            );
        }
    }

    private class SourceScope {
        Id sourceOrgId;
        String sourceOrgExternalId;
        Boolean usingLegacyFallback;
    }

    private class DeleteOutcome {
        Integer successCount = 0;
        Integer failureCount = 0;
        Set<Id> failedScanIds = new Set<Id>();
    }

    public static CleanupResult previewLocalCleanup(
        Integer retainDays,
        Integer maxScans
    ) {
        return buildCleanupResult(
            resolveLocalSourceScope(false),
            retainDays,
            maxScans,
            true
        );
    }

    public static CleanupResult previewCleanup(
        Id sourceOrgId,
        Integer retainDays,
        Integer maxScans
    ) {
        return buildCleanupResult(
            resolveSourceScope(sourceOrgId, false),
            retainDays,
            maxScans,
            true
        );
    }

    public static CleanupResult executeLocalCleanup(
        Integer retainDays,
        Integer maxScans
    ) {
        return buildCleanupResult(
            resolveLocalSourceScope(true),
            retainDays,
            maxScans,
            false
        );
    }

    public static CleanupResult executeCleanup(
        Id sourceOrgId,
        Integer retainDays,
        Integer maxScans
    ) {
        return buildCleanupResult(
            resolveSourceScope(sourceOrgId, true),
            retainDays,
            maxScans,
            false
        );
    }

    public static RetentionPreviewResult previewAggressiveRetention(
        Integer maxCompletedScansToKeep
    ) {
        return buildAggressiveRetentionResult(
            resolveLocalSourceScope(false),
            maxCompletedScansToKeep,
            true,
            false
        );
    }

    public static RetentionPreviewResult executeAggressiveRetention(
        Integer maxCompletedScansToKeep,
        Boolean confirmed
    ) {
        return buildAggressiveRetentionResult(
            resolveLocalSourceScope(confirmed == true),
            maxCompletedScansToKeep,
            false,
            confirmed == true
        );
    }

    public static PreStartCompletedTreeCleanupOutcome cleanupCompletedTreesBeforeScanStart(
        Id authoritativeLocalSourceOrgId,
        String orgClassification,
        String evidenceDetailLevel,
        Integer configuredRetentionMaximum
    ) {
        PreStartCompletedTreeCleanupOutcome outcome = initialisePreStartCompletedTreeCleanupOutcome();
        SecurityScanRetentionPolicyService.RetentionPolicyResult policy = SecurityScanRetentionPolicyService.resolve(
            orgClassification,
            evidenceDetailLevel,
            configuredRetentionMaximum
        );

        if (policy.available != true) {
            return unavailablePreStartCompletedTreeCleanupOutcome(outcome);
        }

        outcome.effectiveCompletedTreeCap = policy.completedTreeCap;
        Integer synchronousDeleteRowLimit = getAggressiveSynchronousDeleteRowLimit();

        try {
            Security_Source_Org__c localSourceOrg = queryAuthoritativeLocalSourceOrgForPreStartCleanup(
                authoritativeLocalSourceOrgId
            );
            if (localSourceOrg == null) {
                return unavailablePreStartCompletedTreeCleanupOutcome(outcome);
            }

            outcome.policyAvailable = true;
            outcome.existingCompletedTreeCount = countCompletedTreesForPreStartCleanup(
                localSourceOrg.Id
            );
            outcome.requiredDeleteTreeCount = Math.max(
                0,
                outcome.existingCompletedTreeCount -
                    outcome.effectiveCompletedTreeCap +
                    1
            );

            if (outcome.requiredDeleteTreeCount == 0) {
                return outcome;
            }

            if (outcome.requiredDeleteTreeCount > synchronousDeleteRowLimit) {
                outcome.plannedDeleteRowCount = outcome.requiredDeleteTreeCount;
                return blockedPreStartCompletedTreeCleanupOutcome(
                    outcome,
                    PRE_START_CLEANUP_LIMIT_BLOCKED_MESSAGE
                );
            }

            List<Security_Scan__c> candidateScans = queryOldestCompletedTreesForPreStartCleanup(
                localSourceOrg.Id,
                outcome.requiredDeleteTreeCount
            );
            if (
                candidateScans.size() != outcome.requiredDeleteTreeCount ||
                !containsOnlySuccessfulCompletedTrees(candidateScans)
            ) {
                return unavailablePreStartCompletedTreeCleanupOutcome(outcome);
            }

            Set<Id> candidateScanIds = new Map<Id, Security_Scan__c>(
                    candidateScans
                )
                .keySet();
            outcome.plannedDeleteRowCount = getPlannedRuntimeRetentionDeleteRows(
                candidateScanIds
            );
            if (outcome.plannedDeleteRowCount > synchronousDeleteRowLimit) {
                return blockedPreStartCompletedTreeCleanupOutcome(
                    outcome,
                    PRE_START_CLEANUP_LIMIT_BLOCKED_MESSAGE
                );
            }

            RuntimeRetentionOutcome cleanupOutcome = initialiseRuntimeRetentionOutcome();
            cleanupOutcome.candidateScanCount = candidateScans.size();
            cleanupOutcome.plannedDeleteRowCount = outcome.plannedDeleteRowCount;
            cleanupOutcome = executeRuntimeRetentionSynchronously(
                candidateScans,
                cleanupOutcome,
                synchronousDeleteRowLimit
            );

            if (cleanupOutcome.complete != true) {
                return blockedPreStartCompletedTreeCleanupOutcome(
                    outcome,
                    PRE_START_CLEANUP_BLOCKED_MESSAGE
                );
            }

            outcome.deletedTreeCount = cleanupOutcome.deletedScanCount;
            outcome.safeMessage = PRE_START_CLEANUP_COMPLETE_MESSAGE;
            return outcome;
        } catch (Exception ignoredException) {
            return unavailablePreStartCompletedTreeCleanupOutcome(outcome);
        }
    }

    public static void enforceV1CompletedScanCapAfterCompletion(
        Id completedScanId
    ) {
        String orgClassification;
        String evidenceDetailLevel;

        try {
            orgClassification = String.valueOf(
                SecurityOrgClassificationService.getCurrentClassification()
            );
            SecurityObservatorySettingsService.EffectiveSettings effectiveSettings = SecurityObservatorySettingsService.getEffectiveSettings();
            evidenceDetailLevel = effectiveSettings == null
                ? null
                : effectiveSettings.exposureLevel;
        } catch (Exception ignoredException) {
            orgClassification = null;
            evidenceDetailLevel = null;
        }

        enforceV1CompletedScanCapAfterCompletion(
            completedScanId,
            orgClassification,
            evidenceDetailLevel
        );
    }

    public static RuntimeRetentionOutcome enforceV1CompletedScanCapAfterCompletion(
        Id completedScanId,
        String orgClassification,
        String evidenceDetailLevel
    ) {
        return enforceV1CompletedScanCapAfterCompletion(
            completedScanId,
            orgClassification,
            evidenceDetailLevel,
            null,
            SecurityScanRetentionPolicyService.resolve(
                orgClassification,
                evidenceDetailLevel
            )
        );
    }

    public static RuntimeRetentionOutcome enforceV1CompletedScanCapAfterCompletion(
        Id completedScanId,
        String orgClassification,
        String evidenceDetailLevel,
        Integer configuredRetentionMaximum
    ) {
        return enforceV1CompletedScanCapAfterCompletion(
            completedScanId,
            orgClassification,
            evidenceDetailLevel,
            configuredRetentionMaximum,
            SecurityScanRetentionPolicyService.resolve(
                orgClassification,
                evidenceDetailLevel,
                configuredRetentionMaximum
            )
        );
    }

    private static RuntimeRetentionOutcome enforceV1CompletedScanCapAfterCompletion(
        Id completedScanId,
        String orgClassification,
        String evidenceDetailLevel,
        Integer configuredRetentionMaximum,
        SecurityScanRetentionPolicyService.RetentionPolicyResult policy
    ) {
        RuntimeRetentionOutcome outcome = initialiseRuntimeRetentionOutcome();
        lastRuntimeCompletedClassificationForTest = orgClassification;
        lastRuntimeCompletedEvidenceDetailForTest = evidenceDetailLevel;
        lastRuntimeCompletedConfiguredMaximumForTest = configuredRetentionMaximum;

        if (
            completedScanId == null ||
            policy == null ||
            policy.available != true
        ) {
            outcome.state = 'Unavailable';
            outcome.complete = false;
            outcome.policyAvailable = false;
            outcome.safeMessage = RUNTIME_RETENTION_UNAVAILABLE_MESSAGE;
            lastRuntimeCompletedRetentionOutcomeForTest = outcome;
            return outcome;
        }

        outcome.policyAvailable = true;
        Security_Scan__c completedScan = queryCompletedScanForRuntimeRetention(
            completedScanId
        );

        if (completedScan == null) {
            lastRuntimeCompletedRetentionOutcomeForTest = outcome;
            return outcome;
        }

        RuntimeRetentionPlan plan = new RuntimeRetentionPlan();
        plan.maxCompletedScansToKeep = policy.completedTreeCap;
        plan.protectedCompletedScanId = completedScanId;
        plan.completedScans = queryCompletedScansForRuntimeRetention(
            completedScan
        );
        plan.candidateScans = selectRuntimeRetentionCandidates(plan);
        outcome = routeRuntimeRetentionCandidates(plan.candidateScans);
        outcome.policyAvailable = true;
        lastRuntimeCompletedRetentionOutcomeForTest = outcome;
        return outcome;
    }

    public static void enforceV1FailedScanCapAfterFailure(Id failedScanId) {
        if (failedScanId == null) {
            return;
        }

        Security_Scan__c failedScan = queryFailedScanForRuntimeRetention(
            failedScanId
        );

        if (failedScan == null) {
            return;
        }

        RuntimeFailedRetentionPlan plan = new RuntimeFailedRetentionPlan();
        plan.protectedFailedScanId = failedScanId;
        plan.failedScans = queryFailedScansForRuntimeRetention(failedScan);
        plan.candidateScans = selectRuntimeFailedRetentionCandidates(plan);
        RuntimeRetentionOutcome outcome = routeRuntimeRetentionCandidates(
            plan.candidateScans
        );
        outcome.policyAvailable = true;
        lastRuntimeFailedRetentionOutcomeForTest = outcome;
    }

    public static RuntimeRetentionOutcome enforceV1FailedScanCapAfterRecovery(
        Set<Id> recoveredFailedScanIds
    ) {
        RuntimeRetentionOutcome outcome = initialiseRuntimeRetentionOutcome();
        Set<Id> boundedRecoveredScanIds = recoveredFailedScanIds == null
            ? new Set<Id>()
            : new Set<Id>(recoveredFailedScanIds);

        if (boundedRecoveredScanIds.isEmpty()) {
            lastRuntimeRecoveryRetentionOutcomeForTest = outcome;
            return outcome;
        }

        if (boundedRecoveredScanIds.size() > MAX_RECOVERY_FAILED_SCAN_IDS) {
            outcome = unavailableRecoveryRetentionOutcome();
            lastRuntimeRecoveryRetentionOutcomeForTest = outcome;
            return outcome;
        }

        try {
            RecoveryFailedScanProvider effectiveProvider = recoveryFailedScanProvider ==
                null
                ? new RecoveryFailedScanProvider()
                : recoveryFailedScanProvider;
            List<Security_Scan__c> recoveredScans = effectiveProvider.queryRecoveredScans(
                boundedRecoveredScanIds
            );

            if (
                recoveredScans == null ||
                recoveredScans.size() != boundedRecoveredScanIds.size()
            ) {
                outcome = unavailableRecoveryRetentionOutcome();
                lastRuntimeRecoveryRetentionOutcomeForTest = outcome;
                return outcome;
            }

            Set<Id> sourceOrgIds = new Set<Id>();
            Set<String> sourceOrgExternalIds = new Set<String>();
            Set<String> recoveredScopeKeys = new Set<String>();

            for (Security_Scan__c recoveredScan : recoveredScans) {
                if (
                    recoveredScan == null ||
                    !FAILED_SCAN_STATUSES.contains(recoveredScan.ScanStatus__c)
                ) {
                    outcome = unavailableRecoveryRetentionOutcome();
                    lastRuntimeRecoveryRetentionOutcomeForTest = outcome;
                    return outcome;
                }

                String scopeKey = getRuntimeFailureSourceScopeKey(
                    recoveredScan
                );
                if (scopeKey == null) {
                    outcome = unavailableRecoveryRetentionOutcome();
                    lastRuntimeRecoveryRetentionOutcomeForTest = outcome;
                    return outcome;
                }

                recoveredScopeKeys.add(scopeKey);
                if (recoveredScan.Source_Org__c != null) {
                    sourceOrgIds.add(recoveredScan.Source_Org__c);
                } else {
                    sourceOrgExternalIds.add(recoveredScan.SourceOrgId__c);
                }
            }

            Integer bulkRowLimit = MAX_RECOVERY_FAILED_SCAN_ROWS + 1;
            List<Security_Scan__c> scopedFailures = new List<Security_Scan__c>();
            scopedFailures.addAll(
                effectiveProvider.queryLookupScopedFailures(
                    sourceOrgIds,
                    bulkRowLimit
                )
            );
            scopedFailures.addAll(
                effectiveProvider.queryLegacyScopedFailures(
                    sourceOrgExternalIds,
                    bulkRowLimit
                )
            );

            if (scopedFailures.size() > MAX_RECOVERY_FAILED_SCAN_ROWS) {
                outcome = unavailableRecoveryRetentionOutcome();
                lastRuntimeRecoveryRetentionOutcomeForTest = outcome;
                return outcome;
            }

            Map<String, List<Security_Scan__c>> failuresByScopeKey = new Map<String, List<Security_Scan__c>>();
            for (Security_Scan__c failedScan : scopedFailures) {
                String scopeKey = getRuntimeFailureSourceScopeKey(failedScan);
                if (
                    scopeKey == null || !recoveredScopeKeys.contains(scopeKey)
                ) {
                    outcome = unavailableRecoveryRetentionOutcome();
                    lastRuntimeRecoveryRetentionOutcomeForTest = outcome;
                    return outcome;
                }

                if (!failuresByScopeKey.containsKey(scopeKey)) {
                    failuresByScopeKey.put(
                        scopeKey,
                        new List<Security_Scan__c>()
                    );
                }
                failuresByScopeKey.get(scopeKey).add(failedScan);
                if (
                    failuresByScopeKey.get(scopeKey).size() >
                    MAX_RECOVERY_FAILED_SCANS_PER_SCOPE
                ) {
                    outcome = unavailableRecoveryRetentionOutcome();
                    lastRuntimeRecoveryRetentionOutcomeForTest = outcome;
                    return outcome;
                }
            }

            List<Security_Scan__c> combinedCandidates = new List<Security_Scan__c>();
            for (String recoveredScopeKey : recoveredScopeKeys) {
                if (!failuresByScopeKey.containsKey(recoveredScopeKey)) {
                    outcome = unavailableRecoveryRetentionOutcome();
                    lastRuntimeRecoveryRetentionOutcomeForTest = outcome;
                    return outcome;
                }

                RuntimeFailedRetentionPlan plan = new RuntimeFailedRetentionPlan();
                plan.protectedFailedScanId = null;
                plan.failedScans = failuresByScopeKey.get(recoveredScopeKey);
                combinedCandidates.addAll(
                    selectRuntimeFailedRetentionCandidates(plan)
                );
            }

            outcome = routeRuntimeRetentionCandidates(combinedCandidates);
            outcome.policyAvailable = true;
        } catch (Exception ignoredException) {
            outcome = unavailableRecoveryRetentionOutcome();
        }

        lastRuntimeRecoveryRetentionOutcomeForTest = outcome;
        return outcome;
    }

    private static RuntimeRetentionOutcome routeRuntimeRetentionCandidates(
        List<Security_Scan__c> candidateScans
    ) {
        RuntimeRetentionOutcome outcome = initialiseRuntimeRetentionOutcome();
        if (candidateScans == null || candidateScans.isEmpty()) {
            return outcome;
        }

        Set<Id> candidateScanIds = new Map<Id, Security_Scan__c>(candidateScans)
            .keySet();
        Integer plannedDeleteRowCount = getPlannedRuntimeRetentionDeleteRows(
            candidateScanIds
        );
        outcome.candidateScanCount = candidateScanIds.size();
        outcome.plannedDeleteRowCount = plannedDeleteRowCount;
        Integer synchronousDeleteRowLimit = getRuntimeSynchronousDeleteRowLimit();

        if (plannedDeleteRowCount > synchronousDeleteRowLimit) {
            outcome.state = 'Deferred';
            outcome.complete = false;
            outcome.deferred = true;
            outcome.safeMessage = RUNTIME_RETENTION_DEFERRED_MESSAGE;
            return outcome;
        }

        return executeRuntimeRetentionSynchronously(
            candidateScans,
            outcome,
            synchronousDeleteRowLimit
        );
    }

    private static CleanupResult buildCleanupResult(
        SourceScope sourceScope,
        Integer retainDays,
        Integer maxScans,
        Boolean previewOnly
    ) {
        CleanupPlan plan = new CleanupPlan();
        plan.sourceScope = sourceScope;
        plan.result = initialiseResult(
            sourceScope == null ? null : sourceScope.sourceOrgId,
            retainDays,
            maxScans,
            previewOnly
        );
        plan.cutoff = System.now().addDays(-plan.result.retainDays);

        if (
            sourceScope == null ||
            (sourceScope.sourceOrgId == null &&
            String.isBlank(sourceScope.sourceOrgExternalId))
        ) {
            addWarning(
                plan.result,
                'No source org scope was resolved for retention cleanup.'
            );
            return plan.result;
        }

        plan.inspectedScans = queryScopedScans(sourceScope, plan.result);
        if (plan.result.sourceOrgId != null) {
            plan.suggestedPreservationReasonByScanId = SecurityScanRetentionBaselineService.getSuggestedPreservationReasonByScanId(
                plan.result.sourceOrgId
            );
        }

        if (plan.inspectedScans.isEmpty()) {
            maybeWarnDeferredAssetSources(sourceScope, plan.result);
            return plan.result;
        }

        classifyScans(plan);
        collectChildCounts(plan);
        maybeWarnDeferredAssetSources(sourceScope, plan.result);
        populateCandidates(plan);
        applyPreviewCounts(plan);

        if (!previewOnly) {
            executeCleanupPlan(plan);
        }

        return plan.result;
    }

    private static RetentionPreviewResult buildAggressiveRetentionResult(
        SourceScope sourceScope,
        Integer maxCompletedScansToKeep,
        Boolean previewOnly,
        Boolean confirmed
    ) {
        AggressiveRetentionPlan plan = new AggressiveRetentionPlan();
        plan.sourceScope = sourceScope;
        plan.result = initialiseAggressiveResult(
            sourceScope,
            previewOnly,
            confirmed
        );

        AggressiveRetentionSettings effectiveSettings = resolveAggressiveRetentionSettings(
            maxCompletedScansToKeep,
            plan.result
        );
        plan.result.maxCompletedScansToKeep = effectiveSettings.maxCompletedScansToKeep;

        if (effectiveSettings.policyAvailable != true) {
            return plan.result;
        }

        if (
            sourceScope == null ||
            (sourceScope.sourceOrgId == null &&
            String.isBlank(sourceScope.sourceOrgExternalId))
        ) {
            addWarning(
                plan.result,
                'No source org scope was resolved for aggressive retention cleanup.'
            );
            return plan.result;
        }

        loadAggressiveScopedScans(plan);

        if (plan.result.truncatedInput == true) {
            addWarning(plan.result, AGGRESSIVE_RETENTION_TRUNCATED_WARNING);
            return plan.result;
        }

        if (plan.completedScans.isEmpty() && plan.failedScans.isEmpty()) {
            maybeWarnDeferredAssetSources(sourceScope, plan.result);
            return plan.result;
        }

        plan.reviewedFindingCountByScanId = queryReviewedFindingCounts(
            getAggressiveScopedScanIds(plan)
        );
        selectAggressiveRetentionScans(plan);
        collectAggressiveChildCounts(plan);
        maybeWarnDeferredAssetSources(sourceScope, plan.result);
        applyAggressiveCounts(plan);
        populateAggressiveScanResults(plan);

        if (!previewOnly) {
            executeAggressiveRetentionPlan(plan, confirmed);
        }

        return plan.result;
    }

    private static Security_Scan__c queryCompletedScanForRuntimeRetention(
        Id completedScanId
    ) {
        List<Security_Scan__c> scans = [
            SELECT
                Id,
                Name,
                CreatedDate,
                CompletedAt__c,
                ScanStatus__c,
                Source_Org__c,
                SourceOrgId__c
            FROM Security_Scan__c
            WHERE
                Id = :completedScanId
                AND ScanStatus__c IN :SUCCESSFUL_SCAN_STATUSES
            WITH USER_MODE
            LIMIT 1
        ];

        return scans.isEmpty() ? null : scans[0];
    }

    private static Security_Source_Org__c queryAuthoritativeLocalSourceOrgForPreStartCleanup(
        Id sourceOrgId
    ) {
        if (sourceOrgId == null) {
            return null;
        }

        String localOrgExternalId = UserInfo.getOrganizationId();
        List<Security_Source_Org__c> sourceOrgs = [
            SELECT Id
            FROM Security_Source_Org__c
            WHERE
                Id = :sourceOrgId
                AND Org_Id__c = :localOrgExternalId
                AND Is_Local__c = TRUE
                AND Is_Active__c = TRUE
            WITH USER_MODE
            LIMIT 1
        ];
        return sourceOrgs.isEmpty() ? null : sourceOrgs[0];
    }

    private static Integer countCompletedTreesForPreStartCleanup(
        Id sourceOrgId
    ) {
        if (sourceOrgId == null) {
            return 0;
        }

        return [
            SELECT COUNT()
            FROM Security_Scan__c
            WHERE
                Source_Org__c = :sourceOrgId
                AND ScanStatus__c IN :SUCCESSFUL_SCAN_STATUSES
            WITH USER_MODE
        ];
    }

    private static List<Security_Scan__c> queryOldestCompletedTreesForPreStartCleanup(
        Id sourceOrgId,
        Integer deleteCount
    ) {
        if (sourceOrgId == null || deleteCount == null || deleteCount <= 0) {
            return new List<Security_Scan__c>();
        }

        return [
            SELECT Id, CreatedDate, CompletedAt__c, ScanStatus__c, Source_Org__c
            FROM Security_Scan__c
            WHERE
                Source_Org__c = :sourceOrgId
                AND ScanStatus__c IN :SUCCESSFUL_SCAN_STATUSES
            WITH USER_MODE
            ORDER BY CompletedAt__c ASC NULLS FIRST, CreatedDate ASC, Id ASC
            LIMIT :deleteCount
        ];
    }

    private static Boolean containsOnlySuccessfulCompletedTrees(
        List<Security_Scan__c> candidateScans
    ) {
        if (candidateScans == null || candidateScans.isEmpty()) {
            return false;
        }

        for (Security_Scan__c candidateScan : candidateScans) {
            if (
                candidateScan == null ||
                candidateScan.Source_Org__c == null ||
                !SUCCESSFUL_SCAN_STATUSES.contains(candidateScan.ScanStatus__c)
            ) {
                return false;
            }
        }

        return true;
    }

    private static Security_Scan__c queryFailedScanForRuntimeRetention(
        Id failedScanId
    ) {
        List<Security_Scan__c> scans = [
            SELECT
                Id,
                Name,
                CreatedDate,
                CompletedAt__c,
                ScanStatus__c,
                Source_Org__c,
                SourceOrgId__c
            FROM Security_Scan__c
            WHERE Id = :failedScanId AND ScanStatus__c IN :FAILED_SCAN_STATUSES
            WITH USER_MODE
            LIMIT 1
        ];

        return scans.isEmpty() ? null : scans[0];
    }

    private static List<Security_Scan__c> queryCompletedScansForRuntimeRetention(
        Security_Scan__c completedScan
    ) {
        if (completedScan == null) {
            return new List<Security_Scan__c>();
        }

        if (completedScan.Source_Org__c != null) {
            Id sourceOrgId = completedScan.Source_Org__c;
            return [
                SELECT
                    Id,
                    Name,
                    CreatedDate,
                    CompletedAt__c,
                    ScanStatus__c,
                    Source_Org__c,
                    SourceOrgId__c
                FROM Security_Scan__c
                WHERE
                    Source_Org__c = :sourceOrgId
                    AND ScanStatus__c IN :SUCCESSFUL_SCAN_STATUSES
                WITH USER_MODE
                ORDER BY
                    CompletedAt__c DESC NULLS LAST,
                    CreatedDate DESC,
                    Id DESC
                LIMIT :MAX_AGGRESSIVE_SCANNED_SCANS
            ];
        }

        if (!String.isBlank(completedScan.SourceOrgId__c)) {
            String sourceOrgExternalId = completedScan.SourceOrgId__c;
            return [
                SELECT
                    Id,
                    Name,
                    CreatedDate,
                    CompletedAt__c,
                    ScanStatus__c,
                    Source_Org__c,
                    SourceOrgId__c
                FROM Security_Scan__c
                WHERE
                    Source_Org__c = NULL
                    AND SourceOrgId__c = :sourceOrgExternalId
                    AND ScanStatus__c IN :SUCCESSFUL_SCAN_STATUSES
                WITH USER_MODE
                ORDER BY
                    CompletedAt__c DESC NULLS LAST,
                    CreatedDate DESC,
                    Id DESC
                LIMIT :MAX_AGGRESSIVE_SCANNED_SCANS
            ];
        }

        return new List<Security_Scan__c>{ completedScan };
    }

    private static List<Security_Scan__c> queryFailedScansForRuntimeRetention(
        Security_Scan__c failedScan
    ) {
        if (failedScan == null) {
            return new List<Security_Scan__c>();
        }

        if (failedScan.Source_Org__c != null) {
            Id sourceOrgId = failedScan.Source_Org__c;
            return [
                SELECT
                    Id,
                    Name,
                    CreatedDate,
                    CompletedAt__c,
                    ScanStatus__c,
                    Source_Org__c,
                    SourceOrgId__c
                FROM Security_Scan__c
                WHERE
                    Source_Org__c = :sourceOrgId
                    AND ScanStatus__c IN :FAILED_SCAN_STATUSES
                WITH USER_MODE
                ORDER BY
                    CompletedAt__c DESC NULLS LAST,
                    CreatedDate DESC,
                    Id DESC
                LIMIT :MAX_AGGRESSIVE_SCANNED_SCANS
            ];
        }

        if (!String.isBlank(failedScan.SourceOrgId__c)) {
            String sourceOrgExternalId = failedScan.SourceOrgId__c;
            return [
                SELECT
                    Id,
                    Name,
                    CreatedDate,
                    CompletedAt__c,
                    ScanStatus__c,
                    Source_Org__c,
                    SourceOrgId__c
                FROM Security_Scan__c
                WHERE
                    Source_Org__c = NULL
                    AND SourceOrgId__c = :sourceOrgExternalId
                    AND ScanStatus__c IN :FAILED_SCAN_STATUSES
                WITH USER_MODE
                ORDER BY
                    CompletedAt__c DESC NULLS LAST,
                    CreatedDate DESC,
                    Id DESC
                LIMIT :MAX_AGGRESSIVE_SCANNED_SCANS
            ];
        }

        return new List<Security_Scan__c>{ failedScan };
    }

    private static List<Security_Scan__c> selectRuntimeRetentionCandidates(
        RuntimeRetentionPlan plan
    ) {
        List<Security_Scan__c> candidates = new List<Security_Scan__c>();

        if (
            plan == null ||
            plan.completedScans == null ||
            plan.completedScans.size() <= plan.maxCompletedScansToKeep
        ) {
            return candidates;
        }

        List<RuntimeCompletedScanSortWrapper> orderedWrappers = new List<RuntimeCompletedScanSortWrapper>();

        for (Security_Scan__c scan : plan.completedScans) {
            orderedWrappers.add(new RuntimeCompletedScanSortWrapper(scan));
        }

        orderedWrappers.sort();

        Set<Id> retainedScanIds = new Set<Id>();
        if (plan.protectedCompletedScanId != null) {
            retainedScanIds.add(plan.protectedCompletedScanId);
        }
        Integer remainingRetentionSlots = Math.max(
            0,
            plan.maxCompletedScansToKeep - retainedScanIds.size()
        );

        for (RuntimeCompletedScanSortWrapper wrapper : orderedWrappers) {
            Security_Scan__c scan = wrapper.scan;
            if (scan == null || retainedScanIds.contains(scan.Id)) {
                continue;
            }

            if (remainingRetentionSlots > 0) {
                retainedScanIds.add(scan.Id);
                remainingRetentionSlots--;
                continue;
            }

            candidates.add(scan);
        }

        return candidates;
    }

    private static List<Security_Scan__c> selectRuntimeFailedRetentionCandidates(
        RuntimeFailedRetentionPlan plan
    ) {
        List<Security_Scan__c> candidates = new List<Security_Scan__c>();

        if (
            plan == null ||
            plan.failedScans == null ||
            plan.failedScans.size() <= plan.maxFailedScansToKeep
        ) {
            return candidates;
        }

        List<RuntimeCompletedScanSortWrapper> orderedWrappers = new List<RuntimeCompletedScanSortWrapper>();

        for (Security_Scan__c scan : plan.failedScans) {
            orderedWrappers.add(new RuntimeCompletedScanSortWrapper(scan));
        }

        orderedWrappers.sort();

        Set<Id> retainedScanIds = new Set<Id>();
        if (plan.protectedFailedScanId != null) {
            retainedScanIds.add(plan.protectedFailedScanId);
        }
        Integer remainingRetentionSlots = Math.max(
            0,
            plan.maxFailedScansToKeep - retainedScanIds.size()
        );

        for (RuntimeCompletedScanSortWrapper wrapper : orderedWrappers) {
            Security_Scan__c scan = wrapper.scan;
            if (scan == null || retainedScanIds.contains(scan.Id)) {
                continue;
            }

            if (remainingRetentionSlots > 0) {
                retainedScanIds.add(scan.Id);
                remainingRetentionSlots--;
                continue;
            }

            candidates.add(scan);
        }

        return candidates;
    }

    private static Long getRuntimeRetentionMomentMillis(Security_Scan__c scan) {
        if (scan == null) {
            return 0;
        }

        Datetime retentionMoment = scan.CompletedAt__c == null
            ? scan.CreatedDate
            : scan.CompletedAt__c;
        return retentionMoment == null ? 0 : retentionMoment.getTime();
    }

    private static Integer getPlannedRuntimeRetentionDeleteRows(
        Set<Id> candidateScanIds
    ) {
        if (candidateScanIds == null || candidateScanIds.isEmpty()) {
            return 0;
        }

        return candidateScanIds.size() +
            sumCounts(
                queryRowCounts(OBJECT_SCAN_DETAIL, candidateScanIds),
                candidateScanIds
            ) +
            sumCounts(
                queryRowCounts(OBJECT_METRIC, candidateScanIds),
                candidateScanIds
            ) +
            sumCounts(
                queryRowCounts(OBJECT_FINDING, candidateScanIds),
                candidateScanIds
            ) +
            sumCounts(
                queryRowCounts(OBJECT_ASSET_SNAPSHOT, candidateScanIds),
                candidateScanIds
            ) +
            sumCounts(
                queryRowCounts(OBJECT_ASSET_USAGE, candidateScanIds),
                candidateScanIds
            );
    }

    private static RuntimeRetentionOutcome executeRuntimeRetentionSynchronously(
        List<Security_Scan__c> candidateScans,
        RuntimeRetentionOutcome outcome,
        Integer synchronousDeleteRowLimit
    ) {
        if (candidateScans == null || candidateScans.isEmpty()) {
            return outcome == null
                ? initialiseRuntimeRetentionOutcome()
                : outcome;
        }

        RuntimeRetentionOutcome effectiveOutcome = outcome == null
            ? initialiseRuntimeRetentionOutcome()
            : outcome;
        Set<Id> selectedScanIds = new Map<Id, Security_Scan__c>(candidateScans)
            .keySet();
        Savepoint cleanupSavepoint = Database.setSavepoint();

        try {
            deleteRecordsAllOrNone(
                queryChildRowsForAggressiveRetention(
                    OBJECT_SCAN_DETAIL,
                    selectedScanIds,
                    synchronousDeleteRowLimit
                ),
                OBJECT_SCAN_DETAIL
            );
            deleteRecordsAllOrNone(
                queryChildRowsForAggressiveRetention(
                    OBJECT_METRIC,
                    selectedScanIds,
                    synchronousDeleteRowLimit
                ),
                OBJECT_METRIC
            );
            deleteRecordsAllOrNone(
                queryChildRowsForAggressiveRetention(
                    OBJECT_FINDING,
                    selectedScanIds,
                    synchronousDeleteRowLimit
                ),
                OBJECT_FINDING
            );
            deleteRecordsAllOrNone(
                queryChildRowsForAggressiveRetention(
                    OBJECT_ASSET_SNAPSHOT,
                    selectedScanIds,
                    synchronousDeleteRowLimit
                ),
                OBJECT_ASSET_SNAPSHOT
            );
            deleteRecordsAllOrNone(
                queryChildRowsForAggressiveRetention(
                    OBJECT_ASSET_USAGE,
                    selectedScanIds,
                    synchronousDeleteRowLimit
                ),
                OBJECT_ASSET_USAGE
            );
            List<SObject> scanRows = new List<SObject>();
            for (Security_Scan__c candidateScan : candidateScans) {
                scanRows.add(candidateScan);
            }
            deleteRecordsAllOrNone(scanRows, OBJECT_SCAN);
            effectiveOutcome.deletedScanCount = candidateScans.size();
            return effectiveOutcome;
        } catch (Exception ignoredException) {
            Database.rollback(cleanupSavepoint);
            effectiveOutcome.state = 'Incomplete';
            effectiveOutcome.complete = false;
            effectiveOutcome.deferred = false;
            effectiveOutcome.deletedScanCount = 0;
            effectiveOutcome.safeMessage = RUNTIME_RETENTION_INCOMPLETE_MESSAGE;
            return effectiveOutcome;
        }
    }

    private static RetentionPreviewResult initialiseAggressiveResult(
        SourceScope sourceScope,
        Boolean previewOnly,
        Boolean confirmed
    ) {
        RetentionPreviewResult result = new RetentionPreviewResult();
        result.sourceOrgId = sourceScope == null
            ? null
            : sourceScope.sourceOrgId;
        result.sourceOrgExternalId = sourceScope == null
            ? null
            : sourceScope.sourceOrgExternalId;
        result.maxCompletedScansToKeep = null;
        result.policyAvailable = false;
        result.previewOnly = previewOnly;
        result.executionConfirmed = confirmed == true;
        result.confirmationRequired = true;
        result.requiresBatch = false;
        result.truncatedInput = false;
        result.batchJobId = null;
        result.retainedScanCount = 0;
        result.candidateScanCount = 0;
        result.retentionCompletedScanCap = null;
        result.retainedCompletedScanCount = 0;
        result.cleanupCandidateCompletedScanCount = 0;
        result.retentionFailedScanCap = null;
        result.retainedFailedScanCount = 0;
        result.cleanupCandidateFailedScanCount = 0;
        result.retainedEvidenceRowCount = 0;
        result.candidateEvidenceRowCount = 0;
        result.retainedScans = new List<RetainedScanResult>();
        result.candidateScans = new List<CandidateScanResult>();
        result.retainedRowsByObject = initialiseObjectCounts();
        result.candidateRowsByObject = initialiseObjectCounts();
        result.deleteCountsByObject = initialiseObjectCounts();
        result.deletedCountsByObject = initialiseObjectCounts();
        result.skippedCountsByObject = initialiseObjectCounts();
        result.warnings = new List<String>();
        return result;
    }

    private static AggressiveRetentionSettings resolveAggressiveRetentionSettings(
        Integer requestedMaxCompletedScansToKeep,
        RetentionPreviewResult result
    ) {
        AggressiveRetentionSettings effectiveSettings = new AggressiveRetentionSettings();
        SecurityScanRetentionPolicyService.RetentionPolicyResult policy;

        try {
            AggressiveRetentionPolicyContextProvider effectiveProvider = aggressiveRetentionPolicyContextProvider ==
                null
                ? new AggressiveRetentionPolicyContextProvider()
                : aggressiveRetentionPolicyContextProvider;
            AggressiveRetentionPolicyContext policyContext = effectiveProvider.loadPolicyContext();
            policy = SecurityScanRetentionPolicyService.resolve(
                policyContext == null ? null : policyContext.orgClassification,
                policyContext == null ? null : policyContext.evidenceDetailLevel
            );
        } catch (Exception ignoredException) {
            policy = null;
        }

        if (
            policy == null ||
            policy.available != true ||
            policy.completedTreeCap == null ||
            policy.completedTreeCap <= 0 ||
            policy.failedTreeCap == null ||
            policy.failedTreeCap <= 0
        ) {
            addWarning(result, AGGRESSIVE_RETENTION_POLICY_UNAVAILABLE_WARNING);
            return effectiveSettings;
        }

        effectiveSettings.policyAvailable = true;
        effectiveSettings.maxCompletedScansToKeep = policy.completedTreeCap;
        effectiveSettings.maxFailedScansToKeep = policy.failedTreeCap;
        result.policyAvailable = true;
        result.retentionCompletedScanCap = policy.completedTreeCap;
        result.retentionFailedScanCap = policy.failedTreeCap;

        if (
            requestedMaxCompletedScansToKeep != null &&
            requestedMaxCompletedScansToKeep != policy.completedTreeCap
        ) {
            addWarning(result, AGGRESSIVE_RETENTION_CLIENT_CAP_WARNING);
        }

        return effectiveSettings;
    }

    private static Map<String, Integer> initialiseObjectCounts() {
        Map<String, Integer> countsByObject = new Map<String, Integer>();
        countsByObject.put(OBJECT_SCAN_DETAIL, 0);
        countsByObject.put(OBJECT_METRIC, 0);
        countsByObject.put(OBJECT_FINDING, 0);
        countsByObject.put(OBJECT_ASSET_SNAPSHOT, 0);
        countsByObject.put(OBJECT_ASSET_USAGE, 0);
        countsByObject.put(OBJECT_ASSET_SOURCE, 0);
        countsByObject.put(OBJECT_ASSET, 0);
        countsByObject.put(OBJECT_SCAN, 0);
        return countsByObject;
    }

    private static void setObjectCount(
        Map<String, Integer> countsByObject,
        String objectApiName,
        Integer countValue
    ) {
        if (countsByObject == null || String.isBlank(objectApiName)) {
            return;
        }

        countsByObject.put(objectApiName, countValue == null ? 0 : countValue);
    }

    private static Integer getObjectCount(
        Map<String, Integer> countsByObject,
        String objectApiName
    ) {
        if (
            countsByObject == null ||
            String.isBlank(objectApiName) ||
            !countsByObject.containsKey(objectApiName)
        ) {
            return 0;
        }

        return countsByObject.get(objectApiName);
    }

    private static void loadAggressiveScopedScans(
        AggressiveRetentionPlan plan
    ) {
        if (plan == null || plan.sourceScope == null) {
            return;
        }

        List<Security_Scan__c> sourceAwareCompletedScans = querySourceAwareCompletedScans(
            plan.sourceScope.sourceOrgId
        );
        List<Security_Scan__c> sourceAwareFailedScans = querySourceAwareFailedScans(
            plan.sourceScope.sourceOrgId
        );

        if (
            hasAggressiveScopedScans(
                sourceAwareCompletedScans,
                sourceAwareFailedScans
            )
        ) {
            plan.completedScans = sourceAwareCompletedScans;
            plan.failedScans = sourceAwareFailedScans;
            applyAggressiveSourceAwareTruncationWarnings(plan);
            return;
        }

        if (String.isBlank(plan.sourceScope.sourceOrgExternalId)) {
            return;
        }

        List<Security_Scan__c> legacyCompletedScans = queryLegacyCompletedScans(
            plan.sourceScope.sourceOrgExternalId
        );
        List<Security_Scan__c> legacyFailedScans = queryLegacyFailedScans(
            plan.sourceScope.sourceOrgExternalId
        );

        if (hasAggressiveScopedScans(legacyCompletedScans, legacyFailedScans)) {
            plan.sourceScope.usingLegacyFallback = true;
            addWarning(
                plan.result,
                'Using isolated legacy aggressive retention scope because matching scans have null Source_Org__c.'
            );
            plan.completedScans = legacyCompletedScans;
            plan.failedScans = legacyFailedScans;
            applyAggressiveLegacyTruncationWarnings(plan);
        }
    }

    private static Boolean hasAggressiveScopedScans(
        List<Security_Scan__c> completedScans,
        List<Security_Scan__c> failedScans
    ) {
        return (completedScans != null && !completedScans.isEmpty()) ||
            (failedScans != null && !failedScans.isEmpty());
    }

    private static void applyAggressiveSourceAwareTruncationWarnings(
        AggressiveRetentionPlan plan
    ) {
        Boolean completedTruncated = hasAdditionalSourceAwareCompletedScans(
            plan.sourceScope.sourceOrgId,
            plan.completedScans
        );
        Boolean failedTruncated = hasAdditionalSourceAwareFailedScans(
            plan.sourceScope.sourceOrgId,
            plan.failedScans
        );
        plan.result.truncatedInput = completedTruncated || failedTruncated;

        if (completedTruncated) {
            addWarning(
                plan.result,
                'Aggressive retention input was truncated to the newest 1000 completed scans in scope.'
            );
        }

        if (failedTruncated) {
            addWarning(
                plan.result,
                'Aggressive retention input was truncated to the newest 1000 failed/error scans in scope.'
            );
        }
    }

    private static void applyAggressiveLegacyTruncationWarnings(
        AggressiveRetentionPlan plan
    ) {
        Boolean completedTruncated = hasAdditionalLegacyCompletedScans(
            plan.sourceScope.sourceOrgExternalId,
            plan.completedScans
        );
        Boolean failedTruncated = hasAdditionalLegacyFailedScans(
            plan.sourceScope.sourceOrgExternalId,
            plan.failedScans
        );
        plan.result.truncatedInput = completedTruncated || failedTruncated;

        if (completedTruncated) {
            addWarning(
                plan.result,
                'Aggressive retention input was truncated to the newest 1000 legacy completed scans in scope.'
            );
        }

        if (failedTruncated) {
            addWarning(
                plan.result,
                'Aggressive retention input was truncated to the newest 1000 legacy failed/error scans in scope.'
            );
        }
    }

    private static List<Security_Scan__c> querySourceAwareCompletedScans(
        Id sourceOrgId
    ) {
        if (sourceOrgId == null) {
            return new List<Security_Scan__c>();
        }

        return [
            SELECT
                Id,
                Name,
                CreatedDate,
                StartedAt__c,
                CompletedAt__c,
                ScanStatus__c,
                Source_Org__c,
                SourceOrgId__c,
                Preserve_From_Retention__c,
                Retention_Baseline_Type__c,
                Retention_Baseline_Key__c,
                Retention_Baseline_Reason__c
            FROM Security_Scan__c
            WHERE
                Source_Org__c = :sourceOrgId
                AND ScanStatus__c IN :SUCCESSFUL_SCAN_STATUSES
            WITH USER_MODE
            ORDER BY
                CompletedAt__c DESC,
                StartedAt__c DESC,
                CreatedDate DESC,
                Id DESC
            LIMIT :MAX_AGGRESSIVE_SCANNED_SCANS
        ];
    }

    private static List<Security_Scan__c> querySourceAwareFailedScans(
        Id sourceOrgId
    ) {
        if (sourceOrgId == null) {
            return new List<Security_Scan__c>();
        }

        return [
            SELECT
                Id,
                Name,
                CreatedDate,
                StartedAt__c,
                CompletedAt__c,
                ScanStatus__c,
                Source_Org__c,
                SourceOrgId__c,
                Preserve_From_Retention__c,
                Retention_Baseline_Type__c,
                Retention_Baseline_Key__c,
                Retention_Baseline_Reason__c
            FROM Security_Scan__c
            WHERE
                Source_Org__c = :sourceOrgId
                AND ScanStatus__c IN :FAILED_SCAN_STATUSES
            WITH USER_MODE
            ORDER BY
                CompletedAt__c DESC,
                StartedAt__c DESC,
                CreatedDate DESC,
                Id DESC
            LIMIT :MAX_AGGRESSIVE_SCANNED_SCANS
        ];
    }

    private static List<Security_Scan__c> queryLegacyCompletedScans(
        String sourceOrgExternalId
    ) {
        if (String.isBlank(sourceOrgExternalId)) {
            return new List<Security_Scan__c>();
        }

        return [
            SELECT
                Id,
                Name,
                CreatedDate,
                StartedAt__c,
                CompletedAt__c,
                ScanStatus__c,
                Source_Org__c,
                SourceOrgId__c,
                Preserve_From_Retention__c,
                Retention_Baseline_Type__c,
                Retention_Baseline_Key__c,
                Retention_Baseline_Reason__c
            FROM Security_Scan__c
            WHERE
                Source_Org__c = NULL
                AND SourceOrgId__c = :sourceOrgExternalId
                AND ScanStatus__c IN :SUCCESSFUL_SCAN_STATUSES
            WITH USER_MODE
            ORDER BY
                CompletedAt__c DESC,
                StartedAt__c DESC,
                CreatedDate DESC,
                Id DESC
            LIMIT :MAX_AGGRESSIVE_SCANNED_SCANS
        ];
    }

    private static List<Security_Scan__c> queryLegacyFailedScans(
        String sourceOrgExternalId
    ) {
        if (String.isBlank(sourceOrgExternalId)) {
            return new List<Security_Scan__c>();
        }

        return [
            SELECT
                Id,
                Name,
                CreatedDate,
                StartedAt__c,
                CompletedAt__c,
                ScanStatus__c,
                Source_Org__c,
                SourceOrgId__c,
                Preserve_From_Retention__c,
                Retention_Baseline_Type__c,
                Retention_Baseline_Key__c,
                Retention_Baseline_Reason__c
            FROM Security_Scan__c
            WHERE
                Source_Org__c = NULL
                AND SourceOrgId__c = :sourceOrgExternalId
                AND ScanStatus__c IN :FAILED_SCAN_STATUSES
            WITH USER_MODE
            ORDER BY
                CompletedAt__c DESC,
                StartedAt__c DESC,
                CreatedDate DESC,
                Id DESC
            LIMIT :MAX_AGGRESSIVE_SCANNED_SCANS
        ];
    }

    private static Boolean hasAdditionalSourceAwareCompletedScans(
        Id sourceOrgId,
        List<Security_Scan__c> scans
    ) {
        if (
            sourceOrgId == null ||
            scans.size() < MAX_AGGRESSIVE_SCANNED_SCANS
        ) {
            return false;
        }

        Security_Scan__c lastScan = scans[scans.size() - 1];

        if (lastScan.CompletedAt__c == null || lastScan.StartedAt__c == null) {
            return true;
        }

        return ![
                SELECT Id
                FROM Security_Scan__c
                WHERE
                    Source_Org__c = :sourceOrgId
                    AND ScanStatus__c IN :SUCCESSFUL_SCAN_STATUSES
                    AND (CompletedAt__c < :lastScan.CompletedAt__c
                    OR (CompletedAt__c = :lastScan.CompletedAt__c
                    AND StartedAt__c < :lastScan.StartedAt__c)
                    OR (CompletedAt__c = :lastScan.CompletedAt__c
                    AND StartedAt__c = :lastScan.StartedAt__c
                    AND CreatedDate < :lastScan.CreatedDate)
                    OR (CompletedAt__c = :lastScan.CompletedAt__c
                    AND StartedAt__c = :lastScan.StartedAt__c
                    AND CreatedDate = :lastScan.CreatedDate
                    AND Id < :lastScan.Id))
                WITH USER_MODE
                LIMIT 1
            ]
            .isEmpty();
    }

    private static Boolean hasAdditionalSourceAwareFailedScans(
        Id sourceOrgId,
        List<Security_Scan__c> scans
    ) {
        if (
            sourceOrgId == null ||
            scans == null ||
            scans.size() < MAX_AGGRESSIVE_SCANNED_SCANS
        ) {
            return false;
        }

        Security_Scan__c lastScan = scans[scans.size() - 1];

        if (lastScan.CompletedAt__c == null || lastScan.StartedAt__c == null) {
            return true;
        }

        return ![
                SELECT Id
                FROM Security_Scan__c
                WHERE
                    Source_Org__c = :sourceOrgId
                    AND ScanStatus__c IN :FAILED_SCAN_STATUSES
                    AND (CompletedAt__c < :lastScan.CompletedAt__c
                    OR (CompletedAt__c = :lastScan.CompletedAt__c
                    AND StartedAt__c < :lastScan.StartedAt__c)
                    OR (CompletedAt__c = :lastScan.CompletedAt__c
                    AND StartedAt__c = :lastScan.StartedAt__c
                    AND CreatedDate < :lastScan.CreatedDate)
                    OR (CompletedAt__c = :lastScan.CompletedAt__c
                    AND StartedAt__c = :lastScan.StartedAt__c
                    AND CreatedDate = :lastScan.CreatedDate
                    AND Id < :lastScan.Id))
                WITH USER_MODE
                LIMIT 1
            ]
            .isEmpty();
    }

    private static Boolean hasAdditionalLegacyCompletedScans(
        String sourceOrgExternalId,
        List<Security_Scan__c> scans
    ) {
        if (
            String.isBlank(sourceOrgExternalId) ||
            scans.size() < MAX_AGGRESSIVE_SCANNED_SCANS
        ) {
            return false;
        }

        Security_Scan__c lastScan = scans[scans.size() - 1];

        if (lastScan.CompletedAt__c == null || lastScan.StartedAt__c == null) {
            return true;
        }

        return ![
                SELECT Id
                FROM Security_Scan__c
                WHERE
                    Source_Org__c = NULL
                    AND SourceOrgId__c = :sourceOrgExternalId
                    AND ScanStatus__c IN :SUCCESSFUL_SCAN_STATUSES
                    AND (CompletedAt__c < :lastScan.CompletedAt__c
                    OR (CompletedAt__c = :lastScan.CompletedAt__c
                    AND StartedAt__c < :lastScan.StartedAt__c)
                    OR (CompletedAt__c = :lastScan.CompletedAt__c
                    AND StartedAt__c = :lastScan.StartedAt__c
                    AND CreatedDate < :lastScan.CreatedDate)
                    OR (CompletedAt__c = :lastScan.CompletedAt__c
                    AND StartedAt__c = :lastScan.StartedAt__c
                    AND CreatedDate = :lastScan.CreatedDate
                    AND Id < :lastScan.Id))
                WITH USER_MODE
                LIMIT 1
            ]
            .isEmpty();
    }

    private static Boolean hasAdditionalLegacyFailedScans(
        String sourceOrgExternalId,
        List<Security_Scan__c> scans
    ) {
        if (
            String.isBlank(sourceOrgExternalId) ||
            scans == null ||
            scans.size() < MAX_AGGRESSIVE_SCANNED_SCANS
        ) {
            return false;
        }

        Security_Scan__c lastScan = scans[scans.size() - 1];

        if (lastScan.CompletedAt__c == null || lastScan.StartedAt__c == null) {
            return true;
        }

        return ![
                SELECT Id
                FROM Security_Scan__c
                WHERE
                    Source_Org__c = NULL
                    AND SourceOrgId__c = :sourceOrgExternalId
                    AND ScanStatus__c IN :FAILED_SCAN_STATUSES
                    AND (CompletedAt__c < :lastScan.CompletedAt__c
                    OR (CompletedAt__c = :lastScan.CompletedAt__c
                    AND StartedAt__c < :lastScan.StartedAt__c)
                    OR (CompletedAt__c = :lastScan.CompletedAt__c
                    AND StartedAt__c = :lastScan.StartedAt__c
                    AND CreatedDate < :lastScan.CreatedDate)
                    OR (CompletedAt__c = :lastScan.CompletedAt__c
                    AND StartedAt__c = :lastScan.StartedAt__c
                    AND CreatedDate = :lastScan.CreatedDate
                    AND Id < :lastScan.Id))
                WITH USER_MODE
                LIMIT 1
            ]
            .isEmpty();
    }

    private static void selectAggressiveRetentionScans(
        AggressiveRetentionPlan plan
    ) {
        if (plan == null) {
            return;
        }

        selectAggressiveRetentionStatusGroup(
            plan,
            plan.completedScans,
            plan.result.maxCompletedScansToKeep,
            'Completed scan retained inside the effective completed-scan policy.',
            'Older completed scan outside the effective completed-scan policy.'
        );

        selectAggressiveRetentionStatusGroup(
            plan,
            plan.failedScans,
            plan.result.retentionFailedScanCap,
            'Failed/error scan retained inside the independent failed/error policy.',
            'Older failed/error scan outside the independent failed/error policy.'
        );
    }

    private static void selectAggressiveRetentionStatusGroup(
        AggressiveRetentionPlan plan,
        List<Security_Scan__c> scans,
        Integer retainedCount,
        String retainedReason,
        String candidateReason
    ) {
        if (plan == null || scans == null || scans.isEmpty()) {
            return;
        }

        List<RuntimeCompletedScanSortWrapper> orderedWrappers = new List<RuntimeCompletedScanSortWrapper>();

        for (Security_Scan__c scan : scans) {
            orderedWrappers.add(new RuntimeCompletedScanSortWrapper(scan));
        }

        orderedWrappers.sort();

        for (Integer index = 0; index < orderedWrappers.size(); index++) {
            Security_Scan__c scan = orderedWrappers[index].scan;

            if (index < retainedCount) {
                addRetainedScan(plan, scan, retainedReason);
                continue;
            }

            plan.candidateScans.add(scan);
            plan.candidateReasonByScanId.put(
                scan.Id,
                getAggressiveCandidateReason(scan, candidateReason)
            );
        }
    }

    private static void addRetainedScan(
        AggressiveRetentionPlan plan,
        Security_Scan__c scan,
        String reason
    ) {
        if (
            plan == null ||
            scan == null ||
            plan.retainedReasonByScanId.containsKey(scan.Id)
        ) {
            return;
        }

        plan.retainedReasonByScanId.put(scan.Id, reason);
    }

    private static String getAggressiveCandidateReason(
        Security_Scan__c scan,
        String defaultReason
    ) {
        if (scan != null && FAILED_SCAN_STATUSES.contains(scan.ScanStatus__c)) {
            return defaultReason;
        }

        if (isAnyRetentionMarker(scan)) {
            return 'Older completed scan outside the effective completed-scan policy; baseline markers do not override retention.';
        }

        return defaultReason;
    }

    private static Boolean isAnyRetentionMarker(Security_Scan__c scan) {
        return scan != null &&
            (scan.Preserve_From_Retention__c == true ||
            !String.isBlank(scan.Retention_Baseline_Type__c) ||
            !String.isBlank(scan.Retention_Baseline_Key__c));
    }

    private static void collectAggressiveChildCounts(
        AggressiveRetentionPlan plan
    ) {
        Set<Id> scopedScanIds = getAggressiveScopedScanIds(plan);

        if (scopedScanIds.isEmpty()) {
            return;
        }

        plan.detailCountByScanId = queryRowCounts(
            OBJECT_SCAN_DETAIL,
            scopedScanIds
        );
        plan.metricCountByScanId = queryRowCounts(OBJECT_METRIC, scopedScanIds);
        plan.findingCountByScanId = queryRowCounts(
            OBJECT_FINDING,
            scopedScanIds
        );
        plan.assetSnapshotCountByScanId = queryRowCounts(
            OBJECT_ASSET_SNAPSHOT,
            scopedScanIds
        );
        plan.assetUsageCountByScanId = queryRowCounts(
            OBJECT_ASSET_USAGE,
            scopedScanIds
        );
    }

    private static void applyAggressiveCounts(AggressiveRetentionPlan plan) {
        Set<Id> retainedScanIds = plan.retainedReasonByScanId.keySet();
        Set<Id> candidateScanIds = new Map<Id, Security_Scan__c>(
                plan.candidateScans
            )
            .keySet();
        Set<Id> completedScanIds = new Map<Id, Security_Scan__c>(
                plan.completedScans
            )
            .keySet();
        Set<Id> failedScanIds = new Map<Id, Security_Scan__c>(plan.failedScans)
            .keySet();
        Set<Id> retainedCompletedScanIds = new Set<Id>(retainedScanIds);
        retainedCompletedScanIds.retainAll(completedScanIds);
        Set<Id> candidateCompletedScanIds = new Set<Id>(candidateScanIds);
        candidateCompletedScanIds.retainAll(completedScanIds);
        Set<Id> retainedFailedScanIds = new Set<Id>(retainedScanIds);
        retainedFailedScanIds.retainAll(failedScanIds);
        Set<Id> candidateFailedScanIds = new Set<Id>(candidateScanIds);
        candidateFailedScanIds.retainAll(failedScanIds);
        Integer retainedDetailCount = sumCounts(
            plan.detailCountByScanId,
            retainedScanIds
        );
        Integer retainedMetricCount = sumCounts(
            plan.metricCountByScanId,
            retainedScanIds
        );
        Integer retainedFindingCount = sumCounts(
            plan.findingCountByScanId,
            retainedScanIds
        );
        Integer retainedAssetSnapshotCount = sumCounts(
            plan.assetSnapshotCountByScanId,
            retainedScanIds
        );
        Integer retainedAssetUsageCount = sumCounts(
            plan.assetUsageCountByScanId,
            retainedScanIds
        );
        Integer candidateDetailCount = sumCounts(
            plan.detailCountByScanId,
            candidateScanIds
        );
        Integer candidateMetricCount = sumCounts(
            plan.metricCountByScanId,
            candidateScanIds
        );
        Integer candidateFindingCount = sumCounts(
            plan.findingCountByScanId,
            candidateScanIds
        );
        Integer candidateAssetSnapshotCount = sumCounts(
            plan.assetSnapshotCountByScanId,
            candidateScanIds
        );
        Integer candidateAssetUsageCount = sumCounts(
            plan.assetUsageCountByScanId,
            candidateScanIds
        );

        plan.result.retainedScanCount = plan.retainedReasonByScanId.size();
        plan.result.candidateScanCount = plan.candidateScans.size();
        plan.result.retentionCompletedScanCap = plan.result.maxCompletedScansToKeep;
        plan.result.retainedCompletedScanCount = retainedCompletedScanIds.size();
        plan.result.cleanupCandidateCompletedScanCount = candidateCompletedScanIds.size();
        plan.result.retainedFailedScanCount = retainedFailedScanIds.size();
        plan.result.cleanupCandidateFailedScanCount = candidateFailedScanIds.size();
        plan.result.retainedEvidenceRowCount =
            retainedDetailCount +
            retainedMetricCount +
            retainedFindingCount +
            retainedAssetSnapshotCount +
            retainedAssetUsageCount;
        plan.result.candidateEvidenceRowCount =
            candidateDetailCount +
            candidateMetricCount +
            candidateFindingCount +
            candidateAssetSnapshotCount +
            candidateAssetUsageCount;

        setObjectCount(
            plan.result.retainedRowsByObject,
            OBJECT_SCAN_DETAIL,
            retainedDetailCount
        );
        setObjectCount(
            plan.result.retainedRowsByObject,
            OBJECT_METRIC,
            retainedMetricCount
        );
        setObjectCount(
            plan.result.retainedRowsByObject,
            OBJECT_FINDING,
            retainedFindingCount
        );
        setObjectCount(
            plan.result.retainedRowsByObject,
            OBJECT_ASSET_SNAPSHOT,
            retainedAssetSnapshotCount
        );
        setObjectCount(
            plan.result.retainedRowsByObject,
            OBJECT_ASSET_USAGE,
            retainedAssetUsageCount
        );
        setObjectCount(
            plan.result.retainedRowsByObject,
            OBJECT_SCAN,
            plan.result.retainedScanCount
        );

        setObjectCount(
            plan.result.candidateRowsByObject,
            OBJECT_SCAN_DETAIL,
            candidateDetailCount
        );
        setObjectCount(
            plan.result.candidateRowsByObject,
            OBJECT_METRIC,
            candidateMetricCount
        );
        setObjectCount(
            plan.result.candidateRowsByObject,
            OBJECT_FINDING,
            candidateFindingCount
        );
        setObjectCount(
            plan.result.candidateRowsByObject,
            OBJECT_ASSET_SNAPSHOT,
            candidateAssetSnapshotCount
        );
        setObjectCount(
            plan.result.candidateRowsByObject,
            OBJECT_ASSET_USAGE,
            candidateAssetUsageCount
        );
        setObjectCount(
            plan.result.candidateRowsByObject,
            OBJECT_SCAN,
            plan.result.candidateScanCount
        );

        setObjectCount(
            plan.result.deleteCountsByObject,
            OBJECT_SCAN_DETAIL,
            candidateDetailCount
        );
        setObjectCount(
            plan.result.deleteCountsByObject,
            OBJECT_METRIC,
            candidateMetricCount
        );
        setObjectCount(
            plan.result.deleteCountsByObject,
            OBJECT_FINDING,
            candidateFindingCount
        );
        setObjectCount(
            plan.result.deleteCountsByObject,
            OBJECT_ASSET_SNAPSHOT,
            candidateAssetSnapshotCount
        );
        setObjectCount(
            plan.result.deleteCountsByObject,
            OBJECT_ASSET_USAGE,
            candidateAssetUsageCount
        );
        setObjectCount(
            plan.result.deleteCountsByObject,
            OBJECT_SCAN,
            plan.candidateScans.size()
        );

        Integer plannedDeleteRows = getPlannedAggressiveDeleteRows(plan.result);
        plan.result.requiresBatch =
            plannedDeleteRows > getAggressiveSynchronousDeleteRowLimit();

        if (plan.result.requiresBatch) {
            addWarning(plan.result, AGGRESSIVE_RETENTION_DEFERRED_MESSAGE);
        }

        Integer retainedReviewedFindingCount = sumCounts(
            plan.reviewedFindingCountByScanId,
            retainedScanIds
        );
        if (retainedReviewedFindingCount > 0) {
            addWarning(
                plan.result,
                String.valueOf(retainedReviewedFindingCount) +
                ' reviewed or accepted finding rows are tied to retained scans inside the strict v1 caps.'
            );
        }

        Integer candidateReviewedFindingCount = sumCounts(
            plan.reviewedFindingCountByScanId,
            candidateScanIds
        );
        if (candidateReviewedFindingCount > 0) {
            addWarning(
                plan.result,
                String.valueOf(candidateReviewedFindingCount) +
                ' reviewed or accepted finding rows are tied to deletion-candidate scans and would be removed with those scan-owned rows.'
            );
        }
    }

    private static void populateAggressiveScanResults(
        AggressiveRetentionPlan plan
    ) {
        for (Security_Scan__c scan : getAggressiveScopedScans(plan)) {
            if (plan.retainedReasonByScanId.containsKey(scan.Id)) {
                RetainedScanResult retainedScan = new RetainedScanResult();
                retainedScan.scanId = scan.Id;
                retainedScan.scanName = scan.Name;
                retainedScan.completedAt = getEffectiveScanMoment(scan);
                retainedScan.reason = plan.retainedReasonByScanId.get(scan.Id);
                plan.result.retainedScans.add(retainedScan);
            }
        }

        for (Security_Scan__c scan : plan.candidateScans) {
            CandidateScanResult candidateScan = new CandidateScanResult();
            candidateScan.scanId = scan.Id;
            candidateScan.scanName = scan.Name;
            candidateScan.completedAt = getEffectiveScanMoment(scan);
            candidateScan.reason = plan.candidateReasonByScanId.get(scan.Id);
            plan.result.candidateScans.add(candidateScan);
        }
    }

    private static List<Security_Scan__c> getAggressiveScopedScans(
        AggressiveRetentionPlan plan
    ) {
        List<Security_Scan__c> scans = new List<Security_Scan__c>();

        if (plan == null) {
            return scans;
        }

        scans.addAll(plan.completedScans);
        scans.addAll(plan.failedScans);
        return scans;
    }

    private static Set<Id> getAggressiveScopedScanIds(
        AggressiveRetentionPlan plan
    ) {
        return new Map<Id, Security_Scan__c>(getAggressiveScopedScans(plan))
            .keySet();
    }

    private static Map<Id, Integer> queryReviewedFindingCounts(
        Set<Id> scanIds
    ) {
        Map<Id, Integer> reviewedCountsByScanId = new Map<Id, Integer>();

        if (scanIds == null || scanIds.isEmpty()) {
            return reviewedCountsByScanId;
        }

        List<AggregateResult> results = [
            SELECT SecurityScan__c scanId, COUNT(Id) rowCount
            FROM Security_Finding__c
            WHERE
                SecurityScan__c IN :scanIds
                AND Status__c IN :REVIEWED_FINDING_STATUSES
            WITH USER_MODE
            GROUP BY SecurityScan__c
        ];

        for (AggregateResult row : results) {
            reviewedCountsByScanId.put(
                (Id) row.get('scanId'),
                Integer.valueOf(String.valueOf(row.get('rowCount')))
            );
        }

        return reviewedCountsByScanId;
    }

    private static void executeAggressiveRetentionPlan(
        AggressiveRetentionPlan plan,
        Boolean confirmed
    ) {
        if (confirmed != true) {
            plan.result.executionConfirmed = false;
            addWarning(
                plan.result,
                'Aggressive retention confirmation is false. Preview only; no records were deleted.'
            );
            return;
        }

        plan.result.executionConfirmed = true;

        if (plan.candidateScans.isEmpty()) {
            logAggressiveRetentionExecution(plan.result);
            return;
        }

        if (plan.result.requiresBatch) {
            applyAggressiveDeleteOutcomeCounts(plan.result, false);
            logAggressiveRetentionExecution(plan.result);
            return;
        }

        executeAggressiveRetentionSynchronously(plan);
        logAggressiveRetentionExecution(plan.result);
    }

    private static void executeAggressiveRetentionSynchronously(
        AggressiveRetentionPlan plan
    ) {
        Set<Id> selectedScanIds = new Map<Id, Security_Scan__c>(
                plan.candidateScans
            )
            .keySet();
        Integer synchronousDeleteRowLimit = getAggressiveSynchronousDeleteRowLimit();
        Savepoint cleanupSavepoint = Database.setSavepoint();

        try {
            deleteRecordsAllOrNone(
                queryChildRowsForAggressiveRetention(
                    OBJECT_SCAN_DETAIL,
                    selectedScanIds,
                    synchronousDeleteRowLimit
                ),
                OBJECT_SCAN_DETAIL
            );
            deleteRecordsAllOrNone(
                queryChildRowsForAggressiveRetention(
                    OBJECT_METRIC,
                    selectedScanIds,
                    synchronousDeleteRowLimit
                ),
                OBJECT_METRIC
            );
            deleteRecordsAllOrNone(
                queryChildRowsForAggressiveRetention(
                    OBJECT_FINDING,
                    selectedScanIds,
                    synchronousDeleteRowLimit
                ),
                OBJECT_FINDING
            );
            deleteRecordsAllOrNone(
                queryChildRowsForAggressiveRetention(
                    OBJECT_ASSET_SNAPSHOT,
                    selectedScanIds,
                    synchronousDeleteRowLimit
                ),
                OBJECT_ASSET_SNAPSHOT
            );
            deleteRecordsAllOrNone(
                queryChildRowsForAggressiveRetention(
                    OBJECT_ASSET_USAGE,
                    selectedScanIds,
                    synchronousDeleteRowLimit
                ),
                OBJECT_ASSET_USAGE
            );
            List<SObject> scanRows = new List<SObject>();
            for (Security_Scan__c candidateScan : plan.candidateScans) {
                scanRows.add(candidateScan);
            }
            deleteRecordsAllOrNone(scanRows, OBJECT_SCAN);
            applyAggressiveDeleteOutcomeCounts(plan.result, true);
        } catch (Exception ignoredException) {
            Database.rollback(cleanupSavepoint);
            applyAggressiveDeleteOutcomeCounts(plan.result, false);
            addWarning(plan.result, AGGRESSIVE_RETENTION_INCOMPLETE_MESSAGE);
        }
    }

    private static void applyAggressiveDeleteOutcomeCounts(
        RetentionPreviewResult result,
        Boolean committed
    ) {
        if (result == null) {
            return;
        }

        for (
            String objectApiName : new List<String>{
                OBJECT_SCAN_DETAIL,
                OBJECT_METRIC,
                OBJECT_FINDING,
                OBJECT_ASSET_SNAPSHOT,
                OBJECT_ASSET_USAGE,
                OBJECT_SCAN
            }
        ) {
            Integer plannedCount = getObjectCount(
                result.deleteCountsByObject,
                objectApiName
            );
            setObjectCount(
                result.deletedCountsByObject,
                objectApiName,
                committed == true ? plannedCount : 0
            );
            setObjectCount(
                result.skippedCountsByObject,
                objectApiName,
                committed == true ? 0 : plannedCount
            );
        }
    }

    private static List<SObject> queryChildRowsForAggressiveRetention(
        String objectApiName,
        Set<Id> scanIds,
        Integer synchronousDeleteRowLimit
    ) {
        if (scanIds == null || scanIds.isEmpty()) {
            return new List<SObject>();
        }

        Integer effectiveDeleteRowLimit = synchronousDeleteRowLimit == null
            ? 0
            : Math.max(0, synchronousDeleteRowLimit);
        if (Test.isRunningTest()) {
            observedChildQueryRowLimitsForTest.add(effectiveDeleteRowLimit);
        }

        String queryText =
            'SELECT Id, SecurityScan__c ' +
            'FROM ' +
            objectApiName +
            ' ' +
            'WHERE SecurityScan__c IN :scanIds ' +
            'ORDER BY Id ASC ' +
            'LIMIT ' +
            String.valueOf(effectiveDeleteRowLimit);

        return Database.queryWithBinds(
            queryText,
            new Map<String, Object>{ 'scanIds' => scanIds },
            AccessLevel.SYSTEM_MODE
        );
    }

    private static Integer getPlannedAggressiveDeleteRows(
        RetentionPreviewResult result
    ) {
        if (result == null || result.deleteCountsByObject == null) {
            return 0;
        }

        return getObjectCount(result.deleteCountsByObject, OBJECT_SCAN_DETAIL) +
            getObjectCount(result.deleteCountsByObject, OBJECT_METRIC) +
            getObjectCount(result.deleteCountsByObject, OBJECT_FINDING) +
            getObjectCount(result.deleteCountsByObject, OBJECT_ASSET_SNAPSHOT) +
            getObjectCount(result.deleteCountsByObject, OBJECT_ASSET_USAGE) +
            getObjectCount(result.deleteCountsByObject, OBJECT_SCAN);
    }

    private static Integer getAggressiveSynchronousDeleteRowLimit() {
        return aggressiveSynchronousDeleteRowLimitOverride == null
            ? MAX_SYNCHRONOUS_AGGRESSIVE_DELETE_ROWS
            : aggressiveSynchronousDeleteRowLimitOverride;
    }

    @TestVisible
    private static Integer getRuntimeSynchronousDeleteRowLimit() {
        Integer configuredLimit = getAggressiveSynchronousDeleteRowLimit();
        Integer liveHeadroom = synchronousDeleteDmlHeadroomOverride == null
            ? Math.max(
                  0,
                  Limits.getLimitDmlRows() -
                      Limits.getDmlRows() -
                      FINAL_RETENTION_STATE_DML_ROWS
              )
            : Math.max(0, synchronousDeleteDmlHeadroomOverride);
        return Math.min(configuredLimit, liveHeadroom);
    }

    private static void logAggressiveRetentionExecution(
        RetentionPreviewResult result
    ) {
        if (result == null || result.executionConfirmed != true) {
            return;
        }

        SecurityObservatoryLogger.info(
            'SecurityScanRetentionCleanupService',
            null,
            null,
            'Aggressive retention execution. RetainedScans=' +
                String.valueOf(result.retainedScanCount) +
                '; CandidateScans=' +
                String.valueOf(result.candidateScanCount) +
                '; PlannedRows=' +
                String.valueOf(getPlannedAggressiveDeleteRows(result)) +
                '; DeletedScans=' +
                String.valueOf(
                    getObjectCount(result.deletedCountsByObject, OBJECT_SCAN)
                ) +
                '; DeletedDetails=' +
                String.valueOf(
                    getObjectCount(
                        result.deletedCountsByObject,
                        OBJECT_SCAN_DETAIL
                    )
                ) +
                '; RequiresBatch=' +
                String.valueOf(result.requiresBatch) +
                '; BatchJobId=' +
                String.valueOf(result.batchJobId)
        );
    }

    private static CleanupResult initialiseResult(
        Id sourceOrgId,
        Integer retainDays,
        Integer maxScans,
        Boolean previewOnly
    ) {
        CleanupResult result = new CleanupResult();
        result.sourceOrgId = sourceOrgId;
        result.retainDays = normaliseRetainDays(retainDays);
        result.maxScans = normaliseMaxScans(maxScans);
        result.previewOnly = previewOnly;
        result.candidateScanCount = 0;
        result.scanDeleteCount = 0;
        result.detailDeleteCount = 0;
        result.metricDeleteCount = 0;
        result.findingDeleteCount = 0;
        result.assetSnapshotDeleteCount = 0;
        result.assetUsageDeleteCount = 0;
        result.assetSourceDeleteCount = 0;
        result.preservedScanCount = 0;
        result.skippedScanCount = 0;
        result.truncatedInput = false;
        result.candidates = new List<CleanupCandidate>();
        result.warnings = new List<String>();
        return result;
    }

    private static SourceScope resolveSourceScope(
        Id sourceOrgId,
        Boolean allowCreateLocalRecord
    ) {
        if (sourceOrgId == null) {
            return resolveLocalSourceScope(allowCreateLocalRecord);
        }

        SourceScope sourceScope = new SourceScope();
        sourceScope.sourceOrgId = sourceOrgId;

        List<Security_Source_Org__c> sourceOrgs = [
            SELECT Id, Org_Id__c
            FROM Security_Source_Org__c
            WHERE Id = :sourceOrgId
            WITH USER_MODE
            LIMIT 1
        ];

        if (!sourceOrgs.isEmpty()) {
            sourceScope.sourceOrgExternalId = sourceOrgs[0].Org_Id__c;
        }

        return sourceScope;
    }

    private static SourceScope resolveLocalSourceScope(
        Boolean allowCreateLocalRecord
    ) {
        SourceScope sourceScope = new SourceScope();
        Security_Source_Org__c localSourceOrg = allowCreateLocalRecord
            ? SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord()
            : queryExistingLocalSourceOrg();

        if (localSourceOrg != null) {
            sourceScope.sourceOrgId = localSourceOrg.Id;
            sourceScope.sourceOrgExternalId = localSourceOrg.Org_Id__c;
            return sourceScope;
        }

        sourceScope.sourceOrgExternalId = UserInfo.getOrganizationId();
        return sourceScope;
    }

    private static Security_Source_Org__c queryExistingLocalSourceOrg() {
        List<Security_Source_Org__c> sourceOrgs = [
            SELECT Id, Org_Id__c
            FROM Security_Source_Org__c
            WHERE Org_Id__c = :UserInfo.getOrganizationId()
            WITH USER_MODE
            LIMIT 1
        ];

        return sourceOrgs.isEmpty() ? null : sourceOrgs[0];
    }

    private static List<Security_Scan__c> queryScopedScans(
        SourceScope sourceScope,
        CleanupResult result
    ) {
        if (sourceScope == null) {
            return new List<Security_Scan__c>();
        }

        List<Security_Scan__c> sourceAwareScans = querySourceAwareScans(
            sourceScope.sourceOrgId
        );

        if (!sourceAwareScans.isEmpty()) {
            result.truncatedInput = hasAdditionalSourceAwareScans(
                sourceScope.sourceOrgId,
                sourceAwareScans
            );
            if (result.truncatedInput) {
                addWarning(
                    result,
                    'Preview input was truncated to the oldest 1000 scans in scope.'
                );
            }
            return sourceAwareScans;
        }

        if (String.isBlank(sourceScope.sourceOrgExternalId)) {
            return new List<Security_Scan__c>();
        }

        List<Security_Scan__c> legacyScans = queryLegacyScans(
            sourceScope.sourceOrgExternalId
        );

        if (!legacyScans.isEmpty()) {
            sourceScope.usingLegacyFallback = true;
            addWarning(
                result,
                'Using isolated legacy cleanup scope because matching scans have null Source_Org__c.'
            );
            result.truncatedInput = hasAdditionalLegacyScans(
                sourceScope.sourceOrgExternalId,
                legacyScans
            );
            if (result.truncatedInput) {
                addWarning(
                    result,
                    'Preview input was truncated to the oldest 1000 legacy scans in scope.'
                );
            }
        }

        return legacyScans;
    }

    private static List<Security_Scan__c> querySourceAwareScans(
        Id sourceOrgId
    ) {
        if (sourceOrgId == null) {
            return new List<Security_Scan__c>();
        }

        return [
            SELECT
                Id,
                Name,
                CreatedDate,
                StartedAt__c,
                ScanStatus__c,
                Source_Org__c,
                SourceOrgId__c,
                Preserve_From_Retention__c,
                Retention_Baseline_Type__c,
                Retention_Baseline_Key__c
            FROM Security_Scan__c
            WHERE Source_Org__c = :sourceOrgId
            WITH USER_MODE
            ORDER BY CreatedDate ASC, Id ASC
            LIMIT :MAX_PREVIEW_SCANS
        ];
    }

    private static List<Security_Scan__c> queryLegacyScans(
        String sourceOrgExternalId
    ) {
        if (String.isBlank(sourceOrgExternalId)) {
            return new List<Security_Scan__c>();
        }

        return [
            SELECT
                Id,
                Name,
                CreatedDate,
                StartedAt__c,
                ScanStatus__c,
                Source_Org__c,
                SourceOrgId__c,
                Preserve_From_Retention__c,
                Retention_Baseline_Type__c,
                Retention_Baseline_Key__c
            FROM Security_Scan__c
            WHERE Source_Org__c = NULL AND SourceOrgId__c = :sourceOrgExternalId
            WITH USER_MODE
            ORDER BY CreatedDate ASC, Id ASC
            LIMIT :MAX_PREVIEW_SCANS
        ];
    }

    private static Boolean hasAdditionalSourceAwareScans(
        Id sourceOrgId,
        List<Security_Scan__c> scans
    ) {
        if (sourceOrgId == null || scans.size() < MAX_PREVIEW_SCANS) {
            return false;
        }

        Security_Scan__c lastScan = scans[scans.size() - 1];

        return ![
                SELECT Id
                FROM Security_Scan__c
                WHERE
                    Source_Org__c = :sourceOrgId
                    AND (CreatedDate > :lastScan.CreatedDate
                    OR (CreatedDate = :lastScan.CreatedDate
                    AND Id > :lastScan.Id))
                WITH USER_MODE
                LIMIT 1
            ]
            .isEmpty();
    }

    private static Boolean hasAdditionalLegacyScans(
        String sourceOrgExternalId,
        List<Security_Scan__c> scans
    ) {
        if (
            String.isBlank(sourceOrgExternalId) ||
            scans.size() < MAX_PREVIEW_SCANS
        ) {
            return false;
        }

        Security_Scan__c lastScan = scans[scans.size() - 1];

        return ![
                SELECT Id
                FROM Security_Scan__c
                WHERE
                    Source_Org__c = NULL
                    AND SourceOrgId__c = :sourceOrgExternalId
                    AND (CreatedDate > :lastScan.CreatedDate
                    OR (CreatedDate = :lastScan.CreatedDate
                    AND Id > :lastScan.Id))
                WITH USER_MODE
                LIMIT 1
            ]
            .isEmpty();
    }

    private static void classifyScans(CleanupPlan plan) {
        for (Security_Scan__c scan : plan.inspectedScans) {
            if (scan == null) {
                continue;
            }

            if (isPreservedByMarker(scan)) {
                markPreserved(plan, scan.Id, getMarkerPreservationReason(scan));
                continue;
            }

            if (plan.suggestedPreservationReasonByScanId.containsKey(scan.Id)) {
                markPreserved(
                    plan,
                    scan.Id,
                    plan.suggestedPreservationReasonByScanId.get(scan.Id)
                );
                continue;
            }

            if (scan.CreatedDate >= plan.cutoff) {
                markPreserved(
                    plan,
                    scan.Id,
                    'Within the ' +
                        String.valueOf(plan.result.retainDays) +
                        '-day retention window.'
                );
                continue;
            }

            if (!isTerminalStatus(scan.ScanStatus__c)) {
                markPreserved(
                    plan,
                    scan.Id,
                    'Scan status is not terminal and is preserved by default.'
                );
                continue;
            }

            plan.deleteEligibleScans.add(scan);
        }

        plan.result.candidateScanCount = plan.deleteEligibleScans.size();

        for (
            Integer index = 0; index < plan.deleteEligibleScans.size(); index++
        ) {
            Security_Scan__c scan = plan.deleteEligibleScans[index];

            if (index < plan.result.maxScans) {
                plan.selectedScans.add(scan);
                plan.reasonByScanId.put(scan.Id, 'Eligible for cleanup.');
                continue;
            }

            plan.reasonByScanId.put(
                scan.Id,
                'Skipped because maxScans was reached for this run.'
            );
            plan.preservedByScanId.put(scan.Id, false);
            plan.result.skippedScanCount++;
        }

        if (plan.result.candidateScanCount > plan.result.maxScans) {
            addWarning(
                plan.result,
                String.valueOf(
                    plan.result.candidateScanCount - plan.result.maxScans
                ) +
                ' additional cleanup candidates were left for later explicit runs.'
            );
        }
    }

    private static void collectChildCounts(CleanupPlan plan) {
        Set<Id> inspectedScanIds = new Map<Id, Security_Scan__c>(
                plan.inspectedScans
            )
            .keySet();

        if (inspectedScanIds.isEmpty()) {
            return;
        }

        plan.detailCountByScanId = queryRowCounts(
            OBJECT_SCAN_DETAIL,
            inspectedScanIds
        );
        plan.metricCountByScanId = queryRowCounts(
            OBJECT_METRIC,
            inspectedScanIds
        );
        plan.findingCountByScanId = queryRowCounts(
            OBJECT_FINDING,
            inspectedScanIds
        );
        plan.assetSnapshotCountByScanId = queryRowCounts(
            OBJECT_ASSET_SNAPSHOT,
            inspectedScanIds
        );
        plan.assetUsageCountByScanId = queryRowCounts(
            OBJECT_ASSET_USAGE,
            inspectedScanIds
        );

        for (Id scanId : inspectedScanIds) {
            Integer totalChildCount = 0;
            totalChildCount += getCount(plan.detailCountByScanId, scanId);
            totalChildCount += getCount(plan.metricCountByScanId, scanId);
            totalChildCount += getCount(plan.findingCountByScanId, scanId);
            totalChildCount += getCount(
                plan.assetSnapshotCountByScanId,
                scanId
            );
            totalChildCount += getCount(plan.assetUsageCountByScanId, scanId);
            plan.totalChildCountByScanId.put(scanId, totalChildCount);
        }
    }

    private static Map<Id, Integer> queryRowCounts(
        String objectApiName,
        Set<Id> scanIds
    ) {
        Map<Id, Integer> countsByScanId = new Map<Id, Integer>();

        if (scanIds == null || scanIds.isEmpty()) {
            return countsByScanId;
        }

        String queryText =
            'SELECT SecurityScan__c scanId, COUNT(Id) rowCount ' +
            'FROM ' +
            objectApiName +
            ' ' +
            'WHERE SecurityScan__c IN :scanIds ' +
            'GROUP BY SecurityScan__c';

        for (
            SObject row : Database.queryWithBinds(
                queryText,
                new Map<String, Object>{ 'scanIds' => scanIds },
                AccessLevel.USER_MODE
            )
        ) {
            countsByScanId.put(
                (Id) row.get('scanId'),
                Integer.valueOf(String.valueOf(row.get('rowCount')))
            );
        }

        return countsByScanId;
    }

    private static void populateCandidates(CleanupPlan plan) {
        for (Security_Scan__c scan : plan.inspectedScans) {
            if (plan.result.candidates.size() >= MAX_CANDIDATES) {
                break;
            }

            CleanupCandidate candidate = new CleanupCandidate();
            candidate.scanId = scan.Id;
            candidate.scanName = scan.Name;
            candidate.createdDate = scan.CreatedDate;
            candidate.scanStartedAt = scan.StartedAt__c;
            candidate.scanStatus = scan.ScanStatus__c;
            candidate.sourceOrgId = scan.Source_Org__c == null
                ? plan.result.sourceOrgId
                : scan.Source_Org__c;
            candidate.preserved = plan.preservedByScanId.get(scan.Id) == true;
            candidate.preservationReason = plan.reasonByScanId.get(scan.Id);
            candidate.childRowCount = getCount(
                plan.totalChildCountByScanId,
                scan.Id
            );
            candidate.wouldDelete = containsScan(plan.selectedScans, scan.Id);
            plan.result.candidates.add(candidate);
        }

        if (plan.inspectedScans.size() > MAX_CANDIDATES) {
            addWarning(
                plan.result,
                'Candidate list was capped to the first ' +
                    String.valueOf(MAX_CANDIDATES) +
                    ' scanned rows.'
            );
        }
    }

    private static void applyPreviewCounts(CleanupPlan plan) {
        Set<Id> selectedScanIds = new Map<Id, Security_Scan__c>(
                plan.selectedScans
            )
            .keySet();

        plan.result.scanDeleteCount = plan.selectedScans.size();
        plan.result.detailDeleteCount = sumCounts(
            plan.detailCountByScanId,
            selectedScanIds
        );
        plan.result.metricDeleteCount = sumCounts(
            plan.metricCountByScanId,
            selectedScanIds
        );
        plan.result.findingDeleteCount = sumCounts(
            plan.findingCountByScanId,
            selectedScanIds
        );
        plan.result.assetSnapshotDeleteCount = sumCounts(
            plan.assetSnapshotCountByScanId,
            selectedScanIds
        );
        plan.result.assetUsageDeleteCount = sumCounts(
            plan.assetUsageCountByScanId,
            selectedScanIds
        );
        plan.result.assetSourceDeleteCount = 0;
    }

    private static void executeCleanupPlan(CleanupPlan plan) {
        List<Security_Scan__c> selectedScans = plan.selectedScans;

        if (selectedScans.isEmpty()) {
            plan.result.scanDeleteCount = 0;
            plan.result.detailDeleteCount = 0;
            plan.result.metricDeleteCount = 0;
            plan.result.findingDeleteCount = 0;
            plan.result.assetSnapshotDeleteCount = 0;
            plan.result.assetUsageDeleteCount = 0;
            plan.result.assetSourceDeleteCount = 0;
            return;
        }

        plan.result.scanDeleteCount = 0;
        plan.result.detailDeleteCount = 0;
        plan.result.metricDeleteCount = 0;
        plan.result.findingDeleteCount = 0;
        plan.result.assetSnapshotDeleteCount = 0;
        plan.result.assetUsageDeleteCount = 0;
        plan.result.assetSourceDeleteCount = 0;

        Set<Id> selectedScanIds = new Map<Id, Security_Scan__c>(selectedScans)
            .keySet();
        Set<Id> blockedScanIds = new Set<Id>();
        Set<Id> remainingScanIds = new Set<Id>(selectedScanIds);

        DeleteOutcome detailOutcome = deleteRecords(
            queryChildRows(OBJECT_SCAN_DETAIL, remainingScanIds),
            OBJECT_SCAN_DETAIL
        );
        plan.result.detailDeleteCount = detailOutcome.successCount;
        blockedScanIds.addAll(detailOutcome.failedScanIds);
        remainingScanIds.removeAll(detailOutcome.failedScanIds);
        addDeleteFailureWarning(
            plan.result,
            OBJECT_SCAN_DETAIL,
            detailOutcome.failureCount
        );

        DeleteOutcome metricOutcome = deleteRecords(
            queryChildRows(OBJECT_METRIC, remainingScanIds),
            OBJECT_METRIC
        );
        plan.result.metricDeleteCount = metricOutcome.successCount;
        blockedScanIds.addAll(metricOutcome.failedScanIds);
        remainingScanIds.removeAll(metricOutcome.failedScanIds);
        addDeleteFailureWarning(
            plan.result,
            OBJECT_METRIC,
            metricOutcome.failureCount
        );

        DeleteOutcome findingOutcome = deleteRecords(
            queryChildRows(OBJECT_FINDING, remainingScanIds),
            OBJECT_FINDING
        );
        plan.result.findingDeleteCount = findingOutcome.successCount;
        blockedScanIds.addAll(findingOutcome.failedScanIds);
        remainingScanIds.removeAll(findingOutcome.failedScanIds);
        addDeleteFailureWarning(
            plan.result,
            OBJECT_FINDING,
            findingOutcome.failureCount
        );

        DeleteOutcome snapshotOutcome = deleteRecords(
            queryChildRows(OBJECT_ASSET_SNAPSHOT, remainingScanIds),
            OBJECT_ASSET_SNAPSHOT
        );
        plan.result.assetSnapshotDeleteCount = snapshotOutcome.successCount;
        blockedScanIds.addAll(snapshotOutcome.failedScanIds);
        remainingScanIds.removeAll(snapshotOutcome.failedScanIds);
        addDeleteFailureWarning(
            plan.result,
            OBJECT_ASSET_SNAPSHOT,
            snapshotOutcome.failureCount
        );

        DeleteOutcome usageOutcome = deleteRecords(
            queryChildRows(OBJECT_ASSET_USAGE, remainingScanIds),
            OBJECT_ASSET_USAGE
        );
        plan.result.assetUsageDeleteCount = usageOutcome.successCount;
        blockedScanIds.addAll(usageOutcome.failedScanIds);
        remainingScanIds.removeAll(usageOutcome.failedScanIds);
        addDeleteFailureWarning(
            plan.result,
            OBJECT_ASSET_USAGE,
            usageOutcome.failureCount
        );

        if (!blockedScanIds.isEmpty()) {
            addWarning(
                plan.result,
                'Skipped ' +
                    String.valueOf(blockedScanIds.size()) +
                    ' scan deletes because one or more child row deletes failed.'
            );
            plan.result.skippedScanCount += blockedScanIds.size();
        }

        List<SObject> scansToDelete = new List<SObject>();

        for (Security_Scan__c scan : selectedScans) {
            if (remainingScanIds.contains(scan.Id)) {
                scansToDelete.add(scan);
            }
        }

        DeleteOutcome scanOutcome = deleteRecords(scansToDelete, OBJECT_SCAN);
        plan.result.scanDeleteCount = scanOutcome.successCount;
        plan.result.skippedScanCount += scanOutcome.failureCount;
        addDeleteFailureWarning(
            plan.result,
            OBJECT_SCAN,
            scanOutcome.failureCount
        );
    }

    private static List<SObject> queryChildRows(
        String objectApiName,
        Set<Id> scanIds
    ) {
        if (scanIds == null || scanIds.isEmpty()) {
            return new List<SObject>();
        }

        return Database.queryWithBinds(
            'SELECT Id, SecurityScan__c ' +
                'FROM ' +
                objectApiName +
                ' ' +
                'WHERE SecurityScan__c IN :scanIds',
            new Map<String, Object>{ 'scanIds' => scanIds },
            AccessLevel.USER_MODE
        );
    }

    private static RuntimeRetentionOutcome initialiseRuntimeRetentionOutcome() {
        RuntimeRetentionOutcome outcome = new RuntimeRetentionOutcome();
        outcome.state = 'Complete';
        outcome.complete = true;
        outcome.deferred = false;
        outcome.policyAvailable = true;
        outcome.candidateScanCount = 0;
        outcome.plannedDeleteRowCount = 0;
        outcome.deletedScanCount = 0;
        outcome.safeMessage = RUNTIME_RETENTION_COMPLETE_MESSAGE;
        return outcome;
    }

    private static PreStartCompletedTreeCleanupOutcome initialisePreStartCompletedTreeCleanupOutcome() {
        PreStartCompletedTreeCleanupOutcome outcome = new PreStartCompletedTreeCleanupOutcome();
        outcome.state = 'Ready';
        outcome.complete = true;
        outcome.policyAvailable = false;
        outcome.effectiveCompletedTreeCap = null;
        outcome.existingCompletedTreeCount = 0;
        outcome.requiredDeleteTreeCount = 0;
        outcome.plannedDeleteRowCount = 0;
        outcome.deletedTreeCount = 0;
        outcome.safeMessage = PRE_START_CLEANUP_READY_MESSAGE;
        return outcome;
    }

    private static PreStartCompletedTreeCleanupOutcome unavailablePreStartCompletedTreeCleanupOutcome(
        PreStartCompletedTreeCleanupOutcome outcome
    ) {
        PreStartCompletedTreeCleanupOutcome effectiveOutcome = outcome == null
            ? initialisePreStartCompletedTreeCleanupOutcome()
            : outcome;
        effectiveOutcome.state = 'Unavailable';
        effectiveOutcome.complete = false;
        effectiveOutcome.policyAvailable = false;
        effectiveOutcome.deletedTreeCount = 0;
        effectiveOutcome.safeMessage = PRE_START_CLEANUP_UNAVAILABLE_MESSAGE;
        return effectiveOutcome;
    }

    private static PreStartCompletedTreeCleanupOutcome blockedPreStartCompletedTreeCleanupOutcome(
        PreStartCompletedTreeCleanupOutcome outcome,
        String safeMessage
    ) {
        PreStartCompletedTreeCleanupOutcome effectiveOutcome = outcome == null
            ? initialisePreStartCompletedTreeCleanupOutcome()
            : outcome;
        effectiveOutcome.state = 'Blocked';
        effectiveOutcome.complete = false;
        effectiveOutcome.deletedTreeCount = 0;
        effectiveOutcome.safeMessage = safeMessage;
        return effectiveOutcome;
    }

    private static RuntimeRetentionOutcome unavailableRecoveryRetentionOutcome() {
        RuntimeRetentionOutcome outcome = initialiseRuntimeRetentionOutcome();
        outcome.state = 'Unavailable';
        outcome.complete = false;
        outcome.policyAvailable = true;
        outcome.safeMessage = RUNTIME_RECOVERY_RETENTION_UNAVAILABLE_MESSAGE;
        return outcome;
    }

    private static String getRuntimeFailureSourceScopeKey(
        Security_Scan__c scan
    ) {
        if (scan == null) {
            return null;
        }

        if (scan.Source_Org__c != null) {
            return 'lookup:' + String.valueOf(scan.Source_Org__c);
        }

        if (!String.isBlank(scan.SourceOrgId__c)) {
            return 'legacy:' + scan.SourceOrgId__c;
        }

        return null;
    }

    private static void deleteRecordsAllOrNone(
        List<SObject> records,
        String objectApiName
    ) {
        if (records == null || records.isEmpty()) {
            return;
        }

        if (Test.isRunningTest()) {
            deleteOrderLog.add(objectApiName);
        }

        for (SObject record : records) {
            if (isSimulatedFailure(objectApiName, (Id) record.get('Id'))) {
                throw new RuntimeRetentionDeleteException();
            }
        }

        // Runtime retention is bounded to a precomputed set of old Observatory
        // scan trees. All-or-none DML plus the caller's single savepoint keeps
        // every child phase and the scan headers in one atomic cleanup boundary.
        Database.DeleteResult[] deleteResults = Database.delete(
            records,
            true,
            AccessLevel.SYSTEM_MODE
        );

        for (Database.DeleteResult deleteResult : deleteResults) {
            if (!deleteResult.isSuccess()) {
                throw new RuntimeRetentionDeleteException();
            }
        }
    }

    private static DeleteOutcome deleteRecords(
        List<SObject> records,
        String objectApiName
    ) {
        DeleteOutcome outcome = new DeleteOutcome();

        if (records == null || records.isEmpty()) {
            return outcome;
        }

        if (Test.isRunningTest()) {
            deleteOrderLog.add(objectApiName);
        }

        List<SObject> recordsToDelete = new List<SObject>();

        for (SObject record : records) {
            Id recordId = (Id) record.get('Id');

            if (isSimulatedFailure(objectApiName, recordId)) {
                outcome.failureCount++;
                if (objectApiName == OBJECT_SCAN) {
                    outcome.failedScanIds.add(recordId);
                } else if (record.get('SecurityScan__c') != null) {
                    outcome.failedScanIds.add(
                        (Id) record.get('SecurityScan__c')
                    );
                }
                continue;
            }

            recordsToDelete.add(record);
        }

        if (recordsToDelete.isEmpty()) {
            return outcome;
        }

        // Retention deletes are limited to Security Observatory-owned records selected by scan Id.
        // SYSTEM_MODE prevents stale local evidence from surviving because of operator CRUD/FLS gaps.
        Database.DeleteResult[] deleteResults = Database.delete(
            recordsToDelete,
            false,
            AccessLevel.SYSTEM_MODE
        );

        for (Integer index = 0; index < deleteResults.size(); index++) {
            Database.DeleteResult deleteResult = deleteResults[index];
            SObject deletedRecord = recordsToDelete[index];

            if (deleteResult.isSuccess()) {
                outcome.successCount++;
                continue;
            }

            outcome.failureCount++;

            if (objectApiName == OBJECT_SCAN) {
                outcome.failedScanIds.add((Id) deletedRecord.get('Id'));
            } else if (deletedRecord.get('SecurityScan__c') != null) {
                outcome.failedScanIds.add(
                    (Id) deletedRecord.get('SecurityScan__c')
                );
            }
        }

        return outcome;
    }

    private static void maybeWarnDeferredAssetSources(
        SourceScope sourceScope,
        CleanupResult result
    ) {
        if (hasScopedAssetSourceRows(sourceScope)) {
            addWarning(
                result,
                OBJECT_ASSET_SOURCE +
                ' cleanup is deferred because the current model has no safe direct SecurityScan__c relationship.'
            );
        }
    }

    private static void maybeWarnDeferredAssetSources(
        SourceScope sourceScope,
        RetentionPreviewResult result
    ) {
        if (hasScopedAssetSourceRows(sourceScope)) {
            addWarning(
                result,
                OBJECT_ASSET_SOURCE +
                ' cleanup is deferred because the current model has no safe direct SecurityScan__c relationship.'
            );
        }
    }

    private static Boolean hasScopedAssetSourceRows(SourceScope sourceScope) {
        if (sourceScope == null) {
            return false;
        }

        if (
            sourceScope.usingLegacyFallback == true &&
            !String.isBlank(sourceScope.sourceOrgExternalId)
        ) {
            return ![
                    SELECT Id
                    FROM Security_Asset_Source__c
                    WHERE
                        Source_Org__c = NULL
                        AND SourceOrgId__c = :sourceScope.sourceOrgExternalId
                    WITH USER_MODE
                    LIMIT 1
                ]
                .isEmpty();
        }

        if (sourceScope.sourceOrgId == null) {
            return false;
        }

        return ![
                SELECT Id
                FROM Security_Asset_Source__c
                WHERE Source_Org__c = :sourceScope.sourceOrgId
                WITH USER_MODE
                LIMIT 1
            ]
            .isEmpty();
    }

    private static void markPreserved(
        CleanupPlan plan,
        Id scanId,
        String reason
    ) {
        plan.preservedByScanId.put(scanId, true);
        plan.reasonByScanId.put(scanId, reason);
        plan.result.preservedScanCount++;
    }

    private static Boolean isPreservedByMarker(Security_Scan__c scan) {
        if (scan == null) {
            return false;
        }

        return scan.Preserve_From_Retention__c == true ||
            !String.isBlank(scan.Retention_Baseline_Type__c) ||
            !String.isBlank(scan.Retention_Baseline_Key__c);
    }

    private static String getMarkerPreservationReason(Security_Scan__c scan) {
        if (scan == null) {
            return 'Preserved by retention marker.';
        }

        if (scan.Retention_Baseline_Type__c == 'Manual') {
            return 'Manual baseline preserved.';
        }

        if (!String.isBlank(scan.Retention_Baseline_Type__c)) {
            return scan.Retention_Baseline_Type__c + ' baseline preserved.';
        }

        return 'Preserve From Retention is set.';
    }

    private static Boolean isTerminalStatus(String status) {
        String normalisedStatus = normaliseText(status);

        if (normalisedStatus == null) {
            return false;
        }

        if (TERMINAL_SCAN_STATUS_KEYS.contains(normalisedStatus)) {
            return true;
        }

        return normalisedStatus.contains('completed') ||
            normalisedStatus.contains('failed') ||
            normalisedStatus.contains('error');
    }

    private static Integer normaliseRetainDays(Integer retainDays) {
        if (retainDays == null || retainDays < MIN_RETAIN_DAYS) {
            return MIN_RETAIN_DAYS;
        }

        return retainDays;
    }

    private static Integer normaliseMaxScans(Integer maxScans) {
        if (maxScans == null || maxScans <= 0) {
            return DEFAULT_MAX_SCANS;
        }

        return maxScans > MAX_EXECUTE_SCANS ? MAX_EXECUTE_SCANS : maxScans;
    }

    private static Integer getCount(
        Map<Id, Integer> countsByScanId,
        Id scanId
    ) {
        return countsByScanId.containsKey(scanId)
            ? countsByScanId.get(scanId)
            : 0;
    }

    private static Integer sumCounts(
        Map<Id, Integer> countsByScanId,
        Set<Id> scanIds
    ) {
        Integer total = 0;

        for (Id scanId : scanIds) {
            total += getCount(countsByScanId, scanId);
        }

        return total;
    }

    private static Boolean containsScan(
        List<Security_Scan__c> scans,
        Id scanId
    ) {
        for (Security_Scan__c scan : scans) {
            if (scan.Id == scanId) {
                return true;
            }
        }

        return false;
    }

    private static Boolean isSimulatedFailure(
        String objectApiName,
        Id recordId
    ) {
        return Test.isRunningTest() &&
            recordId != null &&
            simulatedDeleteFailuresByObjectName.containsKey(objectApiName) &&
            simulatedDeleteFailuresByObjectName.get(objectApiName)
                .contains(recordId);
    }

    private static void addDeleteFailureWarning(
        CleanupResult result,
        String objectApiName,
        Integer failureCount
    ) {
        if (failureCount == null || failureCount <= 0) {
            return;
        }

        addWarning(
            result,
            String.valueOf(failureCount) +
                ' ' +
                objectApiName +
                ' row delete attempts failed.'
        );
    }

    private static void addDeleteFailureWarning(
        RetentionPreviewResult result,
        String objectApiName,
        Integer failureCount
    ) {
        if (failureCount == null || failureCount <= 0) {
            return;
        }

        addWarning(
            result,
            String.valueOf(failureCount) +
                ' ' +
                objectApiName +
                ' row delete attempts failed.'
        );
    }

    private static void addWarning(
        CleanupResult result,
        String warningMessage
    ) {
        if (
            result == null ||
            String.isBlank(warningMessage) ||
            result.warnings.size() >= MAX_WARNINGS
        ) {
            return;
        }

        result.warnings.add(warningMessage);
    }

    private static void addWarning(
        RetentionPreviewResult result,
        String warningMessage
    ) {
        if (
            result == null ||
            String.isBlank(warningMessage) ||
            result.warnings.size() >= MAX_WARNINGS
        ) {
            return;
        }

        result.warnings.add(warningMessage);
    }

    private static Datetime getEffectiveScanMoment(Security_Scan__c scan) {
        if (scan == null) {
            return null;
        }

        if (scan.CompletedAt__c != null) {
            return scan.CompletedAt__c;
        }

        if (scan.StartedAt__c != null) {
            return scan.StartedAt__c;
        }

        return scan.CreatedDate;
    }

    private static String normaliseText(String value) {
        if (String.isBlank(value)) {
            return null;
        }

        return value.trim().toLowerCase().replaceAll('[^a-z0-9]', '');
    }

    private class RuntimeRetentionDeleteException extends Exception {
    }
}
