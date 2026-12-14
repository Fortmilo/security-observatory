public inherited sharing class SecuritySandboxStorageReliefService {
    @TestVisible private static final Integer DEFAULT_RETAIN_DAYS = 30;
    @TestVisible private static final Integer DEFAULT_MAX_SCANS = 100;
    @TestVisible private static final Integer DEFAULT_MAX_EMERGENCY_SCANS = 10;
    @TestVisible private static final Integer DEFAULT_MAX_EMERGENCY_DETAIL_ROWS = 20000;
    @TestVisible private static final Integer MAX_EMERGENCY_SCANS = 50;
    @TestVisible private static final Integer MAX_EMERGENCY_DETAIL_ROWS = 50000;
    @TestVisible private static final Integer MAX_CANDIDATES = 200;
    @TestVisible private static final Integer MAX_WARNINGS = 20;
    @TestVisible private static final Integer MAX_SYNCHRONOUS_DELETE_ROWS = 8000;

    private static final String OBJECT_SCAN = 'Security_Scan__c';
    private static final String OBJECT_DETAIL = 'Security_Scan_Detail__c';
    private static final String OBJECT_METRIC = 'Security_Metric__c';
    private static final String OBJECT_FINDING = 'Security_Finding__c';
    private static final String OBJECT_ASSET = 'Security_Asset__c';
    private static final String OBJECT_ASSET_SOURCE = 'Security_Asset_Source__c';
    private static final String OBJECT_ASSET_SNAPSHOT = 'Security_Asset_Snapshot__c';
    private static final String OBJECT_ASSET_USAGE = 'Security_Asset_Usage__c';

    @TestVisible private static Boolean sandboxOverride;

    public class StorageSnapshot {
        @AuraEnabled public Integer scanCount;
        @AuraEnabled public Integer detailCount;
        @AuraEnabled public Integer metricCount;
        @AuraEnabled public Integer findingCount;
        @AuraEnabled public Integer assetCount;
        @AuraEnabled public Integer assetSourceCount;
        @AuraEnabled public Integer assetSnapshotCount;
        @AuraEnabled public Integer assetUsageCount;
    }

    public class EmergencyDetailCandidate {
        @AuraEnabled public Id scanId;
        @AuraEnabled public String scanName;
        @AuraEnabled public Datetime createdDate;
        @AuraEnabled public String scanStatus;
        @AuraEnabled public Integer detailRowCount;
        @AuraEnabled public Boolean preserved;
        @AuraEnabled public String preservationReason;
        @AuraEnabled public Boolean wouldDelete;
    }

    public class EmergencyDetailCleanupResult {
        @AuraEnabled public Boolean previewOnly;
        @AuraEnabled public Boolean sandboxAllowed;
        @AuraEnabled public Boolean startedBatch;
        @AuraEnabled public Id asyncJobId;
        @AuraEnabled public Integer candidateScanCount;
        @AuraEnabled public Integer selectedScanCount;
        @AuraEnabled public Integer detailDeleteCount;
        @AuraEnabled public Integer preservedScanCount;
        @AuraEnabled public Integer skippedScanCount;
        @AuraEnabled public List<EmergencyDetailCandidate> candidates;
        @AuraEnabled public List<String> warnings;
    }

    public class StorageReliefResult {
        @AuraEnabled public Boolean previewOnly;
        @AuraEnabled public Boolean isSandbox;
        @AuraEnabled public Id sourceOrgId;
        @AuraEnabled public String sourceOrgExternalId;
        @AuraEnabled public Integer retainDays;
        @AuraEnabled public Integer maxScans;
        @AuraEnabled public Integer maxEmergencyScans;
        @AuraEnabled public Integer maxEmergencyDetailRows;
        @AuraEnabled public Boolean standardCleanupSafeToExecute;
        @AuraEnabled public StorageSnapshot beforeCounts;
        @AuraEnabled public StorageSnapshot afterCounts;
        @AuraEnabled public SecurityScanRetentionCleanupService.CleanupResult retentionCleanup;
        @AuraEnabled public EmergencyDetailCleanupResult emergencyDetailCleanup;
        @AuraEnabled public List<String> warnings;
    }

    private class SourceScope {
        Id sourceOrgId;
        String sourceOrgExternalId;
    }

    private class EmergencySelectionPlan {
        EmergencyDetailCleanupResult result;
        Set<Id> selectedScanIds = new Set<Id>();
    }

    public static StorageReliefResult previewLocalStorageRelief(
        Integer retainDays,
        Integer maxScans,
        Integer maxEmergencyScans,
        Integer maxEmergencyDetailRows
    ) {
        return buildLocalStorageReliefResult(
            retainDays,
            maxScans,
            maxEmergencyScans,
            maxEmergencyDetailRows,
            true
        );
    }

    public static StorageReliefResult executeLocalStorageRelief(
        Integer retainDays,
        Integer maxScans,
        Integer maxEmergencyScans,
        Integer maxEmergencyDetailRows
    ) {
        return buildLocalStorageReliefResult(
            retainDays,
            maxScans,
            maxEmergencyScans,
            maxEmergencyDetailRows,
            false
        );
    }

    private static StorageReliefResult buildLocalStorageReliefResult(
        Integer retainDays,
        Integer maxScans,
        Integer maxEmergencyScans,
        Integer maxEmergencyDetailRows,
        Boolean previewOnly
    ) {
        SourceScope scope = resolveLocalSourceScope();
        StorageReliefResult result = new StorageReliefResult();
        result.previewOnly = previewOnly;
        result.isSandbox = isSandboxExecutionContext();
        result.sourceOrgId = scope.sourceOrgId;
        result.sourceOrgExternalId = scope.sourceOrgExternalId;
        result.retainDays = normaliseRetainDays(retainDays);
        result.maxScans = normaliseMaxScans(maxScans);
        result.maxEmergencyScans = normaliseMaxEmergencyScans(maxEmergencyScans);
        result.maxEmergencyDetailRows = normaliseMaxEmergencyDetailRows(maxEmergencyDetailRows);
        result.warnings = new List<String>();
        result.beforeCounts = captureStorageSnapshot(scope);

        SecurityScanRetentionCleanupService.CleanupResult retentionPreview =
            SecurityScanRetentionCleanupService.previewLocalCleanup(result.retainDays, result.maxScans);
        result.standardCleanupSafeToExecute = isSynchronousRetentionCleanupSafe(retentionPreview);
        result.retentionCleanup = retentionPreview;

        if (!previewOnly && hasStandardCleanupWork(retentionPreview) && result.standardCleanupSafeToExecute) {
            result.retentionCleanup =
                SecurityScanRetentionCleanupService.executeLocalCleanup(result.retainDays, result.maxScans);
        } else if (!previewOnly && hasStandardCleanupWork(retentionPreview) && !result.standardCleanupSafeToExecute) {
            addWarning(
                result.warnings,
                'Standard retention cleanup was previewed but not executed because the delete volume exceeds the synchronous safety threshold.'
            );
        }

        if (!hasStandardCleanupWork(result.retentionCleanup)) {
            EmergencySelectionPlan emergencyPlan = buildEmergencySelectionPlan(
                scope,
                result.maxEmergencyScans,
                result.maxEmergencyDetailRows,
                previewOnly,
                result.isSandbox
            );
            result.emergencyDetailCleanup = emergencyPlan.result;

            if (!previewOnly && result.isSandbox && !emergencyPlan.selectedScanIds.isEmpty()) {
                Id batchJobId = Database.executeBatch(
                    new SandboxDetailCleanupBatch(emergencyPlan.selectedScanIds),
                    200
                );
                result.emergencyDetailCleanup.startedBatch = true;
                result.emergencyDetailCleanup.asyncJobId = batchJobId;
                addWarning(
                    result.warnings,
                    'Emergency detail cleanup was started as an asynchronous batch. Query counts again after AsyncApexJob ' +
                        String.valueOf(batchJobId) +
                        ' completes.'
                );
            }
        } else {
            result.emergencyDetailCleanup = buildEmergencySkippedResult(
                previewOnly,
                result.isSandbox,
                'Standard retention cleanup already has eligible work, so the sandbox-only emergency detail fallback was not planned.'
            );
        }

        if (previewOnly) {
            result.afterCounts = result.beforeCounts;
        } else if (result.emergencyDetailCleanup != null && result.emergencyDetailCleanup.startedBatch == true) {
            result.afterCounts = null;
        } else {
            result.afterCounts = captureStorageSnapshot(scope);
        }

        mergeWarnings(result.warnings, result.retentionCleanup == null ? null : result.retentionCleanup.warnings);
        mergeWarnings(
            result.warnings,
            result.emergencyDetailCleanup == null ? null : result.emergencyDetailCleanup.warnings
        );

        if (!result.isSandbox) {
            addWarning(
                result.warnings,
                'Emergency detail cleanup execution is disabled outside sandbox orgs.'
            );
        }

        return result;
    }

    private static SourceScope resolveLocalSourceScope() {
        Security_Source_Org__c localSourceOrg = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
        SourceScope scope = new SourceScope();
        scope.sourceOrgId = localSourceOrg == null ? null : localSourceOrg.Id;
        scope.sourceOrgExternalId = localSourceOrg == null
            ? UserInfo.getOrganizationId()
            : localSourceOrg.Org_Id__c;
        return scope;
    }

    private static StorageSnapshot captureStorageSnapshot(SourceScope scope) {
        StorageSnapshot snapshot = new StorageSnapshot();
        Set<Id> scopedScanIds = queryScopedScanIds(scope);
        snapshot.scanCount = scopedScanIds.size();
        snapshot.detailCount = countScanChildRows(OBJECT_DETAIL, scopedScanIds);
        snapshot.metricCount = countScanChildRows(OBJECT_METRIC, scopedScanIds);
        snapshot.findingCount = countScanChildRows(OBJECT_FINDING, scopedScanIds);
        snapshot.assetSnapshotCount = countScanChildRows(OBJECT_ASSET_SNAPSHOT, scopedScanIds);
        snapshot.assetUsageCount = countScanChildRows(OBJECT_ASSET_USAGE, scopedScanIds);
        snapshot.assetCount = countLookupScopedRows(OBJECT_ASSET, scope.sourceOrgId);
        snapshot.assetSourceCount = countSourceScopedRows(
            OBJECT_ASSET_SOURCE,
            scope.sourceOrgId,
            scope.sourceOrgExternalId
        );
        return snapshot;
    }

    private static Set<Id> queryScopedScanIds(SourceScope scope) {
        Set<Id> scanIds = new Set<Id>();

        if (scope == null) {
            return scanIds;
        }

        for (Security_Scan__c scan : queryScopedScans(scope)) {
            scanIds.add(scan.Id);
        }

        return scanIds;
    }

    private static List<Security_Scan__c> queryScopedScans(SourceScope scope) {
        if (scope == null) {
            return new List<Security_Scan__c>();
        }

        if (scope.sourceOrgId != null) {
            return [
                SELECT Id, Name, CreatedDate, ScanStatus__c, StartedAt__c, CompletedAt__c,
                       Preserve_From_Retention__c, Retention_Baseline_Type__c, Retention_Baseline_Key__c
                FROM Security_Scan__c
                WHERE Source_Org__c = :scope.sourceOrgId
                WITH USER_MODE
                ORDER BY CreatedDate ASC, Id ASC
            ];
        }

        if (String.isBlank(scope.sourceOrgExternalId)) {
            return new List<Security_Scan__c>();
        }

        return [
            SELECT Id, Name, CreatedDate, ScanStatus__c, StartedAt__c, CompletedAt__c,
                   Preserve_From_Retention__c, Retention_Baseline_Type__c, Retention_Baseline_Key__c
            FROM Security_Scan__c
            WHERE Source_Org__c = null
            AND SourceOrgId__c = :scope.sourceOrgExternalId
            WITH USER_MODE
            ORDER BY CreatedDate ASC, Id ASC
        ];
    }

    private static Integer countScanChildRows(String objectApiName, Set<Id> scanIds) {
        if (scanIds == null || scanIds.isEmpty()) {
            return 0;
        }

        List<SObject> results = Database.queryWithBinds(
            'SELECT COUNT(Id) rowCount ' +
                'FROM ' + objectApiName + ' ' +
                'WHERE SecurityScan__c IN :scanIds',
            new Map<String, Object>{ 'scanIds' => scanIds },
            AccessLevel.USER_MODE
        );

        if (results.isEmpty()) {
            return 0;
        }

        return Integer.valueOf(String.valueOf(results[0].get('rowCount')));
    }

    private static Integer countLookupScopedRows(String objectApiName, Id sourceOrgId) {
        if (sourceOrgId == null) {
            return 0;
        }

        List<SObject> results = Database.queryWithBinds(
            'SELECT COUNT(Id) rowCount ' +
                'FROM ' + objectApiName + ' ' +
                'WHERE Source_Org__c = :sourceOrgId',
            new Map<String, Object>{ 'sourceOrgId' => sourceOrgId },
            AccessLevel.USER_MODE
        );

        if (results.isEmpty()) {
            return 0;
        }

        return Integer.valueOf(String.valueOf(results[0].get('rowCount')));
    }

    private static Integer countSourceScopedRows(
        String objectApiName,
        Id sourceOrgId,
        String sourceOrgExternalId
    ) {
        if (sourceOrgId == null && String.isBlank(sourceOrgExternalId)) {
            return 0;
        }

        String queryText =
            'SELECT COUNT(Id) rowCount ' +
            'FROM ' + objectApiName + ' ';

        if (sourceOrgId != null) {
            queryText += 'WHERE Source_Org__c = :sourceOrgId';
        } else {
            queryText += 'WHERE Source_Org__c = null AND SourceOrgId__c = :sourceOrgExternalId';
        }

        List<SObject> results = Database.queryWithBinds(
            queryText,
            new Map<String, Object>{
                'sourceOrgId' => sourceOrgId,
                'sourceOrgExternalId' => sourceOrgExternalId
            },
            AccessLevel.USER_MODE
        );

        if (results.isEmpty()) {
            return 0;
        }

        return Integer.valueOf(String.valueOf(results[0].get('rowCount')));
    }

    private static Boolean isSynchronousRetentionCleanupSafe(
        SecurityScanRetentionCleanupService.CleanupResult retentionResult
    ) {
        if (retentionResult == null) {
            return true;
        }

        Integer totalRows =
            retentionResult.scanDeleteCount +
            retentionResult.detailDeleteCount +
            retentionResult.metricDeleteCount +
            retentionResult.findingDeleteCount +
            retentionResult.assetSnapshotDeleteCount +
            retentionResult.assetUsageDeleteCount;
        return totalRows <= MAX_SYNCHRONOUS_DELETE_ROWS;
    }

    private static Boolean hasStandardCleanupWork(
        SecurityScanRetentionCleanupService.CleanupResult retentionResult
    ) {
        return retentionResult != null &&
            (
                retentionResult.scanDeleteCount > 0 ||
                retentionResult.detailDeleteCount > 0 ||
                retentionResult.metricDeleteCount > 0 ||
                retentionResult.findingDeleteCount > 0 ||
                retentionResult.assetSnapshotDeleteCount > 0 ||
                retentionResult.assetUsageDeleteCount > 0
            );
    }

    private static EmergencySelectionPlan buildEmergencySelectionPlan(
        SourceScope scope,
        Integer maxEmergencyScans,
        Integer maxEmergencyDetailRows,
        Boolean previewOnly,
        Boolean sandboxAllowed
    ) {
        EmergencySelectionPlan plan = new EmergencySelectionPlan();
        plan.result = initialiseEmergencyResult(previewOnly, sandboxAllowed);

        List<Security_Scan__c> scopedScans = queryScopedScans(scope);

        if (scopedScans.isEmpty()) {
            addWarning(plan.result.warnings, 'No local scan scope was found for emergency detail cleanup.');
            return plan;
        }

        Set<Id> scanIds = new Map<Id, Security_Scan__c>(scopedScans).keySet();
        Map<Id, Integer> detailCountByScanId = queryDetailCounts(scanIds);
        Map<Id, String> suggestedPreservationReasonByScanId = scope.sourceOrgId == null
            ? new Map<Id, String>()
            : SecurityScanRetentionBaselineService.getSuggestedPreservationReasonByScanId(scope.sourceOrgId);
        Id latestScanId = scopedScans[scopedScans.size() - 1].Id;
        Integer selectedDetailRows = 0;

        for (Security_Scan__c scan : scopedScans) {
            Integer detailCount = getCount(detailCountByScanId, scan.Id);
            Boolean preserved = false;
            String preservationReason = null;
            Boolean eligible = false;

            if (scan.Id == latestScanId) {
                preserved = true;
                preservationReason = 'Latest scan preserved.';
            } else if (isPreservedByMarker(scan)) {
                preserved = true;
                preservationReason = getMarkerPreservationReason(scan);
            } else if (suggestedPreservationReasonByScanId.containsKey(scan.Id)) {
                preserved = true;
                preservationReason = suggestedPreservationReasonByScanId.get(scan.Id);
            } else if (!isTerminalStatus(scan.ScanStatus__c)) {
                preserved = true;
                preservationReason = 'Scan status is not terminal and is preserved by default.';
            } else if (detailCount <= 0) {
                preserved = true;
                preservationReason = 'No detail rows remain for this scan.';
            } else {
                eligible = true;
                plan.result.candidateScanCount++;
            }

            Boolean selected = false;
            if (eligible &&
                plan.selectedScanIds.size() < maxEmergencyScans &&
                selectedDetailRows + detailCount <= maxEmergencyDetailRows) {
                plan.selectedScanIds.add(scan.Id);
                selectedDetailRows += detailCount;
                selected = true;
            } else if (eligible) {
                plan.result.skippedScanCount++;
            } else if (preserved) {
                plan.result.preservedScanCount++;
            }

            if (plan.result.candidates.size() < MAX_CANDIDATES) {
                EmergencyDetailCandidate candidate = new EmergencyDetailCandidate();
                candidate.scanId = scan.Id;
                candidate.scanName = scan.Name;
                candidate.createdDate = scan.CreatedDate;
                candidate.scanStatus = scan.ScanStatus__c;
                candidate.detailRowCount = detailCount;
                candidate.preserved = preserved;
                candidate.preservationReason = preservationReason;
                candidate.wouldDelete = selected;
                plan.result.candidates.add(candidate);
            }
        }

        plan.result.selectedScanCount = plan.selectedScanIds.size();
        plan.result.detailDeleteCount = selectedDetailRows;

        if (plan.result.candidateScanCount > 0 && plan.result.selectedScanCount == 0) {
            addWarning(
                plan.result.warnings,
                'Emergency detail cleanup found eligible scans but none fit within the current safety caps.'
            );
        }

        if (scopedScans.size() > MAX_CANDIDATES) {
            addWarning(
                plan.result.warnings,
                'Emergency candidate list was capped to the first ' + String.valueOf(MAX_CANDIDATES) + ' scans in scope.'
            );
        }

        return plan;
    }

    private static EmergencyDetailCleanupResult initialiseEmergencyResult(
        Boolean previewOnly,
        Boolean sandboxAllowed
    ) {
        EmergencyDetailCleanupResult result = new EmergencyDetailCleanupResult();
        result.previewOnly = previewOnly;
        result.sandboxAllowed = sandboxAllowed;
        result.startedBatch = false;
        result.asyncJobId = null;
        result.candidateScanCount = 0;
        result.selectedScanCount = 0;
        result.detailDeleteCount = 0;
        result.preservedScanCount = 0;
        result.skippedScanCount = 0;
        result.candidates = new List<EmergencyDetailCandidate>();
        result.warnings = new List<String>();
        return result;
    }

    private static EmergencyDetailCleanupResult buildEmergencySkippedResult(
        Boolean previewOnly,
        Boolean sandboxAllowed,
        String warningMessage
    ) {
        EmergencyDetailCleanupResult result = initialiseEmergencyResult(previewOnly, sandboxAllowed);
        addWarning(result.warnings, warningMessage);
        return result;
    }

    private static Map<Id, Integer> queryDetailCounts(Set<Id> scanIds) {
        Map<Id, Integer> detailCountByScanId = new Map<Id, Integer>();

        if (scanIds == null || scanIds.isEmpty()) {
            return detailCountByScanId;
        }

        for (AggregateResult row : [
            SELECT SecurityScan__c scanId, COUNT(Id) rowCount
            FROM Security_Scan_Detail__c
            WHERE SecurityScan__c IN :scanIds
            WITH USER_MODE
            GROUP BY SecurityScan__c
        ]) {
            detailCountByScanId.put(
                (Id) row.get('scanId'),
                Integer.valueOf(String.valueOf(row.get('rowCount')))
            );
        }

        return detailCountByScanId;
    }

    private static Integer normaliseRetainDays(Integer retainDays) {
        return retainDays == null || retainDays < DEFAULT_RETAIN_DAYS
            ? DEFAULT_RETAIN_DAYS
            : retainDays;
    }

    private static Integer normaliseMaxScans(Integer maxScans) {
        return maxScans == null || maxScans <= 0 ? DEFAULT_MAX_SCANS : maxScans;
    }

    private static Integer normaliseMaxEmergencyScans(Integer maxEmergencyScans) {
        if (maxEmergencyScans == null || maxEmergencyScans <= 0) {
            return DEFAULT_MAX_EMERGENCY_SCANS;
        }

        return maxEmergencyScans > MAX_EMERGENCY_SCANS
            ? MAX_EMERGENCY_SCANS
            : maxEmergencyScans;
    }

    private static Integer normaliseMaxEmergencyDetailRows(Integer maxEmergencyDetailRows) {
        if (maxEmergencyDetailRows == null || maxEmergencyDetailRows <= 0) {
            return DEFAULT_MAX_EMERGENCY_DETAIL_ROWS;
        }

        return maxEmergencyDetailRows > MAX_EMERGENCY_DETAIL_ROWS
            ? MAX_EMERGENCY_DETAIL_ROWS
            : maxEmergencyDetailRows;
    }

    private static Integer getCount(Map<Id, Integer> countsByScanId, Id scanId) {
        return countsByScanId.containsKey(scanId) ? countsByScanId.get(scanId) : 0;
    }

    private static void mergeWarnings(List<String> targetWarnings, List<String> sourceWarnings) {
        if (targetWarnings == null || sourceWarnings == null) {
            return;
        }

        for (String warningMessage : sourceWarnings) {
            addWarning(targetWarnings, warningMessage);
        }
    }

    private static void addWarning(List<String> warnings, String warningMessage) {
        if (warnings == null || String.isBlank(warningMessage) || warnings.size() >= MAX_WARNINGS) {
            return;
        }

        warnings.add(warningMessage);
    }

    private static Boolean isSandboxExecutionContext() {
        if (Test.isRunningTest() && sandboxOverride != null) {
            return sandboxOverride;
        }

        try {
            return [
                SELECT IsSandbox
                FROM Organization
                WITH USER_MODE
                LIMIT 1
            ].IsSandbox;
        } catch (Exception ex) {
            return false;
        }
    }

    private static Boolean isPreservedByMarker(Security_Scan__c scan) {
        return scan != null &&
            (
                scan.Preserve_From_Retention__c == true ||
                !String.isBlank(scan.Retention_Baseline_Type__c) ||
                !String.isBlank(scan.Retention_Baseline_Key__c)
            );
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

        return normalisedStatus == 'completed' ||
            normalisedStatus == 'completedwithwarnings' ||
            normalisedStatus == 'failed' ||
            normalisedStatus == 'error';
    }

    private static String normaliseText(String value) {
        if (String.isBlank(value)) {
            return null;
        }

        return value.trim().toLowerCase().replaceAll('[^a-z0-9]', '');
    }
}
