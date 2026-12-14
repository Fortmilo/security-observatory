public inherited sharing class SecurityScanAggressiveRetentionBatch
    implements Database.Batchable<SObject>, Database.Stateful {
    private static final String PHASE_DETAIL = 'detail';
    private static final String PHASE_METRIC = 'metric';
    private static final String PHASE_FINDING = 'finding';
    private static final String PHASE_ASSET_SNAPSHOT = 'asset_snapshot';
    private static final String PHASE_ASSET_USAGE = 'asset_usage';
    private static final String PHASE_SCAN = 'scan';

    private Set<Id> candidateScanIds;
    private Set<Id> blockedScanIds;
    private String phase;
    private Integer successCount = 0;
    private Integer failureCount = 0;

    public SecurityScanAggressiveRetentionBatch(Set<Id> candidateScanIds) {
        this(candidateScanIds, PHASE_DETAIL, new Set<Id>());
    }

    public SecurityScanAggressiveRetentionBatch(
        Set<Id> candidateScanIds,
        String phase,
        Set<Id> blockedScanIds
    ) {
        this.candidateScanIds = candidateScanIds == null ? new Set<Id>() : new Set<Id>(candidateScanIds);
        this.phase = String.isBlank(phase) ? PHASE_DETAIL : phase;
        this.blockedScanIds = blockedScanIds == null ? new Set<Id>() : new Set<Id>(blockedScanIds);
    }

    public Database.QueryLocator start(Database.BatchableContext context) {
        Set<Id> activeScanIds = new Set<Id>(candidateScanIds);
        activeScanIds.removeAll(blockedScanIds);

        if (activeScanIds.isEmpty()) {
            return Database.getQueryLocator('SELECT Id FROM Security_Scan__c WHERE Id = null');
        }

        if (phase == PHASE_DETAIL) {
            return Database.getQueryLocator([
                SELECT Id, SecurityScan__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c IN :activeScanIds
                WITH USER_MODE
            ]);
        }

        if (phase == PHASE_METRIC) {
            return Database.getQueryLocator([
                SELECT Id, SecurityScan__c
                FROM Security_Metric__c
                WHERE SecurityScan__c IN :activeScanIds
                WITH USER_MODE
            ]);
        }

        if (phase == PHASE_FINDING) {
            return Database.getQueryLocator([
                SELECT Id, SecurityScan__c
                FROM Security_Finding__c
                WHERE SecurityScan__c IN :activeScanIds
                WITH USER_MODE
            ]);
        }

        if (phase == PHASE_ASSET_SNAPSHOT) {
            return Database.getQueryLocator([
                SELECT Id, SecurityScan__c
                FROM Security_Asset_Snapshot__c
                WHERE SecurityScan__c IN :activeScanIds
                WITH USER_MODE
            ]);
        }

        if (phase == PHASE_ASSET_USAGE) {
            return Database.getQueryLocator([
                SELECT Id, SecurityScan__c
                FROM Security_Asset_Usage__c
                WHERE SecurityScan__c IN :activeScanIds
                WITH USER_MODE
            ]);
        }

        return Database.getQueryLocator([
            SELECT Id
            FROM Security_Scan__c
            WHERE Id IN :activeScanIds
            WITH USER_MODE
        ]);
    }

    public void execute(Database.BatchableContext context, List<SObject> scope) {
        if (scope == null || scope.isEmpty()) {
            return;
        }

        // Batch retention is restricted to a precomputed set of old Security Observatory scan Ids.
        Database.DeleteResult[] deleteResults = Database.delete(scope, false, AccessLevel.SYSTEM_MODE);

        for (Integer index = 0; index < deleteResults.size(); index++) {
            Database.DeleteResult deleteResult = deleteResults[index];
            SObject record = scope[index];

            if (deleteResult.isSuccess()) {
                successCount++;
                continue;
            }

            failureCount++;
            Id blockedScanId = getScanId(record);

            if (blockedScanId != null) {
                blockedScanIds.add(blockedScanId);
            }
        }
    }

    public void finish(Database.BatchableContext context) {
        SecurityObservatoryLogger.info(
            'SecurityScanAggressiveRetentionBatch',
            null,
            null,
            'Aggressive retention batch phase completed. Phase=' +
                phase +
                '; CandidateScans=' +
                String.valueOf(candidateScanIds.size()) +
                '; BlockedScans=' +
                String.valueOf(blockedScanIds.size()) +
                '; DeletedRows=' +
                String.valueOf(successCount) +
                '; FailedRows=' +
                String.valueOf(failureCount)
        );

        String nextPhase = getNextPhase();

        if (!String.isBlank(nextPhase) && !Test.isRunningTest()) {
            Database.executeBatch(
                new SecurityScanAggressiveRetentionBatch(candidateScanIds, nextPhase, blockedScanIds),
                200
            );
        }
    }

    private Id getScanId(SObject record) {
        if (record == null) {
            return null;
        }

        if (phase == PHASE_SCAN) {
            return (Id) record.get('Id');
        }

        return (Id) record.get('SecurityScan__c');
    }

    private String getNextPhase() {
        if (phase == PHASE_DETAIL) {
            return PHASE_METRIC;
        }

        if (phase == PHASE_METRIC) {
            return PHASE_FINDING;
        }

        if (phase == PHASE_FINDING) {
            return PHASE_ASSET_SNAPSHOT;
        }

        if (phase == PHASE_ASSET_SNAPSHOT) {
            return PHASE_ASSET_USAGE;
        }

        if (phase == PHASE_ASSET_USAGE) {
            return PHASE_SCAN;
        }

        return null;
    }
}
