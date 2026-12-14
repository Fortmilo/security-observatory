public inherited sharing class SandboxDetailCleanupBatch
    implements Database.Batchable<SObject>, Database.Stateful {
    private Set<Id> scanIds;
    private Integer successCount = 0;
    private Integer failureCount = 0;

    public SandboxDetailCleanupBatch(Set<Id> scanIds) {
        this.scanIds = scanIds == null ? new Set<Id>() : new Set<Id>(scanIds);
    }

    public Database.QueryLocator start(Database.BatchableContext context) {
        if (scanIds.isEmpty()) {
            return Database.getQueryLocator('SELECT Id FROM Security_Scan_Detail__c WHERE Id = null');
        }

        return Database.getQueryLocator([
            SELECT Id
            FROM Security_Scan_Detail__c
            WHERE SecurityScan__c IN :scanIds
            WITH USER_MODE
        ]);
    }

    public void execute(Database.BatchableContext context, List<SObject> scope) {
        if (scope == null || scope.isEmpty()) {
            return;
        }

        // Sandbox-only cleanup is bounded by start() to the selected scan IDs.
        // SYSTEM_MODE prevents operator CRUD restrictions from leaving stale local detail evidence.
        Database.DeleteResult[] deleteResults = Database.delete(
            scope,
            false,
            AccessLevel.SYSTEM_MODE
        );

        for (Database.DeleteResult deleteResult : deleteResults) {
            if (deleteResult.isSuccess()) {
                successCount++;
            } else {
                failureCount++;
            }
        }
    }

    public void finish(Database.BatchableContext context) {
        SecurityObservatoryLogger.info(
            'SandboxDetailCleanupBatch',
            null,
            null,
            'Sandbox emergency detail cleanup completed. ScanCount=' +
                scanIds.size() +
                '; DeletedDetailRows=' +
                successCount +
                '; FailedDetailRows=' +
                failureCount
        );
    }
}
