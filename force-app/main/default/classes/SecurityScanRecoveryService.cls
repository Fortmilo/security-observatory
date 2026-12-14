public inherited sharing class SecurityScanRecoveryService {
    @TestVisible
    private static final Integer STALE_LOCK_THRESHOLD_MINUTES = 15;
    @TestVisible
    private static final Integer MAX_LOCK_ROWS = 10;
    @TestVisible
    private static final Set<String> ACTIVE_SCAN_JOB_CLASS_NAMES = new Set<String>{
        'SecurityScanQueueable',
        'SecurityScanFailureMarkerQueueable'
    };
    private static final String MANAGE_SETTINGS_PERMISSION = 'Security_Observatory_Manage_Settings';
    private static final String ADMIN_ACCESS_PERMISSION = 'Security_Observatory_Admin_Access';
    private static final String MANAGE_DENIED_MESSAGE = 'You do not have permission to recover Security Observatory scan locks.';
    private static final String STALE_CLOSE_SUMMARY = 'Operator closed stale scan lock after no active scan job was found.';
    private static final Set<String> IN_PROGRESS_SCAN_STATUSES = new Set<String>{
        'Queued',
        'Running'
    };
    @TestVisible
    private static final Set<String> ACTIVE_SCAN_JOB_STATUSES = new Set<String>{
        'Queued',
        'Processing',
        'Preparing',
        'Holding'
    };
    private static final List<Schema.SObjectField> READ_FIELDS = new List<Schema.SObjectField>{
        Security_Scan__c.Name,
        Security_Scan__c.ScanType__c,
        Security_Scan__c.ScanStatus__c,
        Security_Scan__c.StartedAt__c,
        Security_Scan__c.Summary__c,
        Security_Scan__c.CreatedDate
    };
    private static final List<Schema.SObjectField> UPDATE_FIELDS = new List<Schema.SObjectField>{
        Security_Scan__c.ScanStatus__c,
        Security_Scan__c.CompletedAt__c,
        Security_Scan__c.ErrorCount__c,
        Security_Scan__c.DurationMilliseconds__c,
        Security_Scan__c.Summary__c
    };

    @TestVisible
    private static AsyncJobGateway asyncJobGateway = new AsyncJobGateway();
    @TestVisible
    private static RecoveryRetentionGateway recoveryRetentionGateway = new RecoveryRetentionGateway();
    @TestVisible
    private static Boolean forceRecoveryUpdateFailureForTest = false;

    public class ScanRecoveryStatus {
        @AuraEnabled
        public Boolean hasLocks;
        @AuraEnabled
        public Boolean canManage;
        @AuraEnabled
        public String statusLabel;
        @AuraEnabled
        public String message;
        @AuraEnabled
        public List<ScanLockRow> locks;
    }

    public class ScanLockRow {
        @AuraEnabled
        public String scanName;
        @AuraEnabled
        public String scanType;
        @AuraEnabled
        public String scanStatus;
        @AuraEnabled
        public Datetime createdAt;
        @AuraEnabled
        public Datetime startedAt;
        @AuraEnabled
        public Integer ageMinutes;
        @AuraEnabled
        public String safeSummary;
        @AuraEnabled
        public String lockStateLabel;
        @AuraEnabled
        public String recoveryActionLabel;
        @AuraEnabled
        public Boolean recoverable;
        @AuraEnabled
        public String reason;
    }

    @TestVisible
    private class AsyncJobSnapshot {
        @TestVisible
        Boolean querySucceeded = true;
        @TestVisible
        Integer activeJobCount = 0;
    }

    @TestVisible
    private virtual with sharing class AsyncJobGateway {
        protected virtual AsyncJobSnapshot getActiveScanLifecycleJobSnapshot() {
            AsyncJobSnapshot snapshot = new AsyncJobSnapshot();
            List<ApexClass> scanLifecycleClasses = [
                SELECT Id
                FROM ApexClass
                WHERE Name IN :ACTIVE_SCAN_JOB_CLASS_NAMES
                WITH USER_MODE
            ];

            if (scanLifecycleClasses.isEmpty()) {
                return snapshot;
            }

            Set<Id> scanLifecycleClassIds = new Set<Id>();
            for (ApexClass scanLifecycleClass : scanLifecycleClasses) {
                scanLifecycleClassIds.add(scanLifecycleClass.Id);
            }

            snapshot.activeJobCount = [
                SELECT COUNT()
                FROM AsyncApexJob
                WHERE
                    ApexClassId IN :scanLifecycleClassIds
                    AND Status IN :ACTIVE_SCAN_JOB_STATUSES
                WITH USER_MODE
            ];
            return snapshot;
        }
    }

    @TestVisible
    private virtual class RecoveryRetentionGateway {
        protected virtual SecurityScanRetentionCleanupService.RuntimeRetentionOutcome enforceAfterRecovery(
            Set<Id> recoveredFailedScanIds
        ) {
            return SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterRecovery(
                recoveredFailedScanIds
            );
        }
    }

    private class LockDecision {
        String lockStateLabel;
        String recoveryActionLabel;
        Boolean recoverable;
        String reason;
    }

    public static ScanRecoveryStatus getActiveScanRecoveryStatus(
        Boolean canManage
    ) {
        return buildStatus(canManage, null);
    }

    public static ScanRecoveryStatus closeStaleScanLock(String scanName) {
        enforceRecoveryManagementAccess();
        enforceScanUpdateAccess();

        String safeScanName = normaliseScanName(scanName);
        List<Security_Scan__c> matchingLocks = [
            SELECT
                Id,
                Name,
                ScanType__c,
                ScanStatus__c,
                CreatedDate,
                StartedAt__c,
                Summary__c,
                ErrorCount__c
            FROM Security_Scan__c
            WHERE
                Name = :safeScanName
                AND ScanStatus__c IN :IN_PROGRESS_SCAN_STATUSES
            WITH USER_MODE
            LIMIT 2
        ];

        if (matchingLocks.isEmpty()) {
            return buildStatus(
                true,
                'Scan lock is no longer queued or running.'
            );
        }

        if (matchingLocks.size() > 1) {
            throw new AuraHandledException(
                'Scan lock name is ambiguous. Refresh the recovery panel and try again.'
            );
        }

        AsyncJobSnapshot asyncSnapshot = loadAsyncJobSnapshot();
        LockDecision decision = classifyLock(
            matchingLocks[0],
            asyncSnapshot,
            1,
            System.now()
        );

        if (decision.recoverable != true) {
            throw new AuraHandledException(
                'Scan lock is not recoverable. ' + decision.reason
            );
        }

        closeLocks(new List<Security_Scan__c>{ matchingLocks[0] });
        return buildStatus(true, 'Stale scan lock closed.');
    }

    public static Integer selfHealStaleScanLocksBeforeScanStart() {
        List<Security_Scan__c> locks = loadScanLocks();

        if (locks.isEmpty()) {
            return 0;
        }

        AsyncJobSnapshot asyncSnapshot = loadAsyncJobSnapshot();

        if (
            asyncSnapshot.querySucceeded != true ||
            asyncSnapshot.activeJobCount == null ||
            asyncSnapshot.activeJobCount > 0
        ) {
            return 0;
        }

        Datetime nowValue = System.now();
        List<Security_Scan__c> staleLocks = new List<Security_Scan__c>();

        for (Security_Scan__c lockRecord : locks) {
            LockDecision decision = classifyLock(
                lockRecord,
                asyncSnapshot,
                locks.size(),
                nowValue
            );

            if (decision.recoverable == true) {
                staleLocks.add(lockRecord);
            }
        }

        if (staleLocks.isEmpty()) {
            return 0;
        }

        try {
            closeLocks(staleLocks);
            return staleLocks.size();
        } catch (Exception ignoredException) {
            return 0;
        }
    }

    private static ScanRecoveryStatus buildStatus(
        Boolean canManage,
        String messageOverride
    ) {
        enforceScanReadAccess();

        List<Security_Scan__c> locks = loadScanLocks();
        AsyncJobSnapshot asyncSnapshot = loadAsyncJobSnapshot();
        Datetime nowValue = System.now();

        ScanRecoveryStatus status = new ScanRecoveryStatus();
        status.canManage = canManage == true;
        status.hasLocks = !locks.isEmpty();
        status.locks = new List<ScanLockRow>();

        for (Security_Scan__c lockRecord : locks) {
            status.locks.add(
                buildRow(lockRecord, asyncSnapshot, locks.size(), nowValue)
            );
        }

        if (!status.hasLocks) {
            status.statusLabel = 'None';
            status.message = String.isBlank(messageOverride)
                ? 'No queued or running scan locks detected.'
                : messageOverride;
            return status;
        }

        status.statusLabel = 'Locks detected';
        status.message = String.isBlank(messageOverride)
            ? 'Queued or running scan locks require review before recovery.'
            : messageOverride;
        return status;
    }

    private static ScanLockRow buildRow(
        Security_Scan__c lockRecord,
        AsyncJobSnapshot asyncSnapshot,
        Integer lockCount,
        Datetime nowValue
    ) {
        LockDecision decision = classifyLock(
            lockRecord,
            asyncSnapshot,
            lockCount,
            nowValue
        );

        ScanLockRow row = new ScanLockRow();
        row.scanName = lockRecord.Name;
        row.scanType = safeDisplay(lockRecord.ScanType__c, 'Not captured');
        row.scanStatus = safeDisplay(lockRecord.ScanStatus__c, 'Unknown');
        row.createdAt = lockRecord.CreatedDate;
        row.startedAt = lockRecord.StartedAt__c;
        row.ageMinutes = calculateAgeMinutes(lockRecord, nowValue);
        row.safeSummary = sanitiseSummary(lockRecord.Summary__c);
        row.lockStateLabel = decision.lockStateLabel;
        row.recoveryActionLabel = decision.recoveryActionLabel;
        row.recoverable = decision.recoverable;
        row.reason = decision.reason;
        return row;
    }

    private static LockDecision classifyLock(
        Security_Scan__c lockRecord,
        AsyncJobSnapshot asyncSnapshot,
        Integer lockCount,
        Datetime nowValue
    ) {
        LockDecision decision = new LockDecision();
        decision.recoverable = false;
        decision.recoveryActionLabel = 'None';

        if (
            lockRecord == null ||
            !IN_PROGRESS_SCAN_STATUSES.contains(lockRecord.ScanStatus__c)
        ) {
            decision.lockStateLabel = 'None';
            decision.reason = 'Scan lock is no longer queued or running.';
            return decision;
        }

        if (asyncSnapshot == null || asyncSnapshot.querySucceeded != true) {
            decision.lockStateLabel = 'Unknown';
            decision.reason = 'Active scan job state could not be confirmed safely.';
            return decision;
        }

        if (
            asyncSnapshot.activeJobCount != null &&
            asyncSnapshot.activeJobCount > 1
        ) {
            decision.lockStateLabel = 'Ambiguous';
            decision.reason = 'Multiple active scan jobs were found, so recovery is not safe.';
            return decision;
        }

        if (
            asyncSnapshot.activeJobCount != null &&
            asyncSnapshot.activeJobCount == 1
        ) {
            if (lockCount != null && lockCount > 1) {
                decision.lockStateLabel = 'Ambiguous';
                decision.reason = 'An active scan job exists and multiple scan locks are present.';
                return decision;
            }

            decision.lockStateLabel = 'Active';
            decision.reason = 'An active scan job is still present.';
            return decision;
        }

        Integer ageMinutes = calculateAgeMinutes(lockRecord, nowValue);

        if (ageMinutes < STALE_LOCK_THRESHOLD_MINUTES) {
            decision.lockStateLabel = 'Unknown';
            decision.reason = 'Scan lock is recent; wait before attempting recovery.';
            return decision;
        }

        decision.lockStateLabel = 'Stale';
        decision.recoveryActionLabel = 'Close stale scan';
        decision.recoverable = true;
        decision.reason = 'No active scan job was found for this older scan lock.';
        return decision;
    }

    private static List<Security_Scan__c> loadScanLocks() {
        return [
            SELECT
                Id,
                Name,
                ScanType__c,
                ScanStatus__c,
                CreatedDate,
                StartedAt__c,
                Summary__c,
                ErrorCount__c
            FROM Security_Scan__c
            WHERE ScanStatus__c IN :IN_PROGRESS_SCAN_STATUSES
            WITH USER_MODE
            ORDER BY CreatedDate DESC
            LIMIT :MAX_LOCK_ROWS
        ];
    }

    private static AsyncJobSnapshot loadAsyncJobSnapshot() {
        try {
            if (asyncJobGateway == null) {
                return new AsyncJobSnapshot();
            }

            AsyncJobSnapshot snapshot = asyncJobGateway.getActiveScanLifecycleJobSnapshot();
            return snapshot == null ? new AsyncJobSnapshot() : snapshot;
        } catch (Exception ignoredException) {
            AsyncJobSnapshot snapshot = new AsyncJobSnapshot();
            snapshot.querySucceeded = false;
            snapshot.activeJobCount = null;
            return snapshot;
        }
    }

    private static void closeLocks(List<Security_Scan__c> locks) {
        if (locks == null || locks.isEmpty()) {
            return;
        }

        Datetime nowValue = System.now();
        List<Security_Scan__c> updates = new List<Security_Scan__c>();
        Set<Id> recoveredFailedScanIds = new Set<Id>();

        for (Security_Scan__c lockRecord : locks) {
            Security_Scan__c scanUpdate = new Security_Scan__c();
            scanUpdate.Id = lockRecord.Id;
            scanUpdate.ScanStatus__c = 'Failed';
            scanUpdate.CompletedAt__c = nowValue;
            scanUpdate.ErrorCount__c = lockRecord.ErrorCount__c == null ||
                lockRecord.ErrorCount__c < 1
                ? 1
                : lockRecord.ErrorCount__c;
            scanUpdate.Summary__c = STALE_CLOSE_SUMMARY;

            if (lockRecord.StartedAt__c != null) {
                scanUpdate.DurationMilliseconds__c = Math.max(
                    0,
                    nowValue.getTime() - lockRecord.StartedAt__c.getTime()
                );
            }

            updates.add(scanUpdate);
            recoveredFailedScanIds.add(scanUpdate.Id);
        }

        if (Test.isRunningTest() && forceRecoveryUpdateFailureForTest == true) {
            throw new RecoveryUpdateException();
        }
        Database.update(updates, AccessLevel.USER_MODE);
        enforceFailedRetentionAfterRecoveryBestEffort(recoveredFailedScanIds);
    }

    private static void enforceFailedRetentionAfterRecoveryBestEffort(
        Set<Id> recoveredFailedScanIds
    ) {
        try {
            RecoveryRetentionGateway effectiveGateway = recoveryRetentionGateway ==
                null
                ? new RecoveryRetentionGateway()
                : recoveryRetentionGateway;
            effectiveGateway.enforceAfterRecovery(recoveredFailedScanIds);
        } catch (Exception ignoredException) {
            // Recovery is authoritative after its USER_MODE update succeeds.
        }
    }

    private static Integer calculateAgeMinutes(
        Security_Scan__c lockRecord,
        Datetime nowValue
    ) {
        Datetime startedAt = lockRecord == null
            ? null
            : lockRecord.StartedAt__c;
        Datetime createdAt = lockRecord == null ? null : lockRecord.CreatedDate;
        Datetime ageAnchor = startedAt == null ? createdAt : startedAt;

        if (ageAnchor == null || nowValue == null) {
            return 0;
        }

        Long ageMillis = nowValue.getTime() - ageAnchor.getTime();

        if (ageMillis <= 0) {
            return 0;
        }

        Long minutes = ageMillis / 60000;
        return minutes > 2147483647
            ? 2147483647
            : Integer.valueOf(String.valueOf(minutes));
    }

    private static String normaliseScanName(String scanName) {
        if (String.isBlank(scanName)) {
            throw new AuraHandledException('Scan name is required.');
        }

        String safeScanName = sanitiseSummary(scanName);

        if (safeScanName.length() > 80) {
            throw new AuraHandledException('Scan name is invalid.');
        }

        return safeScanName;
    }

    private static String sanitiseSummary(String value) {
        if (String.isBlank(value)) {
            return 'Not captured';
        }

        String safeValue = value
            .replace('\r', ' ')
            .replace('\n', ' ')
            .replace('\t', ' ')
            .replace('<', ' ')
            .replace('>', ' ')
            .trim();

        while (safeValue.contains('  ')) {
            safeValue = safeValue.replace('  ', ' ');
        }

        safeValue = SecurityIpAddressSanitizer.redact(safeValue);

        String lowerValue = safeValue.toLowerCase();
        for (
            String forbiddenTerm : new List<String>{
                'access token',
                'refresh token',
                'session id',
                'session_id',
                'authorization',
                'auth header',
                'bearer ',
                'password',
                'secret',
                'private key',
                'certificate body',
                'raw response',
                'raw body',
                'asyncapexjob',
                'crontrigger'
            }
        ) {
            if (lowerValue.contains(forbiddenTerm)) {
                return 'Sanitised scan lifecycle status is available.';
            }
        }

        if (safeValue.length() > 255) {
            return safeValue.substring(0, 255);
        }

        return safeValue;
    }

    private static String safeDisplay(String value, String fallback) {
        return String.isBlank(value) ? fallback : sanitiseSummary(value);
    }

    private static void enforceRecoveryManagementAccess() {
        if (
            FeatureManagement.checkPermission(MANAGE_SETTINGS_PERMISSION) &&
            FeatureManagement.checkPermission(ADMIN_ACCESS_PERMISSION)
        ) {
            return;
        }

        throw new AuraHandledException(MANAGE_DENIED_MESSAGE);
    }

    private static void enforceScanReadAccess() {
        Schema.DescribeSObjectResult objectDescribe = Security_Scan__c.SObjectType.getDescribe();

        if (!objectDescribe.isAccessible()) {
            throw new AuraHandledException(
                'You do not have access to view scan lock recovery status.'
            );
        }

        for (Schema.SObjectField fieldToken : READ_FIELDS) {
            if (!fieldToken.getDescribe().isAccessible()) {
                throw new AuraHandledException(
                    'You do not have field access to view scan lock recovery status.'
                );
            }
        }
    }

    private static void enforceScanUpdateAccess() {
        Schema.DescribeSObjectResult objectDescribe = Security_Scan__c.SObjectType.getDescribe();

        if (!objectDescribe.isAccessible() || !objectDescribe.isUpdateable()) {
            throw new AuraHandledException(
                'You do not have access to update scan lock recovery status.'
            );
        }

        for (Schema.SObjectField fieldToken : UPDATE_FIELDS) {
            if (!fieldToken.getDescribe().isUpdateable()) {
                throw new AuraHandledException(
                    'You do not have field access to update scan lock recovery status.'
                );
            }
        }
    }

    private class RecoveryUpdateException extends Exception {
    }
}
