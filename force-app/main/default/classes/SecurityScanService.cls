public inherited sharing class SecurityScanService {
    @TestVisible
    private static final String RUN_SCAN_CUSTOM_PERMISSION = 'SecurityObservatory_Run_Scan';
    private static final String RUN_SCAN_DENIED_MESSAGE = 'You do not have permission to run Security Observatory scans.';
    private static final String SCAN_START_FAILED_MESSAGE = 'Security scan could not be queued safely.';
    private static final String PRE_START_CLEANUP_FAILED_MESSAGE = 'Scan start is unavailable because completed evidence cleanup could not be completed safely.';
    private static final String EFFECTIVE_EVIDENCE_LEVEL_INVALID_MESSAGE = 'Scan start is unavailable because the effective evidence level could not be validated safely.';
    @TestVisible
    private static final Integer MANUAL_QUEUEABLE_MAX_STACK_DEPTH = 7;
    @TestVisible
    private static final String FIRST_RUN_SETUP_REQUIRED_MESSAGE = 'Complete Security Observatory setup and verify the Tooling connection before starting a scan.';
    public static final String SCAN_OVERLAP_MESSAGE = 'A Security Observatory scan is already queued or running. Wait for it to finish before starting another scan.';
    private static final Set<String> IN_PROGRESS_SCAN_STATUSES = new Set<String>{
        'Queued',
        'Running'
    };
    private static final Set<String> SUPPORTED_EFFECTIVE_EVIDENCE_LEVELS = new Set<String>{
        'TopIssues',
        'Balanced',
        'Everything'
    };
    @TestVisible
    private static Boolean canRunScanOverride;
    @TestVisible
    private static SetupReadinessProvider setupReadinessProvider = new SetupReadinessProvider();
    @TestVisible
    private static Boolean recoveryCompletedForNextStart = false;
    @TestVisible
    private static ScanStartGateway scanStartGateway = new ScanStartGateway();
    @TestVisible
    private static SecurityScanStoragePreflightService.ScanCapacityDecision storagePreflightDecisionOverride;

    @TestVisible
    private virtual class SetupReadinessProvider {
        protected virtual Boolean hasEverReachedReadyForScanStart() {
            return SecurityToolingPreflightService.hasEverReachedReadyForScanStart();
        }
    }

    @TestVisible
    private virtual with sharing class ScanStartGateway {
        protected virtual List<String> buildScannerKeys(
            List<String> checksRequested
        ) {
            return SecurityScanQueueable.buildScannerKeysForChecksRequested(
                checksRequested
            );
        }

        protected virtual void selfHealStaleScanLocks() {
            SecurityScanRecoveryService.selfHealStaleScanLocksBeforeScanStart();
        }

        protected virtual Security_Source_Org__c lockLocalSourceOrg() {
            return SecuritySourceOrgService.getOrCreateAndLockLocalSourceOrgForScanStart();
        }

        protected virtual Boolean hasInProgressScan() {
            return SecurityScanService.hasInProgressScan();
        }

        protected virtual SecurityObservatorySettingsService.EffectiveSettings getEffectiveSettings() {
            return SecurityObservatorySettingsService.getEffectiveSettings();
        }

        protected virtual SecurityScanStoragePreflightService.ScanCapacityDecision evaluateStoragePreflight(
            Boolean scheduled,
            List<String> scannerKeys
        ) {
            if (
                Test.isRunningTest() && storagePreflightDecisionOverride != null
            ) {
                return storagePreflightDecisionOverride;
            }
            return SecurityScanStoragePreflightService.evaluateForScanStart(
                scheduled,
                scannerKeys
            );
        }

        protected virtual SecurityScanStoragePreflightService.ScanCapacityDecision recheckStampedSbsCapacity(
            Boolean scheduled,
            String evidenceDetailLevel,
            List<String> scannerKeys,
            Integer stampedSbsOutcomeRowReservation,
            Integer currentConnectedAppRetentionLimit
        ) {
            if (Test.isRunningTest()) {
                SecurityScanStoragePreflightService.ScanCapacityDecision testDecision = new SecurityScanStoragePreflightService.ScanCapacityDecision();
                testDecision.state = SecurityScanStoragePreflightService.STATE_READY;
                testDecision.connectedAppRetentionLimit = currentConnectedAppRetentionLimit;
                return testDecision;
            }
            return SecurityScanStoragePreflightService.recheckStampedSbsCapacity(
                evidenceDetailLevel,
                scannerKeys,
                stampedSbsOutcomeRowReservation
            );
        }

        protected virtual SecurityScanRetentionCleanupService.PreStartCompletedTreeCleanupOutcome cleanupCompletedTreesBeforeScanStart(
            Id authoritativeLocalSourceOrgId,
            String orgClassification,
            String evidenceDetailLevel,
            Integer configuredRetentionMaximum
        ) {
            return SecurityScanRetentionCleanupService.cleanupCompletedTreesBeforeScanStart(
                authoritativeLocalSourceOrgId,
                orgClassification,
                evidenceDetailLevel,
                configuredRetentionMaximum
            );
        }

        protected virtual Id insertScan(Security_Scan__c scan) {
            Database.SaveResult saveResult = Database.insert(
                scan,
                AccessLevel.USER_MODE
            );

            if (!saveResult.isSuccess()) {
                throw new SecurityScanServiceException(
                    SCAN_START_FAILED_MESSAGE
                );
            }

            return saveResult.getId();
        }

        protected virtual void persistSbsRetainedIdentity(
            Id scanId,
            SecuritySbsScanStampService.ScanStamp stamp
        ) {
            SecuritySbsScanStampService.persistRetainedMappingRevision(
                scanId,
                stamp
            );
        }

        protected virtual void enqueueScan(
            Id scanId,
            List<String> scannerKeys,
            Integer connectedAppRetentionLimit,
            Boolean scheduled
        ) {
            SecurityScanQueueable scanQueueable = new SecurityScanQueueable(
                scanId,
                scannerKeys,
                connectedAppRetentionLimit
            );
            if (scheduled == true) {
                // The scheduled-start root already established the chain depth.
                System.enqueueJob(scanQueueable);
            } else {
                System.enqueueJob(scanQueueable, buildManualQueueableAsyncOptions());
            }
        }
    }

    @TestVisible
    private static System.AsyncOptions buildManualQueueableAsyncOptions() {
        System.AsyncOptions options = new System.AsyncOptions();
        options.MaximumQueueableStackDepth =
            MANUAL_QUEUEABLE_MAX_STACK_DEPTH;
        return options;
    }

    public class SecurityScanServiceException extends Exception {
    }

    private class ScanOverlapException extends Exception {
    }

    private class ScanStartRetentionContext {
        String orgClassification;
        String evidenceDetailLevel;
        Integer configuredRetentionMaximum;
    }

    public class ScanStartResult {
        @AuraEnabled
        public Id scanId;
        @AuraEnabled
        public String scanNumber;
        @AuraEnabled
        public String correlationId;
        @AuraEnabled
        public String scanStatus;
        @AuraEnabled
        public String scanType;
    }

    @AuraEnabled
    public static ScanStartResult startManualScan(
        List<String> checksRequested
    ) {
        return (ScanStartResult) SecurityIpAddressSanitizer.sanitiseDto(
            startScan('Manual', checksRequested),
            ScanStartResult.class
        );
    }

    public static Boolean canRunScan() {
        if (Test.isRunningTest() && canRunScanOverride != null) {
            return canRunScanOverride;
        }

        return FeatureManagement.checkPermission(RUN_SCAN_CUSTOM_PERMISSION);
    }

    public static Boolean hasInProgressScan() {
        return [
                SELECT COUNT()
                FROM Security_Scan__c
                WHERE ScanStatus__c IN :IN_PROGRESS_SCAN_STATUSES
                WITH USER_MODE
            ] > 0;
    }

    public static Boolean hasBlockingInProgressScan() {
        getScanStartGateway().selfHealStaleScanLocks();
        Boolean hasBlockingScan = getScanStartGateway().hasInProgressScan();
        recoveryCompletedForNextStart = !hasBlockingScan;
        return hasBlockingScan;
    }

    public static ScanStartResult startScan(
        String scanType,
        List<String> checksRequested
    ) {
        Boolean recoveryAlreadyCompleted = recoveryCompletedForNextStart;
        recoveryCompletedForNextStart = false;
        validateScanType(scanType);

        if (scanType == 'Manual') {
            enforceRunScanPermission();
        }

        enforceFirstRunSetupReadiness();

        List<String> scannerKeys = getScanStartGateway()
            .buildScannerKeys(checksRequested);
        Integer connectedAppRetentionLimit = enforceStoragePreflight(
            scanType,
            scannerKeys
        );
        completeStaleLockRecoveryBeforeSavepoint(recoveryAlreadyCompleted);
        Savepoint startSavepoint = Database.setSavepoint();

        try {
            Security_Source_Org__c localSourceOrg = getScanStartGateway()
                .lockLocalSourceOrg();
            enforceNoInProgressScanAfterLock();
            ScanStartRetentionContext retentionContext = resolveScanStartRetentionContext();
            enforceSupportedEffectiveEvidenceLevel(retentionContext);
            enforcePreStartCompletedTreeCleanup(
                localSourceOrg.Id,
                retentionContext
            );

            Security_Scan__c scan = new Security_Scan__c();
            scan.ScanDate__c = Date.today();
            scan.ScanStatus__c = 'Queued';
            scan.ScanType__c = scanType;
            scan.StartedAt__c = System.now();
            scan.RequestedBy__c = UserInfo.getUserId();
            scan.Source_Org__c = localSourceOrg.Id;
            scan.SourceOrgId__c = localSourceOrg.Org_Id__c;
            scan.SourceOrgName__c = String.isBlank(localSourceOrg.Org_Alias__c)
                ? localSourceOrg.Name
                : localSourceOrg.Org_Alias__c;
            scan.CorrelationId__c = buildCorrelationId();
            scan.Summary__c = 'Security scan queued.';
            scan.RetainUntil__c = Date.today().addDays(365);
            scan.EffectiveEvidenceLevel__c = retentionContext.evidenceDetailLevel;
            SecuritySbsScanStampService.ScanStamp sbsStamp = SecuritySbsScanStampService.applyStamp(
                scan
            );
            connectedAppRetentionLimit = enforceStampedSbsCapacity(
                scanType == 'Scheduled',
                retentionContext.evidenceDetailLevel,
                scannerKeys,
                sbsStamp,
                connectedAppRetentionLimit
            );

            Id scanId = getScanStartGateway().insertScan(scan);
            getScanStartGateway().persistSbsRetainedIdentity(scanId, sbsStamp);

            SecurityObservatoryLogger.info(
                'SecurityScanService',
                scanId,
                scan.CorrelationId__c,
                'Security scan queued. ScanType=' +
                    scanType +
                    '; ScannerCount=' +
                    scannerKeys.size()
            );

            getScanStartGateway().enqueueScan(
                scanId,
                scannerKeys,
                connectedAppRetentionLimit,
                scanType == 'Scheduled'
            );
            return getResult(scanId);
        } catch (ScanOverlapException ex) {
            Database.rollback(startSavepoint);
            AuraHandledException safeException = new AuraHandledException(
                SCAN_OVERLAP_MESSAGE
            );
            safeException.setMessage(SCAN_OVERLAP_MESSAGE);
            throw safeException;
        } catch (SecurityScanServiceException ex) {
            Database.rollback(startSavepoint);
            throw ex;
        } catch (Exception ex) {
            Database.rollback(startSavepoint);
            throw new SecurityScanServiceException(SCAN_START_FAILED_MESSAGE);
        }
    }

    private static void completeStaleLockRecoveryBeforeSavepoint(
        Boolean recoveryAlreadyCompleted
    ) {
        if (recoveryAlreadyCompleted == true) {
            return;
        }

        try {
            getScanStartGateway().selfHealStaleScanLocks();
        } catch (AuraHandledException ex) {
            throw ex;
        } catch (SecurityScanServiceException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new SecurityScanServiceException(SCAN_START_FAILED_MESSAGE);
        }
    }

    private static void enforceRunScanPermission() {
        if (canRunScan()) {
            return;
        }

        throw new AuraHandledException(RUN_SCAN_DENIED_MESSAGE);
    }

    public static void enforceFirstRunSetupReadiness() {
        if (
            getSetupReadinessProvider().hasEverReachedReadyForScanStart() ==
            true
        ) {
            return;
        }

        AuraHandledException setupRequiredException = new AuraHandledException(
            FIRST_RUN_SETUP_REQUIRED_MESSAGE
        );
        setupRequiredException.setMessage(FIRST_RUN_SETUP_REQUIRED_MESSAGE);
        throw setupRequiredException;
    }

    private static SetupReadinessProvider getSetupReadinessProvider() {
        if (setupReadinessProvider == null) {
            setupReadinessProvider = new SetupReadinessProvider();
        }

        return setupReadinessProvider;
    }

    private static Integer enforceStoragePreflight(
        String scanType,
        List<String> scannerKeys
    ) {
        SecurityScanStoragePreflightService.ScanCapacityDecision decision;
        try {
            decision = getScanStartGateway()
                .evaluateStoragePreflight(scanType == 'Scheduled', scannerKeys);
        } catch (Exception ignoredException) {
            throw new SecurityScanServiceException(SCAN_START_FAILED_MESSAGE);
        }

        return requireReadyCapacityDecision(decision);
    }

    private static Integer enforceStampedSbsCapacity(
        Boolean scheduled,
        String evidenceDetailLevel,
        List<String> scannerKeys,
        SecuritySbsScanStampService.ScanStamp sbsStamp,
        Integer currentConnectedAppRetentionLimit
    ) {
        SecurityScanStoragePreflightService.ScanCapacityDecision decision;
        try {
            decision = getScanStartGateway()
                .recheckStampedSbsCapacity(
                    scheduled,
                    evidenceDetailLevel,
                    scannerKeys,
                    SecuritySbsScanStampService.recheckStampedControlOutcomeRowReservation(
                        sbsStamp
                    ),
                    currentConnectedAppRetentionLimit
                );
        } catch (Exception ignoredException) {
            throw new SecurityScanServiceException(SCAN_START_FAILED_MESSAGE);
        }
        return requireReadyCapacityDecision(decision);
    }

    private static Integer requireReadyCapacityDecision(
        SecurityScanStoragePreflightService.ScanCapacityDecision decision
    ) {
        if (
            decision != null &&
            decision.state == SecurityScanStoragePreflightService.STATE_READY &&
            decision.connectedAppRetentionLimit != null &&
            decision.connectedAppRetentionLimit >= 0 &&
            decision.connectedAppRetentionLimit <=
            SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
        ) {
            return decision.connectedAppRetentionLimit;
        }

        throw new SecurityScanServiceException(
            decision == null || String.isBlank(decision.message)
                ? SCAN_START_FAILED_MESSAGE
                : decision.message
        );
    }

    private static void enforceNoInProgressScanAfterLock() {
        if (!getScanStartGateway().hasInProgressScan()) {
            return;
        }

        throw new ScanOverlapException();
    }

    private static ScanStartRetentionContext resolveScanStartRetentionContext() {
        ScanStartRetentionContext context = new ScanStartRetentionContext();

        try {
            SecurityObservatorySettingsService.EffectiveSettings effectiveSettings = getScanStartGateway()
                .getEffectiveSettings();
            if (effectiveSettings != null) {
                context.orgClassification = effectiveSettings.orgClassification;
                context.evidenceDetailLevel = effectiveSettings.exposureLevel;
                context.configuredRetentionMaximum = effectiveSettings.retentionCompletedScans;
            }
        } catch (Exception ignoredException) {
            // Null context is intentionally passed to the cleanup engine so it
            // can return its fixed policy-unavailable result.
        }

        return context;
    }

    private static void enforceSupportedEffectiveEvidenceLevel(
        ScanStartRetentionContext retentionContext
    ) {
        String evidenceDetailLevel = retentionContext == null
            ? null
            : retentionContext.evidenceDetailLevel;

        if (
            !String.isBlank(evidenceDetailLevel) &&
            SUPPORTED_EFFECTIVE_EVIDENCE_LEVELS.contains(evidenceDetailLevel)
        ) {
            return;
        }

        throw new SecurityScanServiceException(
            EFFECTIVE_EVIDENCE_LEVEL_INVALID_MESSAGE
        );
    }

    private static void enforcePreStartCompletedTreeCleanup(
        Id authoritativeLocalSourceOrgId,
        ScanStartRetentionContext retentionContext
    ) {
        SecurityScanRetentionCleanupService.PreStartCompletedTreeCleanupOutcome outcome;

        try {
            outcome = getScanStartGateway()
                .cleanupCompletedTreesBeforeScanStart(
                    authoritativeLocalSourceOrgId,
                    retentionContext == null
                        ? null
                        : retentionContext.orgClassification,
                    retentionContext == null
                        ? null
                        : retentionContext.evidenceDetailLevel,
                    retentionContext == null
                        ? null
                        : retentionContext.configuredRetentionMaximum
                );
        } catch (Exception ignoredException) {
            throw new SecurityScanServiceException(
                PRE_START_CLEANUP_FAILED_MESSAGE
            );
        }

        if (
            outcome != null &&
            outcome.policyAvailable == true &&
            outcome.complete == true
        ) {
            return;
        }

        throw new SecurityScanServiceException(
            outcome == null || String.isBlank(outcome.safeMessage)
                ? PRE_START_CLEANUP_FAILED_MESSAGE
                : outcome.safeMessage
        );
    }

    private static ScanStartGateway getScanStartGateway() {
        if (scanStartGateway == null) {
            scanStartGateway = new ScanStartGateway();
        }

        return scanStartGateway;
    }

    private static ScanStartResult getResult(Id scanId) {
        Security_Scan__c insertedScan = [
            SELECT Id, Name, ScanStatus__c, ScanType__c, CorrelationId__c
            FROM Security_Scan__c
            WHERE Id = :scanId
            WITH USER_MODE
            LIMIT 1
        ];

        ScanStartResult result = new ScanStartResult();
        result.scanId = insertedScan.Id;
        result.scanNumber = insertedScan.Name;
        result.correlationId = insertedScan.CorrelationId__c;
        result.scanStatus = insertedScan.ScanStatus__c;
        result.scanType = insertedScan.ScanType__c;
        return result;
    }

    private static void validateScanType(String scanType) {
        Set<String> validScanTypes = new Set<String>{
            'Manual',
            'Scheduled',
            'API'
        };

        if (String.isBlank(scanType) || !validScanTypes.contains(scanType)) {
            throw new SecurityScanServiceException(
                'Invalid scan type: ' + scanType
            );
        }
    }

    private static String buildCorrelationId() {
        Blob randomBytes = Crypto.generateAesKey(128);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', randomBytes)
        );
        return 'SEC-' +
            Datetime.now().formatGmt('yyyyMMddHHmmss') +
            '-' +
            digest.left(12);
    }
}
