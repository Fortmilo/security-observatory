public inherited sharing class SecurityScanQueueable implements Queueable, Database.AllowsCallouts {
    @TestVisible
    private static final String SCANNER_CONNECTED_APPS = 'connected_apps';
    @TestVisible
    private static final String SCANNER_OAUTH_TOKENS = 'oauth_tokens';
    @TestVisible
    private static final String SCANNER_USER_SECURITY = 'user_security';
    @TestVisible
    private static final String SCANNER_AUTH_SESSIONS = 'auth_sessions';
    @TestVisible
    private static final String SCANNER_LOGIN_HISTORY = 'login_history';
    @TestVisible
    private static final String SCANNER_IDENTITY_POLICY_DRIFT = 'identity_policy_drift';
    @TestVisible
    private static final String SCANNER_DELEGATED_ADMIN = 'delegated_admin';
    @TestVisible
    private static final String SCANNER_LOGIN_ACCESS = 'login_access';
    @TestVisible
    private static final String SCANNER_HEALTH_CHECK = 'health_check';
    @TestVisible
    private static final String SCANNER_CERTIFICATES = 'certificates';
    @TestVisible
    private static final String SCANNER_NAMED_CREDENTIALS = 'named_credentials';
    @TestVisible
    private static final String SCANNER_SITE_EXPOSURE = 'site_exposure';
    @TestVisible
    private static final String SCANNER_API_ACCESS = 'api_access';
    @TestVisible
    private static final String SCANNER_EXTERNAL_ENDPOINTS = 'external_endpoints';
    @TestVisible
    private static final String SCANNER_SETUP_AUDIT = 'setup_audit';
    @TestVisible
    private static final String SCANNER_DATA_EXFILTRATION = 'data_exfiltration';
    @TestVisible
    private static final String SCANNER_PERMISSION_RISK = 'permission_risk';
    @TestVisible
    private static final String SCANNER_PACKAGE_LICENCES = 'package_licences';
    @TestVisible
    private static final String SCANNER_PERMISSION_SET_LICENCES = 'permission_set_licences';
    @TestVisible
    private static final String SCANNER_SALESFORCE_USER_LICENCES = 'salesforce_user_licences';

    private static final Set<String> DEFAULT_MANUAL_CHECKS = new Set<String>{
        'CONNECTED APPS',
        'OAUTH',
        'USERS',
        'API ACCESS',
        'SESSIONS',
        'LOGINS',
        'LICENCES'
    };

    @TestVisible
    private static final List<String> FULL_SCAN_SCANNER_KEYS = new List<String>{
        SCANNER_CONNECTED_APPS,
        SCANNER_OAUTH_TOKENS,
        SCANNER_HEALTH_CHECK,
        SCANNER_USER_SECURITY,
        SCANNER_AUTH_SESSIONS,
        SCANNER_LOGIN_HISTORY,
        SCANNER_IDENTITY_POLICY_DRIFT,
        SCANNER_DELEGATED_ADMIN,
        SCANNER_LOGIN_ACCESS,
        SCANNER_CERTIFICATES,
        SCANNER_NAMED_CREDENTIALS,
        SCANNER_SITE_EXPOSURE,
        SCANNER_API_ACCESS,
        SCANNER_EXTERNAL_ENDPOINTS,
        SCANNER_SETUP_AUDIT,
        SCANNER_DATA_EXFILTRATION,
        SCANNER_PERMISSION_RISK,
        SCANNER_PACKAGE_LICENCES,
        SCANNER_PERMISSION_SET_LICENCES,
        SCANNER_SALESFORCE_USER_LICENCES
    };

    public static List<String> getFullScanScannerKeys() {
        return new List<String>(FULL_SCAN_SCANNER_KEYS);
    }

    @TestVisible
    private static final Set<String> CALL_OUT_SCANNER_KEYS = new Set<String>{
        SCANNER_OAUTH_TOKENS,
        SCANNER_HEALTH_CHECK,
        SCANNER_CERTIFICATES,
        SCANNER_DELEGATED_ADMIN,
        SCANNER_NAMED_CREDENTIALS
    };

    // Keep non-callout batching conservative so full scans stay below shallow
    // queueable-chain limits without mixing multiple callout scanners.
    @TestVisible
    private static final Integer MAX_NON_CALLOUT_SCANNERS_PER_JOB = 10;

    @TestVisible
    private static final String REASON_FAMILY_EXECUTION_FAILED = 'family_execution_failed';
    @TestVisible
    private static final String REASON_SOURCE_QUERY_FAILED = 'source_query_failed';
    @TestVisible
    private static final String REASON_SOURCE_VISIBILITY_LIMITED = 'source_visibility_limited';
    @TestVisible
    private static final String REASON_DEPENDENCY_UNAVAILABLE = 'dependency_unavailable';

    private static final Set<String> SCANNER_FAILURE_REASON_CODES = new Set<String>{
        REASON_FAMILY_EXECUTION_FAILED,
        REASON_SOURCE_QUERY_FAILED,
        REASON_SOURCE_VISIBILITY_LIMITED,
        REASON_DEPENDENCY_UNAVAILABLE
    };

    @TestVisible
    private static Map<String, String> forcedScannerFailureReasonsByKeyForTest = new Map<String, String>();

    @TestVisible
    private static Boolean forceFailScanFailureForTest = false;

    @TestVisible
    private static SecurityScanQueueable lastEnqueuedJobForTest;

    @TestVisible
    private static RetentionContextProvider retentionContextProvider = new RetentionContextProvider();

    @TestVisible
    private static RetentionCleanupProvider retentionCleanupProvider = new RetentionCleanupProvider();

    @TestVisible
    private static Boolean forceFinalRetentionStatePersistenceFailureForTest = false;

    private Id scanId;
    @TestVisible
    private List<String> scannerKeys;
    @TestVisible
    private Integer scannerIndex;
    @TestVisible
    private List<String> failedScannerKeys;
    @TestVisible
    private Map<String, String> failedFamilyReasons;
    private Map<String, String> nonFailureFamilyStates = new Map<String, String>();
    private Map<String, String> nonFailureFamilyStateReasons = new Map<String, String>();
    @TestVisible
    private Boolean toolingPreflightAvailable;
    private Boolean toolingPreflightUnavailable;
    private Boolean toolingPreflightSetupMissing;
    private Boolean toolingPreflightUnauthorised;
    @TestVisible
    private String toolingPreflightClassification;
    private String toolingPreflightErrorCategory;
    private String toolingPreflightSafeMessage;
    private Integer toolingPreflightHttpStatusCode;
    private String toolingPreflightNamedCredentialDeveloperName;
    @TestVisible
    private Boolean retentionPolicyContextResolved;
    @TestVisible
    private String retentionOrgClassification;
    @TestVisible
    private String retentionEvidenceDetailLevel;
    @TestVisible
    private Integer retentionConfiguredMaximum;
    @TestVisible
    private Integer connectedAppRetentionLimit;

    @TestVisible
    private virtual class RetentionContextProvider {
        protected virtual String getOrgClassification() {
            SecurityOrgClassificationService.OrgClassification classification = SecurityOrgClassificationService.getCurrentClassification();
            return classification == null
                ? null
                : String.valueOf(classification);
        }

        protected virtual SecurityObservatorySettingsService.EffectiveSettings getEffectiveSettings() {
            return SecurityObservatorySettingsService.getEffectiveSettings();
        }
    }

    @TestVisible
    private virtual class RetentionCleanupProvider {
        protected virtual SecurityScanRetentionCleanupService.RuntimeRetentionOutcome enforceCompletedScanCap(
            Id completedScanId,
            String orgClassification,
            String evidenceDetailLevel,
            Integer configuredRetentionMaximum
        ) {
            return SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                completedScanId,
                orgClassification,
                evidenceDetailLevel,
                configuredRetentionMaximum
            );
        }
    }

    public SecurityScanQueueable(Id scanId) {
        this(scanId, FULL_SCAN_SCANNER_KEYS, 0);
    }

    public SecurityScanQueueable(Id scanId, List<String> scannerKeys) {
        this(scanId, scannerKeys, 0);
    }

    public SecurityScanQueueable(
        Id scanId,
        List<String> scannerKeys,
        Integer connectedAppRetentionLimit
    ) {
        this(
            scanId,
            scannerKeys,
            -1,
            new List<String>(),
            new Map<String, String>(),
            connectedAppRetentionLimit
        );
    }

    private SecurityScanQueueable(
        Id scanId,
        List<String> scannerKeys,
        Integer scannerIndex,
        List<String> failedScannerKeys,
        Map<String, String> failedFamilyReasons,
        Integer connectedAppRetentionLimit
    ) {
        this(
            scanId,
            scannerKeys,
            scannerIndex,
            failedScannerKeys,
            failedFamilyReasons,
            null,
            connectedAppRetentionLimit
        );
    }

    private SecurityScanQueueable(
        Id scanId,
        List<String> scannerKeys,
        Integer scannerIndex,
        List<String> failedScannerKeys,
        Map<String, String> failedFamilyReasons,
        SecurityToolingPreflightService.PreflightResult toolingPreflightResult,
        Integer connectedAppRetentionLimit
    ) {
        this(
            scanId,
            scannerKeys,
            scannerIndex,
            failedScannerKeys,
            failedFamilyReasons,
            toolingPreflightResult,
            false,
            null,
            null,
            null,
            connectedAppRetentionLimit
        );
    }

    private SecurityScanQueueable(
        Id scanId,
        List<String> scannerKeys,
        Integer scannerIndex,
        List<String> failedScannerKeys,
        Map<String, String> failedFamilyReasons,
        SecurityToolingPreflightService.PreflightResult toolingPreflightResult,
        Boolean retentionPolicyContextResolved,
        String retentionOrgClassification,
        String retentionEvidenceDetailLevel,
        Integer retentionConfiguredMaximum,
        Integer connectedAppRetentionLimit
    ) {
        this.scanId = scanId;
        this.scannerKeys = scannerKeys == null
            ? new List<String>()
            : new List<String>(scannerKeys);
        this.scannerIndex = scannerIndex == null ? -1 : scannerIndex;
        this.failedScannerKeys = failedScannerKeys == null
            ? new List<String>()
            : new List<String>(failedScannerKeys);
        this.failedFamilyReasons = failedFamilyReasons == null
            ? new Map<String, String>()
            : new Map<String, String>(failedFamilyReasons);
        storeToolingPreflightResult(toolingPreflightResult);
        this.retentionPolicyContextResolved =
            retentionPolicyContextResolved == true;
        this.retentionOrgClassification = retentionOrgClassification;
        this.retentionEvidenceDetailLevel = retentionEvidenceDetailLevel;
        this.retentionConfiguredMaximum = retentionConfiguredMaximum;
        this.connectedAppRetentionLimit = sanitiseConnectedAppRetentionLimit(
            connectedAppRetentionLimit
        );
    }

    public static List<String> buildScannerKeysForChecksRequested(
        List<String> checksRequested
    ) {
        Set<String> normalizedChecks = new Set<String>();

        if (checksRequested != null) {
            for (String check : checksRequested) {
                String normalizedCheck = normalizeCheck(check);

                if (!String.isBlank(normalizedCheck)) {
                    normalizedChecks.add(normalizedCheck);
                }
            }
        }

        if (
            normalizedChecks.isEmpty() ||
            normalizedChecks.containsAll(DEFAULT_MANUAL_CHECKS)
        ) {
            return new List<String>(FULL_SCAN_SCANNER_KEYS);
        }

        Set<String> selectedScannerKeys = new Set<String>();

        for (String normalizedCheck : normalizedChecks) {
            addScannerKeysForCheck(selectedScannerKeys, normalizedCheck);
        }

        if (selectedScannerKeys.isEmpty()) {
            return new List<String>(FULL_SCAN_SCANNER_KEYS);
        }

        List<String> orderedScannerKeys = new List<String>();

        for (String scannerKey : FULL_SCAN_SCANNER_KEYS) {
            if (selectedScannerKeys.contains(scannerKey)) {
                orderedScannerKeys.add(scannerKey);
            }
        }

        return orderedScannerKeys;
    }

    public void execute(QueueableContext context) {
        ScanContext scanContext;
        String correlationId = null;

        try {
            resolveRetentionPolicyContextIfNeeded();
            scanContext = loadScanContext();
            SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                scanContext.effectiveEvidenceLevel
            );
            correlationId = scanContext.correlationId;
            failedScannerKeys = failedScannerKeys == null
                ? new List<String>()
                : new List<String>(failedScannerKeys);
            failedFamilyReasons = failedFamilyReasons == null
                ? new Map<String, String>()
                : new Map<String, String>(failedFamilyReasons);

            if (scannerKeys == null || scannerKeys.isEmpty()) {
                completeScan(
                    scanContext,
                    failedScannerKeys,
                    failedFamilyReasons
                );
                return;
            }

            // A selected plan ending on OAuth or a budgeted identity scanner
            // completes in this fresh continuation after all scanners run.
            if (scannerIndex == scannerKeys.size()) {
                completeScan(
                    scanContext,
                    failedScannerKeys,
                    failedFamilyReasons
                );
                return;
            }

            if (scannerIndex < 0) {
                markRunning();

                if (isCalloutScanner(scannerKeys[0])) {
                    enqueueNext(
                        context,
                        0,
                        failedScannerKeys,
                        failedFamilyReasons
                    );
                    return;
                }

                Integer nextIndexAfterInitialSegment = runScannerSegment(
                    0,
                    correlationId
                );
                persistToolingPreflightStatusIfChecked();

                if (shouldEnqueueContinuation(nextIndexAfterInitialSegment)) {
                    enqueueNext(
                        context,
                        nextIndexAfterInitialSegment,
                        failedScannerKeys,
                        failedFamilyReasons
                    );
                    return;
                }

                completeScan(
                    scanContext,
                    failedScannerKeys,
                    failedFamilyReasons
                );

                SecurityObservatoryLogger.info(
                    'SecurityScanQueueable',
                    scanId,
                    correlationId,
                    'Security scan orchestration completed. ScannerCount=' +
                        scannerKeys.size() +
                        '; FailedScannerCount=' +
                        failedScannerKeys.size()
                );

                return;
            }

            Integer nextIndex = runScannerSegment(scannerIndex, correlationId);
            persistToolingPreflightStatusIfChecked();

            if (shouldEnqueueContinuation(nextIndex)) {
                enqueueNext(
                    context,
                    nextIndex,
                    failedScannerKeys,
                    failedFamilyReasons
                );
                return;
            }

            completeScan(scanContext, failedScannerKeys, failedFamilyReasons);

            SecurityObservatoryLogger.info(
                'SecurityScanQueueable',
                scanId,
                correlationId,
                'Security scan orchestration completed. ScannerCount=' +
                    scannerKeys.size() +
                    '; FailedScannerCount=' +
                    failedScannerKeys.size()
            );
        } catch (Exception ex) {
            try {
                failScan(ex);
                enforceRetentionAfterFailedScan(correlationId);
            } catch (Exception failScanException) {
                enqueueFailureMarker();
                logQueueableErrorBestEffort(correlationId, failScanException);
                logQueueableErrorBestEffort(correlationId, ex);
                // Returning commits the fallback marker; rethrowing would roll it back.
                return;
            }

            SecurityObservatoryLogger.error(
                'SecurityScanQueueable',
                scanId,
                correlationId,
                ex
            );
            return;
        }
    }

    private void runScanner(String scannerKey) {
        if (
            Test.isRunningTest() &&
            forcedScannerFailureReasonsByKeyForTest != null &&
            forcedScannerFailureReasonsByKeyForTest.containsKey(scannerKey)
        ) {
            throwForcedScannerFailureForTest();
        }

        if (scannerKey == SCANNER_CONNECTED_APPS) {
            ConnectedAppScanner.scan(scanId, connectedAppRetentionLimit);
            return;
        }

        if (scannerKey == SCANNER_OAUTH_TOKENS) {
            OAuthTokenScanner.scan(scanId);
            return;
        }

        if (scannerKey == SCANNER_USER_SECURITY) {
            UserSecurityScanner.scan(scanId);
            return;
        }

        if (scannerKey == SCANNER_AUTH_SESSIONS) {
            AuthSessionScanner.scan(scanId);
            return;
        }

        if (scannerKey == SCANNER_LOGIN_HISTORY) {
            LoginHistoryScanner.scan(scanId);
            return;
        }

        if (scannerKey == SCANNER_IDENTITY_POLICY_DRIFT) {
            IdentityPolicyDriftScanner.scan(scanId);
            return;
        }

        if (scannerKey == SCANNER_DELEGATED_ADMIN) {
            DelegatedAdminScanner.scan(scanId);
            return;
        }

        if (scannerKey == SCANNER_LOGIN_ACCESS) {
            LoginAccessScanner.scan(scanId);
            return;
        }

        if (scannerKey == SCANNER_HEALTH_CHECK) {
            HealthCheckScanner.scan(scanId, getToolingPreflightResult());
            return;
        }

        if (scannerKey == SCANNER_CERTIFICATES) {
            CertificateScanner.scan(scanId, getToolingPreflightResult());
            return;
        }

        if (scannerKey == SCANNER_NAMED_CREDENTIALS) {
            NamedCredentialScanner.scan(scanId, getToolingPreflightResult());
            return;
        }

        if (scannerKey == SCANNER_SITE_EXPOSURE) {
            SiteExposureScanner.scan(scanId);
            return;
        }

        if (scannerKey == SCANNER_API_ACCESS) {
            ApiAccessRiskScanner.scan(scanId);
            return;
        }

        if (scannerKey == SCANNER_EXTERNAL_ENDPOINTS) {
            ExternalEndpointScanner.scan(scanId);
            return;
        }

        if (scannerKey == SCANNER_SETUP_AUDIT) {
            SetupAuditTrailScanner.scan(scanId);
            return;
        }

        if (scannerKey == SCANNER_DATA_EXFILTRATION) {
            DataExfiltrationRiskScanner.scan(scanId);
            return;
        }

        if (scannerKey == SCANNER_PERMISSION_RISK) {
            PermissionRiskScanner.scan(scanId);
            return;
        }

        if (scannerKey == SCANNER_PACKAGE_LICENCES) {
            PackageLicenceScanner.scan(scanId);
            return;
        }

        if (scannerKey == SCANNER_PERMISSION_SET_LICENCES) {
            PermissionSetLicenceScanner.scan(scanId);
            return;
        }

        if (scannerKey == SCANNER_SALESFORCE_USER_LICENCES) {
            SalesforceUserLicenceScanner.scan(scanId);
            return;
        }

        throw new SecurityScanQueueableException('Unsupported scanner key.');
    }

    @TestVisible
    private static Boolean isCalloutScanner(String scannerKey) {
        return CALL_OUT_SCANNER_KEYS.contains(scannerKey);
    }

    private static Boolean isBudgetedIdentityScanner(String scannerKey) {
        return scannerKey == SCANNER_USER_SECURITY ||
            scannerKey == SCANNER_AUTH_SESSIONS ||
            scannerKey == SCANNER_LOGIN_HISTORY ||
            scannerKey == SCANNER_IDENTITY_POLICY_DRIFT;
    }

    private static Boolean isJ3SegmentScanner(String scannerKey) {
        return scannerKey == SCANNER_HEALTH_CHECK ||
            isBudgetedIdentityScanner(scannerKey);
    }

    @TestVisible
    private Boolean shouldEnqueueContinuation(Integer nextIndex) {
        return nextIndex < scannerKeys.size() ||
            (nextIndex == scannerKeys.size() &&
            (isBudgetedIdentityScanner(scannerKeys[nextIndex - 1]) ||
            scannerKeys[nextIndex - 1] == SCANNER_OAUTH_TOKENS));
    }

    @TestVisible
    private Integer findNextExecutionEndIndex(Integer startIndex) {
        return resolveExecutionSegmentEndIndex(scannerKeys, startIndex);
    }

    public static Integer resolveExecutionSegmentEndIndex(
        List<String> executionScannerKeys,
        Integer startIndex
    ) {
        if (executionScannerKeys == null || executionScannerKeys.isEmpty()) {
            return startIndex;
        }

        if (
            startIndex == null ||
            startIndex < 0 ||
            startIndex >= executionScannerKeys.size()
        ) {
            throw new SecurityScanQueueableException(
                'Scanner start index is outside the scanner plan.'
            );
        }

        // OAuth can retain thousands of evidence rows. Keep it in its own
        // Queueable transaction so the six following scanners retain their
        // source-defined DML capacity.
        if (executionScannerKeys[startIndex] == SCANNER_OAUTH_TOKENS) {
            return startIndex;
        }

        Integer endIndex = startIndex;
        Integer nextIndex = startIndex + 1;
        Integer nonCalloutCount = isCalloutScanner(
                executionScannerKeys[startIndex]
            )
            ? 0
            : 1;

        while (nextIndex < executionScannerKeys.size()) {
            if (isCalloutScanner(executionScannerKeys[nextIndex])) {
                break;
            }

            // Keep the last present budgeted identity scanner at the end of
            // this segment. Storage preflight calls this same resolver.
            if (
                isBudgetedIdentityScanner(executionScannerKeys[endIndex]) &&
                !isJ3SegmentScanner(executionScannerKeys[nextIndex])
            ) {
                break;
            }

            if (nonCalloutCount >= MAX_NON_CALLOUT_SCANNERS_PER_JOB) {
                break;
            }

            endIndex = nextIndex;
            nonCalloutCount++;
            nextIndex++;
        }

        return endIndex;
    }

    private Integer runScannerSegment(
        Integer startIndex,
        String correlationId
    ) {
        Integer endIndex = findNextExecutionEndIndex(startIndex);

        for (
            Integer currentIndex = startIndex;
            currentIndex <= endIndex;
            currentIndex++
        ) {
            Boolean guarded = SecurityScanDmlHeadroomService.isGuardedScanner(
                scannerKeys[currentIndex]
            );
            try {
                if (guarded) {
                    SecurityScanDmlHeadroomService.enterSegmentScanner(
                        scannerKeys,
                        currentIndex,
                        endIndex,
                        endIndex == scannerKeys.size() - 1
                    );
                }
                runScannerSafely(scannerKeys[currentIndex], correlationId);
            } finally {
                if (guarded) {
                    SecurityScanDmlHeadroomService.clearSegmentContext();
                }
            }
        }

        return endIndex + 1;
    }

    private void runScannerSafely(String scannerKey, String correlationId) {
        try {
            runScanner(scannerKey);
            String sourceEvidenceReason = null;
            if (scannerKey == SCANNER_OAUTH_TOKENS) {
                sourceEvidenceReason = OAuthTokenScanner.getSourceEvidenceReasonForCurrentScan();
            } else if (scannerKey == SCANNER_USER_SECURITY) {
                sourceEvidenceReason = UserSecurityScanner.getSourceEvidenceReasonForCurrentScan();
            } else if (scannerKey == SCANNER_AUTH_SESSIONS) {
                sourceEvidenceReason = AuthSessionScanner.getSourceEvidenceReasonForCurrentScan();
            } else if (scannerKey == SCANNER_LOGIN_HISTORY) {
                sourceEvidenceReason = LoginHistoryScanner.getSourceEvidenceReasonForCurrentScan();
            } else if (scannerKey == SCANNER_IDENTITY_POLICY_DRIFT) {
                sourceEvidenceReason = IdentityPolicyDriftScanner.getSourceEvidenceReasonForCurrentScan();
            } else if (scannerKey == SCANNER_SETUP_AUDIT) {
                sourceEvidenceReason = SetupAuditTrailScanner.getSourceEvidenceReasonForCurrentScan();
            }
            if (!String.isBlank(sourceEvidenceReason)) {
                nonFailureFamilyStateReasons.put(scannerKey, sourceEvidenceReason);
                if (
                    sourceEvidenceReason == 'capacity_truncated' &&
                    scannerKey != SCANNER_SETUP_AUDIT
                ) {
                    nonFailureFamilyStates.put(
                        scannerKey,
                        SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE
                    );
                }
            }
            if (scannerKey == SCANNER_DELEGATED_ADMIN) {
                String outcomeState = DelegatedAdminScanner.getOutcomeStateForCurrentScan();
                if (!String.isBlank(outcomeState)) {
                    nonFailureFamilyStates.put(scannerKey, outcomeState);
                    nonFailureFamilyStateReasons.put(
                        scannerKey,
                        DelegatedAdminScanner.getOutcomeReasonForCurrentScan()
                    );
                }
            }
        } catch (SecurityScanQueueableException orchestrationException) {
            throw orchestrationException;
        } catch (Exception scannerException) {
            failedScannerKeys.add(scannerKey);
            failedFamilyReasons.put(
                scannerKey,
                classifyScannerFailure(scannerKey, scannerException)
            );
            recordScannerWarning(failedScannerKeys);

            SecurityObservatoryLogger.error(
                'SecurityScanQueueable',
                scanId,
                correlationId,
                scannerException
            );

            SecurityObservatoryLogger.warning(
                'SecurityScanQueueable',
                scanId,
                correlationId,
                'Scanner execution failed and the scan will continue. Scanner=' +
                getScannerLabel(scannerKey)
            );
        }
    }

    private void enqueueNext(
        QueueableContext context,
        Integer nextIndex,
        List<String> nextFailedScannerKeys,
        Map<String, String> nextFailedFamilyReasons
    ) {
        SecurityScanQueueable nextJob = new SecurityScanQueueable(
            scanId,
            scannerKeys,
            nextIndex,
            nextFailedScannerKeys,
            nextFailedFamilyReasons,
            getStoredToolingPreflightResultOrNull(),
            retentionPolicyContextResolved,
            retentionOrgClassification,
            retentionEvidenceDetailLevel,
            retentionConfiguredMaximum,
            connectedAppRetentionLimit
        );
        nextJob.nonFailureFamilyStates = new Map<String, String>(nonFailureFamilyStates);
        nextJob.nonFailureFamilyStateReasons = new Map<String, String>(nonFailureFamilyStateReasons);

        if (Test.isRunningTest()) {
            lastEnqueuedJobForTest = nextJob;

            if (context == null) {
                return;
            }

            Integer safetyCounter = 0;
            SecurityScanQueueable currentJob = nextJob;

            while (currentJob != null) {
                if (safetyCounter >= 25) {
                    throw new SecurityScanQueueableException(
                        'Test queueable drain exceeded safety limit.'
                    );
                }

                lastEnqueuedJobForTest = null;
                currentJob.execute(null);
                currentJob = lastEnqueuedJobForTest;
                safetyCounter++;
            }

            return;
        }

        System.enqueueJob(nextJob);
    }

    private ScanContext loadScanContext() {
        Security_Scan__c scanRecord = [
            SELECT Id, CorrelationId__c, StartedAt__c, EffectiveEvidenceLevel__c
            FROM Security_Scan__c
            WHERE Id = :scanId
            WITH USER_MODE
            LIMIT 1
        ];

        ScanContext context = new ScanContext();
        context.correlationId = scanRecord.CorrelationId__c;
        context.effectiveEvidenceLevel = scanRecord.EffectiveEvidenceLevel__c;
        context.startedAt = scanRecord.StartedAt__c == null
            ? System.now()
            : scanRecord.StartedAt__c;
        return context;
    }

    private void markRunning() {
        Security_Scan__c scanUpdate = new Security_Scan__c();
        scanUpdate.Id = scanId;
        scanUpdate.ScanStatus__c = 'Running';
        scanUpdate.Summary__c =
            'Security scan running. Pending scanners=' +
            scannerKeys.size() +
            '.';

        Database.update(scanUpdate, AccessLevel.USER_MODE);
    }

    private void recordScannerWarning(List<String> currentFailedScannerKeys) {
        Security_Scan__c scanUpdate = new Security_Scan__c();
        scanUpdate.Id = scanId;
        scanUpdate.ScanStatus__c = 'Running';
        scanUpdate.ErrorCount__c = currentFailedScannerKeys.size();
        scanUpdate.Summary__c =
            'Security scan running with warnings. Failed scanners so far=' +
            buildScannerLabelList(currentFailedScannerKeys) +
            '.';

        Database.update(scanUpdate, AccessLevel.USER_MODE);
    }

    private void completeScan(
        ScanContext scanContext,
        List<String> currentFailedScannerKeys,
        Map<String, String> currentFailedFamilyReasons
    ) {
        Integer totalFindings = [
            SELECT COUNT()
            FROM Security_Finding__c
            WHERE SecurityScan__c = :scanId
            WITH USER_MODE
        ];

        Security_Scan__c scanUpdate = new Security_Scan__c();
        scanUpdate.Id = scanId;
        scanUpdate.ScanStatus__c = currentFailedScannerKeys.isEmpty()
            ? 'Completed'
            : 'Completed With Warnings';
        scanUpdate.CompletedAt__c = System.now();
        scanUpdate.DurationMilliseconds__c =
            System.now().getTime() - scanContext.startedAt.getTime();
        scanUpdate.TotalFindings__c = totalFindings;
        scanUpdate.ErrorCount__c = currentFailedScannerKeys.size();
        scanUpdate.Summary__c = buildCompletionSummary(
            currentFailedScannerKeys
        );
        scanUpdate.RetentionCleanupState__c = 'Unavailable';

        // Successful completion is the existing server-owned lifecycle
        // boundary. Keep system-mode authority narrow to this exact scan
        // update so the cleanup field remains read-only to every persona.
        Database.update(scanUpdate, AccessLevel.SYSTEM_MODE);
        persistScannerFamilyStatusRows(
            currentFailedScannerKeys,
            currentFailedFamilyReasons
        );
        // SBS outcome rows are retained evidence completeness. Let writer
        // persistence failures fail the scan instead of completing without them.
        persistSbsControlOutcomeRows();
        enforceRetentionAfterSuccessfulCompletion(scanContext.correlationId);
    }

    private void failScan(Exception ex) {
        if (Test.isRunningTest() && forceFailScanFailureForTest == true) {
            throw new SecurityScanQueueableException(
                'Forced failScan failure for queueable recovery test.'
            );
        }

        Datetime startedAt = System.now();

        try {
            Security_Scan__c scanRecord = [
                SELECT Id, StartedAt__c
                FROM Security_Scan__c
                WHERE Id = :scanId
                WITH USER_MODE
                LIMIT 1
            ];

            if (scanRecord.StartedAt__c != null) {
                startedAt = scanRecord.StartedAt__c;
            }
        } catch (Exception ignoredException) {
            // Keep the failure update best-effort.
        }

        Security_Scan__c scanUpdate = new Security_Scan__c();
        scanUpdate.Id = scanId;
        scanUpdate.ScanStatus__c = 'Failed';
        scanUpdate.CompletedAt__c = System.now();
        scanUpdate.DurationMilliseconds__c =
            System.now().getTime() - startedAt.getTime();
        scanUpdate.ErrorCount__c = failedScannerKeys == null ||
            failedScannerKeys.isEmpty()
            ? 1
            : failedScannerKeys.size();
        scanUpdate.Summary__c = 'Security scan failed during orchestration. Review observatory logs for sanitised details.';

        Database.update(scanUpdate, AccessLevel.USER_MODE);
        persistScannerFamilyStatusRows(failedScannerKeys, failedFamilyReasons);
    }

    private void persistScannerFamilyStatusRows(
        List<String> currentFailedScannerKeys,
        Map<String, String> currentFailedFamilyReasons
    ) {
        SecurityFamilyStatusPersistService.persistForScan(
            scanId,
            scannerKeys,
            currentFailedScannerKeys,
            currentFailedFamilyReasons,
            nonFailureFamilyStates,
            nonFailureFamilyStateReasons
        );
    }

    @TestVisible
    private static String classifyScannerFailure(Exception scannerException) {
        if (scannerException instanceof System.QueryException) {
            return REASON_SOURCE_QUERY_FAILED;
        }
        if (scannerException instanceof System.NoAccessException) {
            return REASON_SOURCE_VISIBILITY_LIMITED;
        }
        if (scannerException instanceof System.CalloutException) {
            return REASON_DEPENDENCY_UNAVAILABLE;
        }
        return REASON_FAMILY_EXECUTION_FAILED;
    }

    @TestVisible
    private static String classifyScannerFailure(
        String scannerKey,
        Exception scannerException
    ) {
        String classifiedReason = classifyScannerFailure(scannerException);
        if (
            !Test.isRunningTest() ||
            forcedScannerFailureReasonsByKeyForTest == null ||
            !forcedScannerFailureReasonsByKeyForTest.containsKey(scannerKey)
        ) {
            return classifiedReason;
        }

        String forcedReason = forcedScannerFailureReasonsByKeyForTest.get(
            scannerKey
        );
        return SCANNER_FAILURE_REASON_CODES.contains(forcedReason)
            ? forcedReason
            : classifiedReason;
    }

    @TestVisible
    private static void throwForcedScannerFailureForTest() {
        throw new ForcedScannerFailureException(
            'Forced classified scanner failure. Raw query SELECT Id FROM User. ' +
            'Raw Tooling text. System.QueryException: synthetic test value.'
        );
    }

    private SecurityToolingPreflightService.PreflightResult getToolingPreflightResult() {
        if (!hasStoredToolingPreflightResult()) {
            storeToolingPreflightResult(
                SecurityToolingPreflightService.checkSelfCalloutAccess()
            );
        }

        return getStoredToolingPreflightResultOrNull();
    }

    private void storeToolingPreflightResult(
        SecurityToolingPreflightService.PreflightResult preflightResult
    ) {
        if (preflightResult == null) {
            return;
        }

        SecurityToolingPreflightService.PreflightResult safeResult = SecurityToolingPreflightService.copyResult(
            preflightResult
        );
        toolingPreflightAvailable = safeResult.available;
        toolingPreflightUnavailable = safeResult.unavailable;
        toolingPreflightSetupMissing = safeResult.setupMissing;
        toolingPreflightUnauthorised = safeResult.unauthorised;
        toolingPreflightClassification = safeResult.classification;
        toolingPreflightErrorCategory = safeResult.errorCategory;
        toolingPreflightSafeMessage = safeResult.safeMessage;
        toolingPreflightHttpStatusCode = safeResult.httpStatusCode;
        toolingPreflightNamedCredentialDeveloperName = safeResult.namedCredentialDeveloperName;
    }

    private Boolean hasStoredToolingPreflightResult() {
        return !String.isBlank(toolingPreflightClassification);
    }

    private SecurityToolingPreflightService.PreflightResult getStoredToolingPreflightResultOrNull() {
        if (!hasStoredToolingPreflightResult()) {
            return null;
        }

        SecurityToolingPreflightService.PreflightResult result = new SecurityToolingPreflightService.PreflightResult();
        result.available = toolingPreflightAvailable;
        result.unavailable = toolingPreflightUnavailable;
        result.setupMissing = toolingPreflightSetupMissing;
        result.unauthorised = toolingPreflightUnauthorised;
        result.classification = toolingPreflightClassification;
        result.errorCategory = toolingPreflightErrorCategory;
        result.safeMessage = toolingPreflightSafeMessage;
        result.httpStatusCode = toolingPreflightHttpStatusCode;
        result.namedCredentialDeveloperName = toolingPreflightNamedCredentialDeveloperName;
        return SecurityToolingPreflightService.copyResult(result);
    }

    private void persistToolingPreflightStatusIfChecked() {
        SecurityToolingPreflightService.PreflightResult preflightResult = getStoredToolingPreflightResultOrNull();
        if (preflightResult == null) {
            return;
        }

        SecurityToolingPreflightService.persistSetupStatusDetail(
            scanId,
            preflightResult
        );
    }

    private void persistSbsControlOutcomeRows() {
        SecuritySbsControlOutcomeWriterService.persistForScan(scanId);
    }

    private void resolveRetentionPolicyContextIfNeeded() {
        if (retentionPolicyContextResolved == true) {
            return;
        }

        retentionPolicyContextResolved = true;
        String classification;
        String evidenceDetailLevel;
        Integer configuredMaximum;

        try {
            RetentionContextProvider effectiveProvider = retentionContextProvider ==
                null
                ? new RetentionContextProvider()
                : retentionContextProvider;
            classification = sanitiseRetentionClassification(
                effectiveProvider.getOrgClassification()
            );
            SecurityObservatorySettingsService.EffectiveSettings effectiveSettings = effectiveProvider.getEffectiveSettings();
            evidenceDetailLevel = sanitiseRetentionEvidenceDetail(
                effectiveSettings == null
                    ? null
                    : effectiveSettings.exposureLevel
            );
            configuredMaximum = sanitiseRetentionConfiguredMaximum(
                effectiveSettings == null
                    ? null
                    : effectiveSettings.retentionCompletedScans
            );
        } catch (Exception ignoredException) {
            classification = null;
            evidenceDetailLevel = null;
            configuredMaximum = null;
        }

        if (
            classification == null ||
            evidenceDetailLevel == null ||
            configuredMaximum == null
        ) {
            retentionOrgClassification = null;
            retentionEvidenceDetailLevel = null;
            retentionConfiguredMaximum = null;
            return;
        }

        retentionOrgClassification = classification;
        retentionEvidenceDetailLevel = evidenceDetailLevel;
        retentionConfiguredMaximum = configuredMaximum;
    }

    private static String sanitiseRetentionClassification(String value) {
        if (String.isBlank(value)) {
            return null;
        }

        String candidate = value.trim();
        return new Set<String>{
                    'Production',
                    'Sandbox',
                    'DeveloperEdition',
                    'Unknown'
                }
                .contains(candidate)
            ? candidate
            : null;
    }

    private static String sanitiseRetentionEvidenceDetail(String value) {
        if (String.isBlank(value)) {
            return null;
        }

        String candidate = value.trim();
        return new Set<String>{ 'TopIssues', 'Balanced', 'Everything' }
                .contains(candidate)
            ? candidate
            : null;
    }

    private static Integer sanitiseRetentionConfiguredMaximum(Integer value) {
        return value != null && value >= 1 && value <= 10 ? value : null;
    }

    private static Integer sanitiseConnectedAppRetentionLimit(Integer value) {
        Integer maximum = SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit();
        return value != null && value >= 0 && value <= maximum ? value : 0;
    }

    private void enforceRetentionAfterSuccessfulCompletion(
        String correlationId
    ) {
        String finalCleanupState = 'Unavailable';

        try {
            RetentionCleanupProvider effectiveProvider = retentionCleanupProvider ==
                null
                ? new RetentionCleanupProvider()
                : retentionCleanupProvider;
            SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = effectiveProvider.enforceCompletedScanCap(
                scanId,
                retentionOrgClassification,
                retentionEvidenceDetailLevel,
                retentionConfiguredMaximum
            );
            finalCleanupState = mapRetentionCleanupState(outcome);
        } catch (Exception ex) {
            logQueueableErrorBestEffort(correlationId, ex);
        }

        persistFinalRetentionCleanupStateBestEffort(
            finalCleanupState,
            correlationId
        );
    }

    private static String mapRetentionCleanupState(
        SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome
    ) {
        if (
            outcome == null ||
            !new Set<String>{
                    'Complete',
                    'Incomplete',
                    'Deferred',
                    'Unavailable'
                }
                .contains(outcome.state)
        ) {
            return 'Unavailable';
        }

        return outcome.state;
    }

    private void persistFinalRetentionCleanupStateBestEffort(
        String cleanupState,
        String correlationId
    ) {
        try {
            if (
                Test.isRunningTest() &&
                forceFinalRetentionStatePersistenceFailureForTest == true
            ) {
                throw new SecurityScanQueueableException(
                    'Forced final retention state persistence failure.'
                );
            }

            Security_Scan__c scanUpdate = new Security_Scan__c(
                Id = scanId,
                RetentionCleanupState__c = cleanupState
            );
            Database.update(scanUpdate, AccessLevel.SYSTEM_MODE);
        } catch (Exception ex) {
            // The fallback Unavailable value was committed with completion.
            // Keep the completed scan authoritative and log only through the
            // existing sanitised queueable error boundary.
            logQueueableErrorBestEffort(correlationId, ex);
        }
    }

    private void enforceRetentionAfterFailedScan(String correlationId) {
        try {
            SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterFailure(
                scanId
            );
        } catch (Exception ex) {
            logQueueableErrorBestEffort(correlationId, ex);
        }
    }

    private void logQueueableErrorBestEffort(
        String correlationId,
        Exception ex
    ) {
        try {
            SecurityObservatoryLogger.error(
                'SecurityScanQueueable',
                scanId,
                correlationId,
                ex
            );
        } catch (Exception ignoredException) {
            // Keep fallback recovery best-effort.
        }
    }

    private void enqueueFailureMarker() {
        SecurityScanFailureMarkerQueueable failureMarkerJob = new SecurityScanFailureMarkerQueueable(
            scanId,
            failedScannerKeys == null || failedScannerKeys.isEmpty()
                ? 1
                : failedScannerKeys.size()
        );

        if (Test.isRunningTest()) {
            failureMarkerJob.execute(null);
            return;
        }

        System.enqueueJob(failureMarkerJob);
    }

    private String buildCompletionSummary(
        List<String> currentFailedScannerKeys
    ) {
        String scannerSummary = buildScannerLabelList(scannerKeys);

        if (
            currentFailedScannerKeys == null ||
            currentFailedScannerKeys.isEmpty()
        ) {
            return 'Security scan completed. Scanners executed=' +
                scannerSummary +
                '.';
        }

        return 'Security scan completed with warnings. Scanners executed=' +
            scannerSummary +
            '. Failed scanners=' +
            buildScannerLabelList(currentFailedScannerKeys) +
            '.';
    }

    private static void addScannerKeysForCheck(
        Set<String> selectedScannerKeys,
        String normalizedCheck
    ) {
        if (normalizedCheck == 'CONNECTED APPS') {
            selectedScannerKeys.add(SCANNER_CONNECTED_APPS);
            return;
        }

        if (normalizedCheck == 'OAUTH') {
            selectedScannerKeys.add(SCANNER_OAUTH_TOKENS);
            return;
        }

        if (normalizedCheck == 'USERS') {
            selectedScannerKeys.add(SCANNER_USER_SECURITY);
            return;
        }

        if (normalizedCheck == 'SESSIONS') {
            selectedScannerKeys.add(SCANNER_AUTH_SESSIONS);
            return;
        }

        if (normalizedCheck == 'LOGINS') {
            selectedScannerKeys.add(SCANNER_LOGIN_HISTORY);
            return;
        }

        if (normalizedCheck == 'IDENTITY') {
            selectedScannerKeys.add(SCANNER_IDENTITY_POLICY_DRIFT);
            selectedScannerKeys.add(SCANNER_DELEGATED_ADMIN);
            selectedScannerKeys.add(SCANNER_LOGIN_ACCESS);
            return;
        }

        if (normalizedCheck == 'API ACCESS') {
            selectedScannerKeys.add(SCANNER_API_ACCESS);
            return;
        }

        if (normalizedCheck == 'LICENCES' || normalizedCheck == 'LICENSES') {
            selectedScannerKeys.add(SCANNER_PACKAGE_LICENCES);
            selectedScannerKeys.add(SCANNER_PERMISSION_SET_LICENCES);
            selectedScannerKeys.add(SCANNER_SALESFORCE_USER_LICENCES);
            return;
        }

        if (normalizedCheck == 'HEALTH CHECK') {
            selectedScannerKeys.add(SCANNER_HEALTH_CHECK);
            return;
        }

        if (
            normalizedCheck == 'CERTIFICATE' ||
            normalizedCheck == 'CERTIFICATES'
        ) {
            selectedScannerKeys.add(SCANNER_CERTIFICATES);
            return;
        }

        if (
            normalizedCheck == 'NAMED CREDENTIAL' ||
            normalizedCheck == 'NAMED CREDENTIALS'
        ) {
            selectedScannerKeys.add(SCANNER_NAMED_CREDENTIALS);
            return;
        }

        if (normalizedCheck == 'SITE EXPOSURE') {
            selectedScannerKeys.add(SCANNER_SITE_EXPOSURE);
            return;
        }

        if (
            normalizedCheck == 'EXTERNAL ENDPOINT' ||
            normalizedCheck == 'EXTERNAL ENDPOINTS'
        ) {
            selectedScannerKeys.add(SCANNER_EXTERNAL_ENDPOINTS);
            return;
        }

        if (normalizedCheck == 'SETUP AUDIT') {
            selectedScannerKeys.add(SCANNER_SETUP_AUDIT);
            return;
        }

        if (normalizedCheck == 'DATA EXFILTRATION') {
            selectedScannerKeys.add(SCANNER_DATA_EXFILTRATION);
        }
    }

    private static String buildScannerLabelList(List<String> scannerKeys) {
        List<String> labels = new List<String>();

        if (scannerKeys != null) {
            for (String scannerKey : scannerKeys) {
                labels.add(getScannerLabel(scannerKey));
            }
        }

        return String.join(labels, ', ');
    }

    private static String getScannerLabel(String scannerKey) {
        if (scannerKey == SCANNER_CONNECTED_APPS) {
            return 'Connected App';
        }

        if (scannerKey == SCANNER_OAUTH_TOKENS) {
            return 'OAuth Token';
        }

        if (scannerKey == SCANNER_USER_SECURITY) {
            return 'User Security';
        }

        if (scannerKey == SCANNER_AUTH_SESSIONS) {
            return 'Auth Session';
        }

        if (scannerKey == SCANNER_LOGIN_HISTORY) {
            return 'Login History';
        }

        if (scannerKey == SCANNER_IDENTITY_POLICY_DRIFT) {
            return 'Identity Policy Drift';
        }

        if (scannerKey == SCANNER_DELEGATED_ADMIN) {
            return 'Delegated Admin';
        }

        if (scannerKey == SCANNER_LOGIN_ACCESS) {
            return 'Login Access';
        }

        if (scannerKey == SCANNER_HEALTH_CHECK) {
            return 'Health Check';
        }

        if (scannerKey == SCANNER_CERTIFICATES) {
            return 'Certificate';
        }

        if (scannerKey == SCANNER_NAMED_CREDENTIALS) {
            return 'Named Credential';
        }

        if (scannerKey == SCANNER_SITE_EXPOSURE) {
            return 'Site Exposure';
        }

        if (scannerKey == SCANNER_API_ACCESS) {
            return 'API Access';
        }

        if (scannerKey == SCANNER_EXTERNAL_ENDPOINTS) {
            return 'External Endpoint';
        }

        if (scannerKey == SCANNER_SETUP_AUDIT) {
            return 'Setup Audit';
        }

        if (scannerKey == SCANNER_DATA_EXFILTRATION) {
            return 'Data Exfiltration';
        }

        if (scannerKey == SCANNER_PERMISSION_RISK) {
            return 'Permission Risk';
        }

        if (scannerKey == SCANNER_PACKAGE_LICENCES) {
            return 'Package Licence';
        }

        if (scannerKey == SCANNER_PERMISSION_SET_LICENCES) {
            return 'Permission Set Licence';
        }

        if (scannerKey == SCANNER_SALESFORCE_USER_LICENCES) {
            return 'Salesforce User Licence';
        }

        return 'Unknown Scanner';
    }

    private static String normalizeCheck(String value) {
        return String.isBlank(value) ? null : value.trim().toUpperCase();
    }

    private class ScanContext {
        String correlationId;
        Datetime startedAt;
        String effectiveEvidenceLevel;
    }

    private with sharing class SecurityScanFailureMarkerQueueable implements Queueable {
        private Id failedScanId;
        private Integer failureCount;

        SecurityScanFailureMarkerQueueable(
            Id failedScanId,
            Integer failureCount
        ) {
            this.failedScanId = failedScanId;
            this.failureCount = failureCount;
        }

        public void execute(QueueableContext context) {
            Datetime startedAt = System.now();

            try {
                Security_Scan__c scanRecord = [
                    SELECT Id, StartedAt__c
                    FROM Security_Scan__c
                    WHERE Id = :failedScanId
                    WITH USER_MODE
                    LIMIT 1
                ];

                if (scanRecord.StartedAt__c != null) {
                    startedAt = scanRecord.StartedAt__c;
                }
            } catch (Exception ignoredException) {
                // Keep the fallback failure update best-effort.
            }

            Security_Scan__c scanUpdate = new Security_Scan__c();
            scanUpdate.Id = failedScanId;
            scanUpdate.ScanStatus__c = 'Failed';
            scanUpdate.CompletedAt__c = System.now();
            scanUpdate.DurationMilliseconds__c =
                System.now().getTime() - startedAt.getTime();
            scanUpdate.ErrorCount__c = failureCount == null ||
                failureCount <= 0
                ? 1
                : failureCount;
            scanUpdate.Summary__c = 'Security scan failed during orchestration. Review observatory logs for sanitised details.';

            Database.update(scanUpdate, AccessLevel.USER_MODE);

            try {
                SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterFailure(
                    failedScanId
                );
            } catch (Exception ignoredException) {
                // Keep the fallback failure marker best-effort.
            }
        }
    }

    @TestVisible
    private class ForcedScannerFailureException extends Exception {
    }

    public class SecurityScanQueueableException extends Exception {
    }
}
