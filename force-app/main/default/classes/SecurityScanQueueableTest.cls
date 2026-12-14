@IsTest
private class SecurityScanQueueableTest {
    @IsTest
    static void defaultConstructorMarksRunningAndQueuesFirstScannerOnly() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            applySafeZeroStateScannerFixtures();
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            Security_Scan__c scan = createQueuedScan('SEC-QUEUE-DEFAULT');

            try {
                Test.startTest();
                SecurityScanQueueable.lastEnqueuedJobForTest = null;
                new SecurityScanQueueable(scan.Id).execute(null);
                Test.stopTest();

                Security_Scan__c runningScan = [
                    SELECT ScanStatus__c, Summary__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals('Running', runningScan.ScanStatus__c);
                System.assert(
                    runningScan.Summary__c.contains(
                        'Pending scanners=' +
                        SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS.size()
                    )
                );
                System.assertNotEquals(
                    null,
                    SecurityScanQueueable.lastEnqueuedJobForTest
                );
                System.assertEquals(
                    findScannerIndex(
                        SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS,
                        SecurityScanQueueable.SCANNER_OAUTH_TOKENS
                    ),
                    SecurityScanQueueable.lastEnqueuedJobForTest.scannerIndex
                );
                System.assertEquals(
                    SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS.size(),
                    SecurityScanQueueable.lastEnqueuedJobForTest.scannerKeys.size()
                );
                System.assertEquals(
                    true,
                    SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS.contains(
                        'delegated_admin'
                    ),
                    'Delegated Admin remains in the saved-scan plan.'
                );
                System.assertEquals(
                    0,
                    SecurityScanQueueable.lastEnqueuedJobForTest.failedScannerKeys.size()
                );
                System.assertEquals(
                    0,
                    SecurityScanQueueable.lastEnqueuedJobForTest.failedFamilyReasons.size()
                );
                System.assertEquals(
                    0,
                    SecurityScanQueueable.lastEnqueuedJobForTest.connectedAppRetentionLimit
                );
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c = 'connected_apps.total_count'
                        WITH USER_MODE
                    ]
                );
                Security_Metric__c connectedAppMetric = [
                    SELECT NumberValue__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'connected_apps.total_count'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(null, connectedAppMetric.NumberValue__c);
                Security_Scan_Detail__c coverageDetail = [
                    SELECT Status__c, ApiType__c, Count__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'connected_apps.source_coverage_gap'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals('incomplete', coverageDetail.Status__c);
                System.assertEquals(
                    'capacity_truncated',
                    coverageDetail.ApiType__c
                );
                System.assertEquals(0, coverageDetail.Count__c);
            } finally {
                restoreProvider(originalProvider);
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void savedPlanRunsDelegatedAdminInTheReviewedIdentitySegment() {
        List<String> plan = SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS;
        Integer delegatedIndex = findScannerIndex(plan, 'delegated_admin');
        Integer precedingSegmentEnd = SecurityScanQueueable.resolveExecutionSegmentEndIndex(
            plan,
            findScannerIndex(plan, SecurityScanQueueable.SCANNER_USER_SECURITY)
        );

        System.assertEquals(20, plan.size());
        System.assertEquals(7, delegatedIndex, 'Delegated Admin remains family 8 in the saved 20-family plan.');
        System.assertEquals('identity_policy_drift', plan[delegatedIndex - 1]);
        System.assertEquals('login_access', plan[delegatedIndex + 1]);
        System.assertEquals(6, precedingSegmentEnd);
        Integer delegatedSegmentEnd = SecurityScanQueueable.resolveExecutionSegmentEndIndex(plan, delegatedIndex);
        System.assertEquals(delegatedIndex + 1, delegatedSegmentEnd);
        System.assertEquals(
            28,
            SecurityScanDmlHeadroomService.getPostReserve(
                delegatedSegmentEnd - delegatedIndex + 1,
                false
            ),
            'Delegated Admin is its own callout segment in the actual 20-family plan.'
        );
        System.assertEquals(
            7,
            SecurityScanDmlHeadroomService.getMandatoryBound('delegated_admin')
        );
    }

    @IsTest
    static void budgetedIdentityBoundaryUsesSharedSegmentResolver() {
        List<String> subset = new List<String>{
            SecurityScanQueueable.SCANNER_HEALTH_CHECK,
            SecurityScanQueueable.SCANNER_USER_SECURITY,
            SecurityScanQueueable.SCANNER_AUTH_SESSIONS,
            SecurityScanQueueable.SCANNER_LOGIN_HISTORY,
            SecurityScanQueueable.SCANNER_IDENTITY_POLICY_DRIFT,
            SecurityScanQueueable.SCANNER_LOGIN_ACCESS
        };
        System.assertEquals(
            4,
            SecurityScanQueueable.resolveExecutionSegmentEndIndex(subset, 0),
            'The non-J3 scanner starts in the next transaction.'
        );
        System.assertEquals(
            6,
            SecurityScanQueueable.resolveExecutionSegmentEndIndex(
                SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS,
                2
            ),
            'The full-plan boundary before Delegated Admin remains unchanged.'
        );
        for (String terminalKey : new List<String>{
            SecurityScanQueueable.SCANNER_OAUTH_TOKENS,
            SecurityScanQueueable.SCANNER_USER_SECURITY,
            SecurityScanQueueable.SCANNER_AUTH_SESSIONS,
            SecurityScanQueueable.SCANNER_LOGIN_HISTORY,
            SecurityScanQueueable.SCANNER_IDENTITY_POLICY_DRIFT
        }) {
            List<String> terminalPlan = new List<String>{ terminalKey };
            SecurityScanQueueable job = new SecurityScanQueueable(null, terminalPlan);
            System.assertEquals(true, job.shouldEnqueueContinuation(1));
        }
        SecurityScanQueueable healthOnly = new SecurityScanQueueable(
            null,
            new List<String>{ SecurityScanQueueable.SCANNER_HEALTH_CHECK }
        );
        System.assertEquals(false, healthOnly.shouldEnqueueContinuation(1));
    }

    @IsTest
    static void nonJ3ScannerFollowingIdentityStartsFresh() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser('queuead');
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            applySafeZeroStateScannerFixtures();
            SecurityScanQueueable.retentionContextProvider = new StubRetentionContextProvider(
                'Production', 'Everything', 3, false
            );
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            Security_Scan__c scan = createQueuedScan('REQ083-J3-NONJ3');
            try {
                Test.startTest();
                QueueableRunResult result = drainQueueablePlan(
                    scan.Id,
                    new List<String>{
                        SecurityScanQueueable.SCANNER_USER_SECURITY,
                        SecurityScanQueueable.SCANNER_LOGIN_ACCESS
                    }
                );
                Test.stopTest();
                System.assertEquals(2, result.executedJobCount);
                System.assertEquals(new List<Integer>{ 1 }, result.enqueuedStartIndexes);
                System.assertEquals(
                    'Completed',
                    [SELECT ScanStatus__c FROM Security_Scan__c WHERE Id = :scan.Id LIMIT 1]
                        .ScanStatus__c
                );
            } finally {
                restoreProvider(originalProvider);
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void userSecuritySubsetCompletesInFreshJob() {
        assertBudgetedIdentitySubsetCompletion(
            SecurityScanQueueable.SCANNER_USER_SECURITY
        );
    }

    @IsTest
    static void authSessionSubsetCompletesInFreshJob() {
        assertBudgetedIdentitySubsetCompletion(
            SecurityScanQueueable.SCANNER_AUTH_SESSIONS
        );
    }

    @IsTest
    static void loginHistorySubsetCompletesInFreshJob() {
        assertBudgetedIdentitySubsetCompletion(
            SecurityScanQueueable.SCANNER_LOGIN_HISTORY
        );
    }

    @IsTest
    static void identityPolicySubsetCompletesInFreshJob() {
        assertBudgetedIdentitySubsetCompletion(
            SecurityScanQueueable.SCANNER_IDENTITY_POLICY_DRIFT
        );
    }

    @IsTest
    static void authCapacityReasonPersistsUnavailable() {
        assertBudgetedIdentityCapacityReason(
            SecurityScanQueueable.SCANNER_AUTH_SESSIONS
        );
    }

    @IsTest
    static void identityCapacityReasonPersistsUnavailable() {
        assertBudgetedIdentityCapacityReason(
            SecurityScanQueueable.SCANNER_IDENTITY_POLICY_DRIFT
        );
    }

    private static void assertBudgetedIdentityCapacityReason(String scannerKey) {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser('queuead');
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            applySafeZeroStateScannerFixtures();
            if (scannerKey == SecurityScanQueueable.SCANNER_AUTH_SESSIONS) {
                AuthSessionScanner.testRemainingQueryRowsOverride = 0;
            } else {
                IdentityPolicyDriftScanner.remainingQueryRowsOverride = 0;
            }
            SecurityScanQueueable.retentionContextProvider = new StubRetentionContextProvider(
                'Production', 'Everything', 3, false
            );
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            Security_Scan__c scan = createQueuedScan('REQ083-J3-CAPACITY');
            try {
                Test.startTest();
                QueueableRunResult result = drainQueueablePlan(
                    scan.Id,
                    new List<String>{ scannerKey }
                );
                Test.stopTest();
                System.assertEquals(2, result.executedJobCount);
                String metricKey = 'scanner_family.' + scannerKey + '.status';
                Security_Scan_Detail__c familyStatus = [
                    SELECT Status__c, ApiType__c, Count__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                        AND MetricKey__c = :metricKey
                        AND DetailType__c = 'Scanner Family Evidence Status'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                    familyStatus.Status__c
                );
                System.assertEquals('capacity_truncated', familyStatus.ApiType__c);
                System.assertEquals(null, familyStatus.Count__c);
            } finally {
                AuthSessionScanner.testRemainingQueryRowsOverride = null;
                IdentityPolicyDriftScanner.remainingQueryRowsOverride = null;
                restoreProvider(originalProvider);
                resetScannerFixtures();
            }
        }
    }

    private static void assertBudgetedIdentitySubsetCompletion(String scannerKey) {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser('queuead');
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            applySafeZeroStateScannerFixtures();
            SecurityScanQueueable.retentionContextProvider = new StubRetentionContextProvider(
                'Production', 'Everything', 3, false
            );
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            Security_Scan__c scan = createQueuedScan('REQ083-J3-SUBSET');
            try {
                Test.startTest();
                QueueableRunResult result = drainQueueablePlan(
                    scan.Id,
                    new List<String>{ scannerKey }
                );
                Test.stopTest();
                System.assertEquals(2, result.executedJobCount);
                System.assertEquals(new List<Integer>{ 1 }, result.enqueuedStartIndexes);
                System.assertEquals(
                    'Completed',
                    [SELECT ScanStatus__c FROM Security_Scan__c WHERE Id = :scan.Id LIMIT 1]
                        .ScanStatus__c
                );
                System.assertEquals(
                    20,
                    [SELECT COUNT() FROM Security_Scan_Detail__c
                        WHERE SecurityScan__c = :scan.Id
                        AND DetailType__c = 'Scanner Family Evidence Status']
                );
            } finally {
                restoreProvider(originalProvider);
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void fullScanPlanDrainsWithinBoundedSegmentCount() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            applySafeZeroStateScannerFixtures();
            StubRetentionContextProvider contextProvider = new StubRetentionContextProvider(
                'Production',
                'Everything',
                3,
                false
            );
            SecurityScanQueueable.retentionContextProvider = contextProvider;
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            Security_Scan__c scan = createQueuedScan('SEC-QUEUE-FULL-SEGMENTS');

            try {
                Test.startTest();
                QueueableRunResult result = drainQueueablePlan(
                    scan.Id,
                    SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS
                );
                Test.stopTest();

                Security_Scan__c completedScan = [
                    SELECT ScanStatus__c, ErrorCount__c, Summary__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals('Completed', completedScan.ScanStatus__c);
                System.assertEquals(0, completedScan.ErrorCount__c);
                System.assertEquals(
                    20,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND DetailType__c = 'Scanner Family Evidence Status'
                        WITH USER_MODE
                    ],
                    'The saved scan plan must persist evidence status for all 20 families, including Delegated Admin.'
                );
                System.assertEquals(
                    SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                    [
                        SELECT Status__c
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND DetailType__c = 'Scanner Family Evidence Status'
                            AND MetricKey__c = 'scanner_family.delegated_admin.status'
                        WITH USER_MODE
                        LIMIT 1
                    ].Status__c
                );
                Map<String, String> sourceReasons = statusReasonsByFamily(scan.Id);
                for (String familyKey : new List<String>{
                    'oauth_tokens',
                    'user_security',
                    'login_history'
                }) {
                    System.assertEquals(
                        'source_visibility_limited',
                        sourceReasons.get(familyKey),
                        'A successful visible subset cannot prove organisation-wide completeness.'
                    );
                    String statusMetricKey =
                        'scanner_family.' + familyKey + '.status';
                    Security_Scan_Detail__c sourceStatus = [
                        SELECT Status__c, Count__c
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND DetailType__c = 'Scanner Family Evidence Status'
                            AND MetricKey__c = :statusMetricKey
                        WITH USER_MODE
                        LIMIT 1
                    ];
                    System.assertEquals(
                        SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                        sourceStatus.Status__c
                    );
                    System.assert(
                        sourceStatus.Count__c > 0,
                        'Visible source metric evidence count should be retained.'
                    );
                }
                System.assert(
                    completedScan.Summary__c.contains('Health Check')
                );
                System.assert(
                    result.executedJobCount <
                    SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS.size()
                );
                System.assertEquals(
                    6,
                    result.executedJobCount,
                    'Expected six execution Queueables with OAuth and each Tooling/API callout segment isolated.'
                );
                System.assertEquals(
                    7,
                    SecurityScanService.buildManualQueueableAsyncOptions()
                        .MaximumQueueableStackDepth,
                    'Manual root must allow six scan Queueables plus the reachable failure marker.'
                );
                System.assertEquals(
                    result.executedJobCount + 1,
                    SecurityScanService.buildManualQueueableAsyncOptions()
                        .MaximumQueueableStackDepth,
                    'The configured manual depth must include the fallback marker after the six-job normal chain.'
                );
                System.assertEquals(
                    7,
                    SecurityScanDmlHeadroomService.contextEnterCountForTest
                );
                System.assertEquals(
                    7,
                    SecurityScanDmlHeadroomService.contextClearCountForTest
                );
                System.assertEquals(
                    false,
                    SecurityScanDmlHeadroomService.hasSegmentContextForTest()
                );
                System.assertEquals(
                    new List<Integer>{
                        findScannerIndex(
                            SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS,
                            SecurityScanQueueable.SCANNER_OAUTH_TOKENS
                        ),
                        findScannerIndex(
                            SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS,
                            SecurityScanQueueable.SCANNER_HEALTH_CHECK
                        ),
                        findScannerIndex(
                            SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS,
                            SecurityScanQueueable.SCANNER_DELEGATED_ADMIN
                        ),
                        findScannerIndex(
                            SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS,
                            SecurityScanQueueable.SCANNER_CERTIFICATES
                        ),
                        findScannerIndex(
                            SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS,
                            SecurityScanQueueable.SCANNER_NAMED_CREDENTIALS
                        )
                    },
                    result.enqueuedStartIndexes
                );
                System.assertEquals(1, contextProvider.classificationCalls);
                System.assertEquals(1, contextProvider.settingsCalls);
                System.assertEquals(
                    new List<Boolean>{ true, true, true, true, true },
                    result.enqueuedRetentionContextResolved
                );
                System.assertEquals(
                    new List<String>{
                        'Production',
                        'Production',
                        'Production',
                        'Production',
                        'Production'
                    },
                    result.enqueuedRetentionClassifications
                );
                System.assertEquals(
                    new List<String>{
                        'Everything',
                        'Everything',
                        'Everything',
                        'Everything',
                        'Everything'
                    },
                    result.enqueuedRetentionEvidenceDetails
                );
                System.assertEquals(
                    new List<Integer>{ 3, 3, 3, 3, 3 },
                    result.enqueuedRetentionConfiguredMaximums
                );
            } finally {
                restoreProvider(originalProvider);
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void oauthSegmentIsIsolatedBeforeHighWriteScanners() {
        Integer oauthIndex = findScannerIndex(
            SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS,
            SecurityScanQueueable.SCANNER_OAUTH_TOKENS
        );
        Integer healthCheckIndex = findScannerIndex(
            SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS,
            SecurityScanQueueable.SCANNER_HEALTH_CHECK
        );

        System.assertEquals(
            oauthIndex,
            SecurityScanQueueable.resolveExecutionSegmentEndIndex(
                SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS,
                oauthIndex
            ),
            'OAuth retained-evidence DML must not share a transaction with later scanners.'
        );
        System.assertEquals(
            findScannerIndex(
                SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS,
                SecurityScanQueueable.SCANNER_IDENTITY_POLICY_DRIFT
            ),
            SecurityScanQueueable.resolveExecutionSegmentEndIndex(
                SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS,
                healthCheckIndex
            ),
            'Health Check must run first in the following transaction, which ends before the Delegated Admin Tooling API callout.'
        );
    }

    @IsTest
    static void oauthOnlySelectivePlanCompletesInFreshJob() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            OAuthTokenScanner.testTokenRecords = new List<OAuthTokenScanner.TokenRecord>();
            SecurityScanQueueable.retentionContextProvider = new StubRetentionContextProvider(
                'Production',
                'Everything',
                3,
                false
            );
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            Security_Scan__c scan = createQueuedScan('SEC-QUEUE-OAUTH-ONLY');
            try {
                Test.startTest();
                QueueableRunResult result = drainQueueablePlan(
                    scan.Id,
                    new List<String>{
                        SecurityScanQueueable.SCANNER_OAUTH_TOKENS
                    }
                );
                Test.stopTest();
                System.assertEquals(3, result.executedJobCount);
                System.assertEquals(
                    new List<Integer>{ 0, 1 },
                    result.enqueuedStartIndexes,
                    'Completion runs once and cannot enqueue another OAuth scan.'
                );
                System.assertEquals(
                    0,
                    SecurityScanDmlHeadroomService.contextEnterCountForTest
                );
                System.assertEquals(
                    0,
                    SecurityScanDmlHeadroomService.contextClearCountForTest
                );
                System.assertEquals(
                    false,
                    SecurityScanDmlHeadroomService.hasSegmentContextForTest(),
                    'OAuth-only execution must never establish guarded context.'
                );
                Security_Scan__c completedScan = [
                    SELECT ScanStatus__c, RetentionCleanupState__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals('Completed', completedScan.ScanStatus__c);
                System.assertNotEquals(
                    null,
                    completedScan.RetentionCleanupState__c
                );
                System.assertEquals(
                    20,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND DetailType__c = 'Scanner Family Evidence Status'
                    ]
                );
            } finally {
                restoreProvider(originalProvider);
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void oauthOnlyScanTransactionDefersCompletion() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            applySafeZeroStateScannerFixtures();
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            Security_Scan__c scan = createQueuedScan(
                'REQ084-OAUTH-ONLY-BOUNDARY'
            );
            try {
                Test.startTest();
                SecurityScanQueueable.lastEnqueuedJobForTest = null;
                new SecurityScanQueueable(
                        scan.Id,
                        new List<String>{
                            SecurityScanQueueable.SCANNER_OAUTH_TOKENS
                        }
                    )
                    .execute(null);
                SecurityScanQueueable oauthJob = SecurityScanQueueable.lastEnqueuedJobForTest;
                System.assertNotEquals(null, oauthJob);
                System.assertEquals(0, oauthJob.scannerIndex);
                SecurityScanQueueable.lastEnqueuedJobForTest = null;
                oauthJob.execute(null);
                SecurityScanQueueable completionJob = SecurityScanQueueable.lastEnqueuedJobForTest;
                System.assertNotEquals(null, completionJob);
                System.assertEquals(1, completionJob.scannerIndex);
                System.assertEquals(
                    'Running',
                    [
                        SELECT ScanStatus__c
                        FROM Security_Scan__c
                        WHERE Id = :scan.Id
                        WITH USER_MODE
                        LIMIT 1
                    ]
                    .ScanStatus__c,
                    'The OAuth transaction must not complete the scan.'
                );
                SecurityScanQueueable.lastEnqueuedJobForTest = null;
                completionJob.execute(null);
                Test.stopTest();
                System.assertEquals(
                    null,
                    SecurityScanQueueable.lastEnqueuedJobForTest
                );
                System.assertEquals(
                    'Completed',
                    [
                        SELECT ScanStatus__c
                        FROM Security_Scan__c
                        WHERE Id = :scan.Id
                        WITH USER_MODE
                        LIMIT 1
                    ]
                    .ScanStatus__c
                );
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c = 'oauth.active_token_count'
                        WITH USER_MODE
                    ],
                    'Completion must not rerun OAuth.'
                );
            } finally {
                restoreProvider(originalProvider);
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void oauthLastSubsetPreservesFailureAndCapacityReasons() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            applySafeZeroStateScannerFixtures();
            OAuthTokenScanner.testTokenRecords = null;
            OAuthTokenScanner.testRawTokenSourceRecords = new List<OAuthTokenScanner.TokenRecord>();
            OAuthTokenScanner.testRemainingQueryRows = new List<Integer>{ 1 };
            OAuthTokenScanner.testRemainingQueryRowsIndex = 0;
            SecurityScanQueueable.forcedScannerFailureReasonsByKeyForTest.put(
                SecurityScanQueueable.SCANNER_CONNECTED_APPS,
                SecurityScanQueueable.REASON_FAMILY_EXECUTION_FAILED
            );
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            Security_Scan__c scan = createQueuedScan('REQ084-OAUTH-LAST');
            try {
                Test.startTest();
                QueueableRunResult result = drainQueueablePlan(
                    scan.Id,
                    new List<String>{
                        SecurityScanQueueable.SCANNER_CONNECTED_APPS,
                        SecurityScanQueueable.SCANNER_OAUTH_TOKENS
                    }
                );
                Test.stopTest();
                System.assertEquals(3, result.executedJobCount);
                System.assertEquals(
                    new List<Integer>{ 1, 2 },
                    result.enqueuedStartIndexes
                );
                System.assertEquals(
                    'family_execution_failed',
                    result.enqueuedFailureReasons[1].get('connected_apps')
                );
                System.assertEquals(
                    'Completed With Warnings',
                    [
                        SELECT ScanStatus__c
                        FROM Security_Scan__c
                        WHERE Id = :scan.Id
                        WITH USER_MODE
                        LIMIT 1
                    ]
                    .ScanStatus__c
                );
                Map<String, String> reasons = statusReasonsByFamily(scan.Id);
                System.assertEquals(
                    'family_execution_failed',
                    reasons.get('connected_apps')
                );
                System.assertEquals(
                    'capacity_truncated',
                    reasons.get('oauth_tokens')
                );
                System.assertEquals(
                    SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                    [
                        SELECT Status__c
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c = 'scanner_family.oauth_tokens.status'
                            AND DetailType__c = 'Scanner Family Evidence Status'
                        WITH USER_MODE
                        LIMIT 1
                    ]
                    .Status__c,
                    'No query-budget shortfall may become authoritative zero_observed.'
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c = 'oauth.active_token_count'
                        WITH USER_MODE
                    ],
                    'No fabricated zero metric may be written when enrichment cannot run.'
                );
            } finally {
                restoreProvider(originalProvider);
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void calloutOnlyPlanDoesNotRunCalloutInMarkRunningTransaction() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            HealthCheckScanner.testHealthCheckData = buildHealthCheckData(100);
            SecurityToolingPreflightService.testPreflightResult = availablePreflightResult();
            Security_Scan__c scan = createQueuedScan('SEC-QUEUE-CALLOUT-ONLY');

            try {
                Test.startTest();
                SecurityScanQueueable.lastEnqueuedJobForTest = null;
                new SecurityScanQueueable(
                        scan.Id,
                        new List<String>{
                            SecurityScanQueueable.SCANNER_HEALTH_CHECK
                        }
                    )
                    .execute(null);

                Security_Scan__c runningScan = [
                    SELECT ScanStatus__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals('Running', runningScan.ScanStatus__c);
                System.assertNotEquals(
                    null,
                    SecurityScanQueueable.lastEnqueuedJobForTest
                );
                System.assertEquals(
                    0,
                    SecurityScanQueueable.lastEnqueuedJobForTest.scannerIndex
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c = 'healthcheck.score'
                        WITH USER_MODE
                    ]
                );

                SecurityScanQueueable queuedCalloutJob = SecurityScanQueueable.lastEnqueuedJobForTest;
                SecurityScanQueueable.lastEnqueuedJobForTest = null;
                queuedCalloutJob.execute(null);
                Test.stopTest();

                Security_Scan__c completedScan = [
                    SELECT ScanStatus__c, ErrorCount__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals('Completed', completedScan.ScanStatus__c);
                System.assertEquals(0, completedScan.ErrorCount__c);
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c = 'healthcheck.score'
                        WITH USER_MODE
                    ]
                );
            } finally {
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void retentionContextResolvesOnceAndCarriesAcrossExistingSegments() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            applySafeZeroStateScannerFixtures();
            StubRetentionContextProvider contextProvider = new StubRetentionContextProvider(
                'Production',
                'Balanced',
                3,
                false
            );
            SecurityScanQueueable.retentionContextProvider = contextProvider;
            Security_Scan__c scan = createQueuedScan(
                'SEC-QUEUE-RETENTION-CONTEXT'
            );
            Security_Source_Org__c localSourceOrg = [
                SELECT Id, Name, Org_Id__c, Org_Alias__c
                FROM Security_Source_Org__c
                WHERE Id = :scan.Source_Org__c
                WITH USER_MODE
                LIMIT 1
            ];
            createCompletedScan(
                'SEC-QUEUE-CONTEXT-OLD-1',
                localSourceOrg,
                Datetime.newInstanceGmt(2026, 1, 3, 12, 0, 0)
            );
            createCompletedScan(
                'SEC-QUEUE-CONTEXT-OLD-2',
                localSourceOrg,
                Datetime.newInstanceGmt(2026, 1, 2, 12, 0, 0)
            );
            Security_Scan__c oldest = createCompletedScan(
                'SEC-QUEUE-CONTEXT-OLD-3',
                localSourceOrg,
                Datetime.newInstanceGmt(2026, 1, 1, 12, 0, 0)
            );

            try {
                Test.startTest();
                SecurityScanQueueable.lastEnqueuedJobForTest = null;
                new SecurityScanQueueable(
                        scan.Id,
                        new List<String>{
                            SecurityScanQueueable.SCANNER_HEALTH_CHECK
                        }
                    )
                    .execute(null);

                SecurityScanQueueable nextSegment = SecurityScanQueueable.lastEnqueuedJobForTest;
                System.assertNotEquals(null, nextSegment);
                System.assertEquals(1, contextProvider.classificationCalls);
                System.assertEquals(1, contextProvider.settingsCalls);
                System.assertEquals(
                    true,
                    nextSegment.retentionPolicyContextResolved
                );
                System.assertEquals(
                    'Production',
                    nextSegment.retentionOrgClassification
                );
                System.assertEquals(
                    'Balanced',
                    nextSegment.retentionEvidenceDetailLevel
                );
                System.assertEquals(3, nextSegment.retentionConfiguredMaximum);

                contextProvider.classification = 'Sandbox';
                contextProvider.evidenceDetailLevel = 'Everything';
                contextProvider.configuredRetentionMaximum = 1;
                SecurityScanQueueable.lastEnqueuedJobForTest = null;
                nextSegment.execute(null);
                Test.stopTest();

                System.assertEquals(1, contextProvider.classificationCalls);
                System.assertEquals(1, contextProvider.settingsCalls);
                System.assertEquals(
                    'Production',
                    SecurityScanRetentionCleanupService.lastRuntimeCompletedClassificationForTest
                );
                System.assertEquals(
                    'Balanced',
                    SecurityScanRetentionCleanupService.lastRuntimeCompletedEvidenceDetailForTest
                );
                System.assertEquals(
                    3,
                    SecurityScanRetentionCleanupService.lastRuntimeCompletedConfiguredMaximumForTest
                );
                System.assertEquals(
                    null,
                    SecurityScanQueueable.lastEnqueuedJobForTest
                );
                System.assertEquals(
                    0,
                    countScansByCorrelationIds(
                        new Set<String>{ oldest.CorrelationId__c }
                    )
                );
            } finally {
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void invalidRetentionContextCompletesScanWithoutDeletion() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            SecurityScanQueueable.retentionContextProvider = new StubRetentionContextProvider(
                'Production',
                'Balanced',
                0,
                false
            );
            Security_Scan__c scan = createQueuedScan(
                'SEC-QUEUE-RETENTION-INVALID'
            );
            Security_Source_Org__c localSourceOrg = [
                SELECT Id, Name, Org_Id__c, Org_Alias__c
                FROM Security_Source_Org__c
                WHERE Id = :scan.Source_Org__c
                WITH USER_MODE
                LIMIT 1
            ];
            Security_Scan__c older = createCompletedScan(
                'SEC-QUEUE-RETENTION-INVALID-OLD',
                localSourceOrg,
                Datetime.newInstanceGmt(2026, 1, 1, 12, 0, 0)
            );

            try {
                Test.startTest();
                new SecurityScanQueueable(scan.Id, new List<String>())
                    .execute(null);
                Test.stopTest();

                Security_Scan__c completedScan = [
                    SELECT ScanStatus__c, RetentionCleanupState__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals('Completed', completedScan.ScanStatus__c);
                System.assertEquals(
                    'Unavailable',
                    completedScan.RetentionCleanupState__c
                );
                System.assertEquals(
                    1,
                    countScansByCorrelationIds(
                        new Set<String>{ older.CorrelationId__c }
                    )
                );
                System.assertEquals(
                    'Unavailable',
                    SecurityScanRetentionCleanupService.lastRuntimeCompletedRetentionOutcomeForTest.state
                );
            } finally {
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void retentionContextProviderFailureFailsClosed() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            SecurityScanQueueable.retentionContextProvider = new StubRetentionContextProvider(
                'Production',
                'TopIssues',
                true
            );
            Security_Scan__c scan = createQueuedScan(
                'SEC-QUEUE-RETENTION-PROVIDER-FAILURE'
            );
            Security_Source_Org__c localSourceOrg = [
                SELECT Id, Name, Org_Id__c, Org_Alias__c
                FROM Security_Source_Org__c
                WHERE Id = :scan.Source_Org__c
                WITH USER_MODE
                LIMIT 1
            ];
            Security_Scan__c older = createCompletedScan(
                'SEC-QUEUE-RETENTION-PROVIDER-FAILURE-OLD',
                localSourceOrg,
                Datetime.newInstanceGmt(2026, 1, 1, 12, 0, 0)
            );

            try {
                Test.startTest();
                new SecurityScanQueueable(scan.Id, new List<String>())
                    .execute(null);
                Test.stopTest();

                Security_Scan__c completedScan = [
                    SELECT ScanStatus__c, RetentionCleanupState__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(
                    1,
                    countScansByCorrelationIds(
                        new Set<String>{ older.CorrelationId__c }
                    )
                );
                System.assertEquals(
                    'Unavailable',
                    SecurityScanRetentionCleanupService.lastRuntimeCompletedRetentionOutcomeForTest.state
                );
                System.assertEquals('Completed', completedScan.ScanStatus__c);
                System.assertEquals(
                    'Unavailable',
                    completedScan.RetentionCleanupState__c
                );
            } finally {
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void successfulCompletionRunsRuntimeRetentionCleanup() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            Security_Scan__c scan = createQueuedScan(
                'SEC-QUEUE-RETENTION-CURRENT'
            );
            Security_Source_Org__c localSourceOrg = [
                SELECT Id, Name, Org_Id__c, Org_Alias__c
                FROM Security_Source_Org__c
                WHERE Id = :scan.Source_Org__c
                WITH USER_MODE
                LIMIT 1
            ];
            Security_Scan__c retainedNewest = createCompletedScan(
                'SEC-QUEUE-RETENTION-OLD-NEWEST',
                localSourceOrg,
                Datetime.newInstanceGmt(2026, 1, 3, 12, 0, 0)
            );
            Security_Scan__c retainedMiddle = createCompletedScan(
                'SEC-QUEUE-RETENTION-OLD-MIDDLE',
                localSourceOrg,
                Datetime.newInstanceGmt(2026, 1, 2, 12, 0, 0)
            );
            Security_Scan__c deletedOldest = createCompletedScan(
                'SEC-QUEUE-RETENTION-OLD-OLDEST',
                localSourceOrg,
                Datetime.newInstanceGmt(2026, 1, 1, 12, 0, 0)
            );

            try {
                Test.startTest();
                new SecurityScanQueueable(scan.Id, new List<String>())
                    .execute(null);
                Test.stopTest();

                Security_Scan__c completedScan = [
                    SELECT ScanStatus__c, Summary__c, RetentionCleanupState__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals('Completed', completedScan.ScanStatus__c);
                System.assert(
                    completedScan.Summary__c.contains(
                        'Security scan completed.'
                    )
                );
                System.assertEquals(
                    'Complete',
                    completedScan.RetentionCleanupState__c
                );
                System.assertEquals(
                    3,
                    countScansByCorrelationIds(
                        new Set<String>{
                            scan.CorrelationId__c,
                            retainedNewest.CorrelationId__c,
                            retainedMiddle.CorrelationId__c,
                            deletedOldest.CorrelationId__c
                        }
                    )
                );
                System.assertEquals(
                    1,
                    countScansByCorrelationIds(
                        new Set<String>{ scan.CorrelationId__c }
                    )
                );
                System.assertEquals(
                    1,
                    countScansByCorrelationIds(
                        new Set<String>{ retainedNewest.CorrelationId__c }
                    )
                );
                System.assertEquals(
                    1,
                    countScansByCorrelationIds(
                        new Set<String>{ retainedMiddle.CorrelationId__c }
                    )
                );
                System.assertEquals(
                    0,
                    countScansByCorrelationIds(
                        new Set<String>{ deletedOldest.CorrelationId__c }
                    )
                );
            } finally {
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void successfulNoCandidateCleanupPersistsComplete() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            SecurityScanQueueable.retentionContextProvider = new StubRetentionContextProvider(
                'Production',
                'TopIssues',
                3,
                false
            );
            Security_Scan__c scan = createQueuedScan(
                'SEC-QUEUE-RETENTION-NO-CANDIDATE'
            );

            try {
                Test.startTest();
                new SecurityScanQueueable(scan.Id, new List<String>())
                    .execute(null);
                Test.stopTest();

                Security_Scan__c completedScan = [
                    SELECT ScanStatus__c, Summary__c, RetentionCleanupState__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals('Completed', completedScan.ScanStatus__c);
                System.assert(
                    completedScan.Summary__c.contains(
                        'Security scan completed.'
                    )
                );
                System.assertEquals(
                    'Complete',
                    completedScan.RetentionCleanupState__c
                );
                System.assertEquals(
                    0,
                    SecurityScanRetentionCleanupService.lastRuntimeCompletedRetentionOutcomeForTest.candidateScanCount
                );
                System.assertEquals(
                    0,
                    SecurityScanRetentionCleanupService.lastRuntimeCompletedRetentionOutcomeForTest.deletedScanCount
                );
            } finally {
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void incompleteCleanupRollsBackAndKeepsCompletedScan() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            SecurityScanQueueable.retentionContextProvider = new StubRetentionContextProvider(
                'Production',
                'TopIssues',
                1,
                false
            );
            Security_Scan__c scan = createQueuedScan(
                'SEC-QUEUE-RETENTION-INCOMPLETE'
            );
            Security_Source_Org__c localSourceOrg = [
                SELECT Id, Name, Org_Id__c, Org_Alias__c
                FROM Security_Source_Org__c
                WHERE Id = :scan.Source_Org__c
                WITH USER_MODE
                LIMIT 1
            ];
            Security_Scan__c older = createCompletedScan(
                'SEC-QUEUE-RETENTION-INCOMPLETE-OLD',
                localSourceOrg,
                Datetime.newInstanceGmt(2026, 1, 1, 12, 0, 0)
            );
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.put(
                'Security_Scan__c',
                new Set<Id>{ older.Id }
            );

            try {
                Test.startTest();
                new SecurityScanQueueable(scan.Id, new List<String>())
                    .execute(null);
                Test.stopTest();

                Security_Scan__c completedScan = [
                    SELECT ScanStatus__c, Summary__c, RetentionCleanupState__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals('Completed', completedScan.ScanStatus__c);
                System.assert(
                    completedScan.Summary__c.contains(
                        'Security scan completed.'
                    )
                );
                System.assertEquals(
                    'Incomplete',
                    completedScan.RetentionCleanupState__c
                );
                System.assertEquals(
                    1,
                    countScansByCorrelationIds(
                        new Set<String>{ older.CorrelationId__c }
                    )
                );
                System.assertEquals(
                    0,
                    SecurityScanRetentionCleanupService.lastRuntimeCompletedRetentionOutcomeForTest.deletedScanCount
                );
            } finally {
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void deferredCleanupDeletesNothingAndStartsNoAsyncWork() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            SecurityScanQueueable.retentionContextProvider = new StubRetentionContextProvider(
                'Production',
                'TopIssues',
                1,
                false
            );
            SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = 0;
            Security_Scan__c scan = createQueuedScan(
                'SEC-QUEUE-RETENTION-DEFERRED'
            );
            Security_Source_Org__c localSourceOrg = [
                SELECT Id, Name, Org_Id__c, Org_Alias__c
                FROM Security_Source_Org__c
                WHERE Id = :scan.Source_Org__c
                WITH USER_MODE
                LIMIT 1
            ];
            Security_Scan__c older = createCompletedScan(
                'SEC-QUEUE-RETENTION-DEFERRED-OLD',
                localSourceOrg,
                Datetime.newInstanceGmt(2026, 1, 1, 12, 0, 0)
            );

            try {
                Test.startTest();
                new SecurityScanQueueable(scan.Id, new List<String>())
                    .execute(null);
                Test.stopTest();

                Security_Scan__c completedScan = [
                    SELECT ScanStatus__c, RetentionCleanupState__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals('Completed', completedScan.ScanStatus__c);
                System.assertEquals(
                    'Deferred',
                    completedScan.RetentionCleanupState__c
                );
                System.assertEquals(
                    1,
                    countScansByCorrelationIds(
                        new Set<String>{ older.CorrelationId__c }
                    )
                );
                System.assertEquals(0, Limits.getQueueableJobs());
                System.assertEquals(0, [SELECT COUNT() FROM AsyncApexJob]);
            } finally {
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void nullUnknownAndThrownCleanupOutcomesPersistUnavailable() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();

            try {
                assertUnavailableCleanupStateForProvider(
                    new StubRetentionCleanupProvider(null, true, false),
                    'SEC-QUEUE-RETENTION-NULL'
                );
                assertUnavailableCleanupStateForProvider(
                    new StubRetentionCleanupProvider(
                        'Raw internal cleanup state secret',
                        false,
                        false
                    ),
                    'SEC-QUEUE-RETENTION-UNKNOWN'
                );
                assertUnavailableCleanupStateForProvider(
                    new StubRetentionCleanupProvider(null, false, true),
                    'SEC-QUEUE-RETENTION-THROWN'
                );
            } finally {
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void finalStatePersistenceFailureRetainsUnavailableFallback() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            SecurityScanQueueable.retentionCleanupProvider = new StubRetentionCleanupProvider(
                'Complete',
                false,
                false
            );
            SecurityScanQueueable.forceFinalRetentionStatePersistenceFailureForTest = true;
            Security_Scan__c scan = createQueuedScan(
                'SEC-QUEUE-RETENTION-PERSIST-FAILURE'
            );

            try {
                Test.startTest();
                new SecurityScanQueueable(scan.Id, new List<String>())
                    .execute(null);
                Test.stopTest();

                Security_Scan__c completedScan = [
                    SELECT ScanStatus__c, Summary__c, RetentionCleanupState__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals('Completed', completedScan.ScanStatus__c);
                System.assert(
                    completedScan.Summary__c.contains(
                        'Security scan completed.'
                    )
                );
                System.assertEquals(
                    'Unavailable',
                    completedScan.RetentionCleanupState__c
                );
            } finally {
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void failedScanRunsRuntimeFailedRetentionWithoutMaskingFailure() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            Security_Scan__c scan = createQueuedScan(
                'SEC-QUEUE-FAILED-RETENTION-CURRENT'
            );
            Security_Source_Org__c localSourceOrg = [
                SELECT Id, Name, Org_Id__c, Org_Alias__c
                FROM Security_Source_Org__c
                WHERE Id = :scan.Source_Org__c
                WITH USER_MODE
                LIMIT 1
            ];
            Security_Scan__c retainedNewest = createFailedScan(
                'SEC-QUEUE-FAILED-RETENTION-NEWEST',
                localSourceOrg,
                Datetime.newInstanceGmt(2026, 1, 3, 12, 0, 0)
            );
            Security_Scan__c retainedMiddle = createFailedScan(
                'SEC-QUEUE-FAILED-RETENTION-MIDDLE',
                localSourceOrg,
                Datetime.newInstanceGmt(2026, 1, 2, 12, 0, 0)
            );
            Security_Scan__c deletedOldest = createFailedScan(
                'SEC-QUEUE-FAILED-RETENTION-OLDEST',
                localSourceOrg,
                Datetime.newInstanceGmt(2026, 1, 1, 12, 0, 0)
            );
            Boolean thrown = false;

            try {
                Test.startTest();
                new SecurityScanQueueable(
                        scan.Id,
                        new List<String>{ 'not_supported' }
                    )
                    .execute(null);
                Test.stopTest();
            } catch (SecurityScanQueueable.SecurityScanQueueableException ex) {
                thrown = true;
                Test.stopTest();
            } finally {
                resetScannerFixtures();
            }

            Security_Scan__c failedScan = [
                SELECT ScanStatus__c, ErrorCount__c
                FROM Security_Scan__c
                WHERE Id = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(false, thrown);
            System.assertEquals('Failed', failedScan.ScanStatus__c);
            System.assertEquals(1, failedScan.ErrorCount__c);
            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{
                        scan.CorrelationId__c,
                        retainedNewest.CorrelationId__c,
                        retainedMiddle.CorrelationId__c,
                        deletedOldest.CorrelationId__c
                    }
                )
            );
            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ scan.CorrelationId__c }
                )
            );
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ retainedNewest.CorrelationId__c }
                )
            );
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ retainedMiddle.CorrelationId__c }
                )
            );
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ deletedOldest.CorrelationId__c }
                )
            );
        }
    }

    @IsTest
    static void mixedPlanPreservesWarningBehaviourWhenScannerFails() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            PermissionRiskScanner.testSnapshot = new PermissionRiskScanner.PermissionRiskSnapshot();
            SecurityScanQueueable.forcedScannerFailureReasonsByKeyForTest.put(
                SecurityScanQueueable.SCANNER_HEALTH_CHECK,
                SecurityScanQueueable.REASON_FAMILY_EXECUTION_FAILED
            );
            Security_Scan__c scan = createQueuedScan('SEC-QUEUE-MIXED-WARNING');

            try {
                Test.startTest();
                QueueableRunResult result = drainQueueablePlan(
                    scan.Id,
                    new List<String>{
                        SecurityScanQueueable.SCANNER_HEALTH_CHECK,
                        SecurityScanQueueable.SCANNER_PERMISSION_RISK
                    }
                );
                Test.stopTest();

                System.assertEquals(
                    1,
                    SecurityScanDmlHeadroomService.contextEnterCountForTest
                );
                System.assertEquals(
                    1,
                    SecurityScanDmlHeadroomService.contextClearCountForTest
                );
                System.assertEquals(
                    false,
                    SecurityScanDmlHeadroomService.hasSegmentContextForTest(),
                    'The context must clear after a caught scanner exception.'
                );
                Security_Scan__c completedScan = [
                    SELECT ScanStatus__c, ErrorCount__c, Summary__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(
                    'Completed With Warnings',
                    completedScan.ScanStatus__c
                );
                System.assertEquals(1, completedScan.ErrorCount__c);
                System.assert(
                    completedScan.Summary__c.contains(
                        'Failed scanners=Health Check'
                    )
                );
                System.assertEquals(2, result.executedJobCount);
                System.assertEquals(
                    6,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c LIKE 'permission_risk.%'
                        WITH USER_MODE
                    ]
                );
            } finally {
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void classifierMapsCaughtQueryException() {
        Exception caughtException;

        try {
            Security_Scan__c missingScan = [
                SELECT Id
                FROM Security_Scan__c
                LIMIT 1
            ];
        } catch (Exception ex) {
            caughtException = ex;
        }

        System.assert(caughtException instanceof System.QueryException);
        System.assertEquals(
            SecurityScanQueueable.REASON_SOURCE_QUERY_FAILED,
            SecurityScanQueueable.classifyScannerFailure(caughtException)
        );
    }

    @IsTest
    static void classifierMapsCaughtNoAccessException() {
        Exception caughtException;

        try {
            throw new System.NoAccessException();
        } catch (Exception ex) {
            caughtException = ex;
        }

        System.assert(caughtException instanceof System.NoAccessException);
        System.assertEquals(
            SecurityScanQueueable.REASON_SOURCE_VISIBILITY_LIMITED,
            SecurityScanQueueable.classifyScannerFailure(caughtException)
        );
    }

    @IsTest
    static void classifierMapsCaughtCalloutException() {
        Test.setMock(
            HttpCalloutMock.class,
            new ClassifierCalloutExceptionMock()
        );
        HttpRequest request = new HttpRequest();
        request.setEndpoint('https://example.invalid/classifier');
        request.setMethod('GET');
        Exception caughtException;

        try {
            new Http().send(request);
        } catch (Exception ex) {
            caughtException = ex;
        }

        System.assert(caughtException instanceof System.CalloutException);
        System.assertEquals(
            SecurityScanQueueable.REASON_DEPENDENCY_UNAVAILABLE,
            SecurityScanQueueable.classifyScannerFailure(caughtException)
        );
    }

    @IsTest
    static void classifierIgnoresMisleadingUnclassifiedExceptionMessage() {
        Exception caughtException;

        try {
            throw new ClassifierFallbackException(
                'Query callout access wording must not affect classification.'
            );
        } catch (Exception ex) {
            caughtException = ex;
        }

        System.assert(caughtException instanceof ClassifierFallbackException);
        System.assertEquals(
            SecurityScanQueueable.REASON_FAMILY_EXECUTION_FAILED,
            SecurityScanQueueable.classifyScannerFailure(caughtException)
        );
    }

    @IsTest
    static void forcedFailureReasonsSurviveSegmentsWithoutCrossContamination() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            PermissionRiskScanner.testSnapshot = new PermissionRiskScanner.PermissionRiskSnapshot();
            SecurityScanQueueable.forcedScannerFailureReasonsByKeyForTest.put(
                SecurityScanQueueable.SCANNER_HEALTH_CHECK,
                SecurityScanQueueable.REASON_SOURCE_QUERY_FAILED
            );
            SecurityScanQueueable.forcedScannerFailureReasonsByKeyForTest.put(
                SecurityScanQueueable.SCANNER_CERTIFICATES,
                SecurityScanQueueable.REASON_SOURCE_VISIBILITY_LIMITED
            );
            Security_Scan__c scan = createQueuedScan(
                'SEC-QUEUE-CLASSIFIED-SEGMENTS'
            );

            try {
                Test.startTest();
                QueueableRunResult result = drainQueueablePlan(
                    scan.Id,
                    new List<String>{
                        SecurityScanQueueable.SCANNER_HEALTH_CHECK,
                        SecurityScanQueueable.SCANNER_CERTIFICATES,
                        SecurityScanQueueable.SCANNER_PERMISSION_RISK
                    }
                );
                Test.stopTest();

                Security_Scan__c completedScan = [
                    SELECT ScanStatus__c, ErrorCount__c, Summary__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    'Completed With Warnings',
                    completedScan.ScanStatus__c
                );
                System.assertEquals(2, completedScan.ErrorCount__c);
                System.assert(
                    completedScan.Summary__c.contains(
                        'Failed scanners=Health Check, Certificate'
                    )
                );
                System.assertEquals(3, result.executedJobCount);
                System.assertEquals(2, result.enqueuedFailureReasons.size());
                System.assertEquals(0, result.enqueuedFailureReasons[0].size());
                System.assertEquals(
                    new Map<String, String>{
                        SecurityScanQueueable.SCANNER_HEALTH_CHECK => 'source_query_failed'
                    },
                    result.enqueuedFailureReasons[1]
                );

                Map<String, String> reasonsByFamily = statusReasonsByFamily(
                    scan.Id
                );
                System.assertEquals(
                    'source_query_failed',
                    reasonsByFamily.get('health_check')
                );
                System.assertEquals(
                    'source_visibility_limited',
                    reasonsByFamily.get('certificates')
                );
                System.assertEquals(
                    6,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c LIKE 'permission_risk.%'
                        WITH USER_MODE
                    ]
                );
                assertNoForcedFailureTextPersisted(scan.Id);
            } finally {
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void forcedDependencyAndFallbackReasonsPropagateToPersistence() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            SecurityScanQueueable.forcedScannerFailureReasonsByKeyForTest.put(
                SecurityScanQueueable.SCANNER_CONNECTED_APPS,
                SecurityScanQueueable.REASON_FAMILY_EXECUTION_FAILED
            );
            SecurityScanQueueable.forcedScannerFailureReasonsByKeyForTest.put(
                SecurityScanQueueable.SCANNER_OAUTH_TOKENS,
                SecurityScanQueueable.REASON_DEPENDENCY_UNAVAILABLE
            );
            Security_Scan__c scan = createQueuedScan(
                'SEC-QUEUE-CLASSIFIED-FALLBACKS'
            );

            try {
                Test.startTest();
                drainQueueablePlan(
                    scan.Id,
                    new List<String>{
                        SecurityScanQueueable.SCANNER_CONNECTED_APPS,
                        SecurityScanQueueable.SCANNER_OAUTH_TOKENS
                    }
                );
                Test.stopTest();

                Map<String, String> reasonsByFamily = statusReasonsByFamily(
                    scan.Id
                );
                System.assertEquals(
                    'family_execution_failed',
                    reasonsByFamily.get('connected_apps')
                );
                System.assertEquals(
                    'dependency_unavailable',
                    reasonsByFamily.get('oauth_tokens')
                );
                assertNoForcedFailureTextPersisted(scan.Id);
            } finally {
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void failedScanPersistsPreviouslyForcedFamilyReason() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            SecurityScanQueueable.forcedScannerFailureReasonsByKeyForTest.put(
                SecurityScanQueueable.SCANNER_CONNECTED_APPS,
                SecurityScanQueueable.REASON_SOURCE_QUERY_FAILED
            );
            Security_Scan__c scan = createQueuedScan(
                'SEC-QUEUE-CLASSIFIED-FAIL-SCAN'
            );
            Boolean thrown = false;

            try {
                Test.startTest();
                try {
                    runQueueablePlanDirect(
                        scan.Id,
                        new List<String>{
                            SecurityScanQueueable.SCANNER_CONNECTED_APPS,
                            'not_supported'
                        }
                    );
                } catch (SecurityScanQueueable.SecurityScanQueueableException ex) {
                    thrown = true;
                }
                Test.stopTest();

                Security_Scan__c failedScan = [
                    SELECT ScanStatus__c, ErrorCount__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(false, thrown);
                System.assertEquals('Failed', failedScan.ScanStatus__c);
                System.assertEquals(1, failedScan.ErrorCount__c);
                System.assertEquals(
                    'source_query_failed',
                    statusReasonsByFamily(scan.Id).get('connected_apps')
                );
                assertNoForcedFailureTextPersisted(scan.Id);
            } finally {
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void toolingPreflightResultIsReusedAndSetupStatusDetailIsSingleRow() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            SecurityToolingPreflightService.testPreflightResult = unavailablePreflightResult();
            SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount = 0;
            Security_Scan__c scan = createQueuedScan('SEC-QUEUE-PREFLIGHT');

            try {
                Test.startTest();
                QueueableRunResult result = drainQueueablePlan(
                    scan.Id,
                    new List<String>{
                        SecurityScanQueueable.SCANNER_HEALTH_CHECK,
                        SecurityScanQueueable.SCANNER_CERTIFICATES,
                        SecurityScanQueueable.SCANNER_NAMED_CREDENTIALS
                    }
                );
                Test.stopTest();

                System.assertEquals(4, result.executedJobCount);
                System.assertEquals(
                    1,
                    SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount,
                    'The Tooling preflight result should be reused across Tooling scanner jobs.'
                );

                List<Security_Scan_Detail__c> setupDetails = [
                    SELECT Status__c, Evidence__c, SourceRecordName__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND DetailType__c = 'Tooling API Setup Status'
                    WITH USER_MODE
                ];
                System.assertEquals(
                    1,
                    setupDetails.size(),
                    'Only one generic Tooling setup-status detail should be persisted per scan.'
                );
                System.assertEquals('Unavailable', setupDetails[0].Status__c);
                System.assertEquals(
                    'Security_Observatory_Self',
                    setupDetails[0].SourceRecordName__c
                );
                System.assert(
                    setupDetails[0]
                        .Evidence__c.contains(
                            'Classification=NamedCredentialMissing.'
                        )
                );
                assertNoUnavailableForbiddenWording(
                    setupDetails[0].Evidence__c
                );
                assertNoRawSensitiveValues(setupDetails[0].Evidence__c);

                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ],
                    'Unavailable Tooling setup must not create false zero metrics.'
                );
            } finally {
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void emptyScannerListCompletesWithoutScannerOutput() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            Security_Scan__c scan = createQueuedScan('SEC-QUEUE-EMPTY');
            scan.EffectiveEvidenceLevel__c = 'TopIssues';
            Database.update(scan, AccessLevel.SYSTEM_MODE);

            Test.startTest();
            new SecurityScanQueueable(scan.Id, new List<String>())
                .execute(null);
            Test.stopTest();

            Security_Scan__c completedScan = [
                SELECT
                    ScanStatus__c,
                    ErrorCount__c,
                    TotalFindings__c,
                    Summary__c
                FROM Security_Scan__c
                WHERE Id = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals('Completed', completedScan.ScanStatus__c);
            System.assertEquals(0, completedScan.ErrorCount__c);
            System.assertEquals(0, completedScan.TotalFindings__c);
            System.assertEquals(
                'Security scan completed. Scanners executed=.',
                completedScan.Summary__c
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
            System.assertEquals(
                'TopIssues',
                SecurityObservatoryExposurePolicy.getEffectiveExposureLevel(),
                'Queueable execution must bind writer policy to the persisted scan evidence level.'
            );
            SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                null
            );
        }
    }

    @IsTest
    static void emptyRequestExpandsToCompleteFullScanPlan() {
        List<String> plan = SecurityScanQueueable.buildScannerKeysForChecksRequested(
            new List<String>()
        );

        System.assertEquals(
            new List<String>{
                SecurityScanQueueable.SCANNER_CONNECTED_APPS,
                SecurityScanQueueable.SCANNER_OAUTH_TOKENS,
                SecurityScanQueueable.SCANNER_HEALTH_CHECK,
                SecurityScanQueueable.SCANNER_USER_SECURITY,
                SecurityScanQueueable.SCANNER_AUTH_SESSIONS,
                SecurityScanQueueable.SCANNER_LOGIN_HISTORY,
                SecurityScanQueueable.SCANNER_IDENTITY_POLICY_DRIFT,
                SecurityScanQueueable.SCANNER_DELEGATED_ADMIN,
                SecurityScanQueueable.SCANNER_LOGIN_ACCESS,
                SecurityScanQueueable.SCANNER_CERTIFICATES,
                SecurityScanQueueable.SCANNER_NAMED_CREDENTIALS,
                SecurityScanQueueable.SCANNER_SITE_EXPOSURE,
                SecurityScanQueueable.SCANNER_API_ACCESS,
                SecurityScanQueueable.SCANNER_EXTERNAL_ENDPOINTS,
                SecurityScanQueueable.SCANNER_SETUP_AUDIT,
                SecurityScanQueueable.SCANNER_DATA_EXFILTRATION,
                SecurityScanQueueable.SCANNER_PERMISSION_RISK,
                SecurityScanQueueable.SCANNER_PACKAGE_LICENCES,
                SecurityScanQueueable.SCANNER_PERMISSION_SET_LICENCES,
                SecurityScanQueueable.SCANNER_SALESFORCE_USER_LICENCES
            },
            plan
        );
    }

    @IsTest
    static void unknownSelectionFallsBackToFullPlan() {
        List<String> plan = SecurityScanQueueable.buildScannerKeysForChecksRequested(
            new List<String>{ ' ', 'Not a scanner category' }
        );

        System.assertEquals(
            SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS.size(),
            plan.size()
        );
        System.assertEquals(
            SecurityScanQueueable.SCANNER_CONNECTED_APPS,
            plan[0]
        );
        System.assertEquals(
            SecurityScanQueueable.SCANNER_SALESFORCE_USER_LICENCES,
            plan[plan.size() - 1]
        );
    }

    @IsTest
    static void defaultManualChecksExpandToFullPlanIncludingPermissionRisk() {
        List<String> plan = SecurityScanQueueable.buildScannerKeysForChecksRequested(
            new List<String>{
                'Connected Apps',
                'OAuth',
                'Users',
                'API Access',
                'Sessions',
                'Logins',
                'Licences'
            }
        );

        System.assertEquals(SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS, plan);
        System.assert(
            plan.contains(SecurityScanQueueable.SCANNER_PERMISSION_RISK)
        );
    }

    @IsTest
    static void targetedChecksMapConnectedAppsOauthUsersAndIdentityInOrder() {
        List<String> plan = SecurityScanQueueable.buildScannerKeysForChecksRequested(
            new List<String>{ ' identity ', 'connected apps', 'users', 'oauth' }
        );

        System.assertEquals(
            new List<String>{
                SecurityScanQueueable.SCANNER_CONNECTED_APPS,
                SecurityScanQueueable.SCANNER_OAUTH_TOKENS,
                SecurityScanQueueable.SCANNER_USER_SECURITY,
                SecurityScanQueueable.SCANNER_IDENTITY_POLICY_DRIFT,
                SecurityScanQueueable.SCANNER_DELEGATED_ADMIN,
                SecurityScanQueueable.SCANNER_LOGIN_ACCESS
            },
            plan
        );
        System.assertEquals(
            false,
            plan.contains(SecurityScanQueueable.SCANNER_PERMISSION_RISK)
        );
    }

    @IsTest
    static void targetedChecksPreserveFullScanOrderForDeferredBranches() {
        List<String> plan = SecurityScanQueueable.buildScannerKeysForChecksRequested(
            new List<String>{
                ' sessions ',
                'logins',
                'API Access',
                'Health Check',
                'Certificate',
                'Named Credential',
                'Site Exposure',
                'External Endpoint',
                'Setup Audit',
                'Data Exfiltration',
                'licenses'
            }
        );

        System.assertEquals(
            new List<String>{
                SecurityScanQueueable.SCANNER_HEALTH_CHECK,
                SecurityScanQueueable.SCANNER_AUTH_SESSIONS,
                SecurityScanQueueable.SCANNER_LOGIN_HISTORY,
                SecurityScanQueueable.SCANNER_CERTIFICATES,
                SecurityScanQueueable.SCANNER_NAMED_CREDENTIALS,
                SecurityScanQueueable.SCANNER_SITE_EXPOSURE,
                SecurityScanQueueable.SCANNER_API_ACCESS,
                SecurityScanQueueable.SCANNER_EXTERNAL_ENDPOINTS,
                SecurityScanQueueable.SCANNER_SETUP_AUDIT,
                SecurityScanQueueable.SCANNER_DATA_EXFILTRATION,
                SecurityScanQueueable.SCANNER_PACKAGE_LICENCES,
                SecurityScanQueueable.SCANNER_PERMISSION_SET_LICENCES,
                SecurityScanQueueable.SCANNER_SALESFORCE_USER_LICENCES
            },
            plan
        );
    }

    @IsTest
    static void permissionRiskPlanCompletesAndUsesPermissionRiskLabel() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            PermissionRiskScanner.testSnapshot = new PermissionRiskScanner.PermissionRiskSnapshot();
            Security_Scan__c scan = createQueuedScan(
                'SEC-QUEUE-PERMISSION-RISK'
            );

            try {
                Test.startTest();
                runQueueablePlanDirect(
                    scan.Id,
                    new List<String>{
                        SecurityScanQueueable.SCANNER_PERMISSION_RISK
                    }
                );
                Test.stopTest();

                Security_Scan__c completedScan = [
                    SELECT ScanStatus__c, TotalFindings__c, Summary__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals('Completed', completedScan.ScanStatus__c);
                System.assertEquals(0, completedScan.TotalFindings__c);
                System.assert(
                    completedScan.Summary__c.contains('Permission Risk')
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Finding__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ]
                );
                System.assertEquals(
                    6,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c LIKE 'permission_risk.%'
                        WITH USER_MODE
                    ]
                );
            } finally {
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void catchableOrchestrationFailureCommitsAfterQueueableBoundary() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            Security_Scan__c scan = createQueuedScan(
                'SEC-QUEUE-DURABLE-ORCHESTRATION-FAILURE'
            );
            SecurityScanQueueable queueable = new SecurityScanQueueable(
                scan.Id,
                new List<String>{
                    'not_supported',
                    SecurityScanQueueable.SCANNER_CONNECTED_APPS
                }
            );
            queueable.failedScannerKeys = new List<String>{
                SecurityScanQueueable.SCANNER_CONNECTED_APPS
            };
            queueable.failedFamilyReasons = new Map<String, String>{
                SecurityScanQueueable.SCANNER_CONNECTED_APPS => SecurityScanQueueable.REASON_SOURCE_QUERY_FAILED
            };

            Test.startTest();
            Id jobId = System.enqueueJob(queueable);
            Test.stopTest();

            Security_Scan__c failedScan = [
                SELECT
                    ScanStatus__c,
                    CompletedAt__c,
                    ErrorCount__c,
                    Summary__c
                FROM Security_Scan__c
                WHERE Id = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];
            AsyncApexJob queueableJob = [
                SELECT Status
                FROM AsyncApexJob
                WHERE Id = :jobId
                LIMIT 1
            ];

            System.assertEquals('Failed', failedScan.ScanStatus__c);
            System.assertNotEquals(null, failedScan.CompletedAt__c);
            System.assert(failedScan.ErrorCount__c >= 1);
            System.assert(failedScan.Summary__c.length() <= 255);
            System.assertEquals(
                'Security scan failed during orchestration. Review observatory logs for sanitised details.',
                failedScan.Summary__c
            );
            System.assertEquals(
                'source_query_failed',
                statusReasonsByFamily(scan.Id).get('connected_apps')
            );
            System.assertEquals('Completed', queueableJob.Status);
        }
    }

    @IsTest
    static void failureMarkerCommitsWhenFailurePersistenceFails() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            Security_Scan__c scan = createQueuedScan(
                'SEC-QUEUE-UNSUPPORTED-RECOVERY'
            );
            SecurityScanQueueable.forceFailScanFailureForTest = true;

            Test.startTest();
            runQueueablePlanDirect(
                scan.Id,
                new List<String>{ 'not_supported' }
            );
            Test.stopTest();

            Security_Scan__c recoveredScan = [
                SELECT ScanStatus__c, ErrorCount__c, Summary__c
                FROM Security_Scan__c
                WHERE Id = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals('Failed', recoveredScan.ScanStatus__c);
            System.assertEquals(1, recoveredScan.ErrorCount__c);
            System.assertEquals(
                'Security scan failed during orchestration. Review observatory logs for sanitised details.',
                recoveredScan.Summary__c
            );
        }
    }

    @IsTest
    static void routedDeferredScannersCompleteWithSafeZeroState() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            applySafeZeroStateScannerFixtures();
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            Security_Scan__c scan = createQueuedScan('SEC-QUEUE-ROUTES');

            try {
                Test.startTest();
                runQueueablePlanDirect(
                    scan.Id,
                    new List<String>{
                        SecurityScanQueueable.SCANNER_AUTH_SESSIONS,
                        SecurityScanQueueable.SCANNER_LOGIN_HISTORY,
                        SecurityScanQueueable.SCANNER_HEALTH_CHECK,
                        SecurityScanQueueable.SCANNER_CERTIFICATES,
                        SecurityScanQueueable.SCANNER_NAMED_CREDENTIALS,
                        SecurityScanQueueable.SCANNER_SITE_EXPOSURE,
                        SecurityScanQueueable.SCANNER_API_ACCESS,
                        SecurityScanQueueable.SCANNER_EXTERNAL_ENDPOINTS,
                        SecurityScanQueueable.SCANNER_SETUP_AUDIT,
                        SecurityScanQueueable.SCANNER_DATA_EXFILTRATION,
                        SecurityScanQueueable.SCANNER_PERMISSION_RISK
                    }
                );
                Test.stopTest();

                Security_Scan__c completedScan = [
                    SELECT
                        ScanStatus__c,
                        ErrorCount__c,
                        TotalFindings__c,
                        Summary__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals('Completed', completedScan.ScanStatus__c);
                System.assertEquals(0, completedScan.ErrorCount__c);
                System.assertEquals(0, completedScan.TotalFindings__c);
                System.assert(
                    completedScan.Summary__c.contains('Auth Session')
                );
                System.assert(
                    completedScan.Summary__c.contains('Login History')
                );
                System.assert(
                    completedScan.Summary__c.contains('Health Check')
                );
                System.assert(
                    completedScan.Summary__c.contains('Data Exfiltration')
                );

                Map<String, Decimal> metricsByKey = readMetrics(scan.Id);
                System.assertEquals(
                    0,
                    metricsByKey.get('sessions.active_count')
                );
                System.assertEquals(
                    0,
                    metricsByKey.get('logins.total_attempt_count')
                );
                System.assertEquals(100, metricsByKey.get('healthcheck.score'));
                System.assertEquals(
                    0,
                    metricsByKey.get('certificate.total_count')
                );
                System.assertEquals(
                    0,
                    metricsByKey.get('namedcredential.total_count')
                );
                System.assertEquals(0, metricsByKey.get('site.total_count'));
                System.assertEquals(
                    0,
                    metricsByKey.get('api_access.users_with_api_enabled_count')
                );
                System.assertEquals(
                    0,
                    metricsByKey.get(
                        'external_endpoints.named_credentials_count'
                    )
                );
                System.assertEquals(
                    0,
                    metricsByKey.get('setup_audit.changes_7_days_count')
                );
                System.assertEquals(
                    0,
                    metricsByKey.get(
                        'data_exfiltration.users_with_view_all_data_count'
                    )
                );
                System.assertEquals(
                    0,
                    metricsByKey.get(
                        'permission_risk.high_risk_permission_set_count'
                    )
                );
            } finally {
                restoreProvider(originalProvider);
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void setupAuditCapacityReasonFlowsThroughQueueableAsObserved() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'queuead'
        );
        System.runAs(observatoryTestUser) {
            resetScannerFixtures();
            Security_Scan__c scan = createQueuedScan(
                'REQ085-SETUP-AUDIT-QUEUE-CAP'
            );
            SetupAuditTrailScanner.AuditCollectionResult source = new SetupAuditTrailScanner.AuditCollectionResult();
            source.records = new List<SetupAuditTrailScanner.AuditRecord>();
            for (Integer index = 0; index < 1001; index++) {
                SetupAuditTrailScanner.AuditRecord record = new SetupAuditTrailScanner.AuditRecord();
                record.auditId = 'QUEUE-OVERFLOW-' + String.valueOf(index);
                record.createdDate = System.now().addDays(-1);
                record.action = 'Updated Setting';
                record.displayText = 'General display option changed';
                record.section = 'General';
                source.records.add(record);
            }
            SetupAuditTrailScanner.testCollectionResult = source;

            Test.startTest();
            QueueableRunResult result = drainQueueablePlan(
                scan.Id,
                new List<String>{ 'setup_audit' }
            );
            Test.stopTest();

            System.assertEquals(1, result.executedJobCount);
            System.assertEquals(
                0,
                [
                    SELECT ErrorCount__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ]
                .ErrorCount__c,
                'A bounded source is successful scanner execution, not an execution failure.'
            );
            Security_Scan_Detail__c statusRow = [
                SELECT Status__c, ApiType__c, Count__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'scanner_family.setup_audit.status'
                    AND DetailType__c = 'Scanner Family Evidence Status'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                statusRow.Status__c
            );
            System.assertEquals('capacity_truncated', statusRow.ApiType__c);
            System.assert(statusRow.Count__c > 0);
            System.assertEquals(
                'capacity_truncated',
                statusReasonsByFamily(scan.Id).get('setup_audit')
            );

            SetupAuditTrailScanner.testCollectionResult = null;
            SetupAuditTrailScanner.testAuditRecords = null;
        }
    }

    private class QueueableRunResult {
        Integer executedJobCount = 0;
        List<Integer> enqueuedStartIndexes = new List<Integer>();
        List<Boolean> enqueuedRetentionContextResolved = new List<Boolean>();
        List<String> enqueuedRetentionClassifications = new List<String>();
        List<String> enqueuedRetentionEvidenceDetails = new List<String>();
        List<Integer> enqueuedRetentionConfiguredMaximums = new List<Integer>();
        List<Map<String, String>> enqueuedFailureReasons = new List<Map<String, String>>();
    }

    private static QueueableRunResult drainQueueablePlan(
        Id scanId,
        List<String> scannerKeys
    ) {
        QueueableRunResult result = new QueueableRunResult();
        SecurityScanQueueable queueable = new SecurityScanQueueable(
            scanId,
            scannerKeys
        );
        Integer safetyCounter = 0;

        while (queueable != null) {
            System.assert(
                safetyCounter < 20,
                'Expected queueable chain to complete within the safety bound.'
            );
            SecurityScanQueueable.lastEnqueuedJobForTest = null;
            queueable.execute(null);
            result.executedJobCount++;
            if (SecurityScanQueueable.lastEnqueuedJobForTest != null) {
                result.enqueuedStartIndexes.add(
                    SecurityScanQueueable.lastEnqueuedJobForTest.scannerIndex
                );
                result.enqueuedRetentionContextResolved.add(
                    SecurityScanQueueable.lastEnqueuedJobForTest.retentionPolicyContextResolved
                );
                result.enqueuedRetentionClassifications.add(
                    SecurityScanQueueable.lastEnqueuedJobForTest.retentionOrgClassification
                );
                result.enqueuedRetentionEvidenceDetails.add(
                    SecurityScanQueueable.lastEnqueuedJobForTest.retentionEvidenceDetailLevel
                );
                result.enqueuedRetentionConfiguredMaximums.add(
                    SecurityScanQueueable.lastEnqueuedJobForTest.retentionConfiguredMaximum
                );
                result.enqueuedFailureReasons.add(
                    new Map<String, String>(
                        SecurityScanQueueable.lastEnqueuedJobForTest.failedFamilyReasons
                    )
                );
            }
            queueable = SecurityScanQueueable.lastEnqueuedJobForTest;
            safetyCounter++;
        }

        return result;
    }

    private static void runQueueablePlanDirect(
        Id scanId,
        List<String> scannerKeys
    ) {
        drainQueueablePlan(scanId, scannerKeys);
    }

    private static Security_Scan__c createQueuedScan(String correlationId) {
        Security_Source_Org__c localSourceOrg = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();

        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Queued';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now();
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.Source_Org__c = localSourceOrg.Id;
        scan.SourceOrgId__c = localSourceOrg.Org_Id__c;
        scan.SourceOrgName__c = String.isBlank(localSourceOrg.Org_Alias__c)
            ? localSourceOrg.Name
            : localSourceOrg.Org_Alias__c;
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        Database.insert(scan, AccessLevel.SYSTEM_MODE);
        return scan;
    }

    private static Security_Scan__c createCompletedScan(
        String correlationId,
        Security_Source_Org__c localSourceOrg,
        Datetime completedAt
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = completedAt.dateGmt();
        scan.ScanStatus__c = 'Completed';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = completedAt.addMinutes(-5);
        scan.CompletedAt__c = completedAt;
        scan.DurationMilliseconds__c = 1000;
        scan.TotalFindings__c = 0;
        scan.ErrorCount__c = 0;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.Source_Org__c = localSourceOrg.Id;
        scan.SourceOrgId__c = localSourceOrg.Org_Id__c;
        scan.SourceOrgName__c = String.isBlank(localSourceOrg.Org_Alias__c)
            ? localSourceOrg.Name
            : localSourceOrg.Org_Alias__c;
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Runtime retention queueable test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        Database.insert(scan, AccessLevel.SYSTEM_MODE);
        return scan;
    }

    private static Security_Scan__c createFailedScan(
        String correlationId,
        Security_Source_Org__c localSourceOrg,
        Datetime completedAt
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = completedAt.dateGmt();
        scan.ScanStatus__c = 'Failed';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = completedAt.addMinutes(-5);
        scan.CompletedAt__c = completedAt;
        scan.DurationMilliseconds__c = 1000;
        scan.TotalFindings__c = 0;
        scan.ErrorCount__c = 1;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.Source_Org__c = localSourceOrg.Id;
        scan.SourceOrgId__c = localSourceOrg.Org_Id__c;
        scan.SourceOrgName__c = String.isBlank(localSourceOrg.Org_Alias__c)
            ? localSourceOrg.Name
            : localSourceOrg.Org_Alias__c;
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Runtime failed retention queueable test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        Database.insert(scan, AccessLevel.SYSTEM_MODE);
        return scan;
    }

    private static Integer countScansByCorrelationIds(
        Set<String> correlationIds
    ) {
        return [
            SELECT COUNT()
            FROM Security_Scan__c
            WHERE CorrelationId__c IN :correlationIds
            WITH USER_MODE
        ];
    }

    private static Map<String, Decimal> readMetrics(Id scanId) {
        Map<String, Decimal> metricsByKey = new Map<String, Decimal>();

        for (Security_Metric__c metric : [
            SELECT MetricKey__c, NumberValue__c
            FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId
            WITH USER_MODE
        ]) {
            metricsByKey.put(metric.MetricKey__c, metric.NumberValue__c);
        }

        return metricsByKey;
    }

    private static Map<String, String> statusReasonsByFamily(Id scanId) {
        Map<String, String> reasonsByFamily = new Map<String, String>();
        for (Security_Scan_Detail__c detail : [
            SELECT MetricKey__c, ApiType__c
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scanId
                AND DetailType__c = 'Scanner Family Evidence Status'
            WITH USER_MODE
            ORDER BY MetricKey__c
        ]) {
            String familyKey = detail.MetricKey__c
                .replace('scanner_family.', '')
                .replace('.status', '');
            reasonsByFamily.put(familyKey, detail.ApiType__c);
        }
        return reasonsByFamily;
    }

    private static void assertNoForcedFailureTextPersisted(Id scanId) {
        List<Security_Scan_Detail__c> details = [
            SELECT
                DetailKey__c,
                MetricKey__c,
                ApiType__c,
                Evidence__c,
                Recommendation__c
            FROM Security_Scan_Detail__c
            WHERE SecurityScan__c = :scanId
            WITH USER_MODE
        ];
        Security_Scan__c scan = [
            SELECT Summary__c
            FROM Security_Scan__c
            WHERE Id = :scanId
            WITH USER_MODE
            LIMIT 1
        ];
        String persistedText = (JSON.serialize(details) +
            '|' +
            String.valueOf(scan.Summary__c))
            .toLowerCase();
        for (
            String forbidden : new List<String>{
                'forced classified scanner failure',
                'select id from user',
                'raw tooling text',
                'system.queryexception',
                'synthetic test value',
                'stack trace',
                'stack_trace'
            }
        ) {
            System.assertEquals(
                false,
                persistedText.contains(forbidden),
                'Forced exception text must not be persisted: ' + forbidden
            );
        }
    }

    private static void applySafeZeroStateScannerFixtures() {
        ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>();
        OAuthTokenScanner.testTokenRecords = new List<OAuthTokenScanner.TokenRecord>();
        OAuthTokenScanner.testSourceRecordLimitOverride = null;
        OAuthTokenScanner.testRemainingQueryRows = null;
        OAuthTokenScanner.testRemainingQueryRowsIndex = 0;
        UserSecurityScanner.testUserRecords = new List<UserSecurityScanner.UserRecord>();
        UserSecurityScanner.testSourceRecordLimitOverride = null;
        AuthSessionScanner.testSessionRecords = new List<AuthSessionScanner.SessionRecord>();
        LoginHistoryScanner.testLoginRecords = new List<LoginHistoryScanner.LoginRecord>();
        LoginHistoryScanner.testSourceRecordLimitOverride = null;
        IdentityPolicyDriftScanner.testPermissionGrantRecords = new List<IdentityPolicyDriftScanner.PermissionGrantRecord>();
        IdentityPolicyDriftScanner.testPolicySourceChecks = new List<IdentityPolicyDriftScanner.PolicySourceCheck>();
        DelegatedAdminScanner.testGroupRecords = new List<DelegatedAdminScanner.DelegatedGroupRecord>();
        DelegatedAdminScanner.testMemberRecords = new List<DelegatedAdminScanner.DelegatedMemberRecord>();
        DelegatedAdminScanner.testGrantRecords = new List<DelegatedAdminScanner.DelegatedGrantRecord>();
        LoginAccessScanner.testSourceChecks = new List<LoginAccessScanner.LoginAccessSourceCheck>();
        LoginAccessScanner.testGrantRecords = new List<LoginAccessScanner.LoginAccessGrantRecord>();
        HealthCheckScanner.testHealthCheckData = buildHealthCheckData(100);
        HealthCheckScanner.forceAsyncCollectionForTest = false;
        CertificateScanner.testCertificateData = new CertificateScanner.CertificateData();
        CertificateScanner.forceAsyncCollectionForTest = false;
        NamedCredentialScanner.testNamedCredentialData = new NamedCredentialScanner.NamedCredentialData();
        NamedCredentialScanner.forceAsyncCollectionForTest = false;
        SecurityToolingPreflightService.testPreflightResult = availablePreflightResult();
        SiteExposureScanner.testExposureData = new SiteExposureScanner.ExposureData();
        ApiAccessRiskScanner.testApiAccessRecords = new List<ApiAccessRiskScanner.ApiAccessRecord>();
        ExternalEndpointScanner.testEndpointRecords = new List<ExternalEndpointScanner.EndpointRecord>();
        SetupAuditTrailScanner.testAuditRecords = new List<SetupAuditTrailScanner.AuditRecord>();
        DataExfiltrationRiskScanner.testExposureRecords = new List<DataExfiltrationRiskScanner.ExposureRecord>();
        PermissionRiskScanner.testSnapshot = new PermissionRiskScanner.PermissionRiskSnapshot();
        PackageLicenceScanner.testPackageLicences = new List<PackageLicenceScanner.PackageLicenceRecord>();
        PermissionSetLicenceScanner.testLicenceRecords = new List<PermissionSetLicenceScanner.LicenceRecord>();
        SalesforceUserLicenceScanner.testLicenceRecords = new List<SalesforceUserLicenceScanner.LicenceRecord>();
    }

    private static HealthCheckScanner.HealthCheckData buildHealthCheckData(
        Integer score
    ) {
        HealthCheckScanner.HealthCheckData data = new HealthCheckScanner.HealthCheckData();
        data.score = Decimal.valueOf(score);
        data.risks = new List<HealthCheckScanner.RiskRecord>();
        return data;
    }

    private class StubExposureSettingsProvider extends SecurityObservatoryExposurePolicy.ExposureSettingsProvider {
        private SecurityObservatorySettingsService.EffectiveSettings settings;

        StubExposureSettingsProvider(
            SecurityObservatorySettingsService.EffectiveSettings settings
        ) {
            this.settings = settings;
        }

        protected override SecurityObservatorySettingsService.EffectiveSettings getEffectiveSettings() {
            return settings;
        }
    }

    private class StubRetentionContextProvider extends SecurityScanQueueable.RetentionContextProvider {
        String classification;
        String evidenceDetailLevel;
        Integer configuredRetentionMaximum;
        Boolean fail;
        Integer classificationCalls = 0;
        Integer settingsCalls = 0;

        StubRetentionContextProvider(
            String classification,
            String evidenceDetailLevel,
            Boolean fail
        ) {
            this(classification, evidenceDetailLevel, 3, fail);
        }

        StubRetentionContextProvider(
            String classification,
            String evidenceDetailLevel,
            Integer configuredRetentionMaximum,
            Boolean fail
        ) {
            this.classification = classification;
            this.evidenceDetailLevel = evidenceDetailLevel;
            this.configuredRetentionMaximum = configuredRetentionMaximum;
            this.fail = fail == true;
        }

        protected override String getOrgClassification() {
            classificationCalls++;
            if (fail) {
                throw new RetentionContextProviderException();
            }
            return classification;
        }

        protected override SecurityObservatorySettingsService.EffectiveSettings getEffectiveSettings() {
            settingsCalls++;
            if (fail) {
                throw new RetentionContextProviderException();
            }
            SecurityObservatorySettingsService.EffectiveSettings settings = new SecurityObservatorySettingsService.EffectiveSettings();
            settings.exposureLevel = evidenceDetailLevel;
            settings.retentionCompletedScans = configuredRetentionMaximum;
            return settings;
        }
    }

    private class StubRetentionCleanupProvider extends SecurityScanQueueable.RetentionCleanupProvider {
        private String outcomeState;
        private Boolean returnNull;
        private Boolean fail;

        StubRetentionCleanupProvider(
            String outcomeState,
            Boolean returnNull,
            Boolean fail
        ) {
            this.outcomeState = outcomeState;
            this.returnNull = returnNull == true;
            this.fail = fail == true;
        }

        protected override SecurityScanRetentionCleanupService.RuntimeRetentionOutcome enforceCompletedScanCap(
            Id completedScanId,
            String orgClassification,
            String evidenceDetailLevel,
            Integer configuredRetentionMaximum
        ) {
            if (fail) {
                throw new RetentionCleanupProviderException();
            }

            if (returnNull) {
                return null;
            }

            SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = new SecurityScanRetentionCleanupService.RuntimeRetentionOutcome();
            outcome.state = outcomeState;
            return outcome;
        }
    }

    private class RetentionContextProviderException extends Exception {
    }

    private class RetentionCleanupProviderException extends Exception {
    }

    private class ClassifierFallbackException extends Exception {
    }

    private class ClassifierCalloutExceptionMock implements HttpCalloutMock {
        public HttpResponse respond(HttpRequest request) {
            throw new System.CalloutException(
                'Forced deterministic callout transport failure.'
            );
        }
    }

    private static SecurityObservatoryExposurePolicy.ExposureSettingsProvider applyProvider(
        String exposureLevel
    ) {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = SecurityObservatoryExposurePolicy.settingsProvider;
        SecurityObservatorySettingsService.EffectiveSettings settings = new SecurityObservatorySettingsService.EffectiveSettings();
        settings.exposureLevel = exposureLevel;
        SecurityObservatoryExposurePolicy.settingsProvider = new StubExposureSettingsProvider(
            settings
        );
        return originalProvider;
    }

    private static void restoreProvider(
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider
    ) {
        SecurityObservatoryExposurePolicy.settingsProvider = originalProvider;
    }

    private static void assertUnavailableCleanupStateForProvider(
        SecurityScanQueueable.RetentionCleanupProvider provider,
        String correlationId
    ) {
        SecurityScanQueueable.retentionCleanupProvider = provider;
        Security_Scan__c scan = createQueuedScan(correlationId);
        new SecurityScanQueueable(scan.Id, new List<String>()).execute(null);

        Security_Scan__c completedScan = [
            SELECT ScanStatus__c, Summary__c, RetentionCleanupState__c
            FROM Security_Scan__c
            WHERE Id = :scan.Id
            WITH USER_MODE
            LIMIT 1
        ];
        System.assertEquals('Completed', completedScan.ScanStatus__c);
        System.assert(
            completedScan.Summary__c.contains('Security scan completed.')
        );
        System.assertEquals(
            'Unavailable',
            completedScan.RetentionCleanupState__c
        );
        System.assertEquals(
            false,
            JSON.serialize(completedScan)
                .contains('Raw internal cleanup state secret')
        );
    }

    private static void resetScannerFixtures() {
        SecurityScanQueueable.lastEnqueuedJobForTest = null;
        SecurityScanQueueable.forcedScannerFailureReasonsByKeyForTest = new Map<String, String>();
        SecurityScanQueueable.forceFailScanFailureForTest = false;
        SecurityScanQueueable.retentionContextProvider = new StubRetentionContextProvider(
            'Production',
            'TopIssues',
            false
        );
        SecurityScanQueueable.retentionCleanupProvider = null;
        SecurityScanQueueable.forceFinalRetentionStatePersistenceFailureForTest = false;
        SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = null;
        SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
        SecurityScanRetentionCleanupService.deleteOrderLog.clear();
        SecurityScanRetentionCleanupService.lastRuntimeCompletedRetentionOutcomeForTest = null;
        SecurityScanRetentionCleanupService.lastRuntimeFailedRetentionOutcomeForTest = null;
        SecurityScanRetentionCleanupService.lastRuntimeCompletedClassificationForTest = null;
        SecurityScanRetentionCleanupService.lastRuntimeCompletedEvidenceDetailForTest = null;
        SecurityScanRetentionCleanupService.lastRuntimeCompletedConfiguredMaximumForTest = null;
        ConnectedAppScanner.testAssetRecords = null;
        OAuthTokenScanner.testTokenRecords = null;
        OAuthTokenScanner.testRawTokenSourceRecords = null;
        OAuthTokenScanner.testRemainingQueryRows = null;
        OAuthTokenScanner.testRemainingQueryRowsIndex = 0;
        UserSecurityScanner.testUserRecords = null;
        UserSecurityScanner.testRemainingQueryRowsOverride = null;
        UserSecurityScanner.testUserLoginRecords = null;
        AuthSessionScanner.testSessionRecords = null;
        AuthSessionScanner.testRemainingQueryRowsOverride = null;
        LoginHistoryScanner.testLoginRecords = null;
        LoginHistoryScanner.testRemainingQueryRowsSequence = null;
        IdentityPolicyDriftScanner.testPermissionGrantRecords = null;
        IdentityPolicyDriftScanner.testPolicySourceChecks = null;
        IdentityPolicyDriftScanner.remainingQueryRowsOverride = null;
        IdentityPolicyDriftScanner.forceUnsupportedPolicySourcesForTest = new Set<String>();
        DelegatedAdminScanner.testGroupRecords = null;
        DelegatedAdminScanner.testMemberRecords = null;
        DelegatedAdminScanner.testGrantRecords = null;
        DelegatedAdminScanner.forceUnsupportedSourcesForTest = new Set<String>();
        LoginAccessScanner.testSourceChecks = null;
        LoginAccessScanner.testGrantRecords = null;
        LoginAccessScanner.forceUnsupportedSourcesForTest = new Set<String>();
        HealthCheckScanner.testHealthCheckData = null;
        HealthCheckScanner.forceAsyncCollectionForTest = false;
        CertificateScanner.testCertificateData = null;
        CertificateScanner.forceAsyncCollectionForTest = false;
        NamedCredentialScanner.testNamedCredentialData = null;
        NamedCredentialScanner.forceAsyncCollectionForTest = false;
        SecurityToolingPreflightService.testPreflightResult = null;
        SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount = 0;
        SiteExposureScanner.testExposureData = null;
        ApiAccessRiskScanner.testApiAccessRecords = null;
        ExternalEndpointScanner.testEndpointRecords = null;
        SetupAuditTrailScanner.testAuditRecords = null;
        DataExfiltrationRiskScanner.testExposureRecords = null;
        PermissionRiskScanner.testSnapshot = null;
        PackageLicenceScanner.testPackageLicences = null;
        PermissionSetLicenceScanner.testLicenceRecords = null;
        SalesforceUserLicenceScanner.testLicenceRecords = null;
    }

    private static SecurityToolingPreflightService.PreflightResult availablePreflightResult() {
        SecurityToolingPreflightService.PreflightResult preflightResult = new SecurityToolingPreflightService.PreflightResult();
        preflightResult.available = true;
        preflightResult.unavailable = false;
        preflightResult.setupMissing = false;
        preflightResult.unauthorised = false;
        preflightResult.classification = SecurityToolingPreflightService.CLASSIFICATION_AVAILABLE;
        preflightResult.errorCategory = 'Ready';
        preflightResult.safeMessage = 'Tooling API self-callout preflight is available through Security_Observatory_Self.';
        preflightResult.httpStatusCode = 200;
        preflightResult.namedCredentialDeveloperName = 'Security_Observatory_Self';
        return preflightResult;
    }

    private static SecurityToolingPreflightService.PreflightResult unavailablePreflightResult() {
        SecurityToolingPreflightService.PreflightResult preflightResult = new SecurityToolingPreflightService.PreflightResult();
        preflightResult.available = false;
        preflightResult.unavailable = true;
        preflightResult.setupMissing = true;
        preflightResult.unauthorised = false;
        preflightResult.classification = SecurityToolingPreflightService.CLASSIFICATION_NAMED_CREDENTIAL_MISSING;
        preflightResult.errorCategory = 'SetupMissing';
        preflightResult.safeMessage =
            'Security_Observatory_Self setup detail included tok' +
            'en=abc123 sess' +
            'ion_id=' +
            rawSessionIdentifierValue() +
            (' raw IP ' +
            SecurityIpTestInputs.IPV4 +
            ' sec') +
            'ret=raw-secret private_' +
            'key=raw-private-key.';
        preflightResult.namedCredentialDeveloperName = 'Security_Observatory_Self';
        return preflightResult;
    }

    private static void assertNoRawSensitiveValues(String value) {
        String safeValue = String.valueOf(value);
        System.assertEquals(false, safeValue.contains('abc123'));
        System.assertEquals(
            false,
            safeValue.contains(rawSessionIdentifierPrefix())
        );
        System.assertEquals(
            false,
            safeValue.contains(SecurityIpTestInputs.IPV4)
        );
        System.assertEquals(false, safeValue.contains('raw-secret'));
        System.assertEquals(false, safeValue.contains('raw-private-key'));
    }

    private static void assertNoUnavailableForbiddenWording(String value) {
        String safeValue = String.valueOf(value).toLowerCase();
        for (
            String forbidden : new List<String>{
                'clean',
                'pass',
                'secure',
                'compliant',
                'healthy'
            }
        ) {
            System.assertEquals(false, safeValue.contains(forbidden));
        }
    }

    private static String rawSessionIdentifierPrefix() {
        return '00D' + '000000000001!AQ0AQ';
    }

    private static String rawSessionIdentifierValue() {
        return rawSessionIdentifierPrefix() + 'example';
    }

    private static Integer findFirstCalloutIndex(List<String> scannerKeys) {
        for (Integer index = 0; index < scannerKeys.size(); index++) {
            if (
                SecurityScanQueueable.CALL_OUT_SCANNER_KEYS.contains(
                    scannerKeys[index]
                )
            ) {
                return index;
            }
        }

        return -1;
    }

    private static Integer findScannerIndex(
        List<String> scannerKeys,
        String scannerKey
    ) {
        for (Integer index = 0; index < scannerKeys.size(); index++) {
            if (scannerKeys[index] == scannerKey) {
                return index;
            }
        }

        return -1;
    }
}
