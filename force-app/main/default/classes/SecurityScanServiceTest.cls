@IsTest
private class SecurityScanServiceTest {
    @IsTest
    static void canRunScanReturnsFalseWithoutOperatorPermission() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'scanvw'
        );

        System.runAs(viewerUser) {
            System.assertEquals(false, SecurityScanService.canRunScan());
        }
    }

    @IsTest
    static void startManualScanRejectsUserWithoutRunScanPermission() {
        resetOrchestrationTestData();
        SecurityScanService.SetupReadinessProvider originalReadinessProvider = SecurityScanService.setupReadinessProvider;
        RecordingSetupReadinessProvider readinessProvider = new RecordingSetupReadinessProvider(
            false
        );
        SecurityScanService.setupReadinessProvider = readinessProvider;
        SecurityScanService.ScanStartGateway originalScanStartGateway = SecurityScanService.scanStartGateway;
        RecordingScanStartGateway scanStartGateway = new RecordingScanStartGateway();
        SecurityScanService.scanStartGateway = scanStartGateway;
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'scanblk'
        );
        Integer initialScanCount = [SELECT COUNT() FROM Security_Scan__c];
        Boolean caughtExpectedException = false;
        Integer denialDmlStatementCount;

        try {
            System.runAs(viewerUser) {
                System.assertEquals(
                    false,
                    SecurityScanService.canRunScan(),
                    'The Viewer fixture must not receive the scan custom permission.'
                );
                Test.startTest();
                try {
                    SecurityScanService.startManualScan(
                        new List<String>{ 'Connected Apps' }
                    );
                } catch (AuraHandledException expectedException) {
                    caughtExpectedException = true;
                }
                denialDmlStatementCount = Limits.getDmlStatements();
                Test.stopTest();
            }
        } finally {
            SecurityScanService.setupReadinessProvider = originalReadinessProvider;
            SecurityScanService.scanStartGateway = originalScanStartGateway;
        }

        System.assertEquals(
            true,
            caughtExpectedException,
            'Manual scan denial must use the handled security exception path.'
        );
        System.assertEquals(
            0,
            readinessProvider.invocationCount,
            'Manual permission denial must run before setup readiness inspection.'
        );
        System.assertEquals(
            0,
            scanStartGateway.callOrder.size(),
            'Manual permission denial must run before scan planning, storage checks, recovery, persistence, or enqueue activity.'
        );
        System.assertEquals(
            0,
            denialDmlStatementCount,
            'Manual permission denial must not write scan or evidence data.'
        );
        System.assertEquals(
            initialScanCount,
            [SELECT COUNT() FROM Security_Scan__c]
        );
    }

    @IsTest
    static void neverReadyGateBlocksEveryStartTypeBeforeGatewayOrDml() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanfrg'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            RecordingScanStartGateway recordingGateway = new RecordingScanStartGateway();
            SecurityScanService.SetupReadinessProvider originalReadinessProvider = SecurityScanService.setupReadinessProvider;
            RecordingSetupReadinessProvider readinessProvider = new RecordingSetupReadinessProvider(
                false
            );
            Integer initialScanCount = [SELECT COUNT() FROM Security_Scan__c];
            Integer initialEvidenceCount = countRetainedScanEvidenceRows();
            Integer blockedCount = 0;
            Integer dmlStatementsBefore = 0;
            Integer dmlStatementsAfter = 0;

            try {
                SecurityScanService.scanStartGateway = recordingGateway;
                SecurityScanService.canRunScanOverride = true;
                SecurityScanService.setupReadinessProvider = readinessProvider;

                Test.startTest();
                dmlStatementsBefore = Limits.getDmlStatements();
                for (
                    String scanType : new List<String>{
                        'Manual',
                        'Scheduled',
                        'API'
                    }
                ) {
                    try {
                        if (scanType == 'Manual') {
                            SecurityScanService.startManualScan(
                                new List<String>{ 'Connected Apps' }
                            );
                        } else {
                            SecurityScanService.startScan(
                                scanType,
                                new List<String>{ 'Connected Apps' }
                            );
                        }
                    } catch (AuraHandledException expectedException) {
                        blockedCount++;
                        System.assertEquals(
                            SecurityScanService.FIRST_RUN_SETUP_REQUIRED_MESSAGE,
                            expectedException.getMessage()
                        );
                    }
                }
                dmlStatementsAfter = Limits.getDmlStatements();
                Test.stopTest();
            } finally {
                SecurityScanService.setupReadinessProvider = originalReadinessProvider;
                SecurityScanService.canRunScanOverride = null;
                SecurityScanService.scanStartGateway = new SecurityScanService.ScanStartGateway();
            }

            System.assertEquals(3, blockedCount);
            System.assertEquals(
                3,
                readinessProvider.invocationCount,
                'Manual, Scheduled and API starts must all use the injected production readiness boundary.'
            );
            System.assertEquals(
                dmlStatementsBefore,
                dmlStatementsAfter,
                'A blocked first-run attempt must perform no DML.'
            );
            System.assertEquals(
                0,
                recordingGateway.callOrder.size(),
                'Planning, storage, recovery, locking, cleanup, insert and enqueue gateways must remain untouched.'
            );
            System.assertEquals(
                initialScanCount,
                [SELECT COUNT() FROM Security_Scan__c]
            );
            System.assertEquals(
                initialEvidenceCount,
                countRetainedScanEvidenceRows(),
                'A blocked first-run attempt must retain no scan evidence.'
            );
        }
    }

    @IsTest
    static void markerForAnotherSourceOrgDoesNotOpenTheLocalGate() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanorg'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            SecurityScanService.SetupReadinessProvider originalReadinessProvider = SecurityScanService.setupReadinessProvider;
            Boolean originalEverReadyOverride = SecurityToolingPreflightService.hasEverReachedReadyOverride;
            RecordingScanStartGateway recordingGateway = new RecordingScanStartGateway();
            String localOrgId = UserInfo.getOrganizationId();
            String otherOrgId =
                localOrgId.substring(0, localOrgId.length() - 1) +
                (localOrgId.endsWith('Z') ? 'Y' : 'Z');

            try {
                Database.insert(
                    new Security_Source_Org__c(
                        Name = 'Other source org',
                        Org_Id__c = otherOrgId,
                        Org_Alias__c = 'other-source',
                        Org_Type__c = 'Sandbox',
                        Is_Local__c = false,
                        Is_Active__c = true,
                        Tooling_Connection_Verified_At__c = System.now()
                    ),
                    AccessLevel.USER_MODE
                );
                SecurityToolingPreflightService.hasEverReachedReadyOverride = null;
                SecurityScanService.setupReadinessProvider = new SecurityScanService.SetupReadinessProvider();
                SecurityScanService.scanStartGateway = recordingGateway;
                SecurityScanService.canRunScanOverride = true;

                Boolean blocked = false;
                Test.startTest();
                try {
                    SecurityScanService.startManualScan(
                        new List<String>{ 'Connected Apps' }
                    );
                } catch (AuraHandledException expectedException) {
                    blocked = true;
                    System.assertEquals(
                        SecurityScanService.FIRST_RUN_SETUP_REQUIRED_MESSAGE,
                        expectedException.getMessage()
                    );
                }
                Test.stopTest();

                System.assertEquals(true, blocked);
                System.assertEquals(0, recordingGateway.callOrder.size());
                System.assertEquals(0, [SELECT COUNT() FROM Security_Scan__c]);
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Source_Org__c
                        WHERE Org_Id__c = :UserInfo.getOrganizationId()
                    ],
                    'Only a marker attached to the executing local org may open the gate.'
                );
            } finally {
                SecurityScanService.setupReadinessProvider = originalReadinessProvider;
                SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReadyOverride;
                SecurityScanService.canRunScanOverride = null;
                SecurityScanService.scanStartGateway = new SecurityScanService.ScanStartGateway();
            }
        }
    }

    @IsTest
    static void startManualScanRejectsOverlapBeforeCreatingScan() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanop'
        );
        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            createQueuedScan('SEC-TEST-OVERLAP');
            Integer initialScanCount = [SELECT COUNT() FROM Security_Scan__c];
            Boolean caughtExpectedException = false;

            Test.startTest();
            try {
                SecurityScanService.startManualScan(
                    new List<String>{ 'Connected Apps' }
                );
            } catch (AuraHandledException expectedException) {
                caughtExpectedException = true;
            }
            Test.stopTest();

            System.assertEquals(true, caughtExpectedException);
            System.assertEquals(
                initialScanCount,
                [SELECT COUNT() FROM Security_Scan__c],
                'The overlap guard must not create a duplicate scan record.'
            );
        }
    }

    @IsTest
    static void manualStartUsesLockedPostRecoveryOrderingAndCurrentPlan() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanlck'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            SecurityScanService.SetupReadinessProvider originalReadinessProvider = SecurityScanService.setupReadinessProvider;
            RecordingScanStartGateway recordingGateway = new RecordingScanStartGateway();
            RecordingSetupReadinessProvider readinessProvider = new RecordingSetupReadinessProvider(
                true
            );

            try {
                SecurityScanService.scanStartGateway = recordingGateway;
                SecurityScanService.setupReadinessProvider = readinessProvider;

                Test.startTest();
                SecurityScanService.ScanStartResult result = SecurityScanService.startManualScan(
                    new List<String>{ 'Connected Apps' }
                );
                Test.stopTest();

                System.assertEquals(
                    new List<String>{
                        'plan',
                        'recovery',
                        'lock',
                        'overlap',
                        'context',
                        'cleanup',
                        'insert',
                        'enqueue'
                    },
                    recordingGateway.callOrder,
                    'Manual start must recover before locking and recompute overlap only after the lock.'
                );
                System.assertEquals(
                    1,
                    readinessProvider.invocationCount,
                    'A previously-ready start must pass through the same production readiness boundary exactly once.'
                );
                System.assertEquals(
                    new List<String>{ 'connected_apps' },
                    recordingGateway.scannerKeys,
                    'The existing scanner-key plan must remain unchanged.'
                );
                System.assertEquals(1, recordingGateway.lockCount);
                System.assertEquals(1, recordingGateway.contextCount);
                System.assertEquals(1, recordingGateway.cleanupCount);
                System.assertEquals(
                    'Sandbox',
                    recordingGateway.cleanupOrgClassification
                );
                System.assertEquals(
                    'Balanced',
                    recordingGateway.cleanupEvidenceDetailLevel
                );
                System.assertEquals(
                    10,
                    recordingGateway.cleanupConfiguredRetentionMaximum
                );
                System.assertEquals(1, recordingGateway.enqueueCount);
                System.assertEquals(1, recordingGateway.preflightCount);
                System.assertEquals(false, recordingGateway.preflightScheduled);
                System.assertEquals(
                    new List<String>{ 'connected_apps' },
                    recordingGateway.preflightScannerKeys,
                    'Preflight must receive the exact server-resolved scanner plan.'
                );
                System.assertEquals(
                    1,
                    recordingGateway.sbsRecheckCount,
                    'The stamped SBS reservation must be rechecked before scan insertion and queueing.'
                );
                System.assertEquals(
                    false,
                    recordingGateway.sbsRecheckScheduled
                );
                System.assertEquals(
                    'Balanced',
                    recordingGateway.sbsRecheckEvidenceDetailLevel
                );
                System.assertEquals(
                    new List<String>{ 'connected_apps' },
                    recordingGateway.sbsRecheckScannerKeys
                );
                System.assertEquals(
                    0,
                    recordingGateway.sbsRecheckReservation,
                    'No stamped SBS registry must reserve zero control-outcome rows.'
                );
                System.assertEquals(
                    100,
                    recordingGateway.sbsRecheckCurrentRetentionLimit
                );
                System.assertEquals(
                    100,
                    recordingGateway.enqueuedConnectedAppRetentionLimit
                );

                Security_Scan__c insertedScan = [
                    SELECT
                        Source_Org__c,
                        ScanStatus__c,
                        ScanType__c,
                        EffectiveEvidenceLevel__c,
                        CorrelationId__c
                    FROM Security_Scan__c
                    WHERE Id = :result.scanId
                    LIMIT 1
                ];
                Security_Source_Org__c localSourceOrg = [
                    SELECT Id, Org_Id__c
                    FROM Security_Source_Org__c
                    WHERE Org_Id__c = :UserInfo.getOrganizationId()
                    LIMIT 1
                ];

                System.assertEquals(
                    localSourceOrg.Id,
                    insertedScan.Source_Org__c
                );
                System.assertEquals('Queued', insertedScan.ScanStatus__c);
                System.assertEquals('Manual', insertedScan.ScanType__c);
                System.assertEquals(
                    'Balanced',
                    insertedScan.EffectiveEvidenceLevel__c,
                    'Manual start must persist the evidence level from the same settings snapshot used by cleanup.'
                );
                System.assertEquals(
                    result.correlationId,
                    insertedScan.CorrelationId__c
                );
                System.assertEquals('Queued', result.scanStatus);
                System.assertEquals('Manual', result.scanType);
                System.assertNotEquals(null, result.scanNumber);
            } finally {
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.setupReadinessProvider = originalReadinessProvider;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void storagePreflightBlocksBeforeRecoveryInsertAndEnqueue() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanblk'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            RecordingScanStartGateway recordingGateway = new RecordingScanStartGateway();
            recordingGateway.preflightState = SecurityScanStoragePreflightService.STATE_BLOCKED;
            recordingGateway.preflightMessage = 'Insufficient Salesforce data storage for the selected scan. No scan was queued. Free Salesforce data storage or select a lower evidence level before retrying.';
            recordingGateway.preflightRetentionLimit = 0;

            try {
                SecurityScanService.scanStartGateway = recordingGateway;
                Boolean thrown = false;

                Test.startTest();
                try {
                    SecurityScanService.startManualScan(
                        new List<String>{ 'Connected Apps' }
                    );
                } catch (SecurityScanService.SecurityScanServiceException ex) {
                    thrown = true;
                    System.assertEquals(
                        recordingGateway.preflightMessage,
                        ex.getMessage()
                    );
                }
                Test.stopTest();

                System.assertEquals(true, thrown);
                System.assertEquals(1, recordingGateway.preflightCount);
                System.assertEquals(0, recordingGateway.recoveryCount);
                System.assertEquals(0, recordingGateway.lockCount);
                System.assertEquals(0, recordingGateway.insertCount);
                System.assertEquals(0, recordingGateway.enqueueCount);
                System.assertEquals(0, [SELECT COUNT() FROM Security_Scan__c]);
            } finally {
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void apiStartUsesLockedPostRecoveryOrderingAndCurrentPlan() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanapi'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            Security_Source_Org__c expectedSourceOrg = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
            Security_Scan__c retainedScan = createQueuedScan(
                'SEC-TEST-API-RETAINED'
            );
            retainedScan.ScanStatus__c = 'Completed';
            retainedScan.CompletedAt__c = System.now();
            Database.update(retainedScan, AccessLevel.SYSTEM_MODE);

            Integer scanCountBeforeStart = [
                SELECT COUNT()
                FROM Security_Scan__c
            ];
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            Boolean originalCanRunScanOverride = SecurityScanService.canRunScanOverride;
            RecordingScanStartGateway recordingGateway = new RecordingScanStartGateway();
            recordingGateway.effectiveSettings = buildEffectiveSettings(
                'Sandbox',
                'TopIssues',
                10
            );
            recordingGateway.enqueueRealQueueable = true;

            try {
                SecurityScanService.scanStartGateway = recordingGateway;
                SecurityScanService.canRunScanOverride = false;
                System.assertEquals(
                    false,
                    SecurityScanService.canRunScan(),
                    'The API path fixture must prove that Manual-only permission enforcement is not applied.'
                );

                Test.startTest();
                try {
                    Integer calloutsBeforeStart = Limits.getCallouts();
                    SecurityScanService.ScanStartResult result = SecurityScanService.startScan(
                        'API',
                        new List<String>{ 'Connected Apps' }
                    );

                    System.assertEquals(
                        new List<String>{
                            'plan',
                            'recovery',
                            'lock',
                            'overlap',
                            'context',
                            'cleanup',
                            'insert',
                            'enqueue'
                        },
                        recordingGateway.callOrder,
                        'API start must recover before locking and recompute overlap only after the locked source query.'
                    );
                    System.assertEquals(1, recordingGateway.recoveryCount);
                    System.assertEquals(1, recordingGateway.lockCount);
                    System.assertEquals(1, recordingGateway.overlapCount);
                    System.assertEquals(1, recordingGateway.contextCount);
                    System.assertEquals(1, recordingGateway.cleanupCount);
                    System.assertEquals(
                        'TopIssues',
                        recordingGateway.cleanupEvidenceDetailLevel
                    );
                    System.assertEquals(1, recordingGateway.insertCount);
                    System.assertEquals(1, recordingGateway.enqueueCount);
                    System.assertEquals(
                        new List<String>{ 'connected_apps' },
                        recordingGateway.scannerKeys,
                        'The existing scanner-key plan must remain unchanged for API starts.'
                    );
                    System.assertEquals(
                        1,
                        Limits.getQueueableJobs(),
                        'Only the existing SecurityScanQueueable enqueue may be scheduled.'
                    );
                    System.assertEquals(
                        calloutsBeforeStart,
                        Limits.getCallouts(),
                        'API scan start must not activate storage preflight or any other callout.'
                    );

                    List<Security_Scan__c> insertedScans = [
                        SELECT
                            Id,
                            Name,
                            Source_Org__c,
                            SourceOrgId__c,
                            SourceOrgName__c,
                            ScanStatus__c,
                            ScanType__c,
                            EffectiveEvidenceLevel__c,
                            CorrelationId__c
                        FROM Security_Scan__c
                        WHERE Id = :result.scanId
                    ];
                    System.assertEquals(1, insertedScans.size());
                    Security_Scan__c insertedScan = insertedScans[0];
                    System.assertEquals(
                        scanCountBeforeStart + 1,
                        [SELECT COUNT() FROM Security_Scan__c],
                        'API start must insert exactly one new scan.'
                    );
                    System.assertNotEquals(
                        null,
                        recordingGateway.lockedSourceOrg,
                        'The recorder must capture the source row returned by the locked scan-start path.'
                    );
                    System.assertEquals(
                        expectedSourceOrg.Id,
                        recordingGateway.lockedSourceOrg.Id
                    );
                    System.assertEquals(
                        recordingGateway.lockedSourceOrg.Id,
                        insertedScan.Source_Org__c
                    );
                    System.assertEquals(
                        UserInfo.getOrganizationId(),
                        recordingGateway.lockedSourceOrg.Org_Id__c,
                        'The locked source context must be server-derived from the executing org.'
                    );
                    System.assertEquals(
                        recordingGateway.lockedSourceOrg.Org_Id__c,
                        insertedScan.SourceOrgId__c
                    );
                    System.assertEquals(
                        String.isBlank(
                                recordingGateway.lockedSourceOrg.Org_Alias__c
                            )
                            ? recordingGateway.lockedSourceOrg.Name
                            : recordingGateway.lockedSourceOrg.Org_Alias__c,
                        insertedScan.SourceOrgName__c
                    );
                    System.assertEquals('Queued', insertedScan.ScanStatus__c);
                    System.assertEquals('API', insertedScan.ScanType__c);
                    System.assertEquals(
                        'TopIssues',
                        insertedScan.EffectiveEvidenceLevel__c,
                        'API start must persist the same server-resolved value passed to cleanup.'
                    );
                    System.assertEquals(result.scanId, insertedScan.Id);
                    System.assertEquals(result.scanNumber, insertedScan.Name);
                    System.assertEquals(
                        result.correlationId,
                        insertedScan.CorrelationId__c
                    );
                    System.assertEquals('Queued', result.scanStatus);
                    System.assertEquals('API', result.scanType);
                    System.assertEquals(
                        1,
                        [
                            SELECT COUNT()
                            FROM Security_Scan__c
                            WHERE Id = :retainedScan.Id
                        ],
                        'Below-cap API cleanup must preserve retained evidence.'
                    );
                    System.assertEquals(
                        0,
                        [
                            SELECT COUNT()
                            FROM Security_Scan__c
                            WHERE ScanStatus__c IN ('Ready', 'ConsentRequired')
                        ],
                        'API start must not activate replacement-consent states.'
                    );
                    System.assertEquals(
                        1,
                        [
                            SELECT COUNT()
                            FROM Security_Source_Org__c
                            WHERE Org_Id__c = :UserInfo.getOrganizationId()
                        ],
                        'The locked start must reuse one authoritative local source row.'
                    );
                } finally {
                    Test.stopTest();
                }
                System.assertEquals(
                    1,
                    countSecurityScanQueueableJobs(),
                    'API start must enqueue exactly one SecurityScanQueueable job.'
                );
                System.assertEquals(
                    null,
                    SecurityScanQueueable.lastEnqueuedJobForTest,
                    'The one-scanner API plan must not introduce another queueable link.'
                );
            } finally {
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.canRunScanOverride = originalCanRunScanOverride;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void scheduledAdvisoryPrecheckStillUsesSameLockWithoutDoubleRecovery() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scansch'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            Security_Source_Org__c existingSourceOrg = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            RecordingScanStartGateway recordingGateway = new RecordingScanStartGateway();
            recordingGateway.effectiveSettings = buildEffectiveSettings(
                'Sandbox',
                'Everything',
                10
            );

            try {
                SecurityScanService.scanStartGateway = recordingGateway;
                System.assertEquals(
                    false,
                    SecurityScanService.hasBlockingInProgressScan()
                );

                SecurityScanService.ScanStartResult result = SecurityScanService.startScan(
                    'Scheduled',
                    new List<String>{ 'Connected Apps' }
                );

                System.assertEquals(1, recordingGateway.recoveryCount);
                System.assertEquals(1, recordingGateway.lockCount);
                System.assertEquals(2, recordingGateway.overlapCount);
                System.assertEquals(1, recordingGateway.contextCount);
                System.assertEquals(1, recordingGateway.cleanupCount);
                System.assertEquals(true, recordingGateway.preflightScheduled);
                System.assertEquals(
                    new List<String>{ 'connected_apps' },
                    recordingGateway.preflightScannerKeys,
                    'Scheduled preflight must receive the same exact server-resolved plan as manual start.'
                );
                System.assertEquals(
                    'Everything',
                    recordingGateway.cleanupEvidenceDetailLevel
                );
                System.assertEquals(1, recordingGateway.enqueueCount);
                System.assertEquals('Scheduled', result.scanType);
                Security_Scan__c insertedScheduledScan = [
                    SELECT Source_Org__c, EffectiveEvidenceLevel__c
                    FROM Security_Scan__c
                    WHERE Id = :result.scanId
                    LIMIT 1
                ];
                System.assertEquals(
                    existingSourceOrg.Id,
                    insertedScheduledScan.Source_Org__c,
                    'Scheduled starts must reuse the same authoritative locked source row.'
                );
                System.assertEquals(
                    'Everything',
                    insertedScheduledScan.EffectiveEvidenceLevel__c,
                    'Scheduled start must persist the same server-resolved value passed to cleanup.'
                );
            } finally {
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void invalidEffectiveEvidenceLevelsFailClosedBeforeInsertOrEnqueue() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanevl'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            Integer initialScanCount = [SELECT COUNT() FROM Security_Scan__c];
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;

            try {
                for (
                    String invalidEvidenceLevel : new List<String>{
                        null,
                        '',
                        'UnsupportedRuntimeValue'
                    }
                ) {
                    RecordingScanStartGateway invalidGateway = new RecordingScanStartGateway();
                    invalidGateway.effectiveSettings = buildEffectiveSettings(
                        'Sandbox',
                        invalidEvidenceLevel,
                        3
                    );
                    SecurityScanService.scanStartGateway = invalidGateway;
                    String failureMessage;

                    try {
                        SecurityScanService.startManualScan(
                            new List<String>{ 'Connected Apps' }
                        );
                    } catch (SecurityScanService.SecurityScanServiceException ex) {
                        failureMessage = ex.getMessage();
                    }

                    System.assertEquals(
                        'Scan start is unavailable because the effective evidence level could not be validated safely.',
                        failureMessage
                    );
                    System.assertEquals(
                        false,
                        failureMessage.contains('UnsupportedRuntimeValue'),
                        'The fixed failure must not reflect the rejected runtime value.'
                    );
                    System.assertEquals(1, invalidGateway.contextCount);
                    System.assertEquals(0, invalidGateway.cleanupCount);
                    System.assertEquals(0, invalidGateway.insertCount);
                    System.assertEquals(0, invalidGateway.enqueueCount);
                    System.assertEquals(
                        initialScanCount,
                        [SELECT COUNT() FROM Security_Scan__c]
                    );
                    System.assertEquals(0, Limits.getQueueableJobs());
                }
            } finally {
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void historicalBlankEvidenceLevelRemainsBlankWithoutInference() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanleg'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            Security_Source_Org__c localSourceOrg = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
            Security_Scan__c historicalScan = createCompletedScan(
                'SEC-HISTORICAL-BLANK-LEVEL',
                localSourceOrg,
                System.now().addDays(-2)
            );
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            RecordingScanStartGateway recordingGateway = new RecordingScanStartGateway();
            recordingGateway.effectiveSettings = buildEffectiveSettings(
                'Sandbox',
                'Balanced',
                2
            );

            try {
                System.assertEquals(
                    null,
                    [
                        SELECT EffectiveEvidenceLevel__c
                        FROM Security_Scan__c
                        WHERE Id = :historicalScan.Id
                    ]
                    .EffectiveEvidenceLevel__c
                );
                SecurityScanService.scanStartGateway = recordingGateway;

                SecurityScanService.ScanStartResult result = SecurityScanService.startManualScan(
                    new List<String>{ 'Connected Apps' }
                );

                System.assertEquals(
                    null,
                    [
                        SELECT EffectiveEvidenceLevel__c
                        FROM Security_Scan__c
                        WHERE Id = :historicalScan.Id
                    ]
                    .EffectiveEvidenceLevel__c,
                    'Historical blank levels must remain valid and must not be inferred from status, rows, summary, scan type, or current settings.'
                );
                System.assertEquals(
                    'Balanced',
                    [
                        SELECT EffectiveEvidenceLevel__c
                        FROM Security_Scan__c
                        WHERE Id = :result.scanId
                    ]
                    .EffectiveEvidenceLevel__c
                );
                System.assertEquals(1, recordingGateway.contextCount);
                System.assertEquals(1, recordingGateway.cleanupCount);
                System.assertEquals(1, recordingGateway.insertCount);
                System.assertEquals(1, recordingGateway.enqueueCount);
            } finally {
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void belowCapCleanupKeepsCompletedTreeAndStartsOnce() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanblw'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            Security_Source_Org__c localSourceOrg = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
            Security_Scan__c completedScan = createCompletedScan(
                'SEC-PRE-START-BELOW-CAP',
                localSourceOrg,
                System.now().addDays(-2)
            );
            Integer scanCountBeforeStart = [
                SELECT COUNT()
                FROM Security_Scan__c
            ];
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            RecordingScanStartGateway recordingGateway = new RecordingScanStartGateway();
            recordingGateway.effectiveSettings = buildEffectiveSettings(
                'Sandbox',
                'Balanced',
                2
            );

            try {
                SecurityScanService.scanStartGateway = recordingGateway;

                SecurityScanService.ScanStartResult result = SecurityScanService.startManualScan(
                    new List<String>{ 'Connected Apps' }
                );

                System.assertEquals(
                    scanCountBeforeStart + 1,
                    [SELECT COUNT() FROM Security_Scan__c]
                );
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Scan__c
                        WHERE Id = :completedScan.Id
                    ],
                    'Below-cap cleanup must not delete the retained completed tree.'
                );
                System.assertEquals(
                    new List<String>{
                        'plan',
                        'recovery',
                        'lock',
                        'overlap',
                        'context',
                        'cleanup',
                        'insert',
                        'enqueue'
                    },
                    recordingGateway.callOrder
                );
                System.assertEquals(1, recordingGateway.contextCount);
                System.assertEquals(1, recordingGateway.cleanupCount);
                System.assertEquals(1, recordingGateway.insertCount);
                System.assertEquals(1, recordingGateway.enqueueCount);
                System.assertEquals('Queued', result.scanStatus);
            } finally {
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void atCapCleanupDeletesOldestTreeBeforeStart() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scancap'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            Security_Source_Org__c localSourceOrg = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
            Security_Scan__c oldestCompletedScan = createCompletedScan(
                'SEC-PRE-START-AT-CAP',
                localSourceOrg,
                System.now().addDays(-2)
            );
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            RecordingScanStartGateway recordingGateway = new RecordingScanStartGateway();
            recordingGateway.effectiveSettings = buildEffectiveSettings(
                'Sandbox',
                'Balanced',
                1
            );

            try {
                SecurityScanService.scanStartGateway = recordingGateway;

                SecurityScanService.ScanStartResult result = SecurityScanService.startScan(
                    'Scheduled',
                    new List<String>{ 'Connected Apps' }
                );

                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan__c
                        WHERE Id = :oldestCompletedScan.Id
                    ],
                    'At-cap cleanup must delete the oldest completed tree before scan insertion.'
                );
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Scan__c
                        WHERE Id = :result.scanId AND ScanStatus__c = 'Queued'
                    ]
                );
                System.assertEquals(
                    new List<String>{
                        'plan',
                        'recovery',
                        'lock',
                        'overlap',
                        'context',
                        'cleanup',
                        'insert',
                        'enqueue'
                    },
                    recordingGateway.callOrder
                );
                System.assertEquals(1, recordingGateway.contextCount);
                System.assertEquals(1, recordingGateway.cleanupCount);
                System.assertEquals(1, recordingGateway.enqueueCount);
            } finally {
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void blockedAndUnavailableCleanupCreateNoScanOrAsyncWork() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanblk2'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            Security_Source_Org__c localSourceOrg = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
            Security_Scan__c completedScan = createCompletedScan(
                'SEC-PRE-START-BLOCKED',
                localSourceOrg,
                System.now().addDays(-2)
            );
            Integer scanCountBeforeStart = [
                SELECT COUNT()
                FROM Security_Scan__c
            ];
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            Integer originalDeleteLimit = SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride;
            RecordingScanStartGateway blockedGateway = new RecordingScanStartGateway();
            blockedGateway.effectiveSettings = buildEffectiveSettings(
                'Sandbox',
                'Balanced',
                1
            );
            String blockedMessage;

            try {
                SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = 0;
                SecurityScanService.scanStartGateway = blockedGateway;

                Test.startTest();
                try {
                    SecurityScanService.startManualScan(
                        new List<String>{ 'Connected Apps' }
                    );
                } catch (SecurityScanService.SecurityScanServiceException ex) {
                    blockedMessage = ex.getMessage();
                }
                System.assertEquals(0, Limits.getQueueableJobs());
                Test.stopTest();

                System.assertEquals(
                    'Scan start is blocked because completed evidence cleanup exceeds the bounded synchronous limit. Use the approved retention cleanup process before trying again.',
                    blockedMessage
                );
                assertSafeStartMessage(blockedMessage, completedScan.Id);
                System.assertEquals(
                    scanCountBeforeStart,
                    [SELECT COUNT() FROM Security_Scan__c]
                );
                System.assertEquals(1, blockedGateway.cleanupCount);
                System.assertEquals(0, blockedGateway.insertCount);
                System.assertEquals(0, blockedGateway.enqueueCount);

                SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = originalDeleteLimit;
                RecordingScanStartGateway unavailableGateway = new RecordingScanStartGateway();
                unavailableGateway.effectiveSettings = buildEffectiveSettings(
                    'Unknown',
                    'Everything',
                    1
                );
                SecurityScanService.scanStartGateway = unavailableGateway;
                String unavailableMessage;

                try {
                    SecurityScanService.startScan(
                        'API',
                        new List<String>{ 'Connected Apps' }
                    );
                } catch (SecurityScanService.SecurityScanServiceException ex) {
                    unavailableMessage = ex.getMessage();
                }

                System.assertEquals(
                    'Scan start is unavailable because the completed evidence retention context could not be validated safely.',
                    unavailableMessage
                );
                assertSafeStartMessage(unavailableMessage, completedScan.Id);
                System.assertEquals(
                    scanCountBeforeStart,
                    [SELECT COUNT() FROM Security_Scan__c]
                );
                System.assertEquals(1, unavailableGateway.contextCount);
                System.assertEquals(1, unavailableGateway.cleanupCount);
                System.assertEquals(0, unavailableGateway.insertCount);
                System.assertEquals(0, unavailableGateway.enqueueCount);
            } finally {
                SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = originalDeleteLimit;
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void cleanupFailureUsesFixedSanitisedFallback() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanfal'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            CleanupFailureScanStartGateway failureGateway = new CleanupFailureScanStartGateway();
            String failureMessage;

            try {
                SecurityScanService.scanStartGateway = failureGateway;

                try {
                    SecurityScanService.startManualScan(
                        new List<String>{ 'Connected Apps' }
                    );
                } catch (SecurityScanService.SecurityScanServiceException ex) {
                    failureMessage = ex.getMessage();
                }

                System.assertEquals(
                    'Scan start is unavailable because completed evidence cleanup could not be completed safely.',
                    failureMessage
                );
                assertSafeStartMessage(failureMessage, null);
                System.assertEquals(1, failureGateway.contextCount);
                System.assertEquals(1, failureGateway.cleanupCount);
                System.assertEquals(0, failureGateway.insertCount);
                System.assertEquals(0, failureGateway.enqueueCount);
                System.assertEquals(0, [SELECT COUNT() FROM Security_Scan__c]);
            } finally {
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void insertFailureAfterCleanupRollsBackCompleteEvidenceTree() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanirb'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            Security_Source_Org__c localSourceOrg = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
            RetentionTreeRows treeRows = createCompletedRetentionTree(
                'SEC-PRE-START-INSERT-ROLLBACK',
                localSourceOrg,
                'start.insert.rollback'
            );
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            InsertFailureScanStartGateway failureGateway = new InsertFailureScanStartGateway();
            failureGateway.effectiveSettings = buildEffectiveSettings(
                'Sandbox',
                'Balanced',
                1
            );
            failureGateway.expectedDeletedScanId = treeRows.scanId;
            String failureMessage;

            try {
                SecurityScanService.scanStartGateway = failureGateway;

                try {
                    SecurityScanService.startManualScan(
                        new List<String>{ 'Connected Apps' }
                    );
                } catch (SecurityScanService.SecurityScanServiceException ex) {
                    failureMessage = ex.getMessage();
                }

                System.assertEquals(
                    'Security scan could not be queued safely.',
                    failureMessage
                );
                assertSafeStartMessage(failureMessage, treeRows.scanId);
                System.assertEquals(
                    0,
                    failureGateway.expectedScanCountAtInsert,
                    'The completed tree must be deleted before scan insertion is attempted.'
                );
                System.assertEquals(1, failureGateway.cleanupCount);
                System.assertEquals(1, failureGateway.insertCount);
                System.assertEquals(0, failureGateway.enqueueCount);
                assertRetentionTreeRowsExist(treeRows);
                System.assertEquals(0, countSecurityScanQueueableJobs());
            } finally {
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void enqueueFailureAfterCleanupRollsBackCompleteEvidenceTree() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanerb'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            Security_Source_Org__c localSourceOrg = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
            RetentionTreeRows treeRows = createCompletedRetentionTree(
                'SEC-PRE-START-ENQUEUE-ROLLBACK',
                localSourceOrg,
                'start.enqueue.rollback'
            );
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            EnqueueFailureScanStartGateway failureGateway = new EnqueueFailureScanStartGateway();
            failureGateway.effectiveSettings = buildEffectiveSettings(
                'Sandbox',
                'Balanced',
                1
            );
            failureGateway.expectedDeletedScanId = treeRows.scanId;
            String failureMessage;

            try {
                SecurityScanService.scanStartGateway = failureGateway;

                try {
                    SecurityScanService.startManualScan(
                        new List<String>{ 'Connected Apps' }
                    );
                } catch (SecurityScanService.SecurityScanServiceException ex) {
                    failureMessage = ex.getMessage();
                }

                System.assertEquals(
                    'Security scan could not be queued safely.',
                    failureMessage
                );
                assertSafeStartMessage(failureMessage, treeRows.scanId);
                System.assertEquals(
                    0,
                    failureGateway.expectedScanCountAtEnqueue,
                    'The completed tree must remain deleted when enqueue is attempted.'
                );
                System.assertEquals(1, failureGateway.cleanupCount);
                System.assertEquals(1, failureGateway.insertCount);
                System.assertEquals(1, failureGateway.enqueueCount);
                assertRetentionTreeRowsExist(treeRows);
                System.assertEquals(
                    1,
                    [SELECT COUNT() FROM Security_Scan__c],
                    'The attempted replacement scan must roll back while the deleted completed tree is restored.'
                );
                System.assertEquals(0, countSecurityScanQueueableJobs());
            } finally {
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void simulatedPostLockCompetingScanPreventsInsertAndEnqueue() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanrce'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            SecurityScanRecoveryService.AsyncJobGateway originalRecoveryGateway = SecurityScanRecoveryService.asyncJobGateway;
            PostLockOverlapScanStartGateway overlapGateway = new PostLockOverlapScanStartGateway();
            String overlapMessage = null;

            try {
                SecurityScanRecoveryService.asyncJobGateway = new NoActiveRecoveryJobsGateway();
                SecurityScanService.scanStartGateway = overlapGateway;
                Security_Scan__c oldFailure = createLegacyRecoveryScan(
                    'Failed',
                    System.now().addMinutes(-60),
                    System.now().addMinutes(-60),
                    'SEC-POST-LOCK-OLD'
                );
                Security_Scan__c staleScan = createLegacyRecoveryScan(
                    'Running',
                    System.now().addMinutes(-30),
                    null,
                    'SEC-POST-LOCK-STALE'
                );

                try {
                    SecurityScanService.startManualScan(
                        new List<String>{ 'Connected Apps' }
                    );
                } catch (AuraHandledException ex) {
                    overlapMessage = ex.getMessage();
                }

                System.assertEquals(
                    SecurityScanService.SCAN_OVERLAP_MESSAGE,
                    overlapMessage
                );
                System.assertEquals(
                    'Queued',
                    overlapGateway.simulatedCompetingScan.ScanStatus__c
                );
                System.assertEquals(
                    new List<String>{ 'plan', 'recovery', 'lock', 'overlap' },
                    overlapGateway.callOrder
                );
                System.assertEquals(
                    1,
                    overlapGateway.sourceOrgCountBeforeRecovery,
                    'The recovery fixture must establish its source row before scan-start recovery runs.'
                );
                System.assertEquals(
                    overlapGateway.sourceOrgIdBeforeRecovery,
                    overlapGateway.sourceOrgIdAfterRecovery,
                    'Recovery must preserve the exact pre-existing source row before the savepoint.'
                );
                System.assertEquals(
                    1,
                    overlapGateway.sourceOrgCountAfterRecovery,
                    'Recovery must not create a second local source row.'
                );
                System.assertEquals(0, overlapGateway.insertCount);
                System.assertEquals(0, overlapGateway.enqueueCount);
                System.assertEquals(
                    0,
                    overlapGateway.contextCount,
                    'Post-lock overlap must block before retention context resolution.'
                );
                System.assertEquals(
                    0,
                    overlapGateway.cleanupCount,
                    'Post-lock overlap must block before completed-tree cleanup.'
                );
                System.assertEquals(1, overlapGateway.recoveryCount);
                Security_Scan__c recoveredScan = [
                    SELECT ScanStatus__c, CompletedAt__c, Summary__c
                    FROM Security_Scan__c
                    WHERE Id = :staleScan.Id
                    LIMIT 1
                ];
                System.assertEquals('Failed', recoveredScan.ScanStatus__c);
                System.assertNotEquals(null, recoveredScan.CompletedAt__c);
                System.assertEquals(
                    'Operator closed stale scan lock after no active scan job was found.',
                    recoveredScan.Summary__c
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan__c
                        WHERE Id = :oldFailure.Id
                    ],
                    'Failed/Error retention completed before the start savepoint must remain committed.'
                );
                System.assertEquals(
                    'Complete',
                    SecurityScanRetentionCleanupService.lastRuntimeRecoveryRetentionOutcomeForTest.state
                );
                System.assertEquals(
                    1,
                    SecurityScanRetentionCleanupService.lastRuntimeRecoveryRetentionOutcomeForTest.deletedScanCount
                );
                System.assertEquals(
                    1,
                    [SELECT COUNT() FROM Security_Scan__c],
                    'Only the recovered Failed scan may remain after overlap rejection.'
                );
                System.assertEquals(
                    1,
                    queryCurrentLocalSourceOrgs().size(),
                    'The durable pre-savepoint source row must remain without a duplicate.'
                );
                System.assertEquals(
                    overlapGateway.sourceOrgIdAfterRecovery,
                    queryCurrentLocalSourceOrgs()[0].Id,
                    'Overlap rollback must preserve the exact pre-savepoint source row.'
                );
                System.assertEquals(0, countSecurityScanQueueableJobs());
            } finally {
                SecurityScanRecoveryService.asyncJobGateway = originalRecoveryGateway;
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void enqueueFailureRollsBackScanAndCleanSourceRowWithSafeMessage() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanrbk'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            SecurityScanRecoveryService.AsyncJobGateway originalRecoveryGateway = SecurityScanRecoveryService.asyncJobGateway;
            EnqueueFailureScanStartGateway failureGateway = new EnqueueFailureScanStartGateway();
            String failureMessage = null;

            try {
                SecurityScanRecoveryService.asyncJobGateway = new NoActiveRecoveryJobsGateway();
                SecurityScanService.scanStartGateway = failureGateway;
                Security_Scan__c oldFailure = createLegacyRecoveryScan(
                    'Failed',
                    System.now().addMinutes(-60),
                    System.now().addMinutes(-60),
                    'SEC-ENQUEUE-OLD'
                );
                Security_Scan__c staleScan = createLegacyRecoveryScan(
                    'Running',
                    System.now().addMinutes(-30),
                    null,
                    'SEC-ENQUEUE-STALE'
                );

                try {
                    SecurityScanService.startManualScan(
                        new List<String>{ 'Connected Apps' }
                    );
                } catch (SecurityScanService.SecurityScanServiceException ex) {
                    failureMessage = ex.getMessage();
                }

                System.assertEquals(
                    'Security scan could not be queued safely.',
                    failureMessage
                );
                System.assert(!failureMessage.contains('raw enqueue failure'));
                System.assertEquals(1, failureGateway.insertCount);
                System.assertEquals(1, failureGateway.enqueueCount);
                System.assertEquals(1, failureGateway.recoveryCount);
                System.assertEquals(
                    new List<String>{
                        'plan',
                        'recovery',
                        'lock',
                        'overlap',
                        'context',
                        'cleanup',
                        'insert',
                        'enqueue'
                    },
                    failureGateway.callOrder
                );
                System.assertEquals(
                    1,
                    failureGateway.sourceOrgCountBeforeRecovery
                );
                System.assertEquals(
                    failureGateway.sourceOrgIdBeforeRecovery,
                    failureGateway.sourceOrgIdAfterRecovery,
                    'Enqueue failure must preserve the exact source row that existed before recovery and the savepoint.'
                );
                System.assertEquals(
                    1,
                    failureGateway.sourceOrgCountAfterRecovery
                );
                Security_Scan__c recoveredScan = [
                    SELECT ScanStatus__c, CompletedAt__c
                    FROM Security_Scan__c
                    WHERE Id = :staleScan.Id
                    LIMIT 1
                ];
                System.assertEquals('Failed', recoveredScan.ScanStatus__c);
                System.assertNotEquals(null, recoveredScan.CompletedAt__c);
                System.assertEquals(
                    1,
                    [SELECT COUNT() FROM Security_Scan__c],
                    'The attempted Queued scan must roll back while recovered state remains.'
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan__c
                        WHERE ScanStatus__c = 'Queued'
                    ]
                );
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Source_Org__c
                        WHERE Org_Id__c = :UserInfo.getOrganizationId()
                    ],
                    'The pre-savepoint source row remains durable and no second row survives.'
                );
                System.assertEquals(
                    failureGateway.sourceOrgIdAfterRecovery,
                    queryCurrentLocalSourceOrgs()[0].Id
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan__c
                        WHERE Id = :oldFailure.Id
                    ],
                    'Recovery retention deletion must remain durable after enqueue rollback.'
                );
                System.assertEquals(
                    'Complete',
                    SecurityScanRetentionCleanupService.lastRuntimeRecoveryRetentionOutcomeForTest.state
                );
                System.assertEquals(
                    1,
                    SecurityScanRetentionCleanupService.lastRuntimeRecoveryRetentionOutcomeForTest.deletedScanCount
                );
                System.assertEquals(0, countSecurityScanQueueableJobs());
            } finally {
                SecurityScanRecoveryService.asyncJobGateway = originalRecoveryGateway;
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void scanInsertFailureNeverEnqueuesWork() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanins'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            SecurityScanRecoveryService.AsyncJobGateway originalRecoveryGateway = SecurityScanRecoveryService.asyncJobGateway;
            InsertFailureScanStartGateway failureGateway = new InsertFailureScanStartGateway();
            String failureMessage = null;

            try {
                SecurityScanRecoveryService.asyncJobGateway = new NoActiveRecoveryJobsGateway();
                SecurityScanService.scanStartGateway = failureGateway;
                Security_Scan__c oldFailure = createLegacyRecoveryScan(
                    'Failed',
                    System.now().addMinutes(-60),
                    System.now().addMinutes(-60),
                    'SEC-INSERT-OLD'
                );
                Security_Scan__c staleScan = createLegacyRecoveryScan(
                    'Running',
                    System.now().addMinutes(-30),
                    null,
                    'SEC-INSERT-STALE'
                );

                try {
                    SecurityScanService.startManualScan(
                        new List<String>{ 'Connected Apps' }
                    );
                } catch (SecurityScanService.SecurityScanServiceException ex) {
                    failureMessage = ex.getMessage();
                }

                System.assertEquals(
                    'Security scan could not be queued safely.',
                    failureMessage
                );
                System.assert(!failureMessage.contains('raw insert failure'));
                System.assertEquals(1, failureGateway.insertCount);
                System.assertEquals(0, failureGateway.enqueueCount);
                System.assertEquals(1, failureGateway.recoveryCount);
                System.assertEquals(
                    new List<String>{
                        'plan',
                        'recovery',
                        'lock',
                        'overlap',
                        'context',
                        'cleanup',
                        'insert'
                    },
                    failureGateway.callOrder
                );
                System.assertEquals(
                    1,
                    failureGateway.sourceOrgCountBeforeRecovery
                );
                System.assertEquals(
                    failureGateway.sourceOrgIdBeforeRecovery,
                    failureGateway.sourceOrgIdAfterRecovery,
                    'Insert failure must preserve the exact source row that existed before recovery and the savepoint.'
                );
                System.assertEquals(
                    1,
                    failureGateway.sourceOrgCountAfterRecovery
                );
                System.assertEquals(
                    'Failed',
                    [
                        SELECT ScanStatus__c
                        FROM Security_Scan__c
                        WHERE Id = :staleScan.Id
                    ]
                    .ScanStatus__c
                );
                System.assertEquals(1, [SELECT COUNT() FROM Security_Scan__c]);
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Source_Org__c
                        WHERE Org_Id__c = :UserInfo.getOrganizationId()
                    ],
                    'The pre-savepoint source row remains durable and no second row survives.'
                );
                System.assertEquals(
                    failureGateway.sourceOrgIdAfterRecovery,
                    queryCurrentLocalSourceOrgs()[0].Id
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan__c
                        WHERE Id = :oldFailure.Id
                    ],
                    'Recovery retention deletion must remain durable after insert rollback.'
                );
                System.assertEquals(
                    'Complete',
                    SecurityScanRetentionCleanupService.lastRuntimeRecoveryRetentionOutcomeForTest.state
                );
                System.assertEquals(
                    1,
                    SecurityScanRetentionCleanupService.lastRuntimeRecoveryRetentionOutcomeForTest.deletedScanCount
                );
                System.assertEquals(0, countSecurityScanQueueableJobs());
            } finally {
                SecurityScanRecoveryService.asyncJobGateway = originalRecoveryGateway;
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void scanInsertFailureRollsBackCleanPostSavepointSourceCreation() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scancln'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            InsertFailureScanStartGateway failureGateway = new InsertFailureScanStartGateway();
            String failureMessage = null;

            try {
                SecurityScanService.scanStartGateway = failureGateway;
                System.assertEquals(0, queryCurrentLocalSourceOrgs().size());

                try {
                    SecurityScanService.startManualScan(
                        new List<String>{ 'Connected Apps' }
                    );
                } catch (SecurityScanService.SecurityScanServiceException ex) {
                    failureMessage = ex.getMessage();
                }

                System.assertEquals(
                    'Security scan could not be queued safely.',
                    failureMessage
                );
                System.assert(!failureMessage.contains('raw insert failure'));
                System.assertEquals(
                    new List<String>{
                        'plan',
                        'recovery',
                        'lock',
                        'overlap',
                        'context',
                        'cleanup',
                        'insert'
                    },
                    failureGateway.callOrder
                );
                System.assertEquals(
                    0,
                    failureGateway.sourceOrgCountBeforeRecovery
                );
                System.assertEquals(
                    0,
                    failureGateway.sourceOrgCountAfterRecovery,
                    'Recovery must not create a source row when no stale scan requires recovery.'
                );
                System.assertEquals(1, failureGateway.lockCount);
                System.assertEquals(1, failureGateway.insertCount);
                System.assertEquals(0, failureGateway.enqueueCount);
                System.assertEquals(0, [SELECT COUNT() FROM Security_Scan__c]);
                System.assertEquals(
                    0,
                    queryCurrentLocalSourceOrgs().size(),
                    'Source creation performed by the locked start after the savepoint must roll back.'
                );
                System.assertEquals(0, countSecurityScanQueueableJobs());
            } finally {
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void scanInsertFailureRollsBackPostSavepointSourceNormalisation() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scannrm'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            Security_Source_Org__c unnormalisedSourceOrg = new Security_Source_Org__c(
                Name = 'Legacy local source',
                Org_Id__c = UserInfo.getOrganizationId(),
                Org_Alias__c = null,
                Org_Type__c = null,
                Is_Local__c = false,
                Is_Active__c = false,
                Last_Seen_At__c = null
            );
            Database.insert(unnormalisedSourceOrg, AccessLevel.SYSTEM_MODE);

            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            InsertFailureScanStartGateway failureGateway = new InsertFailureScanStartGateway();
            String failureMessage = null;

            try {
                SecurityScanService.scanStartGateway = failureGateway;

                try {
                    SecurityScanService.startManualScan(
                        new List<String>{ 'Connected Apps' }
                    );
                } catch (SecurityScanService.SecurityScanServiceException ex) {
                    failureMessage = ex.getMessage();
                }

                System.assertEquals(
                    'Security scan could not be queued safely.',
                    failureMessage
                );
                System.assert(!failureMessage.contains('raw insert failure'));
                System.assertEquals(
                    new List<String>{
                        'plan',
                        'recovery',
                        'lock',
                        'overlap',
                        'context',
                        'cleanup',
                        'insert'
                    },
                    failureGateway.callOrder
                );
                System.assertEquals(
                    unnormalisedSourceOrg.Id,
                    failureGateway.sourceOrgIdBeforeRecovery
                );
                System.assertEquals(
                    failureGateway.sourceOrgIdBeforeRecovery,
                    failureGateway.sourceOrgIdAfterRecovery,
                    'No-op recovery must preserve the unnormalised pre-savepoint row.'
                );

                Security_Source_Org__c persistedSourceOrg = [
                    SELECT
                        Id,
                        Org_Alias__c,
                        Org_Type__c,
                        Is_Local__c,
                        Is_Active__c,
                        Last_Seen_At__c
                    FROM Security_Source_Org__c
                    WHERE Id = :unnormalisedSourceOrg.Id
                    LIMIT 1
                ];
                System.assertEquals(null, persistedSourceOrg.Org_Alias__c);
                System.assertEquals(null, persistedSourceOrg.Org_Type__c);
                System.assertEquals(false, persistedSourceOrg.Is_Local__c);
                System.assertEquals(false, persistedSourceOrg.Is_Active__c);
                System.assertEquals(null, persistedSourceOrg.Last_Seen_At__c);
                System.assertEquals(
                    0,
                    [SELECT COUNT() FROM Security_Scan__c],
                    'The failed start must not leave an attempted scan.'
                );
                System.assertEquals(
                    1,
                    queryCurrentLocalSourceOrgs().size(),
                    'Post-savepoint normalisation rollback must not create another source row.'
                );
                System.assertEquals(0, failureGateway.enqueueCount);
                System.assertEquals(0, countSecurityScanQueueableJobs());
            } finally {
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void recoveryFailureStopsBeforeSourceLockAndStartState() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanrcf'
        );

        System.runAs(operatorUser) {
            resetOrchestrationTestData();
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            RecoveryFailureScanStartGateway failureGateway = new RecoveryFailureScanStartGateway();
            String failureMessage = null;

            try {
                SecurityScanService.scanStartGateway = failureGateway;

                try {
                    SecurityScanService.startManualScan(
                        new List<String>{ 'Connected Apps' }
                    );
                } catch (SecurityScanService.SecurityScanServiceException ex) {
                    failureMessage = ex.getMessage();
                }

                System.assertEquals(
                    'Security scan could not be queued safely.',
                    failureMessage
                );
                System.assertEquals(
                    new List<String>{ 'plan', 'recovery' },
                    failureGateway.callOrder
                );
                System.assertEquals(1, failureGateway.recoveryCount);
                System.assertEquals(0, failureGateway.lockCount);
                System.assertEquals(0, failureGateway.insertCount);
                System.assertEquals(0, failureGateway.enqueueCount);
                System.assertEquals(0, [SELECT COUNT() FROM Security_Scan__c]);
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Source_Org__c
                        WHERE Org_Id__c = :UserInfo.getOrganizationId()
                    ]
                );
            } finally {
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanService.recoveryCompletedForNextStart = false;
            }
        }
    }

    @IsTest
    static void defaultTopIssuesQueueableRetainsFiveOauthAuthorisations() {
        assertQueueableRetainsFiveOauthAuthorisations('TopIssues');
    }

    @IsTest
    static void balancedQueueableRetainsFiveOauthAuthorisations() {
        assertQueueableRetainsFiveOauthAuthorisations('Balanced');
    }

    private static void assertQueueableRetainsFiveOauthAuthorisations(
        String evidenceLevel
    ) {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanop'
        );
        System.runAs(operatorUser) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                evidenceLevel
            );
            resetOrchestrationTestData();
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            RecordingScanStartGateway gateway = new RecordingScanStartGateway();
            gateway.effectiveSettings = buildEffectiveSettings(
                'Sandbox',
                evidenceLevel,
                10
            );
            gateway.enqueueRealQueueable = true;
            SecurityScanService.scanStartGateway = gateway;
            try {
                for (Integer index = 0; index < 5; index++) {
                    OAuthTokenScanner.testTokenRecords.add(
                        buildToken(
                            'Observed App',
                            UserInfo.getUserId(),
                            UserInfo.getUserName(),
                            true,
                            false,
                            System.now().addDays(-5),
                            System.now().addDays(-1),
                            1
                        )
                    );
                }
                Test.startTest();
                SecurityScanService.ScanStartResult result = SecurityScanService.startManualScan(
                    new List<String>{ 'OAuth' }
                );
                Test.stopTest();
                Security_Scan__c scan = [
                    SELECT EffectiveEvidenceLevel__c, ScanStatus__c
                    FROM Security_Scan__c
                    WHERE Id = :result.scanId
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    evidenceLevel,
                    scan.EffectiveEvidenceLevel__c
                );
                System.assertEquals('Completed', scan.ScanStatus__c);
                System.assertEquals(1, gateway.enqueueCount);
                Security_Metric__c aggregate = [
                    SELECT NumberValue__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :result.scanId
                        AND MetricKey__c = 'oauth.active_token_count'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(5, aggregate.NumberValue__c);
                System.assertEquals(
                    5,
                    [
                        SELECT COUNT()
                        FROM Security_Asset_Usage__c
                        WHERE
                            SecurityScan__c = :result.scanId
                            AND UsageType__c = 'OAuth Token'
                        WITH USER_MODE
                    ]
                );
                SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                    result.scanId,
                    'oauth.active_token_count',
                    null,
                    null,
                    25
                );
                System.assertEquals('available', page.availabilityState);
                System.assertEquals(5, page.rows.size());
                for (
                    SecurityObservatoryController.ScanDetailRow row : page.rows
                ) {
                    System.assertEquals(
                        'Observed OAuth Authorisation',
                        row.detailType
                    );
                }
            } finally {
                SecurityScanService.scanStartGateway = originalGateway;
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void startManualScanEnqueuesSelectedScannerWorkAsync() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanop'
        );
        System.runAs(operatorUser) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            resetOrchestrationTestData();
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            RecordingScanStartGateway integrationGateway = new RecordingScanStartGateway();
            integrationGateway.effectiveSettings = buildEffectiveSettings(
                'Sandbox',
                'Everything',
                10
            );
            integrationGateway.enqueueRealQueueable = true;
            SecurityScanService.scanStartGateway = integrationGateway;

            try {
                ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                    buildAsset(
                        'ConnectedApplication:001',
                        'Demo App One',
                        '001'
                    ),
                    buildAsset(
                        'ConnectedApplication:002',
                        'Demo App Two',
                        '002'
                    )
                };
                OAuthTokenScanner.testTokenRecords = new List<OAuthTokenScanner.TokenRecord>{
                    buildToken(
                        'Demo App One',
                        UserInfo.getUserId(),
                        UserInfo.getUserName(),
                        true,
                        false,
                        System.now().addDays(-10),
                        System.now().addDays(-1),
                        5
                    ),
                    buildToken(
                        'Demo App Two',
                        UserInfo.getUserId(),
                        UserInfo.getUserName(),
                        false,
                        false,
                        System.now().addDays(-120),
                        System.now().addDays(-100),
                        0
                    )
                };
                UserSecurityScanner.testUserRecords = new List<UserSecurityScanner.UserRecord>{
                    buildUser(
                        UserInfo.getUserId(),
                        'Admin User',
                        UserInfo.getUserName(),
                        true,
                        false,
                        'System Administrator',
                        'Standard',
                        'Admin Role',
                        System.now().addDays(-120)
                    )
                };

                Test.startTest();
                SecurityScanService.ScanStartResult result = SecurityScanService.startManualScan(
                    new List<String>{ 'Connected Apps', 'OAuth', 'Users' }
                );
                System.assertEquals(
                    'Queued',
                    result.scanStatus,
                    'Scan should start queued before async execution.'
                );
                System.assertEquals(
                    7,
                    SecurityScanService.buildManualQueueableAsyncOptions()
                        .MaximumQueueableStackDepth,
                    'The manual scan root must allow six scan jobs and its fallback failure marker.'
                );
                Test.stopTest();

                Security_Scan__c scan = [
                    SELECT
                        Id,
                        ScanStatus__c,
                        ScanType__c,
                        TotalFindings__c,
                        Summary__c,
                        Source_Org__c,
                        SourceOrgId__c,
                        SourceOrgName__c,
                        EffectiveEvidenceLevel__c
                    FROM Security_Scan__c
                    WHERE Id = :result.scanId
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals('Completed', scan.ScanStatus__c);
                System.assertEquals('Manual', scan.ScanType__c);
                System.assertEquals(
                    'Everything',
                    scan.EffectiveEvidenceLevel__c,
                    'The integration fixture must establish Everything through the authoritative scan-start settings seam.'
                );
                System.assertEquals(3, scan.TotalFindings__c);
                System.assert(scan.Summary__c.contains('Connected App'));
                System.assert(scan.Summary__c.contains('OAuth Token'));
                System.assert(scan.Summary__c.contains('User Security'));
                System.assert(!scan.Summary__c.contains('API Access'));
                System.assert(!scan.Summary__c.contains('Health Check'));
                System.assertNotEquals(
                    null,
                    scan.Source_Org__c,
                    'New scans should carry source org lookup context.'
                );
                System.assertEquals(
                    UserInfo.getOrganizationId(),
                    scan.SourceOrgId__c
                );
                System.assertEquals(
                    'LocalSourceOrg/build2',
                    scan.SourceOrgName__c
                );
                System.assertEquals(1, integrationGateway.preflightCount);
                System.assertEquals(1, integrationGateway.sbsRecheckCount);
                System.assertEquals(
                    'Everything',
                    integrationGateway.sbsRecheckEvidenceDetailLevel
                );
                System.assertEquals(
                    100,
                    integrationGateway.sbsRecheckCurrentRetentionLimit
                );
                System.assertEquals(1, integrationGateway.enqueueCount);
                System.assertEquals(
                    100,
                    integrationGateway.enqueuedConnectedAppRetentionLimit
                );

                Map<String, Decimal> metricsByKey = new Map<String, Decimal>();

                for (Security_Metric__c metric : [
                    SELECT MetricKey__c, NumberValue__c
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :result.scanId
                    WITH USER_MODE
                ]) {
                    metricsByKey.put(
                        metric.MetricKey__c,
                        metric.NumberValue__c
                    );
                }

                System.assertEquals(
                    2,
                    metricsByKey.get('connected_apps.total_count')
                );
                System.assertEquals(
                    2,
                    metricsByKey.get('oauth.active_token_count')
                );
                System.assertEquals(
                    1,
                    metricsByKey.get('oauth.stale_token_count')
                );
                System.assertEquals(
                    1,
                    metricsByKey.get(
                        'oauth.inactive_user_authorized_user_count'
                    )
                );
                System.assertEquals(
                    1,
                    metricsByKey.get(
                        'oauth.inactive_user_app_authorization_count'
                    )
                );
                System.assertEquals(
                    2,
                    metricsByKey.get('oauth.apps_with_tokens_count')
                );
                System.assertEquals(1, metricsByKey.get('users.total_count'));
                System.assertEquals(
                    1,
                    metricsByKey.get(
                        'users.admin_no_recent_login_90_days_count'
                    )
                );
                System.assertEquals(
                    null,
                    metricsByKey.get('api_access.users_with_api_enabled_count')
                );
                System.assertEquals(
                    null,
                    metricsByKey.get('package_licences.tracked_count')
                );

                System.assertEquals(
                    2,
                    [
                        SELECT COUNT()
                        FROM Security_Asset_Usage__c
                        WHERE SecurityScan__c = :result.scanId
                    ]
                );

                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :result.scanId
                            AND MetricKey__c = 'oauth.inactive_user_app_authorization_count'
                    ]
                );

                System.assertEquals(
                    3,
                    [
                        SELECT COUNT()
                        FROM Security_Finding__c
                        WHERE SecurityScan__c = :result.scanId
                    ]
                );

                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Finding__c
                        WHERE
                            SecurityScan__c = :result.scanId
                            AND Evidence_Type__c = NULL
                    ]
                );

                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :result.scanId
                            AND Evidence_Type__c = NULL
                    ]
                );

                assertScanOutputsUseSourceOrg(
                    result.scanId,
                    scan.Source_Org__c
                );
            } finally {
                SecurityScanService.scanStartGateway = originalGateway;
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void defaultSelectionExpandsToFullPlanAndChainsAcrossCalloutBoundaries() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            resetOrchestrationTestData();

            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                buildAsset('ConnectedApplication:001', 'Demo App One', '001')
            };

            Security_Scan__c scan = createQueuedScan('SEC-TEST-FULL-PLAN');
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

            System.assertEquals(
                SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS.size(),
                plan.size()
            );
            System.assert(
                plan.contains(SecurityScanQueueable.SCANNER_HEALTH_CHECK)
            );
            System.assert(
                plan.contains(SecurityScanQueueable.SCANNER_CERTIFICATES)
            );
            System.assert(
                plan.contains(SecurityScanQueueable.SCANNER_DATA_EXFILTRATION)
            );
            System.assert(
                plan.contains(
                    SecurityScanQueueable.SCANNER_IDENTITY_POLICY_DRIFT
                )
            );
            System.assert(
                plan.contains('delegated_admin'),
                'Delegated Admin remains part of the saved-scan plan.'
            );
            System.assert(
                plan.contains(SecurityScanQueueable.SCANNER_LOGIN_ACCESS)
            );

            SecurityScanQueueable.lastEnqueuedJobForTest = null;
            new SecurityScanQueueable(scan.Id, plan).execute(null);

            Security_Scan__c runningScan = [
                SELECT ScanStatus__c
                FROM Security_Scan__c
                WHERE Id = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals('Running', runningScan.ScanStatus__c);
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'connected_apps.total_count'
                ]
            );
            System.assertNotEquals(
                null,
                SecurityScanQueueable.lastEnqueuedJobForTest
            );
            System.assertEquals(
                plan.indexOf(SecurityScanQueueable.SCANNER_OAUTH_TOKENS),
                SecurityScanQueueable.lastEnqueuedJobForTest.scannerIndex
            );

            SecurityScanQueueable nextJob = SecurityScanQueueable.lastEnqueuedJobForTest;
            SecurityScanQueueable.lastEnqueuedJobForTest = null;
            nextJob.execute(null);

            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'connected_apps.total_count'
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'healthcheck.score'
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'package_licences.tracked_count'
                ]
            );
            System.assertNotEquals(
                null,
                SecurityScanQueueable.lastEnqueuedJobForTest
            );
            System.assertEquals(
                plan.indexOf(SecurityScanQueueable.SCANNER_HEALTH_CHECK),
                SecurityScanQueueable.lastEnqueuedJobForTest.scannerIndex
            );
        }
    }

    @IsTest
    static void licencesCategoryRunsOnlyLicenceScanners() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanop'
        );
        System.runAs(operatorUser) {
            resetOrchestrationTestData();

            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                buildAsset('ConnectedApplication:001', 'Unexpected App', '001')
            };
            PackageLicenceScanner.testPackageLicences = new List<PackageLicenceScanner.PackageLicenceRecord>{
                buildPackageLicence(
                    '050000000000001AAA',
                    'PaidLow',
                    100,
                    98,
                    'Active'
                )
            };
            PermissionSetLicenceScanner.testLicenceRecords = new List<PermissionSetLicenceScanner.LicenceRecord>{
                buildPermissionSetLicence(
                    '0PL000000000001AAA',
                    'PSL Low',
                    'PSL_Low',
                    10,
                    9,
                    'Active'
                )
            };
            SalesforceUserLicenceScanner.testLicenceRecords = new List<SalesforceUserLicenceScanner.LicenceRecord>{
                buildSalesforceUserLicence(
                    '100000000000001AAA',
                    'Platform',
                    10,
                    9,
                    'Active'
                )
            };

            Test.startTest();
            SecurityScanService.ScanStartResult result = SecurityScanService.startManualScan(
                new List<String>{ 'Licences' }
            );
            Test.stopTest();

            Security_Scan__c scan = [
                SELECT ScanStatus__c, Summary__c
                FROM Security_Scan__c
                WHERE Id = :result.scanId
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals('Completed', scan.ScanStatus__c);
            System.assert(scan.Summary__c.contains('Package Licence'));
            System.assert(scan.Summary__c.contains('Permission Set Licence'));
            System.assert(scan.Summary__c.contains('Salesforce User Licence'));
            System.assert(!scan.Summary__c.contains('Connected App'));

            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :result.scanId
                        AND MetricKey__c = 'package_licences.tracked_count'
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :result.scanId
                        AND MetricKey__c = 'permission_set_licences.total_count'
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :result.scanId
                        AND MetricKey__c = 'salesforce_user_licences.total_count'
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :result.scanId
                        AND MetricKey__c = 'connected_apps.total_count'
                ]
            );
        }
    }

    @IsTest
    static void identityCategoryRunsOnlyIdentityScanners() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'scanop'
        );
        System.runAs(operatorUser) {
            resetOrchestrationTestData();

            IdentityPolicyDriftScanner.testPolicySourceChecks = new List<IdentityPolicyDriftScanner.PolicySourceCheck>{
                buildIdentityPolicySourceCheck(
                    'permission_model',
                    'Profile and permission set identity posture',
                    'Profile/PermissionSet',
                    'Reviewed',
                    0,
                    false
                ),
                buildIdentityPolicySourceCheck(
                    'auth_config',
                    'Auth Configurations',
                    'AuthConfig',
                    'No records',
                    0,
                    false
                ),
                buildIdentityPolicySourceCheck(
                    'login_discovery',
                    'Login Discovery Methods',
                    'LoginDiscoveryMethod',
                    'No records',
                    0,
                    false
                ),
                buildIdentityPolicySourceCheck(
                    'saml_sso',
                    'SAML Single Sign-On Configurations',
                    'SamlSsoConfig',
                    'No records',
                    0,
                    false
                )
            };
            LoginAccessScanner.testSourceChecks = new List<LoginAccessScanner.LoginAccessSourceCheck>{
                buildLoginAccessSourceCheck(
                    'login_access_policy',
                    'Login Access Policies',
                    'LoginAccessPolicy',
                    'Visible',
                    1,
                    false
                ),
                buildLoginAccessSourceCheck(
                    'user_login',
                    'User Login grant surface',
                    'UserLogin',
                    'No grants',
                    0,
                    true
                )
            };

            Test.setMock(HttpCalloutMock.class, new EmptyDelegatedToolingMock());
            Test.startTest();
            SecurityScanService.ScanStartResult result = SecurityScanService.startManualScan(
                new List<String>{ 'Identity' }
            );
            Test.stopTest();

            Security_Scan__c scan = [
                SELECT ScanStatus__c, Summary__c
                FROM Security_Scan__c
                WHERE Id = :result.scanId
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals('Completed', scan.ScanStatus__c);
            System.assert(scan.Summary__c.contains('Identity Policy Drift'));
            System.assert(scan.Summary__c.contains('Delegated Admin'));
            System.assert(scan.Summary__c.contains('Login Access'));
            System.assert(!scan.Summary__c.contains('Connected App'));
            System.assert(!scan.Summary__c.contains('OAuth Token'));
            System.assert(!scan.Summary__c.contains('Salesforce User Licence'));

            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :result.scanId
                        AND MetricKey__c = 'identity.policy_checked_count'
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :result.scanId
                        AND MetricKey__c = 'delegated_admin.group_count'
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT NumberValue__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :result.scanId
                        AND MetricKey__c = 'delegated_admin.group_count'
                    WITH USER_MODE
                    LIMIT 1
                ].NumberValue__c,
                'A successful empty Tooling query must save the applicable DA count as zero.'
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :result.scanId
                        AND MetricKey__c = 'login_access.checked_count'
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :result.scanId
                        AND MetricKey__c = 'connected_apps.total_count'
                ]
            );
        }
    }

    @IsTest
    static void secondScanDetectsUnchangedConnectedAppsWithNoOAuthTokens() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'TopIssues'
            );
            resetOrchestrationTestData();

            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                buildAsset('ConnectedApplication:001', 'Demo App One', '001'),
                buildAsset('ConnectedApplication:002', 'Demo App Two', '002')
            };

            try {
                Security_Scan__c firstScan = createQueuedScan('SEC-TEST-FIRST');
                runQueueablePlanDirect(
                    firstScan.Id,
                    new List<String>{
                        SecurityScanQueueable.SCANNER_CONNECTED_APPS
                    }
                );

                ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                    buildAsset(
                        'ConnectedApplication:001',
                        'Demo App One',
                        '001'
                    ),
                    buildAsset(
                        'ConnectedApplication:002',
                        'Demo App Two',
                        '002'
                    )
                };

                Security_Scan__c secondScan = createQueuedScan(
                    'SEC-TEST-SECOND'
                );
                runQueueablePlanDirect(
                    secondScan.Id,
                    new List<String>{
                        SecurityScanQueueable.SCANNER_CONNECTED_APPS
                    }
                );

                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Asset_Snapshot__c
                        WHERE SecurityScan__c = :secondScan.Id
                    ]
                );
            } finally {
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void scannerFailureContinuesAndMarksCompletedWithWarnings() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            resetOrchestrationTestData();

            Security_Scan__c scan = createQueuedScan('SEC-TEST-WARN');

            SecurityScanResult.AssetRecord badAsset = buildAsset(
                'ConnectedApplication:BAD',
                'Bad App',
                'BAD'
            );
            badAsset.assetStatus = 'Invalid Picklist Value';

            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                badAsset
            };
            SalesforceUserLicenceScanner.testLicenceRecords = new List<SalesforceUserLicenceScanner.LicenceRecord>{
                buildSalesforceUserLicence(
                    '100000000000001AAA',
                    'Platform',
                    10,
                    9,
                    'Active'
                )
            };

            runQueueablePlanDirect(
                scan.Id,
                new List<String>{
                    SecurityScanQueueable.SCANNER_CONNECTED_APPS,
                    SecurityScanQueueable.SCANNER_SALESFORCE_USER_LICENCES
                }
            );

            Security_Scan__c warningScan = [
                SELECT ScanStatus__c, ErrorCount__c, Summary__c
                FROM Security_Scan__c
                WHERE Id = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(
                'Completed With Warnings',
                warningScan.ScanStatus__c
            );
            System.assertEquals(1, warningScan.ErrorCount__c);
            System.assert(
                warningScan.Summary__c.contains('completed with warnings')
            );
            System.assert(warningScan.Summary__c.contains('Connected App'));
            System.assert(
                warningScan.Summary__c.contains('Salesforce User Licence')
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'salesforce_user_licences.total_count'
                ]
            );
        }
    }

    @IsTest
    static void unsupportedScannerKeyMarksScanFailed() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            resetOrchestrationTestData();

            Security_Scan__c scan = createQueuedScan('SEC-TEST-FAIL');
            SecurityScanQueueable queueable = new SecurityScanQueueable(
                scan.Id,
                new List<String>{ 'unsupported_scanner' }
            );
            SecurityScanQueueable.lastEnqueuedJobForTest = null;
            queueable.execute(null);
            System.assertEquals(
                null,
                SecurityScanQueueable.lastEnqueuedJobForTest
            );

            Security_Scan__c failedScan = [
                SELECT ScanStatus__c, ErrorCount__c, Summary__c
                FROM Security_Scan__c
                WHERE Id = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals('Failed', failedScan.ScanStatus__c);
            System.assertEquals(1, failedScan.ErrorCount__c);
            System.assertEquals(
                'Security scan failed during orchestration. Review observatory logs for sanitised details.',
                failedScan.Summary__c
            );
        }
    }

    @IsTest
    static void invalidScanTypeThrowsException() {
        Boolean exceptionThrown = false;

        Test.startTest();
        try {
            SecurityScanService.startScan('Bad Type', new List<String>());
        } catch (SecurityScanService.SecurityScanServiceException ex) {
            exceptionThrown = true;
            System.assert(ex.getMessage().contains('Invalid scan type'));
        }
        Test.stopTest();

        System.assertEquals(true, exceptionThrown);
    }

    private class RecordingSetupReadinessProvider extends SecurityScanService.SetupReadinessProvider {
        private Boolean ready;
        Integer invocationCount = 0;

        RecordingSetupReadinessProvider(Boolean ready) {
            this.ready = ready;
        }

        protected override Boolean hasEverReachedReadyForScanStart() {
            invocationCount++;
            return ready;
        }
    }

    private virtual class RecordingScanStartGateway extends SecurityScanService.ScanStartGateway {
        List<String> callOrder = new List<String>();
        List<String> scannerKeys = new List<String>();
        Security_Source_Org__c lockedSourceOrg;
        SecurityObservatorySettingsService.EffectiveSettings effectiveSettings = buildEffectiveSettings(
            'Sandbox',
            'Balanced',
            10
        );
        Boolean enqueueRealQueueable = false;
        Integer recoveryCount = 0;
        Integer lockCount = 0;
        Integer overlapCount = 0;
        Integer contextCount = 0;
        Integer cleanupCount = 0;
        String cleanupOrgClassification;
        String cleanupEvidenceDetailLevel;
        Integer cleanupConfiguredRetentionMaximum;
        Integer insertCount = 0;
        Integer enqueueCount = 0;
        Integer preflightCount = 0;
        Boolean preflightScheduled;
        List<String> preflightScannerKeys = new List<String>();
        Integer sbsRecheckCount = 0;
        Boolean sbsRecheckScheduled;
        String sbsRecheckEvidenceDetailLevel;
        List<String> sbsRecheckScannerKeys = new List<String>();
        Integer sbsRecheckReservation;
        Integer sbsRecheckCurrentRetentionLimit;
        Integer enqueuedConnectedAppRetentionLimit;
        String preflightState = SecurityScanStoragePreflightService.STATE_READY;
        String preflightMessage = 'Capacity available.';
        Integer preflightRetentionLimit = 100;
        Integer sourceOrgCountBeforeRecovery = 0;
        Id sourceOrgIdBeforeRecovery;
        Integer sourceOrgCountAfterRecovery = 0;
        Id sourceOrgIdAfterRecovery;

        protected override List<String> buildScannerKeys(
            List<String> checksRequested
        ) {
            callOrder.add('plan');
            scannerKeys = super.buildScannerKeys(checksRequested);
            return scannerKeys;
        }

        protected virtual override void selfHealStaleScanLocks() {
            callOrder.add('recovery');
            recoveryCount++;
            List<Security_Source_Org__c> sourceOrgsBeforeRecovery = queryCurrentLocalSourceOrgs();
            sourceOrgCountBeforeRecovery = sourceOrgsBeforeRecovery.size();
            sourceOrgIdBeforeRecovery = sourceOrgsBeforeRecovery.isEmpty()
                ? null
                : sourceOrgsBeforeRecovery[0].Id;
            super.selfHealStaleScanLocks();
            List<Security_Source_Org__c> sourceOrgsAfterRecovery = queryCurrentLocalSourceOrgs();
            sourceOrgCountAfterRecovery = sourceOrgsAfterRecovery.size();
            sourceOrgIdAfterRecovery = sourceOrgsAfterRecovery.isEmpty()
                ? null
                : sourceOrgsAfterRecovery[0].Id;
        }

        protected override Security_Source_Org__c lockLocalSourceOrg() {
            callOrder.add('lock');
            lockCount++;
            lockedSourceOrg = super.lockLocalSourceOrg();
            return lockedSourceOrg;
        }

        protected virtual override Boolean hasInProgressScan() {
            callOrder.add('overlap');
            overlapCount++;
            return super.hasInProgressScan();
        }

        protected virtual override SecurityObservatorySettingsService.EffectiveSettings getEffectiveSettings() {
            callOrder.add('context');
            contextCount++;
            return effectiveSettings;
        }

        protected override SecurityScanStoragePreflightService.ScanCapacityDecision evaluateStoragePreflight(
            Boolean scheduled,
            List<String> scannerKeys
        ) {
            preflightCount++;
            preflightScheduled = scheduled;
            preflightScannerKeys = scannerKeys == null
                ? new List<String>()
                : new List<String>(scannerKeys);
            SecurityScanStoragePreflightService.ScanCapacityDecision decision = new SecurityScanStoragePreflightService.ScanCapacityDecision();
            decision.state = preflightState;
            decision.message = preflightMessage;
            decision.connectedAppRetentionLimit = preflightRetentionLimit;
            decision.fixedScanRows = 524;
            return decision;
        }

        protected override SecurityScanStoragePreflightService.ScanCapacityDecision recheckStampedSbsCapacity(
            Boolean scheduled,
            String evidenceDetailLevel,
            List<String> scannerKeys,
            Integer stampedSbsOutcomeRowReservation,
            Integer currentConnectedAppRetentionLimit
        ) {
            sbsRecheckCount++;
            sbsRecheckScheduled = scheduled;
            sbsRecheckEvidenceDetailLevel = evidenceDetailLevel;
            sbsRecheckScannerKeys = scannerKeys == null
                ? new List<String>()
                : new List<String>(scannerKeys);
            sbsRecheckReservation = stampedSbsOutcomeRowReservation;
            sbsRecheckCurrentRetentionLimit = currentConnectedAppRetentionLimit;

            SecurityScanStoragePreflightService.ScanCapacityDecision decision = new SecurityScanStoragePreflightService.ScanCapacityDecision();
            decision.state = SecurityScanStoragePreflightService.STATE_READY;
            decision.connectedAppRetentionLimit = currentConnectedAppRetentionLimit;
            return decision;
        }

        protected virtual override SecurityScanRetentionCleanupService.PreStartCompletedTreeCleanupOutcome cleanupCompletedTreesBeforeScanStart(
            Id authoritativeLocalSourceOrgId,
            String orgClassification,
            String evidenceDetailLevel,
            Integer configuredRetentionMaximum
        ) {
            callOrder.add('cleanup');
            cleanupCount++;
            cleanupOrgClassification = orgClassification;
            cleanupEvidenceDetailLevel = evidenceDetailLevel;
            cleanupConfiguredRetentionMaximum = configuredRetentionMaximum;
            return super.cleanupCompletedTreesBeforeScanStart(
                authoritativeLocalSourceOrgId,
                orgClassification,
                evidenceDetailLevel,
                configuredRetentionMaximum
            );
        }

        protected virtual override Id insertScan(Security_Scan__c scan) {
            callOrder.add('insert');
            insertCount++;
            return super.insertScan(scan);
        }

        protected virtual override void enqueueScan(
            Id scanId,
            List<String> currentScannerKeys,
            Integer connectedAppRetentionLimit,
            Boolean scheduled
        ) {
            callOrder.add('enqueue');
            enqueueCount++;
            scannerKeys = new List<String>(currentScannerKeys);
            enqueuedConnectedAppRetentionLimit = connectedAppRetentionLimit;
            if (enqueueRealQueueable) {
                super.enqueueScan(
                    scanId,
                    currentScannerKeys,
                    connectedAppRetentionLimit,
                    scheduled
                );
            }
        }
    }

    private class PostLockOverlapScanStartGateway extends RecordingScanStartGateway {
        Security_Scan__c simulatedCompetingScan = new Security_Scan__c(
            ScanStatus__c = 'Queued'
        );

        protected override Boolean hasInProgressScan() {
            callOrder.add('overlap');
            overlapCount++;
            return simulatedCompetingScan.ScanStatus__c == 'Queued';
        }
    }

    private class EnqueueFailureScanStartGateway extends RecordingScanStartGateway {
        Id expectedDeletedScanId;
        Integer expectedScanCountAtEnqueue;

        protected override void enqueueScan(
            Id scanId,
            List<String> currentScannerKeys,
            Integer connectedAppRetentionLimit,
            Boolean scheduled
        ) {
            callOrder.add('enqueue');
            enqueueCount++;
            if (expectedDeletedScanId != null) {
                expectedScanCountAtEnqueue = [
                    SELECT COUNT()
                    FROM Security_Scan__c
                    WHERE Id = :expectedDeletedScanId
                ];
            }
            throw new ScanStartGatewayTestException(
                'raw enqueue failure with internal identifier'
            );
        }
    }

    private class InsertFailureScanStartGateway extends RecordingScanStartGateway {
        Id expectedDeletedScanId;
        Integer expectedScanCountAtInsert;

        protected override Id insertScan(Security_Scan__c scan) {
            callOrder.add('insert');
            insertCount++;
            if (expectedDeletedScanId != null) {
                expectedScanCountAtInsert = [
                    SELECT COUNT()
                    FROM Security_Scan__c
                    WHERE Id = :expectedDeletedScanId
                ];
            }
            throw new ScanStartGatewayTestException(
                'raw insert failure with internal identifier'
            );
        }
    }

    private class CleanupFailureScanStartGateway extends RecordingScanStartGateway {
        protected override SecurityScanRetentionCleanupService.PreStartCompletedTreeCleanupOutcome cleanupCompletedTreesBeforeScanStart(
            Id authoritativeLocalSourceOrgId,
            String orgClassification,
            String evidenceDetailLevel,
            Integer configuredRetentionMaximum
        ) {
            callOrder.add('cleanup');
            cleanupCount++;
            throw new ScanStartGatewayTestException(
                'raw cleanup failure with internal identifier 001000000000001AAA and SECRET-VALUE'
            );
        }
    }

    private class RecoveryFailureScanStartGateway extends RecordingScanStartGateway {
        protected override void selfHealStaleScanLocks() {
            callOrder.add('recovery');
            recoveryCount++;
            throw new ScanStartGatewayTestException(
                'raw recovery failure with internal identifier'
            );
        }
    }

    private class NoActiveRecoveryJobsGateway extends SecurityScanRecoveryService.AsyncJobGateway {
        protected override SecurityScanRecoveryService.AsyncJobSnapshot getActiveScanLifecycleJobSnapshot() {
            SecurityScanRecoveryService.AsyncJobSnapshot snapshot = new SecurityScanRecoveryService.AsyncJobSnapshot();
            snapshot.querySucceeded = true;
            snapshot.activeJobCount = 0;
            return snapshot;
        }
    }

    private class ScanStartGatewayTestException extends Exception {
    }

    private class RetentionTreeRows {
        Id scanId;
        Id detailId;
        Id metricId;
        Id findingId;
        Id snapshotId;
        Id usageId;
    }

    private static void resetOrchestrationTestData() {
        SecurityScanStoragePreflightService.ScanCapacityDecision readyDecision = new SecurityScanStoragePreflightService.ScanCapacityDecision();
        readyDecision.state = SecurityScanStoragePreflightService.STATE_READY;
        readyDecision.message = 'Capacity available.';
        readyDecision.connectedAppRetentionLimit = 100;
        readyDecision.fixedScanRows = 524;
        SecurityScanService.storagePreflightDecisionOverride = readyDecision;
        SecurityScanService.canRunScanOverride = null;
        SecurityScanService.setupReadinessProvider = new RecordingSetupReadinessProvider(
            true
        );
        SecurityScanService.recoveryCompletedForNextStart = false;
        SecurityScanService.scanStartGateway = new SecurityScanService.ScanStartGateway();
        SecurityScanQueueable.lastEnqueuedJobForTest = null;
        SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = null;

        ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>();
        OAuthTokenScanner.testTokenRecords = new List<OAuthTokenScanner.TokenRecord>();
        UserSecurityScanner.testUserRecords = new List<UserSecurityScanner.UserRecord>();
        AuthSessionScanner.testSessionRecords = new List<AuthSessionScanner.SessionRecord>();
        LoginHistoryScanner.testLoginRecords = new List<LoginHistoryScanner.LoginRecord>();
        ApiAccessRiskScanner.testApiAccessRecords = new List<ApiAccessRiskScanner.ApiAccessRecord>();
        ExternalEndpointScanner.testEndpointRecords = new List<ExternalEndpointScanner.EndpointRecord>();
        SetupAuditTrailScanner.testAuditRecords = new List<SetupAuditTrailScanner.AuditRecord>();
        DataExfiltrationRiskScanner.testExposureRecords = new List<DataExfiltrationRiskScanner.ExposureRecord>();
        IdentityPolicyDriftScanner.testPermissionGrantRecords = new List<IdentityPolicyDriftScanner.PermissionGrantRecord>();
        IdentityPolicyDriftScanner.testPolicySourceChecks = new List<IdentityPolicyDriftScanner.PolicySourceCheck>();
        IdentityPolicyDriftScanner.forceUnsupportedPolicySourcesForTest = new Set<String>();
        DelegatedAdminScanner.testGroupRecords = new List<DelegatedAdminScanner.DelegatedGroupRecord>();
        DelegatedAdminScanner.testMemberRecords = new List<DelegatedAdminScanner.DelegatedMemberRecord>();
        DelegatedAdminScanner.testGrantRecords = new List<DelegatedAdminScanner.DelegatedGrantRecord>();
        DelegatedAdminScanner.forceUnsupportedSourcesForTest = new Set<String>();
        LoginAccessScanner.testSourceChecks = new List<LoginAccessScanner.LoginAccessSourceCheck>();
        LoginAccessScanner.testGrantRecords = new List<LoginAccessScanner.LoginAccessGrantRecord>();
        LoginAccessScanner.forceUnsupportedSourcesForTest = new Set<String>();
        PackageLicenceScanner.testPackageLicences = new List<PackageLicenceScanner.PackageLicenceRecord>();
        PermissionSetLicenceScanner.testLicenceRecords = new List<PermissionSetLicenceScanner.LicenceRecord>();
        SalesforceUserLicenceScanner.testLicenceRecords = new List<SalesforceUserLicenceScanner.LicenceRecord>();
        HealthCheckScanner.testHealthCheckData = buildHealthCheckData(100);
        HealthCheckScanner.forceAsyncCollectionForTest = false;
        CertificateScanner.testCertificateData = buildCertificateData();
        CertificateScanner.forceAsyncCollectionForTest = false;
        NamedCredentialScanner.testNamedCredentialData = buildNamedCredentialData();
        NamedCredentialScanner.forceAsyncCollectionForTest = false;
        SiteExposureScanner.testExposureData = buildSiteExposureData();
    }

    private static Integer countRetainedScanEvidenceRows() {
        return [SELECT COUNT() FROM Security_Metric__c] +
            [SELECT COUNT() FROM Security_Finding__c] +
            [SELECT COUNT() FROM Security_Scan_Detail__c] +
            [SELECT COUNT() FROM Security_Asset_Snapshot__c] +
            [SELECT COUNT() FROM Security_Asset_Usage__c] +
            [SELECT COUNT() FROM Security_Asset_Required_Role__c] +
            [SELECT COUNT() FROM Security_Asset_Source__c] +
            [SELECT COUNT() FROM Security_Asset__c];
    }

    private static void runQueueablePlanDirect(
        Id scanId,
        List<String> scannerKeys
    ) {
        SecurityScanQueueable queueable = new SecurityScanQueueable(
            scanId,
            scannerKeys,
            SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
        );
        Integer safetyCounter = 0;

        while (queueable != null) {
            System.assert(
                safetyCounter < 10,
                'Expected queueable chain to complete within the safety bound.'
            );
            SecurityScanQueueable.lastEnqueuedJobForTest = null;
            queueable.execute(null);
            queueable = SecurityScanQueueable.lastEnqueuedJobForTest;
            safetyCounter++;
        }
    }

    private static List<Security_Source_Org__c> queryCurrentLocalSourceOrgs() {
        String localOrgId = UserInfo.getOrganizationId();
        return [
            SELECT Id
            FROM Security_Source_Org__c
            WHERE Org_Id__c = :localOrgId
            ORDER BY CreatedDate ASC, Id ASC
            LIMIT 2
        ];
    }

    private static Integer countSecurityScanQueueableJobs() {
        return [
            SELECT COUNT()
            FROM AsyncApexJob
            WHERE ApexClass.Name = 'SecurityScanQueueable'
        ];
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

    private static SecurityObservatorySettingsService.EffectiveSettings buildEffectiveSettings(
        String orgClassification,
        String exposureLevel,
        Integer retentionCompletedScans
    ) {
        SecurityObservatorySettingsService.EffectiveSettings settings = new SecurityObservatorySettingsService.EffectiveSettings();
        settings.orgClassification = orgClassification;
        settings.exposureLevel = exposureLevel;
        settings.retentionCompletedScans = retentionCompletedScans;
        return settings;
    }

    private static Security_Scan__c createCompletedScan(
        String correlationId,
        Security_Source_Org__c sourceOrg,
        Datetime completedAt
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = completedAt.date();
        scan.ScanStatus__c = 'Completed';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = completedAt.addMinutes(-5);
        scan.CompletedAt__c = completedAt;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.Source_Org__c = sourceOrg.Id;
        scan.SourceOrgId__c = sourceOrg.Org_Id__c;
        scan.SourceOrgName__c = String.isBlank(sourceOrg.Org_Alias__c)
            ? sourceOrg.Name
            : sourceOrg.Org_Alias__c;
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Sanitised completed retention fixture.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static RetentionTreeRows createCompletedRetentionTree(
        String correlationId,
        Security_Source_Org__c sourceOrg,
        String suffix
    ) {
        Security_Scan__c scan = createCompletedScan(
            correlationId,
            sourceOrg,
            System.now().addDays(-2)
        );
        Security_Asset__c asset = new Security_Asset__c();
        asset.Name = 'Retention rollback asset';
        asset.AssetKey__c = suffix + '.asset';
        asset.AssetType__c = 'Connected App';
        asset.AssetStatus__c = 'Active';
        asset.RiskLevel__c = 'Unknown';
        asset.ExternalSystem__c = 'Salesforce';
        asset.AuthenticationType__c = 'OAuth 2.0';
        asset.PubliclyExposed__c = false;
        asset.FirstSeenAt__c = System.now();
        asset.LastSeenAt__c = System.now();
        asset.LastChangedAt__c = System.now();
        asset.CurrentSnapshotHash__c = suffix + '.asset.hash';
        SecurityObservatoryTestAccess.insertRecord(asset);

        Security_Metric__c metric = new Security_Metric__c();
        metric.SecurityScan__c = scan.Id;
        metric.ScanDate__c = Date.today();
        metric.Section__c = 'Connected Apps';
        metric.MetricKey__c = suffix + '.metric';
        metric.MetricLabel__c = 'Retention rollback metric';
        metric.MetricType__c = 'Count';
        metric.NumberValue__c = 1;
        metric.Severity__c = 'Info';
        metric.DisplayOrder__c = 1;
        metric.Evidence__c = 'Sanitised retention rollback evidence.';
        metric.Recommendation__c = 'Review the retention rollback test.';
        SecurityObservatoryTestAccess.insertRecord(metric);

        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.INFERRED
        );
        finding.SecurityScan__c = scan.Id;
        finding.SecurityAsset__c = asset.Id;
        finding.ScanDate__c = Date.today();
        finding.FindingKey__c = suffix + '.finding';
        finding.FindingFingerprint__c = suffix + '.finding.fp';
        finding.Title__c = 'Retention rollback finding';
        finding.Category__c = 'Other';
        finding.Severity__c = 'Medium';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 5;
        finding.Evidence__c = 'Sanitised retention rollback finding evidence.';
        finding.Recommendation__c = 'Review the retention rollback test.';
        finding.SourceObjectApiName__c = 'Security_Asset__c';
        finding.SourceRecordId__c = '001000000000001AAA';
        finding.SourceRecordName__c = 'Retention rollback finding';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(finding);

        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.OBSERVED
        );
        detail.SecurityScan__c = scan.Id;
        detail.DetailKey__c = suffix + '.detail';
        detail.Section__c = 'Connected Apps';
        detail.MetricKey__c = metric.MetricKey__c;
        detail.FindingKey__c = finding.FindingKey__c;
        detail.DetailType__c = 'Cleanup Detail';
        detail.SourceObjectApiName__c = 'Security_Asset__c';
        detail.SourceRecordName__c = 'Retention rollback detail';
        detail.Status__c = 'Info';
        detail.LastObservedAt__c = System.now();
        detail.RiskLevel__c = 'Info';
        detail.SensitiveDataRedacted__c = true;
        detail.Evidence__c = 'Sanitised retention rollback detail.';
        detail.Recommendation__c = 'Review the retention rollback test.';
        detail.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(detail);

        Security_Asset_Snapshot__c snapshot = new Security_Asset_Snapshot__c();
        snapshot.SecurityScan__c = scan.Id;
        snapshot.SecurityAsset__c = asset.Id;
        snapshot.ScanDate__c = Date.today();
        snapshot.AssetKey__c = suffix + '.asset';
        snapshot.AssetName__c = 'Retention rollback asset';
        snapshot.AssetType__c = 'Connected App';
        snapshot.AssetStatus__c = 'Active';
        snapshot.SourceObjectApiName__c = 'ConnectedApplication';
        snapshot.SourceRecordId__c = '0SO_RETENTION_TEST';
        snapshot.ExternalSystem__c = 'Salesforce';
        snapshot.AuthenticationType__c = 'OAuth 2.0';
        snapshot.PubliclyExposed__c = false;
        snapshot.RiskLevel__c = 'Medium';
        snapshot.SnapshotHash__c = suffix + '.snapshot.hash';
        snapshot.DeltaStatus__c = 'New';
        snapshot.Evidence__c = 'Sanitised retention rollback snapshot.';
        SecurityObservatoryTestAccess.insertRecord(snapshot);

        Security_Asset_Usage__c usage = new Security_Asset_Usage__c();
        usage.SecurityScan__c = scan.Id;
        usage.SecurityAsset__c = asset.Id;
        usage.ScanDate__c = Date.today();
        usage.User__c = UserInfo.getUserId();
        usage.Username__c = UserInfo.getUserName();
        usage.UserActive__c = true;
        usage.UserFrozen__c = false;
        usage.UsageType__c = 'OAuth Token';
        usage.UsageStatus__c = 'Active';
        usage.LicenceSource__c = 'None';
        usage.LicenceName__c = 'Retention rollback';
        usage.SourceObjectApiName__c = 'OAuthToken';
        usage.LastUsedAt__c = System.now();
        usage.UseCount__c = 1;
        usage.ExpectedForRole__c = false;
        usage.AccessMismatch__c = false;
        usage.RiskLevel__c = 'Info';
        usage.Evidence__c = 'Sanitised retention rollback usage.';
        SecurityObservatoryTestAccess.insertRecord(usage);

        RetentionTreeRows rows = new RetentionTreeRows();
        rows.scanId = scan.Id;
        rows.detailId = detail.Id;
        rows.metricId = metric.Id;
        rows.findingId = finding.Id;
        rows.snapshotId = snapshot.Id;
        rows.usageId = usage.Id;
        return rows;
    }

    private static void assertRetentionTreeRowsExist(RetentionTreeRows rows) {
        System.assertEquals(
            1,
            [SELECT COUNT() FROM Security_Scan__c WHERE Id = :rows.scanId]
        );
        System.assertEquals(
            1,
            [
                SELECT COUNT()
                FROM Security_Scan_Detail__c
                WHERE Id = :rows.detailId
            ]
        );
        System.assertEquals(
            1,
            [SELECT COUNT() FROM Security_Metric__c WHERE Id = :rows.metricId]
        );
        System.assertEquals(
            1,
            [SELECT COUNT() FROM Security_Finding__c WHERE Id = :rows.findingId]
        );
        System.assertEquals(
            1,
            [
                SELECT COUNT()
                FROM Security_Asset_Snapshot__c
                WHERE Id = :rows.snapshotId
            ]
        );
        System.assertEquals(
            1,
            [
                SELECT COUNT()
                FROM Security_Asset_Usage__c
                WHERE Id = :rows.usageId
            ]
        );
    }

    private static void assertSafeStartMessage(
        String safeMessage,
        Id prohibitedRecordId
    ) {
        System.assertNotEquals(null, safeMessage);
        System.assertEquals(false, safeMessage.contains('raw'));
        System.assertEquals(false, safeMessage.contains('internal identifier'));
        System.assertEquals(false, safeMessage.contains('SECRET-VALUE'));
        System.assertEquals(
            false,
            safeMessage.contains(UserInfo.getOrganizationId())
        );
        System.assertEquals(
            false,
            safeMessage.contains(UserInfo.getUserName())
        );
        if (prohibitedRecordId != null) {
            System.assertEquals(
                false,
                safeMessage.contains(String.valueOf(prohibitedRecordId))
            );
        }
    }

    private static Security_Scan__c createLegacyRecoveryScan(
        String status,
        Datetime startedAt,
        Datetime completedAt,
        String correlationId
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = status;
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = startedAt;
        scan.CompletedAt__c = completedAt;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.SourceOrgId__c = UserInfo.getOrganizationId();
        scan.SourceOrgName__c = 'Legacy local recovery scope';
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Sanitised scan-start recovery fixture.';
        scan.ErrorCount__c = status == 'Failed' ? 1 : 0;
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static void assertScanOutputsUseSourceOrg(
        Id scanId,
        Id sourceOrgId
    ) {
        Integer metricCount = 0;
        for (Security_Metric__c metric : [
            SELECT Source_Org__c
            FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId
        ]) {
            metricCount++;
            System.assertEquals(
                sourceOrgId,
                metric.Source_Org__c,
                'Metrics should inherit the scan source org.'
            );
        }

        Integer findingCount = 0;
        for (Security_Finding__c finding : [
            SELECT Source_Org__c
            FROM Security_Finding__c
            WHERE SecurityScan__c = :scanId
        ]) {
            findingCount++;
            System.assertEquals(
                sourceOrgId,
                finding.Source_Org__c,
                'Findings should inherit the scan source org.'
            );
        }

        Integer detailCount = 0;
        for (Security_Scan_Detail__c detail : [
            SELECT Source_Org__c
            FROM Security_Scan_Detail__c
            WHERE SecurityScan__c = :scanId
        ]) {
            detailCount++;
            System.assertEquals(
                sourceOrgId,
                detail.Source_Org__c,
                'Detail rows should inherit the scan source org.'
            );
        }

        Integer snapshotCount = 0;
        for (Security_Asset_Snapshot__c snapshot : [
            SELECT Source_Org__c
            FROM Security_Asset_Snapshot__c
            WHERE SecurityScan__c = :scanId
        ]) {
            snapshotCount++;
            System.assertEquals(
                sourceOrgId,
                snapshot.Source_Org__c,
                'Asset snapshots should inherit the scan source org.'
            );
        }

        Integer usageCount = 0;
        for (Security_Asset_Usage__c usage : [
            SELECT Source_Org__c
            FROM Security_Asset_Usage__c
            WHERE SecurityScan__c = :scanId
        ]) {
            usageCount++;
            System.assertEquals(
                sourceOrgId,
                usage.Source_Org__c,
                'Asset usage rows should inherit the scan source org.'
            );
        }

        Integer assetCount = 0;
        for (Security_Asset__c asset : [
            SELECT Source_Org__c
            FROM Security_Asset__c
        ]) {
            assetCount++;
            System.assertEquals(
                sourceOrgId,
                asset.Source_Org__c,
                'Scanner-written assets should carry source org context.'
            );
        }

        Integer assetSourceCount = 0;
        for (Security_Asset_Source__c sourceRecord : [
            SELECT Source_Org__c
            FROM Security_Asset_Source__c
        ]) {
            assetSourceCount++;
            System.assertEquals(
                sourceOrgId,
                sourceRecord.Source_Org__c,
                'Scanner-written asset sources should carry source org context.'
            );
        }

        System.assert(
            metricCount > 0,
            'Expected scanner metrics to be created.'
        );
        System.assert(
            findingCount > 0,
            'Expected scanner findings to be created.'
        );
        System.assert(
            detailCount > 0,
            'Expected scanner detail rows to be created.'
        );
        System.assert(
            snapshotCount > 0,
            'Expected scanner asset snapshots to be created.'
        );
        System.assert(
            usageCount > 0,
            'Expected scanner asset usage rows to be created.'
        );
        System.assert(assetCount > 0, 'Expected scanner assets to be created.');
        System.assert(
            assetSourceCount > 0,
            'Expected scanner asset sources to be created.'
        );
    }

    private static SecurityScanResult.AssetRecord buildAsset(
        String assetKey,
        String name,
        String sourceRecordId
    ) {
        SecurityScanResult.AssetRecord assetRecord = new SecurityScanResult.AssetRecord();
        assetRecord.assetKey = assetKey;
        assetRecord.assetName = name;
        assetRecord.assetType = 'Connected App';
        assetRecord.assetStatus = 'Active';
        assetRecord.sourceObjectApiName = 'ConnectedApplication';
        assetRecord.sourceRecordId = sourceRecordId;
        assetRecord.sourceRecordName = name;
        assetRecord.externalSystem = 'Salesforce';
        assetRecord.authenticationType = 'OAuth 2.0';
        assetRecord.publiclyExposed = false;
        assetRecord.riskLevel = 'Unknown';
        assetRecord.snapshotHash = EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(
                    assetRecord.assetKey +
                        '|' +
                        assetRecord.assetName +
                        '|' +
                        assetRecord.assetStatus +
                        '|' +
                        assetRecord.sourceObjectApiName +
                        '|' +
                        assetRecord.sourceRecordId +
                        '|' +
                        assetRecord.externalSystem +
                        '|' +
                        assetRecord.authenticationType +
                        '|' +
                        assetRecord.publiclyExposed
                )
            )
        );
        return assetRecord;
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

    private static OAuthTokenScanner.TokenRecord buildToken(
        String appName,
        Id userId,
        String username,
        Boolean userActive,
        Boolean userFrozen,
        Datetime createdDate,
        Datetime lastUsedDate,
        Decimal useCount
    ) {
        OAuthTokenScanner.TokenRecord tokenRecord = new OAuthTokenScanner.TokenRecord();
        tokenRecord.appName = appName;
        tokenRecord.userId = userId;
        tokenRecord.username = username;
        tokenRecord.userActive = userActive;
        tokenRecord.userFrozen = userFrozen;
        tokenRecord.createdDate = createdDate;
        tokenRecord.lastUsedDate = lastUsedDate;
        tokenRecord.useCount = useCount;
        return tokenRecord;
    }

    private static IdentityPolicyDriftScanner.PolicySourceCheck buildIdentityPolicySourceCheck(
        String sourceKey,
        String sourceLabel,
        String sourceObjectApiName,
        String status,
        Integer recordCount,
        Boolean visiblePolicyArtefacts
    ) {
        IdentityPolicyDriftScanner.PolicySourceCheck check = new IdentityPolicyDriftScanner.PolicySourceCheck();
        check.sourceKey = sourceKey;
        check.sourceLabel = sourceLabel;
        check.sourceObjectApiName = sourceObjectApiName;
        check.status = status;
        check.recordCount = recordCount;
        check.visiblePolicyArtefacts = visiblePolicyArtefacts;
        check.notes = 'SecurityScanServiceTest source check.';
        return check;
    }

    private static LoginAccessScanner.LoginAccessSourceCheck buildLoginAccessSourceCheck(
        String sourceKey,
        String sourceLabel,
        String sourceObjectApiName,
        String status,
        Integer recordCount,
        Boolean grantSurfaceAvailable
    ) {
        LoginAccessScanner.LoginAccessSourceCheck check = new LoginAccessScanner.LoginAccessSourceCheck();
        check.sourceKey = sourceKey;
        check.sourceLabel = sourceLabel;
        check.sourceObjectApiName = sourceObjectApiName;
        check.status = status;
        check.recordCount = recordCount;
        check.grantSurfaceAvailable = grantSurfaceAvailable;
        check.note = 'SecurityScanServiceTest source check.';
        return check;
    }

    private static UserSecurityScanner.UserRecord buildUser(
        Id userId,
        String name,
        String username,
        Boolean isActive,
        Boolean isFrozen,
        String profileName,
        String userType,
        String roleName,
        Datetime lastLoginDate
    ) {
        UserSecurityScanner.UserRecord record = new UserSecurityScanner.UserRecord();
        record.userId = userId;
        record.name = name;
        record.username = username;
        record.isActive = isActive;
        record.isFrozen = isFrozen;
        record.profileName = profileName;
        record.userType = userType;
        record.roleName = roleName;
        record.lastLoginDate = lastLoginDate;
        return record;
    }

    private static PackageLicenceScanner.PackageLicenceRecord buildPackageLicence(
        String packageLicenseId,
        String namespacePrefix,
        Integer allowedLicences,
        Integer usedLicences,
        String status
    ) {
        PackageLicenceScanner.PackageLicenceRecord record = new PackageLicenceScanner.PackageLicenceRecord();
        record.packageLicenseId = packageLicenseId;
        record.namespacePrefix = namespacePrefix;
        record.allowedLicences = allowedLicences == null
            ? null
            : Decimal.valueOf(allowedLicences);
        record.usedLicences = usedLicences == null
            ? null
            : Decimal.valueOf(usedLicences);
        record.expiryDate = Date.today().addDays(90);
        record.status = status;
        return record;
    }

    private static ApiAccessRiskScanner.ApiAccessRecord buildApiAccessRecord(
        String name,
        String username,
        Boolean isActive,
        String userType,
        String profileName,
        Boolean profileApiEnabled,
        List<String> permissionSetNames,
        Datetime lastLoginDate
    ) {
        ApiAccessRiskScanner.ApiAccessRecord record = new ApiAccessRiskScanner.ApiAccessRecord();
        record.name = name;
        record.username = username;
        record.isActive = isActive;
        record.userType = userType;
        record.profileName = profileName;
        record.profileApiEnabled = profileApiEnabled;
        record.permissionSetNames = permissionSetNames == null
            ? new List<String>()
            : permissionSetNames;
        record.lastLoginDate = lastLoginDate;
        return record;
    }

    private static ExternalEndpointScanner.EndpointRecord buildExternalEndpoint(
        String endpointType,
        String sourceObjectApiName,
        String displayName,
        String rawEndpoint,
        String status
    ) {
        ExternalEndpointScanner.EndpointRecord record = new ExternalEndpointScanner.EndpointRecord();
        record.endpointType = endpointType;
        record.sourceObjectApiName = sourceObjectApiName;
        record.sourceRecordId = '0XE000000000001AAA';
        record.displayName = displayName;
        record.rawEndpoint = rawEndpoint;
        record.status = status;
        return record;
    }

    private static PermissionSetLicenceScanner.LicenceRecord buildPermissionSetLicence(
        String licenceId,
        String licenceName,
        String developerName,
        Integer totalLicences,
        Integer usedLicences,
        String status
    ) {
        PermissionSetLicenceScanner.LicenceRecord record = new PermissionSetLicenceScanner.LicenceRecord();
        record.licenceId = licenceId;
        record.licenceName = licenceName;
        record.developerName = developerName;
        record.totalLicences = totalLicences == null
            ? null
            : Decimal.valueOf(totalLicences);
        record.usedLicences = usedLicences == null
            ? null
            : Decimal.valueOf(usedLicences);
        record.expiryDate = Date.today().addDays(90);
        record.status = status;
        return record;
    }

    private static SalesforceUserLicenceScanner.LicenceRecord buildSalesforceUserLicence(
        String licenceId,
        String licenceName,
        Integer totalLicences,
        Integer usedLicences,
        String status
    ) {
        SalesforceUserLicenceScanner.LicenceRecord record = new SalesforceUserLicenceScanner.LicenceRecord();
        record.licenceId = licenceId;
        record.licenceName = licenceName;
        record.totalLicences = totalLicences == null
            ? null
            : Decimal.valueOf(totalLicences);
        record.usedLicences = usedLicences == null
            ? null
            : Decimal.valueOf(usedLicences);
        record.status = status;
        return record;
    }

    private static HealthCheckScanner.HealthCheckData buildHealthCheckData(
        Integer score
    ) {
        HealthCheckScanner.HealthCheckData data = new HealthCheckScanner.HealthCheckData();
        data.score = Decimal.valueOf(score);
        data.risks = new List<HealthCheckScanner.RiskRecord>();
        return data;
    }

    private static CertificateScanner.CertificateData buildCertificateData() {
        CertificateScanner.CertificateData data = new CertificateScanner.CertificateData();
        data.certificates = new List<CertificateScanner.CertificateRecord>();
        data.selectedFields = new List<String>{
            'Id',
            'DeveloperName',
            'MasterLabel',
            'ExpirationDate'
        };
        return data;
    }

    private static NamedCredentialScanner.NamedCredentialData buildNamedCredentialData() {
        NamedCredentialScanner.NamedCredentialData data = new NamedCredentialScanner.NamedCredentialData();
        data.namedCredentials = new List<NamedCredentialScanner.NamedCredentialRecord>();
        data.externalCredentials = new List<NamedCredentialScanner.ExternalCredentialRecord>();
        data.selectedNamedCredentialFields = new List<String>{
            'Id',
            'DeveloperName',
            'MasterLabel',
            'Endpoint',
            'PrincipalType'
        };
        data.selectedExternalCredentialFields = new List<String>{
            'Id',
            'DeveloperName',
            'MasterLabel',
            'AuthenticationProtocol'
        };
        return data;
    }

    private static SiteExposureScanner.ExposureData buildSiteExposureData() {
        SiteExposureScanner.ExposureData data = new SiteExposureScanner.ExposureData();
        data.sites = new List<SiteExposureScanner.SiteRecord>();
        data.networks = new List<SiteExposureScanner.NetworkRecord>();
        data.selectedSiteFields = new List<String>{
            'Id',
            'Name',
            'Status',
            'IsActive'
        };
        data.selectedNetworkFields = new List<String>{ 'Id', 'Name', 'Status' };
        return data;
    }

    private class EmptyDelegatedToolingMock implements HttpCalloutMock {
        public HttpResponse respond(HttpRequest request) {
            System.assert(
                request.getEndpoint().contains('/services/data/v67.0/tooling/query/'),
                'Identity scans use the supported Delegated Admin Tooling API path.'
            );
            HttpResponse response = new HttpResponse();
            response.setStatusCode(200);
            response.setBody('{"totalSize":0,"done":true,"records":[]}');
            return response;
        }
    }
}
