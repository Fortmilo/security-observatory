@IsTest
private class SecurityScanRecoveryServiceTest {
    @IsTest
    static void noActiveLocksReturnsEmptySafeStatus() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'recadm2'
        );

        System.runAs(adminUser) {
            SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

            try {
                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    true,
                    0
                );

                Test.startTest();
                SecurityScanRecoveryService.ScanRecoveryStatus status = SecurityScanRecoveryService.getActiveScanRecoveryStatus(
                    false
                );
                Test.stopTest();

                System.assertEquals(false, status.hasLocks);
                System.assertEquals(false, status.canManage);
                System.assertEquals('None', status.statusLabel);
                System.assertEquals(0, status.locks.size());
                System.assertEquals(
                    'No queued or running scan locks detected.',
                    status.message
                );
            } finally {
                SecurityScanRecoveryService.asyncJobGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void recentRunningScanIsNotRecoverable() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'recadm2'
        );

        System.runAs(adminUser) {
            SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

            try {
                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    true,
                    0
                );
                Security_Scan__c recentScan = createScan(
                    'Running',
                    System.now().addMinutes(-2),
                    'SEC-RECENT-RUNNING',
                    'Recent scan lock.'
                );

                SecurityScanRecoveryService.ScanRecoveryStatus status = SecurityScanRecoveryService.getActiveScanRecoveryStatus(
                    true
                );

                System.assertEquals(true, status.hasLocks);
                System.assertEquals(1, status.locks.size());
                System.assertEquals(recentScan.Name, status.locks[0].scanName);
                System.assertEquals('Unknown', status.locks[0].lockStateLabel);
                System.assertEquals(false, status.locks[0].recoverable);
                System.assertEquals(
                    'None',
                    status.locks[0].recoveryActionLabel
                );
                System.assert(
                    status.locks[0].reason.contains('recent'),
                    'Recent locks should ask the operator to wait.'
                );
            } finally {
                SecurityScanRecoveryService.asyncJobGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void staleRunningAndQueuedScansAreRecoverableWithNoActiveJob() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'recadm2'
        );

        System.runAs(adminUser) {
            SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

            try {
                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    true,
                    0
                );
                createScan(
                    'Running',
                    System.now().addMinutes(-20),
                    'SEC-STALE-RUNNING',
                    'Stale running lock.'
                );
                createScan(
                    'Queued',
                    System.now().addMinutes(-25),
                    'SEC-STALE-QUEUED',
                    'Stale queued lock.'
                );

                SecurityScanRecoveryService.ScanRecoveryStatus status = SecurityScanRecoveryService.getActiveScanRecoveryStatus(
                    true
                );

                System.assertEquals(true, status.hasLocks);
                System.assertEquals(2, status.locks.size());

                for (
                    SecurityScanRecoveryService.ScanLockRow row : status.locks
                ) {
                    System.assertEquals('Stale', row.lockStateLabel);
                    System.assertEquals(true, row.recoverable);
                    System.assertEquals(
                        'Close stale scan',
                        row.recoveryActionLabel
                    );
                    System.assert(row.ageMinutes >= 15);
                }
            } finally {
                SecurityScanRecoveryService.asyncJobGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void scanLifecycleJobConstantsCoverQueueableAndFailureMarker() {
        System.assertEquals(
            2,
            SecurityScanRecoveryService.ACTIVE_SCAN_JOB_CLASS_NAMES.size()
        );
        System.assert(
            SecurityScanRecoveryService.ACTIVE_SCAN_JOB_CLASS_NAMES.contains(
                'SecurityScanQueueable'
            )
        );
        System.assert(
            SecurityScanRecoveryService.ACTIVE_SCAN_JOB_CLASS_NAMES.contains(
                'SecurityScanFailureMarkerQueueable'
            )
        );
        System.assertEquals(
            new Set<String>{ 'Queued', 'Processing', 'Preparing', 'Holding' },
            SecurityScanRecoveryService.ACTIVE_SCAN_JOB_STATUSES
        );
    }

    @IsTest
    static void securityScanQueueableBlocksRecoveryAndDtoStaysSanitised() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'recadm2'
        );

        System.runAs(adminUser) {
            SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

            try {
                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    true,
                    new Set<String>{ 'SecurityScanQueueable' }
                );
                Security_Scan__c scan = createScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-ACTIVE-RUNNING',
                    'AsyncApexJob 707000000000001AAA is still referenced.'
                );

                SecurityScanRecoveryService.ScanRecoveryStatus status = SecurityScanRecoveryService.getActiveScanRecoveryStatus(
                    true
                );
                String serialisedStatus = JSON.serialize(status);

                System.assertEquals(1, status.locks.size());
                System.assertEquals(scan.Name, status.locks[0].scanName);
                System.assertEquals('Active', status.locks[0].lockStateLabel);
                System.assertEquals(false, status.locks[0].recoverable);
                System.assert(
                    !serialisedStatus.contains(String.valueOf(scan.Id))
                );
                System.assert(!serialisedStatus.contains('707000000000001AAA'));
                System.assert(!serialisedStatus.contains('AsyncApexJob'));
            } finally {
                SecurityScanRecoveryService.asyncJobGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void failureMarkerQueueableBlocksRecoveryAndSelfHealing() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'recadm2'
        );

        System.runAs(adminUser) {
            SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

            try {
                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    true,
                    new Set<String>{ 'SecurityScanFailureMarkerQueueable' }
                );
                Security_Scan__c scan = createScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-FAILURE-MARKER-RUNNING',
                    'AsyncApexJob 707000000000002AAA is still referenced.'
                );

                SecurityScanRecoveryService.ScanRecoveryStatus status = SecurityScanRecoveryService.getActiveScanRecoveryStatus(
                    true
                );
                Integer selfHealedCount = SecurityScanRecoveryService.selfHealStaleScanLocksBeforeScanStart();
                String serialisedStatus = JSON.serialize(status);

                System.assertEquals(1, status.locks.size());
                System.assertEquals(scan.Name, status.locks[0].scanName);
                System.assertEquals('Active', status.locks[0].lockStateLabel);
                System.assertEquals(false, status.locks[0].recoverable);
                System.assertEquals(0, selfHealedCount);
                System.assert(
                    !serialisedStatus.contains(String.valueOf(scan.Id))
                );
                System.assert(!serialisedStatus.contains('707000000000002AAA'));
                System.assert(!serialisedStatus.contains('AsyncApexJob'));
                System.assertEquals(
                    'Running',
                    [
                        SELECT ScanStatus__c
                        FROM Security_Scan__c
                        WHERE Id = :scan.Id
                        LIMIT 1
                    ]
                    .ScanStatus__c
                );
            } finally {
                SecurityScanRecoveryService.asyncJobGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void asyncJobUncertaintyBlocksRecovery() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'recadm2'
        );

        System.runAs(adminUser) {
            SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

            try {
                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    false,
                    (Integer) null
                );
                Security_Scan__c staleScan = createScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-JOB-UNKNOWN',
                    'Stale scan lock.'
                );

                SecurityScanRecoveryService.ScanRecoveryStatus status = SecurityScanRecoveryService.getActiveScanRecoveryStatus(
                    true
                );
                Integer selfHealedCount = SecurityScanRecoveryService.selfHealStaleScanLocksBeforeScanStart();

                System.assertEquals(1, status.locks.size());
                System.assertEquals('Unknown', status.locks[0].lockStateLabel);
                System.assertEquals(false, status.locks[0].recoverable);
                System.assert(
                    status.locks[0].reason.contains('could not be confirmed'),
                    'Unconfirmed async state must not be recoverable.'
                );
                System.assertEquals(0, selfHealedCount);
                System.assertEquals(
                    'Running',
                    [
                        SELECT ScanStatus__c
                        FROM Security_Scan__c
                        WHERE Id = :staleScan.Id
                        LIMIT 1
                    ]
                    .ScanStatus__c
                );
            } finally {
                SecurityScanRecoveryService.asyncJobGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void multipleActiveJobsOrLocksAreAmbiguous() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'recadm2'
        );

        System.runAs(adminUser) {
            SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

            try {
                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    true,
                    2
                );
                createScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-MULTI-JOBS',
                    'Stale scan lock.'
                );

                SecurityScanRecoveryService.ScanRecoveryStatus multiJobStatus = SecurityScanRecoveryService.getActiveScanRecoveryStatus(
                    true
                );

                System.assertEquals(
                    'Ambiguous',
                    multiJobStatus.locks[0].lockStateLabel
                );
                System.assert(
                    multiJobStatus.locks[0].reason.contains('Multiple active')
                );

                SecurityObservatoryTestAccess.updateRecord(
                    new Security_Scan__c(
                        Id = [
                            SELECT Id
                            FROM Security_Scan__c
                            WHERE CorrelationId__c LIKE 'SEC-MULTI-JOBS%'
                            LIMIT 1
                        ]
                        .Id,
                        ScanStatus__c = 'Failed'
                    )
                );

                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    true,
                    1
                );
                createScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-MULTI-LOCKS-A',
                    'First stale scan lock.'
                );
                createScan(
                    'Queued',
                    System.now().addMinutes(-30),
                    'SEC-MULTI-LOCKS-B',
                    'Second stale scan lock.'
                );

                SecurityScanRecoveryService.ScanRecoveryStatus multiLockStatus = SecurityScanRecoveryService.getActiveScanRecoveryStatus(
                    true
                );

                System.assertEquals(2, multiLockStatus.locks.size());
                for (
                    SecurityScanRecoveryService.ScanLockRow row : multiLockStatus.locks
                ) {
                    System.assertEquals('Ambiguous', row.lockStateLabel);
                    System.assertEquals(false, row.recoverable);
                    System.assert(
                        row.reason.contains('multiple scan locks'),
                        'One active job plus multiple locks must stay ambiguous.'
                    );
                }
            } finally {
                SecurityScanRecoveryService.asyncJobGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void safeDisplayNormalisesBlankAndLongValues() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'recadm2'
        );

        System.runAs(adminUser) {
            SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

            try {
                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    true,
                    0
                );
                Security_Scan__c blankScan = createScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-BLANK-SUMMARY',
                    null
                );
                SecurityObservatoryTestAccess.updateRecord(
                    new Security_Scan__c(Id = blankScan.Id, ScanType__c = null)
                );

                String longSummary = '';
                for (Integer index = 0; index < 270; index++) {
                    longSummary += 'x';
                }
                Security_Scan__c longSummaryScan = createScan(
                    'Queued',
                    System.now().addMinutes(-30),
                    'SEC-LONG-SUMMARY',
                    longSummary
                );
                Security_Scan__c ipSummaryScan = createScan(
                    'Queued',
                    System.now().addMinutes(-30),
                    'SEC-IP-SUMMARY',
                    ('Failed near ' +
                    SecurityIpTestInputs.IPV4 +
                    ' and ' +
                    SecurityIpTestInputs.IPV6 +
                    '.')
                );

                SecurityScanRecoveryService.ScanRecoveryStatus status = SecurityScanRecoveryService.getActiveScanRecoveryStatus(
                    true
                );
                Map<Id, Security_Scan__c> scansById = new Map<Id, Security_Scan__c>(
                    [
                        SELECT Id, Name
                        FROM Security_Scan__c
                        WHERE
                            Id IN :new Set<Id>{
                                blankScan.Id,
                                longSummaryScan.Id,
                                ipSummaryScan.Id
                            }
                    ]
                );

                for (
                    SecurityScanRecoveryService.ScanLockRow row : status.locks
                ) {
                    if (row.scanName == scansById.get(blankScan.Id).Name) {
                        System.assertEquals('Not captured', row.scanType);
                        System.assertEquals('Not captured', row.safeSummary);
                    }
                    if (
                        row.scanName == scansById.get(longSummaryScan.Id).Name
                    ) {
                        System.assertEquals(255, row.safeSummary.length());
                    }
                    if (row.scanName == scansById.get(ipSummaryScan.Id).Name) {
                        System.assertEquals(
                            false,
                            row.safeSummary.contains(SecurityIpTestInputs.IPV4)
                        );
                        System.assertEquals(
                            false,
                            row.safeSummary.contains(SecurityIpTestInputs.IPV6)
                        );
                    }
                }
            } finally {
                SecurityScanRecoveryService.asyncJobGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void staleCloseMarksFailedAndDoesNotDeleteEvidenceRows() {
        User managerUser = createRecoveryManagerUser('recmgr');
        SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

        try {
            SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                true,
                0
            );

            System.runAs(managerUser) {
                System.assertEquals(
                    true,
                    FeatureManagement.checkPermission('Security_Observatory_Admin_Access')
                );
                System.assertEquals(
                    true,
                    FeatureManagement.checkPermission('Security_Observatory_Manage_Settings')
                );
                Security_Scan__c staleScan = createScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-CLOSE-STALE',
                    'Stale scan lock.'
                );
                insertFinding(staleScan.Id);
                insertDetail(staleScan.Id);

                Test.startTest();
                SecurityScanRecoveryService.ScanRecoveryStatus result = SecurityScanRecoveryService.closeStaleScanLock(
                    staleScan.Name
                );
                Test.stopTest();

                Security_Scan__c updatedScan = [
                    SELECT
                        ScanStatus__c,
                        CompletedAt__c,
                        ErrorCount__c,
                        DurationMilliseconds__c,
                        Summary__c
                    FROM Security_Scan__c
                    WHERE Id = :staleScan.Id
                    LIMIT 1
                ];

                System.assertEquals('Failed', updatedScan.ScanStatus__c);
                System.assertNotEquals(null, updatedScan.CompletedAt__c);
                System.assertEquals(1, updatedScan.ErrorCount__c);
                System.assert(updatedScan.DurationMilliseconds__c > 0);
                System.assertEquals(
                    'Operator closed stale scan lock after no active scan job was found.',
                    updatedScan.Summary__c
                );
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Scan__c
                        WHERE Id = :staleScan.Id
                    ]
                );
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Finding__c
                        WHERE SecurityScan__c = :staleScan.Id
                    ]
                );
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE SecurityScan__c = :staleScan.Id
                    ]
                );
                System.assertEquals('Stale scan lock closed.', result.message);
            }
        } finally {
            SecurityScanRecoveryService.asyncJobGateway = originalGateway;
        }
    }

    @IsTest
    static void closeHandlesAlreadyClosedAndInvalidNamesSafely() {
        User managerUser = createRecoveryManagerUser('recdone');
        SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

        try {
            SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                true,
                0
            );

            System.runAs(managerUser) {
                Security_Scan__c scan = createScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-ALREADY-CLOSED',
                    'Stale scan lock.'
                );
                SecurityObservatoryTestAccess.updateRecord(
                    new Security_Scan__c(Id = scan.Id, ScanStatus__c = 'Failed')
                );

                SecurityScanRecoveryService.ScanRecoveryStatus alreadyClosedStatus = SecurityScanRecoveryService.closeStaleScanLock(
                    scan.Name
                );

                System.assertEquals(
                    'Scan lock is no longer queued or running.',
                    alreadyClosedStatus.message
                );

                assertCloseNameRejected('');
                assertCloseNameRejected(makeLongScanName());
            }
        } finally {
            SecurityScanRecoveryService.asyncJobGateway = originalGateway;
        }
    }

    @IsTest
    static void closePreservesExistingErrorCountAndHandlesMissingStartTime() {
        User managerUser = createRecoveryManagerUser('recerr');
        SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

        try {
            SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                true,
                0
            );

            System.runAs(managerUser) {
                Security_Scan__c staleScan = createScan(
                    'Queued',
                    null,
                    'SEC-NO-START',
                    'Stale queued lock.'
                );
                SecurityObservatoryTestAccess.updateRecord(
                    new Security_Scan__c(Id = staleScan.Id, ErrorCount__c = 2)
                );
                Test.setCreatedDate(staleScan.Id, System.now().addMinutes(-30));

                SecurityScanRecoveryService.closeStaleScanLock(staleScan.Name);

                Security_Scan__c updatedScan = [
                    SELECT ErrorCount__c, DurationMilliseconds__c
                    FROM Security_Scan__c
                    WHERE Id = :staleScan.Id
                    LIMIT 1
                ];

                System.assertEquals(2, updatedScan.ErrorCount__c);
                System.assertEquals(null, updatedScan.DurationMilliseconds__c);
            }
        } finally {
            SecurityScanRecoveryService.asyncJobGateway = originalGateway;
        }
    }

    @IsTest
    static void throwingAsyncGatewayKeepsRecoveryUnknown() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'recadm2'
        );

        System.runAs(adminUser) {
            SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

            try {
                SecurityScanRecoveryService.asyncJobGateway = new ThrowingAsyncJobGateway();
                createScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-GATEWAY-THROWS',
                    'Stale scan lock.'
                );

                SecurityScanRecoveryService.ScanRecoveryStatus status = SecurityScanRecoveryService.getActiveScanRecoveryStatus(
                    true
                );

                System.assertEquals(1, status.locks.size());
                System.assertEquals('Unknown', status.locks[0].lockStateLabel);
                System.assertEquals(false, status.locks[0].recoverable);
            } finally {
                SecurityScanRecoveryService.asyncJobGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void closeRechecksRecoverabilityBeforeUpdate() {
        User managerUser = createRecoveryManagerUser('recrchk');
        SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

        try {
            SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                true,
                1
            );

            System.runAs(managerUser) {
                Security_Scan__c staleScan = createScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-RECHECK',
                    'Stale-looking scan lock.'
                );
                Boolean caughtExpectedException = false;

                try {
                    SecurityScanRecoveryService.closeStaleScanLock(
                        staleScan.Name
                    );
                } catch (AuraHandledException expectedException) {
                    caughtExpectedException = true;
                }

                Security_Scan__c unchangedScan = [
                    SELECT ScanStatus__c
                    FROM Security_Scan__c
                    WHERE Id = :staleScan.Id
                    LIMIT 1
                ];

                System.assertEquals(true, caughtExpectedException);
                System.assertEquals('Running', unchangedScan.ScanStatus__c);
            }
        } finally {
            SecurityScanRecoveryService.asyncJobGateway = originalGateway;
        }
    }

    @IsTest
    static void viewerCannotCloseStaleLock() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'recvwr'
        );
        SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

        try {
            SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                true,
                0
            );

            System.runAs(viewerUser) {
                Security_Scan__c staleScan = createScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-VIEWER-DENIED',
                    'Stale scan lock.'
                );
                Boolean caughtExpectedException = false;

                try {
                    SecurityScanRecoveryService.closeStaleScanLock(
                        staleScan.Name
                    );
                } catch (AuraHandledException expectedException) {
                    caughtExpectedException = true;
                }

                System.assertEquals(true, caughtExpectedException);
            }
        } finally {
            SecurityScanRecoveryService.asyncJobGateway = originalGateway;
        }
    }

    @IsTest
    static void recoveryRequiresAdminAccessAndManageSettings() {
        User adminAccessOnly = createCapabilityFixtureUser(
            'recadmin',
            new Set<String>{ 'Security_Observatory_Admin_Access' }
        );
        User settingsOnly = createCapabilityFixtureUser(
            'recset',
            new Set<String>{ 'Security_Observatory_Manage_Settings' }
        );
        User bothCapabilities = createCapabilityFixtureUser(
            'recboth',
            new Set<String>{
                'Security_Observatory_Admin_Access',
                'Security_Observatory_Manage_Settings'
            }
        );
        Datetime staleStartedAt = System.now().addMinutes(
            -(SecurityScanRecoveryService.STALE_LOCK_THRESHOLD_MINUTES + 1)
        );
        StubAsyncJobGateway gateway = new StubAsyncJobGateway(true, 0);
        SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;
        try {
            SecurityScanRecoveryService.asyncJobGateway = gateway;
            System.runAs(adminAccessOnly) {
                System.assertEquals(
                    true,
                    FeatureManagement.checkPermission('Security_Observatory_Admin_Access')
                );
                System.assertEquals(
                    false,
                    FeatureManagement.checkPermission('Security_Observatory_Manage_Settings')
                );
                Security_Scan__c staleScan = createScan(
                    'Running',
                    staleStartedAt,
                    'SEC-REQ088-ADMIN-ONLY',
                    'Stale scan lock.'
                );
                Boolean denied = false;
                try {
                    SecurityScanRecoveryService.closeStaleScanLock(
                        staleScan.Name
                    );
                } catch (AuraHandledException expectedException) {
                    denied = true;
                }
                System.assertEquals(
                    true,
                    denied,
                    'Admin Access alone must be denied.'
                );
                Security_Scan__c unchangedScan = [
                    SELECT ScanStatus__c
                    FROM Security_Scan__c
                    WHERE Id = :staleScan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals('Running', unchangedScan.ScanStatus__c);
                System.assertEquals(
                    0,
                    gateway.invocationCount,
                    'Admin Access alone must be denied before checking async jobs.'
                );
            }
            System.runAs(settingsOnly) {
                System.assertEquals(
                    false,
                    FeatureManagement.checkPermission('Security_Observatory_Admin_Access')
                );
                System.assertEquals(
                    true,
                    FeatureManagement.checkPermission('Security_Observatory_Manage_Settings')
                );
                Security_Scan__c staleScan = createScan(
                    'Running',
                    staleStartedAt,
                    'SEC-REQ088-SETTINGS-ONLY',
                    'Stale scan lock.'
                );
                Boolean denied = false;
                try {
                    SecurityScanRecoveryService.closeStaleScanLock(
                        staleScan.Name
                    );
                } catch (AuraHandledException expectedException) {
                    denied = true;
                }
                System.assertEquals(
                    true,
                    denied,
                    'Manage Settings alone must be denied.'
                );
                Security_Scan__c unchangedScan = [
                    SELECT ScanStatus__c
                    FROM Security_Scan__c
                    WHERE Id = :staleScan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals('Running', unchangedScan.ScanStatus__c);
                System.assertEquals(
                    0,
                    gateway.invocationCount,
                    'Manage Settings alone must be denied before checking async jobs.'
                );
            }
            System.runAs(bothCapabilities) {
                System.assertEquals(
                    true,
                    FeatureManagement.checkPermission('Security_Observatory_Admin_Access')
                );
                System.assertEquals(
                    true,
                    FeatureManagement.checkPermission('Security_Observatory_Manage_Settings')
                );
                Security_Scan__c staleScan = createScan(
                    'Running',
                    staleStartedAt,
                    'SEC-REQ088-BOTH',
                    'Stale scan lock.'
                );
                SecurityScanRecoveryService.ScanRecoveryStatus result = SecurityScanRecoveryService.closeStaleScanLock(
                    staleScan.Name
                );
                Security_Scan__c updatedScan = [
                    SELECT
                        ScanStatus__c,
                        CompletedAt__c,
                        ErrorCount__c,
                        DurationMilliseconds__c,
                        Summary__c
                    FROM Security_Scan__c
                    WHERE Id = :staleScan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assert(
                    gateway.invocationCount >= 1,
                    'Both capabilities with the same CRUD/FLS fixture must reach recovery.'
                );
                System.assertEquals('Failed', updatedScan.ScanStatus__c);
                System.assertNotEquals(null, updatedScan.CompletedAt__c);
                System.assertEquals(1, updatedScan.ErrorCount__c);
                System.assert(updatedScan.DurationMilliseconds__c > 0);
                System.assertEquals(
                    'Operator closed stale scan lock after no active scan job was found.',
                    updatedScan.Summary__c
                );
                System.assertEquals(true, result.canManage);
                System.assertEquals('Stale scan lock closed.', result.message);
            }
        } finally {
            SecurityScanRecoveryService.asyncJobGateway = originalGateway;
        }
    }

    @IsTest
    static void selfHealingClosesStaleOrphanLockAndAllowsNewScan() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'recadm2'
        );

        System.runAs(adminUser) {
            SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

            try {
                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    true,
                    0
                );
                resetScannerTestData();
                Security_Scan__c staleScan = createScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-SELF-HEAL',
                    'Stale scan lock.'
                );
                SecurityScanService.canRunScanOverride = true;

                Test.startTest();
                SecurityScanService.ScanStartResult result = SecurityScanService.startManualScan(
                    new List<String>{ 'Connected Apps' }
                );
                Test.stopTest();

                Security_Scan__c updatedStaleScan = [
                    SELECT ScanStatus__c, Summary__c
                    FROM Security_Scan__c
                    WHERE Id = :staleScan.Id
                    LIMIT 1
                ];

                System.assertEquals('Failed', updatedStaleScan.ScanStatus__c);
                System.assertEquals(
                    'Operator closed stale scan lock after no active scan job was found.',
                    updatedStaleScan.Summary__c
                );
                System.assertNotEquals(null, result.scanNumber);
                System.assertNotEquals(staleScan.Id, result.scanId);
            } finally {
                SecurityScanService.canRunScanOverride = null;
                SecurityScanRecoveryService.asyncJobGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void selfHealingDoesNotCloseRecentOrActiveLocks() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'recadm2'
        );

        System.runAs(adminUser) {
            SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

            try {
                resetScannerTestData();
                Security_Scan__c recentScan = createScan(
                    'Running',
                    System.now().addMinutes(-2),
                    'SEC-RECENT-BLOCK',
                    'Recent scan lock.'
                );
                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    true,
                    0
                );
                SecurityScanService.canRunScanOverride = true;

                assertStartScanBlocked();

                Security_Scan__c unchangedRecentScan = [
                    SELECT ScanStatus__c
                    FROM Security_Scan__c
                    WHERE Id = :recentScan.Id
                    LIMIT 1
                ];

                System.assertEquals(
                    'Running',
                    unchangedRecentScan.ScanStatus__c
                );

                SecurityObservatoryTestAccess.updateRecord(
                    new Security_Scan__c(
                        Id = recentScan.Id,
                        ScanStatus__c = 'Failed'
                    )
                );

                Security_Scan__c activeScan = createScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-ACTIVE-BLOCK',
                    'Active scan lock.'
                );
                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    true,
                    1
                );

                assertStartScanBlocked();

                Security_Scan__c unchangedActiveScan = [
                    SELECT ScanStatus__c
                    FROM Security_Scan__c
                    WHERE Id = :activeScan.Id
                    LIMIT 1
                ];

                System.assertEquals(
                    'Running',
                    unchangedActiveScan.ScanStatus__c
                );
            } finally {
                SecurityScanService.canRunScanOverride = null;
                SecurityScanRecoveryService.asyncJobGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void manualRecoveryEnforcesFailedCapAndRetainsRecoveredNewestTree() {
        User managerUser = createRecoveryManagerUser('recmgr');
        SecurityScanRecoveryService.AsyncJobGateway originalAsyncGateway = SecurityScanRecoveryService.asyncJobGateway;

        try {
            SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                true,
                0
            );

            System.runAs(managerUser) {
                Security_Source_Org__c sourceOrg = createSourceOrg(
                    'rec-manual-000001',
                    'Recovery Manual Scope'
                );
                Security_Scan__c oldFailure = createScopedScan(
                    'Failed',
                    System.now().addDays(-1),
                    'SEC-RECOVERY-MANUAL-OLD',
                    sourceOrg,
                    System.now().addDays(-1)
                );
                insertFinding(oldFailure.Id);
                insertDetail(oldFailure.Id);
                Security_Scan__c staleScan = createScopedScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-RECOVERY-MANUAL-CURRENT',
                    sourceOrg,
                    null
                );

                SecurityScanRecoveryService.ScanRecoveryStatus result = SecurityScanRecoveryService.closeStaleScanLock(
                    staleScan.Name
                );

                Security_Scan__c recoveredScan = [
                    SELECT ScanStatus__c, CompletedAt__c, Summary__c
                    FROM Security_Scan__c
                    WHERE Id = :staleScan.Id
                ];
                System.assertEquals('Failed', recoveredScan.ScanStatus__c);
                System.assertNotEquals(null, recoveredScan.CompletedAt__c);
                System.assertEquals(
                    'Operator closed stale scan lock after no active scan job was found.',
                    recoveredScan.Summary__c
                );
                System.assertEquals('Stale scan lock closed.', result.message);
                System.assertEquals(1, countFailedScans(sourceOrg.Id));
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan__c
                        WHERE Id = :oldFailure.Id
                    ]
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Finding__c
                        WHERE SecurityScan__c = :oldFailure.Id
                    ]
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE SecurityScan__c = :oldFailure.Id
                    ]
                );
            }
        } finally {
            SecurityScanRecoveryService.asyncJobGateway = originalAsyncGateway;
        }
    }

    @IsTest
    static void selfHealingBulkRetentionUsesCanonicalTiePerSourceScope() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'recadm2'
        );
        System.runAs(adminUser) {
            SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

            try {
                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    true,
                    0
                );
                Security_Source_Org__c firstSource = createSourceOrg(
                    'rec-tie-000000001',
                    'Recovery Tie First'
                );
                Security_Source_Org__c secondSource = createSourceOrg(
                    'rec-tie-000000002',
                    'Recovery Tie Second'
                );
                createScopedScan(
                    'Failed',
                    System.now().addDays(-1),
                    'SEC-RECOVERY-TIE-FIRST-OLD',
                    firstSource,
                    System.now().addDays(-1)
                );
                Security_Scan__c firstRecovered = createScopedScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-RECOVERY-TIE-FIRST-A',
                    firstSource,
                    null
                );
                Security_Scan__c secondRecovered = createScopedScan(
                    'Queued',
                    System.now().addMinutes(-30),
                    'SEC-RECOVERY-TIE-FIRST-B',
                    firstSource,
                    null
                );
                createScopedScan(
                    'Failed',
                    System.now().addDays(-1),
                    'SEC-RECOVERY-TIE-SECOND-OLD',
                    secondSource,
                    System.now().addDays(-1)
                );
                Security_Scan__c thirdRecovered = createScopedScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-RECOVERY-TIE-SECOND-CURRENT',
                    secondSource,
                    null
                );
                Id expectedFirstRetainedId = String.valueOf(firstRecovered.Id)
                        .compareTo(String.valueOf(secondRecovered.Id)) > 0
                    ? firstRecovered.Id
                    : secondRecovered.Id;

                Integer recoveredCount = SecurityScanRecoveryService.selfHealStaleScanLocksBeforeScanStart();

                System.assertEquals(3, recoveredCount);
                System.assertEquals(1, countFailedScans(firstSource.Id));
                System.assertEquals(1, countFailedScans(secondSource.Id));
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Scan__c
                        WHERE
                            Id = :expectedFirstRetainedId
                            AND ScanStatus__c = 'Failed'
                    ]
                );
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Scan__c
                        WHERE
                            Id = :thirdRecovered.Id
                            AND ScanStatus__c = 'Failed'
                    ]
                );
            } finally {
                SecurityScanRecoveryService.asyncJobGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void selfHealingKeepsLookupAndLegacyScopesIsolated() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'recadm2'
        );
        System.runAs(adminUser) {
            SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

            try {
                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    true,
                    0
                );
                String sharedExternalScope = 'rec-shared-000001';
                Security_Source_Org__c lookupSource = createSourceOrg(
                    sharedExternalScope,
                    'Recovery Lookup Scope'
                );
                createScopedScan(
                    'Failed',
                    System.now().addDays(-1),
                    'SEC-RECOVERY-LOOKUP-OLD',
                    lookupSource,
                    System.now().addDays(-1)
                );
                Security_Scan__c lookupRecovered = createScopedScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-RECOVERY-LOOKUP-CURRENT',
                    lookupSource,
                    null
                );
                createLegacyScopedScan(
                    'Failed',
                    System.now().addDays(-1),
                    'SEC-RECOVERY-LEGACY-OLD',
                    sharedExternalScope,
                    System.now().addDays(-1)
                );
                Security_Scan__c legacyRecovered = createLegacyScopedScan(
                    'Queued',
                    System.now().addMinutes(-30),
                    'SEC-RECOVERY-LEGACY-CURRENT',
                    sharedExternalScope,
                    null
                );

                Integer recoveredCount = SecurityScanRecoveryService.selfHealStaleScanLocksBeforeScanStart();
                Set<Id> recoveredScanIds = new Set<Id>{
                    lookupRecovered.Id,
                    legacyRecovered.Id
                };

                System.assertEquals(2, recoveredCount);
                System.assertEquals(1, countFailedScans(lookupSource.Id));
                System.assertEquals(
                    1,
                    countLegacyFailedScans(sharedExternalScope)
                );
                System.assertEquals(
                    2,
                    [
                        SELECT COUNT()
                        FROM Security_Scan__c
                        WHERE Id IN :recoveredScanIds
                    ]
                );
            } finally {
                SecurityScanRecoveryService.asyncJobGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void cleanupRollbackLeavesRecoverySuccessfulAndFailed() {
        User managerUser = createRecoveryManagerUser('recmgr');
        SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

        try {
            SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                true,
                0
            );
            System.runAs(managerUser) {
                SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
                Security_Source_Org__c childSource = createSourceOrg(
                    'rec-child-0000001',
                    'Recovery Child Rollback'
                );
                Security_Scan__c childOldFailure = createScopedScan(
                    'Failed',
                    System.now().addDays(-1),
                    'SEC-RECOVERY-CHILD-OLD',
                    childSource,
                    System.now().addDays(-1)
                );
                insertDetail(childOldFailure.Id);
                insertFinding(childOldFailure.Id);
                Id failedFindingId = [
                    SELECT Id
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :childOldFailure.Id
                    LIMIT 1
                ]
                .Id;
                SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.put(
                    'Security_Finding__c',
                    new Set<Id>{ failedFindingId }
                );
                Security_Scan__c childRecovered = createScopedScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-RECOVERY-CHILD-CURRENT',
                    childSource,
                    null
                );

                SecurityScanRecoveryService.ScanRecoveryStatus childResult = SecurityScanRecoveryService.closeStaleScanLock(
                    childRecovered.Name
                );
                System.assertEquals(
                    'Stale scan lock closed.',
                    childResult.message
                );
                System.assertEquals(2, countFailedScans(childSource.Id));
                System.assertEquals(
                    'Failed',
                    [
                        SELECT ScanStatus__c
                        FROM Security_Scan__c
                        WHERE Id = :childRecovered.Id
                    ]
                    .ScanStatus__c
                );
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE SecurityScan__c = :childOldFailure.Id
                    ]
                );

                SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
                Security_Source_Org__c headerSource = createSourceOrg(
                    'rec-header-000001',
                    'Recovery Header Rollback'
                );
                Security_Scan__c headerOldFailure = createScopedScan(
                    'Failed',
                    System.now().addDays(-1),
                    'SEC-RECOVERY-HEADER-OLD',
                    headerSource,
                    System.now().addDays(-1)
                );
                insertDetail(headerOldFailure.Id);
                SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.put(
                    'Security_Scan__c',
                    new Set<Id>{ headerOldFailure.Id }
                );
                Security_Scan__c headerRecovered = createScopedScan(
                    'Queued',
                    System.now().addMinutes(-30),
                    'SEC-RECOVERY-HEADER-CURRENT',
                    headerSource,
                    null
                );

                SecurityScanRecoveryService.ScanRecoveryStatus headerResult = SecurityScanRecoveryService.closeStaleScanLock(
                    headerRecovered.Name
                );
                System.assertEquals(
                    'Stale scan lock closed.',
                    headerResult.message
                );
                System.assertEquals(2, countFailedScans(headerSource.Id));
                System.assertEquals(
                    'Failed',
                    [
                        SELECT ScanStatus__c
                        FROM Security_Scan__c
                        WHERE Id = :headerRecovered.Id
                    ]
                    .ScanStatus__c
                );
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE SecurityScan__c = :headerOldFailure.Id
                    ]
                );
            }
        } finally {
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
            SecurityScanRecoveryService.asyncJobGateway = originalGateway;
        }
    }

    @IsTest
    static void deferredCleanupPreservesRecoveryUnrelatedStatusesAndDurableRows() {
        User managerUser = createRecoveryManagerUser('recmgr');
        SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

        try {
            SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                true,
                0
            );
            System.runAs(managerUser) {
                Security_Source_Org__c sourceOrg = createSourceOrg(
                    'rec-defer-0000001',
                    'Recovery Deferred Scope'
                );
                Security_Scan__c oldFailure = createScopedScan(
                    'Failed',
                    System.now().addDays(-1),
                    'SEC-RECOVERY-DEFERRED-OLD',
                    sourceOrg,
                    System.now().addDays(-1)
                );
                insertDetail(oldFailure.Id);
                Security_Scan__c recoveredScan = createScopedScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-RECOVERY-DEFERRED-CURRENT',
                    sourceOrg,
                    null
                );
                Security_Scan__c completedScan = createScopedScan(
                    'Completed',
                    System.now().addDays(-2),
                    'SEC-RECOVERY-DEFERRED-COMPLETED',
                    sourceOrg,
                    System.now().addDays(-2)
                );
                Security_Scan__c recentQueuedScan = createScopedScan(
                    'Queued',
                    System.now().addMinutes(-2),
                    'SEC-RECOVERY-DEFERRED-QUEUED',
                    sourceOrg,
                    null
                );
                Security_Asset__c durableAsset = createDurableAsset(
                    'recovery-deferred-durable-asset'
                );
                Security_Asset_Source__c durableSource = createDurableAssetSource(
                    durableAsset.Id,
                    sourceOrg,
                    'recovery-deferred-durable-source'
                );

                SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = 1;
                try {
                    SecurityScanRecoveryService.ScanRecoveryStatus result = SecurityScanRecoveryService.closeStaleScanLock(
                        recoveredScan.Name
                    );
                    System.assertEquals(
                        'Stale scan lock closed.',
                        result.message
                    );
                    System.assertEquals(
                        'Deferred',
                        SecurityScanRetentionCleanupService.lastRuntimeRecoveryRetentionOutcomeForTest.state
                    );
                    System.assertEquals(2, countFailedScans(sourceOrg.Id));
                    Set<Id> unrelatedScanIds = new Set<Id>{
                        completedScan.Id,
                        recentQueuedScan.Id
                    };
                    System.assertEquals(
                        2,
                        [
                            SELECT COUNT()
                            FROM Security_Scan__c
                            WHERE Id IN :unrelatedScanIds
                        ]
                    );
                    System.assertEquals(
                        1,
                        [
                            SELECT COUNT()
                            FROM Security_Asset__c
                            WHERE Id = :durableAsset.Id
                        ]
                    );
                    System.assertEquals(
                        1,
                        [
                            SELECT COUNT()
                            FROM Security_Asset_Source__c
                            WHERE Id = :durableSource.Id
                        ]
                    );
                    System.assertEquals(
                        0,
                        [
                            SELECT COUNT()
                            FROM AsyncApexJob
                            WHERE
                                ApexClass.Name = 'SecurityScanAggressiveRetentionBatch'
                        ]
                    );
                } finally {
                    SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = null;
                }
            }
        } finally {
            SecurityScanRecoveryService.asyncJobGateway = originalGateway;
        }
    }

    @IsTest
    static void retentionGatewayRunsOnceAfterUpdateAndNeverChangesRecoveryTruth() {
        User managerUser = createRecoveryManagerUser('recmgr');
        SecurityScanRecoveryService.AsyncJobGateway originalAsyncGateway = SecurityScanRecoveryService.asyncJobGateway;
        SecurityScanRecoveryService.RecoveryRetentionGateway originalRetentionGateway = SecurityScanRecoveryService.recoveryRetentionGateway;

        try {
            SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                true,
                0
            );
            RecordingRecoveryRetentionGateway recordingGateway = new RecordingRecoveryRetentionGateway(
                true
            );
            SecurityScanRecoveryService.recoveryRetentionGateway = recordingGateway;
            System.runAs(managerUser) {
                Security_Scan__c staleScan = createScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-RECOVERY-GATEWAY',
                    'Stale scan lock.'
                );

                SecurityScanRecoveryService.ScanRecoveryStatus result = SecurityScanRecoveryService.closeStaleScanLock(
                    staleScan.Name
                );

                System.assertEquals('Stale scan lock closed.', result.message);
                System.assertEquals(1, recordingGateway.invocationCount);
                System.assertEquals(
                    new Set<Id>{ staleScan.Id },
                    recordingGateway.recoveredIds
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
            }
        } finally {
            SecurityScanRecoveryService.asyncJobGateway = originalAsyncGateway;
            SecurityScanRecoveryService.recoveryRetentionGateway = originalRetentionGateway;
        }
    }

    @IsTest
    static void updateFailureRecentAndActiveLocksDoNotInvokeRetention() {
        User managerUser = createRecoveryManagerUser('recmgr');
        SecurityScanRecoveryService.AsyncJobGateway originalAsyncGateway = SecurityScanRecoveryService.asyncJobGateway;
        SecurityScanRecoveryService.RecoveryRetentionGateway originalRetentionGateway = SecurityScanRecoveryService.recoveryRetentionGateway;
        RecordingRecoveryRetentionGateway recordingGateway = new RecordingRecoveryRetentionGateway(
            false
        );

        try {
            SecurityScanRecoveryService.recoveryRetentionGateway = recordingGateway;
            System.runAs(managerUser) {
                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    true,
                    0
                );
                Security_Scan__c recentScan = createScan(
                    'Running',
                    System.now().addMinutes(-2),
                    'SEC-RECOVERY-NO-CALL-RECENT',
                    'Recent scan lock.'
                );
                System.assertEquals(
                    0,
                    SecurityScanRecoveryService.selfHealStaleScanLocksBeforeScanStart()
                );
                System.assertEquals(0, recordingGateway.invocationCount);
                SecurityObservatoryTestAccess.updateRecord(
                    new Security_Scan__c(
                        Id = recentScan.Id,
                        ScanStatus__c = 'Failed'
                    )
                );

                Security_Scan__c activeScan = createScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-RECOVERY-NO-CALL-ACTIVE',
                    'Active scan lock.'
                );
                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    true,
                    1
                );
                System.assertEquals(
                    0,
                    SecurityScanRecoveryService.selfHealStaleScanLocksBeforeScanStart()
                );
                System.assertEquals(0, recordingGateway.invocationCount);
                SecurityObservatoryTestAccess.updateRecord(
                    new Security_Scan__c(
                        Id = activeScan.Id,
                        ScanStatus__c = 'Failed'
                    )
                );

                Security_Scan__c staleScan = createScan(
                    'Queued',
                    System.now().addMinutes(-30),
                    'SEC-RECOVERY-NO-CALL-UPDATE',
                    'Stale scan lock.'
                );
                SecurityScanRecoveryService.asyncJobGateway = new StubAsyncJobGateway(
                    true,
                    0
                );
                SecurityScanRecoveryService.forceRecoveryUpdateFailureForTest = true;
                System.assertEquals(
                    0,
                    SecurityScanRecoveryService.selfHealStaleScanLocksBeforeScanStart()
                );
                System.assertEquals(0, recordingGateway.invocationCount);
                System.assertEquals(
                    'Queued',
                    [
                        SELECT ScanStatus__c
                        FROM Security_Scan__c
                        WHERE Id = :staleScan.Id
                    ]
                    .ScanStatus__c
                );
            }
        } finally {
            SecurityScanRecoveryService.forceRecoveryUpdateFailureForTest = false;
            SecurityScanRecoveryService.asyncJobGateway = originalAsyncGateway;
            SecurityScanRecoveryService.recoveryRetentionGateway = originalRetentionGateway;
        }
    }

    @IsTest
    static void nullInternalGatewaysUseSafeDefaultsForRecovery() {
        User managerUser = createRecoveryManagerUser('recnull');
        SecurityScanRecoveryService.AsyncJobGateway originalAsyncGateway = SecurityScanRecoveryService.asyncJobGateway;
        SecurityScanRecoveryService.RecoveryRetentionGateway originalRetentionGateway = SecurityScanRecoveryService.recoveryRetentionGateway;

        try {
            SecurityScanRecoveryService.asyncJobGateway = null;
            SecurityScanRecoveryService.recoveryRetentionGateway = null;

            System.runAs(managerUser) {
                System.assertEquals(
                    0,
                    SecurityScanRecoveryService.selfHealStaleScanLocksBeforeScanStart()
                );
                Security_Scan__c staleScan = createScan(
                    'Running',
                    System.now().addMinutes(-30),
                    'SEC-RECOVERY-NULL-GATEWAYS',
                    'Stale scan lock.'
                );

                SecurityScanRecoveryService.ScanRecoveryStatus result = SecurityScanRecoveryService.closeStaleScanLock(
                    staleScan.Name
                );

                System.assertEquals('Stale scan lock closed.', result.message);
                System.assertEquals(
                    'Failed',
                    [
                        SELECT ScanStatus__c
                        FROM Security_Scan__c
                        WHERE Id = :staleScan.Id
                    ]
                    .ScanStatus__c
                );
            }
        } finally {
            SecurityScanRecoveryService.asyncJobGateway = originalAsyncGateway;
            SecurityScanRecoveryService.recoveryRetentionGateway = originalRetentionGateway;
        }
    }

    private static void assertStartScanBlocked() {
        Boolean caughtExpectedException = false;

        try {
            SecurityScanService.startManualScan(
                new List<String>{ 'Connected Apps' }
            );
        } catch (AuraHandledException expectedException) {
            caughtExpectedException = true;
        }

        System.assertEquals(
            true,
            caughtExpectedException,
            'The overlap guard must continue to block active or recent locks.'
        );
    }

    private static void assertCloseNameRejected(String scanName) {
        Boolean caughtExpectedException = false;

        try {
            SecurityScanRecoveryService.closeStaleScanLock(scanName);
        } catch (AuraHandledException expectedException) {
            caughtExpectedException = true;
        }

        System.assertEquals(true, caughtExpectedException);
    }

    private static String makeLongScanName() {
        String longName = '';
        for (Integer index = 0; index < 81; index++) {
            longName += 'S';
        }
        return longName;
    }

    private class StubAsyncJobGateway extends SecurityScanRecoveryService.AsyncJobGateway {
        Integer invocationCount = 0;
        private Boolean querySucceeded;
        private Integer activeJobCount;
        private Set<String> activeJobClassNames;

        StubAsyncJobGateway(Boolean querySucceeded, Integer activeJobCount) {
            this.querySucceeded = querySucceeded;
            this.activeJobCount = activeJobCount;
        }

        StubAsyncJobGateway(
            Boolean querySucceeded,
            Set<String> activeJobClassNames
        ) {
            this.querySucceeded = querySucceeded;
            this.activeJobClassNames = activeJobClassNames;
            this.activeJobCount = activeJobClassNames == null
                ? null
                : activeJobClassNames.size();
        }

        protected override SecurityScanRecoveryService.AsyncJobSnapshot getActiveScanLifecycleJobSnapshot() {
            invocationCount++;
            if (activeJobClassNames != null) {
                for (String activeJobClassName : activeJobClassNames) {
                    System.assert(
                        SecurityScanRecoveryService.ACTIVE_SCAN_JOB_CLASS_NAMES.contains(
                            activeJobClassName
                        ),
                        'Test stub must use an approved active scan lifecycle job class.'
                    );
                }
            }

            SecurityScanRecoveryService.AsyncJobSnapshot snapshot = new SecurityScanRecoveryService.AsyncJobSnapshot();
            snapshot.querySucceeded = querySucceeded;
            snapshot.activeJobCount = activeJobCount;
            return snapshot;
        }
    }

    private class ThrowingAsyncJobGateway extends SecurityScanRecoveryService.AsyncJobGateway {
        protected override SecurityScanRecoveryService.AsyncJobSnapshot getActiveScanLifecycleJobSnapshot() {
            throw new AuraHandledException('simulated async state failure');
        }
    }

    private class RecordingRecoveryRetentionGateway extends SecurityScanRecoveryService.RecoveryRetentionGateway {
        Integer invocationCount = 0;
        Set<Id> recoveredIds = new Set<Id>();
        Boolean throwFailure;

        RecordingRecoveryRetentionGateway(Boolean throwFailure) {
            this.throwFailure = throwFailure;
        }

        protected override SecurityScanRetentionCleanupService.RuntimeRetentionOutcome enforceAfterRecovery(
            Set<Id> recoveredFailedScanIds
        ) {
            invocationCount++;
            recoveredIds = recoveredFailedScanIds == null
                ? new Set<Id>()
                : new Set<Id>(recoveredFailedScanIds);
            if (throwFailure == true) {
                throw new RecoveryRetentionTestException(
                    'raw cleanup failure text'
                );
            }

            return new SecurityScanRetentionCleanupService.RuntimeRetentionOutcome();
        }
    }

    private class RecoveryRetentionTestException extends Exception {
    }

    private static Security_Scan__c createScan(
        String status,
        Datetime startedAt,
        String correlationId,
        String summary
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = status;
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = startedAt;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.CorrelationId__c = correlationId + '-' + Crypto.getRandomInteger();
        scan.Summary__c = summary;
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);

        return [
            SELECT
                Id,
                Name,
                ScanStatus__c,
                ScanType__c,
                CreatedDate,
                StartedAt__c,
                Summary__c,
                ErrorCount__c
            FROM Security_Scan__c
            WHERE Id = :scan.Id
            LIMIT 1
        ];
    }

    private static Security_Source_Org__c createSourceOrg(
        String orgId,
        String name
    ) {
        return SecurityObservatoryTestAccess.createSourceOrg(
            orgId,
            name,
            false
        );
    }

    private static Security_Scan__c createScopedScan(
        String status,
        Datetime startedAt,
        String correlationId,
        Security_Source_Org__c sourceOrg,
        Datetime completedAt
    ) {
        Security_Scan__c scan = createScan(
            status,
            startedAt,
            correlationId,
            'Recovery integration test scan.'
        );
        SecurityObservatoryTestAccess.updateRecord(
            new Security_Scan__c(
                Id = scan.Id,
                Source_Org__c = sourceOrg.Id,
                SourceOrgId__c = sourceOrg.Org_Id__c,
                CompletedAt__c = completedAt
            )
        );
        return queryRecoveryScan(scan.Id);
    }

    private static Security_Scan__c createLegacyScopedScan(
        String status,
        Datetime startedAt,
        String correlationId,
        String sourceOrgExternalId,
        Datetime completedAt
    ) {
        Security_Scan__c scan = createScan(
            status,
            startedAt,
            correlationId,
            'Recovery legacy integration test scan.'
        );
        SecurityObservatoryTestAccess.updateRecord(
            new Security_Scan__c(
                Id = scan.Id,
                Source_Org__c = null,
                SourceOrgId__c = sourceOrgExternalId,
                CompletedAt__c = completedAt
            )
        );
        return queryRecoveryScan(scan.Id);
    }

    private static Security_Scan__c queryRecoveryScan(Id scanId) {
        return [
            SELECT
                Id,
                Name,
                ScanStatus__c,
                Source_Org__c,
                SourceOrgId__c,
                StartedAt__c,
                CompletedAt__c,
                ErrorCount__c
            FROM Security_Scan__c
            WHERE Id = :scanId
        ];
    }

    private static Integer countFailedScans(Id sourceOrgId) {
        return [
            SELECT COUNT()
            FROM Security_Scan__c
            WHERE Source_Org__c = :sourceOrgId AND ScanStatus__c = 'Failed'
        ];
    }

    private static Integer countLegacyFailedScans(String sourceOrgExternalId) {
        return [
            SELECT COUNT()
            FROM Security_Scan__c
            WHERE
                Source_Org__c = NULL
                AND SourceOrgId__c = :sourceOrgExternalId
                AND ScanStatus__c = 'Failed'
        ];
    }

    private static Security_Asset__c createDurableAsset(String assetKey) {
        Security_Asset__c asset = new Security_Asset__c();
        asset.Name = 'Recovery Durable Asset';
        asset.AssetKey__c = assetKey;
        asset.AssetType__c = 'Connected App';
        asset.AssetStatus__c = 'Active';
        asset.RiskLevel__c = 'Unknown';
        asset.ExternalSystem__c = 'Salesforce';
        asset.AuthenticationType__c = 'OAuth 2.0';
        asset.PubliclyExposed__c = false;
        asset.FirstSeenAt__c = System.now();
        asset.LastSeenAt__c = System.now();
        asset.LastChangedAt__c = System.now();
        asset.CurrentSnapshotHash__c = assetKey + '.hash';
        SecurityObservatoryTestAccess.insertRecord(asset);
        return asset;
    }

    private static Security_Asset_Source__c createDurableAssetSource(
        Id assetId,
        Security_Source_Org__c sourceOrg,
        String sourceKey
    ) {
        Security_Asset_Source__c source = new Security_Asset_Source__c();
        source.SecurityAsset__c = assetId;
        source.AssetSourceKey__c = sourceKey;
        source.SourceOrgId__c = sourceOrg.Org_Id__c;
        source.SourceOrgName__c = sourceOrg.Name;
        source.SourceOrgType__c = sourceOrg.Org_Type__c;
        source.Source_Org__c = sourceOrg.Id;
        source.SourceType__c = 'Connected App';
        source.SourceObjectApiName__c = 'ConnectedApplication';
        source.SourceRecordId__c = 'recovery-durable-source';
        source.SourceRecordName__c = 'Recovery Durable Source';
        source.SourceStatus__c = 'Active';
        source.FirstSeenAt__c = System.now();
        source.LastSeenAt__c = System.now();
        source.LastChangedAt__c = System.now();
        source.SnapshotHash__c = sourceKey + '.hash';
        source.Evidence__c = 'Sanitised recovery durable source evidence.';
        source.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(source);
        return source;
    }

    private static void insertFinding(Id scanId) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.INFERRED
        );
        finding.SecurityScan__c = scanId;
        finding.ScanDate__c = Date.today();
        finding.FindingKey__c = 'recovery-test-finding';
        finding.FindingFingerprint__c =
            'recovery-test-finding-' + String.valueOf(scanId);
        finding.Title__c = 'Recovery test finding';
        finding.Category__c = 'Other';
        finding.Severity__c = 'Medium';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 1;
        finding.Evidence__c = 'Sanitised recovery test evidence.';
        finding.Recommendation__c = 'Review stale scan lifecycle status.';
        finding.SourceObjectApiName__c = 'Security_Scan__c';
        finding.SourceRecordName__c = 'Recovery test scan';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(finding);
    }

    private static void insertDetail(Id scanId) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scanId;
        detail.DetailKey__c = 'recovery-test-detail-' + String.valueOf(scanId);
        detail.Section__c = 'Scan Lifecycle';
        detail.MetricKey__c =
            'scan_lifecycle.stale_lock.' + String.valueOf(scanId);
        detail.DetailType__c = 'Stale Scan Lock';
        detail.SourceObjectApiName__c = 'Security_Scan__c';
        detail.SourceRecordName__c = 'Recovery test scan';
        detail.Status__c = 'Review required';
        detail.RiskLevel__c = 'Medium';
        detail.Count__c = 1;
        detail.SensitiveDataRedacted__c = true;
        detail.Evidence__c = 'Sanitised recovery test detail.';
        detail.Recommendation__c = 'Review stale scan lifecycle status.';
        detail.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(detail);
    }

    private static void resetScannerTestData() {
        SecurityScanService.canRunScanOverride = null;
        SecurityScanService.setupReadinessProvider = new ReadySetupReadinessProvider();
        SecurityScanStoragePreflightService.ScanCapacityDecision readyDecision = new SecurityScanStoragePreflightService.ScanCapacityDecision();
        readyDecision.state = SecurityScanStoragePreflightService.STATE_READY;
        readyDecision.message = 'Capacity available.';
        readyDecision.connectedAppRetentionLimit = 100;
        readyDecision.fixedScanRows = 524;
        SecurityScanService.storagePreflightDecisionOverride = readyDecision;
        SecurityScanQueueable.lastEnqueuedJobForTest = null;
        ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>();
        OAuthTokenScanner.testTokenRecords = new List<OAuthTokenScanner.TokenRecord>();
        UserSecurityScanner.testUserRecords = new List<UserSecurityScanner.UserRecord>();
        AuthSessionScanner.testSessionRecords = new List<AuthSessionScanner.SessionRecord>();
        LoginHistoryScanner.testLoginRecords = new List<LoginHistoryScanner.LoginRecord>();
        HealthCheckScanner.testHealthCheckData = new HealthCheckScanner.HealthCheckData();
        HealthCheckScanner.testHealthCheckData.score = 100;
        HealthCheckScanner.testHealthCheckData.risks = new List<HealthCheckScanner.RiskRecord>();
        HealthCheckScanner.forceAsyncCollectionForTest = false;
        CertificateScanner.testCertificateData = new CertificateScanner.CertificateData();
        CertificateScanner.testCertificateData.certificates = new List<CertificateScanner.CertificateRecord>();
        CertificateScanner.testCertificateData.selectedFields = new List<String>();
        CertificateScanner.forceAsyncCollectionForTest = false;
        NamedCredentialScanner.testNamedCredentialData = new NamedCredentialScanner.NamedCredentialData();
        NamedCredentialScanner.testNamedCredentialData.namedCredentials = new List<NamedCredentialScanner.NamedCredentialRecord>();
        NamedCredentialScanner.testNamedCredentialData.externalCredentials = new List<NamedCredentialScanner.ExternalCredentialRecord>();
        NamedCredentialScanner.testNamedCredentialData.selectedNamedCredentialFields = new List<String>();
        NamedCredentialScanner.testNamedCredentialData.selectedExternalCredentialFields = new List<String>();
        NamedCredentialScanner.forceAsyncCollectionForTest = false;
    }

    private class ReadySetupReadinessProvider extends SecurityScanService.SetupReadinessProvider {
        protected override Boolean hasEverReachedReadyForScanStart() {
            return true;
        }
    }

    private static User createRecoveryManagerUser(String aliasSeed) {
        return SecurityObservatoryTestAccess.createAdminUser(aliasSeed);
    }

    private static User createCapabilityFixtureUser(
        String aliasSeed,
        Set<String> permissionNames
    ) {
        User userRecord = SecurityObservatoryTestAccess.createStandardUser(
            aliasSeed
        );
        String uniqueToken = String.valueOf(Crypto.getRandomInteger()).replace(
            '-',
            'N'
        );
        PermissionSet fixturePermissionSet = new PermissionSet(
            Name = 'SO_Req088_Rec_' + uniqueToken,
            Label = 'SO REQ088 Recovery ' + uniqueToken
        );
        System.runAs(new User(Id = UserInfo.getUserId())) {
            insert fixturePermissionSet;
            String scanObjectName = Security_Scan__c.SObjectType.getDescribe().getName();
            insert new ObjectPermissions(
                ParentId = fixturePermissionSet.Id,
                SObjectType = scanObjectName,
                PermissionsRead = true,
                PermissionsEdit = true,
                PermissionsCreate = false,
                PermissionsDelete = false,
                PermissionsViewAllRecords = false,
                PermissionsModifyAllRecords = false
            );
            // Read the recovery queries' fields and edit only the recovery update's fields.
            // Name and CreatedDate access comes from object read access.
            Map<Schema.SObjectField, Boolean> recoveryFieldEdits = new Map<Schema.SObjectField, Boolean>{
                Security_Scan__c.ScanType__c => false,
                Security_Scan__c.StartedAt__c => false,
                Security_Scan__c.ScanStatus__c => true,
                Security_Scan__c.CompletedAt__c => true,
                Security_Scan__c.ErrorCount__c => true,
                Security_Scan__c.DurationMilliseconds__c => true,
                Security_Scan__c.Summary__c => true
            };
            List<FieldPermissions> recoveryFieldPermissions = new List<FieldPermissions>();
            for (Schema.SObjectField fieldToken : recoveryFieldEdits.keySet()) {
                recoveryFieldPermissions.add(
                    new FieldPermissions(
                        ParentId = fixturePermissionSet.Id,
                        SObjectType = scanObjectName,
                        Field = scanObjectName + '.' + fieldToken.getDescribe().getName(),
                        PermissionsRead = true,
                        PermissionsEdit = recoveryFieldEdits.get(fieldToken)
                    )
                );
            }
            insert recoveryFieldPermissions;
            List<SetupEntityAccess> capabilityGrants = new List<SetupEntityAccess>();
            for (CustomPermission capability : [
                SELECT Id
                FROM CustomPermission
                WHERE DeveloperName IN :permissionNames
            ]) {
                capabilityGrants.add(
                    new SetupEntityAccess(
                        ParentId = fixturePermissionSet.Id,
                        SetupEntityId = capability.Id
                    )
                );
            }
            System.assertEquals(permissionNames.size(), capabilityGrants.size());
            insert capabilityGrants;
            insert new PermissionSetAssignment(
                AssigneeId = userRecord.Id,
                PermissionSetId = fixturePermissionSet.Id
            );
        }
        return userRecord;
    }

    private static User createAdminUser(String aliasSeed) {
        return SecurityObservatoryTestAccess.createAdminUser(aliasSeed);
    }
}
