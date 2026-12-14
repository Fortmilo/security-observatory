@IsTest
private class SecurityScheduledScanServiceTest {
    @IsTest
    static void scheduleStatusIsDisabledByDefault() {
        StubSchedulerGateway stubGateway = new StubSchedulerGateway();
        SecurityScheduledScanService.SchedulerGateway originalGateway = SecurityScheduledScanService.schedulerGateway;
        User managerUser = createAdminUser('scheddis');

        try {
            SecurityScheduledScanService.schedulerGateway = stubGateway;
            System.runAs(managerUser) {
                SecurityScheduledScanService.ScheduleStatus status = SecurityScheduledScanService.getScheduleStatus(
                    true
                );

                System.assertEquals(false, status.enabled);
                System.assertEquals('Weekly', status.frequencyPreset);
                System.assertEquals('Disabled', status.statusLabel);
                System.assertEquals('Not Run', status.lastOutcome);
                System.assertEquals(null, status.nextRun);
                System.assertEquals(false, status.hasScheduledJob);
            }
        } finally {
            SecurityScheduledScanService.schedulerGateway = originalGateway;
        }
    }

    @IsTest
    static void freshScheduleInsertKeepsOrganisationSettingsInactive() {
        StubSchedulerGateway stubGateway = new StubSchedulerGateway();
        User managerUser = createScheduleManagerUser('schednew');
        SecurityScheduledScanService.SchedulerGateway originalGateway = SecurityScheduledScanService.schedulerGateway;

        try {
            SecurityScheduledScanService.schedulerGateway = stubGateway;
            System.runAs(managerUser) {
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Observatory_Config__c
                        WHERE Name = 'Default'
                    ]
                );

                SecurityScheduledScanService.ScheduleStatus savedStatus = SecurityScheduledScanService.enableOrUpdateSchedule(
                    'Weekly'
                );
                Security_Observatory_Config__c insertedConfig = [
                    SELECT
                        Active__c,
                        DefaultEvidenceLevel__c,
                        IntendedScanCadence__c,
                        RetentionCompletedScans__c,
                        MaxRetentionCompletedScans__c,
                        PreserveMonthlyBaseline__c,
                        AllowEverythingInProduction__c,
                        ScheduledScansEnabled__c,
                        ScheduledScanFrequency__c,
                        ScheduledScanLastErrorClass__c,
                        ScheduledScanLastMessage__c
                    FROM Security_Observatory_Config__c
                    WHERE Name = 'Default'
                    LIMIT 1
                ];

                System.assertEquals(false, insertedConfig.Active__c);
                System.assertNotEquals(
                    null,
                    insertedConfig.DefaultEvidenceLevel__c
                );
                System.assertNotEquals(
                    null,
                    insertedConfig.IntendedScanCadence__c
                );
                System.assert(
                    insertedConfig.RetentionCompletedScans__c >= 1 &&
                        insertedConfig.RetentionCompletedScans__c <= 10
                );
                System.assertEquals(
                    10,
                    insertedConfig.MaxRetentionCompletedScans__c
                );
                System.assertEquals(
                    true,
                    insertedConfig.ScheduledScansEnabled__c
                );
                System.assertEquals(
                    'Weekly',
                    insertedConfig.ScheduledScanFrequency__c
                );
                System.assertEquals(
                    'None',
                    insertedConfig.ScheduledScanLastErrorClass__c
                );
                System.assert(
                    insertedConfig.ScheduledScanLastMessage__c.contains(
                        'Scheduled scans enabled'
                    )
                );
                System.assertEquals(true, savedStatus.enabled);

                SecurityObservatorySettingsService.resetEffectiveSettingsCache();
                SecurityObservatorySettingsService.EffectiveSettings effectiveSettings = SecurityObservatorySettingsService.getEffectiveSettings();
                System.assertEquals(
                    false,
                    effectiveSettings.runtimeOverrideFound
                );
                System.assertNotEquals(
                    'Runtime override',
                    effectiveSettings.configurationSource
                );
                System.assertEquals(
                    insertedConfig.DefaultEvidenceLevel__c,
                    effectiveSettings.exposureLevel
                );
                System.assertEquals(
                    insertedConfig.RetentionCompletedScans__c,
                    effectiveSettings.retentionCompletedScans
                );

                SecurityObservatorySettingsService.AdminConfigurationView settingsView = SecurityObservatorySettingsService.getAdminConfigurationView();
                System.assertEquals(false, settingsView.runtimeOverrideFound);
                System.assertEquals(false, settingsView.configuredIsActive);
                System.assertNotEquals(
                    'Runtime override',
                    settingsView.configurationSource
                );

                SecurityScheduledScanService.ScheduleStatus reloadedStatus = SecurityScheduledScanService.getScheduleStatus(
                    true
                );
                System.assertEquals(true, reloadedStatus.enabled);
                System.assertEquals('Weekly', reloadedStatus.frequencyPreset);
                System.assertEquals('Enabled', reloadedStatus.statusLabel);
            }
        } finally {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityScheduledScanService.schedulerGateway = originalGateway;
        }
    }

    @IsTest
    static void enableWeeklyAndMonthlyPresetSchedulesNamedJob() {
        StubSchedulerGateway stubGateway = new StubSchedulerGateway();
        User managerUser = createScheduleManagerUser('schedmgr');
        SecurityScheduledScanService.SchedulerGateway originalGateway = SecurityScheduledScanService.schedulerGateway;

        try {
            SecurityScheduledScanService.schedulerGateway = stubGateway;
            System.runAs(managerUser) {
                SecurityScheduledScanService.ScheduleStatus weeklyStatus = SecurityScheduledScanService.enableOrUpdateSchedule(
                    'Weekly'
                );

                System.assertEquals(true, weeklyStatus.enabled);
                System.assertEquals('Weekly', weeklyStatus.frequencyPreset);
                System.assertEquals('Enabled', weeklyStatus.statusLabel);
                System.assertEquals(
                    '0 0 3 ? * SUN *',
                    stubGateway.lastCronExpression
                );
                System.assertEquals(1, stubGateway.scheduleCount);

                SecurityScheduledScanService.ScheduleStatus monthlyStatus = SecurityScheduledScanService.enableOrUpdateSchedule(
                    'Monthly'
                );

                System.assertEquals(true, monthlyStatus.enabled);
                System.assertEquals('Monthly', monthlyStatus.frequencyPreset);
                System.assertEquals(
                    '0 0 3 1 * ? *',
                    stubGateway.lastCronExpression
                );
                System.assertEquals(2, stubGateway.scheduleCount);
                System.assertEquals(
                    1,
                    stubGateway.abortCount,
                    'Updating the preset should abort the old named job before scheduling the replacement.'
                );
            }
        } finally {
            SecurityScheduledScanService.schedulerGateway = originalGateway;
        }
    }

    @IsTest
    static void invalidPresetIsRejectedWithoutScheduling() {
        StubSchedulerGateway stubGateway = new StubSchedulerGateway();
        User managerUser = createScheduleManagerUser('schedbad');
        SecurityScheduledScanService.SchedulerGateway originalGateway = SecurityScheduledScanService.schedulerGateway;

        try {
            SecurityScheduledScanService.schedulerGateway = stubGateway;
            Boolean caughtExpectedException = false;

            System.runAs(managerUser) {
                try {
                    SecurityScheduledScanService.enableOrUpdateSchedule(
                        'Daily'
                    );
                } catch (AuraHandledException expectedException) {
                    caughtExpectedException = true;
                }
            }

            System.assertEquals(true, caughtExpectedException);
            System.assertEquals(0, stubGateway.scheduleCount);
        } finally {
            SecurityScheduledScanService.schedulerGateway = originalGateway;
        }
    }

    @IsTest
    static void neverReadyInstallationCannotArmSchedule() {
        User managerUser = createAdminUser('schedgate');
        StubSchedulerGateway stubGateway = new StubSchedulerGateway();
        StubSetupReadinessProvider readinessProvider = new StubSetupReadinessProvider(
            false
        );
        SecurityScheduledScanService.SchedulerGateway originalSchedulerGateway = SecurityScheduledScanService.schedulerGateway;
        SecurityScanService.SetupReadinessProvider originalReadinessProvider = SecurityScanService.setupReadinessProvider;

        try {
            SecurityScheduledScanService.schedulerGateway = stubGateway;
            SecurityScanService.setupReadinessProvider = readinessProvider;
            Boolean blocked = false;
            String failureMessage;

            System.runAs(managerUser) {
                try {
                    SecurityScheduledScanService.enableOrUpdateSchedule(
                        'Weekly'
                    );
                } catch (AuraHandledException expectedException) {
                    blocked = true;
                    failureMessage = expectedException.getMessage();
                }
            }

            System.assertEquals(true, blocked);
            System.assertEquals(
                SecurityScanService.FIRST_RUN_SETUP_REQUIRED_MESSAGE,
                failureMessage
            );
            System.assertEquals(1, readinessProvider.invocationCount);
            System.assertEquals(0, stubGateway.scheduleCount);
            System.assertEquals(0, stubGateway.abortCount);
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Observatory_Config__c
                    WHERE Name = 'Default'
                ],
                'Setup-required schedule enablement must not arm a job or persist an enabled configuration.'
            );
        } finally {
            SecurityScheduledScanService.schedulerGateway = originalSchedulerGateway;
            SecurityScanService.setupReadinessProvider = originalReadinessProvider;
        }
    }

    @IsTest
    static void viewerCannotEnableSchedule() {
        StubSchedulerGateway stubGateway = new StubSchedulerGateway();
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'schedvwr'
        );
        SecurityScheduledScanService.SchedulerGateway originalGateway = SecurityScheduledScanService.schedulerGateway;

        try {
            SecurityScheduledScanService.schedulerGateway = stubGateway;
            Boolean caughtExpectedException = false;

            System.runAs(viewerUser) {
                try {
                    SecurityScheduledScanService.enableOrUpdateSchedule(
                        'Weekly'
                    );
                } catch (AuraHandledException expectedException) {
                    caughtExpectedException = true;
                }
            }

            System.assertEquals(true, caughtExpectedException);
            System.assertEquals(0, stubGateway.scheduleCount);
        } finally {
            SecurityScheduledScanService.schedulerGateway = originalGateway;
        }
    }

    @IsTest
    static void disableScheduleAbortsNamedJobAndKeepsLastRunState() {
        StubSchedulerGateway stubGateway = new StubSchedulerGateway();
        User managerUser = createScheduleManagerUser('scheddis');
        SecurityScheduledScanService.SchedulerGateway originalGateway = SecurityScheduledScanService.schedulerGateway;

        try {
            SecurityScheduledScanService.schedulerGateway = stubGateway;
            System.runAs(managerUser) {
                SecurityScheduledScanService.enableOrUpdateSchedule('Weekly');
                SecurityScheduledScanService.ScheduleStatus disabledStatus = SecurityScheduledScanService.disableSchedule();

                System.assertEquals(false, disabledStatus.enabled);
                System.assertEquals('Disabled', disabledStatus.statusLabel);
                System.assertEquals(false, disabledStatus.hasScheduledJob);
                System.assertEquals(
                    1,
                    stubGateway.abortCount,
                    'Disabling the schedule should abort the named scheduled job.'
                );
            }
        } finally {
            SecurityScheduledScanService.schedulerGateway = originalGateway;
        }
    }

    @IsTest
    static void financeCannotEnableScheduleThroughController() {
        StubSchedulerGateway stubGateway = new StubSchedulerGateway();
        User financeUser = SecurityObservatoryTestAccess.createFinanceReaderUser(
            'schedfin'
        );
        SecurityScheduledScanService.SchedulerGateway originalGateway = SecurityScheduledScanService.schedulerGateway;

        try {
            SecurityScheduledScanService.schedulerGateway = stubGateway;
            Boolean caughtExpectedException = false;

            System.runAs(financeUser) {
                try {
                    SecurityObservatoryController.enableScheduledScans(
                        'Weekly'
                    );
                } catch (AuraHandledException expectedException) {
                    caughtExpectedException = true;
                }
            }

            System.assertEquals(true, caughtExpectedException);
            System.assertEquals(0, stubGateway.scheduleCount);
        } finally {
            SecurityScheduledScanService.schedulerGateway = originalGateway;
        }
    }

    @IsTest
    static void schedulableEnqueuesExactlyOneScheduledStartQueueable() {
        User managerUser = createScheduleManagerUser('schedrun');

        System.runAs(managerUser) {
            createRuntimeConfig(true, 'Weekly');

            System.assertEquals(
                SecurityScanService.buildManualQueueableAsyncOptions()
                    .MaximumQueueableStackDepth + 1,
                SecurityScheduledScanSchedulable.buildStartQueueableAsyncOptions()
                    .MaximumQueueableStackDepth,
                'Scheduled root must allow its start Queueable, six scan Queueables, and the reachable failure marker.'
            );

            Integer initialScheduledScanCount = [
                SELECT COUNT()
                FROM Security_Scan__c
                WHERE ScanType__c = 'Scheduled'
            ];
            Integer calloutsBefore = Limits.getCallouts();
            Integer queueableJobsBefore = Limits.getQueueableJobs();

            new SecurityScheduledScanSchedulable().execute(null);

            System.assertEquals(
                calloutsBefore,
                Limits.getCallouts(),
                'The Schedulable must not perform storage preflight itself.'
            );
            System.assertEquals(
                queueableJobsBefore + 1,
                Limits.getQueueableJobs(),
                'The Schedulable must enqueue exactly one callout-capable scheduled-start job.'
            );
            System.assertEquals(
                initialScheduledScanCount,
                [
                    SELECT COUNT()
                    FROM Security_Scan__c
                    WHERE ScanType__c = 'Scheduled'
                ],
                'The Schedulable handoff must not create a scan directly.'
            );
        }
    }

    @IsTest
    static void scheduledStartQueueableInvokesExistingScheduledScanPath() {
        User managerUser = createScheduleManagerUser('schedstart');

        System.runAs(managerUser) {
            Security_Observatory_Config__c config = createRuntimeConfig(
                true,
                'Weekly'
            );
            StubStorageCapacityProvider capacityProvider = new StubStorageCapacityProvider(
                storageCapacity(5, 1)
            );
            SecurityScanService.ScanStartGateway originalGateway = SecurityScanService.scanStartGateway;
            CaptureEnqueuedScanGateway captureGateway = new CaptureEnqueuedScanGateway();

            try {
                SecurityScanStoragePreflightService.resetProviders();
                SecurityScanStoragePreflightService.sbsOutcomeRowReservationProvider = new ZeroSbsOutcomeRowReservationProvider();
                SecurityScanStoragePreflightService.storageCapacityProvider = capacityProvider;
                SecurityScheduledScanService.scheduledChecksRequestedForTest = new List<String>{
                    'Connected Apps'
                };
                SecurityScanService.scanStartGateway = captureGateway;

                Test.startTest();
                Integer calloutsBefore = Limits.getCallouts();

                new SecurityScheduledScanStartQueueable().execute(null);

                System.assertEquals(
                    calloutsBefore,
                    Limits.getCallouts(),
                    'Native OrgLimits-backed storage preflight must not consume a callout.'
                );
                System.assertEquals(
                    1,
                    capacityProvider.invocationCount,
                    'The scheduled-start Queueable must acquire native storage capacity exactly once.'
                );
                System.assertEquals(
                    1,
                    captureGateway.invocationCount,
                    'The scheduled-start Queueable must reach the existing scan enqueue path exactly once.'
                );
                System.assertNotEquals(
                    null,
                    captureGateway.scanId,
                    'The scan enqueue path must receive the created scheduled scan Id.'
                );
                System.assertEquals(
                    new List<String>{ 'connected_apps' },
                    captureGateway.scannerKeys,
                    'The scheduled-start Queueable must preserve exactly the Connected Apps scanner plan.'
                );
                System.assertEquals(
                    504,
                    captureGateway.connectedAppRetentionLimit,
                    'The scheduled-start Queueable must pass the native-capacity-derived Connected App retention limit to the scan enqueue path.'
                );

                List<Security_Scan__c> scheduledScans = [
                    SELECT Id, ScanType__c, ScanStatus__c
                    FROM Security_Scan__c
                    WHERE ScanType__c = 'Scheduled'
                ];

                System.assertEquals(
                    1,
                    scheduledScans.size(),
                    'The scheduled-start Queueable must create exactly one scheduled scan.'
                );
                Security_Scan__c scheduledScan = scheduledScans[0];
                System.assertEquals(captureGateway.scanId, scheduledScan.Id);
                System.assertEquals('Scheduled', scheduledScan.ScanType__c);
                System.assertEquals(
                    'Queued',
                    scheduledScan.ScanStatus__c,
                    'The start Queueable should leave execution to the normal scan Queueable.'
                );

                Security_Observatory_Config__c updatedConfig = [
                    SELECT
                        ScheduledScanLastOutcome__c,
                        ScheduledScanLastErrorClass__c,
                        ScheduledScanLastMessage__c
                    FROM Security_Observatory_Config__c
                    WHERE Id = :config.Id
                    LIMIT 1
                ];
                System.assertEquals(
                    'Queued',
                    updatedConfig.ScheduledScanLastOutcome__c
                );
                System.assertEquals(
                    'None',
                    updatedConfig.ScheduledScanLastErrorClass__c
                );
                System.assertEquals(
                    'Scheduled scan queued.',
                    updatedConfig.ScheduledScanLastMessage__c
                );

                Test.stopTest();
            } finally {
                SecurityScheduledScanService.scheduledChecksRequestedForTest = null;
                SecurityScanService.scanStartGateway = originalGateway;
                SecurityScanStoragePreflightService.resetProviders();
            }
        }
    }

    @IsTest
    static void neverReadyScheduledExecutionStopsBeforeRecoveryOrEvidence() {
        User managerUser = createAdminUser('schedfirst');

        System.runAs(managerUser) {
            Security_Observatory_Config__c config = createRuntimeConfig(
                true,
                'Weekly'
            );
            SecurityScanService.SetupReadinessProvider originalReadinessProvider = SecurityScanService.setupReadinessProvider;
            SecurityScanService.ScanStartGateway originalScanStartGateway = SecurityScanService.scanStartGateway;
            StubSetupReadinessProvider readinessProvider = new StubSetupReadinessProvider(
                false
            );
            ScheduledGateRecordingScanStartGateway recordingGateway = new ScheduledGateRecordingScanStartGateway();
            Integer initialScanCount = [SELECT COUNT() FROM Security_Scan__c];
            Integer initialEvidenceCount = countRetainedScanEvidenceRows();

            try {
                SecurityScanService.setupReadinessProvider = readinessProvider;
                SecurityScanService.scanStartGateway = recordingGateway;

                Test.startTest();
                SecurityScheduledScanService.ScheduleStatus status = SecurityScheduledScanService.runScheduledScan();
                Test.stopTest();

                System.assertEquals('Error', status.lastOutcome);
                System.assert(
                    status.message.contains(
                        'Complete Security Observatory setup'
                    )
                );
                System.assertEquals(1, readinessProvider.invocationCount);
                System.assertEquals(
                    0,
                    recordingGateway.callOrder.size(),
                    'A never-ready scheduled execution must not enter planning or stale-lock recovery.'
                );
                System.assertEquals(
                    initialScanCount,
                    [SELECT COUNT() FROM Security_Scan__c]
                );
                System.assertEquals(
                    initialEvidenceCount,
                    countRetainedScanEvidenceRows(),
                    'A never-ready scheduled execution must retain no scan evidence.'
                );

                Security_Observatory_Config__c updatedConfig = [
                    SELECT
                        ScheduledScanLastOutcome__c,
                        ScheduledScanLastErrorClass__c,
                        ScheduledScanLastMessage__c
                    FROM Security_Observatory_Config__c
                    WHERE Id = :config.Id
                    LIMIT 1
                ];
                System.assertEquals(
                    'Error',
                    updatedConfig.ScheduledScanLastOutcome__c
                );
                System.assertEquals(
                    'Error',
                    updatedConfig.ScheduledScanLastErrorClass__c
                );
                System.assertEquals(
                    'Complete Security Observatory setup and verify the Tooling connection before scheduled scans can run.',
                    updatedConfig.ScheduledScanLastMessage__c
                );
            } finally {
                SecurityScanService.setupReadinessProvider = originalReadinessProvider;
                SecurityScanService.scanStartGateway = originalScanStartGateway;
            }
        }
    }

    @IsTest
    static void scheduledStartInsufficientStorageDoesNotCreateScan() {
        User managerUser = createScheduleManagerUser('schedcap');

        System.runAs(managerUser) {
            Security_Observatory_Config__c config = createRuntimeConfig(
                true,
                'Weekly'
            );
            StubStorageCapacityProvider capacityProvider = new StubStorageCapacityProvider(
                storageCapacity(5, 4)
            );

            try {
                SecurityScanStoragePreflightService.resetProviders();
                SecurityScanStoragePreflightService.storageCapacityProvider = capacityProvider;
                SecurityScheduledScanService.scheduledChecksRequestedForTest = new List<String>{
                    'Connected Apps'
                };
                Test.startTest();
                Integer calloutsBefore = Limits.getCallouts();

                new SecurityScheduledScanStartQueueable().execute(null);

                System.assertEquals(
                    1,
                    capacityProvider.invocationCount,
                    'The insufficient-storage path must acquire native storage capacity exactly once.'
                );
                System.assertEquals(
                    calloutsBefore,
                    Limits.getCallouts(),
                    'The insufficient-storage path must not consume a callout.'
                );
                Test.stopTest();
            } finally {
                SecurityScheduledScanService.scheduledChecksRequestedForTest = null;
                SecurityScanStoragePreflightService.resetProviders();
            }

            assertScheduledCapacityFailure(config.Id);
        }
    }

    @IsTest
    static void scheduledStartUnavailableNativeCapacityFailsClosed() {
        User managerUser = createScheduleManagerUser('schedlim');

        System.runAs(managerUser) {
            Security_Observatory_Config__c config = createRuntimeConfig(
                true,
                'Weekly'
            );
            StubStorageCapacityProvider capacityProvider = new StubStorageCapacityProvider(
                null
            );

            try {
                SecurityScanStoragePreflightService.resetProviders();
                SecurityScanStoragePreflightService.storageCapacityProvider = capacityProvider;
                SecurityScheduledScanService.scheduledChecksRequestedForTest = new List<String>{
                    'Connected Apps'
                };
                Test.startTest();
                Integer calloutsBefore = Limits.getCallouts();

                new SecurityScheduledScanStartQueueable().execute(null);

                System.assertEquals(
                    1,
                    capacityProvider.invocationCount,
                    'The unavailable-capacity path must attempt native storage-capacity acquisition exactly once.'
                );
                System.assertEquals(
                    calloutsBefore,
                    Limits.getCallouts(),
                    'The unavailable-capacity path must not consume a callout.'
                );
                Test.stopTest();
            } finally {
                SecurityScheduledScanService.scheduledChecksRequestedForTest = null;
                SecurityScanStoragePreflightService.resetProviders();
            }

            assertScheduledCapacityFailure(config.Id);
        }
    }

    @IsTest
    static void scheduledOverlapSkipsWithoutCreatingDuplicateScan() {
        User managerUser = createScheduleManagerUser('schedovr');

        System.runAs(managerUser) {
            Security_Observatory_Config__c config = createRuntimeConfig(
                true,
                'Weekly'
            );
            createQueuedScan('SEC-SCHEDULE-OVERLAP');
            Integer initialScanCount = [SELECT COUNT() FROM Security_Scan__c];

            SecurityScheduledScanService.runScheduledScan();

            System.assertEquals(
                initialScanCount,
                [
                    SELECT COUNT()
                    FROM Security_Scan__c
                ]
            );

            Security_Observatory_Config__c updatedConfig = [
                SELECT
                    ScheduledScanLastOutcome__c,
                    ScheduledScanLastErrorClass__c,
                    ScheduledScanLastMessage__c
                FROM Security_Observatory_Config__c
                WHERE Id = :config.Id
                LIMIT 1
            ];

            System.assertEquals(
                'Skipped',
                updatedConfig.ScheduledScanLastOutcome__c
            );
            System.assertEquals(
                'Skipped',
                updatedConfig.ScheduledScanLastErrorClass__c
            );
            System.assert(
                updatedConfig.ScheduledScanLastMessage__c.contains(
                    'already queued or running'
                )
            );
        }
    }

    @IsTest
    static void scheduledRunSelfHealsStaleOrphanLockBeforeStarting() {
        User managerUser = createScheduleManagerUser('schedheal');
        SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

        try {
            SecurityScanRecoveryService.asyncJobGateway = new StubRecoveryAsyncJobGateway(
                true,
                0
            );

            System.runAs(managerUser) {
                createRuntimeConfig(true, 'Weekly');
                Security_Scan__c staleScan = createQueuedScan(
                    'SEC-SCHEDULE-STALE'
                );
                staleScan.StartedAt__c = System.now().addMinutes(-30);
                Database.update(staleScan, AccessLevel.SYSTEM_MODE);
                try {
                    SecurityScheduledScanService.scheduledChecksRequestedForTest = new List<String>{
                        'Connected Apps'
                    };
                    SecurityScanService.storagePreflightDecisionOverride = readyStorageDecision(
                        100
                    );

                    Test.startTest();
                    SecurityScheduledScanService.runScheduledScan();
                    Test.stopTest();
                } finally {
                    SecurityScheduledScanService.scheduledChecksRequestedForTest = null;
                    SecurityScanService.storagePreflightDecisionOverride = null;
                }

                Security_Scan__c updatedStaleScan = [
                    SELECT ScanStatus__c, Summary__c
                    FROM Security_Scan__c
                    WHERE Id = :staleScan.Id
                    LIMIT 1
                ];

                System.assertEquals('Failed', updatedStaleScan.ScanStatus__c);
                System.assert(
                    updatedStaleScan.Summary__c.contains(
                        'Operator closed stale scan lock'
                    )
                );
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Scan__c
                        WHERE ScanType__c = 'Scheduled'
                    ],
                    'The scheduled path should proceed after stale orphan recovery.'
                );
            }
        } finally {
            SecurityScanRecoveryService.asyncJobGateway = originalGateway;
        }
    }

    @IsTest
    static void dtoNeverExposesRawJobId() {
        StubSchedulerGateway stubGateway = new StubSchedulerGateway();
        User managerUser = createScheduleManagerUser('schedraw');
        SecurityScheduledScanService.SchedulerGateway originalGateway = SecurityScheduledScanService.schedulerGateway;

        try {
            SecurityScheduledScanService.schedulerGateway = stubGateway;
            System.runAs(managerUser) {
                SecurityScheduledScanService.ScheduleStatus status = SecurityScheduledScanService.enableOrUpdateSchedule(
                    'Weekly'
                );
                String serialisedStatus = JSON.serialize(status);

                System.assert(
                    !serialisedStatus.contains(stubGateway.lastJobId)
                );
                System.assert(!serialisedStatus.contains('CronExpression'));
                System.assertEquals(true, status.hasScheduledJob);
                System.assertNotEquals(null, status.nextRun);
            }
        } finally {
            SecurityScheduledScanService.schedulerGateway = originalGateway;
        }
    }

    @IsTest
    static void controllerScheduleStatusReportsEnabledJobMissingSafely() {
        StubSchedulerGateway stubGateway = new StubSchedulerGateway();
        User managerUser = createScheduleManagerUser('schedctl');
        SecurityScheduledScanService.SchedulerGateway originalGateway = SecurityScheduledScanService.schedulerGateway;

        try {
            SecurityScheduledScanService.schedulerGateway = stubGateway;
            System.runAs(managerUser) {
                Security_Observatory_Config__c config = createRuntimeConfig(
                    true,
                    'Weekly'
                );
                config.ScheduledScanLastRunAt__c = System.now().addDays(-3);
                config.ScheduledScanLastOutcome__c = 'Queued';
                config.ScheduledScanLastErrorClass__c = 'None';
                config.ScheduledScanLastMessage__c = 'Previous run queued.';
                Database.update(config, AccessLevel.SYSTEM_MODE);

                Security_Scan__c latestScheduledScan = createQueuedScan(
                    'SEC-SCHEDULE-LATEST'
                );
                latestScheduledScan.ScanType__c = 'Scheduled';
                latestScheduledScan.ScanStatus__c = 'Completed With Warnings';
                latestScheduledScan.StartedAt__c = System.now().addHours(-1);
                latestScheduledScan.Summary__c = 'access token should not be surfaced'; // sensitive-data-scan: ignore
                Database.update(latestScheduledScan, AccessLevel.SYSTEM_MODE);

                Test.startTest();
                SecurityScheduledScanService.ScheduleStatus status = SecurityObservatoryController.getScheduledScanStatus();
                Test.stopTest();

                System.assertEquals(true, status.enabled);
                System.assertEquals(false, status.hasScheduledJob);
                System.assertEquals(
                    'Enabled - job not found',
                    status.statusLabel
                );
                System.assertEquals(
                    'Completed With Warnings',
                    status.lastOutcome
                );
                System.assertEquals(
                    'Latest scheduled scan status is available.',
                    status.message
                );
                System.assert(
                    status.warningMessage.contains(
                        'scheduled Apex job was not found'
                    )
                );
                System.assertEquals(true, status.canManage);
            }
        } finally {
            SecurityScheduledScanService.schedulerGateway = originalGateway;
        }
    }

    @IsTest
    static void controllerEnableAndDisableScheduledScansDelegateToService() {
        StubSchedulerGateway stubGateway = new StubSchedulerGateway();
        User managerUser = createScheduleManagerUser('schedcud');
        SecurityScheduledScanService.SchedulerGateway originalGateway = SecurityScheduledScanService.schedulerGateway;

        try {
            SecurityScheduledScanService.schedulerGateway = stubGateway;
            System.runAs(managerUser) {
                Test.startTest();
                SecurityScheduledScanService.ScheduleStatus enabledStatus = SecurityObservatoryController.enableScheduledScans(
                    'Weekly'
                );
                SecurityScheduledScanService.ScheduleStatus disabledStatus = SecurityObservatoryController.disableScheduledScans();
                Test.stopTest();

                System.assertEquals(true, enabledStatus.enabled);
                System.assertEquals('Enabled', enabledStatus.statusLabel);
                System.assertEquals(false, disabledStatus.enabled);
                System.assertEquals('Disabled', disabledStatus.statusLabel);
                System.assertEquals(1, stubGateway.scheduleCount);
                System.assertEquals(1, stubGateway.abortCount);
            }
        } finally {
            SecurityScheduledScanService.schedulerGateway = originalGateway;
        }
    }

    @IsTest
    static void scheduledFailureRecordsSanitisedErrorClassification() {
        User managerUser = createScheduleManagerUser('schederr');

        System.runAs(managerUser) {
            createRuntimeConfig(true, 'Weekly');

            try {
                SecurityScheduledScanService.forceScheduledStartFailureForTest = true;
                SecurityScheduledScanService.runScheduledScan();
            } finally {
                SecurityScheduledScanService.forceScheduledStartFailureForTest = false;
            }

            Security_Observatory_Config__c updatedConfig = [
                SELECT
                    ScheduledScanLastOutcome__c,
                    ScheduledScanLastErrorClass__c,
                    ScheduledScanLastMessage__c
                FROM Security_Observatory_Config__c
                WHERE Name = 'Default'
                LIMIT 1
            ];

            System.assertEquals(
                'Error',
                updatedConfig.ScheduledScanLastOutcome__c
            );
            System.assertEquals(
                'Error',
                updatedConfig.ScheduledScanLastErrorClass__c
            );
            System.assertEquals(
                'Scheduled scan could not be queued safely.',
                updatedConfig.ScheduledScanLastMessage__c
            );
            System.assert(
                !updatedConfig.ScheduledScanLastMessage__c
                    .toLowerCase()
                    .contains('token')
            );
            System.assert(
                !updatedConfig.ScheduledScanLastMessage__c
                    .toLowerCase()
                    .contains('session')
            );
        }
    }

    @IsTest
    static void disabledAndRunScanPermissionLossRecordBoundedOutcomes() {
        User scheduleAdmin = createAdminUser('schedoff');
        Boolean originalCanRunScanOverride = SecurityScanService.canRunScanOverride;
        SecurityScanService.SetupReadinessProvider originalReadinessProvider = SecurityScanService.setupReadinessProvider;
        SecurityScanService.ScanStartGateway originalScanStartGateway = SecurityScanService.scanStartGateway;
        StubSetupReadinessProvider readinessProvider = new StubSetupReadinessProvider(
            false
        );
        ScheduledGateRecordingScanStartGateway recordingGateway = new ScheduledGateRecordingScanStartGateway();
        Id configId;

        try {
            System.runAs(scheduleAdmin) {
                Security_Observatory_Config__c config = createRuntimeConfig(
                    false,
                    'Weekly'
                );
                configId = config.Id;
                Integer initialScanCount = [
                    SELECT COUNT()
                    FROM Security_Scan__c
                ];

                SecurityScheduledScanService.ScheduleStatus disabledStatus = SecurityScheduledScanService.runScheduledScan();
                Security_Observatory_Config__c disabledConfig = [
                    SELECT
                        ScheduledScanLastOutcome__c,
                        ScheduledScanLastErrorClass__c,
                        ScheduledScanLastMessage__c
                    FROM Security_Observatory_Config__c
                    WHERE Id = :configId
                    LIMIT 1
                ];

                System.assertEquals(
                    'Skipped',
                    disabledConfig.ScheduledScanLastOutcome__c
                );
                System.assertEquals(
                    'Skipped',
                    disabledConfig.ScheduledScanLastErrorClass__c
                );
                System.assertEquals(
                    'Scheduled scans are disabled.',
                    disabledConfig.ScheduledScanLastMessage__c
                );
                System.assertEquals(false, disabledStatus.enabled);
                System.assertEquals(
                    initialScanCount,
                    [SELECT COUNT() FROM Security_Scan__c]
                );

                config.ScheduledScansEnabled__c = true;
                Database.update(config, AccessLevel.SYSTEM_MODE);
            }

            SecurityScanService.canRunScanOverride = false;
            SecurityScanService.setupReadinessProvider = readinessProvider;
            SecurityScanService.scanStartGateway = recordingGateway;
            System.runAs(scheduleAdmin) {
                Integer initialScanCount = [
                    SELECT COUNT()
                    FROM Security_Scan__c
                ];
                SecurityScheduledScanService.runScheduledScan();
                Security_Observatory_Config__c permissionLossConfig = [
                    SELECT
                        ScheduledScanLastOutcome__c,
                        ScheduledScanLastErrorClass__c,
                        ScheduledScanLastMessage__c
                    FROM Security_Observatory_Config__c
                    WHERE Id = :configId
                    LIMIT 1
                ];

                System.assertEquals(
                    'Error',
                    permissionLossConfig.ScheduledScanLastOutcome__c
                );
                System.assertEquals(
                    'Error',
                    permissionLossConfig.ScheduledScanLastErrorClass__c
                );
                System.assertEquals(
                    'Scheduled scan user no longer has scan execution permission.',
                    permissionLossConfig.ScheduledScanLastMessage__c
                );
                System.assertEquals(
                    initialScanCount,
                    [SELECT COUNT() FROM Security_Scan__c]
                );
                System.assertEquals(
                    0,
                    readinessProvider.invocationCount,
                    'Scheduled permission loss must be handled before readiness inspection.'
                );
                System.assertEquals(
                    0,
                    recordingGateway.callOrder.size(),
                    'Scheduled permission loss must be handled before stale-lock recovery.'
                );
            }
        } finally {
            SecurityScanService.canRunScanOverride = originalCanRunScanOverride;
            SecurityScanService.setupReadinessProvider = originalReadinessProvider;
            SecurityScanService.scanStartGateway = originalScanStartGateway;
        }
    }

    @IsTest
    static void scheduleAndAbortFailuresDoNotPersistFalseSuccess() {
        StubSchedulerGateway stubGateway = new StubSchedulerGateway();
        SecurityScheduledScanService.SchedulerGateway originalGateway = SecurityScheduledScanService.schedulerGateway;
        User managerUser = createScheduleManagerUser('schedgwf');

        try {
            SecurityScheduledScanService.schedulerGateway = stubGateway;
            System.runAs(managerUser) {
                stubGateway.failSchedule = true;
                Boolean scheduleFailureCaught = false;

                try {
                    SecurityScheduledScanService.enableOrUpdateSchedule(
                        'Weekly'
                    );
                } catch (AuraHandledException expectedException) {
                    scheduleFailureCaught = true;
                }

                System.assertEquals(true, scheduleFailureCaught);
                System.assertEquals(1, stubGateway.scheduleCount);
                System.assertEquals(0, stubGateway.jobs.size());
                System.assertEquals(
                    0,
                    [SELECT COUNT() FROM Security_Observatory_Config__c]
                );

                stubGateway.failSchedule = false;
                stubGateway.addJob(
                    '08e000000000099AAA',
                    'WAITING',
                    System.now().addDays(1)
                );
                stubGateway.failAbort = true;
                Boolean abortFailureCaught = false;

                try {
                    SecurityScheduledScanService.enableOrUpdateSchedule(
                        'Monthly'
                    );
                } catch (AuraHandledException expectedException) {
                    abortFailureCaught = true;
                }

                System.assertEquals(true, abortFailureCaught);
                System.assertEquals(1, stubGateway.abortCount);
                System.assertEquals(1, stubGateway.scheduleCount);
                System.assertEquals(1, stubGateway.jobs.size());
            }
        } finally {
            SecurityScheduledScanService.schedulerGateway = originalGateway;
        }
    }

    @IsTest
    static void postScheduleConfigFailureCleansUpJobBestEffort() {
        StubSchedulerGateway stubGateway = new StubSchedulerGateway();
        SecurityScheduledScanService.SchedulerGateway originalGateway = SecurityScheduledScanService.schedulerGateway;
        User managerUser = createScheduleManagerUser('schedcfg');

        try {
            SecurityScheduledScanService.schedulerGateway = stubGateway;
            System.runAs(managerUser) {
                createRuntimeConfig(false, 'Weekly');
                createRuntimeConfig(false, 'Monthly');
                Boolean configFailureCaught = false;

                try {
                    SecurityScheduledScanService.enableOrUpdateSchedule(
                        'Weekly'
                    );
                } catch (AuraHandledException expectedException) {
                    configFailureCaught = true;
                }

                System.assertEquals(true, configFailureCaught);
                System.assertEquals(1, stubGateway.scheduleCount);
                System.assertEquals(1, stubGateway.abortCount);
                System.assertEquals(0, stubGateway.jobs.size());

                stubGateway.failAbort = true;
                Boolean cleanupFailureCaught = false;

                try {
                    SecurityScheduledScanService.enableOrUpdateSchedule(
                        'Monthly'
                    );
                } catch (AuraHandledException expectedException) {
                    cleanupFailureCaught = true;
                }

                System.assertEquals(true, cleanupFailureCaught);
                System.assertEquals(2, stubGateway.scheduleCount);
                System.assertEquals(2, stubGateway.abortCount);
                System.assertEquals(
                    1,
                    stubGateway.jobs.size(),
                    'Best-effort cleanup must not mask the bounded configuration error when abort also fails.'
                );
            }
        } finally {
            SecurityScheduledScanService.schedulerGateway = originalGateway;
        }
    }

    @IsTest
    static void statusHandlesJobShapesRecencyAndSafeMessages() {
        StubSchedulerGateway stubGateway = new StubSchedulerGateway();
        SecurityScheduledScanService.SchedulerGateway originalGateway = SecurityScheduledScanService.schedulerGateway;
        User managerUser = createScheduleManagerUser('schedsts');

        try {
            SecurityScheduledScanService.schedulerGateway = stubGateway;
            stubGateway.jobs.add(null);
            stubGateway.addJob('08e000000000010AAA', null, null);
            stubGateway.addJob(
                '08e000000000011AAA',
                'COMPLETE',
                System.now().addDays(-1)
            );
            Datetime expectedNextRun = System.now().addDays(2);
            stubGateway.addJob(
                '08e000000000012AAA',
                'executing',
                expectedNextRun
            );

            System.runAs(managerUser) {
                Security_Observatory_Config__c config = createRuntimeConfig(
                    true,
                    null
                );
                Datetime configRun = System.now().addHours(-1);
                config.ScheduledScanLastRunAt__c = configRun;
                config.ScheduledScanLastOutcome__c = null;
                config.ScheduledScanLastErrorClass__c = null;
                config.ScheduledScanLastMessage__c = '<Config>\n message';
                Database.update(config, AccessLevel.SYSTEM_MODE);
                configRun = [
                    SELECT ScheduledScanLastRunAt__c
                    FROM Security_Observatory_Config__c
                    WHERE Id = :config.Id
                    LIMIT 1
                ]
                .ScheduledScanLastRunAt__c;

                Security_Scan__c scheduledScan = createQueuedScan(
                    'SEC-SCHEDULE-RECENCY'
                );
                scheduledScan.ScanType__c = 'Scheduled';
                scheduledScan.StartedAt__c = System.now().addHours(-2);
                scheduledScan.Summary__c = 'Older scheduled scan.';
                Database.update(scheduledScan, AccessLevel.SYSTEM_MODE);

                SecurityScheduledScanService.ScheduleStatus configStatus = SecurityScheduledScanService.getScheduleStatus(
                    true
                );
                System.assertEquals('Weekly', configStatus.frequencyPreset);
                System.assertEquals(configRun, configStatus.lastRun);
                System.assertEquals('Not Run', configStatus.lastOutcome);
                System.assertEquals(
                    'None',
                    configStatus.lastErrorClassification
                );
                System.assertEquals('Config message', configStatus.message);
                System.assertEquals(true, configStatus.hasScheduledJob);
                System.assertEquals(expectedNextRun, configStatus.nextRun);

                scheduledScan.StartedAt__c = System.now();
                scheduledScan.ScanStatus__c = null;
                scheduledScan.Summary__c = repeatText(
                    'Safe <scheduled> summary\n',
                    400
                );
                Database.update(scheduledScan, AccessLevel.SYSTEM_MODE);
                Datetime persistedStartedAt = [
                    SELECT StartedAt__c
                    FROM Security_Scan__c
                    WHERE Id = :scheduledScan.Id
                    LIMIT 1
                ]
                .StartedAt__c;

                SecurityScheduledScanService.ScheduleStatus scanStatus = SecurityScheduledScanService.getScheduleStatus(
                    true
                );
                System.assertEquals(persistedStartedAt, scanStatus.lastRun);
                System.assertEquals('Unknown', scanStatus.lastOutcome);
                System.assertEquals(255, scanStatus.message.length());
                System.assertEquals(false, scanStatus.message.contains('<'));
                System.assertEquals(false, scanStatus.message.contains('\n'));

                scheduledScan.Summary__c = 'Authorization bearer secret should fall back.'; // sensitive-data-scan: ignore
                Database.update(scheduledScan, AccessLevel.SYSTEM_MODE);
                SecurityScheduledScanService.ScheduleStatus sensitiveStatus = SecurityScheduledScanService.getScheduleStatus(
                    true
                );
                System.assertEquals(
                    'Latest scheduled scan status is available.',
                    sensitiveStatus.message
                );

                stubGateway.jobs.clear();
                stubGateway.addJob(
                    '08e000000000013AAA',
                    'DELETED',
                    System.now().addDays(3)
                );
                SecurityScheduledScanService.ScheduleStatus nonActiveStatus = SecurityScheduledScanService.getScheduleStatus(
                    true
                );
                System.assertEquals(false, nonActiveStatus.hasScheduledJob);
                System.assertEquals(null, nonActiveStatus.nextRun);
                System.assertEquals(
                    'Enabled - job not found',
                    nonActiveStatus.statusLabel
                );

                stubGateway.returnNullJobs = true;
                SecurityScheduledScanService.ScheduleStatus nullJobsStatus = SecurityScheduledScanService.getScheduleStatus(
                    false
                );
                System.assertEquals(false, nullJobsStatus.hasScheduledJob);
                System.assertEquals(false, nullJobsStatus.canManage);
            }
        } finally {
            SecurityScheduledScanService.schedulerGateway = originalGateway;
        }
    }

    private static void assertScheduledCapacityFailure(Id configId) {
        System.assertEquals(
            0,
            [
                SELECT COUNT()
                FROM Security_Scan__c
                WHERE ScanType__c = 'Scheduled'
            ],
            'A failed storage preflight must not create or queue a scan.'
        );
        Security_Observatory_Config__c updatedConfig = [
            SELECT
                ScheduledScanLastOutcome__c,
                ScheduledScanLastErrorClass__c,
                ScheduledScanLastMessage__c
            FROM Security_Observatory_Config__c
            WHERE Id = :configId
            LIMIT 1
        ];
        System.assertEquals('Error', updatedConfig.ScheduledScanLastOutcome__c);
        System.assertEquals(
            'Error',
            updatedConfig.ScheduledScanLastErrorClass__c
        );
        System.assertEquals(
            'Scheduled scan could not be queued safely.',
            updatedConfig.ScheduledScanLastMessage__c
        );
        System.assert(
            !updatedConfig.ScheduledScanLastMessage__c
                .toLowerCase()
                .contains('token')
        );
        System.assert(
            !updatedConfig.ScheduledScanLastMessage__c
                .toLowerCase()
                .contains('session')
        );
    }

    private static SecurityScanStoragePreflightService.ScanCapacityDecision readyStorageDecision(
        Integer connectedAppRetentionLimit
    ) {
        SecurityScanStoragePreflightService.ScanCapacityDecision decision = new SecurityScanStoragePreflightService.ScanCapacityDecision();
        decision.state = SecurityScanStoragePreflightService.STATE_READY;
        decision.message = 'Capacity available.';
        decision.connectedAppRetentionLimit = connectedAppRetentionLimit;
        decision.fixedScanRows = 524;
        return decision;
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

    private static SecurityScanStoragePreflightService.StorageCapacitySnapshot storageCapacity(
        Decimal maxStorageMb,
        Decimal usedStorageMb
    ) {
        SecurityScanStoragePreflightService.StorageCapacitySnapshot snapshot = new SecurityScanStoragePreflightService.StorageCapacitySnapshot();
        snapshot.maxStorageMb = maxStorageMb;
        snapshot.usedStorageMb = usedStorageMb;
        return snapshot;
    }

    private class StubStorageCapacityProvider extends SecurityScanStoragePreflightService.StorageCapacityProvider {
        private SecurityScanStoragePreflightService.StorageCapacitySnapshot snapshot;
        Integer invocationCount = 0;

        StubStorageCapacityProvider(
            SecurityScanStoragePreflightService.StorageCapacitySnapshot snapshot
        ) {
            this.snapshot = snapshot;
        }

        protected override SecurityScanStoragePreflightService.StorageCapacitySnapshot loadDataStorageCapacity() {
            invocationCount++;
            return snapshot;
        }
    }

    private class ZeroSbsOutcomeRowReservationProvider extends SecurityScanStoragePreflightService.SbsOutcomeRowReservationProvider {
        protected override Integer loadReservedOutcomeRows() {
            return 0;
        }
    }

    private class StubSetupReadinessProvider extends SecurityScanService.SetupReadinessProvider {
        private Boolean ready;
        Integer invocationCount = 0;

        StubSetupReadinessProvider(Boolean ready) {
            this.ready = ready;
        }

        protected override Boolean hasEverReachedReadyForScanStart() {
            invocationCount++;
            return ready;
        }
    }

    private class ScheduledGateRecordingScanStartGateway extends SecurityScanService.ScanStartGateway {
        List<String> callOrder = new List<String>();

        protected override List<String> buildScannerKeys(
            List<String> checksRequested
        ) {
            callOrder.add('plan');
            return super.buildScannerKeys(checksRequested);
        }

        protected override void selfHealStaleScanLocks() {
            callOrder.add('recovery');
            super.selfHealStaleScanLocks();
        }
    }

    private class CaptureEnqueuedScanGateway extends SecurityScanService.ScanStartGateway {
        Integer invocationCount = 0;
        Id scanId;
        List<String> scannerKeys = new List<String>();
        Integer connectedAppRetentionLimit;

        protected override void enqueueScan(
            Id currentScanId,
            List<String> currentScannerKeys,
            Integer currentConnectedAppRetentionLimit,
            Boolean scheduled
        ) {
            invocationCount++;
            scanId = currentScanId;
            scannerKeys = new List<String>(currentScannerKeys);
            connectedAppRetentionLimit = currentConnectedAppRetentionLimit;
        }
    }

    private class StubSchedulerGateway extends SecurityScheduledScanService.SchedulerGateway {
        Integer scheduleCount = 0;
        Integer abortCount = 0;
        String lastCronExpression;
        String lastJobId;
        Boolean failSchedule = false;
        Boolean failAbort = false;
        Boolean returnNullJobs = false;
        private List<SecurityScheduledScanService.ScheduledJobSnapshot> jobs = new List<SecurityScheduledScanService.ScheduledJobSnapshot>();

        protected override String scheduleJob(
            String jobName,
            String cronExpression
        ) {
            scheduleCount++;
            lastCronExpression = cronExpression;

            if (failSchedule) {
                throw new SecurityScheduledScanTestException(
                    ('raw schedule failure access token ' +
                    SecurityIpTestInputs.IPV4)
                );
            }

            lastJobId =
                '08e00000000000' +
                String.valueOf(scheduleCount) +
                'AAA';

            SecurityScheduledScanService.ScheduledJobSnapshot snapshot = new SecurityScheduledScanService.ScheduledJobSnapshot();
            snapshot.jobId = lastJobId;
            snapshot.nextFireTime = Datetime.now().addDays(7);
            snapshot.state = 'WAITING';
            snapshot.cronExpression = cronExpression;
            jobs.add(snapshot);
            return lastJobId;
        }

        protected override void abortJob(String jobId) {
            abortCount++;

            if (failAbort) {
                throw new SecurityScheduledScanTestException(
                    ('raw abort failure session id ' +
                    SecurityIpTestInputs.IPV4)
                );
            }

            List<SecurityScheduledScanService.ScheduledJobSnapshot> remaining = new List<SecurityScheduledScanService.ScheduledJobSnapshot>();

            for (SecurityScheduledScanService.ScheduledJobSnapshot job : jobs) {
                if (job.jobId != jobId) {
                    remaining.add(job);
                }
            }

            jobs = remaining;
        }

        protected override List<SecurityScheduledScanService.ScheduledJobSnapshot> getJobsByName(
            String jobName
        ) {
            if (returnNullJobs) {
                return null;
            }

            return new List<SecurityScheduledScanService.ScheduledJobSnapshot>(
                jobs
            );
        }

        void addJob(String jobId, String state, Datetime nextFireTime) {
            SecurityScheduledScanService.ScheduledJobSnapshot snapshot = new SecurityScheduledScanService.ScheduledJobSnapshot();
            snapshot.jobId = jobId;
            snapshot.state = state;
            snapshot.nextFireTime = nextFireTime;
            jobs.add(snapshot);
        }
    }

    private class SecurityScheduledScanTestException extends Exception {
    }

    private class StubRecoveryAsyncJobGateway extends SecurityScanRecoveryService.AsyncJobGateway {
        private Boolean querySucceeded;
        private Integer activeJobCount;

        StubRecoveryAsyncJobGateway(
            Boolean querySucceeded,
            Integer activeJobCount
        ) {
            this.querySucceeded = querySucceeded;
            this.activeJobCount = activeJobCount;
        }

        protected override SecurityScanRecoveryService.AsyncJobSnapshot getActiveScanLifecycleJobSnapshot() {
            SecurityScanRecoveryService.AsyncJobSnapshot snapshot = new SecurityScanRecoveryService.AsyncJobSnapshot();
            snapshot.querySucceeded = querySucceeded;
            snapshot.activeJobCount = activeJobCount;
            return snapshot;
        }
    }

    private static Security_Observatory_Config__c createRuntimeConfig(
        Boolean enabled,
        String frequencyPreset
    ) {
        Security_Observatory_Config__c config = new Security_Observatory_Config__c();
        config.Name = 'Default';
        config.Active__c = true;
        config.DefaultEvidenceLevel__c = 'TopIssues';
        config.IntendedScanCadence__c = 'Monthly';
        config.RetentionCompletedScans__c = 3;
        config.MaxRetentionCompletedScans__c = 10;
        config.PreserveMonthlyBaseline__c = true;
        config.AllowEverythingInProduction__c = false;
        config.ScheduledScansEnabled__c = enabled;
        config.ScheduledScanFrequency__c = frequencyPreset;
        Database.insert(config, AccessLevel.SYSTEM_MODE);
        return config;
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

    private static User createAdminUser(String aliasSeed) {
        return SecurityObservatoryTestAccess.createAdminUser(aliasSeed);
    }

    private static User createScheduleManagerUser(String aliasSeed) {
        SecurityScanService.setupReadinessProvider = new StubSetupReadinessProvider(
            true
        );
        return createAdminUser(aliasSeed);
    }

    private static String repeatText(String seed, Integer minimumLength) {
        String value = '';

        while (value.length() < minimumLength) {
            value += seed;
        }

        return value;
    }
}
