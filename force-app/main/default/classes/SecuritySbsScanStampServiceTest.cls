@IsTest
private class SecuritySbsScanStampServiceTest {
    private static final Datetime LOADED_AT = Datetime.newInstanceGmt(
        2026,
        6,
        29,
        14,
        30,
        0
    );

    @IsTest
    static void currentRegistryReservationUsesValidatedActualControlCount() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registryRecord = buildRegistryRecord(
                'SBS_SCAN_RESERVATION_VALID',
                'SBS 2026.1',
                true,
                'Current',
                LOADED_AT
            );
            registryRecord.Control_Count__c = 1;
            Database.insert(registryRecord, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(registryRecord.Id, 'SBS-VALID-CONTROL', true),
                AccessLevel.SYSTEM_MODE
            );

            System.assertEquals(
                1,
                SecuritySbsScanStampService.resolveCurrentControlOutcomeRowReservation()
            );
            System.assertEquals(
                1,
                SecuritySbsScanStampService.resolveStamp()
                    .controlOutcomeRowReservation
            );
            SecuritySbsScanStampService.ScanStamp stamp = SecuritySbsScanStampService.resolveStamp();
            System.assertEquals(
                1,
                SecuritySbsScanStampService.recheckStampedControlOutcomeRowReservation(
                    stamp
                )
            );
        }
    }

    @IsTest
    static void currentRegistryReservationFailsClosedOnMismatchAndInvalidCounts() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registryRecord = buildRegistryRecord(
                'SBS_SCAN_RESERVATION_MISMATCH',
                'SBS 2026.1',
                true,
                'Current',
                LOADED_AT
            );
            registryRecord.Control_Count__c = 2;
            Database.insert(registryRecord, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(registryRecord.Id, 'SBS-MISMATCH-CONTROL', true),
                AccessLevel.SYSTEM_MODE
            );

            System.assertEquals(
                SecuritySbsXmlParserService.MAX_CONTROL_COUNT,
                SecuritySbsScanStampService.resolveCurrentControlOutcomeRowReservation()
            );
            System.assertEquals(
                null,
                SecuritySbsScanStampService.normaliseBoundedControlCount(-1)
            );
            System.assertEquals(
                null,
                SecuritySbsScanStampService.normaliseBoundedControlCount(501)
            );
            System.assertEquals(
                500,
                SecuritySbsScanStampService.normaliseBoundedControlCount(500)
            );
        }
    }

    @IsTest
    static void enabledStampWithoutRegistryBindingFailsClosed() {
        SecuritySbsScanStampService.ScanStamp stamp = new SecuritySbsScanStampService.ScanStamp();
        stamp.enabledForRun = true;
        stamp.registryId = null;

        System.assertEquals(
            SecuritySbsXmlParserService.MAX_CONTROL_COUNT,
            SecuritySbsScanStampService.recheckStampedControlOutcomeRowReservation(
                stamp
            ),
            'An enabled stamp without its retained registry binding must reserve the full 500-row writer maximum.'
        );
    }

    @IsTest
    static void manualScanStampsSingleCurrentRegistry() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'sbsop'
        );

        System.runAs(operatorUser) {
            resetScannerFixtures();
            Database.insert(
                buildRegistryRecord(
                    'SBS_SCAN_STAMP_CURRENT',
                    'SBS 2026.1',
                    true,
                    'Current',
                    LOADED_AT
                ),
                AccessLevel.SYSTEM_MODE
            );
            SecurityScanService.canRunScanOverride = true;
            configureReadyStoragePreflight();

            try {
                Test.startTest();
                SecurityScanService.ScanStartResult result = SecurityScanService.startManualScan(
                    new List<String>{ 'Connected Apps' }
                );
                Test.stopTest();

                Security_Scan__c scanRecord = readScan(result.scanId);
                assertOverlayStamp(scanRecord);
                assertStampDoesNotContainUnsafeDetail(scanRecord);
            } finally {
                SecurityScanService.canRunScanOverride = null;
                SecurityScanService.storagePreflightDecisionOverride = null;
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void scheduledScanUsesSameSingleCurrentRegistryStamp() {
        User managerUser = SecurityObservatoryTestAccess.createScheduleManagerUser(
            'sbsstmp'
        );
        resetScannerFixtures();
        Database.insert(
            buildRegistryRecord(
                'SBS_SCAN_STAMP_SCHEDULED',
                'SBS 2026.1',
                true,
                'Current',
                LOADED_AT
            ),
            AccessLevel.SYSTEM_MODE
        );

        System.runAs(managerUser) {
            SecurityScanService.canRunScanOverride = true;
            configureReadyStoragePreflight();
            SecurityScheduledScanService.scheduledChecksRequestedForTest = new List<String>{
                'Connected Apps'
            };

            try {
                createRuntimeConfig(true, 'Weekly');

                Test.startTest();
                SecurityScheduledScanService.runScheduledScan();
                Test.stopTest();

                Security_Scan__c scanRecord = readLatestScheduledScan();
                System.assertEquals('Scheduled', scanRecord.ScanType__c);
                assertOverlayStamp(scanRecord);
                assertStampDoesNotContainUnsafeDetail(scanRecord);
            } finally {
                SecurityScheduledScanService.scheduledChecksRequestedForTest = null;
                SecurityScanService.canRunScanOverride = null;
                SecurityScanService.storagePreflightDecisionOverride = null;
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void noCurrentRegistryStampsNativeOnly() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'sbsop'
        );

        System.runAs(operatorUser) {
            resetScannerFixtures();
            SecurityScanService.canRunScanOverride = true;
            configureReadyStoragePreflight();

            try {
                System.assertEquals(
                    0,
                    SecuritySbsScanStampService.resolveCurrentControlOutcomeRowReservation()
                );
                Test.startTest();
                SecurityScanService.ScanStartResult result = SecurityScanService.startManualScan(
                    new List<String>{ 'Connected Apps' }
                );
                Test.stopTest();

                assertNativeOnlyStamp(readScan(result.scanId));
            } finally {
                SecurityScanService.canRunScanOverride = null;
                SecurityScanService.storagePreflightDecisionOverride = null;
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void registryConflictStampsNativeOnly() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'sbsop'
        );

        System.runAs(operatorUser) {
            resetScannerFixtures();
            Database.insert(
                new List<Security_SBS_Registry__c>{
                    buildRegistryRecord(
                        'SBS_SCAN_STAMP_CONFLICT_A',
                        'SBS 2026.1',
                        true,
                        'Current',
                        LOADED_AT
                    ),
                    buildRegistryRecord(
                        'SBS_SCAN_STAMP_CONFLICT_B',
                        'SBS 2026.2',
                        true,
                        'Current',
                        LOADED_AT
                    )
                },
                AccessLevel.SYSTEM_MODE
            );
            SecurityScanService.canRunScanOverride = true;
            configureReadyStoragePreflight();

            try {
                Test.startTest();
                SecurityScanService.ScanStartResult result = SecurityScanService.startManualScan(
                    new List<String>{ 'Connected Apps' }
                );
                Test.stopTest();

                assertNativeOnlyStamp(readScan(result.scanId));
            } finally {
                SecurityScanService.canRunScanOverride = null;
                SecurityScanService.storagePreflightDecisionOverride = null;
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void resolverFailureStampsNativeOnly() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'sbsop'
        );

        System.runAs(operatorUser) {
            resetScannerFixtures();
            Database.insert(
                buildRegistryRecord(
                    'SBS_SCAN_STAMP_FORCED_FAILURE',
                    'SBS 2026.1',
                    true,
                    'Current',
                    LOADED_AT
                ),
                AccessLevel.SYSTEM_MODE
            );
            SecuritySbsScanStampService.forceResolverFailureForTest = true;
            SecurityScanService.canRunScanOverride = true;
            configureReadyStoragePreflight();

            try {
                Test.startTest();
                SecurityScanService.ScanStartResult result = SecurityScanService.startManualScan(
                    new List<String>{ 'Connected Apps' }
                );
                Test.stopTest();

                assertNativeOnlyStamp(readScan(result.scanId));
            } finally {
                SecuritySbsScanStampService.forceResolverFailureForTest = false;
                SecurityScanService.canRunScanOverride = null;
                SecurityScanService.storagePreflightDecisionOverride = null;
                resetScannerFixtures();
            }
        }
    }

    @IsTest
    static void unsafeRegistryStampTextStaysNativeOnly() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'sbsop'
        );

        System.runAs(operatorUser) {
            resetScannerFixtures();
            Database.insert(
                buildRegistryRecord(
                    'SBS_SCAN_STAMP_UNSAFE',
                    'SBS ' + 'raw ' + 'xml ' + 'private ' + 'key',
                    true,
                    'Current',
                    LOADED_AT
                ),
                AccessLevel.SYSTEM_MODE
            );
            SecurityScanService.canRunScanOverride = true;
            configureReadyStoragePreflight();

            try {
                Test.startTest();
                SecurityScanService.ScanStartResult result = SecurityScanService.startManualScan(
                    new List<String>{ 'Connected Apps' }
                );
                Test.stopTest();

                Security_Scan__c scanRecord = readScan(result.scanId);
                assertNativeOnlyStamp(scanRecord);
                assertStampDoesNotContainUnsafeDetail(scanRecord);
            } finally {
                SecurityScanService.canRunScanOverride = null;
                SecurityScanService.storagePreflightDecisionOverride = null;
                resetScannerFixtures();
            }
        }
    }

    private static Security_Scan__c readScan(Id scanId) {
        return [
            SELECT
                Id,
                ScanType__c,
                SBS_Enabled_For_Run__c,
                SBS_Overlay_Mode__c,
                SBS_Registry_Key__c,
                SBS_Registry_Version__c,
                SBS_Registry_Loaded_At__c,
                SBS_Mapping_Revision__c
            FROM Security_Scan__c
            WHERE Id = :scanId
            WITH USER_MODE
            LIMIT 1
        ];
    }

    private static Security_Scan__c readLatestScheduledScan() {
        return [
            SELECT
                Id,
                ScanType__c,
                SBS_Enabled_For_Run__c,
                SBS_Overlay_Mode__c,
                SBS_Registry_Key__c,
                SBS_Registry_Version__c,
                SBS_Registry_Loaded_At__c,
                SBS_Mapping_Revision__c
            FROM Security_Scan__c
            WHERE ScanType__c = 'Scheduled'
            WITH USER_MODE
            ORDER BY CreatedDate DESC
            LIMIT 1
        ];
    }

    private static void assertOverlayStamp(Security_Scan__c scanRecord) {
        System.assertEquals(true, scanRecord.SBS_Enabled_For_Run__c);
        System.assertEquals(
            SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
            scanRecord.SBS_Overlay_Mode__c
        );
        System.assert(
            scanRecord.SBS_Registry_Key__c.startsWith('SBS_SCAN_STAMP_')
        );
        System.assertEquals('SBS 2026.1', scanRecord.SBS_Registry_Version__c);
        System.assertEquals(LOADED_AT, scanRecord.SBS_Registry_Loaded_At__c);
        System.assertEquals(1, scanRecord.SBS_Mapping_Revision__c);
    }

    private static void assertNativeOnlyStamp(Security_Scan__c scanRecord) {
        System.assertEquals(false, scanRecord.SBS_Enabled_For_Run__c);
        System.assertEquals(
            SecuritySbsScanStampService.OVERLAY_MODE_NATIVE_ONLY,
            scanRecord.SBS_Overlay_Mode__c
        );
        System.assertEquals(null, scanRecord.SBS_Registry_Key__c);
        System.assertEquals(null, scanRecord.SBS_Registry_Version__c);
        System.assertEquals(null, scanRecord.SBS_Registry_Loaded_At__c);
        System.assertEquals(null, scanRecord.SBS_Mapping_Revision__c);
    }

    private static void assertStampDoesNotContainUnsafeDetail(
        Security_Scan__c scanRecord
    ) {
        String flattened = String.join(
                new List<String>{
                    String.valueOf(scanRecord.SBS_Enabled_For_Run__c),
                    valueOrBlank(scanRecord.SBS_Overlay_Mode__c),
                    valueOrBlank(scanRecord.SBS_Registry_Key__c),
                    valueOrBlank(scanRecord.SBS_Registry_Version__c),
                    String.valueOf(scanRecord.SBS_Registry_Loaded_At__c),
                    String.valueOf(scanRecord.SBS_Mapping_Revision__c)
                },
                '|'
            )
            .toLowerCase();

        for (
            String forbiddenFragment : new List<String>{
                '<xml',
                'raw xml',
                'guidance prose',
                'audit procedure',
                'access ' + 'token',
                'refresh ' + 'token',
                'session id',
                'session_id',
                'authorization',
                'bearer ',
                'password',
                'secret',
                'private ' + 'key',
                'certificate body',
                'raw ip',
                'remedi' + 'ation',
                'enforce' + 'ment'
            }
        ) {
            System.assertEquals(
                false,
                flattened.contains(forbiddenFragment),
                'SBS scan stamp fields must not contain unsafe detail.'
            );
        }
    }

    private static String valueOrBlank(String value) {
        return value == null ? '' : value;
    }

    private static Security_SBS_Registry__c buildRegistryRecord(
        String registryKey,
        String versionLabel,
        Boolean isCurrent,
        String status,
        Datetime loadedAt
    ) {
        Security_SBS_Registry__c registryRecord = new Security_SBS_Registry__c();
        registryRecord.Name = registryKey;
        registryRecord.Registry_Key__c = registryKey;
        registryRecord.Version_Label__c = versionLabel;
        registryRecord.Source_Label__c = 'Stamp fixture';
        registryRecord.Is_Current__c = isCurrent;
        registryRecord.Status__c = status;
        registryRecord.Loaded_At__c = loadedAt;
        registryRecord.Control_Count__c = 0;
        registryRecord.Mapping_Revision__c = 1;
        return registryRecord;
    }

    private static Security_SBS_Control__c buildControl(
        Id registryId,
        String controlKey,
        Boolean active
    ) {
        return new Security_SBS_Control__c(
            Name = controlKey,
            Registry__c = registryId,
            Registry_Control_Key__c = controlKey,
            Control_Key__c = controlKey,
            Control_Title__c = 'Reservation control',
            Domain_Label__c = 'Reservation domain',
            Category_Label__c = 'Reservation category',
            Coverage_Status__c = SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
            Display_Order__c = 1,
            Is_Active__c = active
        );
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

    private static void resetScannerFixtures() {
        SecurityScanService.setupReadinessProvider = new ReadySetupReadinessProvider();
        SecurityScanQueueable.lastEnqueuedJobForTest = null;
        ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>();
    }

    private class ReadySetupReadinessProvider extends SecurityScanService.SetupReadinessProvider {
        protected override Boolean hasEverReachedReadyForScanStart() {
            return true;
        }
    }

    private static void configureReadyStoragePreflight() {
        SecurityScanStoragePreflightService.ScanCapacityDecision decision = new SecurityScanStoragePreflightService.ScanCapacityDecision();
        decision.state = SecurityScanStoragePreflightService.STATE_READY;
        decision.message = 'Capacity available.';
        decision.connectedAppRetentionLimit = 100;
        decision.fixedScanRows = 524;
        SecurityScanService.storagePreflightDecisionOverride = decision;
    }
}
