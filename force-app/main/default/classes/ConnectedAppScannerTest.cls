@IsTest
private class ConnectedAppScannerTest {
    @IsTest
    static void nullScanIdThrowsException() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Boolean thrown = false;

            try {
                ConnectedAppScanner.scan(null);
            } catch (ConnectedAppScanner.ConnectedAppScannerException ex) {
                thrown = true;
                System.assert(
                    ex.getMessage().contains('Security Scan Id is required')
                );
            }

            System.assertEquals(true, thrown, 'Null scan Id should throw.');
        }
    }

    @IsTest
    static void firstScanCreatesConnectedAppMetricAssetsAndSnapshots() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'TopIssues'
            );
            Security_Scan__c scan = createScan('SEC-CONNECTED-FIRST');

            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                buildAsset('ConnectedApplication:001', 'Demo App One', '001'),
                buildAsset('ConnectedApplication:002', 'Demo App Two', '002')
            };

            try {
                Test.startTest();
                ConnectedAppScanner.scan(
                    scan.Id,
                    SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
                );
                Test.stopTest();

                Security_Metric__c metric = [
                    SELECT MetricKey__c, NumberValue__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'connected_apps.total_count'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(2, metric.NumberValue__c);

                System.assertEquals(
                    2,
                    [
                        SELECT COUNT()
                        FROM Security_Asset__c
                        WHERE AssetType__c = 'Connected App'
                    ]
                );
                assertConnectedAppSourceLinks(2);

                List<Security_Asset_Snapshot__c> snapshots = [
                    SELECT DeltaStatus__c, SecurityAsset__c
                    FROM Security_Asset_Snapshot__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];

                System.assertEquals(2, snapshots.size());

                for (Security_Asset_Snapshot__c snapshot : snapshots) {
                    System.assertEquals('New', snapshot.DeltaStatus__c);
                    System.assertNotEquals(null, snapshot.SecurityAsset__c);
                }
            } finally {
                ConnectedAppScanner.resetTestState();
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void secondScanDetectsChangedNewAndRemovedConnectedApps() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'TopIssues'
            );
            Security_Scan__c firstScan = createScan('SEC-CONNECTED-SECOND-A');

            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                buildAsset('ConnectedApplication:001', 'Demo App One', '001'),
                buildAsset('ConnectedApplication:002', 'Demo App Two', '002')
            };

            try {
                ConnectedAppScanner.scan(
                    firstScan.Id,
                    SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
                );

                Security_Scan__c secondScan = createScan(
                    'SEC-CONNECTED-SECOND-B'
                );

                ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                    buildAsset(
                        'ConnectedApplication:001',
                        'Demo App One Renamed',
                        '001'
                    ),
                    buildAsset(
                        'ConnectedApplication:003',
                        'Demo App Three',
                        '003'
                    )
                };

                Test.startTest();
                ConnectedAppScanner.scan(
                    secondScan.Id,
                    SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
                );
                Test.stopTest();

                Map<String, Security_Asset_Snapshot__c> snapshotsByKey = new Map<String, Security_Asset_Snapshot__c>();

                for (Security_Asset_Snapshot__c snapshot : [
                    SELECT AssetKey__c, DeltaStatus__c
                    FROM Security_Asset_Snapshot__c
                    WHERE SecurityScan__c = :secondScan.Id
                    WITH USER_MODE
                ]) {
                    snapshotsByKey.put(snapshot.AssetKey__c, snapshot);
                }

                System.assertEquals(
                    'Changed',
                    snapshotsByKey.get('ConnectedApplication:001')
                        .DeltaStatus__c
                );
                System.assertEquals(
                    'Removed',
                    snapshotsByKey.get('ConnectedApplication:002')
                        .DeltaStatus__c
                );
                System.assertEquals(
                    'New',
                    snapshotsByKey.get('ConnectedApplication:003')
                        .DeltaStatus__c
                );

                Security_Asset__c removedAsset = [
                    SELECT AssetStatus__c
                    FROM Security_Asset__c
                    WHERE AssetKey__c = 'ConnectedApplication:002'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals('Retired', removedAsset.AssetStatus__c);
            } finally {
                ConnectedAppScanner.resetTestState();
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void connectedAppScanDoesNotRetireOAuthObservedShellAssets() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'TopIssues'
            );
            Security_Scan__c scan = createScan('SEC-CONNECTED-OAUTH-SHELL');
            Security_Asset__c shellAsset = createOAuthShellAsset(
                'Observed OAuth App',
                'NO-RETIRE'
            );
            createOAuthShellSource(
                shellAsset.Id,
                'Observed OAuth App',
                'NO-RETIRE'
            );
            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>();

            try {
                Test.startTest();
                ConnectedAppScanner.scan(
                    scan.Id,
                    SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
                );
                Test.stopTest();

                Security_Asset__c refreshedShell = [
                    SELECT AssetStatus__c, AssetType__c
                    FROM Security_Asset__c
                    WHERE Id = :shellAsset.Id
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    'OAuth Client',
                    refreshedShell.AssetType__c
                );
                System.assertEquals(
                    'Unknown',
                    refreshedShell.AssetStatus__c,
                    'ConnectedApplication absence must not retire OAuth-only observed shells.'
                );
            } finally {
                ConnectedAppScanner.resetTestState();
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void exactNameReconciliationRetargetsOAuthShellEvidence() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            Security_Scan__c scan = createScan('SEC-CONNECTED-OAUTH-MATCH');
            Security_Asset__c shellAsset = createOAuthShellAsset(
                'Trailhead Connected App',
                'MATCH'
            );
            shellAsset.Vendor__c = 'Trailhead Vendor';
            shellAsset.BusinessOwner__c = UserInfo.getUserId();
            shellAsset.TechnicalOwner__c = UserInfo.getUserId();
            shellAsset.Purpose__c = 'Observed OAuth usage review.';
            shellAsset.ReviewStatus__c = 'In Review';
            shellAsset.LastReviewedDate__c = Date.today().addDays(-1);
            shellAsset.Notes__c = 'Governance captured before metadata returned.';
            update shellAsset;
            createOAuthShellSource(
                shellAsset.Id,
                'Trailhead Connected App',
                'MATCH'
            );
            createOAuthShellUsage(
                scan.Id,
                shellAsset.Id,
                'Trailhead Connected App'
            );
            createOAuthShellFinding(
                scan.Id,
                shellAsset.Id,
                'Trailhead Connected App'
            );
            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                buildAsset(
                    'ConnectedApplication:MATCH',
                    'Trailhead Connected App',
                    'MATCH'
                )
            };

            try {
                Test.startTest();
                ConnectedAppScanner.scan(
                    scan.Id,
                    SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
                );
                Test.stopTest();

                Security_Asset__c connectedAsset = [
                    SELECT
                        Id,
                        Vendor__c,
                        BusinessOwner__c,
                        TechnicalOwner__c,
                        Purpose__c,
                        ReviewStatus__c,
                        LastReviewedDate__c,
                        Notes__c
                    FROM Security_Asset__c
                    WHERE AssetKey__c = 'ConnectedApplication:MATCH'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    'Trailhead Vendor',
                    connectedAsset.Vendor__c
                );
                System.assertEquals(
                    UserInfo.getUserId(),
                    connectedAsset.BusinessOwner__c
                );
                System.assertEquals(
                    UserInfo.getUserId(),
                    connectedAsset.TechnicalOwner__c
                );
                System.assertEquals(
                    'Observed OAuth usage review.',
                    connectedAsset.Purpose__c
                );
                System.assertEquals(
                    'In Review',
                    connectedAsset.ReviewStatus__c
                );
                System.assertEquals(
                    Date.today().addDays(-1),
                    connectedAsset.LastReviewedDate__c
                );
                System.assertEquals(
                    'Governance captured before metadata returned.',
                    connectedAsset.Notes__c
                );

                assertOAuthEvidenceRetargeted(shellAsset.Id, connectedAsset.Id);
            } finally {
                ConnectedAppScanner.resetTestState();
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void ambiguousConnectedAppNameDoesNotMergeOAuthShellEvidence() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            Security_Scan__c scan = createScan('SEC-CONNECTED-OAUTH-AMBIG');
            Security_Asset__c shellAsset = createOAuthShellAsset(
                'Ambiguous OAuth App',
                'AMBIG'
            );
            createOAuthShellSource(
                shellAsset.Id,
                'Ambiguous OAuth App',
                'AMBIG'
            );
            createOAuthShellUsage(
                scan.Id,
                shellAsset.Id,
                'Ambiguous OAuth App'
            );
            createOAuthShellFinding(
                scan.Id,
                shellAsset.Id,
                'Ambiguous OAuth App'
            );
            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                buildAsset(
                    'ConnectedApplication:AMBIG-A',
                    'Ambiguous OAuth App',
                    'AMBIG-A'
                ),
                buildAsset(
                    'ConnectedApplication:AMBIG-B',
                    ' Ambiguous   OAuth App ',
                    'AMBIG-B'
                )
            };

            try {
                Test.startTest();
                ConnectedAppScanner.scan(
                    scan.Id,
                    SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
                );
                Test.stopTest();

                assertOAuthEvidenceRemainsOnShell(shellAsset.Id);
            } finally {
                ConnectedAppScanner.resetTestState();
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void topIssuesSuppressesUnchangedConnectedAppSnapshotsButKeepsInventory() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'TopIssues'
            );
            Security_Scan__c firstScan = createScan('SEC-CONNECTED-SPARSE-A');

            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                buildAsset('ConnectedApplication:101', 'Sparse App One', '101'),
                buildAsset('ConnectedApplication:102', 'Sparse App Two', '102')
            };

            try {
                ConnectedAppScanner.scan(
                    firstScan.Id,
                    SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
                );

                Security_Scan__c secondScan = createScan(
                    'SEC-CONNECTED-SPARSE-B'
                );
                ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                    buildAsset(
                        'ConnectedApplication:101',
                        'Sparse App One',
                        '101'
                    ),
                    buildAsset(
                        'ConnectedApplication:102',
                        'Sparse App Two',
                        '102'
                    )
                };

                Test.startTest();
                ConnectedAppScanner.scan(
                    secondScan.Id,
                    SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
                );
                Test.stopTest();

                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Asset_Snapshot__c
                        WHERE SecurityScan__c = :secondScan.Id
                    ]
                );
                System.assertEquals(
                    2,
                    [
                        SELECT COUNT()
                        FROM Security_Asset__c
                        WHERE AssetType__c = 'Connected App'
                    ]
                );
                System.assertEquals(
                    2,
                    [
                        SELECT COUNT()
                        FROM Security_Asset_Source__c
                        WHERE SourceType__c = 'Connected App'
                    ]
                );
                assertConnectedAppSourceLinks(2);

                Security_Metric__c metric = [
                    SELECT NumberValue__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :secondScan.Id
                        AND MetricKey__c = 'connected_apps.total_count'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(2, metric.NumberValue__c);
            } finally {
                ConnectedAppScanner.resetTestState();
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void everythingPreservesFullSnapshotBehaviourForUnchangedApps() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            Security_Scan__c firstScan = createScan(
                'SEC-CONNECTED-EVERYTHING-A'
            );

            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                buildAsset(
                    'ConnectedApplication:201',
                    'Everything App One',
                    '201'
                ),
                buildAsset(
                    'ConnectedApplication:202',
                    'Everything App Two',
                    '202'
                )
            };

            try {
                ConnectedAppScanner.scan(
                    firstScan.Id,
                    SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
                );

                Security_Scan__c secondScan = createScan(
                    'SEC-CONNECTED-EVERYTHING-B'
                );
                ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                    buildAsset(
                        'ConnectedApplication:201',
                        'Everything App One',
                        '201'
                    ),
                    buildAsset(
                        'ConnectedApplication:202',
                        'Everything App Two',
                        '202'
                    )
                };

                Test.startTest();
                ConnectedAppScanner.scan(
                    secondScan.Id,
                    SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
                );
                Test.stopTest();

                List<Security_Asset_Snapshot__c> snapshots = [
                    SELECT DeltaStatus__c
                    FROM Security_Asset_Snapshot__c
                    WHERE SecurityScan__c = :secondScan.Id
                    WITH USER_MODE
                ];

                System.assertEquals(2, snapshots.size());

                for (Security_Asset_Snapshot__c snapshot : snapshots) {
                    System.assertEquals('Unchanged', snapshot.DeltaStatus__c);
                }
            } finally {
                ConnectedAppScanner.resetTestState();
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void scanDoesNotPersistForbiddenConnectedAppSensitiveValues() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            Security_Scan__c scan = createScan('SEC-CONNECTED-SAFE');

            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                buildAsset('ConnectedApplication:SAFE', 'Safe App', 'SAFE')
            };

            try {
                Test.startTest();
                ConnectedAppScanner.scan(
                    scan.Id,
                    SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
                );
                Test.stopTest();

                for (Security_Asset_Snapshot__c snapshot : [
                    SELECT Evidence__c
                    FROM Security_Asset_Snapshot__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]) {
                    assertNoForbiddenConnectedAppEvidence(snapshot.Evidence__c);
                }

                for (Security_Asset_Source__c sourceRecord : [
                    SELECT Evidence__c
                    FROM Security_Asset_Source__c
                    WHERE SourceType__c = 'Connected App'
                    WITH USER_MODE
                ]) {
                    assertNoForbiddenConnectedAppEvidence(
                        sourceRecord.Evidence__c
                    );
                }
            } finally {
                ConnectedAppScanner.resetTestState();
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void scanWithBlankSourceOrgUsesSafeFallbackSourceContext() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScanWithoutSourceOrg(
                'SEC-CONNECTED-FALLBACK'
            );

            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                buildAsset(
                    'ConnectedApplication:FALLBACK',
                    'Fallback Org App',
                    'FALLBACK'
                )
            };

            Test.startTest();
            ConnectedAppScanner.scan(
                scan.Id,
                SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
            );
            Test.stopTest();

            Security_Asset_Source__c sourceRecord = [
                SELECT
                    SourceOrgId__c,
                    SourceOrgName__c,
                    SourceType__c,
                    SourceObjectApiName__c,
                    Evidence__c
                FROM Security_Asset_Source__c
                WHERE SourceRecordName__c = 'Fallback Org App'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(
                UserInfo.getOrganizationId(),
                sourceRecord.SourceOrgId__c
            );
            System.assertEquals(
                'LocalSourceOrg/build2',
                sourceRecord.SourceOrgName__c
            );
            System.assertEquals('Connected App', sourceRecord.SourceType__c);
            System.assertEquals(
                'ConnectedApplication',
                sourceRecord.SourceObjectApiName__c
            );
            System.assert(
                sourceRecord.Evidence__c.contains(
                    'Secrets, tokens and session values are not stored'
                )
            );

            ConnectedAppScanner.resetTestState();
        }
    }

    @IsTest
    static void buildSnapshotHashIsStableForSanitisedAssetFields() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            SecurityScanResult.AssetRecord assetRecord = buildAsset(
                'ConnectedApplication:HASH',
                'Hash App',
                'HASH'
            );
            assetRecord.snapshotHash = null;

            String firstHash = ConnectedAppScanner.buildSnapshotHash(
                assetRecord
            );
            String secondHash = ConnectedAppScanner.buildSnapshotHash(
                assetRecord
            );

            assetRecord.assetName = 'Hash App Renamed';
            String changedHash = ConnectedAppScanner.buildSnapshotHash(
                assetRecord
            );

            System.assertEquals(
                64,
                firstHash.length(),
                'SHA-256 hash should be represented as hex.'
            );
            System.assertEquals(
                firstHash,
                secondHash,
                'Hash should be deterministic for the same safe fields.'
            );
            System.assertNotEquals(
                firstHash,
                changedHash,
                'Changed safe fields should change the snapshot hash.'
            );
        }
    }

    @IsTest
    static void observedZeroWritesSourceScopedInventoryEvidence() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'TopIssues'
            );
            Security_Scan__c scan = createScan('SEC-CONNECTED-ZERO');

            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>();

            try {
                Test.startTest();
                ConnectedAppScanner.scan(
                    scan.Id,
                    SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
                );
                SecurityFamilyStatusPersistService.persistForScan(
                    scan.Id,
                    new List<String>{ 'connected_apps' },
                    new List<String>()
                );
                Test.stopTest();

                Security_Metric__c metric = [
                    SELECT
                        NumberValue__c,
                        Severity__c,
                        Evidence__c,
                        Recommendation__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'connected_apps.total_count'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(0, metric.NumberValue__c);
                System.assertEquals('Info', metric.Severity__c);
                System.assert(
                    metric.Evidence__c.contains(
                        '0 connected applications returned by the ConnectedApplication scanner source'
                    )
                );
                System.assert(
                    metric.Evidence__c.contains(
                        'External Client Apps are not included in this scanner'
                    )
                );
                System.assert(
                    metric.Recommendation__c.contains(
                        'review External Client Apps separately'
                    )
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c = 'connected_apps.source_coverage_gap'
                    ]
                );
                Security_Scan_Detail__c familyStatus = [
                    SELECT Status__c, ApiType__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'scanner_family.connected_apps.status'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                    familyStatus.Status__c
                );
                System.assertEquals(
                    'zero_metrics_observed',
                    familyStatus.ApiType__c
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Asset__c
                        WHERE AssetType__c = 'Connected App'
                    ]
                );
            } finally {
                ConnectedAppScanner.resetTestState();
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void inventoryFailureWritesDegradedMetricWithoutRetiringPriorAssets() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            Security_Scan__c baselineScan = createScan(
                'SEC-CONNECTED-BASELINE'
            );

            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                buildAsset('ConnectedApplication:BASE', 'Baseline App', 'BASE')
            };

            try {
                ConnectedAppScanner.scan(
                    baselineScan.Id,
                    SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
                );

                Security_Asset__c baselineAsset = [
                    SELECT Id, AssetStatus__c
                    FROM Security_Asset__c
                    WHERE AssetKey__c = 'ConnectedApplication:BASE'
                    WITH USER_MODE
                    LIMIT 1
                ];
                Security_Asset_Source__c baselineSource = [
                    SELECT Id, LastSeenAt__c
                    FROM Security_Asset_Source__c
                    WHERE SourceType__c = 'Connected App'
                    WITH USER_MODE
                    LIMIT 1
                ];

                Security_Scan__c failureScan = createScan(
                    'SEC-CONNECTED-FAILURE'
                );
                ConnectedAppScanner.resetTestState();
                String forbiddenFailureMessage = 'UNSAFE_CONNECTED_APP_QUERY_MESSAGE_FRAGMENT';
                ConnectedAppScanner.testInventoryFailureMessage = forbiddenFailureMessage;

                Test.startTest();
                ConnectedAppScanner.scan(
                    failureScan.Id,
                    SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
                );
                SecurityFamilyStatusPersistService.persistForScan(
                    failureScan.Id,
                    new List<String>{ 'connected_apps' },
                    new List<String>()
                );
                Test.stopTest();

                Security_Metric__c metric = [
                    SELECT
                        NumberValue__c,
                        Severity__c,
                        Evidence__c,
                        Recommendation__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :failureScan.Id
                        AND MetricKey__c = 'connected_apps.total_count'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(null, metric.NumberValue__c);
                System.assertEquals('Medium', metric.Severity__c);
                System.assertEquals(
                    'The Connected Application source was unavailable for this scan, so no Connected App count was observed. External Client Apps remain outside this scanner.',
                    metric.Evidence__c
                );
                System.assertEquals(
                    'Check Connected Application source access and configuration, rerun the scan, and review OAuth usage and External Client Apps separately as applicable.',
                    metric.Recommendation__c
                );
                System.assertEquals(
                    false,
                    (metric.Evidence__c +
                        '|' +
                        metric.Recommendation__c)
                        .contains(forbiddenFailureMessage)
                );

                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :failureScan.Id
                            AND MetricKey__c = 'connected_apps.source_coverage_gap'
                    ]
                );
                Security_Scan_Detail__c coverageDetail = [
                    SELECT
                        MetricKey__c,
                        DetailType__c,
                        Status__c,
                        ApiType__c,
                        Count__c,
                        RiskLevel__c,
                        Evidence_Type__c,
                        Evidence__c,
                        Recommendation__c,
                        SensitiveDataRedacted__c,
                        RetainUntil__c,
                        Source_Org__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :failureScan.Id
                        AND MetricKey__c = 'connected_apps.source_coverage_gap'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    'connected_apps.source_coverage_gap',
                    coverageDetail.MetricKey__c
                );
                System.assertEquals(
                    'Source Coverage Check',
                    coverageDetail.DetailType__c
                );
                System.assertEquals('unavailable', coverageDetail.Status__c);
                System.assertEquals(
                    'source_query_unavailable',
                    coverageDetail.ApiType__c
                );
                System.assertEquals(1, coverageDetail.Count__c);
                System.assertEquals('Medium', coverageDetail.RiskLevel__c);
                System.assertEquals(
                    SecurityEvidenceType.INFERRED,
                    coverageDetail.Evidence_Type__c
                );
                System.assertEquals(
                    metric.Evidence__c,
                    coverageDetail.Evidence__c
                );
                System.assertEquals(
                    metric.Recommendation__c,
                    coverageDetail.Recommendation__c
                );
                System.assertEquals(
                    true,
                    coverageDetail.SensitiveDataRedacted__c
                );
                System.assertEquals(
                    failureScan.RetainUntil__c,
                    coverageDetail.RetainUntil__c
                );
                System.assertNotEquals(null, coverageDetail.Source_Org__c);
                System.assertEquals(
                    false,
                    (coverageDetail.Evidence__c +
                        '|' +
                        coverageDetail.Recommendation__c)
                        .contains(forbiddenFailureMessage)
                );

                Security_Scan_Detail__c familyStatus = [
                    SELECT Status__c, ApiType__c, RiskLevel__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :failureScan.Id
                        AND MetricKey__c = 'scanner_family.connected_apps.status'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                    familyStatus.Status__c
                );
                System.assertEquals(
                    'source_query_unavailable',
                    familyStatus.ApiType__c
                );
                System.assertEquals('Warning', familyStatus.RiskLevel__c);

                Security_Asset__c preservedAsset = [
                    SELECT AssetStatus__c
                    FROM Security_Asset__c
                    WHERE Id = :baselineAsset.Id
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals('Active', preservedAsset.AssetStatus__c);
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Asset_Snapshot__c
                        WHERE SecurityScan__c = :failureScan.Id
                    ]
                );
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Asset_Source__c
                        WHERE SourceType__c = 'Connected App'
                    ]
                );
                Security_Asset_Source__c preservedSource = [
                    SELECT LastSeenAt__c
                    FROM Security_Asset_Source__c
                    WHERE Id = :baselineSource.Id
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    baselineSource.LastSeenAt__c,
                    preservedSource.LastSeenAt__c
                );
            } finally {
                ConnectedAppScanner.resetTestState();
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void capacityTruncationRetainsSubsetWithoutRemovalInference() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            Security_Scan__c baselineScan = createScan(
                'SEC-CONNECTED-CAP-BASE'
            );
            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                buildAsset('ConnectedApplication:A', 'App A', 'A'),
                buildAsset('ConnectedApplication:B', 'App B', 'B')
            };

            try {
                ConnectedAppScanner.scan(
                    baselineScan.Id,
                    SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
                );
                Security_Scan__c limitedScan = createScan(
                    'SEC-CONNECTED-CAP-LIMIT'
                );
                ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                    buildAsset('ConnectedApplication:A', 'App A changed', 'A'),
                    buildAsset('ConnectedApplication:C', 'App C', 'C'),
                    buildAsset('ConnectedApplication:D', 'App D', 'D')
                };

                Test.startTest();
                ConnectedAppScanner.scan(limitedScan.Id, 2);
                SecurityFamilyStatusPersistService.persistForScan(
                    limitedScan.Id,
                    new List<String>{ 'connected_apps' },
                    new List<String>()
                );
                Test.stopTest();

                Security_Metric__c metric = [
                    SELECT NumberValue__c, Severity__c, Evidence__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :limitedScan.Id
                        AND MetricKey__c = 'connected_apps.total_count'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(null, metric.NumberValue__c);
                System.assertEquals('Medium', metric.Severity__c);
                System.assert(metric.Evidence__c.contains('At least 3'));
                System.assert(metric.Evidence__c.contains('2 were retained'));

                Security_Scan_Detail__c coverageDetail = [
                    SELECT Status__c, ApiType__c, Count__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :limitedScan.Id
                        AND MetricKey__c = 'connected_apps.source_coverage_gap'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals('incomplete', coverageDetail.Status__c);
                System.assertEquals(
                    'capacity_truncated',
                    coverageDetail.ApiType__c
                );
                System.assertEquals(2, coverageDetail.Count__c);

                Security_Scan_Detail__c familyStatus = [
                    SELECT Status__c, ApiType__c, RiskLevel__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :limitedScan.Id
                        AND MetricKey__c = 'scanner_family.connected_apps.status'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                    familyStatus.Status__c
                );
                System.assertEquals(
                    'capacity_truncated',
                    familyStatus.ApiType__c
                );
                System.assertEquals('Warning', familyStatus.RiskLevel__c);

                Security_Asset__c omittedHistoricalAsset = [
                    SELECT AssetStatus__c
                    FROM Security_Asset__c
                    WHERE AssetKey__c = 'ConnectedApplication:B'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    'Active',
                    omittedHistoricalAsset.AssetStatus__c
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Asset_Snapshot__c
                        WHERE
                            SecurityScan__c = :limitedScan.Id
                            AND DeltaStatus__c = 'Removed'
                    ]
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Asset__c
                        WHERE AssetKey__c = 'ConnectedApplication:D'
                    ]
                );
            } finally {
                ConnectedAppScanner.resetTestState();
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void zeroCapacityLimitRetainsNoInventoryAndStaysIncomplete() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                'Everything'
            );
            Security_Scan__c baselineScan = createScan(
                'SEC-CONNECTED-ZERO-CAP-BASE'
            );
            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                buildAsset('ConnectedApplication:KEEP', 'Keep App', 'KEEP')
            };

            try {
                ConnectedAppScanner.scan(
                    baselineScan.Id,
                    SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
                );
                Security_Scan__c limitedScan = createScan(
                    'SEC-CONNECTED-ZERO-CAP'
                );
                ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                    buildAsset('ConnectedApplication:NEW', 'New App', 'NEW')
                };

                Test.startTest();
                ConnectedAppScanner.scan(limitedScan.Id, 0);
                SecurityFamilyStatusPersistService.persistForScan(
                    limitedScan.Id,
                    new List<String>{ 'connected_apps' },
                    new List<String>()
                );
                Test.stopTest();

                Security_Metric__c metric = [
                    SELECT NumberValue__c, Evidence__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :limitedScan.Id
                        AND MetricKey__c = 'connected_apps.total_count'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(null, metric.NumberValue__c);
                System.assert(
                    metric.Evidence__c.contains('retention limit was 0')
                );
                Security_Scan_Detail__c coverageDetail = [
                    SELECT Status__c, ApiType__c, Count__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :limitedScan.Id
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
                System.assertEquals(
                    'Active',
                    [
                        SELECT AssetStatus__c
                        FROM Security_Asset__c
                        WHERE AssetKey__c = 'ConnectedApplication:KEEP'
                        WITH USER_MODE
                        LIMIT 1
                    ]
                    .AssetStatus__c
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Asset_Snapshot__c
                        WHERE SecurityScan__c = :limitedScan.Id
                    ]
                );
            } finally {
                ConnectedAppScanner.resetTestState();
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void historicalSnapshotLimitReservesDownstreamQueryBudget() {
        Integer queryLimit = ConnectedAppScanner.calculateHistoricalSnapshotQueryLimit(
            SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
        );

        System.assert(queryLimit > 0);
        System.assert(
            queryLimit < Limits.getLimitQueryRows() - Limits.getQueryRows(),
            'Historical reads must reserve query rows for downstream current-asset, source and reconciliation reads.'
        );
    }

    private static Security_Scan__c createScan(String correlationId) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Running';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now();
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.SourceOrgId__c = UserInfo.getOrganizationId();
        scan.SourceOrgName__c = 'Test Org';
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Connected App scanner test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static Security_Scan__c createScanWithoutSourceOrg(
        String correlationId
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Running';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now();
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Connected App scanner fallback test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        Database.insert(scan, AccessLevel.SYSTEM_MODE);
        return scan;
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

    private static Security_Asset__c createOAuthShellAsset(
        String name,
        String suffix
    ) {
        Security_Asset__c assetRecord = new Security_Asset__c();
        assetRecord.Name = name;
        assetRecord.AssetKey__c = 'OAuthToken:' + suffix;
        assetRecord.AssetType__c = 'OAuth Client';
        assetRecord.AssetStatus__c = 'Unknown';
        assetRecord.RiskLevel__c = 'Unknown';
        assetRecord.AuthenticationType__c = 'OAuth 2.0';
        assetRecord.ExternalSystem__c = 'Salesforce';
        assetRecord.CurrentSnapshotHash__c = suffix + '-hash';
        assetRecord.FirstSeenAt__c = System.now();
        assetRecord.LastSeenAt__c = System.now();
        assetRecord.LastChangedAt__c = System.now();
        insert assetRecord;
        return assetRecord;
    }

    private static void createOAuthShellSource(
        Id assetId,
        String sourceName,
        String suffix
    ) {
        Security_Asset_Source__c sourceRecord = new Security_Asset_Source__c();
        sourceRecord.SecurityAsset__c = assetId;
        sourceRecord.AssetSourceKey__c =
            UserInfo.getOrganizationId() +
            '|OAuthToken|' +
            suffix;
        sourceRecord.SourceOrgId__c = UserInfo.getOrganizationId();
        sourceRecord.SourceOrgName__c = 'Test Org';
        sourceRecord.SourceOrgType__c = 'Sandbox';
        sourceRecord.SourceType__c = 'OAuth Token';
        sourceRecord.SourceObjectApiName__c = 'OAuthToken';
        sourceRecord.SourceRecordName__c = sourceName;
        sourceRecord.SourceStatus__c = 'Unknown';
        sourceRecord.FirstSeenAt__c = System.now();
        sourceRecord.LastSeenAt__c = System.now();
        sourceRecord.LastChangedAt__c = System.now();
        sourceRecord.SnapshotHash__c = suffix + '-source-hash';
        sourceRecord.Evidence__c = 'OAuth usage observed. ConnectedApplication metadata not returned. Metadata gap. Not evaluated for ConnectedApplication metadata. Matched by observed app name.';
        sourceRecord.RetainUntil__c = Date.today().addDays(365);
        insert sourceRecord;
    }

    private static void createOAuthShellUsage(
        Id scanId,
        Id assetId,
        String appName
    ) {
        Security_Asset_Usage__c usageRecord = new Security_Asset_Usage__c();
        usageRecord.SecurityScan__c = scanId;
        usageRecord.SecurityAsset__c = assetId;
        usageRecord.ScanDate__c = Date.today();
        usageRecord.Username__c = 'oauth.user@example.test';
        usageRecord.UserActive__c = true;
        usageRecord.UserFrozen__c = false;
        usageRecord.UsageType__c = 'OAuth Token';
        usageRecord.UsageStatus__c = 'Active';
        usageRecord.LicenceSource__c = 'None';
        usageRecord.LicenceName__c = appName;
        usageRecord.SourceObjectApiName__c = 'OAuthToken';
        usageRecord.LastUsedAt__c = System.now();
        usageRecord.UseCount__c = 1;
        usageRecord.ExpectedForRole__c = false;
        usageRecord.AccessMismatch__c = false;
        usageRecord.RiskLevel__c = 'Info';
        usageRecord.Evidence__c = 'OAuth usage observed. Token values are not stored.';
        insert usageRecord;
    }

    private static void createOAuthShellFinding(
        Id scanId,
        Id assetId,
        String appName
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = scanId;
        finding.SecurityAsset__c = assetId;
        finding.ScanDate__c = Date.today();
        finding.FindingKey__c = 'oauth.shell.test:' + appName;
        finding.FindingFingerprint__c = 'oauth-shell-test:' + appName;
        finding.Title__c = 'OAuth shell finding';
        finding.Category__c = 'OAuth';
        finding.Severity__c = 'High';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 80;
        finding.Evidence__c = 'OAuth usage observed. Token values are not stored.';
        finding.Recommendation__c = 'Review manually.';
        finding.SourceObjectApiName__c = 'OAuthToken';
        finding.SourceRecordName__c = appName;
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        insert finding;
    }

    private static void assertOAuthEvidenceRetargeted(
        Id shellAssetId,
        Id connectedAssetId
    ) {
        System.assertEquals(
            0,
            [
                SELECT COUNT()
                FROM Security_Asset_Source__c
                WHERE
                    SecurityAsset__c = :shellAssetId
                    AND SourceObjectApiName__c = 'OAuthToken'
            ],
            'Reconciled OAuth source rows should move off the shell asset.'
        );
        System.assertEquals(
            1,
            [
                SELECT COUNT()
                FROM Security_Asset_Source__c
                WHERE
                    SecurityAsset__c = :connectedAssetId
                    AND SourceObjectApiName__c = 'OAuthToken'
            ]
        );
        System.assertEquals(
            1,
            [
                SELECT COUNT()
                FROM Security_Asset_Usage__c
                WHERE
                    SecurityAsset__c = :connectedAssetId
                    AND SourceObjectApiName__c = 'OAuthToken'
            ]
        );
        System.assertEquals(
            1,
            [
                SELECT COUNT()
                FROM Security_Finding__c
                WHERE
                    SecurityAsset__c = :connectedAssetId
                    AND SourceObjectApiName__c = 'OAuthToken'
            ]
        );
    }

    private static void assertOAuthEvidenceRemainsOnShell(Id shellAssetId) {
        System.assertEquals(
            1,
            [
                SELECT COUNT()
                FROM Security_Asset_Source__c
                WHERE
                    SecurityAsset__c = :shellAssetId
                    AND SourceObjectApiName__c = 'OAuthToken'
            ],
            'Ambiguous exact-name candidates should keep metadata-gap shell source visible.'
        );
        System.assertEquals(
            1,
            [
                SELECT COUNT()
                FROM Security_Asset_Usage__c
                WHERE
                    SecurityAsset__c = :shellAssetId
                    AND SourceObjectApiName__c = 'OAuthToken'
            ]
        );
        System.assertEquals(
            1,
            [
                SELECT COUNT()
                FROM Security_Finding__c
                WHERE
                    SecurityAsset__c = :shellAssetId
                    AND SourceObjectApiName__c = 'OAuthToken'
            ]
        );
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

    private static void assertNoForbiddenConnectedAppEvidence(
        String evidenceValue
    ) {
        String lowerValue = evidenceValue == null
            ? ''
            : evidenceValue.toLowerCase();
        System.assertEquals(-1, lowerValue.indexOf('access_token'));
        System.assertEquals(-1, lowerValue.indexOf('refresh_token'));
        System.assertEquals(-1, lowerValue.indexOf('authorization:'));
        System.assertEquals(-1, lowerValue.indexOf('bearer '));
        System.assertEquals(-1, lowerValue.indexOf('sessionid'));
        System.assertEquals(-1, lowerValue.indexOf('client_secret'));
        System.assertEquals(-1, lowerValue.indexOf('private key'));
        System.assertEquals(-1, lowerValue.indexOf('-----begin'));
        System.assertEquals(-1, lowerValue.indexOf('certificate body'));
    }

    private static void assertConnectedAppSourceLinks(Integer expectedCount) {
        List<Security_Asset_Source__c> sourceRows = [
            SELECT
                SecurityAsset__c,
                SecurityAsset__r.AssetKey__c,
                SourceRecordId__c
            FROM Security_Asset_Source__c
            WHERE SourceType__c = 'Connected App'
            WITH USER_MODE
            ORDER BY SourceRecordId__c ASC
        ];

        System.assertEquals(expectedCount, sourceRows.size());

        for (Security_Asset_Source__c sourceRow : sourceRows) {
            System.assertNotEquals(null, sourceRow.SecurityAsset__c);
            System.assertEquals(
                'ConnectedApplication:' + sourceRow.SourceRecordId__c,
                sourceRow.SecurityAsset__r.AssetKey__c
            );
        }
    }
}
