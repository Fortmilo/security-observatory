@IsTest
private class OAuthTokenScannerTest {
    @IsTest
    static void nullScanIdThrowsException() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Boolean exceptionThrown = false;

            Test.startTest();
            try {
                OAuthTokenScanner.scan(null);
            } catch (OAuthTokenScanner.OAuthTokenScannerException ex) {
                exceptionThrown = true;
                System.assert(
                    ex.getMessage().contains('Security Scan Id is required')
                );
            }
            Test.stopTest();

            System.assertEquals(
                true,
                exceptionThrown,
                'Null scan Id should be rejected.'
            );
        }
    }

    @IsTest
    static void scanWithNullTokenRecordsFailsClosed() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-OAUTH-NULL');

            Boolean unavailable = false;
            try {
                OAuthTokenScanner.scanWithTokenRecords(scan.Id, null);
            } catch (OAuthTokenScanner.OAuthTokenScannerException ex) {
                unavailable = ex.getMessage() ==
                    'OAuth token source is unavailable.';
            }
            System.assertEquals(true, unavailable);
            System.assertEquals(
                null,
                OAuthTokenScanner.getSourceEvidenceReasonForCurrentScan()
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ],
                'A null OAuth source must not produce successful zero metrics.'
            );
            Security_Scan__c emptySourceScan = createScan('SEC-OAUTH-EMPTY');
            OAuthTokenScanner.scanWithTokenRecords(
                emptySourceScan.Id,
                new List<OAuthTokenScanner.TokenRecord>()
            );
            System.assertEquals(
                'source_visibility_limited',
                OAuthTokenScanner.getSourceEvidenceReasonForCurrentScan()
            );
            System.assertEquals(
                0,
                [
                    SELECT NumberValue__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :emptySourceScan.Id
                        AND MetricKey__c = 'oauth.active_token_count'
                    WITH USER_MODE
                    LIMIT 1
                ].NumberValue__c
            );
            System.assert(
                metricEvidence(emptySourceScan.Id, 'oauth.active_token_count')
                    .contains('A zero count is not proof of zero organisation-wide exposure.')
            );
        }
    }

    private static String metricEvidence(Id scanId, String metricKey) {
        return [
            SELECT Evidence__c
            FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId AND MetricKey__c = :metricKey
            WITH USER_MODE
            LIMIT 1
        ].Evidence__c;
    }

    @IsTest
    static void scanRetainsSafeAuthorisationRowsAndLinkedAssetContext() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-OAUTH-AGG');
            Security_Asset__c connectedAsset = createConnectedAsset();
            createConnectedAssetSource(connectedAsset.Id, 'Demo App');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                buildSettings('Everything')
            );

            List<OAuthTokenScanner.TokenRecord> tokenRecords = buildMixedTokenRecords();

            try {
                Test.startTest();
                OAuthTokenScanner.scanWithTokenRecords(scan.Id, tokenRecords);
                Test.stopTest();
                System.assertEquals(
                    'source_visibility_limited',
                    OAuthTokenScanner.getSourceEvidenceReasonForCurrentScan()
                );
            } finally {
                restoreProvider(originalProvider);
            }

            Map<String, Decimal> metricsByKey = new Map<String, Decimal>();

            for (Security_Metric__c metricRecord : [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                metricsByKey.put(
                    metricRecord.MetricKey__c,
                    metricRecord.NumberValue__c
                );
            }

            System.assertEquals(
                5,
                metricsByKey.get('oauth.active_token_count')
            );
            System.assertEquals(2, metricsByKey.get('oauth.stale_token_count'));
            System.assertEquals(
                2,
                metricsByKey.get('oauth.inactive_user_authorized_user_count')
            );
            System.assertEquals(
                2,
                metricsByKey.get('oauth.inactive_user_app_authorization_count')
            );
            System.assertEquals(
                4,
                metricsByKey.get('oauth.apps_with_tokens_count')
            );

            List<Security_Asset_Usage__c> usageRows = [
                SELECT
                    SecurityAsset__c,
                    LicenceName__c,
                    UsageStatus__c,
                    RiskLevel__c,
                    UseCount__c,
                    Evidence__c
                FROM Security_Asset_Usage__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                ORDER BY LicenceName__c
            ];

            System.assertEquals(
                5,
                usageRows.size(),
                'Every counted OAuth authorisation should retain one safe usage row.'
            );
            System.assertEquals(
                metricsByKey.get('oauth.active_token_count'),
                Decimal.valueOf(usageRows.size()),
                'The active OAuth authorisation aggregate must reconcile to the retained row unit.'
            );

            Integer linkedDemoUsageCount = 0;
            Set<Decimal> linkedDemoUseCounts = new Set<Decimal>();
            Boolean foundFrozenHighRiskUsage = false;

            for (Security_Asset_Usage__c usageRecord : usageRows) {
                System.assert(
                    usageRecord.Evidence__c.startsWith(
                        'OAuth authorisation observed.'
                    ),
                    'New OAuth evidence rows must identify the retained unit as an observed authorisation.'
                );
                System.assert(
                    usageRecord.Evidence__c.contains(
                        'Token values are not stored'
                    )
                );
                assertNoForbiddenOAuthEvidence(usageRecord.Evidence__c);

                if (usageRecord.LicenceName__c == 'Demo App') {
                    linkedDemoUsageCount++;
                    linkedDemoUseCounts.add(usageRecord.UseCount__c);
                    System.assertEquals(
                        connectedAsset.Id,
                        usageRecord.SecurityAsset__c
                    );
                }

                if (usageRecord.LicenceName__c == 'Unknown OAuth App') {
                    foundFrozenHighRiskUsage = true;
                    System.assertNotEquals(
                        null,
                        usageRecord.SecurityAsset__c,
                        'OAuth-only observed apps should link to retained shell assets.'
                    );
                    System.assertEquals('High', usageRecord.RiskLevel__c);
                }
            }

            System.assertEquals(
                2,
                linkedDemoUsageCount,
                'Two observed authorisations for one app and user must remain two rows.'
            );
            System.assertEquals(
                new Set<Decimal>{ 2, 3 },
                linkedDemoUseCounts,
                'Each retained row keeps only its own safe use-count context.'
            );
            System.assertEquals(
                true,
                foundFrozenHighRiskUsage,
                'Frozen-user OAuth usage should be treated as high risk.'
            );
            System.assertEquals(
                3,
                [
                    SELECT COUNT()
                    FROM Security_Asset__c
                    WHERE AssetType__c = 'OAuth Client'
                    WITH USER_MODE
                ],
                'OAuth-only observed apps should create retained OAuth Client shell assets.'
            );
            System.assertEquals(
                3,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Source__c
                    WHERE
                        SourceType__c = 'OAuth Token'
                        AND SourceObjectApiName__c = 'OAuthToken'
                    WITH USER_MODE
                ],
                'OAuth-only shell assets should retain OAuthToken source provenance.'
            );

            List<Security_Finding__c> findings = [
                SELECT
                    Title__c,
                    Severity__c,
                    SourceObjectApiName__c,
                    SensitiveDataRedacted__c,
                    SecurityRelevant__c,
                    Evidence__c,
                    Recommendation__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(
                3,
                findings.size(),
                'Stale-only, inactive-user and frozen-user tokens should create findings.'
            );

            for (Security_Finding__c findingRecord : findings) {
                System.assertEquals(
                    'OAuthToken',
                    findingRecord.SourceObjectApiName__c
                );
                System.assertEquals(
                    true,
                    findingRecord.SensitiveDataRedacted__c
                );
                System.assertEquals(true, findingRecord.SecurityRelevant__c);
                System.assert(
                    findingRecord.Evidence__c.contains(
                        'Token values are not stored'
                    )
                );
                assertNoForbiddenOAuthEvidence(findingRecord.Evidence__c);

                if (
                    findingRecord.Title__c ==
                    'Inactive user has OAuth app authorisation'
                ) {
                    System.assertEquals('Critical', findingRecord.Severity__c);
                    System.assert(
                        findingRecord.Recommendation__c.contains(
                            'revoke unexpected grants'
                        )
                    );
                }
            }

            List<Security_Scan_Detail__c> detailRows = [
                SELECT
                    DetailType__c,
                    MetricKey__c,
                    SubjectName__c,
                    SubjectUsername__c,
                    UserActive__c,
                    SourceObjectApiName__c,
                    SourceRecordId__c,
                    SourceRecordName__c,
                    Application__c,
                    Platform__c,
                    LastObservedAt__c,
                    Count__c,
                    Evidence__c,
                    SensitiveDataRedacted__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(
                2,
                detailRows.size(),
                'Inactive and frozen OAuth exposure should create safe drill-down detail.'
            );
            Map<String, Security_Scan_Detail__c> detailByUsername = new Map<String, Security_Scan_Detail__c>();
            for (Security_Scan_Detail__c detailRow : detailRows) {
                detailByUsername.put(detailRow.SubjectUsername__c, detailRow);
                System.assertEquals(
                    'oauth.inactive_user_app_authorization_count',
                    detailRow.MetricKey__c
                );
                System.assertEquals(
                    'OAuthToken',
                    detailRow.SourceObjectApiName__c
                );
                System.assertEquals(null, detailRow.SourceRecordId__c);
                System.assertEquals(true, detailRow.SensitiveDataRedacted__c);
                System.assert(
                    detailRow.Evidence__c.contains(
                        'Token values and token identifiers are not stored'
                    )
                );
                assertNoForbiddenOAuthEvidence(detailRow.Evidence__c);
            }
            System.assertEquals(
                'Inactive User OAuth Authorisation',
                detailByUsername.get('inactive@example.test').DetailType__c
            );
            System.assertEquals(
                false,
                detailByUsername.get('inactive@example.test').UserActive__c
            );
            System.assertEquals(
                'Frozen User OAuth Authorisation',
                detailByUsername.get('frozen@example.test').DetailType__c
            );
            System.assertEquals(
                true,
                detailByUsername.get('frozen@example.test').UserActive__c
            );
            assertNoForbiddenOAuthEvidence(detailRows[0].Evidence__c);
        }
    }

    @IsTest
    static void nPlusOneOAuthSourceRowsAreTrimmedBeforeProcessing() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('oauthcap');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('SEC-OAUTH-NPLUS1');
            List<OAuthTokenScanner.TokenRecord> sourceRecords = buildMixedTokenRecords();
            OAuthTokenScanner.testTokenRecords = sourceRecords;
            OAuthTokenScanner.testSourceRecordLimitOverride = 2;
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                buildSettings('Everything')
            );
            try {
                OAuthTokenScanner.scan(scan.Id);
            } finally {
                OAuthTokenScanner.testTokenRecords = null;
                OAuthTokenScanner.testSourceRecordLimitOverride = null;
                restoreProvider(originalProvider);
            }
            System.assertEquals(
                'capacity_truncated',
                OAuthTokenScanner.getSourceEvidenceReasonForCurrentScan()
            );
            System.assertEquals(
                2,
                [
                    SELECT NumberValue__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'oauth.active_token_count'
                    WITH USER_MODE
                    LIMIT 1
                ].NumberValue__c
            );
            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Usage__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ],
                'OAuth retention processes only the first N source rows.'
            );
            Security_Scan__c exactScan = createScan('SEC-OAUTH-EXACT-N');
            while (sourceRecords.size() > 2) {
                sourceRecords.remove(sourceRecords.size() - 1);
            }
            OAuthTokenScanner.testTokenRecords = sourceRecords;
            OAuthTokenScanner.testSourceRecordLimitOverride = 2;
            OAuthTokenScanner.scan(exactScan.Id);
            System.assertEquals(
                'source_visibility_limited',
                OAuthTokenScanner.getSourceEvidenceReasonForCurrentScan()
            );
            System.assertEquals(
                2,
                [
                    SELECT NumberValue__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :exactScan.Id
                        AND MetricKey__c = 'oauth.active_token_count'
                    WITH USER_MODE
                    LIMIT 1
                ].NumberValue__c
            );
            OAuthTokenScanner.testTokenRecords = null;
            OAuthTokenScanner.testSourceRecordLimitOverride = null;
        }
    }

    @IsTest
    static void enrichedTokenSeamPreservesSuppliedUserPosture() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('oauthenr');
        System.runAs(admin) {
            OAuthTokenScanner.TokenRecord supplied = buildToken(
                'Enriched Seam App',
                admin.Id,
                'Supplied User',
                'supplied@example.test',
                false,
                true,
                System.now(),
                System.now(),
                1
            );
            try {
                OAuthTokenScanner.testTokenRecords = new List<OAuthTokenScanner.TokenRecord>{
                    supplied
                };
                setQueryBudget(new List<Integer>{ 0 });
                Integer queriesBefore = Limits.getQueries();
                OAuthTokenScanner.TokenSourceResult result = OAuthTokenScanner.collectTokenRecords();
                System.assertEquals(queriesBefore, Limits.getQueries());
                System.assertEquals(0, OAuthTokenScanner.testRemainingQueryRowsIndex);
                System.assertEquals(false, result.capacityTruncated);
                System.assertEquals(false, result.enrichmentUnavailable);
                System.assertEquals(1, result.records.size());
                System.assertEquals('Supplied User', result.records[0].displayName);
                System.assertEquals('supplied@example.test', result.records[0].username);
                System.assertEquals(false, result.records[0].userActive);
                System.assertEquals(true, result.records[0].userFrozen);
            } finally {
                clearQuerySourceSeams();
            }
        }
    }

    @IsTest
    static void sourceQueryLimitIncludesExactlyOneSentinel() {
        System.assertEquals(1, OAuthTokenScanner.getSourceQueryLimit(0));
        System.assertEquals(2, OAuthTokenScanner.getSourceQueryLimit(1));
        System.assertEquals(16647, OAuthTokenScanner.getSourceQueryLimit(16646));
        System.assertEquals(1, OAuthTokenScanner.getSourceQueryLimit(null));
        System.assertEquals(1, OAuthTokenScanner.getSourceQueryLimit(-1));
    }

    @IsTest
    static void liveQueryBudgetBoundsSourceAndBothEnrichments() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('oauthqry');
        User secondUser = SecurityObservatoryTestAccess.createAdminUser(
            'oauthusr'
        );
        System.runAs(admin) {
            Integer downstream = OAuthTokenScanner.getDownstreamQueryRowReserve();
            System.assertEquals(
                57,
                downstream,
                'Reserve all 200-row output trigger batches and one source-org fallback.'
            );
            List<OAuthTokenScanner.TokenRecord> records = buildQuerySourceRecords(
                new List<Id>{ admin.Id, secondUser.Id }
            );
            try {
                OAuthTokenScanner.testRawTokenSourceRecords = records;
                setQueryBudget(
                    new List<Integer>{
                        downstream + 9,
                        downstream + 6,
                        downstream + 4
                    }
                );
                Integer queriesBefore = Limits.getQueries();
                Integer rowsBefore = Limits.getQueryRows();
                OAuthTokenScanner.TokenSourceResult exactResult = OAuthTokenScanner.collectTokenRecords();
                System.assertEquals(
                    2,
                    Limits.getQueries() - queriesBefore,
                    'The source seam must execute both real enrichment queries.'
                );
                System.assert(Limits.getQueryRows() - rowsBefore <= 4);
                System.assertEquals(2, exactResult.records.size());
                System.assertEquals(
                    false,
                    exactResult.capacityTruncated,
                    'The shared source trim must keep exact-N rows complete.'
                );
                System.assertEquals(false, exactResult.enrichmentUnavailable);
                System.assertEquals(
                    admin.Username,
                    exactResult.records[0].username
                );
                System.assertEquals(
                    secondUser.Username,
                    exactResult.records[1].username
                );
                System.assertEquals(true, exactResult.records[0].userActive);
                System.assertEquals(false, exactResult.records[0].userFrozen);
                System.assertEquals(
                    'Unenriched',
                    records[0].displayName,
                    'Enrichment must not mutate the source fixture.'
                );

                records.add(
                    buildQuerySourceRecords(new List<Id>{ admin.Id })[0]
                );
                setQueryBudget(
                    new List<Integer>{
                        downstream + 9,
                        downstream + 6,
                        downstream + 4
                    }
                );
                OAuthTokenScanner.TokenSourceResult sentinelResult = OAuthTokenScanner.collectTokenRecords();
                System.assertEquals(2, sentinelResult.records.size());
                System.assertEquals(
                    true,
                    sentinelResult.capacityTruncated,
                    'The shared source trim must detect the N+1 sentinel.'
                );
                System.assertEquals(
                    false,
                    sentinelResult.enrichmentUnavailable
                );

                // One row below 3S + D + 3 cannot admit the second source row.
                setQueryBudget(
                    new List<Integer>{
                        downstream + 8,
                        downstream + 4,
                        downstream + 3
                    }
                );
                OAuthTokenScanner.TokenSourceResult belowBoundary = OAuthTokenScanner.collectTokenRecords();
                System.assertEquals(1, belowBoundary.records.size());
                System.assertEquals(true, belowBoundary.capacityTruncated);

                setQueryBudget(new List<Integer>{ downstream + 2 });
                queriesBefore = Limits.getQueries();
                OAuthTokenScanner.TokenSourceResult noHeadroom = OAuthTokenScanner.collectTokenRecords();
                System.assertEquals(queriesBefore, Limits.getQueries());
                System.assertEquals(0, noHeadroom.records.size());
                System.assertEquals(true, noHeadroom.enrichmentUnavailable);
                System.assertEquals(true, noHeadroom.capacityTruncated);

                setQueryBudget(new List<Integer>{ downstream + 3 });
                OAuthTokenScanner.TokenSourceResult zeroAllowance = OAuthTokenScanner.collectTokenRecords();
                System.assertEquals(0, zeroAllowance.records.size());
                System.assertEquals(true, zeroAllowance.capacityTruncated);
                OAuthTokenScanner.testRawTokenSourceRecords = new List<OAuthTokenScanner.TokenRecord>();
                setQueryBudget(new List<Integer>{ downstream + 3 });
                System.assertEquals(
                    false,
                    OAuthTokenScanner.collectTokenRecords().capacityTruncated,
                    'A genuine empty source remains empty when its sentinel and downstream reserve fit.'
                );

                OAuthTokenScanner.testRawTokenSourceRecords = records;
                setQueryBudget(
                    new List<Integer>{ downstream + 9, downstream + 5 }
                );
                queriesBefore = Limits.getQueries();
                OAuthTokenScanner.TokenSourceResult userShortfall = OAuthTokenScanner.collectTokenRecords();
                System.assertEquals(
                    queriesBefore,
                    Limits.getQueries(),
                    'Do not start User enrichment without the login sentinel and downstream reserve.'
                );
                System.assertEquals(true, userShortfall.enrichmentUnavailable);
                System.assertEquals(0, userShortfall.records.size());

                setQueryBudget(
                    new List<Integer>{
                        downstream + 9,
                        downstream + 6,
                        downstream + 3
                    }
                );
                queriesBefore = Limits.getQueries();
                OAuthTokenScanner.TokenSourceResult loginShortfall = OAuthTokenScanner.collectTokenRecords();
                System.assertEquals(
                    1,
                    Limits.getQueries() - queriesBefore,
                    'Only the User query may run before login headroom fails.'
                );
                System.assertEquals(true, loginShortfall.enrichmentUnavailable);
                System.assertEquals(0, loginShortfall.records.size());

                setQueryBudget(
                    new List<Integer>{ downstream + 9, downstream + 6 }
                );
                System.assertEquals(
                    true,
                    OAuthTokenScanner.collectTokenRecords()
                        .enrichmentUnavailable,
                    'An exhausted test sequence must fail closed.'
                );
                setQueryBudget(new List<Integer>{ -1 });
                System.assertEquals(
                    true,
                    OAuthTokenScanner.collectTokenRecords()
                        .enrichmentUnavailable,
                    'Invalid negative test headroom must fail closed.'
                );
            } finally {
                clearQuerySourceSeams();
            }
        }
    }

    @IsTest
    static void userLoginSentinelFailsClosedBeforeAnyOAuthWrites() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('oauthlgn');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('REQ084-LOGIN-SENTINEL');
            Integer downstream = OAuthTokenScanner.getDownstreamQueryRowReserve();
            try {
                OAuthTokenScanner.testRawTokenSourceRecords = buildQuerySourceRecords(
                    new List<Id>{ admin.Id }
                );
                OAuthTokenScanner.testUserLoginRecords = new List<UserLogin>{
                    buildLoginRecord(admin.Id, true)
                };
                setQueryBudget(
                    new List<Integer>{
                        downstream + 6,
                        downstream + 4,
                        downstream + 3
                    }
                );
                OAuthTokenScanner.TokenSourceResult exactResult = OAuthTokenScanner.collectTokenRecords();
                System.assertEquals(false, exactResult.capacityTruncated);
                System.assertEquals(false, exactResult.enrichmentUnavailable);
                System.assertEquals(true, exactResult.records[0].userFrozen);

                // The extra login row is deliberately frozen: omitting it
                // must never create an unfrozen or complete observation.
                OAuthTokenScanner.testUserLoginRecords = new List<UserLogin>{
                    buildLoginRecord(admin.Id, false),
                    buildLoginRecord(admin.Id, true)
                };
                setQueryBudget(
                    new List<Integer>{
                        downstream + 6,
                        downstream + 4,
                        downstream + 3
                    }
                );
                Integer queriesBefore = Limits.getQueries();
                Integer dmlBefore = Limits.getDmlRows();
                OAuthTokenScanner.scan(scan.Id);
                System.assertEquals(
                    1,
                    Limits.getQueries() - queriesBefore,
                    'Login sentinel failure precedes the scan read and every OAuth write.'
                );
                System.assertEquals(dmlBefore, Limits.getDmlRows());
                System.assertEquals(
                    'capacity_truncated',
                    OAuthTokenScanner.getSourceEvidenceReasonForCurrentScan()
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ]
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Asset_Usage__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ]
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
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ]
                );
            } finally {
                clearQuerySourceSeams();
            }
        }
    }

    private static List<OAuthTokenScanner.TokenRecord> buildQuerySourceRecords(
        List<Id> userIds
    ) {
        List<OAuthTokenScanner.TokenRecord> records = new List<OAuthTokenScanner.TokenRecord>();
        for (Id userId : userIds) {
            records.add(
                buildToken(
                    'Query Source App',
                    userId,
                    'Unenriched',
                    'unenriched@example.test',
                    false,
                    true,
                    System.now(),
                    System.now(),
                    1
                )
            );
        }
        return records;
    }

    private static UserLogin buildLoginRecord(Id userId, Boolean frozen) {
        return (UserLogin) JSON.deserialize(
            JSON.serialize(
                new Map<String, Object>{
                    'UserId' => userId,
                    'IsFrozen' => frozen
                }
            ),
            UserLogin.class
        );
    }

    private static void setQueryBudget(List<Integer> remainingRows) {
        OAuthTokenScanner.testRemainingQueryRows = remainingRows;
        OAuthTokenScanner.testRemainingQueryRowsIndex = 0;
    }

    private static void clearQuerySourceSeams() {
        OAuthTokenScanner.testTokenRecords = null;
        OAuthTokenScanner.testRawTokenSourceRecords = null;
        OAuthTokenScanner.testUserLoginRecords = null;
        OAuthTokenScanner.testSourceRecordLimitOverride = null;
        OAuthTokenScanner.testRemainingQueryRows = null;
        OAuthTokenScanner.testRemainingQueryRowsIndex = 0;
    }

    @IsTest
    static void partialConnectedInventoryNeverCreatesDuplicateOAuthShells() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('oauthinv');
        System.runAs(admin) {
            Security_Asset__c connectedAsset = createConnectedAsset();
            createConnectedAssetSource(connectedAsset.Id, 'Demo App');
            createConnectedAssetSource(connectedAsset.Id, 'Other App');
            Security_Scan__c scan = createScan('REQ084-CONNECTED-PARTIAL');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                buildSettings('Everything')
            );
            Integer downstream = OAuthTokenScanner.getDownstreamQueryRowReserve();
            try {
                OAuthTokenScanner.testRemainingQueryRows = new List<Integer>{
                    downstream + 3
                };
                OAuthTokenScanner.testRemainingQueryRowsIndex = 0;
                Integer queryRowsBefore = Limits.getQueryRows();
                OAuthTokenScanner.ConnectedAssetResult exactResult = OAuthTokenScanner.getConnectedAssetsByName();
                System.assertEquals(false, exactResult.capacityTruncated);
                System.assertEquals(2, exactResult.assetsByName.size());
                System.assertEquals(
                    2,
                    Limits.getQueryRows() - queryRowsBefore,
                    'Exact-N inventory preserves D and its unused sentinel.'
                );

                OAuthTokenScanner.testRemainingQueryRows = new List<Integer>{
                    downstream + 2
                };
                OAuthTokenScanner.testRemainingQueryRowsIndex = 0;
                OAuthTokenScanner.ConnectedAssetResult partialResult = OAuthTokenScanner.getConnectedAssetsByName();
                System.assertEquals(true, partialResult.capacityTruncated);
                System.assertEquals(
                    0,
                    partialResult.assetsByName.size(),
                    'No partial inventory may be used for absence inference.'
                );

                setQueryBudget(new List<Integer>{ downstream });
                Integer queriesBefore = Limits.getQueries();
                System.assertEquals(
                    true,
                    OAuthTokenScanner.getConnectedAssetsByName()
                        .capacityTruncated
                );
                System.assertEquals(
                    queriesBefore,
                    Limits.getQueries(),
                    'No inventory query may consume the downstream reserve.'
                );
                // Inventory consumes the first value; without the partial-
                // inventory guard, the second permits ten shell apps.
                setQueryBudget(
                    new List<Integer>{ downstream + 2, downstream + 40 }
                );
                List<OAuthTokenScanner.TokenRecord> observedTokens = buildMixedTokenRecords();
                OAuthTokenScanner.scanWithTokenRecords(
                    scan.Id,
                    new List<OAuthTokenScanner.TokenRecord>{ observedTokens[0] }
                );
                System.assertEquals(
                    'capacity_truncated',
                    OAuthTokenScanner.getSourceEvidenceReasonForCurrentScan()
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Asset__c
                        WHERE AssetType__c = 'OAuth Client'
                        WITH USER_MODE
                    ],
                    'A partially seen Connected App must never gain a duplicate OAuth shell.'
                );
                System.assertEquals(
                    1,
                    OAuthTokenScanner.testRemainingQueryRowsIndex,
                    'Partial inventory must skip the available shell budget.'
                );
                List<Security_Asset_Usage__c> usages = [
                    SELECT SecurityAsset__c, Evidence__c
                    FROM Security_Asset_Usage__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                System.assertEquals(1, usages.size());
                for (Security_Asset_Usage__c usage : usages) {
                    System.assertEquals(
                        null,
                        usage.SecurityAsset__c,
                        'Partial inventory must not claim a metadata match.'
                    );
                    String evidence = String.valueOf(usage.Evidence__c).toLowerCase();
                    System.assertEquals(
                        false,
                        evidence.contains('not returned'),
                        'Partial inventory cannot establish missing Connected App metadata.'
                    );
                    System.assertEquals(false, evidence.contains('metadata gap'));
                    assertNoForbiddenOAuthEvidence(usage.Evidence__c);
                }
            } finally {
                OAuthTokenScanner.testRemainingQueryRows = null;
                OAuthTokenScanner.testRemainingQueryRowsIndex = 0;
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void shellPopulationIsBoundedByQueryAndDmlHeadroom() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('oauthshl');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('REQ084-SHELL-BUDGET');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                buildSettings('Everything')
            );
            Integer downstream = OAuthTokenScanner.getDownstreamQueryRowReserve();
            try {
                OAuthTokenScanner.testRemainingQueryRows = new List<Integer>{
                    downstream + 9,
                    downstream + 4,
                    downstream + 3,
                    downstream + 1,
                    downstream + 4
                };
                OAuthTokenScanner.testRemainingQueryRowsIndex = 0;
                System.assert(
                    OAuthTokenScanner.getOAuthShellAppLimit(2, 0) > 1,
                    'DML alone would allow both shells.'
                );
                OAuthTokenScanner.testRawTokenSourceRecords = new List<OAuthTokenScanner.TokenRecord>{
                    buildToken(
                        'Shell One',
                        UserInfo.getUserId(),
                        'Current User',
                        UserInfo.getUserName(),
                        true,
                        false,
                        System.now(),
                        System.now(),
                        1
                    ),
                    buildToken(
                        'Shell Two',
                        UserInfo.getUserId(),
                        'Current User',
                        UserInfo.getUserName(),
                        true,
                        false,
                        System.now(),
                        System.now(),
                        1
                    )
                };
                Integer rowsBefore = Limits.getQueryRows();
                OAuthTokenScanner.scan(scan.Id);
                System.assert(
                    Limits.getQueryRows() - rowsBefore <= downstream + 9,
                    'The real scan path must leave the output reserve inside its initial row budget.'
                );
                System.assertEquals(
                    'capacity_truncated',
                    OAuthTokenScanner.getSourceEvidenceReasonForCurrentScan()
                );
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Asset__c
                        WHERE AssetType__c = 'OAuth Client'
                        WITH USER_MODE
                    ],
                    'The query budget admits one of two unmatched retained apps.'
                );
                OAuthTokenScanner.testRemainingQueryRows = new List<Integer>{
                    downstream + 8
                };
                OAuthTokenScanner.testRemainingQueryRowsIndex = 0;
                System.assertEquals(
                    2,
                    OAuthTokenScanner.getOAuthShellQueryAppLimit()
                );
                setQueryBudget(new List<Integer>{ downstream + 3 });
                System.assertEquals(
                    0,
                    OAuthTokenScanner.getOAuthShellQueryAppLimit(),
                    'Less than four rows above D cannot admit a shell.'
                );
                setQueryBudget(new List<Integer>{ downstream });
                System.assertEquals(
                    0,
                    OAuthTokenScanner.getOAuthShellQueryAppLimit(),
                    'Shell queries must never consume D.'
                );
            } finally {
                clearQuerySourceSeams();
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void realSourcePathBudgetsMultipleUsageTriggerBatches() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('oauthblk');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('REQ084-USAGE-BATCHES');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                buildSettings('Everything')
            );
            Integer downstream = OAuthTokenScanner.getDownstreamQueryRowReserve();
            try {
                OAuthTokenScanner.testRawTokenSourceRecords = new List<OAuthTokenScanner.TokenRecord>();
                for (Integer index = 0; index < 401; index++) {
                    OAuthTokenScanner.testRawTokenSourceRecords.add(
                        buildQuerySourceRecords(new List<Id>{ admin.Id })[0]
                    );
                }
                setQueryBudget(
                    new List<Integer>{
                        downstream +
                        (3 * 401) +
                        3,
                        downstream + 4,
                        downstream + 3,
                        downstream + 1,
                        downstream
                    }
                );
                Integer queriesBefore = Limits.getQueries();
                Integer rowsBefore = Limits.getQueryRows();
                OAuthTokenScanner.scan(scan.Id);
                System.assertEquals(
                    8,
                    Limits.getQueries() - queriesBefore,
                    'Execute User, UserLogin, scan, inventory, metric trigger and three usage trigger queries.'
                );
                System.assert(
                    Limits.getQueryRows() - rowsBefore <= 7,
                    'One scan row per output trigger chunk must be budgeted.'
                );
                System.assertEquals(
                    'capacity_truncated',
                    OAuthTokenScanner.getSourceEvidenceReasonForCurrentScan(),
                    'Shell shortage remains truthful while source metrics and usage are retained.'
                );
                System.assertEquals(
                    401,
                    [
                        SELECT NumberValue__c
                        FROM Security_Metric__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c = 'oauth.active_token_count'
                        WITH USER_MODE
                        LIMIT 1
                    ]
                    .NumberValue__c
                );
                System.assertEquals(
                    401,
                    [
                        SELECT COUNT()
                        FROM Security_Asset_Usage__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ]
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Finding__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ],
                    'Real active/unfrozen enrichment must replace the deliberately false source posture.'
                );
                Security_Asset_Usage__c usage = [
                    SELECT
                        Username__c,
                        UserActive__c,
                        UserFrozen__c,
                        Evidence__c
                    FROM Security_Asset_Usage__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(admin.Username, usage.Username__c);
                System.assertEquals(true, usage.UserActive__c);
                System.assertEquals(false, usage.UserFrozen__c);
                assertNoForbiddenOAuthEvidence(usage.Evidence__c);
            } finally {
                clearQuerySourceSeams();
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void zeroRetentionCapacityKeepsObservedMetricsAndFindings() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-OAUTH-CAPACITY');
            scan.RetainUntil__c = Date.today().addDays(240);
            SecurityObservatoryTestAccess.updateRecord(scan);
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                buildSettings('Everything')
            );
            List<OAuthTokenScanner.TokenRecord> tokenRecords = new List<OAuthTokenScanner.TokenRecord>();

            for (Integer tokenIndex = 0; tokenIndex < 3; tokenIndex++) {
                tokenRecords.add(
                    buildToken(
                        'Capacity Test App',
                        UserInfo.getUserId(),
                        'Current User',
                        UserInfo.getUserName(),
                        true,
                        false,
                        System.now().addDays(-100),
                        System.now().addDays(-91),
                        1
                    )
                );
            }

            try {
                OAuthTokenScanner.testDmlRowsUsed =
                    Limits.getLimitDmlRows() -
                    (7 + OAuthTokenScanner.getPostScannerDmlReserveRows());
                Test.startTest();
                OAuthTokenScanner.scanWithTokenRecords(scan.Id, tokenRecords);
                Test.stopTest();
            } finally {
                OAuthTokenScanner.testDmlRowsUsed = null;
                restoreProvider(originalProvider);
            }

            Map<String, Decimal> metricsByKey = new Map<String, Decimal>();
            for (Security_Metric__c metricRecord : [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                metricsByKey.put(
                    metricRecord.MetricKey__c,
                    metricRecord.NumberValue__c
                );
            }

            System.assertEquals(
                3,
                metricsByKey.get('oauth.active_token_count'),
                'Metrics must use the full bounded source population, not retained evidence rows.'
            );
            System.assertEquals(
                3,
                metricsByKey.get('oauth.stale_token_count'),
                'Stale-token metrics must also use the full bounded source population.'
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                ],
                'A full-source stale finding must still be generated when per-authorisation retention is capacity-limited.'
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Usage__c
                    WHERE SecurityScan__c = :scan.Id
                ],
                'Mandatory writes and finalisation must fit even when no usage rows can be retained.'
            );

            Security_Scan_Detail__c coverageDetail = [
                SELECT
                    DetailType__c,
                    MetricKey__c,
                    Status__c,
                    ApiType__c,
                    Count__c,
                    Evidence__c,
                    Recommendation__c,
                    SourceRecordId__c,
                    Source_Org__c,
                    RetainUntil__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'oauth.source_coverage_gap'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                'capacity_truncated',
                coverageDetail.ApiType__c
            );
            System.assertEquals(
                'Source Coverage Check',
                coverageDetail.DetailType__c,
                'Coverage bookkeeping must not be a retained OAuth authorisation.'
            );
            System.assertEquals('incomplete', coverageDetail.Status__c);
            System.assertEquals(0, coverageDetail.Count__c);
            System.assert(
                coverageDetail.Evidence__c.contains(
                    'Observed 3 OAuth authorisations'
                )
            );
            System.assertEquals(null, coverageDetail.SourceRecordId__c);
            Security_Scan__c retainedScan = [
                SELECT Source_Org__c, RetainUntil__c
                FROM Security_Scan__c
                WHERE Id = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                retainedScan.Source_Org__c,
                coverageDetail.Source_Org__c
            );
            System.assertEquals(
                retainedScan.RetainUntil__c,
                coverageDetail.RetainUntil__c
            );
            assertNoForbiddenOAuthEvidence(coverageDetail.Evidence__c);
            assertNoForbiddenOAuthEvidence(coverageDetail.Recommendation__c);
        }
    }

    @IsTest
    static void retainedAuthorisationLimitRespectsEvidenceCapAndDmlHeadroom() {
        try {
            OAuthTokenScanner.testDmlRowsUsed = 0;
            System.assert(
                OAuthTokenScanner.getOAuthShellAppLimit(1, 0) > 0,
                'A non-zero shell budget must reserve both usage and post-scanner rows.'
            );
            System.assertEquals(
                7999,
                OAuthTokenScanner.getRetainedUsageRowLimit(7999, 0)
            );
            System.assertEquals(
                8000,
                OAuthTokenScanner.getRetainedUsageRowLimit(8000, 0)
            );
            System.assertEquals(
                8000,
                OAuthTokenScanner.getRetainedUsageRowLimit(8001, 0)
            );

            OAuthTokenScanner.testDmlRowsUsed = 1000;
            System.assertEquals(
                7954,
                OAuthTokenScanner.getRetainedUsageRowLimit(8001, 0)
            );
            System.assertEquals(
                6954,
                OAuthTokenScanner.getRetainedUsageRowLimit(8001, 1000)
            );
            OAuthTokenScanner.testDmlRowsUsed =
                Limits.getLimitDmlRows() -
                (3 + OAuthTokenScanner.getPostScannerDmlReserveRows());
            System.assertEquals(
                3,
                OAuthTokenScanner.getRetainedUsageRowLimit(8001, 0)
            );
            OAuthTokenScanner.testDmlRowsUsed =
                Limits.getLimitDmlRows() -
                OAuthTokenScanner.getPostScannerDmlReserveRows();
            System.assertEquals(
                0,
                OAuthTokenScanner.getRetainedUsageRowLimit(8001, 0)
            );
            System.assertEquals(
                0,
                OAuthTokenScanner.getOAuthShellAppLimit(1, 0)
            );
        } finally {
            OAuthTokenScanner.testDmlRowsUsed = null;
        }
    }

    @IsTest
    static void postScannerReserveMatchesCompletionAndFailureSources() {
        Integer familyRows = SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
            .size();
        Integer controlRows = SecuritySbsControlOutcomeWriterService.MAX_CONTROL_COUNT;
        System.assertEquals(20, familyRows);
        System.assertEquals(500, controlRows);
        System.assertEquals(
            1 + (1 + familyRows + (2 * controlRows) + 1) + (1 + familyRows) + 2,
            OAuthTokenScanner.getPostScannerDmlReserveRows()
        );
        System.assertEquals(
            1046,
            OAuthTokenScanner.getPostScannerDmlReserveRows()
        );
    }

    @IsTest
    static void mandatoryHeadroomFailsBeforeOauthWrites() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-OAUTH-NO-HEADROOM');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                buildSettings('Balanced')
            );
            Boolean controlledFailure = false;
            try {
                OAuthTokenScanner.testDmlRowsUsed = 8951;
                Test.startTest();
                try {
                    OAuthTokenScanner.scanWithTokenRecords(
                        scan.Id,
                        new List<OAuthTokenScanner.TokenRecord>{
                            buildToken(
                                'No Headroom App',
                                UserInfo.getUserId(),
                                'Current User',
                                UserInfo.getUserName(),
                                true,
                                false,
                                System.now(),
                                System.now(),
                                1
                            )
                        }
                    );
                } catch (OAuthTokenScanner.OAuthTokenScannerException ex) {
                    controlledFailure = true;
                }
                Test.stopTest();
            } finally {
                OAuthTokenScanner.testDmlRowsUsed = null;
                restoreProvider(originalProvider);
            }
            System.assertEquals(true, controlledFailure);
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Usage__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
        }
    }

    @IsTest
    static void balancedCapacityShortfallRetainsOneCoverageRow() {
        assertCapacityShortfallRetainsOneCoverageRow('Balanced');
    }

    @IsTest
    static void everythingCapacityShortfallRetainsOneCoverageRow() {
        assertCapacityShortfallRetainsOneCoverageRow('Everything');
    }

    private static void assertCapacityShortfallRetainsOneCoverageRow(
        String evidenceLevel
    ) {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan(
                'SEC-OAUTH-PARTIAL-' + evidenceLevel
            );
            Security_Asset__c connectedAsset = createConnectedAsset();
            createConnectedAssetSource(connectedAsset.Id, 'Demo App');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                buildSettings(evidenceLevel)
            );
            List<OAuthTokenScanner.TokenRecord> tokens = new List<OAuthTokenScanner.TokenRecord>();
            for (Integer tokenIndex = 0; tokenIndex < 8; tokenIndex++) {
                tokens.add(
                    buildToken(
                        'Demo App',
                        UserInfo.getUserId(),
                        'Current User',
                        UserInfo.getUserName(),
                        true,
                        false,
                        System.now(),
                        System.now(),
                        1
                    )
                );
            }
            try {
                OAuthTokenScanner.testDmlRowsUsed =
                    Limits.getLimitDmlRows() -
                    (6 + OAuthTokenScanner.getPostScannerDmlReserveRows());
                Test.startTest();
                OAuthTokenScanner.scanWithTokenRecords(scan.Id, tokens);
                Test.stopTest();
            } finally {
                OAuthTokenScanner.testDmlRowsUsed = null;
                restoreProvider(originalProvider);
            }
            Security_Metric__c observedMetric = [
                SELECT NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'oauth.active_token_count'
                LIMIT 1
            ];
            System.assertEquals(8, observedMetric.NumberValue__c);
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Usage__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
            List<Security_Scan_Detail__c> coverageRows = [
                SELECT
                    DetailType__c,
                    Status__c,
                    ApiType__c,
                    Count__c,
                    SourceRecordId__c,
                    Evidence__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'oauth.source_coverage_gap'
            ];
            System.assertEquals(1, coverageRows.size());
            System.assertEquals(
                'Source Coverage Check',
                coverageRows[0].DetailType__c
            );
            System.assertEquals('incomplete', coverageRows[0].Status__c);
            System.assertEquals(
                'capacity_truncated',
                coverageRows[0].ApiType__c
            );
            System.assertEquals(0, coverageRows[0].Count__c);
            System.assertEquals(null, coverageRows[0].SourceRecordId__c);
            assertNoForbiddenOAuthEvidence(coverageRows[0].Evidence__c);
        }
    }

    @IsTest
    static void authorisationUsageStatusDoesNotInferUseFromCreatedDate() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-OAUTH-USAGE-STATUS');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                buildSettings('Everything')
            );
            Datetime nowValue = System.now();
            List<OAuthTokenScanner.TokenRecord> tokenRecords = new List<OAuthTokenScanner.TokenRecord>{
                buildToken(
                    'Recent App',
                    UserInfo.getUserId(),
                    'Recent User',
                    'recent@example.test',
                    true,
                    false,
                    nowValue.addDays(-30),
                    nowValue.addDays(-1),
                    1
                ),
                buildToken(
                    'Stale App',
                    UserInfo.getUserId(),
                    'Stale User',
                    'stale@example.test',
                    true,
                    false,
                    nowValue.addDays(-120),
                    nowValue.addDays(-91),
                    1
                ),
                buildToken(
                    'Never Used App',
                    UserInfo.getUserId(),
                    'Never Used User',
                    'never-used@example.test',
                    true,
                    false,
                    nowValue.addDays(-120),
                    null,
                    0
                ),
                buildToken(
                    'No Dates App',
                    UserInfo.getUserId(),
                    'No Dates User',
                    'no-dates@example.test',
                    true,
                    false,
                    null,
                    null,
                    null
                )
            };

            try {
                Test.startTest();
                OAuthTokenScanner.scanWithTokenRecords(scan.Id, tokenRecords);
                Test.stopTest();
            } finally {
                restoreProvider(originalProvider);
            }

            Map<String, String> usageStatusByApp = new Map<String, String>();
            for (Security_Asset_Usage__c usageRecord : [
                SELECT LicenceName__c, UsageStatus__c
                FROM Security_Asset_Usage__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                usageStatusByApp.put(
                    usageRecord.LicenceName__c,
                    usageRecord.UsageStatus__c
                );
            }
            System.assertEquals(
                'Used in last 90 days',
                usageStatusByApp.get('Recent App')
            );
            System.assertEquals(
                'Not used in 90+ days',
                usageStatusByApp.get('Stale App')
            );
            System.assertEquals(
                'No recorded use (90+ days old)',
                usageStatusByApp.get('Never Used App'),
                'CreatedDate alone must not claim OAuth authorisation use.'
            );
            System.assertEquals(
                'No recorded use',
                usageStatusByApp.get('No Dates App')
            );
            Security_Metric__c staleMetric = [
                SELECT NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'oauth.stale_token_count'
                LIMIT 1
            ];
            SecurityObservatoryController.PagedScanDetailResponse stalePage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'oauth.stale_token_count',
                null,
                null,
                25
            );
            System.assertEquals(2, staleMetric.NumberValue__c);
            System.assertEquals(
                staleMetric.NumberValue__c,
                stalePage.rows.size()
            );
            Set<String> staleApplications = new Set<String>();
            for (
                SecurityObservatoryController.ScanDetailRow row : stalePage.rows
            ) {
                staleApplications.add(row.application);
            }
            System.assertEquals(
                new Set<String>{ 'Stale App', 'Never Used App' },
                staleApplications
            );
        }
    }

    @IsTest
    static void inactiveOrFrozenCorrelationDedupesUsersAndRetainsTruthfulDetail() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-OAUTH-FROZEN-CORRELATION');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                buildSettings('Everything')
            );
            Datetime createdAt = System.now().addDays(-2);
            Datetime usedAt = System.now().addDays(-1);
            List<OAuthTokenScanner.TokenRecord> tokens = new List<OAuthTokenScanner.TokenRecord>{
                buildToken(
                    'Review App',
                    null,
                    'Normal',
                    'normal@example.test',
                    true,
                    false,
                    createdAt,
                    usedAt,
                    1
                ),
                buildToken(
                    'Review App',
                    null,
                    'Inactive',
                    'inactive@example.test',
                    false,
                    false,
                    createdAt,
                    usedAt,
                    1
                ),
                buildToken(
                    'Review App',
                    null,
                    'Frozen',
                    'frozen@example.test',
                    true,
                    true,
                    createdAt,
                    usedAt,
                    1
                ),
                buildToken(
                    'Review App',
                    null,
                    'Frozen',
                    'frozen@example.test',
                    true,
                    true,
                    createdAt.addMinutes(1),
                    usedAt,
                    2
                ),
                buildToken(
                    'Review App',
                    null,
                    'Both',
                    'both@example.test',
                    false,
                    true,
                    createdAt,
                    usedAt,
                    1
                )
            };
            try {
                Test.startTest();
                OAuthTokenScanner.scanWithTokenRecords(scan.Id, tokens);
                Test.stopTest();
            } finally {
                restoreProvider(originalProvider);
            }

            Map<String, Decimal> counts = new Map<String, Decimal>();
            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                counts.put(metric.MetricKey__c, metric.NumberValue__c);
            }
            System.assertEquals(
                3,
                counts.get('oauth.inactive_user_authorized_user_count')
            );
            System.assertEquals(
                4,
                counts.get('oauth.inactive_user_app_authorization_count')
            );
            System.assertEquals(
                3,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND Severity__c = 'Critical'
                ]
            );
            Map<String, String> findingTitleByUser = new Map<String, String>();
            Map<String, String> findingEvidenceByUser = new Map<String, String>();
            for (Security_Finding__c finding : [
                SELECT SubjectUsername__c, Title__c, Evidence__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                findingTitleByUser.put(
                    finding.SubjectUsername__c,
                    finding.Title__c
                );
                findingEvidenceByUser.put(
                    finding.SubjectUsername__c,
                    finding.Evidence__c
                );
                assertNoForbiddenOAuthEvidence(finding.Evidence__c);
            }
            System.assertEquals(
                false,
                findingTitleByUser.containsKey('normal@example.test')
            );
            System.assertEquals(
                'Inactive user has OAuth app authorisation',
                findingTitleByUser.get('inactive@example.test')
            );
            System.assertEquals(
                'Frozen user has OAuth app authorisation',
                findingTitleByUser.get('frozen@example.test')
            );
            System.assertEquals(
                'Inactive and Frozen user has OAuth app authorisation',
                findingTitleByUser.get('both@example.test')
            );
            System.assert(
                findingEvidenceByUser.get('inactive@example.test')
                    .contains('linked to an inactive user')
            );
            System.assert(
                findingEvidenceByUser.get('frozen@example.test')
                    .contains('linked to a frozen user')
            );
            System.assert(
                findingEvidenceByUser.get('both@example.test')
                    .contains('linked to an inactive and frozen user')
            );

            Map<String, String> detailTypeByUser = new Map<String, String>();
            for (Security_Scan_Detail__c detail : [
                SELECT
                    SubjectUsername__c,
                    DetailType__c,
                    MetricKey__c,
                    ApiType__c,
                    Count__c,
                    Evidence__c,
                    SourceRecordId__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                detailTypeByUser.put(
                    detail.SubjectUsername__c,
                    detail.DetailType__c
                );
                System.assertEquals(null, detail.SourceRecordId__c);
                assertNoForbiddenOAuthEvidence(detail.Evidence__c);
            }
            System.assertEquals(3, detailTypeByUser.size());
            System.assertEquals(
                false,
                detailTypeByUser.containsKey('normal@example.test')
            );
            System.assertEquals(
                'Inactive User OAuth Authorisation',
                detailTypeByUser.get('inactive@example.test')
            );
            System.assertEquals(
                'Frozen User OAuth Authorisation',
                detailTypeByUser.get('frozen@example.test')
            );
            System.assertEquals(
                'Inactive and Frozen User OAuth Authorisation',
                detailTypeByUser.get('both@example.test')
            );

            for (Security_Asset_Usage__c usage : [
                SELECT
                    Username__c,
                    UserActive__c,
                    UserFrozen__c,
                    RiskLevel__c,
                    Evidence__c
                FROM Security_Asset_Usage__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                System.assertEquals(
                    usage.Username__c == 'normal@example.test'
                        ? 'Info'
                        : 'High',
                    usage.RiskLevel__c
                );
                assertNoForbiddenOAuthEvidence(usage.Evidence__c);
            }
        }
    }

    @IsTest
    static void oauthOnlyObservedShellsAreStableDedupedAndSanitised() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c firstScan = createScan('SEC-OAUTH-SHELL-A');
            Security_Scan__c secondScan = createScan('SEC-OAUTH-SHELL-B');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                buildSettings('Everything')
            );
            List<OAuthTokenScanner.TokenRecord> tokenRecords = new List<OAuthTokenScanner.TokenRecord>{
                buildToken(
                    'Trailhead Connected App',
                    null,
                    'Trailhead User',
                    'trailhead@example.test',
                    true,
                    false,
                    System.now().addDays(-5),
                    System.now().addDays(-1),
                    1
                ),
                buildToken(
                    ' trailhead   connected   app ',
                    null,
                    'Trailhead User',
                    'trailhead@example.test',
                    true,
                    false,
                    System.now().addDays(-4),
                    System.now().addDays(-1),
                    2
                ),
                buildToken(
                    ('Unsafe access_token marker ' +
                    SecurityIpTestInputs.IPV4 +
                    ' ' +
                    SecurityIpTestInputs.IPV6),
                    null,
                    'Unsafe User',
                    'unsafe@example.test',
                    true,
                    false,
                    System.now().addDays(-3),
                    System.now().addDays(-1),
                    1
                )
            };

            try {
                Test.startTest();
                OAuthTokenScanner.scanWithTokenRecords(
                    firstScan.Id,
                    tokenRecords
                );
                OAuthTokenScanner.scanWithTokenRecords(
                    secondScan.Id,
                    tokenRecords
                );
                Test.stopTest();
            } finally {
                restoreProvider(originalProvider);
            }

            String expectedTrailheadKey = OAuthTokenScanner.buildOAuthShellAssetKey(
                UserInfo.getOrganizationId(),
                'trailhead connected app'
            );
            List<Security_Asset__c> shellAssets = [
                SELECT
                    Id,
                    Name,
                    AssetKey__c,
                    AssetType__c,
                    AssetStatus__c,
                    RiskLevel__c,
                    AuthenticationType__c
                FROM Security_Asset__c
                WHERE AssetType__c = 'OAuth Client'
                WITH USER_MODE
                ORDER BY Name
            ];
            System.assertEquals(
                2,
                shellAssets.size(),
                'Case and whitespace variants should dedupe to one OAuth shell.'
            );

            Boolean foundStableTrailheadKey = false;
            for (Security_Asset__c assetRecord : shellAssets) {
                System.assert(
                    assetRecord.AssetKey__c.startsWith('OAuthToken:')
                );
                System.assertEquals('OAuth Client', assetRecord.AssetType__c);
                System.assertEquals('Unknown', assetRecord.AssetStatus__c);
                System.assertEquals('Unknown', assetRecord.RiskLevel__c);
                System.assertEquals(
                    'OAuth 2.0',
                    assetRecord.AuthenticationType__c
                );
                assertNoForbiddenOAuthEvidence(assetRecord.Name);
                if (assetRecord.Name == 'Trailhead Connected App') {
                    foundStableTrailheadKey = true;
                    System.assertEquals(
                        expectedTrailheadKey,
                        assetRecord.AssetKey__c
                    );
                }
            }
            System.assertEquals(
                true,
                foundStableTrailheadKey,
                'OAuth shell key should be deterministic from org and observed app name.'
            );

            List<Security_Asset_Source__c> shellSources = [
                SELECT
                    SecurityAsset__c,
                    SourceType__c,
                    SourceObjectApiName__c,
                    SourceRecordName__c,
                    SourceStatus__c,
                    Evidence__c
                FROM Security_Asset_Source__c
                WHERE
                    SourceType__c = 'OAuth Token'
                    AND SourceObjectApiName__c = 'OAuthToken'
                WITH USER_MODE
                ORDER BY SourceRecordName__c
            ];
            System.assertEquals(2, shellSources.size());
            for (Security_Asset_Source__c sourceRecord : shellSources) {
                System.assertNotEquals(null, sourceRecord.SecurityAsset__c);
                System.assertEquals('Unknown', sourceRecord.SourceStatus__c);
                System.assert(
                    sourceRecord.Evidence__c.contains('OAuth usage observed')
                );
                System.assert(
                    sourceRecord.Evidence__c.contains(
                        'ConnectedApplication metadata not returned'
                    )
                );
                System.assert(
                    sourceRecord.Evidence__c.contains('Metadata gap')
                );
                System.assert(
                    sourceRecord.Evidence__c.contains(
                        'Not evaluated for ConnectedApplication metadata'
                    )
                );
                System.assert(
                    sourceRecord.Evidence__c.contains(
                        'Matched by observed app name'
                    )
                );
                assertNoForbiddenOAuthEvidence(
                    sourceRecord.SourceRecordName__c
                );
                assertNoForbiddenOAuthEvidence(sourceRecord.Evidence__c);
            }

            List<Security_Asset_Usage__c> firstScanUsages = [
                SELECT SecurityAsset__c, LicenceName__c, Evidence__c
                FROM Security_Asset_Usage__c
                WHERE SecurityScan__c = :firstScan.Id
                WITH USER_MODE
                ORDER BY LicenceName__c
            ];
            System.assertEquals(
                3,
                firstScanUsages.size(),
                'Each observed authorisation retains its own usage row.'
            );
            Map<Id, Integer> usageCountByAsset = new Map<Id, Integer>();
            for (Security_Asset_Usage__c usageRecord : firstScanUsages) {
                System.assertNotEquals(null, usageRecord.SecurityAsset__c);
                usageCountByAsset.put(
                    usageRecord.SecurityAsset__c,
                    usageCountByAsset.containsKey(usageRecord.SecurityAsset__c)
                        ? usageCountByAsset.get(usageRecord.SecurityAsset__c) +
                          1
                        : 1
                );
                System.assert(
                    usageRecord.Evidence__c.startsWith(
                        'OAuth authorisation observed.'
                    )
                );
                assertNoForbiddenOAuthEvidence(usageRecord.LicenceName__c);
                assertNoForbiddenOAuthEvidence(usageRecord.Evidence__c);
            }
            System.assertEquals(2, usageCountByAsset.size());
            System.assert(
                usageCountByAsset.values().contains(2),
                'Case/whitespace app variants must share a shell without losing an authorisation.'
            );
        }
    }

    @IsTest
    static void topIssuesKeepsFiveSafeAuthorisationRowsAndHighRiskEvidence() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-OAUTH-TOP-ISSUES');
            scan.EffectiveEvidenceLevel__c = 'TopIssues';
            SecurityObservatoryTestAccess.updateRecord(scan);
            Security_Asset__c connectedAsset = createConnectedAsset();
            createConnectedAssetSource(connectedAsset.Id, 'Demo App');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                buildSettings('TopIssues')
            );

            try {
                Test.startTest();
                OAuthTokenScanner.scanWithTokenRecords(
                    scan.Id,
                    buildMixedTokenRecords()
                );
                Test.stopTest();
            } finally {
                restoreProvider(originalProvider);
            }

            System.assertEquals(
                5,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ],
                'TopIssues should keep OAuth summary metrics.'
            );
            System.assertEquals(
                5,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Usage__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ],
                'TopIssues should explain each of five counted authorisations.'
            );
            for (Security_Asset_Usage__c usageRow : [
                SELECT Evidence__c, SourceObjectApiName__c
                FROM Security_Asset_Usage__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                System.assertEquals(
                    'OAuthToken',
                    usageRow.SourceObjectApiName__c
                );
                assertNoForbiddenOAuthEvidence(usageRow.Evidence__c);
            }
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'oauth.source_coverage_gap'
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Asset__c
                    WHERE AssetType__c = 'OAuth Client'
                    WITH USER_MODE
                ],
                'TopIssues should not create OAuth-only shell assets.'
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Source__c
                    WHERE SourceType__c = 'OAuth Token'
                    WITH USER_MODE
                ],
                'TopIssues should not retain OAuthToken shell provenance rows.'
            );

            List<Security_Finding__c> findings = [
                SELECT Title__c, Severity__c, Evidence__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                ORDER BY Title__c
            ];
            System.assertEquals(
                3,
                findings.size(),
                'TopIssues should keep the current high-risk OAuth findings.'
            );
            System.assertEquals('Critical', findings[0].Severity__c);
            System.assertEquals('Critical', findings[1].Severity__c);
            System.assertEquals('High', findings[2].Severity__c);
            for (Security_Finding__c findingRecord : findings) {
                assertNoForbiddenOAuthEvidence(findingRecord.Evidence__c);
            }

            List<Security_Scan_Detail__c> detailRows = [
                SELECT
                    DetailType__c,
                    SourceRecordId__c,
                    Evidence__c,
                    SensitiveDataRedacted__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(
                2,
                detailRows.size(),
                'TopIssues retains high-risk detail without a policy-only capacity row.'
            );
            Set<String> retainedTypes = new Set<String>();
            for (Security_Scan_Detail__c detailRow : detailRows) {
                retainedTypes.add(detailRow.DetailType__c);
                System.assertEquals(null, detailRow.SourceRecordId__c);
                System.assertEquals(true, detailRow.SensitiveDataRedacted__c);
                assertNoForbiddenOAuthEvidence(detailRow.Evidence__c);
            }
            System.assert(
                retainedTypes.contains('Inactive User OAuth Authorisation')
            );
            System.assert(
                retainedTypes.contains('Frozen User OAuth Authorisation')
            );
        }
    }

    @IsTest
    static void topIssuesCapsThirtyAuthorisationsByRiskWithoutCapacityWarning() {
        User testUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(testUser) {
            Security_Scan__c scan = createScan('SEC-OAUTH-TOP-30');
            scan.EffectiveEvidenceLevel__c = 'TopIssues';
            SecurityObservatoryTestAccess.updateRecord(scan);
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                buildSettings('TopIssues')
            );
            List<OAuthTokenScanner.TokenRecord> tokens = new List<OAuthTokenScanner.TokenRecord>();
            Datetime nowValue = System.now();
            for (Integer index = 0; index < 10; index++) {
                tokens.add(
                    buildToken(
                        'Recent ' + index,
                        null,
                        'Recent',
                        'recent' + index + '@example.test',
                        true,
                        false,
                        nowValue.addDays(-5),
                        nowValue.addDays(-1),
                        1
                    )
                );
                tokens.add(
                    buildToken(
                        'Stale ' + index,
                        null,
                        'Stale',
                        'stale' + index + '@example.test',
                        true,
                        false,
                        nowValue.addDays(-120),
                        null,
                        0
                    )
                );
                tokens.add(
                    buildToken(
                        index == 0 ? 'Frozen 0' : 'Inactive ' + index,
                        null,
                        index == 0 ? 'Frozen' : 'Inactive',
                        (index == 0 ? 'frozen' : 'inactive') +
                            index +
                            '@example.test',
                        index == 0,
                        index == 0,
                        nowValue.addDays(-5),
                        nowValue.addDays(-1),
                        1
                    )
                );
            }
            try {
                Test.startTest();
                OAuthTokenScanner.scanWithTokenRecords(scan.Id, tokens);
                Test.stopTest();
            } finally {
                restoreProvider(originalProvider);
            }
            Security_Metric__c aggregate = [
                SELECT NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'oauth.active_token_count'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(30, aggregate.NumberValue__c);
            List<Security_Asset_Usage__c> retained = [
                SELECT Username__c, LicenceName__c, Evidence__c
                FROM Security_Asset_Usage__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(25, retained.size());
            Integer inactiveCount = 0;
            Integer frozenCount = 0;
            Integer staleCount = 0;
            Integer recentCount = 0;
            Set<String> recentApps = new Set<String>();
            for (Security_Asset_Usage__c row : retained) {
                if (row.Username__c.startsWith('inactive'))
                    inactiveCount++;
                if (row.Username__c.startsWith('frozen'))
                    frozenCount++;
                if (row.Username__c.startsWith('stale'))
                    staleCount++;
                if (row.Username__c.startsWith('recent')) {
                    recentCount++;
                    recentApps.add(row.LicenceName__c);
                }
                assertNoForbiddenOAuthEvidence(row.Evidence__c);
            }
            System.assertEquals(9, inactiveCount);
            System.assertEquals(1, frozenCount);
            System.assertEquals(10, staleCount);
            System.assertEquals(5, recentCount);
            System.assertEquals(
                new Set<String>{
                    'Recent 0',
                    'Recent 1',
                    'Recent 2',
                    'Recent 3',
                    'Recent 4'
                },
                recentApps,
                'Safe stable keys must decide equal-priority authorisation ties.'
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'oauth.source_coverage_gap'
                    WITH USER_MODE
                ]
            );
        }
    }

    @IsTest
    static void topIssuesCapacityShortfallRetainsOneCoverageRow() {
        assertCapacityShortfallRetainsOneCoverageRow('TopIssues');
    }

    @IsTest
    static void balancedKeepsSanitisedOauthUsageRows() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-OAUTH-BALANCED');
            Security_Asset__c connectedAsset = createConnectedAsset();
            createConnectedAssetSource(connectedAsset.Id, 'Demo App');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                buildSettings('Balanced')
            );

            try {
                Test.startTest();
                OAuthTokenScanner.scanWithTokenRecords(
                    scan.Id,
                    buildMixedTokenRecords()
                );
                Test.stopTest();
            } finally {
                restoreProvider(originalProvider);
            }

            List<Security_Asset_Usage__c> usageRows = [
                SELECT
                    SecurityAsset__c,
                    LicenceName__c,
                    UsageStatus__c,
                    UseCount__c,
                    Evidence__c
                FROM Security_Asset_Usage__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                ORDER BY LicenceName__c
            ];
            System.assertEquals(
                5,
                usageRows.size(),
                'Balanced evidence should retain one safe row per OAuth authorisation.'
            );

            Integer linkedDemoUsageCount = 0;
            Set<Decimal> linkedDemoUseCounts = new Set<Decimal>();
            for (Security_Asset_Usage__c usageRecord : usageRows) {
                assertNoForbiddenOAuthEvidence(usageRecord.Evidence__c);
                if (usageRecord.LicenceName__c == 'Demo App') {
                    linkedDemoUsageCount++;
                    linkedDemoUseCounts.add(usageRecord.UseCount__c);
                    System.assertEquals(
                        connectedAsset.Id,
                        usageRecord.SecurityAsset__c
                    );
                }
            }
            System.assertEquals(2, linkedDemoUsageCount);
            System.assertEquals(new Set<Decimal>{ 2, 3 }, linkedDemoUseCounts);
            System.assertEquals(
                3,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ],
                'Balanced should keep TopIssues findings.'
            );
            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ],
                'Balanced should keep critical inactive or frozen-user OAuth detail.'
            );
        }
    }

    @IsTest
    static void missingSettingsFallBackToTopIssuesForOauthStorage() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c missingScan = createScan(
                'SEC-OAUTH-FALLBACK-MISSING'
            );
            Security_Asset__c connectedAsset = createConnectedAsset();
            createConnectedAssetSource(connectedAsset.Id, 'Demo App');

            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                null
            );

            try {
                Test.startTest();
                OAuthTokenScanner.scanWithTokenRecords(
                    missingScan.Id,
                    buildMixedTokenRecords()
                );
                Test.stopTest();
            } finally {
                restoreProvider(originalProvider);
            }

            assertTopIssuesFallbackShape(missingScan.Id);
        }
    }

    @IsTest
    static void invalidExposureFallsBackToTopIssuesForOauthStorage() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c invalidScan = createScan(
                'SEC-OAUTH-FALLBACK-INVALID'
            );
            Security_Asset__c connectedAsset = createConnectedAsset();
            createConnectedAssetSource(connectedAsset.Id, 'Demo App');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
                buildSettings('Nope')
            );

            try {
                Test.startTest();
                OAuthTokenScanner.scanWithTokenRecords(
                    invalidScan.Id,
                    buildMixedTokenRecords()
                );
                Test.stopTest();
            } finally {
                restoreProvider(originalProvider);
            }

            assertTopIssuesFallbackShape(invalidScan.Id);
        }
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
        SecurityObservatorySettingsService.EffectiveSettings settings
    ) {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = SecurityObservatoryExposurePolicy.settingsProvider;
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

    private static SecurityObservatorySettingsService.EffectiveSettings buildSettings(
        String exposureLevel
    ) {
        SecurityObservatorySettingsService.EffectiveSettings settings = new SecurityObservatorySettingsService.EffectiveSettings();
        settings.retentionCompletedScans = 4;
        settings.maxRetentionCompletedScans = 10;
        settings.preserveMonthlyBaseline = true;
        settings.scanCadence = 'Monthly';
        settings.exposureLevel = exposureLevel;
        settings.allowEverythingInProduction = false;
        settings.isActive = true;
        settings.isProduction = false;
        settings.configuredRecordFound = true;
        settings.usingFallback = false;
        settings.warnings = new List<String>();
        return settings;
    }

    private static void assertTopIssuesFallbackShape(Id scanId) {
        System.assertEquals(
            5,
            [
                SELECT COUNT()
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scanId
                WITH USER_MODE
            ]
        );
        System.assertEquals(
            5,
            [
                SELECT COUNT()
                FROM Security_Asset_Usage__c
                WHERE SecurityScan__c = :scanId
                WITH USER_MODE
            ]
        );
        System.assertEquals(
            3,
            [
                SELECT COUNT()
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scanId
                WITH USER_MODE
            ]
        );
        System.assertEquals(
            2,
            [
                SELECT COUNT()
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scanId
                WITH USER_MODE
            ]
        );
    }

    private static List<OAuthTokenScanner.TokenRecord> buildMixedTokenRecords() {
        return new List<OAuthTokenScanner.TokenRecord>{
            buildToken(
                'Demo App',
                UserInfo.getUserId(),
                'Current User',
                UserInfo.getUserName(),
                true,
                false,
                System.now().addDays(-10),
                System.now().addDays(-1),
                3
            ),
            buildToken(
                'Demo App',
                UserInfo.getUserId(),
                'Current User',
                UserInfo.getUserName(),
                true,
                false,
                System.now().addDays(-150),
                System.now().addDays(-120),
                2
            ),
            buildToken(
                'Stale Only App',
                UserInfo.getUserId(),
                'Current User',
                UserInfo.getUserName(),
                true,
                false,
                System.now().addDays(-140),
                null,
                null
            ),
            buildToken(
                'Inactive User App',
                null,
                'Inactive User',
                'inactive@example.test',
                false,
                false,
                System.now().addDays(-5),
                System.now().addDays(-1),
                1
            ),
            buildToken(
                null,
                null,
                'Frozen User',
                'frozen@example.test',
                true,
                true,
                System.now().addDays(-2),
                System.now().addDays(-1),
                1
            )
        };
    }

    private static void assertNoForbiddenOAuthEvidence(String evidence) {
        String loweredEvidence = String.valueOf(evidence).toLowerCase();
        System.assert(!loweredEvidence.contains('access_token'));
        System.assert(!loweredEvidence.contains('refresh_token'));
        System.assert(!loweredEvidence.contains('authorization:'));
        System.assert(!loweredEvidence.contains('bearer '));
        System.assert(!loweredEvidence.contains('sessionid'));
        System.assert(!loweredEvidence.contains('session_id'));
        System.assert(!loweredEvidence.contains('client_secret'));
        System.assert(!loweredEvidence.contains(SecurityIpTestInputs.IPV4));
        System.assert(!loweredEvidence.contains(SecurityIpTestInputs.IPV6));
        System.assert(!loweredEvidence.contains('private key'));
        System.assert(!loweredEvidence.contains('-----begin'));
        System.assert(
            !loweredEvidence.contains('00d'),
            'Evidence should not contain token-like Salesforce Id prefixes.'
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
        scan.Summary__c = 'OAuth scanner test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static Security_Asset__c createConnectedAsset() {
        Security_Asset__c assetRecord = new Security_Asset__c();
        assetRecord.Name = 'Demo App';
        assetRecord.AssetKey__c = 'ConnectedApplication:DEMO';
        assetRecord.AssetType__c = 'Connected App';
        assetRecord.AssetStatus__c = 'Active';
        assetRecord.RiskLevel__c = 'Unknown';
        assetRecord.PubliclyExposed__c = false;
        assetRecord.AuthenticationType__c = 'OAuth 2.0';
        assetRecord.ExternalSystem__c = 'Salesforce';
        assetRecord.CurrentSnapshotHash__c = 'demo-hash';
        assetRecord.FirstSeenAt__c = System.now();
        assetRecord.LastSeenAt__c = System.now();
        assetRecord.LastChangedAt__c = System.now();
        insert assetRecord;
        return assetRecord;
    }

    private static void createConnectedAssetSource(
        Id assetId,
        String sourceName
    ) {
        Security_Asset_Source__c sourceRecord = new Security_Asset_Source__c();
        sourceRecord.SecurityAsset__c = assetId;
        sourceRecord.AssetSourceKey__c =
            UserInfo.getOrganizationId() +
            '|ConnectedApplication|' +
            sourceName.trim().toLowerCase();
        sourceRecord.SourceOrgId__c = UserInfo.getOrganizationId();
        sourceRecord.SourceOrgName__c = 'Test Org';
        sourceRecord.SourceOrgType__c = 'Sandbox';
        sourceRecord.SourceType__c = 'Connected App';
        sourceRecord.SourceObjectApiName__c = 'ConnectedApplication';
        sourceRecord.SourceRecordId__c = 'DEMO';
        sourceRecord.SourceRecordName__c = sourceName;
        sourceRecord.SourceStatus__c = 'Active';
        sourceRecord.FirstSeenAt__c = System.now();
        sourceRecord.LastSeenAt__c = System.now();
        sourceRecord.LastChangedAt__c = System.now();
        sourceRecord.SnapshotHash__c = 'demo-source-hash';
        sourceRecord.Evidence__c = 'Sanitised Connected App source evidence.';
        sourceRecord.RetainUntil__c = Date.today().addDays(365);
        insert sourceRecord;
    }

    private static OAuthTokenScanner.TokenRecord buildToken(
        String appName,
        Id userId,
        String displayName,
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
        tokenRecord.displayName = displayName;
        tokenRecord.username = username;
        tokenRecord.userActive = userActive;
        tokenRecord.userFrozen = userFrozen;
        tokenRecord.createdDate = createdDate;
        tokenRecord.lastUsedDate = lastUsedDate;
        tokenRecord.useCount = useCount;
        return tokenRecord;
    }
}
