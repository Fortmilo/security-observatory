@IsTest
private class SalesforceUserLicenceScannerTest {
    private class LowHeadroomGovernorLimitProvider extends SecurityLicenceAssignmentCaptureService.GovernorLimitProvider {
        private Integer dmlLimit;

        private LowHeadroomGovernorLimitProvider(Integer dmlLimit) {
            this.dmlLimit = dmlLimit;
        }

        protected override Integer getDmlRows() {
            return 0;
        }

        protected override Integer getLimitDmlRows() {
            return dmlLimit;
        }
    }

    private class BoundedAssignmentProvider extends SecurityLicenceAssignmentCaptureService.AssignmentProvider {
        private Integer invocationCount = 0;
        private Integer requestedRowLimit;

        protected override SecurityLicenceAssignmentCaptureService.CaptureQueryResult queryAssignments(
            String licenceFamily,
            Set<String> holdingIds,
            Integer rowLimit
        ) {
            invocationCount++;
            requestedRowLimit = rowLimit;
            System.assertEquals(
                SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER,
                licenceFamily
            );
            System.assert(holdingIds.contains('100000000000097AAA'));
            SecurityLicenceAssignmentCaptureService.AssignmentEvidence evidence = new SecurityLicenceAssignmentCaptureService.AssignmentEvidence();
            evidence.holdingId = '100000000000097AAA';
            evidence.assigneeUserId = UserInfo.getUserId();
            evidence.displayName = 'Bounded User Licence Assignee';
            evidence.username = 'bounded-user-licence@example.test';
            evidence.active = true;
            SecurityLicenceAssignmentCaptureService.CaptureQueryResult result = new SecurityLicenceAssignmentCaptureService.CaptureQueryResult();
            result.rows.add(evidence);
            result.truncated = true;
            return result;
        }
    }

    @IsTest
    static void emptyHoldingsCannotBypassMetricInsertHeadroomGuard() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'usrhdroom'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            SalesforceUserLicenceScanner.testLicenceRecords = new List<SalesforceUserLicenceScanner.LicenceRecord>();
            SecurityLicenceAssignmentCaptureService.GovernorLimitProvider originalGovernor = SecurityLicenceAssignmentCaptureService.governorLimitProvider;
            Integer reserve = SecurityLicenceAssignmentCaptureService.getRequiredPostCaptureReserve(
                SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER
            );
            SecurityLicenceAssignmentCaptureService.governorLimitProvider = new LowHeadroomGovernorLimitProvider(
                reserve + 1
            );

            try {
                Boolean refused = false;
                String refusalMessage;
                Integer dmlRowsBefore;
                Integer dmlRowsAfter;
                Test.startTest();
                try {
                    dmlRowsBefore = Limits.getDmlRows();
                    try {
                        SalesforceUserLicenceScanner.scan(scan.Id);
                    } catch (SecurityLicenceAssignmentCaptureService.CaptureException expected) {
                        refused = true;
                        refusalMessage = expected.getMessage();
                    }
                    dmlRowsAfter = Limits.getDmlRows();
                } finally {
                    Test.stopTest();
                }

                System.assertEquals(true, refused);
                System.assertEquals(
                    'Licence scanner metric insert could not preserve required DML headroom.',
                    refusalMessage
                );
                System.assertEquals(dmlRowsBefore, dmlRowsAfter);
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE SecurityScan__c = :scan.Id
                    ]
                );
            } finally {
                SecurityLicenceAssignmentCaptureService.governorLimitProvider = originalGovernor;
                SalesforceUserLicenceScanner.testLicenceRecords = null;
            }
        }
    }

    @IsTest
    static void balancedEvidenceCannotBypassAssetInsertHeadroomGuard() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'usrbalhd'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            scan.EffectiveEvidenceLevel__c = 'Balanced';
            SecurityObservatoryTestAccess.updateRecord(scan);
            String holdingId = '100000000000098AAA';
            String assetKey = 'UserLicense:' + holdingId;
            SalesforceUserLicenceScanner.testLicenceRecords = new List<SalesforceUserLicenceScanner.LicenceRecord>{
                buildLicence(
                    holdingId,
                    'Balanced Headroom Licence',
                    10,
                    1,
                    'Active'
                )
            };
            SecurityLicenceAssignmentCaptureService.GovernorLimitProvider originalGovernor = SecurityLicenceAssignmentCaptureService.governorLimitProvider;
            Integer reserve = SecurityLicenceAssignmentCaptureService.getRequiredPostCaptureReserve(
                SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER
            );
            SecurityLicenceAssignmentCaptureService.governorLimitProvider = new LowHeadroomGovernorLimitProvider(
                reserve
            );

            try {
                Boolean refused = false;
                String refusalMessage;
                Integer dmlRowsBefore;
                Integer dmlRowsAfter;
                Test.startTest();
                try {
                    dmlRowsBefore = Limits.getDmlRows();
                    try {
                        SalesforceUserLicenceScanner.scan(scan.Id);
                    } catch (SecurityLicenceAssignmentCaptureService.CaptureException expected) {
                        refused = true;
                        refusalMessage = expected.getMessage();
                    }
                    dmlRowsAfter = Limits.getDmlRows();
                } finally {
                    Test.stopTest();
                }

                System.assertEquals(true, refused);
                System.assertEquals(
                    'Licence scanner asset insert could not preserve required DML headroom.',
                    refusalMessage
                );
                System.assertEquals(dmlRowsBefore, dmlRowsAfter);
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Asset__c
                        WHERE AssetKey__c = :assetKey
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
            } finally {
                SecurityLicenceAssignmentCaptureService.governorLimitProvider = originalGovernor;
                SalesforceUserLicenceScanner.testLicenceRecords = null;
            }
        }
    }

    @IsTest
    static void topIssuesRetainsRiskWithoutLicenceInventory() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            scan.EffectiveEvidenceLevel__c = 'TopIssues';
            SecurityObservatoryTestAccess.updateRecord(scan);
            SalesforceUserLicenceScanner.testLicenceRecords = new List<SalesforceUserLicenceScanner.LicenceRecord>{
                buildLicence(
                    '100000000000099AAA',
                    'Top Issues User Licence',
                    10,
                    10,
                    'Active'
                )
            };

            Test.startTest();
            SalesforceUserLicenceScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
            System.assertEquals(0, [SELECT COUNT() FROM Security_Asset__c]);
            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_Asset_Source__c]
            );
        }
    }

    @IsTest
    static void everythingInvokesBoundedAssignmentCaptureAndPropagatesIncomplete() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'usrevery'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            scan.EffectiveEvidenceLevel__c = 'Everything';
            SecurityObservatoryTestAccess.updateRecord(scan);
            SalesforceUserLicenceScanner.testLicenceRecords = new List<SalesforceUserLicenceScanner.LicenceRecord>{
                buildLicence(
                    '100000000000097AAA',
                    'Everything User Licence',
                    10,
                    2,
                    'Active'
                )
            };
            BoundedAssignmentProvider provider = new BoundedAssignmentProvider();
            SecurityLicenceAssignmentCaptureService.AssignmentProvider originalProvider = SecurityLicenceAssignmentCaptureService.assignmentProvider;
            SecurityLicenceAssignmentCaptureService.assignmentProvider = provider;

            try {
                Test.startTest();
                SalesforceUserLicenceScanner.scan(scan.Id);
                Test.stopTest();

                System.assertEquals(1, provider.invocationCount);
                System.assert(provider.requestedRowLimit > 0);
                System.assert(
                    provider.requestedRowLimit <=
                    SecurityLicenceAssignmentCaptureService.MAX_ASSIGNMENT_ROWS_PER_FAMILY +
                    1
                );
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Asset_Usage__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ]
                );
                String captureDetailType = SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE;
                String expectedDetailType = SecurityLicenceAssignmentCaptureService.EXPECTED_DETAIL_TYPE;
                Security_Scan_Detail__c captureSummary = [
                    SELECT Status__c, Count__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND DetailType__c = :captureDetailType
                    WITH USER_MODE
                    LIMIT 1
                ];
                Security_Scan_Detail__c expectedSummary = [
                    SELECT Count__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND DetailType__c = :expectedDetailType
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals('Incomplete', captureSummary.Status__c);
                System.assertNotEquals('Complete', captureSummary.Status__c);
                System.assertEquals(1, captureSummary.Count__c);
                System.assertEquals(2, expectedSummary.Count__c);
            } finally {
                SecurityLicenceAssignmentCaptureService.assignmentProvider = originalProvider;
                SalesforceUserLicenceScanner.testLicenceRecords = null;
            }
        }
    }

    @IsTest
    static void scanCreatesMetricsFindingsSourcesAndDetails() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            SalesforceUserLicenceScanner.testLicenceRecords = new List<SalesforceUserLicenceScanner.LicenceRecord>{
                buildLicence(
                    '100000000000001AAA',
                    'Salesforce',
                    100,
                    50,
                    'Active'
                ),
                buildLicence('100000000000002AAA', 'Platform', 10, 9, 'Active'),
                buildLicence(
                    '100000000000003AAA',
                    'Platform Zero',
                    20,
                    20,
                    'Active'
                )
            };

            Test.startTest();
            SalesforceUserLicenceScanner.scan(scan.Id);
            Test.stopTest();
            Id scanSourceOrgId = getScanSourceOrgId(scan.Id);

            System.assertEquals(
                3,
                [
                    SELECT COUNT()
                    FROM Security_Asset__c
                    WHERE AssetKey__c LIKE 'UserLicense:%'
                ]
            );

            Security_Asset_Source__c lowSource = [
                SELECT
                    SourceType__c,
                    LicenceSource__c,
                    LicenceName__c,
                    AllowedLicenceCount__c,
                    UsedLicenceCount__c,
                    AvailableLicenceCount__c,
                    LicenceWarningLevel__c,
                    IsPaidOrControlledLicence__c
                FROM Security_Asset_Source__c
                WHERE SourceRecordName__c = 'Platform'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(
                'Salesforce User License',
                lowSource.SourceType__c
            );
            System.assertEquals(
                'Salesforce User License',
                lowSource.LicenceSource__c
            );
            System.assertEquals('Platform', lowSource.LicenceName__c);
            System.assertEquals(10, lowSource.AllowedLicenceCount__c);
            System.assertEquals(9, lowSource.UsedLicenceCount__c);
            System.assertEquals(1, lowSource.AvailableLicenceCount__c);
            System.assertEquals('Medium', lowSource.LicenceWarningLevel__c);
            System.assertEquals(true, lowSource.IsPaidOrControlledLicence__c);

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id AND Section__c = 'Licences'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(2, metricsByKey.size());
            System.assertEquals(
                3,
                metricsByKey.get('salesforce_user_licences.total_count')
                    .NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('salesforce_user_licences.low_available_count')
                    .NumberValue__c
            );
            System.assertEquals(
                'High',
                metricsByKey.get('salesforce_user_licences.low_available_count')
                    .Severity__c
            );

            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'salesforce_user_licences.low_available:%'
                    WITH USER_MODE
                ]
            );

            Map<String, Security_Finding__c> findingsBySourceName = new Map<String, Security_Finding__c>();

            for (Security_Finding__c finding : [
                SELECT
                    FindingKey__c,
                    FindingFingerprint__c,
                    SourceRecordName__c,
                    Severity__c,
                    Evidence_Type__c,
                    Source_Org__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                findingsBySourceName.put(finding.SourceRecordName__c, finding);
            }

            System.assertEquals(
                'Medium',
                findingsBySourceName.get('Platform').Severity__c
            );
            System.assertEquals(
                'High',
                findingsBySourceName.get('Platform Zero').Severity__c
            );
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                findingsBySourceName.get('Platform').Evidence_Type__c
            );
            System.assertEquals(
                scanSourceOrgId,
                findingsBySourceName.get('Platform').Source_Org__c
            );
            System.assert(
                findingsBySourceName.get('Platform')
                    .FindingKey__c.startsWith(
                        'salesforce_user_licences.low_available:'
                    )
            );
            System.assertNotEquals(
                null,
                findingsBySourceName.get('Platform').FindingFingerprint__c
            );

            List<Security_Scan_Detail__c> detailRows = [
                SELECT
                    DetailType__c,
                    MetricKey__c,
                    SubjectName__c,
                    SourceObjectApiName__c,
                    SourceRecordId__c,
                    SourceRecordName__c,
                    Status__c,
                    Count__c,
                    Application__c,
                    Platform__c,
                    LoginType__c,
                    ApiType__c,
                    RiskLevel__c,
                    Evidence__c,
                    SensitiveDataRedacted__c,
                    DetailKey__c,
                    Evidence_Type__c,
                    Source_Org__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(5, detailRows.size());
            System.assertEquals(
                3,
                countDetailsForMetric(
                    detailRows,
                    'salesforce_user_licences.total_count'
                )
            );
            System.assertEquals(
                2,
                countDetailsForMetric(
                    detailRows,
                    'salesforce_user_licences.low_available_count'
                )
            );

            Security_Scan_Detail__c lowDetail = findDetail(
                detailRows,
                'salesforce_user_licences.low_available_count',
                'Platform'
            );
            Security_Scan_Detail__c zeroDetail = findDetail(
                detailRows,
                'salesforce_user_licences.low_available_count',
                'Platform Zero'
            );

            System.assertEquals(
                'Salesforce User Licence Low Availability',
                lowDetail.DetailType__c
            );
            System.assertEquals(
                'UserLicense',
                lowDetail.SourceObjectApiName__c
            );
            System.assertEquals(
                '100000000000002AAA',
                lowDetail.SourceRecordId__c
            );
            System.assertEquals('Platform', lowDetail.SourceRecordName__c);
            System.assertEquals('Active', lowDetail.Status__c);
            System.assertEquals(1, lowDetail.Count__c);
            System.assert(lowDetail.Application__c.contains('Total 10'));
            System.assert(lowDetail.Application__c.contains('Used 9'));
            System.assert(lowDetail.Application__c.contains('Available 1'));
            System.assertEquals('No expiry exposed', lowDetail.Platform__c);
            System.assertEquals('Platform', lowDetail.LoginType__c);
            System.assertEquals(
                'Salesforce User License',
                lowDetail.ApiType__c
            );
            System.assertEquals('Medium', lowDetail.RiskLevel__c);
            System.assertEquals(true, lowDetail.SensitiveDataRedacted__c);
            System.assertEquals(
                SecurityEvidenceType.OBSERVED,
                lowDetail.Evidence_Type__c
            );
            System.assertEquals(scanSourceOrgId, lowDetail.Source_Org__c);
            System.assertNotEquals(null, lowDetail.DetailKey__c);

            System.assertEquals(0, zeroDetail.Count__c);
            System.assertEquals('High', zeroDetail.RiskLevel__c);
            System.assertEquals(
                SecurityEvidenceType.OBSERVED,
                zeroDetail.Evidence_Type__c
            );

            Map<String, String> expectedLicenceIdsByName = new Map<String, String>{
                'Salesforce' => '100000000000001AAA',
                'Platform' => '100000000000002AAA',
                'Platform Zero' => '100000000000003AAA'
            };
            for (Security_Scan_Detail__c detail : detailRows) {
                System.assertEquals(
                    expectedLicenceIdsByName.get(detail.SourceRecordName__c),
                    detail.SourceRecordId__c
                );
                System.assertEquals(
                    SecurityEvidenceType.OBSERVED,
                    detail.Evidence_Type__c
                );
                System.assertEquals(scanSourceOrgId, detail.Source_Org__c);
                System.assertNotEquals(null, detail.DetailKey__c);
                System.assert(!detail.Evidence__c.contains('10000000000000'));
                System.assert(!detail.Evidence__c.contains('access_token'));
                System.assert(!detail.Evidence__c.contains('refresh_token'));
                System.assert(!detail.Evidence__c.contains('sessionId'));
                System.assert(
                    !detail.Evidence__c.contains(SecurityIpTestInputs.IPV4)
                );
            }
        }
    }

    @IsTest
    static void scanCreatesHighSeverityFindingWhenRemainingIsZero() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            SalesforceUserLicenceScanner.testLicenceRecords = new List<SalesforceUserLicenceScanner.LicenceRecord>{
                buildLicence(
                    '100000000000004AAA',
                    'Platform Exhausted',
                    5,
                    5,
                    'Active'
                )
            };

            Test.startTest();
            SalesforceUserLicenceScanner.scan(scan.Id);
            Test.stopTest();
            Id scanSourceOrgId = getScanSourceOrgId(scan.Id);

            Security_Finding__c finding = [
                SELECT Severity__c, Evidence_Type__c, Source_Org__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals('High', finding.Severity__c);
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                finding.Evidence_Type__c
            );
            System.assertEquals(scanSourceOrgId, finding.Source_Org__c);
        }
    }

    @IsTest
    static void scanSkipsLowAvailabilityFindingWhenAvailabilityIsUnknown() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            SalesforceUserLicenceScanner.testLicenceRecords = new List<SalesforceUserLicenceScanner.LicenceRecord>{
                buildLicence(
                    '100000000000005AAA',
                    'Unknown Total',
                    null,
                    2,
                    'Active'
                ),
                buildLicence(
                    '100000000000006AAA',
                    'Unknown Used',
                    10,
                    null,
                    'Active'
                ),
                buildLicence('100000000000007AAA', 'Zero Total', 0, 0, 'Active')
            };

            Test.startTest();
            SalesforceUserLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Security_Metric__c lowAvailabilityMetric = [
                SELECT NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'salesforce_user_licences.low_available_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(0, lowAvailabilityMetric.NumberValue__c);
            System.assertEquals('None', lowAvailabilityMetric.Severity__c);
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
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'salesforce_user_licences.low_available_count'
                    WITH USER_MODE
                ]
            );
        }
    }

    @IsTest
    static void scanCreatesZeroMetricsWithoutFindingsOrDetailsWhenNoLicencesExist() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            SalesforceUserLicenceScanner.testLicenceRecords = new List<SalesforceUserLicenceScanner.LicenceRecord>();

            Test.startTest();
            SalesforceUserLicenceScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT NumberValue__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id AND Section__c = 'Licences'
                WITH USER_MODE
            ];

            System.assertEquals(2, metrics.size());

            for (Security_Metric__c metric : metrics) {
                System.assertEquals(0, metric.NumberValue__c);
            }

            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );

            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
        }
    }

    @IsTest
    static void scanUsesUserLicenseQueryAndSourceFallbackWhenNoTestRecordsProvided() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan(
                null,
                null,
                'SALESFORCE-USER-LICENCE-LIVE-QUERY'
            );
            Integer expectedLicenceCount = [
                SELECT COUNT()
                FROM UserLicense
                WITH USER_MODE
            ];
            Security_Scan__c persistedScan = [
                SELECT SourceOrgId__c, SourceOrgName__c
                FROM Security_Scan__c
                WHERE Id = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];
            SalesforceUserLicenceScanner.testLicenceRecords = null;

            Test.startTest();
            SalesforceUserLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Security_Metric__c totalMetric = [
                SELECT NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'salesforce_user_licences.total_count'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                expectedLicenceCount,
                Integer.valueOf(totalMetric.NumberValue__c)
            );
            System.assertEquals(
                expectedLicenceCount == 0 ? 'None' : 'Info',
                totalMetric.Severity__c
            );

            List<Security_Asset_Source__c> sourceRows = [
                SELECT
                    SourceOrgId__c,
                    SourceOrgName__c,
                    SourceType__c,
                    SourceObjectApiName__c,
                    Evidence__c
                FROM Security_Asset_Source__c
                WHERE SourceType__c = 'Salesforce User License'
                WITH USER_MODE
            ];
            System.assertEquals(expectedLicenceCount, sourceRows.size());

            if (!sourceRows.isEmpty()) {
                System.assertEquals(
                    persistedScan.SourceOrgId__c,
                    sourceRows[0].SourceOrgId__c
                );
                System.assertEquals(
                    persistedScan.SourceOrgName__c,
                    sourceRows[0].SourceOrgName__c
                );
                System.assertEquals(
                    'UserLicense',
                    sourceRows[0].SourceObjectApiName__c
                );
                System.assert(
                    !sourceRows[0].Evidence__c.contains('access_token')
                );
                System.assert(
                    !sourceRows[0].Evidence__c.contains('refresh_token')
                );
                System.assert(!sourceRows[0].Evidence__c.contains('sessionId'));
            }

            List<Security_Scan_Detail__c> detailRows = [
                SELECT SourceRecordId__c, SensitiveDataRedacted__c, Evidence__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            for (Security_Scan_Detail__c detail : detailRows) {
                System.assert(
                    Pattern.matches(
                        '^[A-Za-z0-9]{15,18}$',
                        detail.SourceRecordId__c
                    ),
                    'Live licence details must preserve a stable Salesforce holding identifier.'
                );
                System.assertEquals(true, detail.SensitiveDataRedacted__c);
                System.assert(!detail.Evidence__c.contains('access_token'));
                System.assert(!detail.Evidence__c.contains('refresh_token'));
                System.assert(!detail.Evidence__c.contains('sessionId'));
            }
        }
    }

    @IsTest
    static void scanUpdatesExistingAssetAndSourceForUnlimitedUnknownLicences() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan(
                null,
                null,
                'SALESFORCE-USER-LICENCE-UPDATE'
            );
            String licenceId = '100000000000008AAA';
            String assetKey = 'UserLicense:' + licenceId;
            String sourceKey =
                UserInfo.getOrganizationId() +
                '|UserLicense|' +
                licenceId;
            Security_Scan__c persistedScan = [
                SELECT SourceOrgId__c, SourceOrgName__c
                FROM Security_Scan__c
                WHERE Id = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];

            Security_Asset__c existingAsset = new Security_Asset__c(
                Name = 'Old Licence Asset',
                AssetKey__c = assetKey,
                AssetType__c = 'Other',
                AssetStatus__c = 'Active',
                ExternalSystem__c = 'Salesforce',
                RiskLevel__c = 'Unknown'
            );
            insert existingAsset;

            Security_Asset_Source__c existingSource = new Security_Asset_Source__c(
                SecurityAsset__c = existingAsset.Id,
                AssetSourceKey__c = sourceKey,
                SourceOrgId__c = 'OLD-ORG',
                SourceOrgName__c = 'Old Org Name',
                SourceOrgType__c = 'Sandbox',
                SourceType__c = 'Salesforce User License',
                SourceObjectApiName__c = 'UserLicense',
                SourceRecordId__c = licenceId,
                SourceRecordName__c = 'Old Licence Name',
                SourceStatus__c = 'Active',
                FirstSeenAt__c = System.now().addDays(-5),
                LastSeenAt__c = System.now().addDays(-5),
                LastChangedAt__c = System.now().addDays(-5),
                SnapshotHash__c = 'old-hash',
                Evidence__c = 'Old source evidence.',
                RetainUntil__c = Date.today().addDays(30),
                LicenceSource__c = 'Salesforce User License',
                LicenceName__c = 'Old Licence Name',
                LicenceWarningLevel__c = 'Info',
                IsPaidOrControlledLicence__c = true
            );
            insert existingSource;

            SalesforceUserLicenceScanner.testLicenceRecords = new List<SalesforceUserLicenceScanner.LicenceRecord>{
                buildLicence(licenceId, 'Unlimited Support', -1, 3, ' ')
            };

            Test.startTest();
            SalesforceUserLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Security_Asset__c updatedAsset = [
                SELECT
                    Id,
                    Name,
                    AssetStatus__c,
                    PayType__c,
                    PurchasedLicenceCount__c,
                    AssignedLicenceCount__c
                FROM Security_Asset__c
                WHERE AssetKey__c = :assetKey
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(existingAsset.Id, updatedAsset.Id);
            System.assertEquals('Unlimited Support', updatedAsset.Name);
            System.assertEquals('Unknown', updatedAsset.AssetStatus__c);
            System.assertEquals('Unknown', updatedAsset.PayType__c);
            System.assertEquals(null, updatedAsset.PurchasedLicenceCount__c);
            System.assertEquals(3, updatedAsset.AssignedLicenceCount__c);

            Security_Asset_Source__c updatedSource = [
                SELECT
                    Id,
                    SecurityAsset__c,
                    SourceOrgId__c,
                    SourceOrgName__c,
                    SourceStatus__c,
                    AllowedLicenceCount__c,
                    UsedLicenceCount__c,
                    AvailableLicenceCount__c,
                    LicenceWarningLevel__c,
                    IsPaidOrControlledLicence__c,
                    Evidence__c,
                    SourceRecordName__c
                FROM Security_Asset_Source__c
                WHERE AssetSourceKey__c = :sourceKey
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(existingSource.Id, updatedSource.Id);
            System.assertEquals(
                existingAsset.Id,
                updatedSource.SecurityAsset__c
            );
            System.assertEquals(
                persistedScan.SourceOrgId__c,
                updatedSource.SourceOrgId__c
            );
            System.assertEquals(
                persistedScan.SourceOrgName__c,
                updatedSource.SourceOrgName__c
            );
            System.assertEquals('Unknown', updatedSource.SourceStatus__c);
            System.assertEquals(null, updatedSource.AllowedLicenceCount__c);
            System.assertEquals(3, updatedSource.UsedLicenceCount__c);
            System.assertEquals(null, updatedSource.AvailableLicenceCount__c);
            System.assertEquals('Info', updatedSource.LicenceWarningLevel__c);
            System.assertEquals(
                false,
                updatedSource.IsPaidOrControlledLicence__c
            );
            System.assertEquals(
                'Unlimited Support',
                updatedSource.SourceRecordName__c
            );
            System.assert(
                updatedSource.Evidence__c.contains('Total=Unlimited')
            );
            System.assert(
                updatedSource.Evidence__c.contains('Available=Unlimited')
            );

            Security_Scan_Detail__c detail = [
                SELECT
                    Status__c,
                    Count__c,
                    Application__c,
                    Evidence__c,
                    LoginType__c,
                    RiskLevel__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND SubjectName__c = 'Unlimited Support'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals('Unknown', detail.Status__c);
            System.assertEquals(null, detail.Count__c);
            System.assert(detail.Application__c.contains('Total Unlimited'));
            System.assert(
                detail.Application__c.contains('Available Unlimited')
            );
            System.assert(detail.Evidence__c.contains('Total=Unlimited'));
            System.assert(detail.Evidence__c.contains('Available=Unlimited'));
            System.assertEquals('Unlimited Support', detail.LoginType__c);
            System.assertEquals('Info', detail.RiskLevel__c);
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
        }
    }

    @IsTest
    static void scanCapsDetailRowsAtMaximumLimit() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            List<SalesforceUserLicenceScanner.LicenceRecord> licences = new List<SalesforceUserLicenceScanner.LicenceRecord>();

            for (Integer index = 0; index < 501; index++) {
                licences.add(
                    buildLicence(
                        '100000000009' +
                            String.valueOf(index).leftPad(3, '0') +
                            'AAA',
                        'Cap Licence ' + index,
                        5,
                        5,
                        'Active'
                    )
                );
            }

            SalesforceUserLicenceScanner.testLicenceRecords = licences;

            Test.startTest();
            SalesforceUserLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Security_Metric__c totalMetric = [
                SELECT NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'salesforce_user_licences.total_count'
                WITH USER_MODE
                LIMIT 1
            ];
            Security_Metric__c lowMetric = [
                SELECT NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'salesforce_user_licences.low_available_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(
                501,
                Integer.valueOf(totalMetric.NumberValue__c)
            );
            System.assertEquals(501, Integer.valueOf(lowMetric.NumberValue__c));
            System.assertEquals('High', lowMetric.Severity__c);
            System.assertEquals(
                SecurityObservatoryExposurePolicy.getRetainedRowLimit(501),
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                1000,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                500,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'salesforce_user_licences.total_count'
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                500,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'salesforce_user_licences.low_available_count'
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND SubjectName__c = 'Cap Licence 500'
                    WITH USER_MODE
                ]
            );
        }
    }

    @IsTest
    static void scanRejectsNullScanId() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Boolean exceptionThrown = false;

            Test.startTest();
            try {
                SalesforceUserLicenceScanner.scan(null);
            } catch (SalesforceUserLicenceScanner.SalesforceUserLicenceScannerException expectedException) {
                exceptionThrown = true;
            }
            Test.stopTest();

            System.assertEquals(true, exceptionThrown);
        }
    }

    private static Security_Scan__c createScan() {
        return createScan(
            UserInfo.getOrganizationId(),
            'Test Org',
            'SALESFORCE-USER-LICENCE-TEST'
        );
    }

    private static Security_Scan__c createScan(
        String sourceOrgId,
        String sourceOrgName,
        String correlationId
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Completed';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now().addMinutes(-1);
        scan.CompletedAt__c = System.now();
        scan.DurationMilliseconds__c = 1000;
        scan.TotalFindings__c = 0;
        scan.ErrorCount__c = 0;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.SourceOrgId__c = sourceOrgId;
        scan.SourceOrgName__c = sourceOrgName;
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Salesforce user licence scan test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static SalesforceUserLicenceScanner.LicenceRecord buildLicence(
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

    private static Id getScanSourceOrgId(Id scanId) {
        return [
            SELECT Source_Org__c
            FROM Security_Scan__c
            WHERE Id = :scanId
            WITH USER_MODE
            LIMIT 1
        ]
        .Source_Org__c;
    }

    private static Integer countDetailsForMetric(
        List<Security_Scan_Detail__c> detailRows,
        String metricKey
    ) {
        Integer detailCount = 0;

        for (Security_Scan_Detail__c detail : detailRows) {
            if (detail.MetricKey__c == metricKey) {
                detailCount++;
            }
        }

        return detailCount;
    }

    private static Security_Scan_Detail__c findDetail(
        List<Security_Scan_Detail__c> detailRows,
        String metricKey,
        String subjectName
    ) {
        for (Security_Scan_Detail__c detail : detailRows) {
            if (
                detail.MetricKey__c == metricKey &&
                detail.SubjectName__c == subjectName
            ) {
                return detail;
            }
        }

        System.assert(
            false,
            'Expected detail row was not found for ' +
                metricKey +
                ' / ' +
                subjectName
        );
        return null;
    }
}
