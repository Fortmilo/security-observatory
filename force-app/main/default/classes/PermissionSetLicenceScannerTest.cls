@IsTest
private class PermissionSetLicenceScannerTest {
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
                SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
                licenceFamily
            );
            System.assert(holdingIds.contains('0PL000000000097AAA'));
            SecurityLicenceAssignmentCaptureService.AssignmentEvidence evidence = new SecurityLicenceAssignmentCaptureService.AssignmentEvidence();
            evidence.holdingId = '0PL000000000097AAA';
            evidence.assigneeUserId = UserInfo.getUserId();
            evidence.displayName = 'Bounded PSL Assignee';
            evidence.username = 'bounded-psl@example.test';
            evidence.active = true;
            SecurityLicenceAssignmentCaptureService.CaptureQueryResult result = new SecurityLicenceAssignmentCaptureService.CaptureQueryResult();
            result.rows.add(evidence);
            result.truncated = true;
            return result;
        }
    }

    @IsTest
    static void topIssuesCannotBypassMetricInsertHeadroomGuard() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'pslhdroom'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            scan.EffectiveEvidenceLevel__c = 'TopIssues';
            SecurityObservatoryTestAccess.updateRecord(scan);
            String holdingId = '0PL000000000098AAA';
            String assetKey = 'PermissionSetLicense:' + holdingId;
            PermissionSetLicenceScanner.testLicenceRecords = new List<PermissionSetLicenceScanner.LicenceRecord>{
                buildLicence(
                    holdingId,
                    'Headroom PSL',
                    'Headroom_PSL',
                    10,
                    10,
                    'Active',
                    Date.today().addDays(90)
                )
            };
            SecurityLicenceAssignmentCaptureService.GovernorLimitProvider originalGovernor = SecurityLicenceAssignmentCaptureService.governorLimitProvider;
            Integer reserve = SecurityLicenceAssignmentCaptureService.getRequiredPostCaptureReserve(
                SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET
            );
            SecurityLicenceAssignmentCaptureService.governorLimitProvider = new LowHeadroomGovernorLimitProvider(
                reserve + 3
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
                        PermissionSetLicenceScanner.scan(scan.Id);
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
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Asset__c
                        WHERE AssetKey__c = :assetKey
                    ]
                );
            } finally {
                SecurityLicenceAssignmentCaptureService.governorLimitProvider = originalGovernor;
                PermissionSetLicenceScanner.testLicenceRecords = null;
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
            PermissionSetLicenceScanner.testLicenceRecords = new List<PermissionSetLicenceScanner.LicenceRecord>{
                buildLicence(
                    '0PL000000000099AAA',
                    'Top Issues PSL',
                    'Top_Issues_PSL',
                    10,
                    10,
                    'Active',
                    Date.today().addDays(90)
                )
            };

            Test.startTest();
            PermissionSetLicenceScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                4,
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
            'pslevery'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            scan.EffectiveEvidenceLevel__c = 'Everything';
            SecurityObservatoryTestAccess.updateRecord(scan);
            PermissionSetLicenceScanner.testLicenceRecords = new List<PermissionSetLicenceScanner.LicenceRecord>{
                buildLicence(
                    '0PL000000000097AAA',
                    'Everything PSL',
                    'Everything_PSL',
                    10,
                    2,
                    'Active',
                    Date.today().addDays(90)
                )
            };
            BoundedAssignmentProvider provider = new BoundedAssignmentProvider();
            SecurityLicenceAssignmentCaptureService.AssignmentProvider originalProvider = SecurityLicenceAssignmentCaptureService.assignmentProvider;
            SecurityLicenceAssignmentCaptureService.assignmentProvider = provider;

            try {
                Test.startTest();
                PermissionSetLicenceScanner.scan(scan.Id);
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
                PermissionSetLicenceScanner.testLicenceRecords = null;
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

            PermissionSetLicenceScanner.LicenceRecord healthy = buildLicence(
                '0PL000000000001AAA',
                'Healthy PSL',
                'Healthy_PSL',
                100,
                50,
                'Active',
                Date.today().addDays(90)
            );
            PermissionSetLicenceScanner.LicenceRecord low = buildLicence(
                '0PL000000000002AAA',
                'Low PSL',
                'Low_PSL',
                10,
                null,
                'Active',
                Date.today().addDays(90)
            );
            low.assignmentCount = 9;
            PermissionSetLicenceScanner.LicenceRecord expiring = buildLicence(
                '0PL000000000003AAA',
                'Expiring PSL',
                'Expiring_PSL',
                20,
                5,
                'Active',
                Date.today().addDays(15)
            );
            PermissionSetLicenceScanner.LicenceRecord expired = buildLicence(
                '0PL000000000004AAA',
                'Expired PSL',
                'Expired_PSL',
                20,
                5,
                'Expired',
                Date.today().addDays(-1)
            );

            PermissionSetLicenceScanner.testLicenceRecords = new List<PermissionSetLicenceScanner.LicenceRecord>{
                healthy,
                low,
                expiring,
                expired
            };

            Test.startTest();
            PermissionSetLicenceScanner.scan(scan.Id);
            Test.stopTest();
            Id scanSourceOrgId = getScanSourceOrgId(scan.Id);

            System.assertEquals(
                4,
                [
                    SELECT COUNT()
                    FROM Security_Asset__c
                    WHERE AssetKey__c LIKE 'PermissionSetLicense:%'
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
                WHERE SourceRecordName__c = 'Low PSL'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(
                'Permission Set License',
                lowSource.SourceType__c
            );
            System.assertEquals(
                'Permission Set License',
                lowSource.LicenceSource__c
            );
            System.assertEquals('Low PSL', lowSource.LicenceName__c);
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

            System.assertEquals(4, metricsByKey.size());
            System.assertEquals(
                4,
                metricsByKey.get('permission_set_licences.total_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('permission_set_licences.low_available_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('permission_set_licences.expiring_soon_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('permission_set_licences.expired_count')
                    .NumberValue__c
            );
            System.assertEquals(
                'Medium',
                metricsByKey.get('permission_set_licences.low_available_count')
                    .Severity__c
            );

            System.assertEquals(
                3,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );

            Security_Finding__c lowFinding = [
                SELECT
                    FindingKey__c,
                    FindingFingerprint__c,
                    Severity__c,
                    Evidence_Type__c,
                    Source_Org__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND SourceRecordName__c = 'Low PSL'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals('Medium', lowFinding.Severity__c);
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                lowFinding.Evidence_Type__c
            );
            System.assertEquals(scanSourceOrgId, lowFinding.Source_Org__c);
            System.assert(
                lowFinding.FindingKey__c.startsWith(
                    'permission_set_licences.low_available:'
                )
            );
            System.assertNotEquals(null, lowFinding.FindingFingerprint__c);

            List<Security_Scan_Detail__c> detailRows = [
                SELECT
                    DetailType__c,
                    MetricKey__c,
                    FindingKey__c,
                    SubjectName__c,
                    SubjectUsername__c,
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

            System.assertEquals(7, detailRows.size());
            System.assertEquals(
                4,
                countDetailsForMetric(
                    detailRows,
                    'permission_set_licences.total_count'
                )
            );
            System.assertEquals(
                1,
                countDetailsForMetric(
                    detailRows,
                    'permission_set_licences.low_available_count'
                )
            );
            System.assertEquals(
                1,
                countDetailsForMetric(
                    detailRows,
                    'permission_set_licences.expiring_soon_count'
                )
            );
            System.assertEquals(
                1,
                countDetailsForMetric(
                    detailRows,
                    'permission_set_licences.expired_count'
                )
            );

            Security_Scan_Detail__c lowDetail = findDetail(
                detailRows,
                'permission_set_licences.low_available_count',
                'Low PSL'
            );

            System.assertEquals(
                'Permission Set Licence Low Availability',
                lowDetail.DetailType__c
            );
            System.assertEquals('Low_PSL', lowDetail.SubjectUsername__c);
            System.assertEquals(
                'PermissionSetLicense',
                lowDetail.SourceObjectApiName__c
            );
            System.assertEquals(low.licenceId, lowDetail.SourceRecordId__c);
            System.assertEquals('Low PSL', lowDetail.SourceRecordName__c);
            System.assertEquals('Active', lowDetail.Status__c);
            System.assertEquals(1, lowDetail.Count__c);
            System.assert(lowDetail.Application__c.contains('Total 10'));
            System.assert(lowDetail.Application__c.contains('Used 9'));
            System.assert(lowDetail.Application__c.contains('Available 1'));
            System.assert(lowDetail.Application__c.contains('Assignments 9'));
            System.assertEquals('Low PSL', lowDetail.LoginType__c);
            System.assertEquals('Permission Set License', lowDetail.ApiType__c);
            System.assertEquals('Medium', lowDetail.RiskLevel__c);
            System.assertEquals(true, lowDetail.SensitiveDataRedacted__c);
            System.assertEquals(
                SecurityEvidenceType.OBSERVED,
                lowDetail.Evidence_Type__c
            );
            System.assertEquals(scanSourceOrgId, lowDetail.Source_Org__c);
            System.assertNotEquals(null, lowDetail.DetailKey__c);

            Map<String, String> expectedLicenceIdsByName = new Map<String, String>{
                'Healthy PSL' => healthy.licenceId,
                'Low PSL' => low.licenceId,
                'Expiring PSL' => expiring.licenceId,
                'Expired PSL' => expired.licenceId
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
                System.assert(!detail.Evidence__c.contains('0PL00000000000'));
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
    static void scanCreatesZeroMetricsWithoutFindingsOrDetailsWhenNoLicencesExist() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PermissionSetLicenceScanner.testLicenceRecords = new List<PermissionSetLicenceScanner.LicenceRecord>();

            Test.startTest();
            PermissionSetLicenceScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT NumberValue__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id AND Section__c = 'Licences'
                WITH USER_MODE
            ];

            System.assertEquals(4, metrics.size());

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
    static void scanPreservesObservedEvidenceWhenAssignmentCoverageIsPartial() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            PermissionSetLicenceScanner.LicenceRecord observedLow = buildLicence(
                '0PL000000000011AAA',
                'Observed Low PSL',
                'Observed_Low_PSL',
                10,
                9,
                'Active',
                Date.today().addDays(90)
            );
            PermissionSetLicenceScanner.LicenceRecord impacted = buildLicence(
                '0PL000000000012AAA',
                'Impacted PSL',
                'Impacted_PSL',
                25,
                null,
                'Active',
                Date.today().addDays(90)
            );

            PermissionSetLicenceScanner.testLicenceRecords = new List<PermissionSetLicenceScanner.LicenceRecord>{
                observedLow,
                impacted
            };
            PermissionSetLicenceScanner.testAssignmentCoverageStatusOverride = 'Partial';
            PermissionSetLicenceScanner.testAssignmentCoverageNotesOverride = new List<String>{
                'Permission Set License assignment counts could not be queried safely, so assignment-based licence usage coverage remained limited for this scan.'
            };
            PermissionSetLicenceScanner.testAssignmentCoverageLimitedLicenceIds = new Set<String>{
                '0PL000000000012AAA'
            };

            Test.startTest();
            PermissionSetLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();
            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id AND Section__c = 'Licences'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(4, metricsByKey.size());
            System.assertEquals(
                1,
                metricsByKey.get('permission_set_licences.low_available_count')
                    .NumberValue__c
            );
            System.assertEquals(
                'Medium',
                metricsByKey.get('permission_set_licences.low_available_count')
                    .Severity__c
            );

            Security_Asset__c impactedAsset = [
                SELECT AssignedLicenceCount__c, UsageHealth__c
                FROM Security_Asset__c
                WHERE AssetKey__c = 'PermissionSetLicense:0PL000000000012AAA'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(null, impactedAsset.AssignedLicenceCount__c);
            System.assertEquals('Review', impactedAsset.UsageHealth__c);

            Security_Asset_Source__c impactedSource = [
                SELECT
                    UsedLicenceCount__c,
                    AvailableLicenceCount__c,
                    LicenceWarningLevel__c,
                    Evidence__c
                FROM Security_Asset_Source__c
                WHERE SourceRecordName__c = 'Impacted PSL'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(null, impactedSource.UsedLicenceCount__c);
            System.assertEquals(null, impactedSource.AvailableLicenceCount__c);
            System.assertEquals(
                'Medium',
                impactedSource.LicenceWarningLevel__c
            );
            System.assert(
                impactedSource.Evidence__c.contains(
                    'AssignmentCoverage=Limited'
                )
            );

            Security_Finding__c coverageFinding = [
                SELECT Title__c, Severity__c, Evidence_Type__c, Evidence__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND SourceObjectApiName__c = 'PermissionSetLicenseAssign'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                'Permission set licence assignment coverage is partial',
                coverageFinding.Title__c
            );
            System.assertEquals('Medium', coverageFinding.Severity__c);
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                coverageFinding.Evidence_Type__c
            );
            System.assert(
                coverageFinding.Evidence__c.contains('CoverageStatus=Partial')
            );

            Security_Scan_Detail__c coverageDetail = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    Status__c,
                    Count__c,
                    RiskLevel__c,
                    Evidence_Type__c,
                    Evidence__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'permission_set_licences.assignment_count_coverage_check'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                'Assignment Count Coverage Check',
                coverageDetail.DetailType__c
            );
            System.assertEquals('Partial coverage', coverageDetail.Status__c);
            System.assertEquals(1, coverageDetail.Count__c);
            System.assertEquals('Medium', coverageDetail.RiskLevel__c);
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                coverageDetail.Evidence_Type__c
            );
            System.assert(
                coverageDetail.Evidence__c.contains('CoverageStatus=Partial')
            );
        }
    }

    @IsTest
    static void scanPersistsWarningWhenAssignmentCoverageIsUnavailable() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            PermissionSetLicenceScanner.LicenceRecord impacted = buildLicence(
                '0PL000000000013AAA',
                'Unavailable PSL',
                'Unavailable_PSL',
                12,
                null,
                'Active',
                Date.today().addDays(90)
            );

            PermissionSetLicenceScanner.testLicenceRecords = new List<PermissionSetLicenceScanner.LicenceRecord>{
                impacted
            };
            PermissionSetLicenceScanner.testAssignmentCoverageStatusOverride = 'Unavailable';
            PermissionSetLicenceScanner.testAssignmentCoverageNotesOverride = new List<String>{
                'Permission Set License assignment counts could not be queried safely, so assignment-based licence usage coverage remained limited for this scan.'
            };
            PermissionSetLicenceScanner.testAssignmentCoverageLimitedLicenceIds = new Set<String>{
                '0PL000000000013AAA'
            };

            Test.startTest();
            PermissionSetLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();
            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id AND Section__c = 'Licences'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(3, metricsByKey.size());
            System.assertEquals(
                1,
                metricsByKey.get('permission_set_licences.total_count')
                    .NumberValue__c
            );
            System.assertEquals(
                false,
                metricsByKey.containsKey(
                    'permission_set_licences.low_available_count'
                )
            );

            Security_Asset__c impactedAsset = [
                SELECT AssignedLicenceCount__c, UsageHealth__c
                FROM Security_Asset__c
                WHERE AssetKey__c = 'PermissionSetLicense:0PL000000000013AAA'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(null, impactedAsset.AssignedLicenceCount__c);
            System.assertEquals('Review', impactedAsset.UsageHealth__c);

            Security_Asset_Source__c impactedSource = [
                SELECT
                    UsedLicenceCount__c,
                    AvailableLicenceCount__c,
                    LicenceWarningLevel__c,
                    Evidence__c
                FROM Security_Asset_Source__c
                WHERE SourceRecordName__c = 'Unavailable PSL'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(null, impactedSource.UsedLicenceCount__c);
            System.assertEquals(null, impactedSource.AvailableLicenceCount__c);
            System.assertEquals(
                'Medium',
                impactedSource.LicenceWarningLevel__c
            );
            System.assert(
                impactedSource.Evidence__c.contains(
                    'AssignmentCoverage=Limited'
                )
            );

            Security_Finding__c coverageFinding = [
                SELECT Title__c, Severity__c, Evidence__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND SourceObjectApiName__c = 'PermissionSetLicenseAssign'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                'Permission set licence assignment coverage is unavailable',
                coverageFinding.Title__c
            );
            System.assertEquals('High', coverageFinding.Severity__c);
            System.assert(
                coverageFinding.Evidence__c.contains(
                    'CoverageStatus=Unavailable'
                )
            );
            System.assert(
                coverageFinding.Evidence__c.contains(
                    'Low-availability zero metrics were not persisted'
                )
            );

            Security_Scan_Detail__c totalDetail = [
                SELECT RiskLevel__c, Application__c, Evidence__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'permission_set_licences.total_count'
                    AND SubjectName__c = 'Unavailable PSL'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals('Medium', totalDetail.RiskLevel__c);
            System.assert(
                totalDetail.Application__c.contains(
                    'Assignment coverage limited'
                )
            );
            System.assert(
                totalDetail.Evidence__c.contains('AssignmentCoverage=Limited')
            );

            Security_Scan_Detail__c coverageDetail = [
                SELECT Status__c, Count__c, RiskLevel__c, Evidence__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'permission_set_licences.assignment_count_coverage_check'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals('Unavailable', coverageDetail.Status__c);
            System.assertEquals(1, coverageDetail.Count__c);
            System.assertEquals('High', coverageDetail.RiskLevel__c);
            System.assert(
                coverageDetail.Evidence__c.contains(
                    'CoverageStatus=Unavailable'
                )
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
                PermissionSetLicenceScanner.scan(null);
            } catch (PermissionSetLicenceScanner.PermissionSetLicenceScannerException expectedException) {
                exceptionThrown = true;
            }
            Test.stopTest();

            System.assertEquals(true, exceptionThrown);
        }
    }

    @IsTest
    static void assignmentCountQueryPlacesWhereBeforeUserMode() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            String queryText = PermissionSetLicenceScanner.buildAssignmentCountQuery();

            System.assertEquals(
                true,
                queryText.contains(
                    ' FROM PermissionSetLicenseAssign WHERE PermissionSetLicenseId IN :licenceIds GROUP BY PermissionSetLicenseId'
                )
            );
            System.assertEquals(
                false,
                queryText.contains('USER_MODE')
            );
            System.assertEquals(1, queryText.split(' WHERE ').size() - 1);
        }
    }

    @IsTest
    static void assignmentCoverageOverrideMarksAllFallbackLicencesSafely() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PermissionSetLicenceScanner.LicenceRecord impacted = buildLicence(
                '0PL000000000021AAA',
                'Fallback Impacted PSL',
                'Fallback_Impacted_PSL',
                20,
                null,
                'Active',
                Date.today().addDays(90)
            );

            PermissionSetLicenceScanner.testLicenceRecords = new List<PermissionSetLicenceScanner.LicenceRecord>{
                impacted
            };
            PermissionSetLicenceScanner.testAssignmentCoverageStatusOverride = 'Partial';
            PermissionSetLicenceScanner.testAssignmentCoverageNotesOverride = null;
            PermissionSetLicenceScanner.testAssignmentCoverageLimitedLicenceIds = null;

            Test.startTest();
            PermissionSetLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Security_Asset_Source__c impactedSource = [
                SELECT Evidence__c, LicenceWarningLevel__c
                FROM Security_Asset_Source__c
                WHERE SourceRecordName__c = 'Fallback Impacted PSL'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                'Medium',
                impactedSource.LicenceWarningLevel__c
            );
            System.assert(
                impactedSource.Evidence__c.contains(
                    'AssignmentCoverage=Limited'
                )
            );

            Security_Finding__c coverageFinding = [
                SELECT Severity__c, Evidence__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND SourceObjectApiName__c = 'PermissionSetLicenseAssign'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals('Medium', coverageFinding.Severity__c);
            System.assert(
                coverageFinding.Evidence__c.contains('CoverageStatus=Partial')
            );
            System.assert(
                coverageFinding.Evidence__c.contains(
                    'Permission Set License assignment coverage was partial.'
                )
            );
            System.assert(
                !coverageFinding.Evidence__c.contains('0PL000000000021AAA')
            );
        }
    }

    @IsTest
    static void scanDerivesPartialAssignmentCoverageFromMixedObservedRecords() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PermissionSetLicenceScanner.LicenceRecord impacted = buildLicence(
                '0PL000000000022AAA',
                'Implicit Partial PSL',
                'Implicit_Partial_PSL',
                20,
                null,
                'Active',
                Date.today().addDays(90)
            );
            PermissionSetLicenceScanner.LicenceRecord observed = buildLicence(
                '0PL000000000023AAA',
                'Observed Usage PSL',
                'Observed_Usage_PSL',
                20,
                5,
                'Active',
                Date.today().addDays(90)
            );

            PermissionSetLicenceScanner.testLicenceRecords = new List<PermissionSetLicenceScanner.LicenceRecord>{
                impacted,
                observed
            };
            PermissionSetLicenceScanner.testAssignmentCoverageStatusOverride = null;
            PermissionSetLicenceScanner.testAssignmentCoverageNotesOverride = null;
            PermissionSetLicenceScanner.testAssignmentCoverageLimitedLicenceIds = new Set<String>{
                impacted.licenceId
            };

            Test.startTest();
            PermissionSetLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Security_Finding__c coverageFinding = [
                SELECT Severity__c, Evidence__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND SourceObjectApiName__c = 'PermissionSetLicenseAssign'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals('Medium', coverageFinding.Severity__c);
            System.assert(
                coverageFinding.Evidence__c.contains('CoverageStatus=Partial')
            );
            System.assert(
                coverageFinding.Evidence__c.contains(
                    'Permission Set License assignment coverage was partial.'
                )
            );
            System.assert(
                !coverageFinding.Evidence__c.contains(impacted.licenceId),
                'Coverage evidence must not expose raw licence identifiers.'
            );
        }
    }

    @IsTest
    static void scanUsesLivePermissionSetLicenseQueryWhenInjectedRecordsAreAbsent() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            Integer expectedLicenceCount = [
                SELECT COUNT()
                FROM PermissionSetLicense
                WITH USER_MODE
            ];
            PermissionSetLicense firstLicence = [
                SELECT Id, MasterLabel, DeveloperName
                FROM PermissionSetLicense
                WITH USER_MODE
                ORDER BY MasterLabel, Id
                LIMIT 1
            ];
            String expectedLicenceName = String.isBlank(
                    firstLicence.MasterLabel
                )
                ? (String.isBlank(firstLicence.DeveloperName)
                      ? 'Unknown Permission Set Licence'
                      : firstLicence.DeveloperName)
                : firstLicence.MasterLabel;

            PermissionSetLicenceScanner.testLicenceRecords = null;

            Test.startTest();
            PermissionSetLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Security_Metric__c totalMetric = [
                SELECT NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'permission_set_licences.total_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(
                expectedLicenceCount,
                totalMetric.NumberValue__c
            );
            System.assertEquals(
                expectedLicenceCount > 0 ? 'Info' : 'None',
                totalMetric.Severity__c
            );
            System.assertEquals(
                expectedLicenceCount,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_set_licences.total_count'
                    WITH USER_MODE
                ]
            );

            Security_Asset__c asset = [
                SELECT Name, AssetKey__c, AssetStatus__c, ExternalSystem__c
                FROM Security_Asset__c
                WHERE AssetKey__c = :('PermissionSetLicense:' + firstLicence.Id)
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(expectedLicenceName.left(80), asset.Name);
            System.assertEquals('Salesforce', asset.ExternalSystem__c);
            System.assert(
                asset.AssetStatus__c == 'Active' ||
                    asset.AssetStatus__c == 'Inactive'
            );

            Security_Asset_Source__c source = [
                SELECT
                    SourceObjectApiName__c,
                    SourceRecordId__c,
                    SourceRecordName__c,
                    LicenceSource__c,
                    Evidence__c
                FROM Security_Asset_Source__c
                WHERE SourceRecordId__c = :firstLicence.Id
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(
                'PermissionSetLicense',
                source.SourceObjectApiName__c
            );
            System.assertEquals(firstLicence.Id, source.SourceRecordId__c);
            System.assertEquals(
                expectedLicenceName,
                source.SourceRecordName__c
            );
            System.assertEquals(
                'Permission Set License',
                source.LicenceSource__c
            );
            System.assert(!source.Evidence__c.contains('access_token'));
            System.assert(!source.Evidence__c.contains('refresh_token'));
            System.assert(!source.Evidence__c.contains('sessionId'));

            Security_Scan_Detail__c detail = [
                SELECT
                    SubjectName__c,
                    SourceRecordId__c,
                    SourceRecordName__c,
                    Evidence__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'permission_set_licences.total_count'
                    AND SubjectName__c = :expectedLicenceName
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(expectedLicenceName, detail.SubjectName__c);
            System.assertEquals(firstLicence.Id, detail.SourceRecordId__c);
            System.assertEquals(
                expectedLicenceName,
                detail.SourceRecordName__c
            );
            System.assert(!detail.Evidence__c.contains(firstLicence.Id));
        }
    }

    @IsTest
    static void scanEscalatesHighSeverityAndUsesUnknownFallbacks() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            String highSourceKey =
                UserInfo.getOrganizationId() + '|PermissionSetLicense|PSL-HIGH';
            PermissionSetLicenceScanner.LicenceRecord highUnknown = buildLicence(
                'PSL-HIGH',
                '',
                '',
                5,
                7,
                ' ',
                null
            );
            PermissionSetLicenceScanner.LicenceRecord medium = buildLicence(
                'PSL-MEDIUM',
                'Medium PSL',
                'Medium_PSL',
                20,
                19,
                'Active',
                null
            );
            PermissionSetLicenceScanner.testLicenceRecords = new List<PermissionSetLicenceScanner.LicenceRecord>{
                highUnknown,
                medium
            };

            Test.startTest();
            PermissionSetLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();
            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id AND Section__c = 'Licences'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(
                2,
                metricsByKey.get('permission_set_licences.low_available_count')
                    .NumberValue__c
            );
            System.assertEquals(
                'High',
                metricsByKey.get('permission_set_licences.low_available_count')
                    .Severity__c
            );

            Security_Asset__c highAsset = [
                SELECT
                    Name,
                    AssetStatus__c,
                    PayType__c,
                    PurchasedLicenceCount__c,
                    AssignedLicenceCount__c,
                    UsageHealth__c
                FROM Security_Asset__c
                WHERE AssetKey__c = 'PermissionSetLicense:PSL-HIGH'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                'Unknown permission set licence',
                highAsset.Name
            );
            System.assertEquals('Inactive', highAsset.AssetStatus__c);
            System.assertEquals('Paid', highAsset.PayType__c);
            System.assertEquals(
                Decimal.valueOf(5),
                highAsset.PurchasedLicenceCount__c
            );
            System.assertEquals(
                Decimal.valueOf(7),
                highAsset.AssignedLicenceCount__c
            );
            System.assertEquals('Review', highAsset.UsageHealth__c);

            Security_Asset_Source__c highSource = [
                SELECT
                    SourceStatus__c,
                    LicenceStatus__c,
                    LicenceWarningLevel__c,
                    AllowedLicenceCount__c,
                    UsedLicenceCount__c,
                    AvailableLicenceCount__c,
                    IsPaidOrControlledLicence__c,
                    Evidence__c
                FROM Security_Asset_Source__c
                WHERE AssetSourceKey__c = :highSourceKey
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals('Unknown', highSource.SourceStatus__c);
            System.assertEquals('Unknown', highSource.LicenceStatus__c);
            System.assertEquals('High', highSource.LicenceWarningLevel__c);
            System.assertEquals(
                Decimal.valueOf(5),
                highSource.AllowedLicenceCount__c
            );
            System.assertEquals(
                Decimal.valueOf(7),
                highSource.UsedLicenceCount__c
            );
            System.assertEquals(
                Decimal.valueOf(-2),
                highSource.AvailableLicenceCount__c
            );
            System.assertEquals(true, highSource.IsPaidOrControlledLicence__c);
            System.assert(
                highSource.Evidence__c.contains('DeveloperName=Not exposed')
            );
            System.assert(highSource.Evidence__c.contains('Available=-2'));
            System.assert(!highSource.Evidence__c.contains('access_token'));

            Security_Finding__c highFinding = [
                SELECT
                    Severity__c,
                    RiskScore__c,
                    Title__c,
                    Evidence_Type__c,
                    Evidence__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND SourceRecordName__c = 'Unknown permission set licence'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals('High', highFinding.Severity__c);
            System.assertEquals(Decimal.valueOf(80), highFinding.RiskScore__c);
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                highFinding.Evidence_Type__c
            );
            System.assert(
                highFinding.Title__c.startsWith(
                    'Permission set licence low availability: '
                )
            );
            System.assert(
                highFinding.Evidence__c.contains('DeveloperName=Not exposed')
            );

            Security_Scan_Detail__c highDetail = [
                SELECT
                    DetailType__c,
                    SubjectName__c,
                    SubjectUsername__c,
                    Status__c,
                    Count__c,
                    Application__c,
                    Platform__c,
                    LoginType__c,
                    RiskLevel__c,
                    Evidence__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'permission_set_licences.low_available_count'
                    AND SubjectName__c = 'Unknown permission set licence'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                'Permission Set Licence Low Availability',
                highDetail.DetailType__c
            );
            System.assertEquals('Not exposed', highDetail.SubjectUsername__c);
            System.assertEquals('Unknown', highDetail.Status__c);
            System.assertEquals(Decimal.valueOf(-2), highDetail.Count__c);
            System.assert(highDetail.Application__c.contains('Total 5'));
            System.assert(highDetail.Application__c.contains('Used 7'));
            System.assert(highDetail.Application__c.contains('Available -2'));
            System.assertEquals('No expiry exposed', highDetail.Platform__c);
            System.assertEquals(
                'Unknown permission set licence',
                highDetail.LoginType__c
            );
            System.assertEquals('High', highDetail.RiskLevel__c);
            System.assert(
                highDetail.Evidence__c.contains(
                    'MappedAsset=Unknown permission set licence'
                )
            );
            System.assert(!highDetail.Evidence__c.contains('PSL-HIGH'));
        }
    }

    @IsTest
    static void scanHandlesUnlimitedAndNotMeaningfulTotalsWithoutFindings() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            String unlimitedSourceKey =
                UserInfo.getOrganizationId() +
                '|PermissionSetLicense|PSL-UNLIMITED';
            PermissionSetLicenceScanner.LicenceRecord unlimited = buildLicence(
                'PSL-UNLIMITED',
                'Unlimited PSL',
                'Unlimited_PSL',
                -1,
                40,
                'Active',
                null
            );
            PermissionSetLicenceScanner.LicenceRecord zero = buildLicence(
                'PSL-ZERO',
                'Zero PSL',
                'Zero_PSL',
                0,
                0,
                'Active',
                null
            );
            PermissionSetLicenceScanner.testLicenceRecords = new List<PermissionSetLicenceScanner.LicenceRecord>{
                unlimited,
                zero
            };

            Test.startTest();
            PermissionSetLicenceScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );

            Security_Asset__c unlimitedAsset = [
                SELECT
                    PayType__c,
                    PurchasedLicenceCount__c,
                    AssignedLicenceCount__c,
                    UsageHealth__c
                FROM Security_Asset__c
                WHERE AssetKey__c = 'PermissionSetLicense:PSL-UNLIMITED'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals('Unknown', unlimitedAsset.PayType__c);
            System.assertEquals(null, unlimitedAsset.PurchasedLicenceCount__c);
            System.assertEquals(
                Decimal.valueOf(40),
                unlimitedAsset.AssignedLicenceCount__c
            );
            System.assertEquals('Healthy', unlimitedAsset.UsageHealth__c);

            Security_Asset_Source__c unlimitedSource = [
                SELECT
                    AllowedLicenceCount__c,
                    AvailableLicenceCount__c,
                    LicenceWarningLevel__c,
                    IsPaidOrControlledLicence__c,
                    Evidence__c
                FROM Security_Asset_Source__c
                WHERE AssetSourceKey__c = :unlimitedSourceKey
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(null, unlimitedSource.AllowedLicenceCount__c);
            System.assertEquals(null, unlimitedSource.AvailableLicenceCount__c);
            System.assertEquals('Info', unlimitedSource.LicenceWarningLevel__c);
            System.assertEquals(
                false,
                unlimitedSource.IsPaidOrControlledLicence__c
            );
            System.assert(
                unlimitedSource.Evidence__c.contains('Total=Unlimited')
            );
            System.assert(
                unlimitedSource.Evidence__c.contains('Available=Unlimited')
            );

            Security_Scan_Detail__c unlimitedDetail = [
                SELECT Count__c, Application__c, Evidence__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'permission_set_licences.total_count'
                    AND SubjectName__c = 'Unlimited PSL'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(null, unlimitedDetail.Count__c);
            System.assert(
                unlimitedDetail.Application__c.contains('Total Unlimited')
            );
            System.assert(
                unlimitedDetail.Application__c.contains('Available Unlimited')
            );
            System.assert(
                unlimitedDetail.Evidence__c.contains('Available=Unlimited')
            );

            Security_Scan_Detail__c zeroDetail = [
                SELECT Count__c, Application__c, Evidence__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'permission_set_licences.total_count'
                    AND SubjectName__c = 'Zero PSL'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(null, zeroDetail.Count__c);
            System.assert(zeroDetail.Application__c.contains('Total 0'));
            System.assert(
                zeroDetail.Application__c.contains('Available Not meaningful')
            );
            System.assert(zeroDetail.Evidence__c.contains('Total=0'));
            System.assert(!zeroDetail.Evidence__c.contains('refresh_token'));
        }
    }

    @IsTest
    static void scanUsesFallbackSourceOrgAndUpdatesExistingRows() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            scan.SourceOrgId__c = null;
            scan.SourceOrgName__c = null;
            update scan;

            String assetKey = 'PermissionSetLicense:PSL-EXISTING';
            String sourceKey =
                UserInfo.getOrganizationId() +
                '|PermissionSetLicense|PSL-EXISTING';

            Security_Asset__c existingAsset = new Security_Asset__c(
                Name = 'Stale PSL',
                AssetKey__c = assetKey,
                AssetType__c = 'Permission Set',
                AssetStatus__c = 'Active',
                RiskLevel__c = 'Info',
                PubliclyExposed__c = false,
                ExternalSystem__c = 'Salesforce',
                CurrentSnapshotHash__c = 'stale',
                FirstSeenAt__c = System.now().addDays(-2),
                LastSeenAt__c = System.now().addDays(-2),
                LastChangedAt__c = System.now().addDays(-2)
            );
            insert existingAsset;

            Security_Asset_Source__c existingSource = new Security_Asset_Source__c(
                SecurityAsset__c = existingAsset.Id,
                AssetSourceKey__c = sourceKey,
                SourceOrgId__c = 'OLD-ORG',
                SourceOrgName__c = 'Old Org',
                SourceOrgType__c = 'Sandbox',
                SourceType__c = 'Permission Set License',
                SourceObjectApiName__c = 'PermissionSetLicense',
                SourceRecordId__c = 'PSL-EXISTING',
                SourceRecordName__c = 'Old PSL',
                SourceStatus__c = 'Active',
                FirstSeenAt__c = System.now().addDays(-2),
                LastSeenAt__c = System.now().addDays(-2),
                LastChangedAt__c = System.now().addDays(-2),
                SnapshotHash__c = 'old-hash',
                Evidence__c = 'Old evidence',
                RetainUntil__c = Date.today().addDays(30),
                LicenceSource__c = 'Permission Set License',
                LicenceName__c = 'Old PSL'
            );
            insert existingSource;

            PermissionSetLicenceScanner.LicenceRecord expiredByDate = buildLicence(
                'PSL-EXISTING',
                'Existing PSL',
                'Existing_PSL',
                15,
                5,
                'Active',
                Date.today().addDays(-1)
            );
            PermissionSetLicenceScanner.testLicenceRecords = new List<PermissionSetLicenceScanner.LicenceRecord>{
                expiredByDate
            };

            Test.startTest();
            PermissionSetLicenceScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Asset__c
                    WHERE AssetKey__c = :assetKey
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Source__c
                    WHERE AssetSourceKey__c = :sourceKey
                    WITH USER_MODE
                ]
            );

            Security_Asset__c refreshedAsset = [
                SELECT Name, AssetStatus__c, UsageHealth__c
                FROM Security_Asset__c
                WHERE AssetKey__c = :assetKey
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals('Existing PSL', refreshedAsset.Name);
            System.assertEquals('Inactive', refreshedAsset.AssetStatus__c);
            System.assertEquals('Review', refreshedAsset.UsageHealth__c);

            Security_Asset_Source__c refreshedSource = [
                SELECT
                    SourceOrgId__c,
                    SourceOrgName__c,
                    SourceStatus__c,
                    LicenceStatus__c,
                    LicenceWarningLevel__c
                FROM Security_Asset_Source__c
                WHERE AssetSourceKey__c = :sourceKey
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                UserInfo.getOrganizationId(),
                refreshedSource.SourceOrgId__c
            );
            System.assertEquals(
                'Current Salesforce Org',
                refreshedSource.SourceOrgName__c
            );
            System.assertEquals('Inactive', refreshedSource.SourceStatus__c);
            System.assertEquals('Expired', refreshedSource.LicenceStatus__c);
            System.assertEquals(
                'Medium',
                refreshedSource.LicenceWarningLevel__c
            );

            Security_Finding__c expiryFinding = [
                SELECT Title__c, Severity__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND SourceRecordName__c = 'Existing PSL'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                'Permission set licence expired: Existing PSL',
                expiryFinding.Title__c
            );
            System.assertEquals('Medium', expiryFinding.Severity__c);
        }
    }

    @IsTest
    static void scanCapsDetailRowsAtMaximum() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            List<PermissionSetLicenceScanner.LicenceRecord> licenceRecords = new List<PermissionSetLicenceScanner.LicenceRecord>();

            for (Integer i = 0; i < 1001; i++) {
                licenceRecords.add(
                    buildLicence(
                        'PSL-CAP-' + i,
                        'Cap PSL ' + i,
                        'Cap_PSL_' + i,
                        100,
                        10,
                        'Active',
                        Date.today().addDays(90)
                    )
                );
            }

            PermissionSetLicenceScanner.testLicenceRecords = licenceRecords;

            Test.startTest();
            PermissionSetLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Security_Metric__c totalMetric = [
                SELECT NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'permission_set_licences.total_count'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(1001, totalMetric.NumberValue__c);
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

    private static Security_Scan__c createScan() {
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
        scan.SourceOrgId__c = UserInfo.getOrganizationId();
        scan.SourceOrgName__c = 'Test Org';
        scan.CorrelationId__c = 'PERMISSION-SET-LICENCE-TEST';
        scan.Summary__c = 'Permission set licence scan test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static PermissionSetLicenceScanner.LicenceRecord buildLicence(
        String licenceId,
        String licenceName,
        String developerName,
        Integer totalLicences,
        Integer usedLicences,
        String status,
        Date expiryDate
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
        record.status = status;
        record.expiryDate = expiryDate;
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
