@IsTest
private class PackageLicenceScannerTest {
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
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                licenceFamily
            );
            System.assert(holdingIds.contains('050000000000097AAA'));
            SecurityLicenceAssignmentCaptureService.AssignmentEvidence evidence = new SecurityLicenceAssignmentCaptureService.AssignmentEvidence();
            evidence.holdingId = '050000000000097AAA';
            evidence.assigneeUserId = UserInfo.getUserId();
            evidence.displayName = 'Bounded Package Assignee';
            evidence.username = 'bounded-package@example.test';
            evidence.active = true;
            SecurityLicenceAssignmentCaptureService.CaptureQueryResult result = new SecurityLicenceAssignmentCaptureService.CaptureQueryResult();
            result.rows.add(evidence);
            result.truncated = true;
            return result;
        }
    }

    @IsTest
    static void blankEvidenceCannotBypassAssetInsertHeadroomGuard() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'pkghdroom'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            String holdingId = '050000000000098AAA';
            String assetKey = 'PackageLicense:' + holdingId;
            PackageLicenceScanner.testPackageLicences = new List<PackageLicenceScanner.PackageLicenceRecord>{
                buildPackageLicence(
                    holdingId,
                    'HeadroomPackage',
                    10,
                    1,
                    'Active'
                )
            };
            SecurityLicenceAssignmentCaptureService.GovernorLimitProvider originalGovernor = SecurityLicenceAssignmentCaptureService.governorLimitProvider;
            Integer reserve = SecurityLicenceAssignmentCaptureService.getRequiredPostCaptureReserve(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE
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
                        PackageLicenceScanner.scan(scan.Id);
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
                        FROM Security_Metric__c
                        WHERE SecurityScan__c = :scan.Id
                    ]
                );
            } finally {
                SecurityLicenceAssignmentCaptureService.governorLimitProvider = originalGovernor;
                PackageLicenceScanner.testPackageLicences = null;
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
            PackageLicenceScanner.testPackageLicences = new List<PackageLicenceScanner.PackageLicenceRecord>{
                buildPackageLicence(
                    '050000000000099AAA',
                    'TopIssuesPackage',
                    10,
                    10,
                    'Active'
                )
            };

            Test.startTest();
            PackageLicenceScanner.scan(scan.Id);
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
            'pkgevery'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            scan.EffectiveEvidenceLevel__c = 'Everything';
            SecurityObservatoryTestAccess.updateRecord(scan);
            PackageLicenceScanner.testPackageLicences = new List<PackageLicenceScanner.PackageLicenceRecord>{
                buildPackageLicence(
                    '050000000000097AAA',
                    'EverythingPackage',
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
                PackageLicenceScanner.scan(scan.Id);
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
                PackageLicenceScanner.testPackageLicences = null;
            }
        }
    }

    @IsTest
    static void scanCreatesAssetsSourcesMetricsAndFindings() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            PackageLicenceScanner.PackageLicenceRecord paidLow = new PackageLicenceScanner.PackageLicenceRecord();
            paidLow.packageLicenseId = '050000000000001AAA';
            paidLow.namespacePrefix = 'PaidLow';
            paidLow.allowedLicences = 100;
            paidLow.usedLicences = 98;
            paidLow.expiryDate = Date.today().addDays(90);
            paidLow.status = 'Active';

            PackageLicenceScanner.PackageLicenceRecord freePackage = new PackageLicenceScanner.PackageLicenceRecord();
            freePackage.packageLicenseId = '050000000000002AAA';
            freePackage.namespacePrefix = 'FreePackage';
            freePackage.allowedLicences = -1;
            freePackage.usedLicences = 0;
            freePackage.expiryDate = null;
            freePackage.status = 'Free';

            PackageLicenceScanner.testPackageLicences = new List<PackageLicenceScanner.PackageLicenceRecord>{
                paidLow,
                freePackage
            };

            Test.startTest();
            PackageLicenceScanner.scan(scan.Id);
            Test.stopTest();
            Id scanSourceOrgId = getScanSourceOrgId(scan.Id);

            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_Asset__c
                    WHERE AssetType__c = 'Managed Package'
                ]
            );

            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Source__c
                    WHERE SourceType__c = 'Package License'
                ]
            );

            Security_Asset_Source__c paidSource = [
                SELECT
                    LicenceSource__c,
                    LicenceName__c,
                    AllowedLicenceCount__c,
                    UsedLicenceCount__c,
                    AvailableLicenceCount__c,
                    LicenceWarningLevel__c,
                    IsPaidOrControlledLicence__c
                FROM Security_Asset_Source__c
                WHERE SourceRecordName__c = 'PaidLow'
                LIMIT 1
            ];

            System.assertEquals('Package License', paidSource.LicenceSource__c);
            System.assertEquals('PaidLow', paidSource.LicenceName__c);
            System.assertEquals(100, paidSource.AllowedLicenceCount__c);
            System.assertEquals(98, paidSource.UsedLicenceCount__c);
            System.assertEquals(2, paidSource.AvailableLicenceCount__c);
            System.assertEquals('Medium', paidSource.LicenceWarningLevel__c);
            System.assertEquals(true, paidSource.IsPaidOrControlledLicence__c);

            Security_Asset_Source__c freeSource = [
                SELECT IsPaidOrControlledLicence__c
                FROM Security_Asset_Source__c
                WHERE SourceRecordName__c = 'FreePackage'
                LIMIT 1
            ];

            System.assertEquals(false, freeSource.IsPaidOrControlledLicence__c);

            Security_Asset__c freeAsset = [
                SELECT PayType__c, PurchasedLicenceCount__c
                FROM Security_Asset__c
                WHERE AssetKey__c = 'PackageLicense:050000000000002AAA'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals('Free', freeAsset.PayType__c);
            System.assertEquals(null, freeAsset.PurchasedLicenceCount__c);

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id AND Section__c = 'Licences'
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(4, metricsByKey.size());
            System.assertEquals(
                2,
                metricsByKey.get('package_licences.tracked_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('package_licences.low_available_count')
                    .NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('package_licences.expiring_soon_count')
                    .NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('package_licences.expired_count')
                    .NumberValue__c
            );

            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'package_licences.low_available:%'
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
                    AND SourceRecordName__c = 'PaidLow'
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
                    'package_licences.low_available:'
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
                    LastObservedAt__c,
                    Count__c,
                    Application__c,
                    Platform__c,
                    LoginType__c,
                    ApiType__c,
                    RiskLevel__c,
                    Evidence__c,
                    Recommendation__c,
                    SensitiveDataRedacted__c,
                    DetailKey__c,
                    Evidence_Type__c,
                    Source_Org__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(
                3,
                detailRows.size(),
                'Package licence metrics should have safe drill-down detail rows for installed package licence rows.'
            );
            System.assertEquals(
                2,
                countDetailsForMetric(
                    detailRows,
                    'package_licences.tracked_count'
                )
            );
            System.assertEquals(
                1,
                countDetailsForMetric(
                    detailRows,
                    'package_licences.low_available_count'
                )
            );
            System.assertEquals(
                0,
                countDetailsForMetric(
                    detailRows,
                    'package_licences.expiring_soon_count'
                )
            );
            System.assertEquals(
                0,
                countDetailsForMetric(
                    detailRows,
                    'package_licences.expired_count'
                )
            );

            Security_Scan_Detail__c lowAvailabilityDetail = findDetail(
                detailRows,
                'package_licences.low_available_count',
                'PaidLow'
            );
            Security_Scan_Detail__c freeDetail = findDetail(
                detailRows,
                'package_licences.tracked_count',
                'FreePackage'
            );

            System.assertEquals(
                'Package Licence Low Availability',
                lowAvailabilityDetail.DetailType__c
            );
            System.assertEquals(
                'PaidLow',
                lowAvailabilityDetail.SubjectName__c
            );
            System.assertEquals(
                'PaidLow',
                lowAvailabilityDetail.SubjectUsername__c
            );
            System.assertEquals(
                'PackageLicense',
                lowAvailabilityDetail.SourceObjectApiName__c
            );
            System.assertEquals(
                paidLow.packageLicenseId,
                lowAvailabilityDetail.SourceRecordId__c,
                'The retained detail must preserve the stable PackageLicense holding identifier.'
            );
            System.assertEquals(
                'PaidLow',
                lowAvailabilityDetail.SourceRecordName__c
            );
            System.assertEquals('Active', lowAvailabilityDetail.Status__c);
            System.assertEquals(2, lowAvailabilityDetail.Count__c);
            System.assert(
                lowAvailabilityDetail.Application__c.contains('Allowed 100')
            );
            System.assert(
                lowAvailabilityDetail.Application__c.contains('Used 98')
            );
            System.assert(
                lowAvailabilityDetail.Application__c.contains('Available 2')
            );
            System.assertEquals(
                String.valueOf(paidLow.expiryDate),
                lowAvailabilityDetail.Platform__c
            );
            System.assertEquals('PaidLow', lowAvailabilityDetail.LoginType__c);
            System.assertEquals(
                'Package License',
                lowAvailabilityDetail.ApiType__c
            );
            System.assertEquals('Medium', lowAvailabilityDetail.RiskLevel__c);
            System.assertEquals(
                true,
                lowAvailabilityDetail.SensitiveDataRedacted__c
            );
            System.assert(
                lowAvailabilityDetail.Evidence__c.contains(
                    'Package licence identifiers'
                )
            );
            System.assert(
                lowAvailabilityDetail.Recommendation__c.contains(
                    'No licence changes are performed'
                )
            );
            System.assertEquals(
                SecurityEvidenceType.OBSERVED,
                lowAvailabilityDetail.Evidence_Type__c
            );
            System.assertEquals(
                scanSourceOrgId,
                lowAvailabilityDetail.Source_Org__c
            );
            System.assertNotEquals(null, lowAvailabilityDetail.DetailKey__c);

            System.assertEquals('Package Licence', freeDetail.DetailType__c);
            System.assertEquals(null, freeDetail.Count__c);
            System.assert(
                freeDetail.Application__c.contains('Allowed Unlimited')
            );
            System.assert(
                freeDetail.Application__c.contains('Available Unlimited')
            );
            System.assertEquals('Info', freeDetail.RiskLevel__c);
            System.assertEquals(
                SecurityEvidenceType.OBSERVED,
                freeDetail.Evidence_Type__c
            );

            for (Security_Scan_Detail__c detail : detailRows) {
                System.assertEquals(
                    detail.SourceRecordName__c == 'FreePackage'
                        ? freePackage.packageLicenseId
                        : paidLow.packageLicenseId,
                    detail.SourceRecordId__c
                );
                System.assertEquals(
                    SecurityEvidenceType.OBSERVED,
                    detail.Evidence_Type__c
                );
                System.assertEquals(scanSourceOrgId, detail.Source_Org__c);
                System.assertNotEquals(null, detail.DetailKey__c);
                System.assert(
                    !detail.Evidence__c.contains('050000000000001AAA')
                );
                System.assert(
                    !detail.Evidence__c.contains('050000000000002AAA')
                );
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
    static void scanRejectsNullScanId() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Boolean exceptionThrown = false;

            Test.startTest();
            try {
                PackageLicenceScanner.scan(null);
            } catch (PackageLicenceScanner.PackageLicenceScannerException expectedException) {
                exceptionThrown = true;
            }
            Test.stopTest();

            System.assertEquals(
                true,
                exceptionThrown,
                'Null scan id should be rejected.'
            );
        }
    }

    @IsTest
    static void scanCoversCriticalMediumInfoAndExistingAssetUpdatePaths() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c firstScan = createScan();

            PackageLicenceScanner.testPackageLicences = new List<PackageLicenceScanner.PackageLicenceRecord>{
                buildPackageLicence(
                    '050000000000101AAA',
                    'CriticalPkg',
                    10,
                    10,
                    'Active'
                ),
                buildPackageLicence(
                    '050000000000102AAA',
                    'MediumPkg',
                    100,
                    94,
                    'Active'
                ),
                buildPackageLicence(
                    '050000000000103AAA',
                    'HealthyPkg',
                    100,
                    70,
                    'Active'
                )
            };

            Test.startTest();
            PackageLicenceScanner.scan(firstScan.Id);
            Test.stopTest();

            Map<String, Security_Finding__c> findingsBySourceName = new Map<String, Security_Finding__c>();

            for (Security_Finding__c findingRecord : [
                SELECT
                    SourceRecordName__c,
                    Severity__c,
                    RiskScore__c,
                    Evidence__c,
                    Evidence_Type__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :firstScan.Id
                WITH USER_MODE
            ]) {
                findingsBySourceName.put(
                    findingRecord.SourceRecordName__c,
                    findingRecord
                );
            }

            System.assertEquals(
                'High',
                findingsBySourceName.get('CriticalPkg').Severity__c
            );
            System.assertEquals(
                80,
                findingsBySourceName.get('CriticalPkg').RiskScore__c
            );
            System.assertEquals(
                'Medium',
                findingsBySourceName.get('MediumPkg').Severity__c
            );
            System.assertEquals(
                50,
                findingsBySourceName.get('MediumPkg').RiskScore__c
            );
            System.assertEquals(
                false,
                findingsBySourceName.containsKey('HealthyPkg')
            );
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                findingsBySourceName.get('CriticalPkg').Evidence_Type__c
            );
            System.assert(
                findingsBySourceName.get('CriticalPkg')
                    .Evidence__c.contains(
                        'Secrets, tokens, session identifiers'
                    )
            );

            Security_Scan__c secondScan = createScan();
            PackageLicenceScanner.testPackageLicences = new List<PackageLicenceScanner.PackageLicenceRecord>{
                buildPackageLicence(
                    '050000000000101AAA',
                    'CriticalPkg',
                    10,
                    9,
                    'Active'
                )
            };

            PackageLicenceScanner.scan(secondScan.Id);

            Security_Asset__c updatedAsset = [
                SELECT AssignedLicenceCount__c, PayType__c
                FROM Security_Asset__c
                WHERE AssetKey__c = 'PackageLicense:050000000000101AAA'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(9, updatedAsset.AssignedLicenceCount__c);
            System.assertEquals('Paid', updatedAsset.PayType__c);
        }
    }

    @IsTest
    static void scanCreatesZeroMetricsWithoutFindingsOrDetailsWhenNoLicencesExist() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PackageLicenceScanner.testPackageLicences = new List<PackageLicenceScanner.PackageLicenceRecord>();

            Test.startTest();
            PackageLicenceScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT MetricKey__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id AND Section__c = 'Licences'
                WITH USER_MODE
            ];

            System.assertEquals(
                4,
                metrics.size(),
                'The scanner should still create bounded zero-value licence metrics.'
            );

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
    static void scanCreatesExpiryMetricAndDetailsOnlyForControlledLicences() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            PackageLicenceScanner.PackageLicenceRecord nearExpiry = buildPackageLicence(
                '050000000000201AAA',
                'NearExpiryPkg',
                50,
                10,
                'Active'
            );
            nearExpiry.expiryDate = Date.today().addDays(15);

            PackageLicenceScanner.PackageLicenceRecord expired = buildPackageLicence(
                '050000000000202AAA',
                'ExpiredPkg',
                50,
                10,
                'Expired'
            );
            expired.expiryDate = Date.today().addDays(-1);

            PackageLicenceScanner.PackageLicenceRecord freeNearExpiry = buildPackageLicence(
                '050000000000203AAA',
                'FreeNearExpiryPkg',
                -1,
                0,
                'Free'
            );
            freeNearExpiry.expiryDate = Date.today().addDays(10);

            PackageLicenceScanner.testPackageLicences = new List<PackageLicenceScanner.PackageLicenceRecord>{
                nearExpiry,
                expired,
                freeNearExpiry
            };

            Test.startTest();
            PackageLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Security_Metric__c expiryMetric = [
                SELECT NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'package_licences.expiring_soon_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(1, expiryMetric.NumberValue__c);
            System.assertEquals('Medium', expiryMetric.Severity__c);

            Security_Metric__c expiredMetric = [
                SELECT NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'package_licences.expired_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(1, expiredMetric.NumberValue__c);
            System.assertEquals('Medium', expiredMetric.Severity__c);

            List<Security_Scan_Detail__c> expiryDetails = [
                SELECT
                    SubjectName__c,
                    Status__c,
                    RiskLevel__c,
                    Platform__c,
                    Application__c,
                    Evidence__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c IN (
                        'package_licences.expiring_soon_count',
                        'package_licences.expired_count'
                    )
                WITH USER_MODE
                ORDER BY SubjectName__c
            ];

            System.assertEquals(2, expiryDetails.size());
            System.assertEquals('ExpiredPkg', expiryDetails[0].SubjectName__c);
            System.assertEquals('Expired', expiryDetails[0].Status__c);
            System.assertEquals('Medium', expiryDetails[0].RiskLevel__c);
            System.assertEquals(
                'NearExpiryPkg',
                expiryDetails[1].SubjectName__c
            );
            System.assertEquals('Active', expiryDetails[1].Status__c);
            System.assertEquals('Medium', expiryDetails[1].RiskLevel__c);

            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'package_licences.expiry:%'
                ]
            );

            for (Security_Scan_Detail__c detail : expiryDetails) {
                System.assert(detail.Application__c.contains('Allowed 50'));
                System.assert(detail.Platform__c != 'No expiry exposed');
                System.assert(!detail.Evidence__c.contains('05000000000020'));
                System.assert(!detail.Evidence__c.contains('access_token'));
                System.assert(!detail.Evidence__c.contains('refresh_token'));
                System.assert(
                    !detail.Evidence__c.contains(SecurityIpTestInputs.IPV4)
                );
            }
        }
    }

    @IsTest
    static void scanAvoidsFalseLowAvailabilityFindingsForUnknownOrUnlimitedPackages() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            PackageLicenceScanner.PackageLicenceRecord unknownPackage = buildPackageLicence(
                '050000000000301AAA',
                'UnknownPkg',
                null,
                5,
                'Active'
            );
            PackageLicenceScanner.PackageLicenceRecord unlimitedPackage = buildPackageLicence(
                '050000000000302AAA',
                'UnlimitedPkg',
                -1,
                12,
                'Active'
            );
            PackageLicenceScanner.PackageLicenceRecord freePackage = buildPackageLicence(
                '050000000000303AAA',
                'FreePkg',
                -1,
                0,
                'Free'
            );

            PackageLicenceScanner.testPackageLicences = new List<PackageLicenceScanner.PackageLicenceRecord>{
                unknownPackage,
                unlimitedPackage,
                freePackage
            };

            Test.startTest();
            PackageLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Security_Metric__c lowMetric = [
                SELECT NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'package_licences.low_available_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(0, lowMetric.NumberValue__c);
            System.assertEquals('None', lowMetric.Severity__c);
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'package_licences.low_available:%'
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                3,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'package_licences.tracked_count'
                    WITH USER_MODE
                ]
            );
        }
    }

    @IsTest
    static void scanUsesFallbackOrgValuesAndUnknownPackageDisplays() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = new Security_Scan__c();
            scan.ScanStatus__c = 'Completed';
            scan.ScanType__c = 'Manual';
            scan.StartedAt__c = System.now().addMinutes(-1);
            scan.CompletedAt__c = System.now();
            scan.DurationMilliseconds__c = 1000;
            scan.TotalFindings__c = 0;
            scan.ErrorCount__c = 0;
            scan.RequestedBy__c = UserInfo.getUserId();
            scan.CorrelationId__c = 'PACKAGE-LICENCE-FALLBACK-TEST';
            scan.Summary__c = 'Package licence scan fallback test.';
            scan.RetainUntil__c = Date.today().addDays(365);
            insert scan;

            Security_Scan__c storedScan = [
                SELECT SourceOrgId__c, SourceOrgName__c
                FROM Security_Scan__c
                WHERE Id = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];

            PackageLicenceScanner.PackageLicenceRecord unknownPackage = buildPackageLicence(
                '050000000000401AAA',
                ' ',
                null,
                3,
                null
            );
            unknownPackage.expiryDate = null;

            PackageLicenceScanner.testPackageLicences = new List<PackageLicenceScanner.PackageLicenceRecord>{
                unknownPackage
            };

            Test.startTest();
            PackageLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Security_Asset__c asset = [
                SELECT
                    Name,
                    AssetStatus__c,
                    PayType__c,
                    PurchasedLicenceCount__c,
                    AssignedLicenceCount__c,
                    UsageHealth__c
                FROM Security_Asset__c
                WHERE AssetKey__c = 'PackageLicense:050000000000401AAA'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals('Unknown package', asset.Name);
            System.assertEquals('Active', asset.AssetStatus__c);
            System.assertEquals('Unknown', asset.PayType__c);
            System.assertEquals(null, asset.PurchasedLicenceCount__c);
            System.assertEquals(3, asset.AssignedLicenceCount__c);
            System.assertEquals('Healthy', asset.UsageHealth__c);

            Security_Asset_Source__c source = [
                SELECT
                    SourceOrgId__c,
                    SourceOrgName__c,
                    SourceStatus__c,
                    LicenceName__c,
                    LicenceStatus__c,
                    LicenceWarningLevel__c,
                    IsPaidOrControlledLicence__c,
                    AvailableLicenceCount__c
                FROM Security_Asset_Source__c
                WHERE SourceRecordId__c = '050000000000401AAA'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(
                String.isBlank(storedScan.SourceOrgId__c)
                    ? UserInfo.getOrganizationId()
                    : storedScan.SourceOrgId__c,
                source.SourceOrgId__c
            );
            System.assertEquals(
                String.isBlank(storedScan.SourceOrgName__c)
                    ? 'Current Salesforce Org'
                    : storedScan.SourceOrgName__c,
                source.SourceOrgName__c
            );
            System.assertEquals('Active', source.SourceStatus__c);
            System.assertEquals('Unknown package', source.LicenceName__c);
            System.assertEquals('Unknown', source.LicenceStatus__c);
            System.assertEquals('Info', source.LicenceWarningLevel__c);
            System.assertEquals(false, source.IsPaidOrControlledLicence__c);
            System.assertEquals(null, source.AvailableLicenceCount__c);

            Security_Metric__c trackedMetric = [
                SELECT ScanDate__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'package_licences.tracked_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(Date.today(), trackedMetric.ScanDate__c);
            System.assertEquals(1, trackedMetric.NumberValue__c);
            System.assertEquals('Info', trackedMetric.Severity__c);

            Security_Scan_Detail__c detail = [
                SELECT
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
                    AND MetricKey__c = 'package_licences.tracked_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals('Unknown package', detail.SubjectName__c);
            System.assertEquals('Not exposed', detail.SubjectUsername__c);
            System.assertEquals('Unknown', detail.Status__c);
            System.assertEquals(null, detail.Count__c);
            System.assert(
                detail.Application__c.contains('Allowed Not exposed')
            );
            System.assert(detail.Application__c.contains('Used 3'));
            System.assert(
                detail.Application__c.contains('Available Not exposed')
            );
            System.assertEquals('No expiry exposed', detail.Platform__c);
            System.assertEquals('Unknown package', detail.LoginType__c);
            System.assertEquals('Info', detail.RiskLevel__c);
            System.assert(
                detail.Evidence__c.contains('MappedAsset=Unknown package')
            );
            System.assert(!detail.Evidence__c.contains('050000000000401AAA'));
        }
    }

    @IsTest
    static void scanUsesLivePackageLicenseQueryWhenInjectedRecordsAreAbsent() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );

        Boolean testRunnerCanReadLiveSurface = canReadLivePackageLicenseSurface();
        Integer expectedPackageCount = 0;
        List<PackageLicense> firstPackages = new List<PackageLicense>();
        if (testRunnerCanReadLiveSurface) {
            expectedPackageCount = [
                SELECT COUNT()
                FROM PackageLicense
                WITH USER_MODE
            ];
            firstPackages = [
                SELECT Id, NamespacePrefix
                FROM PackageLicense
                WITH USER_MODE
                ORDER BY NamespacePrefix, Id
                LIMIT 1
            ];
        }
        PackageLicense firstPackage = firstPackages.isEmpty()
            ? null
            : firstPackages[0];
        String expectedPackageName = String.isBlank(
                firstPackage == null ? null : firstPackage.NamespacePrefix
            )
            ? 'Unknown package'
            : firstPackage.NamespacePrefix;

        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            Boolean personaCanReadLiveSurface = canReadLivePackageLicenseSurface();

            if (!personaCanReadLiveSurface) {
                PackageLicenceScanner.testPackageLicences = null;
                Boolean caughtExpectedQueryException = false;

                Test.startTest();
                try {
                    PackageLicenceScanner.scan(scan.Id);
                } catch (QueryException expected) {
                    caughtExpectedQueryException = true;
                    System.assertNotEquals(null, expected);
                }
                Test.stopTest();

                System.assertEquals(
                    true,
                    caughtExpectedQueryException,
                    'The live provider must preserve its USER_MODE denial when PackageLicense is not readable by the persona.'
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
                        FROM Security_Scan_Detail__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ]
                );
                return;
            }

            PackageLicenceScanner.testPackageLicences = null;

            Test.startTest();
            PackageLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Security_Metric__c trackedMetric = [
                SELECT NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'package_licences.tracked_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(
                expectedPackageCount,
                trackedMetric.NumberValue__c
            );
            System.assertEquals(
                expectedPackageCount > 0 ? 'Info' : 'None',
                trackedMetric.Severity__c
            );
            System.assertEquals(
                expectedPackageCount,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'package_licences.tracked_count'
                    WITH USER_MODE
                ]
            );

            if (firstPackage == null) {
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Asset__c
                        WHERE AssetType__c = 'Managed Package'
                        WITH USER_MODE
                    ]
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Asset_Source__c
                        WHERE SourceType__c = 'Package License'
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
                return;
            }

            Security_Asset__c asset = [
                SELECT Name, AssetKey__c, AssetStatus__c
                FROM Security_Asset__c
                WHERE AssetKey__c = :('PackageLicense:' + firstPackage.Id)
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(expectedPackageName, asset.Name);
            System.assert(
                asset.AssetStatus__c == 'Active' ||
                    asset.AssetStatus__c == 'Inactive'
            );

            Security_Asset_Source__c source = [
                SELECT
                    SourceObjectApiName__c,
                    SourceRecordId__c,
                    SourceRecordName__c,
                    Evidence__c
                FROM Security_Asset_Source__c
                WHERE SourceRecordId__c = :firstPackage.Id
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(
                'PackageLicense',
                source.SourceObjectApiName__c
            );
            System.assertEquals(firstPackage.Id, source.SourceRecordId__c);
            System.assertEquals(
                expectedPackageName,
                source.SourceRecordName__c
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
                    AND MetricKey__c = 'package_licences.tracked_count'
                    AND SubjectName__c = :expectedPackageName
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(expectedPackageName, detail.SubjectName__c);
            System.assertEquals(firstPackage.Id, detail.SourceRecordId__c);
            System.assertEquals(
                expectedPackageName,
                detail.SourceRecordName__c
            );
            System.assert(!detail.Evidence__c.contains(firstPackage.Id));
        }
    }

    @IsTest
    static void scanCapsDetailRowsAtMaximum() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            List<PackageLicenceScanner.PackageLicenceRecord> licenceRecords = new List<PackageLicenceScanner.PackageLicenceRecord>();

            for (Integer index = 0; index < 999; index++) {
                licenceRecords.add(
                    buildPackageLicence(
                        'BULK-' + String.valueOf(index),
                        'FreePkg' + String.valueOf(index),
                        -1,
                        0,
                        'Free'
                    )
                );
            }

            licenceRecords.add(
                buildPackageLicence(
                    'BULK-BOUNDARY',
                    'BoundaryLow',
                    10,
                    9,
                    'Active'
                )
            );
            licenceRecords.add(
                buildPackageLicence(
                    'BULK-OVERFLOW',
                    'OverflowPkg',
                    -1,
                    0,
                    'Free'
                )
            );

            PackageLicenceScanner.testPackageLicences = licenceRecords;

            Test.startTest();
            PackageLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Security_Metric__c trackedMetric = [
                SELECT NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'package_licences.tracked_count'
                WITH USER_MODE
                LIMIT 1
            ];

            Security_Metric__c lowAvailabilityMetric = [
                SELECT NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'package_licences.low_available_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(1001, trackedMetric.NumberValue__c);
            System.assertEquals(1, lowAvailabilityMetric.NumberValue__c);
            System.assertEquals('Medium', lowAvailabilityMetric.Severity__c);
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
                1000,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'package_licences.tracked_count'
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
                        AND MetricKey__c = 'package_licences.low_available_count'
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'package_licences.low_available:%'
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
                        AND SourceRecordName__c = 'OverflowPkg'
                    WITH USER_MODE
                ]
            );
        }
    }

    @IsTest
    static void scanTreatsZeroAllowedLicencesAsNotMeaningfulNotLowAvailability() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PackageLicenceScanner.PackageLicenceRecord zeroAllowed = buildPackageLicence(
                '050000000000501AAA',
                'ZeroAllowedPkg',
                0,
                0,
                'Active'
            );

            PackageLicenceScanner.testPackageLicences = new List<PackageLicenceScanner.PackageLicenceRecord>{
                zeroAllowed
            };

            Test.startTest();
            PackageLicenceScanner.scan(scan.Id);
            Test.stopTest();

            Security_Asset_Source__c source = [
                SELECT
                    AllowedLicenceCount__c,
                    AvailableLicenceCount__c,
                    LicenceWarningLevel__c
                FROM Security_Asset_Source__c
                WHERE SourceRecordId__c = '050000000000501AAA'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(0, source.AllowedLicenceCount__c);
            System.assertEquals(null, source.AvailableLicenceCount__c);
            System.assertEquals('Info', source.LicenceWarningLevel__c);

            Security_Scan_Detail__c detail = [
                SELECT Count__c, Application__c, Evidence__c, RiskLevel__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'package_licences.tracked_count'
                    AND SubjectName__c = 'ZeroAllowedPkg'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(null, detail.Count__c);
            System.assert(detail.Application__c.contains('Allowed 0'));
            System.assert(
                detail.Application__c.contains('Available Not meaningful')
            );
            System.assert(
                detail.Evidence__c.contains('Available=Not meaningful')
            );
            System.assertEquals('Info', detail.RiskLevel__c);
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'package_licences.low_available:%'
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
                        AND MetricKey__c = 'package_licences.low_available_count'
                    WITH USER_MODE
                ]
            );
        }
    }

    private static Boolean canReadLivePackageLicenseSurface() {
        Schema.SObjectType packageLicenseType = Schema.getGlobalDescribe()
            .get('PackageLicense');
        if (
            packageLicenseType == null ||
            !packageLicenseType.getDescribe().isAccessible()
        ) {
            return false;
        }

        Map<String, Schema.SObjectField> fieldMap = packageLicenseType.getDescribe()
            .fields.getMap();
        for (
            String fieldName : new List<String>{
                'Id',
                'NamespacePrefix',
                'AllowedLicenses',
                'UsedLicenses',
                'ExpirationDate',
                'Status'
            }
        ) {
            if (
                fieldMap.containsKey(fieldName) &&
                !fieldMap.get(fieldName).getDescribe().isAccessible()
            ) {
                return false;
            }
        }

        return true;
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
        scan.CorrelationId__c = 'PACKAGE-LICENCE-TEST';
        scan.Summary__c = 'Package licence scan test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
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
