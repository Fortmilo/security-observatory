@IsTest
private class SetupAuditTrailScannerTest {
    @IsTest
    static void scanCreatesWindowMetricsFindingsAndSafeDetails() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            SetupAuditTrailScanner.testAuditRecords = new List<SetupAuditTrailScanner.AuditRecord>{
                buildAudit(
                    'A1',
                    System.now().addDays(-2),
                    'Updated Permission Set',
                    'Changed permission set assignment',
                    'Permission Sets',
                    'Security Admin',
                    'security.admin@example.test'
                ),
                buildAudit(
                    'A2',
                    System.now().addDays(-20),
                    'Created Connected App',
                    'Delegated admin configured OAuth policy',
                    'Connected Apps',
                    'App Admin',
                    'app.admin@example.test'
                ),
                buildAudit(
                    'A3',
                    System.now().addDays(-60),
                    'Updated Admin CORS',
                    'Changed CORS origin',
                    'Security',
                    'Platform Admin',
                    'platform.admin@example.test'
                ),
                buildAudit(
                    'A4',
                    System.now().addDays(-100),
                    'Updated User',
                    'Outside window',
                    'Users',
                    'Old Admin',
                    'old.admin@example.test'
                )
            };

            Test.startTest();
            SetupAuditTrailScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'setup_audit.%'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(7, metricsByKey.size());
            System.assertEquals(
                1,
                metricsByKey.get('setup_audit.changes_7_days_count')
                    .NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('setup_audit.changes_30_days_count')
                    .NumberValue__c
            );
            System.assertEquals(
                3,
                metricsByKey.get('setup_audit.changes_90_days_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('setup_audit.sensitive_changes_7_days_count')
                    .NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('setup_audit.sensitive_changes_30_days_count')
                    .NumberValue__c
            );
            System.assertEquals(
                3,
                metricsByKey.get('setup_audit.sensitive_changes_90_days_count')
                    .NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get(
                        'setup_audit.admin_or_delegated_admin_changes_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                'Medium',
                metricsByKey.get('setup_audit.sensitive_changes_7_days_count')
                    .Severity__c
            );

            Map<String, Security_Finding__c> findingsByPrefix = new Map<String, Security_Finding__c>();

            for (Security_Finding__c finding : [
                SELECT
                    FindingKey__c,
                    Severity__c,
                    Evidence__c,
                    Recommendation__c,
                    SourceRecordId__c,
                    Evidence_Type__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                findingsByPrefix.put(
                    finding.FindingKey__c.substringBefore(':'),
                    finding
                );
            }

            System.assertEquals(3, findingsByPrefix.size());
            System.assertEquals(
                'Medium',
                findingsByPrefix.get('setup_audit.sensitive_changes_7_days')
                    .Severity__c
            );
            System.assertEquals(
                'Medium',
                findingsByPrefix.get(
                        'setup_audit.admin_or_delegated_admin_changes'
                    )
                    .Severity__c
            );
            System.assertEquals(
                'High',
                findingsByPrefix.get('setup_audit.security_critical_changes')
                    .Severity__c
            );

            for (Security_Finding__c finding : findingsByPrefix.values()) {
                System.assertEquals('Observed', finding.Evidence_Type__c);
                System.assertEquals(null, finding.SourceRecordId__c);
                assertSafeEvidence(finding.Evidence__c);
                System.assert(finding.Recommendation__c.contains('Review'));
            }

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    SubjectName__c,
                    SubjectUsername__c,
                    SourceObjectApiName__c,
                    SourceRecordId__c,
                    SourceRecordName__c,
                    Status__c,
                    Platform__c,
                    LoginType__c,
                    ApiType__c,
                    RiskLevel__c,
                    Evidence__c,
                    Recommendation__c,
                    SensitiveDataRedacted__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(14, details.size());
            System.assertEquals(
                1,
                countDetails(details, 'setup_audit.changes_7_days_count')
            );
            System.assertEquals(
                2,
                countDetails(details, 'setup_audit.changes_30_days_count')
            );
            System.assertEquals(
                3,
                countDetails(details, 'setup_audit.changes_90_days_count')
            );
            System.assertEquals(
                1,
                countDetails(
                    details,
                    'setup_audit.sensitive_changes_7_days_count'
                )
            );
            System.assertEquals(
                2,
                countDetails(
                    details,
                    'setup_audit.sensitive_changes_30_days_count'
                )
            );
            System.assertEquals(
                3,
                countDetails(
                    details,
                    'setup_audit.sensitive_changes_90_days_count'
                )
            );
            System.assertEquals(
                2,
                countDetails(
                    details,
                    'setup_audit.admin_or_delegated_admin_changes_count'
                )
            );

            Security_Scan_Detail__c permissionDetail = findDetail(
                details,
                'setup_audit.sensitive_changes_7_days_count'
            );
            System.assertEquals(
                'Sensitive Setup Change',
                permissionDetail.DetailType__c
            );
            System.assertEquals(
                'SetupAuditTrail',
                permissionDetail.SourceObjectApiName__c
            );
            System.assertEquals(null, permissionDetail.SourceRecordId__c);
            System.assertEquals('High', permissionDetail.RiskLevel__c);
            System.assertEquals(
                'Setup Audit Trail',
                permissionDetail.ApiType__c
            );
            System.assert(permissionDetail.ApiType__c.length() <= 80);
            System.assert(
                !permissionDetail.ApiType__c.contains(
                    permissionDetail.Recommendation__c
                )
            );
            System.assertEquals(
                true,
                permissionDetail.SensitiveDataRedacted__c
            );
            System.assert(
                permissionDetail.Recommendation__c.contains('Review')
            );
            System.assert(permissionDetail.Recommendation__c.length() <= 255);

            for (Security_Scan_Detail__c detail : details) {
                assertSafeEvidence(detail.Evidence__c);
                System.assertEquals(null, detail.SourceRecordId__c);
                System.assert(detail.ApiType__c.length() <= 80);
                System.assert(detail.LoginType__c.length() <= 80);
                System.assert(detail.Platform__c.length() <= 80);
                System.assert(detail.RiskLevel__c.length() <= 40);
                System.assert(detail.SubjectName__c.length() <= 255);
                System.assert(detail.SubjectUsername__c.length() <= 255);
                System.assert(detail.SourceRecordName__c.length() <= 255);
                System.assert(detail.Recommendation__c.length() <= 255);
                System.assert(detail.Evidence__c.length() <= 32000);
            }
        }
    }

    @IsTest
    static void scanCreatesZeroMetricsWhenNoAuditRecordsExist() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            SetupAuditTrailScanner.testAuditRecords = new List<SetupAuditTrailScanner.AuditRecord>();

            Test.startTest();
            SetupAuditTrailScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'setup_audit.%'
                WITH USER_MODE
            ];

            System.assertEquals(7, metrics.size());

            for (Security_Metric__c metric : metrics) {
                System.assertEquals(0, metric.NumberValue__c);
                System.assertEquals('None', metric.Severity__c);
            }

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
        }
    }

    @IsTest
    static void scanKeepsCountsButAddsCoverageWarningWhenSourceIsPartial() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            SetupAuditTrailScanner.AuditCollectionResult partialResult = new SetupAuditTrailScanner.AuditCollectionResult();
            partialResult.coverageStatus = 'Partial';
            partialResult.coverageNotes = new List<String>{
                'Optional fields were not fully exposed: Display, CreatedById.'
            };
            partialResult.records = new List<SetupAuditTrailScanner.AuditRecord>{
                buildAudit(
                    'A8',
                    System.now().addDays(-1),
                    'Updated Setup Theme',
                    null,
                    'Setup',
                    null,
                    null
                )
            };
            SetupAuditTrailScanner.testCollectionResult = partialResult;

            try {
                Test.startTest();
                SetupAuditTrailScanner.scan(scan.Id);
                Test.stopTest();
            } finally {
                SetupAuditTrailScanner.testCollectionResult = null;
            }

            System.assertEquals(
                7,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c LIKE 'setup_audit.%'
                    WITH USER_MODE
                ]
            );

            Map<String, Security_Finding__c> findingsByPrefix = new Map<String, Security_Finding__c>();

            for (Security_Finding__c finding : [
                SELECT FindingKey__c, Severity__c, Evidence__c, Evidence_Type__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                findingsByPrefix.put(
                    finding.FindingKey__c.substringBefore(':'),
                    finding
                );
            }

            System.assertEquals(1, findingsByPrefix.size());
            System.assertEquals(
                'Inferred',
                findingsByPrefix.get('setup_audit.visibility_limited')
                    .Evidence_Type__c
            );
            System.assertEquals(
                'Medium',
                findingsByPrefix.get('setup_audit.visibility_limited')
                    .Severity__c
            );
            System.assert(
                findingsByPrefix.get('setup_audit.visibility_limited')
                    .Evidence__c.contains('CoverageStatus=Partial')
            );
            assertSafeEvidence(
                findingsByPrefix.get('setup_audit.visibility_limited')
                    .Evidence__c
            );

            Security_Scan_Detail__c coverageDetail = [
                SELECT
                    DetailType__c,
                    MetricKey__c,
                    Status__c,
                    RiskLevel__c,
                    Evidence__c,
                    Evidence_Type__c,
                    SourceRecordId__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'setup_audit.coverage_check'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(
                'Source Coverage Check',
                coverageDetail.DetailType__c
            );
            System.assertEquals('Partial coverage', coverageDetail.Status__c);
            System.assertEquals('Medium', coverageDetail.RiskLevel__c);
            System.assertEquals('Observed', coverageDetail.Evidence_Type__c);
            System.assertEquals(null, coverageDetail.SourceRecordId__c);
            System.assert(
                coverageDetail.Evidence__c.contains('CoverageStatus=Partial')
            );
            assertSafeEvidence(coverageDetail.Evidence__c);
        }
    }

    @IsTest
    static void scanSuppressesCountMetricsWhenSourceIsUnavailable() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            SetupAuditTrailScanner.AuditCollectionResult unavailableResult = new SetupAuditTrailScanner.AuditCollectionResult();
            unavailableResult.coverageStatus = 'Unavailable';
            unavailableResult.coverageNotes = new List<String>{
                'Setup Audit Trail query could not be completed under current runtime access.'
            };
            unavailableResult.records = new List<SetupAuditTrailScanner.AuditRecord>();
            SetupAuditTrailScanner.testCollectionResult = unavailableResult;

            try {
                Test.startTest();
                SetupAuditTrailScanner.scan(scan.Id);
                Test.stopTest();
            } finally {
                SetupAuditTrailScanner.testCollectionResult = null;
            }

            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c LIKE 'setup_audit.%'
                    WITH USER_MODE
                ]
            );

            Security_Finding__c coverageFinding = [
                SELECT Title__c, Severity__c, Evidence__c, Evidence_Type__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND FindingKey__c LIKE 'setup_audit.visibility_limited:%'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                'Setup Audit Trail coverage is unavailable',
                coverageFinding.Title__c
            );
            System.assertEquals('High', coverageFinding.Severity__c);
            System.assertEquals('Inferred', coverageFinding.Evidence_Type__c);
            System.assert(
                coverageFinding.Evidence__c.contains(
                    'Count metrics were not persisted'
                )
            );
            assertSafeEvidence(coverageFinding.Evidence__c);

            Security_Scan_Detail__c coverageDetail = [
                SELECT
                    DetailType__c,
                    MetricKey__c,
                    Status__c,
                    RiskLevel__c,
                    Evidence__c,
                    Evidence_Type__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'setup_audit.coverage_check'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                'Source Coverage Check',
                coverageDetail.DetailType__c
            );
            System.assertEquals('Unavailable', coverageDetail.Status__c);
            System.assertEquals('High', coverageDetail.RiskLevel__c);
            System.assertEquals('Observed', coverageDetail.Evidence_Type__c);
            System.assert(
                coverageDetail.Evidence__c.contains(
                    'Count metrics were not persisted'
                )
            );
            assertSafeEvidence(coverageDetail.Evidence__c);
        }
    }

    @IsTest
    static void branchDescriptionsCoverFallbacksAndClassifications() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            SetupAuditTrailScanner.AuditRecord nonSensitive = buildAudit(
                'A5',
                System.now().addDays(-10),
                null,
                null,
                null,
                null,
                null
            );
            SetupAuditTrailScanner.AuditRecord sensitive = buildAudit(
                'A6',
                System.now().addDays(-1),
                'Updated Login Settings',
                'Changed session policy with access_token client_secret password',
                'Security Settings',
                'Security Reviewer',
                'reviewer@example.test'
            );
            SetupAuditTrailScanner.AuditRecord delegatedAdmin = buildAudit(
                'A7',
                System.now().addDays(-45),
                'Delegated Administrator updated profile',
                'Admin reviewed permission change',
                'Profiles',
                'Delegated Reviewer',
                'delegated@example.test'
            );

            String nonSensitiveDescription = SetupAuditTrailScanner.describeAuditRecordForTest(
                nonSensitive
            );
            String sensitiveDescription = SetupAuditTrailScanner.describeAuditRecordForTest(
                sensitive
            );
            String delegatedDescription = SetupAuditTrailScanner.describeAuditRecordForTest(
                delegatedAdmin
            );

            System.assert(nonSensitiveDescription.contains('Info'));
            System.assert(nonSensitiveDescription.contains('User not exposed'));
            System.assert(
                nonSensitiveDescription.contains('Username not exposed')
            );
            System.assert(sensitiveDescription.contains('High risk review'));
            System.assert(
                sensitiveDescription.contains(
                    'Permission, profile, login, session, security or credential related Setup change.'
                )
            );
            System.assert(sensitiveDescription.contains('[redacted]'));
            System.assert(
                delegatedDescription.contains(
                    'Review whether this permission/security configuration change was expected.'
                )
            );
            System.assert(
                delegatedDescription.contains(
                    'Permission, profile, login, session, security or credential related Setup change.'
                )
            );
            System.assert(delegatedDescription.contains('Delegated Reviewer'));
            System.assert(delegatedDescription.contains('true'));
        }
    }

    @IsTest
    static void runtimePathGracefullyCreatesMetrics() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            SetupAuditTrailScanner.testAuditRecords = null;

            Test.startTest();
            SetupAuditTrailScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                7,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c LIKE 'setup_audit.%'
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
            Boolean thrown = false;

            Test.startTest();
            try {
                SetupAuditTrailScanner.scan(null);
            } catch (SetupAuditTrailScanner.SetupAuditTrailScannerException ex) {
                thrown = true;
            }
            Test.stopTest();

            System.assertEquals(true, thrown);
        }
    }

    @IsTest
    static void truncatedSourceRetainsLowerBoundsAndCoverageWithinTopIssuesCap() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            SetupAuditTrailScanner.AuditCollectionResult source = new SetupAuditTrailScanner.AuditCollectionResult();
            source.records = buildAuditPopulation(
                1001,
                System.now().addDays(-1),
                'Updated Profile',
                'Permission profile setting changed',
                'Profiles'
            );
            SetupAuditTrailScanner.testCollectionResult = source;
            SetupAuditTrailScanner.testSourceCountFailure = true;
            SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                'TopIssues'
            );

            try {
                Test.startTest();
                SetupAuditTrailScanner.scan(scan.Id);
                Test.stopTest();

                Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();
                for (Security_Metric__c metric : [
                    SELECT MetricKey__c, NumberValue__c, Evidence__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c LIKE 'setup_audit.%'
                    WITH USER_MODE
                ]) {
                    metricsByKey.put(metric.MetricKey__c, metric);
                }
                System.assertEquals(7, metricsByKey.size());
                System.assertEquals(
                    1000,
                    metricsByKey.get('setup_audit.changes_90_days_count')
                        .NumberValue__c
                );
                for (Security_Metric__c metric : metricsByKey.values()) {
                    System.assert(
                        metric.Evidence__c.contains('lower bound'),
                        metric.MetricKey__c
                    );
                }

                Security_Finding__c coverageFinding = [
                    SELECT FindingKey__c, Evidence__c, ScannerFamilyKey__c
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'setup_audit.visibility_limited:%'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assert(coverageFinding.Evidence__c.contains('Partial'));
                System.assertEquals('setup_audit', coverageFinding.ScannerFamilyKey__c);
                System.assert(
                    coverageFinding.Evidence__c.contains(
                        'Optional USER_MODE source population count was unavailable'
                    ),
                    'A failed optional COUNT must leave bounded evidence available.'
                );
                System.assert(
                    coverageFinding.Evidence__c.contains(
                        'zero does not establish absence'
                    )
                );
                System.assert(
                    !coverageFinding.Evidence__c.contains(
                        'collected normally'
                    )
                );

                List<Security_Scan_Detail__c> details = [
                    SELECT
                        MetricKey__c,
                        ApiType__c,
                        Application__c,
                        Evidence__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                System.assertEquals(
                    25,
                    details.size(),
                    'A full Top Issues result must retain 24 source details plus the reserved coverage row.'
                );
                Integer coverageDetailCount = 0;
                for (Security_Scan_Detail__c detail : details) {
                    if (
                        detail.MetricKey__c == 'setup_audit.coverage_check'
                    ) {
                        coverageDetailCount++;
                        System.assertEquals(
                            'capacity_truncated',
                            detail.ApiType__c
                        );
                        System.assertNotEquals(null, detail.Application__c);
                        System.assert(
                            detail.Application__c.length() <= 255
                        );
                        System.assert(
                            detail.Application__c.contains(
                                'all persisted counts are lower bounds'
                            )
                        );
                        System.assert(
                            !detail.Application__c.contains(
                                'collected normally'
                            )
                        );
                        System.assert(
                            detail.Evidence__c.contains(
                                'newest 1,000 were evaluated'
                            )
                        );
                        System.assert(
                            detail.Evidence__c.contains(
                                'Optional USER_MODE source population count was unavailable'
                            )
                        );
                        System.assert(
                            !detail.Evidence__c.contains('collected normally')
                        );
                    }
                }
                System.assertEquals(1, coverageDetailCount);
                System.assertEquals(
                    'capacity_truncated',
                    SetupAuditTrailScanner.getSourceEvidenceReasonForCurrentScan()
                );
            } finally {
                SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                    null
                );
                SetupAuditTrailScanner.testSourceCountFailure = false;
                SetupAuditTrailScanner.testCollectionResult = null;
                SetupAuditTrailScanner.testAuditRecords = null;
            }
        }
    }

    @IsTest
    static void truncatedZeroCountsRemainLowerBoundsAndTruncationStateResets() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c truncatedScan = createScan();
            SetupAuditTrailScanner.testAuditRecords = buildAuditPopulation(
                1001,
                System.now().addDays(-100),
                'Updated Setting',
                'General display option changed',
                'General'
            );

            Test.startTest();
            SetupAuditTrailScanner.scan(truncatedScan.Id);
            Test.stopTest();

            System.assertEquals(
                'capacity_truncated',
                SetupAuditTrailScanner.getSourceEvidenceReasonForCurrentScan()
            );
            List<Security_Metric__c> truncatedMetrics = [
                SELECT MetricKey__c, NumberValue__c, Evidence__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :truncatedScan.Id
                WITH USER_MODE
            ];
            System.assertEquals(7, truncatedMetrics.size());
            for (Security_Metric__c metric : truncatedMetrics) {
                System.assertEquals(0, metric.NumberValue__c);
                System.assert(metric.Evidence__c.contains('lower bound'));
            }
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :truncatedScan.Id
                        AND FindingKey__c LIKE 'setup_audit.visibility_limited:%'
                    WITH USER_MODE
                ],
                'Truncated zero metrics must retain the coverage warning.'
            );

            Security_Scan__c completeScan = createScan();
            SetupAuditTrailScanner.testAuditRecords = new List<SetupAuditTrailScanner.AuditRecord>();
            SetupAuditTrailScanner.scan(completeScan.Id);

            System.assertEquals(
                null,
                SetupAuditTrailScanner.getSourceEvidenceReasonForCurrentScan(),
                'Truncation state must reset before a later complete scan.'
            );
            Security_Metric__c completeMetric = [
                SELECT Evidence__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :completeScan.Id
                    AND MetricKey__c = 'setup_audit.changes_90_days_count'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assert(!completeMetric.Evidence__c.contains('lower bound'));
        }
    }

    @IsTest
    static void auditQueryUsesDeterministicBoundedOrdering() {
        String queryText = SetupAuditTrailScanner.buildAuditQuery(
            new List<String>{ 'Id', 'CreatedDate' }
        );
        System.assert(
            queryText.contains('ORDER BY CreatedDate DESC, Id ASC LIMIT 1001')
        );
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
        scan.CorrelationId__c = 'SETUP-AUDIT-TEST';
        scan.Summary__c = 'Setup audit scanner test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static SetupAuditTrailScanner.AuditRecord buildAudit(
        String auditId,
        Datetime createdDate,
        String action,
        String displayText,
        String section,
        String createdByName,
        String createdByUsername
    ) {
        SetupAuditTrailScanner.AuditRecord record = new SetupAuditTrailScanner.AuditRecord();
        record.auditId = auditId;
        record.createdDate = createdDate;
        record.action = action;
        record.displayText = displayText;
        record.section = section;
        record.createdByName = createdByName;
        record.createdByUsername = createdByUsername;
        return record;
    }

    private static List<SetupAuditTrailScanner.AuditRecord> buildAuditPopulation(
        Integer count,
        Datetime createdDate,
        String action,
        String displayText,
        String section
    ) {
        List<SetupAuditTrailScanner.AuditRecord> records = new List<SetupAuditTrailScanner.AuditRecord>();
        for (Integer index = 0; index < count; index++) {
            records.add(
                buildAudit(
                    'OVERFLOW-' + String.valueOf(index),
                    createdDate,
                    action,
                    displayText,
                    section,
                    'Setup Admin',
                    'setup.admin@example.test'
                )
            );
        }
        return records;
    }

    private static Integer countDetails(
        List<Security_Scan_Detail__c> details,
        String metricKey
    ) {
        Integer count = 0;

        for (Security_Scan_Detail__c detail : details) {
            if (detail.MetricKey__c == metricKey) {
                count++;
            }
        }

        return count;
    }

    private static Security_Scan_Detail__c findDetail(
        List<Security_Scan_Detail__c> details,
        String metricKey
    ) {
        for (Security_Scan_Detail__c detail : details) {
            if (detail.MetricKey__c == metricKey) {
                return detail;
            }
        }

        System.assert(
            false,
            'Expected detail row was not found for ' + metricKey
        );
        return null;
    }

    private static void assertSafeEvidence(String evidence) {
        System.assert(!evidence.contains('access_token'));
        System.assert(!evidence.contains('refresh_token'));
        System.assert(!evidence.contains('sessionId'));
        System.assert(!evidence.contains(SecurityIpTestInputs.IPV4));
        System.assert(!evidence.contains('rawSecretValue'));
    }
    @IsTest
    static void aggregateFindingKeyIsStableAcrossScanDatesAndEventKeysStayDistinct() {
        String firstKey = SetupAuditTrailScanner.buildFindingKey('setup_audit.security_critical_changes', Date.newInstance(2026, 9, 28));
        String nextDayKey = SetupAuditTrailScanner.buildFindingKey('setup_audit.security_critical_changes', Date.newInstance(2026, 9, 29));
        System.assertEquals(firstKey, nextDayKey);

        SetupAuditTrailScanner.AuditRecord firstEvent = new SetupAuditTrailScanner.AuditRecord();
        firstEvent.auditId = 'event-1';
        firstEvent.action = 'Changed Login Policy';
        SetupAuditTrailScanner.AuditRecord secondEvent = new SetupAuditTrailScanner.AuditRecord();
        secondEvent.auditId = 'event-2';
        secondEvent.action = 'Changed Login Policy';
        System.assertNotEquals(
            SetupAuditTrailScanner.buildDetailKey(UserInfo.getUserId(), 'setup_audit.security_critical_changes', 'Security Critical Setup Change', firstEvent),
            SetupAuditTrailScanner.buildDetailKey(UserInfo.getUserId(), 'setup_audit.security_critical_changes', 'Security Critical Setup Change', secondEvent)
        );
    }

}
