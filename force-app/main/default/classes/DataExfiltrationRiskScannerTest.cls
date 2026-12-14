@IsTest
private class DataExfiltrationRiskScannerTest {
    @IsTest
    static void scanCreatesMetricsFindingsAndSafeDetails() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PermissionSet exportReportsPermission = new PermissionSet(
                PermissionsExportReport = true
            );
            System.assertEquals(
                true,
                exportReportsPermission.PermissionsExportReport
            );
            DataExfiltrationRiskScanner.testExposureRecords = new List<DataExfiltrationRiskScanner.ExposureRecord>{
                buildExposure(
                    'Viewer',
                    'viewer@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    System.now().addDays(-5),
                    'View All Data',
                    'Permission Set',
                    'Data Admin Access',
                    null,
                    false
                ),
                buildExposure(
                    'Inactive Exporter',
                    'inactive.export@example.test',
                    false,
                    'Standard',
                    'Standard User',
                    System.now().addDays(-120),
                    'Modify All Data',
                    'Profile',
                    null,
                    null,
                    false
                ),
                buildExposure(
                    'Report Exporter',
                    'report.export@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    System.now().addDays(-2),
                    exportReportsPermission.PermissionsExportReport == true
                        ? 'Export Reports'
                        : 'No Permission',
                    'Permission Set',
                    'Report Export Access',
                    null,
                    false
                ),
                buildExposure(
                    'Weekly Exporter',
                    'weekly.export@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    null,
                    'Weekly Data Export',
                    'Permission Set',
                    'Weekly Export Access',
                    'Data Governance Group',
                    true
                ),
                buildExposure(
                    'File Query User',
                    'files.query@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    System.now().addDays(-10),
                    'Query All Files',
                    'Permission Set',
                    'File Query Access',
                    null,
                    false
                ),
                buildExposure(
                    'System Admin',
                    'system.admin@example.test',
                    true,
                    'Standard',
                    'System Administrator',
                    System.now().addDays(-1),
                    'View All Data',
                    'Profile',
                    null,
                    null,
                    false
                )
            };

            Test.startTest();
            DataExfiltrationRiskScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'data_exfiltration.%'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(7, metricsByKey.size());
            System.assertEquals(
                2,
                metricsByKey.get(
                        'data_exfiltration.users_with_view_all_data_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get(
                        'data_exfiltration.users_with_modify_all_data_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get(
                        'data_exfiltration.users_with_export_reports_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get(
                        'data_exfiltration.users_with_weekly_data_export_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get(
                        'data_exfiltration.users_with_query_all_files_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                5,
                metricsByKey.get(
                        'data_exfiltration.high_risk_permission_users_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get(
                        'data_exfiltration.stale_or_inactive_high_risk_users_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                'High',
                metricsByKey.get(
                        'data_exfiltration.stale_or_inactive_high_risk_users_count'
                    )
                    .Severity__c
            );

            List<Security_Finding__c> findings = [
                SELECT
                    FindingKey__c,
                    Severity__c,
                    SubjectUsername__c,
                    Evidence__c,
                    Recommendation__c,
                    SourceRecordId__c,
                    Evidence_Type__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            Map<String, Security_Finding__c> findingsByPrefix = new Map<String, Security_Finding__c>();

            for (Security_Finding__c finding : findings) {
                findingsByPrefix.put(
                    finding.FindingKey__c.substringBefore(':'),
                    finding
                );
                assertSafeEvidence(finding.Evidence__c);
                System.assertEquals(null, finding.SourceRecordId__c);
                System.assert(finding.Recommendation__c.contains('Review'));
            }

            System.assertEquals(4, findings.size());
            System.assertEquals(3, findingsByPrefix.size());
            System.assertEquals(
                false,
                findingsByPrefix.containsKey(
                    'data_exfiltration.inactive_high_risk_permission_user'
                )
            );
            System.assertEquals(
                'High',
                findingsByPrefix.get(
                        'data_exfiltration.active_non_admin_broad_data_permission'
                    )
                    .Severity__c
            );
            System.assertEquals(
                'High',
                findingsByPrefix.get('data_exfiltration.query_all_files_access')
                    .Severity__c
            );
            System.assertEquals(
                'Medium',
                findingsByPrefix.get(
                        'data_exfiltration.export_permission_access'
                    )
                    .Severity__c
            );
            System.assertEquals(
                'Inferred',
                findFindingForUsername('weekly.export@example.test')
                    .Evidence_Type__c
            );

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    SubjectName__c,
                    SubjectUsername__c,
                    UserActive__c,
                    ProfileName__c,
                    UserType__c,
                    SourceObjectApiName__c,
                    SourceRecordId__c,
                    Status__c,
                    LastObservedAt__c,
                    Application__c,
                    LoginType__c,
                    ApiType__c,
                    Platform__c,
                    RiskLevel__c,
                    Evidence__c,
                    Recommendation__c,
                    SensitiveDataRedacted__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(11, details.size());
            System.assertEquals(
                2,
                countDetails(
                    details,
                    'data_exfiltration.users_with_view_all_data_count'
                )
            );
            System.assertEquals(
                0,
                countDetails(
                    details,
                    'data_exfiltration.users_with_modify_all_data_count'
                )
            );
            System.assertEquals(
                1,
                countDetails(
                    details,
                    'data_exfiltration.users_with_export_reports_count'
                )
            );
            System.assert(
                findDetail(
                        details,
                        'data_exfiltration.users_with_export_reports_count',
                        'Report Exporter'
                    )
                    .Evidence__c.contains('Permission=Export Reports')
            );
            System.assertEquals(
                1,
                countDetails(
                    details,
                    'data_exfiltration.users_with_weekly_data_export_count'
                )
            );
            System.assertEquals(
                1,
                countDetails(
                    details,
                    'data_exfiltration.users_with_query_all_files_count'
                )
            );
            System.assertEquals(
                5,
                countDetails(
                    details,
                    'data_exfiltration.high_risk_permission_users_count'
                )
            );
            System.assertEquals(
                1,
                countDetails(
                    details,
                    'data_exfiltration.stale_or_inactive_high_risk_users_count'
                )
            );
            System.assertEquals(
                null,
                findDetailOrNull(
                    details,
                    'data_exfiltration.stale_or_inactive_high_risk_users_count',
                    'Inactive Exporter'
                )
            );

            for (Security_Scan_Detail__c detail : details) {
                System.assertEquals('User', detail.SourceObjectApiName__c);
                System.assertEquals(null, detail.SourceRecordId__c);
                System.assertEquals(true, detail.SensitiveDataRedacted__c);
                System.assert(detail.ApiType__c.length() <= 80);
                System.assert(detail.LoginType__c.length() <= 80);
                System.assert(detail.Platform__c.length() <= 80);
                System.assert(detail.RiskLevel__c.length() <= 40);
                System.assert(detail.SubjectName__c.length() <= 255);
                System.assert(detail.SubjectUsername__c.length() <= 255);
                System.assert(detail.ProfileName__c.length() <= 255);
                System.assert(detail.Recommendation__c.length() <= 255);
                System.assert(detail.Evidence__c.length() <= 32000);
                assertSafeEvidence(detail.Evidence__c);
                System.assert(detail.Recommendation__c.contains('Review'));
            }
        }
    }

    @IsTest
    static void scanCreatesZeroMetricsWhenNoExposureExists() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            DataExfiltrationRiskScanner.ExposureCollectionResult collectionResult = new DataExfiltrationRiskScanner.ExposureCollectionResult();
            collectionResult.records = null;
            collectionResult.profileSourceCoverageLimited = null;
            collectionResult.permissionSetSourceCoverageLimited = null;
            DataExfiltrationRiskScanner.testExposureRecords = null;
            DataExfiltrationRiskScanner.testCollectionResult = collectionResult;

            Test.startTest();
            DataExfiltrationRiskScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'data_exfiltration.%'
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
    static void scanSuppressesZeroMetricsWhenProfileCoverageIsLimited() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            DataExfiltrationRiskScanner.ExposureCollectionResult collectionResult = new DataExfiltrationRiskScanner.ExposureCollectionResult();
            collectionResult.profileSourceCoverageLimited = true;
            collectionResult.profileSourceCoverageReason = 'Profiles could not be queried safely, so profile-based data exfiltration exposure coverage remained limited for this scan.';
            DataExfiltrationRiskScanner.testExposureRecords = null;
            DataExfiltrationRiskScanner.testCollectionResult = collectionResult;

            Test.startTest();
            DataExfiltrationRiskScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c LIKE 'data_exfiltration.%'
                    WITH USER_MODE
                ]
            );

            List<Security_Finding__c> findings = [
                SELECT
                    FindingKey__c,
                    Severity__c,
                    Evidence__c,
                    Evidence_Type__c,
                    SourceObjectApiName__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(1, findings.size());
            System.assert(
                findings[0]
                    .FindingKey__c.startsWith(
                        'data_exfiltration.profile_source_coverage_limited:'
                    )
            );
            System.assertEquals('Medium', findings[0].Severity__c);
            System.assertEquals('Inferred', findings[0].Evidence_Type__c);
            System.assertEquals('Profile', findings[0].SourceObjectApiName__c);
            assertSafeEvidence(findings[0].Evidence__c);

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    Status__c,
                    Evidence__c,
                    SensitiveDataRedacted__c,
                    SourceObjectApiName__c,
                    SubjectName__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(1, details.size());
            System.assertEquals(
                'data_exfiltration.profile_source_coverage_gap',
                details[0].MetricKey__c
            );
            System.assertEquals(
                'Profile Source Coverage Gap',
                details[0].DetailType__c
            );
            System.assertEquals('Partial coverage', details[0].Status__c);
            System.assertEquals('Profile', details[0].SourceObjectApiName__c);
            System.assertEquals(
                'Profile exposure source posture',
                details[0].SubjectName__c
            );
            System.assertEquals(true, details[0].SensitiveDataRedacted__c);
            assertSafeEvidence(details[0].Evidence__c);
        }
    }

    @IsTest
    static void scanPreservesObservedEvidenceWhenPermissionSetCoverageIsLimited() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            DataExfiltrationRiskScanner.ExposureCollectionResult collectionResult = new DataExfiltrationRiskScanner.ExposureCollectionResult();
            collectionResult.records = new List<DataExfiltrationRiskScanner.ExposureRecord>{
                buildExposure(
                    'Viewer',
                    'viewer@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    System.now().addDays(-5),
                    'View All Data',
                    'Profile',
                    null,
                    null,
                    false
                )
            };
            collectionResult.permissionSetSourceCoverageLimited = true;
            collectionResult.permissionSetSourceCoverageReason = 'Permission Sets could not be queried safely, so Permission Set-based data exfiltration exposure coverage remained limited for this scan.';
            DataExfiltrationRiskScanner.testExposureRecords = null;
            DataExfiltrationRiskScanner.testCollectionResult = collectionResult;

            Test.startTest();
            DataExfiltrationRiskScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT MetricKey__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'data_exfiltration.%'
                WITH USER_MODE
            ];
            System.assertEquals(2, metrics.size());
            System.assertEquals(
                1,
                findMetric(
                        metrics,
                        'data_exfiltration.users_with_view_all_data_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                findMetric(
                        metrics,
                        'data_exfiltration.high_risk_permission_users_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                null,
                findMetricOrNull(
                    metrics,
                    'data_exfiltration.users_with_modify_all_data_count'
                )
            );

            List<Security_Finding__c> findings = [
                SELECT
                    FindingKey__c,
                    Severity__c,
                    Evidence__c,
                    Evidence_Type__c,
                    SubjectUsername__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            Map<String, Security_Finding__c> findingsByPrefix = new Map<String, Security_Finding__c>();

            for (Security_Finding__c finding : findings) {
                findingsByPrefix.put(
                    finding.FindingKey__c.substringBefore(':'),
                    finding
                );
                assertSafeEvidence(finding.Evidence__c);
            }

            System.assertEquals(2, findings.size());
            System.assertEquals(
                'Observed',
                findingsByPrefix.get(
                        'data_exfiltration.active_non_admin_broad_data_permission'
                    )
                    .Evidence_Type__c
            );
            System.assertEquals(
                'Inferred',
                findingsByPrefix.get(
                        'data_exfiltration.permission_set_source_coverage_limited'
                    )
                    .Evidence_Type__c
            );
            System.assertEquals(
                'Medium',
                findingsByPrefix.get(
                        'data_exfiltration.permission_set_source_coverage_limited'
                    )
                    .Severity__c
            );

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    Status__c,
                    Evidence__c,
                    SubjectName__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(3, details.size());
            System.assertEquals(
                'Permission Set Source Coverage Gap',
                findDetail(
                        details,
                        'data_exfiltration.permission_set_source_coverage_gap',
                        'Permission Set exposure source posture'
                    )
                    .DetailType__c
            );
            System.assertEquals(
                'Partial coverage',
                findDetail(
                        details,
                        'data_exfiltration.permission_set_source_coverage_gap',
                        'Permission Set exposure source posture'
                    )
                    .Status__c
            );
        }
    }

    @IsTest
    static void scanMarksCoverageUnavailableWhenBothSourcesAreLimited() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            DataExfiltrationRiskScanner.ExposureCollectionResult collectionResult = new DataExfiltrationRiskScanner.ExposureCollectionResult();
            collectionResult.profileSourceCoverageLimited = true;
            collectionResult.profileSourceCoverageReason = null;
            collectionResult.permissionSetSourceCoverageLimited = true;
            collectionResult.permissionSetSourceCoverageReason = '   ';
            DataExfiltrationRiskScanner.testExposureRecords = null;
            DataExfiltrationRiskScanner.testCollectionResult = collectionResult;

            Test.startTest();
            DataExfiltrationRiskScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c LIKE 'data_exfiltration.%'
                    WITH USER_MODE
                ]
            );

            List<Security_Finding__c> findings = [
                SELECT FindingKey__c, Severity__c, Evidence__c, Evidence_Type__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(2, findings.size());

            for (Security_Finding__c finding : findings) {
                System.assertEquals('High', finding.Severity__c);
                System.assertEquals('Inferred', finding.Evidence_Type__c);
                System.assert(
                    finding.Evidence__c.contains(
                        'Reason=Data exfiltration source coverage was limited.'
                    )
                );
                assertSafeEvidence(finding.Evidence__c);
            }

            List<Security_Scan_Detail__c> details = [
                SELECT MetricKey__c, Status__c, Evidence__c, SubjectName__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(2, details.size());
            System.assertEquals(
                'Unavailable',
                findDetail(
                        details,
                        'data_exfiltration.profile_source_coverage_gap',
                        'Profile exposure source posture'
                    )
                    .Status__c
            );
            System.assertEquals(
                'Unavailable',
                findDetail(
                        details,
                        'data_exfiltration.permission_set_source_coverage_gap',
                        'Permission Set exposure source posture'
                    )
                    .Status__c
            );
        }
    }

    @IsTest
    static void missingPermissionCoverageAggregatesSafely() {
        Map<String, String> partialPermissionFields = new Map<String, String>{
            'View All Data' => 'PermissionsViewAllData'
        };
        Map<String, String> fullPermissionFields = new Map<String, String>{
            'View All Data' => 'PermissionsViewAllData',
            'Modify All Data' => 'PermissionsModifyAllData',
            'Export Reports' => 'PermissionsExportReport',
            'Weekly Data Export' => 'PermissionsWeeklyDataExport',
            'Query All Files' => 'PermissionsQueryAllFiles'
        };

        DataExfiltrationRiskScanner.recordMissingProfilePermissionCoverage(
            null,
            null
        );
        DataExfiltrationRiskScanner.recordMissingPermissionSetPermissionCoverage(
            null,
            partialPermissionFields
        );

        DataExfiltrationRiskScanner.ExposureCollectionResult profileResult = new DataExfiltrationRiskScanner.ExposureCollectionResult();
        DataExfiltrationRiskScanner.recordMissingProfilePermissionCoverage(
            profileResult,
            null
        );
        String allMissingReason = profileResult.profileSourceCoverageReason;
        System.assertEquals(true, profileResult.profileSourceCoverageLimited);
        System.assert(allMissingReason.contains('Missing=View All Data'));
        System.assert(allMissingReason.contains('Modify All Data'));
        System.assert(allMissingReason.contains('Export Reports'));
        System.assert(allMissingReason.contains('Weekly Data Export'));
        System.assert(allMissingReason.contains('Query All Files'));

        DataExfiltrationRiskScanner.recordMissingProfilePermissionCoverage(
            profileResult,
            partialPermissionFields
        );
        String appendedProfileReason = profileResult.profileSourceCoverageReason;
        System.assertNotEquals(allMissingReason, appendedProfileReason);
        System.assert(
            appendedProfileReason.contains('Missing=Modify All Data')
        );
        DataExfiltrationRiskScanner.recordMissingProfilePermissionCoverage(
            profileResult,
            partialPermissionFields
        );
        System.assertEquals(
            appendedProfileReason,
            profileResult.profileSourceCoverageReason
        );

        DataExfiltrationRiskScanner.ExposureCollectionResult permissionSetResult = new DataExfiltrationRiskScanner.ExposureCollectionResult();
        DataExfiltrationRiskScanner.recordMissingPermissionSetPermissionCoverage(
            permissionSetResult,
            partialPermissionFields
        );
        String permissionSetReason = permissionSetResult.permissionSetSourceCoverageReason;
        System.assertEquals(
            true,
            permissionSetResult.permissionSetSourceCoverageLimited
        );
        System.assert(permissionSetReason.contains('Missing=Modify All Data'));
        System.assert(permissionSetReason.contains('Export Reports'));
        System.assert(permissionSetReason.contains('Weekly Data Export'));
        System.assert(permissionSetReason.contains('Query All Files'));
        System.assert(!permissionSetReason.contains('Missing=View All Data'));
        DataExfiltrationRiskScanner.recordMissingPermissionSetPermissionCoverage(
            permissionSetResult,
            partialPermissionFields
        );
        System.assertEquals(
            permissionSetReason,
            permissionSetResult.permissionSetSourceCoverageReason
        );

        DataExfiltrationRiskScanner.ExposureCollectionResult fullMapResult = new DataExfiltrationRiskScanner.ExposureCollectionResult();
        DataExfiltrationRiskScanner.recordMissingProfilePermissionCoverage(
            fullMapResult,
            fullPermissionFields
        );
        DataExfiltrationRiskScanner.recordMissingPermissionSetPermissionCoverage(
            fullMapResult,
            fullPermissionFields
        );
        System.assertEquals(false, fullMapResult.profileSourceCoverageLimited);
        System.assertEquals(
            false,
            fullMapResult.permissionSetSourceCoverageLimited
        );
        System.assertEquals(null, fullMapResult.profileSourceCoverageReason);
        System.assertEquals(
            null,
            fullMapResult.permissionSetSourceCoverageReason
        );
    }

    @IsTest
    static void branchDescriptionsCoverRiskAndFallbacks() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            List<DataExfiltrationRiskScanner.ExposureRecord> records = new List<DataExfiltrationRiskScanner.ExposureRecord>{
                buildExposure(
                    null,
                    null,
                    true,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    false
                ),
                buildExposure(
                    'Viewer',
                    'viewer@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    System.now().addDays(-5),
                    'View All Data',
                    'Permission Set',
                    'Data Admin Access',
                    null,
                    false
                ),
                buildExposure(
                    'Modifier',
                    'modifier@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    System.now().addDays(-5),
                    'Modify All Data',
                    'Profile',
                    null,
                    null,
                    false
                ),
                buildExposure(
                    'Inactive Exporter',
                    'inactive.export@example.test',
                    false,
                    'Standard',
                    'Standard User',
                    System.now().addDays(-120),
                    'Export Reports',
                    'Permission Set',
                    'Report Export Access',
                    null,
                    false
                ),
                buildExposure(
                    'Weekly Exporter',
                    'weekly.export@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    null,
                    'Weekly Data Export',
                    'Permission Set',
                    'Weekly Export Access',
                    'Data Governance Group',
                    true
                ),
                buildExposure(
                    'File Query User',
                    'files.query@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    System.now().addDays(-10),
                    'Query All Files',
                    'Permission Set',
                    'File Query Access',
                    null,
                    false
                ),
                buildExposure(
                    'System Admin',
                    'system.admin@example.test',
                    true,
                    'Standard',
                    'System Administrator',
                    System.now().addDays(-1),
                    'View All Data',
                    'Profile',
                    null,
                    null,
                    false
                )
            };

            for (DataExfiltrationRiskScanner.ExposureRecord record : records) {
                String description = DataExfiltrationRiskScanner.describeExposureRecordForTest(
                    record
                );
                assertSafeEvidence(description);
                System.assert(description.contains('Review'));
            }

            System.assert(
                DataExfiltrationRiskScanner.describeExposureRecordForTest(
                        records[0]
                    )
                    .contains('Unknown user')
            );
            System.assert(
                DataExfiltrationRiskScanner.describeExposureRecordForTest(
                        records[1]
                    )
                    .contains('active_non_admin_broad_data_permission')
            );
            System.assert(
                DataExfiltrationRiskScanner.describeExposureRecordForTest(
                        records[2]
                    )
                    .contains('Modify All Data')
            );
            System.assert(
                !DataExfiltrationRiskScanner.describeExposureRecordForTest(
                        records[3]
                    )
                    .contains('inactive_high_risk_permission_user')
            );
            System.assert(
                DataExfiltrationRiskScanner.describeExposureRecordForTest(
                        records[3]
                    )
                    .contains('export_permission_access')
            );
            System.assert(
                DataExfiltrationRiskScanner.describeExposureRecordForTest(
                        records[4]
                    )
                    .contains('Data Governance Group')
            );
            System.assert(
                DataExfiltrationRiskScanner.describeExposureRecordForTest(
                        records[5]
                    )
                    .contains('query_all_files_access')
            );
            String adminDescription = DataExfiltrationRiskScanner.describeExposureRecordForTest(
                records[6]
            );
            System.assert(adminDescription.contains('System Administrator'));
            System.assert(adminDescription.contains('View All Data'));
            System.assert(
                !adminDescription.contains(
                    'active_non_admin_broad_data_permission'
                )
            );
        }
    }

    @IsTest
    static void duplicateDetailKeysAreMergedBeforeInsert() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            DataExfiltrationRiskScanner.testExposureRecords = new List<DataExfiltrationRiskScanner.ExposureRecord>{
                buildExposure(
                    'Duplicate Viewer',
                    'duplicate.viewer@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    System.now().addDays(-3),
                    'View All Data',
                    'Permission Set',
                    'Data Admin Access',
                    null,
                    false
                ),
                buildExposure(
                    'Duplicate Viewer',
                    'duplicate.viewer@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    System.now().addDays(-3),
                    'Modify All Data',
                    'Permission Set',
                    'Data Admin Access',
                    'Data Governance Group',
                    false
                )
            };

            Test.startTest();
            DataExfiltrationRiskScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Scan_Detail__c> details = [
                SELECT
                    DetailKey__c,
                    MetricKey__c,
                    LoginType__c,
                    ApiType__c,
                    Platform__c,
                    Evidence__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            Set<String> detailKeys = new Set<String>();

            for (Security_Scan_Detail__c detail : details) {
                System.assert(!String.isBlank(detail.DetailKey__c));
                System.assert(!detailKeys.contains(detail.DetailKey__c));
                detailKeys.add(detail.DetailKey__c);
                System.assertEquals('Permission Set', detail.LoginType__c);
                System.assert(!detail.ApiType__c.contains('Data Admin Access'));
                System.assert(detail.ApiType__c.length() <= 80);
                System.assert(detail.Evidence__c.contains('Data Admin Access'));
                assertSafeEvidence(detail.Evidence__c);
            }

            System.assertEquals(3, details.size());
            System.assertEquals(
                1,
                countDetails(
                    details,
                    'data_exfiltration.users_with_view_all_data_count'
                )
            );
            System.assertEquals(
                1,
                countDetails(
                    details,
                    'data_exfiltration.users_with_modify_all_data_count'
                )
            );
            System.assertEquals(
                1,
                countDetails(
                    details,
                    'data_exfiltration.high_risk_permission_users_count'
                )
            );

            for (Security_Scan_Detail__c detail : details) {
                if (
                    detail.MetricKey__c ==
                    'data_exfiltration.high_risk_permission_users_count'
                ) {
                    System.assertEquals(
                        'View All Data + Modify All Data',
                        detail.ApiType__c
                    );
                    System.assertEquals(
                        'Permission set group not inferred + Data Governance Group',
                        detail.Platform__c
                    );
                    System.assert(
                        detail.Evidence__c.contains(
                            'Multiple matching safe permission grants were merged'
                        )
                    );
                }
            }
        }
    }

    @IsTest
    static void unsupportedPermissionUsesSafeGenericDetail() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            String longPermission = 'Unsupported\nPermission\t';
            String longSource = 'Custom\r\nPermission Source\t';
            String longGroup = 'Custom\nPermission Set Group\t';

            while (longPermission.length() < 120) {
                longPermission += 'ExtendedLabel';
                longSource += 'ExtendedLabel';
                longGroup += 'ExtendedLabel';
            }

            DataExfiltrationRiskScanner.testExposureRecords = new List<DataExfiltrationRiskScanner.ExposureRecord>{
                buildExposure(
                    'Unsupported Permission User',
                    'unsupported.permission@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    System.now(),
                    longPermission,
                    longSource,
                    'Custom Permission Set',
                    longGroup,
                    false
                )
            };

            Test.startTest();
            DataExfiltrationRiskScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    ApiType__c,
                    LoginType__c,
                    Platform__c,
                    Evidence__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(1, details.size());
            System.assertEquals(
                'data_exfiltration.high_risk_permission_users_count',
                details[0].MetricKey__c
            );

            for (
                String safeLabel : new List<String>{
                    details[0].ApiType__c,
                    details[0].LoginType__c,
                    details[0].Platform__c
                }
            ) {
                System.assertEquals(80, safeLabel.length());
                System.assert(safeLabel.endsWith('... [trimmed]'));
                System.assert(!safeLabel.contains('\n'));
                System.assert(!safeLabel.contains('\r'));
                System.assert(!safeLabel.contains('\t'));
            }

            System.assert(!details[0].Evidence__c.contains('\n'));
            System.assert(!details[0].Evidence__c.contains('\r'));
            System.assert(!details[0].Evidence__c.contains('\t'));
            assertSafeEvidence(details[0].Evidence__c);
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
    static void runtimePathGracefullyCreatesMetrics() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            System.assert(
                Schema.SObjectType.Profile.fields.getMap().containsKey(
                    'PermissionsExportReport'
                )
            );
            System.assert(
                Schema.SObjectType.PermissionSet.fields.getMap().containsKey(
                    'PermissionsExportReport'
                )
            );
            DataExfiltrationRiskScanner.testExposureRecords = null;
            DataExfiltrationRiskScanner.testCollectionResult = null;

            Test.startTest();
            DataExfiltrationRiskScanner.scan(scan.Id);
            Test.stopTest();

            Integer metricCount = [
                SELECT COUNT()
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'data_exfiltration.%'
                WITH USER_MODE
            ];
            Integer coverageFindingCount = [
                SELECT COUNT()
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND (FindingKey__c LIKE 'data_exfiltration.profile_source_coverage_limited:%'
                    OR FindingKey__c LIKE 'data_exfiltration.permission_set_source_coverage_limited:%')
                WITH USER_MODE
            ];

            System.assert(metricCount > 0 || coverageFindingCount > 0);

            for (Security_Finding__c finding : [
                SELECT Evidence__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                String evidence = finding.Evidence__c == null
                    ? ''
                    : finding.Evidence__c;
                System.assert(
                    !evidence.contains('Profiles could not be queried safely'),
                    'The real Profile query path must not enter its generic query-exception coverage path.'
                );
                System.assert(
                    !evidence.contains(
                        'Permission Sets could not be queried safely'
                    ),
                    'The real PermissionSet query path must not enter its generic query-exception coverage path.'
                );
                System.assert(
                    !evidence.contains('Missing=Export Reports'),
                    'The real scanner path must resolve Export Reports to the described Salesforce permission field.'
                );
            }

            for (Security_Scan_Detail__c detail : [
                SELECT Evidence__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                String evidence = detail.Evidence__c == null
                    ? ''
                    : detail.Evidence__c;
                System.assert(
                    !evidence.contains('Profiles could not be queried safely'),
                    'The real Profile query path must not enter its generic query-exception coverage path.'
                );
                System.assert(
                    !evidence.contains(
                        'Permission Sets could not be queried safely'
                    ),
                    'The real PermissionSet query path must not enter its generic query-exception coverage path.'
                );
                System.assert(
                    !evidence.contains('Missing=Export Reports'),
                    'The real scanner path must not retain Export Reports as a missing field.'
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
            Boolean thrown = false;

            Test.startTest();
            try {
                DataExfiltrationRiskScanner.scan(null);
            } catch (DataExfiltrationRiskScanner.DataExfiltrationRiskScannerException ex) {
                thrown = true;
            }
            Test.stopTest();

            System.assertEquals(true, thrown);
        }
    }

    private static Security_Finding__c findFindingForUsername(String username) {
        return [
            SELECT Evidence_Type__c
            FROM Security_Finding__c
            WHERE SubjectUsername__c = :username
            WITH USER_MODE
            LIMIT 1
        ];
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
        scan.CorrelationId__c = 'DATA-EXFILTRATION-TEST';
        scan.Summary__c = 'Data exfiltration scanner test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static DataExfiltrationRiskScanner.ExposureRecord buildExposure(
        String name,
        String username,
        Boolean isActive,
        String userType,
        String profileName,
        Datetime lastLoginDate,
        String permissionName,
        String permissionSource,
        String permissionSetName,
        String permissionSetGroupName,
        Boolean inferred
    ) {
        DataExfiltrationRiskScanner.ExposureRecord record = new DataExfiltrationRiskScanner.ExposureRecord();
        record.name = name;
        record.username = username;
        record.isActive = isActive;
        record.userType = userType;
        record.profileName = profileName;
        record.lastLoginDate = lastLoginDate;
        record.permissionName = permissionName;
        record.permissionSource = permissionSource;
        record.permissionSetName = permissionSetName;
        record.permissionSetGroupName = permissionSetGroupName;
        record.inferred = inferred;
        return record;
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

    private static Security_Metric__c findMetric(
        List<Security_Metric__c> metrics,
        String metricKey
    ) {
        for (Security_Metric__c metric : metrics) {
            if (metric.MetricKey__c == metricKey) {
                return metric;
            }
        }

        System.assert(false, 'Expected metric was not found for ' + metricKey);
        return null;
    }

    private static Security_Metric__c findMetricOrNull(
        List<Security_Metric__c> metrics,
        String metricKey
    ) {
        for (Security_Metric__c metric : metrics) {
            if (metric.MetricKey__c == metricKey) {
                return metric;
            }
        }

        return null;
    }

    private static Security_Scan_Detail__c findDetail(
        List<Security_Scan_Detail__c> details,
        String metricKey,
        String subjectName
    ) {
        for (Security_Scan_Detail__c detail : details) {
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

    private static Security_Scan_Detail__c findDetailOrNull(
        List<Security_Scan_Detail__c> details,
        String metricKey,
        String subjectName
    ) {
        for (Security_Scan_Detail__c detail : details) {
            if (
                detail.MetricKey__c == metricKey &&
                detail.SubjectName__c == subjectName
            ) {
                return detail;
            }
        }

        return null;
    }

    private static void assertSafeEvidence(String evidence) {
        System.assert(!evidence.contains('access_token'));
        System.assert(!evidence.contains('refresh_token'));
        System.assert(!evidence.contains('sessionId'));
        System.assert(!evidence.contains(SecurityIpTestInputs.IPV4));
        System.assert(!evidence.contains('customerRecordValue'));
        System.assert(!evidence.contains('file-content'));
    }
}
