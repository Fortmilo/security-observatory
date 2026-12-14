@IsTest
private class ApiAccessRiskScannerTest {
    @IsTest
    static void scanCreatesMetricsFindingsAndSafeDetails() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            ApiAccessRiskScanner.testApiAccessRecords = new List<ApiAccessRiskScanner.ApiAccessRecord>{
                buildRecord(
                    'Profile User',
                    'profile.user@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    true,
                    null,
                    System.now().addDays(-5)
                ),
                buildRecord(
                    'Permission User',
                    'permission.user@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    false,
                    new List<String>{ 'API Access Review' },
                    System.now().addDays(-5)
                ),
                buildRecord(
                    'Both Admin',
                    'admin.api@example.test',
                    true,
                    'Standard',
                    'System Administrator',
                    true,
                    new List<String>{ 'API Admin Access' },
                    System.now().addDays(-120)
                ),
                buildRecord(
                    'Integration User',
                    'integration.user@example.test',
                    true,
                    'Standard',
                    'Integration User',
                    false,
                    new List<String>{ 'Integration API Access' },
                    null
                ),
                buildRecord(
                    'Inactive API User',
                    'inactive.api@example.test',
                    false,
                    'Standard',
                    'Standard User',
                    true,
                    new List<String>{ 'Inactive API Access' },
                    System.now().addDays(-120)
                )
            };

            Test.startTest();
            ApiAccessRiskScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id AND Section__c = 'Users'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(6, metricsByKey.size());
            System.assertEquals(
                4,
                metricsByKey.get('api_access.users_with_api_enabled_count')
                    .NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('api_access.profile_source_user_count')
                    .NumberValue__c
            );
            System.assertEquals(
                3,
                metricsByKey.get('api_access.permission_set_source_user_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('api_access.admin_user_count').NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('api_access.stale_or_never_login_user_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('api_access.integration_user_count')
                    .NumberValue__c
            );
            System.assertEquals(
                'High',
                metricsByKey.get('api_access.admin_user_count').Severity__c
            );
            System.assertEquals(
                'High',
                metricsByKey.get('api_access.stale_or_never_login_user_count')
                    .Severity__c
            );
            System.assertEquals(
                'Medium',
                metricsByKey.get('api_access.permission_set_source_user_count')
                    .Severity__c
            );
            System.assertEquals(
                'Info',
                metricsByKey.get('api_access.integration_user_count')
                    .Severity__c
            );

            Map<String, Security_Finding__c> findingsByKeyPrefix = new Map<String, Security_Finding__c>();

            for (Security_Finding__c finding : [
                SELECT
                    FindingKey__c,
                    Severity__c,
                    RiskScore__c,
                    Evidence__c,
                    Recommendation__c,
                    SourceRecordId__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                findingsByKeyPrefix.put(
                    finding.FindingKey__c.substringBefore(':'),
                    finding
                );
            }

            System.assertEquals(3, findingsByKeyPrefix.size());
            System.assertEquals(
                'High',
                findingsByKeyPrefix.get(
                        'api_access.non_integration_user_access'
                    )
                    .Severity__c
            );
            System.assertEquals(
                80,
                findingsByKeyPrefix.get(
                        'api_access.non_integration_user_access'
                    )
                    .RiskScore__c
            );
            System.assertEquals(
                'High',
                findingsByKeyPrefix.get(
                        'api_access.stale_or_never_login_user_access'
                    )
                    .Severity__c
            );
            System.assertEquals(
                'Medium',
                findingsByKeyPrefix.get(
                        'api_access.permission_set_user_access_review'
                    )
                    .Severity__c
            );

            for (Security_Finding__c finding : findingsByKeyPrefix.values()) {
                System.assertEquals(null, finding.SourceRecordId__c);
                System.assert(finding.Evidence__c.contains('No secrets'));
                System.assert(!finding.Evidence__c.contains('access_token'));
                System.assert(!finding.Evidence__c.contains('refresh_token'));
                System.assert(!finding.Evidence__c.contains('sessionId'));
                System.assert(
                    !finding.Evidence__c.contains(SecurityIpTestInputs.IPV4)
                );
            }

            List<Security_Scan_Detail__c> detailRows = [
                SELECT
                    MetricKey__c,
                    FindingKey__c,
                    DetailType__c,
                    SubjectUser__c,
                    SubjectName__c,
                    SubjectUsername__c,
                    UserActive__c,
                    ProfileName__c,
                    UserType__c,
                    SourceObjectApiName__c,
                    SourceRecordId__c,
                    SourceRecordName__c,
                    Status__c,
                    LastObservedAt__c,
                    Count__c,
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

            System.assertEquals(13, detailRows.size());
            System.assertEquals(
                4,
                countDetailsForMetric(
                    detailRows,
                    'api_access.users_with_api_enabled_count'
                )
            );
            System.assertEquals(
                2,
                countDetailsForMetric(
                    detailRows,
                    'api_access.profile_source_user_count'
                )
            );
            System.assertEquals(
                3,
                countDetailsForMetric(
                    detailRows,
                    'api_access.permission_set_source_user_count'
                )
            );
            System.assertEquals(
                1,
                countDetailsForMetric(detailRows, 'api_access.admin_user_count')
            );
            System.assertEquals(
                2,
                countDetailsForMetric(
                    detailRows,
                    'api_access.stale_or_never_login_user_count'
                )
            );
            System.assertEquals(
                1,
                countDetailsForMetric(
                    detailRows,
                    'api_access.integration_user_count'
                )
            );

            Security_Scan_Detail__c permissionSetDetail = findDetail(
                detailRows,
                'api_access.permission_set_source_user_count',
                'Permission User'
            );
            System.assertEquals(
                'API Enabled By Permission Set',
                permissionSetDetail.DetailType__c
            );
            System.assertEquals(
                'permission.user@example.test',
                permissionSetDetail.SubjectUsername__c
            );
            System.assertEquals(true, permissionSetDetail.UserActive__c);
            System.assertEquals(
                'Standard User',
                permissionSetDetail.ProfileName__c
            );
            System.assertEquals(
                'Permission Set',
                permissionSetDetail.LoginType__c
            );
            System.assertEquals(
                'Permission Set',
                permissionSetDetail.ApiType__c
            );
            System.assert(permissionSetDetail.ApiType__c.length() <= 80);
            System.assert(
                !permissionSetDetail.ApiType__c.contains('API Access Review')
            );
            System.assert(
                permissionSetDetail.Evidence__c.contains('API Access Review')
            );
            System.assertEquals('Medium', permissionSetDetail.RiskLevel__c);
            System.assert(
                permissionSetDetail.FindingKey__c.startsWith(
                    'api_access.permission_set_user_access_review:'
                )
            );

            Security_Scan_Detail__c adminDetail = findDetail(
                detailRows,
                'api_access.admin_user_count',
                'Both Admin'
            );
            System.assertEquals(
                'API Enabled Admin User',
                adminDetail.DetailType__c
            );
            System.assertEquals('High', adminDetail.RiskLevel__c);
            System.assert(
                adminDetail.Application__c.contains(
                    'Admin user with API access'
                )
            );
            System.assertEquals(
                'Profile and Permission Set',
                adminDetail.LoginType__c
            );

            Security_Scan_Detail__c integrationDetail = findDetail(
                detailRows,
                'api_access.integration_user_count',
                'Integration User'
            );
            System.assertEquals('Info', integrationDetail.RiskLevel__c);
            System.assertEquals(null, integrationDetail.FindingKey__c);
            System.assert(
                integrationDetail.Application__c.contains(
                    'Expected integration user inferred'
                )
            );

            for (Security_Scan_Detail__c detail : detailRows) {
                System.assertEquals(null, detail.SubjectUser__c);
                System.assertEquals(null, detail.SourceRecordId__c);
                System.assertEquals('User', detail.SourceObjectApiName__c);
                System.assertEquals(true, detail.SensitiveDataRedacted__c);
                System.assert(detail.Platform__c.contains('Stale threshold'));
                System.assert(detail.Recommendation__c.contains('manually'));
                System.assert(detail.ApiType__c.length() <= 80);
                System.assert(detail.LoginType__c.length() <= 80);
                System.assert(detail.Platform__c.length() <= 80);
                System.assert(detail.RiskLevel__c.length() <= 40);
                System.assert(detail.SubjectName__c.length() <= 255);
                System.assert(detail.SubjectUsername__c.length() <= 255);
                System.assert(detail.ProfileName__c.length() <= 255);
                System.assert(detail.SourceRecordName__c.length() <= 255);
                System.assert(detail.Recommendation__c.length() <= 255);
                System.assert(detail.Evidence__c.length() <= 32000);
                System.assert(
                    !detail.Evidence__c.contains('Inactive API User')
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
    static void scanUsesLiveApiAccessQueriesWhenInjectedRecordsAreAbsent() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            ApiAccessRiskScanner.testApiAccessRecords = null;

            Test.startTest();
            ApiAccessRiskScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c, Severity__c, Evidence__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'api_access.%'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(6, metricsByKey.size());
            Security_Metric__c totalMetric = metricsByKey.get(
                'api_access.users_with_api_enabled_count'
            );
            System.assertNotEquals(null, totalMetric);
            System.assert(totalMetric.NumberValue__c >= 0);
            System.assert(totalMetric.Evidence__c.contains('No secrets'));
            System.assert(!totalMetric.Evidence__c.contains('access_token'));
            System.assert(!totalMetric.Evidence__c.contains('refresh_token'));
            System.assert(!totalMetric.Evidence__c.contains('sessionId'));

            Integer totalDetailCount = [
                SELECT COUNT()
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'api_access.users_with_api_enabled_count'
                WITH USER_MODE
            ];
            System.assertEquals(
                totalMetric.NumberValue__c,
                Decimal.valueOf(totalDetailCount)
            );

            List<Security_Scan_Detail__c> details = [
                SELECT
                    SourceRecordId__c,
                    SourceObjectApiName__c,
                    SensitiveDataRedacted__c,
                    ApiType__c,
                    LoginType__c,
                    Evidence__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                LIMIT 200
            ];

            for (Security_Scan_Detail__c detail : details) {
                System.assertEquals(null, detail.SourceRecordId__c);
                System.assertEquals('User', detail.SourceObjectApiName__c);
                System.assertEquals(true, detail.SensitiveDataRedacted__c);
                System.assert(detail.ApiType__c.length() <= 80);
                System.assert(detail.LoginType__c.length() <= 80);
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
    static void scanKeepsLongPermissionSetNamesOutOfApiType() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            ApiAccessRiskScanner.testApiAccessRecords = new List<ApiAccessRiskScanner.ApiAccessRecord>{
                buildRecord(
                    'Long Permission User',
                    'long.permission@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    false,
                    new List<String>{
                        'Einstein Activity Capture Sync C2C Integration User',
                        'Publish Suggested for You Nudges: Integration User',
                        'YourAccountNotifierPermSet',
                        'Customer 360 Data Manager Very Long Permission Set Name'
                    },
                    System.now().addDays(-5)
                )
            };

            Test.startTest();
            ApiAccessRiskScanner.scan(scan.Id);
            Test.stopTest();

            Security_Scan_Detail__c detail = [
                SELECT
                    ApiType__c,
                    LoginType__c,
                    Evidence__c,
                    Recommendation__c,
                    SubjectName__c,
                    SubjectUsername__c,
                    ProfileName__c,
                    Platform__c,
                    RiskLevel__c,
                    SourceRecordName__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'api_access.permission_set_source_user_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals('Permission Set', detail.ApiType__c);
            System.assert(detail.ApiType__c.length() <= 80);
            System.assert(
                !detail.ApiType__c.contains('Einstein Activity Capture')
            );
            System.assert(
                !detail.ApiType__c.contains('YourAccountNotifierPermSet')
            );
            System.assert(detail.LoginType__c.length() <= 80);
            System.assert(detail.Platform__c.length() <= 80);
            System.assert(detail.RiskLevel__c.length() <= 40);
            System.assert(detail.SubjectName__c.length() <= 255);
            System.assert(detail.SubjectUsername__c.length() <= 255);
            System.assert(detail.ProfileName__c.length() <= 255);
            System.assert(detail.SourceRecordName__c.length() <= 255);
            System.assert(detail.Recommendation__c.length() <= 255);
            System.assert(detail.Evidence__c.length() <= 32000);
            System.assert(
                detail.Evidence__c.contains('Einstein Activity Capture')
            );
            System.assert(!detail.Evidence__c.contains('access_token'));
            System.assert(!detail.Evidence__c.contains('refresh_token'));
            System.assert(!detail.Evidence__c.contains('sessionId'));
            System.assert(
                !detail.Evidence__c.contains(SecurityIpTestInputs.IPV4)
            );
            System.assert(!detail.Evidence__c.contains('client_secret'));
        }
    }

    @IsTest
    static void scanCreatesZeroMetricsWithoutFindingsOrDetailsWhenNoExposureExists() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            ApiAccessRiskScanner.testApiAccessRecords = new List<ApiAccessRiskScanner.ApiAccessRecord>();

            Test.startTest();
            ApiAccessRiskScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'api_access.%'
                WITH USER_MODE
            ];

            System.assertEquals(6, metrics.size());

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
    static void scanRejectsNullScanId() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Boolean exceptionThrown = false;

            Test.startTest();
            try {
                ApiAccessRiskScanner.scan(null);
            } catch (ApiAccessRiskScanner.ApiAccessRiskScannerException expectedException) {
                exceptionThrown = true;
            }
            Test.stopTest();

            System.assertEquals(true, exceptionThrown);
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
        scan.CorrelationId__c = 'API-ACCESS-RISK-TEST';
        scan.Summary__c = 'API access risk scan test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static ApiAccessRiskScanner.ApiAccessRecord buildRecord(
        String name,
        String username,
        Boolean isActive,
        String userType,
        String profileName,
        Boolean profileApiEnabled,
        List<String> permissionSetNames,
        Datetime lastLoginDate
    ) {
        ApiAccessRiskScanner.ApiAccessRecord record = new ApiAccessRiskScanner.ApiAccessRecord();
        record.name = name;
        record.username = username;
        record.isActive = isActive;
        record.userType = userType;
        record.profileName = profileName;
        record.profileApiEnabled = profileApiEnabled;
        record.permissionSetNames = permissionSetNames == null
            ? new List<String>()
            : permissionSetNames;
        record.lastLoginDate = lastLoginDate;
        return record;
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
    @IsTest
    static void aggregateFindingKeyIsStableAcrossScanDates() {
        System.assertEquals(
            ApiAccessRiskScanner.buildAggregateFindingKey('api_access.broad_access', Date.newInstance(2026, 9, 28)),
            ApiAccessRiskScanner.buildAggregateFindingKey('api_access.broad_access', Date.newInstance(2026, 9, 29))
        );
    }

}
