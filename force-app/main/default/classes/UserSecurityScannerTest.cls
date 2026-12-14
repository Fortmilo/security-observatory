@IsTest
private class UserSecurityScannerTest {
    @IsTest
    static void nullScanIdThrowsException() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Boolean thrown = false;

            try {
                UserSecurityScanner.scan(null);
            } catch (UserSecurityScanner.UserSecurityScannerException ex) {
                thrown = true;
                System.assert(
                    ex.getMessage().contains('Security Scan Id is required')
                );
            }

            System.assertEquals(true, thrown);
        }
    }

    @IsTest
    static void scanCreatesUserMetricsAndFindings() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-USER-SCAN');

            UserSecurityScanner.testUserRecords = new List<UserSecurityScanner.UserRecord>{
                buildUser(
                    UserInfo.getUserId(),
                    'Admin User',
                    UserInfo.getUserName(),
                    true,
                    false,
                    'System Administrator',
                    'Standard',
                    'Admin Role',
                    System.now().addDays(-120)
                ),
                buildUser(
                    null,
                    'Frozen User',
                    'frozen@example.test',
                    true,
                    true,
                    'Sales',
                    'Standard',
                    'Sales Role',
                    System.now().addDays(-1)
                ),
                buildUser(
                    null,
                    'Inactive User',
                    'inactive@example.test',
                    false,
                    false,
                    'Sales',
                    'Standard',
                    'Sales Role',
                    null,
                    System.now().addDays(-500)
                )
            };

            Test.startTest();
            UserSecurityScanner.scan(scan.Id);
            Test.stopTest();
            System.assertEquals(
                'source_visibility_limited',
                UserSecurityScanner.getSourceEvidenceReasonForCurrentScan()
            );

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

            for (Security_Metric__c metric : [
                SELECT MetricKey__c, MetricLabel__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(
                3,
                metricsByKey.get('users.total_count').NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('users.active_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('users.inactive_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('users.frozen_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('users.system_admin_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('users.no_recent_login_90_days_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('users.admin_no_recent_login_90_days_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('users.active_frozen_count').NumberValue__c
            );
            System.assertEquals(
                'Inactive Users - Hygiene Context',
                metricsByKey.get('users.inactive_count').MetricLabel__c
            );
            System.assertEquals(
                'Frozen Users - Hygiene Context',
                metricsByKey.get('users.frozen_count').MetricLabel__c
            );
            System.assertEquals(
                'Info',
                metricsByKey.get('users.frozen_count').Severity__c
            );

            List<Security_Finding__c> findings = [
                SELECT
                    Category__c,
                    Severity__c,
                    Status__c,
                    DeltaStatus__c,
                    SensitiveDataRedacted__c,
                    SecurityRelevant__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(1, findings.size());
            System.assertEquals('User', findings[0].Category__c);
            System.assertEquals('High', findings[0].Severity__c);
            System.assertEquals('New', findings[0].Status__c);
            System.assertEquals('New', findings[0].DeltaStatus__c);
            System.assertEquals(true, findings[0].SensitiveDataRedacted__c);
            System.assertEquals(true, findings[0].SecurityRelevant__c);

            List<Security_Scan_Detail__c> detailRows = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    SubjectName__c,
                    SubjectUsername__c,
                    UserActive__c,
                    ProfileName__c,
                    UserType__c,
                    SourceRecordId__c,
                    LastObservedAt__c,
                    Count__c,
                    Application__c,
                    Platform__c,
                    RiskLevel__c,
                    Evidence__c,
                    Recommendation__c,
                    SensitiveDataRedacted__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(
                7,
                detailRows.size(),
                'User scanner should write safe drill-down rows for active user risk metrics and active-user inventory.'
            );

            Map<String, Integer> detailCountByMetricKey = new Map<String, Integer>();
            Map<String, Security_Scan_Detail__c> detailByMetricKey = new Map<String, Security_Scan_Detail__c>();
            Set<String> activeDetailUsernames = new Set<String>();

            for (Security_Scan_Detail__c detail : detailRows) {
                Integer currentCount = detailCountByMetricKey.containsKey(
                        detail.MetricKey__c
                    )
                    ? detailCountByMetricKey.get(detail.MetricKey__c)
                    : 0;
                detailCountByMetricKey.put(
                    detail.MetricKey__c,
                    currentCount + 1
                );
                detailByMetricKey.put(detail.MetricKey__c, detail);

                System.assertEquals(true, detail.SensitiveDataRedacted__c);
                System.assertEquals(
                    null,
                    detail.SourceRecordId__c,
                    'User detail rows should stay in-dashboard and not store record navigation ids.'
                );
                System.assert(
                    detail.Evidence__c.contains(
                        'No secrets, tokens, session identifiers or raw IP addresses are stored'
                    )
                );
                System.assert(detail.Recommendation__c.contains('manually'));
                System.assert(!detail.Evidence__c.contains('access_token'));
                System.assert(!detail.Evidence__c.contains('refresh_token'));
                System.assert(!detail.Evidence__c.contains('sessionId'));
                System.assert(
                    !detail.Evidence__c.contains(SecurityIpTestInputs.IPV4)
                );

                if (detail.MetricKey__c == 'users.active_count') {
                    activeDetailUsernames.add(detail.SubjectUsername__c);
                    System.assertEquals('Active User', detail.DetailType__c);
                    System.assertEquals(true, detail.UserActive__c);
                    System.assertEquals('Info', detail.RiskLevel__c);
                }
            }

            System.assertEquals(
                2,
                detailCountByMetricKey.get('users.active_count')
            );
            System.assertEquals(
                true,
                activeDetailUsernames.contains(UserInfo.getUserName())
            );
            System.assertEquals(
                true,
                activeDetailUsernames.contains('frozen@example.test')
            );
            System.assertEquals(
                false,
                activeDetailUsernames.contains('inactive@example.test')
            );
            System.assertEquals(
                1,
                detailCountByMetricKey.get('users.frozen_count')
            );
            System.assertEquals(
                1,
                detailCountByMetricKey.get('users.active_frozen_count')
            );
            System.assertEquals(
                1,
                detailCountByMetricKey.get('users.system_admin_count')
            );
            System.assertEquals(
                false,
                detailCountByMetricKey.containsKey('users.inactive_count')
            );
            System.assertEquals(
                1,
                detailCountByMetricKey.get(
                    'users.no_recent_login_90_days_count'
                )
            );
            System.assertEquals(
                1,
                detailCountByMetricKey.get(
                    'users.admin_no_recent_login_90_days_count'
                )
            );

            Security_Scan_Detail__c adminDetail = detailByMetricKey.get(
                'users.system_admin_count'
            );
            System.assertEquals(
                'System Administrator User',
                adminDetail.DetailType__c
            );
            System.assertEquals(
                'System Administrator',
                adminDetail.ProfileName__c
            );
            System.assert(
                adminDetail.Application__c.contains(
                    'System Administrator profile'
                )
            );

            Security_Scan_Detail__c staleDetail = detailByMetricKey.get(
                'users.no_recent_login_90_days_count'
            );
            System.assertEquals('Stale Login User', staleDetail.DetailType__c);
            System.assertEquals(Decimal.valueOf('90'), staleDetail.Count__c);

            Security_Scan_Detail__c frozenDetail = detailByMetricKey.get(
                'users.frozen_count'
            );
            System.assertEquals('Frozen User', frozenDetail.DetailType__c);
            System.assert(
                frozenDetail.Application__c.contains('Frozen status=true')
            );
        }
    }

    @IsTest
    static void nPlusOneUsersAreTrimmedAndExactlyNIsNotTruncated() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('usercap');
        System.runAs(admin) {
            UserSecurityScanner.testSourceRecordLimitOverride = 2;
            UserSecurityScanner.testUserRecords = new List<UserSecurityScanner.UserRecord>{
                buildUser(null, 'One', 'one@example.test', true, false, 'Sales', 'Standard', 'Sales', System.now()),
                buildUser(null, 'Two', 'two@example.test', true, false, 'Sales', 'Standard', 'Sales', System.now()),
                buildUser(null, 'Three', 'three@example.test', false, false, 'Sales', 'Standard', 'Sales', null)
            };
            Security_Scan__c overflowScan = createScan('USER-NPLUS1');
            UserSecurityScanner.scan(overflowScan.Id);
            System.assertEquals(
                'capacity_truncated',
                UserSecurityScanner.getSourceEvidenceReasonForCurrentScan()
            );
            System.assertEquals(2, metricValue(overflowScan.Id, 'users.total_count'));

            Security_Scan__c exactScan = createScan('USER-EXACT-N');
            UserSecurityScanner.testUserRecords.remove(2);
            UserSecurityScanner.scan(exactScan.Id);
            System.assertEquals(
                'source_visibility_limited',
                UserSecurityScanner.getSourceEvidenceReasonForCurrentScan()
            );
            System.assertEquals(2, metricValue(exactScan.Id, 'users.total_count'));
            System.assertEquals(0, metricValue(exactScan.Id, 'users.inactive_count'));
            System.assert(
                metricEvidence(exactScan.Id, 'users.inactive_count')
                    .contains('A zero count is not proof of zero organisation-wide exposure.')
            );
            UserSecurityScanner.testSourceRecordLimitOverride = null;
            UserSecurityScanner.testUserRecords = null;
        }
    }

    @IsTest
    static void completeUserSecurityDetailPopulationUsesOneSharedCap() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-USER-ACTIVE-DETAIL-CAP');
            List<UserSecurityScanner.UserRecord> originalTestUserRecords = UserSecurityScanner.testUserRecords;
            Integer originalDetailRowLimit = UserSecurityScanner.testMaxDetailRowsOverride;
            UserSecurityScanner.testUserRecords = new List<UserSecurityScanner.UserRecord>();
            UserSecurityScanner.testMaxDetailRowsOverride = 3;

            Integer activeUserCount = 5;

            for (Integer i = 0; i < activeUserCount; i++) {
                UserSecurityScanner.testUserRecords.add(
                    buildUser(
                        null,
                        'Active Export User ' + i,
                        'active-export-' + i + '@example.test',
                        true,
                        true,
                        'System Administrator',
                        'Standard',
                        'Admin Role',
                        System.now().addDays(-1)
                    )
                );
            }

            UserSecurityScanner.testUserRecords.add(
                buildUser(
                    null,
                    'Inactive Export User',
                    'inactive-export@example.test',
                    false,
                    false,
                    'Sales',
                    'Standard',
                    'Sales Role',
                    null,
                    System.now().addDays(-500)
                )
            );

            try {
                Test.startTest();
                UserSecurityScanner.scan(scan.Id);
                Test.stopTest();
            } finally {
                UserSecurityScanner.testUserRecords = originalTestUserRecords;
                UserSecurityScanner.testMaxDetailRowsOverride = originalDetailRowLimit;
            }

            Security_Metric__c activeMetric = [
                SELECT NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'users.active_count'
                WITH USER_MODE
                LIMIT 1
            ];

            Integer activeDetailRowCount = [
                SELECT COUNT()
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'users.active_count'
            ];

            Integer inactiveActiveDetailRowCount = [
                SELECT COUNT()
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'users.active_count'
                    AND UserActive__c = FALSE
            ];
            Integer completeFamilyDetailRowCount = [
                SELECT COUNT()
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND ScannerFamilyKey__c = 'user_security'
            ];
            Integer riskDetailRowCount = [
                SELECT COUNT()
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c != 'users.active_count'
            ];

            System.assertEquals(
                Decimal.valueOf(String.valueOf(activeUserCount)),
                activeMetric.NumberValue__c
            );
            System.assertEquals(3, activeDetailRowCount);
            System.assertEquals(
                3,
                completeFamilyDetailRowCount,
                'Active-user and risk detail collections must share one retained user_security cap.'
            );
            System.assertEquals(
                0,
                riskDetailRowCount,
                'Risk collections must not add a second independent capped population after active-user rows consume the shared cap.'
            );
            System.assertEquals(0, inactiveActiveDetailRowCount);
        }
    }

    @IsTest
    static void scanWithNoUsersCreatesZeroMetrics() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-USER-ZERO');
            UserSecurityScanner.testUserRecords = new List<UserSecurityScanner.UserRecord>();

            Test.startTest();
            UserSecurityScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(8, metrics.size());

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
    static void inactiveFrozenAdminRemainsOutsideActiveRiskCohort() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-USER-INACTIVE-FROZEN');
            UserSecurityScanner.testUserRecords = new List<UserSecurityScanner.UserRecord>{
                buildUser(
                    null,
                    'Active Normal User',
                    'active-normal@example.test',
                    true,
                    false,
                    'Sales',
                    'Standard',
                    null,
                    System.now().addDays(-1)
                ),
                buildUser(
                    null,
                    'Active Frozen User',
                    'active-frozen@example.test',
                    true,
                    true,
                    'Sales',
                    'Standard',
                    null,
                    null
                ),
                buildUser(
                    null,
                    'Inactive Normal User',
                    'inactive-normal@example.test',
                    false,
                    false,
                    'Sales',
                    'Standard',
                    null,
                    null
                ),
                buildUser(
                    null,
                    'Inactive Frozen Admin',
                    'inactive-frozen@example.test',
                    false,
                    true,
                    'System Administrator',
                    'Standard',
                    null,
                    null
                )
            };

            Test.startTest();
            UserSecurityScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Decimal> counts = new Map<String, Decimal>();
            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                counts.put(metric.MetricKey__c, metric.NumberValue__c);
            }
            System.assertEquals(4, counts.get('users.total_count'));
            System.assertEquals(2, counts.get('users.active_count'));
            System.assertEquals(2, counts.get('users.inactive_count'));
            System.assertEquals(1, counts.get('users.frozen_count'));
            System.assertEquals(1, counts.get('users.active_frozen_count'));
            System.assertEquals(0, counts.get('users.system_admin_count'));
            System.assertEquals(
                0,
                counts.get('users.no_recent_login_90_days_count')
            );
            System.assertEquals(
                0,
                counts.get('users.admin_no_recent_login_90_days_count')
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'users.frozen_count'
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'users.active_frozen_count'
                        AND SubjectUsername__c = 'active-frozen@example.test'
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND SubjectUsername__c = 'inactive-frozen@example.test'
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'users.system_admin_count'
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'users.inactive_count'
                ]
            );
        }
    }

    @IsTest
    static void inactiveStaleLookingAdminCreatesNoStaleEvidence() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-USER-INACTIVE-ADMIN');
            UserSecurityScanner.testUserRecords = new List<UserSecurityScanner.UserRecord>{
                buildUser(
                    null,
                    'Inactive Admin',
                    'inactive-admin@example.test',
                    false,
                    false,
                    'System Administrator',
                    'Standard',
                    null,
                    System.now().addDays(-120)
                )
            };

            Test.startTest();
            UserSecurityScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Decimal> counts = new Map<String, Decimal>();
            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                counts.put(metric.MetricKey__c, metric.NumberValue__c);
            }
            System.assertEquals(1, counts.get('users.total_count'));
            System.assertEquals(0, counts.get('users.active_count'));
            System.assertEquals(1, counts.get('users.inactive_count'));
            System.assertEquals(0, counts.get('users.system_admin_count'));
            System.assertEquals(
                0,
                counts.get('users.no_recent_login_90_days_count')
            );
            System.assertEquals(
                0,
                counts.get('users.admin_no_recent_login_90_days_count')
            );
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
    static void evidenceLevelsPreserveActiveIdentityRetentionBoundary() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            for (
                String level : new List<String>{
                    'TopIssues',
                    'Balanced',
                    'Everything'
                }
            ) {
                Security_Scan__c scan = createScan('SEC-USER-' + level, level);
                UserSecurityScanner.testUserRecords = new List<UserSecurityScanner.UserRecord>{
                    buildUser(
                        null,
                        'Active User',
                        'active@example.test',
                        true,
                        false,
                        'Sales',
                        'Standard',
                        null,
                        System.now()
                    ),
                    buildUser(
                        null,
                        'Inactive User',
                        'inactive@example.test',
                        false,
                        false,
                        'Sales',
                        'Standard',
                        null,
                        null
                    )
                };
                SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                    level
                );
                try {
                    UserSecurityScanner.scan(scan.Id);
                } finally {
                    SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                        null
                    );
                }
                Integer activeDetailCount = [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'users.active_count'
                ];
                Integer inactiveDetailCount = [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'users.inactive_count'
                ];
                System.assertEquals(
                    level == 'TopIssues' ? 0 : 1,
                    activeDetailCount
                );
                System.assertEquals(0, inactiveDetailCount);
                Security_Metric__c totalMetric = [
                    SELECT NumberValue__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'users.total_count'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(2, totalMetric.NumberValue__c);
            }
        }
    }

    @IsTest
    static void scanCountsActiveUserWithNoLoginAsStaleWithoutFinding() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-USER-NULL-LOGIN');

            UserSecurityScanner.testUserRecords = new List<UserSecurityScanner.UserRecord>{
                buildUser(
                    null,
                    'Sales User',
                    'sales@example.test',
                    true,
                    false,
                    'Sales',
                    'Standard',
                    'Sales Role',
                    null
                )
            };

            Test.startTest();
            UserSecurityScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Decimal> metricsByKey = new Map<String, Decimal>();

            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric.NumberValue__c);
            }

            System.assertEquals(
                1,
                metricsByKey.get('users.no_recent_login_90_days_count')
            );
            System.assertEquals(
                0,
                metricsByKey.get('users.admin_no_recent_login_90_days_count')
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );

            Security_Scan_Detail__c detail = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    Count__c,
                    Evidence__c,
                    SensitiveDataRedacted__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'users.no_recent_login_90_days_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(
                'users.no_recent_login_90_days_count',
                detail.MetricKey__c
            );
            System.assertEquals('Stale Login User', detail.DetailType__c);
            System.assertEquals(Decimal.valueOf('90'), detail.Count__c);
            System.assertEquals(true, detail.SensitiveDataRedacted__c);
            System.assert(
                detail.Evidence__c.contains('Stale threshold=90 days')
            );
        }
    }

    @IsTest
    static void scanCanCollectVisibleUsersWithoutInjectedRecords() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-USER-COLLECT');
            UserSecurityScanner.testUserRecords = null;

            Test.startTest();
            UserSecurityScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                8,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
        }
    }

    @IsTest
    static void capacityTrimKeepsAdminFindingAndExactMetrics() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('ucap');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('SEC-USER-CAPACITY');
            UserSecurityScanner.testUserRecords = new List<UserSecurityScanner.UserRecord>{
                buildUser(
                    UserInfo.getUserId(),
                    'Administrator One',
                    'one@example.test',
                    true,
                    false,
                    'System Administrator',
                    'Standard',
                    null,
                    System.now().addDays(-120)
                ),
                buildUser(
                    null,
                    'Administrator Two',
                    'two@example.test',
                    true,
                    false,
                    'System Administrator',
                    'Standard',
                    null,
                    System.now().addDays(-130)
                )
            };
            Test.startTest();
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                Limits.getLimitDmlRows() -
                Limits.getDmlRows() -
                12;
            try {
                UserSecurityScanner.scan(scan.Id);
            } finally {
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
                UserSecurityScanner.testUserRecords = null;
            }
            Test.stopTest();
            System.assertEquals(
                8,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
            System.assert(
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ] > 0
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND ApiType__c = 'capacity_truncated'
                    WITH USER_MODE
                ]
            );
        }
    }

    @IsTest
    static void queryRowBudgetSkipsSourceWithoutAuthoritativeZero() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('ubzero');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('SEC-USER-ROW-ZERO');
            UserSecurityScanner.testUserRecords = new List<UserSecurityScanner.UserRecord>();
            // T=12 output trigger rows + 3 later headers + 12 Tooling rows.
            // R=29 gives floor((29-27-2)/2)=0.
            UserSecurityScanner.testRemainingQueryRowsOverride = 29;
            try {
                UserSecurityScanner.scan(scan.Id);
                System.assertEquals(
                    'capacity_truncated',
                    UserSecurityScanner.getSourceEvidenceReasonForCurrentScan()
                );
                System.assertEquals(
                    0,
                    [SELECT COUNT() FROM Security_Metric__c WHERE SecurityScan__c = :scan.Id]
                );
            } finally {
                UserSecurityScanner.testUserRecords = null;
                UserSecurityScanner.testRemainingQueryRowsOverride = null;
            }
        }
    }

    @IsTest
    static void queryRowBudgetDistinguishesExactAllowanceFromSentinel() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('ubedge');
        System.runAs(admin) {
            UserSecurityScanner.UserRecord one = buildUser(
                null, 'One', 'one@example.test', false, false,
                'Standard User', 'Standard', null, null
            );
            UserSecurityScanner.UserRecord two = buildUser(
                null, 'Two', 'two@example.test', false, false,
                'Standard User', 'Standard', null, null
            );
            // R=31 gives A=1, allowing two source rows only as an N+1 probe.
            UserSecurityScanner.testRemainingQueryRowsOverride = 31;
            try {
                Security_Scan__c exact = createScan('SEC-USER-ROW-EXACT');
                UserSecurityScanner.testUserRecords = new List<UserSecurityScanner.UserRecord>{ one };
                UserSecurityScanner.scan(exact.Id);
                System.assertEquals(
                    'source_visibility_limited',
                    UserSecurityScanner.getSourceEvidenceReasonForCurrentScan()
                );

                Security_Scan__c overflow = createScan('SEC-USER-ROW-OVER');
                UserSecurityScanner.testUserRecords = new List<UserSecurityScanner.UserRecord>{ one, two };
                UserSecurityScanner.scan(overflow.Id);
                System.assertEquals(
                    'capacity_truncated',
                    UserSecurityScanner.getSourceEvidenceReasonForCurrentScan()
                );
                System.assertEquals(
                    Decimal.valueOf('1'),
                    metricValue(overflow.Id, 'users.total_count')
                );
            } finally {
                UserSecurityScanner.testUserRecords = null;
                UserSecurityScanner.testRemainingQueryRowsOverride = null;
            }
        }
    }

    @IsTest
    static void userLoginSentinelFailsClosedWithoutFrozenUserEvidence() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('ublogin');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('SEC-USER-LOGIN-OVER');
            UserSecurityScanner.testRemainingQueryRowsOverride = 31;
            // A=1; two matching rows are the UserLogin A+1 sentinel.
            UserSecurityScanner.testUserLoginRecords = new List<UserLogin>{
                new UserLogin(), new UserLogin()
            };
            try {
                UserSecurityScanner.scan(scan.Id);
                System.assertEquals(
                    'capacity_truncated',
                    UserSecurityScanner.getSourceEvidenceReasonForCurrentScan()
                );
                System.assertEquals(
                    0,
                    [SELECT COUNT() FROM Security_Metric__c WHERE SecurityScan__c = :scan.Id]
                );
            } finally {
                UserSecurityScanner.testRemainingQueryRowsOverride = null;
                UserSecurityScanner.testUserLoginRecords = null;
            }
        }
    }

    private static Security_Scan__c createScan(String correlationId) {
        return createScan(correlationId, null);
    }

    private static Security_Scan__c createScan(
        String correlationId,
        String evidenceLevel
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Running';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now();
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.SourceOrgId__c = UserInfo.getOrganizationId();
        scan.SourceOrgName__c = 'Test Org';
        scan.CorrelationId__c = correlationId;
        scan.EffectiveEvidenceLevel__c = evidenceLevel;
        scan.Summary__c = 'User scanner test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static Decimal metricValue(Id scanId, String metricKey) {
        return [
            SELECT NumberValue__c
            FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId AND MetricKey__c = :metricKey
            WITH USER_MODE
            LIMIT 1
        ].NumberValue__c;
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

    private static UserSecurityScanner.UserRecord buildUser(
        Id userId,
        String name,
        String username,
        Boolean isActive,
        Boolean isFrozen,
        String profileName,
        String userType,
        String roleName,
        Datetime lastLoginDate
    ) {
        return buildUser(
            userId,
            name,
            username,
            isActive,
            isFrozen,
            profileName,
            userType,
            roleName,
            lastLoginDate,
            System.now().addDays(-365)
        );
    }

    private static UserSecurityScanner.UserRecord buildUser(
        Id userId,
        String name,
        String username,
        Boolean isActive,
        Boolean isFrozen,
        String profileName,
        String userType,
        String roleName,
        Datetime lastLoginDate,
        Datetime createdDate
    ) {
        UserSecurityScanner.UserRecord record = new UserSecurityScanner.UserRecord();
        record.userId = userId;
        record.name = name;
        record.username = username;
        record.isActive = isActive;
        record.isFrozen = isFrozen;
        record.profileName = profileName;
        record.userType = userType;
        record.roleName = roleName;
        record.lastLoginDate = lastLoginDate;
        record.createdDate = createdDate;
        return record;
    }
}
