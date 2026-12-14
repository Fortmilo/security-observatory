@IsTest
private class LoginAccessScannerTest {
    @IsTest
    static void topIssuesPolicyCapsRiskDetailsBeforeSourcePinning() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('accesspol');
        System.runAs(admin) {
            LoginAccessScanner.testSourceChecks = new List<LoginAccessScanner.LoginAccessSourceCheck>{
                buildSourceCheck(
                    'policy',
                    'Policy',
                    'LoginAccessPolicy',
                    'Visible',
                    1,
                    false
                ),
                buildSourceCheck(
                    'grants',
                    'Grants',
                    'UserLogin',
                    'Visible',
                    35,
                    true
                )
            };
            LoginAccessScanner.testGrantRecords = new List<LoginAccessScanner.LoginAccessGrantRecord>();
            for (Integer index = 0; index < 35; index++) {
                LoginAccessScanner.testGrantRecords.add(
                    buildGrant(
                        'Risk User ' + index,
                        'risk' + index + '@example.test',
                        true,
                        'Support login access grant',
                        'UserLogin.SupportGrant',
                        'Salesforce Support',
                        System.now().addDays(5),
                        'UserLogin',
                        'SupportGrant'
                    )
                );
            }
            try {
                for (
                    String level : new List<String>{
                        'TopIssues',
                        'Balanced',
                        'Everything'
                    }
                ) {
                    SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                        level
                    );
                    Security_Scan__c scan = createScan();
                    LoginAccessScanner.scan(scan.Id);
                    List<Security_Scan_Detail__c> retained = [
                        SELECT DetailType__c, RiskLevel__c
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND DetailType__c != 'Source Coverage Check'
                        WITH USER_MODE
                    ];
                    Integer sourceChecks = 0;
                    for (Security_Scan_Detail__c detail : retained) {
                        if (
                            detail.DetailType__c == 'Login Access Source Check'
                        ) {
                            sourceChecks++;
                        }
                        if (level == 'TopIssues') {
                            System.assertEquals(
                                'High',
                                detail.RiskLevel__c,
                                'High review detail must displace lower-priority source checks.'
                            );
                        }
                    }
                    if (level == 'TopIssues') {
                        System.assertEquals(25, retained.size());
                        System.assertEquals(0, sourceChecks);
                    } else {
                        System.assert(retained.size() > 25);
                        System.assertEquals(2, sourceChecks);
                    }
                    System.assert(
                        [
                            SELECT COUNT()
                            FROM Security_Finding__c
                            WHERE SecurityScan__c = :scan.Id
                            WITH USER_MODE
                        ] > 0,
                        'Observed login access risk must keep a finding.'
                    );
                    System.assertEquals(
                        0,
                        [
                            SELECT COUNT()
                            FROM Security_Scan_Detail__c
                            WHERE
                                SecurityScan__c = :scan.Id
                                AND ApiType__c = 'capacity_truncated'
                            WITH USER_MODE
                        ],
                        'Evidence-policy trimming alone must not create capacity evidence.'
                    );
                }
            } finally {
                SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                    null
                );
                LoginAccessScanner.testSourceChecks = null;
                LoginAccessScanner.testGrantRecords = null;
            }
        }
    }

    @IsTest
    static void capacityTrimKeepsSourceChecksAndAggregateRisk() {
        User admin = SecurityObservatoryTestAccess.createAdminUser(
            'accesshead'
        );
        System.runAs(admin) {
            Security_Scan__c scan = createScan();
            LoginAccessScanner.testSourceChecks = new List<LoginAccessScanner.LoginAccessSourceCheck>{
                buildSourceCheck(
                    'login_access_policy',
                    'Login Access Policies',
                    'LoginAccessPolicy',
                    'Visible',
                    1,
                    false
                ),
                buildSourceCheck(
                    'user_login',
                    'User Login grant surface',
                    'UserLogin',
                    'Visible',
                    1,
                    true
                )
            };
            LoginAccessScanner.testGrantRecords = new List<LoginAccessScanner.LoginAccessGrantRecord>{
                buildGrant(
                    'Capacity User',
                    'capacity.access@example.test',
                    true,
                    'Support login access grant',
                    'UserLogin.SupportGrant',
                    'Salesforce Support',
                    System.now().addDays(5),
                    'UserLogin',
                    'SupportGrant'
                )
            };
            try {
                Test.startTest();
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                    Limits.getLimitDmlRows() -
                    Limits.getDmlRows() -
                    9;
                LoginAccessScanner.scan(scan.Id);
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
                Test.stopTest();
            } finally {
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
            }
            System.assertEquals(
                4,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                ],
                'Capacity trimming must preserve all aggregate metrics.'
            );
            Security_Metric__c grantMetric = [
                SELECT NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'login_access.grant_count'
                LIMIT 1
            ];
            System.assertEquals(1, grantMetric.NumberValue__c);
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'login_access.active_grants_review%'
                ],
                'Observed grant risk must retain its aggregate finding.'
            );
            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND DetailType__c = 'Login Access Source Check'
                ],
                'Both source-check details are pinned.'
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND ApiType__c = 'capacity_truncated'
                ]
            );
            System.assertEquals(
                3,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                ],
                'Optional detail is trimmed before pinned evidence.'
            );
        }
    }

    @IsTest
    static void scanCreatesMetricsFindingsAndSafeDetails() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            LoginAccessScanner.testSourceChecks = new List<LoginAccessScanner.LoginAccessSourceCheck>{
                buildSourceCheck(
                    'login_access_policy',
                    'Login Access Policies',
                    'LoginAccessPolicy',
                    'Visible',
                    1,
                    false
                ),
                buildSourceCheck(
                    'user_login',
                    'User Login grant surface',
                    'UserLogin',
                    'Visible',
                    2,
                    true
                )
            };
            LoginAccessScanner.testGrantRecords = new List<LoginAccessScanner.LoginAccessGrantRecord>{
                buildGrant(
                    'Support User',
                    'support.user@example.test',
                    true,
                    'Support login access grant',
                    'UserLogin.SupportGrant',
                    'Salesforce Support',
                    System.now().addDays(5),
                    'UserLogin',
                    'SupportGrant'
                ),
                buildGrant(
                    'Inactive User',
                    'inactive.user@example.test',
                    false,
                    'Third-party login access grant',
                    'UserLogin.ThirdPartyGrant',
                    'Partner Licence',
                    null,
                    'UserLogin',
                    'ThirdPartyGrant'
                )
            };

            Test.startTest();
            LoginAccessScanner.scan(scan.Id);
            Test.stopTest();
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND ApiType__c = 'capacity_truncated'
                ],
                'Normal retained evidence must not imply capacity truncation.'
            );
            Id scanSourceOrgId = getScanSourceOrgId(scan.Id);

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c, Severity__c, Section__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'login_access.%'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(4, metricsByKey.size());
            System.assertEquals(
                2,
                metricsByKey.get('login_access.checked_count').NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('login_access.grant_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('login_access.active_user_grant_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('login_access.review_required_count')
                    .NumberValue__c
            );
            System.assertEquals(
                'Identity',
                metricsByKey.get('login_access.checked_count').Section__c
            );
            System.assertEquals(
                'Identity',
                metricsByKey.get('login_access.grant_count').Section__c
            );
            System.assertEquals(
                'Identity',
                metricsByKey.get('login_access.active_user_grant_count')
                    .Section__c
            );
            System.assertEquals(
                'Identity',
                metricsByKey.get('login_access.review_required_count')
                    .Section__c
            );

            List<Security_Finding__c> findings = [
                SELECT
                    FindingKey__c,
                    Severity__c,
                    Evidence_Type__c,
                    Recommendation__c,
                    Source_Org__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(1, findings.size());
            System.assert(
                findings[0]
                    .FindingKey__c.startsWith(
                        'login_access.active_grants_review:'
                    )
            );
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                findings[0].Evidence_Type__c
            );
            System.assertEquals(scanSourceOrgId, findings[0].Source_Org__c);
            System.assertEquals(
                false,
                findings[0].Recommendation__c.contains('revoke')
            );

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    Evidence_Type__c,
                    SubjectName__c,
                    SubjectUsername__c,
                    Section__c,
                    Application__c,
                    RiskLevel__c,
                    Evidence__c,
                    Recommendation__c,
                    Source_Org__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(6, details.size());
            System.assertEquals(
                2,
                countDetailsForMetric(details, 'login_access.checked_count')
            );
            System.assertEquals(
                2,
                countDetailsForMetric(details, 'login_access.grant_count')
            );
            System.assertEquals(
                1,
                countDetailsForMetric(
                    details,
                    'login_access.active_user_grant_count'
                )
            );
            System.assertEquals(
                1,
                countDetailsForMetric(
                    details,
                    'login_access.review_required_count'
                )
            );

            Security_Scan_Detail__c reviewRequired = findDetail(
                details,
                'login_access.review_required_count',
                'Support User'
            );
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                reviewRequired.Evidence_Type__c
            );
            System.assertEquals('High', reviewRequired.RiskLevel__c);
            System.assertEquals(
                false,
                reviewRequired.Recommendation__c.contains('revoke')
            );

            for (Security_Scan_Detail__c detail : details) {
                System.assertEquals('Identity', detail.Section__c);
                System.assertEquals(scanSourceOrgId, detail.Source_Org__c);
                System.assertNotEquals(null, detail.Evidence_Type__c);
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
    static void scanCreatesZeroGrantMetricsWhenNoGrantsExist() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            LoginAccessScanner.testSourceChecks = new List<LoginAccessScanner.LoginAccessSourceCheck>{
                buildSourceCheck(
                    'login_access_policy',
                    'Login Access Policies',
                    'LoginAccessPolicy',
                    'Visible',
                    1,
                    false
                ),
                buildSourceCheck(
                    'user_login',
                    'User Login grant surface',
                    'UserLogin',
                    'No grants',
                    0,
                    true
                )
            };
            LoginAccessScanner.testGrantRecords = new List<LoginAccessScanner.LoginAccessGrantRecord>();

            Test.startTest();
            LoginAccessScanner.scan(scan.Id);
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

            List<Security_Metric__c> metrics = [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'login_access.%'
                WITH USER_MODE
            ];

            System.assertEquals(4, metrics.size());
            System.assertEquals(
                2,
                getMetricValue(metrics, 'login_access.checked_count')
            );
            System.assertEquals(
                0,
                getMetricValue(metrics, 'login_access.grant_count')
            );
            System.assertEquals(
                0,
                getMetricValue(metrics, 'login_access.active_user_grant_count')
            );
            System.assertEquals(
                0,
                getMetricValue(metrics, 'login_access.review_required_count')
            );
        }
    }

    @IsTest
    static void scanHandlesVisibilityUnavailableStateSafely() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            LoginAccessScanner.testSourceChecks = new List<LoginAccessScanner.LoginAccessSourceCheck>{
                buildSourceCheck(
                    'login_access_policy',
                    'Login Access Policies',
                    'LoginAccessPolicy',
                    'Visible',
                    1,
                    false
                ),
                buildSourceCheck(
                    'user_login',
                    'User Login grant surface',
                    'UserLogin',
                    'Unavailable',
                    0,
                    false
                )
            };
            LoginAccessScanner.testGrantRecords = new List<LoginAccessScanner.LoginAccessGrantRecord>();

            Test.startTest();
            LoginAccessScanner.scan(scan.Id);
            Test.stopTest();

            Security_Finding__c finding = [
                SELECT
                    FindingKey__c,
                    Title__c,
                    Severity__c,
                    Evidence_Type__c,
                    Evidence__c,
                    Recommendation__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                LIMIT 1
            ];

            System.assert(
                finding.FindingKey__c.startsWith(
                    'login_access.visibility_unavailable:'
                )
            );
            System.assertEquals(
                'Login access visibility not exposed through current API',
                finding.Title__c
            );
            System.assertEquals('Low', finding.Severity__c);
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                finding.Evidence_Type__c
            );
            System.assert(
                finding.Evidence__c.contains(
                    'did not confirm whether user grants were present'
                )
            );
            System.assertEquals(
                false,
                finding.Recommendation__c.contains('revoke')
            );

            List<Security_Metric__c> metrics = [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'login_access.%'
                WITH USER_MODE
            ];

            System.assertEquals(1, metrics.size());
            System.assertEquals(
                2,
                getMetricValue(metrics, 'login_access.checked_count')
            );
            System.assertEquals(
                null,
                getMetricValue(metrics, 'login_access.grant_count')
            );
            System.assertEquals(
                null,
                getMetricValue(metrics, 'login_access.active_user_grant_count')
            );
            System.assertEquals(
                null,
                getMetricValue(metrics, 'login_access.review_required_count')
            );
        }
    }

    @IsTest
    static void scanPreservesObservedGrantEvidenceWhenVisibilityIsPartial() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            LoginAccessScanner.testSourceChecks = new List<LoginAccessScanner.LoginAccessSourceCheck>{
                buildSourceCheck(
                    'login_access_policy',
                    'Login Access Policies',
                    'LoginAccessPolicy',
                    'Visible',
                    1,
                    false
                ),
                buildSourceCheck(
                    'user_login',
                    'User Login grant surface',
                    'UserLogin',
                    'Partial',
                    1,
                    true,
                    'Some per-user login access grant signal fields could not be read safely, so login access exposure may be under-counted for this scan. Observed grants were preserved where available.'
                )
            };
            LoginAccessScanner.testGrantRecords = new List<LoginAccessScanner.LoginAccessGrantRecord>{
                buildGrant(
                    'Support User',
                    'support.user@example.test',
                    true,
                    'Support login access grant',
                    'UserLogin.SupportGrant',
                    'Salesforce Support',
                    System.now().addDays(3),
                    'UserLogin',
                    'SupportGrant'
                )
            };

            Test.startTest();
            LoginAccessScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'login_access.%'
                WITH USER_MODE
            ];

            System.assertEquals(4, metrics.size());
            System.assertEquals(
                2,
                getMetricValue(metrics, 'login_access.checked_count')
            );
            System.assertEquals(
                1,
                getMetricValue(metrics, 'login_access.grant_count')
            );
            System.assertEquals(
                1,
                getMetricValue(metrics, 'login_access.active_user_grant_count')
            );
            System.assertEquals(
                1,
                getMetricValue(metrics, 'login_access.review_required_count')
            );

            List<Security_Finding__c> findings = [
                SELECT
                    FindingKey__c,
                    Title__c,
                    Severity__c,
                    Evidence_Type__c,
                    Evidence__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                ORDER BY Title__c
            ];

            System.assertEquals(2, findings.size());
            System.assertEquals(
                'Login access grant visibility was partial in the current API',
                findings[1].Title__c
            );
            System.assertEquals('Medium', findings[1].Severity__c);
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                findings[1].Evidence_Type__c
            );
            System.assert(
                findings[1]
                    .Evidence__c.contains(
                        'Zero support or login-access exposure was not treated as clean'
                    )
            );

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    Evidence_Type__c,
                    SubjectName__c,
                    Status__c,
                    RiskLevel__c,
                    Application__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            Security_Scan_Detail__c sourceDetail = findDetail(
                details,
                'login_access.checked_count',
                'User Login grant surface'
            );
            System.assertEquals('Partial', sourceDetail.Status__c);
            System.assertEquals('Medium', sourceDetail.RiskLevel__c);
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                sourceDetail.Evidence_Type__c
            );
            System.assert(
                sourceDetail.Application__c.contains('under-counted')
            );
        }
    }

    @IsTest
    static void scanSuppressesZeroGrantMetricsWhenVisibilityIsPartial() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            LoginAccessScanner.testSourceChecks = new List<LoginAccessScanner.LoginAccessSourceCheck>{
                buildSourceCheck(
                    'login_access_policy',
                    'Login Access Policies',
                    'LoginAccessPolicy',
                    'Visible',
                    1,
                    false
                ),
                buildSourceCheck(
                    'user_login',
                    'User Login grant surface',
                    'UserLogin',
                    'Partial',
                    0,
                    true,
                    'Some per-user login access grant signal fields could not be read safely, so login access exposure may be under-counted for this scan. Observed grants were preserved where available.'
                )
            };
            LoginAccessScanner.testGrantRecords = new List<LoginAccessScanner.LoginAccessGrantRecord>();

            Test.startTest();
            LoginAccessScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'login_access.%'
                WITH USER_MODE
            ];

            System.assertEquals(1, metrics.size());
            System.assertEquals(
                2,
                getMetricValue(metrics, 'login_access.checked_count')
            );
            System.assertEquals(
                null,
                getMetricValue(metrics, 'login_access.grant_count')
            );
            System.assertEquals(
                null,
                getMetricValue(metrics, 'login_access.active_user_grant_count')
            );
            System.assertEquals(
                null,
                getMetricValue(metrics, 'login_access.review_required_count')
            );
        }
    }

    @IsTest
    static void scanExecutesNativeDiscoveryPathSafely() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            LoginAccessScanner.testSourceChecks = null;
            LoginAccessScanner.testGrantRecords = null;
            LoginAccessScanner.forceUnsupportedSourcesForTest = new Set<String>();

            Test.startTest();
            LoginAccessScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'login_access.%'
                WITH USER_MODE
            ];

            System.assert(metrics.size() >= 1);
            System.assert(metrics.size() <= 4);
            System.assertNotEquals(
                null,
                getMetricValue(metrics, 'login_access.checked_count')
            );
        }
    }

    @IsTest
    static void nativeDiscoveryTransformsSupportedSignalsSafely() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scannat'
        );
        StubDiscoveryGateway stubGateway = new StubDiscoveryGateway();
        LoginAccessScanner.DiscoveryGateway originalGateway = LoginAccessScanner.discoveryGateway;

        try {
            LoginAccessScanner.discoveryGateway = stubGateway;
            LoginAccessScanner.testSourceChecks = null;
            LoginAccessScanner.testGrantRecords = null;
            LoginAccessScanner.forceUnsupportedSourcesForTest = new Set<String>();
            stubGateway.availableObjects.add('LoginAccessPolicy');
            stubGateway.sourceCount = 2;
            stubGateway.fieldNamesByObject.put(
                'UserLogin',
                new Set<String>{
                    'UserId',
                    'IsLoginAccessGranted',
                    'LoginAccessUntil',
                    'LoginAccessExpiration',
                    'GrantedByLicense',
                    'ThirdPartyLoginAccess',
                    'LoginAccessType',
                    'GrantingEntity'
                }
            );

            LoginAccessScanner.DiscoveryRow booleanGrant = buildDiscoveryRow(
                observatoryTestUser.Id
            );
            booleanGrant.values.put('IsLoginAccessGranted', true);
            booleanGrant.values.put(
                'LoginAccessUntil',
                System.now().addDays(2)
            );
            booleanGrant.unreadableFields.add('GrantedByLicense');

            LoginAccessScanner.DiscoveryRow thirdPartyGrant = buildDiscoveryRow(
                observatoryTestUser.Id
            );
            thirdPartyGrant.values.put('IsLoginAccessGranted', false);
            thirdPartyGrant.values.put('ThirdPartyLoginAccess', true);

            LoginAccessScanner.DiscoveryRow licensedUnknownUserGrant = buildDiscoveryRow(
                'not-a-salesforce-id'
            );
            licensedUnknownUserGrant.values.put(
                'GrantedByLicense',
                'Partner\n' + repeatChunk('Licence-', 45)
            );

            LoginAccessScanner.DiscoveryRow dateGrant = buildDiscoveryRow(
                observatoryTestUser.Id
            );
            dateGrant.values.put('IsLoginAccessGranted', false);
            dateGrant.values.put(
                'LoginAccessExpiration',
                Date.today().addDays(3)
            );

            LoginAccessScanner.DiscoveryRow noGrant = buildDiscoveryRow(
                observatoryTestUser.Id
            );
            noGrant.values.put('IsLoginAccessGranted', false);
            noGrant.values.put('ThirdPartyLoginAccess', false);
            noGrant.values.put('LoginAccessType', 'no');
            noGrant.values.put('GrantingEntity', ' ');

            stubGateway.rows.addAll(
                new List<LoginAccessScanner.DiscoveryRow>{
                    booleanGrant,
                    thirdPartyGrant,
                    licensedUnknownUserGrant,
                    dateGrant,
                    noGrant
                }
            );

            System.runAs(observatoryTestUser) {
                User sourceUser = [
                    SELECT Id, Name, Username, IsActive
                    FROM User
                    WHERE Id = :observatoryTestUser.Id
                    LIMIT 1
                ];
                stubGateway.usersById.put(sourceUser.Id, sourceUser);
                Security_Scan__c scan = createScan();

                Test.startTest();
                LoginAccessScanner.scan(scan.Id);
                Test.stopTest();

                List<Security_Metric__c> metrics = [
                    SELECT MetricKey__c, NumberValue__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c LIKE 'login_access.%'
                    WITH USER_MODE
                ];

                System.assertEquals(4, metrics.size());
                System.assertEquals(
                    2,
                    getMetricValue(metrics, 'login_access.checked_count')
                );
                System.assertEquals(
                    4,
                    getMetricValue(metrics, 'login_access.grant_count')
                );
                System.assertEquals(
                    1,
                    getMetricValue(
                        metrics,
                        'login_access.active_user_grant_count'
                    )
                );
                System.assertEquals(
                    3,
                    getMetricValue(
                        metrics,
                        'login_access.review_required_count'
                    )
                );
                System.assertEquals(1, stubGateway.userQueryCount);

                List<Security_Scan_Detail__c> details = [
                    SELECT
                        MetricKey__c,
                        SubjectName__c,
                        SubjectUsername__c,
                        SourceRecordName__c,
                        LoginType__c,
                        ApiType__c,
                        Platform__c,
                        Evidence__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];

                Security_Scan_Detail__c licensedDetail = findDetail(
                    details,
                    'login_access.grant_count',
                    'Unknown user'
                );
                System.assertEquals(
                    'Licensed login access grant',
                    licensedDetail.SourceRecordName__c
                );
                System.assertEquals(
                    'GrantedByLicense',
                    licensedDetail.ApiType__c
                );
                System.assert(
                    licensedDetail.LoginType__c.endsWith('... [trimmed]')
                );
                System.assertEquals(
                    false,
                    licensedDetail.LoginType__c.contains('\n')
                );

                Security_Scan_Detail__c dateDetail = findDetail(
                    details,
                    'login_access.grant_count',
                    sourceUser.Name
                );
                System.assertNotEquals(null, dateDetail.Platform__c);

                List<Security_Finding__c> findings = [
                    SELECT Title__c, Severity__c
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                System.assertEquals(1, findings.size());
                System.assertEquals(
                    'Active login access grants require review',
                    findings[0].Title__c
                );
                System.assertEquals('Medium', findings[0].Severity__c);
            }
        } finally {
            LoginAccessScanner.discoveryGateway = originalGateway;
            LoginAccessScanner.forceUnsupportedSourcesForTest = new Set<String>();
        }
    }

    @IsTest
    static void nativeDiscoveryPreservesGrantWhenOneSignalReadFails() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanpar'
        );
        StubDiscoveryGateway stubGateway = new StubDiscoveryGateway();
        LoginAccessScanner.DiscoveryGateway originalGateway = LoginAccessScanner.discoveryGateway;

        try {
            LoginAccessScanner.discoveryGateway = stubGateway;
            LoginAccessScanner.testSourceChecks = null;
            LoginAccessScanner.testGrantRecords = null;
            LoginAccessScanner.forceUnsupportedSourcesForTest = new Set<String>();
            stubGateway.availableObjects.add('LoginAccessPolicy');
            stubGateway.fieldNamesByObject.put(
                'UserLogin',
                new Set<String>{
                    'UserId',
                    'IsLoginAccessGranted',
                    'HasLoginAccess'
                }
            );

            LoginAccessScanner.DiscoveryRow partialRow = buildDiscoveryRow(
                observatoryTestUser.Id
            );
            partialRow.unreadableFields.add('IsLoginAccessGranted');
            partialRow.values.put('HasLoginAccess', 'yes');
            stubGateway.rows.add(partialRow);

            System.runAs(observatoryTestUser) {
                User sourceUser = [
                    SELECT Id, Name, Username, IsActive
                    FROM User
                    WHERE Id = :observatoryTestUser.Id
                    LIMIT 1
                ];
                stubGateway.usersById.put(sourceUser.Id, sourceUser);
                Security_Scan__c scan = createScan();

                Test.startTest();
                LoginAccessScanner.scan(scan.Id);
                Test.stopTest();

                List<Security_Metric__c> metrics = [
                    SELECT MetricKey__c, NumberValue__c, Severity__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c LIKE 'login_access.%'
                    WITH USER_MODE
                ];
                System.assertEquals(4, metrics.size());
                System.assertEquals(
                    1,
                    getMetricValue(metrics, 'login_access.grant_count')
                );

                List<Security_Scan_Detail__c> details = [
                    SELECT
                        MetricKey__c,
                        SubjectName__c,
                        Status__c,
                        RiskLevel__c,
                        Evidence_Type__c,
                        Application__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                Security_Scan_Detail__c sourceDetail = findDetail(
                    details,
                    'login_access.checked_count',
                    'User Login grant surface'
                );
                System.assertEquals('Partial', sourceDetail.Status__c);
                System.assertEquals('Medium', sourceDetail.RiskLevel__c);
                System.assertEquals(
                    SecurityEvidenceType.INFERRED,
                    sourceDetail.Evidence_Type__c
                );
                System.assert(
                    sourceDetail.Application__c.contains('under-counted')
                );

                Security_Finding__c visibilityFinding = [
                    SELECT Title__c, Evidence__c
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'login_access.visibility_unavailable:%'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    'Login access grant visibility was partial in the current API',
                    visibilityFinding.Title__c
                );
                System.assert(
                    visibilityFinding.Evidence__c.contains(
                        'was not treated as clean'
                    )
                );
            }
        } finally {
            LoginAccessScanner.discoveryGateway = originalGateway;
            LoginAccessScanner.forceUnsupportedSourcesForTest = new Set<String>();
        }
    }

    @IsTest
    static void nativeDiscoveryQueryFailuresRemainSanitisedAndUnavailable() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanfail'
        );
        StubDiscoveryGateway stubGateway = new StubDiscoveryGateway();
        LoginAccessScanner.DiscoveryGateway originalGateway = LoginAccessScanner.discoveryGateway;

        try {
            LoginAccessScanner.discoveryGateway = stubGateway;
            LoginAccessScanner.testSourceChecks = null;
            LoginAccessScanner.testGrantRecords = null;
            LoginAccessScanner.forceUnsupportedSourcesForTest = new Set<String>();
            stubGateway.availableObjects.add('LoginAccessPolicy');
            stubGateway.failSourceCount = true;
            stubGateway.failRowQuery = true;
            stubGateway.fieldNamesByObject.put(
                'UserLogin',
                new Set<String>{ 'UserId', 'IsLoginAccessGranted' }
            );

            System.runAs(observatoryTestUser) {
                Security_Scan__c scan = createScan();

                Test.startTest();
                LoginAccessScanner.scan(scan.Id);
                Test.stopTest();

                List<Security_Metric__c> metrics = [
                    SELECT MetricKey__c, NumberValue__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c LIKE 'login_access.%'
                    WITH USER_MODE
                ];
                System.assertEquals(1, metrics.size());
                System.assertEquals(
                    2,
                    getMetricValue(metrics, 'login_access.checked_count')
                );

                List<Security_Scan_Detail__c> details = [
                    SELECT
                        MetricKey__c,
                        SubjectName__c,
                        Status__c,
                        Application__c,
                        Evidence__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                System.assertEquals(2, details.size());

                for (Security_Scan_Detail__c detail : details) {
                    System.assertEquals('Unavailable', detail.Status__c);
                    System.assertEquals(
                        false,
                        String.valueOf(detail.Application__c)
                            .contains('raw-access-token')
                    );
                    System.assertEquals(
                        false,
                        detail.Evidence__c.contains(SecurityIpTestInputs.IPV4)
                    );
                }

                Security_Finding__c finding = [
                    SELECT Title__c, Evidence__c
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    'Login access visibility not exposed through current API',
                    finding.Title__c
                );
                System.assertEquals(
                    false,
                    finding.Evidence__c.contains('raw-access-token')
                );
            }
        } finally {
            LoginAccessScanner.discoveryGateway = originalGateway;
            LoginAccessScanner.forceUnsupportedSourcesForTest = new Set<String>();
        }
    }

    @IsTest
    static void nativeDiscoveryHandlesEmptyMissingAndForcedSources() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanemp'
        );
        StubDiscoveryGateway stubGateway = new StubDiscoveryGateway();
        LoginAccessScanner.DiscoveryGateway originalGateway = LoginAccessScanner.discoveryGateway;

        try {
            LoginAccessScanner.discoveryGateway = stubGateway;
            LoginAccessScanner.testSourceChecks = null;
            LoginAccessScanner.testGrantRecords = null;
            LoginAccessScanner.forceUnsupportedSourcesForTest = new Set<String>();
            stubGateway.availableObjects.add('LoginAccessPolicy');
            stubGateway.fieldNamesByObject.put(
                'UserLogin',
                new Set<String>{ 'UserId', 'IsLoginAccessGranted' }
            );

            System.runAs(observatoryTestUser) {
                Security_Scan__c emptyScan = createScan();

                Test.startTest();
                LoginAccessScanner.scan(emptyScan.Id);
                Test.stopTest();

                List<Security_Metric__c> emptyMetrics = [
                    SELECT MetricKey__c, NumberValue__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :emptyScan.Id
                        AND MetricKey__c LIKE 'login_access.%'
                    WITH USER_MODE
                ];
                System.assertEquals(4, emptyMetrics.size());
                System.assertEquals(
                    0,
                    getMetricValue(emptyMetrics, 'login_access.grant_count')
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Finding__c
                        WHERE SecurityScan__c = :emptyScan.Id
                        WITH USER_MODE
                    ]
                );

                stubGateway.availableObjects.clear();
                stubGateway.fieldNamesByObject.put(
                    'UserLogin',
                    new Set<String>()
                );
                Security_Scan__c missingSchemaScan = createScan();
                LoginAccessScanner.scan(missingSchemaScan.Id);

                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE
                            SecurityScan__c = :missingSchemaScan.Id
                            AND MetricKey__c LIKE 'login_access.%'
                        WITH USER_MODE
                    ]
                );

                stubGateway.availableObjects.add('LoginAccessPolicy');
                stubGateway.fieldNamesByObject.put(
                    'UserLogin',
                    new Set<String>{ 'UserId' }
                );
                Security_Scan__c missingSignalScan = createScan();
                LoginAccessScanner.scan(missingSignalScan.Id);

                Security_Scan_Detail__c missingSignalDetail = [
                    SELECT Status__c, Application__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :missingSignalScan.Id
                        AND SubjectName__c = 'User Login grant surface'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    'Unavailable',
                    missingSignalDetail.Status__c
                );
                System.assert(
                    missingSignalDetail.Application__c.contains(
                        'No safe per-user login access grant fields'
                    )
                );

                LoginAccessScanner.forceUnsupportedSourcesForTest = new Set<String>{
                    'LoginAccessPolicy',
                    'UserLogin'
                };
                Security_Scan__c forcedUnavailableScan = createScan();
                LoginAccessScanner.scan(forcedUnavailableScan.Id);

                List<Security_Scan_Detail__c> forcedDetails = [
                    SELECT Status__c, Application__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :forcedUnavailableScan.Id
                    WITH USER_MODE
                ];
                System.assertEquals(2, forcedDetails.size());

                for (Security_Scan_Detail__c detail : forcedDetails) {
                    System.assertEquals('Unavailable', detail.Status__c);
                    System.assert(
                        detail.Application__c.contains('forced unavailable')
                    );
                }
            }
        } finally {
            LoginAccessScanner.discoveryGateway = originalGateway;
            LoginAccessScanner.forceUnsupportedSourcesForTest = new Set<String>();
        }
    }

    @IsTest
    static void scanCapsDetailRowsAndAggregatesRepeatedActiveUserGrants() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            List<LoginAccessScanner.LoginAccessSourceCheck> sourceChecks = new List<LoginAccessScanner.LoginAccessSourceCheck>();

            for (Integer index = 0; index <= 1000; index++) {
                sourceChecks.add(
                    buildSourceCheck(
                        'login_source_' + index,
                        'Login Source ' + index,
                        'LoginSourceObject' + index,
                        'Visible',
                        index,
                        index == 0,
                        'Cap test source ' + index
                    )
                );
            }

            LoginAccessScanner.testSourceChecks = sourceChecks;
            LoginAccessScanner.testGrantRecords = new List<LoginAccessScanner.LoginAccessGrantRecord>{
                buildGrant(
                    UserInfo.getUserId(),
                    'Repeat User',
                    'repeat.user@example.test',
                    true,
                    'Support login access grant',
                    'UserLogin.SupportGrant',
                    'Salesforce Support',
                    System.now().addDays(3),
                    'UserLogin',
                    'SupportGrant'
                ),
                buildGrant(
                    UserInfo.getUserId(),
                    'Repeat User',
                    'repeat.user@example.test',
                    true,
                    'Support login access grant',
                    'UserLogin.SupportGrant',
                    'Salesforce Support',
                    System.now().addDays(4),
                    'UserLogin',
                    'SupportGrant'
                ),
                buildGrant(
                    UserInfo.getUserId(),
                    'Second User',
                    'second.user@example.test',
                    true,
                    'Third-party login access grant',
                    'UserLogin.ThirdPartyLoginAccess',
                    'Partner Licence',
                    null,
                    'UserLogin',
                    'ThirdPartyLoginAccess'
                ),
                buildGrant(
                    UserInfo.getUserId(),
                    'Third User',
                    'third.user@example.test',
                    true,
                    'Licensed login access grant',
                    'UserLogin.GrantedByLicense',
                    'Partner Licence',
                    null,
                    'UserLogin',
                    'GrantedByLicense'
                ),
                buildGrant(
                    UserInfo.getUserId(),
                    'Fourth User',
                    'fourth.user@example.test',
                    true,
                    'Support login access grant',
                    'UserLogin.SupportGrant',
                    'Salesforce Support',
                    null,
                    'UserLogin',
                    'SupportGrant'
                ),
                buildGrant(
                    UserInfo.getUserId(),
                    'Fifth User',
                    'fifth.user@example.test',
                    true,
                    'Support login access grant',
                    'UserLogin.SupportGrant',
                    'Salesforce Support',
                    null,
                    'UserLogin',
                    'SupportGrant'
                )
            };

            Test.startTest();
            LoginAccessScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'login_access.%'
                WITH USER_MODE
            ];

            System.assertEquals(
                1001,
                getMetricValue(metrics, 'login_access.checked_count')
            );
            System.assertEquals(
                6,
                getMetricValue(metrics, 'login_access.grant_count')
            );
            System.assertEquals(
                5,
                getMetricValue(metrics, 'login_access.active_user_grant_count')
            );
            System.assertEquals(
                6,
                getMetricValue(metrics, 'login_access.review_required_count')
            );

            List<Security_Finding__c> findings = [
                SELECT Title__c, Severity__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(1, findings.size());
            System.assertEquals(
                'Active login access grants require review',
                findings[0].Title__c
            );
            System.assertEquals('High', findings[0].Severity__c);

            List<Security_Scan_Detail__c> details = [
                SELECT MetricKey__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(
                SecurityObservatoryExposurePolicy.getRetainedRowLimit(1000),
                details.size()
            );
            System.assertEquals(
                SecurityObservatoryExposurePolicy.getRetainedRowLimit(1000),
                countDetailsForMetric(details, 'login_access.checked_count')
            );
            System.assertEquals(
                0,
                countDetailsForMetric(details, 'login_access.grant_count')
            );
            System.assertEquals(
                0,
                countDetailsForMetric(
                    details,
                    'login_access.active_user_grant_count'
                )
            );
            System.assertEquals(
                0,
                countDetailsForMetric(
                    details,
                    'login_access.review_required_count'
                )
            );
        }
    }

    @IsTest
    static void scanHandlesNullInjectedSourceChecksAndSanitisesGrantFallbacks() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            LoginAccessScanner.LoginAccessGrantRecord blankGrant = buildGrant(
                UserInfo.getUserId(),
                ' ',
                '\n',
                true,
                ' ',
                repeatChunk('grant-source-', 30),
                null,
                null,
                ' ',
                null
            );

            LoginAccessScanner.testSourceChecks = null;
            LoginAccessScanner.testGrantRecords = new List<LoginAccessScanner.LoginAccessGrantRecord>{
                blankGrant
            };

            Test.startTest();
            LoginAccessScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'login_access.%'
                WITH USER_MODE
            ];

            System.assertEquals(
                0,
                getMetricValue(metrics, 'login_access.checked_count')
            );
            System.assertEquals(
                1,
                getMetricValue(metrics, 'login_access.grant_count')
            );
            System.assertEquals(
                1,
                getMetricValue(metrics, 'login_access.active_user_grant_count')
            );
            System.assertEquals(
                1,
                getMetricValue(metrics, 'login_access.review_required_count')
            );

            List<Security_Finding__c> findings = [
                SELECT Title__c, Severity__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                ORDER BY Title__c
            ];

            System.assertEquals(2, findings.size());
            System.assertEquals(
                'Active login access grants require review',
                findings[0].Title__c
            );
            System.assertEquals(
                'Login access visibility not exposed through current API',
                findings[1].Title__c
            );

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    SubjectName__c,
                    SubjectUsername__c,
                    SourceObjectApiName__c,
                    SourceRecordName__c,
                    Status__c,
                    Application__c,
                    LoginType__c,
                    ApiType__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            Security_Scan_Detail__c grantDetail = findDetail(
                details,
                'login_access.grant_count',
                'Unknown user'
            );
            System.assertEquals(
                'Unknown username',
                grantDetail.SubjectUsername__c
            );
            System.assertEquals(
                'UserLogin',
                grantDetail.SourceObjectApiName__c
            );
            System.assertEquals(
                'Login access grant',
                grantDetail.SourceRecordName__c
            );
            System.assertEquals('Login access grant', grantDetail.Status__c);
            System.assertEquals(null, grantDetail.LoginType__c);
            System.assertEquals(null, grantDetail.ApiType__c);
            System.assert(grantDetail.Application__c.endsWith('... [trimmed]'));

            Security_Scan_Detail__c activeUserDetail = findDetail(
                details,
                'login_access.active_user_grant_count',
                'Unknown user'
            );
            System.assertEquals(
                'Unknown username',
                activeUserDetail.SubjectUsername__c
            );
        }
    }

    @IsTest
    static void scanHandlesNullInjectedGrantCollectionAndSanitisesSourceCheckFallbacks() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            LoginAccessScanner.testSourceChecks = new List<LoginAccessScanner.LoginAccessSourceCheck>{
                buildSourceCheck('blank_source', ' ', ' ', ' ', 0, false, null),
                buildSourceCheck(
                    'long_note_source',
                    'Long Note Source',
                    'UserLogin',
                    'Unavailable',
                    0,
                    false,
                    repeatChunk('visibility-note-', 25)
                )
            };
            LoginAccessScanner.testGrantRecords = null;

            Test.startTest();
            LoginAccessScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'login_access.%'
                WITH USER_MODE
            ];

            System.assertEquals(1, metrics.size());
            System.assertEquals(
                2,
                getMetricValue(metrics, 'login_access.checked_count')
            );
            System.assertEquals(
                null,
                getMetricValue(metrics, 'login_access.grant_count')
            );
            System.assertEquals(
                null,
                getMetricValue(metrics, 'login_access.active_user_grant_count')
            );
            System.assertEquals(
                null,
                getMetricValue(metrics, 'login_access.review_required_count')
            );

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    SubjectName__c,
                    SubjectUsername__c,
                    SourceObjectApiName__c,
                    SourceRecordName__c,
                    Status__c,
                    Application__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            Security_Scan_Detail__c blankSourceDetail = findDetail(
                details,
                'login_access.checked_count',
                'Login access source'
            );
            System.assertEquals(
                'Not captured',
                blankSourceDetail.SubjectUsername__c
            );
            System.assertEquals(
                'Not captured',
                blankSourceDetail.SourceObjectApiName__c
            );
            System.assertEquals(
                'Login access source',
                blankSourceDetail.SourceRecordName__c
            );
            System.assertEquals('Unknown', blankSourceDetail.Status__c);
            System.assertEquals(null, blankSourceDetail.Application__c);

            Security_Scan_Detail__c longNoteDetail = findDetail(
                details,
                'login_access.checked_count',
                'Long Note Source'
            );
            System.assert(
                longNoteDetail.Application__c.endsWith('... [trimmed]')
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
                LoginAccessScanner.scan(null);
            } catch (LoginAccessScanner.LoginAccessScannerException expectedException) {
                exceptionThrown = true;
            }
            Test.stopTest();

            System.assertEquals(true, exceptionThrown);
        }
    }

    private class StubDiscoveryGateway extends LoginAccessScanner.DiscoveryGateway {
        Set<String> availableObjects = new Set<String>();
        Map<String, Set<String>> fieldNamesByObject = new Map<String, Set<String>>();
        Integer sourceCount = 0;
        Boolean failSourceCount = false;
        Boolean failRowQuery = false;
        Integer userQueryCount = 0;
        List<LoginAccessScanner.DiscoveryRow> rows = new List<LoginAccessScanner.DiscoveryRow>();
        Map<Id, User> usersById = new Map<Id, User>();

        protected override Boolean isObjectAvailable(String objectApiName) {
            return availableObjects.contains(objectApiName);
        }

        protected override Set<String> getFieldNames(String objectApiName) {
            return fieldNamesByObject.containsKey(objectApiName)
                ? new Set<String>(fieldNamesByObject.get(objectApiName))
                : new Set<String>();
        }

        protected override Integer querySourceCount(String queryText) {
            if (failSourceCount) {
                throw new LoginAccessScanner.LoginAccessScannerException(
                    ('raw-access-token ' + SecurityIpTestInputs.IPV4)
                );
            }

            return sourceCount;
        }

        protected override List<LoginAccessScanner.DiscoveryRow> queryRows(
            String queryText,
            List<String> selectedFields
        ) {
            if (failRowQuery) {
                throw new LoginAccessScanner.LoginAccessScannerException(
                    ('raw-access-token ' + SecurityIpTestInputs.IPV4)
                );
            }

            System.assert(queryText.contains('FROM UserLogin'));
            System.assert(selectedFields.contains('UserId'));
            return new List<LoginAccessScanner.DiscoveryRow>(rows);
        }

        protected override Map<Id, User> queryUsers(Set<Id> userIds) {
            userQueryCount++;
            Map<Id, User> result = new Map<Id, User>();

            for (Id userId : userIds) {
                if (usersById.containsKey(userId)) {
                    result.put(userId, usersById.get(userId));
                }
            }

            return result;
        }
    }

    private static LoginAccessScanner.DiscoveryRow buildDiscoveryRow(
        Object userId
    ) {
        LoginAccessScanner.DiscoveryRow row = new LoginAccessScanner.DiscoveryRow();
        row.values.put('UserId', userId);
        return row;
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
        scan.CorrelationId__c = 'LOGIN-ACCESS-TEST';
        scan.Summary__c = 'Login access scan test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static LoginAccessScanner.LoginAccessSourceCheck buildSourceCheck(
        String sourceKey,
        String sourceLabel,
        String sourceObjectApiName,
        String status,
        Integer recordCount,
        Boolean grantSurfaceAvailable
    ) {
        return buildSourceCheck(
            sourceKey,
            sourceLabel,
            sourceObjectApiName,
            status,
            recordCount,
            grantSurfaceAvailable,
            'Test source check.'
        );
    }

    private static LoginAccessScanner.LoginAccessSourceCheck buildSourceCheck(
        String sourceKey,
        String sourceLabel,
        String sourceObjectApiName,
        String status,
        Integer recordCount,
        Boolean grantSurfaceAvailable,
        String note
    ) {
        LoginAccessScanner.LoginAccessSourceCheck check = new LoginAccessScanner.LoginAccessSourceCheck();
        check.sourceKey = sourceKey;
        check.sourceLabel = sourceLabel;
        check.sourceObjectApiName = sourceObjectApiName;
        check.status = status;
        check.recordCount = recordCount;
        check.note = note;
        check.grantSurfaceAvailable = grantSurfaceAvailable;
        return check;
    }

    private static LoginAccessScanner.LoginAccessGrantRecord buildGrant(
        String name,
        String username,
        Boolean isActive,
        String grantType,
        String grantSource,
        String grantedByLicense,
        Datetime expiresAt,
        String sourceObjectApiName,
        String sourceFieldName
    ) {
        return buildGrant(
            null,
            name,
            username,
            isActive,
            grantType,
            grantSource,
            grantedByLicense,
            expiresAt,
            sourceObjectApiName,
            sourceFieldName
        );
    }

    private static LoginAccessScanner.LoginAccessGrantRecord buildGrant(
        Id userId,
        String name,
        String username,
        Boolean isActive,
        String grantType,
        String grantSource,
        String grantedByLicense,
        Datetime expiresAt,
        String sourceObjectApiName,
        String sourceFieldName
    ) {
        LoginAccessScanner.LoginAccessGrantRecord record = new LoginAccessScanner.LoginAccessGrantRecord();
        record.userId = userId;
        record.name = name;
        record.username = username;
        record.isActive = isActive;
        record.grantType = grantType;
        record.grantSource = grantSource;
        record.grantedByLicense = grantedByLicense;
        record.expiresAt = expiresAt;
        record.sourceObjectApiName = sourceObjectApiName;
        record.sourceFieldName = sourceFieldName;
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

    private static Decimal getMetricValue(
        List<Security_Metric__c> metrics,
        String metricKey
    ) {
        for (Security_Metric__c metric : metrics) {
            if (metric.MetricKey__c == metricKey) {
                return metric.NumberValue__c;
            }
        }

        return null;
    }

    private static String repeatChunk(String chunk, Integer count) {
        String value = '';

        for (Integer index = 0; index < count; index++) {
            value += chunk;
        }

        return value;
    }
    @IsTest
    static void aggregateFindingKeyIsStableAcrossScanDates() {
        System.assertEquals(
            LoginAccessScanner.buildAggregateFindingKey('login_access.risk', Date.newInstance(2026, 9, 28)),
            LoginAccessScanner.buildAggregateFindingKey('login_access.risk', Date.newInstance(2026, 9, 29))
        );
    }

}
