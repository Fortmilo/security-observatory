@IsTest
private class AuthSessionScannerTest {
    @IsTest
    static void sourceInputsExcludeBothIpFamiliesFromPersistenceAndController() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('ippair');
        User inactive = SecurityObservatoryTestAccess.createAdminUser('ipoff');
        inactive.IsActive = false;
        update inactive;
        System.runAs(admin) {
            Security_Scan__c scan = createScan('REQ049D-AuthSession');
            scan.EffectiveEvidenceLevel__c = 'Everything';
            update scan;
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider original = applyProviderForExposure(
                'Everything'
            );
            AuthSessionScanner.testSourceSessions = new List<AuthSession>();
            for (
                String address : new List<String>{
                    SecurityIpTestInputs.IPV4,
                    SecurityIpTestInputs.IPV6
                }
            ) {
                AuthSession input = (AuthSession) JSON.deserialize(
                    JSON.serialize(
                        new Map<String, Object>{
                            'UsersId' => inactive.Id,
                            'SourceIp' => address,
                            'UserType' => 'Standard',
                            'SessionType' => 'API',
                            'SessionSecurityLevel' => 'LOW',
                            'LoginType' => 'External ' +
                            SecurityIpTestInputs.pair(),
                            'CreatedDate' => System.now(),
                            'LastModifiedDate' => System.now(),
                            'NumSecondsValid' => 3600,
                            'IsCurrent' => true
                        }
                    ),
                    AuthSession.class
                );
                System.assertEquals(
                    address,
                    input.SourceIp,
                    'Deliberate source input must exercise the mapper.'
                );
                AuthSessionScanner.testSourceSessions.add(input);
            }
            try {
                Test.startTest();
                AuthSessionScanner.scan(scan.Id);
                Test.stopTest();
                List<Security_Metric__c> metrics = [
                    SELECT
                        MetricKey__c,
                        MetricLabel__c,
                        Evidence__c,
                        Recommendation__c,
                        NumberValue__c
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                List<Security_Finding__c> findings = [
                    SELECT
                        Title__c,
                        SourceRecordName__c,
                        Evidence__c,
                        Recommendation__c,
                        Review_Notes__c
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                List<Security_Scan_Detail__c> details = [
                    SELECT
                        SourceRecordName__c,
                        Evidence__c,
                        Recommendation__c,
                        Status__c,
                        Application__c,
                        Browser__c,
                        Platform__c,
                        LoginType__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                System.assert(
                    !metrics.isEmpty(),
                    'A populated metric output is required.'
                );
                System.assert(
                    !details.isEmpty(),
                    'A populated detail output is required.'
                );
                SecurityIpTestInputs.assertAbsent(metrics);
                SecurityIpTestInputs.assertAbsent(findings);
                SecurityIpTestInputs.assertAbsent(details);
                SecurityIpTestInputs.assertAbsent(
                    [
                        SELECT Summary__c, SourceOrgName__c
                        FROM Security_Scan__c
                        WHERE Id = :scan.Id
                        WITH USER_MODE
                    ]
                );
                Decimal externalCount;
                for (Security_Metric__c metric : metrics) {
                    if (metric.MetricKey__c == 'sessions.external_source_count')
                        externalCount = metric.NumberValue__c;
                }
                System.assertEquals(
                    2,
                    externalCount,
                    'Both input families retain only External classification.'
                );
                SecurityObservatoryController.DashboardResponse dashboard = SecurityObservatoryController.getDashboardByScanId(
                    scan.Id
                );
                System.assertNotEquals(null, dashboard.latestScan);
                SecurityIpTestInputs.assertAbsent(dashboard);
                SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryController.getMetricDetailsPage(
                    scan.Id,
                    'sessions.inactive_user_current_session_count',
                    null,
                    null,
                    50
                );
                System.assert(
                    !page.rows.isEmpty(),
                    'The actual detail DTO must contain evidence.'
                );
                SecurityIpTestInputs.assertAbsent(page);
            } finally {
                AuthSessionScanner.testSourceSessions = null;
                restoreProvider(original);
            }
        }
    }

    @IsTest
    static void nullScanIdThrowsException() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Boolean exceptionThrown = false;

            Test.startTest();
            try {
                AuthSessionScanner.scan(null);
            } catch (AuthSessionScanner.AuthSessionScannerException ex) {
                exceptionThrown = true;
                System.assert(
                    ex.getMessage().contains('Security Scan Id is required')
                );
            }
            Test.stopTest();

            System.assertEquals(true, exceptionThrown);
        }
    }

    @IsTest
    static void scanCreatesSessionMetrics() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-AUTH-SESSION');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'Everything'
            );

            AuthSessionScanner.testSessionRecords = new List<AuthSessionScanner.SessionRecord>{
                buildSession(
                    UserInfo.getUserId(),
                    'Current User',
                    UserInfo.getUserName(),
                    true,
                    true,
                    'Standard',
                    SecurityIpTestInputs.IPV6,
                    'Aura',
                    'STANDARD',
                    'SAML Idp Initiated SSO',
                    7200
                ),
                buildSession(
                    UserInfo.getUserId(),
                    'Current User',
                    UserInfo.getUserName(),
                    true,
                    true,
                    'Standard',
                    'Salesforce.com IP',
                    'API',
                    'LOW',
                    'Application',
                    7200
                ),
                buildSession(
                    UserInfo.getUserId(),
                    'Current User',
                    UserInfo.getUserName(),
                    true,
                    true,
                    'Standard',
                    '::',
                    'Oauth2',
                    'STANDARD',
                    'Remote Access 2.0',
                    3600
                )
            };

            try {
                Test.startTest();
                AuthSessionScanner.scan(scan.Id);
                Test.stopTest();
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

            System.assertEquals(11, metricsByKey.size());
            System.assertEquals(3, metricsByKey.get('sessions.active_count'));
            System.assertEquals(
                1,
                metricsByKey.get('sessions.unique_user_count')
            );
            System.assertEquals(
                1,
                metricsByKey.get('sessions.low_security_count')
            );
            System.assertEquals(
                2,
                metricsByKey.get('sessions.standard_security_count')
            );
            System.assertEquals(1, metricsByKey.get('sessions.oauth_count'));
            System.assertEquals(1, metricsByKey.get('sessions.api_count'));
            System.assertEquals(1, metricsByKey.get('sessions.aura_count'));
            System.assertEquals(
                1,
                metricsByKey.get('sessions.unknown_source_count')
            );
            System.assertEquals(
                1,
                metricsByKey.get('sessions.salesforce_ip_count')
            );
            System.assertEquals(
                1,
                metricsByKey.get('sessions.external_source_count')
            );
            System.assertEquals(
                0,
                metricsByKey.get('sessions.inactive_user_current_session_count')
            );
            String serialisedMetrics = JSON.serialize(metricsByKey);
            System.assertEquals(
                false,
                serialisedMetrics.contains(SecurityIpTestInputs.IPV6)
            );
            System.assertEquals(
                false,
                serialisedMetrics.contains(SecurityIpTestInputs.IPV4)
            );
        }
    }

    @IsTest
    static void scanWithNoSessionsCreatesZeroMetrics() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-AUTH-SESSION-ZERO');
            AuthSessionScanner.testSessionRecords = new List<AuthSessionScanner.SessionRecord>();

            Test.startTest();
            AuthSessionScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(11, metrics.size());

            for (Security_Metric__c metricRecord : metrics) {
                System.assertEquals(0, metricRecord.NumberValue__c);
            }
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );

            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND Severity__c = 'Critical'
                ],
                'No-risk session scan should not create critical findings.'
            );
        }
    }

    @IsTest
    static void scanCanUseVisibleAuthSessionsWithoutInjectedRecords() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-AUTH-SESSION-COLLECT');
            AuthSessionScanner.testSessionRecords = null;

            Test.startTest();
            AuthSessionScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                11,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
        }
    }

    @IsTest
    static void inactiveUserCurrentSessionCreatesCriticalFindingAndSafeDetails() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-AUTH-SESSION-OFFBOARDING');

            AuthSessionScanner.testSessionRecords = new List<AuthSessionScanner.SessionRecord>{
                buildSession(
                    null,
                    'Inactive User',
                    'inactive@example.test',
                    false,
                    true,
                    'Standard',
                    SecurityIpTestInputs.IPV4,
                    'Oauth2',
                    'STANDARD',
                    'Remote Access 2.0',
                    3600
                ),
                buildSession(
                    null,
                    'Inactive User',
                    'inactive@example.test',
                    false,
                    true,
                    'Standard',
                    SecurityIpTestInputs.IPV4,
                    'API',
                    'STANDARD',
                    'Application',
                    1800
                ),
                buildSession(
                    UserInfo.getUserId(),
                    'Current User',
                    UserInfo.getUserName(),
                    true,
                    true,
                    'Standard',
                    SecurityIpTestInputs.IPV4,
                    'Aura',
                    'STANDARD',
                    'SAML Idp Initiated SSO',
                    7200
                ),
                buildSession(
                    null,
                    'Inactive Old Session',
                    'inactive-old@example.test',
                    false,
                    false,
                    'Standard',
                    SecurityIpTestInputs.IPV4,
                    'API',
                    'STANDARD',
                    'Application',
                    7200
                )
            };

            Test.startTest();
            AuthSessionScanner.scan(scan.Id);
            Test.stopTest();

            Security_Metric__c metricRecord = [
                SELECT MetricLabel__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'sessions.inactive_user_current_session_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(
                'Inactive Users With Current Sessions',
                metricRecord.MetricLabel__c
            );
            System.assertEquals(1, metricRecord.NumberValue__c);
            System.assertEquals('Critical', metricRecord.Severity__c);

            Security_Finding__c findingRecord = [
                SELECT
                    Title__c,
                    Category__c,
                    Severity__c,
                    SourceObjectApiName__c,
                    Evidence__c,
                    Recommendation__c,
                    SensitiveDataRedacted__c,
                    SecurityRelevant__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(
                'Inactive user has current session',
                findingRecord.Title__c
            );
            System.assertEquals('Session', findingRecord.Category__c);
            System.assertEquals('Critical', findingRecord.Severity__c);
            System.assertEquals(
                'AuthSession',
                findingRecord.SourceObjectApiName__c
            );
            System.assert(
                findingRecord.Evidence__c.contains(
                    'Session identifiers and raw IP addresses are not stored'
                )
            );
            System.assert(
                findingRecord.Recommendation__c.contains(
                    'manually revoke where appropriate'
                )
            );
            System.assertEquals(true, findingRecord.SensitiveDataRedacted__c);
            System.assertEquals(true, findingRecord.SecurityRelevant__c);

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
                    Status__c,
                    LastObservedAt__c,
                    Count__c,
                    Application__c,
                    LoginType__c,
                    Evidence__c,
                    SensitiveDataRedacted__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'sessions.inactive_user_current_session_count'
                WITH USER_MODE
            ];

            System.assertEquals(
                1,
                detailRows.size(),
                'Retained detail must use the same distinct-user grain as the metric.'
            );
            System.assertEquals(
                'Inactive User Current Session',
                detailRows[0].DetailType__c
            );
            System.assertEquals(
                'sessions.inactive_user_current_session_count',
                detailRows[0].MetricKey__c
            );
            System.assertEquals('Inactive User', detailRows[0].SubjectName__c);
            System.assertEquals(
                'inactive@example.test',
                detailRows[0].SubjectUsername__c
            );
            System.assertEquals(false, detailRows[0].UserActive__c);
            System.assertEquals(
                'AuthSession',
                detailRows[0].SourceObjectApiName__c
            );
            System.assertEquals(
                null,
                detailRows[0].SourceRecordId__c,
                'AuthSession Id must not be stored in detail rows.'
            );
            System.assertEquals('Current session', detailRows[0].Status__c);
            System.assertEquals(Decimal.valueOf(3600), detailRows[0].Count__c);
            System.assertEquals('Oauth2', detailRows[0].Application__c);
            System.assertEquals(
                'Remote Access 2.0',
                detailRows[0].LoginType__c
            );
            System.assertEquals(true, detailRows[0].SensitiveDataRedacted__c);
            System.assert(
                detailRows[0]
                    .Evidence__c.contains(
                        'Session identifiers and raw IP addresses are not stored'
                    )
            );
            System.assert(
                !detailRows[0].Evidence__c.contains(SecurityIpTestInputs.IPV4),
                'Raw IP values must not be stored.'
            );
            System.assert(!detailRows[0].Evidence__c.contains('sessionId'));
        }
    }

    @IsTest
    static void topIssuesKeepsSummaryMetricsAndHighRiskSessionEvidence() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-AUTH-SESSION-TOP-ISSUES');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'TopIssues'
            );

            AuthSessionScanner.testSessionRecords = new List<AuthSessionScanner.SessionRecord>{
                buildSession(
                    null,
                    'Inactive User',
                    'inactive@example.test',
                    false,
                    true,
                    'Standard',
                    SecurityIpTestInputs.IPV4,
                    'Oauth2',
                    'STANDARD',
                    'Remote Access 2.0',
                    3600
                ),
                buildSession(
                    UserInfo.getUserId(),
                    'Current User',
                    UserInfo.getUserName(),
                    true,
                    true,
                    'Standard',
                    SecurityIpTestInputs.IPV4,
                    'Aura',
                    'STANDARD',
                    'SAML Idp Initiated SSO',
                    7200
                )
            };

            try {
                Test.startTest();
                AuthSessionScanner.scan(scan.Id);
                Test.stopTest();
            } finally {
                restoreProvider(originalProvider);
            }

            System.assertEquals(
                11,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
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
                        AND Severity__c = 'Critical'
                    WITH USER_MODE
                ]
            );

            List<Security_Scan_Detail__c> detailRows = [
                SELECT Evidence__c, SourceRecordId__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'sessions.inactive_user_current_session_count'
                WITH USER_MODE
            ];

            System.assertEquals(1, detailRows.size());
            System.assertEquals(null, detailRows[0].SourceRecordId__c);
            System.assert(
                !detailRows[0].Evidence__c.contains(SecurityIpTestInputs.IPV4)
            );
            System.assert(!detailRows[0].Evidence__c.contains('sessionId'));
        }
    }

    @IsTest
    static void aggregateFindingKeyIsStableAcrossScanDates() {
        User admin = SecurityObservatoryTestAccess.createAdminUser(
            'sessionkey'
        );
        User inactive = SecurityObservatoryTestAccess.createAdminUser(
            'sessionoff'
        );
        inactive.IsActive = false;
        update inactive;
        System.runAs(admin) {
            Security_Scan__c firstScan = createScan('SESSION-STABLE-KEY-1');
            Security_Scan__c secondScan = createScan('SESSION-STABLE-KEY-2');
            firstScan.ScanDate__c = Date.today().addDays(-2);
            secondScan.ScanDate__c = Date.today().addDays(-1);
            SecurityObservatoryTestAccess.updateRecord(firstScan);
            SecurityObservatoryTestAccess.updateRecord(secondScan);

            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'Everything'
            );
            List<AuthSessionScanner.SessionRecord> originalRecords = AuthSessionScanner.testSessionRecords;
            AuthSessionScanner.testSessionRecords = new List<AuthSessionScanner.SessionRecord>{
                buildSession(
                    inactive.Id,
                    'Inactive User',
                    inactive.Username,
                    false,
                    true,
                    'Standard',
                    null,
                    'API',
                    'STANDARD',
                    'Remote Access 2.0',
                    3600
                )
            };
            try {
                AuthSessionScanner.scan(firstScan.Id);
                AuthSessionScanner.scan(secondScan.Id);
            } finally {
                AuthSessionScanner.testSessionRecords = originalRecords;
                restoreProvider(originalProvider);
            }

            List<Security_Finding__c> findings = [
                SELECT FindingKey__c, FindingFingerprint__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c IN :new Set<Id>{
                        firstScan.Id,
                        secondScan.Id
                    }
                WITH USER_MODE
                ORDER BY SecurityScan__c
            ];
            System.assertEquals(2, findings.size());
            System.assertEquals(
                findings[0].FindingKey__c,
                findings[1].FindingKey__c
            );
            System.assertEquals(
                findings[0].FindingFingerprint__c,
                findings[1].FindingFingerprint__c
            );
            System.assertEquals(
                'sessions.inactive_user_current_session:' +
                EncodingUtil.convertToHex(
                        Crypto.generateDigest(
                            'SHA-256',
                            Blob.valueOf(
                                'sessions.inactive_user_current_session'
                            )
                        )
                    )
                    .left(24),
                findings[0].FindingKey__c
            );
        }
    }

    @IsTest
    static void balancedKeepsSafeSupportingInactiveSessionDetail() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-AUTH-SESSION-BALANCED');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'Balanced'
            );

            AuthSessionScanner.testSessionRecords = new List<AuthSessionScanner.SessionRecord>{
                buildSession(
                    null,
                    'Inactive User',
                    'inactive@example.test',
                    false,
                    true,
                    'Standard',
                    SecurityIpTestInputs.IPV4,
                    'API',
                    'STANDARD',
                    'Application',
                    1800
                )
            };

            try {
                Test.startTest();
                AuthSessionScanner.scan(scan.Id);
                Test.stopTest();
            } finally {
                restoreProvider(originalProvider);
            }

            Security_Scan_Detail__c detailRow = [
                SELECT
                    DetailType__c,
                    Application__c,
                    LoginType__c,
                    Evidence__c,
                    SensitiveDataRedacted__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'sessions.inactive_user_current_session_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(
                'Inactive User Current Session',
                detailRow.DetailType__c
            );
            System.assertEquals('API', detailRow.Application__c);
            System.assertEquals('Application', detailRow.LoginType__c);
            System.assertEquals(true, detailRow.SensitiveDataRedacted__c);
            System.assert(
                !detailRow.Evidence__c.contains(SecurityIpTestInputs.IPV4)
            );
            System.assert(!detailRow.Evidence__c.contains('sessionId'));
        }
    }

    @IsTest
    static void invalidExposureFallsBackToTopIssuesForSessionStorage() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-AUTH-SESSION-FALLBACK');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'Nope'
            );

            AuthSessionScanner.testSessionRecords = new List<AuthSessionScanner.SessionRecord>{
                buildSession(
                    null,
                    'Inactive User',
                    'inactive@example.test',
                    false,
                    true,
                    'Standard',
                    SecurityIpTestInputs.IPV4,
                    'Oauth2',
                    'STANDARD',
                    'Remote Access 2.0',
                    3600
                )
            };

            try {
                Test.startTest();
                AuthSessionScanner.scan(scan.Id);
                Test.stopTest();
            } finally {
                restoreProvider(originalProvider);
            }

            System.assertEquals(
                11,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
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

    private static SecurityObservatoryExposurePolicy.ExposureSettingsProvider applyProviderForExposure(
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

    @IsTest
    static void capacityTrimKeepsAggregateFindingAndExactMetrics() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('acap');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('SEC-AUTH-CAPACITY');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider original = applyProviderForExposure(
                'Everything'
            );
            AuthSessionScanner.testSessionRecords = new List<AuthSessionScanner.SessionRecord>{
                buildSession(
                    null,
                    'Inactive One',
                    'one@example.test',
                    false,
                    true,
                    'Standard',
                    null,
                    'API',
                    'STANDARD',
                    'Application',
                    3600
                ),
                buildSession(
                    null,
                    'Inactive Two',
                    'two@example.test',
                    false,
                    true,
                    'Standard',
                    null,
                    'API',
                    'STANDARD',
                    'Application',
                    3600
                )
            };
            Test.startTest();
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                Limits.getLimitDmlRows() -
                Limits.getDmlRows() -
                13;
            try {
                AuthSessionScanner.scan(scan.Id);
            } finally {
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
                AuthSessionScanner.testSessionRecords = null;
                restoreProvider(original);
            }
            Test.stopTest();
            System.assertEquals(
                11,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                1,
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
                        AND SourceObjectApiName__c = 'AuthSession'
                ]
            );
            Security_Scan_Detail__c coverage = [
                SELECT Count__c, Evidence__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND ApiType__c = 'capacity_truncated'
                LIMIT 1
            ];
            System.assertEquals(0, coverage.Count__c);
            System.assert(
                coverage.Evidence__c.contains('omitted optional rows=4')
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
    static void retainsCanonicalEventsAndOneDistinctUserWithSafeCategorySupport() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('s2grain');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('SESSION-EVIDENCE-GRAINS');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider original = applyProviderForExposure(
                'Everything'
            );
            AuthSessionScanner.testSessionRecords = sessionEvidenceFixture(
                admin.Id
            );
            try {
                Test.startTest();
                AuthSessionScanner.scan(scan.Id);
                Test.stopTest();
                List<Security_Scan_Detail__c> rows = readSessionEvidence(
                    scan.Id
                );
                System.assertEquals(
                    5,
                    rows.size(),
                    'Three events, one distinct user and one targeted inactive user.'
                );
                assertSessionCategorySupport(rows);
                Integer events = 0;
                Integer users = 0;
                for (Security_Scan_Detail__c row : rows) {
                    System.assertEquals(null, row.SourceRecordId__c);
                    System.assertEquals(true, row.SensitiveDataRedacted__c);
                    if (row.DetailType__c == 'Session Event')
                        events++;
                    if (row.DetailType__c == 'User With Active Sessions') {
                        users++;
                        System.assertEquals(admin.Id, row.SubjectUser__c);
                        System.assertEquals(3, row.Count__c);
                    }
                }
                System.assertEquals(3, events);
                System.assertEquals(1, users);
                SecurityIpTestInputs.assertAbsent(rows);
                System.assert(!JSON.serialize(rows).contains('SourceIp'));
                System.assert(!JSON.serialize(rows).contains('sessionId'));
            } finally {
                AuthSessionScanner.testSessionRecords = null;
                restoreProvider(original);
            }
        }
    }

    @IsTest
    static void sharedRetentionCapPreservesLateCategoriesDeterministically() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('s2cap');
        System.runAs(admin) {
            // Identical safe event context must still yield distinct event rows.
            List<AuthSessionScanner.SessionRecord> sessions = new List<AuthSessionScanner.SessionRecord>();
            AuthSessionScanner.SessionRecord ordinary = sessionEvidenceFixture(
                admin.Id
            )[0];
            for (Integer index = 0; index < 1002; index++)
                sessions.add(ordinary);
            sessions.add(sessionEvidenceFixture(admin.Id)[1]);
            sessions.add(sessionEvidenceFixture(admin.Id)[2]);
            AuthSessionScanner.testSessionRecords = sessions;
            try {
                for (
                    String level : new List<String>{
                        'TopIssues',
                        'Balanced',
                        'Everything'
                    }
                ) {
                    SecurityObservatoryExposurePolicy.ExposureSettingsProvider original = applyProviderForExposure(
                        level
                    );
                    try {
                        Security_Scan__c scan = createScan(
                            'SESSION-SHARED-CAP-' + level
                        );
                        AuthSessionScanner.scan(scan.Id);
                        List<Security_Scan_Detail__c> rows = readSessionEvidence(
                            scan.Id
                        );
                        System.assertEquals(
                            level == 'TopIssues' ? 25 : 1000,
                            rows.size()
                        );
                        assertSessionCategorySupport(rows);
                        if (level == 'TopIssues') {
                            Security_Scan__c repeatScan = createScan(
                                'SESSION-SHARED-CAP-REPEAT'
                            );
                            AuthSessionScanner.scan(repeatScan.Id);
                            System.assertEquals(
                                sessionEvidenceSignature(rows),
                                sessionEvidenceSignature(
                                    readSessionEvidence(repeatScan.Id)
                                ),
                                'The same ordered source population must retain the same safe evidence.'
                            );
                        }
                        Set<String> keys = new Set<String>();
                        for (Security_Scan_Detail__c row : rows)
                            keys.add(row.DetailKey__c);
                        System.assertEquals(
                            rows.size(),
                            keys.size(),
                            'Repeated events cannot collapse into a shared detail key.'
                        );
                        System.assertEquals(
                            1004,
                            [
                                SELECT NumberValue__c
                                FROM Security_Metric__c
                                WHERE
                                    SecurityScan__c = :scan.Id
                                    AND MetricKey__c = 'sessions.active_count'
                                LIMIT 1
                            ]
                            .NumberValue__c
                        );
                    } finally {
                        restoreProvider(original);
                    }
                }
            } finally {
                AuthSessionScanner.testSessionRecords = null;
            }
        }
    }

    private static List<AuthSessionScanner.SessionRecord> sessionEvidenceFixture(
        Id userId
    ) {
        return new List<AuthSessionScanner.SessionRecord>{
            buildSession(
                userId,
                'Session User',
                'session.user@example.test',
                true,
                true,
                'Standard',
                SecurityIpTestInputs.IPV4,
                'API',
                'LOW',
                'Application',
                3600
            ),
            buildSession(
                userId,
                'Session User',
                'session.user@example.test',
                true,
                true,
                'Standard',
                'Salesforce.com IP',
                'Oauth2',
                'STANDARD',
                'Remote Access 2.0',
                7200
            ),
            buildSession(
                userId,
                'Session User',
                'session.user@example.test',
                false,
                true,
                'Standard',
                null,
                'Aura',
                'STANDARD',
                'Application',
                1800
            )
        };
    }

    private static List<Security_Scan_Detail__c> readSessionEvidence(
        Id scanId
    ) {
        return [
            SELECT
                DetailKey__c,
                MetricKey__c,
                DetailType__c,
                SubjectUser__c,
                SubjectName__c,
                SubjectUsername__c,
                UserActive__c,
                UserType__c,
                Application__c,
                ApiType__c,
                Platform__c,
                LoginType__c,
                Count__c,
                SourceRecordId__c,
                Evidence__c,
                SensitiveDataRedacted__c
            FROM Security_Scan_Detail__c
            WHERE SecurityScan__c = :scanId
            WITH USER_MODE
            ORDER BY Id
        ];
    }

    private static void assertSessionCategorySupport(
        List<Security_Scan_Detail__c> rows
    ) {
        Set<String> levels = new Set<String>();
        Set<String> types = new Set<String>();
        Set<String> sources = new Set<String>();
        Set<String> grains = new Set<String>();
        for (Security_Scan_Detail__c row : rows) {
            grains.add(row.MetricKey__c);
            if (row.DetailType__c == 'Session Event') {
                levels.add(row.ApiType__c);
                types.add(row.Application__c);
                sources.add(row.Platform__c);
            }
        }
        System.assertEquals(new Set<String>{ 'LOW', 'STANDARD' }, levels);
        System.assertEquals(new Set<String>{ 'API', 'Oauth2', 'Aura' }, types);
        System.assertEquals(
            new Set<String>{ 'External', 'Salesforce', 'Unknown' },
            sources
        );
        System.assertEquals(
            new Set<String>{
                'sessions.active_count',
                'sessions.unique_user_count',
                'sessions.inactive_user_current_session_count'
            },
            grains
        );
    }

    private static List<String> sessionEvidenceSignature(
        List<Security_Scan_Detail__c> rows
    ) {
        List<String> signatures = new List<String>();
        for (Security_Scan_Detail__c row : rows) {
            signatures.add(
                row.MetricKey__c +
                    '|' +
                    row.SubjectUsername__c +
                    '|' +
                    row.Application__c +
                    '|' +
                    row.ApiType__c +
                    '|' +
                    row.Platform__c +
                    '|' +
                    String.valueOf(row.Count__c)
            );
        }
        return signatures;
    }

    @IsTest
    static void queryRowBudgetSkipsSourceWithoutAuthoritativeZero() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('abzero');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('SEC-AUTH-ROW-ZERO');
            AuthSessionScanner.testSessionRecords = new List<AuthSessionScanner.SessionRecord>();
            // T=8 output trigger rows + 2 later headers + 12 Tooling rows.
            // R=23 gives floor((23-22-1)/2)=0.
            AuthSessionScanner.testRemainingQueryRowsOverride = 23;
            try {
                AuthSessionScanner.scan(scan.Id);
                System.assertEquals(
                    'capacity_truncated',
                    AuthSessionScanner.getSourceEvidenceReasonForCurrentScan()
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
                AuthSessionScanner.testSessionRecords = null;
                AuthSessionScanner.testRemainingQueryRowsOverride = null;
            }
        }
    }

    @IsTest
    static void queryRowBudgetDistinguishesExactAllowanceFromSentinel() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('abedge');
        System.runAs(admin) {
            AuthSessionScanner.SessionRecord one = new AuthSessionScanner.SessionRecord();
            one.userId = admin.Id;
            one.userActive = true;
            one.sessionType = 'API';
            one.sessionSecurityLevel = 'STANDARD';
            one.sourceIpClassification = 'Unknown';
            one.isCurrent = true;
            AuthSessionScanner.SessionRecord two = new AuthSessionScanner.SessionRecord();
            two.userId = admin.Id;
            two.userActive = true;
            two.sessionType = 'API';
            two.sessionSecurityLevel = 'STANDARD';
            two.sourceIpClassification = 'Unknown';
            two.isCurrent = true;
            // R=25 gives A=1, allowing two source rows as an N+1 probe.
            AuthSessionScanner.testRemainingQueryRowsOverride = 25;
            try {
                Security_Scan__c exact = createScan('SEC-AUTH-ROW-EXACT');
                AuthSessionScanner.testSessionRecords = new List<AuthSessionScanner.SessionRecord>{
                    one
                };
                AuthSessionScanner.scan(exact.Id);
                System.assertEquals(
                    null,
                    AuthSessionScanner.getSourceEvidenceReasonForCurrentScan()
                );

                Security_Scan__c overflow = createScan('SEC-AUTH-ROW-OVER');
                AuthSessionScanner.testSessionRecords = new List<AuthSessionScanner.SessionRecord>{
                    one,
                    two
                };
                AuthSessionScanner.scan(overflow.Id);
                System.assertEquals(
                    'capacity_truncated',
                    AuthSessionScanner.getSourceEvidenceReasonForCurrentScan()
                );
                System.assertEquals(
                    Decimal.valueOf('1'),
                    [
                        SELECT NumberValue__c
                        FROM Security_Metric__c
                        WHERE
                            SecurityScan__c = :overflow.Id
                            AND MetricKey__c = 'sessions.active_count'
                        LIMIT 1
                    ]
                    .NumberValue__c
                );
            } finally {
                AuthSessionScanner.testSessionRecords = null;
                AuthSessionScanner.testRemainingQueryRowsOverride = null;
            }
        }
    }

    @IsTest
    static void missingDependentUserFailsClosedWithoutSessionMetrics() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('abuser');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('SEC-AUTH-USER-MISSING');
            AuthSessionScanner.testRemainingQueryRowsOverride = 25;
            AuthSessionScanner.testSourceSessions = new List<AuthSession>{
                (AuthSession) JSON.deserialize(
                    JSON.serialize(
                        new Map<String, Object>{
                            'UsersId' => '005000000000000',
                            'UserType' => 'Standard',
                            'SessionType' => 'API',
                            'SessionSecurityLevel' => 'LOW',
                            'CreatedDate' => System.now(),
                            'LastModifiedDate' => System.now(),
                            'NumSecondsValid' => 3600,
                            'IsCurrent' => true
                        }
                    ),
                    AuthSession.class
                )
            };
            try {
                AuthSessionScanner.scan(scan.Id);
                System.assertEquals(
                    'capacity_truncated',
                    AuthSessionScanner.getSourceEvidenceReasonForCurrentScan()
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
                AuthSessionScanner.testSourceSessions = null;
                AuthSessionScanner.testRemainingQueryRowsOverride = null;
            }
        }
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
        scan.Summary__c = 'Test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static AuthSessionScanner.SessionRecord buildSession(
        Id userId,
        String displayName,
        String username,
        Boolean userActive,
        Boolean isCurrent,
        String userType,
        String sourceIp,
        String sessionType,
        String securityLevel,
        String loginType,
        Integer secondsValid
    ) {
        AuthSessionScanner.SessionRecord record = new AuthSessionScanner.SessionRecord();
        record.userId = userId;
        record.displayName = displayName;
        record.username = username;
        record.userActive = userActive;
        record.isCurrent = isCurrent;
        record.userType = userType;
        record.sourceIpClassification = AuthSessionScanner.classifySourceIp(
            sourceIp
        );
        record.sessionType = sessionType;
        record.sessionSecurityLevel = securityLevel;
        record.loginType = loginType;
        record.createdDate = System.now().addMinutes(-30);
        record.lastModifiedDate = System.now();
        record.numSecondsValid = secondsValid;
        return record;
    }
}
