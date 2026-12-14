@IsTest
private class HealthCheckScannerTest {
    private static List<String> recordedToolingEndpoints = new List<String>();

    @IsTest
    static void scanCreatesMetricsFindingsAndSafeDetailsFromToolingApi() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            HealthCheckScanner.forceAsyncCollectionForTest = false;
            Security_Scan__c scan = createScan('SEC-HEALTH-CHECK');
            Id scanSourceOrgId = getScanSourceOrgId(scan.Id);
            Test.setMock(
                HttpCalloutMock.class,
                new HealthCheckToolingMock('risks')
            );

            Test.startTest();
            HealthCheckScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );

            System.assertEquals(
                86,
                metricsByKey.get('healthcheck.score').NumberValue__c
            );
            System.assertEquals(
                'Health Check Score',
                metricsByKey.get('healthcheck.score').MetricLabel__c
            );
            System.assertEquals(
                'Overview',
                metricsByKey.get('healthcheck.score').Section__c
            );
            System.assertEquals(
                scanSourceOrgId,
                metricsByKey.get('healthcheck.score').Source_Org__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('healthcheck.risk_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('healthcheck.high_risk_count').NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('healthcheck.informational_review_count')
                    .NumberValue__c
            );
            System.assert(
                metricsByKey.get('healthcheck.score')
                    .Evidence__c.contains('HC_BASELINE_CONTEXT=STANDARD')
            );
            System.assert(
                metricsByKey.get('healthcheck.risk_count')
                    .Evidence__c.contains('HC_COUNT_SEMANTICS=NONCOMPLIANT_V2')
            );

            List<Security_Finding__c> findings = [
                SELECT
                    FindingKey__c,
                    Title__c,
                    Severity__c,
                    Evidence__c,
                    Recommendation__c,
                    SensitiveDataRedacted__c,
                    SourceObjectApiName__c,
                    SourceRecordName__c,
                    Evidence_Type__c,
                    Source_Org__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(
                2,
                findings.size(),
                'High and medium Health Check risk rows should create findings.'
            );

            Set<String> severities = new Set<String>();
            for (Security_Finding__c finding : findings) {
                severities.add(finding.Severity__c);
                System.assertEquals(true, finding.SensitiveDataRedacted__c);
                System.assertEquals(
                    'SecurityHealthCheckRisks',
                    finding.SourceObjectApiName__c
                );
                System.assertEquals(
                    SecurityEvidenceType.OBSERVED,
                    finding.Evidence_Type__c
                );
                System.assertEquals(scanSourceOrgId, finding.Source_Org__c);
                assertNoRawSensitiveValues(finding.Evidence__c);
                assertNoRawSensitiveValues(finding.Recommendation__c);
            }
            System.assert(severities.contains('High'));
            System.assert(severities.contains('Medium'));

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    SourceObjectApiName__c,
                    SourceRecordName__c,
                    Status__c,
                    ApiType__c,
                    Platform__c,
                    RiskLevel__c,
                    Evidence__c,
                    Recommendation__c,
                    SensitiveDataRedacted__c,
                    Evidence_Type__c,
                    Source_Org__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(
                3,
                details.size(),
                'All evaluated Health Check settings should retain safe details.'
            );

            for (Security_Scan_Detail__c detail : details) {
                if (detail.Status__c == 'Compliant') {
                    System.assertEquals(
                        'healthcheck.evaluated_settings',
                        detail.MetricKey__c
                    );
                    System.assertEquals(
                        'Health Check Setting Review',
                        detail.DetailType__c
                    );
                    System.assertEquals('Info', detail.RiskLevel__c);
                } else {
                    System.assertEquals(
                        'healthcheck.risk_count',
                        detail.MetricKey__c
                    );
                    System.assertEquals(
                        'Health Check Risk',
                        detail.DetailType__c
                    );
                }
                System.assertEquals(
                    'SecurityHealthCheckRisks',
                    detail.SourceObjectApiName__c
                );
                System.assertEquals(true, detail.SensitiveDataRedacted__c);
                System.assertEquals(
                    SecurityEvidenceType.OBSERVED,
                    detail.Evidence_Type__c
                );
                System.assertEquals(scanSourceOrgId, detail.Source_Org__c);
                assertNoRawSensitiveValues(detail.Platform__c);
                assertNoRawSensitiveValues(detail.Evidence__c);
                assertNoRawSensitiveValues(detail.Recommendation__c);
            }
        }
    }

    @IsTest
    static void scanParsesNumericScoreValue() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            HealthCheckScanner.forceAsyncCollectionForTest = false;
            Security_Scan__c scan = createScan('SEC-HEALTH-CHECK-NUMERIC');
            Test.setMock(
                HttpCalloutMock.class,
                new HealthCheckToolingMock('numeric')
            );

            Test.startTest();
            HealthCheckScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                86,
                metricsByKey.get('healthcheck.score').NumberValue__c
            );
            System.assertNotEquals(
                0,
                metricsByKey.get('healthcheck.score').NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('healthcheck.risk_count').NumberValue__c
            );
        }
    }

    @IsTest
    static void scanWritesExplicitZeroScoreWhenPayloadReturnsZero() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            HealthCheckScanner.forceAsyncCollectionForTest = false;
            Security_Scan__c scan = createScan('SEC-HEALTH-CHECK-ZERO');
            Test.setMock(
                HttpCalloutMock.class,
                new HealthCheckToolingMock('zero')
            );

            Test.startTest();
            HealthCheckScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                0,
                metricsByKey.get('healthcheck.score').NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('healthcheck.risk_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('healthcheck.high_risk_count').NumberValue__c
            );
        }
    }

    @IsTest
    static void scanAcceptsMaximumScoreWithStandardBaseline() {
        assertScoreMode('hundred', 100, 'HC_BASELINE_CONTEXT=STANDARD');
    }

    @IsTest
    static void scanAcceptsDecimalScoreWithCustomBaseline() {
        assertScoreMode('decimal', 71.5, 'HC_BASELINE_CONTEXT=CUSTOM');
    }

    @IsTest
    static void scanMarksMissingBaselineContextUnknown() {
        assertScoreMode('unknownBaseline', 86, 'HC_BASELINE_CONTEXT=UNKNOWN');
    }

    @IsTest
    static void baselineContextClassifiesOnlyExactStandardSentinel() {
        assertBaselineContext('standardZero', 'HC_BASELINE_CONTEXT=STANDARD');
    }

    @IsTest
    static void baselineContextMissingValueIsUnknown() {
        assertBaselineContext('unknownBaseline', 'HC_BASELINE_CONTEXT=UNKNOWN');
    }

    @IsTest
    static void baselineContextNullValueIsUnknown() {
        assertBaselineContext('nullBaseline', 'HC_BASELINE_CONTEXT=UNKNOWN');
    }

    @IsTest
    static void baselineContextEmptyValueIsUnknown() {
        assertBaselineContext('emptyBaseline', 'HC_BASELINE_CONTEXT=UNKNOWN');
    }

    @IsTest
    static void baselineContextWhitespaceValueIsUnknown() {
        assertBaselineContext(
            'whitespaceBaseline',
            'HC_BASELINE_CONTEXT=UNKNOWN'
        );
    }

    @IsTest
    static void baselineContextOpaqueIdIsCustom() {
        assertBaselineContext('customId', 'HC_BASELINE_CONTEXT=CUSTOM');
    }

    @IsTest
    static void baselineContextOpaqueStringIsCustom() {
        assertBaselineContext('customOpaque', 'HC_BASELINE_CONTEXT=CUSTOM');
    }

    @IsTest
    static void baselineContextZeroLikeStringIsCustom() {
        assertBaselineContext('zeroLike', 'HC_BASELINE_CONTEXT=CUSTOM');
    }

    @IsTest
    static void baselineContextNumericValueIsUnknown() {
        assertBaselineContext('numericBaseline', 'HC_BASELINE_CONTEXT=UNKNOWN');
    }

    @IsTest
    static void baselineContextBooleanValueIsUnknown() {
        assertBaselineContext('booleanBaseline', 'HC_BASELINE_CONTEXT=UNKNOWN');
    }

    @IsTest
    static void baselineContextObjectValueIsUnknown() {
        assertBaselineContext('objectBaseline', 'HC_BASELINE_CONTEXT=UNKNOWN');
    }

    @IsTest
    static void baselineContextArrayValueIsUnknown() {
        assertBaselineContext('arrayBaseline', 'HC_BASELINE_CONTEXT=UNKNOWN');
    }

    private static void assertBaselineContext(
        String mode,
        String expectedContext
    ) {
        User admin = SecurityObservatoryTestAccess.createAdminUser('hcbase');
        System.runAs(admin) {
            HealthCheckScanner.forceAsyncCollectionForTest = false;
            Security_Scan__c scan = createScan('HC-BASELINE-' + mode);
            Test.setMock(
                HttpCalloutMock.class,
                new HealthCheckToolingMock(mode)
            );

            Test.startTest();
            HealthCheckScanner.scan(scan.Id);
            Test.stopTest();

            Security_Metric__c score = getMetricsByKey(scan.Id)
                .get('healthcheck.score');
            System.assertNotEquals(
                null,
                score,
                mode + ' should insert a Health Check score metric.'
            );
            System.assertEquals(86, score.NumberValue__c, mode);
            System.assert(
                score.Evidence__c.contains(expectedContext),
                mode + ' should retain the expected baseline context.'
            );
        }
    }

    @IsTest
    static void scanRejectsOutOfRangeScore() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('hcrange');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('HC-RANGE');
            Test.setMock(
                HttpCalloutMock.class,
                new HealthCheckToolingMock('outOfRange')
            );
            Test.startTest();
            HealthCheckScanner.scan(scan.Id);
            Test.stopTest();
            System.assertEquals(
                false,
                getMetricsByKey(scan.Id).containsKey('healthcheck.score')
            );
            Security_Finding__c availability = [
                SELECT Evidence__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND FindingKey__c LIKE 'healthcheck.availability:%'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assert(
                availability.Evidence__c.contains('outside 0 to 100')
            );
        }
    }

    @IsTest
    static void truncatedRiskResponseDoesNotStoreMisleadingZero() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('hctrunc');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('HC-TRUNCATED');
            Test.setMock(
                HttpCalloutMock.class,
                new HealthCheckToolingMock('truncated')
            );
            Test.startTest();
            HealthCheckScanner.scan(scan.Id);
            Test.stopTest();
            Map<String, Security_Metric__c> metrics = getMetricsByKey(scan.Id);
            System.assertEquals(true, metrics.containsKey('healthcheck.score'));
            System.assertEquals(
                false,
                metrics.containsKey('healthcheck.risk_count')
            );
            System.assertEquals(
                false,
                metrics.containsKey('healthcheck.informational_review_count')
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'healthcheck.availability:%'
                    WITH USER_MODE
                ]
            );
        }
    }

    private static void assertScoreMode(
        String mode,
        Decimal expected,
        String marker
    ) {
        User admin = SecurityObservatoryTestAccess.createAdminUser('hcscore');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('HC-SCORE-' + mode);
            Test.setMock(
                HttpCalloutMock.class,
                new HealthCheckToolingMock(mode)
            );
            Test.startTest();
            HealthCheckScanner.scan(scan.Id);
            Test.stopTest();
            Security_Metric__c score = getMetricsByKey(scan.Id)
                .get('healthcheck.score');
            System.assertEquals(expected, score.NumberValue__c);
            System.assert(score.Evidence__c.contains(marker));
        }
    }

    @IsTest
    static void scanHandlesEmptyRisksWithoutThrowing() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            HealthCheckScanner.forceAsyncCollectionForTest = false;
            Security_Scan__c scan = createScan('SEC-HEALTH-CHECK-EMPTY');
            Test.setMock(
                HttpCalloutMock.class,
                new HealthCheckToolingMock('empty')
            );

            Test.startTest();
            HealthCheckScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                99,
                metricsByKey.get('healthcheck.score').NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('healthcheck.risk_count').NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('healthcheck.high_risk_count').NumberValue__c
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
    static void scanHandlesEmptyScoreRecordsWithoutThrowing() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            HealthCheckScanner.forceAsyncCollectionForTest = false;
            Security_Scan__c scan = createScan('SEC-HEALTH-CHECK-NO-SCORE');
            Id scanSourceOrgId = getScanSourceOrgId(scan.Id);
            Test.setMock(
                HttpCalloutMock.class,
                new HealthCheckToolingMock('emptyScore')
            );

            Test.startTest();
            HealthCheckScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                false,
                metricsByKey.containsKey('healthcheck.score')
            );
            System.assertEquals(
                2,
                metricsByKey.get('healthcheck.risk_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('healthcheck.high_risk_count').NumberValue__c
            );

            List<Security_Finding__c> findings = [
                SELECT
                    FindingKey__c,
                    Evidence_Type__c,
                    Source_Org__c,
                    SourceObjectApiName__c,
                    Evidence__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(3, findings.size());

            Integer availabilityFindingCount = 0;
            for (Security_Finding__c finding : findings) {
                if (
                    finding.FindingKey__c.startsWith(
                        'healthcheck.availability:'
                    )
                ) {
                    availabilityFindingCount++;
                    System.assertEquals(
                        SecurityEvidenceType.INFERRED,
                        finding.Evidence_Type__c
                    );
                    System.assertEquals(scanSourceOrgId, finding.Source_Org__c);
                    System.assertEquals(
                        'SecurityHealthCheck',
                        finding.SourceObjectApiName__c
                    );
                    assertNoRawSensitiveValues(finding.Evidence__c);
                }
            }
            System.assertEquals(1, availabilityFindingCount);

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    Evidence_Type__c,
                    Source_Org__c,
                    SourceObjectApiName__c,
                    Evidence__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(4, details.size());

            Integer availabilityDetailCount = 0;
            for (Security_Scan_Detail__c detail : details) {
                if (detail.DetailType__c == 'Health Check Availability') {
                    availabilityDetailCount++;
                    System.assertEquals(
                        'healthcheck.score',
                        detail.MetricKey__c
                    );
                    System.assertEquals(
                        SecurityEvidenceType.INFERRED,
                        detail.Evidence_Type__c
                    );
                    System.assertEquals(scanSourceOrgId, detail.Source_Org__c);
                    System.assertEquals(
                        'SecurityHealthCheck',
                        detail.SourceObjectApiName__c
                    );
                    assertNoRawSensitiveValues(detail.Evidence__c);
                }
            }
            System.assertEquals(1, availabilityDetailCount);
        }
    }

    @IsTest
    static void scanCreatesAvailabilityWarningForMalformedScorePayload() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            HealthCheckScanner.forceAsyncCollectionForTest = false;
            Security_Scan__c scan = createScan('SEC-HEALTH-CHECK-MALFORMED');
            Test.setMock(
                HttpCalloutMock.class,
                new HealthCheckToolingMock('malformedScore')
            );

            Test.startTest();
            HealthCheckScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                false,
                metricsByKey.containsKey('healthcheck.score')
            );
            System.assertEquals(
                2,
                metricsByKey.get('healthcheck.risk_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('healthcheck.high_risk_count').NumberValue__c
            );

            Security_Finding__c availabilityFinding = [
                SELECT Evidence__c, Evidence_Type__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND FindingKey__c LIKE 'healthcheck.availability:%'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                availabilityFinding.Evidence_Type__c
            );
            System.assert(
                availabilityFinding.Evidence__c.contains(
                    'Unable to parse decimal field Score.'
                )
            );
            assertNoRawSensitiveValues(availabilityFinding.Evidence__c);
        }
    }

    @IsTest
    static void scanDoesNotThrowOnToolingApiError() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            HealthCheckScanner.forceAsyncCollectionForTest = false;
            Security_Scan__c scan = createScan('SEC-HEALTH-CHECK-ERROR');
            Id scanSourceOrgId = getScanSourceOrgId(scan.Id);
            Test.setMock(
                HttpCalloutMock.class,
                new HealthCheckToolingMock('error')
            );

            Test.startTest();
            HealthCheckScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                0,
                metricsByKey.size(),
                'Tooling API failures must not create misleading zero-value metrics.'
            );

            List<Security_Finding__c> findings = [
                SELECT
                    FindingKey__c,
                    Evidence__c,
                    Evidence_Type__c,
                    Source_Org__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(1, findings.size());
            System.assert(
                findings[0]
                    .FindingKey__c.startsWith('healthcheck.availability:')
            );
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                findings[0].Evidence_Type__c
            );
            System.assertEquals(scanSourceOrgId, findings[0].Source_Org__c);
            System.assert(
                findings[0]
                    .Evidence__c.contains(
                        'Tooling API self-callout preflight failed with HTTP 500.'
                    )
            );
            assertNoRawSensitiveValues(findings[0].Evidence__c);

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    Evidence__c,
                    Evidence_Type__c,
                    Source_Org__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(1, details.size());
            System.assertEquals('healthcheck.score', details[0].MetricKey__c);
            System.assertEquals(
                'Health Check Availability',
                details[0].DetailType__c
            );
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                details[0].Evidence_Type__c
            );
            System.assertEquals(scanSourceOrgId, details[0].Source_Org__c);
            assertNoRawSensitiveValues(details[0].Evidence__c);
        }
    }

    @IsTest
    static void scanClassifiesHttp401AsPrincipalUnauthenticated() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            HealthCheckScanner.forceAsyncCollectionForTest = false;
            Security_Scan__c scan = createScan('SEC-HEALTH-CHECK-401');
            Test.setMock(
                HttpCalloutMock.class,
                new HealthCheckToolingMock('unauthenticated')
            );

            Test.startTest();
            HealthCheckScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                0,
                metricsByKey.size(),
                'HTTP 401 failures must not create misleading score or risk metrics.'
            );

            Security_Finding__c availabilityFinding = [
                SELECT
                    Title__c,
                    Evidence__c,
                    Recommendation__c,
                    Evidence_Type__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND FindingKey__c LIKE 'healthcheck.availability:%'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assert(
                availabilityFinding.Title__c.contains('re-authentication')
            );
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                availabilityFinding.Evidence_Type__c
            );
            System.assert(
                availabilityFinding.Evidence__c.contains(
                    'Classification=PrincipalUnauthenticated.'
                )
            );
            System.assert(
                availabilityFinding.Evidence__c.contains('HTTP status=401.')
            );
            System.assert(
                availabilityFinding.Recommendation__c.contains(
                    'Review the Security_Observatory_Self External Credential principal authentication'
                )
            );
            System.assert(
                availabilityFinding.Recommendation__c.contains(
                    'Observatory does not change org configuration'
                )
            );
            assertNoRawSensitiveValues(availabilityFinding.Evidence__c);

            Security_Scan_Detail__c availabilityDetail = [
                SELECT Status__c, Evidence__c, Recommendation__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND DetailType__c = 'Health Check Availability'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals('Auth required', availabilityDetail.Status__c);
            System.assert(
                availabilityDetail.Evidence__c.contains(
                    'Classification=PrincipalUnauthenticated.'
                )
            );
            System.assert(
                availabilityDetail.Recommendation__c.contains(
                    'Review the Security_Observatory_Self External Credential principal authentication'
                )
            );
            System.assert(
                availabilityDetail.Recommendation__c.contains(
                    'Observatory does not change org configuration'
                )
            );
            assertNoRawSensitiveValues(availabilityDetail.Evidence__c);
        }
    }

    @IsTest
    static void scanUsesPreflightGuardForNamedCredentialMissing() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            HealthCheckScanner.forceAsyncCollectionForTest = false;
            Security_Scan__c scan = createScan('SEC-HEALTH-CHECK-PREFLIGHT');
            SecurityToolingPreflightService.PreflightResult preflightResult = new SecurityToolingPreflightService.PreflightResult();
            preflightResult.available = false;
            preflightResult.unavailable = true;
            preflightResult.setupMissing = true;
            preflightResult.unauthorised = false;
            preflightResult.classification = SecurityToolingPreflightService.CLASSIFICATION_NAMED_CREDENTIAL_MISSING;
            preflightResult.errorCategory = 'SetupMissing';
            preflightResult.safeMessage = ('Security_Observatory_Self setup detail included raw IP ' +
            SecurityIpTestInputs.IPV4 +
            ' and ' +
            SecurityIpTestInputs.IPV6 +
            '.');
            preflightResult.namedCredentialDeveloperName = 'Security_Observatory_Self';
            SecurityToolingPreflightService.testPreflightResult = preflightResult;

            try {
                Test.startTest();
                HealthCheckScanner.scan(scan.Id);
                Test.stopTest();

                Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                    scan.Id
                );
                System.assertEquals(
                    0,
                    metricsByKey.size(),
                    'Missing self-callout setup must not create false score or risk metrics.'
                );

                Security_Finding__c availabilityFinding = [
                    SELECT Title__c, Evidence__c, Recommendation__c
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'healthcheck.availability:%'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    'Health Check self-callout setup is incomplete',
                    availabilityFinding.Title__c
                );
                System.assert(
                    availabilityFinding.Evidence__c.contains(
                        'Classification=NamedCredentialMissing.'
                    )
                );
                System.assert(
                    availabilityFinding.Evidence__c.contains(
                        'Health Check score was unavailable, so the scanner did not store a misleading healthcheck.score metric value.'
                    )
                );
                System.assert(
                    availabilityFinding.Recommendation__c.contains(
                        'Configure Security_Observatory_Self Named Credential and External Credential principal access'
                    )
                );
                assertNoRawSensitiveValues(availabilityFinding.Evidence__c);
                assertNoRawSensitiveValues(
                    availabilityFinding.Recommendation__c
                );

                Security_Scan_Detail__c availabilityDetail = [
                    SELECT Status__c, Evidence__c, Recommendation__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND DetailType__c = 'Health Check Availability'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    'Setup required',
                    availabilityDetail.Status__c
                );
                System.assert(
                    availabilityDetail.Evidence__c.contains(
                        'Classification=NamedCredentialMissing.'
                    )
                );
                assertNoRawSensitiveValues(availabilityDetail.Evidence__c);
                assertNoRawSensitiveValues(
                    availabilityDetail.Recommendation__c
                );
            } finally {
                SecurityToolingPreflightService.testPreflightResult = null;
            }
        }
    }

    @IsTest
    static void scanDefersCollectionWhenCalloutWouldFollowPendingDml() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            HealthCheckScanner.forceAsyncCollectionForTest = true;
            Security_Scan__c scan = createScan('SEC-HEALTH-CHECK-DEFER');
            Test.setMock(
                HttpCalloutMock.class,
                new HealthCheckToolingMock('risks')
            );

            Test.startTest();
            HealthCheckScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                86,
                metricsByKey.get('healthcheck.score').NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('healthcheck.risk_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('healthcheck.high_risk_count').NumberValue__c
            );

            HealthCheckScanner.forceAsyncCollectionForTest = false;
        }
    }

    @IsTest
    static void scanRejectsNullScanId() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            HealthCheckScanner.forceAsyncCollectionForTest = false;
            Boolean thrown = false;

            try {
                HealthCheckScanner.scan(null);
            } catch (HealthCheckScanner.HealthCheckScannerException ex) {
                thrown = true;
                System.assert(
                    ex.getMessage().contains('Security Scan Id is required')
                );
            }

            System.assertEquals(true, thrown);
        }
    }

    private static Map<String, Security_Metric__c> getMetricsByKey(Id scanId) {
        Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

        for (Security_Metric__c metric : [
            SELECT
                MetricKey__c,
                MetricLabel__c,
                Section__c,
                MetricType__c,
                NumberValue__c,
                Severity__c,
                Evidence__c,
                Recommendation__c,
                Source_Org__c
            FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId
            WITH USER_MODE
        ]) {
            metricsByKey.put(metric.MetricKey__c, metric);
        }

        return metricsByKey;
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

    private static void assertNoRawSensitiveValues(String value) {
        System.assertEquals(
            false,
            String.valueOf(value).contains('abc123'),
            'Raw token-like values must be redacted.'
        );
        System.assertEquals(
            false,
            String.valueOf(value).contains('super-secret-value'),
            'Raw secret values must be redacted.'
        );
        System.assertEquals(
            false,
            String.valueOf(value).contains(rawSessionIdentifierPrefix()),
            'Raw session identifiers must be redacted.'
        );
        System.assertEquals(
            false,
            String.valueOf(value).contains('raw-secret-from-error'),
            'Raw error secrets must be redacted.'
        );
        System.assertEquals(
            false,
            String.valueOf(value).contains('authorization: Bearer'),
            'Raw auth headers must be redacted.'
        );
        System.assertEquals(
            false,
            String.valueOf(value).contains('raw-certificate-body'),
            'Raw certificate bodies must be redacted.'
        );
        System.assertEquals(
            false,
            String.valueOf(value).contains('raw-private-key'),
            'Raw private keys must be redacted.'
        );
        System.assertEquals(
            false,
            String.valueOf(value).contains(SecurityIpTestInputs.IPV4),
            'Raw IP values must be redacted.'
        );
        System.assertEquals(
            false,
            String.valueOf(value).contains(SecurityIpTestInputs.IPV6),
            'Raw IPv6 values must be redacted.'
        );
    }

    private static String rawSessionIdentifier() {
        return 'SAFE_SESSION_IDENTIFIER_SAMPLE';
    }

    @IsTest
    static void topIssuesRetainsAtMostOneEvidencePage() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'healthcap'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-HEALTH-CAP');
            HealthCheckScanner.HealthCheckData data = new HealthCheckScanner.HealthCheckData();
            data.score = 50;
            for (Integer index = 0; index < 40; index++) {
                HealthCheckScanner.RiskRecord risk = new HealthCheckScanner.RiskRecord();
                risk.durableId = 'risk-' + index;
                risk.setting = 'Setting ' + index;
                risk.riskType = index < 30 ? 'HIGH_RISK' : 'MEDIUM_RISK';
                risk.settingRiskCategory = index < 30
                    ? 'HIGH_RISK'
                    : 'MEDIUM_RISK';
                risk.orgValue = 'false';
                risk.standardValue = 'true';
                data.risks.add(risk);
            }
            HealthCheckScanner.testHealthCheckData = data;

            Test.startTest();
            HealthCheckScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                25,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
            System.assertEquals(
                25,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
            HealthCheckScanner.testHealthCheckData = null;
        }
    }

    @IsTest
    static void unavailableScoreDoesNotDisplaceHigherPriorityTopIssuesRisks() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('healthpri');
        System.runAs(admin) {
            HealthCheckScanner.forceAsyncCollectionForTest = false;
            HealthCheckScanner.HealthCheckData data = new HealthCheckScanner.HealthCheckData();
            data.risksCollected = true;
            data.scoreIssueMessage = 'SecurityHealthCheck score unavailable.';
            for (Integer index = 1; index <= 40; index++) {
                HealthCheckScanner.RiskRecord risk = new HealthCheckScanner.RiskRecord();
                risk.durableId = index <= 10
                    ? 'H' + String.valueOf(index)
                    : 'M' + String.valueOf(index - 10);
                risk.setting = 'Setting ' + risk.durableId;
                risk.riskType = index <= 10 ? 'HIGH_RISK' : 'MEDIUM_RISK';
                risk.settingRiskCategory = index <= 10
                    ? 'HIGH_RISK'
                    : 'MEDIUM_RISK';
                risk.orgValue = 'false';
                risk.standardValue = 'true';
                data.risks.add(risk);
            }
            HealthCheckScanner.testHealthCheckData = data;
            try {
                SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                    'Balanced'
                );
                Security_Scan__c baselineScan = createScan(
                    'SEC-HEALTH-PRIORITY-BASE'
                );
                HealthCheckScanner.scan(baselineScan.Id);
                List<Security_Finding__c> allPolicyCandidates = [
                    SELECT
                        FindingKey__c,
                        FindingFingerprint__c,
                        Category__c,
                        Title__c,
                        SourceObjectApiName__c,
                        SourceRecordId__c,
                        SourceRecordName__c,
                        Severity__c
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :baselineScan.Id
                    WITH USER_MODE
                ];
                System.assertEquals(41, allPolicyCandidates.size());
                Set<String> expectedKeys = new Set<String>();
                for (
                    Security_Finding__c finding : SecurityObservatoryExposurePolicy.retainHighestPriorityFindings(
                        allPolicyCandidates,
                        25
                    )
                ) {
                    expectedKeys.add(finding.FindingKey__c);
                }

                SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                    'TopIssues'
                );
                Security_Scan__c topIssuesScan = createScan(
                    'SEC-HEALTH-PRIORITY-TOP'
                );
                HealthCheckScanner.scan(topIssuesScan.Id);
                List<Security_Finding__c> retained = [
                    SELECT FindingKey__c, Severity__c
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :topIssuesScan.Id
                    WITH USER_MODE
                ];
                Set<String> retainedKeys = new Set<String>();
                Integer highCount = 0;
                Integer mediumCount = 0;
                Integer availabilityCount = 0;
                for (Security_Finding__c finding : retained) {
                    retainedKeys.add(finding.FindingKey__c);
                    if (finding.Severity__c == 'High') {
                        highCount++;
                    } else if (finding.Severity__c == 'Medium') {
                        mediumCount++;
                    }
                    if (
                        finding.FindingKey__c.startsWith(
                            'healthcheck.availability:'
                        )
                    ) {
                        availabilityCount++;
                    }
                }
                System.assertEquals(25, retained.size());
                System.assertEquals(expectedKeys, retainedKeys);
                System.assertEquals(10, highCount);
                System.assertEquals(15, mediumCount);
                System.assertEquals(0, availabilityCount);
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :topIssuesScan.Id
                            AND ApiType__c = 'capacity_truncated'
                        WITH USER_MODE
                    ],
                    'Top Issues policy retention must not be called capacity truncation.'
                );
            } finally {
                SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                    null
                );
                HealthCheckScanner.testHealthCheckData = null;
            }
        }
    }

    @IsTest
    static void scanSendsToolingRequestsThroughManagedSelfCalloutEndpoint() {
        assertScanUsesSelfCalloutPrefix(
            'fortmilo',
            'callout:fortmilo__Security_Observatory_Self'
        );
    }

    @IsTest
    static void scanSendsToolingRequestsThroughSourceSelfCalloutEndpoint() {
        assertScanUsesSelfCalloutPrefix(
            '',
            'callout:Security_Observatory_Self'
        );
    }

    private static void assertScanUsesSelfCalloutPrefix(
        String namespacePrefix,
        String expectedPrefix
    ) {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            HealthCheckScanner.forceAsyncCollectionForTest = false;
            HealthCheckScanner.testHealthCheckData = null;
            SecuritySelfCalloutEndpoint.namespacePrefixOverride = namespacePrefix;
            recordedToolingEndpoints.clear();
            Security_Scan__c scan = createScan('SEC-HEALTH-CHECK');
            Test.setMock(
                HttpCalloutMock.class,
                new HealthCheckToolingMock('risks')
            );

            Test.startTest();
            HealthCheckScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                86,
                getMetricsByKey(scan.Id)
                    .get('healthcheck.score')
                    .NumberValue__c,
                'Health Check collection must succeed through the resolved self-callout endpoint.'
            );
            System.assert(
                recordedToolingEndpoints.size() > 1,
                'The preflight and the Health Check Tooling requests must both be sent.'
            );
            for (String endpoint : recordedToolingEndpoints) {
                System.assert(
                    endpoint.startsWith(
                        expectedPrefix + '/services/data/v66.0/tooling/'
                    ),
                    'Every Health Check Tooling request must use the resolved self-callout Named Credential reference.'
                );
            }
        }
    }

    @IsTest
    static void retainedAvailabilitySurvivesCapacityTrimming() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('havcap');
        System.runAs(admin) {
            HealthCheckScanner.forceAsyncCollectionForTest = false;
            HealthCheckScanner.HealthCheckData data = new HealthCheckScanner.HealthCheckData();
            data.risksCollected = true;
            data.scoreIssueMessage = 'SecurityHealthCheck score unavailable.';
            for (Integer index = 1; index <= 2; index++) {
                HealthCheckScanner.RiskRecord risk = new HealthCheckScanner.RiskRecord();
                risk.durableId = 'capacity-risk-' + String.valueOf(index);
                risk.setting = 'Setting ' + String.valueOf(index);
                risk.riskType = index == 1 ? 'HIGH_RISK' : 'MEDIUM_RISK';
                risk.settingRiskCategory = index == 1
                    ? 'HIGH_RISK'
                    : 'MEDIUM_RISK';
                risk.orgValue = 'false';
                risk.standardValue = 'true';
                data.risks.add(risk);
            }
            HealthCheckScanner.testHealthCheckData = data;
            SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                'TopIssues'
            );
            Security_Scan__c scan = createScan('SEC-HEALTH-AVAIL-CAP');
            Test.startTest();
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                Limits.getLimitDmlRows() -
                Limits.getDmlRows() -
                7;
            try {
                HealthCheckScanner.scan(scan.Id);
            } finally {
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
                SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                    null
                );
                HealthCheckScanner.testHealthCheckData = null;
            }
            Test.stopTest();

            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'healthcheck.availability:%'
                    WITH USER_MODE
                ],
                'Policy-retained availability finding must survive capacity trimming.'
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND DetailType__c = 'Health Check Availability'
                    WITH USER_MODE
                ],
                'Policy-retained availability detail must survive capacity trimming.'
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
                ],
                'Optional risk loss must create one capacity coverage detail.'
            );
        }
    }

    @IsTest
    static void capacityTrimKeepsHighestFindingAndWritesCoverageOnlyWhenNeeded() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('hcap');
        System.runAs(admin) {
            HealthCheckScanner.forceAsyncCollectionForTest = false;
            Security_Scan__c scan = createScan('SEC-HEALTH-CAPACITY');
            Test.setMock(
                HttpCalloutMock.class,
                new HealthCheckToolingMock('risks')
            );
            Test.startTest();
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                Limits.getLimitDmlRows() -
                Limits.getDmlRows() -
                8;
            try {
                HealthCheckScanner.scan(scan.Id);
            } finally {
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
            }
            Test.stopTest();
            System.assertEquals(4, getMetricsByKey(scan.Id).size());
            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    Status__c,
                    ApiType__c,
                    Evidence_Type__c,
                    SensitiveDataRedacted__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(2, details.size());
            Integer coverageRows = 0;
            for (Security_Scan_Detail__c detail : details) {
                if (detail.ApiType__c == 'capacity_truncated') {
                    coverageRows++;
                    System.assertEquals(
                        'healthcheck.source_coverage_gap',
                        detail.MetricKey__c
                    );
                    System.assertEquals(
                        'Source Coverage Check',
                        detail.DetailType__c
                    );
                    System.assertEquals('incomplete', detail.Status__c);
                    System.assertEquals(
                        SecurityEvidenceType.INFERRED,
                        detail.Evidence_Type__c
                    );
                    System.assertEquals(true, detail.SensitiveDataRedacted__c);
                }
            }
            System.assertEquals(1, coverageRows);
        }
    }

    @IsTest
    static void insufficientMandatoryRowsFailsBeforeScannerDml() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('hfail');
        System.runAs(admin) {
            HealthCheckScanner.forceAsyncCollectionForTest = false;
            Security_Scan__c scan = createScan('SEC-HEALTH-MANDATORY');
            Test.setMock(
                HttpCalloutMock.class,
                new HealthCheckToolingMock('risks')
            );
            Test.startTest();
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                Limits.getLimitDmlRows() -
                Limits.getDmlRows() -
                6;
            Integer beforeScannerDml = Limits.getDmlRows();
            Boolean controlledFailure = false;
            try {
                HealthCheckScanner.scan(scan.Id);
            } catch (SecurityScanDmlHeadroomService.DmlHeadroomException ex) {
                controlledFailure = true;
                System.assertEquals(
                    'Scanner DML headroom is unavailable.',
                    ex.getMessage()
                );
            } finally {
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
            }
            System.assertEquals(true, controlledFailure);
            System.assertEquals(beforeScannerDml, Limits.getDmlRows());
            Test.stopTest();
        }
    }

    @IsTest
    static void categoryAndComplianceMatrixSeparatesCountPopulations() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('hcmatrix');
        System.runAs(admin) {
            SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                'Balanced'
            );
            HealthCheckScanner.HealthCheckData data = new HealthCheckScanner.HealthCheckData();
            data.score = 60;
            data.baselineContext = 'STANDARD';
            appendRisks(data, 'HIGH_RISK', 5, 1, 10);
            appendRisks(data, 'MEDIUM_RISK', 3, 1, 7);
            appendRisks(data, 'LOW_RISK', 2, 1, 5);
            appendRisks(data, 'INFORMATIONAL', 3, 1, 5);
            HealthCheckScanner.testHealthCheckData = data;
            Security_Scan__c scan = createScan('HC-MATRIX');
            try {
                Test.startTest();
                HealthCheckScanner.scan(scan.Id);
                Test.stopTest();
                Map<String, Security_Metric__c> metrics = getMetricsByKey(
                    scan.Id
                );
                System.assertEquals(
                    13,
                    metrics.get('healthcheck.risk_count').NumberValue__c
                );
                System.assertEquals(
                    6,
                    metrics.get('healthcheck.high_risk_count').NumberValue__c
                );
                System.assertEquals(
                    4,
                    metrics.get('healthcheck.informational_review_count')
                        .NumberValue__c
                );
                System.assert(
                    metrics.get('healthcheck.risk_count')
                        .Evidence__c.contains('Evaluated settings=44')
                );
                System.assert(
                    metrics.get('healthcheck.risk_count')
                        .Evidence__c.contains('Non-compliant settings=17')
                );
                System.assertEquals(
                    13,
                    [
                        SELECT COUNT()
                        FROM Security_Finding__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND FindingKey__c LIKE 'healthcheck.risk:%'
                        WITH USER_MODE
                    ]
                );
                System.assertEquals(
                    13,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c = 'healthcheck.risk_count'
                        WITH USER_MODE
                    ]
                );
                System.assertEquals(
                    4,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c = 'healthcheck.informational_review_count'
                        WITH USER_MODE
                    ]
                );
                System.assertEquals(
                    27,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c = 'healthcheck.evaluated_settings'
                        WITH USER_MODE
                    ]
                );
                Map<String, Integer> severityCounts = new Map<String, Integer>();
                for (Security_Finding__c finding : [
                    SELECT Severity__c, Evidence__c
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]) {
                    Integer currentCount = severityCounts.containsKey(
                            finding.Severity__c
                        )
                        ? severityCounts.get(finding.Severity__c)
                        : 0;
                    severityCounts.put(finding.Severity__c, currentCount + 1);
                    System.assert(finding.Evidence__c.contains('Status='));
                    System.assert(finding.Evidence__c.contains('Category='));
                }
                System.assertEquals(6, severityCounts.get('High'));
                System.assertEquals(4, severityCounts.get('Medium'));
                System.assertEquals(3, severityCounts.get('Low'));
                for (Security_Scan_Detail__c detail : [
                    SELECT Status__c, RiskLevel__c, Evidence__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]) {
                    System.assert(
                        new Set<String>{ 'Critical', 'Warning', 'Compliant' }
                            .contains(detail.Status__c)
                    );
                    if (detail.Evidence__c.contains('Category=Informational')) {
                        System.assertEquals('Info', detail.RiskLevel__c);
                    }
                }
            } finally {
                HealthCheckScanner.testHealthCheckData = null;
                SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                    null
                );
            }
        }
    }

    @IsTest
    static void unknownStatusAndCategoryStayLimitedEvidence() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('hcunknown');
        System.runAs(admin) {
            HealthCheckScanner.HealthCheckData data = new HealthCheckScanner.HealthCheckData();
            data.score = 100;
            HealthCheckScanner.RiskRecord unknownStatus = makeRisk(
                'unknown-status',
                'HIGH_RISK',
                null
            );
            HealthCheckScanner.RiskRecord unknownCategory = makeRisk(
                'unknown-category',
                null,
                'HIGH_RISK'
            );
            data.risks.add(unknownStatus);
            data.risks.add(unknownCategory);
            data.risks.add(
                makeRisk('compliant-unknown-category', null, 'MEETS_STANDARD')
            );
            HealthCheckScanner.testHealthCheckData = data;
            Security_Scan__c scan = createScan('HC-UNKNOWN');
            try {
                Test.startTest();
                HealthCheckScanner.scan(scan.Id);
                Test.stopTest();
                Map<String, Security_Metric__c> metrics = getMetricsByKey(
                    scan.Id
                );
                System.assertEquals(
                    0,
                    metrics.get('healthcheck.risk_count').NumberValue__c
                );
                System.assert(
                    metrics.get('healthcheck.risk_count')
                        .Evidence__c.contains('Unknown-status settings=1')
                );
                System.assert(
                    metrics.get('healthcheck.risk_count')
                        .Evidence__c.contains('Unknown-category settings=2')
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
                Security_Finding__c limited = [
                    SELECT
                        FindingKey__c,
                        Severity__c,
                        Evidence__c,
                        Evidence_Type__c
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assert(
                    limited.FindingKey__c.startsWith(
                        'healthcheck.availability:'
                    )
                );
                System.assertEquals('Low', limited.Severity__c);
                System.assertEquals(
                    SecurityEvidenceType.INFERRED,
                    limited.Evidence_Type__c
                );
                System.assert(
                    limited.Evidence__c.contains(
                        'SOURCE_CLASSIFICATION_LIMITED'
                    )
                );
                List<Security_Scan_Detail__c> details = [
                    SELECT DetailType__c, Status__c, RiskLevel__c, Evidence__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                System.assertEquals(4, details.size());
                Integer limitedDetails = 0;
                for (Security_Scan_Detail__c detail : details) {
                    if (detail.DetailType__c == 'Health Check Availability') {
                        limitedDetails++;
                        System.assertEquals(
                            'Limited evidence',
                            detail.Status__c
                        );
                        System.assert(
                            detail.Evidence__c.contains(
                                'unknown compliance statuses=1'
                            )
                        );
                    } else {
                        System.assertEquals('Info', detail.RiskLevel__c);
                        System.assert(detail.Evidence__c.contains('Category='));
                    }
                }
                System.assertEquals(1, limitedDetails);
            } finally {
                HealthCheckScanner.testHealthCheckData = null;
            }
        }
    }

    private static void appendRisks(
        HealthCheckScanner.HealthCheckData data,
        String category,
        Integer criticalCount,
        Integer warningCount,
        Integer compliantCount
    ) {
        for (
            Integer index = 0;
            index < criticalCount + warningCount + compliantCount;
            index++
        ) {
            String status = index < criticalCount
                ? 'HIGH_RISK'
                : index < criticalCount + warningCount
                      ? 'MEDIUM_RISK'
                      : 'MEETS_STANDARD';
            data.risks.add(makeRisk(category + '-' + index, category, status));
        }
    }

    private static HealthCheckScanner.RiskRecord makeRisk(
        String id,
        String category,
        String status
    ) {
        HealthCheckScanner.RiskRecord risk = new HealthCheckScanner.RiskRecord();
        risk.durableId = id;
        risk.setting = 'Setting ' + id;
        risk.settingGroup = 'Policy';
        risk.settingRiskCategory = category;
        risk.riskType = status;
        risk.orgValue = 'Reviewed';
        risk.standardValue = 'Expected';
        return risk;
    }

    private static Security_Scan__c createScan(String correlationId) {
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
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Health Check scanner test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private class HealthCheckToolingMock implements HttpCalloutMock {
        private String mode;

        HealthCheckToolingMock(String mode) {
            this.mode = mode;
        }

        public HttpResponse respond(HttpRequest request) {
            System.assertEquals('GET', request.getMethod());
            if (
                request.getEndpoint().contains('/services/data/v66.0/tooling/')
            ) {
                recordedToolingEndpoints.add(request.getEndpoint());
            }

            HttpResponse response = new HttpResponse();
            response.setHeader('Content-Type', 'application/json');

            if (
                !request.getEndpoint()
                    .startsWith(
                        SecuritySelfCalloutEndpoint.calloutPrefix() +
                        '/services/data/v66.0/tooling/query/?q='
                    )
            ) {
                response.setStatusCode(200);
                response.setBody('{}');
                return response;
            }

            System.assertEquals(
                false,
                request.getEndpoint().contains('+'),
                'Tooling API query spaces should be encoded as %20.'
            );

            if (mode == 'error') {
                response.setStatusCode(500);
                response.setBody(
                    '[{"message":"server unavailable secret=raw-secret-from-error","errorCode":"SERVER_ERROR"}]'
                );
                return response;
            }

            if (mode == 'unauthenticated') {
                response.setStatusCode(401);
                response.setBody(
                    '[{"message":"authentication required principal_reauth=needed","errorCode":"INVALID_SESSION_ID"}]'
                );
                return response;
            }

            response.setStatusCode(200);

            if (request.getEndpoint().contains('SecurityHealthCheckRisks')) {
                response.setBody(
                    mode == 'empty'
                        ? emptyRiskBody()
                        : mode == 'truncated' ? truncatedRiskBody() : riskBody()
                );
            } else if (mode == 'emptyScore') {
                response.setBody(emptyScoreBody());
            } else if (mode == 'numeric') {
                response.setBody(numericScoreBody(86));
            } else if (mode == 'zero') {
                response.setBody(numericScoreBody(0));
            } else if (mode == 'hundred') {
                response.setBody(numericScoreBody(100));
            } else if (mode == 'standardZero') {
                response.setBody(scoreBody('86', '0'));
            } else if (mode == 'decimal') {
                response.setBody(scoreBody('71.5', '000000000000001AAA'));
            } else if (mode == 'customId') {
                response.setBody(scoreBody('86', '09v000000000001AAA'));
            } else if (mode == 'customOpaque') {
                response.setBody(scoreBody('86', 'baseline-alpha'));
            } else if (mode == 'zeroLike') {
                response.setBody(scoreBody('86', '00'));
            } else if (mode == 'nullBaseline') {
                response.setBody(scoreBodyWithBaselineJson('86', 'null'));
            } else if (mode == 'emptyBaseline') {
                response.setBody(scoreBody('86', ''));
            } else if (mode == 'whitespaceBaseline') {
                response.setBody(scoreBody('86', '  '));
            } else if (mode == 'numericBaseline') {
                response.setBody(scoreBodyWithBaselineJson('86', '0'));
            } else if (mode == 'booleanBaseline') {
                response.setBody(scoreBodyWithBaselineJson('86', 'true'));
            } else if (mode == 'objectBaseline') {
                response.setBody(scoreBodyWithBaselineJson('86', '{}'));
            } else if (mode == 'arrayBaseline') {
                response.setBody(scoreBodyWithBaselineJson('86', '[]'));
            } else if (mode == 'outOfRange') {
                response.setBody(numericScoreBody(101));
            } else if (mode == 'unknownBaseline') {
                response.setBody(scoreBodyWithoutBaseline());
            } else if (mode == 'malformedScore') {
                response.setBody(malformedScoreBody());
            } else {
                response.setBody(
                    scoreBody(String.valueOf(mode == 'empty' ? 99 : 86), '0')
                );
            }

            return response;
        }

        private String scoreBody(String score, String customBaselineId) {
            String baselineJson = customBaselineId == null
                ? 'null'
                : '"' + customBaselineId + '"';
            return scoreBodyWithBaselineJson(score, baselineJson);
        }

        private String scoreBodyWithBaselineJson(
            String score,
            String baselineJson
        ) {
            return '{"size":1,"totalSize":1,"done":true,"queryLocator":null,"entityTypeName":"SecurityHealthCheck","records":[{"attributes":{"type":"SecurityHealthCheck","url":"/services/data/v66.0/tooling/sobjects/SecurityHealthCheck/0"},"Id":"000000000000000AAA","CustomBaselineId":' +
                baselineJson +
                ',"Score":"' +
                score +
                '"}]}';
        }

        private String numericScoreBody(Integer score) {
            return '{"size":1,"totalSize":1,"done":true,"queryLocator":null,"entityTypeName":"SecurityHealthCheck","records":[{"attributes":{"type":"SecurityHealthCheck"},"Id":"000000000000000AAA","CustomBaselineId":"0","Score":' +
                score +
                '}]}';
        }

        private String scoreBodyWithoutBaseline() {
            return '{"size":1,"totalSize":1,"done":true,"records":[{"Id":"000000000000000AAA","Score":86}]}';
        }

        private String malformedScoreBody() {
            return '{"size":1,"totalSize":1,"done":true,"queryLocator":null,"entityTypeName":"SecurityHealthCheck","records":[{"attributes":{"type":"SecurityHealthCheck"},"Id":"000000000000000AAA","Score":"not-a-number"}]}';
        }

        private String emptyScoreBody() {
            return '{"size":0,"totalSize":0,"done":true,"queryLocator":null,"entityTypeName":"SecurityHealthCheck","records":[]}';
        }

        private String emptyRiskBody() {
            return '{"totalSize":0,"done":true,"records":[]}';
        }

        private String truncatedRiskBody() {
            return '{"totalSize":44,"done":false,"queryLocator":"next","records":[]}';
        }

        private String riskBody() {
            return '{"totalSize":3,"done":true,"records":[' +
                '{"attributes":{"type":"SecurityHealthCheckRisks"},"DurableId":"risk-1","RiskType":"HIGH_RISK","Setting":"Session timeout","SettingGroup":"Session Settings","SettingRiskCategory":"HIGH_RISK","OrgValue":"8 hours ' +
                rawAccessTokenValue() +
                '","StandardValue":"15 minutes"},' +
                '{"attributes":{"type":"SecurityHealthCheckRisks"},"DurableId":"risk-2","RiskType":"MEDIUM_RISK","Setting":"Minimum password length","SettingGroup":"Password Policies","SettingRiskCategory":"MEDIUM_RISK","OrgValue":"8 secret=super-secret-value","StandardValue":"12"},' +
                '{"attributes":{"type":"SecurityHealthCheckRisks"},"DurableId":"risk-3","RiskType":"MEETS_STANDARD","Setting":"Certificate expiration","SettingGroup":"Certificate and Key Management","SettingRiskCategory":"INFORMATIONAL","OrgValue":"' +
                rawSessionIdentifierValue() +
                '","StandardValue":"Meets standard"}' +
                ']}';
        }
    }

    private static String rawAccessTokenValue() {
        return 'access_' + 'token=abc123';
    }

    private static String rawSessionIdentifierPrefix() {
        return '00D' + '000000000001!AQ0AQ';
    }

    private static String rawSessionIdentifierValue() {
        return rawSessionIdentifierPrefix() + 'example';
    }
}
