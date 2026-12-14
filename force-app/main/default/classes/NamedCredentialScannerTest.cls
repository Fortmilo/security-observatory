@IsTest
private class NamedCredentialScannerTest {
    private static List<String> recordedToolingEndpoints = new List<String>();

    @IsTest
    static void scanCreatesMetricsDetailsAndFindingsFromToolingApi() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            NamedCredentialScanner.forceAsyncCollectionForTest = false;
            NamedCredentialScanner.testNamedCredentialData = null;
            Security_Scan__c scan = createScan('SEC-NAMED-CREDENTIALS');
            Test.setMock(
                HttpCalloutMock.class,
                new NamedCredentialToolingMock('mixed')
            );

            Test.startTest();
            NamedCredentialScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                6,
                metricsByKey.get('namedcredential.total_count').NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('namedcredential.external_credential_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('namedcredential.anonymous_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('namedcredential.merge_fields_header_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('namedcredential.merge_fields_body_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get(
                        'namedcredential.missing_external_credential_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                'Named Credentials',
                metricsByKey.get('namedcredential.total_count').Section__c
            );
            System.assertEquals(
                'High',
                metricsByKey.get('namedcredential.merge_fields_header_count')
                    .Severity__c
            );
            System.assertEquals(
                'Medium',
                metricsByKey.get('namedcredential.anonymous_count').Severity__c
            );

            for (Security_Metric__c metric : metricsByKey.values()) {
                assertNoRawSensitiveValues(metric.Evidence__c);
                assertNoRawSensitiveValues(metric.Recommendation__c);
            }

            List<Security_Finding__c> findings = [
                SELECT
                    FindingKey__c,
                    Title__c,
                    Severity__c,
                    Evidence__c,
                    Recommendation__c,
                    SensitiveDataRedacted__c,
                    SourceObjectApiName__c,
                    SourceRecordName__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(
                5,
                findings.size(),
                'Anonymous, header/body merge, missing External Credential and HTTP findings should be created.'
            );

            Integer highFindings = 0;
            Integer mediumFindings = 0;

            for (Security_Finding__c finding : findings) {
                if (finding.Severity__c == 'High') {
                    highFindings++;
                }

                if (finding.Severity__c == 'Medium') {
                    mediumFindings++;
                }

                System.assertEquals(true, finding.SensitiveDataRedacted__c);
                System.assertEquals(
                    'NamedCredential',
                    finding.SourceObjectApiName__c
                );
                assertNoRawSensitiveValues(finding.Evidence__c);
                assertNoRawSensitiveValues(finding.Recommendation__c);
            }

            System.assertEquals(2, highFindings);
            System.assertEquals(3, mediumFindings);

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    SourceObjectApiName__c,
                    SourceRecordName__c,
                    Status__c,
                    Platform__c,
                    Application__c,
                    ApiType__c,
                    RiskLevel__c,
                    Evidence__c,
                    Recommendation__c,
                    SensitiveDataRedacted__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(
                12,
                details.size(),
                'Named Credential and External Credential metrics should have drill-down rows.'
            );

            Map<String, Integer> detailCountsByMetric = new Map<String, Integer>();
            Boolean sawHttpInventoryDetail = false;

            for (Security_Scan_Detail__c detail : details) {
                detailCountsByMetric.put(
                    detail.MetricKey__c,
                    detailCountsByMetric.containsKey(detail.MetricKey__c)
                        ? detailCountsByMetric.get(detail.MetricKey__c) + 1
                        : 1
                );

                System.assertEquals(true, detail.SensitiveDataRedacted__c);
                assertNoRawSensitiveValues(detail.Platform__c);
                assertNoRawSensitiveValues(detail.Application__c);
                assertNoRawSensitiveValues(detail.Evidence__c);
                assertNoRawSensitiveValues(detail.Recommendation__c);

                if (
                    detail.Platform__c != null &&
                    detail.Platform__c.contains(
                        'HTTP host insecure.example.com'
                    )
                ) {
                    sawHttpInventoryDetail = true;
                    System.assertEquals('High', detail.RiskLevel__c);
                }
            }

            System.assertEquals(
                6,
                detailCountsByMetric.get('namedcredential.total_count')
            );
            System.assertEquals(
                2,
                detailCountsByMetric.get(
                    'namedcredential.external_credential_count'
                )
            );
            System.assertEquals(
                1,
                detailCountsByMetric.get('namedcredential.anonymous_count')
            );
            System.assertEquals(
                1,
                detailCountsByMetric.get(
                    'namedcredential.merge_fields_header_count'
                )
            );
            System.assertEquals(
                1,
                detailCountsByMetric.get(
                    'namedcredential.merge_fields_body_count'
                )
            );
            System.assertEquals(
                1,
                detailCountsByMetric.get(
                    'namedcredential.missing_external_credential_count'
                )
            );
            System.assertEquals(
                true,
                sawHttpInventoryDetail,
                'HTTP endpoint should be visible only as a redacted host summary.'
            );
        }
    }

    @IsTest
    static void scanHandlesEmptyToolingResponsesWithoutThrowing() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            NamedCredentialScanner.forceAsyncCollectionForTest = false;
            NamedCredentialScanner.testNamedCredentialData = null;
            Security_Scan__c scan = createScan('SEC-NAMED-CREDENTIALS-EMPTY');
            Test.setMock(
                HttpCalloutMock.class,
                new NamedCredentialToolingMock('empty')
            );

            Test.startTest();
            NamedCredentialScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                0,
                metricsByKey.get('namedcredential.total_count').NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('namedcredential.external_credential_count')
                    .NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('namedcredential.anonymous_count')
                    .NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('namedcredential.merge_fields_header_count')
                    .NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('namedcredential.merge_fields_body_count')
                    .NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get(
                        'namedcredential.missing_external_credential_count'
                    )
                    .NumberValue__c
            );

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
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
        }
    }

    @IsTest
    static void scanHandlesToolingApiErrorWithoutExposingSensitiveValues() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            NamedCredentialScanner.forceAsyncCollectionForTest = false;
            NamedCredentialScanner.testNamedCredentialData = null;
            Security_Scan__c scan = createScan('SEC-NAMED-CREDENTIALS-ERROR');
            Test.setMock(
                HttpCalloutMock.class,
                new NamedCredentialToolingMock('error')
            );

            Test.startTest();
            NamedCredentialScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                0,
                metricsByKey.size(),
                'Tooling API failures must not create misleading Named Credential zero metrics.'
            );

            assertNamedCredentialUnavailableEvidence(
                scan.Id,
                'Unavailable',
                500
            );
        }
    }

    @IsTest
    static void scanUsesPreflightGuardForNamedCredentialMissing() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            NamedCredentialScanner.forceAsyncCollectionForTest = false;
            NamedCredentialScanner.testNamedCredentialData = null;
            SecurityToolingPreflightService.testPreflightResult = unavailablePreflightResult();
            Security_Scan__c scan = createScan(
                'SEC-NAMED-CREDENTIALS-PREFLIGHT'
            );

            try {
                Test.startTest();
                NamedCredentialScanner.scan(scan.Id);
                Test.stopTest();

                Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                    scan.Id
                );
                System.assertEquals(
                    0,
                    metricsByKey.size(),
                    'Missing self-callout setup must not create Named Credential zero metrics.'
                );
                assertNamedCredentialUnavailableEvidence(
                    scan.Id,
                    'NamedCredentialMissing',
                    null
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
            NamedCredentialScanner.forceAsyncCollectionForTest = true;
            NamedCredentialScanner.testNamedCredentialData = null;
            Security_Scan__c scan = createScan('SEC-NAMED-CREDENTIALS-DEFER');
            Test.setMock(
                HttpCalloutMock.class,
                new NamedCredentialToolingMock('mixed')
            );

            Test.startTest();
            NamedCredentialScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                6,
                metricsByKey.get('namedcredential.total_count').NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('namedcredential.external_credential_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('namedcredential.anonymous_count')
                    .NumberValue__c
            );

            NamedCredentialScanner.forceAsyncCollectionForTest = false;
        }
    }

    @IsTest
    static void scanRejectsNullScanId() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Boolean thrown = false;

            try {
                NamedCredentialScanner.scan(null);
            } catch (NamedCredentialScanner.NamedCredentialScannerException ex) {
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
                Recommendation__c
            FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId
            WITH USER_MODE
        ]) {
            metricsByKey.put(metric.MetricKey__c, metric);
        }

        return metricsByKey;
    }

    private static void assertNamedCredentialUnavailableEvidence(
        Id scanId,
        String expectedClassification,
        Integer expectedHttpStatus
    ) {
        List<Security_Scan_Detail__c> details = [
            SELECT
                MetricKey__c,
                DetailType__c,
                Status__c,
                Evidence__c,
                Recommendation__c,
                Evidence_Type__c
            FROM Security_Scan_Detail__c
            WHERE SecurityScan__c = :scanId
            WITH USER_MODE
        ];
        System.assertEquals(1, details.size());
        System.assertEquals(
            'namedcredential.total_count',
            details[0].MetricKey__c
        );
        System.assertEquals(
            'Named Credential Availability',
            details[0].DetailType__c
        );
        System.assertEquals(
            SecurityEvidenceType.INFERRED,
            details[0].Evidence_Type__c
        );
        System.assert(
            details[0]
                .Evidence__c.contains(
                    'Classification=' + expectedClassification + '.'
                )
        );
        if (expectedHttpStatus != null) {
            System.assert(
                details[0]
                    .Evidence__c.contains(
                        'HTTP status=' + String.valueOf(expectedHttpStatus)
                    )
            );
        }
        assertNoUnavailableForbiddenWording(details[0].Evidence__c);
        assertNoRawSensitiveValues(details[0].Evidence__c);
        assertNoRawSensitiveValues(details[0].Recommendation__c);

        List<Security_Finding__c> findings = [
            SELECT
                FindingKey__c,
                SourceObjectApiName__c,
                Evidence__c,
                Recommendation__c,
                Evidence_Type__c
            FROM Security_Finding__c
            WHERE SecurityScan__c = :scanId
            WITH USER_MODE
        ];
        System.assertEquals(1, findings.size());
        System.assert(
            findings[0]
                .FindingKey__c.startsWith('namedcredential.availability:')
        );
        System.assertEquals(
            'NamedCredential',
            findings[0].SourceObjectApiName__c
        );
        System.assertEquals(
            SecurityEvidenceType.INFERRED,
            findings[0].Evidence_Type__c
        );
        System.assert(
            findings[0]
                .Evidence__c.contains(
                    'Classification=' + expectedClassification + '.'
                )
        );
        assertNoUnavailableForbiddenWording(findings[0].Evidence__c);
        assertNoRawSensitiveValues(findings[0].Evidence__c);
        assertNoRawSensitiveValues(findings[0].Recommendation__c);
    }

    private static SecurityToolingPreflightService.PreflightResult unavailablePreflightResult() {
        SecurityToolingPreflightService.PreflightResult preflightResult = new SecurityToolingPreflightService.PreflightResult();
        preflightResult.available = false;
        preflightResult.unavailable = true;
        preflightResult.setupMissing = true;
        preflightResult.unauthorised = false;
        preflightResult.classification = SecurityToolingPreflightService.CLASSIFICATION_NAMED_CREDENTIAL_MISSING;
        preflightResult.errorCategory = 'SetupMissing';
        preflightResult.safeMessage =
            'Security_Observatory_Self setup detail included tok' +
            'en=abc123 author' +
            'ization=Bearer abc123 sess' +
            'ion_id=' +
            rawSessionIdentifierValue() +
            (' raw IP ' +
            SecurityIpTestInputs.IPV4 +
            ' and ' +
            SecurityIpTestInputs.IPV6 +
            ' sec') +
            'ret=raw-secret-from-error private_' +
            'key=raw-private-key.';
        preflightResult.namedCredentialDeveloperName = 'Security_Observatory_Self';
        return preflightResult;
    }

    private static void assertNoRawSensitiveValues(String value) {
        String safeValue = String.valueOf(value);
        System.assertEquals(
            false,
            safeValue.contains('token-in-query'),
            'Query-string token values must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains('raw-password'),
            'Raw password values must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains('raw-secret-from-error'),
            'Raw error secrets must be redacted.'
        );
        System.assertEquals(
            false,
            safeValue.contains('user:pass'),
            'Embedded endpoint credentials must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains('abc123'),
            'Raw bearer/token-like values must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains('Bearer abc123'),
            'Raw Authorization values must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains(rawSessionIdentifierPrefix()),
            'Raw session identifiers must be redacted.'
        );
        System.assertEquals(
            false,
            safeValue.contains('?'),
            'Raw query strings must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains('#frag'),
            'Raw URL fragments must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains(SecurityIpTestInputs.IPV4),
            'Raw IP values must be redacted.'
        );
        System.assertEquals(
            false,
            safeValue.contains(SecurityIpTestInputs.IPV6),
            'Raw IPv6 values must be redacted.'
        );
    }

    private static void assertNoUnavailableForbiddenWording(String value) {
        String safeValue = String.valueOf(value).toLowerCase();
        for (
            String forbidden : new List<String>{
                'clean',
                'pass',
                'secure',
                'compliant',
                'healthy'
            }
        ) {
            System.assertEquals(
                false,
                safeValue.contains(forbidden),
                'Unavailable evidence must not use false posture wording: ' +
                forbidden
            );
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
            NamedCredentialScanner.forceAsyncCollectionForTest = false;
            NamedCredentialScanner.testNamedCredentialData = null;
            SecuritySelfCalloutEndpoint.namespacePrefixOverride = namespacePrefix;
            recordedToolingEndpoints.clear();
            Security_Scan__c scan = createScan('SEC-NAMED-CREDENTIALS');
            Test.setMock(
                HttpCalloutMock.class,
                new NamedCredentialToolingMock('mixed')
            );

            Test.startTest();
            NamedCredentialScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                6,
                getMetricsByKey(scan.Id)
                    .get('namedcredential.total_count')
                    .NumberValue__c,
                'Named Credential collection must succeed through the resolved self-callout endpoint.'
            );
            System.assert(
                recordedToolingEndpoints.size() > 1,
                'The preflight and the Named Credential Tooling requests must both be sent.'
            );
            for (String endpoint : recordedToolingEndpoints) {
                System.assert(
                    endpoint.startsWith(
                        expectedPrefix + '/services/data/v66.0/tooling/'
                    ),
                    'Every Named Credential Tooling request must use the resolved self-callout Named Credential reference.'
                );
            }
        }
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
        scan.Summary__c = 'Named Credential scanner test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private class NamedCredentialToolingMock implements HttpCalloutMock {
        private String mode;

        NamedCredentialToolingMock(String mode) {
            this.mode = mode;
        }

        public HttpResponse respond(HttpRequest request) {
            HttpResponse response = new HttpResponse();
            response.setHeader('Content-Type', 'application/json');

            if (
                !request.getEndpoint().contains('/services/data/v66.0/tooling/')
            ) {
                response.setStatusCode(200);
                response.setBody('{"success":true}');
                return response;
            }

            recordedToolingEndpoints.add(request.getEndpoint());
            System.assertEquals('GET', request.getMethod());
            System.assert(
                request.getEndpoint()
                    .startsWith(
                        SecuritySelfCalloutEndpoint.calloutPrefix() +
                        '/services/data/v66.0/tooling/'
                    )
            );

            if (
                request.getEndpoint()
                    .startsWith(
                        SecuritySelfCalloutEndpoint.calloutPrefix() +
                        '/services/data/v66.0/tooling/query/?q='
                    )
            ) {
                String decodedPreflightQuery = decodeQuery(
                    request.getEndpoint()
                );
                if (
                    decodedPreflightQuery.contains(' FROM SecurityHealthCheck ')
                ) {
                    response.setStatusCode(200);
                    response.setBody(
                        '{"size":1,"totalSize":1,"done":true,"records":[{"Id":"000000000000000AAA"}]}'
                    );
                    return response;
                }
            }

            if (mode == 'error') {
                response.setStatusCode(500);
                response.setBody(
                    '[{"message":"server unavailable secret=raw-secret-from-error ' +
                        rawAuthorizationErrorFragment() +
                        ' ' +
                        rawSessionIdErrorFragment() +
                        '","errorCode":"SERVER_ERROR"}]'
                );
                return response;
            }

            if (
                request.getEndpoint()
                    .endsWith(
                        '/services/data/v66.0/tooling/sobjects/NamedCredential/describe'
                    )
            ) {
                response.setStatusCode(200);
                response.setBody(namedCredentialDescribeBody());
                return response;
            }

            if (
                request.getEndpoint()
                    .endsWith(
                        '/services/data/v66.0/tooling/sobjects/ExternalCredential/describe'
                    )
            ) {
                response.setStatusCode(200);
                response.setBody(externalCredentialDescribeBody());
                return response;
            }

            System.assert(
                request.getEndpoint()
                    .startsWith(
                        SecuritySelfCalloutEndpoint.calloutPrefix() +
                        '/services/data/v66.0/tooling/query/?q='
                    )
            );
            System.assertEquals(
                false,
                request.getEndpoint().contains('+'),
                'Tooling API query spaces should be encoded as %20.'
            );

            String decodedQuery = decodeQuery(request.getEndpoint());

            if (decodedQuery.contains(' FROM NamedCredential ')) {
                assertSafeNamedCredentialQuery(decodedQuery);
                response.setStatusCode(200);
                response.setBody(
                    mode == 'empty'
                        ? '{"totalSize":0,"done":true,"records":[]}'
                        : namedCredentialQueryBody()
                );
                return response;
            }

            if (decodedQuery.contains(' FROM ExternalCredential ')) {
                assertSafeExternalCredentialQuery(decodedQuery);
                response.setStatusCode(200);
                response.setBody(
                    mode == 'empty'
                        ? '{"totalSize":0,"done":true,"records":[]}'
                        : externalCredentialQueryBody()
                );
                return response;
            }

            System.assert(false, 'Unexpected Tooling query: ' + decodedQuery);
            return response;
        }

        private String decodeQuery(String endpoint) {
            Integer queryIndex = endpoint.indexOf('?q=');
            return EncodingUtil.urlDecode(
                endpoint.substring(queryIndex + 3),
                'UTF-8'
            );
        }

        private void assertSafeNamedCredentialQuery(String decodedQuery) {
            System.assert(
                decodedQuery.startsWith('SELECT Id'),
                'NamedCredential query should start with Id.'
            );
            System.assert(
                decodedQuery.contains(' FROM NamedCredential LIMIT 5000'),
                'NamedCredential query should target NamedCredential.'
            );
            System.assert(
                decodedQuery.contains('Endpoint'),
                'Endpoint should be queried for host-level endpoint summary.'
            );
            System.assert(
                decodedQuery.contains('PrincipalType'),
                'PrincipalType should be queried for anonymous principal detection.'
            );
            System.assert(
                decodedQuery.contains('CalloutOptionsAllowMergeFieldsInHeader'),
                'Header merge flag should be queried.'
            );
            System.assert(
                decodedQuery.contains('CalloutOptionsAllowMergeFieldsInBody'),
                'Body merge flag should be queried.'
            );
            System.assertEquals(
                false,
                decodedQuery.contains('Password'),
                'Password fields must not be queried.'
            );
            System.assertEquals(
                false,
                decodedQuery.contains('Secret'),
                'Secret fields must not be queried.'
            );
            System.assertEquals(
                false,
                decodedQuery.contains('Token'),
                'Token fields must not be queried.'
            );
            System.assertEquals(
                false,
                decodedQuery.contains('PrivateKey'),
                'Private key fields must not be queried.'
            );
        }

        private void assertSafeExternalCredentialQuery(String decodedQuery) {
            System.assert(
                decodedQuery.startsWith('SELECT Id'),
                'ExternalCredential query should start with Id.'
            );
            System.assert(
                decodedQuery.contains(' FROM ExternalCredential LIMIT 5000'),
                'ExternalCredential query should target ExternalCredential.'
            );
            System.assert(
                decodedQuery.contains('AuthenticationProtocol'),
                'AuthenticationProtocol should be queried.'
            );
            System.assertEquals(
                false,
                decodedQuery.contains('Password'),
                'Password fields must not be queried.'
            );
            System.assertEquals(
                false,
                decodedQuery.contains('Secret'),
                'Secret fields must not be queried.'
            );
            System.assertEquals(
                false,
                decodedQuery.contains('Token'),
                'Token fields must not be queried.'
            );
            System.assertEquals(
                false,
                decodedQuery.contains('PrivateKey'),
                'Private key fields must not be queried.'
            );
        }

        private String namedCredentialDescribeBody() {
            return '{"fields":[' +
                '{"name":"Id"},{"name":"DeveloperName"},{"name":"MasterLabel"},{"name":"Endpoint"},' +
                '{"name":"PrincipalType"},{"name":"AuthProviderId"},{"name":"CalloutOptionsGenerateAuthorizationHeader"},' +
                '{"name":"CalloutOptionsAllowMergeFieldsInHeader"},{"name":"CalloutOptionsAllowMergeFieldsInBody"},' +
                '{"name":"ExternalCredentialName"},{"name":"CreatedDate"},{"name":"Password"},{"name":"SecretValue"},{"name":"Token"}' +
                ']}';
        }

        private String externalCredentialDescribeBody() {
            return '{"fields":[' +
                '{"name":"Id"},{"name":"DeveloperName"},{"name":"MasterLabel"},{"name":"AuthenticationProtocol"},{"name":"CreatedDate"},' +
                '{"name":"Password"},{"name":"ClientSecret"},{"name":"Token"}' +
                ']}';
        }

        private String namedCredentialQueryBody() {
            return '{"totalSize":6,"done":true,"records":[' +
                namedCredentialJson(
                    '0XA000000000001AAA',
                    'Secure_NC',
                    'Secure Named Credential',
                    'https://user:pass@api.good.example.com/v1/accounts?' +
                        rawAccessTokenQueryParam() +
                        '#frag',
                    'NamedPrincipal',
                    '0SO000000000001AAA',
                    true,
                    false,
                    false,
                    'Billing_External_Cred'
                ) +
                ',' +
                namedCredentialJson(
                    '0XA000000000002AAA',
                    'Anonymous_NC',
                    'Anonymous Named Credential',
                    'https://anonymous.example.com/public?' +
                    rawClientSecretQueryParam(),
                    'Anonymous',
                    null,
                    false,
                    false,
                    false,
                    null
                ) +
                ',' +
                namedCredentialJson(
                    '0XA000000000003AAA',
                    'Header_Merge_NC',
                    'Header Merge Named Credential',
                    'https://headers.example.com/api',
                    'NamedPrincipal',
                    null,
                    true,
                    true,
                    false,
                    'Header_External_Cred'
                ) +
                ',' +
                namedCredentialJson(
                    '0XA000000000004AAA',
                    'Body_Merge_NC',
                    'Body Merge Named Credential',
                    'https://body.example.com/api',
                    'NamedPrincipal',
                    null,
                    true,
                    false,
                    true,
                    'Body_External_Cred'
                ) +
                ',' +
                namedCredentialJson(
                    '0XA000000000005AAA',
                    'Http_NC',
                    'HTTP Named Credential',
                    'http://insecure.example.com/api?password=raw-password',
                    'NamedPrincipal',
                    null,
                    true,
                    false,
                    false,
                    'Legacy_External_Cred'
                ) +
                ',' +
                namedCredentialJson(
                    '0XA000000000006AAA',
                    'Missing_External_NC',
                    'Missing External Credential',
                    'https://missing.example.com/api',
                    'PerUser',
                    null,
                    true,
                    false,
                    false,
                    null
                ) +
                ']}';
        }

        private String externalCredentialQueryBody() {
            return '{"totalSize":2,"done":true,"records":[' +
                externalCredentialJson(
                    '0XC000000000001AAA',
                    'Billing_External_Cred',
                    'Billing External Credential',
                    'OAuth 2.0'
                ) +
                ',' +
                externalCredentialJson(
                    '0XC000000000002AAA',
                    'Header_External_Cred',
                    'Header External Credential',
                    'JWT Bearer'
                ) +
                ']}';
        }

        private String namedCredentialJson(
            String idValue,
            String developerName,
            String masterLabel,
            String endpoint,
            String principalType,
            String authProviderId,
            Boolean generateAuthorizationHeader,
            Boolean allowMergeFieldsInHeader,
            Boolean allowMergeFieldsInBody,
            String externalCredentialName
        ) {
            String body =
                '{"attributes":{"type":"NamedCredential"}' +
                ',"Id":"' +
                idValue +
                '"' +
                ',"DeveloperName":"' +
                developerName +
                '"' +
                ',"MasterLabel":"' +
                masterLabel +
                '"' +
                ',"Endpoint":"' +
                endpoint +
                '"' +
                ',"PrincipalType":"' +
                principalType +
                '"' +
                ',"AuthProviderId":' +
                jsonString(authProviderId) +
                ',"CalloutOptionsGenerateAuthorizationHeader":' +
                String.valueOf(generateAuthorizationHeader) +
                ',"CalloutOptionsAllowMergeFieldsInHeader":' +
                String.valueOf(allowMergeFieldsInHeader) +
                ',"CalloutOptionsAllowMergeFieldsInBody":' +
                String.valueOf(allowMergeFieldsInBody) +
                ',"ExternalCredentialName":' +
                jsonString(externalCredentialName) +
                ',"CreatedDate":"' +
                String.valueOf(Date.today().addDays(-60)) +
                'T00:00:00.000+0000"' +
                ',"Password":"raw-password"' +
                rawAuthorizationJsonField() +
                rawSessionIdJsonField();

            return body + '}';
        }

        private String externalCredentialJson(
            String idValue,
            String developerName,
            String masterLabel,
            String authenticationProtocol
        ) {
            return '{"attributes":{"type":"ExternalCredential"}' +
                ',"Id":"' +
                idValue +
                '"' +
                ',"DeveloperName":"' +
                developerName +
                '"' +
                ',"MasterLabel":"' +
                masterLabel +
                '"' +
                ',"AuthenticationProtocol":"' +
                authenticationProtocol +
                '"' +
                ',"CreatedDate":"' +
                String.valueOf(Date.today().addDays(-90)) +
                'T00:00:00.000+0000"' +
                rawClientSecretJsonField() +
                '}';
        }

        private String jsonString(String value) {
            return value == null ? 'null' : '"' + value + '"';
        }
    }

    private static String rawAccessTokenQueryParam() {
        return 'access_' + 'token=token-in-query';
    }

    private static String rawAuthorizationErrorFragment() {
        return 'authorization=' + rawAuthorizationValue();
    }

    private static String rawAuthorizationJsonField() {
        return ',"Author' + 'ization":"' + rawAuthorizationValue() + '"';
    }

    private static String rawAuthorizationValue() {
        return 'Bearer ' + 'abc123';
    }

    private static String rawClientSecretJsonField() {
        return ',"Client' + 'Secret":"raw-secret-from-external-credential"';
    }

    private static String rawClientSecretQueryParam() {
        return 'client_' + 'secret=raw-secret';
    }

    private static String rawSessionIdentifierPrefix() {
        return '00D' + '000000000001!AQ0AQ';
    }

    private static String rawSessionIdentifierValue() {
        return rawSessionIdentifierPrefix() + 'example';
    }

    private static String rawSessionIdErrorFragment() {
        return 'session_' + 'id=' + rawSessionIdentifierValue();
    }

    private static String rawSessionIdJsonField() {
        return ',"Session' + 'Id":"' + rawSessionIdentifierValue() + '"';
    }
}
