@IsTest
private class CertificateScannerTest {
    private static List<String> recordedToolingEndpoints = new List<String>();

    @IsTest
    static void scanCreatesMetricsFindingsAndSafeDetailsFromToolingApi() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            CertificateScanner.forceAsyncCollectionForTest = false;
            CertificateScanner.testCertificateData = null;
            Security_Scan__c scan = createScan('SEC-CERTIFICATES');
            Test.setMock(
                HttpCalloutMock.class,
                new CertificateToolingMock('mixed')
            );

            Test.startTest();
            CertificateScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                4,
                metricsByKey.get('certificate.total_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('certificate.expiring_30_days_count')
                    .NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('certificate.expiring_90_days_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('certificate.expired_count').NumberValue__c
            );
            System.assertEquals(
                'Certificates',
                metricsByKey.get('certificate.total_count').Section__c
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
                    SourceRecordName__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(
                3,
                findings.size(),
                'Expired, 30-day and 90-day certificates should create findings.'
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
                    'Certificate',
                    finding.SourceObjectApiName__c
                );
                assertNoRawSensitiveValues(finding.Evidence__c);
                assertNoRawSensitiveValues(finding.Recommendation__c);
            }

            System.assertEquals(2, highFindings);
            System.assertEquals(1, mediumFindings);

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
                8,
                details.size(),
                'Certificate inventory and risk metrics should have drill-down rows.'
            );

            Map<String, Integer> detailCountsByMetric = new Map<String, Integer>();

            for (Security_Scan_Detail__c detail : details) {
                detailCountsByMetric.put(
                    detail.MetricKey__c,
                    detailCountsByMetric.containsKey(detail.MetricKey__c)
                        ? detailCountsByMetric.get(detail.MetricKey__c) + 1
                        : 1
                );

                System.assertEquals(
                    'Certificate',
                    detail.SourceObjectApiName__c
                );
                System.assertEquals(true, detail.SensitiveDataRedacted__c);
                assertNoRawSensitiveValues(detail.Platform__c);
                assertNoRawSensitiveValues(detail.Application__c);
                assertNoRawSensitiveValues(detail.Evidence__c);
                assertNoRawSensitiveValues(detail.Recommendation__c);
            }

            System.assertEquals(
                4,
                detailCountsByMetric.get('certificate.total_count')
            );
            System.assertEquals(
                1,
                detailCountsByMetric.get('certificate.expiring_30_days_count')
            );
            System.assertEquals(
                2,
                detailCountsByMetric.get('certificate.expiring_90_days_count')
            );
            System.assertEquals(
                1,
                detailCountsByMetric.get('certificate.expired_count')
            );
        }
    }

    @IsTest
    static void scanHandlesEmptyCertificateResponseWithoutThrowing() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            CertificateScanner.forceAsyncCollectionForTest = false;
            CertificateScanner.testCertificateData = null;
            Security_Scan__c scan = createScan('SEC-CERTIFICATES-EMPTY');
            Test.setMock(
                HttpCalloutMock.class,
                new CertificateToolingMock('empty')
            );

            Test.startTest();
            CertificateScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                0,
                metricsByKey.get('certificate.total_count').NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('certificate.expiring_30_days_count')
                    .NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('certificate.expiring_90_days_count')
                    .NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('certificate.expired_count').NumberValue__c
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
            CertificateScanner.forceAsyncCollectionForTest = false;
            CertificateScanner.testCertificateData = null;
            Security_Scan__c scan = createScan('SEC-CERTIFICATES-ERROR');
            Test.setMock(
                HttpCalloutMock.class,
                new CertificateToolingMock('error')
            );

            Test.startTest();
            CertificateScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                0,
                metricsByKey.size(),
                'Tooling API failures must not create misleading certificate zero metrics.'
            );

            assertCertificateUnavailableEvidence(scan.Id, 'Unavailable', 500);
        }
    }

    @IsTest
    static void scanUsesPreflightGuardForNamedCredentialMissing() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            CertificateScanner.forceAsyncCollectionForTest = false;
            CertificateScanner.testCertificateData = null;
            SecurityToolingPreflightService.testPreflightResult = unavailablePreflightResult();
            Security_Scan__c scan = createScan('SEC-CERTIFICATES-PREFLIGHT');

            try {
                Test.startTest();
                CertificateScanner.scan(scan.Id);
                Test.stopTest();

                Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                    scan.Id
                );
                System.assertEquals(
                    0,
                    metricsByKey.size(),
                    'Missing self-callout setup must not create certificate zero metrics.'
                );
                assertCertificateUnavailableEvidence(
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
    static void scanHandlesMissingOptionalFields() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            CertificateScanner.forceAsyncCollectionForTest = false;
            CertificateScanner.testCertificateData = null;
            Security_Scan__c scan = createScan(
                'SEC-CERTIFICATES-MISSING-FIELDS'
            );
            Test.setMock(
                HttpCalloutMock.class,
                new CertificateToolingMock('missingOptional')
            );

            Test.startTest();
            CertificateScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                1,
                metricsByKey.get('certificate.total_count').NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('certificate.expiring_30_days_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('certificate.expiring_90_days_count')
                    .NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('certificate.expired_count').NumberValue__c
            );

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    SourceRecordName__c,
                    ApiType__c,
                    Platform__c,
                    Evidence__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(2, details.size());

            for (Security_Scan_Detail__c detail : details) {
                System.assertEquals('Certificate', detail.ApiType__c);
                assertNoRawSensitiveValues(detail.Platform__c);
                assertNoRawSensitiveValues(detail.Evidence__c);
            }
        }
    }

    @IsTest
    static void scanDefersCollectionWhenCalloutWouldFollowPendingDml() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            CertificateScanner.forceAsyncCollectionForTest = true;
            CertificateScanner.testCertificateData = null;
            Security_Scan__c scan = createScan('SEC-CERTIFICATES-DEFER');
            Test.setMock(
                HttpCalloutMock.class,
                new CertificateToolingMock('mixed')
            );

            Test.startTest();
            CertificateScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                4,
                metricsByKey.get('certificate.total_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('certificate.expiring_30_days_count')
                    .NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('certificate.expiring_90_days_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('certificate.expired_count').NumberValue__c
            );

            CertificateScanner.forceAsyncCollectionForTest = false;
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
                CertificateScanner.scan(null);
            } catch (CertificateScanner.CertificateScannerException ex) {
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

    private static void assertCertificateUnavailableEvidence(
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
        System.assertEquals('certificate.total_count', details[0].MetricKey__c);
        System.assertEquals(
            'Certificate Availability',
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
            findings[0].FindingKey__c.startsWith('certificate.availability:')
        );
        System.assertEquals('Certificate', findings[0].SourceObjectApiName__c);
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
            'en=abc123 sess' +
            'ion_id=' +
            rawSessionIdentifierValue() +
            (' raw IP ' +
            SecurityIpTestInputs.IPV4 +
            ' and ' +
            SecurityIpTestInputs.IPV6 +
            ' certificate_') +
            'body=raw-certificate-body private_' +
            'key=raw-private-key.';
        preflightResult.namedCredentialDeveloperName = 'Security_Observatory_Self';
        return preflightResult;
    }

    private static void assertNoRawSensitiveValues(String value) {
        String safeValue = String.valueOf(value);
        System.assertEquals(
            false,
            safeValue.contains('-----BEGIN CERTIFICATE-----'),
            'Certificate body must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains('-----BEGIN PRIVATE KEY-----'),
            'Private key material must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains('raw-private-key'),
            'Private key values must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains('abc123'),
            'Raw token-like values must be redacted.'
        );
        System.assertEquals(
            false,
            safeValue.contains('serial-sensitive'),
            'Serial numbers should not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains('raw-secret-from-error'),
            'Raw error secrets must be redacted.'
        );
        System.assertEquals(
            false,
            safeValue.contains(rawSessionIdentifierPrefix()),
            'Raw session identifiers must be redacted.'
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
    static void topIssuesRetainsAtMostOneEvidencePage() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'certcap'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-CERTIFICATE-CAP');
            CertificateScanner.CertificateData data = new CertificateScanner.CertificateData();
            for (Integer index = 0; index < 40; index++) {
                CertificateScanner.CertificateRecord certificateRecord = new CertificateScanner.CertificateRecord();
                certificateRecord.certificateId = 'certificate-' + index;
                certificateRecord.developerName = 'Certificate_' + index;
                certificateRecord.masterLabel = 'Certificate ' + index;
                certificateRecord.expirationDate = Date.today()
                    .addDays(-index - 1);
                data.certificates.add(certificateRecord);
            }

            Test.startTest();
            CertificateScanner.scanWithCertificateData(scan.Id, data);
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
            CertificateScanner.forceAsyncCollectionForTest = false;
            CertificateScanner.testCertificateData = null;
            SecuritySelfCalloutEndpoint.namespacePrefixOverride = namespacePrefix;
            recordedToolingEndpoints.clear();
            Security_Scan__c scan = createScan('SEC-CERTIFICATES');
            Test.setMock(
                HttpCalloutMock.class,
                new CertificateToolingMock('mixed')
            );

            Test.startTest();
            CertificateScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                4,
                getMetricsByKey(scan.Id)
                    .get('certificate.total_count')
                    .NumberValue__c,
                'Certificate collection must succeed through the resolved self-callout endpoint.'
            );
            System.assert(
                recordedToolingEndpoints.size() > 1,
                'The preflight and the certificate Tooling requests must both be sent.'
            );
            for (String endpoint : recordedToolingEndpoints) {
                System.assert(
                    endpoint.startsWith(
                        expectedPrefix + '/services/data/v66.0/tooling/'
                    ),
                    'Every certificate Tooling request must use the resolved self-callout Named Credential reference.'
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
        scan.Summary__c = 'Certificate scanner test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private class CertificateToolingMock implements HttpCalloutMock {
        private String mode;

        CertificateToolingMock(String mode) {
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

            if (
                request.getEndpoint()
                    .endsWith(
                        '/services/data/v66.0/tooling/sobjects/Certificate/describe'
                    )
            ) {
                response.setStatusCode(200);
                response.setBody(
                    mode == 'missingOptional'
                        ? missingOptionalDescribeBody()
                        : describeBody()
                );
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

            if (decodedQuery.contains(' FROM SecurityHealthCheck ')) {
                response.setStatusCode(200);
                response.setBody(
                    '{"size":1,"totalSize":1,"done":true,"records":[{"Id":"000000000000000AAA"}]}'
                );
                return response;
            }

            assertSafeCertificateQuery(decodedQuery);

            if (mode == 'error') {
                response.setStatusCode(500);
                response.setBody(
                    '[{"message":"server unavailable secret=raw-secret-from-error ' +
                        rawPrivateKeyErrorFragment() +
                        '","errorCode":"SERVER_ERROR"}]'
                );
                return response;
            }

            response.setStatusCode(200);

            if (mode == 'empty') {
                response.setBody('{"totalSize":0,"done":true,"records":[]}');
            } else if (mode == 'missingOptional') {
                response.setBody(missingOptionalCertificateBody());
            } else {
                response.setBody(mixedCertificateBody());
            }

            return response;
        }

        private String decodeQuery(String endpoint) {
            Integer queryIndex = endpoint.indexOf('?q=');
            return EncodingUtil.urlDecode(
                endpoint.substring(queryIndex + 3),
                'UTF-8'
            );
        }

        private void assertSafeCertificateQuery(String decodedQuery) {
            System.assert(
                decodedQuery.startsWith('SELECT Id'),
                'Certificate query should start with Id.'
            );
            System.assert(
                decodedQuery.contains(' FROM Certificate LIMIT 5000'),
                'Certificate query should target Certificate.'
            );
            System.assertEquals(
                false,
                decodedQuery.contains('CertificateBody'),
                'Certificate body must not be queried.'
            );
            System.assertEquals(
                false,
                decodedQuery.contains('Certificate,'),
                'Raw certificate material must not be queried.'
            );
            System.assertEquals(
                false,
                decodedQuery.contains('PrivateKey'),
                'Private key fields must not be queried.'
            );
            System.assertEquals(
                false,
                decodedQuery.contains('SerialNumber'),
                'Serial numbers should not be queried.'
            );
            System.assertEquals(
                false,
                decodedQuery.contains('Fingerprint'),
                'Fingerprints should not be queried.'
            );
        }

        private String describeBody() {
            return '{"fields":[' +
                '{"name":"Id"},{"name":"DeveloperName"},{"name":"MasterLabel"},{"name":"ExpirationDate"},' +
                '{"name":"KeySize"},{"name":"CertificateType"},{"name":"IsActive"},{"name":"OptionsIsActiveCert"},' +
                '{"name":"CreatedDate"},{"name":"Certificate"},{"name":"PrivateKey"},{"name":"SerialNumber"},{"name":"Fingerprint"}' +
                ']}';
        }

        private String missingOptionalDescribeBody() {
            return '{"fields":[{"name":"Id"},{"name":"MasterLabel"},{"name":"ExpirationDate"}]}';
        }

        private String mixedCertificateBody() {
            return '{"totalSize":4,"done":true,"records":[' +
                certificateJson(
                    '0P1000000000001AAA',
                    'Expired_API',
                    'Expired API Certificate',
                    Date.today().addDays(-2),
                    '2048',
                    'SelfSigned',
                    true,
                    true
                ) +
                ',' +
                certificateJson(
                    '0P1000000000002AAA',
                    'Thirty_Day_API',
                    '30 Day API Certificate',
                    Date.today().addDays(10),
                    '2048',
                    'CA Signed',
                    true,
                    true
                ) +
                ',' +
                certificateJson(
                    '0P1000000000003AAA',
                    'Ninety_Day_API',
                    '90 Day API Certificate',
                    Date.today().addDays(60),
                    '4096',
                    'CA Signed',
                    true,
                    true
                ) +
                ',' +
                certificateJson(
                    '0P1000000000004AAA',
                    'Healthy_API',
                    'Healthy API Certificate',
                    Date.today().addDays(180),
                    '4096',
                    'SelfSigned',
                    false,
                    true
                ) +
                ']}';
        }

        private String missingOptionalCertificateBody() {
            return '{"totalSize":1,"done":true,"records":[' +
                '{"attributes":{"type":"Certificate"},"Id":"0P1000000000010AAA","MasterLabel":"Optional Field Certificate","ExpirationDate":"' +
                String.valueOf(Date.today().addDays(45)) +
                '"}' +
                ']}';
        }

        private String certificateJson(
            String idValue,
            String developerName,
            String masterLabel,
            Date expirationDate,
            String keySize,
            String certificateType,
            Boolean isActive,
            Boolean includeSensitiveExtras
        ) {
            String body =
                '{"attributes":{"type":"Certificate"}' +
                ',"Id":"' +
                idValue +
                '"' +
                ',"DeveloperName":"' +
                developerName +
                '"' +
                ',"MasterLabel":"' +
                masterLabel +
                '"' +
                ',"ExpirationDate":"' +
                String.valueOf(expirationDate) +
                '"' +
                ',"KeySize":"' +
                keySize +
                '"' +
                ',"CertificateType":"' +
                certificateType +
                '"' +
                ',"IsActive":' +
                String.valueOf(isActive) +
                ',"CreatedDate":"' +
                String.valueOf(Date.today().addDays(-365)) +
                'T00:00:00.000+0000"';

            if (includeSensitiveExtras) {
                body +=
                    ',"Certificate":"' +
                    rawCertificateBody() +
                    '"' +
                    ',"PrivateKey":"' +
                    rawPrivateKeyBody() +
                    '"' +
                    ',"SerialNumber":"serial-sensitive"' +
                    ',"Fingerprint":"fingerprint-sensitive"' +
                    ',"SessionNote":"' +
                    rawSessionIdentifierValue() +
                    '"';
            }

            return body + '}';
        }
    }

    private static String rawCertificateBody() {
        return '-----BEGIN CERTIFICATE-----' +
            'abc123-----END CERTIFICATE-----';
    }

    private static String rawPrivateKeyBody() {
        return '-----BEGIN PRIVATE KEY-----' +
            'raw-private-key-----END PRIVATE KEY-----';
    }

    private static String rawPrivateKeyErrorFragment() {
        return 'private_' + 'key=raw-private-key';
    }

    private static String rawSessionIdentifierPrefix() {
        return '00D' + '000000000001!AQ0AQ';
    }

    private static String rawSessionIdentifierValue() {
        return rawSessionIdentifierPrefix() + 'example';
    }
}
