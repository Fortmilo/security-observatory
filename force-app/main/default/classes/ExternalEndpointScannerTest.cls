@IsTest
private class ExternalEndpointScannerTest {
    private static final String RAW_QUERY_FAILURE_MARKER = 'raw-query-failure-marker';

    @IsTest
    static void namedCredentialDescribeUsesCanonicalReadableNames() {
        Map<String, Schema.SObjectField> actualFields = Schema.getGlobalDescribe()
            .get('NamedCredential')
            .getDescribe()
            .fields.getMap();
        System.assert(actualFields.keySet().contains('masterlabel'));
        System.assert(
            !new Set<String>(actualFields.keySet()).contains('MasterLabel')
        );
        Set<String> names = ExternalEndpointScanner.readableNamedCredentialFields(
            actualFields,
            true
        );
        System.assert(names.contains('MasterLabel'));
        System.assert(names.contains('DeveloperName'));
        System.assert(names.contains('Endpoint'));
        System.assertEquals(
            0,
            ExternalEndpointScanner.readableNamedCredentialFields(
                    actualFields,
                    false
                )
                .size()
        );
        Map<String, Schema.SObjectField> subset = new Map<String, Schema.SObjectField>{
            'developername' => actualFields.get('DeveloperName')
        };
        System.assertEquals(
            new Set<String>{ 'DeveloperName' },
            ExternalEndpointScanner.readableNamedCredentialFields(subset, true)
        );
    }

    @IsTest
    static void namedCredentialIdOnlyPreservesCountAndLimitedEvidence() {
        assertNamedProjection(
            new Set<String>{ 'Id' },
            new Map<String, Object>{
                'MasterLabel' => 'Must not escape the requested projection',
                'Endpoint' => 'https://hidden.example.test'
            },
            'Name unavailable',
            'Endpoint unavailable or not captured',
            true
        );
    }

    @IsTest
    static void namedCredentialBlankEndpointDoesNotClaimAbsentConfiguration() {
        assertNamedProjection(
            new Set<String>{ 'Id', 'MasterLabel', 'DeveloperName', 'Endpoint' },
            new Map<String, Object>{
                'MasterLabel' => ' ',
                'DeveloperName' => 'Readable_Developer_Name',
                'Endpoint' => null
            },
            'Readable_Developer_Name',
            'Endpoint not returned by source',
            true
        );
    }

    @IsTest
    static void namedCredentialBlankNamesRemainUnavailable() {
        assertNamedProjection(
            new Set<String>{ 'Id', 'MasterLabel', 'DeveloperName', 'Endpoint' },
            new Map<String, Object>{
                'MasterLabel' => ' ',
                'DeveloperName' => null,
                'Endpoint' => 'https://safe.example.test'
            },
            'Name unavailable',
            'https://safe.example.test',
            true
        );
    }

    @IsTest
    static void namedCredentialWithheldFieldsRespectReadableProjection() {
        assertNamedProjection(
            new Set<String>{ 'Id', 'DeveloperName' },
            new Map<String, Object>{
                'MasterLabel' => 'Withheld label',
                'DeveloperName' => 'Readable_Developer_Name',
                'Endpoint' => 'https://withheld.example.test'
            },
            'Readable_Developer_Name',
            'Endpoint unavailable or not captured',
            true
        );
    }

    @IsTest
    static void namedCredentialZeroAndUnavailableRemainDistinct() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('nczero');
        System.runAs(admin) {
            StubQueryRowsProvider provider = new StubQueryRowsProvider();
            provider.namedFieldsOverride = new Set<String>{ 'Id' };
            ExternalEndpointScanner.queryRowsProvider = provider;
            Security_Scan__c zeroScan = createScan('NC-ZERO');
            Security_Scan__c unavailableScan = createScan('NC-UNAVAILABLE');
            Test.startTest();
            ExternalEndpointScanner.scan(zeroScan.Id);
            provider.namedFieldsOverride.clear();
            ExternalEndpointScanner.scan(unavailableScan.Id);
            Test.stopTest();
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :zeroScan.Id
                        AND MetricKey__c = 'external_endpoints.named_credentials_count'
                        AND NumberValue__c = 0
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :unavailableScan.Id
                        AND MetricKey__c = 'external_endpoints.named_credentials_count'
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :unavailableScan.Id
                        AND MetricKey__c = 'external_endpoints.coverage_check'
                    WITH USER_MODE
                ]
            );
        }
    }

    @IsTest
    static void namedCredentialQueryFailureKeepsOtherConfirmedZeros() {
        assertEndpointSourceFailure('NamedCredential', false);
    }

    @IsTest
    static void externalCredentialQueryFailureKeepsOtherConfirmedZeros() {
        assertEndpointSourceFailure('ExternalCredential', false);
    }

    @IsTest
    static void remoteSiteQueryFailureKeepsOtherConfirmedZeros() {
        assertEndpointSourceFailure('RemoteProxy', false);
    }

    @IsTest
    static void corsQueryFailureKeepsOtherConfirmedZeros() {
        assertEndpointSourceFailure('CorsWhitelistEntry', false);
    }

    @IsTest
    static void cspQueryFailureKeepsOtherConfirmedZeros() {
        assertEndpointSourceFailure('CspTrustedSite', false);
    }

    @IsTest
    static void namedCredentialDescribeFailureKeepsOtherConfirmedZeros() {
        assertEndpointSourceFailure('NamedCredential', true);
    }

    @IsTest
    static void externalCredentialDescribeFailureKeepsOtherConfirmedZeros() {
        assertEndpointSourceFailure('ExternalCredential', true);
    }

    @IsTest
    static void remoteSiteDescribeFailureKeepsOtherConfirmedZeros() {
        assertEndpointSourceFailure('RemoteProxy', true);
    }

    @IsTest
    static void corsDescribeFailureKeepsOtherConfirmedZeros() {
        assertEndpointSourceFailure('CorsWhitelistEntry', true);
    }

    @IsTest
    static void cspDescribeFailureKeepsOtherConfirmedZeros() {
        assertEndpointSourceFailure('CspTrustedSite', true);
    }

    private static void assertEndpointSourceFailure(
        String failedObjectApiName,
        Boolean failDescribe
    ) {
        User admin = SecurityObservatoryTestAccess.createAdminUser(
            (failDescribe ? 'endpointdesc' : 'endpointquery') +
            failedObjectApiName.left(4).toLowerCase()
        );
        System.runAs(admin) {
            StubQueryRowsProvider provider = new StubQueryRowsProvider();
            if (failDescribe) {
                provider.failingDescribeObjectApiNames.add(failedObjectApiName);
            } else {
                provider.failingObjectApiNames.add(failedObjectApiName);
            }
            ExternalEndpointScanner.queryRowsProvider = provider;
            Security_Scan__c scan = createScan(
                (failDescribe ? 'ENDPOINT-DESCRIBE-' : 'ENDPOINT-QUERY-') +
                failedObjectApiName
            );

            Test.startTest();
            ExternalEndpointScanner.scan(scan.Id);
            Test.stopTest();

            Set<String> expectedMetricKeys = new Set<String>{
                'external_endpoints.remote_site_settings_count',
                'external_endpoints.cors_origins_count',
                'external_endpoints.csp_trusted_sites_count'
            };
            if (failedObjectApiName == 'RemoteProxy') {
                expectedMetricKeys.remove(
                    'external_endpoints.remote_site_settings_count'
                );
            } else if (failedObjectApiName == 'CorsWhitelistEntry') {
                expectedMetricKeys.remove(
                    'external_endpoints.cors_origins_count'
                );
            } else if (failedObjectApiName == 'CspTrustedSite') {
                expectedMetricKeys.remove(
                    'external_endpoints.csp_trusted_sites_count'
                );
            }

            Map<String, Decimal> metricsByKey = new Map<String, Decimal>();
            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'external_endpoints.%'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric.NumberValue__c);
            }
            System.assertEquals(expectedMetricKeys, metricsByKey.keySet());
            for (String metricKey : expectedMetricKeys) {
                System.assertEquals(0, metricsByKey.get(metricKey), metricKey);
            }
            System.assert(
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'external_endpoints.coverage_check'
                    WITH USER_MODE
                ] > 0,
                failedObjectApiName +
                ' failures must retain a safe coverage limitation.'
            );
        }
    }

    @IsTest
    static void namedCredentialReadableProjectionRetainsSanitisedContext() {
        assertNamedProjection(
            new Set<String>{ 'Id', 'MasterLabel', 'DeveloperName', 'Endpoint' },
            new Map<String, Object>{
                'MasterLabel' => 'Readable label',
                'DeveloperName' => 'Readable_Developer_Name',
                'Endpoint' => 'https://user:pass@safe.example.test/path?' +
                rawAccessTokenQueryParam() +
                '#fragment'
            },
            'Readable label',
            'https://safe.example.test/path',
            false
        );
    }

    private static void assertNamedProjection(
        Set<String> fields,
        Map<String, Object> values,
        String expectedName,
        String expectedEndpoint,
        Boolean limited
    ) {
        User admin = SecurityObservatoryTestAccess.createAdminUser('ncproof');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('NAMED-CREDENTIAL-PROJECTION');
            StubQueryRowsProvider provider = new StubQueryRowsProvider();
            provider.namedFieldsOverride = fields;
            values.put('Id', '0XA000000000022AAA');
            provider.rowsByObjectApiName.put(
                'NamedCredential',
                new List<Map<String, Object>>{ values }
            );
            ExternalEndpointScanner.queryRowsProvider = provider;
            Test.startTest();
            ExternalEndpointScanner.scan(scan.Id);
            Test.stopTest();
            System.assertEquals(
                fields,
                new Set<String>(
                    provider.selectedFieldsByObject.get('NamedCredential')
                )
            );
            Security_Metric__c metric = [
                SELECT NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'external_endpoints.named_credentials_count'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(1, metric.NumberValue__c);
            Security_Scan_Detail__c detail = [
                SELECT
                    SubjectName__c,
                    SubjectUsername__c,
                    Status__c,
                    Evidence__c,
                    SensitiveDataRedacted__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'external_endpoints.named_credentials_count'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(expectedName, detail.SubjectName__c);
            System.assertEquals(expectedEndpoint, detail.SubjectUsername__c);
            System.assertEquals('Unknown', detail.Status__c);
            System.assertEquals(true, detail.SensitiveDataRedacted__c);
            System.assert(!detail.Evidence__c.contains('Status=Active'));
            System.assert(!detail.Evidence__c.contains('abc'));
            Integer gaps = [
                SELECT COUNT()
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'external_endpoints.coverage_check'
                WITH USER_MODE
            ];
            System.assertEquals(limited ? 1 : 0, gaps);
        }
    }

    @IsTest
    static void redactionStripsUnsafeUrlParts() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            System.assertEquals(
                'https://api.example.com/v1/resource',
                ExternalEndpointScanner.redactEndpointForDisplay(
                    'https://user:pass@api.example.com/v1/resource?' +
                        rawAccessTokenQueryParam() +
                        '#frag'
                )
            );
            System.assertEquals(
                'https://api.example.com/[redacted]/value',
                ExternalEndpointScanner.redactEndpointForDisplay(
                    'https://api.example.com/token/value?password=bad'
                )
            );
            System.assertEquals(
                'http://legacy.example.com/api',
                ExternalEndpointScanner.redactEndpointForDisplay(
                    'http://legacy.example.com/api?' + rawSessionIdQueryParam()
                )
            );
            System.assertEquals(
                'Unsupported endpoint scheme redacted',
                ExternalEndpointScanner.redactEndpointForDisplay(
                    'ftp://user:pass@files.example.com/token/abc?secret=bad#frag'
                )
            );
            System.assertEquals(
                'Invalid endpoint redacted',
                ExternalEndpointScanner.redactEndpointForDisplay(
                    'https://?' + rawClientSecretQueryParam()
                )
            );
            System.assertEquals(
                'relative/[redacted]/value',
                ExternalEndpointScanner.redactEndpointForDisplay(
                    'relative/access_token/value?password=bad#frag'
                )
            );
            System.assertEquals(
                'Endpoint not exposed',
                ExternalEndpointScanner.redactEndpointForDisplay('   ')
            );
            System.assertEquals(
                'https://api.example.com',
                ExternalEndpointScanner.redactEndpointForDisplay(
                    'https://api.example.com/'
                )
            );
            System.assertEquals(
                'https://api.example.com/[redacted]/[redacted]/[redacted]/[redacted]',
                ExternalEndpointScanner.redactEndpointForDisplay(
                    'https://api.example.com/password/passwd/api_key/client_secret'
                )
            );
            System.assertEquals(
                'https://[redacted]/resource',
                ExternalEndpointScanner.redactEndpointForDisplay(
                    ('https://' + SecurityIpTestInputs.IPV4 + '/resource')
                )
            );
            System.assertEquals(
                'https://[redacted]/resource',
                ExternalEndpointScanner.redactEndpointForDisplay(
                    ('https://[' + SecurityIpTestInputs.IPV6 + ']/resource')
                )
            );
        }
    }

    @IsTest
    static void helperClassificationBranchesRemainSafe() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            ExternalEndpointScanner.EndpointRecord namedJwt = buildEndpoint(
                'Named Credential',
                'NamedCredential',
                '0XA000000000010AAA',
                'JWT Named Credential',
                'https://jwt.example.com',
                'Disabled',
                null
            );
            namedJwt.authenticationType = 'JWT Bearer';

            ExternalEndpointScanner.EndpointRecord namedPrincipal = buildEndpoint(
                'Named Credential',
                'NamedCredential',
                '0XA000000000011AAA',
                'Named Principal Credential',
                'https://principal.example.com',
                'Active',
                null
            );
            namedPrincipal.principalType = 'Named Principal';

            ExternalEndpointScanner.EndpointRecord perUser = buildEndpoint(
                'External Credential',
                'ExternalCredential',
                '0XC000000000010AAA',
                'Per User External Credential',
                null,
                'Configured',
                null
            );
            perUser.authenticationType = 'Per User';

            ExternalEndpointScanner.EndpointRecord certificate = buildEndpoint(
                'External Credential',
                'ExternalCredential',
                '0XC000000000011AAA',
                'Certificate External Credential',
                null,
                'Unknown',
                null
            );
            certificate.authenticationType = 'Certificate';

            ExternalEndpointScanner.EndpointRecord usernamePassword = buildEndpoint(
                'External Credential',
                'ExternalCredential',
                '0XC000000000012AAA',
                'Username Password External Credential',
                null,
                'Configured',
                null
            );
            usernamePassword.authenticationType = 'Username Password';

            ExternalEndpointScanner.EndpointRecord anonymous = buildEndpoint(
                'External Credential',
                'ExternalCredential',
                '0XC000000000013AAA',
                'Anonymous External Credential',
                null,
                'Configured',
                null
            );
            anonymous.authenticationType = 'Anonymous';

            ExternalEndpointScanner.EndpointRecord safeCors = buildEndpoint(
                'Cross-Origin Resource Sharing Origin',
                'CorsWhitelistEntry',
                '0CW000000000010AAA',
                'Narrow Origin',
                'https://app.example.com',
                'Active',
                null
            );

            ExternalEndpointScanner.EndpointRecord inactiveCsp = buildEndpoint(
                'Content Security Policy Trusted Site',
                'CspTrustedSite',
                '0CS000000000010AAA',
                'Inactive CSP',
                'https://cdn.example.com/assets',
                'Inactive',
                'img-src'
            );

            ExternalEndpointScanner.EndpointRecord blankCors = buildEndpoint(
                'Cross-Origin Resource Sharing Origin',
                'CorsWhitelistEntry',
                '0CW000000000011AAA',
                'Blank Origin',
                null,
                'Active',
                null
            );
            ExternalEndpointScanner.EndpointRecord contextlessExternalCredential = buildExternalCredential(
                'Contextless External Credential',
                'OAuth 2.0'
            );
            contextlessExternalCredential.externalCredentialName = 'Parent External Credential';
            ExternalEndpointScanner.EndpointRecord hardCodedWithoutClass = buildHardCodedEndpoint(
                null,
                'https://literal.example.com/token/value'
            );
            ExternalEndpointScanner.EndpointRecord remoteSiteHttp = buildEndpoint(
                'Remote Site Setting',
                'RemoteSiteSetting',
                '0RS000000000010AAA',
                null,
                'http://legacy.example.com/api',
                'Active',
                null
            );

            System.assert(
                ExternalEndpointScanner.describeEndpointForTest(namedJwt)
                    .contains('JWT Bearer')
            );
            System.assert(
                ExternalEndpointScanner.describeEndpointForTest(namedJwt)
                    .contains('Inactive')
            );
            System.assert(
                ExternalEndpointScanner.describeEndpointForTest(namedPrincipal)
                    .contains('Named Principal')
            );
            System.assert(
                ExternalEndpointScanner.describeEndpointForTest(perUser)
                    .contains('Per User')
            );
            System.assert(
                ExternalEndpointScanner.describeEndpointForTest(certificate)
                    .contains('Certificate')
            );
            System.assert(
                ExternalEndpointScanner.describeEndpointForTest(
                        usernamePassword
                    )
                    .contains('Username Password')
            );
            System.assert(
                ExternalEndpointScanner.describeEndpointForTest(anonymous)
                    .contains('Anonymous')
            );
            System.assert(
                ExternalEndpointScanner.describeEndpointForTest(safeCors)
                    .contains('false')
            );
            System.assert(
                ExternalEndpointScanner.describeEndpointForTest(inactiveCsp)
                    .contains('img-src')
            );
            System.assert(
                ExternalEndpointScanner.describeEndpointForTest(blankCors)
                    .contains('false')
            );
            System.assert(
                ExternalEndpointScanner.describeEndpointForTest(
                        contextlessExternalCredential
                    )
                    .contains('External Credential Parent External Credential')
            );
            System.assert(
                ExternalEndpointScanner.describeEndpointForTest(
                        hardCodedWithoutClass
                    )
                    .contains('Apex source not captured')
            );
            System.assert(
                ExternalEndpointScanner.describeEndpointForTest(remoteSiteHttp)
                    .contains('HTTP')
            );
            System.assert(
                ExternalEndpointScanner.describeEndpointForTest(null)
                    .contains('Endpoint not exposed')
            );
        }
    }

    @IsTest
    static void scanCreatesMetricsFindingsSourcesAndSafeDetails() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            ExternalEndpointScanner.testEndpointRecords = new List<ExternalEndpointScanner.EndpointRecord>{
                buildEndpoint(
                    'Named Credential',
                    'NamedCredential',
                    '0XA000000000001AAA',
                    'Billing API',
                    'https://api.billing.example.com/v1/accounts?' +
                        rawAccessTokenQueryParam() +
                        '#frag',
                    'Active',
                    null
                ),
                buildExternalCredential(
                    'Billing External Credential',
                    'OAuth 2.0'
                ),
                buildEndpoint(
                    'Remote Site Setting',
                    'RemoteProxy',
                    '0RP000000000001AAA',
                    'Legacy API',
                    'http://legacy.example.com/api?password=bad',
                    'Active',
                    null
                ),
                buildEndpoint(
                    'Cross-Origin Resource Sharing Origin',
                    'CorsWhitelistEntry',
                    '0CW000000000001AAA',
                    'Wildcard Origin',
                    'https://*.example.com?secret=bad',
                    'Active',
                    null
                ),
                buildEndpoint(
                    'Content Security Policy Trusted Site',
                    'CspTrustedSite',
                    '0CS000000000001AAA',
                    'Wildcard CDN',
                    'https://cdn.example.com/*?token=bad',
                    'Active',
                    'connect-src'
                ),
                buildHardCodedEndpoint(
                    'PaymentCallout',
                    'https://hardcoded.example.com/payments/sessionId/abc?' +
                    rawRefreshTokenQueryParam()
                )
            };

            Test.startTest();
            ExternalEndpointScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'external_endpoints.%'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(9, metricsByKey.size());
            System.assertEquals(
                1,
                metricsByKey.get('external_endpoints.named_credentials_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get(
                        'external_endpoints.external_credentials_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get(
                        'external_endpoints.remote_site_settings_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('external_endpoints.cors_origins_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('external_endpoints.csp_trusted_sites_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get(
                        'external_endpoints.hard_coded_apex_endpoint_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                4,
                metricsByKey.get(
                        'external_endpoints.non_named_credential_endpoint_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('external_endpoints.http_endpoint_count')
                    .NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('external_endpoints.broad_origin_or_csp_count')
                    .NumberValue__c
            );
            System.assertEquals(
                'High',
                metricsByKey.get('external_endpoints.http_endpoint_count')
                    .Severity__c
            );
            System.assertEquals(
                'Medium',
                metricsByKey.get('external_endpoints.broad_origin_or_csp_count')
                    .Severity__c
            );

            System.assertEquals(
                6,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Source__c
                    WHERE
                        SourceRecordName__c IN (
                            'Billing API',
                            'Billing External Credential',
                            'Legacy API',
                            'Wildcard Origin',
                            'Wildcard CDN',
                            'PaymentCallout'
                        )
                    WITH USER_MODE
                ]
            );

            Map<String, Security_Finding__c> findingsByRule = new Map<String, Security_Finding__c>();

            for (Security_Finding__c finding : [
                SELECT
                    FindingKey__c,
                    Severity__c,
                    Category__c,
                    RiskScore__c,
                    Evidence__c,
                    Recommendation__c,
                    SourceRecordId__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                findingsByRule.put(
                    finding.FindingKey__c.substringBefore(':'),
                    finding
                );
            }

            System.assertEquals(4, findingsByRule.size());
            System.assertEquals(
                'High',
                findingsByRule.get(
                        'external_endpoints.hard_coded_apex_endpoint'
                    )
                    .Severity__c
            );
            System.assertEquals(
                'Apex',
                findingsByRule.get(
                        'external_endpoints.hard_coded_apex_endpoint'
                    )
                    .Category__c
            );
            System.assertEquals(
                'High',
                findingsByRule.get('external_endpoints.http_endpoint')
                    .Severity__c
            );
            System.assertEquals(
                80,
                findingsByRule.get('external_endpoints.http_endpoint')
                    .RiskScore__c
            );
            System.assertEquals(
                'Medium',
                findingsByRule.get('external_endpoints.remote_site_review')
                    .Severity__c
            );
            System.assertEquals(
                'Medium',
                findingsByRule.get('external_endpoints.broad_origin_or_csp')
                    .Severity__c
            );

            for (Security_Finding__c finding : findingsByRule.values()) {
                System.assertEquals(null, finding.SourceRecordId__c);
                System.assert(!finding.Evidence__c.contains('access_token'));
                System.assert(!finding.Evidence__c.contains('refresh_token'));
                System.assert(!finding.Evidence__c.contains('sessionId='));
                System.assert(!finding.Evidence__c.contains('password='));
                System.assert(!finding.Evidence__c.contains('secret='));
                System.assert(
                    finding.Recommendation__c.contains('Review') ||
                    finding.Recommendation__c.contains('Assess')
                );
                System.assert(
                    finding.Recommendation__c.contains(
                        'Observatory does not change org configuration'
                    )
                );
            }

            List<Security_Scan_Detail__c> detailRows = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    SubjectName__c,
                    SubjectUsername__c,
                    SourceObjectApiName__c,
                    SourceRecordId__c,
                    SourceRecordName__c,
                    Status__c,
                    Count__c,
                    Application__c,
                    Platform__c,
                    LoginType__c,
                    ApiType__c,
                    RiskLevel__c,
                    Evidence__c,
                    Recommendation__c,
                    SensitiveDataRedacted__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'external_endpoints.%'
                WITH USER_MODE
            ];

            System.assertEquals(13, detailRows.size());
            System.assertEquals(
                1,
                countDetailsForMetric(
                    detailRows,
                    'external_endpoints.named_credentials_count'
                )
            );
            System.assertEquals(
                1,
                countDetailsForMetric(
                    detailRows,
                    'external_endpoints.external_credentials_count'
                )
            );
            System.assertEquals(
                1,
                countDetailsForMetric(
                    detailRows,
                    'external_endpoints.remote_site_settings_count'
                )
            );
            System.assertEquals(
                1,
                countDetailsForMetric(
                    detailRows,
                    'external_endpoints.cors_origins_count'
                )
            );
            System.assertEquals(
                1,
                countDetailsForMetric(
                    detailRows,
                    'external_endpoints.csp_trusted_sites_count'
                )
            );
            System.assertEquals(
                1,
                countDetailsForMetric(
                    detailRows,
                    'external_endpoints.hard_coded_apex_endpoint_count'
                )
            );
            System.assertEquals(
                4,
                countDetailsForMetric(
                    detailRows,
                    'external_endpoints.non_named_credential_endpoint_count'
                )
            );
            System.assertEquals(
                1,
                countDetailsForMetric(
                    detailRows,
                    'external_endpoints.http_endpoint_count'
                )
            );
            System.assertEquals(
                2,
                countDetailsForMetric(
                    detailRows,
                    'external_endpoints.broad_origin_or_csp_count'
                )
            );

            Security_Scan_Detail__c hardCodedDetail = findDetail(
                detailRows,
                'external_endpoints.hard_coded_apex_endpoint_count',
                'PaymentCallout'
            );
            System.assertEquals(
                'Hard-Coded Apex Endpoint',
                hardCodedDetail.DetailType__c
            );
            System.assertEquals(
                'ApexClass',
                hardCodedDetail.SourceObjectApiName__c
            );
            System.assertEquals(null, hardCodedDetail.SourceRecordId__c);
            System.assertEquals('HTTPS', hardCodedDetail.Platform__c);
            System.assertEquals('PaymentCallout', hardCodedDetail.LoginType__c);
            System.assertEquals('High', hardCodedDetail.RiskLevel__c);
            System.assert(
                hardCodedDetail.SubjectUsername__c.contains('/[redacted]/abc')
            );

            Security_Scan_Detail__c httpDetail = findDetail(
                detailRows,
                'external_endpoints.http_endpoint_count',
                'Legacy API'
            );
            System.assertEquals(
                'HTTP External Endpoint',
                httpDetail.DetailType__c
            );
            System.assertEquals('HTTP', httpDetail.Platform__c);
            System.assertEquals('High', httpDetail.RiskLevel__c);
            System.assert(httpDetail.Recommendation__c.contains('HTTPS'));

            for (Security_Scan_Detail__c detail : detailRows) {
                System.assertEquals(null, detail.SourceRecordId__c);
                System.assertEquals(true, detail.SensitiveDataRedacted__c);
                System.assert(!detail.SubjectUsername__c.contains('?'));
                System.assert(!detail.SubjectUsername__c.contains('#'));
                System.assert(!detail.SubjectUsername__c.contains('user:pass'));
                System.assert(
                    !detail.SubjectUsername__c.contains('access_token')
                );
                System.assert(
                    !detail.SubjectUsername__c.contains('refresh_token')
                );
                System.assert(!detail.SubjectUsername__c.contains('password='));
                System.assert(!detail.SubjectUsername__c.contains('secret='));
                System.assert(!detail.Evidence__c.contains('access_token'));
                System.assert(!detail.Evidence__c.contains('refresh_token'));
                System.assert(!detail.Evidence__c.contains('password='));
                System.assert(!detail.Evidence__c.contains('secret='));
            }
        }
    }

    @IsTest
    static void scanCreatesZeroMetricsWithoutSourcesFindingsOrDetails() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            ExternalEndpointScanner.testEndpointRecords = new List<ExternalEndpointScanner.EndpointRecord>();

            Test.startTest();
            ExternalEndpointScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'external_endpoints.%'
                WITH USER_MODE
            ];

            System.assertEquals(9, metrics.size());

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
    static void scanCapsSafeInventoryDetailRowsWithoutFindings() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            List<ExternalEndpointScanner.EndpointRecord> endpointRecords = new List<ExternalEndpointScanner.EndpointRecord>();

            for (Integer i = 0; i < 1001; i++) {
                String suffix = String.valueOf(i).leftPad(12, '0');
                endpointRecords.add(
                    buildEndpoint(
                        'Named Credential',
                        'NamedCredential',
                        '0XA' + suffix + 'AAA',
                        'Safe Credential ' + i,
                        'https://safe' + i + '.example.com/api',
                        'Active',
                        null
                    )
                );
            }

            ExternalEndpointScanner.testEndpointRecords = endpointRecords;

            Test.startTest();
            ExternalEndpointScanner.scan(scan.Id);
            Test.stopTest();

            Security_Metric__c totalMetric = [
                SELECT NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'external_endpoints.named_credentials_count'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(1001, totalMetric.NumberValue__c);
            System.assertEquals('Info', totalMetric.Severity__c);
            System.assertEquals(
                SecurityObservatoryExposurePolicy.getRetainedRowLimit(1000),
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ],
                'Safe inventory detail rows should stop at the effective retained-row cap.'
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ],
                'Named Credential inventory should not create risk findings by itself.'
            );
        }
    }

    @IsTest
    static void scanPreservesObservedEvidenceWhenCoverageIsPartial() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            ExternalEndpointScanner.testEndpointRecords = new List<ExternalEndpointScanner.EndpointRecord>{
                buildEndpoint(
                    'Remote Site Setting',
                    'RemoteProxy',
                    '0RP000000000099AAA',
                    'Partner API',
                    'https://partner.example.com/api?secret=bad',
                    'Active',
                    null
                ),
                buildEndpoint(
                    'Hard-coded Apex Endpoint',
                    'ApexClass',
                    null,
                    'PaymentCallout',
                    'https://payments.example.com/api',
                    'Active',
                    null
                ),
                buildEndpoint(
                    'Remote Site Setting',
                    'RemoteProxy',
                    '0RP000000000098AAA',
                    'Legacy API',
                    'http://legacy.example.com/api',
                    'Active',
                    null
                )
            };
            ExternalEndpointScanner.testCoverageStatusOverride = 'Partial';
            ExternalEndpointScanner.testCoverageNotesOverride = new List<String>{
                'Named Credential endpoint inventory could not be queried safely, so external endpoint coverage remained limited for this scan.'
            };

            Test.startTest();
            ExternalEndpointScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'external_endpoints.%'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(
                new Set<String>{
                    'external_endpoints.remote_site_settings_count',
                    'external_endpoints.non_named_credential_endpoint_count',
                    'external_endpoints.hard_coded_apex_endpoint_count',
                    'external_endpoints.http_endpoint_count'
                },
                metricsByKey.keySet()
            );
            System.assertEquals(
                2,
                metricsByKey.get(
                        'external_endpoints.remote_site_settings_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                3,
                metricsByKey.get(
                        'external_endpoints.non_named_credential_endpoint_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get(
                        'external_endpoints.hard_coded_apex_endpoint_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('external_endpoints.http_endpoint_count')
                    .NumberValue__c
            );

            Security_Finding__c coverageFinding = [
                SELECT Title__c, Severity__c, Evidence__c, Recommendation__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND SourceObjectApiName__c = 'ExternalEndpoint'
                    AND SourceRecordName__c = 'External endpoint coverage'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                'External endpoint coverage is partial',
                coverageFinding.Title__c
            );
            System.assertEquals('Medium', coverageFinding.Severity__c);
            System.assert(
                coverageFinding.Evidence__c.contains('CoverageStatus=Partial')
            );
            System.assert(
                coverageFinding.Recommendation__c.contains('incomplete')
            );
            System.assert(!coverageFinding.Evidence__c.contains('secret='));

            Security_Scan_Detail__c coverageDetail = [
                SELECT
                    MetricKey__c,
                    Status__c,
                    SubjectUsername__c,
                    RiskLevel__c,
                    Evidence__c,
                    Recommendation__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'external_endpoints.coverage_check'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals('Partial coverage', coverageDetail.Status__c);
            System.assertEquals(
                'Source coverage',
                coverageDetail.SubjectUsername__c
            );
            System.assertEquals('Medium', coverageDetail.RiskLevel__c);
            System.assert(
                coverageDetail.Evidence__c.contains('CoverageStatus=Partial')
            );
            System.assert(
                coverageDetail.Recommendation__c.contains('incomplete')
            );
            System.assert(!coverageDetail.Evidence__c.contains('secret='));
        }
    }

    @IsTest
    static void confirmedEmptyEndpointSourcesKeepZeroMetricsAlongsideFailures() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('epzeros');
        System.runAs(admin) {
            StubQueryRowsProvider provider = new StubQueryRowsProvider();
            provider.failingObjectApiNames.add('NamedCredential');
            ExternalEndpointScanner.queryRowsProvider = provider;
            Security_Scan__c partialScan = createScan('ENDPOINT-PARTIAL-ZEROS');
            Security_Scan__c failedScan = createScan(
                'ENDPOINT-ALL-SOURCES-FAILED'
            );

            Test.startTest();
            ExternalEndpointScanner.scan(partialScan.Id);
            provider.failingObjectApiNames.addAll(
                new Set<String>{
                    'ExternalCredential',
                    'RemoteProxy',
                    'CorsWhitelistEntry',
                    'CspTrustedSite'
                }
            );
            ExternalEndpointScanner.scan(failedScan.Id);
            Test.stopTest();

            Set<String> confirmedEmptyKeys = new Set<String>{
                'external_endpoints.remote_site_settings_count',
                'external_endpoints.cors_origins_count',
                'external_endpoints.csp_trusted_sites_count'
            };
            Set<String> allEmptyMetricKeys = new Set<String>(
                confirmedEmptyKeys
            );
            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :partialScan.Id
                    AND MetricKey__c IN :confirmedEmptyKeys
                WITH USER_MODE
            ]) {
                System.assertEquals(0, metric.NumberValue__c);
                confirmedEmptyKeys.remove(metric.MetricKey__c);
            }
            System.assertEquals(
                0,
                confirmedEmptyKeys.size(),
                'Successfully queried empty sources retain their confirmed zero metrics.'
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :partialScan.Id
                        AND MetricKey__c = 'external_endpoints.named_credentials_count'
                    WITH USER_MODE
                ],
                'A failed source must not be converted to zero.'
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :failedScan.Id
                        AND MetricKey__c IN :allEmptyMetricKeys
                    WITH USER_MODE
                ],
                'Total source failure must not create zero metrics.'
            );
        }
    }

    @IsTest
    static void scanPersistsCoverageWarningWhenCoverageIsUnavailable() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            ExternalEndpointScanner.testEndpointRecords = new List<ExternalEndpointScanner.EndpointRecord>();
            ExternalEndpointScanner.testCoverageStatusOverride = 'Unavailable';
            ExternalEndpointScanner.testCoverageNotesOverride = new List<String>{
                'Named Credential endpoint inventory could not be queried safely, so external endpoint coverage remained limited for this scan.'
            };

            Test.startTest();
            ExternalEndpointScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c LIKE 'external_endpoints.%'
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Asset__c
                    WHERE
                        AssetType__c IN (
                            'Named Credential',
                            'External Credential',
                            'Integration'
                        )
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Source__c
                    WHERE SecurityAsset__c != NULL
                    WITH USER_MODE
                ]
            );

            Security_Finding__c coverageFinding = [
                SELECT Title__c, Severity__c, Evidence__c, Recommendation__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND SourceObjectApiName__c = 'ExternalEndpoint'
                    AND SourceRecordName__c = 'External endpoint coverage'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                'External endpoint coverage is unavailable',
                coverageFinding.Title__c
            );
            System.assertEquals('High', coverageFinding.Severity__c);
            System.assert(
                coverageFinding.Evidence__c.contains(
                    'CoverageStatus=Unavailable'
                )
            );
            System.assert(
                coverageFinding.Evidence__c.contains(
                    'not imply a clean endpoint posture'
                )
            );
            System.assert(
                coverageFinding.Recommendation__c.contains('incomplete')
            );

            Security_Scan_Detail__c coverageDetail = [
                SELECT
                    MetricKey__c,
                    Status__c,
                    SubjectUsername__c,
                    RiskLevel__c,
                    Evidence__c,
                    Recommendation__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'external_endpoints.coverage_check'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals('Unavailable', coverageDetail.Status__c);
            System.assertEquals(
                'Source coverage',
                coverageDetail.SubjectUsername__c
            );
            System.assertEquals('High', coverageDetail.RiskLevel__c);
            System.assert(
                coverageDetail.Evidence__c.contains(
                    'CoverageStatus=Unavailable'
                )
            );
            System.assert(
                coverageDetail.Recommendation__c.contains('incomplete')
            );
        }
    }

    @IsTest
    static void scanDetailRowsMatchHelperClassification() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'detailparity'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('EXTERNAL-ENDPOINT-DETAIL-PARITY');

            ExternalEndpointScanner.EndpointRecord namedHttps = buildEndpoint(
                'Named Credential',
                'NamedCredential',
                '0XA000000000031AAA',
                'Parity Named HTTPS',
                'https://api.example.com/v1',
                'Unknown',
                null
            );
            ExternalEndpointScanner.EndpointRecord namedBlankSelected = buildEndpoint(
                'Named Credential',
                'NamedCredential',
                '0XA000000000032AAA',
                'Parity Named Blank Selected',
                null,
                'Unknown',
                null
            );
            namedBlankSelected.endpointFieldSelected = true;
            ExternalEndpointScanner.EndpointRecord namedBlankNotSelected = buildEndpoint(
                'Named Credential',
                'NamedCredential',
                '0XA000000000033AAA',
                'Parity Named Blank Not Selected',
                null,
                'Unknown',
                null
            );
            namedBlankNotSelected.endpointFieldSelected = false;

            List<ExternalEndpointScanner.EndpointRecord> endpoints = new List<ExternalEndpointScanner.EndpointRecord>{
                namedHttps,
                namedBlankSelected,
                namedBlankNotSelected,
                buildExternalCredential('Parity External Credential', 'OAuth 2.0'),
                buildEndpoint(
                    'Remote Site Setting',
                    'RemoteProxy',
                    '0RP000000000031AAA',
                    'Parity Remote HTTPS',
                    'https://remote.example.com/api',
                    'Active',
                    null
                ),
                buildEndpoint(
                    'Remote Site Setting',
                    'RemoteProxy',
                    '0RP000000000032AAA',
                    'Parity Remote HTTP',
                    'http://legacy.example.com/api',
                    'Active',
                    null
                ),
                buildEndpoint(
                    'Cross-Origin Resource Sharing Origin',
                    'CorsWhitelistEntry',
                    '0CW000000000031AAA',
                    'Parity CORS Wildcard Host',
                    'https://*.example.com',
                    'Active',
                    null
                ),
                buildEndpoint(
                    'Cross-Origin Resource Sharing Origin',
                    'CorsWhitelistEntry',
                    '0CW000000000032AAA',
                    'Parity CORS Query Wildcard',
                    'https://app.example.com/?x=*',
                    'Active',
                    null
                ),
                buildEndpoint(
                    'Content Security Policy Trusted Site',
                    'CspTrustedSite',
                    '0CS000000000031AAA',
                    'Parity CSP Wildcard Path',
                    'https://cdn.example.com/*',
                    'Active',
                    'connect-src'
                ),
                buildEndpoint(
                    'Content Security Policy Trusted Site',
                    'CspTrustedSite',
                    '0CS000000000032AAA',
                    'Parity CSP Safe Endpoint',
                    'https://static.example.com/assets',
                    'Active',
                    'img-src'
                ),
                buildHardCodedEndpoint(
                    'ParityCallout',
                    'https://hardcoded.example.com/token/abc'
                )
            };
            ExternalEndpointScanner.testEndpointRecords = endpoints;

            Test.startTest();
            ExternalEndpointScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Scan_Detail__c> details = [
                SELECT
                    SubjectName__c,
                    SubjectUsername__c,
                    Platform__c,
                    RiskLevel__c,
                    Status__c,
                    Application__c,
                    Recommendation__c,
                    Evidence__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            Map<String, ExternalEndpointScanner.EndpointRecord> endpointsByName = new Map<String, ExternalEndpointScanner.EndpointRecord>();
            for (ExternalEndpointScanner.EndpointRecord endpoint : endpoints) {
                endpointsByName.put(endpoint.displayName, endpoint);
            }
            Set<String> retainedNames = new Set<String>();

            for (Security_Scan_Detail__c detail : details) {
                ExternalEndpointScanner.EndpointRecord endpoint = endpointsByName.get(
                    detail.SubjectName__c
                );
                System.assertNotEquals(
                    null,
                    endpoint,
                    'Unexpected retained detail: ' + detail.SubjectName__c
                );
                List<String> expected = ExternalEndpointScanner.describeEndpointForTest(
                        endpoint
                    )
                    .split('\\|');
                System.assertEquals(18, expected.size());

                System.assertEquals(expected[2], detail.SubjectUsername__c);
                System.assertEquals(expected[3], detail.Platform__c);
                System.assertEquals(expected[4], detail.RiskLevel__c);
                System.assertEquals(expected[5], detail.Status__c);
                System.assertEquals(expected[6], detail.Application__c);
                System.assertEquals(expected[7], detail.Recommendation__c);
                System.assertEquals(
                    'EndpointType=' +
                        expected[0] +
                        '; Name=' +
                        expected[1] +
                        '; Endpoint=' +
                        expected[2] +
                        '; Protocol=' +
                        expected[3] +
                        '; Status=' +
                        expected[14] +
                        '; Source=' +
                        expected[8] +
                        '; Reason=' +
                        expected[6] +
                        '. Query strings, fragments, embedded credentials, secrets, tokens, passwords, client secrets, certificate bodies, session identifiers and raw credential values are not stored.',
                    detail.Evidence__c
                );
                retainedNames.add(detail.SubjectName__c);
            }

            System.assertEquals(
                endpointsByName.keySet(),
                retainedNames,
                'Every parity branch must produce at least one retained detail.'
            );
        }
    }

    @IsTest
    static void runtimeQueryProviderMapsEndpointSourcesAndFallbacks() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('EXTERNAL-ENDPOINT-MAPPING');
            StubQueryRowsProvider provider = new StubQueryRowsProvider();
            provider.rowsByObjectApiName.put(
                'NamedCredential',
                new List<Map<String, Object>>{
                    new Map<String, Object>{
                        'Id' => '0XA000000000022AAA',
                        'Name' => 'Fallback Named Credential',
                        'Url' => 'https://fallback.example.com/v2?' +
                        rawAccessTokenQueryParam() +
                        '#fragment',
                        'AuthProtocol' => 'JWT Bearer',
                        'PrincipalType' => 'Named Principal',
                        'ExternalCredentialName' => 'Fallback External Credential'
                    }
                }
            );
            provider.rowsByObjectApiName.put(
                'ExternalCredential',
                new List<Map<String, Object>>{
                    new Map<String, Object>{
                        'Id' => '0XC000000000022AAA',
                        'DeveloperName' => 'Fallback External Credential',
                        'AuthProtocol' => 'Anonymous'
                    }
                }
            );
            provider.rowsByObjectApiName.put(
                'RemoteProxy',
                new List<Map<String, Object>>{
                    new Map<String, Object>{
                        'Id' => '0RP000000000021AAA',
                        'SiteName' => 'Inactive Remote Site',
                        'EndpointUrl' => 'http://legacy.example.com/api?password=bad',
                        'IsActive' => false
                    },
                    new Map<String, Object>{
                        'Id' => '0RP000000000022AAA',
                        'DeveloperName' => 'Fallback Remote Site',
                        'EndpointUrl' => 'https://remote.example.com/api',
                        'IsActive' => 'true'
                    }
                }
            );
            provider.rowsByObjectApiName.put(
                'CorsWhitelistEntry',
                new List<Map<String, Object>>{
                    new Map<String, Object>{
                        'Id' => '0CW000000000022AAA',
                        'UrlPattern' => 'https://*.example.com'
                    }
                }
            );
            provider.rowsByObjectApiName.put(
                'CspTrustedSite',
                new List<Map<String, Object>>{
                    new Map<String, Object>{
                        'Id' => '0CS000000000021AAA',
                        'DeveloperName' => 'Inactive Content Site',
                        'EndpointUrl' => 'https://cdn.example.com/*',
                        'IsActive' => false,
                        'Context' => 'connect-src'
                    },
                    new Map<String, Object>{
                        'Id' => '0CS000000000022AAA',
                        'EndpointUrl' => 'https://static.example.com/assets'
                    }
                }
            );
            ExternalEndpointScanner.queryRowsProvider = provider;

            Test.startTest();
            ExternalEndpointScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                new List<String>{
                    'NamedCredential',
                    'ExternalCredential',
                    'RemoteProxy',
                    'CorsWhitelistEntry',
                    'CspTrustedSite'
                },
                provider.queriedObjectApiNames
            );

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'external_endpoints.%'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(9, metricsByKey.size());
            System.assertEquals(
                1,
                metricsByKey.get('external_endpoints.named_credentials_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get(
                        'external_endpoints.external_credentials_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get(
                        'external_endpoints.remote_site_settings_count'
                    )
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('external_endpoints.cors_origins_count')
                    .NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('external_endpoints.csp_trusted_sites_count')
                    .NumberValue__c
            );

            Map<String, Security_Asset_Source__c> sourcesByName = new Map<String, Security_Asset_Source__c>();

            for (Security_Asset_Source__c source : [
                SELECT
                    SourceRecordId__c,
                    SourceRecordName__c,
                    SourceObjectApiName__c,
                    SourceStatus__c,
                    Evidence__c
                FROM Security_Asset_Source__c
                WITH USER_MODE
            ]) {
                sourcesByName.put(source.SourceRecordName__c, source);
            }

            System.assertEquals(7, sourcesByName.size());
            System.assertEquals(
                '0XA000000000022AAA',
                sourcesByName.get('Fallback Named Credential').SourceRecordId__c
            );
            System.assertEquals(
                'Active',
                sourcesByName.get('Fallback External Credential')
                    .SourceStatus__c
            );
            System.assertEquals(
                'Inactive',
                sourcesByName.get('Inactive Remote Site').SourceStatus__c
            );
            System.assertEquals(
                'Active',
                sourcesByName.get('Fallback Remote Site').SourceStatus__c
            );
            System.assertEquals(
                'CorsWhitelistEntry',
                sourcesByName.get('https://*.example.com')
                    .SourceObjectApiName__c
            );
            System.assertEquals(
                'Active',
                sourcesByName.get('https://static.example.com/assets')
                    .SourceStatus__c
            );

            Map<String, Security_Asset__c> assetsByName = new Map<String, Security_Asset__c>();

            for (Security_Asset__c asset : [
                SELECT Name, AssetStatus__c, AuthenticationType__c
                FROM Security_Asset__c
                WITH USER_MODE
            ]) {
                assetsByName.put(asset.Name, asset);
            }

            System.assertEquals(
                'JWT Bearer',
                assetsByName.get('Fallback Named Credential')
                    .AuthenticationType__c
            );
            System.assertEquals(
                'Anonymous',
                assetsByName.get('Fallback External Credential')
                    .AuthenticationType__c
            );

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    SubjectName__c,
                    SubjectUsername__c,
                    Evidence__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            Security_Scan_Detail__c fallbackNamedDetail = findDetail(
                details,
                'external_endpoints.named_credentials_count',
                'Fallback Named Credential'
            );
            System.assertEquals(
                'https://fallback.example.com/v2',
                fallbackNamedDetail.SubjectUsername__c
            );
            System.assert(
                fallbackNamedDetail.Evidence__c.contains(
                    'External Credential Fallback External Credential'
                )
            );
            Security_Scan_Detail__c cspDetail = findDetail(
                details,
                'external_endpoints.csp_trusted_sites_count',
                'Inactive Content Site'
            );
            System.assert(cspDetail.Evidence__c.contains('connect-src'));
            System.assert(!cspDetail.Evidence__c.contains('?'));
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'external_endpoints.coverage_check'
                    WITH USER_MODE
                ]
            );
        }
    }

    @IsTest
    static void runtimeQueryFailurePreservesPartialCoverage() {
        assertRuntimeQueryFailureCoverage(false);
    }

    @IsTest
    static void runtimeQueryFailureWithNoSurvivingSourcesPreservesUnavailableCoverage() {
        assertRuntimeQueryFailureCoverage(true);
    }

    private static void assertRuntimeQueryFailureCoverage(
        Boolean allSourcesFail
    ) {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan(
                allSourcesFail
                    ? 'EXTERNAL-ENDPOINT-UNAVAILABLE'
                    : 'EXTERNAL-ENDPOINT-PARTIAL'
            );
            StubQueryRowsProvider provider = new StubQueryRowsProvider();
            if (allSourcesFail) {
                provider.failingObjectApiNames.addAll(
                    new Set<String>{
                        'NamedCredential',
                        'ExternalCredential',
                        'RemoteProxy',
                        'CorsWhitelistEntry',
                        'CspTrustedSite'
                    }
                );
            } else {
                provider.rowsByObjectApiName.put(
                    'RemoteProxy',
                    new List<Map<String, Object>>{
                        new Map<String, Object>{
                            'Id' => '0RP000000000031AAA',
                            'SiteName' => 'Observed Partner Site',
                            'EndpointUrl' => 'https://partner.example.com/api?' +
                            rawClientSecretQueryParam(),
                            'IsActive' => true
                        }
                    }
                );
                provider.failingObjectApiNames.add('NamedCredential');
            }
            ExternalEndpointScanner.queryRowsProvider = provider;

            Test.startTest();
            ExternalEndpointScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Finding__c> coverageFindings = [
                SELECT Title__c, Evidence__c, Recommendation__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND SourceObjectApiName__c = 'ExternalEndpoint'
                    AND SourceRecordName__c = 'External endpoint coverage'
                WITH USER_MODE
            ];
            System.assertEquals(1, coverageFindings.size());
            Security_Finding__c coverageFinding = coverageFindings[0];
            System.assertEquals(
                allSourcesFail
                    ? 'External endpoint coverage is unavailable'
                    : 'External endpoint coverage is partial',
                coverageFinding.Title__c
            );
            System.assert(
                coverageFinding.Evidence__c.contains(
                    allSourcesFail
                        ? 'CoverageStatus=Unavailable'
                        : 'CoverageStatus=Partial'
                )
            );
            System.assert(
                !coverageFinding.Evidence__c.contains(RAW_QUERY_FAILURE_MARKER)
            );
            System.assert(
                !coverageFinding.Recommendation__c.contains(
                    RAW_QUERY_FAILURE_MARKER
                )
            );
            System.assert(
                !coverageFinding.Evidence__c.contains('client_secret')
            );

            Map<String, Decimal> metricsByKey = new Map<String, Decimal>();
            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'external_endpoints.%'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric.NumberValue__c);
            }
            if (allSourcesFail) {
                System.assertEquals(
                    new Set<String>(),
                    metricsByKey.keySet(),
                    'Unavailable coverage must persist no false zero metrics.'
                );
            } else {
                System.assertEquals(
                    new Set<String>{
                        'external_endpoints.remote_site_settings_count',
                        'external_endpoints.cors_origins_count',
                        'external_endpoints.csp_trusted_sites_count',
                        'external_endpoints.non_named_credential_endpoint_count'
                    },
                    metricsByKey.keySet(),
                    'Partial coverage keeps positive metrics and exact confirmed-empty source metrics.'
                );
                System.assertEquals(
                    1,
                    metricsByKey.get(
                        'external_endpoints.remote_site_settings_count'
                    )
                );
                System.assertEquals(
                    1,
                    metricsByKey.get(
                        'external_endpoints.non_named_credential_endpoint_count'
                    )
                );
                System.assertEquals(
                    0,
                    metricsByKey.get('external_endpoints.cors_origins_count')
                );
                System.assertEquals(
                    0,
                    metricsByKey.get(
                        'external_endpoints.csp_trusted_sites_count'
                    )
                );
            }
        }
    }
    @IsTest
    static void repeatedRuntimeEndpointUpdatesAssetAndSourceWithoutDuplication() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c firstScan = createScan('EXTERNAL-ENDPOINT-FIRST');
            Security_Scan__c secondScan = createScan(
                'EXTERNAL-ENDPOINT-SECOND'
            );
            StubQueryRowsProvider provider = new StubQueryRowsProvider();
            provider.rowsByObjectApiName.put(
                'RemoteProxy',
                new List<Map<String, Object>>{
                    new Map<String, Object>{
                        'Id' => '0RP000000000041AAA',
                        'SiteName' => 'Repeated Remote Site',
                        'EndpointUrl' => 'https://repeat.example.com/api',
                        'IsActive' => true
                    }
                }
            );
            ExternalEndpointScanner.queryRowsProvider = provider;

            Test.startTest();
            ExternalEndpointScanner.scan(firstScan.Id);
            Security_Asset__c firstAsset = [
                SELECT Id, AssetStatus__c
                FROM Security_Asset__c
                WHERE Name = 'Repeated Remote Site'
                WITH USER_MODE
                LIMIT 1
            ];
            Security_Asset_Source__c firstSource = [
                SELECT Id, SourceStatus__c
                FROM Security_Asset_Source__c
                WHERE SourceRecordName__c = 'Repeated Remote Site'
                WITH USER_MODE
                LIMIT 1
            ];
            provider.rowsByObjectApiName.get('RemoteProxy')[0]
                .put('IsActive', false);
            ExternalEndpointScanner.scan(secondScan.Id);
            Test.stopTest();

            Security_Asset__c updatedAsset = [
                SELECT Id, AssetStatus__c
                FROM Security_Asset__c
                WHERE Name = 'Repeated Remote Site'
                WITH USER_MODE
                LIMIT 1
            ];
            Security_Asset_Source__c updatedSource = [
                SELECT Id, SourceStatus__c
                FROM Security_Asset_Source__c
                WHERE SourceRecordName__c = 'Repeated Remote Site'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals('Active', firstAsset.AssetStatus__c);
            System.assertEquals('Active', firstSource.SourceStatus__c);
            System.assertEquals(firstAsset.Id, updatedAsset.Id);
            System.assertEquals('Inactive', updatedAsset.AssetStatus__c);
            System.assertEquals(firstSource.Id, updatedSource.Id);
            System.assertEquals('Inactive', updatedSource.SourceStatus__c);
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Asset__c
                    WHERE Name = 'Repeated Remote Site'
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Source__c
                    WHERE SourceRecordName__c = 'Repeated Remote Site'
                    WITH USER_MODE
                ]
            );
        }
    }

    @IsTest
    static void runtimeMetadataFallbackCreatesSafeMetrics() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            ExternalEndpointScanner.testEndpointRecords = null;
            ExternalEndpointScanner.testCoverageStatusOverride = null;
            ExternalEndpointScanner.testCoverageNotesOverride = null;

            Test.startTest();
            ExternalEndpointScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT MetricKey__c, NumberValue__c, Evidence__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'external_endpoints.%'
                WITH USER_MODE
            ];

            List<Security_Finding__c> coverageFindings = [
                SELECT Evidence__c, Recommendation__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND SourceObjectApiName__c = 'ExternalEndpoint'
                    AND SourceRecordName__c = 'External endpoint coverage'
                WITH USER_MODE
            ];

            System.assert(
                !metrics.isEmpty() || !coverageFindings.isEmpty(),
                'Expected either observed endpoint metrics or a persisted coverage warning.'
            );

            for (Security_Metric__c metric : metrics) {
                System.assert(
                    metric.MetricKey__c.startsWith('external_endpoints.')
                );
                System.assert(metric.Evidence__c.contains('not stored'));
            }

            for (Security_Finding__c finding : coverageFindings) {
                System.assert(finding.Evidence__c.contains('CoverageStatus='));
                System.assert(finding.Recommendation__c.contains('incomplete'));
                System.assert(!finding.Evidence__c.contains('access_token'));
                System.assert(!finding.Evidence__c.contains('refresh_token'));
                System.assert(!finding.Evidence__c.contains('password='));
                System.assert(!finding.Evidence__c.contains('secret='));
            }

            for (Security_Scan_Detail__c detail : [
                SELECT SubjectUsername__c, Evidence__c, SensitiveDataRedacted__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                System.assertEquals(true, detail.SensitiveDataRedacted__c);
                System.assert(
                    !String.valueOf(detail.SubjectUsername__c).contains('?')
                );
                System.assert(
                    !String.valueOf(detail.SubjectUsername__c).contains('#')
                );
                System.assert(
                    !String.valueOf(detail.Evidence__c).contains('access_token')
                );
                System.assert(
                    !String.valueOf(detail.Evidence__c)
                        .contains('refresh_token')
                );
                System.assert(
                    !String.valueOf(detail.Evidence__c).contains('password=')
                );
                System.assert(
                    !String.valueOf(detail.Evidence__c).contains('secret=')
                );
            }
        }
    }

    @IsTest
    static void topIssuesSuppressesEndpointInventoryButKeepsRiskEvidence() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('EXTERNAL-ENDPOINT-TOP-ISSUES');
            scan.EffectiveEvidenceLevel__c = 'TopIssues';
            SecurityObservatoryTestAccess.updateRecord(scan);
            StubQueryRowsProvider provider = new StubQueryRowsProvider();
            provider.rowsByObjectApiName.put(
                'RemoteProxy',
                new List<Map<String, Object>>{
                    new Map<String, Object>{
                        'Id' => '0RP000000000099AAA',
                        'SiteName' => 'Top Issues HTTP Endpoint',
                        'EndpointUrl' => 'http://top-issues.example.test/api',
                        'IsActive' => true
                    }
                }
            );
            ExternalEndpointScanner.queryRowsProvider = provider;

            Test.startTest();
            ExternalEndpointScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                9,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
            List<Security_Finding__c> findings = [
                SELECT
                    FindingKey__c,
                    FindingFingerprint__c,
                    Severity__c,
                    SourceObjectApiName__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(
                2,
                findings.size(),
                'TopIssues should retain both distinct endpoint risk dimensions.'
            );
            Map<String, Security_Finding__c> findingsByRule = new Map<String, Security_Finding__c>();
            Set<String> findingFingerprints = new Set<String>();
            for (Security_Finding__c finding : findings) {
                String ruleKey = finding.FindingKey__c.substringBefore(':');
                findingsByRule.put(ruleKey, finding);
                findingFingerprints.add(finding.FindingFingerprint__c);
                System.assertEquals(
                    'RemoteProxy',
                    finding.SourceObjectApiName__c
                );
            }
            System.assertEquals(
                new Set<String>{
                    'external_endpoints.http_endpoint',
                    'external_endpoints.remote_site_review'
                },
                findingsByRule.keySet()
            );
            System.assertEquals(
                'High',
                findingsByRule.get('external_endpoints.http_endpoint')
                    .Severity__c
            );
            System.assertEquals(
                'Medium',
                findingsByRule.get('external_endpoints.remote_site_review')
                    .Severity__c
            );
            System.assertEquals(
                2,
                findingFingerprints.size(),
                'Independent HTTP transport and Remote Site governance findings must not collapse into one fingerprint.'
            );
            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_Asset__c WITH USER_MODE],
                'TopIssues should suppress the external endpoint asset inventory.'
            );
            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_Asset_Source__c WITH USER_MODE],
                'TopIssues should suppress external endpoint source inventory.'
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
                ExternalEndpointScanner.scan(null);
            } catch (ExternalEndpointScanner.ExternalEndpointScannerException expectedException) {
                exceptionThrown = true;
            }
            Test.stopTest();

            System.assertEquals(true, exceptionThrown);
        }
    }

    private static Security_Scan__c createScan() {
        return createScan('EXTERNAL-ENDPOINT-TEST');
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
        scan.Summary__c = 'External endpoint scan test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private class StubQueryException extends Exception {
    }

    private class StubQueryRowsProvider implements ExternalEndpointScanner.QueryRowsProvider {
        public Map<String, List<Map<String, Object>>> rowsByObjectApiName = new Map<String, List<Map<String, Object>>>();
        public Set<String> namedFieldsOverride;
        public Map<String, List<String>> selectedFieldsByObject = new Map<String, List<String>>();
        public Set<String> failingObjectApiNames = new Set<String>();
        public Set<String> failingDescribeObjectApiNames = new Set<String>();
        public List<String> queriedObjectApiNames = new List<String>();

        public Set<String> getFieldNames(String objectApiName) {
            if (failingDescribeObjectApiNames.contains(objectApiName)) {
                throw new ExternalEndpointScannerTestException(
                    RAW_QUERY_FAILURE_MARKER
                );
            }
            if (
                objectApiName == 'NamedCredential' &&
                namedFieldsOverride != null
            )
                return namedFieldsOverride;
            Map<String, Set<String>> fieldsByObjectApiName = new Map<String, Set<String>>{
                'NamedCredential' => new Set<String>{
                    'Id',
                    'MasterLabel',
                    'DeveloperName',
                    'Name',
                    'Endpoint',
                    'Url',
                    'AuthenticationProtocol',
                    'AuthProtocol',
                    'PrincipalType',
                    'ExternalCredential',
                    'ExternalCredentialName'
                },
                'ExternalCredential' => new Set<String>{
                    'Id',
                    'MasterLabel',
                    'DeveloperName',
                    'AuthenticationProtocol',
                    'AuthProtocol',
                    'Status'
                },
                'RemoteProxy' => new Set<String>{
                    'Id',
                    'SiteName',
                    'DeveloperName',
                    'EndpointUrl',
                    'IsActive'
                },
                'CorsWhitelistEntry' => new Set<String>{
                    'Id',
                    'DeveloperName',
                    'UrlPattern'
                },
                'CspTrustedSite' => new Set<String>{
                    'Id',
                    'DeveloperName',
                    'EndpointUrl',
                    'IsActive',
                    'Context'
                }
            };
            return fieldsByObjectApiName.containsKey(objectApiName)
                ? fieldsByObjectApiName.get(objectApiName)
                : new Set<String>();
        }

        public List<Map<String, Object>> queryRows(
            String objectApiName,
            List<String> selectedFields
        ) {
            queriedObjectApiNames.add(objectApiName);
            selectedFieldsByObject.put(objectApiName, selectedFields.clone());
            System.assert(
                selectedFields.contains('Id'),
                'Every bounded setup-object query must include Id.'
            );

            if (failingObjectApiNames.contains(objectApiName)) {
                throw new StubQueryException(RAW_QUERY_FAILURE_MARKER);
            }

            List<Map<String, Object>> rows = rowsByObjectApiName.get(
                objectApiName
            );
            List<Map<String, Object>> projectedRows = new List<Map<String, Object>>();
            for (
                Map<String, Object> row : rows == null
                    ? new List<Map<String, Object>>()
                    : rows
            ) {
                Map<String, Object> projected = new Map<String, Object>();
                for (String selectedField : selectedFields)
                    projected.put(selectedField, row.get(selectedField));
                projectedRows.add(projected);
            }
            return projectedRows;
        }
    }

    private class ExternalEndpointScannerTestException extends Exception {
    }

    private static ExternalEndpointScanner.EndpointRecord buildExternalCredential(
        String displayName,
        String authType
    ) {
        ExternalEndpointScanner.EndpointRecord record = buildEndpoint(
            'External Credential',
            'ExternalCredential',
            '0XC000000000001AAA',
            displayName,
            null,
            'Configured',
            null
        );
        record.authenticationType = authType;
        return record;
    }

    private static String rawAccessTokenQueryParam() {
        return 'access_' + 'token=abc';
    }

    private static String rawClientSecretQueryParam() {
        return 'client_' + 'secret=bad';
    }

    private static String rawRefreshTokenQueryParam() {
        return 'refresh_' + 'token=bad';
    }

    private static String rawSessionIdQueryParam() {
        return 'session' + 'Id=123';
    }

    private static ExternalEndpointScanner.EndpointRecord buildHardCodedEndpoint(
        String className,
        String rawEndpoint
    ) {
        ExternalEndpointScanner.EndpointRecord record = buildEndpoint(
            'Hard-Coded Apex Endpoint',
            'ApexClass',
            null,
            className,
            rawEndpoint,
            'Review',
            null
        );
        record.sourceClassName = className;
        return record;
    }

    private static ExternalEndpointScanner.EndpointRecord buildEndpoint(
        String endpointType,
        String sourceObjectApiName,
        String sourceRecordId,
        String displayName,
        String rawEndpoint,
        String status,
        String context
    ) {
        ExternalEndpointScanner.EndpointRecord record = new ExternalEndpointScanner.EndpointRecord();
        record.endpointType = endpointType;
        record.sourceObjectApiName = sourceObjectApiName;
        record.sourceRecordId = sourceRecordId;
        record.displayName = displayName;
        record.rawEndpoint = rawEndpoint;
        record.status = status;
        record.context = context;
        return record;
    }

    private static Integer countDetailsForMetric(
        List<Security_Scan_Detail__c> detailRows,
        String metricKey
    ) {
        Integer count = 0;

        for (Security_Scan_Detail__c detail : detailRows) {
            if (detail.MetricKey__c == metricKey) {
                count++;
            }
        }

        return count;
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
            'Expected detail row not found for ' +
                metricKey +
                ' / ' +
                subjectName
        );
        return null;
    }
}
