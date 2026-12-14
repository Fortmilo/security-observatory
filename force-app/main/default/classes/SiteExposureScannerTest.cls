@IsTest
private class SiteExposureScannerTest {
    private static final String RAW_SITE_FAILURE_VALUE = 'raw-site-value';
    private static final String RAW_NETWORK_FAILURE_VALUE = 'raw-network-value';
    private static final String RAW_GUEST_FAILURE_VALUE = 'raw-guest-value';

    @IsTest
    static void scanCreatesMetricsDetailsAndFindings() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES');
            SiteExposureScanner.testExposureData = buildMixedExposureData();

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                3,
                metricsByKey.get('site.total_count').NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('site.active_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('site.inactive_count').NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('site.public_exposure_count').NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('experiencecloud.network_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('experiencecloud.active_network_count')
                    .NumberValue__c
            );
            System.assertEquals(
                'Sites',
                metricsByKey.get('site.total_count').Section__c
            );
            System.assertEquals(
                'Experience Cloud',
                metricsByKey.get('experiencecloud.network_count').Section__c
            );
            assertCoverageKeys(scan.Id, new Set<String>());

            for (Security_Metric__c metric : metricsByKey.values()) {
                assertNoSensitiveValues(metric.Evidence__c);
                assertNoSensitiveValues(metric.Recommendation__c);
            }

            List<Security_Finding__c> findings = [
                SELECT
                    FindingKey__c,
                    FindingFingerprint__c,
                    Category__c,
                    Severity__c,
                    Evidence__c,
                    Recommendation__c,
                    SourceObjectApiName__c,
                    SourceRecordId__c,
                    SensitiveDataRedacted__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(
                3,
                findings.size(),
                'Two active Sites and one active Network should create findings.'
            );

            Integer highFindings = 0;
            Integer mediumFindings = 0;
            Integer siteFindings = 0;
            Integer networkFindings = 0;
            String publicHelpSourceFingerprint = sha256Hex(
                'Public Help|0DM000000000001AAA|Domain=help.example.com; Path=/customers/[redacted]/value|Active public Site with guest profile exposure indicator'
            );
            String publicHelpFindingFingerprint = sha256Hex(
                'site.guest_profile_exposure|' + publicHelpSourceFingerprint
            );
            String publicHelpFindingKey =
                'site.guest_profile_exposure:' +
                publicHelpFindingFingerprint.left(24);
            Boolean sawDeterministicPublicHelpFinding = false;

            for (Security_Finding__c finding : findings) {
                if (finding.Severity__c == 'High') {
                    highFindings++;
                }

                if (finding.Severity__c == 'Medium') {
                    mediumFindings++;
                }

                if (finding.Category__c == 'Site') {
                    siteFindings++;
                    System.assertEquals('Site', finding.SourceObjectApiName__c);
                }

                if (finding.SourceRecordId__c == '0DM000000000001AAA') {
                    sawDeterministicPublicHelpFinding = true;
                    System.assertEquals(
                        publicHelpFindingKey,
                        finding.FindingKey__c
                    );
                    System.assertEquals(
                        publicHelpFindingFingerprint,
                        finding.FindingFingerprint__c
                    );
                }

                if (finding.Category__c == 'Experience Cloud') {
                    networkFindings++;
                    System.assertEquals(
                        'Network',
                        finding.SourceObjectApiName__c
                    );
                }

                System.assertEquals(true, finding.SensitiveDataRedacted__c);
                assertNoSensitiveValues(finding.Evidence__c);
                assertNoSensitiveValues(finding.Recommendation__c);
            }

            System.assertEquals(1, highFindings);
            System.assertEquals(2, mediumFindings);
            System.assertEquals(2, siteFindings);
            System.assertEquals(1, networkFindings);
            System.assertEquals(true, sawDeterministicPublicHelpFinding);

            List<Security_Scan_Detail__c> details = [
                SELECT
                    DetailKey__c,
                    MetricKey__c,
                    FindingKey__c,
                    DetailType__c,
                    SourceObjectApiName__c,
                    SourceRecordId__c,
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
                11,
                details.size(),
                'Each non-zero Site and Network metric should have safe drill-down rows.'
            );
            System.assertEquals(
                3,
                countDetailsForMetric(details, 'site.total_count')
            );
            System.assertEquals(
                2,
                countDetailsForMetric(details, 'site.active_count')
            );
            System.assertEquals(
                1,
                countDetailsForMetric(details, 'site.inactive_count')
            );
            System.assertEquals(
                2,
                countDetailsForMetric(details, 'site.public_exposure_count')
            );
            System.assertEquals(
                2,
                countDetailsForMetric(details, 'experiencecloud.network_count')
            );
            System.assertEquals(
                1,
                countDetailsForMetric(
                    details,
                    'experiencecloud.active_network_count'
                )
            );

            Boolean sawGuestProfileSummary = false;
            Boolean sawRedactedPath = false;
            Integer deterministicPublicHelpDetailCount = 0;

            for (Security_Scan_Detail__c detail : details) {
                System.assertEquals(true, detail.SensitiveDataRedacted__c);
                assertNoSensitiveValues(detail.Platform__c);
                assertNoSensitiveValues(detail.Application__c);
                assertNoSensitiveValues(detail.Evidence__c);
                assertNoSensitiveValues(detail.Recommendation__c);

                if (
                    detail.Application__c != null &&
                    detail.Application__c.contains(
                        'Guest Profile=Guest Profile'
                    )
                ) {
                    sawGuestProfileSummary = true;
                    System.assertEquals('High', detail.RiskLevel__c);
                }

                if (
                    detail.Platform__c != null &&
                    detail.Platform__c.contains('/[redacted]/value')
                ) {
                    sawRedactedPath = true;
                }

                if (detail.SourceRecordId__c == '0DM000000000001AAA') {
                    deterministicPublicHelpDetailCount++;
                    System.assertEquals(
                        publicHelpFindingKey,
                        detail.FindingKey__c
                    );
                    System.assertEquals(
                        buildExpectedDetailKey(
                            scan.Id,
                            detail.MetricKey__c,
                            detail.DetailType__c,
                            publicHelpSourceFingerprint
                        ),
                        detail.DetailKey__c
                    );
                }
            }

            System.assertEquals(
                true,
                sawGuestProfileSummary,
                'Guest profile summary should be stored without guest username or id.'
            );
            System.assertEquals(
                true,
                sawRedactedPath,
                'Sensitive path segments should be redacted.'
            );
            System.assertEquals(3, deterministicPublicHelpDetailCount);
        }
    }

    @IsTest
    static void scanHandlesEmptyOrgResponse() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-EMPTY');
            SiteExposureScanner.testExposureData = new SiteExposureScanner.ExposureData();

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                0,
                metricsByKey.get('site.total_count').NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('site.active_count').NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('site.inactive_count').NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('site.public_exposure_count').NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('experiencecloud.network_count').NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('experiencecloud.active_network_count')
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
            assertCoverageKeys(scan.Id, new Set<String>());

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
    static void scanCollectsFromOrgWhenNoTestFixtureIsProvided() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-LIVE-PATH');
            SiteExposureScanner.testExposureData = null;

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                true,
                metricsByKey.containsKey('site.total_count')
            );
            System.assertEquals(
                true,
                metricsByKey.containsKey('site.active_count')
            );
            System.assertEquals(
                true,
                metricsByKey.containsKey('site.inactive_count')
            );
            System.assertEquals(
                true,
                metricsByKey.containsKey('site.public_exposure_count')
            );
            System.assertEquals(
                true,
                metricsByKey.containsKey('experiencecloud.network_count')
            );
            System.assertEquals(
                true,
                metricsByKey.containsKey('experiencecloud.active_network_count')
            );

            for (Security_Metric__c metric : metricsByKey.values()) {
                assertNoSensitiveValues(metric.Evidence__c);
            }
        }
    }

    @IsTest
    static void injectedNetworkFailureKeepsSiteCountsAndUsesStaticEvidence() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-STATUS');
            SiteExposureScanner.ExposureData data = new SiteExposureScanner.ExposureData();
            data.networkAcquisitionSucceeded = false;
            data.networkCoverageReasonCode = 'source_query_failed';
            data.selectedSiteFields = new List<String>{
                'Id',
                'Name',
                'Status',
                'Subdomain',
                'UrlPathPrefix'
            };
            data.selectedNetworkFields = new List<String>{
                'Id',
                'Name',
                'Status',
                'UrlPathPrefix'
            };
            data.sites = new List<SiteExposureScanner.SiteRecord>{
                buildSite(
                    '0DM000000000004AAA',
                    'Published Site',
                    'Published Site',
                    'Published',
                    null,
                    'published.example.com',
                    '/public',
                    null,
                    null,
                    null
                ),
                buildSite(
                    '0DM000000000005AAA',
                    'Closed Site',
                    'Closed Site',
                    'Closed',
                    null,
                    'closed.example.com',
                    '/closed',
                    null,
                    null,
                    null
                )
            };
            SiteExposureScanner.testExposureData = data;

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                2,
                metricsByKey.get('site.total_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('site.active_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('site.inactive_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('site.public_exposure_count').NumberValue__c
            );
            System.assertEquals(
                null,
                metricsByKey.get('experiencecloud.network_count').NumberValue__c
            );
            System.assertEquals(
                null,
                metricsByKey.get('experiencecloud.active_network_count')
                    .NumberValue__c
            );

            System.assertEquals(
                'The Experience Cloud Network source was unavailable for this scan, so no Network count was observed.',
                metricsByKey.get('experiencecloud.network_count').Evidence__c
            );
            System.assertEquals(
                false,
                metricsByKey.get('site.total_count')
                    .Evidence__c.contains('Collection issue')
            );
            assertCoverageKeys(
                scan.Id,
                new Set<String>{ 'experiencecloud.source_coverage_gap' }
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
        }
    }

    @IsTest
    static void lowercaseDescribeKeysStillProduceCanonicalZeroObservedMetrics() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-LOWERCASE-FIELDS');
            StubExposureSourceProvider provider = new StubExposureSourceProvider();
            provider.fieldNamesByObjectApiName.put(
                'Site',
                new Set<String>{
                    'id',
                    'name',
                    'masterlabel',
                    'status',
                    'isactive',
                    'subdomain',
                    'urlpathprefix',
                    'sitetype',
                    'guestuserid',
                    'createddate'
                }
            );
            provider.notExposedObjects.add('Network');
            provider.experienceCloudCommunities = new List<SiteExposureScanner.NetworkRecord>();
            SiteExposureScanner.testExposureData = null;
            SiteExposureScanner.exposureSourceProvider = provider;

            System.assertEquals(
                true,
                SiteExposureScanner.containsFieldIgnoreCase(
                    new Set<String>{ 'id', 'name' },
                    'Id'
                )
            );

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                new List<String>{ 'Site' },
                provider.queriedObjectApiNames,
                'Lowercase Site Describe keys must not prevent the Site query.'
            );
            System.assertEquals(
                new List<String>{
                    'Id',
                    'Name',
                    'MasterLabel',
                    'Status',
                    'IsActive',
                    'Subdomain',
                    'UrlPathPrefix',
                    'SiteType',
                    'GuestUserId',
                    'CreatedDate'
                },
                provider.selectedFieldsByObjectApiName.get('Site'),
                'Safe SOQL field names must remain canonical.'
            );
            System.assertEquals(
                1,
                provider.experienceCloudCommunityQueryCount,
                'The deterministic empty fallback must run when Network is not exposed.'
            );

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            assertSiteMetricValues(metricsByKey, 0, 0, 0, 0);
            System.assertEquals(
                0,
                metricsByKey.get('experiencecloud.network_count').NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('experiencecloud.active_network_count')
                    .NumberValue__c
            );
            System.assert(
                metricsByKey.get('experiencecloud.network_count')
                    .Evidence__c.contains(
                        'site inventory was observed through Salesforce Connect API'
                    )
            );
            System.assertEquals(
                false,
                metricsByKey.get('experiencecloud.network_count')
                    .Evidence__c.contains('did not expose')
            );
            assertCoverageKeys(scan.Id, new Set<String>());
        }
    }

    @IsTest
    static void missingNetworkSourceWithEmptyNativeFallbackIsObservedZero() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-NATIVE-ZERO');
            StubExposureSourceProvider provider = new StubExposureSourceProvider();
            provider.fieldNamesByObjectApiName.put(
                'Site',
                new Set<String>{ 'Id', 'Name', 'Status', 'IsActive' }
            );
            provider.notExposedObjects.add('Network');
            provider.experienceCloudCommunities = new List<SiteExposureScanner.NetworkRecord>();
            SiteExposureScanner.testExposureData = null;
            SiteExposureScanner.exposureSourceProvider = provider;

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'site_exposure' },
                new List<String>()
            );
            Test.stopTest();

            System.assertEquals(
                1,
                provider.experienceCloudCommunityQueryCount,
                'The native inventory fallback must run when Network is not exposed.'
            );
            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            assertSiteMetricValues(metricsByKey, 0, 0, 0, 0);
            System.assertEquals(
                0,
                metricsByKey.get('experiencecloud.network_count').NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('experiencecloud.active_network_count')
                    .NumberValue__c
            );
            assertCoverageKeys(scan.Id, new Set<String>());
            System.assertEquals(
                'zero_observed',
                getFamilyStatusRow(scan.Id).Status__c
            );
            System.assertEquals(
                'zero_metrics_observed',
                getFamilyStatusRow(scan.Id).ApiType__c
            );

            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamilyEvidenceStatus(
                scan.Id,
                'site_exposure'
            );
            System.assertEquals('zero_observed', family.evidenceState);
            System.assertEquals('zero_metrics_observed', family.safeReasonCode);
            System.assertEquals(6, family.zeroObservedMetricCount);
        }
    }

    @IsTest
    static void missingNetworkSourceWithNativeSitesReusesFindingSemantics() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-NATIVE-POSITIVE');
            StubExposureSourceProvider provider = new StubExposureSourceProvider();
            provider.fieldNamesByObjectApiName.put(
                'Site',
                new Set<String>{ 'Id', 'Name', 'Status', 'IsActive' }
            );
            provider.notExposedObjects.add('Network');
            provider.experienceCloudCommunities = new List<SiteExposureScanner.NetworkRecord>{
                buildNetwork(
                    '0DB000000000098AAA',
                    'Native Community',
                    'Published',
                    '/community/session_' +
                        'id/value?access_' +
                        'tok' +
                        'en=unsafe#fragment'
                )
            };
            SiteExposureScanner.testExposureData = null;
            SiteExposureScanner.exposureSourceProvider = provider;

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(1, provider.experienceCloudCommunityQueryCount);
            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                1,
                metricsByKey.get('experiencecloud.network_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('experiencecloud.active_network_count')
                    .NumberValue__c
            );
            assertCoverageKeys(scan.Id, new Set<String>());

            List<Security_Finding__c> findings = [
                SELECT
                    Category__c,
                    Severity__c,
                    SourceObjectApiName__c,
                    SourceRecordName__c,
                    Evidence__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(1, findings.size());
            System.assertEquals('Experience Cloud', findings[0].Category__c);
            System.assertEquals('Medium', findings[0].Severity__c);
            System.assertEquals('Network', findings[0].SourceObjectApiName__c);
            System.assertEquals(
                'Native Community',
                findings[0].SourceRecordName__c
            );
            assertNoSensitiveValues(findings[0].Evidence__c);
        }
    }

    @IsTest
    static void missingNetworkSourceNativeFallbackFailurePreservesCaveat() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-NETWORK-NOT-EXPOSED');
            StubExposureSourceProvider provider = new StubExposureSourceProvider();
            provider.fieldNamesByObjectApiName.put(
                'Site',
                new Set<String>{ 'id', 'name', 'status', 'isactive' }
            );
            provider.notExposedObjects.add('Network');
            provider.failExperienceCloudCommunityQuery = true;
            SiteExposureScanner.testExposureData = null;
            SiteExposureScanner.exposureSourceProvider = provider;

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'site_exposure' },
                new List<String>()
            );
            Test.stopTest();

            System.assertEquals(
                new List<String>{ 'Site' },
                provider.queriedObjectApiNames,
                'A source absent from Schema must not be queried.'
            );
            System.assertEquals(1, provider.experienceCloudCommunityQueryCount);
            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            assertSiteMetricValues(metricsByKey, 0, 0, 0, 0);
            System.assertEquals(
                null,
                metricsByKey.get('experiencecloud.network_count').NumberValue__c
            );
            System.assertEquals(
                null,
                metricsByKey.get('experiencecloud.active_network_count')
                    .NumberValue__c
            );
            System.assertEquals(
                'Salesforce did not expose the Experience Cloud Network source to this Apex runtime in this org at scan time, so Network inventory was not assessed. This is not a zero result or a scan failure.',
                metricsByKey.get('experiencecloud.network_count').Evidence__c
            );

            List<Security_Scan_Detail__c> coverageRows = getCoverageRows(
                scan.Id
            );
            System.assertEquals(1, coverageRows.size());
            System.assertEquals(
                'experiencecloud.source_coverage_gap',
                coverageRows[0].MetricKey__c
            );
            System.assertEquals('unsupported', coverageRows[0].Status__c);
            System.assertEquals(
                'source_not_exposed',
                coverageRows[0].ApiType__c
            );
            System.assertEquals('Info', coverageRows[0].RiskLevel__c);
            System.assertEquals(
                'unsupported',
                getFamilyStatusRow(scan.Id).Status__c
            );
            System.assertEquals(
                'source_not_exposed',
                getFamilyStatusRow(scan.Id).ApiType__c
            );

            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamilyEvidenceStatus(
                scan.Id,
                'site_exposure'
            );
            System.assertEquals('unsupported', family.evidenceState);
            System.assertEquals('source_not_exposed', family.safeReasonCode);
            System.assertEquals(4, family.zeroObservedMetricCount);
            System.assertEquals(0, family.observedMetricCount);
            assertNoRawFailureValuesRetained(scan.Id);
        }
    }

    @IsTest
    static void observedSiteEvidenceSurvivesMissingNetworkSourceCaveat() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-NETWORK-CAVEAT');
            StubExposureSourceProvider provider = new StubExposureSourceProvider();
            provider.fieldNamesByObjectApiName.put(
                'Site',
                new Set<String>{ 'Id', 'Name', 'Status', 'IsActive' }
            );
            provider.rowsByObjectApiName.put(
                'Site',
                new List<Map<String, Object>>{
                    new Map<String, Object>{
                        'Id' => '0DM000000000041AAA',
                        'Name' => 'Observed Site',
                        'Status' => 'Active',
                        'IsActive' => true
                    }
                }
            );
            provider.notExposedObjects.add('Network');
            SiteExposureScanner.testExposureData = null;
            SiteExposureScanner.exposureSourceProvider = provider;

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'site_exposure' },
                new List<String>()
            );
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            assertSiteMetricValues(metricsByKey, 1, 1, 0, 1);
            System.assertEquals(
                null,
                metricsByKey.get('experiencecloud.network_count').NumberValue__c
            );
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamilyEvidenceStatus(
                scan.Id,
                'site_exposure'
            );
            System.assertEquals('unsupported', family.evidenceState);
            System.assertEquals('source_not_exposed', family.safeReasonCode);
            System.assertEquals(3, family.observedMetricCount);
            System.assertEquals(1, family.zeroObservedMetricCount);
        }
    }

    @IsTest
    static void runtimeProviderMapsSitesNetworksAndGuestProfilesSafely() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-MAPPED');
            StubExposureSourceProvider provider = new StubExposureSourceProvider();
            provider.fieldNamesByObjectApiName.put(
                'Site',
                new Set<String>{
                    'Id',
                    'Name',
                    'MasterLabel',
                    'Status',
                    'IsActive',
                    'Subdomain',
                    'UrlPathPrefix',
                    'SiteType',
                    'GuestUserId',
                    'CreatedDate'
                }
            );
            provider.fieldNamesByObjectApiName.put(
                'Network',
                new Set<String>{
                    'Id',
                    'Name',
                    'Status',
                    'UrlPathPrefix',
                    'CreatedDate'
                }
            );
            provider.rowsByObjectApiName.put(
                'Site',
                new List<Map<String, Object>>{
                    new Map<String, Object>{
                        'Id' => '0DM000000000011AAA',
                        'MasterLabel' => 'Mapped Public Site',
                        'Status' => 'Live',
                        'IsActive' => true,
                        'Subdomain' => 'https://user:password@help.example.com/path?' +
                        'access_' +
                        'token=unsafe',
                        'UrlPathPrefix' => '/customers/access_' +
                        'token/value?secret=bad#frag',
                        'SiteType' => 'Customer Service',
                        'GuestUserId' => observatoryTestUser.Id
                    },
                    new Map<String, Object>{
                        'Id' => '0DM000000000012AAA',
                        'Name' => 'Fallback Name Site',
                        'IsActive' => 'yes',
                        'Subdomain' => 'fallback.example.com',
                        'UrlPathPrefix' => '/',
                        'GuestUserId' => '005000000000001AAA'
                    },
                    new Map<String, Object>{
                        'Id' => '0DM000000000013AAA',
                        'Status' => 'Closed'
                    }
                }
            );
            provider.rowsByObjectApiName.put(
                'Network',
                new List<Map<String, Object>>{
                    new Map<String, Object>{
                        'Id' => '0DB000000000011AAA',
                        'Name' => 'Mapped Network',
                        'Status' => 'Published',
                        'UrlPathPrefix' => 'https://community.example.com/network/session_' +
                        'id/value?secret=bad#frag'
                    },
                    new Map<String, Object>{
                        'Id' => '0DB000000000012AAA',
                        'Status' => 'Disabled'
                    }
                }
            );
            provider.profileNamesByUserId.put(
                observatoryTestUser.Id,
                'Mapped Guest Profile'
            );
            SiteExposureScanner.testExposureData = null;
            SiteExposureScanner.exposureSourceProvider = provider;

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                new List<String>{ 'Site', 'Network' },
                provider.queriedObjectApiNames
            );
            System.assertEquals(
                0,
                provider.experienceCloudCommunityQueryCount,
                'Network SOQL must remain preferred when the SObject is exposed.'
            );
            System.assert(
                provider.queriedGuestUserIds.contains(observatoryTestUser.Id)
            );
            System.assert(
                provider.queriedGuestUserIds.contains((Id) '005000000000001AAA')
            );

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                3,
                metricsByKey.get('site.total_count').NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('site.active_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('site.inactive_count').NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('experiencecloud.network_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('experiencecloud.active_network_count')
                    .NumberValue__c
            );

            Boolean sawMappedGuestProfile = false;
            Boolean sawMissingProfileFallback = false;
            Boolean sawSiteIdNameFallback = false;
            Boolean sawNetworkIdNameFallback = false;

            for (Security_Scan_Detail__c detail : [
                SELECT
                    SourceRecordName__c,
                    Status__c,
                    Platform__c,
                    Application__c,
                    Evidence__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                assertNoSensitiveValues(detail.Platform__c);
                assertNoSensitiveValues(detail.Application__c);
                assertNoSensitiveValues(detail.Evidence__c);

                if (detail.SourceRecordName__c == 'Mapped Public Site') {
                    sawMappedGuestProfile = true;
                    System.assertEquals(
                        'Domain=help.example.com; Path=/customers/[redacted]/value',
                        detail.Platform__c
                    );
                    System.assert(
                        detail.Application__c.contains(
                            'Guest Profile=Mapped Guest Profile'
                        )
                    );
                }

                if (detail.SourceRecordName__c == 'Fallback Name Site') {
                    sawMissingProfileFallback = true;
                    System.assert(
                        detail.Application__c.contains(
                            'Guest Profile=Profile not captured'
                        )
                    );
                }

                if (detail.SourceRecordName__c == '0DM000000000013AAA') {
                    sawSiteIdNameFallback = true;
                    System.assertEquals(
                        'Inactive or closed Site',
                        detail.Status__c
                    );
                    System.assertEquals(
                        'Domain=Not captured; Path=Not captured',
                        detail.Platform__c
                    );
                }

                if (detail.SourceRecordName__c == '0DB000000000012AAA') {
                    sawNetworkIdNameFallback = true;
                    System.assertEquals(
                        'Path=Not captured',
                        detail.Platform__c
                    );
                }
            }

            System.assertEquals(true, sawMappedGuestProfile);
            System.assertEquals(true, sawMissingProfileFallback);
            System.assertEquals(true, sawSiteIdNameFallback);
            System.assertEquals(true, sawNetworkIdNameFallback);
        }
    }

    @IsTest
    static void runtimeProviderCombinesIndependentFailuresWithoutRawLeakage() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-FAILURES');
            StubExposureSourceProvider provider = new StubExposureSourceProvider();
            provider.fieldNamesByObjectApiName.put(
                'Network',
                new Set<String>{ 'Id', 'Name', 'Status', 'UrlPathPrefix' }
            );
            provider.failingFieldObjects.add('Site');
            provider.failingQueryObjects.add('Network');
            SiteExposureScanner.testExposureData = null;
            SiteExposureScanner.exposureSourceProvider = provider;

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'site_exposure' },
                new List<String>()
            );
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(6, metricsByKey.size());

            for (Security_Metric__c metric : metricsByKey.values()) {
                System.assertEquals(null, metric.NumberValue__c);
                System.assertEquals('Medium', metric.Severity__c);
                System.assertEquals(
                    false,
                    metric.Evidence__c.contains('Collection issue')
                );
                assertNoRawFailureValues(metric.Evidence__c);
            }

            assertCoverageKeys(
                scan.Id,
                new Set<String>{
                    'site.source_coverage_gap',
                    'experiencecloud.source_coverage_gap'
                }
            );
            assertCoverageRowShapeAndAttribution(scan.Id, 2);
            assertNoRawFailureValuesRetained(scan.Id);

            Security_Scan_Detail__c familyStatus = getFamilyStatusRow(scan.Id);
            System.assertEquals('unavailable', familyStatus.Status__c);
            System.assertNotEquals(
                'zero_metrics_observed',
                familyStatus.ApiType__c
            );

            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND DetailType__c = 'Source Coverage Check'
                    WITH USER_MODE
                ]
            );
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
    static void siteFailureKeepsSuccessfulNetworkEvidenceButDegradesFamily() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-SITE-FAILURE');
            StubExposureSourceProvider provider = new StubExposureSourceProvider();
            provider.failingFieldObjects.add('Site');
            provider.fieldNamesByObjectApiName.put(
                'Network',
                new Set<String>{ 'Id', 'Name', 'Status', 'UrlPathPrefix' }
            );
            provider.rowsByObjectApiName.put(
                'Network',
                new List<Map<String, Object>>{
                    new Map<String, Object>{
                        'Id' => '0DB000000000021AAA',
                        'Name' => 'Available Network',
                        'Status' => 'Active',
                        'UrlPathPrefix' => '/available'
                    }
                }
            );
            SiteExposureScanner.testExposureData = null;
            SiteExposureScanner.exposureSourceProvider = provider;

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'site_exposure' },
                new List<String>()
            );
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            assertSiteMetricValues(metricsByKey, null, null, null, null);
            System.assertEquals(
                1,
                metricsByKey.get('experiencecloud.network_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('experiencecloud.active_network_count')
                    .NumberValue__c
            );
            assertCoverageKeys(
                scan.Id,
                new Set<String>{ 'site.source_coverage_gap' }
            );
            System.assertEquals(
                'unavailable',
                getFamilyStatusRow(scan.Id).Status__c
            );
            assertNoRawFailureValuesRetained(scan.Id);
        }
    }

    @IsTest
    static void networkFailureKeepsSuccessfulSiteEvidenceButDegradesFamily() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-NETWORK-FAILURE');
            StubExposureSourceProvider provider = new StubExposureSourceProvider();
            provider.fieldNamesByObjectApiName.put(
                'Site',
                new Set<String>{ 'Id', 'Name', 'Status', 'IsActive' }
            );
            provider.rowsByObjectApiName.put(
                'Site',
                new List<Map<String, Object>>{
                    new Map<String, Object>{
                        'Id' => '0DM000000000021AAA',
                        'Name' => 'Available Site',
                        'Status' => 'Active',
                        'IsActive' => true
                    }
                }
            );
            provider.fieldNamesByObjectApiName.put(
                'Network',
                new Set<String>{ 'Id', 'Name', 'Status' }
            );
            provider.failingQueryObjects.add('Network');
            SiteExposureScanner.testExposureData = null;
            SiteExposureScanner.exposureSourceProvider = provider;

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'site_exposure' },
                new List<String>()
            );
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            assertSiteMetricValues(metricsByKey, 1, 1, 0, 1);
            System.assertEquals(
                null,
                metricsByKey.get('experiencecloud.network_count').NumberValue__c
            );
            System.assertEquals(
                null,
                metricsByKey.get('experiencecloud.active_network_count')
                    .NumberValue__c
            );
            assertCoverageKeys(
                scan.Id,
                new Set<String>{ 'experiencecloud.source_coverage_gap' }
            );
            System.assertEquals(
                'unavailable',
                getFamilyStatusRow(scan.Id).Status__c
            );
            assertNoRawFailureValuesRetained(scan.Id);
        }
    }

    @IsTest
    static void guestEnrichmentFailureKeepsSiteCountsAndWritesPartialCoverage() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-GUEST-FAILURE');
            StubExposureSourceProvider provider = new StubExposureSourceProvider();
            provider.fieldNamesByObjectApiName.put(
                'Site',
                new Set<String>{
                    'Id',
                    'Name',
                    'Status',
                    'IsActive',
                    'GuestUserId'
                }
            );
            provider.rowsByObjectApiName.put(
                'Site',
                new List<Map<String, Object>>{
                    new Map<String, Object>{
                        'Id' => '0DM000000000031AAA',
                        'Name' => 'Guest Site',
                        'Status' => 'Active',
                        'IsActive' => true,
                        'GuestUserId' => observatoryTestUser.Id
                    }
                }
            );
            provider.fieldNamesByObjectApiName.put(
                'Network',
                new Set<String>{ 'Id', 'Name', 'Status' }
            );
            provider.failGuestEnrichment = true;
            SiteExposureScanner.testExposureData = null;
            SiteExposureScanner.exposureSourceProvider = provider;

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'site_exposure' },
                new List<String>()
            );
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            assertSiteMetricValues(metricsByKey, 1, 1, 0, 1);
            System.assertEquals(
                'Salesforce Site inventory counts were observed, but guest-profile enrichment was incomplete for this scan.',
                metricsByKey.get('site.total_count').Evidence__c
            );
            assertCoverageKeys(
                scan.Id,
                new Set<String>{ 'site.source_coverage_gap' }
            );
            Security_Scan_Detail__c coverage = getCoverageRows(scan.Id)[0];
            System.assertEquals(
                'source_visibility_limited',
                coverage.ApiType__c
            );
            System.assertEquals(
                'Salesforce Site inventory counts were observed, but guest-profile enrichment was incomplete for this scan.',
                coverage.Evidence__c
            );
            System.assertEquals(
                'unavailable',
                getFamilyStatusRow(scan.Id).Status__c
            );
            System.assert(
                provider.queriedGuestUserIds.contains(observatoryTestUser.Id)
            );
            assertNoRawFailureValuesRetained(scan.Id);
        }
    }

    @IsTest
    static void missingObjectOrSafeIdFieldIsUnavailableNotZero() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-NO-SAFE-FIELDS');
            StubExposureSourceProvider provider = new StubExposureSourceProvider();
            provider.fieldNamesByObjectApiName.put('Site', new Set<String>());
            provider.fieldNamesByObjectApiName.put(
                'Network',
                new Set<String>{ 'Name', 'Status' }
            );
            SiteExposureScanner.testExposureData = null;
            SiteExposureScanner.exposureSourceProvider = provider;

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            Test.stopTest();

            for (
                Security_Metric__c metric : getMetricsByKey(scan.Id).values()
            ) {
                System.assertEquals(null, metric.NumberValue__c);
            }
            assertCoverageKeys(
                scan.Id,
                new Set<String>{
                    'site.source_coverage_gap',
                    'experiencecloud.source_coverage_gap'
                }
            );
            for (Security_Scan_Detail__c coverage : getCoverageRows(scan.Id)) {
                System.assertEquals(
                    'source_query_unavailable',
                    coverage.ApiType__c
                );
            }
            System.assertEquals(0, provider.queriedObjectApiNames.size());
        }
    }

    @IsTest
    static void coverageRowsReserveOnlyActualSlotsAndTriggerAttributesThem() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-DYNAMIC-COVERAGE');
            SiteExposureScanner.ExposureData successful = new SiteExposureScanner.ExposureData();
            SiteExposureScanner.ExposureData oneGap = new SiteExposureScanner.ExposureData();
            oneGap.networkAcquisitionSucceeded = false;
            oneGap.networkCoverageReasonCode = 'source_query_failed';
            SiteExposureScanner.ExposureData twoGaps = new SiteExposureScanner.ExposureData();
            twoGaps.siteAcquisitionSucceeded = false;
            twoGaps.networkAcquisitionSucceeded = false;

            System.assertEquals(
                0,
                SiteExposureScanner.buildCoverageDetails(scan, successful)
                    .size()
            );
            List<Security_Scan_Detail__c> oneCoverage = SiteExposureScanner.buildCoverageDetails(
                scan,
                oneGap
            );
            System.assertEquals(1, oneCoverage.size());
            System.assertEquals(null, oneCoverage[0].ScannerFamilyKey__c);
            System.assertEquals(
                false,
                SecurityScannerFamilyAttributionService.isBookkeepingDetailType(
                    oneCoverage[0].DetailType__c
                )
            );
            System.assertEquals(
                2,
                SiteExposureScanner.buildCoverageDetails(scan, twoGaps).size()
            );

            for (Integer i = 0; i < 1001; i++) {
                String suffix = String.valueOf(i).leftPad(12, '0');
                oneGap.sites.add(
                    buildSite(
                        '0DM' + suffix + 'AAA',
                        'Dynamic Cap Site ' + i,
                        'Dynamic Cap Site ' + i,
                        'Active',
                        true,
                        'dynamic' + i + '.example.com',
                        '/public',
                        'Customer Support',
                        null,
                        null
                    )
                );
            }
            SiteExposureScanner.testExposureData = oneGap;

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                SecurityObservatoryExposurePolicy.getRetainedRowLimit(3000),
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
            List<Security_Scan_Detail__c> retainedCoverage = getCoverageRows(
                scan.Id
            );
            System.assertEquals(1, retainedCoverage.size());
            System.assertEquals(
                'site_exposure',
                retainedCoverage[0].ScannerFamilyKey__c
            );
        }
    }

    @IsTest
    static void scanCapsLargeSiteEvidenceWithoutSensitiveValues() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-CAP');
            SiteExposureScanner.ExposureData data = new SiteExposureScanner.ExposureData();
            data.selectedSiteFields = new List<String>{
                'Id',
                'Name',
                'Status',
                'IsActive',
                'Subdomain',
                'UrlPathPrefix'
            };

            for (Integer i = 0; i < 1001; i++) {
                String suffix = String.valueOf(i).leftPad(12, '0');
                data.sites.add(
                    buildSite(
                        '0DM' + suffix + 'AAA',
                        'Cap Site ' + i,
                        'Cap Site ' + i,
                        'Active',
                        true,
                        'cap' + i + '.example.com',
                        '/public/token/value',
                        'Customer Support',
                        null,
                        null
                    )
                );
            }

            SiteExposureScanner.testExposureData = data;

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            Integer scannerCpuMilliseconds = Limits.getCpuTime();
            Test.stopTest();

            System.assert(
                scannerCpuMilliseconds <= 8000,
                'Large Site evidence scan should retain at least 2,000 ms of Apex CPU headroom. CPU used=' +
                scannerCpuMilliseconds
            );

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                1001,
                metricsByKey.get('site.total_count').NumberValue__c
            );
            System.assertEquals(
                1001,
                metricsByKey.get('site.active_count').NumberValue__c
            );
            System.assertEquals(
                1001,
                metricsByKey.get('site.public_exposure_count').NumberValue__c
            );
            System.assertEquals(
                SecurityObservatoryExposurePolicy.getRetainedRowLimit(3000),
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                SecurityObservatoryExposurePolicy.getRetainedRowLimit(1000),
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );

            for (Security_Scan_Detail__c detail : [
                SELECT Platform__c, Evidence__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                LIMIT 10
            ]) {
                assertNoSensitiveValues(detail.Platform__c);
                assertNoSensitiveValues(detail.Evidence__c);
            }
        }
    }

    @IsTest
    static void scanKeepsFindingFallbackIndependentFromDetailCap() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-SITES-DECOUPLED-CAPS');
            SiteExposureScanner.ExposureData data = new SiteExposureScanner.ExposureData();
            data.selectedSiteFields = new List<String>{
                'Id',
                'Name',
                'Status',
                'IsActive',
                'Subdomain',
                'UrlPathPrefix'
            };
            data.selectedNetworkFields = new List<String>{
                'Id',
                'Name',
                'Status',
                'UrlPathPrefix'
            };

            for (Integer i = 0; i < 1500; i++) {
                String suffix = String.valueOf(i).leftPad(12, '0');
                data.sites.add(
                    buildSite(
                        '0DM' + suffix + 'AAA',
                        'Inactive Cap Site ' + i,
                        'Inactive Cap Site ' + i,
                        'Inactive',
                        false,
                        'inactive' + i + '.example.com',
                        '/inactive',
                        'Legacy',
                        null,
                        null
                    )
                );
            }

            data.sites.add(
                buildSite(
                    '0DM900000000001AAA',
                    'Post Cap Active Site',
                    'Post Cap Active Site',
                    'Active',
                    true,
                    'https://user:password@post-cap.example.com/path?access_token=bad#frag', // sensitive-data-scan: ignore
                    '/public/token/value?client_secret=bad', // sensitive-data-scan: ignore
                    'Customer Support',
                    null,
                    null
                )
            );
            data.sites.add(
                buildSite(
                    '0DM900000000002AAA',
                    'Post Cap Inactive Site',
                    'Post Cap Inactive Site',
                    'Inactive',
                    false,
                    'inactive-post-cap.example.com',
                    '/inactive',
                    'Legacy',
                    null,
                    null
                )
            );
            data.networks = new List<SiteExposureScanner.NetworkRecord>{
                buildNetwork(
                    '0DB900000000001AAA',
                    'Post Cap Active Network',
                    'Active',
                    '/portal/client_secret/value?access_token=bad#frag' // sensitive-data-scan: ignore
                ),
                buildNetwork(
                    '0DB900000000002AAA',
                    'Post Cap Inactive Network',
                    'Inactive',
                    '/inactive'
                )
            };
            SiteExposureScanner.testExposureData = data;

            Test.startTest();
            SiteExposureScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = getMetricsByKey(
                scan.Id
            );
            System.assertEquals(
                1502,
                metricsByKey.get('site.total_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('site.active_count').NumberValue__c
            );
            System.assertEquals(
                1501,
                metricsByKey.get('site.inactive_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('site.public_exposure_count').NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('experiencecloud.network_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('experiencecloud.active_network_count')
                    .NumberValue__c
            );
            System.assertEquals(
                SecurityObservatoryExposurePolicy.getRetainedRowLimit(3000),
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );

            List<Security_Finding__c> findings = [
                SELECT
                    FindingKey__c,
                    FindingFingerprint__c,
                    Evidence__c,
                    SourceObjectApiName__c,
                    SourceRecordId__c,
                    SensitiveDataRedacted__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(
                2,
                findings.size(),
                'Only the uncached active Site and Network should emit findings after the detail cap.'
            );

            String siteSourceFingerprint = sha256Hex(
                'Post Cap Active Site|0DM900000000001AAA|Domain=post-cap.example.com; Path=/public/[redacted]/value|Active public Site'
            );
            String siteFindingFingerprint = sha256Hex(
                'site.active_public|' + siteSourceFingerprint
            );
            String networkSourceFingerprint = sha256Hex(
                'Post Cap Active Network|0DB900000000001AAA|Path=/portal/[redacted]/value|Active Experience Cloud network'
            );
            String networkFindingFingerprint = sha256Hex(
                'experiencecloud.active_network|' + networkSourceFingerprint
            );
            Boolean sawActiveSite = false;
            Boolean sawActiveNetwork = false;

            for (Security_Finding__c finding : findings) {
                System.assertEquals(true, finding.SensitiveDataRedacted__c);
                assertNoSensitiveValues(finding.Evidence__c);

                if (finding.SourceRecordId__c == '0DM900000000001AAA') {
                    sawActiveSite = true;
                    System.assertEquals('Site', finding.SourceObjectApiName__c);
                    System.assertEquals(
                        'site.active_public:' + siteFindingFingerprint.left(24),
                        finding.FindingKey__c
                    );
                    System.assertEquals(
                        siteFindingFingerprint,
                        finding.FindingFingerprint__c
                    );
                    System.assert(
                        finding.Evidence__c.contains(
                            'Location=Domain=post-cap.example.com; Path=/public/[redacted]/value'
                        )
                    );
                } else if (finding.SourceRecordId__c == '0DB900000000001AAA') {
                    sawActiveNetwork = true;
                    System.assertEquals(
                        'Network',
                        finding.SourceObjectApiName__c
                    );
                    System.assertEquals(
                        'experiencecloud.active_network:' +
                        networkFindingFingerprint.left(24),
                        finding.FindingKey__c
                    );
                    System.assertEquals(
                        networkFindingFingerprint,
                        finding.FindingFingerprint__c
                    );
                    System.assert(
                        finding.Evidence__c.contains(
                            'Location=Path=/portal/[redacted]/value'
                        )
                    );
                }
            }

            System.assertEquals(true, sawActiveSite);
            System.assertEquals(true, sawActiveNetwork);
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
                SiteExposureScanner.scan(null);
            } catch (SiteExposureScanner.SiteExposureScannerException ex) {
                thrown = true;
                System.assert(
                    ex.getMessage().contains('Security Scan Id is required')
                );
            }

            System.assertEquals(true, thrown);
        }
    }

    private class StubExposureSourceException extends Exception {
    }

    private class StubExposureSourceProvider implements SiteExposureScanner.ExposureSourceProvider {
        public Map<String, Set<String>> fieldNamesByObjectApiName = new Map<String, Set<String>>();
        public Map<String, List<Map<String, Object>>> rowsByObjectApiName = new Map<String, List<Map<String, Object>>>();
        public Map<Id, String> profileNamesByUserId = new Map<Id, String>();
        public Set<String> failingFieldObjects = new Set<String>();
        public Set<String> failingQueryObjects = new Set<String>();
        public Set<String> notExposedObjects = new Set<String>();
        public Boolean failGuestEnrichment = false;
        public Boolean failExperienceCloudCommunityQuery = false;
        public List<SiteExposureScanner.NetworkRecord> experienceCloudCommunities;
        public Integer experienceCloudCommunityQueryCount = 0;
        public List<String> queriedObjectApiNames = new List<String>();
        public Map<String, List<String>> selectedFieldsByObjectApiName = new Map<String, List<String>>();
        public Set<Id> queriedGuestUserIds = new Set<Id>();

        public Set<String> getFieldNames(String objectApiName) {
            if (notExposedObjects.contains(objectApiName)) {
                return null;
            }
            if (failingFieldObjects.contains(objectApiName)) {
                throw new StubExposureSourceException(
                    'Site source failed client_' +
                        'secret=' +
                        RAW_SITE_FAILURE_VALUE
                );
            }

            Set<String> fieldNames = fieldNamesByObjectApiName.get(
                objectApiName
            );
            return fieldNames == null ? new Set<String>() : fieldNames;
        }

        public List<Map<String, Object>> queryRows(
            String objectApiName,
            List<String> selectedFields
        ) {
            queriedObjectApiNames.add(objectApiName);
            selectedFieldsByObjectApiName.put(
                objectApiName,
                selectedFields.clone()
            );
            System.assert(selectedFields.contains('Id'));

            if (failingQueryObjects.contains(objectApiName)) {
                throw new StubExposureSourceException(
                    'Network source failed session_' +
                        'id=' +
                        RAW_NETWORK_FAILURE_VALUE
                );
            }

            List<Map<String, Object>> rows = rowsByObjectApiName.get(
                objectApiName
            );
            return rows == null ? new List<Map<String, Object>>() : rows;
        }

        public List<SiteExposureScanner.NetworkRecord> queryExperienceCloudCommunities() {
            experienceCloudCommunityQueryCount++;
            if (failExperienceCloudCommunityQuery) {
                throw new StubExposureSourceException(
                    'Native inventory failed session_' +
                        'id=' +
                        RAW_NETWORK_FAILURE_VALUE
                );
            }
            return experienceCloudCommunities == null
                ? null
                : experienceCloudCommunities.clone();
        }

        public Map<Id, String> queryGuestProfileNames(Set<Id> guestUserIds) {
            queriedGuestUserIds.addAll(guestUserIds);
            if (failGuestEnrichment) {
                throw new StubExposureSourceException(
                    'Guest enrichment failed access_' +
                        'token=' +
                        RAW_GUEST_FAILURE_VALUE
                );
            }
            return profileNamesByUserId;
        }
    }

    private static SiteExposureScanner.ExposureData buildMixedExposureData() {
        SiteExposureScanner.ExposureData data = new SiteExposureScanner.ExposureData();
        data.selectedSiteFields = new List<String>{
            'Id',
            'Name',
            'Status',
            'IsActive',
            'Subdomain',
            'UrlPathPrefix',
            'GuestUserId'
        };
        data.selectedNetworkFields = new List<String>{
            'Id',
            'Name',
            'Status',
            'UrlPathPrefix'
        };
        data.sites = new List<SiteExposureScanner.SiteRecord>{
            buildSite(
                '0DM000000000001AAA',
                'Public Help',
                'Public Help',
                'Active',
                true,
                'https://user:password@help.example.com/path?access_token=abc#frag', // sensitive-data-scan: ignore
                '/customers/token/value?client_secret=bad', // sensitive-data-scan: ignore
                'Customer Support',
                '005000000000001AAA',
                'Guest Profile'
            ),
            buildSite(
                '0DM000000000002AAA',
                'Public Docs',
                'Public Docs',
                'Active',
                true,
                'docs.example.com?session_id=<REDACTED>',
                '/docs',
                'Knowledge',
                null,
                null
            ),
            buildSite(
                '0DM000000000003AAA',
                'Closed Site',
                'Closed Site',
                'Inactive',
                false,
                'closed.example.com?secret=bad',
                '/closed',
                'Legacy',
                null,
                null
            )
        };
        data.networks = new List<SiteExposureScanner.NetworkRecord>{
            buildNetwork(
                '0DB000000000001AAA',
                'Customer Portal',
                'Active',
                '/customers?token=bad'
            ),
            buildNetwork(
                '0DB000000000002AAA',
                'Old Partner Portal',
                'Inactive',
                '/partners#frag'
            )
        };
        return data;
    }

    private static SiteExposureScanner.SiteRecord buildSite(
        String siteId,
        String name,
        String masterLabel,
        String status,
        Boolean isActive,
        String subdomain,
        String urlPathPrefix,
        String siteType,
        String guestUserId,
        String guestProfileName
    ) {
        SiteExposureScanner.SiteRecord record = new SiteExposureScanner.SiteRecord();
        record.siteId = siteId;
        record.name = name;
        record.masterLabel = masterLabel;
        record.status = status;
        record.isActive = isActive;
        record.subdomain = subdomain;
        record.urlPathPrefix = urlPathPrefix;
        record.siteType = siteType;
        record.guestUserId = guestUserId;
        record.guestProfileName = guestProfileName;
        record.createdDate =
            String.valueOf(Date.today().addDays(-120)) + 'T00:00:00.000+0000';
        return record;
    }

    private static SiteExposureScanner.NetworkRecord buildNetwork(
        String networkId,
        String name,
        String status,
        String urlPathPrefix
    ) {
        SiteExposureScanner.NetworkRecord record = new SiteExposureScanner.NetworkRecord();
        record.networkId = networkId;
        record.name = name;
        record.status = status;
        record.urlPathPrefix = urlPathPrefix;
        record.createdDate =
            String.valueOf(Date.today().addDays(-240)) + 'T00:00:00.000+0000';
        return record;
    }

    private static Map<String, Security_Metric__c> getMetricsByKey(Id scanId) {
        Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

        for (Security_Metric__c metric : [
            SELECT
                MetricKey__c,
                Section__c,
                NumberValue__c,
                Severity__c,
                Evidence__c,
                Recommendation__c
            FROM Security_Metric__c
            WHERE
                SecurityScan__c = :scanId
                AND (MetricKey__c LIKE 'site.%'
                OR MetricKey__c LIKE 'experiencecloud.%')
            WITH USER_MODE
        ]) {
            metricsByKey.put(metric.MetricKey__c, metric);
        }

        return metricsByKey;
    }

    private static Integer countDetailsForMetric(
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

    private static void assertSiteMetricValues(
        Map<String, Security_Metric__c> metricsByKey,
        Decimal totalCount,
        Decimal activeCount,
        Decimal inactiveCount,
        Decimal publicExposureCount
    ) {
        System.assertEquals(
            totalCount,
            metricsByKey.get('site.total_count').NumberValue__c
        );
        System.assertEquals(
            activeCount,
            metricsByKey.get('site.active_count').NumberValue__c
        );
        System.assertEquals(
            inactiveCount,
            metricsByKey.get('site.inactive_count').NumberValue__c
        );
        System.assertEquals(
            publicExposureCount,
            metricsByKey.get('site.public_exposure_count').NumberValue__c
        );
    }

    private static List<Security_Scan_Detail__c> getCoverageRows(Id scanId) {
        return [
            SELECT
                MetricKey__c,
                DetailType__c,
                Status__c,
                ApiType__c,
                Count__c,
                RiskLevel__c,
                Evidence_Type__c,
                Evidence__c,
                Recommendation__c,
                SensitiveDataRedacted__c,
                RetainUntil__c,
                ScannerFamilyKey__c
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scanId
                AND DetailType__c = 'Source Coverage Check'
            WITH USER_MODE
            ORDER BY MetricKey__c
        ];
    }

    private static void assertCoverageKeys(
        Id scanId,
        Set<String> expectedKeys
    ) {
        List<Security_Scan_Detail__c> rows = getCoverageRows(scanId);
        Set<String> actualKeys = new Set<String>();
        for (Security_Scan_Detail__c row : rows) {
            actualKeys.add(row.MetricKey__c);
        }
        System.assertEquals(expectedKeys, actualKeys);
        System.assertEquals(
            expectedKeys == null ? 0 : expectedKeys.size(),
            rows.size(),
            'Each failed acquisition category must write exactly one coverage row.'
        );
    }

    private static void assertCoverageRowShapeAndAttribution(
        Id scanId,
        Integer expectedCount
    ) {
        List<Security_Scan_Detail__c> rows = getCoverageRows(scanId);
        Security_Scan__c scan = [
            SELECT RetainUntil__c
            FROM Security_Scan__c
            WHERE Id = :scanId
            WITH USER_MODE
            LIMIT 1
        ];
        System.assertEquals(expectedCount, rows.size());
        for (Security_Scan_Detail__c row : rows) {
            System.assertEquals('Source Coverage Check', row.DetailType__c);
            System.assertEquals('unavailable', row.Status__c);
            System.assertEquals(1, row.Count__c);
            System.assertEquals('Medium', row.RiskLevel__c);
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                row.Evidence_Type__c
            );
            System.assertEquals(true, row.SensitiveDataRedacted__c);
            System.assertEquals(scan.RetainUntil__c, row.RetainUntil__c);
            System.assertEquals('site_exposure', row.ScannerFamilyKey__c);
            System.assertEquals(
                false,
                SecurityScannerFamilyAttributionService.isBookkeepingDetailType(
                    row.DetailType__c
                )
            );
            assertNoRawFailureValues(row.Evidence__c);
            assertNoRawFailureValues(row.Recommendation__c);
        }
    }

    private static Security_Scan_Detail__c getFamilyStatusRow(Id scanId) {
        return [
            SELECT Status__c, ApiType__c, Count__c
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scanId
                AND MetricKey__c = 'scanner_family.site_exposure.status'
            WITH USER_MODE
            LIMIT 1
        ];
    }

    private static SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus getFamilyEvidenceStatus(
        Id scanId,
        String familyKey
    ) {
        for (
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status : SecurityScannerFamilyEvidenceService.getFamilyStatuses(
                scanId
            )
        ) {
            if (status.familyKey == familyKey) {
                return status;
            }
        }
        return null;
    }

    private static void assertNoRawFailureValuesRetained(Id scanId) {
        for (Security_Metric__c metric : [
            SELECT Evidence__c, Recommendation__c
            FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId
            WITH USER_MODE
        ]) {
            assertNoRawFailureValues(metric.Evidence__c);
            assertNoRawFailureValues(metric.Recommendation__c);
        }
        for (Security_Scan_Detail__c detail : [
            SELECT Evidence__c, Recommendation__c
            FROM Security_Scan_Detail__c
            WHERE SecurityScan__c = :scanId
            WITH USER_MODE
        ]) {
            assertNoRawFailureValues(detail.Evidence__c);
            assertNoRawFailureValues(detail.Recommendation__c);
        }
        for (Security_Finding__c finding : [
            SELECT Evidence__c, Recommendation__c
            FROM Security_Finding__c
            WHERE SecurityScan__c = :scanId
            WITH USER_MODE
        ]) {
            assertNoRawFailureValues(finding.Evidence__c);
            assertNoRawFailureValues(finding.Recommendation__c);
        }
        Security_Scan__c scan = [
            SELECT Summary__c
            FROM Security_Scan__c
            WHERE Id = :scanId
            WITH USER_MODE
            LIMIT 1
        ];
        assertNoRawFailureValues(scan.Summary__c);
    }

    private static void assertNoRawFailureValues(String value) {
        String safeValue = String.valueOf(value);
        System.assertEquals(false, safeValue.contains(RAW_SITE_FAILURE_VALUE));
        System.assertEquals(
            false,
            safeValue.contains(RAW_NETWORK_FAILURE_VALUE)
        );
        System.assertEquals(false, safeValue.contains(RAW_GUEST_FAILURE_VALUE));
        System.assertEquals(false, safeValue.contains('Collection issue'));
    }

    private static String buildExpectedDetailKey(
        Id scanId,
        String metricKey,
        String detailType,
        String sourceFingerprint
    ) {
        String digest = sha256Hex(
            String.valueOf(scanId) +
                '|' +
                metricKey +
                '|' +
                detailType +
                '|' +
                sourceFingerprint
        );
        return String.valueOf(scanId) + ':' + metricKey + ':' + digest.left(24);
    }

    private static String sha256Hex(String value) {
        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(value))
        );
    }

    private static void assertNoSensitiveValues(String value) {
        String safeValue = String.valueOf(value);
        System.assertEquals(
            false,
            safeValue.contains('005000000000001AAA'),
            'Guest user id must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains('user:password'),
            'Embedded URL credentials must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains('access_token'),
            'Access token names and values must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains('client_secret'),
            'Client secret names and values must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains('session_id'),
            'Session identifiers must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains('secret=bad'),
            'Secret query values must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains('?'),
            'Query strings must not be stored.'
        );
        System.assertEquals(
            false,
            safeValue.contains('#frag'),
            'Fragments must not be stored.'
        );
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
        scan.Summary__c = 'Site Exposure scanner test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }
}
