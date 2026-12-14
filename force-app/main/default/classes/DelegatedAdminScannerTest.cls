@IsTest
private class DelegatedAdminScannerTest {
    @IsTest
    static void topIssuesPolicyCapsRiskFindingsBeforeAggregatePinning() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('delegpol');
        System.runAs(admin) {
            DelegatedAdminScanner.testGroupRecords = new List<DelegatedAdminScanner.DelegatedGroupRecord>();
            DelegatedAdminScanner.testMemberRecords = new List<DelegatedAdminScanner.DelegatedMemberRecord>{
                buildMember(
                    'group-0',
                    'Group 0',
                    'Active Admin',
                    'active.admin@example.test',
                    true,
                    false
                )
            };
            DelegatedAdminScanner.testGrantRecords = new List<DelegatedAdminScanner.DelegatedGrantRecord>();
            DelegatedAdminScanner.forceUnsupportedSourcesForTest.add(
                'DelegateGroupGrant'
            );
            for (Integer index = 0; index < 35; index++) {
                String groupKey = 'group-' + index;
                String groupName = 'Group ' + index;
                DelegatedAdminScanner.testGroupRecords.add(
                    buildGroup(groupKey, groupName)
                );
                DelegatedAdminScanner.testGrantRecords.add(
                    buildGrant(
                        groupKey,
                        groupName,
                        'Manage Users ' + index,
                        'User',
                        'CanRead, CanEdit',
                        true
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
                    DelegatedAdminScanner.scan(scan.Id);
                    List<Security_Finding__c> retained = [
                        SELECT FindingKey__c, Severity__c
                        FROM Security_Finding__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ];
                    Integer activeExposure = 0;
                    Integer visibilityLimited = 0;
                    for (Security_Finding__c finding : retained) {
                        if (
                            finding.FindingKey__c.startsWith(
                                'delegated_admin.active_exposure'
                            )
                        ) {
                            activeExposure++;
                        }
                        if (
                            finding.FindingKey__c.startsWith(
                                'delegated_admin.visibility_limited'
                            )
                        ) {
                            visibilityLimited++;
                        }
                        if (level == 'TopIssues') {
                            System.assertEquals(
                                'High',
                                finding.Severity__c,
                                'High group risks must displace lower-priority aggregate findings.'
                            );
                        }
                    }
                    if (level == 'TopIssues') {
                        System.assertEquals(25, retained.size());
                        System.assertEquals(0, activeExposure);
                        System.assertEquals(0, visibilityLimited);
                    } else {
                        System.assert(retained.size() > 25);
                        System.assertEquals(1, activeExposure);
                        System.assertEquals(0, visibilityLimited);
                    }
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
                DelegatedAdminScanner.testGroupRecords = null;
                DelegatedAdminScanner.testMemberRecords = null;
                DelegatedAdminScanner.testGrantRecords = null;
                DelegatedAdminScanner.forceUnsupportedSourcesForTest.clear();
            }
        }
    }

    @IsTest
    static void capacityTrimKeepsAggregateRiskAndWritesOneCoverageDetail() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('dmlguard');
        System.runAs(admin) {
            Security_Scan__c scan = createScan();
            DelegatedAdminScanner.testGroupRecords = new List<DelegatedAdminScanner.DelegatedGroupRecord>{
                buildGroup('group-capacity', 'Capacity Group')
            };
            DelegatedAdminScanner.testMemberRecords = new List<DelegatedAdminScanner.DelegatedMemberRecord>{
                buildMember(
                    'group-capacity',
                    'Capacity Group',
                    'Capacity Admin',
                    'capacity.admin@example.test',
                    true,
                    false
                )
            };
            DelegatedAdminScanner.testGrantRecords = new List<DelegatedAdminScanner.DelegatedGrantRecord>();
            try {
                Test.startTest();
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                    Limits.getLimitDmlRows() -
                    Limits.getDmlRows() -
                    7;
                DelegatedAdminScanner.scan(scan.Id);
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
                Test.stopTest();
            } finally {
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
            }
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'delegated_admin.active_exposure%'
                ]
            );
            List<Security_Scan_Detail__c> details = [
                SELECT DetailType__c, Status__c, ApiType__c, Count__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
            ];
            System.assertEquals(1, details.size());
            System.assertEquals(
                'Source Coverage Check',
                details[0].DetailType__c
            );
            System.assertEquals('incomplete', details[0].Status__c);
            System.assertEquals('capacity_truncated', details[0].ApiType__c);
            System.assertEquals(0, details[0].Count__c);
        }
    }

    @IsTest
    static void sourceFindingBoundIncludesAggregateAndVisibilityRows() {
        System.assertEquals(10002, DelegatedAdminScanner.MAX_SOURCE_FINDINGS);
        System.assertEquals(
            25,
            SecurityObservatoryExposurePolicy.getRetainedRowLimit(
                'TopIssues',
                DelegatedAdminScanner.MAX_SOURCE_FINDINGS
            )
        );
    }

    @IsTest
    static void scanCreatesMetricsFindingsAndSafeDetails() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            DelegatedAdminScanner.testGroupRecords = new List<DelegatedAdminScanner.DelegatedGroupRecord>{
                buildGroup('group-a', 'Support Delegated Admin'),
                buildGroup('group-b', 'Operations Delegated Admin')
            };
            DelegatedAdminScanner.testMemberRecords = new List<DelegatedAdminScanner.DelegatedMemberRecord>{
                buildMember(
                    'group-a',
                    'Support Delegated Admin',
                    'Alice Admin',
                    'alice.admin@example.test',
                    true,
                    false
                ),
                buildMember(
                    'group-b',
                    'Operations Delegated Admin',
                    'Bob Frozen',
                    'bob.frozen@example.test',
                    true,
                    true
                )
            };
            DelegatedAdminScanner.testGrantRecords = new List<DelegatedAdminScanner.DelegatedGrantRecord>{
                buildGrant(
                    'group-a',
                    'Support Delegated Admin',
                    'Manage Users',
                    'User',
                    'CanRead, CanEdit',
                    true
                ),
                buildGrant(
                    'group-b',
                    'Operations Delegated Admin',
                    'Account Coverage',
                    'Account',
                    'CanRead',
                    false
                )
            };

            Test.startTest();
            DelegatedAdminScanner.scan(scan.Id);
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
                    AND MetricKey__c LIKE 'delegated_admin.%'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(4, metricsByKey.size());
            System.assertEquals(
                2,
                metricsByKey.get('delegated_admin.group_count').NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('delegated_admin.active_member_count')
                    .NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('delegated_admin.grant_count').NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('delegated_admin.risk_count').NumberValue__c
            );
            System.assertEquals(
                'Identity',
                metricsByKey.get('delegated_admin.group_count').Section__c
            );
            System.assertEquals(
                'Identity',
                metricsByKey.get('delegated_admin.active_member_count')
                    .Section__c
            );
            System.assertEquals(
                'Identity',
                metricsByKey.get('delegated_admin.grant_count').Section__c
            );
            System.assertEquals(
                'Identity',
                metricsByKey.get('delegated_admin.risk_count').Section__c
            );

            Map<String, Security_Finding__c> findingsByPrefix = new Map<String, Security_Finding__c>();

            for (Security_Finding__c finding : [
                SELECT
                    FindingKey__c,
                    Severity__c,
                    Evidence_Type__c,
                    Source_Org__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                findingsByPrefix.put(
                    finding.FindingKey__c.substringBefore(':'),
                    finding
                );
            }

            System.assertEquals(3, findingsByPrefix.size());
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                findingsByPrefix.get('delegated_admin.active_exposure')
                    .Evidence_Type__c
            );
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                findingsByPrefix.get('delegated_admin.broad_group_grant')
                    .Evidence_Type__c
            );
            System.assertEquals(
                SecurityEvidenceType.OBSERVED,
                findingsByPrefix.get('delegated_admin.inactive_member')
                    .Evidence_Type__c
            );

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    Evidence_Type__c,
                    SubjectName__c,
                    SubjectUsername__c,
                    Section__c,
                    RiskLevel__c,
                    Evidence__c,
                    Recommendation__c,
                    Source_Org__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(7, details.size());
            System.assertEquals(
                2,
                countDetailsForMetric(details, 'delegated_admin.group_count')
            );
            System.assertEquals(
                1,
                countDetailsForMetric(
                    details,
                    'delegated_admin.active_member_count'
                )
            );
            System.assertEquals(
                2,
                countDetailsForMetric(details, 'delegated_admin.grant_count')
            );
            System.assertEquals(
                2,
                countDetailsForMetric(details, 'delegated_admin.risk_count')
            );

            Security_Scan_Detail__c broadGrantRisk = findDetail(
                details,
                'delegated_admin.risk_count',
                'Support Delegated Admin'
            );
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                broadGrantRisk.Evidence_Type__c
            );
            System.assertEquals('High', broadGrantRisk.RiskLevel__c);

            Security_Scan_Detail__c inactiveMemberRisk = findDetail(
                details,
                'delegated_admin.risk_count',
                'Bob Frozen'
            );
            System.assertEquals(
                SecurityEvidenceType.OBSERVED,
                inactiveMemberRisk.Evidence_Type__c
            );
            System.assertEquals(
                false,
                inactiveMemberRisk.Recommendation__c.contains(
                    'remove it manually'
                )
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
    static void scanCreatesZeroMetricsWhenNoDelegatedAdminExposureExists() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            DelegatedAdminScanner.testGroupRecords = new List<DelegatedAdminScanner.DelegatedGroupRecord>();
            DelegatedAdminScanner.testMemberRecords = new List<DelegatedAdminScanner.DelegatedMemberRecord>();
            DelegatedAdminScanner.testGrantRecords = new List<DelegatedAdminScanner.DelegatedGrantRecord>();

            Test.startTest();
            DelegatedAdminScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'delegated_admin.%'
                WITH USER_MODE
            ];

            System.assertEquals(4, metrics.size());
            System.assertEquals(
                0,
                getMetricValue(metrics, 'delegated_admin.group_count')
            );
            System.assertEquals(
                0,
                getMetricValue(metrics, 'delegated_admin.active_member_count')
            );
            System.assertEquals(
                0,
                getMetricValue(metrics, 'delegated_admin.grant_count')
            );
            System.assertEquals(
                0,
                getMetricValue(metrics, 'delegated_admin.risk_count')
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
    static void scanHandlesUnsupportedSourcesSafely() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            DelegatedAdminScanner.testGroupRecords = new List<DelegatedAdminScanner.DelegatedGroupRecord>();
            DelegatedAdminScanner.testMemberRecords = new List<DelegatedAdminScanner.DelegatedMemberRecord>();
            DelegatedAdminScanner.testGrantRecords = new List<DelegatedAdminScanner.DelegatedGrantRecord>();
            DelegatedAdminScanner.forceUnsupportedSourcesForTest = new Set<String>{
                'DelegateGroup',
                'DelegateGroupMember',
                'DelegateGroupGrant'
            };

            Test.startTest();
            DelegatedAdminScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ],
                'Unsupported Delegated Admin sources must not create findings or warnings.'
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c LIKE 'delegated_admin.%'
                ],
                'Unsupported sources must not persist false zero metrics.'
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
            DelegatedAdminScanner.testGroupRecords = null;
            DelegatedAdminScanner.testMemberRecords = null;
            DelegatedAdminScanner.testGrantRecords = null;
            DelegatedAdminScanner.forceUnsupportedSourcesForTest = new Set<String>();
            Test.setMock(HttpCalloutMock.class, new DelegatedToolingMock(true, 200));

            Test.startTest();
            DelegatedAdminScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                    4,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c LIKE 'delegated_admin.%'
                    WITH USER_MODE
                ]
            );
        }
    }

    @IsTest
    static void toolingApiMapsPositiveDelegatedAdminRows() {
        User operatorUser = SecurityObservatoryTestAccess.createAdminUser('delapi');
        System.runAs(operatorUser) {
            Security_Scan__c scan = createScan();
            DelegatedAdminScanner.testGroupRecords = null;
            DelegatedAdminScanner.testMemberRecords = null;
            DelegatedAdminScanner.testGrantRecords = null;
            Test.setMock(HttpCalloutMock.class, new DelegatedToolingMock(false, 200));
            Test.startTest();
            DelegatedAdminScanner.scan(scan.Id);
            Test.stopTest();
            List<Security_Metric__c> metrics = [SELECT MetricKey__c, NumberValue__c FROM Security_Metric__c WHERE SecurityScan__c = :scan.Id AND MetricKey__c LIKE 'delegated_admin.%'];
            System.assertEquals(1, getMetricValue(metrics, 'delegated_admin.group_count'));
            System.assertEquals(1, getMetricValue(metrics, 'delegated_admin.grant_count'));
            System.assertEquals(null, DelegatedAdminScanner.getOutcomeStateForCurrentScan());
            List<Security_Scan_Detail__c> groupDetails = [
                SELECT SourceObjectApiName__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'delegated_admin.group_count'
                    AND SourceRecordName__c = 'Tooling Delegates'
                WITH USER_MODE
            ];
            System.assertEquals(1, groupDetails.size());
            System.assertEquals('DelegateGroup', groupDetails[0].SourceObjectApiName__c);
        }
    }

    @IsTest
    static void toolingApiSuccessfulEmptyResultsAreZeroObserved() {
        User operatorUser = SecurityObservatoryTestAccess.createAdminUser('delempty');
        System.runAs(operatorUser) {
            Security_Scan__c scan = createScan();
            DelegatedAdminScanner.testGroupRecords = null;
            DelegatedAdminScanner.testMemberRecords = null;
            DelegatedAdminScanner.testGrantRecords = null;
            DelegatedToolingMock toolingMock = new DelegatedToolingMock(true, 200);
            Test.setMock(HttpCalloutMock.class, toolingMock);
            Test.startTest();
            DelegatedAdminScanner.scan(scan.Id);
            Test.stopTest();
            List<Security_Metric__c> metrics = [SELECT MetricKey__c, NumberValue__c FROM Security_Metric__c WHERE SecurityScan__c = :scan.Id AND MetricKey__c LIKE 'delegated_admin.%'];
            System.assertEquals(4, metrics.size());
            for (Security_Metric__c metric : metrics) System.assertEquals(0, metric.NumberValue__c);
            System.assertEquals(0, [SELECT COUNT() FROM Security_Finding__c WHERE SecurityScan__c = :scan.Id]);
            SecurityFamilyStatusPersistService.persistForScan(scan.Id, new List<String>{'delegated_admin'}, new List<String>());
            System.assertEquals('zero_observed', [SELECT Status__c FROM Security_Scan_Detail__c WHERE SecurityScan__c = :scan.Id AND MetricKey__c = 'scanner_family.delegated_admin.status' LIMIT 1].Status__c);
            System.assertEquals(
                new Set<String>{
                    'DelegateGroup',
                    'DelegateGroupMember',
                    'DelegateGroupGrant'
                },
                toolingMock.fromTargets,
                'The scanner must use the exact three supported Tooling API objects.'
            );
        }
    }

    @IsTest
    static void toolingPartialRowsFailClosed() {
        assertIncompleteToolingResponseFailsClosed(false, 'partial');
    }

    @IsTest
    static void toolingPartialEmptyPageFailsClosed() {
        assertIncompleteToolingResponseFailsClosed(true, 'partial');
    }

    @IsTest
    static void toolingMissingDoneFailsClosed() {
        assertIncompleteToolingResponseFailsClosed(false, 'missing');
    }

    @IsTest
    static void toolingNullDoneFailsClosed() {
        assertIncompleteToolingResponseFailsClosed(false, 'null');
    }

    @IsTest
    static void toolingNonBooleanDoneFailsClosed() {
        assertIncompleteToolingResponseFailsClosed(false, 'malformed');
    }

    private static void assertIncompleteToolingResponseFailsClosed(Boolean emptyResults, String doneMode) {
        User operatorUser = SecurityObservatoryTestAccess.createAdminUser('delpartial');
        System.runAs(operatorUser) {
            Security_Scan__c scan = createScan();
            DelegatedAdminScanner.testGroupRecords = null;
            DelegatedAdminScanner.testMemberRecords = null;
            DelegatedAdminScanner.testGrantRecords = null;
            DelegatedToolingMock toolingMock = new DelegatedToolingMock(emptyResults, 200, doneMode);
            Test.setMock(HttpCalloutMock.class, toolingMock);
            String errorMessage;
            Test.startTest();
            try {
                DelegatedAdminScanner.scan(scan.Id);
            } catch (DelegatedAdminScanner.DelegatedAdminScannerException ex) {
                errorMessage = ex.getMessage();
            }
            Test.stopTest();
            System.assertEquals(
                'Delegated Admin Tooling API returned an invalid query result.',
                errorMessage,
                'The failure must expose only fixed text, never response data or the query.'
            );
            System.assertEquals(
                new Set<String>{'DelegateGroup', 'DelegateGroupMember', 'DelegateGroupGrant'},
                toolingMock.fromTargets,
                'Incomplete grant evidence must invalidate earlier complete group/member pages.'
            );
            System.assertEquals(null, DelegatedAdminScanner.getOutcomeStateForCurrentScan());
            System.assertEquals(0, [SELECT COUNT() FROM Security_Metric__c WHERE SecurityScan__c = :scan.Id AND MetricKey__c LIKE 'delegated_admin.%']);
            System.assertEquals(0, [SELECT COUNT() FROM Security_Scan_Detail__c WHERE SecurityScan__c = :scan.Id]);
            System.assertEquals(0, [SELECT COUNT() FROM Security_Finding__c WHERE SecurityScan__c = :scan.Id]);
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{'delegated_admin'},
                new List<String>{'delegated_admin'},
                new Map<String, String>{'delegated_admin' => 'family_execution_failed'}
            );
            Security_Scan_Detail__c familyStatus = [
                SELECT Status__c, ApiType__c, Evidence__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id AND MetricKey__c = 'scanner_family.delegated_admin.status'
                LIMIT 1
            ];
            System.assertEquals('scanner_error', familyStatus.Status__c);
            System.assertEquals('family_execution_failed', familyStatus.ApiType__c);
            System.assertEquals(
                'Family delegated_admin recorded state scanner_error with reason family_execution_failed.',
                familyStatus.Evidence__c
            );
        }
    }

    @IsTest
    static void unauthorisedToolingSourceIsUnavailableWithoutZero() {
        User operatorUser = SecurityObservatoryTestAccess.createAdminUser('del401');
        System.runAs(operatorUser) {
            Security_Scan__c scan = createScan();
            DelegatedAdminScanner.testGroupRecords = null;
            DelegatedAdminScanner.testMemberRecords = null;
            DelegatedAdminScanner.testGrantRecords = null;
            Test.setMock(HttpCalloutMock.class, new DelegatedToolingMock(true, 401));
            Test.startTest();
            DelegatedAdminScanner.scan(scan.Id);
            Test.stopTest();
            System.assertEquals('unavailable', DelegatedAdminScanner.getOutcomeStateForCurrentScan());
            System.assertEquals('source_unavailable', DelegatedAdminScanner.getOutcomeReasonForCurrentScan());
            System.assertEquals(0, [SELECT COUNT() FROM Security_Metric__c WHERE SecurityScan__c = :scan.Id AND MetricKey__c LIKE 'delegated_admin.%']);
        }
    }

    @IsTest
    static void inaccessibleToolingSourceIsUnavailableWithoutZero() {
        User operatorUser = SecurityObservatoryTestAccess.createAdminUser('delinacc');
        System.runAs(operatorUser) {
            Security_Scan__c scan = createScan();
            DelegatedAdminScanner.testGroupRecords = null;
            DelegatedAdminScanner.testMemberRecords = null;
            DelegatedAdminScanner.testGrantRecords = null;
            Test.setMock(HttpCalloutMock.class, new DelegatedToolingMock(true, 403));
            Test.startTest();
            DelegatedAdminScanner.scan(scan.Id);
            Test.stopTest();
            System.assertEquals('unavailable', DelegatedAdminScanner.getOutcomeStateForCurrentScan());
            System.assertEquals(0, [SELECT COUNT() FROM Security_Metric__c WHERE SecurityScan__c = :scan.Id AND MetricKey__c LIKE 'delegated_admin.%']);
            SecurityFamilyStatusPersistService.persistForScan(scan.Id, new List<String>{'delegated_admin'}, new List<String>(), null,
                new Map<String, String>{'delegated_admin' => 'unavailable'},
                new Map<String, String>{'delegated_admin' => 'source_unavailable'});
            List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> families = SecurityScannerFamilyEvidenceService.getFamilyStatuses(scan.Id);
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus delegatedFamily;
            for (SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family : families) if (family.familyKey == 'delegated_admin') delegatedFamily = family;
            System.assertEquals('unavailable', delegatedFamily.evidenceState);
            SecurityScannerFamilyEvidenceService.FamilyEvidenceSummary summary = SecurityScannerFamilyEvidenceService.summariseFamilyStatuses(new List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus>{delegatedFamily}, 'Completed');
            System.assertEquals(0, summary.attentionFamilyCount);
            System.assertEquals('Evidence returned', summary.evidenceHealthLabel);
            System.assertEquals(20, SecurityScannerFamilyEvidenceService.getFamilyCatalogue().size());
        }
    }

    @IsTest
    static void unsupportedToolingObjectIsNotNumericZero() {
        User operatorUser = SecurityObservatoryTestAccess.createAdminUser('delunsup');
        System.runAs(operatorUser) {
            Security_Scan__c scan = createScan();
            DelegatedAdminScanner.testGroupRecords = null;
            DelegatedAdminScanner.testMemberRecords = null;
            DelegatedAdminScanner.testGrantRecords = null;
            Test.setMock(HttpCalloutMock.class, new DelegatedToolingMock(true, 400));
            Test.startTest();
            DelegatedAdminScanner.scan(scan.Id);
            Test.stopTest();
            System.assertEquals('unsupported', DelegatedAdminScanner.getOutcomeStateForCurrentScan());
            System.assertEquals(0, [SELECT COUNT() FROM Security_Metric__c WHERE SecurityScan__c = :scan.Id AND MetricKey__c LIKE 'delegated_admin.%']);
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'delegated_admin' },
                new List<String>(),
                null,
                new Map<String, String>{
                    'delegated_admin' => SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED
                },
                new Map<String, String>{ 'delegated_admin' => 'source_not_exposed' }
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED,
                [
                    SELECT Status__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'scanner_family.delegated_admin.status'
                    WITH USER_MODE
                    LIMIT 1
                ].Status__c
            );
        }
    }

    @IsTest
    static void genuineToolingRequestFailureIsNotUnsupported() {
        User operatorUser = SecurityObservatoryTestAccess.createAdminUser('delfail');
        System.runAs(operatorUser) {
            Security_Scan__c scan = createScan();
            DelegatedAdminScanner.testGroupRecords = null;
            DelegatedAdminScanner.testMemberRecords = null;
            DelegatedAdminScanner.testGrantRecords = null;
            Test.setMock(HttpCalloutMock.class, new DelegatedToolingMock(true, 500));
            Boolean threw = false;
            Test.startTest();
            try { DelegatedAdminScanner.scan(scan.Id); } catch (DelegatedAdminScanner.DelegatedAdminScannerException ex) { threw = true; }
            Test.stopTest();
            System.assertEquals(true, threw, 'A real Tooling API request failure must propagate for normal scanner_error handling.');
            SecurityFamilyStatusPersistService.persistForScan(scan.Id, new List<String>{'delegated_admin'}, new List<String>{'delegated_admin'}, new Map<String, String>{'delegated_admin' => 'source_query_failed'});
            List<Security_Scan_Detail__c> statusRows = [SELECT Status__c FROM Security_Scan_Detail__c WHERE SecurityScan__c = :scan.Id AND DetailType__c = 'Scanner Family Evidence Status' AND MetricKey__c = 'scanner_family.delegated_admin.status'];
            System.assertEquals('scanner_error', statusRows[0].Status__c);
            List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> families = SecurityScannerFamilyEvidenceService.getFamilyStatuses(scan.Id);
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus delegatedFamily;
            for (SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family : families) if (family.familyKey == 'delegated_admin') delegatedFamily = family;
            SecurityScannerFamilyEvidenceService.FamilyEvidenceSummary summary = SecurityScannerFamilyEvidenceService.summariseFamilyStatuses(new List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus>{delegatedFamily}, 'Completed');
            System.assertEquals('Limited evidence', summary.evidenceHealthLabel);
            System.assertEquals(1, summary.attentionFamilyCount);
        }
    }

    private class DelegatedToolingMock implements HttpCalloutMock {
        private Boolean emptyResults;
        private Integer statusCode;
        private String doneMode = 'complete';
        private Set<String> fromTargets = new Set<String>();
        DelegatedToolingMock(Boolean emptyResults, Integer statusCode) { this.emptyResults = emptyResults; this.statusCode = statusCode; }
        DelegatedToolingMock(Boolean emptyResults, Integer statusCode, String doneMode) { this.emptyResults = emptyResults; this.statusCode = statusCode; this.doneMode = doneMode; }
        public HttpResponse respond(HttpRequest request) {
            System.assert(request.getEndpoint().contains('/services/data/v67.0/tooling/query/?q='), request.getEndpoint());
            String decodedEndpoint = EncodingUtil.urlDecode(request.getEndpoint(), 'UTF-8');
            System.assert(decodedEndpoint.contains('q=SELECT'));
            System.assert(decodedEndpoint.contains('DelegateGroup') || decodedEndpoint.contains('DelegateGroupMember') || decodedEndpoint.contains('DelegateGroupGrant'));
            Integer fromIndex = decodedEndpoint.indexOf('FROM ');
            System.assert(fromIndex >= 0, decodedEndpoint);
            Integer targetStart = fromIndex + 5;
            Integer targetEnd = decodedEndpoint.indexOf(' ', targetStart);
            System.assert(targetEnd > targetStart, decodedEndpoint);
            String sourceName = decodedEndpoint.substring(targetStart, targetEnd);
            fromTargets.add(sourceName);
            HttpResponse response = new HttpResponse();
            response.setStatusCode(statusCode);
            if (statusCode == 401 || statusCode == 403) { response.setBody('[{"message":"inaccessible","errorCode":"INSUFFICIENT_ACCESS"}]'); return response; }
            if (statusCode == 400) { response.setBody('[{"message":"unknown object","errorCode":"INVALID_TYPE"}]'); return response; }
            if (statusCode == 500) { response.setBody('{"message":"temporary failure"}'); return response; }
            if (decodedEndpoint.contains('FROM DelegateGroup ')) {
                System.assert(decodedEndpoint.contains('SELECT Id, Name, DeveloperName, IsLoginAccessEnabled'));
            } else if (decodedEndpoint.contains('FROM DelegateGroupMember ')) {
                System.assert(decodedEndpoint.contains('SELECT Id, DelegateGroupId, UserOrGroupId'));
            } else {
                System.assert(decodedEndpoint.contains('SELECT Id, DelegateGroupId, GrantedId, KeyPrefix'));
            }
            List<Object> records = new List<Object>();
            if (!emptyResults && decodedEndpoint.contains('FROM DelegateGroup ')) records.add(new Map<String,Object>{'Id'=>'0DG000000000001AAA','Name'=>'Tooling Delegates','DeveloperName'=>'Tooling_Delegates','IsLoginAccessEnabled'=>true});
            if (!emptyResults && decodedEndpoint.contains('FROM DelegateGroupMember ')) records.add(new Map<String,Object>{'Id'=>'0GM000000000001AAA','DelegateGroupId'=>'0DG000000000001AAA','UserOrGroupId'=>'00G000000000001AAA'});
            if (!emptyResults && decodedEndpoint.contains('FROM DelegateGroupGrant ')) records.add(new Map<String,Object>{'Id'=>'0GG000000000001AAA','DelegateGroupId'=>'0DG000000000001AAA','GrantedId'=>'0PS000000000001AAA','KeyPrefix'=>'0PS'});
            Map<String, Object> payload = new Map<String, Object>{'totalSize'=>records.size(),'done'=>true,'records'=>records};
            if (sourceName == 'DelegateGroupGrant') {
                if (doneMode == 'partial') {
                    payload.put('done', false);
                    payload.put('nextRecordsUrl', '/services/data/v67.0/tooling/query/locator-not-for-exposure');
                } else if (doneMode == 'missing') {
                    payload.remove('done');
                } else if (doneMode == 'null') {
                    payload.put('done', null);
                } else if (doneMode == 'malformed') {
                    payload.put('done', 'true');
                }
            }
            response.setBody(JSON.serialize(payload));
            return response;
        }
    }

    @IsTest
    static void grantHelpersClassifyBroadAccessLabels() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            String description = DelegatedAdminScanner.describeGrantHelpersForTest();
            System.assert(description.contains('User Admin Grant'));
            System.assert(description.contains('User Access'));
            System.assert(description.endsWith('|true'));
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
                DelegatedAdminScanner.scan(null);
            } catch (DelegatedAdminScanner.DelegatedAdminScannerException expectedException) {
                exceptionThrown = true;
            }
            Test.stopTest();

            System.assertEquals(true, exceptionThrown);
        }
    }

    private class StubDiscoveryGateway extends DelegatedAdminScanner.DiscoveryGateway {
        Map<String, Set<String>> fieldNamesByObject = new Map<String, Set<String>>();
        Map<String, List<DelegatedAdminScanner.DiscoveryRow>> rowsByObject = new Map<String, List<DelegatedAdminScanner.DiscoveryRow>>();
        Set<String> failingObjects = new Set<String>();
        Map<Id, User> usersById = new Map<Id, User>();
        Map<Id, Boolean> frozenByUserId = new Map<Id, Boolean>();
        Integer userQueryCount = 0;
        Integer frozenQueryCount = 0;

        protected override Set<String> getFieldNames(String objectApiName) {
            return fieldNamesByObject.containsKey(objectApiName)
                ? new Set<String>(fieldNamesByObject.get(objectApiName))
                : new Set<String>();
        }

        protected override List<DelegatedAdminScanner.DiscoveryRow> queryRows(
            String queryText,
            List<String> selectedFields
        ) {
            String objectApiName;

            for (String candidate : fieldNamesByObject.keySet()) {
                if (queryText.contains(' FROM ' + candidate + ' ')) {
                    objectApiName = candidate;
                    break;
                }
            }

            if (failingObjects.contains(objectApiName)) {
                throw new DelegatedAdminScanner.DelegatedAdminScannerException(
                    ('raw-access-token ' + SecurityIpTestInputs.IPV4)
                );
            }

            System.assertNotEquals(null, objectApiName, queryText);
            System.assert(selectedFields.contains('Id'));
            return rowsByObject.containsKey(objectApiName)
                ? new List<DelegatedAdminScanner.DiscoveryRow>(
                      rowsByObject.get(objectApiName)
                  )
                : new List<DelegatedAdminScanner.DiscoveryRow>();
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

        protected override Map<Id, Boolean> queryFrozenStatuses(
            Set<Id> userIds
        ) {
            frozenQueryCount++;
            Map<Id, Boolean> result = new Map<Id, Boolean>();

            for (Id userId : userIds) {
                if (frozenByUserId.containsKey(userId)) {
                    result.put(userId, frozenByUserId.get(userId));
                }
            }

            return result;
        }
    }

    private static DelegatedAdminScanner.DiscoveryRow buildDiscoveryRow(
        Map<String, Object> values
    ) {
        DelegatedAdminScanner.DiscoveryRow row = new DelegatedAdminScanner.DiscoveryRow();
        row.values.putAll(values);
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
        scan.CorrelationId__c = 'DELEGATED-ADMIN-TEST';
        scan.Summary__c = 'Delegated admin scan test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static DelegatedAdminScanner.DelegatedGroupRecord buildGroup(
        String groupId,
        String groupName
    ) {
        DelegatedAdminScanner.DelegatedGroupRecord record = new DelegatedAdminScanner.DelegatedGroupRecord();
        record.groupId = groupId;
        record.groupName = groupName;
        return record;
    }

    private static DelegatedAdminScanner.DelegatedMemberRecord buildMember(
        String groupId,
        String groupName,
        String name,
        String username,
        Boolean isActive,
        Boolean isFrozen
    ) {
        DelegatedAdminScanner.DelegatedMemberRecord record = new DelegatedAdminScanner.DelegatedMemberRecord();
        record.groupId = groupId;
        record.groupName = groupName;
        record.name = name;
        record.username = username;
        record.isActive = isActive;
        record.isFrozen = isFrozen;
        return record;
    }

    private static DelegatedAdminScanner.DelegatedGrantRecord buildGrant(
        String groupId,
        String groupName,
        String grantLabel,
        String grantObjectApiName,
        String grantScope,
        Boolean broadRisk
    ) {
        DelegatedAdminScanner.DelegatedGrantRecord record = new DelegatedAdminScanner.DelegatedGrantRecord();
        record.groupId = groupId;
        record.groupName = groupName;
        record.grantLabel = grantLabel;
        record.grantObjectApiName = grantObjectApiName;
        record.grantScope = grantScope;
        record.broadRisk = broadRisk;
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
    @IsTest
    static void aggregateFindingKeyIsStableAcrossScanDates() {
        System.assertEquals(
            DelegatedAdminScanner.buildAggregateFindingKey('delegated_admin.active_exposure', Date.newInstance(2026, 9, 28)),
            DelegatedAdminScanner.buildAggregateFindingKey('delegated_admin.active_exposure', Date.newInstance(2026, 9, 29))
        );
    }

}
