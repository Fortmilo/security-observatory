@IsTest
private class SecuritySbsControlEvidenceServiceTest {
    private static final Datetime LOADED_AT = Datetime.newInstanceGmt(
        2026,
        7,
        28,
        15,
        0,
        0
    );

    @IsTest
    static void returnsAcs004LinkedUnlinkedAndActualUserEvidence() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsev04'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'EVIDENCE_ACS004',
                1,
                true
            );
            Security_SBS_Control__c control = createControl(
                registry,
                'SBS-ACS-004',
                new List<String>{ 'permission_risk', 'data_exfiltration' },
                1
            );
            Security_Scan__c scan = createScan('EVIDENCE-ACS004', registry, 2);

            Security_Finding__c permissionFinding = buildFinding(
                scan,
                'permission_risk',
                'permissionrisk.high:permission-rule',
                'Permission risk retained rule'
            );
            String tokenKey = 'access' + '_token';
            String rawTokenValue = 'raw-' + 'value';
            String rawIpValue = '192.0.' + '2.10';
            String rawRecordId = '005' + '000000000001AAA';
            permissionFinding.Evidence__c =
                'Sanitised evidence. ' +
                tokenKey +
                '=' +
                rawTokenValue +
                '; IP=' +
                rawIpValue +
                '; Record=' +
                rawRecordId +
                '.';
            Security_Finding__c dataFinding = buildFinding(
                scan,
                'data_exfiltration',
                'dataexfiltration.view_all_data:data-rule',
                'Data exposure retained rule'
            );
            SecurityObservatoryTestAccess.insertFindings(
                new List<Security_Finding__c>{ permissionFinding, dataFinding }
            );

            Security_Scan_Detail__c linkedPermission = buildDetail(
                scan,
                'permission_risk',
                'acs004-detail-permission',
                permissionFinding.FindingKey__c,
                'Actual User',
                'actual.user@example.test'
            );
            Security_Scan_Detail__c linkedData = buildDetail(
                scan,
                'data_exfiltration',
                'acs004-detail-data',
                dataFinding.FindingKey__c,
                'Actual User',
                'actual.user@example.test'
            );
            Security_Scan_Detail__c unlinkedData = buildDetail(
                scan,
                'data_exfiltration',
                'acs004-detail-unlinked',
                null,
                'Second User',
                'second.user@example.test'
            );
            String callbackKey = 'call' + 'back';
            String rawCallback = 'https://' + 'unsafe.example.test/path';
            String sessionKey = 'session' + '_id';
            String rawSessionValue = 'raw-' + 'session';
            unlinkedData.Evidence__c =
                callbackKey +
                '=' +
                rawCallback +
                '; ' +
                sessionKey +
                '=' +
                rawSessionValue;
            SecurityObservatoryTestAccess.insertDetails(
                new List<Security_Scan_Detail__c>{
                    linkedPermission,
                    linkedData,
                    unlinkedData
                }
            );
            insertOutcome(scan, control, 2);

            Test.startTest();
            SecurityObservatoryController.SbsControlEvidenceContext result = SecurityObservatoryController.getSbsControlEvidence(
                scan.Id,
                control.Control_Key__c
            );
            Test.stopTest();

            System.assertEquals('SBS-ACS-004', result.controlKey);
            System.assertEquals(
                new List<String>{ 'permission_risk', 'data_exfiltration' },
                result.retainedFamilyKeys
            );
            System.assertEquals(2, result.retainedFindingCount);
            System.assertEquals(2, result.findingRows.size());
            System.assertEquals(2, result.detailRows.size());
            System.assertEquals(1, result.unlinkedDetailRows.size());
            System.assertEquals(
                2,
                result.affectedItemCount,
                'The same actual user remains in both rule rows but is one distinct affected item.'
            );
            System.assertEquals('Available', result.evidenceState);
            System.assertEquals(
                'actual.user@example.test',
                result.detailRows[0].username
            );
            System.assertEquals(
                'second.user@example.test',
                result.unlinkedDetailRows[0].username
            );
            System.assert(
                result.unlinkedDetailRows[0]
                    .limitation.contains('not to a specific rule')
            );
            System.assertEquals(1000, result.sourceDetailLimit);

            String serialised = JSON.serialize(result);
            System.assert(!serialised.contains(rawTokenValue));
            System.assert(!serialised.contains(rawIpValue));
            System.assert(!serialised.contains(rawRecordId));
            System.assert(!serialised.contains(rawSessionValue));
            System.assert(!serialised.contains(rawCallback));
            System.assert(!serialised.contains('SubjectUser__c'));
            System.assert(!serialised.contains('SourceRecordId__c'));
            System.assert(!serialised.contains(scan.Id));
        }
    }

    @IsTest
    static void requiredControlsReturnBoundedPartialLimitations() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsevpt'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'EVIDENCE_PARTIAL',
                3,
                true
            );
            List<Security_SBS_Control__c> controls = new List<Security_SBS_Control__c>{
                createControl(
                    registry,
                    'SBS-ACS-007',
                    new List<String>{ 'api_access' },
                    1
                ),
                createControl(
                    registry,
                    'SBS-ACS-008',
                    new List<String>{ 'api_access', 'permission_risk' },
                    2
                ),
                createControl(
                    registry,
                    'SBS-OAUTH-001',
                    new List<String>{ 'oauth_tokens' },
                    3
                )
            };
            Security_Scan__c scan = createScan('EVIDENCE-PARTIAL', registry, 3);

            Security_Finding__c apiFinding = buildFinding(
                scan,
                'api_access',
                'apiaccess.non_integration_user_access:api-rule',
                'API access retained rule'
            );
            Security_Finding__c permissionFinding = buildFinding(
                scan,
                'permission_risk',
                'permissionrisk.high:permission-rule',
                'Permission risk retained rule'
            );
            Security_Finding__c oauthFinding = buildFinding(
                scan,
                'oauth_tokens',
                'oauth.inactive_user_authorized_user:oauth-rule',
                'Inactive user OAuth authorisation'
            );
            SecurityObservatoryTestAccess.insertFindings(
                new List<Security_Finding__c>{
                    apiFinding,
                    permissionFinding,
                    oauthFinding
                }
            );
            Security_Scan_Detail__c oauthCoverage = buildDetail(
                scan,
                'oauth_tokens',
                'oauth_authorisation_source_coverage_gap:' + scan.Id,
                oauthFinding.FindingKey__c,
                'OAuth authorisations',
                'inactive.user@example.test'
            );
            oauthCoverage.DetailType__c = 'Source Coverage Check';
            oauthCoverage.MetricKey__c = 'oauth.source_coverage_gap';
            oauthCoverage.Status__c = 'incomplete';
            oauthCoverage.ApiType__c = 'capacity_truncated';
            oauthCoverage.Count__c = 0;
            SecurityObservatoryTestAccess.insertDetails(
                new List<Security_Scan_Detail__c>{
                    buildDetail(
                        scan,
                        'api_access',
                        'partial-api-detail',
                        apiFinding.FindingKey__c,
                        'API User',
                        'api.user@example.test'
                    ),
                    buildDetail(
                        scan,
                        'permission_risk',
                        'partial-permission-detail',
                        permissionFinding.FindingKey__c,
                        'Privileged User',
                        'privileged.user@example.test'
                    ),
                    buildDetail(
                        scan,
                        'oauth_tokens',
                        'partial-oauth-detail',
                        oauthFinding.FindingKey__c,
                        'Inactive OAuth User',
                        'inactive.user@example.test'
                    ),
                    oauthCoverage
                }
            );
            insertOutcome(scan, controls[0], 1);
            insertOutcome(scan, controls[1], 2);
            insertOutcome(scan, controls[2], 1);

            SecurityObservatoryController.SbsControlEvidenceContext acs007 = SecurityObservatoryController.getSbsControlEvidence(
                scan.Id,
                'SBS-ACS-007'
            );
            SecurityObservatoryController.SbsControlEvidenceContext acs008 = SecurityObservatoryController.getSbsControlEvidence(
                scan.Id,
                'SBS-ACS-008'
            );
            SecurityObservatoryController.SbsControlEvidenceContext oauth = SecurityObservatoryController.getSbsControlEvidence(
                scan.Id,
                'SBS-OAUTH-001'
            );

            System.assertEquals('PartiallyAvailable', acs007.evidenceState);
            System.assert(acs007.limitation.contains('non-human identity'));
            System.assertEquals(
                'api.user@example.test',
                acs007.detailRows[0].username
            );
            System.assertEquals('PartiallyAvailable', acs008.evidenceState);
            System.assert(acs008.limitation.contains('not joined to prove'));
            System.assertEquals(
                new List<String>{ 'api_access', 'permission_risk' },
                acs008.retainedFamilyKeys
            );
            System.assertEquals(2, acs008.retainedFindingCount);
            System.assertEquals('PartiallyAvailable', oauth.evidenceState);
            System.assert(
                oauth.limitation.contains('inactive-user OAuth authorisations')
            );
            System.assertEquals(
                'inactive.user@example.test',
                oauth.detailRows[0].username
            );
            System.assertEquals(1, oauth.detailRows.size());
            System.assertEquals(0, oauth.unlinkedDetailRows.size());
            System.assertEquals(1, oauth.affectedItemCount);
        }
    }

    @IsTest
    static void aggregateHistoricalInvalidAndRetainedMappingStaySafe() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsevhs'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c stampedRegistry = createRegistry(
                'EVIDENCE_STAMPED',
                1,
                false
            );
            Security_SBS_Control__c stampedControl = createControl(
                stampedRegistry,
                'SBS-ACS-004',
                new List<String>{ 'permission_risk' },
                1
            );
            Security_Scan__c aggregateScan = createScan(
                'EVIDENCE-AGGREGATE',
                stampedRegistry,
                1
            );
            Security_Finding__c aggregateFinding = buildFinding(
                aggregateScan,
                'permission_risk',
                'permissionrisk.high:aggregate',
                'Aggregate retained finding'
            );
            SecurityObservatoryTestAccess.insertFindings(
                new List<Security_Finding__c>{ aggregateFinding }
            );
            insertOutcome(aggregateScan, stampedControl, 1);

            Security_SBS_Registry__c currentRegistry = createRegistry(
                'EVIDENCE_CURRENT_OTHER',
                1,
                true
            );
            createControl(
                currentRegistry,
                'SBS-ACS-004',
                new List<String>{ 'api_access' },
                1
            );

            SecurityObservatoryController.SbsControlEvidenceContext aggregate = SecurityObservatoryController.getSbsControlEvidence(
                aggregateScan.Id,
                'SBS-ACS-004'
            );
            System.assertEquals('AggregateOnly', aggregate.evidenceState);
            System.assertEquals(1, aggregate.retainedFindingCount);
            System.assertEquals(1, aggregate.findingRows.size());
            System.assertEquals(0, aggregate.detailRows.size());
            System.assert(
                aggregate.limitation.contains(
                    'retained no safe item-level details'
                ),
                'A complete zero-detail population must retain the honest no-details meaning.'
            );
            System.assert(
                !aggregate.limitation.contains(
                    'Retained detail evidence exists'
                )
            );
            System.assertEquals(
                new List<String>{ 'permission_risk' },
                aggregate.retainedFamilyKeys,
                'The current registry must not reinterpret the stamped scan mapping.'
            );

            Security_SBS_Registry__c historicalRegistry = createRegistry(
                'EVIDENCE_HISTORICAL',
                1,
                false
            );
            Security_SBS_Control__c historicalControl = createControl(
                historicalRegistry,
                'SBS-ACS-007',
                new List<String>{ 'api_access' },
                1
            );
            Security_Scan__c historicalScan = createScan(
                'EVIDENCE-HISTORICAL',
                historicalRegistry,
                1
            );
            Security_Finding__c historicalFinding = buildFinding(
                historicalScan,
                'api_access',
                'apiaccess.non_integration_user_access:historical',
                'Historical attributed finding'
            );
            SecurityObservatoryTestAccess.insertFindings(
                new List<Security_Finding__c>{ historicalFinding }
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Finding__c(
                    Id = historicalFinding.Id,
                    ScannerFamilyKey__c = null
                )
            );
            insertOutcome(historicalScan, historicalControl, 1);

            SecurityObservatoryController.SbsControlEvidenceContext historical = SecurityObservatoryController.getSbsControlEvidence(
                historicalScan.Id,
                'SBS-ACS-007'
            );
            System.assertEquals(
                'HistoricalUnavailable',
                historical.evidenceState
            );
            System.assertEquals(1, historical.retainedFindingCount);
            System.assertEquals(0, historical.findingRows.size());
            System.assertEquals(0, historical.detailRows.size());
            System.assertEquals(0, historical.unlinkedDetailRows.size());
            System.assertEquals(
                'Supporting evidence is not available for this scan. This scan was taken before per-row scanner attribution was retained. The count is authoritative and has not been reinterpreted.',
                historical.limitation
            );

            SecurityObservatoryController.SbsControlEvidenceContext invalidScan = SecurityObservatoryController.getSbsControlEvidence(
                null,
                'SBS-ACS-004'
            );
            SecurityObservatoryController.SbsControlEvidenceContext invalidControl = SecurityObservatoryController.getSbsControlEvidence(
                aggregateScan.Id,
                'SBS-NOT-RETAINED'
            );
            SecurityObservatoryController.SbsControlEvidenceContext blankControl = SecurityObservatoryController.getSbsControlEvidence(
                aggregateScan.Id,
                '   '
            );
            SecurityObservatoryController.SbsControlEvidenceContext wrongTypeScan = SecurityObservatoryController.getSbsControlEvidence(
                stampedRegistry.Id,
                'SBS-ACS-004'
            );
            SecurityObservatoryController.SbsControlEvidenceContext hostileControl = SecurityObservatoryController.getSbsControlEvidence(
                aggregateScan.Id,
                '<script>005000000000001AAA</script>'
            );
            Security_Scan__c deletedScan = createScan(
                'EVIDENCE-DELETED',
                stampedRegistry,
                0
            );
            SecurityObservatoryTestAccess.deleteRecord(deletedScan);
            SecurityObservatoryController.SbsControlEvidenceContext missingScan = SecurityObservatoryController.getSbsControlEvidence(
                deletedScan.Id,
                'SBS-ACS-004'
            );
            System.assertEquals('Unavailable', invalidScan.evidenceState);
            System.assertEquals('Unavailable', invalidControl.evidenceState);
            System.assertEquals('Unavailable', blankControl.evidenceState);
            System.assertEquals('Unavailable', wrongTypeScan.evidenceState);
            System.assertEquals('Unavailable', hostileControl.evidenceState);
            System.assertEquals('Unavailable', missingScan.evidenceState);
            System.assertEquals(null, invalidControl.controlKey);
            System.assertEquals(null, blankControl.controlKey);
            System.assertEquals(null, wrongTypeScan.controlKey);
            System.assertEquals(null, hostileControl.controlKey);
            System.assertEquals(null, missingScan.controlKey);
            System.assertNotEquals(
                invalidScan.limitation,
                invalidControl.limitation
            );
            System.assertNotEquals(
                blankControl.limitation,
                invalidControl.limitation
            );
            System.assert(
                missingScan.limitation.contains('missing or inaccessible')
            );
            System.assert(!invalidControl.limitation.contains('Exception'));
        }
    }

    @IsTest
    static void siteZeroRemainsAggregateOnlyAndSelectedFailureCoverageIsIsolated() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsevsi'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'EVIDENCE_SITE_ISOLATION',
                1,
                true
            );
            Security_SBS_Control__c control = createControl(
                registry,
                'SBS-SITE-ISOLATION',
                new List<String>{ 'site_exposure' },
                1
            );

            Security_Scan__c zeroScan = createScan(
                'EVIDENCE-SITE-ZERO',
                registry,
                0
            );
            SiteExposureScanner.testExposureData = new SiteExposureScanner.ExposureData();

            try {
                SiteExposureScanner.scan(zeroScan.Id);
                SecurityFamilyStatusPersistService.persistForScan(
                    zeroScan.Id,
                    new List<String>{ 'site_exposure' },
                    new List<String>()
                );
                SecuritySbsControlOutcomeWriterService.persistForScan(
                    zeroScan.Id
                );

                Security_Scan__c failureScan = createScan(
                    'EVIDENCE-SITE-FAILURE',
                    registry,
                    0
                );
                SiteExposureScanner.ExposureData failureData = new SiteExposureScanner.ExposureData();
                failureData.siteAcquisitionSucceeded = false;
                failureData.siteCoverageReasonCode = 'source_query_unavailable';
                SiteExposureScanner.testExposureData = failureData;
                SiteExposureScanner.scan(failureScan.Id);
                SecurityFamilyStatusPersistService.persistForScan(
                    failureScan.Id,
                    new List<String>{ 'site_exposure' },
                    new List<String>()
                );
                SecuritySbsControlOutcomeWriterService.persistForScan(
                    failureScan.Id
                );

                SecurityObservatoryController.SbsControlEvidenceContext zero = SecurityObservatoryController.getSbsControlEvidence(
                    zeroScan.Id,
                    control.Control_Key__c
                );
                System.assertEquals('AggregateOnly', zero.evidenceState);
                System.assertEquals(0, zero.retainedFindingCount);
                System.assertEquals(0, zero.affectedItemCount);
                System.assertEquals(0, zero.detailRows.size());
                System.assertEquals(0, zero.unlinkedDetailRows.size());
                System.assert(
                    zero.limitation.contains(
                        'Zero returned detail rows must not be interpreted as no risk.'
                    )
                );

                SecurityObservatoryController.SbsControlEvidenceContext failure = SecurityObservatoryController.getSbsControlEvidence(
                    failureScan.Id,
                    control.Control_Key__c
                );
                System.assertNotEquals('Available', failure.evidenceState);
                System.assertEquals(0, failure.affectedItemCount);
                System.assertEquals(0, failure.detailRows.size());
                System.assertEquals(0, failure.unlinkedDetailRows.size());
                System.assert(
                    failure.limitation.contains(
                        'No safe item-level details were retained'
                    )
                );

                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :zeroScan.Id
                            AND MetricKey__c = 'site.source_coverage_gap'
                        WITH USER_MODE
                    ],
                    'The selected genuine-zero scan must not fall back to later live coverage rows.'
                );
                Security_Scan_Detail__c retainedCoverage = [
                    SELECT DetailType__c, ScannerFamilyKey__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :failureScan.Id
                        AND MetricKey__c = 'site.source_coverage_gap'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    'Source Coverage Check',
                    retainedCoverage.DetailType__c
                );
                System.assertEquals(
                    'site_exposure',
                    retainedCoverage.ScannerFamilyKey__c
                );

                Security_Scan_Detail__c failedOutcome = [
                    SELECT Status__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :failureScan.Id
                        AND DetailType__c = 'sbs_control_outcome'
                        AND MetricKey__c = :control.Control_Key__c
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals('Unknown/Error', failedOutcome.Status__c);
            } finally {
                SiteExposureScanner.testExposureData = null;
            }
        }
    }

    @IsTest
    static void sourceDetailCapsComeOnlyFromProductionRetentionConstants() {
        SecuritySbsControlEvidenceService.RetainedDetailCapResolution namedCredential = SecuritySbsControlEvidenceService.resolveRetainedDetailCaps(
            new List<String>{ 'named_credentials' }
        );
        SecuritySbsControlEvidenceService.RetainedDetailCapResolution siteExposure = SecuritySbsControlEvidenceService.resolveRetainedDetailCaps(
            new List<String>{ 'site_exposure' }
        );
        SecuritySbsControlEvidenceService.RetainedDetailCapResolution certificate = SecuritySbsControlEvidenceService.resolveRetainedDetailCaps(
            new List<String>{ 'certificates' }
        );
        SecuritySbsControlEvidenceService.RetainedDetailCapResolution confirmedThousand = SecuritySbsControlEvidenceService.resolveRetainedDetailCaps(
            new List<String>{ 'permission_risk' }
        );
        SecuritySbsControlEvidenceService.RetainedDetailCapResolution userSecurity = SecuritySbsControlEvidenceService.resolveRetainedDetailCaps(
            new List<String>{ 'user_security' }
        );
        SecuritySbsControlEvidenceService.RetainedDetailCapResolution loginHistory = SecuritySbsControlEvidenceService.resolveRetainedDetailCaps(
            new List<String>{ 'login_history' }
        );
        SecuritySbsControlEvidenceService.RetainedDetailCapResolution sameCap = SecuritySbsControlEvidenceService.resolveRetainedDetailCaps(
            new List<String>{ 'named_credentials', 'site_exposure' }
        );
        SecuritySbsControlEvidenceService.RetainedDetailCapResolution mixedCap = SecuritySbsControlEvidenceService.resolveRetainedDetailCaps(
            new List<String>{ 'certificates', 'named_credentials' }
        );
        SecuritySbsControlEvidenceService.RetainedDetailCapResolution unknownCap = SecuritySbsControlEvidenceService.resolveRetainedDetailCaps(
            new List<String>{ 'unknown_retained_family' }
        );

        System.assertEquals(3000, namedCredential.sourceDetailLimit);
        System.assertEquals(3000, siteExposure.sourceDetailLimit);
        System.assertEquals(2000, certificate.sourceDetailLimit);
        System.assertEquals(1000, confirmedThousand.sourceDetailLimit);
        System.assertEquals(
            UserSecurityScanner.MAX_DETAIL_ROWS,
            userSecurity.sourceDetailLimit
        );
        System.assertEquals(
            LoginHistoryScanner.MAX_DETAIL_ROWS,
            loginHistory.sourceDetailLimit
        );
        System.assertEquals(3000, sameCap.sourceDetailLimit);
        System.assertEquals(6000, sameCap.totalRetainedDetailCap);
        System.assertEquals(null, mixedCap.sourceDetailLimit);
        System.assertEquals(5000, mixedCap.totalRetainedDetailCap);
        System.assert(mixedCap.limitation.contains('certificates=2000'));
        System.assert(mixedCap.limitation.contains('named_credentials=3000'));
        System.assertEquals(null, unknownCap.sourceDetailLimit);
        System.assertEquals(null, unknownCap.totalRetainedDetailCap);
        System.assert(
            unknownCap.limitation.contains(
                'unknown_retained_family=unavailable'
            )
        );

        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        ) {
            SecuritySbsControlEvidenceService.RetainedDetailCapResolution catalogueCap = SecuritySbsControlEvidenceService.resolveRetainedDetailCaps(
                new List<String>{ entry.familyKey }
            );
            System.assertEquals(
                true,
                catalogueCap.allCapsAvailable,
                'Every production scanner family in the REQ-067 catalogue must have a source-proven retained detail cap: ' +
                entry.familyKey
            );
        }
    }

    @IsTest
    static void suppressedRetainedDetailsNeverClaimNoneWereRetained() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsevsp'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'EVIDENCE_SUPPRESSED',
                2,
                true
            );
            Security_SBS_Control__c cappedControl = createControl(
                registry,
                'SBS-CAP-SUPPRESSED',
                new List<String>{ 'permission_risk' },
                1
            );
            Security_SBS_Control__c budgetControl = createControl(
                registry,
                'SBS-BUDGET-SUPPRESSED',
                new List<String>{ 'api_access' },
                2
            );
            Security_Scan__c scan = createScan(
                'EVIDENCE-SUPPRESSED',
                registry,
                0
            );
            SecurityObservatoryTestAccess.insertDetails(
                new List<Security_Scan_Detail__c>{
                    buildDetail(
                        scan,
                        'permission_risk',
                        'suppressed-cap-001',
                        null,
                        'Suppressed Cap User 1',
                        'suppressed.cap.1@example.test'
                    ),
                    buildDetail(
                        scan,
                        'permission_risk',
                        'suppressed-cap-002',
                        null,
                        'Suppressed Cap User 2',
                        'suppressed.cap.2@example.test'
                    ),
                    buildDetail(
                        scan,
                        'api_access',
                        'suppressed-budget-001',
                        null,
                        'Suppressed Budget User',
                        'suppressed.budget@example.test'
                    )
                }
            );
            insertOutcome(scan, cappedControl, 0);
            insertOutcome(scan, budgetControl, 0);

            Integer originalPermissionRiskCap = SecuritySbsControlEvidenceService.RETAINED_DETAIL_CAP_BY_FAMILY.get(
                'permission_risk'
            );
            SecurityObservatoryController.SbsControlEvidenceContext capped;
            try {
                SecuritySbsControlEvidenceService.RETAINED_DETAIL_CAP_BY_FAMILY.put(
                    'permission_risk',
                    1
                );
                capped = SecurityObservatoryController.getSbsControlEvidence(
                    scan.Id,
                    cappedControl.Control_Key__c
                );
            } finally {
                SecuritySbsControlEvidenceService.RETAINED_DETAIL_CAP_BY_FAMILY.put(
                    'permission_risk',
                    originalPermissionRiskCap
                );
            }

            System.assertEquals('AggregateOnly', capped.evidenceState);
            System.assertEquals(0, capped.detailRows.size());
            System.assertEquals(0, capped.unlinkedDetailRows.size());
            System.assertEquals(null, capped.affectedItemCount);
            System.assertEquals(true, capped.detailRowsTruncated);
            System.assert(
                capped.limitation.contains(
                    'Retained detail evidence exists but could not be safely bounded or returned for this request.'
                )
            );
            System.assert(
                !capped.limitation.contains(
                    'No safe item-level details were retained'
                )
            );

            SecurityObservatoryController.SbsControlEvidenceContext budget;
            try {
                SecuritySbsControlEvidenceService.testSupportingQueryBudgetOverride = 1200;
                budget = SecurityObservatoryController.getSbsControlEvidence(
                    scan.Id,
                    budgetControl.Control_Key__c
                );
            } finally {
                SecuritySbsControlEvidenceService.testSupportingQueryBudgetOverride = null;
            }

            System.assertEquals('AggregateOnly', budget.evidenceState);
            System.assertEquals(0, budget.detailRows.size());
            System.assertEquals(0, budget.unlinkedDetailRows.size());
            System.assertEquals(null, budget.affectedItemCount);
            System.assertEquals(true, budget.detailRowsTruncated);
            System.assert(
                budget.limitation.contains(
                    'Retained detail evidence exists but could not be safely bounded or returned for this request.'
                )
            );
            System.assert(
                !budget.limitation.contains(
                    'No safe item-level details were retained'
                )
            );
        }
    }

    @IsTest
    static void unknownCapAndQueryFailureRemainNonHistoricalUnavailablePaths() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsevun'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'EVIDENCE_UNAVAILABLE',
                2,
                true
            );
            Security_SBS_Control__c unknownControl = createControl(
                registry,
                'SBS-UNKNOWN-CAP',
                new List<String>{ 'permission_risk' },
                1
            );
            Security_SBS_Control__c validControl = createControl(
                registry,
                'SBS-VALID-QUERY',
                new List<String>{ 'api_access' },
                2
            );
            Security_Scan__c scan = createScan(
                'EVIDENCE-UNAVAILABLE',
                registry,
                3
            );
            Security_Finding__c unknownCapFinding = buildFinding(
                scan,
                'permission_risk',
                'permissionrisk.high:unknown-cap',
                'Unknown cap retained finding'
            );
            SecurityObservatoryTestAccess.insertFindings(
                new List<Security_Finding__c>{ unknownCapFinding }
            );
            insertOutcome(scan, unknownControl, 1);
            insertOutcome(scan, validControl, 2);

            Integer permissionRiskCap = SecuritySbsControlEvidenceService.RETAINED_DETAIL_CAP_BY_FAMILY.remove(
                'permission_risk'
            );
            SecurityObservatoryController.SbsControlEvidenceContext unknown;
            try {
                unknown = SecurityObservatoryController.getSbsControlEvidence(
                    scan.Id,
                    unknownControl.Control_Key__c
                );
            } finally {
                SecuritySbsControlEvidenceService.RETAINED_DETAIL_CAP_BY_FAMILY.put(
                    'permission_risk',
                    permissionRiskCap
                );
            }
            System.assertEquals(1000, permissionRiskCap);
            System.assertEquals(null, unknown.sourceDetailLimit);
            System.assertEquals(null, unknown.affectedItemCount);
            System.assertEquals(1, unknown.retainedFindingCount);
            System.assertEquals(1, unknown.findingRows.size());
            System.assertEquals(
                unknownCapFinding.FindingKey__c,
                unknown.findingRows[0].findingKey
            );
            System.assertEquals('AggregateOnly', unknown.evidenceState);
            System.assertNotEquals(
                'HistoricalUnavailable',
                unknown.evidenceState
            );
            System.assert(
                unknown.limitation.contains('source cap is unavailable')
            );
            System.assert(
                unknown.limitation.contains(
                    'affected-item count is unavailable'
                )
            );

            SecurityObservatoryController.SbsControlEvidenceContext queryFailure;
            try {
                SecuritySbsControlEvidenceService.testForceQueryFailure = true;
                queryFailure = SecurityObservatoryController.getSbsControlEvidence(
                    scan.Id,
                    validControl.Control_Key__c
                );
            } finally {
                SecuritySbsControlEvidenceService.testForceQueryFailure = false;
            }

            System.assertEquals('Unavailable', queryFailure.evidenceState);
            System.assertNotEquals(
                'HistoricalUnavailable',
                queryFailure.evidenceState
            );
            System.assertEquals(
                validControl.Control_Key__c,
                queryFailure.controlKey
            );
            System.assertEquals(2, queryFailure.retainedFindingCount);
            System.assertEquals(null, queryFailure.affectedItemCount);
            System.assert(
                queryFailure.limitation.contains('No internal error detail')
            );
            System.assert(!queryFailure.limitation.contains('Exception'));
            System.assert(
                !queryFailure.limitation.contains(String.valueOf(scan.Id))
            );
            System.assert(
                !queryFailure.limitation.contains(
                    String.valueOf(validControl.Id)
                )
            );
            System.assert(
                !queryFailure.limitation.contains('ScannerFamilyKey__c')
            );

            SecurityObservatoryController.SbsControlEvidenceContext invalidControl = SecurityObservatoryController.getSbsControlEvidence(
                scan.Id,
                'SBS-VALID-QUERY<script>'
            );
            System.assertEquals('Unavailable', invalidControl.evidenceState);
            System.assertEquals(null, invalidControl.controlKey);
        }
    }

    @IsTest
    static void actualUsernamesKeepIdShapedSegmentsAndRemainDistinct() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsevusr'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'EVIDENCE_USERNAMES',
                1,
                true
            );
            Security_SBS_Control__c control = createControl(
                registry,
                'SBS-USERNAME-001',
                new List<String>{ 'api_access' },
                1
            );
            Security_Scan__c scan = createScan(
                'EVIDENCE-USERNAMES',
                registry,
                0
            );
            String username15 = 'abcdefghijklmno@example.test';
            String username18 = 'abcdefghijklmnopqr@example.test';
            SecurityObservatoryTestAccess.insertDetails(
                new List<Security_Scan_Detail__c>{
                    buildDetail(
                        scan,
                        'api_access',
                        'username-detail-15',
                        null,
                        'Username Fifteen',
                        username15
                    ),
                    buildDetail(
                        scan,
                        'api_access',
                        'username-detail-18',
                        null,
                        'Username Eighteen',
                        username18
                    )
                }
            );
            insertOutcome(scan, control, 0);

            SecurityObservatoryController.SbsControlEvidenceContext result = SecurityObservatoryController.getSbsControlEvidence(
                scan.Id,
                control.Control_Key__c
            );

            Set<String> returnedUsernames = new Set<String>();
            for (
                SecurityObservatoryController.SbsControlEvidenceDetailRow row : result.unlinkedDetailRows
            ) {
                returnedUsernames.add(row.username);
            }
            System.assertEquals(
                new Set<String>{ username15, username18 },
                returnedUsernames
            );
            System.assertEquals(2, result.affectedItemCount);
            System.assertNotEquals(
                SecuritySbsControlEvidenceService.affectedItemIdentity(
                    new Security_Scan_Detail__c(
                        ScannerFamilyKey__c = 'api_access',
                        SubjectUsername__c = username15,
                        SourceObjectApiName__c = 'User'
                    )
                ),
                SecuritySbsControlEvidenceService.affectedItemIdentity(
                    new Security_Scan_Detail__c(
                        ScannerFamilyKey__c = 'api_access',
                        SubjectUsername__c = username18,
                        SourceObjectApiName__c = 'User'
                    )
                )
            );

            String retainedId = '001000000000001AAA';
            String nonUserIdentity = SecuritySbsControlEvidenceService.affectedItemIdentity(
                new Security_Scan_Detail__c(
                    ScannerFamilyKey__c = 'external_endpoints',
                    SourceObjectApiName__c = 'RemoteSiteSetting',
                    SourceRecordName__c = retainedId
                )
            );
            System.assert(!nonUserIdentity.contains(retainedId));
            System.assert(nonUserIdentity.contains('[redacted]'));
        }
    }

    @IsTest
    static void bareUrlSanitisationPreservesOnlySafeOrigin() {
        System.assertEquals(
            'https://example.test/[redacted]',
            SecuritySbsControlEvidenceService.sanitiseText(
                'https://example.test/hook/secret?token=value',
                255
            )
        );
        System.assertEquals(
            'https://example.test/[redacted]',
            SecuritySbsControlEvidenceService.sanitiseText(
                'https://example.test?token=value',
                255
            )
        );
        System.assertEquals(
            'https://example.test/[redacted]',
            SecuritySbsControlEvidenceService.sanitiseText(
                'https://example.test#secret',
                255
            )
        );
        System.assertEquals(
            'https://[redacted]:8443/[redacted]',
            SecuritySbsControlEvidenceService.sanitiseText(
                ('https://' + SecurityIpTestInputs.IPV4 + ':8443/private'),
                255
            )
        );
        System.assertEquals(
            'https://[redacted]:8443/[redacted]',
            SecuritySbsControlEvidenceService.sanitiseText(
                ('https://[' + SecurityIpTestInputs.IPV6 + ']:8443/private'),
                255
            )
        );
        System.assertEquals(
            'https://example.test',
            SecuritySbsControlEvidenceService.sanitiseText(
                'https://example.test',
                255
            )
        );
        System.assertEquals(
            'https://[redacted]/[redacted]',
            SecuritySbsControlEvidenceService.sanitiseText(
                'https://user:password@example.test/private',
                255
            )
        );
        System.assertEquals(
            'Ordinary retained evidence',
            SecuritySbsControlEvidenceService.sanitiseText(
                'Ordinary retained evidence',
                255
            )
        );
        String urlIdentity = SecuritySbsControlEvidenceService.affectedItemIdentity(
            new Security_Scan_Detail__c(
                ScannerFamilyKey__c = 'external_endpoints',
                SourceObjectApiName__c = 'RemoteSiteSetting',
                SourceRecordName__c = 'https://example.test/hook/secret?token=value'
            )
        );
        System.assert(urlIdentity.contains('https://example.test/[redacted]'));
        System.assert(!urlIdentity.contains('hook'));
        System.assert(!urlIdentity.contains('secret'));
        System.assertEquals(
            null,
            SecuritySbsControlEvidenceService.sanitiseUsername(
                'https://example.test/not-a-username',
                255
            )
        );
    }

    @IsTest
    static void passwordLabelsSurviveWhileAssignedValuesRemainRedacted() {
        for (
            String safeLabel : new List<String>{
                'Password',
                'Password History',
                'Minimum Password Length',
                'Enforce Password History',
                'Password Policies',
                'Username Password'
            }
        ) {
            System.assertEquals(
                safeLabel,
                SecuritySbsControlEvidenceService.sanitiseText(safeLabel, 255)
            );
        }

        Map<String, String> assignmentsByExpectedValue = new Map<String, String>{
            'password=SecretValue' => 'password=[redacted]',
            'password: SecretValue' => 'password=[redacted]',
            'PASSWORD=SecretValue' => 'PASSWORD=[redacted]'
        };
        for (String assignment : assignmentsByExpectedValue.keySet()) {
            String sanitised = SecuritySbsControlEvidenceService.sanitiseText(
                assignment,
                255
            );
            System.assertEquals(
                assignmentsByExpectedValue.get(assignment),
                sanitised
            );
            System.assert(!sanitised.contains('SecretValue'));
        }
    }

    @IsTest
    static void findingAndDetailLimitsAreIndependentAndDoNotDropOrphans() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsevli'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'EVIDENCE_LIMITS',
                1,
                true
            );
            Security_SBS_Control__c control = createControl(
                registry,
                'SBS-ACS-004',
                new List<String>{ 'permission_risk' },
                1
            );
            Security_Scan__c scan = createScan('EVIDENCE-LIMITS', registry, 51);

            List<Security_Finding__c> findings = new List<Security_Finding__c>();
            for (Integer index = 0; index < 51; index++) {
                findings.add(
                    buildFinding(
                        scan,
                        'permission_risk',
                        'permissionrisk.high:' + leftPad(index, 3),
                        'Limit finding ' + index
                    )
                );
            }
            SecurityObservatoryTestAccess.insertFindings(findings);

            List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();
            for (Integer index = 0; index < 201; index++) {
                Integer findingIndex = index == 0 ? 50 : Math.mod(index, 50);
                details.add(
                    buildDetail(
                        scan,
                        'permission_risk',
                        'limit-detail-' + leftPad(index, 3),
                        'permissionrisk.high:' + leftPad(findingIndex, 3),
                        'Limit User ' + index,
                        'limit.user.' + index + '@example.test'
                    )
                );
            }
            details.add(
                buildDetail(
                    scan,
                    'permission_risk',
                    'limit-detail-duplicate-identity',
                    findings[0].FindingKey__c,
                    'Limit User 0 duplicate row',
                    'limit.user.0@example.test'
                )
            );
            Security_Scan_Detail__c bookkeepingDetail = buildDetail(
                scan,
                'permission_risk',
                'limit-detail-bookkeeping',
                null,
                'Bookkeeping row',
                'bookkeeping@example.test'
            );
            bookkeepingDetail.DetailType__c = SecurityScannerFamilyAttributionService.BOOKKEEPING_DETAIL_TYPE_SCANNER_FAMILY_STATUS;
            bookkeepingDetail.ScannerFamilyKey__c = 'permission_risk';
            details.add(bookkeepingDetail);
            SecurityObservatoryTestAccess.insertDetails(details);
            insertOutcome(scan, control, 51);

            SecurityObservatoryController.SbsControlEvidenceContext result = SecurityObservatoryController.getSbsControlEvidence(
                scan.Id,
                'SBS-ACS-004'
            );

            System.assertEquals(50, result.findingRows.size());
            System.assertEquals(true, result.findingRowsTruncated);
            System.assertEquals(true, result.detailRowsTruncated);
            System.assertEquals(
                200,
                result.detailRows.size() + result.unlinkedDetailRows.size()
            );
            System.assertEquals(
                201,
                result.affectedItemCount,
                'The complete retained population contains 201 distinct users even though only 200 detail rows are returned; duplicate identities and bookkeeping rows do not inflate the count.'
            );
            System.assertEquals('PartiallyAvailable', result.evidenceState);
            System.assert(result.limitation.contains('bounded subset'));

            Boolean outsideFindingWasPreserved = false;
            for (
                SecurityObservatoryController.SbsControlEvidenceDetailRow row : result.unlinkedDetailRows
            ) {
                if (
                    row.findingKey == 'permissionrisk.high:050' &&
                    row.detailKey == 'limit-detail-000'
                ) {
                    outsideFindingWasPreserved = true;
                    break;
                }
            }
            System.assertEquals(true, outsideFindingWasPreserved);
        }
    }

    @IsTest
    static void multiFamilyWindowsAreFairDeterministicAndRedistributeQuota() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsevfr'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'EVIDENCE_FAIRNESS',
                1,
                true
            );
            Security_SBS_Control__c control = createControl(
                registry,
                'SBS-FAIR-001',
                new List<String>{ 'api_access', 'permission_risk' },
                1
            );
            Security_Scan__c scan = createScan(
                'EVIDENCE-FAIRNESS',
                registry,
                52
            );

            List<Security_Finding__c> findings = new List<Security_Finding__c>();
            for (Integer index = 0; index < 51; index++) {
                findings.add(
                    buildFinding(
                        scan,
                        'api_access',
                        'apiaccess.non_integration_user_access:' +
                        leftPad(index, 3),
                        'API finding ' + index
                    )
                );
            }
            Security_Finding__c permissionFinding = buildFinding(
                scan,
                'permission_risk',
                'permissionrisk.high:only-family-b',
                'Permission finding'
            );
            findings.add(permissionFinding);
            SecurityObservatoryTestAccess.insertFindings(findings);

            List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();
            for (Integer index = 0; index < 201; index++) {
                details.add(
                    buildDetail(
                        scan,
                        'api_access',
                        'fair-api-detail-' + leftPad(index, 3),
                        findings[Math.mod(index, 51)].FindingKey__c,
                        'Fair API User ' + index,
                        'fair.api.' + index + '@example.test'
                    )
                );
            }
            details.add(
                buildDetail(
                    scan,
                    'permission_risk',
                    'fair-permission-detail',
                    permissionFinding.FindingKey__c,
                    'Fair Permission User',
                    'fair.permission@example.test'
                )
            );
            SecurityObservatoryTestAccess.insertDetails(details);
            insertOutcome(scan, control, 52);

            SecurityObservatoryController.SbsControlEvidenceContext result = SecurityObservatoryController.getSbsControlEvidence(
                scan.Id,
                control.Control_Key__c
            );

            System.assertEquals(50, result.findingRows.size());
            System.assertEquals(
                'api_access',
                result.findingRows[0].attributedFamilyKey
            );
            System.assertEquals(
                'permission_risk',
                result.findingRows[1].attributedFamilyKey,
                'Round-robin allocation must seed every represented family before redistributing unused quota.'
            );
            System.assertEquals(
                'apiaccess.non_integration_user_access:001',
                result.findingRows[2].findingKey,
                'Unused quota must redistribute deterministically while preserving per-family order.'
            );
            Integer apiFindingRows = 0;
            Integer permissionFindingRows = 0;
            for (
                SecurityObservatoryController.SbsControlEvidenceFindingRow row : result.findingRows
            ) {
                if (row.attributedFamilyKey == 'api_access') {
                    apiFindingRows++;
                } else if (row.attributedFamilyKey == 'permission_risk') {
                    permissionFindingRows++;
                }
            }
            System.assertEquals(49, apiFindingRows);
            System.assertEquals(1, permissionFindingRows);

            List<SecurityObservatoryController.SbsControlEvidenceDetailRow> returnedDetails = new List<SecurityObservatoryController.SbsControlEvidenceDetailRow>();
            returnedDetails.addAll(result.detailRows);
            returnedDetails.addAll(result.unlinkedDetailRows);
            System.assertEquals(200, returnedDetails.size());
            Integer apiDetailRows = 0;
            Integer permissionDetailRows = 0;
            Set<String> detailKeys = new Set<String>();
            for (
                SecurityObservatoryController.SbsControlEvidenceDetailRow row : returnedDetails
            ) {
                detailKeys.add(row.detailKey);
                if (row.attributedFamilyKey == 'api_access') {
                    apiDetailRows++;
                } else if (row.attributedFamilyKey == 'permission_risk') {
                    permissionDetailRows++;
                }
            }
            System.assertEquals(199, apiDetailRows);
            System.assertEquals(1, permissionDetailRows);
            System.assertEquals(200, detailKeys.size());
            System.assertEquals(202, result.affectedItemCount);
            System.assertEquals(true, result.findingRowsTruncated);
            System.assertEquals(true, result.detailRowsTruncated);
            System.assertEquals(1000, result.sourceDetailLimit);
            System.assert(
                !result.detailRows.isEmpty() &&
                !result.unlinkedDetailRows.isEmpty(),
                'Linked and finding-window fallback detail populations must both remain reachable.'
            );
        }
    }

    @IsTest
    static void writerAndEndpointHavePermanentPersistedAttributionParity() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsevpa'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'EVIDENCE_PARITY',
                1,
                true
            );
            Security_SBS_Control__c control = createControl(
                registry,
                'SBS-ACS-004',
                new List<String>{ 'permission_risk' },
                1
            );
            Security_Scan__c scan = createScan('EVIDENCE-PARITY', registry, 1);
            Security_Finding__c finding = buildFinding(
                scan,
                'permission_risk',
                'permissionrisk.high:parity',
                'Parity retained finding'
            );
            SecurityObservatoryTestAccess.insertFindings(
                new List<Security_Finding__c>{ finding }
            );
            Security_Scan_Detail__c genuineScannerDetail = buildDetail(
                scan,
                'permission_risk',
                'sbs_control_outcome:genuine-scanner-detail',
                finding.FindingKey__c,
                'Parity affected user',
                'parity.user@example.test'
            );
            genuineScannerDetail.DetailType__c = 'Genuine scanner evidence';
            Security_Scan_Detail__c preStampedBookkeepingDetail = buildDetail(
                scan,
                'permission_risk',
                'pre-stamped-family-status',
                finding.FindingKey__c,
                'Bookkeeping status row',
                'bookkeeping@example.test'
            );
            preStampedBookkeepingDetail.DetailType__c = SecurityScannerFamilyAttributionService.BOOKKEEPING_DETAIL_TYPE_SCANNER_FAMILY_STATUS;
            preStampedBookkeepingDetail.ScannerFamilyKey__c = 'permission_risk';
            SecurityObservatoryTestAccess.insertDetails(
                new List<Security_Scan_Detail__c>{
                    genuineScannerDetail,
                    preStampedBookkeepingDetail
                }
            );
            insertObservedFamilyMetric(scan.Id, 'permission_risk');

            Test.startTest();
            SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);
            SecurityObservatoryController.SbsControlEvidenceContext result = SecurityObservatoryController.getSbsControlEvidence(
                scan.Id,
                control.Control_Key__c
            );
            Test.stopTest();

            Security_Finding__c retainedFinding = [
                SELECT ScannerFamilyKey__c
                FROM Security_Finding__c
                WHERE Id = :finding.Id
                WITH USER_MODE
            ];
            String outcomeType = SecuritySbsControlOutcomeWriterService.DETAIL_TYPE;
            Security_Scan_Detail__c writerOutcome = [
                SELECT Count__c, FindingKey__c, ScannerFamilyKey__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND DetailType__c = :outcomeType
                    AND MetricKey__c = :control.Control_Key__c
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(
                'permission_risk',
                retainedFinding.ScannerFamilyKey__c
            );
            System.assertEquals(1, writerOutcome.Count__c);
            System.assertEquals(
                finding.FindingKey__c,
                writerOutcome.FindingKey__c
            );
            System.assertEquals(
                null,
                writerOutcome.ScannerFamilyKey__c,
                'The real outcome writer bookkeeping row must remain unattributed.'
            );
            System.assertEquals(1, result.retainedFindingCount);
            System.assertEquals(1, result.findingRows.size());
            System.assertEquals(1, result.detailRows.size());
            System.assertEquals(0, result.unlinkedDetailRows.size());
            System.assertEquals(1, result.affectedItemCount);
            System.assertEquals(
                genuineScannerDetail.DetailKey__c,
                result.detailRows[0].detailKey,
                'A genuine scanner detail must remain visible even when its key resembles a bookkeeping key.'
            );
            System.assertEquals(
                'parity.user@example.test',
                result.detailRows[0].username
            );
            System.assertEquals(
                new List<String>{ 'permission_risk' },
                result.retainedFamilyKeys
            );
            System.assertEquals(
                'permission_risk',
                result.findingRows[0].attributedFamilyKey
            );
            System.assertEquals(
                result.retainedFindingCount,
                result.findingRows.size(),
                'Writer Count__c and endpoint persisted finding rows must remain in parity below the row limit.'
            );
            Security_Scan_Detail__c retainedPreStampedBookkeeping = [
                SELECT ScannerFamilyKey__c
                FROM Security_Scan_Detail__c
                WHERE Id = :preStampedBookkeepingDetail.Id
                WITH USER_MODE
            ];
            System.assertEquals(
                'permission_risk',
                retainedPreStampedBookkeeping.ScannerFamilyKey__c,
                'Already-populated bookkeeping attribution remains immutable but must not be returned as evidence.'
            );

            Security_Scan__c legacyScan = createScan(
                'EVIDENCE-PARITY-NULL',
                registry,
                1
            );
            Security_Finding__c legacyFinding = buildFinding(
                legacyScan,
                'permission_risk',
                'permissionrisk.high:legacy-null',
                'Legacy null attribution finding'
            );
            SecurityObservatoryTestAccess.insertFindings(
                new List<Security_Finding__c>{ legacyFinding }
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Finding__c(
                    Id = legacyFinding.Id,
                    ScannerFamilyKey__c = null
                )
            );
            insertObservedFamilyMetric(legacyScan.Id, 'permission_risk');
            SecuritySbsControlOutcomeWriterService.persistForScan(
                legacyScan.Id
            );

            Security_Scan_Detail__c retainedOutcome = [
                SELECT Count__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :legacyScan.Id
                    AND DetailType__c = :outcomeType
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                0,
                retainedOutcome.Count__c,
                'The writer must never reclassify null historical attribution.'
            );
        }
    }

    @IsTest
    static void detailDeduplicationUsesSemanticEvidenceIdentityAndViewerFlsIsReadOnly() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsevded'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_V0_4_0_M1',
                4,
                true
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_SBS_Registry__c(
                    Id = registry.Id,
                    Version_Label__c = 'v0.4.0'
                )
            );
            registry.Version_Label__c = 'v0.4.0';

            Security_SBS_Control__c acs002Control = createControl(
                registry,
                'SBS-ACS-002',
                new List<String>{ 'api_access' },
                1
            );
            Security_SBS_Control__c acs004Control = createControl(
                registry,
                'SBS-ACS-004',
                new List<String>{ 'permission_risk', 'data_exfiltration' },
                2
            );
            Security_SBS_Control__c dep003Control = createControl(
                registry,
                'SBS-DEP-003',
                new List<String>{ 'setup_audit' },
                3
            );
            Security_SBS_Control__c acs008Control = createControl(
                registry,
                'SBS-ACS-008',
                new List<String>{ 'api_access', 'permission_risk' },
                4
            );
            Security_Scan__c scan = createScan('DEFECT4-DEDUPE', registry, 4);

            Security_Finding__c apiFinding = buildFinding(
                scan,
                'api_access',
                'apiaccess.non_integration_user_access:dedupe',
                'API access retained rule'
            );
            Security_Finding__c permissionFinding = buildFinding(
                scan,
                'permission_risk',
                'permissionrisk.high:dedupe',
                'Permission risk retained rule'
            );
            Security_Finding__c dataFinding = buildFinding(
                scan,
                'data_exfiltration',
                'dataexfiltration.view_all_data:dedupe',
                'Data exposure retained rule'
            );
            Security_Finding__c setupFinding = buildFinding(
                scan,
                'setup_audit',
                'setupaudit.change:dedupe',
                'Setup audit retained rule'
            );
            SecurityObservatoryTestAccess.insertFindings(
                new List<Security_Finding__c>{
                    apiFinding,
                    permissionFinding,
                    dataFinding,
                    setupFinding
                }
            );

            Datetime observedAt = Datetime.newInstanceGmt(
                2026,
                9,
                21,
                12,
                34,
                56
            );
            List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();

            Security_Scan_Detail__c apiUnlinkedProfile = projectedDetailFixture(
                scan,
                'api_access',
                'api-001-unlinked-profile',
                null,
                'API Enabled User',
                'API Evidence User',
                'api.user@example.test',
                'Sanitised API evidence',
                observedAt
            );
            apiUnlinkedProfile.SourceRecordId__c = 'api-source-a';
            apiUnlinkedProfile.Section__c = 'API section A';
            apiUnlinkedProfile.Application__c = 'Hidden application A';
            apiUnlinkedProfile.SensitiveDataRedacted__c = false;
            details.add(apiUnlinkedProfile);

            Security_Scan_Detail__c apiUnlinkedAdmin = projectedDetailFixture(
                scan,
                'api_access',
                'api-002-unlinked-admin',
                null,
                'API Enabled Admin User',
                'API Evidence User',
                'api.user@example.test',
                'Sanitised API evidence',
                observedAt
            );
            apiUnlinkedAdmin.SourceRecordId__c = 'api-source-b';
            apiUnlinkedAdmin.Section__c = 'API section B';
            apiUnlinkedAdmin.Application__c = 'Hidden application B';
            details.add(apiUnlinkedAdmin);

            Security_Scan_Detail__c apiLinked = projectedDetailFixture(
                scan,
                'api_access',
                'api-003-linked',
                apiFinding.FindingKey__c,
                'API Enabled By Profile',
                'API Evidence User',
                'api.user@example.test',
                'Sanitised API evidence',
                observedAt
            );
            apiLinked.SourceRecordId__c = 'api-source-c';
            apiLinked.Section__c = 'API section C';
            apiLinked.Application__c = 'Hidden application C';
            details.add(apiLinked);

            details.add(
                projectedDetailFixture(
                    scan,
                    'api_access',
                    'api-004-different-username',
                    apiFinding.FindingKey__c,
                    'API Enabled User',
                    'API Evidence User',
                    'different.user@example.test',
                    'Sanitised API evidence',
                    observedAt
                )
            );
            details.add(
                projectedDetailFixture(
                    scan,
                    'api_access',
                    'api-005-different-evidence',
                    apiFinding.FindingKey__c,
                    'API Enabled User',
                    'API Evidence User',
                    'api.user@example.test',
                    'Different sanitised API evidence',
                    observedAt
                )
            );

            Security_Scan_Detail__c rawUsernameA = projectedDetailFixture(
                scan,
                'api_access',
                'api-006-raw-username-a',
                apiFinding.FindingKey__c,
                'API Enabled User',
                'Sanitised Username User',
                'https://first.example.test/path',
                'Sanitised username evidence',
                observedAt
            );
            rawUsernameA.SourceRecordName__c = 'Sanitised Username User';
            Security_Scan_Detail__c rawUsernameB = projectedDetailFixture(
                scan,
                'api_access',
                'api-007-raw-username-b',
                apiFinding.FindingKey__c,
                'API Enabled By Profile',
                'Sanitised Username User',
                'https://second.example.test/path',
                'Sanitised username evidence',
                observedAt
            );
            rawUsernameB.SourceRecordName__c = 'Sanitised Username User';
            details.add(rawUsernameA);
            details.add(rawUsernameB);

            Security_Scan_Detail__c permissionDistinct = projectedDetailFixture(
                scan,
                'permission_risk',
                'permission-001',
                permissionFinding.FindingKey__c,
                'High Risk Permission User',
                'API Evidence User',
                'api.user@example.test',
                'Sanitised API evidence',
                observedAt
            );
            details.add(permissionDistinct);

            Security_Scan_Detail__c dataExposure = projectedDetailFixture(
                scan,
                'data_exfiltration',
                'data-001-exposure',
                dataFinding.FindingKey__c,
                'Data Permission Exposure',
                'Data Evidence User',
                'data.user@example.test',
                'Sanitised data evidence',
                observedAt
            );
            dataExposure.SourceRecordId__c = 'data-source-a';
            Security_Scan_Detail__c dataHighRisk = projectedDetailFixture(
                scan,
                'data_exfiltration',
                'data-002-high-risk',
                dataFinding.FindingKey__c,
                'High Risk Data Permission User',
                'Data Evidence User',
                'data.user@example.test',
                'Sanitised data evidence',
                observedAt
            );
            dataHighRisk.SourceRecordId__c = 'data-source-b';
            details.add(dataExposure);
            details.add(dataHighRisk);

            Security_Scan_Detail__c setupUnlinked = projectedDetailFixture(
                scan,
                'setup_audit',
                'setup-001-unlinked',
                null,
                'Setup Change',
                'Setup Evidence User',
                'setup.user@example.test',
                'Sanitised setup evidence',
                observedAt
            );
            Security_Scan_Detail__c setupLinked = projectedDetailFixture(
                scan,
                'setup_audit',
                'setup-002-linked',
                setupFinding.FindingKey__c,
                'Admin Setup Change',
                'Setup Evidence User',
                'setup.user@example.test',
                'Sanitised setup evidence',
                observedAt
            );
            details.add(setupUnlinked);
            details.add(setupLinked);

            SecurityObservatoryTestAccess.insertDetails(details);
            insertOutcome(scan, acs002Control, 1);
            insertOutcome(scan, acs004Control, 2);
            insertOutcome(scan, dep003Control, 1);
            insertOutcome(scan, acs008Control, 2);

            Test.startTest();
            SecurityObservatoryController.SbsControlEvidenceContext acs002First = SecurityObservatoryController.getSbsControlEvidence(
                scan.Id,
                acs002Control.Control_Key__c
            );
            SecurityObservatoryController.SbsControlEvidenceContext acs002Second = SecurityObservatoryController.getSbsControlEvidence(
                scan.Id,
                acs002Control.Control_Key__c
            );
            SecurityObservatoryController.SbsControlEvidenceContext acs004 = SecurityObservatoryController.getSbsControlEvidence(
                scan.Id,
                acs004Control.Control_Key__c
            );
            SecurityObservatoryController.SbsControlEvidenceContext dep003 = SecurityObservatoryController.getSbsControlEvidence(
                scan.Id,
                dep003Control.Control_Key__c
            );
            SecurityObservatoryController.SbsControlEvidenceContext acs008 = SecurityObservatoryController.getSbsControlEvidence(
                scan.Id,
                acs008Control.Control_Key__c
            );
            Test.stopTest();

            Set<String> acs002Usernames = new Set<String>();
            Set<String> acs002Evidence = new Set<String>();
            Integer nullUsernameRows = 0;
            for (
                SecurityObservatoryController.SbsControlEvidenceDetailRow row : acs002First.detailRows
            ) {
                if (row.username == null) {
                    nullUsernameRows++;
                } else {
                    acs002Usernames.add(row.username);
                }
                acs002Evidence.add(row.sanitisedEvidence);
            }

            List<String> failFirstMismatches = new List<String>();
            if (
                acs002First.detailRows.size() != 4 ||
                acs002First.unlinkedDetailRows.size() != 0
            ) {
                failFirstMismatches.add(
                    'ACS-002 projected duplicates expected linked/unlinked 4/0, actual ' +
                        acs002First.detailRows.size() +
                        '/' +
                        acs002First.unlinkedDetailRows.size()
                );
            }
            if (
                acs004.detailRows.size() != 2 ||
                acs004.unlinkedDetailRows.size() != 0
            ) {
                failFirstMismatches.add(
                    'ACS-004 projected duplicates expected linked/unlinked 2/0, actual ' +
                        acs004.detailRows.size() +
                        '/' +
                        acs004.unlinkedDetailRows.size()
                );
            }
            if (
                dep003.detailRows.size() != 1 ||
                dep003.unlinkedDetailRows.size() != 0
            ) {
                failFirstMismatches.add(
                    'DEP-003 linked/unlinked pair expected 1/0, actual ' +
                        dep003.detailRows.size() +
                        '/' +
                        dep003.unlinkedDetailRows.size()
                );
            }
            if (nullUsernameRows != 1) {
                failFirstMismatches.add(
                    'raw-vs-sanitised username identity expected 1 projected row, actual ' +
                    nullUsernameRows
                );
            }
            System.assertEquals(
                new List<String>(),
                failFirstMismatches,
                'Current retained-record identity must fail every reproduced projected-identity case.'
            );

            System.assertEquals(4, acs002First.detailRows.size());
            System.assertEquals(0, acs002First.unlinkedDetailRows.size());
            System.assertEquals(
                'api-003-linked',
                acs002First.detailRows[0].detailKey,
                'The finding-linked API row must replace the earlier unlinked projected duplicate.'
            );
            System.assertEquals(
                3,
                acs002First.affectedItemCount,
                'Affected item count must retain pre-dedupe population semantics rather than displayed-row count.'
            );
            System.assertEquals(
                JSON.serialize(acs002First.detailRows),
                JSON.serialize(acs002Second.detailRows),
                'Repeated public-path calls must return the same ordered detail-row identity sequence.'
            );

            System.assertEquals(
                new Set<String>{
                    'api.user@example.test',
                    'different.user@example.test'
                },
                acs002Usernames,
                'A genuine projected username difference must survive.'
            );
            System.assertEquals(1, nullUsernameRows);
            System.assertEquals(3, acs002Evidence.size());

            System.assertEquals(2, acs004.detailRows.size());
            System.assertEquals(0, acs004.unlinkedDetailRows.size());
            System.assertEquals(
                new List<String>{ 'permission_risk', 'data_exfiltration' },
                acs004.retainedFamilyKeys
            );

            System.assertEquals(1, dep003.detailRows.size());
            System.assertEquals(0, dep003.unlinkedDetailRows.size());
            System.assertEquals(
                'setup-002-linked',
                dep003.detailRows[0].detailKey
            );
            System.assertEquals(null, dep003.detailRows[0].limitation);

            System.assertEquals(
                new List<String>{ 'api_access', 'permission_risk' },
                acs008.retainedFamilyKeys
            );
            Set<String> acs008Families = new Set<String>();
            for (
                SecurityObservatoryController.SbsControlEvidenceDetailRow row : acs008.detailRows
            ) {
                acs008Families.add(row.attributedFamilyKey);
            }
            System.assertEquals(
                new Set<String>{ 'api_access', 'permission_risk' },
                acs008Families,
                'Projected duplicates must collapse before fair selection without starving another family.'
            );
        }

        User viewer = SecurityObservatoryTestAccess.createViewerUser('sbsevfl');
        System.runAs(viewer) {
            System.assertEquals(
                true,
                Security_Finding__c.ScannerFamilyKey__c.getDescribe()
                    .isAccessible()
            );
            System.assertEquals(
                false,
                Security_Finding__c.ScannerFamilyKey__c.getDescribe()
                    .isUpdateable()
            );
            System.assertEquals(
                false,
                Security_Finding__c.ScannerFamilyKey__c.getDescribe()
                    .isCreateable()
            );
            System.assertEquals(
                true,
                Security_Scan_Detail__c.ScannerFamilyKey__c.getDescribe()
                    .isAccessible()
            );
            System.assertEquals(
                false,
                Security_Scan_Detail__c.ScannerFamilyKey__c.getDescribe()
                    .isUpdateable()
            );
            System.assertEquals(
                false,
                Security_Scan_Detail__c.ScannerFamilyKey__c.getDescribe()
                    .isCreateable()
            );
        }
    }

    @IsTest
    static void viewerCanReadOwnedRetainedEvidenceThroughController() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser('sbsevrd');
        System.runAs(viewer) {
            Security_SBS_Registry__c registry = createRegistry(
                'EVIDENCE_VIEWER',
                1,
                true
            );
            Security_SBS_Control__c control = createControl(
                registry,
                'SBS-ACS-004',
                new List<String>{ 'permission_risk' },
                1
            );
            Security_Scan__c scan = createScan('EVIDENCE-VIEWER', registry, 1);
            Security_Finding__c finding = buildFinding(
                scan,
                'permission_risk',
                'permissionrisk.high:viewer',
                'Viewer retained finding'
            );
            SecurityObservatoryTestAccess.insertFindings(
                new List<Security_Finding__c>{ finding }
            );
            SecurityObservatoryTestAccess.insertDetails(
                new List<Security_Scan_Detail__c>{
                    buildDetail(
                        scan,
                        'permission_risk',
                        'viewer-detail',
                        finding.FindingKey__c,
                        'Viewer Evidence User',
                        'viewer.evidence@example.test'
                    )
                }
            );
            insertOutcome(scan, control, 1);

            SecurityObservatoryController.SbsControlEvidenceContext result = SecurityObservatoryController.getSbsControlEvidence(
                scan.Id,
                control.Control_Key__c
            );
            System.assertEquals('Available', result.evidenceState);
            System.assertEquals(1, result.retainedFindingCount);
            System.assertEquals(
                'viewer.evidence@example.test',
                result.detailRows[0].username
            );
        }
    }

    private static Security_SBS_Registry__c createRegistry(
        String key,
        Integer controlCount,
        Boolean isCurrent
    ) {
        Security_SBS_Registry__c registry = new Security_SBS_Registry__c(
            Name = key,
            Registry_Key__c = key,
            Version_Label__c = key + ' v1',
            Source_Label__c = 'REQ-067 retained evidence test',
            Is_Current__c = isCurrent,
            Status__c = isCurrent ? 'Current' : 'Superseded',
            Loaded_At__c = LOADED_AT,
            Control_Count__c = controlCount,
            Mapping_Revision__c = 1
        );
        Database.insert(registry, AccessLevel.SYSTEM_MODE);
        return registry;
    }

    private static Security_SBS_Control__c createControl(
        Security_SBS_Registry__c registry,
        String controlKey,
        List<String> familyKeys,
        Integer displayOrder
    ) {
        Security_SBS_Control__c control = new Security_SBS_Control__c(
            Name = 'REQ067' + '::' + controlKey,
            Registry__c = registry.Id,
            Registry_Control_Key__c = registry.Registry_Key__c +
                '::' +
                controlKey,
            Control_Key__c = controlKey,
            Control_Title__c = 'Retained control ' + controlKey,
            Domain_Label__c = 'Access Control',
            Category_Label__c = 'Retained Evidence',
            Coverage_Status__c = SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
            Scanner_Family_Key__c = familyKeys[0],
            Scanner_Family_Keys__c = familyKeys.size() > 1
                ? String.join(familyKeys, ';')
                : null,
            Display_Order__c = displayOrder,
            Is_Active__c = true
        );
        Database.insert(control, AccessLevel.SYSTEM_MODE);
        return control;
    }

    private static Security_Scan__c createScan(
        String seed,
        Security_SBS_Registry__c registry,
        Integer findingCount
    ) {
        Security_Scan__c scan = new Security_Scan__c(
            ScanDate__c = Date.today(),
            ScanStatus__c = 'Completed',
            ScanType__c = 'Manual',
            StartedAt__c = System.now().addMinutes(-1),
            CompletedAt__c = System.now(),
            DurationMilliseconds__c = 1000,
            TotalFindings__c = findingCount,
            ErrorCount__c = 0,
            RequestedBy__c = UserInfo.getUserId(),
            CorrelationId__c = seed,
            Summary__c = 'REQ-067 retained evidence service test scan.',
            RetainUntil__c = Date.today().addDays(365),
            SBS_Enabled_For_Run__c = true,
            SBS_Overlay_Mode__c = SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
            SBS_Registry_Key__c = registry.Registry_Key__c,
            SBS_Registry_Version__c = registry.Version_Label__c,
            SBS_Registry_Loaded_At__c = registry.Loaded_At__c,
            SBS_Mapping_Revision__c = registry.Mapping_Revision__c
        );
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static Security_Finding__c buildFinding(
        Security_Scan__c scan,
        String familyKey,
        String findingKey,
        String title
    ) {
        String sourceObject = 'User';
        String category = 'User';
        if (familyKey == 'permission_risk') {
            sourceObject = 'PermissionSet';
            category = 'Permission Set';
        } else if (familyKey == 'data_exfiltration') {
            category = 'Permission Set';
        } else if (familyKey == 'oauth_tokens') {
            sourceObject = 'OAuthToken';
            category = 'OAuth';
        }

        return new Security_Finding__c(
            SecurityScan__c = scan.Id,
            ScanDate__c = scan.ScanDate__c,
            FindingKey__c = findingKey,
            Title__c = title,
            Severity__c = 'High',
            Category__c = category,
            Status__c = 'New',
            RiskScore__c = 75,
            Evidence__c = 'Sanitised retained finding evidence.',
            Recommendation__c = 'Review the retained finding manually.',
            SourceObjectApiName__c = sourceObject,
            SourceRecordName__c = title,
            ObservedAt__c = System.now(),
            SensitiveDataRedacted__c = true,
            RetainUntil__c = scan.RetainUntil__c
        );
    }

    private static Security_Scan_Detail__c buildDetail(
        Security_Scan__c scan,
        String familyKey,
        String detailKey,
        String findingKey,
        String affectedName,
        String username
    ) {
        String metricKey;
        String sourceObject = 'User';
        String sourceName = affectedName;
        String detailType = 'Affected user';
        String permissionSource;
        String apiType;
        if (familyKey == 'api_access') {
            metricKey = 'api_access.non_integration_user_count';
            permissionSource = 'Profile';
            apiType = 'API Enabled';
        } else if (familyKey == 'permission_risk') {
            metricKey = 'permission_risk.high_risk_grant_count';
            sourceObject = 'PermissionSetAssignment';
            sourceName = 'High Risk Permission Set';
            permissionSource = 'Permission Set';
            detailType = 'High-risk permission grant';
        } else if (familyKey == 'data_exfiltration') {
            metricKey = 'data_exfiltration.view_all_data_count';
            permissionSource = 'Permission Set';
            detailType = 'Data exposure permission grant';
        } else if (familyKey == 'oauth_tokens') {
            metricKey = 'oauth.inactive_user_authorization_count';
            sourceObject = 'OAuthToken';
            sourceName = 'Retained OAuth Application';
            detailType = 'Inactive User OAuth Authorisation';
        } else {
            metricKey = familyKey + '.retained_detail';
        }

        return new Security_Scan_Detail__c(
            SecurityScan__c = scan.Id,
            DetailKey__c = detailKey,
            Section__c = 'REQ-067 evidence',
            MetricKey__c = metricKey,
            FindingKey__c = findingKey,
            DetailType__c = detailType,
            SubjectName__c = affectedName,
            SubjectUsername__c = username,
            UserActive__c = familyKey == 'oauth_tokens' ? false : true,
            ProfileName__c = 'Retained Profile',
            UserType__c = 'Standard',
            SourceObjectApiName__c = sourceObject,
            SourceRecordName__c = sourceName,
            Status__c = familyKey == 'oauth_tokens'
                ? 'Inactive user authorisation'
                : 'Review required',
            LastObservedAt__c = System.now(),
            Application__c = familyKey == 'oauth_tokens'
                ? 'Retained OAuth Application'
                : 'Retained risk reason',
            LoginType__c = permissionSource,
            ApiType__c = apiType,
            RiskLevel__c = 'High',
            Evidence__c = 'Sanitised retained item evidence.',
            Recommendation__c = 'Review retained evidence manually.',
            SensitiveDataRedacted__c = true,
            RetainUntil__c = scan.RetainUntil__c
        );
    }

    private static Security_Scan_Detail__c projectedDetailFixture(
        Security_Scan__c scan,
        String familyKey,
        String detailKey,
        String findingKey,
        String detailType,
        String affectedName,
        String username,
        String evidence,
        Datetime observedAt
    ) {
        Security_Scan_Detail__c detail = buildDetail(
            scan,
            familyKey,
            detailKey,
            findingKey,
            affectedName,
            username
        );
        detail.ScannerFamilyKey__c = familyKey;
        detail.Evidence_Type__c = 'Observed';
        detail.DetailType__c = detailType;
        detail.Section__c = 'Projected evidence regression';
        detail.SourceObjectApiName__c = 'User';
        detail.SourceRecordName__c = affectedName;
        detail.SourceRecordId__c = detailKey + '-source';
        detail.Application__c = 'Projected regression application';
        detail.ApiType__c = familyKey == 'api_access' ? 'Profile' : null;
        detail.LoginType__c = familyKey == 'permission_risk' ||
            familyKey == 'data_exfiltration'
            ? 'Profile'
            : null;
        detail.Status__c = 'Review required';
        detail.RiskLevel__c = 'High';
        detail.LastObservedAt__c = observedAt;
        detail.Evidence__c = evidence;
        detail.Recommendation__c = 'Hidden recommendation variation';
        detail.SBS_Coverage_Status__c = 'Partial Evidence';
        detail.SensitiveDataRedacted__c = true;
        return detail;
    }

    private static void insertOutcome(
        Security_Scan__c scan,
        Security_SBS_Control__c control,
        Integer findingCount
    ) {
        Security_Scan_Detail__c outcome = new Security_Scan_Detail__c(
            SecurityScan__c = scan.Id,
            DetailKey__c = 'sbs-control-outcome:' +
                String.valueOf(scan.Id) +
                ':' +
                control.Control_Key__c,
            Section__c = 'SBS Control Outcomes',
            MetricKey__c = control.Control_Key__c,
            DetailType__c = 'sbs_control_outcome',
            Status__c = findingCount > 0
                ? 'Risk evidence'
                : 'No risk evidence surfaced',
            Count__c = findingCount,
            SBS_Coverage_Status__c = control.Coverage_Status__c,
            Evidence__c = 'Retained aggregate control outcome.',
            SensitiveDataRedacted__c = true,
            LastObservedAt__c = System.now(),
            RetainUntil__c = scan.RetainUntil__c
        );
        SecurityObservatoryTestAccess.insertDetails(
            new List<Security_Scan_Detail__c>{ outcome }
        );
    }

    private static void insertObservedFamilyMetric(
        Id scanId,
        String familyKey
    ) {
        String metricKey;
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        ) {
            if (entry.familyKey == familyKey) {
                metricKey = entry.expectedMetricKeys[0];
                break;
            }
        }
        System.assertNotEquals(null, metricKey);
        SecurityObservatoryTestAccess.insertRecord(
            new Security_Metric__c(
                SecurityScan__c = scanId,
                ScanDate__c = Date.today(),
                Section__c = 'Licences',
                MetricKey__c = metricKey,
                MetricLabel__c = 'Retained family evidence',
                MetricType__c = 'Count',
                NumberValue__c = 1,
                Severity__c = 'Info',
                DisplayOrder__c = 1,
                Evidence__c = 'Sanitised retained family evidence.',
                Recommendation__c = 'Review retained family evidence.'
            )
        );
    }

    private static String leftPad(Integer value, Integer length) {
        String output = String.valueOf(value);
        while (output.length() < length) {
            output = '0' + output;
        }
        return output;
    }
}
