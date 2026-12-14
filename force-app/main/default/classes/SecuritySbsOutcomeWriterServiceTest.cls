@IsTest
private class SecuritySbsOutcomeWriterServiceTest {
    private static final Datetime LOADED_AT = Datetime.newInstanceGmt(
        2026,
        6,
        29,
        17,
        0,
        0
    );

    private class FindingFixture {
        String familyKey;
        String findingKey;
        String sourceObject;
        String category;

        FindingFixture(
            String familyKey,
            String findingKey,
            String sourceObject,
            String category
        ) {
            this.familyKey = familyKey;
            this.findingKey = findingKey;
            this.sourceObject = sourceObject;
            this.category = category;
        }
    }

    @IsTest
    static void nativeOnlyAndUnsafeStampScansCreateNoRows() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsControlOutcomeWriterService.persistForScan(null);

            Security_Scan__c nativeScan = createScan(
                'SBS-OUTCOME-NATIVE',
                false,
                SecuritySbsScanStampService.OVERLAY_MODE_NATIVE_ONLY,
                null,
                null,
                null
            );
            Security_Scan__c missingStampScan = createScan(
                'SBS-OUTCOME-MISSING-STAMP',
                true,
                SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
                null,
                'SBS Outcome v1',
                LOADED_AT
            );
            Security_Scan__c unsafeStampScan = createScan(
                'SBS-OUTCOME-UNSAFE-STAMP',
                true,
                SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
                'SBS_OUTCOME_authorization',
                'SBS Outcome v1',
                LOADED_AT
            );

            SecuritySbsControlOutcomeWriterService.persistForScan(
                nativeScan.Id
            );
            SecuritySbsControlOutcomeWriterService.persistForScan(
                missingStampScan.Id
            );
            SecuritySbsControlOutcomeWriterService.persistForScan(
                unsafeStampScan.Id
            );

            System.assertEquals(0, countOutcomeRows(nativeScan.Id));
            System.assertEquals(0, countOutcomeRows(missingStampScan.Id));
            System.assertEquals(0, countOutcomeRows(unsafeStampScan.Id));
        }
    }

    @IsTest
    static void deletedMissingAndUnusualControlStatesStaySafe() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_Scan__c deletedScan = createScan(
                'SBS-OUTCOME-DELETED',
                false,
                SecuritySbsScanStampService.OVERLAY_MODE_NATIVE_ONLY,
                null,
                null,
                null
            );
            Id deletedScanId = deletedScan.Id;
            Database.delete(deletedScan, AccessLevel.SYSTEM_MODE);
            Security_SBS_Registry__c emptyRegistry = createRegistry(
                'SBS_OUTCOME_EMPTY',
                'SBS   Outcome v1',
                true,
                'Current',
                LOADED_AT,
                0
            );
            Security_SBS_Registry__c unsafeControlRegistry = createRegistry(
                'SBS_OUTCOME_UNSAFE_CONTROL',
                'SBS Outcome v1',
                false,
                'Superseded',
                LOADED_AT.addMinutes(1),
                4
            );
            Database.insert(
                new List<Security_SBS_Registry__c>{
                    emptyRegistry,
                    unsafeControlRegistry
                },
                AccessLevel.SYSTEM_MODE
            );
            Database.insert(
                new List<Security_SBS_Control__c>{
                    buildControl(
                        unsafeControlRegistry.Id,
                        'SBS_OUTCOME_UNSAFE_CONTROL::SPACE',
                        'SBS BAD',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        1,
                        true
                    ),
                    buildControl(
                        unsafeControlRegistry.Id,
                        'SBS_OUTCOME_UNSAFE_CONTROL::SLASH',
                        'SBS/SLASH',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        2,
                        true
                    ),
                    buildControl(
                        unsafeControlRegistry.Id,
                        'SBS_OUTCOME_UNSAFE_CONTROL::ODD',
                        'SBS(ODD)#KEY',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        3,
                        true
                    ),
                    buildControl(
                        unsafeControlRegistry.Id,
                        'SBS_OUTCOME_UNSAFE_CONTROL::SECRET',
                        'secret raw control key',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        4,
                        true
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c missingRegistryScan = createScan(
                'SBS-OUTCOME-MISSING-REGISTRY',
                true,
                SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
                'SBS_OUTCOME_MISSING',
                'SBS Outcome v1',
                LOADED_AT
            );
            Security_Scan__c emptyRegistryScan = createStampedOverlayScan(
                'SBS-OUTCOME-EMPTY-REGISTRY',
                emptyRegistry
            );
            Security_Scan__c unsafeControlScan = createStampedOverlayScan(
                'SBS-OUTCOME-UNSAFE-CONTROL',
                unsafeControlRegistry
            );

            SecuritySbsControlOutcomeWriterService.persistForScan(
                deletedScanId
            );
            SecuritySbsControlOutcomeWriterService.persistForScan(
                missingRegistryScan.Id
            );
            SecuritySbsControlOutcomeWriterService.persistForScan(
                emptyRegistryScan.Id
            );
            SecuritySbsControlOutcomeWriterService.persistForScan(
                unsafeControlScan.Id
            );

            System.assertEquals(0, countOutcomeRows(deletedScanId));
            System.assertEquals(0, countOutcomeRows(missingRegistryScan.Id));
            System.assertEquals(0, countOutcomeRows(emptyRegistryScan.Id));
            Map<String, Security_Scan_Detail__c> rowsByControlId = outcomeRowsByControlId(
                unsafeControlScan.Id
            );
            System.assertEquals(4, rowsByControlId.size());
            assertOutcomeShape(
                rowsByControlId.get('SBS BAD'),
                unsafeControlScan,
                'SBS BAD',
                SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR,
                null
            );
            assertOutcomeShape(
                rowsByControlId.get('SBS/SLASH'),
                unsafeControlScan,
                'SBS/SLASH',
                SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR,
                null
            );
            assertOutcomeShape(
                rowsByControlId.get('SBS(ODD)#KEY'),
                unsafeControlScan,
                'SBS(ODD)#KEY',
                SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR,
                null
            );
            String hashedControlKey = findRowKeyStartingWith(
                rowsByControlId,
                'sbs_control_key_sha256_'
            );
            assertOutcomeShape(
                rowsByControlId.get(hashedControlKey),
                unsafeControlScan,
                hashedControlKey,
                SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR,
                null
            );
            assertRowTextIsSafe(rowsByControlId.values());
        }
    }

    @IsTest
    static void overlayScanWritesDedupedControlOutcomesAndIsIdempotent() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_OUTCOME_MAIN',
                'SBS Outcome v1',
                true,
                'Current',
                LOADED_AT,
                7
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                new List<Security_SBS_Control__c>{
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_MAIN::RISK_A',
                        'SBS-RISK-A',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        1,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_MAIN::RISK_A_DUPLICATE',
                        'SBS-RISK-A',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        2,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_MAIN::ZERO',
                        'SBS-ZERO',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'health_check',
                        3,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_MAIN::ERROR',
                        'SBS-ERROR',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                        'oauth_tokens',
                        4,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_MAIN::NOT_COVERED',
                        'SBS-NOT-COVERED',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED,
                        'permission_risk',
                        5,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_MAIN::NO_MAP',
                        'SBS-NO-MAP',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        null,
                        6,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_MAIN::NOT_EVALUATED',
                        'SBS-NOT-EVALUATED',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED,
                        'setup_audit',
                        7,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_MAIN::INACTIVE',
                        'SBS-INACTIVE',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        8,
                        false
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-OUTCOME-MAIN',
                registry
            );
            insertMetric(scan.Id, 'connected_apps.total_count', 1);
            insertMetric(scan.Id, 'healthcheck.risk_count', 0);
            insertFindings(
                scan,
                new List<String>{
                    'connected_apps.risk:001',
                    'connected_apps.risk:002'
                }
            );
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{
                    'connected_apps',
                    'health_check',
                    'oauth_tokens'
                },
                new List<String>{ 'oauth_tokens' }
            );

            SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);
            SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);

            Map<String, Security_Scan_Detail__c> rowsByControlId = outcomeRowsByControlId(
                scan.Id
            );
            System.assertEquals(6, rowsByControlId.size());
            System.assertEquals(
                false,
                rowsByControlId.containsKey('SBS-INACTIVE')
            );

            Security_Scan_Detail__c risk = rowsByControlId.get('SBS-RISK-A');
            assertOutcomeShape(
                risk,
                scan,
                'SBS-RISK-A',
                SecuritySbsControlOutcomeWriterService.STATUS_RISK_EVIDENCE,
                null
            );
            System.assertEquals(2, risk.Count__c);
            System.assertEquals('connected_apps.risk:001', risk.FindingKey__c);

            assertOutcomeShape(
                rowsByControlId.get('SBS-ZERO'),
                scan,
                'SBS-ZERO',
                SecuritySbsControlOutcomeWriterService.STATUS_NO_RISK_EVIDENCE,
                null
            );
            assertOutcomeShape(
                rowsByControlId.get('SBS-ERROR'),
                scan,
                'SBS-ERROR',
                SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR,
                null
            );
            assertOutcomeShape(
                rowsByControlId.get('SBS-NOT-COVERED'),
                scan,
                'SBS-NOT-COVERED',
                SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED,
                null
            );
            assertOutcomeShape(
                rowsByControlId.get('SBS-NO-MAP'),
                scan,
                'SBS-NO-MAP',
                SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED,
                null
            );
            assertOutcomeShape(
                rowsByControlId.get('SBS-NOT-EVALUATED'),
                scan,
                'SBS-NOT-EVALUATED',
                SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED,
                null
            );

            System.assertEquals(
                catalogueSize(),
                countFamilyStatusRows(scan.Id)
            );
            assertRowTextIsSafe(rowsByControlId.values());
        }
    }

    @IsTest
    static void observedFamilyWithoutFindingsMapsToNoRiskEvidence() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_OUTCOME_OBSERVED_NO_FINDINGS',
                'SBS Outcome v1',
                true,
                'Current',
                LOADED_AT,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(
                    registry.Id,
                    'SBS_OUTCOME_OBSERVED_NO_FINDINGS::CONNECTED',
                    'SBS-OBSERVED-NO-FINDINGS',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                    'connected_apps',
                    1,
                    true
                ),
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-OUTCOME-OBSERVED-NO-FINDINGS',
                registry
            );
            insertMetric(scan.Id, 'connected_apps.total_count', 3);
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'connected_apps' },
                new List<String>()
            );

            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                familyStatusRow(scan.Id, 'connected_apps').Status__c
            );
            SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);

            Security_Scan_Detail__c outcome = outcomeRowsByControlId(scan.Id)
                .get('SBS-OBSERVED-NO-FINDINGS');
            assertOutcomeShape(
                outcome,
                scan,
                'SBS-OBSERVED-NO-FINDINGS',
                SecuritySbsControlOutcomeWriterService.STATUS_NO_RISK_EVIDENCE,
                null
            );
            System.assertEquals(0, outcome.Count__c);
            System.assertEquals(null, outcome.FindingKey__c);
        }
    }

    @IsTest
    static void partialEvidenceRetentionDepthPersistsNoRiskForUsableZeroFindingEvidence() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_OUTCOME_PARTIAL_RETENTION_DEPTH',
                'SBS Outcome v1',
                true,
                'Current',
                LOADED_AT,
                2
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                new List<Security_SBS_Control__c>{
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_PARTIAL_RETENTION_DEPTH::OBSERVED',
                        'SBS-PARTIAL-OBSERVED',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                        'named_credentials',
                        1,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_PARTIAL_RETENTION_DEPTH::ZERO',
                        'SBS-PARTIAL-ZERO-OBSERVED',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                        'site_exposure',
                        2,
                        true
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-OUTCOME-PARTIAL-RETENTION-DEPTH',
                registry
            );
            insertFamilyStatusDetail(
                scan,
                'named_credentials',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN,
                0
            );
            insertFamilyStatusDetail(
                scan,
                'site_exposure',
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN,
                0
            );

            SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);

            Map<String, Security_Scan_Detail__c> outcomesByControl = outcomeRowsByControlId(
                scan.Id
            );
            for (
                String controlKey : new List<String>{
                    'SBS-PARTIAL-OBSERVED',
                    'SBS-PARTIAL-ZERO-OBSERVED'
                }
            ) {
                Security_Scan_Detail__c outcome = outcomesByControl.get(
                    controlKey
                );
                assertOutcomeShape(
                    outcome,
                    scan,
                    controlKey,
                    SecuritySbsControlOutcomeWriterService.STATUS_NO_RISK_EVIDENCE,
                    null
                );
                System.assertEquals(0, outcome.Count__c);
                System.assertEquals(null, outcome.FindingKey__c);
            }
        }
    }

    @IsTest
    static void siteSourceGapDegradesOutcomeDespiteSuccessfulNetworkEvidence() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_OUTCOME_SITE_PARTIAL',
                'SBS Outcome v1',
                true,
                'Current',
                LOADED_AT,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(
                    registry.Id,
                    'SBS_OUTCOME_SITE_PARTIAL::SITE',
                    'SBS-SITE-PARTIAL',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                    'site_exposure',
                    1,
                    true
                ),
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-OUTCOME-SITE-PARTIAL',
                registry
            );
            SiteExposureScanner.ExposureData data = new SiteExposureScanner.ExposureData();
            data.siteAcquisitionSucceeded = false;
            data.siteCoverageReasonCode = 'source_query_failed';
            SiteExposureScanner.NetworkRecord network = new SiteExposureScanner.NetworkRecord();
            network.networkId = '0DB000000000081AAA';
            network.name = 'Available Experience Network';
            network.status = 'Active';
            network.urlPathPrefix = '/available';
            data.networks.add(network);
            SiteExposureScanner.testExposureData = data;

            try {
                SiteExposureScanner.scan(scan.Id);
                SecurityFamilyStatusPersistService.persistForScan(
                    scan.Id,
                    new List<String>{ 'site_exposure' },
                    new List<String>()
                );

                Security_Scan_Detail__c family = familyStatusRow(
                    scan.Id,
                    'site_exposure'
                );
                System.assertEquals(
                    SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                    family.Status__c
                );
                System.assertEquals('source_query_failed', family.ApiType__c);

                SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);
                Security_Scan_Detail__c outcome = outcomeRowsByControlId(
                        scan.Id
                    )
                    .get('SBS-SITE-PARTIAL');
                assertOutcomeShape(
                    outcome,
                    scan,
                    'SBS-SITE-PARTIAL',
                    SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR,
                    null
                );
                System.assertEquals(
                    1,
                    outcome.Count__c,
                    'The successful Network finding remains retained but cannot hide failed Site acquisition.'
                );
                System.assertNotEquals(null, outcome.FindingKey__c);
            } finally {
                SiteExposureScanner.testExposureData = null;
            }
        }
    }

    @IsTest
    static void sourceVisibilityTurnsOnlyNoRiskIntoNotAssessedAndPreservesRisk() {
        SecuritySbsControlOutcomeWriterService.ControlMapping mapping = new SecuritySbsControlOutcomeWriterService.ControlMapping();
        mapping.orderedFamilyKeys.add('connected_apps');
        mapping.coverageStatus = SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED;
        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status = new SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus();
        status.familyKey = 'connected_apps';
        status.evidenceState = SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED;
        status.safeReasonCode = 'source_visibility_limited';
        Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statuses = new Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus>{
            'connected_apps' => status
        };

        SecuritySbsControlOutcomeWriterService.Outcome noFindingOutcome = SecuritySbsControlOutcomeWriterService.deriveOutcome(
            mapping,
            statuses,
            new Map<String, SecuritySbsControlOutcomeWriterService.FindingRollup>()
        );
        System.assertEquals(
            SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED,
            noFindingOutcome.status
        );

        status.evidenceState = SecurityScannerFamilyEvidenceService.STATE_OBSERVED;
        Map<String, SecuritySbsControlOutcomeWriterService.FindingRollup> findings = new Map<String, SecuritySbsControlOutcomeWriterService.FindingRollup>{
            'connected_apps' => findingRollup(
                new List<SecuritySbsControlOutcomeWriterService.FindingEvidence>{
                    new SecuritySbsControlOutcomeWriterService.FindingEvidence('finding-1', 'connected-app-risk')
                }
            )
        };
        SecuritySbsControlOutcomeWriterService.Outcome positiveOutcome = SecuritySbsControlOutcomeWriterService.deriveOutcome(
            mapping,
            statuses,
            findings
        );
        System.assertEquals(
            SecuritySbsControlOutcomeWriterService.STATUS_RISK_EVIDENCE,
            positiveOutcome.status
        );
        System.assertEquals(1, positiveOutcome.countValue);

        status.evidenceState = SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE;
        status.safeReasonCode = 'capacity_truncated';
        SecuritySbsControlOutcomeWriterService.Outcome incompleteOutcome = SecuritySbsControlOutcomeWriterService.deriveOutcome(
            mapping,
            statuses,
            new Map<String, SecuritySbsControlOutcomeWriterService.FindingRollup>()
        );
        System.assertEquals(
            SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR,
            incompleteOutcome.status
        );
    }

    @IsTest
    static void retentionDepthReasonProducesNotAssessedInsteadOfUnknown() {
        SecuritySbsControlOutcomeWriterService.ControlMapping mapping = new SecuritySbsControlOutcomeWriterService.ControlMapping();
        mapping.orderedFamilyKeys.add('connected_apps');
        mapping.coverageStatus = SecuritySbsRegistryInventoryService.COVERAGE_STATUS_EXTENDED_CHECK;
        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status = new SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus();
        status.familyKey = 'connected_apps';
        status.evidenceState = SecurityScannerFamilyEvidenceService.STATE_OBSERVED;
        status.safeReasonCode = SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN;

        SecuritySbsControlOutcomeWriterService.Outcome outcome = SecuritySbsControlOutcomeWriterService.deriveOutcome(
            mapping,
            new Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus>{
                'connected_apps' => status
            },
            new Map<String, SecuritySbsControlOutcomeWriterService.FindingRollup>()
        );

        System.assertEquals(
            SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED,
            outcome.status
        );
        System.assertEquals(0, outcome.countValue);
        System.assertEquals(
            SecuritySbsXmlParserService.MAX_CONTROL_COUNT,
            SecuritySbsControlOutcomeWriterService.MAX_CONTROL_COUNT
        );
    }

    @IsTest
    static void mappedFamilyNoFindingTruthTableIsExhaustive() {
        List<String> familyKeys = new List<String>{
            'connected_apps',
            'health_check'
        };
        List<String> recognisedStates = SecurityScannerFamilyEvidenceService.getSafeEvidenceStates();

        for (String firstState : recognisedStates) {
            for (String secondState : recognisedStates) {
                Map<String, String> statesByFamily = new Map<String, String>{
                    'connected_apps' => firstState,
                    'health_check' => secondState
                };
                SecuritySbsControlOutcomeWriterService.Outcome outcome = SecuritySbsControlOutcomeWriterService.resolveMappedFamilyOutcome(
                    familyKeys,
                    statesByFamily,
                    new Map<String, SecuritySbsControlOutcomeWriterService.FindingRollup>()
                );
                System.assertEquals(
                    expectedNoFindingOutcome(firstState, secondState),
                    outcome.status,
                    'Unexpected outcome for ' + firstState + ' + ' + secondState
                );
                System.assertEquals(0, outcome.countValue);
                System.assertEquals(null, outcome.findingKey);
            }
        }

        assertResolvedOutcome(
            new List<String>{ 'connected_apps' },
            new Map<String, String>{
                'connected_apps' => SecurityScannerFamilyEvidenceService.STATE_OBSERVED
            },
            SecuritySbsControlOutcomeWriterService.STATUS_NO_RISK_EVIDENCE
        );
        assertResolvedOutcome(
            new List<String>{ 'connected_apps' },
            new Map<String, String>{
                'connected_apps' => SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED
            },
            SecuritySbsControlOutcomeWriterService.STATUS_NO_RISK_EVIDENCE
        );
        assertResolvedOutcome(
            familyKeys,
            new Map<String, String>{
                'connected_apps' => SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'health_check' => SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED
            },
            SecuritySbsControlOutcomeWriterService.STATUS_NO_RISK_EVIDENCE
        );
        assertResolvedOutcome(
            familyKeys,
            new Map<String, String>{
                'connected_apps' => SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'health_check' => SecurityScannerFamilyEvidenceService.STATE_OBSERVED
            },
            SecuritySbsControlOutcomeWriterService.STATUS_NO_RISK_EVIDENCE
        );
        assertResolvedOutcome(
            familyKeys,
            new Map<String, String>{
                'connected_apps' => SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                'health_check' => SecurityScannerFamilyEvidenceService.STATE_OBSERVED
            },
            SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR
        );
        assertResolvedOutcome(
            familyKeys,
            new Map<String, String>{
                'connected_apps' => SecurityScannerFamilyEvidenceService.STATE_SKIPPED,
                'health_check' => SecurityScannerFamilyEvidenceService.STATE_OBSERVED
            },
            SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED
        );
        assertResolvedOutcome(
            familyKeys,
            new Map<String, String>{
                'connected_apps' => SecurityScannerFamilyEvidenceService.STATE_SKIPPED,
                'health_check' => SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED
            },
            SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED
        );
        assertResolvedOutcome(
            familyKeys,
            new Map<String, String>{
                'connected_apps' => ' OBSERVED ',
                'health_check' => 'zero-observed'
            },
            SecuritySbsControlOutcomeWriterService.STATUS_NO_RISK_EVIDENCE
        );
        assertResolvedOutcome(
            familyKeys,
            new Map<String, String>{
                'connected_apps' => SecurityScannerFamilyEvidenceService.STATE_OBSERVED
            },
            SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR
        );
        assertResolvedOutcome(
            familyKeys,
            new Map<String, String>{
                'connected_apps' => 'invalid_state',
                'health_check' => SecurityScannerFamilyEvidenceService.STATE_OBSERVED
            },
            SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR
        );
        assertResolvedOutcome(
            new List<String>(),
            new Map<String, String>(),
            SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED
        );
    }

    @IsTest
    static void mappedFamilyFindingTruthTableRetainsFindingEvidence() {
        List<String> familyKeys = new List<String>{ 'permission_risk' };
        Map<String, SecuritySbsControlOutcomeWriterService.FindingRollup> findingsByFamily = new Map<String, SecuritySbsControlOutcomeWriterService.FindingRollup>{
            'permission_risk' => findingRollup(
                new List<SecuritySbsControlOutcomeWriterService.FindingEvidence>{
                    new SecuritySbsControlOutcomeWriterService.FindingEvidence(
                        'finding-permission-risk',
                        'permissionrisk.high:retained'
                    )
                }
            )
        };

        for (
            String familyState : SecurityScannerFamilyEvidenceService.getSafeEvidenceStates()
        ) {
            SecuritySbsControlOutcomeWriterService.Outcome outcome = SecuritySbsControlOutcomeWriterService.resolveMappedFamilyOutcome(
                familyKeys,
                new Map<String, String>{ 'permission_risk' => familyState },
                findingsByFamily
            );
            String expectedStatus = isSuccessfulResolverState(familyState)
                ? SecuritySbsControlOutcomeWriterService.STATUS_RISK_EVIDENCE
                : (familyState ==
                      SecurityScannerFamilyEvidenceService.STATE_SKIPPED
                      ? SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED
                      : SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR);
            System.assertEquals(
                expectedStatus,
                outcome.status,
                'Unexpected finding outcome for ' + familyState
            );
            System.assertEquals(1, outcome.countValue);
            System.assertEquals(
                'permissionrisk.high:retained',
                outcome.findingKey
            );
        }

        SecuritySbsControlOutcomeWriterService.Outcome invalidOutcome = SecuritySbsControlOutcomeWriterService.resolveMappedFamilyOutcome(
            familyKeys,
            new Map<String, String>{
                'permission_risk' => 'hostile-invalid-state'
            },
            findingsByFamily
        );
        System.assertEquals(
            SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR,
            invalidOutcome.status
        );
        System.assertEquals(1, invalidOutcome.countValue);
        System.assertEquals(
            'permissionrisk.high:retained',
            invalidOutcome.findingKey
        );
    }

    @IsTest
    static void mappedFamilyFailureWinsWhileFindingsRemainDeduplicated() {
        List<String> familyKeys = new List<String>{
            'permission_risk',
            'data_exfiltration'
        };
        Map<String, String> statesByFamily = new Map<String, String>{
            'permission_risk' => SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
            'data_exfiltration' => SecurityScannerFamilyEvidenceService.STATE_SKIPPED
        };
        Map<String, SecuritySbsControlOutcomeWriterService.FindingRollup> findingsByFamily = new Map<String, SecuritySbsControlOutcomeWriterService.FindingRollup>();
        findingsByFamily.put(
            'permission_risk',
            findingRollup(
                new List<SecuritySbsControlOutcomeWriterService.FindingEvidence>{
                    new SecuritySbsControlOutcomeWriterService.FindingEvidence(
                        'finding-duplicate',
                        'permissionrisk.high:first'
                    ),
                    new SecuritySbsControlOutcomeWriterService.FindingEvidence(
                        'finding-permission-only',
                        'permissionrisk.high:second'
                    )
                }
            )
        );
        findingsByFamily.put(
            'data_exfiltration',
            findingRollup(
                new List<SecuritySbsControlOutcomeWriterService.FindingEvidence>{
                    new SecuritySbsControlOutcomeWriterService.FindingEvidence(
                        'finding-duplicate',
                        'permissionrisk.high:first'
                    ),
                    new SecuritySbsControlOutcomeWriterService.FindingEvidence(
                        'finding-data-only',
                        'dataexfiltration.high:first'
                    )
                }
            )
        );

        Integer queriesBefore = Limits.getQueries();
        Integer dmlBefore = Limits.getDmlStatements();
        Integer calloutsBefore = Limits.getCallouts();
        Integer queueablesBefore = Limits.getQueueableJobs();
        Integer futuresBefore = Limits.getFutureCalls();
        SecuritySbsControlOutcomeWriterService.Outcome outcome = SecuritySbsControlOutcomeWriterService.resolveMappedFamilyOutcome(
            familyKeys,
            statesByFamily,
            findingsByFamily
        );
        Integer queriesAfter = Limits.getQueries();
        Integer dmlAfter = Limits.getDmlStatements();
        Integer calloutsAfter = Limits.getCallouts();
        Integer queueablesAfter = Limits.getQueueableJobs();
        Integer futuresAfter = Limits.getFutureCalls();

        System.assertEquals(
            SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR,
            outcome.status
        );
        System.assertEquals(3, outcome.countValue);
        System.assertEquals('permissionrisk.high:first', outcome.findingKey);
        System.assertEquals(queriesBefore, queriesAfter);
        System.assertEquals(dmlBefore, dmlAfter);
        System.assertEquals(calloutsBefore, calloutsAfter);
        System.assertEquals(queueablesBefore, queueablesAfter);
        System.assertEquals(futuresBefore, futuresAfter);

        SecuritySbsControlOutcomeWriterService.Outcome repeated = SecuritySbsControlOutcomeWriterService.resolveMappedFamilyOutcome(
            familyKeys,
            statesByFamily,
            findingsByFamily
        );
        System.assertEquals(outcome.status, repeated.status);
        System.assertEquals(outcome.countValue, repeated.countValue);
        System.assertEquals(outcome.findingKey, repeated.findingKey);
        System.assertEquals(
            false,
            outcome.findingKey.contains('finding-duplicate')
        );
        System.assertEquals(
            false,
            outcome.findingKey.toLowerCase().contains('exception')
        );
    }

    @IsTest
    static void findingsAcrossScannerFamiliesMapToRiskOutcomeRows() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_OUTCOME_FAMILIES',
                'SBS Outcome v1',
                true,
                'Current',
                LOADED_AT,
                20
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            List<FindingFixture> fixtures = new List<FindingFixture>{
                new FindingFixture(
                    'oauth_tokens',
                    'oauth.inactive_user_authorized_user:001',
                    'OAuthToken',
                    'OAuth'
                ),
                new FindingFixture(
                    'connected_apps',
                    'connected_apps.client:001',
                    'ConnectedApplication',
                    'Connected App'
                ),
                new FindingFixture(
                    'user_security',
                    'users.inactive_admin:001',
                    'User',
                    'User'
                ),
                new FindingFixture(
                    'auth_sessions',
                    'sessions.long_lived:001',
                    'AuthSession',
                    'Session'
                ),
                new FindingFixture(
                    'login_history',
                    'logins.suspicious:001',
                    'LoginHistory',
                    'Login'
                ),
                new FindingFixture(
                    'identity_policy_drift',
                    'identity.broad_login_risk_review:001',
                    'User',
                    'User'
                ),
                new FindingFixture(
                    'login_access',
                    'loginaccess.active_grants_review:001',
                    'UserLogin',
                    'User'
                ),
                new FindingFixture(
                    'health_check',
                    'healthcheck.risk:001',
                    'SecurityHealthCheck',
                    'Health Check'
                ),
                new FindingFixture(
                    'certificates',
                    'certificate.expiring:001',
                    'Certificate',
                    'Certificate'
                ),
                new FindingFixture(
                    'named_credentials',
                    'namedcredential.missing_principal:001',
                    'NamedCredential',
                    'Named Credential'
                ),
                new FindingFixture(
                    'site_exposure',
                    'site.guest:001',
                    'Site',
                    'Experience Cloud'
                ),
                new FindingFixture(
                    'api_access',
                    'apiaccess.integration:001',
                    'User',
                    'Integration'
                ),
                new FindingFixture(
                    'external_endpoints',
                    'externalendpoints.unmanaged:001',
                    'ExternalEndpoint',
                    'Integration'
                ),
                new FindingFixture(
                    'setup_audit',
                    'setupaudit.visibility_limited:001',
                    'SetupAuditTrail',
                    'Other'
                ),
                new FindingFixture(
                    'data_exfiltration',
                    'dataexfiltration.profile_source_coverage_limited:001',
                    'Profile',
                    'Permission Set'
                ),
                new FindingFixture(
                    'permission_set_licences',
                    'licenceposture.low_available:001',
                    'PermissionSetLicense',
                    'Permission Set'
                ),
                new FindingFixture(
                    'permission_risk',
                    'permissionrisk.high:001',
                    'PermissionSet',
                    'Permission Set'
                ),
                new FindingFixture(
                    'package_licences',
                    'packagelicences.assigned:001',
                    'PackageLicense',
                    'Other'
                ),
                new FindingFixture(
                    'salesforce_user_licences',
                    'salesforceuserlicences.assigned:001',
                    'UserLicense',
                    'User'
                )
            };

            List<Security_SBS_Control__c> controls = new List<Security_SBS_Control__c>();
            Integer displayOrder = 1;
            for (FindingFixture fixture : fixtures) {
                controls.add(
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_FAMILIES::' + fixture.familyKey,
                        controlIdForFamily(fixture.familyKey),
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        fixture.familyKey,
                        displayOrder,
                        true
                    )
                );
                displayOrder++;
            }
            Database.insert(controls, AccessLevel.SYSTEM_MODE);
            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-OUTCOME-FAMILIES',
                registry
            );
            insertDetailedFindings(scan, fixtures);
            Map<String, String> persistedFamilyByFindingKey = new Map<String, String>();
            for (Security_Finding__c retainedFinding : [
                SELECT FindingKey__c, ScannerFamilyKey__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                persistedFamilyByFindingKey.put(
                    retainedFinding.FindingKey__c,
                    retainedFinding.ScannerFamilyKey__c
                );
            }
            for (FindingFixture fixture : fixtures) {
                System.assertEquals(
                    fixture.familyKey,
                    persistedFamilyByFindingKey.get(fixture.findingKey),
                    'The outcome writer must consume insert-time persisted attribution.'
                );
            }
            List<String> healthyFamilyKeys = new List<String>();
            for (FindingFixture fixture : fixtures) {
                healthyFamilyKeys.add(fixture.familyKey);
            }
            persistHealthyFamilyStatuses(scan.Id, healthyFamilyKeys);

            SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);

            Map<String, Security_Scan_Detail__c> rowsByControlId = outcomeRowsByControlId(
                scan.Id
            );
            System.assertEquals(fixtures.size(), rowsByControlId.size());
            for (FindingFixture fixture : fixtures) {
                String controlId = controlIdForFamily(fixture.familyKey);
                Security_Scan_Detail__c row = rowsByControlId.get(controlId);
                assertOutcomeShape(
                    row,
                    scan,
                    controlId,
                    SecuritySbsControlOutcomeWriterService.STATUS_RISK_EVIDENCE,
                    null
                );
                System.assertEquals(1, row.Count__c);
                System.assertEquals(fixture.findingKey, row.FindingKey__c);
            }
            assertRowTextIsSafe(rowsByControlId.values());
        }
    }

    @IsTest
    static void familyLevelFindingFansOutToDistinctControlsDeliberately() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_OUTCOME_FANOUT',
                'SBS Outcome v1',
                true,
                'Current',
                LOADED_AT,
                2
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                new List<Security_SBS_Control__c>{
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_FANOUT::ONE',
                        'SBS-FANOUT-A',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        1,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_FANOUT::TWO',
                        'SBS-FANOUT-B',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        2,
                        true
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            Set<String> storedRegistryControlKeys = new Set<String>();
            for (Security_SBS_Control__c storedControl : [
                SELECT Registry_Control_Key__c
                FROM Security_SBS_Control__c
                WHERE Registry__c = :registry.Id
            ]) {
                storedRegistryControlKeys.add(
                    storedControl.Registry_Control_Key__c
                );
            }
            System.assertEquals(
                new Set<String>{
                    'SBS_OUTCOME_FANOUT::ONE',
                    'SBS_OUTCOME_FANOUT::TWO'
                },
                storedRegistryControlKeys
            );

            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-OUTCOME-FANOUT',
                registry
            );
            insertFindings(
                scan,
                new List<String>{ 'connected_apps.risk:fanout' }
            );
            persistHealthyFamilyStatuses(
                scan.Id,
                new List<String>{ 'connected_apps' }
            );

            SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);

            Map<String, Security_Scan_Detail__c> rowsByControlId = outcomeRowsByControlId(
                scan.Id
            );
            System.assertEquals(2, rowsByControlId.size());
            for (
                String controlId : new List<String>{
                    'SBS-FANOUT-A',
                    'SBS-FANOUT-B'
                }
            ) {
                Security_Scan_Detail__c row = rowsByControlId.get(controlId);
                assertOutcomeShape(
                    row,
                    scan,
                    controlId,
                    SecuritySbsControlOutcomeWriterService.STATUS_RISK_EVIDENCE,
                    null
                );
                System.assertEquals(1, row.Count__c);
                System.assertEquals(
                    'connected_apps.risk:fanout',
                    row.FindingKey__c
                );
            }
            assertRowTextIsSafe(rowsByControlId.values());
        }
    }

    @IsTest
    static void manualRequiredAndExtendedCheckDoNotImplyAutomatedNoRisk() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            System.assertEquals(
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED,
                SecuritySbsControlOutcomeWriterService.normaliseCoverageStatus(
                    ' manual   required '
                )
            );
            System.assertEquals(
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_EXTENDED_CHECK,
                SecuritySbsControlOutcomeWriterService.normaliseCoverageStatus(
                    'extended-check'
                )
            );
            System.assertEquals(
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED,
                SecuritySbsControlOutcomeWriterService.normaliseCoverageStatus(
                    'NOT / COVERED'
                )
            );

            Security_SBS_Registry__c registry = createRegistry(
                'SBS_OUTCOME_METHODS',
                'SBS Outcome v1',
                true,
                'Current',
                LOADED_AT,
                2
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                new List<Security_SBS_Control__c>{
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_METHODS::MANUAL',
                        'SBS-MANUAL',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED,
                        'health_check',
                        1,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_METHODS::EXTENDED',
                        'SBS-EXTENDED',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_EXTENDED_CHECK,
                        'health_check',
                        2,
                        true
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-OUTCOME-METHODS',
                registry
            );
            insertMetric(scan.Id, 'healthcheck.risk_count', 0);
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'health_check' },
                new List<String>()
            );

            SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);

            Map<String, Security_Scan_Detail__c> rowsByControlId = outcomeRowsByControlId(
                scan.Id
            );
            assertOutcomeShape(
                rowsByControlId.get('SBS-MANUAL'),
                scan,
                'SBS-MANUAL',
                SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED,
                null
            );
            assertOutcomeShape(
                rowsByControlId.get('SBS-EXTENDED'),
                scan,
                'SBS-EXTENDED',
                SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR,
                null
            );
        }
    }

    @IsTest
    static void currentSixControlRegistryShapeKeepsNeutralCoverageSafe() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_OUTCOME_CURRENT_SHAPE',
                'SBS Outcome v1',
                true,
                'Current',
                LOADED_AT,
                6
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                new List<Security_SBS_Control__c>{
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_CURRENT_SHAPE::PLATFORM_001',
                        'PLATFORM-001',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        1,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_CURRENT_SHAPE::PLATFORM_002',
                        'PLATFORM-002',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                        'oauth_tokens',
                        2,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_CURRENT_SHAPE::PLATFORM_003',
                        'PLATFORM-003',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED,
                        'health_check',
                        3,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_CURRENT_SHAPE::PLATFORM_004',
                        'PLATFORM-004',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED,
                        'permission_risk',
                        4,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_CURRENT_SHAPE::PLATFORM_005',
                        'PLATFORM-005',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_EXTENDED_CHECK,
                        'health_check',
                        5,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'SBS_OUTCOME_CURRENT_SHAPE::PLATFORM_006',
                        'PLATFORM-006',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED,
                        null,
                        6,
                        true
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-OUTCOME-CURRENT-SHAPE',
                registry
            );
            insertMetric(scan.Id, 'healthcheck.risk_count', 0);
            insertFindings(
                scan,
                new List<String>{ 'connected_apps.risk:shape' }
            );
            insertHealthyFamilyMetrics(
                scan.Id,
                new List<String>{ 'connected_apps' }
            );
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{
                    'connected_apps',
                    'health_check',
                    'oauth_tokens',
                    'permission_risk'
                },
                new List<String>()
            );

            SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);

            Map<String, Security_Scan_Detail__c> rowsByControlId = outcomeRowsByControlId(
                scan.Id
            );
            System.assertEquals(6, rowsByControlId.size());
            assertOutcomeShape(
                rowsByControlId.get('PLATFORM-001'),
                scan,
                'PLATFORM-001',
                SecuritySbsControlOutcomeWriterService.STATUS_RISK_EVIDENCE,
                null
            );
            assertOutcomeShape(
                rowsByControlId.get('PLATFORM-002'),
                scan,
                'PLATFORM-002',
                SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR,
                null
            );
            assertOutcomeShape(
                rowsByControlId.get('PLATFORM-003'),
                scan,
                'PLATFORM-003',
                SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED,
                null
            );
            assertOutcomeShape(
                rowsByControlId.get('PLATFORM-004'),
                scan,
                'PLATFORM-004',
                SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED,
                null
            );
            assertOutcomeShape(
                rowsByControlId.get('PLATFORM-005'),
                scan,
                'PLATFORM-005',
                SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR,
                null
            );
            assertOutcomeShape(
                rowsByControlId.get('PLATFORM-006'),
                scan,
                'PLATFORM-006',
                SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED,
                null
            );

            for (
                String controlId : new List<String>{
                    'PLATFORM-003',
                    'PLATFORM-005',
                    'PLATFORM-006'
                }
            ) {
                System.assertNotEquals(
                    SecuritySbsControlOutcomeWriterService.STATUS_NO_RISK_EVIDENCE,
                    rowsByControlId.get(controlId).Status__c
                );
                System.assertEquals(0, rowsByControlId.get(controlId).Count__c);
                System.assertEquals(
                    null,
                    rowsByControlId.get(controlId).FindingKey__c
                );
            }
            assertRowTextIsSafe(rowsByControlId.values());
        }
    }

    @IsTest
    static void approvedMultiFamilyCopiedRowsAggregateInRankOrder() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_V0_4_0_M1_OUTCOMES',
                'v0.4.0',
                true,
                'Current',
                LOADED_AT,
                2
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);

            Security_SBS_Control__c acs004 = buildControl(
                registry.Id,
                'SBS_V0_4_0_M1::SBS-ACS-004',
                'SBS-ACS-004',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                'permission_risk',
                1,
                true
            );
            acs004.Scanner_Family_Keys__c = 'permission_risk;data_exfiltration';
            Security_SBS_Control__c acs008 = buildControl(
                registry.Id,
                'SBS_V0_4_0_M1::SBS-ACS-008',
                'SBS-ACS-008',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                'api_access',
                2,
                true
            );
            acs008.Scanner_Family_Keys__c = 'api_access;permission_risk';
            Database.insert(
                new List<Security_SBS_Control__c>{ acs004, acs008 },
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-MULTI-RANKED',
                registry
            );
            insertDetailedFindings(
                scan,
                new List<FindingFixture>{
                    new FindingFixture(
                        'permission_risk',
                        'permissionrisk.high:001',
                        'PermissionSet',
                        'Permission Set'
                    ),
                    new FindingFixture(
                        'data_exfiltration',
                        'dataexfiltration.high:001',
                        'Profile',
                        'Permission Set'
                    ),
                    new FindingFixture(
                        'api_access',
                        'apiaccess.integration:001',
                        'User',
                        'Integration'
                    ),
                    new FindingFixture(
                        'permission_set_licences',
                        'permissionsetlicences.assigned:healthy',
                        'PermissionSetLicense',
                        'Permission Set'
                    )
                }
            );
            insertMetric(
                scan.Id,
                'permission_risk.high_risk_assignment_count',
                1
            );
            insertMetric(
                scan.Id,
                'data_exfiltration.high_risk_permission_users_count',
                1
            );
            insertMetric(scan.Id, 'api_access.users_with_api_enabled_count', 1);
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{
                    'permission_risk',
                    'data_exfiltration',
                    'api_access'
                },
                new List<String>()
            );

            SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);

            Map<String, Security_Scan_Detail__c> rowsByControlId = outcomeRowsByControlId(
                scan.Id
            );
            Security_Scan_Detail__c acs004Outcome = rowsByControlId.get(
                'SBS-ACS-004'
            );
            Security_Scan_Detail__c acs008Outcome = rowsByControlId.get(
                'SBS-ACS-008'
            );
            System.assertEquals(
                SecuritySbsControlOutcomeWriterService.STATUS_RISK_EVIDENCE,
                acs004Outcome.Status__c
            );
            System.assertEquals(2, acs004Outcome.Count__c);
            System.assertEquals(
                'permissionrisk.high:001',
                acs004Outcome.FindingKey__c
            );
            System.assert(
                acs004Outcome.Evidence__c.contains(
                    'permission_risk; data_exfiltration'
                )
            );
            System.assertEquals(
                SecuritySbsControlOutcomeWriterService.STATUS_RISK_EVIDENCE,
                acs008Outcome.Status__c
            );
            System.assertEquals(2, acs008Outcome.Count__c);
            System.assertEquals(
                'apiaccess.integration:001',
                acs008Outcome.FindingKey__c
            );
            System.assert(
                acs008Outcome.Evidence__c.contains(
                    'api_access; permission_risk'
                )
            );

            Security_Scan__c degradedScan = createStampedOverlayScan(
                'SBS-MULTI-DEGRADED',
                registry
            );
            insertDetailedFindings(
                degradedScan,
                new List<FindingFixture>{
                    new FindingFixture(
                        'data_exfiltration',
                        'dataexfiltration.high:degraded',
                        'Profile',
                        'Permission Set'
                    ),
                    new FindingFixture(
                        'api_access',
                        'apiaccess.integration:degraded',
                        'User',
                        'Integration'
                    ),
                    new FindingFixture(
                        'permission_set_licences',
                        'permissionsetlicences.assigned:degraded',
                        'PermissionSetLicense',
                        'Permission Set'
                    )
                }
            );
            insertMetric(
                degradedScan.Id,
                'data_exfiltration.high_risk_permission_users_count',
                1
            );
            insertMetric(
                degradedScan.Id,
                'api_access.users_with_api_enabled_count',
                1
            );
            SecurityFamilyStatusPersistService.persistForScan(
                degradedScan.Id,
                new List<String>{
                    'permission_risk',
                    'data_exfiltration',
                    'api_access'
                },
                new List<String>{ 'permission_risk' }
            );

            SecuritySbsControlOutcomeWriterService.persistForScan(
                degradedScan.Id
            );
            Map<String, Security_Scan_Detail__c> degradedRows = outcomeRowsByControlId(
                degradedScan.Id
            );
            Security_Scan_Detail__c degradedAcs004 = degradedRows.get(
                'SBS-ACS-004'
            );
            Security_Scan_Detail__c degradedAcs008 = degradedRows.get(
                'SBS-ACS-008'
            );
            System.assertEquals(
                SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR,
                degradedAcs004.Status__c
            );
            System.assertEquals(1, degradedAcs004.Count__c);
            System.assertEquals(
                'dataexfiltration.high:degraded',
                degradedAcs004.FindingKey__c
            );
            System.assertEquals(
                SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR,
                degradedAcs008.Status__c
            );
            System.assertEquals(1, degradedAcs008.Count__c);
            System.assertEquals(
                'apiaccess.integration:degraded',
                degradedAcs008.FindingKey__c
            );
            System.assertEquals(
                3,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :degradedScan.Id
                    WITH USER_MODE
                ]
            );
        }
    }

    @IsTest
    static void multiFamilyCopiedRowsApplyNoFindingPrecedence() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_MULTI_PRECEDENCE',
                'v0.4.0',
                true,
                'Current',
                LOADED_AT,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Security_SBS_Control__c control = buildControl(
                registry.Id,
                'SBS_MULTI_PRECEDENCE::SBS-ACS-004',
                'SBS-ACS-004',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                'permission_risk',
                1,
                true
            );
            control.Scanner_Family_Keys__c = 'permission_risk;data_exfiltration';
            Database.insert(control, AccessLevel.SYSTEM_MODE);

            Security_Scan__c successfulScan = createStampedOverlayScan(
                'SBS-MULTI-SUCCESS',
                registry
            );
            insertMetric(
                successfulScan.Id,
                'permission_risk.high_risk_assignment_count',
                0
            );
            insertMetric(
                successfulScan.Id,
                'data_exfiltration.high_risk_permission_users_count',
                0
            );
            SecurityFamilyStatusPersistService.persistForScan(
                successfulScan.Id,
                new List<String>{ 'permission_risk', 'data_exfiltration' },
                new List<String>()
            );

            Security_Scan__c invalidScan = createStampedOverlayScan(
                'SBS-MULTI-INVALID',
                registry
            );
            insertMetric(
                invalidScan.Id,
                'permission_risk.high_risk_assignment_count',
                0
            );
            SecurityFamilyStatusPersistService.persistForScan(
                invalidScan.Id,
                new List<String>{ 'permission_risk', 'data_exfiltration' },
                new List<String>{ 'data_exfiltration' }
            );

            Security_Scan__c skippedScan = createStampedOverlayScan(
                'SBS-MULTI-SKIPPED',
                registry
            );
            insertMetric(
                skippedScan.Id,
                'permission_risk.high_risk_assignment_count',
                0
            );
            SecurityFamilyStatusPersistService.persistForScan(
                skippedScan.Id,
                new List<String>{ 'permission_risk' },
                new List<String>()
            );

            SecuritySbsControlOutcomeWriterService.persistForScan(
                successfulScan.Id
            );
            SecuritySbsControlOutcomeWriterService.persistForScan(
                invalidScan.Id
            );
            SecuritySbsControlOutcomeWriterService.persistForScan(
                skippedScan.Id
            );

            System.assertEquals(
                SecuritySbsControlOutcomeWriterService.STATUS_NO_RISK_EVIDENCE,
                outcomeRowsByControlId(successfulScan.Id)
                    .get('SBS-ACS-004')
                    .Status__c
            );
            System.assertEquals(
                SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR,
                outcomeRowsByControlId(invalidScan.Id)
                    .get('SBS-ACS-004')
                    .Status__c
            );
            System.assertEquals(
                SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED,
                outcomeRowsByControlId(skippedScan.Id)
                    .get('SBS-ACS-004')
                    .Status__c
            );
        }
    }

    @IsTest
    static void copiedFamilyFieldsUseLegacyFallbackAndFailMismatchClosed() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_FAMILY_FIELD_CONTRACT',
                'v0.4.0',
                true,
                'Current',
                LOADED_AT,
                3
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);

            Security_SBS_Control__c legacy = buildControl(
                registry.Id,
                'SBS_FAMILY_FIELD_CONTRACT::LEGACY',
                'SBS-LEGACY',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                'permission_risk',
                1,
                true
            );
            Security_SBS_Control__c matching = buildControl(
                registry.Id,
                'SBS_FAMILY_FIELD_CONTRACT::MATCHING',
                'SBS-MATCHING',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                'permission_risk',
                2,
                true
            );
            matching.Scanner_Family_Keys__c = 'permission_risk;data_exfiltration';
            Security_SBS_Control__c mismatch = buildControl(
                registry.Id,
                'SBS_FAMILY_FIELD_CONTRACT::MISMATCH',
                'SBS-MISMATCH',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                'data_exfiltration',
                3,
                true
            );
            mismatch.Scanner_Family_Keys__c = 'permission_risk;data_exfiltration';
            Database.insert(
                new List<Security_SBS_Control__c>{ legacy, matching, mismatch },
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-FAMILY-FIELD-CONTRACT',
                registry
            );
            insertDetailedFindings(
                scan,
                new List<FindingFixture>{
                    new FindingFixture(
                        'permission_risk',
                        'permissionrisk.high:field-contract',
                        'PermissionSet',
                        'Permission Set'
                    )
                }
            );
            persistHealthyFamilyStatuses(
                scan.Id,
                new List<String>{ 'permission_risk', 'data_exfiltration' }
            );

            SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);

            Map<String, Security_Scan_Detail__c> rowsByControlId = outcomeRowsByControlId(
                scan.Id
            );
            System.assertEquals(
                SecuritySbsControlOutcomeWriterService.STATUS_RISK_EVIDENCE,
                rowsByControlId.get('SBS-LEGACY').Status__c
            );
            System.assertEquals(
                SecuritySbsControlOutcomeWriterService.STATUS_RISK_EVIDENCE,
                rowsByControlId.get('SBS-MATCHING').Status__c
            );
            System.assertEquals(
                SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED,
                rowsByControlId.get('SBS-MISMATCH').Status__c
            );
            System.assertEquals(
                0,
                rowsByControlId.get('SBS-MISMATCH').Count__c
            );
            System.assertEquals(
                null,
                rowsByControlId.get('SBS-MISMATCH').FindingKey__c
            );
            System.assertEquals(
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                rowsByControlId.get('SBS-LEGACY').SBS_Coverage_Status__c
            );
            System.assertEquals(
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                rowsByControlId.get('SBS-MATCHING').SBS_Coverage_Status__c
            );
            System.assertEquals(
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED,
                rowsByControlId.get('SBS-MISMATCH').SBS_Coverage_Status__c
            );
        }
    }

    @IsTest
    static void blankCopiedFamilyMappingRetainsNotEvaluatedWithoutRepair() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_BLANK_MAPPING',
                'v0.4.0',
                true,
                'Current',
                LOADED_AT,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Security_SBS_Control__c control = buildControl(
                registry.Id,
                'SBS_BLANK_MAPPING::BLANK',
                'SBS-BLANK',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                null,
                1,
                true
            );
            Database.insert(control, AccessLevel.SYSTEM_MODE);
            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-BLANK-MAPPING',
                registry
            );

            SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);

            Security_Scan_Detail__c outcome = outcomeRowsByControlId(scan.Id)
                .get('SBS-BLANK');
            System.assertEquals(
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED,
                outcome.SBS_Coverage_Status__c
            );
            Security_SBS_Control__c retainedControl = [
                SELECT Scanner_Family_Key__c, Scanner_Family_Keys__c
                FROM Security_SBS_Control__c
                WHERE Id = :control.Id
                WITH SYSTEM_MODE
            ];
            System.assertEquals(null, retainedControl.Scanner_Family_Key__c);
            System.assertEquals(null, retainedControl.Scanner_Family_Keys__c);
        }
    }

    @IsTest
    static void skippedFamilyStatusMapsToNotAssessedOutcome() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_OUTCOME_SKIPPED',
                'SBS Outcome v1',
                true,
                'Current',
                LOADED_AT,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(
                    registry.Id,
                    'SBS_OUTCOME_SKIPPED::CONNECTED',
                    'SBS-SKIPPED',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                    'connected_apps',
                    1,
                    true
                ),
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-OUTCOME-SKIPPED',
                registry
            );
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'health_check' },
                new List<String>()
            );

            SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);

            Security_Scan_Detail__c connectedFamily = familyStatusRow(
                scan.Id,
                'connected_apps'
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_SKIPPED,
                connectedFamily.Status__c
            );
            assertOutcomeShape(
                outcomeRowsByControlId(scan.Id).get('SBS-SKIPPED'),
                scan,
                'SBS-SKIPPED',
                SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED,
                null
            );
            System.assertEquals(
                catalogueSize(),
                countFamilyStatusRows(scan.Id)
            );
        }
    }

    @IsTest
    static void missingCopiedControlIsNotRepairedAtRuntime() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_OUTCOME_NO_REPAIR',
                'SBS Outcome v1',
                true,
                'Current',
                LOADED_AT,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(
                    registry.Id,
                    'SBS_OUTCOME_NO_REPAIR::KNOWN',
                    'SBS-KNOWN',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                    'health_check',
                    1,
                    true
                ),
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-OUTCOME-NO-REPAIR',
                registry
            );
            insertMetric(scan.Id, 'healthcheck.risk_count', 0);
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'health_check' },
                new List<String>()
            );

            SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);

            Map<String, Security_Scan_Detail__c> rowsByControlId = outcomeRowsByControlId(
                scan.Id
            );
            System.assertEquals(1, rowsByControlId.size());
            Security_Scan_Detail__c known = rowsByControlId.get('SBS-KNOWN');
            assertOutcomeShape(
                known,
                scan,
                'SBS-KNOWN',
                SecuritySbsControlOutcomeWriterService.STATUS_NO_RISK_EVIDENCE,
                null
            );
            System.assertEquals(
                false,
                rowsByControlId.containsKey('SBS-MISSING')
            );
            System.assertEquals(null, known.ApiType__c);
        }
    }

    @IsTest
    static void stampedRegistryKeyWinsOverCurrentRegistryChanges() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c stampedRegistry = createRegistry(
                'SBS_OUTCOME_STAMPED',
                'SBS Stamped v1',
                false,
                'Superseded',
                LOADED_AT,
                1
            );
            Security_SBS_Registry__c currentRegistry = createRegistry(
                'SBS_OUTCOME_CURRENT',
                'SBS Current v2',
                true,
                'Current',
                LOADED_AT.addHours(1),
                1
            );
            Database.insert(
                new List<Security_SBS_Registry__c>{
                    stampedRegistry,
                    currentRegistry
                },
                AccessLevel.SYSTEM_MODE
            );
            Database.insert(
                new List<Security_SBS_Control__c>{
                    buildControl(
                        stampedRegistry.Id,
                        'SBS_OUTCOME_STAMPED::OLD',
                        'SBS-STAMPED-ONLY',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'health_check',
                        1,
                        true
                    ),
                    buildControl(
                        currentRegistry.Id,
                        'SBS_OUTCOME_CURRENT::NEW',
                        'SBS-CURRENT-ONLY',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        1,
                        true
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-OUTCOME-STAMPED',
                stampedRegistry
            );
            insertMetric(scan.Id, 'healthcheck.risk_count', 0);
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'health_check' },
                new List<String>()
            );

            SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);

            Map<String, Security_Scan_Detail__c> rowsByControlId = outcomeRowsByControlId(
                scan.Id
            );
            System.assertEquals(1, rowsByControlId.size());
            System.assertEquals(
                true,
                rowsByControlId.containsKey('SBS-STAMPED-ONLY')
            );
            System.assertEquals(
                false,
                rowsByControlId.containsKey('SBS-CURRENT-ONLY')
            );
        }
    }

    @IsTest
    static void registryMismatchCreatesNoMisleadingRows() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_OUTCOME_MISMATCH',
                'SBS Outcome v1',
                true,
                'Current',
                LOADED_AT,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(
                    registry.Id,
                    'SBS_OUTCOME_MISMATCH::KNOWN',
                    'SBS-KNOWN',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                    'health_check',
                    1,
                    true
                ),
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c versionMismatch = createScan(
                'SBS-OUTCOME-VERSION-MISMATCH',
                true,
                SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
                registry.Registry_Key__c,
                'Different version',
                registry.Loaded_At__c
            );
            Security_Scan__c loadedAtMismatch = createScan(
                'SBS-OUTCOME-LOADED-MISMATCH',
                true,
                SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
                registry.Registry_Key__c,
                registry.Version_Label__c,
                registry.Loaded_At__c.addMinutes(5)
            );

            SecuritySbsControlOutcomeWriterService.persistForScan(
                versionMismatch.Id
            );
            SecuritySbsControlOutcomeWriterService.persistForScan(
                loadedAtMismatch.Id
            );

            System.assertEquals(0, countOutcomeRows(versionMismatch.Id));
            System.assertEquals(0, countOutcomeRows(loadedAtMismatch.Id));
        }
    }

    @IsTest
    static void queueableCompletionInvokesOutcomeWriterAfterFamilyStatusRows() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_OUTCOME_QUEUEABLE',
                'SBS Outcome v1',
                true,
                'Current',
                LOADED_AT,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(
                    registry.Id,
                    'SBS_OUTCOME_QUEUEABLE::HEALTH',
                    'SBS-QUEUEABLE',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                    'health_check',
                    1,
                    true
                ),
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-OUTCOME-QUEUEABLE',
                registry
            );

            Test.startTest();
            new SecurityScanQueueable(scan.Id, new List<String>())
                .execute(null);
            Test.stopTest();

            Map<String, Security_Scan_Detail__c> rowsByControlId = outcomeRowsByControlId(
                scan.Id
            );
            System.assertEquals(1, rowsByControlId.size());
            assertOutcomeShape(
                rowsByControlId.get('SBS-QUEUEABLE'),
                scan,
                'SBS-QUEUEABLE',
                SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR,
                null
            );
            System.assertEquals(
                catalogueSize(),
                countFamilyStatusRows(scan.Id)
            );
        }
    }

    @IsTest
    static void queueableWriterPersistenceFailureFailsScan() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_OUTCOME_QUEUEABLE_FAIL',
                'SBS Outcome v1',
                true,
                'Current',
                LOADED_AT,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(
                    registry.Id,
                    'SBS_OUTCOME_QUEUEABLE_FAIL::HEALTH',
                    'SBS-QUEUEABLE-FAIL',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                    'health_check',
                    1,
                    true
                ),
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-OUTCOME-QUEUEABLE-FAIL',
                registry
            );
            SecuritySbsControlOutcomeWriterService.forcePersistenceFailureForTest = true;
            try {
                new SecurityScanQueueable(scan.Id, new List<String>())
                    .execute(null);
            } finally {
                SecuritySbsControlOutcomeWriterService.forcePersistenceFailureForTest = false;
            }

            Security_Scan__c failedScan = [
                SELECT ScanStatus__c, ErrorCount__c, Summary__c
                FROM Security_Scan__c
                WHERE Id = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals('Failed', failedScan.ScanStatus__c);
            System.assertEquals(1, failedScan.ErrorCount__c);
            System.assertEquals(
                'Security scan failed during orchestration. Review observatory logs for sanitised details.',
                failedScan.Summary__c
            );
            System.assertEquals(
                catalogueSize(),
                countFamilyStatusRows(scan.Id)
            );
            System.assertEquals(0, countOutcomeRows(scan.Id));
        }
    }

    @IsTest
    static void mappedDegradedFamilyIsRefusedBeforeOutcomeDml() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_OUTCOME_READ_REFUSAL',
                'SBS Outcome v1',
                true,
                'Current',
                LOADED_AT,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(
                    registry.Id,
                    'SBS_OUTCOME_READ_REFUSAL::HEALTH',
                    'SBS-READ-REFUSAL',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                    'health_check',
                    1,
                    true
                ),
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan__c nativeScan = createScan(
                'SBS-OUTCOME-READ-REFUSAL-NATIVE',
                false,
                SecuritySbsScanStampService.OVERLAY_MODE_NATIVE_ONLY,
                null,
                null,
                null
            );
            Security_Scan__c overlayScan = createStampedOverlayScan(
                'SBS-OUTCOME-READ-REFUSAL',
                registry
            );
            Boolean thrown = false;
            String refusalMessage;

            Test.startTest();
            Integer dmlStatementsBefore = Limits.getDmlStatements();
            Integer dmlRowsBefore = Limits.getDmlRows();
            SecurityScannerFamilyEvidenceService.forceStatusLayerReadFailureForTest = true;
            try {
                SecuritySbsControlOutcomeWriterService.persistForScan(
                    nativeScan.Id
                );
                SecuritySbsControlOutcomeWriterService.persistForScan(
                    overlayScan.Id
                );
            } catch (SecuritySbsControlOutcomeWriterService.SecuritySbsControlOutcomeWriterException ex) {
                thrown = true;
                refusalMessage = ex.getMessage();
            } finally {
                SecurityScannerFamilyEvidenceService.forceStatusLayerReadFailureForTest = false;
            }
            System.assertEquals(dmlStatementsBefore, Limits.getDmlStatements());
            System.assertEquals(dmlRowsBefore, Limits.getDmlRows());
            Test.stopTest();

            System.assertEquals(true, thrown);
            System.assertEquals(
                'SBS control outcome persistence was refused because required retained evidence could not be read.',
                refusalMessage
            );
            System.assertEquals(0, countOutcomeRows(nativeScan.Id));
            System.assertEquals(0, countOutcomeRows(overlayScan.Id));
            assertDoesNotContainAny(
                refusalMessage,
                new List<String>{
                    'health_check',
                    'SBS-READ-REFUSAL',
                    String.valueOf(overlayScan.Id),
                    'exception',
                    'Security_Scan__c',
                    'SELECT ',
                    'access token',
                    'session id',
                    'secret',
                    SecurityIpTestInputs.IPV4
                }
            );
        }
    }

    @IsTest
    static void unreferencedDegradedFamilyDoesNotBlockHealthyMappedOutcome() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_OUTCOME_UNREFERENCED_READ_FAILURE',
                'SBS Outcome v1',
                true,
                'Current',
                LOADED_AT,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(
                    registry.Id,
                    'SBS_OUTCOME_UNREFERENCED_READ_FAILURE::HEALTH',
                    'SBS-UNREFERENCED-READ-FAILURE',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                    'health_check',
                    1,
                    true
                ),
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-OUTCOME-UNREFERENCED-READ-FAILURE',
                registry
            );
            insertFamilyStatusDetail(
                scan,
                'health_check',
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                'zero_metrics_observed',
                0
            );

            SecurityScannerFamilyEvidenceService.forceMetricLayerReadFailureForTest = true;
            try {
                SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);
            } finally {
                SecurityScannerFamilyEvidenceService.forceMetricLayerReadFailureForTest = false;
            }

            Map<String, Security_Scan_Detail__c> outcomes = outcomeRowsByControlId(
                scan.Id
            );
            System.assertEquals(1, outcomes.size());
            assertOutcomeShape(
                outcomes.get('SBS-UNREFERENCED-READ-FAILURE'),
                scan,
                'SBS-UNREFERENCED-READ-FAILURE',
                SecuritySbsControlOutcomeWriterService.STATUS_NO_RISK_EVIDENCE,
                null
            );
        }
    }

    @IsTest
    static void queueableReadRefusalFailsScanAndLeavesMissingOutcomes() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'SBS_OUTCOME_QUEUEABLE_READ_REFUSAL',
                'SBS Outcome v1',
                true,
                'Current',
                LOADED_AT,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(
                    registry.Id,
                    'SBS_OUTCOME_QUEUEABLE_READ_REFUSAL::HEALTH',
                    'SBS-QUEUEABLE-READ-REFUSAL',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                    'health_check',
                    1,
                    true
                ),
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan__c scan = createStampedOverlayScan(
                'SBS-OUTCOME-QUEUEABLE-READ-REFUSAL',
                registry
            );
            SecurityScannerFamilyEvidenceService.forceStatusLayerReadFailureForTest = true;
            try {
                new SecurityScanQueueable(scan.Id, new List<String>())
                    .execute(null);
            } finally {
                SecurityScannerFamilyEvidenceService.forceStatusLayerReadFailureForTest = false;
            }

            Security_Scan__c failedScan = [
                SELECT ScanStatus__c, ErrorCount__c, Summary__c
                FROM Security_Scan__c
                WHERE Id = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals('Failed', failedScan.ScanStatus__c);
            System.assertEquals(1, failedScan.ErrorCount__c);
            System.assertEquals(
                'Security scan failed during orchestration. Review observatory logs for sanitised details.',
                failedScan.Summary__c
            );
            System.assertEquals(
                catalogueSize(),
                countFamilyStatusRows(scan.Id)
            );
            System.assertEquals(0, countOutcomeRows(scan.Id));

            SecuritySbsStampedResolverService.Resolution resolution = SecuritySbsStampedResolverService.resolveForScanId(
                scan.Id
            );
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE,
                resolution.resolverStatusKey
            );
            System.assertEquals(1, resolution.outcomes.size());
            System.assertEquals(
                SecuritySbsStampedResolverService.OUTCOME_MISSING_FOR_CONTROL,
                resolution.outcomes[0].resolverStatusKey
            );
            System.assertEquals(1, resolution.missingOutcomeMarkers.size());
            System.assertEquals(
                SecuritySbsStampedResolverService.OUTCOME_MISSING_FOR_CONTROL,
                resolution.missingOutcomeMarkers[0].resolverStatusKey
            );
            System.assertEquals(
                false,
                JSON.serialize(resolution)
                    .contains(
                        SecuritySbsControlOutcomeWriterService.STATUS_NO_RISK_EVIDENCE
                    )
            );

            SecuritySbsCoverageDerivationService.CoverageDerivation derivation = SecuritySbsCoverageDerivationService.deriveForScanId(
                scan.Id
            );
            System.assert(derivation.missingOutcomeCount > 0);
            System.assertEquals(false, derivation.coverageCountsReconcile);
            System.assertEquals(false, derivation.derivationAvailable);
            System.assertEquals(
                0,
                derivation.noRiskEvidenceSurfacedControlCount
            );
        }
    }

    private static String expectedNoFindingOutcome(
        String firstState,
        String secondState
    ) {
        if (
            isInvalidResolverState(firstState) ||
            isInvalidResolverState(secondState)
        ) {
            return SecuritySbsControlOutcomeWriterService.STATUS_UNKNOWN_ERROR;
        }
        if (
            isSuccessfulResolverState(firstState) &&
            isSuccessfulResolverState(secondState)
        ) {
            return SecuritySbsControlOutcomeWriterService.STATUS_NO_RISK_EVIDENCE;
        }
        return SecuritySbsControlOutcomeWriterService.STATUS_NOT_ASSESSED;
    }

    private static Boolean isSuccessfulResolverState(String state) {
        return state == SecurityScannerFamilyEvidenceService.STATE_OBSERVED ||
            state == SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED;
    }

    private static Boolean isInvalidResolverState(String state) {
        return !isSuccessfulResolverState(state) &&
            state != SecurityScannerFamilyEvidenceService.STATE_SKIPPED;
    }

    private static void assertResolvedOutcome(
        List<String> familyKeys,
        Map<String, String> statesByFamily,
        String expectedStatus
    ) {
        SecuritySbsControlOutcomeWriterService.Outcome outcome = SecuritySbsControlOutcomeWriterService.resolveMappedFamilyOutcome(
            familyKeys,
            statesByFamily,
            new Map<String, SecuritySbsControlOutcomeWriterService.FindingRollup>()
        );
        System.assertEquals(expectedStatus, outcome.status);
        System.assertEquals(0, outcome.countValue);
        System.assertEquals(null, outcome.findingKey);
    }

    private static SecuritySbsControlOutcomeWriterService.FindingRollup findingRollup(
        List<SecuritySbsControlOutcomeWriterService.FindingEvidence> findings
    ) {
        SecuritySbsControlOutcomeWriterService.FindingRollup rollup = new SecuritySbsControlOutcomeWriterService.FindingRollup();
        rollup.findings.addAll(findings);
        return rollup;
    }

    private static Security_Scan__c createStampedOverlayScan(
        String correlationId,
        Security_SBS_Registry__c registry
    ) {
        return createScan(
            correlationId,
            true,
            SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
            registry.Registry_Key__c,
            registry.Version_Label__c,
            registry.Loaded_At__c
        );
    }

    private static Security_Scan__c createScan(
        String correlationId,
        Boolean sbsEnabled,
        String overlayMode,
        String registryKey,
        String registryVersion,
        Datetime registryLoadedAt
    ) {
        Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();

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
        scan.Source_Org__c = sourceOrg.Id;
        scan.SourceOrgId__c = sourceOrg.Org_Id__c;
        scan.SourceOrgName__c = String.isBlank(sourceOrg.Org_Alias__c)
            ? sourceOrg.Name
            : sourceOrg.Org_Alias__c;
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'SBS outcome writer test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        scan.SBS_Enabled_For_Run__c = sbsEnabled;
        scan.SBS_Overlay_Mode__c = overlayMode;
        scan.SBS_Registry_Key__c = registryKey;
        scan.SBS_Registry_Version__c = registryVersion;
        scan.SBS_Registry_Loaded_At__c = registryLoadedAt;
        scan.SBS_Mapping_Revision__c = sbsEnabled == true &&
            overlayMode == SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY
            ? 1
            : null;
        Database.insert(scan, AccessLevel.SYSTEM_MODE);
        return scan;
    }

    private static Security_SBS_Registry__c createRegistry(
        String registryKey,
        String versionLabel,
        Boolean isCurrent,
        String status,
        Datetime loadedAt,
        Integer controlCount
    ) {
        Security_SBS_Registry__c registry = new Security_SBS_Registry__c();
        registry.Name = registryKey;
        registry.Registry_Key__c = registryKey;
        registry.Version_Label__c = versionLabel;
        registry.Source_Label__c = 'SBS outcome test';
        registry.Is_Current__c = isCurrent;
        registry.Status__c = status;
        registry.Loaded_At__c = loadedAt;
        registry.Control_Count__c = controlCount;
        registry.Mapping_Revision__c = 1;
        return registry;
    }

    private static Security_SBS_Control__c buildControl(
        Id registryId,
        String registryControlKey,
        String controlKey,
        String coverageStatus,
        String scannerFamilyKey,
        Integer displayOrder,
        Boolean isActive
    ) {
        Security_SBS_Control__c control = new Security_SBS_Control__c();
        control.Name = registryControlKey;
        control.Registry__c = registryId;
        control.Registry_Control_Key__c = registryControlKey;
        control.Control_Key__c = controlKey;
        control.Control_Title__c = 'Control ' + controlKey;
        control.Domain_Label__c = 'Outcome Domain';
        control.Category_Label__c = 'Outcome Category';
        control.Coverage_Status__c = coverageStatus;
        control.Scanner_Family_Key__c = scannerFamilyKey;
        control.Display_Order__c = displayOrder;
        control.Is_Active__c = isActive;
        return control;
    }

    private static void insertMetric(
        Id scanId,
        String metricKey,
        Decimal numberValue
    ) {
        Security_Metric__c metric = new Security_Metric__c();
        metric.SecurityScan__c = scanId;
        metric.ScanDate__c = Date.today();
        metric.Section__c = 'Overview';
        metric.MetricKey__c = metricKey;
        metric.MetricLabel__c = 'SBS outcome test metric';
        metric.MetricType__c = 'Count';
        metric.NumberValue__c = numberValue;
        metric.Severity__c = 'Info';
        metric.DisplayOrder__c = 1;
        metric.Evidence__c = 'SBS outcome test metric evidence.';
        metric.Recommendation__c = 'Review manually.';
        SecurityObservatoryTestAccess.insertRecord(metric);
    }

    private static void insertFamilyStatusDetail(
        Security_Scan__c scan,
        String familyKey,
        String state,
        String reasonCode,
        Integer countValue
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scan.Id;
        detail.DetailKey__c =
            'scanner_family_status:' +
            String.valueOf(scan.Id) +
            ':' +
            familyKey;
        detail.Section__c = 'Scanner Family Evidence';
        detail.DetailType__c = 'Scanner Family Evidence Status';
        detail.MetricKey__c = 'scanner_family.' + familyKey + '.status';
        detail.Status__c = state;
        detail.ApiType__c = reasonCode;
        detail.Count__c = countValue;
        detail.Evidence__c = 'Safe scanner-family status test detail.';
        detail.Recommendation__c = 'Review manually.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = scan.RetainUntil__c;
        detail.Source_Org__c = scan.Source_Org__c;
        Database.insert(detail, AccessLevel.SYSTEM_MODE);
    }

    private static void persistHealthyFamilyStatuses(
        Id scanId,
        List<String> familyKeys
    ) {
        insertHealthyFamilyMetrics(scanId, familyKeys);
        SecurityFamilyStatusPersistService.persistForScan(
            scanId,
            familyKeys,
            new List<String>()
        );
    }

    private static void insertHealthyFamilyMetrics(
        Id scanId,
        List<String> familyKeys
    ) {
        Map<String, SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> entriesByFamilyKey = new Map<String, SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        ) {
            entriesByFamilyKey.put(entry.familyKey, entry);
        }

        List<Security_Metric__c> metrics = new List<Security_Metric__c>();
        for (String familyKey : familyKeys) {
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry = entriesByFamilyKey.get(
                familyKey
            );
            System.assertNotEquals(
                null,
                entry,
                'Expected scanner-family catalogue entry for ' + familyKey
            );
            System.assert(
                entry.expectedMetricKeys != null &&
                !entry.expectedMetricKeys.isEmpty(),
                'Expected at least one retained metric key for ' + familyKey
            );

            Security_Metric__c metric = new Security_Metric__c();
            metric.SecurityScan__c = scanId;
            metric.ScanDate__c = Date.today();
            metric.Section__c = 'Overview';
            metric.MetricKey__c = entry.expectedMetricKeys[0];
            metric.MetricLabel__c = 'SBS healthy family fixture';
            metric.MetricType__c = 'Count';
            metric.NumberValue__c = 1;
            metric.Severity__c = 'Info';
            metric.DisplayOrder__c = 1;
            metric.Evidence__c = 'SBS healthy family fixture evidence.';
            metric.Recommendation__c = 'Review manually.';
            metrics.add(metric);
        }
        SecurityObservatoryTestAccess.insertMetrics(metrics);
    }

    private static void insertFindings(
        Security_Scan__c scan,
        List<String> findingKeys
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();
        for (String findingKey : findingKeys) {
            findings.add(buildFinding(scan, findingKey, null, 'Connected App'));
        }
        SecurityObservatoryTestAccess.insertFindings(findings);
    }

    private static void insertDetailedFindings(
        Security_Scan__c scan,
        List<FindingFixture> fixtures
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();
        for (FindingFixture fixture : fixtures) {
            findings.add(
                buildFinding(
                    scan,
                    fixture.findingKey,
                    fixture.sourceObject,
                    fixture.category
                )
            );
        }
        SecurityObservatoryTestAccess.insertFindings(findings);
    }

    private static Security_Finding__c buildFinding(
        Security_Scan__c scan,
        String findingKey,
        String sourceObject,
        String category
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        finding.SecurityScan__c = scan.Id;
        finding.ScanDate__c = Date.today();
        finding.FindingKey__c = findingKey;
        finding.Title__c = 'SBS outcome test finding';
        finding.Category__c = category;
        finding.Severity__c = 'High';
        finding.RiskScore__c = 75;
        finding.Status__c = 'New';
        finding.Evidence__c = 'SBS outcome test finding evidence.';
        finding.Recommendation__c = 'Review manually.';
        finding.ObservedAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.RetainUntil__c = scan.RetainUntil__c;
        finding.Source_Org__c = scan.Source_Org__c;
        finding.SourceObjectApiName__c = sourceObject;
        return finding;
    }

    private static String controlIdForFamily(String familyKey) {
        return 'SBS-' + familyKey.toUpperCase().replace('_', '-');
    }

    private static Map<String, Security_Scan_Detail__c> outcomeRowsByControlId(
        Id scanId
    ) {
        Map<String, Security_Scan_Detail__c> rowsByControlId = new Map<String, Security_Scan_Detail__c>();
        String detailType = SecuritySbsControlOutcomeWriterService.DETAIL_TYPE;
        for (Security_Scan_Detail__c row : [
            SELECT
                DetailKey__c,
                Section__c,
                DetailType__c,
                MetricKey__c,
                Status__c,
                FindingKey__c,
                ApiType__c,
                SBS_Coverage_Status__c,
                Count__c,
                Evidence_Type__c,
                Evidence__c,
                SensitiveDataRedacted__c,
                RetainUntil__c,
                Source_Org__c
            FROM Security_Scan_Detail__c
            WHERE SecurityScan__c = :scanId AND DetailType__c = :detailType
            WITH USER_MODE
            ORDER BY MetricKey__c
        ]) {
            rowsByControlId.put(row.MetricKey__c, row);
        }
        return rowsByControlId;
    }

    private static Integer countOutcomeRows(Id scanId) {
        String detailType = SecuritySbsControlOutcomeWriterService.DETAIL_TYPE;
        return [
            SELECT COUNT()
            FROM Security_Scan_Detail__c
            WHERE SecurityScan__c = :scanId AND DetailType__c = :detailType
            WITH USER_MODE
        ];
    }

    private static Integer countFamilyStatusRows(Id scanId) {
        return [
            SELECT COUNT()
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scanId
                AND DetailType__c = 'Scanner Family Evidence Status'
            WITH USER_MODE
        ];
    }

    private static Security_Scan_Detail__c familyStatusRow(
        Id scanId,
        String familyKey
    ) {
        String metricKey = 'scanner_family.' + familyKey + '.status';
        return [
            SELECT Status__c, ApiType__c, Count__c
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scanId
                AND DetailType__c = 'Scanner Family Evidence Status'
                AND MetricKey__c = :metricKey
            WITH USER_MODE
            LIMIT 1
        ];
    }

    private static Integer catalogueSize() {
        return SecurityScannerFamilyEvidenceService.getFamilyCatalogue().size();
    }

    private static String findRowKeyStartingWith(
        Map<String, Security_Scan_Detail__c> rowsByControlId,
        String prefix
    ) {
        for (String controlId : rowsByControlId.keySet()) {
            if (controlId != null && controlId.startsWith(prefix)) {
                return controlId;
            }
        }
        System.assert(false, 'Expected row key starting with ' + prefix);
        return null;
    }

    private static void assertOutcomeShape(
        Security_Scan_Detail__c row,
        Security_Scan__c scan,
        String controlId,
        String status,
        String apiType
    ) {
        System.assertNotEquals(null, row);
        System.assertEquals('SBS Control Outcomes', row.Section__c);
        System.assertEquals(
            SecuritySbsControlOutcomeWriterService.DETAIL_TYPE,
            row.DetailType__c
        );
        System.assertEquals(controlId, row.MetricKey__c);
        System.assertEquals(status, row.Status__c);
        System.assertEquals(apiType, row.ApiType__c);
        System.assertEquals(
            SecurityEvidenceType.INFERRED,
            row.Evidence_Type__c
        );
        System.assertEquals(true, row.SensitiveDataRedacted__c);
        System.assertEquals(scan.RetainUntil__c, row.RetainUntil__c);
        System.assertEquals(scan.Source_Org__c, row.Source_Org__c);
        System.assertEquals(
            'sbs_control_outcome:' + String.valueOf(scan.Id) + ':' + controlId,
            row.DetailKey__c
        );
        System.assert(row.Evidence__c.length() <= 255);
        System.assertEquals(
            false,
            row.Evidence__c.contains(String.valueOf(scan.Id))
        );
        System.assertEquals(
            false,
            row.Evidence__c.contains(String.valueOf(scan.Source_Org__c))
        );
        System.assertEquals(
            false,
            row.Evidence__c.toLowerCase().contains('exception')
        );
    }

    private static void assertRowTextIsSafe(
        List<Security_Scan_Detail__c> rows
    ) {
        for (Security_Scan_Detail__c row : rows) {
            assertDoesNotContainAny(
                joinRowText(row),
                new List<String>{
                    '<xml',
                    'raw xml',
                    'guidance prose',
                    'audit procedure',
                    'access token',
                    'refresh token',
                    'session id',
                    'authorization',
                    'bearer ',
                    'password',
                    'secret',
                    'private key',
                    'certificate body',
                    'raw ip',
                    SecurityIpTestInputs.IPV4,
                    'compliance score',
                    'certification'
                }
            );
        }
    }

    private static String joinRowText(Security_Scan_Detail__c row) {
        return String.join(
            new List<String>{
                String.valueOf(row.DetailKey__c),
                String.valueOf(row.Section__c),
                String.valueOf(row.DetailType__c),
                String.valueOf(row.MetricKey__c),
                String.valueOf(row.Status__c),
                String.valueOf(row.FindingKey__c),
                String.valueOf(row.ApiType__c),
                String.valueOf(row.Count__c),
                String.valueOf(row.Evidence__c)
            },
            '|'
        );
    }

    private static void assertDoesNotContainAny(
        String value,
        List<String> forbiddenFragments
    ) {
        String lowerValue = String.valueOf(value).toLowerCase();
        for (String forbiddenFragment : forbiddenFragments) {
            System.assertEquals(
                false,
                lowerValue.contains(
                    String.valueOf(forbiddenFragment).toLowerCase()
                ),
                'Unexpected fragment persisted: ' + forbiddenFragment
            );
        }
    }
}
