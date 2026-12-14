@IsTest
private class SecuritySbsCoverageDerivationServiceTest {
    @IsTest
    static void sixControlSplitDerivesNmAndBreakdown() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'coverage-six-controls',
                'Coverage Six Controls v1',
                6
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                new List<Security_SBS_Control__c>{
                    buildControl(registry.Id, 'RISK-001', 1, true),
                    buildControl(registry.Id, 'RISK-002', 2, true),
                    buildControl(registry.Id, 'NO-RISK-001', 3, true),
                    buildControl(registry.Id, 'UNKNOWN-001', 4, true),
                    buildControl(registry.Id, 'NOT-ASSESSED-001', 5, true),
                    buildControl(registry.Id, 'NOT-ASSESSED-002', 6, true)
                },
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan__c scan = createStampedOverlayScan(
                'coverage-six-control-scan',
                registry
            );
            Database.insert(
                new List<Security_Scan_Detail__c>{
                    buildOutcomeRow(
                        scan,
                        'RISK-001',
                        'Risk evidence',
                        null,
                        1,
                        'a'
                    ),
                    buildOutcomeRow(
                        scan,
                        'RISK-002',
                        'Risk evidence',
                        null,
                        3,
                        'a'
                    ),
                    buildOutcomeRow(
                        scan,
                        'NO-RISK-001',
                        'No risk evidence surfaced',
                        null,
                        0,
                        'a'
                    ),
                    buildOutcomeRow(
                        scan,
                        'UNKNOWN-001',
                        'Unknown/Error',
                        null,
                        0,
                        'a'
                    ),
                    buildOutcomeRow(
                        scan,
                        'NOT-ASSESSED-001',
                        'Not assessed',
                        null,
                        0,
                        'a'
                    ),
                    buildOutcomeRow(
                        scan,
                        'NOT-ASSESSED-002',
                        'Not assessed',
                        null,
                        0,
                        'a'
                    ),
                    buildOutcomeRow(
                        scan,
                        'RISK-001',
                        'Risk evidence',
                        null,
                        99,
                        'b'
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            SecuritySbsCoverageDerivationService.CoverageDerivation result = SecuritySbsCoverageDerivationService.deriveForScanId(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(true, result.derivationAvailable);
            System.assertEquals(false, result.legacyOrPreCatalogue);
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE,
                result.resolverStatusKey
            );
            System.assertEquals(6, result.totalControlCountM);
            System.assertEquals(4, result.assessedControlCountN);
            System.assertEquals(2, result.riskEvidenceControlCount);
            System.assertEquals(1, result.noRiskEvidenceSurfacedControlCount);
            System.assertEquals(1, result.unknownErrorControlCount);
            System.assertEquals(2, result.notAssessedControlCount);
            System.assertEquals(
                result.totalControlCountM - result.assessedControlCountN,
                result.notAssessedControlCount
            );
            System.assertEquals(0, result.unresolvedOutcomeCount);
            System.assertEquals(0, result.missingOutcomeCount);
        }
    }

    @IsTest
    static void missingOutcomeCountsAsUnknownErrorAssessed() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'coverage-missing-outcome',
                'Coverage Missing Outcome v1',
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(registry.Id, 'MISSING-001', 1, true),
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan__c scan = createStampedOverlayScan(
                'coverage-missing-outcome-scan',
                registry
            );

            Test.startTest();
            SecuritySbsCoverageDerivationService.CoverageDerivation result = SecuritySbsCoverageDerivationService.deriveForScanId(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(false, result.derivationAvailable);
            System.assertEquals(true, result.legacyOrPreCatalogue);
            System.assertEquals(1, result.totalControlCountM);
            System.assertEquals(1, result.assessedControlCountN);
            System.assertEquals(1, result.unknownErrorControlCount);
            System.assertEquals(1, result.missingOutcomeCount);
            System.assertEquals(0, result.notAssessedControlCount);
        }
    }

    @IsTest
    static void unresolvedOutcomeDoesNotInflateMOrN() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'coverage-unresolved',
                'Coverage Unresolved v1',
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(registry.Id, 'RESOLVED-001', 1, true),
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan__c scan = createStampedOverlayScan(
                'coverage-unresolved-scan',
                registry
            );
            Database.insert(
                new List<Security_Scan_Detail__c>{
                    buildOutcomeRow(
                        scan,
                        'RESOLVED-001',
                        'No risk evidence surfaced',
                        null,
                        0,
                        'a'
                    ),
                    buildOutcomeRow(
                        scan,
                        'ABSENT-999',
                        'Unknown/Error',
                        null,
                        0,
                        'a'
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            SecuritySbsCoverageDerivationService.CoverageDerivation result = SecuritySbsCoverageDerivationService.deriveForScanId(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(false, result.derivationAvailable);
            System.assertEquals(true, result.legacyOrPreCatalogue);
            System.assertEquals(1, result.totalControlCountM);
            System.assertEquals(1, result.assessedControlCountN);
            System.assertEquals(1, result.noRiskEvidenceSurfacedControlCount);
            System.assertEquals(1, result.unresolvedOutcomeCount);
            System.assertEquals(0, result.unknownErrorControlCount);
        }
    }

    @IsTest
    static void nativeOnlyAndMissingRegistryRemainDegraded() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_Scan__c nativeScan = createScan(
                'coverage-native',
                false,
                SecuritySbsScanStampService.OVERLAY_MODE_NATIVE_ONLY,
                null,
                null,
                null
            );
            Security_Scan__c missingRegistryScan = createScan(
                'coverage-missing-registry',
                true,
                SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
                'coverage-registry-missing',
                'Coverage Missing Registry v1',
                System.now().addDays(-1)
            );
            Database.insert(
                buildOutcomeRow(
                    missingRegistryScan,
                    'MISSING-OUTCOME',
                    'Risk evidence',
                    null,
                    1,
                    'a'
                ),
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            SecuritySbsCoverageDerivationService.CoverageDerivation nativeResult = SecuritySbsCoverageDerivationService.deriveForScanId(
                nativeScan.Id
            );
            SecuritySbsCoverageDerivationService.CoverageDerivation missingResult = SecuritySbsCoverageDerivationService.deriveForScanId(
                missingRegistryScan.Id
            );
            Test.stopTest();

            System.assertEquals(false, nativeResult.derivationAvailable);
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_NATIVE_ONLY,
                nativeResult.degradedReason
            );
            System.assertEquals(0, nativeResult.totalControlCountM);
            System.assertEquals(0, nativeResult.assessedControlCountN);
            System.assertEquals(0, nativeResult.notAssessedControlCount);
            System.assertEquals(0, nativeResult.unresolvedOutcomeCount);

            System.assertEquals(false, missingResult.derivationAvailable);
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_MISSING,
                missingResult.degradedReason
            );
            System.assertEquals(null, missingResult.totalControlCountM);
            System.assertEquals(null, missingResult.assessedControlCountN);
            System.assertEquals(1, missingResult.unresolvedOutcomeCount);
        }
    }

    @IsTest
    static void mismatchAndEmptyRegistryRemainDegradedWithoutFallback() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c mismatchRegistry = createRegistry(
                'coverage-mismatch',
                'Coverage Mismatch v1',
                1
            );
            Security_SBS_Registry__c emptyRegistry = createRegistry(
                'coverage-empty',
                'Coverage Empty v1',
                0
            );
            Database.insert(
                new List<Security_SBS_Registry__c>{
                    mismatchRegistry,
                    emptyRegistry
                },
                AccessLevel.SYSTEM_MODE
            );
            Database.insert(
                buildControl(mismatchRegistry.Id, 'MISMATCH-001', 1, true),
                AccessLevel.SYSTEM_MODE
            );
            Database.insert(
                buildControl(emptyRegistry.Id, 'INACTIVE-001', 1, false),
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan__c mismatchScan = createStampedOverlayScan(
                'coverage-mismatch-scan',
                mismatchRegistry
            );
            Security_Scan__c emptyScan = createStampedOverlayScan(
                'coverage-empty-scan',
                emptyRegistry
            );
            Database.insert(
                buildOutcomeRow(
                    mismatchScan,
                    'MISMATCH-001',
                    'Risk evidence',
                    null,
                    1,
                    'a'
                ),
                AccessLevel.SYSTEM_MODE
            );
            Database.insert(
                buildOutcomeRow(
                    emptyScan,
                    'ORPHAN-001',
                    'Unknown/Error',
                    null,
                    0,
                    'a'
                ),
                AccessLevel.SYSTEM_MODE
            );

            mismatchRegistry.Version_Label__c = 'Coverage Mismatch v2';
            mismatchRegistry.Loaded_At__c = mismatchRegistry.Loaded_At__c.addMinutes(
                1
            );
            Database.update(mismatchRegistry, AccessLevel.SYSTEM_MODE);
            Test.startTest();
            SecuritySbsCoverageDerivationService.CoverageDerivation mismatchResult = SecuritySbsCoverageDerivationService.deriveForScanId(
                mismatchScan.Id
            );
            SecuritySbsCoverageDerivationService.CoverageDerivation emptyResult = SecuritySbsCoverageDerivationService.deriveForScanId(
                emptyScan.Id
            );
            Test.stopTest();

            System.assertEquals(false, mismatchResult.derivationAvailable);
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_MISMATCH,
                mismatchResult.degradedReason
            );
            System.assertEquals(null, mismatchResult.totalControlCountM);
            System.assertEquals(1, mismatchResult.unresolvedOutcomeCount);

            System.assertEquals(false, emptyResult.derivationAvailable);
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_EMPTY,
                emptyResult.degradedReason
            );
            System.assertEquals(0, emptyResult.totalControlCountM);
            System.assertEquals(0, emptyResult.assessedControlCountN);
            System.assertEquals(0, emptyResult.notAssessedControlCount);
            System.assertEquals(1, emptyResult.unresolvedOutcomeCount);
        }
    }

    @IsTest
    static void unexpectedStatusesDefaultToUnknownErrorAndNoDml() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = createRegistry(
                'coverage-unexpected-status',
                'Coverage Unexpected Status v1',
                2
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                new List<Security_SBS_Control__c>{
                    buildControl(registry.Id, 'PASS-001', 1, true),
                    buildControl(registry.Id, 'BLANK-001', 2, true)
                },
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan__c scan = createStampedOverlayScan(
                'coverage-unexpected-status-scan',
                registry
            );
            Database.insert(
                new List<Security_Scan_Detail__c>{
                    buildOutcomeRow(scan, 'PASS-001', 'Pass', null, 0, 'a'),
                    buildOutcomeRow(scan, 'BLANK-001', null, null, 0, 'a')
                },
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            Integer dmlRowsBefore = Limits.getDmlRows();
            SecuritySbsCoverageDerivationService.CoverageDerivation result = SecuritySbsCoverageDerivationService.deriveForScanId(
                scan.Id
            );
            System.assertEquals(dmlRowsBefore, Limits.getDmlRows());
            Test.stopTest();

            System.assertEquals(true, result.derivationAvailable);
            System.assertEquals(2, result.totalControlCountM);
            System.assertEquals(2, result.assessedControlCountN);
            System.assertEquals(2, result.unknownErrorControlCount);
            System.assertEquals(0, result.notAssessedControlCount);
        }
    }

    @IsTest
    static void nullSparseAndMalformedResolutionsRemainDeterministic() {
        SecuritySbsCoverageDerivationService.CoverageDerivation nullResult = SecuritySbsCoverageDerivationService.deriveFromResolution(
            null
        );
        System.assertEquals(false, nullResult.derivationAvailable);
        System.assertEquals(
            SecuritySbsStampedResolverService.STATUS_RESOLVER_UNAVAILABLE,
            nullResult.resolverStatusKey
        );
        System.assertEquals(
            SecuritySbsStampedResolverService.STATUS_RESOLVER_UNAVAILABLE,
            nullResult.degradedReason
        );
        System.assertEquals(
            'SBS coverage derivation could not resolve selected-scan context.',
            nullResult.limitation
        );
        System.assertEquals(0, nullResult.unresolvedOutcomeCount);
        System.assertEquals(0, nullResult.missingOutcomeCount);
        System.assertEquals(null, nullResult.totalControlCountM);
        System.assertEquals(null, nullResult.assessedControlCountN);

        SecuritySbsStampedResolverService.Resolution sparseResolution = new SecuritySbsStampedResolverService.Resolution();
        sparseResolution.resolverStatusKey = SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE;
        sparseResolution.overlayMode = SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY;
        sparseResolution.registryKey = 'sparse-registry';
        sparseResolution.registryVersionLabel = 'Sparse Registry v1';
        sparseResolution.registryLoadedAt = System.now().addDays(-1);
        sparseResolution.controls = null;
        sparseResolution.outcomes = null;
        sparseResolution.missingOutcomeMarkers = null;

        SecuritySbsCoverageDerivationService.CoverageDerivation sparseResult = SecuritySbsCoverageDerivationService.deriveFromResolution(
            sparseResolution
        );
        System.assertEquals(false, sparseResult.derivationAvailable);
        System.assertEquals(true, sparseResult.legacyOrPreCatalogue);
        System.assertEquals(0, sparseResult.totalControlCountM);
        System.assertEquals(0, sparseResult.assessedControlCountN);
        System.assertEquals(0, sparseResult.riskEvidenceControlCount);
        System.assertEquals(0, sparseResult.noRiskEvidenceSurfacedControlCount);
        System.assertEquals(0, sparseResult.unknownErrorControlCount);
        System.assertEquals(0, sparseResult.notAssessedControlCount);
        System.assertEquals(0, sparseResult.unresolvedOutcomeCount);
        System.assertEquals(0, sparseResult.missingOutcomeCount);
        System.assertEquals(null, sparseResult.degradedReason);
        System.assertEquals('sparse-registry', sparseResult.registryKey);

        SecuritySbsStampedResolverService.Resolution malformedResolution = new SecuritySbsStampedResolverService.Resolution();
        malformedResolution.resolverStatusKey = 'unexpected_status';
        malformedResolution.controls = null;
        malformedResolution.outcomes = null;
        malformedResolution.missingOutcomeMarkers = null;

        SecuritySbsCoverageDerivationService.CoverageDerivation malformedResult = SecuritySbsCoverageDerivationService.deriveFromResolution(
            malformedResolution
        );
        System.assertEquals(false, malformedResult.derivationAvailable);
        System.assertEquals(
            'unexpected_status',
            malformedResult.degradedReason
        );
        System.assertEquals(null, malformedResult.totalControlCountM);
        System.assertEquals(null, malformedResult.assessedControlCountN);
        System.assertEquals(0, malformedResult.unresolvedOutcomeCount);
        System.assertEquals(0, malformedResult.missingOutcomeCount);

        malformedResolution.missingOutcomeMarkers = new List<SecuritySbsStampedResolverService.OutcomeDescriptor>{
            null,
            buildOutcomeDescriptor(null, null, null),
            buildOutcomeDescriptor('MISSING-001', null, null),
            buildOutcomeDescriptor('MISSING-001', 'Risk evidence', null),
            buildOutcomeDescriptor('MISSING-002', null, null)
        };
        SecuritySbsCoverageDerivationService.CoverageDerivation deduplicatedMarkerResult = SecuritySbsCoverageDerivationService.deriveFromResolution(
            malformedResolution
        );
        System.assertEquals(
            false,
            deduplicatedMarkerResult.derivationAvailable
        );
        System.assertEquals(2, deduplicatedMarkerResult.missingOutcomeCount);
    }

    @IsTest
    static void duplicateDescriptorsUseFirstValidOutcomeAndFallbacks() {
        SecuritySbsStampedResolverService.Resolution resolution = new SecuritySbsStampedResolverService.Resolution();
        resolution.resolverStatusKey = SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE;
        resolution.controls = new List<SecuritySbsStampedResolverService.ControlDescriptor>{
            null,
            buildControlDescriptor(null),
            buildControlDescriptor('CONTROL-A'),
            buildControlDescriptor('CONTROL-A'),
            buildControlDescriptor('CONTROL-B'),
            buildControlDescriptor('CONTROL-C')
        };
        resolution.outcomes = new List<SecuritySbsStampedResolverService.OutcomeDescriptor>{
            null,
            buildOutcomeDescriptor(null, null, null),
            buildOutcomeDescriptor('OUT-OF-SCOPE', 'Unknown/Error', null),
            buildOutcomeDescriptor('OUT-OF-SCOPE', 'Risk evidence', null),
            buildOutcomeDescriptor(
                'CONTROL-A',
                'No risk evidence surfaced',
                SecuritySbsStampedResolverService.OUTCOME_UNRESOLVED_FOR_VERSION
            ),
            buildOutcomeDescriptor('CONTROL-A', 'Risk evidence', null),
            buildOutcomeDescriptor(
                'CONTROL-A',
                'No risk evidence surfaced',
                null
            ),
            buildOutcomeDescriptor(
                'CONTROL-B',
                null,
                SecuritySbsStampedResolverService.OUTCOME_MISSING_FOR_CONTROL
            )
        };
        resolution.missingOutcomeMarkers = new List<SecuritySbsStampedResolverService.OutcomeDescriptor>();

        SecuritySbsCoverageDerivationService.CoverageDerivation result = SecuritySbsCoverageDerivationService.deriveFromResolution(
            resolution
        );

        System.assertEquals(false, result.derivationAvailable);
        System.assertEquals(true, result.legacyOrPreCatalogue);
        System.assertEquals(3, result.totalControlCountM);
        System.assertEquals(3, result.assessedControlCountN);
        System.assertEquals(1, result.riskEvidenceControlCount);
        System.assertEquals(0, result.noRiskEvidenceSurfacedControlCount);
        System.assertEquals(2, result.unknownErrorControlCount);
        System.assertEquals(0, result.notAssessedControlCount);
        System.assertEquals(2, result.unresolvedOutcomeCount);
        System.assertEquals(2, result.missingOutcomeCount);
        System.assertEquals(null, result.degradedReason);
    }

    @IsTest
    static void retainedM1DispositionCountsReconcileToOfficialTotal() {
        SecuritySbsStampedResolverService.Resolution resolution = new SecuritySbsStampedResolverService.Resolution();
        resolution.resolverStatusKey = SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE;
        resolution.overlayMode = SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY;
        resolution.registryKey = 'sbs-official-2025';
        resolution.registryVersionLabel = 'Official SBS 2025';
        resolution.registryLoadedAt = System.now().addDays(-1);
        resolution.mappingRevision = 1;
        resolution.controls = new List<SecuritySbsStampedResolverService.ControlDescriptor>();
        resolution.outcomes = new List<SecuritySbsStampedResolverService.OutcomeDescriptor>();
        resolution.missingOutcomeMarkers = new List<SecuritySbsStampedResolverService.OutcomeDescriptor>();

        for (Integer index = 1; index <= 45; index++) {
            String controlKey = 'M1-' + String.valueOf(index);
            resolution.controls.add(buildControlDescriptor(controlKey));
            SecuritySbsStampedResolverService.OutcomeDescriptor outcome = buildOutcomeDescriptor(
                controlKey,
                'Not assessed',
                null
            );
            outcome.coverageStatus = index <= 10
                ? SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE
                : index <= 27
                      ? SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED
                      : SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED;
            resolution.outcomes.add(outcome);
        }

        SecuritySbsCoverageDerivationService.CoverageDerivation result = SecuritySbsCoverageDerivationService.deriveFromResolution(
            resolution
        );

        System.assertEquals(true, result.derivationAvailable);
        System.assertEquals(true, result.catalogueBacked);
        System.assertEquals(false, result.legacyOrPreCatalogue);
        System.assertEquals(1, result.mappingRevision);
        System.assertEquals(45, result.officialControlCount);
        System.assertEquals(10, result.partialEvidenceControlCount);
        System.assertEquals(17, result.manualRequiredControlCount);
        System.assertEquals(18, result.notCoveredControlCount);
        System.assertEquals(true, result.coverageCountsReconcile);
    }

    @IsTest
    static void preCatalogueAndNotEvaluatedOutcomesNeedReview() {
        SecuritySbsStampedResolverService.Resolution resolution = new SecuritySbsStampedResolverService.Resolution();
        resolution.resolverStatusKey = SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE;
        resolution.overlayMode = SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY;
        resolution.registryKey = 'legacy-sbs';
        resolution.registryVersionLabel = 'Legacy SBS';
        resolution.controls = new List<SecuritySbsStampedResolverService.ControlDescriptor>{
            buildControlDescriptor('LEGACY-001')
        };
        SecuritySbsStampedResolverService.OutcomeDescriptor outcome = buildOutcomeDescriptor(
            'LEGACY-001',
            'Not assessed',
            null
        );
        outcome.coverageStatus = SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED;
        resolution.outcomes = new List<SecuritySbsStampedResolverService.OutcomeDescriptor>{
            outcome
        };
        resolution.missingOutcomeMarkers = new List<SecuritySbsStampedResolverService.OutcomeDescriptor>();

        SecuritySbsCoverageDerivationService.CoverageDerivation result = SecuritySbsCoverageDerivationService.deriveFromResolution(
            resolution
        );

        System.assertEquals(false, result.derivationAvailable);
        System.assertEquals(false, result.catalogueBacked);
        System.assertEquals(true, result.legacyOrPreCatalogue);
        System.assertEquals(1, result.officialControlCount);
        System.assertEquals(false, result.coverageCountsReconcile);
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
        scan.Summary__c = 'SBS coverage derivation test scan.';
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
        Integer controlCount
    ) {
        Security_SBS_Registry__c registry = new Security_SBS_Registry__c();
        registry.Name = registryKey;
        registry.Registry_Key__c = registryKey;
        registry.Version_Label__c = versionLabel;
        registry.Source_Label__c = 'SBS coverage derivation test';
        registry.Is_Current__c = false;
        registry.Status__c = 'Current';
        registry.Loaded_At__c = System.now().addDays(-1);
        registry.Control_Count__c = controlCount;
        registry.Mapping_Revision__c = 1;
        return registry;
    }

    private static Security_SBS_Control__c buildControl(
        Id registryId,
        String controlKey,
        Integer displayOrder,
        Boolean isActive
    ) {
        Security_SBS_Control__c control = new Security_SBS_Control__c();
        control.Name = String.valueOf(registryId) + ':' + controlKey;
        control.Registry__c = registryId;
        control.Registry_Control_Key__c =
            String.valueOf(registryId) +
            ':' +
            controlKey;
        control.Control_Key__c = controlKey;
        control.Control_Title__c = 'Coverage control ' + controlKey;
        control.Domain_Label__c = 'Coverage Domain';
        control.Category_Label__c = 'Coverage Category';
        control.Coverage_Status__c = SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED;
        control.Scanner_Family_Key__c = 'connected_apps';
        control.Display_Order__c = displayOrder;
        control.Is_Active__c = isActive;
        return control;
    }

    private static SecuritySbsStampedResolverService.ControlDescriptor buildControlDescriptor(
        String controlKey
    ) {
        SecuritySbsStampedResolverService.ControlDescriptor control = new SecuritySbsStampedResolverService.ControlDescriptor();
        control.controlKey = controlKey;
        return control;
    }

    private static SecuritySbsStampedResolverService.OutcomeDescriptor buildOutcomeDescriptor(
        String metricKey,
        String outcomeStatus,
        String resolverStatusKey
    ) {
        SecuritySbsStampedResolverService.OutcomeDescriptor outcome = new SecuritySbsStampedResolverService.OutcomeDescriptor();
        outcome.metricKey = metricKey;
        outcome.outcomeStatus = outcomeStatus;
        outcome.resolverStatusKey = resolverStatusKey;
        return outcome;
    }

    private static Security_Scan_Detail__c buildOutcomeRow(
        Security_Scan__c scan,
        String metricKey,
        String status,
        String apiType,
        Integer countValue,
        String detailSuffix
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scan.Id;
        detail.DetailKey__c =
            'sbs_control_outcome:' +
            String.valueOf(scan.Id) +
            ':' +
            metricKey +
            ':' +
            detailSuffix;
        detail.Section__c = 'SBS Control Outcomes';
        detail.DetailType__c = 'sbs_control_outcome';
        detail.MetricKey__c = metricKey;
        detail.Status__c = status;
        detail.ApiType__c = apiType;
        detail.SBS_Coverage_Status__c = SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE;
        detail.Count__c = countValue;
        detail.Evidence__c = 'Coverage derivation test outcome row.';
        detail.SensitiveDataRedacted__c = true;
        detail.LastObservedAt__c = System.now();
        detail.RetainUntil__c = scan.RetainUntil__c;
        detail.Source_Org__c = scan.Source_Org__c;
        return detail;
    }
}
