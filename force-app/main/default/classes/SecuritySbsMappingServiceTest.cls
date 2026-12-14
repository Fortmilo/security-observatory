@IsTest
private class SecuritySbsMappingServiceTest {
    @IsTest
    static void noCurrentRegistryReturnsUnavailableWithoutFallback() {
        SecuritySbsMappingService.clearCurrentRegistryResolutionForTest();

        SecuritySbsMappingService.CurrentRegistryResolution resolution = SecuritySbsMappingService.resolveCurrentRegistry();
        SecuritySbsMappingService.MappingResult mapping = SecuritySbsMappingService.resolveFamilyMapping(
            'health_check',
            resolution.mappingContext
        );

        assertMissingRegistryContext(resolution.mappingContext);
        System.assertEquals(
            SecuritySbsMappingService.REGISTRY_STATUS_KEY_NO_CURRENT_REGISTRY,
            resolution.status.statusKey
        );
        System.assertEquals(
            SecuritySbsMappingService.REGISTRY_STATUS_LABEL_NO_CURRENT_REGISTRY,
            resolution.status.statusLabel
        );
        System.assertEquals(
            SecuritySbsMappingService.REGISTRY_SOURCE_LABEL_NOT_AVAILABLE,
            resolution.status.sourceLabel
        );
        System.assertEquals(
            SecuritySbsMappingService.MAPPING_STATUS_NOT_AVAILABLE,
            mapping.mappingStatus
        );
        System.assertEquals(
            SecuritySbsMappingService.ALIGNMENT_TYPE_NOT_ASSESSED,
            mapping.alignmentType
        );
        System.assertEquals(
            SecuritySbsMappingService.EVALUATION_STATUS_NOT_ASSESSED,
            mapping.evaluationStatus
        );
        System.assert(mapping.limitation.contains('no runtime catalogue'));
        assertRegistryStatusDoesNotContainUnsafeDetail(resolution.status);
    }

    @IsTest
    static void schemaCurrentRegistryBuildsMappingsFromCopiedRows() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsMappingService.clearCurrentRegistryResolutionForTest();
            Security_SBS_Registry__c registry = buildRegistryRecord(
                'SBS_V0_4_0_M1',
                'v0.4.0',
                'Parsed fixture registry',
                true,
                'Current',
                Datetime.newInstanceGmt(2026, 7, 19, 12, 30, 0)
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);

            Security_SBS_Control__c acs004 = buildControl(
                registry.Id,
                'SBS-ACS-004',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                'permission_risk',
                'permission_risk;data_exfiltration',
                1
            );
            Security_SBS_Control__c acs008 = buildControl(
                registry.Id,
                'SBS-ACS-008',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                'api_access',
                'api_access;permission_risk',
                2
            );
            Security_SBS_Control__c manual = buildControl(
                registry.Id,
                'SBS-MANUAL',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED,
                null,
                null,
                3
            );
            Database.insert(
                new List<Security_SBS_Control__c>{ acs004, acs008, manual },
                AccessLevel.SYSTEM_MODE
            );

            SecuritySbsMappingService.CurrentRegistryResolution resolution = SecuritySbsMappingService.resolveCurrentRegistry();
            SecuritySbsMappingService.MappingResult permission = SecuritySbsMappingService.resolveFamilyMapping(
                'permission_risk',
                resolution.mappingContext
            );
            SecuritySbsMappingService.MappingResult dataExfiltration = SecuritySbsMappingService.resolveFamilyMapping(
                'data_exfiltration',
                resolution.mappingContext
            );
            SecuritySbsMappingService.MappingResult apiAccess = SecuritySbsMappingService.resolveFamilyMapping(
                'api_access',
                resolution.mappingContext
            );
            SecuritySbsMappingService.MappingResult connectedApps = SecuritySbsMappingService.resolveFamilyMapping(
                'connected_apps',
                resolution.mappingContext
            );

            System.assertEquals(
                true,
                resolution.mappingContext.currentRegistryAvailable
            );
            System.assertEquals(
                'v0.4.0',
                resolution.mappingContext.registryVersion
            );
            System.assertEquals(
                SecuritySbsMappingService.REGISTRY_STATUS_KEY_SCHEMA_CURRENT,
                resolution.status.statusKey
            );
            System.assertEquals(
                '2026-07-19 12:30:00Z',
                resolution.status.lastLoadedLabel
            );
            assertCopiedMapping(
                permission,
                'SBS-ACS-004; SBS-ACS-008',
                'permission_risk'
            );
            assertCopiedMapping(
                dataExfiltration,
                'SBS-ACS-004',
                'data_exfiltration'
            );
            assertCopiedMapping(apiAccess, 'SBS-ACS-008', 'api_access');
            System.assertEquals(
                SecuritySbsMappingService.MAPPING_STATUS_NOT_MAPPED,
                connectedApps.mappingStatus
            );
            System.assertEquals(
                SecuritySbsMappingService.ALIGNMENT_REFERENCE_NOT_MAPPED,
                connectedApps.alignmentReference
            );
            assertRegistryStatusDoesNotContainUnsafeDetail(resolution.status);
        }
    }

    @IsTest
    static void mismatchedCopiedRowIsIgnoredWithoutRepair() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = buildRegistryRecord(
                'mapping-mismatch',
                'v0.4.0',
                'Parsed fixture registry',
                true,
                'Current',
                System.now()
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(
                    registry.Id,
                    'SBS-MISMATCH',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                    'data_exfiltration',
                    'permission_risk;data_exfiltration',
                    1
                ),
                AccessLevel.SYSTEM_MODE
            );

            SecuritySbsMappingService.CurrentRegistryResolution resolution = SecuritySbsMappingService.resolveCurrentRegistry();
            SecuritySbsMappingService.MappingResult permission = SecuritySbsMappingService.resolveFamilyMapping(
                'permission_risk',
                resolution.mappingContext
            );
            SecuritySbsMappingService.MappingResult dataExfiltration = SecuritySbsMappingService.resolveFamilyMapping(
                'data_exfiltration',
                resolution.mappingContext
            );

            System.assertEquals(
                SecuritySbsMappingService.MAPPING_STATUS_NOT_MAPPED,
                permission.mappingStatus
            );
            System.assertEquals(
                SecuritySbsMappingService.MAPPING_STATUS_NOT_MAPPED,
                dataExfiltration.mappingStatus
            );
        }
    }

    @IsTest
    static void multipleCurrentRegistriesReturnConflictWithoutSelection() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Database.insert(
                new List<Security_SBS_Registry__c>{
                    buildRegistryRecord(
                        'mapping-conflict-a',
                        'v0.4.0',
                        'Registry A',
                        true,
                        'Current',
                        System.now()
                    ),
                    buildRegistryRecord(
                        'mapping-conflict-b',
                        'v0.4.0',
                        'Registry B',
                        true,
                        'Current',
                        System.now()
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            SecuritySbsMappingService.CurrentRegistryResolution resolution = SecuritySbsMappingService.resolveCurrentRegistry();

            assertMissingRegistryContext(resolution.mappingContext);
            System.assertEquals(
                SecuritySbsMappingService.REGISTRY_STATUS_KEY_CONFLICT,
                resolution.status.statusKey
            );
            System.assertEquals(
                SecuritySbsMappingService.REGISTRY_VERSION_LABEL_CONFLICT,
                resolution.status.versionLabel
            );
            System.assert(
                resolution.status.limitation.contains('no registry is selected')
            );
            assertRegistryStatusDoesNotContainUnsafeDetail(resolution.status);
        }
    }

    @IsTest
    static void blankSchemaRegistryFieldsNormaliseSafely() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Database.insert(
                buildRegistryRecord(
                    'mapping-blank',
                    '   ',
                    '   ',
                    true,
                    'Current',
                    null
                ),
                AccessLevel.SYSTEM_MODE
            );

            SecuritySbsMappingService.CurrentRegistryResolution resolution = SecuritySbsMappingService.resolveCurrentRegistry();

            System.assertEquals(
                SecuritySbsMappingService.REGISTRY_STATUS_KEY_SCHEMA_CURRENT,
                resolution.status.statusKey
            );
            System.assertEquals(
                SecuritySbsMappingService.REGISTRY_VERSION_LABEL_NOT_AVAILABLE,
                resolution.status.versionLabel
            );
            System.assertEquals(
                SecuritySbsMappingService.REGISTRY_SOURCE_LABEL_PARSED_STORAGE,
                resolution.status.sourceLabel
            );
            System.assertEquals(
                SecuritySbsMappingService.REGISTRY_LAST_LOADED_LABEL_NOT_AVAILABLE,
                resolution.status.lastLoadedLabel
            );
            System.assertEquals(
                SecuritySbsMappingService.MAPPING_STATUS_NOT_AVAILABLE,
                SecuritySbsMappingService.resolveFamilyMapping(
                        'health_check',
                        resolution.mappingContext
                    )
                    .mappingStatus
            );
            assertRegistryStatusDoesNotContainUnsafeDetail(resolution.status);
        }
    }

    @IsTest
    static void testOverrideUsesDefensiveCopiedMappingContext() {
        List<SecuritySbsMappingService.CopiedControlMapping> copiedMappings = new List<SecuritySbsMappingService.CopiedControlMapping>{
            copiedMapping(
                'SBS-SECCONF-002',
                SecuritySbsMappingService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                new List<String>{ 'health_check' }
            )
        };
        SecuritySbsMappingService.setCurrentRegistryResolutionForTest(
            '  v0.4.0  ',
            copiedMappings
        );
        copiedMappings[0].orderedFamilyKeys.clear();

        SecuritySbsMappingService.CurrentRegistryResolution first = SecuritySbsMappingService.resolveCurrentRegistry();
        SecuritySbsMappingService.CurrentRegistryResolution second = SecuritySbsMappingService.resolveCurrentRegistry();
        SecuritySbsMappingService.clearCurrentRegistryResolutionForTest();

        System.assertEquals('v0.4.0', first.mappingContext.registryVersion);
        assertCopiedMapping(
            SecuritySbsMappingService.resolveFamilyMapping(
                'health_check',
                first.mappingContext
            ),
            'SBS-SECCONF-002',
            'health_check'
        );
        assertCopiedMapping(
            SecuritySbsMappingService.resolveFamilyMapping(
                'health_check',
                second.mappingContext
            ),
            'SBS-SECCONF-002',
            'health_check'
        );
        System.assertEquals(
            SecuritySbsMappingService.REGISTRY_STATUS_KEY_CURRENT,
            first.status.statusKey
        );
    }

    @IsTest
    static void copiedFamilyFieldResolverEnforcesPluralContract() {
        SecuritySbsMappingService.CopiedFamilyResolution blank = SecuritySbsMappingService.resolveCopiedFamilyKeys(
            ' ',
            ' '
        );
        SecuritySbsMappingService.CopiedFamilyResolution legacy = SecuritySbsMappingService.resolveCopiedFamilyKeys(
            null,
            ' API Access '
        );
        SecuritySbsMappingService.CopiedFamilyResolution matching = SecuritySbsMappingService.resolveCopiedFamilyKeys(
            'permission_risk; data-exfiltration',
            'permission risk'
        );
        SecuritySbsMappingService.CopiedFamilyResolution pluralOnly = SecuritySbsMappingService.resolveCopiedFamilyKeys(
            'api_access;permission_risk',
            null
        );

        System.assertEquals(true, blank.isValid);
        System.assertEquals(0, blank.orderedFamilyKeys.size());
        System.assertEquals(true, legacy.isValid);
        System.assertEquals(true, legacy.usedLegacyFallback);
        System.assertEquals(
            new List<String>{ 'api_access' },
            legacy.orderedFamilyKeys
        );
        System.assertEquals(true, matching.isValid);
        System.assertEquals(
            new List<String>{ 'permission_risk', 'data_exfiltration' },
            matching.orderedFamilyKeys
        );
        System.assertEquals(true, pluralOnly.isValid);
        System.assertEquals(
            'api_access; permission_risk',
            SecuritySbsMappingService.displayCopiedFamilyKeys(
                pluralOnly,
                'Not mapped'
            )
        );
        System.assertEquals(
            'Not mapped',
            SecuritySbsMappingService.displayCopiedFamilyKeys(
                null,
                'Not mapped'
            )
        );
    }

    @IsTest
    static void copiedFamilyFieldResolverRejectsMalformedOrConflictingRows() {
        List<SecuritySbsMappingService.CopiedFamilyResolution> invalid = new List<SecuritySbsMappingService.CopiedFamilyResolution>{
            SecuritySbsMappingService.resolveCopiedFamilyKeys(
                'permission_risk;data_exfiltration',
                'data_exfiltration'
            ),
            SecuritySbsMappingService.resolveCopiedFamilyKeys(
                ';permission_risk',
                'permission_risk'
            ),
            SecuritySbsMappingService.resolveCopiedFamilyKeys(
                'permission_risk;',
                'permission_risk'
            ),
            SecuritySbsMappingService.resolveCopiedFamilyKeys(
                'permission_risk;;data_exfiltration',
                'permission_risk'
            ),
            SecuritySbsMappingService.resolveCopiedFamilyKeys(
                'permission_risk;permission_risk',
                'permission_risk'
            ),
            SecuritySbsMappingService.resolveCopiedFamilyKeys(
                'unknown_family',
                null
            ),
            SecuritySbsMappingService.resolveCopiedFamilyKeys(
                null,
                'unknown_family'
            )
        };

        for (
            SecuritySbsMappingService.CopiedFamilyResolution resolution : invalid
        ) {
            System.assertEquals(false, resolution.isValid);
            System.assertEquals(0, resolution.orderedFamilyKeys.size());
        }
    }

    @IsTest
    static void conflictingCoverageForFamilyFailsClosed() {
        SecuritySbsMappingService.RegistryContext context = SecuritySbsMappingService.currentRegistryContext(
            'v0.4.0',
            new List<SecuritySbsMappingService.CopiedControlMapping>{
                copiedMapping(
                    'SBS-A',
                    SecuritySbsMappingService.COVERAGE_STATUS_AUTOMATED,
                    new List<String>{ 'health_check' }
                ),
                copiedMapping(
                    'SBS-B',
                    SecuritySbsMappingService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                    new List<String>{ 'health_check' }
                ),
                copiedMapping(
                    null,
                    SecuritySbsMappingService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                    new List<String>{ 'permission_risk' }
                ),
                copiedMapping(
                    'SBS-C',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED,
                    new List<String>{ 'permission_risk' }
                ),
                null
            }
        );

        System.assertEquals(
            SecuritySbsMappingService.MAPPING_STATUS_NOT_MAPPED,
            SecuritySbsMappingService.resolveFamilyMapping(
                    'health_check',
                    context
                )
                .mappingStatus
        );
        System.assertEquals(
            SecuritySbsMappingService.MAPPING_STATUS_NOT_MAPPED,
            SecuritySbsMappingService.resolveFamilyMapping(
                    'permission_risk',
                    context
                )
                .mappingStatus
        );
    }

    @IsTest
    static void unresolvedFamilyEvidenceRemainsNotAssessed() {
        SecuritySbsMappingService.RegistryContext context = SecuritySbsMappingService.currentRegistryContext(
            'v0.4.0',
            new List<SecuritySbsMappingService.CopiedControlMapping>{
                copiedMapping(
                    'SBS-ACS-004',
                    SecuritySbsMappingService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                    new List<String>{ 'permission_risk' }
                )
            }
        );

        for (
            String state : new List<String>{
                SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                SecurityScannerFamilyEvidenceService.STATE_UNKNOWN,
                SecurityScannerFamilyEvidenceService.STATE_NOT_RETURNED,
                SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED,
                SecurityScannerFamilyEvidenceService.STATE_SKIPPED
            }
        ) {
            SecuritySbsMappingService.MappingResult result = SecuritySbsMappingService.resolveFamilyMapping(
                'permission_risk',
                state,
                context
            );
            System.assertEquals(
                SecuritySbsMappingService.EVALUATION_STATUS_NOT_ASSESSED,
                result.evaluationStatus
            );
            System.assert(result.limitation.contains('not assessed'));
        }
    }

    @IsTest
    static void extendedChecksAndUnknownFamiliesRemainAdvisory() {
        SecuritySbsMappingService.MappingResult extended = SecuritySbsMappingService.resolveFamilyMapping(
            'automated_freeze_audit',
            SecuritySbsMappingService.missingRegistryContext()
        );
        SecuritySbsMappingService.MappingResult unknown = SecuritySbsMappingService.resolveFamilyMapping(
            null,
            SecuritySbsMappingService.currentRegistryContext(
                'v0.4.0',
                new List<SecuritySbsMappingService.CopiedControlMapping>()
            )
        );

        System.assertEquals(
            SecuritySbsMappingService.ALIGNMENT_TYPE_EXTENDED_CHECK,
            extended.alignmentType
        );
        System.assertEquals(
            SecuritySbsMappingService.COVERAGE_STATUS_EXTENDED_CHECK,
            extended.coverageStatus
        );
        System.assertEquals(
            SecuritySbsMappingService.MAPPING_STATUS_NOT_MAPPED,
            unknown.mappingStatus
        );
        assertResultDoesNotContainUnsafeClaim(extended);
        assertResultDoesNotContainUnsafeClaim(unknown);
    }

    @IsTest
    static void metricAndCatalogueResolutionUseCopiedContext() {
        SecuritySbsMappingService.RegistryContext context = SecuritySbsMappingService.currentRegistryContext(
            'v0.4.0',
            new List<SecuritySbsMappingService.CopiedControlMapping>{
                copiedMapping(
                    'SBS-SECCONF-002',
                    SecuritySbsMappingService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                    new List<String>{ 'health_check' }
                )
            }
        );

        SecuritySbsMappingService.MappingResult metricResult = SecuritySbsMappingService.resolveMetricFamilyMapping(
            'healthcheck.score',
            context
        );
        SecuritySbsMappingService.MappingResult unknownMetric = SecuritySbsMappingService.resolveMetricFamilyMapping(
            'unknown.metric',
            context
        );
        List<SecuritySbsMappingService.MappingResult> catalogueResults = SecuritySbsMappingService.resolveFamilyMappings(
            context
        );

        System.assertEquals('health_check', metricResult.scannerFamilyKey);
        System.assertEquals(
            SecuritySbsMappingService.MAPPING_STATUS_COPIED,
            metricResult.mappingStatus
        );
        System.assertEquals(
            SecuritySbsMappingService.MAPPING_STATUS_NOT_MAPPED,
            unknownMetric.mappingStatus
        );
        System.assertEquals(
            SecurityScannerFamilyEvidenceService.getFamilyCatalogue().size(),
            catalogueResults.size()
        );
    }

    private static SecuritySbsMappingService.CopiedControlMapping copiedMapping(
        String controlKey,
        String coverageStatus,
        List<String> familyKeys
    ) {
        return new SecuritySbsMappingService.CopiedControlMapping(
            controlKey,
            coverageStatus,
            familyKeys
        );
    }

    private static void assertCopiedMapping(
        SecuritySbsMappingService.MappingResult result,
        String expectedReference,
        String expectedFamily
    ) {
        System.assertEquals(expectedFamily, result.scannerFamilyKey);
        System.assertEquals(
            SecuritySbsMappingService.MAPPING_STATUS_COPIED,
            result.mappingStatus
        );
        System.assertEquals(
            SecuritySbsMappingService.ALIGNMENT_TYPE_PARTIAL_EVIDENCE,
            result.alignmentType
        );
        System.assertEquals(expectedReference, result.alignmentReference);
        System.assertEquals(
            SecuritySbsMappingService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
            result.coverageStatus
        );
        System.assertEquals(
            SecuritySbsMappingService.EVALUATION_STATUS_NOT_EVALUATED,
            result.evaluationStatus
        );
        System.assertEquals('v0.4.0', result.registryVersion);
        assertResultDoesNotContainUnsafeClaim(result);
    }

    private static Security_SBS_Registry__c buildRegistryRecord(
        String registryKey,
        String versionLabel,
        String sourceLabel,
        Boolean isCurrent,
        String status,
        Datetime loadedAt
    ) {
        Security_SBS_Registry__c registry = new Security_SBS_Registry__c();
        registry.Name = registryKey;
        registry.Registry_Key__c = registryKey;
        registry.Version_Label__c = versionLabel;
        registry.Source_Label__c = sourceLabel;
        registry.Is_Current__c = isCurrent;
        registry.Status__c = status;
        registry.Loaded_At__c = loadedAt;
        registry.Control_Count__c = 3;
        return registry;
    }

    private static Security_SBS_Control__c buildControl(
        Id registryId,
        String controlKey,
        String coverageStatus,
        String singularFamilyKey,
        String pluralFamilyKeys,
        Integer displayOrder
    ) {
        Security_SBS_Control__c control = new Security_SBS_Control__c();
        control.Name = 'mapping::' + controlKey;
        control.Registry__c = registryId;
        control.Registry_Control_Key__c = 'mapping::' + controlKey;
        control.Control_Key__c = controlKey;
        control.Control_Title__c = 'Control ' + controlKey;
        control.Domain_Label__c = 'Mapping domain';
        control.Category_Label__c = 'Mapping category';
        control.Coverage_Status__c = coverageStatus;
        control.Scanner_Family_Key__c = singularFamilyKey;
        control.Scanner_Family_Keys__c = pluralFamilyKeys;
        control.Display_Order__c = displayOrder;
        control.Is_Active__c = true;
        return control;
    }

    private static void assertMissingRegistryContext(
        SecuritySbsMappingService.RegistryContext context
    ) {
        System.assertNotEquals(null, context);
        System.assertEquals(false, context.currentRegistryAvailable);
        System.assertEquals(null, context.registryVersion);
    }

    private static void assertResultDoesNotContainUnsafeClaim(
        SecuritySbsMappingService.MappingResult result
    ) {
        String flattened = String.join(
                new List<String>{
                    String.valueOf(result.scannerFamilyKey),
                    String.valueOf(result.mappingStatus),
                    String.valueOf(result.alignmentType),
                    String.valueOf(result.alignmentReference),
                    String.valueOf(result.coverageStatus),
                    String.valueOf(result.evaluationStatus),
                    String.valueOf(result.registryVersion),
                    String.valueOf(result.limitation)
                },
                '|'
            )
            .toLowerCase();
        for (
            String forbidden : new List<String>{
                'pa' + 'ss',
                'cl' + 'ean',
                'certifi' + 'cation',
                'remedi' + 'ation',
                'enforce' + 'ment'
            }
        ) {
            System.assertEquals(false, flattened.contains(forbidden));
        }
    }

    private static void assertRegistryStatusDoesNotContainUnsafeDetail(
        SecuritySbsMappingService.RegistryStatus status
    ) {
        String flattened = String.join(
                new List<String>{
                    status.statusKey,
                    status.statusLabel,
                    status.versionLabel,
                    status.sourceLabel,
                    status.limitation,
                    status.lastLoadedLabel
                },
                '|'
            )
            .toLowerCase();
        for (
            String forbidden : new List<String>{
                '<xml',
                'stacktrace',
                'authorization',
                'session',
                'token',
                'secret',
                'password',
                'private key',
                'pa' + 'ss',
                'cl' + 'ean',
                'certifi' + 'cation'
            }
        ) {
            System.assertEquals(false, flattened.contains(forbidden));
        }
    }
}
