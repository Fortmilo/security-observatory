@IsTest
private class SecuritySbsMappingCatalogueReaderTest {
    private static final String VERSION = 'v9.9.9';
    private static final String APPROVED_M1_VERSION = 'v0.4.0';
    private static final String UNKNOWN_VERSION = 'v0.0.0-reader-zero-records';
    private static final String CONTROL_A = 'SBS-TEST-A';
    private static final String CONTROL_B = 'SBS-TEST-B';

    @IsTest
    static void productionReadForUnknownVersionReturnsAbsentAndIsReadOnly() {
        Integer queriesBefore;
        Integer dmlBefore;
        Integer calloutsBefore;
        Integer queueablesBefore;
        Integer futuresBefore;
        Integer queriesAfter;
        Integer dmlAfter;
        Integer calloutsAfter;
        Integer queueablesAfter;
        Integer futuresAfter;

        Test.startTest();
        queriesBefore = Limits.getQueries();
        dmlBefore = Limits.getDmlStatements();
        calloutsBefore = Limits.getCallouts();
        queueablesBefore = Limits.getQueueableJobs();
        futuresBefore = Limits.getFutureCalls();
        SecuritySbsMappingCatalogueReaderService.CatalogueReadResult result = SecuritySbsMappingCatalogueReaderService.read(
            UNKNOWN_VERSION,
            new Set<String>{ CONTROL_A }
        );
        queriesAfter = Limits.getQueries();
        dmlAfter = Limits.getDmlStatements();
        calloutsAfter = Limits.getCallouts();
        queueablesAfter = Limits.getQueueableJobs();
        futuresAfter = Limits.getFutureCalls();
        Test.stopTest();

        assertAbsent(result);
        System.assertEquals(
            0,
            queriesAfter - queriesBefore,
            'Custom metadata reads must not consume the standard SOQL query limit.'
        );
        System.assertEquals(0, dmlAfter - dmlBefore);
        System.assertEquals(0, calloutsAfter - calloutsBefore);
        System.assertEquals(0, queueablesAfter - queueablesBefore);
        System.assertEquals(0, futuresAfter - futuresBefore);
    }

    @IsTest
    static void productionReadForApprovedM1ReturnsExactValidatedCatalogue() {
        Set<String> partialEvidenceControlIds = buildApprovedM1PartialEvidenceControlIds();
        Set<String> manualRequiredControlIds = buildApprovedM1ManualRequiredControlIds();
        Set<String> notCoveredControlIds = buildApprovedM1NotCoveredControlIds();
        Set<String> expectedControlIds = buildApprovedM1ControlIds();
        Map<String, List<String>> expectedFamiliesByControl = buildApprovedM1FamiliesByControl();

        Test.startTest();
        SecuritySbsMappingCatalogueReaderService.CatalogueReadResult result = SecuritySbsMappingCatalogueReaderService.read(
            APPROVED_M1_VERSION,
            expectedControlIds
        );
        Test.stopTest();

        assertValid(result, 1, 45);
        System.assertEquals(45, expectedControlIds.size());

        List<String> orderedExpectedControlIds = new List<String>(
            expectedControlIds
        );
        orderedExpectedControlIds.sort();

        Integer familyAssociationCount = 0;
        Integer nonBlankLimitationCount = 0;
        Integer blankLimitationCount = 0;
        Set<String> multiFamilyControlIds = new Set<String>();
        Map<String, Integer> dispositionCounts = new Map<String, Integer>{
            'Automated' => 0,
            'Partial Evidence' => 0,
            'Manual Required' => 0,
            'Extended Check' => 0,
            'Not Covered' => 0
        };

        List<SecuritySbsMappingCatalogueReaderService.ControlMapping> mappings = result.getMappings();
        for (
            Integer indexValue = 0; indexValue < mappings.size(); indexValue++
        ) {
            SecuritySbsMappingCatalogueReaderService.ControlMapping mapping = mappings[
                indexValue
            ];
            String controlId = mapping.getControlId();
            System.assertEquals(
                orderedExpectedControlIds[indexValue],
                controlId,
                'Production mappings must be deterministic by exact control ID.'
            );

            String expectedCoverageType;
            if (partialEvidenceControlIds.contains(controlId)) {
                expectedCoverageType = 'Partial Evidence';
            } else if (manualRequiredControlIds.contains(controlId)) {
                expectedCoverageType = 'Manual Required';
            } else if (notCoveredControlIds.contains(controlId)) {
                expectedCoverageType = 'Not Covered';
            }
            System.assertNotEquals(
                null,
                expectedCoverageType,
                'Every approved control must have one exact disposition.'
            );
            System.assertEquals(
                expectedCoverageType,
                mapping.getCoverageType(),
                'Coverage type must match the approved M1 disposition.'
            );
            dispositionCounts.put(
                mapping.getCoverageType(),
                dispositionCounts.get(mapping.getCoverageType()) + 1
            );

            List<String> expectedFamilies = expectedFamiliesByControl.containsKey(
                    controlId
                )
                ? expectedFamiliesByControl.get(controlId)
                : new List<String>();
            System.assertEquals(
                expectedFamilies,
                mapping.getFamilyKeys(),
                'Family order must match the approved positive contiguous ranks.'
            );
            familyAssociationCount += mapping.getFamilyKeys().size();
            if (mapping.getFamilyKeys().size() > 1) {
                multiFamilyControlIds.add(controlId);
            }

            if (controlId == 'SBS-ACS-007') {
                System.assertEquals(
                    'API_ENABLED_NHI_HEURISTIC',
                    mapping.getLimitationCode()
                );
                nonBlankLimitationCount++;
            } else {
                System.assertEquals(null, mapping.getLimitationCode());
                blankLimitationCount++;
            }
        }

        System.assertEquals(12, familyAssociationCount);
        System.assertEquals(
            new Set<String>{ 'SBS-ACS-004', 'SBS-ACS-008' },
            multiFamilyControlIds
        );
        System.assertEquals(10, dispositionCounts.get('Partial Evidence'));
        System.assertEquals(17, dispositionCounts.get('Manual Required'));
        System.assertEquals(18, dispositionCounts.get('Not Covered'));
        System.assertEquals(0, dispositionCounts.get('Automated'));
        System.assertEquals(0, dispositionCounts.get('Extended Check'));
        System.assertEquals(1, nonBlankLimitationCount);
        System.assertEquals(44, blankLimitationCount);

        String serialisedResult = JSON.serialize(result);
        System.assert(
            serialisedResult.contains('SBS-ACS-001'),
            'The identity check must inspect a populated DTO.'
        );
        System.assert(serialisedResult.contains('Partial Evidence'));
        for (
            String forbiddenIdentityFragment : new List<String>{
                '"Id":',
                '"id":',
                '"DeveloperName":',
                '"developerName":',
                '"MasterLabel":',
                '"masterLabel":',
                '"Label":',
                '"label":',
                'V0_4_0_M1_',
                'v0.4.0 M1 '
            }
        ) {
            System.assertEquals(
                false,
                serialisedResult.contains(forbiddenIdentityFragment),
                'DTO must not expose metadata record identity or labels.'
            );
        }
    }

    @IsTest
    static void productionReadForApprovedM1WorksForStandaloneObservatoryAdmin() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser('sbscat');

        System.runAs(adminUser) {
            Test.startTest();

            SecuritySbsMappingCatalogueReaderService.CatalogueReadResult result = SecuritySbsMappingCatalogueReaderService.read(
                APPROVED_M1_VERSION,
                buildApprovedM1ControlIds()
            );

            Test.stopTest();

            assertValid(result, 1, 45);
        }
    }

    @IsTest
    static void unrelatedRowsAreIgnoredAndHighestValidRevisionIsSelected() {
        List<SBS_Control_Mapping__mdt> rows = new List<SBS_Control_Mapping__mdt>{
            row(
                'v-unrelated',
                null,
                'UNRELATED',
                'not_a_family',
                'Unexpected',
                null,
                'unsafe prose'
            ),
            row(VERSION, 1, CONTROL_A, null, 'Manual Required', null, null),
            row(
                VERSION,
                2,
                CONTROL_A,
                'api_access',
                'Partial Evidence',
                1,
                'API_SCOPE_LIMIT'
            )
        };

        SecuritySbsMappingCatalogueReaderService.CatalogueReadResult result = validate(
            VERSION,
            new Set<String>{ CONTROL_A },
            rows
        );

        assertValid(result, 2, 1);
        SecuritySbsMappingCatalogueReaderService.ControlMapping mapping = result.getMappings()[0];
        System.assertEquals(CONTROL_A, mapping.getControlId());
        System.assertEquals('Partial Evidence', mapping.getCoverageType());
        System.assertEquals(
            new List<String>{ 'api_access' },
            mapping.getFamilyKeys()
        );
        System.assertEquals('API_SCOPE_LIMIT', mapping.getLimitationCode());
    }

    @IsTest
    static void invalidHighestRevisionDoesNotFallBack() {
        List<SBS_Control_Mapping__mdt> rows = new List<SBS_Control_Mapping__mdt>{
            row(VERSION, 1, CONTROL_A, null, 'Manual Required', null, null),
            row(VERSION, 1, CONTROL_B, null, 'Not Covered', null, null),
            row(
                VERSION,
                2,
                CONTROL_A,
                'api_access',
                'Partial Evidence',
                1,
                null
            )
        };

        assertInvalid(
            validate(VERSION, new Set<String>{ CONTROL_A, CONTROL_B }, rows)
        );
    }

    @IsTest
    static void invalidRevisionValuesReturnInvalid() {
        List<Decimal> invalidRevisions = new List<Decimal>{
            null,
            0,
            -1,
            Decimal.valueOf('1.5')
        };

        for (Decimal invalidRevision : invalidRevisions) {
            assertInvalid(
                validate(
                    VERSION,
                    new Set<String>{ CONTROL_A },
                    new List<SBS_Control_Mapping__mdt>{
                        row(
                            VERSION,
                            invalidRevision,
                            CONTROL_A,
                            null,
                            'Manual Required',
                            null,
                            null
                        )
                    }
                )
            );
        }
    }

    @IsTest
    static void missingAndUnexpectedControlsReturnInvalid() {
        assertInvalid(
            validate(
                VERSION,
                new Set<String>{ CONTROL_A, CONTROL_B },
                new List<SBS_Control_Mapping__mdt>{
                    row(
                        VERSION,
                        1,
                        CONTROL_A,
                        null,
                        'Manual Required',
                        null,
                        null
                    )
                }
            )
        );

        assertInvalid(
            validate(
                VERSION,
                new Set<String>{ CONTROL_A },
                new List<SBS_Control_Mapping__mdt>{
                    row(
                        VERSION,
                        1,
                        CONTROL_A,
                        null,
                        'Manual Required',
                        null,
                        null
                    ),
                    row(VERSION, 1, CONTROL_B, null, 'Not Covered', null, null)
                }
            )
        );
    }

    @IsTest
    static void duplicateTupleAndConflictingCoverageReturnInvalid() {
        SBS_Control_Mapping__mdt duplicate = row(
            VERSION,
            1,
            CONTROL_A,
            'api_access',
            'Partial Evidence',
            1,
            null
        );
        assertInvalid(
            validate(
                VERSION,
                new Set<String>{ CONTROL_A },
                new List<SBS_Control_Mapping__mdt>{ duplicate, duplicate }
            )
        );

        assertInvalid(
            validate(
                VERSION,
                new Set<String>{ CONTROL_A },
                new List<SBS_Control_Mapping__mdt>{
                    row(
                        VERSION,
                        1,
                        CONTROL_A,
                        'api_access',
                        'Partial Evidence',
                        1,
                        null
                    ),
                    row(
                        VERSION,
                        1,
                        CONTROL_A,
                        'health_check',
                        'Automated',
                        2,
                        null
                    )
                }
            )
        );
    }

    @IsTest
    static void unknownAndBlankFamilyFailuresReturnInvalid() {
        assertInvalid(
            validate(
                VERSION,
                new Set<String>{ CONTROL_A },
                new List<SBS_Control_Mapping__mdt>{
                    row(
                        VERSION,
                        1,
                        CONTROL_A,
                        'unknown_family',
                        'Partial Evidence',
                        1,
                        null
                    )
                }
            )
        );

        for (
            String familyBackedCoverage : new List<String>{
                'Automated',
                'Partial Evidence',
                'Extended Check'
            }
        ) {
            assertInvalid(
                validate(
                    VERSION,
                    new Set<String>{ CONTROL_A },
                    new List<SBS_Control_Mapping__mdt>{
                        row(
                            VERSION,
                            1,
                            CONTROL_A,
                            null,
                            familyBackedCoverage,
                            null,
                            null
                        )
                    }
                )
            );
        }
    }

    @IsTest
    static void manualAndNotCoveredRejectFamilyOrRank() {
        assertInvalid(
            validate(
                VERSION,
                new Set<String>{ CONTROL_A },
                new List<SBS_Control_Mapping__mdt>{
                    row(
                        VERSION,
                        1,
                        CONTROL_A,
                        'api_access',
                        'Manual Required',
                        1,
                        null
                    )
                }
            )
        );

        assertInvalid(
            validate(
                VERSION,
                new Set<String>{ CONTROL_A },
                new List<SBS_Control_Mapping__mdt>{
                    row(VERSION, 1, CONTROL_A, null, 'Not Covered', 1, null)
                }
            )
        );
    }

    @IsTest
    static void invalidRankShapesReturnInvalid() {
        for (
            Decimal invalidRank : new List<Decimal>{
                null,
                0,
                -1,
                Decimal.valueOf('1.5')
            }
        ) {
            assertInvalid(
                validate(
                    VERSION,
                    new Set<String>{ CONTROL_A },
                    new List<SBS_Control_Mapping__mdt>{
                        row(
                            VERSION,
                            1,
                            CONTROL_A,
                            'api_access',
                            'Partial Evidence',
                            invalidRank,
                            null
                        )
                    }
                )
            );
        }

        assertInvalid(
            validate(
                VERSION,
                new Set<String>{ CONTROL_A },
                new List<SBS_Control_Mapping__mdt>{
                    row(
                        VERSION,
                        1,
                        CONTROL_A,
                        'api_access',
                        'Partial Evidence',
                        1,
                        null
                    ),
                    row(
                        VERSION,
                        1,
                        CONTROL_A,
                        'health_check',
                        'Partial Evidence',
                        1,
                        null
                    )
                }
            )
        );

        assertInvalid(
            validate(
                VERSION,
                new Set<String>{ CONTROL_A },
                new List<SBS_Control_Mapping__mdt>{
                    row(
                        VERSION,
                        1,
                        CONTROL_A,
                        'api_access',
                        'Partial Evidence',
                        1,
                        null
                    ),
                    row(
                        VERSION,
                        1,
                        CONTROL_A,
                        'health_check',
                        'Partial Evidence',
                        3,
                        null
                    )
                }
            )
        );
    }

    @IsTest
    static void multiFamilyOutputIsOrderedDeterministicAndDefensive() {
        List<SBS_Control_Mapping__mdt> firstOrder = new List<SBS_Control_Mapping__mdt>{
            row(
                VERSION,
                3,
                CONTROL_B,
                'health_check',
                'Partial Evidence',
                2,
                'LIMITED_EVIDENCE'
            ),
            row(VERSION, 3, CONTROL_A, null, 'Manual Required', null, null),
            row(
                VERSION,
                3,
                CONTROL_B,
                'api_access',
                'Partial Evidence',
                1,
                'LIMITED_EVIDENCE'
            )
        };
        List<SBS_Control_Mapping__mdt> secondOrder = new List<SBS_Control_Mapping__mdt>{
            firstOrder[2],
            firstOrder[0],
            firstOrder[1]
        };

        SecuritySbsMappingCatalogueReaderService.CatalogueReadResult first = validate(
            VERSION,
            new Set<String>{ CONTROL_A, CONTROL_B },
            firstOrder
        );
        SecuritySbsMappingCatalogueReaderService.CatalogueReadResult second = validate(
            VERSION,
            new Set<String>{ CONTROL_A, CONTROL_B },
            secondOrder
        );

        assertValid(first, 3, 2);
        assertValid(second, 3, 2);
        System.assertEquals(canonical(first), canonical(second));
        System.assertEquals(CONTROL_A, first.getMappings()[0].getControlId());
        System.assertEquals(CONTROL_B, first.getMappings()[1].getControlId());
        System.assertEquals(
            new List<String>{ 'api_access', 'health_check' },
            first.getMappings()[1].getFamilyKeys()
        );

        List<SecuritySbsMappingCatalogueReaderService.ControlMapping> mutableMappings = first.getMappings();
        mutableMappings.clear();
        List<String> mutableFamilyKeys = first.getMappings()[1].getFamilyKeys();
        mutableFamilyKeys.clear();
        System.assertEquals(2, first.getMappings().size());
        System.assertEquals(
            new List<String>{ 'api_access', 'health_check' },
            first.getMappings()[1].getFamilyKeys()
        );
    }

    @IsTest
    static void invalidLimitationCodesAndConflictsReturnInvalid() {
        List<String> invalidCodes = new List<String>{
            'lowercase',
            'PROSE VALUE',
            'https://example.invalid',
            '1STARTS_WITH_DIGIT',
            'BAD-CODE',
            repeatText('A', 41)
        };
        for (String invalidCode : invalidCodes) {
            assertInvalid(
                validate(
                    VERSION,
                    new Set<String>{ CONTROL_A },
                    new List<SBS_Control_Mapping__mdt>{
                        row(
                            VERSION,
                            1,
                            CONTROL_A,
                            null,
                            'Manual Required',
                            null,
                            invalidCode
                        )
                    }
                )
            );
        }

        assertInvalid(
            validate(
                VERSION,
                new Set<String>{ CONTROL_A },
                new List<SBS_Control_Mapping__mdt>{
                    row(
                        VERSION,
                        1,
                        CONTROL_A,
                        'api_access',
                        'Partial Evidence',
                        1,
                        'FIRST_LIMIT'
                    ),
                    row(
                        VERSION,
                        1,
                        CONTROL_A,
                        'health_check',
                        'Partial Evidence',
                        2,
                        'SECOND_LIMIT'
                    )
                }
            )
        );
    }

    @IsTest
    static void completeSyntheticApprovedM1ShapeValidatesExactCounts() {
        Set<String> expectedControlIds = buildM1ExpectedControlIds();
        SecuritySbsMappingCatalogueReaderService.CatalogueReadResult result = validate(
            'v0.4.0',
            expectedControlIds,
            buildM1Rows()
        );

        assertValid(result, 1, 45);

        Integer familyRecordCount = 0;
        Map<String, Integer> counts = new Map<String, Integer>{
            'Automated' => 0,
            'Partial Evidence' => 0,
            'Manual Required' => 0,
            'Extended Check' => 0,
            'Not Covered' => 0
        };
        for (
            SecuritySbsMappingCatalogueReaderService.ControlMapping mapping : result.getMappings()
        ) {
            familyRecordCount += mapping.getFamilyKeys().size();
            counts.put(
                mapping.getCoverageType(),
                counts.get(mapping.getCoverageType()) + 1
            );
        }

        System.assertEquals(12, familyRecordCount);
        System.assertEquals(10, counts.get('Partial Evidence'));
        System.assertEquals(17, counts.get('Manual Required'));
        System.assertEquals(18, counts.get('Not Covered'));
        System.assertEquals(0, counts.get('Automated'));
        System.assertEquals(0, counts.get('Extended Check'));
    }

    @IsTest
    static void approvedM1CountMismatchReturnsInvalid() {
        List<SBS_Control_Mapping__mdt> rows = buildM1Rows();
        rows.remove(1);

        assertInvalid(validate('v0.4.0', buildM1ExpectedControlIds(), rows));
    }

    @IsTest
    static void invalidInputsAndUnsafeValuesReturnOnlySanitisedInvalid() {
        assertInvalid(
            SecuritySbsMappingCatalogueReaderService.read(
                ' ',
                new Set<String>{ CONTROL_A }
            )
        );
        assertInvalid(
            SecuritySbsMappingCatalogueReaderService.read(
                VERSION,
                new Set<String>()
            )
        );
        assertInvalid(
            validate(
                VERSION,
                new Set<String>{ CONTROL_A },
                new List<SBS_Control_Mapping__mdt>{ null }
            )
        );
        assertInvalid(
            validate(
                VERSION,
                new Set<String>{ CONTROL_A },
                new List<SBS_Control_Mapping__mdt>{
                    row(
                        VERSION,
                        1,
                        CONTROL_A,
                        null,
                        'UNSAFE_RAW_VALUE',
                        null,
                        null
                    )
                }
            )
        );
    }

    private static SecuritySbsMappingCatalogueReaderService.CatalogueReadResult validate(
        String exactVersionLabel,
        Set<String> expectedControlIds,
        List<SBS_Control_Mapping__mdt> rows
    ) {
        return SecuritySbsMappingCatalogueReaderService.validateRows(
            exactVersionLabel,
            expectedControlIds,
            rows
        );
    }

    private static SBS_Control_Mapping__mdt row(
        String versionLabel,
        Decimal revision,
        String controlId,
        String familyKey,
        String coverageType,
        Decimal familyRank,
        String limitationCode
    ) {
        SBS_Control_Mapping__mdt mappingRow = new SBS_Control_Mapping__mdt();
        mappingRow.SBS_Version_Label__c = versionLabel;
        mappingRow.Mapping_Revision__c = revision;
        mappingRow.Control_Id__c = controlId;
        mappingRow.Scanner_Family_Key__c = familyKey;
        mappingRow.Coverage_Type__c = coverageType;
        mappingRow.Family_Rank__c = familyRank;
        mappingRow.Limitation_Code__c = limitationCode;
        return mappingRow;
    }

    private static Set<String> buildApprovedM1ControlIds() {
        Set<String> controlIds = buildApprovedM1PartialEvidenceControlIds();
        controlIds.addAll(buildApprovedM1ManualRequiredControlIds());
        controlIds.addAll(buildApprovedM1NotCoveredControlIds());
        return controlIds;
    }

    private static Set<String> buildApprovedM1PartialEvidenceControlIds() {
        return new Set<String>{
            'SBS-ACS-002',
            'SBS-ACS-004',
            'SBS-ACS-007',
            'SBS-ACS-008',
            'SBS-CPORTAL-002',
            'SBS-DEP-003',
            'SBS-INT-002',
            'SBS-INT-003',
            'SBS-OAUTH-001',
            'SBS-SECCONF-002'
        };
    }

    private static Set<String> buildApprovedM1ManualRequiredControlIds() {
        return new Set<String>{
            'SBS-ACS-001',
            'SBS-ACS-009',
            'SBS-ACS-010',
            'SBS-ACS-011',
            'SBS-ACS-012',
            'SBS-AUTH-002',
            'SBS-AUTH-004',
            'SBS-CODE-003',
            'SBS-CODE-004',
            'SBS-DATA-001',
            'SBS-DATA-003',
            'SBS-DEP-001',
            'SBS-DEP-002',
            'SBS-FDNS-001',
            'SBS-OAUTH-003',
            'SBS-OAUTH-004',
            'SBS-SECCONF-001'
        };
    }

    private static Set<String> buildApprovedM1NotCoveredControlIds() {
        return new Set<String>{
            'SBS-ACS-003',
            'SBS-ACS-005',
            'SBS-ACS-006',
            'SBS-AUTH-001',
            'SBS-AUTH-003',
            'SBS-CODE-001',
            'SBS-CODE-002',
            'SBS-CPORTAL-001',
            'SBS-DATA-002',
            'SBS-DATA-004',
            'SBS-DEP-005',
            'SBS-DEP-006',
            'SBS-FILE-001',
            'SBS-FILE-002',
            'SBS-FILE-003',
            'SBS-INT-001',
            'SBS-INT-004',
            'SBS-OAUTH-002'
        };
    }

    private static Map<String, List<String>> buildApprovedM1FamiliesByControl() {
        return new Map<String, List<String>>{
            'SBS-ACS-002' => new List<String>{ 'api_access' },
            'SBS-ACS-004' => new List<String>{
                'permission_risk',
                'data_exfiltration'
            },
            'SBS-ACS-007' => new List<String>{ 'api_access' },
            'SBS-ACS-008' => new List<String>{
                'api_access',
                'permission_risk'
            },
            'SBS-CPORTAL-002' => new List<String>{ 'site_exposure' },
            'SBS-DEP-003' => new List<String>{ 'setup_audit' },
            'SBS-INT-002' => new List<String>{ 'external_endpoints' },
            'SBS-INT-003' => new List<String>{ 'named_credentials' },
            'SBS-OAUTH-001' => new List<String>{ 'oauth_tokens' },
            'SBS-SECCONF-002' => new List<String>{ 'health_check' }
        };
    }

    private static Set<String> buildM1ExpectedControlIds() {
        Set<String> controlIds = new Set<String>();
        for (Integer indexValue = 1; indexValue <= 45; indexValue++) {
            controlIds.add(m1ControlId(indexValue));
        }
        return controlIds;
    }

    private static List<SBS_Control_Mapping__mdt> buildM1Rows() {
        List<SBS_Control_Mapping__mdt> rows = new List<SBS_Control_Mapping__mdt>();
        List<String> primaryFamilies = new List<String>{
            'api_access',
            'health_check',
            'permission_risk',
            'data_exfiltration',
            'site_exposure',
            'setup_audit',
            'external_endpoints',
            'named_credentials',
            'oauth_tokens',
            'connected_apps'
        };

        for (Integer indexValue = 1; indexValue <= 10; indexValue++) {
            String controlId = m1ControlId(indexValue);
            rows.add(
                row(
                    'v0.4.0',
                    1,
                    controlId,
                    primaryFamilies[indexValue - 1],
                    'Partial Evidence',
                    1,
                    indexValue == 1 ? 'API_SCOPE_LIMIT' : null
                )
            );
            if (indexValue == 1 || indexValue == 2) {
                rows.add(
                    row(
                        'v0.4.0',
                        1,
                        controlId,
                        indexValue == 1 ? 'permission_risk' : 'setup_audit',
                        'Partial Evidence',
                        2,
                        indexValue == 1 ? 'API_SCOPE_LIMIT' : null
                    )
                );
            }
        }

        for (Integer indexValue = 11; indexValue <= 27; indexValue++) {
            rows.add(
                row(
                    'v0.4.0',
                    1,
                    m1ControlId(indexValue),
                    null,
                    'Manual Required',
                    null,
                    null
                )
            );
        }
        for (Integer indexValue = 28; indexValue <= 45; indexValue++) {
            rows.add(
                row(
                    'v0.4.0',
                    1,
                    m1ControlId(indexValue),
                    null,
                    'Not Covered',
                    null,
                    null
                )
            );
        }
        return rows;
    }

    private static String m1ControlId(Integer indexValue) {
        return 'SBS-SYN-' + String.valueOf(indexValue);
    }

    private static String repeatText(String value, Integer countValue) {
        String result = '';
        for (Integer indexValue = 0; indexValue < countValue; indexValue++) {
            result += value;
        }
        return result;
    }

    private static String canonical(
        SecuritySbsMappingCatalogueReaderService.CatalogueReadResult result
    ) {
        List<String> parts = new List<String>{
            result.getState(),
            String.valueOf(result.getRevision())
        };
        for (
            SecuritySbsMappingCatalogueReaderService.ControlMapping mapping : result.getMappings()
        ) {
            parts.add(
                mapping.getControlId() +
                    '|' +
                    mapping.getCoverageType() +
                    '|' +
                    String.join(mapping.getFamilyKeys(), ',') +
                    '|' +
                    String.valueOf(mapping.getLimitationCode())
            );
        }
        return String.join(parts, ';');
    }

    private static void assertAbsent(
        SecuritySbsMappingCatalogueReaderService.CatalogueReadResult result
    ) {
        System.assertEquals(
            SecuritySbsMappingCatalogueReaderService.STATE_ABSENT,
            result.getState()
        );
        System.assertEquals(null, result.getRevision());
        System.assertEquals(0, result.getMappings().size());
        System.assertEquals(null, result.getCode());
        System.assertEquals(null, result.getMessage());
    }

    private static void assertValid(
        SecuritySbsMappingCatalogueReaderService.CatalogueReadResult result,
        Integer expectedRevision,
        Integer expectedMappingCount
    ) {
        System.assertEquals(
            SecuritySbsMappingCatalogueReaderService.STATE_VALID,
            result.getState()
        );
        System.assertEquals(expectedRevision, result.getRevision());
        System.assertEquals(expectedMappingCount, result.getMappings().size());
        System.assertEquals(null, result.getCode());
        System.assertEquals(null, result.getMessage());
    }

    private static void assertInvalid(
        SecuritySbsMappingCatalogueReaderService.CatalogueReadResult result
    ) {
        System.assertEquals(
            SecuritySbsMappingCatalogueReaderService.STATE_INVALID,
            result.getState()
        );
        System.assertEquals(null, result.getRevision());
        System.assertEquals(0, result.getMappings().size());
        System.assertEquals(
            SecuritySbsMappingCatalogueReaderService.INVALID_CODE,
            result.getCode()
        );
        System.assertEquals(
            SecuritySbsMappingCatalogueReaderService.INVALID_MESSAGE,
            result.getMessage()
        );
        System.assertEquals(false, result.getMessage().contains('UNSAFE'));
        System.assertEquals(false, result.getMessage().contains('exception'));
        System.assertEquals(
            false,
            result.getMessage().contains('DeveloperName')
        );
    }
}
