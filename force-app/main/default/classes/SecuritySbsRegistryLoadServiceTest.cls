@IsTest
private class SecuritySbsRegistryLoadServiceTest {
    private static final String M1_VERSION = 'v0.4.0';
    private static final String M1_KEY = 'SBS_V0_4_0_M1';

    @IsTest
    static void shippedM1CopiesExactCatalogueAndKeepsOneCurrentRegistry() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser('sbsm1');

        System.runAs(adminUser) {
            SecuritySbsRegistryLoadService.LoadResult result = SecuritySbsRegistryLoadService.load(
                approvedM1Registry('Approved')
            );

            System.assertEquals(
                SecuritySbsRegistryLoadService.STATUS_KEY_LOADED,
                result.statusKey
            );
            System.assertEquals(M1_KEY, result.registryKey);
            System.assertEquals(M1_VERSION, result.versionLabel);
            System.assertEquals(45, result.loadedControlCount);

            Security_SBS_Registry__c registryRecord = registryByKey(M1_KEY);
            System.assertEquals(1, result.mappingRevision);
            System.assertEquals(1, registryRecord.Mapping_Revision__c);
            System.assertEquals(45, registryRecord.Control_Count__c);
            System.assertEquals(true, registryRecord.Is_Current__c);
            System.assertEquals('Current', registryRecord.Status__c);

            List<Security_SBS_Control__c> controls = controlsByRegistryKey(
                M1_KEY
            );
            System.assertEquals(45, controls.size());

            Map<String, Integer> dispositionCounts = new Map<String, Integer>{
                'Partial Evidence' => 0,
                'Manual Required' => 0,
                'Not Covered' => 0
            };
            Map<String, List<String>> expectedFamilies = approvedFamiliesByControl();
            Map<String, Security_SBS_Control__c> pureCopiedControlsById = buildPureCopiedControlsById(
                approvedM1Registry('Approved'),
                SecuritySbsMappingCatalogueReaderService.read(
                    M1_VERSION,
                    approvedControlIdSet()
                )
            );
            Set<String> multiFamilyControls = new Set<String>();
            Integer familyAssociationCount = 0;

            for (Security_SBS_Control__c controlRecord : controls) {
                String generatedIdentity =
                    M1_KEY +
                    '::' +
                    controlRecord.Control_Key__c;
                System.assertEquals(
                    generatedIdentity,
                    controlRecord.Registry_Control_Key__c,
                    'Real loader identity survives the insert/re-query boundary.'
                );
                System.assertEquals(generatedIdentity, controlRecord.Name);
                dispositionCounts.put(
                    controlRecord.Coverage_Status__c,
                    dispositionCounts.get(controlRecord.Coverage_Status__c) + 1
                );
                System.assertEquals(
                    'Approved ' + controlRecord.Control_Key__c,
                    controlRecord.Control_Title__c
                );
                System.assertEquals(
                    'Access Control',
                    controlRecord.Domain_Label__c
                );
                System.assertEquals(
                    'Access Control',
                    controlRecord.Category_Label__c
                );
                System.assertEquals(true, controlRecord.Is_Active__c);

                List<String> expectedControlFamilies = expectedFamilies.containsKey(
                        controlRecord.Control_Key__c
                    )
                    ? expectedFamilies.get(controlRecord.Control_Key__c)
                    : new List<String>();
                String expectedPlural = expectedControlFamilies.isEmpty()
                    ? null
                    : String.join(expectedControlFamilies, ';');
                String expectedSingular = expectedControlFamilies.isEmpty()
                    ? null
                    : expectedControlFamilies[0];
                System.assertEquals(
                    expectedPlural,
                    controlRecord.Scanner_Family_Keys__c
                );
                System.assertEquals(
                    expectedSingular,
                    controlRecord.Scanner_Family_Key__c
                );
                familyAssociationCount += expectedControlFamilies.size();
                if (expectedControlFamilies.size() > 1) {
                    multiFamilyControls.add(controlRecord.Control_Key__c);
                }

                if (
                    controlRecord.Coverage_Status__c == 'Manual Required' ||
                    controlRecord.Coverage_Status__c == 'Not Covered'
                ) {
                    System.assertEquals(
                        true,
                        String.isBlank(controlRecord.Scanner_Family_Key__c)
                    );
                    System.assertEquals(
                        true,
                        String.isBlank(
                            pureCopiedControlsById
                                .get(controlRecord.Control_Key__c)
                                .Scanner_Family_Keys__c
                        )
                    );
                }
            }

            System.assertEquals(10, dispositionCounts.get('Partial Evidence'));
            System.assertEquals(17, dispositionCounts.get('Manual Required'));
            System.assertEquals(18, dispositionCounts.get('Not Covered'));
            System.assertEquals(12, familyAssociationCount);
            System.assertEquals(
                new Set<String>{ 'SBS-ACS-004', 'SBS-ACS-008' },
                multiFamilyControls
            );
            // Exercise the real generated identity through an update/re-query;
            // identical text in an arbitrary field must still be sanitized.
            List<Security_SBS_Control__c> titleUpdates = new List<Security_SBS_Control__c>();
            for (Security_SBS_Control__c controlRecord : controls) {
                titleUpdates.add(
                    new Security_SBS_Control__c(
                        Id = controlRecord.Id,
                        Control_Title__c = M1_KEY +
                            '::' +
                            controlRecord.Control_Key__c
                    )
                );
            }
            update titleUpdates;
            Boolean sawRequiredControl = false;
            for (
                Security_SBS_Control__c controlRecord : controlsByRegistryKey(
                    M1_KEY
                )
            ) {
                String identity = M1_KEY + '::' + controlRecord.Control_Key__c;
                System.assertEquals(identity, controlRecord.Name);
                System.assertEquals(
                    identity,
                    controlRecord.Registry_Control_Key__c
                );
                System.assertEquals(
                    SecurityIpAddressSanitizer.redact(identity),
                    controlRecord.Control_Title__c
                );
                if ('SBS-ACS-004'.equals(controlRecord.Control_Key__c))
                    sawRequiredControl = true;
            }
            System.assertEquals(
                true,
                sawRequiredControl,
                'Required genuine catalogue example exercised.'
            );
            assertExactlyOneCurrentRegistry(M1_KEY);
        }
    }

    @IsTest
    static void sameKeyWithoutRetainedScanRejectsBeforeLoaderDml() {
        assertSameKeyRejected(false);
    }

    @IsTest
    static void sameKeyWithRetainedScanHasIdenticalRejection() {
        assertSameKeyRejected(true);
    }

    @IsTest
    static void unsupportedOfficialVersionRejectsBeforeLoaderDml() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsunsup'
        );

        System.runAs(adminUser) {
            Test.startTest();
            Integer dmlBefore = Limits.getDmlStatements();
            SecuritySbsRegistryLoadService.RegistryLoadException failure = captureLoadFailure(
                officialRegistry('0.5.0', 'Future', approvedControlIds())
            );
            Integer loaderDml = Limits.getDmlStatements() - dmlBefore;
            Test.stopTest();

            System.assertEquals(0, loaderDml);
            System.assertEquals(
                SecuritySbsRegistryLoadService.REASON_UNSUPPORTED_SBS_VERSION,
                SecuritySbsRegistryLoadService.reasonCodeFor(failure)
            );
            System.assertEquals(
                'SBS version is not currently supported by Security Observatory v1.',
                failure.getMessage()
            );
            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_SBS_Registry__c]
            );
            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_SBS_Control__c]
            );
        }
    }

    @IsTest
    static void duplicateKeyDmlMapsToAlreadyLoadedAndRollsBack() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsrace'
        );

        System.runAs(adminUser) {
            SecuritySbsRegistryLoadService.load(approvedM1Registry('Original'));
            Security_SBS_Registry__c registryRecord = registryByKey(M1_KEY);
            String headerBefore = completeHeaderSnapshot(registryRecord.Id);
            String controlsBefore = controlSnapshot(registryRecord.Id);

            Test.startTest();
            SecuritySbsRegistryLoadService.RegistryLoadException failure = captureConcurrentInsertFailure(
                approvedM1Registry('Concurrent loser')
            );
            Test.stopTest();

            System.assertEquals(
                SecuritySbsRegistryLoadService.REASON_SUPPORTED_VERSION_ALREADY_LOADED,
                SecuritySbsRegistryLoadService.reasonCodeFor(failure)
            );
            System.assertEquals(
                'The supported SBS version is already loaded.',
                failure.getMessage()
            );
            System.assertEquals(
                'The supported SBS version is already loaded.',
                SecuritySbsRegistryLoadService.safeMessageFor(failure)
            );
            System.assertEquals(
                headerBefore,
                completeHeaderSnapshot(registryRecord.Id)
            );
            System.assertEquals(
                controlsBefore,
                controlSnapshot(registryRecord.Id)
            );
            System.assertEquals(
                1,
                [SELECT COUNT() FROM Security_SBS_Registry__c]
            );
            System.assertEquals(
                45,
                [SELECT COUNT() FROM Security_SBS_Control__c]
            );
        }
    }

    @IsTest
    static void nonDuplicateRegistryDmlUsesGenericSafeFailureAndRollsBack() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsndml'
        );

        System.runAs(adminUser) {
            SecuritySbsRegistryLoadService.LoadResult priorResult = SecuritySbsRegistryLoadService.load(
                syntheticRegistry('Non-Duplicate Prior Version')
            );
            Security_SBS_Registry__c priorRegistry = registryByKey(
                priorResult.registryKey
            );
            String priorHeaderBefore = completeHeaderSnapshot(priorRegistry.Id);
            String priorControlsBefore = controlSnapshot(priorRegistry.Id);

            SecuritySbsXmlParserService.ParsedRegistry invalidForRegistryDml = syntheticRegistry(
                'Non-Duplicate Header Failure'
            );
            invalidForRegistryDml.sourceLabel = repeatText('X', 121);

            Test.startTest();
            SecuritySbsRegistryLoadService.RegistryLoadException failure = captureLoadFailure(
                invalidForRegistryDml
            );
            Test.stopTest();

            System.assertEquals(
                SecuritySbsRegistryLoadService.STATUS_KEY_LOAD_FAILED,
                SecuritySbsRegistryLoadService.reasonCodeFor(failure)
            );
            System.assertNotEquals(
                SecuritySbsRegistryLoadService.REASON_SUPPORTED_VERSION_ALREADY_LOADED,
                SecuritySbsRegistryLoadService.reasonCodeFor(failure)
            );
            System.assertEquals(
                'SBS registry load could not be completed.',
                failure.getMessage()
            );
            System.assertEquals(
                'SBS registry load could not be completed.',
                SecuritySbsRegistryLoadService.safeMessageFor(failure)
            );
            System.assertEquals(
                priorHeaderBefore,
                completeHeaderSnapshot(priorRegistry.Id)
            );
            System.assertEquals(
                priorControlsBefore,
                controlSnapshot(priorRegistry.Id)
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Registry__c
                    WHERE Registry_Key__c = 'SBS_NON_DUPLICATE_HEADER_FAILURE'
                ]
            );
            System.assertEquals(
                1,
                [SELECT COUNT() FROM Security_SBS_Registry__c]
            );
            System.assertEquals(
                2,
                [SELECT COUNT() FROM Security_SBS_Control__c]
            );
            assertExactlyOneCurrentRegistry(priorResult.registryKey);
        }
    }

    @IsTest
    static void invalidCatalogueRejectsBeforeKeyAndLoaderDml() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsinv'
        );

        System.runAs(adminUser) {
            SecuritySbsXmlParserService.ParsedRegistry parsed = approvedM1Registry(
                'Invalid'
            );
            parsed.controls[0].controlKey = 'SBS-UNEXPECTED-999';

            Test.startTest();
            Integer dmlBefore = Limits.getDmlStatements();
            SecuritySbsRegistryLoadService.RegistryLoadException failure = captureLoadFailure(
                parsed
            );
            Integer loaderDml = Limits.getDmlStatements() - dmlBefore;
            Test.stopTest();

            System.assertEquals(0, loaderDml);
            System.assertEquals(
                SecuritySbsMappingCatalogueReaderService.INVALID_CODE,
                SecuritySbsRegistryLoadService.reasonCodeFor(failure)
            );
            System.assertEquals(
                'SBS mapping catalogue validation failed.',
                failure.getMessage()
            );
            System.assertEquals(
                'SBS mapping catalogue validation failed.',
                SecuritySbsRegistryLoadService.safeMessageFor(failure)
            );
            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_SBS_Registry__c]
            );
            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_SBS_Control__c]
            );
        }
    }

    @IsTest
    static void directLoaderPermissionDenialPrecedesCatalogueAndAllLoaderDml() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsperma'
        );
        User deniedUser = SecurityObservatoryTestAccess.createViewerUser(
            'sbspermd'
        );
        Id priorRegistryId;
        String priorRegistryKey;
        String priorHeaderBefore;
        String priorControlsBefore;

        System.runAs(adminUser) {
            SecuritySbsRegistryLoadService.LoadResult priorResult = SecuritySbsRegistryLoadService.load(
                syntheticRegistry('Permission Prior Version')
            );
            Security_SBS_Registry__c priorRegistry = registryByKey(
                priorResult.registryKey
            );
            priorRegistryId = priorRegistry.Id;
            priorRegistryKey = priorResult.registryKey;
            priorHeaderBefore = completeHeaderSnapshot(priorRegistry.Id);
            priorControlsBefore = controlSnapshot(priorRegistry.Id);
        }

        System.runAs(deniedUser) {
            System.assertEquals(
                false,
                FeatureManagement.checkPermission(
                    'Security_Observatory_SBS_Metadata_Upload'
                )
            );

            Test.startTest();
            Integer dmlBefore = Limits.getDmlStatements();
            SecuritySbsRegistryLoadService.RegistryLoadException failure = captureLoadFailure(
                approvedM1Registry('Permission Denied')
            );
            Integer loaderDml = Limits.getDmlStatements() - dmlBefore;
            Test.stopTest();

            System.assertEquals(0, loaderDml);
            System.assertEquals(
                'SBS registry load could not be completed.',
                failure.getMessage()
            );
            System.assertEquals(
                SecuritySbsRegistryLoadService.STATUS_KEY_LOAD_FAILED,
                SecuritySbsRegistryLoadService.reasonCodeFor(failure)
            );
            System.assertEquals(
                'SBS registry load could not be completed.',
                SecuritySbsRegistryLoadService.safeMessageFor(failure)
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Registry__c
                    WHERE Registry_Key__c = :M1_KEY
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Control__c
                    WHERE Registry__r.Registry_Key__c = :M1_KEY
                ]
            );
            System.assertEquals(
                priorHeaderBefore,
                completeHeaderSnapshot(priorRegistryId)
            );
            System.assertEquals(
                priorControlsBefore,
                controlSnapshot(priorRegistryId)
            );
            System.assertEquals(
                1,
                [SELECT COUNT() FROM Security_SBS_Registry__c]
            );
            System.assertEquals(
                2,
                [SELECT COUNT() FROM Security_SBS_Control__c]
            );
            assertExactlyOneCurrentRegistry(priorRegistryKey);
        }
    }

    @IsTest
    static void syntheticAbsentPreservesExplicitCoverageAndFamily() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbssyn'
        );

        System.runAs(adminUser) {
            SecuritySbsRegistryLoadService.LoadResult result = SecuritySbsRegistryLoadService.load(
                syntheticRegistry('Synthetic Absent Version')
            );

            System.assertEquals(
                'SBS_SYNTHETIC_ABSENT_VERSION',
                result.registryKey
            );
            Security_SBS_Registry__c registryRecord = registryByKey(
                result.registryKey
            );
            System.assertEquals(null, result.mappingRevision);

            SecuritySbsXmlParserService.ParsedRegistry syntheticParsed = syntheticRegistry(
                'Synthetic Absent Version'
            );
            Map<String, Security_SBS_Control__c> pureControlsById = buildPureCopiedControlsById(
                syntheticParsed,
                SecuritySbsMappingCatalogueReaderService.read(
                    syntheticParsed.versionLabel,
                    new Set<String>{ 'SBS-SYNTHETIC-001', 'SBS-SYNTHETIC-002' }
                )
            );

            Map<String, Security_SBS_Control__c> controlsById = new Map<String, Security_SBS_Control__c>();
            for (
                Security_SBS_Control__c controlRecord : controlsByRegistryKey(
                    result.registryKey
                )
            ) {
                controlsById.put(controlRecord.Control_Key__c, controlRecord);
            }
            System.assertEquals(
                'Automated',
                controlsById.get('SBS-SYNTHETIC-001').Coverage_Status__c
            );
            System.assertEquals(
                'identity_scanner',
                controlsById.get('SBS-SYNTHETIC-001').Scanner_Family_Key__c
            );
            System.assertEquals(
                'Manual Required',
                controlsById.get('SBS-SYNTHETIC-002').Coverage_Status__c
            );
            System.assertEquals(
                'operations_scanner',
                controlsById.get('SBS-SYNTHETIC-002').Scanner_Family_Key__c
            );
            System.assertEquals(
                null,
                pureControlsById.get('SBS-SYNTHETIC-001').Scanner_Family_Keys__c
            );
        }
    }

    @IsTest
    static void failureAfterLifecycleDemotionRollsBackEntireLoad() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser('sbsrb');

        System.runAs(adminUser) {
            SecuritySbsRegistryLoadService.LoadResult priorResult = SecuritySbsRegistryLoadService.load(
                syntheticRegistry('Prior Current Version')
            );
            Security_SBS_Registry__c priorRegistry = registryByKey(
                priorResult.registryKey
            );
            String priorHeaderBefore = completeHeaderSnapshot(priorRegistry.Id);
            String priorControlsBefore = controlSnapshot(priorRegistry.Id);

            try {
                SecuritySbsRegistryLoadService.forceFailureForTest = true;
                SecuritySbsRegistryLoadService.load(
                    syntheticRegistry('Rollback Version')
                );
                System.assert(false, 'Forced failure should throw.');
            } catch (SecuritySbsRegistryLoadService.RegistryLoadException expected) {
                System.assertEquals(
                    SecuritySbsRegistryLoadService.STATUS_KEY_LOAD_FAILED,
                    SecuritySbsRegistryLoadService.reasonCodeFor(expected)
                );
            } finally {
                SecuritySbsRegistryLoadService.forceFailureForTest = false;
            }

            System.assertEquals(
                priorHeaderBefore,
                completeHeaderSnapshot(priorRegistry.Id)
            );
            System.assertEquals(
                priorControlsBefore,
                controlSnapshot(priorRegistry.Id)
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Registry__c
                    WHERE Registry_Key__c = 'SBS_ROLLBACK_VERSION'
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Control__c
                    WHERE Registry_Control_Key__c LIKE 'SBS_ROLLBACK_VERSION::%'
                ]
            );
            assertExactlyOneCurrentRegistry(priorResult.registryKey);
        }
    }

    @IsTest
    static void multipleCurrentRegistriesFailClosedWithoutRepairOrPartialLoad() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsmulti'
        );

        System.runAs(adminUser) {
            SecuritySbsRegistryLoadService.LoadResult firstResult = SecuritySbsRegistryLoadService.load(
                syntheticRegistry('Conflict Current One')
            );
            SecuritySbsRegistryLoadService.LoadResult secondResult = SecuritySbsRegistryLoadService.load(
                syntheticRegistry('Conflict Current Two')
            );

            Security_SBS_Registry__c firstRegistry = registryByKey(
                firstResult.registryKey
            );
            firstRegistry.Status__c = 'Current';
            firstRegistry.Is_Current__c = true;
            Database.update(firstRegistry, AccessLevel.SYSTEM_MODE);

            firstRegistry = registryByKey(firstResult.registryKey);
            Security_SBS_Registry__c secondRegistry = registryByKey(
                secondResult.registryKey
            );
            String firstHeaderBefore = completeHeaderSnapshot(firstRegistry.Id);
            String secondHeaderBefore = completeHeaderSnapshot(
                secondRegistry.Id
            );
            String firstControlsBefore = controlSnapshot(firstRegistry.Id);
            String secondControlsBefore = controlSnapshot(secondRegistry.Id);

            Test.startTest();
            SecuritySbsRegistryLoadService.RegistryLoadException failure = captureLoadFailure(
                approvedM1Registry('Conflict Incoming Revision')
            );
            Test.stopTest();

            System.assertEquals(
                'SBS registry current state could not be confirmed.',
                failure.getMessage()
            );
            System.assertEquals(
                SecuritySbsRegistryLoadService.STATUS_KEY_LOAD_FAILED,
                SecuritySbsRegistryLoadService.reasonCodeFor(failure)
            );
            System.assertEquals(
                'SBS registry load could not be completed.',
                SecuritySbsRegistryLoadService.safeMessageFor(failure)
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Registry__c
                    WHERE Registry_Key__c = :M1_KEY
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Control__c
                    WHERE Registry__r.Registry_Key__c = :M1_KEY
                ]
            );
            System.assertEquals(
                firstHeaderBefore,
                completeHeaderSnapshot(firstRegistry.Id)
            );
            System.assertEquals(
                secondHeaderBefore,
                completeHeaderSnapshot(secondRegistry.Id)
            );
            System.assertEquals(
                firstControlsBefore,
                controlSnapshot(firstRegistry.Id)
            );
            System.assertEquals(
                secondControlsBefore,
                controlSnapshot(secondRegistry.Id)
            );
            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Registry__c
                    WHERE Is_Current__c = TRUE AND Status__c = 'Current'
                ]
            );
            System.assertEquals(
                2,
                [SELECT COUNT() FROM Security_SBS_Registry__c]
            );
            System.assertEquals(
                4,
                [SELECT COUNT() FROM Security_SBS_Control__c]
            );
        }
    }

    @IsTest
    static void controlDmlFailureRollsBackNewHeaderAndPreservesPriorCurrent() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsdml'
        );

        System.runAs(adminUser) {
            SecuritySbsRegistryLoadService.LoadResult priorResult = SecuritySbsRegistryLoadService.load(
                syntheticRegistry('DML Prior Version')
            );
            Security_SBS_Registry__c priorRegistry = registryByKey(
                priorResult.registryKey
            );
            String priorHeaderBefore = completeHeaderSnapshot(priorRegistry.Id);
            String priorControlsBefore = controlSnapshot(priorRegistry.Id);

            SecuritySbsXmlParserService.ParsedRegistry invalidForDml = syntheticRegistry(
                'DML Failure Version'
            );
            invalidForDml.controls[0].controlTitle = repeatText('X', 300);

            SecuritySbsRegistryLoadService.RegistryLoadException failure = captureLoadFailure(
                invalidForDml
            );
            System.assertEquals(
                SecuritySbsRegistryLoadService.STATUS_KEY_LOAD_FAILED,
                SecuritySbsRegistryLoadService.reasonCodeFor(failure)
            );
            System.assertEquals(
                'SBS registry load could not be completed.',
                failure.getMessage()
            );
            System.assertEquals(
                priorHeaderBefore,
                completeHeaderSnapshot(priorRegistry.Id)
            );
            System.assertEquals(
                priorControlsBefore,
                controlSnapshot(priorRegistry.Id)
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Registry__c
                    WHERE Registry_Key__c = 'SBS_DML_FAILURE_VERSION'
                ]
            );
            assertExactlyOneCurrentRegistry(priorResult.registryKey);
        }
    }

    @IsTest
    static void retainedScanGuardStillRejectsMissingRegistryDefensively() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsguard'
        );

        System.runAs(adminUser) {
            Database.insert(
                buildScan(
                    'SEC-SBS-ORPHAN-STAMP',
                    'SBS_ORPHAN_STAMP_VERSION',
                    Datetime.newInstanceGmt(2026, 7, 18, 8, 0, 0)
                ),
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            Integer dmlBefore = Limits.getDmlStatements();
            SecuritySbsRegistryLoadService.RegistryLoadException failure = captureLoadFailure(
                syntheticRegistry('Orphan Stamp Version')
            );
            Integer loaderDml = Limits.getDmlStatements() - dmlBefore;
            Test.stopTest();

            System.assertEquals(0, loaderDml);
            System.assertEquals(
                SecuritySbsRegistryLoadService.STATUS_KEY_RETAINED_SCAN_REFERENCE,
                SecuritySbsRegistryLoadService.reasonCodeFor(failure)
            );
            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_SBS_Registry__c]
            );
        }
    }

    @IsTest
    static void deterministicSyntheticFixtureKeyDerivationIsPreserved() {
        System.assertEquals(
            'SBS_LIFECYCLE_VERSION_2026',
            SecuritySbsRegistryLoadService.deriveSyntheticRegistryKey(
                '  lifecycle / version!!! 2026  '
            )
        );
        String longSyntheticKey = SecuritySbsRegistryLoadService.deriveSyntheticRegistryKey(
            repeatText('x', 120)
        );
        System.assertEquals(80, longSyntheticKey.length());
    }

    @IsTest
    static void invalidParsedInputUsesFixedSafeFailure() {
        SecuritySbsRegistryLoadService.RegistryLoadException failure = captureLoadFailure(
            null
        );
        System.assertEquals(
            'Parsed SBS registry input is invalid.',
            failure.getMessage()
        );
        System.assertEquals(
            SecuritySbsRegistryLoadService.STATUS_KEY_LOAD_FAILED,
            SecuritySbsRegistryLoadService.reasonCodeFor(failure)
        );
        System.assertEquals(
            'SBS registry load could not be completed.',
            SecuritySbsRegistryLoadService.safeMessageFor(failure)
        );
    }

    private static void assertSameKeyRejected(Boolean withRetainedScan) {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            withRetainedScan ? 'sbsret' : 'sbsdup'
        );

        System.runAs(adminUser) {
            SecuritySbsRegistryLoadService.load(approvedM1Registry('Original'));
            Security_SBS_Registry__c registryRecord = registryByKey(M1_KEY);
            if (withRetainedScan) {
                Database.insert(
                    buildScan(
                        'SEC-SBS-DUPLICATE-GUARD',
                        M1_KEY,
                        registryRecord.Loaded_At__c
                    ),
                    AccessLevel.SYSTEM_MODE
                );
            }

            String headerBefore = completeHeaderSnapshot(registryRecord.Id);
            String controlsBefore = controlSnapshot(registryRecord.Id);

            Test.startTest();
            Integer dmlBefore = Limits.getDmlStatements();
            SecuritySbsRegistryLoadService.RegistryLoadException failure = captureLoadFailure(
                approvedM1Registry('Mutated')
            );
            Integer loaderDml = Limits.getDmlStatements() - dmlBefore;
            Test.stopTest();

            System.assertEquals(0, loaderDml);
            System.assertEquals(
                SecuritySbsRegistryLoadService.REASON_SUPPORTED_VERSION_ALREADY_LOADED,
                SecuritySbsRegistryLoadService.reasonCodeFor(failure)
            );
            System.assertEquals(
                'The supported SBS version is already loaded.',
                failure.getMessage()
            );
            System.assertEquals(
                'The supported SBS version is already loaded.',
                SecuritySbsRegistryLoadService.safeMessageFor(failure)
            );
            System.assertEquals(
                headerBefore,
                completeHeaderSnapshot(registryRecord.Id)
            );
            System.assertEquals(
                controlsBefore,
                controlSnapshot(registryRecord.Id)
            );
            System.assertEquals(
                1,
                [SELECT COUNT() FROM Security_SBS_Registry__c]
            );
            System.assertEquals(
                45,
                [SELECT COUNT() FROM Security_SBS_Control__c]
            );
            assertExactlyOneCurrentRegistry(M1_KEY);
        }
    }

    private static SecuritySbsRegistryLoadService.RegistryLoadException captureLoadFailure(
        SecuritySbsXmlParserService.ParsedRegistry parsed
    ) {
        try {
            SecuritySbsRegistryLoadService.load(parsed);
            System.assert(false, 'Registry load should have failed.');
        } catch (SecuritySbsRegistryLoadService.RegistryLoadException expected) {
            return expected;
        }
        return null;
    }

    private static SecuritySbsRegistryLoadService.RegistryLoadException captureConcurrentInsertFailure(
        SecuritySbsXmlParserService.ParsedRegistry parsed
    ) {
        try {
            SecuritySbsRegistryLoadService.simulateConcurrentSupportedInsertForTest(
                parsed
            );
            System.assert(false, 'Concurrent loser should have failed.');
        } catch (SecuritySbsRegistryLoadService.RegistryLoadException expected) {
            return expected;
        }
        return null;
    }

    private static SecuritySbsXmlParserService.ParsedRegistry approvedM1Registry(
        String titlePrefix
    ) {
        return officialRegistry('0.4.0', titlePrefix, approvedControlIds());
    }

    private static SecuritySbsXmlParserService.ParsedRegistry officialRegistry(
        String version,
        String titlePrefix,
        List<String> controlIds
    ) {
        List<String> controls = new List<String>();
        for (String controlId : controlIds) {
            controls.add(
                '<control id="' +
                    escapeXml(controlId) +
                    '"><title>' +
                    escapeXml(titlePrefix + ' ' + controlId) +
                    '</title><risk_level>Medium</risk_level></control>'
            );
        }
        String xml =
            '<?xml version="1.0" encoding="UTF-8" ?>' +
            '<sbs_benchmark xmlns="https://securitybenchmark.dev/sbs/v1" version="' +
            escapeXml(version) +
            '"><metadata><version>' +
            escapeXml(version) +
            '</version><total_controls>' +
            String.valueOf(controlIds.size()) +
            '</total_controls></metadata><controls><category>' +
            '<name>Access Control</name>' +
            String.join(controls, '') +
            '</category></controls></sbs_benchmark>';
        return SecuritySbsXmlParserService.parse(xml);
    }

    private static SecuritySbsXmlParserService.ParsedRegistry syntheticRegistry(
        String versionLabel
    ) {
        String xml =
            '<?xml version="1.0" encoding="UTF-8" ?>' +
            '<sbsRegistryFixture><versionLabel>' +
            escapeXml(versionLabel) +
            '</versionLabel><sourceLabel>Synthetic loader fixture</sourceLabel>' +
            '<controls>' +
            fixtureControlXml(
                'SBS-SYNTHETIC-001',
                'Synthetic automated control',
                'Automated',
                'identity_scanner',
                10
            ) +
            fixtureControlXml(
                'SBS-SYNTHETIC-002',
                'Synthetic manual control',
                'Manual Required',
                'operations_scanner',
                20
            ) +
            '</controls></sbsRegistryFixture>';
        return SecuritySbsXmlParserService.parse(xml);
    }

    private static String fixtureControlXml(
        String controlId,
        String title,
        String coverage,
        String family,
        Integer displayOrder
    ) {
        return '<control><controlKey>' +
            escapeXml(controlId) +
            '</controlKey><title>' +
            escapeXml(title) +
            '</title><domain>Identity</domain><category>Authentication</category>' +
            '<coverageStatus>' +
            escapeXml(coverage) +
            '</coverageStatus><scannerFamilyKey>' +
            escapeXml(family) +
            '</scannerFamilyKey><displayOrder>' +
            String.valueOf(displayOrder) +
            '</displayOrder></control>';
    }

    private static List<String> approvedControlIds() {
        List<String> controlIds = new List<String>(approvedControlIdSet());
        controlIds.sort();
        return controlIds;
    }

    private static Set<String> approvedControlIdSet() {
        Set<String> controlIds = approvedPartialEvidenceControlIds();
        controlIds.addAll(approvedManualRequiredControlIds());
        controlIds.addAll(approvedNotCoveredControlIds());
        return controlIds;
    }

    private static Set<String> approvedPartialEvidenceControlIds() {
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

    private static Set<String> approvedManualRequiredControlIds() {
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

    private static Set<String> approvedNotCoveredControlIds() {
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

    private static Map<String, List<String>> approvedFamiliesByControl() {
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

    private static Security_SBS_Registry__c registryByKey(String registryKey) {
        return [
            SELECT
                Id,
                Name,
                Registry_Key__c,
                Version_Label__c,
                Source_Label__c,
                Status__c,
                Is_Current__c,
                Loaded_At__c,
                Control_Count__c,
                Mapping_Revision__c
            FROM Security_SBS_Registry__c
            WHERE Registry_Key__c = :registryKey
            LIMIT 1
        ];
    }

    private static Map<String, Security_SBS_Control__c> buildPureCopiedControlsById(
        SecuritySbsXmlParserService.ParsedRegistry parsed,
        SecuritySbsMappingCatalogueReaderService.CatalogueReadResult catalogueResult
    ) {
        Map<String, Security_SBS_Control__c> controlsById = new Map<String, Security_SBS_Control__c>();
        for (
            Security_SBS_Control__c controlRecord : SecuritySbsRegistryLoadService.buildControlRecordsForTest(
                parsed,
                catalogueResult
            )
        ) {
            controlsById.put(controlRecord.Control_Key__c, controlRecord);
        }
        return controlsById;
    }

    private static List<Security_SBS_Control__c> controlsByRegistryKey(
        String registryKey
    ) {
        return [
            SELECT
                Id,
                Name,
                Registry__c,
                Registry_Control_Key__c,
                Control_Key__c,
                Control_Title__c,
                Domain_Label__c,
                Category_Label__c,
                Coverage_Status__c,
                Scanner_Family_Key__c,
                Scanner_Family_Keys__c,
                Display_Order__c,
                Is_Active__c
            FROM Security_SBS_Control__c
            WHERE Registry__r.Registry_Key__c = :registryKey
            ORDER BY Control_Key__c ASC
        ];
    }

    private static String completeHeaderSnapshot(Id registryId) {
        Security_SBS_Registry__c registryRecord = [
            SELECT
                Id,
                Name,
                Registry_Key__c,
                Version_Label__c,
                Source_Label__c,
                Status__c,
                Is_Current__c,
                Loaded_At__c,
                Control_Count__c,
                Mapping_Revision__c
            FROM Security_SBS_Registry__c
            WHERE Id = :registryId
            LIMIT 1
        ];
        return JSON.serialize(registryRecord);
    }

    private static String controlSnapshot(Id registryId) {
        List<Security_SBS_Control__c> controls = [
            SELECT
                Id,
                Name,
                Registry__c,
                Registry_Control_Key__c,
                Control_Key__c,
                Control_Title__c,
                Domain_Label__c,
                Category_Label__c,
                Coverage_Status__c,
                Scanner_Family_Key__c,
                Scanner_Family_Keys__c,
                Display_Order__c,
                Is_Active__c
            FROM Security_SBS_Control__c
            WHERE Registry__c = :registryId
            ORDER BY Control_Key__c ASC
        ];
        return JSON.serialize(controls);
    }

    private static Security_Scan__c buildScan(
        String correlationId,
        String registryKey,
        Datetime registryLoadedAt
    ) {
        Security_Scan__c scanRecord = new Security_Scan__c();
        scanRecord.ScanDate__c = Date.today();
        scanRecord.ScanStatus__c = 'Completed';
        scanRecord.ScanType__c = 'Manual';
        scanRecord.StartedAt__c = System.now().addMinutes(-10);
        scanRecord.CompletedAt__c = System.now();
        scanRecord.CorrelationId__c = correlationId;
        scanRecord.Summary__c = 'Synthetic SBS registry lifecycle scan.';
        scanRecord.RetainUntil__c = Date.today().addDays(30);
        scanRecord.SBS_Enabled_For_Run__c = true;
        scanRecord.SBS_Overlay_Mode__c = SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY;
        scanRecord.SBS_Registry_Key__c = registryKey;
        scanRecord.SBS_Registry_Version__c = M1_VERSION;
        scanRecord.SBS_Registry_Loaded_At__c = registryLoadedAt;
        return scanRecord;
    }

    private static void assertExactlyOneCurrentRegistry(String registryKey) {
        List<Security_SBS_Registry__c> currentRegistries = [
            SELECT Registry_Key__c
            FROM Security_SBS_Registry__c
            WHERE Is_Current__c = TRUE AND Status__c = 'Current'
        ];
        System.assertEquals(1, currentRegistries.size());
        System.assertEquals(registryKey, currentRegistries[0].Registry_Key__c);
    }

    private static String escapeXml(String value) {
        if (value == null) {
            return '';
        }
        return value.replace('&', '&amp;')
            .replace('<', '&lt;')
            .replace('>', '&gt;')
            .replace('"', '&quot;')
            .replace('\'', '&apos;');
    }

    private static String repeatText(String characterValue, Integer count) {
        List<String> values = new List<String>();
        for (Integer index = 0; index < count; index++) {
            values.add(characterValue);
        }
        return String.join(values, '');
    }
}
