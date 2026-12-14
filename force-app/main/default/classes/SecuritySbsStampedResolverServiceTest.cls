@IsTest
private class SecuritySbsStampedResolverServiceTest {
    @IsTest
    static void nativeOnlyScanDoesNotUseCurrentRegistry() {
        Datetime loadedAt = System.now().addDays(-1);
        Security_SBS_Registry__c currentRegistry = createRegistry(
            'resolver-current-native',
            'Current Native Registry',
            true,
            loadedAt,
            1
        );
        Database.insert(currentRegistry, AccessLevel.SYSTEM_MODE);
        Database.insert(
            buildControl(
                currentRegistry.Id,
                'resolver-current-native::CURRENT-001',
                'CURRENT-001',
                'Current-only control',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                'connected_apps',
                1,
                true
            ),
            AccessLevel.SYSTEM_MODE
        );

        Security_Scan__c nativeScan = createScan(
            'resolver-native',
            false,
            SecuritySbsScanStampService.OVERLAY_MODE_NATIVE_ONLY,
            null,
            null,
            null
        );
        Security_Scan__c unsafeKeyScan = createScan(
            'resolver-unsafe-key',
            true,
            SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
            'unsafe registry key',
            'Unsafe Version',
            loadedAt
        );

        Test.startTest();
        SecuritySbsStampedResolverService.Resolution nativeResult = SecuritySbsStampedResolverService.resolveForScanId(
            nativeScan.Id
        );
        SecuritySbsStampedResolverService.Resolution unsafeKeyResult = SecuritySbsStampedResolverService.resolveForScanId(
            unsafeKeyScan.Id
        );
        Test.stopTest();

        assertNativeOnly(nativeResult);
        assertNativeOnly(unsafeKeyResult);
        System.assertEquals(
            false,
            nativeResult.controlsByMetricKey.containsKey('CURRENT-001')
        );
        System.assertEquals(
            false,
            unsafeKeyResult.controlsByMetricKey.containsKey('CURRENT-001')
        );
    }

    @IsTest
    static void stampedScanUsesStampedRegistryAfterCurrentRegistryChanges() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Datetime stampedLoadedAt = System.now().addDays(-2);
            Datetime currentLoadedAt = System.now().addDays(-1);
            Security_SBS_Registry__c stampedRegistry = createRegistry(
                'resolver-stamped-v1',
                'Resolver Stamped v1',
                false,
                stampedLoadedAt,
                1
            );
            Security_SBS_Registry__c currentRegistry = createRegistry(
                'resolver-current-v2',
                'Resolver Current v2',
                true,
                currentLoadedAt,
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
                        'resolver-stamped-v1::STAMPED-001',
                        'STAMPED-001',
                        'Stamped registry control',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        1,
                        true
                    ),
                    buildControl(
                        currentRegistry.Id,
                        'resolver-current-v2::CURRENT-001',
                        'CURRENT-001',
                        'Current registry control',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'oauth_tokens',
                        1,
                        true
                    )
                },
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan__c scan = createStampedOverlayScan(
                'resolver-stamped-scan',
                stampedRegistry
            );

            Test.startTest();
            SecuritySbsStampedResolverService.Resolution result = SecuritySbsStampedResolverService.resolveForScanId(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE,
                result.resolverStatusKey
            );
            System.assertEquals('resolver-stamped-v1', result.registryKey);
            System.assertEquals(
                'Resolver Stamped v1',
                result.registryVersionLabel
            );
            System.assertEquals(1, result.mappingRevision);
            System.assertEquals(1, result.controls.size());
            System.assertEquals(
                true,
                result.controlsByMetricKey.containsKey('STAMPED-001')
            );
            System.assertEquals(
                false,
                result.controlsByMetricKey.containsKey('CURRENT-001')
            );
            System.assertEquals(
                'Stamped registry control',
                result.controlsByMetricKey.get('STAMPED-001').controlTitle
            );
        }
    }

    @IsTest
    static void stampedResolverUsesOrderedCopiedFamiliesAndFailsMismatchClosed() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Datetime loadedAt = System.now().addDays(-1);
            Security_SBS_Registry__c registry = createRegistry(
                'resolver-copied-families',
                'v0.4.0',
                false,
                loadedAt,
                2
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);

            Security_SBS_Control__c ranked = buildControl(
                registry.Id,
                'resolver-copied-families::SBS-ACS-008',
                'SBS-ACS-008',
                'Ranked family control',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                'api_access',
                1,
                true
            );
            ranked.Scanner_Family_Keys__c = 'api_access;permission_risk';
            Security_SBS_Control__c mismatch = buildControl(
                registry.Id,
                'resolver-copied-families::SBS-MISMATCH',
                'SBS-MISMATCH',
                'Mismatched family control',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                'permission_risk',
                2,
                true
            );
            mismatch.Scanner_Family_Keys__c = 'api_access;permission_risk';
            Database.insert(
                new List<Security_SBS_Control__c>{ ranked, mismatch },
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan__c scan = createStampedOverlayScan(
                'resolver-copied-family-scan',
                registry
            );

            SecuritySbsStampedResolverService.Resolution result = SecuritySbsStampedResolverService.resolveForScanId(
                scan.Id
            );

            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE,
                result.resolverStatusKey
            );
            System.assertEquals(
                'api_access; permission_risk',
                result.controlsByMetricKey.get('SBS-ACS-008').scannerFamilyKey
            );
            System.assertEquals(
                null,
                result.controlsByMetricKey.get('SBS-MISMATCH').scannerFamilyKey
            );
        }
    }

    @IsTest
    static void publicRegistryLabelsWithSensitiveWordsArePreserved() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Datetime loadedAt = System.now().addDays(-1);
            Security_SBS_Registry__c registry = createRegistry(
                'resolver-labels',
                'Resolver Labels v1',
                false,
                loadedAt,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Security_SBS_Control__c control = buildControl(
                registry.Id,
                'resolver-labels::LABEL-001',
                'LABEL-001',
                'Password Policies and Secret Handling',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                'permission_risk',
                1,
                true
            );
            control.Domain_Label__c = 'Authentication';
            control.Category_Label__c = 'Authorization and Secrets';
            Database.insert(control, AccessLevel.SYSTEM_MODE);
            Security_Scan__c scan = createStampedOverlayScan(
                'resolver-label-scan',
                registry
            );

            Test.startTest();
            SecuritySbsStampedResolverService.Resolution result = SecuritySbsStampedResolverService.resolveForScanId(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE,
                result.resolverStatusKey
            );
            System.assertEquals(1, result.controls.size());
            System.assertEquals(
                'Password Policies and Secret Handling',
                result.controlsByMetricKey.get('LABEL-001').controlTitle
            );
            System.assertEquals(
                'Authentication',
                result.controlsByMetricKey.get('LABEL-001').domainLabel
            );
            System.assertEquals(
                'Authorization and Secrets',
                result.controlsByMetricKey.get('LABEL-001').categoryLabel
            );
            System.assertEquals(
                'permission_risk',
                result.controlsByMetricKey.get('LABEL-001').scannerFamilyKey
            );
        }
    }

    @IsTest
    static void writerStorageKeysJoinForSpecialAndHashedControlKeys() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Datetime loadedAt = System.now().addDays(-1);
            Security_SBS_Registry__c registry = createRegistry(
                'resolver-key-alignment',
                'Resolver Key Alignment v1',
                false,
                loadedAt,
                2
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            String specialKey = 'Identity / Session Control #1';
            String unsafeControlKey = 'Password Policies / Secret Control #1';
            String hashedUnsafeKey = buildExpectedHashedControlKey(
                unsafeControlKey
            );

            Database.insert(
                new List<Security_SBS_Control__c>{
                    buildControl(
                        registry.Id,
                        'resolver-key-alignment::SPECIAL',
                        specialKey,
                        'Special character control',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        1,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'resolver-key-alignment::HASHED',
                        unsafeControlKey,
                        'Password and Secret control title',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'oauth_tokens',
                        2,
                        true
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c scan = createStampedOverlayScan(
                'resolver-key-alignment-scan',
                registry
            );
            Database.insert(
                new List<Security_Scan_Detail__c>{
                    buildOutcomeRow(
                        scan,
                        specialKey,
                        'No risk evidence surfaced',
                        null,
                        0
                    ),
                    buildOutcomeRow(
                        scan,
                        hashedUnsafeKey,
                        'Risk evidence',
                        null,
                        1
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            SecuritySbsStampedResolverService.Resolution result = SecuritySbsStampedResolverService.resolveForScanId(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE,
                result.resolverStatusKey
            );
            System.assertEquals(
                true,
                result.controlsByMetricKey.containsKey(specialKey)
            );
            System.assertEquals(
                true,
                result.controlsByMetricKey.containsKey(hashedUnsafeKey)
            );
            System.assertEquals(
                null,
                result.outcomesByMetricKey.get(specialKey).resolverStatusKey
            );
            System.assertEquals(
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                result.outcomesByMetricKey.get(specialKey).coverageStatus
            );
            System.assertEquals(
                null,
                result.outcomesByMetricKey.get(hashedUnsafeKey)
                    .resolverStatusKey
            );
            System.assertEquals(0, result.unresolvedOutcomes.size());
            System.assertEquals(0, result.missingOutcomeMarkers.size());
        }
    }

    @IsTest
    static void unknownPersistedStatusesDefaultDenyToUnknownError() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Datetime loadedAt = System.now().addDays(-1);
            Security_SBS_Registry__c registry = createRegistry(
                'resolver-statuses',
                'Resolver Statuses v1',
                false,
                loadedAt,
                5
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                new List<Security_SBS_Control__c>{
                    buildControl(
                        registry.Id,
                        'resolver-statuses::STATUS-PASS',
                        'STATUS-PASS',
                        'Pass status control',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        1,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'resolver-statuses::STATUS-CLEAN',
                        'STATUS-CLEAN',
                        'Clean status control',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        2,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'resolver-statuses::STATUS-OK',
                        'STATUS-OK',
                        'OK status control',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        3,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'resolver-statuses::STATUS-BLANK',
                        'STATUS-BLANK',
                        'Blank status control',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        4,
                        true
                    ),
                    buildControl(
                        registry.Id,
                        'resolver-statuses::STATUS-RISK',
                        'STATUS-RISK',
                        'Risk status control',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'connected_apps',
                        5,
                        true
                    )
                },
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan__c scan = createStampedOverlayScan(
                'resolver-statuses-scan',
                registry
            );
            Database.insert(
                new List<Security_Scan_Detail__c>{
                    buildOutcomeRow(scan, 'STATUS-PASS', 'Pass', null, 0),
                    buildOutcomeRow(scan, 'STATUS-CLEAN', 'Clean', null, 0),
                    buildOutcomeRow(scan, 'STATUS-OK', 'OK', null, 0),
                    buildOutcomeRow(scan, 'STATUS-BLANK', null, null, 0),
                    buildOutcomeRow(
                        scan,
                        'STATUS-RISK',
                        'Risk evidence',
                        null,
                        1
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            SecuritySbsStampedResolverService.Resolution result = SecuritySbsStampedResolverService.resolveForScanId(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(
                'Unknown/Error',
                result.outcomesByMetricKey.get('STATUS-PASS').outcomeStatus
            );
            System.assertEquals(
                'Unknown/Error',
                result.outcomesByMetricKey.get('STATUS-CLEAN').outcomeStatus
            );
            System.assertEquals(
                'Unknown/Error',
                result.outcomesByMetricKey.get('STATUS-OK').outcomeStatus
            );
            System.assertEquals(
                'Unknown/Error',
                result.outcomesByMetricKey.get('STATUS-BLANK').outcomeStatus
            );
            System.assertEquals(
                'Risk evidence',
                result.outcomesByMetricKey.get('STATUS-RISK').outcomeStatus
            );
        }
    }

    @IsTest
    static void missingStampedRegistryDoesNotFallBackToCurrentRegistry() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c currentRegistry = createRegistry(
                'resolver-fallback-current',
                'Fallback Current',
                true,
                System.now(),
                1
            );
            Database.insert(currentRegistry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(
                    currentRegistry.Id,
                    'resolver-fallback-current::CURRENT-ONLY',
                    'CURRENT-ONLY',
                    'Current fallback control',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                    'connected_apps',
                    1,
                    true
                ),
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c scan = createScan(
                'resolver-missing-registry',
                true,
                SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
                'resolver-missing-stamp',
                'Missing Stamped Version',
                System.now().addDays(-1)
            );
            Database.insert(
                buildOutcomeRow(
                    scan,
                    'MISSING-OUTCOME',
                    'Risk evidence',
                    null,
                    1
                ),
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            SecuritySbsStampedResolverService.Resolution result = SecuritySbsStampedResolverService.resolveForScanId(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_MISSING,
                result.resolverStatusKey
            );
            System.assertEquals(0, result.controls.size());
            System.assertEquals(
                false,
                result.controlsByMetricKey.containsKey('CURRENT-ONLY')
            );
            System.assertEquals(1, result.outcomes.size());
            System.assertEquals(1, result.unresolvedOutcomes.size());
            System.assertEquals(
                SecuritySbsStampedResolverService.OUTCOME_UNRESOLVED_FOR_VERSION,
                result.outcomesByMetricKey.get('MISSING-OUTCOME')
                    .resolverStatusKey
            );
            System.assertEquals(
                null,
                result.outcomesByMetricKey.get('MISSING-OUTCOME').control
            );
        }
    }

    @IsTest
    static void mutatedSameKeyMismatchReturnsNoWrongVersionLabels() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Datetime stampedLoadedAt = System.now().addDays(-3);
            Security_SBS_Registry__c registry = createRegistry(
                'resolver-mismatch',
                'Stamped Resolver Version',
                false,
                stampedLoadedAt,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Security_SBS_Control__c control = buildControl(
                registry.Id,
                'resolver-mismatch::MISMATCH-001',
                'MISMATCH-001',
                'Original stamped label',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                'connected_apps',
                1,
                true
            );
            Database.insert(control, AccessLevel.SYSTEM_MODE);
            Security_Scan__c scan = createStampedOverlayScan(
                'resolver-mutated-same-key',
                registry
            );
            Database.insert(
                buildOutcomeRow(scan, 'MISMATCH-001', 'Risk evidence', null, 1),
                AccessLevel.SYSTEM_MODE
            );
            registry.Version_Label__c = 'Mutated Resolver Version';
            registry.Loaded_At__c = stampedLoadedAt.addMinutes(5);
            control.Control_Title__c = 'Mutated wrong-version label';
            Database.update(registry, AccessLevel.SYSTEM_MODE);
            Database.update(control, AccessLevel.SYSTEM_MODE);
            Test.startTest();
            SecuritySbsStampedResolverService.Resolution result = SecuritySbsStampedResolverService.resolveForScanId(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_MISMATCH,
                result.resolverStatusKey
            );
            System.assertEquals(
                'Stamped Resolver Version',
                result.registryVersionLabel
            );
            System.assertEquals(0, result.controls.size());
            System.assertEquals(
                false,
                result.controlsByMetricKey.containsKey('MISMATCH-001')
            );
            System.assertEquals(1, result.outcomes.size());
            System.assertEquals(1, result.unresolvedOutcomes.size());
            System.assertEquals(
                SecuritySbsStampedResolverService.OUTCOME_UNRESOLVED_FOR_VERSION,
                result.outcomesByMetricKey.get('MISMATCH-001').resolverStatusKey
            );
            System.assertEquals(
                null,
                result.outcomesByMetricKey.get('MISMATCH-001').control
            );
        }
    }

    @IsTest
    static void outcomeAbsentFromStampedControlsIsUnresolvedWithoutInventedLabels() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Datetime loadedAt = System.now().addDays(-1);
            Security_SBS_Registry__c registry = createRegistry(
                'resolver-unresolved',
                'Resolver Unresolved v1',
                false,
                loadedAt,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(
                    registry.Id,
                    'resolver-unresolved::RESOLVED-001',
                    'RESOLVED-001',
                    'Resolved control title',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                    'connected_apps',
                    1,
                    true
                ),
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan__c scan = createStampedOverlayScan(
                'resolver-unresolved-scan',
                registry
            );
            Database.insert(
                new List<Security_Scan_Detail__c>{
                    buildOutcomeRow(
                        scan,
                        'RESOLVED-001',
                        'Risk evidence',
                        null,
                        1
                    ),
                    buildOutcomeRow(
                        scan,
                        'ABSENT-999',
                        'Unknown/Error',
                        null,
                        0
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            Map<String, Security_Scan_Detail__c> beforeRows = outcomeRowsByMetricKey(
                scan.Id
            );

            Test.startTest();
            Integer dmlRowsBefore = Limits.getDmlRows();
            SecuritySbsStampedResolverService.Resolution result = SecuritySbsStampedResolverService.resolveForScanId(
                scan.Id
            );
            System.assertEquals(dmlRowsBefore, Limits.getDmlRows());
            Test.stopTest();

            Map<String, Security_Scan_Detail__c> afterRows = outcomeRowsByMetricKey(
                scan.Id
            );
            assertRowsUnchanged(beforeRows, afterRows);
            System.assertEquals(2, result.outcomes.size());
            System.assertEquals(1, result.unresolvedOutcomes.size());
            System.assertEquals(
                null,
                result.outcomesByMetricKey.get('RESOLVED-001').resolverStatusKey
            );
            System.assertEquals(
                'Resolved control title',
                result.outcomesByMetricKey.get('RESOLVED-001')
                    .control.controlTitle
            );
            System.assertEquals(
                SecuritySbsStampedResolverService.OUTCOME_UNRESOLVED_FOR_VERSION,
                result.outcomesByMetricKey.get('ABSENT-999').resolverStatusKey
            );
            System.assertEquals(
                null,
                result.outcomesByMetricKey.get('ABSENT-999').control
            );
        }
    }

    @IsTest
    static void stampedControlWithoutOutcomeGetsMissingOutcomeMarker() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Datetime loadedAt = System.now().addDays(-1);
            Security_SBS_Registry__c registry = createRegistry(
                'resolver-missing-outcome',
                'Resolver Missing Outcome v1',
                false,
                loadedAt,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(
                    registry.Id,
                    'resolver-missing-outcome::NO-OUTCOME-001',
                    'NO-OUTCOME-001',
                    'No outcome control',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                    'connected_apps',
                    1,
                    true
                ),
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan__c scan = createStampedOverlayScan(
                'resolver-missing-outcome-scan',
                registry
            );

            Test.startTest();
            Integer dmlRowsBefore = Limits.getDmlRows();
            SecuritySbsStampedResolverService.Resolution result = SecuritySbsStampedResolverService.resolveForScanId(
                scan.Id
            );
            System.assertEquals(dmlRowsBefore, Limits.getDmlRows());
            Test.stopTest();

            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE,
                result.resolverStatusKey
            );
            System.assertEquals(1, result.controls.size());
            System.assertEquals(1, result.outcomes.size());
            System.assertEquals(1, result.missingOutcomeMarkers.size());
            System.assertEquals(
                'Unknown/Error',
                result.outcomesByMetricKey.get('NO-OUTCOME-001').outcomeStatus
            );
            System.assertEquals(
                SecuritySbsStampedResolverService.OUTCOME_MISSING_FOR_CONTROL,
                result.outcomesByMetricKey.get('NO-OUTCOME-001')
                    .resolverStatusKey
            );
            System.assertEquals(
                'No outcome control',
                result.outcomesByMetricKey.get('NO-OUTCOME-001')
                    .control.controlTitle
            );
        }
    }

    @IsTest
    static void registryWithNoActiveControlsIsEmptyAndRetainsOutcomes() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Datetime loadedAt = System.now().addDays(-1);
            Security_SBS_Registry__c registry = createRegistry(
                'resolver-empty',
                'Resolver Empty v1',
                false,
                loadedAt,
                0
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(
                    registry.Id,
                    'resolver-empty::INACTIVE-001',
                    'INACTIVE-001',
                    'Inactive control',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                    'connected_apps',
                    1,
                    false
                ),
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan__c scan = createStampedOverlayScan(
                'resolver-empty-scan',
                registry
            );
            Database.insert(
                buildOutcomeRow(
                    scan,
                    'ORPHAN-OUTCOME',
                    'Unknown/Error',
                    null,
                    0
                ),
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            SecuritySbsStampedResolverService.Resolution result = SecuritySbsStampedResolverService.resolveForScanId(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_EMPTY,
                result.resolverStatusKey
            );
            System.assertEquals(0, result.controls.size());
            System.assertEquals(1, result.outcomes.size());
            System.assertEquals(1, result.unresolvedOutcomes.size());
            System.assertEquals(
                SecuritySbsStampedResolverService.OUTCOME_UNRESOLVED_FOR_VERSION,
                result.outcomesByMetricKey.get('ORPHAN-OUTCOME')
                    .resolverStatusKey
            );
        }
    }

    @IsTest
    static void resolverUnavailableReturnsSafeDegradedState() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Datetime loadedAt = System.now().addDays(-1);
            Security_SBS_Registry__c registry = createRegistry(
                'resolver-unavailable',
                'Resolver Unavailable v1',
                false,
                loadedAt,
                1
            );
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControl(
                    registry.Id,
                    'resolver-unavailable::UNAVAILABLE-001',
                    'UNAVAILABLE-001',
                    'Unavailable control',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                    'connected_apps',
                    1,
                    true
                ),
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan__c scan = createStampedOverlayScan(
                'resolver-unavailable-scan',
                registry
            );

            SecuritySbsStampedResolverService.forceResolverUnavailableForTest = true;
            try {
                Test.startTest();
                SecuritySbsStampedResolverService.Resolution result = SecuritySbsStampedResolverService.resolveForScanId(
                    scan.Id
                );
                Test.stopTest();

                System.assertEquals(
                    SecuritySbsStampedResolverService.STATUS_RESOLVER_UNAVAILABLE,
                    result.resolverStatusKey
                );
                System.assertEquals(true, result.overlayEnabledForRun);
                System.assertEquals(0, result.controls.size());
                System.assertEquals(0, result.outcomes.size());
            } finally {
                SecuritySbsStampedResolverService.forceResolverUnavailableForTest = false;
            }
        }
    }

    @IsTest
    static void nullAndDeletedScanResolveNativeOnly() {
        Security_Scan__c scan = createScan(
            'resolver-deleted',
            true,
            SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
            'resolver-deleted-registry',
            'Deleted Version',
            System.now()
        );
        Id deletedScanId = scan.Id;
        Database.delete(scan, AccessLevel.SYSTEM_MODE);
        Test.startTest();
        SecuritySbsStampedResolverService.Resolution nullResult = SecuritySbsStampedResolverService.resolveForScanId(
            null
        );
        SecuritySbsStampedResolverService.Resolution deletedResult = SecuritySbsStampedResolverService.resolveForScanId(
            deletedScanId
        );
        Test.stopTest();

        assertNativeOnly(nullResult);
        assertNativeOnly(deletedResult);
    }

    @IsTest
    static void registryKeyMetadataPreventsDuplicateStampedRegistryRows() {
        System.assertEquals(
            true,
            Security_SBS_Registry__c.Registry_Key__c.getDescribe().isUnique(),
            'Registry_Key__c uniqueness is the metadata guarantee behind the defensive conflict guard.'
        );
    }

    private static String buildExpectedHashedControlKey(String source) {
        String hashValue = EncodingUtil.convertToHex(
                Crypto.generateDigest('SHA-256', Blob.valueOf(source))
            )
            .toLowerCase();
        return 'sbs_control_key_sha256_' + hashValue.substring(0, 32);
    }

    private static void assertNativeOnly(
        SecuritySbsStampedResolverService.Resolution result
    ) {
        System.assertEquals(
            SecuritySbsStampedResolverService.STATUS_NATIVE_ONLY,
            result.resolverStatusKey
        );
        System.assertEquals(false, result.overlayEnabledForRun);
        System.assertEquals(
            SecuritySbsScanStampService.OVERLAY_MODE_NATIVE_ONLY,
            result.overlayMode
        );
        System.assertEquals(0, result.controls.size());
        System.assertEquals(0, result.outcomes.size());
        System.assertEquals(0, result.unresolvedOutcomes.size());
        System.assertEquals(0, result.missingOutcomeMarkers.size());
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
        scan.Summary__c = 'SBS stamped resolver test scan.';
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
        Datetime loadedAt,
        Integer controlCount
    ) {
        Security_SBS_Registry__c registry = new Security_SBS_Registry__c();
        registry.Name = registryKey;
        registry.Registry_Key__c = registryKey;
        registry.Version_Label__c = versionLabel;
        registry.Source_Label__c = 'SBS stamped resolver test';
        registry.Is_Current__c = isCurrent;
        registry.Status__c = 'Current';
        registry.Loaded_At__c = loadedAt;
        registry.Control_Count__c = controlCount;
        registry.Mapping_Revision__c = 1;
        return registry;
    }

    private static Security_SBS_Control__c buildControl(
        Id registryId,
        String registryControlKey,
        String controlKey,
        String controlTitle,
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
        control.Control_Title__c = controlTitle;
        control.Domain_Label__c = 'Resolver Domain';
        control.Category_Label__c = 'Resolver Category';
        control.Coverage_Status__c = coverageStatus;
        control.Scanner_Family_Key__c = scannerFamilyKey;
        control.Display_Order__c = displayOrder;
        control.Is_Active__c = isActive;
        return control;
    }

    private static Security_Scan_Detail__c buildOutcomeRow(
        Security_Scan__c scan,
        String metricKey,
        String status,
        String apiType,
        Integer countValue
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
            metricKey;
        detail.Section__c = 'SBS Control Outcomes';
        detail.DetailType__c = 'sbs_control_outcome';
        detail.MetricKey__c = metricKey;
        detail.Status__c = status;
        detail.ApiType__c = apiType;
        detail.SBS_Coverage_Status__c = SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE;
        detail.Count__c = countValue;
        detail.Evidence__c = 'Resolver test outcome row.';
        detail.SensitiveDataRedacted__c = true;
        detail.LastObservedAt__c = System.now();
        detail.RetainUntil__c = scan.RetainUntil__c;
        detail.Source_Org__c = scan.Source_Org__c;
        return detail;
    }

    private static Map<String, Security_Scan_Detail__c> outcomeRowsByMetricKey(
        Id scanId
    ) {
        Map<String, Security_Scan_Detail__c> rowsByMetricKey = new Map<String, Security_Scan_Detail__c>();
        for (Security_Scan_Detail__c detail : [
            SELECT
                DetailKey__c,
                MetricKey__c,
                Status__c,
                ApiType__c,
                Count__c,
                Evidence__c,
                SensitiveDataRedacted__c
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scanId
                AND DetailType__c = 'sbs_control_outcome'
            WITH USER_MODE
        ]) {
            rowsByMetricKey.put(detail.MetricKey__c, detail);
        }
        return rowsByMetricKey;
    }

    private static void assertRowsUnchanged(
        Map<String, Security_Scan_Detail__c> beforeRows,
        Map<String, Security_Scan_Detail__c> afterRows
    ) {
        System.assertEquals(beforeRows.keySet(), afterRows.keySet());
        for (String metricKey : beforeRows.keySet()) {
            Security_Scan_Detail__c beforeRow = beforeRows.get(metricKey);
            Security_Scan_Detail__c afterRow = afterRows.get(metricKey);
            System.assertEquals(beforeRow.DetailKey__c, afterRow.DetailKey__c);
            System.assertEquals(beforeRow.Status__c, afterRow.Status__c);
            System.assertEquals(beforeRow.ApiType__c, afterRow.ApiType__c);
            System.assertEquals(beforeRow.Count__c, afterRow.Count__c);
            System.assertEquals(beforeRow.Evidence__c, afterRow.Evidence__c);
            System.assertEquals(
                beforeRow.SensitiveDataRedacted__c,
                afterRow.SensitiveDataRedacted__c
            );
        }
    }
}
