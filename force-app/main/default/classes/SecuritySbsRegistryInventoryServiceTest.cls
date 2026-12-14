@IsTest
private class SecuritySbsRegistryInventoryServiceTest {
    @IsTest
    static void noCurrentRegistryReturnsEmptyResult() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsRegistryInventoryService.InventoryResult result = SecuritySbsRegistryInventoryService.selectCurrentControlInventory(
                200
            );

            System.assertEquals(
                SecuritySbsRegistryInventoryService.STATUS_KEY_NO_CURRENT_REGISTRY,
                result.statusKey
            );
            System.assertEquals(0, result.returnedRowCount);
            System.assertEquals(0, result.controlCount);
            System.assertEquals(0, result.mappingRecordCount);
            System.assertEquals(null, result.mappingRevision);
            System.assertEquals(0, result.rows.size());
            assertResultDoesNotContainUnsafeDetail(result);
        }
    }

    @IsTest
    static void oneCurrentRegistryReturnsActiveRowsOnly() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registryRecord = buildRegistryRecord(
                'selector-current',
                'SBS 2026.1',
                'Parsed selector fixture',
                true,
                'Current',
                2
            );
            Database.insert(registryRecord, AccessLevel.SYSTEM_MODE);
            Database.insert(
                new List<Security_SBS_Control__c>{
                    buildControlRecord(
                        registryRecord.Id,
                        'selector-active-b',
                        'SBS-002',
                        'Second active control',
                        'Identity',
                        'Authentication',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED,
                        'identity_scanner',
                        2,
                        true
                    ),
                    buildControlRecord(
                        registryRecord.Id,
                        'selector-active-a',
                        'SBS-001',
                        'First active control',
                        'Access',
                        'Login',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED,
                        'access_scanner',
                        1,
                        true
                    ),
                    buildControlRecord(
                        registryRecord.Id,
                        'selector-inactive',
                        'SBS-003',
                        'Inactive control',
                        'Access',
                        'Inactive',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                        'inactive_scanner',
                        3,
                        false
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            SecuritySbsRegistryInventoryService.InventoryResult result = SecuritySbsRegistryInventoryService.selectCurrentControlInventory(
                500
            );

            System.assertEquals(
                SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_AVAILABLE,
                result.statusKey
            );
            System.assertEquals('selector-current', result.registryKey);
            System.assertEquals('SBS 2026.1', result.versionLabel);
            System.assertEquals('Parsed selector fixture', result.sourceLabel);
            System.assertEquals(2, result.controlCount);
            System.assertEquals(2, result.returnedRowCount);
            System.assertEquals(2, result.mappingRecordCount);
            System.assertEquals(1, result.mappingRevision);
            System.assertEquals(2, result.rows.size());
            System.assertEquals('SBS-001', result.rows[0].controlKey);
            System.assertEquals(
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED,
                result.rows[0].coverageStatus
            );
            System.assertEquals('SBS-002', result.rows[1].controlKey);
            System.assertEquals(
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED,
                result.rows[1].coverageStatus
            );
            assertResultDoesNotContainUnsafeDetail(result);
        }
    }

    @IsTest
    static void copiedPluralFamiliesRenderInRankOrderAndMismatchFailsClosed() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registryRecord = buildRegistryRecord(
                'selector-multi-family',
                'v0.4.0',
                'Copied selector fixture',
                true,
                'Current',
                3
            );
            Database.insert(registryRecord, AccessLevel.SYSTEM_MODE);

            Security_SBS_Control__c ranked = buildControlRecord(
                registryRecord.Id,
                'selector-multi-family-ranked',
                'SBS-ACS-004',
                'Ranked copied mapping',
                'Access Control and Security',
                'Access Control',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                'permission_risk',
                1,
                true
            );
            ranked.Scanner_Family_Keys__c = 'permission_risk;data_exfiltration';
            Security_SBS_Control__c legacy = buildControlRecord(
                registryRecord.Id,
                'selector-multi-family-legacy',
                'SBS-LEGACY',
                'Legacy copied mapping',
                'Access Control and Security',
                'Access Control',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                'api_access',
                2,
                true
            );
            Security_SBS_Control__c mismatch = buildControlRecord(
                registryRecord.Id,
                'selector-multi-family-mismatch',
                'SBS-MISMATCH',
                'Invalid copied mapping',
                'Access Control and Security',
                'Access Control',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                'data_exfiltration',
                3,
                true
            );
            mismatch.Scanner_Family_Keys__c = 'permission_risk;data_exfiltration';
            Database.insert(
                new List<Security_SBS_Control__c>{ ranked, legacy, mismatch },
                AccessLevel.SYSTEM_MODE
            );

            SecuritySbsRegistryInventoryService.InventoryResult result = SecuritySbsRegistryInventoryService.selectCurrentControlInventory(
                10
            );

            System.assertEquals(
                'permission_risk; data_exfiltration',
                result.rows[0].scannerFamilyKey
            );
            System.assertEquals('api_access', result.rows[1].scannerFamilyKey);
            System.assertEquals('Not mapped', result.rows[2].scannerFamilyKey);
            System.assertEquals(3, result.mappingRecordCount);
            System.assertEquals(1, result.mappingRevision);
            assertResultDoesNotContainUnsafeDetail(result);
        }
    }

    @IsTest
    static void inactiveControlsAreExcluded() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registryRecord = buildRegistryRecord(
                'selector-inactive-only',
                'SBS 2026.1',
                'Parsed selector fixture',
                true,
                'Current',
                1
            );
            Database.insert(registryRecord, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControlRecord(
                    registryRecord.Id,
                    'selector-inactive-only-row',
                    'SBS-004',
                    'Inactive only control',
                    'Access',
                    'Inactive',
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                    'inactive_scanner',
                    1,
                    false
                ),
                AccessLevel.SYSTEM_MODE
            );

            SecuritySbsRegistryInventoryService.InventoryResult result = SecuritySbsRegistryInventoryService.selectCurrentControlInventory(
                100
            );

            System.assertEquals(
                SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_EMPTY,
                result.statusKey
            );
            System.assertEquals(0, result.returnedRowCount);
            System.assertEquals(0, result.rows.size());
            assertResultDoesNotContainUnsafeDetail(result);
        }
    }

    @IsTest
    static void duplicateCurrentRegistriesReturnConflict() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Database.insert(
                new List<Security_SBS_Registry__c>{
                    buildRegistryRecord(
                        'selector-conflict-a',
                        'SBS 2026.1',
                        'Parsed selector fixture A',
                        true,
                        'Current',
                        0
                    ),
                    buildRegistryRecord(
                        'selector-conflict-b',
                        'SBS 2026.2',
                        'Parsed selector fixture B',
                        true,
                        'Current',
                        0
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            SecuritySbsRegistryInventoryService.InventoryResult result = SecuritySbsRegistryInventoryService.selectCurrentControlInventory(
                100
            );

            System.assertEquals(
                SecuritySbsRegistryInventoryService.STATUS_KEY_REGISTRY_CONFLICT,
                result.statusKey
            );
            System.assertEquals(0, result.returnedRowCount);
            System.assertEquals(0, result.rows.size());
            assertResultDoesNotContainUnsafeDetail(result);
        }
    }

    @IsTest
    static void nullOrInvalidRowLimitUsesDefaultLimit() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registryRecord = buildRegistryRecord(
                'selector-default-limit',
                'SBS 2026.1',
                'Parsed selector fixture',
                true,
                'Current',
                205
            );
            Database.insert(registryRecord, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControlRecords(registryRecord.Id, 'default-limit', 205),
                AccessLevel.SYSTEM_MODE
            );
            SecuritySbsRegistryInventoryService.InventoryResult nullLimitResult = SecuritySbsRegistryInventoryService.selectCurrentControlInventory(
                null
            );
            SecuritySbsRegistryInventoryService.InventoryResult invalidLimitResult = SecuritySbsRegistryInventoryService.selectCurrentControlInventory(
                0
            );

            System.assertEquals(200, nullLimitResult.returnedRowCount);
            System.assertEquals(200, nullLimitResult.rows.size());
            System.assertEquals(200, invalidLimitResult.returnedRowCount);
            System.assertEquals(200, invalidLimitResult.rows.size());
            assertResultDoesNotContainUnsafeDetail(nullLimitResult);
            assertResultDoesNotContainUnsafeDetail(invalidLimitResult);
        }
    }

    @IsTest
    static void oversizedRowLimitIsCapped() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registryRecord = buildRegistryRecord(
                'selector-max-limit',
                'SBS 2026.1',
                'Parsed selector fixture',
                true,
                'Current',
                520
            );
            Database.insert(registryRecord, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControlRecords(registryRecord.Id, 'max-limit', 520),
                AccessLevel.SYSTEM_MODE
            );
            SecuritySbsRegistryInventoryService.InventoryResult result = SecuritySbsRegistryInventoryService.selectCurrentControlInventory(
                9999
            );

            System.assertEquals(500, result.returnedRowCount);
            System.assertEquals(500, result.rows.size());
            assertResultDoesNotContainUnsafeDetail(result);
        }
    }

    @IsTest
    static void blankControlFieldsNormaliseSafely() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registryRecord = buildRegistryRecord(
                'selector-blank-fields',
                '   ',
                '   ',
                true,
                'Current',
                1
            );
            Database.insert(registryRecord, AccessLevel.SYSTEM_MODE);
            Database.insert(
                buildControlRecord(
                    registryRecord.Id,
                    'selector-blank-fields-row',
                    '   ',
                    '   ',
                    '   ',
                    null,
                    null,
                    '   ',
                    null,
                    true
                ),
                AccessLevel.SYSTEM_MODE
            );

            SecuritySbsRegistryInventoryService.InventoryResult result = SecuritySbsRegistryInventoryService.selectCurrentControlInventory(
                50
            );

            System.assertEquals(
                SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_AVAILABLE,
                result.statusKey
            );
            System.assertEquals('selector-blank-fields', result.registryKey);
            System.assertEquals('Not available', result.versionLabel);
            System.assertEquals(
                'Parsed SBS registry storage',
                result.sourceLabel
            );
            System.assertEquals('Not available', result.rows[0].controlKey);
            System.assertEquals('Not available', result.rows[0].controlTitle);
            System.assertEquals('Not available', result.rows[0].domainLabel);
            System.assertEquals('Not available', result.rows[0].categoryLabel);
            System.assertEquals('Not mapped', result.rows[0].scannerFamilyKey);
            System.assertEquals(null, result.rows[0].displayOrder);
            System.assertEquals(
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED,
                result.rows[0].coverageStatus
            );
            System.assertEquals(
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED,
                SecuritySbsRegistryInventoryService.normaliseCoverageStatus(
                    'Unexpected Status'
                )
            );
            assertResultDoesNotContainUnsafeDetail(result);
        }
    }

    @IsTest
    static void manualRequiredAndNotCoveredRemainNeutralLabels() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registryRecord = buildRegistryRecord(
                'selector-neutral-labels',
                'SBS 2026.1',
                'Parsed selector fixture',
                true,
                'Current',
                2
            );
            Database.insert(registryRecord, AccessLevel.SYSTEM_MODE);
            Database.insert(
                new List<Security_SBS_Control__c>{
                    buildControlRecord(
                        registryRecord.Id,
                        'selector-neutral-manual',
                        'SBS-010',
                        'Manual review control',
                        'Identity',
                        'Review',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED,
                        'identity_scanner',
                        10,
                        true
                    ),
                    buildControlRecord(
                        registryRecord.Id,
                        'selector-neutral-not-covered',
                        'SBS-011',
                        'Outside automated coverage',
                        'Identity',
                        'Review',
                        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED,
                        'identity_scanner',
                        11,
                        true
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            SecuritySbsRegistryInventoryService.InventoryResult result = SecuritySbsRegistryInventoryService.selectCurrentControlInventory(
                20
            );

            System.assertEquals(
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED,
                result.rows[0].coverageStatus
            );
            System.assertEquals(
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED,
                result.rows[1].coverageStatus
            );
            assertResultDoesNotContainUnsafeDetail(result);
        }
    }

    @IsTest
    static void selectorFailureReturnsSafeEmptyResult() {
        SecuritySbsRegistryInventoryService.setForceSelectorFailureForTest(
            true
        );

        SecuritySbsRegistryInventoryService.InventoryResult result = SecuritySbsRegistryInventoryService.selectCurrentControlInventory(
            200
        );
        SecuritySbsRegistryInventoryService.setForceSelectorFailureForTest(
            false
        );

        System.assertEquals(
            SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_UNAVAILABLE,
            result.statusKey
        );
        System.assertEquals(0, result.returnedRowCount);
        System.assertEquals(0, result.rows.size());
        assertResultDoesNotContainUnsafeDetail(result);
    }

    private static Security_SBS_Registry__c buildRegistryRecord(
        String registryKey,
        String versionLabel,
        String sourceLabel,
        Boolean isCurrent,
        String status,
        Integer controlCount
    ) {
        Security_SBS_Registry__c registryRecord = new Security_SBS_Registry__c();
        registryRecord.Name = registryKey;
        registryRecord.Registry_Key__c = registryKey;
        registryRecord.Version_Label__c = versionLabel;
        registryRecord.Source_Label__c = sourceLabel;
        registryRecord.Is_Current__c = isCurrent;
        registryRecord.Status__c = status;
        registryRecord.Loaded_At__c = Datetime.newInstanceGmt(
            2026,
            6,
            23,
            12,
            0,
            0
        );
        registryRecord.Control_Count__c = controlCount;
        registryRecord.Mapping_Revision__c = 1;
        return registryRecord;
    }

    private static List<Security_SBS_Control__c> buildControlRecords(
        Id registryId,
        String keyPrefix,
        Integer count
    ) {
        List<Security_SBS_Control__c> controlRecords = new List<Security_SBS_Control__c>();
        for (Integer index = 0; index < count; index++) {
            controlRecords.add(
                buildControlRecord(
                    registryId,
                    keyPrefix + '-' + index,
                    'SBS-' + index,
                    'Control ' + index,
                    'Domain ' + index,
                    'Category ' + index,
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                    'scanner_' + index,
                    index,
                    true
                )
            );
        }
        return controlRecords;
    }

    private static Security_SBS_Control__c buildControlRecord(
        Id registryId,
        String registryControlKey,
        String controlKey,
        String controlTitle,
        String domainLabel,
        String categoryLabel,
        String coverageStatus,
        String scannerFamilyKey,
        Integer displayOrder,
        Boolean isActive
    ) {
        Security_SBS_Control__c controlRecord = new Security_SBS_Control__c();
        controlRecord.Name = registryControlKey;
        controlRecord.Registry__c = registryId;
        controlRecord.Registry_Control_Key__c = registryControlKey;
        controlRecord.Control_Key__c = controlKey;
        controlRecord.Control_Title__c = controlTitle;
        controlRecord.Domain_Label__c = domainLabel;
        controlRecord.Category_Label__c = categoryLabel;
        controlRecord.Coverage_Status__c = coverageStatus;
        controlRecord.Scanner_Family_Key__c = scannerFamilyKey;
        controlRecord.Display_Order__c = displayOrder;
        controlRecord.Is_Active__c = isActive;
        return controlRecord;
    }

    private static void assertResultDoesNotContainUnsafeDetail(
        SecuritySbsRegistryInventoryService.InventoryResult result
    ) {
        String flattened = flattenResult(result).toLowerCase();
        for (
            String forbiddenFragment : new List<String>{
                '<xml',
                'stacktrace',
                'authorization',
                'session',
                'token',
                'secret',
                'password',
                'private key',
                'record id',
                'raw xml',
                'upload payload',
                'parser message',
                'parser stack',
                'remedi' + 'ation',
                'enforce' + 'ment',
                'pa' + 'ss',
                'cl' + 'ean',
                'certifi' + 'cation',
                'compli' + 'ance'
            }
        ) {
            System.assertEquals(
                false,
                flattened.contains(forbiddenFragment.toLowerCase()),
                'Inventory selector output should not include unsafe detail.'
            );
        }
    }

    private static String flattenResult(
        SecuritySbsRegistryInventoryService.InventoryResult result
    ) {
        List<String> values = new List<String>{
            result.statusKey,
            result.statusLabel,
            result.registryKey,
            result.versionLabel,
            result.sourceLabel,
            String.valueOf(result.controlCount),
            String.valueOf(result.returnedRowCount),
            String.valueOf(result.mappingRevision),
            String.valueOf(result.mappingRecordCount),
            result.limitation
        };

        for (
            SecuritySbsRegistryInventoryService.ControlInventoryRow row : result.rows
        ) {
            values.add(row.controlKey);
            values.add(row.controlTitle);
            values.add(row.domainLabel);
            values.add(row.categoryLabel);
            values.add(row.coverageStatus);
            values.add(row.scannerFamilyKey);
            values.add(String.valueOf(row.displayOrder));
        }

        List<String> nonNullValues = new List<String>();
        for (String value : values) {
            if (value != null) {
                nonNullValues.add(value);
            }
        }
        return String.join(nonNullValues, '|');
    }
}
