@IsTest
private class SecuritySbsUploadControllerTest {
    @IsTest
    static void sanitiseTextRedactsIpv4AndIpv6FromReturnedStatusText() {
        String safeText = SecuritySbsUploadController.sanitiseText(
            ('Registry ' +
            SecurityIpTestInputs.IPV4 +
            ' ' +
            SecurityIpTestInputs.IPV6),
            255
        );

        System.assertEquals(
            false,
            safeText.contains(SecurityIpTestInputs.IPV4)
        );
        System.assertEquals(
            false,
            safeText.contains(SecurityIpTestInputs.IPV6)
        );
        System.assert(safeText.contains('[redacted]'));
    }

    @IsTest
    static void getUploadStatusWithoutPermissionReturnsFalse() {
        User standardUser = SecurityObservatoryTestAccess.createStandardUser(
            'sbsstat'
        );

        SecuritySbsUploadController.canUploadOverride = false;
        try {
            System.runAs(standardUser) {
                Test.startTest();
                SecuritySbsUploadController.UploadStatus status = SecuritySbsUploadController.getUploadStatus();
                Test.stopTest();

                System.assertEquals(false, status.canUpload);
                System.assertEquals(
                    SecuritySbsUploadController.MAX_FILE_SIZE_BYTES,
                    status.maxFileSizeBytes
                );
                assertSafeStatus(status);
            }
        } finally {
            SecuritySbsUploadController.canUploadOverride = null;
        }
    }

    @IsTest
    static void getUploadStatusWithPermissionReturnsTrue() {
        SecuritySbsUploadController.canUploadOverride = true;
        try {
            Test.startTest();
            SecuritySbsUploadController.UploadStatus status = SecuritySbsUploadController.getUploadStatus();
            Test.stopTest();

            System.assertEquals(true, status.canUpload);
            System.assertEquals(
                SecuritySbsUploadController.MAX_FILE_SIZE_BYTES,
                status.maxFileSizeBytes
            );
            assertSafeStatus(status);
        } finally {
            SecuritySbsUploadController.canUploadOverride = null;
        }
    }

    @IsTest
    static void getUploadStatusWithoutOverrideUsesCustomPermissionCheck() {
        Test.startTest();
        SecuritySbsUploadController.UploadStatus status = SecuritySbsUploadController.getUploadStatus();
        Test.stopTest();

        System.assertEquals(
            FeatureManagement.checkPermission(
                'Security_Observatory_SBS_Metadata_Upload'
            ),
            status.canUpload
        );
        assertSafeStatus(status);
    }

    @IsTest
    static void getUploadStatusReportsCurrentRegistryAvailable() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Database.insert(
                buildRegistryRecord('SBS_STATUS_EMPTY', true, 'Current'),
                AccessLevel.SYSTEM_MODE
            );
            SecuritySbsUploadController.canUploadOverride = true;
            try {
                Test.startTest();
                SecuritySbsUploadController.UploadStatus status = SecuritySbsUploadController.getUploadStatus();
                Test.stopTest();

                System.assertEquals(
                    SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_EMPTY,
                    status.currentRegistryStatus
                );
                System.assertEquals(
                    'Current SBS registry is available.',
                    status.statusMessage
                );
                assertSafeStatus(status);
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }
        }
    }

    @IsTest
    static void getUploadStatusReportsRegistryConflict() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Database.insert(
                new List<Security_SBS_Registry__c>{
                    buildRegistryRecord(
                        'SBS_STATUS_CONFLICT_ONE',
                        true,
                        'Current'
                    ),
                    buildRegistryRecord(
                        'SBS_STATUS_CONFLICT_TWO',
                        true,
                        'Current'
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            SecuritySbsUploadController.canUploadOverride = true;
            try {
                Test.startTest();
                SecuritySbsUploadController.UploadStatus status = SecuritySbsUploadController.getUploadStatus();
                Test.stopTest();

                System.assertEquals(
                    SecuritySbsRegistryInventoryService.STATUS_KEY_REGISTRY_CONFLICT,
                    status.currentRegistryStatus
                );
                System.assertEquals(
                    'More than one current SBS registry needs review.',
                    status.statusMessage
                );
                assertSafeStatus(status);
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }
        }
    }

    @IsTest
    static void uploadWithoutPermissionDoesNotParseOrLoad() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );
        User standardUser = SecurityObservatoryTestAccess.createStandardUser(
            'sbsdeny'
        );

        System.runAs(adminUser) {
            Boolean caughtExpectedException = false;

            SecuritySbsUploadController.canUploadOverride = false;
            try {
                System.runAs(standardUser) {
                    Test.startTest();
                    try {
                        SecuritySbsUploadController.uploadSbsXml(
                            validXml('Denied Version'),
                            'denied.xml'
                        );
                        System.assert(
                            false,
                            'Upload should require permission.'
                        );
                    } catch (AuraHandledException expected) {
                        caughtExpectedException = true;
                        System.assertNotEquals(null, expected);
                    }
                    Test.stopTest();
                }
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }

            System.assertEquals(true, caughtExpectedException);
            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_SBS_Registry__c]
            );
            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_SBS_Control__c]
            );
            List<Security_SBS_Upload_Audit__c> audits = [
                SELECT
                    Validation_Status__c,
                    Outcome_Reason_Code__c,
                    Outcome_Message__c
                FROM Security_SBS_Upload_Audit__c
            ];
            if (!audits.isEmpty()) {
                System.assertEquals(
                    SecuritySbsUploadAuditService.STATUS_UNAUTHORISED,
                    audits[0].Validation_Status__c
                );
                System.assertEquals(
                    'missing_permission',
                    audits[0].Outcome_Reason_Code__c
                );
                assertSafeText(flattenAudit(audits[0]));
            }
        }
    }

    @IsTest
    static void blankXmlWritesValidationFailedWithoutRegistryDml() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsUploadController.canUploadOverride = true;
            try {
                Test.startTest();
                SecuritySbsUploadController.UploadResult result = SecuritySbsUploadController.uploadSbsXml(
                    '   ',
                    'blank.xml'
                );
                Test.stopTest();

                System.assertEquals('blank_xml', result.statusKey);
                System.assertEquals(1, result.validationMessages.size());
                assertSafeResult(result);
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }

            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_SBS_Registry__c]
            );
            assertLatestAudit('Validation Failed', 'blank_xml');
        }
    }

    @IsTest
    static void oversizedXmlWritesValidationFailedWithoutRegistryDml() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsUploadController.canUploadOverride = true;
            try {
                Test.startTest();
                SecuritySbsUploadController.UploadResult result = SecuritySbsUploadController.uploadSbsXml(
                    oversizedXml(),
                    'oversized.xml'
                );
                Test.stopTest();

                System.assertEquals('size_exceeded', result.statusKey);
                System.assert(
                    result.outcomeMessage.contains(
                        SecuritySbsXmlParserService.MAX_INPUT_SIZE_LABEL
                    )
                );
                assertSafeResult(result);
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }

            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_SBS_Registry__c]
            );
            assertLatestAudit('Validation Failed', 'size_exceeded');
        }
    }

    @IsTest
    static void malformedXmlWritesValidationFailedWithoutRegistryDml() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsUploadController.canUploadOverride = true;
            try {
                Test.startTest();
                SecuritySbsUploadController.UploadResult result = SecuritySbsUploadController.uploadSbsXml(
                    '<sbsRegistryFixture><versionLabel>Broken',
                    'malformed.xml'
                );
                Test.stopTest();

                System.assertEquals('validation_failed', result.statusKey);
                assertSafeResult(result);
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }

            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_SBS_Registry__c]
            );
            assertLatestAudit('Validation Failed', 'validation_failed');
        }
    }

    @IsTest
    static void nonXmlFileNameWritesValidationFailedWithoutParsing() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsUploadController.canUploadOverride = true;
            try {
                Test.startTest();
                SecuritySbsUploadController.UploadResult result = SecuritySbsUploadController.uploadSbsXml(
                    validXml('Wrong Extension Version'),
                    'fixture.txt'
                );
                Test.stopTest();

                System.assertEquals('validation_failed', result.statusKey);
                assertSafeResult(result);
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }

            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_SBS_Registry__c]
            );
            assertLatestAudit('Validation Failed', 'validation_failed');
        }
    }

    @IsTest
    static void validXmlLoadsRegistryAndWritesAppliedAudit() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsUploadController.canUploadOverride = true;
            try {
                Test.startTest();
                SecuritySbsUploadController.UploadResult result = SecuritySbsUploadController.uploadSbsXml(
                    validXml('Upload Version 1'),
                    'upload.xml'
                );
                Test.stopTest();

                System.assertEquals('applied', result.statusKey);
                System.assertEquals('Upload Version 1', result.versionLabel);
                System.assertEquals('SBS_UPLOAD_VERSION_1', result.registryKey);
                System.assertEquals(2, result.parsedControlCount);
                System.assertEquals(0, result.validationMessages.size());
                assertSafeResult(result);
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }

            Security_SBS_Registry__c registryRecord = [
                SELECT
                    Registry_Key__c,
                    Version_Label__c,
                    Status__c,
                    Is_Current__c,
                    Control_Count__c
                FROM Security_SBS_Registry__c
                WHERE Registry_Key__c = 'SBS_UPLOAD_VERSION_1'
                LIMIT 1
            ];
            System.assertEquals(true, registryRecord.Is_Current__c);
            System.assertEquals('Current', registryRecord.Status__c);
            System.assertEquals(2, registryRecord.Control_Count__c);
            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Control__c
                    WHERE
                        Registry__c = :registryRecord.Id
                        AND Is_Active__c = TRUE
                ]
            );
            assertLatestAudit('Applied', 'applied');
        }
    }

    @IsTest
    static void officialXmlLoadsRegistryAndWrites45ControlRows() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsUploadController.canUploadOverride = true;
            try {
                Test.startTest();
                SecuritySbsUploadController.UploadResult result = SecuritySbsUploadController.uploadSbsXml(
                    validOfficialXml(45, '45'),
                    'sbs-controls.xml'
                );
                Test.stopTest();

                System.assertEquals('applied', result.statusKey);
                System.assertEquals('v0.4.0', result.versionLabel);
                System.assertEquals('SBS_V0_4_0_M1', result.registryKey);
                System.assertEquals(45, result.parsedControlCount);
                System.assertEquals(0, result.validationMessages.size());
                assertSafeResult(result);
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }

            Security_SBS_Registry__c registryRecord = [
                SELECT
                    Id,
                    Registry_Key__c,
                    Version_Label__c,
                    Source_Label__c,
                    Status__c,
                    Is_Current__c,
                    Control_Count__c,
                    Mapping_Revision__c
                FROM Security_SBS_Registry__c
                WHERE Registry_Key__c = 'SBS_V0_4_0_M1'
                LIMIT 1
            ];
            System.assertEquals(true, registryRecord.Is_Current__c);
            System.assertEquals('Current', registryRecord.Status__c);
            System.assertEquals('v0.4.0', registryRecord.Version_Label__c);
            System.assertEquals(
                'Official SBS XML release',
                registryRecord.Source_Label__c
            );
            System.assertEquals(45, registryRecord.Control_Count__c);
            System.assertEquals(1, registryRecord.Mapping_Revision__c);
            System.assertEquals(
                45,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Control__c
                    WHERE
                        Registry__c = :registryRecord.Id
                        AND Is_Active__c = TRUE
                ]
            );

            Security_SBS_Control__c firstControl = [
                SELECT
                    Control_Key__c,
                    Control_Title__c,
                    Domain_Label__c,
                    Category_Label__c,
                    Coverage_Status__c,
                    Scanner_Family_Key__c,
                    Display_Order__c
                FROM Security_SBS_Control__c
                WHERE Registry_Control_Key__c = 'SBS_V0_4_0_M1::SBS-ACS-001'
                LIMIT 1
            ];
            System.assertEquals('SBS-ACS-001', firstControl.Control_Key__c);
            System.assertEquals(
                'Approved SBS control SBS-ACS-001',
                firstControl.Control_Title__c
            );
            System.assertEquals('Access Control', firstControl.Domain_Label__c);
            System.assertEquals(
                'Access Control',
                firstControl.Category_Label__c
            );
            System.assertEquals(
                SecuritySbsXmlParserService.COVERAGE_STATUS_MANUAL_REQUIRED,
                firstControl.Coverage_Status__c
            );
            System.assertEquals(null, firstControl.Scanner_Family_Key__c);
            System.assertEquals(1, firstControl.Display_Order__c.intValue());
            assertLatestAudit('Applied', 'applied');
        }
    }

    @IsTest
    static void officialControlCountMismatchPreservesPriorRegistry() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Database.insert(
                buildRegistryRecord('SBS_PRIOR_OFFICIAL', true, 'Current'),
                AccessLevel.SYSTEM_MODE
            );
            SecuritySbsUploadController.canUploadOverride = true;
            try {
                Test.startTest();
                SecuritySbsUploadController.UploadResult result = SecuritySbsUploadController.uploadSbsXml(
                    validOfficialXml(2, '45'),
                    'sbs-controls.xml'
                );
                Test.stopTest();

                System.assertEquals('validation_failed', result.statusKey);
                System.assertEquals(null, result.versionLabel);
                System.assertEquals(null, result.registryKey);
                System.assertEquals(null, result.parsedControlCount);
                System.assertEquals(1, result.validationMessages.size());
                System.assertEquals(
                    'SBS XML validation failed.',
                    result.validationMessages[0]
                );
                assertSafeResult(result);
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }

            Security_SBS_Registry__c priorRegistry = [
                SELECT Registry_Key__c, Is_Current__c, Status__c
                FROM Security_SBS_Registry__c
                WHERE Registry_Key__c = 'SBS_PRIOR_OFFICIAL'
                LIMIT 1
            ];
            System.assertEquals(true, priorRegistry.Is_Current__c);
            System.assertEquals('Current', priorRegistry.Status__c);
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Registry__c
                    WHERE Registry_Key__c = 'SBS_V0_4_0_M1'
                ]
            );
            assertLatestAudit('Validation Failed', 'validation_failed');
        }
    }

    @IsTest
    static void xmlAround150KbLoadsRegistryAndWritesAppliedAudit() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );
        Integer controlCount = 350;
        String xml = largeValidXml('Large Upload Version', controlCount, 260);

        System.assert(xml.length() >= 150 * 1024);
        System.assert(
            xml.length() < SecuritySbsUploadController.MAX_FILE_SIZE_BYTES
        );

        System.runAs(adminUser) {
            SecuritySbsUploadController.canUploadOverride = true;
            try {
                Test.startTest();
                SecuritySbsUploadController.UploadResult result = SecuritySbsUploadController.uploadSbsXml(
                    xml,
                    'large-upload.xml'
                );
                Test.stopTest();

                System.assertEquals('applied', result.statusKey);
                System.assertEquals(
                    'Large Upload Version',
                    result.versionLabel
                );
                System.assertEquals(
                    'SBS_LARGE_UPLOAD_VERSION',
                    result.registryKey
                );
                System.assertEquals(controlCount, result.parsedControlCount);
                System.assertEquals(0, result.validationMessages.size());
                assertSafeResult(result);
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }

            Security_SBS_Registry__c registryRecord = [
                SELECT Id, Control_Count__c
                FROM Security_SBS_Registry__c
                WHERE Registry_Key__c = 'SBS_LARGE_UPLOAD_VERSION'
                LIMIT 1
            ];
            System.assertEquals(controlCount, registryRecord.Control_Count__c);
            System.assertEquals(
                controlCount,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Control__c
                    WHERE
                        Registry__c = :registryRecord.Id
                        AND Is_Active__c = TRUE
                ]
            );
            assertLatestAudit('Applied', 'applied');
        }
    }

    @IsTest
    static void validXmlWithBlankFileNameLoadsRegistry() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsUploadController.canUploadOverride = true;
            try {
                Test.startTest();
                SecuritySbsUploadController.UploadResult result = SecuritySbsUploadController.uploadSbsXml(
                    validXml('Upload Blank File Version'),
                    null
                );
                Test.stopTest();

                System.assertEquals('applied', result.statusKey);
                System.assertEquals(
                    'SBS_UPLOAD_BLANK_FILE_VERSION',
                    result.registryKey
                );
                System.assertEquals(2, result.parsedControlCount);
                assertSafeResult(result);
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }

            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Registry__c
                    WHERE Registry_Key__c = 'SBS_UPLOAD_BLANK_FILE_VERSION'
                ]
            );
            assertLatestAudit('Applied', 'applied');
        }
    }

    @IsTest
    static void sameKeyUploadRejectedWhenRetainedScanReferencesRegistryKey() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsUploadController.canUploadOverride = true;
            try {
                SecuritySbsUploadController.uploadSbsXml(
                    validOfficialXml(45, '45'),
                    'sbs-controls.xml'
                );
                Database.insert(
                    buildScan(
                        'SEC-SBS-UPLOAD-GUARD',
                        true,
                        'SBS_V0_4_0_M1',
                        Date.today().addDays(30)
                    ),
                    AccessLevel.SYSTEM_MODE
                );

                Integer auditCountBefore = [
                    SELECT COUNT()
                    FROM Security_SBS_Upload_Audit__c
                ];
                Test.startTest();
                Integer dmlBefore = Limits.getDmlStatements();
                SecuritySbsUploadController.UploadResult result = SecuritySbsUploadController.uploadSbsXml(
                    validOfficialXmlWithAlternateTitles(),
                    'sbs-controls.xml'
                );
                Integer requestDml = Limits.getDmlStatements() - dmlBefore;
                Test.stopTest();

                System.assertEquals('already_loaded', result.statusKey);
                System.assertEquals(null, result.versionLabel);
                System.assertEquals(null, result.registryKey);
                System.assertEquals(45, result.parsedControlCount);
                System.assertEquals(1, result.validationMessages.size());
                System.assertEquals(
                    'The supported SBS version is already loaded.',
                    result.outcomeMessage
                );
                System.assertEquals(
                    'The supported SBS version is already loaded.',
                    result.validationMessages[0]
                );
                System.assertEquals(1, requestDml);
                System.assertEquals(
                    auditCountBefore + 1,
                    [SELECT COUNT() FROM Security_SBS_Upload_Audit__c]
                );
                assertSafeResult(result);
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }

            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Registry__c
                    WHERE Registry_Key__c = 'SBS_V0_4_0_M1'
                ]
            );
            Security_SBS_Control__c originalControl = [
                SELECT Control_Title__c, Is_Active__c
                FROM Security_SBS_Control__c
                WHERE Registry_Control_Key__c = 'SBS_V0_4_0_M1::SBS-ACS-001'
                LIMIT 1
            ];
            System.assertEquals(
                'Approved SBS control SBS-ACS-001',
                originalControl.Control_Title__c
            );
            System.assertEquals(true, originalControl.Is_Active__c);
            assertLatestFailureAudit(
                'Already Loaded',
                'supported_version_already_loaded',
                'The supported SBS version is already loaded.',
                45
            );
        }
    }

    @IsTest
    static void sameKeyUploadWithoutRetainedScanUsesSameFailureContract() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsUploadController.canUploadOverride = true;
            try {
                SecuritySbsUploadController.uploadSbsXml(
                    validOfficialXml(45, '45'),
                    'sbs-controls.xml'
                );
                Integer auditCountBefore = [
                    SELECT COUNT()
                    FROM Security_SBS_Upload_Audit__c
                ];

                Test.startTest();
                Integer dmlBefore = Limits.getDmlStatements();
                SecuritySbsUploadController.UploadResult result = SecuritySbsUploadController.uploadSbsXml(
                    validOfficialXmlWithAlternateTitles(),
                    'sbs-controls.xml'
                );
                Integer requestDml = Limits.getDmlStatements() - dmlBefore;
                Test.stopTest();

                System.assertEquals('already_loaded', result.statusKey);
                System.assertEquals(null, result.versionLabel);
                System.assertEquals(null, result.registryKey);
                System.assertEquals(
                    'The supported SBS version is already loaded.',
                    result.outcomeMessage
                );
                System.assertEquals(1, requestDml);
                System.assertEquals(
                    auditCountBefore + 1,
                    [SELECT COUNT() FROM Security_SBS_Upload_Audit__c]
                );
                assertSafeResult(result);
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }

            Security_SBS_Control__c originalControl = [
                SELECT Control_Title__c, Is_Active__c
                FROM Security_SBS_Control__c
                WHERE Registry_Control_Key__c = 'SBS_V0_4_0_M1::SBS-ACS-001'
                LIMIT 1
            ];
            System.assertEquals(
                'Approved SBS control SBS-ACS-001',
                originalControl.Control_Title__c
            );
            System.assertEquals(true, originalControl.Is_Active__c);
            assertLatestFailureAudit(
                'Already Loaded',
                'supported_version_already_loaded',
                'The supported SBS version is already loaded.',
                45
            );
        }
    }

    @IsTest
    static void invalidCatalogueReturnsLoadFailedAndOneSanitisedAudit() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsUploadController.canUploadOverride = true;
            try {
                Test.startTest();
                Integer dmlBefore = Limits.getDmlStatements();
                SecuritySbsUploadController.UploadResult result = SecuritySbsUploadController.uploadSbsXml(
                    invalidCatalogueOfficialXml(),
                    'sbs-controls.xml'
                );
                Integer requestDml = Limits.getDmlStatements() - dmlBefore;
                Test.stopTest();

                System.assertEquals('load_failed', result.statusKey);
                System.assertEquals('v0.4.0', result.versionLabel);
                System.assertEquals(null, result.registryKey);
                System.assertEquals(45, result.parsedControlCount);
                System.assertEquals(
                    'SBS mapping catalogue validation failed.',
                    result.outcomeMessage
                );
                System.assertEquals(1, result.validationMessages.size());
                System.assertEquals(
                    'SBS mapping catalogue validation failed.',
                    result.validationMessages[0]
                );
                System.assertEquals(1, requestDml);
                assertSafeResult(result);
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }

            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_SBS_Registry__c]
            );
            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_SBS_Control__c]
            );
            System.assertEquals(
                1,
                [SELECT COUNT() FROM Security_SBS_Upload_Audit__c]
            );
            assertLatestFailureAudit(
                'Load Failed',
                'sbs_mapping_catalogue_invalid',
                'SBS mapping catalogue validation failed.',
                45
            );
        }
    }

    @IsTest
    static void unsupportedOfficialVersionReturnsExactNoOpContract() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsunsup'
        );

        System.runAs(adminUser) {
            SecuritySbsUploadController.canUploadOverride = true;
            try {
                Test.startTest();
                Integer dmlBefore = Limits.getDmlStatements();
                SecuritySbsUploadController.UploadResult result = SecuritySbsUploadController.uploadSbsXml(
                    officialXmlWithVersion('0.5.0'),
                    'sbs-controls.xml'
                );
                Integer requestDml = Limits.getDmlStatements() - dmlBefore;
                Test.stopTest();

                System.assertEquals('unsupported_version', result.statusKey);
                System.assertEquals(null, result.versionLabel);
                System.assertEquals(null, result.registryKey);
                System.assertEquals(45, result.parsedControlCount);
                System.assertEquals(
                    'SBS version is not currently supported by Security Observatory v1.',
                    result.outcomeMessage
                );
                System.assertEquals(1, result.validationMessages.size());
                System.assertEquals(
                    result.outcomeMessage,
                    result.validationMessages[0]
                );
                System.assertEquals(1, requestDml);
                assertSafeResult(result);
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }

            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_SBS_Registry__c]
            );
            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_SBS_Control__c]
            );
            assertLatestFailureAudit(
                'Validation Failed',
                'unsupported_sbs_version',
                'SBS version is not currently supported by Security Observatory v1.',
                45
            );
        }
    }

    @IsTest
    static void differentKeyUploadStillAppliesWhenPriorKeyIsReferenced() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsUploadController.canUploadOverride = true;
            try {
                SecuritySbsUploadController.uploadSbsXml(
                    validXml('Upload Referenced Version'),
                    'upload.xml'
                );
                Database.insert(
                    buildScan(
                        'SEC-SBS-UPLOAD-DIFFERENT',
                        true,
                        'SBS_UPLOAD_REFERENCED_VERSION',
                        Date.today().addDays(30)
                    ),
                    AccessLevel.SYSTEM_MODE
                );

                Test.startTest();
                SecuritySbsUploadController.UploadResult result = SecuritySbsUploadController.uploadSbsXml(
                    validXml('Upload Different Version'),
                    'upload.xml'
                );
                Test.stopTest();

                System.assertEquals('applied', result.statusKey);
                System.assertEquals(
                    'SBS_UPLOAD_DIFFERENT_VERSION',
                    result.registryKey
                );
                System.assertEquals(2, result.parsedControlCount);
                assertSafeResult(result);
            } finally {
                SecuritySbsUploadController.canUploadOverride = null;
            }

            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Registry__c
                    WHERE Registry_Key__c = 'SBS_UPLOAD_DIFFERENT_VERSION'
                ]
            );
            Security_SBS_Control__c priorControl = [
                SELECT Control_Title__c, Is_Active__c
                FROM Security_SBS_Control__c
                WHERE
                    Registry_Control_Key__c = 'SBS_UPLOAD_REFERENCED_VERSION::SBS-UPLOAD-001'
                LIMIT 1
            ];
            System.assertEquals(
                'Synthetic upload control one',
                priorControl.Control_Title__c
            );
            System.assertEquals(true, priorControl.Is_Active__c);
            assertLatestAudit('Applied', 'applied');
        }
    }

    @IsTest
    static void forcedLoadFailureWritesLoadFailedAndPreservesPriorRegistry() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Database.insert(
                buildRegistryRecord('SBS_PRIOR_UPLOAD', true, 'Current'),
                AccessLevel.SYSTEM_MODE
            );
            SecuritySbsUploadController.canUploadOverride = true;
            try {
                SecuritySbsRegistryLoadService.forceFailureForTest = true;
                Test.startTest();
                SecuritySbsUploadController.UploadResult result = SecuritySbsUploadController.uploadSbsXml(
                    validXml('Failed Upload Version'),
                    'upload.xml'
                );
                Test.stopTest();

                System.assertEquals('load_failed', result.statusKey);
                System.assertEquals(
                    'Failed Upload Version',
                    result.versionLabel
                );
                System.assertEquals(2, result.parsedControlCount);
                assertSafeResult(result);
            } finally {
                SecuritySbsRegistryLoadService.forceFailureForTest = false;
                SecuritySbsUploadController.canUploadOverride = null;
            }

            Security_SBS_Registry__c priorRegistry = [
                SELECT Registry_Key__c, Is_Current__c, Status__c
                FROM Security_SBS_Registry__c
                WHERE Registry_Key__c = 'SBS_PRIOR_UPLOAD'
                LIMIT 1
            ];
            System.assertEquals(true, priorRegistry.Is_Current__c);
            System.assertEquals('Current', priorRegistry.Status__c);
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Registry__c
                    WHERE Registry_Key__c = 'SBS_FAILED_UPLOAD_VERSION'
                ]
            );
            assertLatestAudit('Load Failed', 'load_failed');
        }
    }

    @IsTest
    static void unexpectedLoadExceptionReturnsSafeLoadFailedResult() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsUploadController.canUploadOverride = true;
            SecuritySbsUploadController.forceUnexpectedLoadFailureForTest = true;
            try {
                Test.startTest();
                SecuritySbsUploadController.UploadResult result = SecuritySbsUploadController.uploadSbsXml(
                    validXml('Unexpected Load Version'),
                    'upload.xml'
                );
                Test.stopTest();

                System.assertEquals('load_failed', result.statusKey);
                System.assertEquals(
                    'Unexpected Load Version',
                    result.versionLabel
                );
                System.assertEquals(null, result.registryKey);
                System.assertEquals(2, result.parsedControlCount);
                System.assertEquals(1, result.validationMessages.size());
                assertSafeResult(result);
            } finally {
                SecuritySbsUploadController.forceUnexpectedLoadFailureForTest = false;
                SecuritySbsUploadController.canUploadOverride = null;
            }

            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_SBS_Registry__c
                    WHERE Registry_Key__c = 'SBS_UNEXPECTED_LOAD_VERSION'
                ]
            );
            assertLatestAudit('Load Failed', 'load_failed');
        }
    }

    private static void assertLatestAudit(
        String expectedStatus,
        String expectedReasonCode
    ) {
        List<Security_SBS_Upload_Audit__c> audits = [
            SELECT
                Validation_Status__c,
                Resulting_Version_Label__c,
                Registry_Key__c,
                Parsed_Control_Count__c,
                Outcome_Reason_Code__c,
                Outcome_Message__c
            FROM Security_SBS_Upload_Audit__c
            ORDER BY CreatedDate DESC, Id DESC
            LIMIT 1
        ];
        System.assertEquals(1, audits.size());
        System.assertEquals(expectedStatus, audits[0].Validation_Status__c);
        System.assertEquals(
            expectedReasonCode,
            audits[0].Outcome_Reason_Code__c
        );
        assertSafeText(flattenAudit(audits[0]));
    }

    private static void assertLatestFailureAudit(
        String expectedStatus,
        String expectedReasonCode,
        String expectedMessage,
        Integer expectedParsedControlCount
    ) {
        Security_SBS_Upload_Audit__c auditRecord = [
            SELECT
                Validation_Status__c,
                Resulting_Version_Label__c,
                Registry_Key__c,
                Parsed_Control_Count__c,
                Outcome_Reason_Code__c,
                Outcome_Message__c
            FROM Security_SBS_Upload_Audit__c
            ORDER BY CreatedDate DESC, Id DESC
            LIMIT 1
        ];
        System.assertEquals(expectedStatus, auditRecord.Validation_Status__c);
        System.assertEquals(
            expectedReasonCode,
            auditRecord.Outcome_Reason_Code__c
        );
        System.assertEquals(expectedMessage, auditRecord.Outcome_Message__c);
        System.assertEquals(
            expectedParsedControlCount,
            auditRecord.Parsed_Control_Count__c
        );
        System.assertEquals(null, auditRecord.Resulting_Version_Label__c);
        System.assertEquals(null, auditRecord.Registry_Key__c);
        assertSafeText(flattenAudit(auditRecord));
    }

    private static Security_SBS_Registry__c buildRegistryRecord(
        String registryKey,
        Boolean isCurrent,
        String status
    ) {
        Security_SBS_Registry__c registryRecord = new Security_SBS_Registry__c();
        registryRecord.Name = registryKey;
        registryRecord.Registry_Key__c = registryKey;
        registryRecord.Version_Label__c = registryKey;
        registryRecord.Source_Label__c = 'Synthetic existing registry';
        registryRecord.Is_Current__c = isCurrent;
        registryRecord.Status__c = status;
        registryRecord.Loaded_At__c = Datetime.newInstanceGmt(
            2026,
            6,
            26,
            12,
            0,
            0
        );
        registryRecord.Control_Count__c = 0;
        return registryRecord;
    }

    private static String validXml(String versionLabel) {
        return '<?xml version="1.0" encoding="UTF-8" ?>' +
            '<sbsRegistryFixture>' +
            '<versionLabel>' +
            escapeXml(versionLabel) +
            '</versionLabel>' +
            '<sourceLabel>Synthetic upload fixture</sourceLabel>' +
            '<controls>' +
            controlXml(
                'SBS-UPLOAD-001',
                'Synthetic upload control one',
                'Identity',
                'Authentication',
                'Automated',
                'identity_scanner',
                '10'
            ) +
            controlXml(
                'SBS-UPLOAD-002',
                'Synthetic upload control two',
                'Platform Operations',
                'Review',
                'Manual Required',
                'operations_scanner',
                '20'
            ) +
            '</controls>' +
            '</sbsRegistryFixture>';
    }

    private static String largeValidXml(
        String versionLabel,
        Integer controlCount,
        Integer titleLength
    ) {
        List<String> controls = new List<String>();
        String largeTitle = repeatText('L', titleLength);
        for (Integer index = 0; index < controlCount; index++) {
            controls.add(
                controlXml(
                    'SBS-LARGE-' + String.valueOf(index),
                    largeTitle,
                    'Identity',
                    'Authentication',
                    'Automated',
                    'identity_scanner',
                    String.valueOf(index + 1)
                )
            );
        }

        return '<?xml version="1.0" encoding="UTF-8" ?>' +
            '<sbsRegistryFixture>' +
            '<versionLabel>' +
            escapeXml(versionLabel) +
            '</versionLabel>' +
            '<sourceLabel>Synthetic large upload fixture</sourceLabel>' +
            '<controls>' +
            String.join(controls, '') +
            '</controls>' +
            '</sbsRegistryFixture>';
    }

    private static String validOfficialXml(
        Integer controlCount,
        String totalControls
    ) {
        List<String> controls = new List<String>();
        List<String> approvedControlIds = approvedM1ControlIds();
        for (Integer index = 1; index <= controlCount; index++) {
            String controlId = approvedControlIds[index - 1];
            String title = 'Approved SBS control ' + controlId;
            controls.add(officialControlXml(controlId, title));
        }

        return '<?xml version="1.0" encoding="UTF-8" ?>' +
            '<sbs_benchmark xmlns="https://securitybenchmark.dev/sbs/v1" version="0.4.0">' +
            '<metadata>' +
            '<version>0.4.0</version>' +
            '<total_controls>' +
            escapeXml(totalControls) +
            '</total_controls>' +
            '</metadata>' +
            '<controls><category><name>Access Control</name>' +
            String.join(controls, '') +
            '</category></controls>' +
            '</sbs_benchmark>';
    }

    private static String invalidCatalogueOfficialXml() {
        return validOfficialXml(45, '45')
            .replace('SBS-ACS-001', 'SBS-UNEXPECTED-999');
    }

    private static String validOfficialXmlWithAlternateTitles() {
        return validOfficialXml(45, '45')
            .replace('Approved SBS control', 'Submitted alternate SBS control');
    }

    private static String officialXmlWithVersion(String version) {
        return validOfficialXml(45, '45').replace('0.4.0', version);
    }

    private static List<String> approvedM1ControlIds() {
        List<String> controlIds = new List<String>{
            'SBS-ACS-002',
            'SBS-ACS-004',
            'SBS-ACS-007',
            'SBS-ACS-008',
            'SBS-CPORTAL-002',
            'SBS-DEP-003',
            'SBS-INT-002',
            'SBS-INT-003',
            'SBS-OAUTH-001',
            'SBS-SECCONF-002',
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
            'SBS-SECCONF-001',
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
        controlIds.sort();
        return controlIds;
    }

    private static String officialControlXml(String controlId, String title) {
        return '<control id="' +
            escapeXml(controlId) +
            '">' +
            '<title>' +
            escapeXml(title) +
            '</title>' +
            '<statement>Ignored statement ' +
            escapeXml(tokenAssignmentForTest()) +
            '</statement>' +
            '<description>Ignored description</description>' +
            '<risk>Ignored risk detail</risk>' +
            '<audit_procedure>Ignored audit procedure</audit_procedure>' +
            '<remediation>Ignored remediation text</remediation>' +
            '<risk_level>Medium</risk_level>' +
            '<remediation_scope>Manual</remediation_scope>' +
            '<task>Ignored task</task>' +
            '<default_value>Ignored default value</default_value>' +
            '</control>';
    }

    private static String validXmlWithUnsafeControlTitle(String versionLabel) {
        return '<?xml version="1.0" encoding="UTF-8" ?>' +
            '<sbsRegistryFixture>' +
            '<versionLabel>' +
            escapeXml(versionLabel) +
            '</versionLabel>' +
            '<sourceLabel>Synthetic upload fixture</sourceLabel>' +
            '<controls>' +
            controlXml(
                'SBS-UPLOAD-001',
                'SBS ' + 'guidance ' + tokenAssignmentForTest(),
                'Identity',
                'Authentication',
                'Automated',
                'identity_scanner',
                '10'
            ) +
            controlXml(
                'SBS-UPLOAD-002',
                'Synthetic upload control two',
                'Platform Operations',
                'Review',
                'Manual Required',
                'operations_scanner',
                '20'
            ) +
            '</controls>' +
            '</sbsRegistryFixture>';
    }

    private static String controlXml(
        String controlKey,
        String title,
        String domain,
        String category,
        String coverageStatus,
        String scannerFamilyKey,
        String displayOrder
    ) {
        return '<control>' +
            '<controlKey>' +
            escapeXml(controlKey) +
            '</controlKey>' +
            '<title>' +
            escapeXml(title) +
            '</title>' +
            '<domain>' +
            escapeXml(domain) +
            '</domain>' +
            '<category>' +
            escapeXml(category) +
            '</category>' +
            '<coverageStatus>' +
            escapeXml(coverageStatus) +
            '</coverageStatus>' +
            '<scannerFamilyKey>' +
            escapeXml(scannerFamilyKey) +
            '</scannerFamilyKey>' +
            '<displayOrder>' +
            escapeXml(displayOrder) +
            '</displayOrder>' +
            '</control>';
    }

    private static String oversizedXml() {
        List<String> chunks = new List<String>();
        for (
            Integer index = 0;
            index < (SecuritySbsUploadController.MAX_FILE_SIZE_BYTES / 100) + 2;
            index++
        ) {
            chunks.add(
                'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'
            );
        }
        return String.join(chunks, '');
    }

    private static String repeatText(String characterValue, Integer count) {
        List<String> values = new List<String>();
        for (Integer index = 0; index < count; index++) {
            values.add(characterValue);
        }
        return String.join(values, '');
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

    private static Security_Scan__c buildScan(
        String correlationId,
        Boolean sbsEnabled,
        String registryKey,
        Date retainUntil
    ) {
        Security_Scan__c scanRecord = new Security_Scan__c();
        scanRecord.ScanDate__c = Date.today();
        scanRecord.ScanStatus__c = 'Completed';
        scanRecord.ScanType__c = 'Manual';
        scanRecord.StartedAt__c = System.now().addMinutes(-10);
        scanRecord.CompletedAt__c = System.now();
        scanRecord.CorrelationId__c = correlationId;
        scanRecord.Summary__c = 'Synthetic SBS upload guard scan.';
        scanRecord.RetainUntil__c = retainUntil;
        scanRecord.SBS_Enabled_For_Run__c = sbsEnabled;
        scanRecord.SBS_Overlay_Mode__c = sbsEnabled == true
            ? SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY
            : SecuritySbsScanStampService.OVERLAY_MODE_NATIVE_ONLY;
        scanRecord.SBS_Registry_Key__c = registryKey;
        Boolean hasRegistryKeyStamp =
            sbsEnabled == true && !String.isBlank(registryKey);
        scanRecord.SBS_Registry_Version__c = hasRegistryKeyStamp
            ? 'Synthetic SBS version'
            : null;
        scanRecord.SBS_Registry_Loaded_At__c = hasRegistryKeyStamp
            ? Datetime.newInstanceGmt(2026, 6, 29, 16, 30, 0)
            : null;
        return scanRecord;
    }

    private static void assertSafeStatus(
        SecuritySbsUploadController.UploadStatus status
    ) {
        assertSafeText(
            String.join(
                new List<String>{
                    String.valueOf(status.canUpload),
                    String.valueOf(status.maxFileSizeBytes),
                    status.currentRegistryStatus,
                    status.currentVersionLabel,
                    status.currentRegistryKey,
                    status.statusMessage
                },
                '|'
            )
        );
    }

    private static void assertSafeResult(
        SecuritySbsUploadController.UploadResult result
    ) {
        List<String> values = new List<String>{
            result.statusKey,
            result.versionLabel,
            result.registryKey,
            String.valueOf(result.parsedControlCount),
            result.outcomeMessage
        };
        values.addAll(result.validationMessages);
        assertSafeText(String.join(values, '|'));
    }

    private static String flattenAudit(
        Security_SBS_Upload_Audit__c auditRecord
    ) {
        return String.join(
            new List<String>{
                auditRecord.Validation_Status__c,
                auditRecord.Resulting_Version_Label__c,
                auditRecord.Registry_Key__c,
                String.valueOf(auditRecord.Parsed_Control_Count__c),
                auditRecord.Outcome_Reason_Code__c,
                auditRecord.Outcome_Message__c
            },
            '|'
        );
    }

    private static void assertSafeText(String value) {
        String flattened = String.valueOf(value).toLowerCase();
        for (String forbidden : forbiddenFragments()) {
            System.assertEquals(
                false,
                flattened.contains(forbidden.toLowerCase()),
                'Upload output should not include unsafe detail: ' + forbidden
            );
        }
    }

    private static List<String> forbiddenFragments() {
        return new List<String>{
            '<' + 'xml',
            'http' + '://',
            'https' + '://',
            '192' +
            '.0' +
            '.2',
            'stacktrace',
            'raw ' + 'xml',
            'access_' + 'token',
            'refresh_' + 'token',
            'session' + 'id',
            'client_' + 'secret',
            'password',
            'private ' + 'key',
            'certificate ' + 'body',
            'sbs ' + 'guidance',
            'audit ' + 'procedure',
            'pa' + 'ss',
            'cl' + 'ean',
            'compli' + 'ant',
            'sec' + 'ure',
            'certifi' + 'ed'
        };
    }

    private static String tokenAssignmentForTest() {
        return 'access_' + 'token=' + 'placeholder';
    }
}
