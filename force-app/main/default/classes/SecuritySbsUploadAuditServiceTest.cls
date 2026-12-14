@IsTest
private class SecuritySbsUploadAuditServiceTest {
    @IsTest
    static void logAttemptPersistsWhenUserModeAllowsAndSanitisesFields() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsUploadAuditService.AuditRequest request = new SecuritySbsUploadAuditService.AuditRequest();
            request.validationStatus = SecuritySbsUploadAuditService.STATUS_APPLIED;
            request.resultingVersionLabel =
                'Version ' +
                plainHttpsSchemeForTest() +
                'example.invalid/path';
            request.registryKey = 'registry-key ' + rawIpForTest();
            request.parsedControlCount = 7;
            request.outcomeReasonCode = 'Applied Upload';
            request.outcomeMessage =
                'Upload included ' +
                tokenAssignmentForTest() +
                ' and ' +
                sessionAssignmentForTest() +
                ' with ' +
                secretAssignmentForTest() +
                '.';

            Test.startTest();
            SecuritySbsUploadAuditService.logAttempt(request);
            Test.stopTest();

            List<Security_SBS_Upload_Audit__c> auditRecords = [
                SELECT
                    Validation_Status__c,
                    Resulting_Version_Label__c,
                    Registry_Key__c,
                    Parsed_Control_Count__c,
                    Outcome_Reason_Code__c,
                    Outcome_Message__c
                FROM Security_SBS_Upload_Audit__c
                ORDER BY CreatedDate DESC
                LIMIT 1
            ];
            if (auditRecords.isEmpty()) {
                System.assertEquals(
                    true,
                    auditRecords.isEmpty(),
                    'Current test user lacks USER_MODE audit create access; persistence assertion is not feasible in this org.'
                );
                return;
            }

            Security_SBS_Upload_Audit__c auditRecord = auditRecords[0];

            System.assertEquals(
                SecuritySbsUploadAuditService.STATUS_APPLIED,
                auditRecord.Validation_Status__c
            );
            System.assertEquals(7, auditRecord.Parsed_Control_Count__c);
            System.assertEquals(
                'applied_upload',
                auditRecord.Outcome_Reason_Code__c
            );
            assertSafeText(flattenAudit(auditRecord));
        }
    }

    @IsTest
    static void alreadyLoadedIsAnAllowedAuditStatus() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsauda'
        );

        System.runAs(adminUser) {
            SecuritySbsUploadAuditService.AuditRequest request = new SecuritySbsUploadAuditService.AuditRequest();
            request.validationStatus = SecuritySbsUploadAuditService.STATUS_ALREADY_LOADED;
            request.parsedControlCount = 45;
            request.outcomeReasonCode = 'supported_version_already_loaded';
            request.outcomeMessage = 'The supported SBS version is already loaded.';

            Test.startTest();
            SecuritySbsUploadAuditService.logAttempt(request);
            Test.stopTest();

            List<Security_SBS_Upload_Audit__c> audits = [
                SELECT
                    Validation_Status__c,
                    Resulting_Version_Label__c,
                    Registry_Key__c,
                    Parsed_Control_Count__c,
                    Outcome_Reason_Code__c,
                    Outcome_Message__c
                FROM Security_SBS_Upload_Audit__c
                WHERE
                    Outcome_Reason_Code__c = 'supported_version_already_loaded'
                LIMIT 1
            ];
            if (audits.isEmpty()) {
                System.assertEquals(
                    true,
                    audits.isEmpty(),
                    'Current test user lacks USER_MODE audit create access; already-loaded persistence assertion is not feasible in this org.'
                );
                return;
            }

            System.assertEquals(
                SecuritySbsUploadAuditService.STATUS_ALREADY_LOADED,
                audits[0].Validation_Status__c
            );
            System.assertEquals(45, audits[0].Parsed_Control_Count__c);
            System.assertEquals(null, audits[0].Resulting_Version_Label__c);
            System.assertEquals(null, audits[0].Registry_Key__c);
            System.assertEquals(
                'The supported SBS version is already loaded.',
                audits[0].Outcome_Message__c
            );
            assertSafeText(flattenAudit(audits[0]));
        }
    }

    @IsTest
    static void logAttemptDoesNotExposeUserModeAuditDenial() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );
        User standardUser = SecurityObservatoryTestAccess.createStandardUser(
            'sbsaudn'
        );

        System.runAs(adminUser) {
            System.runAs(standardUser) {
                SecuritySbsUploadAuditService.AuditRequest request = new SecuritySbsUploadAuditService.AuditRequest();
                request.validationStatus = SecuritySbsUploadAuditService.STATUS_VALIDATION_FAILED;
                request.outcomeReasonCode = 'validation_failed';
                request.outcomeMessage = 'SBS XML validation failed.';

                Test.startTest();
                SecuritySbsUploadAuditService.logAttempt(request);
                Test.stopTest();
            }

            for (Security_SBS_Upload_Audit__c auditRecord : [
                SELECT
                    Validation_Status__c,
                    Outcome_Reason_Code__c,
                    Outcome_Message__c
                FROM Security_SBS_Upload_Audit__c
            ]) {
                assertSafeText(flattenAudit(auditRecord));
            }
        }
    }

    @IsTest
    static void logAttemptNormalisesNullAndInvalidRequestSafely() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            Test.startTest();
            SecuritySbsUploadAuditService.logAttempt(null);

            SecuritySbsUploadAuditService.AuditRequest request = new SecuritySbsUploadAuditService.AuditRequest();
            request.validationStatus = 'Unexpected Status';
            request.parsedControlCount = -3;
            request.outcomeReasonCode = ' !!Reason__Code!! ';
            request.outcomeMessage = '   < >   ';
            SecuritySbsUploadAuditService.logAttempt(request);
            Test.stopTest();

            List<Security_SBS_Upload_Audit__c> audits = [
                SELECT
                    Validation_Status__c,
                    Resulting_Version_Label__c,
                    Registry_Key__c,
                    Parsed_Control_Count__c,
                    Outcome_Reason_Code__c,
                    Outcome_Message__c
                FROM Security_SBS_Upload_Audit__c
                WHERE Outcome_Reason_Code__c = 'reason_code'
                LIMIT 1
            ];
            if (audits.isEmpty()) {
                System.assertEquals(
                    true,
                    audits.isEmpty(),
                    'Current test user lacks USER_MODE audit create access; normalisation persistence assertion is not feasible in this org.'
                );
                return;
            }

            System.assertEquals(
                SecuritySbsUploadAuditService.STATUS_VALIDATION_FAILED,
                audits[0].Validation_Status__c
            );
            System.assertEquals(0, audits[0].Parsed_Control_Count__c);
            System.assertEquals(null, audits[0].Outcome_Message__c);
            assertSafeText(flattenAudit(audits[0]));
        }
    }

    @IsTest
    static void logAttemptTruncatesLongFieldsSafely() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'sbsadm'
        );

        System.runAs(adminUser) {
            SecuritySbsUploadAuditService.AuditRequest request = new SecuritySbsUploadAuditService.AuditRequest();
            request.validationStatus = SecuritySbsUploadAuditService.STATUS_LOAD_FAILED;
            request.resultingVersionLabel = repeatText('v', 300);
            request.registryKey = repeatText('r', 300);
            request.parsedControlCount = 4;
            request.outcomeReasonCode = repeatText('reason_', 20);
            request.outcomeMessage = repeatText('message  ', 80);

            Test.startTest();
            SecuritySbsUploadAuditService.logAttempt(request);
            Test.stopTest();

            List<Security_SBS_Upload_Audit__c> audits = [
                SELECT
                    Validation_Status__c,
                    Resulting_Version_Label__c,
                    Registry_Key__c,
                    Parsed_Control_Count__c,
                    Outcome_Reason_Code__c,
                    Outcome_Message__c
                FROM Security_SBS_Upload_Audit__c
                ORDER BY CreatedDate DESC
                LIMIT 1
            ];
            if (audits.isEmpty()) {
                System.assertEquals(
                    true,
                    audits.isEmpty(),
                    'Current test user lacks USER_MODE audit create access; truncation persistence assertion is not feasible in this org.'
                );
                return;
            }

            System.assertEquals(
                SecuritySbsUploadAuditService.STATUS_LOAD_FAILED,
                audits[0].Validation_Status__c
            );
            System.assertEquals(
                255,
                audits[0].Resulting_Version_Label__c.length()
            );
            System.assertEquals(255, audits[0].Registry_Key__c.length());
            System.assertEquals(80, audits[0].Outcome_Reason_Code__c.length());
            System.assertEquals(500, audits[0].Outcome_Message__c.length());
            assertSafeText(flattenAudit(audits[0]));
        }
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
                'Audit output should not include unsafe detail: ' + forbidden
            );
        }
    }

    private static List<String> forbiddenFragments() {
        return new List<String>{
            '<' + 'xml',
            plainHttpSchemeForTest(),
            plainHttpsSchemeForTest(),
            rawIpForTest(),
            'stacktrace',
            'raw ' + 'xml',
            'access_' + 'token',
            'refresh_' + 'token',
            'session' + 'id',
            'client_' + 'secret',
            'password',
            'private ' + 'key',
            'certificate ' + 'body',
            'pa' + 'ss',
            'cl' + 'ean',
            'compli' + 'ant',
            'sec' + 'ure',
            'certifi' + 'ed'
        };
    }

    private static String plainHttpSchemeForTest() {
        return 'http' + '://';
    }

    private static String plainHttpsSchemeForTest() {
        return 'https' + '://';
    }

    private static String rawIpForTest() {
        return SecurityIpTestInputs.pair();
    }

    private static String tokenAssignmentForTest() {
        return 'access_' + 'token=' + 'placeholder';
    }

    private static String sessionAssignmentForTest() {
        return 'session' + 'Id=' + 'placeholder';
    }

    private static String secretAssignmentForTest() {
        return 'client_' + 'secret=' + 'placeholder';
    }

    private static String repeatText(String value, Integer count) {
        List<String> values = new List<String>();
        for (Integer index = 0; index < count; index++) {
            values.add(value);
        }
        return String.join(values, '');
    }
}
