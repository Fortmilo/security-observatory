@IsTest
private class SecurityEvidenceTypeTest {
    @IsTest
    static void helperExposesDefaultsAndValidation() {
        System.assertEquals('Observed', SecurityEvidenceType.OBSERVED);
        System.assertEquals('Inferred', SecurityEvidenceType.INFERRED);
        System.assertEquals('Policy Drift', SecurityEvidenceType.POLICY_DRIFT);
        System.assertEquals(
            SecurityEvidenceType.INFERRED,
            SecurityEvidenceType.defaultForFinding()
        );
        System.assertEquals(
            SecurityEvidenceType.OBSERVED,
            SecurityEvidenceType.defaultForDetail()
        );
        System.assertEquals(
            true,
            SecurityEvidenceType.isValid(SecurityEvidenceType.OBSERVED)
        );
        System.assertEquals(
            true,
            SecurityEvidenceType.isValid(SecurityEvidenceType.INFERRED)
        );
        System.assertEquals(
            true,
            SecurityEvidenceType.isValid(SecurityEvidenceType.POLICY_DRIFT)
        );
        System.assertEquals(false, SecurityEvidenceType.isValid(null));
        System.assertEquals(false, SecurityEvidenceType.isValid('Unexpected'));

        Boolean exceptionThrown = false;

        try {
            SecurityEvidenceType.setFindingType(
                new Security_Finding__c(),
                'Unexpected'
            );
        } catch (SecurityEvidenceType.SecurityEvidenceTypeException ex) {
            exceptionThrown = true;
            System.assert(
                ex.getMessage().contains('Invalid Evidence Type value')
            );
        }

        System.assertEquals(
            true,
            exceptionThrown,
            'Invalid evidence types should fail fast when helper setters are used.'
        );
    }

    @IsTest
    static void prepareMethodsAssignDefaultsAndRejectInvalidValues() {
        Security_Finding__c defaultFinding = new Security_Finding__c();
        Security_Finding__c invalidFinding = new Security_Finding__c();
        invalidFinding.Evidence_Type__c = 'Unexpected';

        SecurityEvidenceType.prepareFindings(
            new List<Security_Finding__c>{ defaultFinding, invalidFinding }
        );

        System.assertEquals(
            SecurityEvidenceType.INFERRED,
            defaultFinding.Evidence_Type__c
        );
        System.assertEquals(1, invalidFinding.getErrors().size());
        System.assert(
            invalidFinding.getErrors()[0]
                .getMessage()
                .contains('Invalid Evidence Type value')
        );

        Security_Scan_Detail__c defaultDetail = new Security_Scan_Detail__c();
        Security_Scan_Detail__c invalidDetail = new Security_Scan_Detail__c();
        invalidDetail.Evidence_Type__c = 'Unexpected';

        SecurityEvidenceType.prepareDetails(
            new List<Security_Scan_Detail__c>{ defaultDetail, invalidDetail }
        );

        System.assertEquals(
            SecurityEvidenceType.OBSERVED,
            defaultDetail.Evidence_Type__c
        );
        System.assertEquals(1, invalidDetail.getErrors().size());
        System.assert(
            invalidDetail.getErrors()[0]
                .getMessage()
                .contains('Invalid Evidence Type value')
        );
    }

    @IsTest
    static void settersIgnoreNullTargetsAndWhitespaceDefaultsSafely() {
        SecurityEvidenceType.setFindingType(
            null,
            SecurityEvidenceType.OBSERVED
        );
        SecurityEvidenceType.setDetailType(
            null,
            SecurityEvidenceType.POLICY_DRIFT
        );

        Security_Finding__c finding = new Security_Finding__c();
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();

        SecurityEvidenceType.setFindingType(finding, '   ');
        SecurityEvidenceType.setDetailType(detail, '   ');

        System.assertEquals(
            SecurityEvidenceType.INFERRED,
            finding.Evidence_Type__c
        );
        System.assertEquals(
            SecurityEvidenceType.OBSERVED,
            detail.Evidence_Type__c
        );
    }

    @IsTest
    static void prepareMethodsIgnoreNullAndPreserveValidExplicitValues() {
        SecurityEvidenceType.prepareFindings(null);
        SecurityEvidenceType.prepareFindings(new List<Security_Finding__c>());
        SecurityEvidenceType.prepareDetails(null);
        SecurityEvidenceType.prepareDetails(
            new List<Security_Scan_Detail__c>()
        );

        Security_Finding__c explicitFinding = new Security_Finding__c();
        explicitFinding.Evidence_Type__c = SecurityEvidenceType.POLICY_DRIFT;
        Security_Finding__c blankFinding = new Security_Finding__c();

        SecurityEvidenceType.prepareFindings(
            new List<Security_Finding__c>{ null, explicitFinding, blankFinding }
        );

        System.assertEquals(
            SecurityEvidenceType.POLICY_DRIFT,
            explicitFinding.Evidence_Type__c
        );
        System.assertEquals(0, explicitFinding.getErrors().size());
        System.assertEquals(
            SecurityEvidenceType.INFERRED,
            blankFinding.Evidence_Type__c
        );

        Security_Scan_Detail__c explicitDetail = new Security_Scan_Detail__c();
        explicitDetail.Evidence_Type__c = SecurityEvidenceType.INFERRED;
        Security_Scan_Detail__c blankDetail = new Security_Scan_Detail__c();

        SecurityEvidenceType.prepareDetails(
            new List<Security_Scan_Detail__c>{
                null,
                explicitDetail,
                blankDetail
            }
        );

        System.assertEquals(
            SecurityEvidenceType.INFERRED,
            explicitDetail.Evidence_Type__c
        );
        System.assertEquals(0, explicitDetail.getErrors().size());
        System.assertEquals(
            SecurityEvidenceType.OBSERVED,
            blankDetail.Evidence_Type__c
        );
    }

    @IsTest
    static void newRowsDefaultAndExplicitValuesArePreserved() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'evtype'
        );

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan('SEC-EVIDENCE-TYPE-DEFAULTS');

            Security_Finding__c defaultFinding = buildFinding(
                scan.Id,
                'finding-default'
            );
            Database.insert(defaultFinding, AccessLevel.SYSTEM_MODE);
            Security_Scan_Detail__c defaultDetail = buildDetail(
                scan.Id,
                'detail-default',
                'finding-default'
            );
            Database.insert(defaultDetail, AccessLevel.SYSTEM_MODE);
            Security_Finding__c explicitFinding = buildFinding(
                scan.Id,
                'finding-explicit'
            );
            SecurityEvidenceType.setFindingType(
                explicitFinding,
                SecurityEvidenceType.OBSERVED
            );
            Database.insert(explicitFinding, AccessLevel.SYSTEM_MODE);
            Security_Scan_Detail__c explicitDetail = buildDetail(
                scan.Id,
                'detail-explicit',
                'finding-explicit'
            );
            SecurityEvidenceType.setDetailType(
                explicitDetail,
                SecurityEvidenceType.POLICY_DRIFT
            );
            Database.insert(explicitDetail, AccessLevel.SYSTEM_MODE);
            Map<String, Security_Finding__c> findingsByKey = new Map<String, Security_Finding__c>();
            for (Security_Finding__c finding : [
                SELECT FindingKey__c, Evidence_Type__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                findingsByKey.put(finding.FindingKey__c, finding);
            }

            Map<String, Security_Scan_Detail__c> detailsByKey = new Map<String, Security_Scan_Detail__c>();
            for (Security_Scan_Detail__c detail : [
                SELECT DetailKey__c, Evidence_Type__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                detailsByKey.put(detail.DetailKey__c, detail);
            }

            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                findingsByKey.get('finding-default').Evidence_Type__c
            );
            System.assertEquals(
                SecurityEvidenceType.OBSERVED,
                findingsByKey.get('finding-explicit').Evidence_Type__c
            );
            System.assertEquals(
                SecurityEvidenceType.OBSERVED,
                detailsByKey.get('detail-default').Evidence_Type__c
            );
            System.assertEquals(
                SecurityEvidenceType.POLICY_DRIFT,
                detailsByKey.get('detail-explicit').Evidence_Type__c
            );
        }
    }

    @IsTest
    static void invalidEvidenceTypesAreRejectedOnInsert() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'evtype'
        );

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan('SEC-EVIDENCE-TYPE-INVALID');

            Security_Finding__c invalidFinding = buildFinding(
                scan.Id,
                'finding-invalid'
            );
            invalidFinding.Evidence_Type__c = 'Unexpected';

            Boolean findingRejected = false;

            try {
                Database.insert(invalidFinding, AccessLevel.SYSTEM_MODE);
            } catch (DmlException ex) {
                findingRejected = true;
                System.assert(ex.getMessage().contains('Evidence Type'));
            }

            System.assertEquals(
                true,
                findingRejected,
                'Invalid finding evidence types should fail insert.'
            );

            Security_Scan_Detail__c invalidDetail = buildDetail(
                scan.Id,
                'detail-invalid',
                'finding-invalid'
            );
            invalidDetail.Evidence_Type__c = 'Unexpected';

            Boolean detailRejected = false;

            try {
                Database.insert(invalidDetail, AccessLevel.SYSTEM_MODE);
            } catch (DmlException ex) {
                detailRejected = true;
                System.assert(ex.getMessage().contains('Evidence Type'));
            }

            System.assertEquals(
                true,
                detailRejected,
                'Invalid detail evidence types should fail insert.'
            );
        }
    }

    private static Security_Scan__c createScan(String correlationId) {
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
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Security evidence type test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        Database.insert(scan, AccessLevel.SYSTEM_MODE);
        return scan;
    }

    private static Security_Finding__c buildFinding(
        Id scanId,
        String findingKey
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = scanId;
        finding.ScanDate__c = Date.today();
        finding.FindingKey__c = findingKey;
        finding.FindingFingerprint__c = findingKey + '-fingerprint';
        finding.Title__c = 'Evidence type test finding';
        finding.Category__c = 'Other';
        finding.Severity__c = 'Info';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 1;
        finding.Evidence__c = 'Test finding evidence.';
        finding.Recommendation__c = 'Review manually.';
        finding.SourceObjectApiName__c = 'User';
        finding.SourceRecordName__c = 'Evidence type test';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static Security_Scan_Detail__c buildDetail(
        Id scanId,
        String detailKey,
        String findingKey
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(detail, null);
        detail.SecurityScan__c = scanId;
        detail.DetailKey__c = detailKey;
        detail.Section__c = 'Test';
        detail.MetricKey__c = 'evidence.type.test';
        detail.FindingKey__c = findingKey;
        detail.DetailType__c = 'Evidence type test detail';
        detail.SourceObjectApiName__c = 'User';
        detail.SourceRecordName__c = 'Evidence type test';
        detail.Status__c = 'Observed';
        detail.LastObservedAt__c = System.now();
        detail.Count__c = 1;
        detail.RiskLevel__c = 'Info';
        detail.Evidence__c = 'Test detail evidence.';
        detail.Recommendation__c = 'Review manually.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }
}
