@IsTest
private class PermissionRiskScannerTest {
    @IsTest
    static void runtimeDescribeDiscoversSupportedFieldsCaseInsensitively() {
        List<String> requiredPermissionFieldNames = new List<String>{
            'PermissionsViewAllData',
            'PermissionsModifyAllData',
            'PermissionsAuthorApex',
            'PermissionsCustomizeApplication',
            'PermissionsManageUsers',
            'PermissionsApiEnabled'
        };

        for (
            String objectApiName : new List<String>{
                'PermissionSet',
                'Profile'
            }
        ) {
            Set<String> discoveredFieldNames = PermissionRiskScanner.describeDiscoveryFieldNamesForTest(
                objectApiName
            );
            for (String discoveredFieldName : discoveredFieldNames) {
                System.assertEquals(
                    discoveredFieldName.toLowerCase(),
                    discoveredFieldName,
                    objectApiName + ' field discovery must be normalised.'
                );
            }
            for (String requiredFieldName : requiredPermissionFieldNames) {
                System.assert(
                    PermissionRiskScanner.describeDiscoveryFieldExistsForTest(
                        objectApiName,
                        requiredFieldName
                    ),
                    objectApiName +
                        ' describe discovery should support canonical field probe ' +
                        requiredFieldName
                );
            }
        }

        System.assert(
            PermissionRiskScanner.describeDiscoveryFieldExistsForTest(
                'PermissionSet',
                'IsOwnedByProfile'
            )
        );

        Map<String, Schema.SObjectType> objectTypes = Schema.getGlobalDescribe();
        assertOptionalRuntimeFieldDiscovery(
            objectTypes,
            'PermissionSetAssignment',
            'PermissionSetGroupId'
        );
        assertOptionalRuntimeFieldDiscovery(
            objectTypes,
            'PermissionSetGroupComponent',
            'PermissionSetId'
        );
        assertOptionalRuntimeFieldDiscovery(
            objectTypes,
            'PermissionSetGroupComponent',
            'PermissionSetGroupId'
        );

        List<String> selectedGroupFields = PermissionRiskScanner.describePermissionSetGroupSelectedFieldsForTest();
        System.assertEquals('Id', selectedGroupFields[0]);
        if (objectTypes.containsKey('PermissionSetGroup')) {
            Map<String, Schema.SObjectField> groupFields = objectTypes
                .get('PermissionSetGroup')
                .getDescribe()
                .fields.getMap();
            if (groupFields.containsKey('MasterLabel')) {
                System.assert(selectedGroupFields.contains('MasterLabel'));
            }
            if (groupFields.containsKey('DeveloperName')) {
                System.assert(selectedGroupFields.contains('DeveloperName'));
            }
            if (
                !groupFields.containsKey('MasterLabel') &&
                !groupFields.containsKey('DeveloperName') &&
                groupFields.containsKey('Name')
            ) {
                System.assert(selectedGroupFields.contains('Name'));
            }
            if (
                !groupFields.containsKey('MasterLabel') &&
                !groupFields.containsKey('DeveloperName') &&
                !groupFields.containsKey('Name')
            ) {
                System.assertEquals(
                    new List<String>{ 'Id' },
                    selectedGroupFields
                );
            }
        } else {
            System.assertEquals(new List<String>{ 'Id' }, selectedGroupFields);
        }
    }

    @IsTest
    static void metricSectionPicklistSupportsPermissionSets() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Set<String> sectionValues = new Set<String>();

            for (
                Schema.PicklistEntry picklistEntry : Security_Metric__c.Section__c.getDescribe()
                    .getPicklistValues()
            ) {
                sectionValues.add(picklistEntry.getValue());
            }

            System.assert(sectionValues.contains('Permission Sets'));
        }
    }

    @IsTest
    static void scanCreatesMetricsFindingsAndSafeDetails() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PermissionRiskScanner.PermissionRiskSnapshot snapshot = new PermissionRiskScanner.PermissionRiskSnapshot();
            snapshot.permissionSetRisks.add(
                buildPermissionSetRisk(
                    'Data Admin Access',
                    'Data_Admin_Access',
                    new Set<String>{ 'View All Data', 'Modify All Data' }
                )
            );
            snapshot.permissionSetRisks.add(
                buildPermissionSetRisk(
                    'Apex Deployment Access',
                    'Apex_Deployment_Access',
                    new Set<String>{ 'Author Apex', 'API Enabled' }
                )
            );
            snapshot.permissionGrantRisks.add(
                buildGrantRisk(
                    'Profile Manager',
                    'profile.manager@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    System.now().addDays(-3),
                    'Profile',
                    null,
                    null,
                    null,
                    new Set<String>{ 'Manage Users' }
                )
            );
            snapshot.permissionGrantRisks.add(
                buildGrantRisk(
                    'Apex Operator',
                    'apex.operator@example.test',
                    true,
                    'Standard',
                    'Custom Admin',
                    System.now().addDays(-1),
                    'Permission Set',
                    'Apex Deployment Access',
                    'Apex_Deployment_Access',
                    null,
                    new Set<String>{ 'Author Apex', 'API Enabled' }
                )
            );
            snapshot.permissionGrantRisks.add(
                buildGrantRisk(
                    'Data Reviewer',
                    'data.reviewer@example.test',
                    true,
                    'Standard',
                    'Data Reviewer',
                    System.now().addDays(-2),
                    'Permission Set Group',
                    'Data Admin Access',
                    'Data_Admin_Access',
                    'Data Governance Group',
                    new Set<String>{ 'View All Data', 'Modify All Data' }
                )
            );
            PermissionRiskScanner.testSnapshot = snapshot;

            try {
                Test.startTest();
                PermissionRiskScanner.scan(scan.Id);
                Test.stopTest();

                Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

                for (Security_Metric__c metric : [
                    SELECT MetricKey__c, NumberValue__c, Severity__c, Section__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c LIKE 'permission_risk.%'
                    WITH USER_MODE
                ]) {
                    metricsByKey.put(metric.MetricKey__c, metric);
                }

                System.assertEquals(6, metricsByKey.size());
                System.assertEquals(
                    2,
                    metricsByKey.get(
                            'permission_risk.high_risk_permission_set_count'
                        )
                        .NumberValue__c
                );
                System.assertEquals(
                    2,
                    metricsByKey.get(
                            'permission_risk.high_risk_assignment_count'
                        )
                        .NumberValue__c
                );
                System.assertEquals(
                    1,
                    metricsByKey.get(
                            'permission_risk.high_risk_profile_grant_count'
                        )
                        .NumberValue__c
                );
                System.assertEquals(
                    1,
                    metricsByKey.get(
                            'permission_risk.high_risk_permission_set_assignment_count'
                        )
                        .NumberValue__c
                );
                System.assertEquals(
                    1,
                    metricsByKey.get(
                            'permission_risk.high_risk_permission_set_group_assignment_count'
                        )
                        .NumberValue__c
                );
                System.assertEquals(
                    0,
                    metricsByKey.get(
                            'permission_risk.permission_set_group_visibility_gap_count'
                        )
                        .NumberValue__c
                );
                System.assertEquals(
                    'Critical',
                    metricsByKey.get(
                            'permission_risk.high_risk_permission_set_count'
                        )
                        .Severity__c
                );
                System.assertEquals(
                    'Critical',
                    metricsByKey.get(
                            'permission_risk.high_risk_assignment_count'
                        )
                        .Severity__c
                );
                System.assertEquals(
                    'High',
                    metricsByKey.get(
                            'permission_risk.high_risk_profile_grant_count'
                        )
                        .Severity__c
                );
                System.assertEquals(
                    'High',
                    metricsByKey.get(
                            'permission_risk.high_risk_permission_set_assignment_count'
                        )
                        .Severity__c
                );
                System.assertEquals(
                    'Critical',
                    metricsByKey.get(
                            'permission_risk.high_risk_permission_set_group_assignment_count'
                        )
                        .Severity__c
                );
                System.assertEquals(
                    'Permission Sets',
                    metricsByKey.get(
                            'permission_risk.high_risk_permission_set_count'
                        )
                        .Section__c
                );

                List<Security_Finding__c> findings = [
                    SELECT
                        FindingKey__c,
                        Severity__c,
                        Title__c,
                        Evidence__c,
                        Recommendation__c,
                        Evidence_Type__c,
                        SourceObjectApiName__c,
                        SourceRecordName__c,
                        SubjectUsername__c
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];

                System.assertEquals(4, findings.size());
                System.assertEquals(
                    2,
                    countFindings(
                        findings,
                        'permission_risk.high_risk_permission_set'
                    )
                );
                System.assertEquals(
                    2,
                    countFindings(findings, 'permission.high_risk_assignment')
                );

                for (Security_Finding__c finding : findings) {
                    System.assertEquals(
                        SecurityEvidenceType.OBSERVED,
                        finding.Evidence_Type__c
                    );
                    System.assert(finding.Recommendation__c.contains('Review'));
                    assertSafeEvidence(finding.Evidence__c);
                }

                Security_Finding__c permissionSetFinding = findFinding(
                    findings,
                    'permission_risk.high_risk_permission_set',
                    'PermissionSet',
                    'Data Admin Access'
                );
                System.assertEquals(
                    'Critical',
                    permissionSetFinding.Severity__c
                );
                System.assert(
                    permissionSetFinding.Title__c.contains(
                        'High-risk permission set detected'
                    )
                );

                Security_Finding__c groupAssignmentFinding = findFinding(
                    findings,
                    'permission.high_risk_assignment',
                    'PermissionSetGroup',
                    'Data Governance Group'
                );
                System.assertEquals(
                    'Critical',
                    groupAssignmentFinding.Severity__c
                );
                System.assertEquals(
                    'data.reviewer@example.test',
                    groupAssignmentFinding.SubjectUsername__c
                );

                List<Security_Scan_Detail__c> details = [
                    SELECT
                        MetricKey__c,
                        DetailType__c,
                        SubjectName__c,
                        SubjectUsername__c,
                        SourceObjectApiName__c,
                        SourceRecordId__c,
                        SourceRecordName__c,
                        LoginType__c,
                        ApiType__c,
                        Platform__c,
                        RiskLevel__c,
                        Evidence__c,
                        Recommendation__c,
                        Evidence_Type__c,
                        SensitiveDataRedacted__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];

                System.assertEquals(7, details.size());
                System.assertEquals(
                    2,
                    countDetails(
                        details,
                        'permission_risk.high_risk_permission_set_count'
                    )
                );
                System.assertEquals(
                    2,
                    countDetails(
                        details,
                        'permission_risk.high_risk_assignment_count'
                    )
                );
                System.assertEquals(
                    1,
                    countDetails(
                        details,
                        'permission_risk.high_risk_profile_grant_count'
                    )
                );
                System.assertEquals(
                    1,
                    countDetails(
                        details,
                        'permission_risk.high_risk_permission_set_assignment_count'
                    )
                );
                System.assertEquals(
                    1,
                    countDetails(
                        details,
                        'permission_risk.high_risk_permission_set_group_assignment_count'
                    )
                );
                System.assertEquals(
                    0,
                    countDetails(
                        details,
                        'permission_risk.permission_set_group_visibility_gap_count'
                    )
                );

                Security_Scan_Detail__c permissionSetDetail = findDetail(
                    details,
                    'permission_risk.high_risk_permission_set_count',
                    'Data Admin Access'
                );
                System.assertEquals(
                    'PermissionSet',
                    permissionSetDetail.SourceObjectApiName__c
                );
                System.assert(
                    permissionSetDetail.ApiType__c.contains('Modify All Data')
                );
                System.assertEquals(
                    SecurityEvidenceType.OBSERVED,
                    permissionSetDetail.Evidence_Type__c
                );

                Security_Scan_Detail__c permissionSetAssignmentDetail = findDetail(
                    details,
                    'permission_risk.high_risk_permission_set_assignment_count',
                    'Apex Operator'
                );
                System.assertEquals(
                    'PermissionSetAssignment',
                    permissionSetAssignmentDetail.SourceObjectApiName__c
                );
                System.assertEquals(
                    'Permission Set',
                    permissionSetAssignmentDetail.LoginType__c
                );
                System.assertEquals(
                    'Direct Permission Set assignment',
                    permissionSetAssignmentDetail.Platform__c
                );

                Security_Scan_Detail__c permissionSetGroupAssignmentDetail = findDetail(
                    details,
                    'permission_risk.high_risk_permission_set_group_assignment_count',
                    'Data Reviewer'
                );
                System.assertEquals(
                    'PermissionSetGroup',
                    permissionSetGroupAssignmentDetail.SourceObjectApiName__c
                );
                System.assertEquals(
                    'Permission Set Group',
                    permissionSetGroupAssignmentDetail.LoginType__c
                );
                System.assertEquals(
                    'Data Admin Access',
                    permissionSetGroupAssignmentDetail.Platform__c
                );

                for (Security_Scan_Detail__c detail : details) {
                    System.assertEquals(true, detail.SensitiveDataRedacted__c);
                    System.assertEquals(null, detail.SourceRecordId__c);
                    System.assertNotEquals(null, detail.Evidence_Type__c);
                    assertSafeEvidence(detail.Evidence__c);
                    System.assert(detail.Recommendation__c.contains('Review'));
                }
            } finally {
                PermissionRiskScanner.testSnapshot = null;
            }
        }
    }

    @IsTest
    static void scanCreatesVisibilityGapFindingWhenGroupSourceCannotBeSafelyResolved() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PermissionRiskScanner.PermissionRiskSnapshot snapshot = new PermissionRiskScanner.PermissionRiskSnapshot();
            snapshot.permissionSetGroupVisibilityLimited = true;
            snapshot.permissionSetGroupVisibilityReason = 'Risky Permission Set Group components were visible, but the current runtime objects did not expose a safe assignee-to-group link.';
            PermissionRiskScanner.testSnapshot = snapshot;

            try {
                Test.startTest();
                PermissionRiskScanner.scan(scan.Id);
                Test.stopTest();

                Security_Metric__c gapMetric = [
                    SELECT NumberValue__c, Severity__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.permission_set_group_visibility_gap_count'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(1, gapMetric.NumberValue__c);
                System.assertEquals('Medium', gapMetric.Severity__c);

                Security_Finding__c gapFinding = [
                    SELECT Title__c, Severity__c, Evidence_Type__c, Evidence__c
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'permission_risk.permission_set_group_source_visibility_limited:%'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(
                    'Permission Set Group source visibility is limited',
                    gapFinding.Title__c
                );
                System.assertEquals('Medium', gapFinding.Severity__c);
                System.assertEquals(
                    SecurityEvidenceType.INFERRED,
                    gapFinding.Evidence_Type__c
                );
                assertSafeEvidence(gapFinding.Evidence__c);

                Security_Scan_Detail__c gapDetail = [
                    SELECT
                        DetailType__c,
                        ApiType__c,
                        Evidence_Type__c,
                        Evidence__c,
                        Recommendation__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.permission_set_group_visibility_gap_count'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(
                    'Permission Set Group Source Visibility Gap',
                    gapDetail.DetailType__c
                );
                System.assertEquals(
                    'source_visibility_limited',
                    gapDetail.ApiType__c
                );
                System.assertEquals(
                    SecurityEvidenceType.INFERRED,
                    gapDetail.Evidence_Type__c
                );
                assertSafeEvidence(gapDetail.Evidence__c);
                System.assert(
                    gapDetail.Recommendation__c.contains(
                        'Review Permission Set Group assignment visibility'
                    )
                );
            } finally {
                PermissionRiskScanner.testSnapshot = null;
            }
        }
    }

    @IsTest
    static void scanPersistsPermissionSetSourceCoverageWarningWithoutFalseCleanMetrics() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PermissionRiskScanner.PermissionRiskSnapshot snapshot = new PermissionRiskScanner.PermissionRiskSnapshot();
            snapshot.permissionSetSourceCoverageLimited = true;
            snapshot.permissionSetSourceCoverageReason = 'Permission Set permission fields were not visible safely, so high-risk Permission Set and assignment coverage remained limited for this scan.';
            snapshot.permissionGrantRisks.add(
                buildGrantRisk(
                    'Profile User',
                    'profile.user@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    System.now().addDays(-2),
                    'Profile',
                    null,
                    null,
                    null,
                    new Set<String>{ 'Manage Users' }
                )
            );
            PermissionRiskScanner.testSnapshot = snapshot;

            try {
                Test.startTest();
                PermissionRiskScanner.scan(scan.Id);
                Test.stopTest();

                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c = 'permission_risk.high_risk_permission_set_count'
                        WITH USER_MODE
                    ]
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c = 'permission_risk.high_risk_assignment_count'
                        WITH USER_MODE
                    ]
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c = 'permission_risk.high_risk_permission_set_assignment_count'
                        WITH USER_MODE
                    ]
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c = 'permission_risk.high_risk_permission_set_group_assignment_count'
                        WITH USER_MODE
                    ]
                );

                Security_Metric__c profileMetric = [
                    SELECT NumberValue__c, Severity__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.high_risk_profile_grant_count'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(1, profileMetric.NumberValue__c);
                System.assertEquals('High', profileMetric.Severity__c);

                Security_Finding__c coverageFinding = [
                    SELECT
                        Title__c,
                        Severity__c,
                        Evidence_Type__c,
                        Evidence__c,
                        Recommendation__c,
                        SourceObjectApiName__c,
                        SourceRecordName__c
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'permission_risk.permission_set_source_coverage_limited:%'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(
                    'Permission Set source coverage is limited',
                    coverageFinding.Title__c
                );
                System.assertEquals('Medium', coverageFinding.Severity__c);
                System.assertEquals(
                    SecurityEvidenceType.INFERRED,
                    coverageFinding.Evidence_Type__c
                );
                System.assertEquals(
                    'PermissionSet',
                    coverageFinding.SourceObjectApiName__c
                );
                System.assertEquals(
                    'High-risk Permission Set inspection',
                    coverageFinding.SourceRecordName__c
                );
                assertSafeEvidence(coverageFinding.Evidence__c);

                Security_Scan_Detail__c coverageDetail = [
                    SELECT
                        MetricKey__c,
                        DetailType__c,
                        Evidence_Type__c,
                        Evidence__c,
                        ApiType__c,
                        Recommendation__c,
                        SourceObjectApiName__c,
                        SourceRecordName__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.permission_set_source_coverage_gap'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(
                    'Permission Set Source Coverage Gap',
                    coverageDetail.DetailType__c
                );
                System.assertEquals(
                    SecurityEvidenceType.INFERRED,
                    coverageDetail.Evidence_Type__c
                );
                System.assertEquals(
                    'PermissionSet',
                    coverageDetail.SourceObjectApiName__c
                );
                System.assertEquals(
                    'High-risk Permission Set inspection',
                    coverageDetail.SourceRecordName__c
                );
                System.assertEquals(
                    'permission_fields_not_discoverable',
                    coverageDetail.ApiType__c
                );
                System.assertEquals(
                    'Review Permission Set query and field visibility in the target org before treating high-risk Permission Set or assignment posture as complete.',
                    coverageDetail.Recommendation__c
                );
                assertSafeEvidence(coverageDetail.Evidence__c);
            } finally {
                PermissionRiskScanner.testSnapshot = null;
            }
        }
    }

    @IsTest
    static void scanPersistsProfileSourceCoverageWarningWithoutFalseCleanProfileMetric() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PermissionRiskScanner.PermissionRiskSnapshot snapshot = new PermissionRiskScanner.PermissionRiskSnapshot();
            snapshot.permissionSetRisks.add(
                buildPermissionSetRisk(
                    'API Access Review',
                    'API_Access_Review',
                    new Set<String>{ 'API Enabled' }
                )
            );
            snapshot.permissionGrantRisks.add(
                buildGrantRisk(
                    'Permission User',
                    'permission.user@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    System.now().addDays(-2),
                    'Permission Set',
                    'API Access Review',
                    'API_Access_Review',
                    null,
                    new Set<String>{ 'API Enabled' }
                )
            );
            snapshot.profileSourceCoverageLimited = true;
            snapshot.profileSourceCoverageReason = 'Profiles could not be queried safely, so high-risk Profile grant coverage remained limited for this scan.';
            PermissionRiskScanner.testSnapshot = snapshot;

            try {
                Test.startTest();
                PermissionRiskScanner.scan(scan.Id);
                Test.stopTest();

                Security_Metric__c permissionSetMetric = [
                    SELECT NumberValue__c, Severity__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.high_risk_permission_set_count'
                    WITH USER_MODE
                    LIMIT 1
                ];
                Security_Metric__c assignmentMetric = [
                    SELECT NumberValue__c, Severity__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.high_risk_assignment_count'
                    WITH USER_MODE
                    LIMIT 1
                ];
                Security_Metric__c permissionSetAssignmentMetric = [
                    SELECT NumberValue__c, Severity__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.high_risk_permission_set_assignment_count'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(1, permissionSetMetric.NumberValue__c);
                System.assertEquals('Medium', permissionSetMetric.Severity__c);
                System.assertEquals(1, assignmentMetric.NumberValue__c);
                System.assertEquals('Medium', assignmentMetric.Severity__c);
                System.assertEquals(
                    1,
                    permissionSetAssignmentMetric.NumberValue__c
                );
                System.assertEquals(
                    'Medium',
                    permissionSetAssignmentMetric.Severity__c
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND MetricKey__c = 'permission_risk.high_risk_profile_grant_count'
                        WITH USER_MODE
                    ]
                );

                Security_Finding__c coverageFinding = [
                    SELECT
                        Title__c,
                        Severity__c,
                        Evidence_Type__c,
                        Evidence__c,
                        Recommendation__c,
                        SourceObjectApiName__c,
                        SourceRecordName__c
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'permission_risk.profile_source_coverage_limited:%'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(
                    'Profile grant source coverage is limited',
                    coverageFinding.Title__c
                );
                System.assertEquals('Medium', coverageFinding.Severity__c);
                System.assertEquals(
                    SecurityEvidenceType.INFERRED,
                    coverageFinding.Evidence_Type__c
                );
                System.assertEquals(
                    'Profile',
                    coverageFinding.SourceObjectApiName__c
                );
                System.assertEquals(
                    'High-risk Profile grant inspection',
                    coverageFinding.SourceRecordName__c
                );
                assertSafeEvidence(coverageFinding.Evidence__c);

                Security_Scan_Detail__c coverageDetail = [
                    SELECT
                        MetricKey__c,
                        DetailType__c,
                        Evidence_Type__c,
                        Evidence__c,
                        ApiType__c,
                        Recommendation__c,
                        SourceObjectApiName__c,
                        SourceRecordName__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.profile_source_coverage_gap'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(
                    'Profile Grant Source Coverage Gap',
                    coverageDetail.DetailType__c
                );
                System.assertEquals(
                    SecurityEvidenceType.INFERRED,
                    coverageDetail.Evidence_Type__c
                );
                System.assertEquals(
                    'Profile',
                    coverageDetail.SourceObjectApiName__c
                );
                System.assertEquals(
                    'High-risk Profile grant inspection',
                    coverageDetail.SourceRecordName__c
                );
                System.assertEquals(
                    'source_query_unavailable',
                    coverageDetail.ApiType__c
                );
                System.assertEquals(
                    'Review Profile query and field visibility in the target org before treating high-risk Profile grant posture as complete.',
                    coverageDetail.Recommendation__c
                );
                assertSafeEvidence(coverageDetail.Evidence__c);
            } finally {
                PermissionRiskScanner.testSnapshot = null;
            }
        }
    }

    @IsTest
    static void sourceCoverageDiagnosticsDoNotRetainInjectedRawValues() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanprd'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            String unsafeReason =
                'SELECT Password__c FROM User WHERE Id = 005000000000001; ' +
                ('hostile session_secret fragment; raw IP ' +
                SecurityIpTestInputs.IPV4 +
                '; stack_trace');
            PermissionRiskScanner.PermissionRiskSnapshot snapshot = new PermissionRiskScanner.PermissionRiskSnapshot();
            snapshot.permissionSetSourceCoverageLimited = true;
            snapshot.permissionSetSourceCoverageReason = unsafeReason;
            snapshot.profileSourceCoverageLimited = true;
            snapshot.profileSourceCoverageReason = unsafeReason;
            snapshot.permissionSetGroupVisibilityLimited = true;
            snapshot.permissionSetGroupVisibilityReason = unsafeReason;
            PermissionRiskScanner.testSnapshot = snapshot;

            try {
                Test.startTest();
                PermissionRiskScanner.scan(scan.Id);
                Test.stopTest();

                List<Security_Scan_Detail__c> details = [
                    SELECT
                        DetailKey__c,
                        MetricKey__c,
                        ApiType__c,
                        SourceObjectApiName__c,
                        Evidence__c,
                        Recommendation__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c IN (
                            'permission_risk.permission_set_source_coverage_gap',
                            'permission_risk.profile_source_coverage_gap',
                            'permission_risk.permission_set_group_visibility_gap_count'
                        )
                    WITH USER_MODE
                    ORDER BY MetricKey__c
                ];
                System.assertEquals(3, details.size());

                Set<String> sourceCategories = new Set<String>();
                String retainedText = '';
                for (Security_Scan_Detail__c detail : details) {
                    sourceCategories.add(detail.SourceObjectApiName__c);
                    System.assertEquals(
                        'source_visibility_limited',
                        detail.ApiType__c
                    );
                    System.assertNotEquals(null, detail.Recommendation__c);
                    retainedText +=
                        '|' +
                        detail.DetailKey__c +
                        '|' +
                        detail.ApiType__c +
                        '|' +
                        detail.Evidence__c +
                        '|' +
                        detail.Recommendation__c;
                }
                System.assertEquals(
                    new Set<String>{
                        'PermissionSet',
                        'PermissionSetGroup',
                        'Profile'
                    },
                    sourceCategories
                );

                for (Security_Finding__c finding : [
                    SELECT
                        FindingKey__c,
                        Title__c,
                        Evidence__c,
                        Recommendation__c
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]) {
                    retainedText +=
                        '|' +
                        finding.FindingKey__c +
                        '|' +
                        finding.Title__c +
                        '|' +
                        finding.Evidence__c +
                        '|' +
                        finding.Recommendation__c;
                }

                String retainedTextLower = retainedText.toLowerCase();
                for (
                    String forbiddenFragment : new List<String>{
                        'select password',
                        '005000000000001',
                        'hostile',
                        'session_secret',
                        SecurityIpTestInputs.IPV4,
                        'stack_trace'
                    }
                ) {
                    System.assertEquals(
                        false,
                        retainedTextLower.contains(forbiddenFragment),
                        'Raw diagnostic fragment should not be retained: ' +
                        forbiddenFragment
                    );
                }
            } finally {
                PermissionRiskScanner.testSnapshot = null;
            }
        }
    }

    @IsTest
    static void scanDeduplicatesDuplicateDetailsAndFindingsMeaningfully() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PermissionRiskScanner.PermissionRiskSnapshot snapshot = new PermissionRiskScanner.PermissionRiskSnapshot();
            snapshot.permissionSetRisks.add(
                buildPermissionSetRisk(
                    'Data Admin Access One',
                    'Shared_Risk_Permission_Set',
                    new Set<String>{ 'View All Data' }
                )
            );
            snapshot.permissionSetRisks.add(
                buildPermissionSetRisk(
                    'Data Admin Access Two',
                    'Shared_Risk_Permission_Set',
                    new Set<String>{ 'View All Data' }
                )
            );
            snapshot.permissionGrantRisks.add(
                buildGrantRisk(
                    'Duplicate Group User',
                    'duplicate.group.user@example.test',
                    true,
                    'Standard',
                    'Data Reviewer',
                    System.now().addDays(-2),
                    'Permission Set Group',
                    'Group One Permission Set',
                    'Shared_Group_Risk_Set',
                    'Shared Governance Group',
                    new Set<String>{ 'Manage Users' }
                )
            );
            snapshot.permissionGrantRisks.add(
                buildGrantRisk(
                    'Duplicate Group User',
                    'duplicate.group.user@example.test',
                    true,
                    'Standard',
                    'Data Reviewer',
                    System.now().addDays(-2),
                    'Permission Set Group',
                    'Group Two Permission Set',
                    'Shared_Group_Risk_Set',
                    'Shared Governance Group',
                    new Set<String>{ 'Manage Users' }
                )
            );
            PermissionRiskScanner.testSnapshot = snapshot;

            try {
                Test.startTest();
                PermissionRiskScanner.scan(scan.Id);
                Test.stopTest();

                List<Security_Finding__c> findings = [
                    SELECT FindingKey__c, Evidence__c
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];

                System.assertEquals(2, findings.size());
                System.assertEquals(
                    1,
                    countFindings(
                        findings,
                        'permission_risk.high_risk_permission_set'
                    )
                );
                System.assertEquals(
                    1,
                    countFindings(findings, 'permission.high_risk_assignment')
                );

                List<Security_Scan_Detail__c> details = [
                    SELECT
                        MetricKey__c,
                        DetailKey__c,
                        SubjectName__c,
                        Platform__c,
                        Evidence__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];

                System.assertEquals(3, details.size());
                System.assertEquals(
                    1,
                    countDetails(
                        details,
                        'permission_risk.high_risk_permission_set_count'
                    )
                );
                System.assertEquals(
                    1,
                    countDetails(
                        details,
                        'permission_risk.high_risk_assignment_count'
                    )
                );
                System.assertEquals(
                    1,
                    countDetails(
                        details,
                        'permission_risk.high_risk_permission_set_group_assignment_count'
                    )
                );

                Security_Scan_Detail__c permissionSetDetail = findDetail(
                    details,
                    'permission_risk.high_risk_permission_set_count',
                    'Data Admin Access One'
                );
                System.assert(
                    permissionSetDetail.Evidence__c.contains(
                        'Multiple matching safe permission-risk records were merged'
                    )
                );

                Security_Scan_Detail__c groupAssignmentDetail = findDetail(
                    details,
                    'permission_risk.high_risk_permission_set_group_assignment_count',
                    'Duplicate Group User'
                );
                System.assert(
                    groupAssignmentDetail.Platform__c.contains(
                        'Group One Permission Set'
                    )
                );
                System.assert(
                    groupAssignmentDetail.Platform__c.contains(
                        'Group Two Permission Set'
                    )
                );
                System.assert(
                    groupAssignmentDetail.Evidence__c.contains(
                        'Multiple matching safe permission-risk records were merged'
                    )
                );
            } finally {
                PermissionRiskScanner.testSnapshot = null;
            }
        }
    }

    @IsTest
    static void scanUsesTodayFallbackAndTrimsLongMediumRiskDetailValues() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan(null);
            PermissionRiskScanner.PermissionRiskSnapshot snapshot = new PermissionRiskScanner.PermissionRiskSnapshot();
            snapshot.permissionSetRisks.add(
                buildPermissionSetRisk(
                    'API Enabled Review',
                    repeatText('PermissionSetDeveloper', 320),
                    new Set<String>{ 'API Enabled' }
                )
            );
            snapshot.permissionGrantRisks.add(
                buildGrantRisk(
                    'Permission User',
                    'permission.user@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    System.now().addDays(-1),
                    'Permission Set',
                    'API Access Review',
                    'API_Access_Review',
                    null,
                    new Set<String>{ 'API Enabled' }
                )
            );
            snapshot.permissionSetGroupVisibilityLimited = true;
            snapshot.permissionSetGroupVisibilityReason = repeatText(
                'Visibility line one ' + '\n' + 'line two ',
                40000
            );
            PermissionRiskScanner.testSnapshot = snapshot;

            try {
                Test.startTest();
                PermissionRiskScanner.scan(scan.Id);
                Test.stopTest();

                Security_Metric__c permissionSetMetric = [
                    SELECT ScanDate__c, Severity__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.high_risk_permission_set_count'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(
                    Date.today(),
                    permissionSetMetric.ScanDate__c
                );
                System.assertEquals('Medium', permissionSetMetric.Severity__c);

                Security_Finding__c assignmentFinding = [
                    SELECT Severity__c, RiskScore__c, Evidence__c
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'permission.high_risk_assignment:%'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals('Medium', assignmentFinding.Severity__c);
                System.assertEquals(50, assignmentFinding.RiskScore__c);
                System.assertEquals(
                    false,
                    assignmentFinding.Evidence__c.contains('\n')
                );

                Security_Scan_Detail__c permissionSetDetail = [
                    SELECT Status__c, RiskLevel__c, Evidence__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.high_risk_permission_set_count'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(
                    'Review required',
                    permissionSetDetail.Status__c
                );
                System.assertEquals('Medium', permissionSetDetail.RiskLevel__c);
                System.assertEquals(
                    false,
                    permissionSetDetail.Evidence__c.contains('\n')
                );

                Security_Scan_Detail__c visibilityDetail = [
                    SELECT Evidence__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.permission_set_group_visibility_gap_count'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(
                    false,
                    visibilityDetail.Evidence__c.contains('\n')
                );
                System.assert(
                    visibilityDetail.Evidence__c.startsWith(
                        'Permission Set Group source attribution remained limited for this scan. Reason=Permission Set Group source visibility was limited.'
                    )
                );
                System.assertEquals(
                    false,
                    visibilityDetail.Evidence__c.contains('Visibility line one')
                );
                System.assert(visibilityDetail.Evidence__c.length() <= 600);
            } finally {
                PermissionRiskScanner.testSnapshot = null;
            }
        }
    }

    @IsTest
    static void scanCreatesZeroMetricsWhenNoRiskExists() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PermissionRiskScanner.PermissionRiskSnapshot snapshot = new PermissionRiskScanner.PermissionRiskSnapshot();
            snapshot.permissionSetRisks = null;
            snapshot.permissionGrantRisks = null;
            snapshot.permissionSetGroupVisibilityLimited = null;
            PermissionRiskScanner.testSnapshot = snapshot;

            try {
                Test.startTest();
                PermissionRiskScanner.scan(scan.Id);
                Test.stopTest();

                List<Security_Metric__c> metrics = [
                    SELECT NumberValue__c, Severity__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c LIKE 'permission_risk.%'
                    WITH USER_MODE
                ];

                System.assertEquals(6, metrics.size());

                for (Security_Metric__c metric : metrics) {
                    System.assertEquals(0, metric.NumberValue__c);
                    System.assertEquals('None', metric.Severity__c);
                }

                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Finding__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ]
                );

                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ]
                );
            } finally {
                PermissionRiskScanner.testSnapshot = null;
            }
        }
    }

    @IsTest
    static void helperDescriptionsCoverNullPermissionSetRiskFallbacks() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            String nullRiskDescription = PermissionRiskScanner.describePermissionSetRiskForTest(
                null
            );

            System.assert(nullRiskDescription.startsWith('None|'));
            System.assert(
                nullRiskDescription.contains('Unnamed permission set')
            );
            System.assert(
                nullRiskDescription.contains('Unnamed_Permission_Set')
            );
            System.assert(nullRiskDescription.contains('High-risk permission'));
            assertSafeEvidence(nullRiskDescription);
        }
    }

    @IsTest
    static void scanCapsFindingsAndGrantDetailsAtConfiguredLimits() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PermissionRiskScanner.PermissionRiskSnapshot snapshot = new PermissionRiskScanner.PermissionRiskSnapshot();
            snapshot.permissionSetRisks.add(
                buildPermissionSetRisk(
                    'Anchor Permission Set',
                    'Anchor_Permission_Set',
                    new Set<String>{ 'API Enabled' }
                )
            );

            for (Integer i = 0; i < 200; i++) {
                snapshot.permissionSetRisks.add(
                    buildPermissionSetRisk(
                        'Risk Permission Set ' + i,
                        'Risk_Permission_Set_' + i,
                        new Set<String>{ 'View All Data' }
                    )
                );
            }

            for (Integer i = 0; i < 500; i++) {
                snapshot.permissionGrantRisks.add(
                    buildGrantRisk(
                        'Grant Cap User',
                        'grant.cap.user@example.test',
                        true,
                        'Standard',
                        'Standard User',
                        System.now().addDays(-1),
                        'Permission Set',
                        'API Access Review ' + i,
                        'API_Access_Review',
                        null,
                        new Set<String>{ 'API Enabled' }
                    )
                );
            }

            snapshot.permissionSetGroupVisibilityLimited = true;
            snapshot.permissionSetGroupVisibilityReason = 'Visibility evidence should remain bounded when row caps are reached.';
            PermissionRiskScanner.testSnapshot = snapshot;
            SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                'Balanced'
            );

            try {
                Test.startTest();
                PermissionRiskScanner.scan(scan.Id);
                Test.stopTest();

                Integer findingCount = [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                Integer visibilityFindingCount = [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'permission_risk.permission_set_group_source_visibility_limited:%'
                    WITH USER_MODE
                ];
                Security_Scan_Detail__c assignmentDetail = [
                    SELECT Evidence__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.high_risk_assignment_count'
                    WITH USER_MODE
                    LIMIT 1
                ];
                Security_Scan_Detail__c permissionSetAssignmentDetail = [
                    SELECT Evidence__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.high_risk_permission_set_assignment_count'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(200, findingCount);
                System.assertEquals(0, visibilityFindingCount);
                System.assert(
                    assignmentDetail.Evidence__c.endsWith('... [trimmed]')
                );
                System.assert(
                    permissionSetAssignmentDetail.Evidence__c.endsWith(
                        '... [trimmed]'
                    )
                );
            } finally {
                PermissionRiskScanner.testSnapshot = null;
                SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                    null
                );
            }
        }
    }

    @IsTest
    static void scanStopsGrantDetailExpansionWhenRawRowsAreAlreadyFull() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PermissionRiskScanner.PermissionRiskSnapshot snapshot = new PermissionRiskScanner.PermissionRiskSnapshot();

            for (Integer i = 0; i < 501; i++) {
                snapshot.permissionGrantRisks.add(
                    buildGrantRisk(
                        'Grant Loop Cap User',
                        'grant.loop.cap.user@example.test',
                        true,
                        'Standard',
                        'Standard User',
                        System.now().addDays(-1),
                        'Permission Set',
                        'Grant Detail Cap ' + i,
                        'GRANT_DETAIL_CAP',
                        null,
                        new Set<String>{ 'API Enabled' }
                    )
                );
            }

            PermissionRiskScanner.testSnapshot = snapshot;

            try {
                Test.startTest();
                PermissionRiskScanner.scan(scan.Id);
                Test.stopTest();

                Integer detailCount = [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                Integer assignmentDetailCount = [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.high_risk_assignment_count'
                    WITH USER_MODE
                ];
                Integer permissionSetAssignmentDetailCount = [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.high_risk_permission_set_assignment_count'
                    WITH USER_MODE
                ];

                System.assertEquals(2, detailCount);
                System.assertEquals(1, assignmentDetailCount);
                System.assertEquals(1, permissionSetAssignmentDetailCount);
            } finally {
                PermissionRiskScanner.testSnapshot = null;
            }
        }
    }

    @IsTest
    static void scanUsesObservedStatusForProfileGrantWithoutPermissionNames() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PermissionRiskScanner.PermissionRiskSnapshot snapshot = new PermissionRiskScanner.PermissionRiskSnapshot();
            snapshot.permissionGrantRisks.add(
                buildGrantRisk(
                    'Profile Fallback User',
                    'profile.fallback.user@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    null,
                    'Profile',
                    null,
                    null,
                    null,
                    null
                )
            );
            PermissionRiskScanner.testSnapshot = snapshot;

            try {
                Test.startTest();
                PermissionRiskScanner.scan(scan.Id);
                Test.stopTest();

                Security_Scan_Detail__c profileDetail = [
                    SELECT Status__c, ApiType__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.high_risk_profile_grant_count'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals('Observed', profileDetail.Status__c);
                System.assertEquals(
                    'High-risk permission',
                    profileDetail.ApiType__c
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Finding__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ]
                );
            } finally {
                PermissionRiskScanner.testSnapshot = null;
            }
        }
    }

    @IsTest
    static void scanDoesNotInflateEvidenceForExactDuplicateGrantRows() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PermissionRiskScanner.PermissionRiskSnapshot snapshot = new PermissionRiskScanner.PermissionRiskSnapshot();

            for (Integer i = 0; i < 2; i++) {
                snapshot.permissionGrantRisks.add(
                    buildGrantRisk(
                        'Duplicate Grant User',
                        'duplicate.grant.user@example.test',
                        true,
                        'Standard',
                        'Standard User',
                        System.now().addDays(-1),
                        'Permission Set',
                        'API Access Review',
                        'API_Access_Review',
                        null,
                        new Set<String>{ 'API Enabled' }
                    )
                );
            }

            PermissionRiskScanner.testSnapshot = snapshot;

            try {
                Test.startTest();
                PermissionRiskScanner.scan(scan.Id);
                Test.stopTest();

                Security_Scan_Detail__c assignmentDetail = [
                    SELECT Evidence__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'permission_risk.high_risk_assignment_count'
                    WITH USER_MODE
                    LIMIT 1
                ];

                System.assertEquals(
                    false,
                    assignmentDetail.Evidence__c.contains(
                        'Multiple matching safe permission-risk records were merged'
                    )
                );
            } finally {
                PermissionRiskScanner.testSnapshot = null;
            }
        }
    }

    @IsTest
    static void scanCapsPermissionSetDetailsAtConfiguredLimit() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            PermissionRiskScanner.PermissionRiskSnapshot snapshot = new PermissionRiskScanner.PermissionRiskSnapshot();

            for (Integer i = 0; i < 1001; i++) {
                snapshot.permissionSetRisks.add(
                    buildPermissionSetRisk(
                        'Capped Permission Set ' + i,
                        'CAPPED_PERMISSION_SET_' + i,
                        new Set<String>{ 'API Enabled' }
                    )
                );
            }

            PermissionRiskScanner.testSnapshot = snapshot;
            SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                'TopIssues'
            );

            try {
                Test.startTest();
                PermissionRiskScanner.scan(scan.Id);
                Test.stopTest();

                Integer retainedRowLimit = SecurityObservatoryExposurePolicy.getRetainedRowLimit(
                    1000
                );
                List<Security_Scan_Detail__c> retainedDetails = [
                    SELECT MetricKey__c, RiskLevel__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                System.assertEquals(retainedRowLimit, retainedDetails.size());
                System.assertEquals(
                    retainedRowLimit,
                    [
                        SELECT COUNT()
                        FROM Security_Finding__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ]
                );
                for (Security_Scan_Detail__c detail : retainedDetails) {
                    System.assertEquals(
                        'permission_risk.high_risk_permission_set_count',
                        detail.MetricKey__c
                    );
                    System.assertEquals('Medium', detail.RiskLevel__c);
                }
            } finally {
                PermissionRiskScanner.testSnapshot = null;
                SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                    null
                );
            }
        }
    }

    @IsTest
    static void topIssuesReservesActualCoverageRowsInsideDetailCap() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c topIssuesScan = createScan();
            topIssuesScan.EffectiveEvidenceLevel__c = 'TopIssues';
            SecurityObservatoryTestAccess.updateRecord(topIssuesScan);
            Security_Scan__c balancedScan = createScan();
            balancedScan.EffectiveEvidenceLevel__c = 'Balanced';
            SecurityObservatoryTestAccess.updateRecord(balancedScan);
            Security_Scan__c everythingScan = createScan();
            everythingScan.EffectiveEvidenceLevel__c = 'Everything';
            SecurityObservatoryTestAccess.updateRecord(everythingScan);

            PermissionRiskScanner.PermissionRiskSnapshot snapshot = new PermissionRiskScanner.PermissionRiskSnapshot();
            for (Integer i = 0; i < 26; i++) {
                snapshot.permissionSetRisks.add(
                    buildPermissionSetRisk(
                        'Critical Permission Set ' + i,
                        'CRITICAL_PERMISSION_SET_' + i,
                        new Set<String>{ 'Modify All Data' }
                    )
                );
            }
            snapshot.permissionSetRisks.add(
                buildPermissionSetRisk(
                    'Lower Priority Permission Set',
                    'LOWER_PRIORITY_PERMISSION_SET',
                    new Set<String>{ 'API Enabled' }
                )
            );
            snapshot.permissionSetSourceCoverageLimited = true;
            snapshot.permissionSetSourceCoverageReason = 'Permission Set permission fields were not visible safely, so high-risk Permission Set and assignment coverage remained limited for this scan.';
            snapshot.profileSourceCoverageLimited = true;
            snapshot.profileSourceCoverageReason = 'Profiles could not be queried safely, so high-risk Profile grant coverage remained limited for this scan.';
            PermissionRiskScanner.testSnapshot = snapshot;

            try {
                Test.startTest();
                SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                    'TopIssues'
                );
                PermissionRiskScanner.scan(topIssuesScan.Id);
                SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                    'Balanced'
                );
                PermissionRiskScanner.scan(balancedScan.Id);
                SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                    'Everything'
                );
                PermissionRiskScanner.scan(everythingScan.Id);
                Test.stopTest();

                Integer retainedRowLimit = SecurityObservatoryExposurePolicy.getRetainedRowLimit(
                    'TopIssues',
                    1000
                );
                List<Security_Scan_Detail__c> topIssuesDetails = [
                    SELECT
                        DetailKey__c,
                        MetricKey__c,
                        SubjectName__c,
                        RiskLevel__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :topIssuesScan.Id
                    WITH USER_MODE
                ];
                System.assertEquals(retainedRowLimit, topIssuesDetails.size());

                Set<String> expectedCoverageKeys = new Set<String>{
                    'permission_risk.permission_set_source_coverage_gap',
                    'permission_risk.profile_source_coverage_gap'
                };
                Set<String> retainedCoverageKeys = new Set<String>();
                Set<String> retainedDetailKeys = new Set<String>();
                Integer retainedCriticalDetails = 0;
                Boolean retainedLowerPriorityDetail = false;

                for (Security_Scan_Detail__c detail : topIssuesDetails) {
                    System.assert(
                        retainedDetailKeys.add(detail.DetailKey__c),
                        'Top Issues retained duplicate detail key: ' +
                        detail.DetailKey__c
                    );
                    if (expectedCoverageKeys.contains(detail.MetricKey__c)) {
                        retainedCoverageKeys.add(detail.MetricKey__c);
                    }
                    if (detail.RiskLevel__c == 'Critical') {
                        retainedCriticalDetails++;
                    }
                    if (
                        detail.SubjectName__c == 'Lower Priority Permission Set'
                    ) {
                        retainedLowerPriorityDetail = true;
                    }
                }

                System.assertEquals(expectedCoverageKeys, retainedCoverageKeys);
                System.assertEquals(23, retainedCriticalDetails);
                System.assertEquals(false, retainedLowerPriorityDetail);
                System.assertEquals(
                    25,
                    [
                        SELECT COUNT()
                        FROM Security_Finding__c
                        WHERE SecurityScan__c = :topIssuesScan.Id
                        WITH USER_MODE
                    ]
                );

                List<Security_Scan_Detail__c> balancedDetails = [
                    SELECT MetricKey__c, SubjectName__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :balancedScan.Id
                    WITH USER_MODE
                ];
                List<Security_Scan_Detail__c> everythingDetails = [
                    SELECT MetricKey__c, SubjectName__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :everythingScan.Id
                    WITH USER_MODE
                ];
                System.assertEquals(29, balancedDetails.size());
                System.assertEquals(29, everythingDetails.size());
                findDetail(
                    balancedDetails,
                    'permission_risk.high_risk_permission_set_count',
                    'Lower Priority Permission Set'
                );
                findDetail(
                    everythingDetails,
                    'permission_risk.high_risk_permission_set_count',
                    'Lower Priority Permission Set'
                );
                for (String expectedCoverageKey : expectedCoverageKeys) {
                    System.assertEquals(
                        1,
                        countDetails(balancedDetails, expectedCoverageKey)
                    );
                    System.assertEquals(
                        1,
                        countDetails(everythingDetails, expectedCoverageKey)
                    );
                }
                System.assertEquals(
                    29,
                    [
                        SELECT COUNT()
                        FROM Security_Finding__c
                        WHERE SecurityScan__c = :balancedScan.Id
                        WITH USER_MODE
                    ]
                );
                System.assertEquals(
                    29,
                    [
                        SELECT COUNT()
                        FROM Security_Finding__c
                        WHERE SecurityScan__c = :everythingScan.Id
                        WITH USER_MODE
                    ]
                );

                SecurityFamilyStatusPersistService.persistForScan(
                    topIssuesScan.Id,
                    new List<String>{ 'permission_risk' },
                    new List<String>()
                );
                Security_Scan_Detail__c familyStatus = [
                    SELECT Status__c, ApiType__c, Count__c
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :topIssuesScan.Id
                        AND MetricKey__c = 'scanner_family.permission_risk.status'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                    familyStatus.Status__c
                );
                System.assertEquals(
                    'coverage_limited',
                    familyStatus.ApiType__c
                );
                System.assertEquals(2, familyStatus.Count__c);
                System.assertNotEquals(
                    SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN,
                    familyStatus.ApiType__c
                );
            } finally {
                PermissionRiskScanner.testSnapshot = null;
                SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                    null
                );
            }
        }
    }

    @IsTest
    static void nativeDiscoveryClassifiesAndDeduplicatesPermissionSources() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanprn'
        );
        StubDiscoveryGateway stubGateway = new StubDiscoveryGateway();
        PermissionRiskScanner.DiscoveryGateway originalGateway = PermissionRiskScanner.discoveryGateway;

        try {
            PermissionRiskScanner.discoveryGateway = stubGateway;
            PermissionRiskScanner.testSnapshot = null;
            stubGateway.fieldNamesByObject.put(
                'PermissionSet',
                new Set<String>{
                    'id',
                    'name',
                    'label',
                    'isownedbyprofile',
                    'permissionsmodifyalldata',
                    'permissionsapienabled',
                    'permissionsviewalldata'
                }
            );
            stubGateway.fieldNamesByObject.put(
                'Profile',
                new Set<String>{
                    'id',
                    'name',
                    'permissionsmanageusers',
                    'permissionsapienabled'
                }
            );
            stubGateway.fieldNamesByObject.put(
                'PermissionSetAssignment',
                new Set<String>{
                    'assigneeid',
                    'permissionsetid',
                    'permissionsetgroupid'
                }
            );
            stubGateway.fieldNamesByObject.put(
                'PermissionSetGroupComponent',
                new Set<String>{ 'permissionsetid', 'permissionsetgroupid' }
            );
            stubGateway.fieldNamesByObject.put(
                'PermissionSetGroup',
                new Set<String>{ 'id', 'masterlabel', 'developername' }
            );
            stubGateway.availableObjects.add('PermissionSetGroup');
            stubGateway.availableObjects.add('PermissionSetGroupAssignment');

            Id riskyPermissionSetId = (Id) '0PS000000000001';
            Id safePermissionSetId = (Id) '0PS000000000002';
            Id groupId = (Id) '0PG000000000001';
            Id unresolvedGroupId = (Id) '0PG000000000009';

            stubGateway.rowsBySource.put(
                'PermissionSet',
                new List<PermissionRiskScanner.DiscoveryRow>{
                    buildDiscoveryRow(
                        new Map<String, Object>{
                            'Id' => riskyPermissionSetId,
                            'Name' => 'Native_Admin_Risk',
                            'Label' => 'Native\nAdmin Risk',
                            'PermissionsModifyAllData' => true,
                            'PermissionsApiEnabled' => 'true',
                            'PermissionsViewAllData' => false
                        }
                    ),
                    buildDiscoveryRow(
                        new Map<String, Object>{
                            'Id' => safePermissionSetId,
                            'Name' => 'Native_Safe',
                            'Label' => 'Native Safe',
                            'PermissionsModifyAllData' => false,
                            'PermissionsApiEnabled' => false,
                            'PermissionsViewAllData' => false
                        }
                    )
                }
            );
            stubGateway.rowsBySource.get('PermissionSet')[0]
                .unreadableFields.add('PermissionsViewAllData');

            System.runAs(observatoryTestUser) {
                User sourceUser = [
                    SELECT
                        Id,
                        Name,
                        Username,
                        IsActive,
                        UserType,
                        ProfileId,
                        Profile.Name,
                        LastLoginDate
                    FROM User
                    WHERE Id = :observatoryTestUser.Id
                    LIMIT 1
                ];
                stubGateway.users.add(sourceUser);
                stubGateway.rowsBySource.put(
                    'Profile',
                    new List<PermissionRiskScanner.DiscoveryRow>{
                        buildDiscoveryRow(
                            new Map<String, Object>{
                                'Id' => sourceUser.ProfileId,
                                'Name' => sourceUser.Profile.Name,
                                'PermissionsManageUsers' => true,
                                'PermissionsApiEnabled' => false
                            }
                        )
                    }
                );
                stubGateway.rowsBySource.put(
                    'PermissionSetGroupComponent',
                    new List<PermissionRiskScanner.DiscoveryRow>{
                        buildDiscoveryRow(
                            new Map<String, Object>{
                                'PermissionSetId' => riskyPermissionSetId,
                                'PermissionSetGroupId' => groupId
                            }
                        ),
                        buildDiscoveryRow(
                            new Map<String, Object>{
                                'PermissionSetId' => null,
                                'PermissionSetGroupId' => groupId
                            }
                        )
                    }
                );
                stubGateway.rowsBySource.put(
                    'PermissionSetGroup',
                    new List<PermissionRiskScanner.DiscoveryRow>{
                        buildDiscoveryRow(
                            new Map<String, Object>{
                                'Id' => groupId,
                                'MasterLabel' => 'Native\nRisk Group'
                            }
                        )
                    }
                );

                PermissionRiskScanner.DiscoveryRow directAssignment = buildDiscoveryRow(
                    new Map<String, Object>{
                        'AssigneeId' => sourceUser.Id,
                        'PermissionSetId' => riskyPermissionSetId,
                        'PermissionSetGroupId' => null
                    }
                );
                PermissionRiskScanner.DiscoveryRow groupAssignment = buildDiscoveryRow(
                    new Map<String, Object>{
                        'AssigneeId' => sourceUser.Id,
                        'PermissionSetId' => riskyPermissionSetId,
                        'PermissionSetGroupId' => groupId
                    }
                );
                stubGateway.rowsBySource.put(
                    'PermissionSetAssignment',
                    new List<PermissionRiskScanner.DiscoveryRow>{
                        directAssignment,
                        groupAssignment,
                        groupAssignment,
                        buildDiscoveryRow(
                            new Map<String, Object>{
                                'AssigneeId' => (Id) '005000000000099',
                                'PermissionSetId' => riskyPermissionSetId,
                                'PermissionSetGroupId' => null
                            }
                        ),
                        buildDiscoveryRow(
                            new Map<String, Object>{
                                'AssigneeId' => sourceUser.Id,
                                'PermissionSetId' => null,
                                'PermissionSetGroupId' => null
                            }
                        ),
                        buildDiscoveryRow(
                            new Map<String, Object>{
                                'AssigneeId' => sourceUser.Id,
                                'PermissionSetId' => null,
                                'PermissionSetGroupId' => unresolvedGroupId
                            }
                        )
                    }
                );
                stubGateway.rowsBySource.put(
                    'PermissionSetGroupAssignment',
                    new List<PermissionRiskScanner.DiscoveryRow>{
                        buildDiscoveryRow(
                            new Map<String, Object>{
                                'AssigneeId' => sourceUser.Id,
                                'PermissionSetGroupId' => groupId
                            }
                        ),
                        buildDiscoveryRow(
                            new Map<String, Object>{
                                'AssigneeId' => (Id) '005000000000099',
                                'PermissionSetGroupId' => groupId
                            }
                        )
                    }
                );

                Security_Scan__c scan = createScan();
                Test.startTest();
                PermissionRiskScanner.scan(scan.Id);
                Test.stopTest();

                Map<String, Decimal> valuesByMetricKey = new Map<String, Decimal>();

                for (Security_Metric__c metric : [
                    SELECT MetricKey__c, NumberValue__c
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]) {
                    valuesByMetricKey.put(
                        metric.MetricKey__c,
                        metric.NumberValue__c
                    );
                }

                System.assertEquals(6, valuesByMetricKey.size());
                System.assertEquals(
                    1,
                    valuesByMetricKey.get(
                        'permission_risk.high_risk_permission_set_count'
                    )
                );
                System.assertEquals(
                    2,
                    valuesByMetricKey.get(
                        'permission_risk.high_risk_assignment_count'
                    )
                );
                System.assertEquals(
                    1,
                    valuesByMetricKey.get(
                        'permission_risk.high_risk_profile_grant_count'
                    )
                );
                System.assertEquals(
                    1,
                    valuesByMetricKey.get(
                        'permission_risk.high_risk_permission_set_assignment_count'
                    )
                );
                System.assertEquals(
                    1,
                    valuesByMetricKey.get(
                        'permission_risk.high_risk_permission_set_group_assignment_count'
                    )
                );
                System.assertEquals(
                    1,
                    valuesByMetricKey.get(
                        'permission_risk.permission_set_group_visibility_gap_count'
                    )
                );

                List<Security_Scan_Detail__c> details = [
                    SELECT
                        MetricKey__c,
                        SubjectName__c,
                        SourceRecordName__c,
                        Evidence__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                System.assertEquals(7, details.size());
                Security_Scan_Detail__c permissionSetDetail = findDetail(
                    details,
                    'permission_risk.high_risk_permission_set_count',
                    'Native Admin Risk'
                );
                System.assertEquals(
                    false,
                    permissionSetDetail.Evidence__c.contains('\n')
                );

                for (Security_Scan_Detail__c detail : details) {
                    assertSafeEvidence(detail.Evidence__c);
                }

                System.assertEquals(
                    1,
                    stubGateway.getQueryCount('PermissionSetGroupAssignment')
                );
            }
        } finally {
            PermissionRiskScanner.discoveryGateway = originalGateway;
            PermissionRiskScanner.testSnapshot = null;
        }
    }

    @IsTest
    static void nativeDiscoveryQueryFailuresRemainFailClosedAndSanitised() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanprf'
        );
        StubDiscoveryGateway stubGateway = new StubDiscoveryGateway();
        PermissionRiskScanner.DiscoveryGateway originalGateway = PermissionRiskScanner.discoveryGateway;

        try {
            PermissionRiskScanner.discoveryGateway = stubGateway;
            PermissionRiskScanner.testSnapshot = null;
            stubGateway.fieldNamesByObject.put(
                'PermissionSet',
                new Set<String>{
                    'Id',
                    'Name',
                    'Label',
                    'PermissionsModifyAllData'
                }
            );
            stubGateway.fieldNamesByObject.put(
                'Profile',
                new Set<String>{ 'Id', 'Name', 'PermissionsManageUsers' }
            );
            stubGateway.failingSources.add('PermissionSet');
            stubGateway.failingSources.add('Profile');

            System.runAs(observatoryTestUser) {
                stubGateway.users.add(
                    [
                        SELECT
                            Id,
                            Name,
                            Username,
                            IsActive,
                            UserType,
                            ProfileId,
                            Profile.Name,
                            LastLoginDate
                        FROM User
                        WHERE Id = :observatoryTestUser.Id
                        LIMIT 1
                    ]
                );
                Security_Scan__c scan = createScan();

                Test.startTest();
                PermissionRiskScanner.scan(scan.Id);
                Test.stopTest();

                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ]
                );
                List<Security_Finding__c> findings = [
                    SELECT Title__c, Evidence__c
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                System.assertEquals(2, findings.size());

                for (Security_Finding__c finding : findings) {
                    assertSafeEvidence(finding.Evidence__c);
                    System.assertEquals(
                        false,
                        finding.Evidence__c.contains('raw-access-token')
                    );
                }

                System.assertEquals(
                    1,
                    stubGateway.getQueryCount('PermissionSet')
                );
                System.assertEquals(1, stubGateway.getQueryCount('Profile'));
            }
        } finally {
            PermissionRiskScanner.discoveryGateway = originalGateway;
            PermissionRiskScanner.testSnapshot = null;
        }
    }

    @IsTest
    static void nativeDiscoveryHandlesAssignmentFailuresAndEmptyUsers() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanpre'
        );
        StubDiscoveryGateway stubGateway = new StubDiscoveryGateway();
        PermissionRiskScanner.DiscoveryGateway originalGateway = PermissionRiskScanner.discoveryGateway;

        try {
            PermissionRiskScanner.discoveryGateway = stubGateway;
            PermissionRiskScanner.testSnapshot = null;
            stubGateway.fieldNamesByObject.put(
                'PermissionSet',
                new Set<String>{
                    'Id',
                    'Name',
                    'Label',
                    'PermissionsApiEnabled'
                }
            );
            stubGateway.fieldNamesByObject.put(
                'Profile',
                new Set<String>{ 'Id', 'Name' }
            );
            stubGateway.fieldNamesByObject.put(
                'PermissionSetAssignment',
                new Set<String>{ 'AssigneeId', 'PermissionSetId' }
            );
            stubGateway.fieldNamesByObject.put(
                'PermissionSetGroupComponent',
                new Set<String>{ 'PermissionSetId', 'PermissionSetGroupId' }
            );
            stubGateway.availableObjects.add('PermissionSetGroup');
            stubGateway.failingSources.add('PermissionSetGroupComponent');
            stubGateway.failingSources.add('PermissionSetAssignment');
            stubGateway.rowsBySource.put(
                'PermissionSet',
                new List<PermissionRiskScanner.DiscoveryRow>{
                    buildDiscoveryRow(
                        new Map<String, Object>{
                            'Id' => (Id) '0PS000000000003',
                            'Name' => null,
                            'Label' => null,
                            'PermissionsApiEnabled' => true
                        }
                    )
                }
            );

            System.runAs(observatoryTestUser) {
                stubGateway.users.add(
                    [
                        SELECT
                            Id,
                            Name,
                            Username,
                            IsActive,
                            UserType,
                            ProfileId,
                            Profile.Name,
                            LastLoginDate
                        FROM User
                        WHERE Id = :observatoryTestUser.Id
                        LIMIT 1
                    ]
                );
                Security_Scan__c failedAssignmentScan = createScan();

                Test.startTest();
                PermissionRiskScanner.scan(failedAssignmentScan.Id);
                Test.stopTest();

                Security_Finding__c visibilityFinding = [
                    SELECT Evidence__c
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :failedAssignmentScan.Id
                        AND FindingKey__c LIKE 'permission_risk.permission_set_group_source_visibility_limited:%'
                    WITH USER_MODE
                    LIMIT 1
                ];
                assertSafeEvidence(visibilityFinding.Evidence__c);
                System.assertEquals(
                    1,
                    stubGateway.getQueryCount('PermissionSetGroupComponent')
                );
                System.assertEquals(
                    1,
                    stubGateway.getQueryCount('PermissionSetAssignment')
                );

                stubGateway.users.clear();
                stubGateway.failingSources.clear();
                Security_Scan__c emptyUserScan = createScan();
                PermissionRiskScanner.scan(emptyUserScan.Id);

                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :emptyUserScan.Id
                            AND MetricKey__c = 'permission_risk.high_risk_permission_set_count'
                        WITH USER_MODE
                    ]
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :emptyUserScan.Id
                            AND MetricKey__c = 'permission_risk.high_risk_assignment_count'
                        WITH USER_MODE
                    ]
                );
            }
        } finally {
            PermissionRiskScanner.discoveryGateway = originalGateway;
            PermissionRiskScanner.testSnapshot = null;
        }
    }

    @IsTest(SeeAllData=false)
    static void runtimePathGracefullyCreatesMetrics() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        StubDiscoveryGateway stubGateway = new StubDiscoveryGateway();
        PermissionRiskScanner.DiscoveryGateway originalGateway = PermissionRiskScanner.discoveryGateway;

        try {
            PermissionRiskScanner.discoveryGateway = stubGateway;
            PermissionRiskScanner.testSnapshot = null;
            stubGateway.fieldNamesByObject.put(
                'PermissionSet',
                new Set<String>{
                    'Id',
                    'Name',
                    'Label',
                    'PermissionsApiEnabled'
                }
            );
            stubGateway.fieldNamesByObject.put(
                'Profile',
                new Set<String>{ 'Id', 'Name', 'PermissionsApiEnabled' }
            );

            System.runAs(observatoryTestUser) {
                stubGateway.users.add(
                    [
                        SELECT
                            Id,
                            Name,
                            Username,
                            IsActive,
                            UserType,
                            ProfileId,
                            Profile.Name,
                            LastLoginDate
                        FROM User
                        WHERE Id = :observatoryTestUser.Id
                        LIMIT 1
                    ]
                );
                Security_Scan__c scan = createScan();

                Test.startTest();
                PermissionRiskScanner.scan(scan.Id);
                Test.stopTest();

                List<Security_Metric__c> metrics = [
                    SELECT
                        Section__c,
                        MetricKey__c,
                        MetricLabel__c,
                        MetricType__c,
                        NumberValue__c,
                        Severity__c,
                        DisplayOrder__c,
                        Evidence__c,
                        Recommendation__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c LIKE 'permission_risk.%'
                    WITH USER_MODE
                    ORDER BY DisplayOrder__c
                ];
                List<String> expectedMetricKeys = new List<String>{
                    'permission_risk.high_risk_permission_set_count',
                    'permission_risk.high_risk_assignment_count',
                    'permission_risk.high_risk_profile_grant_count',
                    'permission_risk.high_risk_permission_set_assignment_count',
                    'permission_risk.high_risk_permission_set_group_assignment_count',
                    'permission_risk.permission_set_group_visibility_gap_count'
                };
                List<String> expectedMetricLabels = new List<String>{
                    'High-Risk Permission Sets',
                    'High-Risk Permission Assignments',
                    'High-Risk Profile Grants',
                    'High-Risk Permission Set Assignments',
                    'High-Risk Permission Set Group Assignments',
                    'Permission Set Group Visibility Gaps'
                };

                System.assertEquals(6, metrics.size());

                for (Integer i = 0; i < metrics.size(); i++) {
                    Security_Metric__c metric = metrics[i];
                    System.assertEquals(
                        expectedMetricKeys[i],
                        metric.MetricKey__c
                    );
                    System.assertEquals(
                        expectedMetricLabels[i],
                        metric.MetricLabel__c
                    );
                    System.assertEquals('Permission Sets', metric.Section__c);
                    System.assertEquals('Count', metric.MetricType__c);
                    System.assertEquals(0, metric.NumberValue__c);
                    System.assertEquals('None', metric.Severity__c);
                    System.assertEquals(170 + i, metric.DisplayOrder__c);
                    assertSafeEvidence(metric.Evidence__c);
                    System.assertEquals(
                        false,
                        String.isBlank(metric.Recommendation__c)
                    );
                }

                System.assertEquals(
                    1,
                    stubGateway.getQueryCount('PermissionSet')
                );
                System.assertEquals(1, stubGateway.getQueryCount('Profile'));
                System.assertEquals(
                    0,
                    stubGateway.getQueryCount('PermissionSetAssignment')
                );
                System.assertEquals(
                    0,
                    stubGateway.getQueryCount('PermissionSetGroupComponent')
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Finding__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ]
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE SecurityScan__c = :scan.Id
                        WITH USER_MODE
                    ]
                );
            }
        } finally {
            PermissionRiskScanner.discoveryGateway = originalGateway;
            PermissionRiskScanner.testSnapshot = null;
        }

        System.assertEquals(
            originalGateway,
            PermissionRiskScanner.discoveryGateway
        );
    }

    @IsTest
    static void scanRejectsNullScanId() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Boolean thrown = false;

            Test.startTest();
            try {
                PermissionRiskScanner.scan(null);
            } catch (PermissionRiskScanner.PermissionRiskScannerException ex) {
                thrown = true;
            }
            Test.stopTest();

            System.assertEquals(true, thrown);
        }
    }

    @IsTest
    static void helperDescriptionsCoverFallbacksAndEvidence() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            PermissionRiskScanner.PermissionSetRisk permissionSetRisk = buildPermissionSetRisk(
                null,
                null,
                new Set<String>()
            );
            PermissionRiskScanner.PermissionGrantRisk grantRisk = buildGrantRisk(
                null,
                null,
                true,
                null,
                null,
                null,
                'Permission Set Group',
                null,
                null,
                null,
                new Set<String>()
            );
            String permissionSetDescription = PermissionRiskScanner.describePermissionSetRiskForTest(
                permissionSetRisk
            );
            String grantDescription = PermissionRiskScanner.describeGrantRiskForTest(
                grantRisk
            );
            String visibilityDescription = PermissionRiskScanner.describeVisibilityForTest(
                'Limited by runtime visibility.'
            );

            System.assert(
                permissionSetDescription.contains('Unnamed permission set')
            );
            System.assert(grantDescription.contains('Unknown user'));
            System.assert(
                grantDescription.contains('Permission Set Group not resolved')
            );
            System.assert(
                visibilityDescription.contains(
                    'Permission Set Group source visibility was limited.'
                )
            );
            System.assertEquals(
                false,
                visibilityDescription.contains('Limited by runtime visibility.')
            );
            assertSafeEvidence(permissionSetDescription);
            assertSafeEvidence(grantDescription);
            assertSafeEvidence(visibilityDescription);
        }
    }

    @IsTest
    static void helperDescriptionsCoverProfilePermissionSetAndFallbackBranches() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            PermissionRiskScanner.PermissionSetRisk unknownPermissionSetRisk = buildPermissionSetRisk(
                null,
                null,
                new Set<String>{ 'Unknown Dangerous Permission' }
            );
            PermissionRiskScanner.PermissionSetRisk mediumPermissionSetRisk = buildPermissionSetRisk(
                'API Access Review',
                'API_Access_Review',
                new Set<String>{ 'API Enabled' }
            );
            PermissionRiskScanner.PermissionGrantRisk profileGrantRisk = buildGrantRisk(
                'Profile User',
                'profile.user@example.test',
                true,
                'Standard',
                'Standard User',
                System.now().addDays(-2),
                'Profile',
                null,
                null,
                null,
                new Set<String>{ 'Manage Users' }
            );
            PermissionRiskScanner.PermissionGrantRisk permissionSetGrantRisk = buildGrantRisk(
                'Permission User',
                'permission.user@example.test',
                true,
                'Standard',
                'Standard User',
                System.now().addDays(-2),
                'Permission Set',
                'API Access Review',
                'API_Access_Review',
                null,
                new Set<String>{ 'API Enabled' }
            );
            PermissionRiskScanner.PermissionGrantRisk uncapturedSourceGrantRisk = buildGrantRisk(
                null,
                null,
                false,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                new Set<String>{ 'Unknown Dangerous Permission' }
            );
            String unknownPermissionSetDescription = PermissionRiskScanner.describePermissionSetRiskForTest(
                unknownPermissionSetRisk
            );
            String mediumPermissionSetDescription = PermissionRiskScanner.describePermissionSetRiskForTest(
                mediumPermissionSetRisk
            );
            String profileGrantDescription = PermissionRiskScanner.describeGrantRiskForTest(
                profileGrantRisk
            );
            String permissionSetGrantDescription = PermissionRiskScanner.describeGrantRiskForTest(
                permissionSetGrantRisk
            );
            String uncapturedSourceDescription = PermissionRiskScanner.describeGrantRiskForTest(
                uncapturedSourceGrantRisk
            );
            String defaultVisibilityDescription = PermissionRiskScanner.describeVisibilityForTest(
                null
            );

            System.assert(
                unknownPermissionSetDescription.contains(
                    'Unnamed permission set'
                )
            );
            System.assert(
                unknownPermissionSetDescription.contains(
                    'Unnamed_Permission_Set'
                )
            );
            System.assert(unknownPermissionSetDescription.startsWith('High|'));
            System.assert(mediumPermissionSetDescription.startsWith('Medium|'));
            System.assert(profileGrantDescription.contains('Profile metadata'));
            System.assert(profileGrantDescription.contains('assigned profile'));
            System.assert(
                profileGrantDescription.contains(
                    'Review this profile grant manually'
                )
            );
            System.assert(
                permissionSetGrantDescription.contains(
                    'Direct Permission Set assignment'
                )
            );
            System.assert(
                permissionSetGrantDescription.contains(
                    '|PermissionSetAssignment|'
                )
            );
            System.assert(
                permissionSetGrantDescription.contains(
                    'Review assignment validity'
                )
            );
            System.assert(
                permissionSetGrantDescription.contains('API Access Review')
            );
            System.assert(
                uncapturedSourceDescription.contains(
                    'Permission source not captured'
                )
            );
            System.assert(uncapturedSourceDescription.contains('Unknown user'));
            System.assert(
                uncapturedSourceDescription.contains('Unknown username')
            );
            System.assert(
                uncapturedSourceDescription.contains('Unknown profile')
            );
            System.assert(
                defaultVisibilityDescription.contains(
                    'Permission Set Group source visibility was limited.'
                )
            );
            assertSafeEvidence(unknownPermissionSetDescription);
            assertSafeEvidence(mediumPermissionSetDescription);
            assertSafeEvidence(profileGrantDescription);
            assertSafeEvidence(permissionSetGrantDescription);
            assertSafeEvidence(uncapturedSourceDescription);
            assertSafeEvidence(defaultVisibilityDescription);
        }
    }

    @IsTest
    static void helperDescriptionsCoverPermissionSetGroupSupportFallbacks() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            PermissionRiskScanner.PermissionSetGroupSupport noPsgSupport = new PermissionRiskScanner.PermissionSetGroupSupport();
            PermissionRiskScanner.PermissionSetGroupSupport componentUnavailableSupport = new PermissionRiskScanner.PermissionSetGroupSupport();
            componentUnavailableSupport.permissionSetGroupObjectAvailable = true;
            PermissionRiskScanner.PermissionSetGroupSupport componentQueryFailedSupport = new PermissionRiskScanner.PermissionSetGroupSupport();
            componentQueryFailedSupport.permissionSetGroupObjectAvailable = true;
            componentQueryFailedSupport.permissionSetGroupComponentAvailable = true;
            componentQueryFailedSupport.permissionSetGroupComponentQueryFailed = true;
            PermissionRiskScanner.PermissionSetGroupSupport nameQueryFailedSupport = new PermissionRiskScanner.PermissionSetGroupSupport();
            nameQueryFailedSupport.permissionSetGroupObjectAvailable = true;
            nameQueryFailedSupport.permissionSetGroupComponentAvailable = true;
            nameQueryFailedSupport.permissionSetGroupNameQueryFailed = true;
            PermissionRiskScanner.PermissionSetGroupSupport nameCoverageIncompleteSupport = new PermissionRiskScanner.PermissionSetGroupSupport();
            nameCoverageIncompleteSupport.permissionSetGroupObjectAvailable = true;
            nameCoverageIncompleteSupport.permissionSetGroupComponentAvailable = true;
            nameCoverageIncompleteSupport.permissionSetGroupNameCoverageIncomplete = true;
            PermissionRiskScanner.PermissionSetGroupSupport healthySupport = new PermissionRiskScanner.PermissionSetGroupSupport();
            healthySupport.permissionSetGroupObjectAvailable = true;
            healthySupport.permissionSetGroupComponentAvailable = true;

            System.assertEquals(
                null,
                PermissionRiskScanner.describePermissionSetGroupSupportForTest(
                    noPsgSupport
                )
            );
            System.assertEquals(
                'PermissionSetGroupComponent was not available safely, so risky Permission Set Group component visibility remained limited for this scan.',
                PermissionRiskScanner.describePermissionSetGroupSupportForTest(
                    componentUnavailableSupport
                )
            );
            System.assertEquals(
                'PermissionSetGroupComponent could not be queried safely, so risky Permission Set Group component visibility remained limited for this scan.',
                PermissionRiskScanner.describePermissionSetGroupSupportForTest(
                    componentQueryFailedSupport
                )
            );
            System.assertEquals(
                'Permission Set Group names could not be queried safely. Observed group IDs remained available to supported attribution paths, but group labels remained unresolved for this scan.',
                PermissionRiskScanner.describePermissionSetGroupSupportForTest(
                    nameQueryFailedSupport
                )
            );
            System.assertEquals(
                'Permission Set Group names were unavailable for one or more observed group IDs. ID-based evidence remained available to supported attribution paths, and unresolved labels were not inferred.',
                PermissionRiskScanner.describePermissionSetGroupSupportForTest(
                    nameCoverageIncompleteSupport
                )
            );
            System.assertEquals(
                null,
                PermissionRiskScanner.describePermissionSetGroupSupportForTest(
                    healthySupport
                )
            );
        }
    }

    @IsTest
    static void helperDescriptionsCoverPermissionSetGroupDisplayNameFallbacks() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            SObject masterLabelGroup = Schema.getGlobalDescribe()
                .get('PermissionSetGroup')
                .newSObject();
            masterLabelGroup.put('MasterLabel', 'Fallback Group Label');
            SObject developerNameGroup = Schema.getGlobalDescribe()
                .get('PermissionSetGroup')
                .newSObject();
            developerNameGroup.put('DeveloperName', 'Fallback_Group_Developer');

            SObject nameOnlyGroup = Schema.getGlobalDescribe()
                .get('Account')
                .newSObject();
            nameOnlyGroup.put('Name', 'Fallback Group Name');

            System.assertEquals(
                'Fallback Group Label',
                PermissionRiskScanner.describePermissionSetGroupDisplayNameForTest(
                    masterLabelGroup
                )
            );
            System.assertEquals(
                'Fallback_Group_Developer',
                PermissionRiskScanner.describePermissionSetGroupDisplayNameForTest(
                    developerNameGroup
                )
            );
            System.assertEquals(
                'Fallback Group Name',
                PermissionRiskScanner.describePermissionSetGroupDisplayNameForTest(
                    nameOnlyGroup
                )
            );
        }
    }

    private static void assertOptionalRuntimeFieldDiscovery(
        Map<String, Schema.SObjectType> objectTypes,
        String objectApiName,
        String fieldApiName
    ) {
        Boolean runtimeSupportsField =
            objectTypes.containsKey(objectApiName) &&
            objectTypes
                .get(objectApiName)
                .getDescribe()
                .fields.getMap()
                .containsKey(fieldApiName);
        System.assertEquals(
            runtimeSupportsField,
            PermissionRiskScanner.describeDiscoveryFieldExistsForTest(
                objectApiName,
                fieldApiName
            ),
            objectApiName +
                '.' +
                fieldApiName +
                ' discovery must remain edition-safe.'
        );
    }

    private class StubDiscoveryGateway extends PermissionRiskScanner.DiscoveryGateway {
        Map<String, Set<String>> fieldNamesByObject = new Map<String, Set<String>>();
        Set<String> availableObjects = new Set<String>();
        List<User> users = new List<User>();
        Map<String, List<PermissionRiskScanner.DiscoveryRow>> rowsBySource = new Map<String, List<PermissionRiskScanner.DiscoveryRow>>();
        Set<String> failingSources = new Set<String>();
        Map<String, Integer> queryCountBySource = new Map<String, Integer>();

        protected override Set<String> getFieldNames(String objectApiName) {
            return fieldNamesByObject.containsKey(objectApiName)
                ? new Set<String>(fieldNamesByObject.get(objectApiName))
                : new Set<String>();
        }

        protected override Boolean isObjectAvailable(String objectApiName) {
            return availableObjects.contains(objectApiName);
        }

        protected override List<User> queryUsers() {
            return new List<User>(users);
        }

        protected override List<PermissionRiskScanner.DiscoveryRow> queryRows(
            String sourceName,
            String queryText,
            Map<String, Object> bindValues
        ) {
            queryCountBySource.put(sourceName, getQueryCount(sourceName) + 1);

            if (failingSources.contains(sourceName)) {
                throw new PermissionRiskScanner.PermissionRiskScannerException(
                    ('raw-access-token ' +
                    SecurityIpTestInputs.IPV4 +
                    ' customerRecordValue')
                );
            }

            System.assertNotEquals(null, queryText);
            System.assertNotEquals(null, bindValues);
            return rowsBySource.containsKey(sourceName)
                ? new List<PermissionRiskScanner.DiscoveryRow>(
                      rowsBySource.get(sourceName)
                  )
                : new List<PermissionRiskScanner.DiscoveryRow>();
        }

        Integer getQueryCount(String sourceName) {
            return queryCountBySource.containsKey(sourceName)
                ? queryCountBySource.get(sourceName)
                : 0;
        }
    }

    private static PermissionRiskScanner.DiscoveryRow buildDiscoveryRow(
        Map<String, Object> values
    ) {
        PermissionRiskScanner.DiscoveryRow row = new PermissionRiskScanner.DiscoveryRow();

        if (values != null) {
            row.values.putAll(values);
        }

        return row;
    }

    private static Security_Scan__c createScan() {
        return createScan(Date.today());
    }

    private static Security_Scan__c createScan(Date scanDate) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = scanDate;
        scan.ScanStatus__c = 'Completed';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now().addMinutes(-1);
        scan.CompletedAt__c = System.now();
        scan.DurationMilliseconds__c = 1000;
        scan.TotalFindings__c = 0;
        scan.ErrorCount__c = 0;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.SourceOrgId__c = UserInfo.getOrganizationId();
        scan.SourceOrgName__c = 'Test Org';
        scan.CorrelationId__c = 'PERMISSION-RISK-TEST';
        scan.Summary__c = 'Permission risk scanner test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static PermissionRiskScanner.PermissionSetRisk buildPermissionSetRisk(
        String permissionSetName,
        String permissionSetDeveloperName,
        Set<String> highRiskPermissions
    ) {
        PermissionRiskScanner.PermissionSetRisk risk = new PermissionRiskScanner.PermissionSetRisk();
        risk.permissionSetName = permissionSetName;
        risk.permissionSetDeveloperName = permissionSetDeveloperName;
        risk.highRiskPermissions = highRiskPermissions == null
            ? new Set<String>()
            : new Set<String>(highRiskPermissions);
        return risk;
    }

    private static PermissionRiskScanner.PermissionGrantRisk buildGrantRisk(
        String name,
        String username,
        Boolean isActive,
        String userType,
        String profileName,
        Datetime lastLoginDate,
        String permissionSource,
        String permissionSetName,
        String permissionSetDeveloperName,
        String permissionSetGroupName,
        Set<String> highRiskPermissions
    ) {
        PermissionRiskScanner.PermissionGrantRisk risk = new PermissionRiskScanner.PermissionGrantRisk();
        risk.name = name;
        risk.username = username;
        risk.isActive = isActive;
        risk.userType = userType;
        risk.profileName = profileName;
        risk.lastLoginDate = lastLoginDate;
        risk.permissionSource = permissionSource;
        risk.permissionSetName = permissionSetName;
        risk.permissionSetDeveloperName = permissionSetDeveloperName;
        risk.permissionSetGroupName = permissionSetGroupName;
        risk.highRiskPermissions = highRiskPermissions == null
            ? new Set<String>()
            : new Set<String>(highRiskPermissions);
        return risk;
    }

    private static Integer countFindings(
        List<Security_Finding__c> findings,
        String findingKeyPrefix
    ) {
        Integer count = 0;

        for (Security_Finding__c finding : findings) {
            if (
                finding.FindingKey__c.substringBefore(':') == findingKeyPrefix
            ) {
                count++;
            }
        }

        return count;
    }

    private static Security_Finding__c findFinding(
        List<Security_Finding__c> findings,
        String findingKeyPrefix,
        String sourceObjectApiName,
        String sourceRecordName
    ) {
        for (Security_Finding__c finding : findings) {
            if (
                finding.FindingKey__c.substringBefore(':') ==
                findingKeyPrefix &&
                finding.SourceObjectApiName__c == sourceObjectApiName &&
                finding.SourceRecordName__c == sourceRecordName
            ) {
                return finding;
            }
        }

        System.assert(
            false,
            'Expected finding was not found for ' +
                findingKeyPrefix +
                ' / ' +
                sourceObjectApiName +
                ' / ' +
                sourceRecordName
        );
        return null;
    }

    private static Integer countDetails(
        List<Security_Scan_Detail__c> details,
        String metricKey
    ) {
        Integer count = 0;

        for (Security_Scan_Detail__c detail : details) {
            if (detail.MetricKey__c == metricKey) {
                count++;
            }
        }

        return count;
    }

    private static Security_Scan_Detail__c findDetail(
        List<Security_Scan_Detail__c> details,
        String metricKey,
        String subjectName
    ) {
        for (Security_Scan_Detail__c detail : details) {
            if (
                detail.MetricKey__c == metricKey &&
                detail.SubjectName__c == subjectName
            ) {
                return detail;
            }
        }

        System.assert(
            false,
            'Expected detail row was not found for ' +
                metricKey +
                ' / ' +
                subjectName
        );
        return null;
    }

    private static void assertSafeEvidence(String evidence) {
        System.assert(!evidence.contains('access_token'));
        System.assert(!evidence.contains('refresh_token'));
        System.assert(!evidence.contains('sessionId'));
        System.assert(!evidence.contains(SecurityIpTestInputs.IPV4));
        System.assert(!evidence.contains('customerRecordValue'));
        System.assert(!evidence.contains('file-content'));
    }

    private static String repeatText(String seed, Integer minimumLength) {
        String value = '';

        while (value.length() < minimumLength) {
            value += seed;
        }

        return value;
    }
}
