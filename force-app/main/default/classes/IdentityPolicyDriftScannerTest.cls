@IsTest
private class IdentityPolicyDriftScannerTest {
    @IsTest
    static void topIssuesPolicyCapsRiskDetailsBeforeSourcePinning() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('idpolicy');
        System.runAs(admin) {
            IdentityPolicyDriftScanner.testPolicySourceChecks = new List<IdentityPolicyDriftScanner.PolicySourceCheck>();
            for (Integer index = 0; index < 4; index++) {
                IdentityPolicyDriftScanner.testPolicySourceChecks.add(
                    buildPolicySourceCheck(
                        'source-' + index,
                        'Policy source ' + index,
                        'AuthConfig',
                        'Visible',
                        1,
                        true
                    )
                );
            }
            IdentityPolicyDriftScanner.testPermissionGrantRecords = new List<IdentityPolicyDriftScanner.PermissionGrantRecord>();
            for (Integer index = 0; index < 35; index++) {
                IdentityPolicyDriftScanner.testPermissionGrantRecords.add(
                    buildPermissionGrant(
                        'Risk User ' + index,
                        'risk' + index + '@example.test',
                        true,
                        'Standard',
                        'System Administrator',
                        'Manage Users',
                        'Profile',
                        null
                    )
                );
            }
            try {
                for (
                    String level : new List<String>{
                        'TopIssues',
                        'Balanced',
                        'Everything'
                    }
                ) {
                    SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                        level
                    );
                    Security_Scan__c scan = createScan();
                    IdentityPolicyDriftScanner.scan(scan.Id);
                    List<Security_Scan_Detail__c> retained = [
                        SELECT DetailType__c, RiskLevel__c
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND DetailType__c != 'Source Coverage Check'
                        WITH USER_MODE
                    ];
                    Integer policySources = 0;
                    for (Security_Scan_Detail__c detail : retained) {
                        if (detail.DetailType__c == 'Identity Policy Check') {
                            policySources++;
                        }
                        if (level == 'TopIssues') {
                            System.assertEquals(
                                'High',
                                detail.RiskLevel__c,
                                'Higher-priority risk detail must displace low-priority source checks.'
                            );
                        }
                    }
                    System.assertEquals(
                        level == 'TopIssues' ? 25 : 4,
                        level == 'TopIssues' ? retained.size() : policySources
                    );
                    if (level == 'TopIssues') {
                        System.assertEquals(0, policySources);
                    } else {
                        System.assert(retained.size() > 25);
                    }
                    System.assert(
                        [
                            SELECT COUNT()
                            FROM Security_Finding__c
                            WHERE SecurityScan__c = :scan.Id
                            WITH USER_MODE
                        ] > 0,
                        'Observed identity risk must keep a finding.'
                    );
                    System.assertEquals(
                        0,
                        [
                            SELECT COUNT()
                            FROM Security_Scan_Detail__c
                            WHERE
                                SecurityScan__c = :scan.Id
                                AND ApiType__c = 'capacity_truncated'
                            WITH USER_MODE
                        ],
                        'Evidence-policy trimming alone must not create capacity evidence.'
                    );
                }
            } finally {
                SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                    null
                );
                IdentityPolicyDriftScanner.testPolicySourceChecks = null;
                IdentityPolicyDriftScanner.testPermissionGrantRecords = null;
            }
        }
    }

    @IsTest
    static void capacityTrimKeepsPolicySourcesAndAggregateRisk() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('idhead');
        System.runAs(admin) {
            Security_Scan__c scan = createScan();
            IdentityPolicyDriftScanner.testPermissionGrantRecords = new List<IdentityPolicyDriftScanner.PermissionGrantRecord>{
                buildPermissionGrant(
                    'Capacity Admin',
                    'capacity.identity@example.test',
                    true,
                    'Standard',
                    'System Administrator',
                    'Manage Users',
                    'Profile',
                    null
                )
            };
            IdentityPolicyDriftScanner.testPolicySourceChecks = new List<IdentityPolicyDriftScanner.PolicySourceCheck>{
                buildPolicySourceCheck(
                    'permission_model',
                    'Permission model',
                    'Profile/PermissionSet',
                    'Reviewed',
                    1,
                    false
                ),
                buildPolicySourceCheck(
                    'auth_config',
                    'Auth Configurations',
                    'AuthConfig',
                    'Visible',
                    1,
                    true
                ),
                buildPolicySourceCheck(
                    'login_discovery',
                    'Login Discovery',
                    'LoginDiscoveryMethod',
                    'No records',
                    0,
                    false
                ),
                buildPolicySourceCheck(
                    'saml_sso',
                    'SAML SSO',
                    'SamlSsoConfig',
                    'No records',
                    0,
                    false
                )
            };
            try {
                Test.startTest();
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                    Limits.getLimitDmlRows() -
                    Limits.getDmlRows() -
                    12;
                IdentityPolicyDriftScanner.scan(scan.Id);
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
                Test.stopTest();
            } finally {
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
            }
            System.assertEquals(
                4,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                ],
                'Capacity trimming must preserve all aggregate metrics.'
            );
            Security_Metric__c grantMetric = [
                SELECT NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'identity.mfa_sensitive_permission_count'
                LIMIT 1
            ];
            System.assertEquals(1, grantMetric.NumberValue__c);
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'identity.broad_login_risk_review%'
                ],
                'Observed risk must retain an aggregate finding.'
            );
            System.assertEquals(
                4,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND DetailType__c = 'Identity Policy Check'
                ],
                'All four policy-source details are pinned.'
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND ApiType__c = 'capacity_truncated'
                ]
            );
            System.assertEquals(
                5,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                ],
                'Optional detail is trimmed before pinned evidence.'
            );
        }
    }

    @IsTest
    static void metricSectionPicklistSupportsIdentity() {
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

            System.assert(sectionValues.contains('Identity'));
        }
    }

    @IsTest
    static void scanCreatesMetricsFindingsAndSafeDetails() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            IdentityPolicyDriftScanner.testPermissionGrantRecords = new List<IdentityPolicyDriftScanner.PermissionGrantRecord>{
                buildPermissionGrant(
                    'Admin User',
                    'admin.user@example.test',
                    true,
                    'Standard',
                    'System Administrator',
                    'Manage Users',
                    'Profile',
                    null
                ),
                buildPermissionGrant(
                    'Access Reviewer',
                    'review.user@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    'Reset User Passwords and Unlock Users',
                    'Permission Set',
                    'Access Review'
                ),
                buildPermissionGrant(
                    'Access Reviewer',
                    'review.user@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    'View All Users',
                    'Profile',
                    null
                ),
                buildPermissionGrant(
                    'Inactive User',
                    'inactive.user@example.test',
                    false,
                    'Standard',
                    'Standard User',
                    'Manage Users',
                    'Profile',
                    null
                )
            };
            IdentityPolicyDriftScanner.testPolicySourceChecks = new List<IdentityPolicyDriftScanner.PolicySourceCheck>{
                buildPolicySourceCheck(
                    'permission_model',
                    'Profile and permission set identity posture',
                    'Profile/PermissionSet',
                    'Reviewed',
                    3,
                    false
                ),
                buildPolicySourceCheck(
                    'auth_config',
                    'Auth Configurations',
                    'AuthConfig',
                    'Visible',
                    1,
                    true
                ),
                buildPolicySourceCheck(
                    'login_discovery',
                    'Login Discovery Methods',
                    'LoginDiscoveryMethod',
                    'Visible',
                    1,
                    true
                ),
                buildPolicySourceCheck(
                    'saml_sso',
                    'SAML Single Sign-On Configurations',
                    'SamlSsoConfig',
                    'No records',
                    0,
                    false
                )
            };

            Test.startTest();
            IdentityPolicyDriftScanner.scan(scan.Id);
            Test.stopTest();
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND ApiType__c = 'capacity_truncated'
                ],
                'Normal retained evidence must not imply capacity truncation.'
            );
            Id scanSourceOrgId = getScanSourceOrgId(scan.Id);

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c, Severity__c, Section__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id AND Section__c = 'Identity'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(4, metricsByKey.size());
            System.assertEquals(
                4,
                metricsByKey.get('identity.policy_checked_count').NumberValue__c
            );
            System.assertEquals(
                3,
                metricsByKey.get('identity.mfa_sensitive_permission_count')
                    .NumberValue__c
            );
            System.assertEquals(
                2,
                metricsByKey.get('identity.users_with_broad_login_risk_count')
                    .NumberValue__c
            );
            System.assertEquals(
                0,
                metricsByKey.get('identity.policy_drift_count').NumberValue__c
            );
            System.assertEquals(
                'Info',
                metricsByKey.get('identity.policy_checked_count').Severity__c
            );
            System.assertEquals(
                'Medium',
                metricsByKey.get('identity.mfa_sensitive_permission_count')
                    .Severity__c
            );
            System.assertEquals(
                'High',
                metricsByKey.get('identity.users_with_broad_login_risk_count')
                    .Severity__c
            );
            System.assertEquals(
                'None',
                metricsByKey.get('identity.policy_drift_count').Severity__c
            );
            System.assertEquals(
                'Identity',
                metricsByKey.get('identity.policy_checked_count').Section__c
            );
            System.assertEquals(
                'Identity',
                metricsByKey.get('identity.mfa_sensitive_permission_count')
                    .Section__c
            );
            System.assertEquals(
                'Identity',
                metricsByKey.get('identity.users_with_broad_login_risk_count')
                    .Section__c
            );
            System.assertEquals(
                'Identity',
                metricsByKey.get('identity.policy_drift_count').Section__c
            );

            List<Security_Finding__c> findings = [
                SELECT
                    FindingKey__c,
                    Title__c,
                    Severity__c,
                    Evidence__c,
                    Recommendation__c,
                    Evidence_Type__c,
                    Source_Org__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(1, findings.size());
            System.assert(
                findings[0]
                    .FindingKey__c.startsWith(
                        'identity.broad_login_risk_review:'
                    )
            );
            System.assertEquals(
                'High-risk permissions may require stronger identity assurance',
                findings[0].Title__c
            );
            System.assertEquals('High', findings[0].Severity__c);
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                findings[0].Evidence_Type__c
            );
            System.assertEquals(scanSourceOrgId, findings[0].Source_Org__c);
            System.assert(
                findings[0]
                    .Evidence__c.contains(
                        'does not prove the presence or absence of external identity controls'
                    )
            );
            System.assertEquals(
                false,
                findings[0].Evidence__c.contains('Okta')
            );
            System.assertEquals(
                false,
                findings[0].Evidence__c.contains('bypass')
            );
            System.assertEquals(
                false,
                findings[0].Recommendation__c.contains('Okta')
            );

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    Evidence_Type__c,
                    SubjectName__c,
                    SubjectUsername__c,
                    Status__c,
                    Section__c,
                    LoginType__c,
                    ApiType__c,
                    Platform__c,
                    Application__c,
                    RiskLevel__c,
                    Evidence__c,
                    Recommendation__c,
                    Source_Org__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            System.assertEquals(9, details.size());
            System.assertEquals(
                4,
                countDetailsForMetric(details, 'identity.policy_checked_count')
            );
            System.assertEquals(
                3,
                countDetailsForMetric(
                    details,
                    'identity.mfa_sensitive_permission_count'
                )
            );
            System.assertEquals(
                2,
                countDetailsForMetric(
                    details,
                    'identity.users_with_broad_login_risk_count'
                )
            );
            System.assertEquals(
                0,
                countDetailsForMetric(details, 'identity.policy_drift_count')
            );

            Security_Scan_Detail__c policyDetail = findDetail(
                details,
                'identity.policy_checked_count',
                'Auth Configurations'
            );
            System.assertEquals(
                SecurityEvidenceType.OBSERVED,
                policyDetail.Evidence_Type__c
            );
            System.assertEquals('Visible', policyDetail.Status__c);

            Security_Scan_Detail__c permissionDetail = findDetail(
                details,
                'identity.mfa_sensitive_permission_count',
                'Access Reviewer',
                'Reset User Passwords and Unlock Users'
            );
            System.assertEquals(
                SecurityEvidenceType.OBSERVED,
                permissionDetail.Evidence_Type__c
            );
            System.assertEquals(
                'Permission Set',
                permissionDetail.LoginType__c
            );
            System.assertEquals(
                'Reset User Passwords and Unlock Users',
                permissionDetail.ApiType__c
            );
            Security_Scan_Detail__c profilePermissionDetail = findDetail(
                details,
                'identity.mfa_sensitive_permission_count',
                'Access Reviewer',
                'View All Users'
            );
            System.assertEquals(
                SecurityEvidenceType.OBSERVED,
                profilePermissionDetail.Evidence_Type__c
            );
            System.assertEquals(
                'Profile',
                profilePermissionDetail.LoginType__c
            );

            Security_Scan_Detail__c broadRiskDetail = findDetail(
                details,
                'identity.users_with_broad_login_risk_count',
                'Access Reviewer'
            );
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                broadRiskDetail.Evidence_Type__c
            );
            System.assertEquals('High', broadRiskDetail.RiskLevel__c);
            System.assert(
                broadRiskDetail.Evidence__c.contains(
                    'Broad login risk inferred'
                )
            );
            System.assertEquals(
                false,
                broadRiskDetail.Evidence__c.contains('Okta')
            );
            System.assertEquals(
                false,
                broadRiskDetail.Evidence__c.contains('bypass')
            );
            System.assertEquals(
                false,
                broadRiskDetail.Recommendation__c.contains('SSO/MFA')
            );

            for (Security_Scan_Detail__c detail : details) {
                System.assertEquals('Identity', detail.Section__c);
                System.assertEquals(scanSourceOrgId, detail.Source_Org__c);
                System.assertNotEquals(null, detail.Evidence_Type__c);
                System.assert(!detail.Evidence__c.contains('access_token'));
                System.assert(!detail.Evidence__c.contains('refresh_token'));
                System.assert(!detail.Evidence__c.contains('sessionId'));
                System.assert(
                    !detail.Evidence__c.contains(SecurityIpTestInputs.IPV4)
                );
            }
        }
    }

    @IsTest
    static void scanHandlesUnsupportedVisibilityAndPolicyDriftSafely() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            IdentityPolicyDriftScanner.testPermissionGrantRecords = new List<IdentityPolicyDriftScanner.PermissionGrantRecord>{
                buildPermissionGrant(
                    'Identity Owner',
                    'identity.owner@example.test',
                    true,
                    'Standard',
                    'System Administrator',
                    'Manage Users',
                    'Profile',
                    null
                ),
                buildPermissionGrant(
                    'Access Reviewer',
                    'review.user@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    'Manage Profiles and Permission Sets',
                    'Permission Set',
                    'Policy Review'
                )
            };
            IdentityPolicyDriftScanner.testPolicySourceChecks = new List<IdentityPolicyDriftScanner.PolicySourceCheck>{
                buildPolicySourceCheck(
                    'permission_model',
                    'Profile and permission set identity posture',
                    'Profile/PermissionSet',
                    'Reviewed',
                    2,
                    false
                ),
                buildPolicySourceCheck(
                    'auth_config',
                    'Auth Configurations',
                    'AuthConfig',
                    'Unavailable',
                    0,
                    false
                ),
                buildPolicySourceCheck(
                    'login_discovery',
                    'Login Discovery Methods',
                    'LoginDiscoveryMethod',
                    'Unavailable',
                    0,
                    false
                ),
                buildPolicySourceCheck(
                    'saml_sso',
                    'SAML Single Sign-On Configurations',
                    'SamlSsoConfig',
                    'No records',
                    0,
                    false
                )
            };

            Test.startTest();
            IdentityPolicyDriftScanner.scan(scan.Id);
            Test.stopTest();

            Security_Metric__c driftMetric = [
                SELECT NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'identity.policy_drift_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(2, driftMetric.NumberValue__c);
            System.assertEquals('High', driftMetric.Severity__c);

            Map<String, Security_Finding__c> findingsByPrefix = new Map<String, Security_Finding__c>();

            for (Security_Finding__c finding : [
                SELECT
                    FindingKey__c,
                    Title__c,
                    Severity__c,
                    Evidence_Type__c,
                    Evidence__c,
                    Recommendation__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                findingsByPrefix.put(
                    finding.FindingKey__c.substringBefore(':'),
                    finding
                );
            }

            System.assertEquals(3, findingsByPrefix.size());
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                findingsByPrefix.get('identity.policy_visibility_limited')
                    .Evidence_Type__c
            );
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                findingsByPrefix.get('identity.broad_login_risk_review')
                    .Evidence_Type__c
            );
            System.assertEquals(
                SecurityEvidenceType.POLICY_DRIFT,
                findingsByPrefix.get('identity.sensitive_access_policy_drift')
                    .Evidence_Type__c
            );
            System.assertEquals(
                'Salesforce-side identity policy visibility is limited',
                findingsByPrefix.get('identity.policy_visibility_limited')
                    .Title__c
            );
            System.assert(
                findingsByPrefix.get('identity.policy_visibility_limited')
                    .Evidence__c.contains('unavailable policy sources')
            );
            System.assertEquals(
                false,
                findingsByPrefix.get('identity.policy_visibility_limited')
                    .Evidence__c.contains('Okta')
            );
            System.assertEquals(
                false,
                findingsByPrefix.get('identity.policy_visibility_limited')
                    .Evidence__c.contains('bypass')
            );
            System.assertEquals(
                false,
                findingsByPrefix.get('identity.broad_login_risk_review')
                    .Evidence__c.contains('Okta')
            );
            System.assertEquals(
                false,
                findingsByPrefix.get('identity.broad_login_risk_review')
                    .Evidence__c.contains('bypass')
            );
            System.assertEquals(
                false,
                findingsByPrefix.get('identity.sensitive_access_policy_drift')
                    .Recommendation__c.contains('SSO and MFA')
            );

            List<Security_Scan_Detail__c> driftDetails = [
                SELECT Evidence_Type__c, DetailType__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'identity.policy_drift_count'
                WITH USER_MODE
            ];

            System.assertEquals(2, driftDetails.size());

            for (Security_Scan_Detail__c detail : driftDetails) {
                System.assertEquals(
                    SecurityEvidenceType.POLICY_DRIFT,
                    detail.Evidence_Type__c
                );
                System.assertEquals(
                    'Identity Policy Drift User',
                    detail.DetailType__c
                );
            }
        }
    }

    @IsTest
    static void scanCreatesZeroExposureMetricsWithoutRiskFindings() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            IdentityPolicyDriftScanner.testPermissionGrantRecords = new List<IdentityPolicyDriftScanner.PermissionGrantRecord>();
            IdentityPolicyDriftScanner.testPolicySourceChecks = new List<IdentityPolicyDriftScanner.PolicySourceCheck>{
                buildPolicySourceCheck(
                    'permission_model',
                    'Profile and permission set identity posture',
                    'Profile/PermissionSet',
                    'Reviewed',
                    0,
                    false
                ),
                buildPolicySourceCheck(
                    'auth_config',
                    'Auth Configurations',
                    'AuthConfig',
                    'Visible',
                    1,
                    true
                ),
                buildPolicySourceCheck(
                    'login_discovery',
                    'Login Discovery Methods',
                    'LoginDiscoveryMethod',
                    'No records',
                    0,
                    false
                ),
                buildPolicySourceCheck(
                    'saml_sso',
                    'SAML Single Sign-On Configurations',
                    'SamlSsoConfig',
                    'No records',
                    0,
                    false
                )
            };

            Test.startTest();
            IdentityPolicyDriftScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'identity.%'
                WITH USER_MODE
            ];

            System.assertEquals(4, metrics.size());
            System.assertEquals(
                0,
                getMetricValue(
                    metrics,
                    'identity.mfa_sensitive_permission_count'
                )
            );
            System.assertEquals(
                0,
                getMetricValue(
                    metrics,
                    'identity.users_with_broad_login_risk_count'
                )
            );
            System.assertEquals(
                0,
                getMetricValue(metrics, 'identity.policy_drift_count')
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
        }
    }

    @IsTest
    static void scanPreservesObservedEvidenceWhenGrantCoverageIsPartial() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            IdentityPolicyDriftScanner.testPermissionGrantRecords = new List<IdentityPolicyDriftScanner.PermissionGrantRecord>{
                buildPermissionGrant(
                    'Access Reviewer',
                    'review.user@example.test',
                    true,
                    'Standard',
                    'Standard User',
                    'Manage Users',
                    'Permission Set',
                    'Access Review'
                )
            };
            IdentityPolicyDriftScanner.testPolicySourceChecks = new List<IdentityPolicyDriftScanner.PolicySourceCheck>{
                buildPolicySourceCheck(
                    'permission_model',
                    'Profile and permission set identity posture',
                    'Profile/PermissionSet',
                    'Partial',
                    1,
                    false,
                    'Profile or Permission Set grant coverage was partially limited for this scan. ' +
                    'ProfileReason=Profiles could not be queried safely, so Profile grant coverage remained limited for this scan.'
                ),
                buildPolicySourceCheck(
                    'auth_config',
                    'Auth Configurations',
                    'AuthConfig',
                    'Visible',
                    1,
                    true
                ),
                buildPolicySourceCheck(
                    'login_discovery',
                    'Login Discovery Methods',
                    'LoginDiscoveryMethod',
                    'No records',
                    0,
                    false
                ),
                buildPolicySourceCheck(
                    'saml_sso',
                    'SAML Single Sign-On Configurations',
                    'SamlSsoConfig',
                    'No records',
                    0,
                    false
                )
            };

            Test.startTest();
            IdentityPolicyDriftScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'identity.%'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(3, metricsByKey.size());
            System.assertEquals(
                4,
                metricsByKey.get('identity.policy_checked_count').NumberValue__c
            );
            System.assertEquals(
                'Low',
                metricsByKey.get('identity.policy_checked_count').Severity__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('identity.mfa_sensitive_permission_count')
                    .NumberValue__c
            );
            System.assertEquals(
                1,
                metricsByKey.get('identity.users_with_broad_login_risk_count')
                    .NumberValue__c
            );
            System.assertEquals(
                null,
                metricsByKey.get('identity.policy_drift_count')
            );

            Map<String, Security_Finding__c> findingsByPrefix = new Map<String, Security_Finding__c>();

            for (Security_Finding__c finding : [
                SELECT FindingKey__c, Evidence_Type__c, Evidence__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                findingsByPrefix.put(
                    finding.FindingKey__c.substringBefore(':'),
                    finding
                );
            }

            System.assertEquals(2, findingsByPrefix.size());
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                findingsByPrefix.get('identity.policy_visibility_limited')
                    .Evidence_Type__c
            );
            System.assert(
                findingsByPrefix.get('identity.policy_visibility_limited')
                    .Evidence__c.contains('GrantCoverageStatus=Partial')
            );
            System.assert(
                findingsByPrefix.get('identity.policy_visibility_limited')
                    .Evidence__c.contains(
                        'ProfileReason=Profiles could not be queried safely'
                    )
            );
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                findingsByPrefix.get('identity.broad_login_risk_review')
                    .Evidence_Type__c
            );
            System.assertEquals(
                null,
                findingsByPrefix.get('identity.sensitive_access_policy_drift')
            );

            List<Security_Scan_Detail__c> details = [
                SELECT
                    MetricKey__c,
                    SubjectName__c,
                    Status__c,
                    RiskLevel__c,
                    Application__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            Security_Scan_Detail__c permissionModelDetail = findDetail(
                details,
                'identity.policy_checked_count',
                'Profile and permission set identity posture'
            );
            System.assertEquals('Partial', permissionModelDetail.Status__c);
            System.assertEquals('Low', permissionModelDetail.RiskLevel__c);
            System.assert(
                permissionModelDetail.Application__c.contains(
                    'ProfileReason=Profiles could not be queried safely'
                )
            );
            System.assertEquals(
                0,
                countDetailsForMetric(details, 'identity.policy_drift_count')
            );
        }
    }

    @IsTest
    static void scanSuppressesFalseCleanMetricsWhenGrantCoverageIsUnavailable() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();

            IdentityPolicyDriftScanner.testPermissionGrantRecords = new List<IdentityPolicyDriftScanner.PermissionGrantRecord>();
            IdentityPolicyDriftScanner.testPolicySourceChecks = new List<IdentityPolicyDriftScanner.PolicySourceCheck>{
                buildPolicySourceCheck(
                    'permission_model',
                    'Profile and permission set identity posture',
                    'Profile/PermissionSet',
                    'Unavailable',
                    0,
                    false,
                    'Profile and Permission Set grant coverage were limited for this scan. ' +
                        'ProfileReason=Profiles could not be queried safely, so Profile grant coverage remained limited for this scan.; ' +
                        'PermissionSetReason=Permission Sets could not be queried safely, so Permission Set grant coverage remained limited for this scan.'
                ),
                buildPolicySourceCheck(
                    'auth_config',
                    'Auth Configurations',
                    'AuthConfig',
                    'Visible',
                    1,
                    true
                ),
                buildPolicySourceCheck(
                    'login_discovery',
                    'Login Discovery Methods',
                    'LoginDiscoveryMethod',
                    'No records',
                    0,
                    false
                ),
                buildPolicySourceCheck(
                    'saml_sso',
                    'SAML Single Sign-On Configurations',
                    'SamlSsoConfig',
                    'No records',
                    0,
                    false
                )
            };

            Test.startTest();
            IdentityPolicyDriftScanner.scan(scan.Id);
            Test.stopTest();

            Map<String, Security_Metric__c> metricsByKey = new Map<String, Security_Metric__c>();

            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c, Severity__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'identity.%'
                WITH USER_MODE
            ]) {
                metricsByKey.put(metric.MetricKey__c, metric);
            }

            System.assertEquals(1, metricsByKey.size());
            System.assertEquals(
                4,
                metricsByKey.get('identity.policy_checked_count').NumberValue__c
            );
            System.assertEquals(
                'Low',
                metricsByKey.get('identity.policy_checked_count').Severity__c
            );
            System.assertEquals(
                null,
                metricsByKey.get('identity.mfa_sensitive_permission_count')
            );
            System.assertEquals(
                null,
                metricsByKey.get('identity.users_with_broad_login_risk_count')
            );
            System.assertEquals(
                null,
                metricsByKey.get('identity.policy_drift_count')
            );

            Map<String, Security_Finding__c> findingsByPrefix = new Map<String, Security_Finding__c>();

            for (Security_Finding__c finding : [
                SELECT FindingKey__c, Evidence_Type__c, Evidence__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                findingsByPrefix.put(
                    finding.FindingKey__c.substringBefore(':'),
                    finding
                );
            }

            System.assertEquals(1, findingsByPrefix.size());
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                findingsByPrefix.get('identity.policy_visibility_limited')
                    .Evidence_Type__c
            );
            System.assert(
                findingsByPrefix.get('identity.policy_visibility_limited')
                    .Evidence__c.contains('GrantCoverageStatus=Unavailable')
            );
            System.assert(
                findingsByPrefix.get('identity.policy_visibility_limited')
                    .Evidence__c.contains(
                        'PermissionSetReason=Permission Sets could not be queried'
                    )
            );
            System.assertEquals(
                null,
                findingsByPrefix.get('identity.broad_login_risk_review')
            );
            System.assertEquals(
                null,
                findingsByPrefix.get('identity.sensitive_access_policy_drift')
            );

            List<Security_Scan_Detail__c> details = [
                SELECT MetricKey__c, SubjectName__c, Status__c, RiskLevel__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];

            Security_Scan_Detail__c permissionModelDetail = findDetail(
                details,
                'identity.policy_checked_count',
                'Profile and permission set identity posture'
            );
            System.assertEquals('Unavailable', permissionModelDetail.Status__c);
            System.assertEquals('Low', permissionModelDetail.RiskLevel__c);
            System.assertEquals(
                0,
                countDetailsForMetric(
                    details,
                    'identity.mfa_sensitive_permission_count'
                )
            );
            System.assertEquals(
                0,
                countDetailsForMetric(
                    details,
                    'identity.users_with_broad_login_risk_count'
                )
            );
            System.assertEquals(
                0,
                countDetailsForMetric(details, 'identity.policy_drift_count')
            );
        }
    }

    @IsTest
    static void scanExecutesNativeDiscoveryPathSafely() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            IdentityPolicyDriftScanner.testPermissionGrantRecords = null;
            IdentityPolicyDriftScanner.testPolicySourceChecks = null;
            IdentityPolicyDriftScanner.forceUnsupportedPolicySourcesForTest = new Set<String>();

            Test.startTest();
            IdentityPolicyDriftScanner.scan(scan.Id);
            Test.stopTest();

            List<Security_Metric__c> metrics = [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'identity.%'
                WITH USER_MODE
            ];

            System.assert(metrics.size() >= 1);
            System.assertNotEquals(
                null,
                getMetricValue(metrics, 'identity.policy_checked_count')
            );
        }
    }

    @IsTest
    static void scanUsesSafeFallbacksForMinimalPermissionGrantRows() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            IdentityPolicyDriftScanner.testPermissionGrantRecords = new List<IdentityPolicyDriftScanner.PermissionGrantRecord>{
                buildPermissionGrant(
                    null,
                    null,
                    true,
                    null,
                    null,
                    'Manage Users',
                    null,
                    null
                )
            };
            IdentityPolicyDriftScanner.testPolicySourceChecks = new List<IdentityPolicyDriftScanner.PolicySourceCheck>{
                buildPolicySourceCheck(
                    'permission_model',
                    'Profile and permission set identity posture',
                    'Profile/PermissionSet',
                    'Reviewed',
                    1,
                    false
                )
            };

            Test.startTest();
            IdentityPolicyDriftScanner.scan(scan.Id);
            Test.stopTest();

            Security_Scan_Detail__c grantDetail = [
                SELECT
                    SubjectName__c,
                    SubjectUsername__c,
                    Platform__c,
                    LoginType__c,
                    SourceObjectApiName__c,
                    SourceRecordName__c,
                    Evidence__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'identity.mfa_sensitive_permission_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals('Unknown user', grantDetail.SubjectName__c);
            System.assertEquals(
                'Unknown username',
                grantDetail.SubjectUsername__c
            );
            System.assertEquals('Profile source', grantDetail.Platform__c);
            System.assertEquals('Unknown source', grantDetail.LoginType__c);
            System.assertEquals('Profile', grantDetail.SourceObjectApiName__c);
            System.assertEquals(
                'Profile source',
                grantDetail.SourceRecordName__c
            );
            System.assert(
                grantDetail.Evidence__c.contains('UserType=Unknown user type')
            );
            System.assert(
                grantDetail.Evidence__c.contains('Source=Unknown source')
            );
            System.assert(!grantDetail.Evidence__c.contains('access_token'));
        }
    }

    @IsTest
    static void scanRecordsForcedUnsupportedPolicySourcesWithoutFalseClean() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan();
            IdentityPolicyDriftScanner.testPermissionGrantRecords = new List<IdentityPolicyDriftScanner.PermissionGrantRecord>();
            IdentityPolicyDriftScanner.testPolicySourceChecks = null;
            IdentityPolicyDriftScanner.forceUnsupportedPolicySourcesForTest = new Set<String>{
                'AuthConfig',
                'LoginDiscoveryMethod',
                'SamlSsoConfig'
            };

            try {
                Test.startTest();
                IdentityPolicyDriftScanner.scan(scan.Id);
                Test.stopTest();

                Security_Metric__c checkedMetric = [
                    SELECT NumberValue__c, Severity__c
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'identity.policy_checked_count'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(4, checkedMetric.NumberValue__c);
                System.assertEquals('Low', checkedMetric.Severity__c);

                Security_Finding__c visibilityFinding = [
                    SELECT Evidence_Type__c, Evidence__c
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'identity.policy_visibility_limited:%'
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    SecurityEvidenceType.INFERRED,
                    visibilityFinding.Evidence_Type__c
                );
                System.assert(
                    visibilityFinding.Evidence__c.contains(
                        'UnsupportedSources=3'
                    )
                );
                System.assert(
                    visibilityFinding.Evidence__c.contains(
                        'does not prove the presence or absence'
                    )
                );
                System.assert(
                    !visibilityFinding.Evidence__c.contains('access_token')
                );
            } finally {
                IdentityPolicyDriftScanner.forceUnsupportedPolicySourcesForTest = new Set<String>();
                IdentityPolicyDriftScanner.testPermissionGrantRecords = null;
            }
        }
    }

    @IsTest
    static void scanRejectsNullScanId() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Boolean exceptionThrown = false;

            Test.startTest();
            try {
                IdentityPolicyDriftScanner.scan(null);
            } catch (IdentityPolicyDriftScanner.IdentityPolicyDriftScannerException expectedException) {
                exceptionThrown = true;
            }
            Test.stopTest();

            System.assertEquals(true, exceptionThrown);
        }
    }

    private static Security_Scan__c createScan() {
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
        scan.SourceOrgId__c = UserInfo.getOrganizationId();
        scan.SourceOrgName__c = 'Test Org';
        scan.CorrelationId__c = 'IDENTITY-POLICY-DRIFT-TEST';
        scan.Summary__c = 'Identity policy drift scan test.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static IdentityPolicyDriftScanner.PermissionGrantRecord buildPermissionGrant(
        String name,
        String username,
        Boolean isActive,
        String userType,
        String profileName,
        String permissionName,
        String permissionSource,
        String permissionSetName
    ) {
        IdentityPolicyDriftScanner.PermissionGrantRecord record = new IdentityPolicyDriftScanner.PermissionGrantRecord();
        record.name = name;
        record.username = username;
        record.isActive = isActive;
        record.userType = userType;
        record.profileName = profileName;
        record.lastLoginDate = System.now().addDays(-5);
        record.permissionName = permissionName;
        record.permissionSource = permissionSource;
        record.permissionSetName = permissionSetName;
        record.broadLoginRisk = true;
        record.mfaSensitive = true;
        return record;
    }

    private static IdentityPolicyDriftScanner.PolicySourceCheck buildPolicySourceCheck(
        String sourceKey,
        String sourceLabel,
        String sourceObjectApiName,
        String status,
        Integer recordCount,
        Boolean visiblePolicyArtefacts
    ) {
        return buildPolicySourceCheck(
            sourceKey,
            sourceLabel,
            sourceObjectApiName,
            status,
            recordCount,
            visiblePolicyArtefacts,
            'Test source check.'
        );
    }

    private static IdentityPolicyDriftScanner.PolicySourceCheck buildPolicySourceCheck(
        String sourceKey,
        String sourceLabel,
        String sourceObjectApiName,
        String status,
        Integer recordCount,
        Boolean visiblePolicyArtefacts,
        String notes
    ) {
        IdentityPolicyDriftScanner.PolicySourceCheck check = new IdentityPolicyDriftScanner.PolicySourceCheck();
        check.sourceKey = sourceKey;
        check.sourceLabel = sourceLabel;
        check.sourceObjectApiName = sourceObjectApiName;
        check.status = status;
        check.recordCount = recordCount;
        check.visiblePolicyArtefacts = visiblePolicyArtefacts;
        check.notes = notes;
        return check;
    }

    private static Id getScanSourceOrgId(Id scanId) {
        return [
            SELECT Source_Org__c
            FROM Security_Scan__c
            WHERE Id = :scanId
            WITH USER_MODE
            LIMIT 1
        ]
        .Source_Org__c;
    }

    private static Integer countDetailsForMetric(
        List<Security_Scan_Detail__c> detailRows,
        String metricKey
    ) {
        Integer detailCount = 0;

        for (Security_Scan_Detail__c detail : detailRows) {
            if (detail.MetricKey__c == metricKey) {
                detailCount++;
            }
        }

        return detailCount;
    }

    private static Security_Scan_Detail__c findDetail(
        List<Security_Scan_Detail__c> detailRows,
        String metricKey,
        String subjectName
    ) {
        for (Security_Scan_Detail__c detail : detailRows) {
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

    private static Security_Scan_Detail__c findDetail(
        List<Security_Scan_Detail__c> detailRows,
        String metricKey,
        String subjectName,
        String apiType
    ) {
        for (Security_Scan_Detail__c detail : detailRows) {
            if (
                detail.MetricKey__c == metricKey &&
                detail.SubjectName__c == subjectName &&
                detail.ApiType__c == apiType
            ) {
                return detail;
            }
        }

        System.assert(
            false,
            'Expected detail row was not found for ' +
                metricKey +
                ' / ' +
                subjectName +
                ' / ' +
                apiType
        );
        return null;
    }

    private static Decimal getMetricValue(
        List<Security_Metric__c> metrics,
        String metricKey
    ) {
        for (Security_Metric__c metric : metrics) {
            if (metric.MetricKey__c == metricKey) {
                return metric.NumberValue__c;
            }
        }

        return null;
    }
    @IsTest
    static void queryRowAllowancesUseTruthfulSentinelsAndExactProfileNeed() {
        // 600 policy rows + 21 downstream rows are upper bounds, not expected
        // runtime counts. User also reserves one PS and one PSA probe.
        System.assertEquals(0, IdentityPolicyDriftScanner.activeUserAllowance(624));
        System.assertEquals(1, IdentityPolicyDriftScanner.activeUserAllowance(626));
        System.assertEquals(2, IdentityPolicyDriftScanner.activeUserAllowance(628));
        System.assertEquals(0, IdentityPolicyDriftScanner.permissionSetAllowance(623));
        System.assertEquals(1, IdentityPolicyDriftScanner.permissionSetAllowance(624));
        System.assertEquals(0, IdentityPolicyDriftScanner.assignmentAllowance(622));
        System.assertEquals(1, IdentityPolicyDriftScanner.assignmentAllowance(623));
        System.assertEquals(50000, IdentityPolicyDriftScanner.activeUserAllowance(200000));

        for (Integer allowance : new List<Integer>{ 1, 2, 200 }) {
            System.assertEquals(false,
                IdentityPolicyDriftScanner.hasSentinel(allowance, allowance),
                'Exactly N rows must be complete for User, PermissionSet and PSA.');
            System.assertEquals(true,
                IdentityPolicyDriftScanner.hasSentinel(allowance + 1, allowance),
                'N+1 must prove capacity truncation for each source.');
        }
        System.assertEquals(true,
            IdentityPolicyDriftScanner.hasExactProfileHeadroom(625, 2));
        System.assertEquals(false,
            IdentityPolicyDriftScanner.hasExactProfileHeadroom(624, 2));
    }

    @IsTest
    static void constrainedQueryRowHeadroomDefersIdentitySourcesWithoutGrantZero() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('idqrows');
        System.runAs(admin) {
            Security_Scan__c scan = createScan();
            IdentityPolicyDriftScanner.testPermissionGrantRecords = new List<IdentityPolicyDriftScanner.PermissionGrantRecord>{
                buildPermissionGrant('Fixture User', 'fixture@example.test', true,
                    'Standard', 'System Administrator', 'Manage Users', 'Profile', null)
            };
            IdentityPolicyDriftScanner.testPolicySourceChecks = new List<IdentityPolicyDriftScanner.PolicySourceCheck>{
                buildPolicySourceCheck('permission_model', 'Permission model',
                    'Profile/PermissionSet', 'Reviewed', 1, false)
            };
            IdentityPolicyDriftScanner.remainingQueryRowsOverride = 22;
            try {
                IdentityPolicyDriftScanner.scan(scan.Id);
                System.assertEquals('capacity_truncated',
                    IdentityPolicyDriftScanner.getSourceEvidenceReasonForCurrentScan());
            } finally {
                IdentityPolicyDriftScanner.remainingQueryRowsOverride = null;
                IdentityPolicyDriftScanner.testPermissionGrantRecords = null;
                IdentityPolicyDriftScanner.testPolicySourceChecks = null;
            }

            Security_Metric__c policyCount = [
                SELECT NumberValue__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'identity.policy_checked_count'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(4, policyCount.NumberValue__c);
            System.assertEquals(0, [
                SELECT COUNT() FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id
                    AND MetricKey__c IN (
                        'identity.mfa_sensitive_permission_count',
                        'identity.users_with_broad_login_risk_count',
                        'identity.policy_drift_count')
                WITH USER_MODE
            ], 'Unavailable grant coverage must not persist authoritative zero.');
            List<Security_Scan_Detail__c> checks = [
                SELECT Status__c, Count__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                    AND DetailType__c = 'Identity Policy Check'
                WITH USER_MODE
            ];
            System.assertEquals(4, checks.size());
            for (Security_Scan_Detail__c check : checks) {
                System.assertEquals('Unavailable', check.Status__c);
                System.assertEquals(0, check.Count__c);
            }
        }
    }

    @IsTest
    static void zeroQueryRowHeadroomSkipsHeaderAndEvidenceWrites() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('idzero');
        System.runAs(admin) {
            Security_Scan__c scan = createScan();
            IdentityPolicyDriftScanner.remainingQueryRowsOverride = 0;
            try {
                IdentityPolicyDriftScanner.scan(scan.Id);
                System.assertEquals('capacity_truncated',
                    IdentityPolicyDriftScanner.getSourceEvidenceReasonForCurrentScan());
            } finally {
                IdentityPolicyDriftScanner.remainingQueryRowsOverride = null;
            }
            System.assertEquals(0, [
                SELECT COUNT() FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'identity.%'
                WITH USER_MODE
            ]);
            System.assertEquals(0, [
                SELECT COUNT() FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                    AND MetricKey__c LIKE 'identity.%'
                WITH USER_MODE
            ]);
        }
    }

    @IsTest
    static void remainingRowSequenceConsumesAndClampsWithoutFallback() {
        clearIdentityRowTestSeams();
        try {
            IdentityPolicyDriftScanner.remainingQueryRowsOverride = 99;
            IdentityPolicyDriftScanner.testRemainingQueryRowsSequence =
                new List<Integer>{ 7, 3, null, -5 };
            IdentityPolicyDriftScanner.testRemainingQueryRowsSequenceIndex = 0;
            System.assertEquals(7, IdentityPolicyDriftScanner.remainingQueryRows());
            System.assertEquals(3, IdentityPolicyDriftScanner.remainingQueryRows());
            System.assertEquals(0, IdentityPolicyDriftScanner.remainingQueryRows());
            System.assertEquals(0, IdentityPolicyDriftScanner.remainingQueryRows());
            System.assertEquals(0, IdentityPolicyDriftScanner.remainingQueryRows(),
                'An exhausted sequence must not use the old override.');
            System.assertEquals(5,
                IdentityPolicyDriftScanner.testRemainingQueryRowsSequenceIndex);

            IdentityPolicyDriftScanner.testRemainingQueryRowsSequence = null;
            System.assertEquals(99, IdentityPolicyDriftScanner.remainingQueryRows());
            IdentityPolicyDriftScanner.remainingQueryRowsOverride = null;
            Integer liveRemaining = Math.max(0,
                Limits.getLimitQueryRows() - Limits.getQueryRows());
            System.assertEquals(liveRemaining,
                IdentityPolicyDriftScanner.remainingQueryRows());
        } finally {
            clearIdentityRowTestSeams();
        }
    }

    @IsTest
    static void remainingRowSequenceResetsAtEveryScanStart() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('idqreset');
        System.runAs(admin) {
            Security_Scan__c scan = createScan();
            clearIdentityRowTestSeams();
            try {
                IdentityPolicyDriftScanner.testRemainingQueryRowsSequence =
                    new List<Integer>{ 0 };
                IdentityPolicyDriftScanner.testRemainingQueryRowsSequenceIndex = 7;
                IdentityPolicyDriftScanner.remainingQueryRowsOverride = 10000;
                IdentityPolicyDriftScanner.scan(scan.Id);
                System.assertEquals(1,
                    IdentityPolicyDriftScanner.testRemainingQueryRowsSequenceIndex);
                System.assertEquals('capacity_truncated',
                    IdentityPolicyDriftScanner.getSourceEvidenceReasonForCurrentScan());
                IdentityPolicyDriftScanner.scan(scan.Id);
                System.assertEquals(1,
                    IdentityPolicyDriftScanner.testRemainingQueryRowsSequenceIndex);
            } finally {
                clearIdentityRowTestSeams();
            }
        }
    }

    @IsTest
    static void activeUserExactCountReachesProfileStage() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('idquexact');
        System.runAs(admin) {
            Security_Scan__c scan = createScan();
            Integer userCount = activeUsersForIdentityBoundary().size();
            System.assert(userCount >= 2);
            try {
                // Header, exact User allowance, then a deliberate Profile blocker.
                scanWithIdentityRowSequence(scan.Id,
                    new List<Integer>{ 50000, 624 + 2 * userCount, 0 });
                assertIdentityRealPathOutput(scan.Id, 3, 'Unavailable', true);
            } finally {
                clearIdentityRowTestSeams();
            }
        }
    }

    @IsTest
    static void activeUserNPlusOneFailsClosed() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('idquprobe');
        System.runAs(admin) {
            Security_Scan__c scan = createScan();
            Integer userCount = activeUsersForIdentityBoundary().size();
            System.assert(userCount >= 2);
            try {
                scanWithIdentityRowSequence(scan.Id,
                    new List<Integer>{ 50000, 624 + 2 * (userCount - 1) });
                assertIdentityRealPathOutput(scan.Id, 2, 'Unavailable', true);
            } finally {
                clearIdentityRowTestSeams();
            }
        }
    }

    @IsTest
    static void profileExactNeededHeadroomBlockerFailsClosed() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('idqprofile');
        System.runAs(admin) {
            Security_Scan__c scan = createScan();
            Set<Id> profileIds = new Set<Id>();
            for (User activeUser : activeUsersForIdentityBoundary()) {
                profileIds.add(activeUser.ProfileId);
            }
            System.assert(!profileIds.isEmpty());
            try {
                scanWithIdentityRowSequence(scan.Id,
                    new List<Integer>{ 50000, 50000, 622 + profileIds.size() });
                assertIdentityRealPathOutput(scan.Id, 3, 'Unavailable', true);
                Security_Scan_Detail__c permissionModel = permissionModelDetail(scan.Id);
                System.assert(permissionModel.Application__c.contains('ProfileReason='));
                System.assert(permissionModel.Application__c.contains('query-row capacity'));
            } finally {
                clearIdentityRowTestSeams();
            }
        }
    }

    @IsTest
    static void permissionSetExactCountAndProfileComplete() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('idqpsexact');
        createIdentityGrantPermissionSets(admin.Id);
        System.runAs(admin) {
            Security_Scan__c scan = createScan();
            Integer permissionSetCount = matchingIdentityPermissionSetCount();
            System.assert(permissionSetCount >= 2);
            try {
                scanWithIdentityRowSequence(scan.Id, new List<Integer>{
                    50000, 50000, 50000, 623 + permissionSetCount,
                    50000, 50000, 50000, 50000
                });
                assertIdentityRealPathOutput(scan.Id, 8, null, false);
            } finally {
                clearIdentityRowTestSeams();
            }
        }
    }

    @IsTest
    static void permissionSetNPlusOneFailsClosed() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('idqpsprobe');
        createIdentityGrantPermissionSets(admin.Id);
        System.runAs(admin) {
            Security_Scan__c scan = createScan();
            Integer permissionSetCount = matchingIdentityPermissionSetCount();
            System.assert(permissionSetCount >= 2);
            try {
                scanWithIdentityRowSequence(scan.Id, new List<Integer>{
                    50000, 50000, 50000, 623 + permissionSetCount - 1
                });
                assertIdentityRealPathOutput(scan.Id, 4, 'Unavailable', true);
            } finally {
                clearIdentityRowTestSeams();
            }
        }
    }

    @IsTest
    static void permissionSetAssignmentExactCountCompletes() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('idqpsaexact');
        createIdentityGrantPermissionSets(admin.Id);
        System.runAs(admin) {
            Security_Scan__c scan = createScan();
            Integer assignmentCount = matchingIdentityAssignmentCount();
            System.assert(assignmentCount >= 2);
            try {
                scanWithIdentityRowSequence(scan.Id, new List<Integer>{
                    50000, 50000, 50000, 50000, 622 + assignmentCount,
                    50000, 50000, 50000
                });
                assertIdentityRealPathOutput(scan.Id, 8, null, false);
            } finally {
                clearIdentityRowTestSeams();
            }
        }
    }

    @IsTest
    static void permissionSetAssignmentNPlusOneFailsClosed() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('idqpsaprobe');
        createIdentityGrantPermissionSets(admin.Id);
        System.runAs(admin) {
            Security_Scan__c scan = createScan();
            Integer assignmentCount = matchingIdentityAssignmentCount();
            System.assert(assignmentCount >= 2);
            try {
                scanWithIdentityRowSequence(scan.Id, new List<Integer>{
                    50000, 50000, 50000, 50000, 622 + assignmentCount - 1
                });
                assertIdentityRealPathOutput(scan.Id, 5, 'Unavailable', true);
            } finally {
                clearIdentityRowTestSeams();
            }
        }
    }

    private static void scanWithIdentityRowSequence(Id scanId, List<Integer> rows) {
        clearIdentityRowTestSeams();
        IdentityPolicyDriftScanner.testRemainingQueryRowsSequence = rows;
        Test.startTest();
        IdentityPolicyDriftScanner.scan(scanId);
        Test.stopTest();
    }

    private static void assertIdentityRealPathOutput(
        Id scanId, Integer expectedChecks, String expectedStatus,
        Boolean expectedTruncation
    ) {
        System.assertEquals(expectedChecks,
            IdentityPolicyDriftScanner.testRemainingQueryRowsSequenceIndex,
            'The real scan must reach the intended query stage.');
        System.assertEquals(expectedTruncation ? 'capacity_truncated' : null,
            IdentityPolicyDriftScanner.getSourceEvidenceReasonForCurrentScan());
        String actualStatus = permissionModelDetail(scanId).Status__c;
        if (expectedStatus == null) {
            System.assert(new Set<String>{ 'Reviewed', 'Partial' }.contains(actualStatus),
                'Exact-count output must remain usable, not Unavailable.');
        } else {
            System.assertEquals(expectedStatus, actualStatus);
        }
        Security_Metric__c policyCount = [
            SELECT NumberValue__c FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId
                AND MetricKey__c = 'identity.policy_checked_count'
            WITH USER_MODE LIMIT 1
        ];
        System.assertEquals(4, policyCount.NumberValue__c,
            'The four policy-source checks retain their existing count.');
        Integer grantMetricCount = [
            SELECT COUNT() FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId
                AND MetricKey__c IN (
                    'identity.mfa_sensitive_permission_count',
                    'identity.users_with_broad_login_risk_count',
                    'identity.policy_drift_count')
            WITH USER_MODE
        ];
        if (expectedTruncation) {
            System.assertEquals(0, grantMetricCount,
                'Incomplete grants must not become authoritative zero metrics.');
            System.assertEquals(0, [
                SELECT COUNT() FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scanId
                    AND MetricKey__c IN (
                        'identity.mfa_sensitive_permission_count',
                        'identity.users_with_broad_login_risk_count',
                        'identity.policy_drift_count')
                WITH USER_MODE
            ], 'Partial grant details must be discarded.');
        } else if (expectedStatus == null && actualStatus == 'Partial') {
            List<Security_Metric__c> retainedGrantMetrics = [
                SELECT MetricKey__c FROM Security_Metric__c
                WHERE SecurityScan__c = :scanId
                    AND MetricKey__c IN (
                        'identity.mfa_sensitive_permission_count',
                        'identity.users_with_broad_login_risk_count',
                        'identity.policy_drift_count')
                WITH USER_MODE
            ];
            Set<String> retainedGrantMetricKeys = new Set<String>();
            for (Security_Metric__c metric : retainedGrantMetrics) {
                retainedGrantMetricKeys.add(metric.MetricKey__c);
            }
            System.assert(new Set<Integer>{ 2, 3 }.contains(grantMetricCount),
                'Partial grant coverage retains two or three grant metrics.');
            System.assert(retainedGrantMetricKeys.contains(
                'identity.mfa_sensitive_permission_count'),
                'Partial grant coverage must retain the MFA-sensitive permission metric.');
            System.assert(retainedGrantMetricKeys.contains(
                'identity.users_with_broad_login_risk_count'),
                'Partial grant coverage must retain the broad-login-risk metric.');
        } else {
            System.assertEquals(3, grantMetricCount,
                'Complete discovery retains the three grant metrics.');
        }
    }

    private static Security_Scan_Detail__c permissionModelDetail(Id scanId) {
        return [
            SELECT Status__c, Application__c FROM Security_Scan_Detail__c
            WHERE SecurityScan__c = :scanId
                AND DetailType__c = 'Identity Policy Check'
                AND SourceObjectApiName__c = 'Profile/PermissionSet'
            WITH USER_MODE LIMIT 1
        ];
    }

    private static List<User> activeUsersForIdentityBoundary() {
        return [
            SELECT Id, ProfileId FROM User WHERE IsActive = TRUE WITH USER_MODE
        ];
    }

    private static void createIdentityGrantPermissionSets(Id assigneeId) {
        System.runAs(new User(Id = UserInfo.getUserId())) {
            List<PermissionSet> permissionSets = new List<PermissionSet>{
                new PermissionSet(Name = 'IDQ_Grant_One', Label = 'IDQ Grant One',
                    PermissionsViewAllUsers = true),
                new PermissionSet(Name = 'IDQ_Grant_Two', Label = 'IDQ Grant Two',
                    PermissionsViewAllUsers = true)
            };
            insert permissionSets;
            insert new List<PermissionSetAssignment>{
                new PermissionSetAssignment(AssigneeId = assigneeId,
                    PermissionSetId = permissionSets[0].Id),
                new PermissionSetAssignment(AssigneeId = assigneeId,
                    PermissionSetId = permissionSets[1].Id)
            };
        }
    }

    private static Integer matchingIdentityPermissionSetCount() {
        return [
            SELECT COUNT() FROM PermissionSet
            WHERE IsOwnedByProfile = false WITH USER_MODE
        ];
    }

    private static Integer matchingIdentityAssignmentCount() {
        Map<String, Schema.SObjectField> fields = PermissionSet.SObjectType
            .getDescribe().fields.getMap();
        List<String> sensitiveFields = new List<String>{
            'PermissionsManageUsers', 'PermissionsResetPasswords',
            'PermissionsManageProfilesPermissionsets', 'PermissionsViewAllUsers',
            'PermissionsModifyAllData', 'PermissionsManageLoginAccessPolicies'
        };
        List<String> selectedFields = new List<String>{ 'Id' };
        for (String fieldName : sensitiveFields) {
            if (fields.containsKey(fieldName)) {
                selectedFields.add(fieldName);
            }
        }
        Set<Id> grantBearingIds = new Set<Id>();
        for (SObject permissionSetRow : Database.query(
            'SELECT ' + String.join(selectedFields, ', ') +
            ' FROM PermissionSet WHERE IsOwnedByProfile = false WITH USER_MODE'
        )) {
            for (String fieldName : selectedFields) {
                if (fieldName != 'Id' &&
                    (Boolean) permissionSetRow.get(fieldName) == true) {
                    grantBearingIds.add((Id) permissionSetRow.get('Id'));
                    break;
                }
            }
        }
        Set<Id> activeUserIds = new Set<Id>();
        for (User activeUser : activeUsersForIdentityBoundary()) {
            activeUserIds.add(activeUser.Id);
        }
        return [
            SELECT COUNT() FROM PermissionSetAssignment
            WHERE AssigneeId IN :activeUserIds
                AND PermissionSetId IN :grantBearingIds
            WITH USER_MODE
        ];
    }

    private static void clearIdentityRowTestSeams() {
        IdentityPolicyDriftScanner.testRemainingQueryRowsSequence = null;
        IdentityPolicyDriftScanner.testRemainingQueryRowsSequenceIndex = null;
        IdentityPolicyDriftScanner.remainingQueryRowsOverride = null;
        IdentityPolicyDriftScanner.testPermissionGrantRecords = null;
        IdentityPolicyDriftScanner.testPolicySourceChecks = null;
        IdentityPolicyDriftScanner.forceUnsupportedPolicySourcesForTest =
            new Set<String>();
    }

    @IsTest
    static void aggregateFindingKeyIsStableAcrossScanDates() {
        System.assertEquals(
            IdentityPolicyDriftScanner.buildAggregateFindingKey('identity_policy.drift', Date.newInstance(2026, 9, 28)),
            IdentityPolicyDriftScanner.buildAggregateFindingKey('identity_policy.drift', Date.newInstance(2026, 9, 29))
        );
    }

}
