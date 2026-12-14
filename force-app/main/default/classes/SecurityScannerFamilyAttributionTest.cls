@IsTest
private class SecurityScannerFamilyAttributionTest {
    private static final Datetime REGISTRY_LOADED_AT = Datetime.newInstanceGmt(
        2026,
        7,
        28,
        12,
        0,
        0
    );

    private class AttributionCase {
        String expectedFamilyKey;
        String findingKey;
        String sourceObject;
        String category;

        AttributionCase(
            String expectedFamilyKey,
            String findingKey,
            String sourceObject,
            String category
        ) {
            this.expectedFamilyKey = expectedFamilyKey;
            this.findingKey = findingKey;
            this.sourceObject = sourceObject;
            this.category = category;
        }
    }

    @IsTest
    static void resolveCoversRequiredFamiliesAndPrecedence() {
        List<AttributionCase> cases = new List<AttributionCase>{
            new AttributionCase(
                'permission_set_licences',
                'permission_set_licences.low_available_count:001',
                'Other',
                'Other'
            ),
            new AttributionCase(
                'permission_set_licences',
                'permission.high_risk_assignment:licence',
                'PermissionSetLicenseAssign',
                'Permission Set'
            ),
            new AttributionCase(
                'permission_risk',
                'permissionrisk.high:001',
                'PermissionSet',
                'Permission Set'
            ),
            new AttributionCase(
                'permission_risk',
                'permission.high_risk_assignment:001',
                'PermissionSet',
                'Permission Set'
            ),
            new AttributionCase(
                'api_access',
                'apiaccess.api_enabled_user:001',
                'User',
                'User'
            ),
            new AttributionCase(
                'external_endpoints',
                'externalendpoints.unmanaged:001',
                'ExternalEndpoint',
                'Integration'
            ),
            new AttributionCase(
                'setup_audit',
                'setupaudit.sensitive_change:001',
                'SetupAuditTrail',
                'Permission Set'
            ),
            new AttributionCase(
                'data_exfiltration',
                'dataexfiltration.profile_source:001',
                'Profile',
                'Permission Set'
            ),
            new AttributionCase(
                'package_licences',
                'packagelicences.assigned:001',
                'PackageLicense',
                'Other'
            )
        };

        for (AttributionCase expected : cases) {
            System.assertEquals(
                expected.expectedFamilyKey,
                SecurityScannerFamilyAttributionService.resolve(
                    buildFinding(
                        expected.findingKey,
                        expected.sourceObject,
                        expected.category
                    )
                ),
                'Unexpected attribution for ' + expected.findingKey
            );
        }
    }

    @IsTest
    static void resolvePreservesSetupDataAndLicenceRiskPrecedence() {
        System.assertEquals(
            'setup_audit',
            SecurityScannerFamilyAttributionService.resolve(
                buildFinding(
                    'setupaudit.change',
                    'PermissionSetLicenseAssign',
                    'Permission Set'
                )
            )
        );
        System.assertEquals(
            'data_exfiltration',
            SecurityScannerFamilyAttributionService.resolve(
                buildFinding(
                    'data_exfiltration.users_with_view_all_data_count',
                    'PermissionSetLicenseAssign',
                    'Permission Set'
                )
            )
        );
        System.assertEquals(
            'permission_set_licences',
            SecurityScannerFamilyAttributionService.resolve(
                buildFinding(
                    'permission_set_licences.assignment_count_coverage_limited',
                    'PermissionSetLicenseAssign',
                    'Permission Set'
                )
            )
        );
    }

    @IsTest
    static void resolvePermissionRiskWithoutBroadPermissionCatchAll() {
        System.assertEquals(
            null,
            SecurityScannerFamilyAttributionService.resolve(
                buildFinding('permission_analysis.x', 'User', 'User')
            )
        );
        System.assertEquals(
            'permission_risk',
            SecurityScannerFamilyAttributionService.resolve(
                buildFinding(
                    'permissionrisk.high:ordinary',
                    'CustomThing__c',
                    'Other'
                )
            )
        );
        System.assertEquals(
            'permission_risk',
            SecurityScannerFamilyAttributionService.resolve(
                buildFinding(
                    'permission.high_risk_assignment:retained-signals',
                    'PermissionSet',
                    'Permission Set'
                )
            )
        );
    }

    @IsTest
    static void resolveHandlesNullUnknownAndBulkInput() {
        System.assertEquals(
            null,
            SecurityScannerFamilyAttributionService.resolve(null)
        );
        System.assertEquals(
            null,
            SecurityScannerFamilyAttributionService.resolve(
                buildFinding(
                    'miscellaneous.review:001',
                    'CustomThing__c',
                    'Other'
                )
            )
        );
        System.assertEquals(
            0,
            SecurityScannerFamilyAttributionService.resolveAll(null).size()
        );

        List<Security_Finding__c> findings = new List<Security_Finding__c>();
        List<String> expectedFamilyKeys = new List<String>();
        for (Integer index = 0; index < 200; index++) {
            Boolean apiAccess = Math.mod(index, 2) == 0;
            findings.add(
                buildFinding(
                    apiAccess
                        ? 'apiaccess.api_enabled_user:' + index
                        : 'externalendpoints.unmanaged:' + index,
                    apiAccess ? 'User' : 'ExternalEndpoint',
                    apiAccess ? 'User' : 'Integration'
                )
            );
            expectedFamilyKeys.add(
                apiAccess ? 'api_access' : 'external_endpoints'
            );
        }
        findings.add(null);
        expectedFamilyKeys.add(null);
        findings.add(
            buildFinding('miscellaneous.review:bulk', 'CustomThing__c', 'Other')
        );
        expectedFamilyKeys.add(null);

        System.assertEquals(
            expectedFamilyKeys,
            SecurityScannerFamilyAttributionService.resolveAll(findings)
        );
    }

    @IsTest
    static void resolveDetailUsesCanonicalPrecedenceAndSharedNormalisation() {
        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>{
            buildDetail(
                'detail-precedence-api',
                'api_access.user',
                'PermissionSet',
                'Permission Set'
            ),
            buildDetail(
                'detail-precedence-setup',
                'setup_audit.permission_change',
                'PermissionSetLicenseAssign',
                'Permission Set'
            ),
            buildDetail(
                'detail-precedence-data',
                'data_exfiltration.view_all_data',
                'PermissionSetLicenseAssign',
                'Permission Set'
            ),
            buildDetail(
                'detail-precedence-licence',
                'permission_set_licences.assignment_count',
                'PermissionSetLicenseAssign',
                'Permission Set'
            ),
            buildDetail(
                'detail-precedence-risk',
                'permission_risk.high_risk_grant',
                'PermissionSet',
                'Permission Set'
            ),
            buildDetail(
                'detail-precedence-package',
                'package_licences.assigned',
                'PackageLicense',
                'Package'
            ),
            buildDetail(
                'detail-user-security',
                'users.active_count',
                'User',
                'Active User'
            ),
            buildDetail(
                'detail-login-history',
                'logins.users_with_failed_login_count',
                'LoginHistory',
                'Failed Login User'
            ),
            buildDetail(
                'detail-unknown',
                'miscellaneous.review',
                'CustomThing__c',
                'Other'
            )
        };

        System.assertEquals(
            new List<String>{
                'api_access',
                'setup_audit',
                'data_exfiltration',
                'permission_set_licences',
                'permission_risk',
                'package_licences',
                'user_security',
                'login_history',
                null
            },
            SecurityScannerFamilyAttributionService.resolveAllDetails(details)
        );
        System.assertEquals(
            null,
            SecurityScannerFamilyAttributionService.resolveDetail(null)
        );
        System.assertEquals(
            0,
            SecurityScannerFamilyAttributionService.resolveAllDetails(null)
                .size()
        );
    }

    @IsTest
    static void detailTriggerPersistsCanonicalKeysBeforeFuzzyFragments() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'attrcan'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = buildRegistry();
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Security_Scan__c scan = buildStampedScan(registry);
            SecurityObservatoryTestAccess.insertScan(scan);

            List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>{
                buildDetail(
                    'canonical-api',
                    'api_access.user_review',
                    'NamedCredential',
                    'Named Credential'
                ),
                buildDetail(
                    'canonical-external-named',
                    'external_endpoints.named_credentials_count',
                    'NamedCredential',
                    'Named Credential'
                ),
                buildDetail(
                    'canonical-external-site',
                    'external_endpoints.remote_site_review',
                    'RemoteSiteSetting',
                    'Site Exposure'
                ),
                buildDetail(
                    'canonical-setup',
                    'setup_audit.permission_change',
                    'PermissionSetLicenseAssign',
                    'Permission Set'
                ),
                buildDetail(
                    'canonical-data',
                    'data_exfiltration.view_all_data',
                    'PermissionSetLicenseAssign',
                    'Permission Set'
                ),
                buildDetail(
                    'canonical-psl',
                    'permission_set_licences.assignment_count',
                    'CustomThing__c',
                    'Profile'
                ),
                buildDetail(
                    'canonical-risk',
                    'permissionrisk.high_risk_grant',
                    'CustomThing__c',
                    'Named Credential'
                ),
                buildDetail(
                    'canonical-package',
                    'package_licences.assigned',
                    'Site',
                    'Site Exposure'
                ),
                buildDetail(
                    'genuine-named-credential',
                    'credential.inventory',
                    'NamedCredential',
                    'Credential'
                ),
                buildDetail(
                    'genuine-site-exposure',
                    'site.public_guest',
                    'Site',
                    'Site Exposure'
                ),
                buildDetail(
                    'unrelated-permission-fragment',
                    'permission.analysis',
                    'CustomThing__c',
                    'Other'
                ),
                buildDetail(
                    'preserved-canonical-attribution',
                    'external_endpoints.changed',
                    'ExternalEndpoint',
                    'Integration'
                )
            };
            details[0].Section__c = 'Named Credentials';
            details[1].Section__c = 'Named Credentials';
            details[2].Section__c = 'Sites and Remote Site Settings';
            details[5].Section__c = 'Profiles';
            details[6].Section__c = 'Named Credentials';
            details[7].Section__c = 'Sites';
            details[11].ScannerFamilyKey__c = 'package_licences';
            for (Integer index = 0; index < details.size(); index++) {
                details[index].SecurityScan__c = scan.Id;
                details[index].SubjectName__c =
                    'Canonical affected item ' + index;
                details[index]
                    .Evidence__c = 'Sanitised canonical attribution evidence.';
                details[index].SensitiveDataRedacted__c = true;
                details[index].RetainUntil__c = scan.RetainUntil__c;
            }

            SecurityObservatoryTestAccess.insertDetails(details);

            Map<String, String> familyByDetailKey = new Map<String, String>();
            for (Security_Scan_Detail__c retained : [
                SELECT DetailKey__c, ScannerFamilyKey__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                ORDER BY DetailKey__c
            ]) {
                familyByDetailKey.put(
                    retained.DetailKey__c,
                    retained.ScannerFamilyKey__c
                );
            }

            System.assertEquals(
                'api_access',
                familyByDetailKey.get('canonical-api')
            );
            System.assertEquals(
                'external_endpoints',
                familyByDetailKey.get('canonical-external-named')
            );
            System.assertEquals(
                'external_endpoints',
                familyByDetailKey.get('canonical-external-site')
            );
            System.assertEquals(
                'setup_audit',
                familyByDetailKey.get('canonical-setup')
            );
            System.assertEquals(
                'data_exfiltration',
                familyByDetailKey.get('canonical-data')
            );
            System.assertEquals(
                'permission_set_licences',
                familyByDetailKey.get('canonical-psl')
            );
            System.assertEquals(
                'permission_risk',
                familyByDetailKey.get('canonical-risk')
            );
            System.assertEquals(
                'package_licences',
                familyByDetailKey.get('canonical-package')
            );
            System.assertEquals(
                'named_credentials',
                familyByDetailKey.get('genuine-named-credential')
            );
            System.assertEquals(
                'site_exposure',
                familyByDetailKey.get('genuine-site-exposure')
            );
            System.assertEquals(
                null,
                familyByDetailKey.get('unrelated-permission-fragment'),
                'A broad permission prefix must not classify unrelated evidence.'
            );
            System.assertEquals(
                'package_licences',
                familyByDetailKey.get('preserved-canonical-attribution'),
                'Already-populated retained attribution must remain immutable.'
            );
        }
    }

    @IsTest
    static void bookkeepingDetailTypesAreNotAutoAttributed() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'attrbkp'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = buildRegistry();
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Security_Scan__c scan = buildStampedScan(registry);
            SecurityObservatoryTestAccess.insertScan(scan);

            List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>{
                buildDetail(
                    'bookkeeping-outcome-blank',
                    'permission_risk.outcome',
                    'PermissionSet',
                    SecurityScannerFamilyAttributionService.BOOKKEEPING_DETAIL_TYPE_SBS_CONTROL_OUTCOME
                ),
                buildDetail(
                    'bookkeeping-family-status-blank',
                    'api_access.family_status',
                    'User',
                    SecurityScannerFamilyAttributionService.BOOKKEEPING_DETAIL_TYPE_SCANNER_FAMILY_STATUS
                ),
                buildDetail(
                    'genuine-scanner-detail',
                    'external_endpoints.remote_site_review',
                    'RemoteSiteSetting',
                    'Remote Site Evidence'
                ),
                buildDetail(
                    'bookkeeping-outcome-preserved',
                    'permission_risk.outcome',
                    'PermissionSet',
                    SecurityScannerFamilyAttributionService.BOOKKEEPING_DETAIL_TYPE_SBS_CONTROL_OUTCOME
                )
            };
            details[3].ScannerFamilyKey__c = 'permission_risk';
            for (Integer index = 0; index < details.size(); index++) {
                details[index].SecurityScan__c = scan.Id;
                details[index].SubjectName__c =
                    'Bookkeeping test item ' + index;
                details[index]
                    .Evidence__c = 'Sanitised bookkeeping trigger evidence.';
                details[index].SensitiveDataRedacted__c = true;
                details[index].RetainUntil__c = scan.RetainUntil__c;
            }

            SecurityObservatoryTestAccess.insertDetails(details);

            Map<String, String> familyByDetailKey = new Map<String, String>();
            for (Security_Scan_Detail__c retained : [
                SELECT DetailKey__c, ScannerFamilyKey__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                familyByDetailKey.put(
                    retained.DetailKey__c,
                    retained.ScannerFamilyKey__c
                );
            }

            System.assertEquals(
                null,
                familyByDetailKey.get('bookkeeping-outcome-blank')
            );
            System.assertEquals(
                null,
                familyByDetailKey.get('bookkeeping-family-status-blank')
            );
            System.assertEquals(
                'external_endpoints',
                familyByDetailKey.get('genuine-scanner-detail')
            );
            System.assertEquals(
                'permission_risk',
                familyByDetailKey.get('bookkeeping-outcome-preserved')
            );
        }
    }

    @IsTest
    static void findingTriggerStampsBulkRowsPreservesExistingAndLeavesUnknownNull() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'attrfin'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = buildRegistry();
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Security_Scan__c scan = buildStampedScan(registry);
            SecurityObservatoryTestAccess.insertScan(scan);

            List<Security_Finding__c> findings = new List<Security_Finding__c>();
            for (Integer index = 0; index < 200; index++) {
                String findingKey = index >= 198
                    ? 'miscellaneous.review:unknown'
                    : (Math.mod(index, 2) == 0
                          ? 'apiaccess.api_enabled_user:' + index
                          : 'externalendpoints.unmanaged:' + index);
                Security_Finding__c finding = buildFinding(
                    findingKey,
                    index >= 198
                        ? 'CustomThing__c'
                        : (Math.mod(index, 2) == 0
                              ? 'User'
                              : 'ExternalEndpoint'),
                    index >= 198
                        ? 'Other'
                        : (Math.mod(index, 2) == 0 ? 'User' : 'Integration')
                );
                prepareFindingForInsert(finding, scan, index);
                if (index == 198) {
                    finding.ScannerFamilyKey__c = 'package_licences';
                }
                findings.add(finding);
            }

            Integer dmlBefore = Limits.getDmlStatements();
            SecurityObservatoryTestAccess.insertFindings(findings);
            Integer dmlAfter = Limits.getDmlStatements();
            System.assertEquals(dmlBefore + 1, dmlAfter);

            List<Security_Finding__c> retained = [
                SELECT Id, FindingKey__c, ScannerFamilyKey__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                ORDER BY FindingKey__c
            ];
            System.assertEquals(200, retained.size());
            Integer apiCount = 0;
            Integer endpointCount = 0;
            Integer preservedCount = 0;
            Integer nullCount = 0;
            Security_Finding__c apiFinding;
            for (Security_Finding__c finding : retained) {
                if (finding.ScannerFamilyKey__c == 'api_access') {
                    apiCount++;
                    apiFinding = apiFinding == null ? finding : apiFinding;
                } else if (
                    finding.ScannerFamilyKey__c == 'external_endpoints'
                ) {
                    endpointCount++;
                } else if (finding.ScannerFamilyKey__c == 'package_licences') {
                    preservedCount++;
                } else if (finding.ScannerFamilyKey__c == null) {
                    nullCount++;
                }
            }
            System.assertEquals(99, apiCount);
            System.assertEquals(99, endpointCount);
            System.assertEquals(
                1,
                preservedCount,
                'The finding trigger must preserve already-populated retained attribution.'
            );
            System.assertEquals(1, nullCount);

            apiFinding.FindingKey__c = 'externalendpoints.changed:later';
            SecurityObservatoryTestAccess.updateRecord(apiFinding);
            Security_Finding__c afterUpdate = [
                SELECT FindingKey__c, ScannerFamilyKey__c
                FROM Security_Finding__c
                WHERE Id = :apiFinding.Id
                WITH USER_MODE
            ];
            System.assertEquals(
                'externalendpoints.changed:later',
                afterUpdate.FindingKey__c
            );
            System.assertEquals(
                'api_access',
                afterUpdate.ScannerFamilyKey__c,
                'Later updates must not recalculate retained attribution.'
            );
        }
    }

    @IsTest
    static void detailTriggerStampsBulkRowsPreservesExistingAndDoesNotRecalculate() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'attrdet'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = buildRegistry();
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Security_Scan__c scan = buildStampedScan(registry);
            SecurityObservatoryTestAccess.insertScan(scan);

            List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();
            for (Integer index = 0; index < 200; index++) {
                details.add(
                    buildDetail(
                        'bulk-detail-' + index,
                        index >= 198
                            ? 'miscellaneous.review'
                            : (Math.mod(index, 2) == 0
                                  ? 'api_access.user'
                                  : 'external_endpoints.endpoint'),
                        index >= 198
                            ? 'CustomThing__c'
                            : (Math.mod(index, 2) == 0
                                  ? 'User'
                                  : 'ExternalEndpoint'),
                        index >= 198
                            ? 'Other'
                            : (Math.mod(index, 2) == 0
                                  ? 'API Access User'
                                  : 'External Endpoint')
                    )
                );
                details[index].SecurityScan__c = scan.Id;
                details[index].SubjectName__c = 'Affected item ' + index;
                details[index].Evidence__c =
                    'Sanitised retained detail ' +
                    index +
                    '.';
                details[index].SensitiveDataRedacted__c = true;
                details[index].RetainUntil__c = scan.RetainUntil__c;
                if (index == 198) {
                    details[index].ScannerFamilyKey__c = 'package_licences';
                }
            }

            Integer dmlBefore = Limits.getDmlStatements();
            SecurityObservatoryTestAccess.insertDetails(details);
            Integer dmlAfter = Limits.getDmlStatements();
            System.assertEquals(dmlBefore + 1, dmlAfter);

            List<Security_Scan_Detail__c> retained = [
                SELECT Id, MetricKey__c, ScannerFamilyKey__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                ORDER BY DetailKey__c
            ];
            System.assertEquals(200, retained.size());
            Integer apiCount = 0;
            Integer endpointCount = 0;
            Integer preservedCount = 0;
            Integer nullCount = 0;
            Security_Scan_Detail__c apiDetail;
            for (Security_Scan_Detail__c detail : retained) {
                if (detail.ScannerFamilyKey__c == 'api_access') {
                    apiCount++;
                    apiDetail = apiDetail == null ? detail : apiDetail;
                } else if (detail.ScannerFamilyKey__c == 'external_endpoints') {
                    endpointCount++;
                } else if (detail.ScannerFamilyKey__c == 'package_licences') {
                    preservedCount++;
                } else if (detail.ScannerFamilyKey__c == null) {
                    nullCount++;
                }
            }
            System.assertEquals(99, apiCount);
            System.assertEquals(99, endpointCount);
            System.assertEquals(
                1,
                preservedCount,
                'The detail trigger must preserve already-populated retained attribution.'
            );
            System.assertEquals(1, nullCount);

            apiDetail.MetricKey__c = 'external_endpoints.changed';
            SecurityObservatoryTestAccess.updateRecord(apiDetail);
            Security_Scan_Detail__c afterUpdate = [
                SELECT MetricKey__c, ScannerFamilyKey__c
                FROM Security_Scan_Detail__c
                WHERE Id = :apiDetail.Id
                WITH USER_MODE
            ];
            System.assertEquals(
                'external_endpoints.changed',
                afterUpdate.MetricKey__c
            );
            System.assertEquals(
                'api_access',
                afterUpdate.ScannerFamilyKey__c,
                'Later updates must not recalculate retained attribution.'
            );
        }
    }

    @IsTest
    static void nonSystemAdminUserModeInsertsAllowTriggerPopulatedAttribution() {
        User adminUser = SecurityObservatoryTestAccess.createViewerUser(
            'attrfls'
        );
        PermissionSet adminPermissionSet = [
            SELECT Id
            FROM PermissionSet
            WHERE Name = 'Security_Observatory_Admin'
            LIMIT 1
        ];
        insert new PermissionSetAssignment(
            AssigneeId = adminUser.Id,
            PermissionSetId = adminPermissionSet.Id
        );
        Profile assignedProfile = [
            SELECT Name
            FROM Profile
            WHERE Id = :adminUser.ProfileId
        ];
        System.assertNotEquals(
            'System Administrator',
            assignedProfile.Name,
            'This regression must exercise a non-System-Administrator profile.'
        );

        System.runAs(adminUser) {
            System.assert(
                Security_Finding__c.ScannerFamilyKey__c.getDescribe()
                    .isAccessible()
            );
            System.assert(
                Security_Finding__c.ScannerFamilyKey__c.getDescribe()
                    .isCreateable()
            );
            System.assert(
                Security_Finding__c.ScannerFamilyKey__c.getDescribe()
                    .isUpdateable()
            );
            System.assert(
                Security_Scan_Detail__c.ScannerFamilyKey__c.getDescribe()
                    .isAccessible()
            );
            System.assert(
                Security_Scan_Detail__c.ScannerFamilyKey__c.getDescribe()
                    .isCreateable()
            );
            System.assert(
                Security_Scan_Detail__c.ScannerFamilyKey__c.getDescribe()
                    .isUpdateable()
            );

            Security_SBS_Registry__c registry = buildRegistry();
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Security_Scan__c scan = buildStampedScan(registry);
            SecurityObservatoryTestAccess.insertScan(scan);

            Security_Finding__c finding = buildFinding(
                'apiaccess.api_enabled_user:user-mode',
                'User',
                'User'
            );
            prepareFindingForInsert(finding, scan, 1);
            finding.Source_Org__c = scan.Source_Org__c;

            Security_Scan_Detail__c detail = buildDetail(
                'user-mode-detail',
                'api_access.user',
                'User',
                'API Access User'
            );
            detail.SecurityScan__c = scan.Id;
            detail.Source_Org__c = scan.Source_Org__c;
            detail.SubjectName__c = 'User-mode affected item';
            detail.Evidence__c = 'Sanitised user-mode attribution evidence.';
            detail.SensitiveDataRedacted__c = true;
            detail.RetainUntil__c = scan.RetainUntil__c;

            Test.startTest();
            Database.insert(finding, AccessLevel.USER_MODE);
            Database.insert(detail, AccessLevel.USER_MODE);
            Test.stopTest();

            Security_Finding__c retainedFinding = [
                SELECT ScannerFamilyKey__c
                FROM Security_Finding__c
                WHERE Id = :finding.Id
                WITH USER_MODE
            ];
            Security_Scan_Detail__c retainedDetail = [
                SELECT ScannerFamilyKey__c
                FROM Security_Scan_Detail__c
                WHERE Id = :detail.Id
                WITH USER_MODE
            ];
            System.assertEquals(
                'api_access',
                retainedFinding.ScannerFamilyKey__c
            );
            System.assertEquals(
                'api_access',
                retainedDetail.ScannerFamilyKey__c
            );
        }
    }

    @IsTest
    static void writerAndDashboardUseIdenticalAttribution() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'attradm'
        );

        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = buildRegistry();
            Database.insert(registry, AccessLevel.SYSTEM_MODE);

            Security_SBS_Control__c control = buildControl(registry.Id);
            Database.insert(control, AccessLevel.SYSTEM_MODE);

            Security_Scan__c scan = buildStampedScan(registry);
            SecurityObservatoryTestAccess.insertScan(scan);

            Security_Finding__c finding = buildFinding(
                'permission.high_risk_assignment:integration',
                'PermissionSetLicenseAssign',
                'Permission Set'
            );
            finding.SecurityScan__c = scan.Id;
            finding.ScanDate__c = scan.ScanDate__c;
            finding.Title__c = 'Permission set licence assignment risk';
            finding.Severity__c = 'High';
            finding.RiskScore__c = 75;
            finding.Status__c = 'New';
            finding.Evidence__c = 'Sanitised retained assignment evidence.';
            finding.Recommendation__c = 'Review the retained assignment.';
            finding.ObservedAt__c = System.now();
            finding.SensitiveDataRedacted__c = true;
            finding.RetainUntil__c = scan.RetainUntil__c;
            SecurityObservatoryTestAccess.insertFindings(
                new List<Security_Finding__c>{ finding }
            );
            insertObservedFamilyMetric(scan.Id);

            Test.startTest();
            SecuritySbsControlOutcomeWriterService.persistForScan(scan.Id);
            SecurityObservatoryController.DashboardResponse dashboard = SecurityObservatoryDashboardReadService.getDashboardByScanId(
                scan.Id,
                false,
                false,
                false,
                false,
                null
            );
            Test.stopTest();

            SecurityObservatoryController.FindingRow dashboardFinding;
            for (
                SecurityObservatoryController.FindingRow row : dashboard.findings
            ) {
                if (row.findingKey == finding.FindingKey__c) {
                    dashboardFinding = row;
                    break;
                }
            }

            String outcomeDetailType = SecuritySbsControlOutcomeWriterService.DETAIL_TYPE;
            List<Security_Scan_Detail__c> outcomeRows = [
                SELECT Status__c, Count__c, FindingKey__c, MetricKey__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND DetailType__c = :outcomeDetailType
                WITH USER_MODE
                LIMIT 2
            ];

            System.assertNotEquals(null, dashboardFinding);
            System.assertEquals(
                control.Scanner_Family_Key__c,
                dashboardFinding.scannerFamilyKey
            );
            System.assertEquals(1, outcomeRows.size());
            System.assertEquals(
                SecuritySbsControlOutcomeWriterService.STATUS_RISK_EVIDENCE,
                outcomeRows[0].Status__c
            );
            System.assertEquals(1, outcomeRows[0].Count__c);
            System.assertEquals(
                finding.FindingKey__c,
                outcomeRows[0].FindingKey__c
            );
            System.assertEquals(
                control.Control_Key__c,
                outcomeRows[0].MetricKey__c
            );
        }
    }

    @IsTest
    static void classificationBackfillIsBoundedIdempotentAndEvidencePreserving() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'clsadm'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = buildRegistry();
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Security_Scan__c scan = buildStampedScan(registry);
            SecurityObservatoryTestAccess.insertScan(scan);
            List<Security_Finding__c> records = new List<Security_Finding__c>();
            for (Integer i = 0; i < 52; i++) {
                Security_Finding__c row = buildFinding(
                    i == 0
                        ? 'oauth.token:historical'
                        : 'unresolved.history:' + i,
                    i == 0 ? 'OAuthToken' : 'UnknownSource',
                    i == 0 ? 'OAuth' : 'Other'
                );
                prepareFindingForInsert(row, scan, i);
                row.FindingFingerprint__c = 'classification-' + i;
                records.add(row);
            }
            SecurityObservatoryTestAccess.insertFindings(records);
            Id firstId = records[0].Id;
            Id unknownId = records[1].Id;
            System.assertEquals(
                SecurityScannerFamilyAttributionService.DOMAIN_IDENTITY_ACCESS,
                [
                    SELECT CanonicalDomain__c
                    FROM Security_Finding__c
                    WHERE Id = :firstId
                ]
                .CanonicalDomain__c,
                'The central insert trigger must classify new findings.'
            );
            System.assertEquals(
                0,
                SecurityScannerFamilyAttributionService.backfillClassification(
                        scan.Id,
                        null,
                        50
                    )
                    .updated,
                'Already-classified rows need no update.'
            );
            Database.update(
                new Security_Finding__c(
                    Id = firstId,
                    CanonicalDomain__c = 'Arbitrary'
                ),
                AccessLevel.SYSTEM_MODE
            );
            System.assertEquals(
                SecurityScannerFamilyAttributionService.DOMAIN_IDENTITY_ACCESS,
                [
                    SELECT CanonicalDomain__c
                    FROM Security_Finding__c
                    WHERE Id = :firstId
                ]
                .CanonicalDomain__c,
                'The field must retain only product-owned canonical values.'
            );
            List<Security_Finding__c> historical = new List<Security_Finding__c>();
            for (Security_Finding__c row : records) {
                historical.add(
                    new Security_Finding__c(
                        Id = row.Id,
                        ScannerFamilyKey__c = null,
                        CanonicalDomain__c = null
                    )
                );
            }
            // Recreate pre-field historical data under the existing backfill-only
            // trigger guard; production inserts still derive classification.
            SecurityScannerFamilyAttributionService.classificationBackfillActive = true;
            try {
                Database.update(historical, AccessLevel.SYSTEM_MODE);
            } finally {
                SecurityScannerFamilyAttributionService.classificationBackfillActive = false;
            }
            System.assertEquals(
                null,
                [
                    SELECT CanonicalDomain__c
                    FROM Security_Finding__c
                    WHERE Id = :firstId
                ]
                .CanonicalDomain__c,
                'Historical fixture must genuinely have no stored domain.'
            );
            Boolean domainFilterRejected = false;
            try {
                SecurityObservatoryController.getFindingsPage(
                    scan.Id,
                    null,
                    SecurityScannerFamilyAttributionService.DOMAIN_IDENTITY_ACCESS,
                    null,
                    null,
                    50
                );
            } catch (AuraHandledException expected) {
                domainFilterRejected = true;
            }
            System.assertEquals(
                true,
                domainFilterRejected,
                'Domain filtering must refuse an unclassified historical scan.'
            );
            Security_Finding__c beforeRow = [
                SELECT
                    Evidence__c,
                    Severity__c,
                    RiskScore__c,
                    Status__c,
                    Review_Notes__c,
                    CreatedDate
                FROM Security_Finding__c
                WHERE Id = :firstId
            ];
            Test.startTest();
            SecurityScannerFamilyAttributionService.ClassificationBackfillResult first = SecurityScannerFamilyAttributionService.backfillClassification(
                scan.Id,
                null,
                50
            );
            SecurityScannerFamilyAttributionService.ClassificationBackfillResult second = SecurityScannerFamilyAttributionService.backfillClassification(
                scan.Id,
                first.nextFindingId,
                50
            );
            SecurityScannerFamilyAttributionService.ClassificationBackfillResult retry = SecurityScannerFamilyAttributionService.backfillClassification(
                scan.Id,
                null,
                50
            );
            Test.stopTest();
            System.assertEquals(50, first.processed);
            System.assertEquals(true, first.hasMore);
            System.assertEquals(2, second.processed);
            System.assertEquals(false, second.hasMore);
            System.assertEquals(0, retry.updated, 'Retry must perform no DML.');
            Security_Finding__c afterRow = [
                SELECT
                    ScannerFamilyKey__c,
                    CanonicalDomain__c,
                    Evidence__c,
                    Severity__c,
                    RiskScore__c,
                    Status__c,
                    Review_Notes__c,
                    CreatedDate
                FROM Security_Finding__c
                WHERE Id = :firstId
            ];
            System.assertEquals('oauth_tokens', afterRow.ScannerFamilyKey__c);
            System.assertEquals(
                SecurityScannerFamilyAttributionService.DOMAIN_IDENTITY_ACCESS,
                afterRow.CanonicalDomain__c
            );
            System.assertEquals(
                1,
                SecurityObservatoryController.getFindingsPage(
                        scan.Id,
                        null,
                        SecurityScannerFamilyAttributionService.DOMAIN_IDENTITY_ACCESS,
                        null,
                        null,
                        50
                    )
                    .rows.size(),
                'Domain filtering should work after bounded backfill.'
            );
            System.assertEquals(beforeRow.Evidence__c, afterRow.Evidence__c);
            System.assertEquals(beforeRow.Severity__c, afterRow.Severity__c);
            System.assertEquals(beforeRow.RiskScore__c, afterRow.RiskScore__c);
            System.assertEquals(beforeRow.Status__c, afterRow.Status__c);
            System.assertEquals(
                beforeRow.Review_Notes__c,
                afterRow.Review_Notes__c
            );
            System.assertEquals(beforeRow.CreatedDate, afterRow.CreatedDate);
            Security_Finding__c unknown = [
                SELECT ScannerFamilyKey__c, CanonicalDomain__c
                FROM Security_Finding__c
                WHERE Id = :unknownId
            ];
            System.assertEquals(null, unknown.ScannerFamilyKey__c);
            System.assertEquals(
                SecurityScannerFamilyAttributionService.DOMAIN_UNCLASSIFIED,
                unknown.CanonicalDomain__c
            );
        }
    }

    @IsTest
    static void classificationBackfillRejectsForeignScan() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'clsorg'
        );
        System.runAs(adminUser) {
            Security_SBS_Registry__c registry = buildRegistry();
            Database.insert(registry, AccessLevel.SYSTEM_MODE);
            Security_Scan__c scan = buildStampedScan(registry);
            SecurityObservatoryTestAccess.insertScan(scan);
            String localOrgId = UserInfo.getOrganizationId();
            String remoteOrgId =
                localOrgId.substring(0, localOrgId.length() - 1) +
                (localOrgId.endsWith('Z') ? 'Y' : 'Z');
            Security_Source_Org__c remote = SecurityObservatoryTestAccess.createSourceOrg(
                remoteOrgId,
                'Remote classification org',
                false
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Scan__c(
                    Id = scan.Id,
                    SourceOrgId__c = remote.Org_Id__c,
                    Source_Org__c = remote.Id
                )
            );
            Boolean rejected = false;
            try {
                SecurityScannerFamilyAttributionService.backfillClassification(
                    scan.Id,
                    null,
                    50
                );
            } catch (IllegalArgumentException expected) {
                rejected = true;
            }
            System.assert(
                rejected,
                'Foreign scan classification is forbidden.'
            );
        }
    }

    private static Security_Finding__c buildFinding(
        String findingKey,
        String sourceObject,
        String category
    ) {
        return new Security_Finding__c(
            FindingKey__c = findingKey,
            SourceObjectApiName__c = sourceObject,
            Category__c = category
        );
    }

    private static Security_Scan_Detail__c buildDetail(
        String detailKey,
        String metricKey,
        String sourceObject,
        String detailType
    ) {
        return new Security_Scan_Detail__c(
            DetailKey__c = detailKey,
            MetricKey__c = metricKey,
            SourceObjectApiName__c = sourceObject,
            DetailType__c = detailType,
            Section__c = 'Attribution test'
        );
    }

    private static void prepareFindingForInsert(
        Security_Finding__c finding,
        Security_Scan__c scan,
        Integer index
    ) {
        finding.SecurityScan__c = scan.Id;
        finding.ScanDate__c = scan.ScanDate__c;
        finding.Title__c = 'Attribution finding ' + index;
        finding.Severity__c = 'High';
        finding.RiskScore__c = 75;
        finding.Status__c = 'New';
        finding.Evidence__c = 'Sanitised retained finding evidence.';
        finding.Recommendation__c = 'Review the retained finding.';
        finding.ObservedAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.RetainUntil__c = scan.RetainUntil__c;
    }

    private static Security_SBS_Registry__c buildRegistry() {
        return new Security_SBS_Registry__c(
            Name = 'SBS_ATTRIBUTION_TEST',
            Registry_Key__c = 'SBS_ATTRIBUTION_TEST',
            Version_Label__c = 'SBS Attribution Test v1',
            Source_Label__c = 'SBS attribution test',
            Is_Current__c = true,
            Status__c = 'Current',
            Loaded_At__c = REGISTRY_LOADED_AT,
            Control_Count__c = 1,
            Mapping_Revision__c = 1
        );
    }

    private static Security_SBS_Control__c buildControl(Id registryId) {
        return new Security_SBS_Control__c(
            Name = 'SBS_ATTRIBUTION_TEST::LICENCE',
            Registry__c = registryId,
            Registry_Control_Key__c = 'SBS_ATTRIBUTION_TEST::LICENCE',
            Control_Key__c = 'SBS-ATTRIBUTION-LICENCE',
            Control_Title__c = 'Permission set licence attribution',
            Domain_Label__c = 'Access Control',
            Category_Label__c = 'Permission Set Licence',
            Coverage_Status__c = SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
            Scanner_Family_Key__c = 'permission_set_licences',
            Display_Order__c = 1,
            Is_Active__c = true
        );
    }

    private static Security_Scan__c buildStampedScan(
        Security_SBS_Registry__c registry
    ) {
        return new Security_Scan__c(
            ScanDate__c = Date.today(),
            ScanStatus__c = 'Completed',
            ScanType__c = 'Manual',
            StartedAt__c = System.now().addMinutes(-1),
            CompletedAt__c = System.now(),
            DurationMilliseconds__c = 1000,
            TotalFindings__c = 1,
            ErrorCount__c = 0,
            RequestedBy__c = UserInfo.getUserId(),
            CorrelationId__c = 'REQ067-ATTRIBUTION-INTEGRATION',
            Summary__c = 'REQ-067 scanner-family attribution test scan.',
            RetainUntil__c = Date.today().addDays(365),
            SBS_Enabled_For_Run__c = true,
            SBS_Overlay_Mode__c = SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
            SBS_Registry_Key__c = registry.Registry_Key__c,
            SBS_Registry_Version__c = registry.Version_Label__c,
            SBS_Registry_Loaded_At__c = registry.Loaded_At__c,
            SBS_Mapping_Revision__c = registry.Mapping_Revision__c
        );
    }

    private static void insertObservedFamilyMetric(Id scanId) {
        String metricKey;
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        ) {
            if (entry.familyKey == 'permission_set_licences') {
                metricKey = entry.expectedMetricKeys[0];
                break;
            }
        }
        System.assertNotEquals(null, metricKey);

        Security_Metric__c metric = new Security_Metric__c(
            SecurityScan__c = scanId,
            ScanDate__c = Date.today(),
            Section__c = 'Licences',
            MetricKey__c = metricKey,
            MetricLabel__c = 'Permission set licence evidence',
            MetricType__c = 'Count',
            NumberValue__c = 1,
            Severity__c = 'Info',
            DisplayOrder__c = 1,
            Evidence__c = 'Sanitised retained licence evidence.',
            Recommendation__c = 'Review retained licence assignments.'
        );
        SecurityObservatoryTestAccess.insertRecord(metric);
    }
}
