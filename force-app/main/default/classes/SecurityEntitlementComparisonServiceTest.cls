@IsTest
private class SecurityEntitlementComparisonServiceTest {
    private static final String PACKAGE_PROVIDER_DESCRIBE_ABSENT = 'DESCRIBE_ABSENT';
    private static final String PACKAGE_PROVIDER_QUERY_EMPTY = 'QUERY_SUCCEEDED_NO_ROWS';
    private static final String PACKAGE_PROVIDER_QUERY_ROWS = 'QUERY_SUCCEEDED_WITH_ROWS';
    private static final String PACKAGE_PROVIDER_QUERY_REJECTED = 'QUERY_REJECTED';
    private static final String PACKAGE_PROVIDER_INACCESSIBLE = 'INACCESSIBLE';

    private class PackageLicenceProviderProbeResult {
        String state;
        List<SObject> assignmentRows = new List<SObject>();
    }

    private class PermissionSetLicenceAssignmentFixtureResult {
        PermissionSetLicenseAssign selectedAssignment;
        String failureCategories;
        Boolean candidateEvaluationOccurred = false;
        Integer evaluatedCandidateCount = 0;
        Integer assignmentCandidateCount = 0;
    }

    private class LiveAssignmentFixture {
        Security_Scan__c scan;
        Security_Asset__c asset;
        SecurityEntitlementComparisonService.ActualAccessRecord accessRecord;
    }

    @IsTest
    static void topIssuesDoesNotInferEntitlementAbsenceOrRemoval() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(
                sourceOrg,
                'TOP-ISSUES-BOUNDED'
            );
            scan.EffectiveEvidenceLevel__c = 'TopIssues';
            SecurityObservatoryTestAccess.updateRecord(scan);

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            SecurityEntitlementComparisonService.compareForScan(scan.Id);
            Test.stopTest();

            System.assertEquals(0, result.missingAccessCount);
            System.assertEquals(0, result.unexpectedAccessCount);
            System.assertEquals(0, result.overLicensedUserCount);
            System.assertEquals(0, result.userDeltas.size());
            System.assert(
                hasWarning(
                    result,
                    'Top Issues retention depth was reached by design'
                )
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
        }
    }

    @IsTest
    static void foundationalFieldDenialThrowsSanitisedUnavailable() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entdeny'
        );
        User restrictedUser = SecurityObservatoryTestAccess.createStandardUser(
            'entlow'
        );

        System.runAs(new User(Id = UserInfo.getUserId())) {
            insert new PermissionSetAssignment(
                AssigneeId = restrictedUser.Id,
                PermissionSetId = [
                    SELECT Id
                    FROM PermissionSet
                    WHERE
                        Name = 'Security_Observatory_REQ087_Field_Denial_Test'
                    LIMIT 1
                ].Id
            );
        }

        Security_Scan__c scan;
        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            scan = createCompletedScan(
                sourceOrg,
                'READ-DENIED'
            );
        }
        System.runAs(restrictedUser) {
            System.assert(Schema.SObjectType.Security_Scan__c.isAccessible());
            System.assert(
                Schema.SObjectType.Security_Scan__c.fields.ScanStatus__c
                    .isAccessible()
            );
            System.assert(
                Schema.SObjectType.Security_Scan__c.fields.ScanDate__c
                    .isAccessible()
            );
            System.assert(
                Schema.SObjectType.Security_Scan__c.fields.Source_Org__c
                    .isAccessible()
            );
            System.assert(
                Schema.SObjectType.Security_Scan__c.fields.SourceOrgId__c
                    .isAccessible()
            );
            System.assert(
                Schema.SObjectType.Security_Scan__c.fields.SourceOrgName__c
                    .isAccessible()
            );
            System.assertEquals(
                false,
                Schema.SObjectType.Security_Scan__c.fields.EffectiveEvidenceLevel__c
                    .isAccessible(),
                'The restricted persona must lack FLS to the selected foundational field.'
            );
            try {
                SecurityEntitlementComparisonService.compareForScan(scan.Id);
                System.assert(
                    false,
                    'Expected the live USER_MODE field denial to be unavailable.'
                );
            } catch (AuraHandledException failure) {
                System.assertEquals(
                    'Entitlement comparison is unavailable because required data could not be read safely.',
                    failure.getMessage()
                );
                System.assert(
                    !failure.getMessage().contains('Security_Scan__c')
                );
                System.assert(
                    !failure.getMessage().contains('EffectiveEvidenceLevel__c')
                );
                System.assert(!failure.getMessage().contains('SOQL'));
            }
        }
    }

    @IsTest
    static void connectedAppUserModeDenialDefersFamilyAndKeepsPackageEvidence() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entappadmin'
        );
        User restrictedUser = SecurityObservatoryTestAccess.createStandardUser(
            'entappdeny'
        );
        restrictedUser.Title = 'Sales';
        update restrictedUser;

        System.runAs(new User(Id = UserInfo.getUserId())) {
            insert new PermissionSetAssignment(
                AssigneeId = restrictedUser.Id,
                PermissionSetId = [
                    SELECT Id
                    FROM PermissionSet
                    WHERE
                        Name = 'Security_Observatory_REQ087_Connected_App_Denial_Test'
                    LIMIT 1
                ].Id
            );
        }

        Security_Scan__c scan;
        Security_Asset__c connectedAppAsset;
        Security_Asset__c packageAsset;
        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            scan = createCompletedScan(sourceOrg, 'USER-MODE-APP-DENY');
            scan.EffectiveEvidenceLevel__c = 'Everything';
            SecurityObservatoryTestAccess.updateRecord(scan);

            connectedAppAsset = createAsset(
                'Denied Connected App',
                'connected-app:user-mode-deny',
                'Connected App',
                'Paid',
                null
            );
            createAssetSource(
                connectedAppAsset.Id,
                sourceOrg,
                'Connected App',
                'ConnectedApplication',
                '0SO000000000321',
                'Denied Connected App',
                null,
                true
            );
            createRequiredRole(
                connectedAppAsset.Id,
                sourceOrg,
                'Sales',
                'Connected App Access',
                true
            );

            packageAsset = createAsset(
                'Sibling Package Licence',
                'package:user-mode-sibling',
                'Managed Package',
                'Paid',
                null
            );
            createAssetSource(
                packageAsset.Id,
                sourceOrg,
                'Package License',
                'PackageLicense',
                '0PL000000000321',
                'Sibling Package Licence',
                'Package License',
                true
            );
            createRequiredRole(
                packageAsset.Id,
                sourceOrg,
                'Support',
                'Package License',
                true
            );
            insertOAuthMetric(scan.Id);
        }

        SecurityEntitlementComparisonService.ActualAccessRecord packageEvidence = buildActualAccess(
            restrictedUser.Id,
            'Restricted Test User',
            'Sales',
            packageAsset,
            'Package Licence'
        );
        System.runAs(restrictedUser) {
            resetOverrides();
            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Title'
            };
            SecurityEntitlementComparisonService.testPackageAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>{
                packageEvidence
            };

            System.assertEquals(
                true,
                Schema.SObjectType.Security_Metric__c.isAccessible(),
                'The OAuth metric source must be readable so the real Connected App usage query is reached.'
            );
            System.assertEquals(
                true,
                Schema.SObjectType.Security_Scan__c.isAccessible(),
                'The scan must be readable before the Connected App source denial.'
            );
            System.assertEquals(
                true,
                Schema.SObjectType.Security_Asset_Source__c.isAccessible(),
                'Policy source rows must be readable before the Connected App source denial.'
            );
            System.assertEquals(
                true,
                Schema.SObjectType.Security_Asset__c.isAccessible(),
                'Assets must be readable before the Connected App source denial.'
            );
            System.assertEquals(
                true,
                Schema.SObjectType.Security_Asset_Required_Role__c.isAccessible(),
                'Required-role policy must be readable before the Connected App source denial.'
            );
            System.assertEquals(
                false,
                Schema.SObjectType.Security_Asset_Usage__c.isAccessible(),
                'The restricted persona must lack access to the Connected App usage source.'
            );

            SecurityEntitlementComparisonService.EntitlementComparisonResult result = SecurityEntitlementComparisonService.compareForScan(
                scan.Id
            );
            System.assertEquals(scan.Id, result.scanId);
            System.assertEquals(true, result.truncated);
            System.assert(
                result.activeUserCount > 0,
                'The live USER_MODE User query must return the restricted persona.'
            );
            System.assert(
                result.roleCount > 0,
                'The live Title test seam must find the restricted persona functional role.'
            );
            System.assert(
                result.warnings.contains(
                    'Connected App entitlement evidence was deferred because required data could not be read safely.'
                ),
                'The real USER_MODE source denial must defer the Connected App family with the fixed warning.'
            );

            Boolean connectedAppEvidenceReturned = false;
            Boolean packageEvidenceReturned = false;
            for (SecurityEntitlementComparisonService.UserEntitlementDelta delta : result.userDeltas) {
                if (delta.entitlementType == 'Connected App') {
                    connectedAppEvidenceReturned = true;
                }
                if (delta.entitlementType == 'Package Licence') {
                    packageEvidenceReturned = true;
                }
            }
            System.assertEquals(
                false,
                connectedAppEvidenceReturned,
                'No partial Connected App record may be merged after the source denial.'
            );
            System.assert(
                packageEvidenceReturned,
                'Package Licence evidence must still be returned while Connected App evidence is deferred.'
            );
        }
    }

    @IsTest
    static void viewerUsesRealUserModeActiveUserQuery() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'entview'
        );
        viewerUser.Title = 'Sales';
        update viewerUser;
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entvscan'
        );

        Security_Scan__c scan;
        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            scan = createCompletedScan(
                sourceOrg,
                'VIEWER-USER-MODE'
            );
            scan.EffectiveEvidenceLevel__c = 'Everything';
            SecurityObservatoryTestAccess.updateRecord(scan);
        }
        System.runAs(viewerUser) {
            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Title'
            };
            System.assertEquals(
                null,
                SecurityEntitlementComparisonService.testActiveUsers,
                'The Viewer path must not use the synthetic active-user fixture.'
            );
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = SecurityEntitlementComparisonService.compareForScan(
                scan.Id
            );
            System.assertEquals(scan.Id, result.scanId);
            System.assert(
                result.activeUserCount > 0,
                'The Viewer path must execute the live USER_MODE User query.'
            );
            System.assert(
                result.roleCount > 0,
                'The live query must return at least one active user with a functional role.'
            );
            System.assert(
                !result.warnings.contains(
                    'No User functional role field could be detected.'
                ),
                'The functional role field should be resolved for the live Viewer query.'
            );
            Boolean salesRoleReturned = false;
            for (SecurityEntitlementComparisonService.RoleSummary roleSummary : result.roleSummaries) {
                if (roleSummary.functionalRole == 'Sales') {
                    System.assert(
                        roleSummary.activeUserCount >= 1,
                        'The live User.Title query must return at least one Sales user.'
                    );
                    salesRoleReturned = true;
                    break;
                }
            }
            System.assert(
                salesRoleReturned,
                'The live USER_MODE query must return the Viewer user with its real Title value.'
            );
        }
    }

    @IsTest
    static void previewPolicyCoverageWarnsWhenFunctionalRoleFieldIsAmbiguous() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(sourceOrg, 'AMBIGUOUS');
            Security_Asset__c asset = createAsset(
                'Ambiguous Asset',
                'permission-set:ambiguous',
                'Permission Set',
                'Paid',
                null
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Permission Set License',
                'PermissionSetLicense',
                '0PL000000000001',
                'Ambiguous PSL',
                'Permission Set License',
                true
            );
            createRequiredRole(
                asset.Id,
                sourceOrg,
                'Sales',
                'Permission Set License',
                true
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Business_Functional_Role__c',
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testPermissionSetAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>();

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(0, result.activeUserCount);
            System.assertEquals(1, result.policyAssetCount);
            System.assert(
                hasWarning(
                    result,
                    'Multiple plausible User functional role fields were detected'
                )
            );
        }
    }

    @IsTest
    static void previewPolicyCoverageMatchesExpectedRoleMappingWithoutDeltas() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(sourceOrg, 'MATCHED');
            Security_Asset__c asset = createAsset(
                'Matched Package',
                'package:matched',
                'Managed Package',
                'Paid',
                null
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Package License',
                'PackageLicense',
                '0PL000000000010',
                'Matched Package',
                'Package License',
                true
            );
            createRequiredRole(
                asset.Id,
                sourceOrg,
                'Sales',
                'Package License',
                true
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    (Id) UserInfo.getUserId(),
                    'Matched User',
                    'Sales',
                    'Platform'
                )
            };
            SecurityEntitlementComparisonService.testPackageAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>{
                buildActualAccess(
                    (Id) UserInfo.getUserId(),
                    'Matched User',
                    'Sales',
                    asset,
                    'Package Licence'
                )
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(1, result.activeUserCount);
            System.assertEquals(1, result.roleCount);
            System.assertEquals(1, result.policyAssetCount);
            System.assertEquals(0, result.missingAccessCount);
            System.assertEquals(0, result.unexpectedAccessCount);
            System.assertEquals(0, result.overLicensedUserCount);
            System.assertEquals(1, result.roleSummaries.size());
            System.assertEquals(
                'Sales',
                result.roleSummaries[0].functionalRole
            );
            System.assertEquals(1, result.roleSummaries[0].expectedAssetCount);
        }
    }

    @IsTest
    static void compareForScanDetectsMissingAccess() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(sourceOrg, 'MISSING');
            Security_Asset__c asset = createAsset(
                'Missing PSL',
                'permission-set:missing',
                'Permission Set',
                'Paid',
                null
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Permission Set License',
                'PermissionSetLicense',
                '0PL000000000020',
                'Missing PSL',
                'Permission Set License',
                true
            );
            createRequiredRole(
                asset.Id,
                sourceOrg,
                'Support',
                'Permission Set License',
                true
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    (Id) UserInfo.getUserId(),
                    'Support User',
                    'Support',
                    'Platform'
                )
            };
            SecurityEntitlementComparisonService.testPermissionSetAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>();

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(1, result.missingAccessCount);
            System.assertEquals(0, result.unexpectedAccessCount);
            System.assertEquals(0, result.overLicensedUserCount);
            System.assertEquals(1, result.userDeltas.size());
            System.assertEquals('Missing Access', result.userDeltas[0].status);
            System.assertEquals(
                SecurityEvidenceType.POLICY_DRIFT,
                result.userDeltas[0].evidenceType
            );
        }
    }

    @IsTest
    static void compareForScanDetectsUnexpectedAccess() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(
                sourceOrg,
                'UNEXPECTED'
            );
            Security_Asset__c asset = createAsset(
                'Unexpected Free Asset',
                'package:free',
                'Managed Package',
                'Free',
                null
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Package License',
                'PackageLicense',
                '0PL000000000030',
                'Unexpected Free Asset',
                'Package License',
                false
            );
            createRequiredRole(
                asset.Id,
                sourceOrg,
                'Finance',
                'Package License',
                true
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    (Id) UserInfo.getUserId(),
                    'Sales User',
                    'Sales',
                    'Platform'
                )
            };
            SecurityEntitlementComparisonService.testPackageAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>{
                buildActualAccess(
                    (Id) UserInfo.getUserId(),
                    'Sales User',
                    'Sales',
                    asset,
                    'Package Licence'
                )
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(0, result.missingAccessCount);
            System.assertEquals(1, result.unexpectedAccessCount);
            System.assertEquals(0, result.overLicensedUserCount);
            System.assertEquals(
                'Unexpected Access',
                result.userDeltas[0].status
            );
        }
    }

    @IsTest
    static void compareForScanDetectsOverLicensedUserOnlyForControlledAssets() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(
                sourceOrg,
                'OVERLICENSED'
            );
            Security_Asset__c asset = createAsset(
                'Controlled Package',
                'package:controlled',
                'Managed Package',
                'Paid',
                null
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Package License',
                'PackageLicense',
                '0PL000000000040',
                'Controlled Package',
                'Package License',
                true
            );
            createRequiredRole(
                asset.Id,
                sourceOrg,
                'Finance',
                'Package License',
                true
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    (Id) UserInfo.getUserId(),
                    'Ops User',
                    'Ops',
                    'Platform'
                )
            };
            SecurityEntitlementComparisonService.testPackageAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>{
                buildActualAccess(
                    (Id) UserInfo.getUserId(),
                    'Ops User',
                    'Ops',
                    asset,
                    'Package Licence'
                )
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(1, result.unexpectedAccessCount);
            System.assertEquals(1, result.overLicensedUserCount);
            System.assertEquals('Over-Licensed', result.userDeltas[0].status);
        }
    }

    @IsTest
    static void compareForScanDoesNotCreateOverLicensedCountForFreeAsset() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(
                sourceOrg,
                'FREE-ASSET'
            );
            Security_Asset__c asset = createAsset(
                'Free Package',
                'package:free2',
                'Managed Package',
                'Free',
                null
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Package License',
                'PackageLicense',
                '0PL000000000050',
                'Free Package',
                'Package License',
                false
            );
            createRequiredRole(
                asset.Id,
                sourceOrg,
                'Finance',
                'Package License',
                true
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    (Id) UserInfo.getUserId(),
                    'Product User',
                    'Product',
                    'Platform'
                )
            };
            SecurityEntitlementComparisonService.testPackageAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>{
                buildActualAccess(
                    (Id) UserInfo.getUserId(),
                    'Product User',
                    'Product',
                    asset,
                    'Package Licence'
                )
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(1, result.unexpectedAccessCount);
            System.assertEquals(0, result.overLicensedUserCount);
            System.assertEquals(
                'Unexpected Access',
                result.userDeltas[0].status
            );
        }
    }

    @IsTest
    static void previewPolicyCoverageWarnsAndDefersWhenConnectedAppEvidenceIsUnavailable() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(
                sourceOrg,
                'DEFERRED-CONNECTED'
            );
            Security_Asset__c asset = createAsset(
                'Connected App Deferred',
                'ConnectedApplication:deferred',
                'Connected App',
                'Paid',
                null
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Connected App',
                'ConnectedApplication',
                '0SO000000000001',
                'Deferred App',
                null,
                false
            );
            createRequiredRole(
                asset.Id,
                sourceOrg,
                'Sales',
                'Connected App Access',
                true
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    (Id) UserInfo.getUserId(),
                    'Sales User',
                    'Sales',
                    'Platform'
                )
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(0, result.missingAccessCount);
            System.assertEquals(0, result.unexpectedAccessCount);
            System.assertEquals(0, result.overLicensedUserCount);
            System.assertEquals(0, result.userDeltas.size());
            System.assert(
                hasWarning(
                    result,
                    'Connected App access was deferred because the selected scan has no OAuth usage evidence.'
                )
            );
        }
    }

    @IsTest
    static void publicComparisonEntryPointsReturnPreviewAndPreserveExistingRows() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            publicComparisonEntryPointsReturnPreviewAndPreserveExistingRowsAsAdmin(
                adminUser
            );
        }
    }

    private static void publicComparisonEntryPointsReturnPreviewAndPreserveExistingRowsAsAdmin(
        User adminUser
    ) {
        resetOverrides();
        Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
        Security_Scan__c scan = createCompletedScan(sourceOrg, 'PREVIEW-ONLY');
        Security_Asset__c asset = createAsset(
            'Preview Package',
            'package:preview-only',
            'Managed Package',
            'Paid',
            null
        );
        createAssetSource(
            asset.Id,
            sourceOrg,
            'Package License',
            'PackageLicense',
            '0PL000000000060',
            'Preview Package',
            'Package License',
            true
        );
        createRequiredRole(
            asset.Id,
            sourceOrg,
            'Security',
            'Package License',
            true
        );

        SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
            'Functional_Role__c'
        };
        SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
            buildUserContext(
                (Id) UserInfo.getUserId(),
                'Security User',
                'Security',
                'Platform'
            )
        };
        SecurityEntitlementComparisonService.testPackageAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>();
        SecurityEntitlementComparisonService.testExcludedActiveUsersWithoutRole = 1;

        Security_Finding__c entitlementFinding = buildSeededFinding(
            scan,
            'entitlement.fixture:' + scan.Id,
            'Accepted Risk',
            SecurityEvidenceType.POLICY_DRIFT
        );
        entitlementFinding.Review_Notes__c = 'Preserve reviewed entitlement context.';
        entitlementFinding.ReviewedBy__c = UserInfo.getUserId();
        Datetime reviewedAt = Datetime.newInstanceGmt(2026, 8, 23, 12, 0, 0);
        entitlementFinding.ReviewedAt__c = reviewedAt;
        entitlementFinding.Risk_Accepted_Until__c = Date.today().addDays(30);
        entitlementFinding.AcceptedRiskReason__c = 'Approved test risk context.';
        Security_Finding__c unrelatedFinding = buildSeededFinding(
            scan,
            'unrelated.fixture:' + scan.Id,
            'Reviewed',
            SecurityEvidenceType.OBSERVED
        );
        SecurityObservatoryTestAccess.insertFindings(
            new List<Security_Finding__c>{
                entitlementFinding,
                unrelatedFinding
            }
        );

        Security_Scan_Detail__c entitlementDetail = buildSeededDetail(
            scan,
            'entitlement.fixture.detail:' + scan.Id,
            entitlementFinding.FindingKey__c,
            SecurityEvidenceType.POLICY_DRIFT
        );
        Security_Scan_Detail__c unrelatedDetail = buildSeededDetail(
            scan,
            'unrelated.fixture.detail:' + scan.Id,
            unrelatedFinding.FindingKey__c,
            SecurityEvidenceType.OBSERVED
        );
        SecurityObservatoryTestAccess.insertDetails(
            new List<Security_Scan_Detail__c>{
                entitlementDetail,
                unrelatedDetail
            }
        );

        Test.startTest();
        SecurityEntitlementComparisonService.EntitlementComparisonResult firstResult = SecurityEntitlementComparisonService.compareForScan(
            scan.Id
        );
        SecurityEntitlementComparisonService.EntitlementComparisonResult repeatedResult = SecurityEntitlementComparisonService.compareForScan(
            scan.Id
        );
        Integer compareForScanDmlRows = Limits.getDmlRows();
        SecurityEntitlementComparisonService.EntitlementComparisonResult latestResult = compareLatestAs(
            adminUser
        );
        Test.stopTest();

        for (
            SecurityEntitlementComparisonService.EntitlementComparisonResult result : new List<SecurityEntitlementComparisonService.EntitlementComparisonResult>{
                firstResult,
                repeatedResult,
                latestResult
            }
        ) {
            System.assertEquals(scan.Id, result.scanId);
            System.assertEquals(sourceOrg.Id, result.sourceOrgId);
            System.assertEquals(1, result.missingAccessCount);
            System.assertEquals(0, result.unexpectedAccessCount);
            System.assertEquals(0, result.overLicensedUserCount);
            System.assertEquals(1, result.userDeltas.size());
            System.assertEquals(
                SecurityEvidenceType.POLICY_DRIFT,
                result.userDeltas[0].evidenceType
            );
        }
        System.assertEquals(
            0,
            compareForScanDmlRows,
            'Repeated public compareForScan calls must remain side-effect free.'
        );

        List<Security_Finding__c> entitlementFindings = [
            SELECT
                Id,
                Source_Org__c,
                Evidence_Type__c,
                FindingKey__c,
                Status__c,
                Review_Notes__c,
                ReviewedBy__c,
                ReviewedAt__c,
                Risk_Accepted_Until__c,
                AcceptedRiskReason__c
            FROM Security_Finding__c
            WHERE
                SecurityScan__c = :scan.Id
                AND FindingKey__c LIKE 'entitlement.%'
        ];
        List<Security_Scan_Detail__c> entitlementDetails = [
            SELECT Id, Source_Org__c, Evidence_Type__c, DetailKey__c, Status__c
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scan.Id
                AND DetailKey__c LIKE 'entitlement.%'
        ];

        System.assertEquals(1, entitlementFindings.size());
        System.assertEquals(entitlementFinding.Id, entitlementFindings[0].Id);
        System.assertEquals(sourceOrg.Id, entitlementFindings[0].Source_Org__c);
        System.assertEquals(
            SecurityEvidenceType.POLICY_DRIFT,
            entitlementFindings[0].Evidence_Type__c
        );
        System.assertEquals('Accepted Risk', entitlementFindings[0].Status__c);
        System.assertEquals(
            'Preserve reviewed entitlement context.',
            entitlementFindings[0].Review_Notes__c
        );
        System.assertEquals(
            UserInfo.getUserId(),
            entitlementFindings[0].ReviewedBy__c
        );
        System.assertEquals(reviewedAt, entitlementFindings[0].ReviewedAt__c);
        System.assertEquals(
            Date.today().addDays(30),
            entitlementFindings[0].Risk_Accepted_Until__c
        );
        System.assertEquals(
            'Approved test risk context.',
            entitlementFindings[0].AcceptedRiskReason__c
        );

        System.assertEquals(1, entitlementDetails.size());
        System.assertEquals(entitlementDetail.Id, entitlementDetails[0].Id);
        System.assertEquals(sourceOrg.Id, entitlementDetails[0].Source_Org__c);
        System.assertEquals(
            SecurityEvidenceType.POLICY_DRIFT,
            entitlementDetails[0].Evidence_Type__c
        );
        System.assertEquals(
            'Retained fixture',
            entitlementDetails[0].Status__c
        );

        Security_Finding__c preservedUnrelatedFinding = [
            SELECT Id, FindingKey__c, Status__c, Evidence_Type__c
            FROM Security_Finding__c
            WHERE Id = :unrelatedFinding.Id
        ];
        Security_Scan_Detail__c preservedUnrelatedDetail = [
            SELECT Id, DetailKey__c, Status__c, Evidence_Type__c
            FROM Security_Scan_Detail__c
            WHERE Id = :unrelatedDetail.Id
        ];
        System.assertEquals(unrelatedFinding.Id, preservedUnrelatedFinding.Id);
        System.assertEquals('Reviewed', preservedUnrelatedFinding.Status__c);
        System.assertEquals(
            SecurityEvidenceType.OBSERVED,
            preservedUnrelatedFinding.Evidence_Type__c
        );
        System.assertEquals(unrelatedDetail.Id, preservedUnrelatedDetail.Id);
        System.assertEquals(
            'Retained fixture',
            preservedUnrelatedDetail.Status__c
        );
        System.assertEquals(
            SecurityEvidenceType.OBSERVED,
            preservedUnrelatedDetail.Evidence_Type__c
        );
        System.assertEquals(
            2,
            [
                SELECT COUNT()
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
            ]
        );
        System.assertEquals(
            2,
            [
                SELECT COUNT()
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
            ]
        );
    }

    @IsTest
    static void dormantInternalPersistenceFirstRunRemainsIsolatedFromPublicApi() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entint'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(
                sourceOrg,
                'INTERNAL-FIRST-RUN'
            );

            String longAssetKey = 'package:';
            while (longAssetKey.length() < 250) {
                longAssetKey += 'x';
            }

            Security_Asset__c controlledAsset = createAsset(
                'Internal Controlled Package',
                longAssetKey,
                'Managed Package',
                'Paid',
                null
            );
            Security_Asset__c missingAsset = createAsset(
                'Internal Missing Package',
                'package:internal-missing',
                'Managed Package',
                'Free',
                null
            );
            Security_Asset__c unexpectedAsset = createAsset(
                'Internal Unexpected Package',
                'package:internal-unexpected',
                'Managed Package',
                'Free',
                null
            );
            createAssetSource(
                controlledAsset.Id,
                sourceOrg,
                'Package License',
                'PackageLicense',
                '0PL000000000061',
                controlledAsset.Name,
                'Package License',
                true
            );
            createAssetSource(
                missingAsset.Id,
                sourceOrg,
                'Package License',
                'PackageLicense',
                '0PL000000000062',
                missingAsset.Name,
                'Package License',
                false
            );
            createAssetSource(
                unexpectedAsset.Id,
                sourceOrg,
                'Package License',
                'PackageLicense',
                '0PL000000000063',
                unexpectedAsset.Name,
                'Package License',
                false
            );
            createRequiredRole(
                controlledAsset.Id,
                sourceOrg,
                'Finance',
                'Package License',
                true
            );
            createRequiredRole(
                missingAsset.Id,
                sourceOrg,
                'Operations',
                'Package License',
                true
            );
            createRequiredRole(
                unexpectedAsset.Id,
                sourceOrg,
                'Support',
                'Package License',
                true
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    (Id) UserInfo.getUserId(),
                    'Operations User',
                    'Operations',
                    'Platform'
                )
            };
            SecurityEntitlementComparisonService.testPackageAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>{
                buildActualAccess(
                    (Id) UserInfo.getUserId(),
                    'Operations User',
                    'Operations',
                    controlledAsset,
                    'Package Licence'
                ),
                buildActualAccess(
                    (Id) UserInfo.getUserId(),
                    'Operations User',
                    'Operations',
                    unexpectedAsset,
                    'Package Licence'
                )
            };
            SecurityEntitlementComparisonService.testExcludedActiveUsersWithoutRole = 1;

            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND FindingKey__c LIKE 'entitlement.%'
                ],
                'The isolated internal coverage path must start without stale output, so no replacement DELETE is exercised.'
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND DetailKey__c LIKE 'entitlement.%'
                ],
                'The isolated internal coverage path must start without stale detail output.'
            );

            // Retained private-writer coverage only: all public entry points are
            // separately asserted preview-only, and this first run cannot delete.
            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = SecurityEntitlementComparisonService.compareForScanInternal(
                scan.Id,
                true
            );
            Test.stopTest();

            System.assertEquals(1, result.missingAccessCount);
            System.assertEquals(2, result.unexpectedAccessCount);
            System.assertEquals(1, result.overLicensedUserCount);
            System.assertEquals(3, result.userDeltas.size());
            System.assert(!result.warnings.isEmpty());

            List<Security_Finding__c> findings = [
                SELECT Id, FindingKey__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND FindingKey__c LIKE 'entitlement.%'
            ];
            List<Security_Scan_Detail__c> details = [
                SELECT Id, DetailKey__c, DetailType__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND DetailKey__c LIKE 'entitlement.%'
            ];
            System.assertEquals(4, findings.size());
            System.assertEquals(6, details.size());

            Integer userDetailCount = 0;
            Integer roleDetailCount = 0;
            Integer truncatedKeyCount = 0;
            for (Security_Scan_Detail__c detail : details) {
                if (detail.DetailType__c == 'Entitlement User Delta') {
                    userDetailCount++;
                } else if (detail.DetailType__c == 'Entitlement Role Delta') {
                    roleDetailCount++;
                }
                if (detail.DetailKey__c.length() == 255) {
                    truncatedKeyCount++;
                }
            }
            System.assertEquals(3, userDetailCount);
            System.assertEquals(3, roleDetailCount);
            System.assert(
                truncatedKeyCount >= 2,
                'The isolated first-run path must retain deterministic long-key coverage.'
            );
        }
    }

    @IsTest
    static void previewPolicyCoverageCapsRoleSummariesAndUserDeltas() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entadm'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(sourceOrg, 'CAPS');

            List<Security_Asset__c> assets = new List<Security_Asset__c>();
            for (Integer assetIndex = 0; assetIndex < 6; assetIndex++) {
                String assetSuffix = String.valueOf(assetIndex);
                assets.add(
                    new Security_Asset__c(
                        Name = 'Cap Asset ' + assetSuffix,
                        AssetKey__c = 'ConnectedApplication:cap-' + assetSuffix,
                        AssetType__c = 'Connected App',
                        AssetStatus__c = 'Active',
                        PayType__c = 'Paid',
                        RequiredFunctionalRoles__c = buildRolePolicyText(101)
                    )
                );
            }
            Database.insert(assets, AccessLevel.SYSTEM_MODE);

            Integer sourceCounter = 1;
            for (Security_Asset__c asset : assets) {
                createAssetSource(
                    asset.Id,
                    sourceOrg,
                    'Connected App',
                    'ConnectedApplication',
                    '0SO0000000001' + String.valueOf(sourceCounter),
                    asset.Name,
                    null,
                    false
                );
                sourceCounter++;
            }

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testConnectedAppAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>();
            SecurityEntitlementComparisonService.testActiveUsers = buildManyUsers(
                101
            );

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = SecurityEntitlementComparisonService.previewPolicyCoverage(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(true, result.truncated);
            System.assertEquals(101, result.roleCount);
            System.assertEquals(100, result.roleSummaries.size());
            System.assertEquals(606, result.missingAccessCount);
            System.assertEquals(500, result.userDeltas.size());
            System.assert(
                hasWarning(
                    result,
                    'Role summaries were capped to the first 100 rows.'
                )
            );
            System.assert(
                hasWarning(
                    result,
                    'User entitlement deltas were capped to the first 500 rows.'
                )
            );
        }
    }

    @IsTest
    static void compareLatestUsesFallbackAssetRoleTextAndObservedConnectedAppUsage() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(sourceOrg, 'LATEST');
            Security_Asset__c asset = createAsset(
                'Latest Connected App',
                'ConnectedApplication:latest-app',
                'Connected App',
                'Paid',
                'Sales'
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Connected App',
                'ConnectedApplication',
                '0SO000000000777',
                'Latest Connected App',
                null,
                false
            );
            insertOAuthMetric(scan.Id);
            insertConnectedAppUsage(
                scan.Id,
                asset.Id,
                (Id) UserInfo.getUserId()
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    (Id) UserInfo.getUserId(),
                    'Latest User',
                    'Sales',
                    'Platform'
                )
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = compareLatestAs(
                adminUser
            );
            Test.stopTest();

            System.assertEquals(scan.Id, result.scanId);
            System.assertEquals(0, result.missingAccessCount);
            System.assertEquals(0, result.unexpectedAccessCount);
            System.assertEquals(1, result.roleSummaries.size());
            System.assertEquals(
                'Sales',
                result.roleSummaries[0].functionalRole
            );
        }
    }

    @IsTest
    static void compareLatestWarnsForLegacyScanWithoutSourceLookup() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Scan__c scan = createLegacyCompletedScan('LEGACY-LATEST');

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = compareLatestAs(
                adminUser
            );
            Test.stopTest();

            System.assertEquals(scan.Id, result.scanId);
            System.assertEquals(null, result.sourceOrgId);
            System.assert(
                hasWarning(
                    result,
                    'Using a legacy scan without Source_Org__c lookup context.'
                )
            );
        }
    }

    @IsTest
    static void previewPolicyCoverageUsesLiveFunctionalRoleFieldDiscoverySafely() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(
                sourceOrg,
                'LIVE-ROLE-DISCOVERY'
            );
            Security_Asset__c asset = createAsset(
                'Live Role Discovery Package',
                'package:live-role-discovery',
                'Managed Package',
                'Paid',
                null
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Package License',
                'PackageLicense',
                '0PL000000000095',
                'Live Role Discovery Package',
                'Package License',
                true
            );
            createRequiredRole(
                asset.Id,
                sourceOrg,
                'Sales',
                'Package License',
                true
            );
            SecurityEntitlementComparisonService.testPackageAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>();

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(scan.Id, result.scanId);
            System.assertEquals(1, result.policyAssetCount);
            System.assertEquals(0, result.unexpectedAccessCount);
            System.assert(
                result.warnings.size() > 0,
                'Live field discovery should either report a missing functional role field or users excluded because the field is blank.'
            );
        }
    }

    @IsTest
    static void previewPolicyCoverageUsesSelectedLiveRoleFieldAndExcludesBlankUsers() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );
        adminUser.Title = 'Sales';
        Database.update(adminUser, AccessLevel.SYSTEM_MODE);

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(
                sourceOrg,
                'LIVE-ROLE-USERS'
            );
            Security_Asset__c asset = createAsset(
                'Live Role User Package',
                'package:live-role-users',
                'Managed Package',
                'Paid',
                null
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Package License',
                'PackageLicense',
                '0PL000000000096',
                'Live Role User Package',
                'Package License',
                true
            );
            createRequiredRole(
                asset.Id,
                sourceOrg,
                'Sales',
                'Package License',
                true
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Title'
            };
            SecurityEntitlementComparisonService.testPackageAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>();

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            System.assert(
                result.activeUserCount >= 1,
                'The live User provider must retain the active test user with the selected role field populated.'
            );
            System.assertEquals(true, hasRoleSummary(result, 'Sales'));
            System.assert(
                result.missingAccessCount >= 1,
                'A role-matched active user without the expected package assignment must remain classified as missing access.'
            );
            System.assert(
                hasWarning(
                    result,
                    'active users without a functional role were excluded from the entitlement comparison.'
                ),
                'Blank values from the selected live role field must be excluded and reported.'
            );
        }
    }

    @IsTest
    static void previewPolicyCoverageUsesSalesforceUserLicenceProvider() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(
                sourceOrg,
                'USER-LICENCE'
            );
            Security_Asset__c asset = createAsset(
                'Platform Licence',
                'user-licence:platform',
                'Other',
                'Paid',
                null
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Salesforce User License',
                'UserLicense',
                '0UL000000000001',
                'Platform',
                'Salesforce User License',
                true
            );
            createRequiredRole(
                asset.Id,
                sourceOrg,
                'Support',
                'Salesforce User License',
                true
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    (Id) UserInfo.getUserId(),
                    'Support User',
                    'Support',
                    'Platform'
                ),
                buildUserContext(
                    fakeUserId(99),
                    'Unmapped Licence User',
                    'Other Role',
                    null
                )
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(2, result.activeUserCount);
            System.assertEquals(2, result.roleCount);
            System.assertEquals(0, result.missingAccessCount);
            System.assertEquals(0, result.unexpectedAccessCount);
            System.assertEquals(0, result.overLicensedUserCount);
        }
    }

    @IsTest
    static void previewPolicyCoverageUsesPermissionSetProviderWithoutAssignments() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(sourceOrg, 'LIVE-PSL');
            Security_Asset__c asset = createAsset(
                'Live PSL',
                'permission-set:live',
                'Permission Set',
                'Paid',
                null
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Permission Set License',
                'PermissionSetLicense',
                '0PL000000000071',
                'Live PSL',
                'Permission Set License',
                true
            );
            createRequiredRole(
                asset.Id,
                sourceOrg,
                'Operations',
                'Permission Set License',
                true
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    (Id) UserInfo.getUserId(),
                    'Operations User',
                    'Operations',
                    'Platform'
                )
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(1, result.missingAccessCount);
            System.assertEquals(0, result.unexpectedAccessCount);
        }
    }

    @IsTest
    static void previewPolicyCoverageUsesPackageProviderWithoutAssignments() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            PackageLicenceProviderProbeResult providerProbe = probePackageLicenceProvider();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(
                sourceOrg,
                'LIVE-PACKAGE'
            );
            Security_Asset__c asset = createAsset(
                'Live Package',
                'package:live',
                'Managed Package',
                'Paid',
                null
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Package License',
                'PackageLicense',
                '0PL000000000081',
                'Live Package',
                'Package License',
                true
            );
            createRequiredRole(
                asset.Id,
                sourceOrg,
                'Marketing',
                'Package License',
                true
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    (Id) UserInfo.getUserId(),
                    'Marketing User',
                    'Marketing',
                    'Platform'
                )
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            if (
                providerProbe.state == PACKAGE_PROVIDER_QUERY_EMPTY ||
                providerProbe.state == PACKAGE_PROVIDER_QUERY_ROWS
            ) {
                System.assertEquals(1, result.missingAccessCount);
                System.assertEquals(0, result.unexpectedAccessCount);
                System.assertEquals(
                    false,
                    hasWarning(result, 'Package Licence access was deferred'),
                    'A queryable Package Licence provider must not be reported as deferred.'
                );
            } else if (providerProbe.state == PACKAGE_PROVIDER_QUERY_REJECTED) {
                System.assertEquals(0, result.missingAccessCount);
                System.assertEquals(0, result.unexpectedAccessCount);
                System.assertEquals(0, result.overLicensedUserCount);
                System.assertEquals(0, result.userDeltas.size());
                System.assert(
                    hasWarning(
                        result,
                        'Package Licence access was deferred because UserPackageLicense could not be queried safely.'
                    )
                );
            } else if (providerProbe.state == PACKAGE_PROVIDER_INACCESSIBLE) {
                System.assertEquals(true, result.truncated);
                assertNoComparisonDeltas(result);
                System.assert(
                    result.warnings.contains(
                        'Package Licence access was deferred because required data could not be read safely.'
                    )
                );
            } else if (
                providerProbe.state == PACKAGE_PROVIDER_DESCRIBE_ABSENT
            ) {
                System.assertEquals(0, result.missingAccessCount);
                System.assertEquals(0, result.unexpectedAccessCount);
                System.assertEquals(0, result.overLicensedUserCount);
                System.assertEquals(0, result.userDeltas.size());
                System.assert(
                    result.warnings.contains(
                        'Package Licence access was deferred because UserPackageLicense is not available in this org.'
                    )
                );
            } else {
                System.assert(
                    false,
                    'The Package Licence provider probe returned an unsupported state.'
                );
            }
        }
    }

    @IsTest
    static void previewPolicyCoverageUsesLivePackageAssignmentProvider() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            PackageLicenceProviderProbeResult providerProbe = probePackageLicenceProvider();
            SObject assignment = providerProbe.assignmentRows.isEmpty()
                ? null
                : providerProbe.assignmentRows[0];
            Id assignmentUserId = assignment == null
                ? adminUser.Id
                : (Id) assignment.get('UserId');
            String packageLicenceSourceId = assignment == null
                ? null
                : String.valueOf(assignment.get('PackageLicenseId'));
            if (
                providerProbe.state == PACKAGE_PROVIDER_QUERY_REJECTED ||
                providerProbe.state == PACKAGE_PROVIDER_DESCRIBE_ABSENT ||
                providerProbe.state == PACKAGE_PROVIDER_INACCESSIBLE
            ) {
                packageLicenceSourceId = '0PL000000000081';
            }
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(
                sourceOrg,
                'LIVE-PACKAGE-ASSIGNMENT'
            );
            Security_Asset__c asset = createAsset(
                'Assigned Package',
                'package:assigned-live',
                'Managed Package',
                'Paid',
                null
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Package License',
                'PackageLicense',
                packageLicenceSourceId,
                'Assigned Package',
                'Package License',
                true
            );
            createRequiredRole(
                asset.Id,
                sourceOrg,
                'Package Assigned',
                'Package License',
                true
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    assignmentUserId,
                    'Package Assigned User',
                    'Package Assigned',
                    'Platform'
                )
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            if (providerProbe.state == PACKAGE_PROVIDER_QUERY_ROWS) {
                System.assertNotEquals(null, assignment);
                System.assertNotEquals(null, assignment.get('UserId'));
                System.assertNotEquals(
                    null,
                    assignment.get('PackageLicenseId')
                );
                System.assertEquals(1, result.activeUserCount);
                System.assertEquals(1, result.policyAssetCount);
                System.assertEquals(0, result.missingAccessCount);
                System.assertEquals(0, result.unexpectedAccessCount);
                System.assertEquals(0, result.overLicensedUserCount);
                System.assertEquals(0, result.userDeltas.size());
                System.assertEquals(
                    false,
                    hasWarning(result, 'Package Licence access was deferred'),
                    'A usable live Package Licence assignment must not be reported as deferred.'
                );
            } else if (providerProbe.state == PACKAGE_PROVIDER_QUERY_EMPTY) {
                System.assertEquals(1, result.activeUserCount);
                System.assertEquals(1, result.policyAssetCount);
                System.assertEquals(0, result.missingAccessCount);
                System.assertEquals(0, result.unexpectedAccessCount);
                System.assertEquals(0, result.overLicensedUserCount);
                System.assertEquals(0, result.userDeltas.size());
                System.assert(
                    hasWarning(
                        result,
                        'Package Licence access was deferred because no package licence source identifiers were available on the configured assets.'
                    )
                );
            } else if (providerProbe.state == PACKAGE_PROVIDER_QUERY_REJECTED) {
                System.assertEquals(1, result.activeUserCount);
                System.assertEquals(1, result.policyAssetCount);
                System.assertEquals(0, result.missingAccessCount);
                System.assertEquals(0, result.unexpectedAccessCount);
                System.assertEquals(0, result.overLicensedUserCount);
                System.assertEquals(0, result.userDeltas.size());
                System.assert(
                    hasWarning(
                        result,
                        'Package Licence access was deferred because UserPackageLicense could not be queried safely.'
                    )
                );
            } else if (providerProbe.state == PACKAGE_PROVIDER_INACCESSIBLE) {
                System.assertEquals(1, result.activeUserCount);
                System.assertEquals(1, result.policyAssetCount);
                System.assertEquals(true, result.truncated);
                assertNoComparisonDeltas(result);
                System.assert(
                    result.warnings.contains(
                        'Package Licence access was deferred because required data could not be read safely.'
                    )
                );
            } else if (
                providerProbe.state == PACKAGE_PROVIDER_DESCRIBE_ABSENT
            ) {
                System.assertEquals(1, result.activeUserCount);
                System.assertEquals(1, result.policyAssetCount);
                System.assertEquals(0, result.missingAccessCount);
                System.assertEquals(0, result.unexpectedAccessCount);
                System.assertEquals(0, result.overLicensedUserCount);
                System.assertEquals(0, result.userDeltas.size());
                System.assert(
                    result.warnings.contains(
                        'Package Licence access was deferred because UserPackageLicense is not available in this org.'
                    )
                );
            } else {
                System.assert(
                    false,
                    'The Package Licence provider probe returned an unsupported state.'
                );
            }
        }
    }

    @IsTest
    static void previewPolicyCoverageUsesLivePermissionSetAssignmentProvider() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );
        PermissionSetLicenceAssignmentFixtureResult assignmentResult = createPermissionSetLicenseAssignment(
            adminUser.Id
        );

        if (assignmentResult.selectedAssignment != null) {
            System.runAs(adminUser) {
                resetOverrides();
                PermissionSetLicenseAssign assignment = assignmentResult.selectedAssignment;
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM PermissionSetLicenseAssign
                        WHERE
                            AssigneeId = :adminUser.Id
                            AND PermissionSetLicenseId = :assignment.PermissionSetLicenseId
                    ],
                    'The live provider fixture must own the exact permission set licence assignment under test.'
                );
                Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
                Security_Scan__c scan = createCompletedScan(
                    sourceOrg,
                    'LIVE-PSL-ASSIGNMENT'
                );
                Security_Asset__c asset = createAsset(
                    'Assigned PSL',
                    'permission-set:assigned-live',
                    'Permission Set',
                    'Paid',
                    null
                );
                createAssetSource(
                    asset.Id,
                    sourceOrg,
                    'Permission Set License',
                    'PermissionSetLicense',
                    String.valueOf(assignment.PermissionSetLicenseId),
                    'Assigned PSL',
                    'Permission Set License',
                    true
                );
                createRequiredRole(
                    asset.Id,
                    sourceOrg,
                    'Permission Assigned',
                    'Permission Set License',
                    true
                );

                SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                    'Functional_Role__c'
                };
                SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                    buildUserContext(
                        adminUser.Id,
                        'Permission Assigned User',
                        'Permission Assigned',
                        'Platform'
                    )
                };

                Test.startTest();
                SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                    adminUser,
                    scan.Id
                );
                Test.stopTest();

                System.assertEquals(1, result.activeUserCount);
                System.assertEquals(1, result.policyAssetCount);
                System.assertEquals(0, result.missingAccessCount);
                System.assertEquals(0, result.unexpectedAccessCount);
                System.assertEquals(0, result.overLicensedUserCount);
                System.assertEquals(0, result.userDeltas.size());
                System.assertEquals(0, result.warnings.size());
            }
        } else {
            System.assertEquals(null, assignmentResult.selectedAssignment);
            System.assertEquals(
                true,
                assignmentResult.candidateEvaluationOccurred
            );
            System.assert(
                assignmentResult.evaluatedCandidateCount >=
                assignmentResult.assignmentCandidateCount,
                'The fixture must report a bounded assignment-candidate count within the evaluated candidate set.'
            );
            System.assert(
                !String.isBlank(assignmentResult.failureCategories),
                'A portable no-compatible-candidate outcome must include sanitised failure categories.'
            );
            System.assert(
                hasOnlySortedSanitisedStatusCategories(
                    assignmentResult.failureCategories
                ),
                'Failure detail must contain only sorted status-code categories, without licence names or raw platform messages.'
            );
            System.assertEquals(
                false,
                containsPotentialSalesforceRecordId(
                    assignmentResult.failureCategories
                ),
                'Failure categories must not contain record IDs.'
            );
            System.assertEquals(
                false,
                assignmentResult.failureCategories.contains(adminUser.Username),
                'Failure categories must not contain usernames.'
            );
        }
    }

    @IsTest
    static void compareLatestWarnsForMissingScanAndUnconfiguredPolicyAsset() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c deletedScan = createCompletedScan(
                sourceOrg,
                'DELETED-LOOKUP'
            );
            Id deletedScanId = deletedScan.Id;
            SecurityObservatoryTestAccess.deleteRecord(deletedScan);

            SecurityEntitlementComparisonService.EntitlementComparisonResult missingScanResult = previewPolicyCoverageAs(
                adminUser,
                deletedScanId
            );
            System.assertEquals(0, missingScanResult.policyAssetCount);
            System.assert(
                hasWarning(
                    missingScanResult,
                    'The requested scan was not found or is not accessible.'
                )
            );

            Security_Scan__c legacyScan = new Security_Scan__c();
            legacyScan.ScanDate__c = Date.today();
            legacyScan.ScanStatus__c = 'Completed';
            legacyScan.ScanType__c = 'Manual';
            legacyScan.StartedAt__c = System.now().addMinutes(-5);
            legacyScan.CompletedAt__c = System.now();
            legacyScan.CorrelationId__c = 'ENT-LEGACY-NO-POLICY';
            legacyScan.Summary__c = 'Legacy entitlement comparison test scan.';
            legacyScan.SourceOrgId__c = UserInfo.getOrganizationId();
            legacyScan.SourceOrgName__c = sourceOrg.Name;
            legacyScan.RetainUntil__c = Date.today().addDays(365);
            SecurityObservatoryTestAccess.insertScan(legacyScan);

            Security_Asset__c asset = createAsset(
                'Legacy Unconfigured Asset',
                'package:legacy-unconfigured',
                'Managed Package',
                'Free',
                null
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Package License',
                'PackageLicense',
                '0PL000000000095',
                'Legacy Unconfigured Asset',
                'Package License',
                false
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    (Id) UserInfo.getUserId(),
                    'Legacy User',
                    'Legacy Role',
                    'Platform'
                )
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult legacyResult = compareLatestAs(
                adminUser
            );
            Test.stopTest();

            System.assertEquals(legacyScan.Id, legacyResult.scanId);
            System.assertEquals(0, legacyResult.policyAssetCount);
            System.assertEquals(0, legacyResult.userDeltas.size());
            System.assert(
                hasWarning(
                    legacyResult,
                    'No entitlement policy assets were configured for the selected source org.'
                )
            );
        }
    }

    @IsTest
    static void previewPolicyCoverageHandlesEmptyAndMissingInputStates() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entadm'
        );

        System.runAs(adminUser) {
            resetOverrides();

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult latestResult = SecurityEntitlementComparisonService.compareLatest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult nullScanResult = SecurityEntitlementComparisonService.previewPolicyCoverage(
                null
            );
            Test.stopTest();

            System.assertEquals(0, latestResult.policyAssetCount);
            System.assert(
                hasWarning(
                    latestResult,
                    'No completed scan was found for the current local source org.'
                )
            );
            System.assertEquals(0, nullScanResult.policyAssetCount);
            System.assert(hasWarning(nullScanResult, 'scanId is required.'));

            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(sourceOrg, 'EMPTY');

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>();

            SecurityEntitlementComparisonService.EntitlementComparisonResult emptyResult = SecurityEntitlementComparisonService.previewPolicyCoverage(
                scan.Id
            );

            System.assertEquals(0, emptyResult.activeUserCount);
            System.assertEquals(0, emptyResult.policyAssetCount);
            System.assert(
                hasWarning(
                    emptyResult,
                    'No User functional role field could be detected.'
                )
            );
            System.assert(
                hasWarning(
                    emptyResult,
                    'No source-scoped Security_Asset_Source__c rows were found'
                )
            );

            Security_Scan__c sourceKeyFallbackScan = createLegacyCompletedScan(
                'SOURCE-KEY-FALLBACK'
            );
            Security_Scan__c clearSourceKey = new Security_Scan__c(
                Id = sourceKeyFallbackScan.Id,
                SourceOrgId__c = null
            );
            SecurityObservatoryTestAccess.updateRecord(clearSourceKey);

            SecurityEntitlementComparisonService.EntitlementComparisonResult sourceKeyFallbackResult = SecurityEntitlementComparisonService.previewPolicyCoverage(
                sourceKeyFallbackScan.Id
            );
            System.assertEquals(null, sourceKeyFallbackResult.sourceOrgId);
            System.assert(
                hasWarning(
                    sourceKeyFallbackResult,
                    'No source-scoped Security_Asset_Source__c rows were found'
                ),
                'A legacy scan without a stored source key must fail closed to the local org scope.'
            );
        }
    }

    @IsTest
    static void previewPolicyCoverageScopesAssetsToSelectedSourceOrgOnly() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c localSourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Source_Org__c remoteSourceOrg = createComparisonSourceOrg(
                'ORG_TEST_0002', // sensitive-data-scan: ignore
                'Remote Source Org',
                false
            );
            Security_Scan__c scan = createCompletedScan(
                localSourceOrg,
                'SOURCE-SCOPED'
            );

            Security_Asset__c localAsset = createAsset(
                'Scoped Local Package',
                'package:scoped-local',
                'Managed Package',
                'Paid',
                null
            );
            Security_Asset__c remoteAsset = createAsset(
                'Scoped Remote Package',
                'package:scoped-remote',
                'Managed Package',
                'Paid',
                null
            );
            createAssetSource(
                localAsset.Id,
                localSourceOrg,
                'Package License',
                'PackageLicense',
                '0PL000000000091',
                'Scoped Local Package',
                'Package License',
                true
            );
            createAssetSource(
                remoteAsset.Id,
                remoteSourceOrg,
                'Package License',
                'PackageLicense',
                '0PL000000000092',
                'Scoped Remote Package',
                'Package License',
                true
            );
            createRequiredRole(
                localAsset.Id,
                localSourceOrg,
                'Sales',
                'Package License',
                true
            );
            createRequiredRole(
                remoteAsset.Id,
                remoteSourceOrg,
                'Support',
                'Package License',
                true
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    (Id) UserInfo.getUserId(),
                    'Sales User',
                    'Sales',
                    'Platform'
                )
            };
            SecurityEntitlementComparisonService.testPackageAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>{
                buildActualAccess(
                    (Id) UserInfo.getUserId(),
                    'Sales User',
                    'Sales',
                    localAsset,
                    'Package Licence'
                )
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(1, result.policyAssetCount);
            System.assertEquals(1, result.roleCount);
            System.assertEquals(0, result.missingAccessCount);
            System.assertEquals(0, result.unexpectedAccessCount);
            System.assertEquals(true, hasRoleSummary(result, 'Sales'));
            System.assertEquals(false, hasRoleSummary(result, 'Support'));
        }
    }

    @IsTest
    static void calculateLiveAssignmentCapReservesSentinelAndHonoursMaximum() {
        Map<Integer, Integer> expectedCapsByBudget = new Map<Integer, Integer>{
            -5 => 0,
            0 => 0,
            1 => 0,
            2 => 1,
            1000 => 999,
            1001 => 1000,
            1002 => 1000,
            50000 => 1000
        };

        for (Integer budget : expectedCapsByBudget.keySet()) {
            SecurityEntitlementComparisonService.testLiveAssignmentRowBudget = budget;
            System.assertEquals(
                expectedCapsByBudget.get(budget),
                SecurityEntitlementComparisonService.calculateLiveAssignmentCap(),
                'The live assignment cap must reserve one sentinel row for budget ' +
                    budget +
                    '.'
            );
        }

        resetOverrides();
    }

    @IsTest
    static void packageLiveAssignmentMatrixDefersUnsafePopulations() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            LiveAssignmentFixture fixture = createLiveAssignmentFixture(
                'PACKAGE-LIVE-MATRIX',
                'Package Matrix',
                'Managed Package',
                'Package License',
                'PackageLicense',
                '0PL000000000145',
                'Package License',
                'Package Role',
                'Package Licence'
            );
            SecurityEntitlementComparisonService.testLiveAssignmentRowBudget = 1001;
            SecurityEntitlementComparisonService.testPackageAccessRecords = repeatAccessRecord(
                fixture.accessRecord,
                1000
            );
            SecurityEntitlementComparisonService.testPackageAssignmentQueryCount = 0;

            SecurityEntitlementComparisonService.EntitlementComparisonResult exactCapResult = previewPolicyCoverageAs(
                adminUser,
                fixture.scan.Id
            );

            System.assertEquals(false, exactCapResult.truncated);
            assertNoComparisonDeltas(exactCapResult);
            System.assertEquals(
                1,
                SecurityEntitlementComparisonService.testPackageAssignmentQueryCount
            );
            System.assert(
                SecurityEntitlementComparisonService.testPackageAssignmentQueryText.contains(
                    'WHERE PackageLicenseId IN :packageLicenseIds AND UserId IN :activeUserIds ORDER BY PackageLicenseId, UserId LIMIT 1001'
                )
            );
            System.assertEquals(
                false,
                SecurityEntitlementComparisonService.testPackageAssignmentQueryText.contains(
                    'USER_MODE'
                )
            );

            SecurityEntitlementComparisonService.testPackageAccessRecords = repeatAccessRecord(
                fixture.accessRecord,
                1001
            );
            SecurityEntitlementComparisonService.testPackageAssignmentQueryCount = 0;
            SecurityEntitlementComparisonService.EntitlementComparisonResult overflowResult = previewPolicyCoverageAs(
                adminUser,
                fixture.scan.Id
            );
            System.assertEquals(true, overflowResult.truncated);
            assertNoComparisonDeltas(overflowResult);
            System.assert(
                overflowResult.warnings.contains(
                    'Package Licence access was deferred because the live assignment population exceeded the safe comparison limit of 1,000 rows, so a partial population was not compared.'
                )
            );

            for (Integer insufficientBudget : new List<Integer>{ 0, 1 }) {
                SecurityEntitlementComparisonService.testLiveAssignmentRowBudget = insufficientBudget;
                SecurityEntitlementComparisonService.testPackageAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>{
                    fixture.accessRecord
                };
                SecurityEntitlementComparisonService.testPackageAssignmentQueryCount = 0;
                SecurityEntitlementComparisonService.EntitlementComparisonResult headroomResult = previewPolicyCoverageAs(
                    adminUser,
                    fixture.scan.Id
                );
                System.assertEquals(true, headroomResult.truncated);
                assertNoComparisonDeltas(headroomResult);
                System.assertEquals(
                    0,
                    SecurityEntitlementComparisonService.testPackageAssignmentQueryCount,
                    'A budget of ' +
                        insufficientBudget +
                        ' must not issue a Package Licence assignment query.'
                );
                System.assert(
                    headroomResult.warnings.contains(
                        'Package Licence access was deferred because no safe query-row headroom remained for a live assignment read.'
                    )
                );
            }

            SecurityEntitlementComparisonService.testLiveAssignmentRowBudget = 1001;
            SecurityEntitlementComparisonService.testInaccessibleLiveAssignmentSources = new Set<String>{
                'UserPackageLicense'
            };
            SecurityEntitlementComparisonService.testPackageAssignmentQueryCount = 0;
            SecurityEntitlementComparisonService.EntitlementComparisonResult inaccessibleResult = previewPolicyCoverageAs(
                adminUser,
                fixture.scan.Id
            );
            System.assertEquals(true, inaccessibleResult.truncated);
            assertNoComparisonDeltas(inaccessibleResult);
            System.assertEquals(
                0,
                SecurityEntitlementComparisonService.testPackageAssignmentQueryCount
            );
            System.assert(
                inaccessibleResult.warnings.contains(
                    'Package Licence access was deferred because required data could not be read safely.'
                )
            );

            SecurityEntitlementComparisonService.testInaccessibleLiveAssignmentSources = null;
            SecurityEntitlementComparisonService.testFailingLiveAssignmentQueries = new Set<String>{
                'UserPackageLicense'
            };
            SecurityEntitlementComparisonService.testPackageAssignmentQueryCount = 0;
            SecurityEntitlementComparisonService.EntitlementComparisonResult failureResult = previewPolicyCoverageAs(
                adminUser,
                fixture.scan.Id
            );
            assertNoComparisonDeltas(failureResult);
            System.assertEquals(
                1,
                SecurityEntitlementComparisonService.testPackageAssignmentQueryCount
            );
            System.assert(
                failureResult.warnings.contains(
                    'Package Licence access was deferred because UserPackageLicense could not be queried safely.'
                )
            );
            System.assertEquals(
                false,
                hasWarning(failureResult, 'RAW_PACKAGE_QUERY_FAILURE')
            );
        }
    }

    @IsTest
    static void permissionSetLiveAssignmentMatrixDefersUnsafePopulations() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            LiveAssignmentFixture fixture = createLiveAssignmentFixture(
                'PSL-LIVE-MATRIX',
                'PSL Matrix',
                'Permission Set',
                'Permission Set License',
                'PermissionSetLicense',
                '0PL000000000146',
                'Permission Set License',
                'Permission Role',
                'Permission Set Licence'
            );
            SecurityEntitlementComparisonService.testLiveAssignmentRowBudget = 1001;
            SecurityEntitlementComparisonService.testPermissionSetAccessRecords = repeatAccessRecord(
                fixture.accessRecord,
                1000
            );
            SecurityEntitlementComparisonService.testPermissionSetAssignmentQueryCount = 0;

            SecurityEntitlementComparisonService.EntitlementComparisonResult exactCapResult = previewPolicyCoverageAs(
                adminUser,
                fixture.scan.Id
            );
            System.assertEquals(false, exactCapResult.truncated);
            assertNoComparisonDeltas(exactCapResult);
            System.assertEquals(
                1,
                SecurityEntitlementComparisonService.testPermissionSetAssignmentQueryCount
            );
            System.assert(
                SecurityEntitlementComparisonService.testPermissionSetAssignmentQueryText.contains(
                    'WHERE PermissionSetLicenseId IN :permissionSetLicenseIds AND AssigneeId IN :activeUserIds ORDER BY PermissionSetLicenseId, AssigneeId LIMIT 1001'
                )
            );
            System.assertEquals(
                false,
                SecurityEntitlementComparisonService.testPermissionSetAssignmentQueryText.contains(
                    'USER_MODE'
                )
            );

            SecurityEntitlementComparisonService.testPermissionSetAccessRecords = repeatAccessRecord(
                fixture.accessRecord,
                1001
            );
            SecurityEntitlementComparisonService.testPermissionSetAssignmentQueryCount = 0;
            SecurityEntitlementComparisonService.EntitlementComparisonResult overflowResult = previewPolicyCoverageAs(
                adminUser,
                fixture.scan.Id
            );
            System.assertEquals(true, overflowResult.truncated);
            assertNoComparisonDeltas(overflowResult);
            System.assert(
                overflowResult.warnings.contains(
                    'Permission Set Licence access was deferred because the live assignment population exceeded the safe comparison limit of 1,000 rows, so a partial population was not compared.'
                )
            );

            for (Integer insufficientBudget : new List<Integer>{ 0, 1 }) {
                SecurityEntitlementComparisonService.testLiveAssignmentRowBudget = insufficientBudget;
                SecurityEntitlementComparisonService.testPermissionSetAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>{
                    fixture.accessRecord
                };
                SecurityEntitlementComparisonService.testPermissionSetAssignmentQueryCount = 0;
                SecurityEntitlementComparisonService.EntitlementComparisonResult headroomResult = previewPolicyCoverageAs(
                    adminUser,
                    fixture.scan.Id
                );
                System.assertEquals(true, headroomResult.truncated);
                assertNoComparisonDeltas(headroomResult);
                System.assertEquals(
                    0,
                    SecurityEntitlementComparisonService.testPermissionSetAssignmentQueryCount,
                    'A budget of ' +
                        insufficientBudget +
                        ' must not issue a Permission Set Licence assignment query.'
                );
                System.assert(
                    headroomResult.warnings.contains(
                        'Permission Set Licence access was deferred because no safe query-row headroom remained for a live assignment read.'
                    )
                );
            }

            SecurityEntitlementComparisonService.testLiveAssignmentRowBudget = 1001;
            SecurityEntitlementComparisonService.testInaccessibleLiveAssignmentSources = new Set<String>{
                'PermissionSetLicenseAssign'
            };
            SecurityEntitlementComparisonService.testPermissionSetAssignmentQueryCount = 0;
            SecurityEntitlementComparisonService.EntitlementComparisonResult inaccessibleResult = previewPolicyCoverageAs(
                adminUser,
                fixture.scan.Id
            );
            System.assertEquals(true, inaccessibleResult.truncated);
            assertNoComparisonDeltas(inaccessibleResult);
            System.assertEquals(
                0,
                SecurityEntitlementComparisonService.testPermissionSetAssignmentQueryCount
            );
            System.assert(
                inaccessibleResult.warnings.contains(
                    'Permission Set Licence access was deferred because required data could not be read safely.'
                )
            );

            SecurityEntitlementComparisonService.testInaccessibleLiveAssignmentSources = null;
            SecurityEntitlementComparisonService.testFailingLiveAssignmentQueries = new Set<String>{
                'PermissionSetLicenseAssign'
            };
            SecurityEntitlementComparisonService.testPermissionSetAssignmentQueryCount = 0;
            SecurityEntitlementComparisonService.EntitlementComparisonResult failureResult = previewPolicyCoverageAs(
                adminUser,
                fixture.scan.Id
            );
            assertNoComparisonDeltas(failureResult);
            System.assertEquals(
                1,
                SecurityEntitlementComparisonService.testPermissionSetAssignmentQueryCount
            );
            System.assert(
                failureResult.warnings.contains(
                    'Permission Set Licence access was deferred because PermissionSetLicenseAssign could not be queried safely.'
                )
            );
            System.assertEquals(
                false,
                hasWarning(failureResult, 'RAW_PERMISSION_SET_QUERY_FAILURE')
            );
        }
    }

    @IsTest
    static void deferredLiveAssignmentFamilyDoesNotPoisonSiblingFamily() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(
                sourceOrg,
                'LIVE-FAMILY-CONTINUATION'
            );
            Security_Asset__c packageAsset = createAsset(
                'Continuation Package',
                'package:continuation',
                'Managed Package',
                'Paid',
                null
            );
            Security_Asset__c permissionSetAsset = createAsset(
                'Continuation PSL',
                'permission-set:continuation',
                'Permission Set',
                'Paid',
                null
            );
            createAssetSource(
                packageAsset.Id,
                sourceOrg,
                'Package License',
                'PackageLicense',
                '0PL000000000147',
                'Continuation Package',
                'Package License',
                true
            );
            createAssetSource(
                permissionSetAsset.Id,
                sourceOrg,
                'Permission Set License',
                'PermissionSetLicense',
                '0PL000000000148',
                'Continuation PSL',
                'Permission Set License',
                true
            );
            createRequiredRole(
                packageAsset.Id,
                sourceOrg,
                'Continuation Role',
                'Package License',
                true
            );
            createRequiredRole(
                permissionSetAsset.Id,
                sourceOrg,
                'Continuation Role',
                'Permission Set License',
                true
            );
            Id userId = (Id) UserInfo.getUserId();
            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    userId,
                    'Continuation User',
                    'Continuation Role',
                    'Platform'
                )
            };
            SecurityEntitlementComparisonService.ActualAccessRecord packageAccess = buildActualAccess(
                userId,
                'Continuation User',
                'Continuation Role',
                packageAsset,
                'Package Licence'
            );
            SecurityEntitlementComparisonService.ActualAccessRecord permissionSetAccess = buildActualAccess(
                userId,
                'Continuation User',
                'Continuation Role',
                permissionSetAsset,
                'Permission Set Licence'
            );
            SecurityEntitlementComparisonService.testLiveAssignmentRowBudget = 1001;
            SecurityEntitlementComparisonService.testPackageAccessRecords = repeatAccessRecord(
                packageAccess,
                1001
            );
            SecurityEntitlementComparisonService.testPermissionSetAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>{
                permissionSetAccess
            };

            SecurityEntitlementComparisonService.EntitlementComparisonResult packageDeferredResult = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            assertNoComparisonDeltas(packageDeferredResult);
            System.assert(
                hasWarning(
                    packageDeferredResult,
                    'Package Licence access was deferred because the live assignment population exceeded'
                )
            );
            System.assertEquals(
                false,
                hasWarning(
                    packageDeferredResult,
                    'Permission Set Licence access was deferred'
                )
            );

            SecurityEntitlementComparisonService.testPackageAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>{
                packageAccess
            };
            SecurityEntitlementComparisonService.testPermissionSetAccessRecords = repeatAccessRecord(
                permissionSetAccess,
                1001
            );
            SecurityEntitlementComparisonService.EntitlementComparisonResult permissionSetDeferredResult = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            assertNoComparisonDeltas(permissionSetDeferredResult);
            System.assert(
                hasWarning(
                    permissionSetDeferredResult,
                    'Permission Set Licence access was deferred because the live assignment population exceeded'
                )
            );
            System.assertEquals(
                false,
                hasWarning(
                    permissionSetDeferredResult,
                    'Package Licence access was deferred'
                )
            );
        }
    }

    @IsTest
    static void previewPolicyCoverageWarnsForDeferredProvidersAndOtherEntitlements() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(
                sourceOrg,
                'DEFERRED-PROVIDERS'
            );

            Security_Asset__c otherAsset = createAsset(
                'Other Entitlement',
                'external:other',
                'Other',
                'Free',
                'Other Role'
            );
            Security_Asset__c packageAsset = createAsset(
                'Package Without Id',
                'package:no-id',
                'Managed Package',
                'Paid',
                null
            );
            Security_Asset__c permissionSetAsset = createAsset(
                'PSL Without Id',
                'permission-set:no-id',
                'Permission Set',
                'Paid',
                null
            );
            Security_Asset__c userLicenceAsset = createAsset(
                'User Licence Without Name',
                'user-licence:no-name',
                'Other',
                'Paid',
                null
            );

            createAssetSource(
                otherAsset.Id,
                sourceOrg,
                'Salesforce Feature',
                'ExternalEntitlement',
                'external-1',
                'Other Entitlement',
                null,
                false
            );
            createAssetSource(
                packageAsset.Id,
                sourceOrg,
                'Package License',
                'PackageLicense',
                'not-a-package-id',
                'Package Without Id',
                'Package License',
                true
            );
            createAssetSource(
                permissionSetAsset.Id,
                sourceOrg,
                'Permission Set License',
                'PermissionSetLicense',
                'not-a-psl-id',
                'PSL Without Id',
                'Permission Set License',
                true
            );
            createAssetSource(
                userLicenceAsset.Id,
                sourceOrg,
                'Salesforce User License',
                'UserLicense',
                '0UL000000000099',
                null,
                'Salesforce User License',
                true
            );
            createRequiredRole(
                packageAsset.Id,
                sourceOrg,
                'Package Role',
                'Package License',
                true
            );
            createRequiredRole(
                permissionSetAsset.Id,
                sourceOrg,
                'Permission Role',
                'Permission Set License',
                true
            );
            createRequiredRole(
                userLicenceAsset.Id,
                sourceOrg,
                'User Licence Role',
                'Salesforce User License',
                true
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    fakeUserId(11),
                    'Other User',
                    'Other Role',
                    'Platform'
                ),
                buildUserContext(
                    fakeUserId(12),
                    'Package User',
                    'Package Role',
                    'Platform'
                ),
                buildUserContext(
                    fakeUserId(13),
                    'Permission User',
                    'Permission Role',
                    'Platform'
                ),
                buildUserContext(
                    fakeUserId(14),
                    'Licence User',
                    'User Licence Role',
                    'Platform'
                )
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(0, result.missingAccessCount);
            System.assertEquals(0, result.unexpectedAccessCount);
            System.assertEquals(0, result.userDeltas.size());
            System.assert(
                hasWarning(
                    result,
                    'Package Licence access was deferred because no package licence source identifiers were available'
                )
            );
            System.assert(
                hasWarning(
                    result,
                    'Permission Set Licence access was deferred because no permission set licence source identifiers were available'
                )
            );
            System.assert(
                hasWarning(
                    result,
                    'Salesforce User Licence access was deferred because no user licence names were available'
                )
            );
            System.assert(
                hasWarning(
                    result,
                    'configured entitlement assets were classified as Other'
                )
            );
        }
    }

    @IsTest
    static void previewPolicyCoverageDerivesEntitlementTypeFromRequiredRolePolicy() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(
                sourceOrg,
                'POLICY-DERIVED-TYPE'
            );
            Security_Asset__c asset = createAsset(
                'Policy Derived App',
                'generic:connected-app',
                'Other',
                'Paid',
                null
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Salesforce Feature',
                'ExternalEntitlement',
                'generic-connected-app',
                'Policy Derived App',
                null,
                false
            );
            createRequiredRole(
                asset.Id,
                sourceOrg,
                'Analyst',
                'Connected App Access',
                true
            );

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    (Id) UserInfo.getUserId(),
                    'Analyst User',
                    'Analyst',
                    'Platform'
                )
            };
            SecurityEntitlementComparisonService.testConnectedAppAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>();

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(1, result.missingAccessCount);
            System.assertEquals(1, result.userDeltas.size());
            System.assertEquals(
                'Connected App',
                result.userDeltas[0].entitlementType
            );
            System.assertEquals('Missing Access', result.userDeltas[0].status);
        }
    }

    @IsTest
    static void previewPolicyCoverageIgnoresInvalidInjectedAccessRows() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            resetOverrides();
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_Scan__c scan = createCompletedScan(
                sourceOrg,
                'INVALID-ACCESS'
            );
            Security_Asset__c asset = createAsset(
                'Invalid Access Package',
                'package:invalid-access',
                'Managed Package',
                'Paid',
                null
            );
            createAssetSource(
                asset.Id,
                sourceOrg,
                'Package License',
                'PackageLicense',
                '0PL000000000093',
                'Invalid Access Package',
                'Package License',
                true
            );
            createRequiredRole(
                asset.Id,
                sourceOrg,
                'Sales',
                'Package License',
                true
            );

            SecurityEntitlementComparisonService.ActualAccessRecord nullUserAccess = buildActualAccess(
                (Id) UserInfo.getUserId(),
                'Sales User',
                'Sales',
                asset,
                'Package Licence'
            );
            nullUserAccess.userId = null;
            SecurityEntitlementComparisonService.ActualAccessRecord nullAssetAccess = buildActualAccess(
                (Id) UserInfo.getUserId(),
                'Sales User',
                'Sales',
                asset,
                'Package Licence'
            );
            nullAssetAccess.assetId = null;

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildUserContext(
                    (Id) UserInfo.getUserId(),
                    'Sales User',
                    'Sales',
                    'Platform'
                )
            };
            SecurityEntitlementComparisonService.testPackageAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>{
                null,
                nullUserAccess,
                nullAssetAccess
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = previewPolicyCoverageAs(
                adminUser,
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(1, result.missingAccessCount);
            System.assertEquals(0, result.unexpectedAccessCount);
            System.assertEquals(1, result.userDeltas.size());
            System.assertEquals('Missing Access', result.userDeltas[0].status);
        }
    }

    @IsTest
    static void compareForScanReturnsOverLicensedPreviewWithoutPersistingOutput() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );

        System.runAs(adminUser) {
            compareForScanReturnsOverLicensedPreviewAsAdmin();
        }
    }

    private static void compareForScanReturnsOverLicensedPreviewAsAdmin() {
        resetOverrides();
        Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
        Security_Scan__c scan = createCompletedScan(
            sourceOrg,
            'PREVIEW-OVERLICENSED'
        );
        Security_Asset__c asset = createAsset(
            'Preview Controlled Package',
            'package:preview-controlled',
            'Managed Package',
            'Paid',
            null
        );
        createAssetSource(
            asset.Id,
            sourceOrg,
            'Package License',
            'PackageLicense',
            '0PL000000000094',
            'Preview Controlled Package',
            'Package License',
            true
        );
        createRequiredRole(
            asset.Id,
            sourceOrg,
            'Finance',
            'Package License',
            true
        );

        SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
            'Functional_Role__c'
        };
        SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
            buildUserContext(
                (Id) UserInfo.getUserId(),
                'Ops User',
                'Ops',
                'Platform'
            )
        };
        SecurityEntitlementComparisonService.testPackageAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>{
            buildActualAccess(
                (Id) UserInfo.getUserId(),
                'Ops User',
                'Ops',
                asset,
                'Package Licence'
            )
        };

        Test.startTest();
        SecurityEntitlementComparisonService.EntitlementComparisonResult firstResult = SecurityEntitlementComparisonService.compareForScan(
            scan.Id
        );
        SecurityEntitlementComparisonService.EntitlementComparisonResult repeatedResult = SecurityEntitlementComparisonService.compareForScan(
            scan.Id
        );
        Integer dmlRows = Limits.getDmlRows();
        Test.stopTest();

        for (
            SecurityEntitlementComparisonService.EntitlementComparisonResult result : new List<SecurityEntitlementComparisonService.EntitlementComparisonResult>{
                firstResult,
                repeatedResult
            }
        ) {
            System.assertEquals(scan.Id, result.scanId);
            System.assertEquals(0, result.missingAccessCount);
            System.assertEquals(1, result.unexpectedAccessCount);
            System.assertEquals(1, result.overLicensedUserCount);
            System.assertEquals(1, result.userDeltas.size());
            System.assertEquals('Over-Licensed', result.userDeltas[0].status);
        }
        System.assertEquals(
            0,
            dmlRows,
            'Repeated public compareForScan calls must not persist entitlement output.'
        );
        System.assertEquals(
            0,
            [
                SELECT COUNT()
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND FindingKey__c LIKE 'entitlement.%'
            ]
        );
        System.assertEquals(
            0,
            [
                SELECT COUNT()
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND DetailKey__c LIKE 'entitlement.%'
            ]
        );
    }

    @IsTest
    static void compareForScanClassifiesMixedAccessWithLongKeysWithoutSideEffects() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'entown'
        );
        User alphaUser = SecurityObservatoryTestAccess.createAdminUser(
            'entalpha'
        );
        User zuluUser = SecurityObservatoryTestAccess.createAdminUser(
            'entzulu'
        );

        System.runAs(adminUser) {
            compareForScanClassifiesMixedAccessWithoutSideEffectsAsAdmin(
                alphaUser,
                zuluUser
            );
        }
    }

    private static void compareForScanClassifiesMixedAccessWithoutSideEffectsAsAdmin(
        User alphaUser,
        User zuluUser
    ) {
        resetOverrides();
        Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
        Security_Scan__c scan = createCompletedScan(
            sourceOrg,
            'MIXED-ACCESS-LONG-KEYS'
        );

        String longAssetKey = 'package:';
        while (longAssetKey.length() < 250) {
            longAssetKey += 'x';
        }

        Security_Asset__c controlledPackage = createAsset(
            'Controlled Policy Package',
            longAssetKey,
            'Other',
            'Paid',
            null
        );
        Security_Asset__c freePermissionSet = createAsset(
            'Free Policy Permission Set',
            'policy:permission-set:free-one',
            'Other',
            'Free',
            null
        );
        Security_Asset__c secondFreePermissionSet = createAsset(
            'Second Free Policy Permission Set',
            'policy:permission-set:free-two',
            'Other',
            'Free',
            null
        );
        Security_Asset__c userLicence = createAsset(
            'Policy User Licence',
            'policy:user-licence',
            'Other',
            'Free',
            null
        );
        Security_Asset__c unconfiguredAsset = createAsset(
            'Unconfigured Access Asset',
            'unconfigured:access',
            'Other',
            'Free',
            null
        );

        createAssetSource(
            controlledPackage.Id,
            sourceOrg,
            'Package License',
            'PackageLicense',
            '0PL000000000149',
            controlledPackage.Name,
            'Package License',
            true
        );
        createAssetSource(
            freePermissionSet.Id,
            sourceOrg,
            'Permission Set License',
            'PermissionSetLicense',
            '0PL000000000150',
            freePermissionSet.Name,
            'Permission Set License',
            false
        );
        createAssetSource(
            secondFreePermissionSet.Id,
            sourceOrg,
            'Permission Set License',
            'PermissionSetLicense',
            '0PL000000000151',
            secondFreePermissionSet.Name,
            'Permission Set License',
            false
        );
        createAssetSource(
            userLicence.Id,
            sourceOrg,
            'Salesforce Feature',
            'ExternalEntitlement',
            'external-user-licence',
            userLicence.Name,
            null,
            false
        );
        createRequiredRole(
            controlledPackage.Id,
            sourceOrg,
            'Finance',
            'Package License',
            true
        );
        createRequiredRole(
            freePermissionSet.Id,
            sourceOrg,
            'Support',
            'Permission Set License',
            true
        );
        createRequiredRole(
            secondFreePermissionSet.Id,
            sourceOrg,
            'Audit',
            'Permission Set License',
            true
        );
        createRequiredRole(
            userLicence.Id,
            sourceOrg,
            'HR',
            'Salesforce User License',
            true
        );

        Id currentUserId = (Id) UserInfo.getUserId();

        SecurityEntitlementComparisonService.ActualAccessRecord controlledAccess = buildActualAccess(
            currentUserId,
            'Operations User',
            'Operations',
            controlledPackage,
            'Package Licence'
        );
        controlledAccess.functionalRole = null;
        SecurityEntitlementComparisonService.ActualAccessRecord ignoredAccess = buildActualAccess(
            currentUserId,
            'Operations User',
            'Operations',
            unconfiguredAsset,
            'Package Licence'
        );

        SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
            'Functional_Role__c'
        };
        SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
            buildUserContext(
                currentUserId,
                'Operations User',
                'Operations',
                'Platform'
            ),
            buildUserContext(alphaUser.Id, 'Alpha User', 'Guest', 'Platform'),
            buildUserContext(zuluUser.Id, 'Zulu User', 'Guest', 'Platform')
        };
        SecurityEntitlementComparisonService.testPackageAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>{
            controlledAccess,
            ignoredAccess
        };
        SecurityEntitlementComparisonService.testPermissionSetAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>{
            buildActualAccess(
                alphaUser.Id,
                'Alpha User',
                'Guest',
                freePermissionSet,
                'Permission Set Licence'
            ),
            buildActualAccess(
                zuluUser.Id,
                'Zulu User',
                'Guest',
                secondFreePermissionSet,
                'Permission Set Licence'
            )
        };
        SecurityEntitlementComparisonService.testSalesforceUserLicenceAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>();

        Test.startTest();
        SecurityEntitlementComparisonService.EntitlementComparisonResult firstResult = SecurityEntitlementComparisonService.compareForScan(
            scan.Id
        );
        SecurityEntitlementComparisonService.EntitlementComparisonResult repeatedResult = SecurityEntitlementComparisonService.compareForScan(
            scan.Id
        );
        Integer dmlRows = Limits.getDmlRows();
        Test.stopTest();

        for (
            SecurityEntitlementComparisonService.EntitlementComparisonResult result : new List<SecurityEntitlementComparisonService.EntitlementComparisonResult>{
                firstResult,
                repeatedResult
            }
        ) {
            System.assertEquals(0, result.missingAccessCount);
            System.assertEquals(3, result.unexpectedAccessCount);
            System.assertEquals(1, result.overLicensedUserCount);
            System.assertEquals(3, result.userDeltas.size());

            Integer overLicensedDeltas = 0;
            Integer unexpectedDeltas = 0;
            for (
                SecurityEntitlementComparisonService.UserEntitlementDelta delta : result.userDeltas
            ) {
                if (delta.status == 'Over-Licensed') {
                    overLicensedDeltas++;
                    System.assertEquals(controlledPackage.Id, delta.assetId);
                    System.assertEquals(longAssetKey, delta.assetKeyInternal);
                    System.assertEquals(250, delta.assetKeyInternal.length());
                } else if (delta.status == 'Unexpected Access') {
                    unexpectedDeltas++;
                }
            }
            System.assertEquals(1, overLicensedDeltas);
            System.assertEquals(2, unexpectedDeltas);
        }
        System.assertEquals(
            0,
            dmlRows,
            'Long-key comparison must remain side-effect free across repeated public calls.'
        );
        System.assertEquals(
            0,
            [
                SELECT COUNT()
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND FindingKey__c LIKE 'entitlement.%'
            ]
        );
        System.assertEquals(
            0,
            [
                SELECT COUNT()
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND DetailKey__c LIKE 'entitlement.%'
            ]
        );
    }

    private static SecurityEntitlementComparisonService.EntitlementComparisonResult compareLatestAs(
        User adminUser
    ) {
        System.assertEquals(
            adminUser.Id,
            UserInfo.getUserId(),
            'The comparison caller must be the Admin user that owns the entitlement fixtures.'
        );
        return SecurityEntitlementComparisonService.compareLatest();
    }

    private static SecurityEntitlementComparisonService.EntitlementComparisonResult previewPolicyCoverageAs(
        User adminUser,
        Id scanId
    ) {
        System.assertEquals(
            adminUser.Id,
            UserInfo.getUserId(),
            'The preview caller must be the Admin user that owns the entitlement fixtures.'
        );
        return SecurityEntitlementComparisonService.previewPolicyCoverage(
            scanId
        );
    }

    private static void resetOverrides() {
        SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = null;
        SecurityEntitlementComparisonService.testActiveUsers = null;
        SecurityEntitlementComparisonService.testExcludedActiveUsersWithoutRole = null;
        SecurityEntitlementComparisonService.testConnectedAppAccessRecords = null;
        SecurityEntitlementComparisonService.testPackageAccessRecords = null;
        SecurityEntitlementComparisonService.testPermissionSetAccessRecords = null;
        SecurityEntitlementComparisonService.testSalesforceUserLicenceAccessRecords = null;
        SecurityEntitlementComparisonService.testLiveAssignmentRowBudget = null;
        SecurityEntitlementComparisonService.testInaccessibleLiveAssignmentSources = null;
        SecurityEntitlementComparisonService.testFailingLiveAssignmentQueries = null;
        SecurityEntitlementComparisonService.testPackageAssignmentQueryCount = null;
        SecurityEntitlementComparisonService.testPermissionSetAssignmentQueryCount = null;
        SecurityEntitlementComparisonService.testPackageAssignmentQueryText = null;
        SecurityEntitlementComparisonService.testPermissionSetAssignmentQueryText = null;
    }

    private static LiveAssignmentFixture createLiveAssignmentFixture(
        String suffix,
        String assetName,
        String assetType,
        String sourceType,
        String sourceObjectApiName,
        String sourceRecordId,
        String licenceSource,
        String functionalRole,
        String entitlementType
    ) {
        Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
        LiveAssignmentFixture fixture = new LiveAssignmentFixture();
        fixture.scan = createCompletedScan(sourceOrg, suffix);
        fixture.asset = createAsset(
            assetName,
            sourceObjectApiName.toLowerCase() + ':' + suffix.toLowerCase(),
            assetType,
            'Paid',
            null
        );
        createAssetSource(
            fixture.asset.Id,
            sourceOrg,
            sourceType,
            sourceObjectApiName,
            sourceRecordId,
            assetName,
            licenceSource,
            true
        );
        createRequiredRole(
            fixture.asset.Id,
            sourceOrg,
            functionalRole,
            sourceType,
            true
        );

        Id userId = (Id) UserInfo.getUserId();
        SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
            'Functional_Role__c'
        };
        SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
            buildUserContext(
                userId,
                assetName + ' User',
                functionalRole,
                'Platform'
            )
        };
        fixture.accessRecord = buildActualAccess(
            userId,
            assetName + ' User',
            functionalRole,
            fixture.asset,
            entitlementType
        );
        return fixture;
    }

    private static List<SecurityEntitlementComparisonService.ActualAccessRecord> repeatAccessRecord(
        SecurityEntitlementComparisonService.ActualAccessRecord accessRecord,
        Integer count
    ) {
        List<SecurityEntitlementComparisonService.ActualAccessRecord> records = new List<SecurityEntitlementComparisonService.ActualAccessRecord>();
        for (Integer index = 0; index < count; index++) {
            records.add(accessRecord);
        }
        return records;
    }

    private static void assertNoComparisonDeltas(
        SecurityEntitlementComparisonService.EntitlementComparisonResult result
    ) {
        System.assertEquals(0, result.missingAccessCount);
        System.assertEquals(0, result.unexpectedAccessCount);
        System.assertEquals(0, result.overLicensedUserCount);
        System.assertEquals(0, result.userDeltas.size());
    }

    private static PackageLicenceProviderProbeResult probePackageLicenceProvider() {
        PackageLicenceProviderProbeResult result = new PackageLicenceProviderProbeResult();
        Schema.SObjectType providerType = Schema.getGlobalDescribe()
            .get('UserPackageLicense');
        if (providerType == null) {
            result.state = PACKAGE_PROVIDER_DESCRIBE_ABSENT;
            return result;
        }

        Schema.DescribeSObjectResult providerDescribe = providerType.getDescribe();
        Map<String, Schema.SObjectField> fieldsByName = providerDescribe.fields.getMap();
        if (
            !providerDescribe.isAccessible() ||
            fieldsByName.get('UserId') == null ||
            !fieldsByName.get('UserId').getDescribe().isAccessible() ||
            fieldsByName.get('PackageLicenseId') == null ||
            !fieldsByName.get('PackageLicenseId').getDescribe().isAccessible()
        ) {
            result.state = PACKAGE_PROVIDER_INACCESSIBLE;
            return result;
        }

        try {
            result.assignmentRows = Database.query(
                'SELECT UserId, PackageLicenseId ' +
                    'FROM UserPackageLicense ' +
                    'WITH USER_MODE ' +
                    'ORDER BY PackageLicenseId, UserId ' +
                    'LIMIT 1'
            );
            result.state = result.assignmentRows.isEmpty()
                ? PACKAGE_PROVIDER_QUERY_EMPTY
                : PACKAGE_PROVIDER_QUERY_ROWS;
        } catch (QueryException queryFailure) {
            result.state = PACKAGE_PROVIDER_QUERY_REJECTED;
        }

        return result;
    }

    private static PermissionSetLicenceAssignmentFixtureResult createPermissionSetLicenseAssignment(
        Id assigneeId
    ) {
        PermissionSetLicenceAssignmentFixtureResult fixtureResult = new PermissionSetLicenceAssignmentFixtureResult();
        List<PermissionSetLicense> licenceCandidates = [
            SELECT Id, TotalLicenses, UsedLicenses
            FROM PermissionSetLicense
            WHERE Status = 'Active'
            ORDER BY DeveloperName ASC, Id ASC
            LIMIT 200
        ];
        fixtureResult.candidateEvaluationOccurred = true;
        fixtureResult.evaluatedCandidateCount = licenceCandidates.size();
        List<PermissionSetLicense> availableLicenceCandidates = new List<PermissionSetLicense>();
        Set<Id> availableLicenceIds = new Set<Id>();

        for (PermissionSetLicense licenceCandidate : licenceCandidates) {
            if (
                hasAvailablePermissionSetLicenceCapacity(licenceCandidate) &&
                availableLicenceIds.add(licenceCandidate.Id)
            ) {
                availableLicenceCandidates.add(licenceCandidate);
            }
        }

        Set<Id> alreadyAssignedLicenceIds = new Set<Id>();
        if (!availableLicenceIds.isEmpty()) {
            for (PermissionSetLicenseAssign existingAssignment : [
                SELECT PermissionSetLicenseId
                FROM PermissionSetLicenseAssign
                WHERE
                    AssigneeId = :assigneeId
                    AND PermissionSetLicenseId IN :availableLicenceIds
            ]) {
                alreadyAssignedLicenceIds.add(
                    existingAssignment.PermissionSetLicenseId
                );
            }
        }

        List<PermissionSetLicenseAssign> candidateAssignments = new List<PermissionSetLicenseAssign>();
        for (
            PermissionSetLicense licenceCandidate : availableLicenceCandidates
        ) {
            if (alreadyAssignedLicenceIds.contains(licenceCandidate.Id)) {
                continue;
            }

            candidateAssignments.add(
                new PermissionSetLicenseAssign(
                    AssigneeId = assigneeId,
                    PermissionSetLicenseId = licenceCandidate.Id
                )
            );
        }
        fixtureResult.assignmentCandidateCount = candidateAssignments.size();

        Set<String> failureCategories = new Set<String>();
        if (licenceCandidates.isEmpty()) {
            failureCategories.add('NO_ACTIVE_CANDIDATES');
        } else if (availableLicenceCandidates.isEmpty()) {
            failureCategories.add('NO_SPARE_CAPACITY');
        } else if (candidateAssignments.isEmpty()) {
            failureCategories.add('NO_UNASSIGNED_CANDIDATES');
        }

        if (candidateAssignments.isEmpty()) {
            fixtureResult.failureCategories = formatPermissionSetLicenceFailureCategories(
                failureCategories
            );
            return fixtureResult;
        }

        List<Database.SaveResult> saveResults = Database.insert(
            candidateAssignments,
            false
        );
        PermissionSetLicenseAssign selectedAssignment;
        for (
            Integer resultIndex = 0;
            resultIndex < saveResults.size();
            resultIndex++
        ) {
            Database.SaveResult saveResult = saveResults[resultIndex];
            if (saveResult.isSuccess()) {
                if (selectedAssignment == null) {
                    selectedAssignment = candidateAssignments[resultIndex];
                }
                continue;
            }

            if (saveResult.getErrors().isEmpty()) {
                failureCategories.add('UNCLASSIFIED_DML_FAILURE');
                continue;
            }

            for (Database.Error saveError : saveResult.getErrors()) {
                failureCategories.add(
                    String.valueOf(saveError.getStatusCode())
                );
            }
        }

        fixtureResult.selectedAssignment = selectedAssignment;
        fixtureResult.failureCategories = formatPermissionSetLicenceFailureCategories(
            failureCategories
        );
        return fixtureResult;
    }

    private static Boolean hasAvailablePermissionSetLicenceCapacity(
        PermissionSetLicense licenceCandidate
    ) {
        if (
            licenceCandidate.TotalLicenses == null ||
            licenceCandidate.TotalLicenses < 0
        ) {
            return true;
        }

        if (licenceCandidate.TotalLicenses == 0) {
            return false;
        }

        return (licenceCandidate.UsedLicenses == null ||
        licenceCandidate.UsedLicenses < licenceCandidate.TotalLicenses);
    }

    private static String formatPermissionSetLicenceFailureCategories(
        Set<String> failureCategories
    ) {
        List<String> sortedCategories = new List<String>(failureCategories);
        if (sortedCategories.isEmpty()) {
            sortedCategories.add('NONE_REPORTED');
        }
        sortedCategories.sort();
        return String.join(sortedCategories, ', ');
    }

    private static Boolean hasOnlySortedSanitisedStatusCategories(
        String failureCategories
    ) {
        if (String.isBlank(failureCategories)) {
            return false;
        }

        List<String> categories = failureCategories.split(', ');
        List<String> sortedCategories = new List<String>(categories);
        sortedCategories.sort();
        if (
            String.join(categories, ', ') != String.join(sortedCategories, ', ')
        ) {
            return false;
        }

        Pattern safeCategoryPattern = Pattern.compile('[A-Z][A-Z0-9_]*');
        for (String category : categories) {
            if (!safeCategoryPattern.matcher(category).matches()) {
                return false;
            }
        }

        return true;
    }

    private static Boolean containsPotentialSalesforceRecordId(
        String failureCategories
    ) {
        Pattern alphanumericPattern = Pattern.compile('[A-Za-z0-9]+');
        for (String category : failureCategories.split(', ')) {
            if (
                (category.length() == 15 || category.length() == 18) &&
                alphanumericPattern.matcher(category).matches()
            ) {
                return true;
            }
        }

        return false;
    }

    private static Security_Finding__c buildSeededFinding(
        Security_Scan__c scan,
        String findingKey,
        String status,
        String evidenceType
    ) {
        Security_Finding__c finding = new Security_Finding__c(
            SecurityScan__c = scan.Id,
            Source_Org__c = scan.Source_Org__c,
            ScanDate__c = scan.ScanDate__c,
            FindingKey__c = findingKey,
            FindingFingerprint__c = 'fixture-' + findingKey,
            Title__c = 'Retained entitlement fixture',
            Category__c = 'Other',
            Severity__c = 'Info',
            Status__c = status,
            DeltaStatus__c = 'Existing',
            RiskScore__c = 10,
            Evidence__c = 'Sanitised retained entitlement fixture.',
            Recommendation__c = 'Preserve this fixture without automated changes.',
            SourceObjectApiName__c = 'Security_Asset_Required_Role__c',
            SourceRecordName__c = 'Retained entitlement fixture',
            ExternalSystem__c = 'Salesforce',
            ObservedAt__c = System.now().addDays(-1),
            FirstSeenAt__c = System.now().addDays(-2),
            LastSeenAt__c = System.now().addDays(-1),
            SensitiveDataRedacted__c = true,
            SecurityRelevant__c = true,
            RetainUntil__c = scan.RetainUntil__c
        );
        SecurityEvidenceType.setFindingType(finding, evidenceType);
        return finding;
    }

    private static Security_Scan_Detail__c buildSeededDetail(
        Security_Scan__c scan,
        String detailKey,
        String findingKey,
        String evidenceType
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c(
            SecurityScan__c = scan.Id,
            Source_Org__c = scan.Source_Org__c,
            DetailKey__c = detailKey,
            Section__c = 'Entitlements',
            MetricKey__c = 'entitlement.fixture.metric',
            FindingKey__c = findingKey,
            DetailType__c = 'Entitlement Fixture',
            Status__c = 'Retained fixture',
            LastObservedAt__c = System.now().addDays(-1),
            RiskLevel__c = 'Info',
            Evidence__c = 'Sanitised retained entitlement detail fixture.',
            Recommendation__c = 'Preserve this fixture without automated changes.',
            SensitiveDataRedacted__c = true,
            RetainUntil__c = scan.RetainUntil__c
        );
        SecurityEvidenceType.setDetailType(detail, evidenceType);
        return detail;
    }

    private static Security_Scan__c createCompletedScan(
        Security_Source_Org__c sourceOrg,
        String suffix
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Completed';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now().addMinutes(-5);
        scan.CompletedAt__c = System.now();
        scan.CorrelationId__c = 'ENT-' + suffix;
        scan.Summary__c = 'Completed entitlement comparison test scan.';
        scan.Source_Org__c = sourceOrg.Id;
        scan.SourceOrgId__c = sourceOrg.Org_Id__c;
        scan.SourceOrgName__c = sourceOrg.Name;
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static Security_Scan__c createLegacyCompletedScan(String suffix) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Completed';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now().addMinutes(-5);
        scan.CompletedAt__c = System.now();
        scan.CorrelationId__c = 'ENT-' + suffix;
        scan.Summary__c = 'Completed legacy entitlement comparison test scan.';
        scan.SourceOrgId__c = UserInfo.getOrganizationId();
        scan.SourceOrgName__c = 'Legacy Entitlement Org';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);

        Security_Scan__c legacyUpdate = new Security_Scan__c(Id = scan.Id);
        legacyUpdate.put('Source_Org__c', null);
        SecurityObservatoryTestAccess.updateRecord(legacyUpdate);
        return scan;
    }

    private static Security_Source_Org__c createComparisonSourceOrg(
        String orgId,
        String name,
        Boolean isLocal
    ) {
        Security_Source_Org__c sourceOrg = new Security_Source_Org__c();
        sourceOrg.Name = name;
        sourceOrg.Org_Id__c = orgId;
        sourceOrg.Org_Alias__c = name;
        sourceOrg.Org_Type__c = 'Sandbox';
        sourceOrg.Is_Local__c = isLocal;
        sourceOrg.Is_Active__c = true;
        sourceOrg.Last_Seen_At__c = System.now();
        SecurityObservatoryTestAccess.insertRecord(sourceOrg);
        return sourceOrg;
    }

    private static Security_Asset__c createAsset(
        String name,
        String assetKey,
        String assetType,
        String payType,
        String requiredFunctionalRoles
    ) {
        Security_Asset__c asset = new Security_Asset__c();
        asset.Name = name;
        asset.AssetKey__c = assetKey;
        asset.AssetType__c = assetType;
        asset.AssetStatus__c = 'Active';
        asset.ExternalSystem__c = 'Salesforce';
        asset.PayType__c = payType;
        asset.RequiredFunctionalRoles__c = requiredFunctionalRoles;
        SecurityObservatoryTestAccess.insertRecord(asset);
        return asset;
    }

    private static void createAssetSource(
        Id assetId,
        Security_Source_Org__c sourceOrg,
        String sourceType,
        String sourceObjectApiName,
        String sourceRecordId,
        String sourceRecordName,
        String licenceSource,
        Boolean controlled
    ) {
        Security_Asset_Source__c source = new Security_Asset_Source__c();
        source.SecurityAsset__c = assetId;
        source.AssetSourceKey__c =
            sourceOrg.Org_Id__c +
            '|' +
            sourceObjectApiName +
            '|' +
            sourceRecordId;
        source.SourceOrgId__c = sourceOrg.Org_Id__c;
        source.SourceOrgName__c = sourceOrg.Name;
        source.SourceOrgType__c = 'Sandbox';
        source.SourceType__c = sourceType;
        source.SourceObjectApiName__c = sourceObjectApiName;
        source.SourceRecordId__c = sourceRecordId;
        source.SourceRecordName__c = sourceRecordName;
        source.SourceStatus__c = 'Active';
        source.LicenceSource__c = licenceSource;
        source.IsPaidOrControlledLicence__c = controlled;
        source.FirstSeenAt__c = System.now();
        source.LastSeenAt__c = System.now();
        source.LastChangedAt__c = System.now();
        source.SnapshotHash__c = 'hash-' + sourceRecordId;
        source.Evidence__c = 'Sanitised source evidence.';
        source.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(source);
    }

    private static void createRequiredRole(
        Id assetId,
        Security_Source_Org__c sourceOrg,
        String functionalRole,
        String expectedLicenceType,
        Boolean isRequired
    ) {
        Security_Asset_Required_Role__c requiredRole = new Security_Asset_Required_Role__c();
        requiredRole.SecurityAsset__c = assetId;
        requiredRole.EntitlementKey__c =
            assetId +
            '|' +
            functionalRole +
            '|' +
            expectedLicenceType;
        requiredRole.FunctionalRole__c = functionalRole;
        requiredRole.EntitlementGroup__c = 'Functional Entitlements';
        requiredRole.RequiredAccessLevel__c = 'User';
        requiredRole.ExpectedLicenceType__c = expectedLicenceType;
        requiredRole.IsRequired__c = isRequired;
        requiredRole.SourceOrgId__c = sourceOrg.Org_Id__c;
        requiredRole.SourceOrgName__c = sourceOrg.Name;
        requiredRole.SourceOrgType__c = 'Sandbox';
        SecurityObservatoryTestAccess.insertRecord(requiredRole);
    }

    private static void insertOAuthMetric(Id scanId) {
        Security_Metric__c metric = new Security_Metric__c();
        metric.SecurityScan__c = scanId;
        metric.ScanDate__c = Date.today();
        metric.Section__c = 'OAuth';
        metric.MetricKey__c = 'oauth.active_token_count';
        metric.MetricLabel__c = 'Active OAuth Tokens';
        metric.MetricType__c = 'Count';
        metric.NumberValue__c = 1;
        metric.Severity__c = 'Info';
        metric.DisplayOrder__c = 1;
        metric.Evidence__c = 'Observed OAuth token count for test coverage.';
        metric.Recommendation__c = 'Review manually.';
        SecurityObservatoryTestAccess.insertRecord(metric);
    }

    private static void insertConnectedAppUsage(
        Id scanId,
        Id assetId,
        Id userId
    ) {
        Security_Asset_Usage__c usage = new Security_Asset_Usage__c();
        usage.SecurityScan__c = scanId;
        usage.SecurityAsset__c = assetId;
        usage.ScanDate__c = Date.today();
        usage.User__c = userId;
        usage.UserActive__c = true;
        usage.UserFrozen__c = false;
        usage.UsageType__c = 'OAuth Token';
        usage.UsageStatus__c = 'Active';
        usage.LicenceName__c = 'Latest Connected App';
        usage.SourceObjectApiName__c = 'OAuthToken';
        usage.LastUsedAt__c = System.now();
        usage.UseCount__c = 1;
        usage.ExpectedForRole__c = false;
        usage.AccessMismatch__c = false;
        usage.RiskLevel__c = 'Low';
        usage.Evidence__c = 'Observed connected app usage for entitlement comparison coverage.';
        SecurityObservatoryTestAccess.insertRecord(usage);
    }

    private static SecurityEntitlementComparisonService.UserContext buildUserContext(
        Id userId,
        String userName,
        String functionalRole,
        String salesforceUserLicenseName
    ) {
        SecurityEntitlementComparisonService.UserContext context = new SecurityEntitlementComparisonService.UserContext();
        context.userId = userId;
        context.userName = userName;
        context.functionalRole = functionalRole;
        context.functionalRoleKey = functionalRole == null
            ? null
            : functionalRole.toLowerCase();
        context.salesforceUserLicenseName = salesforceUserLicenseName;
        return context;
    }

    private static SecurityEntitlementComparisonService.ActualAccessRecord buildActualAccess(
        Id userId,
        String userName,
        String functionalRole,
        Security_Asset__c asset,
        String entitlementType
    ) {
        SecurityEntitlementComparisonService.ActualAccessRecord accessRecord = new SecurityEntitlementComparisonService.ActualAccessRecord();
        accessRecord.userId = userId;
        accessRecord.userName = userName;
        accessRecord.functionalRole = functionalRole;
        accessRecord.functionalRoleKey = functionalRole == null
            ? null
            : functionalRole.toLowerCase();
        accessRecord.assetId = asset.Id;
        accessRecord.assetName = asset.Name;
        accessRecord.assetKey = asset.AssetKey__c;
        accessRecord.entitlementType = entitlementType;
        accessRecord.evidenceType = SecurityEvidenceType.OBSERVED;
        accessRecord.summary = 'Observed access for test coverage.';
        return accessRecord;
    }

    private static List<SecurityEntitlementComparisonService.UserContext> buildManyUsers(
        Integer count
    ) {
        List<SecurityEntitlementComparisonService.UserContext> users = new List<SecurityEntitlementComparisonService.UserContext>();

        for (Integer i = 0; i < count; i++) {
            users.add(
                buildUserContext(
                    fakeUserId(i + 1),
                    'Role User ' + i,
                    'Role ' + i,
                    'Platform'
                )
            );
        }

        return users;
    }

    private static Id fakeUserId(Integer sequence) {
        String numericPortion = String.valueOf(sequence);
        while (numericPortion.length() < 12) {
            numericPortion = '0' + numericPortion;
        }
        return (Id) ('005' + numericPortion);
    }

    private static String buildRolePolicyText(Integer roleCount) {
        List<String> roles = new List<String>();
        for (Integer i = 0; i < roleCount; i++) {
            roles.add('Role ' + i);
        }
        return String.join(roles, '\n');
    }

    private static Boolean hasWarning(
        SecurityEntitlementComparisonService.EntitlementComparisonResult result,
        String expectedFragment
    ) {
        for (String warning : result.warnings) {
            if (warning != null && warning.contains(expectedFragment)) {
                return true;
            }
        }

        return false;
    }

    private static Boolean hasWarningStartingWith(
        SecurityEntitlementComparisonService.EntitlementComparisonResult result,
        String expectedPrefix
    ) {
        for (String warning : result.warnings) {
            if (warning != null && warning.startsWith(expectedPrefix)) {
                return true;
            }
        }

        return false;
    }

    private static Boolean hasRoleSummary(
        SecurityEntitlementComparisonService.EntitlementComparisonResult result,
        String expectedRole
    ) {
        for (
            SecurityEntitlementComparisonService.RoleSummary summary : result.roleSummaries
        ) {
            if (summary.functionalRole == expectedRole) {
                return true;
            }
        }

        return false;
    }
}
