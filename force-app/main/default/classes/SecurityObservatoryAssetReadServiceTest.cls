@IsTest
private class SecurityObservatoryAssetReadServiceTest {
    @IsTest
    static void getAssetsForDashboardReturnsCommercialFieldsAndEditFlags() {
        User financeReaderUser = SecurityObservatoryTestAccess.createFinanceReaderUser(
            'assetfr'
        );

        System.runAs(financeReaderUser) {
            Security_Asset__c assetRecord = createAsset();
            createAssetSource(
                assetRecord.Id,
                '0SO_TEST_A',
                'Test Connected App A'
            );

            Test.startTest();
            List<SecurityObservatoryController.AssetRow> rows = SecurityObservatoryAssetReadService.getAssetsForDashboard();
            Test.stopTest();

            System.assertEquals(1, rows.size());
            System.assertEquals(assetRecord.Id, rows[0].assetId);
            System.assertEquals(null, rows[0].sourceCount);
            System.assertEquals('Paid', rows[0].payType);
            System.assertEquals('Example Vendor', rows[0].vendor);
            System.assertEquals(UserInfo.getUserId(), rows[0].businessOwnerId);
            System.assertEquals(UserInfo.getUserId(), rows[0].technicalOwnerId);
            System.assertEquals(Date.today().addDays(90), rows[0].renewalDate);
            System.assertEquals(
                Decimal.valueOf('25'),
                rows[0].purchasedLicenceCount
            );
            System.assertEquals(
                Decimal.valueOf('10'),
                rows[0].assignedLicenceCount
            );
            System.assertEquals('Per User', rows[0].licenceModel);
            System.assertEquals('Review', rows[0].usageHealth);
            System.assertEquals('Commercial review notes.', rows[0].notes);
            System.assertEquals(
                'Supports internal analytics review.',
                rows[0].purpose
            );
            System.assertEquals('In Review', rows[0].reviewStatus);
            System.assertEquals(
                Date.today().addDays(-7),
                rows[0].lastReviewedDate
            );
            System.assertEquals(
                true,
                Security_Asset__c.RenewalDate__c.getDescribe().isAccessible()
            );
            System.assertEquals(true, rows[0].canEditRenewalDate);
            System.assertNotEquals(null, rows[0].canEditCommercialDetails);
            System.assertNotEquals(null, rows[0].canEditGovernanceContext);
            System.assertNotEquals(null, rows[0].canEditPurpose);
            System.assertNotEquals(null, rows[0].canEditReviewStatus);
            System.assertNotEquals(null, rows[0].canEditLastReviewedDate);
        }
    }

    @IsTest
    static void viewerReceivesAssetEvidenceWithoutCommercialOnlyValues() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'assetvwfls'
        );

        System.runAs(viewerUser) {
            Security_Asset__c assetRecord = createAsset();

            System.assertEquals(
                false,
                Security_Asset__c.RenewalDate__c.getDescribe().isAccessible(),
                'Viewer must not gain Renewal Date FLS.'
            );
            System.assertEquals(
                false,
                Security_Asset__c.AnnualCost__c.getDescribe().isAccessible(),
                'Viewer must not gain cost-field FLS.'
            );
            System.assertEquals(
                false,
                Security_Asset__c.CommercialComments__c.getDescribe()
                    .isAccessible(),
                'Viewer must not gain commercial-comment FLS.'
            );

            Test.startTest();
            List<SecurityObservatoryController.AssetRow> rows = SecurityObservatoryController.getAssetsForDashboard();
            Test.stopTest();

            System.assertEquals(1, rows.size());
            SecurityObservatoryController.AssetRow row = rows[0];
            System.assertEquals(assetRecord.Id, row.assetId);
            System.assertEquals('Connected App', row.assetType);
            System.assertEquals('Medium', row.riskLevel);
            System.assertEquals('Review', row.usageHealth);
            System.assertEquals(
                Decimal.valueOf('10'),
                row.assignedLicenceCount
            );
            System.assertEquals(null, row.renewalDate);
            System.assertEquals(false, row.canEditRenewalDate);
            System.assertEquals(false, row.canEditCommercialDetails);

            String serialisedRow = JSON.serialize(row);
            System.assert(
                serialisedRow.contains('"renewalDate":null'),
                'The inaccessible optional value must remain null in the AssetRow payload.'
            );
            System.assertEquals(
                false,
                serialisedRow.contains('Finance-only commercial sentinel.'),
                'Finance-only commercial text must not enter the serialised/exportable DTO.'
            );
            System.assertEquals(
                false,
                serialisedRow.contains('9876.54'),
                'Finance-only cost values must not enter the serialised/exportable DTO.'
            );
        }
    }

    @IsTest
    static void adminReceivesSupportedOptionalAssetValues() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'assetadmfls'
        );

        System.runAs(adminUser) {
            Security_Asset__c assetRecord = createAsset();

            Test.startTest();
            List<SecurityObservatoryController.AssetRow> rows = SecurityObservatoryController.getAssetsForDashboard();
            Test.stopTest();

            System.assertEquals(1, rows.size());
            System.assertEquals(assetRecord.Id, rows[0].assetId);
            System.assertEquals('Paid', rows[0].payType);
            System.assertEquals('Example Vendor', rows[0].vendor);
            System.assertEquals(Date.today().addDays(90), rows[0].renewalDate);
            System.assertEquals(true, rows[0].canEditRenewalDate);
        }
    }

    @IsTest
    static void entitlementsSourcesUseExactPositivePairsAndRequireAssetLinks() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'entsrc'
        );

        System.runAs(viewerUser) {
            Security_Asset__c assetRecord = createAsset(
                'Licence asset',
                'PackageLicense:LICENCE_ASSET'
            );
            createAssetSource(
                assetRecord.Id,
                'PKG-1',
                'Package one',
                'Package License',
                'PackageLicense'
            );
            createAssetSource(
                assetRecord.Id,
                'PSL-1',
                'Permission set licence one',
                'Permission Set License',
                'PermissionSetLicense'
            );
            createAssetSource(
                assetRecord.Id,
                'USR-1',
                'Salesforce user licence one',
                'Salesforce User License',
                'UserLicense'
            );
            createAssetSource(
                assetRecord.Id,
                'APP-1',
                'Connected application',
                'Connected App',
                'ConnectedApplication'
            );
            createAssetSource(
                assetRecord.Id,
                'CUSTOM-1',
                'Unrelated custom source',
                'Salesforce Feature',
                'CustomObject__c'
            );
            createAssetSource(
                assetRecord.Id,
                'MISMATCH-1',
                'Mismatched licence source',
                'Package License',
                'PermissionSetLicense'
            );

            Test.startTest();
            List<SecurityObservatoryController.AssetSourceRow> rows = SecurityObservatoryController.getEntitlementsAssetSourcesForDashboard();
            Test.stopTest();

            System.assertEquals(3, rows.size());
            Set<String> returnedPairs = new Set<String>();
            for (SecurityObservatoryController.AssetSourceRow row : rows) {
                System.assertEquals(assetRecord.Id, row.securityAssetId);
                returnedPairs.add(
                    row.sourceType + '|' + row.sourceObjectApiName
                );
            }
            System.assertEquals(
                new Set<String>{
                    'Package License|PackageLicense',
                    'Permission Set License|PermissionSetLicense',
                    'Salesforce User License|UserLicense'
                },
                returnedPairs
            );
        }
    }

    @IsTest
    static void entitlementsSourcesReturnAnEmptySuccessfulResponse() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'entempty'
        );

        System.runAs(viewerUser) {
            Test.startTest();
            List<SecurityObservatoryController.AssetSourceRow> rows = SecurityObservatoryAssetReadService.getEntitlementsAssetSourcesForDashboard();
            Test.stopTest();

            System.assertEquals(0, rows.size());
        }
    }

    @IsTest
    static void entitlementsSourcesEnforceObjectAccess() {
        User unpermittedUser = createUnpermittedUser('entdeny');
        Boolean accessFailureRaised = false;

        System.runAs(unpermittedUser) {
            Test.startTest();
            try {
                SecurityObservatoryAssetReadService.getEntitlementsAssetSourcesForDashboard();
            } catch (Exception ex) {
                accessFailureRaised = true;
            }
            Test.stopTest();
        }

        System.assertEquals(true, accessFailureRaised);
    }

    @IsTest
    static void pagedAssetReadsReturnFilteredRowsAndNormalisePages() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'assetvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-ASSET-READ-SERVICE');
            Security_Asset__c assetRecord = createAsset();
            Security_Asset__c otherAsset = createAsset(
                'Other Connected App',
                'ConnectedApplication:0SO_OTHER'
            );

            for (Integer i = 0; i < 30; i++) {
                createAssetSource(
                    assetRecord.Id,
                    '0SO_TEST_' + i,
                    i == 7 ? 'Needle Connected App' : 'Test Connected App ' + i
                );
            }

            createAssetSource(
                otherAsset.Id,
                '0SO_OTHER',
                'Other Connected App'
            );
            createAssetUsage(scan.Id, assetRecord.Id);
            createAssetUsage(
                scan.Id,
                assetRecord.Id,
                'reviewer@example.test',
                'Review Connected App'
            );
            createAssetUsage(
                scan.Id,
                otherAsset.Id,
                'other@example.test',
                'Other Connected App'
            );
            Security_Asset_Usage__c observedAuthorisation = createAssetUsage(
                scan.Id,
                assetRecord.Id,
                'observed@example.test',
                'Observed Connected App'
            );
            observedAuthorisation.UsageStatus__c = 'Used in last 90 days';
            observedAuthorisation.Evidence__c = 'OAuth authorisation observed. Sanitised retained authorisation evidence.';
            Database.update(observedAuthorisation, AccessLevel.SYSTEM_MODE);
            Security_Scan__c otherScan = createScan('SEC-ASSET-READ-OTHER');
            createAssetUsage(otherScan.Id, assetRecord.Id);
            Security_Asset_Usage__c otherTypeUsage = createAssetUsage(
                scan.Id,
                otherAsset.Id,
                'other-type@example.test',
                'Other Type'
            );
            otherTypeUsage.UsageType__c = 'Permission Set Assignment';
            Database.update(otherTypeUsage, AccessLevel.SYSTEM_MODE);
            createRequiredRole(assetRecord.Id);
            createRequiredRole(assetRecord.Id, 'CSM');
            createRequiredRole(otherAsset.Id, 'Other Role');

            Test.startTest();
            SecurityObservatoryController.PagedAssetSourceResponse sourceFirstPage = SecurityObservatoryAssetReadService.getAssetSourcesForAssetPage(
                assetRecord.Id,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedAssetSourceResponse sourceSecondPage = SecurityObservatoryAssetReadService.getAssetSourcesForAssetPage(
                assetRecord.Id,
                null,
                sourceFirstPage.nextCursor,
                25
            );
            SecurityObservatoryController.PagedAssetSourceResponse sourceSearchPage = SecurityObservatoryAssetReadService.getAssetSourcesForAssetPage(
                assetRecord.Id,
                'Needle',
                'not-an-id',
                0
            );
            SecurityObservatoryController.PagedAssetSourceResponse typeFirstPage = SecurityObservatoryAssetReadService.getAssetSourcesByTypePage(
                'Connected App',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedAssetSourceResponse typeSearchPage = SecurityObservatoryAssetReadService.getAssetSourcesByTypePage(
                'Connected App',
                'Other Connected App',
                typeFirstPage.nextCursor,
                25
            );
            SecurityObservatoryController.PagedAssetUsageResponse usageFirstPage = SecurityObservatoryAssetReadService.getAssetUsagesForAssetPage(
                scan.Id,
                assetRecord.Id,
                null,
                null,
                1
            );
            SecurityObservatoryController.PagedAssetUsageResponse usageSecondPage = SecurityObservatoryAssetReadService.getAssetUsagesForAssetPage(
                scan.Id,
                assetRecord.Id,
                null,
                usageFirstPage.nextCursor,
                1
            );
            SecurityObservatoryController.PagedAssetUsageResponse usageThirdPage = SecurityObservatoryAssetReadService.getAssetUsagesForAssetPage(
                scan.Id,
                assetRecord.Id,
                null,
                usageSecondPage.nextCursor,
                1
            );
            SecurityObservatoryController.PagedAssetUsageResponse usageSearchPage = SecurityObservatoryAssetReadService.getAssetUsagesForAssetPage(
                scan.Id,
                assetRecord.Id,
                'reviewer@example.test',
                null,
                25
            );
            SecurityObservatoryController.PagedAssetUsageResponse usageTypeFirstPage = SecurityObservatoryAssetReadService.getOAuthAssetUsagesPage(
                scan.Id,
                null,
                null,
                2
            );
            SecurityObservatoryController.PagedAssetUsageResponse usageTypeSecondPage = SecurityObservatoryAssetReadService.getOAuthAssetUsagesPage(
                scan.Id,
                null,
                usageTypeFirstPage.nextCursor,
                2
            );
            SecurityObservatoryController.PagedAssetUsageResponse usageTypeSearchPage = SecurityObservatoryAssetReadService.getOAuthAssetUsagesPage(
                scan.Id,
                'observed@example.test',
                null,
                25
            );
            SecurityObservatoryController.PagedRequiredRoleResponse roleFirstPage = SecurityObservatoryAssetReadService.getRequiredRolesForAssetPage(
                assetRecord.Id,
                null,
                null,
                1
            );
            SecurityObservatoryController.PagedRequiredRoleResponse roleSecondPage = SecurityObservatoryAssetReadService.getRequiredRolesForAssetPage(
                assetRecord.Id,
                null,
                roleFirstPage.nextCursor,
                1
            );
            SecurityObservatoryController.PagedRequiredRoleResponse roleSearchPage = SecurityObservatoryAssetReadService.getRequiredRolesForAssetPage(
                assetRecord.Id,
                'CSM',
                null,
                25
            );
            Test.stopTest();

            System.assertEquals(25, sourceFirstPage.rows.size());
            System.assertEquals(true, sourceFirstPage.hasMore);
            System.assertNotEquals(null, sourceFirstPage.nextCursor);
            System.assertEquals(5, sourceSecondPage.rows.size());
            System.assertEquals(false, sourceSecondPage.hasMore);
            System.assertEquals(25, sourceSearchPage.pageSize);
            System.assertEquals(1, sourceSearchPage.rows.size());
            System.assertEquals(
                'Needle Connected App',
                sourceSearchPage.rows[0].sourceRecordName
            );

            for (
                SecurityObservatoryController.AssetSourceRow row : sourceFirstPage.rows
            ) {
                System.assertEquals(assetRecord.Id, row.securityAssetId);
            }

            System.assertEquals(25, typeFirstPage.rows.size());
            System.assertEquals(true, typeFirstPage.hasMore);
            System.assertEquals(1, typeSearchPage.rows.size());
            System.assertEquals(
                'Other Connected App',
                typeSearchPage.rows[0].sourceRecordName
            );

            System.assertEquals(1, usageFirstPage.rows.size());
            System.assertEquals(true, usageFirstPage.hasMore);
            System.assertNotEquals(null, usageFirstPage.nextCursor);
            System.assertEquals(1, usageSecondPage.rows.size());
            System.assertEquals(true, usageSecondPage.hasMore);
            System.assertNotEquals(null, usageSecondPage.nextCursor);
            System.assertEquals(1, usageThirdPage.rows.size());
            System.assertEquals(false, usageThirdPage.hasMore);
            System.assertEquals(1, usageSearchPage.rows.size());
            System.assertEquals(
                'reviewer@example.test',
                usageSearchPage.rows[0].username
            );
            System.assertEquals(
                assetRecord.Id,
                usageSearchPage.rows[0].securityAssetId
            );
            System.assertEquals(2, usageTypeFirstPage.rows.size());
            System.assertEquals(true, usageTypeFirstPage.hasMore);
            System.assertNotEquals(null, usageTypeFirstPage.nextCursor);
            System.assertEquals(
                4,
                usageTypeFirstPage.totalCount,
                'OAuth paging metadata must report all retained rows, not just the current page.'
            );
            System.assertEquals(2, usageTypeSecondPage.rows.size());
            System.assertEquals(false, usageTypeSecondPage.hasMore);
            System.assertEquals(4, usageTypeSecondPage.totalCount);
            System.assertEquals(1, usageTypeSearchPage.rows.size());
            System.assertEquals(
                'observed@example.test',
                usageTypeSearchPage.rows[0].username
            );
            System.assertEquals(
                assetRecord.Id,
                usageTypeSearchPage.rows[0].securityAssetId
            );
            System.assertEquals(
                'authorisation',
                usageTypeSearchPage.rows[0].oauthEvidenceType,
                'New retained OAuth rows must be explicitly differentiated from historical summaries.'
            );

            System.assertEquals(1, roleFirstPage.rows.size());
            System.assertEquals(true, roleFirstPage.hasMore);
            System.assertNotEquals(null, roleFirstPage.nextCursor);
            System.assertEquals(1, roleSecondPage.rows.size());
            System.assertEquals(false, roleSecondPage.hasMore);
            System.assertEquals(1, roleSearchPage.rows.size());
            System.assertEquals('CSM', roleSearchPage.rows[0].functionalRole);
            System.assertEquals(
                assetRecord.Id,
                roleSearchPage.rows[0].securityAssetId
            );
        }
    }

    @IsTest
    static void retainedLicenceAssignmentsAreIsolatedSearchableAndKeysetPaged() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'licread'
        );

        System.runAs(viewerUser) {
            String family = SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE;
            String holdingId = '050000000000001AAA';
            Security_Scan__c scan = createScan('LICENCE-ASSIGNMENT-READ');
            Security_Scan__c legacyScan = createScan(
                'LICENCE-ASSIGNMENT-LEGACY'
            );
            createAssignmentSummaries(
                scan.Id,
                family,
                holdingId,
                'Complete',
                55,
                55
            );
            createAssignmentSummaries(
                scan.Id,
                family,
                '050000000000002AAA',
                'Incomplete',
                1,
                null
            );
            createAssignmentSummaries(
                scan.Id,
                family,
                '050000000000003AAA',
                'Unavailable',
                0,
                2
            );
            createAssignmentSummaries(
                scan.Id,
                family,
                '050000000000004AAA',
                'Complete',
                0,
                0
            );
            createLicenceAssignmentRows(scan.Id, family, holdingId, 55);
            createLicenceAssignmentRows(legacyScan.Id, family, holdingId, 1);

            Test.startTest();
            SecurityObservatoryController.PagedLicenceAssignmentResponse firstPage = SecurityObservatoryController.getRetainedLicenceAssignmentsPage(
                scan.Id,
                family,
                holdingId,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedLicenceAssignmentResponse secondPage = SecurityObservatoryAssetReadService.getRetainedLicenceAssignmentsPage(
                scan.Id,
                family,
                holdingId,
                null,
                firstPage.nextCursor,
                25
            );
            SecurityObservatoryController.PagedLicenceAssignmentResponse thirdPage = SecurityObservatoryAssetReadService.getRetainedLicenceAssignmentsPage(
                scan.Id,
                family,
                holdingId,
                null,
                secondPage.nextCursor,
                25
            );
            SecurityObservatoryController.PagedLicenceAssignmentResponse searchPage = SecurityObservatoryAssetReadService.getRetainedLicenceAssignmentsPage(
                scan.Id,
                family,
                holdingId,
                'Needle Beyond First Page',
                null,
                25
            );
            SecurityObservatoryController.PagedLicenceAssignmentResponse maxPage = SecurityObservatoryAssetReadService.getRetainedLicenceAssignmentsPage(
                scan.Id,
                family,
                holdingId,
                null,
                null,
                99
            );
            SecurityObservatoryController.PagedLicenceAssignmentResponse incompletePage = SecurityObservatoryAssetReadService.getRetainedLicenceAssignmentsPage(
                scan.Id,
                family,
                '050000000000002AAA',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedLicenceAssignmentResponse unavailablePage = SecurityObservatoryAssetReadService.getRetainedLicenceAssignmentsPage(
                scan.Id,
                family,
                '050000000000003AAA',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedLicenceAssignmentResponse zeroPage = SecurityObservatoryAssetReadService.getRetainedLicenceAssignmentsPage(
                scan.Id,
                family,
                '050000000000004AAA',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedLicenceAssignmentResponse legacyPage = SecurityObservatoryAssetReadService.getRetainedLicenceAssignmentsPage(
                legacyScan.Id,
                family,
                holdingId,
                null,
                null,
                25
            );
            Test.stopTest();

            System.assertEquals(25, firstPage.rows.size());
            System.assertEquals(55, firstPage.totalCount);
            System.assertEquals(true, firstPage.hasMore);
            System.assertNotEquals(null, firstPage.nextCursor);
            System.assertEquals(25, secondPage.rows.size());
            System.assertEquals(true, secondPage.hasMore);
            System.assertEquals(5, thirdPage.rows.size());
            System.assertEquals(false, thirdPage.hasMore);
            System.assertEquals(null, thirdPage.nextCursor);
            Set<String> usernames = new Set<String>();
            for (
                SecurityObservatoryController.PagedLicenceAssignmentResponse page : new List<SecurityObservatoryController.PagedLicenceAssignmentResponse>{
                    firstPage,
                    secondPage,
                    thirdPage
                }
            ) {
                for (
                    SecurityObservatoryController.LicenceAssignmentRow row : page.rows
                ) {
                    System.assertEquals(
                        false,
                        usernames.contains(row.username)
                    );
                    usernames.add(row.username);
                }
            }
            System.assertEquals(55, usernames.size());
            System.assertEquals(1, searchPage.rows.size());
            System.assertEquals(1, searchPage.totalCount);
            System.assertEquals(
                'Needle Beyond First Page',
                searchPage.rows[0].displayName
            );
            System.assertEquals(50, maxPage.pageSize);
            System.assertEquals(50, maxPage.rows.size());
            System.assertEquals('Incomplete', incompletePage.captureStatus);
            System.assertEquals(null, incompletePage.expectedCount);
            System.assertEquals(1, incompletePage.capturedCount);
            System.assertEquals(
                'Incomplete - captured 1 assignments; expected count was not available',
                incompletePage.message
            );
            System.assertEquals('Unavailable', unavailablePage.captureStatus);
            System.assertEquals(0, unavailablePage.rows.size());
            System.assertEquals(
                'Unavailable - assignment identities could not be retained for this scan',
                unavailablePage.message
            );
            System.assertEquals('Complete', zeroPage.captureStatus);
            System.assertEquals(0, zeroPage.expectedCount);
            System.assertEquals(0, zeroPage.capturedCount);
            System.assertEquals(
                'Complete - captured 0 of 0 expected assignments',
                zeroPage.message
            );
            System.assertEquals(true, legacyPage.legacy);
            System.assertEquals('Not captured', legacyPage.captureStatus);
            System.assertEquals(0, legacyPage.rows.size());
            System.assertEquals(
                'Unavailable - assignment identities were not retained for this scan',
                legacyPage.message
            );
            System.assertEquals(
                false,
                JSON.serialize(firstPage).contains('unsafe-value')
            );
            System.assert(
                JSON.serialize(firstPage).contains('[redacted]'),
                'Identification fields should be sanitised again before rendering.'
            );

            assertAssignmentRequestFails(
                scan.Id,
                family,
                '050000000000099AAA',
                null,
                null
            );
            assertAssignmentRequestFails(
                scan.Id,
                SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
                holdingId,
                null,
                null
            );
            assertAssignmentRequestFails(
                scan.Id,
                family,
                holdingId,
                null,
                'not-a-cursor'
            );
            assertAssignmentRequestFails(
                scan.Id,
                family,
                holdingId,
                'different search',
                firstPage.nextCursor
            );
        }
    }

    @IsTest
    static void retainedLicenceAssignmentsEnforceReadAccess() {
        User unpermittedUser = createUnpermittedUser('licdeny');
        Security_Scan__c scan = createScan('LICENCE-ASSIGNMENT-DENIED');
        Boolean accessFailureRaised = false;

        System.runAs(unpermittedUser) {
            Test.startTest();
            try {
                SecurityObservatoryAssetReadService.getRetainedLicenceAssignmentsPage(
                    scan.Id,
                    SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                    '050000000000001AAA',
                    null,
                    null,
                    25
                );
            } catch (Exception expectedException) {
                accessFailureRaised = true;
            }
            Test.stopTest();
        }

        System.assertEquals(true, accessFailureRaised);
    }

    @IsTest
    static void pagedAssetReadsReturnEmptyPagesForMissingInputs() {
        Test.startTest();
        SecurityObservatoryController.PagedAssetSourceResponse nullAssetSources = SecurityObservatoryAssetReadService.getAssetSourcesForAssetPage(
            null,
            null,
            null,
            null
        );
        SecurityObservatoryController.PagedAssetSourceResponse blankTypeSources = SecurityObservatoryAssetReadService.getAssetSourcesByTypePage(
            '',
            null,
            null,
            null
        );
        SecurityObservatoryController.PagedAssetUsageResponse nullAssetUsages = SecurityObservatoryAssetReadService.getAssetUsagesForAssetPage(
            null,
            null,
            null,
            null,
            null
        );
        SecurityObservatoryController.PagedAssetUsageResponse nullScanOAuthUsages = SecurityObservatoryAssetReadService.getOAuthAssetUsagesPage(
            null,
            null,
            null,
            null
        );
        SecurityObservatoryController.PagedRequiredRoleResponse nullRequiredRoles = SecurityObservatoryAssetReadService.getRequiredRolesForAssetPage(
            null,
            null,
            null,
            null
        );
        Test.stopTest();

        System.assertEquals(0, nullAssetSources.rows.size());
        System.assertEquals(false, nullAssetSources.hasMore);
        System.assertEquals(25, nullAssetSources.pageSize);
        System.assertEquals(0, blankTypeSources.rows.size());
        System.assertEquals(25, blankTypeSources.pageSize);
        System.assertEquals(0, nullAssetUsages.rows.size());
        System.assertEquals(25, nullAssetUsages.pageSize);
        System.assertEquals(0, nullScanOAuthUsages.rows.size());
        System.assertEquals(25, nullScanOAuthUsages.pageSize);
        System.assertEquals(0, nullRequiredRoles.rows.size());
        System.assertEquals(25, nullRequiredRoles.pageSize);
    }

    private static void createAssignmentSummaries(
        Id scanId,
        String family,
        String holdingId,
        String captureStatus,
        Integer capturedCount,
        Decimal expectedCount
    ) {
        String holdingSourceObject = SecurityLicenceAssignmentCaptureService.getHoldingSourceObject(
            family
        );
        Datetime capturedAt = System.now();
        List<Security_Scan_Detail__c> summaries = new List<Security_Scan_Detail__c>();

        for (
            String detailType : new List<String>{
                SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE,
                SecurityLicenceAssignmentCaptureService.EXPECTED_DETAIL_TYPE
            }
        ) {
            Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
            detail.SecurityScan__c = scanId;
            detail.DetailKey__c = EncodingUtil.convertToHex(
                Crypto.generateDigest(
                    'SHA-256',
                    Blob.valueOf(
                        String.valueOf(scanId) +
                            '|' +
                            family +
                            '|' +
                            holdingId +
                            '|' +
                            detailType
                    )
                )
            );
            detail.Section__c = 'Licences';
            detail.MetricKey__c = 'test.assignment.summary';
            detail.DetailType__c = detailType;
            detail.SubjectName__c = 'Assignment holding';
            detail.SourceObjectApiName__c = holdingSourceObject;
            detail.SourceRecordId__c = holdingId;
            detail.SourceRecordName__c = 'Assignment holding';
            detail.Status__c = detailType ==
                SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE
                ? captureStatus
                : null;
            detail.Count__c = detailType ==
                SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE
                ? capturedCount
                : expectedCount;
            detail.LastObservedAt__c = capturedAt;
            detail.ApiType__c = family;
            detail.SensitiveDataRedacted__c = true;
            detail.RetainUntil__c = Date.today().addDays(365);
            summaries.add(detail);
        }

        Database.insert(summaries, AccessLevel.SYSTEM_MODE);
    }

    private static void createLicenceAssignmentRows(
        Id scanId,
        String family,
        String holdingId,
        Integer rowCount
    ) {
        List<Security_Asset_Usage__c> rows = new List<Security_Asset_Usage__c>();
        String scanKeyPrefix = EncodingUtil.convertToHex(
                Crypto.generateDigest(
                    'SHA-256',
                    Blob.valueOf(String.valueOf(scanId))
                )
            )
            .substring(0, 54);

        for (Integer i = 0; i < rowCount; i++) {
            Security_Asset_Usage__c row = new Security_Asset_Usage__c();
            row.AssignmentKey__c =
                scanKeyPrefix + String.valueOf(i).leftPad(10, '0');
            row.SecurityScan__c = scanId;
            row.ScanDate__c = Date.today();
            row.User__c = UserInfo.getUserId();
            row.AssigneeDisplayName__c = i == 0
                ? 'Viewer access_' +
                  'token' +
                  ('=unsafe-value ' + SecurityIpTestInputs.IPV4)
                : (i == rowCount - 1
                      ? 'Needle Beyond First Page'
                      : 'Assignment User ' + i);
            row.Username__c =
                'assignment' +
                String.valueOf(i).leftPad(3, '0') +
                '@example.test';
            row.UserActive__c = Math.mod(i, 2) == 0;
            row.UsageStatus__c = row.UserActive__c ? 'Active' : 'Inactive';
            row.UsageType__c = family;
            row.LicenceSource__c = family;
            row.LicenceName__c = 'Assignment holding';
            row.SourceObjectApiName__c = SecurityLicenceAssignmentCaptureService.getAssignmentSourceObject(
                family
            );
            row.SourceRecordId__c = holdingId;
            rows.add(row);
        }

        Database.insert(rows, AccessLevel.SYSTEM_MODE);
    }

    private static void assertAssignmentRequestFails(
        Id scanId,
        String family,
        String holdingId,
        String searchTerm,
        String cursor
    ) {
        Boolean failed = false;

        try {
            SecurityObservatoryController.getRetainedLicenceAssignmentsPage(
                scanId,
                family,
                holdingId,
                searchTerm,
                cursor,
                25
            );
        } catch (Exception expectedException) {
            failed = true;
        }

        System.assertEquals(true, failed);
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
        scan.SourceOrgId__c = UserInfo.getOrganizationId();
        scan.SourceOrgName__c = 'Test Org';
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Security scan completed.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        System.assertNotEquals(
            null,
            scan.Source_Org__c,
            'Asset-read fixtures must provide their own source-org lookup.'
        );
        System.assertNotEquals(
            null,
            scan.SourceOrgId__c,
            'Asset-read fixtures must provide their own source org id.'
        );
        System.assertNotEquals(
            null,
            scan.SourceOrgName__c,
            'Asset-read fixtures must provide their own source org name.'
        );
        return scan;
    }

    private static Security_Asset__c createAsset() {
        return createAsset(
            'Test Connected App',
            'ConnectedApplication:0SO_TEST'
        );
    }

    private static Security_Asset__c createAsset(String name, String assetKey) {
        Security_Asset__c assetRecord = new Security_Asset__c();
        assetRecord.Name = name;
        assetRecord.AssetKey__c = assetKey;
        assetRecord.AssetType__c = 'Connected App';
        assetRecord.AssetStatus__c = 'Active';
        assetRecord.RiskLevel__c = 'Medium';
        assetRecord.PubliclyExposed__c = false;
        assetRecord.AuthenticationType__c = 'OAuth 2.0';
        assetRecord.ExternalSystem__c = 'Salesforce';
        assetRecord.FirstSeenAt__c = System.now().addDays(-10);
        assetRecord.LastSeenAt__c = System.now().addDays(-1);
        assetRecord.LastChangedAt__c = System.now();
        assetRecord.CurrentSnapshotHash__c = 'abc123' + assetKey;
        assetRecord.PayType__c = 'Paid';
        assetRecord.Vendor__c = 'Example Vendor';
        assetRecord.BusinessOwner__c = UserInfo.getUserId();
        assetRecord.TechnicalOwner__c = UserInfo.getUserId();
        assetRecord.RenewalDate__c = Date.today().addDays(90);
        assetRecord.AnnualCost__c = Decimal.valueOf('9876.54');
        assetRecord.CommercialComments__c = 'Finance-only commercial sentinel.';
        assetRecord.PurchasedLicenceCount__c = 25;
        assetRecord.AssignedLicenceCount__c = 10;
        assetRecord.LicenceModel__c = 'Per User';
        assetRecord.UsageHealth__c = 'Review';
        assetRecord.Notes__c = 'Commercial review notes.';
        assetRecord.Purpose__c = 'Supports internal analytics review.';
        assetRecord.ReviewStatus__c = 'In Review';
        assetRecord.LastReviewedDate__c = Date.today().addDays(-7);
        Database.insert(assetRecord, AccessLevel.SYSTEM_MODE);
        return assetRecord;
    }

    private static void createAssetSource(
        Id assetId,
        String sourceRecordId,
        String sourceRecordName
    ) {
        createAssetSource(
            assetId,
            sourceRecordId,
            sourceRecordName,
            'Connected App',
            'ConnectedApplication'
        );
    }

    private static void createAssetSource(
        Id assetId,
        String sourceRecordId,
        String sourceRecordName,
        String sourceType,
        String sourceObjectApiName
    ) {
        Security_Asset_Source__c sourceRecord = new Security_Asset_Source__c();
        sourceRecord.SecurityAsset__c = assetId;
        sourceRecord.AssetSourceKey__c =
            UserInfo.getOrganizationId() +
            '|' +
            sourceObjectApiName +
            '|' +
            sourceRecordId;
        sourceRecord.SourceOrgId__c = UserInfo.getOrganizationId();
        sourceRecord.SourceOrgName__c = 'Test Org';
        sourceRecord.SourceOrgType__c = 'Sandbox';
        sourceRecord.SourceType__c = sourceType;
        sourceRecord.SourceObjectApiName__c = sourceObjectApiName;
        sourceRecord.SourceRecordId__c = sourceRecordId;
        sourceRecord.SourceRecordName__c = sourceRecordName;
        sourceRecord.SourceStatus__c = 'Active';
        sourceRecord.FirstSeenAt__c = System.now();
        sourceRecord.LastSeenAt__c = System.now();
        sourceRecord.LastChangedAt__c = System.now();
        sourceRecord.SnapshotHash__c = 'abc123' + sourceRecordId;
        sourceRecord.Evidence__c = 'Sanitised source evidence.';
        sourceRecord.RetainUntil__c = Date.today().addDays(365);
        Database.insert(sourceRecord, AccessLevel.SYSTEM_MODE);
    }

    private static User createUnpermittedUser(String aliasSeed) {
        List<Profile> profiles = [
            SELECT Id
            FROM Profile
            WHERE Name = 'Standard User'
            LIMIT 1
        ];
        Id profileId = profiles.isEmpty()
            ? [SELECT Id FROM Profile WHERE UserType = 'Standard' LIMIT 1].Id
            : profiles[0].Id;
        String uniqueToken = String.valueOf(
            Math.abs(Crypto.getRandomInteger())
        );
        String aliasValue = (aliasSeed + uniqueToken).left(8);
        User userRecord = new User(
            Alias = aliasValue,
            Email = aliasValue + '+' + uniqueToken + '@example.test',
            EmailEncodingKey = 'UTF-8',
            LastName = 'Unpermitted ' + uniqueToken,
            LanguageLocaleKey = 'en_US',
            LocaleSidKey = 'en_GB',
            ProfileId = profileId,
            TimeZoneSidKey = 'Europe/London',
            Username = aliasValue + '.' + uniqueToken + '@example.test'
        );
        Database.insert(userRecord, AccessLevel.SYSTEM_MODE);
        return userRecord;
    }

    private static Security_Asset_Usage__c createAssetUsage(
        Id scanId,
        Id assetId
    ) {
        return createAssetUsage(
            scanId,
            assetId,
            'admin@example.test',
            'Test Connected App'
        );
    }

    private static Security_Asset_Usage__c createAssetUsage(
        Id scanId,
        Id assetId,
        String username,
        String licenceName
    ) {
        Security_Asset_Usage__c usageRecord = new Security_Asset_Usage__c();
        usageRecord.SecurityScan__c = scanId;
        usageRecord.SecurityAsset__c = assetId;
        usageRecord.ScanDate__c = Date.today();
        usageRecord.User__c = UserInfo.getUserId();
        usageRecord.Username__c = username;
        usageRecord.UserActive__c = true;
        usageRecord.UserFrozen__c = false;
        usageRecord.UsageType__c = 'OAuth Token';
        usageRecord.UsageStatus__c = 'Active';
        usageRecord.LicenceSource__c = 'None';
        usageRecord.LicenceName__c = licenceName;
        usageRecord.SourceObjectApiName__c = 'OAuthToken';
        usageRecord.LastUsedAt__c = System.now();
        usageRecord.UseCount__c = 5;
        usageRecord.ExpectedForRole__c = false;
        usageRecord.AccessMismatch__c = false;
        usageRecord.RiskLevel__c = 'Medium';
        usageRecord.Evidence__c = 'OAuth usage summary. Token values are not stored.';
        Database.insert(usageRecord, AccessLevel.SYSTEM_MODE);
        return usageRecord;
    }

    private static void createRequiredRole(Id assetId) {
        createRequiredRole(assetId, 'SDR');
    }

    private static void createRequiredRole(Id assetId, String functionalRole) {
        Security_Asset_Required_Role__c roleRecord = new Security_Asset_Required_Role__c();
        roleRecord.SecurityAsset__c = assetId;
        roleRecord.EntitlementKey__c =
            'ConnectedApplication:0SO_TEST|' + functionalRole;
        roleRecord.FunctionalRole__c = functionalRole;
        roleRecord.EntitlementGroup__c = 'Sales Users';
        roleRecord.RequiredAccessLevel__c = 'User';
        roleRecord.ExpectedLicenceType__c = 'Connected App Access';
        roleRecord.IsRequired__c = true;
        roleRecord.SourceOrgId__c = UserInfo.getOrganizationId();
        roleRecord.SourceOrgName__c = 'Test Org';
        roleRecord.SourceOrgType__c = 'Sandbox';
        roleRecord.Notes__c = 'Required for test sales users.';
        Database.insert(roleRecord, AccessLevel.SYSTEM_MODE);
    }
}
