@IsTest
private class SecurityObservatoryComparisonReadTest {
    @IsTest
    static void comparisonMethodsPreserveEngineValidation() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpfacvw'
        );

        System.runAs(viewerUser) {
            Test.startTest();
            SecurityScanComparisonService.ComparisonResult latestResult = SecurityObservatoryComparisonReadService.getLatestComparison();
            SecurityScanComparisonService.ComparisonResult selectedResult = SecurityObservatoryComparisonReadService.compareScans(
                null,
                null
            );
            Test.stopTest();

            System.assertEquals('Unavailable', latestResult.status);
            System.assert(latestResult.message.contains('No completed scans'));
            System.assertEquals('Rejected', selectedResult.status);
            System.assert(
                selectedResult.message.contains(
                    'Both baselineScanId and currentScanId are required.'
                )
            );
        }
    }

    @IsTest
    static void scanOptionsReturnEligibleLocalScansInDescendingOrder() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpfacvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Comparison Read Local Org',
                true
            );
            Security_Source_Org__c otherSourceOrg = createSourceOrg(
                'ORG_TEST_0003',
                'Comparison Read Other Org',
                false
            );
            Security_Scan__c olderCompletedScan = createScan(
                localSourceOrg,
                'CMP-READ-OLDER',
                'Completed'
            );
            Security_Scan__c newerWarningScan = createScan(
                localSourceOrg,
                'CMP-READ-WARNING',
                'Completed With Warnings'
            );
            olderCompletedScan.ErrorCount__c = null;
            Database.update(olderCompletedScan, AccessLevel.SYSTEM_MODE);
            createScan(localSourceOrg, 'CMP-READ-FAILED', 'Failed');
            createScan(otherSourceOrg, 'CMP-READ-OTHER', 'Completed');
            Test.setCreatedDate(
                olderCompletedScan.Id,
                System.now().addMinutes(-10)
            );
            Test.setCreatedDate(
                newerWarningScan.Id,
                System.now().addMinutes(-2)
            );

            Test.startTest();
            List<SecurityObservatoryController.ScanOption> options = SecurityObservatoryComparisonReadService.getComparisonScanOptions();
            Test.stopTest();

            System.assertEquals(2, options.size());
            System.assertEquals(newerWarningScan.Id, options[0].scanId);
            System.assertEquals(olderCompletedScan.Id, options[1].scanId);
            System.assertEquals(true, options[0].hasIncompleteEvidence);
            System.assertEquals('warnings', options[0].evidenceState);
            System.assertEquals('Warnings', options[0].evidenceStateLabel);
            System.assertEquals(0, options[0].scannerErrorCount);
            System.assertEquals(false, options[1].hasIncompleteEvidence);
            System.assertEquals('complete', options[1].evidenceState);
            System.assertEquals('Complete', options[1].evidenceStateLabel);
            System.assertEquals(0, options[1].scannerErrorCount);

            for (SecurityObservatoryController.ScanOption option : options) {
                System.assertEquals(localSourceOrg.Id, option.sourceOrgId);
                System.assert(option.label.contains(option.name));
                System.assert(option.label.contains(option.status));
            }
        }
    }

    @IsTest
    static void scanOptionLabelPreservesDefensiveFallbacks() {
        Security_Scan__c scanRecord = new Security_Scan__c();

        String label = SecurityObservatoryComparisonReadService.buildComparisonScanOptionLabel(
            scanRecord
        );

        System.assert(label.contains('Unnamed scan'));
        System.assert(label.contains('Date not captured'));
        System.assert(label.contains('Unknown'));
    }

    @IsTest
    static void entitlementPreviewMethodsPreserveEmptyAndSelectedStates() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpfacvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Entitlement Preview Local Org',
                true
            );
            Security_Scan__c selectedScan = createScan(
                localSourceOrg,
                'ENTITLEMENT-PREVIEW-SELECTED',
                'Completed'
            );

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult selectedResult = SecurityObservatoryComparisonReadService.getEntitlementComparison(
                selectedScan.Id
            );
            SecurityEntitlementComparisonService.EntitlementComparisonResult missingResult = SecurityObservatoryComparisonReadService.getEntitlementComparison(
                null
            );
            Test.stopTest();

            System.assertEquals(selectedScan.Id, selectedResult.scanId);
            System.assertEquals(0, selectedResult.policyAssetCount);
            System.assertEquals(0, missingResult.policyAssetCount);
            System.assert(
                missingResult.warnings[0].contains('scanId is required.')
            );
        }
    }

    @IsTest
    static void latestEntitlementPreviewUsesNewestEligibleLocalScan() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpfacvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Latest Entitlement Local Org',
                true
            );
            Security_Source_Org__c otherSourceOrg = createSourceOrg(
                'ORG_TEST_0004',
                'Latest Entitlement Other Org',
                false
            );
            Security_Scan__c olderCompletedScan = createScan(
                localSourceOrg,
                'ENTITLEMENT-LATEST-OLDER',
                'Completed'
            );
            Security_Scan__c newerWarningScan = createScan(
                localSourceOrg,
                'ENTITLEMENT-LATEST-WARNING',
                'Completed With Warnings'
            );
            Security_Scan__c failedScan = createScan(
                localSourceOrg,
                'ENTITLEMENT-LATEST-FAILED',
                'Failed'
            );
            Security_Scan__c otherOrgScan = createScan(
                otherSourceOrg,
                'ENTITLEMENT-LATEST-OTHER',
                'Completed'
            );
            Test.setCreatedDate(
                olderCompletedScan.Id,
                System.now().addMinutes(-20)
            );
            Test.setCreatedDate(
                newerWarningScan.Id,
                System.now().addMinutes(-10)
            );
            Test.setCreatedDate(failedScan.Id, System.now().addMinutes(-2));
            Test.setCreatedDate(otherOrgScan.Id, System.now().addMinutes(-1));

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = SecurityObservatoryComparisonReadService.getLatestEntitlementComparison();
            Test.stopTest();

            System.assertEquals(newerWarningScan.Id, result.scanId);
            System.assertEquals(0, result.policyAssetCount);
        }
    }

    private static Security_Source_Org__c createSourceOrg(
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
        Database.insert(sourceOrg, AccessLevel.SYSTEM_MODE);
        return sourceOrg;
    }

    private static Security_Scan__c createScan(
        Security_Source_Org__c sourceOrg,
        String correlationId,
        String status
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = status;
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now().addMinutes(-10);
        scan.CompletedAt__c = System.now().addMinutes(-5);
        scan.DurationMilliseconds__c = 1000;
        scan.TotalFindings__c = 0;
        scan.ErrorCount__c = status == 'Failed' ? 1 : 0;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.Source_Org__c = sourceOrg.Id;
        scan.SourceOrgId__c = sourceOrg.Org_Id__c;
        scan.SourceOrgName__c = sourceOrg.Name;
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Comparison read facade test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        Database.insert(scan, AccessLevel.SYSTEM_MODE);
        return scan;
    }
}
