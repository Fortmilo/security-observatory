@IsTest
private class SecurityScanRetentionCleanupServiceTest {
    @IsTest
    static void previewLocalCleanupPerformsNoDmlAndReportsDeferredAssetSourceWarning() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Cleanup Local Org',
                true
            );
            Security_Scan__c preservedLatestScan = createScan(
                'CLN-PREVIEW-LATEST',
                localSourceOrg,
                'Completed'
            );
            Security_Scan__c oldScan = createScan(
                'CLN-PREVIEW-OLD',
                localSourceOrg,
                'Completed'
            );
            setCreatedDate(preservedLatestScan.Id, 60);
            setCreatedDate(oldScan.Id, 61);

            Security_Asset__c asset = createAsset(
                'cleanup.preview.asset',
                'Cleanup Preview Asset'
            );
            Database.insert(
                buildAssetSource(
                    asset.Id,
                    localSourceOrg,
                    'cleanup.preview.asset'
                ),
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            SecurityScanRetentionCleanupService.CleanupResult result = SecurityScanRetentionCleanupService.previewLocalCleanup(
                30,
                100
            );
            Integer dmlRows = Limits.getDmlRows();
            Test.stopTest();

            System.assertEquals(true, result.previewOnly);
            System.assertEquals(localSourceOrg.Id, result.sourceOrgId);
            System.assertEquals(0, dmlRows);
            System.assertEquals(1, result.candidateScanCount);
            System.assertEquals(1, result.scanDeleteCount);
            System.assertEquals(1, result.preservedScanCount);
            System.assert(
                hasWarning(
                    result,
                    'Security_Asset_Source__c cleanup is deferred'
                )
            );
        }
    }

    @IsTest
    static void executeCleanupDeletesOnlyUnprotectedOldScansAndChildrenInOrder() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
            SecurityScanRetentionCleanupService.deleteOrderLog.clear();

            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Cleanup Execute Org',
                true
            );
            Security_Source_Org__c otherSourceOrg = createSourceOrg(
                'ORG_TEST_0013',
                'Cleanup Other Org',
                false
            );
            Date cleanupDate = Date.today().addDays(-80);
            Datetime cleanupCompletedAt = newGmt(
                cleanupDate.year(),
                cleanupDate.month(),
                cleanupDate.day(),
                10,
                0
            );
            Datetime cleanupBaselineAt = newGmt(
                cleanupDate.year(),
                cleanupDate.month(),
                cleanupDate.day(),
                12,
                0
            );

            Security_Scan__c manualBaseline = createMarkedScan(
                'CLN-MANUAL',
                localSourceOrg,
                70,
                'Completed',
                'Manual',
                'manual-q2',
                true
            );
            Security_Scan__c latestBaseline = createMarkedScan(
                'CLN-LATEST',
                localSourceOrg,
                65,
                'Completed',
                'Latest Successful',
                'latest',
                true
            );
            Security_Scan__c dailyBaseline = createMarkedScanAt(
                'CLN-DAILY',
                localSourceOrg,
                'Completed',
                cleanupBaselineAt,
                80,
                'Daily',
                '2026-03-17',
                true
            );
            Security_Scan__c weeklyBaseline = createMarkedScan(
                'CLN-WEEKLY',
                localSourceOrg,
                63,
                'Completed',
                'Weekly',
                '2026-W12',
                true
            );
            Security_Scan__c monthlyBaseline = createMarkedScan(
                'CLN-MONTHLY',
                localSourceOrg,
                62,
                'Completed',
                'Monthly',
                '2026-03',
                true
            );
            Security_Scan__c recentScan = createScan(
                'CLN-RECENT',
                localSourceOrg,
                'Completed'
            );
            setCreatedDate(recentScan.Id, 5);
            Security_Scan__c runningScan = createScan(
                'CLN-RUNNING',
                localSourceOrg,
                'Running'
            );
            setCreatedDate(runningScan.Id, 70);
            Security_Scan__c deleteCompleted = createScanAt(
                'CLN-DELETE-COMPLETED',
                localSourceOrg,
                'Completed',
                cleanupCompletedAt
            );
            setCreatedDate(deleteCompleted.Id, 80);
            Security_Scan__c deleteFailed = createScan(
                'CLN-DELETE-FAILED',
                localSourceOrg,
                'Failed'
            );
            setCreatedDate(deleteFailed.Id, 75);
            Security_Scan__c otherOrgScan = createScan(
                'CLN-OTHER-ORG',
                otherSourceOrg,
                'Completed'
            );
            setCreatedDate(otherOrgScan.Id, 85);

            createChildRows(deleteCompleted.Id, 'cleanup.completed');
            createChildRows(deleteFailed.Id, 'cleanup.failed');
            createChildRows(otherOrgScan.Id, 'cleanup.other');

            Test.startTest();
            SecurityScanRetentionCleanupService.CleanupResult result = SecurityScanRetentionCleanupService.executeCleanup(
                localSourceOrg.Id,
                30,
                100
            );
            Test.stopTest();

            System.assertEquals(false, result.previewOnly);
            System.assertEquals(2, result.candidateScanCount);
            System.assertEquals(2, result.scanDeleteCount);
            System.assertEquals(2, result.detailDeleteCount);
            System.assertEquals(2, result.metricDeleteCount);
            System.assertEquals(2, result.findingDeleteCount);
            System.assertEquals(2, result.assetSnapshotDeleteCount);
            System.assertEquals(2, result.assetUsageDeleteCount);
            System.assertEquals(0, result.assetSourceDeleteCount);
            System.assertEquals(7, result.preservedScanCount);
            System.assertEquals(0, result.skippedScanCount);
            System.assertEquals(
                new List<String>{
                    'Security_Scan_Detail__c',
                    'Security_Metric__c',
                    'Security_Finding__c',
                    'Security_Asset_Snapshot__c',
                    'Security_Asset_Usage__c',
                    'Security_Scan__c'
                },
                SecurityScanRetentionCleanupService.deleteOrderLog
            );

            System.assertEquals(
                8,
                countScansByCorrelationIds(
                    new Set<String>{
                        manualBaseline.CorrelationId__c,
                        latestBaseline.CorrelationId__c,
                        dailyBaseline.CorrelationId__c,
                        weeklyBaseline.CorrelationId__c,
                        monthlyBaseline.CorrelationId__c,
                        recentScan.CorrelationId__c,
                        runningScan.CorrelationId__c,
                        otherOrgScan.CorrelationId__c
                    }
                )
            );
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{
                        deleteCompleted.CorrelationId__c,
                        deleteFailed.CorrelationId__c
                    }
                )
            );
            System.assertEquals(
                0,
                countChildRows(
                    'Security_Scan_Detail__c',
                    new Set<Id>{ deleteCompleted.Id, deleteFailed.Id }
                )
            );
            System.assertEquals(
                0,
                countChildRows(
                    'Security_Metric__c',
                    new Set<Id>{ deleteCompleted.Id, deleteFailed.Id }
                )
            );
            System.assertEquals(
                0,
                countChildRows(
                    'Security_Finding__c',
                    new Set<Id>{ deleteCompleted.Id, deleteFailed.Id }
                )
            );
            System.assertEquals(
                0,
                countChildRows(
                    'Security_Asset_Snapshot__c',
                    new Set<Id>{ deleteCompleted.Id, deleteFailed.Id }
                )
            );
            System.assertEquals(
                0,
                countChildRows(
                    'Security_Asset_Usage__c',
                    new Set<Id>{ deleteCompleted.Id, deleteFailed.Id }
                )
            );
            System.assertEquals(
                5,
                countChildRows(
                        'Security_Scan_Detail__c',
                        new Set<Id>{ otherOrgScan.Id }
                    ) +
                    countChildRows(
                        'Security_Metric__c',
                        new Set<Id>{ otherOrgScan.Id }
                    ) +
                    countChildRows(
                        'Security_Finding__c',
                        new Set<Id>{ otherOrgScan.Id }
                    ) +
                    countChildRows(
                        'Security_Asset_Snapshot__c',
                        new Set<Id>{ otherOrgScan.Id }
                    ) +
                    countChildRows(
                        'Security_Asset_Usage__c',
                        new Set<Id>{ otherOrgScan.Id }
                    )
            );
        }
    }

    @IsTest
    static void executeCleanupHandlesSimulatedChildDeleteFailureSafely() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
            SecurityScanRetentionCleanupService.deleteOrderLog.clear();

            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Cleanup Failure Org',
                true
            );

            Security_Scan__c preservedLatestScan = createScanAt(
                'CLN-PRESERVED-LATEST',
                localSourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 12, 0)
            );
            Security_Scan__c blockedScan = createScanAt(
                'CLN-BLOCKED',
                localSourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 10, 0)
            );
            Security_Scan__c deletableScan = createScanAt(
                'CLN-DELETABLE',
                localSourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 11, 0)
            );
            setCreatedDate(preservedLatestScan.Id, 89);
            setCreatedDate(blockedScan.Id, 91);
            setCreatedDate(deletableScan.Id, 90);

            ChildRows blockedRows = createChildRows(
                blockedScan.Id,
                'cleanup.blocked'
            );
            createChildRows(deletableScan.Id, 'cleanup.deletable');

            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.put(
                'Security_Scan_Detail__c',
                new Set<Id>{ blockedRows.detailId }
            );

            Test.startTest();
            SecurityScanRetentionCleanupService.CleanupResult result = SecurityScanRetentionCleanupService.executeCleanup(
                localSourceOrg.Id,
                30,
                100
            );
            Test.stopTest();

            System.assertEquals(2, result.candidateScanCount);
            System.assertEquals(1, result.scanDeleteCount);
            System.assertEquals(1, result.detailDeleteCount);
            System.assertEquals(1, result.metricDeleteCount);
            System.assertEquals(1, result.findingDeleteCount);
            System.assertEquals(1, result.assetSnapshotDeleteCount);
            System.assertEquals(1, result.assetUsageDeleteCount);
            System.assertEquals(1, result.preservedScanCount);
            System.assertEquals(1, result.skippedScanCount);
            System.assert(
                hasWarning(
                    result,
                    'Security_Scan_Detail__c row delete attempts failed.'
                )
            );
            System.assert(
                hasWarning(
                    result,
                    'Skipped 1 scan deletes because one or more child row deletes failed.'
                )
            );

            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ preservedLatestScan.CorrelationId__c }
                )
            );
            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ blockedScan.CorrelationId__c }
                )
            );
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ deletableScan.CorrelationId__c }
                )
            );
            System.assertEquals(
                1,
                countChildRows(
                    'Security_Scan_Detail__c',
                    new Set<Id>{ blockedScan.Id }
                )
            );
            System.assertEquals(
                1,
                countChildRows(
                    'Security_Metric__c',
                    new Set<Id>{ blockedScan.Id }
                )
            );
            System.assertEquals(
                1,
                countChildRows(
                    'Security_Finding__c',
                    new Set<Id>{ blockedScan.Id }
                )
            );
            System.assertEquals(
                1,
                countChildRows(
                    'Security_Asset_Snapshot__c',
                    new Set<Id>{ blockedScan.Id }
                )
            );
            System.assertEquals(
                1,
                countChildRows(
                    'Security_Asset_Usage__c',
                    new Set<Id>{ blockedScan.Id }
                )
            );
        }
    }

    @IsTest
    static void previewCleanupEnforcesMinimumRetainDaysAndMaxScanCapAndCandidateListCap() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Cleanup Cap Org',
                true
            );
            List<Security_Scan__c> scans = insertScans(
                'CLN-CAP',
                localSourceOrg,
                205,
                'Completed'
            );
            setCreatedDates(scans, 80);

            Test.startTest();
            SecurityScanRetentionCleanupService.CleanupResult result = SecurityScanRetentionCleanupService.previewCleanup(
                localSourceOrg.Id,
                5,
                999
            );
            Test.stopTest();

            System.assertEquals(30, result.retainDays);
            System.assertEquals(200, result.maxScans);
            System.assertEquals(204, result.candidateScanCount);
            System.assertEquals(200, result.scanDeleteCount);
            System.assertEquals(1, result.preservedScanCount);
            System.assertEquals(4, result.skippedScanCount);
            System.assertEquals(200, result.candidates.size());
            System.assert(
                hasWarning(
                    result,
                    'additional cleanup candidates were left for later explicit runs'
                )
            );
            System.assert(
                hasWarning(
                    result,
                    'Candidate list was capped to the first 200 scanned rows.'
                )
            );
        }
    }

    @IsTest
    static void previewCleanupReportsTruncatedInputAtThousandScans() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Cleanup Truncation Org',
                true
            );
            List<Security_Scan__c> scans = insertScans(
                'CLN-TRUNC',
                localSourceOrg,
                1001,
                'Completed'
            );
            List<Security_Scan__c> failedScans = insertScans(
                'CLN-TRUNC-FAILED',
                localSourceOrg,
                1001,
                'Failed'
            );
            setCreatedDates(scans, 400);
            setCreatedDates(failedScans, 500);

            Test.startTest();
            SecurityScanRetentionCleanupService.CleanupResult result = SecurityScanRetentionCleanupService.previewCleanup(
                localSourceOrg.Id,
                30,
                100
            );
            SecurityScanRetentionCleanupService.RetentionPreviewResult aggressiveResult = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                3
            );
            Test.stopTest();

            System.assertEquals(true, result.truncatedInput);
            System.assertEquals(1000, result.candidateScanCount);
            System.assertEquals(100, result.scanDeleteCount);
            System.assertEquals(900, result.skippedScanCount);
            System.assertEquals(200, result.candidates.size());
            System.assert(
                hasWarning(
                    result,
                    'Preview input was truncated to the oldest 1000 scans in scope.'
                )
            );
            System.assertEquals(true, aggressiveResult.truncatedInput);
            System.assertEquals(true, aggressiveResult.policyAvailable);
            System.assertEquals(0, aggressiveResult.candidateScanCount);
            System.assertEquals(
                0,
                aggressiveResult.cleanupCandidateCompletedScanCount
            );
            System.assertEquals(
                0,
                aggressiveResult.cleanupCandidateFailedScanCount
            );
            System.assert(
                hasWarning(
                    aggressiveResult,
                    'newest 1000 completed scans in scope'
                )
            );
            System.assert(
                hasWarning(
                    aggressiveResult,
                    'newest 1000 failed/error scans in scope'
                )
            );
        }
    }

    @IsTest
    static void previewLocalCleanupUsesLegacyFallbackOnlyForMatchingLegacyRows() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Cleanup Legacy Org',
                true
            );
            Security_Scan__c matchingLegacyScan = createLegacyScan(
                'CLN-LEGACY-LATEST',
                UserInfo.getOrganizationId(),
                'Completed'
            );
            Security_Scan__c matchingLegacyCandidate = createLegacyScan(
                'CLN-LEGACY-MATCH',
                UserInfo.getOrganizationId(),
                'Completed'
            );
            Security_Scan__c otherLegacyScan = createLegacyScan(
                'CLN-LEGACY-OTHER',
                'ORG_TEST_0014',
                'Completed'
            );
            setCreatedDate(matchingLegacyScan.Id, 65);
            setCreatedDate(matchingLegacyCandidate.Id, 66);
            setCreatedDate(otherLegacyScan.Id, 65);

            Test.startTest();
            SecurityScanRetentionCleanupService.CleanupResult result = SecurityScanRetentionCleanupService.previewLocalCleanup(
                30,
                100
            );
            Test.stopTest();

            System.assertEquals(localSourceOrg.Id, result.sourceOrgId);
            System.assertEquals(1, result.candidateScanCount);
            System.assertEquals(1, result.scanDeleteCount);
            System.assertEquals(1, result.preservedScanCount);
            System.assert(
                hasWarning(
                    result,
                    'Using isolated legacy cleanup scope because matching scans have null Source_Org__c.'
                )
            );
            System.assertEquals(
                3,
                countScansByCorrelationIds(
                    new Set<String>{
                        matchingLegacyScan.CorrelationId__c,
                        matchingLegacyCandidate.CorrelationId__c,
                        otherLegacyScan.CorrelationId__c
                    }
                )
            );
            System.assert(
                candidateIncludes(result, matchingLegacyCandidate.Id)
            );
            System.assert(!candidateIncludes(result, otherLegacyScan.Id));
        }
    }

    @IsTest
    static void previewLocalCleanupUsesResolvedLocalScopeForLegacyRows() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Scan__c matchingLegacyOldest = createLegacyScan(
                'CLN-NO-LOCAL-OLD',
                UserInfo.getOrganizationId(),
                'Completed'
            );
            Security_Scan__c matchingLegacyNewer = createLegacyScan(
                'CLN-NO-LOCAL-NEW',
                UserInfo.getOrganizationId(),
                'Completed'
            );
            Security_Scan__c otherLegacyScan = createLegacyScan(
                'CLN-NO-LOCAL-OTHER',
                'ORG_TEST_0015',
                'Completed'
            );
            setCreatedDate(matchingLegacyOldest.Id, 80);
            setCreatedDate(matchingLegacyNewer.Id, 79);
            setCreatedDate(otherLegacyScan.Id, 80);

            Test.startTest();
            SecurityScanRetentionCleanupService.CleanupResult result = SecurityScanRetentionCleanupService.previewLocalCleanup(
                30,
                1
            );
            Test.stopTest();

            System.assertNotEquals(null, result.sourceOrgId);
            System.assertEquals(1, result.candidateScanCount);
            System.assertEquals(1, result.scanDeleteCount);
            System.assertEquals(1, result.preservedScanCount);
            System.assertEquals(0, result.skippedScanCount);
            System.assert(
                hasWarning(
                    result,
                    'Using isolated legacy cleanup scope because matching scans have null Source_Org__c.'
                )
            );
            System.assert(
                candidateIncludes(result, matchingLegacyOldest.Id) ||
                candidateIncludes(result, matchingLegacyNewer.Id)
            );
            System.assert(!candidateIncludes(result, otherLegacyScan.Id));
        }
    }

    @IsTest
    static void previewCleanupPreservesSuggestedLatestSuccessfulWithoutPersistedBaselineMarkers() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Cleanup Suggested Baseline Org',
                true
            );

            Security_Scan__c latestSuccessful = createScanAt(
                'CLN-SUGGEST-LATEST',
                localSourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 12, 0)
            );
            Security_Scan__c olderSuccessful = createScanAt(
                'CLN-SUGGEST-OLDER',
                localSourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 11, 0)
            );
            setCreatedDate(latestSuccessful.Id, 80);
            setCreatedDate(olderSuccessful.Id, 81);

            Test.startTest();
            SecurityScanRetentionCleanupService.CleanupResult result = SecurityScanRetentionCleanupService.previewCleanup(
                localSourceOrg.Id,
                30,
                100
            );
            Test.stopTest();

            System.assertEquals(1, result.candidateScanCount);
            System.assertEquals(1, result.scanDeleteCount);
            System.assertEquals(1, result.preservedScanCount);
            System.assertEquals(
                2,
                countScansByCorrelationIds(
                    new Set<String>{
                        latestSuccessful.CorrelationId__c,
                        olderSuccessful.CorrelationId__c
                    }
                )
            );
            System.assert(
                hasCandidateReason(
                    result,
                    'Latest successful scan for this source org.'
                )
            );
        }
    }

    @IsTest
    static void executeCleanupWithNoEligibleRowsIsSafeNoop() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Cleanup Noop Org',
                true
            );
            Security_Scan__c recentScan = createScan(
                'CLN-NOOP-RECENT',
                localSourceOrg,
                'Completed'
            );
            setCreatedDate(recentScan.Id, 5);
            Security_Scan__c runningScan = createScan(
                'CLN-NOOP-RUNNING',
                localSourceOrg,
                'Running'
            );
            setCreatedDate(runningScan.Id, 80);
            Security_Scan__c manualBaseline = createMarkedScan(
                'CLN-NOOP-MANUAL',
                localSourceOrg,
                90,
                'Completed',
                'Manual',
                'manual-noop',
                true
            );

            Test.startTest();
            SecurityScanRetentionCleanupService.CleanupResult result = SecurityScanRetentionCleanupService.executeCleanup(
                localSourceOrg.Id,
                30,
                100
            );
            Test.stopTest();

            System.assertEquals(false, result.previewOnly);
            System.assertEquals(0, result.candidateScanCount);
            System.assertEquals(0, result.scanDeleteCount);
            System.assertEquals(0, result.detailDeleteCount);
            System.assertEquals(3, result.preservedScanCount);
            System.assertEquals(
                3,
                countScansByCorrelationIds(
                    new Set<String>{
                        recentScan.CorrelationId__c,
                        runningScan.CorrelationId__c,
                        manualBaseline.CorrelationId__c
                    }
                )
            );
        }
    }

    @IsTest
    static void previewAggressiveRetentionKeepsThreeCompletedScansAndReportsFootprint() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Preview Org',
                true
            );

            Security_Scan__c latest = createScanAt(
                'AGR-PREVIEW-LATEST',
                localSourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 12, 0)
            );
            Security_Scan__c april = createScanAt(
                'AGR-PREVIEW-APRIL',
                localSourceOrg,
                'Completed',
                newGmt(2026, 4, 20, 12, 0)
            );
            Security_Scan__c march = createScanAt(
                'AGR-PREVIEW-MARCH',
                localSourceOrg,
                'Completed',
                newGmt(2026, 3, 20, 12, 0)
            );
            Security_Scan__c february = createScanAt(
                'AGR-PREVIEW-FEB',
                localSourceOrg,
                'Completed',
                newGmt(2026, 2, 20, 12, 0)
            );
            Security_Scan__c januaryBaseline = createScanAt(
                'AGR-PREVIEW-JAN',
                localSourceOrg,
                'Completed',
                newGmt(2026, 1, 20, 12, 0)
            );
            Security_Scan__c december = createScanAt(
                'AGR-PREVIEW-DEC',
                localSourceOrg,
                'Completed',
                newGmt(2025, 12, 20, 12, 0)
            );
            createScanAt(
                'AGR-PREVIEW-RUNNING',
                localSourceOrg,
                'Running',
                newGmt(2026, 5, 21, 12, 0)
            );

            Database.update(
                new Security_Scan__c(
                    Id = januaryBaseline.Id,
                    Preserve_From_Retention__c = true,
                    Retention_Baseline_Type__c = 'Monthly',
                    Retention_Baseline_Key__c = '2026-01',
                    Retention_Baseline_Reason__c = 'January audit baseline.'
                ),
                AccessLevel.SYSTEM_MODE
            );

            createChildRows(february.Id, 'aggressive.preview.february');
            createChildRows(december.Id, 'aggressive.preview.december');

            Test.startTest();
            SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                null
            );
            Integer dmlRows = Limits.getDmlRows();
            Test.stopTest();

            System.assertEquals(0, dmlRows);
            System.assertEquals(3, result.maxCompletedScansToKeep);
            System.assertEquals(3, result.retentionCompletedScanCap);
            System.assertEquals(true, result.policyAvailable);
            System.assertEquals(1, result.retentionFailedScanCap);
            System.assertEquals(3, result.retainedScanCount);
            System.assertEquals(3, result.retainedCompletedScanCount);
            System.assertEquals(0, result.retainedFailedScanCount);
            System.assertEquals(3, result.candidateScanCount);
            System.assertEquals(3, result.cleanupCandidateCompletedScanCount);
            System.assertEquals(0, result.cleanupCandidateFailedScanCount);
            System.assertEquals(false, result.requiresBatch);
            System.assertEquals(false, result.executionConfirmed);
            System.assert(retainedIncludes(result, latest.Id));
            System.assert(retainedIncludes(result, april.Id));
            System.assert(retainedIncludes(result, march.Id));
            System.assert(candidateIncludes(result, february.Id));
            System.assert(candidateIncludes(result, januaryBaseline.Id));
            System.assert(candidateIncludes(result, december.Id));
            System.assertEquals(
                3,
                result.deleteCountsByObject.get('Security_Scan__c')
            );
            System.assertEquals(
                2,
                result.deleteCountsByObject.get('Security_Scan_Detail__c')
            );
            System.assertEquals(
                3,
                result.candidateRowsByObject.get('Security_Scan__c')
            );
            System.assertEquals(
                2,
                result.candidateRowsByObject.get('Security_Scan_Detail__c')
            );
            System.assertEquals(
                3,
                result.retainedRowsByObject.get('Security_Scan__c')
            );
            System.assertEquals(
                2,
                result.deleteCountsByObject.get('Security_Finding__c')
            );
            System.assertEquals(0, result.retainedEvidenceRowCount);
            System.assertEquals(10, result.candidateEvidenceRowCount);
            System.assertEquals(
                0,
                result.deleteCountsByObject.get('Security_Asset__c')
            );
            System.assert(
                !JSON.serialize(result).contains('Cleanup detail evidence.')
            );
        }
    }

    @IsTest
    static void previewAggressiveRetentionIgnoresClientCapsOneAndTwo() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Fixed Client Caps Org',
                true
            );
            insertCompletedScansAtMonthlyIntervals(
                'AGR-FIXED-CLIENT-CAPS',
                localSourceOrg,
                5
            );

            Test.startTest();
            SecurityScanRetentionCleanupService.RetentionPreviewResult oneResult = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                1
            );
            SecurityScanRetentionCleanupService.RetentionPreviewResult twoResult = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                2
            );
            Integer dmlRows = Limits.getDmlRows();
            Test.stopTest();

            System.assertEquals(0, dmlRows);
            assertFixedAggressivePolicy(oneResult, true);
            assertFixedAggressivePolicy(twoResult, true);
            System.assertEquals(
                getCandidateScanIds(oneResult),
                getCandidateScanIds(twoResult)
            );
        }
    }

    @IsTest
    static void previewAggressiveRetentionAcceptsMatchingClientCapThree() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Matching Client Cap Org',
                true
            );
            insertCompletedScansAtMonthlyIntervals(
                'AGR-MATCHING-CLIENT-CAP',
                localSourceOrg,
                4
            );

            SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                3
            );

            assertFixedAggressivePolicy(result, false);
            System.assertEquals(1, result.candidateScanCount);
        }
    }

    @IsTest
    static void previewAggressiveRetentionIgnoresAboveZeroAndNegativeClientCaps() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Invalid Client Caps Org',
                true
            );
            insertCompletedScansAtMonthlyIntervals(
                'AGR-INVALID-CLIENT-CAPS',
                localSourceOrg,
                5
            );

            SecurityScanRetentionCleanupService.RetentionPreviewResult aboveResult = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                99
            );
            SecurityScanRetentionCleanupService.RetentionPreviewResult zeroResult = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                0
            );
            SecurityScanRetentionCleanupService.RetentionPreviewResult negativeResult = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                -1
            );

            assertFixedAggressivePolicy(aboveResult, true);
            assertFixedAggressivePolicy(zeroResult, true);
            assertFixedAggressivePolicy(negativeResult, true);
            System.assertEquals(
                getCandidateScanIds(aboveResult),
                getCandidateScanIds(zeroResult)
            );
            System.assertEquals(
                getCandidateScanIds(zeroResult),
                getCandidateScanIds(negativeResult)
            );
        }
    }

    @IsTest
    static void previewAggressiveRetentionIncludesReviewedFindingsOutsideCap() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Reviewed Finding Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'AGR-REVIEWED',
                localSourceOrg,
                5
            );
            Security_Scan__c candidate = scans[4];
            ChildRows rows = createChildRows(
                candidate.Id,
                'aggressive.reviewed'
            );
            Database.update(
                new Security_Finding__c(
                    Id = rows.findingId,
                    Status__c = 'Reviewed'
                ),
                AccessLevel.SYSTEM_MODE
            );

            SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;

            try {
                SecurityObservatorySettingsService.provider = new StubSettingsProvider(
                    buildSetting(
                        3,
                        3,
                        true,
                        'Monthly',
                        'TopIssues',
                        false,
                        true
                    ),
                    false
                );

                Test.startTest();
                SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                    3
                );
                Test.stopTest();

                System.assertEquals(3, result.retainedScanCount);
                System.assertEquals(2, result.candidateScanCount);
                System.assert(!retainedIncludes(result, candidate.Id));
                System.assert(candidateIncludes(result, candidate.Id));
                System.assert(
                    hasWarning(
                        result,
                        'reviewed or accepted finding rows are tied to deletion-candidate scans'
                    )
                );
            } finally {
                SecurityObservatorySettingsService.provider = originalProvider;
            }
        }
    }

    @IsTest
    static void aggressiveRetentionResolvesAuthoritativeMatrix() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Policy Matrix Org',
                true
            );

            List<List<Object>> availablePolicies = new List<List<Object>>{
                new List<Object>{ 'Production', 'TopIssues', 3 },
                new List<Object>{ 'Production', 'Balanced', 3 },
                new List<Object>{ 'Production', 'Everything', 3 },
                new List<Object>{ 'Sandbox', 'TopIssues', 2 },
                new List<Object>{ 'Sandbox', 'Balanced', 2 },
                new List<Object>{ 'Sandbox', 'Everything', 1 },
                new List<Object>{ 'DeveloperEdition', 'TopIssues', 2 },
                new List<Object>{ 'DeveloperEdition', 'Balanced', 2 },
                new List<Object>{ 'DeveloperEdition', 'Everything', 1 },
                new List<Object>{ 'Unknown', 'TopIssues', 1 },
                new List<Object>{ 'Unknown', 'Balanced', 1 }
            };

            Test.startTest();
            for (List<Object> policyCase : availablePolicies) {
                StubAggressiveRetentionPolicyContextProvider provider = useAggressivePolicy(
                    (String) policyCase[0],
                    (String) policyCase[1]
                );
                SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                    null
                );

                System.assertEquals(true, result.policyAvailable);
                System.assertEquals(
                    (Integer) policyCase[2],
                    result.maxCompletedScansToKeep
                );
                System.assertEquals(
                    (Integer) policyCase[2],
                    result.retentionCompletedScanCap
                );
                System.assertEquals(1, result.retentionFailedScanCap);
                System.assertEquals(1, provider.loadCount);
            }
            Test.stopTest();
        }
    }

    @IsTest
    static void aggressiveRetentionFailsClosedForUnavailableInvalidAndProviderFailure() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Unavailable Policy Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'AGR-POLICY-UNAVAILABLE',
                localSourceOrg,
                3
            );
            Set<String> correlationIds = getCorrelationIds(scans);
            Integer batchCountBefore = countAggressiveRetentionBatchJobs();
            List<List<String>> invalidContexts = new List<List<String>>{
                new List<String>{ 'Unknown', 'Everything' },
                new List<String>{ 'InvalidClassification', 'TopIssues' },
                new List<String>{ 'Production', 'InvalidDetail' }
            };

            Test.startTest();
            for (List<String> invalidContext : invalidContexts) {
                useAggressivePolicy(invalidContext[0], invalidContext[1]);
                SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.executeAggressiveRetention(
                    3,
                    true
                );
                assertAggressivePolicyUnavailable(result);
            }
            SecurityScanRetentionCleanupService.aggressiveRetentionPolicyContextProvider = new ThrowingAggressiveRetentionPolicyContextProvider();
            SecurityScanRetentionCleanupService.RetentionPreviewResult providerFailureResult = SecurityScanRetentionCleanupService.executeAggressiveRetention(
                3,
                true
            );
            Test.stopTest();

            assertAggressivePolicyUnavailable(providerFailureResult);
            System.assertEquals(
                correlationIds.size(),
                countScansByCorrelationIds(correlationIds)
            );
            System.assertEquals(
                batchCountBefore,
                countAggressiveRetentionBatchJobs()
            );
            System.assert(
                !JSON.serialize(providerFailureResult)
                    .contains('Raw provider failure detail')
            );
        }
    }

    @IsTest
    static void previewAggressiveRetentionIgnoresCompatibilityRetentionFieldsAndClientCap() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Settings Clamp Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'AGR-SETTINGS-CLAMP',
                localSourceOrg,
                12
            );

            SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;

            try {
                SecurityObservatorySettingsService.provider = new StubSettingsProvider(
                    buildSetting(
                        4,
                        99,
                        true,
                        'Monthly',
                        'TopIssues',
                        false,
                        true
                    ),
                    false
                );

                Test.startTest();
                SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                    99
                );
                Test.stopTest();

                System.assertEquals(3, result.maxCompletedScansToKeep);
                System.assertEquals(3, result.retainedScanCount);
                System.assertEquals(9, result.candidateScanCount);
                System.assertEquals(
                    12,
                    countScansByCorrelationIds(getCorrelationIds(scans))
                );
                System.assert(
                    hasWarning(
                        result,
                        'supplied retention value was ignored because aggressive retention uses the authoritative server-owned completed-scan policy'
                    )
                );
                System.assertEquals(1, result.warnings.size());
            } finally {
                SecurityObservatorySettingsService.provider = originalProvider;
            }
        }
    }

    @IsTest
    static void aggressiveRetentionReconcilesAllHistoricalTreesAgainstCurrentPolicy() {
        useAggressivePolicy('Sandbox', 'Everything');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Current Policy Reconciliation Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'AGR-CURRENT-POLICY',
                localSourceOrg,
                3
            );
            createChildRows(scans[0].Id, 'aggressive.current.policy.latest');
            createChildRows(scans[2].Id, 'aggressive.current.policy.oldest');

            SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                null
            );
            String serialisedResult = JSON.serialize(result);

            System.assertEquals(true, result.policyAvailable);
            System.assertEquals(1, result.retentionCompletedScanCap);
            System.assertEquals(1, result.retentionFailedScanCap);
            System.assertEquals(1, result.retainedCompletedScanCount);
            System.assertEquals(2, result.cleanupCandidateCompletedScanCount);
            System.assert(retainedIncludes(result, scans[0].Id));
            System.assert(candidateIncludes(result, scans[1].Id));
            System.assert(candidateIncludes(result, scans[2].Id));
            System.assert(!serialisedResult.contains('originalEvidenceDetail'));
            System.assert(!serialisedResult.contains('creationEvidenceDetail'));
        }
    }

    @IsTest
    static void executeAggressiveRetentionRecomputesPolicyAfterPreview() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Policy Recompute Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'AGR-POLICY-RECOMPUTE',
                localSourceOrg,
                3
            );
            Set<String> correlationIds = getCorrelationIds(scans);
            StubAggressiveRetentionPolicyContextProvider previewProvider = useAggressivePolicy(
                'Sandbox',
                'TopIssues'
            );
            SecurityScanRetentionCleanupService.RetentionPreviewResult preview = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                null
            );

            StubAggressiveRetentionPolicyContextProvider executeProvider = useAggressivePolicy(
                'Sandbox',
                'Everything'
            );
            SecurityScanRetentionCleanupService.RetentionPreviewResult execution = SecurityScanRetentionCleanupService.executeAggressiveRetention(
                null,
                true
            );

            System.assertEquals(2, preview.retentionCompletedScanCap);
            System.assertEquals(1, preview.candidateScanCount);
            System.assertEquals(1, execution.retentionCompletedScanCap);
            System.assertEquals(2, execution.candidateScanCount);
            System.assertEquals(1, previewProvider.loadCount);
            System.assertEquals(1, executeProvider.loadCount);
            System.assertEquals(1, countScansByCorrelationIds(correlationIds));
        }
    }

    @IsTest
    static void executeAggressiveRetentionRequiresConfirmation() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Confirmation Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'AGR-CONFIRM',
                localSourceOrg,
                5
            );

            SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;

            try {
                SecurityObservatorySettingsService.provider = new StubSettingsProvider(
                    buildSetting(
                        3,
                        3,
                        true,
                        'Monthly',
                        'TopIssues',
                        false,
                        true
                    ),
                    false
                );

                Test.startTest();
                SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.executeAggressiveRetention(
                    4,
                    false
                );
                Integer dmlRows = Limits.getDmlRows();
                Test.stopTest();

                System.assertEquals(false, result.executionConfirmed);
                System.assertEquals(0, dmlRows);
                System.assertEquals(2, result.candidateScanCount);
                System.assertEquals(
                    0,
                    result.deletedCountsByObject.get('Security_Scan__c')
                );
                System.assertEquals(
                    5,
                    countScansByCorrelationIds(getCorrelationIds(scans))
                );
                System.assert(hasWarning(result, 'confirmation is false'));
            } finally {
                SecurityObservatorySettingsService.provider = originalProvider;
            }
        }
    }

    @IsTest
    static void previewAggressiveRetentionIgnoresMonthlyBaselineWhenEnabled() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Monthly Enabled Org',
                true
            );

            Security_Scan__c latest = createScanAt(
                'AGR-MONTHLY-ENABLED-LATEST',
                localSourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 12, 0)
            );
            Security_Scan__c april = createScanAt(
                'AGR-MONTHLY-ENABLED-APRIL',
                localSourceOrg,
                'Completed',
                newGmt(2026, 4, 20, 12, 0)
            );
            Security_Scan__c march = createScanAt(
                'AGR-MONTHLY-ENABLED-MARCH',
                localSourceOrg,
                'Completed',
                newGmt(2026, 3, 20, 12, 0)
            );
            Security_Scan__c february = createScanAt(
                'AGR-MONTHLY-ENABLED-FEB',
                localSourceOrg,
                'Completed',
                newGmt(2026, 2, 20, 12, 0)
            );
            Security_Scan__c januaryMonthly = createScanAt(
                'AGR-MONTHLY-ENABLED-JAN',
                localSourceOrg,
                'Completed',
                newGmt(2026, 1, 20, 12, 0)
            );

            Database.update(
                new Security_Scan__c(
                    Id = januaryMonthly.Id,
                    Retention_Baseline_Type__c = 'Monthly',
                    Retention_Baseline_Reason__c = 'Monthly audit baseline.'
                ),
                AccessLevel.SYSTEM_MODE
            );

            SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;

            try {
                SecurityObservatorySettingsService.provider = new StubSettingsProvider(
                    buildSetting(
                        3,
                        3,
                        true,
                        'Monthly',
                        'TopIssues',
                        false,
                        true
                    ),
                    false
                );

                Test.startTest();
                SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                    null
                );
                Test.stopTest();

                System.assertEquals(3, result.maxCompletedScansToKeep);
                System.assertEquals(3, result.retainedScanCount);
                System.assertEquals(2, result.candidateScanCount);
                System.assert(retainedIncludes(result, latest.Id));
                System.assert(retainedIncludes(result, april.Id));
                System.assert(retainedIncludes(result, march.Id));
                System.assert(candidateIncludes(result, february.Id));
                System.assert(candidateIncludes(result, januaryMonthly.Id));
            } finally {
                SecurityObservatorySettingsService.provider = originalProvider;
            }
        }
    }

    @IsTest
    static void previewAggressiveRetentionIgnoresMonthlyBaselineWithDefaultSettings() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Monthly Default Org',
                true
            );

            Security_Scan__c latest = createScanAt(
                'AGR-MONTHLY-DEFAULT-LATEST',
                localSourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 12, 0)
            );
            Security_Scan__c april = createScanAt(
                'AGR-MONTHLY-DEFAULT-APRIL',
                localSourceOrg,
                'Completed',
                newGmt(2026, 4, 20, 12, 0)
            );
            Security_Scan__c march = createScanAt(
                'AGR-MONTHLY-DEFAULT-MARCH',
                localSourceOrg,
                'Completed',
                newGmt(2026, 3, 20, 12, 0)
            );
            Security_Scan__c february = createScanAt(
                'AGR-MONTHLY-DEFAULT-FEB',
                localSourceOrg,
                'Completed',
                newGmt(2026, 2, 20, 12, 0)
            );
            Security_Scan__c januaryMonthly = createScanAt(
                'AGR-MONTHLY-DEFAULT-JAN',
                localSourceOrg,
                'Completed',
                newGmt(2026, 1, 20, 12, 0)
            );

            Database.update(
                new Security_Scan__c(
                    Id = januaryMonthly.Id,
                    Retention_Baseline_Type__c = 'Monthly',
                    Retention_Baseline_Reason__c = 'Monthly audit baseline.'
                ),
                AccessLevel.SYSTEM_MODE
            );

            SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;

            try {
                SecurityObservatorySettingsService.provider = new StubSettingsProvider(
                    null,
                    false
                );

                Test.startTest();
                SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                    4
                );
                Test.stopTest();

                System.assertEquals(3, result.maxCompletedScansToKeep);
                System.assertEquals(3, result.retainedScanCount);
                System.assertEquals(2, result.candidateScanCount);
                System.assert(retainedIncludes(result, latest.Id));
                System.assert(retainedIncludes(result, april.Id));
                System.assert(retainedIncludes(result, march.Id));
                System.assert(candidateIncludes(result, february.Id));
                System.assert(candidateIncludes(result, januaryMonthly.Id));
            } finally {
                SecurityObservatorySettingsService.provider = originalProvider;
            }
        }
    }

    @IsTest
    static void previewAggressiveRetentionIgnoresBaselineSettingWhenDisabled() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Monthly Disabled Org',
                true
            );

            Security_Scan__c latest = createScanAt(
                'AGR-MONTHLY-DISABLED-LATEST',
                localSourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 12, 0)
            );
            Security_Scan__c april = createScanAt(
                'AGR-MONTHLY-DISABLED-APRIL',
                localSourceOrg,
                'Completed',
                newGmt(2026, 4, 20, 12, 0)
            );
            Security_Scan__c march = createScanAt(
                'AGR-MONTHLY-DISABLED-MARCH',
                localSourceOrg,
                'Completed',
                newGmt(2026, 3, 20, 12, 0)
            );
            Security_Scan__c weeklyBaseline = createScanAt(
                'AGR-MONTHLY-DISABLED-WEEKLY',
                localSourceOrg,
                'Completed',
                newGmt(2026, 2, 20, 12, 0)
            );
            Security_Scan__c januaryMonthly = createScanAt(
                'AGR-MONTHLY-DISABLED-JAN',
                localSourceOrg,
                'Completed',
                newGmt(2026, 1, 20, 12, 0)
            );

            Database.update(
                new List<Security_Scan__c>{
                    new Security_Scan__c(
                        Id = weeklyBaseline.Id,
                        Retention_Baseline_Type__c = 'Weekly',
                        Retention_Baseline_Reason__c = 'Weekly comparison baseline.'
                    ),
                    new Security_Scan__c(
                        Id = januaryMonthly.Id,
                        Retention_Baseline_Type__c = 'Monthly',
                        Retention_Baseline_Reason__c = 'Monthly audit baseline.'
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;

            try {
                SecurityObservatorySettingsService.provider = new StubSettingsProvider(
                    buildSetting(
                        3,
                        3,
                        false,
                        'Monthly',
                        'TopIssues',
                        false,
                        true
                    ),
                    false
                );

                Test.startTest();
                SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                    null
                );
                Test.stopTest();

                System.assertEquals(3, result.maxCompletedScansToKeep);
                System.assertEquals(3, result.retainedScanCount);
                System.assertEquals(2, result.candidateScanCount);
                System.assert(retainedIncludes(result, latest.Id));
                System.assert(retainedIncludes(result, april.Id));
                System.assert(retainedIncludes(result, march.Id));
                System.assert(candidateIncludes(result, weeklyBaseline.Id));
                System.assert(candidateIncludes(result, januaryMonthly.Id));
            } finally {
                SecurityObservatorySettingsService.provider = originalProvider;
            }
        }
    }

    @IsTest
    static void previewAggressiveRetentionDoesNotHardPreserveTypedBaselineMarkersBeyondCap() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Hard Preserve Org',
                true
            );

            Security_Scan__c latest = createScanAt(
                'AGR-HARD-LATEST',
                localSourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 12, 0)
            );
            Security_Scan__c latestSuccessfulBaseline = createScanAt(
                'AGR-HARD-LATEST-BASELINE',
                localSourceOrg,
                'Completed',
                newGmt(2026, 4, 20, 12, 0)
            );
            Security_Scan__c monthlyBaseline = createScanAt(
                'AGR-HARD-MONTHLY',
                localSourceOrg,
                'Completed',
                newGmt(2026, 3, 20, 12, 0)
            );
            Security_Scan__c weeklyBaseline = createScanAt(
                'AGR-HARD-WEEKLY',
                localSourceOrg,
                'Completed',
                newGmt(2026, 2, 20, 12, 0)
            );
            Security_Scan__c dailyBaseline = createScanAt(
                'AGR-HARD-DAILY',
                localSourceOrg,
                'Completed',
                newGmt(2026, 1, 20, 12, 0)
            );
            Security_Scan__c unmarkedCandidate = createScanAt(
                'AGR-HARD-CANDIDATE',
                localSourceOrg,
                'Completed',
                newGmt(2025, 12, 20, 12, 0)
            );

            Database.update(
                new List<Security_Scan__c>{
                    new Security_Scan__c(
                        Id = latestSuccessfulBaseline.Id,
                        Retention_Baseline_Type__c = 'Latest Successful',
                        Retention_Baseline_Key__c = 'latest',
                        Retention_Baseline_Reason__c = 'Latest comparison baseline.'
                    ),
                    new Security_Scan__c(
                        Id = monthlyBaseline.Id,
                        Retention_Baseline_Type__c = 'Monthly',
                        Retention_Baseline_Key__c = '2026-03',
                        Retention_Baseline_Reason__c = 'Monthly audit baseline.'
                    ),
                    new Security_Scan__c(
                        Id = weeklyBaseline.Id,
                        Retention_Baseline_Type__c = 'Weekly',
                        Retention_Baseline_Key__c = '2026-W08',
                        Retention_Baseline_Reason__c = 'Weekly comparison baseline.'
                    ),
                    new Security_Scan__c(
                        Id = dailyBaseline.Id,
                        Retention_Baseline_Type__c = 'Daily',
                        Retention_Baseline_Key__c = '2026-01-20',
                        Retention_Baseline_Reason__c = 'Daily comparison baseline.'
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                4
            );
            Test.stopTest();

            System.assertEquals(3, result.retainedScanCount);
            System.assertEquals(3, result.candidateScanCount);
            System.assert(retainedIncludes(result, latest.Id));
            System.assert(
                retainedIncludes(result, latestSuccessfulBaseline.Id)
            );
            System.assert(retainedIncludes(result, monthlyBaseline.Id));
            System.assert(candidateIncludes(result, weeklyBaseline.Id));
            System.assert(candidateIncludes(result, dailyBaseline.Id));
            System.assert(candidateIncludes(result, unmarkedCandidate.Id));
        }
    }

    @IsTest
    static void previewAggressiveRetentionReportsStrictBaselineCandidateReasons() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Default Baseline Reason Org',
                true
            );

            Security_Scan__c latest = createScanAt(
                'AGR-DEFAULT-REASON-LATEST',
                localSourceOrg,
                'Completed',
                newGmt(2026, 6, 20, 12, 0)
            );
            Security_Scan__c manualBaseline = createScanAt(
                'AGR-DEFAULT-REASON-MANUAL',
                localSourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 12, 0)
            );
            Security_Scan__c latestSuccessfulBaseline = createScanAt(
                'AGR-DEFAULT-REASON-LATEST-SUCCESS',
                localSourceOrg,
                'Completed',
                newGmt(2026, 4, 20, 12, 0)
            );
            Security_Scan__c monthlyBaseline = createScanAt(
                'AGR-DEFAULT-REASON-MONTHLY',
                localSourceOrg,
                'Completed',
                newGmt(2026, 3, 20, 12, 0)
            );
            Security_Scan__c dailyBaseline = createScanAt(
                'AGR-DEFAULT-REASON-DAILY',
                localSourceOrg,
                'Completed',
                newGmt(2026, 2, 20, 12, 0)
            );
            Security_Scan__c weeklyBaseline = createScanAt(
                'AGR-DEFAULT-REASON-WEEKLY',
                localSourceOrg,
                'Completed',
                newGmt(2026, 1, 20, 12, 0)
            );
            Security_Scan__c keyedBaseline = createScanAt(
                'AGR-DEFAULT-REASON-KEYED',
                localSourceOrg,
                'Completed',
                newGmt(2025, 12, 20, 12, 0)
            );
            Security_Scan__c explicitPreserve = createScanAt(
                'AGR-DEFAULT-REASON-PRESERVE',
                localSourceOrg,
                'Completed',
                newGmt(2025, 11, 20, 12, 0)
            );

            Database.update(
                new List<Security_Scan__c>{
                    new Security_Scan__c(
                        Id = manualBaseline.Id,
                        Retention_Baseline_Type__c = 'Manual'
                    ),
                    new Security_Scan__c(
                        Id = latestSuccessfulBaseline.Id,
                        Retention_Baseline_Type__c = 'Latest Successful'
                    ),
                    new Security_Scan__c(
                        Id = monthlyBaseline.Id,
                        Retention_Baseline_Type__c = 'Monthly'
                    ),
                    new Security_Scan__c(
                        Id = dailyBaseline.Id,
                        Retention_Baseline_Type__c = 'Daily'
                    ),
                    new Security_Scan__c(
                        Id = weeklyBaseline.Id,
                        Retention_Baseline_Type__c = 'Weekly'
                    ),
                    new Security_Scan__c(
                        Id = keyedBaseline.Id,
                        Retention_Baseline_Key__c = 'custom-default-key'
                    ),
                    new Security_Scan__c(
                        Id = explicitPreserve.Id,
                        Preserve_From_Retention__c = true
                    )
                },
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                10
            );
            Test.stopTest();

            System.assertEquals(3, result.retainedScanCount);
            System.assertEquals(5, result.candidateScanCount);
            System.assert(
                retainedHasReason(
                    result,
                    latest.Id,
                    'Completed scan retained inside the effective completed-scan policy.'
                )
            );
            System.assert(
                retainedHasReason(
                    result,
                    manualBaseline.Id,
                    'Completed scan retained inside the effective completed-scan policy.'
                )
            );
            System.assert(
                retainedHasReason(
                    result,
                    latestSuccessfulBaseline.Id,
                    'Completed scan retained inside the effective completed-scan policy.'
                )
            );
            System.assert(candidateIncludes(result, monthlyBaseline.Id));
            System.assert(candidateIncludes(result, dailyBaseline.Id));
            System.assert(candidateIncludes(result, weeklyBaseline.Id));
            System.assert(candidateIncludes(result, keyedBaseline.Id));
            System.assert(candidateIncludes(result, explicitPreserve.Id));
            System.assert(
                candidateHasReason(
                    result,
                    monthlyBaseline.Id,
                    'Older completed scan outside the effective completed-scan policy; baseline markers do not override retention.'
                )
            );
        }
    }

    @IsTest
    static void previewAndExecuteAggressiveRetentionUseSameServerOwnedRetention() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Settings Parity Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'AGR-SETTINGS-PARITY',
                localSourceOrg,
                5
            );

            SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;

            try {
                SecurityObservatorySettingsService.provider = new StubSettingsProvider(
                    buildSetting(
                        3,
                        7,
                        false,
                        'Monthly',
                        'TopIssues',
                        false,
                        true
                    ),
                    false
                );

                SecurityScanRetentionCleanupService.RetentionPreviewResult preview = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                    null
                );

                Test.startTest();
                SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.executeAggressiveRetention(
                    null,
                    true
                );
                Test.stopTest();

                System.assertEquals(3, preview.maxCompletedScansToKeep);
                System.assertEquals(
                    preview.maxCompletedScansToKeep,
                    result.maxCompletedScansToKeep
                );
                System.assertEquals(
                    preview.retainedScanCount,
                    result.retainedScanCount
                );
                System.assertEquals(
                    preview.candidateScanCount,
                    result.candidateScanCount
                );
                System.assertEquals(
                    getCandidateScanIds(preview),
                    getCandidateScanIds(result)
                );
                System.assertEquals(
                    3,
                    countScansByCorrelationIds(getCorrelationIds(scans))
                );
            } finally {
                SecurityObservatorySettingsService.provider = originalProvider;
            }
        }
    }

    @IsTest
    static void previewAggressiveRetentionUsesLegacyFallbackOnlyForMatchingLegacyRows() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Legacy Org',
                true
            );
            List<Security_Scan__c> matchingLegacyScans = new List<Security_Scan__c>{
                createLegacyScan(
                    'AGR-LEGACY-MATCH-1',
                    UserInfo.getOrganizationId(),
                    'Completed'
                ),
                createLegacyScan(
                    'AGR-LEGACY-MATCH-2',
                    UserInfo.getOrganizationId(),
                    'Completed'
                ),
                createLegacyScan(
                    'AGR-LEGACY-MATCH-3',
                    UserInfo.getOrganizationId(),
                    'Completed'
                ),
                createLegacyScan(
                    'AGR-LEGACY-MATCH-4',
                    UserInfo.getOrganizationId(),
                    'Completed'
                ),
                createLegacyScan(
                    'AGR-LEGACY-MATCH-5',
                    UserInfo.getOrganizationId(),
                    'Completed'
                )
            };
            Security_Scan__c otherLegacyScan = createLegacyScan(
                'AGR-LEGACY-OTHER',
                'ORG_TEST_0016',
                'Completed'
            );
            setCreatedDates(matchingLegacyScans, 120);
            setCreatedDate(otherLegacyScan.Id, 120);

            Test.startTest();
            SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                4
            );
            Test.stopTest();

            System.assertEquals(3, result.retainedScanCount);
            System.assertEquals(2, result.candidateScanCount);
            System.assertEquals(
                6,
                countScansByCorrelationIds(
                    new Set<String>{
                        matchingLegacyScans[0].CorrelationId__c,
                        matchingLegacyScans[1].CorrelationId__c,
                        matchingLegacyScans[2].CorrelationId__c,
                        matchingLegacyScans[3].CorrelationId__c,
                        matchingLegacyScans[4].CorrelationId__c,
                        otherLegacyScan.CorrelationId__c
                    }
                )
            );
            System.assert(
                hasWarning(
                    result,
                    'Using isolated legacy aggressive retention scope'
                )
            );
            System.assert(!candidateIncludes(result, otherLegacyScan.Id));
        }
    }

    @IsTest
    static void previewAggressiveRetentionUsesLookupScopeWithoutLegacyDoubleCounting() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Lookup Isolation Org',
                true
            );
            Security_Source_Org__c otherSourceOrg = createSourceOrg(
                'ORG_TEST_0017',
                'Aggressive Other Lookup Org',
                false
            );
            List<Security_Scan__c> lookupScans = insertCompletedScansAtMonthlyIntervals(
                'AGR-LOOKUP-LOCAL',
                localSourceOrg,
                5
            );
            List<Security_Scan__c> otherLookupScans = insertCompletedScansAtMonthlyIntervals(
                'AGR-LOOKUP-OTHER',
                otherSourceOrg,
                5
            );
            List<Security_Scan__c> matchingLegacyScans = new List<Security_Scan__c>();
            for (Integer index = 0; index < 5; index++) {
                matchingLegacyScans.add(
                    createLegacyScan(
                        'AGR-LOOKUP-LEGACY-' + index,
                        UserInfo.getOrganizationId(),
                        'Completed'
                    )
                );
            }
            setCreatedDates(matchingLegacyScans, 120);

            SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                null
            );

            System.assertEquals(3, result.retainedScanCount);
            System.assertEquals(2, result.candidateScanCount);
            System.assertEquals(2, result.cleanupCandidateCompletedScanCount);
            for (Security_Scan__c lookupScan : lookupScans) {
                System.assert(
                    retainedIncludes(result, lookupScan.Id) ||
                    candidateIncludes(result, lookupScan.Id)
                );
            }
            for (Security_Scan__c otherLookupScan : otherLookupScans) {
                System.assert(!candidateIncludes(result, otherLookupScan.Id));
                System.assert(!retainedIncludes(result, otherLookupScan.Id));
            }
            for (Security_Scan__c matchingLegacyScan : matchingLegacyScans) {
                System.assert(
                    !candidateIncludes(result, matchingLegacyScan.Id)
                );
                System.assert(!retainedIncludes(result, matchingLegacyScan.Id));
            }
        }
    }

    @IsTest
    static void previewAggressiveRetentionIncludesFailedScansOutsideStrictCap() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Failed Preview Org',
                true
            );
            List<Security_Scan__c> completedScans = insertCompletedScansAtMonthlyIntervals(
                'AGR-MIXED-COMPLETED',
                localSourceOrg,
                4
            );
            Security_Scan__c latestFailed = createScanAt(
                'AGR-MIXED-FAILED-LATEST',
                localSourceOrg,
                'Failed',
                newGmt(2026, 5, 21, 12, 0)
            );
            Security_Scan__c failedMiddle = createScanAt(
                'AGR-MIXED-FAILED-MIDDLE',
                localSourceOrg,
                'Failed',
                newGmt(2026, 4, 21, 12, 0)
            );
            Security_Scan__c secondFailedMiddle = createScanAt(
                'AGR-MIXED-FAILED-MIDDLE-2',
                localSourceOrg,
                'Failed',
                newGmt(2026, 3, 21, 12, 0)
            );
            Security_Scan__c failedOld = createScanAt(
                'AGR-MIXED-FAILED-OLD',
                localSourceOrg,
                'Failed',
                newGmt(2026, 2, 21, 12, 0)
            );
            Security_Scan__c secondFailedOld = createScanAt(
                'AGR-MIXED-FAILED-OLD-2',
                localSourceOrg,
                'Failed',
                newGmt(2026, 1, 21, 12, 0)
            );
            Security_Scan__c runningScan = createScanAt(
                'AGR-MIXED-RUNNING',
                localSourceOrg,
                'Running',
                newGmt(2025, 12, 21, 12, 0)
            );
            Security_Scan__c queuedScan = createScanAt(
                'AGR-MIXED-QUEUED',
                localSourceOrg,
                'Queued',
                newGmt(2025, 11, 21, 12, 0)
            );

            Test.startTest();
            SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                null
            );
            Test.stopTest();

            System.assertEquals(3, result.retentionCompletedScanCap);
            System.assertEquals(1, result.retentionFailedScanCap);
            System.assertEquals(4, result.retainedScanCount);
            System.assertEquals(3, result.retainedCompletedScanCount);
            System.assertEquals(1, result.retainedFailedScanCount);
            System.assertEquals(5, result.candidateScanCount);
            System.assertEquals(1, result.cleanupCandidateCompletedScanCount);
            System.assertEquals(4, result.cleanupCandidateFailedScanCount);
            System.assert(candidateIncludes(result, completedScans[3].Id));
            System.assert(candidateIncludes(result, failedMiddle.Id));
            System.assert(candidateIncludes(result, secondFailedMiddle.Id));
            System.assert(candidateIncludes(result, failedOld.Id));
            System.assert(candidateIncludes(result, secondFailedOld.Id));
            System.assert(retainedIncludes(result, latestFailed.Id));
            System.assert(!candidateIncludes(result, runningScan.Id));
            System.assert(!candidateIncludes(result, queuedScan.Id));
        }
    }

    @IsTest
    static void executeAggressiveRetentionDeletesSameCandidatesAndPreservesAssets() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
            SecurityScanRetentionCleanupService.deleteOrderLog.clear();

            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Execute Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'AGR-EXECUTE',
                localSourceOrg,
                5
            );
            List<Security_Scan__c> failedScans = insertFailedScansAtMonthlyIntervals(
                'AGR-EXECUTE-FAILED',
                localSourceOrg,
                5
            );
            Security_Scan__c retainedLatest = scans[0];
            Security_Scan__c deleteCandidate = scans[4];
            Security_Scan__c failedDeleteCandidate = failedScans[4];

            createChildRows(retainedLatest.Id, 'aggressive.execute.retained');
            createChildRows(deleteCandidate.Id, 'aggressive.execute.delete');
            createChildRows(
                failedDeleteCandidate.Id,
                'aggressive.execute.failed.delete'
            );
            Security_Asset__c unrelatedAsset = createAsset(
                'aggressive.execute.unrelated.asset',
                'Aggressive Execute Unrelated Asset'
            );
            Security_Asset__c registryAsset = createAsset(
                'aggressive.execute.registry.asset',
                'Aggressive Execute Registry Asset'
            );
            Database.insert(
                buildAssetSource(
                    registryAsset.Id,
                    localSourceOrg,
                    'aggressive.execute.registry'
                ),
                AccessLevel.SYSTEM_MODE
            );

            SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = 17;
            SecurityScanRetentionCleanupService.synchronousDeleteDmlHeadroomOverride = 1;
            SecurityScanRetentionCleanupService.observedChildQueryRowLimitsForTest.clear();
            SecurityScanRetentionCleanupService.RetentionPreviewResult preview;
            SecurityScanRetentionCleanupService.RetentionPreviewResult result;
            Integer actualDeleteDmlRows = 0;

            try {
                preview = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                    4
                );

                SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
                Test.startTest();
                Integer dmlRowsBefore = Limits.getDmlRows();
                result = SecurityScanRetentionCleanupService.executeAggressiveRetention(
                    4,
                    true
                );
                actualDeleteDmlRows = Limits.getDmlRows() - dmlRowsBefore;
                Test.stopTest();
            } finally {
                SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = null;
                SecurityScanRetentionCleanupService.synchronousDeleteDmlHeadroomOverride = null;
            }

            System.assertEquals(true, result.executionConfirmed);
            System.assertEquals(false, result.requiresBatch);
            System.assertEquals(
                16,
                actualDeleteDmlRows,
                'Manual aggressive cleanup must commit exactly its complete delete plan.'
            );
            System.assertEquals(
                new List<Integer>{ 17, 17, 17, 17, 17 },
                SecurityScanRetentionCleanupService.observedChildQueryRowLimitsForTest,
                'Manual aggressive child queries must ignore runtime headroom.'
            );
            System.assertEquals(
                preview.candidateScanCount,
                result.candidateScanCount
            );
            System.assert(candidateIncludes(preview, deleteCandidate.Id));
            System.assert(candidateIncludes(preview, failedDeleteCandidate.Id));
            System.assert(candidateIncludes(result, deleteCandidate.Id));
            System.assert(candidateIncludes(result, failedDeleteCandidate.Id));
            System.assertEquals(
                6,
                result.deletedCountsByObject.get('Security_Scan__c')
            );
            System.assertEquals(
                2,
                result.deletedCountsByObject.get('Security_Scan_Detail__c')
            );
            System.assertEquals(
                2,
                result.deletedCountsByObject.get('Security_Metric__c')
            );
            System.assertEquals(
                2,
                result.deletedCountsByObject.get('Security_Finding__c')
            );
            System.assertEquals(
                2,
                result.deletedCountsByObject.get('Security_Asset_Snapshot__c')
            );
            System.assertEquals(
                2,
                result.deletedCountsByObject.get('Security_Asset_Usage__c')
            );
            System.assertEquals(
                0,
                result.deletedCountsByObject.get('Security_Asset__c')
            );
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ deleteCandidate.CorrelationId__c }
                )
            );
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ failedDeleteCandidate.CorrelationId__c }
                )
            );
            System.assertEquals(
                3,
                countScansByCorrelationIds(getCorrelationIds(scans))
            );
            System.assertEquals(
                1,
                countScansByCorrelationIds(getCorrelationIds(failedScans))
            );
            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ retainedLatest.CorrelationId__c }
                )
            );
            System.assertEquals(
                1,
                countChildRows(
                    'Security_Scan_Detail__c',
                    new Set<Id>{ retainedLatest.Id }
                )
            );
            System.assertEquals(
                4,
                countAssetsByKeys(
                    new Set<String>{
                        unrelatedAsset.AssetKey__c,
                        registryAsset.AssetKey__c,
                        'aggressive.execute.delete.asset',
                        'aggressive.execute.failed.delete.asset'
                    }
                )
            );
            System.assertEquals(
                1,
                countAssetSourcesByKeys(
                    new Set<String>{ 'aggressive.execute.registry|source' }
                )
            );
            System.assertEquals(
                new List<String>{
                    'Security_Scan_Detail__c',
                    'Security_Metric__c',
                    'Security_Finding__c',
                    'Security_Asset_Snapshot__c',
                    'Security_Asset_Usage__c',
                    'Security_Scan__c'
                },
                SecurityScanRetentionCleanupService.deleteOrderLog
            );
        }
    }

    @IsTest
    static void executeAggressiveRetentionHandlesSimulatedChildDeleteFailureSafely() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
            SecurityScanRetentionCleanupService.deleteOrderLog.clear();

            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Failure Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'AGR-FAILURE',
                localSourceOrg,
                5
            );
            Security_Scan__c blockedCandidate = scans[4];
            ChildRows blockedRows = createChildRows(
                blockedCandidate.Id,
                'aggressive.failure.blocked'
            );

            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.put(
                'Security_Scan_Detail__c',
                new Set<Id>{ blockedRows.detailId }
            );

            Test.startTest();
            SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.executeAggressiveRetention(
                4,
                true
            );
            Test.stopTest();

            System.assertEquals(true, result.executionConfirmed);
            System.assertEquals(2, result.candidateScanCount);
            System.assertEquals(
                0,
                result.deletedCountsByObject.get('Security_Scan__c')
            );
            System.assertEquals(
                0,
                result.deletedCountsByObject.get('Security_Scan_Detail__c')
            );
            System.assertEquals(
                2,
                result.skippedCountsByObject.get('Security_Scan__c')
            );
            System.assertEquals(
                1,
                result.skippedCountsByObject.get('Security_Scan_Detail__c')
            );
            System.assertEquals(
                5,
                countScansByCorrelationIds(getCorrelationIds(scans))
            );
            System.assertEquals(
                1,
                countChildRows(
                    'Security_Scan_Detail__c',
                    new Set<Id>{ blockedCandidate.Id }
                )
            );
            System.assert(
                hasWarning(
                    result,
                    'Aggressive retention cleanup is incomplete because the candidate set could not be deleted safely. All attempted deletions were rolled back.'
                )
            );
            System.assert(!hasWarning(result, 'row delete attempts failed'));
        }
    }

    @IsTest
    static void aggressiveDetailFailureRollsBackAllCandidates() {
        assertAggressiveRollbackForSimulatedFailure('Security_Scan_Detail__c');
    }

    @IsTest
    static void aggressiveMetricFailureRollsBackAllCandidates() {
        assertAggressiveRollbackForSimulatedFailure('Security_Metric__c');
    }

    @IsTest
    static void aggressiveFindingFailureRollsBackAllCandidates() {
        assertAggressiveRollbackForSimulatedFailure('Security_Finding__c');
    }

    @IsTest
    static void aggressiveAssetSnapshotFailureRollsBackAllCandidates() {
        assertAggressiveRollbackForSimulatedFailure(
            'Security_Asset_Snapshot__c'
        );
    }

    @IsTest
    static void aggressiveAssetUsageFailureRollsBackAllCandidates() {
        assertAggressiveRollbackForSimulatedFailure('Security_Asset_Usage__c');
    }

    @IsTest
    static void aggressiveScanHeaderFailureRollsBackAllChildren() {
        assertAggressiveRollbackForSimulatedFailure('Security_Scan__c');
    }

    @IsTest
    static void aggressiveRetentionZeroCandidateScenarioIsSafe() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Empty Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'AGR-EMPTY',
                localSourceOrg,
                3
            );

            Test.startTest();
            SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.executeAggressiveRetention(
                4,
                true
            );
            Test.stopTest();

            System.assertEquals(3, result.retainedScanCount);
            System.assertEquals(0, result.candidateScanCount);
            System.assertEquals(
                0,
                result.deletedCountsByObject.get('Security_Scan__c')
            );
            System.assertEquals(
                3,
                countScansByCorrelationIds(getCorrelationIds(scans))
            );
        }
    }

    @IsTest
    static void aggressiveRetentionReportsBatchRequiredForLargeDeleteVolume() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Batch Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'AGR-BATCH',
                localSourceOrg,
                5
            );
            createChildRows(scans[4].Id, 'aggressive.batch.delete');

            SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = 1;

            try {
                Test.startTest();
                SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                    4
                );
                Test.stopTest();

                System.assertEquals(true, result.requiresBatch);
                System.assertEquals(2, result.candidateScanCount);
                System.assertEquals(null, result.batchJobId);
                System.assert(
                    hasWarning(
                        result,
                        'Aggressive retention cleanup is Deferred and incomplete'
                    )
                );
            } finally {
                SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = null;
            }
        }
    }

    @IsTest
    static void executeAggressiveRetentionDefersWithoutBatchWhenOversized() {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Batch Execute Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'AGR-BATCH-EXECUTE',
                localSourceOrg,
                5
            );
            createChildRows(scans[4].Id, 'aggressive.batch.execute.delete');

            SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = 1;
            Integer batchCountBefore = countAggressiveRetentionBatchJobs();

            try {
                Test.startTest();
                SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.executeAggressiveRetention(
                    4,
                    true
                );
                Test.stopTest();

                System.assertEquals(true, result.executionConfirmed);
                System.assertEquals(true, result.requiresBatch);
                System.assertEquals(null, result.batchJobId);
                System.assertEquals(
                    0,
                    result.deletedCountsByObject.get('Security_Scan__c')
                );
                System.assertEquals(
                    2,
                    result.skippedCountsByObject.get('Security_Scan__c')
                );
                System.assertEquals(
                    5,
                    countScansByCorrelationIds(getCorrelationIds(scans))
                );
                System.assertEquals(
                    batchCountBefore,
                    countAggressiveRetentionBatchJobs()
                );
                System.assert(
                    hasWarning(
                        result,
                        'Aggressive retention cleanup is Deferred and incomplete'
                    )
                );
            } finally {
                SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = null;
            }
        }
    }

    @IsTest
    static void preStartCleanupDoesNothingBelowConfiguredCap() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Pre Start Below Cap Org',
                true
            );
            Security_Scan__c completedScan = createScanAt(
                'PRE-START-BELOW-CAP',
                localSourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 12, 0)
            );
            Integer calloutsBefore = Limits.getCallouts();
            Integer queueablesBefore = Limits.getQueueableJobs();

            Test.startTest();
            SecurityScanRetentionCleanupService.PreStartCompletedTreeCleanupOutcome outcome = SecurityScanRetentionCleanupService.cleanupCompletedTreesBeforeScanStart(
                localSourceOrg.Id,
                'Production',
                'Balanced',
                3
            );
            Test.stopTest();

            System.assertEquals('Ready', outcome.state);
            System.assertEquals(true, outcome.complete);
            System.assertEquals(true, outcome.policyAvailable);
            System.assertEquals(3, outcome.effectiveCompletedTreeCap);
            System.assertEquals(1, outcome.existingCompletedTreeCount);
            System.assertEquals(0, outcome.requiredDeleteTreeCount);
            System.assertEquals(0, outcome.plannedDeleteRowCount);
            System.assertEquals(0, outcome.deletedTreeCount);
            System.assertEquals(
                'Completed evidence is within the effective retention maximum. Scan start may continue.',
                outcome.safeMessage
            );
            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ completedScan.CorrelationId__c }
                )
            );
            System.assertEquals(calloutsBefore, Limits.getCallouts());
            System.assertEquals(queueablesBefore, Limits.getQueueableJobs());
        }
    }

    @IsTest
    static void preStartCleanupCapOneDeletesCompleteExistingTree() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
            SecurityScanRetentionCleanupService.deleteOrderLog.clear();
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Pre Start Cap One Org',
                true
            );
            Security_Scan__c completedScan = createScanAt(
                'PRE-START-CAP-ONE',
                localSourceOrg,
                'Completed With Warnings',
                newGmt(2026, 5, 20, 12, 0)
            );
            createChildRows(completedScan.Id, 'pre.start.cap.one');
            Security_Asset__c durableAsset = [
                SELECT Id
                FROM Security_Asset__c
                WHERE AssetKey__c = 'pre.start.cap.one.asset'
                LIMIT 1
            ];
            Security_Asset_Source__c durableAssetSource = buildAssetSource(
                durableAsset.Id,
                localSourceOrg,
                'pre.start.cap.one'
            );
            Database.insert(durableAssetSource, AccessLevel.SYSTEM_MODE);

            SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = 7;
            SecurityScanRetentionCleanupService.synchronousDeleteDmlHeadroomOverride = 1;
            SecurityScanRetentionCleanupService.observedChildQueryRowLimitsForTest.clear();
            SecurityScanRetentionCleanupService.PreStartCompletedTreeCleanupOutcome outcome;
            Integer actualDeleteDmlRows = 0;

            try {
                Test.startTest();
                Integer dmlRowsBefore = Limits.getDmlRows();
                outcome = SecurityScanRetentionCleanupService.cleanupCompletedTreesBeforeScanStart(
                    localSourceOrg.Id,
                    'DeveloperEdition',
                    'Everything',
                    10
                );
                actualDeleteDmlRows = Limits.getDmlRows() - dmlRowsBefore;
                Test.stopTest();
            } finally {
                SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = null;
                SecurityScanRetentionCleanupService.synchronousDeleteDmlHeadroomOverride = null;
            }

            System.assertEquals('Ready', outcome.state);
            System.assertEquals(true, outcome.complete);
            System.assertEquals(1, outcome.effectiveCompletedTreeCap);
            System.assertEquals(1, outcome.existingCompletedTreeCount);
            System.assertEquals(1, outcome.requiredDeleteTreeCount);
            System.assertEquals(6, outcome.plannedDeleteRowCount);
            System.assertEquals(
                outcome.plannedDeleteRowCount,
                actualDeleteDmlRows,
                'The pre-start delete rows must equal the complete preflight plan.'
            );
            System.assertEquals(1, outcome.deletedTreeCount);
            System.assertEquals(
                new List<Integer>{ 7, 7, 7, 7, 7 },
                SecurityScanRetentionCleanupService.observedChildQueryRowLimitsForTest,
                'Pre-start child queries must keep the aggressive limit and ignore runtime headroom.'
            );
            System.assertEquals(
                'Required completed evidence cleanup finished. Scan start may continue.',
                outcome.safeMessage
            );
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ completedScan.CorrelationId__c }
                )
            );
            System.assertEquals(
                0,
                countChildRows(
                    'Security_Scan_Detail__c',
                    new Set<Id>{ completedScan.Id }
                )
            );
            System.assertEquals(
                0,
                countChildRows(
                    'Security_Metric__c',
                    new Set<Id>{ completedScan.Id }
                )
            );
            System.assertEquals(
                0,
                countChildRows(
                    'Security_Finding__c',
                    new Set<Id>{ completedScan.Id }
                )
            );
            System.assertEquals(
                0,
                countChildRows(
                    'Security_Asset_Snapshot__c',
                    new Set<Id>{ completedScan.Id }
                )
            );
            System.assertEquals(
                0,
                countChildRows(
                    'Security_Asset_Usage__c',
                    new Set<Id>{ completedScan.Id }
                )
            );
            System.assertEquals(
                new List<String>{
                    'Security_Scan_Detail__c',
                    'Security_Metric__c',
                    'Security_Finding__c',
                    'Security_Asset_Snapshot__c',
                    'Security_Asset_Usage__c',
                    'Security_Scan__c'
                },
                SecurityScanRetentionCleanupService.deleteOrderLog
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Asset__c
                    WHERE Id = :durableAsset.Id
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Source__c
                    WHERE Id = :durableAssetSource.Id
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Source_Org__c
                    WHERE Id = :localSourceOrg.Id
                ]
            );
        }
    }

    @IsTest
    static void preStartCleanupCapThreeAndLegacyExcessDeleteExactCounts() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Pre Start Exact Count Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'PRE-START-EXACT',
                localSourceOrg,
                3
            );

            SecurityScanRetentionCleanupService.PreStartCompletedTreeCleanupOutcome atCapOutcome = SecurityScanRetentionCleanupService.cleanupCompletedTreesBeforeScanStart(
                localSourceOrg.Id,
                'Sandbox',
                'TopIssues',
                3
            );

            System.assertEquals('Ready', atCapOutcome.state);
            System.assertEquals(3, atCapOutcome.existingCompletedTreeCount);
            System.assertEquals(1, atCapOutcome.requiredDeleteTreeCount);
            System.assertEquals(1, atCapOutcome.deletedTreeCount);
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ scans[2].CorrelationId__c }
                )
            );

            List<Security_Scan__c> additionalScans = insertCompletedScansAtMonthlyIntervals(
                'PRE-START-LEGACY-EXCESS',
                localSourceOrg,
                3
            );
            Integer beforeLegacyExcess = countSuccessfulScansForSource(
                localSourceOrg.Id
            );
            SecurityScanRetentionCleanupService.PreStartCompletedTreeCleanupOutcome excessOutcome = SecurityScanRetentionCleanupService.cleanupCompletedTreesBeforeScanStart(
                localSourceOrg.Id,
                'Production',
                'Everything',
                3
            );

            System.assertEquals(5, beforeLegacyExcess);
            System.assertEquals(5, excessOutcome.existingCompletedTreeCount);
            System.assertEquals(3, excessOutcome.requiredDeleteTreeCount);
            System.assertEquals(3, excessOutcome.deletedTreeCount);
            System.assertEquals(
                2,
                countSuccessfulScansForSource(localSourceOrg.Id)
            );
            System.assertEquals(
                2,
                countScansByCorrelationIds(
                    new Set<String>{
                        scans[0].CorrelationId__c,
                        additionalScans[0].CorrelationId__c
                    }
                )
            );
        }
    }

    @IsTest
    static void preStartCleanupUsesCompletionCreationAndIdOrdering() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Pre Start Ordering Org',
                true
            );
            Datetime newestMoment = newGmt(2026, 5, 20, 12, 0);
            Datetime tiedOldMoment = newGmt(2026, 4, 20, 12, 0);
            Security_Scan__c newest = createScanAt(
                'PRE-START-ORDER-NEWEST',
                localSourceOrg,
                'Completed',
                newestMoment
            );
            Security_Scan__c tiedCompleted = createScanAt(
                'PRE-START-ORDER-COMPLETED',
                localSourceOrg,
                'Completed',
                tiedOldMoment
            );
            Security_Scan__c tiedWarning = createScanAt(
                'PRE-START-ORDER-WARNING',
                localSourceOrg,
                'Completed With Warnings',
                tiedOldMoment
            );
            Datetime tiedCreatedDate = System.now().addDays(-100);
            Test.setCreatedDate(tiedCompleted.Id, tiedCreatedDate);
            Test.setCreatedDate(tiedWarning.Id, tiedCreatedDate);
            Security_Scan__c expectedOldest = String.valueOf(tiedCompleted.Id)
                    .compareTo(String.valueOf(tiedWarning.Id)) < 0
                ? tiedCompleted
                : tiedWarning;
            Security_Scan__c expectedRetainedTie = expectedOldest.Id ==
                tiedCompleted.Id
                ? tiedWarning
                : tiedCompleted;

            SecurityScanRetentionCleanupService.PreStartCompletedTreeCleanupOutcome outcome = SecurityScanRetentionCleanupService.cleanupCompletedTreesBeforeScanStart(
                localSourceOrg.Id,
                'Sandbox',
                'Balanced',
                3
            );

            System.assertEquals(1, outcome.requiredDeleteTreeCount);
            System.assertEquals(1, outcome.deletedTreeCount);
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ expectedOldest.CorrelationId__c }
                )
            );
            System.assertEquals(
                2,
                countScansByCorrelationIds(
                    new Set<String>{
                        newest.CorrelationId__c,
                        expectedRetainedTie.CorrelationId__c
                    }
                )
            );
        }
    }

    @IsTest
    static void preStartCleanupProtectsOtherScopesStatusesAndDurableRows() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Pre Start Protected Local Org',
                true
            );
            Security_Source_Org__c otherSourceOrg = createSourceOrg(
                'prestartother001',
                'Pre Start Other Org',
                false
            );
            Security_Scan__c markedCompleted = createMarkedScanAt(
                'PRE-START-PROTECTED-MARKED',
                localSourceOrg,
                'Completed With Warnings',
                newGmt(2026, 4, 20, 12, 0),
                90,
                'Monthly',
                'pre-start-protected-marker',
                true
            );
            ChildRows markedRows = createChildRows(
                markedCompleted.Id,
                'pre.start.protected'
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Finding__c(
                    Id = markedRows.findingId,
                    Status__c = 'Reviewed'
                )
            );
            Security_Asset__c durableAsset = [
                SELECT Id
                FROM Security_Asset__c
                WHERE AssetKey__c = 'pre.start.protected.asset'
                LIMIT 1
            ];
            Security_Asset_Source__c durableAssetSource = buildAssetSource(
                durableAsset.Id,
                localSourceOrg,
                'pre.start.protected'
            );
            Database.insert(durableAssetSource, AccessLevel.SYSTEM_MODE);
            Security_Scan__c failedScan = createScanAt(
                'PRE-START-PROTECTED-FAILED',
                localSourceOrg,
                'Failed',
                newGmt(2026, 3, 20, 12, 0)
            );
            Security_Scan__c runningScan = createScanAt(
                'PRE-START-PROTECTED-RUNNING',
                localSourceOrg,
                'Running',
                newGmt(2026, 2, 20, 12, 0)
            );
            Security_Scan__c queuedScan = createScanAt(
                'PRE-START-PROTECTED-QUEUED',
                localSourceOrg,
                'Queued',
                newGmt(2026, 1, 20, 12, 0)
            );
            Security_Scan__c otherCompleted = createScanAt(
                'PRE-START-PROTECTED-OTHER',
                otherSourceOrg,
                'Completed',
                newGmt(2025, 12, 20, 12, 0)
            );

            SecurityScanRetentionCleanupService.PreStartCompletedTreeCleanupOutcome outcome = SecurityScanRetentionCleanupService.cleanupCompletedTreesBeforeScanStart(
                localSourceOrg.Id,
                'DeveloperEdition',
                'TopIssues',
                1
            );

            System.assertEquals(
                new Set<String>{ 'Completed', 'Completed With Warnings' },
                SecurityScanRetentionCleanupService.SUCCESSFUL_SCAN_STATUSES
            );
            System.assertEquals(1, outcome.deletedTreeCount);
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ markedCompleted.CorrelationId__c }
                )
            );
            System.assertEquals(
                4,
                countScansByCorrelationIds(
                    new Set<String>{
                        failedScan.CorrelationId__c,
                        runningScan.CorrelationId__c,
                        queuedScan.CorrelationId__c,
                        otherCompleted.CorrelationId__c
                    }
                )
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Asset__c
                    WHERE Id = :durableAsset.Id
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Source__c
                    WHERE Id = :durableAssetSource.Id
                ]
            );
        }
    }

    @IsTest
    static void preStartCleanupChildFailureRollsBackCompleteTree() {
        assertPreStartCleanupRollback('Security_Finding__c', 'child');
    }

    @IsTest
    static void preStartCleanupHeaderFailureRollsBackAllChildren() {
        assertPreStartCleanupRollback('Security_Scan__c', 'header');
    }

    @IsTest
    static void preStartCleanupOversizedBlocksWithoutAsyncCalloutOrDeletion() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            SecurityScanRetentionCleanupService.deleteOrderLog.clear();
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Pre Start Oversized Org',
                true
            );
            Security_Scan__c completedScan = createScanAt(
                'PRE-START-OVERSIZED',
                localSourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 12, 0)
            );
            createChildRows(completedScan.Id, 'pre.start.oversized');
            Integer batchCountBefore = countAggressiveRetentionBatchJobs();
            Integer calloutsBefore = Limits.getCallouts();
            Integer queueablesBefore = Limits.getQueueableJobs();
            SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = 1;

            try {
                Test.startTest();
                SecurityScanRetentionCleanupService.PreStartCompletedTreeCleanupOutcome outcome = SecurityScanRetentionCleanupService.cleanupCompletedTreesBeforeScanStart(
                    localSourceOrg.Id,
                    'Production',
                    'Everything',
                    1
                );
                Test.stopTest();

                System.assertEquals('Blocked', outcome.state);
                System.assertEquals(false, outcome.complete);
                System.assertEquals(true, outcome.policyAvailable);
                System.assertEquals(1, outcome.requiredDeleteTreeCount);
                System.assertEquals(6, outcome.plannedDeleteRowCount);
                System.assertEquals(0, outcome.deletedTreeCount);
                System.assertEquals(
                    'Scan start is blocked because completed evidence cleanup exceeds the bounded synchronous limit. Use the approved retention cleanup process before trying again.',
                    outcome.safeMessage
                );
                System.assertEquals(
                    1,
                    countScansByCorrelationIds(
                        new Set<String>{ completedScan.CorrelationId__c }
                    )
                );
                assertCompleteChildTreeRemains(
                    new Set<Id>{ completedScan.Id },
                    1
                );
                System.assertEquals(
                    new List<String>(),
                    SecurityScanRetentionCleanupService.deleteOrderLog
                );
                System.assertEquals(
                    batchCountBefore,
                    countAggressiveRetentionBatchJobs()
                );
                System.assertEquals(calloutsBefore, Limits.getCallouts());
                System.assertEquals(
                    queueablesBefore,
                    Limits.getQueueableJobs()
                );
            } finally {
                SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = null;
                SecurityScanRetentionCleanupService.deleteOrderLog.clear();
            }
        }
    }

    @IsTest
    static void preStartCleanupInvalidContextIsUnavailableAndSanitised() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Pre Start Invalid Context Org',
                true
            );
            Security_Source_Org__c otherSourceOrg = createSourceOrg(
                'prestartinvalid01',
                'Pre Start Invalid Other Org',
                false
            );
            Security_Scan__c completedScan = createScanAt(
                'PRE-START-INVALID-CONTEXT',
                localSourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 12, 0)
            );
            List<SecurityScanRetentionCleanupService.PreStartCompletedTreeCleanupOutcome> outcomes = new List<SecurityScanRetentionCleanupService.PreStartCompletedTreeCleanupOutcome>{
                SecurityScanRetentionCleanupService.cleanupCompletedTreesBeforeScanStart(
                    null,
                    'Production',
                    'TopIssues',
                    1
                ),
                SecurityScanRetentionCleanupService.cleanupCompletedTreesBeforeScanStart(
                    otherSourceOrg.Id,
                    'Production',
                    'TopIssues',
                    1
                ),
                SecurityScanRetentionCleanupService.cleanupCompletedTreesBeforeScanStart(
                    localSourceOrg.Id,
                    'raw invalid classification',
                    'TopIssues',
                    1
                ),
                SecurityScanRetentionCleanupService.cleanupCompletedTreesBeforeScanStart(
                    localSourceOrg.Id,
                    'Production',
                    'raw invalid evidence',
                    1
                ),
                SecurityScanRetentionCleanupService.cleanupCompletedTreesBeforeScanStart(
                    localSourceOrg.Id,
                    'Sandbox',
                    'Balanced',
                    0
                ),
                SecurityScanRetentionCleanupService.cleanupCompletedTreesBeforeScanStart(
                    localSourceOrg.Id,
                    'Unknown',
                    'Everything',
                    1
                )
            };

            for (
                SecurityScanRetentionCleanupService.PreStartCompletedTreeCleanupOutcome outcome : outcomes
            ) {
                System.assertEquals('Unavailable', outcome.state);
                System.assertEquals(false, outcome.complete);
                System.assertEquals(false, outcome.policyAvailable);
                System.assertEquals(0, outcome.deletedTreeCount);
                System.assertEquals(
                    'Scan start is unavailable because the completed evidence retention context could not be validated safely.',
                    outcome.safeMessage
                );
                String serialisedOutcome = JSON.serialize(outcome);
                System.assertEquals(
                    false,
                    serialisedOutcome.contains(
                        String.valueOf(localSourceOrg.Id)
                    )
                );
                System.assertEquals(
                    false,
                    serialisedOutcome.contains(
                        String.valueOf(otherSourceOrg.Id)
                    )
                );
                System.assertEquals(
                    false,
                    serialisedOutcome.contains(String.valueOf(completedScan.Id))
                );
                System.assertEquals(
                    false,
                    serialisedOutcome.contains('raw invalid')
                );
                System.assertEquals(
                    false,
                    serialisedOutcome.contains('Exception')
                );
            }

            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ completedScan.CorrelationId__c }
                )
            );
        }
    }

    @IsTest
    static void runtimeRetentionKeepsLatestThreeAndDeletesOlderEvidenceInOrder() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
            SecurityScanRetentionCleanupService.deleteOrderLog.clear();

            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Retention Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'RTN-RUNTIME',
                localSourceOrg,
                5
            );
            createChildRows(scans[3].Id, 'runtime.retention.delete.one');
            createChildRows(scans[4].Id, 'runtime.retention.delete.two');

            SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = 13;
            SecurityScanRetentionCleanupService.synchronousDeleteDmlHeadroomOverride = 12;
            SecurityScanRetentionCleanupService.observedChildQueryRowLimitsForTest.clear();
            SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome;
            Integer actualDeleteDmlRows = 0;

            try {
                Test.startTest();
                Integer dmlRowsBefore = Limits.getDmlRows();
                outcome = SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                    scans[0].Id,
                    'Production',
                    'TopIssues',
                    3
                );
                actualDeleteDmlRows = Limits.getDmlRows() - dmlRowsBefore;
                Test.stopTest();
            } finally {
                SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = null;
                SecurityScanRetentionCleanupService.synchronousDeleteDmlHeadroomOverride = null;
            }

            System.assertEquals('Complete', outcome.state);
            System.assertEquals(true, outcome.complete);
            System.assertEquals(12, outcome.plannedDeleteRowCount);
            System.assertEquals(
                outcome.plannedDeleteRowCount,
                actualDeleteDmlRows,
                'The committed runtime delete rows must equal the complete preflight plan.'
            );
            System.assertEquals(2, outcome.deletedScanCount);
            System.assertEquals(
                new List<Integer>{ 12, 12, 12, 12, 12 },
                SecurityScanRetentionCleanupService.observedChildQueryRowLimitsForTest,
                'Every runtime child query must use the exact live limit used by the gate.'
            );

            System.assertEquals(
                3,
                countScansByCorrelationIds(getCorrelationIds(scans))
            );
            System.assertEquals(
                3,
                countScansByCorrelationIds(
                    new Set<String>{
                        scans[0].CorrelationId__c,
                        scans[1].CorrelationId__c,
                        scans[2].CorrelationId__c
                    }
                )
            );
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{
                        scans[3].CorrelationId__c,
                        scans[4].CorrelationId__c
                    }
                )
            );

            Set<Id> deletedScanIds = new Set<Id>{ scans[3].Id, scans[4].Id };
            System.assertEquals(
                0,
                countChildRows('Security_Scan_Detail__c', deletedScanIds)
            );
            System.assertEquals(
                0,
                countChildRows('Security_Metric__c', deletedScanIds)
            );
            System.assertEquals(
                0,
                countChildRows('Security_Finding__c', deletedScanIds)
            );
            System.assertEquals(
                0,
                countChildRows('Security_Asset_Snapshot__c', deletedScanIds)
            );
            System.assertEquals(
                0,
                countChildRows('Security_Asset_Usage__c', deletedScanIds)
            );
            System.assertEquals(
                new List<String>{
                    'Security_Scan_Detail__c',
                    'Security_Metric__c',
                    'Security_Finding__c',
                    'Security_Asset_Snapshot__c',
                    'Security_Asset_Usage__c',
                    'Security_Scan__c'
                },
                SecurityScanRetentionCleanupService.deleteOrderLog
            );
        }
    }

    @IsTest
    static void runtimeRetentionDoesNotDeleteFailedRunningOrQueuedScans() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Retention Status Org',
                true
            );
            List<Security_Scan__c> completedScans = insertCompletedScansAtMonthlyIntervals(
                'RTN-STATUS-COMPLETED',
                localSourceOrg,
                4
            );
            Datetime oldMoment = newGmt(2025, 12, 31, 12, 0);
            Security_Scan__c failedScan = createScanAt(
                'RTN-STATUS-FAILED',
                localSourceOrg,
                'Failed',
                oldMoment
            );
            Security_Scan__c runningScan = createScanAt(
                'RTN-STATUS-RUNNING',
                localSourceOrg,
                'Running',
                oldMoment
            );
            Security_Scan__c queuedScan = createScanAt(
                'RTN-STATUS-QUEUED',
                localSourceOrg,
                'Queued',
                oldMoment
            );

            Test.startTest();
            SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                completedScans[0].Id,
                'Production',
                'Balanced',
                3
            );
            Test.stopTest();

            System.assertEquals(
                3,
                countScansByCorrelationIds(getCorrelationIds(completedScans))
            );
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ completedScans[3].CorrelationId__c }
                )
            );
            System.assertEquals(
                3,
                countScansByCorrelationIds(
                    new Set<String>{
                        failedScan.CorrelationId__c,
                        runningScan.CorrelationId__c,
                        queuedScan.CorrelationId__c
                    }
                )
            );
        }
    }

    @IsTest
    static void runtimeFailedRetentionKeepsCurrentTreeAtPolicyCapOne() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
            SecurityScanRetentionCleanupService.deleteOrderLog.clear();

            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Failed Retention Org',
                true
            );
            List<Security_Scan__c> scans = insertFailedScansAtMonthlyIntervals(
                'RTN-FAILED',
                localSourceOrg,
                5
            );
            createChildRows(scans[3].Id, 'runtime.failed.delete.one');
            createChildRows(scans[4].Id, 'runtime.failed.delete.two');

            Security_Asset__c firstDeletedAsset = [
                SELECT Id
                FROM Security_Asset__c
                WHERE AssetKey__c = 'runtime.failed.delete.one.asset'
                LIMIT 1
            ];
            Security_Asset__c secondDeletedAsset = [
                SELECT Id
                FROM Security_Asset__c
                WHERE AssetKey__c = 'runtime.failed.delete.two.asset'
                LIMIT 1
            ];
            Database.insert(
                buildAssetSource(
                    firstDeletedAsset.Id,
                    localSourceOrg,
                    'runtime.failed.delete.one'
                ),
                AccessLevel.SYSTEM_MODE
            );
            Database.insert(
                buildAssetSource(
                    secondDeletedAsset.Id,
                    localSourceOrg,
                    'runtime.failed.delete.two'
                ),
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            Integer dmlRowsBefore = Limits.getDmlRows();
            SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterFailure(
                scans[0].Id
            );
            Integer actualDeleteDmlRows = Limits.getDmlRows() - dmlRowsBefore;
            Test.stopTest();

            SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.lastRuntimeFailedRetentionOutcomeForTest;
            System.assertEquals('Complete', outcome.state);
            System.assertEquals(14, outcome.plannedDeleteRowCount);
            System.assertEquals(
                outcome.plannedDeleteRowCount,
                actualDeleteDmlRows,
                'The committed failed-tree delete rows must equal the complete preflight plan.'
            );

            System.assertEquals(
                1,
                countScansByCorrelationIds(getCorrelationIds(scans))
            );
            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ scans[0].CorrelationId__c }
                )
            );
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{
                        scans[1].CorrelationId__c,
                        scans[2].CorrelationId__c,
                        scans[3].CorrelationId__c,
                        scans[4].CorrelationId__c
                    }
                )
            );

            Set<Id> deletedScanIds = new Set<Id>{
                scans[1].Id,
                scans[2].Id,
                scans[3].Id,
                scans[4].Id
            };
            System.assertEquals(
                0,
                countChildRows('Security_Scan_Detail__c', deletedScanIds)
            );
            System.assertEquals(
                0,
                countChildRows('Security_Metric__c', deletedScanIds)
            );
            System.assertEquals(
                0,
                countChildRows('Security_Finding__c', deletedScanIds)
            );
            System.assertEquals(
                0,
                countChildRows('Security_Asset_Snapshot__c', deletedScanIds)
            );
            System.assertEquals(
                0,
                countChildRows('Security_Asset_Usage__c', deletedScanIds)
            );
            System.assertEquals(
                2,
                countAssetsByKeys(
                    new Set<String>{
                        'runtime.failed.delete.one.asset',
                        'runtime.failed.delete.two.asset'
                    }
                )
            );
            System.assertEquals(
                2,
                countAssetSourcesByKeys(
                    new Set<String>{
                        'runtime.failed.delete.one|source',
                        'runtime.failed.delete.two|source'
                    }
                )
            );
            System.assertEquals(
                new List<String>{
                    'Security_Scan_Detail__c',
                    'Security_Metric__c',
                    'Security_Finding__c',
                    'Security_Asset_Snapshot__c',
                    'Security_Asset_Usage__c',
                    'Security_Scan__c'
                },
                SecurityScanRetentionCleanupService.deleteOrderLog
            );
        }
    }

    @IsTest
    static void runtimeFailedRetentionPreservesCompletedRunningAndQueuedScans() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Failed Status Org',
                true
            );
            List<Security_Scan__c> failedScans = insertFailedScansAtMonthlyIntervals(
                'RTN-FAILED-STATUS',
                localSourceOrg,
                4
            );
            Datetime oldMoment = newGmt(2025, 12, 31, 12, 0);
            Security_Scan__c completedScan = createScanAt(
                'RTN-FAILED-STATUS-COMPLETED',
                localSourceOrg,
                'Completed',
                oldMoment
            );
            Security_Scan__c runningScan = createScanAt(
                'RTN-FAILED-STATUS-RUNNING',
                localSourceOrg,
                'Running',
                oldMoment
            );
            Security_Scan__c queuedScan = createScanAt(
                'RTN-FAILED-STATUS-QUEUED',
                localSourceOrg,
                'Queued',
                oldMoment
            );

            Test.startTest();
            SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterFailure(
                failedScans[0].Id
            );
            Test.stopTest();

            System.assertEquals(
                1,
                countScansByCorrelationIds(getCorrelationIds(failedScans))
            );
            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ completedScan.CorrelationId__c }
                )
            );
            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ runningScan.CorrelationId__c }
                )
            );
            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ queuedScan.CorrelationId__c }
                )
            );
        }
    }

    @IsTest
    static void oversizedRuntimeFailedRetentionDefersWithoutBatchOrDeletion() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Failed Batch Org',
                true
            );
            List<Security_Scan__c> scans = insertFailedScansAtMonthlyIntervals(
                'RTN-FAILED-BATCH',
                localSourceOrg,
                4
            );
            createAssetUsageRow(scans[3].Id, 'runtime.failed.usage.batch');

            SecurityScanRetentionCleanupService.synchronousDeleteDmlHeadroomOverride = 1;
            SecurityScanRetentionCleanupService.observedChildQueryRowLimitsForTest.clear();

            try {
                Test.startTest();
                SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterFailure(
                    scans[0].Id
                );
                SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.lastRuntimeFailedRetentionOutcomeForTest;
                Integer queueableJobs = Limits.getQueueableJobs();
                Integer callouts = Limits.getCallouts();
                Test.stopTest();

                System.assertEquals('Deferred', outcome.state);
                System.assertEquals(false, outcome.complete);
                System.assertEquals(true, outcome.deferred);
                System.assertEquals(3, outcome.candidateScanCount);
                System.assertEquals(4, outcome.plannedDeleteRowCount);
                System.assertEquals(0, outcome.deletedScanCount);
                System.assertEquals(
                    4,
                    countScansByCorrelationIds(getCorrelationIds(scans))
                );
                System.assertEquals(
                    1,
                    countChildRows(
                        'Security_Asset_Usage__c',
                        new Set<Id>{ scans[3].Id }
                    )
                );
                System.assertEquals(0, queueableJobs);
                System.assertEquals(0, callouts);
                System.assertEquals(
                    new List<Integer>(),
                    SecurityScanRetentionCleanupService.observedChildQueryRowLimitsForTest
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM AsyncApexJob
                        WHERE
                            ApexClass.Name = 'SecurityScanAggressiveRetentionBatch'
                    ]
                );
            } finally {
                SecurityScanRetentionCleanupService.synchronousDeleteDmlHeadroomOverride = null;
            }
        }
    }

    @IsTest
    static void recoveredStaleFailedScansAreEligibleForFailedRetention() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Failed Recovery Org',
                true
            );
            List<Security_Scan__c> retainedFailedScans = insertFailedScansAtMonthlyIntervals(
                'RTN-FAILED-RECOVERY-RETAINED',
                localSourceOrg,
                3
            );
            Datetime staleMoment = newGmt(2025, 12, 31, 12, 0);
            Security_Scan__c recoveredStaleScan = createScanAt(
                'RTN-FAILED-RECOVERY-STALE',
                localSourceOrg,
                'Running',
                staleMoment
            );
            Database.update(
                new Security_Scan__c(
                    Id = recoveredStaleScan.Id,
                    ScanStatus__c = 'Failed',
                    CompletedAt__c = staleMoment,
                    ErrorCount__c = 1,
                    Summary__c = 'Operator closed stale scan lock after no active scan job was found.'
                ),
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterFailure(
                retainedFailedScans[0].Id
            );
            Test.stopTest();

            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    getCorrelationIds(retainedFailedScans)
                )
            );
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ recoveredStaleScan.CorrelationId__c }
                )
            );
        }
    }

    @IsTest
    static void configuredRuntimeRetentionRejectsNullZeroAndEleven() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Missing Settings Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'RTN-MISSING-SETTINGS',
                localSourceOrg,
                5
            );
            Test.startTest();
            for (Integer invalidMaximum : new List<Integer>{ null, 0, 11 }) {
                SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                    scans[0].Id,
                    'Production',
                    'Balanced',
                    invalidMaximum
                );
                System.assertEquals('Unavailable', outcome.state);
                System.assertEquals(false, outcome.policyAvailable);
            }
            Test.stopTest();

            System.assertEquals(
                5,
                countScansByCorrelationIds(getCorrelationIds(scans))
            );
        }
    }

    @IsTest
    static void runtimeRetentionFailsClosedForUnsupportedContext() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Invalid Settings Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'RTN-INVALID-SETTINGS',
                localSourceOrg,
                5
            );
            Test.startTest();
            SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                scans[0].Id,
                'NotAClassification',
                'Full',
                3
            );
            Test.stopTest();

            System.assertEquals('Unavailable', outcome.state);
            System.assertEquals(
                5,
                countScansByCorrelationIds(getCorrelationIds(scans))
            );
        }
    }

    @IsTest
    static void oversizedRuntimeRetentionDefersWithoutBatchOrDeletion() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Batch Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'RTN-BATCH',
                localSourceOrg,
                5
            );
            createChildRows(scans[4].Id, 'runtime.retention.batch');

            SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = 1;

            try {
                Test.startTest();
                SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                    scans[0].Id,
                    'Production',
                    'Everything',
                    3
                );
                Test.stopTest();

                System.assertEquals('Deferred', outcome.state);
                System.assertEquals(false, outcome.complete);
                System.assertEquals(
                    5,
                    countScansByCorrelationIds(getCorrelationIds(scans))
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM AsyncApexJob
                        WHERE
                            ApexClass.Name = 'SecurityScanAggressiveRetentionBatch'
                    ]
                );
            } finally {
                SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = null;
            }
        }
    }

    @IsTest
    static void runtimeRetentionDefersWhenLiveDmlHeadroomCannotFitPlan() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime DML Headroom Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'RTN-DML-HEADROOM',
                localSourceOrg,
                4
            );
            createAssetUsageRow(scans[3].Id, 'runtime.retention.dml.headroom');
            SecurityScanRetentionCleanupService.synchronousDeleteDmlHeadroomOverride = 1;
            SecurityScanRetentionCleanupService.observedChildQueryRowLimitsForTest.clear();

            try {
                Test.startTest();
                SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                    scans[0].Id,
                    'Production',
                    'Everything',
                    3
                );
                Integer queueableJobs = Limits.getQueueableJobs();
                Integer callouts = Limits.getCallouts();
                Test.stopTest();

                System.assertEquals('Deferred', outcome.state);
                System.assertEquals(false, outcome.complete);
                System.assertEquals(true, outcome.deferred);
                System.assertEquals(1, outcome.candidateScanCount);
                System.assertEquals(2, outcome.plannedDeleteRowCount);
                System.assertEquals(0, outcome.deletedScanCount);
                System.assertEquals(
                    4,
                    countScansByCorrelationIds(getCorrelationIds(scans)),
                    'No retention delete runs when the complete plan cannot fit live DML headroom.'
                );
                System.assertEquals(
                    1,
                    countChildRows(
                        'Security_Asset_Usage__c',
                        new Set<Id>{ scans[3].Id }
                    )
                );
                System.assertEquals(0, queueableJobs);
                System.assertEquals(0, callouts);
                System.assertEquals(
                    new List<Integer>(),
                    SecurityScanRetentionCleanupService.observedChildQueryRowLimitsForTest
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM AsyncApexJob
                        WHERE
                            ApexClass.Name = 'SecurityScanAggressiveRetentionBatch'
                    ]
                );
            } finally {
                SecurityScanRetentionCleanupService.synchronousDeleteDmlHeadroomOverride = null;
            }
        }
    }

    @IsTest
    static void runtimeSynchronousDeleteLimitReservesFinalStateRow() {
        Test.startTest();
        try {
            Integer dmlRowLimit = Limits.getLimitDmlRows();
            Integer usedDmlRows = Limits.getDmlRows();
            SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = dmlRowLimit;

            System.assertEquals(
                dmlRowLimit - usedDmlRows - 1,
                SecurityScanRetentionCleanupService.getRuntimeSynchronousDeleteRowLimit(),
                'Runtime cleanup must reserve exactly one DML row for final retention state.'
            );

            SecurityScanRetentionCleanupService.synchronousDeleteDmlHeadroomOverride = -1;
            System.assertEquals(
                0,
                SecurityScanRetentionCleanupService.getRuntimeSynchronousDeleteRowLimit(),
                'Synchronous delete capacity cannot be negative.'
            );
            Test.stopTest();
        } finally {
            SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = null;
            SecurityScanRetentionCleanupService.synchronousDeleteDmlHeadroomOverride = null;
        }
    }

    @IsTest
    static void oversizedRuntimeRetentionCountsSnapshotRowsAndDeletesNothing() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Snapshot Batch Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'RTN-SNAPSHOT-BATCH',
                localSourceOrg,
                4
            );
            createAssetSnapshotRow(
                scans[3].Id,
                'runtime.retention.snapshot.batch'
            );

            SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = 1;

            try {
                Test.startTest();
                SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                    scans[0].Id,
                    'Production',
                    'TopIssues',
                    3
                );
                Test.stopTest();

                System.assertEquals('Deferred', outcome.state);
                System.assertEquals(2, outcome.plannedDeleteRowCount);
                System.assertEquals(
                    4,
                    countScansByCorrelationIds(getCorrelationIds(scans))
                );
            } finally {
                SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = null;
            }
        }
    }

    @IsTest
    static void oversizedRuntimeRetentionCountsUsageRowsAndDeletesNothing() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Usage Batch Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'RTN-USAGE-BATCH',
                localSourceOrg,
                4
            );
            createAssetUsageRow(scans[3].Id, 'runtime.retention.usage.batch');

            SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = 1;

            try {
                Test.startTest();
                SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                    scans[0].Id,
                    'Production',
                    'Balanced',
                    3
                );
                Test.stopTest();

                System.assertEquals('Deferred', outcome.state);
                System.assertEquals(2, outcome.plannedDeleteRowCount);
                System.assertEquals(
                    4,
                    countScansByCorrelationIds(getCorrelationIds(scans))
                );
            } finally {
                SecurityScanRetentionCleanupService.aggressiveSynchronousDeleteRowLimitOverride = null;
            }
        }
    }

    @IsTest
    static void configuredRuntimeRetentionHonoursProductionValues() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Production Matrix Org',
                true
            );
            assertRuntimeCompletedCap(
                sourceOrg,
                'RTN-PROD-ONE',
                'Production',
                'TopIssues',
                1,
                1
            );
            assertRuntimeCompletedCap(
                sourceOrg,
                'RTN-PROD-THREE',
                'Production',
                'Balanced',
                3,
                3
            );
            assertRuntimeCompletedCap(
                sourceOrg,
                'RTN-PROD-TEN',
                'Production',
                'Everything',
                10,
                10
            );
            System.assertEquals(0, Limits.getCallouts());
            System.assertEquals(0, Limits.getQueueableJobs());
            System.assertEquals(0, countAggressiveRetentionBatchJobs());
        }
    }

    @IsTest
    static void legacyRuntimeCompletedSignaturesRemainCompatible() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Legacy Runtime Signature Org',
                true
            );
            Security_Scan__c completedScan = createScanAt(
                'RTN-LEGACY-SIGNATURE',
                sourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 12, 0)
            );

            SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                completedScan.Id
            );

            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ completedScan.CorrelationId__c }
                )
            );

            Security_Source_Org__c legacyPolicySourceOrg = createSourceOrg(
                'legacy-sig-scope',
                'Legacy Policy Signature Org',
                true
            );
            List<Security_Scan__c> legacyPolicyScans = insertCompletedScansAtMonthlyIntervals(
                'RTN-LEGACY-POLICY-SIGNATURE',
                legacyPolicySourceOrg,
                5
            );
            SecurityScanRetentionCleanupService.RuntimeRetentionOutcome legacyPolicyOutcome = SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                legacyPolicyScans[0].Id,
                'Production',
                'Balanced'
            );
            System.assertEquals('Complete', legacyPolicyOutcome.state);
            System.assertEquals(
                3,
                countSuccessfulScansForSource(legacyPolicySourceOrg.Id)
            );
            System.assertEquals(
                null,
                SecurityScanRetentionCleanupService.lastRuntimeCompletedConfiguredMaximumForTest
            );
        }
    }

    @IsTest
    static void retentionEntryPointsHandleEmptyAndUnsupportedRecordsSafely() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Retention Entry Point Org',
                true
            );

            SecurityScanRetentionCleanupService.CleanupResult emptyPreview = SecurityScanRetentionCleanupService.previewCleanup(
                sourceOrg.Id,
                30,
                10
            );
            SecurityScanRetentionCleanupService.CleanupResult emptyExecution = SecurityScanRetentionCleanupService.executeLocalCleanup(
                30,
                10
            );
            System.assertEquals(0, emptyPreview.candidateScanCount);
            System.assertEquals(0, emptyExecution.scanDeleteCount);

            Security_Scan__c runningScan = createScanAt(
                'RTN-ENTRY-RUNNING',
                sourceOrg,
                'Running',
                newGmt(2026, 5, 20, 12, 0)
            );
            SecurityScanRetentionCleanupService.RuntimeRetentionOutcome completedOutcome = SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                runningScan.Id,
                'Production',
                'TopIssues'
            );
            SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterFailure(
                null
            );
            SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterFailure(
                runningScan.Id
            );
            System.assertEquals('Complete', completedOutcome.state);
            System.assertEquals(0, completedOutcome.candidateScanCount);

            Security_Scan__c unscopedCompleted = createScanAt(
                'RTN-ENTRY-UNSCOPED-C',
                null,
                'Completed',
                newGmt(2026, 4, 20, 12, 0)
            );
            Security_Scan__c unscopedFailed = createScanAt(
                'RTN-ENTRY-UNSCOPED-F',
                null,
                'Failed',
                newGmt(2026, 4, 20, 12, 0)
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Scan__c(
                    Id = unscopedCompleted.Id,
                    Source_Org__c = null,
                    SourceOrgId__c = null
                )
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Scan__c(
                    Id = unscopedFailed.Id,
                    Source_Org__c = null,
                    SourceOrgId__c = null
                )
            );
            SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                unscopedCompleted.Id,
                'DeveloperEdition',
                'Everything'
            );
            SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterFailure(
                unscopedFailed.Id
            );

            String legacySource = 'legacy-failed-001';
            Security_Scan__c legacyCurrentFailure = createLegacyScanAt(
                'RTN-ENTRY-LEGACY-F-CURRENT',
                legacySource,
                'Failed',
                newGmt(2026, 5, 20, 12, 0)
            );
            createLegacyScanAt(
                'RTN-ENTRY-LEGACY-F-OLD',
                legacySource,
                'Failed',
                newGmt(2026, 3, 20, 12, 0)
            );
            SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterFailure(
                legacyCurrentFailure.Id
            );
            System.assertEquals(1, countLegacyFailedScans(legacySource));

            SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;
            try {
                SecurityObservatorySettingsService.provider = new ThrowingSettingsProvider();
                SecurityObservatorySettingsService.resetEffectiveSettingsCache();
                SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                    runningScan.Id
                );
                System.assertEquals(
                    'Unavailable',
                    SecurityScanRetentionCleanupService.lastRuntimeCompletedRetentionOutcomeForTest.state
                );
            } finally {
                SecurityObservatorySettingsService.provider = originalProvider;
                SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            }
        }
    }

    @IsTest
    static void configuredRuntimeRetentionHonoursSandboxValues() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Sandbox Matrix Org',
                true
            );
            assertRuntimeCompletedCap(
                sourceOrg,
                'RTN-SBX-ONE',
                'Sandbox',
                'TopIssues',
                1,
                1
            );
            assertRuntimeCompletedCap(
                sourceOrg,
                'RTN-SBX-THREE',
                'Sandbox',
                'Balanced',
                3,
                3
            );
            assertRuntimeCompletedCap(
                sourceOrg,
                'RTN-SBX-TEN',
                'Sandbox',
                'Everything',
                10,
                10
            );
        }
    }

    @IsTest
    static void configuredRuntimeRetentionHonoursDeveloperNonFullValues() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Developer Matrix Org',
                true
            );
            assertRuntimeCompletedCap(
                sourceOrg,
                'RTN-DEV-TOP-ONE',
                'DeveloperEdition',
                'TopIssues',
                1,
                1
            );
            assertRuntimeCompletedCap(
                sourceOrg,
                'RTN-DEV-TOP-THREE',
                'DeveloperEdition',
                'TopIssues',
                3,
                3
            );
            assertRuntimeCompletedCap(
                sourceOrg,
                'RTN-DEV-TOP-TEN',
                'DeveloperEdition',
                'TopIssues',
                10,
                10
            );
        }
    }

    @IsTest
    static void configuredRuntimeRetentionHonoursDeveloperBalancedAndEverything() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Developer Balanced Retention Org',
                true
            );
            assertRuntimeCompletedCap(
                sourceOrg,
                'RTN-DEV-BAL-ONE',
                'DeveloperEdition',
                'Balanced',
                1,
                1
            );
            assertRuntimeCompletedCap(
                sourceOrg,
                'RTN-DEV-BAL-THREE',
                'DeveloperEdition',
                'Balanced',
                3,
                3
            );
            assertRuntimeCompletedCap(
                sourceOrg,
                'RTN-DEV-BAL-TEN',
                'DeveloperEdition',
                'Balanced',
                10,
                10
            );
            assertRuntimeCompletedCap(
                sourceOrg,
                'RTN-DEV-ALL-HARD-CAP',
                'DeveloperEdition',
                'Everything',
                10,
                1
            );
        }
    }

    @IsTest
    static void runtimeCompletedRetentionUsesUnknownMatrixAndUnavailableRule() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Unknown Matrix Org',
                true
            );
            assertRuntimeCompletedCap(
                sourceOrg,
                'RTN-UNK-TOP',
                'Unknown',
                'TopIssues',
                1,
                1
            );
            assertRuntimeCompletedCap(
                sourceOrg,
                'RTN-UNK-BAL',
                'Unknown',
                'Balanced',
                10,
                10
            );

            List<Security_Scan__c> everythingScans = insertCompletedScansAtMonthlyIntervals(
                'RTN-UNK-ALL',
                sourceOrg,
                2
            );
            Integer countBefore = countSuccessfulScansForSource(sourceOrg.Id);
            SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                everythingScans[0].Id,
                'Unknown',
                'Everything',
                10
            );

            System.assertEquals('Unavailable', outcome.state);
            System.assertEquals(
                countBefore,
                countSuccessfulScansForSource(sourceOrg.Id)
            );
        }
    }

    @IsTest
    static void runtimeRetentionIncludesWarningsAndUsesDeterministicTies() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Tie Org',
                true
            );
            Datetime tiedMoment = newGmt(2026, 5, 20, 12, 0);
            Security_Scan__c currentScan = createScanAt(
                'RTN-TIE-CURRENT',
                sourceOrg,
                'Completed',
                tiedMoment
            );
            Security_Scan__c tiedWarning = createScanAt(
                'RTN-TIE-WARNING',
                sourceOrg,
                'Completed With Warnings',
                tiedMoment
            );
            Security_Scan__c tiedCompleted = createScanAt(
                'RTN-TIE-COMPLETED',
                sourceOrg,
                'Completed',
                tiedMoment
            );
            Security_Scan__c expectedOtherRetained = String.valueOf(
                        tiedWarning.Id
                    )
                    .compareTo(String.valueOf(tiedCompleted.Id)) > 0
                ? tiedWarning
                : tiedCompleted;
            Security_Scan__c expectedDeleted = expectedOtherRetained.Id ==
                tiedWarning.Id
                ? tiedCompleted
                : tiedWarning;

            SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                currentScan.Id,
                'Sandbox',
                'Balanced',
                2
            );

            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ currentScan.CorrelationId__c }
                )
            );
            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ expectedOtherRetained.CorrelationId__c }
                )
            );
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ expectedDeleted.CorrelationId__c }
                )
            );
        }
    }

    @IsTest
    static void runtimeRetentionIsolatesSourceAndSupportsLegacyDirectScope() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Local Source Org',
                true
            );
            Security_Source_Org__c otherSourceOrg = createSourceOrg(
                'runtime-other-001',
                'Runtime Other Source Org',
                false
            );
            List<Security_Scan__c> localScans = insertCompletedScansAtMonthlyIntervals(
                'RTN-SOURCE-LOCAL',
                localSourceOrg,
                3
            );
            List<Security_Scan__c> otherScans = insertCompletedScansAtMonthlyIntervals(
                'RTN-SOURCE-OTHER',
                otherSourceOrg,
                3
            );

            SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                localScans[0].Id,
                'Sandbox',
                'Everything'
            );

            System.assertEquals(
                1,
                countSuccessfulScansForSource(localSourceOrg.Id)
            );
            System.assertEquals(
                3,
                countSuccessfulScansForSource(otherSourceOrg.Id)
            );

            String legacySource = 'legacy-runtime-01';
            Security_Scan__c legacyCurrent = createLegacyScanAt(
                'RTN-LEGACY-CURRENT',
                legacySource,
                'Completed',
                newGmt(2026, 5, 20, 12, 0)
            );
            createLegacyScanAt(
                'RTN-LEGACY-OLD-1',
                legacySource,
                'Completed',
                newGmt(2026, 4, 20, 12, 0)
            );
            createLegacyScanAt(
                'RTN-LEGACY-OLD-2',
                legacySource,
                'Completed With Warnings',
                newGmt(2026, 3, 20, 12, 0)
            );

            SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                legacyCurrent.Id,
                'DeveloperEdition',
                'Everything'
            );

            System.assertEquals(1, countLegacySuccessfulScans(legacySource));
        }
    }

    @IsTest
    static void runtimeMarkersAndReviewedFindingsDoNotExceedCap() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Marker Org',
                true
            );
            Security_Scan__c currentScan = createScanAt(
                'RTN-MARKER-CURRENT',
                sourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 12, 0)
            );
            Security_Scan__c markedOld = createMarkedScanAt(
                'RTN-MARKER-OLD',
                sourceOrg,
                'Completed',
                newGmt(2026, 4, 20, 12, 0),
                90,
                'Monthly',
                'runtime-marker-old',
                true
            );
            ChildRows markedRows = createChildRows(
                markedOld.Id,
                'runtime.marker.old'
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Finding__c(
                    Id = markedRows.findingId,
                    Status__c = 'Reviewed'
                )
            );

            SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                currentScan.Id,
                'Unknown',
                'TopIssues'
            );

            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ markedOld.CorrelationId__c }
                )
            );
        }
    }

    @IsTest
    static void synchronousRuntimeChildFailureRollsBackEveryCandidateTree() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
            SecurityScanRetentionCleanupService.deleteOrderLog.clear();
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Child Rollback Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'RTN-ROLLBACK-CHILD',
                sourceOrg,
                3
            );
            ChildRows firstRows = createChildRows(
                scans[1].Id,
                'runtime.rollback.child.one'
            );
            ChildRows secondRows = createChildRows(
                scans[2].Id,
                'runtime.rollback.child.two'
            );
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.put(
                'Security_Finding__c',
                new Set<Id>{ secondRows.findingId }
            );

            try {
                SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                    scans[0].Id,
                    'Sandbox',
                    'Everything'
                );

                System.assertEquals('Incomplete', outcome.state);
                System.assertEquals(
                    3,
                    countSuccessfulScansForSource(sourceOrg.Id)
                );
                assertCompleteChildTreeRemains(
                    new Set<Id>{ scans[1].Id, scans[2].Id },
                    2
                );
                Security_Scan__c completedScan = [
                    SELECT ScanStatus__c
                    FROM Security_Scan__c
                    WHERE Id = :scans[0].Id
                ];
                System.assertEquals('Completed', completedScan.ScanStatus__c);
                System.assertEquals(
                    new List<String>{
                        'Security_Scan_Detail__c',
                        'Security_Metric__c',
                        'Security_Finding__c'
                    },
                    SecurityScanRetentionCleanupService.deleteOrderLog
                );
            } finally {
                SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
                SecurityScanRetentionCleanupService.deleteOrderLog.clear();
            }
        }
    }

    @IsTest
    static void synchronousRuntimeHeaderFailureRollsBackAllChildDeletes() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
            SecurityScanRetentionCleanupService.deleteOrderLog.clear();
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Header Rollback Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'RTN-ROLLBACK-HEADER',
                sourceOrg,
                3
            );
            createChildRows(scans[1].Id, 'runtime.rollback.header.one');
            createChildRows(scans[2].Id, 'runtime.rollback.header.two');
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.put(
                'Security_Scan__c',
                new Set<Id>{ scans[2].Id }
            );

            try {
                SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                    scans[0].Id,
                    'DeveloperEdition',
                    'Everything'
                );

                System.assertEquals('Incomplete', outcome.state);
                System.assertEquals(
                    3,
                    countSuccessfulScansForSource(sourceOrg.Id)
                );
                assertCompleteChildTreeRemains(
                    new Set<Id>{ scans[1].Id, scans[2].Id },
                    2
                );
                System.assertEquals(
                    new List<String>{
                        'Security_Scan_Detail__c',
                        'Security_Metric__c',
                        'Security_Finding__c',
                        'Security_Asset_Snapshot__c',
                        'Security_Asset_Usage__c',
                        'Security_Scan__c'
                    },
                    SecurityScanRetentionCleanupService.deleteOrderLog
                );
            } finally {
                SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
                SecurityScanRetentionCleanupService.deleteOrderLog.clear();
            }
        }
    }

    @IsTest
    static void failedRuntimeCleanupFailurePreservesOriginalFailure() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Runtime Failed Rollback Org',
                true
            );
            List<Security_Scan__c> scans = insertFailedScansAtMonthlyIntervals(
                'RTN-FAILED-ROLLBACK',
                sourceOrg,
                3
            );
            createChildRows(scans[1].Id, 'runtime.failed.rollback.one');
            createChildRows(scans[2].Id, 'runtime.failed.rollback.two');
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.put(
                'Security_Scan__c',
                new Set<Id>{ scans[1].Id }
            );

            try {
                SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterFailure(
                    scans[0].Id
                );

                Security_Scan__c originalFailure = [
                    SELECT ScanStatus__c, Summary__c
                    FROM Security_Scan__c
                    WHERE Id = :scans[0].Id
                ];
                System.assertEquals('Failed', originalFailure.ScanStatus__c);
                System.assertEquals(
                    'Retention cleanup test scan.',
                    originalFailure.Summary__c
                );
                System.assertEquals(3, countFailedScansForSource(sourceOrg.Id));
                assertCompleteChildTreeRemains(
                    new Set<Id>{ scans[1].Id, scans[2].Id },
                    2
                );
            } finally {
                SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
            }
        }
    }

    @IsTest
    static void recoveryBulkRetentionValidatesBoundedInputAndDeduplicatesIds() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Recovery Bulk Input Org',
                true
            );

            SecurityScanRetentionCleanupService.RuntimeRetentionOutcome nullOutcome = SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterRecovery(
                null
            );
            SecurityScanRetentionCleanupService.RuntimeRetentionOutcome emptyOutcome = SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterRecovery(
                new Set<Id>()
            );
            System.assertEquals('Complete', nullOutcome.state);
            System.assertEquals('Complete', emptyOutcome.state);

            Security_Scan__c currentFailure = createScanAt(
                'RTN-RECOVERY-DUP-CURRENT',
                sourceOrg,
                'Failed',
                newGmt(2026, 5, 20, 12, 0)
            );
            Security_Scan__c oldFailure = createScanAt(
                'RTN-RECOVERY-DUP-OLD',
                sourceOrg,
                'Failed',
                newGmt(2026, 4, 20, 12, 0)
            );
            Set<Id> duplicateInput = new Set<Id>();
            duplicateInput.add(currentFailure.Id);
            duplicateInput.add(currentFailure.Id);

            SecurityScanRetentionCleanupService.RuntimeRetentionOutcome duplicateOutcome = SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterRecovery(
                duplicateInput
            );
            System.assertEquals('Complete', duplicateOutcome.state);
            System.assertEquals(1, duplicateInput.size());
            System.assertEquals(1, countFailedScansForSource(sourceOrg.Id));
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ oldFailure.CorrelationId__c }
                )
            );

            List<Security_Scan__c> oversizedInputScans = new List<Security_Scan__c>();
            Set<Id> oversizedInputIds = new Set<Id>();
            for (Integer index = 0; index < 11; index++) {
                Security_Scan__c failedScan = createScanAt(
                    'RTN-RECOVERY-INPUT-' + index,
                    sourceOrg,
                    'Failed',
                    newGmt(2026, 3, 20, 12, 0).addMinutes(index)
                );
                oversizedInputScans.add(failedScan);
                oversizedInputIds.add(failedScan.Id);
            }

            Integer failedCountBefore = countFailedScansForSource(sourceOrg.Id);
            SecurityScanRetentionCleanupService.RuntimeRetentionOutcome oversizedInputOutcome = SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterRecovery(
                oversizedInputIds
            );
            System.assertEquals('Unavailable', oversizedInputOutcome.state);
            System.assertEquals(
                failedCountBefore,
                countFailedScansForSource(sourceOrg.Id)
            );
        }
    }

    @IsTest
    static void recoveryBulkRetentionFailsClosedForInvalidRowsAndProviderErrors() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Recovery Invalid Input Org',
                true
            );
            Security_Scan__c completedScan = createScanAt(
                'RTN-RECOVERY-NONFAILED',
                sourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 12, 0)
            );
            SecurityScanRetentionCleanupService.RuntimeRetentionOutcome nonFailedOutcome = SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterRecovery(
                new Set<Id>{ completedScan.Id }
            );
            System.assertEquals('Unavailable', nonFailedOutcome.state);

            Security_Scan__c unscopedFailure = createScanAt(
                'RTN-RECOVERY-UNSCOPED',
                null,
                'Failed',
                newGmt(2026, 5, 20, 12, 0)
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Scan__c(
                    Id = unscopedFailure.Id,
                    Source_Org__c = null,
                    SourceOrgId__c = null
                )
            );
            SecurityScanRetentionCleanupService.RuntimeRetentionOutcome unscopedOutcome = SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterRecovery(
                new Set<Id>{ unscopedFailure.Id }
            );
            System.assertEquals('Unavailable', unscopedOutcome.state);

            SecurityScanRetentionCleanupService.RecoveryFailedScanProvider originalProvider = SecurityScanRetentionCleanupService.recoveryFailedScanProvider;
            try {
                SecurityScanRetentionCleanupService.recoveryFailedScanProvider = new ThrowingRecoveryFailedScanProvider();
                SecurityScanRetentionCleanupService.RuntimeRetentionOutcome providerOutcome = SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterRecovery(
                    new Set<Id>{ unscopedFailure.Id }
                );
                String serialisedOutcome = JSON.serialize(providerOutcome);
                System.assertEquals('Unavailable', providerOutcome.state);
                System.assert(
                    !providerOutcome.safeMessage.contains(
                        'raw provider failure text'
                    )
                );
                System.assert(
                    !serialisedOutcome.contains(
                        String.valueOf(unscopedFailure.Id)
                    )
                );
                System.assert(!serialisedOutcome.contains('raw provider'));
            } finally {
                SecurityScanRetentionCleanupService.recoveryFailedScanProvider = originalProvider;
            }

            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ completedScan.CorrelationId__c }
                )
            );
            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ unscopedFailure.CorrelationId__c }
                )
            );
        }
    }

    @IsTest
    static void recoveryBulkRetentionProcessesLookupAndLegacyScopesIndependently() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            SecurityScanRetentionCleanupService.deleteOrderLog.clear();
            Security_Source_Org__c firstSource = createSourceOrg(
                'rec-scope-0000001',
                'Recovery First Source',
                false
            );
            Security_Source_Org__c secondSource = createSourceOrg(
                'rec-scope-0000002',
                'Recovery Second Source',
                false
            );
            Datetime tiedMoment = newGmt(2026, 5, 20, 12, 0);
            Security_Scan__c firstTied = createScanAt(
                'RTN-RECOVERY-FIRST-TIED-A',
                firstSource,
                'Failed',
                tiedMoment
            );
            Security_Scan__c secondTied = createScanAt(
                'RTN-RECOVERY-FIRST-TIED-B',
                firstSource,
                'Failed',
                tiedMoment
            );
            Security_Scan__c expectedFirstRetained = String.valueOf(
                        firstTied.Id
                    )
                    .compareTo(String.valueOf(secondTied.Id)) > 0
                ? firstTied
                : secondTied;
            Security_Scan__c expectedFirstDeleted = expectedFirstRetained.Id ==
                firstTied.Id
                ? secondTied
                : firstTied;

            Security_Scan__c secondCurrent = createScanAt(
                'RTN-RECOVERY-SECOND-CURRENT',
                secondSource,
                'Failed',
                tiedMoment
            );
            Security_Scan__c secondOld = createScanAt(
                'RTN-RECOVERY-SECOND-OLD',
                secondSource,
                'Failed',
                tiedMoment.addDays(-1)
            );
            Security_Scan__c legacyCurrent = createLegacyScanAt(
                'RTN-RECOVERY-LEGACY-CURRENT',
                firstSource.Org_Id__c,
                'Failed',
                tiedMoment
            );
            Security_Scan__c legacyOld = createLegacyScanAt(
                'RTN-RECOVERY-LEGACY-OLD',
                firstSource.Org_Id__c,
                'Failed',
                tiedMoment.addDays(-1)
            );

            Test.startTest();
            Integer dmlRowsBefore = Limits.getDmlRows();
            SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterRecovery(
                new Set<Id>{
                    firstTied.Id,
                    secondTied.Id,
                    secondCurrent.Id,
                    legacyCurrent.Id
                }
            );
            Integer actualDeleteDmlRows = Limits.getDmlRows() - dmlRowsBefore;
            Test.stopTest();

            System.assertEquals('Complete', outcome.state);
            System.assertEquals(3, outcome.plannedDeleteRowCount);
            System.assertEquals(
                outcome.plannedDeleteRowCount,
                actualDeleteDmlRows,
                'The committed recovery delete rows must equal the complete preflight plan.'
            );
            System.assertEquals(3, outcome.deletedScanCount);
            System.assertEquals(1, countFailedScansForSource(firstSource.Id));
            System.assertEquals(1, countFailedScansForSource(secondSource.Id));
            System.assertEquals(
                1,
                countLegacyFailedScans(firstSource.Org_Id__c)
            );
            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ expectedFirstRetained.CorrelationId__c }
                )
            );
            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{
                        expectedFirstDeleted.CorrelationId__c,
                        secondOld.CorrelationId__c,
                        legacyOld.CorrelationId__c
                    }
                )
            );
            System.assertEquals(
                new List<String>{ 'Security_Scan__c' },
                SecurityScanRetentionCleanupService.deleteOrderLog
            );
        }
    }

    @IsTest
    static void recoveryBulkRetentionRollsBackCombinedCandidatesAcrossScopes() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
            Security_Source_Org__c firstSource = createSourceOrg(
                'rec-roll-00000001',
                'Recovery Rollback One',
                false
            );
            Security_Source_Org__c secondSource = createSourceOrg(
                'rec-roll-00000002',
                'Recovery Rollback Two',
                false
            );
            Datetime currentMoment = newGmt(2026, 5, 20, 12, 0);
            Security_Scan__c firstCurrent = createScanAt(
                'RTN-RECOVERY-ROLLBACK-ONE-CURRENT',
                firstSource,
                'Failed',
                currentMoment
            );
            Security_Scan__c firstOld = createScanAt(
                'RTN-RECOVERY-ROLLBACK-ONE-OLD',
                firstSource,
                'Failed',
                currentMoment.addDays(-1)
            );
            Security_Scan__c secondCurrent = createScanAt(
                'RTN-RECOVERY-ROLLBACK-TWO-CURRENT',
                secondSource,
                'Failed',
                currentMoment
            );
            Security_Scan__c secondOld = createScanAt(
                'RTN-RECOVERY-ROLLBACK-TWO-OLD',
                secondSource,
                'Failed',
                currentMoment.addDays(-1)
            );
            createChildRows(firstOld.Id, 'recovery.rollback.one');
            ChildRows secondRows = createChildRows(
                secondOld.Id,
                'recovery.rollback.two'
            );
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.put(
                'Security_Finding__c',
                new Set<Id>{ secondRows.findingId }
            );

            try {
                SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterRecovery(
                    new Set<Id>{ firstCurrent.Id, secondCurrent.Id }
                );
                System.assertEquals('Incomplete', outcome.state);
                System.assertEquals(
                    2,
                    countFailedScansForSource(firstSource.Id)
                );
                System.assertEquals(
                    2,
                    countFailedScansForSource(secondSource.Id)
                );
                assertCompleteChildTreeRemains(
                    new Set<Id>{ firstOld.Id, secondOld.Id },
                    2
                );
            } finally {
                SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
            }
        }
    }

    @IsTest
    static void recoveryBulkRetentionDefersOversizedCleanupWithoutBatchOrUnrelatedDeletion() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Recovery Deferred Org',
                true
            );
            Datetime currentMoment = newGmt(2026, 5, 20, 12, 0);
            Security_Scan__c currentFailure = createScanAt(
                'RTN-RECOVERY-DEFERRED-CURRENT',
                sourceOrg,
                'Failed',
                currentMoment
            );
            Security_Scan__c oldFailure = createScanAt(
                'RTN-RECOVERY-DEFERRED-OLD',
                sourceOrg,
                'Failed',
                currentMoment.addDays(-1)
            );
            createAssetUsageRow(oldFailure.Id, 'recovery.deferred.usage');
            Security_Scan__c completedScan = createScanAt(
                'RTN-RECOVERY-DEFERRED-COMPLETED',
                sourceOrg,
                'Completed',
                currentMoment.addDays(-2)
            );
            Security_Scan__c queuedScan = createScanAt(
                'RTN-RECOVERY-DEFERRED-QUEUED',
                sourceOrg,
                'Queued',
                currentMoment.addDays(-2)
            );
            Security_Scan__c runningScan = createScanAt(
                'RTN-RECOVERY-DEFERRED-RUNNING',
                sourceOrg,
                'Running',
                currentMoment.addDays(-2)
            );
            Security_Asset__c durableAsset = createAsset(
                'recovery.deferred.durable.asset',
                'Recovery Deferred Durable Asset'
            );
            Database.insert(
                buildAssetSource(
                    durableAsset.Id,
                    sourceOrg,
                    'recovery.deferred.durable'
                ),
                AccessLevel.SYSTEM_MODE
            );

            SecurityScanRetentionCleanupService.synchronousDeleteDmlHeadroomOverride = 1;
            SecurityScanRetentionCleanupService.observedChildQueryRowLimitsForTest.clear();
            try {
                Test.startTest();
                SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterRecovery(
                    new Set<Id>{ currentFailure.Id }
                );
                Integer queueableJobs = Limits.getQueueableJobs();
                Integer callouts = Limits.getCallouts();
                Test.stopTest();

                System.assertEquals('Deferred', outcome.state);
                System.assertEquals(false, outcome.complete);
                System.assertEquals(true, outcome.deferred);
                System.assertEquals(1, outcome.candidateScanCount);
                System.assertEquals(2, outcome.plannedDeleteRowCount);
                System.assertEquals(0, outcome.deletedScanCount);
                System.assertEquals(2, countFailedScansForSource(sourceOrg.Id));
                System.assertEquals(
                    1,
                    countChildRows(
                        'Security_Asset_Usage__c',
                        new Set<Id>{ oldFailure.Id }
                    )
                );
                System.assertEquals(
                    3,
                    countScansByCorrelationIds(
                        new Set<String>{
                            completedScan.CorrelationId__c,
                            queuedScan.CorrelationId__c,
                            runningScan.CorrelationId__c
                        }
                    )
                );
                System.assertEquals(
                    1,
                    countAssetsByKeys(
                        new Set<String>{ 'recovery.deferred.durable.asset' }
                    )
                );
                System.assertEquals(
                    1,
                    countAssetSourcesByKeys(
                        new Set<String>{ 'recovery.deferred.durable|source' }
                    )
                );
                System.assertEquals(0, queueableJobs);
                System.assertEquals(0, callouts);
                System.assertEquals(
                    new List<Integer>(),
                    SecurityScanRetentionCleanupService.observedChildQueryRowLimitsForTest
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM AsyncApexJob
                        WHERE
                            ApexClass.Name = 'SecurityScanAggressiveRetentionBatch'
                    ]
                );
            } finally {
                SecurityScanRetentionCleanupService.synchronousDeleteDmlHeadroomOverride = null;
            }
        }
    }

    @IsTest
    static void recoveryBulkRetentionFailsClosedForUnresolvedRecoveredId() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Recovery Unresolved Id Org',
                true
            );
            Datetime currentMoment = newGmt(2026, 5, 20, 12, 0);
            Security_Scan__c currentFailure = createScanAt(
                'RTN-RECOVERY-UNRESOLVED-CURRENT',
                sourceOrg,
                'Failed',
                currentMoment
            );
            Security_Scan__c oldFailure = createScanAt(
                'RTN-RECOVERY-UNRESOLVED-OLD',
                sourceOrg,
                'Failed',
                currentMoment.addDays(-1)
            );
            createChildRows(currentFailure.Id, 'recovery.unresolved.current');
            createChildRows(oldFailure.Id, 'recovery.unresolved.old');
            Security_Scan__c unrelatedCompleted = createScanAt(
                'RTN-RECOVERY-UNRESOLVED-COMPLETED',
                sourceOrg,
                'Completed',
                currentMoment.addDays(-2)
            );
            Security_Asset__c durableAsset = createAsset(
                'recovery.unresolved.durable.asset',
                'Recovery Unresolved Durable Asset'
            );
            Database.insert(
                buildAssetSource(
                    durableAsset.Id,
                    sourceOrg,
                    'recovery.unresolved.durable'
                ),
                AccessLevel.SYSTEM_MODE
            );

            Id unresolvedRecoveredId = sourceOrg.Id;
            Integer batchCountBefore = countAggressiveRetentionBatchJobs();

            SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterRecovery(
                new Set<Id>{ unresolvedRecoveredId }
            );
            String serialisedOutcome = JSON.serialize(outcome);

            System.assertEquals('Unavailable', outcome.state);
            System.assertEquals(false, outcome.complete);
            System.assertEquals(0, outcome.candidateScanCount);
            System.assertEquals(0, outcome.plannedDeleteRowCount);
            System.assertEquals(0, outcome.deletedScanCount);
            System.assertEquals(2, countFailedScansForSource(sourceOrg.Id));
            assertCompleteChildTreeRemains(
                new Set<Id>{ currentFailure.Id, oldFailure.Id },
                2
            );
            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ unrelatedCompleted.CorrelationId__c }
                )
            );
            System.assertEquals(
                1,
                countAssetsByKeys(
                    new Set<String>{ 'recovery.unresolved.durable.asset' }
                )
            );
            System.assertEquals(
                1,
                countAssetSourcesByKeys(
                    new Set<String>{ 'recovery.unresolved.durable|source' }
                )
            );
            System.assertEquals(
                batchCountBefore,
                countAggressiveRetentionBatchJobs()
            );
            System.assert(
                !serialisedOutcome.contains(
                    String.valueOf(unresolvedRecoveredId)
                )
            );
            System.assert(
                !serialisedOutcome.toLowerCase().contains('exception')
            );
        }
    }

    @IsTest
    static void recoveryBulkRetentionFailsClosedForPerScopeProviderOverflow() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Recovery Per Scope Overflow Org',
                true
            );
            Datetime currentMoment = newGmt(2026, 5, 20, 12, 0);
            Security_Scan__c currentFailure = createScanAt(
                'RTN-RECOVERY-PER-SCOPE-CURRENT',
                sourceOrg,
                'Failed',
                currentMoment
            );
            Security_Scan__c oldFailure = createScanAt(
                'RTN-RECOVERY-PER-SCOPE-OLD',
                sourceOrg,
                'Failed',
                currentMoment.addDays(-1)
            );
            createChildRows(currentFailure.Id, 'recovery.per.scope.current');
            createChildRows(oldFailure.Id, 'recovery.per.scope.old');
            Integer batchCountBefore = countAggressiveRetentionBatchJobs();
            SecurityScanRetentionCleanupService.RecoveryFailedScanProvider originalProvider = SecurityScanRetentionCleanupService.recoveryFailedScanProvider;

            try {
                SecurityScanRetentionCleanupService.recoveryFailedScanProvider = new PerScopeOverflowRecoveryFailedScanProvider(
                    currentFailure
                );
                SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterRecovery(
                    new Set<Id>{ currentFailure.Id }
                );
                String serialisedOutcome = JSON.serialize(outcome);

                System.assertEquals('Unavailable', outcome.state);
                System.assertEquals(false, outcome.complete);
                System.assertEquals(0, outcome.candidateScanCount);
                System.assertEquals(0, outcome.plannedDeleteRowCount);
                System.assertEquals(0, outcome.deletedScanCount);
                System.assertEquals(2, countFailedScansForSource(sourceOrg.Id));
                assertCompleteChildTreeRemains(
                    new Set<Id>{ currentFailure.Id, oldFailure.Id },
                    2
                );
                System.assertEquals(
                    batchCountBefore,
                    countAggressiveRetentionBatchJobs()
                );
                System.assert(
                    !serialisedOutcome.contains(
                        String.valueOf(currentFailure.Id)
                    )
                );
                System.assert(
                    !serialisedOutcome.contains('raw per-scope provider detail')
                );
                System.assert(
                    !serialisedOutcome.toLowerCase().contains('exception')
                );
            } finally {
                SecurityScanRetentionCleanupService.recoveryFailedScanProvider = originalProvider;
            }
        }
    }

    @IsTest
    static void recoveryBulkRetentionFailsClosedForCombinedProviderOverflow() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        System.runAs(adminUser) {
            Datetime currentMoment = newGmt(2026, 5, 20, 12, 0);
            List<Security_Scan__c> recoveredFailures = new List<Security_Scan__c>();
            Set<Id> recoveredFailureIds = new Set<Id>();
            Set<String> recoveredCorrelationIds = new Set<String>();
            Security_Scan__c fixtureOldFailure;

            for (
                Integer index = 0;
                index <
                SecurityScanRetentionCleanupService.MAX_RECOVERY_FAILED_SCAN_IDS;
                index++
            ) {
                Security_Source_Org__c sourceOrg = createSourceOrg(
                    'rec-combined-' + String.valueOf(index).leftPad(5, '0'),
                    'Recovery Combined Scope ' + index,
                    false
                );
                Security_Scan__c recoveredFailure = createScanAt(
                    'RTN-RECOVERY-COMBINED-CURRENT-' + index,
                    sourceOrg,
                    'Failed',
                    currentMoment.addMinutes(index)
                );
                recoveredFailures.add(recoveredFailure);
                recoveredFailureIds.add(recoveredFailure.Id);
                recoveredCorrelationIds.add(recoveredFailure.CorrelationId__c);

                if (index == 0) {
                    fixtureOldFailure = createScanAt(
                        'RTN-RECOVERY-COMBINED-OLD',
                        sourceOrg,
                        'Failed',
                        currentMoment.addDays(-1)
                    );
                    createChildRows(
                        fixtureOldFailure.Id,
                        'recovery.combined.old'
                    );
                    recoveredCorrelationIds.add(
                        fixtureOldFailure.CorrelationId__c
                    );
                }
            }

            Integer batchCountBefore = countAggressiveRetentionBatchJobs();
            SecurityScanRetentionCleanupService.RecoveryFailedScanProvider originalProvider = SecurityScanRetentionCleanupService.recoveryFailedScanProvider;

            try {
                SecurityScanRetentionCleanupService.recoveryFailedScanProvider = new CombinedOverflowRecoveryFailedScanProvider(
                    recoveredFailures
                );
                SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterRecovery(
                    recoveredFailureIds
                );
                String serialisedOutcome = JSON.serialize(outcome);

                System.assertEquals('Unavailable', outcome.state);
                System.assertEquals(false, outcome.complete);
                System.assertEquals(0, outcome.candidateScanCount);
                System.assertEquals(0, outcome.plannedDeleteRowCount);
                System.assertEquals(0, outcome.deletedScanCount);
                System.assertEquals(
                    recoveredFailureIds.size() + 1,
                    countScansByCorrelationIds(recoveredCorrelationIds)
                );
                assertCompleteChildTreeRemains(
                    new Set<Id>{ fixtureOldFailure.Id },
                    1
                );
                System.assertEquals(
                    batchCountBefore,
                    countAggressiveRetentionBatchJobs()
                );
                System.assert(
                    !serialisedOutcome.contains(
                        String.valueOf(recoveredFailures[0].Id)
                    )
                );
                System.assert(
                    !serialisedOutcome.contains('raw combined provider detail')
                );
                System.assert(
                    !serialisedOutcome.toLowerCase().contains('exception')
                );
            } finally {
                SecurityScanRetentionCleanupService.recoveryFailedScanProvider = originalProvider;
            }
        }
    }

    private static void assertFixedAggressivePolicy(
        SecurityScanRetentionCleanupService.RetentionPreviewResult result,
        Boolean expectClientWarning
    ) {
        System.assertNotEquals(null, result);
        System.assertEquals(true, result.policyAvailable);
        System.assertEquals(3, result.maxCompletedScansToKeep);
        System.assertEquals(3, result.retentionCompletedScanCap);
        System.assertEquals(1, result.retentionFailedScanCap);
        String expectedWarning = 'The supplied retention value was ignored because aggressive retention uses the authoritative server-owned completed-scan policy.';
        if (expectClientWarning == true) {
            System.assertEquals(1, result.warnings.size());
            System.assertEquals(expectedWarning, result.warnings[0]);
        } else {
            System.assert(!hasWarning(result, expectedWarning));
        }
    }

    private static void assertAggressivePolicyUnavailable(
        SecurityScanRetentionCleanupService.RetentionPreviewResult result
    ) {
        System.assertNotEquals(null, result);
        System.assertEquals(false, result.policyAvailable);
        System.assertEquals(null, result.maxCompletedScansToKeep);
        System.assertEquals(null, result.retentionCompletedScanCap);
        System.assertEquals(null, result.retentionFailedScanCap);
        System.assertEquals(0, result.retainedScanCount);
        System.assertEquals(0, result.candidateScanCount);
        System.assertEquals(0, result.cleanupCandidateCompletedScanCount);
        System.assertEquals(0, result.cleanupCandidateFailedScanCount);
        System.assertEquals(null, result.batchJobId);
        System.assert(
            hasWarning(
                result,
                'current retention policy could not be resolved safely'
            )
        );
    }

    private static void assertAggressiveRollbackForSimulatedFailure(
        String objectApiName
    ) {
        useAggressivePolicy('Production', 'TopIssues');
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
            SecurityScanRetentionCleanupService.deleteOrderLog.clear();
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Atomic Rollback Org',
                true
            );
            List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
                'AGR-ATOMIC-ROLLBACK',
                sourceOrg,
                5
            );
            ChildRows firstCandidateRows = createChildRows(
                scans[3].Id,
                'aggressive.atomic.rollback.one'
            );
            ChildRows secondCandidateRows = createChildRows(
                scans[4].Id,
                'aggressive.atomic.rollback.two'
            );
            Id simulatedFailureId;
            if (objectApiName == 'Security_Scan_Detail__c') {
                simulatedFailureId = secondCandidateRows.detailId;
            } else if (objectApiName == 'Security_Metric__c') {
                simulatedFailureId = secondCandidateRows.metricId;
            } else if (objectApiName == 'Security_Finding__c') {
                simulatedFailureId = secondCandidateRows.findingId;
            } else if (objectApiName == 'Security_Asset_Snapshot__c') {
                simulatedFailureId = secondCandidateRows.snapshotId;
            } else if (objectApiName == 'Security_Asset_Usage__c') {
                simulatedFailureId = secondCandidateRows.usageId;
            } else {
                simulatedFailureId = scans[4].Id;
            }
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.put(
                objectApiName,
                new Set<Id>{ simulatedFailureId }
            );

            try {
                SecurityScanRetentionCleanupService.RetentionPreviewResult result = SecurityScanRetentionCleanupService.executeAggressiveRetention(
                    3,
                    true
                );
                Set<Id> candidateScanIds = new Set<Id>{
                    scans[3].Id,
                    scans[4].Id
                };
                String serialisedWarnings = JSON.serialize(result.warnings);

                System.assertEquals(true, result.executionConfirmed);
                System.assertEquals(false, result.requiresBatch);
                System.assertEquals(null, result.batchJobId);
                System.assertEquals(2, result.candidateScanCount);
                System.assertEquals(
                    5,
                    countScansByCorrelationIds(getCorrelationIds(scans))
                );
                assertCompleteChildTreeRemains(candidateScanIds, 2);
                for (
                    String countedObjectApiName : new List<String>{
                        'Security_Scan_Detail__c',
                        'Security_Metric__c',
                        'Security_Finding__c',
                        'Security_Asset_Snapshot__c',
                        'Security_Asset_Usage__c',
                        'Security_Scan__c'
                    }
                ) {
                    System.assertEquals(
                        0,
                        result.deletedCountsByObject.get(countedObjectApiName)
                    );
                    System.assertEquals(
                        result.deleteCountsByObject.get(countedObjectApiName),
                        result.skippedCountsByObject.get(countedObjectApiName)
                    );
                }
                System.assertEquals(1, result.warnings.size());
                System.assertEquals(
                    'Aggressive retention cleanup is incomplete because the candidate set could not be deleted safely. All attempted deletions were rolled back.',
                    result.warnings[0]
                );
                System.assert(!serialisedWarnings.contains(objectApiName));
                System.assert(
                    !serialisedWarnings.contains(
                        String.valueOf(simulatedFailureId)
                    )
                );
                System.assert(
                    !serialisedWarnings.toLowerCase().contains('exception')
                );
                System.assert(
                    !serialisedWarnings.contains(
                        String.valueOf(firstCandidateRows.detailId)
                    )
                );

                List<String> fullDeleteOrder = new List<String>{
                    'Security_Scan_Detail__c',
                    'Security_Metric__c',
                    'Security_Finding__c',
                    'Security_Asset_Snapshot__c',
                    'Security_Asset_Usage__c',
                    'Security_Scan__c'
                };
                List<String> expectedDeleteOrder = new List<String>();
                for (String orderedObjectApiName : fullDeleteOrder) {
                    expectedDeleteOrder.add(orderedObjectApiName);
                    if (orderedObjectApiName == objectApiName) {
                        break;
                    }
                }
                System.assertEquals(
                    expectedDeleteOrder,
                    SecurityScanRetentionCleanupService.deleteOrderLog
                );
            } finally {
                SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
                SecurityScanRetentionCleanupService.deleteOrderLog.clear();
            }
        }
    }

    private static void assertPreStartCleanupRollback(
        String failingObjectApiName,
        String suffix
    ) {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );

        System.runAs(adminUser) {
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
            SecurityScanRetentionCleanupService.deleteOrderLog.clear();
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Pre Start Rollback ' + suffix,
                true
            );
            Security_Scan__c completedScan = createScanAt(
                'PRE-START-ROLLBACK-' + suffix,
                localSourceOrg,
                'Completed',
                newGmt(2026, 5, 20, 12, 0)
            );
            ChildRows childRows = createChildRows(
                completedScan.Id,
                'pre.start.rollback.' + suffix
            );
            Id simulatedFailureId = failingObjectApiName == 'Security_Scan__c'
                ? completedScan.Id
                : childRows.findingId;
            SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.put(
                failingObjectApiName,
                new Set<Id>{ simulatedFailureId }
            );

            try {
                SecurityScanRetentionCleanupService.PreStartCompletedTreeCleanupOutcome outcome = SecurityScanRetentionCleanupService.cleanupCompletedTreesBeforeScanStart(
                    localSourceOrg.Id,
                    'Production',
                    'TopIssues',
                    1
                );

                System.assertEquals('Blocked', outcome.state);
                System.assertEquals(false, outcome.complete);
                System.assertEquals(true, outcome.policyAvailable);
                System.assertEquals(1, outcome.existingCompletedTreeCount);
                System.assertEquals(1, outcome.requiredDeleteTreeCount);
                System.assertEquals(6, outcome.plannedDeleteRowCount);
                System.assertEquals(0, outcome.deletedTreeCount);
                System.assertEquals(
                    'Scan start is blocked because completed evidence cleanup could not be completed safely. Try again or contact your Salesforce administrator.',
                    outcome.safeMessage
                );
                System.assertEquals(
                    1,
                    countScansByCorrelationIds(
                        new Set<String>{ completedScan.CorrelationId__c }
                    )
                );
                assertCompleteChildTreeRemains(
                    new Set<Id>{ completedScan.Id },
                    1
                );
                System.assertEquals(
                    failingObjectApiName == 'Security_Scan__c'
                        ? new List<String>{
                              'Security_Scan_Detail__c',
                              'Security_Metric__c',
                              'Security_Finding__c',
                              'Security_Asset_Snapshot__c',
                              'Security_Asset_Usage__c',
                              'Security_Scan__c'
                          }
                        : new List<String>{
                              'Security_Scan_Detail__c',
                              'Security_Metric__c',
                              'Security_Finding__c'
                          },
                    SecurityScanRetentionCleanupService.deleteOrderLog
                );
                String serialisedOutcome = JSON.serialize(outcome);
                System.assertEquals(
                    false,
                    serialisedOutcome.contains(String.valueOf(completedScan.Id))
                );
                System.assertEquals(
                    false,
                    serialisedOutcome.contains('Exception')
                );
            } finally {
                SecurityScanRetentionCleanupService.simulatedDeleteFailuresByObjectName.clear();
                SecurityScanRetentionCleanupService.deleteOrderLog.clear();
            }
        }
    }

    @IsTest
    static void beforePreStartCleanupFailsClosedForStandardUser() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        User standardUser = SecurityObservatoryTestAccess.createStandardUser(
            'retstd'
        );
        Security_Source_Org__c localSourceOrg;
        List<Security_Scan__c> completedScans;
        Set<Id> completedScanIds = new Set<Id>();
        Set<String> correlationIds = new Set<String>();

        System.runAs(adminUser) {
            localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Before Pre Start Fail Closed Org',
                true
            );
            completedScans = insertCompletedScansAtMonthlyIntervals(
                'BEFORE-PRE-START-FAIL-CLOSED',
                localSourceOrg,
                2
            );
            for (Integer index = 0; index < completedScans.size(); index++) {
                Security_Scan__c completedScan = completedScans[index];
                completedScanIds.add(completedScan.Id);
                correlationIds.add(completedScan.CorrelationId__c);
                createChildRows(
                    completedScan.Id,
                    'before.pre.start.' + index
                );
            }
        }

        SecurityScanRetentionCleanupService.PreStartCompletedTreeCleanupOutcome outcome;
        System.runAs(standardUser) {
            outcome = SecurityScanRetentionCleanupService.cleanupCompletedTreesBeforeScanStart(
                localSourceOrg.Id,
                'Sandbox',
                'Balanced',
                1
            );
        }

        System.assertEquals('Unavailable', outcome.state);
        System.assertEquals(false, outcome.complete);
        System.assertEquals(0, outcome.deletedTreeCount);
        System.runAs(adminUser) {
            System.assertEquals(2, countScansByCorrelationIds(correlationIds));
            assertCompleteChildTreeRemains(completedScanIds, 2);
        }
    }

    @IsTest
    static void beforeRecoveryRetentionFailsClosedUsingRealProviderForStandardUser() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        User standardUser = SecurityObservatoryTestAccess.createStandardUser(
            'retstd'
        );
        Security_Source_Org__c localSourceOrg;
        List<Security_Scan__c> failedScans;
        Set<Id> failedScanIds = new Set<Id>();
        Set<String> correlationIds = new Set<String>();

        System.runAs(adminUser) {
            localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Before Recovery Fail Closed Org',
                true
            );
            failedScans = insertFailedScansAtMonthlyIntervals(
                'BEFORE-RECOVERY-FAIL-CLOSED',
                localSourceOrg,
                2
            );
            for (Integer index = 0; index < failedScans.size(); index++) {
                Security_Scan__c failedScan = failedScans[index];
                failedScanIds.add(failedScan.Id);
                correlationIds.add(failedScan.CorrelationId__c);
                createChildRows(failedScan.Id, 'before.recovery.' + index);
            }
        }

        SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome;
        System.runAs(standardUser) {
            outcome = SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterRecovery(
                new Set<Id>{ failedScans[0].Id }
            );
        }

        System.assertEquals('Unavailable', outcome.state);
        System.assertEquals(false, outcome.complete);
        System.assertEquals(0, outcome.deletedScanCount);
        System.runAs(adminUser) {
            System.assertEquals(2, countFailedScansForSource(localSourceOrg.Id));
            System.assertEquals(2, countScansByCorrelationIds(correlationIds));
            assertCompleteChildTreeRemains(failedScanIds, 2);
        }
    }

    @IsTest
    static void beforeRuntimeRetentionFailsClosedForStandardUser() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'retadm'
        );
        User standardUser = SecurityObservatoryTestAccess.createStandardUser(
            'retstd'
        );
        Security_Source_Org__c localSourceOrg;
        List<Security_Scan__c> completedScans;
        List<Security_Scan__c> failedScans;
        Set<Id> completedScanIds = new Set<Id>();
        Set<Id> failedScanIds = new Set<Id>();
        Set<String> correlationIds = new Set<String>();

        System.runAs(adminUser) {
            localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Before Runtime Fail Closed Org',
                true
            );
            completedScans = insertCompletedScansAtMonthlyIntervals(
                'BEFORE-RUNTIME-COMPLETED-FAIL-CLOSED',
                localSourceOrg,
                4
            );
            failedScans = insertFailedScansAtMonthlyIntervals(
                'BEFORE-RUNTIME-FAILED-FAIL-CLOSED',
                localSourceOrg,
                2
            );
            for (Integer index = 0; index < completedScans.size(); index++) {
                Security_Scan__c completedScan = completedScans[index];
                completedScanIds.add(completedScan.Id);
                correlationIds.add(completedScan.CorrelationId__c);
                createChildRows(
                    completedScan.Id,
                    'before.runtime.completed.' + index
                );
            }
            for (Integer index = 0; index < failedScans.size(); index++) {
                Security_Scan__c failedScan = failedScans[index];
                failedScanIds.add(failedScan.Id);
                correlationIds.add(failedScan.CorrelationId__c);
                createChildRows(
                    failedScan.Id,
                    'before.runtime.failed.' + index
                );
            }
        }

        Boolean completedPathThrew = false;
        System.runAs(standardUser) {
            try {
                SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
                    completedScans[0].Id,
                    'Sandbox',
                    'Everything'
                );
            } catch (Exception ignoredException) {
                completedPathThrew = true;
            }
        }
        System.assertEquals(true, completedPathThrew);
        System.runAs(adminUser) {
            System.assertEquals(6, countScansByCorrelationIds(correlationIds));
            assertCompleteChildTreeRemains(completedScanIds, 4);
            assertCompleteChildTreeRemains(failedScanIds, 2);
        }

        Boolean failedPathThrew = false;
        System.runAs(standardUser) {
            try {
                SecurityScanRetentionCleanupService.enforceV1FailedScanCapAfterFailure(
                    failedScans[0].Id
                );
            } catch (Exception ignoredException) {
                failedPathThrew = true;
            }
        }
        System.assertEquals(true, failedPathThrew);
        System.runAs(adminUser) {
            System.assertEquals(6, countScansByCorrelationIds(correlationIds));
            assertCompleteChildTreeRemains(completedScanIds, 4);
            assertCompleteChildTreeRemains(failedScanIds, 2);
        }
    }

    private class ChildRows {
        Id detailId;
        Id metricId;
        Id findingId;
        Id snapshotId;
        Id usageId;
    }

    private class ThrowingRecoveryFailedScanProvider extends SecurityScanRetentionCleanupService.RecoveryFailedScanProvider {
        protected override List<Security_Scan__c> queryRecoveredScans(
            Set<Id> recoveredFailedScanIds
        ) {
            throw new RecoveryProviderTestException(
                'raw provider failure text'
            );
        }
    }

    private class PerScopeOverflowRecoveryFailedScanProvider extends SecurityScanRetentionCleanupService.RecoveryFailedScanProvider {
        private Security_Scan__c recoveredFailure;

        PerScopeOverflowRecoveryFailedScanProvider(
            Security_Scan__c recoveredFailure
        ) {
            this.recoveredFailure = recoveredFailure;
        }

        protected override List<Security_Scan__c> queryRecoveredScans(
            Set<Id> recoveredFailedScanIds
        ) {
            return new List<Security_Scan__c>{ recoveredFailure };
        }

        protected override List<Security_Scan__c> queryLookupScopedFailures(
            Set<Id> sourceOrgIds,
            Integer rowLimit
        ) {
            Security_Scan__c inMemoryFailure = new Security_Scan__c(
                ScanStatus__c = 'Failed',
                Source_Org__c = recoveredFailure.Source_Org__c,
                SourceOrgId__c = 'raw per-scope provider detail'
            );
            List<Security_Scan__c> rows = new List<Security_Scan__c>();
            for (
                Integer index = 0;
                index <=
                SecurityScanRetentionCleanupService.MAX_RECOVERY_FAILED_SCANS_PER_SCOPE;
                index++
            ) {
                rows.add(inMemoryFailure);
            }
            return rows;
        }
    }

    private class CombinedOverflowRecoveryFailedScanProvider extends SecurityScanRetentionCleanupService.RecoveryFailedScanProvider {
        private List<Security_Scan__c> recoveredFailures;

        CombinedOverflowRecoveryFailedScanProvider(
            List<Security_Scan__c> recoveredFailures
        ) {
            this.recoveredFailures = recoveredFailures;
        }

        protected override List<Security_Scan__c> queryRecoveredScans(
            Set<Id> recoveredFailedScanIds
        ) {
            return recoveredFailures;
        }

        protected override List<Security_Scan__c> queryLookupScopedFailures(
            Set<Id> sourceOrgIds,
            Integer rowLimit
        ) {
            List<Security_Scan__c> inMemoryFailures = new List<Security_Scan__c>();
            for (Security_Scan__c recoveredFailure : recoveredFailures) {
                inMemoryFailures.add(
                    new Security_Scan__c(
                        ScanStatus__c = 'Failed',
                        Source_Org__c = recoveredFailure.Source_Org__c,
                        SourceOrgId__c = 'raw combined provider detail'
                    )
                );
            }

            List<Security_Scan__c> rows = new List<Security_Scan__c>();
            Integer scopeIndex = 0;
            for (
                Integer index = 0;
                index <=
                SecurityScanRetentionCleanupService.MAX_RECOVERY_FAILED_SCAN_ROWS;
                index++
            ) {
                rows.add(inMemoryFailures[scopeIndex]);
                scopeIndex++;
                if (scopeIndex == inMemoryFailures.size()) {
                    scopeIndex = 0;
                }
            }
            return rows;
        }
    }

    private class RecoveryProviderTestException extends Exception {
    }

    private static Security_Source_Org__c createSourceOrg(
        String orgId,
        String name,
        Boolean isLocal
    ) {
        return SecurityObservatoryTestAccess.createSourceOrg(
            orgId,
            name,
            isLocal
        );
    }

    private static Security_Scan__c createScan(
        String correlationId,
        Security_Source_Org__c sourceOrg,
        String status
    ) {
        Security_Scan__c scan = buildScan(correlationId, sourceOrg, status);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static Security_Scan__c createScanAt(
        String correlationId,
        Security_Source_Org__c sourceOrg,
        String status,
        Datetime completedAt
    ) {
        Security_Scan__c scan = buildScan(correlationId, sourceOrg, status);
        scan.ScanDate__c = completedAt.dateGmt();
        scan.StartedAt__c = completedAt.addMinutes(-5);
        scan.CompletedAt__c = isTerminalStatus(status) ? completedAt : null;
        scan.DurationMilliseconds__c = isTerminalStatus(status) ? 1000 : null;
        scan.ErrorCount__c = status == 'Failed' || status == 'Error' ? 1 : 0;
        scan.RetainUntil__c = completedAt.dateGmt().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static List<Security_Scan__c> insertCompletedScansAtMonthlyIntervals(
        String prefix,
        Security_Source_Org__c sourceOrg,
        Integer count
    ) {
        List<Security_Scan__c> scans = new List<Security_Scan__c>();
        Datetime latestCompletedAt = newGmt(2026, 5, 20, 12, 0);

        for (Integer index = 0; index < count; index++) {
            scans.add(
                createScanAt(
                    prefix + '-' + index,
                    sourceOrg,
                    'Completed',
                    latestCompletedAt.addDays(index * -35)
                )
            );
        }

        return scans;
    }

    private static List<Security_Scan__c> insertFailedScansAtMonthlyIntervals(
        String prefix,
        Security_Source_Org__c sourceOrg,
        Integer count
    ) {
        List<Security_Scan__c> scans = new List<Security_Scan__c>();
        Datetime latestCompletedAt = newGmt(2026, 5, 20, 12, 0);

        for (Integer index = 0; index < count; index++) {
            scans.add(
                createScanAt(
                    prefix + '-' + index,
                    sourceOrg,
                    'Failed',
                    latestCompletedAt.addDays(index * -35)
                )
            );
        }

        return scans;
    }

    private static Security_Scan__c createMarkedScan(
        String correlationId,
        Security_Source_Org__c sourceOrg,
        Integer ageDays,
        String status,
        String baselineType,
        String baselineKey,
        Boolean preserveFlag
    ) {
        Security_Scan__c scan = createScan(correlationId, sourceOrg, status);
        setCreatedDate(scan.Id, ageDays);
        SecurityObservatoryTestAccess.updateRecord(
            new Security_Scan__c(
                Id = scan.Id,
                Preserve_From_Retention__c = preserveFlag,
                Retention_Baseline_Type__c = baselineType,
                Retention_Baseline_Key__c = baselineKey,
                Retention_Baseline_At__c = System.now(),
                Retention_Baseline_Reason__c = baselineType +
                    ' baseline preserved for cleanup tests.'
            )
        );
        return scan;
    }

    private static Security_Scan__c createMarkedScanAt(
        String correlationId,
        Security_Source_Org__c sourceOrg,
        String status,
        Datetime completedAt,
        Integer ageDays,
        String baselineType,
        String baselineKey,
        Boolean preserveFlag
    ) {
        Security_Scan__c scan = createScanAt(
            correlationId,
            sourceOrg,
            status,
            completedAt
        );
        setCreatedDate(scan.Id, ageDays);
        SecurityObservatoryTestAccess.updateRecord(
            new Security_Scan__c(
                Id = scan.Id,
                Preserve_From_Retention__c = preserveFlag,
                Retention_Baseline_Type__c = baselineType,
                Retention_Baseline_Key__c = baselineKey,
                Retention_Baseline_At__c = System.now(),
                Retention_Baseline_Reason__c = baselineType +
                    ' baseline preserved for cleanup tests.'
            )
        );
        return scan;
    }

    private static Security_Scan__c createLegacyScan(
        String correlationId,
        String sourceOrgExternalId,
        String status
    ) {
        Security_Scan__c scan = buildScan(correlationId, null, status);
        scan.SourceOrgId__c = sourceOrgExternalId;
        scan.SourceOrgName__c = 'Legacy Cleanup Org';
        SecurityObservatoryTestAccess.insertScan(scan);

        Security_Scan__c legacyUpdate = new Security_Scan__c(Id = scan.Id);
        legacyUpdate.put('Source_Org__c', null);
        SecurityObservatoryTestAccess.updateRecord(legacyUpdate);
        return scan;
    }

    private static Security_Scan__c createLegacyScanAt(
        String correlationId,
        String sourceOrgExternalId,
        String status,
        Datetime completedAt
    ) {
        Security_Scan__c scan = buildScan(correlationId, null, status);
        scan.ScanDate__c = completedAt.dateGmt();
        scan.StartedAt__c = completedAt.addMinutes(-5);
        scan.CompletedAt__c = completedAt;
        scan.DurationMilliseconds__c = 1000;
        scan.SourceOrgId__c = sourceOrgExternalId;
        scan.SourceOrgName__c = 'Legacy Runtime Retention Org';
        SecurityObservatoryTestAccess.insertScan(scan);
        SecurityObservatoryTestAccess.updateRecord(
            new Security_Scan__c(Id = scan.Id, Source_Org__c = null)
        );
        return scan;
    }

    private static Security_Scan__c buildScan(
        String correlationId,
        Security_Source_Org__c sourceOrg,
        String status
    ) {
        Datetime nowValue = System.now();
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = nowValue.date();
        scan.ScanStatus__c = status;
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = nowValue.addMinutes(-5);
        scan.CompletedAt__c = isTerminalStatus(status) ? nowValue : null;
        scan.DurationMilliseconds__c = isTerminalStatus(status) ? 1000 : null;
        scan.TotalFindings__c = 0;
        scan.ErrorCount__c = status == 'Failed' || status == 'Error' ? 1 : 0;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.Source_Org__c = sourceOrg == null ? null : sourceOrg.Id;
        scan.SourceOrgId__c = sourceOrg == null
            ? UserInfo.getOrganizationId()
            : sourceOrg.Org_Id__c;
        scan.SourceOrgName__c = sourceOrg == null
            ? 'Legacy Cleanup Org'
            : sourceOrg.Name;
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Retention cleanup test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        return scan;
    }

    private static List<Security_Scan__c> insertScans(
        String prefix,
        Security_Source_Org__c sourceOrg,
        Integer count,
        String status
    ) {
        List<Security_Scan__c> scans = new List<Security_Scan__c>();

        for (Integer index = 0; index < count; index++) {
            scans.add(buildScan(prefix + '-' + index, sourceOrg, status));
        }

        Database.insert(scans, AccessLevel.SYSTEM_MODE);
        return scans;
    }

    private static void setCreatedDates(
        List<Security_Scan__c> scans,
        Integer oldestAgeDays
    ) {
        Integer offset = 0;

        for (Security_Scan__c scan : scans) {
            Test.setCreatedDate(
                scan.Id,
                System.now().addDays(-oldestAgeDays).addMinutes(offset)
            );
            offset++;
        }
    }

    private static void setCreatedDate(Id scanId, Integer ageDays) {
        Test.setCreatedDate(scanId, System.now().addDays(-ageDays));
    }

    private static ChildRows createChildRows(Id scanId, String suffix) {
        Security_Asset__c asset = createAsset(
            suffix + '.asset',
            'Cleanup Asset ' + suffix
        );

        Security_Metric__c metric = new Security_Metric__c();
        metric.SecurityScan__c = scanId;
        metric.ScanDate__c = Date.today();
        metric.Section__c = 'Connected Apps';
        metric.MetricKey__c = suffix + '.metric';
        metric.MetricLabel__c = 'Cleanup Metric ' + suffix;
        metric.MetricType__c = 'Count';
        metric.NumberValue__c = 1;
        metric.Severity__c = 'Info';
        metric.DisplayOrder__c = 1;
        metric.Evidence__c = 'Cleanup test metric evidence.';
        metric.Recommendation__c = 'Review cleanup metric.';
        SecurityObservatoryTestAccess.insertRecord(metric);
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.INFERRED
        );
        finding.SecurityScan__c = scanId;
        finding.SecurityAsset__c = asset.Id;
        finding.ScanDate__c = Date.today();
        finding.FindingKey__c = suffix + '.finding';
        finding.FindingFingerprint__c = suffix + '.finding.fp';
        finding.Title__c = 'Cleanup Finding ' + suffix;
        finding.Category__c = 'Other';
        finding.Severity__c = 'Medium';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 5;
        finding.Evidence__c = 'Cleanup test finding evidence.';
        finding.Recommendation__c = 'Review cleanup finding.';
        finding.SourceObjectApiName__c = 'Security_Asset__c';
        finding.SourceRecordId__c = '001000000000001AAA';
        finding.SourceRecordName__c = 'Cleanup Finding';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(finding);
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.OBSERVED
        );
        detail.SecurityScan__c = scanId;
        detail.DetailKey__c = suffix + '.detail';
        detail.Section__c = 'Connected Apps';
        detail.MetricKey__c = suffix + '.metric';
        detail.FindingKey__c = finding.FindingKey__c;
        detail.DetailType__c = 'Cleanup Detail';
        detail.SourceObjectApiName__c = 'Security_Asset__c';
        detail.SourceRecordName__c = 'Cleanup Detail';
        detail.Status__c = 'Info';
        detail.LastObservedAt__c = System.now();
        detail.RiskLevel__c = 'Info';
        detail.SensitiveDataRedacted__c = true;
        detail.Evidence__c = 'Cleanup detail evidence.';
        detail.Recommendation__c = 'Review cleanup detail.';
        detail.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(detail);
        Security_Asset_Snapshot__c snapshot = new Security_Asset_Snapshot__c();
        snapshot.SecurityScan__c = scanId;
        snapshot.SecurityAsset__c = asset.Id;
        snapshot.ScanDate__c = Date.today();
        snapshot.AssetKey__c = suffix + '.asset';
        snapshot.AssetName__c = 'Cleanup Asset ' + suffix;
        snapshot.AssetType__c = 'Connected App';
        snapshot.AssetStatus__c = 'Active';
        snapshot.SourceObjectApiName__c = 'ConnectedApplication';
        snapshot.SourceRecordId__c = '0SO_' + suffix.left(10).replace('.', '_');
        snapshot.ExternalSystem__c = 'Salesforce';
        snapshot.AuthenticationType__c = 'OAuth 2.0';
        snapshot.PubliclyExposed__c = false;
        snapshot.RiskLevel__c = 'Medium';
        snapshot.SnapshotHash__c = suffix + '.snapshot.hash';
        snapshot.DeltaStatus__c = 'New';
        snapshot.Evidence__c = 'Cleanup snapshot evidence.';
        SecurityObservatoryTestAccess.insertRecord(snapshot);
        Security_Asset_Usage__c usage = new Security_Asset_Usage__c();
        usage.SecurityScan__c = scanId;
        usage.SecurityAsset__c = asset.Id;
        usage.ScanDate__c = Date.today();
        usage.User__c = UserInfo.getUserId();
        usage.Username__c = UserInfo.getUserName();
        usage.UserActive__c = true;
        usage.UserFrozen__c = false;
        usage.UsageType__c = 'OAuth Token';
        usage.UsageStatus__c = 'Active';
        usage.LicenceSource__c = 'None';
        usage.LicenceName__c = 'Cleanup Asset';
        usage.SourceObjectApiName__c = 'OAuthToken';
        usage.LastUsedAt__c = System.now();
        usage.UseCount__c = 1;
        usage.ExpectedForRole__c = false;
        usage.AccessMismatch__c = false;
        usage.RiskLevel__c = 'Info';
        usage.Evidence__c = 'Cleanup usage evidence.';
        SecurityObservatoryTestAccess.insertRecord(usage);
        ChildRows rows = new ChildRows();
        rows.detailId = detail.Id;
        rows.metricId = metric.Id;
        rows.findingId = finding.Id;
        rows.snapshotId = snapshot.Id;
        rows.usageId = usage.Id;
        return rows;
    }

    private static Id createAssetSnapshotRow(Id scanId, String suffix) {
        Security_Asset__c asset = createAsset(
            suffix + '.asset',
            'Cleanup Asset ' + suffix
        );

        Security_Asset_Snapshot__c snapshot = new Security_Asset_Snapshot__c();
        snapshot.SecurityScan__c = scanId;
        snapshot.SecurityAsset__c = asset.Id;
        snapshot.ScanDate__c = Date.today();
        snapshot.AssetKey__c = suffix + '.asset';
        snapshot.AssetName__c = 'Cleanup Asset ' + suffix;
        snapshot.AssetType__c = 'Connected App';
        snapshot.AssetStatus__c = 'Active';
        snapshot.SourceObjectApiName__c = 'ConnectedApplication';
        snapshot.SourceRecordId__c = '0SO_' + suffix.left(10).replace('.', '_');
        snapshot.ExternalSystem__c = 'Salesforce';
        snapshot.AuthenticationType__c = 'OAuth 2.0';
        snapshot.PubliclyExposed__c = false;
        snapshot.RiskLevel__c = 'Medium';
        snapshot.SnapshotHash__c = suffix + '.snapshot.hash';
        snapshot.DeltaStatus__c = 'New';
        snapshot.Evidence__c = 'Cleanup snapshot evidence.';
        SecurityObservatoryTestAccess.insertRecord(snapshot);
        return snapshot.Id;
    }

    private static Id createAssetUsageRow(Id scanId, String suffix) {
        Security_Asset__c asset = createAsset(
            suffix + '.asset',
            'Cleanup Asset ' + suffix
        );

        Security_Asset_Usage__c usage = new Security_Asset_Usage__c();
        usage.SecurityScan__c = scanId;
        usage.SecurityAsset__c = asset.Id;
        usage.ScanDate__c = Date.today();
        usage.User__c = UserInfo.getUserId();
        usage.Username__c = UserInfo.getUserName();
        usage.UserActive__c = true;
        usage.UserFrozen__c = false;
        usage.UsageType__c = 'OAuth Token';
        usage.UsageStatus__c = 'Active';
        usage.LicenceSource__c = 'None';
        usage.LicenceName__c = 'Cleanup Asset';
        usage.SourceObjectApiName__c = 'OAuthToken';
        usage.LastUsedAt__c = System.now();
        usage.UseCount__c = 1;
        usage.ExpectedForRole__c = false;
        usage.AccessMismatch__c = false;
        usage.RiskLevel__c = 'Info';
        usage.Evidence__c = 'Cleanup usage evidence.';
        SecurityObservatoryTestAccess.insertRecord(usage);
        return usage.Id;
    }

    private static Security_Asset__c createAsset(
        String assetKey,
        String assetName
    ) {
        Security_Asset__c asset = new Security_Asset__c();
        asset.Name = assetName;
        asset.AssetKey__c = assetKey;
        asset.AssetType__c = 'Connected App';
        asset.AssetStatus__c = 'Active';
        asset.RiskLevel__c = 'Unknown';
        asset.ExternalSystem__c = 'Salesforce';
        asset.AuthenticationType__c = 'OAuth 2.0';
        asset.PubliclyExposed__c = false;
        asset.FirstSeenAt__c = System.now();
        asset.LastSeenAt__c = System.now();
        asset.LastChangedAt__c = System.now();
        asset.CurrentSnapshotHash__c = assetKey + '.hash';
        SecurityObservatoryTestAccess.insertRecord(asset);
        return asset;
    }

    private static Security_Asset_Source__c buildAssetSource(
        Id assetId,
        Security_Source_Org__c sourceOrg,
        String suffix
    ) {
        Security_Asset_Source__c source = new Security_Asset_Source__c();
        source.SecurityAsset__c = assetId;
        source.AssetSourceKey__c = suffix + '|source';
        source.SourceOrgId__c = sourceOrg.Org_Id__c;
        source.SourceOrgName__c = sourceOrg.Name;
        source.SourceOrgType__c = sourceOrg.Org_Type__c;
        source.Source_Org__c = sourceOrg.Id;
        source.SourceType__c = 'Connected App';
        source.SourceObjectApiName__c = 'ConnectedApplication';
        source.SourceRecordId__c = '0SO_' + suffix.left(10).replace('.', '_');
        source.SourceRecordName__c = 'Cleanup Source ' + suffix;
        source.SourceStatus__c = 'Active';
        source.FirstSeenAt__c = System.now();
        source.LastSeenAt__c = System.now();
        source.LastChangedAt__c = System.now();
        source.SnapshotHash__c = suffix + '.source.hash';
        source.Evidence__c = 'Cleanup source evidence.';
        source.RetainUntil__c = Date.today().addDays(365);
        return source;
    }

    private static Integer countScansByCorrelationIds(
        Set<String> correlationIds
    ) {
        return [
            SELECT COUNT()
            FROM Security_Scan__c
            WHERE CorrelationId__c IN :correlationIds
        ];
    }

    private static void assertRuntimeCompletedCap(
        Security_Source_Org__c sourceOrg,
        String prefix,
        String classification,
        String evidenceDetailLevel,
        Integer configuredRetentionMaximum,
        Integer expectedCap
    ) {
        List<Security_Scan__c> scans = insertCompletedScansAtMonthlyIntervals(
            prefix,
            sourceOrg,
            expectedCap + 2
        );
        SecurityScanRetentionCleanupService.RuntimeRetentionOutcome outcome = SecurityScanRetentionCleanupService.enforceV1CompletedScanCapAfterCompletion(
            scans[0].Id,
            classification,
            evidenceDetailLevel,
            configuredRetentionMaximum
        );

        System.assertEquals('Complete', outcome.state);
        System.assertEquals(
            configuredRetentionMaximum,
            SecurityScanRetentionCleanupService.lastRuntimeCompletedConfiguredMaximumForTest
        );
        System.assertEquals(
            expectedCap,
            countSuccessfulScansForSource(sourceOrg.Id)
        );
        System.assertEquals(
            1,
            countScansByCorrelationIds(
                new Set<String>{ scans[0].CorrelationId__c }
            ),
            'The just-completed tree must remain inside the applied cap.'
        );
    }

    private static Integer countSuccessfulScansForSource(Id sourceOrgId) {
        return [
            SELECT COUNT()
            FROM Security_Scan__c
            WHERE
                Source_Org__c = :sourceOrgId
                AND ScanStatus__c IN ('Completed', 'Completed With Warnings')
        ];
    }

    private static Integer countFailedScansForSource(Id sourceOrgId) {
        return [
            SELECT COUNT()
            FROM Security_Scan__c
            WHERE Source_Org__c = :sourceOrgId AND ScanStatus__c = 'Failed'
        ];
    }

    private static Integer countLegacySuccessfulScans(
        String sourceOrgExternalId
    ) {
        return [
            SELECT COUNT()
            FROM Security_Scan__c
            WHERE
                Source_Org__c = NULL
                AND SourceOrgId__c = :sourceOrgExternalId
                AND ScanStatus__c IN ('Completed', 'Completed With Warnings')
        ];
    }

    private static Integer countLegacyFailedScans(String sourceOrgExternalId) {
        return [
            SELECT COUNT()
            FROM Security_Scan__c
            WHERE
                Source_Org__c = NULL
                AND SourceOrgId__c = :sourceOrgExternalId
                AND ScanStatus__c IN ('Failed', 'Error')
        ];
    }

    private static void assertCompleteChildTreeRemains(
        Set<Id> scanIds,
        Integer expectedRowsPerObject
    ) {
        System.assertEquals(
            expectedRowsPerObject,
            countChildRows('Security_Scan_Detail__c', scanIds)
        );
        System.assertEquals(
            expectedRowsPerObject,
            countChildRows('Security_Metric__c', scanIds)
        );
        System.assertEquals(
            expectedRowsPerObject,
            countChildRows('Security_Finding__c', scanIds)
        );
        System.assertEquals(
            expectedRowsPerObject,
            countChildRows('Security_Asset_Snapshot__c', scanIds)
        );
        System.assertEquals(
            expectedRowsPerObject,
            countChildRows('Security_Asset_Usage__c', scanIds)
        );
    }

    private static Set<String> getCorrelationIds(List<Security_Scan__c> scans) {
        Set<String> correlationIds = new Set<String>();

        for (Security_Scan__c scan : scans) {
            correlationIds.add(scan.CorrelationId__c);
        }

        return correlationIds;
    }

    private static Integer countChildRows(
        String objectApiName,
        Set<Id> scanIds
    ) {
        if (scanIds.isEmpty()) {
            return 0;
        }

        List<AggregateResult> results = Database.query(
            'SELECT COUNT(Id) rowCount ' +
                'FROM ' +
                objectApiName +
                ' ' +
                'WHERE SecurityScan__c IN :scanIds'
        );

        if (results.isEmpty()) {
            return 0;
        }

        return Integer.valueOf(String.valueOf(results[0].get('rowCount')));
    }

    private static Integer countAssetsByKeys(Set<String> assetKeys) {
        return [
            SELECT COUNT()
            FROM Security_Asset__c
            WHERE AssetKey__c IN :assetKeys
        ];
    }

    private static Integer countAssetSourcesByKeys(
        Set<String> assetSourceKeys
    ) {
        return [
            SELECT COUNT()
            FROM Security_Asset_Source__c
            WHERE AssetSourceKey__c IN :assetSourceKeys
        ];
    }

    private static Integer countAggressiveRetentionBatchJobs() {
        return [
            SELECT COUNT()
            FROM AsyncApexJob
            WHERE ApexClass.Name = 'SecurityScanAggressiveRetentionBatch'
        ];
    }

    private static Boolean hasWarning(
        SecurityScanRetentionCleanupService.CleanupResult result,
        String expectedSnippet
    ) {
        for (String warningMessage : result.warnings) {
            if (
                warningMessage != null &&
                warningMessage.contains(expectedSnippet)
            ) {
                return true;
            }
        }

        return false;
    }

    private static Boolean hasWarning(
        SecurityScanRetentionCleanupService.RetentionPreviewResult result,
        String expectedSnippet
    ) {
        for (String warningMessage : result.warnings) {
            if (
                warningMessage != null &&
                warningMessage.contains(expectedSnippet)
            ) {
                return true;
            }
        }

        return false;
    }

    private static Boolean candidateIncludes(
        SecurityScanRetentionCleanupService.CleanupResult result,
        Id scanId
    ) {
        for (
            SecurityScanRetentionCleanupService.CleanupCandidate candidate : result.candidates
        ) {
            if (candidate.scanId == scanId) {
                return true;
            }
        }

        return false;
    }

    private static Boolean candidateIncludes(
        SecurityScanRetentionCleanupService.RetentionPreviewResult result,
        Id scanId
    ) {
        for (
            SecurityScanRetentionCleanupService.CandidateScanResult candidate : result.candidateScans
        ) {
            if (candidate.scanId == scanId) {
                return true;
            }
        }

        return false;
    }

    private static Boolean retainedIncludes(
        SecurityScanRetentionCleanupService.RetentionPreviewResult result,
        Id scanId
    ) {
        for (
            SecurityScanRetentionCleanupService.RetainedScanResult retainedScan : result.retainedScans
        ) {
            if (retainedScan.scanId == scanId) {
                return true;
            }
        }

        return false;
    }

    private static Boolean retainedHasReason(
        SecurityScanRetentionCleanupService.RetentionPreviewResult result,
        Id scanId,
        String expectedReason
    ) {
        for (
            SecurityScanRetentionCleanupService.RetainedScanResult retainedScan : result.retainedScans
        ) {
            if (
                retainedScan.scanId == scanId &&
                retainedScan.reason == expectedReason
            ) {
                return true;
            }
        }

        return false;
    }

    private static Set<Id> getCandidateScanIds(
        SecurityScanRetentionCleanupService.RetentionPreviewResult result
    ) {
        Set<Id> candidateScanIds = new Set<Id>();

        for (
            SecurityScanRetentionCleanupService.CandidateScanResult candidate : result.candidateScans
        ) {
            candidateScanIds.add(candidate.scanId);
        }

        return candidateScanIds;
    }

    private static Boolean candidateHasReason(
        SecurityScanRetentionCleanupService.RetentionPreviewResult result,
        Id scanId,
        String expectedReason
    ) {
        for (
            SecurityScanRetentionCleanupService.CandidateScanResult candidate : result.candidateScans
        ) {
            if (
                candidate.scanId == scanId &&
                candidate.reason == expectedReason
            ) {
                return true;
            }
        }

        return false;
    }

    private static Boolean candidateHasReason(
        SecurityScanRetentionCleanupService.CleanupResult result,
        Id scanId,
        String expectedReason
    ) {
        for (
            SecurityScanRetentionCleanupService.CleanupCandidate candidate : result.candidates
        ) {
            if (
                candidate.scanId == scanId &&
                candidate.preservationReason == expectedReason
            ) {
                return true;
            }
        }

        return false;
    }

    private static Boolean hasCandidateReason(
        SecurityScanRetentionCleanupService.CleanupResult result,
        String expectedReason
    ) {
        for (
            SecurityScanRetentionCleanupService.CleanupCandidate candidate : result.candidates
        ) {
            if (candidate.preservationReason == expectedReason) {
                return true;
            }
        }

        return false;
    }

    private static Boolean isTerminalStatus(String status) {
        return new Set<String>{
                'Completed',
                'Completed With Warnings',
                'Failed',
                'Error'
            }
            .contains(status);
    }

    private static StubAggressiveRetentionPolicyContextProvider useAggressivePolicy(
        String orgClassification,
        String evidenceDetailLevel
    ) {
        StubAggressiveRetentionPolicyContextProvider provider = new StubAggressiveRetentionPolicyContextProvider(
            orgClassification,
            evidenceDetailLevel
        );
        SecurityScanRetentionCleanupService.aggressiveRetentionPolicyContextProvider = provider;
        return provider;
    }

    private class StubAggressiveRetentionPolicyContextProvider extends SecurityScanRetentionCleanupService.AggressiveRetentionPolicyContextProvider {
        private String orgClassification;
        private String evidenceDetailLevel;
        private Integer loadCount = 0;

        StubAggressiveRetentionPolicyContextProvider(
            String orgClassification,
            String evidenceDetailLevel
        ) {
            this.orgClassification = orgClassification;
            this.evidenceDetailLevel = evidenceDetailLevel;
        }

        protected override SecurityScanRetentionCleanupService.AggressiveRetentionPolicyContext loadPolicyContext() {
            loadCount++;
            return new SecurityScanRetentionCleanupService.AggressiveRetentionPolicyContext(
                orgClassification,
                evidenceDetailLevel
            );
        }
    }

    private class ThrowingAggressiveRetentionPolicyContextProvider extends SecurityScanRetentionCleanupService.AggressiveRetentionPolicyContextProvider {
        protected override SecurityScanRetentionCleanupService.AggressiveRetentionPolicyContext loadPolicyContext() {
            throw new RetentionPolicyContextProviderException(
                'Raw provider failure detail must not leave the service.'
            );
        }
    }

    private class RetentionPolicyContextProviderException extends Exception {
    }

    private class StubSettingsProvider extends SecurityObservatorySettingsService.SettingsProvider {
        private Security_Observatory_Setting__mdt settingRecord;
        private Boolean production;

        StubSettingsProvider(
            Security_Observatory_Setting__mdt settingRecord,
            Boolean production
        ) {
            this.settingRecord = settingRecord;
            this.production = production;
        }

        protected override Security_Observatory_Setting__mdt getDefaultActiveSetting() {
            return settingRecord;
        }

        protected override Security_Observatory_Setting__mdt getDefaultSetting() {
            return settingRecord;
        }

        protected override Security_Observatory_Setting__mdt getDefaultSettingForAdminView() {
            return settingRecord;
        }

        protected override Boolean isProduction() {
            return production;
        }
    }

    private class ThrowingSettingsProvider extends SecurityObservatorySettingsService.SettingsProvider {
        protected override Security_Observatory_Setting__mdt getDefaultSetting() {
            throw new RetentionSettingsProviderException(
                'Settings provider unavailable for test.'
            );
        }

        protected override Boolean isProduction() {
            throw new RetentionSettingsProviderException(
                'Settings provider unavailable for test.'
            );
        }
    }

    private class RetentionSettingsProviderException extends Exception {
    }

    private static Security_Observatory_Setting__mdt buildSetting(
        Decimal retentionCompletedScans,
        Decimal maxRetentionCompletedScans,
        Boolean preserveMonthlyBaseline,
        String scanCadence,
        String exposureLevel,
        Boolean allowEverythingInProduction,
        Boolean isActive
    ) {
        Security_Observatory_Setting__mdt settingRecord = new Security_Observatory_Setting__mdt();
        settingRecord.RetentionCompletedScans__c = retentionCompletedScans;
        settingRecord.MaxRetentionCompletedScans__c = maxRetentionCompletedScans;
        settingRecord.PreserveMonthlyBaseline__c = preserveMonthlyBaseline;
        settingRecord.ScanCadence__c = scanCadence;
        settingRecord.ExposureLevel__c = exposureLevel;
        settingRecord.AllowEverythingInProduction__c = allowEverythingInProduction;
        settingRecord.IsActive__c = isActive;
        return settingRecord;
    }

    private static Datetime newGmt(
        Integer year,
        Integer month,
        Integer day,
        Integer hour,
        Integer minute
    ) {
        return Datetime.newInstanceGmt(year, month, day, hour, minute, 0);
    }
}
