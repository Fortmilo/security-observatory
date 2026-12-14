@IsTest
private class SecurityScanRetentionBaselineServiceTest {
    @IsTest
    static void refreshBaselinesMarksLatestDailyWeeklyAndMonthlyForOneSourceOrg() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'baseadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Retention Local Org',
                true
            );
            Security_Source_Org__c otherSourceOrg = createSourceOrg(
                'ORG_TEST_0010',
                'Retention Other Org',
                false
            );

            Security_Scan__c latestScan = createScan(
                'RET-LATEST',
                localSourceOrg,
                newGmt(2026, 5, 20, 12, 0),
                'Completed'
            );
            Security_Scan__c sameDayEarlier = createScan(
                'RET-SAME-DAY-EARLY',
                localSourceOrg,
                newGmt(2026, 5, 20, 8, 0),
                'Completed'
            );
            Security_Scan__c dailyWinner = createScan(
                'RET-DAILY-WINNER',
                localSourceOrg,
                newGmt(2026, 5, 19, 18, 0),
                'Completed'
            );
            Security_Scan__c sameDayOlder = createScan(
                'RET-SAME-DAY-OLDER',
                localSourceOrg,
                newGmt(2026, 5, 19, 6, 0),
                'Completed'
            );
            Security_Scan__c weeklyWinner = createScan(
                'RET-WEEKLY-WINNER',
                localSourceOrg,
                newGmt(2026, 5, 12, 18, 0),
                'Completed'
            );
            Security_Scan__c sameWeekOlder = createScan(
                'RET-SAME-WEEK-OLDER',
                localSourceOrg,
                newGmt(2026, 5, 11, 7, 0),
                'Completed'
            );
            Security_Scan__c monthlyWinner = createScan(
                'RET-MONTHLY-WINNER',
                localSourceOrg,
                newGmt(2026, 4, 30, 18, 0),
                'Completed'
            );
            Security_Scan__c sameMonthOlder = createScan(
                'RET-SAME-MONTH-OLDER',
                localSourceOrg,
                newGmt(2026, 4, 29, 7, 0),
                'Completed'
            );
            Security_Scan__c failedScan = createScan(
                'RET-FAILED',
                localSourceOrg,
                newGmt(2026, 5, 21, 9, 0),
                'Failed'
            );
            Security_Scan__c runningScan = createScan(
                'RET-RUNNING',
                localSourceOrg,
                newGmt(2026, 5, 21, 10, 0),
                'Running'
            );
            Security_Scan__c otherOrgScan = createScan(
                'RET-OTHER-ORG',
                otherSourceOrg,
                newGmt(2026, 5, 20, 14, 0),
                'Completed'
            );

            Test.startTest();
            SecurityScanRetentionBaselineService.BaselinePreview preview = SecurityScanRetentionBaselineService.refreshBaselines(
                localSourceOrg.Id
            );
            Test.stopTest();

            System.assertEquals(localSourceOrg.Id, preview.sourceOrgId);
            System.assertEquals(8, preview.scannedCount);
            System.assertEquals(6, preview.preservedCount);
            System.assertEquals(1, preview.latestCount);
            System.assertEquals(3, preview.dailyCount);
            System.assertEquals(1, preview.weeklyCount);
            System.assertEquals(1, preview.monthlyCount);
            System.assertEquals(false, preview.truncatedInput);
            System.assertEquals(6, preview.candidates.size());
            System.assertEquals(latestScan.Id, preview.candidates[0].scanId);

            Map<String, Security_Scan__c> scansByCorrelationId = queryScansByCorrelationIds(
                new Set<String>{
                    'RET-LATEST',
                    'RET-SAME-DAY-EARLY',
                    'RET-DAILY-WINNER',
                    'RET-SAME-DAY-OLDER',
                    'RET-WEEKLY-WINNER',
                    'RET-SAME-WEEK-OLDER',
                    'RET-MONTHLY-WINNER',
                    'RET-SAME-MONTH-OLDER',
                    'RET-FAILED',
                    'RET-RUNNING',
                    'RET-OTHER-ORG'
                }
            );

            assertAutomaticBaseline(
                scansByCorrelationId.get('RET-LATEST'),
                'Latest Successful',
                'latest'
            );
            assertAutomaticBaseline(
                scansByCorrelationId.get('RET-DAILY-WINNER'),
                'Daily',
                '2026-05-19'
            );
            assertAutomaticBaseline(
                scansByCorrelationId.get('RET-WEEKLY-WINNER'),
                'Weekly',
                '2026-W20'
            );
            assertAutomaticBaseline(
                scansByCorrelationId.get('RET-MONTHLY-WINNER'),
                'Monthly',
                '2026-04'
            );
            assertAutomaticBaseline(
                scansByCorrelationId.get('RET-SAME-WEEK-OLDER'),
                'Daily',
                '2026-05-11'
            );
            assertAutomaticBaseline(
                scansByCorrelationId.get('RET-SAME-MONTH-OLDER'),
                'Daily',
                '2026-04-29'
            );

            assertNotPreserved(scansByCorrelationId.get('RET-SAME-DAY-EARLY'));
            assertNotPreserved(scansByCorrelationId.get('RET-SAME-DAY-OLDER'));
            assertNotPreserved(scansByCorrelationId.get('RET-FAILED'));
            assertNotPreserved(scansByCorrelationId.get('RET-RUNNING'));
            assertNotPreserved(scansByCorrelationId.get('RET-OTHER-ORG'));
        }
    }

    @IsTest
    static void refreshBaselinesPreservesManualMarkersAndSkipsNoopDml() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'baseadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Retention Manual Org',
                true
            );

            Security_Scan__c manualScan = createScan(
                'RET-MANUAL',
                localSourceOrg,
                newGmt(2026, 3, 15, 9, 0),
                'Completed'
            );
            Datetime manualMarkedAt = newGmt(2026, 3, 16, 10, 30);
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Scan__c(
                    Id = manualScan.Id,
                    Preserve_From_Retention__c = true,
                    Retention_Baseline_Type__c = 'Manual',
                    Retention_Baseline_Key__c = 'manual-q1',
                    Retention_Baseline_At__c = manualMarkedAt,
                    Retention_Baseline_Reason__c = 'Keep a manual quarterly baseline.'
                )
            );

            Security_Scan__c manualNeedsRepair = createScan(
                'RET-MANUAL-REPAIR',
                localSourceOrg,
                newGmt(2026, 2, 15, 9, 0),
                'Completed'
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Scan__c(
                    Id = manualNeedsRepair.Id,
                    Preserve_From_Retention__c = false,
                    Retention_Baseline_Type__c = 'Manual',
                    Retention_Baseline_Key__c = 'manual-repair',
                    Retention_Baseline_At__c = manualMarkedAt,
                    Retention_Baseline_Reason__c = 'Manual marker should be repaired.'
                )
            );

            Security_Scan__c staleAutomaticScan = createScan(
                'RET-STALE-AUTO',
                localSourceOrg,
                newGmt(2026, 5, 20, 6, 0),
                'Completed'
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Scan__c(
                    Id = staleAutomaticScan.Id,
                    Preserve_From_Retention__c = true,
                    Retention_Baseline_Type__c = 'Daily',
                    Retention_Baseline_Key__c = 'stale-day',
                    Retention_Baseline_At__c = manualMarkedAt,
                    Retention_Baseline_Reason__c = 'Stale automatic marker should clear.'
                )
            );

            createScan(
                'RET-MANUAL-LATEST',
                localSourceOrg,
                newGmt(2026, 5, 20, 12, 0),
                'Completed'
            );

            SecurityScanRetentionBaselineService.refreshBaselines(
                localSourceOrg.Id
            );

            Security_Scan__c refreshedManual = queryScanByCorrelationId(
                'RET-MANUAL'
            );
            Security_Scan__c repairedManual = queryScanByCorrelationId(
                'RET-MANUAL-REPAIR'
            );
            Security_Scan__c clearedAutomatic = queryScanByCorrelationId(
                'RET-STALE-AUTO'
            );
            Security_Scan__c latestScan = queryScanByCorrelationId(
                'RET-MANUAL-LATEST'
            );

            System.assertEquals(
                true,
                refreshedManual.Preserve_From_Retention__c
            );
            System.assertEquals(
                'Manual',
                refreshedManual.Retention_Baseline_Type__c
            );
            System.assertEquals(
                'manual-q1',
                refreshedManual.Retention_Baseline_Key__c
            );
            System.assertEquals(
                manualMarkedAt,
                refreshedManual.Retention_Baseline_At__c
            );
            System.assertEquals(
                'Keep a manual quarterly baseline.',
                refreshedManual.Retention_Baseline_Reason__c
            );
            System.assertEquals(
                true,
                repairedManual.Preserve_From_Retention__c
            );
            System.assertEquals(
                'Manual',
                repairedManual.Retention_Baseline_Type__c
            );
            System.assertEquals(
                'manual-repair',
                repairedManual.Retention_Baseline_Key__c
            );
            System.assertEquals(
                manualMarkedAt,
                repairedManual.Retention_Baseline_At__c
            );
            System.assertEquals(
                'Manual marker should be repaired.',
                repairedManual.Retention_Baseline_Reason__c
            );
            assertNotPreserved(clearedAutomatic);
            assertAutomaticBaseline(latestScan, 'Latest Successful', 'latest');

            Test.startTest();
            SecurityScanRetentionBaselineService.refreshBaselines(
                localSourceOrg.Id
            );
            Integer dmlRows = Limits.getDmlRows();
            Test.stopTest();

            System.assertEquals(0, dmlRows);
        }
    }

    @IsTest
    static void previewBaselinesHandlesNullAndMissingSourceScopesSafely() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'baseadm'
        );

        System.runAs(adminUser) {
            SecurityScanRetentionBaselineService.BaselinePreview localEmptyPreview = SecurityScanRetentionBaselineService.previewBaselines(
                null
            );

            System.assertNotEquals(null, localEmptyPreview.sourceOrgId);
            System.assertEquals(0, localEmptyPreview.scannedCount);
            System.assertEquals(0, localEmptyPreview.preservedCount);
            System.assertEquals(0, localEmptyPreview.candidates.size());
            System.assertEquals(false, localEmptyPreview.truncatedInput);

            Security_Source_Org__c deletedSourceOrg = createSourceOrg(
                'ORG_TEST_0011',
                'Deleted Retention Org',
                false
            );
            Id deletedSourceOrgId = deletedSourceOrg.Id;
            SecurityObservatoryTestAccess.deleteRecord(deletedSourceOrg);

            Test.startTest();
            SecurityScanRetentionBaselineService.BaselinePreview missingPreview = SecurityScanRetentionBaselineService.previewBaselines(
                deletedSourceOrgId
            );
            Integer dmlRows = Limits.getDmlRows();
            Test.stopTest();

            System.assertEquals(deletedSourceOrgId, missingPreview.sourceOrgId);
            System.assertEquals(0, missingPreview.scannedCount);
            System.assertEquals(0, missingPreview.preservedCount);
            System.assertEquals(0, missingPreview.candidates.size());
            System.assertEquals(false, missingPreview.truncatedInput);
            System.assertEquals(0, dmlRows);
        }
    }

    @IsTest
    static void previewBaselinesUsesSafeFallbackMomentsWhenScanTimestampsAreSparse() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'baseadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Retention Sparse Moment Org',
                true
            );
            Datetime completedOnlyMoment = newGmt(2026, 6, 3, 12, 0);
            Security_Scan__c completedOnlyScan = createScanWithMoments(
                'RET-COMPLETED-ONLY',
                localSourceOrg,
                Date.newInstance(2026, 6, 3),
                null,
                completedOnlyMoment,
                'Completed'
            );
            createScanWithMoments(
                'RET-STARTED-ONLY',
                localSourceOrg,
                Date.newInstance(2026, 6, 2),
                newGmt(2026, 6, 2, 10, 0),
                null,
                'Completed'
            );
            createScanWithMoments(
                'RET-CREATED-ONLY',
                localSourceOrg,
                Date.today(),
                null,
                null,
                'Completed'
            );

            Test.startTest();
            SecurityScanRetentionBaselineService.BaselinePreview preview = SecurityScanRetentionBaselineService.previewBaselines(
                localSourceOrg.Id
            );
            Integer dmlRows = Limits.getDmlRows();
            Test.stopTest();

            System.assertEquals(3, preview.scannedCount);
            System.assert(preview.preservedCount > 0);
            System.assertEquals(false, preview.truncatedInput);
            System.assertEquals(0, dmlRows);
            System.assertEquals(
                completedOnlyMoment,
                findCandidate(preview, completedOnlyScan.Id).scanStartedAt
            );
        }
    }

    @IsTest
    static void previewBaselinesReportsTruncatedInputWhenNullMomentRowsHitScanLimit() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'baseadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Retention Null Limit Org',
                true
            );
            List<Security_Scan__c> scansToInsert = new List<Security_Scan__c>();

            for (Integer index = 0; index < 1000; index++) {
                scansToInsert.add(
                    buildScanWithMoments(
                        'RET-NULL-LIMIT-' + index,
                        localSourceOrg,
                        Date.today().addDays(-index),
                        null,
                        null,
                        'Completed'
                    )
                );
            }

            Database.insert(scansToInsert, AccessLevel.SYSTEM_MODE);

            Test.startTest();
            SecurityScanRetentionBaselineService.BaselinePreview preview = SecurityScanRetentionBaselineService.previewBaselines(
                localSourceOrg.Id
            );
            Integer dmlRows = Limits.getDmlRows();
            Test.stopTest();

            System.assertEquals(1000, preview.scannedCount);
            System.assertEquals(true, preview.truncatedInput);
            System.assert(preview.candidates.size() <= 200);
            System.assertEquals(0, dmlRows);
        }
    }

    @IsTest
    static void previewBaselinesPerformsNoDmlAndReportsBoundedInput() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'baseadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Retention Bounds Org',
                true
            );
            List<Security_Scan__c> scansToInsert = new List<Security_Scan__c>();
            Datetime baseMoment = newGmt(2026, 5, 20, 12, 0);

            for (Integer index = 0; index < 1001; index++) {
                Datetime completedAt = baseMoment.addDays(-index);
                scansToInsert.add(
                    buildScan(
                        'RET-BOUND-' + index,
                        localSourceOrg,
                        completedAt,
                        'Completed'
                    )
                );
            }

            Database.insert(scansToInsert, AccessLevel.SYSTEM_MODE);

            Test.startTest();
            SecurityScanRetentionBaselineService.BaselinePreview preview = SecurityScanRetentionBaselineService.previewBaselines(
                localSourceOrg.Id
            );
            Integer dmlRows = Limits.getDmlRows();
            Test.stopTest();

            System.assertEquals(0, dmlRows);
            System.assertEquals(1000, preview.scannedCount);
            System.assertEquals(true, preview.truncatedInput);
            System.assert(preview.preservedCount > preview.candidates.size());
            System.assertEquals(200, preview.candidates.size());
        }
    }

    @IsTest
    static void refreshLocalBaselinesFallsBackToLegacyScansWhenSourceAwareRowsAreMissing() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'baseadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Retention Legacy Org',
                true
            );

            Security_Scan__c legacyPrevious = createLegacyScan(
                'RET-LEGACY-PREVIOUS',
                UserInfo.getOrganizationId(),
                newGmt(2026, 5, 19, 10, 0),
                'Completed'
            );
            Security_Scan__c legacyLatest = createLegacyScan(
                'RET-LEGACY-LATEST',
                UserInfo.getOrganizationId(),
                newGmt(2026, 5, 20, 11, 0),
                'Completed'
            );
            createLegacyScan(
                'RET-LEGACY-OTHER-ORG',
                'ORG_TEST_0012',
                newGmt(2026, 5, 20, 9, 0),
                'Completed'
            );

            Test.startTest();
            SecurityScanRetentionBaselineService.BaselinePreview preview = SecurityScanRetentionBaselineService.refreshLocalBaselines();
            Test.stopTest();

            System.assertEquals(localSourceOrg.Id, preview.sourceOrgId);
            System.assertEquals(2, preview.scannedCount);
            System.assertEquals(2, preview.preservedCount);
            System.assertEquals(1, preview.latestCount);
            System.assertEquals(1, preview.dailyCount);

            Map<String, Security_Scan__c> scansByCorrelationId = queryScansByCorrelationIds(
                new Set<String>{
                    'RET-LEGACY-PREVIOUS',
                    'RET-LEGACY-LATEST',
                    'RET-LEGACY-OTHER-ORG'
                }
            );

            assertAutomaticBaseline(
                scansByCorrelationId.get('RET-LEGACY-LATEST'),
                'Latest Successful',
                'latest'
            );
            assertAutomaticBaseline(
                scansByCorrelationId.get('RET-LEGACY-PREVIOUS'),
                'Daily',
                '2026-05-19'
            );
            assertNotPreserved(
                scansByCorrelationId.get('RET-LEGACY-OTHER-ORG')
            );
            System.assertEquals(null, legacyPrevious.Source_Org__c);
            System.assertEquals(null, legacyLatest.Source_Org__c);
        }
    }

    private static void assertAutomaticBaseline(
        Security_Scan__c scan,
        String expectedType,
        String expectedKey
    ) {
        System.assertNotEquals(null, scan);
        System.assertEquals(true, scan.Preserve_From_Retention__c);
        System.assertEquals(expectedType, scan.Retention_Baseline_Type__c);
        System.assertEquals(expectedKey, scan.Retention_Baseline_Key__c);
        System.assertNotEquals(null, scan.Retention_Baseline_At__c);
        System.assert(!String.isBlank(scan.Retention_Baseline_Reason__c));
    }

    private static void assertNotPreserved(Security_Scan__c scan) {
        System.assertNotEquals(null, scan);
        System.assert(scan.Preserve_From_Retention__c != true);
        System.assertEquals(null, scan.Retention_Baseline_Type__c);
        System.assertEquals(null, scan.Retention_Baseline_Key__c);
        System.assertEquals(null, scan.Retention_Baseline_At__c);
        System.assertEquals(null, scan.Retention_Baseline_Reason__c);
    }

    private static SecurityScanRetentionBaselineService.BaselineCandidate findCandidate(
        SecurityScanRetentionBaselineService.BaselinePreview preview,
        Id scanId
    ) {
        for (
            SecurityScanRetentionBaselineService.BaselineCandidate candidate : preview.candidates
        ) {
            if (candidate.scanId == scanId) {
                return candidate;
            }
        }

        System.assert(
            false,
            'Expected preview candidate for scan ' + String.valueOf(scanId)
        );
        return null;
    }

    private static Map<String, Security_Scan__c> queryScansByCorrelationIds(
        Set<String> correlationIds
    ) {
        Map<String, Security_Scan__c> scansByCorrelationId = new Map<String, Security_Scan__c>();

        for (Security_Scan__c scan : [
            SELECT
                Id,
                CorrelationId__c,
                Preserve_From_Retention__c,
                Retention_Baseline_Type__c,
                Retention_Baseline_Key__c,
                Retention_Baseline_At__c,
                Retention_Baseline_Reason__c
            FROM Security_Scan__c
            WHERE CorrelationId__c IN :correlationIds
        ]) {
            scansByCorrelationId.put(scan.CorrelationId__c, scan);
        }

        return scansByCorrelationId;
    }

    private static Security_Scan__c queryScanByCorrelationId(
        String correlationId
    ) {
        return [
            SELECT
                Id,
                CorrelationId__c,
                Preserve_From_Retention__c,
                Retention_Baseline_Type__c,
                Retention_Baseline_Key__c,
                Retention_Baseline_At__c,
                Retention_Baseline_Reason__c
            FROM Security_Scan__c
            WHERE CorrelationId__c = :correlationId
            LIMIT 1
        ];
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
        return SecurityObservatoryTestAccess.createSourceOrg(
            orgId,
            name,
            isLocal
        );
    }

    private static Security_Scan__c createScan(
        String correlationId,
        Security_Source_Org__c sourceOrg,
        Datetime completedAt,
        String status
    ) {
        Security_Scan__c scan = buildScan(
            correlationId,
            sourceOrg,
            completedAt,
            status
        );
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static Security_Scan__c buildScan(
        String correlationId,
        Security_Source_Org__c sourceOrg,
        Datetime completedAt,
        String status
    ) {
        return buildScanWithMoments(
            correlationId,
            sourceOrg,
            completedAt.dateGmt(),
            completedAt.addMinutes(-5),
            completedAt,
            status
        );
    }

    private static Security_Scan__c createScanWithMoments(
        String correlationId,
        Security_Source_Org__c sourceOrg,
        Date scanDate,
        Datetime startedAt,
        Datetime completedAt,
        String status
    ) {
        Security_Scan__c scan = buildScanWithMoments(
            correlationId,
            sourceOrg,
            scanDate,
            startedAt,
            completedAt,
            status
        );
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static Security_Scan__c buildScanWithMoments(
        String correlationId,
        Security_Source_Org__c sourceOrg,
        Date scanDate,
        Datetime startedAt,
        Datetime completedAt,
        String status
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = scanDate == null ? Date.today() : scanDate;
        scan.ScanStatus__c = status;
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = startedAt;
        scan.CompletedAt__c = completedAt;
        scan.DurationMilliseconds__c = 1000;
        scan.TotalFindings__c = 0;
        scan.ErrorCount__c = status == 'Failed' ? 1 : 0;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.Source_Org__c = sourceOrg == null ? null : sourceOrg.Id;
        scan.SourceOrgId__c = sourceOrg == null
            ? UserInfo.getOrganizationId()
            : sourceOrg.Org_Id__c;
        scan.SourceOrgName__c = sourceOrg == null
            ? 'Legacy Org'
            : sourceOrg.Name;
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Retention baseline test scan.';
        scan.RetainUntil__c = scan.ScanDate__c.addDays(365);
        return scan;
    }

    private static Security_Scan__c createLegacyScan(
        String correlationId,
        String sourceOrgId,
        Datetime completedAt,
        String status
    ) {
        Security_Scan__c scan = buildScan(
            correlationId,
            null,
            completedAt,
            status
        );
        scan.SourceOrgId__c = sourceOrgId;
        scan.SourceOrgName__c = 'Legacy Org';
        SecurityObservatoryTestAccess.insertScan(scan);

        Security_Scan__c legacyScan = new Security_Scan__c(Id = scan.Id);
        legacyScan.put('Source_Org__c', null);
        SecurityObservatoryTestAccess.updateRecord(legacyScan);
        scan.Source_Org__c = null;

        return scan;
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
