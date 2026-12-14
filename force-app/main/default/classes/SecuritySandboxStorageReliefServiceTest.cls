@IsTest
private class SecuritySandboxStorageReliefServiceTest {
    @IsTest
    static void previewLocalStorageReliefUsesEmergencyPlanWhenRetentionHasNoCandidates() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'storadm'
        );

        System.runAs(adminUser) {
            SecuritySandboxStorageReliefService.sandboxOverride = true;
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Storage Relief Preview Org'
            );

            Security_Scan__c oldestRecent = createScan(
                'REL-PREVIEW-OLD',
                localSourceOrg,
                'Completed',
                5,
                3
            );
            Security_Scan__c middleRecent = createScan(
                'REL-PREVIEW-MID',
                localSourceOrg,
                'Completed',
                5,
                2
            );
            Security_Scan__c latestRecent = createScan(
                'REL-PREVIEW-LATEST',
                localSourceOrg,
                'Completed',
                5,
                1
            );

            createDetails(oldestRecent.Id, 'rel.preview.old', 2);
            createDetails(middleRecent.Id, 'rel.preview.mid', 2);
            createDetails(latestRecent.Id, 'rel.preview.latest', 1);

            Test.startTest();
            SecuritySandboxStorageReliefService.StorageReliefResult result = SecuritySandboxStorageReliefService.previewLocalStorageRelief(
                30,
                100,
                10,
                20000
            );
            Test.stopTest();

            System.assertEquals(true, result.previewOnly);
            System.assertEquals(0, result.retentionCleanup.scanDeleteCount);
            System.assertEquals(0, result.retentionCleanup.detailDeleteCount);
            System.assertEquals(3, result.beforeCounts.scanCount);
            System.assertEquals(5, result.beforeCounts.detailCount);
            System.assertEquals(3, result.afterCounts.scanCount);
            System.assertEquals(5, result.afterCounts.detailCount);
            System.assertEquals(
                2,
                result.emergencyDetailCleanup.candidateScanCount
            );
            System.assertEquals(
                2,
                result.emergencyDetailCleanup.selectedScanCount
            );
            System.assertEquals(
                4,
                result.emergencyDetailCleanup.detailDeleteCount
            );
            System.assert(
                candidateWouldDelete(
                    result.emergencyDetailCleanup,
                    oldestRecent.Id
                )
            );
            System.assert(
                candidateWouldDelete(
                    result.emergencyDetailCleanup,
                    middleRecent.Id
                )
            );
            System.assert(
                candidateHasReason(
                    result.emergencyDetailCleanup,
                    latestRecent.Id,
                    'Latest scan preserved.'
                )
            );
        }
    }

    @IsTest
    static void executeLocalStorageReliefQueuesEmergencyBatchAndPreservesLatestScan() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'storadm'
        );

        System.runAs(adminUser) {
            SecuritySandboxStorageReliefService.sandboxOverride = true;
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Storage Relief Execute Org'
            );

            Security_Scan__c oldestRecent = createScan(
                'REL-EXEC-OLD',
                localSourceOrg,
                'Completed',
                5,
                3
            );
            Security_Scan__c middleRecent = createScan(
                'REL-EXEC-MID',
                localSourceOrg,
                'Completed',
                5,
                2
            );
            Security_Scan__c latestRecent = createScan(
                'REL-EXEC-LATEST',
                localSourceOrg,
                'Completed',
                5,
                1
            );

            createDetails(oldestRecent.Id, 'rel.exec.old', 2);
            createDetails(middleRecent.Id, 'rel.exec.mid', 2);
            createDetails(latestRecent.Id, 'rel.exec.latest', 1);

            SecuritySandboxStorageReliefService.StorageReliefResult result;

            Test.startTest();
            result = SecuritySandboxStorageReliefService.executeLocalStorageRelief(
                30,
                100,
                10,
                20000
            );
            Test.stopTest();

            System.assertEquals(false, result.previewOnly);
            System.assertEquals(
                true,
                result.emergencyDetailCleanup.startedBatch
            );
            System.assertNotEquals(
                null,
                result.emergencyDetailCleanup.asyncJobId
            );
            System.assertEquals(0, countDetailsForScan(oldestRecent.Id));
            System.assertEquals(0, countDetailsForScan(middleRecent.Id));
            System.assertEquals(1, countDetailsForScan(latestRecent.Id));
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Scan__c
                    WHERE Id = :latestRecent.Id
                ]
            );
        }
    }

    @IsTest
    static void executeLocalStorageReliefRunsStandardCleanupWhenSafe() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'storadm'
        );

        System.runAs(adminUser) {
            SecuritySandboxStorageReliefService.sandboxOverride = true;
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Storage Relief Standard Org'
            );

            Security_Scan__c latestOld = createScan(
                'REL-STANDARD-LATEST',
                localSourceOrg,
                'Completed',
                80,
                1
            );
            Security_Scan__c olderOld = createScan(
                'REL-STANDARD-OLDER',
                localSourceOrg,
                'Completed',
                81,
                2
            );

            createDetails(olderOld.Id, 'rel.standard.older', 2);
            createDetails(latestOld.Id, 'rel.standard.latest', 1);

            Test.startTest();
            SecuritySandboxStorageReliefService.StorageReliefResult result = SecuritySandboxStorageReliefService.executeLocalStorageRelief(
                30,
                100,
                10,
                20000
            );
            Test.stopTest();

            System.assertEquals(true, result.standardCleanupSafeToExecute);
            System.assertEquals(1, result.retentionCleanup.scanDeleteCount);
            System.assertEquals(
                0,
                countScansByCorrelationId('REL-STANDARD-OLDER')
            );
            System.assertEquals(
                1,
                countScansByCorrelationId('REL-STANDARD-LATEST')
            );
            System.assertEquals(
                false,
                result.emergencyDetailCleanup.startedBatch
            );
            System.assertEquals(1, countDetailsForScan(latestOld.Id));
        }
    }

    @IsTest
    static void previewLocalStorageReliefNormalisesCapsAndWarnsOutsideSandbox() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'storadm'
        );

        System.runAs(adminUser) {
            SecuritySandboxStorageReliefService.sandboxOverride = false;

            Test.startTest();
            SecuritySandboxStorageReliefService.StorageReliefResult result = SecuritySandboxStorageReliefService.previewLocalStorageRelief(
                1,
                0,
                999,
                999999
            );
            Test.stopTest();

            System.assertEquals(true, result.previewOnly);
            System.assertEquals(false, result.isSandbox);
            System.assertEquals(30, result.retainDays);
            System.assertEquals(100, result.maxScans);
            System.assertEquals(50, result.maxEmergencyScans);
            System.assertEquals(50000, result.maxEmergencyDetailRows);
            System.assertEquals(0, result.beforeCounts.scanCount);
            System.assert(
                hasWarning(
                    result,
                    'Emergency detail cleanup execution is disabled outside sandbox orgs.'
                )
            );
            System.assert(
                hasEmergencyWarning(
                    result.emergencyDetailCleanup,
                    'No local scan scope was found for emergency detail cleanup.'
                )
            );
        }
    }

    @IsTest
    static void previewLocalStorageReliefCountsScopedAssetsAndSources() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'storadm'
        );

        System.runAs(adminUser) {
            SecuritySandboxStorageReliefService.sandboxOverride = true;
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Storage Relief Asset Count Org'
            );

            Security_Asset__c asset = createAsset(
                localSourceOrg,
                'rel.asset.count.asset',
                'Storage Relief Count Asset'
            );
            SecurityObservatoryTestAccess.insertRecord(
                buildAssetSource(
                    asset.Id,
                    localSourceOrg,
                    'rel.asset.count.source'
                )
            );

            Test.startTest();
            SecuritySandboxStorageReliefService.StorageReliefResult result = SecuritySandboxStorageReliefService.previewLocalStorageRelief(
                30,
                100,
                10,
                20000
            );
            Test.stopTest();

            System.assertEquals(1, result.beforeCounts.assetCount);
            System.assertEquals(1, result.beforeCounts.assetSourceCount);
            System.assertEquals(1, result.afterCounts.assetCount);
            System.assertEquals(1, result.afterCounts.assetSourceCount);
            System.assertEquals(0, result.retentionCleanup.scanDeleteCount);
            System.assertEquals(
                0,
                result.emergencyDetailCleanup.candidateScanCount
            );
        }
    }

    @IsTest
    static void previewEmergencyPlanCapsLargeScopedCandidateList() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'storadm'
        );

        System.runAs(adminUser) {
            SecuritySandboxStorageReliefService.sandboxOverride = true;
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Storage Relief Candidate Cap Org'
            );

            createScans('REL-CANDIDATE-CAP', localSourceOrg, 201, 5);

            Test.startTest();
            SecuritySandboxStorageReliefService.StorageReliefResult result = SecuritySandboxStorageReliefService.previewLocalStorageRelief(
                30,
                300,
                10,
                20000
            );
            Test.stopTest();

            System.assertEquals(201, result.beforeCounts.scanCount);
            System.assertEquals(
                200,
                result.emergencyDetailCleanup.candidates.size()
            );
            System.assert(
                hasEmergencyWarning(
                    result.emergencyDetailCleanup,
                    'Emergency candidate list was capped'
                )
            );
            System.assertEquals(
                201,
                result.emergencyDetailCleanup.preservedScanCount
            );
            System.assertEquals(
                0,
                result.emergencyDetailCleanup.candidateScanCount
            );
        }
    }

    @IsTest
    static void executeLocalStorageReliefSkipsUnsafeStandardCleanupVolume() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'storadm'
        );

        System.runAs(adminUser) {
            SecuritySandboxStorageReliefService.sandboxOverride = true;
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Storage Relief Unsafe Standard Org'
            );

            Security_Scan__c latestOld = createScan(
                'REL-UNSAFE-LATEST',
                localSourceOrg,
                'Completed',
                80,
                1
            );
            Security_Scan__c olderOld = createScan(
                'REL-UNSAFE-OLDER',
                localSourceOrg,
                'Completed',
                81,
                2
            );

            // One scan header plus 8,000 details exceeds the 8,000-row
            // synchronous delete threshold. Keep the fixture minimal so
            // evidence-field sanitisation does not dominate this limit test.
            List<Security_Scan_Detail__c> pressureDetails = new List<Security_Scan_Detail__c>();
            for (Integer index = 0; index < 8000; index++) {
                pressureDetails.add(
                    new Security_Scan_Detail__c(
                        SecurityScan__c = olderOld.Id,
                        Source_Org__c = localSourceOrg.Id,
                        ScannerFamilyKey__c = 'package_licences',
                        DetailKey__c = 'rel.unsafe.older.' + index
                    )
                );
            }
            SecurityObservatoryTestAccess.insertDetails(pressureDetails);

            Test.startTest();
            SecuritySandboxStorageReliefService.StorageReliefResult result = SecuritySandboxStorageReliefService.executeLocalStorageRelief(
                30,
                100,
                10,
                20000
            );
            Test.stopTest();

            System.assertEquals(false, result.previewOnly);
            System.assertEquals(false, result.standardCleanupSafeToExecute);
            System.assertEquals(1, result.retentionCleanup.scanDeleteCount);
            System.assertEquals(
                8000,
                result.retentionCleanup.detailDeleteCount
            );
            System.assertEquals(8000, result.beforeCounts.detailCount);
            System.assertEquals(8000, result.afterCounts.detailCount);
            System.assertEquals(
                1,
                countScansByCorrelationId('REL-UNSAFE-OLDER')
            );
            System.assertEquals(
                1,
                countScansByCorrelationId('REL-UNSAFE-LATEST')
            );
            System.assertEquals(
                false,
                result.emergencyDetailCleanup.startedBatch
            );
            System.assert(
                hasWarning(
                    result,
                    'Standard retention cleanup was previewed but not executed because the delete volume exceeds the synchronous safety threshold.'
                )
            );
            System.assert(
                hasEmergencyWarning(
                    result.emergencyDetailCleanup,
                    'Standard retention cleanup already has eligible work'
                )
            );
            System.assertEquals(0, countDetailsForScan(latestOld.Id));
        }
    }

    @IsTest
    static void previewEmergencyPlanReportsProtectedAndSkippedCandidates() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'storadm'
        );

        System.runAs(adminUser) {
            SecuritySandboxStorageReliefService.sandboxOverride = true;
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Storage Relief Protected Emergency Org'
            );

            Security_Scan__c manualBaseline = createScan(
                'REL-EMERGENCY-MANUAL',
                localSourceOrg,
                'Completed',
                5,
                5
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Scan__c(
                    Id = manualBaseline.Id,
                    Preserve_From_Retention__c = true,
                    Retention_Baseline_Type__c = 'Manual',
                    Retention_Baseline_Key__c = 'manual-emergency'
                )
            );
            Security_Scan__c runningScan = createScan(
                'REL-EMERGENCY-RUNNING',
                localSourceOrg,
                'Running',
                5,
                4
            );
            Security_Scan__c noDetailScan = createScan(
                'REL-EMERGENCY-NO-DETAIL',
                localSourceOrg,
                'Completed',
                5,
                3
            );
            Security_Scan__c oversizedCandidate = createScan(
                'REL-EMERGENCY-OVERSIZED',
                localSourceOrg,
                'Completed',
                5,
                2
            );
            Security_Scan__c latestScan = createScan(
                'REL-EMERGENCY-LATEST',
                localSourceOrg,
                'Completed',
                5,
                1
            );

            createDetails(manualBaseline.Id, 'rel.emergency.manual', 1);
            createDetails(runningScan.Id, 'rel.emergency.running', 1);
            createDetails(oversizedCandidate.Id, 'rel.emergency.oversized', 2);
            createDetails(latestScan.Id, 'rel.emergency.latest', 1);

            Test.startTest();
            SecuritySandboxStorageReliefService.StorageReliefResult result = SecuritySandboxStorageReliefService.previewLocalStorageRelief(
                30,
                100,
                10,
                1
            );
            Test.stopTest();

            System.assertEquals(
                1,
                result.emergencyDetailCleanup.candidateScanCount
            );
            System.assertEquals(
                0,
                result.emergencyDetailCleanup.selectedScanCount
            );
            System.assertEquals(
                1,
                result.emergencyDetailCleanup.skippedScanCount
            );
            System.assertEquals(
                4,
                result.emergencyDetailCleanup.preservedScanCount
            );
            System.assert(
                hasEmergencyWarning(
                    result.emergencyDetailCleanup,
                    'Emergency detail cleanup found eligible scans but none fit within the current safety caps.'
                )
            );
            System.assert(
                candidateHasReason(
                    result.emergencyDetailCleanup,
                    manualBaseline.Id,
                    'Manual baseline preserved.'
                )
            );
            System.assert(
                candidateHasReason(
                    result.emergencyDetailCleanup,
                    runningScan.Id,
                    'Scan status is not terminal and is preserved by default.'
                )
            );
            System.assert(
                candidateHasReason(
                    result.emergencyDetailCleanup,
                    noDetailScan.Id,
                    'No detail rows remain for this scan.'
                )
            );
            System.assert(
                candidateHasReason(
                    result.emergencyDetailCleanup,
                    latestScan.Id,
                    'Latest scan preserved.'
                )
            );
            System.assert(
                !candidateWouldDelete(
                    result.emergencyDetailCleanup,
                    oversizedCandidate.Id
                )
            );
        }
    }

    @IsTest
    static void sandboxDetailCleanupBatchWithEmptyScanIdsLeavesExistingRowsIntact() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'storadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Batch Empty Scope Org'
            );
            Security_Scan__c preservedScan = createScan(
                'REL-BATCH-EMPTY',
                localSourceOrg,
                'Completed',
                5,
                1
            );

            createDetails(preservedScan.Id, 'rel.batch.empty', 2);

            Test.startTest();
            Database.executeBatch(
                new SandboxDetailCleanupBatch(new Set<Id>()),
                50
            );
            Test.stopTest();

            System.assertEquals(2, countDetailsForScan(preservedScan.Id));
        }
    }

    @IsTest
    static void sandboxDetailCleanupBatchHandlesNullScanIdsAndEmptyScopes() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'storadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Batch Null Scope Org'
            );
            Security_Scan__c preservedScan = createScan(
                'REL-BATCH-NULL',
                localSourceOrg,
                'Completed',
                5,
                1
            );

            createDetails(preservedScan.Id, 'rel.batch.null', 1);

            SandboxDetailCleanupBatch batch = new SandboxDetailCleanupBatch(
                null
            );

            Test.startTest();
            System.assertNotEquals(null, batch.start(null));
            batch.execute(null, null);
            batch.execute(null, new List<SObject>());
            batch.finish(null);
            Test.stopTest();

            System.assertEquals(1, countDetailsForScan(preservedScan.Id));
        }
    }

    @IsTest
    static void sandboxDetailCleanupBatchContinuesWhenScopeContainsDeletedRows() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'storadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Batch Failure Scope Org'
            );
            Security_Scan__c targetScan = createScan(
                'REL-BATCH-FAIL',
                localSourceOrg,
                'Completed',
                5,
                1
            );

            createDetails(targetScan.Id, 'rel.batch.fail', 2);

            List<Security_Scan_Detail__c> detailScope = [
                SELECT Id, SecurityScan__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :targetScan.Id
                ORDER BY DetailKey__c ASC
            ];
            Security_Scan_Detail__c deletedDetail = detailScope[0];
            Security_Scan_Detail__c liveDetail = detailScope[1];
            SecurityObservatoryTestAccess.deleteRecord(deletedDetail);

            SandboxDetailCleanupBatch batch = new SandboxDetailCleanupBatch(
                new Set<Id>{ targetScan.Id }
            );

            Test.startTest();
            batch.execute(null, new List<SObject>{ deletedDetail, liveDetail });
            batch.finish(null);
            Test.stopTest();

            System.assertEquals(0, countDetailsForScan(targetScan.Id));
        }
    }

    private static Security_Source_Org__c createSourceOrg(
        String orgId,
        String name
    ) {
        Security_Source_Org__c sourceOrg = new Security_Source_Org__c();
        sourceOrg.Name = name;
        sourceOrg.Org_Id__c = orgId;
        sourceOrg.Org_Alias__c = name;
        sourceOrg.Org_Type__c = 'Sandbox';
        sourceOrg.Is_Local__c = true;
        sourceOrg.Is_Active__c = true;
        sourceOrg.Last_Seen_At__c = System.now();
        return SecurityObservatoryTestAccess.createSourceOrg(orgId, name, true);
    }

    private static Security_Scan__c createScan(
        String correlationId,
        Security_Source_Org__c sourceOrg,
        String status,
        Integer ageDays,
        Integer completedMinutesAgo
    ) {
        Datetime completedAt = System.now().addMinutes(-completedMinutesAgo);
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = completedAt.date();
        scan.ScanStatus__c = status;
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = completedAt.addMinutes(-5);
        scan.CompletedAt__c = completedAt;
        scan.DurationMilliseconds__c = 1000;
        scan.TotalFindings__c = 0;
        scan.ErrorCount__c = 0;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.Source_Org__c = sourceOrg.Id;
        scan.SourceOrgId__c = sourceOrg.Org_Id__c;
        scan.SourceOrgName__c = sourceOrg.Name;
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Storage relief test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        Test.setCreatedDate(
            scan.Id,
            System.now().addDays(-ageDays).addMinutes(-completedMinutesAgo)
        );
        return scan;
    }

    private static List<Security_Scan__c> createScans(
        String prefix,
        Security_Source_Org__c sourceOrg,
        Integer count,
        Integer ageDays
    ) {
        List<Security_Scan__c> scans = new List<Security_Scan__c>();
        Datetime nowValue = System.now();

        for (Integer index = 0; index < count; index++) {
            Datetime completedAt = nowValue.addMinutes(index - count);
            Security_Scan__c scan = new Security_Scan__c();
            scan.ScanDate__c = completedAt.date();
            scan.ScanStatus__c = 'Completed';
            scan.ScanType__c = 'Manual';
            scan.StartedAt__c = completedAt.addMinutes(-5);
            scan.CompletedAt__c = completedAt;
            scan.DurationMilliseconds__c = 1000;
            scan.TotalFindings__c = 0;
            scan.ErrorCount__c = 0;
            scan.RequestedBy__c = UserInfo.getUserId();
            scan.Source_Org__c = sourceOrg.Id;
            scan.SourceOrgId__c = sourceOrg.Org_Id__c;
            scan.SourceOrgName__c = sourceOrg.Name;
            scan.CorrelationId__c = prefix + '-' + index;
            scan.Summary__c = 'Storage relief candidate cap scan.';
            scan.RetainUntil__c = Date.today().addDays(365);
            scans.add(scan);
        }

        Database.insert(scans, AccessLevel.SYSTEM_MODE);

        for (Integer index = 0; index < scans.size(); index++) {
            Test.setCreatedDate(
                scans[index].Id,
                nowValue.addDays(-ageDays).addMinutes(index)
            );
        }

        return scans;
    }

    private static Security_Asset__c createAsset(
        Security_Source_Org__c sourceOrg,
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
        asset.Source_Org__c = sourceOrg.Id;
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
        source.SourceRecordName__c = 'Storage Relief Source ' + suffix;
        source.SourceStatus__c = 'Active';
        source.FirstSeenAt__c = System.now();
        source.LastSeenAt__c = System.now();
        source.LastChangedAt__c = System.now();
        source.SnapshotHash__c = suffix + '.source.hash';
        source.Evidence__c = 'Storage relief source evidence.';
        source.RetainUntil__c = Date.today().addDays(365);
        return source;
    }

    private static void createDetails(Id scanId, String prefix, Integer count) {
        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();

        for (Integer index = 0; index < count; index++) {
            Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
            SecurityEvidenceType.setDetailType(
                detail,
                SecurityEvidenceType.OBSERVED
            );
            detail.SecurityScan__c = scanId;
            detail.DetailKey__c = prefix + '.detail.' + index;
            detail.Section__c = 'Licences';
            detail.MetricKey__c = prefix + '.metric';
            detail.DetailType__c = 'Storage Relief Detail';
            detail.SourceObjectApiName__c = 'PackageLicense';
            detail.ScannerFamilyKey__c = 'package_licences';
            detail.SourceRecordId__c =
                '05000000000000' +
                String.valueOf(index).leftPad(3, '0') +
                'AAA';
            detail.SourceRecordName__c = 'Storage Relief Detail ' + index;
            detail.Status__c = 'Info';
            detail.LastObservedAt__c = System.now();
            detail.RiskLevel__c = 'Info';
            detail.SensitiveDataRedacted__c = true;
            detail.Evidence__c = 'Storage relief detail evidence.';
            detail.Recommendation__c = 'Review storage relief detail.';
            detail.RetainUntil__c = Date.today().addDays(365);
            details.add(detail);
        }

        SecurityObservatoryTestAccess.insertDetails(details);
    }

    private static Integer countDetailsForScan(Id scanId) {
        return [
            SELECT COUNT()
            FROM Security_Scan_Detail__c
            WHERE SecurityScan__c = :scanId
        ];
    }

    private static Integer countScansByCorrelationId(String correlationId) {
        return [
            SELECT COUNT()
            FROM Security_Scan__c
            WHERE CorrelationId__c = :correlationId
        ];
    }

    private static Boolean hasWarning(
        SecuritySandboxStorageReliefService.StorageReliefResult result,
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

    private static Boolean hasEmergencyWarning(
        SecuritySandboxStorageReliefService.EmergencyDetailCleanupResult result,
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

    private static Boolean candidateWouldDelete(
        SecuritySandboxStorageReliefService.EmergencyDetailCleanupResult result,
        Id scanId
    ) {
        for (
            SecuritySandboxStorageReliefService.EmergencyDetailCandidate candidate : result.candidates
        ) {
            if (candidate.scanId == scanId && candidate.wouldDelete == true) {
                return true;
            }
        }

        return false;
    }

    private static Boolean candidateHasReason(
        SecuritySandboxStorageReliefService.EmergencyDetailCleanupResult result,
        Id scanId,
        String expectedReason
    ) {
        for (
            SecuritySandboxStorageReliefService.EmergencyDetailCandidate candidate : result.candidates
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
}
