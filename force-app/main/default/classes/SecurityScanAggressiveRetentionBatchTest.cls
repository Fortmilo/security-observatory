@IsTest
private class SecurityScanAggressiveRetentionBatchTest {
    @IsTest
    static void startAndExecuteDeleteOnlyCandidateRowsAcrossAllPhases() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'batchadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Batch Test Org',
                true
            );
            Security_Scan__c candidateScan = createScan(
                'AGR-BATCH-CANDIDATE',
                sourceOrg
            );
            Security_Scan__c retainedScan = createScan(
                'AGR-BATCH-RETAINED',
                sourceOrg
            );

            createChildRows(candidateScan.Id, 'aggressive.batch.candidate');
            createChildRows(retainedScan.Id, 'aggressive.batch.retained');

            Set<Id> candidateScanIds = new Set<Id>{ candidateScan.Id };

            Test.startTest();
            runPhase(
                'detail',
                candidateScanIds,
                [
                    SELECT Id, SecurityScan__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :candidateScan.Id
                ]
            );
            System.assertEquals(
                0,
                countChildRows(
                    'Security_Scan_Detail__c',
                    new Set<Id>{ candidateScan.Id }
                )
            );
            System.assertEquals(
                1,
                countChildRows(
                    'Security_Scan_Detail__c',
                    new Set<Id>{ retainedScan.Id }
                )
            );

            runPhase(
                'metric',
                candidateScanIds,
                [
                    SELECT Id, SecurityScan__c
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :candidateScan.Id
                ]
            );
            System.assertEquals(
                0,
                countChildRows(
                    'Security_Metric__c',
                    new Set<Id>{ candidateScan.Id }
                )
            );
            System.assertEquals(
                1,
                countChildRows(
                    'Security_Metric__c',
                    new Set<Id>{ retainedScan.Id }
                )
            );

            runPhase(
                'finding',
                candidateScanIds,
                [
                    SELECT Id, SecurityScan__c
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :candidateScan.Id
                ]
            );
            System.assertEquals(
                0,
                countChildRows(
                    'Security_Finding__c',
                    new Set<Id>{ candidateScan.Id }
                )
            );
            System.assertEquals(
                1,
                countChildRows(
                    'Security_Finding__c',
                    new Set<Id>{ retainedScan.Id }
                )
            );

            runPhase(
                'asset_snapshot',
                candidateScanIds,
                [
                    SELECT Id, SecurityScan__c
                    FROM Security_Asset_Snapshot__c
                    WHERE SecurityScan__c = :candidateScan.Id
                ]
            );
            System.assertEquals(
                0,
                countChildRows(
                    'Security_Asset_Snapshot__c',
                    new Set<Id>{ candidateScan.Id }
                )
            );
            System.assertEquals(
                1,
                countChildRows(
                    'Security_Asset_Snapshot__c',
                    new Set<Id>{ retainedScan.Id }
                )
            );

            runPhase(
                'asset_usage',
                candidateScanIds,
                [
                    SELECT Id, SecurityScan__c
                    FROM Security_Asset_Usage__c
                    WHERE SecurityScan__c = :candidateScan.Id
                ]
            );
            System.assertEquals(
                0,
                countChildRows(
                    'Security_Asset_Usage__c',
                    new Set<Id>{ candidateScan.Id }
                )
            );
            System.assertEquals(
                1,
                countChildRows(
                    'Security_Asset_Usage__c',
                    new Set<Id>{ retainedScan.Id }
                )
            );

            runPhase(
                'scan',
                candidateScanIds,
                [SELECT Id FROM Security_Scan__c WHERE Id = :candidateScan.Id]
            );
            Test.stopTest();

            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ candidateScan.CorrelationId__c }
                )
            );
            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ retainedScan.CorrelationId__c }
                )
            );
            System.assertEquals(
                1,
                countAssetsByKeys(
                    new Set<String>{ 'aggressive.batch.candidate.asset' }
                )
            );
            System.assertEquals(
                1,
                countAssetsByKeys(
                    new Set<String>{ 'aggressive.batch.retained.asset' }
                )
            );
            System.assertEquals(
                2,
                countAssetSourcesByKeys(
                    new Set<String>{
                        'aggressive.batch.candidate|source',
                        'aggressive.batch.retained|source'
                    }
                )
            );
        }
    }

    @IsTest
    static void startHandlesBlockedOrEmptyCandidateSetsAndFinishHandlesTerminalPhase() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'batchadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Batch Empty Org',
                true
            );
            Security_Scan__c candidateScan = createScan(
                'AGR-BATCH-BLOCKED',
                sourceOrg
            );
            createChildRows(candidateScan.Id, 'aggressive.batch.blocked');

            SecurityScanAggressiveRetentionBatch blockedBatch = new SecurityScanAggressiveRetentionBatch(
                new Set<Id>{ candidateScan.Id },
                'detail',
                new Set<Id>{ candidateScan.Id }
            );
            SecurityScanAggressiveRetentionBatch emptyBatch = new SecurityScanAggressiveRetentionBatch(
                new Set<Id>(),
                'scan',
                new Set<Id>()
            );

            Test.startTest();
            System.assertNotEquals(null, blockedBatch.start(null));
            blockedBatch.execute(null, new List<SObject>());
            blockedBatch.finish(null);

            System.assertNotEquals(null, emptyBatch.start(null));
            emptyBatch.finish(null);
            Test.stopTest();

            System.assertEquals(
                1,
                countScansByCorrelationIds(
                    new Set<String>{ candidateScan.CorrelationId__c }
                )
            );
            System.assertEquals(
                1,
                countChildRows(
                    'Security_Scan_Detail__c',
                    new Set<Id>{ candidateScan.Id }
                )
            );
            System.assertEquals(
                1,
                countAssetSourcesByKeys(
                    new Set<String>{ 'aggressive.batch.blocked|source' }
                )
            );
        }
    }

    @IsTest
    static void executeTracksBlockedScanIdsWhenDeletesFail() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'batchadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Aggressive Batch Failure Org',
                true
            );
            Security_Scan__c detailScan = createScan(
                'AGR-BATCH-FAIL-DETAIL',
                sourceOrg
            );
            Security_Scan__c deletedScan = createScan(
                'AGR-BATCH-FAIL-SCAN',
                sourceOrg
            );

            createChildRows(detailScan.Id, 'aggressive.batch.fail.detail');

            Security_Scan_Detail__c deletedDetail = [
                SELECT Id, SecurityScan__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :detailScan.Id
                LIMIT 1
            ];

            SecurityObservatoryTestAccess.deleteRecord(deletedDetail);
            SecurityObservatoryTestAccess.deleteRecord(deletedScan);

            SecurityScanAggressiveRetentionBatch detailBatch = new SecurityScanAggressiveRetentionBatch(
                new Set<Id>{ detailScan.Id },
                'detail',
                new Set<Id>()
            );
            SecurityScanAggressiveRetentionBatch scanBatch = new SecurityScanAggressiveRetentionBatch(
                new Set<Id>{ deletedScan.Id },
                'scan',
                new Set<Id>()
            );

            Test.startTest();
            detailBatch.execute(null, new List<SObject>{ deletedDetail });
            detailBatch.finish(null);
            scanBatch.execute(null, new List<SObject>{ deletedScan });
            scanBatch.finish(null);
            Test.stopTest();

            System.assertEquals(
                0,
                countScansByCorrelationIds(
                    new Set<String>{ deletedScan.CorrelationId__c }
                )
            );
            System.assertEquals(
                0,
                countChildRows(
                    'Security_Scan_Detail__c',
                    new Set<Id>{ detailScan.Id }
                )
            );
            System.assertEquals(
                1,
                countAssetsByKeys(
                    new Set<String>{ 'aggressive.batch.fail.detail.asset' }
                )
            );
        }
    }

    private static void runPhase(
        String phase,
        Set<Id> candidateScanIds,
        List<SObject> scope
    ) {
        SecurityScanAggressiveRetentionBatch batch = new SecurityScanAggressiveRetentionBatch(
            candidateScanIds,
            phase,
            new Set<Id>()
        );

        System.assertNotEquals(null, batch.start(null));
        batch.execute(null, scope);
        batch.finish(null);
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
        Security_Source_Org__c sourceOrg
    ) {
        Datetime nowValue = System.now();
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = nowValue.date();
        scan.ScanStatus__c = 'Completed';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = nowValue.addMinutes(-5);
        scan.CompletedAt__c = nowValue;
        scan.DurationMilliseconds__c = 1000;
        scan.TotalFindings__c = 0;
        scan.ErrorCount__c = 0;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.Source_Org__c = sourceOrg.Id;
        scan.SourceOrgId__c = sourceOrg.Org_Id__c;
        scan.SourceOrgName__c = sourceOrg.Name;
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Aggressive retention batch test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static void createChildRows(Id scanId, String suffix) {
        Security_Asset__c asset = createAsset(
            suffix + '.asset',
            'Aggressive Batch Asset ' + suffix
        );

        SecurityObservatoryTestAccess.insertRecord(
            new Security_Asset_Source__c(
                SecurityAsset__c = asset.Id,
                AssetSourceKey__c = suffix + '|source',
                SourceOrgId__c = UserInfo.getOrganizationId(),
                SourceOrgName__c = 'Aggressive Batch Source',
                SourceOrgType__c = 'Sandbox',
                SourceType__c = 'Connected App',
                SourceObjectApiName__c = 'ConnectedApplication',
                SourceRecordId__c = '0SO_' + suffix.left(10).replace('.', '_'),
                SourceRecordName__c = 'Aggressive Batch Source ' + suffix,
                SourceStatus__c = 'Active',
                FirstSeenAt__c = System.now(),
                LastSeenAt__c = System.now(),
                LastChangedAt__c = System.now(),
                SnapshotHash__c = suffix + '.source.hash',
                Evidence__c = 'Aggressive batch source evidence.',
                RetainUntil__c = Date.today().addDays(365)
            )
        );

        SecurityObservatoryTestAccess.insertRecord(
            new Security_Metric__c(
                SecurityScan__c = scanId,
                ScanDate__c = Date.today(),
                Section__c = 'Connected Apps',
                MetricKey__c = suffix + '.metric',
                MetricLabel__c = 'Aggressive Batch Metric ' + suffix,
                MetricType__c = 'Count',
                NumberValue__c = 1,
                Severity__c = 'Info',
                DisplayOrder__c = 1,
                Evidence__c = 'Aggressive batch metric evidence.',
                Recommendation__c = 'Review aggressive batch metric.'
            )
        );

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
        finding.Title__c = 'Aggressive Batch Finding ' + suffix;
        finding.Category__c = 'Other';
        finding.Severity__c = 'Medium';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 5;
        finding.Evidence__c = 'Aggressive batch finding evidence.';
        finding.Recommendation__c = 'Review aggressive batch finding.';
        finding.SourceObjectApiName__c = 'Security_Asset__c';
        finding.SourceRecordId__c = '001000000000001AAA';
        finding.SourceRecordName__c = 'Aggressive Batch Finding';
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
        detail.DetailType__c = 'Aggressive Batch Detail';
        detail.SourceObjectApiName__c = 'Security_Asset__c';
        detail.SourceRecordName__c = 'Aggressive Batch Detail';
        detail.Status__c = 'Info';
        detail.LastObservedAt__c = System.now();
        detail.RiskLevel__c = 'Info';
        detail.SensitiveDataRedacted__c = true;
        detail.Evidence__c = 'Aggressive batch detail evidence.';
        detail.Recommendation__c = 'Review aggressive batch detail.';
        detail.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(detail);

        SecurityObservatoryTestAccess.insertRecord(
            new Security_Asset_Snapshot__c(
                SecurityScan__c = scanId,
                SecurityAsset__c = asset.Id,
                ScanDate__c = Date.today(),
                AssetKey__c = suffix + '.asset',
                AssetName__c = 'Aggressive Batch Asset ' + suffix,
                AssetType__c = 'Connected App',
                AssetStatus__c = 'Active',
                SourceObjectApiName__c = 'ConnectedApplication',
                SourceRecordId__c = '0SO_' + suffix.left(10).replace('.', '_'),
                ExternalSystem__c = 'Salesforce',
                AuthenticationType__c = 'OAuth 2.0',
                PubliclyExposed__c = false,
                RiskLevel__c = 'Medium',
                SnapshotHash__c = suffix + '.snapshot.hash',
                DeltaStatus__c = 'New',
                Evidence__c = 'Aggressive batch snapshot evidence.'
            )
        );

        SecurityObservatoryTestAccess.insertRecord(
            new Security_Asset_Usage__c(
                SecurityScan__c = scanId,
                SecurityAsset__c = asset.Id,
                ScanDate__c = Date.today(),
                User__c = UserInfo.getUserId(),
                Username__c = UserInfo.getUserName(),
                UserActive__c = true,
                UserFrozen__c = false,
                UsageType__c = 'OAuth Token',
                UsageStatus__c = 'Active',
                LicenceSource__c = 'None',
                LicenceName__c = 'Aggressive Batch Asset',
                SourceObjectApiName__c = 'OAuthToken',
                LastUsedAt__c = System.now(),
                UseCount__c = 1,
                ExpectedForRole__c = false,
                AccessMismatch__c = false,
                RiskLevel__c = 'Info',
                Evidence__c = 'Aggressive batch usage evidence.'
            )
        );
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

        return results.isEmpty()
            ? 0
            : Integer.valueOf(String.valueOf(results[0].get('rowCount')));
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
        if (assetSourceKeys.isEmpty()) {
            return 0;
        }

        return [
            SELECT COUNT()
            FROM Security_Asset_Source__c
            WHERE AssetSourceKey__c IN :assetSourceKeys
        ];
    }
}
