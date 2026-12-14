@IsTest
private class SecurityScanComparisonServiceTest {
    @IsTest
    static void savedHealthCheckScoresFollowSelectedScansAndUsePercentagePoints() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser('hcsvw');
        System.runAs(viewer) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Score Comparison Org',
                'Score Comparison Org',
                true
            );
            Security_Scan__c first = createScan(
                'HC-SCORE-FIRST',
                sourceOrg,
                -40,
                'Completed'
            );
            Security_Scan__c second = createScan(
                'HC-SCORE-SECOND',
                sourceOrg,
                -30,
                'Completed'
            );
            Security_Scan__c third = createScan(
                'HC-SCORE-THIRD',
                sourceOrg,
                -20,
                'Completed'
            );
            Security_Scan__c fourth = createScan(
                'HC-SCORE-FOURTH',
                sourceOrg,
                -10,
                'Completed'
            );
            insertHealthMetric(
                first.Id,
                'healthcheck.score',
                0,
                'HC_BASELINE_CONTEXT=STANDARD'
            );
            insertHealthMetric(
                second.Id,
                'healthcheck.score',
                100,
                'HC_BASELINE_CONTEXT=STANDARD'
            );
            insertHealthMetric(
                third.Id,
                'healthcheck.score',
                40.5,
                'HC_BASELINE_CONTEXT=STANDARD'
            );
            insertHealthMetric(
                fourth.Id,
                'healthcheck.score',
                40.5,
                'HC_BASELINE_CONTEXT=STANDARD'
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult increase = compareScansAsViewer(
                viewer,
                first.Id,
                second.Id
            );
            SecurityScanComparisonService.ComparisonResult decrease = compareScansAsViewer(
                viewer,
                second.Id,
                third.Id
            );
            SecurityScanComparisonService.ComparisonResult unchanged = compareScansAsViewer(
                viewer,
                third.Id,
                fourth.Id
            );
            Test.stopTest();

            System.assertEquals(first.Id, increase.baselineScanId);
            System.assertEquals(second.Id, increase.currentScanId);
            System.assertEquals(0, increase.baselineHealthCheckScore);
            System.assertEquals(100, increase.currentHealthCheckScore);
            System.assertEquals(100, increase.healthCheckScoreChange);
            System.assertEquals(-59.5, decrease.healthCheckScoreChange);
            System.assertEquals(0, unchanged.healthCheckScoreChange);
            System.assertEquals(
                0,
                increase.metricDeltaCount,
                'Native score has its own guarded comparison.'
            );
        }
    }

    @IsTest
    static void customUnknownAndLegacyScoreContextNeverInventsAChange() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser('hcctx');
        System.runAs(viewer) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Score Context Org',
                'Score Context Org',
                true
            );
            Security_Scan__c legacy = createScan(
                'HC-LEGACY',
                sourceOrg,
                -50,
                'Completed'
            );
            Security_Scan__c standard = createScan(
                'HC-STANDARD',
                sourceOrg,
                -40,
                'Completed'
            );
            Security_Scan__c custom = createScan(
                'HC-CUSTOM',
                sourceOrg,
                -30,
                'Completed'
            );
            Security_Scan__c unknown = createScan(
                'HC-UNKNOWN',
                sourceOrg,
                -20,
                'Completed'
            );
            Security_Scan__c invalid = createScan(
                'HC-INVALID',
                sourceOrg,
                -10,
                'Completed'
            );
            insertHealthMetric(
                legacy.Id,
                'healthcheck.score',
                71,
                'Legacy score evidence.'
            );
            insertHealthMetric(
                standard.Id,
                'healthcheck.score',
                60,
                'HC_BASELINE_CONTEXT=STANDARD'
            );
            insertHealthMetric(
                custom.Id,
                'healthcheck.score',
                66,
                'HC_BASELINE_CONTEXT=CUSTOM'
            );
            insertHealthMetric(
                unknown.Id,
                'healthcheck.score',
                55,
                'HC_BASELINE_CONTEXT=UNKNOWN'
            );
            insertHealthMetric(
                invalid.Id,
                'healthcheck.score',
                101,
                'HC_BASELINE_CONTEXT=STANDARD'
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult legacyResult = compareScansAsViewer(
                viewer,
                legacy.Id,
                standard.Id
            );
            SecurityScanComparisonService.ComparisonResult customResult = compareScansAsViewer(
                viewer,
                standard.Id,
                custom.Id
            );
            SecurityScanComparisonService.ComparisonResult oldCustomResult = compareScansAsViewer(
                viewer,
                custom.Id,
                standard.Id
            );
            SecurityScanComparisonService.ComparisonResult unknownResult = compareScansAsViewer(
                viewer,
                standard.Id,
                unknown.Id
            );
            SecurityScanComparisonService.ComparisonResult invalidResult = compareScansAsViewer(
                viewer,
                standard.Id,
                invalid.Id
            );
            Test.stopTest();

            System.assertEquals(71, legacyResult.baselineHealthCheckScore);
            System.assertEquals(null, legacyResult.healthCheckScoreChange);
            System.assert(
                legacyResult.healthCheckScoreComparisonReason.contains(
                    'baseline context'
                )
            );
            System.assertEquals(null, customResult.healthCheckScoreChange);
            System.assertEquals(
                null,
                oldCustomResult.healthCheckScoreChange,
                'A historical CUSTOM marker cannot be reclassified from a new STANDARD scan.'
            );
            System.assert(
                customResult.healthCheckScoreComparisonReason.contains(
                    'custom baseline'
                )
            );
            System.assertEquals(null, unknownResult.healthCheckScoreChange);
            System.assertEquals(null, invalidResult.currentHealthCheckScore);
            System.assertEquals(null, invalidResult.healthCheckScoreChange);
        }
    }

    @IsTest
    static void oldHealthCheckCountSemanticsDoNotLookLikeRemediation() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser('hccnt');
        System.runAs(viewer) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Count Comparison Org',
                'Count Comparison Org',
                true
            );
            Security_Scan__c oldScan = createScan(
                'HC-COUNT-OLD',
                sourceOrg,
                -20,
                'Completed'
            );
            Security_Scan__c newScan = createScan(
                'HC-COUNT-NEW',
                sourceOrg,
                -10,
                'Completed'
            );
            insertHealthMetric(
                oldScan.Id,
                'healthcheck.risk_count',
                44,
                'Legacy risk count.'
            );
            insertHealthMetric(
                newScan.Id,
                'healthcheck.risk_count',
                13,
                'HC_COUNT_SEMANTICS=NONCOMPLIANT_V2'
            );
            insertMetric(oldScan.Id, 'other.count', 'Other count', 2);
            insertMetric(newScan.Id, 'other.count', 'Other count', 3);
            Security_Finding__c oldHealthFinding = buildFinding(
                oldScan.Id,
                'healthcheck.risk:old',
                'healthcheck.old',
                'Previously misclassified compliant setting',
                'High',
                SecurityEvidenceType.OBSERVED
            );
            oldHealthFinding.Category__c = 'Health Check';
            oldHealthFinding.SourceObjectApiName__c = 'SecurityHealthCheckRisks';
            SecurityObservatoryTestAccess.insertRecord(oldHealthFinding);
            insertFindingWithFamily(
                oldScan.Id,
                'other.finding',
                'other.fp',
                'Other finding',
                'Medium',
                SecurityEvidenceType.OBSERVED,
                'login_history'
            );
            insertScannerFamilyStatusDetail(
                newScan.Id,
                'health_check',
                'observed',
                'metrics_observed'
            );
            insertScannerFamilyStatusDetail(
                newScan.Id,
                'login_history',
                'observed',
                'metrics_observed'
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult result = compareScansAsViewer(
                viewer,
                oldScan.Id,
                newScan.Id
            );
            Test.stopTest();

            System.assertEquals(true, result.healthCheckCountComparisonLimited);
            System.assertEquals(
                1,
                result.metricDeltaCount,
                'Unaffected metrics still compare.'
            );
            System.assertEquals(
                'other.count',
                result.metricDeltas[0].metricKey
            );
            System.assertEquals(
                1,
                result.resolvedFindingCount,
                'Unaffected scanner findings still compare.'
            );
            System.assertEquals('Other finding', result.findingDeltas[0].title);
            System.assert(
                result.message.contains(
                    'incompatible or unknown count semantics'
                )
            );
        }
    }

    @IsTest
    static void correctedHealthCheckCountsRemainComparable() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser('hcnew');
        System.runAs(viewer) {
            Security_Source_Org__c sourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Corrected Count Org',
                'Corrected Count Org',
                true
            );
            Security_Scan__c baseline = createScan(
                'HC-V2-BASE',
                sourceOrg,
                -20,
                'Completed'
            );
            Security_Scan__c current = createScan(
                'HC-V2-CURRENT',
                sourceOrg,
                -10,
                'Completed'
            );
            for (
                String key : new List<String>{
                    'healthcheck.risk_count',
                    'healthcheck.high_risk_count',
                    'healthcheck.informational_review_count'
                }
            ) {
                insertHealthMetric(
                    baseline.Id,
                    key,
                    1,
                    'HC_COUNT_SEMANTICS=NONCOMPLIANT_V2'
                );
                insertHealthMetric(
                    current.Id,
                    key,
                    2,
                    'HC_COUNT_SEMANTICS=NONCOMPLIANT_V2'
                );
            }
            Test.startTest();
            SecurityScanComparisonService.ComparisonResult result = compareScansAsViewer(
                viewer,
                baseline.Id,
                current.Id
            );
            Test.stopTest();
            System.assertEquals(
                false,
                result.healthCheckCountComparisonLimited
            );
            System.assertEquals(3, result.metricDeltaCount);
            for (
                SecurityScanComparisonService.MetricDelta delta : result.metricDeltas
            ) {
                System.assertEquals(1, delta.delta);
            }
        }
    }

    @IsTest
    static void getLatestComparisonUsesLatestCompletedScansForCurrentLocalSourceOrg() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Local Comparison Org',
                'Local Comparison Org',
                true
            );
            Security_Source_Org__c otherSourceOrg = createSourceOrg(
                'ORG_TEST_0007',
                'Other Comparison Org',
                'Other Comparison Org',
                false
            );

            Security_Scan__c earliestScan = createScan(
                'CMP-EARLIEST',
                localSourceOrg,
                -60,
                'Completed'
            );
            Security_Scan__c previousScan = createScan(
                'CMP-PREVIOUS',
                localSourceOrg,
                -30,
                'Completed'
            );
            Security_Scan__c currentScan = createScan(
                'CMP-CURRENT',
                localSourceOrg,
                -10,
                'Completed'
            );
            Security_Scan__c failedNewerScan = createScan(
                'CMP-FAILED',
                localSourceOrg,
                -5,
                'Failed'
            );
            Security_Scan__c otherOrgScan = createScan(
                'CMP-OTHER',
                otherSourceOrg,
                -2,
                'Completed'
            );

            insertMetric(previousScan.Id, 'metric.latest', 'Latest Metric', 5);
            insertMetric(currentScan.Id, 'metric.latest', 'Latest Metric', 8);
            insertFinding(
                previousScan.Id,
                'finding.latest',
                'finding.latest.fp',
                'Latest repeated finding',
                'Medium',
                SecurityEvidenceType.OBSERVED
            );
            insertFinding(
                currentScan.Id,
                'finding.latest',
                'finding.latest.fp',
                'Latest repeated finding',
                'High',
                SecurityEvidenceType.INFERRED
            );
            insertSnapshot(
                previousScan.Id,
                createAsset('asset.latest', 'Latest Asset Previous').Id,
                'asset.latest',
                'Latest Asset',
                'previous-hash',
                'Medium',
                'OAuth 2.0',
                false,
                'Salesforce'
            );
            insertSnapshot(
                currentScan.Id,
                createAsset('asset.latest.current', 'Latest Asset Current').Id,
                'asset.latest',
                'Latest Asset',
                'current-hash',
                'High',
                'OAuth 2.0',
                true,
                'Salesforce'
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult result = getLatestComparisonAsViewer();
            Test.stopTest();

            System.assertEquals('Ready', result.status);
            System.assertEquals(previousScan.Id, result.baselineScanId);
            System.assertEquals(currentScan.Id, result.currentScanId);
            System.assertEquals(localSourceOrg.Id, result.sourceOrgId);
            System.assertEquals(1, result.metricDeltaCount);
            System.assertEquals(1, result.worsenedFindingCount);
            System.assertEquals(1, result.changedAssetCount);
            System.assertEquals(0, result.newFindingCount);
            System.assertEquals(0, result.resolvedFindingCount);
            assertBaselineEvidenceState(
                result,
                false,
                'complete',
                'Complete',
                0
            );
            assertCurrentEvidenceState(
                result,
                false,
                'complete',
                'Complete',
                0
            );
            System.assertEquals(false, result.comparisonEvidenceIncomplete);
        }
    }

    @IsTest
    static void getLatestComparisonHandlesEmptyAndSingleLocalScanStates() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            SecurityScanComparisonService.ComparisonResult emptyResult = getLatestComparisonAsViewer();

            System.assertEquals('Unavailable', emptyResult.status);
            System.assertEquals(null, emptyResult.sourceOrgId);
            System.assert(emptyResult.message.contains('No completed scans'));

            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Single Local Comparison Org',
                'Single Local Comparison Org',
                true
            );
            Security_Scan__c currentScan = createScan(
                'CMP-SINGLE-LOCAL',
                localSourceOrg,
                -5,
                'Completed'
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult singleResult = getLatestComparisonAsViewer();
            Test.stopTest();

            System.assertEquals('Unavailable', singleResult.status);
            System.assertEquals(currentScan.Id, singleResult.currentScanId);
            System.assertEquals(localSourceOrg.Id, singleResult.sourceOrgId);
            System.assert(
                singleResult.message.contains('previous completed scan')
            );
        }
    }

    @IsTest
    static void getLatestComparisonUsesLegacyFallbackWhenNoSourceOrgRowsExist() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c baselineScan = createLegacyNullSourceScan(
                'CMP-LATEST-LEGACY-BASELINE',
                UserInfo.getOrganizationId(),
                -30
            );
            Security_Scan__c currentScan = createLegacyNullSourceScan(
                'CMP-LATEST-LEGACY-CURRENT',
                UserInfo.getOrganizationId(),
                -5
            );
            insertMetric(
                currentScan.Id,
                'metric.legacy.latest',
                'Legacy latest metric',
                2
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult result = getLatestComparisonAsViewer();
            Test.stopTest();

            System.assertEquals('Ready', result.status);
            System.assertEquals(baselineScan.Id, result.baselineScanId);
            System.assertEquals(currentScan.Id, result.currentScanId);
            System.assertEquals(null, result.sourceOrgId);
            System.assert(result.message.contains('legacy scans'));
        }
    }

    @IsTest
    static void getLatestComparisonReportsSingleLegacyScanUnavailable() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c currentScan = createLegacyNullSourceScan(
                'CMP-LATEST-LEGACY-SINGLE',
                UserInfo.getOrganizationId(),
                -5
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult result = getLatestComparisonAsViewer();
            Test.stopTest();

            System.assertEquals('Unavailable', result.status);
            System.assertEquals(currentScan.Id, result.currentScanId);
            System.assertEquals(null, result.sourceOrgId);
            System.assert(
                result.message.contains('previous completed legacy scan')
            );
        }
    }

    @IsTest
    static void compareScansSelectedScansCalculatesMetricFindingAndAssetDeltas() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Selected Comparison Org',
                'Selected Comparison Org',
                true
            );
            Security_Scan__c baselineScan = createScan(
                'CMP-SELECT-BASELINE',
                localSourceOrg,
                -30,
                'Completed'
            );
            Security_Scan__c currentScan = createScan(
                'CMP-SELECT-CURRENT',
                localSourceOrg,
                -10,
                'Completed'
            );

            insertMetric(
                baselineScan.Id,
                'Connected Apps',
                'metric.increased',
                'Increased Metric',
                5
            );
            insertMetric(
                baselineScan.Id,
                'Connected Apps',
                'metric.decreased',
                'Decreased Metric',
                9
            );
            insertMetric(
                baselineScan.Id,
                'Connected Apps',
                'metric.unchanged',
                'Unchanged Metric',
                4
            );
            insertMetric(
                baselineScan.Id,
                'Connected Apps',
                'metric.removed',
                'Removed Metric',
                3
            );
            insertMetric(
                currentScan.Id,
                'Connected Apps',
                'metric.increased',
                'Increased Metric',
                7
            );
            insertMetric(
                currentScan.Id,
                'Connected Apps',
                'metric.decreased',
                'Decreased Metric',
                2
            );
            insertMetric(
                currentScan.Id,
                'Connected Apps',
                'metric.unchanged',
                'Unchanged Metric',
                4
            );
            insertMetric(
                currentScan.Id,
                'Connected Apps',
                'metric.new',
                'New Metric',
                11
            );

            insertFinding(
                baselineScan.Id,
                'finding.repeated',
                'finding.repeated.fp',
                'Repeated finding',
                'High',
                SecurityEvidenceType.OBSERVED
            );
            insertFinding(
                currentScan.Id,
                'finding.repeated',
                'finding.repeated.fp',
                'Repeated finding',
                'High',
                SecurityEvidenceType.OBSERVED
            );

            insertFinding(
                baselineScan.Id,
                'finding.worsened',
                'finding.worsened.fp',
                'Worsened finding',
                'Medium',
                SecurityEvidenceType.INFERRED
            );
            insertFinding(
                currentScan.Id,
                'finding.worsened',
                'finding.worsened.fp',
                'Worsened finding',
                'Critical',
                SecurityEvidenceType.INFERRED
            );

            insertFindingWithFingerprintOnly(
                baselineScan.Id,
                'finding.improved.fp',
                'Improved finding',
                'High',
                SecurityEvidenceType.OBSERVED
            );
            insertFindingWithFingerprintOnly(
                currentScan.Id,
                'finding.improved.fp',
                'Improved finding',
                'Low',
                SecurityEvidenceType.OBSERVED
            );

            insertFindingWithFamily(
                baselineScan.Id,
                'finding.resolved',
                'finding.resolved.fp',
                'Resolved finding',
                'Low',
                SecurityEvidenceType.OBSERVED,
                'permission_risk'
            );
            insertScannerFamilyStatusDetail(
                currentScan.Id,
                'permission_risk',
                'observed',
                'metrics_observed'
            );
            insertFinding(
                currentScan.Id,
                'finding.new',
                'finding.new.fp',
                'New finding',
                'Medium',
                SecurityEvidenceType.POLICY_DRIFT
            );

            Id baselineChangedAssetId = createAsset(
                    'asset.changed',
                    'Changed Asset'
                )
                .Id;
            Id baselineRemovedAssetId = createAsset(
                    'asset.removed',
                    'Removed Asset'
                )
                .Id;
            Id baselineSameAssetId = createAsset('asset.same', 'Same Asset').Id;
            insertSnapshot(
                baselineScan.Id,
                baselineChangedAssetId,
                'asset.changed',
                'Changed Asset',
                'baseline-hash',
                'Medium',
                'OAuth 2.0',
                false,
                'Salesforce'
            );
            insertSnapshot(
                baselineScan.Id,
                baselineRemovedAssetId,
                'asset.removed',
                'Removed Asset',
                'removed-hash',
                'Low',
                'OAuth 2.0',
                false,
                'Salesforce'
            );
            insertSnapshot(
                baselineScan.Id,
                baselineSameAssetId,
                'asset.same',
                'Same Asset',
                'same-hash',
                'Info',
                'OAuth 2.0',
                false,
                'Salesforce'
            );

            Id currentChangedAssetId = createAsset(
                    'asset.changed.current',
                    'Changed Asset Current'
                )
                .Id;
            Id currentNewAssetId = createAsset('asset.new', 'New Asset').Id;
            Id currentSameAssetId = createAsset(
                    'asset.same.current',
                    'Same Asset Current'
                )
                .Id;
            insertSnapshot(
                currentScan.Id,
                currentChangedAssetId,
                'asset.changed',
                'Changed Asset',
                'current-hash',
                'High',
                'OAuth 2.0',
                true,
                'Salesforce'
            );
            insertSnapshot(
                currentScan.Id,
                currentNewAssetId,
                'asset.new',
                'New Asset',
                'new-hash',
                'Medium',
                'OAuth 2.0',
                false,
                'Salesforce'
            );
            insertSnapshot(
                currentScan.Id,
                currentSameAssetId,
                'asset.same',
                'Same Asset',
                'same-hash',
                'Info',
                'OAuth 2.0',
                false,
                'Salesforce'
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult result = compareScansAsViewer(
                baselineScan.Id,
                currentScan.Id
            );
            Test.stopTest();

            System.assertEquals('Ready', result.status);
            System.assertEquals(baselineScan.Id, result.baselineScanId);
            System.assertEquals(currentScan.Id, result.currentScanId);
            System.assertEquals(localSourceOrg.Id, result.sourceOrgId);
            System.assertEquals(5, result.metricDeltaCount);
            System.assertEquals(1, result.newFindingCount);
            System.assertEquals(1, result.resolvedFindingCount);
            System.assertEquals(1, result.repeatedFindingCount);
            System.assertEquals(1, result.worsenedFindingCount);
            System.assertEquals(1, result.improvedFindingCount);
            System.assertEquals(1, result.newAssetCount);
            System.assertEquals(1, result.removedAssetCount);
            System.assertEquals(1, result.changedAssetCount);
            assertBaselineEvidenceState(
                result,
                false,
                'complete',
                'Complete',
                0
            );
            assertCurrentEvidenceState(
                result,
                false,
                'complete',
                'Complete',
                0
            );
            System.assertEquals(false, result.comparisonEvidenceIncomplete);

            Map<String, SecurityScanComparisonService.MetricDelta> metricDeltasByKey = new Map<String, SecurityScanComparisonService.MetricDelta>();
            for (
                SecurityScanComparisonService.MetricDelta delta : result.metricDeltas
            ) {
                metricDeltasByKey.put(delta.metricKey, delta);
            }

            System.assertEquals(
                'Increased',
                metricDeltasByKey.get('metric.increased').direction
            );
            System.assertEquals(
                Decimal.valueOf('2'),
                metricDeltasByKey.get('metric.increased').delta
            );
            System.assertEquals(
                'Decreased',
                metricDeltasByKey.get('metric.decreased').direction
            );
            System.assertEquals(
                Decimal.valueOf('-7'),
                metricDeltasByKey.get('metric.decreased').delta
            );
            System.assertEquals(
                'Unchanged',
                metricDeltasByKey.get('metric.unchanged').direction
            );
            System.assertEquals(
                'Removed',
                metricDeltasByKey.get('metric.removed').direction
            );
            System.assertEquals(
                'New',
                metricDeltasByKey.get('metric.new').direction
            );

            Map<String, SecurityScanComparisonService.FindingDelta> findingDeltasByTitle = new Map<String, SecurityScanComparisonService.FindingDelta>();
            for (
                SecurityScanComparisonService.FindingDelta delta : result.findingDeltas
            ) {
                findingDeltasByTitle.put(delta.title, delta);
            }

            System.assertEquals(
                'Repeated',
                findingDeltasByTitle.get('Repeated finding').status
            );
            System.assertEquals(
                'Worsened',
                findingDeltasByTitle.get('Worsened finding').status
            );
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                findingDeltasByTitle.get('Worsened finding').evidenceType
            );
            System.assertEquals(
                'Improved',
                findingDeltasByTitle.get('Improved finding').status
            );
            System.assertEquals(
                SecurityEvidenceType.OBSERVED,
                findingDeltasByTitle.get('Improved finding').evidenceType
            );
            System.assertEquals(
                'Resolved',
                findingDeltasByTitle.get('Resolved finding').status
            );
            System.assertEquals(
                'New',
                findingDeltasByTitle.get('New finding').status
            );
            System.assertEquals(
                SecurityEvidenceType.POLICY_DRIFT,
                findingDeltasByTitle.get('New finding').evidenceType
            );
            System.assertEquals(
                'finding.improved.fp',
                findingDeltasByTitle.get('Improved finding').findingKey
            );

            Map<String, SecurityScanComparisonService.AssetDelta> assetDeltasByKey = new Map<String, SecurityScanComparisonService.AssetDelta>();
            for (
                SecurityScanComparisonService.AssetDelta delta : result.assetDeltas
            ) {
                assetDeltasByKey.put(delta.assetKey, delta);
            }

            System.assertEquals(
                'Changed',
                assetDeltasByKey.get('asset.changed').status
            );
            System.assert(
                assetDeltasByKey.get('asset.changed')
                    .changeSummary.contains('Changed fields')
            );
            System.assertEquals(
                'New',
                assetDeltasByKey.get('asset.new').status
            );
            System.assertEquals(
                'Removed',
                assetDeltasByKey.get('asset.removed').status
            );
        }
    }

    @IsTest
    static void compareScansExposesStructuredEvidenceCompletenessStates() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Evidence State Comparison Org',
                'Evidence State Comparison Org',
                true
            );
            Security_Scan__c completedBaseline = createScan(
                'CMP-EVIDENCE-COMPLETE-BASELINE',
                localSourceOrg,
                -60,
                'Completed'
            );
            Security_Scan__c warningCurrent = createScan(
                'CMP-EVIDENCE-WARNING-CURRENT',
                localSourceOrg,
                -50,
                'Completed With Warnings'
            );
            Security_Scan__c completedCurrent = createScan(
                'CMP-EVIDENCE-COMPLETE-CURRENT',
                localSourceOrg,
                -40,
                'Completed'
            );
            Security_Scan__c errorBaseline = createScan(
                'CMP-EVIDENCE-ERROR-BASELINE',
                localSourceOrg,
                -30,
                'Completed'
            );
            Security_Scan__c failedBaseline = createScan(
                'CMP-EVIDENCE-FAILED-BASELINE',
                localSourceOrg,
                -20,
                'Failed'
            );
            Security_Scan__c queuedBaseline = createScan(
                'CMP-EVIDENCE-QUEUED-BASELINE',
                localSourceOrg,
                -10,
                'Queued'
            );
            Security_Scan__c runningCurrent = createScan(
                'CMP-EVIDENCE-RUNNING-CURRENT',
                localSourceOrg,
                -5,
                'Running'
            );
            List<String> sensitiveSummarySentinels = new List<String>{
                'SUMMARY_SENTINEL',
                'SCANNER_LABEL_SENTINEL',
                'EXCEPTION_SENTINEL',
                'STACKTRACE_SENTINEL',
                'ENDPOINT_SENTINEL',
                'ADDRESS_SENTINEL',
                'AUTH_VALUE_SENTINEL',
                'CREDENTIAL_SENTINEL',
                'CERT_BODY_SENTINEL',
                'PRIVATE_MATERIAL_SENTINEL',
                'HEADER_SENTINEL'
            };
            completedBaseline.Summary__c = String.join(
                sensitiveSummarySentinels,
                ' '
            );
            completedBaseline.ErrorCount__c = 0;
            errorBaseline.ErrorCount__c = 2;
            failedBaseline.ErrorCount__c = null;
            queuedBaseline.ErrorCount__c = -3;
            Database.update(
                new List<Security_Scan__c>{
                    completedBaseline,
                    errorBaseline,
                    failedBaseline,
                    queuedBaseline
                },
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult warningResult = compareScansAsViewer(
                completedBaseline.Id,
                warningCurrent.Id
            );
            SecurityScanComparisonService.ComparisonResult errorResult = compareScansAsViewer(
                errorBaseline.Id,
                completedCurrent.Id
            );
            SecurityScanComparisonService.ComparisonResult failedResult = compareScansAsViewer(
                failedBaseline.Id,
                completedCurrent.Id
            );
            SecurityScanComparisonService.ComparisonResult queuedResult = compareScansAsViewer(
                queuedBaseline.Id,
                completedCurrent.Id
            );
            SecurityScanComparisonService.ComparisonResult runningResult = compareScansAsViewer(
                completedBaseline.Id,
                runningCurrent.Id
            );
            Test.stopTest();

            System.assertEquals('Ready', warningResult.status);
            assertBaselineEvidenceState(
                warningResult,
                false,
                'complete',
                'Complete',
                0
            );
            assertCurrentEvidenceState(
                warningResult,
                true,
                'warnings',
                'Warnings',
                0
            );
            System.assertEquals(
                true,
                warningResult.comparisonEvidenceIncomplete
            );
            assertEvidenceFieldsDoNotContain(
                warningResult,
                sensitiveSummarySentinels
            );

            assertBaselineEvidenceState(
                errorResult,
                true,
                'errors',
                'Errors',
                2
            );
            assertCurrentEvidenceState(
                errorResult,
                false,
                'complete',
                'Complete',
                0
            );
            System.assertEquals(true, errorResult.comparisonEvidenceIncomplete);

            assertBaselineEvidenceState(
                failedResult,
                true,
                'unknown_error',
                'Unknown/Error',
                0
            );
            System.assertEquals(
                true,
                failedResult.comparisonEvidenceIncomplete
            );

            assertBaselineEvidenceState(
                queuedResult,
                true,
                'not_determined',
                'Not Determined',
                0
            );
            System.assertEquals(
                true,
                queuedResult.comparisonEvidenceIncomplete
            );

            assertCurrentEvidenceState(
                runningResult,
                true,
                'not_determined',
                'Not Determined',
                0
            );
            System.assertEquals(
                true,
                runningResult.comparisonEvidenceIncomplete
            );
        }
    }

    @IsTest
    static void compareScansRejectsMissingInputsAndMismatchedLegacyOrgIds() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c deletedScan = createLegacyNullSourceScan(
                'CMP-REJECT-DELETED',
                UserInfo.getOrganizationId(),
                -40
            );
            Security_Scan__c baselineScan = createLegacyNullSourceScan(
                'CMP-REJECT-LEGACY-A',
                UserInfo.getOrganizationId(),
                -30
            );
            Security_Scan__c currentScan = createLegacyNullSourceScan(
                'CMP-REJECT-LEGACY-B',
                'ORG_TEST_0008',
                -5
            );
            Database.delete(deletedScan, AccessLevel.SYSTEM_MODE);
            Test.startTest();
            SecurityScanComparisonService.ComparisonResult nullResult = compareScansAsViewer(
                null,
                currentScan.Id
            );
            SecurityScanComparisonService.ComparisonResult deletedResult = compareScansAsViewer(
                deletedScan.Id,
                currentScan.Id
            );
            SecurityScanComparisonService.ComparisonResult mismatchedLegacyResult = compareScansAsViewer(
                baselineScan.Id,
                currentScan.Id
            );
            Test.stopTest();

            System.assertEquals('Rejected', nullResult.status);
            System.assert(
                nullResult.message.contains(
                    'Both baselineScanId and currentScanId'
                )
            );
            System.assertEquals('Rejected', deletedResult.status);
            System.assert(deletedResult.message.contains('not found'));
            System.assertEquals('Rejected', mismatchedLegacyResult.status);
            System.assert(
                mismatchedLegacyResult.message.contains(
                    'Legacy scans can only be compared'
                )
            );
        }
    }

    @IsTest
    static void topIssuesComparisonDoesNotInferResolvedFindingsFromRetainedAbsence() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Top Issues Comparison Org',
                'Top Issues Comparison Org',
                true
            );
            Security_Scan__c baselineScan = createScan(
                'CMP-TOP-ISSUES-BASELINE',
                localSourceOrg,
                -30,
                'Completed',
                'TopIssues'
            );
            Security_Scan__c currentScan = createScan(
                'CMP-TOP-ISSUES-CURRENT',
                localSourceOrg,
                -10,
                'Completed',
                'TopIssues'
            );
            insertFinding(
                baselineScan.Id,
                'finding.retention.bounded',
                'finding.retention.bounded.fp',
                'Retained baseline finding',
                'High',
                SecurityEvidenceType.OBSERVED
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult result = compareScansAsViewer(
                baselineScan.Id,
                currentScan.Id
            );
            Test.stopTest();

            System.assertEquals('Ready', result.status);
            System.assertEquals(true, result.comparisonEvidenceIncomplete);
            System.assertEquals(
                'retention_depth_reached_by_design',
                result.baselineScanEvidenceState
            );
            System.assertEquals(
                'retention_depth_reached_by_design',
                result.currentScanEvidenceState
            );
            System.assertEquals(0, result.resolvedFindingCount);
            System.assertEquals(0, result.findingDeltas.size());
        }
    }

    @IsTest
    static void resolvedInferenceRequiresUsableCurrentFamilyEvidence() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Resolved Family Evidence Org',
                'Resolved Family Evidence Org',
                true
            );
            List<String> states = new List<String>{
                'scanner_error',
                'unavailable',
                'observed',
                'zero_observed'
            };
            Map<String, SecurityScanComparisonService.ComparisonResult> resultsByState = new Map<String, SecurityScanComparisonService.ComparisonResult>();

            for (Integer index = 0; index < states.size(); index++) {
                String state = states[index];
                Security_Scan__c baselineScan = createScan(
                    'CMP-FAMILY-BASE-' + state,
                    localSourceOrg,
                    -40 + index,
                    'Completed'
                );
                Security_Scan__c currentScan = createScan(
                    'CMP-FAMILY-CURRENT-' + state,
                    localSourceOrg,
                    -20 + index,
                    'Completed'
                );
                insertFindingWithFamily(
                    baselineScan.Id,
                    'finding.family.' + state,
                    'finding.family.' + state + '.fp',
                    'Family finding ' + state,
                    'High',
                    SecurityEvidenceType.OBSERVED,
                    'permission_risk'
                );
                insertScannerFamilyStatusDetail(
                    currentScan.Id,
                    'permission_risk',
                    state,
                    state == 'unavailable'
                        ? 'capacity_truncated'
                        : state == 'observed'
                              ? 'source_visibility_limited'
                              : 'metrics_observed'
                );
                resultsByState.put(
                    state,
                    compareScansAsViewer(baselineScan.Id, currentScan.Id)
                );
            }

            System.assertEquals(
                0,
                resultsByState.get('scanner_error').resolvedFindingCount
            );
            System.assertEquals(
                0,
                resultsByState.get('unavailable').resolvedFindingCount,
                'Capacity-truncated evidence is persisted as unavailable.'
            );
            System.assertEquals(
                1,
                resultsByState.get('observed').resolvedFindingCount
            );
            System.assertEquals(
                1,
                resultsByState.get('zero_observed').resolvedFindingCount
            );
            System.assert(
                resultsByState.get('scanner_error')
                    .message.contains('scanner-family evidence was not usable')
            );
            System.assert(
                resultsByState.get('unavailable')
                    .message.contains('scanner-family evidence was not usable')
            );
        }
    }

    @IsTest
    static void resolvedInferenceFailsClosedForDuplicateFamilyStatuses() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Duplicate Family Status Org',
                'Duplicate Family Status Org',
                true
            );
            List<String> unusablePairs = new List<String>{
                'observed|unavailable',
                'zero_observed|scanner_error',
                'unknown|observed'
            };
            Integer scenarioIndex = 0;

            for (String pair : unusablePairs) {
                List<String> states = pair.split('\\|');
                for (Integer order = 0; order < 2; order++) {
                    Security_Scan__c baselineScan = createScan(
                        'CMP-DUP-FAMILY-BASE-' + scenarioIndex,
                        localSourceOrg,
                        -80 + scenarioIndex,
                        'Completed'
                    );
                    Security_Scan__c currentScan = createScan(
                        'CMP-DUP-FAMILY-CURRENT-' + scenarioIndex,
                        localSourceOrg,
                        -60 + scenarioIndex,
                        'Completed'
                    );
                    insertFindingWithFamily(
                        baselineScan.Id,
                        'finding.duplicate.' + scenarioIndex,
                        'finding.duplicate.' + scenarioIndex + '.fp',
                        'Duplicate family finding ' + scenarioIndex,
                        'High',
                        SecurityEvidenceType.OBSERVED,
                        'auth_sessions'
                    );
                    String firstState = states[order];
                    String secondState = states[1 - order];
                    insertScannerFamilyStatusDetail(
                        currentScan.Id,
                        'auth_sessions',
                        firstState,
                        'metrics_observed',
                        'first'
                    );
                    insertScannerFamilyStatusDetail(
                        currentScan.Id,
                        'auth_sessions',
                        secondState,
                        'metrics_observed',
                        'second'
                    );
                    if (scenarioIndex == 0) {
                        insertScannerFamilyStatusDetail(
                            currentScan.Id,
                            '',
                            'observed',
                            'metrics_observed',
                            'malformed'
                        );
                    }

                    SecurityScanComparisonService.ComparisonResult result = compareScansAsViewer(
                        baselineScan.Id,
                        currentScan.Id
                    );
                    System.assertEquals(
                        0,
                        result.resolvedFindingCount,
                        pair + ' must fail closed in insertion order ' + order
                    );
                    scenarioIndex++;
                }
            }

            Security_Scan__c usableBaseline = createScan(
                'CMP-DUP-FAMILY-USABLE-BASE',
                localSourceOrg,
                -40,
                'Completed'
            );
            Security_Scan__c usableCurrent = createScan(
                'CMP-DUP-FAMILY-USABLE-CURRENT',
                localSourceOrg,
                -20,
                'Completed'
            );
            insertFindingWithFamily(
                usableBaseline.Id,
                'finding.duplicate.usable',
                'finding.duplicate.usable.fp',
                'Duplicate usable family finding',
                'High',
                SecurityEvidenceType.OBSERVED,
                'auth_sessions'
            );
            insertScannerFamilyStatusDetail(
                usableCurrent.Id,
                'auth_sessions',
                'observed',
                'metrics_observed',
                'first'
            );
            insertScannerFamilyStatusDetail(
                usableCurrent.Id,
                'auth_sessions',
                'zero_observed',
                'metrics_observed',
                'second'
            );

            SecurityScanComparisonService.ComparisonResult usableResult = compareScansAsViewer(
                usableBaseline.Id,
                usableCurrent.Id
            );
            System.assertEquals(1, usableResult.resolvedFindingCount);
        }
    }

    @IsTest
    static void resolvedInferenceUsesDerivedFamilyAndGatesEachFamilyIndependently() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Resolved Attribution Org',
                'Resolved Attribution Org',
                true
            );
            Security_Scan__c derivedBaseline = createScan(
                'CMP-DERIVED-BASELINE',
                localSourceOrg,
                -40,
                'Completed'
            );
            Security_Scan__c derivedObservedCurrent = createScan(
                'CMP-DERIVED-OBSERVED-CURRENT',
                localSourceOrg,
                -30,
                'Completed'
            );
            Security_Scan__c derivedErrorCurrent = createScan(
                'CMP-DERIVED-ERROR-CURRENT',
                localSourceOrg,
                -20,
                'Completed'
            );
            Security_Finding__c derivedFinding = buildFinding(
                derivedBaseline.Id,
                'authsession.stale_session',
                'derived-family.fp',
                'Derived family finding',
                'High',
                SecurityEvidenceType.OBSERVED
            );
            derivedFinding.SourceObjectApiName__c = 'AuthSession';
            SecurityObservatoryTestAccess.insertRecord(derivedFinding);
            derivedFinding.ScannerFamilyKey__c = null;
            SecurityObservatoryTestAccess.updateRecord(derivedFinding);
            insertScannerFamilyStatusDetail(
                derivedObservedCurrent.Id,
                'auth_sessions',
                'observed',
                'metrics_observed'
            );
            insertScannerFamilyStatusDetail(
                derivedErrorCurrent.Id,
                'auth_sessions',
                'scanner_error',
                'family_execution_failed'
            );
            SecurityScanComparisonService.ComparisonResult derivedObservedResult = compareScansAsViewer(
                derivedBaseline.Id,
                derivedObservedCurrent.Id
            );
            System.assertEquals(
                1,
                derivedObservedResult.resolvedFindingCount,
                'The blank-key baseline finding should derive auth_sessions.'
            );
            SecurityScanComparisonService.ComparisonResult derivedErrorResult = compareScansAsViewer(
                derivedBaseline.Id,
                derivedErrorCurrent.Id
            );
            System.assertEquals(0, derivedErrorResult.resolvedFindingCount);
            System.assert(
                derivedErrorResult.message.contains(
                    'scanner-family evidence was not usable'
                )
            );

            Security_Scan__c baselineScan = createScan(
                'CMP-SIBLING-BASELINE',
                localSourceOrg,
                -39,
                'Completed'
            );
            Security_Scan__c currentScan = createScan(
                'CMP-SIBLING-CURRENT',
                localSourceOrg,
                -19,
                'Completed'
            );
            insertFindingWithFamily(
                baselineScan.Id,
                'finding.blocked.family',
                'finding.blocked.family.fp',
                'Blocked family finding',
                'High',
                SecurityEvidenceType.OBSERVED,
                'auth_sessions'
            );
            insertFindingWithFamily(
                baselineScan.Id,
                'finding.usable.family',
                'finding.usable.family.fp',
                'Usable family finding',
                'High',
                SecurityEvidenceType.OBSERVED,
                'login_history'
            );
            insertFinding(
                baselineScan.Id,
                'finding.unresolvable.family',
                'finding.unresolvable.family.fp',
                'Unresolvable family finding',
                'High',
                SecurityEvidenceType.OBSERVED
            );
            insertScannerFamilyStatusDetail(
                currentScan.Id,
                'auth_sessions',
                'scanner_error',
                'family_execution_failed'
            );
            insertScannerFamilyStatusDetail(
                currentScan.Id,
                'login_history',
                'observed',
                'metrics_observed'
            );

            SecurityScanComparisonService.ComparisonResult result = compareScansAsViewer(
                baselineScan.Id,
                currentScan.Id
            );
            System.assertEquals(1, result.resolvedFindingCount);
            System.assertEquals(1, result.findingDeltas.size());
            System.assertEquals(
                'Usable family finding',
                result.findingDeltas[0].title
            );
            System.assert(
                result.message.contains(
                    'scanner-family evidence was not usable'
                )
            );
        }
    }

    @IsTest
    static void compareScansAllowsEveryMatchingSupportedEvidenceLevel() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Evidence Level Comparison Org',
                'Evidence Level Comparison Org',
                true
            );
            List<String> evidenceLevels = new List<String>{
                'TopIssues',
                'Balanced',
                'Everything'
            };
            List<Id> baselineScanIds = new List<Id>();
            List<Id> currentScanIds = new List<Id>();
            Integer completedOffset = -90;

            for (String evidenceLevel : evidenceLevels) {
                Security_Scan__c baselineScan = createScan(
                    'CMP-LEVEL-' + evidenceLevel + '-BASELINE',
                    localSourceOrg,
                    completedOffset,
                    'Completed',
                    evidenceLevel
                );
                Security_Scan__c currentScan = createScan(
                    'CMP-LEVEL-' + evidenceLevel + '-CURRENT',
                    localSourceOrg,
                    completedOffset + 5,
                    'Completed',
                    evidenceLevel
                );
                baselineScanIds.add(baselineScan.Id);
                currentScanIds.add(currentScan.Id);
                insertMetric(
                    baselineScan.Id,
                    'metric.level.' + evidenceLevel,
                    'Evidence Level Metric',
                    1
                );
                insertMetric(
                    currentScan.Id,
                    'metric.level.' + evidenceLevel,
                    'Evidence Level Metric',
                    2
                );
                completedOffset += 20;
            }

            Test.startTest();
            for (Integer i = 0; i < evidenceLevels.size(); i++) {
                SecurityScanComparisonService.ComparisonResult result = compareScansAsViewer(
                    baselineScanIds[i],
                    currentScanIds[i]
                );
                System.assertEquals(
                    'Ready',
                    result.status,
                    evidenceLevels[i] + ' should remain comparable.'
                );
                System.assertEquals(1, result.metricDeltaCount);
                System.assertEquals(1, result.metricDeltas.size());
            }
            Test.stopTest();
        }
    }

    @IsTest
    static void compareScansReturnsUnavailableWithoutChildQueriesForMissingOrDifferentLevels() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Unavailable Evidence Comparison Org',
                'Unavailable Evidence Comparison Org',
                true
            );
            Security_Scan__c mismatchedBaseline = createScan(
                'CMP-LEVEL-MISMATCH-BASELINE',
                localSourceOrg,
                -80,
                'Completed',
                'TopIssues'
            );
            Security_Scan__c mismatchedCurrent = createScan(
                'CMP-LEVEL-MISMATCH-CURRENT',
                localSourceOrg,
                -75,
                'Completed',
                'Everything'
            );
            Security_Scan__c blankBaseline = createScan(
                'CMP-LEVEL-BLANK-BASELINE',
                localSourceOrg,
                -60,
                'Completed',
                null
            );
            Security_Scan__c presentCurrent = createScan(
                'CMP-LEVEL-PRESENT-CURRENT',
                localSourceOrg,
                -55,
                'Completed',
                'Balanced'
            );
            Security_Scan__c presentBaseline = createScan(
                'CMP-LEVEL-PRESENT-BASELINE',
                localSourceOrg,
                -40,
                'Completed',
                'Balanced'
            );
            Security_Scan__c blankCurrent = createScan(
                'CMP-LEVEL-BLANK-CURRENT',
                localSourceOrg,
                -35,
                'Completed',
                null
            );
            Security_Scan__c bothBlankBaseline = createScan(
                'CMP-LEVEL-BOTH-BLANK-BASELINE',
                localSourceOrg,
                -20,
                'Completed',
                null
            );
            Security_Scan__c bothBlankCurrent = createScan(
                'CMP-LEVEL-BOTH-BLANK-CURRENT',
                localSourceOrg,
                -15,
                'Completed',
                null
            );

            insertMetric(
                mismatchedCurrent.Id,
                'metric.must.not.compare',
                'Metric must not compare',
                1
            );
            insertHealthMetric(
                mismatchedBaseline.Id,
                'healthcheck.score',
                71,
                'HC_BASELINE_CONTEXT=STANDARD'
            );
            insertHealthMetric(
                mismatchedCurrent.Id,
                'healthcheck.score',
                60,
                'HC_BASELINE_CONTEXT=STANDARD'
            );
            insertFinding(
                mismatchedCurrent.Id,
                'finding.must.not.compare',
                'finding.must.not.compare.fp',
                'Finding must not compare',
                'High',
                SecurityEvidenceType.OBSERVED
            );
            insertSnapshot(
                mismatchedCurrent.Id,
                createAsset('asset.must.not.compare', 'Asset Must Not Compare')
                    .Id,
                'asset.must.not.compare',
                'Asset Must Not Compare',
                'must-not-compare-hash',
                'High',
                'OAuth 2.0',
                true,
                'Salesforce'
            );

            Test.startTest();
            Integer queryCountBefore = Limits.getQueries();
            SecurityScanComparisonService.ComparisonResult mismatchedResult = compareScansAsViewer(
                mismatchedBaseline.Id,
                mismatchedCurrent.Id
            );
            SecurityScanComparisonService.ComparisonResult blankBaselineResult = compareScansAsViewer(
                blankBaseline.Id,
                presentCurrent.Id
            );
            SecurityScanComparisonService.ComparisonResult blankCurrentResult = compareScansAsViewer(
                presentBaseline.Id,
                blankCurrent.Id
            );
            SecurityScanComparisonService.ComparisonResult bothBlankResult = compareScansAsViewer(
                bothBlankBaseline.Id,
                bothBlankCurrent.Id
            );
            Integer comparisonQueryCount =
                Limits.getQueries() - queryCountBefore;
            Test.stopTest();

            System.assertEquals(
                12,
                comparisonQueryCount,
                'Each evidence-level pair reads only scan headers and two bounded score/metric sets; findings and snapshots remain unqueried.'
            );
            System.assertEquals(71, mismatchedResult.baselineHealthCheckScore);
            System.assertEquals(60, mismatchedResult.currentHealthCheckScore);
            System.assertEquals(-11, mismatchedResult.healthCheckScoreChange);
            assertUnavailableNoDeltas(
                mismatchedResult,
                mismatchedBaseline.Id,
                mismatchedCurrent.Id
            );
            assertUnavailableNoDeltas(
                blankBaselineResult,
                blankBaseline.Id,
                presentCurrent.Id
            );
            assertUnavailableNoDeltas(
                blankCurrentResult,
                presentBaseline.Id,
                blankCurrent.Id
            );
            assertUnavailableNoDeltas(
                bothBlankResult,
                bothBlankBaseline.Id,
                bothBlankCurrent.Id
            );
        }
    }

    @IsTest
    static void getLatestComparisonDoesNotSkipMismatchedLatestScan() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Latest Evidence Comparison Org',
                'Latest Evidence Comparison Org',
                true
            );
            createScan(
                'CMP-LEVEL-LATEST-OLDEST',
                localSourceOrg,
                -45,
                'Completed',
                'Balanced'
            );
            Security_Scan__c previousScan = createScan(
                'CMP-LEVEL-LATEST-PREVIOUS',
                localSourceOrg,
                -30,
                'Completed',
                'Balanced'
            );
            Security_Scan__c currentScan = createScan(
                'CMP-LEVEL-LATEST-CURRENT',
                localSourceOrg,
                -10,
                'Completed',
                'Everything'
            );
            insertMetric(
                currentScan.Id,
                'metric.latest.must.not.compare',
                'Latest metric must not compare',
                2
            );

            Test.startTest();
            Integer queryCountBefore = Limits.getQueries();
            SecurityScanComparisonService.ComparisonResult result = getLatestComparisonAsViewer();
            Integer comparisonQueryCount =
                Limits.getQueries() - queryCountBefore;
            Test.stopTest();

            System.assertEquals(
                4,
                comparisonQueryCount,
                'Latest comparison should query the local source, actual latest two scan headers, and two bounded saved-score sets only.'
            );
            assertUnavailableNoDeltas(result, previousScan.Id, currentScan.Id);
        }
    }

    @IsTest
    static void unsupportedEvidenceLevelFailsClosedWithoutInference() {
        Security_Scan__c unsupportedScan = new Security_Scan__c(
            EffectiveEvidenceLevel__c = 'Unsupported'
        );
        Security_Scan__c supportedScan = new Security_Scan__c(
            EffectiveEvidenceLevel__c = 'Balanced'
        );

        System.assertEquals(
            SecurityScanComparisonService.EVIDENCE_LEVEL_UNAVAILABLE_MESSAGE,
            SecurityScanComparisonService.validateComparableEvidenceLevels(
                unsupportedScan,
                supportedScan
            )
        );
    }

    @IsTest
    static void compareScansRejectsCrossSourceOrgComparisons() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c firstSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Cross Source Org A',
                'Cross Source Org A',
                true
            );
            Security_Source_Org__c secondSourceOrg = createSourceOrg(
                'ORG_TEST_0009',
                'Cross Source Org B',
                'Cross Source Org B',
                false
            );
            Security_Scan__c baselineScan = createScan(
                'CMP-CROSS-A',
                firstSourceOrg,
                -20,
                'Completed'
            );
            Security_Scan__c currentScan = createScan(
                'CMP-CROSS-B',
                secondSourceOrg,
                -10,
                'Completed'
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult result = compareScansAsViewer(
                baselineScan.Id,
                currentScan.Id
            );
            Test.stopTest();

            System.assertEquals('Rejected', result.status);
            System.assert(result.message.contains('different source orgs'));
        }
    }

    @IsTest
    static void compareScansAllowsLegacyFallbackOnlyWhenBothScansUseNullSourceOrg() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Legacy Guard Org',
                'Legacy Guard Org',
                true
            );
            Security_Scan__c legacyBaseline = createLegacyNullSourceScan(
                'CMP-LEGACY-BASELINE',
                UserInfo.getOrganizationId(),
                -20
            );
            Security_Scan__c legacyCurrent = createLegacyNullSourceScan(
                'CMP-LEGACY-CURRENT',
                UserInfo.getOrganizationId(),
                -10
            );
            Security_Scan__c linkedCurrent = createScan(
                'CMP-LINKED-CURRENT',
                localSourceOrg,
                -5,
                'Completed'
            );

            insertMetric(
                legacyCurrent.Id,
                'Connected Apps',
                'metric.legacy',
                'Legacy Metric',
                1
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult allowedResult = compareScansAsViewer(
                legacyBaseline.Id,
                legacyCurrent.Id
            );
            SecurityScanComparisonService.ComparisonResult rejectedMixedResult = compareScansAsViewer(
                legacyBaseline.Id,
                linkedCurrent.Id
            );
            Test.stopTest();

            System.assertEquals('Ready', allowedResult.status);
            System.assertEquals(null, allowedResult.sourceOrgId);
            System.assertEquals('Rejected', rejectedMixedResult.status);
            System.assert(
                rejectedMixedResult.message.contains(
                    'both Source_Org__c lookups match or both are null'
                )
            );
        }
    }

    @IsTest
    static void compareScansHandlesEmptyBaselineOutputSafely() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Empty Comparison Org',
                'Empty Comparison Org',
                true
            );
            Security_Scan__c baselineScan = createScan(
                'CMP-EMPTY-BASELINE',
                localSourceOrg,
                -25,
                'Completed'
            );
            Security_Scan__c currentScan = createScan(
                'CMP-EMPTY-CURRENT',
                localSourceOrg,
                -5,
                'Completed'
            );

            insertMetric(
                currentScan.Id,
                'Connected Apps',
                'metric.only_current',
                'Only Current Metric',
                4
            );
            insertFinding(
                currentScan.Id,
                'finding.only.current',
                'finding.only.current.fp',
                'Only current finding',
                'Medium',
                SecurityEvidenceType.INFERRED
            );
            insertSnapshot(
                currentScan.Id,
                createAsset('asset.only.current', 'Only Current Asset').Id,
                'asset.only.current',
                'Only Current Asset',
                'current-only-hash',
                'Medium',
                'OAuth 2.0',
                false,
                'Salesforce'
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult result = compareScansAsViewer(
                baselineScan.Id,
                currentScan.Id
            );
            Test.stopTest();

            System.assertEquals('Ready', result.status);
            System.assertEquals(1, result.metricDeltaCount);
            System.assertEquals(1, result.newFindingCount);
            System.assertEquals(0, result.resolvedFindingCount);
            System.assertEquals(1, result.newAssetCount);
            System.assertEquals(0, result.changedAssetCount);
            System.assertEquals(0, result.removedAssetCount);
        }
    }

    @IsTest
    static void compareScansTruncatesBoundedMetricFindingAndAssetDeltas() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Bounded Comparison Org',
                'Bounded Comparison Org',
                true
            );
            Security_Scan__c baselineScan = createScan(
                'CMP-BOUNDED-BASELINE',
                localSourceOrg,
                -20,
                'Completed'
            );
            Security_Scan__c currentScan = createScan(
                'CMP-BOUNDED-CURRENT',
                localSourceOrg,
                -5,
                'Completed'
            );

            List<Security_Metric__c> metricsToInsert = new List<Security_Metric__c>();
            for (Integer index = 0; index < 101; index++) {
                metricsToInsert.add(
                    buildMetric(
                        currentScan.Id,
                        'Connected Apps',
                        'metric.bounded.' + index,
                        'Bounded Metric ' + index,
                        index
                    )
                );
            }
            SecurityObservatoryTestAccess.insertMetrics(metricsToInsert);
            List<Security_Finding__c> findingsToInsert = new List<Security_Finding__c>();
            for (Integer index = 0; index < 201; index++) {
                findingsToInsert.add(
                    buildFinding(
                        currentScan.Id,
                        'finding.bounded.' + index,
                        'finding.bounded.' + index + '.fp',
                        'Bounded finding ' + index,
                        'Medium',
                        SecurityEvidenceType.INFERRED
                    )
                );
            }
            SecurityObservatoryTestAccess.insertFindings(findingsToInsert);
            List<Security_Asset_Snapshot__c> snapshotsToInsert = new List<Security_Asset_Snapshot__c>();
            for (Integer index = 0; index < 201; index++) {
                snapshotsToInsert.add(
                    buildSnapshot(
                        currentScan.Id,
                        null,
                        'asset.bounded.' + index,
                        'Bounded Asset ' + index,
                        'bounded-hash-' + index,
                        'Low',
                        'OAuth 2.0',
                        false,
                        'Salesforce',
                        'New',
                        'Active',
                        'Connected App',
                        'ConnectedApplication'
                    )
                );
            }
            SecurityObservatoryTestAccess.insertAssetSnapshots(
                snapshotsToInsert
            );
            Test.startTest();
            SecurityScanComparisonService.ComparisonResult result = compareScansAsViewer(
                baselineScan.Id,
                currentScan.Id
            );
            Test.stopTest();

            System.assertEquals('Ready', result.status);
            System.assertEquals(101, result.metricDeltaCount);
            System.assertEquals(100, result.metricDeltas.size());
            System.assertEquals(true, result.metricDeltasTruncated);
            System.assertEquals(201, result.newFindingCount);
            System.assertEquals(200, result.findingDeltas.size());
            System.assertEquals(true, result.findingDeltasTruncated);
            System.assertEquals(201, result.newAssetCount);
            System.assertEquals(200, result.assetDeltas.size());
            System.assertEquals(true, result.assetDeltasTruncated);
            System.assert(result.message.contains('Metric deltas truncated'));
            System.assert(result.message.contains('Finding deltas truncated'));
            System.assert(result.message.contains('Asset deltas truncated'));
        }
    }

    @IsTest
    static void compareScansUsesFieldComparisonFallbackWhenSnapshotHashesAreBlank() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Field Drift Comparison Org',
                'Field Drift Comparison Org',
                true
            );
            Security_Scan__c baselineScan = createScan(
                'CMP-FIELD-BASELINE',
                localSourceOrg,
                -20,
                'Completed'
            );
            Security_Scan__c currentScan = createScan(
                'CMP-FIELD-CURRENT',
                localSourceOrg,
                -5,
                'Completed'
            );

            SecurityObservatoryTestAccess.insertRecord(
                buildSnapshot(
                    baselineScan.Id,
                    null,
                    'asset.field.drift',
                    'Baseline Named Credential',
                    null,
                    'Low',
                    'OAuth 2.0',
                    false,
                    'Salesforce',
                    'Unchanged',
                    'Active',
                    'Named Credential',
                    'NamedCredential'
                )
            );
            SecurityObservatoryTestAccess.insertRecord(
                buildSnapshot(
                    currentScan.Id,
                    null,
                    'asset.field.drift',
                    'Current Named Credential',
                    null,
                    'High',
                    'JWT Bearer',
                    true,
                    'Slack',
                    'Changed',
                    'Inactive',
                    'Named Credential',
                    'ExternalCredential'
                )
            );
            SecurityObservatoryTestAccess.insertRecord(
                buildFinding(
                    baselineScan.Id,
                    null,
                    null,
                    'Fallback key finding',
                    null,
                    SecurityEvidenceType.OBSERVED
                )
            );
            SecurityObservatoryTestAccess.insertRecord(
                buildFinding(
                    currentScan.Id,
                    null,
                    null,
                    'Fallback key finding',
                    null,
                    SecurityEvidenceType.OBSERVED
                )
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult result = compareScansAsViewer(
                baselineScan.Id,
                currentScan.Id
            );
            Test.stopTest();

            System.assertEquals('Ready', result.status);
            System.assertEquals(1, result.changedAssetCount);
            System.assertEquals(1, result.repeatedFindingCount);
            System.assertEquals('Changed', result.assetDeltas[0].status);
            System.assert(result.assetDeltas[0].changeSummary.contains('Name'));
            System.assert(
                result.assetDeltas[0].changeSummary.contains('Status')
            );
            System.assert(
                result.assetDeltas[0].changeSummary.contains('Risk Level')
            );
            System.assert(
                result.assetDeltas[0]
                    .changeSummary.contains('Authentication Type')
            );
            System.assert(
                result.assetDeltas[0].changeSummary.contains('Public Exposure')
            );
            System.assert(
                result.assetDeltas[0].changeSummary.contains('External System')
            );
            System.assert(
                result.assetDeltas[0].changeSummary.contains('Source Object')
            );
            System.assertEquals(
                'Fallback key finding',
                result.findingDeltas[0].title
            );
            System.assertEquals(null, result.findingDeltas[0].findingKey);
        }
    }

    @IsTest
    static void compareScansSparseCurrentConnectedAppSnapshotsDoNotCreateFalseRemoved() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Sparse Current Comparison Org',
                'Sparse Current Comparison Org',
                true
            );
            Security_Scan__c baselineScan = createScan(
                'CMP-SPARSE-CURRENT-BASELINE',
                localSourceOrg,
                -30,
                'Completed'
            );
            Security_Scan__c currentScan = createScan(
                'CMP-SPARSE-CURRENT',
                localSourceOrg,
                -10,
                'Completed'
            );

            insertMetric(
                baselineScan.Id,
                'Connected Apps',
                'connected_apps.total_count',
                'Connected Apps',
                3
            );
            insertMetric(
                currentScan.Id,
                'Connected Apps',
                'connected_apps.total_count',
                'Connected Apps',
                3
            );

            insertSnapshot(
                baselineScan.Id,
                createAsset('asset.same.baseline', 'Same Asset Baseline').Id,
                'asset.same',
                'Same Asset',
                'same-hash',
                'Info',
                'OAuth 2.0',
                false,
                'Salesforce',
                'Unchanged',
                'Active'
            );
            insertSnapshot(
                baselineScan.Id,
                createAsset('asset.changed.baseline', 'Changed Asset Baseline')
                    .Id,
                'asset.changed',
                'Changed Asset',
                'baseline-hash',
                'Medium',
                'OAuth 2.0',
                false,
                'Salesforce',
                'Unchanged',
                'Active'
            );
            insertSnapshot(
                baselineScan.Id,
                createAsset('asset.removed.baseline', 'Removed Asset Baseline')
                    .Id,
                'asset.removed',
                'Removed Asset',
                'removed-hash',
                'Low',
                'OAuth 2.0',
                false,
                'Salesforce',
                'Unchanged',
                'Active'
            );

            insertSnapshot(
                currentScan.Id,
                createAsset('asset.changed.current', 'Changed Asset Current')
                    .Id,
                'asset.changed',
                'Changed Asset',
                'current-hash',
                'High',
                'OAuth 2.0',
                true,
                'Salesforce',
                'Changed',
                'Active'
            );
            insertSnapshot(
                currentScan.Id,
                createAsset('asset.new.current', 'New Asset Current').Id,
                'asset.new',
                'New Asset',
                'new-hash',
                'Medium',
                'OAuth 2.0',
                false,
                'Salesforce',
                'New',
                'Active'
            );
            insertSnapshot(
                currentScan.Id,
                createAsset('asset.removed.current', 'Removed Asset Current')
                    .Id,
                'asset.removed',
                'Removed Asset',
                'removed-hash',
                'Low',
                'OAuth 2.0',
                false,
                'Salesforce',
                'Removed',
                'Retired'
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult result = compareScansAsViewer(
                baselineScan.Id,
                currentScan.Id
            );
            Test.stopTest();

            System.assertEquals('Ready', result.status);
            System.assertEquals(1, result.changedAssetCount);
            System.assertEquals(1, result.newAssetCount);
            System.assertEquals(1, result.removedAssetCount);
            System.assert(result.message.contains('sparse snapshot capture'));
            System.assert(
                result.message.contains('not interpreted as New or Removed')
            );

            Map<String, SecurityScanComparisonService.AssetDelta> assetDeltasByKey = new Map<String, SecurityScanComparisonService.AssetDelta>();
            for (
                SecurityScanComparisonService.AssetDelta delta : result.assetDeltas
            ) {
                assetDeltasByKey.put(delta.assetKey, delta);
            }

            System.assertEquals(null, assetDeltasByKey.get('asset.same'));
            System.assertEquals(
                'Changed',
                assetDeltasByKey.get('asset.changed').status
            );
            System.assertEquals(
                'New',
                assetDeltasByKey.get('asset.new').status
            );
            System.assertEquals(
                'Removed',
                assetDeltasByKey.get('asset.removed').status
            );
        }
    }

    @IsTest
    static void compareScansInfersSparseCurrentOnlyConnectedAppSnapshotStatuses() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Sparse Inference Comparison Org',
                'Sparse Inference Comparison Org',
                true
            );
            Security_Scan__c baselineScan = createScan(
                'CMP-SPARSE-INFER-BASELINE',
                localSourceOrg,
                -20,
                'Completed'
            );
            Security_Scan__c currentScan = createScan(
                'CMP-SPARSE-INFER-CURRENT',
                localSourceOrg,
                -5,
                'Completed'
            );

            insertMetric(
                baselineScan.Id,
                'Connected Apps',
                'connected_apps.total_count',
                'Connected Apps',
                5
            );
            insertMetric(
                currentScan.Id,
                'Connected Apps',
                'connected_apps.total_count',
                'Connected Apps',
                5
            );

            SecurityObservatoryTestAccess.insertRecord(
                buildSnapshot(
                    currentScan.Id,
                    null,
                    'asset.sparse.new',
                    'Sparse New App',
                    'sparse-new-hash',
                    'Medium',
                    'OAuth 2.0',
                    false,
                    'Salesforce',
                    'New',
                    'Active',
                    'Connected App',
                    'ConnectedApplication'
                )
            );
            SecurityObservatoryTestAccess.insertRecord(
                buildSnapshot(
                    currentScan.Id,
                    null,
                    'asset.sparse.changed',
                    'Sparse Changed App',
                    'sparse-changed-hash',
                    'High',
                    'OAuth 2.0',
                    true,
                    'Salesforce',
                    'Changed',
                    'Active',
                    'Connected App',
                    'ConnectedApplication'
                )
            );
            SecurityObservatoryTestAccess.insertRecord(
                buildSnapshot(
                    currentScan.Id,
                    null,
                    'asset.sparse.removed',
                    'Sparse Removed App',
                    'sparse-removed-hash',
                    'Low',
                    'OAuth 2.0',
                    false,
                    'Salesforce',
                    'Removed',
                    'Retired',
                    'Connected App',
                    'ConnectedApplication'
                )
            );
            SecurityObservatoryTestAccess.insertRecord(
                buildSnapshot(
                    currentScan.Id,
                    null,
                    'asset.sparse.omitted',
                    'Sparse Omitted App',
                    'sparse-omitted-hash',
                    'Info',
                    'OAuth 2.0',
                    false,
                    'Salesforce',
                    'Unchanged',
                    'Active',
                    'Connected App',
                    'ConnectedApplication'
                )
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult result = compareScansAsViewer(
                baselineScan.Id,
                currentScan.Id
            );
            Test.stopTest();

            System.assertEquals('Ready', result.status);
            System.assertEquals(1, result.newAssetCount);
            System.assertEquals(1, result.changedAssetCount);
            System.assertEquals(1, result.removedAssetCount);
            System.assert(result.message.contains('sparse snapshot capture'));
            System.assert(
                result.message.contains('1 Connected App comparison candidate')
            );

            Map<String, SecurityScanComparisonService.AssetDelta> assetDeltasByKey = new Map<String, SecurityScanComparisonService.AssetDelta>();
            for (
                SecurityScanComparisonService.AssetDelta delta : result.assetDeltas
            ) {
                assetDeltasByKey.put(delta.assetKey, delta);
            }

            System.assertEquals(
                'New',
                assetDeltasByKey.get('asset.sparse.new').status
            );
            System.assertEquals(
                'Changed',
                assetDeltasByKey.get('asset.sparse.changed').status
            );
            System.assertEquals(
                'Removed',
                assetDeltasByKey.get('asset.sparse.removed').status
            );
            System.assertEquals(
                null,
                assetDeltasByKey.get('asset.sparse.omitted')
            );
        }
    }

    @IsTest
    static void compareScansSparseToSparseConnectedAppSnapshotsAvoidFalseNewAndRemoved() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'Sparse Pair Comparison Org',
                'Sparse Pair Comparison Org',
                true
            );
            Security_Scan__c baselineScan = createScan(
                'CMP-SPARSE-PAIR-BASELINE',
                localSourceOrg,
                -20,
                'Completed'
            );
            Security_Scan__c currentScan = createScan(
                'CMP-SPARSE-PAIR-CURRENT',
                localSourceOrg,
                -10,
                'Completed'
            );

            insertMetric(
                baselineScan.Id,
                'Connected Apps',
                'connected_apps.total_count',
                'Connected Apps',
                2
            );
            insertMetric(
                currentScan.Id,
                'Connected Apps',
                'connected_apps.total_count',
                'Connected Apps',
                2
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult result = compareScansAsViewer(
                baselineScan.Id,
                currentScan.Id
            );
            Test.stopTest();

            System.assertEquals('Ready', result.status);
            System.assertEquals(0, result.changedAssetCount);
            System.assertEquals(0, result.newAssetCount);
            System.assertEquals(0, result.removedAssetCount);
            System.assertEquals(0, result.assetDeltas.size());
            System.assert(result.message.contains('sparse snapshot capture'));
        }
    }

    @IsTest
    static void legacyAggregateDateKeyMatchesStableKeyWithoutCollapsingRecords() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmp081'
        );
        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createSourceOrg(
                UserInfo.getOrganizationId(),
                'REQ081 Comparison Org',
                'REQ081 Comparison Org',
                true
            );
            Security_Scan__c baselineScan = createScan(
                'CMP-REQ081-BASELINE',
                localSourceOrg,
                -20,
                'Completed'
            );
            Security_Scan__c currentScan = createScan(
                'CMP-REQ081-CURRENT',
                localSourceOrg,
                -10,
                'Completed'
            );
            Date legacyDate = Date.today().addDays(-20);
            String ruleKey = 'login.failed_attempts_detected';
            String legacyFingerprint = EncodingUtil.convertToHex(
                    Crypto.generateDigest(
                        'SHA-256',
                        Blob.valueOf(ruleKey + '|' + String.valueOf(legacyDate))
                    )
                )
                .left(24);
            String stableFingerprint = EncodingUtil.convertToHex(
                    Crypto.generateDigest('SHA-256', Blob.valueOf(ruleKey))
                )
                .left(24);
            Security_Finding__c legacyFinding = buildFinding(
                baselineScan.Id,
                ruleKey + ':' + legacyFingerprint,
                legacyFingerprint,
                'Legacy aggregate finding',
                'Medium',
                SecurityEvidenceType.OBSERVED
            );
            legacyFinding.ScanDate__c = legacyDate;
            SecurityObservatoryTestAccess.insertRecord(legacyFinding);
            insertFinding(
                currentScan.Id,
                ruleKey + ':' + stableFingerprint,
                stableFingerprint,
                'Stable aggregate finding',
                'Medium',
                SecurityEvidenceType.OBSERVED
            );
            insertFinding(
                currentScan.Id,
                'account_policy.record:111111111111111111111111',
                '111111111111111111111111',
                'Per-record finding one',
                'Low',
                SecurityEvidenceType.OBSERVED
            );
            insertFinding(
                currentScan.Id,
                'account_policy.record:222222222222222222222222',
                '222222222222222222222222',
                'Per-record finding two',
                'Low',
                SecurityEvidenceType.OBSERVED
            );

            SecurityScanComparisonService.ComparisonResult result = SecurityScanComparisonService.compareScans(
                baselineScan.Id,
                currentScan.Id
            );

            System.assertEquals(1, result.repeatedFindingCount);
            System.assertEquals(2, result.newFindingCount);
            System.assertEquals(0, result.resolvedFindingCount);
            Set<String> newFindingTitles = new Set<String>();
            for (
                SecurityScanComparisonService.FindingDelta delta : result.findingDeltas
            ) {
                if (delta.status == 'New') {
                    newFindingTitles.add(delta.title);
                }
            }
            System.assertEquals(
                new Set<String>{
                    'Per-record finding one',
                    'Per-record finding two'
                },
                newFindingTitles
            );
        }
    }

    @IsTest
    static void malformedNonLegacyAndStableFindingKeysPassThrough() {
        Date scanDate = Date.today().addDays(-3);
        String ruleKey = 'login.failed_attempts_detected';
        String stableFingerprint = EncodingUtil.convertToHex(
                Crypto.generateDigest('SHA-256', Blob.valueOf(ruleKey))
            )
            .left(24);

        Security_Finding__c stableFinding = buildFinding(
            null,
            ruleKey + ':' + stableFingerprint,
            stableFingerprint,
            'Stable key',
            'Medium',
            SecurityEvidenceType.OBSERVED
        );
        stableFinding.ScanDate__c = scanDate;
        System.assertEquals(
            stableFinding.FindingKey__c,
            SecurityScanComparisonService.getCanonicalAggregateFindingKey(
                stableFinding
            )
        );

        Security_Finding__c malformedFinding = buildFinding(
            null,
            ruleKey + ':not-a-fingerprint',
            'not-a-fingerprint',
            'Malformed key',
            'Medium',
            SecurityEvidenceType.OBSERVED
        );
        malformedFinding.ScanDate__c = scanDate;
        System.assertEquals(
            malformedFinding.FindingKey__c,
            SecurityScanComparisonService.getCanonicalAggregateFindingKey(
                malformedFinding
            )
        );

        String arbitraryRuleKey = 'account_policy.record';
        String arbitraryLegacyFingerprint = EncodingUtil.convertToHex(
                Crypto.generateDigest(
                    'SHA-256',
                    Blob.valueOf(
                        arbitraryRuleKey + '|' + String.valueOf(scanDate)
                    )
                )
            )
            .left(24);
        Security_Finding__c nonLegacyFinding = buildFinding(
            null,
            arbitraryRuleKey + ':' + arbitraryLegacyFingerprint,
            arbitraryLegacyFingerprint,
            'Non-legacy rule key',
            'Low',
            SecurityEvidenceType.OBSERVED
        );
        nonLegacyFinding.ScanDate__c = scanDate;
        System.assertEquals(
            nonLegacyFinding.FindingKey__c,
            SecurityScanComparisonService.getCanonicalAggregateFindingKey(
                nonLegacyFinding
            )
        );
    }

    @IsTest
    static void canonicalAggregateKeyRequiresMatchingLegacyDateFingerprint() {
        Date legacyDate = Date.valueOf('2026-09-10');
        String ruleKey = 'login.failed_attempts_detected';
        String legacyFingerprint = '936ff4ac79212156dc64497e';
        String stableKey = 'login.failed_attempts_detected:79fe8e924dfafb4e60f2cad2';

        Security_Finding__c validLegacyFinding = buildFinding(
            null,
            ruleKey + ':' + legacyFingerprint,
            legacyFingerprint,
            'Literal legacy aggregate key',
            'Medium',
            SecurityEvidenceType.OBSERVED
        );
        validLegacyFinding.ScanDate__c = legacyDate;
        System.assertEquals(
            stableKey,
            SecurityScanComparisonService.getCanonicalAggregateFindingKey(
                validLegacyFinding
            ),
            'The known legacy vector should canonicalise to its stable key.'
        );

        List<Security_Finding__c> invalidLegacyFindings = new List<Security_Finding__c>();

        Security_Finding__c wrongDateFinding = buildFinding(
            null,
            ruleKey + ':' + legacyFingerprint,
            legacyFingerprint,
            'Wrong legacy scan date',
            'Medium',
            SecurityEvidenceType.OBSERVED
        );
        wrongDateFinding.ScanDate__c = legacyDate.addDays(1);
        invalidLegacyFindings.add(wrongDateFinding);

        String arbitraryFingerprint = '0123456789abcdef01234567';
        Security_Finding__c arbitraryFingerprintFinding = buildFinding(
            null,
            ruleKey + ':' + arbitraryFingerprint,
            arbitraryFingerprint,
            'Arbitrary 24 hex fingerprint',
            'Medium',
            SecurityEvidenceType.OBSERVED
        );
        arbitraryFingerprintFinding.ScanDate__c = legacyDate;
        invalidLegacyFindings.add(arbitraryFingerprintFinding);

        Security_Finding__c nullDateFinding = buildFinding(
            null,
            ruleKey + ':' + legacyFingerprint,
            legacyFingerprint,
            'Null scan date',
            'Medium',
            SecurityEvidenceType.OBSERVED
        );
        nullDateFinding.ScanDate__c = null;
        invalidLegacyFindings.add(nullDateFinding);

        String nonHexFingerprint = '0123456789abcdef0123456g';
        Security_Finding__c nonHexFinding = buildFinding(
            null,
            ruleKey + ':' + nonHexFingerprint,
            nonHexFingerprint,
            'Non-hex fingerprint',
            'Medium',
            SecurityEvidenceType.OBSERVED
        );
        nonHexFinding.ScanDate__c = legacyDate;
        invalidLegacyFindings.add(nonHexFinding);

        String longFingerprint = '0123456789abcdef0123456789abcdef01234567';
        Security_Finding__c loginUserFinding = buildFinding(
            null,
            'login.failed_user:' + longFingerprint,
            longFingerprint,
            'Login user style key',
            'Medium',
            SecurityEvidenceType.OBSERVED
        );
        loginUserFinding.ScanDate__c = legacyDate;
        invalidLegacyFindings.add(loginUserFinding);

        Security_Finding__c mismatchedSuffixFinding = buildFinding(
            null,
            ruleKey + ':' + legacyFingerprint,
            arbitraryFingerprint,
            'Mismatched key suffix and fingerprint',
            'Medium',
            SecurityEvidenceType.OBSERVED
        );
        mismatchedSuffixFinding.ScanDate__c = legacyDate;
        invalidLegacyFindings.add(mismatchedSuffixFinding);

        for (Security_Finding__c finding : invalidLegacyFindings) {
            System.assertEquals(
                finding.FindingKey__c,
                SecurityScanComparisonService.getCanonicalAggregateFindingKey(
                    finding
                ),
                'Invalid legacy fingerprint inputs must retain FindingKey__c: ' +
                finding.Title__c
            );
        }
    }

    private static Security_Source_Org__c createSourceOrg(
        String orgId,
        String name,
        String alias,
        Boolean isLocal
    ) {
        Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.createSourceOrg(
            orgId,
            name,
            isLocal
        );
        sourceOrg.Org_Alias__c = alias;
        SecurityObservatoryTestAccess.updateRecord(sourceOrg);
        return sourceOrg;
    }

    private static Security_Scan__c createScan(
        String correlationId,
        Security_Source_Org__c sourceOrg,
        Integer completedMinutesOffset,
        String status
    ) {
        return createScan(
            correlationId,
            sourceOrg,
            completedMinutesOffset,
            status,
            'Balanced'
        );
    }

    private static Security_Scan__c createScan(
        String correlationId,
        Security_Source_Org__c sourceOrg,
        Integer completedMinutesOffset,
        String status,
        String effectiveEvidenceLevel
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = status;
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now().addMinutes(completedMinutesOffset - 5);
        scan.CompletedAt__c = System.now().addMinutes(completedMinutesOffset);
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
        scan.Summary__c = 'Comparison test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        scan.EffectiveEvidenceLevel__c = effectiveEvidenceLevel;
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static Security_Scan__c createLegacyNullSourceScan(
        String correlationId,
        String sourceOrgId,
        Integer completedMinutesOffset
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Completed';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now().addMinutes(completedMinutesOffset - 5);
        scan.CompletedAt__c = System.now().addMinutes(completedMinutesOffset);
        scan.DurationMilliseconds__c = 1000;
        scan.TotalFindings__c = 0;
        scan.ErrorCount__c = 0;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.SourceOrgId__c = sourceOrgId;
        scan.SourceOrgName__c = 'Legacy Org';
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Legacy comparison test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        scan.EffectiveEvidenceLevel__c = 'Balanced';
        SecurityObservatoryTestAccess.insertScan(scan);

        Security_Scan__c legacyScan = [
            SELECT Source_Org__c
            FROM Security_Scan__c
            WHERE Id = :scan.Id
            LIMIT 1
        ];
        legacyScan.put('Source_Org__c', null);
        SecurityObservatoryTestAccess.updateRecord(legacyScan);
        return scan;
    }

    private static void assertUnavailableNoDeltas(
        SecurityScanComparisonService.ComparisonResult result,
        Id expectedBaselineScanId,
        Id expectedCurrentScanId
    ) {
        System.assertEquals('Unavailable', result.status);
        System.assertEquals(
            SecurityScanComparisonService.EVIDENCE_LEVEL_UNAVAILABLE_MESSAGE,
            result.message
        );
        System.assertEquals(expectedBaselineScanId, result.baselineScanId);
        System.assertEquals(expectedCurrentScanId, result.currentScanId);
        System.assertEquals(0, result.metricDeltaCount);
        System.assertEquals(0, result.newFindingCount);
        System.assertEquals(0, result.resolvedFindingCount);
        System.assertEquals(0, result.repeatedFindingCount);
        System.assertEquals(0, result.worsenedFindingCount);
        System.assertEquals(0, result.improvedFindingCount);
        System.assertEquals(0, result.newAssetCount);
        System.assertEquals(0, result.removedAssetCount);
        System.assertEquals(0, result.changedAssetCount);
        System.assertEquals(0, result.metricDeltas.size());
        System.assertEquals(0, result.findingDeltas.size());
        System.assertEquals(0, result.assetDeltas.size());
    }

    private static void assertBaselineEvidenceState(
        SecurityScanComparisonService.ComparisonResult result,
        Boolean hasIncompleteEvidence,
        String evidenceState,
        String evidenceStateLabel,
        Integer scannerErrorCount
    ) {
        System.assertEquals(
            hasIncompleteEvidence,
            result.baselineScanHasIncompleteEvidence
        );
        System.assertEquals(evidenceState, result.baselineScanEvidenceState);
        System.assertEquals(
            evidenceStateLabel,
            result.baselineScanEvidenceStateLabel
        );
        System.assertEquals(
            scannerErrorCount,
            result.baselineScanScannerErrorCount
        );
    }

    private static void assertCurrentEvidenceState(
        SecurityScanComparisonService.ComparisonResult result,
        Boolean hasIncompleteEvidence,
        String evidenceState,
        String evidenceStateLabel,
        Integer scannerErrorCount
    ) {
        System.assertEquals(
            hasIncompleteEvidence,
            result.currentScanHasIncompleteEvidence
        );
        System.assertEquals(evidenceState, result.currentScanEvidenceState);
        System.assertEquals(
            evidenceStateLabel,
            result.currentScanEvidenceStateLabel
        );
        System.assertEquals(
            scannerErrorCount,
            result.currentScanScannerErrorCount
        );
    }

    private static void assertEvidenceFieldsDoNotContain(
        SecurityScanComparisonService.ComparisonResult result,
        List<String> forbiddenFragments
    ) {
        List<String> dtoStrings = new List<String>{
            result.baselineScanEvidenceState,
            result.baselineScanEvidenceStateLabel,
            result.currentScanEvidenceState,
            result.currentScanEvidenceStateLabel
        };

        for (String forbiddenFragment : forbiddenFragments) {
            for (String dtoString : dtoStrings) {
                System.assertEquals(
                    false,
                    dtoString != null && dtoString.contains(forbiddenFragment)
                );
            }
        }
    }

    private static Boolean isRunningAsAliasPrefix(String aliasPrefix) {
        String username = UserInfo.getUserName();
        return username != null &&
            username.length() >= aliasPrefix.length() &&
            username.substring(0, aliasPrefix.length()) == aliasPrefix;
    }

    private static SecurityScanComparisonService.ComparisonResult getLatestComparisonAsViewer() {
        if (isRunningAsAliasPrefix('cmpvw')) {
            return SecurityScanComparisonService.getLatestComparison();
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpview'
        );
        SecurityScanComparisonService.ComparisonResult result;

        System.runAs(viewerUser) {
            result = SecurityScanComparisonService.getLatestComparison();
        }

        return result;
    }

    private static SecurityScanComparisonService.ComparisonResult compareScansAsViewer(
        User viewerUser,
        Id baselineScanId,
        Id currentScanId
    ) {
        System.assertEquals(
            viewerUser.Id,
            UserInfo.getUserId(),
            'Comparison must run as the pre-created Viewer.'
        );
        return SecurityScanComparisonService.compareScans(
            baselineScanId,
            currentScanId
        );
    }

    private static SecurityScanComparisonService.ComparisonResult compareScansAsViewer(
        Id baselineScanId,
        Id currentScanId
    ) {
        if (isRunningAsAliasPrefix('cmpvw')) {
            return SecurityScanComparisonService.compareScans(
                baselineScanId,
                currentScanId
            );
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cmpread'
        );
        SecurityScanComparisonService.ComparisonResult result;

        System.runAs(viewerUser) {
            result = SecurityScanComparisonService.compareScans(
                baselineScanId,
                currentScanId
            );
        }

        return result;
    }

    private static void insertMetric(
        Id scanId,
        String metricKey,
        String label,
        Decimal value
    ) {
        insertMetric(scanId, 'Connected Apps', metricKey, label, value);
    }

    private static void insertHealthMetric(
        Id scanId,
        String key,
        Decimal value,
        String evidence
    ) {
        Security_Metric__c metric = buildMetric(
            scanId,
            'Overview',
            key,
            'Health Check',
            value
        );
        metric.MetricType__c = key == 'healthcheck.score'
            ? 'Percentage'
            : 'Count';
        metric.Evidence__c = evidence;
        SecurityObservatoryTestAccess.insertRecord(metric);
    }

    private static void insertMetric(
        Id scanId,
        String section,
        String metricKey,
        String label,
        Decimal value
    ) {
        SecurityObservatoryTestAccess.insertRecord(
            buildMetric(scanId, section, metricKey, label, value)
        );
    }

    private static Security_Metric__c buildMetric(
        Id scanId,
        String section,
        String metricKey,
        String label,
        Decimal value
    ) {
        Security_Metric__c metric = new Security_Metric__c();
        metric.SecurityScan__c = scanId;
        metric.ScanDate__c = Date.today();
        metric.Section__c = section;
        metric.MetricKey__c = metricKey;
        metric.MetricLabel__c = label;
        metric.MetricType__c = 'Count';
        metric.NumberValue__c = value;
        metric.Severity__c = 'Info';
        metric.DisplayOrder__c = 1;
        metric.Evidence__c = 'Comparison test metric evidence.';
        metric.Recommendation__c = 'Review comparison metric.';
        return metric;
    }

    private static void insertFinding(
        Id scanId,
        String findingKey,
        String findingFingerprint,
        String title,
        String severity,
        String evidenceType
    ) {
        Security_Finding__c finding = buildFinding(
            scanId,
            findingKey,
            findingFingerprint,
            title,
            severity,
            evidenceType
        );
        SecurityObservatoryTestAccess.insertRecord(finding);
    }

    private static void insertFindingWithFamily(
        Id scanId,
        String findingKey,
        String findingFingerprint,
        String title,
        String severity,
        String evidenceType,
        String familyKey
    ) {
        Security_Finding__c finding = buildFinding(
            scanId,
            findingKey,
            findingFingerprint,
            title,
            severity,
            evidenceType
        );
        finding.ScannerFamilyKey__c = familyKey;
        SecurityObservatoryTestAccess.insertRecord(finding);
    }

    private static void insertScannerFamilyStatusDetail(
        Id scanId,
        String familyKey,
        String evidenceState,
        String reasonCode
    ) {
        insertScannerFamilyStatusDetail(
            scanId,
            familyKey,
            evidenceState,
            reasonCode,
            null
        );
    }

    private static void insertScannerFamilyStatusDetail(
        Id scanId,
        String familyKey,
        String evidenceState,
        String reasonCode,
        String detailKeySuffix
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        detail.SecurityScan__c = scanId;
        detail.Section__c = 'Scanner Family Evidence';
        detail.DetailType__c = 'Scanner Family Evidence Status';
        detail.DetailKey__c =
            String.valueOf(scanId) +
            ':scanner_family:' +
            familyKey +
            (String.isBlank(detailKeySuffix) ? '' : ':' + detailKeySuffix);
        detail.MetricKey__c = 'scanner_family.' + familyKey + '.status';
        detail.Status__c = evidenceState;
        detail.ApiType__c = reasonCode;
        detail.Evidence__c = 'Sanitised scanner-family status row.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(detail);
    }

    private static void insertFindingWithFingerprintOnly(
        Id scanId,
        String findingFingerprint,
        String title,
        String severity,
        String evidenceType
    ) {
        Security_Finding__c finding = buildFinding(
            scanId,
            null,
            findingFingerprint,
            title,
            severity,
            evidenceType
        );
        SecurityObservatoryTestAccess.insertRecord(finding);
    }

    private static Security_Finding__c buildFinding(
        Id scanId,
        String findingKey,
        String findingFingerprint,
        String title,
        String severity,
        String evidenceType
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, evidenceType);
        finding.SecurityScan__c = scanId;
        finding.ScanDate__c = Date.today();
        finding.FindingKey__c = findingKey;
        finding.FindingFingerprint__c = findingFingerprint;
        finding.Title__c = title;
        finding.Category__c = 'Other';
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 5;
        finding.Evidence__c = 'Comparison finding evidence.';
        finding.Recommendation__c = 'Review comparison finding.';
        finding.SourceObjectApiName__c = 'Security_Asset__c';
        finding.SourceRecordId__c = '001000000000001AAA';
        finding.SourceRecordName__c = title;
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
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
        asset.CurrentSnapshotHash__c = assetKey + '-hash';
        SecurityObservatoryTestAccess.insertRecord(asset);
        return asset;
    }

    private static void insertSnapshot(
        Id scanId,
        Id assetId,
        String assetKey,
        String assetName,
        String snapshotHash,
        String riskLevel,
        String authenticationType,
        Boolean publiclyExposed,
        String externalSystem
    ) {
        insertSnapshot(
            scanId,
            assetId,
            assetKey,
            assetName,
            snapshotHash,
            riskLevel,
            authenticationType,
            publiclyExposed,
            externalSystem,
            'New',
            'Active'
        );
    }

    private static void insertSnapshot(
        Id scanId,
        Id assetId,
        String assetKey,
        String assetName,
        String snapshotHash,
        String riskLevel,
        String authenticationType,
        Boolean publiclyExposed,
        String externalSystem,
        String deltaStatus,
        String assetStatus
    ) {
        SecurityObservatoryTestAccess.insertRecord(
            buildSnapshot(
                scanId,
                assetId,
                assetKey,
                assetName,
                snapshotHash,
                riskLevel,
                authenticationType,
                publiclyExposed,
                externalSystem,
                deltaStatus,
                assetStatus,
                'Connected App',
                'ConnectedApplication'
            )
        );
    }

    private static Security_Asset_Snapshot__c buildSnapshot(
        Id scanId,
        Id assetId,
        String assetKey,
        String assetName,
        String snapshotHash,
        String riskLevel,
        String authenticationType,
        Boolean publiclyExposed,
        String externalSystem,
        String deltaStatus,
        String assetStatus,
        String assetType,
        String sourceObjectApiName
    ) {
        Security_Asset_Snapshot__c snapshot = new Security_Asset_Snapshot__c();
        snapshot.SecurityScan__c = scanId;
        snapshot.SecurityAsset__c = assetId;
        snapshot.ScanDate__c = Date.today();
        snapshot.AssetKey__c = assetKey;
        snapshot.AssetName__c = assetName;
        snapshot.AssetType__c = assetType;
        snapshot.AssetStatus__c = assetStatus;
        snapshot.SourceObjectApiName__c = sourceObjectApiName;
        snapshot.SourceRecordId__c = assetId == null
            ? null
            : String.valueOf(assetId);
        snapshot.ExternalSystem__c = externalSystem;
        snapshot.AuthenticationType__c = authenticationType;
        snapshot.PubliclyExposed__c = publiclyExposed;
        snapshot.RiskLevel__c = riskLevel;
        snapshot.SnapshotHash__c = snapshotHash;
        snapshot.DeltaStatus__c = deltaStatus;
        snapshot.Evidence__c = 'Comparison snapshot evidence.';
        return snapshot;
    }
}
