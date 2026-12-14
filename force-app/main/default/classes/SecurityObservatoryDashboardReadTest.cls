@IsTest
private class SecurityObservatoryDashboardReadTest {
    @IsTest
    static void latestDashboardReturnsEmptyInitialisedResponse() {
        Test.startTest();
        SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
            true,
            false,
            false,
            true,
            null
        );
        Test.stopTest();

        System.assertEquals(true, response.canRunScan);
        System.assertEquals(false, response.canViewAdminConfiguration);
        System.assertEquals(false, response.canManageSettings);
        System.assertEquals(null, response.latestScan);
        System.assertEquals(0, response.metrics.size());
        System.assertEquals(0, response.findings.size());
        System.assertEquals(0, response.assets.size());
        System.assertEquals(0, response.assetSources.size());
        System.assertEquals(0, response.assetUsages.size());
        System.assertEquals(0, response.requiredRoles.size());
        System.assertEquals(0, response.details.size());
        System.assertEquals(null, response.healthCheckStatus);
        System.assertEquals(null, response.scannerFamilyEvidenceReadWarning);
        assertStaticFallbackRegistryStatus(response.sbsRegistryStatus);
        assertNoCurrentControlInventorySummary(
            response.sbsControlInventorySummary
        );
        assertNoCurrentControlInventoryRows(response.sbsControlInventoryRows);
        assertNativeCapabilityRegisterRows(
            response.nativeCapabilityRegisterRows
        );
        System.assertEquals(0, response.scannerFamilyStatuses.size());
        System.assertEquals(0, response.checkStatuses.size());
        System.assertEquals(null, response.retentionFootprint);
    }

    @IsTest
    static void latestDashboardMapsRetentionCleanupStateForViewer() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c olderScan = createScan('SERVICE-CLEANUP-OLDER');
            Security_Scan__c latestScan = createScan('SERVICE-CLEANUP-LATEST');
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Scan__c(
                    Id = latestScan.Id,
                    RetentionCleanupState__c = 'Complete'
                )
            );
            Test.setCreatedDate(olderScan.Id, System.now().addMinutes(-10));
            Test.setCreatedDate(latestScan.Id, System.now().addMinutes(-1));

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                false,
                false,
                false,
                false,
                null
            );
            Test.stopTest();

            System.assertEquals(latestScan.Id, response.latestScan.scanId);
            System.assertEquals(
                'Complete',
                response.latestScan.retentionCleanupState
            );
        }
    }

    @IsTest
    static void selectedHistoricalBlankCleanupStateRemainsBlankForViewer() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c selectedScan = createScan(
                'SERVICE-CLEANUP-HISTORICAL-BLANK'
            );
            Security_Scan__c latestScan = createScan('SERVICE-CLEANUP-NEWER');
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Scan__c(
                    Id = latestScan.Id,
                    RetentionCleanupState__c = 'Complete'
                )
            );
            Test.setCreatedDate(selectedScan.Id, System.now().addMinutes(-10));
            Test.setCreatedDate(latestScan.Id, System.now().addMinutes(-1));

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                selectedScan.Id,
                false,
                false,
                false,
                false,
                null
            );
            Test.stopTest();

            System.assertEquals(selectedScan.Id, response.latestScan.scanId);
            System.assertEquals(
                null,
                response.latestScan.retentionCleanupState,
                'Historical blank cleanup state must not be inferred.'
            );
        }
    }

    @IsTest
    static void latestDashboardPreservesSelectionRowsAndReviewDisplay() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c oldScan = createScan('SERVICE-OLD');
            Security_Scan__c latestScan = createScan('SERVICE-LATEST');
            Test.setCreatedDate(oldScan.Id, System.now().addMinutes(-10));
            Test.setCreatedDate(latestScan.Id, System.now().addMinutes(-1));
            insertMetric(
                latestScan.Id,
                'healthcheck.score',
                'Health Check Score',
                95
            );
            Security_Finding__c finding = insertFinding(latestScan.Id);
            finding.Status__c = null;
            finding.Review_Notes__c = 'Legacy review note.';
            finding.ReviewedBy__c = UserInfo.getUserId();
            finding.ReviewedAt__c = System.now();
            finding.Risk_Accepted_Until__c = Date.today().addDays(14);
            SecurityObservatoryTestAccess.updateRecord(finding);

            Test.startTest();
            Integer dmlStatementsBefore = Limits.getDmlStatements();
            Integer dmlRowsBefore = Limits.getDmlRows();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                false,
                true,
                false,
                false,
                null
            );
            System.assertEquals(
                dmlStatementsBefore,
                Limits.getDmlStatements(),
                'A healthy dashboard read must perform zero DML.'
            );
            System.assertEquals(
                dmlRowsBefore,
                Limits.getDmlRows(),
                'A healthy dashboard read must write zero rows.'
            );
            Test.stopTest();

            System.assertEquals(false, response.canRunScan);
            System.assertEquals(true, response.canViewAdminConfiguration);
            System.assertEquals(false, response.canManageSettings);
            System.assertEquals(latestScan.Id, response.latestScan.scanId);
            System.assertEquals(
                UserInfo.getOrganizationId(),
                response.latestScan.sourceOrgId
            );
            System.assertNotEquals(null, response.latestScan.sourceOrgRecordId);
            System.assert(!String.isBlank(response.latestScan.sourceOrgName));
            System.assertEquals(
                'SERVICE-LATEST',
                response.latestScan.correlationId
            );
            System.assertEquals(1, response.metrics.size());
            System.assertEquals(
                'Test recommendation.',
                response.metrics[0].recommendation
            );
            System.assertEquals(1, response.findings.size());
            System.assertEquals('New', response.findings[0].status);
            System.assertEquals(
                'Legacy review note.',
                response.findings[0].reviewNotes
            );
            System.assertEquals(false, response.findings[0].canEditReview);
            System.assertEquals(0, response.findings[0].details.size());
            System.assertEquals(
                'Available',
                response.healthCheckStatus.classification
            );
            System.assertEquals(
                false,
                response.healthCheckStatus.warnBeforeScan
            );
            assertNativeCapabilityRegisterRows(
                response.nativeCapabilityRegisterRows
            );
        }
    }

    @IsTest
    static void latestDashboardReturnsConnectedAppAssetSourcesAndOAuthUsageRows() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c oldScan = createScan('SERVICE-ASSET-OLD');
            Security_Scan__c latestScan = createScan('SERVICE-ASSET-LATEST');
            Test.setCreatedDate(oldScan.Id, System.now().addMinutes(-10));
            Test.setCreatedDate(latestScan.Id, System.now().addMinutes(-1));
            insertMetric(
                latestScan.Id,
                'connected_apps.total_count',
                'Connected Apps',
                1
            );
            Security_Asset__c connectedAsset = createConnectedAppAsset(
                'dashboard-connected-app',
                'Dashboard Connected App'
            );
            Security_Finding__c finding = insertFinding(latestScan.Id);
            finding.SecurityAsset__c = connectedAsset.Id;
            SecurityObservatoryTestAccess.updateRecord(finding);
            Datetime observedAt = System.now().addMinutes(-2);
            String unsafeNetworkLabel = ('Dashboard Safe Connected App ' +
            SecurityIpTestInputs.IPV4 +
            ' ' +
            SecurityIpTestInputs.IPV6);
            insertConnectedAppAssetSource(
                connectedAsset.Id,
                unsafeNetworkLabel,
                'CONNECTED-APP-DEMO',
                'dashboard-connected-app-source',
                observedAt
            );
            insertAssetUsage(
                oldScan.Id,
                connectedAsset.Id,
                'Old OAuth App',
                'old.oauth.user@example.test',
                'Active',
                'OAuth Token'
            );
            insertAssetUsage(
                latestScan.Id,
                connectedAsset.Id,
                unsafeNetworkLabel,
                'integration.user@example.test',
                'Active',
                'OAuth Token'
            );
            insertAssetUsage(
                latestScan.Id,
                connectedAsset.Id,
                'Package Licence Usage',
                'licence.user@example.test',
                'Active',
                'Package Licence'
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                false,
                true,
                false,
                false,
                null
            );
            Test.stopTest();

            System.assertEquals(latestScan.Id, response.latestScan.scanId);
            System.assertEquals(
                null,
                response.scannerFamilyEvidenceReadWarning
            );
            System.assertEquals(1, response.metrics.size());
            System.assertEquals(1, response.findings.size());
            System.assertEquals(
                connectedAsset.Id,
                response.findings[0].securityAssetId
            );

            System.assertEquals(1, response.assetSources.size());
            SecurityObservatoryController.AssetSourceRow sourceRow = response.assetSources[0];
            System.assertEquals(connectedAsset.Id, sourceRow.securityAssetId);
            System.assertEquals(
                'Dashboard Connected App',
                sourceRow.securityAssetName
            );
            System.assertEquals(
                'dashboard-connected-app-source',
                sourceRow.assetSourceKey
            );
            System.assertEquals('Connected App', sourceRow.sourceType);
            System.assertEquals(
                'ConnectedApplication',
                sourceRow.sourceObjectApiName
            );
            System.assertEquals('CONNECTED-APP-DEMO', sourceRow.sourceRecordId);
            System.assertEquals(
                'Dashboard Safe Connected App [redacted] [redacted]',
                sourceRow.sourceRecordName
            );
            System.assertEquals('Active', sourceRow.sourceStatus);
            System.assertEquals('Test Org', sourceRow.sourceOrgName);
            System.assertEquals('Sandbox', sourceRow.sourceOrgType);
            System.assertEquals(observedAt, sourceRow.firstSeenAt);
            System.assertEquals(observedAt, sourceRow.lastSeenAt);
            System.assertEquals(observedAt, sourceRow.lastChangedAt);
            System.assertEquals(null, sourceRow.evidence);

            System.assertEquals(1, response.assetUsages.size());
            SecurityObservatoryController.AssetUsageRow usageRow = response.assetUsages[0];
            System.assertEquals(connectedAsset.Id, usageRow.securityAssetId);
            System.assertEquals(
                'Dashboard Connected App',
                usageRow.securityAssetName
            );
            System.assertEquals('OAuth Token', usageRow.usageType);
            System.assertEquals('summary', usageRow.oauthEvidenceType);
            System.assertEquals(
                true,
                response.hasLegacyOauthUsageSummaryRows,
                'Historical OAuth usage rows must be identified as summaries rather than individual authorisations.'
            );
            System.assertEquals('Active', usageRow.usageStatus);
            System.assertEquals(
                'integration.user@example.test',
                usageRow.username
            );
            System.assertEquals(true, usageRow.userActive);
            System.assertEquals(false, usageRow.userFrozen);
            System.assertEquals(
                'Dashboard Safe Connected App [redacted] [redacted]',
                usageRow.licenceName
            );
            System.assertEquals('OAuthToken', usageRow.sourceObjectApiName);
            System.assertEquals(Decimal.valueOf(3), usageRow.useCount);
            System.assertEquals('Info', usageRow.riskLevel);
            System.assertEquals(null, usageRow.evidence);

            String serializedResponse = JSON.serialize(response);
            System.assert(!serializedResponse.contains('Old OAuth App'));
            System.assert(
                !serializedResponse.contains('Package Licence Usage')
            );
            System.assert(!serializedResponse.contains(buildRawIpv4ForTest()));
            System.assert(
                !serializedResponse.contains(SecurityIpTestInputs.IPV6)
            );
            System.assert(serializedResponse.contains('[redacted]'));
            assertNoSensitiveInventoryFragments(serializedResponse);
        }
    }

    @IsTest
    static void latestDashboardReturnsOAuthOnlySourceRowsAndHidesExactReconciledDuplicates() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c latestScan = createScan('SERVICE-OAUTH-SOURCES');
            insertMetric(
                latestScan.Id,
                'connected_apps.total_count',
                'Connected Apps',
                1
            );
            Security_Asset__c connectedAsset = createConnectedAppAsset(
                'dashboard-connected-match',
                'Matched App'
            );
            Security_Asset__c oauthOnlyAsset = createOAuthClientAsset(
                'dashboard-oauth-only',
                'OAuth Only App'
            );
            insertConnectedAppAssetSource(
                connectedAsset.Id,
                'Matched App',
                'CONNECTED-MATCH',
                'dashboard-connected-match-source',
                System.now().addMinutes(-3)
            );
            insertOAuthTokenAssetSource(
                oauthOnlyAsset.Id,
                'OAuth Only App',
                'dashboard-oauth-only-source',
                System.now().addMinutes(-2)
            );
            insertOAuthTokenAssetSource(
                connectedAsset.Id,
                'Matched App',
                'dashboard-oauth-reconciled-source',
                System.now().addMinutes(-1)
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                false,
                true,
                false,
                false,
                null
            );
            Test.stopTest();

            System.assertEquals(latestScan.Id, response.latestScan.scanId);
            System.assertEquals(
                2,
                response.assetSources.size(),
                'Dashboard should show OAuth-only source rows but hide exact reconciled OAuth duplicates.'
            );

            Integer matchedAppRows = 0;
            Boolean foundOAuthOnlyRow = false;
            for (
                SecurityObservatoryController.AssetSourceRow sourceRow : response.assetSources
            ) {
                if (sourceRow.sourceRecordName == 'Matched App') {
                    matchedAppRows++;
                }
                if (sourceRow.sourceRecordName == 'OAuth Only App') {
                    foundOAuthOnlyRow = true;
                    System.assertEquals(
                        oauthOnlyAsset.Id,
                        sourceRow.securityAssetId
                    );
                    System.assertEquals(
                        'OAuth Only App',
                        sourceRow.securityAssetName
                    );
                    System.assertEquals('OAuth Token', sourceRow.sourceType);
                    System.assertEquals(
                        'OAuthToken',
                        sourceRow.sourceObjectApiName
                    );
                    System.assertEquals('Unknown', sourceRow.sourceStatus);
                    System.assertEquals(null, sourceRow.sourceRecordId);
                    System.assertEquals(null, sourceRow.evidence);
                }
            }

            System.assertEquals(
                1,
                matchedAppRows,
                'Exact ConnectedApplication matches should not show duplicate OAuth inventory rows.'
            );
            System.assertEquals(
                true,
                foundOAuthOnlyRow,
                'OAuth-only observed source rows should be returned to the Integration Surface.'
            );
        }
    }

    @IsTest
    static void oauthRowGrainUsesOneBoundedSelectedScanRowAndFailsClosed() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );
        System.runAs(viewerUser) {
            Security_Scan__c newScan = createScan('OAUTH-GRAIN-NEW');
            Security_Scan__c legacyScan = createScan('OAUTH-GRAIN-LEGACY');
            Security_Scan__c unknownScan = createScan('OAUTH-GRAIN-UNKNOWN');
            Security_Scan__c emptyScan = createScan('OAUTH-GRAIN-EMPTY');
            Security_Asset__c asset = createConnectedAppAsset(
                'oauth-grain-app',
                'OAuth Grain App'
            );

            Security_Asset_Usage__c newUsage = insertAssetUsage(
                newScan.Id,
                asset.Id,
                'OAuth Grain App',
                'new@example.test',
                'Used in last 90 days',
                'OAuth Token'
            );
            newUsage.Evidence__c = 'OAuth authorisation observed. Sanitised test evidence.';
            SecurityObservatoryTestAccess.updateRecord(newUsage);
            Security_Asset_Usage__c legacyUsage = insertAssetUsage(
                legacyScan.Id,
                asset.Id,
                'OAuth Grain App',
                'legacy@example.test',
                'Active',
                'OAuth Token'
            );
            legacyUsage.Evidence__c = 'OAuth usage summary.';
            SecurityObservatoryTestAccess.updateRecord(legacyUsage);
            Security_Asset_Usage__c unknownUsage = insertAssetUsage(
                unknownScan.Id,
                asset.Id,
                'OAuth Grain App',
                'unknown@example.test',
                'Unknown',
                'OAuth Token'
            );
            unknownUsage.Evidence__c = 'Malformed grain marker.';
            SecurityObservatoryTestAccess.updateRecord(unknownUsage);

            Test.startTest();
            System.assertEquals(
                false,
                SecurityObservatoryDashboardReadService.hasLegacyOauthUsageSummaryRows(
                    newScan.Id
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryDashboardReadService.hasLegacyOauthUsageSummaryRows(
                    legacyScan.Id
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryDashboardReadService.hasLegacyOauthUsageSummaryRows(
                    unknownScan.Id
                )
            );
            System.assertEquals(
                false,
                SecurityObservatoryDashboardReadService.hasLegacyOauthUsageSummaryRows(
                    emptyScan.Id
                )
            );
            Test.stopTest();
        }
    }

    @IsTest
    static void selectedDashboardReturnsConnectedAppAssetSourcesAndSelectedOAuthUsageRows() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c selectedScan = createScan(
                'SERVICE-ASSET-SELECTED'
            );
            Security_Scan__c latestScan = createScan('SERVICE-ASSET-NEWER');
            Test.setCreatedDate(selectedScan.Id, System.now().addMinutes(-10));
            Test.setCreatedDate(latestScan.Id, System.now().addMinutes(-1));

            Security_Asset__c connectedAsset = createConnectedAppAsset(
                'selected-connected-app',
                'Selected Connected App'
            );
            insertConnectedAppAssetSource(
                connectedAsset.Id,
                'Selected Safe Connected App',
                'session_' + 'id=selected-' + 'secret',
                'selected-connected-app-source',
                System.now().addMinutes(-3)
            );
            insertAssetUsage(
                selectedScan.Id,
                connectedAsset.Id,
                'Selected Safe Connected App',
                'selected.oauth.user@example.test',
                'Stale',
                'OAuth Token'
            );
            insertAssetUsage(
                latestScan.Id,
                connectedAsset.Id,
                'Latest OAuth App',
                'latest.oauth.user@example.test',
                'Active',
                'OAuth Token'
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                selectedScan.Id,
                true,
                true,
                false,
                false,
                null
            );
            Test.stopTest();

            System.assertEquals(selectedScan.Id, response.latestScan.scanId);
            System.assertEquals(1, response.assetSources.size());
            System.assertEquals(
                'Selected Safe Connected App',
                response.assetSources[0].sourceRecordName
            );
            System.assertEquals(
                '[redacted]',
                response.assetSources[0].sourceRecordId
            );
            System.assertEquals(1, response.assetUsages.size());
            System.assertEquals(
                'Selected Safe Connected App',
                response.assetUsages[0].licenceName
            );
            System.assertEquals(
                'selected.oauth.user@example.test',
                response.assetUsages[0].username
            );
            System.assertEquals('Stale', response.assetUsages[0].usageStatus);
            String serializedResponse = JSON.serialize(response);
            System.assert(!serializedResponse.contains('Latest OAuth App'));
            System.assert(!serializedResponse.contains('selected-' + 'secret'));
            assertNoSensitiveInventoryFragments(serializedResponse);
        }
    }

    @IsTest
    static void latestDashboardKeepsAssetSourcesAndUsagesEmptyWhenNoSafeRowsExist() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c latestScan = createScan('SERVICE-ASSET-EMPTY');
            insertMetric(
                latestScan.Id,
                'connected_apps.total_count',
                'Connected Apps',
                2
            );
            insertMetric(
                latestScan.Id,
                'oauth.apps_with_tokens_count',
                'Apps With OAuth Tokens',
                1
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                false,
                true,
                false,
                false,
                null
            );
            Test.stopTest();

            System.assertEquals(latestScan.Id, response.latestScan.scanId);
            System.assertEquals(2, response.metrics.size());
            System.assertEquals(0, response.assetSources.size());
            System.assertEquals(0, response.assetUsages.size());
            assertNoSensitiveInventoryFragments(JSON.serialize(response));
        }
    }

    @IsTest
    static void latestDashboardCapsConnectedAppAssetSourcesDeterministically() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            createScan('SERVICE-ASSET-SOURCE-CAP');
            List<Security_Asset_Source__c> sourceRows = new List<Security_Asset_Source__c>();

            for (Integer index = 1; index <= 105; index++) {
                sourceRows.add(
                    buildConnectedAppAssetSource(
                        null,
                        'Cap App ' + leftPadNumber(index, 3),
                        'CAP-' + leftPadNumber(index, 3),
                        'cap-source-' + leftPadNumber(index, 3),
                        System.now().addMinutes(-index)
                    )
                );
            }
            Database.insert(sourceRows, AccessLevel.SYSTEM_MODE);

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                false,
                true,
                false,
                false,
                null
            );
            Test.stopTest();

            System.assertEquals(100, response.assetSources.size());
            System.assertEquals(
                'Cap App 001',
                response.assetSources[0].sourceRecordName
            );
            System.assertEquals(
                'Cap App 100',
                response.assetSources[99].sourceRecordName
            );
            System.assertEquals(0, response.assetUsages.size());
            System.assert(!JSON.serialize(response).contains('Cap App 101'));
        }
    }

    @IsTest
    static void exactCountsAndFamilyTruthIncludeFindingBeyondPreview() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser('dashvw');
        System.runAs(viewer) {
            Security_Scan__c scan = createScan('SERVICE-BEYOND-PREVIEW');
            Security_Finding__c seed = insertDomainFinding(
                scan.Id,
                'user.security:preview',
                'User',
                'User',
                'New',
                'High',
                8
            );
            List<Security_Finding__c> more = new List<Security_Finding__c>();
            for (Integer index = 1; index <= 200; index++) {
                Security_Finding__c row = seed.clone(false, true, false, false);
                row.FindingKey__c = index == 200
                    ? 'oauth.token:beyond-preview'
                    : 'user.security:preview-' + index;
                row.FindingFingerprint__c = 'preview-regression-' + index;
                if (index == 200) {
                    row.ScannerFamilyKey__c = 'oauth_tokens';
                    row.SourceObjectApiName__c = 'OAuthToken';
                    row.Severity__c = 'Critical';
                    row.RiskScore__c = null;
                }
                more.add(row);
            }
            SecurityObservatoryTestAccess.insertFindings(more);
            insertScannerFamilyStatusDetail(
                scan.Id,
                'oauth_tokens',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                null,
                0
            );
            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id,
                false,
                false,
                false,
                false,
                null
            );
            Test.stopTest();
            System.assertEquals(200, response.findings.size());
            System.assertEquals(200, response.findingSeverityCounts.high);
            System.assertEquals(1, response.findingSeverityCounts.critical);
            System.assertEquals(
                null,
                findFinding(response.findings, 'oauth.token:beyond-preview'),
                'The only OAuth finding must remain beyond the preview.'
            );
            System.assertEquals(
                'Risk evidence',
                findCheckStatus(response.checkStatuses, 'oauth_tokens')
                    .checkOutcome,
                'Check-status truth must use the exact persisted family aggregate.'
            );
        }
    }

    @IsTest
    static void latestDashboardIncludesLatestScannerFamilyStatusRows() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c oldScan = createScan('SERVICE-FAMILY-OLD');
            Security_Scan__c latestScan = createScan('SERVICE-FAMILY-LATEST');
            Test.setCreatedDate(oldScan.Id, System.now().addMinutes(-10));
            Test.setCreatedDate(latestScan.Id, System.now().addMinutes(-1));
            insertScannerFamilyStatusDetail(
                oldScan.Id,
                'connected_apps',
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                'coverage_limited',
                0
            );
            insertScannerFamilyStatusDetail(
                latestScan.Id,
                'connected_apps',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'status_row',
                0
            );
            insertScannerFamilyStatusDetail(
                latestScan.Id,
                'oauth_tokens',
                SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
                'family_status',
                2
            );
            insertScannerFamilyStatusDetail(
                latestScan.Id,
                'login_history',
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                'source_unavailable',
                0
            );
            insertScannerFamilyStatusDetail(
                latestScan.Id,
                'permission_risk',
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                'permission_fields_not_discoverable',
                1
            );
            insertScannerFamilyCoverageDetail(
                latestScan.Id,
                'permission_risk.permission_set_source_coverage_gap'
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                false,
                true,
                false,
                false,
                null
            );
            Test.stopTest();

            System.assertEquals(latestScan.Id, response.latestScan.scanId);
            assertStaticFallbackRegistryStatus(response.sbsRegistryStatus);
            System.assert(!response.scannerFamilyStatuses.isEmpty());

            SecurityObservatoryController.ScannerFamilyStatusRow connectedAppsStatus = findScannerFamilyStatus(
                response.scannerFamilyStatuses,
                'connected_apps'
            );
            SecurityObservatoryController.ScannerFamilyStatusRow oauthStatus = findScannerFamilyStatus(
                response.scannerFamilyStatuses,
                'oauth_tokens'
            );
            SecurityObservatoryController.ScannerFamilyStatusRow loginHistoryStatus = findScannerFamilyStatus(
                response.scannerFamilyStatuses,
                'login_history'
            );
            SecurityObservatoryController.ScannerFamilyStatusRow permissionRiskStatus = findScannerFamilyStatus(
                response.scannerFamilyStatuses,
                'permission_risk'
            );

            System.assertNotEquals(null, connectedAppsStatus);
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                connectedAppsStatus.evidenceState
            );
            assertMissingRegistryMappingContext(connectedAppsStatus.sbsMapping);

            System.assertNotEquals(null, oauthStatus);
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
                oauthStatus.evidenceState
            );
            assertMissingRegistryMappingContext(oauthStatus.sbsMapping);
            System.assert(
                oauthStatus.sbsMapping.limitation.contains(
                    'Structured scanner-family evidence is unresolved'
                )
            );

            System.assertNotEquals(null, loginHistoryStatus);
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                loginHistoryStatus.evidenceState
            );
            assertMissingRegistryMappingContext(loginHistoryStatus.sbsMapping);
            System.assertEquals(
                'permission_fields_not_discoverable',
                permissionRiskStatus.safeReasonCode
            );
            System.assertEquals(
                new List<String>{
                    'permission_risk.permission_set_source_coverage_gap'
                },
                permissionRiskStatus.coverageKeys
            );

            String serializedStatuses = JSON.serialize(
                response.scannerFamilyStatuses
            );
            System.assert(serializedStatuses.contains('"familyKey"'));
            System.assert(serializedStatuses.contains('"evidenceState"'));
            System.assert(serializedStatuses.contains('"sbsMapping"'));
            System.assert(serializedStatuses.contains('"alignmentType"'));
            System.assert(serializedStatuses.contains('"alignmentReference"'));
            System.assert(serializedStatuses.contains('"coverageStatus"'));
            System.assert(serializedStatuses.contains('"evaluationStatus"'));
            System.assert(serializedStatuses.contains('"mappingStatus"'));
            System.assert(!serializedStatuses.contains('"scannerKey"'));
            System.assert(!serializedStatuses.contains('"evidenceStateLabel"'));
            System.assert(!serializedStatuses.contains('"evidenceCaveatCode"'));
            System.assert(serializedStatuses.contains('"safeReasonCode"'));
            System.assert(serializedStatuses.contains('"coverageKeys"'));
            System.assert(
                !serializedStatuses.contains('"observedMetricCount"')
            );
            System.assert(
                !serializedStatuses.contains('"zeroObservedMetricCount"')
            );
            System.assert(!serializedStatuses.contains('"scannerErrorCount"'));
            System.assert(!serializedStatuses.contains('"evaluatedAt"'));
            assertNoForbiddenMappingWording(serializedStatuses);
        }
    }

    @IsTest
    static void degradedFamilyReadReturnsOneFixedWarningWithoutDml() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('ISSUE71-DASHBOARD-WARNING');
            SecurityObservatoryController.DashboardResponse response;

            Test.startTest();
            Integer dmlStatementsBefore = Limits.getDmlStatements();
            Integer dmlRowsBefore = Limits.getDmlRows();
            SecurityScannerFamilyEvidenceService.forceStatusLayerReadFailureForTest = true;
            try {
                response = getDashboardByScanIdAsViewer(
                    scan.Id,
                    false,
                    false,
                    false,
                    false,
                    null
                );
                System.assertEquals(
                    dmlStatementsBefore,
                    Limits.getDmlStatements(),
                    'A degraded dashboard read must perform zero DML.'
                );
                System.assertEquals(
                    dmlRowsBefore,
                    Limits.getDmlRows(),
                    'A degraded dashboard read must write zero rows.'
                );
            } finally {
                SecurityScannerFamilyEvidenceService.forceStatusLayerReadFailureForTest = false;
            }
            Test.stopTest();

            System.assertNotEquals(
                null,
                response.scannerFamilyEvidenceReadWarning
            );
            SecurityObservatoryController.ScannerFamilyEvidenceReadWarning warning = response.scannerFamilyEvidenceReadWarning;
            System.assertEquals(true, warning.degraded);
            System.assertEquals(
                'family_evidence_read_failed',
                warning.reasonCode
            );
            System.assertEquals(
                'Some retained scanner-family evidence could not be read for this scan. Affected families are shown as Unknown and no clean or zero result is implied.',
                warning.limitation
            );
            System.assertEquals(
                'Reopen the dashboard for this scan. If the limitation persists, review least-privilege read access to retained scan evidence for this persona.',
                warning.safeNextAction
            );
            System.assertEquals(20, warning.affectedFamilyCount);
            System.assertEquals(20, response.scannerFamilyStatuses.size());
            for (
                SecurityObservatoryController.ScannerFamilyStatusRow status : response.scannerFamilyStatuses
            ) {
                System.assertEquals('unknown', status.evidenceState);
                System.assertEquals(
                    'family_evidence_read_failed',
                    status.safeReasonCode
                );
            }

            String warningJson = JSON.serialize(warning);
            for (
                String forbidden : new List<String>{
                    'Exception',
                    'SELECT ',
                    'Security_Scan__c',
                    'Security_Scan_Detail__c',
                    String.valueOf(scan.Id),
                    UserInfo.getUserName(),
                    'access_token',
                    'session_id',
                    'client_secret',
                    SecurityIpTestInputs.IPV4,
                    'certificate body'
                }
            ) {
                System.assertEquals(
                    false,
                    warningJson.contains(forbidden),
                    'Warning output must not expose raw or sensitive values.'
                );
            }
        }
    }

    @IsTest
    static void latestDashboardRemapsScannerFamilyStatusToSliceOneCheckOutcomes() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c latestScan = createScan('SERVICE-SBS-004-SLICE-1');
            insertScannerFamilyStatusDetail(
                latestScan.Id,
                'oauth_tokens',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'status_row',
                0
            );
            insertScannerFamilyStatusDetail(
                latestScan.Id,
                'connected_apps',
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                'status_row',
                0
            );
            insertScannerFamilyStatusDetail(
                latestScan.Id,
                'auth_sessions',
                SecurityScannerFamilyEvidenceService.STATE_SKIPPED,
                'status_row',
                0
            );
            insertScannerFamilyStatusDetail(
                latestScan.Id,
                'delegated_admin',
                SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED,
                'status_row',
                0
            );
            insertScannerFamilyStatusDetail(
                latestScan.Id,
                'certificates',
                SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED,
                'status_row',
                0
            );
            insertScannerFamilyStatusDetail(
                latestScan.Id,
                'named_credentials',
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                'status_row',
                0
            );
            insertScannerFamilyStatusDetail(
                latestScan.Id,
                'login_history',
                SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
                'status_row',
                2
            );
            insertScannerFamilyStatusDetail(
                latestScan.Id,
                'permission_risk',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'status_row',
                0
            );
            Security_Finding__c oauthFinding = insertDomainFinding(
                latestScan.Id,
                'oauth.inactive_user_authorized_user:test',
                'OAuthToken',
                'OAuth',
                'New',
                'Medium',
                8
            );
            oauthFinding.ScannerFamilyKey__c = 'oauth_tokens';
            SecurityObservatoryTestAccess.updateRecord(oauthFinding);

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                false,
                true,
                false,
                false,
                null
            );
            Test.stopTest();

            System.assertEquals(latestScan.Id, response.latestScan.scanId);
            System.assertEquals(1, response.findings.size());
            System.assertEquals('Moderate', response.findings[0].severity);
            System.assertEquals(
                'Risk evidence',
                response.findings[0].checkOutcome
            );
            System.assertEquals(
                'oauth_tokens',
                response.findings[0].scannerFamilyKey
            );
            System.assertEquals(
                'Not Covered',
                response.findings[0].coverageType
            );

            SecurityObservatoryController.CheckStatusRow oauthStatus = findCheckStatus(
                response.checkStatuses,
                'oauth_tokens'
            );
            SecurityObservatoryController.CheckStatusRow connectedAppsStatus = findCheckStatus(
                response.checkStatuses,
                'connected_apps'
            );
            SecurityObservatoryController.CheckStatusRow authSessionsStatus = findCheckStatus(
                response.checkStatuses,
                'auth_sessions'
            );
            SecurityObservatoryController.ScannerFamilyStatusRow delegatedAdminStatus = findScannerFamilyStatus(
                response.scannerFamilyStatuses,
                'delegated_admin'
            );
            SecurityObservatoryController.CheckStatusRow loginHistoryStatus = findCheckStatus(
                response.checkStatuses,
                'login_history'
            );
            SecurityObservatoryController.CheckStatusRow permissionRiskStatus = findCheckStatus(
                response.checkStatuses,
                'permission_risk'
            );
            SecurityObservatoryController.ScannerFamilyStatusRow certificatesStatus = findScannerFamilyStatus(
                response.scannerFamilyStatuses,
                'certificates'
            );
            SecurityObservatoryController.ScannerFamilyStatusRow namedCredentialsStatus = findScannerFamilyStatus(
                response.scannerFamilyStatuses,
                'named_credentials'
            );

            System.assertNotEquals(null, oauthStatus);
            System.assertEquals('Risk evidence', oauthStatus.checkOutcome);
            System.assertEquals('Not Covered', oauthStatus.coverageType);
            System.assertNotEquals(null, connectedAppsStatus);
            System.assertEquals(
                'No risk evidence surfaced',
                connectedAppsStatus.checkOutcome
            );
            System.assertNotEquals(null, authSessionsStatus);
            System.assertEquals(
                'Unknown/Error',
                authSessionsStatus.checkOutcome
            );
            System.assertEquals(
                null,
                delegatedAdminStatus,
                'Unsupported Delegated Admin evidence must not contribute to global scanner limitation state.'
            );
            System.assertNotEquals(null, loginHistoryStatus);
            System.assertEquals(
                'Unknown/Error',
                loginHistoryStatus.checkOutcome
            );
            System.assertNotEquals(null, permissionRiskStatus);
            System.assertEquals(
                'Unknown/Error',
                permissionRiskStatus.checkOutcome
            );
            System.assertNotEquals(null, certificatesStatus);
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED,
                certificatesStatus.evidenceState
            );
            System.assertNotEquals(null, namedCredentialsStatus);
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                namedCredentialsStatus.evidenceState
            );

            String serializedCheckStatuses = JSON.serialize(
                response.checkStatuses
            );
            System.assert(serializedCheckStatuses.contains('Risk evidence'));
            System.assert(
                serializedCheckStatuses.contains('No risk evidence surfaced')
            );
            System.assert(serializedCheckStatuses.contains('Unknown/Error'));
            System.assert(!serializedCheckStatuses.contains('Not applicable'));
            System.assert(!serializedCheckStatuses.contains('Skipped'));
            System.assert(!serializedCheckStatuses.contains('Unsupported'));
            System.assert(!serializedCheckStatuses.contains('Pass'));
            System.assert(!serializedCheckStatuses.contains('Clean'));
        }
    }

    @IsTest
    static void latestDashboardSuppressesDelegatedAdminUnavailableStatus() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c latestScan = createScan(
                'SERVICE-DA-UNAVAILABLE-SUPPRESSED'
            );
            insertScannerFamilyStatusDetail(
                latestScan.Id,
                'delegated_admin',
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                'source_unavailable',
                0
            );

            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                false,
                true,
                false,
                false,
                null
            );

            System.assertEquals(
                null,
                findScannerFamilyStatus(
                    response.scannerFamilyStatuses,
                    'delegated_admin'
                ),
                'Unavailable Delegated Admin evidence must not contribute to current scanner-family status output.'
            );
        }
    }

    @IsTest
    static void delegatedAdminScannerErrorRemainsVisible() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c latestScan = createScan('SERVICE-DA-SCANNER-ERROR');
            insertScannerFamilyStatusDetail(
                latestScan.Id,
                'delegated_admin',
                SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
                'source_query_failed',
                0
            );

            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                false,
                true,
                false,
                false,
                null
            );

            SecurityObservatoryController.ScannerFamilyStatusRow status = findScannerFamilyStatus(
                response.scannerFamilyStatuses,
                'delegated_admin'
            );
            System.assertNotEquals(null, status);
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
                status.evidenceState
            );
        }
    }

    @IsTest
    static void latestDashboardReturnsCanonicalFindingDomains() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c latestScan = createScan(
                'SERVICE-REQ-048A-DOMAINS'
            );
            insertDomainFinding(
                latestScan.Id,
                'users.stale_user:domain',
                'User',
                'User',
                null,
                'High',
                95
            );
            insertDomainFinding(
                latestScan.Id,
                'apiaccess.api_enabled_user:domain',
                'User',
                'User',
                'New',
                'High',
                90
            );
            insertDomainFinding(
                latestScan.Id,
                'connectedapps.oauth_app_policy:domain',
                'ConnectedApplication',
                'Connected App',
                'New',
                'Medium',
                85
            );
            insertDomainFinding(
                latestScan.Id,
                'externalendpoints.named_credential:domain',
                'NamedCredential',
                'Named Credential',
                'New',
                'High',
                80
            );
            insertDomainFinding(
                latestScan.Id,
                'certificate.expiring_soon:domain',
                'Certificate',
                'Other',
                'New',
                'Medium',
                78
            );
            insertDomainFinding(
                latestScan.Id,
                'salesforceuserlicences.overassigned:domain',
                'UserLicense',
                'Other',
                'New',
                'Medium',
                75
            );
            insertDomainFinding(
                latestScan.Id,
                'permission_set_licences.low_available_count:domain',
                'PermissionSetLicense',
                'Other',
                'New',
                'High',
                73
            );
            insertDomainFinding(
                latestScan.Id,
                'setupaudit.sensitive_change_7d:domain',
                'SetupAuditTrail',
                'Other',
                'New',
                'Medium',
                72
            );
            insertDomainFinding(
                latestScan.Id,
                'healthcheck.availability:domain',
                'SecurityHealthCheck',
                'Other',
                'New',
                'High',
                70
            );
            insertDomainFinding(
                latestScan.Id,
                'miscellaneous.review:domain',
                'CustomThing__c',
                'Other',
                'New',
                'Medium',
                65
            );

            Map<String, String> persistedFamilyByFindingKey = new Map<String, String>();
            for (Security_Finding__c retainedFinding : [
                SELECT FindingKey__c, ScannerFamilyKey__c
                FROM Security_Finding__c
                WHERE SecurityScan__c = :latestScan.Id
                WITH USER_MODE
            ]) {
                persistedFamilyByFindingKey.put(
                    retainedFinding.FindingKey__c,
                    retainedFinding.ScannerFamilyKey__c
                );
            }
            System.assertEquals(
                'api_access',
                persistedFamilyByFindingKey.get(
                    'apiaccess.api_enabled_user:domain'
                )
            );
            System.assertEquals(
                'permission_set_licences',
                persistedFamilyByFindingKey.get(
                    'permission_set_licences.low_available_count:domain'
                )
            );
            System.assertEquals(
                null,
                persistedFamilyByFindingKey.get('miscellaneous.review:domain')
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                false,
                true,
                false,
                false,
                null
            );
            Test.stopTest();

            System.assertEquals(latestScan.Id, response.latestScan.scanId);
            System.assertEquals(10, response.findings.size());
            for (
                SecurityObservatoryController.FindingRow row : response.findings
            ) {
                assertAllowedCanonicalDomain(row.canonicalDomain);
            }

            SecurityObservatoryController.FindingRow userExposure = findFinding(
                response.findings,
                'users.stale_user:domain'
            );
            SecurityObservatoryController.FindingRow apiEnabledUser = findFinding(
                response.findings,
                'apiaccess.api_enabled_user:domain'
            );
            SecurityObservatoryController.FindingRow connectedApp = findFinding(
                response.findings,
                'connectedapps.oauth_app_policy:domain'
            );
            SecurityObservatoryController.FindingRow namedCredential = findFinding(
                response.findings,
                'externalendpoints.named_credential:domain'
            );
            SecurityObservatoryController.FindingRow certificateExpiry = findFinding(
                response.findings,
                'certificate.expiring_soon:domain'
            );
            SecurityObservatoryController.FindingRow licencePosture = findFinding(
                response.findings,
                'salesforceuserlicences.overassigned:domain'
            );
            SecurityObservatoryController.FindingRow immediateLicencePressure = findFinding(
                response.findings,
                'permission_set_licences.low_available_count:domain'
            );
            SecurityObservatoryController.FindingRow sensitiveSetup = findFinding(
                response.findings,
                'setupaudit.sensitive_change_7d:domain'
            );
            SecurityObservatoryController.FindingRow healthCheck = findFinding(
                response.findings,
                'healthcheck.availability:domain'
            );
            SecurityObservatoryController.FindingRow unknown = findFinding(
                response.findings,
                'miscellaneous.review:domain'
            );

            System.assertEquals(
                'Identity & Access',
                userExposure.canonicalDomain
            );
            System.assertEquals(
                'Identity & Access',
                apiEnabledUser.canonicalDomain
            );
            System.assertEquals('api_access', apiEnabledUser.scannerFamilyKey);
            System.assertEquals('High', apiEnabledUser.severity);
            System.assertEquals('Risk evidence', apiEnabledUser.checkOutcome);
            System.assertEquals('Not Covered', apiEnabledUser.coverageType);
            System.assertEquals('New', apiEnabledUser.deltaStatus);
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                apiEnabledUser.evidenceType
            );

            System.assertEquals(
                'Integration Surface',
                connectedApp.canonicalDomain
            );
            System.assertEquals(
                'connected_apps',
                connectedApp.scannerFamilyKey
            );
            System.assertEquals('Moderate', connectedApp.severity);
            System.assertEquals(
                'Integration Surface',
                namedCredential.canonicalDomain
            );
            System.assertEquals(
                'external_endpoints',
                namedCredential.scannerFamilyKey
            );
            System.assertEquals(
                'Integration Surface',
                certificateExpiry.canonicalDomain
            );
            System.assertEquals(
                'certificates',
                certificateExpiry.scannerFamilyKey
            );
            System.assertEquals(
                'Entitlements & Assets',
                licencePosture.canonicalDomain
            );
            System.assertEquals(
                'salesforce_user_licences',
                licencePosture.scannerFamilyKey
            );
            System.assertEquals(
                'Entitlements & Assets',
                immediateLicencePressure.canonicalDomain
            );
            System.assertEquals(
                'permission_set_licences',
                immediateLicencePressure.scannerFamilyKey
            );
            System.assertEquals(
                'Identity & Access',
                sensitiveSetup.canonicalDomain
            );
            System.assertEquals('setup_audit', sensitiveSetup.scannerFamilyKey);
            System.assertEquals('Unclassified', healthCheck.canonicalDomain);
            System.assertEquals('health_check', healthCheck.scannerFamilyKey);
            System.assertNotEquals('Health Check', healthCheck.canonicalDomain);
            System.assertEquals('Unclassified', unknown.canonicalDomain);
            System.assertEquals(null, unknown.scannerFamilyKey);

            String serializedRows = JSON.serialize(response.findings);
            System.assert(serializedRows.contains('"canonicalDomain"'));
            System.assert(serializedRows.contains('"Identity & Access"'));
            System.assert(serializedRows.contains('"Integration Surface"'));
            System.assert(serializedRows.contains('"Entitlements & Assets"'));
            System.assert(serializedRows.contains('"Unclassified"'));
            System.assert(
                !serializedRows.contains('"canonicalDomain":"Health Check"')
            );
            System.assert(!serializedRows.contains('access token'));
            System.assert(!serializedRows.contains('session ID'));
            System.assert(!serializedRows.contains('certificate body'));
        }
    }

    @IsTest
    static void latestDashboardFeedsResolvedRegistryContextIntoSbsRows() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Datetime loadedAt = Datetime.newInstanceGmt(2026, 7, 19, 12, 30, 0);
            Security_SBS_Registry__c registry = buildRegistryRecord(
                'SBS_V0_4_0_M1_DASHBOARD',
                'v0.4.0',
                'Copied dashboard registry',
                true,
                'Current',
                loadedAt,
                1
            );
            SecurityObservatoryTestAccess.insertRecord(registry);
            Security_SBS_Control__c control = buildControlRecord(
                registry.Id,
                'dashboard-copied::SBS-SECCONF-002',
                'SBS-SECCONF-002',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                1
            );
            control.Scanner_Family_Key__c = 'health_check';
            control.Scanner_Family_Keys__c = 'health_check';
            SecurityObservatoryTestAccess.insertRecord(control);
            Security_Scan__c latestScan = createStampedCoverageScan(
                'SERVICE-FAMILY-REGISTRY-CONTEXT',
                true,
                SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
                registry.Registry_Key__c,
                registry.Version_Label__c,
                registry.Loaded_At__c
            );
            insertScannerFamilyStatusDetail(
                latestScan.Id,
                'health_check',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'status_row',
                1
            );
            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                false,
                true,
                false,
                false,
                null
            );
            Test.stopTest();

            System.assertEquals(latestScan.Id, response.latestScan.scanId);
            System.assertNotEquals(null, response.sbsRegistryStatus);
            System.assertEquals(
                SecuritySbsMappingService.REGISTRY_STATUS_KEY_SCHEMA_CURRENT,
                response.sbsRegistryStatus.statusKey
            );
            System.assertEquals(
                SecuritySbsMappingService.REGISTRY_STATUS_LABEL_SCHEMA_CURRENT,
                response.sbsRegistryStatus.statusLabel
            );
            System.assertEquals(
                'v0.4.0',
                response.sbsRegistryStatus.versionLabel
            );
            SecurityObservatoryController.ScannerFamilyStatusRow healthCheckStatus = findScannerFamilyStatus(
                response.scannerFamilyStatuses,
                'health_check'
            );

            System.assertNotEquals(null, healthCheckStatus);
            System.assertEquals(
                SecuritySbsMappingService.MAPPING_STATUS_COPIED,
                healthCheckStatus.sbsMapping.mappingStatus
            );
            System.assertEquals(
                SecuritySbsMappingService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                healthCheckStatus.sbsMapping.coverageStatus
            );
            System.assertEquals(
                'SBS-SECCONF-002',
                healthCheckStatus.sbsMapping.alignmentReference
            );
            System.assertEquals(
                'v0.4.0',
                healthCheckStatus.sbsMapping.registryVersion
            );

            String serializedResponse = JSON.serialize(response);
            System.assert(serializedResponse.contains('"sbsRegistryStatus"'));
            System.assert(serializedResponse.contains('"statusKey"'));
            System.assert(serializedResponse.contains('"versionLabel"'));
            System.assert(!serializedResponse.contains('rawXml'));
            System.assert(!serializedResponse.contains('uploadedPayload'));
            System.assert(!serializedResponse.contains('stackTrace'));
            assertNoForbiddenMappingWording(serializedResponse);
        }
    }

    @IsTest
    static void retainedFamilyPanelUsesStampedCopiedRowsNotCurrentRegistry() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Datetime stampedLoadedAt = Datetime.newInstanceGmt(
                2026,
                7,
                18,
                12,
                0,
                0
            );
            Datetime currentLoadedAt = stampedLoadedAt.addDays(1);
            Security_SBS_Registry__c stampedRegistry = buildRegistryRecord(
                'SBS_STAMPED_M1_DASHBOARD',
                'v0.4.0 stamped',
                'Stamped copied registry',
                false,
                'Superseded',
                stampedLoadedAt,
                1
            );
            Security_SBS_Registry__c currentRegistry = buildRegistryRecord(
                'SBS_CURRENT_M1_DASHBOARD',
                'v0.4.0 current',
                'Current copied registry',
                true,
                'Current',
                currentLoadedAt,
                1
            );
            Database.insert(
                new List<Security_SBS_Registry__c>{
                    stampedRegistry,
                    currentRegistry
                },
                AccessLevel.SYSTEM_MODE
            );

            Security_SBS_Control__c stampedControl = buildControlRecord(
                stampedRegistry.Id,
                'dashboard-stamped::SBS-ACS-004',
                'SBS-ACS-004',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                1
            );
            stampedControl.Scanner_Family_Key__c = 'permission_risk';
            stampedControl.Scanner_Family_Keys__c = 'permission_risk;data_exfiltration';
            Security_SBS_Control__c currentControl = buildControlRecord(
                currentRegistry.Id,
                'dashboard-current::SBS-SECCONF-002',
                'SBS-SECCONF-002',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                1
            );
            currentControl.Scanner_Family_Key__c = 'health_check';
            currentControl.Scanner_Family_Keys__c = 'health_check';
            Database.insert(
                new List<Security_SBS_Control__c>{
                    stampedControl,
                    currentControl
                },
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan__c scan = createStampedCoverageScan(
                'SERVICE-STAMPED-FAMILY-PANEL',
                true,
                SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
                stampedRegistry.Registry_Key__c,
                stampedRegistry.Version_Label__c,
                stampedRegistry.Loaded_At__c
            );
            insertScannerFamilyStatusDetail(
                scan.Id,
                'permission_risk',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'status_row',
                1
            );
            insertScannerFamilyStatusDetail(
                scan.Id,
                'health_check',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'status_row',
                2
            );

            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                false,
                true,
                false,
                false,
                null
            );

            SecurityObservatoryController.ScannerFamilyStatusRow permission = findScannerFamilyStatus(
                response.scannerFamilyStatuses,
                'permission_risk'
            );
            SecurityObservatoryController.ScannerFamilyStatusRow health = findScannerFamilyStatus(
                response.scannerFamilyStatuses,
                'health_check'
            );
            System.assertEquals(
                SecuritySbsMappingService.MAPPING_STATUS_COPIED,
                permission.sbsMapping.mappingStatus
            );
            System.assertEquals(
                'SBS-ACS-004',
                permission.sbsMapping.alignmentReference
            );
            System.assertEquals(
                'v0.4.0 stamped',
                permission.sbsMapping.registryVersion
            );
            System.assertEquals(
                SecuritySbsMappingService.MAPPING_STATUS_NOT_MAPPED,
                health.sbsMapping.mappingStatus
            );
            System.assertEquals(
                'v0.4.0 current',
                response.sbsRegistryStatus.versionLabel
            );
        }
    }

    @IsTest
    static void latestDashboardReceivesSchemaBackedRegistryStatus() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            SecuritySbsMappingService.clearCurrentRegistryResolutionForTest();
            Security_Scan__c latestScan = createScan(
                'SERVICE-SCHEMA-REGISTRY-CONTEXT'
            );
            insertScannerFamilyStatusDetail(
                latestScan.Id,
                'health_check',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'status_row',
                1
            );
            SecurityObservatoryTestAccess.insertRecord(
                buildRegistryRecord(
                    'dashboard-schema-current',
                    'SBS 2026.1',
                    'Parsed dashboard fixture',
                    true,
                    'Current',
                    Datetime.newInstanceGmt(2026, 6, 23, 13, 15, 0)
                )
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                false,
                true,
                false,
                false,
                null
            );
            Test.stopTest();

            System.assertEquals(latestScan.Id, response.latestScan.scanId);
            System.assertNotEquals(null, response.sbsRegistryStatus);
            System.assertEquals(
                SecuritySbsMappingService.REGISTRY_STATUS_KEY_SCHEMA_CURRENT,
                response.sbsRegistryStatus.statusKey
            );
            System.assertEquals(
                SecuritySbsMappingService.REGISTRY_STATUS_LABEL_SCHEMA_CURRENT,
                response.sbsRegistryStatus.statusLabel
            );
            System.assertEquals(
                'SBS 2026.1',
                response.sbsRegistryStatus.versionLabel
            );
            System.assertEquals(
                'Parsed dashboard fixture',
                response.sbsRegistryStatus.sourceLabel
            );
            System.assertEquals(
                '2026-06-23 13:15:00Z',
                response.sbsRegistryStatus.lastLoadedLabel
            );
            System.assertEquals(
                SecuritySbsMappingService.REGISTRY_LIMITATION_SCHEMA_CURRENT,
                response.sbsRegistryStatus.limitation
            );

            SecurityObservatoryController.ScannerFamilyStatusRow healthCheckStatus = findScannerFamilyStatus(
                response.scannerFamilyStatuses,
                'health_check'
            );
            System.assertNotEquals(null, healthCheckStatus);
            assertMissingRegistryMappingContext(healthCheckStatus.sbsMapping);

            String serializedResponse = JSON.serialize(response);
            System.assert(serializedResponse.contains('"sbsRegistryStatus"'));
            System.assert(serializedResponse.contains('"schema_current"'));
            System.assert(!serializedResponse.contains('rawXml'));
            System.assert(!serializedResponse.contains('uploadedPayload'));
            System.assert(!serializedResponse.contains('stackTrace'));
            assertNoForbiddenMappingWording(serializedResponse);
        }
    }

    @IsTest
    static void latestDashboardReceivesControlInventorySummaryCounts() {
        createScan('SERVICE-SBS-CONTROL-SUMMARY');
        Security_SBS_Registry__c registryRecord = buildRegistryRecord(
            'dashboard-control-summary',
            'SBS 2026.1',
            'Parsed dashboard summary fixture',
            true,
            'Current',
            Datetime.newInstanceGmt(2026, 6, 23, 14, 0, 0),
            6
        );
        SecurityObservatoryTestAccess.insertRecord(registryRecord);
        List<Security_SBS_Control__c> controlRecords = new List<Security_SBS_Control__c>{
            buildControlRecord(
                registryRecord.Id,
                'summary-auto',
                'SBS-AUTO',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                1
            ),
            buildControlRecord(
                registryRecord.Id,
                'summary-partial',
                'SBS-PARTIAL',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                2
            ),
            buildControlRecord(
                registryRecord.Id,
                'summary-manual',
                'SBS-MANUAL',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED,
                3
            ),
            buildControlRecord(
                registryRecord.Id,
                'summary-not-covered',
                'SBS-NOT-COVERED',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED,
                4
            ),
            buildControlRecord(
                registryRecord.Id,
                'summary-extended',
                'SBS-EXTENDED',
                SecuritySbsRegistryInventoryService.COVERAGE_STATUS_EXTENDED_CHECK,
                5
            ),
            buildControlRecord(
                registryRecord.Id,
                'summary-null',
                'SBS-NULL',
                null,
                6
            )
        };
        Database.insert(controlRecords, AccessLevel.SYSTEM_MODE);

        Test.startTest();
        SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
            false,
            true,
            false,
            false,
            null
        );
        Test.stopTest();

        SecurityObservatoryController.SbsControlInventorySummaryContext summary = response.sbsControlInventorySummary;
        System.assertNotEquals(null, summary);
        System.assertEquals('current_controls_available', summary.statusKey);
        System.assertEquals(
            'Current control inventory available',
            summary.statusLabel
        );
        System.assertEquals('dashboard-control-summary', summary.registryKey);
        System.assertEquals('SBS 2026.1', summary.versionLabel);
        System.assertEquals(
            'Parsed dashboard summary fixture',
            summary.sourceLabel
        );
        System.assertEquals(6, summary.controlCount);
        System.assertEquals(6, summary.returnedRowCount);
        System.assertEquals(1, summary.mappingRevision);
        System.assertEquals(
            3,
            summary.mappingRecordCount,
            'Invalid family-backed mappings must fail closed; only the three disposition rows contribute mapping records in this fixture.'
        );
        System.assertEquals(1, summary.automatedCount);
        System.assertEquals(1, summary.partialEvidenceCount);
        System.assertEquals(1, summary.manualRequiredCount);
        System.assertEquals(1, summary.notCoveredCount);
        System.assertEquals(1, summary.extendedCheckCount);
        System.assertEquals(1, summary.notEvaluatedCount);
        System.assert(summary.limitation.contains('advisory inventory only'));

        String serializedResponse = JSON.serialize(response);
        System.assert(
            serializedResponse.contains('"sbsControlInventorySummary"')
        );
        String serializedSummary = JSON.serialize(summary);
        System.assert(!serializedSummary.contains('"rows"'));
        System.assert(!serializedSummary.contains('controlTitle'));
        System.assert(!serializedSummary.contains('domainLabel'));
        System.assert(!serializedSummary.contains('categoryLabel'));
        System.assert(
            !serializedSummary.contains(String.valueOf(registryRecord.Id))
        );
        assertNoForbiddenControlInventoryWording(serializedSummary);

        SecurityObservatoryController.SbsControlInventoryRowsContext rows = response.sbsControlInventoryRows;
        System.assertNotEquals(null, rows);
        System.assertEquals(
            SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_AVAILABLE,
            rows.statusKey
        );
        System.assertEquals('Current controls available', rows.statusLabel);
        System.assertEquals('dashboard-control-summary', rows.registryKey);
        System.assertEquals('SBS 2026.1', rows.versionLabel);
        System.assertEquals(
            'Parsed dashboard summary fixture',
            rows.sourceLabel
        );
        System.assertEquals(6, rows.controlCount);
        System.assertEquals(6, rows.returnedRowCount);
        System.assertEquals(100, rows.rowLimit);
        System.assertEquals(false, rows.truncated);
        System.assertEquals(6, rows.rows.size());

        SecurityObservatoryController.SbsControlInventoryRowContext firstRow = rows.rows[0];
        System.assertEquals('SBS-AUTO', firstRow.controlKey);
        System.assertEquals('Control SBS-AUTO', firstRow.controlTitle);
        System.assertEquals('Identity and Access', firstRow.domainLabel);
        System.assertEquals('Advisory inventory', firstRow.categoryLabel);
        System.assertEquals(
            SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
            firstRow.coverageStatus
        );
        System.assertEquals('Not mapped', firstRow.scannerFamilyKey);
        System.assertEquals(1, firstRow.displayOrder);

        String serializedRows = JSON.serialize(rows);
        System.assert(serializedResponse.contains('"sbsControlInventoryRows"'));
        System.assert(serializedRows.contains('"controlKey"'));
        System.assert(serializedRows.contains('"controlTitle"'));
        System.assert(serializedRows.contains('"domainLabel"'));
        System.assert(serializedRows.contains('"categoryLabel"'));
        System.assert(serializedRows.contains('"coverageStatus"'));
        System.assert(serializedRows.contains('"scannerFamilyKey"'));
        System.assert(serializedRows.contains('"displayOrder"'));
        System.assert(
            !serializedRows.contains(String.valueOf(registryRecord.Id))
        );
        System.assert(
            !serializedRows.contains(String.valueOf(controlRecords[0].Id))
        );
        assertNoForbiddenControlInventoryRowFields(serializedRows);
    }

    @IsTest
    static void latestDashboardCapsControlInventoryRows() {
        createScan('SERVICE-SBS-CONTROL-ROWS-CAPPED');
        Security_SBS_Registry__c registryRecord = buildRegistryRecord(
            'dashboard-control-rows-capped',
            'SBS 2026.1',
            'Parsed dashboard capped fixture',
            true,
            'Current',
            Datetime.newInstanceGmt(2026, 6, 23, 14, 5, 0),
            105
        );
        SecurityObservatoryTestAccess.insertRecord(registryRecord);

        List<Security_SBS_Control__c> controlRecords = new List<Security_SBS_Control__c>();
        for (Integer index = 1; index <= 105; index++) {
            controlRecords.add(
                buildControlRecord(
                    registryRecord.Id,
                    'cap-row-' + index,
                    'SBS-CAP-' + index,
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED,
                    index
                )
            );
        }
        Database.insert(controlRecords, AccessLevel.SYSTEM_MODE);

        Test.startTest();
        SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
            false,
            true,
            false,
            false,
            null
        );
        Test.stopTest();

        SecurityObservatoryController.SbsControlInventorySummaryContext summary = response.sbsControlInventorySummary;
        System.assertEquals(105, summary.controlCount);
        System.assertEquals(105, summary.returnedRowCount);
        System.assertEquals(105, summary.notCoveredCount);

        SecurityObservatoryController.SbsControlInventoryRowsContext rows = response.sbsControlInventoryRows;
        System.assertNotEquals(null, rows);
        System.assertEquals(
            SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_AVAILABLE,
            rows.statusKey
        );
        System.assertEquals(105, rows.controlCount);
        System.assertEquals(100, rows.returnedRowCount);
        System.assertEquals(100, rows.rowLimit);
        System.assertEquals(true, rows.truncated);
        System.assertEquals(100, rows.rows.size());
        System.assertEquals('SBS-CAP-1', rows.rows[0].controlKey);
        System.assertEquals('SBS-CAP-100', rows.rows[99].controlKey);

        String serializedRows = JSON.serialize(rows);
        System.assert(
            !serializedRows.contains(String.valueOf(registryRecord.Id))
        );
        System.assert(
            !serializedRows.contains(String.valueOf(controlRecords[0].Id))
        );
        System.assert(
            !serializedRows.contains(String.valueOf(controlRecords[104].Id))
        );
        assertNoForbiddenControlInventoryRowFields(serializedRows);
    }

    @IsTest
    static void latestDashboardNormalisesControlInventoryRowFieldsSafely() {
        createScan('SERVICE-SBS-CONTROL-ROWS-BLANK');
        Security_SBS_Registry__c registryRecord = buildRegistryRecord(
            'dashboard-control-rows-blank',
            'SBS 2026.1',
            'Parsed dashboard blank fixture',
            true,
            'Current',
            Datetime.newInstanceGmt(2026, 6, 23, 14, 10, 0),
            1
        );
        SecurityObservatoryTestAccess.insertRecord(registryRecord);

        Security_SBS_Control__c controlRecord = new Security_SBS_Control__c();
        controlRecord.Name = 'blank-dashboard-row';
        controlRecord.Registry__c = registryRecord.Id;
        controlRecord.Registry_Control_Key__c = 'blank-dashboard-row';
        controlRecord.Control_Key__c = ' ';
        controlRecord.Control_Title__c = null;
        controlRecord.Domain_Label__c = '';
        controlRecord.Category_Label__c = '  ';
        controlRecord.Coverage_Status__c = null;
        controlRecord.Scanner_Family_Key__c = ' ';
        controlRecord.Display_Order__c = null;
        controlRecord.Is_Active__c = true;
        SecurityObservatoryTestAccess.insertRecord(controlRecord);

        Test.startTest();
        SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
            false,
            true,
            false,
            false,
            null
        );
        Test.stopTest();

        SecurityObservatoryController.SbsControlInventorySummaryContext summary = response.sbsControlInventorySummary;
        System.assertEquals(1, summary.controlCount);
        System.assertEquals(1, summary.returnedRowCount);
        System.assertEquals(1, summary.notEvaluatedCount);

        SecurityObservatoryController.SbsControlInventoryRowsContext rows = response.sbsControlInventoryRows;
        System.assertNotEquals(null, rows);
        System.assertEquals(1, rows.rows.size());
        SecurityObservatoryController.SbsControlInventoryRowContext row = rows.rows[0];
        System.assertEquals('Not available', row.controlKey);
        System.assertEquals('Not available', row.controlTitle);
        System.assertEquals('Not available', row.domainLabel);
        System.assertEquals('Not available', row.categoryLabel);
        System.assertEquals(
            SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED,
            row.coverageStatus
        );
        System.assertEquals('Not mapped', row.scannerFamilyKey);
        System.assertEquals(null, row.displayOrder);

        String serializedRows = JSON.serialize(rows);
        System.assert(
            !serializedRows.contains(String.valueOf(registryRecord.Id))
        );
        System.assert(
            !serializedRows.contains(String.valueOf(controlRecord.Id))
        );
        assertNoForbiddenControlInventoryRowFields(serializedRows);
    }

    @IsTest
    static void latestDashboardReturnsEmptyControlInventorySummarySafely() {
        createScan('SERVICE-SBS-CONTROLS-EMPTY');
        SecurityObservatoryTestAccess.insertRecord(
            buildRegistryRecord(
                'dashboard-controls-empty',
                'SBS 2026.1',
                'Parsed dashboard empty fixture',
                true,
                'Current',
                Datetime.newInstanceGmt(2026, 6, 23, 14, 15, 0),
                0
            )
        );

        Test.startTest();
        SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
            false,
            true,
            false,
            false,
            null
        );
        Test.stopTest();

        SecurityObservatoryController.SbsControlInventorySummaryContext summary = response.sbsControlInventorySummary;
        System.assertNotEquals(null, summary);
        System.assertEquals(
            SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_EMPTY,
            summary.statusKey
        );
        System.assertEquals(0, summary.controlCount);
        System.assertEquals(0, summary.returnedRowCount);
        assertZeroControlInventoryCoverageCounts(summary);
        assertNoForbiddenControlInventoryWording(JSON.serialize(summary));
        assertEmptyControlInventoryRows(
            response.sbsControlInventoryRows,
            SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_EMPTY
        );
    }

    @IsTest
    static void latestDashboardReturnsRegistryConflictControlInventorySummarySafely() {
        createScan('SERVICE-SBS-CONTROLS-CONFLICT');
        Database.insert(
            new List<Security_SBS_Registry__c>{
                buildRegistryRecord(
                    'dashboard-conflict-one',
                    'SBS 2026.1',
                    'Parsed dashboard conflict fixture',
                    true,
                    'Current',
                    Datetime.newInstanceGmt(2026, 6, 23, 14, 30, 0),
                    2
                ),
                buildRegistryRecord(
                    'dashboard-conflict-two',
                    'SBS 2026.2',
                    'Parsed dashboard conflict fixture',
                    true,
                    'Current',
                    Datetime.newInstanceGmt(2026, 6, 23, 14, 35, 0),
                    2
                )
            },
            AccessLevel.SYSTEM_MODE
        );

        Test.startTest();
        SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
            false,
            true,
            false,
            false,
            null
        );
        Test.stopTest();

        SecurityObservatoryController.SbsControlInventorySummaryContext summary = response.sbsControlInventorySummary;
        System.assertNotEquals(null, summary);
        System.assertEquals(
            SecuritySbsRegistryInventoryService.STATUS_KEY_REGISTRY_CONFLICT,
            summary.statusKey
        );
        System.assertEquals(
            'Registry selection needs review',
            summary.statusLabel
        );
        System.assertEquals(0, summary.controlCount);
        System.assertEquals(0, summary.returnedRowCount);
        assertZeroControlInventoryCoverageCounts(summary);
        assertNoForbiddenControlInventoryWording(JSON.serialize(summary));
        assertEmptyControlInventoryRows(
            response.sbsControlInventoryRows,
            SecuritySbsRegistryInventoryService.STATUS_KEY_REGISTRY_CONFLICT
        );
    }

    @IsTest
    static void latestDashboardReturnsUnavailableControlInventorySummarySafely() {
        createScan('SERVICE-SBS-CONTROLS-UNAVAILABLE');
        SecuritySbsRegistryInventoryService.setForceSelectorFailureForTest(
            true
        );

        try {
            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                false,
                true,
                false,
                false,
                null
            );
            Test.stopTest();

            SecurityObservatoryController.SbsControlInventorySummaryContext summary = response.sbsControlInventorySummary;
            System.assertNotEquals(null, summary);
            System.assertEquals(
                SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_UNAVAILABLE,
                summary.statusKey
            );
            System.assertEquals(0, summary.controlCount);
            System.assertEquals(0, summary.returnedRowCount);
            assertZeroControlInventoryCoverageCounts(summary);

            String serializedSummary = JSON.serialize(summary);
            System.assert(!serializedSummary.contains('Forced safe fallback'));
            System.assert(!serializedSummary.contains('stackTrace'));
            assertNoForbiddenControlInventoryWording(serializedSummary);
            assertEmptyControlInventoryRows(
                response.sbsControlInventoryRows,
                SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_UNAVAILABLE
            );
            String serializedRows = JSON.serialize(
                response.sbsControlInventoryRows
            );
            System.assert(!serializedRows.contains('Forced safe fallback'));
            System.assert(!serializedRows.contains('stackTrace'));
            assertNoForbiddenControlInventoryRowFields(serializedRows);
        } finally {
            SecuritySbsRegistryInventoryService.setForceSelectorFailureForTest(
                false
            );
        }
    }

    @IsTest
    static void selectedDashboardMapsStampedCoverageSixControlSplitAndNoDml() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Datetime loadedAt = System.now().addDays(-1);
            Security_SBS_Registry__c registry = buildRegistryRecord(
                'dashboard-stamped-six',
                'Dashboard Stamped Six v1',
                'Selected scan stamped registry',
                false,
                'Current',
                loadedAt,
                6
            );
            SecurityObservatoryTestAccess.insertRecord(registry);
            Database.insert(
                new List<Security_SBS_Control__c>{
                    buildControlRecord(
                        registry.Id,
                        'dashboard-six::RISK-001',
                        'RISK-001',
                        'Automated',
                        1
                    ),
                    buildControlRecord(
                        registry.Id,
                        'dashboard-six::RISK-002',
                        'RISK-002',
                        'Automated',
                        2
                    ),
                    buildControlRecord(
                        registry.Id,
                        'dashboard-six::NO-RISK-001',
                        'NO-RISK-001',
                        'Automated',
                        3
                    ),
                    buildControlRecord(
                        registry.Id,
                        'dashboard-six::UNKNOWN-001',
                        'UNKNOWN-001',
                        'Automated',
                        4
                    ),
                    buildControlRecord(
                        registry.Id,
                        'dashboard-six::NOT-ASSESSED-001',
                        'NOT-ASSESSED-001',
                        'Not Covered',
                        5
                    ),
                    buildControlRecord(
                        registry.Id,
                        'dashboard-six::NOT-ASSESSED-002',
                        'NOT-ASSESSED-002',
                        'Not Covered',
                        6
                    )
                },
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan__c scan = createStampedCoverageScan(
                'SERVICE-STAMPED-COVERAGE-SIX',
                true,
                SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
                registry.Registry_Key__c,
                registry.Version_Label__c,
                registry.Loaded_At__c
            );
            SecurityObservatoryTestAccess.insertDetails(
                new List<Security_Scan_Detail__c>{
                    buildStampedCoverageOutcomeRow(
                        scan,
                        'RISK-001',
                        'Risk evidence',
                        1,
                        'a'
                    ),
                    buildStampedCoverageOutcomeRow(
                        scan,
                        'RISK-002',
                        'Risk evidence',
                        3,
                        'a'
                    ),
                    buildStampedCoverageOutcomeRow(
                        scan,
                        'NO-RISK-001',
                        'No risk evidence surfaced',
                        0,
                        'a'
                    ),
                    buildStampedCoverageOutcomeRow(
                        scan,
                        'UNKNOWN-001',
                        'Unknown/Error',
                        0,
                        'a'
                    ),
                    buildStampedCoverageOutcomeRow(
                        scan,
                        'NOT-ASSESSED-001',
                        'Not assessed',
                        0,
                        'a'
                    ),
                    buildStampedCoverageOutcomeRow(
                        scan,
                        'NOT-ASSESSED-002',
                        'Not assessed',
                        0,
                        'a'
                    ),
                    buildStampedCoverageOutcomeRow(
                        scan,
                        'RISK-001',
                        'Risk evidence',
                        99,
                        'b'
                    )
                }
            );

            Test.startTest();
            Integer dmlStatementsBefore = Limits.getDmlStatements();
            Integer dmlRowsBefore = Limits.getDmlRows();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id,
                true,
                true,
                false,
                false,
                null
            );
            System.assertEquals(dmlStatementsBefore, Limits.getDmlStatements());
            System.assertEquals(dmlRowsBefore, Limits.getDmlRows());
            Test.stopTest();

            SecurityObservatoryController.SbsStampedCoverageContext coverage = response.sbsStampedCoverage;
            System.assertNotEquals(null, coverage);
            System.assertEquals(true, coverage.derivationAvailable);
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE,
                coverage.resolverStatusKey
            );
            System.assertEquals(
                SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
                coverage.overlayMode
            );
            System.assertEquals(registry.Registry_Key__c, coverage.registryKey);
            System.assertEquals(
                registry.Version_Label__c,
                coverage.registryVersionLabel
            );
            System.assertEquals(
                registry.Loaded_At__c,
                coverage.registryLoadedAt
            );
            System.assertEquals(1, coverage.mappingRevision);
            System.assertEquals(true, coverage.catalogueBacked);
            System.assertEquals(false, coverage.legacyOrPreCatalogue);
            System.assertEquals(6, coverage.officialControlCount);
            System.assertEquals(6, coverage.partialEvidenceControlCount);
            System.assertEquals(0, coverage.manualRequiredControlCount);
            System.assertEquals(0, coverage.notCoveredControlCount);
            System.assertEquals(true, coverage.coverageCountsReconcile);
            System.assertEquals(4, coverage.assessedControlCountN);
            System.assertEquals(6, coverage.totalControlCountM);
            System.assertEquals(2, coverage.notAssessedControlCount);
            System.assertEquals(2, coverage.riskEvidenceControlCount);
            System.assertEquals(1, coverage.noRiskEvidenceSurfacedControlCount);
            System.assertEquals(1, coverage.unknownErrorControlCount);
            System.assertEquals(0, coverage.unresolvedOutcomeCount);
            System.assertEquals(0, coverage.missingOutcomeCount);
            System.assertEquals(null, coverage.degradedReason);
            System.assert(coverage.limitation.contains('selected scan stamp'));
            Map<String, SecurityObservatoryController.SbsControlTraceabilityRow> traceabilityRowsByKey = new Map<String, SecurityObservatoryController.SbsControlTraceabilityRow>();
            for (
                SecurityObservatoryController.SbsControlTraceabilityRow row : response.sbsControlTraceability.rows
            ) {
                traceabilityRowsByKey.put(row.controlKey, row);
            }
            System.assertEquals(
                'No risk evidence surfaced',
                traceabilityRowsByKey.get('NO-RISK-001').presentationOutcome,
                'A genuinely persisted No risk outcome must remain No risk in the retained presentation.'
            );
            assertNoForbiddenStampedCoverageWording(JSON.serialize(coverage));
        }
    }

    @IsTest
    static void persistedDashboardReconcilesRetainedNoRiskPartialEvidence() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Datetime loadedAt = System.now().addDays(-1);
            Security_SBS_Registry__c registry = buildRegistryRecord(
                'dashboard-retained-not-assessed-45',
                'Dashboard Retained Outcomes v1',
                'Selected scan retained outcome regression',
                false,
                'Current',
                loadedAt,
                45
            );
            SecurityObservatoryTestAccess.insertRecord(registry);

            List<Security_SBS_Control__c> controls = new List<Security_SBS_Control__c>();
            List<Security_Scan_Detail__c> outcomes = new List<Security_Scan_Detail__c>();
            Integer displayOrder = 1;
            for (Integer index = 1; index <= 7; index++) {
                String controlKey = 'SBS-RISK-' + index;
                Security_SBS_Control__c control = buildControlRecord(
                    registry.Id,
                    registry.Registry_Key__c + '::' + controlKey,
                    controlKey,
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                    displayOrder++
                );
                control.Scanner_Family_Key__c = 'api_access';
                control.Scanner_Family_Keys__c = 'api_access';
                controls.add(control);
            }
            List<String> retainedNoRiskKeys = new List<String>{
                'SBS-CPORTAL-002',
                'SBS-INT-003',
                'SBS-OAUTH-001'
            };
            List<String> retainedNoRiskFamilies = new List<String>{
                'site_exposure',
                'named_credentials',
                'oauth_tokens'
            };
            for (Integer index = 0; index < 3; index++) {
                Security_SBS_Control__c control = buildControlRecord(
                    registry.Id,
                    registry.Registry_Key__c + '::' + retainedNoRiskKeys[index],
                    retainedNoRiskKeys[index],
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                    displayOrder++
                );
                control.Scanner_Family_Key__c = retainedNoRiskFamilies[index];
                control.Scanner_Family_Keys__c = retainedNoRiskFamilies[index];
                controls.add(control);
            }
            for (Integer index = 1; index <= 17; index++) {
                String controlKey = 'SBS-MANUAL-' + index;
                Security_SBS_Control__c control = buildControlRecord(
                    registry.Id,
                    registry.Registry_Key__c + '::' + controlKey,
                    controlKey,
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED,
                    displayOrder++
                );
                control.Scanner_Family_Key__c = null;
                control.Scanner_Family_Keys__c = null;
                controls.add(control);
            }
            for (Integer index = 1; index <= 18; index++) {
                String controlKey = 'SBS-NOT-COVERED-' + index;
                Security_SBS_Control__c control = buildControlRecord(
                    registry.Id,
                    registry.Registry_Key__c + '::' + controlKey,
                    controlKey,
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED,
                    displayOrder++
                );
                control.Scanner_Family_Key__c = null;
                control.Scanner_Family_Keys__c = null;
                controls.add(control);
            }
            Database.insert(controls, AccessLevel.SYSTEM_MODE);

            Security_Scan__c scan = createStampedCoverageScan(
                'SERVICE-RETAINED-NOT-ASSESSED-45',
                true,
                SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
                registry.Registry_Key__c,
                registry.Version_Label__c,
                registry.Loaded_At__c
            );
            for (Security_SBS_Control__c control : controls) {
                Boolean isRisk = control.Control_Key__c.startsWith('SBS-RISK-');
                Boolean isNoRisk = retainedNoRiskKeys.contains(
                    control.Control_Key__c
                );
                Security_Scan_Detail__c outcome = buildStampedCoverageOutcomeRow(
                    scan,
                    control.Control_Key__c,
                    isRisk
                        ? 'Risk evidence'
                        : (isNoRisk
                              ? 'No risk evidence surfaced'
                              : 'Not assessed'),
                    isRisk ? 1 : 0,
                    String.valueOf(control.Display_Order__c)
                );
                outcome.SBS_Coverage_Status__c = control.Coverage_Status__c;
                outcomes.add(outcome);
            }
            SecurityObservatoryTestAccess.insertDetails(outcomes);
            insertScannerFamilyStatusDetail(
                scan.Id,
                'api_access',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'status_row',
                0
            );
            for (Integer index = 0; index < 3; index++) {
                insertScannerFamilyStatusDetail(
                    scan.Id,
                    retainedNoRiskFamilies[index],
                    index == 0
                        ? SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED
                        : SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                    SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN,
                    0
                );
            }

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id,
                true,
                true,
                false,
                false,
                null
            );
            Test.stopTest();

            SecurityObservatoryController.SbsStampedCoverageContext upper = response.sbsStampedCoverage;
            System.assertEquals(45, upper.totalControlCountM);
            System.assertEquals(10, upper.partialEvidenceControlCount);
            System.assertEquals(10, upper.assessedControlCountN);
            System.assertEquals(7, upper.riskEvidenceControlCount);
            System.assertEquals(3, upper.noRiskEvidenceSurfacedControlCount);
            System.assertEquals(0, upper.unknownErrorControlCount);
            System.assertEquals(35, upper.notAssessedControlCount);

            Integer lowerRiskCount = 0;
            Integer lowerNoRiskCount = 0;
            Integer lowerUnknownCount = 0;
            Integer lowerNotAssessedCount = 0;
            Map<String, SecurityObservatoryController.SbsControlTraceabilityRow> rowsByKey = new Map<String, SecurityObservatoryController.SbsControlTraceabilityRow>();
            for (
                SecurityObservatoryController.SbsControlTraceabilityRow row : response.sbsControlTraceability.rows
            ) {
                rowsByKey.put(row.controlKey, row);
                if (row.presentationOutcome == 'Risk evidence surfaced') {
                    lowerRiskCount++;
                } else if (
                    row.presentationOutcome == 'No risk evidence surfaced'
                ) {
                    lowerNoRiskCount++;
                } else if (row.presentationOutcome == 'Unknown/Error') {
                    lowerUnknownCount++;
                } else if (row.presentationOutcome == 'Not assessed') {
                    lowerNotAssessedCount++;
                }
            }
            System.assertEquals(
                45,
                response.sbsControlTraceability.rows.size()
            );
            System.assertEquals(7, lowerRiskCount);
            System.assertEquals(3, lowerNoRiskCount);
            System.assertEquals(0, lowerUnknownCount);
            System.assertEquals(35, lowerNotAssessedCount);
            System.assertEquals(
                upper.riskEvidenceControlCount,
                response.sbsControlTraceability.riskEvidenceCount
            );
            System.assertEquals(
                upper.noRiskEvidenceSurfacedControlCount,
                response.sbsControlTraceability.noRiskEvidenceCount
            );
            System.assertEquals(
                upper.unknownErrorControlCount,
                response.sbsControlTraceability.unknownErrorCount
            );
            System.assertEquals(
                0,
                response.sbsControlTraceability.notAssessedCount
            );
            System.assertEquals(
                0,
                response.sbsControlTraceability.needsReviewCount
            );
            System.assertEquals(
                response.sbsControlTraceability.partialEvidenceCount,
                response.sbsControlTraceability.riskEvidenceCount +
                    response.sbsControlTraceability.noRiskEvidenceCount +
                    response.sbsControlTraceability.unknownErrorCount +
                    response.sbsControlTraceability.notAssessedCount +
                    response.sbsControlTraceability.needsReviewCount
            );
            for (Integer index = 0; index < 3; index++) {
                SecurityObservatoryController.SbsControlTraceabilityRow row = rowsByKey.get(
                    retainedNoRiskKeys[index]
                );
                System.assertEquals(
                    'No risk evidence surfaced',
                    row.retainedOutcome
                );
                System.assertEquals(
                    'No risk evidence surfaced',
                    row.presentationOutcome
                );
                System.assertEquals(0, row.retainedFindingCount);
                System.assertEquals(
                    SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN,
                    findScannerFamilyStatus(
                            response.scannerFamilyStatuses,
                            retainedNoRiskFamilies[index]
                        )
                        .safeReasonCode
                );
            }
        }
    }

    @IsTest
    static void selectedDashboardMapsNativeStampedCoverageWithoutFalseZeroZero() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createStampedCoverageScan(
                'SERVICE-STAMPED-COVERAGE-NATIVE',
                false,
                SecuritySbsScanStampService.OVERLAY_MODE_NATIVE_ONLY,
                null,
                null,
                null
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id,
                true,
                false,
                false,
                false,
                null
            );
            Test.stopTest();

            SecurityObservatoryController.SbsStampedCoverageContext coverage = response.sbsStampedCoverage;
            System.assertNotEquals(null, coverage);
            System.assertEquals(false, coverage.derivationAvailable);
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_NATIVE_ONLY,
                coverage.resolverStatusKey
            );
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_NATIVE_ONLY,
                coverage.degradedReason
            );
            System.assertEquals(0, coverage.assessedControlCountN);
            System.assertEquals(0, coverage.totalControlCountM);
            System.assertEquals(0, coverage.unresolvedOutcomeCount);
            System.assertEquals(0, coverage.missingOutcomeCount);
            System.assert(
                coverage.limitation.contains(
                    'native evidence remains authoritative'
                )
            );
            assertNoForbiddenStampedCoverageWording(JSON.serialize(coverage));
        }
    }

    @IsTest
    static void selectedDashboardMapsMissingStampedRegistryWithoutFallback() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Datetime loadedAt = System.now().addDays(-1);
            Security_SBS_Registry__c currentRegistry = buildRegistryRecord(
                'dashboard-current-not-fallback',
                'Current Registry v1',
                'Current registry should not be used',
                true,
                'Current',
                loadedAt,
                1
            );
            SecurityObservatoryTestAccess.insertRecord(currentRegistry);
            SecurityObservatoryTestAccess.insertRecord(
                buildControlRecord(
                    currentRegistry.Id,
                    'current-not-fallback::CURRENT-001',
                    'CURRENT-001',
                    'Automated',
                    1
                )
            );
            Security_Scan__c scan = createStampedCoverageScan(
                'SERVICE-STAMPED-COVERAGE-MISSING',
                true,
                SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
                'dashboard-missing-stamped-registry',
                'Missing Stamped Registry v1',
                loadedAt
            );
            SecurityObservatoryTestAccess.insertRecord(
                buildStampedCoverageOutcomeRow(
                    scan,
                    'CURRENT-001',
                    'Risk evidence',
                    1,
                    'a'
                )
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id,
                true,
                true,
                false,
                false,
                null
            );
            Test.stopTest();

            SecurityObservatoryController.SbsStampedCoverageContext coverage = response.sbsStampedCoverage;
            System.assertNotEquals(null, coverage);
            System.assertEquals(false, coverage.derivationAvailable);
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_MISSING,
                coverage.resolverStatusKey
            );
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_MISSING,
                coverage.degradedReason
            );
            System.assertEquals(null, coverage.assessedControlCountN);
            System.assertEquals(null, coverage.totalControlCountM);
            System.assertEquals(1, coverage.unresolvedOutcomeCount);
            System.assertEquals(0, coverage.missingOutcomeCount);
            System.assert(
                coverage.limitation.contains(
                    'current registry was not used as fallback'
                )
            );
            System.assert(!coverage.limitation.contains('Exception'));
            assertNoForbiddenStampedCoverageWording(JSON.serialize(coverage));
        }
    }

    @IsTest
    static void selectedDashboardMapsEmptyStampedRegistryWithoutFalseClean() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Datetime loadedAt = System.now().addDays(-1);
            Security_SBS_Registry__c currentRegistry = buildRegistryRecord(
                'dashboard-empty-current-not-fallback',
                'Current Registry v1',
                'Current registry should not be used',
                true,
                'Current',
                loadedAt,
                1
            );
            SecurityObservatoryTestAccess.insertRecord(currentRegistry);
            SecurityObservatoryTestAccess.insertRecord(
                buildControlRecord(
                    currentRegistry.Id,
                    'dashboard-empty-current::CURRENT-001',
                    'CURRENT-001',
                    'Automated',
                    1
                )
            );
            Security_SBS_Registry__c stampedRegistry = buildRegistryRecord(
                'dashboard-empty-stamped-registry',
                'Empty Stamped Registry v1',
                'Selected scan stamped registry',
                false,
                'Current',
                loadedAt,
                0
            );
            SecurityObservatoryTestAccess.insertRecord(stampedRegistry);
            Security_Scan__c scan = createStampedCoverageScan(
                'SERVICE-STAMPED-COVERAGE-EMPTY',
                true,
                SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
                stampedRegistry.Registry_Key__c,
                stampedRegistry.Version_Label__c,
                stampedRegistry.Loaded_At__c
            );
            SecurityObservatoryTestAccess.insertRecord(
                buildStampedCoverageOutcomeRow(
                    scan,
                    'CURRENT-001',
                    'Risk evidence',
                    1,
                    'a'
                )
            );

            Test.startTest();
            Integer dmlStatementsBefore = Limits.getDmlStatements();
            Integer dmlRowsBefore = Limits.getDmlRows();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id,
                true,
                true,
                false,
                false,
                null
            );
            System.assertEquals(dmlStatementsBefore, Limits.getDmlStatements());
            System.assertEquals(dmlRowsBefore, Limits.getDmlRows());
            Test.stopTest();

            SecurityObservatoryController.SbsStampedCoverageContext coverage = response.sbsStampedCoverage;
            System.assertNotEquals(null, coverage);
            System.assertEquals(false, coverage.derivationAvailable);
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_EMPTY,
                coverage.resolverStatusKey
            );
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_EMPTY,
                coverage.degradedReason
            );
            System.assertEquals(0, coverage.assessedControlCountN);
            System.assertEquals(0, coverage.totalControlCountM);
            System.assertEquals(0, coverage.riskEvidenceControlCount);
            System.assertEquals(0, coverage.noRiskEvidenceSurfacedControlCount);
            System.assertEquals(0, coverage.unknownErrorControlCount);
            System.assertEquals(1, coverage.unresolvedOutcomeCount);
            System.assert(
                coverage.limitation.contains(
                    'no active controls were available'
                )
            );
            System.assert(
                !JSON.serialize(coverage).contains('Current Registry v1')
            );
            assertNoForbiddenStampedCoverageWording(JSON.serialize(coverage));
        }
    }

    @IsTest
    static void selectedDashboardMapsMismatchedStampedRegistryWithoutFallback() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Datetime loadedAt = System.now().addDays(-1);
            Security_SBS_Registry__c currentRegistry = buildRegistryRecord(
                'dashboard-mismatch-current-not-fallback',
                'Current Registry v1',
                'Current registry should not be used',
                true,
                'Current',
                loadedAt,
                1
            );
            SecurityObservatoryTestAccess.insertRecord(currentRegistry);
            SecurityObservatoryTestAccess.insertRecord(
                buildControlRecord(
                    currentRegistry.Id,
                    'dashboard-mismatch-current::CURRENT-001',
                    'CURRENT-001',
                    'Automated',
                    1
                )
            );
            Security_SBS_Registry__c stampedRegistry = buildRegistryRecord(
                'dashboard-mismatch-stamped-registry',
                'Different Registry v2',
                'Selected scan stamped registry',
                false,
                'Current',
                loadedAt,
                1
            );
            SecurityObservatoryTestAccess.insertRecord(stampedRegistry);
            SecurityObservatoryTestAccess.insertRecord(
                buildControlRecord(
                    stampedRegistry.Id,
                    'dashboard-mismatch::STAMPED-001',
                    'STAMPED-001',
                    'Automated',
                    1
                )
            );
            Security_Scan__c scan = createStampedCoverageScan(
                'SERVICE-STAMPED-COVERAGE-MISMATCH',
                true,
                SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
                stampedRegistry.Registry_Key__c,
                'Original Stamped Registry v1',
                loadedAt
            );
            SecurityObservatoryTestAccess.insertRecord(
                buildStampedCoverageOutcomeRow(
                    scan,
                    'CURRENT-001',
                    'Risk evidence',
                    1,
                    'a'
                )
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id,
                true,
                true,
                false,
                false,
                null
            );
            Test.stopTest();

            SecurityObservatoryController.SbsStampedCoverageContext coverage = response.sbsStampedCoverage;
            System.assertNotEquals(null, coverage);
            System.assertEquals(false, coverage.derivationAvailable);
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_MISMATCH,
                coverage.resolverStatusKey
            );
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_REGISTRY_MISMATCH,
                coverage.degradedReason
            );
            System.assertEquals(null, coverage.assessedControlCountN);
            System.assertEquals(null, coverage.totalControlCountM);
            System.assertEquals(1, coverage.unresolvedOutcomeCount);
            System.assert(
                coverage.limitation.contains(
                    'current registry was not used as fallback'
                )
            );
            System.assert(
                !JSON.serialize(coverage).contains('Current Registry v1')
            );
            System.assert(!coverage.limitation.contains('Exception'));
            assertNoForbiddenStampedCoverageWording(JSON.serialize(coverage));
        }
    }

    @IsTest
    static void selectedDashboardMapsResolverUnavailableWithoutInternalsOrDml() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Datetime loadedAt = System.now().addDays(-1);
            Security_SBS_Registry__c stampedRegistry = buildRegistryRecord(
                'dashboard-resolver-unavailable',
                'Resolver Unavailable Registry v1',
                'Selected scan stamped registry',
                false,
                'Current',
                loadedAt,
                1
            );
            SecurityObservatoryTestAccess.insertRecord(stampedRegistry);
            SecurityObservatoryTestAccess.insertRecord(
                buildControlRecord(
                    stampedRegistry.Id,
                    'dashboard-unavailable::STAMPED-001',
                    'STAMPED-001',
                    'Automated',
                    1
                )
            );
            Security_Scan__c scan = createStampedCoverageScan(
                'SERVICE-STAMPED-COVERAGE-UNAVAILABLE',
                true,
                SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
                stampedRegistry.Registry_Key__c,
                stampedRegistry.Version_Label__c,
                stampedRegistry.Loaded_At__c
            );

            SecurityObservatoryController.DashboardResponse response;
            SecuritySbsStampedResolverService.forceResolverUnavailableForTest = true;
            try {
                Test.startTest();
                Integer dmlStatementsBefore = Limits.getDmlStatements();
                Integer dmlRowsBefore = Limits.getDmlRows();
                response = getDashboardByScanIdAsViewer(
                    scan.Id,
                    true,
                    true,
                    false,
                    false,
                    null
                );
                System.assertEquals(
                    dmlStatementsBefore,
                    Limits.getDmlStatements()
                );
                System.assertEquals(dmlRowsBefore, Limits.getDmlRows());
                Test.stopTest();
            } finally {
                SecuritySbsStampedResolverService.forceResolverUnavailableForTest = false;
            }

            SecurityObservatoryController.SbsStampedCoverageContext coverage = response.sbsStampedCoverage;
            System.assertNotEquals(null, coverage);
            System.assertEquals(false, coverage.derivationAvailable);
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_RESOLVER_UNAVAILABLE,
                coverage.resolverStatusKey
            );
            System.assertEquals(
                SecuritySbsStampedResolverService.STATUS_RESOLVER_UNAVAILABLE,
                coverage.degradedReason
            );
            System.assertEquals(null, coverage.assessedControlCountN);
            System.assertEquals(null, coverage.totalControlCountM);
            System.assertEquals(0, coverage.unresolvedOutcomeCount);
            System.assertEquals(0, coverage.missingOutcomeCount);
            System.assert(
                coverage.limitation.contains('no internal error detail')
            );
            System.assert(!coverage.limitation.contains('Forced'));
            System.assert(!coverage.limitation.contains('Exception'));
            assertNoForbiddenStampedCoverageWording(JSON.serialize(coverage));
        }
    }

    @IsTest
    static void stampedCoverageMapperDefaultDeniesUnknownResolverStatus() {
        SecuritySbsCoverageDerivationService.CoverageDerivation derivation = new SecuritySbsCoverageDerivationService.CoverageDerivation();
        derivation.resolverStatusKey = 'unexpected_resolver_state';
        derivation.degradedReason = 'unexpected_degraded_state';
        derivation.registryVersionLabel = 'Unexpected Registry v1';
        derivation.assessedControlCountN = 0;
        derivation.totalControlCountM = 0;
        derivation.derivationAvailable = true;
        derivation.limitation = 'Unexpected resolver status was denied.';

        SecurityObservatoryController.SbsStampedCoverageContext coverage = SecurityObservatoryDashboardReadService.buildSbsStampedCoverageContext(
            derivation
        );

        System.assertNotEquals(null, coverage);
        System.assertEquals(false, coverage.derivationAvailable);
        System.assertEquals(
            SecuritySbsStampedResolverService.STATUS_RESOLVER_UNAVAILABLE,
            coverage.resolverStatusKey
        );
        System.assertEquals(
            SecuritySbsStampedResolverService.STATUS_RESOLVER_UNAVAILABLE,
            coverage.degradedReason
        );
        System.assertEquals(0, coverage.assessedControlCountN);
        System.assertEquals(0, coverage.totalControlCountM);
        assertNoForbiddenStampedCoverageWording(JSON.serialize(coverage));
    }

    @IsTest
    static void latestDashboardMapsRetentionFootprintSummaryAndAdminRowsSafely() {
        useAggressiveRetentionPolicy('Production', 'TopIssues');
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Datetime baseTime = System.now();
            Security_Scan__c candidateScan = createScan(
                'SERVICE-RETENTION-CANDIDATE',
                baseTime.addDays(-4)
            );
            Security_Scan__c retainedThirdScan = createScan(
                'SERVICE-RETENTION-THIRD',
                baseTime.addDays(-3)
            );
            Security_Scan__c retainedSecondScan = createScan(
                'SERVICE-RETENTION-SECOND',
                baseTime.addDays(-2)
            );
            Security_Scan__c latestScan = createScan(
                'SERVICE-RETENTION-LATEST',
                baseTime.addDays(-1)
            );
            Test.setCreatedDate(candidateScan.Id, baseTime.addDays(-4));
            Test.setCreatedDate(retainedThirdScan.Id, baseTime.addDays(-3));
            Test.setCreatedDate(retainedSecondScan.Id, baseTime.addDays(-2));
            Test.setCreatedDate(latestScan.Id, baseTime.addDays(-1));
            insertMetric(
                latestScan.Id,
                'retention.retained_metric',
                'Retained Metric',
                1
            );
            insertMetric(
                candidateScan.Id,
                'retention.candidate_metric',
                'Candidate Metric',
                1
            );
            insertFinding(candidateScan.Id);
            insertScannerFamilyStatusDetail(
                candidateScan.Id,
                'connected_apps',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'status_row',
                0
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                false,
                true,
                false,
                false,
                null
            );
            Test.stopTest();

            SecurityObservatoryController.RetentionFootprintSummary footprint = response.retentionFootprint;
            System.assertEquals(latestScan.Id, response.latestScan.scanId);
            System.assertNotEquals(null, footprint);
            System.assertEquals(true, footprint.available);
            System.assertEquals(null, footprint.unavailableReasonCode);
            System.assertEquals(3, footprint.retentionCompletedScanCap);
            System.assertEquals(3, footprint.retainedCompletedScanCount);
            System.assertEquals(
                1,
                footprint.cleanupCandidateCompletedScanCount
            );
            System.assertEquals(1, footprint.retainedEvidenceRowCount);
            System.assertEquals(3, footprint.candidateEvidenceRowCount);
            System.assertEquals(false, footprint.hasProtectedOverflow);
            System.assertEquals(8, footprint.retainedRowsByObject.size());
            System.assertEquals(8, footprint.candidateRowsByObject.size());
            System.assertEquals(
                3,
                findRetentionFootprintObjectRow(
                        footprint.retainedRowsByObject,
                        'Security_Scan__c'
                    )
                    .rowCount
            );
            System.assertEquals(
                1,
                findRetentionFootprintObjectRow(
                        footprint.candidateRowsByObject,
                        'Security_Scan__c'
                    )
                    .rowCount
            );
            System.assertEquals(
                1,
                findRetentionFootprintObjectRow(
                        footprint.candidateRowsByObject,
                        'Security_Scan_Detail__c'
                    )
                    .rowCount
            );
            System.assertEquals(
                1,
                findRetentionFootprintObjectRow(
                        footprint.candidateRowsByObject,
                        'Security_Metric__c'
                    )
                    .rowCount
            );
            System.assertEquals(
                1,
                findRetentionFootprintObjectRow(
                        footprint.candidateRowsByObject,
                        'Security_Finding__c'
                    )
                    .rowCount
            );

            String serializedFootprint = JSON.serialize(footprint);
            System.assert(!serializedFootprint.contains('retainedScans'));
            System.assert(!serializedFootprint.contains('candidateScans'));
            System.assert(!serializedFootprint.contains('warnings'));
            System.assert(!serializedFootprint.contains('sourceOrgExternalId'));
            System.assert(
                !serializedFootprint.contains('Sanitised test evidence')
            );
            System.assert(
                !serializedFootprint.contains(
                    'Sanitised scanner-family status row'
                )
            );
        }
    }

    @IsTest
    static void latestDashboardOmitsRetentionObjectRowsForViewers() {
        useAggressiveRetentionPolicy('Production', 'TopIssues');
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            createScan('SERVICE-RETENTION-VIEWER');

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                true,
                false,
                false,
                true,
                null
            );
            Test.stopTest();

            SecurityObservatoryController.RetentionFootprintSummary footprint = response.retentionFootprint;
            System.assertNotEquals(null, footprint);
            System.assertEquals(true, footprint.available);
            System.assertEquals(3, footprint.retentionCompletedScanCap);
            System.assertEquals(1, footprint.retainedCompletedScanCount);
            System.assertEquals(
                0,
                footprint.cleanupCandidateCompletedScanCount
            );
            System.assertEquals(0, footprint.retainedRowsByObject.size());
            System.assertEquals(0, footprint.candidateRowsByObject.size());
        }
    }

    @IsTest
    static void latestDashboardHandlesUnavailableRetentionFootprintSafely() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            createScan('SERVICE-RETENTION-UNAVAILABLE');
            SecurityObservatoryDashboardReadService.forceRetentionFootprintPreviewFailureForTest = true;

            try {
                Test.startTest();
                SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                    true,
                    true,
                    false,
                    true,
                    null
                );
                Test.stopTest();

                SecurityObservatoryController.RetentionFootprintSummary footprint = response.retentionFootprint;
                System.assertNotEquals(null, footprint);
                System.assertEquals(false, footprint.available);
                System.assertEquals(
                    'preview_failed',
                    footprint.unavailableReasonCode
                );
                System.assertEquals(null, footprint.retentionCompletedScanCap);
                System.assertEquals(0, footprint.retainedCompletedScanCount);
                System.assertEquals(
                    0,
                    footprint.cleanupCandidateCompletedScanCount
                );
                System.assertEquals(0, footprint.retainedEvidenceRowCount);
                System.assertEquals(0, footprint.candidateEvidenceRowCount);
                System.assertEquals(0, footprint.retainedRowsByObject.size());
                System.assertEquals(0, footprint.candidateRowsByObject.size());
            } finally {
                SecurityObservatoryDashboardReadService.forceRetentionFootprintPreviewFailureForTest = false;
            }
        }
    }

    @IsTest
    static void latestDashboardMapsDynamicRetentionCapsTwoAndOne() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Datetime baseTime = System.now();
            createScan('SERVICE-RETENTION-DYNAMIC-OLD', baseTime.addDays(-3));
            createScan(
                'SERVICE-RETENTION-DYNAMIC-MIDDLE',
                baseTime.addDays(-2)
            );
            createScan(
                'SERVICE-RETENTION-DYNAMIC-LATEST',
                baseTime.addDays(-1)
            );

            StubAggressiveRetentionPolicyContextProvider capTwoProvider = useAggressiveRetentionPolicy(
                'Sandbox',
                'TopIssues'
            );
            SecurityObservatoryController.DashboardResponse capTwoResponse = getLatestDashboardAsViewer(
                true,
                false,
                false,
                true,
                null
            );

            StubAggressiveRetentionPolicyContextProvider capOneProvider = useAggressiveRetentionPolicy(
                'DeveloperEdition',
                'Everything'
            );
            SecurityObservatoryController.DashboardResponse capOneResponse = getLatestDashboardAsViewer(
                true,
                false,
                false,
                true,
                null
            );

            System.assertEquals(
                2,
                capTwoResponse.retentionFootprint.retentionCompletedScanCap
            );
            System.assertEquals(
                2,
                capTwoResponse.retentionFootprint.retainedCompletedScanCount
            );
            System.assertEquals(
                1,
                capTwoResponse.retentionFootprint.cleanupCandidateCompletedScanCount
            );
            System.assertEquals(
                1,
                capOneResponse.retentionFootprint.retentionCompletedScanCap
            );
            System.assertEquals(
                1,
                capOneResponse.retentionFootprint.retainedCompletedScanCount
            );
            System.assertEquals(
                2,
                capOneResponse.retentionFootprint.cleanupCandidateCompletedScanCount
            );
            System.assertEquals(1, capTwoProvider.loadCount);
            System.assertEquals(1, capOneProvider.loadCount);
        }
    }

    @IsTest
    static void latestDashboardMapsPolicyUnavailableWithoutFallbackOrIdentifiers() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            createScan('SERVICE-RETENTION-POLICY-UNAVAILABLE');
            useAggressiveRetentionPolicy('Unknown', 'Everything');

            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                true,
                true,
                false,
                true,
                null
            );
            SecurityObservatoryController.RetentionFootprintSummary footprint = response.retentionFootprint;
            String serialisedFootprint = JSON.serialize(footprint);

            System.assertEquals(false, footprint.available);
            System.assertEquals(
                'policy_unavailable',
                footprint.unavailableReasonCode
            );
            System.assertEquals(null, footprint.retentionCompletedScanCap);
            System.assertEquals(0, footprint.retainedCompletedScanCount);
            System.assertEquals(
                0,
                footprint.cleanupCandidateCompletedScanCount
            );
            System.assertEquals(0, footprint.retainedEvidenceRowCount);
            System.assertEquals(0, footprint.candidateEvidenceRowCount);
            System.assertEquals(0, footprint.retainedRowsByObject.size());
            System.assertEquals(0, footprint.candidateRowsByObject.size());
            System.assert(!serialisedFootprint.contains('retainedScans'));
            System.assert(!serialisedFootprint.contains('candidateScans'));
            System.assert(!serialisedFootprint.contains('warnings'));
            System.assert(!serialisedFootprint.contains('sourceOrgExternalId'));
        }
    }

    @IsTest
    static void latestDashboardBuildsProductionLikeOrgWarning() {
        createScan('SERVICE-ORG-PRODUCTION-LIKE');
        SecurityObservatoryDashboardReadService.OrgClassificationProvider originalProvider = SecurityObservatoryDashboardReadService.orgClassificationProvider;
        SecurityObservatoryDashboardReadService.orgClassificationProvider = new StubOrgClassificationProvider(
            SecurityOrgClassificationService.OrgClassification.Production
        );

        try {
            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                true,
                true,
                false,
                true,
                null
            );
            Test.stopTest();

            SecurityObservatoryController.OrgTypeWarning warning = response.orgTypeWarning;
            System.assertNotEquals(null, warning);
            System.assertEquals(true, warning.visible);
            System.assertEquals('productionLike', warning.classification);
            System.assertEquals('caution', warning.severity);
            System.assertEquals('Production-like org caution', warning.title);
            System.assertEquals(
                'This target org appears production-like. ' +
                    'Security Observatory applies the server-owned retention policy for the current org classification and effective evidence detail. ' +
                    'Running an extra manual scan may make older retained scan detail cleanup candidates after the new snapshot is created. ' +
                    'Export or replicate evidence to customer-owned storage first if long-term audit history is required. ' +
                    'This warning is advisory and does not run cleanup or remediation.',
                warning.message
            );
            System.assertEquals(true, warning.advisoryOnly);
            System.assertEquals(false, warning.scanBlocking);
        } finally {
            SecurityObservatoryDashboardReadService.orgClassificationProvider = originalProvider;
        }
    }

    @IsTest
    static void latestDashboardBuildsHiddenSandboxOrgWarning() {
        createScan('SERVICE-ORG-SANDBOX');
        SecurityObservatoryDashboardReadService.OrgClassificationProvider originalProvider = SecurityObservatoryDashboardReadService.orgClassificationProvider;
        SecurityObservatoryDashboardReadService.orgClassificationProvider = new StubOrgClassificationProvider(
            SecurityOrgClassificationService.OrgClassification.Sandbox
        );

        try {
            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                true,
                true,
                false,
                true,
                null
            );
            Test.stopTest();

            SecurityObservatoryController.OrgTypeWarning warning = response.orgTypeWarning;
            System.assertNotEquals(null, warning);
            System.assertEquals(false, warning.visible);
            System.assertEquals('salesforceSandbox', warning.classification);
            System.assertEquals('informational', warning.severity);
            System.assertEquals(null, warning.title);
            System.assertEquals(null, warning.message);
            System.assertEquals(true, warning.advisoryOnly);
            System.assertEquals(false, warning.scanBlocking);
        } finally {
            SecurityObservatoryDashboardReadService.orgClassificationProvider = originalProvider;
        }
    }

    @IsTest
    static void latestDashboardBuildsDeveloperEditionOrgWarning() {
        createScan('SERVICE-ORG-DEVELOPER-EDITION');
        SecurityObservatoryDashboardReadService.OrgClassificationProvider originalProvider = SecurityObservatoryDashboardReadService.orgClassificationProvider;
        SecurityObservatoryDashboardReadService.orgClassificationProvider = new StubOrgClassificationProvider(
            SecurityOrgClassificationService.OrgClassification.DeveloperEdition
        );

        try {
            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                true,
                true,
                false,
                true,
                null
            );
            Test.stopTest();

            SecurityObservatoryController.OrgTypeWarning warning = response.orgTypeWarning;
            System.assertNotEquals(null, warning);
            System.assertEquals(true, warning.visible);
            System.assertEquals(
                'nonProductionDeveloperEdition',
                warning.classification
            );
            System.assertEquals('informational', warning.severity);
            System.assertEquals(
                'Non-production Developer Edition',
                warning.title
            );
            System.assertEquals(
                'This target org is labelled non-production Developer Edition. ' +
                    'Security Observatory applies the server-owned retention policy for the current org classification and effective evidence detail. ' +
                    'Running another manual scan may update retained evidence and identify older detail as cleanup candidates. ' +
                    'This is not Salesforce sandbox clone evidence and does not prove production readiness.',
                warning.message
            );
            System.assert(!warning.title.toLowerCase().contains('sandbox'));
            System.assert(
                !warning.message.contains(
                    'This is Salesforce sandbox clone evidence'
                )
            );
            System.assertEquals(true, warning.advisoryOnly);
            System.assertEquals(false, warning.scanBlocking);
        } finally {
            SecurityObservatoryDashboardReadService.orgClassificationProvider = originalProvider;
        }
    }

    @IsTest
    static void latestDashboardBuildsUnknownOrgWarning() {
        createScan('SERVICE-ORG-UNKNOWN');
        SecurityObservatoryDashboardReadService.OrgClassificationProvider originalProvider = SecurityObservatoryDashboardReadService.orgClassificationProvider;
        SecurityObservatoryDashboardReadService.orgClassificationProvider = new StubOrgClassificationProvider(
            SecurityOrgClassificationService.OrgClassification.Unknown
        );

        try {
            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                true,
                true,
                false,
                true,
                null
            );
            Test.stopTest();

            assertUnknownOrgWarning(response.orgTypeWarning);
        } finally {
            SecurityObservatoryDashboardReadService.orgClassificationProvider = originalProvider;
        }
    }

    @IsTest
    static void latestDashboardBuildsUnknownOrgWarningForNullClassification() {
        createScan('SERVICE-ORG-NULL');
        SecurityObservatoryDashboardReadService.OrgClassificationProvider originalProvider = SecurityObservatoryDashboardReadService.orgClassificationProvider;
        SecurityObservatoryDashboardReadService.orgClassificationProvider = new StubOrgClassificationProvider(
            null
        );

        try {
            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                true,
                true,
                false,
                true,
                null
            );
            Test.stopTest();

            assertUnknownOrgWarning(response.orgTypeWarning);
        } finally {
            SecurityObservatoryDashboardReadService.orgClassificationProvider = originalProvider;
        }
    }

    @IsTest
    static void latestDashboardBuildsUnknownOrgWarningWhenProviderFails() {
        createScan('SERVICE-ORG-PROVIDER-FAILURE');
        String exceptionText = 'dashboard classification provider failure detail';
        SecurityObservatoryDashboardReadService.OrgClassificationProvider originalProvider = SecurityObservatoryDashboardReadService.orgClassificationProvider;
        ThrowingOrgClassificationProvider throwingProvider = new ThrowingOrgClassificationProvider(
            exceptionText
        );
        SecurityObservatoryDashboardReadService.orgClassificationProvider = throwingProvider;

        try {
            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                true,
                true,
                false,
                true,
                null
            );
            Test.stopTest();

            assertUnknownOrgWarning(response.orgTypeWarning);
            System.assertEquals(1, throwingProvider.invocationCount);
            System.assert(
                !JSON.serialize(response.orgTypeWarning).contains(exceptionText)
            );
        } finally {
            SecurityObservatoryDashboardReadService.orgClassificationProvider = originalProvider;
        }
    }

    @IsTest
    static void latestDashboardOrgWarningDtoExcludesRawOrgShape() {
        createScan('SERVICE-ORG-DTO-SAFE');
        SecurityObservatoryDashboardReadService.OrgClassificationProvider originalProvider = SecurityObservatoryDashboardReadService.orgClassificationProvider;
        SecurityObservatoryDashboardReadService.orgClassificationProvider = new StubOrgClassificationProvider(
            SecurityOrgClassificationService.OrgClassification.DeveloperEdition
        );

        try {
            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                true,
                true,
                false,
                true,
                null
            );
            Test.stopTest();

            String serializedWarning = JSON.serialize(response.orgTypeWarning);
            String lowerSerializedWarning = serializedWarning.toLowerCase();
            Map<String, Object> serializedFields = (Map<String, Object>) JSON.deserializeUntyped(
                serializedWarning
            );
            System.assertEquals(
                new Set<String>{
                    'visible',
                    'classification',
                    'severity',
                    'title',
                    'message',
                    'advisoryOnly',
                    'scanBlocking'
                },
                serializedFields.keySet()
            );
            for (
                String forbidden : new List<String>{
                    'issandbox',
                    'organizationtype',
                    'orgid',
                    'organizationid',
                    'username',
                    'instanceurl',
                    'orgurl',
                    'url',
                    'https://',
                    'recordid',
                    'scanid',
                    'tooling',
                    'access token',
                    'accesstoken',
                    'refresh token',
                    'refreshtoken',
                    'session id',
                    'sessionid',
                    'raw ip',
                    'rawip',
                    'ipaddress',
                    'certificate body',
                    'certificatebody',
                    'private key',
                    'privatekey'
                }
            ) {
                System.assert(
                    !lowerSerializedWarning.contains(forbidden),
                    'Org warning DTO should not expose: ' + forbidden
                );
            }
            System.assert(!serializedWarning.contains(buildRawIpv4ForTest()));
        } finally {
            SecurityObservatoryDashboardReadService.orgClassificationProvider = originalProvider;
        }
    }

    @IsTest
    static void latestDashboardCallsOrgClassificationProviderOnce() {
        createScan('SERVICE-ORG-PROVIDER-COUNT');
        SecurityObservatoryDashboardReadService.OrgClassificationProvider originalProvider = SecurityObservatoryDashboardReadService.orgClassificationProvider;
        StubOrgClassificationProvider countingProvider = new StubOrgClassificationProvider(
            SecurityOrgClassificationService.OrgClassification.Production
        );
        SecurityObservatoryDashboardReadService.orgClassificationProvider = countingProvider;

        try {
            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer(
                true,
                true,
                false,
                true,
                null
            );
            Test.stopTest();

            System.assertNotEquals(null, response.orgTypeWarning);
            System.assertEquals(1, countingProvider.invocationCount);
        } finally {
            SecurityObservatoryDashboardReadService.orgClassificationProvider = originalProvider;
        }
    }

    @IsTest
    static void selectedDashboardUsesProvidedDeferredPreflightStatus() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SERVICE-PREFLIGHT');
            SecurityObservatoryController.HealthCheckStatus preflightStatus = new SecurityObservatoryController.HealthCheckStatus();
            preflightStatus.classification = 'NamedCredentialMissing';
            preflightStatus.stateLabel = 'Unavailable';
            preflightStatus.detailLabel = 'Setup required';
            preflightStatus.message = 'Security_Observatory_Self setup requires review.';
            preflightStatus.warnBeforeScan = true;

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                null,
                true,
                true,
                true,
                true,
                preflightStatus
            );
            Test.stopTest();

            System.assertEquals(scan.Id, response.latestScan.scanId);
            System.assertEquals(true, response.canRunScan);
            System.assertEquals(true, response.canViewAdminConfiguration);
            System.assertEquals(true, response.canManageSettings);
            System.assertEquals(
                'NamedCredentialMissing',
                response.healthCheckStatus.classification
            );
            System.assertEquals(
                'Setup required',
                response.healthCheckStatus.detailLabel
            );
            System.assertEquals(
                true,
                response.healthCheckStatus.warnBeforeScan
            );
        }
    }

    private static Security_Scan__c createScan(String correlationId) {
        return createScan(correlationId, System.now());
    }

    private static Security_Scan__c createScan(
        String correlationId,
        Datetime completedAt
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Completed';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = completedAt.addMinutes(-1);
        scan.CompletedAt__c = completedAt;
        scan.DurationMilliseconds__c = 1000;
        scan.TotalFindings__c = 1;
        scan.ErrorCount__c = 0;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.SourceOrgId__c = UserInfo.getOrganizationId();
        scan.SourceOrgName__c = 'Test Org';
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Security scan completed.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static Security_Asset__c createConnectedAppAsset(
        String assetKey,
        String assetName
    ) {
        Security_Asset__c asset = new Security_Asset__c();
        asset.Name = assetName;
        asset.AssetKey__c = assetKey;
        asset.AssetType__c = 'Connected App';
        asset.AssetStatus__c = 'Active';
        asset.RiskLevel__c = 'Info';
        asset.PubliclyExposed__c = false;
        asset.AuthenticationType__c = 'OAuth 2.0';
        asset.ExternalSystem__c = 'Salesforce';
        asset.CurrentSnapshotHash__c = assetKey + '.hash';
        asset.FirstSeenAt__c = System.now();
        asset.LastSeenAt__c = System.now();
        asset.LastChangedAt__c = System.now();
        SecurityObservatoryTestAccess.insertRecord(asset);
        return asset;
    }

    private static Security_Asset__c createOAuthClientAsset(
        String assetKey,
        String assetName
    ) {
        Security_Asset__c asset = new Security_Asset__c();
        asset.Name = assetName;
        asset.AssetKey__c = assetKey;
        asset.AssetType__c = 'OAuth Client';
        asset.AssetStatus__c = 'Unknown';
        asset.RiskLevel__c = 'Unknown';
        asset.AuthenticationType__c = 'OAuth 2.0';
        asset.ExternalSystem__c = 'Salesforce';
        asset.CurrentSnapshotHash__c = assetKey + '.hash';
        asset.FirstSeenAt__c = System.now();
        asset.LastSeenAt__c = System.now();
        asset.LastChangedAt__c = System.now();
        SecurityObservatoryTestAccess.insertRecord(asset);
        return asset;
    }

    private static Security_Asset_Source__c insertConnectedAppAssetSource(
        Id assetId,
        String appName,
        String sourceRecordId,
        String assetSourceKey,
        Datetime observedAt
    ) {
        Security_Asset_Source__c source = buildConnectedAppAssetSource(
            assetId,
            appName,
            sourceRecordId,
            assetSourceKey,
            observedAt
        );
        SecurityObservatoryTestAccess.insertRecord(source);
        return source;
    }

    private static Security_Asset_Source__c insertOAuthTokenAssetSource(
        Id assetId,
        String appName,
        String assetSourceKey,
        Datetime observedAt
    ) {
        Security_Asset_Source__c source = new Security_Asset_Source__c();
        source.SecurityAsset__c = assetId;
        source.AssetSourceKey__c = assetSourceKey;
        source.SourceOrgId__c = UserInfo.getOrganizationId();
        source.SourceOrgName__c = 'Test Org';
        source.SourceOrgType__c = 'Sandbox';
        source.SourceType__c = 'OAuth Token';
        source.SourceObjectApiName__c = 'OAuthToken';
        source.SourceRecordId__c = null;
        source.SourceRecordName__c = appName;
        source.SourceStatus__c = 'Unknown';
        source.FirstSeenAt__c = observedAt;
        source.LastSeenAt__c = observedAt;
        source.LastChangedAt__c = observedAt;
        source.SnapshotHash__c = assetSourceKey + '.hash';
        source.Evidence__c = buildUnsafeInventoryEvidenceForTest();
        source.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(source);
        return source;
    }

    private static Security_Asset_Source__c buildConnectedAppAssetSource(
        Id assetId,
        String appName,
        String sourceRecordId,
        String assetSourceKey,
        Datetime observedAt
    ) {
        Security_Asset_Source__c source = new Security_Asset_Source__c();
        source.SecurityAsset__c = assetId;
        source.AssetSourceKey__c = assetSourceKey;
        source.SourceOrgId__c = UserInfo.getOrganizationId();
        source.SourceOrgName__c = 'Test Org';
        source.SourceOrgType__c = 'Sandbox';
        source.SourceType__c = 'Connected App';
        source.SourceObjectApiName__c = 'ConnectedApplication';
        source.SourceRecordId__c = sourceRecordId;
        source.SourceRecordName__c = appName;
        source.SourceStatus__c = 'Active';
        source.FirstSeenAt__c = observedAt;
        source.LastSeenAt__c = observedAt;
        source.LastChangedAt__c = observedAt;
        source.SnapshotHash__c = assetSourceKey + '.hash';
        source.Evidence__c = buildUnsafeInventoryEvidenceForTest();
        source.RetainUntil__c = Date.today().addDays(365);
        return source;
    }

    private static Security_Asset_Usage__c insertAssetUsage(
        Id scanId,
        Id assetId,
        String licenceName,
        String username,
        String usageStatus,
        String usageType
    ) {
        Security_Asset_Usage__c usage = new Security_Asset_Usage__c();
        usage.SecurityScan__c = scanId;
        usage.SecurityAsset__c = assetId;
        usage.ScanDate__c = Date.today();
        usage.UsageType__c = usageType;
        usage.UsageStatus__c = usageStatus;
        usage.Username__c = username;
        usage.UserActive__c = usageStatus != 'Stale';
        usage.UserFrozen__c = false;
        usage.LicenceName__c = licenceName;
        usage.SourceObjectApiName__c = usageType == 'OAuth Token'
            ? 'OAuthToken'
            : 'PackageLicense';
        usage.LastUsedAt__c = System.now().addDays(-7);
        usage.UseCount__c = 3;
        usage.RiskLevel__c = 'Info';
        usage.Evidence__c = buildUnsafeInventoryEvidenceForTest();
        SecurityObservatoryTestAccess.insertRecord(usage);
        return usage;
    }

    private static String buildUnsafeInventoryEvidenceForTest() {
        return 'Dashboard must omit retained evidence text: ' +
            'access_' +
            'token=token-value ' +
            'refresh_' +
            'token=refresh-value ' +
            'session_' +
            'id=session-value ' +
            'client_' +
            'secret=secret-value ' +
            'certificate ' +
            'body raw ' +
            'IP';
    }

    private static String leftPadNumber(Integer value, Integer size) {
        String candidate = String.valueOf(value);
        while (candidate.length() < size) {
            candidate = '0' + candidate;
        }
        return candidate;
    }

    private static void insertMetric(
        Id scanId,
        String metricKey,
        String metricLabel,
        Decimal value
    ) {
        Security_Metric__c metricRecord = new Security_Metric__c();
        metricRecord.SecurityScan__c = scanId;
        metricRecord.ScanDate__c = Date.today();
        metricRecord.Section__c = 'Overview';
        metricRecord.MetricKey__c = metricKey;
        metricRecord.MetricLabel__c = metricLabel;
        metricRecord.MetricType__c = 'Count';
        metricRecord.NumberValue__c = value;
        metricRecord.Severity__c = 'Info';
        metricRecord.DisplayOrder__c = 10;
        metricRecord.Evidence__c = 'Sanitised test evidence.';
        metricRecord.Recommendation__c = 'Test recommendation.';
        SecurityObservatoryTestAccess.insertRecord(metricRecord);
    }

    private static Security_Finding__c insertFinding(Id scanId) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.INFERRED
        );
        finding.SecurityScan__c = scanId;
        finding.ScanDate__c = Date.today();
        finding.FindingKey__c = 'service-test-finding';
        finding.FindingFingerprint__c = 'service-test-fingerprint';
        finding.Title__c = 'Review test finding';
        finding.Category__c = 'User';
        finding.Severity__c = 'High';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 8;
        finding.Evidence__c = 'Sanitised test evidence.';
        finding.Recommendation__c = 'Review manually.';
        finding.SourceObjectApiName__c = 'User';
        finding.SourceRecordName__c = 'Test User';
        finding.SubjectUser__c = UserInfo.getUserId();
        finding.SubjectUsername__c = 'reviewer@example.test';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(finding);
        return finding;
    }

    private static Security_Finding__c insertDomainFinding(
        Id scanId,
        String findingKey,
        String sourceObjectApiName,
        String category,
        String deltaStatus,
        String severity,
        Decimal riskScore
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.INFERRED
        );
        finding.SecurityScan__c = scanId;
        finding.ScanDate__c = Date.today();
        finding.FindingKey__c = findingKey;
        finding.FindingFingerprint__c =
            findingKey +
            ':' +
            String.valueOf(riskScore);
        finding.Title__c = 'Review ' + findingKey;
        finding.Category__c = category;
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = deltaStatus;
        finding.RiskScore__c = riskScore;
        finding.Evidence__c = 'Sanitised domain mapping evidence.';
        finding.Recommendation__c = 'Review manually.';
        finding.SourceObjectApiName__c = sourceObjectApiName;
        finding.SourceRecordName__c = 'Sanitised source';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(finding);
        return finding;
    }

    @IsTest
    static void sourceLimitedCheckOutcomesStayQualifiedAndPositiveFindingsRemainRisk() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser('dashvw');
        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('DASH-SOURCE-VISIBILITY-LIMITED');
            insertScannerFamilyStatusDetail(
                scan.Id,
                'connected_apps',
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                'source_visibility_limited',
                0
            );
            insertScannerFamilyStatusDetail(
                scan.Id,
                'oauth_tokens',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'source_visibility_limited',
                0
            );
            insertScannerFamilyStatusDetail(
                scan.Id,
                'user_security',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'source_visibility_limited',
                0
            );
            insertScannerFamilyStatusDetail(
                scan.Id,
                'login_history',
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                'capacity_truncated',
                0
            );
            Security_Finding__c finding = insertDomainFinding(
                scan.Id,
                'oauth.inactive_user_authorized_user:limited-positive',
                'OAuthToken',
                'OAuth',
                'New',
                'Medium',
                8
            );
            finding.ScannerFamilyKey__c = 'oauth_tokens';
            SecurityObservatoryTestAccess.updateRecord(finding);

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id,
                false,
                false,
                false,
                false,
                null
            );
            Test.stopTest();

            System.assertEquals(
                'Not assessed',
                findCheckStatus(response.checkStatuses, 'connected_apps').checkOutcome
            );
            System.assertEquals(
                'Risk evidence',
                findCheckStatus(response.checkStatuses, 'oauth_tokens').checkOutcome
            );
            System.assertEquals(
                'Not assessed',
                findCheckStatus(response.checkStatuses, 'user_security').checkOutcome,
                'Observed evidence with limited source visibility and no finding must not be reported as clean or as an execution error.'
            );
            System.assertEquals(
                'Unknown/Error',
                findCheckStatus(response.checkStatuses, 'login_history').checkOutcome,
                'Capacity-truncated evidence must not become a no-risk outcome.'
            );
            System.assertEquals(
                'capacity_truncated',
                findScannerFamilyStatus(response.scannerFamilyStatuses, 'login_history')
                    .safeReasonCode,
                'The dashboard read model must retain the safe capacity limitation reason.'
            );
        }
    }

    private static void insertScannerFamilyStatusDetail(
        Id scanId,
        String familyKey,
        String state,
        String safeReasonCode,
        Integer scannerErrorCount
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        detail.SecurityScan__c = scanId;
        detail.Section__c = 'Scanner Family Evidence';
        detail.DetailType__c = 'Scanner Family Evidence Status';
        detail.DetailKey__c =
            String.valueOf(scanId) +
            ':' +
            familyKey +
            ':' +
            state;
        detail.MetricKey__c = 'scanner_family.' + familyKey + '.status';
        detail.Status__c = state;
        detail.ApiType__c = safeReasonCode;
        detail.Count__c = scannerErrorCount;
        detail.Evidence__c = 'Sanitised scanner-family status row.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(detail);
    }

    private static void insertScannerFamilyCoverageDetail(
        Id scanId,
        String metricKey
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        detail.SecurityScan__c = scanId;
        detail.Section__c = 'Permission Sets';
        detail.DetailType__c = 'Permission Set Source Coverage Gap';
        detail.DetailKey__c = String.valueOf(scanId) + ':coverage:' + metricKey;
        detail.MetricKey__c = metricKey;
        detail.Status__c = 'Review required';
        detail.ApiType__c = 'permission_fields_not_discoverable';
        detail.Count__c = 1;
        detail.Evidence__c = 'Sanitised permission-risk coverage row.';
        detail.Recommendation__c = 'Review source prerequisites manually.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(detail);
    }

    private static Security_SBS_Registry__c buildRegistryRecord(
        String registryKey,
        String versionLabel,
        String sourceLabel,
        Boolean isCurrent,
        String status,
        Datetime loadedAt
    ) {
        return buildRegistryRecord(
            registryKey,
            versionLabel,
            sourceLabel,
            isCurrent,
            status,
            loadedAt,
            0
        );
    }

    private static Security_SBS_Registry__c buildRegistryRecord(
        String registryKey,
        String versionLabel,
        String sourceLabel,
        Boolean isCurrent,
        String status,
        Datetime loadedAt,
        Integer controlCount
    ) {
        Security_SBS_Registry__c registryRecord = new Security_SBS_Registry__c();
        registryRecord.Name = registryKey;
        registryRecord.Registry_Key__c = registryKey;
        registryRecord.Version_Label__c = versionLabel;
        registryRecord.Source_Label__c = sourceLabel;
        registryRecord.Is_Current__c = isCurrent;
        registryRecord.Status__c = status;
        registryRecord.Loaded_At__c = loadedAt;
        registryRecord.Control_Count__c = controlCount;
        registryRecord.Mapping_Revision__c = 1;
        return registryRecord;
    }

    private static Security_SBS_Control__c buildControlRecord(
        Id registryId,
        String registryControlKey,
        String controlKey,
        String coverageStatus,
        Integer displayOrder
    ) {
        Security_SBS_Control__c controlRecord = new Security_SBS_Control__c();
        controlRecord.Name = registryControlKey;
        controlRecord.Registry__c = registryId;
        controlRecord.Registry_Control_Key__c = registryControlKey;
        controlRecord.Control_Key__c = controlKey;
        controlRecord.Control_Title__c = 'Control ' + controlKey;
        controlRecord.Domain_Label__c = 'Identity and Access';
        controlRecord.Category_Label__c = 'Advisory inventory';
        controlRecord.Coverage_Status__c = coverageStatus;
        controlRecord.Scanner_Family_Key__c = 'scanner_' + displayOrder;
        controlRecord.Display_Order__c = displayOrder;
        controlRecord.Is_Active__c = true;
        return controlRecord;
    }

    private static Security_Scan__c createStampedCoverageScan(
        String correlationId,
        Boolean sbsEnabled,
        String overlayMode,
        String registryKey,
        String registryVersion,
        Datetime registryLoadedAt
    ) {
        Security_Scan__c scan = createScan(correlationId);
        scan.SBS_Enabled_For_Run__c = sbsEnabled;
        scan.SBS_Overlay_Mode__c = overlayMode;
        scan.SBS_Registry_Key__c = registryKey;
        scan.SBS_Registry_Version__c = registryVersion;
        scan.SBS_Registry_Loaded_At__c = registryLoadedAt;
        scan.SBS_Mapping_Revision__c = sbsEnabled == true &&
            overlayMode == SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY
            ? 1
            : null;
        SecurityObservatoryTestAccess.updateRecord(scan);
        return scan;
    }

    private static Security_Scan_Detail__c buildStampedCoverageOutcomeRow(
        Security_Scan__c scan,
        String metricKey,
        String status,
        Integer countValue,
        String detailSuffix
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scan.Id;
        detail.Section__c = 'SBS Control Outcomes';
        detail.DetailType__c = 'sbs_control_outcome';
        detail.DetailKey__c =
            'sbs_control_outcome:' +
            String.valueOf(scan.Id) +
            ':' +
            metricKey +
            ':' +
            detailSuffix;
        detail.MetricKey__c = metricKey;
        detail.Status__c = status;
        detail.SBS_Coverage_Status__c = SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE;
        detail.Count__c = countValue;
        detail.Evidence__c = 'Dashboard stamped coverage outcome row.';
        detail.SensitiveDataRedacted__c = true;
        detail.LastObservedAt__c = System.now();
        detail.RetainUntil__c = scan.RetainUntil__c;
        return detail;
    }

    private class StubOrgClassificationProvider extends SecurityObservatoryDashboardReadService.OrgClassificationProvider {
        private SecurityOrgClassificationService.OrgClassification classification;
        private Integer invocationCount = 0;

        StubOrgClassificationProvider(
            SecurityOrgClassificationService.OrgClassification classification
        ) {
            this.classification = classification;
        }

        protected override SecurityOrgClassificationService.OrgClassification getCurrentClassification() {
            invocationCount++;
            return classification;
        }
    }

    private class ThrowingOrgClassificationProvider extends SecurityObservatoryDashboardReadService.OrgClassificationProvider {
        private String exceptionText;
        private Integer invocationCount = 0;

        ThrowingOrgClassificationProvider(String exceptionText) {
            this.exceptionText = exceptionText;
        }

        protected override SecurityOrgClassificationService.OrgClassification getCurrentClassification() {
            invocationCount++;
            throw new OrgClassificationProviderTestException(exceptionText);
        }
    }

    private class OrgClassificationProviderTestException extends Exception {
    }

    private static StubAggressiveRetentionPolicyContextProvider useAggressiveRetentionPolicy(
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

    private static void assertUnknownOrgWarning(
        SecurityObservatoryController.OrgTypeWarning warning
    ) {
        System.assertNotEquals(null, warning);
        System.assertEquals(true, warning.visible);
        System.assertEquals('unknown', warning.classification);
        System.assertEquals('caution', warning.severity);
        System.assertEquals('Org type not verified', warning.title);
        System.assertEquals(
            'Security Observatory could not verify whether this target org is production-like or non-production. ' +
                'Treat this org classification as unknown. ' +
                'Security Observatory applies the server-owned retention policy for the current org classification and effective evidence detail, and another manual scan may affect retained evidence. ' +
                'Verify the org outside the app before using this evidence for release or audit decisions.',
            warning.message
        );
        System.assertEquals(true, warning.advisoryOnly);
        System.assertEquals(false, warning.scanBlocking);
        System.assert(
            !warning.message.toLowerCase().contains('safe'),
            'Unknown org text must not present the org as safe.'
        );
        System.assert(
            !warning.message.toLowerCase().contains('clean'),
            'Unknown org text must not present the org as clean.'
        );
        System.assert(
            !warning.message.toLowerCase().contains('pass'),
            'Unknown org text must not present the org as pass.'
        );
    }

    private static Boolean isRunningAsAliasPrefix(String aliasPrefix) {
        String username = UserInfo.getUserName();
        return username != null &&
            username.length() >= aliasPrefix.length() &&
            username.substring(0, aliasPrefix.length()) == aliasPrefix;
    }

    private static SecurityObservatoryController.DashboardResponse getLatestDashboardAsViewer(
        Boolean canRunScan,
        Boolean canViewAdminConfiguration,
        Boolean canManageSettings,
        Boolean canEditFindingReview,
        SecurityObservatoryController.HealthCheckStatus testSelfCalloutPreflightStatus
    ) {
        if (isRunningAsAliasPrefix('dashvw')) {
            return SecurityObservatoryDashboardReadService.getLatestDashboard(
                canRunScan,
                canViewAdminConfiguration,
                canManageSettings,
                canEditFindingReview,
                testSelfCalloutPreflightStatus
            );
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );
        SecurityObservatoryController.DashboardResponse response;

        System.runAs(viewerUser) {
            response = SecurityObservatoryDashboardReadService.getLatestDashboard(
                canRunScan,
                canViewAdminConfiguration,
                canManageSettings,
                canEditFindingReview,
                testSelfCalloutPreflightStatus
            );
        }

        return response;
    }

    private static SecurityObservatoryController.DashboardResponse getDashboardByScanIdAsViewer(
        Id scanId,
        Boolean canRunScan,
        Boolean canViewAdminConfiguration,
        Boolean canManageSettings,
        Boolean canEditFindingReview,
        SecurityObservatoryController.HealthCheckStatus testSelfCalloutPreflightStatus
    ) {
        if (isRunningAsAliasPrefix('dashvw')) {
            return SecurityObservatoryDashboardReadService.getDashboardByScanId(
                scanId,
                canRunScan,
                canViewAdminConfiguration,
                canManageSettings,
                canEditFindingReview,
                testSelfCalloutPreflightStatus
            );
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashid'
        );
        SecurityObservatoryController.DashboardResponse response;

        System.runAs(viewerUser) {
            response = SecurityObservatoryDashboardReadService.getDashboardByScanId(
                scanId,
                canRunScan,
                canViewAdminConfiguration,
                canManageSettings,
                canEditFindingReview,
                testSelfCalloutPreflightStatus
            );
        }

        return response;
    }

    private static SecurityObservatoryController.RetentionFootprintObjectRow findRetentionFootprintObjectRow(
        List<SecurityObservatoryController.RetentionFootprintObjectRow> rows,
        String objectApiName
    ) {
        for (
            SecurityObservatoryController.RetentionFootprintObjectRow row : rows
        ) {
            if (row.objectApiName == objectApiName) {
                return row;
            }
        }
        return null;
    }

    private static SecurityObservatoryController.ScannerFamilyStatusRow findScannerFamilyStatus(
        List<SecurityObservatoryController.ScannerFamilyStatusRow> statuses,
        String familyKey
    ) {
        for (
            SecurityObservatoryController.ScannerFamilyStatusRow status : statuses
        ) {
            if (status.familyKey == familyKey) {
                return status;
            }
        }
        return null;
    }

    private static SecurityObservatoryController.CheckStatusRow findCheckStatus(
        List<SecurityObservatoryController.CheckStatusRow> statuses,
        String familyKey
    ) {
        for (SecurityObservatoryController.CheckStatusRow status : statuses) {
            if (status.familyKey == familyKey) {
                return status;
            }
        }
        return null;
    }

    private static SecurityObservatoryController.FindingRow findFinding(
        List<SecurityObservatoryController.FindingRow> findings,
        String findingKey
    ) {
        for (SecurityObservatoryController.FindingRow finding : findings) {
            if (finding.findingKey == findingKey) {
                return finding;
            }
        }
        return null;
    }

    private static void assertAllowedCanonicalDomain(String canonicalDomain) {
        System.assert(
            new Set<String>{
                    'Identity & Access',
                    'Integration Surface',
                    'Entitlements & Assets',
                    'Unclassified'
                }
                .contains(canonicalDomain),
            'Unexpected canonical domain: ' + canonicalDomain
        );
    }

    private static void assertMissingRegistryMappingContext(
        SecurityObservatoryController.ScannerFamilySbsMappingContext context
    ) {
        System.assertNotEquals(null, context);
        System.assertEquals(
            SecuritySbsMappingService.MAPPING_STATUS_NOT_AVAILABLE,
            context.mappingStatus
        );
        System.assertEquals(
            SecuritySbsMappingService.ALIGNMENT_TYPE_NOT_ASSESSED,
            context.alignmentType
        );
        System.assertEquals(
            SecuritySbsMappingService.ALIGNMENT_REFERENCE_NOT_AVAILABLE,
            context.alignmentReference
        );
        System.assertEquals(
            SecuritySbsMappingService.COVERAGE_STATUS_NOT_COVERED,
            context.coverageStatus
        );
        System.assertEquals(
            SecuritySbsMappingService.EVALUATION_STATUS_NOT_ASSESSED,
            context.evaluationStatus
        );
        System.assertEquals(null, context.registryVersion);
        System.assert(context.limitation.contains('no runtime catalogue'));
    }

    private static void assertNotMappedContext(
        SecurityObservatoryController.ScannerFamilySbsMappingContext context
    ) {
        System.assertNotEquals(null, context);
        System.assertEquals(
            SecuritySbsMappingService.MAPPING_STATUS_NOT_MAPPED,
            context.mappingStatus
        );
        System.assertEquals(
            SecuritySbsMappingService.ALIGNMENT_TYPE_NOT_MAPPED,
            context.alignmentType
        );
        System.assertEquals(
            SecuritySbsMappingService.ALIGNMENT_REFERENCE_NOT_MAPPED,
            context.alignmentReference
        );
        System.assertEquals(
            SecuritySbsMappingService.COVERAGE_STATUS_NOT_COVERED,
            context.coverageStatus
        );
        System.assertEquals(
            SecuritySbsMappingService.EVALUATION_STATUS_NOT_EVALUATED,
            context.evaluationStatus
        );
        System.assert(
            context.limitation.contains('No valid copied control-row mapping')
        );
    }

    private static void assertStaticFallbackRegistryStatus(
        SecurityObservatoryController.SbsRegistryStatusContext status
    ) {
        System.assertNotEquals(null, status);
        System.assertEquals(
            SecuritySbsMappingService.REGISTRY_STATUS_KEY_STATIC_FALLBACK,
            status.statusKey
        );
        System.assertEquals(
            SecuritySbsMappingService.REGISTRY_STATUS_LABEL_STATIC_FALLBACK,
            status.statusLabel
        );
        System.assertEquals(
            SecuritySbsMappingService.REGISTRY_VERSION_LABEL_NOT_AVAILABLE,
            status.versionLabel
        );
        System.assertEquals(
            SecuritySbsMappingService.REGISTRY_SOURCE_LABEL_STATIC_FALLBACK,
            status.sourceLabel
        );
        System.assertEquals(
            SecuritySbsMappingService.REGISTRY_LIMITATION_STATIC_FALLBACK,
            status.limitation
        );
        System.assertEquals(
            SecuritySbsMappingService.REGISTRY_LAST_LOADED_LABEL_NOT_AVAILABLE,
            status.lastLoadedLabel
        );
    }

    private static void assertNativeCapabilityRegisterRows(
        List<SecurityNativeCapabilityRegisterService.CapabilityRow> rows
    ) {
        List<SecurityNativeCapabilityRegisterService.CapabilityRow> providerRows;
        providerRows = SecurityNativeCapabilityRegisterService.getCapabilities();
        System.assertNotEquals(null, rows);
        System.assert(
            rows.size() >= 7,
            'Dashboard response should include the required native capability rows.'
        );
        System.assertEquals(
            providerRows.size(),
            rows.size(),
            'Dashboard response should mirror the provider row count.'
        );

        Set<String> seenKeys = new Set<String>();
        for (
            SecurityNativeCapabilityRegisterService.CapabilityRow providerRow : providerRows
        ) {
            SecurityNativeCapabilityRegisterService.CapabilityRow responseRow = findNativeCapabilityRow(
                rows,
                providerRow.capabilityKey
            );
            System.assertNotEquals(
                null,
                responseRow,
                'Dashboard response should include provider row ' +
                    providerRow.capabilityKey +
                    '.'
            );
            System.assertEquals(
                false,
                seenKeys.contains(responseRow.capabilityKey),
                'Dashboard response capability keys should be unique.'
            );
            seenKeys.add(responseRow.capabilityKey);
            assertNativeCapabilityRequiredFields(responseRow);
            assertNativeCapabilityMatchesProvider(providerRow, responseRow);
        }

        System.assertEquals(
            providerRows.size(),
            seenKeys.size(),
            'Dashboard response should not add duplicate native capability rows.'
        );
        assertNoForbiddenNativeCapabilityRegisterWording(rows);
    }

    private static SecurityNativeCapabilityRegisterService.CapabilityRow findNativeCapabilityRow(
        List<SecurityNativeCapabilityRegisterService.CapabilityRow> rows,
        String capabilityKey
    ) {
        for (SecurityNativeCapabilityRegisterService.CapabilityRow row : rows) {
            if (row.capabilityKey == capabilityKey) {
                return row;
            }
        }
        return null;
    }

    private static void assertNativeCapabilityRequiredFields(
        SecurityNativeCapabilityRegisterService.CapabilityRow row
    ) {
        System.assertEquals(false, String.isBlank(row.capabilityKey));
        System.assertEquals(false, String.isBlank(row.capabilityLabel));
        System.assertEquals(false, String.isBlank(row.nativeSource));
        System.assertEquals(false, String.isBlank(row.observatoryValue));
        System.assertEquals(false, String.isBlank(row.evidenceSource));
        System.assertEquals(false, String.isBlank(row.coverageType));
        System.assertEquals(false, String.isBlank(row.postureState));
        System.assertEquals(false, String.isBlank(row.verificationPath));
        System.assertEquals(false, String.isBlank(row.limitation));
        System.assertEquals(false, String.isBlank(row.scannerFamilyKey));
        System.assertEquals(false, String.isBlank(row.sbsAlignmentType));
        System.assertEquals(false, String.isBlank(row.extendedCheckReason));
    }

    private static void assertNativeCapabilityMatchesProvider(
        SecurityNativeCapabilityRegisterService.CapabilityRow expected,
        SecurityNativeCapabilityRegisterService.CapabilityRow actual
    ) {
        System.assertEquals(expected.capabilityKey, actual.capabilityKey);
        System.assertEquals(expected.capabilityLabel, actual.capabilityLabel);
        System.assertEquals(expected.nativeSource, actual.nativeSource);
        System.assertEquals(expected.observatoryValue, actual.observatoryValue);
        System.assertEquals(expected.evidenceSource, actual.evidenceSource);
        System.assertEquals(expected.coverageType, actual.coverageType);
        System.assertEquals(expected.postureState, actual.postureState);
        System.assertEquals(expected.verificationPath, actual.verificationPath);
        System.assertEquals(expected.limitation, actual.limitation);
        System.assertEquals(expected.scannerFamilyKey, actual.scannerFamilyKey);
        System.assertEquals(expected.sbsAlignmentType, actual.sbsAlignmentType);
        System.assertEquals(
            expected.extendedCheckReason,
            actual.extendedCheckReason
        );
    }

    @IsTest
    static void sbsPresentationOutcomeKeepsUsableSkippedAndUnresolvedStatesDistinct() {
        System.assertEquals(
            'Not assessed',
            SecurityObservatoryDashboardReadService.resolveSbsPresentationOutcome(
                'Partial Evidence',
                'Not assessed',
                0,
                false,
                true,
                false,
                false
            ),
            'A valid persisted Not assessed outcome must not be promoted from its zero count.'
        );
        System.assertEquals(
            'Risk evidence surfaced',
            SecurityObservatoryDashboardReadService.resolveSbsPresentationOutcome(
                'Partial Evidence',
                'Risk evidence',
                2,
                false,
                true,
                false,
                false
            )
        );
        System.assertEquals(
            'No risk evidence surfaced',
            SecurityObservatoryDashboardReadService.resolveSbsPresentationOutcome(
                'Partial Evidence',
                'No risk evidence surfaced',
                0,
                false,
                true,
                false,
                false
            ),
            'A genuinely persisted No risk outcome must remain No risk.'
        );
        System.assertEquals(
            'Unknown/Error',
            SecurityObservatoryDashboardReadService.resolveSbsPresentationOutcome(
                'Partial Evidence',
                'Not assessed',
                0,
                false,
                false,
                false,
                true
            )
        );
        System.assertEquals(
            'Not assessed',
            SecurityObservatoryDashboardReadService.resolveSbsPresentationOutcome(
                'Partial Evidence',
                'No risk evidence surfaced',
                0,
                false,
                false,
                true,
                false
            ),
            'A skipped family must never become a no-risk result.'
        );
        System.assertEquals(
            'Not assessed',
            SecurityObservatoryDashboardReadService.resolveSbsPresentationOutcome(
                'Manual Required',
                'Needs review',
                0,
                false,
                false,
                false,
                false
            )
        );
        System.assertEquals(
            'Not assessed',
            SecurityObservatoryDashboardReadService.resolveSbsPresentationOutcome(
                'Not Covered',
                'Needs review',
                0,
                false,
                false,
                false,
                false
            )
        );
        System.assertEquals(
            'Needs review',
            SecurityObservatoryDashboardReadService.resolveSbsPresentationOutcome(
                'Manual Required',
                'Not assessed',
                0,
                true,
                false,
                false,
                false
            ),
            'Missing retained provenance must fail closed even for a non-automated control.'
        );
    }

    @IsTest
    static void retainedControlTraceabilityReconcilesPartialEvidenceOutcomes() {
        SecuritySbsStampedResolverService.ControlDescriptor control = new SecuritySbsStampedResolverService.ControlDescriptor();
        control.controlKey = 'SBS-ACS-004';
        control.controlTitle = 'Permission controls';
        control.domainLabel = 'Access Control';
        control.categoryLabel = 'Permissions';
        control.coverageStatus = 'Partial Evidence';
        control.scannerFamilyKeys = new List<String>{
            'permission_risk',
            'data_exfiltration'
        };
        SecuritySbsStampedResolverService.OutcomeDescriptor outcome = new SecuritySbsStampedResolverService.OutcomeDescriptor();
        outcome.metricKey = control.controlKey;
        outcome.outcomeStatus = 'Not assessed';
        outcome.countValue = 3;
        outcome.control = control;
        SecuritySbsStampedResolverService.Resolution resolution = new SecuritySbsStampedResolverService.Resolution();
        resolution.registryKey = 'm1-retained';
        resolution.registryVersionLabel = '1.0';
        resolution.mappingRevision = 1;
        resolution.controls = new List<SecuritySbsStampedResolverService.ControlDescriptor>{
            control
        };
        resolution.outcomesByMetricKey = new Map<String, SecuritySbsStampedResolverService.OutcomeDescriptor>{
            control.controlKey => outcome
        };
        SecurityObservatoryController.SbsStampedCoverageContext coverage = new SecurityObservatoryController.SbsStampedCoverageContext();
        coverage.catalogueBacked = true;
        SecurityObservatoryController.ScannerFamilyStatusRow healthy = new SecurityObservatoryController.ScannerFamilyStatusRow();
        healthy.familyKey = 'permission_risk';
        healthy.evidenceState = SecurityScannerFamilyEvidenceService.STATE_OBSERVED;
        SecurityObservatoryController.ScannerFamilyStatusRow degraded = new SecurityObservatoryController.ScannerFamilyStatusRow();
        degraded.familyKey = 'data_exfiltration';
        degraded.evidenceState = SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE;
        degraded.safeReasonCode = 'source_unavailable';

        SecurityObservatoryController.SbsControlTraceabilityContext result = SecurityObservatoryDashboardReadService.buildSbsControlTraceability(
            null,
            'SCAN-000069',
            resolution,
            coverage,
            new List<SecurityObservatoryController.ScannerFamilyStatusRow>{
                healthy,
                degraded
            }
        );

        System.assertEquals(true, result.exportAvailable);
        System.assertEquals(1, result.partialEvidenceCount);
        System.assertEquals(0, result.needsReviewCount);
        System.assertEquals(1, result.unknownErrorCount);
        System.assertEquals(0, result.riskEvidenceCount);
        System.assertEquals(1, result.rows.size());
        System.assertEquals(
            'Unknown/Error',
            result.rows[0].presentationOutcome
        );
        System.assertEquals('Not assessed', result.rows[0].retainedOutcome);
        System.assertEquals(3, result.rows[0].retainedFindingCount);
        System.assertEquals(true, result.rows[0].degraded);
        System.assertEquals(
            new List<String>{ 'permission_risk', 'data_exfiltration' },
            result.rows[0].mappedFamilyKeys
        );
        System.assert(
            result.rows[0].degradedCause.contains('source_unavailable')
        );
        System.assertEquals(false, result.rows[0].supportsSupportingEvidence);
        System.assert(
            !result.rows[0]
                .limitation.contains(
                    'has not been reinterpreted using the current registry'
                ),
            'A current retained operational limitation must not be described as historical.'
        );
    }

    @IsTest
    static void retainedControlTraceabilityReconcilesHealthyM1ByUniqueControl() {
        SecuritySbsStampedResolverService.Resolution resolution = new SecuritySbsStampedResolverService.Resolution();
        resolution.registryKey = 'SBS_V0_4_0_M1';
        resolution.registryVersionLabel = 'v0.4.0';
        resolution.mappingRevision = 1;
        resolution.controls = new List<SecuritySbsStampedResolverService.ControlDescriptor>();
        resolution.outcomesByMetricKey = new Map<String, SecuritySbsStampedResolverService.OutcomeDescriptor>();

        addTraceabilityControl(
            resolution,
            'SBS-ACS-004',
            'Partial Evidence',
            new List<String>{ 'permission_risk', 'data_exfiltration' },
            4
        );
        addTraceabilityControl(
            resolution,
            'SBS-ACS-008',
            'Partial Evidence',
            new List<String>{ 'api_access', 'permission_risk' },
            2
        );
        for (Integer index = 2; index < 7; index++) {
            addTraceabilityControl(
                resolution,
                'SBS-RISK-' + index,
                'Partial Evidence',
                new List<String>{ 'api_access' },
                1
            );
        }
        addTraceabilityControl(
            resolution,
            'SBS-CPORTAL-002',
            'Partial Evidence',
            new List<String>{ 'site_exposure' },
            0
        );
        addTraceabilityControl(
            resolution,
            'SBS-INT-003',
            'Partial Evidence',
            new List<String>{ 'named_credentials' },
            0
        );
        addTraceabilityControl(
            resolution,
            'SBS-OAUTH-001',
            'Partial Evidence',
            new List<String>{ 'oauth_tokens' },
            0
        );
        resolution.outcomesByMetricKey.get('SBS-CPORTAL-002')
            .outcomeStatus = 'No risk evidence surfaced';
        resolution.outcomesByMetricKey.get('SBS-INT-003')
            .outcomeStatus = 'No risk evidence surfaced';
        resolution.outcomesByMetricKey.get('SBS-OAUTH-001')
            .outcomeStatus = 'No risk evidence surfaced';
        for (Integer index = 0; index < 17; index++) {
            addTraceabilityControl(
                resolution,
                'SBS-MANUAL-' + index,
                'Manual Required',
                new List<String>(),
                0
            );
        }
        for (Integer index = 0; index < 18; index++) {
            addTraceabilityControl(
                resolution,
                'SBS-NOT-COVERED-' + index,
                'Not Covered',
                new List<String>(),
                0
            );
        }

        List<SecurityObservatoryController.ScannerFamilyStatusRow> familyStatuses = new List<SecurityObservatoryController.ScannerFamilyStatusRow>();
        for (
            String familyKey : new List<String>{
                'permission_risk',
                'data_exfiltration',
                'api_access',
                'site_exposure',
                'named_credentials',
                'oauth_tokens'
            }
        ) {
            SecurityObservatoryController.ScannerFamilyStatusRow status = new SecurityObservatoryController.ScannerFamilyStatusRow();
            status.familyKey = familyKey;
            status.evidenceState = familyKey == 'site_exposure'
                ? SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED
                : SecurityScannerFamilyEvidenceService.STATE_OBSERVED;
            familyStatuses.add(status);
        }
        SecurityObservatoryController.SbsStampedCoverageContext coverage = new SecurityObservatoryController.SbsStampedCoverageContext();
        coverage.catalogueBacked = true;

        SecurityObservatoryController.SbsControlTraceabilityContext result = SecurityObservatoryDashboardReadService.buildSbsControlTraceability(
            null,
            'SCAN-000146',
            resolution,
            coverage,
            familyStatuses
        );

        System.assertEquals(45, result.retainedControlCount);
        System.assertEquals(10, result.partialEvidenceCount);
        System.assertEquals(7, result.riskEvidenceCount);
        System.assertEquals(3, result.noRiskEvidenceCount);
        System.assertEquals(0, result.unknownErrorCount);
        System.assertEquals(0, result.notAssessedCount);
        System.assertEquals(0, result.needsReviewCount);
        System.assertEquals(
            result.partialEvidenceCount,
            result.riskEvidenceCount +
                result.noRiskEvidenceCount +
                result.unknownErrorCount +
                result.notAssessedCount +
                result.needsReviewCount
        );

        Integer notAssessedCount = 0;
        Map<String, SecurityObservatoryController.SbsControlTraceabilityRow> rowsByKey = new Map<String, SecurityObservatoryController.SbsControlTraceabilityRow>();
        for (
            SecurityObservatoryController.SbsControlTraceabilityRow row : result.rows
        ) {
            rowsByKey.put(row.controlKey, row);
            if (row.presentationOutcome == 'Not assessed') {
                notAssessedCount++;
            }
            System.assert(
                String.isBlank(row.limitation) ||
                !row.limitation.contains(
                    'has not been reinterpreted using the current registry'
                ),
                'A current matching M1 row must not receive historical wording.'
            );
        }
        System.assertEquals(35, notAssessedCount);
        System.assertEquals(
            'No risk evidence surfaced',
            rowsByKey.get('SBS-CPORTAL-002').presentationOutcome
        );
        System.assertEquals(
            'No risk evidence surfaced',
            rowsByKey.get('SBS-INT-003').presentationOutcome
        );
        System.assertEquals(
            'No risk evidence surfaced',
            rowsByKey.get('SBS-OAUTH-001').presentationOutcome
        );
        System.assertEquals(
            new List<String>{ 'permission_risk', 'data_exfiltration' },
            rowsByKey.get('SBS-ACS-004').mappedFamilyKeys
        );
        System.assertEquals(
            new List<String>{ 'api_access', 'permission_risk' },
            rowsByKey.get('SBS-ACS-008').mappedFamilyKeys
        );

        resolution.registryKey = 'SBS_V0_3_0_M1';
        resolution.registryVersionLabel = 'v0.3.0';
        SecurityObservatoryController.SbsControlTraceabilityContext olderResult = SecurityObservatoryDashboardReadService.buildSbsControlTraceability(
            null,
            'SCAN-000145',
            resolution,
            coverage,
            familyStatuses
        );
        System.assertEquals(7, olderResult.riskEvidenceCount);
        System.assertEquals(3, olderResult.noRiskEvidenceCount);
        System.assert(
            String.isBlank(olderResult.rows[0].limitation) ||
            !olderResult.rows[0]
                .limitation.contains(
                    'has not been reinterpreted using the current registry'
                ),
            'A valid older retained registry must keep its retained truth without current-registry reinterpretation.'
        );

        SecurityObservatoryController.SbsStampedCoverageContext unresolvedCoverage = new SecurityObservatoryController.SbsStampedCoverageContext();
        unresolvedCoverage.catalogueBacked = false;
        SecurityObservatoryController.SbsControlTraceabilityContext unresolvedResult = SecurityObservatoryDashboardReadService.buildSbsControlTraceability(
            null,
            'SCAN-PRE-CONTRACT',
            resolution,
            unresolvedCoverage,
            familyStatuses
        );
        System.assertEquals(10, unresolvedResult.needsReviewCount);
        System.assertEquals(
            'Needs review',
            unresolvedResult.rows[0].presentationOutcome
        );
        System.assert(
            unresolvedResult.rows[0]
                .limitation.contains(
                    'has not been reinterpreted using the current registry'
                ),
            'Pre-contract, missing-stamp, and mismatch states must retain the fail-closed historical limitation.'
        );
    }

    @IsTest
    static void retainedControlTraceabilityAuthoritativelyExposesSupportingEvidenceEligibility() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'dashsev'
        );
        System.runAs(adminUser) {
            Security_Scan__c scan = createScan(
                'TRACEABILITY-SUPPORTING-EVIDENCE'
            );
            insertDomainFinding(
                scan.Id,
                'api_access.supporting:eligible',
                'User',
                'User',
                'New',
                'High',
                75
            );
            insertDomainFinding(
                scan.Id,
                'external_endpoints.remote_site_review:eligible',
                'RemoteSiteSetting',
                'Integration',
                'New',
                'High',
                70
            );
            Security_Finding__c historicalFinding = insertDomainFinding(
                scan.Id,
                'permissionrisk.high:historical-null',
                'PermissionSet',
                'Permission Set',
                'New',
                'High',
                65
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Finding__c(
                    Id = historicalFinding.Id,
                    ScannerFamilyKey__c = null
                )
            );

            SecuritySbsStampedResolverService.Resolution resolution = new SecuritySbsStampedResolverService.Resolution();
            resolution.registryKey = 'supporting-evidence-m1';
            resolution.registryVersionLabel = 'v0.4.0';
            resolution.mappingRevision = 1;
            resolution.controls = new List<SecuritySbsStampedResolverService.ControlDescriptor>();
            resolution.outcomesByMetricKey = new Map<String, SecuritySbsStampedResolverService.OutcomeDescriptor>();
            addTraceabilityControl(
                resolution,
                'AUTOMATED-ELIGIBLE',
                'Automated',
                new List<String>{ 'api_access' },
                1
            );
            addTraceabilityControl(
                resolution,
                'PARTIAL-ELIGIBLE',
                'Partial Evidence',
                new List<String>{ 'api_access' },
                1
            );
            addTraceabilityControl(
                resolution,
                'EXTENDED-ELIGIBLE',
                'Extended Check',
                new List<String>{ 'api_access' },
                1
            );
            addTraceabilityControl(
                resolution,
                'MANUAL-INELIGIBLE',
                'Manual Required',
                new List<String>{ 'api_access' },
                1
            );
            addTraceabilityControl(
                resolution,
                'NOT-COVERED-INELIGIBLE',
                'Not Covered',
                new List<String>{ 'api_access' },
                1
            );
            addTraceabilityControl(
                resolution,
                'ZERO-FINDINGS-INELIGIBLE',
                'Partial Evidence',
                new List<String>{ 'api_access' },
                0
            );
            addTraceabilityControl(
                resolution,
                'NO-FAMILIES-INELIGIBLE',
                'Partial Evidence',
                new List<String>(),
                1
            );
            addTraceabilityControl(
                resolution,
                'NO-PERSISTED-ATTRIBUTION-INELIGIBLE',
                'Partial Evidence',
                new List<String>{ 'connected_apps' },
                1
            );
            addTraceabilityControl(
                resolution,
                'HISTORICAL-NULL-ATTRIBUTION-INELIGIBLE',
                'Partial Evidence',
                new List<String>{ 'permission_risk' },
                1
            );
            addTraceabilityControl(
                resolution,
                'MULTI-FAMILY-ELIGIBLE',
                'Partial Evidence',
                new List<String>{ 'connected_apps', 'external_endpoints' },
                1
            );

            SecurityObservatoryController.SbsStampedCoverageContext coverage = new SecurityObservatoryController.SbsStampedCoverageContext();
            coverage.catalogueBacked = true;

            Test.startTest();
            SecurityObservatoryController.SbsControlTraceabilityContext result = SecurityObservatoryDashboardReadService.buildSbsControlTraceability(
                scan.Id,
                scan.Name,
                resolution,
                coverage,
                new List<SecurityObservatoryController.ScannerFamilyStatusRow>()
            );
            Test.stopTest();

            Map<String, SecurityObservatoryController.SbsControlTraceabilityRow> rowsByControlKey = new Map<String, SecurityObservatoryController.SbsControlTraceabilityRow>();
            for (
                SecurityObservatoryController.SbsControlTraceabilityRow row : result.rows
            ) {
                rowsByControlKey.put(row.controlKey, row);
                System.assertNotEquals(
                    null,
                    row.supportsSupportingEvidence,
                    'The authoritative flag must never be null.'
                );
            }
            System.assertEquals(
                true,
                rowsByControlKey.get('AUTOMATED-ELIGIBLE')
                    .supportsSupportingEvidence
            );
            System.assertEquals(
                true,
                rowsByControlKey.get('PARTIAL-ELIGIBLE')
                    .supportsSupportingEvidence
            );
            System.assertEquals(
                true,
                rowsByControlKey.get('EXTENDED-ELIGIBLE')
                    .supportsSupportingEvidence
            );
            System.assertEquals(
                false,
                rowsByControlKey.get('MANUAL-INELIGIBLE')
                    .supportsSupportingEvidence
            );
            System.assertEquals(
                false,
                rowsByControlKey.get('NOT-COVERED-INELIGIBLE')
                    .supportsSupportingEvidence
            );
            System.assertEquals(
                false,
                rowsByControlKey.get('ZERO-FINDINGS-INELIGIBLE')
                    .supportsSupportingEvidence
            );
            System.assertEquals(
                false,
                rowsByControlKey.get('NO-FAMILIES-INELIGIBLE')
                    .supportsSupportingEvidence
            );
            System.assertEquals(
                false,
                rowsByControlKey.get('NO-PERSISTED-ATTRIBUTION-INELIGIBLE')
                    .supportsSupportingEvidence
            );
            System.assertEquals(
                false,
                rowsByControlKey.get('HISTORICAL-NULL-ATTRIBUTION-INELIGIBLE')
                    .supportsSupportingEvidence
            );
            System.assertEquals(
                true,
                rowsByControlKey.get('MULTI-FAMILY-ELIGIBLE')
                    .supportsSupportingEvidence
            );

            SecurityObservatoryController.SbsStampedCoverageContext historicalCoverage = new SecurityObservatoryController.SbsStampedCoverageContext();
            historicalCoverage.catalogueBacked = false;
            SecurityObservatoryController.SbsControlTraceabilityContext historicalResult = SecurityObservatoryDashboardReadService.buildSbsControlTraceability(
                scan.Id,
                scan.Name,
                resolution,
                historicalCoverage,
                new List<SecurityObservatoryController.ScannerFamilyStatusRow>()
            );
            for (
                SecurityObservatoryController.SbsControlTraceabilityRow row : historicalResult.rows
            ) {
                System.assertEquals(
                    false,
                    row.supportsSupportingEvidence,
                    'Historical/pre-contract selected scans must fail closed.'
                );
            }

            String serialised = JSON.serialize(result);
            System.assert(
                serialised.contains('"supportsSupportingEvidence":true')
            );
            System.assert(
                serialised.contains('"supportsSupportingEvidence":false')
            );
            System.assert(!serialised.contains(String.valueOf(scan.Id)));
        }
    }

    private static void addTraceabilityControl(
        SecuritySbsStampedResolverService.Resolution resolution,
        String controlKey,
        String coverageType,
        List<String> familyKeys,
        Integer retainedFindingCount
    ) {
        SecuritySbsStampedResolverService.ControlDescriptor control = new SecuritySbsStampedResolverService.ControlDescriptor();
        control.controlKey = controlKey;
        control.controlTitle = 'Control ' + controlKey;
        control.domainLabel = 'Access Control';
        control.categoryLabel = 'Supporting Evidence';
        control.coverageStatus = coverageType;
        control.scannerFamilyKeys = familyKeys;
        resolution.controls.add(control);

        SecuritySbsStampedResolverService.OutcomeDescriptor outcome = new SecuritySbsStampedResolverService.OutcomeDescriptor();
        outcome.metricKey = controlKey;
        outcome.outcomeStatus = retainedFindingCount > 0
            ? 'Risk evidence'
            : 'No risk evidence surfaced';
        outcome.countValue = retainedFindingCount;
        outcome.control = control;
        resolution.outcomesByMetricKey.put(controlKey, outcome);
    }

    private static void assertNoForbiddenNativeCapabilityRegisterWording(
        List<SecurityNativeCapabilityRegisterService.CapabilityRow> rows
    ) {
        String flattened = flattenNativeCapabilityDisplayValues(rows);
        for (
            String forbiddenFragment : new List<String>{
                'compli' + 'ance score',
                'pa' + 'ss',
                'cl' + 'ean',
                'certifi' + 'ed',
                'certifi' + 'cation',
                'release ' + 'gate',
                'remedi' + 'ation',
                'enforce' + 'ment',
                'to' + 'ken',
                'se' + 'cret',
                'session ' + 'id',
                'certificate ' + 'body',
                'private ' + 'key',
                'raw ' + 'api',
                'stack ' + 'trace',
                'recordid',
                'rawxml',
                'uploadedpayload',
                'parserpayload'
            }
        ) {
            System.assertEquals(
                false,
                flattened.contains(forbiddenFragment.toLowerCase()),
                'Native capability register should not include forbidden wording.'
            );
        }
    }

    private static String flattenNativeCapabilityDisplayValues(
        List<SecurityNativeCapabilityRegisterService.CapabilityRow> rows
    ) {
        List<String> values = new List<String>();
        for (SecurityNativeCapabilityRegisterService.CapabilityRow row : rows) {
            values.add(row.capabilityKey);
            values.add(row.capabilityLabel);
            values.add(row.nativeSource);
            values.add(row.observatoryValue);
            values.add(row.evidenceSource);
            values.add(row.coverageType);
            values.add(row.postureState);
            values.add(row.verificationPath);
            values.add(row.limitation);
            values.add(row.sbsAlignmentType);
            values.add(row.extendedCheckReason);
        }

        List<String> nonNullValues = new List<String>();
        for (String value : values) {
            if (value != null) {
                nonNullValues.add(value);
            }
        }

        return String.join(nonNullValues, '|').toLowerCase();
    }

    private static void assertNoCurrentControlInventorySummary(
        SecurityObservatoryController.SbsControlInventorySummaryContext summary
    ) {
        System.assertNotEquals(null, summary);
        System.assertEquals(
            SecuritySbsRegistryInventoryService.STATUS_KEY_NO_CURRENT_REGISTRY,
            summary.statusKey
        );
        System.assertEquals(0, summary.controlCount);
        System.assertEquals(0, summary.returnedRowCount);
        assertZeroControlInventoryCoverageCounts(summary);
        assertNoForbiddenControlInventoryWording(JSON.serialize(summary));
    }

    private static void assertNoCurrentControlInventoryRows(
        SecurityObservatoryController.SbsControlInventoryRowsContext rows
    ) {
        assertEmptyControlInventoryRows(
            rows,
            SecuritySbsRegistryInventoryService.STATUS_KEY_NO_CURRENT_REGISTRY
        );
    }

    private static void assertEmptyControlInventoryRows(
        SecurityObservatoryController.SbsControlInventoryRowsContext rows,
        String expectedStatusKey
    ) {
        System.assertNotEquals(null, rows);
        System.assertEquals(expectedStatusKey, rows.statusKey);
        System.assertEquals(0, rows.controlCount);
        System.assertEquals(0, rows.returnedRowCount);
        System.assertEquals(100, rows.rowLimit);
        System.assertEquals(false, rows.truncated);
        System.assertNotEquals(null, rows.rows);
        System.assertEquals(0, rows.rows.size());
        assertNoForbiddenControlInventoryRowFields(JSON.serialize(rows));
    }

    private static void assertZeroControlInventoryCoverageCounts(
        SecurityObservatoryController.SbsControlInventorySummaryContext summary
    ) {
        System.assertEquals(0, summary.automatedCount);
        System.assertEquals(0, summary.partialEvidenceCount);
        System.assertEquals(0, summary.manualRequiredCount);
        System.assertEquals(0, summary.notCoveredCount);
        System.assertEquals(0, summary.extendedCheckCount);
        System.assertEquals(0, summary.notEvaluatedCount);
    }

    private static void assertNoForbiddenMappingWording(
        String serializedValue
    ) {
        for (
            String forbidden : new List<String>{
                'SBS compliance',
                'Partial Compliance',
                'Pass',
                'compliant',
                'non-compliant',
                'certified',
                'certification',
                'release-gate pass',
                'full security posture',
                'production ready',
                'automatic remediation'
            }
        ) {
            System.assert(
                !serializedValue.contains(forbidden),
                'Mapping DTO should not include forbidden wording: ' + forbidden
            );
        }

        System.assert(
            !Pattern.compile('(?i)(^|[^a-z])clean([^a-z]|$)')
                .matcher(serializedValue)
                .find(),
            'Mapping DTO should not include a standalone clean claim.'
        );
    }

    private static void assertNoForbiddenStampedCoverageWording(
        String serializedValue
    ) {
        for (
            String forbidden : new List<String>{
                'Compliance',
                'Compliant',
                'Pass',
                'Passed',
                'Clean',
                'Satisfied',
                'Secure',
                'Secured',
                'score',
                '%',
                'release gate',
                'release-gate',
                'automatic remediation',
                'access token',
                'refresh token',
                'session ID',
                'certificate body',
                'private key',
                'raw XML',
                'stackTrace',
                'Exception',
                'Security_SBS_Registry__c',
                'Security_SBS_Control__c'
            }
        ) {
            System.assert(
                !serializedValue.contains(forbidden),
                'Stamped coverage DTO should not include forbidden wording: ' +
                forbidden
            );
        }
    }

    private static void assertNoForbiddenControlInventoryWording(
        String serializedValue
    ) {
        for (
            String forbidden : new List<String>{
                'compliance',
                'Pass',
                'Clean',
                'certified',
                'certification',
                'score',
                'remediation',
                'release gate',
                'release-gate',
                'full security posture',
                'recordId',
                'rawXml',
                'session ID',
                'access token',
                'certificate body'
            }
        ) {
            System.assert(
                !serializedValue.contains(forbidden),
                'Control inventory DTO should not include forbidden wording: ' +
                forbidden
            );
        }
    }

    private static void assertNoForbiddenControlInventoryRowFields(
        String serializedValue
    ) {
        assertNoForbiddenControlInventoryWording(serializedValue);
        for (
            String forbidden : new List<String>{
                'Security_SBS_Control__c',
                'Security_SBS_Registry__c',
                'Registry_Control_Key__c',
                'Registry__c',
                'rawXml',
                'uploadedPayload',
                'parserPayload',
                'stackTrace',
                'SELECT ',
                'FROM Security_SBS',
                'auth header',
                'private key'
            }
        ) {
            System.assert(
                !serializedValue.contains(forbidden),
                'Control inventory rows should not include forbidden field: ' +
                forbidden
            );
        }
    }

    @IsTest
    static void persistedLegacyDelegatedAdminMetricDetailAndFindingRemainReadable() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashvw'
        );
        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan(
                'LEGACY-DELEGATED-ADMIN-EVIDENCE'
            );
            insertMetric(
                scan.Id,
                'delegated_admin.group_count',
                'Delegated Admin Groups',
                1
            );
            Security_Scan_Detail__c legacyDetail = new Security_Scan_Detail__c();
            legacyDetail.SecurityScan__c = scan.Id;
            legacyDetail.Section__c = 'Identity';
            legacyDetail.DetailKey__c = 'legacy-delegated-admin-group';
            legacyDetail.MetricKey__c = 'delegated_admin.group_count';
            legacyDetail.DetailType__c = 'Delegated Admin Group';
            legacyDetail.SubjectName__c = 'Legacy delegated group';
            legacyDetail.SourceObjectApiName__c = 'DelegatedGroup';
            legacyDetail.Status__c = 'Active';
            legacyDetail.Evidence__c = 'Sanitised historical group evidence.';
            legacyDetail.SensitiveDataRedacted__c = true;
            legacyDetail.RetainUntil__c = Date.today().addDays(365);
            Database.insert(legacyDetail, AccessLevel.SYSTEM_MODE);

            Security_Finding__c legacyFinding = insertDomainFinding(
                scan.Id,
                'delegated_admin.inactive_member:legacy',
                'DelegatedGroup',
                'Permission Set',
                'New',
                'High',
                9
            );
            legacyFinding.ScannerFamilyKey__c = 'delegated_admin';
            Database.update(legacyFinding, AccessLevel.SYSTEM_MODE);

            Test.startTest();
            SecurityObservatoryController.DashboardResponse dashboard = getLatestDashboardAsViewer(
                false,
                true,
                false,
                false,
                null
            );
            SecurityObservatoryController.PagedScanDetailResponse detailPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'delegated_admin.group_count',
                null,
                null,
                25
            );
            Test.stopTest();

            System.assertEquals(scan.Id, dashboard.latestScan.scanId);
            Boolean legacyMetricReadable = false;
            for (
                SecurityObservatoryController.MetricRow metric : dashboard.metrics
            ) {
                if (
                    metric.metricKey == 'delegated_admin.group_count' &&
                    metric.numberValue == 1
                ) {
                    legacyMetricReadable = true;
                }
            }
            System.assert(
                legacyMetricReadable,
                'Persisted legacy Delegated Admin metrics remain readable.'
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND MetricKey__c = 'delegated_admin.group_count'
                    WITH USER_MODE
                ]
            );
            System.assertEquals('available', detailPage.availabilityState);
            System.assertEquals(1, detailPage.rows.size());
            System.assertEquals(
                'Delegated Admin Group',
                detailPage.rows[0].detailType
            );
            System.assertNotEquals(
                null,
                findFinding(
                    dashboard.findings,
                    'delegated_admin.inactive_member:legacy'
                ),
                'Persisted legacy Delegated Admin findings remain readable.'
            );
        }
    }

    private static void assertNoSensitiveInventoryFragments(
        String serializedValue
    ) {
        String lowerValue = String.valueOf(serializedValue).toLowerCase();
        for (
            String forbidden : new List<String>{
                'access_' + 'token',
                'refresh_' + 'token',
                'session_' + 'id',
                'client_' + 'secret',
                'certificate ' + 'body',
                'raw ' + 'ip',
                'token-value',
                'refresh-value',
                'session-value',
                'secret-value'
            }
        ) {
            System.assert(
                !lowerValue.contains(forbidden.toLowerCase()),
                'Dashboard inventory DTO should not expose sensitive fragment: ' +
                forbidden
            );
        }
        System.assert(!serializedValue.contains(buildRawIpv4ForTest()));
    }

    private static String buildRawIpv4ForTest() {
        return SecurityIpTestInputs.IPV4;
    }
}
