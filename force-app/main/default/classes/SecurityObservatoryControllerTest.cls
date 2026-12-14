@IsTest
private class SecurityObservatoryControllerTest {
    @IsTest
    static void scanObservationIsFreshBoundedAndMatchesRequestedScan() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser(
            'pollview'
        );
        System.runAs(viewer) {
            Security_Scan__c previous = createScan('POLL-PREVIOUS');
            Security_Scan__c current = createScan('POLL-CURRENT');
            Test.setCreatedDate(previous.Id, System.now().addMinutes(-10));
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Scan__c(Id = current.Id, ScanStatus__c = 'Queued')
            );
            Test.startTest();
            Integer queries = Limits.getQueries();
            Integer dml = Limits.getDmlStatements();
            SecurityObservatoryController.ScanSummary queued = SecurityObservatoryController.getScanObservation(
                null
            );
            System.assertEquals(current.Id, queued.scanId);
            System.assertEquals('Queued', queued.scanStatus);
            System.assertEquals(1, Limits.getQueries() - queries);
            System.assertEquals(dml, Limits.getDmlStatements());
            System.assertEquals(null, queued.summary);
            System.assertEquals(
                previous.Id,
                SecurityObservatoryController.getScanObservation(previous.Id)
                    .scanId
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Scan__c(Id = current.Id, ScanStatus__c = 'Running')
            );
            System.assertEquals(
                'Running',
                SecurityObservatoryController.getScanObservation(current.Id)
                    .scanStatus
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Scan__c(
                    Id = current.Id,
                    ScanStatus__c = 'Completed'
                )
            );
            System.assertEquals(
                'Completed',
                SecurityObservatoryController.getScanObservation(current.Id)
                    .scanStatus
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Scan__c(Id = current.Id, ScanStatus__c = 'Failed')
            );
            System.assertEquals(
                'Failed',
                SecurityObservatoryController.getScanObservation(current.Id)
                    .scanStatus
            );
            Test.stopTest();
        }
    }

    @IsTest
    static void scanObservationHandlesEmptyAndRejectsInvalidReference() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser(
            'pollempty'
        );
        System.runAs(viewer) {
            System.assertEquals(
                null,
                SecurityObservatoryController.getScanObservation(null)
            );
            Boolean rejected = false;
            try {
                SecurityObservatoryController.getScanObservation(
                    UserInfo.getUserId()
                );
            } catch (AuraHandledException expected) {
                rejected = true;
            }
            System.assert(rejected, 'Non-scan IDs must be rejected.');
        }
    }

    @IsTest
    static void scanObservationEnforcesReadAccess() {
        User unassigned = SecurityObservatoryTestAccess.createStandardUser(
            'pollnone'
        );
        System.runAs(unassigned) {
            Boolean rejected = false;
            try {
                SecurityObservatoryController.getScanObservation(null);
            } catch (AuraHandledException expected) {
                rejected = true;
            }
            System.assert(
                rejected,
                'User-mode object and field access must be enforced.'
            );
        }
    }

    @IsTest
    static void sbsControlEvidenceEndpointFailsClosedForInvalidRequest() {
        Test.startTest();
        SecurityObservatoryController.SbsControlEvidenceContext result = SecurityObservatoryController.getSbsControlEvidence(
            null,
            'SBS-ACS-004'
        );
        Test.stopTest();

        System.assertEquals(null, result.controlKey);
        System.assertEquals('Unavailable', result.evidenceState);
        System.assertEquals(0, result.findingRows.size());
        System.assertEquals(0, result.detailRows.size());
        System.assertEquals(0, result.unlinkedDetailRows.size());
        System.assertEquals(null, result.sourceDetailLimit);
        System.assertEquals(null, result.affectedItemCount);
        System.assert(!result.limitation.toLowerCase().contains('exception'));
    }

    @IsTest
    static void getLatestDashboardReturnsLatestScanMetricsFindingsAndInventoryRows() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c oldScan = createScan('SEC-OLD');
            Security_Scan__c latestScan = createScan('SEC-LATEST');
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Scan__c(
                    Id = latestScan.Id,
                    RetentionCleanupState__c = 'Complete'
                )
            );

            Test.setCreatedDate(oldScan.Id, System.now().addMinutes(-10));
            Test.setCreatedDate(latestScan.Id, System.now().addMinutes(-1));

            Security_Asset__c assetRecord = createAsset();
            createAssetSource(assetRecord.Id);
            createAssetUsage(latestScan.Id, assetRecord.Id);
            createRequiredRole(assetRecord.Id);

            insertMetric(
                latestScan.Id,
                'Users',
                'users.total_count',
                'Total Users',
                10,
                'Info',
                10
            );
            insertMetric(
                latestScan.Id,
                'OAuth',
                'oauth.active_token_count',
                'Active OAuth Tokens',
                2,
                'Info',
                20
            );
            insertMetric(
                latestScan.Id,
                'Overview',
                'healthcheck.score',
                'Health Check Score',
                91,
                'None',
                30
            );
            Security_Finding__c finding = insertFinding(latestScan.Id);
            createScanDetail(
                latestScan.Id,
                finding.FindingKey__c,
                'Failed Login User'
            );
            createScanDetail(latestScan.Id, null, 'Metric Detail Only');

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer();
            Test.stopTest();

            System.assertNotEquals(null, response.latestScan);
            System.assertNotEquals(null, response.setupReadiness);
            System.assertEquals(latestScan.Id, response.latestScan.scanId);
            System.assertEquals(
                'SEC-LATEST',
                response.latestScan.correlationId
            );
            System.assertEquals(
                'Complete',
                response.latestScan.retentionCleanupState
            );
            System.assertEquals(3, response.metrics.size());
            System.assertEquals(1, response.findings.size());
            System.assertEquals(0, response.assets.size());
            System.assertEquals(1, response.assetSources.size());
            System.assertEquals(
                'Connected App',
                response.assetSources[0].sourceType
            );
            System.assertEquals(
                'ConnectedApplication',
                response.assetSources[0].sourceObjectApiName
            );
            System.assertEquals(1, response.assetUsages.size());
            System.assertEquals(
                false,
                response.hasRetainedInactiveOauthUsageSummaryRows
            );
            System.assertEquals(0, response.requiredRoles.size());
            System.assertEquals(0, response.details.size());
            System.assertNotEquals(null, response.healthCheckStatus);
            System.assertNotEquals(null, response.sbsRegistryStatus);
            System.assertEquals(
                SecuritySbsMappingService.REGISTRY_STATUS_KEY_STATIC_FALLBACK,
                response.sbsRegistryStatus.statusKey
            );
            System.assertNotEquals(null, response.sbsControlInventorySummary);
            System.assertEquals(
                SecuritySbsRegistryInventoryService.STATUS_KEY_NO_CURRENT_REGISTRY,
                response.sbsControlInventorySummary.statusKey
            );
            System.assertNotEquals(null, response.sbsControlInventoryRows);
            System.assertEquals(
                SecuritySbsRegistryInventoryService.STATUS_KEY_NO_CURRENT_REGISTRY,
                response.sbsControlInventoryRows.statusKey
            );
            System.assertEquals(100, response.sbsControlInventoryRows.rowLimit);
            System.assertEquals(
                0,
                response.sbsControlInventoryRows.rows.size()
            );
            System.assert(
                JSON.serialize(response).contains('"sbsControlInventoryRows"')
            );
            System.assertNotEquals(null, response.nativeCapabilityRegisterRows);
            System.assertEquals(
                SecurityNativeCapabilityRegisterService.getCapabilities()
                    .size(),
                response.nativeCapabilityRegisterRows.size()
            );
            System.assert(
                JSON.serialize(response)
                    .contains('"nativeCapabilityRegisterRows"')
            );
            System.assertEquals(
                'Available',
                response.healthCheckStatus.classification
            );
            System.assertEquals(
                'Available',
                response.healthCheckStatus.stateLabel
            );
            System.assertEquals(
                'Ready',
                response.healthCheckStatus.detailLabel
            );
            System.assertEquals(
                false,
                response.healthCheckStatus.warnBeforeScan
            );
            System.assertEquals(
                'System Administrator has no recent login',
                response.findings[0].title
            );
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                response.findings[0].evidenceType
            );
            System.assertEquals(0, response.findings[0].details.size());
        }
    }

    @IsTest
    static void getDashboardByScanIdReturnsHealthCheckAuthRequiredStatus() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-HEALTH-AUTH-REQUIRED');
            insertHealthCheckAvailabilityFinding(scan.Id);
            insertHealthCheckAvailabilityDetail(scan.Id, 'Auth required');

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id
            );
            Test.stopTest();

            System.assertNotEquals(null, response.setupReadiness);
            System.assertNotEquals(null, response.healthCheckStatus);
            System.assertEquals(
                'PrincipalUnauthenticated',
                response.healthCheckStatus.classification
            );
            System.assertEquals(
                'Unavailable',
                response.healthCheckStatus.stateLabel
            );
            System.assertEquals(
                'Auth required',
                response.healthCheckStatus.detailLabel
            );
            System.assertEquals(
                true,
                response.healthCheckStatus.warnBeforeScan
            );
            System.assert(
                response.healthCheckStatus.message.contains(
                    'Re-authenticate the External Credential principal'
                )
            );
        }
    }

    @IsTest
    static void getDashboardByScanIdReturnsHealthCheckNamedCredentialMissingStatus() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-HEALTH-NAMED-CREDENTIAL');
            insertCustomHealthCheckAvailabilityFinding(
                scan.Id,
                'Health Check self-callout setup is incomplete',
                'Health Check visibility requires review. Classification=NamedCredentialMissing. Secrets, tokens, session identifiers, raw headers and authentication values are not stored.',
                null
            );
            insertCustomHealthCheckAvailabilityDetail(
                scan.Id,
                null,
                'Health Check visibility requires review. Classification=NamedCredentialMissing. Secrets, tokens, session identifiers, raw headers and authentication values are not stored.',
                null
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id
            );
            Test.stopTest();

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
            System.assert(
                response.healthCheckStatus.message.contains(
                    'not configured or not visible'
                )
            );
        }
    }

    @IsTest
    static void getDashboardByScanIdReturnsHealthCheckForbiddenStatus() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-HEALTH-FORBIDDEN');
            insertCustomHealthCheckAvailabilityFinding(
                scan.Id,
                'Health Check principal access requires review',
                'Health Check visibility requires review. Classification=ForbiddenOrInsufficientAccess. Secrets, tokens, session identifiers, raw headers and authentication values are not stored.',
                null
            );
            insertCustomHealthCheckAvailabilityDetail(
                scan.Id,
                null,
                'Health Check visibility requires review. Classification=ForbiddenOrInsufficientAccess. Secrets, tokens, session identifiers, raw headers and authentication values are not stored.',
                null
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(
                'ForbiddenOrInsufficientAccess',
                response.healthCheckStatus.classification
            );
            System.assertEquals(
                'Permission review required',
                response.healthCheckStatus.detailLabel
            );
            System.assertEquals(
                true,
                response.healthCheckStatus.warnBeforeScan
            );
            System.assert(
                response.healthCheckStatus.message.contains(
                    'lacks the required access'
                )
            );
        }
    }

    @IsTest
    static void getDashboardByScanIdReturnsHealthCheckUnknownStatus() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-HEALTH-UNKNOWN');
            insertCustomHealthCheckAvailabilityFinding(
                scan.Id,
                'Health Check setup visibility is unconfirmed',
                'Health Check visibility requires review. Classification=Unknown. Secrets, tokens, session identifiers, raw headers and authentication values are not stored.',
                null
            );
            insertCustomHealthCheckAvailabilityDetail(
                scan.Id,
                null,
                'Health Check visibility requires review. Classification=Unknown. Secrets, tokens, session identifiers, raw headers and authentication values are not stored.',
                null
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(
                'Unknown',
                response.healthCheckStatus.classification
            );
            System.assertEquals(
                'Unknown',
                response.healthCheckStatus.stateLabel
            );
            System.assertEquals(
                'Setup visibility unconfirmed',
                response.healthCheckStatus.detailLabel
            );
            System.assertEquals(
                false,
                response.healthCheckStatus.warnBeforeScan
            );
            System.assert(
                response.healthCheckStatus.message.contains(
                    'pre-flight visibility is not yet confirmed safely'
                )
            );
        }
    }

    @IsTest
    static void getDashboardByScanIdReturnsHealthCheckUnavailableStatusWhenClassificationIsMissing() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-HEALTH-UNAVAILABLE');
            insertCustomHealthCheckAvailabilityFinding(
                scan.Id,
                'Health Check visibility requires review',
                'Health Check visibility requires review. Secrets, tokens, session identifiers, raw headers and authentication values are not stored.',
                null
            );
            insertCustomHealthCheckAvailabilityDetail(
                scan.Id,
                null,
                'Health Check visibility requires review. Secrets, tokens, session identifiers, raw headers and authentication values are not stored.',
                null
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(
                'Unavailable',
                response.healthCheckStatus.classification
            );
            System.assertEquals(
                'Review required',
                response.healthCheckStatus.detailLabel
            );
            System.assertEquals(
                true,
                response.healthCheckStatus.warnBeforeScan
            );
            System.assert(
                response.healthCheckStatus.message.contains(
                    'could not be inspected safely'
                )
            );
        }
    }

    @IsTest
    static void getDashboardByScanIdReturnsDefaultDeferredHealthCheckStatusWhenNoSnapshotExists() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-HEALTH-DEFERRED-DEFAULT');

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(null, response.healthCheckStatus);
        }
    }

    @IsTest
    static void getDashboardByScanIdUsesDeferredHealthCheckPreflightSeamWhenProvided() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-HEALTH-PREFLIGHT-SEAM');
            SecurityObservatoryController.HealthCheckStatus preflightStatus = new SecurityObservatoryController.HealthCheckStatus();
            preflightStatus.classification = 'NamedCredentialMissing';
            preflightStatus.stateLabel = 'Unavailable';
            preflightStatus.detailLabel = 'Setup required';
            preflightStatus.message = 'Security_Observatory_Self is not configured or not visible for a safe pre-flight check.';
            preflightStatus.warnBeforeScan = true;
            SecurityObservatoryController.testSelfCalloutPreflightStatus = preflightStatus;

            try {
                Test.startTest();
                SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                    scan.Id
                );
                Test.stopTest();

                System.assertNotEquals(null, response.healthCheckStatus);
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
            } finally {
                SecurityObservatoryController.testSelfCalloutPreflightStatus = null;
            }
        }
    }

    @IsTest
    static void dashboardReportsRetainedInactiveOauthUsageSummaryAvailability() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-INACTIVE-OAUTH-USAGE');
            Security_Asset__c assetRecord = createAsset();
            createAssetUsage(scan.Id, assetRecord.Id);

            Security_Asset_Usage__c retainedUsage = [
                SELECT Id, UserActive__c
                FROM Security_Asset_Usage__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];
            retainedUsage.UserActive__c = false;
            Database.update(retainedUsage, AccessLevel.SYSTEM_MODE);

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(1, response.assetUsages.size());
            System.assertEquals(
                true,
                response.hasRetainedInactiveOauthUsageSummaryRows
            );
        }
    }

    @IsTest
    static void dashboardReportsRetainedFrozenActiveOauthUsageSummaryAvailability() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );
        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-FROZEN-OAUTH-USAGE');
            Security_Asset__c assetRecord = createAsset();
            createAssetUsage(scan.Id, assetRecord.Id);
            Security_Asset_Usage__c retainedUsage = [
                SELECT Id, UserActive__c, UserFrozen__c
                FROM Security_Asset_Usage__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];
            retainedUsage.UserActive__c = true;
            retainedUsage.UserFrozen__c = true;
            Database.update(retainedUsage, AccessLevel.SYSTEM_MODE);

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(1, response.assetUsages.size());
            System.assertEquals(
                true,
                response.hasRetainedInactiveOauthUsageSummaryRows
            );
            System.assertEquals(true, response.assetUsages[0].userActive);
            System.assertEquals(true, response.assetUsages[0].userFrozen);
        }
    }

    @IsTest
    static void getDashboardByScanIdReturnsRequestedScan() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-BY-ID');
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Scan__c(
                    Id = scan.Id,
                    RetentionCleanupState__c = 'Deferred'
                )
            );
            insertMetric(
                scan.Id,
                'Connected Apps',
                'connected_apps.total_count',
                'Connected Apps',
                91,
                'None',
                10
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id
            );
            Test.stopTest();

            System.assertNotEquals(null, response.latestScan);
            System.assertEquals(scan.Id, response.latestScan.scanId);
            System.assertEquals(
                'Deferred',
                response.latestScan.retentionCleanupState
            );
            System.assertEquals(1, response.metrics.size());
            System.assertEquals(0, response.findings.size());
        }
    }

    @IsTest
    static void getDashboardByNullScanIdFallsBackToLatestDashboard() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c latestScan = createScan('SEC-NULL-ID');
            insertMetric(
                latestScan.Id,
                'Connected Apps',
                'connected_apps.total_count',
                'Connected Apps',
                1,
                'Info',
                10
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                null
            );
            Test.stopTest();

            System.assertNotEquals(null, response.latestScan);
            System.assertEquals(latestScan.Id, response.latestScan.scanId);
            System.assertEquals(1, response.metrics.size());
        }
    }

    @IsTest
    static void getDashboardStillWorksForOldScanWithNullSourceOrgLookup() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c oldShapeScan = createScan('SEC-OLD-NULL-SOURCE');
            Security_Scan__c oldShapeUpdate = [
                SELECT Source_Org__c
                FROM Security_Scan__c
                WHERE Id = :oldShapeScan.Id
                LIMIT 1
            ];
            oldShapeUpdate.put('Source_Org__c', null);
            Database.update(oldShapeUpdate, AccessLevel.SYSTEM_MODE);
            insertMetric(
                oldShapeScan.Id,
                'Connected Apps',
                'connected_apps.total_count',
                'Connected Apps',
                1,
                'Info',
                10
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                oldShapeScan.Id
            );
            Test.stopTest();

            System.assertNotEquals(null, response.latestScan);
            System.assertEquals(oldShapeScan.Id, response.latestScan.scanId);
            System.assertEquals(null, response.latestScan.sourceOrgRecordId);
            System.assertEquals(
                UserInfo.getOrganizationId(),
                response.latestScan.sourceOrgId
            );
            System.assertEquals('Test Org', response.latestScan.sourceOrgName);
            System.assertEquals(1, response.metrics.size());
        }
    }

    @IsTest
    static void getLatestEntitlementComparisonReturnsEmptyPreviewWhenNoCompletedLocalScanExists() {
        resetEntitlementTestOverrides();

        Test.startTest();
        SecurityEntitlementComparisonService.EntitlementComparisonResult result = getLatestEntitlementComparisonAsViewer();
        Test.stopTest();

        System.assertEquals(0, result.policyAssetCount);
        System.assert(result.warnings[0].contains('scanId is required.'));
    }

    @IsTest
    static void getAssetsForDashboardLoadsAssetsOnlyWhenExplicitlyCalled() {
        User financeReaderUser = SecurityObservatoryTestAccess.createFinanceReaderUser(
            'ctrlfin'
        );

        System.runAs(financeReaderUser) {
            Security_Scan__c scan = createScan('SEC-SOURCE-COUNT');
            Security_Asset__c assetRecord = createAsset();
            createAssetSource(
                assetRecord.Id,
                '0SO_TEST_A',
                'Test Connected App A'
            );
            createAssetSource(
                assetRecord.Id,
                '0SO_TEST_B',
                'Test Connected App B'
            );

            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = SecurityObservatoryController.getDashboardByScanId(
                scan.Id
            );
            List<SecurityObservatoryController.AssetRow> assets = SecurityObservatoryController.getAssetsForDashboard();
            Test.stopTest();

            System.assertEquals(0, response.assets.size());
            System.assertEquals(1, assets.size());
            System.assertEquals(null, assets[0].sourceCount);
            System.assertEquals('Paid', assets[0].payType);
            System.assertEquals('Example Vendor', assets[0].vendor);
            System.assertEquals(
                UserInfo.getUserId(),
                assets[0].businessOwnerId
            );
            System.assertEquals(
                UserInfo.getUserId(),
                assets[0].technicalOwnerId
            );
            System.assertEquals(
                Date.today().addDays(90),
                assets[0].renewalDate
            );
            System.assertEquals(
                Decimal.valueOf('25'),
                assets[0].purchasedLicenceCount
            );
            System.assertEquals(
                Decimal.valueOf('10'),
                assets[0].assignedLicenceCount
            );
            System.assertEquals('Per User', assets[0].licenceModel);
            System.assertEquals('Review', assets[0].usageHealth);
            System.assertEquals('Commercial review notes.', assets[0].notes);
            System.assertEquals(
                'Supports internal analytics review.',
                assets[0].purpose
            );
            System.assertEquals('In Review', assets[0].reviewStatus);
            System.assertEquals(
                Date.today().addDays(-7),
                assets[0].lastReviewedDate
            );
            System.assertNotEquals(null, assets[0].canEditCommercialDetails);
            System.assertNotEquals(null, assets[0].canEditGovernanceContext);
            System.assertNotEquals(null, assets[0].canEditPurpose);
            System.assertNotEquals(null, assets[0].canEditReviewStatus);
            System.assertNotEquals(null, assets[0].canEditLastReviewedDate);
        }
    }

    @IsTest
    static void getMetricDetailsReturnsOnlyRequestedMetricDetailsAndIsBounded() {
        Security_Scan__c scan = createScan('SEC-METRIC-DETAILS');
        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();

        for (Integer i = 0; i < 60; i++) {
            details.add(
                buildScanDetail(
                    scan.Id,
                    null,
                    'metric.requested',
                    'Requested Detail',
                    'requested-' + i
                )
            );
        }

        details.add(
            buildScanDetail(
                scan.Id,
                null,
                'metric.requested',
                'Needle Detail',
                'needle'
            )
        );
        details.add(
            buildScanDetail(
                scan.Id,
                null,
                'metric.other',
                'Other Detail',
                'other'
            )
        );
        SecurityObservatoryTestAccess.insertDetails(details);
        Test.startTest();
        SecurityObservatoryController.PagedScanDetailResponse cappedPage = getMetricDetailsPageAsViewer(
            scan.Id,
            'metric.requested',
            null,
            null,
            100
        );
        SecurityObservatoryController.PagedScanDetailResponse defaultPage = getMetricDetailsPageAsViewer(
            scan.Id,
            'metric.requested',
            null,
            null,
            null
        );
        SecurityObservatoryController.PagedScanDetailResponse secondPage = getMetricDetailsPageAsViewer(
            scan.Id,
            'metric.requested',
            null,
            cappedPage.nextCursor,
            25
        );
        SecurityObservatoryController.PagedScanDetailResponse searchPage = getMetricDetailsPageAsViewer(
            scan.Id,
            'metric.requested',
            'Needle',
            null,
            25
        );
        Test.stopTest();

        System.assertEquals(50, cappedPage.pageSize);
        System.assertEquals(50, cappedPage.rows.size());
        System.assertEquals(50, cappedPage.returnedCount);
        System.assertEquals(true, cappedPage.hasMore);
        System.assertNotEquals(null, cappedPage.nextCursor);
        System.assertEquals(25, defaultPage.pageSize);
        System.assertEquals(25, defaultPage.rows.size());
        System.assertNotEquals(
            cappedPage.rows[0].detailId,
            secondPage.rows[0].detailId
        );
        System.assertEquals(1, searchPage.rows.size());
        System.assertEquals('Needle Detail', searchPage.rows[0].detailType);

        for (
            SecurityObservatoryController.ScanDetailRow row : cappedPage.rows
        ) {
            System.assertEquals('metric.requested', row.metricKey);
            System.assertNotEquals('metric.other', row.metricKey);
        }
    }

    @IsTest
    static void licenceAssignmentControllerExposesSanitisedRetainedContract() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            String metricKey = 'package_licences.tracked_count';
            String family = SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE;
            String holdingId = '050000000000021AAA';
            Security_Scan__c scan = createScan(
                'SEC-CONTROLLER-LICENCE-ACTIONS'
            );
            Database.update(
                new Security_Scan__c(
                    Id = scan.Id,
                    EffectiveEvidenceLevel__c = 'Everything'
                ),
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan_Detail__c holdingDetail = buildScanDetail(
                scan.Id,
                null,
                metricKey,
                'Package Licence Holding',
                'controller-licence-holding'
            );
            holdingDetail.Section__c = 'Licences';
            holdingDetail.SubjectUser__c = null;
            holdingDetail.SubjectUsername__c = null;
            holdingDetail.SubjectName__c = 'Controller assignment holding';
            holdingDetail.UserActive__c = false;
            holdingDetail.ProfileName__c = null;
            holdingDetail.UserType__c = null;
            holdingDetail.SourceObjectApiName__c = 'PackageLicense';
            holdingDetail.SourceRecordId__c = holdingId;
            holdingDetail.SourceRecordName__c = 'Controller assignment holding';
            holdingDetail.Status__c = 'Active';
            holdingDetail.ApiType__c = family;
            Database.insert(holdingDetail, AccessLevel.SYSTEM_MODE);
            createControllerLicenceAssignmentSummaries(
                scan.Id,
                family,
                holdingId
            );
            createControllerLicenceAssignmentRow(scan.Id, family, holdingId);

            Boolean invalidHoldingRejected = false;

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse holdingPage = SecurityObservatoryController.getMetricDetailsPage(
                scan.Id,
                metricKey,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedLicenceAssignmentResponse assignmentPage = SecurityObservatoryController.getRetainedLicenceAssignmentsPage(
                scan.Id,
                family,
                holdingId,
                null,
                null,
                25
            );
            List<SecurityObservatoryController.AssetSourceRow> entitlementSources = SecurityObservatoryController.getEntitlementsAssetSourcesForDashboard();

            try {
                SecurityObservatoryController.getRetainedLicenceAssignmentsPage(
                    scan.Id,
                    family,
                    '050000000000099AAA',
                    null,
                    null,
                    25
                );
            } catch (AuraHandledException expectedException) {
                invalidHoldingRejected = true;
            }
            Test.stopTest();

            System.assertEquals(
                'Everything',
                holdingPage.effectiveEvidenceLevel
            );
            System.assertEquals(1, holdingPage.rows.size());
            System.assertEquals(
                'Complete',
                holdingPage.rows[0].assignmentCaptureStatus
            );
            System.assertEquals(1, holdingPage.rows[0].assignmentExpectedCount);
            System.assertEquals(1, holdingPage.rows[0].assignmentCapturedCount);
            System.assertEquals(false, holdingPage.rows[0].assignmentLegacy);
            System.assertEquals('Complete', assignmentPage.captureStatus);
            System.assertEquals(1, assignmentPage.expectedCount);
            System.assertEquals(1, assignmentPage.capturedCount);
            System.assertEquals(1, assignmentPage.totalCount);
            System.assertEquals(1, assignmentPage.rows.size());
            String serialisedAssignmentPage = JSON.serialize(assignmentPage);
            System.assertEquals(
                false,
                serialisedAssignmentPage.contains('assigneeUserId'),
                'The Aura response must not expose a raw assignee Salesforce ID property.'
            );
            System.assertEquals(
                false,
                serialisedAssignmentPage.contains(
                    String.valueOf(UserInfo.getUserId())
                ),
                'The retained assignee User ID must remain server-side only.'
            );
            System.assertEquals(
                '[redacted]',
                assignmentPage.rows[0].displayName
            );
            System.assertEquals(
                'controller.assignment@example.test',
                assignmentPage.rows[0].username
            );
            System.assertEquals('Active', assignmentPage.rows[0].activeState);
            System.assertEquals(
                0,
                entitlementSources.size(),
                'The #64 holdings response must not synthesize entitlement sources when none were retained.'
            );
            System.assertEquals(
                false,
                serialisedAssignmentPage.contains('unsafe-value')
            );
            System.assertEquals(true, invalidHoldingRejected);
        }
    }

    @IsTest
    static void getFindingDetailsReturnsOnlyRequestedFindingDetailsAndIsBounded() {
        Security_Scan__c scan = createScan('SEC-FINDING-DETAILS');
        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();

        for (Integer i = 0; i < 30; i++) {
            details.add(
                buildScanDetail(
                    scan.Id,
                    'finding-requested',
                    'metric.finding',
                    'Finding Detail',
                    'finding-' + i
                )
            );
        }

        details.add(
            buildScanDetail(
                scan.Id,
                'finding-other',
                'metric.finding',
                'Other Finding Detail',
                'finding-other'
            )
        );
        SecurityObservatoryTestAccess.insertDetails(details);
        Test.startTest();
        SecurityObservatoryController.PagedScanDetailResponse page = getFindingDetailsPageAsViewer(
            scan.Id,
            'finding-requested',
            null,
            null,
            25
        );
        Test.stopTest();

        System.assertEquals(25, page.rows.size());
        System.assertEquals(true, page.hasMore);
        System.assertNotEquals(null, page.nextCursor);

        for (SecurityObservatoryController.ScanDetailRow row : page.rows) {
            System.assertEquals('finding-requested', row.findingKey);
            System.assertNotEquals('finding-other', row.findingKey);
        }
    }

    @IsTest
    static void dashboardAndDetailPagesHandleNullEvidenceTypeOnOlderRows() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-NULL-EVIDENCE-TYPE');
            Security_Finding__c finding = insertFinding(scan.Id);
            createScanDetail(scan.Id, finding.FindingKey__c, 'Legacy Detail');

            Security_Finding__c legacyFinding = [
                SELECT Evidence_Type__c
                FROM Security_Finding__c
                WHERE Id = :finding.Id
                WITH USER_MODE
                LIMIT 1
            ];
            legacyFinding.Evidence_Type__c = null;
            Database.update(legacyFinding, AccessLevel.SYSTEM_MODE);
            Security_Scan_Detail__c legacyDetail = [
                SELECT Evidence_Type__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND FindingKey__c = :finding.FindingKey__c
                WITH USER_MODE
                LIMIT 1
            ];
            legacyDetail.Evidence_Type__c = null;
            Database.update(legacyDetail, AccessLevel.SYSTEM_MODE);
            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id
            );
            SecurityObservatoryController.PagedScanDetailResponse detailPage = getFindingDetailsPageAsViewer(
                scan.Id,
                finding.FindingKey__c,
                null,
                null,
                25
            );
            Test.stopTest();

            System.assertEquals(1, response.findings.size());
            System.assertEquals(null, response.findings[0].evidenceType);
            System.assertEquals(1, detailPage.rows.size());
            System.assertEquals(null, detailPage.rows[0].evidenceType);
        }
    }

    @IsTest
    static void pagedDetailsSuppressInactiveUsersExceptOAuthTokenEvidence() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-INACTIVE-FILTER');
            Security_Scan_Detail__c inactiveUserDetail = buildScanDetail(
                scan.Id,
                null,
                'users.inactive_count',
                'Inactive User',
                'inactive-user'
            );
            inactiveUserDetail.UserActive__c = false;
            inactiveUserDetail.SubjectName__c = 'Inactive User';
            inactiveUserDetail.SubjectUsername__c = 'inactive@example.test';

            Database.insert(inactiveUserDetail, AccessLevel.SYSTEM_MODE);
            Security_Asset__c oauthAsset = createAsset(
                'OAuth Detail Asset',
                'ConnectedApplication:0SO_OAUTH_DETAIL'
            );
            createAssetUsage(
                scan.Id,
                oauthAsset.Id,
                'inactive.oauth@example.test',
                'Demo Connected App'
            );
            Security_Asset_Usage__c retainedOAuthAuthorisation = [
                SELECT Id, UserActive__c, Evidence__c
                FROM Security_Asset_Usage__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                LIMIT 1
            ];
            retainedOAuthAuthorisation.UserActive__c = false;
            retainedOAuthAuthorisation.Evidence__c = 'OAuth authorisation observed. Token values are not stored.';
            Database.update(
                retainedOAuthAuthorisation,
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse inactiveUserPage = getMetricDetailsPageAsViewer(
                scan.Id,
                'users.inactive_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse inactiveOAuthPage = getMetricDetailsPageAsViewer(
                scan.Id,
                'oauth.active_token_count',
                null,
                null,
                25
            );
            Test.stopTest();

            System.assertEquals(0, inactiveUserPage.rows.size());
            System.assertEquals(1, inactiveOAuthPage.rows.size());
            System.assertEquals(
                'available',
                inactiveOAuthPage.availabilityState
            );
            System.assertEquals(
                'Observed OAuth Authorisation',
                inactiveOAuthPage.rows[0].detailType
            );
            System.assertEquals(
                'inactive.oauth@example.test',
                inactiveOAuthPage.rows[0].subjectUsername
            );
            System.assert(
                inactiveOAuthPage.rows[0]
                    .evidence.contains('Token values are not stored.')
            );
            System.assert(
                !inactiveOAuthPage.rows[0]
                    .evidence.toLowerCase()
                    .contains('access_token')
            );
        }
    }

    @IsTest
    static void assetLazyMethodsReturnRowsForSelectedAssetOnly() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-ASSET-LAZY');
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
                otherAsset.Id,
                'other@example.test',
                'Other Connected App'
            );
            Security_Scan__c otherScan = createScan('SEC-ASSET-LAZY-OTHER');
            createAssetUsage(
                otherScan.Id,
                assetRecord.Id,
                'other-scan@example.test',
                'Other Scan Connected App'
            );
            createRequiredRole(assetRecord.Id);
            createRequiredRole(otherAsset.Id, 'Other Role');

            Test.startTest();
            SecurityObservatoryController.PagedAssetSourceResponse assetSources = getAssetSourcesForAssetPageAsViewer(
                assetRecord.Id,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedAssetSourceResponse sourceSearch = getAssetSourcesForAssetPageAsViewer(
                assetRecord.Id,
                'Needle',
                null,
                25
            );
            SecurityObservatoryController.PagedAssetUsageResponse assetUsages = getAssetUsagesForAssetPageAsViewer(
                scan.Id,
                assetRecord.Id,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedAssetUsageResponse oauthUsages = getOAuthAssetUsagesPageAsViewer(
                scan.Id,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedRequiredRoleResponse requiredRoles = getRequiredRolesForAssetPageAsViewer(
                assetRecord.Id,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedAssetSourceResponse connectedAppSources = getAssetSourcesByTypePageAsViewer(
                'Connected App',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse connectedAppMetricFallback = getMetricDetailsPageAsViewer(
                scan.Id,
                'connected_apps.total_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse activeOAuthMetricFallback = getMetricDetailsPageAsViewer(
                scan.Id,
                'oauth.active_token_count',
                null,
                null,
                25
            );
            Test.stopTest();

            System.assertEquals(25, assetSources.rows.size());
            System.assertEquals(true, assetSources.hasMore);
            System.assertNotEquals(null, assetSources.nextCursor);
            System.assertEquals(1, sourceSearch.rows.size());
            System.assertEquals(
                'Needle Connected App',
                sourceSearch.rows[0].sourceRecordName
            );
            System.assertEquals(1, assetUsages.rows.size());
            System.assertEquals(2, oauthUsages.rows.size());
            System.assertEquals(1, requiredRoles.rows.size());
            System.assertEquals(25, connectedAppSources.rows.size());
            System.assertEquals(25, connectedAppMetricFallback.rows.size());
            System.assertEquals(
                'Connected App',
                connectedAppMetricFallback.rows[0].detailType
            );
            System.assertEquals(2, activeOAuthMetricFallback.rows.size());
            System.assertEquals(
                'available',
                activeOAuthMetricFallback.availabilityState
            );
            for (
                SecurityObservatoryController.ScanDetailRow row : activeOAuthMetricFallback.rows
            ) {
                System.assertEquals('OAuth usage summary', row.detailType);
                System.assertNotEquals(
                    'other-scan@example.test',
                    row.subjectUsername
                );
                System.assert(
                    !row.evidence.toLowerCase().contains('access_token')
                );
            }

            for (
                SecurityObservatoryController.AssetSourceRow row : assetSources.rows
            ) {
                System.assertEquals(assetRecord.Id, row.securityAssetId);
            }

            System.assertEquals(
                assetRecord.Id,
                assetUsages.rows[0].securityAssetId
            );
            System.assertEquals(
                assetRecord.Id,
                requiredRoles.rows[0].securityAssetId
            );
        }
    }

    @IsTest
    static void getLatestDashboardWithNoScanReturnsEmptyResponse() {
        Test.startTest();
        SecurityObservatoryController.DashboardResponse response = getLatestDashboardAsViewer();
        Test.stopTest();

        System.assertEquals(null, response.latestScan);
        System.assertEquals(0, response.metrics.size());
        System.assertEquals(0, response.findings.size());
        System.assertEquals(0, response.assets.size());
        System.assertEquals(0, response.assetSources.size());
        System.assertEquals(0, response.assetUsages.size());
        System.assertEquals(0, response.requiredRoles.size());
        System.assertEquals(0, response.details.size());
        System.assertNotEquals(null, response.setupReadiness);
        System.assertNotEquals(null, response.sbsControlInventorySummary);
        System.assertEquals(
            SecuritySbsRegistryInventoryService.STATUS_KEY_NO_CURRENT_REGISTRY,
            response.sbsControlInventorySummary.statusKey
        );
        System.assertNotEquals(null, response.sbsControlInventoryRows);
        System.assertEquals(
            SecuritySbsRegistryInventoryService.STATUS_KEY_NO_CURRENT_REGISTRY,
            response.sbsControlInventoryRows.statusKey
        );
        System.assertEquals(100, response.sbsControlInventoryRows.rowLimit);
        System.assertEquals(0, response.sbsControlInventoryRows.rows.size());
    }

    @IsTest
    static void getLatestDashboardReturnsCanRunScanFalseForViewer() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dashview'
        );
        SecurityObservatoryController.DashboardResponse response;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;

        try {
            SecurityToolingPreflightService.hasEverReachedReadyOverride = true;
            SecurityToolingPreflightService.setupMetadataGatewayInvocationCount = 0;
            System.runAs(viewerUser) {
                Test.startTest();
                response = SecurityObservatoryController.getLatestDashboard();
                Test.stopTest();
            }
        } finally {
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
        }

        System.assertEquals(false, response.canRunScan);
        System.assertNotEquals(null, response.setupReadiness);
        System.assertEquals(
            false,
            response.setupReadiness.canPerformSetupActions
        );
        System.assertEquals(false, response.setupReadiness.runScanAvailable);
        System.assertEquals(
            SecurityToolingPreflightService.SETUP_STATE_READY,
            response.setupReadiness.state,
            'Passive non-Admin readiness must use installation proof, not the current user principal assignment.'
        );
        System.assertEquals(
            'Managed by Security Observatory Admin',
            response.setupReadiness.packageComponentsStatus
        );
        System.assertEquals(
            'Managed by Security Observatory Admin',
            response.setupReadiness.endpointStatus
        );
        System.assertEquals(
            'Managed by Security Observatory Admin',
            response.setupReadiness.principalAccessStatus
        );
        System.assertEquals(
            'Not currently checked',
            response.setupReadiness.calloutEnableStatus,
            'Historical READY must not fabricate a current Enabled-for-Callouts result.'
        );
        System.assertEquals(
            'Not currently checked',
            response.setupReadiness.oauthAuthenticationStatus,
            'Historical READY must not fabricate current OAuth authentication.'
        );
        System.assertEquals(
            'Previously verified',
            response.setupReadiness.toolingConnectionStatus,
            'Historical READY is installation proof, not a live Tooling-health result.'
        );
        System.assertEquals(
            0,
            SecurityToolingPreflightService.setupMetadataGatewayInvocationCount,
            'Passive non-Admin dashboard reads must not inspect credential metadata.'
        );
    }

    @IsTest
    static void getLatestDashboardReturnsCanRunScanTrueForStandaloneAdmin() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'dashscan'
        );
        SecurityObservatoryController.DashboardResponse response;

        System.runAs(adminUser) {
            Test.startTest();
            response = SecurityObservatoryController.getLatestDashboard();
            Test.stopTest();
        }

        System.assertEquals(true, response.canRunScan);
        System.assertNotEquals(null, response.setupReadiness);
        System.assertEquals(
            true,
            response.setupReadiness.canPerformSetupActions
        );
        System.assertEquals(
            false,
            response.setupReadiness.runScanAvailable,
            'The existing canRunScan value remains authorisation-only while first-run availability is separate.'
        );
    }

    @IsTest
    static void getLatestDashboardReturnsCanViewAdminConfigurationTrueForAdminUser() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'dashadmin'
        );
        SecurityObservatoryController.DashboardResponse response;

        System.runAs(adminUser) {
            System.assertEquals(
                true,
                FeatureManagement.checkPermission(
                    'Security_Observatory_Admin_Access'
                ),
                'The packaged Admin permission set must grant Admin Access.'
            );
            Test.startTest();
            response = SecurityObservatoryController.getLatestDashboard();
            Test.stopTest();
        }

        System.assertEquals(true, response.canViewAdminConfiguration);
        System.assertEquals(true, response.canManageSettings);
    }

    @IsTest
    static void getLatestDashboardReturnsStandaloneAdminCapabilities() {
        User managerUser = createAdminUser('dashmgr');
        SecurityObservatoryController.DashboardResponse response;

        System.runAs(managerUser) {
            Test.startTest();
            response = SecurityObservatoryController.getLatestDashboard();
            Test.stopTest();
        }

        System.assertEquals(true, response.canViewAdminConfiguration);
        System.assertEquals(true, response.canManageSettings);
    }

    @IsTest
    static void getLatestDashboardDoesNotExposeAdminConfigurationToFinanceUser() {
        User financeUser = SecurityObservatoryTestAccess.createFinanceReaderUser(
            'dashcfgfn'
        );
        SecurityObservatoryController.DashboardResponse response;

        System.runAs(financeUser) {
            Test.startTest();
            response = SecurityObservatoryController.getLatestDashboard();
            Test.stopTest();
        }

        System.assertEquals(false, response.canRunScan);
        System.assertEquals(false, response.canViewAdminConfiguration);
        System.assertEquals(false, response.canManageSettings);
        System.assertNotEquals(null, response.setupReadiness);
        System.assertEquals(
            false,
            response.setupReadiness.canPerformSetupActions
        );
    }

    @IsTest
    static void verifySetupReadinessRequiresAdminAccess() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'setupvw'
        );
        User financeUser = SecurityObservatoryTestAccess.createFinanceReaderUser(
            'setupfn'
        );
        Integer denialCount = 0;
        SecurityToolingPreflightService.setupMetadataGatewayInvocationCount = 0;
        SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount = 0;

        for (User deniedUser : new List<User>{ viewerUser, financeUser }) {
            System.runAs(deniedUser) {
                System.assertEquals(
                    false,
                    FeatureManagement.checkPermission(
                        'Security_Observatory_Admin_Access'
                    )
                );
                try {
                    SecurityObservatoryController.verifySetupReadiness();
                } catch (AuraHandledException expectedException) {
                    denialCount++;
                    System.assertNotEquals(null, expectedException);
                }
            }
        }

        System.assertEquals(2, denialCount);
        System.assertEquals(
            0,
            SecurityToolingPreflightService.setupMetadataGatewayInvocationCount,
            'Denied personas must not inspect credential metadata or run a smoke.'
        );
        System.assertEquals(
            0,
            SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount,
            'Denied personas must not make the Tooling self-callout.'
        );
    }

    @IsTest
    static void prepareSetupEndpointsRequiresAdminAccess() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'endptvw'
        );
        User financeUser = SecurityObservatoryTestAccess.createFinanceReaderUser(
            'endptfn'
        );
        Integer denialCount = 0;
        SecurityToolingPreflightService.endpointPreparationInvocationCount = 0;

        for (User deniedUser : new List<User>{ viewerUser, financeUser }) {
            System.runAs(deniedUser) {
                try {
                    SecurityObservatoryController.prepareSetupEndpoints();
                } catch (AuraHandledException expectedException) {
                    denialCount++;
                    System.assertNotEquals(null, expectedException);
                }
            }
        }

        System.assertEquals(2, denialCount);
        System.assertEquals(
            0,
            SecurityToolingPreflightService.endpointPreparationInvocationCount,
            'Denied personas must not invoke structural endpoint preparation.'
        );
    }

    private class AuthenticationUrlStub extends SecurityObservatoryController.AuthenticationUrlGateway {
        public Integer invocationCount = 0;
        public String outcome = 'success';

        protected override ConnectApi.OAuthCredentialAuthUrl generate(
            ConnectApi.OAuthCredentialAuthUrlInput input
        ) {
            invocationCount++;
            // Managed runtime contract: qualified External Credential, bare principal.
            System.assertEquals(
                'fortmilo__Security_Observatory_Self_EC',
                input.externalCredential,
                'Direct auth must target the namespace-qualified packaged External Credential.'
            );
            System.assertEquals(
                'Security_Observatory_Self_Principal',
                input.principalName,
                'Direct auth principal name must remain bare; qualifying it was runtime-proven to fail.'
            );
            System.assertEquals(
                ConnectApi.CredentialPrincipalType.NamedPrincipal,
                input.principalType
            );
            System.assertEquals(null, input.returnUrl);
            if (outcome == 'exception') {
                throw new System.CalloutException(
                    'SYNTHETIC_CAPABILITY_MUST_NOT_ESCAPE'
                );
            }
            if (outcome == 'null')
                return null;
            ConnectApi.OAuthCredentialAuthUrl result = new ConnectApi.OAuthCredentialAuthUrl();
            result.authenticationUrl = outcome == 'blank'
                ? ' '
                : 'https://example.test/auth?a=synthetic&amp;b=fixture';
            return result;
        }
    }

    @IsTest
    static void setupAuthenticationUrlRequiresAdminAccess() {
        List<User> deniedUsers = new List<User>{
            SecurityObservatoryTestAccess.createViewerUser('authurlvw'),
            SecurityObservatoryTestAccess.createFinanceReaderUser('authurlfn')
        };
        AuthenticationUrlStub gateway = new AuthenticationUrlStub();
        SecurityObservatoryController.authenticationUrlGateway = gateway;
        Integer deniedCount = 0;
        for (User deniedUser : deniedUsers) {
            System.runAs(deniedUser) {
                try {
                    SecurityObservatoryController.getSetupAuthenticationUrl();
                    System.assert(
                        false,
                        'Only an Admin Access holder may request authentication.'
                    );
                } catch (AuraHandledException expectedException) {
                    deniedCount++;
                }
            }
        }
        System.assertEquals(2, deniedCount);
        System.assertEquals(0, gateway.invocationCount);
    }

    @IsTest
    static void delegatedAdminAccessWorksWithoutAdminPermissionSetName() {
        User delegatedUser = SecurityObservatoryTestAccess.createViewerUser(
            'capdeleg'
        );
        grantFixtureCustomPermissions(
            delegatedUser,
            new List<String>{ 'Security_Observatory_Admin_Access' }
        );
        AuthenticationUrlStub gateway = new AuthenticationUrlStub();
        SecurityObservatoryController.AuthenticationUrlGateway originalGateway = SecurityObservatoryController.authenticationUrlGateway;
        try {
            SecurityObservatoryController.authenticationUrlGateway = gateway;
            System.runAs(delegatedUser) {
                System.assertEquals(
                    true,
                    FeatureManagement.checkPermission(
                        'Security_Observatory_Admin_Access'
                    )
                );
                System.assertEquals(
                    false,
                    FeatureManagement.checkPermission(
                        'Security_Observatory_Manage_Settings'
                    )
                );
                SecurityObservatoryController.DashboardResponse dashboard = SecurityObservatoryController.getLatestDashboard();
                System.assertEquals(true, dashboard.canViewAdminConfiguration);
                System.assertEquals(false, dashboard.canManageSettings);
                String authenticationUrl = SecurityObservatoryController.getSetupAuthenticationUrl();
                System.assertEquals(
                    'https://example.test/auth?a=synthetic&b=fixture',
                    authenticationUrl
                );
            }
            System.assertEquals(1, gateway.invocationCount);
        } finally {
            SecurityObservatoryController.authenticationUrlGateway = originalGateway;
        }
    }

    @IsTest
    static void manageSettingsAloneCannotUseAdminSetupActions() {
        User managerUser = SecurityObservatoryTestAccess.createViewerUser(
            'mgonly'
        );
        grantFixtureCustomPermissions(
            managerUser,
            new List<String>{ 'Security_Observatory_Manage_Settings' }
        );
        AuthenticationUrlStub gateway = new AuthenticationUrlStub();
        SecurityObservatoryController.AuthenticationUrlGateway originalGateway = SecurityObservatoryController.authenticationUrlGateway;
        SecurityToolingPreflightService.endpointPreparationInvocationCount = 0;
        try {
            SecurityObservatoryController.authenticationUrlGateway = gateway;
            System.runAs(managerUser) {
                System.assertEquals(
                    true,
                    FeatureManagement.checkPermission(
                        'Security_Observatory_Manage_Settings'
                    )
                );
                System.assertEquals(
                    false,
                    FeatureManagement.checkPermission(
                        'Security_Observatory_Admin_Access'
                    )
                );
                SecurityObservatoryController.DashboardResponse dashboard = SecurityObservatoryController.getLatestDashboard();
                System.assertEquals(false, dashboard.canViewAdminConfiguration);
                System.assertEquals(true, dashboard.canManageSettings);
                Boolean endpointDenied = false;
                try {
                    SecurityObservatoryController.prepareSetupEndpoints();
                } catch (AuraHandledException expectedException) {
                    endpointDenied = true;
                }
                System.assertEquals(true, endpointDenied);
                Boolean authenticationDenied = false;
                try {
                    SecurityObservatoryController.getSetupAuthenticationUrl();
                } catch (AuraHandledException expectedException) {
                    authenticationDenied = true;
                }
                System.assertEquals(true, authenticationDenied);
            }
            System.assertEquals(
                0,
                SecurityToolingPreflightService.endpointPreparationInvocationCount
            );
            System.assertEquals(0, gateway.invocationCount);
        } finally {
            SecurityObservatoryController.authenticationUrlGateway = originalGateway;
        }
    }

    @IsTest
    static void setupAuthenticationUrlReturnsOnlyUrlForAdminWithoutTooling() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'authurlad'
        );
        AuthenticationUrlStub gateway = new AuthenticationUrlStub();
        SecurityObservatoryController.authenticationUrlGateway = gateway;
        SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount = 0;
        System.runAs(adminUser) {
            Test.startTest();
            Integer dmlBefore = Limits.getDmlStatements();
            System.assertEquals(
                'https://example.test/auth?a=synthetic&b=fixture',
                SecurityObservatoryController.getSetupAuthenticationUrl()
            );
            System.assertEquals(
                dmlBefore,
                Limits.getDmlStatements(),
                'Authentication launch must not persist state.'
            );
            Test.stopTest();
        }
        System.assertEquals(1, gateway.invocationCount);
        System.assertEquals(
            0,
            SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount
        );
    }

    @IsTest
    static void setupAuthenticationUrlFailsSafelyWithoutIdentifierRetries() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'authurlerr'
        );
        AuthenticationUrlStub gateway = new AuthenticationUrlStub();
        SecurityObservatoryController.authenticationUrlGateway = gateway;
        Integer failureCount = 0;
        System.runAs(adminUser) {
            Test.startTest();
            for (
                String outcome : new List<String>{
                    'null',
                    'blank',
                    'exception'
                }
            ) {
                gateway.outcome = outcome;
                try {
                    SecurityObservatoryController.getSetupAuthenticationUrl();
                    System.assert(
                        false,
                        'Missing authentication URL must fail safely.'
                    );
                } catch (AuraHandledException expectedException) {
                    failureCount++;
                    System.assert(
                        !expectedException.getMessage()
                            .contains('SYNTHETIC_CAPABILITY')
                    );
                    System.assert(
                        !expectedException.getMessage().contains('https://')
                    );
                }
            }
            Test.stopTest();
        }
        System.assertEquals(3, failureCount);
        System.assertEquals(
            3,
            gateway.invocationCount,
            'Each explicit action makes one request, with no identifier retry.'
        );
    }

    @IsTest
    static void prepareSetupEndpointsReturnsSanitisedFailureForAdmin() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'endptad'
        );
        SecurityToolingPreflightService.simulateEndpointPreparationFailure = true;
        SecurityToolingPreflightService.endpointPreparationInvocationCount = 0;
        SecurityToolingPreflightService.EndpointPreparationResult result;

        System.runAs(adminUser) {
            Test.startTest();
            result = SecurityObservatoryController.prepareSetupEndpoints();
            Test.stopTest();
        }

        System.assertEquals(false, result.success);
        System.assertEquals(
            'Endpoints could not be prepared. Confirm Security Observatory Admin access and review Salesforce Setup, then try again.',
            result.message
        );
        System.assertEquals(null, result.baseUrl);
        System.assertEquals(null, result.authorizeUrl);
        System.assertEquals(null, result.tokenUrl);
        System.assertEquals(
            'NAMED_CREDENTIAL_UPDATE_FAILED',
            result.failureCategory
        );
        System.assertEquals(
            1,
            SecurityToolingPreflightService.endpointPreparationInvocationCount
        );
    }

    @IsTest
    static void dashboardRecheckRefreshesMetadataWithoutToolingOrFirstReady() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'recheckad'
        );
        SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        try {
            SecurityToolingPreflightService.SetupMetadataSnapshot metadata = new SecurityToolingPreflightService.SetupMetadataSnapshot();
            metadata.namedCredentialPresent = true;
            metadata.externalCredentialPresent = true;
            metadata.endpointMatchesCurrentOrg = true;
            metadata.calloutsEnabled = false;
            metadata.oauthConnectionVerified = false;
            SecurityToolingPreflightService.setupMetadataGateway = new ControllerReadinessMetadataGateway(
                metadata
            );
            SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
            SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount = 0;
            System.runAs(adminUser) {
                Test.startTest();
                Integer dmlBefore = Limits.getDmlStatements();
                Integer calloutsBefore = Limits.getCallouts();
                SecurityObservatoryController.DashboardResponse initial = SecurityObservatoryController.getLatestDashboard();
                System.assertEquals(
                    'Action required',
                    initial.setupReadiness.calloutEnableStatus
                );
                metadata.calloutsEnabled = true;
                metadata.oauthConnectionVerified = true;
                SecurityObservatoryController.DashboardResponse refreshed = SecurityObservatoryController.getLatestDashboard();
                System.assertEquals(
                    'Enabled',
                    refreshed.setupReadiness.calloutEnableStatus
                );
                System.assertEquals(
                    'Authenticated',
                    refreshed.setupReadiness.oauthAuthenticationStatus
                );
                System.assertEquals(
                    SecurityToolingPreflightService.SETUP_STATE_TOOLING_SMOKE_REQUIRED,
                    refreshed.setupReadiness.state
                );
                System.assertEquals(
                    false,
                    refreshed.setupReadiness.hasEverReachedReady
                );
                System.assertEquals(
                    false,
                    refreshed.setupReadiness.runScanAvailable
                );
                System.assertEquals(
                    false,
                    refreshed.setupReadiness.verificationAttempted
                );
                System.assertEquals(dmlBefore, Limits.getDmlStatements());
                System.assertEquals(calloutsBefore, Limits.getCallouts());
                Test.stopTest();
            }
            System.assertEquals(
                0,
                SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount
            );
        } finally {
            SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
        }
    }

    @IsTest
    static void verifySetupReadinessReturnsSafeReadyStateForAdminAlone() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'setupad'
        );
        SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        Boolean originalPersistOverride = SecurityToolingPreflightService.persistReadyMarkerOverride;
        SecurityToolingPreflightService.PreflightResult originalPreflight = SecurityToolingPreflightService.testPreflightResult;

        try {
            SecurityToolingPreflightService.SetupMetadataSnapshot metadata = new SecurityToolingPreflightService.SetupMetadataSnapshot();
            metadata.namedCredentialPresent = true;
            metadata.externalCredentialPresent = true;
            metadata.endpointMatchesCurrentOrg = true;
            SecurityToolingPreflightService.setupMetadataGateway = new ControllerReadinessMetadataGateway(
                metadata
            );
            SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
            SecurityToolingPreflightService.persistReadyMarkerOverride = true;
            SecurityToolingPreflightService.PreflightResult available = new SecurityToolingPreflightService.PreflightResult();
            available.available = true;
            available.unavailable = false;
            available.setupMissing = false;
            available.unauthorised = false;
            available.classification = SecurityToolingPreflightService.CLASSIFICATION_AVAILABLE;
            available.errorCategory = 'Ready';
            available.safeMessage = 'Tooling connection verified.';
            available.httpStatusCode = 200;
            SecurityToolingPreflightService.testPreflightResult = available;
            SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount = 0;

            SecurityToolingPreflightService.SetupReadinessResult result = null;
            System.runAs(adminUser) {
                Test.startTest();
                result = SecurityObservatoryController.verifySetupReadiness();
                Test.stopTest();
            }

            System.assertEquals(
                SecurityToolingPreflightService.SETUP_STATE_READY,
                result.state
            );
            System.assertEquals(true, result.canPerformSetupActions);
            System.assertEquals(true, result.runScanAvailable);
            System.assertEquals('Present', result.packageComponentsStatus);
            System.assertEquals('Configured', result.endpointStatus);
            System.assertEquals('Unknown', result.calloutEnableStatus);
            System.assertEquals(
                'Included with Security Observatory Admin',
                result.principalAccessStatus,
                'The exact Admin persona must carry principal access without a second assignment.'
            );
            System.assertEquals('Unknown', result.oauthAuthenticationStatus);
            System.assertEquals('Verified', result.toolingConnectionStatus);
            System.assertEquals(
                1,
                SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount,
                'The exact Admin persona must be allowed to run the real Tooling verification path.'
            );
            String serialised = JSON.serialize(result);
            System.assertEquals(false, serialised.contains('https://'));
            System.assertEquals(false, serialised.contains('00D'));
            System.assertEquals(
                false,
                serialised.toLowerCase().contains('authorization')
            );
            System.assertEquals(
                false,
                serialised.toLowerCase().contains('secret')
            );
        } finally {
            SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
            SecurityToolingPreflightService.persistReadyMarkerOverride = originalPersistOverride;
            SecurityToolingPreflightService.testPreflightResult = originalPreflight;
        }
    }

    @IsTest
    static void getAdminConfigurationReturnsSettingsForAdminUser() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'cfgadmin'
        );
        SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;
        SecurityObservatorySettingsService.AdminConfigurationView result;

        try {
            SecurityObservatorySettingsService.provider = new StubSettingsProvider(
                buildSetting(3, 3, true, 'Monthly', 'TopIssues', false, true),
                false
            );

            System.runAs(adminUser) {
                Test.startTest();
                result = SecurityObservatoryController.getAdminConfiguration();
                Test.stopTest();
            }
        } finally {
            SecurityObservatorySettingsService.provider = originalProvider;
        }

        System.assertEquals(true, result.defaultRecordFound);
        System.assertEquals(true, result.configuredRecordFound);
        System.assertEquals(false, result.usingFallback);
        System.assertEquals(true, result.configuredIsActive);
        System.assertEquals('TopIssues', result.configuredExposureLevel);
        System.assertEquals('Monthly', result.configuredScanCadence);
        System.assertEquals(3, result.configuredRetentionCompletedScans);
        System.assertEquals(3, result.configuredMaxRetentionCompletedScans);
        System.assertEquals(true, result.configuredPreserveMonthlyBaseline);
        System.assertEquals(
            false,
            result.configuredAllowEverythingInProduction
        );
        System.assertEquals(true, result.effectiveIsActive);
        System.assertEquals('TopIssues', result.effectiveExposureLevel);
        System.assertEquals('Monthly', result.effectiveScanCadence);
        System.assertEquals(3, result.effectiveRetentionCompletedScans);
        System.assertEquals(10, result.effectiveMaxRetentionCompletedScans);
        System.assertEquals(true, result.effectivePreserveMonthlyBaseline);
        System.assertEquals(false, result.effectiveAllowEverythingInProduction);
        System.assertEquals(false, result.warnExposureEverything);
        System.assertEquals(false, result.warnAllowEverythingInProduction);
        System.assertEquals(false, result.warnRetentionAboveMax);
        System.assertEquals(true, result.canManageSettings);
        System.assert(result.setupEditPath.contains('Save settings'));
        System.assert(!result.setupEditPath.contains('Custom Metadata Types'));
        System.assert(!result.setupEditPath.contains('Manage Records'));
        System.assert(!JSON.serialize(result).toLowerCase().contains('token'));
        System.assert(
            !JSON.serialize(result).toLowerCase().contains('session')
        );
        System.assert(
            !JSON.serialize(result).toLowerCase().contains('authorization')
        );
    }

    @IsTest
    static void getAdminConfigurationRejectsViewerWithoutAdminAccess() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cfgview'
        );
        Boolean caughtExpectedException = false;

        System.runAs(viewerUser) {
            try {
                SecurityObservatoryController.getAdminConfiguration();
                System.assert(
                    false,
                    'Expected an AuraHandledException for missing admin access.'
                );
            } catch (AuraHandledException caughtException) {
                caughtExpectedException = true;
                System.assertNotEquals(null, caughtException);
            }
        }

        System.assertEquals(true, caughtExpectedException);
    }

    @IsTest
    static void getAdminConfigurationRejectsFinanceWithoutAdminAccess() {
        User financeUser = SecurityObservatoryTestAccess.createFinanceReaderUser(
            'cfgfin'
        );
        Boolean caughtExpectedException = false;

        System.runAs(financeUser) {
            try {
                SecurityObservatoryController.getAdminConfiguration();
                System.assert(
                    false,
                    'Expected an AuraHandledException for finance-only access.'
                );
            } catch (AuraHandledException caughtException) {
                caughtExpectedException = true;
                System.assertNotEquals(null, caughtException);
            }
        }

        System.assertEquals(true, caughtExpectedException);
    }

    @IsTest
    static void getAdminConfigurationAllowsStandaloneAdmin() {
        User managerUser = createAdminUser('cfgmgr');
        SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;
        SecurityObservatorySettingsService.AdminConfigurationView result;

        try {
            SecurityObservatorySettingsService.provider = new StubSettingsProvider(
                buildSetting(3, 3, true, 'Monthly', 'TopIssues', false, true),
                false
            );

            System.runAs(managerUser) {
                Test.startTest();
                result = SecurityObservatoryController.getAdminConfiguration();
                Test.stopTest();
            }
        } finally {
            SecurityObservatorySettingsService.provider = originalProvider;
        }

        System.assertEquals(true, result.canManageSettings);
        System.assertEquals(
            'Custom Metadata baseline',
            result.configurationSource
        );
    }

    @IsTest
    static void retainedScanHistoryRequiresAdminAccess() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'histadm'
        );
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'histview'
        );
        User financeUser = SecurityObservatoryTestAccess.createFinanceReaderUser(
            'histfin'
        );

        System.runAs(adminUser) {
            SecurityRetainedScanHistoryService.RetainedScanHistoryResponse response = SecurityObservatoryController.getRetainedScanHistory();
            System.assertNotEquals(null, response);
        }

        for (User deniedUser : new List<User>{ viewerUser, financeUser }) {
            System.runAs(deniedUser) {
                Boolean caughtExpectedException = false;
                try {
                    SecurityObservatoryController.getRetainedScanHistory();
                    System.assert(
                        false,
                        'Expected retained history to require Admin Access.'
                    );
                } catch (AuraHandledException caughtException) {
                    caughtExpectedException = true;
                    System.assertNotEquals(null, caughtException);
                }
                System.assertEquals(true, caughtExpectedException);
            }
        }
    }

    @IsTest
    static void getLiveSecurityPostureReturnsSafeUnavailableResponse() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'liveview'
        );
        SecurityLivePostureService.LivePostureResponse response;

        try {
            SecurityLivePostureService.forcedUnavailableSources = new Set<String>{
                'sessions',
                'userStatus',
                'logins',
                'setupAudit',
                'certificates',
                'licences',
                'apiAccess',
                'highRiskPermissions',
                'delegatedAdmin',
                'loginAccess'
            };

            System.runAs(viewerUser) {
                Test.startTest();
                response = SecurityObservatoryController.getLiveSecurityPosture();
                Test.stopTest();
            }
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }

        System.assertNotEquals(null, response);
        System.assertNotEquals(null, response.generatedAt);
        System.assertEquals('Unavailable', response.status);
        System.assertEquals(true, response.supportsExport);
        System.assert(response.cards.size() > 0);
        for (SecurityLivePostureService.LivePostureCard card : response.cards) {
            System.assertEquals(false, card.isAvailable);
            System.assertEquals(false, card.isClickable);
        }
    }

    @IsTest
    static void getActiveScanRecoveryStatusReturnsSafeRowsForAdmin() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'recview'
        );
        SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

        try {
            SecurityScanRecoveryService.asyncJobGateway = new StubRecoveryAsyncJobGateway(
                true,
                0
            );

            System.runAs(adminUser) {
                Security_Scan__c scan = createScan('SEC-RECOVERY-VIEW');
                Database.update(
                    new Security_Scan__c(
                        Id = scan.Id,
                        ScanStatus__c = 'Running',
                        StartedAt__c = System.now().addMinutes(-30),
                        Summary__c = 'Stale scan lock.'
                    ),
                    AccessLevel.SYSTEM_MODE
                );

                SecurityScanRecoveryService.ScanRecoveryStatus result = SecurityObservatoryController.getActiveScanRecoveryStatus();
                String serialisedResult = JSON.serialize(result);

                System.assertEquals(true, result.hasLocks);
                System.assertEquals(true, result.canManage);
                System.assertEquals(1, result.locks.size());
                System.assertEquals(scan.Name, result.locks[0].scanName);
                System.assertEquals('Stale', result.locks[0].lockStateLabel);
                System.assert(
                    !serialisedResult.contains(String.valueOf(scan.Id))
                );
                System.assert(!serialisedResult.contains('AsyncApexJob'));
            }
        } finally {
            SecurityScanRecoveryService.asyncJobGateway = originalGateway;
        }
    }

    @IsTest
    static void closeStaleScanLockRejectsViewerAccess() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'recnoedit'
        );
        SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

        try {
            SecurityScanRecoveryService.asyncJobGateway = new StubRecoveryAsyncJobGateway(
                true,
                0
            );

            System.runAs(viewerUser) {
                Security_Scan__c scan = createScan('SEC-RECOVERY-DENIED');
                Database.update(
                    new Security_Scan__c(
                        Id = scan.Id,
                        ScanStatus__c = 'Running',
                        StartedAt__c = System.now().addMinutes(-30)
                    ),
                    AccessLevel.SYSTEM_MODE
                );
                Boolean caughtExpectedException = false;

                try {
                    SecurityObservatoryController.closeStaleScanLock(scan.Name);
                } catch (AuraHandledException expectedException) {
                    caughtExpectedException = true;
                }

                System.assertEquals(true, caughtExpectedException);
            }
        } finally {
            SecurityScanRecoveryService.asyncJobGateway = originalGateway;
        }
    }

    @IsTest
    static void closeStaleScanLockClosesThroughThinControllerEndpoint() {
        User managerUser = createAdminUser('recclose');
        SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

        try {
            SecurityScanRecoveryService.asyncJobGateway = new StubRecoveryAsyncJobGateway(
                true,
                0
            );

            System.runAs(managerUser) {
                Security_Scan__c scan = createScan('SEC-RECOVERY-CLOSE');
                Database.update(
                    new Security_Scan__c(
                        Id = scan.Id,
                        ScanStatus__c = 'Running',
                        StartedAt__c = System.now().addMinutes(-30)
                    ),
                    AccessLevel.SYSTEM_MODE
                );

                SecurityScanRecoveryService.ScanRecoveryStatus result = SecurityObservatoryController.closeStaleScanLock(
                    scan.Name
                );

                Security_Scan__c updatedScan = [
                    SELECT ScanStatus__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    LIMIT 1
                ];

                System.assertEquals('Failed', updatedScan.ScanStatus__c);
                System.assertEquals('Stale scan lock closed.', result.message);
            }
        } finally {
            SecurityScanRecoveryService.asyncJobGateway = originalGateway;
        }
    }

    @IsTest
    static void closeStaleScanLockMasksUnexpectedServiceErrors() {
        User managerUser = createAdminUser('recfail');
        SecurityScanRecoveryService.AsyncJobGateway originalGateway = SecurityScanRecoveryService.asyncJobGateway;

        try {
            SecurityScanRecoveryService.asyncJobGateway = new StubRecoveryAsyncJobGateway(
                true,
                0
            );
            SecurityScanRecoveryService.forceRecoveryUpdateFailureForTest = true;

            System.runAs(managerUser) {
                Security_Scan__c scan = createScan('SEC-RECOVERY-FAIL');
                Database.update(
                    new Security_Scan__c(
                        Id = scan.Id,
                        ScanStatus__c = 'Running',
                        StartedAt__c = System.now().addMinutes(-30)
                    ),
                    AccessLevel.SYSTEM_MODE
                );
                Boolean caughtExpectedException = false;

                try {
                    SecurityObservatoryController.closeStaleScanLock(scan.Name);
                } catch (AuraHandledException expectedException) {
                    caughtExpectedException = true;
                    System.assertNotEquals(null, expectedException);
                }

                System.assertEquals(true, caughtExpectedException);
                System.assertEquals(
                    'Running',
                    [
                        SELECT ScanStatus__c
                        FROM Security_Scan__c
                        WHERE Id = :scan.Id
                    ]
                    .ScanStatus__c
                );
            }
        } finally {
            SecurityScanRecoveryService.forceRecoveryUpdateFailureForTest = false;
            SecurityScanRecoveryService.asyncJobGateway = originalGateway;
        }
    }

    @IsTest
    static void closeStaleScanLockPreservesHandledServiceErrors() {
        User managerUser = SecurityObservatoryTestAccess.createScheduleManagerUser(
            'recbad'
        );
        Boolean caughtExpectedException = false;

        System.runAs(managerUser) {
            try {
                SecurityObservatoryController.closeStaleScanLock(null);
                System.assert(
                    false,
                    'Expected an AuraHandledException for a missing scan name.'
                );
            } catch (AuraHandledException expectedException) {
                caughtExpectedException = true;
                System.assertNotEquals(null, expectedException);
            }
        }

        System.assertEquals(true, caughtExpectedException);
    }

    @IsTest
    static void saveAdminConfigurationRejectsUserWithoutCustomPermission() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'cfgnoedit'
        );

        assertSettingsSaveRejected(
            viewerUser,
            buildSettingsRequest(
                'Default',
                'Balanced',
                'Weekly',
                3,
                3,
                false,
                false,
                false
            )
        );
    }

    @IsTest
    static void saveAdminConfigurationRejectsStandaloneFinancePersona() {
        User financeUser = SecurityObservatoryTestAccess.createFinanceReaderUser(
            'cfgfinance'
        );

        assertSettingsSaveRejected(
            financeUser,
            buildSettingsRequest(
                'Default',
                'Balanced',
                'Weekly',
                3,
                3,
                false,
                false,
                false
            )
        );
    }

    @IsTest
    static void saveAdminConfigurationAllowsStandaloneAdminAndReturnsRuntimeSettings() {
        User managerUser = createAdminUser('cfgsave');
        SecurityObservatorySettingsService.AdminConfigurationView result;

        System.runAs(managerUser) {
            Test.startTest();
            result = SecurityObservatoryController.saveAdminConfiguration(
                buildSettingsRequest(
                    'Default',
                    'Balanced',
                    'Weekly',
                    3,
                    3,
                    false,
                    false,
                    false
                )
            );
            Test.stopTest();
        }

        List<Security_Observatory_Config__c> savedRecords = [
            SELECT Id, Name
            FROM Security_Observatory_Config__c
            WHERE Name = 'Default'
            LIMIT 2
        ];

        System.assertEquals(1, savedRecords.size());
        System.assertEquals('Default', savedRecords[0].Name);
        System.assertEquals(true, result.canManageSettings);
        System.assertEquals(true, result.runtimeOverrideFound);
        System.assertEquals('Runtime override', result.configurationSource);
        System.assertEquals(true, result.configuredIsActive);
        System.assertEquals('Balanced', result.configuredExposureLevel);
        System.assertEquals('Weekly', result.configuredScanCadence);
        System.assertEquals(3, result.configuredRetentionCompletedScans);
        System.assertEquals(10, result.configuredMaxRetentionCompletedScans);
        System.assertEquals(false, result.configuredPreserveMonthlyBaseline);
        System.assertEquals(
            false,
            result.configuredAllowEverythingInProduction
        );
        System.assertEquals('Balanced', result.effectiveExposureLevel);
        System.assertEquals('Weekly', result.effectiveScanCadence);
    }

    @IsTest
    static void saveAdminConfigurationWrapsUnexpectedProviderFailure() {
        User managerUser = createAdminUser('cfgsavefail');
        SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;
        Boolean caughtExpectedException = false;

        try {
            SecurityObservatorySettingsService.provider = new FailingSettingsProvider();

            System.runAs(managerUser) {
                try {
                    SecurityObservatoryController.saveAdminConfiguration(
                        buildSettingsRequest(
                            'Default',
                            'Balanced',
                            'Weekly',
                            3,
                            3,
                            false,
                            false,
                            false
                        )
                    );
                    System.assert(
                        false,
                        'Expected a safe settings-save failure.'
                    );
                } catch (AuraHandledException expectedException) {
                    caughtExpectedException = true;
                    System.assertNotEquals(null, expectedException);
                }
            }
        } finally {
            SecurityObservatorySettingsService.provider = originalProvider;
        }

        System.assertEquals(true, caughtExpectedException);
    }

    @IsTest
    static void saveAdminConfigurationRejectsUnsupportedClientField() {
        User managerUser = createAdminUser('cfgextra');
        Map<String, Object> request = buildSettingsRequestMap(
            'Default',
            'Balanced',
            'Weekly',
            3,
            3,
            false,
            false,
            false
        );
        request.put('unsupportedField', 'reject me');

        assertSettingsSaveRejected(managerUser, JSON.serialize(request));
    }

    @IsTest
    static void saveAdminConfigurationRejectsInvalidEvidenceLevel() {
        User managerUser = createAdminUser('cfgevid');
        assertSettingsSaveRejected(
            managerUser,
            buildSettingsRequest(
                'Default',
                'Unbounded',
                'Weekly',
                3,
                3,
                false,
                false,
                false
            )
        );
    }

    @IsTest
    static void saveAdminConfigurationRejectsInvalidCadence() {
        User managerUser = createAdminUser('cfgcad');
        assertSettingsSaveRejected(
            managerUser,
            buildSettingsRequest(
                'Default',
                'Balanced',
                'Nightly',
                3,
                3,
                false,
                false,
                false
            )
        );
    }

    @IsTest
    static void saveAdminConfigurationRejectsInvalidRetention() {
        User managerUser = createAdminUser('cfgret');
        assertSettingsSaveRejected(
            managerUser,
            buildSettingsRequest(
                'Default',
                'Balanced',
                'Weekly',
                11,
                10,
                false,
                false,
                false
            )
        );
    }

    @IsTest
    static void saveAdminConfigurationRejectsArbitraryRecordName() {
        User managerUser = createAdminUser('cfgname');
        assertSettingsSaveRejected(
            managerUser,
            buildSettingsRequest(
                'Other',
                'Balanced',
                'Weekly',
                3,
                3,
                false,
                false,
                false
            )
        );
    }

    @IsTest
    static void saveAdminConfigurationRejectsUnconfirmedProductionEverything() {
        User managerUser = createAdminUser('cfgprod');
        SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;

        try {
            SecurityObservatorySettingsService.provider = new StubSettingsProvider(
                buildSetting(3, 3, true, 'Monthly', 'TopIssues', false, true),
                true
            );
            assertSettingsSaveRejected(
                managerUser,
                buildSettingsRequest(
                    'Default',
                    'Everything',
                    'Weekly',
                    3,
                    3,
                    true,
                    true,
                    false
                )
            );
        } finally {
            SecurityObservatorySettingsService.provider = originalProvider;
        }
    }

    @IsTest
    static void getAutomatedFreezeAuditRowsReturnsSafeRowsForAdminUser() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'freezeadm'
        );
        SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response;

        try {
            SecurityAutomatedFreezeAuditService.testAuditSnapshots = new List<SecurityAutomatedFreezeAuditService.AuditSnapshot>{
                buildAutomatedFreezeAuditSnapshot(
                    System.now().addHours(-1),
                    'Froze user account for Example User',
                    null,
                    'Manage Users',
                    'Automated Process',
                    'automatedprocess@example.test'
                )
            };

            System.runAs(adminUser) {
                Test.startTest();
                response = SecurityObservatoryController.getAutomatedFreezeAuditRows();
                Test.stopTest();
            }
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }

        System.assertEquals(false, response.isUnavailable);
        System.assertEquals(1, response.rows.size());
        System.assertEquals('Automated Process', response.rows[0].user);
        System.assertEquals('Manage Users', response.rows[0].section);
    }

    @IsTest
    static void getAutomatedFreezeAuditRowsRejectsViewerWithoutAdminAccess() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'freezeview'
        );
        Boolean caughtExpectedException = false;

        System.runAs(viewerUser) {
            try {
                SecurityObservatoryController.getAutomatedFreezeAuditRows();
                System.assert(
                    false,
                    'Expected an AuraHandledException for missing admin access.'
                );
            } catch (AuraHandledException caughtException) {
                caughtExpectedException = true;
                System.assertNotEquals(null, caughtException);
            }
        }

        System.assertEquals(true, caughtExpectedException);
    }

    @IsTest
    static void scheduledScanControllerStatusWrapsGatewayFailuresSafely() {
        User managerUser = SecurityObservatoryTestAccess.createScheduleManagerUser(
            'schedfail'
        );
        SecurityScheduledScanService.SchedulerGateway originalGateway = SecurityScheduledScanService.schedulerGateway;
        Boolean caughtHandledFailure = false;
        Boolean caughtUnexpectedFailure = false;

        try {
            System.runAs(managerUser) {
                SecurityScheduledScanService.schedulerGateway = new AuraThrowingSchedulerGateway();
                try {
                    SecurityObservatoryController.getScheduledScanStatus();
                    System.assert(
                        false,
                        'Expected handled scheduler status failure.'
                    );
                } catch (AuraHandledException expectedException) {
                    caughtHandledFailure = true;
                    System.assertNotEquals(null, expectedException);
                }

                SecurityScheduledScanService.schedulerGateway = new GenericThrowingSchedulerGateway();
                try {
                    SecurityObservatoryController.getScheduledScanStatus();
                    System.assert(
                        false,
                        'Expected wrapped scheduler status failure.'
                    );
                } catch (AuraHandledException expectedException) {
                    caughtUnexpectedFailure = true;
                    System.assertNotEquals(null, expectedException);
                }
            }
        } finally {
            SecurityScheduledScanService.schedulerGateway = originalGateway;
        }

        System.assertEquals(true, caughtHandledFailure);
        System.assertEquals(true, caughtUnexpectedFailure);
    }

    @IsTest
    static void scheduledScanControllerMutationsPreserveHandledErrors() {
        User managerUser = SecurityObservatoryTestAccess.createScheduleManagerUser(
            'schedmut'
        );
        SecurityScheduledScanService.SchedulerGateway originalGateway = SecurityScheduledScanService.schedulerGateway;
        Boolean caughtInvalidPreset = false;
        Boolean caughtDisableFailure = false;

        try {
            System.runAs(managerUser) {
                try {
                    SecurityObservatoryController.enableScheduledScans(
                        'Nightly'
                    );
                    System.assert(
                        false,
                        'Expected invalid schedule preset to fail safely.'
                    );
                } catch (AuraHandledException expectedException) {
                    caughtInvalidPreset = true;
                    System.assertNotEquals(null, expectedException);
                }

                SecurityScheduledScanService.schedulerGateway = new AuraThrowingSchedulerGateway();
                try {
                    SecurityObservatoryController.disableScheduledScans();
                    System.assert(
                        false,
                        'Expected handled scheduler disable failure.'
                    );
                } catch (AuraHandledException expectedException) {
                    caughtDisableFailure = true;
                    System.assertNotEquals(null, expectedException);
                }
            }
        } finally {
            SecurityScheduledScanService.schedulerGateway = originalGateway;
        }

        System.assertEquals(true, caughtInvalidPreset);
        System.assertEquals(true, caughtDisableFailure);
    }

    @IsTest
    static void getAdminConfigurationShowsFallbackValuesWhenConfiguredRecordIsInvalid() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser('cfgfb');
        SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;
        SecurityObservatorySettingsService.AdminConfigurationView result;

        try {
            SecurityObservatorySettingsService.provider = new StubSettingsProvider(
                buildSetting(12, 3, true, 'Nightly', 'Everything', true, true),
                true
            );

            System.runAs(adminUser) {
                Test.startTest();
                result = SecurityObservatoryController.getAdminConfiguration();
                Test.stopTest();
            }
        } finally {
            SecurityObservatorySettingsService.provider = originalProvider;
        }

        System.assertEquals(true, result.defaultRecordFound);
        System.assertEquals(true, result.usingFallback);
        System.assertEquals(true, result.warnExposureEverything);
        System.assertEquals(true, result.warnAllowEverythingInProduction);
        System.assertEquals(true, result.warnRetentionAboveMax);
        System.assertEquals('Everything', result.configuredExposureLevel);
        System.assertEquals('Everything', result.effectiveExposureLevel);
        System.assertEquals('Nightly', result.configuredScanCadence);
        System.assertEquals('Monthly', result.effectiveScanCadence);
        System.assertEquals(12, result.configuredRetentionCompletedScans);
        System.assertEquals(3, result.effectiveRetentionCompletedScans);
        System.assertEquals(3, result.configuredMaxRetentionCompletedScans);
        System.assert(result.warnings.size() > 0);
    }

    @IsTest
    static void getAdminConfigurationReturnsSafeErrorWhenProviderFails() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'cfgfail'
        );
        SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;
        Boolean caughtExpectedException = false;

        try {
            SecurityObservatorySettingsService.provider = new FailingSettingsProvider();

            System.runAs(adminUser) {
                try {
                    SecurityObservatoryController.getAdminConfiguration();
                    System.assert(
                        false,
                        'Expected a safe admin configuration error.'
                    );
                } catch (AuraHandledException caughtException) {
                    caughtExpectedException = true;
                    System.assertNotEquals(null, caughtException);
                }
            }
        } finally {
            SecurityObservatorySettingsService.provider = originalProvider;
        }

        System.assertEquals(true, caughtExpectedException);
    }

    @IsTest
    static void getAdminConfigurationPreservesAuraHandledProviderErrors() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'cfgaura'
        );
        SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;
        Boolean caughtExpectedException = false;

        try {
            SecurityObservatorySettingsService.provider = new AuraFailingSettingsProvider();

            System.runAs(adminUser) {
                try {
                    SecurityObservatoryController.getAdminConfiguration();
                    System.assert(
                        false,
                        'Expected the provider AuraHandledException.'
                    );
                } catch (AuraHandledException caughtException) {
                    caughtExpectedException = true;
                    System.assertNotEquals(null, caughtException);
                }
            }
        } finally {
            SecurityObservatorySettingsService.provider = originalProvider;
        }

        System.assertEquals(true, caughtExpectedException);
    }

    @IsTest
    static void comparisonControllerMethodsReturnLatestAndSelectedComparisons() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c sourceOrg = createComparisonSourceOrg(
                UserInfo.getOrganizationId(),
                'Controller Comparison Org',
                true
            );
            Security_Scan__c baselineScan = createComparisonScan(
                sourceOrg,
                'CTRL-CMP-BASELINE',
                -20,
                'Completed'
            );
            Security_Scan__c currentScan = createComparisonScan(
                sourceOrg,
                'CTRL-CMP-CURRENT',
                -5,
                'Completed'
            );

            SecurityObservatoryTestAccess.insertMetrics(
                new List<Security_Metric__c>{
                    buildComparisonMetric(
                        baselineScan.Id,
                        'comparison.metric',
                        'Comparison Metric',
                        2,
                        1
                    ),
                    buildComparisonMetric(
                        currentScan.Id,
                        'comparison.metric',
                        'Comparison Metric',
                        5,
                        1
                    )
                }
            );

            SecurityObservatoryTestAccess.insertFindings(
                new List<Security_Finding__c>{
                    buildComparisonFinding(
                        baselineScan.Id,
                        'comparison.finding',
                        'comparison.finding.fp',
                        'Controller comparison finding',
                        'Medium',
                        SecurityEvidenceType.OBSERVED
                    ),
                    buildComparisonFinding(
                        currentScan.Id,
                        'comparison.finding',
                        'comparison.finding.fp',
                        'Controller comparison finding',
                        'High',
                        SecurityEvidenceType.INFERRED
                    )
                }
            );

            Security_Asset__c baselineAsset = buildComparisonAsset(
                'Controller Baseline Asset',
                'controller.asset'
            );
            Security_Asset__c currentAsset = buildComparisonAsset(
                'Controller Current Asset',
                'controller.asset.current'
            );
            SecurityObservatoryTestAccess.insertAssets(
                new List<Security_Asset__c>{ baselineAsset, currentAsset }
            );
            SecurityObservatoryTestAccess.insertAssetSnapshots(
                new List<Security_Asset_Snapshot__c>{
                    buildComparisonSnapshot(
                        baselineScan.Id,
                        baselineAsset.Id,
                        'controller.asset',
                        'Controller Asset',
                        'baseline-hash'
                    ),
                    buildComparisonSnapshot(
                        currentScan.Id,
                        currentAsset.Id,
                        'controller.asset',
                        'Controller Asset',
                        'current-hash'
                    )
                }
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult latestResult = getLatestComparisonAsViewer();
            SecurityScanComparisonService.ComparisonResult selectedResult = compareScansAsViewer(
                baselineScan.Id,
                currentScan.Id
            );
            Test.stopTest();

            System.assertEquals('Ready', latestResult.status);
            System.assertEquals(baselineScan.Id, latestResult.baselineScanId);
            System.assertEquals(currentScan.Id, latestResult.currentScanId);
            System.assertEquals(sourceOrg.Id, latestResult.sourceOrgId);
            System.assertEquals(1, latestResult.metricDeltaCount);
            System.assertEquals(1, latestResult.worsenedFindingCount);
            System.assertEquals(1, latestResult.changedAssetCount);
            System.assertEquals(
                false,
                latestResult.comparisonEvidenceIncomplete
            );
            System.assertEquals(
                false,
                latestResult.baselineScanHasIncompleteEvidence
            );
            System.assertEquals(
                'complete',
                latestResult.baselineScanEvidenceState
            );
            System.assertEquals(
                'Complete',
                latestResult.baselineScanEvidenceStateLabel
            );
            System.assertEquals(0, latestResult.baselineScanScannerErrorCount);
            System.assertEquals(
                false,
                latestResult.currentScanHasIncompleteEvidence
            );
            System.assertEquals(
                'complete',
                latestResult.currentScanEvidenceState
            );
            System.assertEquals(
                'Complete',
                latestResult.currentScanEvidenceStateLabel
            );
            System.assertEquals(0, latestResult.currentScanScannerErrorCount);

            System.assertEquals('Ready', selectedResult.status);
            System.assertEquals(baselineScan.Id, selectedResult.baselineScanId);
            System.assertEquals(currentScan.Id, selectedResult.currentScanId);
            System.assertEquals(
                'Worsened',
                selectedResult.findingDeltas[0].status
            );
            System.assertEquals(
                SecurityEvidenceType.INFERRED,
                selectedResult.findingDeltas[0].evidenceType
            );
            System.assertEquals(
                false,
                selectedResult.comparisonEvidenceIncomplete
            );
            System.assertEquals(
                false,
                selectedResult.baselineScanHasIncompleteEvidence
            );
            System.assertEquals(
                false,
                selectedResult.currentScanHasIncompleteEvidence
            );
        }
    }

    @IsTest
    static void comparisonControllerScanOptionsReturnCompletedCurrentSourceOrgScansOnly() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c localSourceOrg = createComparisonSourceOrg(
                UserInfo.getOrganizationId(),
                'Controller Scan Option Local Org',
                true
            );
            Security_Source_Org__c otherSourceOrg = createComparisonSourceOrg(
                'ORG_TEST_0005',
                'Controller Scan Option Other Org',
                false
            );

            for (Integer i = 0; i < 52; i++) {
                Security_Scan__c optionScan = createComparisonScan(
                    localSourceOrg,
                    'CTRL-CMP-OPTION-' + i,
                    -200 + i,
                    'Completed'
                );
                Test.setCreatedDate(
                    optionScan.Id,
                    System.now().addMinutes(-120 + i)
                );
            }

            Security_Scan__c topIssuesScan = createComparisonScan(
                localSourceOrg,
                'CTRL-CMP-OPTION-TOP-ISSUES',
                -6,
                'Completed',
                SecurityObservatoryExposurePolicy.EXPOSURE_TOP_ISSUES
            );
            Security_Scan__c everythingScan = createComparisonScan(
                localSourceOrg,
                'CTRL-CMP-OPTION-EVERYTHING',
                -5,
                'Completed',
                SecurityObservatoryExposurePolicy.EXPOSURE_EVERYTHING
            );
            Security_Scan__c historicalBlankScan = createComparisonScan(
                localSourceOrg,
                'CTRL-CMP-OPTION-HISTORICAL-BLANK',
                -4,
                'Completed',
                null
            );
            Security_Scan__c warningScan = createComparisonScan(
                localSourceOrg,
                'CTRL-CMP-OPTION-WARN',
                -3,
                'Completed With Warnings'
            );
            Security_Scan__c failedScan = createComparisonScan(
                localSourceOrg,
                'CTRL-CMP-OPTION-FAILED',
                -2,
                'Failed'
            );
            Security_Scan__c otherOrgScan = createComparisonScan(
                otherSourceOrg,
                'CTRL-CMP-OPTION-OTHER',
                -1,
                'Completed'
            );
            Test.setCreatedDate(topIssuesScan.Id, System.now().addMinutes(-5));
            Test.setCreatedDate(everythingScan.Id, System.now().addMinutes(-4));
            Test.setCreatedDate(
                historicalBlankScan.Id,
                System.now().addMinutes(-3)
            );
            Test.setCreatedDate(warningScan.Id, System.now().addMinutes(-2));
            Test.setCreatedDate(failedScan.Id, System.now().addMinutes(-1));
            Test.setCreatedDate(otherOrgScan.Id, System.now().addMinutes(-1));

            Map<Id, SecurityScanComparisonService.ScanEvidenceCompleteness> expectedEvidenceByScanId = new Map<Id, SecurityScanComparisonService.ScanEvidenceCompleteness>{
                topIssuesScan.Id => SecurityScanComparisonService.buildScanEvidenceCompleteness(
                    topIssuesScan
                ),
                everythingScan.Id => SecurityScanComparisonService.buildScanEvidenceCompleteness(
                    everythingScan
                ),
                historicalBlankScan.Id => SecurityScanComparisonService.buildScanEvidenceCompleteness(
                    historicalBlankScan
                ),
                warningScan.Id => SecurityScanComparisonService.buildScanEvidenceCompleteness(
                    warningScan
                )
            };

            Test.startTest();
            List<SecurityObservatoryController.ScanOption> options = getComparisonScanOptionsAsViewer();
            Test.stopTest();

            System.assertEquals(50, options.size());
            System.assert(options[0].createdDate >= options[1].createdDate);

            Boolean foundWarningScan = false;
            Boolean foundTopIssuesScan = false;
            Boolean foundEverythingScan = false;
            Boolean foundHistoricalBlankScan = false;

            for (SecurityObservatoryController.ScanOption option : options) {
                System.assertEquals(localSourceOrg.Id, option.sourceOrgId);
                System.assert(
                    option.status == 'Completed' ||
                        option.status == 'Completed With Warnings'
                );
                System.assert(!String.isBlank(option.label));
                System.assert(option.label.contains(option.name));
                System.assert(option.label.contains(option.status));
                System.assertEquals(0, option.scannerErrorCount);

                if (expectedEvidenceByScanId.containsKey(option.scanId)) {
                    assertComparisonScanOptionEvidence(
                        option,
                        expectedEvidenceByScanId.get(option.scanId)
                    );
                } else {
                    System.assertEquals(false, option.hasIncompleteEvidence);
                    System.assertEquals('complete', option.evidenceState);
                    System.assertEquals('Complete', option.evidenceStateLabel);
                }

                if (option.scanId == topIssuesScan.Id) {
                    foundTopIssuesScan = true;
                } else if (option.scanId == everythingScan.Id) {
                    foundEverythingScan = true;
                } else if (option.scanId == historicalBlankScan.Id) {
                    foundHistoricalBlankScan = true;
                } else if (option.scanId == warningScan.Id) {
                    foundWarningScan = true;
                }
            }

            System.assertEquals(true, foundWarningScan);
            System.assertEquals(true, foundTopIssuesScan);
            System.assertEquals(true, foundEverythingScan);
            System.assertEquals(true, foundHistoricalBlankScan);
            System.assertEquals(
                null,
                historicalBlankScan.EffectiveEvidenceLevel__c
            );
        }
    }

    @IsTest
    static void comparisonControllerCompareScansRejectsCrossSourceOrgComparison() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c firstSourceOrg = createComparisonSourceOrg(
                UserInfo.getOrganizationId(),
                'Controller Compare Rejected Org A',
                true
            );
            Security_Source_Org__c secondSourceOrg = createComparisonSourceOrg(
                'ORG_TEST_0006',
                'Controller Compare Rejected Org B',
                false
            );
            Security_Scan__c baselineScan = createComparisonScan(
                firstSourceOrg,
                'CTRL-CMP-REJECT-A',
                -20,
                'Completed'
            );
            Security_Scan__c currentScan = createComparisonScan(
                secondSourceOrg,
                'CTRL-CMP-REJECT-B',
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
    static void entitlementControllerMethodsReturnLatestAndSelectedPreviewResults() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            resetEntitlementTestOverrides();
            Security_Scan__c scan = createScan('SEC-ENTITLEMENT');
            Security_Asset__c assetRecord = createAsset();
            createAssetSource(assetRecord.Id);
            createRequiredRole(assetRecord.Id);

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildEntitlementUserContext(
                    (Id) UserInfo.getUserId(),
                    'Controller SDR User',
                    'SDR'
                )
            };
            SecurityEntitlementComparisonService.testConnectedAppAccessRecords = new List<SecurityEntitlementComparisonService.ActualAccessRecord>{
                buildEntitlementAccess(
                    (Id) UserInfo.getUserId(),
                    'Controller SDR User',
                    'SDR',
                    assetRecord
                )
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult latestResult = getLatestEntitlementComparisonAsViewer();
            SecurityEntitlementComparisonService.EntitlementComparisonResult selectedResult = getEntitlementComparisonAsViewer(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(scan.Id, latestResult.scanId);
            System.assertEquals(scan.Id, selectedResult.scanId);
            System.assertEquals(1, latestResult.activeUserCount);
            System.assertEquals(1, selectedResult.roleSummaries.size());
            System.assertEquals(0, latestResult.missingAccessCount);
            System.assertEquals(0, latestResult.unexpectedAccessCount);

            resetEntitlementTestOverrides();
        }
    }

    @IsTest
    static void financeEntitlementControllerMethodsFailClosedWithoutAssignmentDisclosure() {
        User financeUser = SecurityObservatoryTestAccess.createFinanceReaderUser(
            'entfin'
        );

        System.runAs(financeUser) {
            resetEntitlementTestOverrides();
            Security_Scan__c scan = createScan('SEC-ENTITLEMENT-FINANCE');
            String packageLicenceId = '050000000000145';
            String permissionSetLicenceId = '0PL000000000146';

            Security_Asset__c packageAsset = createAsset(
                'Finance Package Licence',
                'PackageLicense:' + packageLicenceId
            );
            packageAsset.AssetType__c = 'Managed Package';
            Database.update(packageAsset, AccessLevel.SYSTEM_MODE);
            createAssetSource(
                packageAsset.Id,
                packageLicenceId,
                'Finance Package Licence'
            );
            createRequiredRole(packageAsset.Id);

            Security_Asset__c permissionSetAsset = createAsset(
                'Finance Permission Set Licence',
                'PermissionSetLicense:' + permissionSetLicenceId
            );
            permissionSetAsset.AssetType__c = 'Permission Set';
            Database.update(permissionSetAsset, AccessLevel.SYSTEM_MODE);
            createAssetSource(
                permissionSetAsset.Id,
                permissionSetLicenceId,
                'Finance Permission Set Licence'
            );
            createRequiredRole(permissionSetAsset.Id);

            Set<Id> licenceAssetIds = new Set<Id>{
                packageAsset.Id,
                permissionSetAsset.Id
            };
            List<Security_Asset_Source__c> licenceSources = [
                SELECT
                    Id,
                    SourceRecordId__c,
                    SourceType__c,
                    SourceObjectApiName__c,
                    LicenceSource__c
                FROM Security_Asset_Source__c
                WHERE SecurityAsset__c IN :licenceAssetIds
            ];
            for (Security_Asset_Source__c licenceSource : licenceSources) {
                Boolean isPackage =
                    licenceSource.SourceRecordId__c == packageLicenceId;
                licenceSource.SourceType__c = isPackage
                    ? 'Package License'
                    : 'Permission Set License';
                licenceSource.SourceObjectApiName__c = isPackage
                    ? 'PackageLicense'
                    : 'PermissionSetLicense';
                licenceSource.LicenceSource__c = isPackage
                    ? 'Package License'
                    : 'Permission Set License';
            }
            Database.update(licenceSources, AccessLevel.SYSTEM_MODE);

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildEntitlementUserContext(
                    (Id) UserInfo.getUserId(),
                    UserInfo.getUserName(),
                    'Finance Reviewer'
                )
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult selectedResult = SecurityObservatoryController.getEntitlementComparison(
                scan.Id
            );
            SecurityEntitlementComparisonService.EntitlementComparisonResult latestResult = SecurityObservatoryController.getLatestEntitlementComparison();
            Test.stopTest();

            Set<String> packageDeferredWarnings = new Set<String>{
                'Package Licence access was deferred because no package licence source identifiers were available on the configured assets.',
                'Package Licence access was deferred because UserPackageLicense is not available in this org.',
                'Package Licence access was deferred because required data could not be read safely.',
                'Package Licence access was deferred because no safe query-row headroom remained for a live assignment read.',
                'Package Licence access was deferred because the live assignment population exceeded the safe comparison limit of 1,000 rows, so a partial population was not compared.',
                'Package Licence access was deferred because UserPackageLicense could not be queried safely.'
            };
            Set<String> permissionSetDeferredWarnings = new Set<String>{
                'Permission Set Licence access was deferred because no permission set licence source identifiers were available on the configured assets.',
                'Permission Set Licence access was deferred because PermissionSetLicenseAssign is not available in this org.',
                'Permission Set Licence access was deferred because required data could not be read safely.',
                'Permission Set Licence access was deferred because no safe query-row headroom remained for a live assignment read.',
                'Permission Set Licence access was deferred because the live assignment population exceeded the safe comparison limit of 1,000 rows, so a partial population was not compared.',
                'Permission Set Licence access was deferred because PermissionSetLicenseAssign could not be queried safely.'
            };
            Set<String> approvedWarnings = new Set<String>();
            approvedWarnings.addAll(packageDeferredWarnings);
            approvedWarnings.addAll(permissionSetDeferredWarnings);

            System.assertEquals(
                JSON.serialize(selectedResult),
                JSON.serialize(latestResult),
                'Selected and latest entitlement endpoints must agree for the same scan.'
            );

            for (
                SecurityEntitlementComparisonService.EntitlementComparisonResult result : new List<SecurityEntitlementComparisonService.EntitlementComparisonResult>{
                    selectedResult,
                    latestResult
                }
            ) {
                System.assertEquals(scan.Id, result.scanId);
                for (String warning : result.warnings) {
                    System.assert(
                        approvedWarnings.contains(warning),
                        'Only approved sanitised entitlement warnings may be returned: ' +
                        warning
                    );
                }

                System.assertEquals(0, result.missingAccessCount);
                System.assertEquals(0, result.unexpectedAccessCount);
                System.assertEquals(0, result.overLicensedUserCount);
                System.assertEquals(0, result.userDeltas.size());
                String serialisedResult = JSON.serialize(result);
                System.assert(!serialisedResult.contains(packageLicenceId));
                System.assert(
                    !serialisedResult.contains(permissionSetLicenceId)
                );
                System.assert(!serialisedResult.contains('INVALID_'));
                System.assert(!serialisedResult.contains('QueryException'));
                System.assert(!serialisedResult.contains('DmlException'));
                System.assert(!serialisedResult.contains('RAW_'));
            }

            resetEntitlementTestOverrides();
        }
    }

    @IsTest
    static void entitlementControllerMethodsSurfacePreviewWarnings() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            resetEntitlementTestOverrides();
            Security_Scan__c scan = createScan('SEC-ENTITLEMENT-WARN');
            Security_Asset__c assetRecord = createAsset();
            createAssetSource(assetRecord.Id);
            createRequiredRole(assetRecord.Id);

            SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = new List<String>{
                'Functional_Role__c'
            };
            SecurityEntitlementComparisonService.testActiveUsers = new List<SecurityEntitlementComparisonService.UserContext>{
                buildEntitlementUserContext(
                    (Id) UserInfo.getUserId(),
                    'Controller Warning User',
                    'SDR'
                )
            };

            Test.startTest();
            SecurityEntitlementComparisonService.EntitlementComparisonResult result = getEntitlementComparisonAsViewer(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(0, result.userDeltas.size());
            System.assert(
                result.warnings[0].contains('Connected App access was deferred')
            );

            resetEntitlementTestOverrides();
        }
    }

    @IsTest
    static void comparisonControllerLatestComparisonHandlesMissingPreviousScan() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c sourceOrg = createComparisonSourceOrg(
                UserInfo.getOrganizationId(),
                'Controller Latest Comparison Empty State Org',
                true
            );
            Security_Scan__c currentScan = createComparisonScan(
                sourceOrg,
                'CTRL-CMP-NO-PREVIOUS',
                -5,
                'Completed'
            );

            Test.startTest();
            SecurityScanComparisonService.ComparisonResult result = getLatestComparisonAsViewer();
            Test.stopTest();

            System.assertEquals('Unavailable', result.status);
            System.assertEquals(currentScan.Id, result.currentScanId);
            System.assertEquals(null, result.baselineScanId);
            System.assert(result.message.contains('previous completed scan'));
        }
    }

    @IsTest
    static void comparisonControllerMethodsReturnBoundedResults() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Source_Org__c sourceOrg = createComparisonSourceOrg(
                UserInfo.getOrganizationId(),
                'Controller Bound Comparison Org',
                true
            );
            Security_Scan__c baselineScan = createComparisonScan(
                sourceOrg,
                'CTRL-CMP-BOUNDS-BASELINE',
                -20,
                'Completed'
            );
            Security_Scan__c currentScan = createComparisonScan(
                sourceOrg,
                'CTRL-CMP-BOUNDS-CURRENT',
                -5,
                'Completed'
            );

            List<Security_Metric__c> metrics = new List<Security_Metric__c>();
            List<Security_Finding__c> findings = new List<Security_Finding__c>();
            List<Security_Asset__c> assets = new List<Security_Asset__c>();

            for (Integer i = 0; i < 105; i++) {
                metrics.add(
                    buildComparisonMetric(
                        currentScan.Id,
                        'comparison.metric.' + i,
                        'Comparison Metric ' + i,
                        i,
                        i
                    )
                );
            }

            for (Integer i = 0; i < 205; i++) {
                findings.add(
                    buildComparisonFinding(
                        currentScan.Id,
                        'comparison.finding.' + i,
                        'comparison.finding.' + i + '.fp',
                        'Comparison Finding ' + i,
                        'Medium',
                        SecurityEvidenceType.INFERRED
                    )
                );
                assets.add(
                    buildComparisonAsset(
                        'Comparison Asset ' + i,
                        'comparison.asset.' + i
                    )
                );
            }

            SecurityObservatoryTestAccess.insertMetrics(metrics);
            SecurityObservatoryTestAccess.insertFindings(findings);
            SecurityObservatoryTestAccess.insertAssets(assets);
            List<Security_Asset_Snapshot__c> snapshots = new List<Security_Asset_Snapshot__c>();
            for (Security_Asset__c assetRecord : assets) {
                snapshots.add(
                    buildComparisonSnapshot(
                        currentScan.Id,
                        assetRecord.Id,
                        assetRecord.AssetKey__c,
                        assetRecord.Name,
                        assetRecord.AssetKey__c + '-hash'
                    )
                );
            }
            SecurityObservatoryTestAccess.insertAssetSnapshots(snapshots);
            Test.startTest();
            SecurityScanComparisonService.ComparisonResult result = compareScansAsViewer(
                baselineScan.Id,
                currentScan.Id
            );
            Test.stopTest();

            System.assertEquals('Ready', result.status);
            System.assertEquals(105, result.metricDeltaCount);
            System.assertEquals(true, result.metricDeltasTruncated);
            System.assertEquals(
                SecurityScanComparisonService.MAX_METRIC_DELTAS,
                result.metricDeltas.size()
            );
            System.assertEquals(205, result.newFindingCount);
            System.assertEquals(true, result.findingDeltasTruncated);
            System.assertEquals(
                SecurityScanComparisonService.MAX_FINDING_DELTAS,
                result.findingDeltas.size()
            );
            System.assertEquals(205, result.newAssetCount);
            System.assertEquals(true, result.assetDeltasTruncated);
            System.assertEquals(
                SecurityScanComparisonService.MAX_ASSET_DELTAS,
                result.assetDeltas.size()
            );
        }
    }

    @IsTest
    static void updateFindingReviewStoresReviewedStatusNotesAndAuditFields() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'ctrladm'
        );

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan('SEC-FINDING-REVIEW-UPDATE');
            Security_Finding__c finding = insertFinding(scan.Id);

            Test.startTest();
            SecurityObservatoryController.FindingReviewResult result = updateFindingReviewAsAdmin(
                finding.Id,
                'Reviewed',
                '  Reviewed manually with no remediation.  ',
                Date.today().addDays(30)
            );
            Test.stopTest();

            Security_Finding__c updatedFinding = [
                SELECT
                    Status__c,
                    Review_Notes__c,
                    ReviewedBy__c,
                    ReviewedAt__c,
                    Risk_Accepted_Until__c,
                    Evidence__c,
                    Recommendation__c
                FROM Security_Finding__c
                WHERE Id = :finding.Id
                LIMIT 1
            ];

            System.assertEquals('Reviewed', updatedFinding.Status__c);
            System.assertEquals(
                'Reviewed manually with no remediation.',
                updatedFinding.Review_Notes__c
            );
            System.assertEquals(
                result.reviewedById,
                updatedFinding.ReviewedBy__c
            );
            System.assertNotEquals(null, updatedFinding.ReviewedAt__c);
            System.assertEquals(null, updatedFinding.Risk_Accepted_Until__c);
            System.assertEquals(
                'Test evidence. No secrets or session values are stored.',
                updatedFinding.Evidence__c
            );
            System.assertEquals(
                'Test recommendation.',
                updatedFinding.Recommendation__c
            );
            System.assertEquals(finding.Id, result.findingId);
            System.assertEquals('Reviewed', result.reviewStatus);
            System.assertEquals(
                'Reviewed manually with no remediation.',
                result.reviewNotes
            );
            System.assertNotEquals(null, result.reviewedById);
            System.assertNotEquals(null, result.reviewedByName);
            System.assertNotEquals(null, result.reviewedAt);
            System.assertEquals(null, result.riskAcceptedUntil);
            System.assertEquals('Finding review saved.', result.message);
        }
    }

    @IsTest
    static void updateFindingReviewSupportsAcceptedRiskAndClearsExpiryWhenStatusChanges() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'ctrladm'
        );

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan('SEC-FINDING-REVIEW-RISK');
            Security_Finding__c finding = insertFinding(scan.Id);
            Date acceptedUntil = Date.today().addDays(14);

            Test.startTest();
            SecurityObservatoryController.FindingReviewResult acceptedRiskResult = updateFindingReviewAsAdmin(
                finding.Id,
                'Accepted Risk',
                'Accepted while compensating controls are documented.',
                acceptedUntil
            );
            SecurityObservatoryController.FindingReviewResult needsActionResult = updateFindingReviewAsAdmin(
                finding.Id,
                'Needs Action',
                'Follow-up is still required.',
                Date.today().addDays(45)
            );
            Test.stopTest();

            Security_Finding__c updatedFinding = [
                SELECT Status__c, Review_Notes__c, Risk_Accepted_Until__c
                FROM Security_Finding__c
                WHERE Id = :finding.Id
                LIMIT 1
            ];

            System.assertEquals(
                'Accepted Risk',
                acceptedRiskResult.reviewStatus
            );
            System.assertEquals(
                acceptedUntil,
                acceptedRiskResult.riskAcceptedUntil
            );
            System.assertEquals('Needs Action', needsActionResult.reviewStatus);
            System.assertEquals(null, needsActionResult.riskAcceptedUntil);
            System.assertEquals('Needs Action', updatedFinding.Status__c);
            System.assertEquals(
                'Follow-up is still required.',
                updatedFinding.Review_Notes__c
            );
            System.assertEquals(null, updatedFinding.Risk_Accepted_Until__c);
        }
    }

    @IsTest
    static void updateFindingReviewNormalisesBlankAndLongInputs() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'ctrladm'
        );

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan('SEC-FINDING-REVIEW-NORMALISE');
            Security_Finding__c finding = insertFinding(scan.Id);
            Boolean caughtBlankStatus = false;

            try {
                SecurityObservatoryController.updateFindingReview(
                    finding.Id,
                    '   ',
                    'Blank statuses must be rejected.',
                    null
                );
                System.assert(false, 'Expected a blank status to be rejected.');
            } catch (AuraHandledException caughtException) {
                caughtBlankStatus = true;
                System.assertNotEquals(null, caughtException);
            }

            Integer maxLength = Security_Finding__c.Review_Notes__c.getDescribe()
                .getLength();
            String longNotes = '';

            while (longNotes.length() <= maxLength) {
                longNotes += '0123456789';
            }

            Test.startTest();
            SecurityObservatoryController.FindingReviewResult blankNotesResult = SecurityObservatoryController.updateFindingReview(
                finding.Id,
                'Reviewed',
                '   ',
                null
            );
            SecurityObservatoryController.FindingReviewResult longNotesResult = SecurityObservatoryController.updateFindingReview(
                finding.Id,
                'Reviewed',
                longNotes,
                null
            );
            Test.stopTest();

            System.assertEquals(true, caughtBlankStatus);
            System.assertEquals(null, blankNotesResult.reviewNotes);
            System.assertEquals(
                maxLength,
                longNotesResult.reviewNotes.length()
            );
        }
    }

    @IsTest
    static void updateFindingReviewRejectsInvalidStatus() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'ctrladm'
        );

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan('SEC-FINDING-REVIEW-INVALID');
            Security_Finding__c finding = insertFinding(scan.Id);
            Boolean caughtExpectedException = false;

            try {
                updateFindingReviewAsAdmin(
                    finding.Id,
                    'Open',
                    'This status is not part of the manual review workflow.',
                    null
                );
                System.assert(
                    false,
                    'Expected an AuraHandledException for invalid review status.'
                );
            } catch (AuraHandledException caughtException) {
                caughtExpectedException = true;
                System.assertNotEquals(null, caughtException);
            }

            Security_Finding__c unchangedFinding = [
                SELECT
                    Status__c,
                    Review_Notes__c,
                    ReviewedBy__c,
                    ReviewedAt__c,
                    Risk_Accepted_Until__c
                FROM Security_Finding__c
                WHERE Id = :finding.Id
                LIMIT 1
            ];

            System.assertEquals(true, caughtExpectedException);
            System.assertEquals('New', unchangedFinding.Status__c);
            System.assertEquals(null, unchangedFinding.Review_Notes__c);
            System.assertEquals(null, unchangedFinding.ReviewedBy__c);
            System.assertEquals(null, unchangedFinding.ReviewedAt__c);
            System.assertEquals(null, unchangedFinding.Risk_Accepted_Until__c);
        }
    }

    @IsTest
    static void updateFindingReviewRejectsNullFindingId() {
        Boolean caughtExpectedException = false;

        try {
            updateFindingReviewAsAdmin(
                null,
                'Reviewed',
                'Null finding ids must be rejected.',
                null
            );
            System.assert(
                false,
                'Expected an AuraHandledException for a missing finding id.'
            );
        } catch (AuraHandledException caughtException) {
            caughtExpectedException = true;
            System.assertNotEquals(null, caughtException);
        }

        System.assertEquals(true, caughtExpectedException);
    }

    @IsTest
    static void updateFindingReviewRejectsDeletedFinding() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'ctrladm'
        );

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan('SEC-FINDING-REVIEW-DELETED');
            Security_Finding__c finding = insertFinding(scan.Id);
            Database.delete(finding, AccessLevel.SYSTEM_MODE);
            Boolean caughtExpectedException = false;

            try {
                SecurityObservatoryController.updateFindingReview(
                    finding.Id,
                    'Reviewed',
                    'Deleted findings cannot be reviewed.',
                    null
                );
                System.assert(
                    false,
                    'Expected a deleted finding to fail safely.'
                );
            } catch (AuraHandledException expectedException) {
                caughtExpectedException = true;
                System.assertNotEquals(null, expectedException);
            }

            System.assertEquals(true, caughtExpectedException);
        }
    }

    @IsTest
    static void updateFindingReviewRejectsViewerWithoutEditAccess() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'ctrladm'
        );
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'viewerrev'
        );

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan('SEC-FINDING-REVIEW-VIEWER');
            Security_Finding__c finding = insertFinding(scan.Id);
            Boolean caughtExpectedException = false;

            System.runAs(viewerUser) {
                try {
                    SecurityObservatoryController.updateFindingReview(
                        finding.Id,
                        'Reviewed',
                        'Viewer attempted to review.',
                        null
                    );
                    System.assert(
                        false,
                        'Expected an AuraHandledException for missing update access.'
                    );
                } catch (AuraHandledException caughtException) {
                    caughtExpectedException = true;
                    System.assertNotEquals(null, caughtException);
                }
            }

            Security_Finding__c unchangedFinding = [
                SELECT
                    Status__c,
                    Review_Notes__c,
                    ReviewedBy__c,
                    ReviewedAt__c,
                    Risk_Accepted_Until__c
                FROM Security_Finding__c
                WHERE Id = :finding.Id
                LIMIT 1
            ];

            System.assertEquals(true, caughtExpectedException);
            System.assertEquals('New', unchangedFinding.Status__c);
            System.assertEquals(null, unchangedFinding.Review_Notes__c);
            System.assertEquals(null, unchangedFinding.ReviewedBy__c);
            System.assertEquals(null, unchangedFinding.ReviewedAt__c);
            System.assertEquals(null, unchangedFinding.Risk_Accepted_Until__c);
        }
    }

    @IsTest
    static void getDashboardByScanIdDefaultsBlankFindingStatusToNew() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-FINDING-REVIEW-LEGACY');
            Security_Finding__c finding = insertFinding(scan.Id);
            finding.Status__c = null;
            finding.Review_Notes__c = 'Legacy manual review note.';
            finding.ReviewedBy__c = UserInfo.getUserId();
            finding.ReviewedAt__c = System.now();
            finding.Risk_Accepted_Until__c = Date.today().addDays(7);
            Database.update(finding, AccessLevel.SYSTEM_MODE);
            Test.startTest();
            SecurityObservatoryController.DashboardResponse response = getDashboardByScanIdAsViewer(
                scan.Id
            );
            Test.stopTest();

            System.assertEquals(1, response.findings.size());
            System.assertEquals('New', response.findings[0].status);
            System.assertEquals(
                'Legacy manual review note.',
                response.findings[0].reviewNotes
            );
            System.assertEquals(
                UserInfo.getUserId(),
                response.findings[0].reviewedById
            );
            System.assertNotEquals(null, response.findings[0].reviewedAt);
            System.assertEquals(
                Date.today().addDays(7),
                response.findings[0].riskAcceptedUntil
            );
            System.assertNotEquals(null, response.findings[0].canEditReview);
        }
    }

    private class StubRecoveryAsyncJobGateway extends SecurityScanRecoveryService.AsyncJobGateway {
        private Boolean querySucceeded;
        private Integer activeJobCount;

        StubRecoveryAsyncJobGateway(
            Boolean querySucceeded,
            Integer activeJobCount
        ) {
            this.querySucceeded = querySucceeded;
            this.activeJobCount = activeJobCount;
        }

        protected override SecurityScanRecoveryService.AsyncJobSnapshot getActiveScanLifecycleJobSnapshot() {
            SecurityScanRecoveryService.AsyncJobSnapshot snapshot = new SecurityScanRecoveryService.AsyncJobSnapshot();
            snapshot.querySucceeded = querySucceeded;
            snapshot.activeJobCount = activeJobCount;
            return snapshot;
        }
    }

    private class AuraThrowingSchedulerGateway extends SecurityScheduledScanService.SchedulerGateway {
        protected override List<SecurityScheduledScanService.ScheduledJobSnapshot> getJobsByName(
            String jobName
        ) {
            throw new AuraHandledException('Forced handled scheduler failure.');
        }
    }

    private class GenericThrowingSchedulerGateway extends SecurityScheduledScanService.SchedulerGateway {
        protected override List<SecurityScheduledScanService.ScheduledJobSnapshot> getJobsByName(
            String jobName
        ) {
            throw new ForcedSchedulerGatewayException(
                'Forced unexpected scheduler failure.'
            );
        }
    }

    private class ForcedSchedulerGatewayException extends Exception {
    }

    private static Security_Scan__c createScan(String correlationId) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Completed';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now().addMinutes(-1);
        scan.CompletedAt__c = System.now();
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
        return [
            SELECT Id, Name
            FROM Security_Scan__c
            WHERE Id = :scan.Id
            LIMIT 1
        ];
    }

    private static Boolean isRunningAsAliasPrefix(String aliasPrefix) {
        String username = UserInfo.getUserName();
        return username != null &&
            username.length() >= aliasPrefix.length() &&
            username.substring(0, aliasPrefix.length()) == aliasPrefix;
    }

    private static SecurityObservatoryController.DashboardResponse getLatestDashboardAsViewer() {
        if (isRunningAsAliasPrefix('ctrlvw')) {
            return SecurityObservatoryController.getLatestDashboard();
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlvw'
        );
        SecurityObservatoryController.DashboardResponse response;

        System.runAs(viewerUser) {
            response = SecurityObservatoryController.getLatestDashboard();
        }

        return response;
    }

    private static SecurityObservatoryController.DashboardResponse getDashboardByScanIdAsViewer(
        Id scanId
    ) {
        if (isRunningAsAliasPrefix('ctrlvw')) {
            return SecurityObservatoryController.getDashboardByScanId(scanId);
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlid'
        );
        SecurityObservatoryController.DashboardResponse response;

        System.runAs(viewerUser) {
            response = SecurityObservatoryController.getDashboardByScanId(
                scanId
            );
        }

        return response;
    }

    private static List<SecurityObservatoryController.AssetRow> getAssetsForDashboardAsViewer() {
        if (isRunningAsAliasPrefix('ctrlvw')) {
            return SecurityObservatoryController.getAssetsForDashboard();
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlast'
        );
        List<SecurityObservatoryController.AssetRow> rows;

        System.runAs(viewerUser) {
            rows = SecurityObservatoryController.getAssetsForDashboard();
        }

        return rows;
    }

    private static SecurityObservatoryController.PagedScanDetailResponse getMetricDetailsPageAsViewer(
        Id scanId,
        String metricKey,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        if (isRunningAsAliasPrefix('ctrlvw')) {
            return SecurityObservatoryController.getMetricDetailsPage(
                scanId,
                metricKey,
                searchTerm,
                cursor,
                pageSize
            );
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlmet'
        );
        SecurityObservatoryController.PagedScanDetailResponse response;

        System.runAs(viewerUser) {
            response = SecurityObservatoryController.getMetricDetailsPage(
                scanId,
                metricKey,
                searchTerm,
                cursor,
                pageSize
            );
        }

        return response;
    }

    private static SecurityObservatoryController.PagedScanDetailResponse getFindingDetailsPageAsViewer(
        Id scanId,
        String findingKey,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        if (isRunningAsAliasPrefix('ctrlvw')) {
            return SecurityObservatoryController.getFindingDetailsPage(
                scanId,
                findingKey,
                searchTerm,
                cursor,
                pageSize
            );
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlfin'
        );
        SecurityObservatoryController.PagedScanDetailResponse response;

        System.runAs(viewerUser) {
            response = SecurityObservatoryController.getFindingDetailsPage(
                scanId,
                findingKey,
                searchTerm,
                cursor,
                pageSize
            );
        }

        return response;
    }

    private static SecurityObservatoryController.PagedAssetSourceResponse getAssetSourcesForAssetPageAsViewer(
        Id assetId,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        if (isRunningAsAliasPrefix('ctrlvw')) {
            return SecurityObservatoryController.getAssetSourcesForAssetPage(
                assetId,
                searchTerm,
                cursor,
                pageSize
            );
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlsrc'
        );
        SecurityObservatoryController.PagedAssetSourceResponse response;

        System.runAs(viewerUser) {
            response = SecurityObservatoryController.getAssetSourcesForAssetPage(
                assetId,
                searchTerm,
                cursor,
                pageSize
            );
        }

        return response;
    }

    private static SecurityObservatoryController.PagedAssetSourceResponse getAssetSourcesByTypePageAsViewer(
        String sourceType,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        if (isRunningAsAliasPrefix('ctrlvw')) {
            return SecurityObservatoryController.getAssetSourcesByTypePage(
                sourceType,
                searchTerm,
                cursor,
                pageSize
            );
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrltyp'
        );
        SecurityObservatoryController.PagedAssetSourceResponse response;

        System.runAs(viewerUser) {
            response = SecurityObservatoryController.getAssetSourcesByTypePage(
                sourceType,
                searchTerm,
                cursor,
                pageSize
            );
        }

        return response;
    }

    private static SecurityObservatoryController.PagedAssetUsageResponse getAssetUsagesForAssetPageAsViewer(
        Id scanId,
        Id assetId,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        if (isRunningAsAliasPrefix('ctrlvw')) {
            return SecurityObservatoryController.getAssetUsagesForAssetPage(
                scanId,
                assetId,
                searchTerm,
                cursor,
                pageSize
            );
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrluse'
        );
        SecurityObservatoryController.PagedAssetUsageResponse response;

        System.runAs(viewerUser) {
            response = SecurityObservatoryController.getAssetUsagesForAssetPage(
                scanId,
                assetId,
                searchTerm,
                cursor,
                pageSize
            );
        }

        return response;
    }

    private static SecurityObservatoryController.PagedAssetUsageResponse getOAuthAssetUsagesPageAsViewer(
        Id scanId,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        if (isRunningAsAliasPrefix('ctrlvw')) {
            return SecurityObservatoryController.getOAuthAssetUsagesPage(
                scanId,
                searchTerm,
                cursor,
                pageSize
            );
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrluty'
        );
        SecurityObservatoryController.PagedAssetUsageResponse response;

        System.runAs(viewerUser) {
            response = SecurityObservatoryController.getOAuthAssetUsagesPage(
                scanId,
                searchTerm,
                cursor,
                pageSize
            );
        }

        return response;
    }

    private static SecurityObservatoryController.PagedRequiredRoleResponse getRequiredRolesForAssetPageAsViewer(
        Id assetId,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        if (isRunningAsAliasPrefix('ctrlvw')) {
            return SecurityObservatoryController.getRequiredRolesForAssetPage(
                assetId,
                searchTerm,
                cursor,
                pageSize
            );
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlrol'
        );
        SecurityObservatoryController.PagedRequiredRoleResponse response;

        System.runAs(viewerUser) {
            response = SecurityObservatoryController.getRequiredRolesForAssetPage(
                assetId,
                searchTerm,
                cursor,
                pageSize
            );
        }

        return response;
    }

    private static SecurityScanComparisonService.ComparisonResult getLatestComparisonAsViewer() {
        if (isRunningAsAliasPrefix('ctrlvw')) {
            return SecurityObservatoryController.getLatestComparison();
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlcmp'
        );
        SecurityScanComparisonService.ComparisonResult result;

        System.runAs(viewerUser) {
            result = SecurityObservatoryController.getLatestComparison();
        }

        return result;
    }

    private static SecurityScanComparisonService.ComparisonResult compareScansAsViewer(
        Id baselineScanId,
        Id currentScanId
    ) {
        if (isRunningAsAliasPrefix('ctrlvw')) {
            return SecurityObservatoryController.compareScans(
                baselineScanId,
                currentScanId
            );
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlsel'
        );
        SecurityScanComparisonService.ComparisonResult result;

        System.runAs(viewerUser) {
            result = SecurityObservatoryController.compareScans(
                baselineScanId,
                currentScanId
            );
        }

        return result;
    }

    private static List<SecurityObservatoryController.ScanOption> getComparisonScanOptionsAsViewer() {
        if (isRunningAsAliasPrefix('ctrlvw')) {
            return SecurityObservatoryController.getComparisonScanOptions();
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlopt'
        );
        List<SecurityObservatoryController.ScanOption> options;

        System.runAs(viewerUser) {
            options = SecurityObservatoryController.getComparisonScanOptions();
        }

        return options;
    }

    private static SecurityEntitlementComparisonService.EntitlementComparisonResult getLatestEntitlementComparisonAsViewer() {
        if (isRunningAsAliasPrefix('ctrlvw')) {
            return SecurityObservatoryController.getLatestEntitlementComparison();
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlent'
        );
        SecurityEntitlementComparisonService.EntitlementComparisonResult result;

        System.runAs(viewerUser) {
            result = SecurityObservatoryController.getLatestEntitlementComparison();
        }

        return result;
    }

    private static SecurityEntitlementComparisonService.EntitlementComparisonResult getEntitlementComparisonAsViewer(
        Id scanId
    ) {
        if (isRunningAsAliasPrefix('ctrlvw')) {
            return SecurityObservatoryController.getEntitlementComparison(
                scanId
            );
        }

        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'ctrlen2'
        );
        SecurityEntitlementComparisonService.EntitlementComparisonResult result;

        System.runAs(viewerUser) {
            result = SecurityObservatoryController.getEntitlementComparison(
                scanId
            );
        }

        return result;
    }

    private static SecurityObservatoryController.FindingReviewResult updateFindingReviewAsAdmin(
        Id findingId,
        String reviewStatus,
        String reviewNotes,
        Date riskAcceptedUntil
    ) {
        if (isRunningAsAliasPrefix('ctrladm')) {
            return SecurityObservatoryController.updateFindingReview(
                findingId,
                reviewStatus,
                reviewNotes,
                riskAcceptedUntil
            );
        }

        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'ctrlrev'
        );
        SecurityObservatoryController.FindingReviewResult result;

        System.runAs(adminUser) {
            result = SecurityObservatoryController.updateFindingReview(
                findingId,
                reviewStatus,
                reviewNotes,
                riskAcceptedUntil
            );
        }

        return result;
    }

    private static User createAdminUser(String aliasSeed) {
        return SecurityObservatoryTestAccess.createAdminUser(aliasSeed);
    }

    private static void grantFixtureCustomPermissions(
        User userRecord,
        List<String> permissionNames
    ) {
        String uniqueToken = String.valueOf(Crypto.getRandomInteger())
            .replace('-', 'N');
        PermissionSet fixturePermissionSet = new PermissionSet(
            Name = 'SO_Req088_' + uniqueToken,
            Label = 'SO REQ088 Test ' + uniqueToken
        );
        System.runAs(new User(Id = UserInfo.getUserId())) {
            insert fixturePermissionSet;
            for (String permissionName : permissionNames) {
                CustomPermission capability = [
                    SELECT Id
                    FROM CustomPermission
                    WHERE DeveloperName = :permissionName
                    LIMIT 1
                ];
                insert new SetupEntityAccess(
                    ParentId = fixturePermissionSet.Id,
                    SetupEntityId = capability.Id
                );
            }
            insert new PermissionSetAssignment(
                AssigneeId = userRecord.Id,
                PermissionSetId = fixturePermissionSet.Id
            );
        }
    }

    private static String buildSettingsRequest(
        String recordName,
        String evidenceLevel,
        String scanCadence,
        Integer retentionCompletedScans,
        Integer maxRetentionCompletedScans,
        Boolean preserveMonthlyBaseline,
        Boolean allowEverythingInProduction,
        Boolean confirmProductionEverything
    ) {
        return JSON.serialize(
            buildSettingsRequestMap(
                recordName,
                evidenceLevel,
                scanCadence,
                retentionCompletedScans,
                maxRetentionCompletedScans,
                preserveMonthlyBaseline,
                allowEverythingInProduction,
                confirmProductionEverything
            )
        );
    }

    private static Map<String, Object> buildSettingsRequestMap(
        String recordName,
        String evidenceLevel,
        String scanCadence,
        Integer retentionCompletedScans,
        Integer maxRetentionCompletedScans,
        Boolean preserveMonthlyBaseline,
        Boolean allowEverythingInProduction,
        Boolean confirmProductionEverything
    ) {
        return new Map<String, Object>{
            'recordName' => recordName,
            'active' => true,
            'defaultEvidenceLevel' => evidenceLevel,
            'intendedScanCadence' => scanCadence,
            'retentionCompletedScans' => retentionCompletedScans,
            'maxRetentionCompletedScans' => maxRetentionCompletedScans,
            'preserveMonthlyBaseline' => preserveMonthlyBaseline,
            'allowEverythingInProduction' => allowEverythingInProduction,
            'confirmProductionEverything' => confirmProductionEverything
        };
    }

    private static void assertSettingsSaveRejected(
        User userRecord,
        String requestJson
    ) {
        Boolean caughtExpectedException = false;

        System.runAs(userRecord) {
            try {
                SecurityObservatoryController.saveAdminConfiguration(
                    requestJson
                );
                System.assert(false, 'Expected the settings save to fail.');
            } catch (AuraHandledException caughtException) {
                caughtExpectedException = true;
                System.assertNotEquals(null, caughtException);
            }
        }

        System.assertEquals(true, caughtExpectedException);
    }

    private static SecurityAutomatedFreezeAuditService.AuditSnapshot buildAutomatedFreezeAuditSnapshot(
        Datetime createdDate,
        String action,
        String displayText,
        String section,
        String createdByName,
        String createdByUsername
    ) {
        SecurityAutomatedFreezeAuditService.AuditSnapshot snapshot = new SecurityAutomatedFreezeAuditService.AuditSnapshot();
        snapshot.createdDate = createdDate;
        snapshot.action = action;
        snapshot.displayText = displayText;
        snapshot.section = section;
        snapshot.createdByName = createdByName;
        snapshot.createdByUsername = createdByUsername;
        return snapshot;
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

        protected override Security_Observatory_Config__c getDefaultRuntimeOverride() {
            return null;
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

    private class FailingSettingsProvider extends SecurityObservatorySettingsService.SettingsProvider {
        protected override Boolean isProduction() {
            throw new ForcedSettingsProviderException(
                'Forced settings provider failure.'
            );
        }
    }

    private class AuraFailingSettingsProvider extends SecurityObservatorySettingsService.SettingsProvider {
        protected override Boolean isProduction() {
            throw new AuraHandledException('Forced handled provider failure.');
        }
    }

    private class ForcedSettingsProviderException extends Exception {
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

    private static Security_Asset__c createAsset() {
        return createAsset(
            'Test Connected App',
            'ConnectedApplication:0SO_TEST'
        );
    }

    private static Security_Asset__c createAsset(
        String assetName,
        String assetKey
    ) {
        Security_Asset__c assetRecord = new Security_Asset__c();
        assetRecord.Name = assetName;
        assetRecord.AssetKey__c = assetKey;
        assetRecord.AssetType__c = 'Connected App';
        assetRecord.AssetStatus__c = 'Active';
        assetRecord.RiskLevel__c = 'Unknown';
        assetRecord.PubliclyExposed__c = false;
        assetRecord.AuthenticationType__c = 'OAuth 2.0';
        assetRecord.ExternalSystem__c = 'Salesforce';
        assetRecord.PayType__c = 'Paid';
        assetRecord.Vendor__c = 'Example Vendor';
        assetRecord.BusinessOwner__c = UserInfo.getUserId();
        assetRecord.TechnicalOwner__c = UserInfo.getUserId();
        assetRecord.RenewalDate__c = Date.today().addDays(90);
        assetRecord.PurchasedLicenceCount__c = 25;
        assetRecord.AssignedLicenceCount__c = 10;
        assetRecord.LicenceModel__c = 'Per User';
        assetRecord.UsageHealth__c = 'Review';
        assetRecord.Notes__c = 'Commercial review notes.';
        assetRecord.Purpose__c = 'Supports internal analytics review.';
        assetRecord.ReviewStatus__c = 'In Review';
        assetRecord.LastReviewedDate__c = Date.today().addDays(-7);
        assetRecord.CurrentSnapshotHash__c = 'abc123';
        assetRecord.FirstSeenAt__c = System.now();
        assetRecord.LastSeenAt__c = System.now();
        assetRecord.LastChangedAt__c = System.now();
        SecurityObservatoryTestAccess.insertRecord(assetRecord);
        return assetRecord;
    }

    private static void createAssetSource(Id assetId) {
        createAssetSource(assetId, '0SO_TEST', 'Test Connected App');
    }

    private static void createAssetSource(
        Id assetId,
        String sourceRecordId,
        String sourceRecordName
    ) {
        Security_Asset_Source__c sourceRecord = new Security_Asset_Source__c();
        sourceRecord.SecurityAsset__c = assetId;
        sourceRecord.AssetSourceKey__c =
            UserInfo.getOrganizationId() +
            '|ConnectedApplication|' +
            sourceRecordId;
        sourceRecord.SourceOrgId__c = UserInfo.getOrganizationId();
        sourceRecord.SourceOrgName__c = 'Test Org';
        sourceRecord.SourceOrgType__c = 'Sandbox';
        sourceRecord.SourceType__c = 'Connected App';
        sourceRecord.SourceObjectApiName__c = 'ConnectedApplication';
        sourceRecord.SourceRecordId__c = sourceRecordId;
        sourceRecord.SourceRecordName__c = sourceRecordName;
        sourceRecord.SourceStatus__c = 'Active';
        sourceRecord.FirstSeenAt__c = System.now();
        sourceRecord.LastSeenAt__c = System.now();
        sourceRecord.LastChangedAt__c = System.now();
        sourceRecord.SnapshotHash__c = 'abc123' + sourceRecordId;
        sourceRecord.Evidence__c = 'Sanitised source evidence.';
        sourceRecord.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(sourceRecord);
    }

    private static void createAssetUsage(Id scanId, Id assetId) {
        createAssetUsage(
            scanId,
            assetId,
            'admin@example.test',
            'Test Connected App'
        );
    }

    private static void createAssetUsage(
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
        SecurityObservatoryTestAccess.insertRecord(usageRecord);
    }

    private static void createRequiredRole(Id assetId) {
        createRequiredRole(assetId, 'SDR');
    }

    private static void createRequiredRole(Id assetId, String functionalRole) {
        Security_Asset_Required_Role__c roleRecord = new Security_Asset_Required_Role__c();
        roleRecord.SecurityAsset__c = assetId;
        roleRecord.EntitlementKey__c = assetId + '|' + functionalRole;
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

    private static void resetEntitlementTestOverrides() {
        SecurityEntitlementComparisonService.testFunctionalRoleFieldCandidates = null;
        SecurityEntitlementComparisonService.testActiveUsers = null;
        SecurityEntitlementComparisonService.testExcludedActiveUsersWithoutRole = null;
        SecurityEntitlementComparisonService.testConnectedAppAccessRecords = null;
        SecurityEntitlementComparisonService.testPackageAccessRecords = null;
        SecurityEntitlementComparisonService.testPermissionSetAccessRecords = null;
        SecurityEntitlementComparisonService.testSalesforceUserLicenceAccessRecords = null;
    }

    private static SecurityEntitlementComparisonService.UserContext buildEntitlementUserContext(
        Id userId,
        String userName,
        String functionalRole
    ) {
        SecurityEntitlementComparisonService.UserContext context = new SecurityEntitlementComparisonService.UserContext();
        context.userId = userId;
        context.userName = userName;
        context.functionalRole = functionalRole;
        context.functionalRoleKey = functionalRole.toLowerCase();
        context.salesforceUserLicenseName = 'Platform';
        return context;
    }

    private static SecurityEntitlementComparisonService.ActualAccessRecord buildEntitlementAccess(
        Id userId,
        String userName,
        String functionalRole,
        Security_Asset__c assetRecord
    ) {
        SecurityEntitlementComparisonService.ActualAccessRecord accessRecord = new SecurityEntitlementComparisonService.ActualAccessRecord();
        accessRecord.userId = userId;
        accessRecord.userName = userName;
        accessRecord.functionalRole = functionalRole;
        accessRecord.functionalRoleKey = functionalRole.toLowerCase();
        accessRecord.assetId = assetRecord.Id;
        accessRecord.assetName = assetRecord.Name;
        accessRecord.assetKey = assetRecord.AssetKey__c;
        accessRecord.entitlementType = 'Connected App';
        accessRecord.evidenceType = SecurityEvidenceType.OBSERVED;
        accessRecord.summary = 'Observed access for controller test.';
        return accessRecord;
    }

    private static void insertMetric(
        Id scanId,
        String section,
        String metricKey,
        String metricLabel,
        Decimal value,
        String severity,
        Decimal displayOrder
    ) {
        Security_Metric__c metricRecord = new Security_Metric__c();
        metricRecord.SecurityScan__c = scanId;
        metricRecord.ScanDate__c = Date.today();
        metricRecord.Section__c = section;
        metricRecord.MetricKey__c = metricKey;
        metricRecord.MetricLabel__c = metricLabel;
        metricRecord.MetricType__c = 'Count';
        metricRecord.NumberValue__c = value;
        metricRecord.Severity__c = severity;
        metricRecord.DisplayOrder__c = displayOrder;
        metricRecord.Evidence__c = 'Test evidence.';
        metricRecord.Recommendation__c = 'Test recommendation.';
        SecurityObservatoryTestAccess.insertRecord(metricRecord);
    }

    @IsTest
    static void findingsPagesRemainBoundedAndAggregatesCrossTwoHundred() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser('pagevw');
        System.runAs(viewer) {
            Security_Scan__c selectedScan = createScan('PAGE-SELECTED');
            Security_Scan__c otherScan = createScan('PAGE-OTHER');
            Security_Finding__c seed = insertFinding(
                selectedScan.Id,
                'user.page-finding-seed'
            );
            seed.CanonicalDomain__c = SecurityScannerFamilyAttributionService.DOMAIN_IDENTITY_ACCESS;
            seed.ScannerFamilyKey__c = 'user_security';
            SecurityObservatoryTestAccess.updateRecord(seed);
            List<Security_Finding__c> additional = new List<Security_Finding__c>();
            for (Integer index = 1; index < 202; index++) {
                Security_Finding__c row = seed.clone(false, true, false, false);
                row.FindingKey__c = 'user.page-finding-' + index;
                row.FindingFingerprint__c = 'page-fingerprint-' + index;
                row.Severity__c = index < 101 ? 'High' : 'Critical';
                row.RiskScore__c = index == 201 ? null : 8;
                additional.add(row);
            }
            SecurityObservatoryTestAccess.insertFindings(additional);
            insertFinding(otherScan.Id);
            Set<Id> seen = new Set<Id>();
            String cursor;
            Integer total = 0;
            Test.startTest();
            Integer dmlBeforePages = Limits.getDmlStatements();
            for (Integer pageNumber = 0; pageNumber < 5; pageNumber++) {
                SecurityObservatoryController.PagedFindingResponse page = SecurityObservatoryController.getFindingsPage(
                    selectedScan.Id,
                    null,
                    null,
                    null,
                    cursor,
                    50
                );
                System.assert(page.rows.size() <= 50);
                System.assertEquals(101, page.severityCounts.high);
                System.assertEquals(101, page.severityCounts.critical);
                for (SecurityObservatoryController.FindingRow row : page.rows) {
                    System.assert(
                        !seen.contains(row.findingId),
                        'No duplicate page rows.'
                    );
                    seen.add(row.findingId);
                    total++;
                }
                if (pageNumber < 4)
                    System.assertEquals(true, page.hasMore);
                else {
                    System.assertEquals(false, page.hasMore);
                    System.assertEquals(2, page.rows.size());
                    System.assertEquals(null, page.rows[1].riskScore);
                }
                cursor = page.cursor;
            }
            System.assertEquals(
                dmlBeforePages,
                Limits.getDmlStatements(),
                'Findings reads must perform zero DML.'
            );
            Test.stopTest();
            System.assertEquals(202, total);
            System.assertEquals(
                1,
                SecurityObservatoryController.getFindingsPage(
                        selectedScan.Id,
                        null,
                        'all',
                        'all',
                        null,
                        1
                    )
                    .rows.size()
            );
            SecurityObservatoryController.PagedFindingResponse filtered = SecurityObservatoryController.getFindingsPage(
                selectedScan.Id,
                'Critical',
                SecurityScannerFamilyAttributionService.DOMAIN_IDENTITY_ACCESS,
                'user_security',
                null,
                50
            );
            System.assertEquals(50, filtered.rows.size());
            System.assertEquals(101, filtered.severityCounts.critical);
            System.assertEquals(101, filtered.severityCounts.high);
            Boolean cursorRejected = false;
            try {
                SecurityObservatoryController.getFindingsPage(
                    otherScan.Id,
                    null,
                    null,
                    null,
                    filtered.cursor,
                    50
                );
            } catch (AuraHandledException expected) {
                cursorRejected = true;
            }
            System.assert(
                cursorRejected,
                'A cursor cannot cross scan/filter boundaries.'
            );
            cursorRejected = false;
            try {
                SecurityObservatoryController.getFindingsPage(
                    selectedScan.Id,
                    'High',
                    SecurityScannerFamilyAttributionService.DOMAIN_IDENTITY_ACCESS,
                    'user_security',
                    filtered.cursor,
                    50
                );
            } catch (AuraHandledException expected) {
                cursorRejected = true;
            }
            System.assert(
                cursorRejected,
                'A cursor cannot cross severity filters.'
            );
        }
    }

    @IsTest
    static void findingsPageRefreshReadsSavedReviewState() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'ctrladm'
        );
        System.runAs(adminUser) {
            Security_Scan__c scan = createScan('PAGE-REVIEW-REFRESH');
            Security_Finding__c finding = insertFinding(scan.Id);
            SecurityObservatoryController.PagedFindingResponse beforeSave = SecurityObservatoryController.getFindingsPage(
                scan.Id,
                null,
                null,
                null,
                null,
                50
            );
            System.assertEquals(1, beforeSave.rows.size());
            updateFindingReviewAsAdmin(
                finding.Id,
                'Reviewed',
                'Reviewed after page load.',
                null
            );
            Integer dmlBeforeRefresh = Limits.getDmlStatements();
            SecurityObservatoryController.PagedFindingResponse afterSave = SecurityObservatoryController.getFindingsPage(
                scan.Id,
                null,
                null,
                null,
                null,
                50
            );
            System.assertEquals(dmlBeforeRefresh, Limits.getDmlStatements());
            System.assertEquals('Reviewed', afterSave.rows[0].status);
            System.assertEquals(
                'Reviewed after page load.',
                afterSave.rows[0].reviewNotes
            );
        }
    }

    @IsTest
    static void findingsListPagesReachRowsMissingFromGlobalFirstPage() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser('listpg');
        System.runAs(viewer) {
            Security_Scan__c scan = createScan('PAGE-LISTS');
            Security_Scan__c otherScan = createScan('PAGE-LISTS-OTHER');
            Security_Finding__c seed = insertFinding(scan.Id, 'page-list-seed');
            seed.RiskScore__c = 90;
            seed.Severity__c = 'High';
            seed.ScannerFamilyKey__c = 'user_security';
            SecurityObservatoryTestAccess.updateRecord(seed);
            List<Security_Finding__c> additional = new List<Security_Finding__c>();
            for (Integer index = 0; index < 127; index++) {
                Security_Finding__c row = seed.clone(false, true, false, false);
                row.FindingKey__c = 'page-list-' + index;
                row.FindingFingerprint__c = 'page-list-fingerprint-' + index;
                if (index < 23) {
                    row.Severity__c = 'High';
                    row.RiskScore__c = 90;
                    row.ScannerFamilyKey__c = 'user_security';
                } else if (index < 54) {
                    row.Severity__c = 'Medium';
                    row.RiskScore__c = 60;
                    row.ScannerFamilyKey__c = 'salesforce_user_licences';
                } else if (index < 66) {
                    row.Severity__c = 'Medium';
                    row.RiskScore__c = 60;
                    row.ScannerFamilyKey__c = 'permission_set_licences';
                } else {
                    row.Severity__c = 'Medium';
                    row.RiskScore__c = 30;
                    row.ScannerFamilyKey__c = 'user_security';
                }
                additional.add(row);
            }
            SecurityObservatoryTestAccess.insertFindings(additional);
            Test.startTest();
            Integer dmlBefore = Limits.getDmlStatements();
            SecurityObservatoryController.PagedFindingResponse globalPage = SecurityObservatoryController.getFindingsPage(
                scan.Id,
                null,
                null,
                null,
                null,
                50
            );
            System.assertEquals(50, globalPage.rows.size());
            for (SecurityObservatoryController.FindingRow row : globalPage.rows)
                System.assert(
                    !(row.scannerFamilyKey == 'user_security' &&
                    row.storedSeverity == 'Medium'),
                    'The global first page must contain no general Medium row.'
                );
            SecurityObservatoryController.PagedFindingResponse general = SecurityObservatoryController.getFindingsListPage(
                scan.Id,
                null,
                null,
                null,
                'moderate:general',
                null,
                100
            );
            System.assertEquals(61, general.totalCount);
            System.assertEquals(50, general.rows.size());
            System.assertEquals(true, general.hasMore);
            SecurityObservatoryController.PagedFindingResponse last = SecurityObservatoryController.getFindingsListPage(
                scan.Id,
                null,
                null,
                null,
                'moderate:general',
                general.cursor,
                50
            );
            System.assertEquals(11, last.rows.size());
            System.assertEquals(false, last.hasMore);
            System.assertEquals(61, last.totalCount);
            System.assertEquals(
                31,
                SecurityObservatoryController.getFindingsListPage(
                        scan.Id,
                        null,
                        null,
                        null,
                        'moderate:salesforce_user_licences',
                        null,
                        50
                    )
                    .totalCount
            );
            System.assertEquals(
                12,
                SecurityObservatoryController.getFindingsListPage(
                        scan.Id,
                        null,
                        null,
                        null,
                        'moderate:permission_set_licences',
                        null,
                        50
                    )
                    .totalCount
            );
            System.assertEquals(
                dmlBefore,
                Limits.getDmlStatements(),
                'List paging must be read only.'
            );
            Boolean rejected = false;
            try {
                SecurityObservatoryController.getFindingsListPage(
                    scan.Id,
                    null,
                    null,
                    null,
                    'moderate:salesforce_user_licences',
                    general.cursor,
                    50
                );
            } catch (AuraHandledException expected) {
                rejected = true;
            }
            System.assert(rejected, 'A cursor cannot cross list boundaries.');
            rejected = false;
            try {
                SecurityObservatoryController.getFindingsListPage(
                    otherScan.Id,
                    null,
                    null,
                    null,
                    'moderate:general',
                    general.cursor,
                    50
                );
            } catch (AuraHandledException expected) {
                rejected = true;
            }
            System.assert(rejected, 'A cursor cannot cross scan boundaries.');
            rejected = false;
            try {
                SecurityObservatoryController.getFindingsListPage(
                    scan.Id,
                    'Medium',
                    null,
                    null,
                    'moderate:general',
                    general.cursor,
                    50
                );
            } catch (AuraHandledException expected) {
                rejected = true;
            }
            System.assert(rejected, 'A cursor cannot cross filter boundaries.');
            Test.stopTest();
        }
    }

    @IsTest
    static void findingsListPageRejectsUnsupportedListKeys() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser(
            'sl8keyvw'
        );
        System.runAs(viewer) {
            Security_Scan__c scan = createScan('SLICE8-LIST-KEYS');
            List<String> unsupportedKeys = new List<String>{
                'moderate:unknown_family',
                'unknown:general',
                'Moderate:general',
                'moderate:General',
                'MODERATE:SALESFORCE_USER_LICENCES',
                '',
                '   ',
                'moderate',
                'moderate:',
                ':general',
                'moderate:unsupported_general',
                'moderate:general:extra',
                'moderate: general',
                'moderate:salesforce_user_licences%',
                'moderate:general\' OR Name != null OR Name = \'x',
                'moderate:\' OR Name != null OR Name = \'x'
            };

            Test.startTest();
            SecurityObservatoryController.PagedFindingResponse positiveControl = SecurityObservatoryController.getFindingsListPage(
                scan.Id,
                null,
                null,
                null,
                'moderate:general',
                null,
                25
            );
            System.assertEquals(0, positiveControl.totalCount);

            for (String listKey : unsupportedKeys) {
                Boolean rejected = false;
                try {
                    SecurityObservatoryController.getFindingsListPage(
                        scan.Id,
                        null,
                        null,
                        null,
                        listKey,
                        null,
                        25
                    );
                } catch (AuraHandledException expected) {
                    rejected = true;
                }
                System.assert(
                    rejected,
                    'Unsupported list key must be rejected: ' + listKey
                );
            }

            SecurityObservatoryController.PagedFindingResponse unfiltered = SecurityObservatoryController.getFindingsListPage(
                scan.Id,
                null,
                null,
                null,
                null,
                null,
                25
            );
            System.assertNotEquals(null, unfiltered.severityCounts);
            System.assertEquals(null, unfiltered.totalCount);

            SecurityObservatoryController.PagedFindingResponse padded = SecurityObservatoryController.getFindingsListPage(
                scan.Id,
                null,
                null,
                null,
                ' moderate:general ',
                null,
                25
            );
            System.assertEquals(0, padded.totalCount);

            SecurityObservatoryController.PagedFindingResponse trailingColon = SecurityObservatoryController.getFindingsListPage(
                scan.Id,
                null,
                null,
                null,
                'moderate:general:',
                null,
                25
            );
            System.assertEquals(0, trailingColon.totalCount);
            Test.stopTest();
        }
    }

    @IsTest
    static void findingsListKeysSelectExactSeverityAndFamilyBuckets() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser(
            'sl8bucket'
        );
        System.runAs(viewer) {
            Security_Scan__c scan = createScan('SLICE8-LIST-BUCKETS');
            Security_Scan__c otherScan = createScan(
                'SLICE8-LIST-BUCKETS-OTHER'
            );
            Security_Finding__c seed = insertFinding(
                scan.Id,
                'slice8-list-critical-salesforce-exact'
            );
            seed.Severity__c = 'Critical';
            seed.ScannerFamilyKey__c = 'salesforce_user_licences';
            SecurityObservatoryTestAccess.updateRecord(seed);

            List<Id> scanIds = new List<Id>{
                scan.Id,
                scan.Id,
                scan.Id,
                scan.Id,
                scan.Id,
                scan.Id,
                scan.Id,
                scan.Id,
                scan.Id,
                scan.Id,
                scan.Id,
                scan.Id,
                otherScan.Id,
                otherScan.Id
            };
            List<String> findingKeys = new List<String>{
                'slice8-list-critical-permission-exact',
                'slice8-list-critical-salesforce-near',
                'slice8-list-critical-permission-near',
                'slice8-list-critical-salesforce-case-near',
                'slice8-list-critical-null-family',
                'slice8-list-critical-general',
                'slice8-list-high-permission-exact',
                'slice8-list-high-permission-near',
                'slice8-list-high-null-family',
                'slice8-list-medium-general',
                'slice8-list-low-general',
                'slice8-list-info-general',
                'slice8-list-other-critical-salesforce-exact',
                'slice8-list-other-high-permission-exact'
            };
            List<String> severities = new List<String>{
                'Critical',
                'Critical',
                'Critical',
                'Critical',
                'Critical',
                'Critical',
                'High',
                'High',
                'High',
                'Medium',
                'Low',
                'Info',
                'Critical',
                'High'
            };
            List<String> familyKeys = new List<String>{
                'permission_set_licences',
                'salesforce_user_licences2',
                'permission_set_licence',
                'salesforceXuser_licences',
                null,
                'user_security',
                'permission_set_licences',
                'permission_set_licence',
                'user_security',
                'user_security',
                'user_security',
                'user_security',
                'salesforce_user_licences',
                'permission_set_licences'
            };
            List<Security_Finding__c> fixtures = new List<Security_Finding__c>();
            for (Integer index = 0; index < findingKeys.size(); index++) {
                Security_Finding__c row = seed.clone(false, true, false, false);
                row.SecurityScan__c = scanIds[index];
                row.FindingKey__c = findingKeys[index];
                row.FindingFingerprint__c =
                    'slice8-list-fingerprint-' + String.valueOf(index);
                row.Severity__c = severities[index];
                row.ScannerFamilyKey__c = familyKeys[index];
                row.RiskScore__c = 40;
                fixtures.add(row);
            }
            SecurityObservatoryTestAccess.insertFindings(fixtures);

            Id blankCriticalId = fixtures[4].Id;
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Finding__c(
                    Id = blankCriticalId,
                    ScannerFamilyKey__c = null
                )
            );

            Test.startTest();
            SecurityObservatoryController.PagedFindingResponse criticalGeneral = SecurityObservatoryController.getFindingsListPage(
                scan.Id,
                null,
                null,
                null,
                'critical:general',
                null,
                50
            );
            SecurityObservatoryController.PagedFindingResponse criticalSalesforce = SecurityObservatoryController.getFindingsListPage(
                scan.Id,
                null,
                null,
                null,
                'critical:salesforce_user_licences',
                null,
                50
            );
            SecurityObservatoryController.PagedFindingResponse highPermission = SecurityObservatoryController.getFindingsListPage(
                scan.Id,
                null,
                null,
                null,
                'high:permission_set_licences',
                null,
                50
            );
            SecurityObservatoryController.PagedFindingResponse highGeneral = SecurityObservatoryController.getFindingsListPage(
                scan.Id,
                null,
                null,
                null,
                'high:general',
                null,
                50
            );
            SecurityObservatoryController.PagedFindingResponse moderateGeneral = SecurityObservatoryController.getFindingsListPage(
                scan.Id,
                null,
                null,
                null,
                'moderate:general',
                null,
                50
            );
            Test.stopTest();

            Set<Id> expectedCriticalGeneralIds = new Set<Id>{
                fixtures[1].Id,
                fixtures[2].Id,
                fixtures[3].Id,
                blankCriticalId,
                fixtures[5].Id
            };
            Set<Id> actualCriticalGeneralIds = new Set<Id>();
            System.assertEquals(5, criticalGeneral.totalCount);
            System.assertEquals(5, criticalGeneral.rows.size());
            for (SecurityObservatoryController.FindingRow row : criticalGeneral.rows) {
                actualCriticalGeneralIds.add(row.findingId);
                System.assertEquals('Critical', row.storedSeverity);
            }
            System.assertEquals(
                expectedCriticalGeneralIds,
                actualCriticalGeneralIds
            );

            System.assertEquals(1, criticalSalesforce.totalCount);
            System.assertEquals(1, criticalSalesforce.rows.size());
            System.assertEquals(seed.Id, criticalSalesforce.rows[0].findingId);
            System.assertEquals('Critical', criticalSalesforce.rows[0].storedSeverity);
            System.assertEquals(
                'salesforce_user_licences',
                criticalSalesforce.rows[0].scannerFamilyKey
            );

            System.assertEquals(1, highPermission.totalCount);
            System.assertEquals(1, highPermission.rows.size());
            System.assertEquals(fixtures[6].Id, highPermission.rows[0].findingId);
            System.assertEquals('High', highPermission.rows[0].storedSeverity);
            System.assertEquals(
                'permission_set_licences',
                highPermission.rows[0].scannerFamilyKey
            );

            Set<Id> expectedHighGeneralIds = new Set<Id>{
                fixtures[7].Id,
                fixtures[8].Id
            };
            Set<Id> actualHighGeneralIds = new Set<Id>();
            System.assertEquals(2, highGeneral.totalCount);
            System.assertEquals(2, highGeneral.rows.size());
            for (SecurityObservatoryController.FindingRow row : highGeneral.rows) {
                actualHighGeneralIds.add(row.findingId);
                System.assertEquals('High', row.storedSeverity);
            }
            System.assertEquals(expectedHighGeneralIds, actualHighGeneralIds);

            Set<Id> expectedModerateGeneralIds = new Set<Id>{
                fixtures[9].Id,
                fixtures[10].Id,
                fixtures[11].Id
            };
            Set<Id> actualModerateGeneralIds = new Set<Id>();
            System.assertEquals(3, moderateGeneral.totalCount);
            System.assertEquals(3, moderateGeneral.rows.size());
            for (SecurityObservatoryController.FindingRow row : moderateGeneral.rows) {
                actualModerateGeneralIds.add(row.findingId);
                System.assert(
                    new Set<String>{ 'Medium', 'Low', 'Info' }.contains(
                        row.storedSeverity
                    )
                );
            }
            System.assertEquals(
                expectedModerateGeneralIds,
                actualModerateGeneralIds
            );
        }
    }

    @IsTest
    static void findingsPagesOrderMixedAndNullRiskAcrossPageBoundaries() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser(
            'sl8order'
        );
        System.runAs(viewer) {
            Security_Scan__c scan = createScan('SLICE8-RISK-ORDER');
            Security_Finding__c seed = insertFinding(
                scan.Id,
                'slice8-risk-order-0'
            );
            seed.RiskScore__c = 90;
            SecurityObservatoryTestAccess.updateRecord(seed);

            List<Decimal> riskScores = new List<Decimal>{
                60,
                60,
                30,
                null,
                null,
                null,
                null
            };
            List<Security_Finding__c> fixtures = new List<Security_Finding__c>();
            for (Integer index = 0; index < riskScores.size(); index++) {
                Security_Finding__c row = seed.clone(false, true, false, false);
                row.FindingKey__c =
                    'slice8-risk-order-' + String.valueOf(index + 1);
                row.FindingFingerprint__c =
                    'slice8-risk-order-fingerprint-' + String.valueOf(index + 1);
                row.RiskScore__c = riskScores[index];
                fixtures.add(row);
            }
            SecurityObservatoryTestAccess.insertFindings(fixtures);

            DateTime newest = System.now().addDays(-1);
            DateTime tiedSixty = System.now().addDays(-2);
            DateTime tiedNullNewest = System.now().addDays(-3);
            DateTime tiedNullOldest = System.now().addDays(-4);
            Test.setCreatedDate(seed.Id, newest);
            Test.setCreatedDate(fixtures[0].Id, tiedSixty);
            Test.setCreatedDate(fixtures[1].Id, tiedSixty);
            Test.setCreatedDate(fixtures[2].Id, newest);
            Test.setCreatedDate(fixtures[3].Id, tiedNullNewest);
            Test.setCreatedDate(fixtures[4].Id, tiedNullNewest);
            Test.setCreatedDate(fixtures[5].Id, tiedNullOldest);
            Test.setCreatedDate(fixtures[6].Id, tiedNullOldest);

            List<Security_Finding__c> oracleRows = [
                SELECT Id, RiskScore__c, CreatedDate
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                ORDER BY RiskScore__c DESC NULLS LAST, CreatedDate DESC, Id DESC
            ];
            System.assertEquals(8, oracleRows.size());
            System.assertEquals(oracleRows[1].CreatedDate, oracleRows[2].CreatedDate);
            System.assertEquals(oracleRows[4].CreatedDate, oracleRows[5].CreatedDate);
            System.assertEquals(oracleRows[6].CreatedDate, oracleRows[7].CreatedDate);
            for (Integer index = 0; index < 4; index++) {
                System.assertNotEquals(null, oracleRows[index].RiskScore__c);
            }
            for (Integer index = 4; index < 8; index++) {
                System.assertEquals(null, oracleRows[index].RiskScore__c);
            }

            List<Id> expectedIds = new List<Id>();
            for (Security_Finding__c row : oracleRows) {
                expectedIds.add(row.Id);
            }
            List<Id> actualIds = new List<Id>();
            Set<Id> seenIds = new Set<Id>();
            String cursor;
            Test.startTest();
            for (Integer pageNumber = 0; pageNumber < 4; pageNumber++) {
                SecurityObservatoryController.PagedFindingResponse page = SecurityObservatoryController.getFindingsPage(
                    scan.Id,
                    null,
                    null,
                    null,
                    cursor,
                    2
                );
                System.assertEquals(2, page.rows.size());
                System.assertEquals(pageNumber < 3, page.hasMore);
                for (SecurityObservatoryController.FindingRow row : page.rows) {
                    System.assert(
                        !seenIds.contains(row.findingId),
                        'A finding must not be returned on multiple pages.'
                    );
                    seenIds.add(row.findingId);
                    actualIds.add(row.findingId);
                }
                if (pageNumber < 3) {
                    System.assertNotEquals(null, page.cursor);
                } else {
                    System.assertEquals(null, page.cursor);
                }
                cursor = page.cursor;
            }
            Test.stopTest();

            System.assertEquals(expectedIds, actualIds);
            System.assertEquals(8, seenIds.size());
        }
    }

    @IsTest
    static void findingsPageEmptyScanHasExactZeroCounts() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser('pagezer');
        System.runAs(viewer) {
            Security_Scan__c scan = createScan('PAGE-ZERO');
            SecurityObservatoryController.PagedFindingResponse page = SecurityObservatoryController.getFindingsPage(
                scan.Id,
                null,
                null,
                null,
                null,
                25
            );
            System.assertEquals(0, page.rows.size());
            System.assertEquals(false, page.hasMore);
            System.assertEquals(null, page.cursor);
            System.assertEquals(0, page.severityCounts.critical);
            System.assertEquals(0, page.severityCounts.high);
            System.assertEquals(0, page.severityCounts.moderate);
            System.assertEquals(0, page.severityCounts.low);
            Security_Finding__c foreignChild = insertFinding(scan.Id);
            String localOrgId = UserInfo.getOrganizationId();
            String remoteOrgId =
                localOrgId.substring(0, localOrgId.length() - 1) +
                (localOrgId.endsWith('Z') ? 'Y' : 'Z');
            Security_Source_Org__c remote = SecurityObservatoryTestAccess.createSourceOrg(
                remoteOrgId,
                'Foreign finding source',
                false
            );
            SecurityObservatoryTestAccess.updateRecord(
                new Security_Finding__c(
                    Id = foreignChild.Id,
                    Source_Org__c = remote.Id
                )
            );
            page = SecurityObservatoryController.getFindingsPage(
                scan.Id,
                null,
                null,
                null,
                null,
                25
            );
            System.assertEquals(0, page.rows.size());
            System.assertEquals(0, page.severityCounts.high);
        }
    }

    @IsTest
    static void findingsPageFiltersPersistedMediumLowAndInfoExactly() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser('pagesev');
        System.runAs(viewer) {
            Security_Scan__c scan = createScan('PAGE-SEVERITIES');
            Security_Finding__c seed = insertFinding(scan.Id);
            List<Security_Finding__c> variants = new List<Security_Finding__c>();
            for (
                String severity : new List<String>{ 'Medium', 'Low', 'Info' }
            ) {
                Security_Finding__c row = seed.clone(false, true, false, false);
                row.FindingKey__c = 'page-' + severity;
                row.FindingFingerprint__c = 'page-severity-' + severity;
                row.Severity__c = severity;
                variants.add(row);
            }
            SecurityObservatoryTestAccess.insertFindings(variants);
            SecurityObservatoryController.PagedFindingResponse allRows = SecurityObservatoryController.getFindingsPage(
                scan.Id,
                null,
                null,
                null,
                null,
                50
            );
            System.assertEquals(1, allRows.severityCounts.high);
            System.assertEquals(1, allRows.severityCounts.moderate);
            System.assertEquals(1, allRows.severityCounts.medium);
            System.assertEquals(1, allRows.severityCounts.low);
            System.assertEquals(1, allRows.severityCounts.info);
            for (
                String severity : new List<String>{ 'Medium', 'Low', 'Info' }
            ) {
                SecurityObservatoryController.PagedFindingResponse filtered = SecurityObservatoryController.getFindingsPage(
                    scan.Id,
                    severity,
                    null,
                    null,
                    null,
                    50
                );
                System.assertEquals(1, filtered.rows.size());
                System.assertEquals(severity, filtered.rows[0].storedSeverity);
                System.assertEquals('Moderate', filtered.rows[0].severity);
            }
        }
    }

    @IsTest
    static void findingsPageRejectsForeignSourceOrgScan() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser('pageorg');
        System.runAs(viewer) {
            Security_Scan__c scan = createScan('PAGE-FOREIGN');
            String localOrgId = UserInfo.getOrganizationId();
            String remoteOrgId =
                localOrgId.substring(0, localOrgId.length() - 1) +
                (localOrgId.endsWith('Z') ? 'Y' : 'Z');
            Security_Source_Org__c remote = SecurityObservatoryTestAccess.createSourceOrg(
                remoteOrgId,
                'Remote test org',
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
                SecurityObservatoryController.getFindingsPage(
                    scan.Id,
                    null,
                    null,
                    null,
                    null,
                    25
                );
            } catch (AuraHandledException expected) {
                rejected = true;
            }
            System.assert(rejected, 'Foreign source-org scans must not page.');
        }
    }

    private static Security_Finding__c insertFinding(Id scanId) {
        return insertFinding(scanId, 'test-finding-key');
    }

    private static Security_Finding__c insertFinding(
        Id scanId,
        String findingKey
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = scanId;
        finding.ScanDate__c = Date.today();
        finding.FindingKey__c = findingKey;
        finding.FindingFingerprint__c = 'test-finding-fingerprint';
        finding.Title__c = 'System Administrator has no recent login';
        finding.Category__c = 'User';
        finding.Severity__c = 'High';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 8;
        finding.Evidence__c = 'Test evidence. No secrets or session values are stored.';
        finding.Recommendation__c = 'Test recommendation.';
        finding.SourceObjectApiName__c = 'User';
        finding.SourceRecordName__c = 'Admin User';
        finding.SubjectUser__c = UserInfo.getUserId();
        finding.SubjectUsername__c = 'admin@example.test';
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

    private static void insertHealthCheckAvailabilityFinding(Id scanId) {
        insertCustomHealthCheckAvailabilityFinding(
            scanId,
            'Health Check self-callout requires principal re-authentication',
            'Health Check visibility requires review. Classification=PrincipalUnauthenticated. HTTP status=401. Secrets, tokens, session identifiers, raw headers and authentication values are not stored.',
            'Health Check could not be inspected because the Security_Observatory_Self principal is not authorised. Re-authenticate the External Credential principal.'
        );
    }

    private static void insertCustomHealthCheckAvailabilityFinding(
        Id scanId,
        String title,
        String evidence,
        String recommendation
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.INFERRED
        );
        finding.SecurityScan__c = scanId;
        finding.ScanDate__c = Date.today();
        finding.FindingKey__c = 'healthcheck.availability:test';
        finding.FindingFingerprint__c = 'healthcheck-availability-test';
        finding.Title__c = title;
        finding.Category__c = 'Health Check';
        finding.Severity__c = 'Medium';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 50;
        finding.Evidence__c = evidence;
        finding.Recommendation__c = recommendation;
        finding.SourceObjectApiName__c = 'SecurityHealthCheck';
        finding.SourceRecordName__c = 'Health Check score';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(finding);
    }

    private static void insertHealthCheckAvailabilityDetail(
        Id scanId,
        String status
    ) {
        insertCustomHealthCheckAvailabilityDetail(
            scanId,
            status,
            'Health Check visibility requires review. Classification=PrincipalUnauthenticated. HTTP status=401. Secrets, tokens, session identifiers, raw headers and authentication values are not stored.',
            'Re-authenticate the Security_Observatory_Self External Credential principal, then rerun Health Check. This scanner is read-only and performs no remediation.'
        );
    }

    private static void insertCustomHealthCheckAvailabilityDetail(
        Id scanId,
        String status,
        String evidence,
        String recommendation
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scanId;
        detail.DetailKey__c = 'detail-healthcheck-availability';
        detail.Section__c = 'Health Check';
        detail.MetricKey__c = 'healthcheck.score';
        detail.FindingKey__c = 'healthcheck.availability:test';
        detail.DetailType__c = 'Health Check Availability';
        detail.SourceObjectApiName__c = 'SecurityHealthCheck';
        detail.SourceRecordName__c = 'Health Check score';
        detail.Status__c = status;
        detail.ApiType__c = 'Tooling API';
        detail.Platform__c = 'Named Credential Security_Observatory_Self';
        detail.RiskLevel__c = 'Medium';
        detail.Count__c = 1;
        detail.SensitiveDataRedacted__c = true;
        detail.Evidence__c = evidence;
        detail.Recommendation__c = recommendation;
        detail.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(detail);
    }

    private static void createScanDetail(
        Id scanId,
        String findingKey,
        String detailType
    ) {
        SecurityObservatoryTestAccess.insertRecord(
            buildScanDetail(
                scanId,
                findingKey,
                'logins.users_with_failed_login_count',
                detailType,
                detailType
            )
        );
    }

    private static Security_Scan_Detail__c buildScanDetail(
        Id scanId,
        String findingKey,
        String metricKey,
        String detailType,
        String detailKeySuffix
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(detail, null);
        detail.SecurityScan__c = scanId;
        detail.DetailKey__c = 'detail-' + detailKeySuffix;
        detail.Section__c = 'Logins';
        detail.MetricKey__c = metricKey;
        detail.FindingKey__c = findingKey;
        detail.DetailType__c = detailType;
        detail.SubjectUser__c = UserInfo.getUserId();
        detail.SubjectUsername__c = UserInfo.getUserName();
        detail.SubjectName__c = 'Admin User';
        detail.UserActive__c = true;
        detail.ProfileName__c = 'System Administrator';
        detail.UserType__c = 'Standard';
        detail.SourceObjectApiName__c = 'LoginHistory';
        detail.SourceRecordId__c = 'login-history-test';
        detail.SourceRecordName__c = 'Admin User';
        detail.Status__c = 'Failed';
        detail.LastObservedAt__c = System.now();
        detail.Count__c = 2;
        detail.Browser__c = 'Test Browser';
        detail.Platform__c = 'Test Platform';
        detail.Application__c = 'Test Application';
        detail.LoginType__c = 'Application';
        detail.ApiType__c = 'SOAP';
        detail.CountryIso__c = 'GBR';
        detail.RiskLevel__c = 'High';
        detail.SensitiveDataRedacted__c = true;
        detail.Evidence__c = 'Sanitised detail evidence. Raw IP addresses are not stored.';
        detail.Recommendation__c = 'Review the failed login pattern manually.';
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static void createControllerLicenceAssignmentSummaries(
        Id scanId,
        String family,
        String holdingId
    ) {
        List<Security_Scan_Detail__c> summaries = new List<Security_Scan_Detail__c>();

        for (
            String detailType : new List<String>{
                SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE,
                SecurityLicenceAssignmentCaptureService.EXPECTED_DETAIL_TYPE
            }
        ) {
            Security_Scan_Detail__c summary = new Security_Scan_Detail__c();
            summary.SecurityScan__c = scanId;
            summary.DetailKey__c = EncodingUtil.convertToHex(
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
            summary.Section__c = 'Licences';
            summary.MetricKey__c = 'test.controller.assignment.summary';
            summary.DetailType__c = detailType;
            summary.SubjectName__c = 'Controller assignment holding';
            summary.SourceObjectApiName__c = SecurityLicenceAssignmentCaptureService.getHoldingSourceObject(
                family
            );
            summary.SourceRecordId__c = holdingId;
            summary.SourceRecordName__c = 'Controller assignment holding';
            summary.Status__c = detailType ==
                SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE
                ? SecurityLicenceAssignmentCaptureService.STATUS_COMPLETE
                : null;
            summary.Count__c = 1;
            summary.LastObservedAt__c = System.now();
            summary.ApiType__c = family;
            summary.SensitiveDataRedacted__c = true;
            summary.RetainUntil__c = Date.today().addDays(365);
            summaries.add(summary);
        }

        Database.insert(summaries, AccessLevel.SYSTEM_MODE);
    }

    private static void createControllerLicenceAssignmentRow(
        Id scanId,
        String family,
        String holdingId
    ) {
        Security_Asset_Usage__c usage = new Security_Asset_Usage__c();
        usage.AssignmentKey__c = EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(
                    String.valueOf(scanId) +
                        '|' +
                        family +
                        '|' +
                        holdingId +
                        '|' +
                        UserInfo.getUserId()
                )
            )
        );
        usage.SecurityScan__c = scanId;
        usage.ScanDate__c = Date.today();
        usage.User__c = UserInfo.getUserId();
        usage.AssigneeDisplayName__c = 'access_' + 'token' + '=unsafe-value';
        usage.Username__c = 'controller.assignment@example.test';
        usage.UserActive__c = true;
        usage.UsageStatus__c = 'Active';
        usage.UsageType__c = family;
        usage.LicenceSource__c = family;
        usage.LicenceName__c = 'Controller assignment holding';
        usage.SourceObjectApiName__c = SecurityLicenceAssignmentCaptureService.getAssignmentSourceObject(
            family
        );
        usage.SourceRecordId__c = holdingId;
        Database.insert(usage, AccessLevel.SYSTEM_MODE);
    }

    private static Security_Source_Org__c createComparisonSourceOrg(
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

    private static Security_Scan__c createComparisonScan(
        Security_Source_Org__c sourceOrg,
        String correlationId,
        Integer completedMinutesOffset,
        String status
    ) {
        return createComparisonScan(
            sourceOrg,
            correlationId,
            completedMinutesOffset,
            status,
            SecurityObservatoryExposurePolicy.EXPOSURE_BALANCED
        );
    }

    private static Security_Scan__c createComparisonScan(
        Security_Source_Org__c sourceOrg,
        String correlationId,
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
        scan.Source_Org__c = sourceOrg.Id;
        scan.SourceOrgId__c = sourceOrg.Org_Id__c;
        scan.SourceOrgName__c = sourceOrg.Name;
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Controller comparison test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        scan.EffectiveEvidenceLevel__c = effectiveEvidenceLevel;
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static void assertComparisonScanOptionEvidence(
        SecurityObservatoryController.ScanOption option,
        SecurityScanComparisonService.ScanEvidenceCompleteness expectedEvidence
    ) {
        System.assertNotEquals(null, expectedEvidence);
        System.assertEquals(
            expectedEvidence.hasIncompleteEvidence,
            option.hasIncompleteEvidence
        );
        System.assertEquals(
            expectedEvidence.evidenceState,
            option.evidenceState
        );
        System.assertEquals(
            expectedEvidence.evidenceStateLabel,
            option.evidenceStateLabel
        );
        System.assertEquals(
            expectedEvidence.scannerErrorCount,
            option.scannerErrorCount
        );
    }

    private static Security_Metric__c buildComparisonMetric(
        Id scanId,
        String metricKey,
        String label,
        Decimal numberValue,
        Decimal displayOrder
    ) {
        Security_Metric__c metric = new Security_Metric__c();
        metric.SecurityScan__c = scanId;
        metric.ScanDate__c = Date.today();
        metric.Section__c = 'Connected Apps';
        metric.MetricKey__c = metricKey;
        metric.MetricLabel__c = label;
        metric.MetricType__c = 'Count';
        metric.NumberValue__c = numberValue;
        metric.Severity__c = 'Info';
        metric.DisplayOrder__c = displayOrder;
        metric.Evidence__c = 'Controller comparison metric evidence.';
        metric.Recommendation__c = 'Review controller comparison metric.';
        return metric;
    }

    private static Security_Finding__c buildComparisonFinding(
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
        finding.Evidence__c = 'Controller comparison finding evidence.';
        finding.Recommendation__c = 'Review controller comparison finding.';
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

    private static Security_Asset__c buildComparisonAsset(
        String assetName,
        String assetKey
    ) {
        Security_Asset__c asset = new Security_Asset__c();
        asset.Name = assetName;
        asset.AssetKey__c = assetKey;
        asset.AssetType__c = 'Connected App';
        asset.AssetStatus__c = 'Active';
        asset.RiskLevel__c = 'Unknown';
        asset.PubliclyExposed__c = false;
        asset.AuthenticationType__c = 'OAuth 2.0';
        asset.ExternalSystem__c = 'Salesforce';
        asset.FirstSeenAt__c = System.now();
        asset.LastSeenAt__c = System.now();
        asset.LastChangedAt__c = System.now();
        asset.CurrentSnapshotHash__c = assetKey + '-hash';
        return asset;
    }

    private static Security_Asset_Snapshot__c buildComparisonSnapshot(
        Id scanId,
        Id assetId,
        String assetKey,
        String assetName,
        String snapshotHash
    ) {
        Security_Asset_Snapshot__c snapshot = new Security_Asset_Snapshot__c();
        snapshot.SecurityScan__c = scanId;
        snapshot.SecurityAsset__c = assetId;
        snapshot.ScanDate__c = Date.today();
        snapshot.AssetKey__c = assetKey;
        snapshot.AssetName__c = assetName;
        snapshot.AssetType__c = 'Connected App';
        snapshot.AssetStatus__c = 'Active';
        snapshot.SourceObjectApiName__c = 'ConnectedApplication';
        snapshot.SourceRecordId__c = assetId == null
            ? null
            : String.valueOf(assetId);
        snapshot.ExternalSystem__c = 'Salesforce';
        snapshot.AuthenticationType__c = 'OAuth 2.0';
        snapshot.PubliclyExposed__c = false;
        snapshot.RiskLevel__c = 'Medium';
        snapshot.SnapshotHash__c = snapshotHash;
        snapshot.DeltaStatus__c = 'New';
        snapshot.Evidence__c = 'Controller comparison snapshot evidence.';
        return snapshot;
    }

    private class ControllerReadinessMetadataGateway extends SecurityToolingPreflightService.SetupMetadataGateway {
        private SecurityToolingPreflightService.SetupMetadataSnapshot metadata;

        ControllerReadinessMetadataGateway(
            SecurityToolingPreflightService.SetupMetadataSnapshot metadata
        ) {
            this.metadata = metadata;
        }

        protected override SecurityToolingPreflightService.SetupMetadataSnapshot inspectCurrentUserSetup() {
            return metadata;
        }
    }
}

