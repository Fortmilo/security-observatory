@IsTest
private class SecurityObservatoryCrossOwnerAccessTest {
    private static final String OWNER_ALIAS_PREFIX = 'xown';
    private static final String ADMIN_ALIAS_PREFIX = 'xadm';
    private static final String VIEWER_ALIAS_PREFIX = 'xview';
    private static final String FINANCE_ALIAS_PREFIX = 'xfin';
    private static final String NO_PERSONA_ALIAS_PREFIX = 'xnone';
    private static final String SCAN_CORRELATION = 'cross-owner-evidence';
    private static final String ASSET_KEY = 'cross-owner-package-asset';
    private static final String METRIC_KEY = 'permission_risk.high_risk_grant_count';
    private static final String FINDING_KEY = 'permissionrisk.high:cross-owner';
    private static final String CONTROL_KEY = 'SBS-ACS-004';
    private static final String REGISTRY_KEY = 'CROSS_OWNER_REGISTRY';
    private static final String HOLDING_ID = 'PKGHOLDING00001';
    private static final String LICENCE_FAMILY = 'Package Licence';
    private static final String COMMERCIAL_SENTINEL = 'Cross-owner finance-only commercial context.';

    @TestSetup
    static void createCrossOwnerRetainedEvidence() {
        User owner = SecurityObservatoryTestAccess.createOperatorUser(
            OWNER_ALIAS_PREFIX
        );
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            ADMIN_ALIAS_PREFIX
        );
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            VIEWER_ALIAS_PREFIX
        );
        User financeUser = SecurityObservatoryTestAccess.createFinanceReaderUser(
            FINANCE_ALIAS_PREFIX
        );
        User noPersonaUser = SecurityObservatoryTestAccess.createStandardUser(
            NO_PERSONA_ALIAS_PREFIX
        );

        System.assertEquals(
            5,
            new Set<Id>{
                    owner.Id,
                    adminUser.Id,
                    viewerUser.Id,
                    financeUser.Id,
                    noPersonaUser.Id
                }
                .size(),
            'Every cross-owner access role must use a distinct user.'
        );

        System.runAs(owner) {
            Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            Security_SBS_Registry__c registry = createRegistry();
            Security_SBS_Control__c control = createControl(registry);
            Security_Scan__c scan = createCompletedScan(sourceOrg, registry);
            Security_Asset__c asset = createAsset(sourceOrg, owner.Id);

            createMetric(scan, sourceOrg);
            Security_Finding__c finding = createFinding(scan, sourceOrg, asset);
            createRetainedDetail(scan, sourceOrg, finding);
            createScannerFamilyStatus(scan, sourceOrg);
            createSbsOutcome(scan, sourceOrg, control);
            createAssetSnapshot(scan, sourceOrg, asset);
            createAssetSource(sourceOrg, asset);
            createAssetUsage(scan, sourceOrg, asset, owner.Id);
            createLicenceAssignmentSummaries(scan, sourceOrg);
            createRequiredRole(asset);
            createRuntimeConfig();
        }
    }

    @IsTest
    static void viewerReadsCompleteCrossOwnerEvidenceAndRemainsReadOnly() {
        User owner = getUser(OWNER_ALIAS_PREFIX);
        User viewerUser = getUser(VIEWER_ALIAS_PREFIX);
        Security_Scan__c fixtureScan;
        Security_Asset__c fixtureAsset;
        Id snapshotId;

        System.runAs(owner) {
            fixtureScan = getFixtureScan();
            fixtureAsset = getFixtureAsset();
            snapshotId = getFixtureSnapshotId(fixtureScan.Id);
        }

        System.runAs(viewerUser) {
            Test.startTest();
            Security_Scan__c visibleScan = [
                SELECT Id, OwnerId, ScanStatus__c
                FROM Security_Scan__c
                WHERE Id = :fixtureScan.Id
                WITH USER_MODE
            ];
            SecurityObservatoryController.DashboardResponse dashboard = SecurityObservatoryController.getLatestDashboard();
            SecurityObservatoryController.PagedScanDetailResponse metricDetails = SecurityObservatoryController.getMetricDetailsPage(
                fixtureScan.Id,
                METRIC_KEY,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse findingDetails = SecurityObservatoryController.getFindingDetailsPage(
                fixtureScan.Id,
                FINDING_KEY,
                null,
                null,
                25
            );
            List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatuses = SecurityScannerFamilyEvidenceService.getFamilyStatuses(
                fixtureScan.Id
            );
            SecurityObservatoryController.SbsControlEvidenceContext sbsEvidence = SecurityObservatoryController.getSbsControlEvidence(
                fixtureScan.Id,
                CONTROL_KEY
            );
            List<SecurityObservatoryController.AssetRow> assets = SecurityObservatoryController.getAssetsForDashboard();
            SecurityObservatoryController.PagedAssetSourceResponse sources = SecurityObservatoryController.getAssetSourcesForAssetPage(
                fixtureAsset.Id,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedAssetUsageResponse usages = SecurityObservatoryController.getAssetUsagesForAssetPage(
                fixtureScan.Id,
                fixtureAsset.Id,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedLicenceAssignmentResponse assignments = SecurityObservatoryController.getRetainedLicenceAssignmentsPage(
                fixtureScan.Id,
                LICENCE_FAMILY,
                HOLDING_ID,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedRequiredRoleResponse roles = SecurityObservatoryController.getRequiredRolesForAssetPage(
                fixtureAsset.Id,
                null,
                null,
                25
            );
            List<SecurityObservatoryController.ScanOption> comparisonOptions = SecurityObservatoryController.getComparisonScanOptions();
            List<Security_Asset_Snapshot__c> snapshots = [
                SELECT Id, SecurityScan__c, SecurityAsset__c
                FROM Security_Asset_Snapshot__c
                WHERE Id = :snapshotId
                WITH USER_MODE
            ];
            Test.stopTest();

            System.assertEquals(owner.Id, visibleScan.OwnerId);
            System.assertNotEquals(viewerUser.Id, visibleScan.OwnerId);
            System.assertEquals('Completed', visibleScan.ScanStatus__c);
            System.assertEquals(fixtureScan.Id, dashboard.latestScan.scanId);
            System.assertEquals(METRIC_KEY, dashboard.metrics[0].metricKey);
            System.assertEquals(FINDING_KEY, dashboard.findings[0].findingKey);
            System.assertEquals(1, metricDetails.rows.size());
            System.assertEquals(1, findingDetails.rows.size());
            System.assert(
                hasObservedFamilyStatus(familyStatuses, fixtureScan.Id),
                'The retained permission-risk family row must be observed across owners.'
            );
            System.assertEquals(CONTROL_KEY, sbsEvidence.controlKey);
            System.assertEquals('Available', sbsEvidence.evidenceState);
            System.assertEquals(1, sbsEvidence.findingRows.size());
            System.assertEquals(1, sbsEvidence.detailRows.size());
            SecurityObservatoryController.AssetRow viewerAsset = findAsset(
                assets
            );
            System.assertEquals(fixtureAsset.Id, viewerAsset.assetId);
            System.assertEquals('Managed Package', viewerAsset.assetType);
            System.assertEquals('Unknown', viewerAsset.riskLevel);
            System.assertEquals(
                Decimal.valueOf('1'),
                viewerAsset.assignedLicenceCount
            );
            System.assertEquals(null, viewerAsset.renewalDate);
            System.assertEquals(false, viewerAsset.canEditRenewalDate);
            System.assertEquals(
                false,
                JSON.serialize(viewerAsset).contains(COMMERCIAL_SENTINEL),
                'Viewer AssetRow serialisation must not expose Finance-only values.'
            );
            System.assertEquals(1, sources.rows.size());
            System.assertEquals(1, usages.rows.size());
            System.assertEquals('Complete', assignments.captureStatus);
            System.assertEquals(1, assignments.rows.size());
            System.assertEquals(1, roles.rows.size());
            System.assert(
                containsScanOption(comparisonOptions, fixtureScan.Id),
                'Comparison options must include the completed cross-owner scan.'
            );
            System.assertEquals(1, snapshots.size());

            assertUserModeUpdateDenied(
                new Security_Scan__c(
                    Id = fixtureScan.Id,
                    Summary__c = 'Viewer change must be rejected.'
                ),
                'Viewer must not update a cross-owner scan.'
            );
            assertUserModeUpdateDenied(
                new Security_Asset__c(
                    Id = fixtureAsset.Id,
                    Notes__c = 'Viewer change must be rejected.'
                ),
                'Viewer must not update a cross-owner asset.'
            );
        }
    }

    @IsTest
    static void financeReadsCrossOwnerEvidenceAndEditsCommercialFieldsOnly() {
        User owner = getUser(OWNER_ALIAS_PREFIX);
        User financeUser = getUser(FINANCE_ALIAS_PREFIX);
        Security_Scan__c fixtureScan;
        Security_Asset__c fixtureAsset;
        Id metricId;
        Id findingId;
        Id detailId;
        Id configId;

        System.runAs(owner) {
            fixtureScan = getFixtureScan();
            fixtureAsset = getFixtureAsset();
            metricId = getFixtureMetricId(fixtureScan.Id);
            findingId = getFixtureFindingId(fixtureScan.Id);
            detailId = getFixtureDetailId(fixtureScan.Id);
            configId = getFixtureConfigId();
        }

        System.runAs(financeUser) {
            Test.startTest();
            Security_Scan__c visibleScan = [
                SELECT Id, OwnerId
                FROM Security_Scan__c
                WHERE Id = :fixtureScan.Id
                WITH USER_MODE
            ];
            SecurityObservatoryController.DashboardResponse dashboard = SecurityObservatoryController.getLatestDashboard();
            SecurityObservatoryController.SbsControlEvidenceContext sbsEvidence = SecurityObservatoryController.getSbsControlEvidence(
                fixtureScan.Id,
                CONTROL_KEY
            );
            List<SecurityObservatoryController.AssetRow> assets = SecurityObservatoryController.getAssetsForDashboard();
            Security_Asset__c commercialUpdate = new Security_Asset__c(
                Id = fixtureAsset.Id,
                AnnualCost__c = 1250
            );
            Database.update(commercialUpdate, AccessLevel.USER_MODE);
            Test.stopTest();

            System.assertEquals(owner.Id, visibleScan.OwnerId);
            System.assertEquals(fixtureScan.Id, dashboard.latestScan.scanId);
            System.assertEquals(CONTROL_KEY, sbsEvidence.controlKey);
            SecurityObservatoryController.AssetRow financeAsset = findAsset(
                assets
            );
            System.assertEquals(
                Date.today().addDays(60),
                financeAsset.renewalDate
            );
            System.assertEquals(true, financeAsset.canEditRenewalDate);
            System.assert(
                Security_Asset__c.AnnualCost__c.getDescribe().isUpdateable(),
                'Finance must retain its approved commercial field update.'
            );
            System.assertEquals(
                false,
                Security_Asset__c.UpliftAmount__c.getDescribe().isUpdateable(),
                'Derived uplift values must remain read-only for Finance.'
            );
            System.assertEquals(
                false,
                Security_Asset__c.ActiveUserCount__c.getDescribe()
                    .isUpdateable(),
                'Scanner-derived asset values must remain read-only for Finance.'
            );

            assertUserModeUpdateDenied(
                new Security_Scan__c(
                    Id = fixtureScan.Id,
                    Summary__c = 'Finance scan change must be rejected.'
                ),
                'Finance must not update scans.'
            );
            assertUserModeUpdateDenied(
                new Security_Metric__c(
                    Id = metricId,
                    Recommendation__c = 'Finance metric change must be rejected.'
                ),
                'Finance must not update metrics.'
            );
            assertUserModeUpdateDenied(
                new Security_Finding__c(Id = findingId, Status__c = 'Reviewed'),
                'Finance must not update findings.'
            );
            assertUserModeUpdateDenied(
                new Security_Scan_Detail__c(
                    Id = detailId,
                    Recommendation__c = 'Finance detail change must be rejected.'
                ),
                'Finance must not update scan details.'
            );
            assertUserModeUpdateDenied(
                new Security_Observatory_Config__c(
                    Id = configId,
                    Active__c = false
                ),
                'Finance must not update organisation Settings records.'
            );
            assertDynamicAssetFieldUpdateDenied(
                fixtureAsset.Id,
                'UpliftAmount__c',
                100,
                'Finance must not update a derived uplift field.'
            );
            assertDynamicAssetFieldUpdateDenied(
                fixtureAsset.Id,
                'ActiveUserCount__c',
                99,
                'Finance must not update a scanner-derived asset field.'
            );
            Security_Asset__c updatedAsset = [
                SELECT AnnualCost__c
                FROM Security_Asset__c
                WHERE Id = :fixtureAsset.Id
            ];
            System.assertEquals(
                Decimal.valueOf('1250'),
                updatedAsset.AnnualCost__c
            );
        }
    }

    @IsTest
    static void adminReadsAndPerformsSupportedCrossOwnerOperations() {
        User owner = getUser(OWNER_ALIAS_PREFIX);
        User adminUser = getUser(ADMIN_ALIAS_PREFIX);
        Security_Scan__c fixtureScan;
        Security_Asset__c fixtureAsset;
        Id findingId;

        System.runAs(owner) {
            fixtureScan = getFixtureScan();
            fixtureAsset = getFixtureAsset();
            findingId = getFixtureFindingId(fixtureScan.Id);
        }

        System.runAs(adminUser) {
            Test.startTest();
            Security_Scan__c visibleScan = [
                SELECT Id, OwnerId
                FROM Security_Scan__c
                WHERE Id = :fixtureScan.Id
                WITH USER_MODE
            ];
            SecurityObservatoryController.DashboardResponse dashboard = SecurityObservatoryController.getLatestDashboard();
            SecurityObservatoryController.SbsControlEvidenceContext sbsEvidence = SecurityObservatoryController.getSbsControlEvidence(
                fixtureScan.Id,
                CONTROL_KEY
            );
            List<SecurityObservatoryController.AssetRow> assets = SecurityObservatoryController.getAssetsForDashboard();
            SecurityObservatoryController.FindingReviewResult reviewResult = SecurityObservatoryController.updateFindingReview(
                findingId,
                'Reviewed',
                'Cross-owner finding reviewed through the supported path.',
                null
            );
            Database.update(
                new Security_Asset__c(
                    Id = fixtureAsset.Id,
                    Notes__c = 'Cross-owner asset reviewed by Admin.'
                ),
                AccessLevel.USER_MODE
            );
            Test.stopTest();

            System.assertEquals(owner.Id, visibleScan.OwnerId);
            System.assertNotEquals(adminUser.Id, visibleScan.OwnerId);
            System.assertEquals(fixtureScan.Id, dashboard.latestScan.scanId);
            System.assertEquals(CONTROL_KEY, sbsEvidence.controlKey);
            SecurityObservatoryController.AssetRow adminAsset = findAsset(
                assets
            );
            System.assertEquals(
                Date.today().addDays(60),
                adminAsset.renewalDate
            );
            System.assertEquals(true, adminAsset.canEditRenewalDate);
            System.assertEquals('Reviewed', reviewResult.reviewStatus);
            System.assertEquals(adminUser.Id, reviewResult.reviewedById);
            Security_Finding__c reviewedFinding = [
                SELECT Status__c, ReviewedBy__c
                FROM Security_Finding__c
                WHERE Id = :findingId
            ];
            Security_Asset__c reviewedAsset = [
                SELECT Notes__c
                FROM Security_Asset__c
                WHERE Id = :fixtureAsset.Id
            ];
            System.assertEquals('Reviewed', reviewedFinding.Status__c);
            System.assertEquals(adminUser.Id, reviewedFinding.ReviewedBy__c);
            System.assertEquals(
                'Cross-owner asset reviewed by Admin.',
                reviewedAsset.Notes__c
            );
        }
    }

    @IsTest
    static void userWithoutObservatoryPersonaCannotReadEvidence() {
        User noPersonaUser = getUser(NO_PERSONA_ALIAS_PREFIX);

        System.runAs(noPersonaUser) {
            System.assertEquals(
                false,
                Security_Scan__c.SObjectType.getDescribe().isAccessible(),
                'The base profile must not supply Observatory scan CRUD.'
            );
            System.assertEquals(
                false,
                Security_Asset__c.SObjectType.getDescribe().isAccessible(),
                'The base profile must not supply Observatory asset CRUD.'
            );
            assertUserModeQueryDenied(
                'SELECT Id FROM Security_Scan__c WITH USER_MODE LIMIT 1',
                'A user without an Observatory persona must not read scans.'
            );
            assertUserModeQueryDenied(
                'SELECT Id FROM Security_Asset__c WITH USER_MODE LIMIT 1',
                'A user without an Observatory persona must not read assets.'
            );
        }
    }

    private static Security_SBS_Registry__c createRegistry() {
        Security_SBS_Registry__c registry = new Security_SBS_Registry__c(
            Name = REGISTRY_KEY,
            Registry_Key__c = REGISTRY_KEY,
            Version_Label__c = 'Cross-owner registry v1',
            Source_Label__c = 'Retained test catalogue',
            Is_Current__c = true,
            Status__c = 'Current',
            Loaded_At__c = System.now().addMinutes(-10),
            Control_Count__c = 1,
            Mapping_Revision__c = 1
        );
        Database.insert(registry, AccessLevel.SYSTEM_MODE);
        return registry;
    }

    private static Security_SBS_Control__c createControl(
        Security_SBS_Registry__c registry
    ) {
        Security_SBS_Control__c control = new Security_SBS_Control__c(
            Name = REGISTRY_KEY + '::' + CONTROL_KEY,
            Registry__c = registry.Id,
            Registry_Control_Key__c = REGISTRY_KEY + '::' + CONTROL_KEY,
            Control_Key__c = CONTROL_KEY,
            Control_Title__c = 'Cross-owner access control evidence',
            Domain_Label__c = 'Access Control',
            Category_Label__c = 'Retained Evidence',
            Coverage_Status__c = 'Partial Evidence',
            Scanner_Family_Key__c = 'permission_risk',
            Display_Order__c = 1,
            Is_Active__c = true
        );
        Database.insert(control, AccessLevel.SYSTEM_MODE);
        return control;
    }

    private static Security_Scan__c createCompletedScan(
        Security_Source_Org__c sourceOrg,
        Security_SBS_Registry__c registry
    ) {
        Security_Scan__c scan = new Security_Scan__c(
            ScanDate__c = Date.today(),
            ScanStatus__c = 'Completed',
            ScanType__c = 'Manual',
            StartedAt__c = System.now().addMinutes(-2),
            CompletedAt__c = System.now().addMinutes(-1),
            DurationMilliseconds__c = 60000,
            TotalFindings__c = 1,
            ErrorCount__c = 0,
            RequestedBy__c = UserInfo.getUserId(),
            Source_Org__c = sourceOrg.Id,
            SourceOrgId__c = UserInfo.getOrganizationId(),
            SourceOrgName__c = 'Cross-owner test org',
            CorrelationId__c = SCAN_CORRELATION,
            Summary__c = 'Completed sanitised retained-evidence fixture.',
            RetainUntil__c = Date.today().addDays(30),
            EffectiveEvidenceLevel__c = 'Balanced',
            SBS_Enabled_For_Run__c = true,
            SBS_Overlay_Mode__c = SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY,
            SBS_Registry_Key__c = registry.Registry_Key__c,
            SBS_Registry_Version__c = registry.Version_Label__c,
            SBS_Registry_Loaded_At__c = registry.Loaded_At__c,
            SBS_Mapping_Revision__c = registry.Mapping_Revision__c
        );
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static Security_Asset__c createAsset(
        Security_Source_Org__c sourceOrg,
        Id ownerId
    ) {
        Security_Asset__c asset = new Security_Asset__c(
            Name = 'Cross-owner package holding',
            AssetKey__c = ASSET_KEY,
            AssetType__c = 'Managed Package',
            AssetStatus__c = 'Active',
            RiskLevel__c = 'Unknown',
            PubliclyExposed__c = false,
            ExternalSystem__c = 'Salesforce',
            Source_Org__c = sourceOrg.Id,
            SourceObjectApiName__c = 'PackageLicense',
            SourceRecordId__c = HOLDING_ID,
            SourceRecordName__c = 'Cross-owner package holding',
            PayType__c = 'Paid',
            Vendor__c = 'Example Vendor',
            BusinessOwner__c = ownerId,
            TechnicalOwner__c = ownerId,
            RenewalDate__c = Date.today().addDays(60),
            AnnualCost__c = 1000,
            CommercialComments__c = COMMERCIAL_SENTINEL,
            PurchasedLicenceCount__c = 10,
            AssignedLicenceCount__c = 1,
            ActiveUserCount__c = 1,
            LicenceModel__c = 'Per User',
            UsageHealth__c = 'Review',
            Notes__c = 'Sanitised retained asset context.',
            Purpose__c = 'Cross-owner access regression evidence.',
            ReviewStatus__c = 'In Review',
            FirstSeenAt__c = System.now().addDays(-1),
            LastSeenAt__c = System.now(),
            LastChangedAt__c = System.now(),
            CurrentSnapshotHash__c = 'cross-owner-snapshot-hash'
        );
        SecurityObservatoryTestAccess.insertRecord(asset);
        return asset;
    }

    private static void createMetric(
        Security_Scan__c scan,
        Security_Source_Org__c sourceOrg
    ) {
        SecurityObservatoryTestAccess.insertRecord(
            new Security_Metric__c(
                SecurityScan__c = scan.Id,
                Source_Org__c = sourceOrg.Id,
                ScanDate__c = Date.today(),
                Section__c = 'Permission Sets',
                MetricKey__c = METRIC_KEY,
                MetricLabel__c = 'High-risk permission grants',
                MetricType__c = 'Count',
                NumberValue__c = 1,
                Severity__c = 'High',
                DisplayOrder__c = 1,
                Evidence__c = 'Sanitised aggregate permission evidence.',
                Recommendation__c = 'Review retained permission evidence.'
            )
        );
    }

    private static Security_Finding__c createFinding(
        Security_Scan__c scan,
        Security_Source_Org__c sourceOrg,
        Security_Asset__c asset
    ) {
        Security_Finding__c finding = new Security_Finding__c(
            SecurityScan__c = scan.Id,
            SecurityAsset__c = asset.Id,
            Source_Org__c = sourceOrg.Id,
            ScanDate__c = Date.today(),
            FindingKey__c = FINDING_KEY,
            FindingFingerprint__c = 'cross-owner-finding-fingerprint',
            Title__c = 'Retained permission evidence requires review',
            Category__c = 'Permission Set',
            Severity__c = 'High',
            Status__c = 'New',
            DeltaStatus__c = 'New',
            RiskScore__c = 8,
            Evidence__c = 'Sanitised retained finding evidence.',
            Recommendation__c = 'Review the retained permission assignment.',
            SourceObjectApiName__c = 'PermissionSetAssignment',
            SourceRecordName__c = 'Cross-owner permission assignment',
            ScannerFamilyKey__c = 'permission_risk',
            ExternalSystem__c = 'Salesforce',
            ObservedAt__c = System.now(),
            FirstSeenAt__c = System.now(),
            LastSeenAt__c = System.now(),
            SensitiveDataRedacted__c = true,
            SecurityRelevant__c = true,
            RetainUntil__c = scan.RetainUntil__c
        );
        SecurityEvidenceType.setFindingType(finding, null);
        SecurityObservatoryTestAccess.insertRecord(finding);
        return finding;
    }

    private static void createRetainedDetail(
        Security_Scan__c scan,
        Security_Source_Org__c sourceOrg,
        Security_Finding__c finding
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c(
            SecurityScan__c = scan.Id,
            Source_Org__c = sourceOrg.Id,
            DetailKey__c = 'cross-owner-permission-detail',
            Section__c = 'Permission Sets',
            MetricKey__c = METRIC_KEY,
            FindingKey__c = finding.FindingKey__c,
            DetailType__c = 'High-risk permission grant',
            ScannerFamilyKey__c = 'permission_risk',
            SubjectName__c = 'Cross-owner test user',
            SubjectUsername__c = 'cross.owner@example.test',
            UserActive__c = true,
            UserType__c = 'Standard',
            SourceObjectApiName__c = 'PermissionSetAssignment',
            SourceRecordName__c = 'Cross-owner permission assignment',
            Status__c = 'Review required',
            LastObservedAt__c = System.now(),
            Count__c = 1,
            RiskLevel__c = 'High',
            SensitiveDataRedacted__c = true,
            Evidence__c = 'Sanitised retained detail evidence.',
            Recommendation__c = 'Review the retained permission assignment.',
            RetainUntil__c = scan.RetainUntil__c
        );
        SecurityEvidenceType.setDetailType(detail, null);
        SecurityObservatoryTestAccess.insertRecord(detail);
    }

    private static void createScannerFamilyStatus(
        Security_Scan__c scan,
        Security_Source_Org__c sourceOrg
    ) {
        SecurityObservatoryTestAccess.insertRecord(
            new Security_Scan_Detail__c(
                SecurityScan__c = scan.Id,
                Source_Org__c = sourceOrg.Id,
                DetailKey__c = 'cross-owner-permission-family-status',
                Section__c = 'Scanner Family Evidence',
                MetricKey__c = 'scanner_family.permission_risk.status',
                DetailType__c = 'Scanner Family Evidence Status',
                Status__c = 'observed',
                Count__c = 1,
                LastObservedAt__c = System.now(),
                SensitiveDataRedacted__c = true,
                Evidence__c = 'Sanitised scanner-family status.',
                RetainUntil__c = scan.RetainUntil__c
            )
        );
    }

    private static void createSbsOutcome(
        Security_Scan__c scan,
        Security_Source_Org__c sourceOrg,
        Security_SBS_Control__c control
    ) {
        SecurityObservatoryTestAccess.insertRecord(
            new Security_Scan_Detail__c(
                SecurityScan__c = scan.Id,
                Source_Org__c = sourceOrg.Id,
                DetailKey__c = 'sbs-control-outcome:' +
                    String.valueOf(scan.Id) +
                    ':' +
                    CONTROL_KEY,
                Section__c = 'SBS Control Outcomes',
                MetricKey__c = CONTROL_KEY,
                DetailType__c = 'sbs_control_outcome',
                Status__c = 'Risk evidence',
                Count__c = 1,
                SBS_Coverage_Status__c = control.Coverage_Status__c,
                Evidence__c = 'Sanitised retained control outcome.',
                SensitiveDataRedacted__c = true,
                LastObservedAt__c = System.now(),
                RetainUntil__c = scan.RetainUntil__c
            )
        );
    }

    private static void createAssetSnapshot(
        Security_Scan__c scan,
        Security_Source_Org__c sourceOrg,
        Security_Asset__c asset
    ) {
        SecurityObservatoryTestAccess.insertRecord(
            new Security_Asset_Snapshot__c(
                SecurityScan__c = scan.Id,
                SecurityAsset__c = asset.Id,
                Source_Org__c = sourceOrg.Id,
                ScanDate__c = Date.today(),
                AssetKey__c = ASSET_KEY,
                AssetName__c = asset.Name,
                AssetType__c = asset.AssetType__c,
                AssetStatus__c = asset.AssetStatus__c,
                SourceObjectApiName__c = 'PackageLicense',
                SourceRecordId__c = HOLDING_ID,
                ExternalSystem__c = 'Salesforce',
                PubliclyExposed__c = false,
                RiskLevel__c = 'Unknown',
                SnapshotHash__c = 'cross-owner-snapshot-hash',
                DeltaStatus__c = 'New',
                Evidence__c = 'Sanitised retained asset snapshot.'
            )
        );
    }

    private static void createAssetSource(
        Security_Source_Org__c sourceOrg,
        Security_Asset__c asset
    ) {
        SecurityObservatoryTestAccess.insertRecord(
            new Security_Asset_Source__c(
                SecurityAsset__c = asset.Id,
                Source_Org__c = sourceOrg.Id,
                AssetSourceKey__c = 'cross-owner-package-source',
                SourceOrgId__c = UserInfo.getOrganizationId(),
                SourceOrgName__c = 'Cross-owner test org',
                SourceOrgType__c = 'Sandbox',
                SourceType__c = 'Package License',
                SourceObjectApiName__c = 'PackageLicense',
                SourceRecordId__c = HOLDING_ID,
                SourceRecordName__c = 'Cross-owner package holding',
                SourceStatus__c = 'Active',
                FirstSeenAt__c = System.now().addDays(-1),
                LastSeenAt__c = System.now(),
                LastChangedAt__c = System.now(),
                SnapshotHash__c = 'cross-owner-source-hash',
                Evidence__c = 'Sanitised retained asset source.',
                RetainUntil__c = Date.today().addDays(30)
            )
        );
    }

    private static void createAssetUsage(
        Security_Scan__c scan,
        Security_Source_Org__c sourceOrg,
        Security_Asset__c asset,
        Id assigneeId
    ) {
        String assignmentKey = EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf('cross-owner-package-assignment')
            )
        );
        SecurityObservatoryTestAccess.insertRecord(
            new Security_Asset_Usage__c(
                SecurityScan__c = scan.Id,
                SecurityAsset__c = asset.Id,
                Source_Org__c = sourceOrg.Id,
                ScanDate__c = Date.today(),
                User__c = assigneeId,
                AssigneeDisplayName__c = 'Cross-owner assignee',
                Username__c = 'cross.owner@example.test',
                UserActive__c = true,
                UserFrozen__c = false,
                UsageType__c = LICENCE_FAMILY,
                UsageStatus__c = 'Active',
                LicenceSource__c = LICENCE_FAMILY,
                LicenceName__c = 'Cross-owner package holding',
                SourceObjectApiName__c = 'UserPackageLicense',
                SourceRecordId__c = HOLDING_ID,
                AssignmentKey__c = assignmentKey,
                ExpectedForRole__c = true,
                AccessMismatch__c = false,
                RiskLevel__c = 'Info',
                Evidence__c = 'Sanitised retained licence assignment.'
            )
        );
    }

    private static void createLicenceAssignmentSummaries(
        Security_Scan__c scan,
        Security_Source_Org__c sourceOrg
    ) {
        List<Security_Scan_Detail__c> summaries = new List<Security_Scan_Detail__c>();
        for (
            String detailType : new List<String>{
                'Licence Assignment Capture',
                'Licence Assignment Expected Count'
            }
        ) {
            summaries.add(
                new Security_Scan_Detail__c(
                    SecurityScan__c = scan.Id,
                    Source_Org__c = sourceOrg.Id,
                    DetailKey__c = 'cross-owner-' + detailType,
                    Section__c = 'Licences',
                    MetricKey__c = 'package_licences.tracked_count',
                    DetailType__c = detailType,
                    ApiType__c = LICENCE_FAMILY,
                    SourceObjectApiName__c = 'PackageLicense',
                    SourceRecordId__c = HOLDING_ID,
                    SourceRecordName__c = 'Cross-owner package holding',
                    Status__c = 'Complete',
                    Count__c = 1,
                    LastObservedAt__c = System.now(),
                    SensitiveDataRedacted__c = true,
                    Evidence__c = 'Sanitised retained licence summary.',
                    RetainUntil__c = scan.RetainUntil__c
                )
            );
        }
        SecurityObservatoryTestAccess.insertDetails(summaries);
    }

    private static void createRequiredRole(Security_Asset__c asset) {
        SecurityObservatoryTestAccess.insertRecord(
            new Security_Asset_Required_Role__c(
                SecurityAsset__c = asset.Id,
                EntitlementKey__c = ASSET_KEY + '|Security Reviewer',
                FunctionalRole__c = 'Security Reviewer',
                EntitlementGroup__c = 'Security',
                RequiredAccessLevel__c = 'User',
                ExpectedLicenceType__c = 'Package License',
                IsRequired__c = true,
                SourceOrgId__c = UserInfo.getOrganizationId(),
                SourceOrgName__c = 'Cross-owner test org',
                SourceOrgType__c = 'Sandbox',
                Notes__c = 'Sanitised retained role requirement.'
            )
        );
    }

    private static void createRuntimeConfig() {
        SecurityObservatoryTestAccess.insertRecord(
            new Security_Observatory_Config__c(
                Name = 'Default',
                Active__c = true,
                DefaultEvidenceLevel__c = 'Balanced',
                IntendedScanCadence__c = 'Monthly',
                RetentionCompletedScans__c = 3,
                MaxRetentionCompletedScans__c = 10,
                PreserveMonthlyBaseline__c = true,
                AllowEverythingInProduction__c = false
            )
        );
    }

    private static User getUser(String aliasPrefix) {
        String aliasPattern = aliasPrefix + '%';
        return [
            SELECT Id, Alias
            FROM User
            WHERE Alias LIKE :aliasPattern
            ORDER BY CreatedDate ASC
            LIMIT 1
        ];
    }

    private static Security_Scan__c getFixtureScan() {
        return [
            SELECT Id, OwnerId
            FROM Security_Scan__c
            WHERE CorrelationId__c = :SCAN_CORRELATION
            LIMIT 1
        ];
    }

    private static Security_Asset__c getFixtureAsset() {
        return [
            SELECT Id, OwnerId
            FROM Security_Asset__c
            WHERE AssetKey__c = :ASSET_KEY
            LIMIT 1
        ];
    }

    private static Id getFixtureMetricId(Id scanId) {
        return [
            SELECT Id
            FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId AND MetricKey__c = :METRIC_KEY
            LIMIT 1
        ]
        .Id;
    }

    private static Id getFixtureFindingId(Id scanId) {
        return [
            SELECT Id
            FROM Security_Finding__c
            WHERE SecurityScan__c = :scanId AND FindingKey__c = :FINDING_KEY
            LIMIT 1
        ]
        .Id;
    }

    private static Id getFixtureDetailId(Id scanId) {
        return [
            SELECT Id
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scanId
                AND DetailKey__c = 'cross-owner-permission-detail'
            LIMIT 1
        ]
        .Id;
    }

    private static Id getFixtureSnapshotId(Id scanId) {
        return [
            SELECT Id
            FROM Security_Asset_Snapshot__c
            WHERE SecurityScan__c = :scanId
            LIMIT 1
        ]
        .Id;
    }

    private static Id getFixtureConfigId() {
        return [
            SELECT Id
            FROM Security_Observatory_Config__c
            WHERE Name = 'Default'
            LIMIT 1
        ]
        .Id;
    }

    private static Boolean hasObservedFamilyStatus(
        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statuses,
        Id scanId
    ) {
        for (
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status : statuses
        ) {
            if (
                status.scanId == scanId &&
                status.familyKey == 'permission_risk' &&
                status.evidenceState == 'observed'
            ) {
                return true;
            }
        }
        return false;
    }

    private static SecurityObservatoryController.AssetRow findAsset(
        List<SecurityObservatoryController.AssetRow> assets
    ) {
        for (SecurityObservatoryController.AssetRow asset : assets) {
            if (asset.assetKey == ASSET_KEY) {
                return asset;
            }
        }
        System.assert(false, 'The cross-owner asset must be readable.');
        return null;
    }

    private static Boolean containsScanOption(
        List<SecurityObservatoryController.ScanOption> options,
        Id scanId
    ) {
        for (SecurityObservatoryController.ScanOption option : options) {
            if (option.scanId == scanId) {
                return true;
            }
        }
        return false;
    }

    private static void assertUserModeUpdateDenied(
        SObject record,
        String message
    ) {
        Boolean denied = false;
        try {
            Database.update(record, AccessLevel.USER_MODE);
        } catch (Exception expectedException) {
            denied = true;
        }
        System.assert(denied, message);
    }

    private static void assertDynamicAssetFieldUpdateDenied(
        Id assetId,
        String fieldApiName,
        Object value,
        String message
    ) {
        Boolean denied = false;
        try {
            Security_Asset__c blockedUpdate = new Security_Asset__c(
                Id = assetId
            );
            blockedUpdate.put(fieldApiName, value);
            Database.update(blockedUpdate, AccessLevel.USER_MODE);
        } catch (Exception expectedException) {
            denied = true;
        }
        System.assert(denied, message);
    }

    private static void assertUserModeQueryDenied(
        String queryText,
        String message
    ) {
        Boolean denied = false;
        try {
            Database.query(queryText);
        } catch (Exception expectedException) {
            denied = true;
        }
        System.assert(denied, message);
    }
}
