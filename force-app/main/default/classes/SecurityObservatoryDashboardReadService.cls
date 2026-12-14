public inherited sharing class SecurityObservatoryDashboardReadService {
    private static final String HEALTH_CHECK_SCORE_METRIC_KEY = 'healthcheck.score';
    private static final String HEALTH_CHECK_AVAILABILITY_FINDING_KEY_LIKE = 'healthcheck.availability:%';
    private static final String HEALTH_CHECK_AVAILABILITY_DETAIL_TYPE = 'Health Check Availability';
    private static final String HEALTH_CHECK_CLASSIFICATION_AVAILABLE = 'Available';
    private static final String HEALTH_CHECK_CLASSIFICATION_NAMED_CREDENTIAL_MISSING = 'NamedCredentialMissing';
    private static final String HEALTH_CHECK_CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED = 'PrincipalUnauthenticated';
    private static final String HEALTH_CHECK_CLASSIFICATION_FORBIDDEN = 'ForbiddenOrInsufficientAccess';
    private static final String HEALTH_CHECK_CLASSIFICATION_UNAVAILABLE = 'Unavailable';
    private static final String HEALTH_CHECK_CLASSIFICATION_UNKNOWN = 'Unknown';
    private static final String DEFAULT_FINDING_STATUS = 'New';
    private static final String RETENTION_FOOTPRINT_REASON_UNAVAILABLE = 'unavailable';
    private static final String RETENTION_FOOTPRINT_REASON_POLICY_UNAVAILABLE = 'policy_unavailable';
    private static final String RETENTION_FOOTPRINT_REASON_PREVIEW_FAILED = 'preview_failed';
    private static final String ORG_WARNING_CLASSIFICATION_PRODUCTION_LIKE = 'productionLike';
    private static final String ORG_WARNING_CLASSIFICATION_DEVELOPER_EDITION = 'nonProductionDeveloperEdition';
    private static final String ORG_WARNING_CLASSIFICATION_SALESFORCE_SANDBOX = 'salesforceSandbox';
    private static final String ORG_WARNING_CLASSIFICATION_UNKNOWN = 'unknown';
    private static final String ORG_WARNING_SEVERITY_CAUTION = 'caution';
    private static final String ORG_WARNING_SEVERITY_INFORMATIONAL = 'informational';
    private static final String ORG_WARNING_PRODUCTION_LIKE_TITLE = 'Production-like org caution';
    private static final String ORG_WARNING_DEVELOPER_EDITION_TITLE = 'Non-production Developer Edition';
    private static final String ORG_WARNING_UNKNOWN_TITLE = 'Org type not verified';
    private static final String FAMILY_EVIDENCE_READ_LIMITATION = 'Some retained scanner-family evidence could not be read for this scan. Affected families are shown as Unknown and no clean or zero result is implied.';
    private static final String FAMILY_EVIDENCE_READ_NEXT_ACTION = 'Reopen the dashboard for this scan. If the limitation persists, review least-privilege read access to retained scan evidence for this persona.';
    private static final Set<String> ALLOWED_RETENTION_CLEANUP_STATES = new Set<String>{
        'Complete',
        'Incomplete',
        'Deferred',
        'Unavailable'
    };
    private static final Integer SBS_CONTROL_INVENTORY_SUMMARY_ROW_LIMIT = 500;
    private static final Integer SBS_CONTROL_INVENTORY_ROW_LIMIT = 100;
    private static final String SBS_CONTROL_INVENTORY_STATUS_AVAILABLE = 'current_controls_available';
    private static final String SBS_CONTROL_INVENTORY_LABEL_AVAILABLE = 'Current control inventory available';
    private static final String SBS_CONTROL_INVENTORY_LABEL_UNAVAILABLE = 'Control inventory summary unavailable';
    private static final String SBS_CONTROL_INVENTORY_LIMITATION_UNAVAILABLE = 'Parsed control inventory is unavailable; internal error details are not shown.';
    private static final String SBS_CONTROL_INVENTORY_LIMITATION_AVAILABLE = 'Control inventory summary is advisory inventory only; no dashboard control-row rendering is included.';
    private static final Integer SBS_STAMPED_COVERAGE_TEXT_MAX_LENGTH = 255;
    private static final Integer DASHBOARD_ASSET_SOURCE_ROW_LIMIT = 100;
    private static final Integer DASHBOARD_ASSET_USAGE_ROW_LIMIT = 100;
    private static final String CONNECTED_APP_SOURCE_TYPE = 'Connected App';
    private static final String CONNECTED_APPLICATION_OBJECT_API_NAME = 'ConnectedApplication';
    private static final String OAUTH_TOKEN_USAGE_TYPE = 'OAuth Token';
    private static final String OAUTH_AUTHORIZATION_EVIDENCE_PREFIX = 'OAuth authorisation observed.';
    private static final String OAUTH_EVIDENCE_TYPE_AUTHORIZATION = 'authorisation';
    private static final String OAUTH_EVIDENCE_TYPE_SUMMARY = 'summary';
    private static final String OAUTH_TOKEN_SOURCE_TYPE = 'OAuth Token';
    private static final String OAUTH_TOKEN_SOURCE_OBJECT_API_NAME = 'OAuthToken';
    private static final String FINDING_SEVERITY_CRITICAL = 'Critical';
    private static final String FINDING_SEVERITY_HIGH = 'High';
    private static final String FINDING_SEVERITY_MODERATE = 'Moderate';
    private static final String CHECK_OUTCOME_RISK_EVIDENCE = 'Risk evidence';
    private static final String CHECK_OUTCOME_NO_RISK_EVIDENCE = 'No risk evidence surfaced';
    private static final String CHECK_OUTCOME_NOT_ASSESSED = 'Not assessed';
    private static final String REASON_SOURCE_VISIBILITY_LIMITED = 'source_visibility_limited';
    private static final String CHECK_OUTCOME_UNKNOWN_ERROR = 'Unknown/Error';
    private static final String COVERAGE_TYPE_AUTOMATED = 'Automated';
    private static final String COVERAGE_TYPE_PARTIAL_EVIDENCE = 'Partial Evidence';
    private static final String COVERAGE_TYPE_MANUAL_REQUIRED = 'Manual Required';
    private static final String COVERAGE_TYPE_NOT_COVERED = 'Not Covered';
    private static final String COVERAGE_TYPE_EXTENDED_CHECK = 'Extended Check';
    private static final Integer SBS_TRACEABILITY_ATTRIBUTED_FAMILY_LIMIT = 200;
    private static final String ORG_WARNING_PRODUCTION_LIKE_MESSAGE =
        'This target org appears production-like. ' +
        'Security Observatory applies the server-owned retention policy for the current org classification and effective evidence detail. ' +
        'Running an extra manual scan may make older retained scan detail cleanup candidates after the new snapshot is created. ' +
        'Export or replicate evidence to customer-owned storage first if long-term audit history is required. ' +
        'This warning is advisory and does not run cleanup or remediation.';
    private static final String ORG_WARNING_DEVELOPER_EDITION_MESSAGE =
        'This target org is labelled non-production Developer Edition. ' +
        'Security Observatory applies the server-owned retention policy for the current org classification and effective evidence detail. ' +
        'Running another manual scan may update retained evidence and identify older detail as cleanup candidates. ' +
        'This is not Salesforce sandbox clone evidence and does not prove production readiness.';
    private static final String ORG_WARNING_UNKNOWN_MESSAGE =
        'Security Observatory could not verify whether this target org is production-like or non-production. ' +
        'Treat this org classification as unknown. ' +
        'Security Observatory applies the server-owned retention policy for the current org classification and effective evidence detail, and another manual scan may affect retained evidence. ' +
        'Verify the org outside the app before using this evidence for release or audit decisions.';
    private static final List<String> RETENTION_FOOTPRINT_OBJECT_ORDER = new List<String>{
        'Security_Scan__c',
        'Security_Scan_Detail__c',
        'Security_Metric__c',
        'Security_Finding__c',
        'Security_Asset_Snapshot__c',
        'Security_Asset_Usage__c',
        'Security_Asset_Source__c',
        'Security_Asset__c'
    };
    private static final Map<String, String> RETENTION_FOOTPRINT_OBJECT_LABELS = new Map<String, String>{
        'Security_Scan__c' => 'Scans',
        'Security_Scan_Detail__c' => 'Scan details',
        'Security_Metric__c' => 'Metrics',
        'Security_Finding__c' => 'Findings',
        'Security_Asset_Snapshot__c' => 'Asset snapshots',
        'Security_Asset_Usage__c' => 'Asset usages',
        'Security_Asset_Source__c' => 'Asset source links',
        'Security_Asset__c' => 'Assets'
    };
    private static final Set<String> ALLOWED_SCANNER_FAMILY_STATES = new Set<String>{
        SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
        SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
        SecurityScannerFamilyEvidenceService.STATE_NOT_RETURNED,
        SecurityScannerFamilyEvidenceService.STATE_SKIPPED,
        SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
        SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
        SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED,
        SecurityScannerFamilyEvidenceService.STATE_UNKNOWN
    };
    private static final Set<String> ALLOWED_STAMPED_COVERAGE_STATUSES = new Set<String>{
        SecuritySbsStampedResolverService.STATUS_NATIVE_ONLY,
        SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE,
        SecuritySbsStampedResolverService.STATUS_REGISTRY_EMPTY,
        SecuritySbsStampedResolverService.STATUS_REGISTRY_MISSING,
        SecuritySbsStampedResolverService.STATUS_REGISTRY_MISMATCH,
        SecuritySbsStampedResolverService.STATUS_REGISTRY_CONFLICT,
        SecuritySbsStampedResolverService.STATUS_RESOLVER_UNAVAILABLE
    };
    @TestVisible
    private static Boolean forceRetentionFootprintPreviewFailureForTest = false;
    @TestVisible
    private static OrgClassificationProvider orgClassificationProvider = new OrgClassificationProvider();

    private class HealthCheckAvailabilitySnapshot {
        String findingTitle;
        String findingEvidence;
        String findingRecommendation;
        String detailStatus;
        String detailEvidence;
        String detailRecommendation;
    }

    @TestVisible
    private virtual class OrgClassificationProvider {
        protected OrgClassificationProvider() {
        }

        protected virtual SecurityOrgClassificationService.OrgClassification getCurrentClassification() {
            return SecurityOrgClassificationService.getCurrentClassification();
        }
    }

    public static SecurityObservatoryController.DashboardResponse getLatestDashboard(
        Boolean canRunScan,
        Boolean canViewAdminConfiguration,
        Boolean canManageSettings,
        Boolean canEditFindingReview,
        SecurityObservatoryController.HealthCheckStatus testSelfCalloutPreflightStatus
    ) {
        String localOrgId = UserInfo.getOrganizationId();

        List<Security_Scan__c> scans = [
            SELECT
                Id,
                Name,
                ScanStatus__c,
                ScanType__c,
                ScanDate__c,
                StartedAt__c,
                CompletedAt__c,
                DurationMilliseconds__c,
                TotalFindings__c,
                ErrorCount__c,
                Summary__c,
                RetentionCleanupState__c,
                EffectiveEvidenceLevel__c,
                CorrelationId__c,
                Source_Org__c,
                Source_Org__r.Org_Id__c,
                Source_Org__r.Name,
                Source_Org__r.Org_Alias__c,
                Source_Org__r.Org_Type__c,
                SourceOrgId__c,
                SourceOrgName__c
            FROM Security_Scan__c
            WHERE SourceOrgId__c = :localOrgId OR SourceOrgId__c = NULL
            WITH USER_MODE
            ORDER BY CreatedDate DESC
            LIMIT 1
        ];

        if (scans.isEmpty()) {
            return initialiseResponse(
                canRunScan,
                canViewAdminConfiguration,
                canManageSettings
            );
        }

        return buildDashboard(
            scans[0],
            canRunScan,
            canViewAdminConfiguration,
            canManageSettings,
            canEditFindingReview,
            testSelfCalloutPreflightStatus
        );
    }

    public static SecurityObservatoryController.DashboardResponse getDashboardByScanId(
        Id scanId,
        Boolean canRunScan,
        Boolean canViewAdminConfiguration,
        Boolean canManageSettings,
        Boolean canEditFindingReview,
        SecurityObservatoryController.HealthCheckStatus testSelfCalloutPreflightStatus
    ) {
        if (scanId == null) {
            return getLatestDashboard(
                canRunScan,
                canViewAdminConfiguration,
                canManageSettings,
                canEditFindingReview,
                testSelfCalloutPreflightStatus
            );
        }

        Security_Scan__c scanRecord = [
            SELECT
                Id,
                Name,
                ScanStatus__c,
                ScanType__c,
                ScanDate__c,
                StartedAt__c,
                CompletedAt__c,
                DurationMilliseconds__c,
                TotalFindings__c,
                ErrorCount__c,
                Summary__c,
                RetentionCleanupState__c,
                EffectiveEvidenceLevel__c,
                CorrelationId__c,
                Source_Org__c,
                Source_Org__r.Org_Id__c,
                Source_Org__r.Name,
                Source_Org__r.Org_Alias__c,
                Source_Org__r.Org_Type__c,
                SourceOrgId__c,
                SourceOrgName__c
            FROM Security_Scan__c
            WHERE Id = :scanId
            WITH USER_MODE
            LIMIT 1
        ];

        return buildDashboard(
            scanRecord,
            canRunScan,
            canViewAdminConfiguration,
            canManageSettings,
            canEditFindingReview,
            testSelfCalloutPreflightStatus
        );
    }

    private static SecurityObservatoryController.DashboardResponse initialiseResponse(
        Boolean canRunScan,
        Boolean canViewAdminConfiguration,
        Boolean canManageSettings
    ) {
        SecurityObservatoryController.DashboardResponse response = new SecurityObservatoryController.DashboardResponse();
        response.canRunScan = canRunScan;
        response.canViewAdminConfiguration = canViewAdminConfiguration;
        response.canManageSettings = canManageSettings;
        response.metrics = new List<SecurityObservatoryController.MetricRow>();
        response.findings = new List<SecurityObservatoryController.FindingRow>();
        response.findingSeverityCounts = new SecurityObservatoryController.FindingSeverityCounts();
        response.findingSeverityCounts.critical = 0;
        response.findingSeverityCounts.high = 0;
        response.findingSeverityCounts.moderate = 0;
        response.findingSeverityCounts.medium = 0;
        response.findingSeverityCounts.low = 0;
        response.findingSeverityCounts.info = 0;
        response.assets = new List<SecurityObservatoryController.AssetRow>();
        response.assetSources = new List<SecurityObservatoryController.AssetSourceRow>();
        response.assetUsages = new List<SecurityObservatoryController.AssetUsageRow>();
        response.hasRetainedInactiveOauthUsageSummaryRows = null;
        response.hasLegacyOauthUsageSummaryRows = null;
        response.requiredRoles = new List<SecurityObservatoryController.RequiredRoleRow>();
        response.details = new List<SecurityObservatoryController.ScanDetailRow>();
        response.healthCheckStatus = null;
        response.orgTypeWarning = buildOrgTypeWarning();
        response.scannerFamilyEvidenceReadWarning = null;
        response.sbsRegistryStatus = buildSbsRegistryStatusContext(
            SecuritySbsMappingService.resolveCurrentRegistry().status
        );
        response.sbsControlInventorySummary = buildSbsControlInventorySummaryContext();
        response.sbsControlInventoryRows = buildSbsControlInventoryRowsContext();
        response.nativeCapabilityRegisterRows = SecurityNativeCapabilityRegisterService.getCapabilities();
        response.scannerFamilyStatuses = new List<SecurityObservatoryController.ScannerFamilyStatusRow>();
        response.checkStatuses = new List<SecurityObservatoryController.CheckStatusRow>();
        response.retentionFootprint = null;
        return response;
    }

    private static SecurityObservatoryController.DashboardResponse buildDashboard(
        Security_Scan__c scanRecord,
        Boolean canRunScan,
        Boolean canViewAdminConfiguration,
        Boolean canManageSettings,
        Boolean canEditFindingReview,
        SecurityObservatoryController.HealthCheckStatus testSelfCalloutPreflightStatus
    ) {
        SecurityObservatoryController.DashboardResponse response = initialiseResponse(
            canRunScan,
            canViewAdminConfiguration,
            canManageSettings
        );
        SecuritySbsMappingService.CurrentRegistryResolution registryResolution = SecuritySbsMappingService.resolveCurrentRegistry();
        response.sbsRegistryStatus = buildSbsRegistryStatusContext(
            registryResolution.status
        );
        SecuritySbsStampedResolverService.Resolution stampedResolution = SecuritySbsStampedResolverService.resolveForScanId(
            scanRecord.Id
        );
        response.sbsStampedCoverage = buildSbsStampedCoverageContext(
            SecuritySbsCoverageDerivationService.deriveForScanId(scanRecord.Id)
        );
        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyEvidenceStatuses = SecurityScannerFamilyEvidenceService.getFamilyStatuses(
            scanRecord.Id
        );
        response.latestScan = buildScanSummary(scanRecord);
        response.metrics = getMetrics(scanRecord.Id);
        SecurityObservatoryDetailReadService.applyMetricDetailAvailability(
            scanRecord.Id,
            scanRecord.EffectiveEvidenceLevel__c,
            response.metrics,
            familyEvidenceStatuses
        );
        response.assetSources = getDashboardAssetSources();
        response.assetUsages = getDashboardAssetUsages(scanRecord.Id);
        response.hasRetainedInactiveOauthUsageSummaryRows = hasRetainedInactiveOauthUsageSummaryRows(
            scanRecord.Id
        );
        response.hasLegacyOauthUsageSummaryRows = hasLegacyOauthUsageSummaryRows(
            scanRecord.Id
        );
        response.scannerFamilyStatuses = getScannerFamilyStatuses(
            familyEvidenceStatuses,
            buildStampedRegistryMappingContext(stampedResolution)
        );
        suppressNonActionableDelegatedAdminStatuses(
            response.scannerFamilyStatuses
        );
        response.scannerFamilyEvidenceReadWarning = buildScannerFamilyEvidenceReadWarning(
            response.scannerFamilyStatuses
        );
        response.findings = getFindings(scanRecord.Id, canEditFindingReview);
        response.findingSeverityCounts = getExactFindingSeverityCounts(
            scanRecord.Id,
            null,
            null
        );
        response.sbsControlTraceability = buildSbsControlTraceability(
            scanRecord.Id,
            scanRecord.Name,
            stampedResolution,
            response.sbsStampedCoverage,
            response.scannerFamilyStatuses
        );
        applyFindingCoverageTypes(
            response.findings,
            response.scannerFamilyStatuses
        );
        response.checkStatuses = getCheckStatuses(
            response.scannerFamilyStatuses,
            getExactFamilyKeysWithFindings(scanRecord.Id)
        );
        response.retentionFootprint = buildRetentionFootprint(
            response.canViewAdminConfiguration,
            response.canManageSettings
        );
        response.healthCheckStatus = buildHealthCheckStatus(
            scanRecord.Id,
            response.metrics,
            response.canViewAdminConfiguration,
            testSelfCalloutPreflightStatus
        );
        return response;
    }

    private static SecurityObservatoryController.ScanSummary buildScanSummary(
        Security_Scan__c scanRecord
    ) {
        SecurityObservatoryController.ScanSummary summary = new SecurityObservatoryController.ScanSummary();
        summary.scanId = scanRecord.Id;
        summary.scanNumber = scanRecord.Name;
        summary.scanStatus = scanRecord.ScanStatus__c;
        summary.effectiveEvidenceLevel = scanRecord.EffectiveEvidenceLevel__c;
        summary.scanType = scanRecord.ScanType__c;
        summary.scanDate = scanRecord.ScanDate__c;
        summary.startedAt = scanRecord.StartedAt__c;
        summary.completedAt = scanRecord.CompletedAt__c;
        summary.durationMilliseconds = scanRecord.DurationMilliseconds__c;
        summary.totalFindings = scanRecord.TotalFindings__c;
        summary.errorCount = scanRecord.ErrorCount__c;
        summary.summary = scanRecord.Summary__c;
        summary.retentionCleanupState = mapRetentionCleanupState(
            scanRecord.RetentionCleanupState__c
        );
        summary.correlationId = scanRecord.CorrelationId__c;
        summary.sourceOrgRecordId = scanRecord.Source_Org__c;
        summary.sourceOrgId = scanRecord.Source_Org__r == null
            ? scanRecord.SourceOrgId__c
            : scanRecord.Source_Org__r.Org_Id__c;
        summary.sourceOrgName = scanRecord.Source_Org__r == null
            ? scanRecord.SourceOrgName__c
            : scanRecord.Source_Org__r.Name;
        summary.sourceOrgAlias = scanRecord.Source_Org__r == null
            ? null
            : scanRecord.Source_Org__r.Org_Alias__c;
        summary.sourceOrgType = scanRecord.Source_Org__r == null
            ? null
            : scanRecord.Source_Org__r.Org_Type__c;
        return summary;
    }

    private static String mapRetentionCleanupState(String persistedState) {
        if (String.isBlank(persistedState)) {
            return null;
        }

        return ALLOWED_RETENTION_CLEANUP_STATES.contains(persistedState)
            ? persistedState
            : 'Unavailable';
    }

    private static SecurityObservatoryController.OrgTypeWarning buildOrgTypeWarning() {
        SecurityOrgClassificationService.OrgClassification orgClassification = resolveOrgClassification();

        if (
            orgClassification ==
            SecurityOrgClassificationService.OrgClassification.Production
        ) {
            return buildVisibleOrgTypeWarning(
                ORG_WARNING_CLASSIFICATION_PRODUCTION_LIKE,
                ORG_WARNING_SEVERITY_CAUTION,
                ORG_WARNING_PRODUCTION_LIKE_TITLE,
                ORG_WARNING_PRODUCTION_LIKE_MESSAGE
            );
        }

        if (
            orgClassification ==
            SecurityOrgClassificationService.OrgClassification.Sandbox
        ) {
            return buildHiddenOrgTypeWarning(
                ORG_WARNING_CLASSIFICATION_SALESFORCE_SANDBOX,
                ORG_WARNING_SEVERITY_INFORMATIONAL
            );
        }

        if (
            orgClassification ==
            SecurityOrgClassificationService.OrgClassification.DeveloperEdition
        ) {
            return buildVisibleOrgTypeWarning(
                ORG_WARNING_CLASSIFICATION_DEVELOPER_EDITION,
                ORG_WARNING_SEVERITY_INFORMATIONAL,
                ORG_WARNING_DEVELOPER_EDITION_TITLE,
                ORG_WARNING_DEVELOPER_EDITION_MESSAGE
            );
        }

        return buildVisibleOrgTypeWarning(
            ORG_WARNING_CLASSIFICATION_UNKNOWN,
            ORG_WARNING_SEVERITY_CAUTION,
            ORG_WARNING_UNKNOWN_TITLE,
            ORG_WARNING_UNKNOWN_MESSAGE
        );
    }

    private static SecurityObservatoryController.OrgTypeWarning buildVisibleOrgTypeWarning(
        String classification,
        String severity,
        String title,
        String message
    ) {
        SecurityObservatoryController.OrgTypeWarning warning = new SecurityObservatoryController.OrgTypeWarning();
        warning.visible = true;
        warning.classification = classification;
        warning.severity = severity;
        warning.title = title;
        warning.message = message;
        warning.advisoryOnly = true;
        warning.scanBlocking = false;
        return warning;
    }

    private static SecurityObservatoryController.OrgTypeWarning buildHiddenOrgTypeWarning(
        String classification,
        String severity
    ) {
        SecurityObservatoryController.OrgTypeWarning warning = buildVisibleOrgTypeWarning(
            classification,
            severity,
            null,
            null
        );
        warning.visible = false;
        return warning;
    }

    private static SecurityOrgClassificationService.OrgClassification resolveOrgClassification() {
        try {
            if (orgClassificationProvider == null) {
                return SecurityOrgClassificationService.OrgClassification.Unknown;
            }

            SecurityOrgClassificationService.OrgClassification orgClassification = orgClassificationProvider.getCurrentClassification();
            return orgClassification == null
                ? SecurityOrgClassificationService.OrgClassification.Unknown
                : orgClassification;
        } catch (Exception ignoredException) {
            return SecurityOrgClassificationService.OrgClassification.Unknown;
        }
    }

    private static List<SecurityObservatoryController.MetricRow> getMetrics(
        Id scanId
    ) {
        List<SecurityObservatoryController.MetricRow> rows = new List<SecurityObservatoryController.MetricRow>();

        for (Security_Metric__c metricRecord : [
            SELECT
                Id,
                Section__c,
                MetricKey__c,
                MetricLabel__c,
                MetricType__c,
                NumberValue__c,
                Severity__c,
                DisplayOrder__c,
                Evidence__c,
                Recommendation__c
            FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId
            WITH USER_MODE
            ORDER BY Section__c, DisplayOrder__c, MetricLabel__c
            LIMIT 500
        ]) {
            SecurityObservatoryController.MetricRow row = new SecurityObservatoryController.MetricRow();
            row.metricId = metricRecord.Id;
            row.section = SecurityIpAddressSanitizer.redact(
                metricRecord.Section__c
            );
            row.metricKey = SecurityIpAddressSanitizer.redact(
                metricRecord.MetricKey__c
            );
            row.metricLabel = SecurityIpAddressSanitizer.redact(
                metricRecord.MetricLabel__c
            );
            row.metricType = SecurityIpAddressSanitizer.redact(
                metricRecord.MetricType__c
            );
            row.numberValue = metricRecord.NumberValue__c;
            row.severity = metricRecord.Severity__c;
            row.displayOrder = metricRecord.DisplayOrder__c;
            row.evidence = SecurityIpAddressSanitizer.redact(
                metricRecord.Evidence__c
            );
            row.recommendation = SecurityIpAddressSanitizer.redact(
                metricRecord.Recommendation__c
            );
            rows.add(row);
        }

        return rows;
    }

    private static List<SecurityObservatoryController.AssetSourceRow> getDashboardAssetSources() {
        List<SecurityObservatoryController.AssetSourceRow> rows = new List<SecurityObservatoryController.AssetSourceRow>();
        List<Security_Asset_Source__c> sourceRecords = [
            SELECT
                Id,
                SecurityAsset__c,
                SecurityAsset__r.Name,
                AssetSourceKey__c,
                SourceType__c,
                SourceObjectApiName__c,
                SourceRecordId__c,
                SourceRecordName__c,
                SourceStatus__c,
                SourceOrgName__c,
                SourceOrgType__c,
                FirstSeenAt__c,
                LastSeenAt__c,
                LastChangedAt__c
            FROM Security_Asset_Source__c
            WHERE
                SourceType__c = :CONNECTED_APP_SOURCE_TYPE
                OR SourceObjectApiName__c = :CONNECTED_APPLICATION_OBJECT_API_NAME
                OR (SourceType__c = :OAUTH_TOKEN_SOURCE_TYPE
                AND SourceObjectApiName__c = :OAUTH_TOKEN_SOURCE_OBJECT_API_NAME)
            WITH USER_MODE
            ORDER BY SourceRecordName__c ASC NULLS LAST, Id ASC
            LIMIT :DASHBOARD_ASSET_SOURCE_ROW_LIMIT
        ];
        Map<String, Integer> connectedSourceCountByName = countConnectedApplicationSourcesByName(
            sourceRecords
        );

        for (Security_Asset_Source__c sourceRecord : sourceRecords) {
            if (
                shouldHideReconciledOAuthSource(
                    sourceRecord,
                    connectedSourceCountByName
                )
            ) {
                continue;
            }
            rows.add(buildDashboardAssetSourceRow(sourceRecord));
        }

        return rows;
    }

    private static Map<String, Integer> countConnectedApplicationSourcesByName(
        List<Security_Asset_Source__c> sourceRecords
    ) {
        Map<String, Integer> countByName = new Map<String, Integer>();

        for (Security_Asset_Source__c sourceRecord : sourceRecords) {
            if (!isConnectedApplicationSource(sourceRecord)) {
                continue;
            }

            String normalisedName = normaliseSourceRecordName(
                sourceRecord.SourceRecordName__c
            );
            if (String.isBlank(normalisedName)) {
                continue;
            }

            countByName.put(
                normalisedName,
                countByName.containsKey(normalisedName)
                    ? countByName.get(normalisedName) + 1
                    : 1
            );
        }

        return countByName;
    }

    private static Boolean shouldHideReconciledOAuthSource(
        Security_Asset_Source__c sourceRecord,
        Map<String, Integer> connectedSourceCountByName
    ) {
        if (!isOAuthTokenSource(sourceRecord)) {
            return false;
        }

        String normalisedName = normaliseSourceRecordName(
            sourceRecord.SourceRecordName__c
        );
        return !String.isBlank(normalisedName) &&
            connectedSourceCountByName.get(normalisedName) == 1;
    }

    private static Boolean isConnectedApplicationSource(
        Security_Asset_Source__c sourceRecord
    ) {
        return sourceRecord != null &&
            (sourceRecord.SourceType__c == CONNECTED_APP_SOURCE_TYPE ||
            sourceRecord.SourceObjectApiName__c ==
            CONNECTED_APPLICATION_OBJECT_API_NAME);
    }

    private static Boolean isOAuthTokenSource(
        Security_Asset_Source__c sourceRecord
    ) {
        return sourceRecord != null &&
            sourceRecord.SourceType__c == OAUTH_TOKEN_SOURCE_TYPE &&
            sourceRecord.SourceObjectApiName__c ==
            OAUTH_TOKEN_SOURCE_OBJECT_API_NAME;
    }

    private static String normaliseSourceRecordName(String value) {
        return String.isBlank(value)
            ? ''
            : value.trim().replaceAll('\\s+', ' ').toLowerCase();
    }

    private static List<SecurityObservatoryController.AssetUsageRow> getDashboardAssetUsages(
        Id scanId
    ) {
        List<SecurityObservatoryController.AssetUsageRow> rows = new List<SecurityObservatoryController.AssetUsageRow>();
        if (scanId == null) {
            return rows;
        }

        for (Security_Asset_Usage__c usageRecord : [
            SELECT
                Id,
                SecurityAsset__c,
                SecurityAsset__r.Name,
                UsageType__c,
                UsageStatus__c,
                Username__c,
                UserActive__c,
                UserFrozen__c,
                LicenceName__c,
                SourceObjectApiName__c,
                LastUsedAt__c,
                UseCount__c,
                RiskLevel__c,
                Evidence__c
            FROM Security_Asset_Usage__c
            WHERE
                SecurityScan__c = :scanId
                AND UsageType__c = :OAUTH_TOKEN_USAGE_TYPE
            WITH USER_MODE
            ORDER BY
                LicenceName__c ASC NULLS LAST,
                Username__c ASC NULLS LAST,
                Id ASC
            LIMIT :DASHBOARD_ASSET_USAGE_ROW_LIMIT
        ]) {
            rows.add(buildDashboardAssetUsageRow(usageRecord));
        }

        return rows;
    }

    private static Boolean hasRetainedInactiveOauthUsageSummaryRows(Id scanId) {
        if (scanId == null) {
            return false;
        }

        try {
            return ![
                    SELECT Id
                    FROM Security_Asset_Usage__c
                    WHERE
                        SecurityScan__c = :scanId
                        AND UsageType__c = :OAUTH_TOKEN_USAGE_TYPE
                        AND (UserActive__c = FALSE
                        OR UserFrozen__c = TRUE)
                    WITH USER_MODE
                    LIMIT 1
                ]
                .isEmpty();
        } catch (Exception ignoredException) {
            return null;
        }
    }

    @TestVisible
    private static Boolean hasLegacyOauthUsageSummaryRows(Id scanId) {
        if (scanId == null) {
            return false;
        }

        try {
            List<Security_Asset_Usage__c> sampleRows = [
                SELECT Evidence__c
                FROM Security_Asset_Usage__c
                WHERE
                    SecurityScan__c = :scanId
                    AND UsageType__c = :OAUTH_TOKEN_USAGE_TYPE
                WITH USER_MODE
                ORDER BY Id ASC
                LIMIT 1
            ];
            if (sampleRows.isEmpty()) {
                return false;
            }
            return !isOAuthAuthorizationEvidence(sampleRows[0].Evidence__c);
        } catch (Exception ignoredException) {
            return null;
        }
    }

    private static Boolean isOAuthAuthorizationEvidence(String evidence) {
        return evidence != null &&
            evidence.startsWith(OAUTH_AUTHORIZATION_EVIDENCE_PREFIX);
    }

    private static SecurityObservatoryController.AssetSourceRow buildDashboardAssetSourceRow(
        Security_Asset_Source__c sourceRecord
    ) {
        SecurityObservatoryController.AssetSourceRow row = new SecurityObservatoryController.AssetSourceRow();
        row.sourceId = sourceRecord.Id;
        row.securityAssetId = sourceRecord.SecurityAsset__c;
        row.securityAssetName = sanitiseDashboardInventoryText(
            sourceRecord.SecurityAsset__r == null
                ? null
                : sourceRecord.SecurityAsset__r.Name
        );
        row.assetSourceKey = sanitiseDashboardInventoryText(
            sourceRecord.AssetSourceKey__c
        );
        row.sourceType = sanitiseDashboardInventoryText(
            sourceRecord.SourceType__c
        );
        row.sourceObjectApiName = sanitiseDashboardInventoryText(
            sourceRecord.SourceObjectApiName__c
        );
        row.sourceRecordId = sanitiseDashboardInventoryText(
            sourceRecord.SourceRecordId__c
        );
        row.sourceRecordName = sanitiseDashboardInventoryText(
            sourceRecord.SourceRecordName__c
        );
        row.sourceStatus = sanitiseDashboardInventoryText(
            sourceRecord.SourceStatus__c
        );
        row.sourceOrgName = sanitiseDashboardInventoryText(
            sourceRecord.SourceOrgName__c
        );
        row.sourceOrgType = sanitiseDashboardInventoryText(
            sourceRecord.SourceOrgType__c
        );
        row.firstSeenAt = sourceRecord.FirstSeenAt__c;
        row.lastSeenAt = sourceRecord.LastSeenAt__c;
        row.lastChangedAt = sourceRecord.LastChangedAt__c;
        row.evidence = null;
        return row;
    }

    private static SecurityObservatoryController.AssetUsageRow buildDashboardAssetUsageRow(
        Security_Asset_Usage__c usageRecord
    ) {
        SecurityObservatoryController.AssetUsageRow row = new SecurityObservatoryController.AssetUsageRow();
        row.usageId = usageRecord.Id;
        row.securityAssetId = usageRecord.SecurityAsset__c;
        row.securityAssetName = sanitiseDashboardInventoryText(
            usageRecord.SecurityAsset__r == null
                ? null
                : usageRecord.SecurityAsset__r.Name
        );
        row.usageType = sanitiseDashboardInventoryText(
            usageRecord.UsageType__c
        );
        if (usageRecord.UsageType__c == OAUTH_TOKEN_USAGE_TYPE) {
            row.oauthEvidenceType = isOAuthAuthorizationEvidence(
                    usageRecord.Evidence__c
                )
                ? OAUTH_EVIDENCE_TYPE_AUTHORIZATION
                : OAUTH_EVIDENCE_TYPE_SUMMARY;
        } else {
            row.oauthEvidenceType = null;
        }
        row.usageStatus = sanitiseDashboardInventoryText(
            usageRecord.UsageStatus__c
        );
        row.username = sanitiseDashboardInventoryText(usageRecord.Username__c);
        row.userActive = usageRecord.UserActive__c;
        row.userFrozen = usageRecord.UserFrozen__c;
        row.licenceName = sanitiseDashboardInventoryText(
            usageRecord.LicenceName__c
        );
        row.sourceObjectApiName = sanitiseDashboardInventoryText(
            usageRecord.SourceObjectApiName__c
        );
        row.lastUsedAt = usageRecord.LastUsedAt__c;
        row.useCount = usageRecord.UseCount__c;
        row.riskLevel = sanitiseDashboardInventoryText(
            usageRecord.RiskLevel__c
        );
        row.evidence = null;
        return row;
    }

    private static String sanitiseDashboardInventoryText(String value) {
        if (String.isBlank(value)) {
            return value;
        }

        String safeValue = value;
        safeValue = safeValue.replaceAll(
            '(?i)access[_ -]?token\\s*[:=]\\s*[^\\s,;]+',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)refresh[_ -]?token\\s*[:=]\\s*[^\\s,;]+',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)session[_ -]?id\\s*[:=]\\s*[^\\s,;]+',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)client[_ -]?secret\\s*[:=]\\s*[^\\s,;]+',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)secret\\s*[:=]\\s*[^\\s,;]+',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)\\b(access[_ -]?token|refresh[_ -]?token|session[_ -]?id|sessionid|client[_ -]?secret|certificate body|private key|raw ip)\\b',
            '[redacted]'
        );
        return SecurityIpAddressSanitizer.redact(safeValue).left(255);
    }

    private static List<SecurityObservatoryController.FindingRow> getFindings(
        Id scanId,
        Boolean canEditFindingReview
    ) {
        List<SecurityObservatoryController.FindingRow> rows = new List<SecurityObservatoryController.FindingRow>();
        String localOrgId = UserInfo.getOrganizationId();

        for (Security_Finding__c findingRecord : [
            SELECT
                Id,
                FindingKey__c,
                SecurityAsset__c,
                Title__c,
                Severity__c,
                Category__c,
                Status__c,
                DeltaStatus__c,
                RiskScore__c,
                Evidence__c,
                Evidence_Type__c,
                Recommendation__c,
                SourceObjectApiName__c,
                SourceRecordName__c,
                ScannerFamilyKey__c,
                SubjectUser__c,
                SubjectUsername__c,
                ObservedAt__c,
                Review_Notes__c,
                ReviewedBy__c,
                ReviewedBy__r.Name,
                ReviewedAt__c,
                Risk_Accepted_Until__c
            FROM Security_Finding__c
            WHERE
                SecurityScan__c = :scanId
                AND (Source_Org__c = NULL
                OR Source_Org__r.Org_Id__c = :localOrgId)
                AND (SubjectUser__c = NULL
                OR SubjectUser__r.IsActive = TRUE
                OR SourceObjectApiName__c = 'OAuthToken')
            WITH USER_MODE
            ORDER BY RiskScore__c DESC NULLS LAST, CreatedDate DESC, Id DESC
            LIMIT 200
        ]) {
            rows.add(buildFindingRow(findingRecord, canEditFindingReview));
        }

        return rows;
    }

    private class FindingPageCursor {
        public String requestHash;
        public Decimal riskScore;
        public Datetime createdDate;
        public Id findingId;
    }

    public static SecurityObservatoryController.PagedFindingResponse getFindingsPage(
        Id scanId,
        String severity,
        String domain,
        String source,
        String cursor,
        Integer pageSize,
        Boolean canEditFindingReview
    ) {
        return readFindingsPage(
            scanId,
            severity,
            domain,
            source,
            null,
            cursor,
            pageSize,
            canEditFindingReview
        );
    }

    public static SecurityObservatoryController.PagedFindingResponse getFindingsListPage(
        Id scanId,
        String severity,
        String domain,
        String source,
        String listKey,
        String cursor,
        Integer pageSize,
        Boolean canEditFindingReview
    ) {
        return readFindingsPage(
            scanId,
            severity,
            domain,
            source,
            listKey,
            cursor,
            pageSize,
            canEditFindingReview
        );
    }

    private static SecurityObservatoryController.PagedFindingResponse readFindingsPage(
        Id scanId,
        String severity,
        String domain,
        String source,
        String listKey,
        String cursor,
        Integer pageSize,
        Boolean canEditFindingReview
    ) {
        if (scanId == null)
            throw new AuraHandledException('Select a scan.');
        String localOrgId = UserInfo.getOrganizationId();
        if (
            [
                    SELECT Id
                    FROM Security_Scan__c
                    WHERE
                        Id = :scanId
                        AND (SourceOrgId__c = :localOrgId
                        OR Source_Org__r.Org_Id__c = :localOrgId)
                    WITH USER_MODE
                    LIMIT 1
                ]
                .isEmpty()
        )
            throw new AuraHandledException('Selected scan unavailable.');

        String safeSeverity = String.isBlank(severity) ||
            severity.trim().equalsIgnoreCase('all')
            ? null
            : severity.trim();
        String safeDomain = String.isBlank(domain) ||
            domain.trim().equalsIgnoreCase('all')
            ? null
            : domain.trim();
        String safeSource = String.isBlank(source) ||
            source.trim().equalsIgnoreCase('all')
            ? null
            : source.trim();
        String safeListKey = String.isBlank(listKey) ? null : listKey.trim();
        if (listKey != null && !isSupportedFindingListKey(safeListKey))
            throw new AuraHandledException('Finding list unavailable.');
        if (
            safeSeverity != null &&
            !new Set<String>{ 'Critical', 'High', 'Medium', 'Low', 'Info' }
                .contains(safeSeverity)
        )
            throw new AuraHandledException('Finding filter unavailable.');
        if (
            safeDomain != null &&
            !new Set<String>{
                    SecurityScannerFamilyAttributionService.DOMAIN_IDENTITY_ACCESS,
                    SecurityScannerFamilyAttributionService.DOMAIN_INTEGRATION_SURFACE,
                    SecurityScannerFamilyAttributionService.DOMAIN_ENTITLEMENTS_ASSETS,
                    SecurityScannerFamilyAttributionService.DOMAIN_UNCLASSIFIED
                }
                .contains(safeDomain)
        )
            throw new AuraHandledException('Finding filter unavailable.');
        if (
            safeSource != null &&
            !Pattern.matches('[a-z0-9_]{1,40}', safeSource)
        )
            throw new AuraHandledException('Finding filter unavailable.');

        Integer effectiveSize = pageSize == null ||
            pageSize < 1
            ? 25
            : Math.min(pageSize, 50);
        String requestHash = EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(
                    String.valueOf(scanId) +
                        '|' +
                        String.valueOf(safeSeverity) +
                        '|' +
                        String.valueOf(safeDomain) +
                        '|' +
                        String.valueOf(safeSource) +
                        (safeListKey == null ? '' : '|' + safeListKey)
                )
            )
        );
        Decimal cursorRisk;
        Datetime cursorDate;
        Id cursorId;
        if (!String.isBlank(cursor)) {
            try {
                FindingPageCursor decoded = (FindingPageCursor) JSON.deserialize(
                    EncodingUtil.base64Decode(cursor).toString(),
                    FindingPageCursor.class
                );
                if (
                    decoded == null ||
                    decoded.requestHash != requestHash ||
                    decoded.createdDate == null ||
                    decoded.findingId == null
                )
                    throw new AuraHandledException(
                        'Finding page expired. Restart from page one.'
                    );
                cursorRisk = decoded.riskScore;
                cursorDate = decoded.createdDate;
                cursorId = decoded.findingId;
            } catch (Exception invalidCursor) {
                throw new AuraHandledException(
                    'Finding page expired. Restart from page one.'
                );
            }
        }

        Map<String, Object> findingBinds = new Map<String, Object>{
            'scanId' => scanId,
            'localOrgId' => localOrgId,
            'safeSeverity' => safeSeverity,
            'safeDomain' => safeDomain,
            'safeSource' => safeSource,
            'cursorRisk' => cursorRisk,
            'cursorDate' => cursorDate,
            'cursorId' => cursorId,
            'effectiveSize' => effectiveSize
        };

        SecurityObservatoryController.PagedFindingResponse result = new SecurityObservatoryController.PagedFindingResponse();
        result.rows = new List<SecurityObservatoryController.FindingRow>();
        result.hasMore = false;
        result.cursor = null;
        result.classificationBackfillRequired = ![
                SELECT Id
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c = :scanId
                    AND CanonicalDomain__c = NULL
                    AND (Source_Org__c = NULL
                    OR Source_Org__r.Org_Id__c = :localOrgId)
                WITH USER_MODE
                LIMIT 1
            ]
            .isEmpty();
        if (
            result.classificationBackfillRequired &&
            (safeDomain != null ||
            safeSource != null)
        )
            throw new AuraHandledException(
                'Historical finding classification is pending.'
            );

        String baseWhere =
            ' WHERE SecurityScan__c = :scanId ' +
            'AND (Source_Org__c = NULL OR Source_Org__r.Org_Id__c = :localOrgId) ' +
            'AND (SubjectUser__c = NULL OR SubjectUser__r.IsActive = TRUE ' +
            'OR SourceObjectApiName__c = \'OAuthToken\') ';
        if (safeSeverity != null)
            baseWhere += 'AND Severity__c = :safeSeverity ';
        if (safeDomain != null)
            baseWhere += 'AND CanonicalDomain__c = :safeDomain ';
        if (safeSource != null)
            baseWhere += 'AND ScannerFamilyKey__c = :safeSource ';
        if (safeListKey != null)
            baseWhere += findingListPredicate(safeListKey);
        String pageWhere = baseWhere;
        if (cursorId != null)
            pageWhere += findingAfterCursorPredicate(cursorRisk);
        String selectFields =
            'SELECT Id, CreatedDate, FindingKey__c, SecurityAsset__c, Title__c, ' +
            'Severity__c, Category__c, Status__c, DeltaStatus__c, RiskScore__c, ' +
            'Evidence__c, Evidence_Type__c, Recommendation__c, SourceObjectApiName__c, ' +
            'SourceRecordName__c, ScannerFamilyKey__c, CanonicalDomain__c, SubjectUser__c, ' +
            'SubjectUsername__c, ObservedAt__c, Review_Notes__c, ReviewedBy__c, ' +
            'ReviewedBy__r.Name, ReviewedAt__c, Risk_Accepted_Until__c ' +
            'FROM Security_Finding__c';
        String orderAndLimit =
            ' ORDER BY RiskScore__c DESC NULLS LAST, ' +
            'CreatedDate DESC, Id DESC LIMIT :effectiveSize';
        List<Security_Finding__c> records = (List<Security_Finding__c>) Database.queryWithBinds(
            selectFields + pageWhere + orderAndLimit,
            findingBinds,
            AccessLevel.USER_MODE
        );
        for (Security_Finding__c record : records)
            result.rows.add(buildFindingRow(record, canEditFindingReview));
        applyFindingCoverageTypes(
            result.rows,
            getScannerFamilyStatuses(
                SecurityScannerFamilyEvidenceService.getFamilyStatuses(scanId),
                buildStampedRegistryMappingContext(
                    SecuritySbsStampedResolverService.resolveForScanId(scanId)
                )
            )
        );
        if (!records.isEmpty()) {
            Security_Finding__c last = records[records.size() - 1];
            cursorRisk = last.RiskScore__c;
            cursorDate = last.CreatedDate;
            cursorId = last.Id;
            findingBinds.put('cursorRisk', cursorRisk);
            findingBinds.put('cursorDate', cursorDate);
            findingBinds.put('cursorId', cursorId);
            String nextWhere =
                baseWhere + findingAfterCursorPredicate(cursorRisk);
            List<Security_Finding__c> nextRows = (List<Security_Finding__c>) Database.queryWithBinds(
                'SELECT Id FROM Security_Finding__c' +
                    nextWhere +
                    ' ORDER BY RiskScore__c DESC NULLS LAST, CreatedDate DESC, Id DESC LIMIT 1',
                findingBinds,
                AccessLevel.USER_MODE
            );
            result.hasMore = !nextRows.isEmpty();
            if (result.hasMore) {
                FindingPageCursor next = new FindingPageCursor();
                next.requestHash = requestHash;
                next.riskScore = cursorRisk;
                next.createdDate = cursorDate;
                next.findingId = cursorId;
                result.cursor = EncodingUtil.base64Encode(
                    Blob.valueOf(JSON.serialize(next))
                );
            }
        }
        if (safeListKey == null)
            result.severityCounts = getExactFindingSeverityCounts(
                scanId,
                safeDomain,
                safeSource
            );
        else {
            String countQueryText =
                'SELECT COUNT() FROM Security_Finding__c' + baseWhere;
            result.totalCount = Database.countQueryWithBinds(
                countQueryText,
                findingBinds,
                AccessLevel.USER_MODE
            );
        }
        return result;
    }

    private static Boolean isSupportedFindingListKey(String listKey) {
        if (String.isBlank(listKey))
            return false;
        List<String> parts = listKey.split(':');
        return parts.size() == 2 &&
            new Set<String>{ 'critical', 'high', 'moderate' }
                .contains(parts[0]) &&
            new Set<String>{
                    'general',
                    'salesforce_user_licences',
                    'permission_set_licences'
                }
                .contains(parts[1]);
    }

    private static String findingListPredicate(String listKey) {
        List<String> parts = listKey.split(':');
        String predicate = parts[0] == 'critical'
            ? 'AND Severity__c = \'Critical\' '
            : parts[0] == 'high'
                  ? 'AND Severity__c = \'High\' '
                  : 'AND Severity__c IN (\'Medium\', \'Low\', \'Info\') ';
        if (parts[1] == 'general')
            return predicate +
                'AND (ScannerFamilyKey__c = NULL OR ScannerFamilyKey__c NOT IN ' +
                '(\'salesforce_user_licences\', \'permission_set_licences\')) ';
        if (parts[1] == 'salesforce_user_licences')
            return predicate +
                'AND ScannerFamilyKey__c = \'salesforce_user_licences\' ';
        if (parts[1] == 'permission_set_licences')
            return predicate +
                'AND ScannerFamilyKey__c = \'permission_set_licences\' ';
        throw new AuraHandledException('Finding list unavailable.');
    }

    private static String findingAfterCursorPredicate(Decimal cursorRisk) {
        String tied = '(CreatedDate < :cursorDate OR (CreatedDate = :cursorDate AND Id < :cursorId))';
        if (cursorRisk == null)
            return 'AND RiskScore__c = NULL AND ' + tied + ' ';
        return 'AND (RiskScore__c < :cursorRisk OR RiskScore__c = NULL OR ' +
            '(RiskScore__c = :cursorRisk AND ' +
            tied +
            ')) ';
    }

    private static SecurityObservatoryController.FindingSeverityCounts getExactFindingSeverityCounts(
        Id scanId,
        String safeDomain,
        String safeSource
    ) {
        SecurityObservatoryController.FindingSeverityCounts counts = new SecurityObservatoryController.FindingSeverityCounts();
        String localOrgId = UserInfo.getOrganizationId();
        counts.critical = 0;
        counts.high = 0;
        counts.moderate = 0;
        counts.medium = 0;
        counts.low = 0;
        counts.info = 0;
        String queryText =
            'SELECT Severity__c severity, COUNT(Id) total FROM Security_Finding__c ' +
            'WHERE SecurityScan__c = :scanId ' +
            'AND (Source_Org__c = NULL OR Source_Org__r.Org_Id__c = :localOrgId) ' +
            'AND (SubjectUser__c = NULL ' +
            'OR SubjectUser__r.IsActive = TRUE OR SourceObjectApiName__c = \'OAuthToken\') ';
        if (safeDomain != null)
            queryText += 'AND CanonicalDomain__c = :safeDomain ';
        if (safeSource != null)
            queryText += 'AND ScannerFamilyKey__c = :safeSource ';
        queryText += 'GROUP BY Severity__c';
        Map<String, Object> binds = new Map<String, Object>{
            'scanId' => scanId,
            'localOrgId' => localOrgId,
            'safeDomain' => safeDomain,
            'safeSource' => safeSource
        };
        for (
            SObject aggregate : Database.queryWithBinds(
                queryText,
                binds,
                AccessLevel.USER_MODE
            )
        ) {
            String rawSeverity = (String) aggregate.get('severity');
            Integer count = (Integer) aggregate.get('total');
            if (rawSeverity == 'Critical')
                counts.critical += count;
            else if (rawSeverity == 'High')
                counts.high += count;
            else if (rawSeverity == 'Low')
                counts.low += count;
            else if (rawSeverity == 'Info')
                counts.info += count;
            else if (rawSeverity == 'Medium') {
                counts.medium += count;
                counts.moderate += count;
            } else
                counts.moderate += count;
        }
        return counts;
    }

    private static SecurityObservatoryController.FindingRow buildFindingRow(
        Security_Finding__c findingRecord,
        Boolean canEditFindingReview
    ) {
        SecurityObservatoryController.FindingRow row = new SecurityObservatoryController.FindingRow();
        row.findingId = findingRecord.Id;
        row.findingKey = findingRecord.FindingKey__c;
        row.securityAssetId = findingRecord.SecurityAsset__c;
        row.title = SecurityIpAddressSanitizer.redact(findingRecord.Title__c);
        row.severity = normaliseFindingSeverity(findingRecord.Severity__c);
        row.storedSeverity = findingRecord.Severity__c;
        row.checkOutcome = CHECK_OUTCOME_RISK_EVIDENCE;
        // New rows use immutable retained attribution. The classifier
        // fallback is display-only compatibility for historical Findings
        // rows and is never consumed by SBS supporting-evidence reads.
        row.scannerFamilyKey = String.isBlank(findingRecord.ScannerFamilyKey__c)
            ? SecurityScannerFamilyAttributionService.resolve(findingRecord)
            : findingRecord.ScannerFamilyKey__c;
        row.canonicalDomain = SecurityScannerFamilyAttributionService.resolveCanonicalDomain(
            findingRecord,
            row.scannerFamilyKey
        );
        row.coverageType = COVERAGE_TYPE_NOT_COVERED;
        row.category = SecurityIpAddressSanitizer.redact(
            findingRecord.Category__c
        );
        row.evidenceType = SecurityIpAddressSanitizer.redact(
            findingRecord.Evidence_Type__c
        );
        row.status = String.isBlank(findingRecord.Status__c)
            ? DEFAULT_FINDING_STATUS
            : SecurityIpAddressSanitizer.redact(findingRecord.Status__c);
        row.deltaStatus = SecurityIpAddressSanitizer.redact(
            findingRecord.DeltaStatus__c
        );
        row.riskScore = findingRecord.RiskScore__c;
        row.evidence = SecurityIpAddressSanitizer.redact(
            findingRecord.Evidence__c
        );
        row.recommendation = SecurityIpAddressSanitizer.redact(
            findingRecord.Recommendation__c
        );
        row.sourceObjectApiName = SecurityIpAddressSanitizer.redact(
            findingRecord.SourceObjectApiName__c
        );
        row.sourceRecordName = SecurityIpAddressSanitizer.redact(
            findingRecord.SourceRecordName__c
        );
        row.subjectUserId = findingRecord.SubjectUser__c;
        row.subjectUsername = SecurityIpAddressSanitizer.redact(
            findingRecord.SubjectUsername__c
        );
        row.observedAt = findingRecord.ObservedAt__c;
        row.reviewNotes = SecurityIpAddressSanitizer.redact(
            findingRecord.Review_Notes__c
        );
        row.reviewedById = findingRecord.ReviewedBy__c;
        row.reviewedByName = findingRecord.ReviewedBy__r == null
            ? null
            : SecurityIpAddressSanitizer.redact(
                  findingRecord.ReviewedBy__r.Name
              );
        row.reviewedAt = findingRecord.ReviewedAt__c;
        row.riskAcceptedUntil = findingRecord.Risk_Accepted_Until__c;
        row.canEditReview = canEditFindingReview;
        row.details = new List<SecurityObservatoryController.ScanDetailRow>();

        return row;
    }

    private static void applyFindingCoverageTypes(
        List<SecurityObservatoryController.FindingRow> findings,
        List<SecurityObservatoryController.ScannerFamilyStatusRow> scannerFamilyStatuses
    ) {
        if (findings == null || findings.isEmpty()) {
            return;
        }

        Map<String, String> coverageTypeByFamilyKey = new Map<String, String>();
        if (scannerFamilyStatuses != null) {
            for (
                SecurityObservatoryController.ScannerFamilyStatusRow status : scannerFamilyStatuses
            ) {
                if (status == null || String.isBlank(status.familyKey)) {
                    continue;
                }

                String coverageType = status.sbsMapping == null
                    ? COVERAGE_TYPE_NOT_COVERED
                    : normaliseCoverageType(status.sbsMapping.coverageStatus);
                coverageTypeByFamilyKey.put(
                    normaliseScannerFamilyKeyForModel(status.familyKey),
                    coverageType
                );
            }
        }

        for (SecurityObservatoryController.FindingRow finding : findings) {
            String familyKey = normaliseScannerFamilyKeyForModel(
                finding.scannerFamilyKey
            );
            finding.coverageType = !String.isBlank(familyKey) &&
                coverageTypeByFamilyKey.containsKey(familyKey)
                ? coverageTypeByFamilyKey.get(familyKey)
                : COVERAGE_TYPE_NOT_COVERED;
        }
    }

    private static List<SecurityObservatoryController.CheckStatusRow> getCheckStatuses(
        List<SecurityObservatoryController.ScannerFamilyStatusRow> scannerFamilyStatuses,
        Set<String> familyKeysWithFindings
    ) {
        List<SecurityObservatoryController.CheckStatusRow> rows = new List<SecurityObservatoryController.CheckStatusRow>();
        if (scannerFamilyStatuses == null || scannerFamilyStatuses.isEmpty()) {
            return rows;
        }

        if (familyKeysWithFindings == null)
            familyKeysWithFindings = new Set<String>();
        for (
            SecurityObservatoryController.ScannerFamilyStatusRow status : scannerFamilyStatuses
        ) {
            if (status == null || String.isBlank(status.familyKey)) {
                continue;
            }

            String familyKey = normaliseScannerFamilyKeyForModel(
                status.familyKey
            );
            String checkOutcome = remapScannerFamilyStateToCheckOutcome(
                status.evidenceState,
                familyKeysWithFindings.contains(familyKey),
                status.safeReasonCode
            );
            if (String.isBlank(checkOutcome)) {
                continue;
            }

            SecurityObservatoryController.CheckStatusRow row = new SecurityObservatoryController.CheckStatusRow();
            row.familyKey = familyKey;
            row.checkOutcome = checkOutcome;
            row.coverageType = status.sbsMapping == null
                ? COVERAGE_TYPE_NOT_COVERED
                : normaliseCoverageType(status.sbsMapping.coverageStatus);
            rows.add(row);
        }

        return rows;
    }

    private static Set<String> getExactFamilyKeysWithFindings(Id scanId) {
        Set<String> familyKeys = new Set<String>();
        String localOrgId = UserInfo.getOrganizationId();
        for (AggregateResult aggregate : [
            SELECT ScannerFamilyKey__c familyKey, COUNT(Id) total
            FROM Security_Finding__c
            WHERE
                SecurityScan__c = :scanId
                AND ScannerFamilyKey__c != NULL
                AND (Source_Org__c = NULL
                OR Source_Org__r.Org_Id__c = :localOrgId)
                AND (SubjectUser__c = NULL
                OR SubjectUser__r.IsActive = TRUE
                OR SourceObjectApiName__c = 'OAuthToken')
            WITH USER_MODE
            GROUP BY ScannerFamilyKey__c
        ]) {
            String familyKey = normaliseScannerFamilyKeyForModel(
                (String) aggregate.get('familyKey')
            );
            if (!String.isBlank(familyKey)) {
                familyKeys.add(familyKey);
            }
        }
        return familyKeys;
    }

    private static String remapScannerFamilyStateToCheckOutcome(
        String evidenceState,
        Boolean familyProducedFinding,
        String safeReasonCode
    ) {
        String state = normaliseScannerFamilyEvidenceState(evidenceState);
        if (state == SecurityScannerFamilyEvidenceService.STATE_OBSERVED) {
            return familyProducedFinding == true
                ? CHECK_OUTCOME_RISK_EVIDENCE
                : (safeReasonCode == REASON_SOURCE_VISIBILITY_LIMITED
                      ? CHECK_OUTCOME_NOT_ASSESSED
                      : CHECK_OUTCOME_UNKNOWN_ERROR);
        }
        if (state == SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED) {
            return safeReasonCode == REASON_SOURCE_VISIBILITY_LIMITED
                ? CHECK_OUTCOME_NOT_ASSESSED
                : CHECK_OUTCOME_NO_RISK_EVIDENCE;
        }
        return CHECK_OUTCOME_UNKNOWN_ERROR;
    }

    private static List<SecurityObservatoryController.ScannerFamilyStatusRow> getScannerFamilyStatuses(
        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyEvidenceStatuses,
        SecuritySbsMappingService.RegistryContext registryContext
    ) {
        List<SecurityObservatoryController.ScannerFamilyStatusRow> rows = new List<SecurityObservatoryController.ScannerFamilyStatusRow>();
        if (familyEvidenceStatuses == null) {
            return rows;
        }

        SecuritySbsMappingService.RegistryContext safeRegistryContext = registryContext ==
            null
            ? SecuritySbsMappingService.missingRegistryContext()
            : registryContext;
        for (
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status : familyEvidenceStatuses
        ) {
            if (status == null || String.isBlank(status.familyKey)) {
                continue;
            }
            if (
                status.familyKey == 'delegated_admin' &&
                status.expectedForScan != true
            ) {
                continue;
            }

            String evidenceState = normaliseScannerFamilyEvidenceState(
                status.evidenceState
            );
            SecurityObservatoryController.ScannerFamilyStatusRow row = new SecurityObservatoryController.ScannerFamilyStatusRow();
            row.familyKey = status.familyKey;
            row.evidenceState = evidenceState;
            row.safeReasonCode = status.safeReasonCode;
            row.coverageKeys = status.coverageKeys == null
                ? new List<String>()
                : new List<String>(status.coverageKeys);
            row.sbsMapping = buildScannerFamilySbsMappingContext(
                SecuritySbsMappingService.resolveFamilyMapping(
                    status.familyKey,
                    evidenceState,
                    safeRegistryContext
                )
            );
            rows.add(row);
        }

        return rows;
    }

    private static void suppressNonActionableDelegatedAdminStatuses(
        List<SecurityObservatoryController.ScannerFamilyStatusRow> statuses
    ) {
        if (statuses == null) {
            return;
        }

        for (Integer index = statuses.size() - 1; index >= 0; index--) {
            SecurityObservatoryController.ScannerFamilyStatusRow status = statuses[
                index
            ];
            String evidenceState = status == null
                ? null
                : normaliseScannerFamilyEvidenceState(status.evidenceState);
            if (
                status != null &&
                status.familyKey == 'delegated_admin' &&
                (evidenceState ==
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE ||
                evidenceState ==
                SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED)
            ) {
                statuses.remove(index);
            }
        }
    }

    private static SecurityObservatoryController.ScannerFamilyEvidenceReadWarning buildScannerFamilyEvidenceReadWarning(
        List<SecurityObservatoryController.ScannerFamilyStatusRow> statuses
    ) {
        if (statuses == null || statuses.isEmpty()) {
            return null;
        }

        Set<String> catalogueFamilyKeys = new Set<String>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        ) {
            if (entry != null && !String.isBlank(entry.familyKey)) {
                catalogueFamilyKeys.add(entry.familyKey);
            }
        }

        Set<String> affectedFamilyKeys = new Set<String>();
        for (
            SecurityObservatoryController.ScannerFamilyStatusRow status : statuses
        ) {
            if (
                status != null &&
                status.evidenceState ==
                SecurityScannerFamilyEvidenceService.STATE_UNKNOWN &&
                status.safeReasonCode ==
                SecurityScannerFamilyEvidenceService.REASON_FAMILY_EVIDENCE_READ_FAILED &&
                catalogueFamilyKeys.contains(status.familyKey)
            ) {
                affectedFamilyKeys.add(status.familyKey);
            }
        }
        if (affectedFamilyKeys.isEmpty()) {
            return null;
        }

        SecurityObservatoryController.ScannerFamilyEvidenceReadWarning warning = new SecurityObservatoryController.ScannerFamilyEvidenceReadWarning();
        warning.degraded = true;
        warning.reasonCode = SecurityScannerFamilyEvidenceService.REASON_FAMILY_EVIDENCE_READ_FAILED;
        warning.limitation = FAMILY_EVIDENCE_READ_LIMITATION;
        warning.safeNextAction = FAMILY_EVIDENCE_READ_NEXT_ACTION;
        warning.affectedFamilyCount = affectedFamilyKeys.size();
        return warning;
    }

    private static SecuritySbsMappingService.RegistryContext buildStampedRegistryMappingContext(
        SecuritySbsStampedResolverService.Resolution resolution
    ) {
        if (
            resolution == null ||
            resolution.resolverStatusKey !=
            SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE ||
            resolution.controls == null
        ) {
            return SecuritySbsMappingService.missingRegistryContext();
        }

        List<SecuritySbsMappingService.CopiedControlMapping> copiedMappings = new List<SecuritySbsMappingService.CopiedControlMapping>();
        for (
            SecuritySbsStampedResolverService.ControlDescriptor control : resolution.controls
        ) {
            if (control == null) {
                continue;
            }
            SecuritySbsMappingService.CopiedFamilyResolution familyResolution = SecuritySbsMappingService.resolveCopiedFamilyKeys(
                control.scannerFamilyKey,
                null
            );
            if (familyResolution.isValid != true) {
                continue;
            }
            copiedMappings.add(
                new SecuritySbsMappingService.CopiedControlMapping(
                    control.controlKey,
                    control.coverageStatus,
                    familyResolution.orderedFamilyKeys
                )
            );
        }
        return SecuritySbsMappingService.currentRegistryContext(
            resolution.registryVersionLabel,
            copiedMappings
        );
    }

    private static SecurityObservatoryController.ScannerFamilySbsMappingContext buildScannerFamilySbsMappingContext(
        SecuritySbsMappingService.MappingResult mappingResult
    ) {
        if (mappingResult == null) {
            return null;
        }

        SecurityObservatoryController.ScannerFamilySbsMappingContext context = new SecurityObservatoryController.ScannerFamilySbsMappingContext();
        context.mappingStatus = mappingResult.mappingStatus;
        context.alignmentType = mappingResult.alignmentType;
        context.alignmentReference = mappingResult.alignmentReference;
        context.coverageStatus = mappingResult.coverageStatus;
        context.evaluationStatus = mappingResult.evaluationStatus;
        context.registryVersion = mappingResult.registryVersion;
        context.limitation = mappingResult.limitation;
        return context;
    }

    private static SecurityObservatoryController.SbsRegistryStatusContext buildSbsRegistryStatusContext(
        SecuritySbsMappingService.RegistryStatus registryStatus
    ) {
        SecuritySbsMappingService.RegistryStatus safeStatus = registryStatus ==
            null
            ? SecuritySbsMappingService.unavailableRegistryResolution().status
            : registryStatus;
        SecurityObservatoryController.SbsRegistryStatusContext context = new SecurityObservatoryController.SbsRegistryStatusContext();
        context.statusKey = safeStatus.statusKey;
        context.statusLabel = safeStatus.statusLabel;
        context.versionLabel = safeStatus.versionLabel;
        context.sourceLabel = safeStatus.sourceLabel;
        context.limitation = safeStatus.limitation;
        context.lastLoadedLabel = safeStatus.lastLoadedLabel;
        return context;
    }

    private static SecurityObservatoryController.SbsControlInventorySummaryContext buildSbsControlInventorySummaryContext() {
        return buildSbsControlInventorySummaryContext(
            SecuritySbsRegistryInventoryService.selectCurrentControlInventory(
                SBS_CONTROL_INVENTORY_SUMMARY_ROW_LIMIT
            )
        );
    }

    private static SecurityObservatoryController.SbsControlInventorySummaryContext buildSbsControlInventorySummaryContext(
        SecuritySbsRegistryInventoryService.InventoryResult inventoryResult
    ) {
        SecurityObservatoryController.SbsControlInventorySummaryContext context = initialiseSbsControlInventorySummaryContext(
            inventoryResult
        );
        if (
            inventoryResult == null ||
            inventoryResult.statusKey !=
            SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_AVAILABLE
        ) {
            return context;
        }

        context.statusKey = SBS_CONTROL_INVENTORY_STATUS_AVAILABLE;
        context.statusLabel = SBS_CONTROL_INVENTORY_LABEL_AVAILABLE;
        context.limitation = SBS_CONTROL_INVENTORY_LIMITATION_AVAILABLE;
        if (inventoryResult.rows == null) {
            return context;
        }

        for (
            SecuritySbsRegistryInventoryService.ControlInventoryRow row : inventoryResult.rows
        ) {
            incrementSbsControlCoverageCount(
                context,
                normaliseSbsControlCoverageStatus(
                    row == null ? null : row.coverageStatus
                )
            );
        }

        return context;
    }

    private static SecurityObservatoryController.SbsControlInventorySummaryContext initialiseSbsControlInventorySummaryContext(
        SecuritySbsRegistryInventoryService.InventoryResult inventoryResult
    ) {
        SecurityObservatoryController.SbsControlInventorySummaryContext context = new SecurityObservatoryController.SbsControlInventorySummaryContext();
        context.statusKey = sanitiseSbsControlInventoryText(
            inventoryResult == null ? null : inventoryResult.statusKey,
            SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_UNAVAILABLE
        );
        context.statusLabel = sanitiseSbsControlInventoryText(
            inventoryResult == null ? null : inventoryResult.statusLabel,
            SBS_CONTROL_INVENTORY_LABEL_UNAVAILABLE
        );
        context.registryKey = sanitiseSbsControlInventoryText(
            inventoryResult == null ? null : inventoryResult.registryKey,
            'Not available'
        );
        context.versionLabel = sanitiseSbsControlInventoryText(
            inventoryResult == null ? null : inventoryResult.versionLabel,
            'Not available'
        );
        context.sourceLabel = sanitiseSbsControlInventoryText(
            inventoryResult == null ? null : inventoryResult.sourceLabel,
            'Parsed SBS registry storage'
        );
        context.mappingRevision = inventoryResult == null ||
            inventoryResult.mappingRevision == null ||
            inventoryResult.mappingRevision <= 0
            ? null
            : inventoryResult.mappingRevision;
        context.controlCount = normaliseSbsControlInventoryCount(
            inventoryResult == null ? null : inventoryResult.controlCount
        );
        context.returnedRowCount = normaliseSbsControlInventoryCount(
            inventoryResult == null ? null : inventoryResult.returnedRowCount
        );
        context.mappingRecordCount = normaliseSbsControlInventoryCount(
            inventoryResult == null ? null : inventoryResult.mappingRecordCount
        );
        context.automatedCount = 0;
        context.partialEvidenceCount = 0;
        context.manualRequiredCount = 0;
        context.notCoveredCount = 0;
        context.extendedCheckCount = 0;
        context.notEvaluatedCount = 0;
        context.limitation = sanitiseSbsControlInventoryText(
            inventoryResult == null ? null : inventoryResult.limitation,
            SBS_CONTROL_INVENTORY_LIMITATION_UNAVAILABLE
        );

        if (
            inventoryResult == null ||
            !isSbsControlInventoryAvailableStatus(inventoryResult.statusKey)
        ) {
            context.controlCount = 0;
            context.returnedRowCount = 0;
            context.mappingRecordCount = 0;
        }

        return context;
    }

    private static SecurityObservatoryController.SbsControlInventoryRowsContext buildSbsControlInventoryRowsContext() {
        return buildSbsControlInventoryRowsContext(
            SecuritySbsRegistryInventoryService.selectCurrentControlInventory(
                SBS_CONTROL_INVENTORY_ROW_LIMIT
            )
        );
    }

    private static SecurityObservatoryController.SbsControlInventoryRowsContext buildSbsControlInventoryRowsContext(
        SecuritySbsRegistryInventoryService.InventoryResult inventoryResult
    ) {
        SecurityObservatoryController.SbsControlInventoryRowsContext context = initialiseSbsControlInventoryRowsContext(
            inventoryResult
        );
        if (
            inventoryResult == null ||
            !isSbsControlInventoryAvailableStatus(inventoryResult.statusKey) ||
            inventoryResult.rows == null
        ) {
            context.controlCount = 0;
            context.returnedRowCount = 0;
            context.truncated = false;
            return context;
        }

        for (
            SecuritySbsRegistryInventoryService.ControlInventoryRow row : inventoryResult.rows
        ) {
            if (context.rows.size() >= SBS_CONTROL_INVENTORY_ROW_LIMIT) {
                break;
            }
            context.rows.add(buildSbsControlInventoryRowContext(row));
        }

        context.returnedRowCount = context.rows.size();
        context.truncated = context.controlCount > context.returnedRowCount;
        return context;
    }

    private static SecurityObservatoryController.SbsControlInventoryRowsContext initialiseSbsControlInventoryRowsContext(
        SecuritySbsRegistryInventoryService.InventoryResult inventoryResult
    ) {
        SecurityObservatoryController.SbsControlInventoryRowsContext context = new SecurityObservatoryController.SbsControlInventoryRowsContext();
        context.statusKey = sanitiseSbsControlInventoryText(
            inventoryResult == null ? null : inventoryResult.statusKey,
            SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_UNAVAILABLE
        );
        context.statusLabel = sanitiseSbsControlInventoryText(
            inventoryResult == null ? null : inventoryResult.statusLabel,
            SBS_CONTROL_INVENTORY_LABEL_UNAVAILABLE
        );
        context.registryKey = sanitiseSbsControlInventoryText(
            inventoryResult == null ? null : inventoryResult.registryKey,
            'Not available'
        );
        context.versionLabel = sanitiseSbsControlInventoryText(
            inventoryResult == null ? null : inventoryResult.versionLabel,
            'Not available'
        );
        context.sourceLabel = sanitiseSbsControlInventoryText(
            inventoryResult == null ? null : inventoryResult.sourceLabel,
            'Parsed SBS registry storage'
        );
        context.controlCount = normaliseSbsControlInventoryCount(
            inventoryResult == null ? null : inventoryResult.controlCount
        );
        context.returnedRowCount = normaliseSbsControlInventoryCount(
            inventoryResult == null ? null : inventoryResult.returnedRowCount
        );
        context.rowLimit = SBS_CONTROL_INVENTORY_ROW_LIMIT;
        context.truncated = false;
        context.limitation = sanitiseSbsControlInventoryText(
            inventoryResult == null ? null : inventoryResult.limitation,
            SBS_CONTROL_INVENTORY_LIMITATION_UNAVAILABLE
        );
        context.rows = new List<SecurityObservatoryController.SbsControlInventoryRowContext>();
        return context;
    }

    private static SecurityObservatoryController.SbsControlInventoryRowContext buildSbsControlInventoryRowContext(
        SecuritySbsRegistryInventoryService.ControlInventoryRow inventoryRow
    ) {
        SecurityObservatoryController.SbsControlInventoryRowContext row = new SecurityObservatoryController.SbsControlInventoryRowContext();
        row.controlKey = sanitiseSbsControlInventoryText(
            inventoryRow == null ? null : inventoryRow.controlKey,
            'Not available'
        );
        row.controlTitle = sanitiseSbsControlInventoryText(
            inventoryRow == null ? null : inventoryRow.controlTitle,
            'Not available'
        );
        row.domainLabel = sanitiseSbsControlInventoryText(
            inventoryRow == null ? null : inventoryRow.domainLabel,
            'Not available'
        );
        row.categoryLabel = sanitiseSbsControlInventoryText(
            inventoryRow == null ? null : inventoryRow.categoryLabel,
            'Not available'
        );
        row.coverageStatus = normaliseSbsControlCoverageStatus(
            inventoryRow == null ? null : inventoryRow.coverageStatus
        );
        row.scannerFamilyKey = sanitiseSbsControlInventoryText(
            inventoryRow == null ? null : inventoryRow.scannerFamilyKey,
            'Not mapped'
        );
        row.displayOrder = inventoryRow == null
            ? null
            : inventoryRow.displayOrder;
        return row;
    }

    @TestVisible
    private static SecurityObservatoryController.SbsControlTraceabilityContext buildSbsControlTraceability(
        Id scanId,
        String scanNumber,
        SecuritySbsStampedResolverService.Resolution resolution,
        SecurityObservatoryController.SbsStampedCoverageContext coverage,
        List<SecurityObservatoryController.ScannerFamilyStatusRow> familyStatuses
    ) {
        SecurityObservatoryController.SbsControlTraceabilityContext context = new SecurityObservatoryController.SbsControlTraceabilityContext();
        context.rows = new List<SecurityObservatoryController.SbsControlTraceabilityRow>();
        context.scanNumber = sanitiseSbsStampedCoverageText(scanNumber);
        context.registryKey = resolution == null
            ? null
            : sanitiseSbsStampedCoverageText(resolution.registryKey);
        context.registryVersionLabel = resolution == null
            ? null
            : sanitiseSbsStampedCoverageText(resolution.registryVersionLabel);
        context.mappingRevision = resolution == null
            ? null
            : resolution.mappingRevision;
        context.legacyOrPreContract =
            coverage == null ||
            coverage.catalogueBacked != true;
        context.available =
            resolution != null &&
            resolution.controls != null &&
            !resolution.controls.isEmpty();
        context.exportAvailable =
            context.available && context.legacyOrPreContract != true;
        context.limitation = context.exportAvailable
            ? 'Retained selected-scan traceability only; current registry mappings are not used.'
            : 'Export unavailable — this scan does not contain the complete retained traceability contract.';
        context.partialEvidenceCount = 0;
        context.riskEvidenceCount = 0;
        context.noRiskEvidenceCount = 0;
        context.unknownErrorCount = 0;
        context.notAssessedCount = 0;
        context.needsReviewCount = 0;
        RetainedFindingAttributionContext retainedAttribution = loadRetainedFindingAttribution(
            scanId
        );

        Map<String, SecurityObservatoryController.ScannerFamilyStatusRow> statusesByKey = new Map<String, SecurityObservatoryController.ScannerFamilyStatusRow>();
        for (
            SecurityObservatoryController.ScannerFamilyStatusRow status : familyStatuses ==
                null
                ? new List<SecurityObservatoryController.ScannerFamilyStatusRow>()
                : familyStatuses
        ) {
            if (status != null && !String.isBlank(status.familyKey))
                statusesByKey.put(status.familyKey, status);
        }
        if (!context.available) {
            context.retainedControlCount = 0;
            return context;
        }

        for (
            SecuritySbsStampedResolverService.ControlDescriptor control : resolution.controls
        ) {
            SecurityObservatoryController.SbsControlTraceabilityRow row = new SecurityObservatoryController.SbsControlTraceabilityRow();
            row.controlKey = control.controlKey;
            row.controlTitle = control.controlTitle;
            row.domainLabel = control.domainLabel;
            row.categoryLabel = control.categoryLabel;
            row.coverageType = control.coverageStatus;
            row.mappedFamilyKeys = control.scannerFamilyKeys == null
                ? new List<String>()
                : control.scannerFamilyKeys.clone();
            row.mappedFamiliesLabel = String.join(row.mappedFamilyKeys, ', ');
            List<String> familyStates = new List<String>();
            List<String> degradedCauses = new List<String>();
            Boolean allMappedFamiliesUsable = !row.mappedFamilyKeys.isEmpty();
            Boolean hasSkippedFamily = false;
            Boolean hasInvalidFamily = false;
            row.retainedFindingCount = 0;
            for (String familyKey : row.mappedFamilyKeys) {
                SecurityObservatoryController.ScannerFamilyStatusRow familyStatus = statusesByKey.get(
                    familyKey
                );
                String state = familyStatus == null
                    ? SecurityScannerFamilyEvidenceService.STATE_UNKNOWN
                    : familyStatus.evidenceState;
                familyStates.add(familyKey + ': ' + state);
                if (
                    state !=
                    SecurityScannerFamilyEvidenceService.STATE_OBSERVED &&
                    state !=
                    SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED
                ) {
                    allMappedFamiliesUsable = false;
                    row.degraded = true;
                    if (
                        state ==
                        SecurityScannerFamilyEvidenceService.STATE_SKIPPED
                    ) {
                        hasSkippedFamily = true;
                    } else {
                        hasInvalidFamily = true;
                    }
                    degradedCauses.add(
                        familyKey +
                            ': ' +
                            (familyStatus == null ||
                                String.isBlank(familyStatus.safeReasonCode)
                                ? 'retained family state unavailable'
                                : familyStatus.safeReasonCode)
                    );
                }
            }
            row.degraded = row.degraded == true;
            row.familyStatesLabel = String.join(familyStates, '; ');
            row.degradedCause = row.degraded
                ? String.join(degradedCauses, '; ')
                : '';
            SecuritySbsStampedResolverService.OutcomeDescriptor outcome = resolution.outcomesByMetricKey ==
                null
                ? null
                : resolution.outcomesByMetricKey.get(control.controlKey);
            row.retainedFindingCount = outcome == null ||
                outcome.countValue == null ||
                outcome.countValue < 0
                ? 0
                : outcome.countValue;
            row.supportsSupportingEvidence =
                context.legacyOrPreContract != true &&
                retainedAttribution.available == true &&
                isSupportingEvidenceCoverageType(row.coverageType) &&
                row.retainedFindingCount > 0 &&
                hasPersistedMappedFamilyAttribution(
                    row.mappedFamilyKeys,
                    retainedAttribution.familyKeys
                );
            row.retainedOutcome = outcome == null
                ? 'Not assessed'
                : outcome.outcomeStatus;
            Boolean retainedProvenanceUnresolved =
                context.legacyOrPreContract == true ||
                outcome == null ||
                outcome.resolverStatusKey ==
                SecuritySbsStampedResolverService.OUTCOME_UNRESOLVED_FOR_VERSION ||
                outcome.resolverStatusKey ==
                SecuritySbsStampedResolverService.OUTCOME_MISSING_FOR_CONTROL;
            row.presentationOutcome = resolveSbsPresentationOutcome(
                row.coverageType,
                row.retainedOutcome,
                row.retainedFindingCount,
                retainedProvenanceUnresolved,
                allMappedFamiliesUsable,
                hasSkippedFamily,
                hasInvalidFamily
            );
            if (retainedProvenanceUnresolved) {
                row.limitation = 'Retained traceability is incomplete and has not been reinterpreted using the current registry.';
                row.safeNextAction = 'Review this retained control and its scanner-family evidence manually.';
            } else if (hasInvalidFamily) {
                row.limitation = 'Mapped scanner evidence was unavailable, invalid or degraded; no internal error detail is exposed.';
                row.safeNextAction = 'Review the retained scanner-family status and rerun only under the approved scan procedure.';
            } else if (hasSkippedFamily) {
                row.limitation = 'At least one mapped scanner family was skipped, so no no-risk result is inferred.';
                row.safeNextAction = 'Review the retained scan plan before relying on this control outcome.';
            } else if (
                row.coverageType == COVERAGE_TYPE_PARTIAL_EVIDENCE &&
                !allMappedFamiliesUsable
            ) {
                row.limitation = 'Retained mapped-family evidence is incomplete, so this control needs review.';
                row.safeNextAction = 'Review the retained scanner-family status and mapping provenance.';
            }
            if (!row.mappedFamilyKeys.isEmpty()) {
                row.findingsFamilyKey = row.mappedFamilyKeys[0];
                row.findingsRouteLabel =
                    'View findings for scanner family ' +
                    row.findingsFamilyKey +
                    ', mapped to ' +
                    row.controlKey;
            }
            if (row.coverageType == COVERAGE_TYPE_PARTIAL_EVIDENCE) {
                context.partialEvidenceCount++;
                if (row.presentationOutcome == 'Risk evidence surfaced')
                    context.riskEvidenceCount++;
                else if (row.presentationOutcome == 'No risk evidence surfaced')
                    context.noRiskEvidenceCount++;
                else if (row.presentationOutcome == 'Unknown/Error')
                    context.unknownErrorCount++;
                else if (row.presentationOutcome == 'Not assessed')
                    context.notAssessedCount++;
                else
                    context.needsReviewCount++;
            }
            context.rows.add(row);
        }
        context.retainedControlCount = context.rows.size();
        return context;
    }

    @TestVisible
    private static String resolveSbsPresentationOutcome(
        String coverageType,
        String retainedOutcome,
        Integer retainedFindingCount,
        Boolean retainedProvenanceUnresolved,
        Boolean allMappedFamiliesUsable,
        Boolean hasSkippedFamily,
        Boolean hasInvalidFamily
    ) {
        if (retainedProvenanceUnresolved == true) {
            return 'Needs review';
        }
        if (
            coverageType == COVERAGE_TYPE_MANUAL_REQUIRED ||
            coverageType == COVERAGE_TYPE_NOT_COVERED
        ) {
            return 'Not assessed';
        }
        if (coverageType == COVERAGE_TYPE_PARTIAL_EVIDENCE) {
            if (hasInvalidFamily == true) {
                return 'Unknown/Error';
            }
            if (hasSkippedFamily == true) {
                return 'Not assessed';
            }
            if (allMappedFamiliesUsable == true) {
                return retainedOutcome == 'Risk evidence'
                    ? 'Risk evidence surfaced'
                    : retainedOutcome;
            }
            return 'Needs review';
        }
        return retainedOutcome == 'Risk evidence'
            ? 'Risk evidence surfaced'
            : retainedOutcome;
    }

    private class RetainedFindingAttributionContext {
        Boolean available = false;
        Set<String> familyKeys = new Set<String>();
    }

    private static RetainedFindingAttributionContext loadRetainedFindingAttribution(
        Id scanId
    ) {
        RetainedFindingAttributionContext context = new RetainedFindingAttributionContext();
        if (
            scanId == null ||
            scanId.getSObjectType() != Security_Scan__c.SObjectType
        ) {
            return context;
        }

        try {
            for (AggregateResult groupedFinding : [
                SELECT ScannerFamilyKey__c familyKey
                FROM Security_Finding__c
                WHERE SecurityScan__c = :scanId AND ScannerFamilyKey__c != NULL
                WITH USER_MODE
                GROUP BY ScannerFamilyKey__c
                LIMIT :SBS_TRACEABILITY_ATTRIBUTED_FAMILY_LIMIT
            ]) {
                String familyKey = normaliseScannerFamilyKeyForModel(
                    String.valueOf(groupedFinding.get('familyKey'))
                );
                if (!String.isBlank(familyKey)) {
                    context.familyKeys.add(familyKey);
                }
            }
            context.available = true;
        } catch (Exception ignoredException) {
            context.available = false;
            context.familyKeys.clear();
        }
        return context;
    }

    private static Boolean isSupportingEvidenceCoverageType(
        String coverageType
    ) {
        return coverageType == COVERAGE_TYPE_AUTOMATED ||
            coverageType == COVERAGE_TYPE_PARTIAL_EVIDENCE ||
            coverageType == COVERAGE_TYPE_EXTENDED_CHECK;
    }

    private static Boolean hasPersistedMappedFamilyAttribution(
        List<String> mappedFamilyKeys,
        Set<String> attributedFamilyKeys
    ) {
        if (
            mappedFamilyKeys == null ||
            mappedFamilyKeys.isEmpty() ||
            attributedFamilyKeys == null ||
            attributedFamilyKeys.isEmpty()
        ) {
            return false;
        }
        for (String rawFamilyKey : mappedFamilyKeys) {
            String familyKey = normaliseScannerFamilyKeyForModel(rawFamilyKey);
            if (
                !String.isBlank(familyKey) &&
                attributedFamilyKeys.contains(familyKey)
            ) {
                return true;
            }
        }
        return false;
    }

    @TestVisible
    private static SecurityObservatoryController.SbsStampedCoverageContext buildSbsStampedCoverageContext(
        SecuritySbsCoverageDerivationService.CoverageDerivation derivation
    ) {
        SecurityObservatoryController.SbsStampedCoverageContext context = new SecurityObservatoryController.SbsStampedCoverageContext();
        String resolverStatusKey = normaliseStampedCoverageStatus(
            derivation == null ? null : derivation.resolverStatusKey
        );
        context.resolverStatusKey = resolverStatusKey;
        context.overlayMode = sanitiseSbsStampedCoverageText(
            derivation == null ? null : derivation.overlayMode
        );
        context.registryKey = sanitiseSbsStampedCoverageText(
            derivation == null ? null : derivation.registryKey
        );
        context.registryVersionLabel = sanitiseSbsStampedCoverageText(
            derivation == null ? null : derivation.registryVersionLabel
        );
        context.registryLoadedAt = derivation == null
            ? null
            : derivation.registryLoadedAt;
        context.mappingRevision = derivation == null
            ? null
            : derivation.mappingRevision;
        context.catalogueBacked =
            derivation != null &&
            derivation.catalogueBacked == true;
        context.legacyOrPreCatalogue =
            derivation != null &&
            derivation.legacyOrPreCatalogue == true;
        context.officialControlCount = derivation == null
            ? 0
            : normaliseSbsControlInventoryCount(
                  derivation.officialControlCount
              );
        context.partialEvidenceControlCount = derivation == null
            ? 0
            : normaliseSbsControlInventoryCount(
                  derivation.partialEvidenceControlCount
              );
        context.manualRequiredControlCount = derivation == null
            ? 0
            : normaliseSbsControlInventoryCount(
                  derivation.manualRequiredControlCount
              );
        context.notCoveredControlCount = derivation == null
            ? 0
            : normaliseSbsControlInventoryCount(
                  derivation.notCoveredControlCount
              );
        context.coverageCountsReconcile =
            derivation != null &&
            derivation.coverageCountsReconcile == true;
        context.assessedControlCountN = derivation == null
            ? null
            : derivation.assessedControlCountN;
        context.totalControlCountM = derivation == null
            ? null
            : derivation.totalControlCountM;
        context.notAssessedControlCount = derivation == null
            ? null
            : derivation.notAssessedControlCount;
        context.riskEvidenceControlCount = derivation == null
            ? null
            : derivation.riskEvidenceControlCount;
        context.noRiskEvidenceSurfacedControlCount = derivation == null
            ? null
            : derivation.noRiskEvidenceSurfacedControlCount;
        context.unknownErrorControlCount = derivation == null
            ? null
            : derivation.unknownErrorControlCount;
        context.unresolvedOutcomeCount = derivation == null
            ? 0
            : derivation.unresolvedOutcomeCount;
        context.missingOutcomeCount = derivation == null
            ? 0
            : derivation.missingOutcomeCount;
        context.limitation = sanitiseSbsStampedCoverageText(
            derivation == null ? null : derivation.limitation
        );
        String degradedReason = normaliseOptionalStampedCoverageStatus(
            derivation == null ? null : derivation.degradedReason
        );
        context.degradedReason = degradedReason == null &&
            resolverStatusKey !=
            SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE
            ? resolverStatusKey
            : degradedReason;
        context.derivationAvailable =
            derivation != null &&
            derivation.derivationAvailable == true &&
            derivation.legacyOrPreCatalogue != true &&
            derivation.coverageCountsReconcile == true &&
            resolverStatusKey ==
            SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE;
        return context;
    }

    private static String normaliseStampedCoverageStatus(String value) {
        String safeValue = sanitiseSbsStampedCoverageText(value);
        return ALLOWED_STAMPED_COVERAGE_STATUSES.contains(safeValue)
            ? safeValue
            : SecuritySbsStampedResolverService.STATUS_RESOLVER_UNAVAILABLE;
    }

    private static String normaliseOptionalStampedCoverageStatus(String value) {
        String safeValue = sanitiseSbsStampedCoverageText(value);
        if (safeValue == null) {
            return null;
        }
        return ALLOWED_STAMPED_COVERAGE_STATUSES.contains(safeValue)
            ? safeValue
            : SecuritySbsStampedResolverService.STATUS_RESOLVER_UNAVAILABLE;
    }

    private static String sanitiseSbsStampedCoverageText(String value) {
        if (String.isBlank(value)) {
            return null;
        }

        String trimmedValue = value.trim();
        return trimmedValue.length() > SBS_STAMPED_COVERAGE_TEXT_MAX_LENGTH
            ? trimmedValue.substring(0, SBS_STAMPED_COVERAGE_TEXT_MAX_LENGTH)
            : trimmedValue;
    }

    private static Boolean isSbsControlInventoryAvailableStatus(
        String statusKey
    ) {
        return statusKey ==
            SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_AVAILABLE;
    }

    private static Integer normaliseSbsControlInventoryCount(Integer value) {
        return value == null || value < 0 ? 0 : value;
    }

    private static String sanitiseSbsControlInventoryText(
        String value,
        String fallback
    ) {
        return String.isBlank(value) ? fallback : value.trim();
    }

    private static String normaliseSbsControlCoverageStatus(
        String coverageStatus
    ) {
        String safeStatus = sanitiseSbsControlInventoryText(
            coverageStatus,
            SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED
        );
        return new Set<String>{
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED,
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED,
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_EXTENDED_CHECK,
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED
                }
                .contains(safeStatus)
            ? safeStatus
            : SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED;
    }

    private static void incrementSbsControlCoverageCount(
        SecurityObservatoryController.SbsControlInventorySummaryContext context,
        String coverageStatus
    ) {
        if (
            coverageStatus ==
            SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED
        ) {
            context.automatedCount++;
        } else if (
            coverageStatus ==
            SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE
        ) {
            context.partialEvidenceCount++;
        } else if (
            coverageStatus ==
            SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED
        ) {
            context.manualRequiredCount++;
        } else if (
            coverageStatus ==
            SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED
        ) {
            context.notCoveredCount++;
        } else if (
            coverageStatus ==
            SecuritySbsRegistryInventoryService.COVERAGE_STATUS_EXTENDED_CHECK
        ) {
            context.extendedCheckCount++;
        } else {
            context.notEvaluatedCount++;
        }
    }

    private static String normaliseFindingSeverity(String severity) {
        String severityKey = normaliseModelKey(severity);
        if (severityKey == 'critical') {
            return FINDING_SEVERITY_CRITICAL;
        }
        if (severityKey == 'high') {
            return FINDING_SEVERITY_HIGH;
        }
        return FINDING_SEVERITY_MODERATE;
    }

    private static String normaliseCoverageType(String coverageType) {
        String normalisedCoverageType = String.isBlank(coverageType)
            ? null
            : coverageType.trim();
        if (normalisedCoverageType == COVERAGE_TYPE_AUTOMATED) {
            return COVERAGE_TYPE_AUTOMATED;
        }
        if (normalisedCoverageType == COVERAGE_TYPE_PARTIAL_EVIDENCE) {
            return COVERAGE_TYPE_PARTIAL_EVIDENCE;
        }
        if (normalisedCoverageType == COVERAGE_TYPE_MANUAL_REQUIRED) {
            return COVERAGE_TYPE_MANUAL_REQUIRED;
        }
        if (normalisedCoverageType == COVERAGE_TYPE_EXTENDED_CHECK) {
            return COVERAGE_TYPE_EXTENDED_CHECK;
        }
        return COVERAGE_TYPE_NOT_COVERED;
    }

    private static String normaliseScannerFamilyKeyForModel(String value) {
        return String.isBlank(value)
            ? null
            : value.trim().toLowerCase().replace('-', '_').replace(' ', '_');
    }

    private static String normaliseModelKey(String value) {
        return String.isBlank(value)
            ? ''
            : value.trim().toLowerCase().replaceAll('[^a-z0-9]+', '');
    }

    private static Boolean containsAny(String value, List<String> fragments) {
        if (String.isBlank(value) || fragments == null) {
            return false;
        }
        for (String fragment : fragments) {
            if (!String.isBlank(fragment) && value.contains(fragment)) {
                return true;
            }
        }
        return false;
    }

    private static String normaliseScannerFamilyEvidenceState(String state) {
        if (String.isBlank(state)) {
            return SecurityScannerFamilyEvidenceService.STATE_UNKNOWN;
        }
        String normalisedState = state.trim()
            .toLowerCase()
            .replace('-', '_')
            .replace(' ', '_');
        return ALLOWED_SCANNER_FAMILY_STATES.contains(normalisedState)
            ? normalisedState
            : SecurityScannerFamilyEvidenceService.STATE_UNKNOWN;
    }

    private static SecurityObservatoryController.RetentionFootprintSummary buildRetentionFootprint(
        Boolean canViewAdminConfiguration,
        Boolean canManageSettings
    ) {
        if (
            Test.isRunningTest() && forceRetentionFootprintPreviewFailureForTest
        ) {
            return buildUnavailableRetentionFootprint(
                RETENTION_FOOTPRINT_REASON_PREVIEW_FAILED
            );
        }

        try {
            SecurityScanRetentionCleanupService.RetentionPreviewResult preview = SecurityScanRetentionCleanupService.previewAggressiveRetention(
                null
            );
            return mapRetentionFootprint(
                preview,
                canViewAdminConfiguration == true || canManageSettings == true
            );
        } catch (Exception ignoredException) {
            return buildUnavailableRetentionFootprint(
                RETENTION_FOOTPRINT_REASON_PREVIEW_FAILED
            );
        }
    }

    private static SecurityObservatoryController.RetentionFootprintSummary mapRetentionFootprint(
        SecurityScanRetentionCleanupService.RetentionPreviewResult preview,
        Boolean includeObjectRows
    ) {
        if (
            preview == null ||
            preview.policyAvailable != true ||
            preview.retentionCompletedScanCap == null ||
            preview.retentionCompletedScanCap <= 0
        ) {
            return buildUnavailableRetentionFootprint(
                RETENTION_FOOTPRINT_REASON_POLICY_UNAVAILABLE
            );
        }

        SecurityObservatoryController.RetentionFootprintSummary summary = new SecurityObservatoryController.RetentionFootprintSummary();
        summary.available = true;
        summary.unavailableReasonCode = null;
        summary.retentionCompletedScanCap = preview.retentionCompletedScanCap;
        summary.retainedCompletedScanCount = safeInteger(
            preview.retainedCompletedScanCount,
            0
        );
        summary.cleanupCandidateCompletedScanCount = safeInteger(
            preview.cleanupCandidateCompletedScanCount,
            0
        );
        summary.retainedEvidenceRowCount = safeInteger(
            preview.retainedEvidenceRowCount,
            0
        );
        summary.candidateEvidenceRowCount = safeInteger(
            preview.candidateEvidenceRowCount,
            0
        );
        summary.retainedRowsByObject = includeObjectRows == true
            ? buildRetentionFootprintObjectRows(preview.retainedRowsByObject)
            : new List<SecurityObservatoryController.RetentionFootprintObjectRow>();
        summary.candidateRowsByObject = includeObjectRows == true
            ? buildRetentionFootprintObjectRows(preview.candidateRowsByObject)
            : new List<SecurityObservatoryController.RetentionFootprintObjectRow>();
        summary.hasProtectedOverflow =
            summary.retainedCompletedScanCount >
            summary.retentionCompletedScanCap;
        return summary;
    }

    private static SecurityObservatoryController.RetentionFootprintSummary buildUnavailableRetentionFootprint(
        String reasonCode
    ) {
        SecurityObservatoryController.RetentionFootprintSummary summary = new SecurityObservatoryController.RetentionFootprintSummary();
        summary.available = false;
        summary.unavailableReasonCode = String.isBlank(reasonCode)
            ? RETENTION_FOOTPRINT_REASON_UNAVAILABLE
            : reasonCode;
        summary.retentionCompletedScanCap = null;
        summary.retainedCompletedScanCount = 0;
        summary.cleanupCandidateCompletedScanCount = 0;
        summary.retainedEvidenceRowCount = 0;
        summary.candidateEvidenceRowCount = 0;
        summary.retainedRowsByObject = new List<SecurityObservatoryController.RetentionFootprintObjectRow>();
        summary.candidateRowsByObject = new List<SecurityObservatoryController.RetentionFootprintObjectRow>();
        summary.hasProtectedOverflow = false;
        return summary;
    }

    private static List<SecurityObservatoryController.RetentionFootprintObjectRow> buildRetentionFootprintObjectRows(
        Map<String, Integer> countsByObject
    ) {
        List<SecurityObservatoryController.RetentionFootprintObjectRow> rows = new List<SecurityObservatoryController.RetentionFootprintObjectRow>();
        for (String objectApiName : RETENTION_FOOTPRINT_OBJECT_ORDER) {
            rows.add(
                buildRetentionFootprintObjectRow(
                    objectApiName,
                    countsByObject == null
                        ? 0
                        : countsByObject.get(objectApiName)
                )
            );
        }
        return rows;
    }

    private static SecurityObservatoryController.RetentionFootprintObjectRow buildRetentionFootprintObjectRow(
        String objectApiName,
        Integer rowCount
    ) {
        SecurityObservatoryController.RetentionFootprintObjectRow row = new SecurityObservatoryController.RetentionFootprintObjectRow();
        row.objectApiName = objectApiName;
        row.label = RETENTION_FOOTPRINT_OBJECT_LABELS.containsKey(objectApiName)
            ? RETENTION_FOOTPRINT_OBJECT_LABELS.get(objectApiName)
            : objectApiName;
        row.rowCount = safeInteger(rowCount, 0);
        return row;
    }

    private static Integer safeInteger(Integer value, Integer fallbackValue) {
        return value == null ? fallbackValue : value;
    }

    private static SecurityObservatoryController.HealthCheckStatus buildHealthCheckStatus(
        Id scanId,
        List<SecurityObservatoryController.MetricRow> metrics,
        Boolean canViewAdminConfiguration,
        SecurityObservatoryController.HealthCheckStatus testSelfCalloutPreflightStatus
    ) {
        if (
            getMetricNumberValue(
                findMetricRow(metrics, HEALTH_CHECK_SCORE_METRIC_KEY)
            ) != null
        ) {
            return buildHealthCheckStatus(
                HEALTH_CHECK_CLASSIFICATION_AVAILABLE,
                'Available',
                'Ready',
                'Latest stored Health Check score is available.',
                false
            );
        }

        HealthCheckAvailabilitySnapshot availabilitySnapshot = queryHealthCheckAvailabilitySnapshot(
            scanId
        );
        if (availabilitySnapshot != null) {
            return buildHealthCheckStatusFromSnapshot(availabilitySnapshot);
        }

        SecurityObservatoryController.HealthCheckStatus deferredPreflightStatus = getDeferredSelfCalloutPreflightStatus(
            canViewAdminConfiguration,
            testSelfCalloutPreflightStatus
        );
        return deferredPreflightStatus != null &&
            deferredPreflightStatus.classification !=
            HEALTH_CHECK_CLASSIFICATION_UNKNOWN
            ? cloneHealthCheckStatus(deferredPreflightStatus)
            : null;
    }

    private static HealthCheckAvailabilitySnapshot queryHealthCheckAvailabilitySnapshot(
        Id scanId
    ) {
        if (scanId == null) {
            return null;
        }

        HealthCheckAvailabilitySnapshot snapshot = new HealthCheckAvailabilitySnapshot();

        List<Security_Finding__c> availabilityFindings = [
            SELECT Title__c, Evidence__c, Recommendation__c
            FROM Security_Finding__c
            WHERE
                SecurityScan__c = :scanId
                AND FindingKey__c LIKE :HEALTH_CHECK_AVAILABILITY_FINDING_KEY_LIKE
            WITH USER_MODE
            ORDER BY CreatedDate DESC
            LIMIT 1
        ];

        if (!availabilityFindings.isEmpty()) {
            Security_Finding__c findingRecord = availabilityFindings[0];
            snapshot.findingTitle = SecurityIpAddressSanitizer.redact(
                findingRecord.Title__c
            );
            snapshot.findingEvidence = SecurityIpAddressSanitizer.redact(
                findingRecord.Evidence__c
            );
            snapshot.findingRecommendation = SecurityIpAddressSanitizer.redact(
                findingRecord.Recommendation__c
            );
        }

        List<Security_Scan_Detail__c> availabilityDetails = [
            SELECT Status__c, Evidence__c, Recommendation__c
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scanId
                AND DetailType__c = :HEALTH_CHECK_AVAILABILITY_DETAIL_TYPE
            WITH USER_MODE
            ORDER BY CreatedDate DESC
            LIMIT 1
        ];

        if (!availabilityDetails.isEmpty()) {
            Security_Scan_Detail__c detailRecord = availabilityDetails[0];
            snapshot.detailStatus = SecurityIpAddressSanitizer.redact(
                detailRecord.Status__c
            );
            snapshot.detailEvidence = SecurityIpAddressSanitizer.redact(
                detailRecord.Evidence__c
            );
            snapshot.detailRecommendation = SecurityIpAddressSanitizer.redact(
                detailRecord.Recommendation__c
            );
        }

        return hasHealthCheckAvailabilitySnapshot(snapshot) ? snapshot : null;
    }

    private static Boolean hasHealthCheckAvailabilitySnapshot(
        HealthCheckAvailabilitySnapshot snapshot
    ) {
        return snapshot != null &&
            (!String.isBlank(snapshot.findingTitle) ||
            !String.isBlank(snapshot.findingEvidence) ||
            !String.isBlank(snapshot.findingRecommendation) ||
            !String.isBlank(snapshot.detailStatus) ||
            !String.isBlank(snapshot.detailEvidence) ||
            !String.isBlank(snapshot.detailRecommendation));
    }

    private static SecurityObservatoryController.HealthCheckStatus buildHealthCheckStatusFromSnapshot(
        HealthCheckAvailabilitySnapshot snapshot
    ) {
        String classification = deriveHealthCheckClassification(snapshot);
        return buildHealthCheckStatus(
            classification,
            classification == HEALTH_CHECK_CLASSIFICATION_UNKNOWN
                ? 'Unknown'
                : 'Unavailable',
            firstNonBlank(
                snapshot == null ? null : snapshot.detailStatus,
                getDefaultHealthCheckDetailLabel(classification)
            ),
            firstNonBlank(
                snapshot == null ? null : snapshot.findingRecommendation,
                snapshot == null ? null : snapshot.detailRecommendation,
                getDefaultHealthCheckMessage(classification)
            ),
            shouldWarnBeforeScan(classification)
        );
    }

    private static String deriveHealthCheckClassification(
        HealthCheckAvailabilitySnapshot snapshot
    ) {
        if (
            containsIgnoreCase(
                snapshot == null ? null : snapshot.findingEvidence,
                'Classification=' +
                HEALTH_CHECK_CLASSIFICATION_NAMED_CREDENTIAL_MISSING
            ) ||
            containsIgnoreCase(
                snapshot == null ? null : snapshot.detailEvidence,
                'Classification=' +
                HEALTH_CHECK_CLASSIFICATION_NAMED_CREDENTIAL_MISSING
            )
        ) {
            return HEALTH_CHECK_CLASSIFICATION_NAMED_CREDENTIAL_MISSING;
        }

        if (
            containsIgnoreCase(
                snapshot == null ? null : snapshot.findingEvidence,
                'Classification=' +
                HEALTH_CHECK_CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED
            ) ||
            containsIgnoreCase(
                snapshot == null ? null : snapshot.detailEvidence,
                'Classification=' +
                HEALTH_CHECK_CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED
            ) ||
            containsIgnoreCase(
                snapshot == null ? null : snapshot.detailStatus,
                'Auth required'
            ) ||
            containsIgnoreCase(
                snapshot == null ? null : snapshot.findingTitle,
                're-authentication'
            ) ||
            containsIgnoreCase(
                snapshot == null ? null : snapshot.findingRecommendation,
                'Re-authenticate the Security_Observatory_Self External Credential principal'
            )
        ) {
            return HEALTH_CHECK_CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED;
        }

        if (
            containsIgnoreCase(
                snapshot == null ? null : snapshot.findingEvidence,
                'Classification=' + HEALTH_CHECK_CLASSIFICATION_FORBIDDEN
            ) ||
            containsIgnoreCase(
                snapshot == null ? null : snapshot.detailEvidence,
                'Classification=' + HEALTH_CHECK_CLASSIFICATION_FORBIDDEN
            ) ||
            containsIgnoreCase(
                snapshot == null ? null : snapshot.detailStatus,
                'Permission review required'
            )
        ) {
            return HEALTH_CHECK_CLASSIFICATION_FORBIDDEN;
        }

        if (
            containsIgnoreCase(
                snapshot == null ? null : snapshot.findingEvidence,
                'Classification=' + HEALTH_CHECK_CLASSIFICATION_UNKNOWN
            ) ||
            containsIgnoreCase(
                snapshot == null ? null : snapshot.detailEvidence,
                'Classification=' + HEALTH_CHECK_CLASSIFICATION_UNKNOWN
            )
        ) {
            return HEALTH_CHECK_CLASSIFICATION_UNKNOWN;
        }

        return HEALTH_CHECK_CLASSIFICATION_UNAVAILABLE;
    }

    private static SecurityObservatoryController.HealthCheckStatus getDeferredSelfCalloutPreflightStatus(
        Boolean canViewAdminConfiguration,
        SecurityObservatoryController.HealthCheckStatus testSelfCalloutPreflightStatus
    ) {
        if (Test.isRunningTest() && testSelfCalloutPreflightStatus != null) {
            return cloneHealthCheckStatus(testSelfCalloutPreflightStatus);
        }

        // NamedCredential USER_MODE visibility is not yet proven safe for Operator/Admin personas in a real org.
        // Until that is validated, do not add a setup-object existence query here; rely on persisted Health Check outcomes.
        return buildHealthCheckStatus(
            HEALTH_CHECK_CLASSIFICATION_UNKNOWN,
            canViewAdminConfiguration == true ? 'Unknown' : 'Unavailable',
            canViewAdminConfiguration == true
                ? 'Setup visibility unconfirmed'
                : 'Setup status unavailable',
            canViewAdminConfiguration == true
                ? 'A Named Credential existence pre-check is deferred until USER_MODE visibility is validated for Operator/Admin personas. Review Security_Observatory_Self manually if Health Check remains unavailable.'
                : 'Your current access does not expose Security_Observatory_Self setup status.',
            false
        );
    }

    private static String getDefaultHealthCheckDetailLabel(
        String classification
    ) {
        if (classification == HEALTH_CHECK_CLASSIFICATION_AVAILABLE) {
            return 'Ready';
        }

        if (
            classification ==
            HEALTH_CHECK_CLASSIFICATION_NAMED_CREDENTIAL_MISSING
        ) {
            return 'Setup required';
        }

        if (
            classification ==
            HEALTH_CHECK_CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED
        ) {
            return 'Auth required';
        }

        if (classification == HEALTH_CHECK_CLASSIFICATION_FORBIDDEN) {
            return 'Permission review required';
        }

        if (classification == HEALTH_CHECK_CLASSIFICATION_UNKNOWN) {
            return 'Setup visibility unconfirmed';
        }

        return 'Review required';
    }

    private static String getDefaultHealthCheckMessage(String classification) {
        if (
            classification ==
            HEALTH_CHECK_CLASSIFICATION_NAMED_CREDENTIAL_MISSING
        ) {
            return 'Security_Observatory_Self is not configured or not visible for a safe pre-flight check. Review the Named Credential and External Credential principal setup manually.';
        }

        if (
            classification ==
            HEALTH_CHECK_CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED
        ) {
            return 'Health Check could not be inspected because the Security_Observatory_Self External Credential principal is not authorised. Re-authenticate the External Credential principal.';
        }

        if (classification == HEALTH_CHECK_CLASSIFICATION_FORBIDDEN) {
            return 'Health Check could not be inspected because the Security_Observatory_Self External Credential principal lacks the required access. Review the principal permissions and Tooling API setup manually.';
        }

        if (classification == HEALTH_CHECK_CLASSIFICATION_UNKNOWN) {
            return 'Health Check pre-flight visibility is not yet confirmed safely for this persona. Review the latest scan outcome and setup manually.';
        }

        return 'Health Check could not be inspected safely in the latest scan. Review the Security_Observatory_Self setup manually before relying on this posture area.';
    }

    private static Boolean shouldWarnBeforeScan(String classification) {
        return classification ==
            HEALTH_CHECK_CLASSIFICATION_NAMED_CREDENTIAL_MISSING ||
            classification ==
            HEALTH_CHECK_CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED ||
            classification == HEALTH_CHECK_CLASSIFICATION_FORBIDDEN ||
            classification == HEALTH_CHECK_CLASSIFICATION_UNAVAILABLE;
    }

    private static SecurityObservatoryController.MetricRow findMetricRow(
        List<SecurityObservatoryController.MetricRow> metrics,
        String metricKey
    ) {
        if (String.isBlank(metricKey) || metrics == null) {
            return null;
        }

        for (SecurityObservatoryController.MetricRow metric : metrics) {
            if (metric != null && metric.metricKey == metricKey) {
                return metric;
            }
        }

        return null;
    }

    private static Decimal getMetricNumberValue(
        SecurityObservatoryController.MetricRow metric
    ) {
        return metric == null ? null : metric.numberValue;
    }

    private static SecurityObservatoryController.HealthCheckStatus buildHealthCheckStatus(
        String classification,
        String stateLabel,
        String detailLabel,
        String message,
        Boolean warnBeforeScan
    ) {
        SecurityObservatoryController.HealthCheckStatus status = new SecurityObservatoryController.HealthCheckStatus();
        status.classification = classification;
        status.stateLabel = stateLabel;
        status.detailLabel = detailLabel;
        status.message = message;
        status.warnBeforeScan = warnBeforeScan;
        return status;
    }

    private static SecurityObservatoryController.HealthCheckStatus cloneHealthCheckStatus(
        SecurityObservatoryController.HealthCheckStatus source
    ) {
        if (source == null) {
            return null;
        }

        return buildHealthCheckStatus(
            source.classification,
            source.stateLabel,
            source.detailLabel,
            source.message,
            source.warnBeforeScan
        );
    }

    private static Boolean containsIgnoreCase(String haystack, String needle) {
        return !String.isBlank(haystack) &&
            !String.isBlank(needle) &&
            haystack.toLowerCase().contains(needle.toLowerCase());
    }

    private static String firstNonBlank(String firstValue, String secondValue) {
        if (!String.isBlank(firstValue)) {
            return firstValue;
        }

        return secondValue;
    }

    private static String firstNonBlank(
        String firstValue,
        String secondValue,
        String thirdValue
    ) {
        if (!String.isBlank(firstValue)) {
            return firstValue;
        }

        if (!String.isBlank(secondValue)) {
            return secondValue;
        }

        return thirdValue;
    }
}
