public inherited sharing class SecurityObservatoryController {
    @TestVisible
    private static final String ADMIN_ACCESS_PERMISSION = 'Security_Observatory_Admin_Access';
    private static final String MANAGE_SETTINGS_PERMISSION = 'Security_Observatory_Manage_Settings';
    private static final Set<String> ALLOWED_FINDING_REVIEW_STATUSES = new Set<String>{
        'New',
        'Reviewed',
        'Accepted Risk',
        'False Positive',
        'Needs Action'
    };

    public class DashboardResponse {
        @AuraEnabled
        public Boolean canRunScan;
        @AuraEnabled
        public Boolean canViewAdminConfiguration;
        @AuraEnabled
        public Boolean canManageSettings;
        @AuraEnabled
        public ScanSummary latestScan;
        @AuraEnabled
        public List<MetricRow> metrics;
        @AuraEnabled
        public List<FindingRow> findings;
        @AuraEnabled
        public FindingSeverityCounts findingSeverityCounts;
        @AuraEnabled
        public List<AssetRow> assets;
        @AuraEnabled
        public List<AssetSourceRow> assetSources;
        @AuraEnabled
        public List<AssetUsageRow> assetUsages;
        @AuraEnabled
        public Boolean hasRetainedInactiveOauthUsageSummaryRows;
        @AuraEnabled
        public Boolean hasLegacyOauthUsageSummaryRows;
        @AuraEnabled
        public List<RequiredRoleRow> requiredRoles;
        @AuraEnabled
        public List<ScanDetailRow> details;
        @AuraEnabled
        public HealthCheckStatus healthCheckStatus;
        @AuraEnabled
        public OrgTypeWarning orgTypeWarning;
        @AuraEnabled
        public ScannerFamilyEvidenceReadWarning scannerFamilyEvidenceReadWarning;
        @AuraEnabled
        public SbsRegistryStatusContext sbsRegistryStatus;
        @AuraEnabled
        public SbsControlInventorySummaryContext sbsControlInventorySummary;
        @AuraEnabled
        public SbsControlInventoryRowsContext sbsControlInventoryRows;
        @AuraEnabled
        public SbsStampedCoverageContext sbsStampedCoverage;
        @AuraEnabled
        public SbsControlTraceabilityContext sbsControlTraceability;
        @AuraEnabled
        public List<SecurityNativeCapabilityRegisterService.CapabilityRow> nativeCapabilityRegisterRows;
        @AuraEnabled
        public List<ScannerFamilyStatusRow> scannerFamilyStatuses;
        @AuraEnabled
        public List<CheckStatusRow> checkStatuses;
        @AuraEnabled
        public RetentionFootprintSummary retentionFootprint;
        @AuraEnabled
        public SecurityToolingPreflightService.SetupReadinessResult setupReadiness;
    }

    public class HealthCheckStatus {
        @AuraEnabled
        public String classification;
        @AuraEnabled
        public String stateLabel;
        @AuraEnabled
        public String detailLabel;
        @AuraEnabled
        public String message;
        @AuraEnabled
        public Boolean warnBeforeScan;
    }

    public class OrgTypeWarning {
        @AuraEnabled
        public Boolean visible;
        @AuraEnabled
        public String classification;
        @AuraEnabled
        public String severity;
        @AuraEnabled
        public String title;
        @AuraEnabled
        public String message;
        @AuraEnabled
        public Boolean advisoryOnly;
        @AuraEnabled
        public Boolean scanBlocking;
    }

    public class ScannerFamilyEvidenceReadWarning {
        @AuraEnabled
        public Boolean degraded;
        @AuraEnabled
        public String reasonCode;
        @AuraEnabled
        public String limitation;
        @AuraEnabled
        public String safeNextAction;
        @AuraEnabled
        public Integer affectedFamilyCount;
    }

    public class ScannerFamilyStatusRow {
        @AuraEnabled
        public String familyKey;
        @AuraEnabled
        public String evidenceState;
        @AuraEnabled
        public String safeReasonCode;
        @AuraEnabled
        public List<String> coverageKeys;
        @AuraEnabled
        public ScannerFamilySbsMappingContext sbsMapping;
    }

    public class ScannerFamilySbsMappingContext {
        @AuraEnabled
        public String mappingStatus;
        @AuraEnabled
        public String alignmentType;
        @AuraEnabled
        public String alignmentReference;
        @AuraEnabled
        public String coverageStatus;
        @AuraEnabled
        public String evaluationStatus;
        @AuraEnabled
        public String registryVersion;
        @AuraEnabled
        public String limitation;
    }

    public class CheckStatusRow {
        @AuraEnabled
        public String familyKey;
        @AuraEnabled
        public String checkOutcome;
        @AuraEnabled
        public String coverageType;
    }

    public class SbsRegistryStatusContext {
        @AuraEnabled
        public String statusKey;
        @AuraEnabled
        public String statusLabel;
        @AuraEnabled
        public String versionLabel;
        @AuraEnabled
        public String sourceLabel;
        @AuraEnabled
        public String limitation;
        @AuraEnabled
        public String lastLoadedLabel;
    }

    public class SbsControlInventorySummaryContext {
        @AuraEnabled
        public String statusKey;
        @AuraEnabled
        public String statusLabel;
        @AuraEnabled
        public String registryKey;
        @AuraEnabled
        public String versionLabel;
        @AuraEnabled
        public String sourceLabel;
        @AuraEnabled
        public Integer mappingRevision;
        @AuraEnabled
        public Integer controlCount;
        @AuraEnabled
        public Integer returnedRowCount;
        @AuraEnabled
        public Integer mappingRecordCount;
        @AuraEnabled
        public Integer automatedCount;
        @AuraEnabled
        public Integer partialEvidenceCount;
        @AuraEnabled
        public Integer manualRequiredCount;
        @AuraEnabled
        public Integer notCoveredCount;
        @AuraEnabled
        public Integer extendedCheckCount;
        @AuraEnabled
        public Integer notEvaluatedCount;
        @AuraEnabled
        public String limitation;
    }

    public class SbsControlInventoryRowsContext {
        @AuraEnabled
        public String statusKey;
        @AuraEnabled
        public String statusLabel;
        @AuraEnabled
        public String registryKey;
        @AuraEnabled
        public String versionLabel;
        @AuraEnabled
        public String sourceLabel;
        @AuraEnabled
        public Integer controlCount;
        @AuraEnabled
        public Integer returnedRowCount;
        @AuraEnabled
        public Integer rowLimit;
        @AuraEnabled
        public Boolean truncated;
        @AuraEnabled
        public String limitation;
        @AuraEnabled
        public List<SbsControlInventoryRowContext> rows;
    }

    public class SbsControlInventoryRowContext {
        @AuraEnabled
        public String controlKey;
        @AuraEnabled
        public String controlTitle;
        @AuraEnabled
        public String domainLabel;
        @AuraEnabled
        public String categoryLabel;
        @AuraEnabled
        public String coverageStatus;
        @AuraEnabled
        public String scannerFamilyKey;
        @AuraEnabled
        public Integer displayOrder;
    }

    public class SbsStampedCoverageContext {
        @AuraEnabled
        public String resolverStatusKey;
        @AuraEnabled
        public String overlayMode;
        @AuraEnabled
        public String registryKey;
        @AuraEnabled
        public String registryVersionLabel;
        @AuraEnabled
        public Datetime registryLoadedAt;
        @AuraEnabled
        public Integer mappingRevision;
        @AuraEnabled
        public Boolean catalogueBacked;
        @AuraEnabled
        public Boolean legacyOrPreCatalogue;
        @AuraEnabled
        public Integer officialControlCount;
        @AuraEnabled
        public Integer partialEvidenceControlCount;
        @AuraEnabled
        public Integer manualRequiredControlCount;
        @AuraEnabled
        public Integer notCoveredControlCount;
        @AuraEnabled
        public Boolean coverageCountsReconcile;
        @AuraEnabled
        public Integer assessedControlCountN;
        @AuraEnabled
        public Integer totalControlCountM;
        @AuraEnabled
        public Integer notAssessedControlCount;
        @AuraEnabled
        public Integer riskEvidenceControlCount;
        @AuraEnabled
        public Integer noRiskEvidenceSurfacedControlCount;
        @AuraEnabled
        public Integer unknownErrorControlCount;
        @AuraEnabled
        public Integer unresolvedOutcomeCount;
        @AuraEnabled
        public Integer missingOutcomeCount;
        @AuraEnabled
        public String limitation;
        @AuraEnabled
        public String degradedReason;
        @AuraEnabled
        public Boolean derivationAvailable;
    }

    public class SbsControlTraceabilityContext {
        @AuraEnabled
        public Boolean available;
        @AuraEnabled
        public Boolean exportAvailable;
        @AuraEnabled
        public Boolean legacyOrPreContract;
        @AuraEnabled
        public String scanNumber;
        @AuraEnabled
        public String registryKey;
        @AuraEnabled
        public String registryVersionLabel;
        @AuraEnabled
        public Integer mappingRevision;
        @AuraEnabled
        public Integer retainedControlCount;
        @AuraEnabled
        public Integer partialEvidenceCount;
        @AuraEnabled
        public Integer riskEvidenceCount;
        @AuraEnabled
        public Integer noRiskEvidenceCount;
        @AuraEnabled
        public Integer unknownErrorCount;
        @AuraEnabled
        public Integer notAssessedCount;
        @AuraEnabled
        public Integer needsReviewCount;
        @AuraEnabled
        public String limitation;
        @AuraEnabled
        public List<SbsControlTraceabilityRow> rows;
    }

    public class SbsControlTraceabilityRow {
        @AuraEnabled
        public String controlKey;
        @AuraEnabled
        public String controlTitle;
        @AuraEnabled
        public String domainLabel;
        @AuraEnabled
        public String categoryLabel;
        @AuraEnabled
        public String coverageType;
        @AuraEnabled
        public List<String> mappedFamilyKeys;
        @AuraEnabled
        public String mappedFamiliesLabel;
        @AuraEnabled
        public String familyStatesLabel;
        @AuraEnabled
        public String retainedOutcome;
        @AuraEnabled
        public String presentationOutcome;
        @AuraEnabled
        public Integer retainedFindingCount;
        @AuraEnabled
        public Boolean supportsSupportingEvidence;
        @AuraEnabled
        public Boolean degraded;
        @AuraEnabled
        public String degradedCause;
        @AuraEnabled
        public String limitation;
        @AuraEnabled
        public String safeNextAction;
        @AuraEnabled
        public String findingsRouteLabel;
        @AuraEnabled
        public String findingsFamilyKey;
    }

    public class SbsControlEvidenceContext {
        @AuraEnabled
        public String controlKey;
        @AuraEnabled
        public String controlTitle;
        @AuraEnabled
        public String scanNumber;
        @AuraEnabled
        public List<String> retainedFamilyKeys;
        @AuraEnabled
        public Integer retainedFindingCount;
        @AuraEnabled
        public Integer affectedItemCount;
        @AuraEnabled
        public String evidenceState;
        @AuraEnabled
        public List<SbsControlEvidenceFindingRow> findingRows;
        @AuraEnabled
        public List<SbsControlEvidenceDetailRow> detailRows;
        @AuraEnabled
        public List<SbsControlEvidenceDetailRow> unlinkedDetailRows;
        @AuraEnabled
        public Boolean findingRowsTruncated;
        @AuraEnabled
        public Boolean detailRowsTruncated;
        @AuraEnabled
        public Integer sourceDetailLimit;
        @AuraEnabled
        public String limitation;
    }

    public class SbsControlEvidenceFindingRow {
        @AuraEnabled
        public String findingKey;
        @AuraEnabled
        public String attributedFamilyKey;
        @AuraEnabled
        public String title;
        @AuraEnabled
        public String severity;
        @AuraEnabled
        public Datetime observedDate;
        @AuraEnabled
        public String sanitisedEvidence;
        @AuraEnabled
        public String recommendation;
    }

    public class SbsControlEvidenceDetailRow {
        @AuraEnabled
        public String detailKey;
        @AuraEnabled
        public String findingKey;
        @AuraEnabled
        public String attributedFamilyKey;
        @AuraEnabled
        public String evidenceType;
        @AuraEnabled
        public String affectedItem;
        @AuraEnabled
        public String username;
        @AuraEnabled
        public String profileName;
        @AuraEnabled
        public String userType;
        @AuraEnabled
        public String activeState;
        @AuraEnabled
        public String permissionSource;
        @AuraEnabled
        public String sourceType;
        @AuraEnabled
        public String severityOrStatus;
        @AuraEnabled
        public Datetime observedDate;
        @AuraEnabled
        public String sanitisedEvidence;
        @AuraEnabled
        public String limitation;
    }

    public class RetentionFootprintSummary {
        @AuraEnabled
        public Boolean available;
        @AuraEnabled
        public String unavailableReasonCode;
        @AuraEnabled
        public Integer retentionCompletedScanCap;
        @AuraEnabled
        public Integer retainedCompletedScanCount;
        @AuraEnabled
        public Integer cleanupCandidateCompletedScanCount;
        @AuraEnabled
        public Integer retainedEvidenceRowCount;
        @AuraEnabled
        public Integer candidateEvidenceRowCount;
        @AuraEnabled
        public List<RetentionFootprintObjectRow> retainedRowsByObject;
        @AuraEnabled
        public List<RetentionFootprintObjectRow> candidateRowsByObject;
        @AuraEnabled
        public Boolean hasProtectedOverflow;
    }

    public class RetentionFootprintObjectRow {
        @AuraEnabled
        public String objectApiName;
        @AuraEnabled
        public String label;
        @AuraEnabled
        public Integer rowCount;
    }

    public class ScanSummary {
        @AuraEnabled
        public Id scanId;
        @AuraEnabled
        public String scanNumber;
        @AuraEnabled
        public String scanStatus;
        @AuraEnabled
        public String effectiveEvidenceLevel;
        @AuraEnabled
        public String scanType;
        @AuraEnabled
        public Date scanDate;
        @AuraEnabled
        public Datetime startedAt;
        @AuraEnabled
        public Datetime completedAt;
        @AuraEnabled
        public Decimal durationMilliseconds;
        @AuraEnabled
        public Decimal totalFindings;
        @AuraEnabled
        public Decimal errorCount;
        @AuraEnabled
        public String summary;
        @AuraEnabled
        public String retentionCleanupState;
        @AuraEnabled
        public String correlationId;
        @AuraEnabled
        public Id sourceOrgRecordId;
        @AuraEnabled
        public String sourceOrgId;
        @AuraEnabled
        public String sourceOrgName;
        @AuraEnabled
        public String sourceOrgAlias;
        @AuraEnabled
        public String sourceOrgType;
    }

    public class MetricRow {
        @AuraEnabled
        public Id metricId;
        @AuraEnabled
        public String section;
        @AuraEnabled
        public String metricKey;
        @AuraEnabled
        public String metricLabel;
        @AuraEnabled
        public String metricType;
        @AuraEnabled
        public Decimal numberValue;
        @AuraEnabled
        public String severity;
        @AuraEnabled
        public Decimal displayOrder;
        @AuraEnabled
        public String evidence;
        @AuraEnabled
        public String recommendation;
        @AuraEnabled
        public String detailAvailabilityState;
        @AuraEnabled
        public String detailAvailabilityReasonCode;
    }

    public class FindingRow {
        @AuraEnabled
        public Id findingId;
        @AuraEnabled
        public String findingKey;
        @AuraEnabled
        public Id securityAssetId;
        @AuraEnabled
        public String title;
        @AuraEnabled
        public String severity;
        @AuraEnabled
        public String storedSeverity;
        @AuraEnabled
        public String checkOutcome;
        @AuraEnabled
        public String coverageType;
        @AuraEnabled
        public String scannerFamilyKey;
        @AuraEnabled
        public String canonicalDomain;
        @AuraEnabled
        public String category;
        @AuraEnabled
        public String evidenceType;
        @AuraEnabled
        public String status;
        @AuraEnabled
        public String deltaStatus;
        @AuraEnabled
        public Decimal riskScore;
        @AuraEnabled
        public String evidence;
        @AuraEnabled
        public String recommendation;
        @AuraEnabled
        public String sourceObjectApiName;
        @AuraEnabled
        public String sourceRecordName;
        @AuraEnabled
        public Id subjectUserId;
        @AuraEnabled
        public String subjectUsername;
        @AuraEnabled
        public Datetime observedAt;
        @AuraEnabled
        public String reviewNotes;
        @AuraEnabled
        public Id reviewedById;
        @AuraEnabled
        public String reviewedByName;
        @AuraEnabled
        public Datetime reviewedAt;
        @AuraEnabled
        public Date riskAcceptedUntil;
        @AuraEnabled
        public Boolean canEditReview;
        @AuraEnabled
        public List<ScanDetailRow> details;
    }

    public class FindingSeverityCounts {
        @AuraEnabled
        public Integer critical;
        @AuraEnabled
        public Integer high;
        @AuraEnabled
        public Integer moderate;
        @AuraEnabled
        public Integer medium;
        @AuraEnabled
        public Integer low;
        @AuraEnabled
        public Integer info;
    }

    public class PagedFindingResponse {
        @AuraEnabled
        public List<FindingRow> rows;
        @AuraEnabled
        public String cursor;
        @AuraEnabled
        public Boolean hasMore;
        @AuraEnabled
        public FindingSeverityCounts severityCounts;
        @AuraEnabled
        public Boolean classificationBackfillRequired;
        @AuraEnabled
        public Integer totalCount;
    }

    public class FindingReviewResult {
        @AuraEnabled
        public Id findingId;
        @AuraEnabled
        public String reviewStatus;
        @AuraEnabled
        public String reviewNotes;
        @AuraEnabled
        public Id reviewedById;
        @AuraEnabled
        public String reviewedByName;
        @AuraEnabled
        public Datetime reviewedAt;
        @AuraEnabled
        public Date riskAcceptedUntil;
        @AuraEnabled
        public String message;
    }

    public class ScanOption {
        @AuraEnabled
        public Id scanId;
        @AuraEnabled
        public String name;
        @AuraEnabled
        public String status;
        @AuraEnabled
        public Datetime createdDate;
        @AuraEnabled
        public Id sourceOrgId;
        @AuraEnabled
        public String label;
        @AuraEnabled
        public Boolean hasIncompleteEvidence;
        @AuraEnabled
        public String evidenceState;
        @AuraEnabled
        public String evidenceStateLabel;
        @AuraEnabled
        public Integer scannerErrorCount;
    }

    public class AssetRow {
        @AuraEnabled
        public Id assetId;
        @AuraEnabled
        public String name;
        @AuraEnabled
        public String assetKey;
        @AuraEnabled
        public String assetType;
        @AuraEnabled
        public String assetStatus;
        @AuraEnabled
        public String riskLevel;
        @AuraEnabled
        public Boolean publiclyExposed;
        @AuraEnabled
        public String authenticationType;
        @AuraEnabled
        public String externalSystem;
        @AuraEnabled
        public Datetime firstSeenAt;
        @AuraEnabled
        public Datetime lastSeenAt;
        @AuraEnabled
        public Datetime lastChangedAt;
        @AuraEnabled
        public Integer sourceCount;
        @AuraEnabled
        public String payType;
        @AuraEnabled
        public String vendor;
        @AuraEnabled
        public Id businessOwnerId;
        @AuraEnabled
        public String businessOwnerName;
        @AuraEnabled
        public Id technicalOwnerId;
        @AuraEnabled
        public String technicalOwnerName;
        @AuraEnabled
        public Date renewalDate;
        @AuraEnabled
        public Decimal purchasedLicenceCount;
        @AuraEnabled
        public Decimal assignedLicenceCount;
        @AuraEnabled
        public String licenceModel;
        @AuraEnabled
        public String usageHealth;
        @AuraEnabled
        public String notes;
        @AuraEnabled
        public String purpose;
        @AuraEnabled
        public String reviewStatus;
        @AuraEnabled
        public Date lastReviewedDate;
        @AuraEnabled
        public Boolean canEditCommercialDetails;
        @AuraEnabled
        public Boolean canEditGovernanceContext;
        @AuraEnabled
        public Boolean canEditPayType;
        @AuraEnabled
        public Boolean canEditVendor;
        @AuraEnabled
        public Boolean canEditBusinessOwner;
        @AuraEnabled
        public Boolean canEditTechnicalOwner;
        @AuraEnabled
        public Boolean canEditRenewalDate;
        @AuraEnabled
        public Boolean canEditPurchasedLicenceCount;
        @AuraEnabled
        public Boolean canEditAssignedLicenceCount;
        @AuraEnabled
        public Boolean canEditLicenceModel;
        @AuraEnabled
        public Boolean canEditUsageHealth;
        @AuraEnabled
        public Boolean canEditNotes;
        @AuraEnabled
        public Boolean canEditPurpose;
        @AuraEnabled
        public Boolean canEditReviewStatus;
        @AuraEnabled
        public Boolean canEditLastReviewedDate;
    }

    public class AssetSourceRow {
        @AuraEnabled
        public Id sourceId;
        @AuraEnabled
        public Id securityAssetId;
        @AuraEnabled
        public String securityAssetName;
        @AuraEnabled
        public String assetSourceKey;
        @AuraEnabled
        public String sourceType;
        @AuraEnabled
        public String sourceObjectApiName;
        @AuraEnabled
        public String sourceRecordId;
        @AuraEnabled
        public String sourceRecordName;
        @AuraEnabled
        public String sourceStatus;
        @AuraEnabled
        public String sourceOrgName;
        @AuraEnabled
        public String sourceOrgType;
        @AuraEnabled
        public Datetime firstSeenAt;
        @AuraEnabled
        public Datetime lastSeenAt;
        @AuraEnabled
        public Datetime lastChangedAt;
        @AuraEnabled
        public String evidence;
    }

    public class AssetUsageRow {
        @AuraEnabled
        public Id usageId;
        @AuraEnabled
        public Id securityAssetId;
        @AuraEnabled
        public String securityAssetName;
        @AuraEnabled
        public String usageType;
        @AuraEnabled
        public String oauthEvidenceType;
        @AuraEnabled
        public String usageStatus;
        @AuraEnabled
        public String username;
        @AuraEnabled
        public Boolean userActive;
        @AuraEnabled
        public Boolean userFrozen;
        @AuraEnabled
        public String licenceName;
        @AuraEnabled
        public String sourceObjectApiName;
        @AuraEnabled
        public Datetime lastUsedAt;
        @AuraEnabled
        public Decimal useCount;
        @AuraEnabled
        public String riskLevel;
        @AuraEnabled
        public String evidence;
    }

    public class LicenceAssignmentRow {
        @AuraEnabled
        public String displayName;
        @AuraEnabled
        public String username;
        @AuraEnabled
        public String activeState;
        @AuraEnabled
        public Datetime capturedAt;
    }

    public class RequiredRoleRow {
        @AuraEnabled
        public Id requiredRoleId;
        @AuraEnabled
        public Id securityAssetId;
        @AuraEnabled
        public String securityAssetName;
        @AuraEnabled
        public String entitlementKey;
        @AuraEnabled
        public String functionalRole;
        @AuraEnabled
        public String entitlementGroup;
        @AuraEnabled
        public String requiredAccessLevel;
        @AuraEnabled
        public String expectedLicenceType;
        @AuraEnabled
        public Boolean isRequired;
        @AuraEnabled
        public String sourceOrgName;
        @AuraEnabled
        public String sourceOrgType;
        @AuraEnabled
        public String notes;
    }

    public class ScanDetailRow {
        @AuraEnabled
        public Id detailId;
        @AuraEnabled
        public String detailKey;
        @AuraEnabled
        public String section;
        @AuraEnabled
        public String metricKey;
        @AuraEnabled
        public String findingKey;
        @AuraEnabled
        public String detailType;
        @AuraEnabled
        public String evidenceType;
        @AuraEnabled
        public Id subjectUserId;
        @AuraEnabled
        public String subjectUsername;
        @AuraEnabled
        public String subjectName;
        @AuraEnabled
        public Boolean userActive;
        @AuraEnabled
        public String profileName;
        @AuraEnabled
        public String userType;
        @AuraEnabled
        public String sourceObjectApiName;
        @AuraEnabled
        public String sourceRecordId;
        @AuraEnabled
        public String sourceRecordName;
        @AuraEnabled
        public String status;
        @AuraEnabled
        public Datetime lastObservedAt;
        @AuraEnabled
        public Decimal countValue;
        @AuraEnabled
        public String browser;
        @AuraEnabled
        public String platform;
        @AuraEnabled
        public String application;
        @AuraEnabled
        public String loginType;
        @AuraEnabled
        public String apiType;
        @AuraEnabled
        public String countryIso;
        @AuraEnabled
        public String riskLevel;
        @AuraEnabled
        public String evidence;
        @AuraEnabled
        public String recommendation;
        @AuraEnabled
        public String assignmentCaptureStatus;
        @AuraEnabled
        public Decimal assignmentExpectedCount;
        @AuraEnabled
        public Integer assignmentCapturedCount;
        @AuraEnabled
        public Boolean assignmentLegacy;
    }

    public class PagedScanDetailResponse {
        @AuraEnabled
        public List<ScanDetailRow> rows;
        @AuraEnabled
        public Boolean hasMore;
        @AuraEnabled
        public Integer pageSize;
        @AuraEnabled
        public Integer returnedCount;
        @AuraEnabled
        public Integer totalCount;
        @AuraEnabled
        public String nextCursor;
        @AuraEnabled
        public String availabilityState;
        @AuraEnabled
        public String availabilityReasonCode;
        @AuraEnabled
        public String unavailableReason;
        @AuraEnabled
        public String effectiveEvidenceLevel;
    }

    public class PagedAssetSourceResponse {
        @AuraEnabled
        public List<AssetSourceRow> rows;
        @AuraEnabled
        public Boolean hasMore;
        @AuraEnabled
        public Integer pageSize;
        @AuraEnabled
        public Integer returnedCount;
        @AuraEnabled
        public String nextCursor;
    }

    public class PagedAssetUsageResponse {
        @AuraEnabled
        public List<AssetUsageRow> rows;
        @AuraEnabled
        public Boolean hasMore;
        @AuraEnabled
        public Integer pageSize;
        @AuraEnabled
        public Integer returnedCount;
        @AuraEnabled
        public Integer totalCount;
        @AuraEnabled
        public String nextCursor;
    }

    public class PagedLicenceAssignmentResponse {
        @AuraEnabled
        public List<LicenceAssignmentRow> rows;
        @AuraEnabled
        public Boolean hasMore;
        @AuraEnabled
        public Integer pageSize;
        @AuraEnabled
        public Integer returnedCount;
        @AuraEnabled
        public Integer totalCount;
        @AuraEnabled
        public String nextCursor;
        @AuraEnabled
        public String captureStatus;
        @AuraEnabled
        public Decimal expectedCount;
        @AuraEnabled
        public Integer capturedCount;
        @AuraEnabled
        public Boolean legacy;
        @AuraEnabled
        public String message;
    }

    public class PagedRequiredRoleResponse {
        @AuraEnabled
        public List<RequiredRoleRow> rows;
        @AuraEnabled
        public Boolean hasMore;
        @AuraEnabled
        public Integer pageSize;
        @AuraEnabled
        public Integer returnedCount;
        @AuraEnabled
        public String nextCursor;
    }

    @TestVisible
    private static HealthCheckStatus testSelfCalloutPreflightStatus;

    // A bounded, fresh observation read. No readiness inspection, retained-detail
    // acquisition, scanner execution, callout or job payload is needed to poll.
    @AuraEnabled
    public static ScanSummary getScanObservation(Id scanId) {
        if (
            scanId != null &&
            scanId.getSObjectType() != Security_Scan__c.SObjectType
        ) {
            throw new AuraHandledException(
                'A valid scan reference is required.'
            );
        }
        try {
            String localOrgId = UserInfo.getOrganizationId();
            List<Security_Scan__c> scans;
            if (scanId == null) {
                scans = [
                    SELECT Id, Name, ScanStatus__c
                    FROM Security_Scan__c
                    WHERE SourceOrgId__c = :localOrgId OR SourceOrgId__c = NULL
                    WITH USER_MODE
                    ORDER BY CreatedDate DESC, Id DESC
                    LIMIT 1
                ];
            } else {
                scans = [
                    SELECT Id, Name, ScanStatus__c
                    FROM Security_Scan__c
                    WHERE
                        Id = :scanId
                        AND (SourceOrgId__c = :localOrgId
                        OR SourceOrgId__c = NULL)
                    WITH USER_MODE
                    LIMIT 1
                ];
            }
            if (scans.isEmpty())
                return null;
            ScanSummary result = new ScanSummary();
            result.scanId = scans[0].Id;
            result.scanNumber = scans[0].Name;
            result.scanStatus = scans[0].ScanStatus__c;
            return (ScanSummary) SecurityIpAddressSanitizer.sanitiseDto(
                result,
                ScanSummary.class
            );
        } catch (QueryException unavailable) {
            throw new AuraHandledException(
                'Scan status could not be read safely. Use Refresh to retry.'
            );
        }
    }

    @AuraEnabled(cacheable=true)
    public static DashboardResponse getLatestDashboard() {
        Boolean scanAuthorised = SecurityScanService.canRunScan();
        Boolean hasAdminAccess = canViewAdminConfiguration();
        DashboardResponse response = SecurityObservatoryDashboardReadService.getLatestDashboard(
            scanAuthorised,
            hasAdminAccess,
            canManageSettings(),
            canUpdateFindingReview(),
            testSelfCalloutPreflightStatus
        );
        response.setupReadiness = SecurityToolingPreflightService.getSetupReadiness(
            hasAdminAccess,
            scanAuthorised
        );
        return (DashboardResponse) SecurityIpAddressSanitizer.sanitiseDto(
            response,
            DashboardResponse.class
        );
    }

    @AuraEnabled(cacheable=true)
    public static DashboardResponse getDashboardByScanId(Id scanId) {
        Boolean scanAuthorised = SecurityScanService.canRunScan();
        Boolean hasAdminAccess = canViewAdminConfiguration();
        DashboardResponse response = SecurityObservatoryDashboardReadService.getDashboardByScanId(
            scanId,
            scanAuthorised,
            hasAdminAccess,
            canManageSettings(),
            canUpdateFindingReview(),
            testSelfCalloutPreflightStatus
        );
        response.setupReadiness = SecurityToolingPreflightService.getSetupReadiness(
            hasAdminAccess,
            scanAuthorised
        );
        return (DashboardResponse) SecurityIpAddressSanitizer.sanitiseDto(
            response,
            DashboardResponse.class
        );
    }

    @AuraEnabled
    public static SecurityToolingPreflightService.SetupReadinessResult verifySetupReadiness() {
        enforceAdminAccess();
        return (SecurityToolingPreflightService.SetupReadinessResult) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityToolingPreflightService.verifySetupReadiness(
                true,
                SecurityScanService.canRunScan()
            ),
            SecurityToolingPreflightService.SetupReadinessResult.class
        );
    }

    @AuraEnabled(cacheable=false)
    public static PagedFindingResponse getFindingsPage(
        Id scanId,
        String severity,
        String domain,
        String source,
        String cursor,
        Integer pageSize
    ) {
        return (PagedFindingResponse) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityObservatoryDashboardReadService.getFindingsPage(
                scanId,
                severity,
                domain,
                source,
                cursor,
                pageSize,
                canUpdateFindingReview()
            ),
            PagedFindingResponse.class
        );
    }

    @AuraEnabled(cacheable=false)
    public static PagedFindingResponse getFindingsListPage(
        Id scanId,
        String severity,
        String domain,
        String source,
        String listKey,
        String cursor,
        Integer pageSize
    ) {
        return (PagedFindingResponse) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityObservatoryDashboardReadService.getFindingsListPage(
                scanId,
                severity,
                domain,
                source,
                listKey,
                cursor,
                pageSize,
                canUpdateFindingReview()
            ),
            PagedFindingResponse.class
        );
    }

    @AuraEnabled
    public static SecurityToolingPreflightService.EndpointPreparationResult prepareSetupEndpoints() {
        enforceAdminAccess();
        return (SecurityToolingPreflightService.EndpointPreparationResult) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityToolingPreflightService.prepareSubscriberEndpoints(),
            SecurityToolingPreflightService.EndpointPreparationResult.class
        );
    }

    @TestVisible
    private static AuthenticationUrlGateway authenticationUrlGateway = new AuthenticationUrlGateway();

    public virtual class AuthenticationUrlGateway {
        protected virtual ConnectApi.OAuthCredentialAuthUrl generate(
            ConnectApi.OAuthCredentialAuthUrlInput input
        ) {
            return ConnectApi.NamedCredentials.getOAuthCredentialAuthUrl(input);
        }
    }

    @AuraEnabled
    public static String getSetupAuthenticationUrl() {
        enforceAdminAccess();
        try {
            ConnectApi.OAuthCredentialAuthUrlInput input = new ConnectApi.OAuthCredentialAuthUrlInput();
            // Managed runtime proved: the External Credential target must be
            // namespace qualified while the principal name must stay bare.
            input.externalCredential = 'fortmilo__Security_Observatory_Self_EC';
            input.principalType = ConnectApi.CredentialPrincipalType.NamedPrincipal;
            input.principalName = 'Security_Observatory_Self_Principal';
            ConnectApi.OAuthCredentialAuthUrl output = authenticationUrlGateway.generate(
                input
            );
            if (output != null && !String.isBlank(output.authenticationUrl)) {
                // Capability URL: transient return only, never log or retain it.
                return output.authenticationUrl.unescapeHtml4();
            }
        } catch (Exception ignoredAuthenticationUrlException) {
            // Never expose exception text, which can contain the capability URL.
        }
        throw new AuraHandledException(
            'Authentication could not be opened. Use the Salesforce Setup authentication link, then Recheck status.'
        );
    }

    @AuraEnabled(cacheable=false)
    public static SbsControlEvidenceContext getSbsControlEvidence(
        Id scanId,
        String controlKey
    ) {
        return (SbsControlEvidenceContext) SecurityIpAddressSanitizer.sanitiseDto(
            SecuritySbsControlEvidenceService.getSbsControlEvidence(
                scanId,
                controlKey
            ),
            SbsControlEvidenceContext.class
        );
    }

    @AuraEnabled(cacheable=true)
    public static SecurityScanComparisonService.ComparisonResult getLatestComparison() {
        return (SecurityScanComparisonService.ComparisonResult) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityObservatoryComparisonReadService.getLatestComparison(),
            SecurityScanComparisonService.ComparisonResult.class
        );
    }

    @AuraEnabled(cacheable=false)
    public static SecurityScanComparisonService.ComparisonResult compareScans(
        Id baselineScanId,
        Id currentScanId
    ) {
        return (SecurityScanComparisonService.ComparisonResult) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityObservatoryComparisonReadService.compareScans(
                baselineScanId,
                currentScanId
            ),
            SecurityScanComparisonService.ComparisonResult.class
        );
    }

    @AuraEnabled(cacheable=false)
    public static List<ScanOption> getComparisonScanOptions() {
        return (List<ScanOption>) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityObservatoryComparisonReadService.getComparisonScanOptions(),
            List<ScanOption>.class
        );
    }

    @AuraEnabled(cacheable=true)
    public static SecurityEntitlementComparisonService.EntitlementComparisonResult getLatestEntitlementComparison() {
        return (SecurityEntitlementComparisonService.EntitlementComparisonResult) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityObservatoryComparisonReadService.getLatestEntitlementComparison(),
            SecurityEntitlementComparisonService.EntitlementComparisonResult.class
        );
    }

    @AuraEnabled(cacheable=false)
    public static SecurityEntitlementComparisonService.EntitlementComparisonResult getEntitlementComparison(
        Id scanId
    ) {
        return (SecurityEntitlementComparisonService.EntitlementComparisonResult) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityObservatoryComparisonReadService.getEntitlementComparison(
                scanId
            ),
            SecurityEntitlementComparisonService.EntitlementComparisonResult.class
        );
    }

    @AuraEnabled
    public static SecurityLivePostureService.LivePostureResponse getLiveSecurityPosture() {
        try {
            return (SecurityLivePostureService.LivePostureResponse) SecurityIpAddressSanitizer.sanitiseDto(
                SecurityLivePostureService.getLivePosture(),
                SecurityLivePostureService.LivePostureResponse.class
            );
        } catch (Exception ex) {
            throw new AuraHandledException(
                'Unable to load live security posture right now.'
            );
        }
    }

    @AuraEnabled(cacheable=false)
    public static SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse getAutomatedFreezeAuditRows() {
        enforceAdminAccess();

        try {
            return (SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse) SecurityIpAddressSanitizer.sanitiseDto(
                SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows(),
                SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse.class
            );
        } catch (AuraHandledException accessException) {
            throw accessException;
        } catch (Exception ex) {
            throw new AuraHandledException(
                'Unable to load automated freeze audit rows right now.'
            );
        }
    }

    @AuraEnabled(cacheable=false)
    public static SecurityObservatorySettingsService.AdminConfigurationView getAdminConfiguration() {
        enforceAdminConfigurationAccess();

        try {
            SecurityObservatorySettingsService.AdminConfigurationView view = SecurityObservatorySettingsService.getAdminConfigurationView();
            view.canManageSettings = canManageSettings();
            return (SecurityObservatorySettingsService.AdminConfigurationView) SecurityIpAddressSanitizer.sanitiseDto(
                view,
                SecurityObservatorySettingsService.AdminConfigurationView.class
            );
        } catch (AuraHandledException accessException) {
            throw accessException;
        } catch (Exception ex) {
            throw new AuraHandledException(
                'Unable to load Security Observatory configuration.'
            );
        }
    }

    @AuraEnabled(cacheable=false)
    public static SecurityRetainedScanHistoryService.RetainedScanHistoryResponse getRetainedScanHistory() {
        enforceAdminAccess();

        try {
            return (SecurityRetainedScanHistoryService.RetainedScanHistoryResponse) SecurityIpAddressSanitizer.sanitiseDto(
                SecurityRetainedScanHistoryService.getRetainedScanHistory(),
                SecurityRetainedScanHistoryService.RetainedScanHistoryResponse.class
            );
        } catch (AuraHandledException accessException) {
            throw accessException;
        } catch (Exception ex) {
            throw new AuraHandledException(
                'Unable to load retained scan history right now.'
            );
        }
    }

    @AuraEnabled
    public static SecurityObservatorySettingsService.AdminConfigurationView saveAdminConfiguration(
        String requestJson
    ) {
        enforceSettingsManagementAccess();

        try {
            SecurityObservatorySettingsService.AdminConfigurationView view = SecurityObservatorySettingsService.saveDefaultRuntimeOverride(
                requestJson
            );
            view.canManageSettings = true;
            return (SecurityObservatorySettingsService.AdminConfigurationView) SecurityIpAddressSanitizer.sanitiseDto(
                view,
                SecurityObservatorySettingsService.AdminConfigurationView.class
            );
        } catch (AuraHandledException accessException) {
            throw accessException;
        } catch (Exception ex) {
            throw new AuraHandledException(
                'Unable to save Security Observatory configuration.'
            );
        }
    }

    @AuraEnabled(cacheable=false)
    public static SecurityScheduledScanService.ScheduleStatus getScheduledScanStatus() {
        enforceAdminConfigurationAccess();

        try {
            return (SecurityScheduledScanService.ScheduleStatus) SecurityIpAddressSanitizer.sanitiseDto(
                SecurityScheduledScanService.getScheduleStatus(
                    canManageSettings()
                ),
                SecurityScheduledScanService.ScheduleStatus.class
            );
        } catch (AuraHandledException accessException) {
            throw accessException;
        } catch (Exception ex) {
            throw new AuraHandledException(
                'Unable to load scheduled scan status.'
            );
        }
    }

    @AuraEnabled
    public static SecurityScheduledScanService.ScheduleStatus enableScheduledScans(
        String frequencyPreset
    ) {
        enforceSettingsManagementAccess();

        try {
            return (SecurityScheduledScanService.ScheduleStatus) SecurityIpAddressSanitizer.sanitiseDto(
                SecurityScheduledScanService.enableOrUpdateSchedule(
                    frequencyPreset
                ),
                SecurityScheduledScanService.ScheduleStatus.class
            );
        } catch (AuraHandledException accessException) {
            throw accessException;
        } catch (Exception ex) {
            throw new AuraHandledException(
                'Unable to update scheduled scan configuration.'
            );
        }
    }

    @AuraEnabled
    public static SecurityScheduledScanService.ScheduleStatus disableScheduledScans() {
        enforceSettingsManagementAccess();

        try {
            return (SecurityScheduledScanService.ScheduleStatus) SecurityIpAddressSanitizer.sanitiseDto(
                SecurityScheduledScanService.disableSchedule(),
                SecurityScheduledScanService.ScheduleStatus.class
            );
        } catch (AuraHandledException accessException) {
            throw accessException;
        } catch (Exception ex) {
            throw new AuraHandledException(
                'Unable to disable scheduled scans right now.'
            );
        }
    }

    @AuraEnabled(cacheable=false)
    public static SecurityScanRecoveryService.ScanRecoveryStatus getActiveScanRecoveryStatus() {
        enforceAdminConfigurationAccess();

        try {
            return (SecurityScanRecoveryService.ScanRecoveryStatus) SecurityIpAddressSanitizer.sanitiseDto(
                SecurityScanRecoveryService.getActiveScanRecoveryStatus(
                    canManageScanRecovery()
                ),
                SecurityScanRecoveryService.ScanRecoveryStatus.class
            );
        } catch (AuraHandledException accessException) {
            throw accessException;
        } catch (Exception ex) {
            throw new AuraHandledException(
                'Unable to load scan lock recovery status.'
            );
        }
    }

    @AuraEnabled
    public static SecurityScanRecoveryService.ScanRecoveryStatus closeStaleScanLock(
        String scanName
    ) {
        enforceScanRecoveryManagementAccess();

        try {
            return (SecurityScanRecoveryService.ScanRecoveryStatus) SecurityIpAddressSanitizer.sanitiseDto(
                SecurityScanRecoveryService.closeStaleScanLock(scanName),
                SecurityScanRecoveryService.ScanRecoveryStatus.class
            );
        } catch (AuraHandledException accessException) {
            throw accessException;
        } catch (Exception ex) {
            throw new AuraHandledException(
                'Unable to close stale scan lock safely.'
            );
        }
    }

    @AuraEnabled
    public static FindingReviewResult updateFindingReview(
        Id findingId,
        String reviewStatus,
        String reviewNotes,
        Date riskAcceptedUntil
    ) {
        if (
            findingId == null ||
            findingId.getSObjectType() != Security_Finding__c.SObjectType
        ) {
            throw new AuraHandledException(
                'A valid finding record is required.'
            );
        }

        String normalisedStatus = normaliseFindingReviewStatus(reviewStatus);
        enforceFindingReviewUpdateAccess();

        try {
            Security_Finding__c findingRecord = [
                SELECT Id
                FROM Security_Finding__c
                WHERE Id = :findingId
                WITH USER_MODE
                LIMIT 1
            ];

            Security_Finding__c findingUpdate = new Security_Finding__c(
                Id = findingRecord.Id
            );
            findingUpdate.Status__c = normalisedStatus;
            String ipSafeNotes = SecurityIpAddressSanitizer.redact(reviewNotes);
            findingUpdate.Review_Notes__c = sanitiseFindingReviewNotes(
                ipSafeNotes
            );
            findingUpdate.ReviewedBy__c = UserInfo.getUserId();
            findingUpdate.ReviewedAt__c = System.now();
            findingUpdate.Risk_Accepted_Until__c = normalisedStatus ==
                'Accepted Risk'
                ? riskAcceptedUntil
                : null;

            Database.update(findingUpdate, AccessLevel.USER_MODE);

            FindingReviewResult result = new FindingReviewResult();
            result.findingId = findingUpdate.Id;
            result.reviewStatus = findingUpdate.Status__c;
            result.reviewNotes = findingUpdate.Review_Notes__c;
            result.reviewedById = findingUpdate.ReviewedBy__c;
            result.reviewedByName = UserInfo.getName();
            result.reviewedAt = findingUpdate.ReviewedAt__c;
            result.riskAcceptedUntil = findingUpdate.Risk_Accepted_Until__c;
            result.message = ipSafeNotes != reviewNotes
                ? 'Finding review saved. Address-like values were removed from the review note.'
                : 'Finding review saved.';
            return (FindingReviewResult) SecurityIpAddressSanitizer.sanitiseDto(
                result,
                FindingReviewResult.class
            );
        } catch (QueryException accessException) {
            throw new AuraHandledException(
                'Unable to access the requested finding.'
            );
        } catch (DmlException reviewException) {
            throw new AuraHandledException(
                'Unable to save the finding review.'
            );
        }
    }

    @AuraEnabled(cacheable=false)
    public static PagedScanDetailResponse getMetricDetailsPage(
        Id scanId,
        String metricKey,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        return (PagedScanDetailResponse) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scanId,
                metricKey,
                searchTerm,
                cursor,
                pageSize
            ),
            PagedScanDetailResponse.class
        );
    }

    @AuraEnabled(cacheable=true)
    public static PagedScanDetailResponse getFindingDetailsPage(
        Id scanId,
        String findingKey,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        return (PagedScanDetailResponse) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityObservatoryDetailReadService.getFindingDetailsPage(
                scanId,
                findingKey,
                searchTerm,
                cursor,
                pageSize
            ),
            PagedScanDetailResponse.class
        );
    }

    @AuraEnabled(cacheable=true)
    public static PagedAssetSourceResponse getAssetSourcesForAssetPage(
        Id assetId,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        return (PagedAssetSourceResponse) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityObservatoryAssetReadService.getAssetSourcesForAssetPage(
                assetId,
                searchTerm,
                cursor,
                pageSize
            ),
            PagedAssetSourceResponse.class
        );
    }

    @AuraEnabled(cacheable=false)
    public static PagedAssetSourceResponse getAssetSourcesByTypePage(
        String sourceType,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        return (PagedAssetSourceResponse) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityObservatoryAssetReadService.getAssetSourcesByTypePage(
                sourceType,
                searchTerm,
                cursor,
                pageSize
            ),
            PagedAssetSourceResponse.class
        );
    }

    @AuraEnabled(cacheable=false)
    public static List<AssetRow> getAssetsForDashboard() {
        return (List<AssetRow>) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityObservatoryAssetReadService.getAssetsForDashboard(),
            List<AssetRow>.class
        );
    }

    @AuraEnabled(cacheable=false)
    public static List<AssetSourceRow> getEntitlementsAssetSourcesForDashboard() {
        return (List<AssetSourceRow>) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityObservatoryAssetReadService.getEntitlementsAssetSourcesForDashboard(),
            List<AssetSourceRow>.class
        );
    }

    @AuraEnabled(cacheable=true)
    public static PagedAssetUsageResponse getAssetUsagesForAssetPage(
        Id scanId,
        Id assetId,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        return (PagedAssetUsageResponse) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityObservatoryAssetReadService.getAssetUsagesForAssetPage(
                scanId,
                assetId,
                searchTerm,
                cursor,
                pageSize
            ),
            PagedAssetUsageResponse.class
        );
    }

    @AuraEnabled(cacheable=false)
    public static PagedAssetUsageResponse getOAuthAssetUsagesPage(
        Id scanId,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        return (PagedAssetUsageResponse) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityObservatoryAssetReadService.getOAuthAssetUsagesPage(
                scanId,
                searchTerm,
                cursor,
                pageSize
            ),
            PagedAssetUsageResponse.class
        );
    }

    @AuraEnabled(cacheable=false)
    public static PagedLicenceAssignmentResponse getRetainedLicenceAssignmentsPage(
        Id scanId,
        String licenceFamily,
        String holdingId,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        try {
            return (PagedLicenceAssignmentResponse) SecurityIpAddressSanitizer.sanitiseDto(
                SecurityObservatoryAssetReadService.getRetainedLicenceAssignmentsPage(
                    scanId,
                    licenceFamily,
                    holdingId,
                    searchTerm,
                    cursor,
                    pageSize
                ),
                PagedLicenceAssignmentResponse.class
            );
        } catch (AuraHandledException safeException) {
            throw safeException;
        } catch (Exception ignoredException) {
            throw new AuraHandledException(
                'Unable to load retained licence assignments.'
            );
        }
    }

    @AuraEnabled(cacheable=true)
    public static PagedRequiredRoleResponse getRequiredRolesForAssetPage(
        Id assetId,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        return (PagedRequiredRoleResponse) SecurityIpAddressSanitizer.sanitiseDto(
            SecurityObservatoryAssetReadService.getRequiredRolesForAssetPage(
                assetId,
                searchTerm,
                cursor,
                pageSize
            ),
            PagedRequiredRoleResponse.class
        );
    }

    private static void enforceAdminConfigurationAccess() {
        if (!canViewAdminConfiguration() && !canManageSettings()) {
            throw new AuraHandledException(
                'You do not have permission to view Security Observatory configuration.'
            );
        }
    }

    private static void enforceAdminAccess() {
        if (!canViewAdminConfiguration()) {
            throw new AuraHandledException(
                'You do not have permission to view this Security Observatory admin surface.'
            );
        }
    }

    private static Boolean canViewAdminConfiguration() {
        return FeatureManagement.checkPermission(ADMIN_ACCESS_PERMISSION);
    }

    private static void enforceSettingsManagementAccess() {
        if (!canManageSettings()) {
            throw new AuraHandledException(
                'You do not have permission to manage Security Observatory settings.'
            );
        }
    }

    private static void enforceScanRecoveryManagementAccess() {
        if (canManageScanRecovery()) {
            return;
        }

        throw new AuraHandledException(
            'You do not have permission to recover Security Observatory scan locks.'
        );
    }

    private static Boolean canManageSettings() {
        return FeatureManagement.checkPermission(MANAGE_SETTINGS_PERMISSION);
    }

    private static Boolean canManageScanRecovery() {
        return canViewAdminConfiguration() && canManageSettings();
    }

    private static void enforceFindingReviewUpdateAccess() {
        if (!canUpdateFindingReview()) {
            throw new AuraHandledException(
                'You do not have permission to update finding reviews.'
            );
        }
    }

    private static Boolean canUpdateFindingReview() {
        Schema.DescribeSObjectResult describeResult = Security_Finding__c.SObjectType.getDescribe();

        if (!describeResult.isUpdateable()) {
            return false;
        }

        for (
            Schema.SObjectField fieldToken : new List<Schema.SObjectField>{
                Security_Finding__c.Status__c,
                Security_Finding__c.Review_Notes__c,
                Security_Finding__c.ReviewedBy__c,
                Security_Finding__c.ReviewedAt__c,
                Security_Finding__c.Risk_Accepted_Until__c
            }
        ) {
            if (!fieldToken.getDescribe().isUpdateable()) {
                return false;
            }
        }

        return true;
    }

    private static String normaliseFindingReviewStatus(String reviewStatus) {
        String normalisedStatus = String.isBlank(reviewStatus)
            ? null
            : reviewStatus.trim();

        if (!ALLOWED_FINDING_REVIEW_STATUSES.contains(normalisedStatus)) {
            throw new AuraHandledException('Invalid review status.');
        }

        return normalisedStatus;
    }

    private static String sanitiseFindingReviewNotes(String reviewNotes) {
        if (String.isBlank(reviewNotes)) {
            return null;
        }

        String trimmedNotes = reviewNotes.trim();
        Integer maxLength = Security_Finding__c.Review_Notes__c.getDescribe()
            .getLength();

        if (trimmedNotes.length() > maxLength) {
            return trimmedNotes.substring(0, maxLength);
        }

        return trimmedNotes;
    }
}
