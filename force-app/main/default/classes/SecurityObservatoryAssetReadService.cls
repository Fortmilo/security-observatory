public inherited sharing class SecurityObservatoryAssetReadService {
    private static final Integer DEFAULT_PAGE_SIZE = 25;
    private static final Integer MAX_PAGE_SIZE = 50;
    private static final List<String> OPTIONAL_COMMERCIAL_ASSET_FIELD_API_NAMES = new List<String>{
        'PayType__c',
        'Vendor__c',
        'BusinessOwner__c',
        'TechnicalOwner__c',
        'RenewalDate__c',
        'PurchasedLicenceCount__c',
        'LicenceModel__c',
        'Notes__c'
    };
    private static final Map<String, Schema.SObjectField> ASSET_FIELDS_BY_LOGICAL_NAME = new Map<String, Schema.SObjectField>{
        'PayType__c' => Security_Asset__c.PayType__c,
        'Vendor__c' => Security_Asset__c.Vendor__c,
        'BusinessOwner__c' => Security_Asset__c.BusinessOwner__c,
        'TechnicalOwner__c' => Security_Asset__c.TechnicalOwner__c,
        'RenewalDate__c' => Security_Asset__c.RenewalDate__c,
        'PurchasedLicenceCount__c' => Security_Asset__c.PurchasedLicenceCount__c,
        'AssignedLicenceCount__c' => Security_Asset__c.AssignedLicenceCount__c,
        'LicenceModel__c' => Security_Asset__c.LicenceModel__c,
        'UsageHealth__c' => Security_Asset__c.UsageHealth__c,
        'Notes__c' => Security_Asset__c.Notes__c,
        'Purpose__c' => Security_Asset__c.Purpose__c,
        'ReviewStatus__c' => Security_Asset__c.ReviewStatus__c,
        'LastReviewedDate__c' => Security_Asset__c.LastReviewedDate__c
    };
    private static final String OAUTH_USAGE_TYPE = 'OAuth Token';
    private static final String OAUTH_AUTHORIZATION_EVIDENCE_PREFIX = 'OAuth authorisation observed.';
    private static final String OAUTH_EVIDENCE_TYPE_AUTHORIZATION = 'authorisation';
    private static final String OAUTH_EVIDENCE_TYPE_SUMMARY = 'summary';
    private static final String LEGACY_ASSIGNMENT_MESSAGE = 'Unavailable - assignment identities were not retained for this scan';
    private static final String UNAVAILABLE_ASSIGNMENT_MESSAGE = 'Unavailable - assignment identities could not be retained for this scan';
    private static final String INVALID_ASSIGNMENT_REQUEST_MESSAGE = 'The retained licence assignment request is invalid.';
    private static final String INVALID_ASSIGNMENT_CURSOR_MESSAGE = 'The assignment page cursor is invalid for this request.';

    public static SecurityObservatoryController.PagedAssetSourceResponse getAssetSourcesForAssetPage(
        Id assetId,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        if (assetId == null) {
            return emptyAssetSourcePage(pageSize);
        }

        Integer effectivePageSize = normalisePageSize(pageSize);
        Integer queryLimit = effectivePageSize + 1;
        Id cursorId = parseCursor(cursor);
        String likeTerm = buildLikeTerm(searchTerm);
        String queryText =
            'SELECT Id, SecurityAsset__c, SecurityAsset__r.Name, AssetSourceKey__c, ' +
            'SourceType__c, SourceObjectApiName__c, SourceRecordId__c, SourceRecordName__c, ' +
            'SourceStatus__c, SourceOrgName__c, SourceOrgType__c, ' +
            'FirstSeenAt__c, LastSeenAt__c, LastChangedAt__c, Evidence__c ' +
            'FROM Security_Asset_Source__c ' +
            'WHERE SecurityAsset__c = :assetId ';

        if (cursorId != null) {
            queryText += 'AND Id > :cursorId ';
        }

        if (likeTerm != null) {
            queryText +=
                'AND (SourceRecordName__c LIKE :likeTerm ' +
                'OR SourceType__c LIKE :likeTerm ' +
                'OR SourceStatus__c LIKE :likeTerm ' +
                'OR SourceOrgName__c LIKE :likeTerm) ';
        }

        queryText +=
            'ORDER BY Id ASC LIMIT ' +
            String.valueOf(queryLimit);
        Map<String, Object> binds = new Map<String, Object>{
            'assetId' => assetId,
            'cursorId' => cursorId,
            'likeTerm' => likeTerm
        };
        return buildAssetSourcePage(
            Database.queryWithBinds(
                queryText,
                binds,
                AccessLevel.USER_MODE
            ),
            effectivePageSize
        );
    }

    public static SecurityObservatoryController.PagedAssetSourceResponse getAssetSourcesByTypePage(
        String sourceType,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        if (String.isBlank(sourceType)) {
            return emptyAssetSourcePage(pageSize);
        }

        Integer effectivePageSize = normalisePageSize(pageSize);
        Integer queryLimit = effectivePageSize + 1;
        Id cursorId = parseCursor(cursor);
        String likeTerm = buildLikeTerm(searchTerm);
        String sourceObjectApiName = sourceType == 'Connected App'
            ? 'ConnectedApplication'
            : sourceType;
        String queryText =
            'SELECT Id, SecurityAsset__c, SecurityAsset__r.Name, AssetSourceKey__c, ' +
            'SourceType__c, SourceObjectApiName__c, SourceRecordId__c, SourceRecordName__c, ' +
            'SourceStatus__c, SourceOrgName__c, SourceOrgType__c, ' +
            'FirstSeenAt__c, LastSeenAt__c, LastChangedAt__c, Evidence__c ' +
            'FROM Security_Asset_Source__c ' +
            'WHERE (SourceType__c = :sourceType ' +
            'OR SourceObjectApiName__c = :sourceType ' +
            'OR SourceObjectApiName__c = :sourceObjectApiName) ';

        if (cursorId != null) {
            queryText += 'AND Id > :cursorId ';
        }

        if (likeTerm != null) {
            queryText +=
                'AND (SourceRecordName__c LIKE :likeTerm ' +
                'OR SourceType__c LIKE :likeTerm ' +
                'OR SourceStatus__c LIKE :likeTerm ' +
                'OR SourceOrgName__c LIKE :likeTerm) ';
        }

        queryText +=
            'ORDER BY Id ASC LIMIT ' +
            String.valueOf(queryLimit);
        Map<String, Object> binds = new Map<String, Object>{
            'sourceType' => sourceType,
            'sourceObjectApiName' => sourceObjectApiName,
            'cursorId' => cursorId,
            'likeTerm' => likeTerm
        };
        return buildAssetSourcePage(
            Database.queryWithBinds(
                queryText,
                binds,
                AccessLevel.USER_MODE
            ),
            effectivePageSize
        );
    }

    public static List<SecurityObservatoryController.AssetRow> getAssetsForDashboard() {
        Map<String, Boolean> assetEditAccess = getAssetEditAccess();
        List<SecurityObservatoryController.AssetRow> rows = new List<SecurityObservatoryController.AssetRow>();
        List<Security_Asset__c> assetRecords = [
            SELECT
                Id,
                Name,
                AssetKey__c,
                AssetType__c,
                AssetStatus__c,
                RiskLevel__c,
                PubliclyExposed__c,
                AuthenticationType__c,
                ExternalSystem__c,
                FirstSeenAt__c,
                LastSeenAt__c,
                LastChangedAt__c,
                AssignedLicenceCount__c,
                UsageHealth__c,
                Purpose__c,
                ReviewStatus__c,
                LastReviewedDate__c
            FROM Security_Asset__c
            WITH USER_MODE
            ORDER BY AssetType__c, Name
            LIMIT 200
        ];
        Set<Id> assetIds = new Map<Id, Security_Asset__c>(assetRecords)
            .keySet();
        OptionalAssetFieldRead optionalCommercialFieldRead = getReadableOptionalCommercialAssetFields(
            assetIds
        );

        for (Security_Asset__c assetRecord : assetRecords) {
            SecurityObservatoryController.AssetRow row = buildAssetRow(
                assetRecord
            );
            applyReadableOptionalCommercialAssetFields(
                row,
                optionalCommercialFieldRead.recordsByAssetId.get(
                    assetRecord.Id
                ),
                optionalCommercialFieldRead.readableFieldApiNames
            );
            setAssetEditAccess(row, assetEditAccess);
            rows.add(row);
        }

        return rows;
    }

    public static List<SecurityObservatoryController.AssetSourceRow> getEntitlementsAssetSourcesForDashboard() {
        List<SecurityObservatoryController.AssetSourceRow> rows = new List<SecurityObservatoryController.AssetSourceRow>();

        for (Security_Asset_Source__c sourceRecord : [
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
                LastChangedAt__c,
                Evidence__c
            FROM Security_Asset_Source__c
            WHERE
                SecurityAsset__c != NULL
                AND ((SourceType__c = 'Package License'
                AND SourceObjectApiName__c = 'PackageLicense')
                OR (SourceType__c = 'Permission Set License'
                AND SourceObjectApiName__c = 'PermissionSetLicense')
                OR (SourceType__c = 'Salesforce User License'
                AND SourceObjectApiName__c = 'UserLicense'))
            WITH USER_MODE
            ORDER BY SourceType__c, SourceRecordName__c, Id
            LIMIT 200
        ]) {
            rows.add(buildAssetSourceRow(sourceRecord));
        }

        return rows;
    }

    public static SecurityObservatoryController.PagedAssetUsageResponse getAssetUsagesForAssetPage(
        Id scanId,
        Id assetId,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        if (scanId == null || assetId == null) {
            return emptyAssetUsagePage(pageSize);
        }

        Integer effectivePageSize = normalisePageSize(pageSize);
        Integer queryLimit = effectivePageSize + 1;
        Id cursorId = parseCursor(cursor);
        String likeTerm = buildLikeTerm(searchTerm);
        String queryText =
            'SELECT Id, SecurityAsset__c, SecurityAsset__r.Name, UsageType__c, UsageStatus__c, ' +
            'Username__c, UserActive__c, UserFrozen__c, LicenceName__c, ' +
            'SourceObjectApiName__c, LastUsedAt__c, UseCount__c, RiskLevel__c, Evidence__c ' +
            'FROM Security_Asset_Usage__c ' +
            'WHERE SecurityScan__c = :scanId ' +
            'AND SecurityAsset__c = :assetId ';

        if (cursorId != null) {
            queryText += 'AND Id > :cursorId ';
        }

        if (likeTerm != null) {
            queryText +=
                'AND (LicenceName__c LIKE :likeTerm ' +
                'OR Username__c LIKE :likeTerm ' +
                'OR UsageType__c LIKE :likeTerm ' +
                'OR UsageStatus__c LIKE :likeTerm ' +
                'OR RiskLevel__c LIKE :likeTerm ' +
                'OR SourceObjectApiName__c LIKE :likeTerm) ';
        }

        queryText +=
            'ORDER BY Id ASC LIMIT ' +
            String.valueOf(queryLimit);
        Map<String, Object> binds = new Map<String, Object>{
            'scanId' => scanId,
            'assetId' => assetId,
            'cursorId' => cursorId,
            'likeTerm' => likeTerm
        };
        return buildAssetUsagePage(
            Database.queryWithBinds(
                queryText,
                binds,
                AccessLevel.USER_MODE
            ),
            effectivePageSize
        );
    }

    public static SecurityObservatoryController.PagedAssetUsageResponse getOAuthAssetUsagesPage(
        Id scanId,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        if (scanId == null) {
            return emptyAssetUsagePage(pageSize);
        }

        String usageType = OAUTH_USAGE_TYPE;
        Integer effectivePageSize = normalisePageSize(pageSize);
        Integer queryLimit = effectivePageSize + 1;
        Id cursorId = parseCursor(cursor);
        String likeTerm = buildLikeTerm(searchTerm);
        String queryText =
            'SELECT Id, SecurityAsset__c, SecurityAsset__r.Name, UsageType__c, UsageStatus__c, ' +
            'Username__c, UserActive__c, UserFrozen__c, LicenceName__c, ' +
            'SourceObjectApiName__c, LastUsedAt__c, UseCount__c, RiskLevel__c, Evidence__c ' +
            'FROM Security_Asset_Usage__c ' +
            'WHERE SecurityScan__c = :scanId ' +
            'AND UsageType__c = :usageType ';

        if (cursorId != null) {
            queryText += 'AND Id > :cursorId ';
        }

        if (likeTerm != null) {
            queryText +=
                'AND (LicenceName__c LIKE :likeTerm ' +
                'OR Username__c LIKE :likeTerm ' +
                'OR UsageType__c LIKE :likeTerm ' +
                'OR UsageStatus__c LIKE :likeTerm ' +
                'OR RiskLevel__c LIKE :likeTerm ' +
                'OR SourceObjectApiName__c LIKE :likeTerm) ';
        }

        queryText +=
            'ORDER BY Id ASC LIMIT ' +
            String.valueOf(queryLimit);
        Map<String, Object> binds = new Map<String, Object>{
            'scanId' => scanId,
            'usageType' => usageType,
            'cursorId' => cursorId,
            'likeTerm' => likeTerm
        };
        SecurityObservatoryController.PagedAssetUsageResponse response = buildAssetUsagePage(
            Database.queryWithBinds(
                queryText,
                binds,
                AccessLevel.USER_MODE
            ),
            effectivePageSize
        );
        String countQuery =
            'SELECT COUNT() FROM Security_Asset_Usage__c ' +
            'WHERE SecurityScan__c = :scanId ' +
            'AND UsageType__c = :usageType ';
        if (likeTerm != null) {
            countQuery +=
                'AND (LicenceName__c LIKE :likeTerm ' +
                'OR Username__c LIKE :likeTerm ' +
                'OR UsageType__c LIKE :likeTerm ' +
                'OR UsageStatus__c LIKE :likeTerm ' +
                'OR RiskLevel__c LIKE :likeTerm ' +
                'OR SourceObjectApiName__c LIKE :likeTerm) ';
        }
        response.totalCount = Database.countQuery(
            countQuery + 'WITH USER_MODE'
        );
        return response;
    }

    public static SecurityObservatoryController.PagedLicenceAssignmentResponse getRetainedLicenceAssignmentsPage(
        Id scanId,
        String licenceFamily,
        String holdingId,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        enforceLicenceAssignmentReadAccess();
        validateLicenceAssignmentRequest(scanId, licenceFamily, holdingId);

        Integer effectivePageSize = normalisePageSize(pageSize);
        SecurityObservatoryController.PagedLicenceAssignmentResponse response = emptyLicenceAssignmentPage(
            effectivePageSize
        );
        String holdingSourceObject = SecurityLicenceAssignmentCaptureService.getHoldingSourceObject(
            licenceFamily
        );
        String normalisedSearchTerm = normaliseAssignmentSearchTerm(searchTerm);
        String requestHash = buildAssignmentRequestHash(
            scanId,
            licenceFamily,
            holdingId,
            normalisedSearchTerm
        );
        String cursorKey = parseAssignmentCursor(cursor, requestHash);
        String captureDetailType = SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE;
        Set<String> summaryTypes = new Set<String>{
            SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE,
            SecurityLicenceAssignmentCaptureService.EXPECTED_DETAIL_TYPE
        };
        List<Security_Scan_Detail__c> summaries = [
            SELECT DetailType__c, Status__c, Count__c, LastObservedAt__c
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scanId
                AND ApiType__c = :licenceFamily
                AND SourceObjectApiName__c = :holdingSourceObject
                AND SourceRecordId__c = :holdingId
                AND DetailType__c IN :summaryTypes
            WITH USER_MODE
            ORDER BY DetailType__c
            LIMIT 3
        ];

        if (summaries.isEmpty()) {
            Integer scanSummaryCount = [
                SELECT COUNT()
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scanId
                    AND DetailType__c = :captureDetailType
                WITH USER_MODE
            ];

            if (scanSummaryCount > 0) {
                throw new AuraHandledException(
                    INVALID_ASSIGNMENT_REQUEST_MESSAGE
                );
            }

            response.captureStatus = SecurityLicenceAssignmentCaptureService.STATUS_NOT_CAPTURED;
            response.legacy = true;
            response.message = LEGACY_ASSIGNMENT_MESSAGE;
            return response;
        }

        Security_Scan_Detail__c captureSummary;
        Security_Scan_Detail__c expectedSummary;

        for (Security_Scan_Detail__c summary : summaries) {
            if (
                summary.DetailType__c ==
                SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE
            ) {
                if (captureSummary != null) {
                    throw new AuraHandledException(
                        INVALID_ASSIGNMENT_REQUEST_MESSAGE
                    );
                }

                captureSummary = summary;
            } else if (
                summary.DetailType__c ==
                SecurityLicenceAssignmentCaptureService.EXPECTED_DETAIL_TYPE
            ) {
                if (expectedSummary != null) {
                    throw new AuraHandledException(
                        INVALID_ASSIGNMENT_REQUEST_MESSAGE
                    );
                }

                expectedSummary = summary;
            }
        }

        if (captureSummary == null) {
            throw new AuraHandledException(INVALID_ASSIGNMENT_REQUEST_MESSAGE);
        }

        response.captureStatus = normaliseCaptureStatus(
            captureSummary.Status__c
        );
        response.capturedCount = decimalToInteger(captureSummary.Count__c, 0);
        response.expectedCount = expectedSummary == null
            ? null
            : expectedSummary.Count__c;
        response.legacy = false;

        if (
            response.captureStatus ==
            SecurityLicenceAssignmentCaptureService.STATUS_NOT_CAPTURED
        ) {
            response.message = LEGACY_ASSIGNMENT_MESSAGE;
            return response;
        }

        if (
            response.captureStatus ==
            SecurityLicenceAssignmentCaptureService.STATUS_UNAVAILABLE
        ) {
            response.message = UNAVAILABLE_ASSIGNMENT_MESSAGE;
            return response;
        }

        String likeTerm = normalisedSearchTerm == null
            ? null
            : '%' + normalisedSearchTerm + '%';
        String assignmentSourceObject = SecurityLicenceAssignmentCaptureService.getAssignmentSourceObject(
            licenceFamily
        );
        String queryFilters =
            ' FROM Security_Asset_Usage__c ' +
            'WHERE SecurityScan__c = :scanId ' +
            'AND LicenceSource__c = :licenceFamily ' +
            'AND UsageType__c = :licenceFamily ' +
            'AND SourceObjectApiName__c = :assignmentSourceObject ' +
            'AND SourceRecordId__c = :holdingId ' +
            'AND AssignmentKey__c != NULL ';

        if (likeTerm != null) {
            queryFilters +=
                'AND (AssigneeDisplayName__c LIKE :likeTerm ' +
                'OR Username__c LIKE :likeTerm) ';
        }

        try {
            response.totalCount = Database.countQuery(
                'SELECT COUNT() ' + queryFilters + 'WITH USER_MODE'
            );
        } catch (Exception ignoredCountException) {
            response.totalCount = null;
        }

        if (cursorKey != null) {
            queryFilters += 'AND AssignmentKey__c > :cursorKey ';
        }

        Integer queryLimit = effectivePageSize + 1;
        List<Security_Asset_Usage__c> usageRows = Database.query(
            'SELECT AssignmentKey__c, AssigneeDisplayName__c, ' +
                'Username__c, UsageStatus__c, CreatedDate ' +
                queryFilters +
                'WITH USER_MODE ORDER BY AssignmentKey__c ASC LIMIT ' +
                String.valueOf(queryLimit)
        );
        Integer returnedLimit = Math.min(usageRows.size(), effectivePageSize);

        for (Integer i = 0; i < returnedLimit; i++) {
            Security_Asset_Usage__c usage = usageRows[i];
            SecurityObservatoryController.LicenceAssignmentRow row = new SecurityObservatoryController.LicenceAssignmentRow();
            row.displayName = SecurityLicenceAssignmentCaptureService.sanitiseIdentityText(
                usage.AssigneeDisplayName__c
            );
            row.username = SecurityLicenceAssignmentCaptureService.sanitiseIdentityText(
                usage.Username__c
            );
            row.activeState = normaliseActiveState(usage.UsageStatus__c);
            row.capturedAt = usage.CreatedDate;
            response.rows.add(row);
        }

        response.returnedCount = response.rows.size();
        response.hasMore = usageRows.size() > effectivePageSize;

        if (!response.rows.isEmpty()) {
            String nextKey = usageRows[returnedLimit - 1].AssignmentKey__c;
            response.nextCursor = response.hasMore
                ? buildAssignmentCursor(nextKey, requestHash)
                : null;
        }

        response.message = buildCaptureMessage(response);
        return response;
    }

    public static SecurityObservatoryController.PagedRequiredRoleResponse getRequiredRolesForAssetPage(
        Id assetId,
        String searchTerm,
        String cursor,
        Integer pageSize
    ) {
        if (assetId == null) {
            return emptyRequiredRolePage(pageSize);
        }

        Integer effectivePageSize = normalisePageSize(pageSize);
        Integer queryLimit = effectivePageSize + 1;
        Id cursorId = parseCursor(cursor);
        String likeTerm = buildLikeTerm(searchTerm);
        String queryText =
            'SELECT Id, SecurityAsset__c, SecurityAsset__r.Name, EntitlementKey__c, ' +
            'FunctionalRole__c, EntitlementGroup__c, RequiredAccessLevel__c, ' +
            'ExpectedLicenceType__c, IsRequired__c, SourceOrgName__c, SourceOrgType__c, Notes__c ' +
            'FROM Security_Asset_Required_Role__c ' +
            'WHERE SecurityAsset__c = :assetId ';

        if (cursorId != null) {
            queryText += 'AND Id > :cursorId ';
        }

        if (likeTerm != null) {
            queryText +=
                'AND (FunctionalRole__c LIKE :likeTerm ' +
                'OR EntitlementGroup__c LIKE :likeTerm ' +
                'OR RequiredAccessLevel__c LIKE :likeTerm ' +
                'OR ExpectedLicenceType__c LIKE :likeTerm ' +
                'OR SourceOrgName__c LIKE :likeTerm) ';
        }

        queryText +=
            'ORDER BY Id ASC LIMIT ' +
            String.valueOf(queryLimit);
        Map<String, Object> binds = new Map<String, Object>{
            'assetId' => assetId,
            'cursorId' => cursorId,
            'likeTerm' => likeTerm
        };
        return buildRequiredRolePage(
            Database.queryWithBinds(
                queryText,
                binds,
                AccessLevel.USER_MODE
            ),
            effectivePageSize
        );
    }

    private static SecurityObservatoryController.AssetRow buildAssetRow(
        Security_Asset__c assetRecord
    ) {
        SecurityObservatoryController.AssetRow row = new SecurityObservatoryController.AssetRow();
        row.assetId = assetRecord.Id;
        row.name = assetRecord.Name;
        row.assetKey = assetRecord.AssetKey__c;
        row.assetType = assetRecord.AssetType__c;
        row.assetStatus = assetRecord.AssetStatus__c;
        row.riskLevel = assetRecord.RiskLevel__c;
        row.publiclyExposed = assetRecord.PubliclyExposed__c;
        row.authenticationType = assetRecord.AuthenticationType__c;
        row.externalSystem = assetRecord.ExternalSystem__c;
        row.firstSeenAt = assetRecord.FirstSeenAt__c;
        row.lastSeenAt = assetRecord.LastSeenAt__c;
        row.lastChangedAt = assetRecord.LastChangedAt__c;
        row.sourceCount = null;
        row.assignedLicenceCount = assetRecord.AssignedLicenceCount__c;
        row.usageHealth = assetRecord.UsageHealth__c;
        row.purpose = assetRecord.Purpose__c;
        row.reviewStatus = assetRecord.ReviewStatus__c;
        row.lastReviewedDate = assetRecord.LastReviewedDate__c;
        return row;
    }

    private static OptionalAssetFieldRead getReadableOptionalCommercialAssetFields(
        Set<Id> assetIds
    ) {
        OptionalAssetFieldRead result = new OptionalAssetFieldRead();
        if (assetIds.isEmpty()) {
            return result;
        }

        List<String> selectFields = new List<String>{ 'Id' };

        for (String fieldApiName : OPTIONAL_COMMERCIAL_ASSET_FIELD_API_NAMES) {
            Schema.SObjectField fieldToken = ASSET_FIELDS_BY_LOGICAL_NAME.get(
                fieldApiName
            );
            Schema.DescribeFieldResult fieldDescribe = fieldToken.getDescribe();
            if (fieldDescribe.isAccessible()) {
                result.readableFieldApiNames.add(fieldApiName);
                selectFields.add(fieldDescribe.getName());

                if (fieldApiName == 'BusinessOwner__c') {
                    selectFields.add(
                        fieldDescribe.getRelationshipName() + '.Name'
                    );
                } else if (fieldApiName == 'TechnicalOwner__c') {
                    selectFields.add(
                        fieldDescribe.getRelationshipName() + '.Name'
                    );
                }
            }
        }

        if (result.readableFieldApiNames.isEmpty()) {
            return result;
        }

        String queryText =
            'SELECT ' +
            String.join(selectFields, ', ') +
            ' FROM ' +
            Security_Asset__c.SObjectType.getDescribe().getName() +
            ' WHERE Id IN :assetIds LIMIT 200';
        List<Security_Asset__c> optionalFieldRecords = (List<Security_Asset__c>) Database.queryWithBinds(
            queryText,
            new Map<String, Object>{ 'assetIds' => assetIds },
            AccessLevel.USER_MODE
        );
        result.recordsByAssetId = new Map<Id, Security_Asset__c>(
            optionalFieldRecords
        );
        return result;
    }

    private static void applyReadableOptionalCommercialAssetFields(
        SecurityObservatoryController.AssetRow row,
        Security_Asset__c assetRecord,
        List<String> readableFieldApiNames
    ) {
        if (assetRecord == null) {
            return;
        }

        if (readableFieldApiNames.contains('PayType__c')) {
            row.payType = assetRecord.PayType__c;
        }
        if (readableFieldApiNames.contains('Vendor__c')) {
            row.vendor = assetRecord.Vendor__c;
        }
        if (readableFieldApiNames.contains('BusinessOwner__c')) {
            row.businessOwnerId = assetRecord.BusinessOwner__c;
            row.businessOwnerName = assetRecord.BusinessOwner__r == null
                ? null
                : assetRecord.BusinessOwner__r.Name;
        }
        if (readableFieldApiNames.contains('TechnicalOwner__c')) {
            row.technicalOwnerId = assetRecord.TechnicalOwner__c;
            row.technicalOwnerName = assetRecord.TechnicalOwner__r == null
                ? null
                : assetRecord.TechnicalOwner__r.Name;
        }
        if (readableFieldApiNames.contains('RenewalDate__c')) {
            row.renewalDate = assetRecord.RenewalDate__c;
        }
        if (readableFieldApiNames.contains('PurchasedLicenceCount__c')) {
            row.purchasedLicenceCount = assetRecord.PurchasedLicenceCount__c;
        }
        if (readableFieldApiNames.contains('LicenceModel__c')) {
            row.licenceModel = assetRecord.LicenceModel__c;
        }
        if (readableFieldApiNames.contains('Notes__c')) {
            row.notes = assetRecord.Notes__c;
        }
    }

    private static void setAssetEditAccess(
        SecurityObservatoryController.AssetRow row,
        Map<String, Boolean> editAccessByField
    ) {
        row.canEditPayType = editAccessByField.get('PayType__c');
        row.canEditVendor = editAccessByField.get('Vendor__c');
        row.canEditBusinessOwner = editAccessByField.get('BusinessOwner__c');
        row.canEditTechnicalOwner = editAccessByField.get('TechnicalOwner__c');
        row.canEditRenewalDate = editAccessByField.get('RenewalDate__c');
        row.canEditPurchasedLicenceCount = editAccessByField.get(
            'PurchasedLicenceCount__c'
        );
        row.canEditAssignedLicenceCount = editAccessByField.get(
            'AssignedLicenceCount__c'
        );
        row.canEditLicenceModel = editAccessByField.get('LicenceModel__c');
        row.canEditUsageHealth = editAccessByField.get('UsageHealth__c');
        row.canEditNotes = editAccessByField.get('Notes__c');
        row.canEditPurpose = editAccessByField.get('Purpose__c');
        row.canEditReviewStatus = editAccessByField.get('ReviewStatus__c');
        row.canEditLastReviewedDate = editAccessByField.get(
            'LastReviewedDate__c'
        );
        row.canEditCommercialDetails =
            row.canEditPayType ||
            row.canEditVendor ||
            row.canEditBusinessOwner ||
            row.canEditTechnicalOwner ||
            row.canEditRenewalDate ||
            row.canEditPurchasedLicenceCount ||
            row.canEditAssignedLicenceCount ||
            row.canEditLicenceModel ||
            row.canEditUsageHealth ||
            row.canEditNotes;
        row.canEditGovernanceContext =
            row.canEditPurpose ||
            row.canEditReviewStatus ||
            row.canEditLastReviewedDate;
    }

    private static Map<String, Boolean> getAssetEditAccess() {
        Boolean canUpdateAsset = Security_Asset__c.SObjectType.getDescribe()
            .isUpdateable();
        Map<String, Boolean> editAccessByField = new Map<String, Boolean>();

        for (
            String fieldApiName : new List<String>{
                'PayType__c',
                'Vendor__c',
                'BusinessOwner__c',
                'TechnicalOwner__c',
                'RenewalDate__c',
                'PurchasedLicenceCount__c',
                'AssignedLicenceCount__c',
                'LicenceModel__c',
                'UsageHealth__c',
                'Notes__c',
                'Purpose__c',
                'ReviewStatus__c',
                'LastReviewedDate__c'
            }
        ) {
            Schema.SObjectField fieldToken = ASSET_FIELDS_BY_LOGICAL_NAME.get(
                fieldApiName
            );
            editAccessByField.put(
                fieldApiName,
                canUpdateAsset &&
                    fieldToken != null &&
                    fieldToken.getDescribe().isUpdateable()
            );
        }

        return editAccessByField;
    }

    private class OptionalAssetFieldRead {
        private List<String> readableFieldApiNames = new List<String>();
        private Map<Id, Security_Asset__c> recordsByAssetId = new Map<Id, Security_Asset__c>();
    }

    private static SecurityObservatoryController.PagedAssetSourceResponse buildAssetSourcePage(
        List<SObject> records,
        Integer pageSize
    ) {
        SecurityObservatoryController.PagedAssetSourceResponse response = emptyAssetSourcePage(
            pageSize
        );
        Integer limitCount = records.size() > pageSize
            ? pageSize
            : records.size();

        for (Integer i = 0; i < limitCount; i++) {
            response.rows.add(
                buildAssetSourceRow((Security_Asset_Source__c) records[i])
            );
        }

        response.hasMore = records.size() > pageSize;
        response.returnedCount = response.rows.size();
        response.nextCursor = response.rows.isEmpty()
            ? null
            : String.valueOf(response.rows[response.rows.size() - 1].sourceId);
        return response;
    }

    private static SecurityObservatoryController.PagedAssetUsageResponse buildAssetUsagePage(
        List<SObject> records,
        Integer pageSize
    ) {
        SecurityObservatoryController.PagedAssetUsageResponse response = emptyAssetUsagePage(
            pageSize
        );
        Integer limitCount = records.size() > pageSize
            ? pageSize
            : records.size();

        for (Integer i = 0; i < limitCount; i++) {
            response.rows.add(
                buildAssetUsageRow((Security_Asset_Usage__c) records[i])
            );
        }

        response.hasMore = records.size() > pageSize;
        response.returnedCount = response.rows.size();
        response.nextCursor = response.rows.isEmpty()
            ? null
            : String.valueOf(response.rows[response.rows.size() - 1].usageId);
        return response;
    }

    private static SecurityObservatoryController.PagedRequiredRoleResponse buildRequiredRolePage(
        List<SObject> records,
        Integer pageSize
    ) {
        SecurityObservatoryController.PagedRequiredRoleResponse response = emptyRequiredRolePage(
            pageSize
        );
        Integer limitCount = records.size() > pageSize
            ? pageSize
            : records.size();

        for (Integer i = 0; i < limitCount; i++) {
            response.rows.add(
                buildRequiredRoleRow(
                    (Security_Asset_Required_Role__c) records[i]
                )
            );
        }

        response.hasMore = records.size() > pageSize;
        response.returnedCount = response.rows.size();
        response.nextCursor = response.rows.isEmpty()
            ? null
            : String.valueOf(
                  response.rows[response.rows.size() - 1].requiredRoleId
              );
        return response;
    }

    private static SecurityObservatoryController.PagedAssetSourceResponse emptyAssetSourcePage(
        Integer pageSize
    ) {
        SecurityObservatoryController.PagedAssetSourceResponse response = new SecurityObservatoryController.PagedAssetSourceResponse();
        response.rows = new List<SecurityObservatoryController.AssetSourceRow>();
        response.hasMore = false;
        response.pageSize = normalisePageSize(pageSize);
        response.returnedCount = 0;
        response.nextCursor = null;
        return response;
    }

    private static SecurityObservatoryController.PagedAssetUsageResponse emptyAssetUsagePage(
        Integer pageSize
    ) {
        SecurityObservatoryController.PagedAssetUsageResponse response = new SecurityObservatoryController.PagedAssetUsageResponse();
        response.rows = new List<SecurityObservatoryController.AssetUsageRow>();
        response.hasMore = false;
        response.pageSize = normalisePageSize(pageSize);
        response.returnedCount = 0;
        response.totalCount = null;
        response.nextCursor = null;
        return response;
    }

    private static SecurityObservatoryController.PagedLicenceAssignmentResponse emptyLicenceAssignmentPage(
        Integer pageSize
    ) {
        SecurityObservatoryController.PagedLicenceAssignmentResponse response = new SecurityObservatoryController.PagedLicenceAssignmentResponse();
        response.rows = new List<SecurityObservatoryController.LicenceAssignmentRow>();
        response.hasMore = false;
        response.pageSize = normalisePageSize(pageSize);
        response.returnedCount = 0;
        response.totalCount = null;
        response.nextCursor = null;
        response.captureStatus = SecurityLicenceAssignmentCaptureService.STATUS_NOT_CAPTURED;
        response.expectedCount = null;
        response.capturedCount = 0;
        response.legacy = false;
        response.message = null;
        return response;
    }

    private static SecurityObservatoryController.PagedRequiredRoleResponse emptyRequiredRolePage(
        Integer pageSize
    ) {
        SecurityObservatoryController.PagedRequiredRoleResponse response = new SecurityObservatoryController.PagedRequiredRoleResponse();
        response.rows = new List<SecurityObservatoryController.RequiredRoleRow>();
        response.hasMore = false;
        response.pageSize = normalisePageSize(pageSize);
        response.returnedCount = 0;
        response.nextCursor = null;
        return response;
    }

    private static Integer normalisePageSize(Integer pageSize) {
        if (pageSize == null || pageSize <= 0) {
            return DEFAULT_PAGE_SIZE;
        }

        return pageSize > MAX_PAGE_SIZE ? MAX_PAGE_SIZE : pageSize;
    }

    private static void validateLicenceAssignmentRequest(
        Id scanId,
        String licenceFamily,
        String holdingId
    ) {
        if (
            scanId == null ||
            scanId.getSObjectType() != Security_Scan__c.SObjectType ||
            !SecurityLicenceAssignmentCaptureService.isAllowedFamily(
                licenceFamily
            ) ||
            String.isBlank(holdingId) ||
            !Pattern.matches('^[A-Za-z0-9]{15,18}$', holdingId)
        ) {
            throw new AuraHandledException(INVALID_ASSIGNMENT_REQUEST_MESSAGE);
        }

        List<Security_Scan__c> selectedScans = [
            SELECT Id
            FROM Security_Scan__c
            WHERE Id = :scanId
            WITH USER_MODE
            LIMIT 1
        ];

        if (selectedScans.isEmpty()) {
            throw new AuraHandledException(INVALID_ASSIGNMENT_REQUEST_MESSAGE);
        }
    }

    private static void enforceLicenceAssignmentReadAccess() {
        if (
            !Security_Scan__c.SObjectType.getDescribe().isAccessible() ||
            !Security_Scan_Detail__c.SObjectType.getDescribe().isAccessible() ||
            !Security_Asset_Usage__c.SObjectType.getDescribe().isAccessible()
        ) {
            throw new AuraHandledException(
                'Unable to access retained licence assignment evidence.'
            );
        }

        for (
            Schema.SObjectField fieldReference : new List<Schema.SObjectField>{
                Security_Scan_Detail__c.SecurityScan__c,
                Security_Scan_Detail__c.DetailType__c,
                Security_Scan_Detail__c.ApiType__c,
                Security_Scan_Detail__c.SourceObjectApiName__c,
                Security_Scan_Detail__c.SourceRecordId__c,
                Security_Scan_Detail__c.Status__c,
                Security_Scan_Detail__c.Count__c,
                Security_Scan_Detail__c.LastObservedAt__c,
                Security_Asset_Usage__c.SecurityScan__c,
                Security_Asset_Usage__c.LicenceSource__c,
                Security_Asset_Usage__c.UsageType__c,
                Security_Asset_Usage__c.SourceObjectApiName__c,
                Security_Asset_Usage__c.SourceRecordId__c,
                Security_Asset_Usage__c.AssignmentKey__c,
                Security_Asset_Usage__c.AssigneeDisplayName__c,
                Security_Asset_Usage__c.Username__c,
                Security_Asset_Usage__c.UsageStatus__c,
                Security_Asset_Usage__c.CreatedDate
            }
        ) {
            if (!fieldReference.getDescribe().isAccessible()) {
                throw new AuraHandledException(
                    'Unable to access retained licence assignment evidence.'
                );
            }
        }
    }

    private static String normaliseAssignmentSearchTerm(String searchTerm) {
        if (String.isBlank(searchTerm)) {
            return null;
        }

        String normalised = searchTerm.replaceAll(
            '[\\u0000-\\u001F\\u007F]',
            ' '
        );
        return normalised.trim().left(255);
    }

    private static String buildAssignmentRequestHash(
        Id scanId,
        String licenceFamily,
        String holdingId,
        String searchTerm
    ) {
        return EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(
                    String.valueOf(scanId) +
                        '|' +
                        licenceFamily +
                        '|' +
                        holdingId +
                        '|' +
                        (searchTerm == null ? '' : searchTerm.toLowerCase())
                )
            )
        );
    }

    private static String buildAssignmentCursor(
        String assignmentKey,
        String requestHash
    ) {
        Map<String, Object> payload = new Map<String, Object>{
            'key' => assignmentKey,
            'request' => requestHash
        };
        return EncodingUtil.base64Encode(Blob.valueOf(JSON.serialize(payload)));
    }

    private static String parseAssignmentCursor(
        String cursor,
        String requestHash
    ) {
        if (String.isBlank(cursor)) {
            return null;
        }

        try {
            Map<String, Object> payload = (Map<String, Object>) JSON.deserializeUntyped(
                EncodingUtil.base64Decode(cursor).toString()
            );
            String assignmentKey = String.valueOf(payload.get('key'));
            String cursorRequestHash = String.valueOf(payload.get('request'));

            if (
                !Pattern.matches('^[A-Fa-f0-9]{64}$', assignmentKey) ||
                cursorRequestHash != requestHash
            ) {
                throw new AuraHandledException(
                    INVALID_ASSIGNMENT_CURSOR_MESSAGE
                );
            }

            return assignmentKey;
        } catch (AuraHandledException safeException) {
            throw safeException;
        } catch (Exception ignoredException) {
            throw new AuraHandledException(INVALID_ASSIGNMENT_CURSOR_MESSAGE);
        }
    }

    private static String normaliseCaptureStatus(String status) {
        if (
            status == SecurityLicenceAssignmentCaptureService.STATUS_COMPLETE ||
            status ==
            SecurityLicenceAssignmentCaptureService.STATUS_INCOMPLETE ||
            status ==
            SecurityLicenceAssignmentCaptureService.STATUS_UNAVAILABLE ||
            status ==
            SecurityLicenceAssignmentCaptureService.STATUS_NOT_CAPTURED
        ) {
            return status;
        }

        return SecurityLicenceAssignmentCaptureService.STATUS_UNAVAILABLE;
    }

    private static String normaliseActiveState(String activeState) {
        return activeState == 'Active' ||
            activeState == 'Inactive'
            ? activeState
            : 'Unknown';
    }

    private static Integer decimalToInteger(
        Decimal value,
        Integer fallbackValue
    ) {
        return value == null ? fallbackValue : value.intValue();
    }

    private static String buildCaptureMessage(
        SecurityObservatoryController.PagedLicenceAssignmentResponse response
    ) {
        if (
            response.captureStatus ==
            SecurityLicenceAssignmentCaptureService.STATUS_INCOMPLETE
        ) {
            return response.expectedCount == null
                ? 'Incomplete - captured ' +
                  response.capturedCount +
                  ' assignments; expected count was not available'
                : 'Incomplete - captured ' +
                  response.capturedCount +
                  ' of ' +
                  response.expectedCount +
                  ' expected assignments';
        }

        return response.expectedCount == null
            ? 'Complete - captured ' +
              response.capturedCount +
              ' retained assignments'
            : 'Complete - captured ' +
              response.capturedCount +
              ' of ' +
              response.expectedCount +
              ' expected assignments';
    }

    private static Id parseCursor(String cursor) {
        if (String.isBlank(cursor)) {
            return null;
        }

        try {
            return Id.valueOf(cursor);
        } catch (Exception ex) {
            return null;
        }
    }

    private static String buildLikeTerm(String searchTerm) {
        if (String.isBlank(searchTerm)) {
            return null;
        }

        return '%' + searchTerm.trim() + '%';
    }

    private static SecurityObservatoryController.AssetSourceRow buildAssetSourceRow(
        Security_Asset_Source__c sourceRecord
    ) {
        SecurityObservatoryController.AssetSourceRow row = new SecurityObservatoryController.AssetSourceRow();
        row.sourceId = sourceRecord.Id;
        row.securityAssetId = sourceRecord.SecurityAsset__c;
        row.securityAssetName = sourceRecord.SecurityAsset__r == null
            ? null
            : sourceRecord.SecurityAsset__r.Name;
        row.assetSourceKey = sourceRecord.AssetSourceKey__c;
        row.sourceType = sourceRecord.SourceType__c;
        row.sourceObjectApiName = sourceRecord.SourceObjectApiName__c;
        row.sourceRecordId = sourceRecord.SourceRecordId__c;
        row.sourceRecordName = sourceRecord.SourceRecordName__c;
        row.sourceStatus = sourceRecord.SourceStatus__c;
        row.sourceOrgName = sourceRecord.SourceOrgName__c;
        row.sourceOrgType = sourceRecord.SourceOrgType__c;
        row.firstSeenAt = sourceRecord.FirstSeenAt__c;
        row.lastSeenAt = sourceRecord.LastSeenAt__c;
        row.lastChangedAt = sourceRecord.LastChangedAt__c;
        row.evidence = sourceRecord.Evidence__c;
        return row;
    }

    private static SecurityObservatoryController.AssetUsageRow buildAssetUsageRow(
        Security_Asset_Usage__c usageRecord
    ) {
        SecurityObservatoryController.AssetUsageRow row = new SecurityObservatoryController.AssetUsageRow();
        row.usageId = usageRecord.Id;
        row.securityAssetId = usageRecord.SecurityAsset__c;
        row.securityAssetName = usageRecord.SecurityAsset__r == null
            ? null
            : usageRecord.SecurityAsset__r.Name;
        row.usageType = usageRecord.UsageType__c;
        row.oauthEvidenceType = getOAuthEvidenceType(usageRecord);
        row.usageStatus = usageRecord.UsageStatus__c;
        row.username = usageRecord.Username__c;
        row.userActive = usageRecord.UserActive__c;
        row.userFrozen = usageRecord.UserFrozen__c;
        row.licenceName = usageRecord.LicenceName__c;
        row.sourceObjectApiName = usageRecord.SourceObjectApiName__c;
        row.lastUsedAt = usageRecord.LastUsedAt__c;
        row.useCount = usageRecord.UseCount__c;
        row.riskLevel = usageRecord.RiskLevel__c;
        row.evidence = usageRecord.Evidence__c;
        return row;
    }

    private static String getOAuthEvidenceType(
        Security_Asset_Usage__c usageRecord
    ) {
        if (
            usageRecord == null ||
            usageRecord.UsageType__c != OAUTH_USAGE_TYPE
        ) {
            return null;
        }

        return usageRecord.Evidence__c != null &&
            usageRecord.Evidence__c.startsWith(
                OAUTH_AUTHORIZATION_EVIDENCE_PREFIX
            )
            ? OAUTH_EVIDENCE_TYPE_AUTHORIZATION
            : OAUTH_EVIDENCE_TYPE_SUMMARY;
    }

    private static SecurityObservatoryController.RequiredRoleRow buildRequiredRoleRow(
        Security_Asset_Required_Role__c roleRecord
    ) {
        SecurityObservatoryController.RequiredRoleRow row = new SecurityObservatoryController.RequiredRoleRow();
        row.requiredRoleId = roleRecord.Id;
        row.securityAssetId = roleRecord.SecurityAsset__c;
        row.securityAssetName = roleRecord.SecurityAsset__r == null
            ? null
            : roleRecord.SecurityAsset__r.Name;
        row.entitlementKey = roleRecord.EntitlementKey__c;
        row.functionalRole = roleRecord.FunctionalRole__c;
        row.entitlementGroup = roleRecord.EntitlementGroup__c;
        row.requiredAccessLevel = roleRecord.RequiredAccessLevel__c;
        row.expectedLicenceType = roleRecord.ExpectedLicenceType__c;
        row.isRequired = roleRecord.IsRequired__c;
        row.sourceOrgName = roleRecord.SourceOrgName__c;
        row.sourceOrgType = roleRecord.SourceOrgType__c;
        row.notes = roleRecord.Notes__c;
        return row;
    }
}
