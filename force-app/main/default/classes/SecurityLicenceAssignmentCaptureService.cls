public inherited sharing class SecurityLicenceAssignmentCaptureService {
    public static final String FAMILY_PACKAGE = 'Package Licence';
    public static final String FAMILY_PERMISSION_SET = 'Permission Set Licence';
    public static final String FAMILY_SALESFORCE_USER = 'Salesforce User Licence';
    public static final String STATUS_COMPLETE = 'Complete';
    public static final String STATUS_INCOMPLETE = 'Incomplete';
    public static final String STATUS_UNAVAILABLE = 'Unavailable';
    public static final String STATUS_NOT_CAPTURED = 'Not captured';
    public static final String CAPTURE_DETAIL_TYPE = 'Licence Assignment Capture';
    public static final String EXPECTED_DETAIL_TYPE = 'Licence Assignment Expected Count';

    private static final String SECTION = 'Licences';
    private static final String EVIDENCE_LEVEL_EVERYTHING = 'Everything';
    private static final String ASSIGNMENT_KEY_VERSION = 'v1';
    public static final Integer MAX_ASSIGNMENT_ROWS_PER_FAMILY = 1000;
    @TestVisible
    private static final Integer SCAN_COMPLETION_DML_ROWS = 1;
    @TestVisible
    private static final Integer SBS_OUTCOME_DML_ROWS_PER_CONTROL = 1;
    @TestVisible
    private static final Integer SBS_COVERAGE_DML_ROWS_PER_CONTROL = 1;
    @TestVisible
    private static final Integer TOOLING_SETUP_STATUS_DETAIL_DML_ROWS = 1;
    @TestVisible
    private static final Integer TOOLING_CONNECTION_STATE_DML_ROWS = 1;
    @TestVisible
    private static final Integer SCAN_FAILURE_UPDATE_DML_ROWS = 1;
    @TestVisible
    private static final Integer FINAL_RETENTION_STATE_DML_ROWS = 1;
    @TestVisible
    private static final Integer SCANNER_FAMILY_STATUS_ROWS = SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        .size();
    @TestVisible
    private static final Integer MAX_LICENCE_CAPTURE_SAVEPOINTS = 3;
    @TestVisible
    private static final Integer FINAL_RUNTIME_RETENTION_SAVEPOINTS = 1;

    @TestVisible
    private static AssignmentProvider assignmentProvider = new AssignmentProvider();
    @TestVisible
    private static GovernorLimitProvider governorLimitProvider = new GovernorLimitProvider();
    @TestVisible
    private static PersistenceProvider persistenceProvider = new PersistenceProvider();

    public class CaptureException extends Exception {
    }

    public class HoldingInput {
        public String holdingId;
        public String holdingName;
        public Decimal expectedCount;
        public Id assetId;
    }

    public class AssignmentEvidence {
        public String holdingId;
        public Id assigneeUserId;
        public String displayName;
        public String username;
        public Boolean active;
    }

    public class CaptureQueryResult {
        public Boolean available = true;
        public Boolean truncated = false;
        public List<AssignmentEvidence> rows = new List<AssignmentEvidence>();
    }

    public class CaptureOutcome {
        public Integer retainedRowCount = 0;
        public Integer summaryRowCount = 0;
    }

    @TestVisible
    private class PersistenceResult {
        private Boolean success;

        public PersistenceResult(Boolean success) {
            this.success = success == true;
        }
    }

    @TestVisible
    private virtual class GovernorLimitProvider {
        protected virtual Integer getDmlRows() {
            return Limits.getDmlRows();
        }

        protected virtual Integer getLimitDmlRows() {
            return Limits.getLimitDmlRows();
        }

        protected virtual Integer getQueryRows() {
            return Limits.getQueryRows();
        }

        protected virtual Integer getLimitQueryRows() {
            return Limits.getLimitQueryRows();
        }
    }

    @TestVisible
    private virtual with sharing class PersistenceProvider {
        protected virtual List<PersistenceResult> upsertAssignmentRows(
            List<Security_Asset_Usage__c> rows
        ) {
            List<PersistenceResult> resultsByRow = new List<PersistenceResult>();
            for (
                Database.UpsertResult result : Database.upsert(
                    rows,
                    Security_Asset_Usage__c.Fields.AssignmentKey__c,
                    false,
                    AccessLevel.USER_MODE
                )
            ) {
                resultsByRow.add(new PersistenceResult(result.isSuccess()));
            }
            return resultsByRow;
        }

        protected virtual void upsertSummaryRows(
            List<Security_Scan_Detail__c> rows
        ) {
            Database.upsert(
                rows,
                Security_Scan_Detail__c.Fields.DetailKey__c,
                true,
                AccessLevel.USER_MODE
            );
        }
    }

    @TestVisible
    private virtual with sharing class AssignmentProvider {
        protected virtual CaptureQueryResult queryAssignments(
            String licenceFamily,
            Set<String> holdingIds,
            Integer rowLimit
        ) {
            if (
                holdingIds == null ||
                holdingIds.isEmpty() ||
                rowLimit == null ||
                rowLimit <= 0
            ) {
                return new CaptureQueryResult();
            }

            try {
                if (licenceFamily == FAMILY_PACKAGE) {
                    return queryPackageAssignments(holdingIds, rowLimit);
                }

                if (licenceFamily == FAMILY_PERMISSION_SET) {
                    return queryPermissionSetAssignments(holdingIds, rowLimit);
                }

                if (licenceFamily == FAMILY_SALESFORCE_USER) {
                    return querySalesforceUserAssignments(holdingIds, rowLimit);
                }
            } catch (Exception ignoredException) {
                CaptureQueryResult unavailable = new CaptureQueryResult();
                unavailable.available = false;
                return unavailable;
            }

            CaptureQueryResult unavailable = new CaptureQueryResult();
            unavailable.available = false;
            return unavailable;
        }

        private CaptureQueryResult queryPackageAssignments(
            Set<String> holdingIds,
            Integer rowLimit
        ) {
            return queryAssignmentObject(
                'UserPackageLicense',
                'PackageLicenseId',
                'UserId',
                'User',
                holdingIds,
                rowLimit
            );
        }

        private CaptureQueryResult queryPermissionSetAssignments(
            Set<String> holdingIds,
            Integer rowLimit
        ) {
            return queryAssignmentObject(
                'PermissionSetLicenseAssign',
                'PermissionSetLicenseId',
                'AssigneeId',
                'Assignee',
                holdingIds,
                rowLimit
            );
        }

        private CaptureQueryResult queryAssignmentObject(
            String objectApiName,
            String holdingField,
            String userField,
            String userRelationship,
            Set<String> holdingIds,
            Integer rowLimit
        ) {
            Schema.SObjectType assignmentType = Schema.getGlobalDescribe()
                .get(objectApiName);

            if (assignmentType == null) {
                return unavailableResult();
            }

            Map<String, Schema.SObjectField> fieldMap = assignmentType.getDescribe()
                .fields.getMap();

            if (
                !fieldMap.containsKey(holdingField) ||
                !fieldMap.containsKey(userField)
            ) {
                return unavailableResult();
            }

            String queryText =
                'SELECT ' +
                holdingField +
                ', ' +
                userField +
                ', ' +
                userRelationship +
                '.Name, ' +
                userRelationship +
                '.Username, ' +
                userRelationship +
                '.IsActive FROM ' +
                objectApiName +
                ' WHERE ' +
                holdingField +
                ' IN :holdingIds ORDER BY ' +
                holdingField +
                ', ' +
                userField +
                ' LIMIT ' +
                String.valueOf(rowLimit);
            CaptureQueryResult result = new CaptureQueryResult();

            for (
                SObject assignmentRecord : Database.queryWithBinds(
                    queryText,
                    new Map<String, Object>{ 'holdingIds' => holdingIds },
                    AccessLevel.USER_MODE
                )
            ) {
                SObject userRecord = assignmentRecord.getSObject(
                    userRelationship
                );
                AssignmentEvidence evidence = new AssignmentEvidence();
                evidence.holdingId = readString(assignmentRecord, holdingField);
                evidence.assigneeUserId = readId(assignmentRecord, userField);
                evidence.displayName = readString(userRecord, 'Name');
                evidence.username = readString(userRecord, 'Username');
                evidence.active = readBoolean(userRecord, 'IsActive');
                result.rows.add(evidence);
            }

            result.truncated = result.rows.size() >= rowLimit;
            return result;
        }

        private CaptureQueryResult querySalesforceUserAssignments(
            Set<String> holdingIds,
            Integer rowLimit
        ) {
            Map<String, Schema.SObjectField> userFields = Schema.SObjectType.User.fields.getMap();

            if (
                !userFields.containsKey('Id') ||
                !userFields.containsKey('Name') ||
                !userFields.containsKey('Username') ||
                !userFields.containsKey('IsActive') ||
                !userFields.containsKey('ProfileId')
            ) {
                return unavailableResult();
            }

            String queryText =
                'SELECT Id, Name, Username, IsActive, Profile.UserLicenseId ' +
                'FROM User WHERE IsActive = TRUE ' +
                'AND Profile.UserLicenseId IN :holdingIds ' +
                'ORDER BY Profile.UserLicenseId, Id LIMIT ' +
                String.valueOf(rowLimit);
            CaptureQueryResult result = new CaptureQueryResult();

            for (
                SObject userRecord : Database.queryWithBinds(
                    queryText,
                    new Map<String, Object>{ 'holdingIds' => holdingIds },
                    AccessLevel.USER_MODE
                )
            ) {
                SObject profileRecord = userRecord.getSObject('Profile');
                AssignmentEvidence evidence = new AssignmentEvidence();
                evidence.holdingId = readString(profileRecord, 'UserLicenseId');
                evidence.assigneeUserId = readId(userRecord, 'Id');
                evidence.displayName = readString(userRecord, 'Name');
                evidence.username = readString(userRecord, 'Username');
                evidence.active = readBoolean(userRecord, 'IsActive');
                result.rows.add(evidence);
            }

            result.truncated = result.rows.size() >= rowLimit;
            return result;
        }

        private CaptureQueryResult unavailableResult() {
            CaptureQueryResult result = new CaptureQueryResult();
            result.available = false;
            return result;
        }
    }

    public static CaptureOutcome capture(
        Security_Scan__c scanRecord,
        String licenceFamily,
        List<HoldingInput> holdingInputs
    ) {
        CaptureOutcome outcome = new CaptureOutcome();

        if (
            scanRecord == null ||
            scanRecord.Id == null ||
            !isAllowedFamily(licenceFamily) ||
            holdingInputs == null ||
            holdingInputs.isEmpty()
        ) {
            return outcome;
        }

        Map<String, HoldingInput> holdingsById = normaliseHoldings(
            holdingInputs
        );

        if (holdingsById.isEmpty()) {
            return outcome;
        }

        if (String.isBlank(scanRecord.EffectiveEvidenceLevel__c)) {
            return outcome;
        }

        if (
            SecurityObservatoryExposurePolicy.isTopIssues(
                scanRecord.EffectiveEvidenceLevel__c
            )
        ) {
            return outcome;
        }

        if (scanRecord.EffectiveEvidenceLevel__c != EVIDENCE_LEVEL_EVERYTHING) {
            persistSummaries(
                scanRecord,
                licenceFamily,
                holdingsById,
                new Map<String, Integer>(),
                new Set<String>(),
                STATUS_NOT_CAPTURED
            );
            outcome.summaryRowCount = holdingsById.size() * 2;
            return outcome;
        }

        Integer summaryRowsRequired = holdingsById.size() * 2;
        Integer requiredPostCaptureReserve = getRequiredPostCaptureReserve(
            licenceFamily
        );
        Integer captureLimit = calculateCaptureLimit(
            getGovernorLimitProvider().getLimitDmlRows(),
            getGovernorLimitProvider().getDmlRows(),
            summaryRowsRequired,
            requiredPostCaptureReserve
        );
        Integer remainingQueryRows = Math.max(
            0,
            getGovernorLimitProvider().getLimitQueryRows() -
            getGovernorLimitProvider().getQueryRows()
        );
        Integer queryLimit = Math.min(captureLimit + 1, remainingQueryRows);
        CaptureQueryResult queryResult;
        Boolean sourceAttempted = false;

        if (queryLimit <= 0) {
            queryResult = new CaptureQueryResult();
        } else {
            AssignmentProvider provider = assignmentProvider == null
                ? new AssignmentProvider()
                : assignmentProvider;
            sourceAttempted = true;
            queryResult = provider.queryAssignments(
                licenceFamily,
                holdingsById.keySet(),
                queryLimit
            );
        }

        if (queryResult == null) {
            queryResult = new CaptureQueryResult();
            queryResult.available = false;
        }

        Map<String, Security_Asset_Usage__c> usageByAssignmentKey = new Map<String, Security_Asset_Usage__c>();
        Map<String, String> holdingIdByAssignmentKey = new Map<String, String>();
        Set<String> incompleteHoldingIds = new Set<String>();
        Boolean familyTruncated = isSourcePopulationTruncated(
            queryResult,
            captureLimit,
            queryLimit
        );

        if (
            queryResult.available == true &&
            queryLimit == captureLimit &&
            captureLimit > 0 &&
            safeRows(queryResult.rows).size() >= queryLimit
        ) {
            for (HoldingInput holding : holdingsById.values()) {
                if (holding.expectedCount == null) {
                    incompleteHoldingIds.add(holding.holdingId);
                }
            }
        }

        if (queryResult.available == true && captureLimit == 0) {
            for (HoldingInput holding : holdingsById.values()) {
                if (holding.expectedCount == null) {
                    incompleteHoldingIds.add(holding.holdingId);
                }
            }
        }

        if (queryResult.available == true) {
            for (AssignmentEvidence evidence : safeRows(queryResult.rows)) {
                if (
                    evidence == null ||
                    String.isBlank(evidence.holdingId) ||
                    !holdingsById.containsKey(evidence.holdingId) ||
                    evidence.assigneeUserId == null ||
                    evidence.assigneeUserId.getSObjectType() != User.SObjectType
                ) {
                    if (
                        evidence != null &&
                        holdingsById.containsKey(evidence.holdingId)
                    ) {
                        incompleteHoldingIds.add(evidence.holdingId);
                    } else {
                        incompleteHoldingIds.addAll(holdingsById.keySet());
                    }
                    continue;
                }

                if (usageByAssignmentKey.size() >= captureLimit) {
                    familyTruncated = true;
                    incompleteHoldingIds.addAll(holdingsById.keySet());
                    break;
                }

                HoldingInput holding = holdingsById.get(evidence.holdingId);
                String assignmentKey = buildAssignmentKey(
                    scanRecord.Id,
                    licenceFamily,
                    evidence.holdingId,
                    evidence.assigneeUserId
                );
                Security_Asset_Usage__c usageRecord = new Security_Asset_Usage__c();
                usageRecord.AssignmentKey__c = assignmentKey;
                usageRecord.SecurityScan__c = scanRecord.Id;
                usageRecord.SecurityAsset__c = holding.assetId;
                usageRecord.ScanDate__c = scanRecord.ScanDate__c;
                usageRecord.User__c = evidence.assigneeUserId;
                usageRecord.AssigneeDisplayName__c = sanitiseIdentityText(
                    evidence.displayName
                );
                usageRecord.Username__c = sanitiseIdentityText(
                    evidence.username
                );
                usageRecord.UserActive__c = evidence.active == true;
                usageRecord.UsageStatus__c = evidence.active == null
                    ? 'Unknown'
                    : (evidence.active ? 'Active' : 'Inactive');
                usageRecord.UsageType__c = licenceFamily;
                usageRecord.LicenceSource__c = licenceFamily;
                usageRecord.LicenceName__c = sanitiseIdentityText(
                    holding.holdingName
                );
                usageRecord.SourceObjectApiName__c = getAssignmentSourceObject(
                    licenceFamily
                );
                usageRecord.SourceRecordId__c = evidence.holdingId;
                usageByAssignmentKey.put(assignmentKey, usageRecord);
                holdingIdByAssignmentKey.put(assignmentKey, evidence.holdingId);
            }
        }

        Map<String, Integer> capturedByHoldingId = initialiseCapturedCounts(
            holdingsById.keySet()
        );

        if (queryResult.available == true && !usageByAssignmentKey.isEmpty()) {
            List<String> orderedKeys = new List<String>(
                usageByAssignmentKey.keySet()
            );
            orderedKeys.sort();
            List<Security_Asset_Usage__c> usageRows = new List<Security_Asset_Usage__c>();

            for (String assignmentKey : orderedKeys) {
                usageRows.add(usageByAssignmentKey.get(assignmentKey));
            }

            Integer liveCaptureLimit = calculateCaptureLimit(
                getGovernorLimitProvider().getLimitDmlRows(),
                getGovernorLimitProvider().getDmlRows(),
                summaryRowsRequired,
                requiredPostCaptureReserve
            );
            Integer safeAssignmentRows = Math.min(
                captureLimit,
                liveCaptureLimit
            );
            if (usageRows.size() > safeAssignmentRows) {
                familyTruncated = true;
                incompleteHoldingIds.addAll(holdingsById.keySet());
                while (usageRows.size() > safeAssignmentRows) {
                    usageRows.remove(usageRows.size() - 1);
                    orderedKeys.remove(orderedKeys.size() - 1);
                }
            }

            if (!usageRows.isEmpty()) {
                assertLicenceFamilyDmlHeadroom(
                    licenceFamily,
                    usageRows.size(),
                    summaryRowsRequired,
                    'assignment upsert'
                );
                Savepoint captureSavepoint = Database.setSavepoint();

                try {
                    List<PersistenceResult> results = getPersistenceProvider()
                        .upsertAssignmentRows(usageRows);

                    if (results == null || results.size() != usageRows.size()) {
                        throw new CaptureException(
                            'Licence assignment capture returned an invalid persistence result.'
                        );
                    }

                    for (Integer i = 0; i < results.size(); i++) {
                        String holdingId = holdingIdByAssignmentKey.get(
                            orderedKeys[i]
                        );

                        if (results[i] != null && results[i].success == true) {
                            capturedByHoldingId.put(
                                holdingId,
                                capturedByHoldingId.get(holdingId) + 1
                            );
                            outcome.retainedRowCount++;
                        } else {
                            incompleteHoldingIds.add(holdingId);
                        }
                    }

                    if (familyTruncated) {
                        incompleteHoldingIds.addAll(holdingsById.keySet());
                    }

                    persistSummaries(
                        scanRecord,
                        licenceFamily,
                        holdingsById,
                        capturedByHoldingId,
                        incompleteHoldingIds,
                        null
                    );
                    outcome.summaryRowCount = summaryRowsRequired;
                    return outcome;
                } catch (Exception captureException) {
                    Database.rollback(captureSavepoint);
                    throw new CaptureException(
                        'Licence assignment capture could not be persisted atomically.'
                    );
                }
            }
        }

        if (familyTruncated) {
            incompleteHoldingIds.addAll(holdingsById.keySet());
        }

        persistSummaries(
            scanRecord,
            licenceFamily,
            holdingsById,
            capturedByHoldingId,
            incompleteHoldingIds,
            !sourceAttempted
                ? STATUS_INCOMPLETE
                : (queryResult.available == true ? null : STATUS_UNAVAILABLE)
        );
        outcome.summaryRowCount = holdingsById.size() * 2;
        return outcome;
    }

    private static void persistSummaries(
        Security_Scan__c scanRecord,
        String licenceFamily,
        Map<String, HoldingInput> holdingsById,
        Map<String, Integer> capturedByHoldingId,
        Set<String> incompleteHoldingIds,
        String forcedStatus
    ) {
        List<String> holdingIds = new List<String>(holdingsById.keySet());
        holdingIds.sort();
        Datetime capturedAt = System.now();
        List<Security_Scan_Detail__c> summaryRows = new List<Security_Scan_Detail__c>();

        for (String holdingId : holdingIds) {
            HoldingInput holding = holdingsById.get(holdingId);
            Integer capturedCount = capturedByHoldingId.containsKey(holdingId)
                ? capturedByHoldingId.get(holdingId)
                : 0;
            Decimal expectedCount = normaliseExpectedCount(
                holding.expectedCount
            );
            String captureStatus = forcedStatus;

            if (String.isBlank(captureStatus)) {
                captureStatus = incompleteHoldingIds.contains(holdingId) ||
                    (expectedCount != null &&
                    expectedCount != capturedCount)
                    ? STATUS_INCOMPLETE
                    : STATUS_COMPLETE;
            }

            summaryRows.add(
                buildSummaryRow(
                    scanRecord,
                    licenceFamily,
                    holding,
                    CAPTURE_DETAIL_TYPE,
                    captureStatus,
                    capturedCount,
                    capturedAt
                )
            );
            summaryRows.add(
                buildSummaryRow(
                    scanRecord,
                    licenceFamily,
                    holding,
                    EXPECTED_DETAIL_TYPE,
                    null,
                    expectedCount,
                    capturedAt
                )
            );
        }

        assertLicenceFamilyDmlHeadroom(
            licenceFamily,
            summaryRows.size(),
            0,
            'summary upsert'
        );
        try {
            getPersistenceProvider().upsertSummaryRows(summaryRows);
        } catch (Exception summaryException) {
            throw new CaptureException(
                'Licence assignment capture summaries could not be persisted.'
            );
        }
    }

    private static Security_Scan_Detail__c buildSummaryRow(
        Security_Scan__c scanRecord,
        String licenceFamily,
        HoldingInput holding,
        String detailType,
        String status,
        Decimal countValue,
        Datetime capturedAt
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.OBSERVED
        );
        detail.SecurityScan__c = scanRecord.Id;
        detail.DetailKey__c = buildSummaryKey(
            scanRecord.Id,
            licenceFamily,
            holding.holdingId,
            detailType
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = getCaptureMetricKey(licenceFamily, detailType);
        detail.DetailType__c = detailType;
        detail.SubjectName__c = sanitiseIdentityText(holding.holdingName);
        detail.SourceObjectApiName__c = getHoldingSourceObject(licenceFamily);
        detail.SourceRecordId__c = holding.holdingId;
        detail.SourceRecordName__c = sanitiseIdentityText(holding.holdingName);
        detail.Status__c = status;
        detail.LastObservedAt__c = capturedAt;
        detail.Count__c = countValue;
        detail.ApiType__c = licenceFamily;
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Map<String, HoldingInput> normaliseHoldings(
        List<HoldingInput> holdingInputs
    ) {
        Map<String, HoldingInput> holdingsById = new Map<String, HoldingInput>();

        for (HoldingInput input : holdingInputs) {
            if (input == null || String.isBlank(input.holdingId)) {
                continue;
            }

            String holdingId = input.holdingId.trim();

            if (!isStableIdentifier(holdingId)) {
                continue;
            }

            input.holdingId = holdingId;
            input.holdingName = sanitiseIdentityText(input.holdingName);
            input.expectedCount = normaliseExpectedCount(input.expectedCount);
            holdingsById.put(holdingId, input);
        }

        return holdingsById;
    }

    private static Map<String, Integer> initialiseCapturedCounts(
        Set<String> holdingIds
    ) {
        Map<String, Integer> capturedByHoldingId = new Map<String, Integer>();

        for (String holdingId : holdingIds) {
            capturedByHoldingId.put(holdingId, 0);
        }

        return capturedByHoldingId;
    }

    private static List<AssignmentEvidence> safeRows(
        List<AssignmentEvidence> rows
    ) {
        return rows == null ? new List<AssignmentEvidence>() : rows;
    }

    @TestVisible
    private static Integer calculateCaptureLimit(
        Integer dmlLimit,
        Integer dmlRowsUsed,
        Integer summaryRowsRequired,
        Integer requiredPostCaptureReserve
    ) {
        Integer safeDmlLimit = dmlLimit == null ? 0 : Math.max(0, dmlLimit);
        Integer safeDmlRowsUsed = dmlRowsUsed == null
            ? 0
            : Math.max(0, dmlRowsUsed);
        Integer safeSummaryRows = summaryRowsRequired == null
            ? 0
            : Math.max(0, summaryRowsRequired);
        Integer safePostCaptureReserve = requiredPostCaptureReserve == null
            ? 0
            : Math.max(0, requiredPostCaptureReserve);
        Integer safeAssignmentHeadroom = Math.max(
            0,
            safeDmlLimit -
                safeDmlRowsUsed -
                safeSummaryRows -
                safePostCaptureReserve
        );
        return Math.min(MAX_ASSIGNMENT_ROWS_PER_FAMILY, safeAssignmentHeadroom);
    }

    @TestVisible
    private static Integer getRequiredPostCaptureReserve(String licenceFamily) {
        return getSuccessMandatoryReserveRows() +
            getFailureWarningReserveRows(licenceFamily);
    }

    @TestVisible
    private static Integer getSuccessMandatoryReserveRows() {
        Integer maximumSbsOutcomeRows =
            SecuritySbsControlOutcomeWriterService.MAX_CONTROL_COUNT *
            SBS_OUTCOME_DML_ROWS_PER_CONTROL;
        Integer maximumSbsCoverageRows =
            SecuritySbsControlOutcomeWriterService.MAX_CONTROL_COUNT *
            SBS_COVERAGE_DML_ROWS_PER_CONTROL;
        return SCAN_COMPLETION_DML_ROWS +
            SCANNER_FAMILY_STATUS_ROWS +
            maximumSbsOutcomeRows +
            maximumSbsCoverageRows +
            TOOLING_SETUP_STATUS_DETAIL_DML_ROWS +
            TOOLING_CONNECTION_STATE_DML_ROWS +
            FINAL_RETENTION_STATE_DML_ROWS;
    }

    @TestVisible
    private static Integer getFailureWarningReserveRows(String licenceFamily) {
        return SCAN_FAILURE_UPDATE_DML_ROWS +
            SCANNER_FAMILY_STATUS_ROWS +
            getRemainingLicenceFamilyWarningRows(licenceFamily);
    }

    @TestVisible
    private static Integer getMaximumFinalTransactionSavepointCount() {
        return MAX_LICENCE_CAPTURE_SAVEPOINTS +
            FINAL_RUNTIME_RETENTION_SAVEPOINTS;
    }

    @TestVisible
    private static Integer getRemainingLicenceFamilyWarningRows(
        String licenceFamily
    ) {
        if (licenceFamily == FAMILY_PACKAGE) {
            return 3;
        }
        if (licenceFamily == FAMILY_PERMISSION_SET) {
            return 2;
        }
        return licenceFamily == FAMILY_SALESFORCE_USER ? 1 : 0;
    }

    @TestVisible
    private static Boolean isSourcePopulationTruncated(
        CaptureQueryResult queryResult,
        Integer captureLimit,
        Integer queryLimit
    ) {
        if (queryResult == null || queryResult.truncated != true) {
            return false;
        }

        Integer returnedRows = safeRows(queryResult.rows).size();
        Boolean exactBoundaryWithoutSentinel =
            captureLimit != null &&
            captureLimit > 0 &&
            queryLimit == captureLimit &&
            returnedRows == queryLimit;
        return !exactBoundaryWithoutSentinel;
    }

    public static void assertLicenceScannerDmlHeadroom(
        String licenceFamily,
        Integer rowsAboutToWrite,
        String safeOperationName
    ) {
        if (rowsAboutToWrite == null || rowsAboutToWrite <= 0) {
            return;
        }

        assertLicenceFamilyDmlHeadroom(
            licenceFamily,
            rowsAboutToWrite,
            0,
            safeOperationName
        );
    }

    private static void assertLicenceFamilyDmlHeadroom(
        String licenceFamily,
        Integer rowsAboutToWrite,
        Integer additionalRequiredRows,
        String safeOperationName
    ) {
        if (!isAllowedFamily(licenceFamily)) {
            throw new CaptureException(
                'Licence scanner persistence could not preserve required DML headroom.'
            );
        }

        Integer writeRows = rowsAboutToWrite == null
            ? 0
            : Math.max(0, rowsAboutToWrite);
        Integer additionalRows = additionalRequiredRows == null
            ? 0
            : Math.max(0, additionalRequiredRows);
        Integer reserveRows =
            getRequiredPostCaptureReserve(licenceFamily) + additionalRows;
        GovernorLimitProvider provider = getGovernorLimitProvider();
        Integer dmlLimit = provider.getLimitDmlRows();
        Integer dmlRowsUsed = provider.getDmlRows();
        Integer remainingDmlRows = Math.max(
            0,
            (dmlLimit == null ? 0 : dmlLimit) -
            (dmlRowsUsed == null ? 0 : dmlRowsUsed)
        );

        if (remainingDmlRows < writeRows + reserveRows) {
            throw new CaptureException(
                'Licence scanner ' +
                    normaliseSafeOperationName(safeOperationName) +
                    ' could not preserve required DML headroom.'
            );
        }
    }

    private static String normaliseSafeOperationName(String operationName) {
        Set<String> allowedOperationNames = new Set<String>{
            'asset insert',
            'asset update',
            'source insert',
            'source update',
            'metric insert',
            'detail insert',
            'finding insert',
            'assignment upsert',
            'summary upsert'
        };
        return allowedOperationNames.contains(operationName)
            ? operationName
            : 'persistence';
    }

    private static GovernorLimitProvider getGovernorLimitProvider() {
        return governorLimitProvider == null
            ? new GovernorLimitProvider()
            : governorLimitProvider;
    }

    private static PersistenceProvider getPersistenceProvider() {
        return persistenceProvider == null
            ? new PersistenceProvider()
            : persistenceProvider;
    }

    public static String buildAssignmentKey(
        Id scanId,
        String licenceFamily,
        String holdingId,
        Id assigneeUserId
    ) {
        String source =
            ASSIGNMENT_KEY_VERSION +
            '|' +
            String.valueOf(scanId) +
            '|' +
            String.valueOf(licenceFamily) +
            '|' +
            String.valueOf(holdingId) +
            '|' +
            String.valueOf(assigneeUserId);
        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildSummaryKey(
        Id scanId,
        String licenceFamily,
        String holdingId,
        String detailType
    ) {
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(
                    ASSIGNMENT_KEY_VERSION +
                        '|' +
                        String.valueOf(scanId) +
                        '|' +
                        licenceFamily +
                        '|' +
                        holdingId +
                        '|' +
                        detailType
                )
            )
        );
        return String.valueOf(scanId) + ':licence-assignment:' + digest;
    }

    private static String getCaptureMetricKey(
        String licenceFamily,
        String detailType
    ) {
        String prefix = licenceFamily == FAMILY_PACKAGE
            ? 'package_licences'
            : (licenceFamily == FAMILY_PERMISSION_SET
                  ? 'permission_set_licences'
                  : 'salesforce_user_licences');
        return prefix +
            (detailType == CAPTURE_DETAIL_TYPE
                ? '.assignment_capture'
                : '.assignment_expected_count');
    }

    public static String getHoldingSourceObject(String licenceFamily) {
        if (licenceFamily == FAMILY_PACKAGE) {
            return 'PackageLicense';
        }

        if (licenceFamily == FAMILY_PERMISSION_SET) {
            return 'PermissionSetLicense';
        }

        return licenceFamily == FAMILY_SALESFORCE_USER ? 'UserLicense' : null;
    }

    public static String getAssignmentSourceObject(String licenceFamily) {
        if (licenceFamily == FAMILY_PACKAGE) {
            return 'UserPackageLicense';
        }

        if (licenceFamily == FAMILY_PERMISSION_SET) {
            return 'PermissionSetLicenseAssign';
        }

        return licenceFamily == FAMILY_SALESFORCE_USER ? 'User' : null;
    }

    public static Boolean isAllowedFamily(String licenceFamily) {
        return licenceFamily == FAMILY_PACKAGE ||
            licenceFamily == FAMILY_PERMISSION_SET ||
            licenceFamily == FAMILY_SALESFORCE_USER;
    }

    private static Boolean isStableIdentifier(String value) {
        return !String.isBlank(value) &&
            Pattern.matches('^[A-Za-z0-9]{15,18}$', value);
    }

    private static Decimal normaliseExpectedCount(Decimal value) {
        return value == null || value < 0 ? null : value;
    }

    public static String sanitiseIdentityText(String value) {
        if (String.isBlank(value)) {
            return value;
        }

        String safeValue = value.replaceAll('[\\u0000-\\u001F\\u007F]', ' ');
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
            '(?i)(client[_ -]?secret|password|private[_ -]?key)\\s*[:=]\\s*[^\\s,;]+',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(^|[^A-Za-z0-9])(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}(?=$|[^A-Za-z0-9])',
            '$1[redacted]'
        );
        return SecurityIpAddressSanitizer.redact(safeValue).trim().left(255);
    }

    private static String readString(SObject record, String fieldName) {
        if (record == null) {
            return null;
        }

        Object value = record.get(fieldName);
        return value == null ? null : String.valueOf(value);
    }

    private static Id readId(SObject record, String fieldName) {
        String value = readString(record, fieldName);

        if (String.isBlank(value)) {
            return null;
        }

        try {
            return Id.valueOf(value);
        } catch (Exception ignoredException) {
            return null;
        }
    }

    private static Boolean readBoolean(SObject record, String fieldName) {
        if (record == null) {
            return null;
        }

        Object value = record.get(fieldName);
        return value == null ? null : Boolean.valueOf(String.valueOf(value));
    }
}
