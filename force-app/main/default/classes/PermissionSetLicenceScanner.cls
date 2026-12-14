public inherited sharing class PermissionSetLicenceScanner {
    private static final String SECTION = 'Licences';
    private static final String SOURCE_TYPE = 'Permission Set License';
    private static final String SOURCE_OBJECT_API_NAME = 'PermissionSetLicense';
    private static final String ASSET_TYPE = 'Permission Set';
    private static final String TOTAL_METRIC_KEY = 'permission_set_licences.total_count';
    private static final String LOW_AVAILABLE_METRIC_KEY = 'permission_set_licences.low_available_count';
    private static final String EXPIRING_SOON_METRIC_KEY = 'permission_set_licences.expiring_soon_count';
    private static final String EXPIRED_METRIC_KEY = 'permission_set_licences.expired_count';
    private static final String ASSIGNMENT_COVERAGE_METRIC_KEY = 'permission_set_licences.assignment_count_coverage_check';
    private static final String ASSIGNMENT_COVERAGE_RULE_KEY = 'permission_set_licences.assignment_count_coverage_limited';
    private static final String ASSIGNMENT_SOURCE_OBJECT_API_NAME = 'PermissionSetLicenseAssign';
    private static final String COVERAGE_STATUS_AVAILABLE = 'Available';
    private static final String COVERAGE_STATUS_PARTIAL = 'Partial';
    private static final String COVERAGE_STATUS_UNAVAILABLE = 'Unavailable';
    private static final Integer EXPIRY_WARNING_DAYS = 30;
    private static final Integer MAX_DETAIL_ROWS = 1000;
    private static final Decimal LOW_AVAILABILITY_COUNT_THRESHOLD = 5;
    private static final Decimal LOW_AVAILABILITY_PERCENT_THRESHOLD = 10;

    @TestVisible
    private static List<LicenceRecord> testLicenceRecords;

    @TestVisible
    private static String testAssignmentCoverageStatusOverride;

    @TestVisible
    private static List<String> testAssignmentCoverageNotesOverride;

    @TestVisible
    private static Set<String> testAssignmentCoverageLimitedLicenceIds;

    public class PermissionSetLicenceScannerException extends Exception {
    }

    public class LicenceRecord {
        public String licenceId;
        public String licenceName;
        public String developerName;
        public Decimal totalLicences;
        public Decimal usedLicences;
        public Decimal assignmentCount;
        public Date expiryDate;
        public String status;
        public Boolean assignmentCoverageLimited = false;
    }

    private class LicenceCollectionResult {
        public List<LicenceRecord> records = new List<LicenceRecord>();
        public List<String> assignmentCoverageNotes = new List<String>();
        public String assignmentCoverageStatusOverride;
    }

    public static void scan(Id securityScanId) {
        if (securityScanId == null) {
            throw new PermissionSetLicenceScannerException(
                'Security Scan Id is required.'
            );
        }

        Security_Scan__c scanRecord = [
            SELECT
                Id,
                ScanDate__c,
                EffectiveEvidenceLevel__c,
                CorrelationId__c,
                SourceOrgId__c,
                SourceOrgName__c
            FROM Security_Scan__c
            WHERE Id = :securityScanId
            WITH USER_MODE
            LIMIT 1
        ];

        Date scanDate = scanRecord.ScanDate__c == null
            ? Date.today()
            : scanRecord.ScanDate__c;
        LicenceCollectionResult collectionResult = getLicenceCollectionResult();
        List<LicenceRecord> licenceRecords = collectionResult.records;
        Map<String, LicenceRecord> licencesByKey = new Map<String, LicenceRecord>();

        for (LicenceRecord licenceRecord : licenceRecords) {
            licencesByKey.put(buildAssetKey(licenceRecord), licenceRecord);
        }

        Map<String, LicenceRecord> retainedInventoryByKey = SecurityObservatoryExposurePolicy.isTopIssues(
                scanRecord.EffectiveEvidenceLevel__c
            )
            ? new Map<String, LicenceRecord>()
            : licencesByKey;
        Map<String, Security_Asset__c> assetsByKey = upsertAssets(
            retainedInventoryByKey
        );
        Integer sourceRowsUpserted = upsertSources(
            scanRecord,
            retainedInventoryByKey,
            assetsByKey
        );
        Integer metricsInserted = insertMetrics(
            scanRecord.Id,
            scanDate,
            licenceRecords,
            collectionResult
        );
        Integer findingsInserted = insertFindings(
            scanRecord.Id,
            scanDate,
            licenceRecords,
            assetsByKey,
            collectionResult
        );
        Integer detailRowsInserted = insertDetailRows(
            scanRecord.Id,
            scanRecord.EffectiveEvidenceLevel__c,
            licenceRecords,
            assetsByKey,
            collectionResult
        );
        SecurityLicenceAssignmentCaptureService.CaptureOutcome assignmentOutcome = SecurityLicenceAssignmentCaptureService.capture(
            scanRecord,
            SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
            buildAssignmentHoldingInputs(licenceRecords, assetsByKey)
        );

        SecurityObservatoryLogger.info(
            'PermissionSetLicenceScanner',
            securityScanId,
            scanRecord.CorrelationId__c,
            'Permission Set Licence scanner completed. PermissionSetLicences=' +
                licenceRecords.size() +
                '; AssignmentCoverageStatus=' +
                getAssignmentCoverageStatus(collectionResult) +
                '; SourceRowsUpserted=' +
                sourceRowsUpserted +
                '; MetricsInserted=' +
                metricsInserted +
                '; FindingsInserted=' +
                findingsInserted +
                '; DetailRowsInserted=' +
                detailRowsInserted +
                '; AssignmentRowsRetained=' +
                assignmentOutcome.retainedRowCount +
                '; AssignmentSummaryRows=' +
                assignmentOutcome.summaryRowCount
        );
    }

    private static List<SecurityLicenceAssignmentCaptureService.HoldingInput> buildAssignmentHoldingInputs(
        List<LicenceRecord> licenceRecords,
        Map<String, Security_Asset__c> assetsByKey
    ) {
        List<SecurityLicenceAssignmentCaptureService.HoldingInput> inputs = new List<SecurityLicenceAssignmentCaptureService.HoldingInput>();

        for (LicenceRecord licenceRecord : licenceRecords) {
            Security_Asset__c assetRecord = assetsByKey.get(
                buildAssetKey(licenceRecord)
            );
            SecurityLicenceAssignmentCaptureService.HoldingInput input = new SecurityLicenceAssignmentCaptureService.HoldingInput();
            input.holdingId = licenceRecord.licenceId;
            input.holdingName = getLicenceDisplayName(licenceRecord);
            input.expectedCount = getEffectiveUsedLicences(licenceRecord);
            input.assetId = assetRecord == null ? null : assetRecord.Id;
            inputs.add(input);
        }

        return inputs;
    }

    private static LicenceCollectionResult getLicenceCollectionResult() {
        if (
            Test.isRunningTest() &&
            (testLicenceRecords != null ||
            !String.isBlank(testAssignmentCoverageStatusOverride) ||
            testAssignmentCoverageNotesOverride != null ||
            testAssignmentCoverageLimitedLicenceIds != null)
        ) {
            LicenceCollectionResult testResult = new LicenceCollectionResult();
            testResult.records = testLicenceRecords == null
                ? new List<LicenceRecord>()
                : testLicenceRecords;
            applyTestCoverageOverrides(testResult);
            return normaliseCollectionResult(testResult);
        }

        LicenceCollectionResult result = new LicenceCollectionResult();
        Map<String, Schema.SObjectField> fieldMap = Schema.SObjectType.PermissionSetLicense.fields.getMap();
        List<String> selectedFields = new List<String>{ 'Id' };

        addFieldIfAvailable(selectedFields, fieldMap, 'MasterLabel');
        addFieldIfAvailable(selectedFields, fieldMap, 'DeveloperName');
        addFieldIfAvailable(selectedFields, fieldMap, 'TotalLicenses');
        addFieldIfAvailable(selectedFields, fieldMap, 'UsedLicenses');
        addFieldIfAvailable(selectedFields, fieldMap, 'ExpirationDate');
        addFieldIfAvailable(selectedFields, fieldMap, 'Status');

        String orderField = fieldMap.containsKey('MasterLabel')
            ? 'MasterLabel'
            : 'Id';
        String queryText =
            'SELECT ' +
            String.join(selectedFields, ', ') +
            ' FROM PermissionSetLicense ORDER BY ' +
            orderField +
            ' LIMIT 50000';

        for (
            SObject licenceSObject : Database.queryWithBinds(
                queryText,
                new Map<String, Object>(),
                AccessLevel.USER_MODE
            )
        ) {
            LicenceRecord record = new LicenceRecord();
            record.licenceId = readString(licenceSObject, 'Id');
            record.licenceName = firstNonBlank(
                fieldMap.containsKey('MasterLabel')
                    ? readString(licenceSObject, 'MasterLabel')
                    : null,
                fieldMap.containsKey('DeveloperName')
                    ? readString(licenceSObject, 'DeveloperName')
                    : null,
                'Unknown Permission Set Licence'
            );
            record.developerName = fieldMap.containsKey('DeveloperName')
                ? readString(licenceSObject, 'DeveloperName')
                : null;
            record.totalLicences = fieldMap.containsKey('TotalLicenses')
                ? readDecimal(licenceSObject, 'TotalLicenses')
                : null;
            record.usedLicences = fieldMap.containsKey('UsedLicenses')
                ? readDecimal(licenceSObject, 'UsedLicenses')
                : null;
            record.expiryDate = fieldMap.containsKey('ExpirationDate')
                ? readDate(licenceSObject, 'ExpirationDate')
                : null;
            record.status = fieldMap.containsKey('Status')
                ? readString(licenceSObject, 'Status')
                : null;
            result.records.add(record);
        }

        populateAssignmentCounts(result);
        return normaliseCollectionResult(result);
    }

    private static void populateAssignmentCounts(
        LicenceCollectionResult collectionResult
    ) {
        if (collectionResult == null || collectionResult.records.isEmpty()) {
            return;
        }

        List<LicenceRecord> assignmentFallbackRecords = getAssignmentFallbackRecords(
            collectionResult.records
        );

        if (assignmentFallbackRecords.isEmpty()) {
            return;
        }

        Schema.SObjectType assignmentType = Schema.getGlobalDescribe()
            .get(ASSIGNMENT_SOURCE_OBJECT_API_NAME);

        if (assignmentType == null) {
            markAssignmentCoverageLimited(
                collectionResult,
                assignmentFallbackRecords,
                'Permission Set License assignment metadata was not visible safely, so assignment-based licence usage coverage remained limited for this scan.'
            );
            return;
        }

        Map<String, Schema.SObjectField> assignmentFields = assignmentType.getDescribe()
            .fields.getMap();

        if (!assignmentFields.containsKey('PermissionSetLicenseId')) {
            markAssignmentCoverageLimited(
                collectionResult,
                assignmentFallbackRecords,
                'Permission Set License assignment relationships were not visible safely, so assignment-based licence usage coverage remained limited for this scan.'
            );
            return;
        }

        Map<Id, LicenceRecord> fallbackRecordsByLicenceId = new Map<Id, LicenceRecord>();
        List<LicenceRecord> unmatchedFallbackRecords = new List<LicenceRecord>();

        for (LicenceRecord record : assignmentFallbackRecords) {
            if (record == null || String.isBlank(record.licenceId)) {
                unmatchedFallbackRecords.add(record);
                continue;
            }

            try {
                fallbackRecordsByLicenceId.put((Id) record.licenceId, record);
            } catch (Exception ignoredException) {
                unmatchedFallbackRecords.add(record);
                continue;
            }
        }

        if (fallbackRecordsByLicenceId.isEmpty()) {
            markAssignmentCoverageLimited(
                collectionResult,
                assignmentFallbackRecords,
                'Permission Set License assignment counts could not be matched safely to licence identifiers, so assignment-based licence usage coverage remained limited for this scan.'
            );
            return;
        }

        Map<Id, Decimal> assignmentCountByLicenceId = new Map<Id, Decimal>();
        String queryText = buildAssignmentCountQuery();

        try {
            List<SObject> assignmentRows = Database.queryWithBinds(
                queryText,
                new Map<String, Object>{
                    'licenceIds' => fallbackRecordsByLicenceId.keySet()
                },
                AccessLevel.USER_MODE
            );
            for (SObject row : assignmentRows) {
                assignmentCountByLicenceId.put(
                    (Id) row.get('licenceId'),
                    Decimal.valueOf(String.valueOf(row.get('assignmentCount')))
                );
            }
        } catch (Exception ignoredException) {
            markAssignmentCoverageLimited(
                collectionResult,
                assignmentFallbackRecords,
                'Permission Set License assignment counts could not be queried safely, so assignment-based licence usage coverage remained limited for this scan.'
            );
            return;
        }

        for (Id licenceId : fallbackRecordsByLicenceId.keySet()) {
            LicenceRecord record = fallbackRecordsByLicenceId.get(licenceId);
            record.assignmentCount = assignmentCountByLicenceId.containsKey(
                    licenceId
                )
                ? assignmentCountByLicenceId.get(licenceId)
                : 0;
        }

        if (!unmatchedFallbackRecords.isEmpty()) {
            markAssignmentCoverageLimited(
                collectionResult,
                unmatchedFallbackRecords,
                'Some Permission Set License assignment counts could not be matched safely to licence identifiers, so assignment-based licence usage coverage remained limited for part of this scan.'
            );
        }
    }

    @TestVisible
    private static String buildAssignmentCountQuery() {
        List<String> conditions = new List<String>{
            'PermissionSetLicenseId IN :licenceIds'
        };

        String queryText =
            'SELECT PermissionSetLicenseId licenceId, COUNT(Id) assignmentCount ' +
            'FROM PermissionSetLicenseAssign';

        if (!conditions.isEmpty()) {
            queryText += ' WHERE ' + String.join(conditions, ' AND ');
        }

        queryText += ' GROUP BY PermissionSetLicenseId';
        return queryText;
    }

    private static Map<String, Security_Asset__c> upsertAssets(
        Map<String, LicenceRecord> licencesByKey
    ) {
        Map<String, Security_Asset__c> refreshedAssetsByKey = new Map<String, Security_Asset__c>();

        if (licencesByKey.isEmpty()) {
            return refreshedAssetsByKey;
        }

        Map<String, Security_Asset__c> existingAssetsByKey = new Map<String, Security_Asset__c>();

        for (Security_Asset__c assetRecord : [
            SELECT Id, AssetKey__c
            FROM Security_Asset__c
            WHERE AssetKey__c IN :licencesByKey.keySet()
            WITH USER_MODE
        ]) {
            existingAssetsByKey.put(assetRecord.AssetKey__c, assetRecord);
        }

        List<Security_Asset__c> assetsToInsert = new List<Security_Asset__c>();
        List<Security_Asset__c> assetsToUpdate = new List<Security_Asset__c>();

        for (String assetKey : licencesByKey.keySet()) {
            LicenceRecord licenceRecord = licencesByKey.get(assetKey);
            Security_Asset__c assetRecord = existingAssetsByKey.get(assetKey);

            if (assetRecord == null) {
                assetRecord = new Security_Asset__c();
                assetRecord.AssetKey__c = assetKey;
                assetsToInsert.add(assetRecord);
            } else {
                assetsToUpdate.add(assetRecord);
            }

            assetRecord.Name = getLicenceDisplayName(licenceRecord).left(80);
            assetRecord.AssetType__c = ASSET_TYPE;
            assetRecord.AssetStatus__c = isActive(licenceRecord)
                ? 'Active'
                : 'Inactive';
            assetRecord.ExternalSystem__c = 'Salesforce';
            assetRecord.PayType__c = isControlled(licenceRecord)
                ? 'Paid'
                : 'Unknown';
            assetRecord.PurchasedLicenceCount__c = normaliseUnlimitedToNull(
                licenceRecord.totalLicences
            );
            assetRecord.AssignedLicenceCount__c = getEffectiveUsedLicences(
                licenceRecord
            );

            if (
                isPicklistValueAllowed(
                    Security_Asset__c.LicenceModel__c,
                    'Per User'
                )
            ) {
                assetRecord.LicenceModel__c = 'Per User';
            }

            String usageHealth = getUsageHealth(licenceRecord);
            if (
                isPicklistValueAllowed(
                    Security_Asset__c.UsageHealth__c,
                    usageHealth
                )
            ) {
                assetRecord.UsageHealth__c = usageHealth;
            }
        }

        if (!assetsToInsert.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
                assetsToInsert.size(),
                'asset insert'
            );
            Database.insert(assetsToInsert, AccessLevel.USER_MODE);
        }

        if (!assetsToUpdate.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
                assetsToUpdate.size(),
                'asset update'
            );
            Database.update(assetsToUpdate, AccessLevel.USER_MODE);
        }

        for (Security_Asset__c assetRecord : [
            SELECT Id, Name, AssetKey__c
            FROM Security_Asset__c
            WHERE AssetKey__c IN :licencesByKey.keySet()
            WITH USER_MODE
        ]) {
            refreshedAssetsByKey.put(assetRecord.AssetKey__c, assetRecord);
        }

        return refreshedAssetsByKey;
    }

    private static Integer upsertSources(
        Security_Scan__c scanRecord,
        Map<String, LicenceRecord> licencesByKey,
        Map<String, Security_Asset__c> assetsByKey
    ) {
        if (licencesByKey.isEmpty()) {
            return 0;
        }

        Map<String, Security_Asset_Source__c> existingSourcesByKey = new Map<String, Security_Asset_Source__c>();
        Set<String> sourceKeys = new Set<String>();

        for (LicenceRecord licenceRecord : licencesByKey.values()) {
            sourceKeys.add(buildSourceKey(scanRecord, licenceRecord));
        }

        for (Security_Asset_Source__c sourceRecord : [
            SELECT Id, AssetSourceKey__c
            FROM Security_Asset_Source__c
            WHERE AssetSourceKey__c IN :sourceKeys
            WITH USER_MODE
        ]) {
            existingSourcesByKey.put(
                sourceRecord.AssetSourceKey__c,
                sourceRecord
            );
        }

        List<Security_Asset_Source__c> sourcesToInsert = new List<Security_Asset_Source__c>();
        List<Security_Asset_Source__c> sourcesToUpdate = new List<Security_Asset_Source__c>();

        for (String assetKey : licencesByKey.keySet()) {
            LicenceRecord licenceRecord = licencesByKey.get(assetKey);
            Security_Asset__c assetRecord = assetsByKey.get(assetKey);
            String sourceKey = buildSourceKey(scanRecord, licenceRecord);
            Security_Asset_Source__c sourceRecord = existingSourcesByKey.get(
                sourceKey
            );

            if (sourceRecord == null) {
                sourceRecord = new Security_Asset_Source__c();
                sourceRecord.AssetSourceKey__c = sourceKey;
                sourcesToInsert.add(sourceRecord);
            } else {
                sourcesToUpdate.add(sourceRecord);
            }

            sourceRecord.SecurityAsset__c = assetRecord == null
                ? null
                : assetRecord.Id;
            sourceRecord.SourceOrgId__c = String.isBlank(
                    scanRecord.SourceOrgId__c
                )
                ? UserInfo.getOrganizationId()
                : scanRecord.SourceOrgId__c;
            sourceRecord.SourceOrgName__c = String.isBlank(
                    scanRecord.SourceOrgName__c
                )
                ? 'Current Salesforce Org'
                : scanRecord.SourceOrgName__c;
            sourceRecord.SourceOrgType__c = 'Sandbox';
            sourceRecord.SourceType__c = SOURCE_TYPE;
            sourceRecord.SourceObjectApiName__c = SOURCE_OBJECT_API_NAME;
            sourceRecord.SourceRecordId__c = licenceRecord.licenceId;
            sourceRecord.SourceRecordName__c = getLicenceDisplayName(
                licenceRecord
            );
            sourceRecord.SourceStatus__c = getSourceStatus(licenceRecord);
            sourceRecord.FirstSeenAt__c = System.now();
            sourceRecord.LastSeenAt__c = System.now();
            sourceRecord.LastChangedAt__c = System.now();
            sourceRecord.SnapshotHash__c = buildSnapshotHash(licenceRecord);
            sourceRecord.Evidence__c = buildEvidence(licenceRecord);
            sourceRecord.RetainUntil__c = Date.today().addDays(365);
            sourceRecord.LicenceSource__c = SOURCE_TYPE;
            sourceRecord.LicenceName__c = getLicenceDisplayName(licenceRecord);
            sourceRecord.AllowedLicenceCount__c = normaliseUnlimitedToNull(
                licenceRecord.totalLicences
            );
            sourceRecord.UsedLicenceCount__c = getEffectiveUsedLicences(
                licenceRecord
            );
            sourceRecord.AvailableLicenceCount__c = getAvailableLicences(
                licenceRecord
            );
            sourceRecord.LicenceExpiryDate__c = licenceRecord.expiryDate;
            sourceRecord.LicenceStatus__c = getLicenceStatus(licenceRecord);
            sourceRecord.LicenceWarningLevel__c = getWarningLevel(
                licenceRecord
            );
            sourceRecord.IsPaidOrControlledLicence__c = isControlled(
                licenceRecord
            );
        }

        if (!sourcesToInsert.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
                sourcesToInsert.size(),
                'source insert'
            );
            Database.insert(sourcesToInsert, AccessLevel.USER_MODE);
        }

        if (!sourcesToUpdate.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
                sourcesToUpdate.size(),
                'source update'
            );
            Database.update(sourcesToUpdate, AccessLevel.USER_MODE);
        }

        return sourcesToInsert.size() + sourcesToUpdate.size();
    }

    private static Integer insertMetrics(
        Id securityScanId,
        Date scanDate,
        List<LicenceRecord> licenceRecords,
        LicenceCollectionResult collectionResult
    ) {
        Integer lowAvailableCount = 0;
        Integer expiringSoonCount = 0;
        Integer expiredCount = 0;
        String lowAvailabilitySeverity = 'None';

        for (LicenceRecord licenceRecord : licenceRecords) {
            String availabilitySeverity = getAvailabilitySeverity(
                licenceRecord
            );

            if (availabilitySeverity != null) {
                lowAvailableCount++;
                lowAvailabilitySeverity = getHigherSeverity(
                    lowAvailabilitySeverity,
                    availabilitySeverity
                );
            }

            if (isExpiringSoon(licenceRecord)) {
                expiringSoonCount++;
            }

            if (isExpired(licenceRecord)) {
                expiredCount++;
            }
        }

        List<Security_Metric__c> metrics = new List<Security_Metric__c>();
        metrics.add(
            buildMetric(
                securityScanId,
                scanDate,
                TOTAL_METRIC_KEY,
                'Permission Set Licences',
                licenceRecords.size(),
                licenceRecords.isEmpty() ? 'None' : 'Info',
                80
            )
        );

        if (
            !(hasLimitedAssignmentCoverage(collectionResult) &&
            lowAvailableCount == 0)
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    LOW_AVAILABLE_METRIC_KEY,
                    'Permission Set Licences With Low Availability',
                    lowAvailableCount,
                    lowAvailableCount > 0 ? lowAvailabilitySeverity : 'None',
                    81
                )
            );
        }

        metrics.add(
            buildMetric(
                securityScanId,
                scanDate,
                EXPIRING_SOON_METRIC_KEY,
                'Permission Set Licences Expiring Soon',
                expiringSoonCount,
                expiringSoonCount > 0 ? 'Medium' : 'None',
                82
            )
        );
        metrics.add(
            buildMetric(
                securityScanId,
                scanDate,
                EXPIRED_METRIC_KEY,
                'Permission Set Licences Expired',
                expiredCount,
                expiredCount > 0 ? 'Medium' : 'None',
                83
            )
        );

        if (!metrics.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
                metrics.size(),
                'metric insert'
            );
            Database.insert(metrics, AccessLevel.USER_MODE);
        }
        return metrics.size();
    }

    private static Security_Metric__c buildMetric(
        Id securityScanId,
        Date scanDate,
        String metricKey,
        String metricLabel,
        Integer value,
        String severity,
        Integer displayOrder
    ) {
        Security_Metric__c metricRecord = new Security_Metric__c();
        metricRecord.SecurityScan__c = securityScanId;
        metricRecord.ScanDate__c = scanDate;
        metricRecord.Section__c = SECTION;
        metricRecord.MetricKey__c = metricKey;
        metricRecord.MetricLabel__c = metricLabel;
        metricRecord.MetricType__c = 'Count';
        metricRecord.NumberValue__c = value;
        metricRecord.Severity__c = severity;
        metricRecord.DisplayOrder__c = displayOrder;
        metricRecord.Evidence__c = 'Permission set licence inventory generated from safe licence metadata. Licence keys and secrets are not stored.';
        metricRecord.Recommendation__c = 'Review permission set licence availability and expiry manually.';
        return metricRecord;
    }

    private static Integer insertDetailRows(
        Id securityScanId,
        String evidenceDetailLevel,
        List<LicenceRecord> licenceRecords,
        Map<String, Security_Asset__c> assetsByKey,
        LicenceCollectionResult collectionResult
    ) {
        if (
            SecurityObservatoryExposurePolicy.isTopIssues(evidenceDetailLevel)
        ) {
            return 0;
        }
        List<Security_Scan_Detail__c> detailRows = new List<Security_Scan_Detail__c>();

        for (LicenceRecord licenceRecord : licenceRecords) {
            if (detailRows.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            Security_Asset__c assetRecord = assetsByKey.get(
                buildAssetKey(licenceRecord)
            );
            String availabilitySeverity = getAvailabilitySeverity(
                licenceRecord
            );

            addDetailRow(
                detailRows,
                securityScanId,
                licenceRecord,
                assetRecord,
                TOTAL_METRIC_KEY,
                'Permission Set Licence',
                getRiskLevel(licenceRecord),
                null
            );

            if (availabilitySeverity != null) {
                addDetailRow(
                    detailRows,
                    securityScanId,
                    licenceRecord,
                    assetRecord,
                    LOW_AVAILABLE_METRIC_KEY,
                    'Permission Set Licence Low Availability',
                    availabilitySeverity,
                    buildLowAvailabilityFindingKey(licenceRecord)
                );
            }

            if (isExpiringSoon(licenceRecord)) {
                addDetailRow(
                    detailRows,
                    securityScanId,
                    licenceRecord,
                    assetRecord,
                    EXPIRING_SOON_METRIC_KEY,
                    'Permission Set Licence Expiring Soon',
                    'Medium',
                    buildExpiryFindingKey(licenceRecord)
                );
            }

            if (isExpired(licenceRecord)) {
                addDetailRow(
                    detailRows,
                    securityScanId,
                    licenceRecord,
                    assetRecord,
                    EXPIRED_METRIC_KEY,
                    'Permission Set Licence Expired',
                    'Medium',
                    buildExpiryFindingKey(licenceRecord)
                );
            }
        }

        addAssignmentCoverageDetailIfNeeded(
            detailRows,
            securityScanId,
            collectionResult
        );

        if (!detailRows.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
                detailRows.size(),
                'detail insert'
            );
            Database.insert(detailRows, AccessLevel.USER_MODE);
        }

        return detailRows.size();
    }

    private static void addDetailRow(
        List<Security_Scan_Detail__c> detailRows,
        Id securityScanId,
        LicenceRecord licenceRecord,
        Security_Asset__c assetRecord,
        String metricKey,
        String detailType,
        String riskLevel,
        String findingKey
    ) {
        if (detailRows.size() >= MAX_DETAIL_ROWS) {
            return;
        }

        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.OBSERVED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildDetailKey(
            securityScanId,
            metricKey,
            detailType,
            licenceRecord
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = metricKey;
        detail.FindingKey__c = findingKey;
        detail.DetailType__c = detailType;
        detail.SubjectName__c = getLicenceDisplayName(licenceRecord);
        detail.SubjectUsername__c = getDeveloperNameDisplay(licenceRecord);
        detail.SourceObjectApiName__c = SOURCE_OBJECT_API_NAME;
        detail.SourceRecordId__c = licenceRecord.licenceId;
        detail.SourceRecordName__c = getLicenceDisplayName(licenceRecord);
        detail.Status__c = getLicenceStatus(licenceRecord);
        detail.LastObservedAt__c = System.now();
        detail.Count__c = getAvailableLicences(licenceRecord);
        detail.Application__c = buildLicenceCountSummary(licenceRecord);
        detail.Platform__c = buildExpiryDisplay(licenceRecord);
        detail.LoginType__c = assetRecord == null ? null : assetRecord.Name;
        detail.ApiType__c = SOURCE_TYPE;
        detail.RiskLevel__c = riskLevel;
        detail.Evidence__c = buildDetailEvidence(
            licenceRecord,
            assetRecord == null ? null : assetRecord.Name
        );
        detail.Recommendation__c = 'Review permission set licence availability, expiry and assignments manually. No licence changes are performed by this scanner.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        detailRows.add(detail);
    }

    private static Integer insertFindings(
        Id securityScanId,
        Date scanDate,
        List<LicenceRecord> licenceRecords,
        Map<String, Security_Asset__c> assetsByKey,
        LicenceCollectionResult collectionResult
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();

        for (LicenceRecord licenceRecord : licenceRecords) {
            String availabilitySeverity = getAvailabilitySeverity(
                licenceRecord
            );

            if (availabilitySeverity != null) {
                findings.add(
                    buildFinding(
                        securityScanId,
                        scanDate,
                        licenceRecord,
                        assetsByKey.get(buildAssetKey(licenceRecord)),
                        buildLowAvailabilityFindingKey(licenceRecord),
                        buildFindingFingerprint(
                            'permission_set_licences.low_available',
                            licenceRecord
                        ),
                        'Permission set licence low availability: ' +
                        getLicenceDisplayName(licenceRecord),
                        'Review permission set licence allocation and reclaim unused assignments manually where appropriate.',
                        availabilitySeverity
                    )
                );
            }

            if (isExpired(licenceRecord) || isExpiringSoon(licenceRecord)) {
                findings.add(
                    buildFinding(
                        securityScanId,
                        scanDate,
                        licenceRecord,
                        assetsByKey.get(buildAssetKey(licenceRecord)),
                        buildExpiryFindingKey(licenceRecord),
                        buildFindingFingerprint(
                            'permission_set_licences.expiry',
                            licenceRecord
                        ),
                        (isExpired(licenceRecord)
                            ? 'Permission set licence expired: '
                            : 'Permission set licence expiring soon: ') +
                        getLicenceDisplayName(licenceRecord),
                        'Review permission set licence renewal or replacement manually before access is affected.',
                        'Medium'
                    )
                );
            }

            SecurityObservatoryExposurePolicy.trimTopIssuesFindingCandidates(
                findings
            );
        }

        if (hasLimitedAssignmentCoverage(collectionResult)) {
            findings.add(
                buildAssignmentCoverageFinding(
                    securityScanId,
                    scanDate,
                    collectionResult
                )
            );
        }

        findings = SecurityObservatoryExposurePolicy.retainHighestPriorityFindings(
            findings
        );
        if (!findings.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
                findings.size(),
                'finding insert'
            );
            Database.insert(findings, AccessLevel.USER_MODE);
        }

        return findings.size();
    }

    private static Security_Finding__c buildFinding(
        Id securityScanId,
        Date scanDate,
        LicenceRecord licenceRecord,
        Security_Asset__c assetRecord,
        String findingKey,
        String findingFingerprint,
        String title,
        String recommendation,
        String severity
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.INFERRED
        );
        finding.SecurityScan__c = securityScanId;
        finding.SecurityAsset__c = assetRecord == null ? null : assetRecord.Id;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = findingKey;
        finding.FindingFingerprint__c = findingFingerprint;
        finding.Title__c = title;
        finding.Category__c = getFirstAllowedPicklistValue(
            Security_Finding__c.Category__c,
            new List<String>{ 'Permission Set', 'Other' }
        );
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = getRiskScore(severity);
        finding.Evidence__c = buildEvidence(licenceRecord);
        finding.Recommendation__c = recommendation;
        finding.SourceObjectApiName__c = SOURCE_OBJECT_API_NAME;
        finding.SourceRecordName__c = getLicenceDisplayName(licenceRecord);
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static Security_Finding__c buildAssignmentCoverageFinding(
        Id securityScanId,
        Date scanDate,
        LicenceCollectionResult collectionResult
    ) {
        String coverageStatus = getAssignmentCoverageStatus(collectionResult);
        String fingerprint = buildAssignmentCoverageFingerprint(
            collectionResult
        );
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.INFERRED
        );
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c =
            ASSIGNMENT_COVERAGE_RULE_KEY +
            ':' +
            fingerprint.left(24);
        finding.FindingFingerprint__c = fingerprint;
        finding.Title__c = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? 'Permission set licence assignment coverage is unavailable'
            : 'Permission set licence assignment coverage is partial';
        finding.Category__c = getFirstAllowedPicklistValue(
            Security_Finding__c.Category__c,
            new List<String>{ 'Permission Set', 'Other' }
        );
        finding.Severity__c = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? 'High'
            : 'Medium';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? 70
            : 50;
        finding.Evidence__c = buildAssignmentCoverageEvidence(collectionResult);
        finding.Recommendation__c = getAssignmentCoverageRecommendation();
        finding.SourceObjectApiName__c = ASSIGNMENT_SOURCE_OBJECT_API_NAME;
        finding.SourceRecordName__c = 'Permission set licence assignment coverage';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static void addAssignmentCoverageDetailIfNeeded(
        List<Security_Scan_Detail__c> detailRows,
        Id securityScanId,
        LicenceCollectionResult collectionResult
    ) {
        if (
            !hasLimitedAssignmentCoverage(collectionResult) ||
            detailRows.size() >= MAX_DETAIL_ROWS
        ) {
            return;
        }

        String coverageStatus = getAssignmentCoverageStatus(collectionResult);
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildAssignmentCoverageDetailKey(
            securityScanId,
            collectionResult
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = ASSIGNMENT_COVERAGE_METRIC_KEY;
        detail.FindingKey__c =
            ASSIGNMENT_COVERAGE_RULE_KEY +
            ':' +
            buildAssignmentCoverageFingerprint(collectionResult).left(24);
        detail.DetailType__c = 'Assignment Count Coverage Check';
        detail.SubjectName__c = 'Permission set licence assignments';
        detail.SubjectUsername__c = 'Assignment coverage';
        detail.SourceObjectApiName__c = ASSIGNMENT_SOURCE_OBJECT_API_NAME;
        detail.SourceRecordName__c = 'Permission set licence assignment coverage';
        detail.Status__c = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? 'Unavailable'
            : 'Partial coverage';
        detail.LastObservedAt__c = System.now();
        detail.Count__c = countLicencesWithAssignmentCoverageGap(
            collectionResult.records
        );
        detail.Application__c = getAssignmentCoverageReasonSummary(
            collectionResult
        );
        detail.Platform__c = 'Permission Set License';
        detail.LoginType__c = coverageStatus;
        detail.ApiType__c = 'Assignment coverage limited';
        detail.RiskLevel__c = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? 'High'
            : 'Medium';
        detail.Evidence__c = buildAssignmentCoverageEvidence(collectionResult);
        detail.Recommendation__c = getAssignmentCoverageRecommendation();
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        detailRows.add(detail);
    }

    private static void addFieldIfAvailable(
        List<String> selectedFields,
        Map<String, Schema.SObjectField> fieldMap,
        String fieldName
    ) {
        if (fieldMap.containsKey(fieldName)) {
            selectedFields.add(fieldName);
        }
    }

    private static String readString(SObject record, String fieldName) {
        Object value = record.get(fieldName);
        return value == null ? null : String.valueOf(value);
    }

    private static Decimal readDecimal(SObject record, String fieldName) {
        Object value = record.get(fieldName);
        return value == null ? null : Decimal.valueOf(String.valueOf(value));
    }

    private static Date readDate(SObject record, String fieldName) {
        Object value = record.get(fieldName);

        if (value == null) {
            return null;
        }

        if (value instanceof Date) {
            return (Date) value;
        }

        if (value instanceof Datetime) {
            return ((Datetime) value).date();
        }

        return null;
    }

    private static String firstNonBlank(
        String firstValue,
        String secondValue,
        String fallbackValue
    ) {
        if (!String.isBlank(firstValue)) {
            return firstValue;
        }

        if (!String.isBlank(secondValue)) {
            return secondValue;
        }

        return fallbackValue;
    }

    private static String buildAssetKey(LicenceRecord licenceRecord) {
        return SOURCE_OBJECT_API_NAME +
            ':' +
            String.valueOf(licenceRecord.licenceId);
    }

    private static String buildSourceKey(
        Security_Scan__c scanRecord,
        LicenceRecord licenceRecord
    ) {
        String orgId = String.isBlank(scanRecord.SourceOrgId__c)
            ? UserInfo.getOrganizationId()
            : scanRecord.SourceOrgId__c;
        return orgId +
            '|' +
            SOURCE_OBJECT_API_NAME +
            '|' +
            String.valueOf(licenceRecord.licenceId);
    }

    private static String buildSnapshotHash(LicenceRecord licenceRecord) {
        String source =
            String.valueOf(licenceRecord.licenceId) +
            '|' +
            String.valueOf(licenceRecord.licenceName) +
            '|' +
            String.valueOf(licenceRecord.developerName) +
            '|' +
            String.valueOf(licenceRecord.totalLicences) +
            '|' +
            String.valueOf(getEffectiveUsedLicences(licenceRecord)) +
            '|' +
            String.valueOf(licenceRecord.assignmentCount) +
            '|' +
            String.valueOf(licenceRecord.expiryDate) +
            '|' +
            String.valueOf(licenceRecord.status);
        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildFindingFingerprint(
        String ruleKey,
        LicenceRecord licenceRecord
    ) {
        String source =
            ruleKey +
            '|' +
            String.valueOf(licenceRecord.licenceId) +
            '|' +
            String.valueOf(licenceRecord.licenceName);
        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildLowAvailabilityFindingKey(
        LicenceRecord licenceRecord
    ) {
        return 'permission_set_licences.low_available:' +
            buildFindingFingerprint(
                    'permission_set_licences.low_available',
                    licenceRecord
                )
                .left(24);
    }

    private static String buildExpiryFindingKey(LicenceRecord licenceRecord) {
        return 'permission_set_licences.expiry:' +
            buildFindingFingerprint(
                    'permission_set_licences.expiry',
                    licenceRecord
                )
                .left(24);
    }

    private static String buildDetailKey(
        Id securityScanId,
        String metricKey,
        String detailType,
        LicenceRecord licenceRecord
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            String.valueOf(metricKey) +
            '|' +
            String.valueOf(detailType) +
            '|' +
            String.valueOf(licenceRecord.licenceId) +
            '|' +
            String.valueOf(licenceRecord.licenceName);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            metricKey +
            ':' +
            digest.left(24);
    }

    private static String buildEvidence(LicenceRecord licenceRecord) {
        String evidence =
            'PermissionSetLicence=' +
            getLicenceDisplayName(licenceRecord) +
            '; DeveloperName=' +
            getDeveloperNameDisplay(licenceRecord) +
            '; Status=' +
            getLicenceStatus(licenceRecord) +
            '; Total=' +
            formatLicenceValue(licenceRecord.totalLicences) +
            '; Used=' +
            formatLicenceValue(getEffectiveUsedLicences(licenceRecord)) +
            '; Assignments=' +
            formatAssignmentCount(licenceRecord) +
            '; Available=' +
            formatAvailableLicenceValue(licenceRecord) +
            '; Expiry=' +
            buildExpiryDisplay(licenceRecord);

        if (hasAssignmentCoverageGap(licenceRecord)) {
            evidence += '; AssignmentCoverage=Limited';
        }

        return evidence +
            '. Secrets, tokens, session identifiers and raw IP addresses are not stored.';
    }

    private static String buildDetailEvidence(
        LicenceRecord licenceRecord,
        String mappedAssetName
    ) {
        return buildEvidence(licenceRecord) +
            ' LicenceSource=' +
            SOURCE_TYPE +
            '; MappedAsset=' +
            (String.isBlank(mappedAssetName) ? 'Not mapped' : mappedAssetName) +
            '. Licence record identifiers are not stored in this detail row.';
    }

    private static String buildLicenceCountSummary(
        LicenceRecord licenceRecord
    ) {
        List<String> segments = new List<String>{
            'Total ' + formatLicenceValue(licenceRecord.totalLicences),
            'Used ' +
            formatLicenceValue(getEffectiveUsedLicences(licenceRecord)),
            'Available ' + formatAvailableLicenceValue(licenceRecord)
        };

        if (licenceRecord != null && licenceRecord.assignmentCount != null) {
            segments.add(
                'Assignments ' + String.valueOf(licenceRecord.assignmentCount)
            );
        } else if (hasAssignmentCoverageGap(licenceRecord)) {
            segments.add('Assignment coverage limited');
        }

        return String.join(segments, ' | ');
    }

    private static String getLicenceDisplayName(LicenceRecord licenceRecord) {
        return String.isBlank(licenceRecord.licenceName)
            ? 'Unknown permission set licence'
            : licenceRecord.licenceName.left(255);
    }

    private static String getDeveloperNameDisplay(LicenceRecord licenceRecord) {
        return String.isBlank(licenceRecord.developerName)
            ? 'Not exposed'
            : licenceRecord.developerName.left(255);
    }

    private static String getLicenceStatus(LicenceRecord licenceRecord) {
        if (isExpired(licenceRecord)) {
            return 'Expired';
        }

        if (String.isBlank(licenceRecord.status)) {
            return 'Unknown';
        }

        return normaliseStatus(licenceRecord.status) == 'active'
            ? 'Active'
            : 'Inactive';
    }

    private static String getSourceStatus(LicenceRecord licenceRecord) {
        String licenceStatus = getLicenceStatus(licenceRecord);

        if (licenceStatus == 'Expired') {
            return 'Inactive';
        }

        return licenceStatus;
    }

    private static String getWarningLevel(LicenceRecord licenceRecord) {
        String availabilitySeverity = getAvailabilitySeverity(licenceRecord);

        if (availabilitySeverity != null) {
            return availabilitySeverity;
        }

        if (hasAssignmentCoverageGap(licenceRecord)) {
            return 'Medium';
        }

        return isExpired(licenceRecord) || isExpiringSoon(licenceRecord)
            ? 'Medium'
            : 'Info';
    }

    private static String getRiskLevel(LicenceRecord licenceRecord) {
        String availabilitySeverity = getAvailabilitySeverity(licenceRecord);

        if (availabilitySeverity != null) {
            return availabilitySeverity;
        }

        if (hasAssignmentCoverageGap(licenceRecord)) {
            return 'Medium';
        }

        return isExpired(licenceRecord) || isExpiringSoon(licenceRecord)
            ? 'Medium'
            : 'Info';
    }

    private static String getUsageHealth(LicenceRecord licenceRecord) {
        return getRiskLevel(licenceRecord) == 'Info' ? 'Healthy' : 'Review';
    }

    private static Boolean isActive(LicenceRecord licenceRecord) {
        return getLicenceStatus(licenceRecord) == 'Active';
    }

    private static Boolean isControlled(LicenceRecord licenceRecord) {
        return licenceRecord != null &&
            licenceRecord.totalLicences != null &&
            licenceRecord.totalLicences >= 0;
    }

    private static Decimal getAvailableLicences(LicenceRecord licenceRecord) {
        Decimal totalLicences = getMeaningfulTotalLicences(licenceRecord);
        Decimal usedLicences = getEffectiveUsedLicences(licenceRecord);

        if (totalLicences == null || usedLicences == null) {
            return null;
        }

        return totalLicences - usedLicences;
    }

    private static Decimal normaliseUnlimitedToNull(Decimal value) {
        return value == null || value < 0 ? null : value;
    }

    private static String getAvailabilitySeverity(LicenceRecord licenceRecord) {
        Decimal totalLicences = getMeaningfulTotalLicences(licenceRecord);
        Decimal usedLicences = getEffectiveUsedLicences(licenceRecord);

        if (totalLicences == null || usedLicences == null) {
            return null;
        }

        Decimal remainingLicences = totalLicences - usedLicences;

        if (usedLicences > totalLicences || remainingLicences <= 0) {
            return 'High';
        }

        Decimal remainingPercent = (remainingLicences / totalLicences) * 100;

        if (
            remainingLicences <= LOW_AVAILABILITY_COUNT_THRESHOLD ||
            remainingPercent <= LOW_AVAILABILITY_PERCENT_THRESHOLD
        ) {
            return 'Medium';
        }

        return null;
    }

    private static Decimal getMeaningfulTotalLicences(
        LicenceRecord licenceRecord
    ) {
        if (
            licenceRecord == null ||
            licenceRecord.totalLicences == null ||
            licenceRecord.totalLicences <= 0
        ) {
            return null;
        }

        return licenceRecord.totalLicences;
    }

    private static Decimal getEffectiveUsedLicences(
        LicenceRecord licenceRecord
    ) {
        if (licenceRecord == null) {
            return null;
        }

        return licenceRecord.usedLicences == null
            ? licenceRecord.assignmentCount
            : licenceRecord.usedLicences;
    }

    private static Boolean isExpiringSoon(LicenceRecord licenceRecord) {
        return !isExpired(licenceRecord) &&
            licenceRecord.expiryDate != null &&
            licenceRecord.expiryDate <=
            Date.today().addDays(EXPIRY_WARNING_DAYS);
    }

    private static Boolean isExpired(LicenceRecord licenceRecord) {
        if (licenceRecord == null) {
            return false;
        }

        if (normaliseStatus(licenceRecord.status) == 'expired') {
            return true;
        }

        return licenceRecord.expiryDate != null &&
            licenceRecord.expiryDate < Date.today();
    }

    private static String buildExpiryDisplay(LicenceRecord licenceRecord) {
        return licenceRecord.expiryDate == null
            ? 'No expiry exposed'
            : String.valueOf(licenceRecord.expiryDate);
    }

    private static String formatLicenceValue(Decimal value) {
        if (value == null) {
            return 'Not exposed';
        }

        if (value < 0) {
            return 'Unlimited';
        }

        return String.valueOf(value);
    }

    private static String formatAvailableLicenceValue(
        LicenceRecord licenceRecord
    ) {
        if (
            licenceRecord == null ||
            licenceRecord.totalLicences == null ||
            getEffectiveUsedLicences(licenceRecord) == null
        ) {
            return 'Not exposed';
        }

        if (licenceRecord.totalLicences < 0) {
            return 'Unlimited';
        }

        if (licenceRecord.totalLicences <= 0) {
            return 'Not meaningful';
        }

        Decimal available = getAvailableLicences(licenceRecord);
        return available == null ? 'Not exposed' : String.valueOf(available);
    }

    private static String normaliseStatus(String status) {
        return String.isBlank(status) ? '' : status.trim().toLowerCase();
    }

    private static String formatAssignmentCount(LicenceRecord licenceRecord) {
        if (licenceRecord == null || licenceRecord.assignmentCount == null) {
            return 'Not exposed';
        }

        return String.valueOf(licenceRecord.assignmentCount);
    }

    private static Decimal getRiskScore(String severity) {
        if (severity == 'High') {
            return 80;
        }

        if (severity == 'Medium') {
            return 50;
        }

        return 10;
    }

    private static String getHigherSeverity(
        String currentSeverity,
        String candidateSeverity
    ) {
        if (candidateSeverity == 'High') {
            return 'High';
        }

        if (candidateSeverity == 'Medium' && currentSeverity != 'High') {
            return 'Medium';
        }

        return currentSeverity;
    }

    private static List<LicenceRecord> getAssignmentFallbackRecords(
        List<LicenceRecord> records
    ) {
        List<LicenceRecord> fallbackRecords = new List<LicenceRecord>();

        if (records == null) {
            return fallbackRecords;
        }

        for (LicenceRecord record : records) {
            if (record != null && record.usedLicences == null) {
                fallbackRecords.add(record);
            }
        }

        return fallbackRecords;
    }

    private static void applyTestCoverageOverrides(
        LicenceCollectionResult collectionResult
    ) {
        if (collectionResult == null) {
            return;
        }

        collectionResult.assignmentCoverageStatusOverride = testAssignmentCoverageStatusOverride;
        collectionResult.assignmentCoverageNotes = testAssignmentCoverageNotesOverride ==
            null
            ? new List<String>()
            : testAssignmentCoverageNotesOverride;

        Set<String> limitedLicenceIds = testAssignmentCoverageLimitedLicenceIds ==
            null
            ? new Set<String>()
            : testAssignmentCoverageLimitedLicenceIds;

        if (
            !String.isBlank(testAssignmentCoverageStatusOverride) &&
            limitedLicenceIds.isEmpty()
        ) {
            for (
                LicenceRecord record : getAssignmentFallbackRecords(
                    collectionResult.records
                )
            ) {
                record.assignmentCoverageLimited = true;
            }
            return;
        }

        for (LicenceRecord record : collectionResult.records) {
            if (
                record != null &&
                !String.isBlank(record.licenceId) &&
                limitedLicenceIds.contains(record.licenceId)
            ) {
                record.assignmentCoverageLimited = true;
            }
        }
    }

    private static void markAssignmentCoverageLimited(
        LicenceCollectionResult collectionResult,
        List<LicenceRecord> impactedRecords,
        String coverageNote
    ) {
        if (collectionResult == null) {
            return;
        }

        if (impactedRecords != null) {
            for (LicenceRecord record : impactedRecords) {
                if (record != null && record.usedLicences == null) {
                    record.assignmentCoverageLimited = true;
                }
            }
        }

        if (
            !String.isBlank(coverageNote) &&
            !collectionResult.assignmentCoverageNotes.contains(coverageNote)
        ) {
            collectionResult.assignmentCoverageNotes.add(coverageNote);
        }
    }

    private static Boolean hasAssignmentCoverageGap(
        LicenceRecord licenceRecord
    ) {
        return licenceRecord != null &&
            licenceRecord.assignmentCoverageLimited == true &&
            licenceRecord.usedLicences == null &&
            licenceRecord.assignmentCount == null;
    }

    private static Integer countLicencesWithAssignmentCoverageGap(
        List<LicenceRecord> licenceRecords
    ) {
        Integer count = 0;

        if (licenceRecords == null) {
            return count;
        }

        for (LicenceRecord licenceRecord : licenceRecords) {
            if (hasAssignmentCoverageGap(licenceRecord)) {
                count++;
            }
        }

        return count;
    }

    private static Boolean hasLimitedAssignmentCoverage(
        LicenceCollectionResult collectionResult
    ) {
        String coverageStatus = getAssignmentCoverageStatus(collectionResult);
        return coverageStatus == COVERAGE_STATUS_PARTIAL ||
            coverageStatus == COVERAGE_STATUS_UNAVAILABLE;
    }

    private static String getAssignmentCoverageStatus(
        LicenceCollectionResult collectionResult
    ) {
        return resolveAssignmentCoverageStatus(
            normaliseCollectionResult(collectionResult)
        );
    }

    private static String resolveAssignmentCoverageStatus(
        LicenceCollectionResult collectionResult
    ) {
        LicenceCollectionResult safeResult = collectionResult == null
            ? new LicenceCollectionResult()
            : collectionResult;

        if (
            safeResult.assignmentCoverageStatusOverride ==
            COVERAGE_STATUS_PARTIAL
        ) {
            return COVERAGE_STATUS_PARTIAL;
        }

        if (
            safeResult.assignmentCoverageStatusOverride ==
            COVERAGE_STATUS_UNAVAILABLE
        ) {
            return COVERAGE_STATUS_UNAVAILABLE;
        }

        Integer impactedCount = countLicencesWithAssignmentCoverageGap(
            safeResult.records
        );

        if (impactedCount == 0) {
            return COVERAGE_STATUS_AVAILABLE;
        }

        Integer observedUsageCount = 0;

        for (LicenceRecord licenceRecord : safeResult.records) {
            if (getEffectiveUsedLicences(licenceRecord) != null) {
                observedUsageCount++;
            }
        }

        return observedUsageCount > 0
            ? COVERAGE_STATUS_PARTIAL
            : COVERAGE_STATUS_UNAVAILABLE;
    }

    private static LicenceCollectionResult normaliseCollectionResult(
        LicenceCollectionResult collectionResult
    ) {
        LicenceCollectionResult result = collectionResult == null
            ? new LicenceCollectionResult()
            : collectionResult;

        if (result.records == null) {
            result.records = new List<LicenceRecord>();
        }

        if (result.assignmentCoverageNotes == null) {
            result.assignmentCoverageNotes = new List<String>();
        }

        if (
            result.assignmentCoverageNotes.isEmpty() &&
            countLicencesWithAssignmentCoverageGap(result.records) > 0
        ) {
            String coverageStatus = resolveAssignmentCoverageStatus(result);
            result.assignmentCoverageNotes.add(
                coverageStatus == COVERAGE_STATUS_UNAVAILABLE
                    ? 'Permission Set License assignment coverage was unavailable.'
                    : 'Permission Set License assignment coverage was partial.'
            );
        }

        return result;
    }

    private static String buildAssignmentCoverageEvidence(
        LicenceCollectionResult collectionResult
    ) {
        String coverageStatus = getAssignmentCoverageStatus(collectionResult);
        String metricNote = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? ' Low-availability zero metrics were not persisted for this incomplete assignment-coverage state.'
            : ' Observed licence availability evidence was preserved, but zero low-availability posture was not treated as clean when assignment coverage was incomplete.';
        return 'Permission Set License assignment-count coverage was ' +
            coverageStatus.toLowerCase() +
            '. CoverageStatus=' +
            coverageStatus +
            '; ImpactedLicences=' +
            String.valueOf(
                countLicencesWithAssignmentCoverageGap(collectionResult.records)
            ) +
            '. Reason=' +
            buildAssignmentCoverageReason(collectionResult) +
            metricNote +
            ' No secrets, tokens, session identifiers, raw IP addresses or licence record identifiers are stored in degraded coverage evidence.';
    }

    private static String buildAssignmentCoverageReason(
        LicenceCollectionResult collectionResult
    ) {
        return String.join(
            normaliseCollectionResult(collectionResult).assignmentCoverageNotes,
            ' '
        );
    }

    private static String getAssignmentCoverageReasonSummary(
        LicenceCollectionResult collectionResult
    ) {
        return buildAssignmentCoverageReason(collectionResult).left(255);
    }

    private static String getAssignmentCoverageRecommendation() {
        return 'Review Permission Set License assignment visibility and treat assignment-based licence usage posture as incomplete until coverage is restored.';
    }

    private static String buildAssignmentCoverageFingerprint(
        LicenceCollectionResult collectionResult
    ) {
        return EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(
                    ASSIGNMENT_COVERAGE_RULE_KEY +
                        '|' +
                        getAssignmentCoverageStatus(collectionResult) +
                        '|' +
                        buildAssignmentCoverageReason(collectionResult)
                )
            )
        );
    }

    private static String buildAssignmentCoverageDetailKey(
        Id securityScanId,
        LicenceCollectionResult collectionResult
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            ASSIGNMENT_COVERAGE_METRIC_KEY +
            '|' +
            getAssignmentCoverageStatus(collectionResult) +
            '|' +
            buildAssignmentCoverageReason(collectionResult);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            ASSIGNMENT_COVERAGE_METRIC_KEY +
            ':' +
            digest.left(24);
    }

    private static Boolean isPicklistValueAllowed(
        Schema.SObjectField fieldReference,
        String value
    ) {
        if (String.isBlank(value)) {
            return false;
        }

        Schema.DescribeFieldResult describeResult = fieldReference.getDescribe();

        for (Schema.PicklistEntry entry : describeResult.getPicklistValues()) {
            if (entry.isActive() && entry.getValue() == value) {
                return true;
            }
        }

        return false;
    }

    private static String getFirstAllowedPicklistValue(
        Schema.SObjectField fieldReference,
        List<String> preferredValues
    ) {
        Schema.DescribeFieldResult describeResult = fieldReference.getDescribe();
        Set<String> allowedValues = new Set<String>();

        for (Schema.PicklistEntry entry : describeResult.getPicklistValues()) {
            if (entry.isActive()) {
                allowedValues.add(entry.getValue());
            }
        }

        for (String preferredValue : preferredValues) {
            if (allowedValues.contains(preferredValue)) {
                return preferredValue;
            }
        }

        return null;
    }
}
