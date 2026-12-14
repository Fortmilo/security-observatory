public inherited sharing class SalesforceUserLicenceScanner {
    private static final String SECTION = 'Licences';
    private static final String SOURCE_TYPE = 'Salesforce User License';
    private static final String SOURCE_OBJECT_API_NAME = 'UserLicense';
    private static final String ASSET_TYPE = 'Other';
    private static final String TOTAL_METRIC_KEY = 'salesforce_user_licences.total_count';
    private static final String LOW_AVAILABLE_METRIC_KEY = 'salesforce_user_licences.low_available_count';
    private static final Integer MAX_DETAIL_ROWS = 1000;
    private static final Decimal LOW_AVAILABILITY_COUNT_THRESHOLD = 5;
    private static final Decimal LOW_AVAILABILITY_PERCENT_THRESHOLD = 10;

    @TestVisible
    private static List<LicenceRecord> testLicenceRecords;

    public class SalesforceUserLicenceScannerException extends Exception {
    }

    public class LicenceRecord {
        public String licenceId;
        public String licenceName;
        public Decimal totalLicences;
        public Decimal usedLicences;
        public String status;
    }

    public static void scan(Id securityScanId) {
        if (securityScanId == null) {
            throw new SalesforceUserLicenceScannerException(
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
        List<LicenceRecord> licenceRecords = getLicenceRecords();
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
            licenceRecords
        );
        Integer findingsInserted = insertFindings(
            scanRecord.Id,
            scanDate,
            licenceRecords,
            assetsByKey
        );
        Integer detailRowsInserted = insertDetailRows(
            scanRecord.Id,
            scanRecord.EffectiveEvidenceLevel__c,
            licenceRecords,
            assetsByKey
        );
        SecurityLicenceAssignmentCaptureService.CaptureOutcome assignmentOutcome = SecurityLicenceAssignmentCaptureService.capture(
            scanRecord,
            SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER,
            buildAssignmentHoldingInputs(licenceRecords, assetsByKey)
        );

        SecurityObservatoryLogger.info(
            'SalesforceUserLicenceScanner',
            securityScanId,
            scanRecord.CorrelationId__c,
            'Salesforce User Licence scanner completed. UserLicences=' +
                licenceRecords.size() +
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

    private static List<LicenceRecord> getLicenceRecords() {
        if (Test.isRunningTest() && testLicenceRecords != null) {
            return testLicenceRecords;
        }

        Map<String, Schema.SObjectField> fieldMap = Schema.SObjectType.UserLicense.fields.getMap();
        List<String> selectedFields = new List<String>{ 'Id' };

        addFieldIfAvailable(selectedFields, fieldMap, 'Name');
        addFieldIfAvailable(selectedFields, fieldMap, 'TotalLicenses');
        addFieldIfAvailable(selectedFields, fieldMap, 'UsedLicenses');
        addFieldIfAvailable(selectedFields, fieldMap, 'Status');

        String orderField = fieldMap.containsKey('Name') ? 'Name' : 'Id';
        String queryText =
            'SELECT ' +
            String.join(selectedFields, ', ') +
            ' FROM UserLicense ORDER BY ' +
            orderField +
            ' LIMIT 50000';

        List<LicenceRecord> records = new List<LicenceRecord>();

        for (
            SObject licenceSObject : Database.queryWithBinds(
                queryText,
                new Map<String, Object>(),
                AccessLevel.USER_MODE
            )
        ) {
            LicenceRecord record = new LicenceRecord();
            record.licenceId = readString(licenceSObject, 'Id');
            record.licenceName = fieldMap.containsKey('Name')
                ? firstNonBlank(
                      readString(licenceSObject, 'Name'),
                      null,
                      'Unknown Salesforce user licence'
                  )
                : 'Unknown Salesforce user licence';
            record.totalLicences = fieldMap.containsKey('TotalLicenses')
                ? readDecimal(licenceSObject, 'TotalLicenses')
                : null;
            record.usedLicences = fieldMap.containsKey('UsedLicenses')
                ? readDecimal(licenceSObject, 'UsedLicenses')
                : null;
            record.status = fieldMap.containsKey('Status')
                ? readString(licenceSObject, 'Status')
                : null;
            records.add(record);
        }

        return records;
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
            assetRecord.AssetStatus__c = getAssetStatus(licenceRecord);
            assetRecord.ExternalSystem__c = 'Salesforce';
            assetRecord.PayType__c = isControlled(licenceRecord)
                ? 'Paid'
                : 'Unknown';
            assetRecord.PurchasedLicenceCount__c = normaliseUnlimitedToNull(
                licenceRecord.totalLicences
            );
            assetRecord.AssignedLicenceCount__c = licenceRecord.usedLicences;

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
                SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER,
                assetsToInsert.size(),
                'asset insert'
            );
            Database.insert(assetsToInsert, AccessLevel.USER_MODE);
        }

        if (!assetsToUpdate.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER,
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
            sourceRecord.SourceStatus__c = getAssetStatus(licenceRecord);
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
            sourceRecord.UsedLicenceCount__c = licenceRecord.usedLicences;
            sourceRecord.AvailableLicenceCount__c = getAvailableLicences(
                licenceRecord
            );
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
                SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER,
                sourcesToInsert.size(),
                'source insert'
            );
            Database.insert(sourcesToInsert, AccessLevel.USER_MODE);
        }

        if (!sourcesToUpdate.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER,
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
        List<LicenceRecord> licenceRecords
    ) {
        Integer lowAvailableCount = 0;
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
        }

        List<Security_Metric__c> metrics = new List<Security_Metric__c>{
            buildMetric(
                securityScanId,
                scanDate,
                TOTAL_METRIC_KEY,
                'Salesforce User Licences',
                licenceRecords.size(),
                licenceRecords.isEmpty() ? 'None' : 'Info',
                90
            ),
            buildMetric(
                securityScanId,
                scanDate,
                LOW_AVAILABLE_METRIC_KEY,
                'Salesforce User Licences With Low Availability',
                lowAvailableCount,
                lowAvailableCount > 0 ? lowAvailabilitySeverity : 'None',
                91
            )
        };

        if (!metrics.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER,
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
        metricRecord.Evidence__c = 'Salesforce user licence inventory generated from safe licence metadata. Licence keys and secrets are not stored.';
        metricRecord.Recommendation__c = 'Review Salesforce user licence availability manually.';
        return metricRecord;
    }

    private static Integer insertDetailRows(
        Id securityScanId,
        String evidenceDetailLevel,
        List<LicenceRecord> licenceRecords,
        Map<String, Security_Asset__c> assetsByKey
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
                'Salesforce User Licence',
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
                    'Salesforce User Licence Low Availability',
                    availabilitySeverity,
                    buildLowAvailabilityFindingKey(licenceRecord)
                );
            }
        }

        if (!detailRows.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER,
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
        detail.SourceObjectApiName__c = SOURCE_OBJECT_API_NAME;
        detail.SourceRecordId__c = licenceRecord.licenceId;
        detail.SourceRecordName__c = getLicenceDisplayName(licenceRecord);
        detail.Status__c = getLicenceStatus(licenceRecord);
        detail.LastObservedAt__c = System.now();
        detail.Count__c = getAvailableLicences(licenceRecord);
        detail.Application__c = buildLicenceCountSummary(licenceRecord);
        detail.Platform__c = 'No expiry exposed';
        detail.LoginType__c = assetRecord == null ? null : assetRecord.Name;
        detail.ApiType__c = SOURCE_TYPE;
        detail.RiskLevel__c = riskLevel;
        detail.Evidence__c = buildDetailEvidence(
            licenceRecord,
            assetRecord == null ? null : assetRecord.Name
        );
        detail.Recommendation__c = 'Review Salesforce user licence availability and assignments manually. No licence changes are performed by this scanner.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        detailRows.add(detail);
    }

    private static Integer insertFindings(
        Id securityScanId,
        Date scanDate,
        List<LicenceRecord> licenceRecords,
        Map<String, Security_Asset__c> assetsByKey
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();

        for (LicenceRecord licenceRecord : licenceRecords) {
            String availabilitySeverity = getAvailabilitySeverity(
                licenceRecord
            );

            if (availabilitySeverity == null) {
                continue;
            }

            findings.add(
                buildFinding(
                    securityScanId,
                    scanDate,
                    licenceRecord,
                    assetsByKey.get(buildAssetKey(licenceRecord)),
                    availabilitySeverity
                )
            );
            SecurityObservatoryExposurePolicy.trimTopIssuesFindingCandidates(
                findings
            );
        }

        findings = SecurityObservatoryExposurePolicy.retainHighestPriorityFindings(
            findings
        );
        if (!findings.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER,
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
        finding.FindingKey__c = buildLowAvailabilityFindingKey(licenceRecord);
        finding.FindingFingerprint__c = buildFindingFingerprint(
            'salesforce_user_licences.low_available',
            licenceRecord
        );
        finding.Title__c =
            'Salesforce user licence low availability: ' +
            getLicenceDisplayName(licenceRecord);
        finding.Category__c = getFirstAllowedPicklistValue(
            Security_Finding__c.Category__c,
            new List<String>{ 'User', 'Other' }
        );
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = getRiskScore(severity);
        finding.Evidence__c = buildEvidence(licenceRecord);
        finding.Recommendation__c = 'Review Salesforce user licence allocation and reclaim unused assignments manually where appropriate.';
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
            String.valueOf(licenceRecord.totalLicences) +
            '|' +
            String.valueOf(licenceRecord.usedLicences) +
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
        return 'salesforce_user_licences.low_available:' +
            buildFindingFingerprint(
                    'salesforce_user_licences.low_available',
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
        return 'SalesforceUserLicence=' +
            getLicenceDisplayName(licenceRecord) +
            '; Status=' +
            getLicenceStatus(licenceRecord) +
            '; Total=' +
            formatLicenceValue(licenceRecord.totalLicences) +
            '; Used=' +
            formatLicenceValue(getEffectiveUsedLicences(licenceRecord)) +
            '; Available=' +
            formatAvailableLicenceValue(licenceRecord) +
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
        return 'Total ' +
            formatLicenceValue(licenceRecord.totalLicences) +
            ' | Used ' +
            formatLicenceValue(getEffectiveUsedLicences(licenceRecord)) +
            ' | Available ' +
            formatAvailableLicenceValue(licenceRecord);
    }

    private static String getLicenceDisplayName(LicenceRecord licenceRecord) {
        return String.isBlank(licenceRecord.licenceName)
            ? 'Unknown Salesforce user licence'
            : licenceRecord.licenceName.left(255);
    }

    private static String getLicenceStatus(LicenceRecord licenceRecord) {
        if (String.isBlank(licenceRecord.status)) {
            return 'Unknown';
        }

        return normaliseStatus(licenceRecord.status) == 'active'
            ? 'Active'
            : 'Inactive';
    }

    private static String getAssetStatus(LicenceRecord licenceRecord) {
        return getLicenceStatus(licenceRecord);
    }

    private static String getWarningLevel(LicenceRecord licenceRecord) {
        String availabilitySeverity = getAvailabilitySeverity(licenceRecord);
        return availabilitySeverity == null ? 'Info' : availabilitySeverity;
    }

    private static String getRiskLevel(LicenceRecord licenceRecord) {
        String availabilitySeverity = getAvailabilitySeverity(licenceRecord);
        return availabilitySeverity == null ? 'Info' : availabilitySeverity;
    }

    private static String getUsageHealth(LicenceRecord licenceRecord) {
        return getAvailabilitySeverity(licenceRecord) == null
            ? 'Healthy'
            : 'Review';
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
        return licenceRecord == null ? null : licenceRecord.usedLicences;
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
