public inherited sharing class PackageLicenceScanner {
    private static final String SOURCE_TYPE = 'Package License';
    private static final String SOURCE_OBJECT_API_NAME = 'PackageLicense';
    private static final String ASSET_TYPE = 'Managed Package';
    private static final String SECTION = 'Licences';
    private static final String TRACKED_METRIC_KEY = 'package_licences.tracked_count';
    private static final String LOW_AVAILABLE_METRIC_KEY = 'package_licences.low_available_count';
    private static final String EXPIRING_SOON_METRIC_KEY = 'package_licences.expiring_soon_count';
    private static final String EXPIRED_METRIC_KEY = 'package_licences.expired_count';
    private static final Integer EXPIRY_WARNING_DAYS = 30;
    private static final Integer MAX_DETAIL_ROWS = 1000;
    private static final Decimal LOW_AVAILABILITY_COUNT_THRESHOLD = 5;
    private static final Decimal LOW_AVAILABILITY_PERCENT_THRESHOLD = 10;

    @TestVisible
    private static List<PackageLicenceRecord> testPackageLicences;

    public class PackageLicenceScannerException extends Exception {
    }

    public class PackageLicenceRecord {
        public String packageLicenseId;
        public String namespacePrefix;
        public Decimal allowedLicences;
        public Decimal usedLicences;
        public Date expiryDate;
        public String status;
    }

    public static void scan(Id securityScanId) {
        if (securityScanId == null) {
            throw new PackageLicenceScannerException(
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
        List<PackageLicenceRecord> licenceRecords = getPackageLicences();

        Map<String, PackageLicenceRecord> licenceByKey = new Map<String, PackageLicenceRecord>();

        for (PackageLicenceRecord licenceRecord : licenceRecords) {
            String key = buildAssetKey(licenceRecord);
            licenceByKey.put(key, licenceRecord);
        }

        Map<String, PackageLicenceRecord> retainedInventoryByKey = SecurityObservatoryExposurePolicy.isTopIssues(
                scanRecord.EffectiveEvidenceLevel__c
            )
            ? new Map<String, PackageLicenceRecord>()
            : licenceByKey;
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
            SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
            buildAssignmentHoldingInputs(licenceRecords, assetsByKey)
        );

        SecurityObservatoryLogger.info(
            'PackageLicenceScanner',
            securityScanId,
            scanRecord.CorrelationId__c,
            'Package Licence scanner completed. PackageLicences=' +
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
        List<PackageLicenceRecord> licenceRecords,
        Map<String, Security_Asset__c> assetsByKey
    ) {
        List<SecurityLicenceAssignmentCaptureService.HoldingInput> inputs = new List<SecurityLicenceAssignmentCaptureService.HoldingInput>();

        for (PackageLicenceRecord licenceRecord : licenceRecords) {
            Security_Asset__c assetRecord = assetsByKey.get(
                buildAssetKey(licenceRecord)
            );
            SecurityLicenceAssignmentCaptureService.HoldingInput input = new SecurityLicenceAssignmentCaptureService.HoldingInput();
            input.holdingId = licenceRecord.packageLicenseId;
            input.holdingName = getPackageDisplayName(licenceRecord);
            input.expectedCount = getEffectiveUsedLicences(licenceRecord);
            input.assetId = assetRecord == null ? null : assetRecord.Id;
            inputs.add(input);
        }

        return inputs;
    }

    private static List<PackageLicenceRecord> getPackageLicences() {
        if (Test.isRunningTest() && testPackageLicences != null) {
            return testPackageLicences;
        }

        Schema.SObjectType packageLicenseType = Schema.getGlobalDescribe()
            .get(SOURCE_OBJECT_API_NAME);
        List<PackageLicenceRecord> records = new List<PackageLicenceRecord>();

        if (packageLicenseType == null) {
            return records;
        }

        Map<String, Schema.SObjectField> fieldMap = packageLicenseType.getDescribe()
            .fields.getMap();
        List<String> selectedFields = new List<String>{ 'Id' };

        addFieldIfAvailable(selectedFields, fieldMap, 'NamespacePrefix');
        addFieldIfAvailable(selectedFields, fieldMap, 'AllowedLicenses');
        addFieldIfAvailable(selectedFields, fieldMap, 'UsedLicenses');
        addFieldIfAvailable(selectedFields, fieldMap, 'ExpirationDate');
        addFieldIfAvailable(selectedFields, fieldMap, 'Status');

        String orderField = fieldMap.containsKey('NamespacePrefix')
            ? 'NamespacePrefix'
            : 'Id';
        String queryText =
            'SELECT ' +
            String.join(selectedFields, ', ') +
            ' FROM ' +
            SOURCE_OBJECT_API_NAME +
            ' ORDER BY ' +
            orderField +
            ' LIMIT 50000';

        for (
            SObject packageRecord : Database.queryWithBinds(
                queryText,
                new Map<String, Object>(),
                AccessLevel.USER_MODE
            )
        ) {
            PackageLicenceRecord record = new PackageLicenceRecord();
            record.packageLicenseId = readString(packageRecord, 'Id');
            record.namespacePrefix = firstNonBlank(
                fieldMap.containsKey('NamespacePrefix')
                    ? readString(packageRecord, 'NamespacePrefix')
                    : null,
                null,
                'Unknown Package'
            );
            record.allowedLicences = fieldMap.containsKey('AllowedLicenses')
                ? readDecimal(packageRecord, 'AllowedLicenses')
                : null;
            record.usedLicences = fieldMap.containsKey('UsedLicenses')
                ? readDecimal(packageRecord, 'UsedLicenses')
                : null;
            record.expiryDate = fieldMap.containsKey('ExpirationDate')
                ? readDate(packageRecord, 'ExpirationDate')
                : null;
            record.status = fieldMap.containsKey('Status')
                ? readString(packageRecord, 'Status')
                : null;
            records.add(record);
        }

        return records;
    }

    private static Map<String, Security_Asset__c> upsertAssets(
        Map<String, PackageLicenceRecord> licenceByKey
    ) {
        Map<String, Security_Asset__c> existingAssetsByKey = new Map<String, Security_Asset__c>();
        Map<String, Security_Asset__c> refreshedAssetsByKey = new Map<String, Security_Asset__c>();

        if (licenceByKey.isEmpty()) {
            return refreshedAssetsByKey;
        }

        for (Security_Asset__c assetRecord : [
            SELECT
                Id,
                Name,
                AssetKey__c,
                AssetType__c,
                AssetStatus__c,
                PayType__c,
                PurchasedLicenceCount__c,
                AssignedLicenceCount__c,
                LicenceModel__c,
                UsageHealth__c
            FROM Security_Asset__c
            WHERE AssetKey__c IN :licenceByKey.keySet()
            WITH USER_MODE
        ]) {
            existingAssetsByKey.put(assetRecord.AssetKey__c, assetRecord);
        }

        List<Security_Asset__c> assetsToInsert = new List<Security_Asset__c>();
        List<Security_Asset__c> assetsToUpdate = new List<Security_Asset__c>();

        for (String assetKey : licenceByKey.keySet()) {
            PackageLicenceRecord licenceRecord = licenceByKey.get(assetKey);
            Security_Asset__c assetRecord = existingAssetsByKey.get(assetKey);

            if (assetRecord == null) {
                assetRecord = new Security_Asset__c();
                assetRecord.AssetKey__c = assetKey;
                assetsToInsert.add(assetRecord);
            } else {
                assetsToUpdate.add(assetRecord);
            }

            assetRecord.Name = getPackageDisplayName(licenceRecord).left(80);
            assetRecord.AssetType__c = ASSET_TYPE;
            assetRecord.AssetStatus__c = isActive(licenceRecord)
                ? 'Active'
                : 'Inactive';
            assetRecord.ExternalSystem__c = 'Salesforce';
            assetRecord.PayType__c = getPayType(licenceRecord);
            assetRecord.PurchasedLicenceCount__c = normaliseUnlimitedToNull(
                licenceRecord.allowedLicences
            );
            assetRecord.AssignedLicenceCount__c = getEffectiveUsedLicences(
                licenceRecord
            );

            if (
                isPicklistValueAllowed(
                    Security_Asset__c.LicenceModel__c,
                    SOURCE_TYPE
                )
            ) {
                assetRecord.LicenceModel__c = SOURCE_TYPE;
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
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                assetsToInsert.size(),
                'asset insert'
            );
            Database.insert(assetsToInsert, AccessLevel.USER_MODE);
        }

        if (!assetsToUpdate.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                assetsToUpdate.size(),
                'asset update'
            );
            Database.update(assetsToUpdate, AccessLevel.USER_MODE);
        }

        for (Security_Asset__c assetRecord : [
            SELECT Id, Name, AssetKey__c
            FROM Security_Asset__c
            WHERE AssetKey__c IN :licenceByKey.keySet()
            WITH USER_MODE
        ]) {
            refreshedAssetsByKey.put(assetRecord.AssetKey__c, assetRecord);
        }

        return refreshedAssetsByKey;
    }

    private static Integer upsertSources(
        Security_Scan__c scanRecord,
        Map<String, PackageLicenceRecord> licenceByKey,
        Map<String, Security_Asset__c> assetsByKey
    ) {
        if (licenceByKey.isEmpty()) {
            return 0;
        }

        Map<String, Security_Asset_Source__c> existingSourcesByKey = new Map<String, Security_Asset_Source__c>();
        Set<String> sourceKeys = new Set<String>();

        for (PackageLicenceRecord licenceRecord : licenceByKey.values()) {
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

        for (String assetKey : licenceByKey.keySet()) {
            PackageLicenceRecord licenceRecord = licenceByKey.get(assetKey);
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
            sourceRecord.SourceRecordId__c = licenceRecord.packageLicenseId;
            sourceRecord.SourceRecordName__c = getPackageDisplayName(
                licenceRecord
            );
            sourceRecord.SourceStatus__c = isActive(licenceRecord)
                ? 'Active'
                : 'Inactive';
            sourceRecord.NamespacePrefix__c = licenceRecord.namespacePrefix;
            sourceRecord.FirstSeenAt__c = System.now();
            sourceRecord.LastSeenAt__c = System.now();
            sourceRecord.LastChangedAt__c = System.now();
            sourceRecord.SnapshotHash__c = buildSnapshotHash(licenceRecord);
            sourceRecord.Evidence__c = buildEvidence(licenceRecord);
            sourceRecord.RetainUntil__c = Date.today().addDays(365);

            sourceRecord.LicenceSource__c = SOURCE_TYPE;
            sourceRecord.LicenceName__c = getPackageDisplayName(licenceRecord);
            sourceRecord.AllowedLicenceCount__c = normaliseUnlimitedToNull(
                licenceRecord.allowedLicences
            );
            sourceRecord.UsedLicenceCount__c = getEffectiveUsedLicences(
                licenceRecord
            );
            sourceRecord.AvailableLicenceCount__c = getAvailableLicences(
                licenceRecord
            );
            sourceRecord.LicenceExpiryDate__c = licenceRecord.expiryDate;
            sourceRecord.LicenceStatus__c = getSourceLicenceStatus(
                licenceRecord
            );
            sourceRecord.LicenceWarningLevel__c = getWarningLevel(
                licenceRecord
            );
            sourceRecord.IsPaidOrControlledLicence__c = isPaidOrControlled(
                licenceRecord
            );
        }

        if (!sourcesToInsert.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                sourcesToInsert.size(),
                'source insert'
            );
            Database.insert(sourcesToInsert, AccessLevel.USER_MODE);
        }

        if (!sourcesToUpdate.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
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
        List<PackageLicenceRecord> licenceRecords
    ) {
        Integer trackedCount = 0;
        Integer lowAvailableCount = 0;
        Integer expiringSoonCount = 0;
        Integer expiredCount = 0;
        String lowAvailabilitySeverity = 'None';

        for (PackageLicenceRecord licenceRecord : licenceRecords) {
            trackedCount++;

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

            if (isExpiryRisk(licenceRecord) && isExpiringSoon(licenceRecord)) {
                expiringSoonCount++;
            }

            if (isExpiryRisk(licenceRecord) && isExpired(licenceRecord)) {
                expiredCount++;
            }
        }

        List<Security_Metric__c> metrics = new List<Security_Metric__c>{
            buildMetric(
                securityScanId,
                scanDate,
                TRACKED_METRIC_KEY,
                'Package Licences Tracked',
                trackedCount,
                trackedCount > 0 ? 'Info' : 'None',
                70
            ),
            buildMetric(
                securityScanId,
                scanDate,
                LOW_AVAILABLE_METRIC_KEY,
                'Package Licences With Low Availability',
                lowAvailableCount,
                lowAvailableCount > 0 ? lowAvailabilitySeverity : 'None',
                71
            ),
            buildMetric(
                securityScanId,
                scanDate,
                EXPIRING_SOON_METRIC_KEY,
                'Package Licences Expiring Soon',
                expiringSoonCount,
                expiringSoonCount > 0 ? 'Medium' : 'None',
                72
            ),
            buildMetric(
                securityScanId,
                scanDate,
                EXPIRED_METRIC_KEY,
                'Package Licences Expired',
                expiredCount,
                expiredCount > 0 ? 'Medium' : 'None',
                73
            )
        };

        if (!metrics.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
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
        metricRecord.Evidence__c = 'Salesforce package licence inventory generated from safe licence metadata. Licence keys and secrets are not stored.';
        metricRecord.Recommendation__c = 'Review package licence availability, expiry and user assignment posture manually.';
        return metricRecord;
    }

    private static Integer insertDetailRows(
        Id securityScanId,
        String evidenceDetailLevel,
        List<PackageLicenceRecord> licenceRecords,
        Map<String, Security_Asset__c> assetsByKey
    ) {
        if (
            SecurityObservatoryExposurePolicy.isTopIssues(evidenceDetailLevel)
        ) {
            return 0;
        }
        List<Security_Scan_Detail__c> detailRows = new List<Security_Scan_Detail__c>();

        for (PackageLicenceRecord licenceRecord : licenceRecords) {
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
                TRACKED_METRIC_KEY,
                'Package Licence',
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
                    'Package Licence Low Availability',
                    availabilitySeverity,
                    buildLowAvailabilityFindingKey(licenceRecord)
                );
            }

            if (isExpiryRisk(licenceRecord) && isExpiringSoon(licenceRecord)) {
                addDetailRow(
                    detailRows,
                    securityScanId,
                    licenceRecord,
                    assetRecord,
                    EXPIRING_SOON_METRIC_KEY,
                    'Package Licence Expiring Soon',
                    'Medium',
                    buildExpiryFindingKey(licenceRecord)
                );
            }

            if (isExpiryRisk(licenceRecord) && isExpired(licenceRecord)) {
                addDetailRow(
                    detailRows,
                    securityScanId,
                    licenceRecord,
                    assetRecord,
                    EXPIRED_METRIC_KEY,
                    'Package Licence Expired',
                    'Medium',
                    buildExpiryFindingKey(licenceRecord)
                );
            }
        }

        if (!detailRows.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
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
        PackageLicenceRecord licenceRecord,
        Security_Asset__c assetRecord,
        String metricKey,
        String detailType,
        String riskLevel,
        String findingKey
    ) {
        if (detailRows.size() >= MAX_DETAIL_ROWS) {
            return;
        }

        String packageName = getPackageDisplayName(licenceRecord);
        String namespaceDisplay = getNamespaceDisplay(licenceRecord);
        String mappedAssetName = assetRecord == null ? null : assetRecord.Name;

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
        detail.SubjectName__c = packageName;
        detail.SubjectUsername__c = namespaceDisplay;
        detail.SourceObjectApiName__c = SOURCE_OBJECT_API_NAME;
        detail.SourceRecordId__c = licenceRecord.packageLicenseId;
        detail.SourceRecordName__c = packageName;
        detail.Status__c = getLicenceStatusDisplay(licenceRecord);
        detail.LastObservedAt__c = System.now();
        detail.Count__c = getAvailableLicences(licenceRecord);
        detail.Application__c = buildLicenceCountSummary(licenceRecord);
        detail.Platform__c = buildExpiryDisplay(licenceRecord);
        detail.LoginType__c = mappedAssetName;
        detail.ApiType__c = SOURCE_TYPE;
        detail.RiskLevel__c = riskLevel;
        detail.Evidence__c = buildDetailEvidence(
            licenceRecord,
            mappedAssetName
        );
        detail.Recommendation__c = 'Review package licence availability, expiry and assignments manually. No licence changes are performed by this scanner.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);

        detailRows.add(detail);
    }

    private static Integer insertFindings(
        Id securityScanId,
        Date scanDate,
        List<PackageLicenceRecord> licenceRecords,
        Map<String, Security_Asset__c> assetsByKey
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();

        for (PackageLicenceRecord licenceRecord : licenceRecords) {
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
                            'package_licences.low_available',
                            licenceRecord
                        ),
                        'Package licence low availability: ' +
                        getPackageDisplayName(licenceRecord),
                        'Review package licence allocation, reclaim unused assignments, or plan renewal/purchase before availability blocks users.',
                        availabilitySeverity
                    )
                );
            }

            if (
                isExpiryRisk(licenceRecord) &&
                (isExpired(licenceRecord) || isExpiringSoon(licenceRecord))
            ) {
                findings.add(
                    buildFinding(
                        securityScanId,
                        scanDate,
                        licenceRecord,
                        assetsByKey.get(buildAssetKey(licenceRecord)),
                        buildExpiryFindingKey(licenceRecord),
                        buildFindingFingerprint(
                            'package_licences.expiry',
                            licenceRecord
                        ),
                        (isExpired(licenceRecord)
                            ? 'Package licence expired: '
                            : 'Package licence expiring soon: ') +
                        getPackageDisplayName(licenceRecord),
                        'Review package licence renewal or replacement manually before access is affected.',
                        'Medium'
                    )
                );
            }

            SecurityObservatoryExposurePolicy.trimTopIssuesFindingCandidates(
                findings
            );
        }

        findings = SecurityObservatoryExposurePolicy.retainHighestPriorityFindings(
            findings
        );
        if (!findings.isEmpty()) {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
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
        PackageLicenceRecord licenceRecord,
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
            new List<String>{ 'Other', 'Integration', 'User' }
        );
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = getRiskScore(severity);
        finding.Evidence__c = buildEvidence(licenceRecord);
        finding.Recommendation__c = recommendation;
        finding.SourceObjectApiName__c = SOURCE_OBJECT_API_NAME;
        finding.SourceRecordName__c = getPackageDisplayName(licenceRecord);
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

    private static String buildAssetKey(PackageLicenceRecord licenceRecord) {
        return SOURCE_OBJECT_API_NAME +
            ':' +
            String.valueOf(licenceRecord.packageLicenseId);
    }

    private static String buildSourceKey(
        Security_Scan__c scanRecord,
        PackageLicenceRecord licenceRecord
    ) {
        String orgId = String.isBlank(scanRecord.SourceOrgId__c)
            ? UserInfo.getOrganizationId()
            : scanRecord.SourceOrgId__c;
        return orgId +
            '|' +
            SOURCE_OBJECT_API_NAME +
            '|' +
            String.valueOf(licenceRecord.packageLicenseId);
    }

    private static String buildSnapshotHash(
        PackageLicenceRecord licenceRecord
    ) {
        String source =
            String.valueOf(licenceRecord.packageLicenseId) +
            '|' +
            String.valueOf(licenceRecord.namespacePrefix) +
            '|' +
            String.valueOf(licenceRecord.allowedLicences) +
            '|' +
            String.valueOf(licenceRecord.usedLicences) +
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
        PackageLicenceRecord licenceRecord
    ) {
        String source =
            ruleKey +
            '|' +
            String.valueOf(licenceRecord.packageLicenseId) +
            '|' +
            String.valueOf(licenceRecord.namespacePrefix);

        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildLowAvailabilityFindingKey(
        PackageLicenceRecord licenceRecord
    ) {
        return 'package_licences.low_available:' +
            buildFindingFingerprint(
                    'package_licences.low_available',
                    licenceRecord
                )
                .left(24);
    }

    private static String buildExpiryFindingKey(
        PackageLicenceRecord licenceRecord
    ) {
        return 'package_licences.expiry:' +
            buildFindingFingerprint('package_licences.expiry', licenceRecord)
                .left(24);
    }

    private static String buildDetailKey(
        Id securityScanId,
        String metricKey,
        String detailType,
        PackageLicenceRecord licenceRecord
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            String.valueOf(metricKey) +
            '|' +
            String.valueOf(detailType) +
            '|' +
            String.valueOf(licenceRecord.packageLicenseId) +
            '|' +
            String.valueOf(licenceRecord.namespacePrefix);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            metricKey +
            ':' +
            digest.left(24);
    }

    private static String buildEvidence(PackageLicenceRecord licenceRecord) {
        return 'Package=' +
            getPackageDisplayName(licenceRecord) +
            '; Namespace=' +
            getNamespaceDisplay(licenceRecord) +
            '; Status=' +
            getLicenceStatusDisplay(licenceRecord) +
            '; Allowed=' +
            formatLicenceValue(licenceRecord.allowedLicences) +
            '; Used=' +
            formatLicenceValue(getEffectiveUsedLicences(licenceRecord)) +
            '; Available=' +
            formatAvailableLicenceValue(licenceRecord) +
            '; Expiry=' +
            buildExpiryDisplay(licenceRecord) +
            '. Secrets, tokens, session identifiers, auth headers, private keys and raw IP addresses are not stored.';
    }

    private static String buildDetailEvidence(
        PackageLicenceRecord licenceRecord,
        String mappedAssetName
    ) {
        return buildEvidence(licenceRecord) +
            '; LicenceSource=' +
            SOURCE_TYPE +
            '; MappedAsset=' +
            (String.isBlank(mappedAssetName) ? 'Not mapped' : mappedAssetName) +
            '. Package licence identifiers are not stored in this detail row.';
    }

    private static String buildLicenceCountSummary(
        PackageLicenceRecord licenceRecord
    ) {
        return 'Allowed ' +
            formatLicenceValue(licenceRecord.allowedLicences) +
            ' | Used ' +
            formatLicenceValue(getEffectiveUsedLicences(licenceRecord)) +
            ' | Available ' +
            formatAvailableLicenceValue(licenceRecord);
    }

    private static String buildExpiryDisplay(
        PackageLicenceRecord licenceRecord
    ) {
        return licenceRecord.expiryDate == null
            ? 'No expiry exposed'
            : String.valueOf(licenceRecord.expiryDate);
    }

    private static String getPackageDisplayName(
        PackageLicenceRecord licenceRecord
    ) {
        return String.isBlank(licenceRecord.namespacePrefix)
            ? 'Unknown package'
            : licenceRecord.namespacePrefix.left(255);
    }

    private static String getNamespaceDisplay(
        PackageLicenceRecord licenceRecord
    ) {
        return String.isBlank(licenceRecord.namespacePrefix)
            ? 'Not exposed'
            : licenceRecord.namespacePrefix.left(255);
    }

    private static String getLicenceStatusDisplay(
        PackageLicenceRecord licenceRecord
    ) {
        if (isExpired(licenceRecord)) {
            return 'Expired';
        }

        if (String.isBlank(licenceRecord.status)) {
            return 'Unknown';
        }

        return licenceRecord.status.left(255);
    }

    private static String getSourceLicenceStatus(
        PackageLicenceRecord licenceRecord
    ) {
        if (isExpired(licenceRecord)) {
            return 'Expired';
        }

        if (String.isBlank(licenceRecord.status)) {
            return 'Unknown';
        }

        return isActive(licenceRecord) ? 'Active' : 'Inactive';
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
        PackageLicenceRecord licenceRecord
    ) {
        if (
            licenceRecord == null ||
            licenceRecord.allowedLicences == null ||
            getEffectiveUsedLicences(licenceRecord) == null
        ) {
            return 'Not exposed';
        }

        if (licenceRecord.allowedLicences < 0) {
            return 'Unlimited';
        }

        if (licenceRecord.allowedLicences <= 0) {
            return 'Not meaningful';
        }

        Decimal available = getAvailableLicences(licenceRecord);
        return available == null ? 'Not exposed' : String.valueOf(available);
    }

    private static Boolean isActive(PackageLicenceRecord licenceRecord) {
        if (licenceRecord == null) {
            return false;
        }

        String normalisedStatus = normaliseStatus(licenceRecord.status);

        if (normalisedStatus == 'active' || normalisedStatus == 'free') {
            return true;
        }

        if (
            normalisedStatus == 'inactive' ||
            normalisedStatus == 'expired' ||
            normalisedStatus == 'suspended'
        ) {
            return false;
        }

        return !isExpired(licenceRecord);
    }

    private static Boolean isPaidOrControlled(
        PackageLicenceRecord licenceRecord
    ) {
        if (licenceRecord == null) {
            return false;
        }

        return !isFree(licenceRecord) &&
            licenceRecord.allowedLicences != null &&
            licenceRecord.allowedLicences >= 0;
    }

    private static Decimal getAvailableLicences(
        PackageLicenceRecord licenceRecord
    ) {
        Decimal allowedLicences = getMeaningfulTotalLicences(licenceRecord);
        Decimal usedLicences = getEffectiveUsedLicences(licenceRecord);

        if (allowedLicences == null || usedLicences == null) {
            return null;
        }

        return allowedLicences - usedLicences;
    }

    private static Decimal normaliseUnlimitedToNull(Decimal value) {
        return value == null || value < 0 ? null : value;
    }

    private static String getWarningLevel(PackageLicenceRecord licenceRecord) {
        String availabilitySeverity = getAvailabilitySeverity(licenceRecord);

        if (availabilitySeverity != null) {
            return availabilitySeverity;
        }

        return isExpiryRisk(licenceRecord) &&
            (isExpired(licenceRecord) || isExpiringSoon(licenceRecord))
            ? 'Medium'
            : 'Info';
    }

    private static String getUsageHealth(PackageLicenceRecord licenceRecord) {
        return getRiskLevel(licenceRecord) == 'Info' ? 'Healthy' : 'Review';
    }

    private static String getAvailabilitySeverity(
        PackageLicenceRecord licenceRecord
    ) {
        Decimal allowedLicences = getMeaningfulTotalLicences(licenceRecord);
        Decimal usedLicences = getEffectiveUsedLicences(licenceRecord);

        if (allowedLicences == null || usedLicences == null) {
            return null;
        }

        Decimal remainingLicences = allowedLicences - usedLicences;

        if (usedLicences > allowedLicences || remainingLicences <= 0) {
            return 'High';
        }

        Decimal remainingPercent = (remainingLicences / allowedLicences) * 100;

        if (
            remainingLicences <= LOW_AVAILABILITY_COUNT_THRESHOLD ||
            remainingPercent <= LOW_AVAILABILITY_PERCENT_THRESHOLD
        ) {
            return 'Medium';
        }

        return null;
    }

    private static String getRiskLevel(PackageLicenceRecord licenceRecord) {
        String availabilitySeverity = getAvailabilitySeverity(licenceRecord);

        if (availabilitySeverity != null) {
            return availabilitySeverity;
        }

        if (
            isExpiryRisk(licenceRecord) &&
            (isExpired(licenceRecord) || isExpiringSoon(licenceRecord))
        ) {
            return 'Medium';
        }

        return 'Info';
    }

    private static Boolean isExpiringSoon(PackageLicenceRecord licenceRecord) {
        if (!isPaidOrControlled(licenceRecord)) {
            return false;
        }

        if (isExpired(licenceRecord)) {
            return false;
        }

        return licenceRecord.expiryDate != null &&
            licenceRecord.expiryDate <=
            Date.today().addDays(EXPIRY_WARNING_DAYS);
    }

    private static Boolean isExpired(PackageLicenceRecord licenceRecord) {
        if (licenceRecord == null) {
            return false;
        }

        if (normaliseStatus(licenceRecord.status) == 'expired') {
            return true;
        }

        return licenceRecord.expiryDate != null &&
            licenceRecord.expiryDate < Date.today();
    }

    private static Boolean isFree(PackageLicenceRecord licenceRecord) {
        return licenceRecord != null &&
            normaliseStatus(licenceRecord.status) == 'free';
    }

    private static String normaliseStatus(String status) {
        return String.isBlank(status) ? '' : status.trim().toLowerCase();
    }

    private static Decimal getRiskScore(String warningLevel) {
        if (warningLevel == 'High') {
            return 80;
        }

        if (warningLevel == 'Medium') {
            return 50;
        }

        return 10;
    }

    private static Decimal getMeaningfulTotalLicences(
        PackageLicenceRecord licenceRecord
    ) {
        if (
            licenceRecord == null ||
            licenceRecord.allowedLicences == null ||
            licenceRecord.allowedLicences <= 0
        ) {
            return null;
        }

        return licenceRecord.allowedLicences;
    }

    private static Decimal getEffectiveUsedLicences(
        PackageLicenceRecord licenceRecord
    ) {
        return licenceRecord == null ? null : licenceRecord.usedLicences;
    }

    private static String getPayType(PackageLicenceRecord licenceRecord) {
        if (isFree(licenceRecord)) {
            return 'Free';
        }

        return isPaidOrControlled(licenceRecord) ? 'Paid' : 'Unknown';
    }

    private static Boolean isExpiryRisk(PackageLicenceRecord licenceRecord) {
        return isPaidOrControlled(licenceRecord);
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
        if (preferredValues == null || preferredValues.isEmpty()) {
            return null;
        }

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
