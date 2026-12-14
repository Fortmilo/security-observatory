public inherited sharing class ConnectedAppScanner {
    private static final String ASSET_TYPE = 'Connected App';
    private static final String SOURCE_OBJECT_API_NAME = 'ConnectedApplication';
    private static final String SOURCE_TYPE = 'Connected App';
    private static final String OAUTH_CLIENT_ASSET_TYPE = 'OAuth Client';
    private static final String OAUTH_TOKEN_SOURCE_TYPE = 'OAuth Token';
    private static final String OAUTH_TOKEN_SOURCE_OBJECT = 'OAuthToken';
    private static final String SOURCE_COVERAGE_GAP_METRIC_KEY = 'connected_apps.source_coverage_gap';
    private static final String SOURCE_QUERY_UNAVAILABLE_REASON = 'source_query_unavailable';
    private static final String CAPACITY_TRUNCATED_REASON = 'capacity_truncated';
    private static final String SOURCE_UNAVAILABLE_EVIDENCE = 'The Connected Application source was unavailable for this scan, so no Connected App count was observed. External Client Apps remain outside this scanner.';
    private static final String SOURCE_UNAVAILABLE_RECOMMENDATION = 'Check Connected Application source access and configuration, rerun the scan, and review OAuth usage and External Client Apps separately as applicable.';
    private static final String CAPACITY_TRUNCATED_RECOMMENDATION = 'Free Salesforce data storage or select a lower evidence level before retrying, then rerun the scan to obtain complete Connected Application evidence.';
    private static final String INVENTORY_STATUS_AVAILABLE = 'Available';
    private static final String INVENTORY_STATUS_UNAVAILABLE = 'Unavailable';
    private static final String INVENTORY_STATUS_CAPACITY_TRUNCATED = 'CapacityTruncated';
    private static final String DELTA_STATUS_NEW = 'New';
    private static final String DELTA_STATUS_CHANGED = 'Changed';
    private static final String DELTA_STATUS_UNCHANGED = 'Unchanged';
    private static final String DELTA_STATUS_REMOVED = 'Removed';
    private static final Integer MAX_HISTORICAL_SNAPSHOT_ROWS = 50000;
    private static final Integer FIXED_POST_INVENTORY_DML_ROWS = 2;

    @TestVisible
    private static List<SecurityScanResult.AssetRecord> testAssetRecords;

    @TestVisible
    private static String testInventoryFailureMessage;

    public class ConnectedAppScannerException extends Exception {
    }

    private class ConnectedAppInventoryResult {
        public List<SecurityScanResult.AssetRecord> assets = new List<SecurityScanResult.AssetRecord>();
        public Boolean inventoryAvailable = true;
        public Boolean inventoryComplete = true;
        public Integer retentionLimit;
        public Integer discoveredCountLowerBound;
        public String metricSeverity = 'None';
        public String metricEvidence = 'Connected App inventory returned by the ConnectedApplication scanner source. External Client Apps are not included in this scanner.';
        public String metricRecommendation = 'Review new, changed and unused connected apps during the security review. Review External Client Apps separately because this scanner does not inventory them.';
    }

    private class RemovalCandidateResult {
        Map<String, Security_Asset__c> assetsByKey = new Map<String, Security_Asset__c>();
        Boolean complete = true;
    }

    private class PreviousSnapshotResult {
        Map<String, Security_Asset_Snapshot__c> snapshotsByKey = new Map<String, Security_Asset_Snapshot__c>();
        Boolean complete = true;
    }

    private class OAuthReconciliationRows {
        List<Security_Asset_Source__c> sourceRows = new List<Security_Asset_Source__c>();
        List<Security_Asset_Usage__c> usageRows = new List<Security_Asset_Usage__c>();
        List<Security_Finding__c> findingRows = new List<Security_Finding__c>();
        Boolean complete = true;
    }

    public static void scan(Id securityScanId) {
        scan(securityScanId, 0);
    }

    public static void scan(
        Id securityScanId,
        Integer connectedAppRetentionLimit
    ) {
        if (securityScanId == null) {
            throw new ConnectedAppScannerException(
                'Security Scan Id is required.'
            );
        }

        Security_Scan__c scanRecord = [
            SELECT
                Id,
                ScanDate__c,
                CorrelationId__c,
                RetainUntil__c,
                Source_Org__c,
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
        scanRecord.Source_Org__c = scanRecord.Source_Org__c == null
            ? SecuritySourceOrgService.getOrCreateLocalSourceOrg()
            : scanRecord.Source_Org__c;
        Integer retentionLimit = sanitiseRetentionLimit(
            connectedAppRetentionLimit
        );

        ConnectedAppInventoryResult inventoryResult = getConnectedAppInventoryResult(
            securityScanId,
            scanRecord.CorrelationId__c,
            retentionLimit
        );
        List<SecurityScanResult.AssetRecord> currentAssets = inventoryResult.assets;
        Map<String, SecurityScanResult.AssetRecord> currentByKey = new Map<String, SecurityScanResult.AssetRecord>();
        for (SecurityScanResult.AssetRecord assetRecord : currentAssets) {
            currentByKey.put(assetRecord.assetKey, assetRecord);
        }

        Map<String, Security_Asset__c> existingAssetsByKey = new Map<String, Security_Asset__c>();
        Map<String, Security_Asset_Snapshot__c> previousSnapshotsByKey = new Map<String, Security_Asset_Snapshot__c>();
        Integer sourceRowsUpserted = 0;
        Integer snapshotsInserted = 0;
        Integer oauthShellsReconciled = 0;

        if (inventoryResult.inventoryAvailable) {
            existingAssetsByKey = getExistingConnectedAssets(
                currentByKey.keySet()
            );
            RemovalCandidateResult removalResult = new RemovalCandidateResult();
            if (inventoryResult.inventoryComplete) {
                removalResult = getRemovalCandidates(
                    currentByKey.keySet(),
                    calculateRemovalCandidateLimit(
                        retentionLimit,
                        currentAssets.size()
                    )
                );
                if (removalResult.complete != true) {
                    configureCapacityTruncated(inventoryResult, null);
                    removalResult.assetsByKey.clear();
                }
            }

            Set<String> historicalKeys = new Set<String>();
            historicalKeys.addAll(currentByKey.keySet());
            historicalKeys.addAll(removalResult.assetsByKey.keySet());
            PreviousSnapshotResult previousResult = getPreviousSnapshots(
                securityScanId,
                scanRecord.Source_Org__c,
                historicalKeys,
                currentAssets.size()
            );
            previousSnapshotsByKey = previousResult.snapshotsByKey;
            if (
                inventoryResult.inventoryComplete &&
                (previousResult.complete != true ||
                !hasCompleteRemovalHistory(
                    removalResult.assetsByKey,
                    previousSnapshotsByKey
                ))
            ) {
                configureCapacityTruncated(inventoryResult, null);
                removalResult.assetsByKey.clear();
            }

            upsertCurrentAssets(
                currentAssets,
                existingAssetsByKey,
                previousSnapshotsByKey
            );
            if (inventoryResult.inventoryComplete) {
                markRemovedAssets(removalResult.assetsByKey);
            }

            Map<String, Security_Asset__c> refreshedAssetsByKey = getExistingConnectedAssets(
                currentByKey.keySet()
            );
            Map<String, Security_Asset__c> snapshotAssetsByKey = new Map<String, Security_Asset__c>();
            snapshotAssetsByKey.putAll(refreshedAssetsByKey);
            snapshotAssetsByKey.putAll(removalResult.assetsByKey);

            sourceRowsUpserted = upsertCurrentAssetSources(
                scanRecord,
                currentAssets,
                refreshedAssetsByKey
            );

            snapshotsInserted = insertSnapshots(
                securityScanId,
                scanDate,
                currentAssets,
                snapshotAssetsByKey,
                previousSnapshotsByKey,
                inventoryResult.inventoryComplete
                    ? removalResult.assetsByKey
                    : new Map<String, Security_Asset__c>()
            );
            if (inventoryResult.inventoryComplete) {
                oauthShellsReconciled = reconcileOAuthObservedShells(
                    currentAssets,
                    refreshedAssetsByKey,
                    inventoryResult.inventoryComplete ? 1 : 2
                );
            }
        }

        insertMetric(securityScanId, scanDate, inventoryResult);
        if (
            !inventoryResult.inventoryAvailable ||
            !inventoryResult.inventoryComplete
        ) {
            insertSourceCoverageDetail(
                scanRecord,
                scanRecord.Source_Org__c,
                inventoryResult
            );
        }

        SecurityObservatoryLogger.info(
            'ConnectedAppScanner',
            securityScanId,
            scanRecord.CorrelationId__c,
            'Connected App scanner completed. CurrentAssets=' +
                currentAssets.size() +
                '; InventoryStatus=' +
                getInventoryStatus(inventoryResult) +
                '; RetentionLimit=' +
                retentionLimit +
                '; ExistingAssetsBeforeScan=' +
                existingAssetsByKey.size() +
                '; PreviousSnapshots=' +
                previousSnapshotsByKey.size() +
                '; SourceRowsUpserted=' +
                sourceRowsUpserted +
                '; OAuthShellsReconciled=' +
                oauthShellsReconciled +
                '; SnapshotsInserted=' +
                snapshotsInserted
        );
    }

    private static ConnectedAppInventoryResult getConnectedAppInventoryResult(
        Id securityScanId,
        String correlationId,
        Integer retentionLimit
    ) {
        ConnectedAppInventoryResult result = new ConnectedAppInventoryResult();
        result.retentionLimit = retentionLimit;

        if (retentionLimit == 0) {
            configureCapacityTruncated(result, null);
            return result;
        }

        try {
            List<SecurityScanResult.AssetRecord> acquiredAssets = getConnectedAppAssets(
                retentionLimit + 1
            );
            if (acquiredAssets.size() > retentionLimit) {
                result.discoveredCountLowerBound = acquiredAssets.size();
                for (Integer index = 0; index < retentionLimit; index++) {
                    result.assets.add(acquiredAssets[index]);
                }
                configureCapacityTruncated(
                    result,
                    result.discoveredCountLowerBound
                );
                return result;
            }
            result.assets = acquiredAssets;

            if (result.assets.isEmpty()) {
                result.metricSeverity = 'Info';
                result.metricEvidence = '0 connected applications returned by the ConnectedApplication scanner source. This metric reflects the scanner source result only and does not represent complete org Connected App inventory. External Client Apps are not included in this scanner.';
                result.metricRecommendation = 'Review ConnectedApplication source coverage, compare this result against OAuth usage, and review External Client Apps separately.';
            }
        } catch (Exception ex) {
            result.assets = new List<SecurityScanResult.AssetRecord>();
            result.inventoryAvailable = false;
            result.metricSeverity = 'Medium';
            result.metricEvidence = SOURCE_UNAVAILABLE_EVIDENCE;
            result.metricRecommendation = SOURCE_UNAVAILABLE_RECOMMENDATION;
            SecurityObservatoryLogger.error(
                'ConnectedAppScanner',
                securityScanId,
                correlationId,
                ex
            );
        }

        return result;
    }

    private static List<SecurityScanResult.AssetRecord> getConnectedAppAssets(
        Integer acquisitionLimit
    ) {
        if (
            Test.isRunningTest() && !String.isBlank(testInventoryFailureMessage)
        ) {
            throw new ConnectedAppScannerException(testInventoryFailureMessage);
        }

        if (Test.isRunningTest() && testAssetRecords != null) {
            List<SecurityScanResult.AssetRecord> boundedTestRecords = new List<SecurityScanResult.AssetRecord>();
            for (SecurityScanResult.AssetRecord testRecord : testAssetRecords) {
                if (boundedTestRecords.size() >= acquisitionLimit) {
                    break;
                }
                boundedTestRecords.add(testRecord);
            }
            return boundedTestRecords;
        }

        List<SecurityScanResult.AssetRecord> records = new List<SecurityScanResult.AssetRecord>();

        for (ConnectedApplication appRecord : [
            SELECT Id, Name
            FROM ConnectedApplication
            WITH USER_MODE
            ORDER BY Name ASC NULLS FIRST, Id ASC
            LIMIT :acquisitionLimit
        ]) {
            SecurityScanResult.AssetRecord assetRecord = new SecurityScanResult.AssetRecord();
            assetRecord.assetKey =
                SOURCE_OBJECT_API_NAME +
                ':' +
                String.valueOf(appRecord.Id);
            assetRecord.assetName = appRecord.Name;
            assetRecord.assetType = ASSET_TYPE;
            assetRecord.assetStatus = 'Active';
            assetRecord.sourceObjectApiName = SOURCE_OBJECT_API_NAME;
            assetRecord.sourceRecordId = String.valueOf(appRecord.Id);
            assetRecord.sourceRecordName = appRecord.Name;
            assetRecord.externalSystem = 'Salesforce';
            assetRecord.authenticationType = 'OAuth 2.0';
            assetRecord.publiclyExposed = false;
            assetRecord.riskLevel = 'Unknown';
            assetRecord.snapshotHash = buildSnapshotHash(assetRecord);
            records.add(assetRecord);
        }

        return records;
    }

    private static Map<String, Security_Asset__c> getExistingConnectedAssets(
        Set<String> assetKeys
    ) {
        Map<String, Security_Asset__c> existingAssetsByKey = new Map<String, Security_Asset__c>();
        if (assetKeys == null || assetKeys.isEmpty()) {
            return existingAssetsByKey;
        }
        Integer queryLimit = assetKeys.size();

        for (Security_Asset__c assetRecord : [
            SELECT
                Id,
                Name,
                AssetKey__c,
                AssetStatus__c,
                AssetType__c,
                CurrentSnapshotHash__c,
                FirstSeenAt__c,
                LastSeenAt__c,
                LastChangedAt__c,
                Vendor__c,
                BusinessOwner__c,
                TechnicalOwner__c,
                Purpose__c,
                ReviewStatus__c,
                LastReviewedDate__c,
                Notes__c
            FROM Security_Asset__c
            WHERE AssetType__c = :ASSET_TYPE AND AssetKey__c IN :assetKeys
            WITH USER_MODE
            ORDER BY AssetKey__c ASC
            LIMIT :queryLimit
        ]) {
            existingAssetsByKey.put(assetRecord.AssetKey__c, assetRecord);
        }

        return existingAssetsByKey;
    }

    private static PreviousSnapshotResult getPreviousSnapshots(
        Id securityScanId,
        Id sourceOrgId,
        Set<String> assetKeys,
        Integer retainedCurrentCount
    ) {
        PreviousSnapshotResult result = new PreviousSnapshotResult();
        if (assetKeys == null || assetKeys.isEmpty()) {
            return result;
        }

        Integer queryLimit = calculateHistoricalSnapshotQueryLimit(
            retainedCurrentCount
        );
        if (queryLimit <= 0) {
            result.complete = false;
            return result;
        }

        List<Security_Asset_Snapshot__c> snapshotRows = [
            SELECT
                Id,
                AssetKey__c,
                AssetName__c,
                AssetType__c,
                AssetStatus__c,
                SourceObjectApiName__c,
                SourceRecordId__c,
                ExternalSystem__c,
                AuthenticationType__c,
                SnapshotHash__c,
                RiskLevel__c,
                PubliclyExposed__c
            FROM Security_Asset_Snapshot__c
            WHERE
                AssetType__c = :ASSET_TYPE
                AND AssetKey__c IN :assetKeys
                AND SecurityScan__c != :securityScanId
                AND (Source_Org__c = :sourceOrgId
                OR Source_Org__c = NULL)
            WITH USER_MODE
            ORDER BY CreatedDate DESC, Id DESC
            LIMIT :queryLimit
        ];
        if (snapshotRows.size() == queryLimit) {
            result.complete = false;
        }

        for (Security_Asset_Snapshot__c snapshotRecord : snapshotRows) {
            if (
                !result.snapshotsByKey.containsKey(snapshotRecord.AssetKey__c)
            ) {
                result.snapshotsByKey.put(
                    snapshotRecord.AssetKey__c,
                    snapshotRecord
                );
            }
        }

        return result;
    }

    @TestVisible
    private static Integer calculateHistoricalSnapshotQueryLimit(
        Integer retainedCurrentCount
    ) {
        Integer currentCount = retainedCurrentCount == null ||
            retainedCurrentCount < 0
            ? 0
            : retainedCurrentCount;
        Integer maximumConnectedAppRows = SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit();

        // Reserve rows for the refreshed current-asset read, the source-row
        // upsert read, the bounded OAuth-shell read and the worst-case bounded
        // reconciliation reads. Hitting the remaining historical limit is
        // treated as incomplete so removal inference is suppressed.
        Integer downstreamQueryRowReserve =
            currentCount * 2 +
            maximumConnectedAppRows +
            1 +
            Limits.getLimitDmlRows() +
            1;
        Integer availableQueryRows = Math.max(
            0,
            Limits.getLimitQueryRows() -
                Limits.getQueryRows() -
                downstreamQueryRowReserve
        );
        return Math.min(MAX_HISTORICAL_SNAPSHOT_ROWS, availableQueryRows);
    }

    private static RemovalCandidateResult getRemovalCandidates(
        Set<String> currentAssetKeys,
        Integer candidateLimit
    ) {
        RemovalCandidateResult result = new RemovalCandidateResult();
        Integer safeCandidateLimit = candidateLimit == null ||
            candidateLimit < 0
            ? 0
            : candidateLimit;
        Integer queryLimit = safeCandidateLimit + 1;
        List<Security_Asset__c> candidateRows;
        if (currentAssetKeys == null || currentAssetKeys.isEmpty()) {
            candidateRows = [
                SELECT
                    Id,
                    Name,
                    AssetKey__c,
                    AssetStatus__c,
                    AssetType__c,
                    CurrentSnapshotHash__c,
                    FirstSeenAt__c,
                    LastSeenAt__c,
                    LastChangedAt__c,
                    Vendor__c,
                    BusinessOwner__c,
                    TechnicalOwner__c,
                    Purpose__c,
                    ReviewStatus__c,
                    LastReviewedDate__c,
                    Notes__c
                FROM Security_Asset__c
                WHERE AssetType__c = :ASSET_TYPE AND AssetStatus__c != 'Retired'
                WITH USER_MODE
                ORDER BY AssetKey__c ASC
                LIMIT :queryLimit
            ];
        } else {
            candidateRows = [
                SELECT
                    Id,
                    Name,
                    AssetKey__c,
                    AssetStatus__c,
                    AssetType__c,
                    CurrentSnapshotHash__c,
                    FirstSeenAt__c,
                    LastSeenAt__c,
                    LastChangedAt__c,
                    Vendor__c,
                    BusinessOwner__c,
                    TechnicalOwner__c,
                    Purpose__c,
                    ReviewStatus__c,
                    LastReviewedDate__c,
                    Notes__c
                FROM Security_Asset__c
                WHERE
                    AssetType__c = :ASSET_TYPE
                    AND AssetStatus__c != 'Retired'
                    AND AssetKey__c NOT IN :currentAssetKeys
                WITH USER_MODE
                ORDER BY AssetKey__c ASC
                LIMIT :queryLimit
            ];
        }

        if (candidateRows.size() > safeCandidateLimit) {
            result.complete = false;
            return result;
        }
        for (Security_Asset__c candidate : candidateRows) {
            result.assetsByKey.put(candidate.AssetKey__c, candidate);
        }
        return result;
    }

    private static void upsertCurrentAssets(
        List<SecurityScanResult.AssetRecord> currentAssets,
        Map<String, Security_Asset__c> existingAssetsByKey,
        Map<String, Security_Asset_Snapshot__c> previousSnapshotsByKey
    ) {
        List<Security_Asset__c> assetsToInsert = new List<Security_Asset__c>();
        List<Security_Asset__c> assetsToUpdate = new List<Security_Asset__c>();
        Datetime nowValue = System.now();

        for (SecurityScanResult.AssetRecord assetRecord : currentAssets) {
            Security_Asset__c existingAsset = existingAssetsByKey.get(
                assetRecord.assetKey
            );
            Boolean isChanged =
                getDeltaStatus(
                    assetRecord,
                    previousSnapshotsByKey.get(assetRecord.assetKey)
                ) != 'Unchanged';

            if (existingAsset == null) {
                Security_Asset__c newAsset = new Security_Asset__c();
                applyAssetRecord(newAsset, assetRecord);
                newAsset.FirstSeenAt__c = nowValue;
                newAsset.LastSeenAt__c = nowValue;
                newAsset.LastChangedAt__c = nowValue;
                assetsToInsert.add(newAsset);
            } else {
                applyAssetRecord(existingAsset, assetRecord);
                existingAsset.LastSeenAt__c = nowValue;

                if (isChanged) {
                    existingAsset.LastChangedAt__c = nowValue;
                }

                assetsToUpdate.add(existingAsset);
            }
        }

        if (!assetsToInsert.isEmpty()) {
            Database.insert(assetsToInsert, AccessLevel.USER_MODE);
        }

        if (!assetsToUpdate.isEmpty()) {
            Database.update(assetsToUpdate, AccessLevel.USER_MODE);
        }
    }

    private static void markRemovedAssets(
        Map<String, Security_Asset__c> removalCandidatesByKey
    ) {
        List<Security_Asset__c> assetsToRetire = new List<Security_Asset__c>();

        for (Security_Asset__c assetRecord : removalCandidatesByKey.values()) {
            assetRecord.AssetStatus__c = 'Retired';
            assetRecord.LastChangedAt__c = System.now();
            assetsToRetire.add(assetRecord);
        }

        if (!assetsToRetire.isEmpty()) {
            Database.update(assetsToRetire, AccessLevel.USER_MODE);
        }
    }

    private static Integer upsertCurrentAssetSources(
        Security_Scan__c scanRecord,
        List<SecurityScanResult.AssetRecord> currentAssets,
        Map<String, Security_Asset__c> refreshedAssetsByKey
    ) {
        List<SecurityAssetSourceService.SourceInput> sourceInputs = new List<SecurityAssetSourceService.SourceInput>();

        for (SecurityScanResult.AssetRecord assetRecord : currentAssets) {
            Security_Asset__c parentAsset = refreshedAssetsByKey.get(
                assetRecord.assetKey
            );

            SecurityAssetSourceService.SourceInput sourceInput = new SecurityAssetSourceService.SourceInput();
            sourceInput.assetSourceKey = buildAssetSourceKey(
                scanRecord,
                assetRecord
            );
            sourceInput.securityAssetId = parentAsset == null
                ? null
                : parentAsset.Id;
            sourceInput.sourceOrgId = String.isBlank(scanRecord.SourceOrgId__c)
                ? UserInfo.getOrganizationId()
                : scanRecord.SourceOrgId__c;
            sourceInput.sourceOrgName = String.isBlank(
                    scanRecord.SourceOrgName__c
                )
                ? 'Current Salesforce Org'
                : scanRecord.SourceOrgName__c;
            sourceInput.sourceOrgType = 'Sandbox';
            sourceInput.sourceOrgRecordId = scanRecord.Source_Org__c;
            sourceInput.sourceType = SOURCE_TYPE;
            sourceInput.sourceObjectApiName = assetRecord.sourceObjectApiName;
            sourceInput.sourceRecordId = assetRecord.sourceRecordId;
            sourceInput.sourceRecordName = assetRecord.sourceRecordName;
            sourceInput.sourceDeveloperName = null;
            sourceInput.sourceStatus = assetRecord.assetStatus;
            sourceInput.namespacePrefix = null;
            sourceInput.snapshotHash = assetRecord.snapshotHash;
            sourceInput.evidence = 'Connected app source captured by ConnectedAppScanner. Secrets, tokens and session values are not stored.';
            sourceInput.retainUntil = Date.today().addDays(365);

            sourceInputs.add(sourceInput);
        }

        SecurityAssetSourceService.upsertSources(sourceInputs);
        return sourceInputs.size();
    }

    private static Integer reconcileOAuthObservedShells(
        List<SecurityScanResult.AssetRecord> currentAssets,
        Map<String, Security_Asset__c> connectedAssetsByKey,
        Integer fixedRowsRemaining
    ) {
        if (currentAssets == null || currentAssets.isEmpty()) {
            return 0;
        }

        Map<String, List<SecurityScanResult.AssetRecord>> connectedCandidatesByName = new Map<String, List<SecurityScanResult.AssetRecord>>();
        for (SecurityScanResult.AssetRecord assetRecord : currentAssets) {
            String normalisedName = normaliseName(
                String.isBlank(assetRecord.sourceRecordName)
                    ? assetRecord.assetName
                    : assetRecord.sourceRecordName
            );
            if (String.isBlank(normalisedName)) {
                continue;
            }
            if (!connectedCandidatesByName.containsKey(normalisedName)) {
                connectedCandidatesByName.put(
                    normalisedName,
                    new List<SecurityScanResult.AssetRecord>()
                );
            }
            connectedCandidatesByName.get(normalisedName).add(assetRecord);
        }

        if (connectedCandidatesByName.isEmpty()) {
            return 0;
        }

        Map<String, List<Security_Asset__c>> shellCandidatesByName = getOAuthShellCandidatesByName();
        Map<Id, Id> shellAssetIdToConnectedAssetId = new Map<Id, Id>();
        List<Security_Asset__c> connectedAssetsToUpdate = new List<Security_Asset__c>();

        for (String normalisedName : connectedCandidatesByName.keySet()) {
            List<SecurityScanResult.AssetRecord> connectedCandidates = connectedCandidatesByName.get(
                normalisedName
            );
            List<Security_Asset__c> shellCandidates = shellCandidatesByName.get(
                normalisedName
            );

            if (
                connectedCandidates == null ||
                connectedCandidates.size() != 1 ||
                shellCandidates == null ||
                shellCandidates.size() != 1
            ) {
                continue;
            }

            Security_Asset__c connectedAsset = connectedAssetsByKey.get(
                connectedCandidates[0].assetKey
            );
            Security_Asset__c shellAsset = shellCandidates[0];

            if (connectedAsset == null || shellAsset == null) {
                continue;
            }

            if (copyGovernanceContextIfBlank(connectedAsset, shellAsset)) {
                connectedAssetsToUpdate.add(connectedAsset);
            }
            shellAssetIdToConnectedAssetId.put(
                shellAsset.Id,
                connectedAsset.Id
            );
        }

        if (shellAssetIdToConnectedAssetId.isEmpty()) {
            return 0;
        }

        Integer remainingDmlBudget =
            Limits.getLimitDmlRows() -
            Limits.getDmlRows() -
            (fixedRowsRemaining == null ? 0 : fixedRowsRemaining) -
            connectedAssetsToUpdate.size();
        if (remainingDmlBudget < 0) {
            return 0;
        }
        OAuthReconciliationRows reconciliationRows = loadOAuthReconciliationRows(
            shellAssetIdToConnectedAssetId,
            remainingDmlBudget
        );
        if (reconciliationRows.complete != true) {
            return 0;
        }

        if (!connectedAssetsToUpdate.isEmpty()) {
            Database.update(connectedAssetsToUpdate, AccessLevel.USER_MODE);
        }
        if (!reconciliationRows.sourceRows.isEmpty()) {
            Database.update(
                reconciliationRows.sourceRows,
                AccessLevel.USER_MODE
            );
        }
        if (!reconciliationRows.usageRows.isEmpty()) {
            Database.update(
                reconciliationRows.usageRows,
                AccessLevel.USER_MODE
            );
        }
        if (!reconciliationRows.findingRows.isEmpty()) {
            Database.update(
                reconciliationRows.findingRows,
                AccessLevel.USER_MODE
            );
        }
        return shellAssetIdToConnectedAssetId.size();
    }

    private static Map<String, List<Security_Asset__c>> getOAuthShellCandidatesByName() {
        Map<String, List<Security_Asset__c>> candidatesByName = new Map<String, List<Security_Asset__c>>();
        Integer maximumRows = SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit();
        Integer queryLimit = maximumRows + 1;
        List<Security_Asset__c> candidateRows = [
            SELECT
                Id,
                Name,
                Vendor__c,
                BusinessOwner__c,
                TechnicalOwner__c,
                Purpose__c,
                ReviewStatus__c,
                LastReviewedDate__c,
                Notes__c
            FROM Security_Asset__c
            WHERE AssetType__c = :OAUTH_CLIENT_ASSET_TYPE
            WITH USER_MODE
            ORDER BY Name ASC NULLS FIRST, Id ASC
            LIMIT :queryLimit
        ];
        if (candidateRows.size() > maximumRows) {
            return candidatesByName;
        }

        for (Security_Asset__c assetRecord : candidateRows) {
            String normalisedName = normaliseName(assetRecord.Name);
            if (String.isBlank(normalisedName)) {
                continue;
            }
            if (!candidatesByName.containsKey(normalisedName)) {
                candidatesByName.put(
                    normalisedName,
                    new List<Security_Asset__c>()
                );
            }
            candidatesByName.get(normalisedName).add(assetRecord);
        }

        return candidatesByName;
    }

    private static Boolean copyGovernanceContextIfBlank(
        Security_Asset__c targetAsset,
        Security_Asset__c sourceAsset
    ) {
        Boolean changed = false;

        if (
            String.isBlank(targetAsset.Vendor__c) &&
            !String.isBlank(sourceAsset.Vendor__c)
        ) {
            targetAsset.Vendor__c = sourceAsset.Vendor__c;
            changed = true;
        }
        if (
            targetAsset.BusinessOwner__c == null &&
            sourceAsset.BusinessOwner__c != null
        ) {
            targetAsset.BusinessOwner__c = sourceAsset.BusinessOwner__c;
            changed = true;
        }
        if (
            targetAsset.TechnicalOwner__c == null &&
            sourceAsset.TechnicalOwner__c != null
        ) {
            targetAsset.TechnicalOwner__c = sourceAsset.TechnicalOwner__c;
            changed = true;
        }
        if (
            String.isBlank(targetAsset.Purpose__c) &&
            !String.isBlank(sourceAsset.Purpose__c)
        ) {
            targetAsset.Purpose__c = sourceAsset.Purpose__c;
            changed = true;
        }
        if (
            isBlankReviewStatus(targetAsset.ReviewStatus__c) &&
            !String.isBlank(sourceAsset.ReviewStatus__c)
        ) {
            targetAsset.ReviewStatus__c = sourceAsset.ReviewStatus__c;
            changed = true;
        }
        if (
            targetAsset.LastReviewedDate__c == null &&
            sourceAsset.LastReviewedDate__c != null
        ) {
            targetAsset.LastReviewedDate__c = sourceAsset.LastReviewedDate__c;
            changed = true;
        }
        if (
            String.isBlank(targetAsset.Notes__c) &&
            !String.isBlank(sourceAsset.Notes__c)
        ) {
            targetAsset.Notes__c = sourceAsset.Notes__c;
            changed = true;
        }

        return changed;
    }

    private static Boolean isBlankReviewStatus(String reviewStatus) {
        return String.isBlank(reviewStatus) || reviewStatus == 'Not Reviewed';
    }

    private static OAuthReconciliationRows loadOAuthReconciliationRows(
        Map<Id, Id> shellAssetIdToConnectedAssetId,
        Integer dmlBudget
    ) {
        OAuthReconciliationRows result = new OAuthReconciliationRows();
        Integer remainingBudget = dmlBudget == null ||
            dmlBudget < 0
            ? 0
            : dmlBudget;
        Integer queryLimit = remainingBudget + 1;
        List<Security_Asset_Source__c> sourceRows = [
            SELECT Id, SecurityAsset__c
            FROM Security_Asset_Source__c
            WHERE
                SecurityAsset__c IN :shellAssetIdToConnectedAssetId.keySet()
                AND SourceType__c = :OAUTH_TOKEN_SOURCE_TYPE
                AND SourceObjectApiName__c = :OAUTH_TOKEN_SOURCE_OBJECT
            WITH USER_MODE
            ORDER BY Id ASC
            LIMIT :queryLimit
        ];
        if (sourceRows.size() > remainingBudget) {
            result.complete = false;
            return result;
        }
        for (Security_Asset_Source__c sourceRecord : sourceRows) {
            sourceRecord.SecurityAsset__c = shellAssetIdToConnectedAssetId.get(
                sourceRecord.SecurityAsset__c
            );
            result.sourceRows.add(sourceRecord);
        }

        remainingBudget -= result.sourceRows.size();
        queryLimit = remainingBudget + 1;
        List<Security_Asset_Usage__c> usageRows = [
            SELECT Id, SecurityAsset__c
            FROM Security_Asset_Usage__c
            WHERE
                SecurityAsset__c IN :shellAssetIdToConnectedAssetId.keySet()
                AND UsageType__c = :OAUTH_TOKEN_SOURCE_TYPE
                AND SourceObjectApiName__c = :OAUTH_TOKEN_SOURCE_OBJECT
            WITH USER_MODE
            ORDER BY Id ASC
            LIMIT :queryLimit
        ];
        if (usageRows.size() > remainingBudget) {
            result.complete = false;
            return result;
        }
        for (Security_Asset_Usage__c usageRecord : usageRows) {
            usageRecord.SecurityAsset__c = shellAssetIdToConnectedAssetId.get(
                usageRecord.SecurityAsset__c
            );
            result.usageRows.add(usageRecord);
        }

        remainingBudget -= result.usageRows.size();
        queryLimit = remainingBudget + 1;
        List<Security_Finding__c> findingRows = [
            SELECT Id, SecurityAsset__c
            FROM Security_Finding__c
            WHERE
                SecurityAsset__c IN :shellAssetIdToConnectedAssetId.keySet()
                AND SourceObjectApiName__c = :OAUTH_TOKEN_SOURCE_OBJECT
            WITH USER_MODE
            ORDER BY Id ASC
            LIMIT :queryLimit
        ];
        if (findingRows.size() > remainingBudget) {
            result.complete = false;
            return result;
        }
        for (Security_Finding__c findingRecord : findingRows) {
            findingRecord.SecurityAsset__c = shellAssetIdToConnectedAssetId.get(
                findingRecord.SecurityAsset__c
            );
            result.findingRows.add(findingRecord);
        }
        return result;
    }

    private static void insertMetric(
        Id securityScanId,
        Date scanDate,
        ConnectedAppInventoryResult inventoryResult
    ) {
        Integer connectedAppCount = inventoryResult == null ||
            inventoryResult.assets == null
            ? 0
            : inventoryResult.assets.size();
        Security_Metric__c metricRecord = new Security_Metric__c();
        metricRecord.SecurityScan__c = securityScanId;
        metricRecord.ScanDate__c = scanDate;
        metricRecord.Section__c = 'Connected Apps';
        metricRecord.MetricKey__c = 'connected_apps.total_count';
        metricRecord.MetricLabel__c = 'Connected Apps';
        metricRecord.MetricType__c = 'Count';
        metricRecord.NumberValue__c = inventoryResult != null &&
            inventoryResult.inventoryAvailable &&
            inventoryResult.inventoryComplete
            ? connectedAppCount
            : null;
        metricRecord.Severity__c = inventoryResult == null ||
            String.isBlank(inventoryResult.metricSeverity)
            ? 'None'
            : inventoryResult.metricSeverity;
        metricRecord.DisplayOrder__c = 10;
        metricRecord.Evidence__c = inventoryResult == null ||
            String.isBlank(inventoryResult.metricEvidence)
            ? 'Connected App inventory returned by the ConnectedApplication scanner source. External Client Apps are not included in this scanner.'
            : inventoryResult.metricEvidence;
        metricRecord.Recommendation__c = inventoryResult == null ||
            String.isBlank(inventoryResult.metricRecommendation)
            ? 'Review new, changed and unused connected apps during the security review. Review External Client Apps separately because this scanner does not inventory them.'
            : inventoryResult.metricRecommendation;

        if (
            !SecurityObservatoryExposurePolicy.shouldStoreConnectedAppMetric(
                metricRecord.MetricKey__c,
                metricRecord.Severity__c
            )
        ) {
            return;
        }

        Database.insert(metricRecord, AccessLevel.USER_MODE);
    }

    private static void insertSourceCoverageDetail(
        Security_Scan__c scanRecord,
        Id sourceOrgId,
        ConnectedAppInventoryResult inventoryResult
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scanRecord.Id;
        detail.DetailKey__c =
            'connected_app_source_coverage_gap:' +
            String.valueOf(scanRecord.Id);
        detail.Section__c = 'Connected Apps';
        detail.MetricKey__c = SOURCE_COVERAGE_GAP_METRIC_KEY;
        detail.DetailType__c = 'Source Coverage Check';
        detail.SubjectName__c = 'Connected Applications';
        detail.SourceObjectApiName__c = SOURCE_OBJECT_API_NAME;
        detail.SourceRecordName__c = 'Connected Application source';
        Boolean capacityTruncated =
            inventoryResult != null &&
            inventoryResult.inventoryAvailable == true &&
            inventoryResult.inventoryComplete != true;
        detail.Status__c = capacityTruncated ? 'incomplete' : 'unavailable';
        detail.ApiType__c = capacityTruncated
            ? CAPACITY_TRUNCATED_REASON
            : SOURCE_QUERY_UNAVAILABLE_REASON;
        detail.Count__c = capacityTruncated && inventoryResult.assets != null
            ? inventoryResult.assets.size()
            : 1;
        detail.RiskLevel__c = 'Medium';
        detail.Evidence__c = inventoryResult == null ||
            String.isBlank(inventoryResult.metricEvidence)
            ? SOURCE_UNAVAILABLE_EVIDENCE
            : inventoryResult.metricEvidence;
        detail.Recommendation__c = inventoryResult == null ||
            String.isBlank(inventoryResult.metricRecommendation)
            ? SOURCE_UNAVAILABLE_RECOMMENDATION
            : inventoryResult.metricRecommendation;
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = scanRecord.RetainUntil__c == null
            ? Date.today().addDays(365)
            : scanRecord.RetainUntil__c;
        detail.Source_Org__c = sourceOrgId;
        Database.insert(detail, AccessLevel.USER_MODE);
    }

    private static Integer insertSnapshots(
        Id securityScanId,
        Date scanDate,
        List<SecurityScanResult.AssetRecord> currentAssets,
        Map<String, Security_Asset__c> refreshedAssetsByKey,
        Map<String, Security_Asset_Snapshot__c> previousSnapshotsByKey,
        Map<String, Security_Asset__c> removalCandidatesByKey
    ) {
        List<Security_Asset_Snapshot__c> snapshotsToInsert = new List<Security_Asset_Snapshot__c>();

        for (SecurityScanResult.AssetRecord assetRecord : currentAssets) {
            Security_Asset_Snapshot__c previousSnapshot = previousSnapshotsByKey.get(
                assetRecord.assetKey
            );
            Security_Asset__c parentAsset = refreshedAssetsByKey.get(
                assetRecord.assetKey
            );
            String deltaStatus = getDeltaStatus(assetRecord, previousSnapshot);

            if (
                !SecurityObservatoryExposurePolicy.shouldStoreConnectedAppSnapshot(
                    deltaStatus
                )
            ) {
                continue;
            }

            Security_Asset_Snapshot__c snapshotRecord = buildSnapshot(
                securityScanId,
                scanDate,
                assetRecord,
                parentAsset
            );
            snapshotRecord.DeltaStatus__c = deltaStatus;
            snapshotRecord.PreviousSnapshotId__c = previousSnapshot == null
                ? null
                : String.valueOf(previousSnapshot.Id);
            snapshotsToInsert.add(snapshotRecord);
        }

        for (String removedKey : removalCandidatesByKey.keySet()) {
            if (
                !SecurityObservatoryExposurePolicy.shouldStoreConnectedAppSnapshot(
                    DELTA_STATUS_REMOVED
                )
            ) {
                continue;
            }

            Security_Asset_Snapshot__c previousSnapshot = previousSnapshotsByKey.get(
                removedKey
            );
            Security_Asset__c parentAsset = refreshedAssetsByKey.get(
                removedKey
            );

            Security_Asset_Snapshot__c removedSnapshot = new Security_Asset_Snapshot__c();
            removedSnapshot.SecurityScan__c = securityScanId;
            removedSnapshot.SecurityAsset__c = parentAsset == null
                ? null
                : parentAsset.Id;
            removedSnapshot.ScanDate__c = scanDate;
            removedSnapshot.AssetKey__c = previousSnapshot.AssetKey__c;
            removedSnapshot.AssetType__c = ASSET_TYPE;
            removedSnapshot.AssetName__c = previousSnapshot.AssetName__c;
            removedSnapshot.SourceObjectApiName__c = previousSnapshot.SourceObjectApiName__c;
            removedSnapshot.SourceRecordId__c = previousSnapshot.SourceRecordId__c;
            removedSnapshot.AssetStatus__c = 'Retired';
            removedSnapshot.ExternalSystem__c = previousSnapshot.ExternalSystem__c;
            removedSnapshot.AuthenticationType__c = previousSnapshot.AuthenticationType__c;
            removedSnapshot.PubliclyExposed__c = previousSnapshot.PubliclyExposed__c;
            removedSnapshot.RiskLevel__c = previousSnapshot.RiskLevel__c;
            removedSnapshot.SnapshotHash__c = previousSnapshot.SnapshotHash__c;
            removedSnapshot.DeltaStatus__c = DELTA_STATUS_REMOVED;
            removedSnapshot.PreviousSnapshotId__c = String.valueOf(
                previousSnapshot.Id
            );
            removedSnapshot.Evidence__c = 'Connected app was present in the previous scan but not visible in the current complete scan.';
            snapshotsToInsert.add(removedSnapshot);
        }

        if (!snapshotsToInsert.isEmpty()) {
            Database.insert(snapshotsToInsert, AccessLevel.USER_MODE);
        }

        return snapshotsToInsert.size();
    }

    private static Security_Asset_Snapshot__c buildSnapshot(
        Id securityScanId,
        Date scanDate,
        SecurityScanResult.AssetRecord assetRecord,
        Security_Asset__c parentAsset
    ) {
        Security_Asset_Snapshot__c snapshotRecord = new Security_Asset_Snapshot__c();
        snapshotRecord.SecurityScan__c = securityScanId;
        snapshotRecord.SecurityAsset__c = parentAsset == null
            ? null
            : parentAsset.Id;
        snapshotRecord.ScanDate__c = scanDate;
        snapshotRecord.AssetKey__c = assetRecord.assetKey;
        snapshotRecord.AssetType__c = assetRecord.assetType;
        snapshotRecord.AssetName__c = assetRecord.assetName;
        snapshotRecord.SourceObjectApiName__c = assetRecord.sourceObjectApiName;
        snapshotRecord.SourceRecordId__c = assetRecord.sourceRecordId;
        snapshotRecord.AssetStatus__c = assetRecord.assetStatus;
        snapshotRecord.ExternalSystem__c = assetRecord.externalSystem;
        snapshotRecord.AuthenticationType__c = assetRecord.authenticationType;
        snapshotRecord.PubliclyExposed__c = assetRecord.publiclyExposed;
        snapshotRecord.RiskLevel__c = assetRecord.riskLevel;
        snapshotRecord.SnapshotHash__c = assetRecord.snapshotHash;
        snapshotRecord.Evidence__c = 'Connected app snapshot captured by ConnectedAppScanner.';
        return snapshotRecord;
    }

    private static void applyAssetRecord(
        Security_Asset__c targetAsset,
        SecurityScanResult.AssetRecord sourceAsset
    ) {
        targetAsset.Name = sourceAsset.assetName == null
            ? 'Unknown Connected App'
            : sourceAsset.assetName.left(80);
        targetAsset.AssetKey__c = sourceAsset.assetKey;
        targetAsset.AssetType__c = sourceAsset.assetType;
        targetAsset.AssetStatus__c = sourceAsset.assetStatus;

        targetAsset.ExternalSystem__c = sourceAsset.externalSystem;
        targetAsset.AuthenticationType__c = sourceAsset.authenticationType;
        targetAsset.PubliclyExposed__c = sourceAsset.publiclyExposed;
        targetAsset.RiskLevel__c = sourceAsset.riskLevel;
        targetAsset.CurrentSnapshotHash__c = sourceAsset.snapshotHash;
    }

    private static String getDeltaStatus(
        SecurityScanResult.AssetRecord currentAsset,
        Security_Asset_Snapshot__c previousSnapshot
    ) {
        if (previousSnapshot == null) {
            return DELTA_STATUS_NEW;
        }

        return currentAsset.snapshotHash == previousSnapshot.SnapshotHash__c
            ? DELTA_STATUS_UNCHANGED
            : DELTA_STATUS_CHANGED;
    }

    private static String buildAssetSourceKey(
        Security_Scan__c scanRecord,
        SecurityScanResult.AssetRecord assetRecord
    ) {
        String orgId = String.isBlank(scanRecord.SourceOrgId__c)
            ? UserInfo.getOrganizationId()
            : scanRecord.SourceOrgId__c;

        return orgId +
            '|' +
            assetRecord.sourceObjectApiName +
            '|' +
            assetRecord.sourceRecordId;
    }

    private static Integer sanitiseRetentionLimit(Integer value) {
        Integer maximum = SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit();
        if (value == null) {
            return 0;
        }
        if (value <= 0) {
            return 0;
        }
        return value > maximum ? maximum : value;
    }

    private static Integer calculateRemovalCandidateLimit(
        Integer retentionLimit,
        Integer retainedCurrentCount
    ) {
        Integer safeRetentionLimit = sanitiseRetentionLimit(retentionLimit);
        Integer currentCount = retainedCurrentCount == null ||
            retainedCurrentCount < 0
            ? 0
            : retainedCurrentCount;
        Integer storageRowCapacity = Math.max(
            0,
            (safeRetentionLimit - currentCount) *
            SecurityScanStoragePreflightService.getConnectedAppRowsPerRetainedApp()
        );
        Integer futureCurrentDmlRows =
            currentCount * 3 + FIXED_POST_INVENTORY_DML_ROWS;
        Integer dmlRowCapacity = Math.max(
            0,
            (Limits.getLimitDmlRows() -
            Limits.getDmlRows() -
            futureCurrentDmlRows) / 2
        );
        return Math.min(storageRowCapacity, dmlRowCapacity);
    }

    private static Boolean hasCompleteRemovalHistory(
        Map<String, Security_Asset__c> removalCandidatesByKey,
        Map<String, Security_Asset_Snapshot__c> previousSnapshotsByKey
    ) {
        if (
            removalCandidatesByKey == null || removalCandidatesByKey.isEmpty()
        ) {
            return true;
        }
        if (previousSnapshotsByKey == null) {
            return false;
        }
        for (String removalKey : removalCandidatesByKey.keySet()) {
            if (!previousSnapshotsByKey.containsKey(removalKey)) {
                return false;
            }
        }
        return true;
    }

    private static void configureCapacityTruncated(
        ConnectedAppInventoryResult result,
        Integer discoveredCountLowerBound
    ) {
        result.inventoryAvailable = true;
        result.inventoryComplete = false;
        result.metricSeverity = 'Medium';
        result.discoveredCountLowerBound = discoveredCountLowerBound;
        Integer retainedCount = result.assets == null
            ? 0
            : result.assets.size();
        if (discoveredCountLowerBound != null) {
            result.metricEvidence =
                'Connected Application inventory exceeded the capacity-derived retention limit. At least ' +
                discoveredCountLowerBound +
                ' applications were discovered and ' +
                retainedCount +
                ' were retained. The complete Connected App count and removal state were not inferred.';
        } else if (result.retentionLimit == 0) {
            result.metricEvidence = 'Connected Application inventory was not retained because the capacity-derived retention limit was 0. The complete Connected App count and removal state were not inferred.';
        } else {
            result.metricEvidence =
                'Connected Application evidence could not be completed within the capacity-derived retention limit. ' +
                retainedCount +
                ' applications were retained. Complete inventory and removal state were not inferred.';
        }
        result.metricRecommendation = CAPACITY_TRUNCATED_RECOMMENDATION;
    }

    @TestVisible
    private static String buildSnapshotHash(
        SecurityScanResult.AssetRecord assetRecord
    ) {
        String source =
            String.valueOf(assetRecord.assetKey) +
            '|' +
            String.valueOf(assetRecord.assetName) +
            '|' +
            String.valueOf(assetRecord.assetStatus) +
            '|' +
            String.valueOf(assetRecord.sourceObjectApiName) +
            '|' +
            String.valueOf(assetRecord.sourceRecordId) +
            '|' +
            String.valueOf(assetRecord.externalSystem) +
            '|' +
            String.valueOf(assetRecord.authenticationType) +
            '|' +
            String.valueOf(assetRecord.publiclyExposed);

        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    @TestVisible
    private static void resetTestState() {
        testAssetRecords = null;
        testInventoryFailureMessage = null;
    }

    private static String getInventoryStatus(
        ConnectedAppInventoryResult inventoryResult
    ) {
        if (inventoryResult == null || !inventoryResult.inventoryAvailable) {
            return INVENTORY_STATUS_UNAVAILABLE;
        }
        return inventoryResult.inventoryComplete
            ? INVENTORY_STATUS_AVAILABLE
            : INVENTORY_STATUS_CAPACITY_TRUNCATED;
    }

    private static String normaliseName(String value) {
        return String.isBlank(value)
            ? ''
            : value.trim().replaceAll('\\s+', ' ').toLowerCase();
    }
}
