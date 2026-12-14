public inherited sharing class OAuthTokenScanner {
    private static final Integer STALE_DAYS = 90;
    private static final Integer MAX_SOURCE_TOKEN_RECORDS = 49999;
    // The source helper can read two source-org rows, one Organization row,
    // then two source-org rows after a duplicate insert race.
    private static final Integer SOURCE_ORG_FALLBACK_QUERY_ROWS = 5;
    private static final Integer DML_TRIGGER_BATCH_SIZE = 200;
    private static final Integer MAX_USAGE_ROWS = 8000;
    private static final Integer MAX_FINDINGS = 1000;
    private static final Integer MAX_DETAIL_ROWS = 1000;
    private static final Integer OAUTH_SHELL_DML_ROWS_PER_APP = 2;
    private static final Integer OAUTH_METRIC_DML_ROWS = 5;
    private static final Integer SCAN_STATUS_DML_ROWS = 1;
    private static final Integer FINAL_RETENTION_STATE_DML_ROWS = 1;
    private static final Integer SOURCE_ORG_HELPER_DML_ROWS = 2;
    private static final Integer SCANNER_FAMILY_STATUS_DML_ROWS = SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        .size();
    private static final String OAUTH_SOURCE_COVERAGE_GAP_METRIC_KEY = 'oauth.source_coverage_gap';
    private static final String CAPACITY_TRUNCATED_REASON = 'capacity_truncated';
    private static final String OAUTH_AUTHORIZATION_EVIDENCE_PREFIX = 'OAuth authorisation observed.';
    private static final String INACTIVE_OAUTH_USER_METRIC_KEY = 'oauth.inactive_user_authorized_user_count';
    private static final String INACTIVE_OAUTH_AUTHORIZATION_METRIC_KEY = 'oauth.inactive_user_app_authorization_count';
    private static final String INACTIVE_OAUTH_FINDING_RULE_KEY = 'oauth.inactive_user_token';
    private static final String CONNECTED_APP_SOURCE_TYPE = 'Connected App';
    private static final String CONNECTED_APPLICATION_SOURCE_OBJECT = 'ConnectedApplication';
    private static final String OAUTH_CLIENT_ASSET_TYPE = 'OAuth Client';
    private static final String OAUTH_TOKEN_SOURCE_TYPE = 'OAuth Token';
    private static final String OAUTH_TOKEN_SOURCE_OBJECT = 'OAuthToken';
    private static final String OAUTH_USAGE_OBSERVED = 'OAuth usage observed';
    private static final String CONNECTED_APP_METADATA_NOT_RETURNED = 'ConnectedApplication metadata not returned';
    private static final String METADATA_GAP = 'Metadata gap';
    private static final String NOT_EVALUATED_CONNECTED_APP_METADATA = 'Not evaluated for ConnectedApplication metadata';
    private static final String MATCHED_BY_OBSERVED_APP_NAME = 'Matched by observed app name';

    @TestVisible
    private static List<TokenRecord> testTokenRecords;

    @TestVisible
    private static List<TokenRecord> testRawTokenSourceRecords;

    @TestVisible
    private static List<UserLogin> testUserLoginRecords;

    @TestVisible
    private static Integer testDmlRowsUsed;

    @TestVisible
    private static Integer testSourceRecordLimitOverride;

    @TestVisible
    private static List<Integer> testRemainingQueryRows;
    @TestVisible
    private static Integer testRemainingQueryRowsIndex = 0;

    private static String sourceEvidenceReason;

    @TestVisible
    private class TokenSourceResult {
        @TestVisible
        List<TokenRecord> records = new List<TokenRecord>();
        @TestVisible
        Boolean capacityTruncated = false;
        @TestVisible
        Boolean enrichmentUnavailable = false;
    }

    @TestVisible
    private class ConnectedAssetResult {
        @TestVisible
        Map<String, Security_Asset_Source__c> assetsByName = new Map<String, Security_Asset_Source__c>();
        @TestVisible
        Boolean capacityTruncated = false;
    }

    public class OAuthTokenScannerException extends Exception {
    }

    public class TokenRecord {
        public String appName;
        public Id userId;
        public String displayName;
        public String username;
        public Boolean userActive;
        public Boolean userFrozen;
        public Datetime createdDate;
        public Datetime lastUsedDate;
        public Decimal useCount;
    }

    private class UsageAggregate {
        String appName;
        Id userId;
        String username;
        Boolean userActive = true;
        Boolean userFrozen = false;
        Datetime newestLastUsedAt;
        Datetime oldestCreatedAt;
        Decimal totalUseCount = 0;
        Integer tokenCount = 0;
        Boolean hasActiveToken = false;
        Boolean hasStaleToken = false;
        Security_Asset_Source__c assetRecord;
    }

    public static void scan(Id securityScanId) {
        scanWithTokenSourceResult(securityScanId, collectTokenRecords());
    }

    @TestVisible
    private static void scanWithTokenRecords(
        Id securityScanId,
        List<TokenRecord> tokenRecords
    ) {
        sourceEvidenceReason = null;
        if (securityScanId == null) {
            throw new OAuthTokenScannerException(
                'Security Scan Id is required.'
            );
        }

        if (tokenRecords == null) {
            throw new OAuthTokenScannerException(
                'OAuth token source is unavailable.'
            );
        }
        TokenSourceResult suppliedResult = new TokenSourceResult();
        suppliedResult.records = tokenRecords;
        suppliedResult.capacityTruncated = false;
        scanWithTokenSourceResult(securityScanId, suppliedResult);
    }

    private static void scanWithTokenSourceResult(
        Id securityScanId,
        TokenSourceResult sourceResult
    ) {
        if (securityScanId == null) {
            throw new OAuthTokenScannerException(
                'Security Scan Id is required.'
            );
        }
        if (sourceResult == null) {
            throw new OAuthTokenScannerException(
                'OAuth token source is unavailable.'
            );
        }
        if (sourceResult.records == null) {
            throw new OAuthTokenScannerException(
                'OAuth token source is unavailable.'
            );
        }
        if (sourceResult.enrichmentUnavailable) {
            sourceEvidenceReason = CAPACITY_TRUNCATED_REASON;
            return;
        }

        Security_Scan__c scanRecord = [
            SELECT
                Id,
                ScanDate__c,
                CorrelationId__c,
                Source_Org__c,
                SourceOrgId__c,
                SourceOrgName__c,
                EffectiveEvidenceLevel__c,
                RetainUntil__c
            FROM Security_Scan__c
            WHERE Id = :securityScanId
            WITH USER_MODE
            LIMIT 1
        ];

        Date scanDate = scanRecord.ScanDate__c == null
            ? Date.today()
            : scanRecord.ScanDate__c;

        List<TokenRecord> tokenRecords = sourceResult.records;
        sourceEvidenceReason = sourceResult.capacityTruncated == true
            ? 'capacity_truncated'
            : 'source_visibility_limited';

        ConnectedAssetResult connectedAssets = tokenRecords.isEmpty()
            ? new ConnectedAssetResult()
            : getConnectedAssetsByName();
        if (connectedAssets.capacityTruncated) {
            sourceEvidenceReason = CAPACITY_TRUNCATED_REASON;
        }
        // A partial inventory cannot prove that an omitted app is absent.
        Map<String, Security_Asset_Source__c> assetsByName = connectedAssets.capacityTruncated
            ? new Map<String, Security_Asset_Source__c>()
            : connectedAssets.assetsByName;
        Map<String, UsageAggregate> usageByKey = buildUsageAggregates(
            tokenRecords,
            assetsByName
        );

        Integer activeTokenCount = tokenRecords.size();
        Integer staleTokenCount = 0;
        Integer inactiveUserTokenCount = 0;
        Set<String> inactiveUsersWithTokens = new Set<String>();
        Set<String> appsWithTokens = new Set<String>();

        for (TokenRecord tokenRecord : tokenRecords) {
            appsWithTokens.add(normaliseName(tokenRecord.appName));

            if (isStale(tokenRecord)) {
                staleTokenCount++;
            }

            if (
                isInactiveOrFrozen(
                    tokenRecord.userActive,
                    tokenRecord.userFrozen
                )
            ) {
                inactiveUserTokenCount++;
                inactiveUsersWithTokens.add(
                    getUserKey(tokenRecord.userId, tokenRecord.username)
                );
            }
        }

        Integer reservedFutureDmlRows =
            getReservedFindingRowCount(usageByKey.values()) +
            getReservedInactiveDetailRowCount(tokenRecords);
        Integer policyUsageTarget = SecurityObservatoryExposurePolicy.getOAuthAssetUsageRetentionTarget(
            tokenRecords.size()
        );
        Boolean shouldStoreUsage = policyUsageTarget > 0;
        assertMandatoryDmlHeadroom(
            tokenRecords.size(),
            reservedFutureDmlRows,
            shouldStoreUsage
        );

        insertMetrics(
            securityScanId,
            scanDate,
            activeTokenCount,
            staleTokenCount,
            inactiveUserTokenCount,
            inactiveUsersWithTokens.size(),
            appsWithTokens.size()
        );

        Integer initialRetainedUsageLimit = shouldStoreUsage
            ? getRetainedUsageRowLimit(policyUsageTarget, reservedFutureDmlRows)
            : 0;
        Boolean retentionCoverageRequired =
            shouldStoreUsage && policyUsageTarget > initialRetainedUsageLimit;
        Integer retainedUsageLimit = shouldStoreUsage
            ? getRetainedUsageRowLimit(
                  policyUsageTarget,
                  reservedFutureDmlRows + (retentionCoverageRequired ? 1 : 0)
              )
            : 0;
        List<TokenRecord> retainedTokenRecords = takeTokenRecords(
            tokenRecords,
            retainedUsageLimit
        );
        retentionCoverageRequired =
            shouldStoreUsage && policyUsageTarget > retainedTokenRecords.size();

        Integer dmlShellAppLimit = getOAuthShellAppLimit(
            retainedTokenRecords.size(),
            reservedFutureDmlRows + (retentionCoverageRequired ? 1 : 0)
        );
        if (!connectedAssets.capacityTruncated) {
            Integer shellPopulation = getUnmatchedShellAppCount(
                retainedTokenRecords,
                assetsByName
            );
            Integer queryShellAppLimit = getOAuthShellQueryAppLimit();
            if (
                !SecurityObservatoryExposurePolicy.isTopIssues(
                    scanRecord.EffectiveEvidenceLevel__c
                ) &&
                queryShellAppLimit < Math.min(dmlShellAppLimit, shellPopulation)
            ) {
                sourceEvidenceReason = CAPACITY_TRUNCATED_REASON;
            }
            Integer oauthShellAppLimit = Math.min(
                shellPopulation,
                Math.min(dmlShellAppLimit, queryShellAppLimit)
            );
            assetsByName.putAll(
                ensureOAuthShellAssetsByName(
                    scanRecord,
                    retainedTokenRecords,
                    assetsByName,
                    oauthShellAppLimit
                )
            );
        }
        applyAssetsToUsageAggregates(usageByKey, assetsByName);

        // Recalculate after shell writes against the live transaction budget.
        Integer recheckedUsageLimit = shouldStoreUsage
            ? getRetainedUsageRowLimit(policyUsageTarget, reservedFutureDmlRows)
            : 0;
        Boolean recheckedCoverageRequired =
            shouldStoreUsage && policyUsageTarget > recheckedUsageLimit;
        retainedUsageLimit = shouldStoreUsage
            ? getRetainedUsageRowLimit(
                  policyUsageTarget,
                  reservedFutureDmlRows + (recheckedCoverageRequired ? 1 : 0)
              )
            : 0;
        retainedTokenRecords = takeTokenRecords(
            tokenRecords,
            retainedUsageLimit
        );
        retentionCoverageRequired =
            shouldStoreUsage && policyUsageTarget > retainedTokenRecords.size();

        Integer usageRowsInserted = insertUsageRows(
            securityScanId,
            scanDate,
            retainedTokenRecords,
            assetsByName
        );
        Integer findingsInserted = insertFindings(
            securityScanId,
            scanDate,
            usageByKey.values()
        );
        Integer detailRowsInserted = insertInactiveUserTokenDetails(
            securityScanId,
            tokenRecords
        );
        if (retentionCoverageRequired) {
            insertRetentionCoverageDetail(
                scanRecord,
                tokenRecords.size(),
                usageRowsInserted
            );
        }

        SecurityObservatoryLogger.info(
            'OAuthTokenScanner',
            securityScanId,
            scanRecord.CorrelationId__c,
            'OAuth Token scanner completed. TokenCount=' +
                activeTokenCount +
                '; AppsWithTokens=' +
                appsWithTokens.size() +
                '; StaleTokenCount=' +
                staleTokenCount +
                '; InactiveOrFrozenUserTokenCount=' +
                inactiveUserTokenCount +
                '; InactiveOrFrozenUsersWithTokens=' +
                inactiveUsersWithTokens.size() +
                '; UsageRowsInserted=' +
                usageRowsInserted +
                '; RetainedAuthorisationRows=' +
                retainedTokenRecords.size() +
                '; RetentionCoverageRequired=' +
                String.valueOf(retentionCoverageRequired) +
                '; FindingsInserted=' +
                findingsInserted +
                '; DetailRowsInserted=' +
                detailRowsInserted
        );
    }

    public static String getSourceEvidenceReasonForCurrentScan() {
        return sourceEvidenceReason;
    }

    private static List<TokenRecord> takeTokenRecords(
        List<TokenRecord> tokenRecords,
        Integer rowLimit
    ) {
        List<TokenRecord> limitedRecords = new List<TokenRecord>();
        if (tokenRecords == null || rowLimit == null || rowLimit <= 0) {
            return limitedRecords;
        }

        if (SecurityObservatoryExposurePolicy.isTopIssues()) {
            List<TokenPriorityRow> priorityRows = new List<TokenPriorityRow>();
            for (TokenRecord tokenRecord : tokenRecords) {
                TokenPriorityRow candidate = new TokenPriorityRow(tokenRecord);
                if (
                    priorityRows.size() >= rowLimit &&
                    candidate.compareTo(
                        priorityRows[priorityRows.size() - 1]
                    ) >= 0
                ) {
                    continue;
                }
                priorityRows.add(candidate);
                priorityRows.sort();
                if (priorityRows.size() > rowLimit) {
                    priorityRows.remove(priorityRows.size() - 1);
                }
            }
            for (TokenPriorityRow priorityRow : priorityRows) {
                limitedRecords.add(priorityRow.record);
            }
            return limitedRecords;
        }

        Integer effectiveLimit = Math.min(tokenRecords.size(), rowLimit);
        for (Integer index = 0; index < effectiveLimit; index++) {
            limitedRecords.add(tokenRecords[index]);
        }
        return limitedRecords;
    }

    private class TokenPriorityRow implements Comparable {
        TokenRecord record;
        Integer rank;
        String stableKey;

        TokenPriorityRow(TokenRecord tokenRecord) {
            record = tokenRecord;
            rank = isInactiveOrFrozen(
                    tokenRecord.userActive,
                    tokenRecord.userFrozen
                )
                ? 0
                : (isStale(tokenRecord) ? 1 : 2);
            stableKey = String.join(
                new List<String>{
                    stablePriorityText(
                        getSafeObservedAppName(tokenRecord.appName)
                    ),
                    stablePriorityText(String.valueOf(tokenRecord.userId)),
                    stablePriorityText(tokenRecord.username),
                    stablePriorityText(String.valueOf(tokenRecord.createdDate)),
                    stablePriorityText(
                        String.valueOf(tokenRecord.lastUsedDate)
                    ),
                    stablePriorityText(String.valueOf(tokenRecord.useCount))
                },
                '|'
            );
        }

        public Integer compareTo(Object other) {
            TokenPriorityRow otherRow = (TokenPriorityRow) other;
            if (rank != otherRow.rank) {
                return rank < otherRow.rank ? -1 : 1;
            }
            return stableKey.compareTo(otherRow.stableKey);
        }
    }

    private static String stablePriorityText(String value) {
        return String.isBlank(value) ? '' : value.trim().toLowerCase();
    }

    @TestVisible
    private static TokenSourceResult collectTokenRecords() {
        Integer sourceLimit = Test.isRunningTest() &&
            testSourceRecordLimitOverride != null
            ? Math.max(
                  0,
                  Math.min(
                      testSourceRecordLimitOverride,
                      MAX_SOURCE_TOKEN_RECORDS
                  )
              )
            : MAX_SOURCE_TOKEN_RECORDS;
        if (Test.isRunningTest() && testTokenRecords != null) {
            TokenSourceResult enrichedResult = new TokenSourceResult();
            enrichedResult.capacityTruncated = testTokenRecords.size() > sourceLimit;
            for (Integer index = 0; index < Math.min(testTokenRecords.size(), sourceLimit); index++) {
                enrichedResult.records.add(testTokenRecords[index]);
            }
            return enrichedResult;
        }

        Integer remainingRows = getRemainingQueryRows();
        Integer downstreamReserve = getDownstreamQueryRowReserve();
        TokenSourceResult result = new TokenSourceResult();
        // Source sentinel, UserLogin sentinel and the scan read need three
        // fixed rows: (S + 1) + S + (S + 1) + 1 + D <= R.
        if (remainingRows < downstreamReserve + 3) {
            result.capacityTruncated = true;
            result.enrichmentUnavailable = true;
            return result;
        }
        sourceLimit = Math.min(
            sourceLimit,
            Math.max(0, (remainingRows - downstreamReserve - 3) / 3)
        );
        List<TokenRecord> sourceRecords;
        if (Test.isRunningTest() && testRawTokenSourceRecords != null) {
            // Replace only the OAuthToken read; retain sentinel and enrichment logic.
            sourceRecords = testRawTokenSourceRecords;
        } else {
            Integer sourceQueryLimit = getSourceQueryLimit(sourceLimit);
            List<OAuthToken> rawTokens = [
                SELECT AppName, CreatedDate, LastUsedDate, UseCount, UserId
                FROM OAuthToken
                WITH USER_MODE
                ORDER BY AppName
                LIMIT :sourceQueryLimit
            ];
            sourceRecords = new List<TokenRecord>();
            for (OAuthToken tokenRecord : rawTokens) {
                TokenRecord record = new TokenRecord();
                record.appName = String.isBlank(tokenRecord.AppName)
                    ? 'Unknown OAuth App'
                    : tokenRecord.AppName;
                record.userId = tokenRecord.UserId;
                record.createdDate = tokenRecord.CreatedDate;
                record.lastUsedDate = tokenRecord.LastUsedDate;
                record.useCount = tokenRecord.UseCount == null
                    ? 0
                    : tokenRecord.UseCount;
                sourceRecords.add(record);
            }
        }
        result = trimTokenRecords(sourceRecords, sourceLimit);

        Set<Id> userIds = new Set<Id>();
        for (TokenRecord record : result.records) {
            if (record.userId != null) {
                userIds.add(record.userId);
            }
        }
        Integer userLimit = userIds.size();
        Map<Id, User> usersById = new Map<Id, User>();
        if (!userIds.isEmpty()) {
            // Preserve the login sentinel, scan read and downstream writes.
            if (
                getRemainingQueryRows() <
                (2 * userLimit) + downstreamReserve + 2
            ) {
                return unavailableEnrichment(result);
            }
            usersById = new Map<Id, User>(
                [
                    SELECT Id, Name, Username, IsActive
                    FROM User
                    WHERE Id IN :userIds
                    WITH USER_MODE
                    LIMIT :userLimit
                ]
            );
            if (getRemainingQueryRows() < userLimit + downstreamReserve + 2) {
                return unavailableEnrichment(result);
            }
        }
        Map<Id, Boolean> frozenByUserId = getFrozenStatusByUserId(userIds);
        if (frozenByUserId == null) {
            return unavailableEnrichment(result);
        }
        for (TokenRecord record : result.records) {
            User userRecord = usersById.get(record.userId);
            record.displayName = userRecord == null ? null : userRecord.Name;
            record.username = userRecord == null ? null : userRecord.Username;
            record.userActive = userRecord == null ? null : userRecord.IsActive;
            record.userFrozen = frozenByUserId.containsKey(record.userId)
                ? frozenByUserId.get(record.userId)
                : false;
        }
        return result;
    }

    @TestVisible
    private static Integer getSourceQueryLimit(Integer sourceLimit) {
        return (sourceLimit == null ? 0 : Math.max(0, sourceLimit)) + 1;
    }

    private static TokenSourceResult unavailableEnrichment(
        TokenSourceResult result
    ) {
        result.records.clear();
        result.capacityTruncated = true;
        result.enrichmentUnavailable = true;
        return result;
    }

    @TestVisible
    private static Integer getRemainingQueryRows() {
        if (Test.isRunningTest() && testRemainingQueryRows != null) {
            if (
                testRemainingQueryRowsIndex == null ||
                testRemainingQueryRowsIndex < 0 ||
                testRemainingQueryRowsIndex >= testRemainingQueryRows.size()
            ) {
                return 0;
            }
            Integer supplied = testRemainingQueryRows[
                testRemainingQueryRowsIndex
            ];
            testRemainingQueryRowsIndex++;
            return supplied == null ? 0 : Math.max(0, supplied);
        }
        return Math.max(0, Limits.getLimitQueryRows() - Limits.getQueryRows());
    }

    private static TokenSourceResult trimTokenRecords(
        List<TokenRecord> records,
        Integer sourceLimit
    ) {
        TokenSourceResult result = new TokenSourceResult();
        if (records == null) {
            return null;
        }
        result.capacityTruncated = records.size() > sourceLimit;
        Integer retainedCount = Math.min(records.size(), sourceLimit);
        for (Integer index = 0; index < retainedCount; index++) {
            TokenRecord supplied = records[index];
            TokenRecord record = new TokenRecord();
            record.appName = supplied.appName;
            record.userId = supplied.userId;
            record.createdDate = supplied.createdDate;
            record.lastUsedDate = supplied.lastUsedDate;
            record.useCount = supplied.useCount;
            result.records.add(record);
        }
        return result;
    }

    private static Map<Id, Boolean> getFrozenStatusByUserId(Set<Id> userIds) {
        Map<Id, Boolean> frozenByUserId = new Map<Id, Boolean>();

        if (userIds.isEmpty()) {
            return frozenByUserId;
        }

        Integer userLimit = userIds.size();
        Integer loginQueryLimit = userLimit + 1;
        List<UserLogin> loginRecords = Test.isRunningTest() &&
            testUserLoginRecords != null
            ? testUserLoginRecords
            : [
                  SELECT UserId, IsFrozen
                  FROM UserLogin
                  WHERE UserId IN :userIds
                  WITH USER_MODE
                  LIMIT :loginQueryLimit
              ];
        if (loginRecords.size() > userLimit) {
            // An incomplete login population must never imply unfrozen users.
            return null;
        }
        for (UserLogin loginRecord : loginRecords) {
            frozenByUserId.put(loginRecord.UserId, loginRecord.IsFrozen);
        }

        return frozenByUserId;
    }

    @TestVisible
    private static ConnectedAssetResult getConnectedAssetsByName() {
        ConnectedAssetResult result = new ConnectedAssetResult();
        Integer remainingRows = getRemainingQueryRows();
        // Reserve the inventory sentinel, possible source-org fallback and
        // all mandatory downstream reads before considering shell enrichment.
        Integer reservedRows = getDownstreamQueryRowReserve();
        if (remainingRows < reservedRows + 1) {
            result.capacityTruncated = true;
            return result;
        }
        Integer retainedAllowance = remainingRows - reservedRows - 1;
        Integer queryLimit = retainedAllowance + 1;

        List<Security_Asset_Source__c> sourceRecords = [
            SELECT
                Id,
                SecurityAsset__c,
                SourceRecordName__c,
                SourceObjectApiName__c,
                SourceType__c
            FROM Security_Asset_Source__c
            WHERE
                SourceType__c = :CONNECTED_APP_SOURCE_TYPE
                AND SourceObjectApiName__c = :CONNECTED_APPLICATION_SOURCE_OBJECT
            WITH USER_MODE
            ORDER BY Id
            LIMIT :queryLimit
        ];
        result.capacityTruncated = sourceRecords.size() > retainedAllowance;
        if (result.capacityTruncated) {
            return result;
        }
        for (Security_Asset_Source__c sourceRecord : sourceRecords) {
            if (!String.isBlank(sourceRecord.SourceRecordName__c)) {
                result.assetsByName.put(
                    normaliseName(sourceRecord.SourceRecordName__c),
                    sourceRecord
                );
            }
        }

        return result;
    }

    private static Map<String, Security_Asset_Source__c> ensureOAuthShellAssetsByName(
        Security_Scan__c scanRecord,
        List<TokenRecord> tokenRecords,
        Map<String, Security_Asset_Source__c> connectedAssetsByName,
        Integer shellAppLimit
    ) {
        Map<String, Security_Asset_Source__c> shellSourcesByName = new Map<String, Security_Asset_Source__c>();

        if (
            SecurityObservatoryExposurePolicy.isTopIssues(
                scanRecord == null ? null : scanRecord.EffectiveEvidenceLevel__c
            ) ||
            shellAppLimit == null ||
            shellAppLimit <= 0 ||
            tokenRecords == null ||
            tokenRecords.isEmpty()
        ) {
            return shellSourcesByName;
        }

        String orgId = getSourceOrgId(scanRecord);
        Map<String, String> appNameByNormalisedName = new Map<String, String>();
        Map<String, String> assetKeyByNormalisedName = new Map<String, String>();
        Set<String> assetKeys = new Set<String>();

        for (TokenRecord tokenRecord : tokenRecords) {
            String appName = getSafeObservedAppName(
                tokenRecord == null ? null : tokenRecord.appName
            );
            String normalisedName = normaliseName(appName);

            if (
                String.isBlank(normalisedName) ||
                connectedAssetsByName.containsKey(normalisedName) ||
                appNameByNormalisedName.containsKey(normalisedName)
            ) {
                continue;
            }

            if (appNameByNormalisedName.size() >= shellAppLimit) {
                break;
            }

            String assetKey = buildOAuthShellAssetKey(orgId, normalisedName);
            appNameByNormalisedName.put(normalisedName, appName);
            assetKeyByNormalisedName.put(normalisedName, assetKey);
            assetKeys.add(assetKey);
        }

        if (assetKeys.isEmpty()) {
            return shellSourcesByName;
        }

        Map<String, Security_Asset__c> existingAssetsByKey = getOAuthShellAssetsByKey(
            assetKeys
        );
        upsertOAuthShellAssets(
            orgId,
            appNameByNormalisedName,
            assetKeyByNormalisedName,
            existingAssetsByKey
        );

        Map<String, Security_Asset__c> refreshedAssetsByKey = getOAuthShellAssetsByKey(
            assetKeys
        );
        Set<String> sourceKeys = upsertOAuthShellSources(
            scanRecord,
            orgId,
            appNameByNormalisedName,
            assetKeyByNormalisedName,
            refreshedAssetsByKey
        );

        Integer sourceLimit = sourceKeys.size();
        for (Security_Asset_Source__c sourceRecord : [
            SELECT
                Id,
                SecurityAsset__c,
                SourceRecordName__c,
                SourceObjectApiName__c,
                SourceType__c
            FROM Security_Asset_Source__c
            WHERE AssetSourceKey__c IN :sourceKeys
            WITH USER_MODE
            LIMIT :sourceLimit
        ]) {
            if (!String.isBlank(sourceRecord.SourceRecordName__c)) {
                shellSourcesByName.put(
                    normaliseName(sourceRecord.SourceRecordName__c),
                    sourceRecord
                );
            }
        }

        return shellSourcesByName;
    }

    private static void applyAssetsToUsageAggregates(
        Map<String, UsageAggregate> usageByKey,
        Map<String, Security_Asset_Source__c> assetsByName
    ) {
        if (usageByKey == null || assetsByName == null) {
            return;
        }

        for (UsageAggregate aggregateRecord : usageByKey.values()) {
            if (aggregateRecord != null) {
                aggregateRecord.assetRecord = assetsByName.get(
                    normaliseName(aggregateRecord.appName)
                );
            }
        }
    }

    private static Map<String, Security_Asset__c> getOAuthShellAssetsByKey(
        Set<String> assetKeys
    ) {
        Map<String, Security_Asset__c> assetsByKey = new Map<String, Security_Asset__c>();

        if (assetKeys == null || assetKeys.isEmpty()) {
            return assetsByKey;
        }

        Integer assetLimit = assetKeys.size();
        for (Security_Asset__c assetRecord : [
            SELECT
                Id,
                Name,
                AssetKey__c,
                AssetType__c,
                AssetStatus__c,
                RiskLevel__c,
                AuthenticationType__c,
                CurrentSnapshotHash__c,
                FirstSeenAt__c,
                LastSeenAt__c,
                LastChangedAt__c
            FROM Security_Asset__c
            WHERE AssetKey__c IN :assetKeys
            WITH USER_MODE
            LIMIT :assetLimit
        ]) {
            assetsByKey.put(assetRecord.AssetKey__c, assetRecord);
        }

        return assetsByKey;
    }

    private static void upsertOAuthShellAssets(
        String orgId,
        Map<String, String> appNameByNormalisedName,
        Map<String, String> assetKeyByNormalisedName,
        Map<String, Security_Asset__c> existingAssetsByKey
    ) {
        List<Security_Asset__c> assetsToInsert = new List<Security_Asset__c>();
        List<Security_Asset__c> assetsToUpdate = new List<Security_Asset__c>();
        Datetime nowValue = System.now();

        for (String normalisedName : appNameByNormalisedName.keySet()) {
            String assetKey = assetKeyByNormalisedName.get(normalisedName);
            String appName = appNameByNormalisedName.get(normalisedName);
            String snapshotHash = buildOAuthShellSnapshotHash(
                orgId,
                assetKey,
                appName
            );
            Security_Asset__c existingAsset = existingAssetsByKey.get(assetKey);

            if (existingAsset == null) {
                Security_Asset__c newAsset = new Security_Asset__c();
                applyOAuthShellAsset(newAsset, assetKey, appName, snapshotHash);
                newAsset.FirstSeenAt__c = nowValue;
                newAsset.LastSeenAt__c = nowValue;
                newAsset.LastChangedAt__c = nowValue;
                assetsToInsert.add(newAsset);
            } else {
                Boolean changed =
                    existingAsset.CurrentSnapshotHash__c != snapshotHash ||
                    existingAsset.Name != appName.left(80) ||
                    existingAsset.AssetType__c != OAUTH_CLIENT_ASSET_TYPE ||
                    existingAsset.AssetStatus__c != 'Unknown' ||
                    existingAsset.RiskLevel__c != 'Unknown' ||
                    existingAsset.AuthenticationType__c != 'OAuth 2.0';

                applyOAuthShellAsset(
                    existingAsset,
                    assetKey,
                    appName,
                    snapshotHash
                );
                existingAsset.LastSeenAt__c = nowValue;
                if (changed) {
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

    private static void applyOAuthShellAsset(
        Security_Asset__c assetRecord,
        String assetKey,
        String appName,
        String snapshotHash
    ) {
        assetRecord.Name = appName.left(80);
        assetRecord.AssetKey__c = assetKey;
        assetRecord.AssetType__c = OAUTH_CLIENT_ASSET_TYPE;
        assetRecord.AssetStatus__c = 'Unknown';
        assetRecord.RiskLevel__c = 'Unknown';
        assetRecord.AuthenticationType__c = 'OAuth 2.0';
        assetRecord.ExternalSystem__c = 'Salesforce';
        assetRecord.CurrentSnapshotHash__c = snapshotHash;
    }

    private static Set<String> upsertOAuthShellSources(
        Security_Scan__c scanRecord,
        String orgId,
        Map<String, String> appNameByNormalisedName,
        Map<String, String> assetKeyByNormalisedName,
        Map<String, Security_Asset__c> assetsByKey
    ) {
        List<SecurityAssetSourceService.SourceInput> sourceInputs = new List<SecurityAssetSourceService.SourceInput>();
        Set<String> sourceKeys = new Set<String>();

        for (String normalisedName : appNameByNormalisedName.keySet()) {
            String appName = appNameByNormalisedName.get(normalisedName);
            String assetKey = assetKeyByNormalisedName.get(normalisedName);
            String sourceKey = buildOAuthShellSourceKey(orgId, assetKey);
            Security_Asset__c parentAsset = assetsByKey.get(assetKey);

            SecurityAssetSourceService.SourceInput sourceInput = new SecurityAssetSourceService.SourceInput();
            sourceInput.assetSourceKey = sourceKey;
            sourceInput.securityAssetId = parentAsset == null
                ? null
                : parentAsset.Id;
            sourceInput.sourceOrgId = orgId;
            sourceInput.sourceOrgName = String.isBlank(
                    scanRecord.SourceOrgName__c
                )
                ? 'Current Salesforce Org'
                : scanRecord.SourceOrgName__c;
            sourceInput.sourceOrgType = 'Sandbox';
            sourceInput.sourceOrgRecordId = scanRecord.Source_Org__c;
            sourceInput.sourceType = OAUTH_TOKEN_SOURCE_TYPE;
            sourceInput.sourceObjectApiName = OAUTH_TOKEN_SOURCE_OBJECT;
            sourceInput.sourceRecordId = null;
            sourceInput.sourceRecordName = appName;
            sourceInput.sourceDeveloperName = null;
            sourceInput.sourceStatus = 'Unknown';
            sourceInput.namespacePrefix = null;
            sourceInput.snapshotHash = parentAsset == null
                ? buildOAuthShellSnapshotHash(orgId, assetKey, appName)
                : parentAsset.CurrentSnapshotHash__c;
            sourceInput.evidence = buildOAuthShellSourceEvidence(appName);
            sourceInput.retainUntil = Date.today().addDays(365);

            sourceInputs.add(sourceInput);
            sourceKeys.add(sourceKey);
        }

        SecurityAssetSourceService.upsertSources(sourceInputs);
        return sourceKeys;
    }

    @TestVisible
    private static String buildOAuthShellAssetKey(
        String orgId,
        String normalisedAppName
    ) {
        String fingerprintSource =
            String.valueOf(orgId) +
            '|' +
            String.valueOf(normalisedAppName);
        String fingerprint = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(fingerprintSource))
        );
        return OAUTH_TOKEN_SOURCE_OBJECT + ':' + fingerprint.left(32);
    }

    private static String buildOAuthShellSourceKey(
        String orgId,
        String assetKey
    ) {
        return (String.valueOf(orgId) +
            '|' +
            OAUTH_TOKEN_SOURCE_OBJECT +
            '|' +
            assetKey)
            .left(255);
    }

    private static String buildOAuthShellSnapshotHash(
        String orgId,
        String assetKey,
        String appName
    ) {
        String source =
            String.valueOf(orgId) +
            '|' +
            String.valueOf(assetKey) +
            '|' +
            String.valueOf(appName) +
            '|' +
            OAUTH_CLIENT_ASSET_TYPE +
            '|Unknown|OAuth 2.0';
        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildOAuthShellSourceEvidence(String appName) {
        return (OAUTH_USAGE_OBSERVED +
            '. App=' +
            appName +
            '. ' +
            CONNECTED_APP_METADATA_NOT_RETURNED +
            '. ' +
            METADATA_GAP +
            '. ' +
            NOT_EVALUATED_CONNECTED_APP_METADATA +
            '. ' +
            MATCHED_BY_OBSERVED_APP_NAME +
            '. Token values are not stored.')
            .left(32768);
    }

    private static Map<String, UsageAggregate> buildUsageAggregates(
        List<TokenRecord> tokenRecords,
        Map<String, Security_Asset_Source__c> assetsByName
    ) {
        Map<String, UsageAggregate> usageByKey = new Map<String, UsageAggregate>();

        for (TokenRecord tokenRecord : tokenRecords) {
            String appName = getSafeObservedAppName(tokenRecord.appName);
            String userKey = tokenRecord.userId == null
                ? String.valueOf(tokenRecord.username)
                : String.valueOf(tokenRecord.userId);
            String aggregateKey = normaliseName(appName) + '|' + userKey;

            if (!usageByKey.containsKey(aggregateKey)) {
                UsageAggregate aggregateRecord = new UsageAggregate();
                aggregateRecord.appName = appName;
                aggregateRecord.userId = tokenRecord.userId;
                aggregateRecord.username = tokenRecord.username;
                aggregateRecord.userActive = tokenRecord.userActive == null
                    ? true
                    : tokenRecord.userActive;
                aggregateRecord.userFrozen = tokenRecord.userFrozen == null
                    ? false
                    : tokenRecord.userFrozen;
                aggregateRecord.assetRecord = assetsByName.get(
                    normaliseName(appName)
                );
                usageByKey.put(aggregateKey, aggregateRecord);
            }

            UsageAggregate aggregateRecord = usageByKey.get(aggregateKey);
            aggregateRecord.tokenCount++;
            aggregateRecord.totalUseCount += tokenRecord.useCount == null
                ? 0
                : tokenRecord.useCount;

            if (
                aggregateRecord.oldestCreatedAt == null ||
                tokenRecord.createdDate < aggregateRecord.oldestCreatedAt
            ) {
                aggregateRecord.oldestCreatedAt = tokenRecord.createdDate;
            }

            if (
                tokenRecord.lastUsedDate != null &&
                (aggregateRecord.newestLastUsedAt == null ||
                tokenRecord.lastUsedDate > aggregateRecord.newestLastUsedAt)
            ) {
                aggregateRecord.newestLastUsedAt = tokenRecord.lastUsedDate;
            }

            if (isStale(tokenRecord)) {
                aggregateRecord.hasStaleToken = true;
            } else {
                aggregateRecord.hasActiveToken = true;
            }
        }

        return usageByKey;
    }

    private static void insertMetrics(
        Id securityScanId,
        Date scanDate,
        Integer activeTokenCount,
        Integer staleTokenCount,
        Integer inactiveUserTokenCount,
        Integer inactiveUsersWithTokenCount,
        Integer appsWithTokensCount
    ) {
        List<Security_Metric__c> metrics = new List<Security_Metric__c>();

        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'oauth.active_token_count',
                'Active OAuth Tokens',
                activeTokenCount,
                'Info',
                20
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'oauth.stale_token_count',
                'Stale OAuth Tokens',
                staleTokenCount,
                staleTokenCount > 0 ? 'High' : 'None',
                21
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                INACTIVE_OAUTH_USER_METRIC_KEY,
                'Inactive or Frozen Users With OAuth App Authorisations',
                inactiveUsersWithTokenCount,
                inactiveUsersWithTokenCount > 0 ? 'Critical' : 'None',
                22
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                INACTIVE_OAUTH_AUTHORIZATION_METRIC_KEY,
                'OAuth App Authorisations For Inactive or Frozen Users',
                inactiveUserTokenCount,
                inactiveUserTokenCount > 0 ? 'Critical' : 'None',
                23
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'oauth.apps_with_tokens_count',
                'Apps With OAuth Tokens',
                appsWithTokensCount,
                'Info',
                24
            )
        );

        if (!metrics.isEmpty()) {
            Database.insert(metrics, AccessLevel.USER_MODE);
        }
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
        metricRecord.Section__c = 'OAuth';
        metricRecord.MetricKey__c = metricKey;
        metricRecord.MetricLabel__c = metricLabel;
        metricRecord.MetricType__c = 'Count';
        metricRecord.NumberValue__c = value;
        metricRecord.Severity__c = severity;
        metricRecord.DisplayOrder__c = displayOrder;
        metricRecord.Evidence__c = 'OAuth token summary from the caller-visible source population. A zero count is not proof of zero organisation-wide exposure. Token values are not stored.';
        metricRecord.Recommendation__c = 'Review stale tokens, inactive or frozen user authorisations and apps with unexpected OAuth usage.';
        return metricRecord;
    }

    private static Integer insertUsageRows(
        Id securityScanId,
        Date scanDate,
        List<TokenRecord> tokenRecords,
        Map<String, Security_Asset_Source__c> assetsByName
    ) {
        List<Security_Asset_Usage__c> usageRows = new List<Security_Asset_Usage__c>();
        Integer rowCount = 0;

        for (TokenRecord tokenRecord : tokenRecords) {
            if (rowCount >= MAX_USAGE_ROWS) {
                break;
            }

            String appName = getSafeObservedAppName(tokenRecord.appName);
            Security_Asset_Source__c assetRecord = assetsByName.get(
                normaliseName(appName)
            );
            Security_Asset_Usage__c usageRecord = new Security_Asset_Usage__c();
            usageRecord.SecurityScan__c = securityScanId;
            usageRecord.SecurityAsset__c = assetRecord == null
                ? null
                : assetRecord.SecurityAsset__c;
            usageRecord.ScanDate__c = scanDate;
            usageRecord.User__c = tokenRecord.userId;
            usageRecord.Username__c = tokenRecord.username;
            usageRecord.UserActive__c = tokenRecord.userActive;
            usageRecord.UserFrozen__c = tokenRecord.userFrozen;
            usageRecord.UsageType__c = 'OAuth Token';
            usageRecord.UsageStatus__c = getAuthorisationUsageStatus(
                tokenRecord
            );
            usageRecord.LicenceSource__c = 'None';
            usageRecord.LicenceName__c = appName;
            usageRecord.SourceObjectApiName__c = 'OAuthToken';
            usageRecord.LastUsedAt__c = tokenRecord.lastUsedDate;
            usageRecord.UseCount__c = tokenRecord.useCount == null
                ? 0
                : tokenRecord.useCount;
            usageRecord.ExpectedForRole__c = false;
            usageRecord.AccessMismatch__c = false;
            usageRecord.RiskLevel__c = getTokenUsageRiskLevel(tokenRecord);
            usageRecord.Evidence__c =
                OAUTH_AUTHORIZATION_EVIDENCE_PREFIX +
                ' App=' +
                appName +
                '; User=' +
                String.valueOf(tokenRecord.username) +
                '; UserActive=' +
                String.valueOf(tokenRecord.userActive) +
                '; UserFrozen=' +
                String.valueOf(tokenRecord.userFrozen) +
                '; Created=' +
                String.valueOf(tokenRecord.createdDate) +
                '; Last Used=' +
                String.valueOf(tokenRecord.lastUsedDate) +
                getOAuthShellEvidenceSuffix(assetRecord) +
                '. Token values are not stored.';

            usageRows.add(usageRecord);
            rowCount++;
        }

        if (!usageRows.isEmpty()) {
            Database.insert(usageRows, AccessLevel.USER_MODE);
        }

        return usageRows.size();
    }

    private static Integer getReservedFindingRowCount(
        List<UsageAggregate> usageAggregates
    ) {
        Integer rowCount = 0;
        if (usageAggregates == null) {
            return rowCount;
        }

        for (UsageAggregate aggregateRecord : usageAggregates) {
            if (rowCount >= MAX_FINDINGS) {
                break;
            }

            if (
                aggregateRecord.hasStaleToken &&
                !aggregateRecord.hasActiveToken &&
                SecurityObservatoryExposurePolicy.shouldStoreOAuthFinding(
                    'High',
                    'oauth.stale_token_90_days'
                )
            ) {
                rowCount++;
            }

            if (
                rowCount < MAX_FINDINGS &&
                isInactiveOrFrozen(
                    aggregateRecord.userActive,
                    aggregateRecord.userFrozen
                ) &&
                SecurityObservatoryExposurePolicy.shouldStoreOAuthFinding(
                    'Critical',
                    INACTIVE_OAUTH_FINDING_RULE_KEY
                )
            ) {
                rowCount++;
            }
        }

        return rowCount;
    }

    private static Integer getReservedInactiveDetailRowCount(
        List<TokenRecord> tokenRecords
    ) {
        if (
            tokenRecords == null ||
            !SecurityObservatoryExposurePolicy.shouldStoreOAuthInactiveUserDetail()
        ) {
            return 0;
        }

        Integer rowCount = 0;
        for (TokenRecord tokenRecord : tokenRecords) {
            if (rowCount >= MAX_DETAIL_ROWS) {
                break;
            }

            if (
                isInactiveOrFrozen(
                    tokenRecord.userActive,
                    tokenRecord.userFrozen
                )
            ) {
                rowCount++;
            }
        }

        return rowCount;
    }

    // OAuth may be the final scanner in a selective plan. Preserve both the
    // successful completion path and the failure path, using the source-bound
    // family catalogue and SBS parser control ceiling.
    @TestVisible
    private static Integer getPostScannerDmlReserveRows() {
        Integer successfulCompletionRows =
            SCAN_STATUS_DML_ROWS +
            SCANNER_FAMILY_STATUS_DML_ROWS +
            (2 * SecuritySbsControlOutcomeWriterService.MAX_CONTROL_COUNT) +
            FINAL_RETENTION_STATE_DML_ROWS;
        Integer failureCompletionRows =
            SCAN_STATUS_DML_ROWS + SCANNER_FAMILY_STATUS_DML_ROWS;
        return SCAN_STATUS_DML_ROWS +
            successfulCompletionRows +
            failureCompletionRows +
            SOURCE_ORG_HELPER_DML_ROWS;
    }

    private static Integer getDmlRowsUsed() {
        // The test seam represents rows already used by another caller, while
        // actual test writes must continue to advance the live count.
        return Limits.getDmlRows() +
            (Test.isRunningTest() && testDmlRowsUsed != null
                ? testDmlRowsUsed
                : 0);
    }

    @TestVisible
    private static void assertMandatoryDmlHeadroom(
        Integer observedCount,
        Integer reservedFutureDmlRows,
        Boolean shouldStoreUsage
    ) {
        Integer coverageRows = shouldStoreUsage == true &&
            observedCount != null &&
            observedCount > 0
            ? 1
            : 0;
        Integer mandatoryRows =
            OAUTH_METRIC_DML_ROWS +
            Math.max(
                0,
                reservedFutureDmlRows == null ? 0 : reservedFutureDmlRows
            ) +
            coverageRows +
            getPostScannerDmlReserveRows();
        if (Limits.getLimitDmlRows() - getDmlRowsUsed() < mandatoryRows) {
            throw new OAuthTokenScannerException(
                'OAuth scanner could not preserve required DML headroom.'
            );
        }
    }

    @TestVisible
    private static Integer getRetainedUsageRowLimit(
        Integer observedCount,
        Integer reservedFutureDmlRows
    ) {
        if (observedCount == null || observedCount <= 0) {
            return 0;
        }

        Integer availableRows =
            Limits.getLimitDmlRows() -
            getDmlRowsUsed() -
            Math.max(
                0,
                reservedFutureDmlRows == null ? 0 : reservedFutureDmlRows
            ) -
            getPostScannerDmlReserveRows();
        return Math.max(
            0,
            Math.min(MAX_USAGE_ROWS, Math.min(observedCount, availableRows))
        );
    }

    @TestVisible
    private static Integer getOAuthShellAppLimit(
        Integer retainedUsageRows,
        Integer reservedFutureDmlRows
    ) {
        if (retainedUsageRows == null || retainedUsageRows <= 0) {
            return 0;
        }

        Integer shellDmlBudget =
            Limits.getLimitDmlRows() -
            getDmlRowsUsed() -
            retainedUsageRows -
            Math.max(
                0,
                reservedFutureDmlRows == null ? 0 : reservedFutureDmlRows
            ) -
            getPostScannerDmlReserveRows();
        return Math.max(0, shellDmlBudget / OAUTH_SHELL_DML_ROWS_PER_APP);
    }

    @TestVisible
    private static Integer getDownstreamQueryRowReserve() {
        // Output triggers read one scan row per 200-record DML batch. Reserve
        // every bounded batch plus the separately inserted coverage detail:
        // metrics 1 + usage 40 + findings 5 + inactive detail 5 + coverage 1.
        // The cached source-org fallback costs at most five rows once, whether
        // first reached by an output trigger or shell provenance. D = 57.
        return ((OAUTH_METRIC_DML_ROWS + DML_TRIGGER_BATCH_SIZE - 1) /
            DML_TRIGGER_BATCH_SIZE) +
            ((MAX_USAGE_ROWS + DML_TRIGGER_BATCH_SIZE - 1) /
            DML_TRIGGER_BATCH_SIZE) +
            ((MAX_FINDINGS + DML_TRIGGER_BATCH_SIZE - 1) /
            DML_TRIGGER_BATCH_SIZE) +
            ((MAX_DETAIL_ROWS + DML_TRIGGER_BATCH_SIZE - 1) /
            DML_TRIGGER_BATCH_SIZE) +
            1 +
            SOURCE_ORG_FALLBACK_QUERY_ROWS;
    }

    @TestVisible
    private static Integer getOAuthShellQueryAppLimit() {
        // Both key fields are unique external IDs. The two asset reads and
        // two source reads return at most four rows per shell app. D already
        // includes the shared source-org fallback and mandatory output reads.
        return Math.max(
            0,
            (getRemainingQueryRows() - getDownstreamQueryRowReserve()) / 4
        );
    }

    private static Integer getUnmatchedShellAppCount(
        List<TokenRecord> tokenRecords,
        Map<String, Security_Asset_Source__c> connectedAssetsByName
    ) {
        Set<String> unmatchedNames = new Set<String>();
        for (TokenRecord tokenRecord : tokenRecords) {
            String normalisedName = normaliseName(
                getSafeObservedAppName(
                    tokenRecord == null ? null : tokenRecord.appName
                )
            );
            if (
                !String.isBlank(normalisedName) &&
                !connectedAssetsByName.containsKey(normalisedName)
            ) {
                unmatchedNames.add(normalisedName);
            }
        }
        return unmatchedNames.size();
    }

    private static void insertRetentionCoverageDetail(
        Security_Scan__c scanRecord,
        Integer observedCount,
        Integer retainedCount
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scanRecord.Id;
        detail.DetailKey__c =
            'oauth_authorisation_source_coverage_gap:' +
            String.valueOf(scanRecord.Id);
        detail.Section__c = 'OAuth';
        detail.MetricKey__c = OAUTH_SOURCE_COVERAGE_GAP_METRIC_KEY;
        detail.DetailType__c = 'Source Coverage Check';
        detail.SubjectName__c = 'OAuth authorisations';
        detail.SourceObjectApiName__c = OAUTH_TOKEN_SOURCE_OBJECT;
        detail.SourceRecordName__c = 'OAuthToken source';
        detail.Status__c = 'incomplete';
        detail.ApiType__c = CAPACITY_TRUNCATED_REASON;
        detail.Count__c = retainedCount;
        detail.RiskLevel__c = 'Medium';
        detail.Evidence__c =
            'Observed ' +
            observedCount +
            ' OAuth authorisations and retained ' +
            retainedCount +
            ' safe per-authorisation evidence rows. OAuth metrics and findings use the full observed bounded source population.';
        detail.Recommendation__c = 'Review retained OAuth authorisation evidence as incomplete and rerun with sufficient transaction capacity when complete retained detail is required.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = scanRecord.RetainUntil__c == null
            ? Date.today().addDays(365)
            : scanRecord.RetainUntil__c;
        detail.Source_Org__c = scanRecord.Source_Org__c;
        Database.insert(detail, AccessLevel.USER_MODE);
    }

    private static Integer insertFindings(
        Id securityScanId,
        Date scanDate,
        List<UsageAggregate> usageAggregates
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();
        Integer findingCount = 0;

        for (UsageAggregate aggregateRecord : usageAggregates) {
            if (findingCount >= MAX_FINDINGS) {
                break;
            }

            if (
                aggregateRecord.hasStaleToken && !aggregateRecord.hasActiveToken
            ) {
                if (
                    SecurityObservatoryExposurePolicy.shouldStoreOAuthFinding(
                        'High',
                        'oauth.stale_token_90_days'
                    )
                ) {
                    findings.add(
                        buildFinding(
                            securityScanId,
                            scanDate,
                            aggregateRecord,
                            'oauth.stale_token_90_days',
                            'Stale OAuth token over 90 days',
                            'OAuth token access appears stale for app ' +
                                aggregateRecord.appName +
                                '.',
                            'Review the token, confirm whether the app is still required, and revoke stale access only through an approved manual process.'
                        )
                    );
                    findingCount++;
                }
            }

            if (findingCount >= MAX_FINDINGS) {
                break;
            }

            if (
                isInactiveOrFrozen(
                    aggregateRecord.userActive,
                    aggregateRecord.userFrozen
                )
            ) {
                if (
                    SecurityObservatoryExposurePolicy.shouldStoreOAuthFinding(
                        'Critical',
                        INACTIVE_OAUTH_FINDING_RULE_KEY
                    )
                ) {
                    findings.add(
                        buildFinding(
                            securityScanId,
                            scanDate,
                            aggregateRecord,
                            INACTIVE_OAUTH_FINDING_RULE_KEY,
                            getUserPostureLabel(
                                aggregateRecord.userActive,
                                aggregateRecord.userFrozen
                            ) + ' user has OAuth app authorisation',
                            'OAuth app authorisation is linked to ' +
                                (aggregateRecord.userActive == false
                                    ? 'an '
                                    : 'a ') +
                                getUserPostureLabel(
                                        aggregateRecord.userActive,
                                        aggregateRecord.userFrozen
                                    )
                                    .toLowerCase() +
                                ' user for app ' +
                                aggregateRecord.appName +
                                '.',
                            'Review Connected Apps OAuth Usage and revoke unexpected grants for inactive or frozen users through an approved manual process.'
                        )
                    );
                    findingCount++;
                }
            }
        }

        findings = SecurityObservatoryExposurePolicy.retainHighestPriorityFindings(
            findings
        );
        if (!findings.isEmpty()) {
            Database.insert(findings, AccessLevel.USER_MODE);
        }

        return findings.size();
    }

    private static Security_Finding__c buildFinding(
        Id securityScanId,
        Date scanDate,
        UsageAggregate aggregateRecord,
        String ruleKey,
        String title,
        String evidence,
        String recommendation
    ) {
        String fingerprintSource =
            ruleKey +
            '|' +
            String.valueOf(aggregateRecord.appName) +
            '|' +
            getUserKey(aggregateRecord.userId, aggregateRecord.username);

        String fingerprint = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(fingerprintSource))
        );

        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = securityScanId;
        finding.SecurityAsset__c = aggregateRecord.assetRecord == null
            ? null
            : aggregateRecord.assetRecord.SecurityAsset__c;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = ruleKey + ':' + fingerprint.left(24);
        finding.FindingFingerprint__c = fingerprint;
        finding.Title__c = title;
        finding.Category__c = 'OAuth';
        finding.Severity__c = ruleKey == INACTIVE_OAUTH_FINDING_RULE_KEY
            ? 'Critical'
            : 'High';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = ruleKey == INACTIVE_OAUTH_FINDING_RULE_KEY
            ? 95
            : 80;
        finding.Evidence__c =
            evidence +
            ' User=' +
            String.valueOf(aggregateRecord.username) +
            '; Last Used=' +
            String.valueOf(aggregateRecord.newestLastUsedAt) +
            '; Token Count=' +
            aggregateRecord.tokenCount +
            getOAuthShellEvidenceSuffix(aggregateRecord) +
            '. Token values are not stored.';
        finding.Recommendation__c = recommendation;
        finding.SourceObjectApiName__c = OAUTH_TOKEN_SOURCE_OBJECT;
        finding.SourceRecordName__c = aggregateRecord.appName;
        finding.SubjectUser__c = aggregateRecord.userId;
        finding.SubjectUsername__c = aggregateRecord.username;
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static Integer insertInactiveUserTokenDetails(
        Id securityScanId,
        List<TokenRecord> tokenRecords
    ) {
        if (
            !SecurityObservatoryExposurePolicy.shouldStoreOAuthInactiveUserDetail()
        ) {
            return 0;
        }

        List<Security_Scan_Detail__c> detailRows = new List<Security_Scan_Detail__c>();
        Integer rowCount = 0;

        for (TokenRecord tokenRecord : tokenRecords) {
            if (rowCount >= MAX_DETAIL_ROWS) {
                break;
            }

            if (
                !isInactiveOrFrozen(
                    tokenRecord.userActive,
                    tokenRecord.userFrozen
                )
            ) {
                continue;
            }

            String appName = getSafeObservedAppName(tokenRecord.appName);
            String username = String.isBlank(tokenRecord.username)
                ? 'Unknown username'
                : tokenRecord.username;
            String detailSource =
                appName +
                '|' +
                getUserKey(tokenRecord.userId, username) +
                '|' +
                String.valueOf(tokenRecord.createdDate) +
                '|' +
                String.valueOf(tokenRecord.lastUsedDate);

            Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
            SecurityEvidenceType.setDetailType(detail, null);
            detail.SecurityScan__c = securityScanId;
            detail.DetailKey__c = buildDetailKey(
                securityScanId,
                'oauth.inactive_authorization',
                detailSource
            );
            detail.Section__c = 'OAuth';
            detail.MetricKey__c = INACTIVE_OAUTH_AUTHORIZATION_METRIC_KEY;
            detail.FindingKey__c = buildFindingKey(
                INACTIVE_OAUTH_FINDING_RULE_KEY,
                appName,
                tokenRecord.userId,
                username
            );
            String postureLabel = getUserPostureLabel(
                tokenRecord.userActive,
                tokenRecord.userFrozen
            );
            detail.DetailType__c = postureLabel + ' User OAuth Authorisation';
            detail.SubjectUser__c = tokenRecord.userId;
            detail.SubjectUsername__c = username;
            detail.SubjectName__c = String.isBlank(tokenRecord.displayName)
                ? username
                : tokenRecord.displayName;
            detail.UserActive__c = tokenRecord.userActive;
            detail.SourceObjectApiName__c = OAUTH_TOKEN_SOURCE_OBJECT;
            detail.SourceRecordName__c = appName;
            detail.Status__c = postureLabel + ' user authorisation';
            detail.LastObservedAt__c = tokenRecord.lastUsedDate == null
                ? tokenRecord.createdDate
                : tokenRecord.lastUsedDate;
            detail.Count__c = tokenRecord.useCount == null
                ? 0
                : tokenRecord.useCount;
            detail.Application__c = appName;
            detail.Platform__c = String.valueOf(tokenRecord.createdDate);
            detail.RiskLevel__c = 'Critical';
            detail.Evidence__c =
                postureLabel +
                ' user OAuth authorisation. App=' +
                appName +
                '; User=' +
                username +
                '; Name=' +
                String.valueOf(detail.SubjectName__c) +
                '; UserActive=' +
                String.valueOf(tokenRecord.userActive) +
                '; UserFrozen=' +
                String.valueOf(tokenRecord.userFrozen) +
                '; TokenCreated=' +
                String.valueOf(tokenRecord.createdDate) +
                '; LastUsed=' +
                String.valueOf(tokenRecord.lastUsedDate) +
                '; UseCount=' +
                String.valueOf(detail.Count__c) +
                '. Token values and token identifiers are not stored.';
            detail.Recommendation__c = 'Review Connected Apps OAuth Usage and revoke unexpected grants for inactive or frozen users through an approved manual process.';
            detail.SensitiveDataRedacted__c = true;
            detail.RetainUntil__c = Date.today().addDays(365);

            detailRows.add(detail);
            rowCount++;
        }

        detailRows = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
            detailRows
        );
        if (!detailRows.isEmpty()) {
            Database.insert(detailRows, AccessLevel.USER_MODE);
        }

        return detailRows.size();
    }

    private static void addMetricIfAllowed(
        List<Security_Metric__c> metrics,
        Security_Metric__c metricRecord
    ) {
        if (metricRecord == null) {
            return;
        }

        if (
            SecurityObservatoryExposurePolicy.shouldStoreOAuthMetric(
                metricRecord.MetricKey__c,
                metricRecord.Severity__c
            )
        ) {
            metrics.add(metricRecord);
        }
    }

    private static Boolean isInactiveOrFrozen(
        Boolean userActive,
        Boolean userFrozen
    ) {
        return userActive == false || userFrozen == true;
    }

    private static String getUserPostureLabel(
        Boolean userActive,
        Boolean userFrozen
    ) {
        if (userActive == false && userFrozen == true) {
            return 'Inactive and Frozen';
        }
        return userFrozen == true ? 'Frozen' : 'Inactive';
    }

    private static Boolean isStale(TokenRecord tokenRecord) {
        Datetime staleCutoff = System.now().addDays(-STALE_DAYS);

        if (tokenRecord.lastUsedDate != null) {
            return tokenRecord.lastUsedDate < staleCutoff;
        }

        return tokenRecord.createdDate != null &&
            tokenRecord.createdDate < staleCutoff;
    }

    private static String getAuthorisationUsageStatus(TokenRecord tokenRecord) {
        if (tokenRecord == null || tokenRecord.lastUsedDate == null) {
            return tokenRecord != null && isStale(tokenRecord)
                ? 'No recorded use (90+ days old)'
                : 'No recorded use';
        }

        return isStale(tokenRecord)
            ? 'Not used in 90+ days'
            : 'Used in last 90 days';
    }

    private static String getUsageRiskLevel(UsageAggregate aggregateRecord) {
        if (
            aggregateRecord.userActive == false ||
            aggregateRecord.userFrozen == true
        ) {
            return 'High';
        }

        if (aggregateRecord.hasStaleToken && !aggregateRecord.hasActiveToken) {
            return 'High';
        }

        return 'Info';
    }

    private static String getTokenUsageRiskLevel(TokenRecord tokenRecord) {
        if (
            tokenRecord != null &&
            isInactiveOrFrozen(tokenRecord.userActive, tokenRecord.userFrozen)
        ) {
            return 'High';
        }

        return tokenRecord != null && isStale(tokenRecord) ? 'High' : 'Info';
    }

    private static String getOAuthShellEvidenceSuffix(
        UsageAggregate aggregateRecord
    ) {
        return getOAuthShellEvidenceSuffix(
            aggregateRecord == null ? null : aggregateRecord.assetRecord
        );
    }

    private static String getOAuthShellEvidenceSuffix(
        Security_Asset_Source__c assetRecord
    ) {
        return isOAuthShellSource(assetRecord)
            ? '; ' +
              OAUTH_USAGE_OBSERVED +
              '; ' +
              CONNECTED_APP_METADATA_NOT_RETURNED +
              '; ' +
              METADATA_GAP +
              '; ' +
              NOT_EVALUATED_CONNECTED_APP_METADATA +
              '; ' +
              MATCHED_BY_OBSERVED_APP_NAME
            : '';
    }

    private static Boolean isOAuthShellSource(
        Security_Asset_Source__c sourceRecord
    ) {
        return sourceRecord != null &&
            sourceRecord.SourceType__c == OAUTH_TOKEN_SOURCE_TYPE &&
            sourceRecord.SourceObjectApiName__c == OAUTH_TOKEN_SOURCE_OBJECT;
    }

    private static String getSourceOrgId(Security_Scan__c scanRecord) {
        return scanRecord == null || String.isBlank(scanRecord.SourceOrgId__c)
            ? UserInfo.getOrganizationId()
            : scanRecord.SourceOrgId__c;
    }

    private static String getSafeObservedAppName(String value) {
        if (String.isBlank(value)) {
            return 'Unknown OAuth App';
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
            '(?i)authorization\\s*[:=]\\s*bearer\\s+[^\\s,;]+',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)access[_ -]?token|refresh[_ -]?token|session[_ -]?id|client[_ -]?secret',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b',
            '[redacted]'
        );
        safeValue = SecurityIpAddressSanitizer.redact(safeValue);
        safeValue = safeValue.replace('\r', ' ').replace('\n', ' ');
        safeValue = safeValue.replaceAll('\\s+', ' ').trim();
        return String.isBlank(safeValue)
            ? 'Unknown OAuth App'
            : safeValue.left(255);
    }

    private static String normaliseName(String value) {
        return getSafeObservedAppName(value).trim().toLowerCase();
    }

    private static String getUserKey(Id userId, String username) {
        return userId == null
            ? String.valueOf(username)
            : String.valueOf(userId);
    }

    private static String buildFindingKey(
        String ruleKey,
        String appName,
        Id userId,
        String username
    ) {
        String fingerprintSource =
            ruleKey +
            '|' +
            String.valueOf(appName) +
            '|' +
            getUserKey(userId, username);

        String fingerprint = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(fingerprintSource))
        );

        return ruleKey + ':' + fingerprint.left(24);
    }

    private static String buildDetailKey(
        Id securityScanId,
        String detailType,
        String detailSource
    ) {
        String fingerprint = EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(
                    String.valueOf(securityScanId) +
                        '|' +
                        detailType +
                        '|' +
                        String.valueOf(detailSource)
                )
            )
        );

        return detailType + ':' + fingerprint.left(40);
    }
}
