public inherited sharing class DataExfiltrationRiskScanner {
    private static final String SECTION = 'Users';
    private static final String VIEW_ALL_DATA_METRIC_KEY = 'data_exfiltration.users_with_view_all_data_count';
    private static final String MODIFY_ALL_DATA_METRIC_KEY = 'data_exfiltration.users_with_modify_all_data_count';
    private static final String EXPORT_REPORTS_METRIC_KEY = 'data_exfiltration.users_with_export_reports_count';
    private static final String WEEKLY_EXPORT_METRIC_KEY = 'data_exfiltration.users_with_weekly_data_export_count';
    private static final String QUERY_ALL_FILES_METRIC_KEY = 'data_exfiltration.users_with_query_all_files_count';
    private static final String HIGH_RISK_USERS_METRIC_KEY = 'data_exfiltration.high_risk_permission_users_count';
    private static final String STALE_OR_INACTIVE_METRIC_KEY = 'data_exfiltration.stale_or_inactive_high_risk_users_count';
    private static final String PROFILE_SOURCE_COVERAGE_GAP_METRIC_KEY = 'data_exfiltration.profile_source_coverage_gap';
    private static final String PERMISSION_SET_SOURCE_COVERAGE_GAP_METRIC_KEY = 'data_exfiltration.permission_set_source_coverage_gap';
    private static final String BROAD_DATA_RULE_KEY = 'data_exfiltration.active_non_admin_broad_data_permission';
    private static final String QUERY_ALL_FILES_RULE_KEY = 'data_exfiltration.query_all_files_access';
    private static final String EXPORT_RULE_KEY = 'data_exfiltration.export_permission_access';
    private static final String PROFILE_SOURCE_COVERAGE_RULE_KEY = 'data_exfiltration.profile_source_coverage_limited';
    private static final String PERMISSION_SET_SOURCE_COVERAGE_RULE_KEY = 'data_exfiltration.permission_set_source_coverage_limited';
    private static final String COVERAGE_STATUS_AVAILABLE = 'Available';
    private static final String COVERAGE_STATUS_PARTIAL = 'Partial';
    private static final String COVERAGE_STATUS_UNAVAILABLE = 'Unavailable';
    private static final Integer STALE_LOGIN_DAYS = 90;
    private static final Integer MAX_DETAIL_ROWS = 1000;
    private static final Integer MAX_FINDINGS = 200;

    @TestVisible
    private static List<ExposureRecord> testExposureRecords;

    @TestVisible
    private static ExposureCollectionResult testCollectionResult;

    public class DataExfiltrationRiskScannerException extends Exception {
    }

    public class ExposureRecord {
        public Id userId;
        public String name;
        public String username;
        public Boolean isActive;
        public String userType;
        public String profileName;
        public Datetime lastLoginDate;
        public String permissionName;
        public String permissionSource;
        public Id permissionSetId;
        public String permissionSetName;
        public String permissionSetGroupName;
        public Boolean inferred;
    }

    private class ExposureSummary {
        public Set<String> viewAllDataUsers = new Set<String>();
        public Set<String> modifyAllDataUsers = new Set<String>();
        public Set<String> exportReportsUsers = new Set<String>();
        public Set<String> weeklyDataExportUsers = new Set<String>();
        public Set<String> queryAllFilesUsers = new Set<String>();
        public Set<String> highRiskUsers = new Set<String>();
        public Set<String> staleOrInactiveHighRiskUsers = new Set<String>();
    }

    public class ExposureCollectionResult {
        public List<ExposureRecord> records = new List<ExposureRecord>();
        public Boolean profileSourceCoverageLimited = false;
        public String profileSourceCoverageReason;
        public Boolean permissionSetSourceCoverageLimited = false;
        public String permissionSetSourceCoverageReason;
    }

    public static void scan(Id securityScanId) {
        if (securityScanId == null) {
            throw new DataExfiltrationRiskScannerException(
                'Security Scan Id is required.'
            );
        }

        Security_Scan__c scanRecord = [
            SELECT Id, ScanDate__c, CorrelationId__c
            FROM Security_Scan__c
            WHERE Id = :securityScanId
            WITH USER_MODE
            LIMIT 1
        ];

        Date scanDate = scanRecord.ScanDate__c == null
            ? Date.today()
            : scanRecord.ScanDate__c;
        ExposureCollectionResult collectionResult = getExposureCollectionResult();
        List<ExposureRecord> records = filterActiveExposureRecords(
            collectionResult.records
        );
        ExposureSummary summary = buildSummary(records);
        Integer metricsInserted = insertMetrics(
            securityScanId,
            scanDate,
            summary,
            collectionResult
        );
        Integer detailRowsInserted = insertDetailRows(
            securityScanId,
            scanDate,
            records,
            collectionResult
        );
        Integer findingsInserted = insertFindings(
            securityScanId,
            scanDate,
            records,
            collectionResult
        );

        SecurityObservatoryLogger.info(
            'DataExfiltrationRiskScanner',
            securityScanId,
            scanRecord.CorrelationId__c,
            'Data exfiltration risk scanner completed. CoverageStatus=' +
                getCoverageStatus(collectionResult) +
                '; Records=' +
                records.size() +
                '; MetricsInserted=' +
                metricsInserted +
                '; DetailRowsInserted=' +
                detailRowsInserted +
                '; FindingsInserted=' +
                findingsInserted
        );
    }

    private static ExposureCollectionResult getExposureCollectionResult() {
        if (Test.isRunningTest() && testCollectionResult != null) {
            return normaliseCollectionResult(testCollectionResult);
        }

        ExposureCollectionResult result = new ExposureCollectionResult();

        if (Test.isRunningTest() && testExposureRecords != null) {
            result.records.addAll(testExposureRecords);
            return normaliseCollectionResult(result);
        }

        List<User> users = [
            SELECT
                Id,
                Name,
                Username,
                IsActive,
                UserType,
                ProfileId,
                Profile.Name,
                LastLoginDate
            FROM User
            WHERE IsActive = TRUE
            WITH USER_MODE
            LIMIT 50000
        ];

        Set<Id> userIds = new Set<Id>();
        Set<Id> profileIds = new Set<Id>();
        Map<Id, User> usersById = new Map<Id, User>();

        for (User userRecord : users) {
            userIds.add(userRecord.Id);
            usersById.put(userRecord.Id, userRecord);

            if (userRecord.ProfileId != null) {
                profileIds.add(userRecord.ProfileId);
            }
        }

        result.records.addAll(
            getProfileExposureRecords(users, profileIds, result)
        );
        result.records.addAll(
            getPermissionSetExposureRecords(usersById, userIds, result)
        );
        return normaliseCollectionResult(result);
    }

    private static List<ExposureRecord> filterActiveExposureRecords(
        List<ExposureRecord> records
    ) {
        List<ExposureRecord> activeRecords = new List<ExposureRecord>();

        for (ExposureRecord record : records) {
            if (record != null && record.isActive == true) {
                activeRecords.add(record);
            }
        }

        return activeRecords;
    }

    private static List<ExposureRecord> getProfileExposureRecords(
        List<User> users,
        Set<Id> profileIds,
        ExposureCollectionResult collectionResult
    ) {
        if (profileIds == null || profileIds.isEmpty()) {
            return new List<ExposureRecord>();
        }

        Map<String, String> fieldsByPermission = getAvailablePermissionFields(
            'Profile'
        );
        recordMissingProfilePermissionCoverage(
            collectionResult,
            fieldsByPermission
        );

        if (fieldsByPermission.isEmpty()) {
            recordProfileSourceCoverageBlocker(
                collectionResult,
                'Profile permission fields were not visible safely, so profile-based data exfiltration exposure coverage remained limited for this scan.'
            );
            return new List<ExposureRecord>();
        }

        List<String> selectedFields = new List<String>{ 'Id', 'Name' };
        addUniqueSelectedFields(selectedFields, fieldsByPermission.values());
        String queryText =
            'SELECT ' +
            String.join(selectedFields, ', ') +
            ' FROM Profile WHERE Id IN :profileIds';
        Map<Id, SObject> profilesById = new Map<Id, SObject>();

        try {
            for (
                SObject profileRow : Database.queryWithBinds(
                    queryText,
                    new Map<String, Object>{ 'profileIds' => profileIds },
                    AccessLevel.USER_MODE
                )
            ) {
                profilesById.put((Id) profileRow.get('Id'), profileRow);
            }
        } catch (Exception ex) {
            recordProfileSourceCoverageBlocker(
                collectionResult,
                'Profiles could not be queried safely, so profile-based data exfiltration exposure coverage remained limited for this scan.'
            );
            return new List<ExposureRecord>();
        }

        if (profilesById.size() < profileIds.size()) {
            recordProfileSourceCoverageBlocker(
                collectionResult,
                'Some assigned Profiles were not fully visible safely, so profile-based data exfiltration exposure coverage remained limited for this scan.'
            );
        }

        List<ExposureRecord> records = new List<ExposureRecord>();

        for (User userRecord : users) {
            SObject profileRow = profilesById.get(userRecord.ProfileId);

            if (profileRow == null) {
                continue;
            }

            for (String permissionName : fieldsByPermission.keySet()) {
                if (
                    readBoolean(
                        profileRow,
                        fieldsByPermission.get(permissionName)
                    ) != true
                ) {
                    continue;
                }

                records.add(
                    buildRecord(
                        userRecord,
                        permissionName,
                        'Profile',
                        null,
                        null,
                        false
                    )
                );
            }
        }

        return records;
    }

    private static List<ExposureRecord> getPermissionSetExposureRecords(
        Map<Id, User> usersById,
        Set<Id> userIds,
        ExposureCollectionResult collectionResult
    ) {
        if (userIds == null || userIds.isEmpty()) {
            return new List<ExposureRecord>();
        }

        Map<String, String> fieldsByPermission = getAvailablePermissionFields(
            'PermissionSet'
        );
        recordMissingPermissionSetPermissionCoverage(
            collectionResult,
            fieldsByPermission
        );

        if (fieldsByPermission.isEmpty()) {
            recordPermissionSetSourceCoverageBlocker(
                collectionResult,
                'Permission Set permission fields were not visible safely, so Permission Set-based data exfiltration exposure coverage remained limited for this scan.'
            );
            return new List<ExposureRecord>();
        }

        Map<String, Schema.SObjectField> permissionSetFieldMap = getFieldMap(
            'PermissionSet'
        );
        List<String> selectedFields = new List<String>{ 'Id', 'Name', 'Label' };
        addUniqueSelectedFields(selectedFields, fieldsByPermission.values());
        String queryText =
            'SELECT ' +
            String.join(selectedFields, ', ') +
            ' FROM PermissionSet';

        if (permissionSetFieldMap.containsKey('IsOwnedByProfile')) {
            queryText += ' WHERE IsOwnedByProfile = false';
        }

        queryText += ' LIMIT 50000';
        Map<Id, Map<String, Object>> permissionsByPermissionSetId = new Map<Id, Map<String, Object>>();
        Map<Id, String> permissionSetNamesById = new Map<Id, String>();

        try {
            for (
                SObject permissionSetRow : Database.queryWithBinds(
                    queryText,
                    new Map<String, Object>(),
                    AccessLevel.USER_MODE
                )
            ) {
                Id permissionSetId = (Id) permissionSetRow.get('Id');
                Map<String, Object> grantedPermissions = new Map<String, Object>();

                for (String permissionName : fieldsByPermission.keySet()) {
                    if (
                        readBoolean(
                            permissionSetRow,
                            fieldsByPermission.get(permissionName)
                        ) == true
                    ) {
                        grantedPermissions.put(permissionName, true);
                    }
                }

                if (!grantedPermissions.isEmpty()) {
                    permissionsByPermissionSetId.put(
                        permissionSetId,
                        grantedPermissions
                    );
                    permissionSetNamesById.put(
                        permissionSetId,
                        getPermissionSetDisplayName(permissionSetRow)
                    );
                }
            }
        } catch (Exception ex) {
            recordPermissionSetSourceCoverageBlocker(
                collectionResult,
                'Permission Sets could not be queried safely, so Permission Set-based data exfiltration exposure coverage remained limited for this scan.'
            );
            return new List<ExposureRecord>();
        }

        if (permissionsByPermissionSetId.isEmpty()) {
            return new List<ExposureRecord>();
        }

        List<ExposureRecord> records = new List<ExposureRecord>();
        Set<Id> permissionSetIds = permissionsByPermissionSetId.keySet();

        for (PermissionSetAssignment assignment : [
            SELECT AssigneeId, PermissionSetId
            FROM PermissionSetAssignment
            WHERE
                AssigneeId IN :userIds
                AND PermissionSetId IN :permissionSetIds
            WITH USER_MODE
            LIMIT 50000
        ]) {
            User userRecord = usersById.get(assignment.AssigneeId);

            if (userRecord == null) {
                continue;
            }

            for (
                String permissionName : permissionsByPermissionSetId.get(
                        assignment.PermissionSetId
                    )
                    .keySet()
            ) {
                records.add(
                    buildRecord(
                        userRecord,
                        permissionName,
                        'Permission Set',
                        assignment.PermissionSetId,
                        permissionSetNamesById.get(assignment.PermissionSetId),
                        false
                    )
                );
            }
        }

        return records;
    }

    private static ExposureRecord buildRecord(
        User userRecord,
        String permissionName,
        String source,
        Id permissionSetId,
        String permissionSetName,
        Boolean inferred
    ) {
        ExposureRecord record = new ExposureRecord();
        record.userId = userRecord.Id;
        record.name = userRecord.Name;
        record.username = userRecord.Username;
        record.isActive = userRecord.IsActive;
        record.userType = userRecord.UserType;
        record.profileName = userRecord.Profile == null
            ? null
            : userRecord.Profile.Name;
        record.lastLoginDate = userRecord.LastLoginDate;
        record.permissionName = permissionName;
        record.permissionSource = source;
        record.permissionSetId = permissionSetId;
        record.permissionSetName = permissionSetName;
        record.inferred = inferred;
        return record;
    }

    private static ExposureSummary buildSummary(List<ExposureRecord> records) {
        ExposureSummary summary = new ExposureSummary();

        for (ExposureRecord record : records) {
            String userKey = getUserKey(record);

            if (record.permissionName == 'View All Data') {
                summary.viewAllDataUsers.add(userKey);
            } else if (record.permissionName == 'Modify All Data') {
                summary.modifyAllDataUsers.add(userKey);
            } else if (record.permissionName == 'Export Reports') {
                summary.exportReportsUsers.add(userKey);
            } else if (record.permissionName == 'Weekly Data Export') {
                summary.weeklyDataExportUsers.add(userKey);
            } else if (record.permissionName == 'Query All Files') {
                summary.queryAllFilesUsers.add(userKey);
            }

            summary.highRiskUsers.add(userKey);

            if (isInactiveOrStale(record)) {
                summary.staleOrInactiveHighRiskUsers.add(userKey);
            }
        }

        return summary;
    }

    private static Integer insertMetrics(
        Id securityScanId,
        Date scanDate,
        ExposureSummary summary,
        ExposureCollectionResult collectionResult
    ) {
        List<Security_Metric__c> metrics = new List<Security_Metric__c>();

        if (
            shouldInsertObservedMetric(
                summary.viewAllDataUsers.size(),
                collectionResult
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    VIEW_ALL_DATA_METRIC_KEY,
                    'Users With View All Data',
                    summary.viewAllDataUsers.size(),
                    summary.viewAllDataUsers.isEmpty() ? 'None' : 'High',
                    130
                )
            );
        }

        if (
            shouldInsertObservedMetric(
                summary.modifyAllDataUsers.size(),
                collectionResult
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    MODIFY_ALL_DATA_METRIC_KEY,
                    'Users With Modify All Data',
                    summary.modifyAllDataUsers.size(),
                    summary.modifyAllDataUsers.isEmpty() ? 'None' : 'High',
                    131
                )
            );
        }

        if (
            shouldInsertObservedMetric(
                summary.exportReportsUsers.size(),
                collectionResult
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    EXPORT_REPORTS_METRIC_KEY,
                    'Users With Export Reports',
                    summary.exportReportsUsers.size(),
                    summary.exportReportsUsers.isEmpty() ? 'None' : 'Medium',
                    132
                )
            );
        }

        if (
            shouldInsertObservedMetric(
                summary.weeklyDataExportUsers.size(),
                collectionResult
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    WEEKLY_EXPORT_METRIC_KEY,
                    'Users With Weekly Data Export',
                    summary.weeklyDataExportUsers.size(),
                    summary.weeklyDataExportUsers.isEmpty() ? 'None' : 'Medium',
                    133
                )
            );
        }

        if (
            shouldInsertObservedMetric(
                summary.queryAllFilesUsers.size(),
                collectionResult
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    QUERY_ALL_FILES_METRIC_KEY,
                    'Users With Query All Files',
                    summary.queryAllFilesUsers.size(),
                    summary.queryAllFilesUsers.isEmpty() ? 'None' : 'High',
                    134
                )
            );
        }

        if (
            shouldInsertObservedMetric(
                summary.highRiskUsers.size(),
                collectionResult
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    HIGH_RISK_USERS_METRIC_KEY,
                    'High-Risk Data Permission Users',
                    summary.highRiskUsers.size(),
                    summary.highRiskUsers.isEmpty() ? 'None' : 'High',
                    135
                )
            );
        }

        if (
            shouldInsertObservedMetric(
                summary.staleOrInactiveHighRiskUsers.size(),
                collectionResult
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    STALE_OR_INACTIVE_METRIC_KEY,
                    'Stale High-Risk Data Permission Users',
                    summary.staleOrInactiveHighRiskUsers.size(),
                    summary.staleOrInactiveHighRiskUsers.isEmpty()
                        ? 'None'
                        : 'High',
                    136
                )
            );
        }

        if (metrics.isEmpty()) {
            return 0;
        }

        Database.insert(metrics, AccessLevel.USER_MODE);
        return metrics.size();
    }

    private static Boolean shouldInsertObservedMetric(
        Integer count,
        ExposureCollectionResult collectionResult
    ) {
        return (count == null ? 0 : count) > 0 ||
            hasLimitedCoverage(collectionResult) != true;
    }

    private static Security_Metric__c buildMetric(
        Id securityScanId,
        Date scanDate,
        String metricKey,
        String label,
        Integer value,
        String severity,
        Integer displayOrder
    ) {
        Security_Metric__c metric = new Security_Metric__c();
        metric.SecurityScan__c = securityScanId;
        metric.ScanDate__c = scanDate;
        metric.Section__c = SECTION;
        metric.MetricKey__c = metricKey;
        metric.MetricLabel__c = label;
        metric.MetricType__c = 'Count';
        metric.NumberValue__c = value;
        metric.Severity__c = severity;
        metric.DisplayOrder__c = displayOrder;
        metric.Evidence__c = 'Data exfiltration permission exposure summary generated from profile and permission set metadata. No exported data, object records, file contents, raw IP addresses, tokens or session identifiers are stored.';
        metric.Recommendation__c = 'Review broad data permissions manually through an approved access governance process.';
        return metric;
    }

    private static Integer insertDetailRows(
        Id securityScanId,
        Date scanDate,
        List<ExposureRecord> records,
        ExposureCollectionResult collectionResult
    ) {
        ExposureCollectionResult safeCollectionResult = normaliseCollectionResult(
            collectionResult
        );
        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();

        for (ExposureRecord record : records) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            addDetail(
                details,
                securityScanId,
                record,
                getMetricKeyForPermission(record.permissionName),
                'Data Permission Exposure',
                getFindingKey(record, scanDate)
            );
            addDetail(
                details,
                securityScanId,
                record,
                HIGH_RISK_USERS_METRIC_KEY,
                'High Risk Data Permission User',
                getFindingKey(record, scanDate)
            );

            if (isInactiveOrStale(record)) {
                addDetail(
                    details,
                    securityScanId,
                    record,
                    STALE_OR_INACTIVE_METRIC_KEY,
                    'Stale Data Permission User',
                    getFindingKey(record, scanDate)
                );
            }
        }

        addSourceCoverageDetails(details, securityScanId, safeCollectionResult);

        details = deduplicateDetailRows(securityScanId, details);

        if (!details.isEmpty()) {
            sanitiseDetailRows(details);
            details = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
                details
            );
            Integer failedRows = insertDetailRowsSafely(
                securityScanId,
                details
            );

            if (failedRows > 0) {
                SecurityObservatoryLogger.warning(
                    'DataExfiltrationRiskScanner',
                    securityScanId,
                    null,
                    'Data exfiltration detail rows had insert failures after sanitisation. FailedRows=' +
                    String.valueOf(failedRows)
                );
            }
        }

        return details.size();
    }

    private static void addDetail(
        List<Security_Scan_Detail__c> details,
        Id securityScanId,
        ExposureRecord record,
        String metricKey,
        String detailType,
        String findingKey
    ) {
        if (details.size() >= MAX_DETAIL_ROWS || String.isBlank(metricKey)) {
            return;
        }

        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(detail, null);
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildDetailKey(
            securityScanId,
            metricKey,
            detailType,
            record
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = metricKey;
        detail.FindingKey__c = findingKey;
        detail.DetailType__c = detailType;
        detail.SubjectName__c = getUserDisplayName(record);
        detail.SubjectUsername__c = getUsernameDisplay(record);
        detail.UserActive__c = record.isActive;
        detail.ProfileName__c = getProfileDisplay(record);
        detail.UserType__c = getUserTypeDisplay(record);
        detail.SourceObjectApiName__c = 'User';
        detail.SourceRecordName__c = getUserDisplayName(record);
        detail.Status__c = getRiskStatus(record);
        detail.LastObservedAt__c = record.lastLoginDate;
        detail.Application__c = buildRiskReason(record);
        detail.LoginType__c = getPermissionSourceDisplay(record);
        detail.ApiType__c = getPermissionNameDisplay(record);
        detail.Platform__c = getPermissionSetGroupDisplay(record);
        detail.RiskLevel__c = getRiskLevel(record);
        detail.Evidence__c = buildEvidence(record);
        detail.Recommendation__c = getRecommendation(record);
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        details.add(detail);
    }

    private static List<Security_Scan_Detail__c> deduplicateDetailRows(
        Id securityScanId,
        List<Security_Scan_Detail__c> details
    ) {
        List<Security_Scan_Detail__c> uniqueDetails = new List<Security_Scan_Detail__c>();
        Map<String, Security_Scan_Detail__c> detailsByKey = new Map<String, Security_Scan_Detail__c>();

        for (Security_Scan_Detail__c detail : details) {
            ensureDetailKey(securityScanId, detail);

            if (!detailsByKey.containsKey(detail.DetailKey__c)) {
                detailsByKey.put(detail.DetailKey__c, detail);
                uniqueDetails.add(detail);
                continue;
            }

            mergeDuplicateDetail(detailsByKey.get(detail.DetailKey__c), detail);
        }

        return uniqueDetails;
    }

    private static void sanitiseDetailRows(
        List<Security_Scan_Detail__c> details
    ) {
        for (Security_Scan_Detail__c detail : details) {
            detail.ApiType__c = safeDetailText(detail.ApiType__c, 80);
            detail.LoginType__c = safeDetailText(detail.LoginType__c, 80);
            detail.Platform__c = safeDetailText(detail.Platform__c, 80);
            detail.RiskLevel__c = safeDetailText(detail.RiskLevel__c, 40);
            detail.SubjectName__c = safeDetailText(detail.SubjectName__c, 255);
            detail.SubjectUsername__c = safeDetailText(
                detail.SubjectUsername__c,
                255
            );
            detail.ProfileName__c = safeDetailText(detail.ProfileName__c, 255);
            detail.SourceRecordName__c = safeDetailText(
                detail.SourceRecordName__c,
                255
            );
            detail.Recommendation__c = safeDetailText(
                detail.Recommendation__c,
                255
            );
            detail.Evidence__c = safeDetailText(detail.Evidence__c, 32000);
        }
    }

    private static Integer insertDetailRowsSafely(
        Id securityScanId,
        List<Security_Scan_Detail__c> details
    ) {
        Database.SaveResult[] saveResults = Database.insert(
            details,
            false,
            AccessLevel.USER_MODE
        );
        Integer failedRows = 0;

        for (Database.SaveResult saveResult : saveResults) {
            if (!saveResult.isSuccess()) {
                failedRows++;
            }
        }

        return failedRows;
    }

    private static void ensureDetailKey(
        Id securityScanId,
        Security_Scan_Detail__c detail
    ) {
        if (!String.isBlank(detail.DetailKey__c)) {
            return;
        }

        String source =
            String.valueOf(securityScanId) +
            '|' +
            String.valueOf(detail.MetricKey__c) +
            '|' +
            String.valueOf(detail.DetailType__c) +
            '|' +
            String.valueOf(detail.SubjectUsername__c) +
            '|' +
            String.valueOf(detail.SubjectUser__c) +
            '|' +
            String.valueOf(detail.LoginType__c) +
            '|' +
            String.valueOf(detail.ApiType__c) +
            '|' +
            String.valueOf(detail.Platform__c);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        detail.DetailKey__c =
            String.valueOf(securityScanId) +
            ':' +
            String.valueOf(detail.MetricKey__c) +
            ':' +
            digest.left(24);
    }

    private static void mergeDuplicateDetail(
        Security_Scan_Detail__c existingDetail,
        Security_Scan_Detail__c duplicateDetail
    ) {
        existingDetail.LoginType__c = mergeLabel(
            existingDetail.LoginType__c,
            duplicateDetail.LoginType__c,
            255
        );
        existingDetail.ApiType__c = mergeLabel(
            existingDetail.ApiType__c,
            duplicateDetail.ApiType__c,
            80
        );
        existingDetail.Platform__c = mergeLabel(
            existingDetail.Platform__c,
            duplicateDetail.Platform__c,
            255
        );
        existingDetail.Evidence__c = mergeEvidence(
            existingDetail.Evidence__c,
            duplicateDetail.Evidence__c
        );
    }

    private static String mergeLabel(
        String leftValue,
        String rightValue,
        Integer maxLength
    ) {
        List<String> values = new List<String>();
        Set<String> seen = new Set<String>();

        for (String value : new List<String>{ leftValue, rightValue }) {
            if (String.isBlank(value)) {
                continue;
            }

            for (String part : value.split('\\s\\+\\s')) {
                String cleanPart = part.trim();
                String key = normalise(cleanPart);

                if (String.isBlank(cleanPart) || seen.contains(key)) {
                    continue;
                }

                seen.add(key);
                values.add(cleanPart);
            }
        }

        if (values.isEmpty()) {
            return null;
        }

        return String.join(values, ' + ').left(maxLength);
    }

    private static String mergeEvidence(
        String existingEvidence,
        String duplicateEvidence
    ) {
        if (
            String.isBlank(duplicateEvidence) ||
            existingEvidence == duplicateEvidence
        ) {
            return existingEvidence;
        }

        String mergedNote = ' Multiple matching safe permission grants were merged for this scan detail.';
        return String.isBlank(existingEvidence)
            ? mergedNote.trim()
            : (existingEvidence + mergedNote).left(32768);
    }

    private static Integer insertFindings(
        Id securityScanId,
        Date scanDate,
        List<ExposureRecord> records,
        ExposureCollectionResult collectionResult
    ) {
        ExposureCollectionResult safeCollectionResult = normaliseCollectionResult(
            collectionResult
        );
        List<Security_Finding__c> findings = new List<Security_Finding__c>();
        Set<String> seenFingerprints = new Set<String>();

        for (ExposureRecord record : records) {
            if (findings.size() >= MAX_FINDINGS) {
                break;
            }

            String ruleKey = getRuleKey(record);

            if (String.isBlank(ruleKey)) {
                continue;
            }

            String fingerprint = buildFindingFingerprint(ruleKey, record);

            if (seenFingerprints.contains(fingerprint)) {
                continue;
            }

            seenFingerprints.add(fingerprint);
            findings.add(
                buildFinding(
                    securityScanId,
                    scanDate,
                    record,
                    ruleKey,
                    fingerprint
                )
            );
        }

        addSourceCoverageFindings(
            findings,
            seenFingerprints,
            securityScanId,
            scanDate,
            safeCollectionResult
        );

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
        ExposureRecord record,
        String ruleKey,
        String fingerprint
    ) {
        String severity = getFindingSeverity(record);
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = ruleKey + ':' + fingerprint.left(24);
        finding.FindingFingerprint__c = fingerprint;
        finding.Title__c = getFindingTitle(record);
        finding.Category__c = 'User';
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = severity == 'Critical'
            ? 95
            : (severity == 'High' ? 80 : 50);
        finding.Evidence__c = buildEvidence(record);
        finding.Recommendation__c = getRecommendation(record);
        finding.SourceObjectApiName__c = 'User';
        finding.SourceRecordName__c = getUserDisplayName(record);
        finding.SubjectUsername__c = getUsernameDisplay(record);
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        SecurityEvidenceType.setFindingType(
            finding,
            record.inferred == true
                ? SecurityEvidenceType.INFERRED
                : SecurityEvidenceType.OBSERVED
        );
        return finding;
    }

    private static void addSourceCoverageDetails(
        List<Security_Scan_Detail__c> details,
        Id securityScanId,
        ExposureCollectionResult collectionResult
    ) {
        ExposureCollectionResult safeCollectionResult = normaliseCollectionResult(
            collectionResult
        );

        if (
            details.size() < MAX_DETAIL_ROWS &&
            safeCollectionResult.profileSourceCoverageLimited == true
        ) {
            details.add(
                buildSourceCoverageDetail(
                    securityScanId,
                    PROFILE_SOURCE_COVERAGE_GAP_METRIC_KEY,
                    PROFILE_SOURCE_COVERAGE_RULE_KEY,
                    'Profile Source Coverage Gap',
                    'Profile exposure source posture',
                    'Profile',
                    'Profile data exfiltration exposure inspection',
                    'Profile-based data exfiltration exposure coverage',
                    'Profile',
                    'Data exfiltration permission posture',
                    safeCollectionResult.profileSourceCoverageReason,
                    getProfileSourceCoverageRecommendation(),
                    safeCollectionResult
                )
            );
        }

        if (
            details.size() < MAX_DETAIL_ROWS &&
            safeCollectionResult.permissionSetSourceCoverageLimited == true
        ) {
            details.add(
                buildSourceCoverageDetail(
                    securityScanId,
                    PERMISSION_SET_SOURCE_COVERAGE_GAP_METRIC_KEY,
                    PERMISSION_SET_SOURCE_COVERAGE_RULE_KEY,
                    'Permission Set Source Coverage Gap',
                    'Permission Set exposure source posture',
                    'PermissionSet',
                    'Permission Set data exfiltration exposure inspection',
                    'Permission Set-based data exfiltration exposure coverage',
                    'Permission Set',
                    'Data exfiltration permission posture',
                    safeCollectionResult.permissionSetSourceCoverageReason,
                    getPermissionSetSourceCoverageRecommendation(),
                    safeCollectionResult
                )
            );
        }
    }

    private static Security_Scan_Detail__c buildSourceCoverageDetail(
        Id securityScanId,
        String metricKey,
        String ruleKey,
        String detailType,
        String subjectName,
        String sourceObjectApiName,
        String sourceRecordName,
        String surfaceLabel,
        String loginType,
        String platform,
        String blockerReason,
        String recommendation,
        ExposureCollectionResult collectionResult
    ) {
        String coverageStatus = getCoverageStatus(collectionResult);
        String severity = getCoverageSeverity(collectionResult);
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildSourceCoverageDetailKey(
            securityScanId,
            metricKey,
            ruleKey,
            blockerReason
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = metricKey;
        detail.FindingKey__c =
            ruleKey +
            ':' +
            buildSourceCoverageFingerprint(ruleKey, blockerReason).left(24);
        detail.DetailType__c = detailType;
        detail.SubjectName__c = subjectName;
        detail.SubjectUsername__c = 'Source coverage';
        detail.SourceObjectApiName__c = sourceObjectApiName;
        detail.SourceRecordName__c = sourceRecordName;
        detail.Status__c = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? 'Unavailable'
            : 'Partial coverage';
        detail.Count__c = 1;
        detail.Application__c =
            surfaceLabel + ' requires safe runtime visibility.';
        detail.LoginType__c = loginType;
        detail.ApiType__c = 'Source coverage limited';
        detail.Platform__c = platform;
        detail.RiskLevel__c = severity;
        detail.Evidence__c = buildSourceCoverageEvidence(
            surfaceLabel,
            blockerReason,
            collectionResult
        );
        detail.Recommendation__c = recommendation;
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static void addSourceCoverageFindings(
        List<Security_Finding__c> findings,
        Set<String> seenFingerprints,
        Id securityScanId,
        Date scanDate,
        ExposureCollectionResult collectionResult
    ) {
        ExposureCollectionResult safeCollectionResult = normaliseCollectionResult(
            collectionResult
        );

        if (
            findings.size() < MAX_FINDINGS &&
            safeCollectionResult.profileSourceCoverageLimited == true
        ) {
            String fingerprint = buildSourceCoverageFingerprint(
                PROFILE_SOURCE_COVERAGE_RULE_KEY,
                safeCollectionResult.profileSourceCoverageReason
            );

            if (!seenFingerprints.contains(fingerprint)) {
                seenFingerprints.add(fingerprint);
                findings.add(
                    buildSourceCoverageFinding(
                        securityScanId,
                        scanDate,
                        PROFILE_SOURCE_COVERAGE_RULE_KEY,
                        'Profile data exfiltration source coverage is limited',
                        'Profile',
                        'Profile data exfiltration exposure inspection',
                        'Profile-based data exfiltration exposure coverage',
                        'User',
                        safeCollectionResult.profileSourceCoverageReason,
                        fingerprint,
                        getProfileSourceCoverageRecommendation(),
                        safeCollectionResult
                    )
                );
            }
        }

        if (
            findings.size() < MAX_FINDINGS &&
            safeCollectionResult.permissionSetSourceCoverageLimited == true
        ) {
            String fingerprint = buildSourceCoverageFingerprint(
                PERMISSION_SET_SOURCE_COVERAGE_RULE_KEY,
                safeCollectionResult.permissionSetSourceCoverageReason
            );

            if (!seenFingerprints.contains(fingerprint)) {
                seenFingerprints.add(fingerprint);
                findings.add(
                    buildSourceCoverageFinding(
                        securityScanId,
                        scanDate,
                        PERMISSION_SET_SOURCE_COVERAGE_RULE_KEY,
                        'Permission Set data exfiltration source coverage is limited',
                        'PermissionSet',
                        'Permission Set data exfiltration exposure inspection',
                        'Permission Set-based data exfiltration exposure coverage',
                        'Permission Set',
                        safeCollectionResult.permissionSetSourceCoverageReason,
                        fingerprint,
                        getPermissionSetSourceCoverageRecommendation(),
                        safeCollectionResult
                    )
                );
            }
        }
    }

    private static Security_Finding__c buildSourceCoverageFinding(
        Id securityScanId,
        Date scanDate,
        String ruleKey,
        String title,
        String sourceObjectApiName,
        String sourceRecordName,
        String surfaceLabel,
        String category,
        String blockerReason,
        String fingerprint,
        String recommendation,
        ExposureCollectionResult collectionResult
    ) {
        String severity = getCoverageSeverity(collectionResult);
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.INFERRED
        );
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = ruleKey + ':' + fingerprint.left(24);
        finding.FindingFingerprint__c = fingerprint;
        finding.Title__c = title;
        finding.Category__c = category;
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = severity == 'High' ? 70 : 45;
        finding.Evidence__c = buildSourceCoverageEvidence(
            surfaceLabel,
            blockerReason,
            collectionResult
        );
        finding.Recommendation__c = recommendation;
        finding.SourceObjectApiName__c = sourceObjectApiName;
        finding.SourceRecordName__c = sourceRecordName;
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static String buildSourceCoverageEvidence(
        String surfaceLabel,
        String blockerReason,
        ExposureCollectionResult collectionResult
    ) {
        String coverageStatus = getCoverageStatus(collectionResult);
        String metricNote = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? ' Observed zero-value metrics were not persisted because the scanner could not inspect enough evidence safely.'
            : ' Available evidence was preserved, but zero-value metrics were not treated as clean posture for this incomplete coverage state.';
        return surfaceLabel +
            ' remained limited for this scan. CoverageStatus=' +
            coverageStatus +
            '. Reason=' +
            getCoverageReasonDisplay(blockerReason) +
            metricNote +
            ' No exported data, object records, row-level customer data, file names, file contents, raw IP addresses, tokens or session identifiers are stored.';
    }

    private static String buildSourceCoverageFingerprint(
        String ruleKey,
        String blockerReason
    ) {
        return EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(
                    ruleKey + '|' + getCoverageReasonDisplay(blockerReason)
                )
            )
        );
    }

    private static String buildSourceCoverageDetailKey(
        Id securityScanId,
        String metricKey,
        String ruleKey,
        String blockerReason
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            metricKey +
            '|' +
            ruleKey +
            '|' +
            getCoverageReasonDisplay(blockerReason);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            metricKey +
            ':' +
            digest.left(24);
    }

    private static ExposureCollectionResult normaliseCollectionResult(
        ExposureCollectionResult collectionResult
    ) {
        ExposureCollectionResult safeCollectionResult = collectionResult == null
            ? new ExposureCollectionResult()
            : collectionResult;

        if (safeCollectionResult.records == null) {
            safeCollectionResult.records = new List<ExposureRecord>();
        }

        if (safeCollectionResult.profileSourceCoverageLimited == null) {
            safeCollectionResult.profileSourceCoverageLimited = false;
        }

        if (safeCollectionResult.permissionSetSourceCoverageLimited == null) {
            safeCollectionResult.permissionSetSourceCoverageLimited = false;
        }

        return safeCollectionResult;
    }

    @TestVisible
    private static void recordMissingProfilePermissionCoverage(
        ExposureCollectionResult collectionResult,
        Map<String, String> fieldsByPermission
    ) {
        List<String> missingPermissions = getMissingPermissionNames(
            fieldsByPermission
        );

        if (!missingPermissions.isEmpty()) {
            recordProfileSourceCoverageBlocker(
                collectionResult,
                'Profile permission visibility was incomplete, so profile-based data exfiltration exposure coverage remained limited for this scan. Missing=' +
                    String.join(missingPermissions, ', ') +
                    '.'
            );
        }
    }

    @TestVisible
    private static void recordMissingPermissionSetPermissionCoverage(
        ExposureCollectionResult collectionResult,
        Map<String, String> fieldsByPermission
    ) {
        List<String> missingPermissions = getMissingPermissionNames(
            fieldsByPermission
        );

        if (!missingPermissions.isEmpty()) {
            recordPermissionSetSourceCoverageBlocker(
                collectionResult,
                'Permission Set permission visibility was incomplete, so Permission Set-based data exfiltration exposure coverage remained limited for this scan. Missing=' +
                    String.join(missingPermissions, ', ') +
                    '.'
            );
        }
    }

    private static void recordProfileSourceCoverageBlocker(
        ExposureCollectionResult collectionResult,
        String reason
    ) {
        if (collectionResult == null || String.isBlank(reason)) {
            return;
        }

        collectionResult.profileSourceCoverageLimited = true;

        if (String.isBlank(collectionResult.profileSourceCoverageReason)) {
            collectionResult.profileSourceCoverageReason = reason;
            return;
        }

        if (collectionResult.profileSourceCoverageReason.contains(reason)) {
            return;
        }

        collectionResult.profileSourceCoverageReason = safeDetailText(
            collectionResult.profileSourceCoverageReason + ' ' + reason,
            32000
        );
    }

    private static void recordPermissionSetSourceCoverageBlocker(
        ExposureCollectionResult collectionResult,
        String reason
    ) {
        if (collectionResult == null || String.isBlank(reason)) {
            return;
        }

        collectionResult.permissionSetSourceCoverageLimited = true;

        if (
            String.isBlank(collectionResult.permissionSetSourceCoverageReason)
        ) {
            collectionResult.permissionSetSourceCoverageReason = reason;
            return;
        }

        if (
            collectionResult.permissionSetSourceCoverageReason.contains(reason)
        ) {
            return;
        }

        collectionResult.permissionSetSourceCoverageReason = safeDetailText(
            collectionResult.permissionSetSourceCoverageReason + ' ' + reason,
            32000
        );
    }

    private static List<String> getMissingPermissionNames(
        Map<String, String> fieldsByPermission
    ) {
        List<String> missingPermissions = new List<String>();

        for (String permissionName : getTrackedPermissionNames()) {
            if (
                fieldsByPermission == null ||
                !fieldsByPermission.containsKey(permissionName)
            ) {
                missingPermissions.add(permissionName);
            }
        }

        return missingPermissions;
    }

    private static List<String> getTrackedPermissionNames() {
        return new List<String>{
            'View All Data',
            'Modify All Data',
            'Export Reports',
            'Weekly Data Export',
            'Query All Files'
        };
    }

    private static Boolean hasLimitedCoverage(
        ExposureCollectionResult collectionResult
    ) {
        ExposureCollectionResult safeCollectionResult = normaliseCollectionResult(
            collectionResult
        );
        return safeCollectionResult.profileSourceCoverageLimited == true ||
            safeCollectionResult.permissionSetSourceCoverageLimited == true;
    }

    private static String getCoverageStatus(
        ExposureCollectionResult collectionResult
    ) {
        ExposureCollectionResult safeCollectionResult = normaliseCollectionResult(
            collectionResult
        );

        if (
            safeCollectionResult.profileSourceCoverageLimited == true &&
            safeCollectionResult.permissionSetSourceCoverageLimited == true
        ) {
            return COVERAGE_STATUS_UNAVAILABLE;
        }

        if (hasLimitedCoverage(safeCollectionResult) == true) {
            return COVERAGE_STATUS_PARTIAL;
        }

        return COVERAGE_STATUS_AVAILABLE;
    }

    private static String getCoverageSeverity(
        ExposureCollectionResult collectionResult
    ) {
        return getCoverageStatus(collectionResult) ==
            COVERAGE_STATUS_UNAVAILABLE
            ? 'High'
            : 'Medium';
    }

    private static String getProfileSourceCoverageRecommendation() {
        return 'Review Profile query and field visibility in the target org before treating profile-based data exfiltration exposure posture as complete.';
    }

    private static String getPermissionSetSourceCoverageRecommendation() {
        return 'Review Permission Set query and field visibility in the target org before treating Permission Set-based data exfiltration exposure posture as complete.';
    }

    private static String getCoverageReasonDisplay(String blockerReason) {
        return String.isBlank(blockerReason)
            ? 'Data exfiltration source coverage was limited.'
            : blockerReason.left(255);
    }

    private static Map<String, String> getAvailablePermissionFields(
        String objectApiName
    ) {
        Map<String, Schema.SObjectField> fieldMap = getFieldMap(objectApiName);
        Map<String, String> candidates = new Map<String, String>{
            'View All Data' => 'PermissionsViewAllData',
            'Modify All Data' => 'PermissionsModifyAllData',
            'Export Reports' => 'PermissionsExportReport',
            'Weekly Data Export' => 'PermissionsWeeklyDataExport',
            'Query All Files' => 'PermissionsQueryAllFiles'
        };
        Map<String, String> fieldsByPermission = new Map<String, String>();

        for (String permissionName : candidates.keySet()) {
            String fieldName = candidates.get(permissionName);

            if (fieldMap.containsKey(fieldName)) {
                fieldsByPermission.put(permissionName, fieldName);
            }
        }

        if (
            !fieldsByPermission.containsKey('Weekly Data Export') &&
            fieldMap.containsKey('PermissionsDataExport')
        ) {
            fieldsByPermission.put(
                'Weekly Data Export',
                'PermissionsDataExport'
            );
        }

        return fieldsByPermission;
    }

    private static Map<String, Schema.SObjectField> getFieldMap(
        String objectApiName
    ) {
        Map<String, Schema.SObjectType> objectMap = Schema.getGlobalDescribe();

        if (!objectMap.containsKey(objectApiName)) {
            return new Map<String, Schema.SObjectField>();
        }

        return objectMap.get(objectApiName).getDescribe().fields.getMap();
    }

    private static void addUniqueSelectedFields(
        List<String> selectedFields,
        List<String> candidateFields
    ) {
        Set<String> existingFields = new Set<String>(selectedFields);

        for (String fieldName : candidateFields) {
            if (!existingFields.contains(fieldName)) {
                selectedFields.add(fieldName);
                existingFields.add(fieldName);
            }
        }
    }

    private static String getMetricKeyForPermission(String permissionName) {
        if (permissionName == 'View All Data') {
            return VIEW_ALL_DATA_METRIC_KEY;
        }

        if (permissionName == 'Modify All Data') {
            return MODIFY_ALL_DATA_METRIC_KEY;
        }

        if (permissionName == 'Export Reports') {
            return EXPORT_REPORTS_METRIC_KEY;
        }

        if (permissionName == 'Weekly Data Export') {
            return WEEKLY_EXPORT_METRIC_KEY;
        }

        if (permissionName == 'Query All Files') {
            return QUERY_ALL_FILES_METRIC_KEY;
        }

        return null;
    }

    private static String getRuleKey(ExposureRecord record) {
        if (record == null) {
            return null;
        }

        if (record.permissionName == 'Query All Files') {
            return QUERY_ALL_FILES_RULE_KEY;
        }

        if (
            !isAdminUser(record) &&
            (record.permissionName == 'View All Data' ||
            record.permissionName == 'Modify All Data')
        ) {
            return BROAD_DATA_RULE_KEY;
        }

        if (
            record.permissionName == 'Export Reports' ||
            record.permissionName == 'Weekly Data Export'
        ) {
            return EXPORT_RULE_KEY;
        }

        return null;
    }

    private static String getFindingKey(ExposureRecord record, Date scanDate) {
        String ruleKey = getRuleKey(record);

        if (String.isBlank(ruleKey)) {
            return null;
        }

        return ruleKey +
            ':' +
            buildFindingFingerprint(ruleKey, record).left(24);
    }

    private static String getFindingSeverity(ExposureRecord record) {
        if (
            record.permissionName == 'Query All Files' ||
            record.permissionName == 'View All Data' ||
            record.permissionName == 'Modify All Data'
        ) {
            return 'High';
        }

        return 'Medium';
    }

    private static String getFindingTitle(ExposureRecord record) {
        if (record.permissionName == 'Query All Files') {
            return 'User has Query All Files access: ' +
                getUserDisplayName(record);
        }

        if (
            record.permissionName == 'View All Data' ||
            record.permissionName == 'Modify All Data'
        ) {
            return 'Non-admin user has broad data permission: ' +
                getUserDisplayName(record);
        }

        return 'User has data export permission: ' + getUserDisplayName(record);
    }

    private static Boolean isInactiveOrStale(ExposureRecord record) {
        return record != null &&
            record.isActive == true &&
            (record.lastLoginDate == null ||
            record.lastLoginDate < System.now().addDays(-STALE_LOGIN_DAYS));
    }

    private static Boolean isAdminUser(ExposureRecord record) {
        return normalise(record == null ? null : record.profileName) ==
            'system administrator';
    }

    private static String getRiskLevel(ExposureRecord record) {
        return getFindingSeverity(record);
    }

    private static String getRiskStatus(ExposureRecord record) {
        String severity = getFindingSeverity(record);

        if (severity == 'Critical') {
            return 'Critical review';
        }

        if (severity == 'High') {
            return 'High risk review';
        }

        return 'Review required';
    }

    private static String buildRiskReason(ExposureRecord record) {
        if (record.permissionName == 'Query All Files') {
            return 'Query All Files can expose broad file metadata and content access.';
        }

        if (
            !isAdminUser(record) &&
            (record.permissionName == 'View All Data' ||
            record.permissionName == 'Modify All Data')
        ) {
            return 'Active non-admin user has broad data permissions.';
        }

        return 'User has export-heavy data permission.';
    }

    private static String getRecommendation(ExposureRecord record) {
        return 'Review this permission grant manually and confirm it matches the user role and approved access model.';
    }

    private static String buildEvidence(ExposureRecord record) {
        return 'User=' +
            getUserDisplayName(record) +
            '; Username=' +
            getUsernameDisplay(record) +
            '; Active=' +
            String.valueOf(record.isActive) +
            '; UserType=' +
            getUserTypeDisplay(record) +
            '; Profile=' +
            getProfileDisplay(record) +
            '; LastLoginDate=' +
            String.valueOf(record.lastLoginDate) +
            '; Permission=' +
            getPermissionNameDisplay(record) +
            '; Source=' +
            getPermissionSourceDisplay(record) +
            '; PermissionSet=' +
            getPermissionSetDisplay(record) +
            '; PermissionSetGroup=' +
            getPermissionSetGroupDisplay(record) +
            '; Risk=' +
            getRiskLevel(record) +
            '; Reason=' +
            buildRiskReason(record) +
            '. No exported data, object records, row-level customer data, file names, file contents, raw IP addresses, tokens or session identifiers are stored.';
    }

    private static String buildFindingFingerprint(
        String ruleKey,
        ExposureRecord record
    ) {
        String source =
            ruleKey +
            '|' +
            getUserKey(record) +
            '|' +
            getPermissionSourceDisplay(record) +
            '|' +
            getPermissionSetKey(record);
        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildDetailKey(
        Id securityScanId,
        String metricKey,
        String detailType,
        ExposureRecord record
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            metricKey +
            '|' +
            detailType +
            '|' +
            getUserKey(record) +
            '|' +
            getPermissionSourceDisplay(record) +
            '|' +
            getPermissionSetKey(record);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            metricKey +
            ':' +
            digest.left(24);
    }

    private static String getUserKey(ExposureRecord record) {
        return String.isBlank(record == null ? null : record.username)
            ? String.valueOf(record == null ? null : record.userId)
            : record.username;
    }

    private static String getUserDisplayName(ExposureRecord record) {
        return String.isBlank(record == null ? null : record.name)
            ? 'Unknown user'
            : record.name.left(255);
    }

    private static String getUsernameDisplay(ExposureRecord record) {
        return String.isBlank(record == null ? null : record.username)
            ? 'Unknown username'
            : record.username.left(255);
    }

    private static String getProfileDisplay(ExposureRecord record) {
        return String.isBlank(record == null ? null : record.profileName)
            ? 'Unknown profile'
            : record.profileName.left(255);
    }

    private static String getUserTypeDisplay(ExposureRecord record) {
        return String.isBlank(record == null ? null : record.userType)
            ? 'Unknown user type'
            : record.userType.left(255);
    }

    private static String getPermissionNameDisplay(ExposureRecord record) {
        return String.isBlank(record == null ? null : record.permissionName)
            ? 'Data permission'
            : record.permissionName.left(255);
    }

    private static String getPermissionSourceDisplay(ExposureRecord record) {
        return String.isBlank(record == null ? null : record.permissionSource)
            ? 'Permission source not captured'
            : record.permissionSource.left(255);
    }

    private static String getPermissionSetDisplay(ExposureRecord record) {
        return String.isBlank(record == null ? null : record.permissionSetName)
            ? 'No permission set source'
            : record.permissionSetName.left(255);
    }

    private static String getPermissionSetKey(ExposureRecord record) {
        return String.valueOf(record == null ? null : record.permissionSetId) +
            '|' +
            getPermissionSetDisplay(record);
    }

    private static String getPermissionSetGroupDisplay(ExposureRecord record) {
        return String.isBlank(
                record == null ? null : record.permissionSetGroupName
            )
            ? 'Permission set group not inferred'
            : record.permissionSetGroupName.left(255);
    }

    private static String getPermissionSetDisplayName(
        SObject permissionSetRow
    ) {
        String label = readString(permissionSetRow, 'Label');
        String name = readString(permissionSetRow, 'Name');
        return String.isBlank(label)
            ? (String.isBlank(name) ? 'Unnamed permission set' : name.left(255))
            : label.left(255);
    }

    private static Boolean readBoolean(SObject row, String fieldName) {
        try {
            Object value = row == null ? null : row.get(fieldName);

            if (value == null) {
                return null;
            }

            if (value instanceof Boolean) {
                return (Boolean) value;
            }

            return String.valueOf(value).toLowerCase() == 'true';
        } catch (Exception ex) {
            return null;
        }
    }

    private static String readString(SObject row, String fieldName) {
        try {
            Object value = row == null ? null : row.get(fieldName);
            return value == null ? null : String.valueOf(value);
        } catch (Exception ex) {
            return null;
        }
    }

    private static String safeDetailText(String value, Integer maxLength) {
        if (value == null || maxLength == null || maxLength <= 0) {
            return value;
        }

        String safeValue = value.replaceAll('[\\t\\r\\n]+', ' ').trim();
        String suffix = '... [trimmed]';

        if (safeValue.length() <= maxLength) {
            return safeValue;
        }

        Integer prefixLength = maxLength > suffix.length()
            ? maxLength - suffix.length()
            : 0;
        return safeValue.left(prefixLength) + suffix;
    }

    @TestVisible
    private static String describeExposureRecordForTest(ExposureRecord record) {
        return String.join(
            new List<String>{
                String.valueOf(
                    getMetricKeyForPermission(
                        record == null ? null : record.permissionName
                    )
                ),
                String.valueOf(getRuleKey(record)),
                String.valueOf(getFindingKey(record, Date.today())),
                String.valueOf(getFindingSeverity(record)),
                String.valueOf(getFindingTitle(record)),
                String.valueOf(isInactiveOrStale(record)),
                String.valueOf(isAdminUser(record)),
                String.valueOf(getRiskLevel(record)),
                String.valueOf(getRiskStatus(record)),
                String.valueOf(buildRiskReason(record)),
                String.valueOf(getRecommendation(record)),
                String.valueOf(buildEvidence(record)),
                String.valueOf(
                    buildFindingFingerprint(
                        String.isBlank(getRuleKey(record))
                            ? 'none'
                            : getRuleKey(record),
                        record
                    )
                ),
                String.valueOf(getUserKey(record)),
                String.valueOf(getUserDisplayName(record)),
                String.valueOf(getUsernameDisplay(record)),
                String.valueOf(getProfileDisplay(record)),
                String.valueOf(getUserTypeDisplay(record)),
                String.valueOf(getPermissionNameDisplay(record)),
                String.valueOf(getPermissionSourceDisplay(record)),
                String.valueOf(getPermissionSetDisplay(record)),
                String.valueOf(getPermissionSetGroupDisplay(record)),
                String.valueOf(getAvailablePermissionFields('Profile').size()),
                String.valueOf(
                    getAvailablePermissionFields('NoSuchObject__c').size()
                )
            },
            '|'
        );
    }

    private static String normalise(String value) {
        return String.isBlank(value) ? '' : value.trim().toLowerCase();
    }
}
