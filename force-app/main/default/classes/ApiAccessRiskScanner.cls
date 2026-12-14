public inherited sharing class ApiAccessRiskScanner {
    private static final String SECTION = 'Users';
    private static final String TOTAL_METRIC_KEY = 'api_access.users_with_api_enabled_count';
    private static final String PROFILE_SOURCE_METRIC_KEY = 'api_access.profile_source_user_count';
    private static final String PERMISSION_SET_SOURCE_METRIC_KEY = 'api_access.permission_set_source_user_count';
    private static final String ADMIN_METRIC_KEY = 'api_access.admin_user_count';
    private static final String STALE_METRIC_KEY = 'api_access.stale_or_never_login_user_count';
    private static final String INTEGRATION_METRIC_KEY = 'api_access.integration_user_count';
    private static final String BROAD_ACCESS_RULE_KEY = 'api_access.non_integration_user_access';
    private static final String STALE_ACCESS_RULE_KEY = 'api_access.stale_or_never_login_user_access';
    private static final String PERMISSION_SET_ACCESS_RULE_KEY = 'api_access.permission_set_user_access_review';
    private static final Integer STALE_LOGIN_DAYS = 90;
    private static final Integer MAX_DETAIL_ROWS = 1000;

    @TestVisible
    private static List<ApiAccessRecord> testApiAccessRecords;

    public class ApiAccessRiskScannerException extends Exception {
    }

    public class ApiAccessRecord {
        public Id userId;
        public String name;
        public String username;
        public Boolean isActive;
        public String userType;
        public String profileName;
        public Boolean profileApiEnabled;
        public List<String> permissionSetNames;
        public Datetime lastLoginDate;
    }

    private class ApiAccessSummary {
        public Integer totalActiveUsers = 0;
        public Integer profileSourceUsers = 0;
        public Integer permissionSetSourceUsers = 0;
        public Integer adminUsers = 0;
        public Integer staleOrNeverLoginUsers = 0;
        public Integer integrationUsers = 0;
        public Integer nonIntegrationUsers = 0;
        public Integer nonIntegrationStaleUsers = 0;
        public Integer nonIntegrationPermissionSetUsers = 0;
    }

    public static void scan(Id securityScanId) {
        if (securityScanId == null) {
            throw new ApiAccessRiskScannerException(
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
        List<ApiAccessRecord> records = getApiAccessRecords();
        ApiAccessSummary summary = buildSummary(records);

        Integer metricsInserted = insertMetrics(
            securityScanId,
            scanDate,
            summary
        );
        Integer detailRowsInserted = insertDetailRows(
            securityScanId,
            scanDate,
            records
        );
        Integer findingsInserted = insertFindings(
            securityScanId,
            scanDate,
            summary
        );

        SecurityObservatoryLogger.info(
            'ApiAccessRiskScanner',
            securityScanId,
            scanRecord.CorrelationId__c,
            'Application Programming Interface access scanner completed. ActiveApiUsers=' +
                summary.totalActiveUsers +
                '; ProfileSourceUsers=' +
                summary.profileSourceUsers +
                '; PermissionSetSourceUsers=' +
                summary.permissionSetSourceUsers +
                '; AdminUsers=' +
                summary.adminUsers +
                '; StaleOrNeverLoginUsers=' +
                summary.staleOrNeverLoginUsers +
                '; IntegrationUsers=' +
                summary.integrationUsers +
                '; MetricsInserted=' +
                metricsInserted +
                '; DetailRowsInserted=' +
                detailRowsInserted +
                '; FindingsInserted=' +
                findingsInserted
        );
    }

    private static List<ApiAccessRecord> getApiAccessRecords() {
        if (Test.isRunningTest() && testApiAccessRecords != null) {
            return testApiAccessRecords;
        }

        List<User> userRows = [
            SELECT
                Id,
                Name,
                Username,
                IsActive,
                ProfileId,
                Profile.Name,
                UserType,
                LastLoginDate
            FROM User
            WHERE IsActive = TRUE
            WITH USER_MODE
            LIMIT 50000
        ];

        Set<Id> profileIds = new Set<Id>();
        Set<Id> userIds = new Set<Id>();

        for (User userRecord : userRows) {
            userIds.add(userRecord.Id);

            if (userRecord.ProfileId != null) {
                profileIds.add(userRecord.ProfileId);
            }
        }

        Map<Id, Boolean> profileApiEnabledById = getProfileApiAccess(
            profileIds
        );
        Map<Id, List<String>> permissionSetNamesByUserId = getApiPermissionSetNamesByUserId(
            userIds
        );
        List<ApiAccessRecord> records = new List<ApiAccessRecord>();

        for (User userRecord : userRows) {
            Boolean profileApiEnabled =
                profileApiEnabledById.containsKey(userRecord.ProfileId) &&
                profileApiEnabledById.get(userRecord.ProfileId) == true;
            List<String> permissionSetNames = permissionSetNamesByUserId.containsKey(
                    userRecord.Id
                )
                ? permissionSetNamesByUserId.get(userRecord.Id)
                : new List<String>();

            if (!profileApiEnabled && permissionSetNames.isEmpty()) {
                continue;
            }

            ApiAccessRecord record = new ApiAccessRecord();
            record.userId = userRecord.Id;
            record.name = userRecord.Name;
            record.username = userRecord.Username;
            record.isActive = userRecord.IsActive;
            record.userType = userRecord.UserType;
            record.profileName = userRecord.Profile == null
                ? null
                : userRecord.Profile.Name;
            record.profileApiEnabled = profileApiEnabled;
            record.permissionSetNames = permissionSetNames;
            record.lastLoginDate = userRecord.LastLoginDate;
            records.add(record);
        }

        return records;
    }

    private static Map<Id, Boolean> getProfileApiAccess(Set<Id> profileIds) {
        Map<Id, Boolean> profileApiEnabledById = new Map<Id, Boolean>();

        if (profileIds == null || profileIds.isEmpty()) {
            return profileApiEnabledById;
        }

        for (Profile profileRecord : [
            SELECT Id, PermissionsApiEnabled
            FROM Profile
            WHERE Id IN :profileIds
            WITH USER_MODE
        ]) {
            profileApiEnabledById.put(
                profileRecord.Id,
                profileRecord.PermissionsApiEnabled
            );
        }

        return profileApiEnabledById;
    }

    private static Map<Id, List<String>> getApiPermissionSetNamesByUserId(
        Set<Id> userIds
    ) {
        Map<Id, List<String>> permissionSetNamesByUserId = new Map<Id, List<String>>();

        if (userIds == null || userIds.isEmpty()) {
            return permissionSetNamesByUserId;
        }

        Map<Id, String> apiPermissionSetNameById = new Map<Id, String>();

        for (PermissionSet permissionSetRecord : [
            SELECT Id, Name, Label
            FROM PermissionSet
            WHERE PermissionsApiEnabled = TRUE AND IsOwnedByProfile = FALSE
            WITH USER_MODE
            LIMIT 50000
        ]) {
            apiPermissionSetNameById.put(
                permissionSetRecord.Id,
                getPermissionSetDisplayName(permissionSetRecord)
            );
        }

        if (apiPermissionSetNameById.isEmpty()) {
            return permissionSetNamesByUserId;
        }

        for (PermissionSetAssignment assignmentRecord : [
            SELECT AssigneeId, PermissionSetId
            FROM PermissionSetAssignment
            WHERE
                AssigneeId IN :userIds
                AND PermissionSetId IN :apiPermissionSetNameById.keySet()
            WITH USER_MODE
            LIMIT 50000
        ]) {
            if (
                !permissionSetNamesByUserId.containsKey(
                    assignmentRecord.AssigneeId
                )
            ) {
                permissionSetNamesByUserId.put(
                    assignmentRecord.AssigneeId,
                    new List<String>()
                );
            }

            permissionSetNamesByUserId.get(assignmentRecord.AssigneeId)
                .add(
                    apiPermissionSetNameById.get(
                        assignmentRecord.PermissionSetId
                    )
                );
        }

        return permissionSetNamesByUserId;
    }

    private static ApiAccessSummary buildSummary(
        List<ApiAccessRecord> records
    ) {
        ApiAccessSummary summary = new ApiAccessSummary();

        for (ApiAccessRecord record : records) {
            if (!isActiveUser(record)) {
                continue;
            }

            summary.totalActiveUsers++;

            if (hasProfileApiAccess(record)) {
                summary.profileSourceUsers++;
            }

            if (hasPermissionSetApiAccess(record)) {
                summary.permissionSetSourceUsers++;
            }

            if (isAdminUser(record)) {
                summary.adminUsers++;
            }

            if (isLoginStale(record.lastLoginDate)) {
                summary.staleOrNeverLoginUsers++;
            }

            Boolean expectedIntegrationUser = isExpectedIntegrationUser(record);

            if (expectedIntegrationUser) {
                summary.integrationUsers++;
            } else {
                summary.nonIntegrationUsers++;

                if (isLoginStale(record.lastLoginDate)) {
                    summary.nonIntegrationStaleUsers++;
                }

                if (hasPermissionSetApiAccess(record)) {
                    summary.nonIntegrationPermissionSetUsers++;
                }
            }
        }

        return summary;
    }

    private static Integer insertMetrics(
        Id securityScanId,
        Date scanDate,
        ApiAccessSummary summary
    ) {
        List<Security_Metric__c> metrics = new List<Security_Metric__c>{
            buildMetric(
                securityScanId,
                scanDate,
                TOTAL_METRIC_KEY,
                'Active API Enabled Users',
                summary.totalActiveUsers,
                summary.nonIntegrationUsers > 0
                    ? 'Medium'
                    : getInfoSeverity(summary.totalActiveUsers),
                38
            ),
            buildMetric(
                securityScanId,
                scanDate,
                PROFILE_SOURCE_METRIC_KEY,
                'API Access From Profiles',
                summary.profileSourceUsers,
                getInfoSeverity(summary.profileSourceUsers),
                39
            ),
            buildMetric(
                securityScanId,
                scanDate,
                PERMISSION_SET_SOURCE_METRIC_KEY,
                'API Access From Permission Sets',
                summary.permissionSetSourceUsers,
                summary.nonIntegrationPermissionSetUsers > 0
                    ? 'Medium'
                    : getInfoSeverity(summary.permissionSetSourceUsers),
                40
            ),
            buildMetric(
                securityScanId,
                scanDate,
                ADMIN_METRIC_KEY,
                'Admin Users With API Access',
                summary.adminUsers,
                summary.adminUsers > 0 ? 'High' : 'None',
                41
            ),
            buildMetric(
                securityScanId,
                scanDate,
                STALE_METRIC_KEY,
                'Stale or Never-Login Users With API Access',
                summary.staleOrNeverLoginUsers,
                summary.nonIntegrationStaleUsers > 0
                    ? 'High'
                    : getInfoSeverity(summary.staleOrNeverLoginUsers),
                42
            ),
            buildMetric(
                securityScanId,
                scanDate,
                INTEGRATION_METRIC_KEY,
                'Integration Users With API Access',
                summary.integrationUsers,
                getInfoSeverity(summary.integrationUsers),
                43
            )
        };

        Database.insert(metrics, AccessLevel.USER_MODE);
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
        metricRecord.Evidence__c = 'API access exposure summary generated from profile and permission set metadata. No secrets, tokens, session identifiers or raw IP addresses are stored.';
        metricRecord.Recommendation__c = 'Review API access grants and make any permission changes manually through an approved process.';
        return metricRecord;
    }

    private static Integer insertDetailRows(
        Id securityScanId,
        Date scanDate,
        List<ApiAccessRecord> records
    ) {
        List<Security_Scan_Detail__c> detailRows = new List<Security_Scan_Detail__c>();

        for (ApiAccessRecord record : records) {
            if (detailRows.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            if (!isActiveUser(record)) {
                continue;
            }

            addDetailRow(
                detailRows,
                securityScanId,
                record,
                TOTAL_METRIC_KEY,
                'API Enabled User',
                getFindingKeyForMetric(TOTAL_METRIC_KEY, scanDate)
            );

            if (hasProfileApiAccess(record)) {
                addDetailRow(
                    detailRows,
                    securityScanId,
                    record,
                    PROFILE_SOURCE_METRIC_KEY,
                    'API Enabled By Profile',
                    null
                );
            }

            if (hasPermissionSetApiAccess(record)) {
                addDetailRow(
                    detailRows,
                    securityScanId,
                    record,
                    PERMISSION_SET_SOURCE_METRIC_KEY,
                    'API Enabled By Permission Set',
                    getFindingKeyForMetric(
                        PERMISSION_SET_SOURCE_METRIC_KEY,
                        scanDate
                    )
                );
            }

            if (isAdminUser(record)) {
                addDetailRow(
                    detailRows,
                    securityScanId,
                    record,
                    ADMIN_METRIC_KEY,
                    'API Enabled Admin User',
                    getFindingKeyForMetric(TOTAL_METRIC_KEY, scanDate)
                );
            }

            if (isLoginStale(record.lastLoginDate)) {
                addDetailRow(
                    detailRows,
                    securityScanId,
                    record,
                    STALE_METRIC_KEY,
                    'API Enabled Stale User',
                    getFindingKeyForMetric(STALE_METRIC_KEY, scanDate)
                );
            }

            if (isExpectedIntegrationUser(record)) {
                addDetailRow(
                    detailRows,
                    securityScanId,
                    record,
                    INTEGRATION_METRIC_KEY,
                    'API Enabled Integration User',
                    null
                );
            }
        }

        detailRows = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
            detailRows
        );
        if (!detailRows.isEmpty()) {
            sanitiseDetailRows(detailRows);
            Database.insert(detailRows, AccessLevel.USER_MODE);
        }

        return detailRows.size();
    }

    private static void addDetailRow(
        List<Security_Scan_Detail__c> detailRows,
        Id securityScanId,
        ApiAccessRecord record,
        String metricKey,
        String detailType,
        String findingKey
    ) {
        if (detailRows.size() >= MAX_DETAIL_ROWS) {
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
        detail.FindingKey__c = shouldSuppressFindingLink(record, findingKey)
            ? null
            : findingKey;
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
        detail.Count__c = getSourceCount(record);
        detail.Application__c = buildRiskReason(record);
        detail.LoginType__c = getPermissionSource(record);
        detail.ApiType__c = getPermissionSourceDisplay(record);
        detail.Platform__c = 'Stale threshold ' + STALE_LOGIN_DAYS + ' days';
        detail.RiskLevel__c = getRiskLevel(record);
        detail.Evidence__c = buildDetailEvidence(record);
        detail.Recommendation__c = 'Review the API access source and make any profile or permission set changes manually through an approved process.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);

        detailRows.add(detail);
    }

    private static void sanitiseDetailRows(
        List<Security_Scan_Detail__c> detailRows
    ) {
        for (Security_Scan_Detail__c detail : detailRows) {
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

    private static Integer insertFindings(
        Id securityScanId,
        Date scanDate,
        ApiAccessSummary summary
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();

        if (summary.nonIntegrationUsers > 0) {
            findings.add(
                buildAggregateFinding(
                    securityScanId,
                    scanDate,
                    BROAD_ACCESS_RULE_KEY,
                    'Non-integration users have API access',
                    'High',
                    summary.nonIntegrationUsers,
                    'Non-integration active users have Application Programming Interface access. Review required.',
                    'Review whether each non-integration user still requires API access and change profile or permission set grants manually if appropriate.'
                )
            );
        }

        if (summary.nonIntegrationStaleUsers > 0) {
            findings.add(
                buildAggregateFinding(
                    securityScanId,
                    scanDate,
                    STALE_ACCESS_RULE_KEY,
                    'Stale users have API access',
                    'High',
                    summary.nonIntegrationStaleUsers,
                    'Non-integration active users with stale or no login have Application Programming Interface access.',
                    'Review stale users with API access and remove access manually through an approved lifecycle process where appropriate.'
                )
            );
        }

        if (summary.nonIntegrationPermissionSetUsers > 0) {
            findings.add(
                buildAggregateFinding(
                    securityScanId,
                    scanDate,
                    PERMISSION_SET_ACCESS_RULE_KEY,
                    'API access granted by permission set requires ownership review',
                    'Medium',
                    summary.nonIntegrationPermissionSetUsers,
                    'Non-integration active users have Application Programming Interface access from a permission set. Ownership was not inferred by this read-only scanner.',
                    'Review permission set ownership and assignments manually. No permission set assignments are changed by this scanner.'
                )
            );
        }

        if (!findings.isEmpty()) {
            Database.insert(findings, AccessLevel.USER_MODE);
        }

        return findings.size();
    }

    private static Security_Finding__c buildAggregateFinding(
        Id securityScanId,
        Date scanDate,
        String ruleKey,
        String title,
        String severity,
        Integer impactedCount,
        String evidence,
        String recommendation
    ) {
        String fingerprint = buildAggregateFingerprint(ruleKey, scanDate);
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = ruleKey + ':' + fingerprint.left(24);
        finding.FindingFingerprint__c = fingerprint;
        finding.Title__c = title;
        finding.Category__c = ruleKey == PERMISSION_SET_ACCESS_RULE_KEY
            ? 'Permission Set'
            : 'User';
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = severity == 'High' ? 80 : 50;
        finding.Evidence__c =
            evidence +
            ' Impacted users=' +
            String.valueOf(impactedCount) +
            '; Stale threshold=' +
            STALE_LOGIN_DAYS +
            ' days.' +
            ' No secrets, tokens, session identifiers or raw IP addresses are stored.';
        finding.Recommendation__c = recommendation;
        finding.SourceObjectApiName__c = 'User';
        finding.SourceRecordName__c = 'API access exposure';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static String getPermissionSetDisplayName(
        PermissionSet permissionSetRecord
    ) {
        if (!String.isBlank(permissionSetRecord.Label)) {
            return permissionSetRecord.Label.left(255);
        }

        return String.isBlank(permissionSetRecord.Name)
            ? 'Unnamed permission set'
            : permissionSetRecord.Name.left(255);
    }

    private static Boolean hasProfileApiAccess(ApiAccessRecord record) {
        return record != null && record.profileApiEnabled == true;
    }

    private static Boolean hasPermissionSetApiAccess(ApiAccessRecord record) {
        return record != null &&
            record.permissionSetNames != null &&
            !record.permissionSetNames.isEmpty();
    }

    private static Boolean isActiveUser(ApiAccessRecord record) {
        return record != null && record.isActive == true;
    }

    private static Boolean isAdminUser(ApiAccessRecord record) {
        return normalise(record == null ? null : record.profileName) ==
            'system administrator';
    }

    private static Boolean isLoginStale(Datetime lastLoginDate) {
        if (lastLoginDate == null) {
            return true;
        }

        return lastLoginDate < System.now().addDays(-STALE_LOGIN_DAYS);
    }

    private static Boolean isExpectedIntegrationUser(ApiAccessRecord record) {
        if (record == null) {
            return false;
        }

        if (normalise(record.userType) == 'automatedprocess') {
            return true;
        }

        return containsIntegrationSignal(record.username) ||
            containsIntegrationSignal(record.name) ||
            containsIntegrationSignal(record.profileName) ||
            containsApiOnlySignal(record.profileName);
    }

    private static Boolean containsIntegrationSignal(String value) {
        return normalise(value).contains('integration');
    }

    private static Boolean containsApiOnlySignal(String value) {
        String normalised = normalise(value);
        return normalised.contains('api only') ||
            normalised.contains('api user');
    }

    private static String getRiskLevel(ApiAccessRecord record) {
        if (isAdminUser(record)) {
            return 'High';
        }

        if (isExpectedIntegrationUser(record)) {
            return 'Info';
        }

        if (isLoginStale(record.lastLoginDate)) {
            return 'High';
        }

        return 'Medium';
    }

    private static String getRiskStatus(ApiAccessRecord record) {
        String riskLevel = getRiskLevel(record);

        if (riskLevel == 'High') {
            return 'High risk review';
        }

        if (riskLevel == 'Medium') {
            return 'Review required';
        }

        return 'Expected integration review';
    }

    private static String buildRiskReason(ApiAccessRecord record) {
        if (isAdminUser(record)) {
            if (isLoginStale(record.lastLoginDate)) {
                return 'Admin user with API access and stale or no login. Review required.';
            }

            return 'Admin user with API access. Review required.';
        }

        if (isExpectedIntegrationUser(record)) {
            return 'Expected integration user inferred from safe user/profile naming. Review required.';
        }

        if (isLoginStale(record.lastLoginDate)) {
            return 'Non-integration active user with stale or no login and API access.';
        }

        return 'Standard active user with API access. Review required.';
    }

    private static String getPermissionSource(ApiAccessRecord record) {
        Boolean profileSource = hasProfileApiAccess(record);
        Boolean permissionSetSource = hasPermissionSetApiAccess(record);

        if (profileSource && permissionSetSource) {
            return 'Profile and Permission Set';
        }

        if (profileSource) {
            return 'Profile';
        }

        if (permissionSetSource) {
            return 'Permission Set';
        }

        return 'Not captured';
    }

    private static String getPermissionSourceDisplay(ApiAccessRecord record) {
        String source = getPermissionSource(record);
        return source == 'Not captured' ? 'Unknown' : source;
    }

    private static Integer getSourceCount(ApiAccessRecord record) {
        Integer sourceCount = 0;

        if (hasProfileApiAccess(record)) {
            sourceCount++;
        }

        if (hasPermissionSetApiAccess(record)) {
            sourceCount++;
        }

        return sourceCount;
    }

    private static String getPermissionSetNamesDisplay(ApiAccessRecord record) {
        if (!hasPermissionSetApiAccess(record)) {
            return 'No API-enabled permission set source';
        }

        List<String> names = new List<String>();

        for (String permissionSetName : record.permissionSetNames) {
            if (!String.isBlank(permissionSetName)) {
                names.add(permissionSetName.left(80));
            }
        }

        if (names.isEmpty()) {
            return 'Permission set name not exposed';
        }

        return String.join(names, ', ').left(255);
    }

    private static String buildDetailEvidence(ApiAccessRecord record) {
        return 'API access detail. User=' +
            getUsernameDisplay(record) +
            '; Name=' +
            getUserDisplayName(record) +
            '; Active=' +
            String.valueOf(record.isActive) +
            '; UserType=' +
            getUserTypeDisplay(record) +
            '; Profile=' +
            getProfileDisplay(record) +
            '; PermissionSource=' +
            getPermissionSource(record) +
            '; PermissionSets=' +
            getPermissionSetNamesDisplay(record) +
            '; LastLoginDate=' +
            String.valueOf(record.lastLoginDate) +
            '; Risk=' +
            getRiskLevel(record) +
            '; Reason=' +
            buildRiskReason(record) +
            '. No secrets, tokens, session identifiers, OAuth token data or raw IP addresses are stored.';
    }

    private static Boolean shouldSuppressFindingLink(
        ApiAccessRecord record,
        String findingKey
    ) {
        return String.isBlank(findingKey) || isExpectedIntegrationUser(record);
    }

    private static String getFindingKeyForMetric(
        String metricKey,
        Date scanDate
    ) {
        if (metricKey == TOTAL_METRIC_KEY || metricKey == ADMIN_METRIC_KEY) {
            return buildAggregateFindingKey(BROAD_ACCESS_RULE_KEY, scanDate);
        }

        if (metricKey == STALE_METRIC_KEY) {
            return buildAggregateFindingKey(STALE_ACCESS_RULE_KEY, scanDate);
        }

        if (metricKey == PERMISSION_SET_SOURCE_METRIC_KEY) {
            return buildAggregateFindingKey(
                PERMISSION_SET_ACCESS_RULE_KEY,
                scanDate
            );
        }

        return null;
    }

    @TestVisible
    private static String buildAggregateFindingKey(
        String ruleKey,
        Date scanDate
    ) {
        return ruleKey +
            ':' +
            buildAggregateFingerprint(ruleKey, scanDate).left(24);
    }

    private static String buildAggregateFingerprint(
        String ruleKey,
        Date scanDate
    ) {
        String source = ruleKey;
        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildDetailKey(
        Id securityScanId,
        String metricKey,
        String detailType,
        ApiAccessRecord record
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            String.valueOf(metricKey) +
            '|' +
            String.valueOf(detailType) +
            '|' +
            getUserKey(record) +
            '|' +
            getPermissionSource(record);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            metricKey +
            ':' +
            digest.left(24);
    }

    private static String getUserKey(ApiAccessRecord record) {
        if (record == null) {
            return 'unknown-user';
        }

        return String.isBlank(record.username)
            ? String.valueOf(record.userId)
            : record.username;
    }

    private static String getUserDisplayName(ApiAccessRecord record) {
        return String.isBlank(record == null ? null : record.name)
            ? 'Unknown user'
            : record.name.left(255);
    }

    private static String getUsernameDisplay(ApiAccessRecord record) {
        return String.isBlank(record == null ? null : record.username)
            ? 'Unknown username'
            : record.username.left(255);
    }

    private static String getProfileDisplay(ApiAccessRecord record) {
        return String.isBlank(record == null ? null : record.profileName)
            ? 'Unknown profile'
            : record.profileName.left(255);
    }

    private static String getUserTypeDisplay(ApiAccessRecord record) {
        return String.isBlank(record == null ? null : record.userType)
            ? 'Unknown user type'
            : record.userType.left(255);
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

    private static String getInfoSeverity(Integer value) {
        return value == null || value == 0 ? 'None' : 'Info';
    }

    private static String normalise(String value) {
        return String.isBlank(value) ? '' : value.trim().toLowerCase();
    }
}
