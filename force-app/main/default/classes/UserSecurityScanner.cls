public inherited sharing class UserSecurityScanner {
    private static final Integer STALE_LOGIN_DAYS = 90;
    private static final Integer MAX_SOURCE_ROWS = 49999;
    // Up to twelve output-trigger scan reads (metrics 1, detail 5, findings 5,
    // coverage 1), three later J3 scan headers, and at most twelve
    // same-transaction Tooling preflight rows: scan 1, existing detail
    // 1, ready source org 2, legacy detail 1, connection persistence 6, and
    // detail trigger 1. This is an upper bound, not an expected row count.
    private static final Integer DOWNSTREAM_QUERY_ROW_RESERVE = 12 + 3 + 12;
    private static final Integer MAX_FINDINGS = 1000;
    @TestVisible
    private static final Integer MAX_DETAIL_ROWS = 1000;

    @TestVisible
    private static List<UserRecord> testUserRecords;

    @TestVisible
    private static Integer testMaxDetailRowsOverride;

    @TestVisible
    private static Integer testSourceRecordLimitOverride;

    @TestVisible
    private static Integer testRemainingQueryRowsOverride;

    @TestVisible
    private static List<UserLogin> testUserLoginRecords;

    private static String sourceEvidenceReason;

    private class UserSourceResult {
        List<UserRecord> records = new List<UserRecord>();
        Boolean capacityTruncated = false;
        Boolean usableEvidence = true;
    }

    private class FrozenStatusResult {
        Map<Id, Boolean> byUserId = new Map<Id, Boolean>();
        Boolean complete = true;
    }

    public class UserSecurityScannerException extends Exception {
    }

    public class UserRecord {
        public Id userId;
        public String name;
        public String username;
        public Boolean isActive;
        public Boolean isFrozen;
        public String profileName;
        public String userType;
        public String roleName;
        public Datetime lastLoginDate;
        public Datetime createdDate;
    }

    public static void scan(Id securityScanId) {
        if (securityScanId == null) {
            throw new UserSecurityScannerException(
                'Security Scan Id is required.'
            );
        }
        if (remainingQueryRows() == 0) {
            sourceEvidenceReason = 'capacity_truncated';
            return;
        }

        Security_Scan__c scanRecord = [
            SELECT Id, ScanDate__c, CorrelationId__c, EffectiveEvidenceLevel__c
            FROM Security_Scan__c
            WHERE Id = :securityScanId
            WITH USER_MODE
            LIMIT 1
        ];

        Date scanDate = scanRecord.ScanDate__c == null
            ? Date.today()
            : scanRecord.ScanDate__c;
        UserSourceResult sourceResult = getUserRecords();
        List<UserRecord> allUsers = sourceResult.records;
        sourceEvidenceReason = sourceResult.capacityTruncated
            ? 'capacity_truncated'
            : 'source_visibility_limited';
        if (!sourceResult.usableEvidence) {
            return;
        }
        List<UserRecord> activeUserRecords = filterActiveUsers(allUsers);

        Integer totalUsers = allUsers.size();
        Integer activeUsers = activeUserRecords.size();
        Integer inactiveUsers = totalUsers - activeUsers;
        Integer frozenUsers = 0;
        Integer systemAdminUsers = 0;
        Integer noRecentLoginUsers = 0;
        Integer adminNoRecentLoginUsers = 0;
        Integer activeFrozenUsers = 0;

        for (UserRecord userRecord : activeUserRecords) {
            Boolean isFrozen = userRecord.isFrozen == true;
            Boolean isSystemAdmin =
                userRecord.profileName == 'System Administrator';
            Boolean isNoRecentLogin =
                !isFrozen && isLoginStale(userRecord.lastLoginDate);

            if (isFrozen) {
                frozenUsers++;
            }

            if (isSystemAdmin) {
                systemAdminUsers++;
            }

            if (isNoRecentLogin) {
                noRecentLoginUsers++;
            }

            if (isSystemAdmin && isNoRecentLogin) {
                adminNoRecentLoginUsers++;
            }

            if (isFrozen) {
                activeFrozenUsers++;
            }
        }

        SecurityScanDmlHeadroomService.requireMandatoryHeadroom(
            'user_security',
            10
        );
        List<Integer> capacityCounts = new List<Integer>{ 0, 0 };
        insertMetrics(
            securityScanId,
            scanDate,
            totalUsers,
            activeUsers,
            inactiveUsers,
            frozenUsers,
            systemAdminUsers,
            noRecentLoginUsers,
            adminNoRecentLoginUsers,
            activeFrozenUsers
        );

        Integer detailRowsInserted = insertDetailRows(
            securityScanId,
            scanRecord.EffectiveEvidenceLevel__c,
            activeUserRecords,
            capacityCounts
        );
        Integer findingsInserted = insertFindings(
            securityScanId,
            scanDate,
            activeUserRecords,
            capacityCounts
        );
        if (capacityCounts[1] > 0) {
            Database.insert(
                SecurityScanDmlHeadroomService.buildCapacityCoverageDetail(
                    securityScanId,
                    'user_security',
                    'Users',
                    capacityCounts[0],
                    capacityCounts[1]
                ),
                AccessLevel.USER_MODE
            );
        }

        SecurityObservatoryLogger.info(
            'UserSecurityScanner',
            securityScanId,
            scanRecord.CorrelationId__c,
            'User Security scanner completed. TotalUsers=' +
                totalUsers +
                '; ActiveUsers=' +
                activeUsers +
                '; InactiveUsers=' +
                inactiveUsers +
                '; FrozenUsers=' +
                frozenUsers +
                '; SystemAdminUsers=' +
                systemAdminUsers +
                '; NoRecentLoginUsers=' +
                noRecentLoginUsers +
                '; AdminNoRecentLoginUsers=' +
                adminNoRecentLoginUsers +
                '; ActiveFrozenUsers=' +
                activeFrozenUsers +
                '; DetailRowsInserted=' +
                detailRowsInserted +
                '; FindingsInserted=' +
                findingsInserted
        );
    }

    public static String getSourceEvidenceReasonForCurrentScan() {
        return sourceEvidenceReason;
    }

    private static UserSourceResult getUserRecords() {
        Integer sourceCap = Test.isRunningTest() &&
            testSourceRecordLimitOverride != null
            ? testSourceRecordLimitOverride
            : MAX_SOURCE_ROWS;
        // The User and UserLogin N+1 probes may each return A+1 rows.
        // 2A+2+T <= R, so A <= floor((R-T-2)/2).
        Integer sourceLimit = Math.min(
            sourceCap,
            Math.max(
                0,
                (remainingQueryRows() - DOWNSTREAM_QUERY_ROW_RESERVE - 2) / 2
            )
        );
        if (sourceLimit <= 0) {
            UserSourceResult unavailable = new UserSourceResult();
            unavailable.capacityTruncated = true;
            unavailable.usableEvidence = false;
            return unavailable;
        }
        if (Test.isRunningTest() && testUserRecords != null) {
            return trimUserRecords(testUserRecords, sourceLimit);
        }

        UserSourceResult sourceResult = new UserSourceResult();
        Set<Id> userIds = new Set<Id>();
        Integer sourceQueryLimit = sourceLimit + 1;

        List<User> users = [
            SELECT
                Id,
                Name,
                Username,
                IsActive,
                Profile.Name,
                UserType,
                UserRole.Name,
                LastLoginDate,
                CreatedDate
            FROM User
            WITH USER_MODE
            ORDER BY Id ASC
            LIMIT :sourceQueryLimit
        ];

        sourceResult.capacityTruncated = users.size() > sourceLimit;
        if (sourceResult.capacityTruncated) {
            while (users.size() > sourceLimit) {
                users.remove(users.size() - 1);
            }
        }

        for (User userRecord : users) {
            userIds.add(userRecord.Id);
        }

        FrozenStatusResult frozenStatus = getFrozenStatusByUserId(
            userIds,
            sourceLimit
        );
        if (!frozenStatus.complete) {
            sourceResult.capacityTruncated = true;
            sourceResult.usableEvidence = false;
            return sourceResult;
        }
        Map<Id, Boolean> frozenByUserId = frozenStatus.byUserId;

        for (User userRecord : users) {
            UserRecord record = new UserRecord();
            record.userId = userRecord.Id;
            record.name = userRecord.Name;
            record.username = userRecord.Username;
            record.isActive = userRecord.IsActive;
            record.isFrozen = frozenByUserId.containsKey(userRecord.Id)
                ? frozenByUserId.get(userRecord.Id)
                : false;
            record.profileName = userRecord.Profile == null
                ? null
                : userRecord.Profile.Name;
            record.userType = userRecord.UserType;
            record.roleName = userRecord.UserRole == null
                ? null
                : userRecord.UserRole.Name;
            record.lastLoginDate = userRecord.LastLoginDate;
            record.createdDate = userRecord.CreatedDate;
            sourceResult.records.add(record);
        }

        return sourceResult;
    }

    private static UserSourceResult trimUserRecords(
        List<UserRecord> records,
        Integer sourceLimit
    ) {
        UserSourceResult result = new UserSourceResult();
        if (records == null) {
            return result;
        }
        result.capacityTruncated = records.size() > sourceLimit;
        Integer retainedCount = Math.min(records.size(), sourceLimit);
        for (Integer index = 0; index < retainedCount; index++) {
            result.records.add(records[index]);
        }
        return result;
    }

    private static List<UserRecord> filterActiveUsers(List<UserRecord> users) {
        List<UserRecord> activeUsers = new List<UserRecord>();

        for (UserRecord userRecord : users) {
            if (userRecord != null && userRecord.isActive == true) {
                activeUsers.add(userRecord);
            }
        }

        return activeUsers;
    }

    private static FrozenStatusResult getFrozenStatusByUserId(
        Set<Id> userIds,
        Integer sourceLimit
    ) {
        FrozenStatusResult result = new FrozenStatusResult();

        if (userIds.isEmpty()) {
            return result;
        }

        Integer enrichmentQueryLimit = sourceLimit + 1;
        if (
            remainingQueryRows() <
            enrichmentQueryLimit + DOWNSTREAM_QUERY_ROW_RESERVE
        ) {
            result.complete = false;
            return result;
        }
        List<UserLogin> loginRecords = Test.isRunningTest() &&
            testUserLoginRecords != null
            ? testUserLoginRecords
            : [
                  SELECT UserId, IsFrozen
                  FROM UserLogin
                  WHERE UserId IN :userIds
                  WITH USER_MODE
                  LIMIT :enrichmentQueryLimit
              ];
        // A+1 is a sentinel: cardinality per UserId is not assumed. Partial
        // frozen status cannot be used to report complete or clean evidence.
        if (loginRecords.size() > sourceLimit) {
            result.complete = false;
            return result;
        }
        for (UserLogin loginRecord : loginRecords) {
            result.byUserId.put(loginRecord.UserId, loginRecord.IsFrozen);
        }
        return result;
    }

    private static Integer remainingQueryRows() {
        Integer liveRemaining = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() && testRemainingQueryRowsOverride != null
            ? Math.min(liveRemaining, Math.max(0, testRemainingQueryRowsOverride))
            : liveRemaining;
    }

    private static void insertMetrics(
        Id securityScanId,
        Date scanDate,
        Integer totalUsers,
        Integer activeUsers,
        Integer inactiveUsers,
        Integer frozenUsers,
        Integer systemAdminUsers,
        Integer noRecentLoginUsers,
        Integer adminNoRecentLoginUsers,
        Integer activeFrozenUsers
    ) {
        List<Security_Metric__c> metrics = new List<Security_Metric__c>();

        metrics.add(
            buildMetric(
                securityScanId,
                scanDate,
                'users.total_count',
                'Total Users',
                totalUsers,
                'Info',
                30
            )
        );
        metrics.add(
            buildMetric(
                securityScanId,
                scanDate,
                'users.active_count',
                'Active Users',
                activeUsers,
                'Info',
                31
            )
        );
        metrics.add(
            buildMetric(
                securityScanId,
                scanDate,
                'users.inactive_count',
                'Inactive Users - Hygiene Context',
                inactiveUsers,
                'Info',
                32
            )
        );
        metrics.add(
            buildMetric(
                securityScanId,
                scanDate,
                'users.frozen_count',
                'Frozen Users - Hygiene Context',
                frozenUsers,
                getInfoSeverity(frozenUsers),
                33
            )
        );
        metrics.add(
            buildMetric(
                securityScanId,
                scanDate,
                'users.system_admin_count',
                'System Administrators',
                systemAdminUsers,
                systemAdminUsers > 5 ? 'Medium' : 'Info',
                34
            )
        );
        metrics.add(
            buildMetric(
                securityScanId,
                scanDate,
                'users.no_recent_login_90_days_count',
                'Users Without Recent Login',
                noRecentLoginUsers,
                noRecentLoginUsers > 0 ? 'Low' : 'None',
                35
            )
        );
        metrics.add(
            buildMetric(
                securityScanId,
                scanDate,
                'users.admin_no_recent_login_90_days_count',
                'Admins Without Recent Login',
                adminNoRecentLoginUsers,
                adminNoRecentLoginUsers > 0 ? 'High' : 'None',
                36
            )
        );
        metrics.add(
            buildMetric(
                securityScanId,
                scanDate,
                'users.active_frozen_count',
                'Active Frozen Users',
                activeFrozenUsers,
                activeFrozenUsers > 0 ? 'Medium' : 'None',
                37
            )
        );

        Database.insert(metrics, AccessLevel.USER_MODE);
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
        metricRecord.Section__c = 'Users';
        metricRecord.MetricKey__c = metricKey;
        metricRecord.MetricLabel__c = metricLabel;
        metricRecord.MetricType__c = 'Count';
        metricRecord.NumberValue__c = value;
        metricRecord.Severity__c = severity;
        metricRecord.DisplayOrder__c = displayOrder;
        metricRecord.Evidence__c = 'User security posture from the caller-visible source population. A zero count is not proof of zero organisation-wide exposure.';
        metricRecord.Recommendation__c = 'Review administrator count, frozen users and stale active users during the security review.';
        return metricRecord;
    }

    private static String getInfoSeverity(Integer value) {
        return value == null || value == 0 ? 'None' : 'Info';
    }

    private static Integer insertDetailRows(
        Id securityScanId,
        String evidenceDetailLevel,
        List<UserRecord> users,
        List<Integer> capacityCounts
    ) {
        List<Security_Scan_Detail__c> activeUserDetailRows = new List<Security_Scan_Detail__c>();
        List<Security_Scan_Detail__c> riskDetailRows = new List<Security_Scan_Detail__c>();
        Integer detailRowLimit = resolveDetailRowLimit();

        if (
            !SecurityObservatoryExposurePolicy.isTopIssues(evidenceDetailLevel)
        ) {
            for (UserRecord userRecord : users) {
                if (activeUserDetailRows.size() >= detailRowLimit) {
                    break;
                }

                if (userRecord.isActive == true) {
                    addDetailRow(
                        activeUserDetailRows,
                        securityScanId,
                        userRecord,
                        'users.active_count',
                        'Active User',
                        'Active user',
                        'Info',
                        1,
                        'Active=true'
                    );
                }
            }
        }

        for (UserRecord userRecord : users) {
            if (
                activeUserDetailRows.size() + riskDetailRows.size() >=
                detailRowLimit
            ) {
                break;
            }

            Boolean isActive = userRecord.isActive == true;
            Boolean isFrozen = userRecord.isFrozen == true;
            Boolean isSystemAdmin =
                userRecord.profileName == 'System Administrator';
            Boolean isNoRecentLogin =
                isActive &&
                !isFrozen &&
                isLoginStale(userRecord.lastLoginDate);

            if (
                isFrozen &&
                activeUserDetailRows.size() + riskDetailRows.size() <
                detailRowLimit
            ) {
                addDetailRow(
                    riskDetailRows,
                    securityScanId,
                    userRecord,
                    'users.frozen_count',
                    'Frozen User',
                    'Frozen user',
                    'Medium',
                    1,
                    'Frozen status=true'
                );
            }

            if (
                isActive &&
                isFrozen &&
                activeUserDetailRows.size() + riskDetailRows.size() <
                detailRowLimit
            ) {
                addDetailRow(
                    riskDetailRows,
                    securityScanId,
                    userRecord,
                    'users.active_frozen_count',
                    'Active Frozen User',
                    'Active frozen user',
                    'Medium',
                    1,
                    'Active=true; Frozen=true'
                );
            }

            if (
                isSystemAdmin &&
                activeUserDetailRows.size() + riskDetailRows.size() <
                detailRowLimit
            ) {
                addDetailRow(
                    riskDetailRows,
                    securityScanId,
                    userRecord,
                    'users.system_admin_count',
                    'System Administrator User',
                    'System Administrator',
                    'Info',
                    1,
                    'Admin reason=System Administrator profile'
                );
            }

            if (
                isNoRecentLogin &&
                activeUserDetailRows.size() + riskDetailRows.size() <
                detailRowLimit
            ) {
                addDetailRow(
                    riskDetailRows,
                    securityScanId,
                    userRecord,
                    'users.no_recent_login_90_days_count',
                    'Stale Login User',
                    'No recent login',
                    'Low',
                    STALE_LOGIN_DAYS,
                    'Stale threshold=' + STALE_LOGIN_DAYS + ' days'
                );
            }

            if (
                isSystemAdmin &&
                isNoRecentLogin &&
                activeUserDetailRows.size() + riskDetailRows.size() <
                detailRowLimit
            ) {
                addDetailRow(
                    riskDetailRows,
                    securityScanId,
                    userRecord,
                    'users.admin_no_recent_login_90_days_count',
                    'Administrator Without Recent Login',
                    'Admin without recent login',
                    'High',
                    STALE_LOGIN_DAYS,
                    'Admin reason=System Administrator profile; Stale threshold=' +
                        STALE_LOGIN_DAYS +
                        ' days'
                );
            }
        }

        List<Security_Scan_Detail__c> retainedDetailRows = new List<Security_Scan_Detail__c>();
        retainedDetailRows.addAll(activeUserDetailRows);
        retainedDetailRows.addAll(riskDetailRows);
        retainedDetailRows = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
            retainedDetailRows
        );
        Integer optionalCapacity = SecurityScanDmlHeadroomService.getOptionalCapacity(
            'user_security',
            2
        );
        Integer retainedOptional = Math.min(
            retainedDetailRows.size(),
            optionalCapacity
        );
        capacityCounts[0] += retainedOptional;
        capacityCounts[1] += retainedDetailRows.size() - retainedOptional;
        List<Security_Scan_Detail__c> capacityRetainedRows = new List<Security_Scan_Detail__c>();
        for (Integer index = 0; index < retainedOptional; index++) {
            capacityRetainedRows.add(retainedDetailRows[index]);
        }
        retainedDetailRows = capacityRetainedRows;
        if (!retainedDetailRows.isEmpty()) {
            Database.insert(retainedDetailRows, AccessLevel.USER_MODE);
        }

        return retainedDetailRows.size();
    }

    private static Integer resolveDetailRowLimit() {
        if (
            Test.isRunningTest() &&
            testMaxDetailRowsOverride != null &&
            testMaxDetailRowsOverride >= 0
        ) {
            return testMaxDetailRowsOverride;
        }
        return MAX_DETAIL_ROWS;
    }

    private static void addDetailRow(
        List<Security_Scan_Detail__c> detailRows,
        Id securityScanId,
        UserRecord userRecord,
        String metricKey,
        String detailType,
        String status,
        String riskLevel,
        Integer countValue,
        String context
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(detail, null);
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildDetailKey(
            securityScanId,
            metricKey,
            detailType,
            userRecord
        );
        detail.Section__c = 'Users';
        detail.MetricKey__c = metricKey;
        detail.FindingKey__c = metricKey ==
            'users.admin_no_recent_login_90_days_count'
            ? buildFindingKey('user.admin_no_recent_login_90_days', userRecord)
            : null;
        detail.DetailType__c = detailType;
        detail.SubjectUser__c = userRecord.userId;
        detail.SubjectUsername__c = userRecord.username;
        detail.SubjectName__c = userRecord.name;
        detail.UserActive__c = userRecord.isActive;
        detail.ProfileName__c = userRecord.profileName;
        detail.UserType__c = userRecord.userType;
        detail.SourceObjectApiName__c = 'User';
        detail.SourceRecordName__c = userRecord.name;
        detail.Status__c = status;
        detail.LastObservedAt__c = userRecord.lastLoginDate;
        detail.Count__c = countValue;
        detail.Application__c = context;
        detail.Platform__c = userRecord.createdDate == null
            ? null
            : String.valueOf(userRecord.createdDate);
        detail.RiskLevel__c = riskLevel;
        detail.Evidence__c =
            detailType +
            '. User=' +
            String.valueOf(userRecord.username) +
            '; Name=' +
            String.valueOf(userRecord.name) +
            '; Active=' +
            String.valueOf(userRecord.isActive) +
            '; Frozen=' +
            String.valueOf(userRecord.isFrozen) +
            '; Profile=' +
            String.valueOf(userRecord.profileName) +
            '; UserType=' +
            String.valueOf(userRecord.userType) +
            '; LastLoginDate=' +
            String.valueOf(userRecord.lastLoginDate) +
            '; CreatedDate=' +
            String.valueOf(userRecord.createdDate) +
            '; Context=' +
            context +
            '. No secrets, tokens, session identifiers or raw IP addresses are stored.';
        detail.Recommendation__c = 'Review the user record and make any access or lifecycle changes manually through an approved process.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);

        detailRows.add(detail);
    }

    private static Integer insertFindings(
        Id securityScanId,
        Date scanDate,
        List<UserRecord> users,
        List<Integer> capacityCounts
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();
        Integer findingCount = 0;

        for (UserRecord userRecord : users) {
            if (findingCount >= MAX_FINDINGS) {
                break;
            }

            Boolean isActive = userRecord.isActive == true;
            Boolean isFrozen = userRecord.isFrozen == true;
            Boolean isSystemAdmin =
                userRecord.profileName == 'System Administrator';
            Boolean isNoRecentLogin =
                isActive &&
                !isFrozen &&
                isLoginStale(userRecord.lastLoginDate);

            if (isSystemAdmin && isNoRecentLogin) {
                findings.add(
                    buildFinding(
                        securityScanId,
                        scanDate,
                        userRecord,
                        'user.admin_no_recent_login_90_days',
                        'System Administrator has no recent login',
                        'High',
                        'System Administrator user has not logged in within ' +
                            STALE_LOGIN_DAYS +
                            ' days.',
                        'Review whether this administrator access is still required. Remove or reduce access through an approved manual process.'
                    )
                );
                findingCount++;
            }
        }

        findings = SecurityObservatoryExposurePolicy.retainHighestPriorityFindings(
            findings
        );
        List<Security_Finding__c> capacityRetainedFindings = new List<Security_Finding__c>();
        if (!findings.isEmpty()) {
            capacityRetainedFindings.add(findings.remove(0));
        }
        Integer optionalCapacity = SecurityScanDmlHeadroomService.getOptionalCapacity(
            'user_security',
            2
        );
        Integer retainedOptional = Math.min(findings.size(), optionalCapacity);
        capacityCounts[0] += retainedOptional;
        capacityCounts[1] += findings.size() - retainedOptional;
        for (Integer index = 0; index < retainedOptional; index++) {
            capacityRetainedFindings.add(findings[index]);
        }
        findings = capacityRetainedFindings;
        if (!findings.isEmpty()) {
            Database.insert(findings, AccessLevel.USER_MODE);
        }

        return findings.size();
    }

    private static Security_Finding__c buildFinding(
        Id securityScanId,
        Date scanDate,
        UserRecord userRecord,
        String ruleKey,
        String title,
        String severity,
        String evidence,
        String recommendation
    ) {
        String fingerprint = buildFindingFingerprint(ruleKey, userRecord);
        String findingKey = ruleKey + ':' + fingerprint.left(24);

        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = findingKey;
        finding.FindingFingerprint__c = fingerprint;
        finding.Title__c = title;
        finding.Category__c = 'User';
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = severity == 'High' ? 8 : 5;
        finding.Evidence__c =
            evidence +
            ' Username=' +
            String.valueOf(userRecord.username) +
            '; Profile=' +
            String.valueOf(userRecord.profileName) +
            '; UserType=' +
            String.valueOf(userRecord.userType) +
            '; LastLoginDate=' +
            String.valueOf(userRecord.lastLoginDate) +
            '; IsFrozen=' +
            String.valueOf(userRecord.isFrozen) +
            '. No secrets or session values are stored.';
        finding.Recommendation__c = recommendation;
        finding.SourceObjectApiName__c = 'User';
        finding.SourceRecordId__c = userRecord.userId == null
            ? null
            : String.valueOf(userRecord.userId);
        finding.SourceRecordName__c = userRecord.name;
        finding.SubjectUser__c = userRecord.userId;
        finding.SubjectUsername__c = userRecord.username;
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static Boolean isLoginStale(Datetime lastLoginDate) {
        if (lastLoginDate == null) {
            return true;
        }

        return lastLoginDate < System.now().addDays(-STALE_LOGIN_DAYS);
    }

    private static String buildFindingKey(
        String ruleKey,
        UserRecord userRecord
    ) {
        return ruleKey +
            ':' +
            buildFindingFingerprint(ruleKey, userRecord).left(24);
    }

    private static String buildFindingFingerprint(
        String ruleKey,
        UserRecord userRecord
    ) {
        String fingerprintSource =
            ruleKey +
            '|' +
            getUserKey(userRecord) +
            '|' +
            String.valueOf(userRecord.username);

        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(fingerprintSource))
        );
    }

    private static String buildDetailKey(
        Id securityScanId,
        String metricKey,
        String detailType,
        UserRecord userRecord
    ) {
        String fingerprint = EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(
                    String.valueOf(securityScanId) +
                        '|' +
                        metricKey +
                        '|' +
                        detailType +
                        '|' +
                        getUserKey(userRecord)
                )
            )
        );

        return metricKey + ':' + fingerprint.left(40);
    }

    private static String getUserKey(UserRecord userRecord) {
        return userRecord.userId == null
            ? String.valueOf(userRecord.username)
            : String.valueOf(userRecord.userId);
    }
}
