public inherited sharing class LoginHistoryScanner {
    private static final String SECTION = 'Logins';
    private static final Integer LOOKBACK_DAYS = 7;
    private static final Integer MAX_SOURCE_ROWS = 49999;
    // Metric, finding, and coverage inserts read at most one scan row each;
    // the 1000-detail insert can run in five 200-row trigger chunks. The next
    // Identity scanner reads one scan row and the Queueable tooling tail reads
    // at most twelve: 8 + 1 + 12 = 21, a conservative upper bound.
    private static final Integer DOWNSTREAM_QUERY_ROW_RESERVE = 21;
    private static final String HEADROOM_KEY = 'login_history';
    private static Integer capacityTrimmedRows = 0;
    private static Integer retainedOptionalRows = 0;
    @TestVisible
    private static final Integer MAX_DETAIL_ROWS = 1000;

    @TestVisible
    private static List<LoginRecord> testLoginRecords;

    @TestVisible
    private static List<LoginHistory> testSourceLogins;

    @TestVisible
    private static Integer testMaxDetailRowsOverride;

    @TestVisible
    private static Integer testSourceRecordLimitOverride;

    @TestVisible
    private static List<Integer> testRemainingQueryRowsSequence;

    private static String sourceEvidenceReason;

    public class LoginHistoryScannerException extends Exception {
    }

    public class LoginRecord {
        public Id userId;
        public String username;
        public Datetime loginTime;
        public String loginType;
        public String status;
        public String browser;
        public String platform;
        public String application;
        public String apiType;
        public String apiVersion;
        public String countryIso;
        public String tlsProtocol;
        public String cipherSuite;
    }

    private class DetailAggregate {
        Id userId;
        String username;
        Integer count = 0;
        Integer failedCount = 0;
        Datetime latestLoginTime;
    }

    private class LoginSourceResult {
        List<LoginRecord> records = new List<LoginRecord>();
        Boolean capacityTruncated = false;
        Boolean cannotCollect = false;
    }

    public static void scan(Id securityScanId) {
        if (securityScanId == null) {
            throw new LoginHistoryScannerException(
                'Security Scan Id is required.'
            );
        }

        if (remainingQueryRows() <= 0) {
            sourceEvidenceReason = 'capacity_truncated';
            return;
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
        // Resolve the cached exposure policy before measuring source headroom.
        // Direct scanner calls can otherwise load settings after the source read.
        SecurityObservatoryExposurePolicy.getEffectiveExposureLevel();
        LoginSourceResult sourceResult = getLoginRecords();
        List<LoginRecord> logins = sourceResult.records;
        sourceEvidenceReason = sourceResult.capacityTruncated
            ? 'capacity_truncated'
            : 'source_visibility_limited';

        if (sourceResult.cannotCollect) {
            return;
        }

        Integer totalAttempts = logins.size();
        Integer successfulAttempts = 0;
        Integer failedAttempts = 0;
        Integer apiAttempts = 0;
        Integer ssoAttempts = 0;
        Integer unknownCountryAttempts = 0;
        Integer legacyTlsAttempts = 0;

        Set<String> uniqueUserKeys = new Set<String>();
        Set<String> usersWithFailedLogins = new Set<String>();

        for (LoginRecord loginRecord : logins) {
            Boolean isSuccess = isSuccessful(loginRecord.status);
            Boolean isApi = isApiLogin(loginRecord);
            Boolean isSso = isSsoLogin(loginRecord);

            String userKey = getUserKey(
                loginRecord.userId,
                loginRecord.username
            );
            if (userKey != null) {
                uniqueUserKeys.add(userKey);
            }

            if (isSuccess) {
                successfulAttempts++;
            } else {
                failedAttempts++;
                String failedLoginUserKey = getUserKey(
                    loginRecord.userId,
                    loginRecord.username
                );
                if (failedLoginUserKey != null) {
                    usersWithFailedLogins.add(failedLoginUserKey);
                }
            }

            if (isApi) {
                apiAttempts++;
            }

            if (isSso) {
                ssoAttempts++;
            }

            if (String.isBlank(loginRecord.countryIso)) {
                unknownCountryAttempts++;
            }

            if (isLegacyTls(loginRecord.tlsProtocol)) {
                legacyTlsAttempts++;
            }
        }

        SecurityScanDmlHeadroomService.requireMandatoryHeadroom(
            HEADROOM_KEY,
            12
        );
        capacityTrimmedRows = 0;
        retainedOptionalRows = 0;
        insertMetrics(
            securityScanId,
            scanDate,
            totalAttempts,
            successfulAttempts,
            failedAttempts,
            uniqueUserKeys.size(),
            usersWithFailedLogins.size(),
            apiAttempts,
            ssoAttempts,
            unknownCountryAttempts,
            legacyTlsAttempts
        );

        Integer findingsInserted = insertFindings(
            securityScanId,
            scanDate,
            failedAttempts,
            usersWithFailedLogins.size(),
            legacyTlsAttempts
        );

        Integer detailRowsInserted = insertLoginDetails(
            securityScanId,
            scanDate,
            logins
        );
        if (capacityTrimmedRows > 0) {
            Database.insert(
                SecurityScanDmlHeadroomService.buildCapacityCoverageDetail(
                    securityScanId,
                    HEADROOM_KEY,
                    SECTION,
                    retainedOptionalRows,
                    capacityTrimmedRows
                ),
                AccessLevel.USER_MODE
            );
        }

        SecurityObservatoryLogger.info(
            'LoginHistoryScanner',
            securityScanId,
            scanRecord.CorrelationId__c,
            'Login History scanner completed. LookbackDays=' +
                LOOKBACK_DAYS +
                '; TotalAttempts=' +
                totalAttempts +
                '; SuccessfulAttempts=' +
                successfulAttempts +
                '; FailedAttempts=' +
                failedAttempts +
                '; UniqueUsers=' +
                uniqueUserKeys.size() +
                '; UsersWithFailedLogins=' +
                usersWithFailedLogins.size() +
                '; ApiAttempts=' +
                apiAttempts +
                '; SsoAttempts=' +
                ssoAttempts +
                '; UnknownCountryAttempts=' +
                unknownCountryAttempts +
                '; LegacyTlsAttempts=' +
                legacyTlsAttempts +
                '; FindingsInserted=' +
                findingsInserted +
                '; DetailRowsInserted=' +
                detailRowsInserted
        );
    }

    public static String getSourceEvidenceReasonForCurrentScan() {
        return sourceEvidenceReason;
    }

    private static LoginSourceResult getLoginRecords() {
        Integer sourceCap = Test.isRunningTest() &&
            testSourceRecordLimitOverride != null
            ? testSourceRecordLimitOverride
            : MAX_SOURCE_ROWS;
        Integer sourceLimit = calculateSourceAllowance(
            remainingQueryRows(),
            resolveRetainedDetailRowLimit(),
            sourceCap
        );
        if (sourceLimit <= 0) {
            LoginSourceResult result = new LoginSourceResult();
            result.capacityTruncated = true;
            result.cannotCollect = true;
            return result;
        }
        if (Test.isRunningTest() && testLoginRecords != null) {
            LoginSourceResult result = trimLoginRecords(
                testLoginRecords,
                sourceLimit
            );
            for (LoginRecord record : result.records) {
                sanitiseLoginRecord(record);
            }
            return result;
        }

        Integer sourceQueryLimit = sourceLimit + 1;
        List<LoginHistory> loginRows = Test.isRunningTest() &&
            testSourceLogins != null
            ? testSourceLogins
            : [
                  SELECT
                      Id,
                      UserId,
                      LoginTime,
                      LoginType,
                      Status,
                      ApiType,
                      CountryIso,
                      TlsProtocol
                  FROM LoginHistory
                  WHERE LoginTime = LAST_N_DAYS:7
                  WITH USER_MODE
                  ORDER BY LoginTime DESC, Id ASC
                  LIMIT :sourceQueryLimit
              ];

        Boolean capacityTruncated = loginRows.size() > sourceLimit;
        if (capacityTruncated) {
            while (loginRows.size() > sourceLimit) {
                loginRows.remove(loginRows.size() - 1);
            }
        }

        Set<Id> userIds = new Set<Id>();

        for (LoginHistory loginRow : loginRows) {
            if (loginRow.UserId != null) {
                userIds.add(loginRow.UserId);
            }
        }

        LoginSourceResult sourceResult = new LoginSourceResult();
        sourceResult.capacityTruncated = capacityTruncated;
        Integer detailEnrichmentReserve = Math.min(
            loginRows.size(),
            resolveRetainedDetailRowLimit()
        );
        if (
            remainingQueryRows() <
            userIds.size() + detailEnrichmentReserve +
            DOWNSTREAM_QUERY_ROW_RESERVE
        ) {
            sourceResult.capacityTruncated = true;
            sourceResult.cannotCollect = true;
            return sourceResult;
        }
        Map<Id, String> usernameByUserId = getUsernameByUserId(userIds);

        for (LoginHistory loginRow : loginRows) {
            LoginRecord record = new LoginRecord();
            record.userId = loginRow.UserId;
            record.username = usernameByUserId.get(loginRow.UserId);
            record.loginTime = loginRow.LoginTime;
            record.loginType = loginRow.LoginType;
            record.status = loginRow.Status;
            record.apiType = loginRow.ApiType;
            record.countryIso = loginRow.CountryIso;
            record.tlsProtocol = loginRow.TlsProtocol;
            sourceResult.records.add(sanitiseLoginRecord(record));
        }

        return sourceResult;
    }

    @TestVisible
    private static Integer calculateSourceAllowance(
        Integer remainingRows,
        Integer detailRowLimit,
        Integer sourceCap
    ) {
        // (A + 1) source + A username + min(A, D) detail + T <= R.
        Integer budget = remainingRows - DOWNSTREAM_QUERY_ROW_RESERVE - 1;
        if (budget < 0) {
            return 0;
        }
        Integer detailLimit = Math.max(0, detailRowLimit);
        Integer calculated = budget < 3 * detailLimit
            ? budget / 3
            : (budget - detailLimit) / 2;
        return Math.min(
            MAX_SOURCE_ROWS,
            Math.min(Math.max(0, sourceCap), Math.max(0, calculated))
        );
    }

    private static Integer remainingQueryRows() {
        if (
            Test.isRunningTest() &&
            testRemainingQueryRowsSequence != null &&
            !testRemainingQueryRowsSequence.isEmpty()
        ) {
            return Math.max(0, testRemainingQueryRowsSequence.remove(0));
        }
        return Math.max(0, Limits.getLimitQueryRows() - Limits.getQueryRows());
    }

    private static LoginSourceResult trimLoginRecords(
        List<LoginRecord> records,
        Integer sourceLimit
    ) {
        LoginSourceResult result = new LoginSourceResult();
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

    private static Map<Id, String> getUsernameByUserId(Set<Id> userIds) {
        Map<Id, String> usernameByUserId = new Map<Id, String>();

        if (userIds.isEmpty()) {
            return usernameByUserId;
        }

        Integer userLimit = userIds.size();
        for (User userRecord : [
            SELECT Id, Username
            FROM User
            WHERE Id IN :userIds
            WITH USER_MODE
            LIMIT :userLimit
        ]) {
            usernameByUserId.put(userRecord.Id, userRecord.Username);
        }

        return usernameByUserId;
    }

    private static Integer insertLoginDetails(
        Id scanId,
        Date scanDate,
        List<LoginRecord> logins
    ) {
        if (logins.isEmpty())
            return 0;
        Map<String, DetailAggregate> users = new Map<String, DetailAggregate>();
        List<String> userKeys = new List<String>();
        List<Integer> representatives = new List<Integer>();
        Set<String> categoriesSeen = new Set<String>();
        String failedUserKey;
        Boolean lateFailedUserCandidate = false;
        for (Integer i = 0; i < logins.size(); i++) {
            LoginRecord row = logins[i];
            Boolean failed = !isSuccessful(row.status);
            List<String> categories = new List<String>{
                failed ? 'failed' : 'success'
            };
            if (isApiLogin(row))
                categories.add('api');
            if (isSsoLogin(row))
                categories.add('sso');
            if (String.isBlank(row.countryIso))
                categories.add('unknown');
            if (isLegacyTls(row.tlsProtocol))
                categories.add('legacy');
            Boolean newCategory = false;
            for (String category : categories) {
                if (categoriesSeen.add(category))
                    newCategory = true;
            }
            if (newCategory)
                representatives.add(i);
            String key = getUserKey(row.userId, row.username);
            if (key == null)
                continue;
            if (failed && failedUserKey == null)
                failedUserKey = key;
            if (!users.containsKey(key)) {
                // Bound candidates while retaining a late failed-user representative.
                if (userKeys.size() >= MAX_DETAIL_ROWS && key != failedUserKey)
                    continue;
                if (userKeys.size() >= MAX_DETAIL_ROWS)
                    lateFailedUserCandidate = true;
                DetailAggregate aggregate = new DetailAggregate();
                aggregate.userId = row.userId;
                aggregate.username = row.username;
                users.put(key, aggregate);
                userKeys.add(key);
            }
            DetailAggregate aggregate = users.get(key);
            aggregate.count++;
            if (failed)
                aggregate.failedCount++;
            if (
                aggregate.latestLoginTime == null ||
                row.loginTime > aggregate.latestLoginTime
            ) {
                aggregate.latestLoginTime = row.loginTime;
            }
        }
        if (lateFailedUserCandidate) {
            DetailAggregate failedUser = users.get(failedUserKey);
            failedUser.count = 0;
            failedUser.failedCount = 0;
            failedUser.latestLoginTime = null;
            for (LoginRecord row : logins) {
                if (getUserKey(row.userId, row.username) != failedUserKey)
                    continue;
                failedUser.count++;
                if (!isSuccessful(row.status))
                    failedUser.failedCount++;
                if (
                    failedUser.latestLoginTime == null ||
                    row.loginTime > failedUser.latestLoginTime
                ) {
                    failedUser.latestLoginTime = row.loginTime;
                }
            }
        }
        Integer detailRowLimit = resolveRetainedDetailRowLimit();
        List<Security_Scan_Detail__c> rows = new List<Security_Scan_Detail__c>();
        Set<Integer> selectedEvents = new Set<Integer>();
        Set<String> selectedUsers = new Set<String>();
        for (Integer i : representatives) {
            if (rows.size() >= detailRowLimit)
                break;
            selectedEvents.add(i);
            rows.add(buildEventDetail(scanId, logins[i], i));
        }
        if (failedUserKey != null && rows.size() < detailRowLimit) {
            selectedUsers.add(failedUserKey);
            rows.add(
                buildUserDetail(scanId, failedUserKey, users.get(failedUserKey))
            );
        }
        Integer eventIndex = 0;
        Integer userIndex = 0;
        while (rows.size() < detailRowLimit) {
            while (
                eventIndex < logins.size() &&
                selectedEvents.contains(eventIndex)
            )
                eventIndex++;
            while (
                userIndex < userKeys.size() &&
                selectedUsers.contains(userKeys[userIndex])
            )
                userIndex++;
            if (eventIndex >= logins.size() && userIndex >= userKeys.size())
                break;
            if (eventIndex < logins.size()) {
                selectedEvents.add(eventIndex);
                rows.add(
                    buildEventDetail(scanId, logins[eventIndex], eventIndex)
                );
                eventIndex++;
            }
            if (rows.size() < detailRowLimit && userIndex < userKeys.size()) {
                String key = userKeys[userIndex++];
                selectedUsers.add(key);
                rows.add(buildUserDetail(scanId, key, users.get(key)));
            }
        }
        Set<Id> selectedUserIds = new Set<Id>();
        for (Security_Scan_Detail__c row : rows) {
            if (
                row.MetricKey__c == 'logins.unique_user_count' &&
                row.SubjectUser__c != null
            ) {
                selectedUserIds.add(row.SubjectUser__c);
            }
        }
        if (!selectedUserIds.isEmpty()) {
            if (
                remainingQueryRows() <
                selectedUserIds.size() + DOWNSTREAM_QUERY_ROW_RESERVE
            ) {
                sourceEvidenceReason = 'capacity_truncated';
            } else {
                Integer userLimit = selectedUserIds.size();
                Map<Id, User> enriched = new Map<Id, User>(
                    [
                        SELECT
                            Id,
                            Name,
                            Username,
                            IsActive,
                            Profile.Name,
                            UserType
                        FROM User
                        WHERE Id IN :selectedUserIds
                        WITH USER_MODE
                        LIMIT :userLimit
                    ]
                );
                for (Security_Scan_Detail__c row : rows) {
                    if (row.MetricKey__c != 'logins.unique_user_count')
                        continue;
                    User userRecord = enriched.get(row.SubjectUser__c);
                    if (userRecord == null)
                        continue;
                    row.SubjectUsername__c = safeDetailText(
                        userRecord.Username,
                        255
                    );
                    row.SubjectName__c = safeDetailText(userRecord.Name, 255);
                    row.SourceRecordName__c = safeDetailText(
                        userRecord.Username,
                        255
                    );
                    row.UserActive__c = userRecord.IsActive;
                    row.ProfileName__c = userRecord.Profile == null
                        ? null
                        : safeDetailText(userRecord.Profile.Name, 255);
                    row.UserType__c = safeDetailText(userRecord.UserType, 80);
                }
            }
        }
        Integer capacity = SecurityScanDmlHeadroomService.getOptionalCapacity(
            HEADROOM_KEY,
            1
        );
        if (rows.size() > capacity) {
            capacityTrimmedRows += rows.size() - capacity;
            sourceEvidenceReason = 'capacity_truncated';
            List<Security_Scan_Detail__c> retained = new List<Security_Scan_Detail__c>();
            for (Integer i = 0; i < capacity; i++)
                retained.add(rows[i]);
            rows = retained;
        }
        retainedOptionalRows += rows.size();
        if (!rows.isEmpty())
            Database.insert(rows, AccessLevel.USER_MODE);
        return rows.size();
    }

    private static Security_Scan_Detail__c buildEventDetail(
        Id scanId,
        LoginRecord login,
        Integer ordinal
    ) {
        Security_Scan_Detail__c row = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(row, null);
        row.SecurityScan__c = scanId;
        row.DetailKey__c = buildDetailKey(
            scanId,
            'event',
            String.valueOf(ordinal)
        );
        row.Section__c = SECTION;
        row.MetricKey__c = 'logins.total_attempt_count';
        row.DetailType__c = 'Login Event';
        row.SubjectUser__c = login.userId;
        row.SubjectUsername__c = safeDetailText(login.username, 255);
        row.SourceObjectApiName__c = 'LoginHistory';
        row.Status__c = isSuccessful(login.status) ? 'Success' : 'Failed';
        row.ApiType__c = isApiLogin(login) ? 'API' : null;
        row.LoginType__c = isSsoLogin(login) ? 'SSO' : null;
        row.CountryIso__c = String.isBlank(login.countryIso) ? 'Unknown' : null;
        row.RiskLevel__c = isLegacyTls(login.tlsProtocol) ? 'High' : null;
        row.LastObservedAt__c = login.loginTime;
        row.Count__c = 1;
        row.Evidence__c = 'Sanitised login event classification. Raw IP and TLS details are not stored.';
        row.SensitiveDataRedacted__c = true;
        row.RetainUntil__c = Date.today().addDays(365);
        return row;
    }

    private static Security_Scan_Detail__c buildUserDetail(
        Id scanId,
        String userKey,
        DetailAggregate aggregate
    ) {
        Security_Scan_Detail__c row = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(row, null);
        row.SecurityScan__c = scanId;
        row.DetailKey__c = buildDetailKey(scanId, 'user', userKey);
        row.Section__c = SECTION;
        row.MetricKey__c = 'logins.unique_user_count';
        row.DetailType__c = 'Login User Summary';
        row.SubjectUser__c = aggregate.userId;
        row.SubjectUsername__c = safeDetailText(aggregate.username, 255);
        row.SourceObjectApiName__c = 'LoginHistory';
        row.SourceRecordName__c = safeDetailText(aggregate.username, 255);
        row.Status__c = aggregate.failedCount > 0 ? 'Failed' : 'Success';
        row.LastObservedAt__c = aggregate.latestLoginTime;
        row.Count__c = aggregate.count;
        row.Evidence__c =
            'Sanitised distinct-user login summary. Failed attempts=' +
            aggregate.failedCount +
            '. Raw IP and TLS details are not stored.';
        row.SensitiveDataRedacted__c = true;
        row.RetainUntil__c = Date.today().addDays(365);
        return row;
    }

    private static String safeDetailText(String value, Integer maxLength) {
        String safe = SecurityIpAddressSanitizer.redact(value);
        return safe == null ? null : safe.left(maxLength);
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

    private static Integer resolveRetainedDetailRowLimit() {
        return SecurityObservatoryExposurePolicy.getRetainedRowLimit(
            resolveDetailRowLimit()
        );
    }

    private static void insertMetrics(
        Id securityScanId,
        Date scanDate,
        Integer totalAttempts,
        Integer successfulAttempts,
        Integer failedAttempts,
        Integer uniqueUsers,
        Integer usersWithFailedLogins,
        Integer apiAttempts,
        Integer ssoAttempts,
        Integer unknownCountryAttempts,
        Integer legacyTlsAttempts
    ) {
        List<Security_Metric__c> metrics = new List<Security_Metric__c>();

        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'logins.total_attempt_count',
                'Login Attempts',
                totalAttempts,
                'Info',
                50
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'logins.success_count',
                'Successful Logins',
                successfulAttempts,
                'Info',
                51
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'logins.failed_count',
                'Failed Logins',
                failedAttempts,
                failedAttempts > 0 ? 'Medium' : 'None',
                52
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'logins.unique_user_count',
                'Users With Login Activity',
                uniqueUsers,
                'Info',
                53
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'logins.users_with_failed_login_count',
                'Users With Failed Logins',
                usersWithFailedLogins,
                usersWithFailedLogins > 0 ? 'Medium' : 'None',
                54
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'logins.api_attempt_count',
                'API Login Attempts',
                apiAttempts,
                apiAttempts > 0 ? 'Low' : 'None',
                55
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'logins.sso_attempt_count',
                'SSO Login Attempts',
                ssoAttempts,
                'Info',
                56
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'logins.unknown_country_count',
                'Unknown Country Logins',
                unknownCountryAttempts,
                unknownCountryAttempts > 0 ? 'Low' : 'None',
                57
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'logins.legacy_tls_count',
                'Legacy TLS Logins',
                legacyTlsAttempts,
                legacyTlsAttempts > 0 ? 'High' : 'None',
                58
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
        metricRecord.Section__c = SECTION;
        metricRecord.MetricKey__c = metricKey;
        metricRecord.MetricLabel__c = metricLabel;
        metricRecord.MetricType__c = 'Count';
        metricRecord.NumberValue__c = value;
        metricRecord.Severity__c = severity;
        metricRecord.DisplayOrder__c = displayOrder;
        metricRecord.Evidence__c =
            'Login history metric generated for the last ' +
            LOOKBACK_DAYS +
            ' days from the caller-visible source population. A zero count is not proof of zero organisation-wide exposure. Raw IP addresses are not stored.';
        metricRecord.Recommendation__c = 'Review failed login volume, API login activity and legacy TLS usage. Do not automatically block users in version 1.';
        return metricRecord;
    }

    private static Integer insertFindings(
        Id securityScanId,
        Date scanDate,
        Integer failedAttempts,
        Integer usersWithFailedLogins,
        Integer legacyTlsAttempts
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();

        if (failedAttempts > 0) {
            String failedAttemptsSeverity = failedAttempts >= 20
                ? 'High'
                : 'Medium';

            if (
                SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryFinding(
                    failedAttemptsSeverity,
                    'login.failed_attempts_detected'
                )
            ) {
                findings.add(
                    buildAggregateFinding(
                        securityScanId,
                        scanDate,
                        'login.failed_attempts_detected',
                        'Failed login attempts detected',
                        failedAttemptsSeverity,
                        'Failed login attempts were found in the last ' +
                            LOOKBACK_DAYS +
                            ' days. FailedAttempts=' +
                            failedAttempts +
                            '; UsersWithFailedLogins=' +
                            usersWithFailedLogins +
                            '. Raw IP addresses are not stored.',
                        'Review failed login patterns, source classifications and affected users. Escalate only if volume or pattern is unusual.'
                    )
                );
            }
        }

        if (
            legacyTlsAttempts > 0 &&
            SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryFinding(
                'High',
                'login.legacy_tls_detected'
            )
        ) {
            findings.add(
                buildAggregateFinding(
                    securityScanId,
                    scanDate,
                    'login.legacy_tls_detected',
                    'Legacy TLS login detected',
                    'High',
                    'Legacy TLS login activity was found in the last ' +
                        LOOKBACK_DAYS +
                        ' days. LegacyTlsAttempts=' +
                        legacyTlsAttempts +
                        '. Raw IP addresses are not stored.',
                    'Review affected integrations or clients and move them to current Transport Layer Security (TLS) versions.'
                )
            );
        }

        if (!findings.isEmpty()) {
            Database.insert(findings, AccessLevel.USER_MODE);
        }

        return findings.size();
    }

    private static void addMetricIfAllowed(
        List<Security_Metric__c> metrics,
        Security_Metric__c metricRecord
    ) {
        if (metricRecord == null) {
            return;
        }

        if (
            SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryMetric(
                metricRecord.MetricKey__c,
                metricRecord.Severity__c
            )
        ) {
            metrics.add(metricRecord);
        }
    }

    private static Security_Finding__c buildAggregateFinding(
        Id securityScanId,
        Date scanDate,
        String ruleKey,
        String title,
        String severity,
        String evidence,
        String recommendation
    ) {
        String findingKey = buildFindingKey(ruleKey);
        String fingerprint = findingKey.substringAfter(':');

        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = findingKey;
        finding.FindingFingerprint__c = fingerprint;
        finding.Title__c = title;
        finding.Category__c = 'Login';
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = severity == 'High' ? 8 : 5;
        finding.Evidence__c = evidence;
        finding.Recommendation__c = recommendation;
        finding.SourceObjectApiName__c = 'LoginHistory';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static String buildFindingKey(String ruleKey) {
        String fingerprint = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(ruleKey))
        );

        return ruleKey + ':' + fingerprint.left(24);
    }

    private static String buildDetailKey(
        Id securityScanId,
        String grain,
        String sourceKey
    ) {
        String fingerprint = EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(
                    String.valueOf(securityScanId) +
                        '|login-' +
                        grain +
                        '|' +
                        String.valueOf(sourceKey)
                )
            )
        );

        return 'login.' + grain + ':' + fingerprint.left(40);
    }

    private static String getUserKey(Id userId, String username) {
        if (userId != null) {
            return 'USER|' + String.valueOf(userId);
        }

        return String.isBlank(username) ? null : 'USERNAME|' + username;
    }

    private static Boolean isSuccessful(String status) {
        return String.valueOf(status).trim().equalsIgnoreCase('Success');
    }

    private static Boolean isApiLogin(LoginRecord loginRecord) {
        return !String.isBlank(loginRecord.apiType) ||
            String.valueOf(loginRecord.loginType).toLowerCase().contains('api');
    }

    private static Boolean isSsoLogin(LoginRecord loginRecord) {
        String loginType = String.valueOf(loginRecord.loginType).toLowerCase();
        return loginType.contains('saml') || loginType.contains('sso');
    }

    private static Boolean isLegacyTls(String tlsProtocol) {
        if (String.isBlank(tlsProtocol)) {
            return false;
        }

        String normalised = tlsProtocol.toLowerCase();
        return !normalised.contains('1.2') && !normalised.contains('1.3');
    }

    private static LoginRecord sanitiseLoginRecord(LoginRecord record) {
        if (record == null) {
            return null;
        }
        record.username = SecurityIpAddressSanitizer.redact(record.username);
        record.loginType = SecurityIpAddressSanitizer.redact(record.loginType);
        record.status = SecurityIpAddressSanitizer.redact(record.status);
        record.browser = SecurityIpAddressSanitizer.redact(record.browser);
        record.platform = SecurityIpAddressSanitizer.redact(record.platform);
        record.application = SecurityIpAddressSanitizer.redact(
            record.application
        );
        record.apiType = SecurityIpAddressSanitizer.redact(record.apiType);
        record.apiVersion = SecurityIpAddressSanitizer.redact(
            record.apiVersion
        );
        record.countryIso = SecurityIpAddressSanitizer.redact(
            record.countryIso
        );
        record.tlsProtocol = SecurityIpAddressSanitizer.redact(
            record.tlsProtocol
        );
        record.cipherSuite = SecurityIpAddressSanitizer.redact(
            record.cipherSuite
        );
        return record;
    }
}
