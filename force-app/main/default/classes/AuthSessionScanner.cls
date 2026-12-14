public inherited sharing class AuthSessionScanner {
    private static final String SECTION = 'Sessions';
    private static final Integer MAX_SOURCE_ROWS = 49999;
    // Up to eight output-trigger scan reads (metrics 1, detail 5, finding 1,
    // coverage 1), two later J3 scan headers, and at most twelve
    // same-transaction Tooling preflight rows: scan 1, existing detail
    // 1, ready source org 2, legacy detail 1, connection persistence 6, and
    // detail trigger 1. This is an upper bound, not an expected row count.
    private static final Integer DOWNSTREAM_QUERY_ROW_RESERVE = 8 + 2 + 12;
    private static final Integer MAX_DETAIL_ROWS = 1000;
    private static final String INACTIVE_CURRENT_SESSION_METRIC_KEY = 'sessions.inactive_user_current_session_count';
    private static final String INACTIVE_CURRENT_SESSION_FINDING_RULE_KEY = 'sessions.inactive_user_current_session';

    @TestVisible
    private static List<SessionRecord> testSessionRecords;

    @TestVisible
    private static List<AuthSession> testSourceSessions;

    @TestVisible
    private static Integer testRemainingQueryRowsOverride;

    private static String sourceEvidenceReason;

    private class SessionSourceResult {
        List<SessionRecord> records = new List<SessionRecord>();
        Boolean capacityTruncated = false;
        Boolean usableEvidence = true;
    }

    public class AuthSessionScannerException extends Exception {
    }

    public class SessionRecord {
        public Id userId;
        public String displayName;
        public String username;
        public Boolean userActive;
        public String userType;
        public String sourceIpClassification;
        public String sessionType;
        public String sessionSecurityLevel;
        public String loginType;
        public Datetime createdDate;
        public Datetime lastModifiedDate;
        public Integer numSecondsValid;
        public Boolean isCurrent;
    }

    public static void scan(Id securityScanId) {
        if (securityScanId == null) {
            throw new AuthSessionScannerException(
                'Security Scan Id is required.'
            );
        }
        if (remainingQueryRows() == 0) {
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
        SessionSourceResult sourceResult = getSessionRecords();
        sourceEvidenceReason = sourceResult.capacityTruncated
            ? 'capacity_truncated'
            : null;
        if (!sourceResult.usableEvidence) {
            return;
        }
        List<SessionRecord> sessions = sourceResult.records;

        Integer activeSessions = sessions.size();
        Integer uniqueUsers = countUniqueUsers(sessions);
        Integer lowSecuritySessions = 0;
        Integer standardSecuritySessions = 0;
        Integer oauthSessions = 0;
        Integer apiSessions = 0;
        Integer auraSessions = 0;
        Integer unknownSourceSessions = 0;
        Integer salesforceIpSessions = 0;
        Integer externalIpSessions = 0;
        Set<Id> inactiveUsersWithCurrentSessions = new Set<Id>();
        Set<String> inactiveUnknownUsersWithCurrentSessions = new Set<String>();

        for (SessionRecord sessionRecord : sessions) {
            String securityLevel = String.valueOf(
                sessionRecord.sessionSecurityLevel
            );
            String sessionType = String.valueOf(sessionRecord.sessionType);
            String sourceIpClassification = normaliseSourceIpClassification(
                sessionRecord.sourceIpClassification
            );

            if (securityLevel == 'LOW') {
                lowSecuritySessions++;
            }

            if (securityLevel == 'STANDARD') {
                standardSecuritySessions++;
            }

            if (sessionType == 'Oauth2') {
                oauthSessions++;
            }

            if (sessionType == 'API') {
                apiSessions++;
            }

            if (sessionType == 'Aura') {
                auraSessions++;
            }

            if (sourceIpClassification == 'Unknown') {
                unknownSourceSessions++;
            } else if (sourceIpClassification == 'Salesforce') {
                salesforceIpSessions++;
            } else {
                externalIpSessions++;
            }

            if (
                sessionRecord.userActive == false &&
                isCurrentSession(sessionRecord)
            ) {
                if (sessionRecord.userId == null) {
                    inactiveUnknownUsersWithCurrentSessions.add(
                        String.valueOf(sessionRecord.username)
                    );
                } else {
                    inactiveUsersWithCurrentSessions.add(sessionRecord.userId);
                }
            }
        }

        Integer inactiveUsersWithCurrentSessionCount =
            inactiveUsersWithCurrentSessions.size() +
            inactiveUnknownUsersWithCurrentSessions.size();

        SecurityScanDmlHeadroomService.requireMandatoryHeadroom(
            'auth_sessions',
            13
        );
        List<Integer> capacityCounts = new List<Integer>{ 0, 0 };
        insertMetrics(
            securityScanId,
            scanDate,
            activeSessions,
            uniqueUsers,
            lowSecuritySessions,
            standardSecuritySessions,
            oauthSessions,
            apiSessions,
            auraSessions,
            unknownSourceSessions,
            salesforceIpSessions,
            externalIpSessions,
            inactiveUsersWithCurrentSessionCount
        );

        Integer detailRowsInserted = insertSessionDetails(
            securityScanId,
            scanDate,
            sessions,
            capacityCounts
        );
        Integer findingsInserted = insertFindings(
            securityScanId,
            scanDate,
            inactiveUsersWithCurrentSessionCount
        );
        if (capacityCounts[1] > 0) {
            Database.insert(
                SecurityScanDmlHeadroomService.buildCapacityCoverageDetail(
                    securityScanId,
                    'auth_sessions',
                    SECTION,
                    capacityCounts[0],
                    capacityCounts[1]
                ),
                AccessLevel.USER_MODE
            );
        }

        SecurityObservatoryLogger.info(
            'AuthSessionScanner',
            securityScanId,
            scanRecord.CorrelationId__c,
            'Auth Session scanner completed. ActiveSessions=' +
                activeSessions +
                '; UniqueUsers=' +
                uniqueUsers +
                '; LowSecuritySessions=' +
                lowSecuritySessions +
                '; StandardSecuritySessions=' +
                standardSecuritySessions +
                '; OAuthSessions=' +
                oauthSessions +
                '; ApiSessions=' +
                apiSessions +
                '; AuraSessions=' +
                auraSessions +
                '; UnknownSourceSessions=' +
                unknownSourceSessions +
                '; SalesforceIpSessions=' +
                salesforceIpSessions +
                '; ExternalIpSessions=' +
                externalIpSessions +
                '; InactiveUsersWithCurrentSessions=' +
                inactiveUsersWithCurrentSessionCount +
                '; DetailRowsInserted=' +
                detailRowsInserted +
                '; FindingsInserted=' +
                findingsInserted
        );
    }

    public static String getSourceEvidenceReasonForCurrentScan() {
        return sourceEvidenceReason;
    }

    private static SessionSourceResult getSessionRecords() {
        // The AuthSession N+1 probe may return A+1 rows; retained sessions
        // reference at most A distinct Users. 2A+1+T <= R.
        Integer sourceLimit = Math.min(
            MAX_SOURCE_ROWS,
            Math.max(
                0,
                (remainingQueryRows() - DOWNSTREAM_QUERY_ROW_RESERVE - 1) / 2
            )
        );
        SessionSourceResult result = new SessionSourceResult();
        if (sourceLimit <= 0) {
            result.capacityTruncated = true;
            result.usableEvidence = false;
            return result;
        }
        if (Test.isRunningTest() && testSessionRecords != null) {
            result.capacityTruncated = testSessionRecords.size() > sourceLimit;
            for (
                Integer index = 0;
                index < Math.min(testSessionRecords.size(), sourceLimit);
                index++
            ) {
                result.records.add(
                    sanitiseSessionRecord(testSessionRecords[index])
                );
            }
            return result;
        }

        Set<Id> userIds = new Set<Id>();
        Integer sourceQueryLimit = sourceLimit + 1;

        List<AuthSession> rawSessions = Test.isRunningTest() &&
            testSourceSessions != null
            ? testSourceSessions
            : [
                  SELECT
                      UsersId,
                      UserType,
                      SourceIp,
                      SessionType,
                      SessionSecurityLevel,
                      LoginType,
                      CreatedDate,
                      LastModifiedDate,
                      NumSecondsValid,
                      IsCurrent
                  FROM AuthSession
                  WITH USER_MODE
                  ORDER BY CreatedDate DESC, UsersId ASC
                  LIMIT :sourceQueryLimit
              ];

        result.capacityTruncated = rawSessions.size() > sourceLimit;
        if (result.capacityTruncated) {
            List<AuthSession> retained = new List<AuthSession>();
            for (Integer index = 0; index < sourceLimit; index++) {
                retained.add(rawSessions[index]);
            }
            rawSessions = retained;
        }

        for (AuthSession sessionRecord : rawSessions) {
            if (sessionRecord.UsersId != null) {
                userIds.add(sessionRecord.UsersId);
            }
        }

        Map<Id, User> usersById = new Map<Id, User>();

        if (!userIds.isEmpty()) {
            Integer enrichmentLimit = userIds.size();
            if (
                remainingQueryRows() <
                enrichmentLimit + DOWNSTREAM_QUERY_ROW_RESERVE
            ) {
                result.capacityTruncated = true;
                result.usableEvidence = false;
                return result;
            }
            usersById = new Map<Id, User>(
                [
                    SELECT Id, Name, Username, IsActive
                    FROM User
                    WHERE Id IN :userIds
                    WITH USER_MODE
                    LIMIT :enrichmentLimit
                ]
            );
            if (usersById.size() < userIds.size()) {
                result.capacityTruncated = true;
                result.usableEvidence = false;
                return result;
            }
        }

        for (AuthSession sessionRecord : rawSessions) {
            User userRecord = usersById.get(sessionRecord.UsersId);

            SessionRecord record = new SessionRecord();
            record.userId = sessionRecord.UsersId;
            record.displayName = userRecord == null ? null : userRecord.Name;
            record.username = userRecord == null ? null : userRecord.Username;
            record.userActive = userRecord == null ? null : userRecord.IsActive;
            record.userType = sessionRecord.UserType;
            record.sourceIpClassification = classifySourceIp(
                sessionRecord.SourceIp
            );
            record.sessionType = sessionRecord.SessionType;
            record.sessionSecurityLevel = sessionRecord.SessionSecurityLevel;
            record.loginType = sessionRecord.LoginType;
            record.createdDate = sessionRecord.CreatedDate;
            record.lastModifiedDate = sessionRecord.LastModifiedDate;
            record.numSecondsValid = Integer.valueOf(
                sessionRecord.NumSecondsValid
            );
            record.isCurrent = sessionRecord.IsCurrent;
            result.records.add(sanitiseSessionRecord(record));
        }

        return result;
    }

    private static Integer remainingQueryRows() {
        Integer liveRemaining = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() && testRemainingQueryRowsOverride != null
            ? Math.min(
                  liveRemaining,
                  Math.max(0, testRemainingQueryRowsOverride)
              )
            : liveRemaining;
    }

    private static Integer countUniqueUsers(List<SessionRecord> sessions) {
        Set<Id> userIds = new Set<Id>();

        for (SessionRecord sessionRecord : sessions) {
            if (sessionRecord.userId != null) {
                userIds.add(sessionRecord.userId);
            }
        }

        return userIds.size();
    }

    @TestVisible
    private static String classifySourceIp(String sourceIp) {
        if (String.isBlank(sourceIp) || sourceIp == '::') {
            return 'Unknown';
        }

        if (sourceIp == 'Salesforce.com IP') {
            return 'Salesforce';
        }

        return 'External';
    }

    private static String normaliseSourceIpClassification(String value) {
        return value == 'Salesforce' || value == 'External' ? value : 'Unknown';
    }

    private static void insertMetrics(
        Id securityScanId,
        Date scanDate,
        Integer activeSessions,
        Integer uniqueUsers,
        Integer lowSecuritySessions,
        Integer standardSecuritySessions,
        Integer oauthSessions,
        Integer apiSessions,
        Integer auraSessions,
        Integer unknownSourceSessions,
        Integer salesforceIpSessions,
        Integer externalIpSessions,
        Integer inactiveUsersWithCurrentSessionCount
    ) {
        List<Security_Metric__c> metrics = new List<Security_Metric__c>();

        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'sessions.active_count',
                'Active Sessions',
                activeSessions,
                'Info',
                40
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'sessions.unique_user_count',
                'Users With Active Sessions',
                uniqueUsers,
                'Info',
                41
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'sessions.low_security_count',
                'Low Security Sessions',
                lowSecuritySessions,
                lowSecuritySessions > 0 ? 'Medium' : 'None',
                42
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'sessions.standard_security_count',
                'Standard Security Sessions',
                standardSecuritySessions,
                'Info',
                43
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'sessions.oauth_count',
                'OAuth Sessions',
                oauthSessions,
                'Info',
                44
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'sessions.api_count',
                'API Sessions',
                apiSessions,
                apiSessions > 0 ? 'Low' : 'None',
                45
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'sessions.aura_count',
                'Aura Sessions',
                auraSessions,
                'Info',
                46
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'sessions.unknown_source_count',
                'Unknown Source Sessions',
                unknownSourceSessions,
                unknownSourceSessions > 0 ? 'Low' : 'None',
                47
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'sessions.salesforce_ip_count',
                'Salesforce Source Sessions',
                salesforceIpSessions,
                'Info',
                48
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                'sessions.external_source_count',
                'External Source Sessions',
                externalIpSessions,
                externalIpSessions > 0 ? 'Info' : 'None',
                49
            )
        );
        addMetricIfAllowed(
            metrics,
            buildMetric(
                securityScanId,
                scanDate,
                INACTIVE_CURRENT_SESSION_METRIC_KEY,
                'Inactive Users With Current Sessions',
                inactiveUsersWithCurrentSessionCount,
                inactiveUsersWithCurrentSessionCount > 0 ? 'Critical' : 'None',
                50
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
        metricRecord.Evidence__c = 'Active session metric generated by AuthSessionScanner. Raw IP addresses are not stored.';
        metricRecord.Recommendation__c = 'Review low-security, API and unusual active session patterns. Do not revoke sessions automatically in version 1.';
        return metricRecord;
    }

    private static Integer insertSessionDetails(
        Id securityScanId,
        Date scanDate,
        List<SessionRecord> sessions,
        List<Integer> capacityCounts
    ) {
        if (
            !SecurityObservatoryExposurePolicy.shouldStoreAuthSessionInactiveCurrentSessionDetail()
        ) {
            return 0;
        }

        // One family cap, including event, distinct-user and targeted detail.
        // Pin category representatives before filling so a rare positive
        // category cannot be displaced by a large ordinary-event population.
        List<Integer> eventRepresentatives = new List<Integer>();
        Set<String> representedCategories = new Set<String>();
        List<Integer> userIndices = new List<Integer>();
        List<Integer> inactiveIndices = new List<Integer>();
        Map<Id, Integer> sessionCountByUser = new Map<Id, Integer>();
        Set<String> inactiveUserKeys = new Set<String>();
        for (Integer index = 0; index < sessions.size(); index++) {
            SessionRecord row = sessions[index];
            List<String> categories = new List<String>{
                'active',
                'source:' + row.sourceIpClassification
            };
            if (
                row.sessionSecurityLevel == 'LOW' ||
                row.sessionSecurityLevel == 'STANDARD'
            ) {
                categories.add('security:' + row.sessionSecurityLevel);
            }
            if (
                row.sessionType == 'Oauth2' ||
                row.sessionType == 'API' ||
                row.sessionType == 'Aura'
            ) {
                categories.add('type:' + row.sessionType);
            }
            Boolean supportsNewCategory = false;
            for (String category : categories) {
                if (representedCategories.add(category)) {
                    supportsNewCategory = true;
                }
            }
            if (supportsNewCategory) {
                eventRepresentatives.add(index);
            }
            if (row.userId != null) {
                Integer previousCount = sessionCountByUser.get(row.userId);
                if (
                    previousCount == null &&
                    userIndices.size() < MAX_DETAIL_ROWS
                ) {
                    userIndices.add(index);
                    sessionCountByUser.put(row.userId, 1);
                } else if (previousCount != null) {
                    sessionCountByUser.put(row.userId, previousCount + 1);
                }
            }
            if (
                row.userActive == false &&
                isCurrentSession(row) &&
                inactiveIndices.size() < MAX_DETAIL_ROWS &&
                inactiveUserKeys.add(getUserKey(row.userId, row.username))
            ) {
                inactiveIndices.add(index);
            }
        }

        Integer retentionLimit = SecurityObservatoryExposurePolicy.getRetainedRowLimit(
            MAX_DETAIL_ROWS
        );
        List<Security_Scan_Detail__c> detailRows = new List<Security_Scan_Detail__c>();
        Set<Integer> retainedEvents = new Set<Integer>();
        for (Integer index : eventRepresentatives) {
            retainedEvents.add(index);
            detailRows.add(
                buildSessionDetail(
                    securityScanId,
                    sessions[index],
                    index,
                    'event',
                    null
                )
            );
        }
        if (!userIndices.isEmpty()) {
            Integer index = userIndices[0];
            detailRows.add(
                buildSessionDetail(
                    securityScanId,
                    sessions[index],
                    index,
                    'user',
                    sessionCountByUser.get(sessions[index].userId)
                )
            );
        }
        if (!inactiveIndices.isEmpty()) {
            Integer index = inactiveIndices[0];
            detailRows.add(
                buildSessionDetail(
                    securityScanId,
                    sessions[index],
                    index,
                    'inactive',
                    null
                )
            );
        }
        Integer eventIndex = 0;
        Integer userIndex = 1;
        Integer inactiveIndex = 1;
        while (detailRows.size() < retentionLimit) {
            while (
                eventIndex < sessions.size() &&
                retainedEvents.contains(eventIndex)
            ) {
                eventIndex++;
            }
            if (
                eventIndex >= sessions.size() &&
                userIndex >= userIndices.size() &&
                inactiveIndex >= inactiveIndices.size()
            ) {
                break;
            }
            if (eventIndex < sessions.size()) {
                detailRows.add(
                    buildSessionDetail(
                        securityScanId,
                        sessions[eventIndex],
                        eventIndex,
                        'event',
                        null
                    )
                );
                eventIndex++;
            }
            if (
                detailRows.size() < retentionLimit &&
                userIndex < userIndices.size()
            ) {
                Integer index = userIndices[userIndex++];
                detailRows.add(
                    buildSessionDetail(
                        securityScanId,
                        sessions[index],
                        index,
                        'user',
                        sessionCountByUser.get(sessions[index].userId)
                    )
                );
            }
            if (
                detailRows.size() < retentionLimit &&
                inactiveIndex < inactiveIndices.size()
            ) {
                Integer index = inactiveIndices[inactiveIndex++];
                detailRows.add(
                    buildSessionDetail(
                        securityScanId,
                        sessions[index],
                        index,
                        'inactive',
                        null
                    )
                );
            }
        }
        Integer optionalCapacity = SecurityScanDmlHeadroomService.getOptionalCapacity(
            'auth_sessions',
            2
        );
        Integer retainedOptional = Math.min(
            detailRows.size(),
            optionalCapacity
        );
        capacityCounts[0] += retainedOptional;
        capacityCounts[1] += detailRows.size() - retainedOptional;
        List<Security_Scan_Detail__c> capacityRetainedRows = new List<Security_Scan_Detail__c>();
        for (Integer index = 0; index < retainedOptional; index++) {
            capacityRetainedRows.add(detailRows[index]);
        }
        detailRows = capacityRetainedRows;
        if (!detailRows.isEmpty()) {
            Database.insert(detailRows, AccessLevel.USER_MODE);
        }

        return detailRows.size();
    }

    private static Security_Scan_Detail__c buildSessionDetail(
        Id scanId,
        SessionRecord row,
        Integer ordinal,
        String grain,
        Integer userSessionCount
    ) {
        Boolean isUser = grain == 'user';
        Boolean isInactive = grain == 'inactive';
        String username = String.isBlank(row.username)
            ? 'Unknown username'
            : row.username;
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(detail, null);
        detail.SecurityScan__c = scanId;
        // The ordinal distinguishes otherwise identical events without reading
        // or hashing an AuthSession identifier.
        detail.DetailKey__c = buildDetailKey(
            scanId,
            'sessions.' + grain,
            isUser || isInactive
                ? getUserKey(row.userId, row.username)
                : String.valueOf(ordinal)
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = isUser
            ? 'sessions.unique_user_count'
            : isInactive
                  ? INACTIVE_CURRENT_SESSION_METRIC_KEY
                  : 'sessions.active_count';
        detail.DetailType__c = isUser
            ? 'User With Active Sessions'
            : isInactive ? 'Inactive User Current Session' : 'Session Event';
        detail.FindingKey__c = isInactive
            ? buildFindingKey(INACTIVE_CURRENT_SESSION_FINDING_RULE_KEY)
            : null;
        detail.SubjectUser__c = row.userId;
        detail.SubjectUsername__c = username;
        detail.SubjectName__c = String.isBlank(row.displayName)
            ? username
            : row.displayName;
        detail.UserActive__c = row.userActive;
        detail.UserType__c = row.userType;
        detail.SourceObjectApiName__c = 'AuthSession';
        detail.SourceRecordName__c = username;
        detail.Status__c = isInactive
            ? 'Current session'
            : row.userActive == null
                  ? 'User state unknown'
                  : row.userActive ? 'Active user' : 'Inactive user';
        detail.LastObservedAt__c = row.createdDate;
        detail.Count__c = isUser
            ? userSessionCount
            : row.numSecondsValid == null ? 0 : row.numSecondsValid;
        detail.Application__c = row.sessionType;
        // Existing safe text slots; the read/UI contract labels their session
        // meaning explicitly, without changing object or permission metadata.
        detail.ApiType__c = row.sessionSecurityLevel;
        detail.Platform__c = row.sourceIpClassification;
        detail.LoginType__c = row.loginType;
        detail.RiskLevel__c = isInactive
            ? 'Critical'
            : row.sessionSecurityLevel == 'LOW' ? 'Medium' : 'Info';
        detail.Evidence__c =
            (isUser
                ? 'Distinct user with active sessions. ObservedSessions=' +
                  String.valueOf(userSessionCount)
                : isInactive
                      ? 'Inactive user current session.'
                      : 'Sanitised session event.') +
            ' Session identifiers and raw IP addresses are not stored.';
        detail.Recommendation__c = isInactive
            ? 'Review current sessions for inactive users and manually revoke where appropriate.'
            : null;
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Integer insertFindings(
        Id securityScanId,
        Date scanDate,
        Integer inactiveUsersWithCurrentSessionCount
    ) {
        if (inactiveUsersWithCurrentSessionCount <= 0) {
            return 0;
        }

        if (
            !SecurityObservatoryExposurePolicy.shouldStoreAuthSessionFinding(
                'Critical',
                INACTIVE_CURRENT_SESSION_FINDING_RULE_KEY
            )
        ) {
            return 0;
        }

        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = buildFindingKey(
            INACTIVE_CURRENT_SESSION_FINDING_RULE_KEY
        );
        finding.FindingFingerprint__c = finding.FindingKey__c.substringAfter(
            ':'
        );
        finding.Title__c = 'Inactive user has current session';
        finding.Category__c = 'Session';
        finding.Severity__c = 'Critical';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 95;
        finding.Evidence__c =
            'Current sessions were found for inactive users. InactiveUsersWithCurrentSessions=' +
            inactiveUsersWithCurrentSessionCount +
            '. Session identifiers and raw IP addresses are not stored.';
        finding.Recommendation__c = 'Review current sessions for inactive users and manually revoke where appropriate.';
        finding.SourceObjectApiName__c = 'AuthSession';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);

        Database.insert(finding, AccessLevel.USER_MODE);
        return 1;
    }

    private static void addMetricIfAllowed(
        List<Security_Metric__c> metrics,
        Security_Metric__c metricRecord
    ) {
        if (metricRecord == null) {
            return;
        }

        if (
            SecurityObservatoryExposurePolicy.shouldStoreAuthSessionMetric(
                metricRecord.MetricKey__c,
                metricRecord.Severity__c
            )
        ) {
            metrics.add(metricRecord);
        }
    }

    private static Boolean isCurrentSession(SessionRecord sessionRecord) {
        return sessionRecord.isCurrent == null ||
            sessionRecord.isCurrent == true;
    }

    private static String getUserKey(Id userId, String username) {
        return userId == null
            ? String.valueOf(username)
            : String.valueOf(userId);
    }

    private static String buildFindingKey(String ruleKey) {
        String fingerprint = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(ruleKey))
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

    private static SessionRecord sanitiseSessionRecord(SessionRecord record) {
        if (record == null) {
            return null;
        }
        record.displayName = SecurityIpAddressSanitizer.redact(
            record.displayName
        );
        record.username = SecurityIpAddressSanitizer.redact(record.username);
        record.userType = SecurityIpAddressSanitizer.redact(record.userType);
        record.sessionType = SecurityIpAddressSanitizer.redact(
            record.sessionType
        );
        record.sessionSecurityLevel = SecurityIpAddressSanitizer.redact(
            record.sessionSecurityLevel
        );
        record.loginType = SecurityIpAddressSanitizer.redact(record.loginType);
        record.sourceIpClassification = normaliseSourceIpClassification(
            record.sourceIpClassification
        );
        return record;
    }
}
