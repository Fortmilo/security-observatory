public inherited sharing class LoginAccessScanner {
    private static final String HEADROOM_KEY = 'login_access';
    private static Integer capacityTrimmedRows = 0;
    private static Integer retainedOptionalRows = 0;
    private static final String SECTION = 'Identity';
    private static final String CHECKED_METRIC_KEY = 'login_access.checked_count';
    private static final String GRANT_METRIC_KEY = 'login_access.grant_count';
    private static final String ACTIVE_USER_GRANT_METRIC_KEY = 'login_access.active_user_grant_count';
    private static final String REVIEW_REQUIRED_METRIC_KEY = 'login_access.review_required_count';
    private static final String ACTIVE_REVIEW_RULE_KEY = 'login_access.active_grants_review';
    private static final String VISIBILITY_UNAVAILABLE_RULE_KEY = 'login_access.visibility_unavailable';
    private static final String COVERAGE_STATUS_AVAILABLE = 'Available';
    private static final String COVERAGE_STATUS_PARTIAL = 'Partial';
    private static final String COVERAGE_STATUS_UNAVAILABLE = 'Unavailable';
    private static final Integer MAX_DETAIL_ROWS = 1000;

    @TestVisible
    private static List<LoginAccessSourceCheck> testSourceChecks;
    @TestVisible
    private static List<LoginAccessGrantRecord> testGrantRecords;
    @TestVisible
    private static Set<String> forceUnsupportedSourcesForTest = new Set<String>();
    @TestVisible
    private static DiscoveryGateway discoveryGateway = new DiscoveryGateway();

    public class LoginAccessScannerException extends Exception {
    }

    public class LoginAccessSourceCheck {
        public String sourceKey;
        public String sourceLabel;
        public String sourceObjectApiName;
        public String status;
        public Integer recordCount;
        public String note;
        public Boolean grantSurfaceAvailable;
    }

    public class LoginAccessGrantRecord {
        public Id userId;
        public String name;
        public String username;
        public Boolean isActive;
        public String grantType;
        public String grantSource;
        public String grantedByLicense;
        public Datetime expiresAt;
        public String sourceObjectApiName;
        public String sourceFieldName;
    }

    private class LoginAccessData {
        List<LoginAccessSourceCheck> sourceChecks = new List<LoginAccessSourceCheck>();
        List<LoginAccessGrantRecord> grants = new List<LoginAccessGrantRecord>();
    }

    private class GrantSignalEvaluation {
        Boolean signalsGrant = false;
        Boolean readFailed = false;
    }

    private class GrantSignalMatch {
        String matchedSignalField;
        Integer readFailureCount = 0;
    }

    @TestVisible
    private class DiscoveryRow {
        @TestVisible
        Map<String, Object> values = new Map<String, Object>();
        @TestVisible
        Set<String> unreadableFields = new Set<String>();

        private Object getValue(String fieldName) {
            if (unreadableFields.contains(fieldName)) {
                throw new LoginAccessScannerException(
                    'Discovery field was not readable.'
                );
            }

            return values.get(fieldName);
        }
    }

    @TestVisible
    private with sharing virtual class DiscoveryGateway {
        protected virtual Boolean isObjectAvailable(String objectApiName) {
            return Schema.getGlobalDescribe().containsKey(objectApiName);
        }

        protected virtual Set<String> getFieldNames(String objectApiName) {
            return new Set<String>(getFieldMap(objectApiName).keySet());
        }

        protected virtual Integer querySourceCount(String queryText) {
            return Database.query(queryText).size();
        }

        protected virtual List<DiscoveryRow> queryRows(
            String queryText,
            List<String> selectedFields
        ) {
            List<DiscoveryRow> discoveryRows = new List<DiscoveryRow>();

            for (SObject sourceRow : Database.query(queryText)) {
                DiscoveryRow discoveryRow = new DiscoveryRow();

                for (String fieldName : selectedFields) {
                    discoveryRow.values.put(
                        fieldName,
                        sourceRow.get(fieldName)
                    );
                }

                discoveryRows.add(discoveryRow);
            }

            return discoveryRows;
        }

        protected virtual Map<Id, User> queryUsers(Set<Id> userIds) {
            if (userIds == null || userIds.isEmpty()) {
                return new Map<Id, User>();
            }

            return new Map<Id, User>(
                [
                    SELECT Id, Name, Username, IsActive
                    FROM User
                    WHERE Id IN :userIds
                    WITH USER_MODE
                ]
            );
        }
    }

    private class LoginAccessSummary {
        Integer checkedCount = 0;
        Integer grantCount = 0;
        Integer activeUserGrantCount = 0;
        Integer reviewRequiredCount = 0;
        Boolean visibilityLimited = false;
        Boolean visibilityUnavailable = false;
        String visibilityStatus = COVERAGE_STATUS_AVAILABLE;
        String visibilityNote;
        List<LoginAccessSourceCheck> sourceChecks = new List<LoginAccessSourceCheck>();
        List<LoginAccessGrantRecord> grants = new List<LoginAccessGrantRecord>();
        Map<String, Integer> activeGrantCountByUserKey = new Map<String, Integer>();
        Map<String, LoginAccessGrantRecord> firstActiveGrantByUserKey = new Map<String, LoginAccessGrantRecord>();
    }

    public static void scan(Id securityScanId) {
        if (securityScanId == null) {
            throw new LoginAccessScannerException(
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
        LoginAccessData data = collectData();
        LoginAccessSummary summary = buildSummary(data);
        SecurityScanDmlHeadroomService.requireMandatoryHeadroom(
            HEADROOM_KEY,
            9
        );
        capacityTrimmedRows = 0;
        retainedOptionalRows = 0;
        Integer metricsInserted = insertMetrics(
            securityScanId,
            scanDate,
            summary
        );
        Integer detailRowsInserted = insertDetailRows(
            securityScanId,
            scanDate,
            summary
        );
        Integer findingsInserted = insertFindings(
            securityScanId,
            scanDate,
            summary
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
            'LoginAccessScanner',
            securityScanId,
            scanRecord.CorrelationId__c,
            'Login access scanner completed. SourcesChecked=' +
                summary.checkedCount +
                '; Grants=' +
                summary.grantCount +
                '; ActiveUsers=' +
                summary.activeUserGrantCount +
                '; ReviewRequired=' +
                summary.reviewRequiredCount +
                '; VisibilityStatus=' +
                summary.visibilityStatus +
                '; VisibilityUnavailable=' +
                String.valueOf(summary.visibilityUnavailable) +
                '; MetricsInserted=' +
                metricsInserted +
                '; DetailRowsInserted=' +
                detailRowsInserted +
                '; FindingsInserted=' +
                findingsInserted
        );
    }

    private static LoginAccessData collectData() {
        if (
            Test.isRunningTest() &&
            (testSourceChecks != null ||
            testGrantRecords != null)
        ) {
            LoginAccessData testData = new LoginAccessData();
            testData.sourceChecks = testSourceChecks == null
                ? new List<LoginAccessSourceCheck>()
                : testSourceChecks;
            testData.grants = testGrantRecords == null
                ? new List<LoginAccessGrantRecord>()
                : testGrantRecords;
            return testData;
        }

        LoginAccessData data = new LoginAccessData();
        data.sourceChecks.add(
            queryCountSourceCheck(
                'login_access_policy',
                'Login Access Policies',
                'LoginAccessPolicy'
            )
        );
        collectUserLoginGrantData(data);
        return data;
    }

    private static LoginAccessSourceCheck queryCountSourceCheck(
        String sourceKey,
        String sourceLabel,
        String objectApiName
    ) {
        LoginAccessSourceCheck check = new LoginAccessSourceCheck();
        check.sourceKey = sourceKey;
        check.sourceLabel = sourceLabel;
        check.sourceObjectApiName = objectApiName;
        check.recordCount = 0;
        check.grantSurfaceAvailable = false;

        if (isForcedUnsupported(objectApiName)) {
            check.status = 'Unavailable';
            check.note = 'This source was forced unavailable for test coverage.';
            return check;
        }

        if (!discoveryGateway.isObjectAvailable(objectApiName)) {
            check.status = 'Unavailable';
            check.note = 'This source object is not available in the current Salesforce API surface.';
            return check;
        }

        try {
            Integer countValue = discoveryGateway.querySourceCount(
                'SELECT Id FROM ' + objectApiName + ' WITH USER_MODE LIMIT 200'
            );
            check.recordCount = countValue;
            check.status = countValue > 0 ? 'Visible' : 'No records';
            check.note = countValue > 0
                ? 'Read-only login access policy metadata was visible to this scanner.'
                : 'No login access policy rows were returned from this source.';
            return check;
        } catch (Exception ex) {
            check.status = 'Unavailable';
            check.note = 'This source could not be queried safely in the current API/runtime.';
            return check;
        }
    }

    private static void collectUserLoginGrantData(LoginAccessData data) {
        LoginAccessSourceCheck check = new LoginAccessSourceCheck();
        check.sourceKey = 'user_login';
        check.sourceLabel = 'User Login grant surface';
        check.sourceObjectApiName = 'UserLogin';
        check.recordCount = 0;
        check.grantSurfaceAvailable = false;

        if (isForcedUnsupported('UserLogin')) {
            check.status = 'Unavailable';
            check.note = 'This source was forced unavailable for test coverage.';
            data.sourceChecks.add(check);
            return;
        }

        Set<String> fieldNames = discoveryGateway.getFieldNames('UserLogin');

        if (fieldNames.isEmpty()) {
            check.status = 'Unavailable';
            check.note = 'UserLogin is not available in the current Salesforce API surface.';
            data.sourceChecks.add(check);
            return;
        }

        List<String> signalFields = new List<String>();
        addAvailableFields(
            signalFields,
            fieldNames,
            new List<String>{
                'IsLoginAccessGranted',
                'HasLoginAccess',
                'LoginAccessGranted',
                'LoginAccessUntil',
                'LoginAccessExpiration',
                'GrantedByLicense',
                'CanGrantLoginAccess',
                'ThirdPartyLoginAccess'
            }
        );
        addAvailableFields(
            signalFields,
            fieldNames,
            new List<String>{ 'LoginAccessType', 'GrantingEntity' }
        );

        if (!fieldNames.contains('UserId') || signalFields.isEmpty()) {
            check.status = 'Unavailable';
            check.note = 'No safe per-user login access grant fields were exposed on UserLogin in the current API.';
            data.sourceChecks.add(check);
            return;
        }

        check.grantSurfaceAvailable = true;
        List<String> selectedFields = new List<String>{ 'UserId' };
        selectedFields.addAll(signalFields);
        List<DiscoveryRow> rows;
        Integer signalReadFailureCount = 0;

        try {
            rows = discoveryGateway.queryRows(
                'SELECT ' +
                    String.join(selectedFields, ', ') +
                    ' FROM UserLogin WITH USER_MODE LIMIT 50000',
                selectedFields
            );
        } catch (Exception ex) {
            check.status = 'Unavailable';
            check.note = 'UserLogin could not be queried safely in the current API/runtime.';
            check.grantSurfaceAvailable = false;
            data.sourceChecks.add(check);
            return;
        }

        Set<Id> userIds = new Set<Id>();
        for (DiscoveryRow row : rows) {
            Id userId = readId(row, 'UserId');

            if (userId != null) {
                userIds.add(userId);
            }
        }

        Map<Id, User> usersById = new Map<Id, User>();

        if (!userIds.isEmpty()) {
            usersById = discoveryGateway.queryUsers(userIds);
        }

        for (DiscoveryRow row : rows) {
            GrantSignalMatch signalMatch = findGrantSignalField(
                row,
                signalFields
            );
            signalReadFailureCount += signalMatch.readFailureCount;
            String matchedSignalField = signalMatch.matchedSignalField;

            if (String.isBlank(matchedSignalField)) {
                continue;
            }

            Id userId = readId(row, 'UserId');
            User userRecord = usersById.get(userId);
            LoginAccessGrantRecord grantRecord = new LoginAccessGrantRecord();
            grantRecord.userId = userId;
            grantRecord.name = userRecord == null
                ? 'Unknown user'
                : safeDisplayValue(userRecord.Name, 255, 'Unknown user');
            grantRecord.username = userRecord == null
                ? 'Unknown username'
                : safeDisplayValue(
                      userRecord.Username,
                      255,
                      'Unknown username'
                  );
            grantRecord.isActive = userRecord == null
                ? false
                : userRecord.IsActive;
            grantRecord.grantType = getGrantTypeFromSignalField(
                matchedSignalField
            );
            grantRecord.grantSource = 'UserLogin.' + matchedSignalField;
            grantRecord.grantedByLicense = readSignalValue(
                row,
                'GrantedByLicense'
            );
            grantRecord.expiresAt = readDatetime(
                row,
                'LoginAccessUntil',
                'LoginAccessExpiration'
            );
            grantRecord.sourceObjectApiName = 'UserLogin';
            grantRecord.sourceFieldName = matchedSignalField;
            data.grants.add(grantRecord);
        }

        check.recordCount = data.grants.size();
        if (signalReadFailureCount > 0) {
            check.status = COVERAGE_STATUS_PARTIAL;
            check.note =
                'Some per-user login access grant signal fields could not be read safely, so login access exposure may be under-counted for this scan. ' +
                'Observed grants were preserved where available.';
        } else {
            check.status = data.grants.isEmpty() ? 'No grants' : 'Visible';
            check.note = data.grants.isEmpty()
                ? 'Per-user grant fields were visible, but no direct login access grants were exposed by this source.'
                : 'Per-user login access grants were exposed by safe UserLogin fields.';
        }
        data.sourceChecks.add(check);
    }

    private static LoginAccessSummary buildSummary(LoginAccessData data) {
        LoginAccessSummary summary = new LoginAccessSummary();
        summary.sourceChecks = data.sourceChecks == null
            ? new List<LoginAccessSourceCheck>()
            : data.sourceChecks;
        summary.grants = data.grants == null
            ? new List<LoginAccessGrantRecord>()
            : data.grants;
        summary.checkedCount = summary.sourceChecks.size();
        summary.grantCount = summary.grants.size();

        for (LoginAccessGrantRecord grantRecord : summary.grants) {
            if (grantRecord == null) {
                continue;
            }

            if (grantRecord.isActive == true) {
                summary.reviewRequiredCount++;
                String userKey = getUserKey(grantRecord);

                if (!summary.firstActiveGrantByUserKey.containsKey(userKey)) {
                    summary.firstActiveGrantByUserKey.put(userKey, grantRecord);
                }

                Integer currentCount = summary.activeGrantCountByUserKey.containsKey(
                        userKey
                    )
                    ? summary.activeGrantCountByUserKey.get(userKey)
                    : 0;
                summary.activeGrantCountByUserKey.put(
                    userKey,
                    currentCount + 1
                );
            }
        }

        summary.activeUserGrantCount = summary.activeGrantCountByUserKey.size();
        summary.visibilityStatus = getVisibilityStatus(summary.sourceChecks);
        summary.visibilityLimited =
            summary.visibilityStatus == COVERAGE_STATUS_PARTIAL ||
            summary.visibilityStatus == COVERAGE_STATUS_UNAVAILABLE;
        summary.visibilityUnavailable =
            summary.visibilityStatus == COVERAGE_STATUS_UNAVAILABLE;
        summary.visibilityNote = getVisibilityNote(
            summary.sourceChecks,
            summary.visibilityStatus
        );
        return summary;
    }

    private static Integer insertMetrics(
        Id securityScanId,
        Date scanDate,
        LoginAccessSummary summary
    ) {
        List<Security_Metric__c> metrics = new List<Security_Metric__c>();
        metrics.add(
            buildMetric(
                securityScanId,
                scanDate,
                CHECKED_METRIC_KEY,
                'Login Access Sources Checked',
                summary.checkedCount,
                getCheckedMetricSeverity(summary),
                67
            )
        );

        if (
            shouldPersistGrantMetric(
                summary.visibilityLimited,
                summary.grantCount
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    GRANT_METRIC_KEY,
                    'Login Access Grants',
                    summary.grantCount,
                    summary.grantCount > 0 ? 'Medium' : 'None',
                    68
                )
            );
        }

        if (
            shouldPersistGrantMetric(
                summary.visibilityLimited,
                summary.activeUserGrantCount
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    ACTIVE_USER_GRANT_METRIC_KEY,
                    'Active Users With Login Access Grants',
                    summary.activeUserGrantCount,
                    summary.activeUserGrantCount > 0 ? 'Medium' : 'None',
                    69
                )
            );
        }

        if (
            shouldPersistGrantMetric(
                summary.visibilityLimited,
                summary.reviewRequiredCount
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    REVIEW_REQUIRED_METRIC_KEY,
                    'Login Access Grants Requiring Review',
                    summary.reviewRequiredCount,
                    summary.reviewRequiredCount > 0 ? 'High' : 'None',
                    70
                )
            );
        }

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
        metricRecord.Evidence__c =
            'Login access visibility summary generated from safe Salesforce metadata. ' +
            'No secrets, tokens, session identifiers, private keys, authentication headers or raw IP addresses are stored.';
        metricRecord.Recommendation__c = 'Review support, Salesforce or third-party login access posture manually through an approved process.';
        return metricRecord;
    }

    private static Integer insertDetailRows(
        Id securityScanId,
        Date scanDate,
        LoginAccessSummary summary
    ) {
        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();
        String activeReviewFindingKey = buildAggregateFindingKey(
            ACTIVE_REVIEW_RULE_KEY,
            scanDate
        );

        for (LoginAccessSourceCheck check : summary.sourceChecks) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            details.add(buildSourceCheckDetail(securityScanId, check));
        }

        for (LoginAccessGrantRecord grantRecord : summary.grants) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            details.add(buildGrantDetail(securityScanId, grantRecord));
        }

        for (String userKey : summary.activeGrantCountByUserKey.keySet()) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            details.add(
                buildActiveUserGrantDetail(
                    securityScanId,
                    summary.firstActiveGrantByUserKey.get(userKey),
                    summary.activeGrantCountByUserKey.get(userKey),
                    activeReviewFindingKey
                )
            );
        }

        for (LoginAccessGrantRecord grantRecord : summary.grants) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            if (grantRecord == null || grantRecord.isActive != true) {
                continue;
            }

            details.add(
                buildReviewRequiredDetail(
                    securityScanId,
                    grantRecord,
                    activeReviewFindingKey
                )
            );
        }

        details = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
            details
        );
        List<Security_Scan_Detail__c> pinned = new List<Security_Scan_Detail__c>();
        for (Security_Scan_Detail__c detail : details) {
            if (
                detail.DetailType__c == 'Login Access Source Check' &&
                pinned.size() < 2
            ) {
                pinned.add(detail);
            }
        }
        List<Security_Scan_Detail__c> optionalRows = new List<Security_Scan_Detail__c>();
        for (Security_Scan_Detail__c detail : details) {
            if (!pinned.contains(detail)) {
                optionalRows.add(detail);
            }
        }
        if (!pinned.isEmpty()) {
            sanitiseDetailRows(pinned);
            Database.insert(pinned, AccessLevel.USER_MODE);
        }
        Integer optionalCapacity = SecurityScanDmlHeadroomService.getOptionalCapacity(
            HEADROOM_KEY,
            3
        );
        if (optionalRows.size() > optionalCapacity) {
            capacityTrimmedRows += optionalRows.size() - optionalCapacity;
            optionalRows = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
                optionalRows,
                optionalCapacity
            );
        }
        retainedOptionalRows += optionalRows.size();
        if (!optionalRows.isEmpty()) {
            sanitiseDetailRows(optionalRows);
            Database.insert(optionalRows, AccessLevel.USER_MODE);
        }
        return pinned.size() + optionalRows.size();
    }

    private static Security_Scan_Detail__c buildSourceCheckDetail(
        Id securityScanId,
        LoginAccessSourceCheck check
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            isLimitedSourceCheck(check)
                ? SecurityEvidenceType.INFERRED
                : SecurityEvidenceType.OBSERVED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildSourceCheckDetailKey(securityScanId, check);
        detail.Section__c = SECTION;
        detail.MetricKey__c = CHECKED_METRIC_KEY;
        detail.DetailType__c = 'Login Access Source Check';
        detail.SubjectName__c = safeDisplayValue(
            check == null ? null : check.sourceLabel,
            255,
            'Login access source'
        );
        detail.SubjectUsername__c = safeDisplayValue(
            check == null ? null : check.sourceObjectApiName,
            255,
            'Not captured'
        );
        detail.SourceObjectApiName__c = safeDisplayValue(
            check == null ? null : check.sourceObjectApiName,
            255,
            'Not captured'
        );
        detail.SourceRecordName__c = safeDisplayValue(
            check == null ? null : check.sourceLabel,
            255,
            'Login access source'
        );
        detail.Status__c = safeDisplayValue(
            check == null ? null : check.status,
            255,
            'Unknown'
        );
        detail.LastObservedAt__c = System.now();
        detail.Count__c = check == null ||
            check.recordCount == null
            ? 0
            : check.recordCount;
        detail.Application__c = safeDetailText(
            check == null ? null : check.note,
            255
        );
        detail.LoginType__c = check != null &&
            check.grantSurfaceAvailable == true
            ? 'Grant surface'
            : 'Policy visibility';
        detail.ApiType__c = safeDetailText(
            check == null ? null : check.sourceObjectApiName,
            80
        );
        detail.Platform__c = check != null &&
            check.grantSurfaceAvailable == true
            ? 'Per-user grant fields visible'
            : 'Visibility check only';
        detail.RiskLevel__c = getSourceCheckRiskLevel(check);
        detail.Evidence__c =
            'Login access source check. Source=' +
            safeDisplayValue(
                check == null ? null : check.sourceLabel,
                255,
                'Login access source'
            ) +
            '; Object=' +
            safeDisplayValue(
                check == null ? null : check.sourceObjectApiName,
                255,
                'Not captured'
            ) +
            '; Status=' +
            safeDisplayValue(
                check == null ? null : check.status,
                255,
                'Unknown'
            ) +
            '; RecordCount=' +
            String.valueOf(
                check == null ||
                    check.recordCount == null
                    ? 0
                    : check.recordCount
            ) +
            '; Note=' +
            safeDisplayValue(
                check == null ? null : check.note,
                255,
                'Not captured'
            ) +
            '. No secrets, tokens, session identifiers, private keys, authentication headers or raw IP addresses are stored.';
        detail.Recommendation__c = 'Review this login access source manually. This scanner does not change login access.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Scan_Detail__c buildGrantDetail(
        Id securityScanId,
        LoginAccessGrantRecord grantRecord
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.OBSERVED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildGrantDetailKey(
            securityScanId,
            GRANT_METRIC_KEY,
            grantRecord
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = GRANT_METRIC_KEY;
        detail.DetailType__c = 'Login Access Grant';
        detail.SubjectUser__c = grantRecord.userId;
        detail.SubjectName__c = safeDisplayValue(
            grantRecord.name,
            255,
            'Unknown user'
        );
        detail.SubjectUsername__c = safeDisplayValue(
            grantRecord.username,
            255,
            'Unknown username'
        );
        detail.UserActive__c = grantRecord.isActive;
        detail.SourceObjectApiName__c = safeDisplayValue(
            grantRecord.sourceObjectApiName,
            255,
            'UserLogin'
        );
        detail.SourceRecordName__c = safeDisplayValue(
            grantRecord.grantType,
            255,
            'Login access grant'
        );
        detail.Status__c = safeDisplayValue(
            grantRecord.grantType,
            255,
            'Login access grant'
        );
        detail.LastObservedAt__c = grantRecord.expiresAt;
        detail.Count__c = 1;
        detail.Application__c = safeDetailText(grantRecord.grantSource, 255);
        detail.LoginType__c = safeDetailText(grantRecord.grantedByLicense, 80);
        detail.ApiType__c = safeDetailText(grantRecord.sourceFieldName, 80);
        detail.Platform__c = grantRecord.expiresAt == null
            ? 'No expiry exposed'
            : safeDetailText(String.valueOf(grantRecord.expiresAt), 80);
        detail.RiskLevel__c = grantRecord.isActive == true ? 'Medium' : 'Info';
        detail.Evidence__c =
            'Login access grant observed. User=' +
            safeDisplayValue(grantRecord.name, 255, 'Unknown user') +
            '; Username=' +
            safeDisplayValue(grantRecord.username, 255, 'Unknown username') +
            '; Active=' +
            String.valueOf(grantRecord.isActive) +
            '; GrantType=' +
            safeDisplayValue(grantRecord.grantType, 255, 'Login access grant') +
            '; Source=' +
            safeDisplayValue(grantRecord.grantSource, 255, 'Not captured') +
            '; GrantedByLicense=' +
            safeDisplayValue(grantRecord.grantedByLicense, 255, 'Not exposed') +
            '; ExpiresAt=' +
            String.valueOf(grantRecord.expiresAt) +
            '. No secrets, tokens, session identifiers, private keys, authentication headers or raw IP addresses are stored.';
        detail.Recommendation__c = 'Review whether this login access grant is still expected through an approved manual process.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Scan_Detail__c buildActiveUserGrantDetail(
        Id securityScanId,
        LoginAccessGrantRecord grantRecord,
        Integer grantCount,
        String findingKey
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.OBSERVED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildGrantDetailKey(
            securityScanId,
            ACTIVE_USER_GRANT_METRIC_KEY,
            grantRecord
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = ACTIVE_USER_GRANT_METRIC_KEY;
        detail.FindingKey__c = findingKey;
        detail.DetailType__c = 'Active User Login Access';
        detail.SubjectUser__c = grantRecord.userId;
        detail.SubjectName__c = safeDisplayValue(
            grantRecord.name,
            255,
            'Unknown user'
        );
        detail.SubjectUsername__c = safeDisplayValue(
            grantRecord.username,
            255,
            'Unknown username'
        );
        detail.UserActive__c = grantRecord.isActive;
        detail.SourceObjectApiName__c = 'UserLogin';
        detail.SourceRecordName__c = safeDisplayValue(
            grantRecord.grantType,
            255,
            'Login access grant'
        );
        detail.Status__c = 'Active grant user review';
        detail.LastObservedAt__c = grantRecord.expiresAt;
        detail.Count__c = grantCount;
        detail.Application__c = safeDetailText(grantRecord.grantSource, 255);
        detail.LoginType__c = safeDetailText(grantRecord.grantedByLicense, 80);
        detail.ApiType__c = safeDetailText(grantRecord.sourceFieldName, 80);
        detail.Platform__c = grantRecord.expiresAt == null
            ? 'No expiry exposed'
            : safeDetailText(String.valueOf(grantRecord.expiresAt), 80);
        detail.RiskLevel__c = 'Medium';
        detail.Evidence__c =
            'Active user login access observed. User=' +
            safeDisplayValue(grantRecord.name, 255, 'Unknown user') +
            '; Username=' +
            safeDisplayValue(grantRecord.username, 255, 'Unknown username') +
            '; GrantCount=' +
            String.valueOf(grantCount) +
            '; GrantType=' +
            safeDisplayValue(grantRecord.grantType, 255, 'Login access grant') +
            '; Source=' +
            safeDisplayValue(grantRecord.grantSource, 255, 'Not captured') +
            '. No secrets, tokens, session identifiers, private keys, authentication headers or raw IP addresses are stored.';
        detail.Recommendation__c = 'Review this active login access posture manually.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Scan_Detail__c buildReviewRequiredDetail(
        Id securityScanId,
        LoginAccessGrantRecord grantRecord,
        String findingKey
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildGrantDetailKey(
            securityScanId,
            REVIEW_REQUIRED_METRIC_KEY,
            grantRecord
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = REVIEW_REQUIRED_METRIC_KEY;
        detail.FindingKey__c = findingKey;
        detail.DetailType__c = 'Login Access Review Required';
        detail.SubjectUser__c = grantRecord.userId;
        detail.SubjectName__c = safeDisplayValue(
            grantRecord.name,
            255,
            'Unknown user'
        );
        detail.SubjectUsername__c = safeDisplayValue(
            grantRecord.username,
            255,
            'Unknown username'
        );
        detail.UserActive__c = grantRecord.isActive;
        detail.SourceObjectApiName__c = 'UserLogin';
        detail.SourceRecordName__c = safeDisplayValue(
            grantRecord.grantType,
            255,
            'Login access grant'
        );
        detail.Status__c = 'Review required';
        detail.LastObservedAt__c = grantRecord.expiresAt;
        detail.Count__c = 1;
        detail.Application__c = 'Active login access grant requires manual review.';
        detail.LoginType__c = safeDetailText(grantRecord.grantedByLicense, 80);
        detail.ApiType__c = safeDetailText(grantRecord.sourceFieldName, 80);
        detail.Platform__c = grantRecord.expiresAt == null
            ? 'No expiry exposed'
            : safeDetailText(String.valueOf(grantRecord.expiresAt), 80);
        detail.RiskLevel__c = 'High';
        detail.Evidence__c =
            'Active login access grant review required. User=' +
            safeDisplayValue(grantRecord.name, 255, 'Unknown user') +
            '; Username=' +
            safeDisplayValue(grantRecord.username, 255, 'Unknown username') +
            '; GrantType=' +
            safeDisplayValue(grantRecord.grantType, 255, 'Login access grant') +
            '; Source=' +
            safeDisplayValue(grantRecord.grantSource, 255, 'Not captured') +
            '. This scanner does not change login access.';
        detail.Recommendation__c = 'Review this login access grant through an approved manual process.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static void sanitiseDetailRows(
        List<Security_Scan_Detail__c> details
    ) {
        for (Security_Scan_Detail__c detail : details) {
            detail.SubjectName__c = safeDetailText(detail.SubjectName__c, 255);
            detail.SubjectUsername__c = safeDetailText(
                detail.SubjectUsername__c,
                255
            );
            detail.SourceObjectApiName__c = safeDetailText(
                detail.SourceObjectApiName__c,
                255
            );
            detail.SourceRecordName__c = safeDetailText(
                detail.SourceRecordName__c,
                255
            );
            detail.Status__c = safeDetailText(detail.Status__c, 255);
            detail.Application__c = safeDetailText(detail.Application__c, 255);
            detail.LoginType__c = safeDetailText(detail.LoginType__c, 80);
            detail.ApiType__c = safeDetailText(detail.ApiType__c, 80);
            detail.Platform__c = safeDetailText(detail.Platform__c, 80);
            detail.RiskLevel__c = safeDetailText(detail.RiskLevel__c, 40);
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
        LoginAccessSummary summary
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();

        if (summary.reviewRequiredCount > 0) {
            findings.add(
                buildAggregateFinding(
                    securityScanId,
                    scanDate,
                    ACTIVE_REVIEW_RULE_KEY,
                    'Active login access grants require review',
                    summary.reviewRequiredCount > 5 ? 'High' : 'Medium',
                    'Active login access grants were exposed by safe Salesforce metadata. ActiveUsers=' +
                        summary.activeUserGrantCount +
                        '; Grants=' +
                        summary.reviewRequiredCount +
                        '.',
                    'Review the affected users and login access grants manually through an approved process.',
                    SecurityEvidenceType.INFERRED
                )
            );
        }

        if (summary.visibilityLimited) {
            findings.add(
                buildVisibilityFinding(securityScanId, scanDate, summary)
            );
        }

        findings = SecurityObservatoryExposurePolicy.retainHighestPriorityFindings(
            findings
        );
        if (!findings.isEmpty()) {
            Database.insert(findings, AccessLevel.USER_MODE);
        }

        return findings.size();
    }

    private static Security_Finding__c buildVisibilityFinding(
        Id securityScanId,
        Date scanDate,
        LoginAccessSummary summary
    ) {
        if (
            summary != null &&
            summary.visibilityStatus == COVERAGE_STATUS_PARTIAL
        ) {
            return buildAggregateFinding(
                securityScanId,
                scanDate,
                VISIBILITY_UNAVAILABLE_RULE_KEY,
                'Login access grant visibility was partial in the current API',
                'Medium',
                buildPartialVisibilityEvidence(summary),
                'Review Salesforce, support and third-party login access posture manually because incomplete signal coverage can under-count grants.',
                SecurityEvidenceType.INFERRED
            );
        }

        return buildAggregateFinding(
            securityScanId,
            scanDate,
            VISIBILITY_UNAVAILABLE_RULE_KEY,
            'Login access visibility not exposed through current API',
            'Low',
            'No safe per-user login access grant surface was exposed through the current Salesforce API/runtime. ' +
            'This scanner recorded only high-level source checks and did not confirm whether user grants were present.',
            'Review Salesforce, support and third-party login access posture manually if this exposure matters in the current org.',
            SecurityEvidenceType.INFERRED
        );
    }

    private static Security_Finding__c buildAggregateFinding(
        Id securityScanId,
        Date scanDate,
        String ruleKey,
        String title,
        String severity,
        String evidence,
        String recommendation,
        String evidenceType
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, evidenceType);
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = buildAggregateFindingKey(ruleKey, scanDate);
        finding.FindingFingerprint__c = buildAggregateFingerprint(
            ruleKey,
            scanDate
        );
        finding.Title__c = title;
        finding.Category__c = 'User';
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = severity == 'High' ? 80 : 50;
        finding.Evidence__c = evidence;
        finding.Recommendation__c = recommendation;
        finding.SourceObjectApiName__c = 'UserLogin';
        finding.SourceRecordName__c = 'Login access posture';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static Map<String, Schema.SObjectField> getFieldMap(
        String objectApiName
    ) {
        Schema.SObjectType sObjectType = Schema.getGlobalDescribe()
            .get(objectApiName);
        return sObjectType == null
            ? new Map<String, Schema.SObjectField>()
            : sObjectType.getDescribe().fields.getMap();
    }

    private static Boolean isForcedUnsupported(String sourceName) {
        return Test.isRunningTest() &&
            forceUnsupportedSourcesForTest.contains(sourceName);
    }

    private static void addAvailableFields(
        List<String> selectedFields,
        Set<String> fieldNames,
        List<String> candidateFields
    ) {
        Set<String> existingFields = new Set<String>(selectedFields);

        for (String fieldName : candidateFields) {
            if (
                fieldNames.contains(fieldName) &&
                !existingFields.contains(fieldName)
            ) {
                selectedFields.add(fieldName);
                existingFields.add(fieldName);
            }
        }
    }

    private static GrantSignalMatch findGrantSignalField(
        DiscoveryRow row,
        List<String> signalFields
    ) {
        GrantSignalMatch match = new GrantSignalMatch();

        for (String fieldName : signalFields) {
            GrantSignalEvaluation evaluation = evaluateGrantSignalField(
                row,
                fieldName
            );

            if (evaluation.readFailed == true) {
                match.readFailureCount++;
                continue;
            }

            if (evaluation.signalsGrant == true) {
                match.matchedSignalField = fieldName;
                return match;
            }
        }

        return match;
    }

    private static GrantSignalEvaluation evaluateGrantSignalField(
        DiscoveryRow row,
        String fieldName
    ) {
        GrantSignalEvaluation evaluation = new GrantSignalEvaluation();

        try {
            Object value = row == null ? null : row.getValue(fieldName);

            if (value == null) {
                return evaluation;
            }

            if (value instanceof Boolean) {
                evaluation.signalsGrant = (Boolean) value;
                return evaluation;
            }

            if (value instanceof Datetime || value instanceof Date) {
                evaluation.signalsGrant = true;
                return evaluation;
            }

            String normalised = String.valueOf(value).trim().toLowerCase();

            if (String.isBlank(normalised)) {
                return evaluation;
            }

            evaluation.signalsGrant =
                normalised == 'true' ||
                normalised == 'yes' ||
                normalised.contains('grant') ||
                normalised.contains('support') ||
                normalised.contains('salesforce') ||
                normalised.contains('partner');
            return evaluation;
        } catch (Exception ex) {
            evaluation.readFailed = true;
            return evaluation;
        }
    }

    private static String getGrantTypeFromSignalField(String fieldName) {
        String normalisedField = normalise(fieldName);

        if (normalisedField.contains('license')) {
            return 'Licensed login access grant';
        }

        if (normalisedField.contains('thirdparty')) {
            return 'Third-party login access grant';
        }

        if (normalisedField.contains('support')) {
            return 'Support login access grant';
        }

        return 'Login access grant';
    }

    private static String readSignalValue(DiscoveryRow row, String fieldName) {
        try {
            Object value = row == null ? null : row.getValue(fieldName);
            return value == null
                ? null
                : safeDisplayValue(String.valueOf(value), 255, null);
        } catch (Exception ex) {
            return null;
        }
    }

    private static Id readId(DiscoveryRow row, String fieldName) {
        try {
            Object value = row == null ? null : row.getValue(fieldName);
            return value instanceof Id
                ? (Id) value
                : (value == null ? null : (Id) value);
        } catch (Exception ex) {
            return null;
        }
    }

    private static Datetime readDatetime(
        DiscoveryRow row,
        String firstFieldName,
        String secondFieldName
    ) {
        for (
            String fieldName : new List<String>{
                firstFieldName,
                secondFieldName
            }
        ) {
            try {
                Object value = row == null ? null : row.getValue(fieldName);

                if (value instanceof Datetime) {
                    return (Datetime) value;
                }

                if (value instanceof Date) {
                    return Datetime.newInstance(
                        (Date) value,
                        Time.newInstance(0, 0, 0, 0)
                    );
                }
            } catch (Exception ex) {
                // Ignore and try the next field.
            }
        }

        return null;
    }

    private static String getUserKey(LoginAccessGrantRecord grantRecord) {
        return grantRecord == null
            ? 'unknown-user'
            : (String.isBlank(grantRecord.username)
                  ? String.valueOf(grantRecord.userId)
                  : grantRecord.username);
    }

    private static String getVisibilityStatus(
        List<LoginAccessSourceCheck> sourceChecks
    ) {
        Boolean hasGrantSurface = false;

        for (LoginAccessSourceCheck check : sourceChecks) {
            if (check == null) {
                continue;
            }

            if (normalise(check.status) == 'partial') {
                return COVERAGE_STATUS_PARTIAL;
            }

            if (check.grantSurfaceAvailable == true) {
                hasGrantSurface = true;
            }
        }

        return hasGrantSurface
            ? COVERAGE_STATUS_AVAILABLE
            : COVERAGE_STATUS_UNAVAILABLE;
    }

    private static String getVisibilityNote(
        List<LoginAccessSourceCheck> sourceChecks,
        String visibilityStatus
    ) {
        for (LoginAccessSourceCheck check : sourceChecks) {
            if (
                check != null &&
                !String.isBlank(check.note) &&
                (normalise(check.status) == 'partial' ||
                (visibilityStatus == COVERAGE_STATUS_UNAVAILABLE &&
                normalise(check.status) == 'unavailable'))
            ) {
                return check.note;
            }
        }

        return visibilityStatus == COVERAGE_STATUS_PARTIAL
            ? 'Some per-user login access grant signal fields could not be read safely, so login access exposure may be under-counted for this scan. Observed grants were preserved where available.'
            : 'No safe per-user login access grant surface was exposed through the current Salesforce API/runtime.';
    }

    private static Boolean shouldPersistGrantMetric(
        Boolean visibilityLimited,
        Integer metricValue
    ) {
        return !(visibilityLimited == true &&
        (metricValue == null ||
        metricValue == 0));
    }

    private static String getCheckedMetricSeverity(LoginAccessSummary summary) {
        if (
            summary != null &&
            summary.visibilityStatus == COVERAGE_STATUS_PARTIAL
        ) {
            return 'Medium';
        }

        return summary != null && summary.visibilityUnavailable
            ? 'Low'
            : getInfoSeverity(summary == null ? null : summary.checkedCount);
    }

    private static Boolean isLimitedSourceCheck(LoginAccessSourceCheck check) {
        String normalisedStatus = normalise(
            check == null ? null : check.status
        );
        return normalisedStatus == 'partial' ||
            normalisedStatus == 'unavailable';
    }

    private static String getSourceCheckRiskLevel(
        LoginAccessSourceCheck check
    ) {
        String normalisedStatus = normalise(
            check == null ? null : check.status
        );

        if (normalisedStatus == 'partial') {
            return 'Medium';
        }

        return normalisedStatus == 'unavailable' ? 'Low' : 'Info';
    }

    private static String buildPartialVisibilityEvidence(
        LoginAccessSummary summary
    ) {
        return (summary == null || String.isBlank(summary.visibilityNote)
                ? 'Some per-user login access grant signal fields could not be read safely, so login access exposure may be under-counted for this scan.'
                : summary.visibilityNote) +
            ' Zero support or login-access exposure was not treated as clean while signal coverage was incomplete.';
    }

    private static String buildSourceCheckDetailKey(
        Id securityScanId,
        LoginAccessSourceCheck check
    ) {
        return CHECKED_METRIC_KEY +
            ':' +
            buildDigest(
                    String.valueOf(securityScanId) +
                        '|' +
                        CHECKED_METRIC_KEY +
                        '|' +
                        String.valueOf(check == null ? null : check.sourceKey) +
                        '|' +
                        String.valueOf(check == null ? null : check.status)
                )
                .left(40);
    }

    private static String buildGrantDetailKey(
        Id securityScanId,
        String metricKey,
        LoginAccessGrantRecord grantRecord
    ) {
        return metricKey +
            ':' +
            buildDigest(
                    String.valueOf(securityScanId) +
                        '|' +
                        metricKey +
                        '|' +
                        getUserKey(grantRecord) +
                        '|' +
                        safeDisplayValue(
                            grantRecord == null ? null : grantRecord.grantType,
                            255,
                            'Login access grant'
                        ) +
                        '|' +
                        safeDisplayValue(
                            grantRecord == null
                                ? null
                                : grantRecord.sourceFieldName,
                            255,
                            'Source field'
                        )
                )
                .left(40);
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
        return buildDigest(ruleKey);
    }

    private static String buildDigest(String source) {
        return EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(String.valueOf(source))
            )
        );
    }

    private static String safeDisplayValue(
        String value,
        Integer maxLength,
        String fallbackValue
    ) {
        if (String.isBlank(value)) {
            return fallbackValue;
        }

        return safeDetailText(value, maxLength);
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
