public inherited sharing class DelegatedAdminScanner {
    private static final String TOOLING_QUERY_PATH = '/services/data/v67.0/tooling/query/?q=';
    @TestVisible private static String outcomeStateForCurrentScan;
    @TestVisible private static String outcomeReasonForCurrentScan;
    private static final String HEADROOM_KEY = 'delegated_admin';
    private static Integer capacityTrimmedRows = 0;
    private static Integer retainedOptionalRows = 0;
    private static final String SECTION = 'Identity';
    private static final String GROUP_METRIC_KEY = 'delegated_admin.group_count';
    private static final String ACTIVE_MEMBER_METRIC_KEY = 'delegated_admin.active_member_count';
    private static final String GRANT_METRIC_KEY = 'delegated_admin.grant_count';
    private static final String RISK_METRIC_KEY = 'delegated_admin.risk_count';
    private static final String ACTIVE_EXPOSURE_RULE_KEY = 'delegated_admin.active_exposure';
    private static final String BROAD_GROUP_RULE_KEY = 'delegated_admin.broad_group_grant';
    private static final String INACTIVE_MEMBER_RULE_KEY = 'delegated_admin.inactive_member';
    private static final Integer MAX_DETAIL_ROWS = 1000;
    @TestVisible
    private static final Integer MAX_SOURCE_FINDINGS = 10002;

    @TestVisible
    private static List<DelegatedGroupRecord> testGroupRecords;
    @TestVisible
    private static List<DelegatedMemberRecord> testMemberRecords;
    @TestVisible
    private static List<DelegatedGrantRecord> testGrantRecords;
    @TestVisible
    private static Set<String> forceUnsupportedSourcesForTest = new Set<String>();
    @TestVisible
    private static DiscoveryGateway discoveryGateway = new DiscoveryGateway();

    public class DelegatedAdminScannerException extends Exception {
    }

    public class DelegatedGroupRecord {
        public String groupId;
        public String groupName;
    }

    public class DelegatedMemberRecord {
        public String groupId;
        public String groupName;
        public Id userId;
        public String name;
        public String username;
        public Boolean isActive;
        public Boolean isFrozen;
    }

    public class DelegatedGrantRecord {
        public String groupId;
        public String groupName;
        public String grantLabel;
        public String grantObjectApiName;
        public String grantScope;
        public Boolean broadRisk;
    }

    private class DelegatedAdminData {
        List<DelegatedGroupRecord> groups = new List<DelegatedGroupRecord>();
        List<DelegatedMemberRecord> members = new List<DelegatedMemberRecord>();
        List<DelegatedGrantRecord> grants = new List<DelegatedGrantRecord>();
        List<String> unsupportedSources = new List<String>();
        Boolean unavailable = false;
    }

    @TestVisible
    private class DiscoveryRow {
        @TestVisible
        Map<String, Object> values = new Map<String, Object>();
        @TestVisible
        Set<String> unreadableFields = new Set<String>();

        private Object getValue(String fieldName) {
            if (unreadableFields.contains(fieldName)) {
                throw new DelegatedAdminScannerException(
                    'Discovery field was not readable.'
                );
            }

            return values.get(fieldName);
        }
    }

    @TestVisible
    private virtual with sharing class DiscoveryGateway {
        protected virtual Set<String> getFieldNames(String objectApiName) {
            return new Set<String>(getFieldMap(objectApiName).keySet());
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

        protected virtual Map<Id, Boolean> queryFrozenStatuses(
            Set<Id> userIds
        ) {
            Map<Id, Boolean> frozenByUserId = new Map<Id, Boolean>();

            if (userIds == null || userIds.isEmpty()) {
                return frozenByUserId;
            }

            for (UserLogin loginRecord : [
                SELECT UserId, IsFrozen
                FROM UserLogin
                WHERE UserId IN :userIds
                WITH USER_MODE
            ]) {
                frozenByUserId.put(loginRecord.UserId, loginRecord.IsFrozen);
            }

            return frozenByUserId;
        }
    }

    private class GroupRiskSummary {
        String groupId;
        String groupName;
        Set<String> grantLabels = new Set<String>();
        Set<String> scopes = new Set<String>();
    }

    private class DelegatedSummary {
        Integer groupCount = 0;
        Integer activeMemberCount = 0;
        Integer grantCount = 0;
        Integer riskCount = 0;
        List<DelegatedGroupRecord> groups = new List<DelegatedGroupRecord>();
        List<DelegatedMemberRecord> activeMembers = new List<DelegatedMemberRecord>();
        List<DelegatedMemberRecord> inactiveOrFrozenMembers = new List<DelegatedMemberRecord>();
        Map<String, GroupRiskSummary> broadRiskGroupsByKey = new Map<String, GroupRiskSummary>();
        List<DelegatedGrantRecord> grants = new List<DelegatedGrantRecord>();
        List<String> unsupportedSources = new List<String>();
    }

    public static void scan(Id securityScanId) {
        if (securityScanId == null) {
            throw new DelegatedAdminScannerException(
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
        outcomeStateForCurrentScan = null;
        outcomeReasonForCurrentScan = null;
        DelegatedAdminData data = collectData();
        if (!data.unsupportedSources.isEmpty()) {
            outcomeStateForCurrentScan = data.unavailable
                ? SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE
                : SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED;
            outcomeReasonForCurrentScan = data.unavailable
                ? 'source_unavailable'
                : 'source_not_exposed';
        }
        DelegatedSummary summary = buildSummary(data);
        SecurityScanDmlHeadroomService.requireMandatoryHeadroom(
            HEADROOM_KEY,
            7
        );
        capacityTrimmedRows = 0;
        retainedOptionalRows = 0;
        Integer metricsInserted = summary.unsupportedSources.isEmpty()
            ? insertMetrics(securityScanId, scanDate, summary)
            : 0;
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
            'DelegatedAdminScanner',
            securityScanId,
            scanRecord.CorrelationId__c,
            'Delegated admin scanner completed. Groups=' +
                summary.groupCount +
                '; ActiveMembers=' +
                summary.activeMemberCount +
                '; Grants=' +
                summary.grantCount +
                '; RiskItems=' +
                summary.riskCount +
                '; UnsupportedSources=' +
                summary.unsupportedSources.size() +
                '; MetricsInserted=' +
                metricsInserted +
                '; DetailRowsInserted=' +
                detailRowsInserted +
                '; FindingsInserted=' +
                findingsInserted
        );
    }

    public static String getOutcomeStateForCurrentScan() { return outcomeStateForCurrentScan; }
    public static String getOutcomeReasonForCurrentScan() { return outcomeReasonForCurrentScan; }

    private static DelegatedAdminData collectData() {
        if (
            Test.isRunningTest() &&
            (testGroupRecords != null ||
            testMemberRecords != null ||
            testGrantRecords != null)
        ) {
            DelegatedAdminData testData = new DelegatedAdminData();
            testData.groups = testGroupRecords == null
                ? new List<DelegatedGroupRecord>()
                : testGroupRecords;
            testData.members = testMemberRecords == null
                ? new List<DelegatedMemberRecord>()
                : testMemberRecords;
            testData.grants = testGrantRecords == null
                ? new List<DelegatedGrantRecord>()
                : testGrantRecords;
            testData.unsupportedSources = new List<String>(
                forceUnsupportedSourcesForTest
            );
            testData.unavailable = forceUnavailableForTest;
            return testData;
        }

        DelegatedAdminData data = new DelegatedAdminData();
        try {
            List<Map<String, Object>> groupRows = runToolingQuery(
                'SELECT Id, Name, DeveloperName, IsLoginAccessEnabled FROM DelegateGroup LIMIT 5000',
                data
            );
            for (Map<String, Object> row : groupRows) {
                DelegatedGroupRecord record = new DelegatedGroupRecord();
                record.groupId = readPayloadString(row, 'Id');
                record.groupName = safeDisplayValue(
                    firstNonBlank(readPayloadString(row, 'Name'), readPayloadString(row, 'DeveloperName')),
                    255,
                    'Delegated admin group'
                );
                data.groups.add(record);
            }
            List<Map<String, Object>> memberRows = runToolingQuery(
                'SELECT Id, DelegateGroupId, UserOrGroupId FROM DelegateGroupMember LIMIT 5000',
                data
            );
            List<Map<String, Object>> grantRows = runToolingQuery(
                'SELECT Id, DelegateGroupId, GrantedId, KeyPrefix FROM DelegateGroupGrant LIMIT 5000',
                data
            );
            Map<String, DelegatedGroupRecord> groupsById = new Map<String, DelegatedGroupRecord>();
            for (DelegatedGroupRecord groupRecord : data.groups) {
                groupsById.put(groupRecord.groupId, groupRecord);
            }
            Set<Id> userIds = new Set<Id>();
            Map<String, Id> userIdByMemberId = new Map<String, Id>();
            for (Map<String, Object> row : memberRows) {
                Id memberId = safeId(readPayloadString(row, 'UserOrGroupId'));
                if (memberId != null && memberId.getSObjectType() == User.SObjectType) {
                    userIds.add(memberId);
                    userIdByMemberId.put(readPayloadString(row, 'Id'), memberId);
                }
            }
            Map<Id, User> usersById = userIds.isEmpty()
                ? new Map<Id, User>()
                : new Map<Id, User>([SELECT Id, Name, Username, IsActive FROM User WHERE Id IN :userIds WITH USER_MODE]);
            Map<Id, Boolean> frozenByUserId = getFrozenStatusByUserId(userIds, data.unsupportedSources);
            for (Map<String, Object> row : memberRows) {
                Id userId = safeId(readPayloadString(row, 'UserOrGroupId'));
                if (userId == null || !usersById.containsKey(userId)) continue;
                User userRecord = usersById.get(userId);
                DelegatedGroupRecord groupRecord = groupsById.get(readPayloadString(row, 'DelegateGroupId'));
                DelegatedMemberRecord member = new DelegatedMemberRecord();
                member.groupId = readPayloadString(row, 'DelegateGroupId');
                member.groupName = groupRecord == null ? 'Delegated admin group' : groupRecord.groupName;
                member.userId = userId;
                member.name = safeDisplayValue(userRecord.Name, 255, 'Unknown user');
                member.username = safeDisplayValue(userRecord.Username, 255, 'Unknown username');
                member.isActive = userRecord.IsActive;
                member.isFrozen = data.unsupportedSources.contains('UserLogin') ? null : frozenByUserId.get(userId);
                data.members.add(member);
            }
            for (Map<String, Object> row : grantRows) {
                String prefix = readPayloadString(row, 'KeyPrefix');
                String grantedId = readPayloadString(row, 'GrantedId');
                String targetType = getGrantedTargetType(grantedId, prefix);
                DelegatedGroupRecord groupRecord = groupsById.get(readPayloadString(row, 'DelegateGroupId'));
                DelegatedGrantRecord grant = new DelegatedGrantRecord();
                grant.groupId = readPayloadString(row, 'DelegateGroupId');
                grant.groupName = groupRecord == null ? 'Delegated admin group' : groupRecord.groupName;
                grant.grantLabel = 'Delegated grant to ' + targetType;
                grant.grantObjectApiName = targetType;
                grant.grantScope = 'Granted target type ' + targetType;
                grant.broadRisk = isBroadRiskGrant(grant);
                data.grants.add(grant);
            }
        } catch (UnsupportedToolingSourceException ex) {
            data.unsupportedSources.add(ex.sourceName);
            data.unavailable = ex.unavailable;
        }
        return data;
    }

    @TestVisible private static Boolean forceUnavailableForTest = false;
    private class UnsupportedToolingSourceException extends Exception {
        String sourceName;
        Boolean unavailable;
    }
    private static List<Map<String, Object>> runToolingQuery(String queryText, DelegatedAdminData data) {
        HttpRequest request = new HttpRequest();
        request.setMethod('GET');
        request.setTimeout(20000);
        request.setEndpoint(SecuritySelfCalloutEndpoint.calloutPrefix() + TOOLING_QUERY_PATH + EncodingUtil.urlEncode(queryText, 'UTF-8').replace('+', '%20'));
        HttpResponse response = new Http().send(request);
        Integer code = response.getStatusCode();
        if (code == 401 || code == 403) {
            UnsupportedToolingSourceException ex = new UnsupportedToolingSourceException('Tooling source is inaccessible.');
            ex.sourceName = 'Tooling API'; ex.unavailable = true; throw ex;
        }
        String responseBody = response.getBody();
        if (code == 404 || (code == 400 && responseBody != null && responseBody.contains('INVALID_TYPE'))) {
            UnsupportedToolingSourceException ex = new UnsupportedToolingSourceException('Tooling source is unsupported.');
            ex.sourceName = 'Delegated Admin Tooling API'; ex.unavailable = false; throw ex;
        }
        if (code < 200 || code > 299) throw new DelegatedAdminScannerException('Delegated Admin Tooling API request failed.');
        Map<String, Object> payload = (Map<String, Object>) JSON.deserializeUntyped(responseBody);
        Object doneValue = payload == null ? null : payload.get('done');
        if (!(doneValue instanceof Boolean) || !((Boolean) doneValue)) {
            throw new DelegatedAdminScannerException('Delegated Admin Tooling API returned an invalid query result.');
        }
        Object rows = payload.get('records');
        if (!(rows instanceof List<Object>)) throw new DelegatedAdminScannerException('Delegated Admin Tooling API returned an invalid query result.');
        List<Map<String, Object>> result = new List<Map<String, Object>>();
        for (Object row : (List<Object>) rows) result.add((Map<String, Object>) row);
        return result;
    }
    private static String readPayloadString(Map<String, Object> payload, String key) {
        Object value = payload == null ? null : payload.get(key);
        return value == null ? null : String.valueOf(value);
    }
    private static String firstNonBlank(String first, String second) { return String.isBlank(first) ? second : first; }
    private static Id safeId(String value) { try { return String.isBlank(value) ? null : (Id) value; } catch (Exception ex) { return null; } }
    private static String getGrantedTargetType(String grantedId, String keyPrefix) {
        Id targetId = safeId(grantedId);
        if (targetId != null) {
            try { return targetId.getSObjectType().getDescribe().getName(); }
            catch (Exception ignored) { }
        }
        return safeDisplayValue(keyPrefix, 10, 'Unknown target type');
    }

    private static Map<Id, Boolean> getFrozenStatusByUserId(
        Set<Id> userIds,
        List<String> unsupportedSources
    ) {
        if (userIds == null || userIds.isEmpty()) {
            return new Map<Id, Boolean>();
        }

        try {
            return discoveryGateway.queryFrozenStatuses(userIds);
        } catch (System.NoAccessException ex) {
            unsupportedSources.add('UserLogin');
            return new Map<Id, Boolean>();
        }
    }

    private static DelegatedSummary buildSummary(DelegatedAdminData data) {
        DelegatedSummary summary = new DelegatedSummary();
        summary.groups = data.groups == null
            ? new List<DelegatedGroupRecord>()
            : data.groups;
        summary.grants = data.grants == null
            ? new List<DelegatedGrantRecord>()
            : data.grants;
        summary.unsupportedSources = data.unsupportedSources == null
            ? new List<String>()
            : data.unsupportedSources;
        summary.groupCount = summary.groups.size();
        summary.grantCount = summary.grants.size();

        if (data.members != null) {
            for (DelegatedMemberRecord memberRecord : data.members) {
                if (memberRecord == null) {
                    continue;
                }

                if (
                    memberRecord.isActive == true &&
                    memberRecord.isFrozen == false
                ) {
                    summary.activeMembers.add(memberRecord);
                    summary.activeMemberCount++;
                } else if (
                    memberRecord.isActive == false ||
                    memberRecord.isFrozen == true
                ) {
                    summary.inactiveOrFrozenMembers.add(memberRecord);
                }
            }
        }

        for (DelegatedGrantRecord grantRecord : summary.grants) {
            if (grantRecord == null || grantRecord.broadRisk != true) {
                continue;
            }

            String groupKey = String.isBlank(grantRecord.groupId)
                ? grantRecord.groupName
                : grantRecord.groupId;

            if (!summary.broadRiskGroupsByKey.containsKey(groupKey)) {
                GroupRiskSummary groupSummary = new GroupRiskSummary();
                groupSummary.groupId = grantRecord.groupId;
                groupSummary.groupName = grantRecord.groupName;
                summary.broadRiskGroupsByKey.put(groupKey, groupSummary);
            }

            GroupRiskSummary groupSummary = summary.broadRiskGroupsByKey.get(
                groupKey
            );
            groupSummary.grantLabels.add(
                safeDisplayValue(
                    grantRecord.grantLabel,
                    255,
                    'Delegated admin grant'
                )
            );
            groupSummary.scopes.add(
                safeDisplayValue(
                    grantRecord.grantScope,
                    255,
                    'Scope not exposed'
                )
            );
        }

        summary.riskCount =
            summary.broadRiskGroupsByKey.size() +
            summary.inactiveOrFrozenMembers.size();
        return summary;
    }

    private static Integer insertMetrics(
        Id securityScanId,
        Date scanDate,
        DelegatedSummary summary
    ) {
        List<Security_Metric__c> candidateMetrics = new List<Security_Metric__c>{
            buildMetric(
                securityScanId,
                scanDate,
                GROUP_METRIC_KEY,
                'Delegated Admin Groups',
                summary.groupCount,
                summary.groupCount > 0 ? 'Low' : 'None',
                63
            ),
            buildMetric(
                securityScanId,
                scanDate,
                ACTIVE_MEMBER_METRIC_KEY,
                'Active Delegated Admin Members',
                summary.activeMemberCount,
                summary.activeMemberCount > 0 ? 'Medium' : 'None',
                64
            ),
            buildMetric(
                securityScanId,
                scanDate,
                GRANT_METRIC_KEY,
                'Delegated Admin Grants',
                summary.grantCount,
                summary.grantCount > 0 ? 'Low' : 'None',
                65
            ),
            buildMetric(
                securityScanId,
                scanDate,
                RISK_METRIC_KEY,
                'Delegated Admin Risk Items',
                summary.riskCount,
                summary.riskCount > 0 ? 'High' : 'None',
                66
            )
        };
        List<Security_Metric__c> metrics = new List<Security_Metric__c>();
        for (Security_Metric__c metric : candidateMetrics) {
            if (
                summary.unsupportedSources.isEmpty() ||
                metric.NumberValue__c != 0
            ) {
                metrics.add(metric);
            }
        }

        if (!metrics.isEmpty()) {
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
        metricRecord.Evidence__c =
            'Delegated administration exposure summary generated from safe delegated admin metadata. ' +
            'No secrets, tokens, session identifiers, private keys, authentication headers or raw IP addresses are stored.';
        metricRecord.Recommendation__c = 'Review delegated administration groups, grants and member lifecycle posture manually through an approved process.';
        return metricRecord;
    }

    private static Integer insertDetailRows(
        Id securityScanId,
        Date scanDate,
        DelegatedSummary summary
    ) {
        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();
        String activeExposureFindingKey = buildAggregateFindingKey(
            ACTIVE_EXPOSURE_RULE_KEY,
            scanDate
        );

        for (DelegatedGroupRecord groupRecord : summary.groups) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            details.add(buildGroupDetail(securityScanId, groupRecord));
        }

        for (DelegatedMemberRecord memberRecord : summary.activeMembers) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            details.add(
                buildActiveMemberDetail(
                    securityScanId,
                    memberRecord,
                    activeExposureFindingKey
                )
            );
        }

        for (DelegatedGrantRecord grantRecord : summary.grants) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            details.add(buildGrantDetail(securityScanId, grantRecord));
        }

        for (
            GroupRiskSummary groupSummary : summary.broadRiskGroupsByKey.values()
        ) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            details.add(
                buildBroadGroupRiskDetail(
                    securityScanId,
                    groupSummary,
                    buildGroupFindingKey(BROAD_GROUP_RULE_KEY, groupSummary)
                )
            );
        }

        for (
            DelegatedMemberRecord memberRecord : summary.inactiveOrFrozenMembers
        ) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            details.add(
                buildInactiveMemberRiskDetail(
                    securityScanId,
                    memberRecord,
                    buildMemberFindingKey(
                        INACTIVE_MEMBER_RULE_KEY,
                        memberRecord
                    )
                )
            );
        }

        details = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
            details
        );
        Integer optionalCapacity = SecurityScanDmlHeadroomService.getOptionalCapacity(
            HEADROOM_KEY,
            3
        );
        if (details.size() > optionalCapacity) {
            capacityTrimmedRows += details.size() - optionalCapacity;
            details = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
                details,
                optionalCapacity
            );
        }
        retainedOptionalRows += details.size();
        if (!details.isEmpty()) {
            sanitiseDetailRows(details);
            Database.insert(details, AccessLevel.USER_MODE);
        }

        return details.size();
    }

    private static Security_Scan_Detail__c buildGroupDetail(
        Id securityScanId,
        DelegatedGroupRecord groupRecord
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.OBSERVED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildGroupDetailKey(
            securityScanId,
            GROUP_METRIC_KEY,
            groupRecord
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = GROUP_METRIC_KEY;
        detail.DetailType__c = 'Delegated Admin Group';
        detail.SubjectName__c = safeDisplayValue(
            groupRecord == null ? null : groupRecord.groupName,
            255,
            'Delegated admin group'
        );
        detail.SubjectUsername__c = safeDisplayValue(
            groupRecord == null ? null : groupRecord.groupName,
            255,
            'Delegated admin group'
        );
        detail.SourceObjectApiName__c = 'DelegateGroup';
        detail.SourceRecordName__c = safeDisplayValue(
            groupRecord == null ? null : groupRecord.groupName,
            255,
            'Delegated admin group'
        );
        detail.Status__c = 'Configured';
        detail.LastObservedAt__c = System.now();
        detail.Count__c = 1;
        detail.Application__c = 'Delegated administration group observed.';
        detail.LoginType__c = 'Group';
        detail.ApiType__c = 'Delegated admin';
        detail.Platform__c = 'Observed in Salesforce';
        detail.RiskLevel__c = 'Info';
        detail.Evidence__c =
            'Delegated administration group observed. Group=' +
            safeDisplayValue(
                groupRecord == null ? null : groupRecord.groupName,
                255,
                'Delegated admin group'
            ) +
            '. No secrets, tokens, session identifiers, private keys, authentication headers or raw IP addresses are stored.';
        detail.Recommendation__c = 'Review the purpose and membership of this delegated administration group manually.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Scan_Detail__c buildActiveMemberDetail(
        Id securityScanId,
        DelegatedMemberRecord memberRecord,
        String findingKey
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.OBSERVED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildMemberDetailKey(
            securityScanId,
            ACTIVE_MEMBER_METRIC_KEY,
            memberRecord
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = ACTIVE_MEMBER_METRIC_KEY;
        detail.FindingKey__c = findingKey;
        detail.DetailType__c = 'Delegated Admin Member';
        detail.SubjectUser__c = memberRecord.userId;
        detail.SubjectName__c = safeDisplayValue(
            memberRecord.name,
            255,
            'Unknown user'
        );
        detail.SubjectUsername__c = safeDisplayValue(
            memberRecord.username,
            255,
            'Unknown username'
        );
        detail.UserActive__c = memberRecord.isActive;
        detail.SourceObjectApiName__c = 'User';
        detail.SourceRecordName__c = safeDisplayValue(
            memberRecord.groupName,
            255,
            'Delegated admin group'
        );
        detail.Status__c = 'Active delegated admin member';
        detail.LastObservedAt__c = System.now();
        detail.Count__c = 1;
        detail.Application__c = safeDisplayValue(
            memberRecord.groupName,
            255,
            'Delegated admin group'
        );
        detail.LoginType__c = memberRecord.isFrozen == true
            ? 'Frozen'
            : 'Active';
        detail.ApiType__c = 'Delegated admin member';
        detail.Platform__c = 'Observed in Salesforce';
        detail.RiskLevel__c = 'Medium';
        detail.Evidence__c =
            'Delegated administration member observed. Group=' +
            safeDisplayValue(
                memberRecord.groupName,
                255,
                'Delegated admin group'
            ) +
            '; User=' +
            safeDisplayValue(memberRecord.name, 255, 'Unknown user') +
            '; Username=' +
            safeDisplayValue(memberRecord.username, 255, 'Unknown username') +
            '; Active=' +
            String.valueOf(memberRecord.isActive) +
            '; Frozen=' +
            String.valueOf(memberRecord.isFrozen) +
            '. No secrets, tokens, session identifiers, private keys, authentication headers or raw IP addresses are stored.';
        detail.Recommendation__c = 'Review whether this delegated administration membership is still required.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Scan_Detail__c buildGrantDetail(
        Id securityScanId,
        DelegatedGrantRecord grantRecord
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
        detail.DetailType__c = 'Delegated Admin Grant';
        detail.SubjectName__c = safeDisplayValue(
            grantRecord.groupName,
            255,
            'Delegated admin group'
        );
        detail.SubjectUsername__c = safeDisplayValue(
            grantRecord.grantLabel,
            255,
            'Delegated admin grant'
        );
        detail.SourceObjectApiName__c = safeDisplayValue(
            grantRecord.grantObjectApiName,
            255,
            'DelegateGroupGrant'
        );
        detail.SourceRecordName__c = safeDisplayValue(
            grantRecord.grantLabel,
            255,
            'Delegated admin grant'
        );
        detail.Status__c = grantRecord.broadRisk == true
            ? 'Broad/admin-sensitive grant'
            : 'Observed';
        detail.LastObservedAt__c = System.now();
        detail.Count__c = 1;
        detail.Application__c = safeDetailText(grantRecord.grantScope, 255);
        detail.LoginType__c = 'Delegated admin grant';
        detail.ApiType__c = safeDetailText(grantRecord.grantObjectApiName, 80);
        detail.Platform__c = safeDetailText(grantRecord.grantScope, 80);
        detail.RiskLevel__c = grantRecord.broadRisk == true ? 'High' : 'Info';
        detail.Evidence__c =
            'Delegated administration grant observed. Group=' +
            safeDisplayValue(
                grantRecord.groupName,
                255,
                'Delegated admin group'
            ) +
            '; Grant=' +
            safeDisplayValue(
                grantRecord.grantLabel,
                255,
                'Delegated admin grant'
            ) +
            '; SourceObject=' +
            safeDisplayValue(
                grantRecord.grantObjectApiName,
                255,
            'DelegateGroupGrant'
            ) +
            '; Scope=' +
            safeDisplayValue(grantRecord.grantScope, 255, 'Scope not exposed') +
            '. No secrets, tokens, session identifiers, private keys, authentication headers or raw IP addresses are stored.';
        detail.Recommendation__c = 'Review this delegated administration scope manually through an approved process.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Scan_Detail__c buildBroadGroupRiskDetail(
        Id securityScanId,
        GroupRiskSummary groupSummary,
        String findingKey
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildGroupRiskDetailKey(
            securityScanId,
            groupSummary
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = RISK_METRIC_KEY;
        detail.FindingKey__c = findingKey;
        detail.DetailType__c = 'Delegated Admin Risk';
        detail.SubjectName__c = safeDisplayValue(
            groupSummary.groupName,
            255,
            'Delegated admin group'
        );
        detail.SubjectUsername__c = safeJoin(
            groupSummary.grantLabels,
            255,
            'Delegated admin grant'
        );
        detail.SourceObjectApiName__c = 'DelegateGroup';
        detail.SourceRecordName__c = safeDisplayValue(
            groupSummary.groupName,
            255,
            'Delegated admin group'
        );
        detail.Status__c = 'Broad grant review';
        detail.LastObservedAt__c = System.now();
        detail.Count__c = groupSummary.grantLabels.size();
        detail.Application__c = 'Broad or admin-sensitive grant inferred from delegated administration scope.';
        detail.LoginType__c = 'Broad/admin-sensitive grant';
        detail.ApiType__c = safeJoin(
            groupSummary.grantLabels,
            80,
            'Delegated admin grant'
        );
        detail.Platform__c = safeJoin(
            groupSummary.scopes,
            80,
            'Scope not exposed'
        );
        detail.RiskLevel__c = 'High';
        detail.Evidence__c =
            'Delegated administration broad-risk inference. Group=' +
            safeDisplayValue(
                groupSummary.groupName,
                255,
                'Delegated admin group'
            ) +
            '; Grants=' +
            safeJoin(groupSummary.grantLabels, 255, 'Delegated admin grant') +
            '; Scopes=' +
            safeJoin(groupSummary.scopes, 255, 'Scope not exposed') +
            '. This risk is inferred from observed grant labels and scopes. No secrets, tokens, session identifiers, private keys, authentication headers or raw IP addresses are stored.';
        detail.Recommendation__c = 'Review whether this delegated administration scope is intentionally broad and still approved.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Scan_Detail__c buildInactiveMemberRiskDetail(
        Id securityScanId,
        DelegatedMemberRecord memberRecord,
        String findingKey
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.OBSERVED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildMemberDetailKey(
            securityScanId,
            RISK_METRIC_KEY,
            memberRecord
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = RISK_METRIC_KEY;
        detail.FindingKey__c = findingKey;
        detail.DetailType__c = 'Delegated Admin Inactive Member';
        detail.SubjectUser__c = memberRecord.userId;
        detail.SubjectName__c = safeDisplayValue(
            memberRecord.name,
            255,
            'Unknown user'
        );
        detail.SubjectUsername__c = safeDisplayValue(
            memberRecord.username,
            255,
            'Unknown username'
        );
        detail.UserActive__c = memberRecord.isActive;
        detail.SourceObjectApiName__c = 'User';
        detail.SourceRecordName__c = safeDisplayValue(
            memberRecord.groupName,
            255,
            'Delegated admin group'
        );
        detail.Status__c = memberRecord.isFrozen == true
            ? 'Frozen member review'
            : 'Inactive member review';
        detail.LastObservedAt__c = System.now();
        detail.Count__c = 1;
        detail.Application__c = safeDisplayValue(
            memberRecord.groupName,
            255,
            'Delegated admin group'
        );
        detail.LoginType__c = memberRecord.isFrozen == true
            ? 'Frozen'
            : 'Inactive';
        detail.ApiType__c = 'Delegated admin member';
        detail.Platform__c = 'Observed in Salesforce';
        detail.RiskLevel__c = 'Medium';
        detail.Evidence__c =
            'Delegated administration lifecycle issue observed. Group=' +
            safeDisplayValue(
                memberRecord.groupName,
                255,
                'Delegated admin group'
            ) +
            '; User=' +
            safeDisplayValue(memberRecord.name, 255, 'Unknown user') +
            '; Username=' +
            safeDisplayValue(memberRecord.username, 255, 'Unknown username') +
            '; Active=' +
            String.valueOf(memberRecord.isActive) +
            '; Frozen=' +
            String.valueOf(memberRecord.isFrozen) +
            '. No secrets, tokens, session identifiers, private keys, authentication headers or raw IP addresses are stored.';
        detail.Recommendation__c = 'Review this delegated administration membership manually, especially if the user is inactive or frozen.';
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
        DelegatedSummary summary
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();
        List<Security_Finding__c> pinnedFindings = new List<Security_Finding__c>();
        Integer sourceFindingCount = 0;
        Integer sourceFindingLimitBeforeVisibility = MAX_SOURCE_FINDINGS;

        if (summary.activeMemberCount > 0) {
            findings.add(
                buildAggregateFinding(
                    securityScanId,
                    scanDate,
                    ACTIVE_EXPOSURE_RULE_KEY,
                    'Active delegated admin exists',
                    'Medium',
                    'Active delegated administration members were observed. ActiveMembers=' +
                        summary.activeMemberCount +
                        '; Groups=' +
                        summary.groupCount +
                        '; Grants=' +
                        summary.grantCount +
                        '.',
                    'Review delegated administration scope and member lifecycle posture manually.',
                    SecurityEvidenceType.INFERRED
                )
            );
            pinnedFindings.add(findings[findings.size() - 1]);
            sourceFindingCount++;
        }

        for (
            GroupRiskSummary groupSummary : summary.broadRiskGroupsByKey.values()
        ) {
            if (sourceFindingCount >= sourceFindingLimitBeforeVisibility) {
                break;
            }
            findings.add(
                buildGroupFinding(securityScanId, scanDate, groupSummary)
            );
            sourceFindingCount++;
            SecurityObservatoryExposurePolicy.trimTopIssuesFindingCandidates(
                findings
            );
        }

        for (
            DelegatedMemberRecord memberRecord : summary.inactiveOrFrozenMembers
        ) {
            if (sourceFindingCount >= sourceFindingLimitBeforeVisibility) {
                break;
            }
            findings.add(
                buildInactiveMemberFinding(
                    securityScanId,
                    scanDate,
                    memberRecord
                )
            );
            sourceFindingCount++;
            SecurityObservatoryExposurePolicy.trimTopIssuesFindingCandidates(
                findings
            );
        }

        findings = SecurityObservatoryExposurePolicy.retainHighestPriorityFindings(
            findings
        );
        Set<String> pinnedKeys = new Set<String>();
        for (Security_Finding__c pinned : pinnedFindings) {
            pinnedKeys.add(pinned.FindingKey__c);
        }
        pinnedFindings.clear();
        List<Security_Finding__c> optionalRows = new List<Security_Finding__c>();
        for (Security_Finding__c finding : findings) {
            if (pinnedKeys.contains(finding.FindingKey__c)) {
                pinnedFindings.add(finding);
            } else {
                optionalRows.add(finding);
            }
        }
        if (pinnedFindings.isEmpty() && !optionalRows.isEmpty()) {
            pinnedFindings.add(optionalRows.remove(0));
        }
        if (!pinnedFindings.isEmpty()) {
            Database.insert(pinnedFindings, AccessLevel.USER_MODE);
        }
        Integer optionalCapacity = SecurityScanDmlHeadroomService.getOptionalCapacity(
            HEADROOM_KEY,
            1
        );
        if (optionalRows.size() > optionalCapacity) {
            capacityTrimmedRows += optionalRows.size() - optionalCapacity;
            optionalRows = SecurityObservatoryExposurePolicy.retainHighestPriorityFindings(
                optionalRows,
                optionalCapacity
            );
        }
        retainedOptionalRows += optionalRows.size();
        if (!optionalRows.isEmpty()) {
            Database.insert(optionalRows, AccessLevel.USER_MODE);
        }
        return pinnedFindings.size() + optionalRows.size();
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
        finding.SourceObjectApiName__c = 'DelegateGroup';
        finding.SourceRecordName__c = 'Delegated administration';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static Security_Finding__c buildGroupFinding(
        Id securityScanId,
        Date scanDate,
        GroupRiskSummary groupSummary
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.INFERRED
        );
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = buildGroupFindingKey(
            BROAD_GROUP_RULE_KEY,
            groupSummary
        );
        finding.FindingFingerprint__c = buildGroupFingerprint(
            BROAD_GROUP_RULE_KEY,
            groupSummary
        );
        finding.Title__c =
            'Delegated admin group has broad/admin-sensitive grant: ' +
            safeDisplayValue(
                groupSummary.groupName,
                255,
                'Delegated admin group'
            );
        finding.Category__c = 'User';
        finding.Severity__c = 'High';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 80;
        finding.Evidence__c =
            'Delegated admin group broad-risk inference. Group=' +
            safeDisplayValue(
                groupSummary.groupName,
                255,
                'Delegated admin group'
            ) +
            '; Grants=' +
            safeJoin(groupSummary.grantLabels, 255, 'Delegated admin grant') +
            '; Scopes=' +
            safeJoin(groupSummary.scopes, 255, 'Scope not exposed') +
            '. This risk is inferred from observed grant labels and scopes.';
        finding.Recommendation__c = 'Review whether this delegated administration scope is appropriately limited.';
        finding.SourceObjectApiName__c = 'DelegateGroup';
        finding.SourceRecordName__c = safeDisplayValue(
            groupSummary.groupName,
            255,
            'Delegated admin group'
        );
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static Security_Finding__c buildInactiveMemberFinding(
        Id securityScanId,
        Date scanDate,
        DelegatedMemberRecord memberRecord
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.OBSERVED
        );
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = buildMemberFindingKey(
            INACTIVE_MEMBER_RULE_KEY,
            memberRecord
        );
        finding.FindingFingerprint__c = buildMemberFingerprint(
            INACTIVE_MEMBER_RULE_KEY,
            memberRecord
        );
        finding.Title__c =
            'Delegated admin member is inactive or frozen: ' +
            safeDisplayValue(memberRecord.name, 255, 'Unknown user');
        finding.Category__c = 'User';
        finding.Severity__c = 'Medium';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 50;
        finding.Evidence__c =
            'Delegated admin lifecycle issue observed. Group=' +
            safeDisplayValue(
                memberRecord.groupName,
                255,
                'Delegated admin group'
            ) +
            '; User=' +
            safeDisplayValue(memberRecord.name, 255, 'Unknown user') +
            '; Username=' +
            safeDisplayValue(memberRecord.username, 255, 'Unknown username') +
            '; Active=' +
            String.valueOf(memberRecord.isActive) +
            '; Frozen=' +
            String.valueOf(memberRecord.isFrozen) +
            '.';
        finding.Recommendation__c = 'Review whether this delegated administration membership should still exist.';
        finding.SourceObjectApiName__c = 'User';
        finding.SourceRecordName__c = safeDisplayValue(
            memberRecord.name,
            255,
            'Unknown user'
        );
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

    private static String buildGrantLabel(DiscoveryRow grantRow) {
        for (
            String fieldName : new List<String>{
                'Name',
                'DeveloperName',
                'MasterLabel',
                'Label',
                'PermissionName',
                'GrantType',
                'Type',
                'SobjectType',
                'ObjectType'
            }
        ) {
            String value = readString(grantRow, fieldName);

            if (!String.isBlank(value)) {
                return safeDisplayValue(value, 255, 'Delegated admin grant');
            }
        }

        return 'Delegated admin grant';
    }

    private static String buildGrantObjectName(DiscoveryRow grantRow) {
        for (
            String fieldName : new List<String>{
                'SobjectType',
                'ObjectType',
                'Type',
                'GrantType'
            }
        ) {
            String value = readString(grantRow, fieldName);

            if (!String.isBlank(value)) {
                return value;
            }
        }

        return 'DelegateGroupGrant';
    }

    private static String buildGrantScope(
        DiscoveryRow grantRow,
        Set<String> fieldNames,
        List<String> booleanCandidates
    ) {
        List<String> scopeParts = new List<String>();

        for (String fieldName : booleanCandidates) {
            if (
                fieldNames.contains(fieldName) &&
                readBoolean(grantRow, fieldName) == true
            ) {
                scopeParts.add(fieldName);
            }
        }

        if (scopeParts.isEmpty()) {
            String objectName = buildGrantObjectName(grantRow);
            return String.isBlank(objectName)
                ? 'Scope not exposed'
                : objectName;
        }

        return String.join(scopeParts, ', ');
    }

    private static Boolean isBroadRiskGrant(DelegatedGrantRecord grantRecord) {
        String combinedText =
            normalise(grantRecord == null ? null : grantRecord.grantLabel) +
            '|' +
            normalise(
                grantRecord == null ? null : grantRecord.grantObjectApiName
            ) +
            '|' +
            normalise(grantRecord == null ? null : grantRecord.grantScope);

        for (
            String keyword : new List<String>{
                'user',
                'profile',
                'permission',
                'role',
                'group',
                'login',
                'access',
                'modifyall',
                'viewall'
            }
        ) {
            if (combinedText.contains(keyword)) {
                return true;
            }
        }

        return false;
    }

    private static Boolean readBoolean(DiscoveryRow row, String fieldName) {
        try {
            Object value = row == null ? null : row.getValue(fieldName);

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

    private static String readString(DiscoveryRow row, String fieldName) {
        try {
            Object value = row == null || String.isBlank(fieldName)
                ? null
                : row.getValue(fieldName);
            return value == null ? null : String.valueOf(value);
        } catch (Exception ex) {
            return null;
        }
    }

    private static String buildGroupDetailKey(
        Id securityScanId,
        String metricKey,
        DelegatedGroupRecord groupRecord
    ) {
        return metricKey +
            ':' +
            buildDigest(
                    String.valueOf(securityScanId) +
                        '|' +
                        metricKey +
                        '|' +
                        String.valueOf(
                            groupRecord == null ? null : groupRecord.groupId
                        )
                )
                .left(40);
    }

    private static String buildMemberDetailKey(
        Id securityScanId,
        String metricKey,
        DelegatedMemberRecord memberRecord
    ) {
        return metricKey +
            ':' +
            buildDigest(
                    String.valueOf(securityScanId) +
                        '|' +
                        metricKey +
                        '|' +
                        String.valueOf(
                            memberRecord == null ? null : memberRecord.userId
                        ) +
                        '|' +
                        safeDisplayValue(
                            memberRecord == null
                                ? null
                                : memberRecord.groupName,
                            255,
                            'Delegated admin group'
                        )
                )
                .left(40);
    }

    private static String buildGrantDetailKey(
        Id securityScanId,
        String metricKey,
        DelegatedGrantRecord grantRecord
    ) {
        return metricKey +
            ':' +
            buildDigest(
                    String.valueOf(securityScanId) +
                        '|' +
                        metricKey +
                        '|' +
                        safeDisplayValue(
                            grantRecord == null ? null : grantRecord.groupName,
                            255,
                            'Delegated admin group'
                        ) +
                        '|' +
                        safeDisplayValue(
                            grantRecord == null ? null : grantRecord.grantLabel,
                            255,
                            'Delegated admin grant'
                        )
                )
                .left(40);
    }

    private static String buildGroupRiskDetailKey(
        Id securityScanId,
        GroupRiskSummary groupSummary
    ) {
        return RISK_METRIC_KEY +
            ':' +
            buildDigest(
                    String.valueOf(securityScanId) +
                        '|' +
                        RISK_METRIC_KEY +
                        '|' +
                        safeDisplayValue(
                            groupSummary == null
                                ? null
                                : groupSummary.groupName,
                            255,
                            'Delegated admin group'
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

    private static String buildGroupFindingKey(
        String ruleKey,
        GroupRiskSummary groupSummary
    ) {
        return ruleKey +
            ':' +
            buildGroupFingerprint(ruleKey, groupSummary).left(24);
    }

    private static String buildGroupFingerprint(
        String ruleKey,
        GroupRiskSummary groupSummary
    ) {
        return buildDigest(
            ruleKey +
                '|' +
                safeDisplayValue(
                    groupSummary == null ? null : groupSummary.groupName,
                    255,
                    'Delegated admin group'
                ) +
                '|' +
                safeJoin(
                    groupSummary == null ? null : groupSummary.grantLabels,
                    255,
                    'Delegated admin grant'
                )
        );
    }

    private static String buildMemberFindingKey(
        String ruleKey,
        DelegatedMemberRecord memberRecord
    ) {
        return ruleKey +
            ':' +
            buildMemberFingerprint(ruleKey, memberRecord).left(24);
    }

    private static String buildMemberFingerprint(
        String ruleKey,
        DelegatedMemberRecord memberRecord
    ) {
        return buildDigest(
            ruleKey +
                '|' +
                String.valueOf(
                    memberRecord == null ? null : memberRecord.userId
                ) +
                '|' +
                safeDisplayValue(
                    memberRecord == null ? null : memberRecord.username,
                    255,
                    'Unknown username'
                ) +
                '|' +
                safeDisplayValue(
                    memberRecord == null ? null : memberRecord.groupName,
                    255,
                    'Delegated admin group'
                )
        );
    }

    private static String buildDigest(String source) {
        return EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(String.valueOf(source))
            )
        );
    }

    private static String safeJoin(
        Set<String> values,
        Integer maxLength,
        String fallbackValue
    ) {
        if (values == null || values.isEmpty()) {
            return fallbackValue;
        }

        List<String> joinedValues = new List<String>();

        for (String value : values) {
            if (!String.isBlank(value)) {
                joinedValues.add(value.trim());
            }
        }

        if (joinedValues.isEmpty()) {
            return fallbackValue;
        }

        joinedValues.sort();
        return safeDetailText(String.join(joinedValues, ', '), maxLength);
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

    private static String normalise(String value) {
        return String.isBlank(value) ? '' : value.trim().toLowerCase();
    }

    @TestVisible
    private static String describeGrantHelpersForTest() {
        DiscoveryRow syntheticGrant = new DiscoveryRow();
        syntheticGrant.values.put('Name', 'User Admin Grant');
        syntheticGrant.values.put('Type', 'User Access');

        DelegatedGrantRecord record = new DelegatedGrantRecord();
        record.groupName = 'Synthetic Group';
        record.grantLabel = buildGrantLabel(syntheticGrant);
        record.grantObjectApiName = buildGrantObjectName(syntheticGrant);
        record.grantScope = buildGrantScope(
            syntheticGrant,
            new Set<String>{ 'Name', 'Type', 'CanCreate' },
            new List<String>{ 'CanCreate' }
        );
        record.broadRisk = isBroadRiskGrant(record);

        return String.join(
            new List<String>{
                record.grantLabel,
                record.grantObjectApiName,
                record.grantScope,
                String.valueOf(record.broadRisk)
            },
            '|'
        );
    }
}
