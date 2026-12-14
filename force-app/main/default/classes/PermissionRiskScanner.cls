public inherited sharing class PermissionRiskScanner {
    private static final String SECTION = 'Permission Sets';
    private static final String PERMISSION_SET_COUNT_METRIC_KEY = 'permission_risk.high_risk_permission_set_count';
    private static final String ASSIGNMENT_COUNT_METRIC_KEY = 'permission_risk.high_risk_assignment_count';
    private static final String PROFILE_GRANT_COUNT_METRIC_KEY = 'permission_risk.high_risk_profile_grant_count';
    private static final String PERMISSION_SET_ASSIGNMENT_COUNT_METRIC_KEY = 'permission_risk.high_risk_permission_set_assignment_count';
    private static final String PERMISSION_SET_GROUP_ASSIGNMENT_COUNT_METRIC_KEY = 'permission_risk.high_risk_permission_set_group_assignment_count';
    private static final String PERMISSION_SET_GROUP_VISIBILITY_GAP_METRIC_KEY = 'permission_risk.permission_set_group_visibility_gap_count';
    private static final String PERMISSION_SET_SOURCE_COVERAGE_GAP_METRIC_KEY = 'permission_risk.permission_set_source_coverage_gap';
    private static final String PROFILE_SOURCE_COVERAGE_GAP_METRIC_KEY = 'permission_risk.profile_source_coverage_gap';
    private static final String PERMISSION_SET_RULE_KEY = 'permission_risk.high_risk_permission_set';
    private static final String ASSIGNMENT_RULE_KEY = 'permission.high_risk_assignment';
    private static final String PERMISSION_SET_GROUP_VISIBILITY_RULE_KEY = 'permission_risk.permission_set_group_source_visibility_limited';
    private static final String PERMISSION_SET_SOURCE_COVERAGE_RULE_KEY = 'permission_risk.permission_set_source_coverage_limited';
    private static final String PROFILE_SOURCE_COVERAGE_RULE_KEY = 'permission_risk.profile_source_coverage_limited';
    private static final String UNRESOLVED_PERMISSION_SET_GROUP_NAME = 'Permission Set Group not resolved';
    private static final String REASON_CODE_PERMISSION_FIELDS_NOT_DISCOVERABLE = 'permission_fields_not_discoverable';
    private static final String REASON_CODE_SOURCE_QUERY_UNAVAILABLE = 'source_query_unavailable';
    private static final String REASON_CODE_SOURCE_VISIBILITY_LIMITED = 'source_visibility_limited';
    private static final String REASON_CODE_GROUP_COMPONENT_UNAVAILABLE = 'permission_set_group_component_unavailable';
    private static final String REASON_CODE_GROUP_COMPONENT_QUERY_UNAVAILABLE = 'permission_set_group_component_query_unavailable';
    private static final String REASON_CODE_GROUP_COMPONENT_UNRESOLVED = 'permission_set_group_component_unresolved';
    private static final String REASON_CODE_GROUP_NAME_UNAVAILABLE = 'permission_set_group_name_unavailable';
    private static final String REASON_CODE_ASSIGNMENT_QUERY_UNAVAILABLE = 'permission_set_assignment_query_unavailable';
    private static final String REASON_CODE_GROUP_ASSIGNMENT_QUERY_UNAVAILABLE = 'permission_set_group_assignment_query_unavailable';
    private static final String REASON_CODE_GROUP_ASSIGNMENT_LINK_UNAVAILABLE = 'permission_set_group_assignment_link_unavailable';
    private static final String PERMISSION_SET_FIELDS_NOT_DISCOVERABLE = 'Permission Set permission fields were not visible safely, so high-risk Permission Set and assignment coverage remained limited for this scan.';
    private static final String PROFILE_FIELDS_NOT_DISCOVERABLE = 'Profile permission fields were not visible safely, so high-risk Profile grant coverage remained limited for this scan.';
    private static final String PERMISSION_SET_QUERY_UNAVAILABLE = 'Permission Sets could not be queried safely, so high-risk Permission Set and assignment coverage remained limited for this scan.';
    private static final String PROFILE_QUERY_UNAVAILABLE = 'Profiles could not be queried safely, so high-risk Profile grant coverage remained limited for this scan.';
    private static final String GROUP_COMPONENT_UNAVAILABLE = 'PermissionSetGroupComponent was not available safely, so risky Permission Set Group component visibility remained limited for this scan.';
    private static final String GROUP_COMPONENT_QUERY_UNAVAILABLE = 'PermissionSetGroupComponent could not be queried safely, so risky Permission Set Group component visibility remained limited for this scan.';
    private static final String GROUP_NAME_QUERY_UNAVAILABLE = 'Permission Set Group names could not be queried safely. Observed group IDs remained available to supported attribution paths, but group labels remained unresolved for this scan.';
    private static final String GROUP_NAME_COVERAGE_INCOMPLETE = 'Permission Set Group names were unavailable for one or more observed group IDs. ID-based evidence remained available to supported attribution paths, and unresolved labels were not inferred.';
    private static final String ASSIGNMENT_QUERY_UNAVAILABLE = 'Permission Set assignments could not be fully inspected for Permission Set Group attribution in this runtime path.';
    private static final String GROUP_ASSIGNMENT_QUERY_UNAVAILABLE = 'PermissionSetGroupAssignment was not queryable safely, so direct group-assignment attribution remains limited for this scan.';
    private static final String GROUP_ASSIGNMENT_LINK_UNAVAILABLE = 'Risky Permission Set Group components were visible, but the current runtime objects did not expose a safe assignee-to-group link through PermissionSetAssignment.PermissionSetGroupId or PermissionSetGroupAssignment.';
    private static final String GROUP_COMPONENT_UNRESOLVED = 'Permission Set Group assignments were visible, but the scanner could not safely resolve the risky group components for the assigned group.';
    private static final Integer MAX_DETAIL_ROWS = 1000;
    private static final Integer MAX_FINDINGS = 200;

    @TestVisible
    private static PermissionRiskSnapshot testSnapshot;
    @TestVisible
    private static DiscoveryGateway discoveryGateway = new DiscoveryGateway();

    public class PermissionRiskScannerException extends Exception {
    }

    public class PermissionSetRisk {
        public Id permissionSetId;
        public String permissionSetName;
        public String permissionSetDeveloperName;
        public Set<String> highRiskPermissions = new Set<String>();
    }

    public class PermissionGrantRisk {
        public Id userId;
        public String name;
        public String username;
        public Boolean isActive;
        public String userType;
        public String profileName;
        public Datetime lastLoginDate;
        public String permissionSource;
        public Id permissionSetId;
        public String permissionSetName;
        public String permissionSetDeveloperName;
        public Id permissionSetGroupId;
        public String permissionSetGroupName;
        public Set<String> highRiskPermissions = new Set<String>();
    }

    public class PermissionRiskSnapshot {
        public List<PermissionSetRisk> permissionSetRisks = new List<PermissionSetRisk>();
        public List<PermissionGrantRisk> permissionGrantRisks = new List<PermissionGrantRisk>();
        public Boolean permissionSetSourceCoverageLimited = false;
        public String permissionSetSourceCoverageReason;
        public Boolean profileSourceCoverageLimited = false;
        public String profileSourceCoverageReason;
        public Boolean permissionSetGroupVisibilityLimited = false;
        public String permissionSetGroupVisibilityReason;
    }

    private class PermissionRiskSummary {
        public Integer permissionSetCount = 0;
        public Integer assignmentCount = 0;
        public Integer profileGrantCount = 0;
        public Integer permissionSetAssignmentCount = 0;
        public Integer permissionSetGroupAssignmentCount = 0;
        public Integer permissionSetGroupVisibilityGapCount = 0;
        public String permissionSetSeverity = 'None';
        public String assignmentSeverity = 'None';
        public String profileGrantSeverity = 'None';
        public String permissionSetAssignmentSeverity = 'None';
        public String permissionSetGroupAssignmentSeverity = 'None';
        public String permissionSetGroupVisibilityGapSeverity = 'None';
    }

    private class PermissionDescriptor {
        public String permissionName;
        public String fieldApiName;
        public String severity;
        public Integer riskScore;

        PermissionDescriptor(
            String permissionName,
            String fieldApiName,
            String severity,
            Integer riskScore
        ) {
            this.permissionName = permissionName;
            this.fieldApiName = fieldApiName;
            this.severity = severity;
            this.riskScore = riskScore;
        }
    }

    @TestVisible
    private class PermissionSetGroupSupport {
        public Map<Id, Set<Id>> riskyPermissionSetIdsByGroupId = new Map<Id, Set<Id>>();
        public Map<Id, String> groupNamesById = new Map<Id, String>();
        public Boolean permissionSetGroupObjectAvailable = false;
        public Boolean permissionSetAssignmentGroupFieldAvailable = false;
        public Boolean permissionSetGroupAssignmentObjectAvailable = false;
        public Boolean permissionSetGroupComponentAvailable = false;
        public Boolean permissionSetGroupComponentQueryFailed = false;
        public Boolean permissionSetGroupNameQueryFailed = false;
        public Boolean permissionSetGroupNameCoverageIncomplete = false;
    }

    @TestVisible
    private class DiscoveryRow {
        @TestVisible
        Map<String, Object> values = new Map<String, Object>();
        @TestVisible
        Set<String> unreadableFields = new Set<String>();

        private Object getValue(String fieldName) {
            if (unreadableFields.contains(fieldName)) {
                throw new PermissionRiskScannerException(
                    'Discovery field was not readable.'
                );
            }

            return values.get(fieldName);
        }
    }

    @TestVisible
    private with sharing virtual class DiscoveryGateway {
        protected virtual Set<String> getFieldNames(String objectApiName) {
            Set<String> fieldNames = new Set<String>();
            for (
                Schema.SObjectField fieldToken : getFieldMap(objectApiName)
                    .values()
            ) {
                String fieldName = normalise(
                    fieldToken.getDescribe().getName()
                );
                if (!String.isBlank(fieldName)) {
                    fieldNames.add(fieldName);
                }
            }
            return fieldNames;
        }

        protected virtual Boolean isObjectAvailable(String objectApiName) {
            return Schema.getGlobalDescribe().containsKey(objectApiName);
        }

        protected virtual List<User> queryUsers() {
            return [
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
        }

        protected virtual List<DiscoveryRow> queryRows(
            String sourceName,
            String queryText,
            Map<String, Object> bindValues
        ) {
            List<SObject> sourceRows = Database.queryWithBinds(
                queryText,
                bindValues,
                AccessLevel.USER_MODE
            );
            List<DiscoveryRow> rows = new List<DiscoveryRow>();

            for (SObject sourceRow : sourceRows) {
                DiscoveryRow row = new DiscoveryRow();
                Map<String, Object> populatedFields = sourceRow.getPopulatedFieldsAsMap();

                for (String fieldName : populatedFields.keySet()) {
                    row.values.put(fieldName, populatedFields.get(fieldName));
                }

                rows.add(row);
            }

            return rows;
        }
    }

    public static void scan(Id securityScanId) {
        if (securityScanId == null) {
            throw new PermissionRiskScannerException(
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
        PermissionRiskSnapshot snapshot = getSnapshot();
        PermissionRiskSummary summary = buildSummary(snapshot);
        Integer metricsInserted = insertMetrics(
            securityScanId,
            scanDate,
            snapshot,
            summary
        );
        Integer detailRowsInserted = insertDetailRows(securityScanId, snapshot);
        Integer findingsInserted = insertFindings(
            securityScanId,
            scanDate,
            snapshot
        );

        SecurityObservatoryLogger.info(
            'PermissionRiskScanner',
            securityScanId,
            scanRecord.CorrelationId__c,
            'Permission risk scanner completed. PermissionSets=' +
                snapshot.permissionSetRisks.size() +
                '; GrantRecords=' +
                snapshot.permissionGrantRisks.size() +
                '; MetricsInserted=' +
                metricsInserted +
                '; DetailRowsInserted=' +
                detailRowsInserted +
                '; FindingsInserted=' +
                findingsInserted
        );
    }

    private static PermissionRiskSnapshot getSnapshot() {
        if (Test.isRunningTest() && testSnapshot != null) {
            return ensureSnapshot(testSnapshot);
        }

        PermissionRiskSnapshot snapshot = new PermissionRiskSnapshot();
        Map<Id, PermissionSetRisk> riskyPermissionSetsById = getRiskyPermissionSets(
            snapshot
        );
        snapshot.permissionSetRisks.addAll(riskyPermissionSetsById.values());

        List<User> users = discoveryGateway.queryUsers();

        if (users.isEmpty()) {
            return snapshot;
        }

        snapshot.permissionGrantRisks.addAll(
            getProfileGrantRisks(users, snapshot)
        );

        if (riskyPermissionSetsById.isEmpty()) {
            return snapshot;
        }

        PermissionRiskSnapshot assignmentSnapshot = getAssignmentGrantRisks(
            users,
            riskyPermissionSetsById
        );
        snapshot.permissionGrantRisks.addAll(
            assignmentSnapshot.permissionGrantRisks
        );

        if (assignmentSnapshot.permissionSetGroupVisibilityLimited == true) {
            snapshot.permissionSetGroupVisibilityLimited = true;
            snapshot.permissionSetGroupVisibilityReason = assignmentSnapshot.permissionSetGroupVisibilityReason;
        }

        return snapshot;
    }

    private static PermissionRiskSnapshot ensureSnapshot(
        PermissionRiskSnapshot snapshot
    ) {
        PermissionRiskSnapshot safeSnapshot = snapshot == null
            ? new PermissionRiskSnapshot()
            : snapshot;

        if (safeSnapshot.permissionSetRisks == null) {
            safeSnapshot.permissionSetRisks = new List<PermissionSetRisk>();
        }

        if (safeSnapshot.permissionGrantRisks == null) {
            safeSnapshot.permissionGrantRisks = new List<PermissionGrantRisk>();
        }

        if (safeSnapshot.permissionSetSourceCoverageLimited == null) {
            safeSnapshot.permissionSetSourceCoverageLimited = false;
        }

        if (safeSnapshot.profileSourceCoverageLimited == null) {
            safeSnapshot.profileSourceCoverageLimited = false;
        }

        if (safeSnapshot.permissionSetGroupVisibilityLimited == null) {
            safeSnapshot.permissionSetGroupVisibilityLimited = false;
        }

        return safeSnapshot;
    }

    private static Map<Id, PermissionSetRisk> getRiskyPermissionSets(
        PermissionRiskSnapshot snapshot
    ) {
        List<PermissionDescriptor> descriptors = getAvailablePermissionDescriptors(
            'PermissionSet'
        );

        if (descriptors.isEmpty()) {
            recordPermissionSetSourceCoverageBlocker(
                snapshot,
                PERMISSION_SET_FIELDS_NOT_DISCOVERABLE
            );
            return new Map<Id, PermissionSetRisk>();
        }

        Set<String> fieldNames = discoveryGateway.getFieldNames(
            'PermissionSet'
        );
        List<String> selectedFields = new List<String>{ 'Id', 'Name', 'Label' };

        for (PermissionDescriptor descriptor : descriptors) {
            if (!selectedFields.contains(descriptor.fieldApiName)) {
                selectedFields.add(descriptor.fieldApiName);
            }
        }

        String queryText =
            'SELECT ' +
            String.join(selectedFields, ', ') +
            ' FROM PermissionSet';

        if (hasField(fieldNames, 'IsOwnedByProfile')) {
            queryText += ' WHERE IsOwnedByProfile = false';
        }

        queryText += ' LIMIT 50000';

        Map<Id, PermissionSetRisk> riskyPermissionSetsById = new Map<Id, PermissionSetRisk>();

        try {
            for (
                DiscoveryRow permissionSetRow : discoveryGateway.queryRows(
                    'PermissionSet',
                    queryText,
                    new Map<String, Object>()
                )
            ) {
                PermissionSetRisk risk = new PermissionSetRisk();
                risk.permissionSetId = readId(permissionSetRow, 'Id');
                risk.permissionSetDeveloperName = safePermissionSetDeveloperName(
                    readString(permissionSetRow, 'Name')
                );
                risk.permissionSetName = getPermissionSetDisplayName(
                    permissionSetRow
                );

                for (PermissionDescriptor descriptor : descriptors) {
                    if (
                        readBoolean(
                            permissionSetRow,
                            descriptor.fieldApiName
                        ) == true
                    ) {
                        risk.highRiskPermissions.add(descriptor.permissionName);
                    }
                }

                if (!risk.highRiskPermissions.isEmpty()) {
                    riskyPermissionSetsById.put(risk.permissionSetId, risk);
                }
            }
        } catch (Exception ex) {
            recordPermissionSetSourceCoverageBlocker(
                snapshot,
                PERMISSION_SET_QUERY_UNAVAILABLE
            );
            return new Map<Id, PermissionSetRisk>();
        }

        return riskyPermissionSetsById;
    }

    private static List<PermissionGrantRisk> getProfileGrantRisks(
        List<User> users,
        PermissionRiskSnapshot snapshot
    ) {
        if (users == null || users.isEmpty()) {
            return new List<PermissionGrantRisk>();
        }

        List<PermissionDescriptor> descriptors = getAvailablePermissionDescriptors(
            'Profile'
        );

        if (descriptors.isEmpty()) {
            recordProfileSourceCoverageBlocker(
                snapshot,
                PROFILE_FIELDS_NOT_DISCOVERABLE
            );
            return new List<PermissionGrantRisk>();
        }

        Set<Id> profileIds = new Set<Id>();

        for (User userRecord : users) {
            if (userRecord.ProfileId != null) {
                profileIds.add(userRecord.ProfileId);
            }
        }

        if (profileIds.isEmpty()) {
            return new List<PermissionGrantRisk>();
        }

        List<String> selectedFields = new List<String>{ 'Id', 'Name' };

        for (PermissionDescriptor descriptor : descriptors) {
            if (!selectedFields.contains(descriptor.fieldApiName)) {
                selectedFields.add(descriptor.fieldApiName);
            }
        }

        String queryText =
            'SELECT ' +
            String.join(selectedFields, ', ') +
            ' FROM Profile WHERE Id IN :profileIds';
        Map<Id, DiscoveryRow> profilesById = new Map<Id, DiscoveryRow>();

        try {
            for (
                DiscoveryRow profileRow : discoveryGateway.queryRows(
                    'Profile',
                    queryText,
                    new Map<String, Object>{ 'profileIds' => profileIds }
                )
            ) {
                profilesById.put(readId(profileRow, 'Id'), profileRow);
            }
        } catch (Exception ex) {
            recordProfileSourceCoverageBlocker(
                snapshot,
                PROFILE_QUERY_UNAVAILABLE
            );
            return new List<PermissionGrantRisk>();
        }

        List<PermissionGrantRisk> risks = new List<PermissionGrantRisk>();

        for (User userRecord : users) {
            DiscoveryRow profileRow = profilesById.get(userRecord.ProfileId);

            if (profileRow == null) {
                continue;
            }

            PermissionGrantRisk risk = buildGrantRisk(
                userRecord,
                'Profile',
                null,
                null,
                null
            );

            for (PermissionDescriptor descriptor : descriptors) {
                if (readBoolean(profileRow, descriptor.fieldApiName) == true) {
                    risk.highRiskPermissions.add(descriptor.permissionName);
                }
            }

            if (!risk.highRiskPermissions.isEmpty()) {
                risks.add(risk);
            }
        }

        return risks;
    }

    private static PermissionRiskSnapshot getAssignmentGrantRisks(
        List<User> users,
        Map<Id, PermissionSetRisk> riskyPermissionSetsById
    ) {
        PermissionRiskSnapshot snapshot = new PermissionRiskSnapshot();

        if (
            users == null ||
            users.isEmpty() ||
            riskyPermissionSetsById == null ||
            riskyPermissionSetsById.isEmpty()
        ) {
            return snapshot;
        }

        Map<Id, User> usersById = new Map<Id, User>(users);
        Set<Id> userIds = usersById.keySet();
        Set<Id> riskyPermissionSetIds = riskyPermissionSetsById.keySet();
        PermissionSetGroupSupport groupSupport = buildPermissionSetGroupSupport(
            riskyPermissionSetIds
        );
        recordPermissionSetGroupSupportBlocker(snapshot, groupSupport);
        Map<String, PermissionGrantRisk> grantRisksByKey = new Map<String, PermissionGrantRisk>();
        Set<Id> riskyGroupIds = new Set<Id>(
            groupSupport.riskyPermissionSetIdsByGroupId.keySet()
        );
        List<String> selectedFields = new List<String>{
            'AssigneeId',
            'PermissionSetId'
        };

        if (groupSupport.permissionSetAssignmentGroupFieldAvailable) {
            selectedFields.add('PermissionSetGroupId');
        }

        String assignmentQuery =
            'SELECT ' +
            String.join(selectedFields, ', ') +
            ' FROM PermissionSetAssignment WHERE AssigneeId IN :userIds';

        if (
            groupSupport.permissionSetAssignmentGroupFieldAvailable &&
            !riskyGroupIds.isEmpty()
        ) {
            assignmentQuery += ' AND (PermissionSetId IN :riskyPermissionSetIds OR PermissionSetGroupId IN :riskyGroupIds)';
        } else {
            assignmentQuery += ' AND PermissionSetId IN :riskyPermissionSetIds';
        }

        assignmentQuery += ' LIMIT 50000';

        try {
            for (
                DiscoveryRow assignmentRow : discoveryGateway.queryRows(
                    'PermissionSetAssignment',
                    assignmentQuery,
                    new Map<String, Object>{
                        'userIds' => userIds,
                        'riskyPermissionSetIds' => riskyPermissionSetIds,
                        'riskyGroupIds' => riskyGroupIds
                    }
                )
            ) {
                User userRecord = usersById.get(
                    readId(assignmentRow, 'AssigneeId')
                );
                Id permissionSetId = readId(assignmentRow, 'PermissionSetId');
                Id permissionSetGroupId = groupSupport.permissionSetAssignmentGroupFieldAvailable
                    ? readId(assignmentRow, 'PermissionSetGroupId')
                    : null;
                Boolean handled = false;

                if (
                    userRecord == null ||
                    (permissionSetId == null &&
                    permissionSetGroupId == null)
                ) {
                    continue;
                }

                if (
                    permissionSetGroupId != null &&
                    groupSupport.riskyPermissionSetIdsByGroupId.containsKey(
                        permissionSetGroupId
                    )
                ) {
                    for (
                        Id groupedPermissionSetId : groupSupport
                            .riskyPermissionSetIdsByGroupId.get(
                                permissionSetGroupId
                            )
                    ) {
                        PermissionSetRisk permissionSetRisk = riskyPermissionSetsById.get(
                            groupedPermissionSetId
                        );

                        if (permissionSetRisk == null) {
                            continue;
                        }

                        addAssignmentGrantRisk(
                            grantRisksByKey,
                            userRecord,
                            permissionSetRisk,
                            'Permission Set Group',
                            permissionSetGroupId,
                            groupSupport.groupNamesById.get(
                                permissionSetGroupId
                            )
                        );
                        handled = true;
                    }
                }

                if (
                    !handled &&
                    permissionSetGroupId != null &&
                    permissionSetId != null &&
                    riskyPermissionSetsById.containsKey(permissionSetId)
                ) {
                    addAssignmentGrantRisk(
                        grantRisksByKey,
                        userRecord,
                        riskyPermissionSetsById.get(permissionSetId),
                        'Permission Set Group',
                        permissionSetGroupId,
                        groupSupport.groupNamesById.get(permissionSetGroupId)
                    );
                    handled = true;
                }

                if (
                    !handled &&
                    permissionSetId != null &&
                    riskyPermissionSetsById.containsKey(permissionSetId)
                ) {
                    addAssignmentGrantRisk(
                        grantRisksByKey,
                        userRecord,
                        riskyPermissionSetsById.get(permissionSetId),
                        'Permission Set',
                        null,
                        null
                    );
                    handled = true;
                }

                if (!handled && permissionSetGroupId != null) {
                    recordPermissionSetGroupBlocker(
                        snapshot,
                        GROUP_COMPONENT_UNRESOLVED
                    );
                }
            }
        } catch (Exception ex) {
            recordPermissionSetGroupBlocker(
                snapshot,
                ASSIGNMENT_QUERY_UNAVAILABLE
            );
        }

        if (
            groupSupport.permissionSetGroupAssignmentObjectAvailable &&
            !riskyGroupIds.isEmpty()
        ) {
            String groupAssignmentQuery =
                'SELECT AssigneeId, PermissionSetGroupId ' +
                'FROM PermissionSetGroupAssignment ' +
                'WHERE AssigneeId IN :userIds ' +
                'AND PermissionSetGroupId IN :riskyGroupIds ' +
                'LIMIT 50000';

            try {
                for (
                    DiscoveryRow groupAssignmentRow : discoveryGateway.queryRows(
                        'PermissionSetGroupAssignment',
                        groupAssignmentQuery,
                        new Map<String, Object>{
                            'userIds' => userIds,
                            'riskyGroupIds' => riskyGroupIds
                        }
                    )
                ) {
                    User userRecord = usersById.get(
                        readId(groupAssignmentRow, 'AssigneeId')
                    );
                    Id permissionSetGroupId = readId(
                        groupAssignmentRow,
                        'PermissionSetGroupId'
                    );

                    if (
                        userRecord == null ||
                        permissionSetGroupId == null ||
                        !groupSupport.riskyPermissionSetIdsByGroupId.containsKey(
                            permissionSetGroupId
                        )
                    ) {
                        continue;
                    }

                    for (
                        Id groupedPermissionSetId : groupSupport
                            .riskyPermissionSetIdsByGroupId.get(
                                permissionSetGroupId
                            )
                    ) {
                        PermissionSetRisk permissionSetRisk = riskyPermissionSetsById.get(
                            groupedPermissionSetId
                        );

                        if (permissionSetRisk == null) {
                            continue;
                        }

                        addAssignmentGrantRisk(
                            grantRisksByKey,
                            userRecord,
                            permissionSetRisk,
                            'Permission Set Group',
                            permissionSetGroupId,
                            groupSupport.groupNamesById.get(
                                permissionSetGroupId
                            )
                        );
                    }
                }
            } catch (Exception ex) {
                recordPermissionSetGroupBlocker(
                    snapshot,
                    GROUP_ASSIGNMENT_QUERY_UNAVAILABLE
                );
            }
        }

        if (
            !groupSupport.permissionSetAssignmentGroupFieldAvailable &&
            !groupSupport.permissionSetGroupAssignmentObjectAvailable &&
            !riskyGroupIds.isEmpty()
        ) {
            recordPermissionSetGroupBlocker(
                snapshot,
                GROUP_ASSIGNMENT_LINK_UNAVAILABLE
            );
        }

        snapshot.permissionGrantRisks.addAll(grantRisksByKey.values());
        return snapshot;
    }

    private static PermissionSetGroupSupport buildPermissionSetGroupSupport(
        Set<Id> riskyPermissionSetIds
    ) {
        PermissionSetGroupSupport support = new PermissionSetGroupSupport();

        if (riskyPermissionSetIds == null || riskyPermissionSetIds.isEmpty()) {
            return support;
        }

        support.permissionSetGroupObjectAvailable = discoveryGateway.isObjectAvailable(
            'PermissionSetGroup'
        );
        Set<String> permissionSetAssignmentFieldNames = discoveryGateway.getFieldNames(
            'PermissionSetAssignment'
        );
        support.permissionSetAssignmentGroupFieldAvailable = hasField(
            permissionSetAssignmentFieldNames,
            'PermissionSetGroupId'
        );
        support.permissionSetGroupAssignmentObjectAvailable = discoveryGateway.isObjectAvailable(
            'PermissionSetGroupAssignment'
        );

        Set<String> componentFieldNames = discoveryGateway.getFieldNames(
            'PermissionSetGroupComponent'
        );
        support.permissionSetGroupComponentAvailable =
            !componentFieldNames.isEmpty() &&
            hasField(componentFieldNames, 'PermissionSetId') &&
            hasField(componentFieldNames, 'PermissionSetGroupId');

        if (!support.permissionSetGroupComponentAvailable) {
            return support;
        }

        try {
            for (
                DiscoveryRow componentRow : discoveryGateway.queryRows(
                    'PermissionSetGroupComponent',
                    'SELECT PermissionSetId, PermissionSetGroupId ' +
                        'FROM PermissionSetGroupComponent ' +
                        'WHERE PermissionSetId IN :riskyPermissionSetIds ' +
                        'LIMIT 50000',
                    new Map<String, Object>{
                        'riskyPermissionSetIds' => riskyPermissionSetIds
                    }
                )
            ) {
                Id permissionSetGroupId = readId(
                    componentRow,
                    'PermissionSetGroupId'
                );
                Id permissionSetId = readId(componentRow, 'PermissionSetId');

                if (permissionSetGroupId == null || permissionSetId == null) {
                    continue;
                }

                if (
                    !support.riskyPermissionSetIdsByGroupId.containsKey(
                        permissionSetGroupId
                    )
                ) {
                    support.riskyPermissionSetIdsByGroupId.put(
                        permissionSetGroupId,
                        new Set<Id>()
                    );
                }

                support.riskyPermissionSetIdsByGroupId
                    .get(permissionSetGroupId)
                    .add(permissionSetId);
            }
        } catch (Exception ex) {
            support.permissionSetGroupComponentQueryFailed = true;
            support.riskyPermissionSetIdsByGroupId.clear();
            return support;
        }

        if (!support.riskyPermissionSetIdsByGroupId.isEmpty()) {
            populatePermissionSetGroupNames(support);
        }

        return support;
    }

    private static void populatePermissionSetGroupNames(
        PermissionSetGroupSupport support
    ) {
        Set<String> fieldNames = discoveryGateway.getFieldNames(
            'PermissionSetGroup'
        );

        if (
            support == null || support.riskyPermissionSetIdsByGroupId.isEmpty()
        ) {
            return;
        }

        if (fieldNames.isEmpty()) {
            support.permissionSetGroupNameCoverageIncomplete = true;
            return;
        }

        List<String> selectedFields = getPermissionSetGroupSelectedFields(
            fieldNames
        );

        if (selectedFields.size() == 1) {
            support.permissionSetGroupNameCoverageIncomplete = true;
            return;
        }

        Set<Id> permissionSetGroupIds = new Set<Id>(
            support.riskyPermissionSetIdsByGroupId.keySet()
        );

        try {
            for (
                DiscoveryRow groupRow : discoveryGateway.queryRows(
                    'PermissionSetGroup',
                    'SELECT ' +
                        String.join(selectedFields, ', ') +
                        ' FROM PermissionSetGroup WHERE Id IN :permissionSetGroupIds LIMIT 50000',
                    new Map<String, Object>{
                        'permissionSetGroupIds' => permissionSetGroupIds
                    }
                )
            ) {
                Id groupId = readId(groupRow, 'Id');
                String groupName = getPermissionSetGroupDisplayName(groupRow);

                if (
                    groupId == null ||
                    groupName == UNRESOLVED_PERMISSION_SET_GROUP_NAME
                ) {
                    support.permissionSetGroupNameCoverageIncomplete = true;
                    continue;
                }

                support.groupNamesById.put(groupId, groupName);
            }

            if (support.groupNamesById.size() < permissionSetGroupIds.size()) {
                support.permissionSetGroupNameCoverageIncomplete = true;
            }
        } catch (Exception ex) {
            support.groupNamesById.clear();
            support.permissionSetGroupNameQueryFailed = true;
        }
    }

    private static void addAssignmentGrantRisk(
        Map<String, PermissionGrantRisk> grantRisksByKey,
        User userRecord,
        PermissionSetRisk permissionSetRisk,
        String permissionSource,
        Id permissionSetGroupId,
        String permissionSetGroupName
    ) {
        String grantKey =
            String.valueOf(userRecord.Id) +
            '|' +
            permissionSource +
            '|' +
            String.valueOf(
                permissionSetRisk == null
                    ? null
                    : permissionSetRisk.permissionSetId
            ) +
            '|' +
            String.valueOf(permissionSetGroupId);
        PermissionGrantRisk risk = grantRisksByKey.get(grantKey);

        if (risk == null) {
            risk = buildGrantRisk(
                userRecord,
                permissionSource,
                permissionSetRisk,
                permissionSetGroupId,
                permissionSetGroupName
            );
            grantRisksByKey.put(grantKey, risk);
        }

        if (
            permissionSetRisk != null &&
            permissionSetRisk.highRiskPermissions != null
        ) {
            risk.highRiskPermissions.addAll(
                permissionSetRisk.highRiskPermissions
            );
        }
    }

    private static PermissionGrantRisk buildGrantRisk(
        User userRecord,
        String permissionSource,
        PermissionSetRisk permissionSetRisk,
        Id permissionSetGroupId,
        String permissionSetGroupName
    ) {
        PermissionGrantRisk risk = new PermissionGrantRisk();
        risk.userId = userRecord.Id;
        risk.name = userRecord.Name;
        risk.username = userRecord.Username;
        risk.isActive = userRecord.IsActive;
        risk.userType = userRecord.UserType;
        risk.profileName = userRecord.Profile == null
            ? null
            : userRecord.Profile.Name;
        risk.lastLoginDate = userRecord.LastLoginDate;
        risk.permissionSource = permissionSource;
        risk.permissionSetId = permissionSetRisk == null
            ? null
            : permissionSetRisk.permissionSetId;
        risk.permissionSetName = permissionSetRisk == null
            ? null
            : permissionSetRisk.permissionSetName;
        risk.permissionSetDeveloperName = permissionSetRisk == null
            ? null
            : permissionSetRisk.permissionSetDeveloperName;
        risk.permissionSetGroupId = permissionSetGroupId;
        risk.permissionSetGroupName = safePermissionSetGroupName(
            permissionSetGroupName
        );
        return risk;
    }

    private static void recordPermissionSetSourceCoverageBlocker(
        PermissionRiskSnapshot snapshot,
        String reason
    ) {
        if (snapshot == null || String.isBlank(reason)) {
            return;
        }

        snapshot.permissionSetSourceCoverageLimited = true;

        if (String.isBlank(snapshot.permissionSetSourceCoverageReason)) {
            snapshot.permissionSetSourceCoverageReason = reason;
            return;
        }

        if (snapshot.permissionSetSourceCoverageReason.contains(reason)) {
            return;
        }

        snapshot.permissionSetSourceCoverageReason = safeDetailText(
            snapshot.permissionSetSourceCoverageReason + ' ' + reason,
            32000
        );
    }

    private static void recordProfileSourceCoverageBlocker(
        PermissionRiskSnapshot snapshot,
        String reason
    ) {
        if (snapshot == null || String.isBlank(reason)) {
            return;
        }

        snapshot.profileSourceCoverageLimited = true;

        if (String.isBlank(snapshot.profileSourceCoverageReason)) {
            snapshot.profileSourceCoverageReason = reason;
            return;
        }

        if (snapshot.profileSourceCoverageReason.contains(reason)) {
            return;
        }

        snapshot.profileSourceCoverageReason = safeDetailText(
            snapshot.profileSourceCoverageReason + ' ' + reason,
            32000
        );
    }

    private static void recordPermissionSetGroupSupportBlocker(
        PermissionRiskSnapshot snapshot,
        PermissionSetGroupSupport support
    ) {
        String blockerReason = getPermissionSetGroupSupportBlockerReason(
            support
        );

        if (!String.isBlank(blockerReason)) {
            recordPermissionSetGroupBlocker(snapshot, blockerReason);
        }
    }

    private static void recordPermissionSetGroupBlocker(
        PermissionRiskSnapshot snapshot,
        String reason
    ) {
        if (snapshot == null || String.isBlank(reason)) {
            return;
        }

        snapshot.permissionSetGroupVisibilityLimited = true;

        if (String.isBlank(snapshot.permissionSetGroupVisibilityReason)) {
            snapshot.permissionSetGroupVisibilityReason = reason;
            return;
        }

        if (snapshot.permissionSetGroupVisibilityReason.contains(reason)) {
            return;
        }

        snapshot.permissionSetGroupVisibilityReason = safeDetailText(
            snapshot.permissionSetGroupVisibilityReason + ' ' + reason,
            32000
        );
    }

    private static PermissionRiskSummary buildSummary(
        PermissionRiskSnapshot snapshot
    ) {
        PermissionRiskSnapshot safeSnapshot = ensureSnapshot(snapshot);
        PermissionRiskSummary summary = new PermissionRiskSummary();

        summary.permissionSetCount = safeSnapshot.permissionSetRisks.size();

        for (
            PermissionSetRisk permissionSetRisk : safeSnapshot.permissionSetRisks
        ) {
            summary.permissionSetSeverity = upgradeSeverity(
                summary.permissionSetSeverity,
                getPermissionSetSeverity(permissionSetRisk)
            );
        }

        for (
            PermissionGrantRisk grantRisk : safeSnapshot.permissionGrantRisks
        ) {
            String severity = getGrantSeverity(grantRisk);

            if (grantRisk.permissionSource == 'Profile') {
                summary.profileGrantCount++;
                summary.profileGrantSeverity = upgradeSeverity(
                    summary.profileGrantSeverity,
                    severity
                );
                continue;
            }

            if (grantRisk.permissionSource == 'Permission Set') {
                summary.permissionSetAssignmentCount++;
                summary.permissionSetAssignmentSeverity = upgradeSeverity(
                    summary.permissionSetAssignmentSeverity,
                    severity
                );
            } else if (grantRisk.permissionSource == 'Permission Set Group') {
                summary.permissionSetGroupAssignmentCount++;
                summary.permissionSetGroupAssignmentSeverity = upgradeSeverity(
                    summary.permissionSetGroupAssignmentSeverity,
                    severity
                );
            }

            if (
                grantRisk.permissionSource == 'Permission Set' ||
                grantRisk.permissionSource == 'Permission Set Group'
            ) {
                summary.assignmentCount++;
                summary.assignmentSeverity = upgradeSeverity(
                    summary.assignmentSeverity,
                    severity
                );
            }
        }

        if (safeSnapshot.permissionSetGroupVisibilityLimited == true) {
            summary.permissionSetGroupVisibilityGapCount = 1;
            summary.permissionSetGroupVisibilityGapSeverity = 'Medium';
        }

        if (summary.permissionSetCount == 0) {
            summary.permissionSetSeverity = 'None';
        }

        if (summary.assignmentCount == 0) {
            summary.assignmentSeverity = 'None';
        }

        if (summary.profileGrantCount == 0) {
            summary.profileGrantSeverity = 'None';
        }

        if (summary.permissionSetAssignmentCount == 0) {
            summary.permissionSetAssignmentSeverity = 'None';
        }

        if (summary.permissionSetGroupAssignmentCount == 0) {
            summary.permissionSetGroupAssignmentSeverity = 'None';
        }

        if (summary.permissionSetGroupVisibilityGapCount == 0) {
            summary.permissionSetGroupVisibilityGapSeverity = 'None';
        }

        return summary;
    }

    private static Integer insertMetrics(
        Id securityScanId,
        Date scanDate,
        PermissionRiskSnapshot snapshot,
        PermissionRiskSummary summary
    ) {
        PermissionRiskSnapshot safeSnapshot = ensureSnapshot(snapshot);
        List<Security_Metric__c> metrics = new List<Security_Metric__c>();

        if (
            shouldInsertObservedMetric(
                summary.permissionSetCount,
                safeSnapshot.permissionSetSourceCoverageLimited
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    PERMISSION_SET_COUNT_METRIC_KEY,
                    'High-Risk Permission Sets',
                    summary.permissionSetCount,
                    summary.permissionSetSeverity,
                    170
                )
            );
        }

        if (
            shouldInsertObservedMetric(
                summary.assignmentCount,
                safeSnapshot.permissionSetSourceCoverageLimited
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    ASSIGNMENT_COUNT_METRIC_KEY,
                    'High-Risk Permission Assignments',
                    summary.assignmentCount,
                    summary.assignmentSeverity,
                    171
                )
            );
        }

        if (
            shouldInsertObservedMetric(
                summary.profileGrantCount,
                safeSnapshot.profileSourceCoverageLimited
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    PROFILE_GRANT_COUNT_METRIC_KEY,
                    'High-Risk Profile Grants',
                    summary.profileGrantCount,
                    summary.profileGrantSeverity,
                    172
                )
            );
        }

        if (
            shouldInsertObservedMetric(
                summary.permissionSetAssignmentCount,
                safeSnapshot.permissionSetSourceCoverageLimited
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    PERMISSION_SET_ASSIGNMENT_COUNT_METRIC_KEY,
                    'High-Risk Permission Set Assignments',
                    summary.permissionSetAssignmentCount,
                    summary.permissionSetAssignmentSeverity,
                    173
                )
            );
        }

        if (
            shouldInsertObservedMetric(
                summary.permissionSetGroupAssignmentCount,
                safeSnapshot.permissionSetSourceCoverageLimited
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    PERMISSION_SET_GROUP_ASSIGNMENT_COUNT_METRIC_KEY,
                    'High-Risk Permission Set Group Assignments',
                    summary.permissionSetGroupAssignmentCount,
                    summary.permissionSetGroupAssignmentSeverity,
                    174
                )
            );
        }

        if (
            shouldInsertObservedMetric(
                summary.permissionSetGroupVisibilityGapCount,
                safeSnapshot.permissionSetSourceCoverageLimited
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    PERMISSION_SET_GROUP_VISIBILITY_GAP_METRIC_KEY,
                    'Permission Set Group Visibility Gaps',
                    summary.permissionSetGroupVisibilityGapCount,
                    summary.permissionSetGroupVisibilityGapSeverity,
                    175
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
        Boolean sourceCoverageLimited
    ) {
        return (count == null ? 0 : count) > 0 || sourceCoverageLimited != true;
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
        metric.Evidence__c = 'Permission risk summary generated from Permission Set, Profile, Permission Set Assignment, and where visible Permission Set Group metadata. No secrets, raw tokens, session identifiers, customer records, file contents, or raw IP values are stored.';
        metric.Recommendation__c = 'Review high-risk permissions manually and confirm that each grant remains justified under least-privilege governance.';
        return metric;
    }

    private static Integer insertDetailRows(
        Id securityScanId,
        PermissionRiskSnapshot snapshot
    ) {
        PermissionRiskSnapshot safeSnapshot = ensureSnapshot(snapshot);
        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();

        for (
            PermissionSetRisk permissionSetRisk : safeSnapshot.permissionSetRisks
        ) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            details.add(
                buildPermissionSetDetail(
                    securityScanId,
                    permissionSetRisk,
                    PERMISSION_SET_COUNT_METRIC_KEY,
                    'High Risk Permission Set'
                )
            );
        }

        for (
            PermissionGrantRisk grantRisk : safeSnapshot.permissionGrantRisks
        ) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            if (grantRisk.permissionSource == 'Profile') {
                details.add(
                    buildGrantDetail(
                        securityScanId,
                        grantRisk,
                        PROFILE_GRANT_COUNT_METRIC_KEY,
                        'High Risk Profile Grant'
                    )
                );
                continue;
            }

            details.add(
                buildGrantDetail(
                    securityScanId,
                    grantRisk,
                    ASSIGNMENT_COUNT_METRIC_KEY,
                    'High Risk Permission Assignment'
                )
            );

            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            if (grantRisk.permissionSource == 'Permission Set') {
                details.add(
                    buildGrantDetail(
                        securityScanId,
                        grantRisk,
                        PERMISSION_SET_ASSIGNMENT_COUNT_METRIC_KEY,
                        'High Risk Permission Set Assignment'
                    )
                );
            } else if (grantRisk.permissionSource == 'Permission Set Group') {
                details.add(
                    buildGrantDetail(
                        securityScanId,
                        grantRisk,
                        PERMISSION_SET_GROUP_ASSIGNMENT_COUNT_METRIC_KEY,
                        'High Risk Permission Set Group Assignment'
                    )
                );
            }
        }

        if (
            details.size() < MAX_DETAIL_ROWS &&
            safeSnapshot.permissionSetSourceCoverageLimited == true
        ) {
            details.add(
                buildPermissionSetSourceCoverageDetail(
                    securityScanId,
                    safeSnapshot.permissionSetSourceCoverageReason
                )
            );
        }

        if (
            details.size() < MAX_DETAIL_ROWS &&
            safeSnapshot.profileSourceCoverageLimited == true
        ) {
            details.add(
                buildProfileSourceCoverageDetail(
                    securityScanId,
                    safeSnapshot.profileSourceCoverageReason
                )
            );
        }

        if (
            details.size() < MAX_DETAIL_ROWS &&
            safeSnapshot.permissionSetGroupVisibilityLimited == true
        ) {
            details.add(
                buildPermissionSetGroupVisibilityDetail(
                    securityScanId,
                    safeSnapshot.permissionSetGroupVisibilityReason
                )
            );
        }

        details = deduplicateDetailRows(securityScanId, details);

        if (!details.isEmpty()) {
            sanitiseDetailRows(details);
            details = retainDetailsWithCoverageReservation(details);
            Integer failedRows = insertDetailRowsSafely(details);

            if (failedRows > 0) {
                SecurityObservatoryLogger.warning(
                    'PermissionRiskScanner',
                    securityScanId,
                    null,
                    'Permission risk detail rows had insert failures after sanitisation. FailedRows=' +
                    String.valueOf(failedRows)
                );
            }
        }

        return details.size();
    }

    private static List<Security_Scan_Detail__c> retainDetailsWithCoverageReservation(
        List<Security_Scan_Detail__c> details
    ) {
        if (!SecurityObservatoryExposurePolicy.isTopIssues()) {
            return SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
                details
            );
        }

        Integer retainedRowLimit = SecurityObservatoryExposurePolicy.getRetainedRowLimit(
            MAX_DETAIL_ROWS
        );
        List<Security_Scan_Detail__c> coverageDetails = new List<Security_Scan_Detail__c>();
        List<Security_Scan_Detail__c> evidenceDetails = new List<Security_Scan_Detail__c>();

        for (
            Security_Scan_Detail__c detail : details == null
                ? new List<Security_Scan_Detail__c>()
                : details
        ) {
            if (isSourceCoverageDetail(detail)) {
                coverageDetails.add(detail);
            } else {
                evidenceDetails.add(detail);
            }
        }

        List<Security_Scan_Detail__c> retainedDetails = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
            coverageDetails,
            retainedRowLimit
        );
        Integer remainingRowLimit = Math.max(
            0,
            retainedRowLimit - retainedDetails.size()
        );
        retainedDetails.addAll(
            SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
                evidenceDetails,
                remainingRowLimit
            )
        );
        return retainedDetails;
    }

    private static Boolean isSourceCoverageDetail(
        Security_Scan_Detail__c detail
    ) {
        return detail != null &&
            (detail.MetricKey__c ==
            PERMISSION_SET_SOURCE_COVERAGE_GAP_METRIC_KEY ||
            detail.MetricKey__c == PROFILE_SOURCE_COVERAGE_GAP_METRIC_KEY);
    }

    private static Security_Scan_Detail__c buildPermissionSetDetail(
        Id securityScanId,
        PermissionSetRisk permissionSetRisk,
        String metricKey,
        String detailType
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.OBSERVED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildPermissionSetDetailKey(
            securityScanId,
            metricKey,
            permissionSetRisk
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = metricKey;
        detail.FindingKey__c =
            PERMISSION_SET_RULE_KEY +
            ':' +
            buildPermissionSetFingerprint(permissionSetRisk).left(24);
        detail.DetailType__c = detailType;
        detail.SubjectName__c = getPermissionSetDisplayName(permissionSetRisk);
        detail.SubjectUsername__c = getPermissionSetDeveloperNameDisplay(
            permissionSetRisk
        );
        detail.SourceObjectApiName__c = 'PermissionSet';
        detail.SourceRecordName__c = getPermissionSetDisplayName(
            permissionSetRisk
        );
        detail.Status__c = getRiskStatus(
            getPermissionSetSeverity(permissionSetRisk)
        );
        detail.Count__c = 1;
        detail.Application__c = 'High-risk permission set definition observed.';
        detail.LoginType__c = 'Permission Set';
        detail.ApiType__c = getPermissionNamesDisplay(
            permissionSetRisk == null
                ? null
                : permissionSetRisk.highRiskPermissions
        );
        detail.Platform__c = 'Permission set metadata';
        detail.RiskLevel__c = getPermissionSetSeverity(permissionSetRisk);
        detail.Evidence__c = buildPermissionSetEvidence(permissionSetRisk);
        detail.Recommendation__c = getPermissionSetRecommendation();
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Scan_Detail__c buildGrantDetail(
        Id securityScanId,
        PermissionGrantRisk grantRisk,
        String metricKey,
        String detailType
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.OBSERVED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildGrantDetailKey(
            securityScanId,
            metricKey,
            detailType,
            grantRisk
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = metricKey;
        detail.FindingKey__c = getGrantFindingKey(grantRisk);
        detail.DetailType__c = detailType;
        detail.SubjectUser__c = grantRisk.userId;
        detail.SubjectName__c = getUserDisplayName(grantRisk);
        detail.SubjectUsername__c = getUsernameDisplay(grantRisk);
        detail.UserActive__c = grantRisk.isActive;
        detail.ProfileName__c = getProfileDisplay(grantRisk);
        detail.UserType__c = getUserTypeDisplay(grantRisk);
        detail.SourceObjectApiName__c = getSourceObjectApiName(grantRisk);
        detail.SourceRecordName__c = getSourceRecordName(grantRisk);
        detail.Status__c = getRiskStatus(getGrantSeverity(grantRisk));
        detail.LastObservedAt__c = grantRisk.lastLoginDate;
        detail.Count__c = 1;
        detail.Application__c = buildGrantReason(grantRisk);
        detail.LoginType__c = getPermissionSourceDisplay(grantRisk);
        detail.ApiType__c = getPermissionNamesDisplay(
            grantRisk == null ? null : grantRisk.highRiskPermissions
        );
        detail.Platform__c = getGrantPlatformDisplay(grantRisk);
        detail.RiskLevel__c = getGrantSeverity(grantRisk);
        detail.Evidence__c = buildGrantEvidence(grantRisk);
        detail.Recommendation__c = getGrantRecommendation(grantRisk);
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Scan_Detail__c buildPermissionSetSourceCoverageDetail(
        Id securityScanId,
        String blockerReason
    ) {
        return buildSourceCoverageDetail(
            securityScanId,
            PERMISSION_SET_SOURCE_COVERAGE_GAP_METRIC_KEY,
            PERMISSION_SET_SOURCE_COVERAGE_RULE_KEY,
            'Permission Set Source Coverage Gap',
            'Permission Set source posture',
            'PermissionSet',
            'High-risk Permission Set inspection',
            'High-risk Permission Set and assignment coverage',
            'Permission Set',
            'Permission Set and assignment posture',
            blockerReason,
            getPermissionSetSourceCoverageRecommendation()
        );
    }

    private static Security_Scan_Detail__c buildProfileSourceCoverageDetail(
        Id securityScanId,
        String blockerReason
    ) {
        return buildSourceCoverageDetail(
            securityScanId,
            PROFILE_SOURCE_COVERAGE_GAP_METRIC_KEY,
            PROFILE_SOURCE_COVERAGE_RULE_KEY,
            'Profile Grant Source Coverage Gap',
            'Profile grant source posture',
            'Profile',
            'High-risk Profile grant inspection',
            'High-risk Profile grant coverage',
            'Profile',
            'Profile grant posture',
            blockerReason,
            getProfileSourceCoverageRecommendation()
        );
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
        String recommendation
    ) {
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
        detail.SourceObjectApiName__c = sourceObjectApiName;
        detail.SourceRecordName__c = sourceRecordName;
        detail.Status__c = 'Review required';
        detail.Count__c = 1;
        detail.Application__c =
            surfaceLabel + ' requires safe runtime visibility.';
        detail.LoginType__c = loginType;
        detail.ApiType__c = getSourceCoverageReasonCode(blockerReason);
        detail.Platform__c = platform;
        detail.RiskLevel__c = 'Medium';
        detail.Evidence__c = buildSourceCoverageEvidence(
            surfaceLabel,
            blockerReason
        );
        detail.Recommendation__c = recommendation;
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Scan_Detail__c buildPermissionSetGroupVisibilityDetail(
        Id securityScanId,
        String blockerReason
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildVisibilityDetailKey(
            securityScanId,
            blockerReason
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = PERMISSION_SET_GROUP_VISIBILITY_GAP_METRIC_KEY;
        detail.FindingKey__c =
            PERMISSION_SET_GROUP_VISIBILITY_RULE_KEY +
            ':' +
            buildVisibilityFingerprint(blockerReason).left(24);
        detail.DetailType__c = 'Permission Set Group Source Visibility Gap';
        detail.SubjectName__c = 'Permission Set Group source posture';
        detail.SourceObjectApiName__c = 'PermissionSetGroup';
        detail.SourceRecordName__c = 'Permission Set Group assignments';
        detail.Status__c = 'Review required';
        detail.Count__c = 1;
        detail.Application__c = 'Permission Set Group source attribution requires safe runtime visibility.';
        detail.LoginType__c = 'Permission Set Group';
        detail.ApiType__c = getVisibilityReasonCode(blockerReason);
        detail.Platform__c = 'Permission Set Group assignment posture';
        detail.RiskLevel__c = 'Medium';
        detail.Evidence__c = buildVisibilityEvidence(blockerReason);
        detail.Recommendation__c = getVisibilityRecommendation();
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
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
        existingDetail.ApiType__c = mergeLabel(
            existingDetail.ApiType__c,
            duplicateDetail.ApiType__c,
            255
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

    private static void sanitiseDetailRows(
        List<Security_Scan_Detail__c> details
    ) {
        for (Security_Scan_Detail__c detail : details) {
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
            detail.LoginType__c = safeDetailText(detail.LoginType__c, 80);
            detail.ApiType__c = safeDetailText(detail.ApiType__c, 255);
            detail.Platform__c = safeDetailText(detail.Platform__c, 255);
            detail.RiskLevel__c = safeDetailText(detail.RiskLevel__c, 40);
            detail.Recommendation__c = safeDetailText(
                detail.Recommendation__c,
                255
            );
            detail.Evidence__c = safeDetailText(detail.Evidence__c, 32000);
        }
    }

    private static Integer insertDetailRowsSafely(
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

    private static Integer insertFindings(
        Id securityScanId,
        Date scanDate,
        PermissionRiskSnapshot snapshot
    ) {
        PermissionRiskSnapshot safeSnapshot = ensureSnapshot(snapshot);
        List<Security_Finding__c> findings = new List<Security_Finding__c>();
        Set<String> fingerprints = new Set<String>();

        for (
            PermissionSetRisk permissionSetRisk : safeSnapshot.permissionSetRisks
        ) {
            if (findings.size() >= MAX_FINDINGS) {
                break;
            }

            String fingerprint = buildPermissionSetFingerprint(
                permissionSetRisk
            );

            if (fingerprints.contains(fingerprint)) {
                continue;
            }

            fingerprints.add(fingerprint);
            findings.add(
                buildPermissionSetFinding(
                    securityScanId,
                    scanDate,
                    permissionSetRisk,
                    fingerprint
                )
            );
        }

        for (
            PermissionGrantRisk grantRisk : safeSnapshot.permissionGrantRisks
        ) {
            if (findings.size() >= MAX_FINDINGS) {
                break;
            }

            if (
                grantRisk.permissionSource != 'Permission Set' &&
                grantRisk.permissionSource != 'Permission Set Group'
            ) {
                continue;
            }

            String fingerprint = buildGrantFingerprint(grantRisk);

            if (fingerprints.contains(fingerprint)) {
                continue;
            }

            fingerprints.add(fingerprint);
            findings.add(
                buildGrantFinding(
                    securityScanId,
                    scanDate,
                    grantRisk,
                    fingerprint
                )
            );
        }

        if (
            findings.size() < MAX_FINDINGS &&
            safeSnapshot.permissionSetSourceCoverageLimited == true
        ) {
            String fingerprint = buildSourceCoverageFingerprint(
                PERMISSION_SET_SOURCE_COVERAGE_RULE_KEY,
                safeSnapshot.permissionSetSourceCoverageReason
            );

            if (!fingerprints.contains(fingerprint)) {
                fingerprints.add(fingerprint);
                findings.add(
                    buildPermissionSetSourceCoverageFinding(
                        securityScanId,
                        scanDate,
                        safeSnapshot.permissionSetSourceCoverageReason,
                        fingerprint
                    )
                );
            }
        }

        if (
            findings.size() < MAX_FINDINGS &&
            safeSnapshot.profileSourceCoverageLimited == true
        ) {
            String fingerprint = buildSourceCoverageFingerprint(
                PROFILE_SOURCE_COVERAGE_RULE_KEY,
                safeSnapshot.profileSourceCoverageReason
            );

            if (!fingerprints.contains(fingerprint)) {
                fingerprints.add(fingerprint);
                findings.add(
                    buildProfileSourceCoverageFinding(
                        securityScanId,
                        scanDate,
                        safeSnapshot.profileSourceCoverageReason,
                        fingerprint
                    )
                );
            }
        }

        if (
            findings.size() < MAX_FINDINGS &&
            safeSnapshot.permissionSetGroupVisibilityLimited == true
        ) {
            String fingerprint = buildVisibilityFingerprint(
                safeSnapshot.permissionSetGroupVisibilityReason
            );

            if (!fingerprints.contains(fingerprint)) {
                findings.add(
                    buildVisibilityFinding(
                        securityScanId,
                        scanDate,
                        safeSnapshot.permissionSetGroupVisibilityReason,
                        fingerprint
                    )
                );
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

    private static Security_Finding__c buildPermissionSetFinding(
        Id securityScanId,
        Date scanDate,
        PermissionSetRisk permissionSetRisk,
        String fingerprint
    ) {
        String severity = getPermissionSetSeverity(permissionSetRisk);
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.OBSERVED
        );
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c =
            PERMISSION_SET_RULE_KEY +
            ':' +
            fingerprint.left(24);
        finding.FindingFingerprint__c = fingerprint;
        finding.Title__c =
            'High-risk permission set detected: ' +
            getPermissionSetDisplayName(permissionSetRisk);
        finding.Category__c = 'Permission Set';
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = getRiskScore(severity);
        finding.Evidence__c = buildPermissionSetEvidence(permissionSetRisk);
        finding.Recommendation__c = getPermissionSetRecommendation();
        finding.SourceObjectApiName__c = 'PermissionSet';
        finding.SourceRecordName__c = getPermissionSetDisplayName(
            permissionSetRisk
        );
        finding.SubjectUsername__c = getPermissionSetDeveloperNameDisplay(
            permissionSetRisk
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

    private static Security_Finding__c buildGrantFinding(
        Id securityScanId,
        Date scanDate,
        PermissionGrantRisk grantRisk,
        String fingerprint
    ) {
        String severity = getGrantSeverity(grantRisk);
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.OBSERVED
        );
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c =
            ASSIGNMENT_RULE_KEY +
            ':' +
            fingerprint.left(24);
        finding.FindingFingerprint__c = fingerprint;
        finding.Title__c =
            'High-risk permission assignment detected: ' +
            getUserDisplayName(grantRisk);
        finding.Category__c = 'Permission Set';
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = getRiskScore(severity);
        finding.Evidence__c = buildGrantEvidence(grantRisk);
        finding.Recommendation__c = getGrantRecommendation(grantRisk);
        finding.SourceObjectApiName__c = getSourceObjectApiName(grantRisk);
        finding.SourceRecordName__c = getSourceRecordName(grantRisk);
        finding.SubjectUsername__c = getUsernameDisplay(grantRisk);
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static Security_Finding__c buildVisibilityFinding(
        Id securityScanId,
        Date scanDate,
        String blockerReason,
        String fingerprint
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.INFERRED
        );
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c =
            PERMISSION_SET_GROUP_VISIBILITY_RULE_KEY +
            ':' +
            fingerprint.left(24);
        finding.FindingFingerprint__c = fingerprint;
        finding.Title__c = 'Permission Set Group source visibility is limited';
        finding.Category__c = 'Permission Set';
        finding.Severity__c = 'Medium';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 50;
        finding.Evidence__c = buildVisibilityEvidence(blockerReason);
        finding.Recommendation__c = getVisibilityRecommendation();
        finding.SourceObjectApiName__c = 'PermissionSetGroup';
        finding.SourceRecordName__c = 'Permission Set Group assignments';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static Security_Finding__c buildPermissionSetSourceCoverageFinding(
        Id securityScanId,
        Date scanDate,
        String blockerReason,
        String fingerprint
    ) {
        return buildSourceCoverageFinding(
            securityScanId,
            scanDate,
            PERMISSION_SET_SOURCE_COVERAGE_RULE_KEY,
            'Permission Set source coverage is limited',
            'PermissionSet',
            'High-risk Permission Set inspection',
            'High-risk Permission Set and assignment coverage',
            blockerReason,
            fingerprint,
            getPermissionSetSourceCoverageRecommendation()
        );
    }

    private static Security_Finding__c buildProfileSourceCoverageFinding(
        Id securityScanId,
        Date scanDate,
        String blockerReason,
        String fingerprint
    ) {
        return buildSourceCoverageFinding(
            securityScanId,
            scanDate,
            PROFILE_SOURCE_COVERAGE_RULE_KEY,
            'Profile grant source coverage is limited',
            'Profile',
            'High-risk Profile grant inspection',
            'High-risk Profile grant coverage',
            blockerReason,
            fingerprint,
            getProfileSourceCoverageRecommendation()
        );
    }

    private static Security_Finding__c buildSourceCoverageFinding(
        Id securityScanId,
        Date scanDate,
        String ruleKey,
        String title,
        String sourceObjectApiName,
        String sourceRecordName,
        String surfaceLabel,
        String blockerReason,
        String fingerprint,
        String recommendation
    ) {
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
        finding.Category__c = 'Permission Set';
        finding.Severity__c = 'Medium';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 50;
        finding.Evidence__c = buildSourceCoverageEvidence(
            surfaceLabel,
            blockerReason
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

    private static List<PermissionDescriptor> getAvailablePermissionDescriptors(
        String objectApiName
    ) {
        Set<String> fieldNames = discoveryGateway.getFieldNames(objectApiName);
        List<PermissionDescriptor> descriptors = new List<PermissionDescriptor>();

        for (
            PermissionDescriptor descriptor : getCandidatePermissionDescriptors()
        ) {
            if (hasField(fieldNames, descriptor.fieldApiName)) {
                descriptors.add(descriptor);
            }
        }

        return descriptors;
    }

    private static Boolean hasField(
        Set<String> fieldNames,
        String fieldApiName
    ) {
        String requiredFieldName = normalise(fieldApiName);
        if (fieldNames == null || String.isBlank(requiredFieldName)) {
            return false;
        }

        for (String fieldName : fieldNames) {
            if (normalise(fieldName) == requiredFieldName) {
                return true;
            }
        }
        return false;
    }

    private static List<String> getPermissionSetGroupSelectedFields(
        Set<String> fieldNames
    ) {
        List<String> selectedFields = new List<String>{ 'Id' };

        if (hasField(fieldNames, 'MasterLabel')) {
            selectedFields.add('MasterLabel');
        }
        if (hasField(fieldNames, 'DeveloperName')) {
            selectedFields.add('DeveloperName');
        }
        if (selectedFields.size() == 1 && hasField(fieldNames, 'Name')) {
            selectedFields.add('Name');
        }
        return selectedFields;
    }

    private static List<PermissionDescriptor> getCandidatePermissionDescriptors() {
        return new List<PermissionDescriptor>{
            new PermissionDescriptor(
                'View All Data',
                'PermissionsViewAllData',
                'High',
                80
            ),
            new PermissionDescriptor(
                'Modify All Data',
                'PermissionsModifyAllData',
                'Critical',
                95
            ),
            new PermissionDescriptor(
                'Author Apex',
                'PermissionsAuthorApex',
                'High',
                80
            ),
            new PermissionDescriptor(
                'Customize Application',
                'PermissionsCustomizeApplication',
                'High',
                80
            ),
            new PermissionDescriptor(
                'Manage Users',
                'PermissionsManageUsers',
                'High',
                80
            ),
            new PermissionDescriptor(
                'API Enabled',
                'PermissionsApiEnabled',
                'Medium',
                50
            )
        };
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

    private static String getPermissionSetSeverity(
        PermissionSetRisk permissionSetRisk
    ) {
        return getHighestSeverity(
            permissionSetRisk == null
                ? null
                : permissionSetRisk.highRiskPermissions
        );
    }

    private static String getGrantSeverity(PermissionGrantRisk grantRisk) {
        return getHighestSeverity(
            grantRisk == null ? null : grantRisk.highRiskPermissions
        );
    }

    private static String getHighestSeverity(Set<String> permissionNames) {
        String severity = 'None';

        for (
            String permissionName : permissionNames == null
                ? new Set<String>()
                : permissionNames
        ) {
            severity = upgradeSeverity(
                severity,
                getPermissionSeverity(permissionName)
            );
        }

        return severity;
    }

    private static String getPermissionSeverity(String permissionName) {
        for (
            PermissionDescriptor descriptor : getCandidatePermissionDescriptors()
        ) {
            if (descriptor.permissionName == permissionName) {
                return descriptor.severity;
            }
        }

        return 'High';
    }

    private static Integer getRiskScore(String severity) {
        if (severity == 'Critical') {
            return 95;
        }

        if (severity == 'High') {
            return 80;
        }

        if (severity == 'Medium') {
            return 50;
        }

        if (severity == 'Info') {
            return 20;
        }

        return 0;
    }

    private static Integer getSeverityRank(String severity) {
        if (severity == 'Critical') {
            return 4;
        }

        if (severity == 'High') {
            return 3;
        }

        if (severity == 'Medium') {
            return 2;
        }

        if (severity == 'Info') {
            return 1;
        }

        return 0;
    }

    private static String upgradeSeverity(
        String currentSeverity,
        String candidateSeverity
    ) {
        return getSeverityRank(candidateSeverity) >
            getSeverityRank(currentSeverity)
            ? candidateSeverity
            : currentSeverity;
    }

    private static String getRiskStatus(String severity) {
        if (severity == 'Critical') {
            return 'Critical review';
        }

        if (severity == 'High') {
            return 'High risk review';
        }

        if (severity == 'Medium') {
            return 'Review required';
        }

        return 'Observed';
    }

    private static String buildGrantReason(PermissionGrantRisk grantRisk) {
        if (grantRisk.permissionSource == 'Profile') {
            return 'High-risk permission is granted by the assigned profile.';
        }

        if (grantRisk.permissionSource == 'Permission Set Group') {
            return 'High-risk permission is granted by a Permission Set Group assignment.';
        }

        return 'High-risk permission is granted by a Permission Set assignment.';
    }

    private static String buildPermissionSetEvidence(
        PermissionSetRisk permissionSetRisk
    ) {
        return 'PermissionSet=' +
            getPermissionSetDisplayName(permissionSetRisk) +
            '; DeveloperName=' +
            getPermissionSetDeveloperNameDisplay(permissionSetRisk) +
            '; Permissions=' +
            getPermissionNamesDisplay(
                permissionSetRisk == null
                    ? null
                    : permissionSetRisk.highRiskPermissions
            ) +
            '; HighestRisk=' +
            getPermissionSetSeverity(permissionSetRisk) +
            '; Source=Permission Set metadata. No secrets, raw tokens, session identifiers, customer records, file contents, or raw IP values are stored.';
    }

    private static String buildGrantEvidence(PermissionGrantRisk grantRisk) {
        return 'User=' +
            getUserDisplayName(grantRisk) +
            '; Username=' +
            getUsernameDisplay(grantRisk) +
            '; Active=' +
            String.valueOf(grantRisk == null ? null : grantRisk.isActive) +
            '; UserType=' +
            getUserTypeDisplay(grantRisk) +
            '; Profile=' +
            getProfileDisplay(grantRisk) +
            '; LastLoginDate=' +
            String.valueOf(grantRisk == null ? null : grantRisk.lastLoginDate) +
            '; Source=' +
            getPermissionSourceDisplay(grantRisk) +
            '; Permissions=' +
            getPermissionNamesDisplay(
                grantRisk == null ? null : grantRisk.highRiskPermissions
            ) +
            '; PermissionSet=' +
            getPermissionSetNameDisplay(grantRisk) +
            '; PermissionSetGroup=' +
            getPermissionSetGroupNameDisplay(grantRisk) +
            '; HighestRisk=' +
            getGrantSeverity(grantRisk) +
            '; Reason=' +
            buildGrantReason(grantRisk) +
            '. No secrets, raw tokens, session identifiers, customer records, file contents, or raw IP values are stored.';
    }

    private static String buildVisibilityEvidence(String blockerReason) {
        return 'Permission Set Group source attribution remained limited for this scan. Reason=' +
            getVisibilityReasonDisplay(blockerReason) +
            '. The scanner did not infer missing assignments or hidden policy state. No secrets, raw tokens, session identifiers, customer records, file contents, or raw IP values are stored.';
    }

    private static String buildSourceCoverageEvidence(
        String surfaceLabel,
        String blockerReason
    ) {
        return surfaceLabel +
            ' remained limited for this scan. Reason=' +
            getCoverageReasonDisplay(blockerReason) +
            '. The scanner did not infer hidden permission-risk state from missing visibility. No secrets, raw tokens, session identifiers, customer records, file contents, or raw IP values are stored.';
    }

    private static String getPermissionSetRecommendation() {
        return 'Review this Permission Set manually and confirm that each high-risk permission remains justified and least-privilege alternatives were considered.';
    }

    private static String getGrantRecommendation(
        PermissionGrantRisk grantRisk
    ) {
        if (grantRisk.permissionSource == 'Profile') {
            return 'Review this profile grant manually and confirm that the assigned users still require the high-risk permission set.';
        }

        return 'Review assignment validity, user role, business need, and least-privilege alternatives before retaining this high-risk grant.';
    }

    private static String getVisibilityRecommendation() {
        return 'Review Permission Set Group assignment visibility in the target org and confirm that assignee-to-group attribution is available before treating group-source posture as complete.';
    }

    private static String getPermissionSetSourceCoverageRecommendation() {
        return 'Review Permission Set query and field visibility in the target org before treating high-risk Permission Set or assignment posture as complete.';
    }

    private static String getProfileSourceCoverageRecommendation() {
        return 'Review Profile query and field visibility in the target org before treating high-risk Profile grant posture as complete.';
    }

    private static String buildPermissionSetFingerprint(
        PermissionSetRisk permissionSetRisk
    ) {
        String source =
            PERMISSION_SET_RULE_KEY +
            '|' +
            getPermissionSetDeveloperNameDisplay(permissionSetRisk) +
            '|' +
            getPermissionNamesDisplay(
                permissionSetRisk == null
                    ? null
                    : permissionSetRisk.highRiskPermissions
            );
        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildGrantFingerprint(PermissionGrantRisk grantRisk) {
        String source =
            ASSIGNMENT_RULE_KEY +
            '|' +
            getUsernameDisplay(grantRisk) +
            '|' +
            getPermissionSourceDisplay(grantRisk) +
            '|' +
            getPermissionSetDeveloperNameDisplay(grantRisk) +
            '|' +
            getPermissionSetGroupNameDisplay(grantRisk) +
            '|' +
            getPermissionNamesDisplay(
                grantRisk == null ? null : grantRisk.highRiskPermissions
            );
        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildVisibilityFingerprint(String blockerReason) {
        return EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(
                    PERMISSION_SET_GROUP_VISIBILITY_RULE_KEY +
                        '|' +
                        getVisibilityReasonDisplay(blockerReason)
                )
            )
        );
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

    private static String buildPermissionSetDetailKey(
        Id securityScanId,
        String metricKey,
        PermissionSetRisk permissionSetRisk
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            metricKey +
            '|' +
            getPermissionSetDeveloperNameDisplay(permissionSetRisk) +
            '|' +
            getPermissionNamesDisplay(
                permissionSetRisk == null
                    ? null
                    : permissionSetRisk.highRiskPermissions
            );
        return buildDetailKey(securityScanId, metricKey, source);
    }

    private static String buildGrantDetailKey(
        Id securityScanId,
        String metricKey,
        String detailType,
        PermissionGrantRisk grantRisk
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            metricKey +
            '|' +
            detailType +
            '|' +
            getUsernameDisplay(grantRisk) +
            '|' +
            getPermissionSourceDisplay(grantRisk) +
            '|' +
            getPermissionSetDeveloperNameDisplay(grantRisk) +
            '|' +
            getPermissionSetGroupNameDisplay(grantRisk) +
            '|' +
            getPermissionNamesDisplay(
                grantRisk == null ? null : grantRisk.highRiskPermissions
            );
        return buildDetailKey(securityScanId, metricKey, source);
    }

    private static String buildVisibilityDetailKey(
        Id securityScanId,
        String blockerReason
    ) {
        return buildDetailKey(
            securityScanId,
            PERMISSION_SET_GROUP_VISIBILITY_GAP_METRIC_KEY,
            String.valueOf(securityScanId) +
                '|' +
                getVisibilityReasonDisplay(blockerReason)
        );
    }

    private static String buildSourceCoverageDetailKey(
        Id securityScanId,
        String metricKey,
        String ruleKey,
        String blockerReason
    ) {
        return buildDetailKey(
            securityScanId,
            metricKey,
            String.valueOf(securityScanId) +
                '|' +
                ruleKey +
                '|' +
                getCoverageReasonDisplay(blockerReason)
        );
    }

    private static String buildDetailKey(
        Id securityScanId,
        String metricKey,
        String source
    ) {
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            metricKey +
            ':' +
            digest.left(24);
    }

    private static String getGrantFindingKey(PermissionGrantRisk grantRisk) {
        if (
            grantRisk.permissionSource != 'Permission Set' &&
            grantRisk.permissionSource != 'Permission Set Group'
        ) {
            return null;
        }

        return ASSIGNMENT_RULE_KEY +
            ':' +
            buildGrantFingerprint(grantRisk).left(24);
    }

    private static String getSourceObjectApiName(
        PermissionGrantRisk grantRisk
    ) {
        if (grantRisk.permissionSource == 'Profile') {
            return 'Profile';
        }

        if (grantRisk.permissionSource == 'Permission Set Group') {
            return 'PermissionSetGroup';
        }

        return 'PermissionSetAssignment';
    }

    private static String getSourceRecordName(PermissionGrantRisk grantRisk) {
        if (grantRisk.permissionSource == 'Profile') {
            return getProfileDisplay(grantRisk);
        }

        if (grantRisk.permissionSource == 'Permission Set Group') {
            return getPermissionSetGroupNameDisplay(grantRisk);
        }

        return getPermissionSetNameDisplay(grantRisk);
    }

    private static String getGrantPlatformDisplay(
        PermissionGrantRisk grantRisk
    ) {
        if (grantRisk.permissionSource == 'Profile') {
            return 'Profile metadata';
        }

        if (grantRisk.permissionSource == 'Permission Set Group') {
            return getPermissionSetNameDisplay(grantRisk);
        }

        return 'Direct Permission Set assignment';
    }

    private static String getPermissionNamesDisplay(
        Set<String> permissionNames
    ) {
        if (permissionNames == null || permissionNames.isEmpty()) {
            return 'High-risk permission';
        }

        List<String> names = new List<String>(permissionNames);
        names.sort();
        return String.join(names, ' + ').left(255);
    }

    private static String getPermissionSetDisplayName(
        PermissionSetRisk permissionSetRisk
    ) {
        return safePermissionSetName(
            permissionSetRisk == null
                ? null
                : permissionSetRisk.permissionSetName
        );
    }

    private static String getPermissionSetDeveloperNameDisplay(
        PermissionSetRisk permissionSetRisk
    ) {
        return safePermissionSetDeveloperName(
            permissionSetRisk == null
                ? null
                : permissionSetRisk.permissionSetDeveloperName
        );
    }

    private static String getPermissionSetDeveloperNameDisplay(
        PermissionGrantRisk grantRisk
    ) {
        return safePermissionSetDeveloperName(
            grantRisk == null ? null : grantRisk.permissionSetDeveloperName
        );
    }

    private static String getPermissionSetNameDisplay(
        PermissionGrantRisk grantRisk
    ) {
        return safePermissionSetName(
            grantRisk == null ? null : grantRisk.permissionSetName
        );
    }

    private static String getPermissionSetGroupNameDisplay(
        PermissionGrantRisk grantRisk
    ) {
        return safePermissionSetGroupName(
            grantRisk == null ? null : grantRisk.permissionSetGroupName
        );
    }

    private static String getPermissionSetGroupSupportBlockerReason(
        PermissionSetGroupSupport support
    ) {
        if (
            support == null ||
            support.permissionSetGroupObjectAvailable != true
        ) {
            return null;
        }

        if (support.permissionSetGroupComponentAvailable != true) {
            return GROUP_COMPONENT_UNAVAILABLE;
        }

        if (support.permissionSetGroupComponentQueryFailed == true) {
            return GROUP_COMPONENT_QUERY_UNAVAILABLE;
        }

        if (support.permissionSetGroupNameQueryFailed == true) {
            return GROUP_NAME_QUERY_UNAVAILABLE;
        }

        if (support.permissionSetGroupNameCoverageIncomplete == true) {
            return GROUP_NAME_COVERAGE_INCOMPLETE;
        }

        return null;
    }

    private static String getPermissionSourceDisplay(
        PermissionGrantRisk grantRisk
    ) {
        return String.isBlank(
                grantRisk == null ? null : grantRisk.permissionSource
            )
            ? 'Permission source not captured'
            : grantRisk.permissionSource.left(255);
    }

    private static String getUserDisplayName(PermissionGrantRisk grantRisk) {
        return String.isBlank(grantRisk == null ? null : grantRisk.name)
            ? 'Unknown user'
            : grantRisk.name.left(255);
    }

    private static String getUsernameDisplay(PermissionGrantRisk grantRisk) {
        return String.isBlank(grantRisk == null ? null : grantRisk.username)
            ? 'Unknown username'
            : grantRisk.username.left(255);
    }

    private static String getProfileDisplay(PermissionGrantRisk grantRisk) {
        return String.isBlank(grantRisk == null ? null : grantRisk.profileName)
            ? 'Unknown profile'
            : grantRisk.profileName.left(255);
    }

    private static String getUserTypeDisplay(PermissionGrantRisk grantRisk) {
        return String.isBlank(grantRisk == null ? null : grantRisk.userType)
            ? 'Unknown user type'
            : grantRisk.userType.left(255);
    }

    private static String getVisibilityReasonDisplay(String blockerReason) {
        if (
            blockerReason == GROUP_COMPONENT_UNAVAILABLE ||
            blockerReason == GROUP_COMPONENT_QUERY_UNAVAILABLE ||
            blockerReason == GROUP_NAME_QUERY_UNAVAILABLE ||
            blockerReason == GROUP_NAME_COVERAGE_INCOMPLETE ||
            blockerReason == ASSIGNMENT_QUERY_UNAVAILABLE ||
            blockerReason == GROUP_ASSIGNMENT_QUERY_UNAVAILABLE ||
            blockerReason == GROUP_ASSIGNMENT_LINK_UNAVAILABLE ||
            blockerReason == GROUP_COMPONENT_UNRESOLVED
        ) {
            return blockerReason.left(255);
        }
        return 'Permission Set Group source visibility was limited.';
    }

    private static String getCoverageReasonDisplay(String blockerReason) {
        if (
            blockerReason == PERMISSION_SET_FIELDS_NOT_DISCOVERABLE ||
            blockerReason == PROFILE_FIELDS_NOT_DISCOVERABLE
        ) {
            return 'Required high-risk permission fields were not discoverable safely.';
        }
        if (
            blockerReason == PERMISSION_SET_QUERY_UNAVAILABLE ||
            blockerReason == PROFILE_QUERY_UNAVAILABLE
        ) {
            return 'The required source query did not complete.';
        }
        return 'Permission-risk source coverage was limited.';
    }

    private static String getSourceCoverageReasonCode(String blockerReason) {
        if (
            blockerReason == PERMISSION_SET_FIELDS_NOT_DISCOVERABLE ||
            blockerReason == PROFILE_FIELDS_NOT_DISCOVERABLE
        ) {
            return REASON_CODE_PERMISSION_FIELDS_NOT_DISCOVERABLE;
        }
        if (
            blockerReason == PERMISSION_SET_QUERY_UNAVAILABLE ||
            blockerReason == PROFILE_QUERY_UNAVAILABLE
        ) {
            return REASON_CODE_SOURCE_QUERY_UNAVAILABLE;
        }
        return REASON_CODE_SOURCE_VISIBILITY_LIMITED;
    }

    private static String getVisibilityReasonCode(String blockerReason) {
        if (blockerReason == GROUP_COMPONENT_UNAVAILABLE) {
            return REASON_CODE_GROUP_COMPONENT_UNAVAILABLE;
        }
        if (blockerReason == GROUP_COMPONENT_QUERY_UNAVAILABLE) {
            return REASON_CODE_GROUP_COMPONENT_QUERY_UNAVAILABLE;
        }
        if (blockerReason == GROUP_COMPONENT_UNRESOLVED) {
            return REASON_CODE_GROUP_COMPONENT_UNRESOLVED;
        }
        if (
            blockerReason == GROUP_NAME_QUERY_UNAVAILABLE ||
            blockerReason == GROUP_NAME_COVERAGE_INCOMPLETE
        ) {
            return REASON_CODE_GROUP_NAME_UNAVAILABLE;
        }
        if (blockerReason == ASSIGNMENT_QUERY_UNAVAILABLE) {
            return REASON_CODE_ASSIGNMENT_QUERY_UNAVAILABLE;
        }
        if (blockerReason == GROUP_ASSIGNMENT_QUERY_UNAVAILABLE) {
            return REASON_CODE_GROUP_ASSIGNMENT_QUERY_UNAVAILABLE;
        }
        if (blockerReason == GROUP_ASSIGNMENT_LINK_UNAVAILABLE) {
            return REASON_CODE_GROUP_ASSIGNMENT_LINK_UNAVAILABLE;
        }
        return REASON_CODE_SOURCE_VISIBILITY_LIMITED;
    }

    private static String getPermissionSetDisplayName(
        DiscoveryRow permissionSetRow
    ) {
        String label = readString(permissionSetRow, 'Label');
        String name = readString(permissionSetRow, 'Name');
        return safePermissionSetName(String.isBlank(label) ? name : label);
    }

    private static String getPermissionSetGroupDisplayName(
        DiscoveryRow groupRow
    ) {
        String label = readString(groupRow, 'MasterLabel');
        String developerName = readString(groupRow, 'DeveloperName');
        String name = readString(groupRow, 'Name');

        if (!String.isBlank(label)) {
            return safePermissionSetGroupName(label);
        }

        if (!String.isBlank(developerName)) {
            return safePermissionSetGroupName(developerName);
        }

        return safePermissionSetGroupName(name);
    }

    private static String safePermissionSetName(String value) {
        return String.isBlank(value)
            ? 'Unnamed permission set'
            : value.left(255);
    }

    private static String safePermissionSetDeveloperName(String value) {
        return String.isBlank(value)
            ? 'Unnamed_Permission_Set'
            : value.left(255);
    }

    private static String safePermissionSetGroupName(String value) {
        return String.isBlank(value)
            ? UNRESOLVED_PERMISSION_SET_GROUP_NAME
            : value.left(255);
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

        String mergedNote = ' Multiple matching safe permission-risk records were merged for this scan detail.';
        return String.isBlank(existingEvidence)
            ? mergedNote.trim()
            : (existingEvidence + mergedNote).left(32768);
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
            Object value = row == null ? null : row.getValue(fieldName);
            return value == null ? null : String.valueOf(value);
        } catch (Exception ex) {
            return null;
        }
    }

    private static Id readId(DiscoveryRow row, String fieldName) {
        try {
            Object value = row == null ? null : row.getValue(fieldName);
            return value == null ? null : (Id) value;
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
    private static String describeGrantRiskForTest(
        PermissionGrantRisk grantRisk
    ) {
        return String.join(
            new List<String>{
                String.valueOf(getGrantSeverity(grantRisk)),
                String.valueOf(getGrantFindingKey(grantRisk)),
                String.valueOf(getSourceObjectApiName(grantRisk)),
                String.valueOf(getSourceRecordName(grantRisk)),
                String.valueOf(getGrantPlatformDisplay(grantRisk)),
                String.valueOf(buildGrantReason(grantRisk)),
                String.valueOf(buildGrantEvidence(grantRisk)),
                String.valueOf(getGrantRecommendation(grantRisk))
            },
            '|'
        );
    }

    @TestVisible
    private static String describePermissionSetRiskForTest(
        PermissionSetRisk permissionSetRisk
    ) {
        return String.join(
            new List<String>{
                String.valueOf(getPermissionSetSeverity(permissionSetRisk)),
                String.valueOf(
                    buildPermissionSetFingerprint(permissionSetRisk)
                ),
                String.valueOf(buildPermissionSetEvidence(permissionSetRisk)),
                String.valueOf(getPermissionSetRecommendation())
            },
            '|'
        );
    }

    @TestVisible
    private static String describeVisibilityForTest(String blockerReason) {
        return String.join(
            new List<String>{
                String.valueOf(buildVisibilityFingerprint(blockerReason)),
                String.valueOf(buildVisibilityEvidence(blockerReason)),
                String.valueOf(getVisibilityRecommendation())
            },
            '|'
        );
    }

    @TestVisible
    private static String describePermissionSetGroupSupportForTest(
        PermissionSetGroupSupport support
    ) {
        return getPermissionSetGroupSupportBlockerReason(support);
    }

    @TestVisible
    private static String describePermissionSetGroupDisplayNameForTest(
        SObject groupRow
    ) {
        DiscoveryRow discoveryRow = new DiscoveryRow();

        for (
            String fieldName : new List<String>{
                'MasterLabel',
                'DeveloperName',
                'Name'
            }
        ) {
            try {
                discoveryRow.values.put(fieldName, groupRow.get(fieldName));
            } catch (Exception ex) {
                discoveryRow.unreadableFields.add(fieldName);
            }
        }

        return getPermissionSetGroupDisplayName(discoveryRow);
    }

    @TestVisible
    private static Set<String> describeDiscoveryFieldNamesForTest(
        String objectApiName
    ) {
        return discoveryGateway.getFieldNames(objectApiName);
    }

    @TestVisible
    private static Boolean describeDiscoveryFieldExistsForTest(
        String objectApiName,
        String fieldApiName
    ) {
        return hasField(
            discoveryGateway.getFieldNames(objectApiName),
            fieldApiName
        );
    }

    @TestVisible
    private static List<String> describePermissionSetGroupSelectedFieldsForTest() {
        return getPermissionSetGroupSelectedFields(
            discoveryGateway.getFieldNames('PermissionSetGroup')
        );
    }

    private static String normalise(String value) {
        return String.isBlank(value) ? '' : value.trim().toLowerCase();
    }
}
