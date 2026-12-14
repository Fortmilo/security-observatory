public inherited sharing class IdentityPolicyDriftScanner {
    private static final String HEADROOM_KEY = 'identity_policy_drift';
    private static Integer capacityTrimmedRows = 0;
    private static Integer retainedOptionalRows = 0;
    private static final String SECTION = 'Identity';
    private static final String POLICY_CHECKED_METRIC_KEY = 'identity.policy_checked_count';
    private static final String MFA_SENSITIVE_PERMISSION_METRIC_KEY = 'identity.mfa_sensitive_permission_count';
    private static final String BROAD_LOGIN_RISK_METRIC_KEY = 'identity.users_with_broad_login_risk_count';
    private static final String POLICY_DRIFT_METRIC_KEY = 'identity.policy_drift_count';
    private static final String VISIBILITY_LIMITED_RULE_KEY = 'identity.policy_visibility_limited';
    private static final String DIRECT_LOGIN_REVIEW_RULE_KEY = 'identity.direct_login_policy_review';
    private static final String BROAD_LOGIN_REVIEW_RULE_KEY = 'identity.broad_login_risk_review';
    private static final String POLICY_DRIFT_RULE_KEY = 'identity.sensitive_access_policy_drift';
    private static final Integer MAX_DETAIL_ROWS = 1000;
    private static final Integer MAX_POLICY_SOURCE_ROWS = 200;
    private static final Integer MAX_GRANT_SOURCE_ROWS = 50000;
    // Three independent policy-source queries, each with its existing LIMIT 200.
    private static final Integer POLICY_SOURCE_ROW_RESERVE = 3 * MAX_POLICY_SOURCE_ROWS;
    // Upper bound after this J3 scanner: metric, pinned-detail, finding and
    // coverage inserts each load at most one scan row in their triggers;
    // optional details can span five 200-row trigger chunks. Queueable Tooling
    // preflight can load twelve rows. Thus output 9 + preflight 12 = 21.
    private static final Integer DOWNSTREAM_ROW_RESERVE = 9 + 12;
    private static Boolean capacityTruncated = false;

    @TestVisible
    private static Integer remainingQueryRowsOverride;
    @TestVisible
    private static List<Integer> testRemainingQueryRowsSequence;
    @TestVisible
    private static Integer testRemainingQueryRowsSequenceIndex;

    @TestVisible
    private static List<PermissionGrantRecord> testPermissionGrantRecords;
    @TestVisible
    private static List<PolicySourceCheck> testPolicySourceChecks;
    @TestVisible
    private static Set<String> forceUnsupportedPolicySourcesForTest = new Set<String>();

    public class IdentityPolicyDriftScannerException extends Exception {
    }

    public class PermissionGrantRecord {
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
        public Boolean broadLoginRisk;
        public Boolean mfaSensitive;
    }

    public class PolicySourceCheck {
        public String sourceKey;
        public String sourceLabel;
        public String sourceObjectApiName;
        public String status;
        public Integer recordCount;
        public String notes;
        public Boolean visiblePolicyArtefacts;
    }

    private class PermissionGrantCollectionResult {
        List<PermissionGrantRecord> records = new List<PermissionGrantRecord>();
        Boolean profileGrantCoverageLimited = false;
        String profileGrantCoverageReason;
        Boolean permissionSetGrantCoverageLimited = false;
        String permissionSetGrantCoverageReason;
    }

    private class PermissionDescriptor {
        String label;
        String fieldName;
        Boolean broadLoginRisk;
        Boolean mfaSensitive;
    }

    private class UserRiskSummary {
        Id userId;
        String name;
        String username;
        Boolean isActive;
        String userType;
        String profileName;
        Datetime lastLoginDate;
        Set<String> permissionNames = new Set<String>();
        Set<String> permissionSources = new Set<String>();
    }

    private class IdentitySummary {
        Integer policySourceCount = 0;
        Integer visiblePolicyArtefactCount = 0;
        Integer limitedPolicySourceCount = 0;
        Integer unsupportedPolicySourceCount = 0;
        Integer mfaSensitivePermissionCount = 0;
        Map<String, UserRiskSummary> broadRiskUsersByKey = new Map<String, UserRiskSummary>();
        Integer policyDriftCount = 0;
        Boolean permissionGrantSourceCoverageLimited = false;
        String permissionGrantSourceCoverageStatus;
        String permissionGrantSourceCoverageReason;
    }

    public static void scan(Id securityScanId) {
        testRemainingQueryRowsSequenceIndex = 0;
        if (securityScanId == null) {
            throw new IdentityPolicyDriftScannerException(
                'Security Scan Id is required.'
            );
        }

        capacityTruncated = false;
        // The scan header itself reads one row. At or below the proven
        // transaction tail, defer before issuing even that read.
        if (remainingQueryRows() <= DOWNSTREAM_ROW_RESERVE) {
            capacityTruncated = true;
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
        PermissionGrantCollectionResult grantCollectionResult = getPermissionGrantCollectionResult();
        List<PermissionGrantRecord> permissionGrantRecords = filterActivePermissionGrantRecords(
            grantCollectionResult.records
        );
        List<PolicySourceCheck> policySourceChecks = getPolicySourceChecks(
            grantCollectionResult,
            permissionGrantRecords
        );
        IdentitySummary summary = buildSummary(
            permissionGrantRecords,
            policySourceChecks
        );
        SecurityScanDmlHeadroomService.requireMandatoryHeadroom(
            HEADROOM_KEY,
            12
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
            summary,
            policySourceChecks,
            permissionGrantRecords
        );
        Integer findingsInserted = insertFindings(
            securityScanId,
            scanDate,
            summary,
            policySourceChecks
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
            'IdentityPolicyDriftScanner',
            securityScanId,
            scanRecord.CorrelationId__c,
            'Identity policy drift scanner completed. PolicySourcesChecked=' +
                summary.policySourceCount +
                '; VisiblePolicyArtefacts=' +
                summary.visiblePolicyArtefactCount +
                '; LimitedPolicySources=' +
                summary.limitedPolicySourceCount +
                '; UnsupportedPolicySources=' +
                summary.unsupportedPolicySourceCount +
                '; SensitivePermissionGrants=' +
                summary.mfaSensitivePermissionCount +
                '; BroadRiskUsers=' +
                summary.broadRiskUsersByKey.size() +
                '; PolicyDriftUsers=' +
                summary.policyDriftCount +
                '; MetricsInserted=' +
                metricsInserted +
                '; DetailRowsInserted=' +
                detailRowsInserted +
                '; FindingsInserted=' +
                findingsInserted
        );
    }

    public static String getSourceEvidenceReasonForCurrentScan() {
        return capacityTruncated ? 'capacity_truncated' : null;
    }

    @TestVisible
    private static Integer remainingQueryRows() {
        if (Test.isRunningTest() && testRemainingQueryRowsSequence != null) {
            Integer index = testRemainingQueryRowsSequenceIndex == null
                ? 0
                : testRemainingQueryRowsSequenceIndex;
            testRemainingQueryRowsSequenceIndex = index + 1;
            if (index >= testRemainingQueryRowsSequence.size()) {
                return 0;
            }
            Integer supplied = testRemainingQueryRowsSequence[index];
            return supplied == null ? 0 : Math.max(0, supplied);
        }
        Integer liveRemaining = Limits.getLimitQueryRows() - Limits.getQueryRows();
        return Math.max(0, Test.isRunningTest() && remainingQueryRowsOverride != null
            ? remainingQueryRowsOverride
            : liveRemaining);
    }

    @TestVisible
    private static Integer activeUserAllowance(Integer remainingRows) {
        // User N+1 + up to N distinct Profiles + one probe each for the
        // PermissionSet and PSA stages + three policy reads + transaction tail.
        Integer available = remainingRows - POLICY_SOURCE_ROW_RESERVE -
            DOWNSTREAM_ROW_RESERVE - 3;
        return Math.min(MAX_GRANT_SOURCE_ROWS, Math.max(0, available / 2));
    }

    @TestVisible
    private static Integer permissionSetAllowance(Integer remainingRows) {
        // PermissionSet N+1, one PSA probe, policy reads and transaction tail.
        return Math.min(MAX_GRANT_SOURCE_ROWS, Math.max(0,
            remainingRows - POLICY_SOURCE_ROW_RESERVE - DOWNSTREAM_ROW_RESERVE - 2));
    }

    @TestVisible
    private static Integer assignmentAllowance(Integer remainingRows) {
        // PSA N+1, policy reads and transaction tail.
        return Math.min(MAX_GRANT_SOURCE_ROWS, Math.max(0,
            remainingRows - POLICY_SOURCE_ROW_RESERVE - DOWNSTREAM_ROW_RESERVE - 1));
    }

    @TestVisible
    private static Boolean hasSentinel(Integer returnedRows, Integer allowance) {
        return returnedRows > allowance;
    }

    @TestVisible
    private static Boolean hasExactProfileHeadroom(
        Integer remainingRows,
        Integer neededProfiles
    ) {
        return remainingRows >= neededProfiles + POLICY_SOURCE_ROW_RESERVE +
            DOWNSTREAM_ROW_RESERVE + 2;
    }

    private static void markGrantCapacityTruncated(
        PermissionGrantCollectionResult result
    ) {
        capacityTruncated = true;
        result.records.clear();
        recordGrantCoverageBlocker(result, 'Profile',
            'Identity grant discovery was not complete because query-row capacity was exhausted.');
        recordGrantCoverageBlocker(result, 'Permission Set',
            'Identity grant discovery was not complete because query-row capacity was exhausted.');
    }

    private static PermissionGrantCollectionResult getPermissionGrantCollectionResult() {
        PermissionGrantCollectionResult result = new PermissionGrantCollectionResult();

        // The test row-budget seam still exercises fail-closed behaviour when
        // tests supply grant fixtures instead of invoking the native queries.
        if (Test.isRunningTest() && remainingQueryRowsOverride != null &&
            activeUserAllowance(remainingQueryRows()) <= 0) {
            markGrantCapacityTruncated(result);
            return result;
        }

        if (Test.isRunningTest() && testPermissionGrantRecords != null) {
            result.records.addAll(testPermissionGrantRecords);
            return result;
        }

        Integer userAllowance = activeUserAllowance(remainingQueryRows());
        if (userAllowance <= 0) {
            markGrantCapacityTruncated(result);
            return result;
        }
        Integer userProbeLimit = userAllowance + 1;
        List<User> userRows = [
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
            ORDER BY Id
            LIMIT :userProbeLimit
        ];
        if (hasSentinel(userRows.size(), userAllowance)) {
            userRows.remove(userAllowance);
            markGrantCapacityTruncated(result);
            return result;
        }

        Set<Id> userIds = new Set<Id>();
        Set<Id> profileIds = new Set<Id>();
        Map<Id, User> usersById = new Map<Id, User>();

        for (User userRecord : userRows) {
            userIds.add(userRecord.Id);
            usersById.put(userRecord.Id, userRecord);

            if (userRecord.ProfileId != null) {
                profileIds.add(userRecord.ProfileId);
            }
        }

        result.records.addAll(
            getProfilePermissionGrantRecords(userRows, profileIds, result)
        );
        if (capacityTruncated) {
            return result;
        }
        result.records.addAll(
            getPermissionSetGrantRecords(usersById, userIds, result)
        );
        return result;
    }

    private static List<PermissionGrantRecord> filterActivePermissionGrantRecords(
        List<PermissionGrantRecord> records
    ) {
        List<PermissionGrantRecord> activeRecords = new List<PermissionGrantRecord>();

        for (PermissionGrantRecord record : records) {
            if (record != null && record.isActive == true) {
                activeRecords.add(record);
            }
        }

        return activeRecords;
    }

    private static List<PermissionGrantRecord> getProfilePermissionGrantRecords(
        List<User> users,
        Set<Id> profileIds,
        PermissionGrantCollectionResult collectionResult
    ) {
        if (profileIds == null || profileIds.isEmpty()) {
            return new List<PermissionGrantRecord>();
        }

        List<PermissionDescriptor> availableDescriptors = getAvailablePermissionDescriptors(
            'Profile'
        );
        recordMissingGrantDescriptorCoverage(
            collectionResult,
            'Profile',
            availableDescriptors
        );

        if (availableDescriptors.isEmpty()) {
            recordGrantCoverageBlocker(
                collectionResult,
                'Profile',
                'Profile identity-sensitive permission fields were not visible safely, so Profile grant coverage remained limited for this scan.'
            );
            return new List<PermissionGrantRecord>();
        }

        List<String> selectedFields = new List<String>{ 'Id', 'Name' };

        for (PermissionDescriptor descriptor : availableDescriptors) {
            selectedFields.add(descriptor.fieldName);
        }

        Integer profileLimit = profileIds.size();
        if (!hasExactProfileHeadroom(remainingQueryRows(), profileLimit)) {
            markGrantCapacityTruncated(collectionResult);
            return new List<PermissionGrantRecord>();
        }

        Map<Id, SObject> profilesById = new Map<Id, SObject>();
        String queryText =
            'SELECT ' +
            String.join(selectedFields, ', ') +
            ' FROM Profile WHERE Id IN :profileIds LIMIT ' +
            String.valueOf(profileLimit);

        try {
            for (
                SObject profileRow : Database.queryWithBinds(
                    queryText,
                    new Map<String, Object>{
                        'profileIds' => profileIds
                    },
                    AccessLevel.USER_MODE
                )
            ) {
                profilesById.put((Id) profileRow.get('Id'), profileRow);
            }
        } catch (Exception ex) {
            recordGrantCoverageBlocker(
                collectionResult,
                'Profile',
                'Profiles could not be queried safely, so Profile grant coverage remained limited for this scan.'
            );
            return new List<PermissionGrantRecord>();
        }

        if (profilesById.size() < profileIds.size()) {
            recordGrantCoverageBlocker(
                collectionResult,
                'Profile',
                'Some assigned Profiles were not fully visible safely, so Profile grant coverage remained limited for this scan.'
            );
        }

        List<PermissionGrantRecord> records = new List<PermissionGrantRecord>();

        for (User userRecord : users) {
            SObject profileRow = profilesById.get(userRecord.ProfileId);

            if (profileRow == null) {
                continue;
            }

            for (PermissionDescriptor descriptor : availableDescriptors) {
                if (readBoolean(profileRow, descriptor.fieldName) != true) {
                    continue;
                }

                records.add(
                    buildPermissionGrantRecord(
                        userRecord,
                        descriptor,
                        'Profile',
                        null,
                        null
                    )
                );
            }
        }

        return records;
    }

    private static List<PermissionGrantRecord> getPermissionSetGrantRecords(
        Map<Id, User> usersById,
        Set<Id> userIds,
        PermissionGrantCollectionResult collectionResult
    ) {
        if (userIds == null || userIds.isEmpty()) {
            return new List<PermissionGrantRecord>();
        }

        List<PermissionDescriptor> availableDescriptors = getAvailablePermissionDescriptors(
            'PermissionSet'
        );
        recordMissingGrantDescriptorCoverage(
            collectionResult,
            'Permission Set',
            availableDescriptors
        );

        if (availableDescriptors.isEmpty()) {
            recordGrantCoverageBlocker(
                collectionResult,
                'Permission Set',
                'Permission Set identity-sensitive permission fields were not visible safely, so Permission Set grant coverage remained limited for this scan.'
            );
            return new List<PermissionGrantRecord>();
        }

        Map<String, Schema.SObjectField> fieldMap = getFieldMap(
            'PermissionSet'
        );
        List<String> selectedFields = new List<String>{ 'Id', 'Name', 'Label' };

        for (PermissionDescriptor descriptor : availableDescriptors) {
            selectedFields.add(descriptor.fieldName);
        }

        String queryText =
            'SELECT ' +
            String.join(selectedFields, ', ') +
            ' FROM PermissionSet';

        if (fieldMap.containsKey('IsOwnedByProfile')) {
            queryText += ' WHERE IsOwnedByProfile = false';
        }

        Integer permissionSetAllowanceValue = permissionSetAllowance(
            remainingQueryRows()
        );
        if (permissionSetAllowanceValue <= 0) {
            markGrantCapacityTruncated(collectionResult);
            return new List<PermissionGrantRecord>();
        }
        queryText += ' ORDER BY Id LIMIT ' +
            String.valueOf(permissionSetAllowanceValue + 1);

        Map<Id, List<PermissionDescriptor>> descriptorsByPermissionSetId = new Map<Id, List<PermissionDescriptor>>();
        Map<Id, String> permissionSetNamesById = new Map<Id, String>();

        try {
            List<SObject> permissionSetRows = Database.queryWithBinds(
                queryText,
                new Map<String, Object>(),
                AccessLevel.USER_MODE
            );
            if (hasSentinel(permissionSetRows.size(), permissionSetAllowanceValue)) {
                permissionSetRows.remove(permissionSetAllowanceValue);
                markGrantCapacityTruncated(collectionResult);
                return new List<PermissionGrantRecord>();
            }
            for (SObject permissionSetRow : permissionSetRows) {
                Id permissionSetId = (Id) permissionSetRow.get('Id');
                List<PermissionDescriptor> grantedDescriptors = new List<PermissionDescriptor>();

                for (PermissionDescriptor descriptor : availableDescriptors) {
                    if (
                        readBoolean(permissionSetRow, descriptor.fieldName) ==
                        true
                    ) {
                        grantedDescriptors.add(descriptor);
                    }
                }

                if (!grantedDescriptors.isEmpty()) {
                    descriptorsByPermissionSetId.put(
                        permissionSetId,
                        grantedDescriptors
                    );
                    permissionSetNamesById.put(
                        permissionSetId,
                        getPermissionSetDisplayName(permissionSetRow)
                    );
                }
            }
        } catch (Exception ex) {
            recordGrantCoverageBlocker(
                collectionResult,
                'Permission Set',
                'Permission Sets could not be queried safely, so Permission Set grant coverage remained limited for this scan.'
            );
            return new List<PermissionGrantRecord>();
        }

        if (descriptorsByPermissionSetId.isEmpty()) {
            return new List<PermissionGrantRecord>();
        }

        Integer psaAllowance = assignmentAllowance(remainingQueryRows());
        if (psaAllowance <= 0) {
            markGrantCapacityTruncated(collectionResult);
            return new List<PermissionGrantRecord>();
        }
        Integer psaProbeLimit = psaAllowance + 1;
        List<PermissionSetAssignment> assignmentRows = [
            SELECT AssigneeId, PermissionSetId
            FROM PermissionSetAssignment
            WHERE
                AssigneeId IN :userIds
                AND PermissionSetId IN :descriptorsByPermissionSetId.keySet()
            WITH USER_MODE
            ORDER BY Id
            LIMIT :psaProbeLimit
        ];
        if (hasSentinel(assignmentRows.size(), psaAllowance)) {
            assignmentRows.remove(psaAllowance);
            markGrantCapacityTruncated(collectionResult);
            return new List<PermissionGrantRecord>();
        }

        List<PermissionGrantRecord> records = new List<PermissionGrantRecord>();

        for (PermissionSetAssignment assignmentRecord : assignmentRows) {
            User userRecord = usersById.get(assignmentRecord.AssigneeId);

            if (userRecord == null) {
                continue;
            }

            for (
                PermissionDescriptor descriptor : descriptorsByPermissionSetId.get(
                    assignmentRecord.PermissionSetId
                )
            ) {
                records.add(
                    buildPermissionGrantRecord(
                        userRecord,
                        descriptor,
                        'Permission Set',
                        assignmentRecord.PermissionSetId,
                        permissionSetNamesById.get(
                            assignmentRecord.PermissionSetId
                        )
                    )
                );
            }
        }

        return records;
    }

    private static PermissionGrantRecord buildPermissionGrantRecord(
        User userRecord,
        PermissionDescriptor descriptor,
        String permissionSource,
        Id permissionSetId,
        String permissionSetName
    ) {
        PermissionGrantRecord record = new PermissionGrantRecord();
        record.userId = userRecord.Id;
        record.name = userRecord.Name;
        record.username = userRecord.Username;
        record.isActive = userRecord.IsActive;
        record.userType = userRecord.UserType;
        record.profileName = userRecord.Profile == null
            ? null
            : userRecord.Profile.Name;
        record.lastLoginDate = userRecord.LastLoginDate;
        record.permissionName = descriptor.label;
        record.permissionSource = permissionSource;
        record.permissionSetId = permissionSetId;
        record.permissionSetName = permissionSetName;
        record.broadLoginRisk = descriptor.broadLoginRisk;
        record.mfaSensitive = descriptor.mfaSensitive;
        return record;
    }

    private static List<PolicySourceCheck> getPolicySourceChecks(
        PermissionGrantCollectionResult grantCollectionResult,
        List<PermissionGrantRecord> permissionGrantRecords
    ) {
        if (Test.isRunningTest() && testPolicySourceChecks != null &&
            !capacityTruncated) {
            return testPolicySourceChecks;
        }

        List<PolicySourceCheck> checks = new List<PolicySourceCheck>();
        checks.add(buildPermissionModelCheck(
            grantCollectionResult,
            permissionGrantRecords
        ));
        checks.add(
            queryPolicySourceCheck(
                'auth_config',
                'Auth Configurations',
                'AuthConfig',
                3
            )
        );
        checks.add(
            queryPolicySourceCheck(
                'login_discovery',
                'Login Discovery Methods',
                'LoginDiscoveryMethod',
                2
            )
        );
        checks.add(
            queryPolicySourceCheck(
                'saml_sso',
                'SAML Single Sign-On Configurations',
                'SamlSsoConfig',
                1
            )
        );
        if (capacityTruncated) {
            recordGrantCoverageBlocker(grantCollectionResult, 'Profile',
                'Identity source coverage was not complete because query-row capacity was exhausted.');
            recordGrantCoverageBlocker(grantCollectionResult, 'Permission Set',
                'Identity source coverage was not complete because query-row capacity was exhausted.');
        }
        checks[0] = buildPermissionModelCheck(
            grantCollectionResult,
            permissionGrantRecords
        );
        return checks;
    }

    private static PolicySourceCheck buildPermissionModelCheck(
        PermissionGrantCollectionResult grantCollectionResult,
        List<PermissionGrantRecord> permissionGrantRecords
    ) {
        PolicySourceCheck check = new PolicySourceCheck();
        check.sourceKey = 'permission_model';
        check.sourceLabel = 'Profile and permission set identity posture';
        check.sourceObjectApiName = 'Profile/PermissionSet';
        check.recordCount = permissionGrantRecords == null
            ? 0
            : permissionGrantRecords.size();
        check.visiblePolicyArtefacts = false;
        PermissionGrantCollectionResult safeResult = grantCollectionResult ==
            null
            ? new PermissionGrantCollectionResult()
            : grantCollectionResult;

        if (
            safeResult.profileGrantCoverageLimited == true &&
            safeResult.permissionSetGrantCoverageLimited == true
        ) {
            check.status = 'Unavailable';
            check.notes =
                'Profile and Permission Set grant coverage were limited for this scan. ' +
                'ProfileReason=' +
                safeDisplayValue(
                    safeResult.profileGrantCoverageReason,
                    255,
                    'Not captured'
                ) +
                '; PermissionSetReason=' +
                safeDisplayValue(
                    safeResult.permissionSetGrantCoverageReason,
                    255,
                    'Not captured'
                ) +
                '.';
            return check;
        }

        if (
            safeResult.profileGrantCoverageLimited == true ||
            safeResult.permissionSetGrantCoverageLimited == true
        ) {
            check.status = 'Partial';
            check.notes = buildPermissionGrantCoverageNotes(safeResult);
            return check;
        }

        check.status = 'Reviewed';
        check.notes = 'Active user profile and permission set grants were reviewed for identity-sensitive access.';
        return check;
    }

    private static PolicySourceCheck queryPolicySourceCheck(
        String sourceKey,
        String sourceLabel,
        String objectApiName,
        Integer remainingPolicySources
    ) {
        PolicySourceCheck check = new PolicySourceCheck();
        check.sourceKey = sourceKey;
        check.sourceLabel = sourceLabel;
        check.sourceObjectApiName = objectApiName;
        check.recordCount = 0;
        check.visiblePolicyArtefacts = false;

        // Leave all later 200-row policy reads and the transaction tail intact.
        if (capacityTruncated || remainingQueryRows() <
            remainingPolicySources * MAX_POLICY_SOURCE_ROWS +
            DOWNSTREAM_ROW_RESERVE) {
            capacityTruncated = true;
            check.status = 'Unavailable';
            check.notes = 'This source was not queried because query-row capacity was exhausted.';
            return check;
        }

        if (
            Test.isRunningTest() &&
            forceUnsupportedPolicySourcesForTest.contains(objectApiName)
        ) {
            check.status = 'Unavailable';
            check.notes = 'This source was forced unavailable for test coverage.';
            return check;
        }

        Schema.SObjectType sObjectType = Schema.getGlobalDescribe()
            .get(objectApiName);

        if (sObjectType == null) {
            check.status = 'Unavailable';
            check.notes = 'This source object is not available in the current Salesforce API surface.';
            return check;
        }

        try {
            Integer countValue = Database.queryWithBinds(
                    'SELECT Id FROM ' +
                        objectApiName +
                        ' LIMIT ' +
                        String.valueOf(MAX_POLICY_SOURCE_ROWS),
                    new Map<String, Object>(),
                    AccessLevel.USER_MODE
                )
                .size();
            check.recordCount = countValue;
            check.visiblePolicyArtefacts = countValue > 0;
            check.status = countValue > 0 ? 'Visible' : 'No records';
            check.notes = countValue > 0
                ? 'Read-only policy metadata was visible to this scanner.'
                : 'No visible policy metadata records were returned from this source.';
            return check;
        } catch (Exception ex) {
            check.status = 'Unavailable';
            check.notes = 'This source could not be queried safely in the current API/runtime.';
            return check;
        }
    }

    private static IdentitySummary buildSummary(
        List<PermissionGrantRecord> permissionGrantRecords,
        List<PolicySourceCheck> policySourceChecks
    ) {
        IdentitySummary summary = new IdentitySummary();
        summary.policySourceCount = policySourceChecks == null
            ? 0
            : policySourceChecks.size();

        if (policySourceChecks != null) {
            for (PolicySourceCheck check : policySourceChecks) {
                if (check == null) {
                    continue;
                }

                if (check.visiblePolicyArtefacts == true) {
                    summary.visiblePolicyArtefactCount += check.recordCount ==
                        null
                        ? 0
                        : check.recordCount;
                }

                if (normalise(check.status) == 'unavailable') {
                    summary.unsupportedPolicySourceCount++;
                }

                if (isLimitedSourceStatus(check.status)) {
                    summary.limitedPolicySourceCount++;
                }

                if (normalise(check.sourceKey) == 'permission_model') {
                    summary.permissionGrantSourceCoverageLimited = isLimitedSourceStatus(
                        check.status
                    );
                    summary.permissionGrantSourceCoverageStatus = check.status;
                    summary.permissionGrantSourceCoverageReason = check.notes;
                }
            }
        }

        for (PermissionGrantRecord record : permissionGrantRecords) {
            if (record == null || record.isActive != true) {
                continue;
            }

            if (record.mfaSensitive == true) {
                summary.mfaSensitivePermissionCount++;
            }

            if (record.broadLoginRisk != true) {
                continue;
            }

            String userKey = getUserKey(record);

            if (!summary.broadRiskUsersByKey.containsKey(userKey)) {
                UserRiskSummary userSummary = new UserRiskSummary();
                userSummary.userId = record.userId;
                userSummary.name = record.name;
                userSummary.username = record.username;
                userSummary.isActive = record.isActive;
                userSummary.userType = record.userType;
                userSummary.profileName = record.profileName;
                userSummary.lastLoginDate = record.lastLoginDate;
                summary.broadRiskUsersByKey.put(userKey, userSummary);
            }

            UserRiskSummary userSummary = summary.broadRiskUsersByKey.get(
                userKey
            );
            userSummary.permissionNames.add(getPermissionNameDisplay(record));
            userSummary.permissionSources.add(
                getPermissionSourceDisplay(record)
            );

            if (
                userSummary.lastLoginDate == null ||
                record.lastLoginDate == null
            ) {
                userSummary.lastLoginDate = record.lastLoginDate;
            } else if (record.lastLoginDate > userSummary.lastLoginDate) {
                userSummary.lastLoginDate = record.lastLoginDate;
            }
        }

        summary.policyDriftCount = capacityTruncated ||
            summary.visiblePolicyArtefactCount > 0
            ? 0
            : summary.broadRiskUsersByKey.size();
        return summary;
    }

    private static Integer insertMetrics(
        Id securityScanId,
        Date scanDate,
        IdentitySummary summary
    ) {
        List<Security_Metric__c> metrics = new List<Security_Metric__c>{
            buildMetric(
                securityScanId,
                scanDate,
                POLICY_CHECKED_METRIC_KEY,
                'Identity Policy Sources Checked',
                summary.policySourceCount,
                summary.limitedPolicySourceCount > 0
                    ? 'Low'
                    : getInfoSeverity(summary.policySourceCount),
                59
            )
        };

        if (
            shouldInsertGrantMetric(
                summary.mfaSensitivePermissionCount,
                summary
            )
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    MFA_SENSITIVE_PERMISSION_METRIC_KEY,
                    'Sensitive Identity Permission Grants',
                    summary.mfaSensitivePermissionCount,
                    summary.mfaSensitivePermissionCount > 0 ? 'Medium' : 'None',
                    60
                )
            );
        }

        if (
            shouldInsertGrantMetric(summary.broadRiskUsersByKey.size(), summary)
        ) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    BROAD_LOGIN_RISK_METRIC_KEY,
                    'Users With Broad Login Risk',
                    summary.broadRiskUsersByKey.size(),
                    summary.broadRiskUsersByKey.isEmpty() ? 'None' : 'High',
                    61
                )
            );
        }

        if (shouldInsertGrantMetric(summary.policyDriftCount, summary)) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    POLICY_DRIFT_METRIC_KEY,
                    'Identity Policy Drift Users',
                    summary.policyDriftCount,
                    summary.policyDriftCount > 0 ? 'High' : 'None',
                    62
                )
            );
        }

        Database.insert(metrics, AccessLevel.USER_MODE);
        return metrics.size();
    }

    private static Boolean shouldInsertGrantMetric(
        Integer count,
        IdentitySummary summary
    ) {
        return (count == null ? 0 : count) > 0 ||
            summary == null ||
            summary.permissionGrantSourceCoverageLimited != true;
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
            'Identity posture summary generated from safe Salesforce metadata and permission posture checks. ' +
            'No secrets, tokens, session identifiers, authentication headers, private keys, certificate bodies or raw IP addresses are stored. ' +
            'Salesforce-side identity policy visibility may be limited, and this advisory scanner does not prove the presence or absence of external identity controls.';
        metricRecord.Recommendation__c = 'Review Salesforce-side identity policy coverage and identity-sensitive permissions manually through an approved process.';
        return metricRecord;
    }

    private static Integer insertDetailRows(
        Id securityScanId,
        Date scanDate,
        IdentitySummary summary,
        List<PolicySourceCheck> policySourceChecks,
        List<PermissionGrantRecord> permissionGrantRecords
    ) {
        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();
        String broadRiskFindingKey = buildAggregateFindingKey(
            BROAD_LOGIN_REVIEW_RULE_KEY,
            scanDate
        );
        String policyDriftFindingKey = buildAggregateFindingKey(
            POLICY_DRIFT_RULE_KEY,
            scanDate
        );

        for (PolicySourceCheck check : policySourceChecks) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            details.add(buildPolicySourceDetail(securityScanId, check));
        }

        for (PermissionGrantRecord record : permissionGrantRecords) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            if (record == null || record.mfaSensitive != true) {
                continue;
            }

            details.add(buildSensitivePermissionDetail(securityScanId, record));
        }

        for (
            UserRiskSummary userSummary : summary.broadRiskUsersByKey.values()
        ) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            details.add(
                buildBroadRiskDetail(
                    securityScanId,
                    userSummary,
                    summary.visiblePolicyArtefactCount,
                    broadRiskFindingKey
                )
            );
        }

        if (summary.policyDriftCount > 0) {
            for (
                UserRiskSummary userSummary : summary.broadRiskUsersByKey.values()
            ) {
                if (details.size() >= MAX_DETAIL_ROWS) {
                    break;
                }

                details.add(
                    buildPolicyDriftDetail(
                        securityScanId,
                        userSummary,
                        policyDriftFindingKey
                    )
                );
            }
        }

        details = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
            details
        );
        List<Security_Scan_Detail__c> pinned = new List<Security_Scan_Detail__c>();
        for (Security_Scan_Detail__c detail : details) {
            if (
                detail.DetailType__c == 'Identity Policy Check' &&
                pinned.size() < 4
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
            4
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

    private static Security_Scan_Detail__c buildPolicySourceDetail(
        Id securityScanId,
        PolicySourceCheck check
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.OBSERVED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildPolicySourceDetailKey(securityScanId, check);
        detail.Section__c = SECTION;
        detail.MetricKey__c = POLICY_CHECKED_METRIC_KEY;
        detail.DetailType__c = 'Identity Policy Check';
        detail.SubjectName__c = safeDisplayValue(
            check == null ? null : check.sourceLabel,
            255,
            'Identity policy source'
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
            'Identity policy source'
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
            check == null ? null : check.notes,
            255
        );
        detail.LoginType__c = 'Policy source';
        detail.ApiType__c = safeDetailText(
            check == null ? null : check.sourceObjectApiName,
            80
        );
        detail.Platform__c = check != null &&
            check.visiblePolicyArtefacts == true
            ? 'Visible policy artefacts'
            : 'Visibility check only';
        detail.RiskLevel__c = isLimitedSourceStatus(
                check == null ? null : check.status
            )
            ? 'Low'
            : 'Info';
        detail.Evidence__c =
            'Identity policy source check. Source=' +
            safeDisplayValue(
                check == null ? null : check.sourceLabel,
                255,
                'Identity policy source'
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
            '; Notes=' +
            safeDisplayValue(
                check == null ? null : check.notes,
                255,
                'Not captured'
            ) +
            '. No secrets, tokens, session identifiers, authentication headers, private keys, certificate bodies or raw IP addresses are stored.';
        detail.Recommendation__c = 'Review the visible Salesforce-side identity control source manually. This scanner does not change identity policy settings.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Scan_Detail__c buildSensitivePermissionDetail(
        Id securityScanId,
        PermissionGrantRecord record
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.OBSERVED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildPermissionGrantDetailKey(
            securityScanId,
            MFA_SENSITIVE_PERMISSION_METRIC_KEY,
            record
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = MFA_SENSITIVE_PERMISSION_METRIC_KEY;
        detail.DetailType__c = 'Sensitive Identity Permission';
        detail.SubjectUser__c = record.userId;
        detail.SubjectName__c = getUserDisplayName(record);
        detail.SubjectUsername__c = getUsernameDisplay(record);
        detail.UserActive__c = record.isActive;
        detail.ProfileName__c = getProfileDisplay(record);
        detail.UserType__c = getUserTypeDisplay(record);
        detail.SourceObjectApiName__c = getPermissionSourceObjectApiName(
            record
        );
        detail.SourceRecordName__c = getPermissionSourceRecordName(record);
        detail.Status__c = 'Observed';
        detail.LastObservedAt__c = record.lastLoginDate;
        detail.Count__c = 1;
        detail.Application__c = 'Identity-sensitive permission grant observed.';
        detail.LoginType__c = getPermissionSourceDisplay(record);
        detail.ApiType__c = getPermissionNameDisplay(record);
        detail.Platform__c = record.permissionSource == 'Permission Set'
            ? safeDisplayValue(
                  record.permissionSetName,
                  80,
                  'Permission set source'
              )
            : safeDisplayValue(record.profileName, 80, 'Profile source');
        detail.RiskLevel__c = record.broadLoginRisk == true ? 'High' : 'Medium';
        detail.Evidence__c =
            'Sensitive identity permission grant observed. User=' +
            getUserDisplayName(record) +
            '; Username=' +
            getUsernameDisplay(record) +
            '; Profile=' +
            getProfileDisplay(record) +
            '; UserType=' +
            getUserTypeDisplay(record) +
            '; LastLoginDate=' +
            String.valueOf(record.lastLoginDate) +
            '; Permission=' +
            getPermissionNameDisplay(record) +
            '; Source=' +
            getPermissionSourceDisplay(record) +
            '; PermissionSet=' +
            safeDisplayValue(record.permissionSetName, 255, 'Not captured') +
            '. No secrets, tokens, session identifiers, authentication headers, private keys, certificate bodies or raw IP addresses are stored.';
        detail.Recommendation__c = 'Review whether this permission grant needs stronger identity assurance or narrower scope through an approved manual process.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Scan_Detail__c buildBroadRiskDetail(
        Id securityScanId,
        UserRiskSummary userSummary,
        Integer visiblePolicyArtefactCount,
        String findingKey
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildUserSummaryDetailKey(
            securityScanId,
            BROAD_LOGIN_RISK_METRIC_KEY,
            userSummary
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = BROAD_LOGIN_RISK_METRIC_KEY;
        detail.FindingKey__c = findingKey;
        detail.DetailType__c = 'Broad Login Risk User';
        detail.SubjectUser__c = userSummary.userId;
        detail.SubjectName__c = safeDisplayValue(
            userSummary.name,
            255,
            'Unknown user'
        );
        detail.SubjectUsername__c = safeDisplayValue(
            userSummary.username,
            255,
            'Unknown username'
        );
        detail.UserActive__c = userSummary.isActive;
        detail.ProfileName__c = safeDisplayValue(
            userSummary.profileName,
            255,
            'Unknown profile'
        );
        detail.UserType__c = safeDisplayValue(
            userSummary.userType,
            255,
            'Unknown user type'
        );
        detail.SourceObjectApiName__c = 'User';
        detail.SourceRecordName__c = safeDisplayValue(
            userSummary.name,
            255,
            'Unknown user'
        );
        detail.Status__c = 'Review required';
        detail.LastObservedAt__c = userSummary.lastLoginDate;
        detail.Count__c = userSummary.permissionNames.size();
        detail.Application__c = 'Broad login risk inferred from identity-sensitive permission posture.';
        detail.LoginType__c = safeJoin(
            userSummary.permissionSources,
            80,
            'Unknown source'
        );
        detail.ApiType__c = safeJoin(
            userSummary.permissionNames,
            80,
            'Unknown permission'
        );
        detail.Platform__c =
            'Visible policy artefacts=' +
            String.valueOf(visiblePolicyArtefactCount);
        detail.RiskLevel__c = 'High';
        detail.Evidence__c =
            'Broad login risk inferred from direct Salesforce permissions. User=' +
            safeDisplayValue(userSummary.name, 255, 'Unknown user') +
            '; Username=' +
            safeDisplayValue(userSummary.username, 255, 'Unknown username') +
            '; Profile=' +
            safeDisplayValue(userSummary.profileName, 255, 'Unknown profile') +
            '; UserType=' +
            safeDisplayValue(userSummary.userType, 255, 'Unknown user type') +
            '; LastLoginDate=' +
            String.valueOf(userSummary.lastLoginDate) +
            '; Permissions=' +
            safeJoin(userSummary.permissionNames, 255, 'None observed') +
            '; Sources=' +
            safeJoin(userSummary.permissionSources, 255, 'None observed') +
            '; VisiblePolicyArtefacts=' +
            String.valueOf(visiblePolicyArtefactCount) +
            '. This advisory result does not prove the presence or absence of external identity controls.';
        detail.Recommendation__c = 'Review this user for direct Salesforce login posture and identity assurance coverage through an approved manual process.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Scan_Detail__c buildPolicyDriftDetail(
        Id securityScanId,
        UserRiskSummary userSummary,
        String findingKey
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.POLICY_DRIFT
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildUserSummaryDetailKey(
            securityScanId,
            POLICY_DRIFT_METRIC_KEY,
            userSummary
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = POLICY_DRIFT_METRIC_KEY;
        detail.FindingKey__c = findingKey;
        detail.DetailType__c = 'Identity Policy Drift User';
        detail.SubjectUser__c = userSummary.userId;
        detail.SubjectName__c = safeDisplayValue(
            userSummary.name,
            255,
            'Unknown user'
        );
        detail.SubjectUsername__c = safeDisplayValue(
            userSummary.username,
            255,
            'Unknown username'
        );
        detail.UserActive__c = userSummary.isActive;
        detail.ProfileName__c = safeDisplayValue(
            userSummary.profileName,
            255,
            'Unknown profile'
        );
        detail.UserType__c = safeDisplayValue(
            userSummary.userType,
            255,
            'Unknown user type'
        );
        detail.SourceObjectApiName__c = 'User';
        detail.SourceRecordName__c = safeDisplayValue(
            userSummary.name,
            255,
            'Unknown user'
        );
        detail.Status__c = 'Policy drift review';
        detail.LastObservedAt__c = userSummary.lastLoginDate;
        detail.Count__c = userSummary.permissionNames.size();
        detail.Application__c = 'Scanner baseline requires visible Salesforce-side identity policy evidence when broad login-risk access exists.';
        detail.LoginType__c = safeJoin(
            userSummary.permissionSources,
            80,
            'Unknown source'
        );
        detail.ApiType__c = safeJoin(
            userSummary.permissionNames,
            80,
            'Unknown permission'
        );
        detail.Platform__c = 'Visible policy artefacts=0';
        detail.RiskLevel__c = 'High';
        detail.Evidence__c =
            'Policy drift review. User=' +
            safeDisplayValue(userSummary.name, 255, 'Unknown user') +
            '; Username=' +
            safeDisplayValue(userSummary.username, 255, 'Unknown username') +
            '; Permissions=' +
            safeJoin(userSummary.permissionNames, 255, 'None observed') +
            '; Sources=' +
            safeJoin(userSummary.permissionSources, 255, 'None observed') +
            '; VisiblePolicyArtefacts=0.' +
            ' This means sensitive access was not clearly covered by detected Salesforce-side identity policy artefacts in this scan and does not confirm absence of external controls.';
        detail.Recommendation__c = 'Confirm direct Salesforce login posture and identity assurance coverage manually before treating this access posture as acceptable.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static void sanitiseDetailRows(
        List<Security_Scan_Detail__c> detailRows
    ) {
        for (Security_Scan_Detail__c detail : detailRows) {
            detail.SubjectName__c = safeDetailText(detail.SubjectName__c, 255);
            detail.SubjectUsername__c = safeDetailText(
                detail.SubjectUsername__c,
                255
            );
            detail.ProfileName__c = safeDetailText(detail.ProfileName__c, 255);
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
        IdentitySummary summary,
        List<PolicySourceCheck> policySourceChecks
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();

        if (shouldInsertVisibilityLimitedFinding(summary)) {
            findings.add(
                buildAggregateFinding(
                    securityScanId,
                    scanDate,
                    VISIBILITY_LIMITED_RULE_KEY,
                    'Salesforce-side identity policy visibility is limited',
                    'Medium',
                    buildVisibilityLimitedEvidence(summary),
                    'Review direct Salesforce login controls and identity assurance coverage manually. No settings were changed by this scanner.',
                    SecurityEvidenceType.INFERRED
                )
            );
        } else if (
            summary.visiblePolicyArtefactCount == 0 &&
            summary.mfaSensitivePermissionCount > 0
        ) {
            findings.add(
                buildAggregateFinding(
                    securityScanId,
                    scanDate,
                    DIRECT_LOGIN_REVIEW_RULE_KEY,
                    'Direct Salesforce login policy posture requires review',
                    'Medium',
                    'No visible AuthConfig, Login Discovery or SAML policy artefacts were detected during this read-only scan. ' +
                        'SensitivePermissionGrants=' +
                        summary.mfaSensitivePermissionCount +
                        '. This does not confirm absence of external identity controls.',
                    'Review direct Salesforce login posture and identity assurance coverage manually before relying on this access model.',
                    SecurityEvidenceType.INFERRED
                )
            );
        }

        if (!summary.broadRiskUsersByKey.isEmpty()) {
            findings.add(
                buildAggregateFinding(
                    securityScanId,
                    scanDate,
                    BROAD_LOGIN_REVIEW_RULE_KEY,
                    'High-risk permissions may require stronger identity assurance',
                    'High',
                    'High-risk login exposure was inferred from Salesforce permission posture. ' +
                        'ImpactedUsers=' +
                        summary.broadRiskUsersByKey.size() +
                        '; SensitivePermissionGrants=' +
                        summary.mfaSensitivePermissionCount +
                        '; VisiblePolicyArtefacts=' +
                        summary.visiblePolicyArtefactCount +
                        '. This scan does not prove the presence or absence of external identity controls.',
                    'Review these users for direct login exposure and identity assurance coverage manually.',
                    SecurityEvidenceType.INFERRED
                )
            );
        }

        if (summary.policyDriftCount > 0) {
            findings.add(
                buildAggregateFinding(
                    securityScanId,
                    scanDate,
                    POLICY_DRIFT_RULE_KEY,
                    'Sensitive access is not clearly covered by detected Salesforce identity policy',
                    'High',
                    'Scanner baseline expects visible Salesforce-side identity policy evidence when broad login-risk access exists. ' +
                        'VisiblePolicyArtefacts=0; ImpactedUsers=' +
                        summary.policyDriftCount +
                        '. This does not confirm absence of external controls.',
                    'Confirm the intended direct Salesforce login posture and identity assurance coverage manually before accepting this exposure.',
                    SecurityEvidenceType.POLICY_DRIFT
                )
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
        finding.SourceObjectApiName__c = 'Profile/PermissionSet';
        finding.SourceRecordName__c = 'Identity posture';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static Boolean shouldInsertVisibilityLimitedFinding(
        IdentitySummary summary
    ) {
        return summary != null &&
            (summary.unsupportedPolicySourceCount > 0 ||
            summary.permissionGrantSourceCoverageLimited == true);
    }

    private static String buildVisibilityLimitedEvidence(
        IdentitySummary summary
    ) {
        String evidence =
            'Salesforce-side identity policy visibility was limited by unavailable policy sources or incomplete identity-sensitive grant coverage. ' +
            'UnsupportedSources=' +
            String.valueOf(
                summary == null ? null : summary.unsupportedPolicySourceCount
            ) +
            '; SensitivePermissionGrants=' +
            String.valueOf(
                summary == null ? null : summary.mfaSensitivePermissionCount
            ) +
            '; VisiblePolicyArtefacts=' +
            String.valueOf(
                summary == null ? null : summary.visiblePolicyArtefactCount
            );

        if (
            summary != null &&
            summary.permissionGrantSourceCoverageLimited == true
        ) {
            evidence +=
                '; GrantCoverageStatus=' +
                safeDisplayValue(
                    summary.permissionGrantSourceCoverageStatus,
                    255,
                    'Limited'
                ) +
                '; GrantCoverageReason=' +
                safeDisplayValue(
                    summary.permissionGrantSourceCoverageReason,
                    255,
                    'Not captured'
                );
        }

        return evidence +
            '. This scan does not prove the presence or absence of external identity controls.';
    }

    private static void recordMissingGrantDescriptorCoverage(
        PermissionGrantCollectionResult collectionResult,
        String grantSource,
        List<PermissionDescriptor> availableDescriptors
    ) {
        List<String> missingLabels = getMissingDescriptorLabels(
            availableDescriptors
        );

        if (!missingLabels.isEmpty()) {
            recordGrantCoverageBlocker(
                collectionResult,
                grantSource,
                grantSource +
                    ' identity-sensitive permission visibility was incomplete, so ' +
                    grantSource +
                    ' grant coverage remained limited for this scan. Missing=' +
                    String.join(missingLabels, ', ') +
                    '.'
            );
        }
    }

    private static void recordGrantCoverageBlocker(
        PermissionGrantCollectionResult collectionResult,
        String grantSource,
        String reason
    ) {
        if (
            collectionResult == null ||
            String.isBlank(grantSource) ||
            String.isBlank(reason)
        ) {
            return;
        }

        if (grantSource == 'Profile') {
            collectionResult.profileGrantCoverageLimited = true;
            collectionResult.profileGrantCoverageReason = mergeCoverageReason(
                collectionResult.profileGrantCoverageReason,
                reason
            );
            return;
        }

        collectionResult.permissionSetGrantCoverageLimited = true;
        collectionResult.permissionSetGrantCoverageReason = mergeCoverageReason(
            collectionResult.permissionSetGrantCoverageReason,
            reason
        );
    }

    private static String mergeCoverageReason(
        String existingReason,
        String nextReason
    ) {
        if (String.isBlank(existingReason)) {
            return nextReason;
        }

        if (existingReason.contains(nextReason)) {
            return existingReason;
        }

        return safeDetailText(existingReason + ' ' + nextReason, 32000);
    }

    private static String buildPermissionGrantCoverageNotes(
        PermissionGrantCollectionResult collectionResult
    ) {
        List<String> notes = new List<String>();

        if (
            collectionResult != null &&
            collectionResult.profileGrantCoverageLimited == true
        ) {
            notes.add(
                'ProfileReason=' +
                safeDisplayValue(
                    collectionResult.profileGrantCoverageReason,
                    255,
                    'Not captured'
                )
            );
        }

        if (
            collectionResult != null &&
            collectionResult.permissionSetGrantCoverageLimited == true
        ) {
            notes.add(
                'PermissionSetReason=' +
                safeDisplayValue(
                    collectionResult.permissionSetGrantCoverageReason,
                    255,
                    'Not captured'
                )
            );
        }

        return 'Profile or Permission Set grant coverage was partially limited for this scan. ' +
            String.join(notes, '; ') +
            '.';
    }

    private static List<String> getMissingDescriptorLabels(
        List<PermissionDescriptor> availableDescriptors
    ) {
        Set<String> availableLabels = new Set<String>();

        for (PermissionDescriptor descriptor : availableDescriptors) {
            if (descriptor != null && !String.isBlank(descriptor.label)) {
                availableLabels.add(descriptor.label);
            }
        }

        List<String> missingLabels = new List<String>();

        for (PermissionDescriptor descriptor : buildPermissionDescriptors()) {
            if (
                descriptor != null &&
                !String.isBlank(descriptor.label) &&
                !availableLabels.contains(descriptor.label)
            ) {
                missingLabels.add(descriptor.label);
            }
        }

        return missingLabels;
    }

    private static Boolean isLimitedSourceStatus(String status) {
        String normalisedStatus = normalise(status);
        return normalisedStatus == 'partial' ||
            normalisedStatus == 'unavailable';
    }

    private static List<PermissionDescriptor> getAvailablePermissionDescriptors(
        String objectApiName
    ) {
        Map<String, Schema.SObjectField> fieldMap = getFieldMap(objectApiName);
        List<PermissionDescriptor> descriptors = new List<PermissionDescriptor>();

        for (PermissionDescriptor descriptor : buildPermissionDescriptors()) {
            if (fieldMap.containsKey(descriptor.fieldName)) {
                descriptors.add(descriptor);
            }
        }

        return descriptors;
    }

    private static List<PermissionDescriptor> buildPermissionDescriptors() {
        List<PermissionDescriptor> descriptors = new List<PermissionDescriptor>();
        descriptors.add(
            buildDescriptor(
                'Manage Users',
                'PermissionsManageUsers',
                true,
                true
            )
        );
        descriptors.add(
            buildDescriptor(
                'Reset User Passwords and Unlock Users',
                'PermissionsResetPasswords',
                true,
                true
            )
        );
        descriptors.add(
            buildDescriptor(
                'Manage Profiles and Permission Sets',
                'PermissionsManageProfilesPermissionsets',
                true,
                true
            )
        );
        descriptors.add(
            buildDescriptor(
                'View All Users',
                'PermissionsViewAllUsers',
                true,
                true
            )
        );
        descriptors.add(
            buildDescriptor(
                'Modify All Data',
                'PermissionsModifyAllData',
                true,
                true
            )
        );
        descriptors.add(
            buildDescriptor(
                'Manage Login Access Policies',
                'PermissionsManageLoginAccessPolicies',
                true,
                true
            )
        );
        return descriptors;
    }

    private static PermissionDescriptor buildDescriptor(
        String label,
        String fieldName,
        Boolean broadLoginRisk,
        Boolean mfaSensitive
    ) {
        PermissionDescriptor descriptor = new PermissionDescriptor();
        descriptor.label = label;
        descriptor.fieldName = fieldName;
        descriptor.broadLoginRisk = broadLoginRisk;
        descriptor.mfaSensitive = mfaSensitive;
        return descriptor;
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

    private static String getPermissionSetDisplayName(
        SObject permissionSetRow
    ) {
        String label = readString(permissionSetRow, 'Label');
        String name = readString(permissionSetRow, 'Name');
        return String.isBlank(label)
            ? safeDisplayValue(name, 255, 'Unnamed permission set')
            : safeDisplayValue(label, 255, 'Unnamed permission set');
    }

    private static String readString(SObject row, String fieldName) {
        try {
            Object value = row == null ? null : row.get(fieldName);
            return value == null ? null : String.valueOf(value);
        } catch (Exception ex) {
            return null;
        }
    }

    private static String getUserKey(PermissionGrantRecord record) {
        return record == null
            ? 'unknown-user'
            : (String.isBlank(record.username)
                  ? String.valueOf(record.userId)
                  : record.username);
    }

    private static String getUserDisplayName(PermissionGrantRecord record) {
        return safeDisplayValue(
            record == null ? null : record.name,
            255,
            'Unknown user'
        );
    }

    private static String getUsernameDisplay(PermissionGrantRecord record) {
        return safeDisplayValue(
            record == null ? null : record.username,
            255,
            'Unknown username'
        );
    }

    private static String getProfileDisplay(PermissionGrantRecord record) {
        return safeDisplayValue(
            record == null ? null : record.profileName,
            255,
            'Unknown profile'
        );
    }

    private static String getUserTypeDisplay(PermissionGrantRecord record) {
        return safeDisplayValue(
            record == null ? null : record.userType,
            255,
            'Unknown user type'
        );
    }

    private static String getPermissionSourceDisplay(
        PermissionGrantRecord record
    ) {
        return safeDisplayValue(
            record == null ? null : record.permissionSource,
            255,
            'Unknown source'
        );
    }

    private static String getPermissionNameDisplay(
        PermissionGrantRecord record
    ) {
        return safeDisplayValue(
            record == null ? null : record.permissionName,
            255,
            'Unknown permission'
        );
    }

    private static String getPermissionSourceObjectApiName(
        PermissionGrantRecord record
    ) {
        return record != null &&
            record.permissionSource == 'Permission Set'
            ? 'PermissionSet'
            : 'Profile';
    }

    private static String getPermissionSourceRecordName(
        PermissionGrantRecord record
    ) {
        if (record != null && record.permissionSource == 'Permission Set') {
            return safeDisplayValue(
                record.permissionSetName,
                255,
                'Permission set source'
            );
        }

        return safeDisplayValue(
            record == null ? null : record.profileName,
            255,
            'Profile source'
        );
    }

    private static String buildPolicySourceDetailKey(
        Id securityScanId,
        PolicySourceCheck check
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            POLICY_CHECKED_METRIC_KEY +
            '|' +
            String.valueOf(check == null ? null : check.sourceKey) +
            '|' +
            String.valueOf(check == null ? null : check.status);
        return POLICY_CHECKED_METRIC_KEY + ':' + buildDigest(source).left(40);
    }

    private static String buildPermissionGrantDetailKey(
        Id securityScanId,
        String metricKey,
        PermissionGrantRecord record
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            metricKey +
            '|' +
            getUserKey(record) +
            '|' +
            getPermissionNameDisplay(record) +
            '|' +
            getPermissionSourceDisplay(record) +
            '|' +
            String.valueOf(record == null ? null : record.permissionSetId);
        return metricKey + ':' + buildDigest(source).left(40);
    }

    private static String buildUserSummaryDetailKey(
        Id securityScanId,
        String metricKey,
        UserRiskSummary userSummary
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            metricKey +
            '|' +
            String.valueOf(userSummary == null ? null : userSummary.userId) +
            '|' +
            String.valueOf(userSummary == null ? null : userSummary.username);
        return metricKey + ':' + buildDigest(source).left(40);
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

    private static String getInfoSeverity(Integer value) {
        return value == null || value == 0 ? 'None' : 'Info';
    }

    private static String normalise(String value) {
        return String.isBlank(value) ? '' : value.trim().toLowerCase();
    }
}
