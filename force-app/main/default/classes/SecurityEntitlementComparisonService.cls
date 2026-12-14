public inherited sharing class SecurityEntitlementComparisonService {
    private static final Set<String> SUCCESSFUL_SCAN_STATUSES = new Set<String>{
        'Completed',
        'Completed With Warnings'
    };
    private static final String SECTION = 'Entitlements';
    private static final String CATEGORY = 'Other';
    private static final String STATUS_MISSING_ACCESS = 'Missing Access';
    private static final String STATUS_UNEXPECTED_ACCESS = 'Unexpected Access';
    private static final String STATUS_OVER_LICENSED = 'Over-Licensed';
    private static final String ENTITLEMENT_TYPE_CONNECTED_APP = 'Connected App';
    private static final String ENTITLEMENT_TYPE_PACKAGE = 'Package Licence';
    private static final String ENTITLEMENT_TYPE_PERMISSION_SET = 'Permission Set Licence';
    private static final String ENTITLEMENT_TYPE_USER_LICENCE = 'Salesforce User Licence';
    private static final String ENTITLEMENT_TYPE_OTHER = 'Other';
    private static final String METRIC_KEY_MISSING_ACCESS = 'entitlement.missing_access_count';
    private static final String METRIC_KEY_UNEXPECTED_ACCESS = 'entitlement.unexpected_access_count';
    private static final String METRIC_KEY_OVER_LICENSED = 'entitlement.over_licensed_user_count';
    private static final String METRIC_KEY_WARNING = 'entitlement.warning_count';
    private static final String OAUTH_METRIC_KEY = 'oauth.active_token_count';
    private static final Integer MAX_ACTIVE_USERS = 5000;
    private static final Integer MAX_SOURCE_ROWS = 5000;
    private static final Integer MAX_POLICY_ROWS = 5000;
    private static final Integer MAX_ROLE_SUMMARIES = 100;
    private static final Integer MAX_USER_DELTAS = 500;
    private static final Integer MAX_WARNINGS = 20;
    private static final Integer MAX_ROLE_DETAILS = 250;
    private static final Integer MAX_LIVE_ASSIGNMENT_ROWS_PER_FAMILY = 1000;
    private static final Integer LIVE_ASSIGNMENT_QUERY_ROW_RESERVE = 2000;
    private static final String UNAVAILABLE_READ_MESSAGE =
        'Entitlement comparison is unavailable because required data could not be read safely.';
    private static final String CONNECTED_APP_DEFERRED_WARNING =
        'Connected App entitlement evidence was deferred because required data could not be read safely.';

    @TestVisible
    private static List<String> testFunctionalRoleFieldCandidates;
    @TestVisible
    private static List<UserContext> testActiveUsers;
    @TestVisible
    private static Integer testExcludedActiveUsersWithoutRole;
    @TestVisible
    private static List<ActualAccessRecord> testConnectedAppAccessRecords;
    @TestVisible
    private static List<ActualAccessRecord> testPackageAccessRecords;
    @TestVisible
    private static List<ActualAccessRecord> testPermissionSetAccessRecords;
    @TestVisible
    private static List<ActualAccessRecord> testSalesforceUserLicenceAccessRecords;
    @TestVisible
    private static Integer testLiveAssignmentRowBudget;
    @TestVisible
    private static Set<String> testInaccessibleLiveAssignmentSources;
    @TestVisible
    private static Set<String> testFailingLiveAssignmentQueries;
    @TestVisible
    private static Integer testPackageAssignmentQueryCount;
    @TestVisible
    private static Integer testPermissionSetAssignmentQueryCount;
    @TestVisible
    private static String testPackageAssignmentQueryText;
    @TestVisible
    private static String testPermissionSetAssignmentQueryText;

    private class LiveAssignmentQueryTestException extends Exception {
    }

    public class EntitlementComparisonResult {
        @AuraEnabled
        public Id scanId;
        @AuraEnabled
        public Id sourceOrgId;
        @AuraEnabled
        public Integer activeUserCount;
        @AuraEnabled
        public Integer roleCount;
        @AuraEnabled
        public Integer policyAssetCount;
        @AuraEnabled
        public Integer missingAccessCount;
        @AuraEnabled
        public Integer unexpectedAccessCount;
        @AuraEnabled
        public Integer overLicensedUserCount;
        @AuraEnabled
        public Boolean truncated;
        @AuraEnabled
        public List<RoleSummary> roleSummaries;
        @AuraEnabled
        public List<UserEntitlementDelta> userDeltas;
        @AuraEnabled
        public List<String> warnings;
    }

    public class RoleSummary {
        @AuraEnabled
        public String functionalRole;
        @AuraEnabled
        public Integer activeUserCount;
        @AuraEnabled
        public Integer expectedAssetCount;
        @AuraEnabled
        public Integer missingAccessCount;
        @AuraEnabled
        public Integer unexpectedAccessCount;
        @AuraEnabled
        public Integer overLicensedUserCount;
    }

    public class UserEntitlementDelta {
        @AuraEnabled
        public Id userId;
        @AuraEnabled
        public String userName;
        @AuraEnabled
        public String functionalRole;
        @AuraEnabled
        public Id assetId;
        @AuraEnabled
        public String assetName;
        @AuraEnabled
        public String entitlementType;
        @AuraEnabled
        public String status;
        @AuraEnabled
        public String evidenceType;
        @AuraEnabled
        public String summary;
        public String assetKeyInternal;
    }

    private class FunctionalRoleFieldResolution {
        String fieldApiName;
        List<String> warnings = new List<String>();
    }

    @TestVisible
    public class UserContext {
        public Id userId;
        public String userName;
        public String functionalRole;
        public String functionalRoleKey;
        public String salesforceUserLicenseName;
    }

    private class PolicyContext {
        Map<Id, AssetPolicyContext> assetById = new Map<Id, AssetPolicyContext>();
        Map<String, Set<Id>> expectedAssetIdsByRoleKey = new Map<String, Set<Id>>();
        Map<String, String> roleDisplayByKey = new Map<String, String>();
        Set<String> configuredRoleKeys = new Set<String>();
        Set<Id> configuredAssetIds = new Set<Id>();
        Set<String> configuredEntitlementTypes = new Set<String>();
    }

    private class AssetPolicyContext {
        Id assetId;
        String assetName;
        String assetKey;
        String entitlementType = ENTITLEMENT_TYPE_OTHER;
        Boolean controlled = false;
        Boolean hasPolicy = false;
        Boolean hasExplicitPolicyRows = false;
        Set<String> expectedRoleKeys = new Set<String>();
        Set<String> policyRoleKeys = new Set<String>();
        Set<String> sourceRecordIds = new Set<String>();
        Set<String> sourceRecordNames = new Set<String>();
    }

    @TestVisible
    public class ActualAccessRecord {
        public Id userId;
        public String userName;
        public String functionalRole;
        public String functionalRoleKey;
        public Id assetId;
        public String assetName;
        public String assetKey;
        public String entitlementType;
        public String summary;
        public String evidenceType;
    }

    private class RoleAccumulator {
        String functionalRole;
        Integer activeUserCount = 0;
        Integer expectedAssetCount = 0;
        Integer missingAccessCount = 0;
        Integer unexpectedAccessCount = 0;
        Set<Id> overLicensedUserIds = new Set<Id>();
    }

    private class RoleAssetAccumulator {
        String functionalRole;
        String assetName;
        String assetKey;
        String entitlementType;
        Integer missingAccessCount = 0;
        Integer unexpectedAccessCount = 0;
        Set<Id> overLicensedUserIds = new Set<Id>();
    }

    public static EntitlementComparisonResult compareLatest() {
        return compareLatestInternal(false);
    }

    public static EntitlementComparisonResult compareForScan(Id scanId) {
        return compareForScanInternal(scanId, false);
    }

    public static EntitlementComparisonResult previewPolicyCoverage(Id scanId) {
        return compareForScanInternal(scanId, false);
    }

    @TestVisible
    static EntitlementComparisonResult compareLatestInternal(
        Boolean persistOutput
    ) {
        Security_Scan__c latestScan;
        try {
            latestScan = queryLatestCompletedLocalScan();
        } catch (QueryException ex) {
            throw unavailableReadException();
        }
        if (latestScan == null) {
            EntitlementComparisonResult emptyResult = initialiseResult();
            addWarning(
                emptyResult,
                'No completed scan was found for the current local source org.'
            );
            return emptyResult;
        }

        EntitlementComparisonResult result = compareForScanInternal(
            latestScan.Id,
            persistOutput
        );

        if (
            latestScan.Source_Org__c == null &&
            latestScan.SourceOrgId__c == UserInfo.getOrganizationId()
        ) {
            addWarning(
                result,
                'Using a legacy scan without Source_Org__c lookup context.'
            );
        }

        return result;
    }

    @TestVisible
    static EntitlementComparisonResult compareForScanInternal(
        Id scanId,
        Boolean persistOutput
    ) {
        if (scanId == null) {
            EntitlementComparisonResult emptyResult = initialiseResult();
            addWarning(emptyResult, 'scanId is required.');
            return emptyResult;
        }

        Security_Scan__c scanRecord;
        FunctionalRoleFieldResolution fieldResolution;
        PolicyContext policyContext;
        List<UserContext> activeUsers;
        String sourceOrgKey;
        EntitlementComparisonResult result = initialiseResult();
        try {
            scanRecord = queryScan(scanId);
            if (scanRecord == null) {
                addWarning(
                    result,
                    'The requested scan was not found or is not accessible.'
                );
                return result;
            }

            result.scanId = scanRecord.Id;
            result.sourceOrgId = scanRecord.Source_Org__c;
            if (
                SecurityObservatoryExposurePolicy.isTopIssues(
                    scanRecord.EffectiveEvidenceLevel__c
                )
            ) {
                addWarning(
                    result,
                    'Top Issues retention depth was reached by design. Exhaustive licence-assignment inventory was not retained, so entitlement absence and removal are not inferred.'
                );
                return result;
            }

            sourceOrgKey = resolveSourceOrgKey(scanRecord);
            fieldResolution = resolveFunctionalRoleField();
            mergeWarnings(result, fieldResolution.warnings);
            policyContext = buildPolicyContext(sourceOrgKey, result);
            result.policyAssetCount = policyContext.configuredAssetIds.size();
            activeUsers = loadActiveUsers(fieldResolution.fieldApiName, result);
        } catch (QueryException ex) {
            throw unavailableReadException();
        }
        result.activeUserCount = activeUsers.size();

        Map<Id, UserContext> activeUsersById = new Map<Id, UserContext>();
        Map<String, List<UserContext>> usersByRoleKey = new Map<String, List<UserContext>>();

        for (UserContext userContext : activeUsers) {
            activeUsersById.put(userContext.userId, userContext);

            if (!usersByRoleKey.containsKey(userContext.functionalRoleKey)) {
                usersByRoleKey.put(
                    userContext.functionalRoleKey,
                    new List<UserContext>()
                );
            }

            usersByRoleKey.get(userContext.functionalRoleKey).add(userContext);
            policyContext.roleDisplayByKey.put(
                userContext.functionalRoleKey,
                String.isBlank(userContext.functionalRole)
                    ? policyContext.roleDisplayByKey.get(
                          userContext.functionalRoleKey
                      )
                    : userContext.functionalRole
            );
        }

        Set<String> availableEntitlementTypes = new Set<String>();
        Map<String, ActualAccessRecord> actualAccessByKey = collectActualAccess(
            scanRecord,
            sourceOrgKey,
            policyContext,
            activeUsersById,
            result,
            availableEntitlementTypes
        );

        Map<String, RoleAccumulator> roleAccumulators = new Map<String, RoleAccumulator>();
        Map<String, RoleAssetAccumulator> roleAssetAccumulators = new Map<String, RoleAssetAccumulator>();
        List<UserEntitlementDelta> allUserDeltas = new List<UserEntitlementDelta>();
        Set<Id> overLicensedUserIds = new Set<Id>();

        applyMissingAccessComparison(
            policyContext,
            usersByRoleKey,
            activeUsersById,
            actualAccessByKey,
            availableEntitlementTypes,
            roleAccumulators,
            roleAssetAccumulators,
            allUserDeltas
        );

        applyActualAccessComparison(
            policyContext,
            actualAccessByKey,
            roleAccumulators,
            roleAssetAccumulators,
            allUserDeltas,
            overLicensedUserIds
        );

        List<String> roleKeys = new List<String>();
        roleKeys.addAll(policyContext.configuredRoleKeys);

        for (String roleKey : usersByRoleKey.keySet()) {
            if (!roleKeys.contains(roleKey)) {
                roleKeys.add(roleKey);
            }
        }

        roleKeys.sort();
        result.roleCount = roleKeys.size();

        List<RoleSummary> roleSummaries = buildRoleSummaries(
            roleKeys,
            policyContext,
            usersByRoleKey,
            roleAccumulators
        );
        if (roleSummaries.size() > MAX_ROLE_SUMMARIES) {
            result.truncated = true;
            addWarning(
                result,
                'Role summaries were capped to the first ' +
                    MAX_ROLE_SUMMARIES +
                    ' rows.'
            );
            roleSummaries = takeFirstRoleSummaries(
                roleSummaries,
                MAX_ROLE_SUMMARIES
            );
        }
        result.roleSummaries = roleSummaries;

        allUserDeltas.sort(new UserDeltaComparator());
        result.missingAccessCount = countDeltasByStatus(
            allUserDeltas,
            STATUS_MISSING_ACCESS
        );
        result.unexpectedAccessCount = countDeltasByStatuses(
            allUserDeltas,
            new Set<String>{ STATUS_UNEXPECTED_ACCESS, STATUS_OVER_LICENSED }
        );
        result.overLicensedUserCount = overLicensedUserIds.size();

        if (allUserDeltas.size() > MAX_USER_DELTAS) {
            result.truncated = true;
            addWarning(
                result,
                'User entitlement deltas were capped to the first ' +
                    MAX_USER_DELTAS +
                    ' rows.'
            );
            result.userDeltas = takeFirstUserDeltas(
                allUserDeltas,
                MAX_USER_DELTAS
            );
        } else {
            result.userDeltas = allUserDeltas;
        }

        if (persistOutput) {
            persistComparisonOutput(
                scanRecord,
                result,
                result.userDeltas,
                roleAssetAccumulators
            );
        }

        return result;
    }

    private static AuraHandledException unavailableReadException() {
        AuraHandledException failure = new AuraHandledException(
            UNAVAILABLE_READ_MESSAGE
        );
        failure.setMessage(UNAVAILABLE_READ_MESSAGE);
        return failure;
    }

    private static EntitlementComparisonResult initialiseResult() {
        EntitlementComparisonResult result = new EntitlementComparisonResult();
        result.activeUserCount = 0;
        result.roleCount = 0;
        result.policyAssetCount = 0;
        result.missingAccessCount = 0;
        result.unexpectedAccessCount = 0;
        result.overLicensedUserCount = 0;
        result.truncated = false;
        result.roleSummaries = new List<RoleSummary>();
        result.userDeltas = new List<UserEntitlementDelta>();
        result.warnings = new List<String>();
        return result;
    }

    private static Security_Scan__c queryLatestCompletedLocalScan() {
        Security_Source_Org__c localSourceOrg = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
        List<Security_Scan__c> sourceAwareScans = [
            SELECT Id, Source_Org__c, SourceOrgId__c
            FROM Security_Scan__c
            WHERE
                Source_Org__c = :localSourceOrg.Id
                AND ScanStatus__c IN :SUCCESSFUL_SCAN_STATUSES
            WITH USER_MODE
            ORDER BY CreatedDate DESC
            LIMIT 1
        ];

        if (!sourceAwareScans.isEmpty()) {
            return sourceAwareScans[0];
        }

        List<Security_Scan__c> legacyScans = [
            SELECT Id, Source_Org__c, SourceOrgId__c
            FROM Security_Scan__c
            WHERE
                Source_Org__c = NULL
                AND SourceOrgId__c = :UserInfo.getOrganizationId()
                AND ScanStatus__c IN :SUCCESSFUL_SCAN_STATUSES
            WITH USER_MODE
            ORDER BY CreatedDate DESC
            LIMIT 1
        ];

        return legacyScans.isEmpty() ? null : legacyScans[0];
    }

    private static Security_Scan__c queryScan(Id scanId) {
        List<Security_Scan__c> scans = [
            SELECT
                Id,
                Name,
                ScanStatus__c,
                ScanDate__c,
                Source_Org__c,
                SourceOrgId__c,
                SourceOrgName__c,
                EffectiveEvidenceLevel__c
            FROM Security_Scan__c
            WHERE Id = :scanId
            WITH USER_MODE
            LIMIT 1
        ];
        return scans.isEmpty() ? null : scans[0];
    }

    private static String resolveSourceOrgKey(Security_Scan__c scanRecord) {
        if (scanRecord == null || String.isBlank(scanRecord.SourceOrgId__c)) {
            return UserInfo.getOrganizationId();
        }
        return scanRecord.SourceOrgId__c;
    }

    private static FunctionalRoleFieldResolution resolveFunctionalRoleField() {
        FunctionalRoleFieldResolution resolution = new FunctionalRoleFieldResolution();
        List<String> candidateFieldApiNames = new List<String>();

        if (Test.isRunningTest() && testFunctionalRoleFieldCandidates != null) {
            candidateFieldApiNames.addAll(testFunctionalRoleFieldCandidates);
        } else {
            Map<String, Schema.SObjectField> userFieldMap = Schema.SObjectType.User.fields.getMap();

            for (String fieldApiName : userFieldMap.keySet()) {
                Schema.DescribeFieldResult describeResult = userFieldMap.get(
                        fieldApiName
                    )
                    .getDescribe();
                String haystack = (String.valueOf(fieldApiName) +
                    '|' +
                    String.valueOf(describeResult.getLabel()))
                    .toLowerCase();

                if (fieldApiName == 'Functional_Role__c') {
                    candidateFieldApiNames.add(fieldApiName);
                    continue;
                }

                if (
                    haystack.contains('functional') && haystack.contains('role')
                ) {
                    candidateFieldApiNames.add(fieldApiName);
                }
            }
        }

        candidateFieldApiNames.sort();

        if (candidateFieldApiNames.isEmpty()) {
            resolution.warnings.add(
                'No User functional role field could be detected.'
            );
            return resolution;
        }

        if (candidateFieldApiNames.size() > 1) {
            resolution.warnings.add(
                'Multiple plausible User functional role fields were detected: ' +
                    String.join(candidateFieldApiNames, ', ') +
                    '.'
            );
            return resolution;
        }

        resolution.fieldApiName = candidateFieldApiNames[0];
        return resolution;
    }

    private static PolicyContext buildPolicyContext(
        String sourceOrgKey,
        EntitlementComparisonResult result
    ) {
        PolicyContext context = new PolicyContext();
        Integer sourceQueryLimit = MAX_SOURCE_ROWS + 1;
        List<Security_Asset_Source__c> sourceRows = [
            SELECT
                Id,
                SecurityAsset__c,
                SecurityAsset__r.Name,
                SecurityAsset__r.AssetKey__c,
                SecurityAsset__r.AssetType__c,
                SecurityAsset__r.PayType__c,
                SecurityAsset__r.RequiredFunctionalRoles__c,
                SourceType__c,
                SourceObjectApiName__c,
                SourceRecordId__c,
                SourceRecordName__c,
                LicenceSource__c,
                IsPaidOrControlledLicence__c
            FROM Security_Asset_Source__c
            WHERE SecurityAsset__c != NULL AND SourceOrgId__c = :sourceOrgKey
            WITH USER_MODE
            ORDER BY Id
            LIMIT :sourceQueryLimit
        ];

        if (sourceRows.size() > MAX_SOURCE_ROWS) {
            sourceRows.remove(sourceRows.size() - 1);
            result.truncated = true;
            addWarning(
                result,
                'Asset source scope was capped to the first ' +
                    MAX_SOURCE_ROWS +
                    ' rows for the selected source org.'
            );
        }

        for (Security_Asset_Source__c sourceRow : sourceRows) {
            if (sourceRow.SecurityAsset__c == null) {
                continue;
            }

            AssetPolicyContext assetContext = context.assetById.get(
                sourceRow.SecurityAsset__c
            );
            if (assetContext == null) {
                assetContext = new AssetPolicyContext();
                assetContext.assetId = sourceRow.SecurityAsset__c;
                assetContext.assetName = sourceRow.SecurityAsset__r == null
                    ? null
                    : sourceRow.SecurityAsset__r.Name;
                assetContext.assetKey = sourceRow.SecurityAsset__r == null
                    ? null
                    : sourceRow.SecurityAsset__r.AssetKey__c;
                assetContext.entitlementType = deriveEntitlementType(
                    null,
                    sourceRow.SourceType__c,
                    sourceRow.LicenceSource__c,
                    sourceRow.SourceObjectApiName__c,
                    sourceRow.SecurityAsset__r == null
                        ? null
                        : sourceRow.SecurityAsset__r.AssetType__c
                );
                context.assetById.put(assetContext.assetId, assetContext);
            }

            assetContext.controlled =
                assetContext.controlled ||
                sourceRow.IsPaidOrControlledLicence__c == true ||
                (sourceRow.SecurityAsset__r != null &&
                sourceRow.SecurityAsset__r.PayType__c == 'Paid');

            if (!String.isBlank(sourceRow.SourceRecordId__c)) {
                assetContext.sourceRecordIds.add(sourceRow.SourceRecordId__c);
            }
            if (!String.isBlank(sourceRow.SourceRecordName__c)) {
                assetContext.sourceRecordNames.add(
                    sourceRow.SourceRecordName__c
                );
            }

            if (assetContext.entitlementType == ENTITLEMENT_TYPE_OTHER) {
                assetContext.entitlementType = deriveEntitlementType(
                    null,
                    sourceRow.SourceType__c,
                    sourceRow.LicenceSource__c,
                    sourceRow.SourceObjectApiName__c,
                    sourceRow.SecurityAsset__r == null
                        ? null
                        : sourceRow.SecurityAsset__r.AssetType__c
                );
            }
        }

        if (context.assetById.isEmpty()) {
            addWarning(
                result,
                'No source-scoped Security_Asset_Source__c rows were found for the selected source org.'
            );
            return context;
        }

        Set<Id> assetIds = context.assetById.keySet();
        Integer policyQueryLimit = MAX_POLICY_ROWS + 1;
        List<Security_Asset_Required_Role__c> requiredRoleRows = [
            SELECT
                Id,
                SecurityAsset__c,
                FunctionalRole__c,
                ExpectedLicenceType__c,
                IsRequired__c,
                EntitlementKey__c,
                SourceOrgId__c
            FROM Security_Asset_Required_Role__c
            WHERE
                SecurityAsset__c IN :assetIds
                AND (SourceOrgId__c = :sourceOrgKey
                OR SourceOrgId__c = NULL
                OR SourceOrgId__c = '')
            WITH USER_MODE
            ORDER BY SourceOrgId__c DESC, Id ASC
            LIMIT :policyQueryLimit
        ];

        if (requiredRoleRows.size() > MAX_POLICY_ROWS) {
            requiredRoleRows.remove(requiredRoleRows.size() - 1);
            result.truncated = true;
            addWarning(
                result,
                'Required role policy rows were capped to the first ' +
                    MAX_POLICY_ROWS +
                    ' records.'
            );
        }

        Map<String, Security_Asset_Required_Role__c> preferredPoliciesByKey = new Map<String, Security_Asset_Required_Role__c>();

        for (Security_Asset_Required_Role__c roleRow : requiredRoleRows) {
            String roleKey = normaliseRoleKey(roleRow.FunctionalRole__c);
            if (String.isBlank(roleKey) || roleRow.SecurityAsset__c == null) {
                continue;
            }

            String policyKey =
                String.valueOf(roleRow.SecurityAsset__c) +
                '|' +
                roleKey;
            Security_Asset_Required_Role__c existingRow = preferredPoliciesByKey.get(
                policyKey
            );

            if (existingRow == null) {
                preferredPoliciesByKey.put(policyKey, roleRow);
                continue;
            }

            Boolean currentRowIsScoped = !String.isBlank(
                roleRow.SourceOrgId__c
            );
            Boolean existingRowIsScoped = !String.isBlank(
                existingRow.SourceOrgId__c
            );

            if (currentRowIsScoped && !existingRowIsScoped) {
                preferredPoliciesByKey.put(policyKey, roleRow);
            }
        }

        Set<Id> assetsWithExplicitRows = new Set<Id>();

        for (
            Security_Asset_Required_Role__c roleRow : preferredPoliciesByKey.values()
        ) {
            AssetPolicyContext assetContext = context.assetById.get(
                roleRow.SecurityAsset__c
            );

            if (assetContext == null) {
                continue;
            }

            String roleKey = normaliseRoleKey(roleRow.FunctionalRole__c);
            String roleDisplay = normaliseRoleDisplay(
                roleRow.FunctionalRole__c
            );
            assetsWithExplicitRows.add(assetContext.assetId);
            assetContext.hasPolicy = true;
            assetContext.hasExplicitPolicyRows = true;
            assetContext.policyRoleKeys.add(roleKey);
            context.configuredRoleKeys.add(roleKey);
            context.roleDisplayByKey.put(roleKey, roleDisplay);

            if (roleRow.IsRequired__c != false) {
                assetContext.expectedRoleKeys.add(roleKey);
                addExpectedPolicy(context, roleKey, assetContext.assetId);
            }

            if (assetContext.entitlementType == ENTITLEMENT_TYPE_OTHER) {
                assetContext.entitlementType = deriveEntitlementType(
                    roleRow.ExpectedLicenceType__c,
                    null,
                    null,
                    null,
                    null
                );
            }
        }

        for (Security_Asset__c fallbackAsset : [
            SELECT Id, RequiredFunctionalRoles__c
            FROM Security_Asset__c
            WHERE Id IN :assetIds
            WITH USER_MODE
        ]) {
            if (assetsWithExplicitRows.contains(fallbackAsset.Id)) {
                continue;
            }

            AssetPolicyContext assetContext = context.assetById.get(
                fallbackAsset.Id
            );
            if (assetContext == null) {
                continue;
            }

            Set<String> fallbackRoles = parseFunctionalRoles(
                fallbackAsset.RequiredFunctionalRoles__c
            );

            if (fallbackRoles.isEmpty()) {
                continue;
            }

            assetContext.hasPolicy = true;

            for (String roleKey : fallbackRoles) {
                assetContext.policyRoleKeys.add(roleKey);
                assetContext.expectedRoleKeys.add(roleKey);
                context.configuredRoleKeys.add(roleKey);
                context.roleDisplayByKey.put(roleKey, roleKey);
                addExpectedPolicy(context, roleKey, assetContext.assetId);
            }
        }

        for (AssetPolicyContext assetContext : context.assetById.values()) {
            if (!assetContext.hasPolicy) {
                continue;
            }

            context.configuredAssetIds.add(assetContext.assetId);
            context.configuredEntitlementTypes.add(
                assetContext.entitlementType
            );
        }

        if (context.configuredAssetIds.isEmpty()) {
            addWarning(
                result,
                'No entitlement policy assets were configured for the selected source org.'
            );
        }

        return context;
    }

    private static void addExpectedPolicy(
        PolicyContext context,
        String roleKey,
        Id assetId
    ) {
        if (!context.expectedAssetIdsByRoleKey.containsKey(roleKey)) {
            context.expectedAssetIdsByRoleKey.put(roleKey, new Set<Id>());
        }

        context.expectedAssetIdsByRoleKey.get(roleKey).add(assetId);
    }

    private static Set<String> parseFunctionalRoles(String rawValue) {
        Set<String> roles = new Set<String>();

        if (String.isBlank(rawValue)) {
            return roles;
        }

        String normalisedValue = rawValue.replace(';', '\n')
            .replace(',', '\n')
            .replace('|', '\n');

        for (String token : normalisedValue.split('[\\r\\n]+')) {
            String roleKey = normaliseRoleKey(token);
            if (!String.isBlank(roleKey)) {
                roles.add(roleKey);
            }
        }

        return roles;
    }

    private static List<UserContext> loadActiveUsers(
        String roleFieldApiName,
        EntitlementComparisonResult result
    ) {
        if (Test.isRunningTest() && testActiveUsers != null) {
            if (
                testExcludedActiveUsersWithoutRole != null &&
                testExcludedActiveUsersWithoutRole > 0
            ) {
                addWarning(
                    result,
                    String.valueOf(testExcludedActiveUsersWithoutRole) +
                    ' active users without a functional role were excluded from the entitlement comparison.'
                );
            }
            return testActiveUsers;
        }

        List<UserContext> userContexts = new List<UserContext>();

        if (String.isBlank(roleFieldApiName)) {
            return userContexts;
        }

        String queryText =
            'SELECT Id, Name, Profile.UserLicense.Name, ' +
            roleFieldApiName +
            ' FROM User WHERE IsActive = true ' +
            'ORDER BY Id ASC LIMIT ' +
            String.valueOf(MAX_ACTIVE_USERS + 1);

        Integer excludedWithoutRole = 0;

        for (
            SObject userRecord : Database.queryWithBinds(
                queryText,
                new Map<String, Object>(),
                AccessLevel.USER_MODE
            )
        ) {
            if (userContexts.size() >= MAX_ACTIVE_USERS) {
                result.truncated = true;
                addWarning(
                    result,
                    'Active user scope was capped to the first ' +
                        MAX_ACTIVE_USERS +
                        ' rows.'
                );
                break;
            }

            String functionalRole = normaliseRoleDisplay(
                (String) userRecord.get(roleFieldApiName)
            );
            if (String.isBlank(functionalRole)) {
                excludedWithoutRole++;
                continue;
            }

            SObject profileRecord = userRecord.getSObject('Profile');
            SObject userLicenseRecord = profileRecord == null
                ? null
                : profileRecord.getSObject('UserLicense');

            UserContext context = new UserContext();
            context.userId = (Id) userRecord.get('Id');
            context.userName = (String) userRecord.get('Name');
            context.functionalRole = functionalRole;
            context.functionalRoleKey = normaliseRoleKey(functionalRole);
            context.salesforceUserLicenseName = userLicenseRecord == null
                ? null
                : (String) userLicenseRecord.get('Name');
            userContexts.add(context);
        }

        if (excludedWithoutRole > 0) {
            addWarning(
                result,
                String.valueOf(excludedWithoutRole) +
                ' active users without a functional role were excluded from the entitlement comparison.'
            );
        }

        return userContexts;
    }

    private static Map<String, ActualAccessRecord> collectActualAccess(
        Security_Scan__c scanRecord,
        String sourceOrgKey,
        PolicyContext policyContext,
        Map<Id, UserContext> activeUsersById,
        EntitlementComparisonResult result,
        Set<String> availableEntitlementTypes
    ) {
        Map<String, ActualAccessRecord> accessByKey = new Map<String, ActualAccessRecord>();

        if (
            policyContext.configuredAssetIds.isEmpty() ||
            activeUsersById.isEmpty()
        ) {
            return accessByKey;
        }

        Set<Id> policyAssetIds = policyContext.configuredAssetIds;
        Set<Id> activeUserIds = activeUsersById.keySet();

        if (
            policyContext.configuredEntitlementTypes.contains(
                ENTITLEMENT_TYPE_CONNECTED_APP
            )
        ) {
            try {
                if (isConnectedAppProviderAvailable(scanRecord.Id)) {
                    List<ActualAccessRecord> connectedAppAccess = collectConnectedAppAccess(
                        scanRecord.Id,
                        policyAssetIds,
                        activeUsersById
                    );
                    availableEntitlementTypes.add(
                        ENTITLEMENT_TYPE_CONNECTED_APP
                    );
                    mergeActualAccess(accessByKey, connectedAppAccess);
                } else {
                    addWarning(
                        result,
                        'Connected App access was deferred because the selected scan has no OAuth usage evidence.'
                    );
                }
            } catch (QueryException ex) {
                result.truncated = true;
                addWarning(result, CONNECTED_APP_DEFERRED_WARNING);
            }
        }

        if (
            policyContext.configuredEntitlementTypes.contains(
                ENTITLEMENT_TYPE_PACKAGE
            )
        ) {
            List<ActualAccessRecord> packageAccess = collectPackageAccess(
                policyContext,
                activeUsersById,
                result
            );
            if (packageAccess != null) {
                availableEntitlementTypes.add(ENTITLEMENT_TYPE_PACKAGE);
                mergeActualAccess(accessByKey, packageAccess);
            }
        }

        if (
            policyContext.configuredEntitlementTypes.contains(
                ENTITLEMENT_TYPE_PERMISSION_SET
            )
        ) {
            List<ActualAccessRecord> permissionSetAccess = collectPermissionSetAccess(
                policyContext,
                activeUsersById,
                result
            );
            if (permissionSetAccess != null) {
                availableEntitlementTypes.add(ENTITLEMENT_TYPE_PERMISSION_SET);
                mergeActualAccess(accessByKey, permissionSetAccess);
            }
        }

        if (
            policyContext.configuredEntitlementTypes.contains(
                ENTITLEMENT_TYPE_USER_LICENCE
            )
        ) {
            List<ActualAccessRecord> salesforceUserLicenceAccess = collectSalesforceUserLicenceAccess(
                policyContext,
                activeUsersById,
                result
            );
            if (salesforceUserLicenceAccess != null) {
                availableEntitlementTypes.add(ENTITLEMENT_TYPE_USER_LICENCE);
                mergeActualAccess(accessByKey, salesforceUserLicenceAccess);
            }
        }

        if (
            policyContext.configuredEntitlementTypes.contains(
                ENTITLEMENT_TYPE_OTHER
            )
        ) {
            addWarning(
                result,
                'One or more configured entitlement assets were classified as Other and were deferred because no safe user-level access source was available.'
            );
        }

        return accessByKey;
    }

    private static Boolean isConnectedAppProviderAvailable(Id scanId) {
        if (Test.isRunningTest() && testConnectedAppAccessRecords != null) {
            return true;
        }

        return ![
                SELECT Id
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scanId
                    AND MetricKey__c = :OAUTH_METRIC_KEY
                WITH USER_MODE
                LIMIT 1
            ]
            .isEmpty();
    }

    private static List<ActualAccessRecord> collectConnectedAppAccess(
        Id scanId,
        Set<Id> policyAssetIds,
        Map<Id, UserContext> activeUsersById
    ) {
        if (Test.isRunningTest() && testConnectedAppAccessRecords != null) {
            return testConnectedAppAccessRecords;
        }

        List<ActualAccessRecord> accessRecords = new List<ActualAccessRecord>();
        Set<String> seenKeys = new Set<String>();
        Set<Id> activeUserIds = activeUsersById.keySet();

        for (Security_Asset_Usage__c usageRecord : [
            SELECT
                SecurityAsset__c,
                SecurityAsset__r.Name,
                SecurityAsset__r.AssetKey__c,
                User__c
            FROM Security_Asset_Usage__c
            WHERE
                SecurityScan__c = :scanId
                AND SecurityAsset__c IN :policyAssetIds
                AND User__c IN :activeUserIds
                AND SourceObjectApiName__c = 'OAuthToken'
            WITH USER_MODE
        ]) {
            if (
                usageRecord.User__c == null ||
                usageRecord.SecurityAsset__c == null
            ) {
                continue;
            }

            String accessKey = buildActualAccessKey(
                usageRecord.User__c,
                usageRecord.SecurityAsset__c
            );
            if (seenKeys.contains(accessKey)) {
                continue;
            }
            seenKeys.add(accessKey);

            UserContext userContext = activeUsersById.get(usageRecord.User__c);
            if (userContext == null) {
                continue;
            }

            ActualAccessRecord accessRecord = new ActualAccessRecord();
            accessRecord.userId = userContext.userId;
            accessRecord.userName = userContext.userName;
            accessRecord.functionalRole = userContext.functionalRole;
            accessRecord.functionalRoleKey = userContext.functionalRoleKey;
            accessRecord.assetId = usageRecord.SecurityAsset__c;
            accessRecord.assetName = usageRecord.SecurityAsset__r == null
                ? null
                : usageRecord.SecurityAsset__r.Name;
            accessRecord.assetKey = usageRecord.SecurityAsset__r == null
                ? null
                : usageRecord.SecurityAsset__r.AssetKey__c;
            accessRecord.entitlementType = ENTITLEMENT_TYPE_CONNECTED_APP;
            accessRecord.evidenceType = SecurityEvidenceType.OBSERVED;
            accessRecord.summary = 'Observed OAuth token usage for the connected app.';
            accessRecords.add(accessRecord);
        }

        return accessRecords;
    }

    private static List<ActualAccessRecord> collectPackageAccess(
        PolicyContext policyContext,
        Map<Id, UserContext> activeUsersById,
        EntitlementComparisonResult result
    ) {
        Map<Id, AssetPolicyContext> packageAssetsByLicenceId = new Map<Id, AssetPolicyContext>();

        for (
            AssetPolicyContext assetContext : policyContext.assetById.values()
        ) {
            if (
                !assetContext.hasPolicy ||
                assetContext.entitlementType != ENTITLEMENT_TYPE_PACKAGE
            ) {
                continue;
            }

            for (String sourceRecordId : assetContext.sourceRecordIds) {
                Id licenceId = tryParseId(sourceRecordId);
                if (licenceId != null) {
                    packageAssetsByLicenceId.put(licenceId, assetContext);
                }
            }
        }

        if (packageAssetsByLicenceId.isEmpty()) {
            addWarning(
                result,
                'Package Licence access was deferred because no package licence source identifiers were available on the configured assets.'
            );
            return null;
        }

        Boolean hasInjectedRows =
            Test.isRunningTest() && testPackageAccessRecords != null;
        if (
            !hasInjectedRows &&
            Schema.getGlobalDescribe().get('UserPackageLicense') == null
        ) {
            addWarning(
                result,
                'Package Licence access was deferred because UserPackageLicense is not available in this org.'
            );
            return null;
        }
        if (
            !isLiveAssignmentSourceReadable(
                'UserPackageLicense',
                new Set<String>{ 'UserId', 'PackageLicenseId' }
            )
        ) {
            result.truncated = true;
            addWarning(
                result,
                'Package Licence access was deferred because required data could not be read safely.'
            );
            return null;
        }

        Integer usableCap = calculateLiveAssignmentCap();
        if (usableCap <= 0) {
            result.truncated = true;
            addWarning(
                result,
                'Package Licence access was deferred because no safe query-row headroom remained for a live assignment read.'
            );
            return null;
        }

        Set<Id> packageLicenseIds = packageAssetsByLicenceId.keySet();
        Set<Id> activeUserIds = activeUsersById.keySet();
        String queryText =
            'SELECT UserId, PackageLicenseId FROM UserPackageLicense ' +
            'WHERE PackageLicenseId IN :packageLicenseIds ' +
            'AND UserId IN :activeUserIds ' +
            'ORDER BY PackageLicenseId, UserId ' +
            'LIMIT ' +
            String.valueOf(usableCap + 1);
        if (Test.isRunningTest()) {
            testPackageAssignmentQueryText = queryText;
            testPackageAssignmentQueryCount = testPackageAssignmentQueryCount ==
                null
                ? 1
                : testPackageAssignmentQueryCount + 1;
        }

        try {
            if (
                Test.isRunningTest() &&
                testFailingLiveAssignmentQueries != null &&
                testFailingLiveAssignmentQueries.contains('UserPackageLicense')
            ) {
                throw new LiveAssignmentQueryTestException(
                    'RAW_PACKAGE_QUERY_FAILURE'
                );
            }

            if (hasInjectedRows) {
                if (testPackageAccessRecords.size() > usableCap) {
                    result.truncated = true;
                    addWarning(
                        result,
                        'Package Licence access was deferred because the live assignment population exceeded the safe comparison limit of 1,000 rows, so a partial population was not compared.'
                    );
                    return null;
                }
                return new List<ActualAccessRecord>(testPackageAccessRecords);
            }

            List<SObject> assignmentRows = Database.queryWithBinds(
                queryText,
                new Map<String, Object>{
                    'packageLicenseIds' => packageLicenseIds,
                    'activeUserIds' => activeUserIds
                },
                AccessLevel.USER_MODE
            );
            if (assignmentRows.size() > usableCap) {
                result.truncated = true;
                addWarning(
                    result,
                    'Package Licence access was deferred because the live assignment population exceeded the safe comparison limit of 1,000 rows, so a partial population was not compared.'
                );
                return null;
            }

            List<ActualAccessRecord> accessRecords = new List<ActualAccessRecord>();
            Set<String> seenKeys = new Set<String>();
            for (SObject accessRow : assignmentRows) {
                Id userId = (Id) accessRow.get('UserId');
                Id packageLicenseId = (Id) accessRow.get('PackageLicenseId');
                UserContext userContext = activeUsersById.get(userId);
                AssetPolicyContext assetContext = packageAssetsByLicenceId.get(
                    packageLicenseId
                );

                if (userContext == null || assetContext == null) {
                    continue;
                }

                String accessKey = buildActualAccessKey(
                    userId,
                    assetContext.assetId
                );
                if (seenKeys.contains(accessKey)) {
                    continue;
                }
                seenKeys.add(accessKey);

                ActualAccessRecord accessRecord = new ActualAccessRecord();
                accessRecord.userId = userContext.userId;
                accessRecord.userName = userContext.userName;
                accessRecord.functionalRole = userContext.functionalRole;
                accessRecord.functionalRoleKey = userContext.functionalRoleKey;
                accessRecord.assetId = assetContext.assetId;
                accessRecord.assetName = assetContext.assetName;
                accessRecord.assetKey = assetContext.assetKey;
                accessRecord.entitlementType = ENTITLEMENT_TYPE_PACKAGE;
                accessRecord.evidenceType = SecurityEvidenceType.OBSERVED;
                accessRecord.summary = 'Observed managed package licence assignment for the user.';
                accessRecords.add(accessRecord);
            }
            return accessRecords;
        } catch (Exception ex) {
            addWarning(
                result,
                'Package Licence access was deferred because UserPackageLicense could not be queried safely.'
            );
            return null;
        }
    }

    private static List<ActualAccessRecord> collectPermissionSetAccess(
        PolicyContext policyContext,
        Map<Id, UserContext> activeUsersById,
        EntitlementComparisonResult result
    ) {
        Map<Id, AssetPolicyContext> permissionSetAssetsByLicenceId = new Map<Id, AssetPolicyContext>();

        for (
            AssetPolicyContext assetContext : policyContext.assetById.values()
        ) {
            if (
                !assetContext.hasPolicy ||
                assetContext.entitlementType != ENTITLEMENT_TYPE_PERMISSION_SET
            ) {
                continue;
            }

            for (String sourceRecordId : assetContext.sourceRecordIds) {
                Id licenceId = tryParseId(sourceRecordId);
                if (licenceId != null) {
                    permissionSetAssetsByLicenceId.put(licenceId, assetContext);
                }
            }
        }

        if (permissionSetAssetsByLicenceId.isEmpty()) {
            addWarning(
                result,
                'Permission Set Licence access was deferred because no permission set licence source identifiers were available on the configured assets.'
            );
            return null;
        }

        Boolean hasInjectedRows =
            Test.isRunningTest() && testPermissionSetAccessRecords != null;
        if (
            !hasInjectedRows &&
            Schema.getGlobalDescribe().get('PermissionSetLicenseAssign') == null
        ) {
            addWarning(
                result,
                'Permission Set Licence access was deferred because PermissionSetLicenseAssign is not available in this org.'
            );
            return null;
        }
        if (
            !isLiveAssignmentSourceReadable(
                'PermissionSetLicenseAssign',
                new Set<String>{ 'AssigneeId', 'PermissionSetLicenseId' }
            )
        ) {
            result.truncated = true;
            addWarning(
                result,
                'Permission Set Licence access was deferred because required data could not be read safely.'
            );
            return null;
        }

        Integer usableCap = calculateLiveAssignmentCap();
        if (usableCap <= 0) {
            result.truncated = true;
            addWarning(
                result,
                'Permission Set Licence access was deferred because no safe query-row headroom remained for a live assignment read.'
            );
            return null;
        }

        Set<Id> permissionSetLicenseIds = permissionSetAssetsByLicenceId.keySet();
        Set<Id> activeUserIds = activeUsersById.keySet();
        String queryText =
            'SELECT AssigneeId, PermissionSetLicenseId FROM PermissionSetLicenseAssign ' +
            'WHERE PermissionSetLicenseId IN :permissionSetLicenseIds ' +
            'AND AssigneeId IN :activeUserIds ' +
            'ORDER BY PermissionSetLicenseId, AssigneeId ' +
            'LIMIT ' +
            String.valueOf(usableCap + 1);
        if (Test.isRunningTest()) {
            testPermissionSetAssignmentQueryText = queryText;
            testPermissionSetAssignmentQueryCount = testPermissionSetAssignmentQueryCount ==
                null
                ? 1
                : testPermissionSetAssignmentQueryCount + 1;
        }

        try {
            if (
                Test.isRunningTest() &&
                testFailingLiveAssignmentQueries != null &&
                testFailingLiveAssignmentQueries.contains(
                    'PermissionSetLicenseAssign'
                )
            ) {
                throw new LiveAssignmentQueryTestException(
                    'RAW_PERMISSION_SET_QUERY_FAILURE'
                );
            }

            if (hasInjectedRows) {
                if (testPermissionSetAccessRecords.size() > usableCap) {
                    result.truncated = true;
                    addWarning(
                        result,
                        'Permission Set Licence access was deferred because the live assignment population exceeded the safe comparison limit of 1,000 rows, so a partial population was not compared.'
                    );
                    return null;
                }
                return new List<ActualAccessRecord>(
                    testPermissionSetAccessRecords
                );
            }

            List<SObject> assignmentRows = Database.queryWithBinds(
                queryText,
                new Map<String, Object>{
                    'permissionSetLicenseIds' => permissionSetLicenseIds,
                    'activeUserIds' => activeUserIds
                },
                AccessLevel.USER_MODE
            );
            if (assignmentRows.size() > usableCap) {
                result.truncated = true;
                addWarning(
                    result,
                    'Permission Set Licence access was deferred because the live assignment population exceeded the safe comparison limit of 1,000 rows, so a partial population was not compared.'
                );
                return null;
            }

            List<ActualAccessRecord> accessRecords = new List<ActualAccessRecord>();
            Set<String> seenKeys = new Set<String>();
            for (SObject accessRow : assignmentRows) {
                Id userId = (Id) accessRow.get('AssigneeId');
                Id licenceId = (Id) accessRow.get('PermissionSetLicenseId');
                UserContext userContext = activeUsersById.get(userId);
                AssetPolicyContext assetContext = permissionSetAssetsByLicenceId.get(
                    licenceId
                );

                if (userContext == null || assetContext == null) {
                    continue;
                }

                String accessKey = buildActualAccessKey(
                    userId,
                    assetContext.assetId
                );
                if (seenKeys.contains(accessKey)) {
                    continue;
                }
                seenKeys.add(accessKey);

                ActualAccessRecord accessRecord = new ActualAccessRecord();
                accessRecord.userId = userContext.userId;
                accessRecord.userName = userContext.userName;
                accessRecord.functionalRole = userContext.functionalRole;
                accessRecord.functionalRoleKey = userContext.functionalRoleKey;
                accessRecord.assetId = assetContext.assetId;
                accessRecord.assetName = assetContext.assetName;
                accessRecord.assetKey = assetContext.assetKey;
                accessRecord.entitlementType = ENTITLEMENT_TYPE_PERMISSION_SET;
                accessRecord.evidenceType = SecurityEvidenceType.OBSERVED;
                accessRecord.summary = 'Observed permission set licence assignment for the user.';
                accessRecords.add(accessRecord);
            }
            return accessRecords;
        } catch (Exception ex) {
            addWarning(
                result,
                'Permission Set Licence access was deferred because PermissionSetLicenseAssign could not be queried safely.'
            );
            return null;
        }
    }

    @TestVisible
    private static Integer calculateLiveAssignmentCap() {
        Integer remaining =
            Limits.getLimitQueryRows() -
            Limits.getQueryRows() -
            LIVE_ASSIGNMENT_QUERY_ROW_RESERVE;
        if (Test.isRunningTest() && testLiveAssignmentRowBudget != null) {
            remaining = testLiveAssignmentRowBudget;
        }

        Integer usableCap = Math.min(
            MAX_LIVE_ASSIGNMENT_ROWS_PER_FAMILY,
            Math.max(0, remaining) - 1
        );
        return Math.max(0, usableCap);
    }

    private static Boolean isLiveAssignmentSourceReadable(
        String objectApiName,
        Set<String> requiredFields
    ) {
        if (
            Test.isRunningTest() &&
            testInaccessibleLiveAssignmentSources != null &&
            testInaccessibleLiveAssignmentSources.contains(objectApiName)
        ) {
            return false;
        }
        if (
            Test.isRunningTest() &&
            ((objectApiName == 'UserPackageLicense' &&
            testPackageAccessRecords != null) ||
            (objectApiName == 'PermissionSetLicenseAssign' &&
            testPermissionSetAccessRecords != null))
        ) {
            return true;
        }

        try {
            Schema.SObjectType sourceType = Schema.getGlobalDescribe()
                .get(objectApiName);
            if (sourceType == null) {
                return false;
            }

            Schema.DescribeSObjectResult sourceDescribe = sourceType.getDescribe();
            if (!sourceDescribe.isAccessible()) {
                return false;
            }

            Map<String, Schema.SObjectField> fieldsByName = sourceDescribe.fields.getMap();
            for (String requiredField : requiredFields) {
                Schema.SObjectField sourceField = fieldsByName.get(
                    requiredField
                );
                if (
                    sourceField == null ||
                    !sourceField.getDescribe().isAccessible()
                ) {
                    return false;
                }
            }
            return true;
        } catch (Exception describeFailure) {
            return false;
        }
    }

    private static List<ActualAccessRecord> collectSalesforceUserLicenceAccess(
        PolicyContext policyContext,
        Map<Id, UserContext> activeUsersById,
        EntitlementComparisonResult result
    ) {
        if (
            Test.isRunningTest() &&
            testSalesforceUserLicenceAccessRecords != null
        ) {
            return testSalesforceUserLicenceAccessRecords;
        }

        Map<String, AssetPolicyContext> assetsByLicenceName = new Map<String, AssetPolicyContext>();

        for (
            AssetPolicyContext assetContext : policyContext.assetById.values()
        ) {
            if (
                !assetContext.hasPolicy ||
                assetContext.entitlementType != ENTITLEMENT_TYPE_USER_LICENCE
            ) {
                continue;
            }

            for (String sourceRecordName : assetContext.sourceRecordNames) {
                String normalisedName = normaliseName(sourceRecordName);
                if (!String.isBlank(normalisedName)) {
                    assetsByLicenceName.put(normalisedName, assetContext);
                }
            }
        }

        if (assetsByLicenceName.isEmpty()) {
            addWarning(
                result,
                'Salesforce User Licence access was deferred because no user licence names were available on the configured assets.'
            );
            return null;
        }

        List<ActualAccessRecord> accessRecords = new List<ActualAccessRecord>();
        Set<String> seenKeys = new Set<String>();

        for (UserContext userContext : activeUsersById.values()) {
            String licenceNameKey = normaliseName(
                userContext.salesforceUserLicenseName
            );
            AssetPolicyContext assetContext = assetsByLicenceName.get(
                licenceNameKey
            );

            if (assetContext == null) {
                continue;
            }

            String accessKey = buildActualAccessKey(
                userContext.userId,
                assetContext.assetId
            );
            if (seenKeys.contains(accessKey)) {
                continue;
            }
            seenKeys.add(accessKey);

            ActualAccessRecord accessRecord = new ActualAccessRecord();
            accessRecord.userId = userContext.userId;
            accessRecord.userName = userContext.userName;
            accessRecord.functionalRole = userContext.functionalRole;
            accessRecord.functionalRoleKey = userContext.functionalRoleKey;
            accessRecord.assetId = assetContext.assetId;
            accessRecord.assetName = assetContext.assetName;
            accessRecord.assetKey = assetContext.assetKey;
            accessRecord.entitlementType = ENTITLEMENT_TYPE_USER_LICENCE;
            accessRecord.evidenceType = SecurityEvidenceType.OBSERVED;
            accessRecord.summary = 'Observed the user profile mapped to the configured Salesforce user licence.';
            accessRecords.add(accessRecord);
        }

        return accessRecords;
    }

    private static void mergeActualAccess(
        Map<String, ActualAccessRecord> accessByKey,
        List<ActualAccessRecord> accessRecords
    ) {
        if (accessRecords == null) {
            return;
        }

        for (ActualAccessRecord accessRecord : accessRecords) {
            if (
                accessRecord == null ||
                accessRecord.userId == null ||
                accessRecord.assetId == null
            ) {
                continue;
            }

            accessByKey.put(
                buildActualAccessKey(accessRecord.userId, accessRecord.assetId),
                accessRecord
            );
        }
    }

    private static void applyMissingAccessComparison(
        PolicyContext policyContext,
        Map<String, List<UserContext>> usersByRoleKey,
        Map<Id, UserContext> activeUsersById,
        Map<String, ActualAccessRecord> actualAccessByKey,
        Set<String> availableEntitlementTypes,
        Map<String, RoleAccumulator> roleAccumulators,
        Map<String, RoleAssetAccumulator> roleAssetAccumulators,
        List<UserEntitlementDelta> allUserDeltas
    ) {
        for (
            String roleKey : policyContext.expectedAssetIdsByRoleKey.keySet()
        ) {
            Set<Id> expectedAssetIds = policyContext.expectedAssetIdsByRoleKey.get(
                roleKey
            );
            List<UserContext> roleUsers = usersByRoleKey.containsKey(roleKey)
                ? usersByRoleKey.get(roleKey)
                : new List<UserContext>();

            RoleAccumulator roleAccumulator = getOrCreateRoleAccumulator(
                roleAccumulators,
                roleKey,
                policyContext.roleDisplayByKey.get(roleKey)
            );
            roleAccumulator.expectedAssetCount = expectedAssetIds == null
                ? 0
                : expectedAssetIds.size();

            for (UserContext userContext : roleUsers) {
                for (Id assetId : expectedAssetIds) {
                    AssetPolicyContext assetContext = policyContext.assetById.get(
                        assetId
                    );

                    if (
                        assetContext == null ||
                        !availableEntitlementTypes.contains(
                            assetContext.entitlementType
                        )
                    ) {
                        continue;
                    }

                    String actualAccessKey = buildActualAccessKey(
                        userContext.userId,
                        assetId
                    );
                    if (actualAccessByKey.containsKey(actualAccessKey)) {
                        continue;
                    }

                    roleAccumulator.missingAccessCount++;
                    RoleAssetAccumulator roleAssetAccumulator = getOrCreateRoleAssetAccumulator(
                        roleAssetAccumulators,
                        roleKey,
                        assetContext,
                        userContext.functionalRole
                    );
                    roleAssetAccumulator.missingAccessCount++;

                    allUserDeltas.add(
                        buildUserDelta(
                            userContext,
                            assetContext,
                            STATUS_MISSING_ACCESS,
                            SecurityEvidenceType.POLICY_DRIFT,
                            'The user functional role expects this entitlement, but no matching access was observed.'
                        )
                    );
                }
            }
        }
    }

    private static void applyActualAccessComparison(
        PolicyContext policyContext,
        Map<String, ActualAccessRecord> actualAccessByKey,
        Map<String, RoleAccumulator> roleAccumulators,
        Map<String, RoleAssetAccumulator> roleAssetAccumulators,
        List<UserEntitlementDelta> allUserDeltas,
        Set<Id> overLicensedUserIds
    ) {
        for (ActualAccessRecord accessRecord : actualAccessByKey.values()) {
            AssetPolicyContext assetContext = policyContext.assetById.get(
                accessRecord.assetId
            );

            if (assetContext == null || !assetContext.hasPolicy) {
                continue;
            }

            Boolean expectedForRole = assetContext.expectedRoleKeys.contains(
                accessRecord.functionalRoleKey
            );
            RoleAccumulator roleAccumulator = getOrCreateRoleAccumulator(
                roleAccumulators,
                accessRecord.functionalRoleKey,
                accessRecord.functionalRole
            );

            if (expectedForRole) {
                continue;
            }

            RoleAssetAccumulator roleAssetAccumulator = getOrCreateRoleAssetAccumulator(
                roleAssetAccumulators,
                accessRecord.functionalRoleKey,
                assetContext,
                accessRecord.functionalRole
            );

            roleAccumulator.unexpectedAccessCount++;
            roleAssetAccumulator.unexpectedAccessCount++;

            String status = assetContext.controlled
                ? STATUS_OVER_LICENSED
                : STATUS_UNEXPECTED_ACCESS;
            String summary = assetContext.controlled
                ? 'The user consumes a paid or controlled entitlement that their functional role does not require.'
                : 'Observed access is not expected for the user functional role based on the configured entitlement policy.';

            if (assetContext.controlled && accessRecord.userId != null) {
                roleAccumulator.overLicensedUserIds.add(accessRecord.userId);
                roleAssetAccumulator.overLicensedUserIds.add(
                    accessRecord.userId
                );
                overLicensedUserIds.add(accessRecord.userId);
            }

            allUserDeltas.add(
                buildUserDelta(
                    buildUserContextFromAccess(accessRecord),
                    assetContext,
                    status,
                    SecurityEvidenceType.POLICY_DRIFT,
                    summary
                )
            );
        }
    }

    private static UserEntitlementDelta buildUserDelta(
        UserContext userContext,
        AssetPolicyContext assetContext,
        String status,
        String evidenceType,
        String summary
    ) {
        UserEntitlementDelta delta = new UserEntitlementDelta();
        delta.userId = userContext == null ? null : userContext.userId;
        delta.userName = userContext == null ? null : userContext.userName;
        delta.functionalRole = userContext == null
            ? null
            : userContext.functionalRole;
        delta.assetId = assetContext == null ? null : assetContext.assetId;
        delta.assetName = assetContext == null ? null : assetContext.assetName;
        delta.entitlementType = assetContext == null
            ? null
            : assetContext.entitlementType;
        delta.status = status;
        delta.evidenceType = evidenceType;
        delta.summary = summary;
        delta.assetKeyInternal = assetContext == null
            ? null
            : assetContext.assetKey;
        return delta;
    }

    private static UserContext buildUserContextFromAccess(
        ActualAccessRecord accessRecord
    ) {
        UserContext userContext = new UserContext();
        userContext.userId = accessRecord.userId;
        userContext.userName = accessRecord.userName;
        userContext.functionalRole = accessRecord.functionalRole;
        userContext.functionalRoleKey = accessRecord.functionalRoleKey;
        return userContext;
    }

    private static List<RoleSummary> buildRoleSummaries(
        List<String> roleKeys,
        PolicyContext policyContext,
        Map<String, List<UserContext>> usersByRoleKey,
        Map<String, RoleAccumulator> roleAccumulators
    ) {
        List<RoleSummary> summaries = new List<RoleSummary>();

        for (String roleKey : roleKeys) {
            RoleAccumulator accumulator = roleAccumulators.get(roleKey);
            RoleSummary summary = new RoleSummary();
            summary.functionalRole = policyContext.roleDisplayByKey.containsKey(
                    roleKey
                )
                ? policyContext.roleDisplayByKey.get(roleKey)
                : roleKey;
            summary.activeUserCount = usersByRoleKey.containsKey(roleKey)
                ? usersByRoleKey.get(roleKey).size()
                : 0;
            summary.expectedAssetCount = accumulator == null
                ? 0
                : accumulator.expectedAssetCount;
            summary.missingAccessCount = accumulator == null
                ? 0
                : accumulator.missingAccessCount;
            summary.unexpectedAccessCount = accumulator == null
                ? 0
                : accumulator.unexpectedAccessCount;
            summary.overLicensedUserCount = accumulator == null
                ? 0
                : accumulator.overLicensedUserIds.size();
            summaries.add(summary);
        }

        return summaries;
    }

    private static List<RoleSummary> takeFirstRoleSummaries(
        List<RoleSummary> summaries,
        Integer limitSize
    ) {
        List<RoleSummary> trimmedSummaries = new List<RoleSummary>();
        Integer maxSize = summaries == null
            ? 0
            : Math.min(summaries.size(), limitSize);

        for (Integer i = 0; i < maxSize; i++) {
            trimmedSummaries.add(summaries[i]);
        }

        return trimmedSummaries;
    }

    private static List<UserEntitlementDelta> takeFirstUserDeltas(
        List<UserEntitlementDelta> deltas,
        Integer limitSize
    ) {
        List<UserEntitlementDelta> trimmedDeltas = new List<UserEntitlementDelta>();
        Integer maxSize = deltas == null
            ? 0
            : Math.min(deltas.size(), limitSize);

        for (Integer i = 0; i < maxSize; i++) {
            trimmedDeltas.add(deltas[i]);
        }

        return trimmedDeltas;
    }

    private static RoleAccumulator getOrCreateRoleAccumulator(
        Map<String, RoleAccumulator> accumulators,
        String roleKey,
        String functionalRole
    ) {
        if (!accumulators.containsKey(roleKey)) {
            RoleAccumulator accumulator = new RoleAccumulator();
            accumulator.functionalRole = String.isBlank(functionalRole)
                ? roleKey
                : functionalRole;
            accumulators.put(roleKey, accumulator);
        }

        return accumulators.get(roleKey);
    }

    private static RoleAssetAccumulator getOrCreateRoleAssetAccumulator(
        Map<String, RoleAssetAccumulator> accumulators,
        String roleKey,
        AssetPolicyContext assetContext,
        String functionalRoleDisplay
    ) {
        String accumulatorKey =
            roleKey +
            '|' +
            String.valueOf(assetContext.assetId);

        if (!accumulators.containsKey(accumulatorKey)) {
            RoleAssetAccumulator accumulator = new RoleAssetAccumulator();
            accumulator.functionalRole = String.isBlank(functionalRoleDisplay)
                ? roleKey
                : functionalRoleDisplay;
            accumulator.assetName = assetContext.assetName;
            accumulator.assetKey = assetContext.assetKey;
            accumulator.entitlementType = assetContext.entitlementType;
            accumulators.put(accumulatorKey, accumulator);
        }

        return accumulators.get(accumulatorKey);
    }

    private static Integer countDeltasByStatus(
        List<UserEntitlementDelta> deltas,
        String status
    ) {
        Integer count = 0;
        for (UserEntitlementDelta delta : deltas) {
            if (delta != null && delta.status == status) {
                count++;
            }
        }
        return count;
    }

    private static Integer countDeltasByStatuses(
        List<UserEntitlementDelta> deltas,
        Set<String> statuses
    ) {
        Integer count = 0;
        for (UserEntitlementDelta delta : deltas) {
            if (delta != null && statuses.contains(delta.status)) {
                count++;
            }
        }
        return count;
    }

    private static void persistComparisonOutput(
        Security_Scan__c scanRecord,
        EntitlementComparisonResult result,
        List<UserEntitlementDelta> persistedUserDeltas,
        Map<String, RoleAssetAccumulator> roleAssetAccumulators
    ) {
        List<Security_Finding__c> findings = buildSummaryFindings(
            scanRecord,
            result
        );
        List<Security_Scan_Detail__c> details = buildUserDeltaDetails(
            scanRecord,
            persistedUserDeltas
        );
        details.addAll(
            buildRoleDeltaDetails(scanRecord, roleAssetAccumulators)
        );

        replaceExistingFindings(scanRecord.Id, findings);
        replaceExistingDetails(scanRecord.Id, details);
    }

    private static List<Security_Finding__c> buildSummaryFindings(
        Security_Scan__c scanRecord,
        EntitlementComparisonResult result
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();

        if (result.missingAccessCount > 0) {
            Security_Finding__c finding = buildSummaryFinding(
                scanRecord,
                buildSummaryKey(scanRecord.Id, 'missing_access'),
                'Functional role entitlement missing access detected',
                result.missingAccessCount >= 10 ? 'Medium' : 'Low',
                result.missingAccessCount >= 10 ? 60 : 35,
                SecurityEvidenceType.POLICY_DRIFT,
                'Observed ' +
                    result.missingAccessCount +
                    ' missing entitlement records where the configured functional role policy expects access.',
                'Review the configured entitlement baseline and confirm whether the role-to-entitlement mapping remains correct. No automated changes are performed.'
            );
            findings.add(finding);
        }

        if (result.unexpectedAccessCount > 0) {
            Security_Finding__c finding = buildSummaryFinding(
                scanRecord,
                buildSummaryKey(scanRecord.Id, 'unexpected_access'),
                'Functional role entitlement unexpected access detected',
                result.overLicensedUserCount > 0 ? 'High' : 'Medium',
                result.overLicensedUserCount > 0 ? 80 : 55,
                SecurityEvidenceType.POLICY_DRIFT,
                'Observed ' +
                    result.unexpectedAccessCount +
                    ' unexpected entitlement records against configured functional role policy.',
                'Review the configured entitlement baseline and confirm whether the observed access is expected for the role. No automated changes are performed.'
            );
            findings.add(finding);
        }

        if (result.overLicensedUserCount > 0) {
            Security_Finding__c finding = buildSummaryFinding(
                scanRecord,
                buildSummaryKey(scanRecord.Id, 'over_licensed'),
                'Over-licensed users detected against functional role policy',
                'High',
                85,
                SecurityEvidenceType.POLICY_DRIFT,
                'Observed ' +
                    result.overLicensedUserCount +
                    ' users consuming paid or controlled entitlements that their functional role does not require.',
                'Review the configured entitlement baseline and confirm whether the paid entitlement is still required for the role. No automated changes are performed.'
            );
            findings.add(finding);
        }

        if (!result.warnings.isEmpty()) {
            Security_Finding__c finding = buildSummaryFinding(
                scanRecord,
                buildSummaryKey(scanRecord.Id, 'warnings'),
                'Entitlement comparison completed with deferred or incomplete sources',
                'Info',
                10,
                SecurityEvidenceType.INFERRED,
                String.join(result.warnings, ' '),
                'Review the missing policy or evidence sources before relying on this comparison for access decisions. No automated changes are performed.'
            );
            findings.add(finding);
        }

        return findings;
    }

    private static Security_Finding__c buildSummaryFinding(
        Security_Scan__c scanRecord,
        String findingKey,
        String title,
        String severity,
        Integer riskScore,
        String evidenceType,
        String evidence,
        String recommendation
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, evidenceType);
        finding.SecurityScan__c = scanRecord.Id;
        finding.ScanDate__c = scanRecord.ScanDate__c;
        finding.FindingKey__c = findingKey;
        finding.FindingFingerprint__c = hashValue(findingKey);
        finding.Title__c = title;
        finding.Category__c = CATEGORY;
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = riskScore;
        finding.Evidence__c = evidence;
        finding.Recommendation__c = recommendation;
        finding.SourceObjectApiName__c = 'Security_Asset_Required_Role__c';
        finding.SourceRecordName__c = 'Functional role entitlement baseline';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static List<Security_Scan_Detail__c> buildUserDeltaDetails(
        Security_Scan__c scanRecord,
        List<UserEntitlementDelta> userDeltas
    ) {
        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();

        for (UserEntitlementDelta delta : userDeltas) {
            Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
            SecurityEvidenceType.setDetailType(detail, delta.evidenceType);
            detail.SecurityScan__c = scanRecord.Id;
            detail.DetailKey__c = buildUserDeltaKey(delta);
            detail.Section__c = SECTION;
            detail.MetricKey__c = resolveMetricKey(delta.status);
            detail.FindingKey__c = buildSummaryKey(
                scanRecord.Id,
                normaliseStatusToken(delta.status)
            );
            detail.DetailType__c = 'Entitlement User Delta';
            detail.SubjectUser__c = delta.userId;
            detail.SubjectName__c = delta.userName;
            detail.SourceObjectApiName__c = 'Security_Asset_Required_Role__c';
            detail.SourceRecordId__c = delta.assetId == null
                ? null
                : String.valueOf(delta.assetId);
            detail.SourceRecordName__c = delta.assetName;
            detail.Status__c = delta.status;
            detail.LastObservedAt__c = System.now();
            detail.RiskLevel__c = resolveDetailRiskLevel(delta.status);
            detail.Evidence__c =
                'Functional Role=' +
                String.valueOf(delta.functionalRole) +
                '; Entitlement Type=' +
                String.valueOf(delta.entitlementType) +
                '; Summary=' +
                String.valueOf(delta.summary);
            detail.Recommendation__c = 'Review the functional role entitlement baseline and confirm whether this access should remain expected. No automated changes are performed.';
            detail.SensitiveDataRedacted__c = true;
            detail.RetainUntil__c = Date.today().addDays(365);
            details.add(detail);
        }

        return details;
    }

    private static List<Security_Scan_Detail__c> buildRoleDeltaDetails(
        Security_Scan__c scanRecord,
        Map<String, RoleAssetAccumulator> roleAssetAccumulators
    ) {
        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();
        List<String> keys = new List<String>();
        keys.addAll(roleAssetAccumulators.keySet());
        keys.sort();

        for (String accumulatorKey : keys) {
            if (details.size() >= MAX_ROLE_DETAILS) {
                break;
            }

            RoleAssetAccumulator accumulator = roleAssetAccumulators.get(
                accumulatorKey
            );
            Integer overLicensedCount = accumulator.overLicensedUserIds.size();

            if (
                accumulator.missingAccessCount == 0 &&
                accumulator.unexpectedAccessCount == 0 &&
                overLicensedCount == 0
            ) {
                continue;
            }

            Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
            SecurityEvidenceType.setDetailType(
                detail,
                SecurityEvidenceType.POLICY_DRIFT
            );
            detail.SecurityScan__c = scanRecord.Id;
            detail.DetailKey__c = buildRoleDeltaKey(
                accumulator.functionalRole,
                accumulator.assetKey
            );
            detail.Section__c = SECTION;
            detail.MetricKey__c = 'entitlement.role_coverage_count';
            detail.DetailType__c = 'Entitlement Role Delta';
            detail.SourceObjectApiName__c = 'Security_Asset_Required_Role__c';
            detail.SourceRecordName__c = accumulator.assetName;
            detail.Status__c = 'Role Coverage';
            detail.LastObservedAt__c = System.now();
            detail.RiskLevel__c = overLicensedCount > 0
                ? 'High'
                : (accumulator.unexpectedAccessCount > 0 ? 'Medium' : 'Low');
            detail.SubjectName__c = accumulator.functionalRole;
            detail.Evidence__c =
                'Functional Role=' +
                accumulator.functionalRole +
                '; Entitlement Type=' +
                accumulator.entitlementType +
                '; Missing Access=' +
                accumulator.missingAccessCount +
                '; Unexpected Access=' +
                accumulator.unexpectedAccessCount +
                '; Over-Licensed=' +
                overLicensedCount +
                '.';
            detail.Recommendation__c = 'Review the role-to-entitlement mapping and confirm whether this policy should remain expected. No automated changes are performed.';
            detail.SensitiveDataRedacted__c = true;
            detail.RetainUntil__c = Date.today().addDays(365);
            details.add(detail);
        }

        return details;
    }

    private static void replaceExistingFindings(
        Id scanId,
        List<Security_Finding__c> findings
    ) {
        List<Security_Finding__c> staleFindings = [
            SELECT Id
            FROM Security_Finding__c
            WHERE
                SecurityScan__c = :scanId
                AND FindingKey__c LIKE 'entitlement.%'
            WITH USER_MODE
        ];

        if (!staleFindings.isEmpty()) {
            Database.delete(staleFindings, true, AccessLevel.USER_MODE);
        }

        if (!findings.isEmpty()) {
            Database.insert(findings, true, AccessLevel.USER_MODE);
        }
    }

    private static void replaceExistingDetails(
        Id scanId,
        List<Security_Scan_Detail__c> details
    ) {
        List<Security_Scan_Detail__c> staleDetails = [
            SELECT Id
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scanId
                AND DetailKey__c LIKE 'entitlement.%'
            WITH USER_MODE
        ];

        if (!staleDetails.isEmpty()) {
            Database.delete(staleDetails, true, AccessLevel.USER_MODE);
        }

        if (!details.isEmpty()) {
            Database.insert(details, true, AccessLevel.USER_MODE);
        }
    }

    private static String deriveEntitlementType(
        String expectedLicenceType,
        String sourceType,
        String licenceSource,
        String sourceObjectApiName,
        String assetType
    ) {
        if (expectedLicenceType == 'Connected App Access') {
            return ENTITLEMENT_TYPE_CONNECTED_APP;
        }
        if (expectedLicenceType == 'Package License') {
            return ENTITLEMENT_TYPE_PACKAGE;
        }
        if (expectedLicenceType == 'Permission Set License') {
            return ENTITLEMENT_TYPE_PERMISSION_SET;
        }
        if (expectedLicenceType == 'Salesforce User License') {
            return ENTITLEMENT_TYPE_USER_LICENCE;
        }

        if (
            sourceType == 'Connected App' ||
            sourceObjectApiName == 'ConnectedApplication' ||
            assetType == 'Connected App'
        ) {
            return ENTITLEMENT_TYPE_CONNECTED_APP;
        }
        if (
            licenceSource == 'Package License' ||
            assetType == 'Managed Package'
        ) {
            return ENTITLEMENT_TYPE_PACKAGE;
        }
        if (
            licenceSource == 'Permission Set License' ||
            sourceObjectApiName == 'PermissionSetLicense' ||
            assetType == 'Permission Set'
        ) {
            return ENTITLEMENT_TYPE_PERMISSION_SET;
        }
        if (
            licenceSource == 'Salesforce User License' ||
            sourceObjectApiName == 'UserLicense'
        ) {
            return ENTITLEMENT_TYPE_USER_LICENCE;
        }

        return ENTITLEMENT_TYPE_OTHER;
    }

    private static String resolveMetricKey(String status) {
        if (status == STATUS_MISSING_ACCESS) {
            return METRIC_KEY_MISSING_ACCESS;
        }

        if (status == STATUS_OVER_LICENSED) {
            return METRIC_KEY_OVER_LICENSED;
        }

        return METRIC_KEY_UNEXPECTED_ACCESS;
    }

    private static String resolveDetailRiskLevel(String status) {
        if (status == STATUS_OVER_LICENSED) {
            return 'High';
        }
        if (status == STATUS_UNEXPECTED_ACCESS) {
            return 'Medium';
        }
        return 'Low';
    }

    private static String buildActualAccessKey(Id userId, Id assetId) {
        return String.valueOf(userId) + '|' + String.valueOf(assetId);
    }

    private static String buildSummaryKey(Id scanId, String statusToken) {
        return truncateDeterministicKey(
            'entitlement.summary:' + String.valueOf(scanId) + ':' + statusToken
        );
    }

    private static String buildUserDeltaKey(UserEntitlementDelta delta) {
        return truncateDeterministicKey(
            'entitlement.user:' +
                String.valueOf(delta.userId) +
                ':' +
                String.valueOf(delta.assetKeyInternal) +
                ':' +
                normaliseStatusToken(delta.status)
        );
    }

    private static String buildRoleDeltaKey(
        String functionalRole,
        String assetKey
    ) {
        return truncateDeterministicKey(
            'entitlement.role:' +
                String.valueOf(functionalRole) +
                ':' +
                String.valueOf(assetKey)
        );
    }

    private static String truncateDeterministicKey(String rawKey) {
        if (String.isBlank(rawKey) || rawKey.length() <= 255) {
            return rawKey;
        }

        String digest = hashValue(rawKey).left(24);
        Integer availablePrefixLength = 255 - digest.length() - 1;
        return rawKey.substring(0, availablePrefixLength) + ':' + digest;
    }

    private static String hashValue(String value) {
        return EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(String.valueOf(value))
            )
        );
    }

    private static String normaliseStatusToken(String status) {
        return String.isBlank(status)
            ? 'unknown'
            : status.toLowerCase().replace(' ', '_').replace('-', '_');
    }

    private static String normaliseRoleDisplay(String value) {
        if (String.isBlank(value)) {
            return null;
        }
        return value.trim();
    }

    private static String normaliseRoleKey(String value) {
        String displayValue = normaliseRoleDisplay(value);
        return displayValue == null ? null : displayValue.toLowerCase();
    }

    private static String normaliseName(String value) {
        if (String.isBlank(value)) {
            return null;
        }
        return value.trim().toLowerCase();
    }

    private static Id tryParseId(String value) {
        if (String.isBlank(value)) {
            return null;
        }

        try {
            return (Id) value;
        } catch (Exception ignoredException) {
            return null;
        }
    }

    private static void mergeWarnings(
        EntitlementComparisonResult result,
        List<String> warnings
    ) {
        if (warnings == null) {
            return;
        }

        for (String warning : warnings) {
            addWarning(result, warning);
        }
    }

    private static void addWarning(
        EntitlementComparisonResult result,
        String warning
    ) {
        if (result == null || String.isBlank(warning)) {
            return;
        }

        if (result.warnings.contains(warning)) {
            return;
        }

        if (result.warnings.size() >= MAX_WARNINGS) {
            result.truncated = true;
            return;
        }

        result.warnings.add(warning);
    }

    private class UserDeltaComparator implements System.Comparator<UserEntitlementDelta> {
        public Integer compare(
            UserEntitlementDelta leftValue,
            UserEntitlementDelta rightValue
        ) {
            Integer severityComparison = compareSeverity(
                leftValue == null ? null : leftValue.status,
                rightValue == null ? null : rightValue.status
            );
            if (severityComparison != 0) {
                return severityComparison;
            }

            Integer roleComparison = compareStrings(
                leftValue == null ? null : leftValue.functionalRole,
                rightValue == null ? null : rightValue.functionalRole
            );
            if (roleComparison != 0) {
                return roleComparison;
            }

            Integer userComparison = compareStrings(
                leftValue == null ? null : leftValue.userName,
                rightValue == null ? null : rightValue.userName
            );
            if (userComparison != 0) {
                return userComparison;
            }

            return compareStrings(
                leftValue == null ? null : leftValue.assetName,
                rightValue == null ? null : rightValue.assetName
            );
        }

        private Integer compareSeverity(String leftStatus, String rightStatus) {
            return getStatusRank(leftStatus) - getStatusRank(rightStatus);
        }

        private Integer getStatusRank(String status) {
            if (status == STATUS_OVER_LICENSED) {
                return 0;
            }
            if (status == STATUS_UNEXPECTED_ACCESS) {
                return 1;
            }
            if (status == STATUS_MISSING_ACCESS) {
                return 2;
            }
            return 3;
        }

        private Integer compareStrings(String leftValue, String rightValue) {
            String leftNormalised = leftValue == null
                ? ''
                : leftValue.toLowerCase();
            String rightNormalised = rightValue == null
                ? ''
                : rightValue.toLowerCase();
            return leftNormalised.compareTo(rightNormalised);
        }
    }
}
