@IsTest
public class SecurityObservatoryTestAccess {
    private static final String ADMIN_PERMISSION_SET = 'Security_Observatory_Admin';
    private static final String VIEWER_PERMISSION_SET = 'Security_Observatory_Viewer';
    private static final String FINANCE_PERMISSION_SET = 'Security_Observatory_Finance';
    private static Security_Source_Org__c cachedLocalSourceOrg;
    private static Map<Id, Id> sourceOrgIdByScanId = new Map<Id, Id>();

    public static User createAdminUser(String aliasSeed) {
        List<String> permissionSetNames = new List<String>{
            ADMIN_PERMISSION_SET
        };
        assertSupportedUserCreationContext(permissionSetNames);
        return createUserWithPermissionSets(
            aliasSeed,
            getStandardUserProfileId(),
            permissionSetNames
        );
    }

    public static User createOperatorUser(String aliasSeed) {
        List<String> permissionSetNames = new List<String>{
            ADMIN_PERMISSION_SET
        };
        assertSupportedUserCreationContext(permissionSetNames);
        return createUserWithPermissionSets(
            aliasSeed,
            getStandardUserProfileId(),
            permissionSetNames
        );
    }

    public static User createViewerUser(String aliasSeed) {
        List<String> permissionSetNames = new List<String>{
            VIEWER_PERMISSION_SET
        };
        assertSupportedUserCreationContext(permissionSetNames);
        return createUserWithPermissionSets(
            aliasSeed,
            getStandardUserProfileId(),
            permissionSetNames
        );
    }

    public static User createFinanceReaderUser(String aliasSeed) {
        List<String> permissionSetNames = new List<String>{
            FINANCE_PERMISSION_SET
        };
        assertSupportedUserCreationContext(permissionSetNames);
        return createUserWithPermissionSets(
            aliasSeed,
            getStandardUserProfileId(),
            permissionSetNames
        );
    }

    public static User createStandardUser(String aliasSeed) {
        List<String> permissionSetNames = new List<String>();
        assertSupportedUserCreationContext(permissionSetNames);
        return createUserWithPermissionSets(
            aliasSeed,
            getStandardUserProfileId(),
            permissionSetNames
        );
    }

    public static User createSettingsManagerUser(String aliasSeed) {
        List<String> permissionSetNames = new List<String>{
            ADMIN_PERMISSION_SET
        };
        assertSupportedUserCreationContext(permissionSetNames);
        return createUserWithPermissionSets(
            aliasSeed,
            getStandardUserProfileId(),
            permissionSetNames
        );
    }

    public static User createScheduleManagerUser(String aliasSeed) {
        List<String> permissionSetNames = new List<String>{
            ADMIN_PERMISSION_SET
        };
        assertSupportedUserCreationContext(permissionSetNames);
        return createUserWithPermissionSets(
            aliasSeed,
            getStandardUserProfileId(),
            permissionSetNames
        );
    }

    public static Security_Source_Org__c createSourceOrg(
        String orgId,
        String name,
        Boolean isLocal
    ) {
        Security_Source_Org__c sourceOrg = new Security_Source_Org__c();
        sourceOrg.Name = name;
        sourceOrg.Org_Id__c = orgId;
        sourceOrg.Org_Alias__c = name;
        sourceOrg.Org_Type__c = 'Sandbox';
        sourceOrg.Is_Local__c = isLocal;
        sourceOrg.Is_Active__c = true;
        sourceOrg.Last_Seen_At__c = System.now();
        insertRecord(sourceOrg);

        if (isLocal == true && orgId == UserInfo.getOrganizationId()) {
            cachedLocalSourceOrg = sourceOrg;
        }

        return sourceOrg;
    }

    public static Security_Source_Org__c getOrCreateLocalSourceOrg() {
        String orgId = UserInfo.getOrganizationId();

        if (
            cachedLocalSourceOrg != null &&
            cachedLocalSourceOrg.Org_Id__c == orgId
        ) {
            return cachedLocalSourceOrg;
        }

        Map<String, Object> sourceOrgBinds = new Map<String, Object>{
            'orgId' => orgId
        };
        List<Security_Source_Org__c> existingSourceOrgs = Database.queryWithBinds(
            'SELECT Id, Name, Org_Id__c, Org_Alias__c ' +
                'FROM Security_Source_Org__c ' +
                'WHERE Org_Id__c = :orgId ' +
                'LIMIT 1',
            sourceOrgBinds,
            AccessLevel.SYSTEM_MODE
        );

        if (!existingSourceOrgs.isEmpty()) {
            cachedLocalSourceOrg = existingSourceOrgs[0];
            return cachedLocalSourceOrg;
        }

        cachedLocalSourceOrg = createSourceOrg(
            orgId,
            'LocalSourceOrg/build2',
            true
        );
        return cachedLocalSourceOrg;
    }

    public static void insertScan(Security_Scan__c scanRecord) {
        if (scanRecord.Source_Org__c == null) {
            Security_Source_Org__c sourceOrg = getOrCreateLocalSourceOrg();
            scanRecord.Source_Org__c = sourceOrg.Id;
        }

        if (String.isBlank(scanRecord.SourceOrgId__c)) {
            scanRecord.SourceOrgId__c = UserInfo.getOrganizationId();
        }

        if (String.isBlank(scanRecord.SourceOrgName__c)) {
            scanRecord.SourceOrgName__c = 'Test Org';
        }

        Database.insert(scanRecord, AccessLevel.SYSTEM_MODE);
        sourceOrgIdByScanId.put(scanRecord.Id, scanRecord.Source_Org__c);
    }

    public static void insertRecord(SObject record) {
        if (record == null) {
            return;
        }

        prepareSourceOrg(record);
        Database.insert(record, AccessLevel.SYSTEM_MODE);

        if (record instanceof Security_Scan__c) {
            Security_Scan__c scanRecord = (Security_Scan__c) record;
            sourceOrgIdByScanId.put(scanRecord.Id, scanRecord.Source_Org__c);
        }
    }

    public static void insertDetails(List<Security_Scan_Detail__c> records) {
        if (records == null || records.isEmpty()) {
            return;
        }

        for (Security_Scan_Detail__c record : records) {
            prepareSourceOrg(record);
        }

        Database.insert(records, AccessLevel.SYSTEM_MODE);
    }

    public static void insertFindings(List<Security_Finding__c> records) {
        if (records == null || records.isEmpty()) {
            return;
        }

        for (Security_Finding__c record : records) {
            prepareSourceOrg(record);
        }

        Database.insert(records, AccessLevel.SYSTEM_MODE);
    }

    public static void insertSbsRegistries(
        List<Security_SBS_Registry__c> records
    ) {
        Database.insert(records, AccessLevel.SYSTEM_MODE);
    }

    public static void insertSbsControls(
        List<Security_SBS_Control__c> records
    ) {
        Database.insert(records, AccessLevel.SYSTEM_MODE);
    }

    public static void updateSbsControls(
        List<Security_SBS_Control__c> records
    ) {
        Database.update(records, AccessLevel.SYSTEM_MODE);
    }

    public static void insertMetrics(List<Security_Metric__c> records) {
        List<SObject> sobjects = new List<SObject>();
        if (records != null) {
            for (Security_Metric__c record : records) {
                sobjects.add(record);
            }
        }
        insertPreparedRecords(sobjects);
    }

    public static void insertAssets(List<Security_Asset__c> records) {
        List<SObject> sobjects = new List<SObject>();
        if (records != null) {
            for (Security_Asset__c record : records) {
                sobjects.add(record);
            }
        }
        insertPreparedRecords(sobjects);
    }

    public static void insertAssetSnapshots(
        List<Security_Asset_Snapshot__c> records
    ) {
        List<SObject> sobjects = new List<SObject>();
        if (records != null) {
            for (Security_Asset_Snapshot__c record : records) {
                sobjects.add(record);
            }
        }
        insertPreparedRecords(sobjects);
    }

    public static void insertAssetUsages(
        List<Security_Asset_Usage__c> records
    ) {
        List<SObject> sobjects = new List<SObject>();
        if (records != null) {
            for (Security_Asset_Usage__c record : records) {
                sobjects.add(record);
            }
        }
        insertPreparedRecords(sobjects);
    }

    public static void updateRecord(SObject record) {
        if (record == null) {
            return;
        }

        Database.update(record, AccessLevel.SYSTEM_MODE);
    }

    public static void deleteRecord(SObject record) {
        if (record == null) {
            return;
        }

        Database.delete(record, AccessLevel.SYSTEM_MODE);
    }

    private static void insertPreparedRecords(List<SObject> records) {
        if (records == null || records.isEmpty()) {
            return;
        }

        for (SObject record : records) {
            prepareSourceOrg(record);
        }

        Database.insert(records, AccessLevel.SYSTEM_MODE);

        for (SObject record : records) {
            if (record instanceof Security_Scan__c) {
                Security_Scan__c scanRecord = (Security_Scan__c) record;
                sourceOrgIdByScanId.put(
                    scanRecord.Id,
                    scanRecord.Source_Org__c
                );
            }
        }
    }

    private static void prepareSourceOrg(SObject record) {
        Map<String, Schema.SObjectField> fieldMap = record.getSObjectType()
            .getDescribe()
            .fields.getMap();

        if (
            !fieldMap.containsKey('Source_Org__c') ||
            record.get('Source_Org__c') != null
        ) {
            return;
        }

        Id sourceOrgId;

        if (fieldMap.containsKey('SecurityScan__c')) {
            Object scanIdValue = record.get('SecurityScan__c');

            if (scanIdValue != null) {
                sourceOrgId = sourceOrgIdByScanId.get((Id) scanIdValue);
            }
        }

        if (sourceOrgId == null) {
            sourceOrgId = getOrCreateLocalSourceOrg().Id;
        }

        record.put('Source_Org__c', sourceOrgId);
    }

    private static User createUserWithPermissionSets(
        String aliasSeed,
        Id profileId,
        List<String> permissionSetNames
    ) {
        User userRecord;

        // This isolates setup-object DML only. Re-entering as the current user
        // does not elevate a restricted caller, so the access guard above must
        // pass before this block is entered.
        System.runAs(new User(Id = UserInfo.getUserId())) {
            userRecord = createUser(aliasSeed, profileId);
            for (String permissionSetName : permissionSetNames) {
                assignPermissionSet(userRecord.Id, permissionSetName);
            }
        }

        return userRecord;
    }

    private static void assertSupportedUserCreationContext(
        List<String> permissionSetNames
    ) {
        System.assert(
            Schema.sObjectType.User.isCreateable(),
            'Security Observatory test users must be created before entering a restricted System.runAs context.'
        );

        if (permissionSetNames == null || permissionSetNames.isEmpty()) {
            return;
        }

        System.assert(
            Schema.sObjectType.PermissionSetAssignment.isCreateable(),
            'Security Observatory persona permission assignments must be created before entering a restricted System.runAs context.'
        );
    }

    private static Id getStandardUserProfileId() {
        List<Profile> profiles = [
            SELECT Id, Name
            FROM Profile
            WHERE
                UserType = 'Standard'
                AND PermissionsModifyAllData = FALSE
                AND PermissionsViewAllData = FALSE
                AND UserLicense.LicenseDefinitionKey = 'SFDC'
                AND UserLicense.Status = 'Active'
            ORDER BY Name ASC, Id ASC
            LIMIT 1
        ];

        System.assert(
            !profiles.isEmpty(),
            'Security Observatory persona tests require an active Salesforce profile with UserType Standard and without Modify All Data or View All Data.'
        );
        return profiles[0].Id;
    }

    private static User createUser(String aliasSeed, Id profileId) {
        String uniqueToken = String.valueOf(
            Math.abs(Crypto.getRandomInteger())
        );
        String aliasBase = aliasSeed + uniqueToken;
        String alias = aliasBase.substring(0, Math.min(8, aliasBase.length()));
        User userRecord = new User(
            Alias = alias,
            Email = alias + '+' + uniqueToken + '@example.test',
            EmailEncodingKey = 'UTF-8',
            LastName = 'Observatory ' + uniqueToken,
            LanguageLocaleKey = 'en_US',
            LocaleSidKey = 'en_GB',
            ProfileId = profileId,
            TimeZoneSidKey = 'Europe/London',
            Username = alias + '.' + uniqueToken + '@example.test'
        );
        Database.insert(userRecord, AccessLevel.SYSTEM_MODE);
        return userRecord;
    }

    private static void assignPermissionSet(
        Id userId,
        String permissionSetName
    ) {
        PermissionSet permissionSetRecord = [
            SELECT Id
            FROM PermissionSet
            WHERE Name = :permissionSetName
            LIMIT 1
        ];

        insert new PermissionSetAssignment(
            AssigneeId = userId,
            PermissionSetId = permissionSetRecord.Id
        );
    }
}
