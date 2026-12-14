public inherited sharing class SecuritySourceOrgService {
    private static final String LOCAL_SOURCE_ORG_ALIAS = 'LocalSourceOrg/build2';
    private static final String SOURCE_ORG_PREPARATION_FAILED_MESSAGE = 'The local Security Observatory source scope could not be prepared safely.';
    private static final Integer RAW_ORGANIZATION_TYPE_MAX_LENGTH = 255;
    private static final Decimal MAX_SAFE_STORAGE_MB = 2147483647;

    @TestVisible
    private static Security_Source_Org__c cachedLocalSourceOrg;
    @TestVisible
    private static String cachedOrganizationContextOrgId;
    @TestVisible
    private static OrganizationContext cachedOrganizationContext;
    @TestVisible
    private static SourceOrgDataGateway sourceOrgDataGateway = new SourceOrgDataGateway();
    @TestVisible
    private static OrganizationContextProvider organizationContextProvider = new OrganizationContextProvider();

    public class SecuritySourceOrgServiceException extends Exception {
    }

    public class OrganizationContext {
        public Boolean isSandbox;
        public String rawOrganizationType;
        public String operationalOrgType;

        public OrganizationContext(
            Boolean isSandbox,
            String rawOrganizationType
        ) {
            this.isSandbox = isSandbox;
            this.rawOrganizationType = normaliseRawOrganizationType(
                rawOrganizationType
            );
            this.operationalOrgType = SecurityOrgClassificationService.resolveOperationalSourceOrgType(
                isSandbox
            );
        }
    }

    @TestVisible
    private class SourceOrgInsertOutcome {
        @TestVisible
        Boolean inserted = false;
        @TestVisible
        Boolean duplicateValue = false;
    }

    @TestVisible
    private virtual with sharing class SourceOrgDataGateway {
        protected virtual List<Security_Source_Org__c> queryLocalSourceOrg(
            String orgId
        ) {
            return [
                SELECT
                    Id,
                    Name,
                    Org_Id__c,
                    Org_Alias__c,
                    Org_Type__c,
                    Raw_Organization_Type__c,
                    Data_Storage_Max_MB__c,
                    Is_Local__c,
                    Is_Active__c,
                    Last_Seen_At__c
                FROM Security_Source_Org__c
                WHERE Org_Id__c = :orgId
                WITH USER_MODE
                LIMIT 2
            ];
        }

        protected virtual List<Security_Source_Org__c> queryAndLockLocalSourceOrg(
            String orgId
        ) {
            return [
                SELECT
                    Id,
                    Name,
                    Org_Id__c,
                    Org_Alias__c,
                    Org_Type__c,
                    Raw_Organization_Type__c,
                    Data_Storage_Max_MB__c,
                    Is_Local__c,
                    Is_Active__c,
                    Last_Seen_At__c
                FROM Security_Source_Org__c
                WHERE Org_Id__c = :orgId
                WITH USER_MODE
                LIMIT 2
                FOR UPDATE
            ];
        }

        protected virtual SourceOrgInsertOutcome insertLocalSourceOrg(
            Security_Source_Org__c sourceOrg
        ) {
            SourceOrgInsertOutcome outcome = new SourceOrgInsertOutcome();
            Database.SaveResult insertResult = Database.insert(
                sourceOrg,
                false,
                AccessLevel.SYSTEM_MODE
            );
            outcome.inserted = insertResult.isSuccess();
            outcome.duplicateValue = isDuplicateValueFailure(insertResult);

            return outcome;
        }

        protected virtual void updateLocalSourceOrg(
            Security_Source_Org__c sourceOrg
        ) {
            Database.update(sourceOrg, AccessLevel.SYSTEM_MODE);
        }
    }

    @TestVisible
    private virtual with sharing class OrganizationContextProvider {
        protected virtual OrganizationContext loadCurrentOrganization() {
            Organization orgRecord = [
                SELECT OrganizationType, IsSandbox
                FROM Organization
                WITH USER_MODE
                LIMIT 1
            ];
            return new OrganizationContext(
                orgRecord.IsSandbox,
                orgRecord.OrganizationType
            );
        }
    }

    public static Id getOrCreateLocalSourceOrg() {
        return getOrCreateLocalSourceOrgRecord().Id;
    }

    public static Id getOrCreateLocalSourceOrgUserMode() {
        if (!canReadLocalSourceOrgForUserModeCreation()) {
            throwPreparationFailure();
        }

        String orgId = UserInfo.getOrganizationId();

        try {
            List<Security_Source_Org__c> existingRecords = [
                SELECT Id
                FROM Security_Source_Org__c
                WHERE Org_Id__c = :orgId
                WITH USER_MODE
                LIMIT 2
            ];
            if (existingRecords.size() > 1) {
                throwPreparationFailure();
            }
            if (!existingRecords.isEmpty()) {
                return existingRecords[0].Id;
            }
            if (!canCreateLocalSourceOrgInUserMode()) {
                throwPreparationFailure();
            }

            Security_Source_Org__c candidate = buildLocalSourceOrgForSetupReadiness(
                orgId
            );
            Database.SaveResult[] insertResults = Database.insert(
                new List<Security_Source_Org__c>{ candidate },
                false,
                AccessLevel.USER_MODE
            );
            Database.SaveResult insertResult = insertResults.isEmpty()
                ? null
                : insertResults[0];
            if (insertResult != null && insertResult.isSuccess()) {
                return insertResult.getId();
            }
            if (!isDuplicateValueFailure(insertResult)) {
                throwPreparationFailure();
            }

            existingRecords = [
                SELECT Id
                FROM Security_Source_Org__c
                WHERE Org_Id__c = :orgId
                WITH USER_MODE
                LIMIT 2
            ];
            return requireSingleSourceOrg(existingRecords).Id;
        } catch (SecuritySourceOrgServiceException ex) {
            throw ex;
        } catch (Exception ex) {
            throwPreparationFailure();
            return null;
        }
    }

    public static Security_Source_Org__c getOrCreateLocalSourceOrgRecord() {
        String orgId = UserInfo.getOrganizationId();

        if (
            cachedLocalSourceOrg != null &&
            cachedLocalSourceOrg.Org_Id__c == orgId
        ) {
            return cachedLocalSourceOrg;
        }

        try {
            List<Security_Source_Org__c> existingRecords = getSourceOrgDataGateway()
                .queryLocalSourceOrg(orgId);

            if (existingRecords.isEmpty()) {
                Security_Source_Org__c candidate = buildLocalSourceOrg(orgId);
                SourceOrgInsertOutcome insertOutcome = getSourceOrgDataGateway()
                    .insertLocalSourceOrg(candidate);

                if (insertOutcome != null && insertOutcome.inserted == true) {
                    cachedLocalSourceOrg = candidate;
                    return cachedLocalSourceOrg;
                }

                if (
                    insertOutcome == null ||
                    insertOutcome.duplicateValue != true
                ) {
                    throwPreparationFailure();
                }

                cachedLocalSourceOrg = null;
                existingRecords = getSourceOrgDataGateway()
                    .queryLocalSourceOrg(orgId);
            }

            Security_Source_Org__c existingRecord = requireSingleSourceOrg(
                existingRecords
            );
            cachedLocalSourceOrg = normaliseLocalSourceOrg(existingRecord);
            return cachedLocalSourceOrg;
        } catch (SecuritySourceOrgServiceException ex) {
            throw ex;
        } catch (Exception ex) {
            throwPreparationFailure();
            return null;
        }
    }

    public static OrganizationContext getCurrentOrganizationContext() {
        String orgId = UserInfo.getOrganizationId();
        if (
            cachedOrganizationContext != null &&
            cachedOrganizationContextOrgId == orgId
        ) {
            return cachedOrganizationContext;
        }

        try {
            List<Security_Source_Org__c> existingRecords = getSourceOrgDataGateway()
                .queryLocalSourceOrg(orgId);
            if (existingRecords == null || existingRecords.size() > 1) {
                throwPreparationFailure();
            }

            OrganizationContext retainedContext = existingRecords.isEmpty()
                ? null
                : contextFromRetainedSourceOrg(existingRecords[0]);
            return retainedContext == null
                ? loadAuthoritativeOrganizationContext(orgId)
                : cacheOrganizationContext(orgId, retainedContext);
        } catch (SecuritySourceOrgServiceException ex) {
            throw ex;
        } catch (Exception ex) {
            throwPreparationFailure();
            return null;
        }
    }

    public static void retainDataStorageMaxMb(Decimal maxStorageMb) {
        if (!isValidDataStorageMaxMb(maxStorageMb)) {
            throwPreparationFailure();
        }

        try {
            Security_Source_Org__c sourceOrg = getOrCreateLocalSourceOrgRecord();
            if (sourceOrg.Data_Storage_Max_MB__c == maxStorageMb) {
                return;
            }

            getSourceOrgDataGateway()
                .updateLocalSourceOrg(
                    new Security_Source_Org__c(
                        Id = sourceOrg.Id,
                        Data_Storage_Max_MB__c = maxStorageMb
                    )
                );
            sourceOrg.Data_Storage_Max_MB__c = maxStorageMb;
            cachedLocalSourceOrg = sourceOrg;
        } catch (SecuritySourceOrgServiceException ex) {
            throw ex;
        } catch (Exception ex) {
            throwPreparationFailure();
        }
    }

    public static Security_Source_Org__c getOrCreateAndLockLocalSourceOrgForScanStart() {
        String orgId = UserInfo.getOrganizationId();

        try {
            List<Security_Source_Org__c> lockedRecords = getSourceOrgDataGateway()
                .queryAndLockLocalSourceOrg(orgId);

            if (!lockedRecords.isEmpty()) {
                return normaliseLocalSourceOrg(
                    requireSingleSourceOrg(lockedRecords)
                );
            }

            Security_Source_Org__c candidate = buildLocalSourceOrg(orgId);
            SourceOrgInsertOutcome insertOutcome = getSourceOrgDataGateway()
                .insertLocalSourceOrg(candidate);

            if (
                insertOutcome == null ||
                (insertOutcome.inserted != true &&
                insertOutcome.duplicateValue != true)
            ) {
                throwPreparationFailure();
            }

            if (insertOutcome.duplicateValue == true) {
                cachedLocalSourceOrg = null;
            }

            lockedRecords = getSourceOrgDataGateway()
                .queryAndLockLocalSourceOrg(orgId);
            return normaliseLocalSourceOrg(
                requireSingleSourceOrg(lockedRecords)
            );
        } catch (SecuritySourceOrgServiceException ex) {
            throw ex;
        } catch (Exception ex) {
            throwPreparationFailure();
            return null;
        }
    }

    private static Security_Source_Org__c normaliseLocalSourceOrg(
        Security_Source_Org__c existingRecord
    ) {
        Security_Source_Org__c updateRecord = new Security_Source_Org__c(
            Id = existingRecord.Id
        );
        Boolean needsUpdate = false;

        if (String.isBlank(existingRecord.Org_Alias__c)) {
            updateRecord.Org_Alias__c = LOCAL_SOURCE_ORG_ALIAS;
            existingRecord.Org_Alias__c = LOCAL_SOURCE_ORG_ALIAS;
            needsUpdate = true;
        }

        OrganizationContext organizationContext;
        if (
            String.isBlank(existingRecord.Org_Type__c) ||
            String.isBlank(existingRecord.Raw_Organization_Type__c)
        ) {
            organizationContext = resolveOrganizationContext(existingRecord);
        }

        if (String.isBlank(existingRecord.Org_Type__c)) {
            updateRecord.Org_Type__c = organizationContext.operationalOrgType;
            existingRecord.Org_Type__c = updateRecord.Org_Type__c;
            needsUpdate = true;
        }

        if (String.isBlank(existingRecord.Raw_Organization_Type__c)) {
            updateRecord.Raw_Organization_Type__c = organizationContext.rawOrganizationType;
            existingRecord.Raw_Organization_Type__c = updateRecord.Raw_Organization_Type__c;
            needsUpdate = true;
        }

        if (existingRecord.Is_Local__c != true) {
            updateRecord.Is_Local__c = true;
            existingRecord.Is_Local__c = true;
            needsUpdate = true;
        }

        if (existingRecord.Is_Active__c != true) {
            updateRecord.Is_Active__c = true;
            existingRecord.Is_Active__c = true;
            needsUpdate = true;
        }

        if (shouldRefreshLastSeen(existingRecord.Last_Seen_At__c)) {
            updateRecord.Last_Seen_At__c = System.now();
            existingRecord.Last_Seen_At__c = updateRecord.Last_Seen_At__c;
            needsUpdate = true;
        }

        if (needsUpdate) {
            getSourceOrgDataGateway().updateLocalSourceOrg(updateRecord);
        }

        return existingRecord;
    }

    public static void populateScanSourceOrg(List<Security_Scan__c> scans) {
        if (scans == null || scans.isEmpty()) {
            return;
        }

        Boolean needsSourceOrg = false;

        for (Security_Scan__c scan : scans) {
            if (
                scan != null &&
                (scan.Source_Org__c == null ||
                String.isBlank(scan.SourceOrgId__c) ||
                String.isBlank(scan.SourceOrgName__c))
            ) {
                needsSourceOrg = true;
                break;
            }
        }

        if (!needsSourceOrg) {
            return;
        }

        Security_Source_Org__c localSourceOrg = getOrCreateLocalSourceOrgRecord();

        for (Security_Scan__c scan : scans) {
            if (scan == null) {
                continue;
            }

            if (scan.Source_Org__c == null) {
                scan.Source_Org__c = localSourceOrg.Id;
            }

            if (String.isBlank(scan.SourceOrgId__c)) {
                scan.SourceOrgId__c = localSourceOrg.Org_Id__c;
            }

            if (String.isBlank(scan.SourceOrgName__c)) {
                scan.SourceOrgName__c = getDisplayName(localSourceOrg);
            }
        }
    }

    public static void populateScanOutputSourceOrg(
        List<SObject> records,
        String scanFieldApiName
    ) {
        if (
            records == null ||
            records.isEmpty() ||
            String.isBlank(scanFieldApiName)
        ) {
            return;
        }

        Set<Id> scanIds = new Set<Id>();

        for (SObject record : records) {
            if (record == null || record.get('Source_Org__c') != null) {
                continue;
            }

            Object scanIdValue = record.get(scanFieldApiName);

            if (scanIdValue != null) {
                scanIds.add((Id) scanIdValue);
            }
        }

        if (scanIds.isEmpty()) {
            return;
        }

        Map<Id, Id> sourceOrgIdByScanId = new Map<Id, Id>();

        String sourceOrgFieldApiName = Security_Scan__c.Source_Org__c.getDescribe()
            .getName();
        String queryText =
            'SELECT Id, ' +
            sourceOrgFieldApiName +
            ' FROM ' +
            Security_Scan__c.SObjectType.getDescribe().getName() +
            ' WHERE Id IN :scanIds';
        for (
            SObject scanRecord : Database.queryWithBinds(
                queryText,
                new Map<String, Object>{ 'scanIds' => scanIds },
                AccessLevel.SYSTEM_MODE
            )
        ) {
            Security_Scan__c scan = (Security_Scan__c) scanRecord;
            sourceOrgIdByScanId.put(scan.Id, scan.Source_Org__c);
        }

        Id localSourceOrgId;

        for (SObject record : records) {
            if (record == null || record.get('Source_Org__c') != null) {
                continue;
            }

            Object scanIdValue = record.get(scanFieldApiName);

            if (scanIdValue == null) {
                continue;
            }

            Id sourceOrgId = sourceOrgIdByScanId.get((Id) scanIdValue);

            if (sourceOrgId == null) {
                if (localSourceOrgId == null) {
                    localSourceOrgId = getOrCreateLocalSourceOrg();
                }

                sourceOrgId = localSourceOrgId;
            }

            record.put('Source_Org__c', sourceOrgId);
        }
    }

    public static void populateLocalSourceOrg(List<SObject> records) {
        if (records == null || records.isEmpty()) {
            return;
        }

        Boolean needsSourceOrg = false;

        for (SObject record : records) {
            if (record != null && record.get('Source_Org__c') == null) {
                needsSourceOrg = true;
                break;
            }
        }

        if (!needsSourceOrg) {
            return;
        }

        Id localSourceOrgId = getOrCreateLocalSourceOrg();

        for (SObject record : records) {
            if (record != null && record.get('Source_Org__c') == null) {
                record.put('Source_Org__c', localSourceOrgId);
            }
        }
    }

    public static void populateAssetSourceOrg(
        List<Security_Asset_Source__c> sourceRecords
    ) {
        if (sourceRecords == null || sourceRecords.isEmpty()) {
            return;
        }

        String localOrgId = UserInfo.getOrganizationId();
        Boolean needsSourceOrg = false;

        for (Security_Asset_Source__c sourceRecord : sourceRecords) {
            if (
                sourceRecord != null &&
                sourceRecord.Source_Org__c == null &&
                (String.isBlank(sourceRecord.SourceOrgId__c) ||
                sourceRecord.SourceOrgId__c == localOrgId)
            ) {
                needsSourceOrg = true;
                break;
            }
        }

        if (!needsSourceOrg) {
            return;
        }

        Id localSourceOrgId = getOrCreateLocalSourceOrg();

        for (Security_Asset_Source__c sourceRecord : sourceRecords) {
            if (
                sourceRecord != null &&
                sourceRecord.Source_Org__c == null &&
                (String.isBlank(sourceRecord.SourceOrgId__c) ||
                sourceRecord.SourceOrgId__c == localOrgId)
            ) {
                sourceRecord.Source_Org__c = localSourceOrgId;
            }
        }
    }

    private static Security_Source_Org__c buildLocalSourceOrg(String orgId) {
        OrganizationContext organizationContext = resolveOrganizationContext(
            null
        );
        Security_Source_Org__c sourceOrg = new Security_Source_Org__c();
        sourceOrg.Name = LOCAL_SOURCE_ORG_ALIAS;
        sourceOrg.Org_Id__c = orgId;
        sourceOrg.Org_Alias__c = LOCAL_SOURCE_ORG_ALIAS;
        sourceOrg.Org_Type__c = organizationContext.operationalOrgType;
        sourceOrg.Raw_Organization_Type__c = organizationContext.rawOrganizationType;
        sourceOrg.Is_Local__c = true;
        sourceOrg.Is_Active__c = true;
        sourceOrg.Last_Seen_At__c = System.now();
        return sourceOrg;
    }

    private static Security_Source_Org__c buildLocalSourceOrgForSetupReadiness(
        String orgId
    ) {
        OrganizationContext organizationContext = resolveOrganizationContext(
            null
        );
        Security_Source_Org__c sourceOrg = new Security_Source_Org__c();
        sourceOrg.Name = LOCAL_SOURCE_ORG_ALIAS;
        sourceOrg.Org_Id__c = orgId;
        sourceOrg.Org_Alias__c = LOCAL_SOURCE_ORG_ALIAS;
        sourceOrg.Org_Type__c = organizationContext.operationalOrgType;
        sourceOrg.Is_Local__c = true;
        sourceOrg.Is_Active__c = true;
        sourceOrg.Last_Seen_At__c = System.now();
        return sourceOrg;
    }

    private static Boolean canReadLocalSourceOrgForUserModeCreation() {
        return Security_Source_Org__c.SObjectType.getDescribe()
                .isAccessible() &&
            Security_Source_Org__c.Org_Id__c.getDescribe().isAccessible();
    }

    private static Boolean canCreateLocalSourceOrgInUserMode() {
        if (!Security_Source_Org__c.SObjectType.getDescribe().isCreateable()) {
            return false;
        }

        for (
            Schema.SObjectField fieldToken : new List<Schema.SObjectField>{
                Security_Source_Org__c.Name,
                Security_Source_Org__c.Org_Id__c,
                Security_Source_Org__c.Org_Alias__c,
                Security_Source_Org__c.Org_Type__c,
                Security_Source_Org__c.Is_Local__c,
                Security_Source_Org__c.Is_Active__c,
                Security_Source_Org__c.Last_Seen_At__c
            }
        ) {
            if (!fieldToken.getDescribe().isCreateable()) {
                return false;
            }
        }

        return true;
    }

    private static SourceOrgDataGateway getSourceOrgDataGateway() {
        if (sourceOrgDataGateway == null) {
            sourceOrgDataGateway = new SourceOrgDataGateway();
        }

        return sourceOrgDataGateway;
    }

    private static Security_Source_Org__c requireSingleSourceOrg(
        List<Security_Source_Org__c> sourceOrgs
    ) {
        if (sourceOrgs == null || sourceOrgs.size() != 1) {
            throwPreparationFailure();
        }

        return sourceOrgs[0];
    }

    @TestVisible
    private static Boolean isDuplicateValueFailure(
        Database.SaveResult saveResult
    ) {
        if (saveResult == null || saveResult.isSuccess()) {
            return false;
        }
        Database.Error[] errors = saveResult.getErrors();
        return errors.size() == 1 &&
            errors[0].getStatusCode() == StatusCode.DUPLICATE_VALUE;
    }

    private static void throwPreparationFailure() {
        throw new SecuritySourceOrgServiceException(
            SOURCE_ORG_PREPARATION_FAILED_MESSAGE
        );
    }

    private static String getDisplayName(Security_Source_Org__c sourceOrg) {
        if (sourceOrg == null) {
            return LOCAL_SOURCE_ORG_ALIAS;
        }

        if (!String.isBlank(sourceOrg.Org_Alias__c)) {
            return sourceOrg.Org_Alias__c.left(255);
        }

        return String.isBlank(sourceOrg.Name)
            ? LOCAL_SOURCE_ORG_ALIAS
            : sourceOrg.Name.left(255);
    }

    private static OrganizationContext resolveOrganizationContext(
        Security_Source_Org__c retainedSourceOrg
    ) {
        String orgId = UserInfo.getOrganizationId();
        if (
            cachedOrganizationContext != null &&
            cachedOrganizationContextOrgId == orgId
        ) {
            return cachedOrganizationContext;
        }

        OrganizationContext retainedContext = contextFromRetainedSourceOrg(
            retainedSourceOrg
        );
        return retainedContext == null
            ? loadAuthoritativeOrganizationContext(orgId)
            : cacheOrganizationContext(orgId, retainedContext);
    }

    private static OrganizationContext loadAuthoritativeOrganizationContext(
        String orgId
    ) {
        OrganizationContextProvider provider = organizationContextProvider ==
            null
            ? new OrganizationContextProvider()
            : organizationContextProvider;
        OrganizationContext context = provider.loadCurrentOrganization();
        if (
            context == null ||
            context.isSandbox == null ||
            String.isBlank(context.rawOrganizationType) ||
            context.operationalOrgType == 'Unknown'
        ) {
            throwPreparationFailure();
        }
        return cacheOrganizationContext(orgId, context);
    }

    private static OrganizationContext contextFromRetainedSourceOrg(
        Security_Source_Org__c sourceOrg
    ) {
        if (
            sourceOrg == null ||
            String.isBlank(sourceOrg.Raw_Organization_Type__c)
        ) {
            return null;
        }

        Boolean isSandbox;
        if (sourceOrg.Org_Type__c == 'Sandbox') {
            isSandbox = true;
        } else if (sourceOrg.Org_Type__c == 'Production') {
            isSandbox = false;
        } else if (sourceOrg.Org_Type__c == 'Unknown') {
            isSandbox = null;
        } else {
            return null;
        }

        return new OrganizationContext(
            isSandbox,
            sourceOrg.Raw_Organization_Type__c
        );
    }

    private static OrganizationContext cacheOrganizationContext(
        String orgId,
        OrganizationContext context
    ) {
        cachedOrganizationContextOrgId = orgId;
        cachedOrganizationContext = context;
        return cachedOrganizationContext;
    }

    private static String normaliseRawOrganizationType(String rawValue) {
        if (String.isBlank(rawValue)) {
            return null;
        }
        return rawValue.trim().left(RAW_ORGANIZATION_TYPE_MAX_LENGTH);
    }

    private static Boolean isValidDataStorageMaxMb(Decimal maxStorageMb) {
        return maxStorageMb != null &&
            maxStorageMb >= 0 &&
            maxStorageMb <= MAX_SAFE_STORAGE_MB &&
            maxStorageMb == maxStorageMb.setScale(0);
    }

    private static Boolean shouldRefreshLastSeen(Datetime lastSeenAt) {
        return lastSeenAt == null || lastSeenAt.dateGmt() < Date.today();
    }
}
