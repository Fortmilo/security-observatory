public inherited sharing class SecurityAssetSourceService {
    public class SecurityAssetSourceException extends Exception {
    }

    public class SourceInput {
        public String assetSourceKey;
        public Id securityAssetId;
        public String sourceOrgId;
        public String sourceOrgName;
        public String sourceOrgType;
        public Id sourceOrgRecordId;
        public String sourceType;
        public String sourceObjectApiName;
        public String sourceRecordId;
        public String sourceRecordName;
        public String sourceDeveloperName;
        public String sourceStatus;
        public String namespacePrefix;
        public String snapshotHash;
        public String evidence;
        public Date retainUntil;
    }

    public static void upsertSources(List<SourceInput> inputs) {
        if (inputs == null || inputs.isEmpty()) {
            return;
        }

        if (
            !Schema.sObjectType.Security_Asset_Source__c.isCreateable() ||
            !Schema.sObjectType.Security_Asset_Source__c.isUpdateable()
        ) {
            throw new SecurityAssetSourceException(
                'Insufficient access to upsert Security Asset Source records.'
            );
        }

        Map<String, SourceInput> inputByKey = new Map<String, SourceInput>();

        for (SourceInput inputRecord : inputs) {
            if (
                inputRecord == null ||
                String.isBlank(inputRecord.assetSourceKey)
            ) {
                continue;
            }

            inputByKey.put(
                trimToLength(inputRecord.assetSourceKey, 255),
                inputRecord
            );
        }

        if (inputByKey.isEmpty()) {
            return;
        }

        Map<String, Security_Asset_Source__c> existingByKey = new Map<String, Security_Asset_Source__c>();

        for (Security_Asset_Source__c existingRecord : [
            SELECT Id, AssetSourceKey__c, FirstSeenAt__c, SnapshotHash__c
            FROM Security_Asset_Source__c
            WHERE AssetSourceKey__c IN :inputByKey.keySet()
            WITH USER_MODE
        ]) {
            existingByKey.put(existingRecord.AssetSourceKey__c, existingRecord);
        }

        Datetime nowValue = System.now();
        Id localSourceOrgId;
        List<Security_Asset_Source__c> recordsToUpsert = new List<Security_Asset_Source__c>();

        for (String keyValue : inputByKey.keySet()) {
            SourceInput inputRecord = inputByKey.get(keyValue);
            Security_Asset_Source__c existingRecord = existingByKey.get(
                keyValue
            );
            Security_Asset_Source__c sourceRecord = new Security_Asset_Source__c();

            if (existingRecord != null) {
                sourceRecord.Id = existingRecord.Id;
                sourceRecord.FirstSeenAt__c = existingRecord.FirstSeenAt__c ==
                    null
                    ? nowValue
                    : existingRecord.FirstSeenAt__c;
                sourceRecord.LastChangedAt__c = existingRecord.SnapshotHash__c ==
                    inputRecord.snapshotHash
                    ? sourceRecord.FirstSeenAt__c
                    : nowValue;
            } else {
                sourceRecord.FirstSeenAt__c = nowValue;
                sourceRecord.LastChangedAt__c = nowValue;
            }

            sourceRecord.AssetSourceKey__c = keyValue;
            sourceRecord.SecurityAsset__c = inputRecord.securityAssetId;
            sourceRecord.SourceOrgId__c = trimToLength(
                inputRecord.sourceOrgId,
                18
            );
            sourceRecord.SourceOrgName__c = trimToLength(
                inputRecord.sourceOrgName,
                255
            );
            sourceRecord.SourceOrgType__c = String.isBlank(
                    inputRecord.sourceOrgType
                )
                ? 'Sandbox'
                : inputRecord.sourceOrgType;
            sourceRecord.Source_Org__c = inputRecord.sourceOrgRecordId;

            if (
                sourceRecord.Source_Org__c == null &&
                (String.isBlank(inputRecord.sourceOrgId) ||
                inputRecord.sourceOrgId == UserInfo.getOrganizationId())
            ) {
                if (localSourceOrgId == null) {
                    localSourceOrgId = SecuritySourceOrgService.getOrCreateLocalSourceOrg();
                }

                sourceRecord.Source_Org__c = localSourceOrgId;
            }

            sourceRecord.SourceType__c = inputRecord.sourceType;
            sourceRecord.SourceObjectApiName__c = trimToLength(
                inputRecord.sourceObjectApiName,
                255
            );
            sourceRecord.SourceRecordId__c = trimToLength(
                inputRecord.sourceRecordId,
                255
            );
            sourceRecord.SourceRecordName__c = trimToLength(
                inputRecord.sourceRecordName,
                255
            );
            sourceRecord.SourceDeveloperName__c = trimToLength(
                inputRecord.sourceDeveloperName,
                255
            );
            sourceRecord.SourceStatus__c = String.isBlank(
                    inputRecord.sourceStatus
                )
                ? 'Active'
                : inputRecord.sourceStatus;
            sourceRecord.NamespacePrefix__c = trimToLength(
                inputRecord.namespacePrefix,
                80
            );
            sourceRecord.LastSeenAt__c = nowValue;
            sourceRecord.SnapshotHash__c = trimToLength(
                inputRecord.snapshotHash,
                64
            );
            sourceRecord.Evidence__c = trimToLength(
                inputRecord.evidence,
                32768
            );
            sourceRecord.RetainUntil__c = inputRecord.retainUntil;

            recordsToUpsert.add(sourceRecord);
        }

        if (!recordsToUpsert.isEmpty()) {
            Database.upsert(
                recordsToUpsert,
                Security_Asset_Source__c.AssetSourceKey__c,
                true,
                AccessLevel.USER_MODE
            );
        }
    }

    private static String trimToLength(String value, Integer maxLength) {
        if (value == null) {
            return null;
        }

        return value.length() <= maxLength
            ? value
            : value.substring(0, maxLength);
    }
}
