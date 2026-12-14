public inherited sharing class SecurityScannerFamilyAttributionService {
    public static final String DOMAIN_IDENTITY_ACCESS = 'Identity & Access';
    public static final String DOMAIN_INTEGRATION_SURFACE = 'Integration Surface';
    public static final String DOMAIN_ENTITLEMENTS_ASSETS = 'Entitlements & Assets';
    public static final String DOMAIN_UNCLASSIFIED = 'Unclassified';
    private static final Set<String> IDENTITY_ACCESS_FAMILIES = new Set<String>{
        'api_access',
        'auth_sessions',
        'data_exfiltration',
        'delegated_admin',
        'identity_policy_drift',
        'login_access',
        'login_history',
        'oauth_tokens',
        'permission_risk',
        'user_security'
    };
    private static final Set<String> INTEGRATION_SURFACE_FAMILIES = new Set<String>{
        'certificates',
        'connected_apps',
        'external_endpoints',
        'named_credentials',
        'site_exposure'
    };
    private static final Set<String> ENTITLEMENTS_ASSETS_FAMILIES = new Set<String>{
        'package_licences',
        'permission_set_licences',
        'salesforce_user_licences'
    };
    private static final Integer BACKFILL_MAX_ROWS = 50;
    @TestVisible
    private static Boolean classificationBackfillActive = false;

    public class ClassificationBackfillResult {
        public Integer processed;
        public Integer updated;
        public Id nextFindingId;
        public Boolean hasMore;
    }

    // Operator-invoked product evidence normalisation. Never called by a read
    // endpoint; each invocation visits at most 50 rows of one local-org scan.
    public static ClassificationBackfillResult backfillClassification(
        Id scanId,
        Id afterFindingId,
        Integer requestedSize
    ) {
        if (scanId == null)
            throw new IllegalArgumentException('A scan is required.');
        String localOrgId = UserInfo.getOrganizationId();
        List<Security_Scan__c> scans = [
            SELECT Id
            FROM Security_Scan__c
            WHERE
                Id = :scanId
                AND (SourceOrgId__c = :localOrgId
                OR Source_Org__r.Org_Id__c = :localOrgId)
            WITH USER_MODE
            LIMIT 1
        ];
        if (scans.isEmpty())
            throw new IllegalArgumentException('Local scan unavailable.');
        Integer size = requestedSize == null ||
            requestedSize < 1
            ? BACKFILL_MAX_ROWS
            : Math.min(requestedSize, BACKFILL_MAX_ROWS);
        Integer querySize = size + 1;
        String queryText =
            'SELECT Id, FindingKey__c, SourceObjectApiName__c, Category__c, ' +
            'ScannerFamilyKey__c, CanonicalDomain__c FROM Security_Finding__c ' +
            'WHERE SecurityScan__c = :scanId ' +
            'AND (Source_Org__c = NULL OR Source_Org__r.Org_Id__c = :localOrgId) ';
        if (afterFindingId != null)
            queryText += 'AND Id > :afterFindingId ';
        queryText += 'WITH USER_MODE ORDER BY Id ASC LIMIT :querySize';
        List<Security_Finding__c> findings = Database.query(queryText);
        ClassificationBackfillResult result = new ClassificationBackfillResult();
        result.processed = Math.min(findings.size(), size);
        result.updated = 0;
        result.hasMore = findings.size() > size;
        List<Security_Finding__c> changes = new List<Security_Finding__c>();
        for (Integer index = 0; index < result.processed; index++) {
            Security_Finding__c findingRecord = findings[index];
            String familyKey = String.isBlank(findingRecord.ScannerFamilyKey__c)
                ? resolve(findingRecord)
                : findingRecord.ScannerFamilyKey__c;
            String domain = resolveCanonicalDomain(findingRecord, familyKey);
            Security_Finding__c change = new Security_Finding__c(
                Id = findingRecord.Id
            );
            Boolean changed = false;
            if (
                String.isBlank(findingRecord.ScannerFamilyKey__c) &&
                !String.isBlank(familyKey)
            ) {
                change.ScannerFamilyKey__c = familyKey;
                changed = true;
            }
            if (findingRecord.CanonicalDomain__c != domain) {
                change.CanonicalDomain__c = domain;
                changed = true;
            }
            if (changed)
                changes.add(change);
            result.nextFindingId = findingRecord.Id;
        }
        if (!changes.isEmpty()) {
            classificationBackfillActive = true;
            try {
                Database.update(changes, AccessLevel.USER_MODE);
            } finally {
                classificationBackfillActive = false;
            }
            result.updated = changes.size();
        }
        return result;
    }

    public static Boolean isClassificationBackfillActive() {
        return classificationBackfillActive;
    }
    public static final String BOOKKEEPING_DETAIL_TYPE_SBS_CONTROL_OUTCOME = 'sbs_control_outcome';
    public static final String BOOKKEEPING_DETAIL_TYPE_SCANNER_FAMILY_STATUS = 'Scanner Family Evidence Status';

    private static final Set<String> NORMALISED_BOOKKEEPING_DETAIL_TYPES = new Set<String>{
        BOOKKEEPING_DETAIL_TYPE_SBS_CONTROL_OUTCOME.toLowerCase(),
        BOOKKEEPING_DETAIL_TYPE_SCANNER_FAMILY_STATUS.toLowerCase()
    };
    private static final List<String> OAUTH_SOURCE_FRAGMENTS = new List<String>{
        'oauthtoken',
        'oauthusage',
        'oauthgrant'
    };
    private static final List<String> CONNECTED_APP_FRAGMENTS = new List<String>{
        'connectedapp',
        'connectedapplication',
        'connectedapps'
    };
    private static final List<String> NAMED_CREDENTIAL_FRAGMENTS = new List<String>{
        'namedcredential',
        'externalcredential'
    };
    private static final List<String> SITE_EXPOSURE_FRAGMENTS = new List<String>{
        'site',
        'network',
        'experiencecloud'
    };
    private static final List<String> PERMISSION_SET_LICENCE_PREFIXES = new List<String>{
        'permissionsetlicences'
    };
    private static final List<String> PERMISSION_RISK_FRAGMENTS = new List<String>{
        'permissionrisk',
        'permissionset',
        'permissionsetgroup',
        'profile'
    };
    private static final List<String> PERMISSION_RISK_PREFIXES = new List<String>{
        'permissionrisk'
    };

    public static String resolve(Security_Finding__c findingRecord) {
        if (findingRecord == null) {
            return null;
        }

        return resolveModel(
            findingRecord.FindingKey__c,
            null,
            findingRecord.SourceObjectApiName__c,
            findingRecord.Category__c,
            null
        );
    }

    // REQ-048A precedence is shared by insert attribution, read DTOs, and
    // the separately invoked historical classification backfill.
    public static String resolveCanonicalDomain(
        Security_Finding__c findingRecord,
        String scannerFamilyKey
    ) {
        if (findingRecord == null) {
            return DOMAIN_UNCLASSIFIED;
        }
        String familyKey = String.isBlank(scannerFamilyKey)
            ? null
            : scannerFamilyKey.trim()
                  .toLowerCase()
                  .replace('-', '_')
                  .replace(' ', '_');
        String searchable =
            normaliseModelKey(findingRecord.FindingKey__c) +
            ' ' +
            normaliseModelKey(findingRecord.SourceObjectApiName__c) +
            ' ' +
            normaliseModelKey(findingRecord.Category__c);
        if (familyKey == 'health_check') {
            return resolveHealthCheckDomain(searchable);
        }
        if (
            hasIntegrationEvidence(searchable) ||
            INTEGRATION_SURFACE_FAMILIES.contains(familyKey)
        ) {
            return DOMAIN_INTEGRATION_SURFACE;
        }
        if (
            hasEntitlementsEvidence(searchable) ||
            ENTITLEMENTS_ASSETS_FAMILIES.contains(familyKey)
        ) {
            return DOMAIN_ENTITLEMENTS_ASSETS;
        }
        if (
            hasIdentityEvidence(searchable) ||
            IDENTITY_ACCESS_FAMILIES.contains(familyKey)
        ) {
            return DOMAIN_IDENTITY_ACCESS;
        }
        return DOMAIN_UNCLASSIFIED;
    }

    private static String resolveHealthCheckDomain(String searchable) {
        if (hasIntegrationEvidence(searchable))
            return DOMAIN_INTEGRATION_SURFACE;
        if (hasEntitlementsEvidence(searchable))
            return DOMAIN_ENTITLEMENTS_ASSETS;
        if (hasIdentityEvidence(searchable))
            return DOMAIN_IDENTITY_ACCESS;
        return DOMAIN_UNCLASSIFIED;
    }

    private static Boolean hasIntegrationEvidence(String searchable) {
        return containsAny(
            searchable,
            new List<String>{
                'apppolicy',
                'appinventory',
                'appscope',
                'appscopes',
                'certificate',
                'connectedapp',
                'connectedapplication',
                'connectedapps',
                'endpoint',
                'experiencecloud',
                'externalcredential',
                'externalendpoint',
                'namedcredential',
                'network',
                'oauthpolicy',
                'oauthscope',
                'oauthscopes',
                'publicaccess',
                'site'
            }
        );
    }

    private static Boolean hasEntitlementsEvidence(String searchable) {
        return containsAny(
            searchable,
            new List<String>{
                'asset',
                'entitlement',
                'inventoryposture',
                'licence',
                'license',
                'securityinventory'
            }
        );
    }

    private static Boolean hasIdentityEvidence(String searchable) {
        return containsAny(
            searchable,
            new List<String>{
                'account',
                'apiaccess',
                'apienabled',
                'authsession',
                'authorizeduser',
                'dataexfiltration',
                'dataexposure',
                'delegatedadmin',
                'identity',
                'inactiveuser',
                'loginaccess',
                'loginhistory',
                'oauthuser',
                'permissionrisk',
                'permissionset',
                'permissionsetgroup',
                'profile',
                'sensitiveaudit',
                'sensitivesetup',
                'session',
                'setupaudit',
                'setupaudittrail',
                'staleuser',
                'user'
            }
        );
    }

    public static String resolveDetail(Security_Scan_Detail__c detailRecord) {
        if (detailRecord == null) {
            return null;
        }

        return resolveModel(
            detailRecord.FindingKey__c,
            detailRecord.MetricKey__c,
            detailRecord.SourceObjectApiName__c,
            detailRecord.DetailType__c,
            detailRecord.Section__c
        );
    }

    private static String resolveModel(
        String findingKeyValue,
        String metricKeyValue,
        String sourceObjectValue,
        String categoryValue,
        String sectionValue
    ) {
        String findingKey = normaliseModelKey(findingKeyValue);
        String metricKey = normaliseModelKey(metricKeyValue);
        String sourceObject = normaliseModelKey(sourceObjectValue);
        String category = normaliseModelKey(categoryValue);
        String section = normaliseModelKey(sectionValue);
        List<String> modelKeys = new List<String>{ findingKey, metricKey };
        String canonicalFamilyKey = resolveCanonicalModelFamily(modelKeys);
        if (!String.isBlank(canonicalFamilyKey)) {
            return canonicalFamilyKey;
        }

        String searchable =
            findingKey +
            ' ' +
            metricKey +
            ' ' +
            sourceObject +
            ' ' +
            category +
            ' ' +
            section;

        if (
            containsAny(sourceObject, OAUTH_SOURCE_FRAGMENTS) ||
            anyStartsWith(modelKeys, new List<String>{ 'oauth' })
        ) {
            return 'oauth_tokens';
        }
        if (containsAny(searchable, CONNECTED_APP_FRAGMENTS)) {
            return 'connected_apps';
        }
        if (anyStartsWith(modelKeys, new List<String>{ 'users', 'user' })) {
            return 'user_security';
        }
        if (
            containsAny(sourceObject, new List<String>{ 'authsession' }) ||
            anyStartsWith(modelKeys, new List<String>{ 'sessions' })
        ) {
            return 'auth_sessions';
        }
        if (
            containsAny(sourceObject, new List<String>{ 'loginhistory' }) ||
            anyStartsWith(modelKeys, new List<String>{ 'logins' })
        ) {
            return 'login_history';
        }
        if (anyStartsWith(modelKeys, new List<String>{ 'identity' })) {
            return 'identity_policy_drift';
        }
        if (anyStartsWith(modelKeys, new List<String>{ 'delegatedadmin' })) {
            return 'delegated_admin';
        }
        if (anyStartsWith(modelKeys, new List<String>{ 'loginaccess' })) {
            return 'login_access';
        }
        if (
            containsAny(
                sourceObject,
                new List<String>{ 'securityhealthcheck' }
            ) || anyStartsWith(modelKeys, new List<String>{ 'healthcheck' })
        ) {
            return 'health_check';
        }
        if (
            containsAny(sourceObject, new List<String>{ 'certificate' }) ||
            anyStartsWith(modelKeys, new List<String>{ 'certificate' })
        ) {
            return 'certificates';
        }
        if (containsAny(searchable, NAMED_CREDENTIAL_FRAGMENTS)) {
            return 'named_credentials';
        }
        if (containsAny(searchable, SITE_EXPOSURE_FRAGMENTS)) {
            return 'site_exposure';
        }

        if (
            containsAny(
                sourceObject,
                new List<String>{ 'permissionsetlicense' }
            ) || anyStartsWith(modelKeys, PERMISSION_SET_LICENCE_PREFIXES)
        ) {
            return 'permission_set_licences';
        }
        if (
            anyStartsWith(modelKeys, PERMISSION_RISK_PREFIXES) ||
            containsAny(searchable, PERMISSION_RISK_FRAGMENTS)
        ) {
            return 'permission_risk';
        }
        if (anyStartsWith(modelKeys, new List<String>{ 'packagelicences' })) {
            return 'package_licences';
        }
        if (
            anyStartsWith(
                modelKeys,
                new List<String>{ 'salesforceuserlicences' }
            )
        ) {
            return 'salesforce_user_licences';
        }

        return null;
    }

    private static String resolveCanonicalModelFamily(List<String> modelKeys) {
        // Explicit model keys are authoritative. Preserve this reviewed order
        // before considering any fuzzy source, category, detail or section
        // fragments.
        if (anyStartsWith(modelKeys, new List<String>{ 'apiaccess' })) {
            return 'api_access';
        }
        if (anyStartsWith(modelKeys, new List<String>{ 'externalendpoints' })) {
            return 'external_endpoints';
        }
        if (anyStartsWith(modelKeys, new List<String>{ 'setupaudit' })) {
            return 'setup_audit';
        }
        if (
            anyStartsWith(
                modelKeys,
                new List<String>{ 'dataexfiltration', 'dataexposure' }
            )
        ) {
            return 'data_exfiltration';
        }
        if (anyStartsWith(modelKeys, PERMISSION_SET_LICENCE_PREFIXES)) {
            return 'permission_set_licences';
        }
        if (anyStartsWith(modelKeys, PERMISSION_RISK_PREFIXES)) {
            return 'permission_risk';
        }
        if (anyStartsWith(modelKeys, new List<String>{ 'packagelicences' })) {
            return 'package_licences';
        }
        return null;
    }

    public static Set<String> getBookkeepingDetailTypes() {
        return new Set<String>{
            BOOKKEEPING_DETAIL_TYPE_SBS_CONTROL_OUTCOME,
            BOOKKEEPING_DETAIL_TYPE_SCANNER_FAMILY_STATUS
        };
    }

    public static Boolean isBookkeepingDetailType(String detailType) {
        return !String.isBlank(detailType) &&
            NORMALISED_BOOKKEEPING_DETAIL_TYPES.contains(
                detailType.trim().toLowerCase()
            );
    }

    public static List<String> resolveAll(
        List<Security_Finding__c> findingRecords
    ) {
        List<String> familyKeys = new List<String>();
        if (findingRecords == null) {
            return familyKeys;
        }

        for (Security_Finding__c findingRecord : findingRecords) {
            familyKeys.add(resolve(findingRecord));
        }
        return familyKeys;
    }

    public static List<String> resolveAllDetails(
        List<Security_Scan_Detail__c> detailRecords
    ) {
        List<String> familyKeys = new List<String>();
        if (detailRecords == null) {
            return familyKeys;
        }

        for (Security_Scan_Detail__c detailRecord : detailRecords) {
            familyKeys.add(resolveDetail(detailRecord));
        }
        return familyKeys;
    }

    private static String normaliseModelKey(String value) {
        return String.isBlank(value)
            ? ''
            : value.trim().toLowerCase().replaceAll('[^a-z0-9]+', '');
    }

    private static Boolean startsWithAny(String value, List<String> prefixes) {
        if (String.isBlank(value) || prefixes == null) {
            return false;
        }
        for (String prefix : prefixes) {
            if (!String.isBlank(prefix) && value.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static Boolean anyStartsWith(
        List<String> values,
        List<String> prefixes
    ) {
        if (values == null) {
            return false;
        }
        for (String value : values) {
            if (startsWithAny(value, prefixes)) {
                return true;
            }
        }
        return false;
    }

    private static Boolean containsAny(String value, List<String> fragments) {
        if (String.isBlank(value) || fragments == null) {
            return false;
        }
        for (String fragment : fragments) {
            if (!String.isBlank(fragment) && value.contains(fragment)) {
                return true;
            }
        }
        return false;
    }
}
